/* <LICENSES> */
/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright (c) 2002 Cedric Berger
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! The requests of `pf(4)` on its address tables (`DIOCR*`, `pfctl -t`): tables and their
//! flags, their transactions, and the tables rules name, for the kernel's pf.
//!
//! Upstream: sys/net/pf_table.c @ 3ce1f3f79392
//! LZ: sys/net/pf_table.rs@e8249449d905
//!
//! The entries, the trees and the packet path are `pf_table.rs`'s. Every function here runs
//! with `NET_LOCK` and `PF_LOCK` held by its caller, but the two that make what they need
//! before any lock and take both themselves ([`pfr_add_tables`]).
//!
//! ## Deviations
//! - A table that a request queued and that went with another of the same request (the main
//!   ruleset's table, left by the last anchored one that named it) is passed over: the C
//!   reads and writes it after its `pool_put` (`docs/OPENBSD_BUGS.md`).
//! - A table given twice to `pfr_clr_tstats` is cleared once and counted twice: the C makes its
//!   work list a ring and never leaves it (`docs/OPENBSD_BUGS.md`).
//! - `pfr_get_tstats` has no clearing half: the C refuses `PFR_FLAG_CLSTATS` ("disabled") a few
//!   lines above the code that reads it.
//! - A buffer and flags that disagree (a kernel one with `PFR_FLAG_USERIOCTL`, a user one
//!   without) are `EFAULT`, and so is an element past a kernel buffer's end or past the end of
//!   the address space: the C copies there.
//!
//! ## Redesign
//! - `pfrio_buffer`, copied by `copyin(9)` or `bcopy(9)` as `PFR_FLAG_USERIOCTL` says, is a
//!   [`PfrBuf`]: a user address or a kernel slice, read and written an element at a time.
//! - The `int *` results are what each function returns; on an error the caller's stay as they
//!   were, as in the C.
//! - `pfr_add_tables` makes its tables before the locks. Their queues are bound to a lock of
//!   the request's own, which no one else can wait for; the root made beside each table waits
//!   in `aux_root`, not in `pfrkt_root`, which is set once, for good.
//! - `pfr_commit_ktable` swaps the trees of a table and its shadow inside their four locks.

use core::sync::atomic::Ordering;

use hal::mem::pool::PoolArc;
use hal::sync::netlock;
use hal::sync::rwlock::RawRwlock;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslimits::PATH_MAX;
use sysdefs::net::pfvar::*;

use crate::assert::{kassert, kpanic};
use crate::base::log::{LOG_ERR, LOG_NOTICE};
use crate::net::if_var::AtomicCell;
use crate::net::pf::pf_ruleset::{
    dpfprintf, pf_find_or_create_ruleset, pf_find_ruleset, pf_main_ruleset,
    pf_remove_if_empty_ruleset,
};
use crate::net::pf::pf_table::{
    PfrKentryq, PfrQueue, pfr_clean_node_mask, pfr_clstats_kentries, pfr_create_kentry,
    pfr_create_ktable, pfr_create_ktable_attached, pfr_destroy_kentries, pfr_destroy_kentry,
    pfr_destroy_ktable, pfr_enqueue_addrs, pfr_insert_kentries, pfr_ktable_attach_ruleset,
    pfr_ktable_winfo_update, pfr_lookup_addr, pfr_lookup_kentry, pfr_mark_addrs,
    pfr_remove_kentries, pfr_route_kentry, pfr_validate_addr, pfr_wait, pfr_yield,
};
use crate::net::pf::pfvar::{
    PFR_KTABLES, PfAnchorRef, PfrKtable, PfrKtableRef, PfrKtableWorkq, cstr, pfr_table_compare,
};
use crate::net::pf::pfvar_priv::{PfWrite, pf_lock};
use crate::time::tc::gettime;

/// `NO_ADDRESSES`: a shadow's `pfrkt_cnt` when its definition came without addresses.
const NO_ADDRESSES: i32 = -1;

/// A request's array (`pfrio_buffer`): what `COPYIN` and `COPYOUT` choose by
/// `PFR_FLAG_USERIOCTL`.
pub enum PfrBuf<'a, T: AbiPod> {
    /// Of an ioctl: a user address.
    User(UserPtr<T>),
    /// Of the kernel's own callers (`pfi_table_update`).
    Kernel(&'a mut [T]),
}

impl<T: AbiPod> PfrBuf<'_, T> {
    /// `COPYIN(buf + i, ..)`.
    pub(super) fn get(&self, i: usize, flags: i32) -> Result<T, Errno> {
        match self {
            Self::User(p) if user(flags) => p.checked_add(i).ok_or(Errno::EFAULT)?.copyin(),
            Self::Kernel(s) if !user(flags) => s.get(i).copied().ok_or(Errno::EFAULT),
            _ => Err(Errno::EFAULT),
        }
    }

    /// `COPYOUT(.., buf + i)`.
    pub(super) fn put(&mut self, i: usize, v: &T, flags: i32) -> Result<(), Errno> {
        match self {
            Self::User(p) if user(flags) => p.checked_add(i).ok_or(Errno::EFAULT)?.copyout(v),
            Self::Kernel(s) if !user(flags) => {
                *s.get_mut(i).ok_or(Errno::EFAULT)? = *v;
                Ok(())
            }
            _ => Err(Errno::EFAULT),
        }
    }
}

/// `SLIST_HEAD(pfr_ktableworkq, pfr_ktable)`.
type PfrKtableq = PfrQueue<PfrKtableWorkq>;

/// `pfr_ktable_cnt`: the tables of `PFR_KTABLES` (PF).
static PFR_KTABLE_CNT: AtomicCell<i32> = AtomicCell::new();

/// `ACCEPT_FLAGS`.
pub(super) fn accept_flags(flags: i32, oklist: i32) -> Result<(), Errno> {
    if flags & !oklist & PFR_FLAG_ALLMASK != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `flags & PFR_FLAG_USERIOCTL`: a process asks, which may sleep and yields.
#[inline]
pub(super) fn user(flags: i32) -> bool {
    flags & PFR_FLAG_USERIOCTL != 0
}

/// `flags & PFR_FLAG_DUMMY`: nothing is to change.
#[inline]
pub(super) fn dummy(flags: i32) -> bool {
    flags & PFR_FLAG_DUMMY != 0
}

/// `for (i = 0; i < size; i++) YIELD(..)`: the elements of a request's array, none for a
/// negative count.
pub(super) fn steps(size: i32, flags: i32) -> impl Iterator<Item = usize> {
    (0..usize::try_from(size).unwrap_or(0)).inspect(move |_| pfr_yield(user(flags)))
}

/// `RB_FOREACH(p, pfr_ktablehead, &pfr_ktables)`: `f` on each table with a handle of its own,
/// since `f` may queue it (one count pair a table).
fn for_each_ktable(w: &mut PfWrite, mut f: impl FnMut(&mut PfWrite, &PfrKtableRef)) {
    let mut next = PFR_KTABLES.min(&**w).and_then(PoolArc::from_ref);
    while let Some(kt) = next {
        f(w, &kt);
        next = PFR_KTABLES.next(&**w, &kt).and_then(PoolArc::from_ref);
    }
}

/// The tables of `filter`'s ruleset (of all, with `PFR_FLAG_ALLRSETS`) whose flags `pick`
/// takes, on `workq`, the flags it answers in `pfrkt_nflags`; how many.
fn pfr_queue_ktables(
    w: &mut PfWrite,
    filter: &PfrTable,
    flags: i32,
    workq: &PfrKtableq,
    pick: impl Fn(&PfrKtable, u32) -> Option<u32>,
) -> i32 {
    let mut n = 0;
    for_each_ktable(w, |w, kt| {
        if pfr_skip_table(filter, kt, flags) {
            return;
        }
        if let Some(nflags) = pick(kt, kt.pfrkt_flags.get()) {
            set_nflags(w, kt, nflags);
            workq.push(&mut **w, kt);
            n += 1;
        }
    });
    n
}

/// `kt->pfrkt_nflags = nflags`.
fn set_nflags(w: &PfWrite, kt: &PfrKtable, nflags: u32) {
    // Seven bits, `PFR_TFLAG_ALLMASK`.
    kt.run.get(&**w).pfrkt_nflags.set(nflags as i32);
}

/// `pfr_clr_tables`: the active tables of `filter`'s ruleset off, but the reserved anchor's;
/// how many. `filter`'s anchor is rewritten as [`pfr_fix_anchor`] does.
pub fn pfr_clr_tables(w: &mut PfWrite, filter: &mut PfrTable, flags: i32) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_ALLRSETS)?;
    pfr_fix_anchor(&mut filter.pfrt_anchor)?;
    pfr_table_count(w, filter, flags).ok_or(Errno::ENOENT)?;

    let workq = PfrKtableq::new();
    let xdel = pfr_queue_ktables(w, filter, flags, &workq, |kt, f| {
        (kt.anchor() != PF_RESERVED_ANCHOR && f & PFR_TFLAG_ACTIVE != 0)
            .then_some(f & !PFR_TFLAG_ACTIVE)
    });
    pfr_finish_ktables(w, &workq, flags);
    Ok(xdel)
}

/// `if (!(flags & PFR_FLAG_DUMMY)) pfr_setflags_ktables(workq)`; the queue is emptied either way.
fn pfr_finish_ktables(w: &mut PfWrite, workq: &PfrKtableq, flags: i32) {
    if dummy(flags) {
        workq.clear(&mut **w);
    } else {
        pfr_setflags_ktables(w, workq);
    }
}

/// `pfr_add_tables`: the tables of `tbl` that are not there made, those that are there and
/// inactive made active again; how many are new. It takes `NET_LOCK` and `PF_LOCK` once every
/// table it may need, and the main ruleset's of the same name for each, is made.
pub fn pfr_add_tables(tbl: &PfrBuf<'_, PfrTable>, size: i32, flags: i32) -> Result<i32, Errno> {
    let tzero = gettime();
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    // The new tables are this request's alone: the lock of their queues has no other user.
    let lock = RawRwlock::new("pfrauxq");
    let mut own = lock.write();
    let (auxq, addq, spare) = (PfrKtableq::new(), PfrKtableq::new(), PfrKtableq::new());

    let mut made = Ok(());
    for i in steps(size, flags) {
        match pfr_new_ktable(tbl, i, tzero, flags) {
            Ok(p) => {
                // No table twice: this one goes, with its root.
                let dup = auxq
                    .iter(&own)
                    .any(|q| pfr_table_compare(&p.pfrkt_t, q).is_eq());
                if !dup {
                    auxq.push(&mut own, &p);
                }
            }
            Err(e) => {
                made = Err(e);
                break;
            }
        }
    }
    if let Err(e) = made {
        auxq.clear(&mut own);
        return Err(e);
    }

    let mut xadd = 0;
    let changeq = PfrKtableq::new();
    netlock::lock();
    let mut pf = pf_lock();
    let w = &mut pf;
    while let Some(n) = auxq.pop(&mut own) {
        let Some(p) = pfr_lookup_table(w, &n.pfrkt_t) else {
            addq.push(&mut own, &n);
            xadd += 1;
            continue;
        };
        let f = p.pfrkt_flags.get();
        if !dummy(flags) && f & PFR_TFLAG_ACTIVE == 0 {
            let given = n.pfrkt_flags.get() & PFR_TFLAG_USRMASK;
            set_nflags(w, &p, f & !PFR_TFLAG_USRMASK | given | PFR_TFLAG_ACTIVE);
            changeq.push(&mut **w, &p);
        }
        spare.push(&mut own, &n);
    }

    if !dummy(flags) {
        // The tables that go in: `addq`'s once on a ruleset and with their root, and the roots
        // that are new.
        let ready = PfrKtableq::new();
        while let Some(p) = addq.pop(&mut own) {
            if !pfr_ktable_attach_ruleset(w, &p) {
                xadd -= 1;
                spare.push(&mut own, &p);
                continue;
            }
            let aux = p.run.get(&**w).aux_root.take();
            if let Some(q) = aux {
                if p.anchor().is_empty() {
                    spare.push(&mut own, &q);
                } else {
                    // The root is there, or came with this request, or is the one made for it.
                    let root = pfr_lookup_table(w, &q.pfrkt_t).or_else(|| {
                        ready
                            .iter(&own)
                            .chain(addq.iter(&own))
                            .find(|r| pfr_table_compare(&q.pfrkt_t, r).is_eq())
                            .and_then(PoolArc::from_ref)
                    });
                    let root = match root {
                        Some(r) => {
                            spare.push(&mut own, &q);
                            r
                        }
                        None => {
                            // The main ruleset is there: `p` is on an anchor.
                            let attached = pfr_ktable_attach_ruleset(w, &q);
                            kassert!(attached);
                            ready.push(&mut own, &q);
                            q
                        }
                    };
                    pfr_set_root(&p, root);
                }
            }
            ready.push(&mut own, &p);
        }
        while let Some(p) = ready.pop(&mut own) {
            pfr_insert_ktable(w, &p);
        }
        pfr_setflags_ktables(w, &changeq);
    }
    drop(pf);
    netlock::unlock();

    // Empty tables on no ruleset: their pool's lock is all it takes.
    spare.clear(&mut own);
    addq.clear(&mut own);
    Ok(xadd)
}

/// A step of `pfr_add_tables`' first loop: the table element `i` asks for, active, and in its
/// `aux_root` a table of its name for the main ruleset. Any fault of the element is `EINVAL`.
fn pfr_new_ktable(
    tbl: &PfrBuf<'_, PfrTable>,
    i: usize,
    tzero: i64,
    flags: i32,
) -> Result<PfrKtableRef, Errno> {
    let mut key = tbl.get(i, flags)?;
    pfr_validate_table(&mut key, PFR_TFLAG_USRMASK, user(flags)).map_err(|_| Errno::EINVAL)?;
    let root = pfr_create_ktable(&pfr_root_key(&key), 0, None, pfr_wait(flags));
    let root = root.ok_or(Errno::ENOMEM)?;
    key.pfrt_flags |= PFR_TFLAG_ACTIVE;
    pfr_create_ktable(&key, tzero, Some(root), pfr_wait(flags)).ok_or(Errno::ENOMEM)
}

/// The key of the main ruleset's table of `tbl`'s name.
fn pfr_root_key(tbl: &PfrTable) -> PfrTable {
    PfrTable {
        pfrt_name: tbl.pfrt_name,
        ..PfrTable::zeroed()
    }
}

/// `kt->pfrkt_root = root`, once, before `kt` is in the tables' tree.
fn pfr_set_root(kt: &PfrKtable, root: PfrKtableRef) {
    if kt.pfrkt_root.set(root).is_err() {
        kpanic(format_args!("pfr_set_root: the table has a root"));
    }
}

/// `pfr_del_tables`: the tables `tbl` names off; how many were active.
pub fn pfr_del_tables(
    w: &mut PfWrite,
    tbl: &PfrBuf<'_, PfrTable>,
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    let mut xdel = 0;
    pfr_change_ktables(w, tbl, size, flags, user(flags), |w, workq, p| {
        let f = p.pfrkt_flags.get();
        if f & PFR_TFLAG_ACTIVE != 0 {
            set_nflags(w, p, f & !PFR_TFLAG_ACTIVE);
            // A table named twice counts once.
            xdel += i32::from(workq.push(&mut **w, p));
        }
    })?;
    Ok(xdel)
}

/// The loop the requests on an array of tables share: each element read and checked, and `each`
/// called with the table it names, if there is one, to queue it; then the queue's new flags,
/// unless `PFR_FLAG_DUMMY`. On an error nothing changed.
fn pfr_change_ktables(
    w: &mut PfWrite,
    tbl: &PfrBuf<'_, PfrTable>,
    size: i32,
    flags: i32,
    no_reserved: bool,
    each: impl FnMut(&mut PfWrite, &PfrKtableq, &PfrKtableRef),
) -> Result<(), Errno> {
    let workq = PfrKtableq::new();
    let read = pfr_collect_ktables(w, tbl, size, flags, no_reserved, &workq, each);
    if read.is_err() {
        workq.clear(&mut **w);
    } else {
        pfr_finish_ktables(w, &workq, flags);
    }
    read
}

/// [`pfr_change_ktables`]' loop alone.
fn pfr_collect_ktables(
    w: &mut PfWrite,
    tbl: &PfrBuf<'_, PfrTable>,
    size: i32,
    flags: i32,
    no_reserved: bool,
    workq: &PfrKtableq,
    mut each: impl FnMut(&mut PfWrite, &PfrKtableq, &PfrKtableRef),
) -> Result<(), Errno> {
    for i in steps(size, flags) {
        let mut key = tbl.get(i, flags)?;
        pfr_validate_table(&mut key, 0, no_reserved)?;
        if let Some(p) = pfr_lookup_table(w, &key) {
            each(w, workq, &p);
        }
    }
    Ok(())
}

/// `pfr_get_tables`: the tables of `filter`'s ruleset into `tbl` when `size` elements hold them
/// all; how many there are.
pub fn pfr_get_tables(
    w: &PfWrite,
    filter: &mut PfrTable,
    tbl: &mut PfrBuf<'_, PfrTable>,
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    pfr_copy_ktables(w, filter, size, flags, "pfr_get_tables", |i, kt| {
        tbl.put(i, &pfr_ktable_image(kt), flags)
    })
}

/// `pfr_get_tstats`: as [`pfr_get_tables`], with each table's counters.
pub fn pfr_get_tstats(
    w: &PfWrite,
    filter: &mut PfrTable,
    tbl: &mut PfrBuf<'_, PfrTstats>,
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    pfr_copy_ktables(w, filter, size, flags, "pfr_get_tstats", |i, kt| {
        tbl.put(i, &pfr_tstats_image(w, kt), flags)
    })
}

/// The body `pfr_get_tables` and `pfr_get_tstats` share: `put(i, table)` for each table.
fn pfr_copy_ktables(
    w: &PfWrite,
    filter: &mut PfrTable,
    size: i32,
    flags: i32,
    who: &str,
    mut put: impl FnMut(usize, &PfrKtable) -> Result<(), Errno>,
) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_ALLRSETS)?;
    pfr_fix_anchor(&mut filter.pfrt_anchor)?;
    let nn = pfr_table_count(w, filter, flags).ok_or(Errno::ENOENT)?;
    if nn > size {
        return Ok(nn);
    }
    let mut n = nn;
    let tables = PFR_KTABLES
        .iter(&**w)
        .filter(|kt| !pfr_skip_table(filter, kt, flags));
    for (i, kt) in tables.enumerate() {
        n -= 1;
        if n >= 0 {
            put(i, kt)?;
        }
    }
    if n != 0 {
        dpfprintf(LOG_ERR, format_args!("{who}: corruption detected ({n})."));
        return Err(Errno::ENOTTY);
    }
    Ok(nn)
}

/// `pfrkt_t` as userland reads it: what the table was made from, with its flags of now.
fn pfr_ktable_image(kt: &PfrKtable) -> PfrTable {
    PfrTable {
        pfrt_flags: kt.pfrkt_flags.get(),
        ..kt.pfrkt_t
    }
}

/// `pfrkt_ts` as userland reads it.
fn pfr_tstats_image(w: &PfWrite, kt: &PfrKtable) -> PfrTstats {
    let run = kt.run.get(&**w);
    let mut ts = PfrTstats::zeroed();
    ts.pfrts_t = pfr_ktable_image(kt);
    for (to, from) in [
        (&mut ts.pfrts_packets, &kt.pfrkt_packets),
        (&mut ts.pfrts_bytes, &kt.pfrkt_bytes),
    ] {
        for (to, from) in to.iter_mut().flatten().zip(from.iter().flatten()) {
            *to = from.load(Ordering::Relaxed);
        }
    }
    ts.pfrts_match = kt.pfrkt_match.get();
    ts.pfrts_nomatch = kt.pfrkt_nomatch.get();
    ts.pfrts_tzero = run.pfrkt_tzero.get();
    ts.pfrts_cnt = kt.pfrkt_cnt.load(Ordering::Relaxed);
    for (to, from) in ts.pfrts_refcnt.iter_mut().zip(&run.pfrkt_refcnt) {
        *to = from.get();
    }
    ts
}

/// `pfr_clr_tstats`: the counters of the tables `tbl` names, and with `PFR_FLAG_ADDRSTOO` of
/// their entries, back to 0; how many elements named a table.
pub fn pfr_clr_tstats(
    w: &mut PfWrite,
    tbl: &PfrBuf<'_, PfrTable>,
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    let tzero = gettime();
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_ADDRSTOO)?;
    let workq = PfrKtableq::new();
    let mut xzero = 0;
    let read = pfr_collect_ktables(w, tbl, size, flags, false, &workq, |w, workq, p| {
        workq.push(&mut **w, p);
        xzero += 1;
    });
    if read.is_ok() && !dummy(flags) {
        while let Some(p) = workq.pop(&mut **w) {
            pfr_clstats_ktable(w, &p, tzero, flags & PFR_FLAG_ADDRSTOO != 0);
        }
    }
    workq.clear(&mut **w);
    read.map(|()| xzero)
}

/// `pfr_set_tflags`: the user's flags of the active tables `tbl` names, `setflag` on and
/// `clrflag` off; how many change and how many go for it, losing `PFR_TFLAG_PERSIST` with
/// nothing else to keep them.
pub fn pfr_set_tflags(
    w: &mut PfWrite,
    tbl: &PfrBuf<'_, PfrTable>,
    size: i32,
    setflag: u32,
    clrflag: u32,
    flags: i32,
) -> Result<(i32, i32), Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    if (setflag | clrflag) & !PFR_TFLAG_USRMASK != 0 || setflag & clrflag != 0 {
        return Err(Errno::EINVAL);
    }
    let (mut xchange, mut xdel) = (0, 0);
    pfr_change_ktables(w, tbl, size, flags, user(flags), |w, workq, p| {
        let f = p.pfrkt_flags.get();
        let nflags = (f | setflag) & !clrflag;
        if f & PFR_TFLAG_ACTIVE == 0 || nflags == f {
            return;
        }
        set_nflags(w, p, nflags);
        if !workq.push(&mut **w, p) {
            return;
        }
        if f & clrflag & PFR_TFLAG_PERSIST != 0 && f & PFR_TFLAG_REFERENCED == 0 {
            xdel += 1;
        } else {
            xchange += 1;
        }
    })?;
    Ok((xchange, xdel))
}

/// `pfr_ina_begin`: a transaction on the tables of `trs`'s ruleset, which is made when there is
/// none; what an earlier one defined is dropped. Its ticket (none with `PFR_FLAG_DUMMY`) and
/// how many definitions went.
pub fn pfr_ina_begin(
    w: &mut PfWrite,
    trs: &PfrTable,
    flags: i32,
) -> Result<(Option<u32>, i32), Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    let rs = pf_find_or_create_ruleset(w, &trs.pfrt_anchor).ok_or(Errno::ENOMEM)?;
    let workq = PfrKtableq::new();
    let xdel = pfr_queue_inactive(w, trs, &workq);
    pfr_finish_ktables(w, &workq, flags);
    if dummy(flags) {
        pf_remove_if_empty_ruleset(w, rs);
        return Ok((None, xdel));
    }
    let rules = rs.ruleset.rules.get(&**w);
    let ticket = rules.tticket.get().wrapping_add(1);
    rules.tticket.set(ticket);
    rules.topen.set(1);
    Ok((Some(ticket), xdel))
}

/// The tables of `trs`'s ruleset that a transaction defined, on `workq` to lose the definition.
fn pfr_queue_inactive(w: &mut PfWrite, trs: &PfrTable, workq: &PfrKtableq) -> i32 {
    pfr_queue_ktables(w, trs, 0, workq, |_, f| {
        (f & PFR_TFLAG_INACTIVE != 0).then_some(f & !PFR_TFLAG_INACTIVE)
    })
}

/// The ruleset of `anchor` when the transaction `ticket` is open on it.
fn pfr_open_ruleset(w: &PfWrite, anchor: &[u8], ticket: u32) -> Option<PfAnchorRef> {
    let rs = pf_find_ruleset(w, anchor)?;
    let rules = rs.ruleset.rules.get(&**w);
    (rules.topen.get() != 0 && rules.tticket.get() == ticket).then_some(rs)
}

/// `rs->topen = 0`, and the ruleset goes when nothing is left in it.
fn pfr_close_ruleset(w: &mut PfWrite, rs: PfAnchorRef) {
    rs.ruleset.rules.get(&**w).topen.set(0);
    pf_remove_if_empty_ruleset(w, rs);
}

/// `pfr_ina_define`: in the transaction `ticket`, the table `tbl` is to be, with
/// `PFR_FLAG_ADDRSTOO` to hold the addresses `addr` and else to keep its own: a shadow table
/// has them until the commit. How many tables are new to the transaction, and how many
/// addresses. `tbl` comes back with its anchor rewritten and `PFR_TFLAG_INACTIVE`.
pub fn pfr_ina_define(
    w: &mut PfWrite,
    tbl: &mut PfrTable,
    addr: &PfrBuf<'_, PfrAddr>,
    size: i32,
    ticket: u32,
    flags: i32,
) -> Result<(i32, i32), Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_ADDRSTOO)?;
    let addrstoo = flags & PFR_FLAG_ADDRSTOO != 0;
    if size != 0 && !addrstoo {
        return Err(Errno::EINVAL);
    }
    pfr_validate_table(tbl, PFR_TFLAG_USRMASK, user(flags))?;
    // The handle keeps the ruleset: the C's anchor cannot go either, its transaction is open.
    let _rs = pfr_open_ruleset(w, &tbl.pfrt_anchor, ticket).ok_or(Errno::EBUSY)?;
    tbl.pfrt_flags |= PFR_TFLAG_INACTIVE;

    let tableq = PfrKtableq::new();
    let (kt, xadd) = match pfr_lookup_table(w, tbl) {
        Some(kt) => {
            let n = i32::from(kt.pfrkt_flags.get() & PFR_TFLAG_INACTIVE == 0);
            (kt, n)
        }
        None => (pfr_define_ktable(w, tbl, &tableq, pfr_wait(flags))?, 1),
    };
    let addrq = PfrKentryq::new();
    let defined = pfr_create_ktable(tbl, 0, None, pfr_wait(flags))
        .ok_or(Errno::ENOMEM)
        .and_then(|shadow| {
            let n = pfr_define_addrs(w, &kt, &shadow, addr, size, &addrq, flags)?;
            Ok((shadow, n))
        });
    match defined {
        Ok((shadow, xaddr)) if !dummy(flags) => {
            // The shadow's tree has the entries.
            addrq.clear(&mut **w);
            if let Some(old) = kt.run.get(&**w).pfrkt_shadow.take() {
                pfr_destroy_ktable(w, &old, true);
            }
            kt.pfrkt_flags
                .set(kt.pfrkt_flags.get() | PFR_TFLAG_INACTIVE);
            while let Some(p) = tableq.pop(&mut **w) {
                pfr_insert_ktable(w, &p);
            }
            let cnt = if addrstoo { xaddr } else { NO_ADDRESSES };
            shadow.pfrkt_cnt.store(cnt, Ordering::Relaxed);
            kt.run.get(&**w).pfrkt_shadow.set(Some(shadow));
            Ok((xadd, xaddr))
        }
        other => {
            // The shadow, if there is one, goes with its handle, and its trees with it.
            pfr_destroy_kentries(w, &addrq);
            while let Some(p) = tableq.pop(&mut **w) {
                pfr_destroy_ktable(w, &p, false);
            }
            other.map(|(_, xaddr)| (xadd, xaddr))
        }
    }
}

/// `pfr_ina_define`'s new table for `tbl`, on `tableq` with the main ruleset's table of its
/// name when it is of an anchor and there is none.
fn pfr_define_ktable(
    w: &mut PfWrite,
    tbl: &PfrTable,
    tableq: &PfrKtableq,
    wait: i32,
) -> Result<PfrKtableRef, Errno> {
    let kt = pfr_create_ktable_attached(w, tbl, 0, wait).ok_or(Errno::ENOMEM)?;
    if !kt.anchor().is_empty() {
        let key = pfr_root_key(tbl);
        let rt = match pfr_lookup_table(w, &key) {
            Some(rt) => rt,
            None => {
                let Some(rt) = pfr_create_ktable_attached(w, &key, 0, wait) else {
                    pfr_destroy_ktable(w, &kt, false);
                    return Err(Errno::ENOMEM);
                };
                tableq.push(&mut **w, &rt);
                rt
            }
        };
        pfr_set_root(&kt, rt);
    }
    tableq.push(&mut **w, &kt);
    Ok(kt)
}

/// `pfr_ina_define`'s loop: an entry of `shadow` for each new address of `addr`, on `addrq`
/// too; how many.
fn pfr_define_addrs(
    w: &mut PfWrite,
    kt: &PfrKtable,
    shadow: &PfrKtable,
    addr: &PfrBuf<'_, PfrAddr>,
    size: i32,
    addrq: &PfrKentryq,
    flags: i32,
) -> Result<i32, Errno> {
    let mut xaddr = 0;
    for i in steps(size, flags) {
        let mut ad = pfr_validate_addr(addr.get(i, flags)?).ok_or(Errno::EINVAL)?;
        if pfr_lookup_addr(shadow, &ad, true).is_some() {
            continue;
        }
        let p = pfr_create_kentry(w, &mut ad).ok_or(Errno::ENOMEM)?;
        if !pfr_route_kentry(shadow, &p) {
            pfr_destroy_kentry(w, p);
            continue;
        }
        addrq.push(&mut **w, &p);
        xaddr += 1;
        if p.weight().is_some() {
            kt.pfrkt_refcntcost.fetch_add(1, Ordering::Relaxed);
        }
        pfr_ktable_winfo_update(kt, &p);
    }
    Ok(xaddr)
}

/// `pfr_ina_rollback`: the transaction `ticket` dropped; how many definitions went. One that is
/// not open is no error.
pub fn pfr_ina_rollback(
    w: &mut PfWrite,
    trs: &PfrTable,
    ticket: u32,
    flags: i32,
) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    let Some(rs) = pfr_open_ruleset(w, &trs.pfrt_anchor, ticket) else {
        return Ok(0);
    };
    let workq = PfrKtableq::new();
    let xdel = pfr_queue_inactive(w, trs, &workq);
    pfr_finish_ktables(w, &workq, flags);
    if !dummy(flags) {
        pfr_close_ruleset(w, rs);
    }
    Ok(xdel)
}

/// `pfr_ina_commit`: what the transaction `ticket` defined, in force; how many tables are new
/// and how many changed.
pub fn pfr_ina_commit(
    w: &mut PfWrite,
    trs: &PfrTable,
    ticket: u32,
    flags: i32,
) -> Result<(i32, i32), Errno> {
    let tzero = gettime();
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    let rs = pfr_open_ruleset(w, &trs.pfrt_anchor, ticket).ok_or(Errno::EBUSY)?;
    let workq = PfrKtableq::new();
    let (mut xadd, mut xchange) = (0, 0);
    for_each_ktable(w, |w, p| {
        let f = p.pfrkt_flags.get();
        if f & PFR_TFLAG_INACTIVE == 0 || pfr_skip_table(trs, p, 0) {
            return;
        }
        workq.push(&mut **w, p);
        if f & PFR_TFLAG_ACTIVE != 0 {
            xchange += 1;
        } else {
            xadd += 1;
        }
    });
    if dummy(flags) {
        workq.clear(&mut **w);
    } else {
        while let Some(p) = workq.pop(&mut **w) {
            pfr_commit_ktable(w, &p, tzero);
        }
        pfr_close_ruleset(w, rs);
    }
    Ok((xadd, xchange))
}

/// `pfr_commit_ktable`: `kt` takes what its shadow has. Without addresses it keeps its own; an
/// active table is brought to the shadow's an entry at a time, so what stays keeps its
/// counters; an inactive one, which has none, takes the shadow's trees whole.
fn pfr_commit_ktable(w: &mut PfWrite, kt: &PfrKtableRef, tzero: i64) {
    let Some(shadow) = kt.run.get(&**w).pfrkt_shadow.take() else {
        kpanic(format_args!("pfr_commit_ktable: inactive without a shadow"));
    };
    let active = kt.pfrkt_flags.get() & PFR_TFLAG_ACTIVE != 0;
    if shadow.pfrkt_cnt.load(Ordering::Relaxed) == NO_ADDRESSES {
        if !active {
            pfr_clstats_ktable(w, kt, tzero, true);
        }
    } else if active {
        pfr_merge_ktable(w, kt, &shadow, tzero);
    } else {
        {
            let (mut kt4, mut kt6) = (kt.pfrkt_ip4.write(), kt.pfrkt_ip6.write());
            let (mut sh4, mut sh6) = (shadow.pfrkt_ip4.write(), shadow.pfrkt_ip6.write());
            core::mem::swap(&mut *kt4, &mut *sh4);
            core::mem::swap(&mut *kt6, &mut *sh6);
        }
        // The table answers no packet and is in no rule's overload while inactive: nothing
        // counts entries beside this.
        let cnt = shadow.pfrkt_cnt.load(Ordering::Relaxed);
        shadow
            .pfrkt_cnt
            .store(kt.pfrkt_cnt.swap(cnt, Ordering::Relaxed), Ordering::Relaxed);
        pfr_clstats_ktable(w, kt, tzero, true);
    }
    let nflags = (shadow.pfrkt_flags.get() & PFR_TFLAG_USRMASK
        | kt.pfrkt_flags.get() & PFR_TFLAG_SETMASK
        | PFR_TFLAG_ACTIVE)
        & !PFR_TFLAG_INACTIVE;
    pfr_destroy_ktable(w, &shadow, false);
    pfr_setflags_ktable(w, kt, nflags);
}

/// [`pfr_commit_ktable`] of an active table: the shadow's new entries move in, the entries it
/// does not have go, and those whose negation differs turn.
fn pfr_merge_ktable(w: &mut PfWrite, kt: &PfrKtable, shadow: &PfrKtable, tzero: i64) {
    let [addrq, addq, changeq, delq, garbageq] = [const { PfrKentryq::new() }; 5];
    pfr_enqueue_addrs(w, shadow, &addrq, false);
    pfr_mark_addrs(w, kt);
    pfr_clean_node_mask(w, shadow, &addrq);
    while let Some(p) = addrq.pop(&mut **w) {
        if let Some(q) = pfr_lookup_kentry(kt, &p, true) {
            if q.is_not() != p.is_not() {
                changeq.push(&mut **w, &q);
            }
            q.set_mark(true);
            garbageq.push(&mut **w, &p);
        } else {
            p.pfrke_tzero.set(tzero);
            addq.push(&mut **w, &p);
        }
    }
    pfr_enqueue_addrs(w, kt, &delq, true);
    pfr_insert_kentries(w, kt, &addq, tzero);
    pfr_remove_kentries(w, kt, &delq);
    pfr_clstats_kentries(w, kt, &changeq, tzero, true);
    pfr_destroy_kentries(w, &garbageq);
}

/// `pfr_validate_table`: a name, a sound anchor (rewritten by [`pfr_fix_anchor`]), not the
/// reserved one when `no_reserved`, and no flag but `allowedflags`. As in the C the reserved
/// name is looked for before the anchor's leading slashes go.
pub fn pfr_validate_table(
    tbl: &mut PfrTable,
    allowedflags: u32,
    no_reserved: bool,
) -> Result<(), Errno> {
    if tbl.pfrt_name[0] == 0 || no_reserved && cstr(&tbl.pfrt_anchor) == PF_RESERVED_ANCHOR {
        return Err(Errno::EINVAL);
    }
    if cstr(&tbl.pfrt_name).len() >= tbl.pfrt_name.len() {
        return Err(Errno::ENAMETOOLONG);
    }
    pfr_fix_anchor(&mut tbl.pfrt_anchor)?;
    if tbl.pfrt_flags & !allowedflags != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `pfr_fix_anchor`: the anchor's leading slashes off, zeros in their place at the end;
/// `ENAMETOOLONG` when it has no NUL.
pub fn pfr_fix_anchor(anchor: &mut [u8; PATH_MAX]) -> Result<(), Errno> {
    if !anchor.contains(&0) {
        return Err(Errno::ENAMETOOLONG);
    }
    let off = anchor.iter().take_while(|&&b| b == b'/').count();
    anchor.copy_within(off.., 0);
    anchor[PATH_MAX - off..].fill(0);
    Ok(())
}

/// `pfr_table_count`: the tables of `filter`'s ruleset, or of all; `None` (the C's -1) when
/// there is no such ruleset.
pub(super) fn pfr_table_count(w: &PfWrite, filter: &PfrTable, flags: i32) -> Option<i32> {
    if flags & PFR_FLAG_ALLRSETS != 0 {
        return Some(PFR_KTABLE_CNT.get());
    }
    let tables = |rs: &PfAnchorRef| rs.ruleset.rules.get(&**w).tables.get();
    if filter.pfrt_anchor[0] == 0 {
        // No main ruleset before `pfattach`: no table either.
        return Some(pf_main_ruleset().map_or(0, tables));
    }
    pf_find_ruleset(w, &filter.pfrt_anchor).as_ref().map(tables)
}

/// `pfr_skip_table`: `kt` is not of `filter`'s ruleset, and that matters.
fn pfr_skip_table(filter: &PfrTable, kt: &PfrKtable, flags: i32) -> bool {
    flags & PFR_FLAG_ALLRSETS == 0 && cstr(&filter.pfrt_anchor) != kt.anchor()
}

/// `pfr_insert_ktable`: `kt` in the tables' tree, which has a reference of its own, and
/// counted on its root.
fn pfr_insert_ktable(w: &mut PfWrite, kt: &PfrKtableRef) {
    PoolArc::park(kt);
    if PFR_KTABLES.insert(&mut **w, kt.as_pin()).is_some() {
        // Its key was looked up under this same `PF_LOCK`.
        kpanic(format_args!("pfr_insert_ktable: the table is there"));
    }
    PFR_KTABLE_CNT.set(PFR_KTABLE_CNT.get() + 1);
    if let Some(root) = kt.pfrkt_root.get() {
        let refs = &root.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_ANCHOR];
        let n = refs.get();
        refs.set(n + 1);
        if n == 0 {
            pfr_setflags_ktable(w, root, root.pfrkt_flags.get() | PFR_TFLAG_REFDANCHOR);
        }
    }
}

/// `pfr_setflags_ktables`: the queue's tables take their `pfrkt_nflags`, but one that went with
/// an earlier one of the queue.
fn pfr_setflags_ktables(w: &mut PfWrite, workq: &PfrKtableq) {
    while let Some(p) = workq.pop(&mut **w) {
        if p.pfrkt_tree.is_linked() {
            let nflags = p.run.get(&**w).pfrkt_nflags.get() as u32;
            pfr_setflags_ktable(w, &p, nflags);
        }
    }
}

/// `pfr_setflags_ktable`: `kt` takes `newf`, less what does not hold: only a table something
/// keeps is active and only an active one has the user's flags. One with nothing left goes,
/// and its count on its root with it; an inactive one loses its entries, one out of its
/// transaction its shadow.
pub(super) fn pfr_setflags_ktable(w: &mut PfWrite, kt: &PfrKtableRef, mut newf: u32) {
    if newf & (PFR_TFLAG_REFERENCED | PFR_TFLAG_REFDANCHOR | PFR_TFLAG_PERSIST) == 0 {
        newf &= !PFR_TFLAG_ACTIVE;
    }
    if newf & PFR_TFLAG_ACTIVE == 0 {
        newf &= !PFR_TFLAG_USRMASK;
    }
    if newf & PFR_TFLAG_SETMASK == 0 {
        // A root that is not in the tree yet (`pfr_add_tables`) has `PFR_TFLAG_REFDANCHOR`.
        PFR_KTABLES.remove(&mut **w, kt);
        if let Some(root) = kt.pfrkt_root.get() {
            let refs = &root.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_ANCHOR];
            let n = refs.get() - 1;
            refs.set(n);
            if n == 0 {
                // One level: a root has no root.
                pfr_setflags_ktable(w, root, root.pfrkt_flags.get() & !PFR_TFLAG_REFDANCHOR);
            }
        }
        pfr_destroy_ktable(w, kt, true);
        PFR_KTABLE_CNT.set(PFR_KTABLE_CNT.get() - 1);
        // The tree's reference; the caller has its own.
        drop(PoolArc::drop_parked(&**kt));
        return;
    }
    if newf & PFR_TFLAG_ACTIVE == 0 && kt.pfrkt_cnt.load(Ordering::Relaxed) != 0 {
        let addrq = PfrKentryq::new();
        pfr_enqueue_addrs(w, kt, &addrq, false);
        pfr_remove_kentries(w, kt, &addrq);
    }
    if newf & PFR_TFLAG_INACTIVE == 0
        && let Some(shadow) = kt.run.get(&**w).pfrkt_shadow.take()
    {
        pfr_destroy_ktable(w, &shadow, true);
    }
    kt.pfrkt_flags.set(newf);
}

/// `pfr_clstats_ktable`: the counters of `kt`, and with `recurse` of its entries, back to 0
/// from `tzero` on.
fn pfr_clstats_ktable(w: &mut PfWrite, kt: &PfrKtable, tzero: i64, recurse: bool) {
    if recurse {
        let addrq = PfrKentryq::new();
        pfr_enqueue_addrs(w, kt, &addrq, false);
        pfr_clstats_kentries(w, kt, &addrq, tzero, false);
    }
    for c in kt.pfrkt_packets.iter().chain(&kt.pfrkt_bytes).flatten() {
        c.store(0, Ordering::Relaxed);
    }
    kt.pfrkt_match.set(0);
    kt.pfrkt_nomatch.set(0);
    kt.run.get(&**w).pfrkt_tzero.set(tzero);
}

/// `pfr_lookup_table`: the table of `tbl`'s name and anchor.
pub fn pfr_lookup_table(w: &PfWrite, tbl: &PfrTable) -> Option<PfrKtableRef> {
    PoolArc::from_ref(PFR_KTABLES.find_by(&**w, |kt| pfr_table_compare(tbl, kt))?)
}

/// `pfr_attach_table`: the table `name` of the ruleset `rs`, made when there is none, with one
/// more rule on it; `None` without memory. Every handle this answers goes back through
/// [`pfr_detach_table`].
pub fn pfr_attach_table(
    w: &mut PfWrite,
    rs: &PfAnchorRef,
    name: &[u8],
    wait: i32,
) -> Option<PfrKtableRef> {
    let mut tbl = PfrTable::zeroed();
    let name = cstr(name);
    let n = name.len().min(tbl.pfrt_name.len() - 1);
    tbl.pfrt_name[..n].copy_from_slice(&name[..n]);
    // Of an anchor's ruleset its path, which has its NUL; of the main one, whose path is
    // empty, nothing.
    tbl.pfrt_anchor = rs.path;

    let kt = match pfr_lookup_table(w, &tbl) {
        Some(kt) => kt,
        None => {
            // Holds `rs` on its trees while a table that may fail comes and goes.
            hold_ruleset(w, rs, 1);
            let kt = pfr_make_attached(w, &tbl, wait);
            hold_ruleset(w, rs, -1);
            kt?
        }
    };
    let refs = &kt.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_RULE];
    let n = refs.get();
    refs.set(n + 1);
    if n == 0 {
        pfr_setflags_ktable(w, &kt, kt.pfrkt_flags.get() | PFR_TFLAG_REFERENCED);
    }
    Some(kt)
}

/// `rs->tables += n`.
fn hold_ruleset(w: &PfWrite, rs: &PfAnchorRef, n: i32) {
    let tables = &rs.ruleset.rules.get(&**w).tables;
    tables.set(tables.get() + n);
}

/// [`pfr_attach_table`]'s new table, in the tree, its root there too when it is of an anchor.
fn pfr_make_attached(w: &mut PfWrite, tbl: &PfrTable, wait: i32) -> Option<PfrKtableRef> {
    let kt = pfr_create_ktable_attached(w, tbl, gettime(), wait)?;
    if !kt.anchor().is_empty() {
        let key = pfr_root_key(tbl);
        let rt = match pfr_lookup_table(w, &key) {
            Some(rt) => rt,
            None => {
                let Some(rt) = pfr_create_ktable_attached(w, &key, 0, wait) else {
                    pfr_destroy_ktable(w, &kt, false);
                    return None;
                };
                pfr_insert_ktable(w, &rt);
                rt
            }
        };
        pfr_set_root(&kt, rt);
    }
    pfr_insert_ktable(w, &kt);
    Some(kt)
}

/// `pfr_detach_table`: one rule less on `kt`, whose handle the caller then drops.
pub fn pfr_detach_table(w: &mut PfWrite, kt: &PfrKtableRef) {
    let refs = &kt.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_RULE];
    let n = refs.get();
    if n <= 0 {
        dpfprintf(
            LOG_NOTICE,
            format_args!("pfr_detach_table: refcount = {n}."),
        );
        return;
    }
    refs.set(n - 1);
    if n == 1 {
        pfr_setflags_ktable(w, kt, kt.pfrkt_flags.get() & !PFR_TFLAG_REFERENCED);
    }
}
/* </CODE> */

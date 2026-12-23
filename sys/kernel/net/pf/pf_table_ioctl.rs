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
//! The requests of `pf(4)` on its address tables (`DIOCR*`, `pfctl -t`): their addresses,
//! tables and their flags, their transactions, and the tables rules name, for the kernel's pf.
//!
//! Upstream: sys/net/pf_table.c @ 3ce1f3f79392
//! LZ: sys/net/pf_table.rs@e8249449d905
//!
//! The entries, the trees and the packet path are `pf_table.rs`'s. Every function here runs
//! with `NET_LOCK` and `PF_LOCK` held by its caller, but the two that make what they need
//! before any lock and take both themselves ([`pfr_add_tables`], [`pfr_add_addrs`]).
//!
//! ## Deviations
//! - The weight in the feedback of an address with a cost is the entry's; the C puts the weight
//!   of the last address of the request in every such entry first, and shows a word past the
//!   end of an entry without one, 0 here (`docs/OPENBSD_BUGS.md` 501; decision 60, item 6).
//! - `pfr_add_addrs` counts the interface of an entry (`PFI_KIF_REF_ROUTE`) only when the entry
//!   goes in, and under `PF_LOCK`; the C counts each and gives those of the others back after
//!   the unlock, when it also reads entries another request may have freed
//!   (`docs/OPENBSD_BUGS.md` 502).
//! - Its feedback stays the C's in what pfctl shows: last address first, over one record whose
//!   negation and interface stay from one element to the next (kept: decision 5b-D4,
//!   `docs/OPENBSD_BUGS.md` 507).
//! - The four bytes the compiler leaves in `struct pfr_astats` are 0; the C copies out its
//!   stack's (`docs/OPENBSD_BUGS.md` 503).
//! - `pfr_set_addrs` sums its counts in 64 bits, and with a negative count and addresses to
//!   report it is `EFAULT` where the C writes before the array (`docs/OPENBSD_BUGS.md` 508).
//! - A table that a request queued and that went with another of the same request (the main
//!   ruleset's table, left by the last anchored one that named it) is passed over: the C
//!   reads and writes it after its `pool_put` (`docs/OPENBSD_BUGS.md` 511).
//! - Whether a table is the root of an anchored one (`PFR_TFLAG_REFDANCHOR`) is read when a
//!   request's new flags are written, not when they are worked out: the C writes back what an
//!   earlier table of the same request has changed since. There a root keeps the flag of its
//!   last anchored table, gone just before it, and stays though the request counted it as
//!   deleted (`docs/OPENBSD_BUGS.md` 511, decision 71); and one made active by the request that
//!   makes its first anchored table loses the flag, goes before that table and is used after
//!   its `pool_put` (552, decision 71).
//! - A table given twice to `pfr_clr_tstats` is cleared once and counted twice: the C makes its
//!   work list a ring and never leaves it (`docs/OPENBSD_BUGS.md` 509).
//! - A replace or a commit that changes the negation of some addresses turns those entries and
//!   no other. In a table that has or had an entry of a cost the C's `pfr_remove_kentries` first
//!   puts every entry on the link the queue of changes still uses: the walk then turns the last
//!   address found changed and every entry before it in the trees, changed or not, and none of
//!   the changed ones after it (`docs/OPENBSD_BUGS.md` 514, pending the user's word: pfctl shows
//!   the difference).
//! - Kept as in the C: `pfr_set_addrs` and `pfr_ina_define` count a cost entry they make, and
//!   its insertion counts it again (`docs/OPENBSD_BUGS.md` 505); the reserved anchor with a
//!   slash before it passes `pfr_validate_table` (513).
//! - The entries of an inactive table that a commit replaces are freed: the C frees the trees
//!   alone and leaks them (`docs/OPENBSD_BUGS.md` 551).
//! - `pfr_get_tstats` has no clearing half: the C refuses `PFR_FLAG_CLSTATS` ("disabled") a few
//!   lines above the code that reads it.
//! - A buffer and flags that disagree (a kernel one with `PFR_FLAG_USERIOCTL`, a user one
//!   without) are `EFAULT`, and so is an element past a kernel buffer's end or past the end of
//!   the address space: the C copies there.
//! - A process's array is copied in before the locks and out after them, in `ioctl_state.rs`,
//!   which says what of it can be seen.
//!
//! ## Redesign
//! - `pfrio_buffer`, copied by `copyin(9)` or `bcopy(9)` as `PFR_FLAG_USERIOCTL` says, is a
//!   [`PfrBuf`] in the two requests that take the locks themselves, a user address or a kernel
//!   slice, read and written an element at a time; every other one runs with the locks held and
//!   has a [`PfrArray`], the kernel's, so that no page fault of a process's memory falls
//!   inside them.
//! - The `int *` results are what each function returns; on an error the caller's stay as they
//!   were, as in the C.
//! - `pfr_add_tables` makes its tables before the locks. Their queues are bound to a lock of
//!   the request's own, which no one else can wait for; the root made beside each table waits
//!   in `aux_root`, not in `pfrkt_root`, which is set once, for good.
//! - `pfr_commit_ktable` swaps the trees of a table and its shadow inside their four locks.

use core::sync::atomic::{AtomicU64, Ordering};

use hal::mem::pool::PoolArc;
use hal::sync::netlock;
use hal::sync::rwlock::{RawRwlock, WriteWitness};
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslimits::PATH_MAX;
#[allow(
    clippy::wildcard_imports,
    reason = "pfvar.h's constants and structures, named as the C names them"
)]
use sysdefs::net::pfvar::*;

use crate::assert::{kassert, kpanic};
use crate::base::log::{LOG_ERR, LOG_NOTICE};
use crate::net::if_var::AtomicCell;
use crate::net::pf::pf_ruleset::{
    dpfprintf, pf_find_or_create_ruleset, pf_find_ruleset, pf_main_ruleset,
    pf_remove_if_empty_ruleset,
};
use crate::net::pf::pf_table::{
    PfrKentry, PfrKentryIoq, PfrKentryq, PfrQueue, pfr_clean_node_mask, pfr_clstats_kentries,
    pfr_copyout_addr, pfr_create_kentry, pfr_create_kentry_unlocked, pfr_create_ktable,
    pfr_create_ktable_attached, pfr_destroy_kentries, pfr_destroy_kentry, pfr_destroy_ktable,
    pfr_enqueue_addrs, pfr_insert_kentries, pfr_kentry_kif_ref, pfr_ktable_attach_ruleset,
    pfr_ktable_winfo_update, pfr_lookup_addr, pfr_lookup_kentry, pfr_mark_addrs,
    pfr_remove_kentries, pfr_route_kentry, pfr_validate_addr, pfr_wait, pfr_yield,
};
use crate::net::pf::pfvar::{
    PFR_KTABLES, PfAnchorRef, PfrKtable, PfrKtableRef, PfrKtableWorkq, cstr, pf_addrcpy,
    pfr_table_compare,
};
use crate::net::pf::pfvar_priv::{PfWrite, pf_lock};
use crate::time::tc::gettime;

/// `NO_ADDRESSES`: a shadow's `pfrkt_cnt` when its definition came without addresses.
const NO_ADDRESSES: i32 = -1;

/// The array (`pfrio_buffer`) of the two requests that take the locks themselves and copy with
/// none held: what `COPYIN` and `COPYOUT` choose by `PFR_FLAG_USERIOCTL`.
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

/// The array of a request that runs with the locks held: the kernel's own, a slice
/// (`pfi_table_update`) or a process's copied in (`pf_ioctl::Staged`). It names no address of a
/// process.
pub(crate) trait PfrArray<T> {
    /// The element `i`, if the array has it.
    fn get(&self, i: usize) -> Option<T>;
    /// `x` in the element `i`; whether the array has it.
    fn set(&mut self, i: usize, x: &T) -> bool;
}

impl<T: AbiPod> PfrArray<T> for [T] {
    fn get(&self, i: usize) -> Option<T> {
        <[T]>::get(self, i).copied()
    }

    fn set(&mut self, i: usize, x: &T) -> bool {
        self.get_mut(i).map(|to| *to = *x).is_some()
    }
}

/// `COPYIN(v + i, ..)` with the locks held: an array ends where the caller's could be read no
/// further.
fn at<T>(v: &(impl PfrArray<T> + ?Sized), i: usize) -> Result<T, Errno> {
    PfrArray::get(v, i).ok_or(Errno::EFAULT)
}

/// `COPYOUT(.., v + i)` with the locks held.
fn put<T>(v: &mut (impl PfrArray<T> + ?Sized), i: usize, x: &T) -> Result<(), Errno> {
    if v.set(i, x) {
        Ok(())
    } else {
        Err(Errno::EFAULT)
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

/// `flags & PFR_FLAG_FEEDBACK`: the array comes back saying what became of each element.
#[inline]
fn feedback(flags: i32) -> bool {
    flags & PFR_FLAG_FEEDBACK != 0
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

/// The table `tbl` names, active: `ESRCH` when there is none; with `change`, `EPERM` for one
/// that is `PFR_TFLAG_CONST`.
fn pfr_active_table(w: &PfWrite, tbl: &PfrTable, change: bool) -> Result<PfrKtableRef, Errno> {
    let kt = pfr_lookup_table(w, tbl)
        .filter(|kt| kt.pfrkt_flags.get() & PFR_TFLAG_ACTIVE != 0)
        .ok_or(Errno::ESRCH)?;
    if change && kt.pfrkt_flags.get() & PFR_TFLAG_CONST != 0 {
        return Err(Errno::EPERM);
    }
    Ok(kt)
}

/// `pfr_create_ktable(&pfr_nulltable, 0, 0, ..)`: the table of no name a request keeps its new
/// entries in, to find an address given twice.
fn pfr_scratch_ktable(flags: i32) -> Result<PfrKtableRef, Errno> {
    /// `pfr_nulltable`.
    static NULLTABLE: PfrTable = PfrTable::zeroed();
    pfr_create_ktable(&NULLTABLE, 0, None, pfr_wait(flags)).ok_or(Errno::ENOMEM)
}

/// `pfr_clr_addrs`: every address of `tbl` out; how many.
pub(crate) fn pfr_clr_addrs(w: &mut PfWrite, tbl: &mut PfrTable, flags: i32) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY)?;
    pfr_validate_table(tbl, 0, user(flags))?;
    let kt = pfr_active_table(w, tbl, true)?;
    let workq = PfrKentryq::new();
    let xdel = pfr_enqueue_addrs(w, &kt, &workq, false);
    if dummy(flags) {
        workq.clear(&mut **w);
        return Ok(xdel);
    }
    pfr_remove_kentries(w, &kt, &workq);
    let left = kt.pfrkt_cnt.load(Ordering::Relaxed);
    if left != 0 {
        dpfprintf(
            LOG_NOTICE,
            format_args!("pfr_clr_addrs: corruption detected ({left})."),
        );
        kt.pfrkt_cnt.store(0, Ordering::Relaxed);
    }
    Ok(xdel)
}

/// `pfr_fill_feedback`: what became of the new entry `ke`, over the record `ad` of the one
/// before: as in the C the interface's name and the negation stay when `ke` has none, and an
/// IPv4 address replaces four bytes.
fn pfr_fill_feedback(ke: &PfrKentry, ad: &mut PfrAddr) {
    ad.pfra_type = ke.pfrke_type();
    if let Some(r) = ke.route() {
        let name = cstr(&r.pfrke_rifname);
        if !name.is_empty() {
            // The name is 15 bytes at most: its NUL fits.
            ad.pfra_ifname[..name.len()].copy_from_slice(name);
            ad.pfra_ifname[name.len()] = 0;
        }
    }
    pf_addrcpy(&mut ad.pfra_u, &ke.pfrke_sa.addr(), ke.pfrke_af);
    ad.pfra_weight = ke.weight().unwrap_or(0);
    ad.pfra_af = ke.pfrke_af;
    ad.pfra_net = ke.pfrke_net;
    if ke.is_not() {
        ad.pfra_not = 1;
    }
    ad.pfra_fback = ke.pfrke_fb.get();
}

/// `pfr_add_addrs`: the addresses `addr` into `tbl`; how many it did not have. With
/// `PFR_FLAG_FEEDBACK` the array comes back as [`pfr_fill_feedback`] leaves it, last address
/// first. It takes `NET_LOCK` and `PF_LOCK` once every entry is made, and gives them back
/// before the feedback.
pub fn pfr_add_addrs(
    tbl: &mut PfrTable,
    addr: &mut PfrBuf<'_, PfrAddr>,
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    let tzero = gettime();
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_FEEDBACK)?;
    pfr_validate_table(tbl, 0, user(flags))?;
    let tmpkt = pfr_scratch_ktable(flags)?;
    // The new entries are this request's alone: the lock of their queue has no other user.
    let lock = RawRwlock::new("pfrioq");
    let mut own = lock.write();
    let ioq = PfrQueue::<PfrKentryIoq>::new();

    let mut ad = PfrAddr::default();
    let done = pfr_make_kentries(addr, size, flags, &mut own, &ioq, &mut ad)
        .and_then(|()| pfr_add_kentries(tbl, &tmpkt, &own, &ioq, tzero, flags))
        .and_then(|xadd| {
            if feedback(flags) {
                pfr_add_feedback(addr, flags, &mut own, &ioq, ad)?;
            }
            Ok(xadd)
        });
    // What did not go into the table: on no list but this one, and naming no interface.
    while let Some(ke) = ioq.pop(&mut own) {
        pfr_yield(user(flags));
        drop(ke);
    }
    if done.is_err() && feedback(flags) {
        pfr_reset_feedback(addr, size, flags);
    }
    done
}

/// `pfr_add_addrs` before the locks: an entry for each address, on `ioq`; the last address read
/// is left in `last`.
fn pfr_make_kentries(
    addr: &PfrBuf<'_, PfrAddr>,
    size: i32,
    flags: i32,
    own: &mut WriteWitness<'_>,
    ioq: &PfrQueue<PfrKentryIoq>,
    last: &mut PfrAddr,
) -> Result<(), Errno> {
    for i in steps(size, flags) {
        let mut ad = pfr_validate_addr(addr.get(i, flags)?).ok_or(Errno::EINVAL)?;
        let ke = pfr_create_kentry_unlocked(&mut ad, flags).ok_or(Errno::ENOMEM)?;
        ioq.push(own, &ke);
        *last = *ad;
    }
    Ok(())
}

/// `pfr_add_addrs` with the locks, which it takes: the entries of `ioq` that `tbl` lacks go in,
/// `pfrke_fb` says which did; how many. `tmpkt` finds those given twice.
fn pfr_add_kentries(
    tbl: &PfrTable,
    tmpkt: &PfrKtable,
    own: &WriteWitness<'_>,
    ioq: &PfrQueue<PfrKentryIoq>,
    tzero: i64,
    flags: i32,
) -> Result<i32, Errno> {
    netlock::lock();
    let mut pf = pf_lock();
    let r = pfr_active_table(&pf, tbl, true).map(|kt| {
        let w = &mut pf;
        let workq = PfrKentryq::new();
        let mut xadd = 0;
        for ke in ioq.iter(own) {
            let p = pfr_lookup_kentry(&kt, ke, true);
            let twice = pfr_lookup_kentry(tmpkt, ke, true).is_some();
            let new = p.is_none() && !twice;
            ke.pfrke_fb.set(match p {
                _ if twice => PFR_FB_DUPLICATE,
                None => PFR_FB_ADDED,
                Some(p) if p.is_not() != ke.is_not() => PFR_FB_CONFLICT,
                Some(p) => {
                    if !dummy(flags) {
                        p.set_named();
                    }
                    PFR_FB_NONE
                }
            });
            if !new {
                continue;
            }
            // `ioq` has only counted entries.
            let routed = PoolArc::from_ref(ke).filter(|ke| pfr_route_kentry(tmpkt, ke));
            let Some(ke) = routed else {
                ke.pfrke_fb.set(PFR_FB_NONE);
                continue;
            };
            if !dummy(flags) {
                pfr_kentry_kif_ref(w, &ke);
            }
            workq.push(&mut **w, &ke);
            xadd += 1;
        }
        pfr_clean_node_mask(w, tmpkt, &workq);
        if dummy(flags) {
            workq.clear(&mut **w);
        } else {
            pfr_insert_kentries(w, &kt, &workq, tzero);
        }
        xadd
    });
    drop(pf);
    netlock::unlock();
    r
}

/// `pfr_add_addrs` after the locks: the entries of `ioq` back to the array.
fn pfr_add_feedback(
    addr: &mut PfrBuf<'_, PfrAddr>,
    flags: i32,
    own: &mut WriteWitness<'_>,
    ioq: &PfrQueue<PfrKentryIoq>,
    mut ad: PfrAddr,
) -> Result<(), Errno> {
    let mut i = 0;
    while let Some(ke) = ioq.pop(own) {
        pfr_yield(user(flags));
        pfr_fill_feedback(&ke, &mut ad);
        addr.put(i, &ad, flags)?;
        i += 1;
    }
    Ok(())
}

/// `pfr_del_addrs`: the addresses `addr` out of `tbl`; how many it had.
pub(crate) fn pfr_del_addrs(
    w: &mut PfWrite,
    tbl: &mut PfrTable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_FEEDBACK)?;
    pfr_validate_table(tbl, 0, user(flags))?;
    let kt = pfr_active_table(w, tbl, true)?;
    // The marks off: all of the table's for many addresses (O(N)), those of the addresses
    // alone for few (O(n log N)). `lg` is one more than the bits of the count.
    let cnt = kt.pfrkt_cnt.load(Ordering::Relaxed);
    let lg = 1 + if cnt > 0 { cnt.ilog2() as i32 + 1 } else { 0 };
    if size > cnt / lg {
        pfr_mark_addrs(w, &kt);
    } else {
        for i in steps(size, flags) {
            let ad = pfr_validate_addr(at(addr, i)?).ok_or(Errno::EINVAL)?;
            if let Some(p) = pfr_lookup_addr(&kt, &ad, true) {
                p.set_mark(false);
            }
        }
    }
    let workq = PfrKentryq::new();
    let r = pfr_del_step(w, &kt, addr, size, &workq, flags);
    if r.is_ok() && !dummy(flags) {
        pfr_remove_kentries(w, &kt, &workq);
    }
    workq.clear(&mut **w);
    if r.is_err() && feedback(flags) {
        clear_feedback(addr, size);
    }
    r
}

/// `pfr_del_addrs`' second loop: the entries to go, marked, on `workq`.
fn pfr_del_step(
    w: &mut PfWrite,
    kt: &PfrKtable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    workq: &PfrKentryq,
    flags: i32,
) -> Result<i32, Errno> {
    let mut xdel = 0;
    for i in steps(size, flags) {
        let ad = pfr_validate_addr(at(addr, i)?).ok_or(Errno::EINVAL)?;
        let p = pfr_lookup_addr(kt, &ad, true);
        let fb = match &p {
            None => PFR_FB_NONE,
            Some(p) if u8::from(p.is_not()) != ad.pfra_not => PFR_FB_CONFLICT,
            Some(p) if p.is_marked() => PFR_FB_DUPLICATE,
            Some(_) => PFR_FB_DELETED,
        };
        if let Some(p) = p.filter(|_| fb == PFR_FB_DELETED) {
            p.set_mark(true);
            workq.push(&mut **w, &p);
            xdel += 1;
        }
        if feedback(flags) {
            put(addr, i, &ad.with_fback(fb))?;
        }
    }
    Ok(xdel)
}

/// What [`pfr_set_addrs`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PfrSetAddrs {
    /// `*nadd`.
    pub nadd: i32,
    /// `*ndel`.
    pub ndel: i32,
    /// `*nchange`.
    pub nchange: i32,
}

/// `pfr_set_addrs`: `tbl` holds the addresses `addr` and no others. With `PFR_FLAG_FEEDBACK`
/// and a `size2` that is not 0, the addresses that go follow the array's own, for which it is
/// to have `size2` elements: when they do not fit nothing changes, `size2` says how many do,
/// and the answer is `Ok(None)` (the C returns 0 and leaves its counts).
pub(crate) fn pfr_set_addrs(
    w: &mut PfWrite,
    tbl: &mut PfrTable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    size2: &mut i32,
    flags: i32,
    ignore_pfrt_flags: u32,
) -> Result<Option<PfrSetAddrs>, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_FEEDBACK)?;
    pfr_validate_table(tbl, ignore_pfrt_flags, user(flags))?;
    pfr_set_table_addrs(w, tbl, addr, size, size2, flags)
}

/// [`pfr_set_addrs`] of a table whose description `tbl` is in form already: a request's that
/// [`pfr_validate_table`] took, or the one a table was made from, lent.
pub(super) fn pfr_set_table_addrs(
    w: &mut PfWrite,
    tbl: &PfrTable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    size2: &mut i32,
    flags: i32,
) -> Result<Option<PfrSetAddrs>, Errno> {
    let tzero = gettime();
    let kt = pfr_active_table(w, tbl, true)?;
    let tmpkt = pfr_scratch_ktable(flags)?;
    pfr_mark_addrs(w, &kt);

    let q = PfrSetq::default();
    let mut r = pfr_set_step(w, &kt, &tmpkt, addr, size, &q, flags).map(Some);
    if let Ok(Some(n)) = &mut r {
        n.ndel = pfr_enqueue_addrs(w, &kt, &q.delq, true);
        let all = i64::from(size) + i64::from(n.ndel);
        if feedback(flags) {
            let all = i32::try_from(all).unwrap_or(i32::MAX);
            if *size2 != 0 && *size2 < all {
                r = Ok(None);
            } else if *size2 != 0
                && let Err(e) = pfr_set_feedback(w, addr, size, &q.delq)
            {
                r = Err(e);
            }
            if r.is_ok() {
                *size2 = all;
            }
        }
    }

    pfr_clean_node_mask(w, &tmpkt, &q.addq);
    let set = matches!(r, Ok(Some(_)));
    if set && !dummy(flags) {
        pfr_insert_kentries(w, &kt, &q.addq, tzero);
        pfr_remove_kentries(w, &kt, &q.delq);
        pfr_clstats_kentries(w, &kt, &q.changeq, tzero, true);
    } else {
        pfr_destroy_kentries(w, &q.addq);
        q.delq.clear(&mut **w);
        q.changeq.clear(&mut **w);
    }
    if !set && feedback(flags) {
        clear_feedback(addr, size);
    }
    r
}

/// `pfr_set_addrs`' queues.
#[derive(Default)]
struct PfrSetq {
    addq: PfrKentryq,
    delq: PfrKentryq,
    changeq: PfrKentryq,
}

/// `pfr_set_addrs`' loop: every address given marked in `kt` or, new, an entry in `tmpkt`.
fn pfr_set_step(
    w: &mut PfWrite,
    kt: &PfrKtable,
    tmpkt: &PfrKtable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    q: &PfrSetq,
    flags: i32,
) -> Result<PfrSetAddrs, Errno> {
    let mut n = PfrSetAddrs {
        nadd: 0,
        ndel: 0,
        nchange: 0,
    };
    for i in steps(size, flags) {
        let mut ad = pfr_validate_addr(at(addr, i)?).ok_or(Errno::EINVAL)?;
        let fb = match pfr_lookup_addr(kt, &ad, true) {
            Some(p) if p.is_marked() => PFR_FB_DUPLICATE,
            Some(p) => {
                p.set_mark(true);
                if !dummy(flags) {
                    p.set_named();
                }
                if u8::from(p.is_not()) == ad.pfra_not {
                    PFR_FB_NONE
                } else {
                    q.changeq.push(&mut **w, &p);
                    n.nchange += 1;
                    PFR_FB_CHANGED
                }
            }
            None if pfr_lookup_addr(tmpkt, &ad, true).is_some() => PFR_FB_DUPLICATE,
            None => {
                let p = pfr_create_kentry(w, &mut ad).ok_or(Errno::ENOMEM)?;
                if pfr_route_kentry(tmpkt, &p) {
                    q.addq.push(&mut **w, &p);
                    n.nadd += 1;
                    // As the C, which counts it again when it goes in
                    // (docs/OPENBSD_BUGS.md 505).
                    if p.weight().is_some() {
                        kt.pfrkt_refcntcost.fetch_add(1, Ordering::Relaxed);
                    }
                    pfr_ktable_winfo_update(kt, &p);
                    PFR_FB_ADDED
                } else {
                    pfr_destroy_kentry(w, p);
                    PFR_FB_NONE
                }
            }
        };
        if feedback(flags) {
            put(addr, i, &ad.with_fback(fb))?;
        }
    }
    Ok(n)
}

/// `pfr_set_addrs`' deleted entries, after the `size` elements the request gave.
fn pfr_set_feedback(
    w: &PfWrite,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    delq: &PfrKentryq,
) -> Result<(), Errno> {
    for (i, p) in delq.iter(&**w).enumerate() {
        let mut ad = pfr_copyout_addr(w, Some(p));
        ad.pfra_fback = PFR_FB_DELETED;
        // A negative count has no element before the array.
        let at = usize::try_from(size).ok().and_then(|n| n.checked_add(i));
        put(addr, at.ok_or(Errno::EFAULT)?, &ad)?;
    }
    Ok(())
}

/// `pfr_tst_addrs`: whether `tbl` holds each address of `addr`, as a packet's would be; how
/// many it does. With `PFR_FLAG_REPLACE` each becomes the entry that answered.
pub(crate) fn pfr_tst_addrs(
    w: &PfWrite,
    tbl: &mut PfrTable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_REPLACE)?;
    pfr_validate_table(tbl, 0, false)?;
    let kt = pfr_active_table(w, tbl, false)?;
    let mut xmatch = 0;
    for i in steps(size, flags) {
        let ad = pfr_validate_addr(at(addr, i)?).ok_or(Errno::EINVAL)?;
        if ad.is_network() {
            return Err(Errno::EINVAL);
        }
        let p = pfr_lookup_addr(&kt, &ad, false);
        let fb = match &p {
            None => PFR_FB_NONE,
            Some(p) if p.is_not() => PFR_FB_NOTMATCH,
            Some(_) => PFR_FB_MATCH,
        };
        xmatch += i32::from(fb == PFR_FB_MATCH);
        let mut out = ad.with_fback(fb);
        if flags & PFR_FLAG_REPLACE != 0 {
            out = pfr_copyout_addr(w, p.as_deref());
            out.pfra_fback = fb;
        }
        put(addr, i, &out)?;
    }
    Ok(xmatch)
}

/// `pfr_get_addrs`: the addresses of `tbl` to `addr` when `size` elements hold them all; how
/// many there are.
pub(crate) fn pfr_get_addrs(
    w: &PfWrite,
    tbl: &mut PfrTable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    accept_flags(flags, 0)?;
    pfr_validate_table(tbl, 0, false)?;
    let kt = pfr_active_table(w, tbl, false)?;
    let image = |ke: &PfrKentry| pfr_copyout_addr(w, Some(ke));
    pfr_copy_kentries(&kt, size, "pfr_get_addrs", image, |i, ad| put(addr, i, ad))
}

/// `pfr_get_astats`: as [`pfr_get_addrs`], with each address's counters; with
/// `PFR_FLAG_CLSTATS` they start again. As the C it takes any flag.
pub(crate) fn pfr_get_astats(
    w: &mut PfWrite,
    tbl: &mut PfrTable,
    addr: &mut (impl PfrArray<PfrAstats> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    let tzero = gettime();
    pfr_validate_table(tbl, 0, false)?;
    let kt = pfr_active_table(w, tbl, false)?;
    let cnt = kt.pfrkt_cnt.load(Ordering::Relaxed);
    let pf = &*w;
    let image = |ke: &PfrKentry| pfr_astats_image(pf, ke);
    let r = pfr_copy_kentries(&kt, size, "pfr_get_astats", image, |i, st| put(addr, i, st));
    // After the walk, a miscounted one too; not when a copy failed or there was no room.
    let walked = cnt <= size && !matches!(r, Err(Errno::EFAULT));
    if walked && flags & PFR_FLAG_CLSTATS != 0 {
        let workq = PfrKentryq::new();
        pfr_enqueue_addrs(w, &kt, &workq, false);
        pfr_clstats_kentries(w, &kt, &workq, tzero, false);
    }
    r
}

/// `PFRW_GET_ASTATS`: the entry and its counters as userland sees them; `PFR_FB_NOCOUNT` when
/// it has none.
fn pfr_astats_image(w: &PfWrite, ke: &PfrKentry) -> PfrAstats {
    let mut st = PfrAstats {
        pfras_a: pfr_copyout_addr(w, Some(ke)),
        ..PfrAstats::default()
    };
    if let Some(c) = ke.counters() {
        copy_counts(&mut st.pfras_packets, &c.pfrkc_packets);
        copy_counts(&mut st.pfras_bytes, &c.pfrkc_bytes);
    } else {
        st.pfras_a.pfra_fback = PFR_FB_NOCOUNT;
    }
    st.pfras_tzero = ke.pfrke_tzero.get();
    st
}

/// A `bcopy` of a table's or an entry's counters.
fn copy_counts<const N: usize>(
    to: &mut [[u64; N]; PFR_DIR_MAX],
    from: &[[AtomicU64; N]; PFR_DIR_MAX],
) {
    for (to, from) in to.iter_mut().flatten().zip(from.iter().flatten()) {
        *to = from.load(Ordering::Relaxed);
    }
}

/// The body `pfr_get_addrs` and `pfr_get_astats` share: `put(i, image(entry))` for each entry
/// of `kt` when `size` elements hold them; how many. The entry's image is made inside its
/// tree's lock and copied out after it.
fn pfr_copy_kentries<T>(
    kt: &PfrKtable,
    size: i32,
    who: &str,
    image: impl Fn(&PfrKentry) -> T,
    mut put: impl FnMut(usize, &T) -> Result<(), Errno>,
) -> Result<i32, Errno> {
    let cnt = kt.pfrkt_cnt.load(Ordering::Relaxed);
    if cnt > size {
        return Ok(cnt);
    }
    let mut free = cnt;
    let mut i = 0;
    for tree in [&kt.pfrkt_ip4, &kt.pfrkt_ip6] {
        let mut at = tree.read().first();
        while let Some(leaf) = at {
            let ke = {
                let t = tree.read();
                at = t.next(leaf);
                t.get(leaf).map(|ke| image(ke))
            };
            free -= 1;
            if free >= 0
                && let Some(ke) = ke
            {
                put(i, &ke)?;
                i += 1;
            }
        }
    }
    if free != 0 {
        dpfprintf(LOG_ERR, format_args!("{who}: corruption detected ({free})"));
        return Err(Errno::ENOTTY);
    }
    Ok(kt.pfrkt_cnt.load(Ordering::Relaxed))
}

/// `pfr_clr_astats`: the counters of the addresses `addr` of `tbl` start again; how many
/// elements named one it has.
pub(crate) fn pfr_clr_astats(
    w: &mut PfWrite,
    tbl: &mut PfrTable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    accept_flags(flags, PFR_FLAG_DUMMY | PFR_FLAG_FEEDBACK)?;
    pfr_validate_table(tbl, 0, false)?;
    let kt = pfr_active_table(w, tbl, false)?;
    let workq = PfrKentryq::new();
    let r = pfr_clr_step(w, &kt, addr, size, &workq, flags);
    if r.is_ok() && !dummy(flags) {
        pfr_clstats_kentries(w, &kt, &workq, gettime(), false);
    }
    workq.clear(&mut **w);
    if r.is_err() && feedback(flags) {
        clear_feedback(addr, size);
    }
    r
}

/// `pfr_clr_astats`' loop.
fn pfr_clr_step(
    w: &mut PfWrite,
    kt: &PfrKtable,
    addr: &mut (impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    workq: &PfrKentryq,
    flags: i32,
) -> Result<i32, Errno> {
    let mut xzero = 0;
    for i in steps(size, flags) {
        let ad = pfr_validate_addr(at(addr, i)?).ok_or(Errno::EINVAL)?;
        let p = pfr_lookup_addr(kt, &ad, true);
        if feedback(flags) {
            let fb = if p.is_some() {
                PFR_FB_CLEARED
            } else {
                PFR_FB_NONE
            };
            put(addr, i, &ad.with_fback(fb))?;
        }
        if let Some(p) = p {
            workq.push(&mut **w, &p);
            xzero += 1;
        }
    }
    Ok(xzero)
}

/// `pfr_reset_feedback`: `PFR_FB_NONE` in every element of a request that failed, up to the
/// first that cannot be copied.
fn pfr_reset_feedback(addr: &mut PfrBuf<'_, PfrAddr>, size: i32, flags: i32) {
    for i in steps(size, flags) {
        let Ok(mut ad) = addr.get(i, flags) else {
            return;
        };
        ad.pfra_fback = PFR_FB_NONE;
        if addr.put(i, &ad, flags).is_err() {
            return;
        }
    }
}

/// [`pfr_reset_feedback`] with the locks held.
fn clear_feedback(addr: &mut (impl PfrArray<PfrAddr> + ?Sized), size: i32) {
    for i in 0..usize::try_from(size).unwrap_or(0) {
        let Some(ad) = addr.get(i) else { break };
        let pfra_fback = PFR_FB_NONE;
        addr.set(i, &PfrAddr { pfra_fback, ..ad });
    }
}

/// How many addresses the table that `tbl` names has, so at most how many a replace takes out;
/// none for a name that the request will refuse.
pub(super) fn pfr_addrs_there(w: &PfWrite, tbl: &mut PfrTable) -> usize {
    if pfr_validate_table(tbl, 0, true).is_err() {
        return 0;
    }
    let cnt = pfr_lookup_table(w, tbl).map(|kt| kt.pfrkt_cnt.load(Ordering::Relaxed));
    cnt.and_then(|n| usize::try_from(n).ok()).unwrap_or(0)
}

/// `pfr_clr_tables`: the active tables of `filter`'s ruleset off, but the reserved anchor's;
/// how many. `filter`'s anchor is rewritten as [`pfr_fix_anchor`] does.
pub(crate) fn pfr_clr_tables(
    w: &mut PfWrite,
    filter: &mut PfrTable,
    flags: i32,
) -> Result<i32, Errno> {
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
                    let root = if let Some(r) = root {
                        spare.push(&mut own, &q);
                        r
                    } else {
                        // The main ruleset is there: `p` is on an anchor.
                        let attached = pfr_ktable_attach_ruleset(w, &q);
                        kassert!(attached);
                        ready.push(&mut own, &q);
                        q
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
    // What the element says beside its name stays in the root, as in the C: userland reads it.
    let root = PfrTable {
        pfrt_flags: 0,
        pfrt_anchor: [0; PATH_MAX],
        ..key
    };
    let root = pfr_create_ktable(&root, 0, None, pfr_wait(flags)).ok_or(Errno::ENOMEM)?;
    key.pfrt_flags |= PFR_TFLAG_ACTIVE;
    pfr_create_ktable(&key, tzero, Some(root), pfr_wait(flags)).ok_or(Errno::ENOMEM)
}

/// The key of the main ruleset's table of `tbl`'s name, which ends at its NUL.
fn pfr_root_key(tbl: &PfrTable) -> PfrTable {
    let mut key = PfrTable::zeroed();
    let name = cstr(&tbl.pfrt_name);
    key.pfrt_name[..name.len()].copy_from_slice(name);
    key
}

/// `kt->pfrkt_root = root`, once, before `kt` is in the tables' tree.
fn pfr_set_root(kt: &PfrKtable, root: PfrKtableRef) {
    if kt.pfrkt_root.set(root).is_err() {
        kpanic(format_args!("pfr_set_root: the table has a root"));
    }
}

/// `pfr_del_tables`: the tables `tbl` names off; how many were active.
pub(crate) fn pfr_del_tables(
    w: &mut PfWrite,
    tbl: &(impl PfrArray<PfrTable> + ?Sized),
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
    tbl: &(impl PfrArray<PfrTable> + ?Sized),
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
    tbl: &(impl PfrArray<PfrTable> + ?Sized),
    size: i32,
    flags: i32,
    no_reserved: bool,
    workq: &PfrKtableq,
    mut each: impl FnMut(&mut PfWrite, &PfrKtableq, &PfrKtableRef),
) -> Result<(), Errno> {
    for i in steps(size, flags) {
        let mut key = at(tbl, i)?;
        pfr_validate_table(&mut key, 0, no_reserved)?;
        if let Some(p) = pfr_lookup_table(w, &key) {
            each(w, workq, &p);
        }
    }
    Ok(())
}

/// `pfr_get_tables`: the tables of `filter`'s ruleset into `tbl` when `size` elements hold them
/// all; how many there are.
pub(crate) fn pfr_get_tables(
    w: &PfWrite,
    filter: &mut PfrTable,
    tbl: &mut (impl PfrArray<PfrTable> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    pfr_copy_ktables(w, filter, size, flags, "pfr_get_tables", |i, kt| {
        put(tbl, i, &pfr_ktable_image(kt))
    })
}

/// `pfr_get_tstats`: as [`pfr_get_tables`], with each table's counters.
pub(crate) fn pfr_get_tstats(
    w: &PfWrite,
    filter: &mut PfrTable,
    tbl: &mut (impl PfrArray<PfrTstats> + ?Sized),
    size: i32,
    flags: i32,
) -> Result<i32, Errno> {
    pfr_copy_ktables(w, filter, size, flags, "pfr_get_tstats", |i, kt| {
        put(tbl, i, &pfr_tstats_image(w, kt))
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
    copy_counts(&mut ts.pfrts_packets, &kt.pfrkt_packets);
    copy_counts(&mut ts.pfrts_bytes, &kt.pfrkt_bytes);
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
pub(crate) fn pfr_clr_tstats(
    w: &mut PfWrite,
    tbl: &(impl PfrArray<PfrTable> + ?Sized),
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
pub(crate) fn pfr_set_tflags(
    w: &mut PfWrite,
    tbl: &(impl PfrArray<PfrTable> + ?Sized),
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
pub(crate) fn pfr_ina_begin(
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
pub(crate) fn pfr_ina_define(
    w: &mut PfWrite,
    tbl: &mut PfrTable,
    addr: &(impl PfrArray<PfrAddr> + ?Sized),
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
        let rt = if let Some(rt) = pfr_lookup_table(w, &key) {
            rt
        } else {
            let Some(rt) = pfr_create_ktable_attached(w, &key, 0, wait) else {
                pfr_destroy_ktable(w, &kt, false);
                return Err(Errno::ENOMEM);
            };
            tableq.push(&mut **w, &rt);
            rt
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
    addr: &(impl PfrArray<PfrAddr> + ?Sized),
    size: i32,
    addrq: &PfrKentryq,
    flags: i32,
) -> Result<i32, Errno> {
    let mut xaddr = 0;
    for i in steps(size, flags) {
        let mut ad = pfr_validate_addr(at(addr, i)?).ok_or(Errno::EINVAL)?;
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
pub(crate) fn pfr_ina_rollback(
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
pub(crate) fn pfr_ina_commit(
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
/// counters; an inactive one takes the shadow's trees whole. What pf put in that one while it
/// was inactive (`pfr_insert_kentry` looks at no flag, and a rule keeps its overload table
/// through `pfctl -F Tables`) goes with the shadow: the C leaks it (`docs/OPENBSD_BUGS.md` 551).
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
        // No insert falls between the trees and their count: `pf_source_used` has `PF_LOCK`,
        // held here, and `pf_src_connlimit`, which has not, runs inside `pf_test`, whose
        // callers have the net lock shared; `DIOCXCOMMIT` has it exclusively.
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
            q.set_named();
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
pub(crate) fn pfr_validate_table(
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
fn pfr_fix_anchor(anchor: &mut [u8; PATH_MAX]) -> Result<(), Errno> {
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
/// an earlier one of the queue. Whether a table is a root is no request's to say, and the tables
/// that came or went since the flags were worked out may have changed it: that flag stays as it
/// is (`docs/OPENBSD_BUGS.md` 511, 552).
fn pfr_setflags_ktables(w: &mut PfWrite, workq: &PfrKtableq) {
    while let Some(p) = workq.pop(&mut **w) {
        if p.pfrkt_tree.is_linked() {
            let nflags = p.run.get(&**w).pfrkt_nflags.get() as u32;
            let root = p.pfrkt_flags.get() & PFR_TFLAG_REFDANCHOR;
            pfr_setflags_ktable(w, &p, nflags & !PFR_TFLAG_REFDANCHOR | root);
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
pub(crate) fn pfr_attach_table(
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

    let kt = if let Some(kt) = pfr_lookup_table(w, &tbl) {
        kt
    } else {
        // Holds `rs` on its trees while a table that may fail comes and goes.
        hold_ruleset(w, rs, 1);
        let kt = pfr_make_attached(w, &mut tbl, wait);
        hold_ruleset(w, rs, -1);
        kt?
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

/// [`pfr_attach_table`]'s new table, in the tree, its root there too when it is of an anchor:
/// `tbl`, its name and anchor with nothing after their NULs, is then left naming the root.
fn pfr_make_attached(w: &mut PfWrite, tbl: &mut PfrTable, wait: i32) -> Option<PfrKtableRef> {
    let kt = pfr_create_ktable_attached(w, tbl, gettime(), wait)?;
    if !kt.anchor().is_empty() {
        tbl.pfrt_anchor.fill(0);
        let rt = if let Some(rt) = pfr_lookup_table(w, tbl) {
            rt
        } else {
            let Some(rt) = pfr_create_ktable_attached(w, tbl, 0, wait) else {
                pfr_destroy_ktable(w, &kt, false);
                return None;
            };
            pfr_insert_ktable(w, &rt);
            rt
        };
        pfr_set_root(&kt, rt);
    }
    pfr_insert_ktable(w, &kt);
    Some(kt)
}

/// `pfr_detach_table`: one rule less on `kt`, whose handle the caller then drops.
pub(crate) fn pfr_detach_table(w: &mut PfWrite, kt: &PfrKtableRef) {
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

/// Forgets every table: off the tree, their references never given back (an earlier test's
/// tables, in a memory that may be gone).
#[cfg(test)]
pub(crate) fn pfr_test_reset() {
    let mut pf = pf_lock();
    let w = &mut pf;
    while let Some(kt) = PFR_KTABLES.min(&**w).and_then(PoolArc::from_ref) {
        PFR_KTABLES.remove(&mut **w, &kt);
        core::mem::forget(kt);
    }
    PFR_KTABLE_CNT.set(0);
}

/// The table tests' fixtures: no table there and the main ruleset empty, and the requests over
/// kernel arrays.
#[cfg(test)]
pub(super) mod testtable {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::mem::pool::PR_NOWAIT;

    use super::*;
    use crate::net::pf::pf_ruleset::pf_init_ruleset;
    use crate::net::pf::pf_table::pfr_initialize;
    use crate::net::pf::pfvar_priv::testpf;

    /// An address's first four bytes and its feedback code.
    pub(crate) type Feedback = ([u8; 4], u8);

    /// The pf tests' turn, the tables' pools made and no table there.
    pub(crate) fn setup() -> MutexGuard<'static, ()> {
        let turn = testpf::setup();
        pf_init_ruleset().unwrap();
        pfr_initialize().unwrap();
        pfr_test_reset();
        locked(|w| {
            let rules = pf_main_ruleset().unwrap().ruleset.rules.get(&**w);
            rules.tables.set(0);
            rules.topen.set(0);
        });
        turn
    }

    /// `f` under `PF_LOCK`.
    pub(crate) fn locked<R>(f: impl FnOnce(&mut PfWrite) -> R) -> R {
        f(&mut pf_lock())
    }

    /// The tables on the main ruleset.
    pub(crate) fn main_tables() -> i32 {
        locked(|w| {
            let rules = pf_main_ruleset().unwrap().ruleset.rules.get(&**w);
            rules.tables.get()
        })
    }

    /// The table `name` of the main ruleset with a rule's count, and active, as one a
    /// `table <name>` defines is.
    pub(crate) fn attached(w: &mut PfWrite, name: &[u8]) -> PfrKtableRef {
        let rs = pf_main_ruleset().unwrap();
        let kt = pfr_attach_table(w, rs, name, PR_NOWAIT).unwrap();
        let flags = kt.pfrkt_flags.get() | PFR_TFLAG_ACTIVE;
        pfr_setflags_ktable(w, &kt, flags);
        kt
    }

    /// A table description `name` in `anchor`, with `flags`.
    pub(crate) fn table(name: &str, anchor: &str, flags: u32) -> PfrTable {
        let mut t = PfrTable::zeroed();
        t.pfrt_name[..name.len()].copy_from_slice(name.as_bytes());
        t.pfrt_anchor[..anchor.len()].copy_from_slice(anchor.as_bytes());
        t.pfrt_flags = flags;
        t
    }

    /// The IPv4 address `a`.
    pub(crate) fn pf4(a: [u8; 4]) -> PfAddr {
        let mut x = PfAddr::zeroed();
        x.addr8[..4].copy_from_slice(&a);
        x
    }

    /// The IPv6 address of the eight groups `g`.
    pub(crate) fn pf6(g: [u16; 8]) -> PfAddr {
        let mut x = PfAddr::zeroed();
        for (b, w) in x.addr8.chunks_mut(2).zip(g) {
            b.copy_from_slice(&w.to_be_bytes());
        }
        x
    }

    /// The table address `a/net` of `af`, negated with `not`.
    pub(crate) fn addr(af: u8, a: PfAddr, net: u8, not: bool) -> PfrAddr {
        PfrAddr {
            pfra_u: a,
            pfra_af: af,
            pfra_net: net,
            pfra_not: u8::from(not),
            ..PfrAddr::default()
        }
    }

    /// An IPv4 one.
    pub(crate) fn addr4(a: [u8; 4], net: u8, not: bool) -> PfrAddr {
        addr(sysdefs::net::socket::AF_INET, pf4(a), net, not)
    }

    /// An IPv4 host with the cost `weight` on `ifname`.
    pub(crate) fn cost4(a: [u8; 4], ifname: &str, weight: u16) -> PfrAddr {
        let mut ad = addr4(a, 32, false);
        ad.pfra_type = PFRKE_COST;
        ad.pfra_weight = weight;
        ad.pfra_ifname[..ifname.len()].copy_from_slice(ifname.as_bytes());
        ad
    }

    /// Adds the tables `t`; how many were new.
    pub(crate) fn add_tables(t: &[PfrTable]) -> i32 {
        let mut t = t.to_vec();
        let n = t.len() as i32;
        pfr_add_tables(&PfrBuf::Kernel(&mut t), n, 0).unwrap()
    }

    /// The table `name` of the main ruleset, made and looked up.
    pub(crate) fn made_table(name: &str, flags: u32) -> PfrKtableRef {
        assert_eq!(add_tables(&[table(name, "", flags)]), 1);
        lookup(&table(name, "", 0)).unwrap()
    }

    /// The table `t` names.
    pub(crate) fn lookup(t: &PfrTable) -> Option<PfrKtableRef> {
        locked(|w| pfr_lookup_table(w, t))
    }

    /// Adds `addrs` to `tbl` with `flags`: the count, and the array afterwards.
    pub(crate) fn add_with(
        tbl: &PfrTable,
        addrs: &[PfrAddr],
        flags: i32,
    ) -> Result<(i32, Vec<PfrAddr>), Errno> {
        let mut v = addrs.to_vec();
        let n = v.len() as i32;
        let mut t = *tbl;
        let nadd = pfr_add_addrs(&mut t, &mut PfrBuf::Kernel(&mut v), n, flags)?;
        Ok((nadd, v))
    }

    /// Adds `addrs` to `tbl` with feedback, in the C's order: the last address first.
    pub(crate) fn add_addrs(
        tbl: &PfrTable,
        addrs: &[PfrAddr],
    ) -> Result<(i32, Vec<Feedback>), Errno> {
        let (nadd, v) = add_with(tbl, addrs, PFR_FLAG_FEEDBACK)?;
        Ok((nadd, v.iter().map(brief).collect()))
    }

    /// The first bytes and the feedback of `a`.
    pub(crate) fn brief(a: &PfrAddr) -> Feedback {
        let b = &a.pfra_u.addr8;
        ([b[0], b[1], b[2], b[3]], a.pfra_fback)
    }

    /// `pfr_del_tables` of `t`.
    pub(crate) fn del_tables(t: &[PfrTable]) -> Result<i32, Errno> {
        let n = t.len() as i32;
        locked(|w| pfr_del_tables(w, t, n, 0))
    }

    /// The entries of `kt` in its trees' order.
    pub(crate) fn entries(kt: &PfrKtable) -> Vec<PfrAddr> {
        locked(|w| {
            let mut v = Vec::new();
            let image = |ke: &PfrKentry| pfr_copyout_addr(w, Some(ke));
            let n = pfr_copy_kentries(kt, i32::MAX, "entries", image, |i, ad| {
                assert_eq!(i, v.len());
                v.push(*ad);
                Ok(())
            });
            assert_eq!(n, Ok(v.len() as i32));
            v
        })
    }

    /// The entries of `kt`, counted.
    pub(crate) fn cnt(kt: &PfrKtable) -> i32 {
        kt.pfrkt_cnt.load(Ordering::Relaxed)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Carried from `bsd`'s pf_table.rs by name (`tables_addresses_and_matches`,
    // `anchored_tables_and_their_root`, `transaction_define_and_commit`,
    // `attach_and_detach_tables`, `validate_and_fix`, `ipv6_networks_and_hosts`,
    // `table_matches_answer_as_the_longest_prefix_model`,
    // `a_destroyed_table_gives_its_trees_back`; the others are pf_table.rs's), then what the
    // redesign gave another shape: the arrays, the flags, the feedback, the commit's cases, the
    // tables that go together, the queues' ends, and OpenBSD's regress data.

    use std::vec::Vec;

    use hal::arch::host::copy::{USER_BASE, USER_LEN};
    use hal::mem::pool::PR_WAITOK;
    use hal::user::{bytes_of, zeroed};
    use sysdefs::net::if_::IFNAMSIZ;
    use sysdefs::net::socket::{AF_INET, AF_INET6};

    use super::testtable::*;
    use super::*;
    use crate::net::pf::ioctl_state::table_ioctl;
    use crate::net::pf::pf_if::pfi_kif_find;
    use crate::net::pf::pf_ruleset::pf_find_anchor;
    use crate::net::pf::pf_table::{
        PFR_KENTRY_PL, pfr_insert_kentry, pfr_insert_limiter_kentry, pfr_kentry_byaddr,
        pfr_ktable_select_active, pfr_match_addr, pfr_remove_limiter_kentry, pfr_update_stats,
    };
    use crate::net::pf::pfvar::{PF_ANCHORS, PFR_KTABLE_PL};

    /// Where the tests that need a user address have theirs, under the memory lock (bpf(4)'s
    /// range, whose tests hold it too).
    const USER: usize = USER_BASE + 0x2_8000;

    /// Whether pf has an interface record of each of `names`. The record of `all` is always
    /// there (`testpf::setup`), so the tests ask by name.
    fn kifs(names: &[&str]) -> Vec<bool> {
        let has = |w: &mut PfWrite, n: &str| pfi_kif_find(w, n.as_bytes()).is_some();
        locked(|w| names.iter().map(|n| has(w, n)).collect())
    }

    fn ordered<T: Ord>(mut v: Vec<T>) -> Vec<T> {
        v.sort();
        v
    }

    #[test]
    fn tables_addresses_and_matches() {
        let _g = setup();
        let (tables, plain) = (PFR_KTABLE_PL.nout(), PFR_KENTRY_PL[0].nout());

        assert_eq!(add_tables(&[table("t", "", 0)]), 1);
        assert_eq!(PFR_KTABLE_CNT.get(), 1);
        // Adding it again adds nothing.
        assert_eq!(add_tables(&[table("t", "", 0)]), 0);
        let mut tbl = table("t", "", 0);
        let kt = lookup(&tbl).unwrap();
        assert!(kt.pfrkt_flags.get() & PFR_TFLAG_ACTIVE != 0);
        locked(|w| {
            let rs = kt.run.get(&**w).pfrkt_rs.take().unwrap();
            assert!(PoolArc::ptr_eq(&rs, pf_main_ruleset().unwrap()));
            kt.run.get(&**w).pfrkt_rs.set(Some(rs));
        });
        assert_eq!(main_tables(), 1);

        let (nadd, fb) = add_addrs(
            &tbl,
            &[
                addr4([10, 0, 0, 0], 8, false),
                addr4([10, 1, 0, 0], 16, true),
                addr4([10, 1, 2, 3], 32, false),
                addr4([192, 168, 1, 1], 32, false),
                addr4([10, 1, 2, 3], 32, false),
            ],
        )
        .unwrap();
        assert_eq!(nadd, 4);
        assert_eq!(
            fb,
            [
                ([10, 1, 2, 3], PFR_FB_ADDED),
                ([192, 168, 1, 1], PFR_FB_ADDED),
                ([10, 1, 2, 3], PFR_FB_DUPLICATE),
                ([10, 1, 0, 0], PFR_FB_ADDED),
                ([10, 0, 0, 0], PFR_FB_ADDED),
            ]
        );
        assert_eq!(cnt(&kt), 4);

        // Longest prefix wins; the negated /16 hides the /8 under it.
        assert!(pfr_match_addr(&kt, &pf4([10, 2, 3, 4]), AF_INET));
        assert!(!pfr_match_addr(&kt, &pf4([10, 1, 5, 5]), AF_INET));
        assert!(pfr_match_addr(&kt, &pf4([10, 1, 2, 3]), AF_INET));
        assert!(pfr_match_addr(&kt, &pf4([192, 168, 1, 1]), AF_INET));
        assert!(!pfr_match_addr(&kt, &pf4([192, 168, 1, 2]), AF_INET));
        assert_eq!(kt.pfrkt_match.get(), 3);
        assert_eq!(kt.pfrkt_nomatch.get(), 2);

        // An address already there, and a conflicting negation, are not added.
        let (nadd, fb) = add_addrs(
            &tbl,
            &[
                addr4([10, 0, 0, 0], 8, false),
                addr4([192, 168, 1, 1], 32, true),
            ],
        )
        .unwrap();
        assert_eq!(nadd, 0);
        assert_eq!(
            fb,
            [
                ([192, 168, 1, 1], PFR_FB_CONFLICT),
                ([10, 0, 0, 0], PFR_FB_NONE)
            ]
        );
        // Host bits under the mask, and unknown tables, are refused.
        assert_eq!(
            add_addrs(&tbl, &[addr4([10, 0, 0, 1], 8, false)]),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            add_addrs(&table("nope", "", 0), &[addr4([1, 2, 3, 4], 32, false)]),
            Err(Errno::ESRCH)
        );

        let mut v = [
            addr4([10, 1, 5, 5], 32, false),
            addr4([10, 9, 9, 9], 32, false),
            addr4([1, 2, 3, 4], 32, false),
        ];
        let n = locked(|w| pfr_tst_addrs(w, &mut tbl, &mut v[..], 3, 0));
        assert_eq!(n, Ok(1));
        assert_eq!(
            v.map(|a| a.pfra_fback),
            [PFR_FB_NOTMATCH, PFR_FB_MATCH, PFR_FB_NONE]
        );
        // With PFR_FLAG_REPLACE each address becomes the entry it matched, or nothing.
        let mut v = [
            addr4([10, 9, 9, 9], 32, false),
            addr4([1, 2, 3, 4], 32, false),
        ];
        let n = locked(|w| {
            let b = &mut v[..];
            pfr_tst_addrs(w, &mut tbl, b, 2, PFR_FLAG_REPLACE)
        });
        assert_eq!(n, Ok(1));
        assert_eq!((brief(&v[0]).0, v[0].pfra_net), ([10, 0, 0, 0], 8));
        assert_eq!((brief(&v[1]).0, v[1].pfra_af), ([0; 4], 0));
        // Networks cannot be tested.
        let mut v = [addr4([10, 0, 0, 0], 8, false)];
        let n = locked(|w| pfr_tst_addrs(w, &mut tbl, &mut v[..], 1, 0));
        assert_eq!(n, Err(Errno::EINVAL));

        let mut v = [
            addr4([10, 1, 2, 3], 32, false),
            addr4([1, 1, 1, 1], 32, false),
        ];
        let n = locked(|w| {
            let b = &mut v[..];
            pfr_del_addrs(w, &mut tbl, b, 2, PFR_FLAG_FEEDBACK)
        });
        assert_eq!(n, Ok(1));
        assert_eq!(v.map(|a| a.pfra_fback), [PFR_FB_DELETED, PFR_FB_NONE]);
        assert_eq!(cnt(&kt), 3);
        assert!(
            !pfr_match_addr(&kt, &pf4([10, 1, 2, 3]), AF_INET),
            "under the negated /16"
        );

        // pfr_set_addrs replaces the content.
        let mut v = [
            addr4([10, 0, 0, 0], 8, false),
            addr4([172, 16, 0, 0], 12, false),
        ];
        let r = locked(|w| pfr_set_addrs(w, &mut tbl, &mut v[..], 2, &mut 0, 0, 0));
        let done = PfrSetAddrs {
            nadd: 1,
            ndel: 2,
            nchange: 0,
        };
        assert_eq!(r, Ok(Some(done)));
        assert_eq!(cnt(&kt), 2);
        assert!(pfr_match_addr(&kt, &pf4([172, 20, 1, 1]), AF_INET));
        assert!(!pfr_match_addr(&kt, &pf4([192, 168, 1, 1]), AF_INET));

        // pfr_clr_addrs empties it, but not as a dummy.
        assert_eq!(
            locked(|w| pfr_clr_addrs(w, &mut tbl, PFR_FLAG_DUMMY)),
            Ok(2)
        );
        assert_eq!(cnt(&kt), 2);
        assert_eq!(locked(|w| pfr_clr_addrs(w, &mut tbl, 0)), Ok(2));
        assert_eq!(cnt(&kt), 0);
        assert_eq!(PFR_KENTRY_PL[0].nout(), plain);

        // pfr_del_tables destroys the table; a handle on it answers no packet.
        assert_eq!(del_tables(&[table("t", "", 0)]), Ok(1));
        assert!(lookup(&tbl).is_none());
        assert_eq!(PFR_KTABLE_CNT.get(), 0);
        assert_eq!(main_tables(), 0);
        assert!(pfr_ktable_select_active(&kt).is_none());
        assert_eq!(PFR_KTABLE_PL.nout(), tables + 1);
        drop(kt);
        assert_eq!(PFR_KTABLE_PL.nout(), tables);
    }

    #[test]
    fn anchored_tables_and_their_root() {
        let _g = setup();
        let tables = PFR_KTABLE_PL.nout();

        assert_eq!(add_tables(&[table("t2", "/an", 0)]), 1);
        // The anchor was rewritten without its slash, and the root table made.
        let kt = lookup(&table("t2", "an", 0)).unwrap();
        let root = lookup(&table("t2", "", 0)).unwrap();
        assert!(PoolArc::ptr_eq(kt.pfrkt_root.get().unwrap(), &root));
        assert_eq!(PFR_KTABLE_CNT.get(), 2);
        assert_eq!(anchor_refs(&root), 1);
        assert_eq!(root.pfrkt_flags.get(), PFR_TFLAG_REFDANCHOR);
        locked(|w| {
            let an = pf_find_anchor(w, b"an").unwrap();
            assert_eq!(an.ruleset.rules.get(&**w).tables.get(), 1);
            let n = |w: &PfWrite, a, f| pfr_table_count(w, &table("", a, 0), f);
            assert_eq!(n(w, "an", 0), Some(1));
            assert_eq!(n(w, "", PFR_FLAG_ALLRSETS), Some(2));
            assert_eq!(n(w, "nowhere", 0), None);
        });

        // An inactive anchored table falls back on an active root.
        assert_eq!(add_tables(&[table("t2", "", 0)]), 0);
        assert!(root.pfrkt_flags.get() & PFR_TFLAG_ACTIVE != 0, "again");
        add_addrs(&table("t2", "", 0), &[addr4([8, 8, 8, 8], 32, false)]).unwrap();
        assert!(pfr_match_addr(&root, &pf4([8, 8, 8, 8]), AF_INET));
        assert!(!pfr_match_addr(&kt, &pf4([8, 8, 8, 8]), AF_INET));
        let f = kt.pfrkt_flags.get();
        kt.pfrkt_flags.set(f & !PFR_TFLAG_ACTIVE);
        assert!(core::ptr::eq(
            pfr_ktable_select_active(&kt).unwrap(),
            &*root
        ));
        assert!(pfr_kentry_byaddr(&kt, &pf4([8, 8, 8, 8]), AF_INET, true));
        kt.pfrkt_flags.set(f);

        // pfr_get_tables with an anchor filter, its flags those of now.
        let mut out = [PfrTable::zeroed(); 2];
        let n = locked(|w| {
            let b = &mut out[..];
            pfr_get_tables(w, &mut table("", "//an", 0), b, 2, 0)
        });
        assert_eq!(n, Ok(1));
        assert_eq!(cstr(&out[0].pfrt_name), b"t2");
        assert_eq!(cstr(&out[0].pfrt_anchor), b"an");
        assert_eq!(out[0].pfrt_flags, PFR_TFLAG_ACTIVE);
        assert_eq!(out[1].pfrt_name[0], 0);

        // Deleting the anchored table drops the root's anchor reference: the root, active but
        // neither persistent nor referenced, goes too, and so does the emptied anchor.
        assert_eq!(del_tables(&[table("t2", "an", 0)]), Ok(1));
        assert!(lookup(&table("t2", "an", 0)).is_none());
        assert!(lookup(&table("t2", "", 0)).is_none());
        locked(|w| assert!(PF_ANCHORS.is_empty(&**w)));
        assert_eq!(PFR_KTABLE_CNT.get(), 0);
        drop((kt, root));
        assert_eq!(PFR_KTABLE_PL.nout(), tables);
    }

    /// The anchored tables `kt` is the root of.
    fn anchor_refs(kt: &PfrKtable) -> i32 {
        locked(|w| kt.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_ANCHOR].get())
    }

    /// `pfr_ina_define` of a table of the main ruleset with `addrs`.
    fn define(
        w: &mut PfWrite,
        t: PfrTable,
        addrs: &[PfrAddr],
        ticket: u32,
        flags: i32,
    ) -> Result<(i32, i32), Errno> {
        let mut t = t;
        let v = addrs.to_vec();
        let n = v.len() as i32;
        pfr_ina_define(w, &mut t, &v[..], n, ticket, flags)
    }

    #[test]
    fn transaction_define_and_commit() {
        let _g = setup();
        let trs = table("", "", 0);
        let too = PFR_FLAG_ADDRSTOO;
        let mut pf = pf_lock();
        let w = &mut pf;
        let topen = || {
            let rules = &pf_main_ruleset().unwrap().ruleset.rules;
            move |w: &PfWrite| rules.get(&**w).topen.get()
        };
        let (ticket, ndel) = pfr_ina_begin(w, &trs, 0).unwrap();
        let ticket = ticket.unwrap();
        assert_eq!(ndel, 0);
        assert_eq!(topen()(w), 1);

        let def = table("def", "", 0);
        assert_eq!(define(w, def, &[], ticket + 1, 0), Err(Errno::EBUSY));
        // Addresses without the flag that says so.
        let net = addr4([172, 16, 0, 0], 12, false);
        assert_eq!(define(w, def, &[net], ticket, 0), Err(Errno::EINVAL));
        let persist = table("def", "", PFR_TFLAG_PERSIST);
        // A dummy leaves nothing.
        let d = too | PFR_FLAG_DUMMY;
        assert_eq!(define(w, persist, &[net], ticket, d), Ok((1, 1)));
        assert!(pfr_lookup_table(w, &def).is_none());
        assert_eq!(define(w, persist, &[net], ticket, too), Ok((1, 1)));
        let kt = pfr_lookup_table(w, &def).unwrap();
        assert!(kt.pfrkt_flags.get() & PFR_TFLAG_INACTIVE != 0);
        let inside = pf4([172, 20, 1, 1]);
        assert!(!pfr_match_addr(&kt, &inside, AF_INET), "not active yet");

        assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((1, 0)));
        assert_eq!(kt.pfrkt_flags.get(), PFR_TFLAG_ACTIVE | PFR_TFLAG_PERSIST);
        assert!(shadow_of(w, &kt).is_none());
        assert!(pfr_match_addr(&kt, &inside, AF_INET));
        assert_eq!(topen()(w), 0);
        assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Err(Errno::EBUSY));

        // A second transaction merges into the active table.
        let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
        let v = [
            addr4([192, 0, 2, 0], 24, false),
            addr4([172, 16, 0, 0], 12, true),
            addr4([192, 0, 2, 0], 24, false),
        ];
        // The C counts an active table being redefined as added, and an address once.
        assert_eq!(define(w, persist, &v, ticket, too), Ok((1, 2)));
        assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((0, 1)));
        assert!(kt.pfrkt_flags.get() & PFR_TFLAG_PERSIST != 0);
        assert!(pfr_match_addr(&kt, &pf4([192, 0, 2, 5]), AF_INET));
        assert!(!pfr_match_addr(&kt, &inside, AF_INET), "now negated");
        assert_eq!(cnt(&kt), 2);

        // A rolled back transaction leaves the table alone, and so does the next begin.
        for again in [false, true] {
            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
            assert_eq!(define(w, def, &[], ticket, 0), Ok((1, 0)));
            if again {
                let (next, ndel) = pfr_ina_begin(w, &trs, 0).unwrap();
                assert_eq!((next, ndel), (Some(ticket + 1), 1));
                assert_eq!(pfr_ina_rollback(w, &trs, ticket, 0), Ok(0), "stale");
                assert_eq!(pfr_ina_rollback(w, &trs, ticket + 1, 0), Ok(0));
            } else {
                assert_eq!(pfr_ina_rollback(w, &trs, ticket, 0), Ok(1));
            }
            assert!(shadow_of(w, &kt).is_none());
            assert!(pfr_match_addr(&kt, &pf4([192, 0, 2, 5]), AF_INET));
        }

        // A definition without addresses keeps them, and gives the flags.
        let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
        let flags = PFR_TFLAG_PERSIST | PFR_TFLAG_COUNTERS;
        assert_eq!(
            define(w, table("def", "", flags), &[], ticket, 0),
            Ok((1, 0))
        );
        assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((0, 1)));
        assert_eq!(kt.pfrkt_flags.get(), PFR_TFLAG_ACTIVE | flags);
        assert_eq!(cnt(&kt), 2);
        drop(pf);
        assert_eq!(del_tables(&[def]), Ok(1));
    }

    /// The shadow of `kt`.
    fn shadow_of(w: &PfWrite, kt: &PfrKtable) -> Option<PfrKtableRef> {
        let c = &kt.run.get(&**w).pfrkt_shadow;
        let s = c.take();
        c.set(s.clone());
        s
    }

    /// A definition in an anchor makes the table, its root and the anchor; the rollback takes
    /// all of them away, and a failed element leaves nothing.
    #[test]
    fn a_definition_in_an_anchor_comes_and_goes_whole() {
        let _g = setup();
        let (tables, plain) = (PFR_KTABLE_PL.nout(), PFR_KENTRY_PL[0].nout());
        let trs = table("", "a/b", 0);
        locked(|w| {
            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
            let t = table("x", "a/b", 0);
            let good = addr4([10, 0, 0, 0], 8, false);
            let bad = addr4([10, 0, 0, 1], 8, false);
            let too = PFR_FLAG_ADDRSTOO;
            assert_eq!(define(w, t, &[good, bad], ticket, too), Err(Errno::EINVAL));
            assert!(pfr_lookup_table(w, &t).is_none());
            assert!(pfr_lookup_table(w, &table("x", "", 0)).is_none());
            assert_eq!(PFR_KTABLE_CNT.get(), 0);

            let mut back = t;
            let v = [good];
            let r = pfr_ina_define(w, &mut back, &v[..], 1, ticket, too);
            assert_eq!(r, Ok((1, 1)));
            assert_eq!(back.pfrt_flags, PFR_TFLAG_INACTIVE, "userland sees it");
            assert_eq!(PFR_KTABLE_CNT.get(), 2);
            let root = pfr_lookup_table(w, &table("x", "", 0)).unwrap();
            assert_eq!(root.pfrkt_flags.get(), PFR_TFLAG_REFDANCHOR);
            drop(root);
            assert_eq!(pfr_ina_rollback(w, &trs, ticket, 0), Ok(1));
            assert_eq!(PFR_KTABLE_CNT.get(), 0);
            assert!(PF_ANCHORS.is_empty(&**w));
            // A dummy begin makes the anchors and takes them away again.
            assert_eq!(pfr_ina_begin(w, &trs, PFR_FLAG_DUMMY), Ok((None, 0)));
            assert!(PF_ANCHORS.is_empty(&**w));
        });
        assert_eq!(PFR_KTABLE_PL.nout(), tables);
        assert_eq!(PFR_KENTRY_PL[0].nout(), plain);
        assert_eq!(main_tables(), 0);
    }

    #[test]
    fn attach_and_detach_tables() {
        let _g = setup();
        locked(|w| {
            let rs = pf_main_ruleset().unwrap();
            let kt = pfr_attach_table(w, rs, b"rt", PR_WAITOK).unwrap();
            let refs = |w: &PfWrite| kt.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_RULE].get();
            assert_eq!(refs(w), 1);
            assert_eq!(kt.pfrkt_flags.get(), PFR_TFLAG_REFERENCED);
            let again = pfr_attach_table(w, rs, b"rt\0junk", PR_WAITOK).unwrap();
            assert!(PoolArc::ptr_eq(&again, &kt));
            assert_eq!(refs(w), 2);
            pfr_detach_table(w, &again);
            assert!(pfr_lookup_table(w, &table("rt", "", 0)).is_some());
            pfr_detach_table(w, &kt);
            assert!(
                pfr_lookup_table(w, &table("rt", "", 0)).is_none(),
                "unreferenced, destroyed"
            );
            assert_eq!(PFR_KTABLE_CNT.get(), 0);
            // One detach too many is a line in the log.
            pfr_detach_table(w, &kt);
            assert_eq!(refs(w), 0);

            // Of an anchor: the root comes and goes with it. The ruleset stays as it was.
            let rs = pf_find_or_create_ruleset(w, b"an").unwrap();
            let kt = pfr_attach_table(w, &rs, b"rt", PR_WAITOK).unwrap();
            assert_eq!(kt.anchor(), b"an");
            assert_eq!(PFR_KTABLE_CNT.get(), 2);
            assert_eq!(rs.ruleset.rules.get(&**w).tables.get(), 1);
            pfr_detach_table(w, &kt);
            assert_eq!(PFR_KTABLE_CNT.get(), 0);
            assert!(PF_ANCHORS.is_empty(&**w));
        });

        // pfr_insert_kentry, as pf's overload tables use it: what it adds is not the limiters'.
        let kt = made_table("ov", 0);
        let a = pf4([203, 0, 113, 9]);
        assert_eq!(pfr_insert_kentry(&kt, AF_INET, &a, 32, 0), Ok(()));
        assert_eq!(pfr_insert_kentry(&kt, AF_INET, &a, 32, 0), Ok(()));
        assert_eq!(cnt(&kt), 1);
        assert!(pfr_match_addr(&kt, &a, AF_INET));
        locked(|w| pfr_remove_limiter_kentry(w, &kt, AF_INET, &a, 32));
        assert_eq!(cnt(&kt), 1);
        assert_eq!(del_tables(&[table("ov", "", 0)]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 510: the mark that a delete which changed nothing left on a
    /// limiter's address does not keep it in the table; what a replace kept is the
    /// administrator's, and stays.
    #[test]
    fn a_mark_does_not_keep_a_limiter_s_address() {
        let _g = setup();
        let kt = made_table("ov", 0);
        let mut v = [addr4([10, 0, 0, 1], 32, false)];
        let (ad, a) = (v[0], v[0].pfra_u);
        locked(|w| {
            let mut t = table("ov", "", 0);
            pfr_insert_limiter_kentry(&kt, AF_INET, &a, 32, 0).unwrap();
            let b = &mut v[..];
            assert_eq!(pfr_del_addrs(w, &mut t, b, 1, PFR_FLAG_DUMMY), Ok(1));
            let ke = pfr_lookup_addr(&kt, &pfr_validate_addr(ad).unwrap(), true);
            assert!(ke.is_some_and(|ke| ke.is_marked()));
            pfr_remove_limiter_kentry(w, &kt, AF_INET, &a, 32);
            assert_eq!(cnt(&kt), 0);

            pfr_insert_limiter_kentry(&kt, AF_INET, &a, 32, 0).unwrap();
            pfr_set_addrs(w, &mut t, &mut v[..], 1, &mut 0, 0, 0).unwrap();
            pfr_remove_limiter_kentry(w, &kt, AF_INET, &a, 32);
            assert_eq!(cnt(&kt), 1);
        });
        assert_eq!(del_tables(&[table("ov", "", 0)]), Ok(1));
    }

    /// Decision 68 (`docs/OPENBSD_BUGS.md` 830): an address a rule set's own table names is no
    /// more the source limiters' to take out; one it does not name goes with the load.
    #[test]
    fn a_loaded_table_s_address_is_not_the_limiters() {
        let _g = setup();
        let kt = made_table("ov", PFR_TFLAG_PERSIST);
        let (trs, mine) = (table("", "", 0), addr4([10, 0, 0, 0], 24, false));
        locked(|w| {
            for net in [16, 24] {
                pfr_insert_limiter_kentry(&kt, AF_INET, &mine.pfra_u, net, 0).unwrap();
            }
            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
            let ov = table("ov", "", PFR_TFLAG_PERSIST);
            define(w, ov, &[mine], ticket, PFR_FLAG_ADDRSTOO).unwrap();
            pfr_ina_commit(w, &trs, ticket, 0).unwrap();
            assert_eq!(cnt(&kt), 1);
            pfr_remove_limiter_kentry(w, &kt, AF_INET, &mine.pfra_u, 24);
            assert_eq!(cnt(&kt), 1);
        });
        assert_eq!(del_tables(&[table("ov", "", 0)]), Ok(1));
    }

    #[test]
    fn validate_and_fix() {
        let _g = setup();
        let valid = |a| pfr_validate_addr(a).is_some();
        assert!(valid(addr4([10, 0, 0, 0], 8, false)));
        assert!(valid(addr4([0, 0, 0, 0], 0, false)));
        assert!(!valid(addr4([10, 0, 0, 1], 8, false)), "host bits");
        assert!(!valid(addr4([10, 0, 0, 0], 33, false)), "prefix");
        let bad = |f: fn(&mut PfrAddr)| {
            let mut a = addr4([10, 0, 0, 0], 8, false);
            f(&mut a);
            !valid(a)
        };
        assert!(bad(|a| a.pfra_not = 2));
        assert!(bad(|a| a.pfra_af = 0));
        assert!(bad(|a| a.pfra_fback = 1));
        assert!(bad(|a| a.pfra_type = PFRKE_MAX));
        assert!(bad(|a| a.pfra_u.addr8[15] = 1), "past an IPv4 address");

        let mut anchor = [0u8; PATH_MAX];
        anchor[..6].copy_from_slice(b"///a/b");
        pfr_fix_anchor(&mut anchor).unwrap();
        assert_eq!(cstr(&anchor), b"a/b");
        assert!(anchor[3..].iter().all(|&b| b == 0));
        let mut anchor = [b'x'; PATH_MAX];
        assert_eq!(pfr_fix_anchor(&mut anchor), Err(Errno::ENAMETOOLONG));

        let check = |t: PfrTable, allowed, no| pfr_validate_table(&mut { t }, allowed, no);
        assert_eq!(check(table("", "", 0), 0, false), Err(Errno::EINVAL));
        assert_eq!(check(table("x", "_pf", 0), 0, true), Err(Errno::EINVAL));
        assert_eq!(check(table("x", "_pf", 0), 0, false), Ok(()));
        // As the C, which looks for the name before the slash goes.
        assert_eq!(check(table("x", "/_pf", 0), 0, true), Ok(()));
        let p = table("x", "", PFR_TFLAG_PERSIST);
        assert_eq!(check(p, 0, false), Err(Errno::EINVAL));
        assert_eq!(check(p, PFR_TFLAG_USRMASK, false), Ok(()));
        let mut long = table("x", "", 0);
        long.pfrt_name = [b'x'; PF_TABLE_NAME_SIZE];
        assert_eq!(check(long, 0, false), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn ipv6_networks_and_hosts() {
        let _g = setup();
        let kt = made_table("t6", 0);
        let a6 = |g, net, not| addr(AF_INET6, pf6(g), net, not);
        let net64 = a6([0x2001, 0xdb8, 1, 2, 0, 0, 0, 0], 64, false);
        let host = a6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99], 128, false);
        // Host bits past the prefix make the address invalid.
        let bad = a6([0x2001, 0xdb8, 1, 2, 0, 0, 0, 1], 64, false);
        assert!(pfr_validate_addr(bad).is_none());
        assert!(pfr_validate_addr(net64).is_some());
        assert!(pfr_validate_addr(a6([0; 8], 129, false)).is_none());

        let (nadd, _) = add_addrs(&table("t6", "", 0), &[net64, host]).unwrap();
        assert_eq!(nadd, 2);
        assert_eq!(cnt(&kt), 2);
        let hit = |g| pfr_match_addr(&kt, &pf6(g), AF_INET6);
        assert!(hit([0x2001, 0xdb8, 1, 2, 0xa, 0xb, 0xc, 0xd]));
        assert!(!hit([0x2001, 0xdb8, 1, 3, 0, 0, 0, 1]));
        assert!(hit([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x99]));
        assert!(!hit([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x98]));
        // An IPv4 lookup does not see the IPv6 entries.
        assert!(!pfr_match_addr(&kt, &pf4([32, 1, 13, 184]), AF_INET));

        // The /64 entry reads back with its prefix.
        let ad = locked(|w| {
            let ke = pfr_lookup_addr(&kt, &pfr_validate_addr(net64).unwrap(), true);
            pfr_copyout_addr(w, ke.as_deref())
        });
        assert_eq!((ad.pfra_af, ad.pfra_net), (AF_INET6, 64));
        assert_eq!(ad.pfra_u, net64.pfra_u);
        assert_eq!(del_tables(&[table("t6", "", 0)]), Ok(1));
    }

    /// xorshift64*: the model test's generator, deterministic from its seed.
    struct Rng(u64);

    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next_u64() % n as u64) as usize
        }

        fn pick<T: Copy>(&mut self, v: &[T]) -> T {
            v[self.below(v.len())]
        }

        /// An address of a small universe, so that networks nest and share prefixes.
        fn host(&mut self) -> [u8; 4] {
            [
                10,
                self.pick(&[0, 1, 2, 3]),
                self.pick(&[0, 1, 128, 255]),
                self.pick(&[0, 1, 77, 255]),
            ]
        }

        /// A host or a network of it, negated now and then.
        fn entry(&mut self) -> Model {
            let net = self.pick(&[0, 8, 9, 15, 16, 17, 24, 25, 31, 32, 32, 32]);
            Model {
                a: (u32::from_be_bytes(self.host()) & prefix_mask(net)).to_be_bytes(),
                net,
                not: self.below(4) == 0,
            }
        }

        fn entries(&mut self) -> Vec<Model> {
            (0..self.below(12)).map(|_| self.entry()).collect()
        }
    }

    /// An entry of the model: the network `a/net` (a host at 32), negated or not.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    struct Model {
        a: [u8; 4],
        net: u8,
        not: bool,
    }

    impl Model {
        fn addr(self) -> PfrAddr {
            addr4(self.a, self.net, self.not)
        }

        fn same(self, o: &Self) -> bool {
            (self.a, self.net) == (o.a, o.net)
        }
    }

    /// The mask of a `net`-bit prefix.
    fn prefix_mask(net: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(net)).unwrap_or(0)
    }

    /// The most specific entry holding `x`: the longest prefix, a host before every network.
    fn model_find(model: &[Model], x: [u8; 4]) -> Option<Model> {
        let x = u32::from_be_bytes(x);
        model
            .iter()
            .filter(|e| x & prefix_mask(e.net) == u32::from_be_bytes(e.a))
            .max_by_key(|e| e.net)
            .copied()
    }

    /// The table of `want`, each address once, the first that gives it.
    fn once(want: &[Model]) -> Vec<Model> {
        let mut v: Vec<Model> = Vec::new();
        for e in want {
            if !v.iter().any(|m| m.same(e)) {
                v.push(*e);
            }
        }
        v
    }

    /// N6.7b1's model test, grown to every request that changes a table: random adds, deletes,
    /// replaces, clears, transactions and pf's own inserts and removes of IPv4 hosts and nested
    /// networks, some negated; after each the counts are the model's, the walk gives its
    /// entries, and a packet and `pfr_tst_addrs` get the longest prefix's answer.
    #[test]
    fn table_matches_answer_as_the_longest_prefix_model() {
        let _g = setup();
        let plain = PFR_KENTRY_PL[0].nout();
        // Persistent: a commit gives it the flags of its definition.
        let tbl = table("model", "", PFR_TFLAG_PERSIST);
        assert_eq!(add_tables(&[tbl]), 1);
        let named = table("model", "", 0);
        let kt = lookup(&named).unwrap();
        let (mut matched, mut missed, mut ops) = (0u64, 0u64, [0; 7]);
        for seed in 1..=20u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let mut model: Vec<Model> = Vec::new();
            for _ in 0..200 {
                let op = rng.pick(&[0, 0, 0, 0, 1, 1, 1, 2, 3, 4, 5, 5, 6]);
                ops[op] += 1;
                let mut want = rng.entries();
                // Half the time addresses that are there, their negation turned now and then.
                if rng.below(2) == 0 && !model.is_empty() {
                    for e in &mut want {
                        *e = rng.pick(&model);
                        e.not ^= rng.below(5) == 0;
                    }
                }
                let mut v: Vec<PfrAddr> = want.iter().map(|e| e.addr()).collect();
                let n = v.len() as i32;
                match op {
                    0 => {
                        let new: Vec<Model> = once(&want)
                            .into_iter()
                            .filter(|e| !model.iter().any(|m| m.same(e)))
                            .collect();
                        // The last of an address given twice is the one that goes in.
                        let new: Vec<Model> = new
                            .iter()
                            .map(|e| *want.iter().rfind(|m| m.same(e)).unwrap())
                            .collect();
                        assert_eq!(add_addrs(&named, &v).unwrap().0, new.len() as i32);
                        model.extend(new);
                    }
                    1 => {
                        let gone: Vec<Model> = once(&ordered(want.clone()))
                            .into_iter()
                            .flat_map(|e| model.iter().copied().find(|m| m.same(&e)))
                            .filter(|m| want.contains(m))
                            .collect();
                        let r = locked(|w| {
                            let b = &mut v[..];
                            pfr_del_addrs(w, &mut { named }, b, n, 0)
                        });
                        assert_eq!(r, Ok(gone.len() as i32));
                        model.retain(|m| !gone.contains(m));
                    }
                    2 => {
                        let new = once(&want);
                        let there = |e: &&Model| model.iter().any(|m| m.same(e));
                        let turned = |e: &&Model| model.iter().any(|m| m.same(e) && m.not != e.not);
                        let kept = new.iter().filter(there).count();
                        let done = PfrSetAddrs {
                            nadd: (new.len() - kept) as i32,
                            ndel: (model.len() - kept) as i32,
                            nchange: new.iter().filter(turned).count() as i32,
                        };
                        let r = locked(|w| {
                            let b = &mut v[..];
                            pfr_set_addrs(w, &mut { named }, b, n, &mut 0, 0, 0)
                        });
                        assert_eq!(r, Ok(Some(done)));
                        model = new;
                    }
                    3 => {
                        let r = locked(|w| pfr_clr_addrs(w, &mut { named }, 0));
                        assert_eq!(r, Ok(model.len() as i32));
                        model.clear();
                    }
                    4 => {
                        let new = once(&want);
                        locked(|w| {
                            let trs = table("", "", 0);
                            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
                            let too = PFR_FLAG_ADDRSTOO;
                            let r = define(w, tbl, &v, ticket, too);
                            assert_eq!(r, Ok((1, new.len() as i32)));
                            assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((0, 1)));
                        });
                        model = new;
                    }
                    5 => {
                        let e = Model {
                            not: false,
                            ..rng.entry()
                        };
                        let r = pfr_insert_kentry(&kt, AF_INET, &pf4(e.a), e.net, 0);
                        assert_eq!(r, Ok(()));
                        if !model.iter().any(|m| m.same(&e)) {
                            model.push(e);
                        }
                    }
                    _ => {
                        // A limiter's address comes and goes, unless it was there: a delete that
                        // changes nothing marks it between the two.
                        let e = want.first().copied().unwrap_or_else(|| rng.entry());
                        let there = model.iter().find(|m| m.same(&e));
                        let dummy = locked(|w| {
                            pfr_insert_limiter_kentry(&kt, AF_INET, &pf4(e.a), e.net, 0).unwrap();
                            let mut v = [Model { not: false, ..e }.addr()];
                            let b = &mut v[..];
                            let r = pfr_del_addrs(w, &mut { named }, b, 1, PFR_FLAG_DUMMY);
                            pfr_remove_limiter_kentry(w, &kt, AF_INET, &pf4(e.a), e.net);
                            r
                        });
                        assert_eq!(dummy, Ok(i32::from(there.is_none_or(|m| !m.not))));
                    }
                }
                assert_eq!(cnt(&kt) as usize, model.len());
                let have: Vec<Model> = entries(&kt)
                    .iter()
                    .map(|a| Model {
                        a: brief(a).0,
                        net: a.pfra_net,
                        not: a.pfra_not != 0,
                    })
                    .collect();
                assert_eq!(ordered(have), ordered(model.clone()), "op {op}");
                for _ in 0..4 {
                    let x = rng.host();
                    let found = model_find(&model, x);
                    let want = found.is_some_and(|e| !e.not);
                    let was = (kt.pfrkt_match.get(), kt.pfrkt_nomatch.get());
                    assert_eq!(pfr_match_addr(&kt, &pf4(x), AF_INET), want, "{x:?}");
                    assert_eq!(kt.pfrkt_match.get() - was.0, u64::from(want));
                    assert_eq!(kt.pfrkt_nomatch.get() - was.1, u64::from(!want));
                    matched += u64::from(want);
                    missed += u64::from(!want);
                    let mut v = [addr4(x, 32, false)];
                    let r = locked(|w| {
                        let b = &mut v[..];
                        pfr_tst_addrs(w, &mut { named }, b, 1, PFR_FLAG_REPLACE)
                    });
                    assert_eq!(r, Ok(i32::from(want)));
                    let fb = match found {
                        None => PFR_FB_NONE,
                        Some(e) if e.not => PFR_FB_NOTMATCH,
                        Some(_) => PFR_FB_MATCH,
                    };
                    assert_eq!(v[0].pfra_fback, fb);
                    if let Some(e) = found {
                        assert_eq!((brief(&v[0]).0, v[0].pfra_net), (e.a, e.net));
                    }
                }
            }
            locked(|w| pfr_clr_addrs(w, &mut { named }, 0)).unwrap();
        }
        assert_eq!(PFR_KENTRY_PL[0].nout(), plain);
        assert!(matched > 500 && missed > 500, "both answers seen");
        assert!(ops.iter().all(|&n| n > 100), "every request made: {ops:?}");
        assert_eq!(del_tables(&[named]), Ok(1));
    }

    /// N6.7b1: a destroyed table gives its trees' memory back, and a table made again in its
    /// item starts empty.
    #[test]
    fn a_destroyed_table_gives_its_trees_back() {
        let _g = setup();
        let rtable = crate::net::rtable::M_RTABLE;
        let before = crate::testutil::malloc_out(rtable);
        let tables = PFR_KTABLE_PL.nout();
        let tbl = table("gone", "", 0);
        assert_eq!(add_tables(&[tbl]), 1);
        let v: Vec<PfrAddr> = (0..100u8)
            .map(|i| addr4([10, 9, i, 0], 24, false))
            .collect();
        assert_eq!(add_addrs(&tbl, &v).unwrap().0, 100);
        assert!(crate::testutil::malloc_out(rtable) > before);
        assert_eq!(del_tables(&[tbl]), Ok(1));
        assert_eq!(crate::testutil::malloc_out(rtable), before);
        assert_eq!(PFR_KTABLE_PL.nout(), tables);

        // A table made again: empty, then its own entries only.
        let kt = made_table("again", 0);
        assert_eq!(cnt(&kt), 0);
        assert!(!pfr_match_addr(&kt, &pf4([10, 9, 3, 1]), AF_INET));
        add_addrs(&table("again", "", 0), &[addr4([10, 9, 3, 0], 24, false)]).unwrap();
        assert!(pfr_match_addr(&kt, &pf4([10, 9, 3, 1]), AF_INET));
        assert!(!pfr_match_addr(&kt, &pf4([10, 9, 4, 1]), AF_INET));
        assert_eq!(del_tables(&[table("again", "", 0)]), Ok(1));
    }

    /// A buffer's elements: a kernel one ends at its slice, a user one at the address space,
    /// and one whose kind the flags contradict has none.
    #[test]
    fn an_array_is_read_and_written_inside_its_bounds() {
        let _g = setup();
        let ad = addr4([1, 2, 3, 4], 32, false);
        let user = PFR_FLAG_USERIOCTL;
        let mut v = [ad; 2];
        let mut b = PfrBuf::Kernel(&mut v);
        assert!(b.get(1, 0).is_ok() && b.put(1, &ad, 0).is_ok());
        for i in [2, usize::MAX] {
            assert_eq!(b.get(i, 0).err(), Some(Errno::EFAULT));
            assert_eq!(b.put(i, &ad, 0), Err(Errno::EFAULT));
        }
        assert_eq!(b.get(0, user).err(), Some(Errno::EFAULT));
        assert_eq!(b.put(0, &ad, user), Err(Errno::EFAULT));

        let size = size_of::<PfrAddr>();
        let mut b = PfrBuf::User(UserPtr::<PfrAddr>::new(USER));
        assert_eq!(b.put(3, &ad, user), Ok(()));
        assert_eq!(b.get(3, user).map(|a| brief(&a)), Ok(([1, 2, 3, 4], 0)));
        assert_eq!(b.get(0, 0).err(), Some(Errno::EFAULT));
        assert_eq!(b.put(0, &ad, 0), Err(Errno::EFAULT));
        // Past the user memory, and past the end of the address space.
        for i in [
            (USER_BASE + USER_LEN - USER) / size,
            usize::MAX / size,
            usize::MAX,
        ] {
            assert_eq!(b.get(i, user).err(), Some(Errno::EFAULT), "{i}");
            assert_eq!(b.put(i, &ad, user), Err(Errno::EFAULT), "{i}");
        }
    }

    /// The requests that answer through a user array: `pfr_get_addrs` when there is room, the
    /// count alone when there is not, and the fault of an element.
    #[test]
    fn addresses_reach_a_process_when_they_fit() {
        let _g = setup();
        let kt = made_table("get", 0);
        let t = table("get", "", 0);
        let v = [
            addr4([10, 0, 0, 0], 8, true),
            cost4([10, 0, 0, 1], "vio7", 5),
            addr(AF_INET6, pf6([0xfd00, 0, 0, 0, 0, 0, 0, 1]), 128, false),
        ];
        assert_eq!(add_with(&t, &v, 0).unwrap().0, 3);
        let p = UserPtr::<PfrAddr>::new(USER);
        let mark = addr4([7, 7, 7, 7], 32, false);
        p.copyout(&mark).unwrap();
        let ask = |cmd, t: &PfrTable, at, size, flags| {
            let mut io: PfiocTable = zeroed();
            (io.pfrio_table, io.pfrio_buffer, io.pfrio_size) = (*t, at, size);
            let esize = match cmd {
                DIOCRGETTSTATS => size_of::<PfrTstats>(),
                _ => size_of::<PfrAddr>(),
            };
            (io.pfrio_esize, io.pfrio_flags) = (esize as i32, flags);
            table_ioctl(cmd, &mut io).map(|()| io.pfrio_size)
        };
        assert_eq!(ask(DIOCRGETADDRS, &t, USER, 2, 0), Ok(3), "no room");
        assert_eq!(brief(&p.copyin().unwrap()).0, [7, 7, 7, 7]);
        assert_eq!(ask(DIOCRGETADDRS, &t, USER, 5, 0), Ok(3));
        let mut got = v;
        p.copyin_slice(&mut got).unwrap();
        assert_eq!((got[0].pfra_net, got[0].pfra_not), (8, 1));
        assert_eq!((got[1].pfra_type, got[1].pfra_weight), (PFRKE_COST, 5));
        assert_eq!(cstr(&got[1].pfra_ifname), b"vio7");
        assert_eq!((got[2].pfra_af, got[2].pfra_u), (AF_INET6, v[2].pfra_u));
        // No memory there, and a flag it does not take.
        assert_eq!(ask(DIOCRGETADDRS, &t, 8, 3, 0), Err(Errno::EFAULT));
        let r = ask(DIOCRGETADDRS, &t, USER, 3, PFR_FLAG_FEEDBACK);
        assert_eq!(r, Err(Errno::EINVAL));

        // The same through the other arrays: a process's table list and counters.
        let all = table("", "", 0);
        assert_eq!(ask(DIOCRGETTSTATS, &all, USER, 1, 0), Ok(1));
        let ts = UserPtr::<PfrTstats>::new(USER).copyin().unwrap();
        assert_eq!(cstr(&ts.pfrts_t.pfrt_name), b"get");
        assert_eq!(ts.pfrts_t.pfrt_flags, PFR_TFLAG_ACTIVE);
        assert_eq!((ts.pfrts_cnt, ts.pfrts_refcnt), (3, [0, 0]));
        let tzero = locked(|w| kt.run.get(&**w).pfrkt_tzero.get());
        assert_eq!(ts.pfrts_tzero, tzero);
        assert_eq!(del_tables(&[t]), Ok(1));
        assert_eq!(kifs(&["vio7"]), [false], "the entry's interface went");
    }

    /// `ACCEPT_FLAGS` of every request: each flag alone, taken or `EINVAL` before anything
    /// else; bits past the mask are no one's.
    #[test]
    fn each_request_takes_its_flags_and_no_others() {
        let _g = setup();
        const D: i32 = PFR_FLAG_DUMMY;
        const FB: i32 = PFR_FLAG_FEEDBACK;
        const ALL: i32 = PFR_FLAG_ALLRSETS;
        const TOO: i32 = PFR_FLAG_ADDRSTOO;
        type Ask = fn(&mut PfWrite, i32) -> Option<Errno>;
        fn t() -> PfrTable {
            table("nope", "", 0)
        }
        fn none<T: AbiPod>() -> [T; 0] {
            []
        }
        let asks: [(&str, i32, Ask); 17] = [
            ("clr_tables", D | ALL, |w, f| {
                pfr_clr_tables(w, &mut table("", "", 0), f).err()
            }),
            ("del_tables", D, |w, f| {
                pfr_del_tables(w, &none()[..], 0, f).err()
            }),
            ("get_tables", ALL, |w, f| {
                pfr_get_tables(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("get_tstats", ALL, |w, f| {
                pfr_get_tstats(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("clr_tstats", D | TOO, |w, f| {
                pfr_clr_tstats(w, &none()[..], 0, f).err()
            }),
            ("set_tflags", D, |w, f| {
                pfr_set_tflags(w, &none()[..], 0, 0, 0, f).err()
            }),
            ("clr_addrs", D, |w, f| pfr_clr_addrs(w, &mut t(), f).err()),
            ("del_addrs", D | FB, |w, f| {
                pfr_del_addrs(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("set_addrs", D | FB, |w, f| {
                pfr_set_addrs(w, &mut t(), &mut none()[..], 0, &mut 0, f, 0).err()
            }),
            ("get_addrs", 0, |w, f| {
                pfr_get_addrs(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("get_astats", PFR_FLAG_ALLMASK, |w, f| {
                pfr_get_astats(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("clr_astats", D | FB, |w, f| {
                pfr_clr_astats(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("tst_addrs", PFR_FLAG_REPLACE, |w, f| {
                pfr_tst_addrs(w, &mut t(), &mut none()[..], 0, f).err()
            }),
            ("ina_begin", D, |w, f| pfr_ina_begin(w, &t(), f).err()),
            ("ina_rollback", D, |w, f| {
                pfr_ina_rollback(w, &t(), 0, f).err()
            }),
            ("ina_commit", D, |w, f| {
                pfr_ina_commit(w, &t(), u32::MAX, f).err()
            }),
            ("ina_define", D | TOO, |w, f| {
                pfr_ina_define(w, &mut t(), &none()[..], 0, u32::MAX, f).err()
            }),
        ];
        for (who, takes, ask) in asks {
            for bit in (0..7).map(|b| 1 << b) {
                if bit & PFR_FLAG_ALLMASK == 0 {
                    continue;
                }
                let e = locked(|w| ask(w, bit));
                let refused = e == Some(Errno::EINVAL);
                assert_eq!(refused, bit & takes == 0, "{who} {bit:#x}: {e:?}");
            }
        }
        // The two that take the locks.
        for bit in (0..7).map(|b| 1 << b) {
            let e = pfr_add_tables(&PfrBuf::Kernel(&mut []), 0, bit).err();
            assert_eq!(e.is_some(), bit != D, "add_tables {bit:#x}");
            let e = pfr_add_addrs(&mut t(), &mut PfrBuf::Kernel(&mut []), 0, bit).err();
            let want = if bit & (D | FB) != 0 {
                Errno::ESRCH
            } else {
                Errno::EINVAL
            };
            assert_eq!(e, Some(want), "add_addrs {bit:#x}");
        }
        assert_eq!(accept_flags(0x0100_0000, 0), Ok(()));
        locked(|w| {
            assert!(PFR_KTABLES.is_empty(&**w));
            pf_main_ruleset()
                .unwrap()
                .ruleset
                .rules
                .get(&**w)
                .topen
                .set(0);
        });
    }

    /// 5b-D4 and 5b-D3: `pfr_add_addrs` answers from the last address back, over one record
    /// whose negation and interface stay; a cost entry's weight is its own.
    #[test]
    fn the_feedback_of_an_add_is_one_record_used_again() {
        let _g = setup();
        let kt = made_table("fb", 0);
        let t = table("fb", "", 0);
        let v = [
            addr4([10, 0, 0, 1], 32, false),
            cost4([10, 0, 0, 2], "vio1", 7),
            addr4([10, 0, 0, 3], 32, true),
            cost4([10, 0, 0, 4], "vio0", 3),
        ];
        let (nadd, back) = add_with(&t, &v, PFR_FLAG_FEEDBACK).unwrap();
        assert_eq!(nadd, 4);
        let seen: Vec<_> = back
            .iter()
            .map(|a| {
                let name = cstr(&a.pfra_ifname).to_vec();
                (brief(a).0[3], a.pfra_not, a.pfra_type, a.pfra_weight, name)
            })
            .collect();
        let (vio0, vio1) = (b"vio0".to_vec(), b"vio1".to_vec());
        assert_eq!(
            seen,
            [
                (4, 0, PFRKE_COST, 3, vio0.clone()),
                (3, 1, PFRKE_PLAIN, 0, vio0),
                (2, 1, PFRKE_COST, 7, vio1.clone()),
                (1, 1, PFRKE_PLAIN, 0, vio1),
            ]
        );
        assert!(back.iter().all(|a| a.pfra_fback == PFR_FB_ADDED));
        // The entries kept their own weights, the C's got the last address's.
        let weights: Vec<u16> = entries(&kt).iter().map(|a| a.pfra_weight).collect();
        assert_eq!(weights, [0, 7, 0, 3]);

        // Without the flag the array is as it was; as a dummy nothing goes in, and no
        // interface is made.
        let v = [cost4([10, 0, 0, 5], "vio2", 1)];
        let (nadd, back) = add_with(&t, &v, PFR_FLAG_DUMMY).unwrap();
        assert_eq!((nadd, back[0].pfra_fback), (1, PFR_FB_NONE));
        let (nadd, back) = add_with(&t, &v, PFR_FLAG_DUMMY | PFR_FLAG_FEEDBACK).unwrap();
        assert_eq!((nadd, back[0].pfra_fback), (1, PFR_FB_ADDED));
        assert_eq!(cnt(&kt), 4);
        let names = ["vio0", "vio1", "vio2"];
        assert_eq!(kifs(&names), [true, true, false]);
        assert_eq!(del_tables(&[t]), Ok(1));
        assert_eq!(kifs(&names), [false; 3]);
    }

    /// A replace of a negative count with addresses to report is `EFAULT`: nothing is written
    /// into the array, which has no element before its first (OPENBSD_BUGS 508).
    #[test]
    fn a_replace_of_a_negative_count_reports_nothing_into_the_array() {
        let _g = setup();
        let kt = made_table("neg", 0);
        let mut t = table("neg", "", 0);
        let old = [1, 2].map(|i| addr4([10, 0, 0, i], 32, false));
        add_with(&t, &old, 0).unwrap();
        let mut v = [PfrAddr::default(); 4];
        let r = locked(|w| {
            let mut n = 8;
            let b = &mut PfrBuf::Kernel(&mut v);
            let r = pfr_set_addrs(w, &mut t, b, -1, &mut n, PFR_FLAG_FEEDBACK, 0);
            (r, n)
        });
        assert_eq!(r, (Err(Errno::EFAULT), 8));
        assert!(v.iter().all(|a| a.pfra_af == 0), "nothing told");
        assert_eq!(cnt(&kt), 2);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// A request that fails half way gives every entry back and resets its array.
    #[test]
    fn a_failed_add_leaves_no_entry_and_no_feedback() {
        let _g = setup();
        let out = || PFR_KENTRY_PL.iter().map(|p| p.nout()).sum::<u64>();
        let (before, tables) = (out(), PFR_KTABLE_PL.nout());
        let kt = made_table("bad", PFR_TFLAG_CONST);
        let mut t = table("bad", "", 0);
        // A constant table takes no address.
        let v = [cost4([10, 0, 0, 1], "vio0", 2)];
        assert_eq!(add_with(&t, &v, 0).err(), Some(Errno::EPERM));
        locked(|w| {
            let mut v = v;
            let b = &mut v[..];
            let r = pfr_del_addrs(w, &mut t, b, 1, 0);
            assert_eq!(r, Err(Errno::EPERM));
            let r = pfr_set_addrs(w, &mut t, b, 1, &mut 0, 0, 0);
            assert_eq!(r, Err(Errno::EPERM));
            assert_eq!(pfr_clr_addrs(w, &mut t, 0), Err(Errno::EPERM));
        });
        kt.pfrkt_flags.set(PFR_TFLAG_ACTIVE);

        // One element more than the array has: the first ones are made, then given back, and
        // their feedback is reset.
        let mut v = [
            cost4([10, 0, 0, 1], "vio0", 2),
            addr4([10, 0, 0, 2], 32, false),
        ];
        let r = pfr_add_addrs(&mut t, &mut PfrBuf::Kernel(&mut v), 3, PFR_FLAG_FEEDBACK);
        assert_eq!(r, Err(Errno::EFAULT));
        assert_eq!((out(), cnt(&kt)), (before, 0));
        assert!(v.iter().all(|a| a.pfra_fback == PFR_FB_NONE));
        // The same for the requests that write each element as they go.
        add_with(&t, &v[1..], 0).unwrap();
        for op in 0..3 {
            let mut v = [addr4([10, 0, 0, 2], 32, false); 2];
            let fb = PFR_FLAG_FEEDBACK;
            let r = locked(|w| {
                let b = &mut v[..];
                match op {
                    0 => pfr_del_addrs(w, &mut t, b, 3, fb).err(),
                    1 => pfr_set_addrs(w, &mut t, b, 3, &mut 0, fb, 0).err(),
                    _ => pfr_clr_astats(w, &mut t, b, 3, fb).err(),
                }
            });
            assert_eq!(r, Some(Errno::EFAULT), "{op}");
            assert!(v.iter().all(|a| a.pfra_fback == PFR_FB_NONE), "{op}");
            assert_eq!(cnt(&kt), 1, "{op}");
        }
        assert_eq!(del_tables(&[t]), Ok(1));
        drop(kt);
        assert_eq!((out(), PFR_KTABLE_PL.nout()), (before, tables));
        assert_eq!(kifs(&["vio0"]), [false]);
    }

    /// `docs/OPENBSD_BUGS.md` 514: beside an entry of a cost, a replace and a commit turn the
    /// entries whose negation changes, whatever the order of the request, and clear their
    /// counters alone.
    #[test]
    fn the_negations_that_change_are_the_ones_turned_beside_a_cost() {
        let _g = setup();
        let kept = PFR_TFLAG_PERSIST | PFR_TFLAG_COUNTERS;
        let t = table("neg", "", 0);
        let host = |i, not| addr4([10, 0, 0, i], 32, not);
        let cost = cost4([10, 0, 0, 9], "vio0", 2);
        let first = [host(1, false), host(2, false), host(3, false), cost];
        let up = [host(1, false), host(2, true), host(3, false), cost];
        let two = [host(3, true), host(1, false), host(2, true), cost];
        // Without 10.0.0.1, so that something goes too.
        let gone = [cost, host(2, true), host(3, false)];
        for commit in [false, true] {
            for (new, want) in [
                (&up[..], &[0, 1, 0, 0][..]),
                (&two[..], &[0, 1, 1, 0][..]),
                (&gone[..], &[1, 0, 0][..]),
            ] {
                let kt = made_table("neg", kept);
                add_with(&t, &first, 0).unwrap();
                for a in &first {
                    pfr_update_stats(&kt, &[(&a.pfra_u, AF_INET)], true, 40, PF_PASS, false);
                }
                let changed = want.iter().sum::<i32>();
                locked(|w| {
                    if commit {
                        let trs = table("", "", 0);
                        let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
                        define(w, table("neg", "", kept), new, ticket, PFR_FLAG_ADDRSTOO).unwrap();
                        assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((0, 1)));
                    } else {
                        let mut v = new.to_vec();
                        let n = v.len() as i32;
                        let b = &mut v[..];
                        let r = pfr_set_addrs(w, &mut { t }, b, n, &mut 0, 0, 0).unwrap();
                        assert_eq!(r.unwrap().nchange, changed);
                    }
                });
                let not: Vec<i32> = entries(&kt).iter().map(|a| a.pfra_not.into()).collect();
                assert_eq!(not, want, "commit {commit}");
                let mut st = std::vec![PfrAstats::default(); want.len()];
                let n = want.len() as i32;
                let r = locked(|w| pfr_get_astats(w, &mut { t }, &mut st[..], n, 0));
                assert_eq!(r, Ok(n));
                for (st, turned) in st.iter().zip(want) {
                    let fb = if *turned == 1 {
                        PFR_FB_NOCOUNT
                    } else {
                        PFR_FB_NONE
                    };
                    assert_eq!(st.pfras_a.pfra_fback, fb, "commit {commit}");
                }
                assert_eq!(del_tables(&[t]), Ok(1));
            }
        }
        assert_eq!(PFR_KTABLE_CNT.get(), 0);
    }

    /// `pfr_set_addrs`' feedback: each element's code, then the addresses that went, when
    /// `size2` has room; without it nothing changes and `size2` says how much it takes.
    #[test]
    fn a_replace_reports_what_went_when_there_is_room() {
        let _g = setup();
        let kt = made_table("set", 0);
        let mut t = table("set", "", 0);
        let old = [
            addr4([10, 0, 0, 1], 32, false),
            addr4([10, 0, 0, 2], 32, false),
            addr4([10, 0, 0, 3], 32, false),
            addr4([10, 0, 0, 4], 32, false),
        ];
        add_with(&t, &old, 0).unwrap();
        let new = [
            old[0],
            addr4([10, 0, 0, 2], 32, true),
            addr4([10, 0, 0, 9], 32, false),
            old[0],
        ];
        let blank = PfrAddr::default();
        let fb = PFR_FLAG_FEEDBACK;
        let mut set = |size2: i32, flags| {
            let mut v = [new[0], new[1], new[2], new[3], blank, blank];
            let mut n = size2;
            let r = locked(|w| pfr_set_addrs(w, &mut t, &mut v[..], 4, &mut n, flags, 0));
            (r, n, v.map(|a| brief(&a)))
        };
        // Two go: six elements. One too few, and the smallest a request can give.
        for short in [5, 1, i32::MIN] {
            let (r, n, v) = set(short, fb);
            assert_eq!((r, n), (Ok(None), 6), "{short}");
            assert!(v.iter().all(|a| a.1 == PFR_FB_NONE), "reset");
        }
        assert_eq!(entries(&kt).len(), 4);
        assert!(entries(&kt).iter().all(|a| a.pfra_not == 0));
        let done = PfrSetAddrs {
            nadd: 1,
            ndel: 2,
            nchange: 1,
        };
        let codes = |v: [Feedback; 6]| v.map(|a| (a.0[3], a.1));
        // Exact and with room to spare; no room asked for, so the deleted are not told; and
        // a dummy, which tells all and changes nothing.
        for (size2, told, flags) in [
            (6, true, fb | PFR_FLAG_DUMMY),
            (i32::MAX, true, fb | PFR_FLAG_DUMMY),
            (0, false, fb | PFR_FLAG_DUMMY),
            (6, true, fb),
        ] {
            let (r, n, v) = set(size2, flags);
            assert_eq!((r, n), (Ok(Some(done)), 6), "{size2}");
            let v = codes(v);
            assert_eq!(
                v[..4],
                [
                    (1, PFR_FB_NONE),
                    (2, PFR_FB_CHANGED),
                    (9, PFR_FB_ADDED),
                    (1, PFR_FB_DUPLICATE)
                ]
            );
            if told {
                assert_eq!(v[4..], [(4, PFR_FB_DELETED), (3, PFR_FB_DELETED)]);
            } else {
                assert_eq!(v[4..], [(0, 0), (0, 0)]);
            }
        }
        let now: Vec<_> = entries(&kt)
            .iter()
            .map(|a| (brief(a).0[3], a.pfra_not))
            .collect();
        assert_eq!(now, [(1, 0), (2, 1), (9, 0)]);

        // No elements, and a negative count of them, with addresses to tell.
        let r = locked(|w| {
            let mut n = 8;
            let r = pfr_set_addrs(w, &mut t, &mut [][..], -1, &mut n, fb, 0);
            (r, n)
        });
        assert_eq!(r, (Err(Errno::EFAULT), 8));
        assert_eq!(cnt(&kt), 3);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `pfr_commit_ktable` of an active table keeps the entries the new list has, with their
    /// counters and their time, moves the new ones in, and turns the negated.
    #[test]
    fn a_commit_keeps_the_entries_it_has() {
        let _g = setup();
        let kt = made_table("k", PFR_TFLAG_PERSIST | PFR_TFLAG_COUNTERS);
        let t = table("k", "", PFR_TFLAG_PERSIST | PFR_TFLAG_COUNTERS);
        let (kept, turned) = (pf4([10, 0, 0, 1]), pf4([10, 0, 0, 2]));
        let v = [1, 2, 3].map(|i| addr4([10, 0, 0, i], 32, false));
        add_with(&table("k", "", 0), &v, 0).unwrap();
        let ke = |a: &PfAddr| {
            let ad = pfr_validate_addr(addr(AF_INET, *a, 32, false)).unwrap();
            pfr_lookup_addr(&kt, &ad, true)
        };
        let was = ke(&kept).unwrap();
        was.pfrke_tzero.set(77);
        for a in [&kept, &turned] {
            crate::net::pf::pf_table::pfr_update_stats(
                &kt,
                &[(a, AF_INET)],
                true,
                40,
                PF_PASS,
                false,
            );
        }
        assert_eq!(PFR_KENTRY_PL[0].nout(), 3 + base_entries(&kt));

        locked(|w| {
            let trs = table("", "", 0);
            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
            let v = [
                addr4([10, 0, 0, 1], 32, false),
                addr4([10, 0, 0, 2], 32, true),
                addr4([10, 0, 0, 4], 32, false),
            ];
            let too = PFR_FLAG_ADDRSTOO;
            assert_eq!(define(w, t, &v, ticket, too), Ok((1, 3)));
            assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((0, 1)));
        });
        let now = ke(&kept).unwrap();
        assert!(PoolArc::ptr_eq(&now, &was), "the entry itself");
        assert_eq!(now.pfrke_tzero.get(), 77);
        assert_eq!(
            now.counters().unwrap().pfrkc_bytes[1][PFR_OP_PASS].load(Ordering::Relaxed),
            40
        );
        let t2 = ke(&turned).unwrap();
        assert!(t2.is_not() && t2.counters().is_none(), "from nothing again");
        assert!(ke(&pf4([10, 0, 0, 3])).is_none());
        assert_ne!(ke(&pf4([10, 0, 0, 4])).unwrap().pfrke_tzero.get(), 77);
        assert_eq!(cnt(&kt), 3);
        drop((was, now, t2));
        assert_eq!(del_tables(&[table("k", "", 0)]), Ok(1));
    }

    /// The plain entries out that are not `kt`'s.
    fn base_entries(kt: &PfrKtable) -> u64 {
        PFR_KENTRY_PL[0].nout() - entries(kt).len() as u64
    }

    /// `docs/OPENBSD_BUGS.md` 551: pf puts sources in an overload table that `pfctl -F Tables`
    /// made inactive; the commit that brings the table back frees them.
    #[test]
    fn a_commit_frees_what_an_inactive_table_got() {
        let _g = setup();
        let kt = made_table("ov", 0);
        let out = || PFR_KENTRY_PL[0].nout();
        let before = out();
        let trs = table("", "", 0);
        locked(|w| {
            let rs = pf_main_ruleset().unwrap();
            let rule = pfr_attach_table(w, rs, b"ov", PR_WAITOK).unwrap();
            assert_eq!(pfr_clr_tables(w, &mut { trs }, 0), Ok(1));
            assert_eq!(kt.pfrkt_flags.get(), PFR_TFLAG_REFERENCED);
            for i in 1..=3 {
                let a = pf4([203, 0, 113, i]);
                assert_eq!(pfr_insert_kentry(&kt, AF_INET, &a, 32, 0), Ok(()));
            }
            assert_eq!((cnt(&kt), out()), (3, before + 3));
            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
            let v = [addr4([10, 0, 0, 1], 32, false)];
            let t = table("ov", "", 0);
            assert_eq!(define(w, t, &v, ticket, PFR_FLAG_ADDRSTOO), Ok((1, 1)));
            assert_eq!(pfr_ina_commit(w, &trs, ticket, 0), Ok((1, 0)));
            assert_eq!((cnt(&kt), out()), (1, before + 1));
            pfr_detach_table(w, &rule);
        });
        assert!(!pfr_match_addr(&kt, &pf4([203, 0, 113, 1]), AF_INET));
        assert_eq!(out(), before, "unreferenced, destroyed");
    }

    /// A table whose count and entries differ, by one either way, is `ENOTTY`, and a process's
    /// array gets no more than the count says.
    #[test]
    fn a_miscounted_table_is_told() {
        let _g = setup();
        let kt = made_table("m", 0);
        let mut t = table("m", "", 0);
        let v = [1, 2].map(|i| addr4([10, 0, 0, i], 32, false));
        add_with(&t, &v, 0).unwrap();
        for (count, filled) in [(1, 1), (3, 2)] {
            kt.pfrkt_cnt.store(count, Ordering::Relaxed);
            let mut st = [PfrAstats::default(); 4];
            let r = locked(|w| pfr_get_astats(w, &mut t, &mut st[..], 4, 0));
            assert_eq!(r, Err(Errno::ENOTTY), "{count}");
            let got = st.iter().filter(|a| a.pfras_a.pfra_af != 0).count();
            assert_eq!(got, filled, "{count}");
        }
        kt.pfrkt_cnt.store(2, Ordering::Relaxed);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// The root made beside an anchored table keeps what the request's element said beside its
    /// name, as the C, but for its flags and anchor; one that a definition makes has the name.
    #[test]
    fn a_root_echoes_its_element_and_a_defined_one_the_name() {
        let _g = setup();
        let mut t = table("r\0junk", "an", PFR_TFLAG_PERSIST);
        (t.pfrt_fback, t._pad) = (9, [1, 2, 3]);
        assert_eq!(add_tables(&[t]), 1);
        let root = lookup(&table("r", "", 0)).unwrap();
        let want = PfrTable {
            pfrt_flags: 0,
            pfrt_anchor: [0; PATH_MAX],
            ..t
        };
        assert_eq!(bytes_of(&[root.pfrkt_t]), bytes_of(&[want]));
        drop(root);
        assert_eq!(del_tables(&[table("r", "an", 0)]), Ok(1));

        let trs = table("", "an", 0);
        locked(|w| {
            let ticket = pfr_ina_begin(w, &trs, 0).unwrap().0.unwrap();
            assert_eq!(define(w, t, &[], ticket, 0), Ok((1, 0)));
            let root = pfr_lookup_table(w, &table("r", "", 0)).unwrap();
            assert_eq!(bytes_of(&[root.pfrkt_t]), bytes_of(&[table("r", "", 0)]));
            assert_eq!(pfr_ina_rollback(w, &trs, ticket, 0), Ok(1));
        });
        assert_eq!((PFR_KTABLE_CNT.get(), main_tables()), (0, 0));
    }

    /// `docs/OPENBSD_BUGS.md` 511: a root queued with its anchored table goes, as it is counted
    /// to, whichever of the two is first; the C's keeps `PFR_TFLAG_REFDANCHOR`, and stays, when
    /// the anchored one is.
    #[test]
    fn a_root_goes_with_its_last_table_whichever_is_first() {
        let _g = setup();
        let persist = PFR_TFLAG_PERSIST;
        let (an, main) = (table("r", "an", 0), table("r", "", 0));
        let pair = [table("r", "an", persist), table("r", "", persist)];
        let unpersist = |v: &[PfrTable]| {
            let v = v.to_vec();
            locked(|w| pfr_set_tflags(w, &v[..], 2, 0, persist, 0))
        };
        let clear = || locked(|w| pfr_clr_tables(w, &mut table("", "", 0), PFR_FLAG_ALLRSETS));
        type Request<'a> = &'a dyn Fn() -> i32;
        let requests: [Request<'_>; 5] = [
            &|| unpersist(&[an, main]).unwrap().1,
            // The queue is taken from its end: the anchored one first.
            &|| unpersist(&[main, an]).unwrap().1,
            &|| del_tables(&[an, main]).unwrap(),
            &|| del_tables(&[main, an]).unwrap(),
            &|| clear().unwrap(),
        ];
        for (i, request) in requests.iter().enumerate() {
            assert_eq!(add_tables(&pair), 2);
            assert_eq!(request(), 2, "{i}");
            assert!(lookup(&an).is_none() && lookup(&main).is_none(), "{i}");
            assert_eq!((PFR_KTABLE_CNT.get(), main_tables()), (0, 0), "{i}");
        }

        // With another anchored table left it stays, for that one.
        let other = table("r", "other", persist);
        assert_eq!(add_tables(&[pair[0], pair[1], other]), 3);
        assert_eq!(del_tables(&[main, an]), Ok(2));
        let root = lookup(&main).unwrap();
        assert_eq!(root.pfrkt_flags.get(), PFR_TFLAG_REFDANCHOR);
        drop(root);
        assert_eq!(del_tables(&[table("r", "other", 0)]), Ok(1));
        assert_eq!((PFR_KTABLE_CNT.get(), main_tables()), (0, 0));
        locked(|w| assert!(PF_ANCHORS.is_empty(&**w)));
    }

    /// `docs/OPENBSD_BUGS.md` 552: a request that activates a root and makes its first anchored
    /// table leaves the root `PFR_TFLAG_REFDANCHOR`, which the C's loses: it stays, inactive,
    /// while it is that table's root, and goes with it.
    #[test]
    fn a_root_made_active_with_its_first_table_stays_its_root() {
        let _g = setup();
        let persist = PFR_TFLAG_PERSIST;
        let (an, main) = (table("r", "an", 0), table("r", "", 0));
        let pair = [table("r", "", persist), table("r", "an", persist)];
        // A rule names the table before there is one.
        let rule = locked(|w| {
            let rs = pf_main_ruleset().unwrap();
            pfr_attach_table(w, rs, b"r", PR_WAITOK).unwrap()
        });
        assert_eq!(rule.pfrkt_flags.get(), PFR_TFLAG_REFERENCED);
        assert_eq!(add_tables(&pair), 1);
        let active = PFR_TFLAG_ACTIVE | persist;
        let root = PFR_TFLAG_REFDANCHOR;
        assert_eq!(rule.pfrkt_flags.get(), active | PFR_TFLAG_REFERENCED | root);
        add_with(&main, &[addr4([10, 0, 0, 1], 32, false)], 0).unwrap();

        assert_eq!(del_tables(&[main]), Ok(1));
        locked(|w| pfr_detach_table(w, &rule));
        drop(rule);
        let kt = lookup(&main).unwrap();
        assert_eq!(kt.pfrkt_flags.get(), root, "an anchored table's");
        drop(kt);
        // Defined again it is the one an anchored table that is not active looks in.
        assert_eq!(add_tables(&pair[..1]), 0);
        add_with(&main, &[addr4([10, 0, 0, 1], 32, false)], 0).unwrap();
        let kt = lookup(&an).unwrap();
        assert_eq!(kt.pfrkt_flags.get(), active);
        kt.pfrkt_flags.set(PFR_TFLAG_REFERENCED);
        assert!(pfr_match_addr(&kt, &pf4([10, 0, 0, 1]), AF_INET));
        kt.pfrkt_flags.set(active);
        drop(kt);
        assert_eq!(del_tables(&[main]), Ok(1));
        assert_eq!(del_tables(&[an]), Ok(1));
        assert_eq!((PFR_KTABLE_CNT.get(), main_tables()), (0, 0));
        locked(|w| assert!(PF_ANCHORS.is_empty(&**w)));
    }

    /// The weights of a table with costs: the greatest and the common one follow what is in
    /// it, and `pfrkt_refcntcost` counts a replaced or defined entry twice, as the C.
    #[test]
    fn weights_follow_the_entries() {
        let _g = setup();
        let kt = made_table("w", PFR_TFLAG_PERSIST);
        let mut t = table("w", "", 0);
        let info = || {
            (
                kt.pfrkt_refcntcost.load(Ordering::Relaxed),
                kt.pfrkt_gcdweight.get(),
                kt.pfrkt_maxweight.get(),
            )
        };
        assert_eq!(info(), (0, 0, 1));
        let v = [
            cost4([10, 0, 0, 1], "vio0", 6),
            cost4([10, 0, 0, 2], "vio0", 9),
            cost4([10, 0, 0, 3], "vio0", 0),
        ];
        add_with(&t, &v[..2], 0).unwrap();
        assert_eq!(info(), (2, 3, 9));
        // No weight is 1.
        add_with(&t, &v[2..], 0).unwrap();
        assert_eq!(info(), (3, 1, 9));
        locked(|w| {
            let mut d = [v[1], v[2]];
            let r = pfr_del_addrs(w, &mut t, &mut d[..], 2, 0);
            assert_eq!(r, Ok(2));
            assert_eq!(info(), (1, 6, 6));
            let mut s = [v[0], v[1]];
            pfr_set_addrs(w, &mut t, &mut s[..], 2, &mut 0, 0, 0).unwrap();
            // Removing nothing works the weights out again; the count is one too many.
            assert_eq!(info(), (3, 3, 9), "the C's double count");
        });
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 509: the same table or address given twice to a request that clears
    /// counters makes the C's work list a ring; here it is cleared once and counted twice.
    #[test]
    fn clearing_the_counters_of_one_thing_twice_ends() {
        let _g = setup();
        let kt = made_table("c", PFR_TFLAG_COUNTERS);
        let mut t = table("c", "", 0);
        let a = addr4([10, 0, 0, 1], 32, false);
        add_with(&t, &[a], 0).unwrap();
        crate::net::pf::pf_table::pfr_update_stats(
            &kt,
            &[(&a.pfra_u, AF_INET)],
            false,
            40,
            PF_PASS,
            false,
        );
        let count = |w: &mut PfWrite, t: &mut PfrTable| {
            let mut st = [PfrAstats::default()];
            pfr_get_astats(w, t, &mut st[..], 1, 0).unwrap();
            (
                st[0].pfras_packets[0][PFR_OP_PASS],
                st[0].pfras_a.pfra_fback,
            )
        };
        locked(|w| {
            assert_eq!(count(w, &mut t), (1, PFR_FB_NONE));
            let mut v = [a, a, addr4([9, 9, 9, 9], 32, false)];
            let fb = PFR_FLAG_FEEDBACK;
            let r = pfr_clr_astats(w, &mut t, &mut v[..], 3, fb);
            assert_eq!(r, Ok(2));
            let codes = v.map(|a| a.pfra_fback);
            assert_eq!(codes, [PFR_FB_CLEARED, PFR_FB_CLEARED, PFR_FB_NONE]);
            assert_eq!(count(w, &mut t), (0, PFR_FB_NOCOUNT));
            let mut ts = [t, t];
            let b = &mut ts[..];
            assert_eq!(pfr_clr_tstats(w, b, 2, PFR_FLAG_DUMMY), Ok(2));
            assert_eq!(kt.pfrkt_packets[0][PFR_OP_PASS].load(Ordering::Relaxed), 1);
            assert_eq!(pfr_clr_tstats(w, b, 2, PFR_FLAG_ADDRSTOO), Ok(2));
            assert_eq!(kt.pfrkt_packets[0][PFR_OP_PASS].load(Ordering::Relaxed), 0);
        });
        assert_eq!(del_tables(&[t, t]), Ok(1), "deleted once, counted once");
    }

    /// `PFR_FLAG_CLSTATS` of `pfr_get_astats`: the counters go out, then start again; not when
    /// there is no room for them.
    #[test]
    fn reading_the_counters_may_clear_them() {
        let _g = setup();
        let kt = made_table("c", PFR_TFLAG_COUNTERS);
        let mut t = table("c", "", 0);
        let a = addr4([10, 0, 0, 1], 32, false);
        add_with(&t, &[a], 0).unwrap();
        crate::net::pf::pf_table::pfr_update_stats(
            &kt,
            &[(&a.pfra_u, AF_INET)],
            true,
            40,
            PF_DROP,
            false,
        );
        locked(|w| {
            let mut st = [PfrAstats::default()];
            for (size, n) in [(0, 0), (1, 40), (1, 0)] {
                st[0].pfras_bytes[1][PFR_OP_BLOCK] = 0;
                let b = &mut st[..];
                let r = pfr_get_astats(w, &mut t, b, size, PFR_FLAG_CLSTATS);
                assert_eq!(r, Ok(1));
                assert_eq!(st[0].pfras_bytes[1][PFR_OP_BLOCK], n);
            }
            assert_eq!(st[0]._pad, [0; 4]);
        });
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `docs/OPENBSD_BUGS.md` 511: the table an anchored one leaves unused goes with it; when the
    /// same request had queued it too, the C uses it after its `pool_put`.
    #[test]
    fn a_root_that_went_with_its_table_is_passed_over() {
        let _g = setup();
        let tables = PFR_KTABLE_PL.nout();
        let pair = [table("r", "an", 0), table("r", "", 0)];
        let gone = || {
            assert_eq!(PFR_KTABLE_PL.nout(), tables);
            assert_eq!((PFR_KTABLE_CNT.get(), main_tables()), (0, 0));
            locked(|w| assert!(PF_ANCHORS.is_empty(&**w)));
        };
        // The queue is taken from its end: the anchored table, last in, goes first.
        assert_eq!(add_tables(&pair), 2);
        assert_eq!(del_tables(&[pair[1], pair[0]]), Ok(2));
        gone();
        // Every ruleset's tables at once: the root comes first in the tree.
        assert_eq!(add_tables(&pair), 2);
        let r = locked(|w| pfr_clr_tables(w, &mut table("", "", 0), PFR_FLAG_ALLRSETS));
        assert_eq!(r, Ok(2));
        gone();
    }

    /// Three tables of one name in one request, the main ruleset's last: one root for the two
    /// others, the one given, and the ones made beside each go back.
    #[test]
    fn a_request_of_tables_shares_one_root() {
        let _g = setup();
        let tables = PFR_KTABLE_PL.nout();
        let three = [
            table("s", "a", 0),
            table("s", "b", 0),
            table("s", "", PFR_TFLAG_PERSIST),
            table("s", "a", 0),
        ];
        let mut v = three;
        let r = pfr_add_tables(&PfrBuf::Kernel(&mut v), 4, PFR_FLAG_DUMMY);
        assert_eq!((r, PFR_KTABLE_PL.nout()), (Ok(3), tables));
        assert_eq!(add_tables(&three), 3);
        assert_eq!(PFR_KTABLE_PL.nout(), tables + 3);
        let root = lookup(&three[2]).unwrap();
        assert_eq!(anchor_refs(&root), 2);
        for t in &three[..2] {
            let kt = lookup(t).unwrap();
            assert!(PoolArc::ptr_eq(kt.pfrkt_root.get().unwrap(), &root));
        }
        let want = PFR_TFLAG_ACTIVE | PFR_TFLAG_PERSIST | PFR_TFLAG_REFDANCHOR;
        assert_eq!(root.pfrkt_flags.get(), want);
        // An element that is wrong is EINVAL whatever is wrong with it, and nothing is made.
        let mut long = table("x", "", 0);
        long.pfrt_name = [b'x'; PF_TABLE_NAME_SIZE];
        let mut v = [table("y", "", 0), long];
        let r = pfr_add_tables(&PfrBuf::Kernel(&mut v), 2, 0);
        assert_eq!(r, Err(Errno::EINVAL));
        assert!(lookup(&v[0]).is_none());

        // The user's flags: a persistent table that loses them all but is a root stays.
        let ask = |w: &mut PfWrite, set, clr| {
            let v = [table("s", "", 0); 2];
            pfr_set_tflags(w, &v[..], 2, set, clr, 0)
        };
        locked(|w| {
            let (p, c) = (PFR_TFLAG_PERSIST, PFR_TFLAG_COUNTERS);
            assert_eq!(ask(w, p, p), Err(Errno::EINVAL));
            assert_eq!(ask(w, PFR_TFLAG_ACTIVE, 0), Err(Errno::EINVAL));
            assert_eq!(ask(w, p, 0), Ok((0, 0)), "as it is");
            assert_eq!(ask(w, c, 0), Ok((1, 0)));
            assert_eq!(root.pfrkt_flags.get(), want | c);
            assert_eq!(ask(w, 0, p), Ok((0, 1)));
            assert_eq!(root.pfrkt_flags.get(), (want | c) & !p);
        });
        drop(root);
        assert_eq!(del_tables(&three[..2]), Ok(2));
        assert_eq!(PFR_KTABLE_PL.nout(), tables);
    }

    /// Two hundred thousand entries: made and dropped before the locks, and the same number
    /// put in and flushed with their table, on this thread's stack.
    #[test]
    fn a_long_queue_goes_without_recursion() {
        let _g = setup();
        const N: usize = 200_000;
        let plain = PFR_KENTRY_PL[0].nout();
        let kt = made_table("big", 0);
        let mut t = table("big", "", 0);
        let mut v: Vec<PfrAddr> = (0..N as u32)
            .map(|i| addr4((0x0a00_0000 + i).to_be_bytes(), 32, false))
            .collect();
        // One element more than there is.
        let r = pfr_add_addrs(&mut t, &mut PfrBuf::Kernel(&mut v), N as i32 + 1, 0);
        assert_eq!(r, Err(Errno::EFAULT));
        assert_eq!(PFR_KENTRY_PL[0].nout(), plain);
        assert_eq!(add_with(&t, &v, 0).unwrap().0, N as i32);
        assert_eq!(cnt(&kt), N as i32);
        assert_eq!(del_tables(&[t]), Ok(1));
        assert_eq!(PFR_KENTRY_PL[0].nout(), plain);
    }

    /// The name of an interface without a NUL in its 16 bytes: 15 are taken (the C's `strlcpy`
    /// reads on past them, `docs/OPENBSD_BUGS.md` 496).
    #[test]
    fn an_interface_name_without_a_nul_is_cut() {
        let _g = setup();
        let mut ad = cost4([10, 0, 0, 1], "", 1);
        ad.pfra_ifname = [b'x'; IFNAMSIZ];
        let t = table("n", "", 0);
        let kt = made_table("n", 0);
        let (_, back) = add_with(&t, &[ad], PFR_FLAG_FEEDBACK).unwrap();
        assert_eq!(cstr(&back[0].pfra_ifname), [b'x'; IFNAMSIZ - 1]);
        assert_eq!(cstr(&entries(&kt)[0].pfra_ifname), [b'x'; IFNAMSIZ - 1]);
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// OpenBSD's own table test (`regress/sys/net/pf_table`: `table.in` loaded, every address
    /// of `table.hit` in it and none of `table.miss`).
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_regress_table_hits_and_misses() {
        let _g = setup();
        let dir = crate::reftest::openbsd_src().join("regress/sys/net/pf_table");
        let read = |name: &str| -> Vec<PfrAddr> {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            text.split_whitespace().map(parse).collect()
        };
        let (table_in, hit, miss) = (read("table.in"), read("table.hit"), read("table.miss"));
        assert_eq!((table_in.len(), hit.len(), miss.len()), (38, 29, 35));
        let kt = made_table("__regress_tbl", 0);
        let mut t = table("__regress_tbl", "", 0);
        assert_eq!(add_with(&t, &table_in, 0).unwrap().0, 38);
        for (list, want) in [(&hit, true), (&miss, false)] {
            for ad in list {
                let mut v = [*ad];
                let n = locked(|w| pfr_tst_addrs(w, &mut t, &mut v[..], 1, 0));
                assert_eq!(n, Ok(i32::from(want)), "{ad:?}");
                assert_eq!(pfr_match_addr(&kt, &ad.pfra_u, ad.pfra_af), want);
            }
        }
        assert_eq!(del_tables(&[t]), Ok(1));
    }

    /// `[!]address[/bits]`, as pfctl(8) reads a table file.
    fn parse(s: &str) -> PfrAddr {
        let (not, s) = s.strip_prefix('!').map_or((false, s), |s| (true, s));
        let (a, bits) = s.split_once('/').map_or((s, None), |(a, n)| (a, Some(n)));
        let (af, u, max) = match a.parse().unwrap() {
            std::net::IpAddr::V4(a) => (AF_INET, pf4(a.octets()), 32),
            std::net::IpAddr::V6(a) => (AF_INET6, pf6(a.segments()), 128),
        };
        addr(af, u, bits.map_or(max, |n| n.parse().unwrap()), not)
    }
}
/* </TESTS> */

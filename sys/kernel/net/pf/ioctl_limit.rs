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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2018 Henning Brauer <henning@openbsd.org>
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
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */

/*
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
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
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! pf's state and source limiters as `pfctl(8)` sets them up (`pf_ioctl.c`, N8.5h): a limiter
//! added to the open transaction, the transaction's limiters merged into the active ones or
//! forgotten, and what the `DIOC*LIM` and `DIOC*SOURCE` calls read. With them `pf_status`'s
//! start, clear and copy (`pf.c`).
//!
//! A limiter in a set, active or inactive, has one parked reference (`PoolArc::park`) for its
//! places there: the id tree, the list and, while inactive, the name tree. A source's is
//! `net::pf::limiter`'s.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A source limiter's IPv4 mask for the prefix length 0 is 0. The C shifts a 32-bit value by
//!   32 (`docs/OPENBSD_BUGS.md` 474).
//! - The address of a source that `DIOCCLRSOURCE` or a commit takes away leaves its limiter's
//!   overload table with it, unless somebody else wants it there ([`pf_source_untable`];
//!   decision 68, `docs/OPENBSD_BUGS.md` 830, 832). The C forgets the source and leaves the
//!   address, which nothing takes out any more.
//! - `DIOCGETSOURCE` and `DIOCGETNSOURCE` copy the sources out when the locks are free, in one
//!   piece ([`answer_array`]): `ENOMEM` when there are no pages to hold them, and `EMSGSIZE` for
//!   room that ends inside an entry comes after those before it, as in the C.
//! - The limiters' `kstat(4)` is absent (`NKSTAT` 0).
//!
//! ## Redesign
//! - A state keeps the id of the limiter it was made under (`conf.statelim`, `conf.sourcelim`,
//!   immutable). The C zeroes it when the limiter goes away; nothing reads it without a link,
//!   and the link is gone.
//! - The link of a state to a limiter is the state's to free, so the limiter's end takes it from
//!   the state's list, by the state it names (`unwire_links`). The C collects the limiter's
//!   whole list in one step and frees it later; so does the list of boxes here.
//! - A commit takes each limiter off the inactive trees, where the C leaves them in ruins and
//!   makes them again: two more O(log n) steps for each of at most 255 limiters.
//! - The `rbt_op` the C's readers are given is `next`: find the entry, or the first from it on.
//! - The C takes a limiter's sources from the root of their tree; here from the least one, the
//!   same O(n log n) for all of them.
//! - `pf_status_read` tests no name. The C tests the one in the buffer it is about to write
//!   over, which its other caller (`kern.pfstatus`) never filled in (`docs/OPENBSD_BUGS.md`
//!   831); the ioctl tests its argument's.

use core::sync::atomic::Ordering;

use hal::ds::owned::{OwnedList, SecondaryList};
use hal::ds::pinlist::PinList;
use hal::mem::pool::{Homed, PR_WAITOK, PoolArc};
use hal::sync::netlock::{NETLOCK, NetHeld};
use hal::sync::rwlock::ExclGuarded;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::LOG_ERR;
use sysdefs::net::pfvar::{
    PF_REASS_ENABLED, PF_SOURCELIM_ID_MAX, PF_SOURCELIM_ID_MIN, PF_STATELIM_ID_MAX,
    PF_STATELIM_ID_MIN, PF_STATELIM_LIMIT_MAX, PF_STATELIM_LIMIT_MIN, PfAddr, PfStatusWire,
    PfiocRate, PfiocSource, PfiocSourceEntry, PfiocSourceKill, PfiocSourcelim, PfiocStatelim,
};

use crate::assert::kpanic;
use crate::dev::rnd::arc4random;
use crate::net::if_var::AtomicCell;
use crate::net::pf::limiter::{pf_source_untable, pf_sourcelim_find, pf_statelim_find};
use crate::net::pf::pf_if::pfi_update_status;
use crate::net::pf::pf_ioctl::{answer_array, under_net};
use crate::net::pf::pf_norm::pf_frag_lock;
use crate::net::pf::pf_ruleset::pf_main_ruleset;
use crate::net::pf::pf_table_ioctl::{PfrArray, pfr_attach_table, pfr_detach_table};
use crate::net::pf::pfvar::{PF_STATUS, PfAnchorRef, PfName, cstr};
use crate::net::pf::pfvar_priv::{
    PF_SOURCE_GC, PF_SOURCELIM_ID_TREE_ACTIVE, PF_SOURCELIM_ID_TREE_INACTIVE,
    PF_SOURCELIM_LIST_ACTIVE, PF_SOURCELIM_LIST_INACTIVE, PF_SOURCELIM_NM_TREE_INACTIVE,
    PF_SOURCELIM_PL, PF_STATELIM_ID_TREE_ACTIVE, PF_STATELIM_ID_TREE_INACTIVE,
    PF_STATELIM_LIST_ACTIVE, PF_STATELIM_LIST_INACTIVE, PF_STATELIM_NM_TREE_INACTIVE,
    PF_STATELIM_PL, PfLimiterRate, PfSource, PfSourcelim, PfSourcelimList, PfSourcelimRef,
    PfStateLinkList, PfStateLinkage, PfStatelim, PfStatelimList, PfStatelimRef, PfWrite, pf_lock,
    pf_source_ioc_order,
};
use crate::time::clock::sec_to_nsec;
use crate::time::tc::getnsecuptime;

/// A handle of its own to an item its tree or list lends, whose removal changes what lends it.
fn held<T: Homed>(e: &T) -> PoolArc<T> {
    match PoolArc::from_ref(e) {
        Some(h) => h,
        None => kpanic(format_args!("pf: a limiter or a source of no pool")),
    }
}

/// `pf_main_ruleset`, which `pfattach` made before `/dev/pf` could be opened.
pub(super) fn main_ruleset() -> &'static PfAnchorRef {
    match pf_main_ruleset() {
        Some(rs) => rs,
        None => kpanic(format_args!("pf: no main ruleset")),
    }
}

/// `pf_main_ruleset.rules.inactive.version`: the ticket of the main ruleset's transaction.
pub(super) fn main_ticket(w: &PfWrite) -> u32 {
    let rules = main_ruleset().ruleset.rules.get(&**w);
    rules.inactive.version.get()
}

/// A rate's `limit` states each `seconds`: both given or neither.
fn rate_is_whole(rate: PfiocRate) -> bool {
    (rate.limit == 0) == (rate.seconds == 0)
}

/// Sets `to` as `rate`, a whole one: the bucket (its seconds, in ns) and a state's token of it,
/// both 0 without a rate.
fn set_rate(to: &PfLimiterRate, rate: PfiocRate) -> (u64, u64) {
    to.limit.set(rate.limit);
    to.seconds.set(rate.seconds);
    let bucket = sec_to_nsec(u64::from(rate.seconds));
    let token = bucket.checked_div(u64::from(rate.limit)).unwrap_or(0);
    (bucket, token)
}

/// `pf_statelim_add` (`DIOCADDSTATELIM`): a state limiter for the open transaction of the main
/// ruleset.
pub(crate) fn pf_statelim_add(ioc: &PfiocStatelim) -> Result<(), Errno> {
    let name = PfName::new(&ioc.name)?;
    if !(PF_STATELIM_ID_MIN..=PF_STATELIM_ID_MAX).contains(&ioc.id)
        || !(PF_STATELIM_LIMIT_MIN..=PF_STATELIM_LIMIT_MAX).contains(&ioc.limit)
        || !rate_is_whole(ioc.rate)
    {
        return Err(Errno::EINVAL);
    }

    let lim = PF_STATELIM_PL.get_homed(PR_WAITOK, || {
        let mut lim = PfStatelim::new(ioc.id);
        lim.pfstlim_nm.set(*name.array());
        let run = lim.run.get_mut_owned();
        run.pfstlim_limit.set(ioc.limit);
        let (bucket, token) = set_rate(&run.pfstlim_rate, ioc.rate);
        if ioc.rate.limit != 0 {
            // A whole bucket to spend. Wraps in the first seconds after boot, as what is
            // compared with it does.
            let ts = getnsecuptime().wrapping_sub(bucket);
            run.pfstlim_rate_ts.set(ts);
        }
        run.pfstlim_rate_token.set(token);
        run.pfstlim_rate_bucket.set(bucket);
        lim
    });
    let lim = lim.ok_or(Errno::ENOMEM)?;

    let _net = NETLOCK.write();
    let mut pf = pf_lock();
    let w = &mut pf;
    if ioc.ticket != main_ticket(w) {
        return Err(Errno::EBUSY);
    }
    let same_id = PF_STATELIM_ID_TREE_INACTIVE.insert(&mut **w, lim.as_pin());
    if same_id.is_some() {
        return Err(Errno::EBUSY);
    }
    let same_name = PF_STATELIM_NM_TREE_INACTIVE.insert(&mut **w, lim.as_pin());
    if same_name.is_some() {
        PF_STATELIM_ID_TREE_INACTIVE.remove(&mut **w, &lim);
        return Err(Errno::EBUSY);
    }
    PF_STATELIM_LIST_INACTIVE.insert_head(&mut **w, lim.as_pin());
    PoolArc::park(&lim);
    Ok(())
}

/// The first limiter of the transaction, taken off it; its parked reference goes with it.
fn take_inactive_statelim(w: &mut PfWrite) -> Option<PfStatelimRef> {
    let lim = held(PF_STATELIM_LIST_INACTIVE.first(&**w)?);
    PF_STATELIM_LIST_INACTIVE.remove(&mut **w, &lim);
    PF_STATELIM_ID_TREE_INACTIVE.remove(&mut **w, &lim);
    PF_STATELIM_NM_TREE_INACTIVE.remove(&mut **w, &lim);
    Some(lim)
}

/// The states on `states`, a limiter's or a source's that goes away, count in it no more: their
/// links leave them for `garbage`.
fn unwire_links(
    w: &mut PfWrite,
    states: &ExclGuarded<SecondaryList<PfStateLinkList>>,
    garbage: &mut OwnedList<PfStateLinkage>,
) {
    while let Some(pfl) = states.get_mut(&mut **w).pop_head() {
        let st = pfl.get().pfl_state.clone();
        let Ok(pfl) = pfl.into_ref() else {
            kpanic(format_args!("pf: a state's link that no list counts"));
        };
        garbage.push(st.linkage.get_mut(&mut **w).take(pfl));
    }
}

/// `pf_statelim_unlink`: `lim`'s states count in it no more.
fn pf_statelim_unlink(w: &mut PfWrite, lim: &PfStatelim, garbage: &mut OwnedList<PfStateLinkage>) {
    let mut st = w.state_write();
    let w = st.pf_mut();
    unwire_links(w, &lim.pfstlim_states, garbage);
    lim.run.get(&**w).pfstlim_inuse.set(0);
}

/// The configuration of `new` for `lim`, the active limiter of its id. Its states and counters
/// stay; its rate starts again.
fn merge_statelim(w: &PfWrite, lim: &PfStatelim, new: &PfStatelim) {
    let (to, from) = (lim.run.get(&**w), new.run.get(&**w));
    to.pfstlim_limit.set(from.pfstlim_limit.get());
    to.pfstlim_rate.limit.set(from.pfstlim_rate.limit.get());
    to.pfstlim_rate.seconds.set(from.pfstlim_rate.seconds.get());
    to.pfstlim_rate_ts.set(from.pfstlim_rate_ts.get());
    to.pfstlim_rate_token.set(from.pfstlim_rate_token.get());
    to.pfstlim_rate_bucket.set(from.pfstlim_rate_bucket.get());
    lim.pfstlim_nm.set(new.pfstlim_nm.get());
}

/// `pf_statelim_commit`: the transaction's state limiters are the active ones. One whose id was
/// active goes on with its states and the new configuration; an active one the transaction does
/// not name goes away, and its states stay without it.
pub(crate) fn pf_statelim_commit(w: &mut PfWrite, _net: &NetHeld<'_>) {
    let mut garbage = OwnedList::new();
    let old: PinList<PfStatelimList> = PinList::new();
    old.concat(&mut **w, &PF_STATELIM_LIST_ACTIVE);

    while let Some(new) = take_inactive_statelim(w) {
        let active = PF_STATELIM_ID_TREE_ACTIVE.insert(&mut **w, new.as_pin());
        let lim = match active.map(|(_, lim)| held(lim)) {
            Some(lim) => {
                merge_statelim(w, &lim, &new);
                drop(PoolArc::drop_parked(&*new));
                old.remove(&mut **w, &lim);
                lim
            }
            None => new,
        };
        PF_STATELIM_LIST_ACTIVE.insert_tail(&mut **w, lim.as_pin());
    }

    while let Some(lim) = old.first(&**w).map(held) {
        old.remove(&mut **w, &lim);
        pf_statelim_unlink(w, &lim, &mut garbage);
        PF_STATELIM_ID_TREE_ACTIVE.remove(&mut **w, &lim);
        drop(PoolArc::drop_parked(&*lim));
    }
}

/// `pf_statelim_rollback`: forgets the transaction's state limiters.
pub(crate) fn pf_statelim_rollback(w: &mut PfWrite, _net: &NetHeld<'_>) {
    while let Some(lim) = take_inactive_statelim(w) {
        drop(PoolArc::drop_parked(&*lim));
    }
}

/// `pf_statelim_get` (`DIOCGETSTATELIM`, `DIOCGETNSTATELIM`): the active state limiter of
/// `ioc.id`, or with `next` the first from that id on. `ENOENT` when there is none.
pub(crate) fn pf_statelim_get(ioc: &mut PfiocStatelim, next: bool) -> Result<(), Errno> {
    let _net = NETLOCK.write();
    let pf = pf_lock();
    let lim = if next {
        PF_STATELIM_ID_TREE_ACTIVE.nfind_by(&*pf, |e| ioc.id.cmp(&e.pfstlim_id))
    } else {
        pf_statelim_find(&*pf, ioc.id)
    };
    let lim = lim.ok_or(Errno::ENOENT)?;
    let run = lim.run.get(&*pf);

    ioc.id = lim.pfstlim_id;
    ioc.limit = run.pfstlim_limit.get();
    ioc.rate.limit = run.pfstlim_rate.limit.get();
    ioc.rate.seconds = run.pfstlim_rate.seconds.get();
    ioc.name = lim.pfstlim_nm.get();
    ioc.inuse = run.pfstlim_inuse.get();
    ioc.admitted = run.pfstlim_counters.admitted.get();
    ioc.hardlimited = run.pfstlim_counters.hardlimited.get();
    ioc.ratelimited = run.pfstlim_counters.ratelimited.get();
    Ok(())
}

/// The first `prefix` bits (at most 128) of an address: the mask of its network.
fn prefix_mask(prefix: u32) -> PfAddr {
    let mut mask = PfAddr::zeroed();
    for i in 0..4 {
        let bits = prefix.saturating_sub(32 * i as u32);
        // None is left, or all 32 are in.
        let host = u32::MAX.checked_shr(bits).unwrap_or(0);
        mask.set_addr32(i, (!host).to_be());
    }
    mask
}

/// `pf_sourcelim_add` (`DIOCADDSOURCELIM`): a source limiter for the open transaction of the
/// main ruleset, with a rule's count on its overload table.
pub(crate) fn pf_sourcelim_add(ioc: &PfiocSourcelim) -> Result<(), Errno> {
    let name = PfName::new(&ioc.name)?;
    let overload = PfName::new(&ioc.overload_tblname)?;
    if !(PF_SOURCELIM_ID_MIN..=PF_SOURCELIM_ID_MAX).contains(&ioc.id)
        || ioc.entries < 1
        || ioc.limit < 1
        || !rate_is_whole(ioc.rate)
        || ioc.inet_prefix > 32
        || ioc.inet6_prefix > 128
    {
        return Err(Errno::EINVAL);
    }
    if !overload.is_empty() && (ioc.overload_hwm == 0 || ioc.overload_hwm < ioc.overload_lwm) {
        return Err(Errno::EINVAL);
    }

    let lim = PF_SOURCELIM_PL.get_homed(PR_WAITOK, || {
        let mut lim = PfSourcelim::new(ioc.id);
        lim.pfsrlim_nm.set(*name.array());
        let run = lim.run.get_mut_owned();
        run.pfsrlim_entries.set(ioc.entries);
        run.pfsrlim_limit.set(ioc.limit);
        run.pfsrlim_ipv4_prefix.set(ioc.inet_prefix);
        run.pfsrlim_ipv6_prefix.set(ioc.inet6_prefix);
        run.pfsrlim_ipv4_mask.set(prefix_mask(ioc.inet_prefix));
        run.pfsrlim_ipv6_mask.set(prefix_mask(ioc.inet6_prefix));
        let (bucket, token) = set_rate(&run.pfsrlim_rate, ioc.rate);
        run.pfsrlim_rate_token.set(token);
        run.pfsrlim_rate_bucket.set(bucket);
        run.pfsrlim_overload.name.set(*overload.array());
        run.pfsrlim_overload.hwm.set(ioc.overload_hwm);
        run.pfsrlim_overload.lwm.set(ioc.overload_lwm);
        lim
    });
    let lim = lim.ok_or(Errno::ENOMEM)?;

    let _net = NETLOCK.write();
    let mut pf = pf_lock();
    let w = &mut pf;
    if ioc.ticket != main_ticket(w) {
        return Err(Errno::EBUSY);
    }
    if !overload.is_empty() {
        let t = pfr_attach_table(w, main_ruleset(), overload.as_bytes(), PR_WAITOK);
        let t = t.ok_or(Errno::EINVAL)?;
        lim.run.get(&**w).pfsrlim_overload.table.set(Some(t));
    }
    if !insert_inactive_sourcelim(w, &lim) {
        detach_overload(w, &lim);
        return Err(Errno::EBUSY);
    }
    Ok(())
}

/// `lim` in the transaction, unless it has one of its id or its name.
fn insert_inactive_sourcelim(w: &mut PfWrite, lim: &PfSourcelimRef) -> bool {
    let same_id = PF_SOURCELIM_ID_TREE_INACTIVE.insert(&mut **w, lim.as_pin());
    if same_id.is_some() {
        return false;
    }
    let same_name = PF_SOURCELIM_NM_TREE_INACTIVE.insert(&mut **w, lim.as_pin());
    if same_name.is_some() {
        PF_SOURCELIM_ID_TREE_INACTIVE.remove(&mut **w, lim);
        return false;
    }
    PF_SOURCELIM_LIST_INACTIVE.insert_head(&mut **w, lim.as_pin());
    PoolArc::park(lim);
    true
}

/// `lim` counts no more on its overload table.
fn detach_overload(w: &mut PfWrite, lim: &PfSourcelim) {
    let t = lim.run.get(&**w).pfsrlim_overload.table.take();
    if let Some(t) = t {
        pfr_detach_table(w, &t);
    }
}

/// As [`take_inactive_statelim`], of the source limiters.
fn take_inactive_sourcelim(w: &mut PfWrite) -> Option<PfSourcelimRef> {
    let lim = held(PF_SOURCELIM_LIST_INACTIVE.first(&**w)?);
    PF_SOURCELIM_LIST_INACTIVE.remove(&mut **w, &lim);
    PF_SOURCELIM_ID_TREE_INACTIVE.remove(&mut **w, &lim);
    PF_SOURCELIM_NM_TREE_INACTIVE.remove(&mut **w, &lim);
    Some(lim)
}

/// `sr` out of its limiter's trees and off the list of those with no state. The reference they
/// shared is still parked.
fn unlink_source(w: &mut PfWrite, sr: &PfSource) {
    let lim = &sr.pfsr_parent;
    lim.pfsrlim_sources.remove(&mut **w, sr);
    lim.pfsrlim_ioc_sources.remove(&mut **w, sr);
    if sr.run.get(&**w).pfsr_inuse.get() == 0 {
        PF_SOURCE_GC.remove(&mut **w, sr);
    }
}

/// `pf_sourcelim_unlink`: `lim` tracks no source, and their states count in it no more.
fn pf_sourcelim_unlink(
    w: &mut PfWrite,
    lim: &PfSourcelim,
    garbage: &mut OwnedList<PfStateLinkage>,
) {
    let mut st = w.state_write();
    let w = st.pf_mut();
    while let Some(sr) = lim.pfsrlim_sources.min(&**w).map(held) {
        unlink_source(w, &sr);
        pf_source_untable(w, &sr);
        unwire_links(w, &sr.pfsr_states, garbage);
        drop(PoolArc::drop_parked(&*sr));
    }
}

/// `pf_sourcelim_check`: whether the transaction's source limiters can take the place of the
/// active ones. One that tracks sources must keep its overload table and its prefixes, which
/// its sources were made by: `EBUSY`.
pub(crate) fn pf_sourcelim_check(w: &PfWrite, _net: &NetHeld<'_>) -> Result<(), Errno> {
    for new in PF_SOURCELIM_LIST_INACTIVE.iter(&**w) {
        let Some(lim) = pf_sourcelim_find(w, new.pfsrlim_id) else {
            continue;
        };
        if lim.pfsrlim_sources.is_empty(&**w) {
            continue;
        }
        let (a, b) = (lim.run.get(&**w), new.run.get(&**w));
        let table = a.pfsrlim_overload.name.get();
        if cstr(&table) != cstr(&b.pfsrlim_overload.name.get())
            || a.pfsrlim_ipv4_prefix != b.pfsrlim_ipv4_prefix
            || a.pfsrlim_ipv6_prefix != b.pfsrlim_ipv6_prefix
        {
            return Err(Errno::EBUSY);
        }
    }
    Ok(())
}

/// The configuration of `new`, its count on its overload table with it, for `lim`, the active
/// limiter of its id, whose sources and counters stay.
fn merge_sourcelim(w: &mut PfWrite, lim: &PfSourcelim, new: &PfSourcelim) {
    detach_overload(w, lim);
    let (to, from) = (lim.run.get(&**w), new.run.get(&**w));
    to.pfsrlim_entries.set(from.pfsrlim_entries.get());
    to.pfsrlim_limit.set(from.pfsrlim_limit.get());
    to.pfsrlim_ipv4_prefix.set(from.pfsrlim_ipv4_prefix.get());
    to.pfsrlim_ipv6_prefix.set(from.pfsrlim_ipv6_prefix.get());
    to.pfsrlim_ipv4_mask.set(from.pfsrlim_ipv4_mask.get());
    to.pfsrlim_ipv6_mask.set(from.pfsrlim_ipv6_mask.get());
    to.pfsrlim_rate.limit.set(from.pfsrlim_rate.limit.get());
    to.pfsrlim_rate.seconds.set(from.pfsrlim_rate.seconds.get());
    to.pfsrlim_rate_token.set(from.pfsrlim_rate_token.get());
    to.pfsrlim_rate_bucket.set(from.pfsrlim_rate_bucket.get());
    let (to, from) = (&to.pfsrlim_overload, &from.pfsrlim_overload);
    to.name.set(from.name.get());
    to.hwm.set(from.hwm.get());
    to.lwm.set(from.lwm.get());
    to.table.set(from.table.take());
    lim.pfsrlim_nm.set(new.pfsrlim_nm.get());
}

/// `pf_sourcelim_commit`: as [`pf_statelim_commit`], of the source limiters, which
/// [`pf_sourcelim_check`] let through. The sources of one that goes away go with it.
pub(crate) fn pf_sourcelim_commit(w: &mut PfWrite, _net: &NetHeld<'_>) {
    let mut garbage = OwnedList::new();
    let old: PinList<PfSourcelimList> = PinList::new();
    old.concat(&mut **w, &PF_SOURCELIM_LIST_ACTIVE);

    while let Some(new) = take_inactive_sourcelim(w) {
        let active = PF_SOURCELIM_ID_TREE_ACTIVE.insert(&mut **w, new.as_pin());
        let lim = match active.map(|(_, lim)| held(lim)) {
            Some(lim) => {
                merge_sourcelim(w, &lim, &new);
                drop(PoolArc::drop_parked(&*new));
                old.remove(&mut **w, &lim);
                lim
            }
            None => new,
        };
        PF_SOURCELIM_LIST_ACTIVE.insert_tail(&mut **w, lim.as_pin());
    }

    while let Some(lim) = old.first(&**w).map(held) {
        old.remove(&mut **w, &lim);
        pf_sourcelim_unlink(w, &lim, &mut garbage);
        PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut **w, &lim);
        detach_overload(w, &lim);
        drop(PoolArc::drop_parked(&*lim));
    }
}

/// `pf_sourcelim_rollback`: forgets the transaction's source limiters.
pub(crate) fn pf_sourcelim_rollback(w: &mut PfWrite, _net: &NetHeld<'_>) {
    while let Some(lim) = take_inactive_sourcelim(w) {
        detach_overload(w, &lim);
        drop(PoolArc::drop_parked(&*lim));
    }
}

/// `pf_sourcelim_get` (`DIOCGETSOURCELIM`, `DIOCGETNSOURCELIM`): as [`pf_statelim_get`], but
/// `ESRCH` when there is none.
pub(crate) fn pf_sourcelim_get(ioc: &mut PfiocSourcelim, next: bool) -> Result<(), Errno> {
    let _net = NETLOCK.write();
    let pf = pf_lock();
    let lim = if next {
        PF_SOURCELIM_ID_TREE_ACTIVE.nfind_by(&*pf, |e| ioc.id.cmp(&e.pfsrlim_id))
    } else {
        pf_sourcelim_find(&pf, ioc.id)
    };
    let lim = lim.ok_or(Errno::ESRCH)?;
    let run = lim.run.get(&*pf);

    ioc.id = lim.pfsrlim_id;
    ioc.entries = run.pfsrlim_entries.get();
    ioc.limit = run.pfsrlim_limit.get();
    ioc.inet_prefix = run.pfsrlim_ipv4_prefix.get();
    ioc.inet6_prefix = run.pfsrlim_ipv6_prefix.get();
    ioc.rate.limit = run.pfsrlim_rate.limit.get();
    ioc.rate.seconds = run.pfsrlim_rate.seconds.get();
    ioc.overload_tblname = run.pfsrlim_overload.name.get();
    ioc.overload_hwm = run.pfsrlim_overload.hwm.get();
    ioc.overload_lwm = run.pfsrlim_overload.lwm.get();
    ioc.name = lim.pfsrlim_nm.get();
    ioc.nentries = run.pfsrlim_nsources.get();

    let counters = &run.pfsrlim_counters;
    // The gauge's low half, as the C's `unsigned int` takes it.
    ioc.inuse = counters.inuse.get() as u32;
    ioc.addrallocs = counters.addrallocs.get();
    ioc.addrnomem = counters.addrnomem.get();
    ioc.admitted = counters.admitted.get();
    ioc.addrlimited = counters.addrlimited.get();
    ioc.hardlimited = counters.hardlimited.get();
    ioc.ratelimited = counters.ratelimited.get();
    Ok(())
}

/// `sr` as `DIOCGETSOURCE` gives it.
fn source_entry(w: &PfWrite, sr: &PfSource) -> PfiocSourceEntry {
    let run = sr.run.get(&**w);
    PfiocSourceEntry {
        af: sr.pfsr_af,
        rdomain: u32::from(sr.pfsr_rdomain),
        addr: sr.pfsr_addr,
        inuse: run.pfsr_inuse.get(),
        admitted: run.pfsr_counters.admitted.get(),
        hardlimited: run.pfsr_counters.hardlimited.get(),
        ratelimited: run.pfsr_counters.ratelimited.get(),
        ..PfiocSourceEntry::default()
    }
}

/// `pf_source_get` (`DIOCGETSOURCE`, `DIOCGETNSOURCE`): the sources of the limiter `ioc.id` from
/// the one of the entry at `ioc.key` on, or with `next` from the first that is not before it, as
/// many as `ioc.entries` has room for. `ESRCH` without the limiter, `ENOENT` without the source;
/// `EMSGSIZE` when the room is less than an entry, or ends inside the next one, those before it
/// given all the same.
pub(crate) fn pf_source_get(ioc: &mut PfiocSource, next: bool) -> Result<(), Errno> {
    PfName::new(&ioc.name)?;
    if ioc.entry_size != size_of::<PfiocSourceEntry>() {
        return Err(Errno::EINVAL);
    }
    let len = ioc.entrieslen;
    if len < size_of::<PfiocSourceEntry>() {
        return Err(Errno::EMSGSIZE);
    }
    let key = UserPtr::<PfiocSourceEntry>::new(ioc.key).copyin()?;

    // A source's routing domain has 16 bits: the key's others are dropped, as the C's store.
    let order = |e: &PfSource| pf_source_ioc_order(key.af, key.rdomain as u16, &key.addr, e);
    let room = len / size_of::<PfiocSourceEntry>();
    let mut limits = (0, 0, 0);
    let mut inside = false;
    let n = answer_array(ioc.entries, room, false, |w, v| {
        let lim = pf_sourcelim_find(w, ioc.id).ok_or(Errno::ESRCH)?;
        let sources = &lim.pfsrlim_ioc_sources;
        let first = if next {
            sources.nfind_by(&**w, order)
        } else {
            sources.find_by(&**w, order)
        };
        let mut sr = Some(first.ok_or(Errno::ENOENT)?);
        let mut n = 0;
        while let Some(s) = sr.filter(|_| n < room) {
            v.set(n, &source_entry(w, s));
            n += 1;
            sr = sources.next(&**w, s);
        }
        // There is another, and room for a part of it.
        inside = sr.is_some() && !len.is_multiple_of(size_of::<PfiocSourceEntry>());
        let run = lim.run.get(&**w);
        limits = (
            run.pfsrlim_ipv4_prefix.get(),
            run.pfsrlim_ipv6_prefix.get(),
            run.pfsrlim_limit.get(),
        );
        Ok(n)
    })?;
    if inside {
        return Err(Errno::EMSGSIZE);
    }
    (ioc.inet_prefix, ioc.inet6_prefix, ioc.limit) = limits;
    ioc.entrieslen = n * size_of::<PfiocSourceEntry>();
    Ok(())
}

/// `pf_source_clr` (`DIOCCLRSOURCE`): the limiter `ioc.id` forgets a source; the source's states
/// stay and count in it no more. `ESRCH` without the limiter, `ENOENT` without the source,
/// `EOPNOTSUPP` when the states should go too.
pub(crate) fn pf_source_clr(ioc: &PfiocSourceKill) -> Result<(), Errno> {
    PfName::new(&ioc.name)?;
    if ioc.rmstates != 0 {
        return Err(Errno::EOPNOTSUPP);
    }

    // Freed with no lock held.
    let mut garbage = OwnedList::new();
    let _sr = {
        let _net = NETLOCK.write();
        let mut pf = pf_lock();
        let w = &mut pf;
        let lim = held(pf_sourcelim_find(w, ioc.id).ok_or(Errno::ESRCH)?);
        let sr = lim.pfsrlim_ioc_sources.find_by(&**w, |e| {
            pf_source_ioc_order(ioc.af, ioc.rdomain as u16, &ioc.addr, e)
        });
        let sr = held(sr.ok_or(Errno::ENOENT)?);

        unlink_source(w, &sr);
        pf_source_untable(w, &sr);
        let run = lim.run.get(&**w);
        run.pfsrlim_nsources.update(|n| n.wrapping_sub(1));
        let states = u64::from(sr.run.get(&**w).pfsr_inuse.get());
        run.pfsrlim_counters
            .inuse
            .update(|n| n.wrapping_sub(states));
        unwire_links(w, &sr.pfsr_states, &mut garbage);
        drop(PoolArc::drop_parked(&*sr));
        sr
    };
    Ok(())
}

/// `pf_status_init`: `pf_status` at boot, all zero but for what `pfctl(8)` starts from and an
/// identity of our own. The counters per CPU, which the C allocates here, are `PF_STATUS`'s own.
pub(crate) fn pf_status_init() {
    PF_STATUS.debug.set(LOG_ERR as u32);
    PF_STATUS.reass.set(PF_REASS_ENABLED);
    PF_STATUS.hostid.set(arc4random());
}

/// `pf_status_clear`: the counters per CPU back to 0.
pub(crate) fn pf_status_clear(_w: &PfWrite) {
    PF_STATUS.fcounters.zero();
}

/// `pf_status_read` (`DIOCGETSTATUS`, `kern.pfstatus`): `pf_status`, with the packet and byte
/// counters of the interface it names.
pub(crate) fn pf_status_read() -> PfStatusWire {
    let mut pfs = PfStatusWire::zeroed();
    under_net(|pf, net| {
        {
            let _frag = pf_frag_lock();
            status_image(&mut pfs);
        }
        let ifname = pfs.ifname;
        pfi_update_status(pf, net, &ifname, Some(&mut pfs));
    });
    pfs.fcounters = PF_STATUS.fcounters.read();
    pfs
}

/// `pf_status`'s members, those per CPU left out.
fn status_image(pfs: &mut PfStatusWire) {
    let s = &PF_STATUS;
    pfs.counters = s.counters.each_ref().map(AtomicCell::get);
    pfs.lcounters = s.lcounters.each_ref().map(AtomicCell::get);
    pfs.scounters = s.scounters.each_ref().map(AtomicCell::get);
    pfs.ncounters = s.ncounters.each_ref().map(AtomicCell::get);
    pfs.pcounters = s
        .pcounters
        .each_ref()
        .map(|d| d.each_ref().map(|a| a.each_ref().map(AtomicCell::get)));
    pfs.bcounters = s
        .bcounters
        .each_ref()
        .map(|d| d.each_ref().map(AtomicCell::get));
    pfs.stateid = s.stateid();
    pfs.syncookies_inflight = s.syncookies_inflight.each_ref().map(AtomicCell::get);
    pfs.since = s.since.get();
    pfs.running = s.running.get();
    pfs.states = s.states();
    pfs.states_halfopen = s.states_halfopen.load(Ordering::Relaxed);
    pfs.src_nodes = s.src_nodes();
    pfs.fragments = s.fragments.get();
    pfs.debug = s.debug.get();
    pfs.hostid = s.hostid.get();
    pfs.reass = s.reass.get();
    pfs.syncookies_active = s.syncookies_active.get();
    pfs.syncookies_mode = s.syncookies_mode.get();
    pfs.ifname = s.ifname.get();
    pfs.pf_chksum = s.pf_chksum.get();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::arch::host::copy::{USER_BASE, USER_LEN};
    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use hal::user::zeroed;
    use sysdefs::net::pfvar::{PF_OUT, PF_TABLE_NAME_SIZE, PFR_FLAG_DUMMY};
    use sysdefs::net::socket::{AF_INET, AF_INET6};

    use super::*;
    use crate::net::pf::limiter::{pf_source_purge, pf_source_rele, pf_source_used, testlim};
    use crate::net::pf::pf_table::pfr_insert_kentry;
    use crate::net::pf::pf_table_ioctl::testtable::{self, locked, main_tables, pf4, pf6};
    use crate::net::pf::pf_table_ioctl::{pfr_del_addrs, pfr_set_addrs};
    use crate::net::pf::pfvar::{PFR_KTABLE_PL, PfiKifRef, PfrKtable};
    use crate::net::pf::pfvar_priv::{
        PF_SOURCE_PL, PF_STATE_LINK_PL, PF_STATE_PL, PfSourceRef, PfState, PfStateConf,
        PfStateHandles, PfStateRef, testpf,
    };
    use crate::time::tc::getuptime;

    /// The user addresses of these tests, under the memory lock.
    const USER: usize = USER_BASE + 0x2_8000;
    const KEY: usize = USER + 0x1000;

    /// The pf tests' turn with no limiter there; the pools' items before the test, which are
    /// those after it.
    struct Fix {
        out: [i32; 5],
        _turn: MutexGuard<'static, ()>,
    }

    fn nout() -> [i32; 5] {
        [
            PF_STATELIM_PL.nout(),
            PF_SOURCELIM_PL.nout(),
            PF_SOURCE_PL.nout(),
            PF_STATE_LINK_PL.nout(),
            PFR_KTABLE_PL.nout(),
        ]
        .map(|n| i32::try_from(n).unwrap())
    }

    fn setup() -> Fix {
        let turn = testtable::setup();
        locked(|w| {
            assert!(PF_STATELIM_LIST_ACTIVE.is_empty(&**w));
            assert!(PF_SOURCELIM_LIST_ACTIVE.is_empty(&**w));
            assert!(PF_STATELIM_LIST_INACTIVE.is_empty(&**w));
            assert!(PF_SOURCELIM_LIST_INACTIVE.is_empty(&**w));
        });
        Fix {
            out: nout(),
            _turn: turn,
        }
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                assert_eq!(nout(), self.out);
                assert_eq!(main_tables(), 0);
            }
        }
    }

    fn name<const N: usize>(s: &str) -> [u8; N] {
        let mut n = [0; N];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    fn ticket() -> u32 {
        main_ticket(&pf_lock())
    }

    /// `f` with the network's and pf's locks.
    fn under<R>(f: impl FnOnce(&mut PfWrite, &NetHeld<'_>) -> R) -> R {
        let net = NETLOCK.write();
        let net = NetHeld::of(&net).unwrap();
        f(&mut pf_lock(), &net)
    }

    fn commit() {
        under(|w, net| {
            pf_sourcelim_check(w, net).unwrap();
            pf_statelim_commit(w, net);
            pf_sourcelim_commit(w, net);
        });
    }

    fn rollback() {
        under(|w, net| {
            pf_statelim_rollback(w, net);
            pf_sourcelim_rollback(w, net);
        });
    }

    fn stlim(id: u32, nm: &str) -> PfiocStatelim {
        let mut ioc = zeroed::<PfiocStatelim>();
        ioc.ticket = ticket();
        ioc.name = name(nm);
        ioc.id = id;
        ioc.limit = 10;
        ioc.rate = PfiocRate {
            limit: 4,
            seconds: 2,
        };
        ioc
    }

    fn srlim(id: u32, nm: &str, table: &str) -> PfiocSourcelim {
        let mut ioc = zeroed::<PfiocSourcelim>();
        ioc.ticket = ticket();
        ioc.name = name(nm);
        ioc.id = id;
        ioc.entries = 100;
        ioc.limit = 5;
        ioc.rate = PfiocRate {
            limit: 10,
            seconds: 1,
        };
        ioc.inet_prefix = 24;
        ioc.inet6_prefix = 48;
        ioc.overload_tblname = name(table);
        if !table.is_empty() {
            (ioc.overload_hwm, ioc.overload_lwm) = (3, 1);
        }
        ioc
    }

    fn got_st(id: u32, next: bool) -> Result<PfiocStatelim, Errno> {
        let mut ioc = zeroed::<PfiocStatelim>();
        ioc.id = id;
        pf_statelim_get(&mut ioc, next).map(|()| ioc)
    }

    fn got_src(id: u32, next: bool) -> Result<PfiocSourcelim, Errno> {
        let mut ioc = zeroed::<PfiocSourcelim>();
        ioc.id = id;
        pf_sourcelim_get(&mut ioc, next).map(|()| ioc)
    }

    /// A state of the limiters 7 (states) and 9 (sources) on `kif`.
    fn state(kif: &PfiKifRef) -> PfStateRef {
        let conf = PfStateConf {
            direction: PF_OUT,
            statelim: 7,
            sourcelim: 9,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: testpf::rule(),
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules: OwnedList::new(),
        };
        PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap()
    }

    /// The active source limiter `id`.
    fn active_src(w: &PfWrite, id: u32) -> PfSourcelimRef {
        held(pf_sourcelim_find(w, id).unwrap())
    }

    #[test]
    fn a_prefix_makes_its_mask() {
        for prefix in 0..=128u32 {
            let mut want = [0u8; 16];
            for i in 0..prefix as usize {
                want[i / 8] |= 0x80 >> (i % 8);
            }
            assert_eq!(prefix_mask(prefix).addr8, want, "{prefix}");
        }
    }

    /// Each refusal of `DIOCADDSTATELIM`, one of a later check never in the way of an earlier
    /// one's errno, and nothing kept of what was refused.
    #[test]
    fn a_state_limiter_is_checked_before_it_is_added() {
        let _f = setup();
        let bad = |f: &dyn Fn(&mut PfiocStatelim)| {
            let mut ioc = stlim(1, "a");
            f(&mut ioc);
            pf_statelim_add(&ioc)
        };
        let long = |i: &mut PfiocStatelim| i.name.fill(b'x');
        let stale = |i: &mut PfiocStatelim| i.ticket = i.ticket.wrapping_add(1);
        let cases: [(&dyn Fn(&mut PfiocStatelim), Errno); 9] = [
            (&long, Errno::ENAMETOOLONG),
            (&|i| (i.id = 0, stale(i)).1, Errno::EINVAL),
            (&|i| i.id = PF_STATELIM_ID_MAX + 1, Errno::EINVAL),
            (&|i| i.limit = PF_STATELIM_LIMIT_MIN - 1, Errno::EINVAL),
            (&|i| i.limit = PF_STATELIM_LIMIT_MAX + 1, Errno::EINVAL),
            (&|i| i.rate.limit = 0, Errno::EINVAL),
            (&|i| i.rate.seconds = 0, Errno::EINVAL),
            (&stale, Errno::EBUSY),
            (&|i| (long(i), i.id = 0).1, Errno::ENAMETOOLONG),
        ];
        for (n, (f, want)) in cases.iter().enumerate() {
            assert_eq!(bad(*f), Err(*want), "{n}");
        }
        assert_eq!(nout(), _f.out);

        assert_eq!(pf_statelim_add(&stlim(1, "a")), Ok(()));
        // One of its id, one of its name; neither stays on a tree.
        assert_eq!(pf_statelim_add(&stlim(1, "b")), Err(Errno::EBUSY));
        assert_eq!(pf_statelim_add(&stlim(2, "a")), Err(Errno::EBUSY));
        assert_eq!(pf_statelim_add(&stlim(2, "b")), Ok(()));
        // What the transaction holds nobody sees.
        assert_eq!(got_st(1, false).err(), Some(Errno::ENOENT));
        rollback();
        assert_eq!(pf_statelim_add(&stlim(1, "a")), Ok(()));
        rollback();
    }

    #[test]
    fn a_source_limiter_is_checked_before_it_is_added() {
        let _f = setup();
        let bad = |f: &dyn Fn(&mut PfiocSourcelim)| {
            let mut ioc = srlim(1, "a", "t");
            f(&mut ioc);
            pf_sourcelim_add(&ioc)
        };
        let stale = |i: &mut PfiocSourcelim| i.ticket = i.ticket.wrapping_add(1);
        let cases: [(&dyn Fn(&mut PfiocSourcelim), Errno); 14] = [
            (&|i| i.name.fill(b'x'), Errno::ENAMETOOLONG),
            (&|i| i.overload_tblname.fill(b'x'), Errno::ENAMETOOLONG),
            (&|i| (i.id = 0, stale(i)).1, Errno::EINVAL),
            (&|i| i.id = PF_SOURCELIM_ID_MAX + 1, Errno::EINVAL),
            (&|i| i.entries = 0, Errno::EINVAL),
            (&|i| i.limit = 0, Errno::EINVAL),
            (&|i| i.rate.limit = 0, Errno::EINVAL),
            (&|i| i.rate.seconds = 0, Errno::EINVAL),
            (&|i| i.inet_prefix = 33, Errno::EINVAL),
            (&|i| i.inet6_prefix = 129, Errno::EINVAL),
            (&|i| i.overload_hwm = 0, Errno::EINVAL),
            (&|i| i.overload_lwm = 4, Errno::EINVAL),
            (&stale, Errno::EBUSY),
            (&|i| (i.entries = 0, stale(i)).1, Errno::EINVAL),
        ];
        for (n, (f, want)) in cases.iter().enumerate() {
            assert_eq!(bad(*f), Err(*want), "{n}");
        }
        assert_eq!(nout(), _f.out);
        // The marks count for nothing without a table.
        let mut ioc = srlim(3, "c", "");
        ioc.overload_lwm = 9;
        assert_eq!(pf_sourcelim_add(&ioc), Ok(()));

        assert_eq!(pf_sourcelim_add(&srlim(1, "a", "t")), Ok(()));
        let tables = nout()[4];
        assert_eq!(tables, _f.out[4] + 1);
        // A refused one gives the count on its table back, and the table if it made it.
        assert_eq!(pf_sourcelim_add(&srlim(1, "b", "t")), Err(Errno::EBUSY));
        assert_eq!(pf_sourcelim_add(&srlim(2, "a", "u")), Err(Errno::EBUSY));
        assert_eq!(nout()[4], tables);
        assert_eq!(got_src(1, false).err(), Some(Errno::ESRCH));
        rollback();
        assert_eq!(main_tables(), 0);
    }

    /// A limiter as it was given, its rate as the C keeps it, and the walk by `next`.
    #[test]
    fn limiters_are_read_back_by_id_and_in_order() {
        let _f = setup();
        for (id, nm) in [(9, "nine"), (1, "one"), (255, "last")] {
            pf_statelim_add(&stlim(id, nm)).unwrap();
            pf_sourcelim_add(&srlim(id, nm, if id == 9 { "over" } else { "" })).unwrap();
        }
        commit();
        let a = got_st(9, false).unwrap();
        assert_eq!((a.id, a.limit), (9, 10));
        assert_eq!((a.rate.limit, a.rate.seconds), (4, 2));
        assert_eq!(a.name, name("nine"));
        let b = got_src(9, false).unwrap();
        assert_eq!((b.id, b.entries, b.limit), (9, 100, 5));
        assert_eq!((b.rate.limit, b.rate.seconds), (10, 1));
        assert_eq!((b.inet_prefix, b.inet6_prefix), (24, 48));
        assert_eq!((b.overload_hwm, b.overload_lwm), (3, 1));
        assert_eq!(b.overload_tblname, name::<PF_TABLE_NAME_SIZE>("over"));
        assert_eq!(b.name, name("nine"));

        let mut ids = Vec::new();
        let (mut st, mut src) = (0, 0);
        while let Ok(x) = got_st(st, true) {
            let y = got_src(src, true).unwrap();
            assert_eq!((x.id, x.name), (y.id, y.name));
            ids.push(x.id);
            (st, src) = (x.id + 1, y.id + 1);
        }
        assert_eq!(ids, [1, 9, 255]);
        assert_eq!(got_src(src, true).err(), Some(Errno::ESRCH));
        assert_eq!(got_st(2, false).err(), Some(Errno::ENOENT));

        locked(|w| {
            let run = pf_statelim_find(&**w, 9).unwrap().run.get(&**w);
            assert_eq!(run.pfstlim_rate_bucket.get(), 2_000_000_000);
            assert_eq!(run.pfstlim_rate_token.get(), 500_000_000);
            let age = getnsecuptime().wrapping_sub(run.pfstlim_rate_ts.get());
            assert!((2_000_000_000..60_000_000_000).contains(&age));
            let lim = active_src(w, 9);
            let run = lim.run.get(&**w);
            assert_eq!(run.pfsrlim_rate_bucket.get(), 1_000_000_000);
            assert_eq!(run.pfsrlim_rate_token.get(), 100_000_000);
            assert_eq!(run.pfsrlim_ipv4_mask.get(), pf4([255, 255, 255, 0]));
        });
        // A commit of nothing takes them all away.
        commit();
        assert_eq!(got_st(0, true).err(), Some(Errno::ENOENT));
        assert_eq!(got_src(0, true).err(), Some(Errno::ESRCH));
    }

    /// A state in the limiters 7 and 9 through a reload that names them, with their counters
    /// kept and their configuration new, and through one that does not, which leaves the state
    /// in neither.
    #[test]
    fn a_reload_keeps_the_states_of_the_limiters_it_names() {
        let f = setup();
        let kif = testpf::TreeKif::new("lim0");
        pf_statelim_add(&stlim(7, "st")).unwrap();
        pf_sourcelim_add(&srlim(9, "src", "over")).unwrap();
        commit();
        let states = [state(&kif), state(&kif)];
        let sr = locked(|w| {
            let st = held(pf_statelim_find(&**w, 7).unwrap());
            let lim = active_src(w, 9);
            let sr = testlim::source(w, &lim, AF_INET, 0, &pf4([10, 0, 0, 7]));
            for s in &states {
                testlim::wire_statelim(w, &st, s);
                testlim::wire_source(w, &sr, s);
            }
            st.run.get(&**w).pfstlim_counters.admitted.set(2);
            lim.run.get(&**w).pfsrlim_counters.admitted.set(2);
            sr
        });
        assert_eq!(nout()[3], f.out[3] + 4);

        let mut ioc = stlim(7, "other");
        ioc.limit = 77;
        ioc.rate = PfiocRate::default();
        pf_statelim_add(&ioc).unwrap();
        let mut ioc = srlim(9, "other2", "over");
        (ioc.entries, ioc.overload_hwm) = (8, 6);
        pf_sourcelim_add(&ioc).unwrap();
        commit();
        let a = got_st(7, false).unwrap();
        assert_eq!((a.limit, a.rate.limit, a.rate.seconds), (77, 0, 0));
        assert_eq!((a.inuse, a.admitted, a.name), (2, 2, name("other")));
        let b = got_src(9, false).unwrap();
        assert_eq!((b.entries, b.overload_hwm, b.name), (8, 6, name("other2")));
        assert_eq!((b.nentries, b.inuse, b.admitted), (1, 2, 2));
        assert_eq!(nout()[..2], [f.out[0] + 1, f.out[1] + 1]);
        assert_eq!(nout()[4], f.out[4] + 1);

        commit();
        locked(|w| {
            for s in &states {
                assert!(s.linkage.get(&**w).is_empty());
            }
            assert!(PF_SOURCE_GC.is_empty(&**w));
        });
        assert_eq!(nout()[3], f.out[3]);
        assert_eq!(PoolArc::count(&sr), 1);
        drop((sr, states));
    }

    /// What `pf_sourcelim_check` refuses is only of a limiter that tracks sources.
    #[test]
    fn a_limiter_with_sources_keeps_its_table_and_prefixes() {
        let _f = setup();
        pf_sourcelim_add(&srlim(9, "src", "over")).unwrap();
        commit();
        let check = |f: &dyn Fn(&mut PfiocSourcelim)| {
            let mut ioc = srlim(9, "src", "over");
            f(&mut ioc);
            pf_sourcelim_add(&ioc).unwrap();
            let r = under(|w, net| pf_sourcelim_check(w, net));
            rollback();
            r
        };
        let changes: [&dyn Fn(&mut PfiocSourcelim); 4] = [
            &|i| i.overload_tblname = name("over2"),
            &|i| i.overload_tblname = name(""),
            &|i| i.inet_prefix = 25,
            &|i| i.inet6_prefix = 0,
        ];
        for f in changes {
            assert_eq!(check(f), Ok(()));
        }
        let sr = locked(|w| {
            let lim = active_src(w, 9);
            testlim::source(w, &lim, AF_INET, 0, &pf4([10, 0, 0, 7]))
        });
        for f in changes {
            assert_eq!(check(f), Err(Errno::EBUSY));
        }
        assert_eq!(check(&|i| i.limit = 1), Ok(()));
        assert_eq!(check(&|i| i.id = 10), Ok(()));
        drop(sr);
        commit();
    }

    /// Four sources of the active limiter 9, in the order `DIOCGETNSOURCE` walks them.
    fn four_sources() -> Vec<PfSourceRef> {
        pf_sourcelim_add(&srlim(9, "src", "")).unwrap();
        commit();
        let mut v = locked(|w| {
            let lim = active_src(w, 9);
            let add = [
                (AF_INET6, 0, pf6([0xfd00, 0, 1, 0, 0, 0, 0, 0])),
                (AF_INET, 1, pf4([10, 0, 1, 0])),
                (AF_INET, 0, pf4([10, 0, 2, 0])),
                (AF_INET, 0, pf4([10, 0, 1, 0])),
            ];
            add.map(|(af, rd, a)| testlim::source(w, &lim, af, rd, &a))
                .to_vec()
        });
        v.sort_by(|a, b| pf_source_ioc_order(a.pfsr_af, a.pfsr_rdomain, &a.pfsr_addr, b));
        v
    }

    fn key_of(sr: &PfSource) -> PfiocSourceEntry {
        PfiocSourceEntry {
            af: sr.pfsr_af,
            rdomain: u32::from(sr.pfsr_rdomain),
            addr: sr.pfsr_addr,
            ..PfiocSourceEntry::default()
        }
    }

    /// The sources a call with room for `room` bytes gives.
    fn read(
        key: &PfiocSourceEntry,
        room: usize,
        next: bool,
    ) -> Result<Vec<PfiocSourceEntry>, Errno> {
        UserPtr::<PfiocSourceEntry>::new(KEY).copyout(key).unwrap();
        let mut ioc = PfiocSource {
            id: 9,
            entry_size: size_of::<PfiocSourceEntry>(),
            key: KEY,
            entries: USER,
            entrieslen: room,
            ..PfiocSource::default()
        };
        pf_source_get(&mut ioc, next)?;
        assert_eq!((ioc.inet_prefix, ioc.inet6_prefix, ioc.limit), (24, 48, 5));
        let n = ioc.entrieslen / size_of::<PfiocSourceEntry>();
        let at = UserPtr::<PfiocSourceEntry>::new(USER);
        Ok((0..n)
            .map(|i| at.checked_add(i).unwrap().copyin().unwrap())
            .collect())
    }

    #[test]
    fn sources_are_read_from_one_on() {
        const ONE: usize = size_of::<PfiocSourceEntry>();
        let _f = setup();
        let srcs = four_sources();
        let same = |got: Vec<PfiocSourceEntry>, want: &[PfSourceRef]| {
            let id = |e: &PfiocSourceEntry| (e.af, e.rdomain, e.addr);
            let want: Vec<_> = want.iter().map(|s| id(&key_of(s))).collect();
            assert_eq!(got.iter().map(id).collect::<Vec<_>>(), want);
        };
        let zero = PfiocSourceEntry::default();
        same(read(&zero, 4 * ONE, true).unwrap(), &srcs);
        same(read(&zero, 9 * ONE, true).unwrap(), &srcs);
        same(read(&zero, 4 * ONE + 1, true).unwrap(), &srcs);
        same(read(&zero, ONE, true).unwrap(), &srcs[..1]);
        for (i, s) in srcs.iter().enumerate() {
            same(read(&key_of(s), 2 * ONE, true).unwrap(), {
                &srcs[i..(i + 2).min(4)]
            });
            same(read(&key_of(s), ONE, false).unwrap(), &srcs[i..=i]);
        }
        // Room that ends inside an entry that is there.
        assert_eq!(read(&zero, 2 * ONE + 1, true).err(), Some(Errno::EMSGSIZE));
        assert_eq!(read(&zero, ONE - 1, true).err(), Some(Errno::EMSGSIZE));
        assert_eq!(read(&zero, ONE, false).err(), Some(Errno::ENOENT));
        let mut past = key_of(&srcs[3]);
        past.addr.addr8[15] = 1;
        assert_eq!(read(&past, ONE, true).err(), Some(Errno::ENOENT));
        // The key's routing domain has 16 bits.
        let mut key = key_of(&srcs[0]);
        key.rdomain += 1 << 16;
        same(read(&key, ONE, false).unwrap(), &srcs[..1]);

        let base = PfiocSource {
            id: 9,
            entry_size: ONE,
            key: KEY,
            entries: USER,
            entrieslen: ONE,
            ..PfiocSource::default()
        };
        UserPtr::<PfiocSourceEntry>::new(KEY)
            .copyout(&zero)
            .unwrap();
        let cases: [(&dyn Fn(&mut PfiocSource), Errno); 6] = [
            (&|i| i.name.fill(1), Errno::ENAMETOOLONG),
            (&|i| (i.entry_size -= 8, i.key = 0).1, Errno::EINVAL),
            (&|i| (i.key = 0, i.id = 8).1, Errno::EFAULT),
            (&|i| i.id = 8, Errno::ESRCH),
            (&|i| i.entries = USER_BASE + USER_LEN - 8, Errno::EFAULT),
            (
                &|i| (i.entries, i.entrieslen) = (USER_BASE + USER_LEN - ONE, 4 * ONE),
                Errno::EFAULT,
            ),
        ];
        for (n, (f, want)) in cases.iter().enumerate() {
            let mut ioc = base;
            f(&mut ioc);
            assert_eq!(pf_source_get(&mut ioc, true), Err(*want), "{n}");
        }
        // Without the memory for them there are none, and the caller's numbers stay.
        let mut ioc = base;
        crate::testutil::fail_pages(0, 1);
        assert_eq!(pf_source_get(&mut ioc, true), Err(Errno::ENOMEM));
        assert_eq!((ioc.entrieslen, ioc.limit), (ONE, 0));
        // Those before the one there is no room for are the caller's all the same.
        UserPtr::<PfiocSourceEntry>::new(USER)
            .copyout(&zero)
            .unwrap();
        ioc.entrieslen = 2 * ONE + 1;
        assert_eq!(pf_source_get(&mut ioc, true), Err(Errno::EMSGSIZE));
        let got = UserPtr::<PfiocSourceEntry>::new(USER).copyin().unwrap();
        same(std::vec![got], &srcs[..1]);
        drop(srcs);
        commit();
    }

    #[test]
    fn a_source_is_cleared_and_its_states_stay() {
        let f = setup();
        let kif = testpf::TreeKif::new("lim0");
        let srcs = four_sources();
        let st = state(&kif);
        locked(|w| testlim::wire_source(w, &srcs[0], &st));
        let b = got_src(9, false).unwrap();
        assert_eq!((b.nentries, b.inuse), (4, 1));

        let kill = |sr: &PfSource| PfiocSourceKill {
            id: 9,
            rdomain: u32::from(sr.pfsr_rdomain),
            af: sr.pfsr_af,
            addr: sr.pfsr_addr,
            ..PfiocSourceKill::default()
        };
        let mut ioc = kill(&srcs[0]);
        ioc.id = 8;
        assert_eq!(pf_source_clr(&ioc), Err(Errno::ESRCH));
        ioc.rmstates = 1;
        assert_eq!(pf_source_clr(&ioc), Err(Errno::EOPNOTSUPP));
        ioc.name.fill(1);
        assert_eq!(pf_source_clr(&ioc), Err(Errno::ENAMETOOLONG));
        let mut ioc = kill(&srcs[0]);
        ioc.rdomain ^= 5;
        assert_eq!(pf_source_clr(&ioc), Err(Errno::ENOENT));

        // One with a state, then one with none.
        for (i, inuse) in [(0, 0), (1, 0)] {
            assert_eq!(pf_source_clr(&kill(&srcs[i])), Ok(()));
            assert_eq!(pf_source_clr(&kill(&srcs[i])), Err(Errno::ENOENT));
            assert_eq!(PoolArc::count(&srcs[i]), 1);
            let b = got_src(9, false).unwrap();
            assert_eq!((b.nentries as usize, b.inuse), (3 - i, inuse));
        }
        locked(|w| {
            assert!(st.linkage.get(&**w).is_empty());
            let lim = active_src(w, 9);
            assert_eq!(lim.pfsrlim_sources.iter(&**w).count(), 2);
            assert_eq!(lim.pfsrlim_ioc_sources.iter(&**w).count(), 2);
            assert_eq!(PF_SOURCE_GC.iter(&**w).count(), 2);
        });
        assert_eq!(nout()[3], f.out[3]);
        drop((srcs, st));
        commit();
    }

    /// The prefix lengths of the addresses in `kt`.
    fn nets(kt: &PfrKtable) -> Vec<u8> {
        let e = testtable::entries(kt);
        assert!(e.iter().all(|a| a.pfra_u == pf4([10, 0, 0, 0])));
        e.iter().map(|a| a.pfra_net).collect()
    }

    /// The source 10.0.0.0 in `rdomain` of the limiter `id`.
    fn kill(id: u32, rdomain: u16) -> PfiocSourceKill {
        PfiocSourceKill {
            id,
            rdomain: u32::from(rdomain),
            af: AF_INET,
            addr: pf4([10, 0, 0, 0]),
            ..PfiocSourceKill::default()
        }
    }

    /// Decision 68 (`docs/OPENBSD_BUGS.md` 830, 832): a source that `DIOCCLRSOURCE` or a
    /// commit takes away takes its address out of the overload table.
    #[test]
    fn a_source_s_end_takes_its_address_out_of_the_overload_table() {
        let _f = setup();
        let kif = testpf::TreeKif::new("lim0");
        let kt = locked(|w| testtable::attached(w, b"over"));
        let mut ioc = srlim(9, "src", "over");
        (ioc.overload_hwm, ioc.overload_lwm) = (1, 1);
        pf_sourcelim_add(&ioc).unwrap();
        commit();
        for cleared in [true, false] {
            let st = [state(&kif), state(&kif)];
            let sr = locked(|w| {
                let lim = active_src(w, 9);
                let sr = testlim::source(w, &lim, AF_INET, 0, &pf4([10, 0, 0, 0]));
                st.iter().for_each(|s| testlim::wire_source(w, &sr, s));
                sr
            });
            assert_eq!(nets(&kt), [24]);
            if cleared {
                pf_source_clr(&kill(9, 0)).unwrap();
            } else {
                commit();
            }
            assert_eq!(nets(&kt), []);
            assert_eq!(locked(|w| sr.run.get(&**w).pfsr_intable.get()), 0);
            drop((sr, st));
        }
        locked(|w| pfr_detach_table(w, &kt));
        drop(kt);
    }

    /// The limiters `ids`, with a mark of one state, are the active ones; 7's prefix is another.
    fn over_limiters(ids: &[u32]) {
        for &id in ids {
            let mut ioc = srlim(id, ["seven", "eight", "nine"][id as usize - 7], "over");
            (ioc.overload_hwm, ioc.overload_lwm) = (1, 1);
            if id == 7 {
                ioc.inet_prefix = 16;
            }
            pf_sourcelim_add(&ioc).unwrap();
        }
        commit();
    }

    /// A source `a` in `rdomain` of the limiter `id`, with `states` states.
    fn used(id: u32, rdomain: u16, a: [u8; 4], states: usize) {
        locked(|w| {
            let lim = active_src(w, id);
            let sr = testlim::source(w, &lim, AF_INET, rdomain, &pf4(a));
            (0..states).for_each(|_| pf_source_used(w, &sr));
        });
    }

    /// The network the tests' sources are, and the overload table's entry for it.
    const NET: [u8; 4] = [10, 0, 0, 0];

    /// `pfr_add_addrs` of [`NET`] to the overload table: what an administrator asks for.
    fn add(flags: i32) {
        let tbl = testtable::table("over", "", 0);
        testtable::add_with(&tbl, &[testtable::addr4(NET, 24, false)], flags).unwrap();
    }

    /// `pfr_set_addrs` of it.
    fn set(flags: i32) {
        locked(|w| {
            let mut t = testtable::table("over", "", 0);
            let mut v = [testtable::addr4(NET, 24, false)];
            pfr_set_addrs(w, &mut t, &mut v[..], 1, &mut 0, flags, 0).unwrap();
        });
    }

    /// `pfr_del_addrs` of it.
    fn del(flags: i32) {
        locked(|w| {
            let mut t = testtable::table("over", "", 0);
            let mut v = [testtable::addr4(NET, 24, false)];
            pfr_del_addrs(w, &mut t, &mut v[..], 1, flags).unwrap();
        });
    }

    /// The address stays when somebody besides the source put it there or wants it there.
    #[test]
    fn an_address_somebody_else_wants_stays_in_the_overload_table() {
        let _f = setup();
        let kt = locked(|w| testtable::attached(w, b"over"));
        let rule = || pfr_insert_kentry(&kt, AF_INET, &pf4(NET), 24, 0).unwrap();
        let clear = |id, rdomain| {
            pf_source_clr(&kill(id, rdomain)).unwrap();
            nets(&kt)
        };
        over_limiters(&[7, 8, 9]);

        // Named before the source went over its mark.
        add(0);
        used(9, 0, NET, 2);
        assert_eq!(clear(9, 0), [24], "the administrator's");
        del(0);
        // Named after.
        let dummy = PFR_FLAG_DUMMY;
        let named: [(&str, &dyn Fn(), bool); 6] = [
            ("an add", &|| add(0), true),
            ("a replace", &|| set(0), true),
            ("a rule's overload", &rule, true),
            ("a dummy add", &|| add(dummy), false),
            ("a dummy replace", &|| set(dummy), false),
            // It leaves its mark on the entry (`docs/OPENBSD_BUGS.md` 510).
            ("a dummy delete", &|| del(dummy), false),
        ];
        for (what, name, stays) in named {
            used(9, 0, NET, 2);
            assert_eq!(nets(&kt), [24], "{what}");
            name();
            assert_eq!(clear(9, 0).len(), usize::from(stays), "{what}");
            del(0);
        }
        // Deleted, and put there again by the administrator.
        used(9, 0, NET, 2);
        del(0);
        add(0);
        assert_eq!(clear(9, 0), [24]);
        del(0);

        // Another limiter's source, over its mark; one that is not is nobody.
        used(9, 0, NET, 2);
        used(8, 0, NET, 2);
        used(8, 4, NET, 1);
        assert_eq!(clear(9, 0), [24], "limiter 8 has it");
        assert_eq!(clear(8, 0), []);
        // The same limiter's in another routing domain, with others between them.
        for (rdomain, a) in [(0, [10, 0, 1, 0]), (2, [10, 0, 1, 0]), (2, [9, 0, 0, 0])] {
            used(9, rdomain, a, 1);
        }
        used(9, 1, NET, 2);
        used(9, u16::MAX, NET, 2);
        assert_eq!(clear(9, 1), [24], "routing domain 65535 has it");
        assert_eq!(clear(9, u16::MAX), []);
        // A limiter with another prefix has another entry.
        used(9, 0, NET, 2);
        used(7, 0, NET, 2);
        assert_eq!(nets(&kt).len(), 2);
        assert_eq!(clear(9, 0), [16]);
        assert_eq!(clear(7, 0), []);

        // A commit: what the limiters that stay have over their marks stays.
        for id in 7..=9 {
            used(id, 0, NET, 2);
        }
        over_limiters(&[8]);
        assert_eq!(nets(&kt), [24]);
        commit();
        assert_eq!(nets(&kt), []);
        locked(|w| pfr_detach_table(w, &kt));
        drop(kt);
    }

    /// The source [`NET`] in `rdomain` of the limiter `id` loses its two states: what is left in
    /// the overload table then. The source goes afterwards.
    fn calm(kt: &PfrKtable, id: u32, rdomain: u16) -> Vec<u8> {
        locked(|w| {
            let lim = active_src(w, id);
            let sr = lim.pfsrlim_ioc_sources.find_by(&**w, |e| {
                pf_source_ioc_order(AF_INET, rdomain, &pf4(NET), e)
            });
            let sr = held(sr.unwrap());
            (0..2).for_each(|_| pf_source_rele(w, &sr));
            assert_eq!(sr.run.get(&**w).pfsr_inuse.get(), 0);
            sr.run.get(&**w).pfsr_empty_ts.set(getuptime() - 1000);
        });
        let left = nets(kt);
        locked(pf_source_purge);
        assert_eq!(
            nets(kt),
            left,
            "a source that ends by itself changes nothing"
        );
        left
    }

    /// Decision 69 (`docs/OPENBSD_BUGS.md` 839): an address that somebody besides the limiters
    /// put in the overload table, before the source went over its mark or after, stays when the
    /// source calms down.
    #[test]
    fn a_calm_source_leaves_the_administrator_s_address() {
        let _f = setup();
        let kt = locked(|w| testtable::attached(w, b"over"));
        over_limiters(&[9]);
        add(0);
        used(9, 0, NET, 2);
        assert_eq!(calm(&kt, 9, 0), [24], "there before");
        del(0);
        let rule = || pfr_insert_kentry(&kt, AF_INET, &pf4(NET), 24, 0).unwrap();
        let named: [(&str, &dyn Fn()); 3] = [
            ("an add", &|| add(0)),
            ("a replace", &|| set(0)),
            ("a rule's overload", &rule),
        ];
        for (what, name) in named {
            used(9, 0, NET, 2);
            name();
            assert_eq!(calm(&kt, 9, 0), [24], "{what}");
            del(0);
        }
        commit();
        locked(|w| pfr_detach_table(w, &kt));
        drop(kt);
    }

    /// The limiters' own address goes with the last source that calms down, and with a low mark
    /// of 0 it stays, as pf.conf(5) says.
    #[test]
    fn a_calm_source_takes_the_limiters_own_address_out() {
        let _f = setup();
        let kt = locked(|w| testtable::attached(w, b"over"));
        over_limiters(&[8, 9]);
        used(9, 0, NET, 2);
        assert_eq!(nets(&kt), [24]);
        assert_eq!(calm(&kt, 9, 0), []);
        // Requests that change nothing name nobody; the delete leaves its mark on the entry
        // (`docs/OPENBSD_BUGS.md` 510).
        for ask in [add, set, del] {
            used(9, 0, NET, 2);
            ask(PFR_FLAG_DUMMY);
            assert_eq!(calm(&kt, 9, 0), []);
        }
        // Two limiters, then two routing domains of one: the last takes it out.
        for (id, rdomain) in [(8, 0), (9, 3)] {
            used(9, 0, NET, 2);
            used(id, rdomain, NET, 2);
            assert_eq!(calm(&kt, 9, 0), [24], "{id} {rdomain}");
            assert_eq!(calm(&kt, id, rdomain), [], "{id} {rdomain}");
        }
        commit();

        let mut ioc = srlim(9, "nine", "over");
        (ioc.overload_hwm, ioc.overload_lwm) = (1, 0);
        pf_sourcelim_add(&ioc).unwrap();
        commit();
        used(9, 0, NET, 2);
        assert_eq!(calm(&kt, 9, 0), [24], "the low mark 0");
        del(0);
        commit();
        locked(|w| pfr_detach_table(w, &kt));
        drop(kt);
    }

    /// `pf_status` as `DIOCGETSTATUS` gives it, from its start to its clearing.
    #[test]
    fn the_status_is_started_read_and_cleared() {
        let _f = setup();
        let before = [
            PF_STATUS.debug.get(),
            PF_STATUS.reass.get(),
            PF_STATUS.hostid.get(),
        ];
        pf_status_init();
        let s = pf_status_read();
        assert_eq!(s.debug, LOG_ERR as u32);
        assert_eq!(s.reass, PF_REASS_ENABLED);
        assert_eq!(s.hostid, PF_STATUS.hostid.get());
        assert_eq!(s.states, PF_STATUS.states());

        PF_STATUS.fcounters.inc(1);
        let n = pf_status_read().fcounters;
        assert!(n[1] >= 1);
        PF_STATUS.counters[2].set(PF_STATUS.counters[2].get() + 5);
        let c = pf_status_read().counters[2];
        assert_eq!(c, PF_STATUS.counters[2].get());
        locked(|w| pf_status_clear(w));
        let s = pf_status_read();
        assert!(s.fcounters.iter().all(|&n| n == 0));
        // Those of the members are the ioctl's to clear.
        assert_eq!(s.counters[2], c);
        PF_STATUS.counters[2].set(c - 5);
        PF_STATUS.debug.set(before[0]);
        PF_STATUS.reass.set(before[1]);
        PF_STATUS.hostid.set(before[2]);
    }
}
/* </TESTS> */

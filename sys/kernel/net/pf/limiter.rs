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
//! pf's state and source limiters (`pf.c`, N8.5e): a limiter by its id, a source limiter's
//! entry for an address, that entry as a table address, and the count of the states each has.
//!
//! A state that a limiter counts has a link ([`PfStateLink`]) on its own list, which owns it,
//! and on the limiter's or the source's. [`pf_unwire_limiters`] takes a dying state off all of
//! them.
//!
//! A source is on its limiter's two trees, which share one reference of it, parked
//! (`PoolArc::park`) by who puts it there (`pf_create_state`); while no state counts in it it
//! is on [`PF_SOURCE_GC`] too, which holds none of its own: [`pf_source_used`] takes it off,
//! [`pf_source_rele`] puts it back, and [`pf_source_purge`] ends the ones that waited long
//! enough, off all three, and gives the reference back.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A source is marked as in its limiter's overload table only when it went in. The C marks
//!   it also when there was no memory for the entry, and so never tries again while the source
//!   is over the mark (`docs/OPENBSD_BUGS.md` 652).
//! - The address of a source taken off its limiter leaves the overload table with it
//!   ([`pf_source_untable`]; decision 68, `docs/OPENBSD_BUGS.md` 830, 832). The step is not the
//!   C's, and neither is its cost: for a source that was over its mark, two lookups at most in
//!   each limiter with the same table for each routing domain it has sources in.
//! - Kept as the C (`docs/OPENBSD_BUGS.md` 839): [`pf_source_rele`] takes the address out under
//!   the low mark whoever put it there.
//!
//! ## Redesign
//! - The part of `pf_remove_state` that unwires the limiters is [`pf_unwire_limiters`]: the
//!   state's links leave it as one list, which is then taken apart, since a link must be off
//!   the limiter's list before its owner frees it (a type: `SecondaryList::remove` gives the
//!   owner's count back). A limiter or a source that is not there is a `panic(9)`, as the C's
//!   `KASSERTMSG` or the null pointer it reads without `DIAGNOSTIC`.
//! - The `pc_lock` around each counter has no reader here (`kstat(4)` is absent, `NKSTAT` 0).
//! - A lookup's key is the key alone (an id, a [`PfSourceKey`]) where the C fills the key
//!   members of a whole limiter or source on its stack; the entry is lent under `PF_LOCK`'s
//!   witness.

use core::cmp::Ordering;

use hal::mem::pool::PoolArc;
use hal::sync::rwlock::{Divisible, Witness};
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{PF_IN, PF_SK_STACK, PF_SK_WIRE, PfAddr, PfrAddr};
use sysdefs::net::socket::{AF_INET, AF_INET6};

use crate::assert::kpanic;
use crate::net::if_::unhandled_af;
use crate::net::pf::pf_table::{
    cell_get, pfr_insert_limiter_kentry, pfr_remove_kentry, pfr_remove_limiter_kentry,
};
use crate::net::pf::pfvar::{PfrKtableRef, pf_addr_compare};
use crate::net::pf::pfvar_priv::{
    PF_SOURCE_GC, PF_SOURCELIM_ID_TREE_ACTIVE, PF_SOURCELIM_LIST_ACTIVE,
    PF_STATE_LINK_TYPE_SOURCELIM, PF_STATE_LINK_TYPE_STATELIM, PF_STATELIM_ID_TREE_ACTIVE,
    PfSource, PfSourceRef, PfSourcelim, PfState, PfStateLink, PfStatelim, PfWrite,
    pf_source_ioc_order,
};
use crate::time::tc::{gettime, getuptime};

/// `pf_statelim_find`: the active state limiter of `id`, under `PF_LOCK`'s witness or a part
/// of it.
pub fn pf_statelim_find<W: Witness + ?Sized>(pf: &W, id: u32) -> Option<&PfStatelim> {
    PF_STATELIM_ID_TREE_ACTIVE.find_by(pf, |e| id.cmp(&e.pfstlim_id))
}

/// `pf_sourcelim_find`: the active source limiter of `id`.
pub fn pf_sourcelim_find(pf: &PfWrite, id: u32) -> Option<&PfSourcelim> {
    PF_SOURCELIM_ID_TREE_ACTIVE.find_by(&**pf, |e| id.cmp(&e.pfsrlim_id))
}

/// `pf_source_pfr_addr`: the source's network as an address of its limiter's overload table.
pub fn pf_source_pfr_addr(pf: &PfWrite, sr: &PfSource) -> PfrAddr {
    let lim = sr.pfsr_parent.run.get(&**pf);
    let mut p = PfrAddr {
        pfra_af: sr.pfsr_af,
        ..PfrAddr::default()
    };
    // A prefix is at most 128: `DIOCADDSOURCELIM` checked it.
    match sr.pfsr_af {
        AF_INET => {
            p.pfra_net = lim.pfsrlim_ipv4_prefix.get() as u8;
            p.pfra_u.set_v4(sr.pfsr_addr.v4());
        }
        AF_INET6 => {
            p.pfra_net = lim.pfsrlim_ipv6_prefix.get() as u8;
            p.pfra_u = sr.pfsr_addr;
        }
        _ => {}
    }
    p
}

/// What `pf_source_key` fills: a source's place in its limiter's tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PfSourceKey {
    /// `pfsr_af`.
    pub af: SaFamily,
    /// `pfsr_rdomain`.
    pub rdomain: u16,
    /// `pfsr_addr`: the network the limiter counts.
    pub addr: PfAddr,
}

impl PfSourceKey {
    /// `pf_source_cmp`'s order of this key against `e`.
    fn order(&self, e: &PfSource) -> Ordering {
        self.af
            .cmp(&e.pfsr_af)
            .then(self.rdomain.cmp(&e.pfsr_rdomain))
            .then_with(|| pf_addr_compare(&self.addr, &e.pfsr_addr, self.af))
    }
}

/// `pf_source_key`: the key of the entry of `srlim` that counts `addr` in `rdomain`: the
/// address under the limiter's mask of its family.
pub fn pf_source_key(
    pf: &PfWrite,
    srlim: &PfSourcelim,
    af: SaFamily,
    rdomain: u16,
    addr: &PfAddr,
) -> PfSourceKey {
    let lim = srlim.run.get(&**pf);
    let mut key = PfAddr::zeroed();
    match af {
        AF_INET => key.set_addr32(0, lim.pfsrlim_ipv4_mask.get().addr32(0) & addr.addr32(0)),
        AF_INET6 => {
            let mask = lim.pfsrlim_ipv6_mask.get();
            for i in 0..4 {
                key.set_addr32(i, mask.addr32(i) & addr.addr32(i));
            }
        }
        _ => unhandled_af(i32::from(af)),
    }
    PfSourceKey {
        af,
        rdomain,
        addr: key,
    }
}

/// `pf_source_find`: the entry of `srlim` for `key`.
pub fn pf_source_find<'a>(
    pf: &'a PfWrite,
    srlim: &'a PfSourcelim,
    key: &PfSourceKey,
) -> Option<&'a PfSource> {
    srlim.pfsrlim_sources.find_by(&**pf, |e| key.order(e))
}

/// `pf_source_used`: one state more in `sr`, which owes the rate one token more. A source with
/// the overload mark's states goes into the limiter's table.
pub fn pf_source_used(w: &mut PfWrite, sr: &PfSourceRef) {
    let run = sr.run.get(&**w);
    let lim = sr.pfsr_parent.run.get(&**w);
    let used = run.pfsr_inuse.get();
    run.pfsr_inuse.set(used.wrapping_add(1));
    let ts = run.pfsr_rate_ts.get();
    run.pfsr_rate_ts
        .set(ts.wrapping_add(lim.pfsrlim_rate_token.get()));

    if used == 0 {
        PF_SOURCE_GC.remove(&mut **w, sr);
        return;
    }
    let overload = &lim.pfsrlim_overload;
    if used < overload.hwm.get() || run.pfsr_intable.get() != 0 {
        return;
    }
    let Some(t) = overload.table.take() else {
        return;
    };
    let p = pf_source_pfr_addr(w, sr);
    if pfr_insert_limiter_kentry(&t, p.pfra_af, &p.pfra_u, p.pfra_net, gettime()).is_ok() {
        run.pfsr_intable.set(1);
    }
    overload.table.set(Some(t));
}

/// `pf_source_rele`: one state less in `sr`. Under the lower mark it leaves the overload
/// table; with no state left it waits for [`pf_source_purge`].
pub fn pf_source_rele(w: &mut PfWrite, sr: &PfSourceRef) {
    let lim = &sr.pfsr_parent;
    let run = sr.run.get(&**w);
    let used = run.pfsr_inuse.get().wrapping_sub(1);
    run.pfsr_inuse.set(used);

    let overload = &lim.run.get(&**w).pfsrlim_overload;
    if run.pfsr_intable.get() != 0
        && used < overload.lwm.get()
        && let Some(t) = overload.table.take()
    {
        let p = pf_source_pfr_addr(w, sr);
        // `ESRCH`: `pfctl -T delete` took it out first.
        let _ = pfr_remove_kentry(w, &t, p.pfra_af, &p.pfra_u, p.pfra_net);
        lim.run.get(&**w).pfsrlim_overload.table.set(Some(t));
        sr.run.get(&**w).pfsr_intable.set(0);
    }

    if used == 0 {
        PF_SOURCE_GC.insert_tail(&mut **w, sr.as_pin());
        let seconds = lim.run.get(&**w).pfsrlim_rate.seconds.get();
        let ts = &sr.run.get(&**w).pfsr_empty_ts;
        ts.set(getuptime() + i64::from(seconds));
    }
}

/// Takes the address of `sr`, a source just off its limiter's trees, out of the overload table
/// it went in: nothing is left that would (decision 68, `docs/OPENBSD_BUGS.md` 830 and 832). It
/// stays when somebody else wants it there: another source over its mark, or whoever named the
/// address besides the limiters.
pub fn pf_source_untable(w: &mut PfWrite, sr: &PfSource) {
    if sr.run.get(&**w).pfsr_intable.replace(0) == 0 {
        return;
    }
    let overload = &sr.pfsr_parent.run.get(&**w).pfsrlim_overload;
    let Some(t) = cell_get(&overload.table) else {
        return;
    };
    let p = pf_source_pfr_addr(w, sr);
    if !another_over(w, &t, &p) {
        pfr_remove_limiter_kentry(w, &t, p.pfra_af, &p.pfra_u, p.pfra_net);
    }
}

/// Whether a source of an active limiter put `p` in its overload table `t`.
fn another_over(w: &PfWrite, t: &PfrKtableRef, p: &PfrAddr) -> bool {
    PF_SOURCELIM_LIST_ACTIVE.iter(&**w).any(|lim| {
        let run = lim.run.get(&**w);
        let net = match p.pfra_af {
            AF_INET => run.pfsrlim_ipv4_prefix.get(),
            _ => run.pfsrlim_ipv6_prefix.get(),
        };
        let table = cell_get(&run.pfsrlim_overload.table);
        net == u32::from(p.pfra_net)
            && table.is_some_and(|o| PoolArc::ptr_eq(&o, t))
            && has_over(w, lim, p)
    })
}

/// Whether a source of `lim` with the address `p`, in any routing domain, is in the overload
/// table: two lookups at most for each domain that has sources, not a walk of them all.
fn has_over(w: &PfWrite, lim: &PfSourcelim, p: &PfrAddr) -> bool {
    let mut rdomain = 0;
    loop {
        // The source of `p` in `rdomain`, or the next one there is.
        let next = lim.pfsrlim_ioc_sources.nfind_by(&**w, |e| {
            pf_source_ioc_order(p.pfra_af, rdomain, &p.pfra_u, e)
        });
        let Some(e) = next.filter(|e| e.pfsr_af == p.pfra_af) else {
            return false;
        };
        if e.pfsr_rdomain != rdomain {
            rdomain = e.pfsr_rdomain;
            continue;
        }
        if e.pfsr_addr == p.pfra_u && e.run.get(&**w).pfsr_intable.get() != 0 {
            return true;
        }
        let Some(after) = rdomain.checked_add(1) else {
            return false;
        };
        rdomain = after;
    }
}

/// The first source from `sr` on of [`PF_SOURCE_GC`] that has waited long enough at `now`: a
/// handle of its own, since what follows changes the list.
fn first_over(w: &PfWrite, now: i64, sr: Option<&PfSource>) -> Option<PfSourceRef> {
    let mut sr = sr;
    while let Some(s) = sr {
        let seconds = s.pfsr_parent.run.get(&**w).pfsrlim_rate.seconds.get();
        if now > s.run.get(&**w).pfsr_empty_ts.get() + i64::from(seconds) + 1 {
            // Every source is an item of `PF_SOURCE_PL`, which is recorded.
            return PoolArc::from_ref(s);
        }
        sr = PF_SOURCE_GC.next(&**w, s);
    }
    None
}

/// `pf_source_purge`: frees the sources that have had no state for longer than their
/// limiter's rate remembers.
pub fn pf_source_purge(w: &mut PfWrite) {
    let now = getuptime();
    let mut next = first_over(w, now, PF_SOURCE_GC.first(&**w));
    while let Some(sr) = next {
        next = first_over(w, now, PF_SOURCE_GC.next(&**w, &sr));
        PF_SOURCE_GC.remove(&mut **w, &sr);
        let lim = &sr.pfsr_parent;
        lim.pfsrlim_sources.remove(&mut **w, &sr);
        lim.pfsrlim_ioc_sources.remove(&mut **w, &sr);
        let n = &lim.run.get(&**w).pfsrlim_nsources;
        n.set(n.get().wrapping_sub(1));
        // The trees' reference; the last is `sr`'s own.
        drop(PoolArc::drop_parked(&*sr));
    }
}

/// `pf_remove_state`'s part over the state's links: `st` counts no more in the limiters it was
/// wired to, and its links are freed. A state with none (or unwired already) is left.
pub fn pf_unwire_limiters(w: &mut PfWrite, st: &PfState) {
    let mut links = core::mem::take(st.linkage.get_mut(&mut **w));
    while let Some(pfl) = links.first() {
        match pfl.pfl_type {
            PF_STATE_LINK_TYPE_STATELIM => unwire_statelim(w, st, pfl),
            PF_STATE_LINK_TYPE_SOURCELIM => unwire_sourcelim(w, st, pfl),
            t => kpanic(format_args!("pf_remove_state: unexpected link type {t}")),
        }
        drop(links.pop());
    }
}

/// Takes the link `pfl` of `st` off its state limiter.
fn unwire_statelim(w: &mut PfWrite, st: &PfState, pfl: &PfStateLink) {
    let id = u32::from(st.conf.statelim);
    // The limiter is lent by one part of the witness, its list written by the other.
    let [mut pf, find] = w.split::<2>();
    let Some(lim) = pf_statelim_find(&find, id) else {
        kpanic(format_args!("pf_remove_state: cannot find statelim {id}"));
    };
    let inuse = &lim.run.get(&pf).pfstlim_inuse;
    inuse.set(inuse.get().wrapping_sub(1));
    drop(lim.pfstlim_states.get_mut(&mut pf).remove(pfl));
}

/// Takes the link `pfl` of `st` off its source in its source limiter.
fn unwire_sourcelim(w: &mut PfWrite, st: &PfState, pfl: &PfStateLink) {
    let id = u32::from(st.conf.sourcelim);
    // The source of the packet that made the state, before any translation.
    let (side, src) = if st.conf.direction == PF_IN {
        (PF_SK_WIRE, 0)
    } else {
        (PF_SK_STACK, 1)
    };
    let sr = pf_sourcelim_find(w, id)
        .zip(st.key[side].get())
        .and_then(|(lim, k)| {
            let key = pf_source_key(w, lim, k.af, k.rdomain, &k.addr[src]);
            // A handle of its own: its release changes the list that lends it.
            PoolArc::from_ref(pf_source_find(w, lim, &key)?)
        });
    let Some(sr) = sr else {
        kpanic(format_args!("pf_remove_state: cannot find source in {id}"));
    };
    let inuse = &sr.pfsr_parent.run.get(&**w).pfsrlim_counters.inuse;
    inuse.set(inuse.get().wrapping_sub(1));
    pf_source_rele(w, &sr);
    drop(sr.pfsr_states.get_mut(&mut **w).remove(pfl));
}

/// The limiters' fixture: one of each kind, a source, and a state wired to them as
/// `pf_create_state` does it.
#[cfg(test)]
pub(crate) mod testlim {
    use hal::ds::owned::{Member, OwnedEntry, SecondaryEntry};
    use hal::mem::pool::{PR_NOWAIT, PoolArc};
    use sysdefs::base::types::SaFamily;
    use sysdefs::net::pfvar::PfAddr;

    use super::{pf_source_key, pf_source_used};
    use crate::net::pf::pfvar_priv::{
        PF_SOURCE_GC, PF_SOURCE_PL, PF_SOURCELIM_ID_TREE_ACTIVE, PF_SOURCELIM_PL, PF_STATE_LINK_PL,
        PF_STATE_LINK_TYPE_SOURCELIM, PF_STATE_LINK_TYPE_STATELIM, PF_STATELIM_ID_TREE_ACTIVE,
        PF_STATELIM_PL, PfSource, PfSourceRef, PfSourcelim, PfSourcelimRef, PfStateLink,
        PfStateLinkage, PfStateRef, PfStatelim, PfStatelimRef, PfWrite,
    };
    use crate::time::tc::getuptime;

    /// An active state limiter.
    pub(crate) fn statelim(w: &mut PfWrite, id: u32) -> PfStatelimRef {
        let lim = PF_STATELIM_PL.get_homed(PR_NOWAIT, || PfStatelim::new(id));
        let lim = lim.unwrap();
        let other = PF_STATELIM_ID_TREE_ACTIVE.insert(&mut **w, lim.as_pin());
        assert!(other.is_none());
        lim
    }

    /// An active source limiter that tells an IPv4 source by its first three bytes.
    pub(crate) fn sourcelim(w: &mut PfWrite, id: u32) -> PfSourcelimRef {
        let lim = PF_SOURCELIM_PL.get_homed(PR_NOWAIT, || PfSourcelim::new(id));
        let lim = lim.unwrap();
        let mut m = PfAddr::zeroed();
        m.addr8[..3].fill(0xff);
        let run = lim.run.get(&**w);
        run.pfsrlim_ipv4_mask.set(m);
        run.pfsrlim_ipv4_prefix.set(24);
        let other = PF_SOURCELIM_ID_TREE_ACTIVE.insert(&mut **w, lim.as_pin());
        assert!(other.is_none());
        lim
    }

    /// Takes the two limiters away; no source and no state is left in them.
    pub(crate) fn gone(w: &mut PfWrite, st: &PfStatelim, src: &PfSourcelim) {
        assert!(src.pfsrlim_sources.is_empty(&**w) && src.pfsrlim_ioc_sources.is_empty(&**w));
        PF_STATELIM_ID_TREE_ACTIVE.remove(&mut **w, st);
        PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut **w, src);
    }

    /// A new source of `lim`, with no state yet.
    pub(crate) fn source(
        w: &mut PfWrite,
        lim: &PfSourcelimRef,
        af: SaFamily,
        rdomain: u16,
        addr: &PfAddr,
    ) -> PfSourceRef {
        let key = pf_source_key(w, lim, af, rdomain, addr);
        let sr = PF_SOURCE_PL.get_homed(PR_NOWAIT, || {
            PfSource::new(lim.clone(), key.af, key.rdomain, key.addr)
        });
        let sr = sr.unwrap();
        assert!(lim.pfsrlim_sources.insert(&mut **w, sr.as_pin()).is_none());
        assert!(
            lim.pfsrlim_ioc_sources
                .insert(&mut **w, sr.as_pin())
                .is_none()
        );
        PoolArc::park(&sr);
        sr.run.get(&**w).pfsr_empty_ts.set(getuptime());
        PF_SOURCE_GC.insert_tail(&mut **w, sr.as_pin());
        let n = &lim.run.get(&**w).pfsrlim_nsources;
        n.set(n.get() + 1);
        sr
    }

    /// A link of `type_` on `st`'s list, and its membership for the limiter's.
    fn link(w: &mut PfWrite, st: &PfStateRef, type_: u32) -> Member<PfStateLinkage> {
        let pfl = PF_STATE_LINK_PL.get(PR_NOWAIT, || PfStateLink {
            pfl_linkage: OwnedEntry::new(),
            pfl_link: SecondaryEntry::new(),
            pfl_state: st.clone(),
            pfl_type: type_,
        });
        let links = st.linkage.get_mut(&mut **w);
        links.push(pfl.unwrap());
        Member::counted(links.last().unwrap())
    }

    /// `st`, made with `lim`'s id in its `statelim`, counts in it.
    pub(crate) fn wire_statelim(w: &mut PfWrite, lim: &PfStatelim, st: &PfStateRef) {
        assert_eq!(u32::from(st.conf.statelim), lim.pfstlim_id);
        let inuse = &lim.run.get(&**w).pfstlim_inuse;
        inuse.set(inuse.get() + 1);
        let m = link(w, st, PF_STATE_LINK_TYPE_STATELIM);
        lim.pfstlim_states.get_mut(&mut **w).push_tail(m);
    }

    /// `st`, made with the id of `sr`'s limiter in its `sourcelim`, counts in `sr`.
    pub(crate) fn wire_source(w: &mut PfWrite, sr: &PfSourceRef, st: &PfStateRef) {
        assert_eq!(u32::from(st.conf.sourcelim), sr.pfsr_parent.pfsrlim_id);
        pf_source_used(w, sr);
        let inuse = &sr.pfsr_parent.run.get(&**w).pfsrlim_counters.inuse;
        inuse.set(inuse.get() + 1);
        let m = link(w, st, PF_STATE_LINK_TYPE_SOURCELIM);
        sr.pfsr_states.get_mut(&mut **w).push_tail(m);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{PF_OUT, PFRKE_PLAIN};

    use super::*;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_table::{PFR_KENTRY_PL, pfr_kentry_byaddr};
    use crate::net::pf::pf_table_ioctl::pfr_detach_table;
    use crate::net::pf::pf_table_ioctl::testtable::{self, pf4};
    use crate::net::pf::pfvar::{PfiKifRef, PfrKtableRef};
    use crate::net::pf::pfvar_priv::{
        PF_SOURCE_PL, PF_SOURCELIM_PL, PF_STATE_LINK_PL, PF_STATE_PL, PF_STATELIM_PL,
        PfSourcelimRef, PfStateConf, PfStateHandles, PfStateRef, pf_lock, pf_source_cmp, testpf,
    };
    use crate::net::pf::state::{pf_state_key_attach, pf_state_key_detach};

    fn sourcelim(id: u32) -> PfSourcelimRef {
        PF_SOURCELIM_PL
            .get_homed(PR_NOWAIT, || PfSourcelim::new(id))
            .unwrap()
    }

    #[test]
    fn a_limiter_is_found_by_its_id() {
        let _t = testpf::setup();
        let ids = [7u32, 1, 255, 40];
        let st: Vec<_> = ids
            .iter()
            .map(|&i| {
                PF_STATELIM_PL
                    .get_homed(PR_NOWAIT, || PfStatelim::new(i))
                    .unwrap()
            })
            .collect();
        let src: Vec<_> = ids.iter().map(|&i| sourcelim(i)).collect();
        let mut pf = pf_lock();
        for (a, b) in st.iter().zip(&src) {
            assert!(
                PF_STATELIM_ID_TREE_ACTIVE
                    .insert(&mut *pf, a.as_pin())
                    .is_none()
            );
            assert!(
                PF_SOURCELIM_ID_TREE_ACTIVE
                    .insert(&mut *pf, b.as_pin())
                    .is_none()
            );
        }
        for (i, &id) in ids.iter().enumerate() {
            assert!(core::ptr::eq(pf_statelim_find(&*pf, id).unwrap(), &*st[i]));
            assert!(core::ptr::eq(pf_sourcelim_find(&pf, id).unwrap(), &*src[i]));
        }
        assert!(pf_statelim_find(&*pf, 2).is_none());
        assert!(pf_sourcelim_find(&pf, 0).is_none());
        for (a, b) in st.iter().zip(&src) {
            PF_STATELIM_ID_TREE_ACTIVE.remove(&mut *pf, a);
            PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut *pf, b);
        }
    }

    /// Seeded sources: an address finds the entry of its network, family and routing domain,
    /// in the order the tree's own comparator keeps.
    #[test]
    fn a_source_is_found_by_its_network() {
        let _t = testpf::setup();
        let lim = sourcelim(1);
        let mut pf = pf_lock();
        {
            let run = lim.run.get(&*pf);
            let mut m = PfAddr::zeroed();
            m.addr8[..3].fill(0xff);
            run.pfsrlim_ipv4_mask.set(m);
            run.pfsrlim_ipv4_prefix.set(24);
            m = PfAddr::zeroed();
            m.addr8[..6].fill(0xff);
            run.pfsrlim_ipv6_mask.set(m);
            run.pfsrlim_ipv6_prefix.set(48);
        }
        let mut r = Rng(3);
        let addr = |r: &mut Rng| {
            let mut a = PfAddr::zeroed();
            for b in &mut a.addr8 {
                *b = (r.next() % 3) as u8;
            }
            a
        };
        let mut sources: Vec<(PfSourceKey, PoolArc<PfSource>)> = Vec::new();
        for _ in 0..300 {
            let af = if r.below(2) == 0 { AF_INET } else { AF_INET6 };
            let (rd, a) = (r.below(2) as u16, addr(&mut r));
            let key = pf_source_key(&pf, &lim, af, rd, &a);
            let n = if af == AF_INET { 3 } else { 6 };
            assert_eq!(key.addr.addr8[..n], a.addr8[..n]);
            assert!(key.addr.addr8[n..].iter().all(|&b| b == 0));
            let want = sources.iter().find(|(k, _)| *k == key).map(|(_, s)| s);
            let got = pf_source_find(&pf, &lim, &key);
            assert_eq!(got.is_some(), want.is_some());
            if let (Some(g), Some(w)) = (got, want) {
                assert!(core::ptr::eq(g, &**w));
                continue;
            }
            let s = PF_SOURCE_PL
                .get_homed(PR_NOWAIT, || {
                    PfSource::new(lim.clone(), key.af, key.rdomain, key.addr)
                })
                .unwrap();
            for (k, o) in &sources {
                assert_eq!(k.order(&s), pf_source_cmp(o, &s));
            }
            assert!(lim.pfsrlim_sources.insert(&mut *pf, s.as_pin()).is_none());
            sources.push((key, s));
        }
        assert!(sources.len() > 50);
        for (k, s) in &sources {
            let p = pf_source_pfr_addr(&pf, s);
            let net = if k.af == AF_INET { 24 } else { 48 };
            assert_eq!((p.pfra_af, p.pfra_net, p.pfra_u), (k.af, net, k.addr));
            assert_eq!((p.pfra_not, p.pfra_weight, p.pfra_ifname[0]), (0, 0, 0));
            lim.pfsrlim_sources.remove(&mut *pf, s);
        }
        drop(sources);
        assert_eq!(PoolArc::count(&lim), 1);
    }

    /// The overload table `over`, with entries.
    fn over(w: &mut PfWrite) -> PfrKtableRef {
        testtable::attached(w, b"over")
    }

    /// A source of 10.0.0.0/24 in a limiter with `kt`, in from three states, out under two.
    fn marked(w: &mut PfWrite, kt: &PfrKtableRef) -> (PfSourcelimRef, PfSourceRef) {
        let lim = testlim::sourcelim(w, 3);
        let run = lim.run.get(&**w);
        run.pfsrlim_overload.table.set(Some(kt.clone()));
        run.pfsrlim_overload.hwm.set(3);
        run.pfsrlim_overload.lwm.set(2);
        run.pfsrlim_rate.seconds.set(5);
        run.pfsrlim_rate_token.set(1000);
        let sr = testlim::source(w, &lim, AF_INET, 0, &pf4([10, 0, 0, 7]));
        (lim, sr)
    }

    /// Takes a source with no state, and its limiter, away.
    fn unmark(w: &mut PfWrite, lim: &PfSourcelimRef, sr: PfSourceRef) {
        sr.run.get(&**w).pfsr_empty_ts.set(getuptime() - 7);
        pf_source_purge(w);
        assert_eq!(PoolArc::count(&sr), 1);
        drop(sr);
        let table = lim.run.get(&**w).pfsrlim_overload.table.take();
        pfr_detach_table(w, &table.unwrap());
        PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut **w, lim);
    }

    /// Each state owes the rate a token; the source is in the table from the state after the
    /// high mark until it is under the low one, and on the list of empty ones while it has
    /// no state.
    #[test]
    fn a_source_goes_in_the_overload_table_and_out_by_its_marks() {
        let _t = testtable::setup();
        let mut w = pf_lock();
        let kt = over(&mut w);
        let (lim, sr) = marked(&mut w, &kt);
        let there = || pfr_kentry_byaddr(&kt, &pf4([10, 0, 0, 200]), AF_INET, false);
        let empty = |w: &PfWrite| PF_SOURCE_GC.first(&**w).is_some();
        assert!(empty(&w));
        // The states before, and whether the source is in the table with one more.
        for (n, want) in [(0, false), (1, false), (2, false), (3, true), (4, true)] {
            pf_source_used(&mut w, &sr);
            let run = sr.run.get(&*w);
            assert_eq!(run.pfsr_inuse.get(), n + 1);
            assert_eq!(run.pfsr_rate_ts.get(), 1000 * u64::from(n + 1));
            assert_eq!((there(), run.pfsr_intable.get() != 0), (want, want), "{n}");
            assert!(!empty(&w));
        }
        for (n, want) in [(4, true), (3, true), (2, true), (1, false), (0, false)] {
            let now = getuptime();
            pf_source_rele(&mut w, &sr);
            let run = sr.run.get(&*w);
            assert_eq!(run.pfsr_inuse.get(), n);
            assert_eq!((there(), run.pfsr_intable.get() != 0), (want, want), "{n}");
            assert_eq!(empty(&w), n == 0);
            if n == 0 {
                assert!(run.pfsr_empty_ts.get() - now >= 5);
            }
        }
        // The limiter kept its table through it all.
        unmark(&mut w, &lim, sr);
        assert_eq!(PoolArc::count(&lim), 1);
    }

    /// Without memory for its entry a source is not in the table, and the next state tries
    /// again (`docs/OPENBSD_BUGS.md` 652).
    #[test]
    fn a_source_that_did_not_fit_the_table_tries_again() {
        let _t = testtable::setup();
        let mut w = pf_lock();
        let kt = over(&mut w);
        let (lim, sr) = marked(&mut w, &kt);
        let intable = |w: &PfWrite| {
            let there = pfr_kentry_byaddr(&kt, &pf4([10, 0, 0, 7]), AF_INET, false);
            assert_eq!(sr.run.get(&**w).pfsr_intable.get() != 0, there);
            there
        };
        for _ in 0..3 {
            pf_source_used(&mut w, &sr);
        }
        let pool = &PFR_KENTRY_PL[usize::from(PFRKE_PLAIN)];
        let out = u32::try_from(pool.nout()).unwrap();
        pool.set_hardlimit(out).unwrap();
        pf_source_used(&mut w, &sr);
        let full = intable(&w);
        pool.set_hardlimit(u32::MAX).unwrap();
        assert!(!full);
        pf_source_used(&mut w, &sr);
        assert!(intable(&w));
        // An entry `pfctl` deleted meanwhile is no error.
        pfr_remove_kentry(&mut w, &kt, AF_INET, &pf4([10, 0, 0, 0]), 24).unwrap();
        for _ in 0..5 {
            pf_source_rele(&mut w, &sr);
        }
        assert!(!intable(&w));
        unmark(&mut w, &lim, sr);
    }

    /// The sources that waited long enough go, wherever they are on the list; the others stay.
    #[test]
    fn an_empty_source_goes_after_its_limiter_s_time() {
        let _t = testpf::setup();
        let nout = PF_SOURCE_PL.nout();
        let mut w = pf_lock();
        let [short, long] = [1, 2].map(|i| testlim::sourcelim(&mut w, i));
        short.run.get(&*w).pfsrlim_rate.seconds.set(2);
        long.run.get(&*w).pfsrlim_rate.seconds.set(100);
        // A source goes past `seconds + 1` more than its stamp: how long ago that is, and
        // whether it goes.
        let ages = [
            (&short, 4, true),
            (&short, 0, false),
            (&short, 3, false),
            (&long, 4, false),
            (&long, 102, true),
            (&short, 50, true),
            (&short, 51, true),
        ];
        let now = getuptime();
        let mut kept = Vec::new();
        for (i, (lim, age, goes)) in (0u8..).zip(ages) {
            let sr = testlim::source(&mut w, lim, AF_INET, 0, &pf4([10, 0, i, 1]));
            sr.run.get(&*w).pfsr_empty_ts.set(now - age);
            if !goes {
                kept.push(sr);
            }
        }
        let busy = testlim::source(&mut w, &short, AF_INET, 0, &pf4([10, 9, 9, 9]));
        pf_source_used(&mut w, &busy);
        busy.run.get(&*w).pfsr_empty_ts.set(now - 1000);
        assert_eq!(PF_SOURCE_PL.nout(), nout + 8);
        // The clock may move on by a second here: none is within it of its limit but the
        // three-second one, set again.
        kept[1].run.get(&*w).pfsr_empty_ts.set(getuptime() - 2);
        pf_source_purge(&mut w);
        assert_eq!(PF_SOURCE_PL.nout(), nout + 4);
        let left: Vec<_> = PF_SOURCE_GC
            .iter(&*w)
            .map(|s| s.pfsr_addr.addr8[2])
            .collect();
        assert_eq!(left, [1, 2, 3]);
        let sources = |lim: &PfSourcelim| {
            let n = lim.pfsrlim_sources.iter(&*w).count();
            assert_eq!(lim.pfsrlim_ioc_sources.iter(&*w).count(), n);
            assert_eq!(lim.run.get(&*w).pfsrlim_nsources.get() as usize, n);
            n
        };
        assert_eq!((sources(&short), sources(&long)), (3, 1));
        pf_source_rele(&mut w, &busy);
        kept.push(busy);
        for sr in &kept {
            sr.run.get(&*w).pfsr_empty_ts.set(getuptime() - 1000);
        }
        pf_source_purge(&mut w);
        assert!(kept.iter().all(|sr| PoolArc::count(sr) == 1));
        drop(kept);
        assert_eq!(PF_SOURCE_PL.nout(), nout);
        for lim in [short, long] {
            PF_SOURCELIM_ID_TREE_ACTIVE.remove(&mut *w, &lim);
            assert_eq!(PoolArc::count(&lim), 1);
        }
    }

    /// A state of the limiters 7 (states) and 9 (sources), of direction `dir`.
    fn state(kif: &PfiKifRef, dir: u8) -> PfStateRef {
        let conf = PfStateConf {
            direction: dir,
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
            src_nodes: OwnedList::new(),
        };
        PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap()
    }

    /// A state in from a source, one out from another and a third of the first's: each
    /// leaves its own limiter and its own source, found by the key of the side it came from.
    #[test]
    fn a_dying_state_leaves_its_limiters() {
        let _t = testpf::setup();
        let (links, states) = (PF_STATE_LINK_PL.nout(), PF_STATE_PL.nout());
        let kif = testpf::kif("em0");
        let mut w = pf_lock();
        let lim = testlim::statelim(&mut w, 7);
        let src = testlim::sourcelim(&mut w, 9);
        let v4 = |a: [u8; 4]| u32::from_ne_bytes(a);
        let (a, b, far) = ([10, 0, 1, 1], [10, 0, 2, 1], [192, 0, 2, 1]);
        // In: the wire key's first address. Out: the stack key's second.
        let made = [
            (PF_IN, PF_SK_WIRE, testpf::key(v4(a), 1, v4(far), 80, 1), a),
            (
                PF_OUT,
                PF_SK_STACK,
                testpf::key(v4(far), 80, v4(b), 1, 2),
                b,
            ),
            (PF_IN, PF_SK_WIRE, testpf::key(v4(a), 2, v4(far), 80, 3), a),
        ];
        let sources = [a, b].map(|x| testlim::source(&mut w, &src, AF_INET, 0, &pf4(x)));
        let sts = made.map(|(dir, side, key, from)| {
            let st = state(&kif, dir);
            let mut sw = w.state_write();
            assert!(pf_state_key_attach(&mut sw, key, &st, side).is_some());
            drop(sw);
            testlim::wire_statelim(&mut w, &lim, &st);
            testlim::wire_source(&mut w, &sources[usize::from(from == b)], &st);
            assert_eq!(
                PoolArc::count(&st),
                4,
                "the test's, the item's and the two links'"
            );
            st
        });
        assert_eq!(PF_STATE_LINK_PL.nout(), links + 6);
        // What is left: the limiter's states, the source limiter's, each source's.
        let counts = |w: &PfWrite| {
            let on = lim.pfstlim_states.get(&**w).iter().count();
            let n = lim.run.get(&**w).pfstlim_inuse.get();
            assert_eq!(on, n as usize);
            let per = [0, 1].map(|i| {
                let sr = &sources[i];
                let on = sr.pfsr_states.get(&**w).iter().count();
                assert_eq!(on, sr.run.get(&**w).pfsr_inuse.get() as usize);
                on
            });
            let inuse = src.run.get(&**w).pfsrlim_counters.inuse.get();
            (on, inuse, per)
        };
        assert_eq!(counts(&w), (3, 3, [2, 1]));
        for (st, want) in sts
            .iter()
            .zip([(2, 2, [1, 1]), (1, 1, [1, 0]), (0, 0, [0, 0])])
        {
            pf_unwire_limiters(&mut w, st);
            assert_eq!(counts(&w), want);
            // Twice is once.
            pf_unwire_limiters(&mut w, st);
            assert_eq!(counts(&w), want);
            assert_eq!(PoolArc::count(st), 2);
        }
        assert_eq!(PF_STATE_LINK_PL.nout(), links);
        assert_eq!(PF_SOURCE_GC.iter(&*w).count(), 2);
        for sr in &sources {
            sr.run.get(&*w).pfsr_empty_ts.set(getuptime() - 1000);
        }
        pf_source_purge(&mut w);
        drop(sources);
        testlim::gone(&mut w, &lim, &src);
        let mut sw = w.state_write();
        for st in &sts {
            for i in [PF_SK_WIRE, PF_SK_STACK] {
                drop(pf_state_key_detach(&mut sw, st, i));
            }
        }
        drop(sw);
        drop(sts);
        assert_eq!(PF_STATE_PL.nout(), states);
    }

    #[test]
    #[should_panic(expected = "unhandled af")]
    fn a_source_of_another_family_is_a_panic() {
        let _t = testpf::setup();
        let pf = pf_lock();
        pf_source_key(&pf, &sourcelim(1), 7, 0, &PfAddr::zeroed());
    }
}
/* </TESTS> */

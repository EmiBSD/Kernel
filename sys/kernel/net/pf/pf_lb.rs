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
 * Copyright (c) 2002 - 2008 Henning Brauer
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
//! pf's address pools (`pf_lb.c`): the states each address of a `least-states` pool has. What a
//! removed state gives back is here (N8.5e); the choice of an address and a port is N8.5g's.
//! Until N8.7 `bsd`'s file runs.
//!
//! Upstream: sys/net/pf_lb.c @ 3ce1f3f79392
//! LZ: sys/net/pf_lb.rs@e8249449d905
//!
//! ## Deviations
//! None.
//!
//! ## Redesign
//! - `pf_postprocess_addr` and `pf_pool_states_decrease_addr` answer nothing: the C's 0 or 1
//!   has no reader (`pf_remove_state` alone calls the first, and drops it). A count that was
//!   not there is logged, as in the C.
//! - The C walks a state's match rules from the last that matched, at the list's head; the
//!   list has them in the order they matched, so the walk goes back from its tail.
//! - The table of a pool is the handle its address holds, a table's or a dynamic address's:
//!   the two copies of the C's code are one.

use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    PF_ADDR_NONE, PF_IN, PF_POOL_LEASTSTATES, PF_POOL_TYPEMASK, PF_SK_STACK, PF_SK_WIRE, PfAddr,
    PfPoolWire,
};

use crate::base::log::{LOG_DEBUG, LOG_INFO};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table::pfr_states_decrease;
use crate::net::pf::pfvar::{PfAddrHandle, PfPool, PfRule};
use crate::net::pf::pfvar_priv::{PfState, PfWrite};
use crate::net::pf::state::PfHost;

/// A pool of a rule: its configuration and the object its address names.
type Pool<'a> = (&'a PfPoolWire, &'a PfPool);

/// Whether the rule that has the pool uses it.
fn used(pool: Pool<'_>) -> Option<Pool<'_>> {
    (pool.0.addr.type_ != PF_ADDR_NONE).then_some(pool)
}

/// The pool, when it picks the address that has the fewest states.
fn least_states(pool: Pool<'_>) -> Option<&PfAddrHandle> {
    (pool.0.opts & PF_POOL_TYPEMASK == PF_POOL_LEASTSTATES).then_some(&pool.1.addr)
}

/// `pf_postprocess_addr`: `st` is being removed, so the addresses `least-states` pools gave
/// it, its translations' and its route's, have one state less.
pub fn pf_postprocess_addr(w: &PfWrite, st: &PfState) {
    fn nat(r: &PfRule) -> Option<Pool<'_>> {
        used((&r.wire.nat, &r.nat))
    }
    fn rdr(r: &PfRule) -> Option<Pool<'_>> {
        used((&r.wire.rdr, &r.rdr))
    }
    let last = st.natrule.as_deref();
    let (mut natpl, mut rdrpl) = (last.and_then(nat), last.and_then(rdr));
    // The rest may come from `match` rules before the last one, the latest first.
    let mut item = st.match_rules.last();
    while let Some(ri) = item
        && (natpl.is_none() || rdrpl.is_none())
    {
        natpl = natpl.or_else(|| nat(&ri.r));
        rdrpl = rdrpl.or_else(|| rdr(&ri.r));
        item = st.match_rules.prev(ri);
    }

    // The key of the side the translated packet is on, and where its source is in it.
    let (side, src) = if st.conf.direction == PF_IN {
        (PF_SK_STACK, 0)
    } else {
        (PF_SK_WIRE, 1)
    };
    // `pf_state_insert` attached both keys to every state there is.
    let Some(sk) = st.key[side].get() else {
        return;
    };
    let route = used((&st.rule.wire.route, &st.rule.route));
    for (pool, addr) in [
        (natpl, &sk.addr[src]),
        (rdrpl, &sk.addr[1 - src]),
        (route, &st.conf.rt_addr),
    ] {
        if let Some(h) = pool.and_then(least_states) {
            pf_pool_states_decrease_addr(w, h, sk.af, addr);
        }
    }
}

/// `pf_pool_states_decrease_addr`: the address `addr` of the pool whose address is `h` has
/// one state less. A pool of one network counts none.
pub fn pf_pool_states_decrease_addr(w: &PfWrite, h: &PfAddrHandle, af: SaFamily, addr: &PfAddr) {
    let kt = match h {
        PfAddrHandle::Tbl(kt) => kt,
        PfAddrHandle::Dyn(d) => &d.pfid_kt,
        PfAddrHandle::None => return,
    };
    let host = PfHost(addr, 0, af);
    match pfr_states_decrease(w, kt, addr, af) {
        Some(n) => dpfprintf(
            LOG_INFO,
            format_args!(
                "pf_pool_states_decrease_addr: selected address {host} decreased state count to {n}"
            ),
        ),
        None => dpfprintf(
            LOG_DEBUG,
            format_args!(
                "pf_pool_states_decrease_addr: selected address {host}. Failed to decrease count!"
            ),
        ),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::{OwnedEntry, OwnedList};
    use hal::mem::pool::PR_WAITOK;
    use sysdefs::net::pfvar::{
        PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_TABLE, PF_OUT, PFR_TFLAG_ACTIVE,
        PFR_TFLAG_COUNTERS, PfRuleWire, PfrTable,
    };
    use sysdefs::net::socket::AF_INET;

    use super::*;
    use crate::net::pf::pf_table::{pfr_insert_kentry, pfr_states_increase};
    use crate::net::pf::pf_table_ioctl::testtable;
    use crate::net::pf::pfvar::{
        PF_RULE_ITEM_PL, PFI_ADDR_PL, PFR_KTABLE_PL, PfRuleItem, PfRuleRef, PfiDynaddr, PfrKtable,
        PfrKtableRef,
    };
    use crate::net::pf::pfvar_priv::{
        PF_STATE_PL, PfStateConf, PfStateHandles, PfStateRef, pf_lock, testpf,
    };

    /// The wire key's addresses (1.0.0.1, 1.0.0.2) and the stack key's (2.0.0.1, 2.0.0.2).
    fn addr(net: u8, n: u8) -> PfAddr {
        let mut a = PfAddr::zeroed();
        a.addr8[..4].copy_from_slice(&[net, 0, 0, n]);
        a
    }

    /// The routed-to address.
    const RT: (u8, u8) = (3, 1);

    /// A table that counts states, with every address of the test in it at 5 states.
    fn table(w: &PfWrite) -> PfrKtableRef {
        let mut t = PfrTable::zeroed();
        t.pfrt_flags = PFR_TFLAG_ACTIVE | PFR_TFLAG_COUNTERS;
        let kt = PFR_KTABLE_PL
            .get_homed(PR_WAITOK, || PfrKtable::new(&t))
            .unwrap();
        for (net, n) in [(1, 1), (1, 2), (2, 1), (2, 2), RT] {
            pfr_insert_kentry(&kt, AF_INET, &addr(net, n), 32, 0).unwrap();
            for _ in 0..5 {
                pfr_states_increase(w, &kt, &addr(net, n), AF_INET).unwrap();
            }
        }
        kt
    }

    /// The addresses of `kt` that have one state less than [`table`] gave them.
    fn decreased(w: &PfWrite, kt: &PfrKtableRef) -> Vec<(u8, u8)> {
        let mut v = Vec::new();
        for (net, n) in [(1, 1), (1, 2), (2, 1), (2, 2), RT] {
            let now = pfr_states_increase(w, kt, &addr(net, n), AF_INET).unwrap();
            assert!(now == 5 || now == 6);
            if now == 5 {
                v.push((net, n));
            } else {
                pfr_states_decrease(w, kt, &addr(net, n), AF_INET).unwrap();
            }
        }
        v
    }

    /// A rule whose pools are `least-states`: `nat`'s, `rdr`'s and `route`'s address.
    fn rule(pools: [Option<PfAddrHandle>; 3]) -> PfRuleRef {
        let mut wire = PfRuleWire::zeroed();
        let mut handles = [PfAddrHandle::None, PfAddrHandle::None, PfAddrHandle::None];
        let images = [&mut wire.nat, &mut wire.rdr, &mut wire.route];
        for ((p, h), slot) in images.into_iter().zip(pools).zip(&mut handles) {
            p.opts = PF_POOL_LEASTSTATES;
            (p.addr.type_, *slot) = match h {
                None => (PF_ADDR_NONE, PfAddrHandle::None),
                Some(h @ PfAddrHandle::Tbl(_)) => (PF_ADDR_TABLE, h),
                Some(h @ PfAddrHandle::Dyn(_)) => (PF_ADDR_DYNIFTL, h),
                Some(h) => (PF_ADDR_ADDRMASK, h),
            };
        }
        testpf::rule_of(wire, |h| {
            [h.nat, h.rdr, h.route] = handles.map(|a| PfPool::new(a, None, 0));
        })
    }

    /// A state of `rule`, its last translating rule `natrule`, and `matched` in the order they
    /// matched.
    fn state(
        dir: u8,
        rule: &PfRuleRef,
        natrule: Option<&PfRuleRef>,
        matched: &[&PfRuleRef],
    ) -> PfStateRef {
        let mut match_rules = OwnedList::new();
        for r in matched {
            let item = PF_RULE_ITEM_PL.get(PR_WAITOK, || PfRuleItem {
                entry: OwnedEntry::new(),
                r: (*r).clone(),
            });
            match_rules.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: dir,
            rt_addr: addr(RT.0, RT.1),
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: None,
            natrule: natrule.cloned(),
            kif: testpf::kif("em0"),
            match_rules,
            src_nodes: OwnedList::new(),
        };
        let st = PF_STATE_PL
            .get_homed(PR_WAITOK, || PfState::new(conf, h, 0, 0))
            .unwrap();
        for (side, net) in [(PF_SK_WIRE, 1), (PF_SK_STACK, 2)] {
            let word = |n| addr(net, n).addr32(0);
            let key = testpf::key(word(1), 10, word(2), 20, 0);
            assert!(st.key[side].set(key).is_ok());
        }
        st
    }

    /// The addresses a removed state gives back are its translated packet's: the stack key's
    /// of one that came in, the wire key's of one that went out, and its route's.
    #[test]
    fn a_state_leaves_the_addresses_it_was_given() {
        let _t = testtable::setup();
        let w = pf_lock();
        let kts = [(); 3].map(|()| table(&w));
        let tbl = |i: usize| Some(PfAddrHandle::Tbl(kts[i].clone()));
        let r = rule([tbl(0), tbl(1), tbl(2)]);
        for (dir, nat, rdr) in [(PF_IN, (2, 1), (2, 2)), (PF_OUT, (1, 2), (1, 1))] {
            pf_postprocess_addr(&w, &state(dir, &r, Some(&r), &[]));
            let got = [0, 1, 2].map(|i| decreased(&w, &kts[i]));
            assert_eq!(got, [[nat], [rdr], [RT]]);
        }
        // The route is the state's own rule's: another rule's pools count for nothing.
        let plain = rule([None, None, None]);
        pf_postprocess_addr(&w, &state(PF_IN, &plain, None, &[]));
        pf_postprocess_addr(&w, &state(PF_IN, &r, None, &[]));
        let got = [0, 1, 2].map(|i| decreased(&w, &kts[i]));
        assert_eq!(got, [Vec::new(), Vec::new(), std::vec![RT]]);
    }

    /// Without a translation of the last rule, it is the latest `match` rule's that has one,
    /// for `nat` and `rdr` each.
    #[test]
    fn the_latest_match_rule_translated() {
        let _t = testtable::setup();
        let w = pf_lock();
        let kts = [(); 4].map(|()| table(&w));
        let tbl = |i: usize| Some(PfAddrHandle::Tbl(kts[i].clone()));
        let first = rule([tbl(0), tbl(1), None]);
        let second = rule([tbl(2), None, None]);
        let none = rule([None, None, None]);
        let got = |natrule: Option<&PfRuleRef>, matched: &[&PfRuleRef]| {
            pf_postprocess_addr(&w, &state(PF_IN, &none, natrule, matched));
            [0, 1, 2, 3].map(|i| !decreased(&w, &kts[i]).is_empty())
        };
        let matched = [&first, &second, &none];
        assert_eq!(got(None, &matched), [false, true, true, false]);
        assert_eq!(got(None, &[&second, &first]), [true, true, false, false]);
        let last = rule([None, tbl(3), None]);
        assert_eq!(got(Some(&last), &matched), [false, false, true, true]);
        assert_eq!(got(None, &[]), [false; 4]);
    }

    /// Only `least-states` pools count, of a table or of a dynamic address's; a count that is
    /// not there, or not above none, stays.
    #[test]
    fn a_pool_that_counts_no_states_is_left() {
        let _t = testtable::setup();
        let w = pf_lock();
        let kt = table(&w);
        let mut wire = PfRuleWire::zeroed();
        wire.nat.addr.type_ = PF_ADDR_TABLE;
        wire.nat.opts = PF_POOL_LEASTSTATES - 1;
        let tbl = PfAddrHandle::Tbl(kt.clone());
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(tbl, None, 0));
        pf_postprocess_addr(&w, &state(PF_IN, &r, Some(&r), &[]));
        assert!(decreased(&w, &kt).is_empty());

        // The option is the pool's type, whatever its flags.
        wire.nat.opts = PF_POOL_LEASTSTATES | 0x20;
        let d = PFI_ADDR_PL.get_homed(PR_WAITOK, || {
            PfiDynaddr::new(kt.clone(), testpf::kif("em0"), 32, AF_INET, 0)
        });
        let d = PfAddrHandle::Dyn(d.unwrap());
        let r = testpf::rule_of(wire, |h| h.nat = PfPool::new(d, None, 0));
        pf_postprocess_addr(&w, &state(PF_IN, &r, Some(&r), &[]));
        assert_eq!(decreased(&w, &kt), [(2, 1)]);

        let tbl = PfAddrHandle::Tbl(kt.clone());
        // Not in the table, and one with no state left.
        pf_pool_states_decrease_addr(&w, &tbl, AF_INET, &addr(9, 9));
        for _ in 0..7 {
            pf_pool_states_decrease_addr(&w, &tbl, AF_INET, &addr(1, 1));
        }
        assert_eq!(pfr_states_increase(&w, &kt, &addr(1, 1), AF_INET), Some(1));
        pf_pool_states_decrease_addr(&w, &PfAddrHandle::None, AF_INET, &addr(1, 1));
    }
}
/* </TESTS> */

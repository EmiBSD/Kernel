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
//! pf's source nodes (`pf.c`, N8.5e): the rate thresholds, the node that tracks a source for
//! a rule, a state's node of a kind, and a state that loses one. A node's removal, the
//! connection limit and what a dying state gives back come with run 2.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A threshold's decay is computed in 64 bits. The C's `count * diff / seconds`
//!   (`pf.c:702`, and `pf_ioctl.c:3805`, what `DIOCGETSRCNODES` shows of it) is 32 bits: a
//!   rate over a long window (`max-src-conn-rate 100/86400`, whose count reaches 100,000)
//!   wraps the product after half a day and keeps events that should be gone, so a source is
//!   held over its limit (`docs/OPENBSD_BUGS.md` 499; `bsd`'s copy has the same 64 bits).
//! - A node taken from a state that lives on stays on the state's list, marked
//!   ([`PfSnItem::live`](crate::net::pf::pfvar::PfSnItem::live)), and its memory with it
//!   until the state's goes: the C frees the item, and then the node, under a packet that
//!   may be reading them (`docs/OPENBSD_BUGS.md` 500). The counts (`states`, the rule's
//!   `src_nodes`, `pf_status`) are the C's; `pf_src_tree_pl` holds such a node longer.
//! - `pf_insert_src_node` leaves `*sn` as it was when the tree refuses the new node; the C
//!   leaves the pointer to the node it has just freed. Neither happens: the lookup before it
//!   found none, under the same `PF_LOCK`.
//!
//! ## Redesign
//! - A threshold's decay is one function of its values ([`pf_threshold_decayed`], what the
//!   ioctl shows) and the event added to it another ([`pf_threshold_count`]), since a source
//!   node's `conn_rate` (words written with no lock, [`PfThresholdCell`]) and a rule's
//!   `pktrate` (its configuration in the rule's wire image, its count under `PF_LOCK`) are
//!   kept apart here.
//! - A node is made whole, its key and its interface set before it is on the tree. The lookup
//!   compares the values themselves ([`pf_src_order`]); the C fills a node on the stack.

use hal::mem::pool::{PR_NOWAIT, PoolArc};
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    LCNT_SRCNODES, LCNT_SRCSTATES, PF_THRESHOLD_MULT, PFI_KIF_REF_SRCNODE, PfAddr, PfSnTypes,
    SCNT_SRC_NODE_INSERT, SCNT_SRC_NODE_SEARCH,
};

use crate::base::log::LOG_NOTICE;
use crate::net::if_var::AtomicCell;
use crate::net::pf::pf_if::pfi_kif_ref;
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::{
    PF_SRC_TREE_PL, PF_STATUS, PfRuleRef, PfSrcNode, PfSrcNodeKey, PfSrcNodeRef, PfThresholdCell,
    PfiKifRef, TREE_SRC_TRACKING, pf_addrcpy, pf_src_order,
};
use crate::net::pf::pfvar_priv::{PfState, PfWrite};
use crate::net::pf::state::PfHost;
use crate::time::tc::getuptime;

/// `pf_init_threshold`: `t` a rate of `limit` events in `seconds`, none counted.
pub fn pf_init_threshold(t: &PfThresholdCell, limit: u32, seconds: u32) {
    t.limit.set(limit.wrapping_mul(PF_THRESHOLD_MULT));
    t.seconds.set(seconds);
    t.count.set(0);
    t.last.set(getuptime() as u32);
}

/// What is left at `now` of the `count` a threshold of `seconds` had at its last event,
/// `last`: gone after its window (`pf_add_threshold`'s arithmetic, and `DIOCGETSRCNODES`').
pub fn pf_threshold_decayed(seconds: u32, count: u32, last: u32, now: u32) -> u32 {
    let diff = now.wrapping_sub(last);
    if diff >= seconds {
        return 0;
    }
    // Below `count`: it fits.
    count - (u64::from(count) * u64::from(diff) / u64::from(seconds)) as u32
}

/// `pf_add_threshold`'s arithmetic: the count after one event more at `now`.
pub fn pf_threshold_count(seconds: u32, count: u32, last: u32, now: u32) -> u32 {
    pf_threshold_decayed(seconds, count, last, now).wrapping_add(PF_THRESHOLD_MULT)
}

/// `pf_add_threshold`: one event more, now.
pub fn pf_add_threshold(t: &PfThresholdCell) {
    let now = getuptime() as u32;
    t.count.set(pf_threshold_count(
        t.seconds.get(),
        t.count.get(),
        t.last.get(),
        now,
    ));
    t.last.set(now);
}

/// `pf_check_threshold`: whether `t` is over its limit.
pub fn pf_check_threshold(t: &PfThresholdCell) -> bool {
    t.count.get() > t.limit.get()
}

/// `pf_get_src_node`: the state's source node of kind `type_` (`PF_SN_*`).
pub fn pf_get_src_node(st: &PfState, type_: PfSnTypes) -> Option<&PfSrcNodeRef> {
    st.src_nodes().find(|sn| usize::from(sn.type_) == type_)
}

/// `pf_state_rm_src_node`: the state `st` no longer has the source node `sn`, if it had it,
/// and the node counts one state less.
pub fn pf_state_rm_src_node(pf: &PfWrite, st: &PfState, sn: &PfSrcNode) {
    st.rm_src_node(pf, sn);
}

/// `pf_insert_src_node`: `sn` the node that tracks the source `src` of family `af` for
/// `rule` and the kind `type_` (`PF_SN_*`): the one given, or the tree's, or a new one, with
/// the address `raddr` the source is mapped to and the interface `kif` it goes out of.
/// `false` when the rule may track no more sources, when there is no memory, and when a node
/// that was there has as many states as the rule allows one (`sn` is that node then).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn pf_insert_src_node(
    w: &mut PfWrite,
    sn: &mut Option<PfSrcNodeRef>,
    rule: &PfRuleRef,
    type_: PfSnTypes,
    af: SaFamily,
    src: &PfAddr,
    raddr: Option<&PfAddr>,
    kif: Option<&PfiKifRef>,
) -> bool {
    // Below `PF_SN_MAX`.
    let type_ = type_ as u8;
    let mut addr = PfAddr::zeroed();
    pf_addrcpy(&mut addr, src, af);
    if sn.is_none() {
        count(&PF_STATUS.scounters[SCNT_SRC_NODE_SEARCH]);
        // Every node of the tree is an item of `PF_SRC_TREE_PL`, which is recorded.
        *sn = TREE_SRC_TRACKING
            .find_by(&**w, |e| pf_src_order(rule, type_, af, &addr, e))
            .and_then(PoolArc::from_ref);
    }
    if let Some(sn) = sn {
        let max = rule.wire.max_src_states;
        if max != 0 && sn.run.get(&**w).states.get() >= max {
            count(&PF_STATUS.lcounters[LCNT_SRCSTATES]);
            return false;
        }
        return true;
    }

    let max = rule.wire.max_src_nodes;
    if max != 0 && rule.run.get(&**w).src_nodes.get() >= max {
        count(&PF_STATUS.lcounters[LCNT_SRCNODES]);
        return false;
    }
    let Some(new) = PF_SRC_TREE_PL.get_homed(PR_NOWAIT, || {
        PfSrcNode::new(PfSrcNodeKey {
            addr,
            rule: rule.clone(),
            kif: kif.cloned(),
            creation: getuptime() as i32,
            af,
            naf: 0,
            type_,
        })
    }) else {
        return false;
    };
    let rate = rule.wire.max_src_conn_rate;
    pf_init_threshold(&new.conn_rate, rate.limit, rate.seconds);
    if let Some(raddr) = raddr {
        let mut a = PfAddr::zeroed();
        pf_addrcpy(&mut a, raddr, af);
        new.run.get(&**w).raddr.set(a);
    }
    if TREE_SRC_TRACKING.insert(&mut **w, new.as_pin()).is_some() {
        dpfprintf(
            LOG_NOTICE,
            format_args!("src_tree insert failed: {}", PfHost(&new.addr, 0, af)),
        );
        return false;
    }
    // The tree's reference; the caller's is its own.
    PoolArc::park(&new);
    let nodes = &rule.run.get(&**w).src_nodes;
    nodes.set(nodes.get().wrapping_add(1));
    if let Some(kif) = kif {
        pfi_kif_ref(w, kif, PFI_KIF_REF_SRCNODE);
    }
    count(&PF_STATUS.scounters[SCNT_SRC_NODE_INSERT]);
    PF_STATUS.src_nodes_inc(w);
    *sn = Some(new);
    true
}

/// `(*c)++` on one of `pf_status`' words.
fn count(c: &AtomicCell<u64>) {
    c.set(c.get().wrapping_add(1));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use sysdefs::net::pfvar::{PF_IN, PF_SN_NAT, PF_SN_NONE, PF_SN_RDR, PF_SN_ROUTE, PfRuleWire};
    use sysdefs::net::socket::AF_INET;

    use super::*;
    use crate::net::pf::pfvar::{PF_SN_ITEM_PL, PfSnItem};
    use crate::net::pf::pfvar_priv::{
        PF_STATE_PL, PfStateConf, PfStateHandles, PfStateRef, pf_lock, testpf,
    };

    /// `threshold->count -= threshold->count * diff / threshold->seconds`, then one event of
    /// 1000.
    #[test]
    fn a_threshold_decays_over_its_window() {
        for (seconds, count, last, now, want) in [
            (10, 5000, 100, 100, 6000),
            (10, 5000, 100, 101, 5500),
            (10, 5000, 100, 109, 1500),
            (10, 5000, 100, 110, 1000),
            (10, 5000, 100, 500, 1000),
            // A clock step back is a long time.
            (10, 5000, 100, 99, 1000),
            // No window: nothing is kept, and nothing is divided by it.
            (0, 5000, 100, 100, 1000),
            // A product past 32 bits, which the C's wraps: half the day, half the count.
            (86_400, 100_000, 0, 43_200, 51_000),
        ] {
            assert_eq!(pf_threshold_count(seconds, count, last, now), want);
            // The same without the event, which is what `DIOCGETSRCNODES` shows.
            let kept = pf_threshold_decayed(seconds, count, last, now);
            assert_eq!(kept, want - PF_THRESHOLD_MULT);
        }
    }

    #[test]
    fn a_rate_is_over_its_limit_by_the_event_after_it() {
        let _t = testpf::setup();
        let t = PfThresholdCell::default();
        pf_init_threshold(&t, 3, 1_000_000);
        assert_eq!((t.limit.get(), t.count.get()), (3000, 0));
        for n in 1..=4 {
            pf_add_threshold(&t);
            assert_eq!(pf_check_threshold(&t), n > 3, "event {n}");
        }
        // A limit past 32 bits wraps, as the C's: the ioctl refuses one (PF_THRESHOLD_MAX).
        pf_init_threshold(&t, u32::MAX, 1);
        assert_eq!(t.limit.get(), u32::MAX - 999);
    }

    /// An IPv4 address, the words after its first set to `junk`.
    fn v4(last: u8, junk: u32) -> PfAddr {
        let mut a = PfAddr::zeroed();
        a.addr8[..4].copy_from_slice(&[10, 0, 0, last]);
        a.set_addr32(3, junk);
        a
    }

    /// A rule of `max-src-nodes` and `max-src-states`, 3 connections in 7 seconds.
    fn rule(nodes: u32, states: u32) -> PfRuleRef {
        let mut wire = PfRuleWire::zeroed();
        (wire.max_src_nodes, wire.max_src_states) = (nodes, states);
        (wire.max_src_conn_rate.limit, wire.max_src_conn_rate.seconds) = (3, 7);
        testpf::rule_of(wire, |_| {})
    }

    /// Takes a node off the tree, as the removal of run 2 does.
    fn unlink(w: &mut PfWrite, sn: PfSrcNodeRef) {
        TREE_SRC_TRACKING.remove(&mut **w, &sn);
        drop(PoolArc::drop_parked(&*sn));
        PF_STATUS.src_nodes_dec(w);
    }

    /// A state of `rule` that has `nodes`, each counting it.
    fn state(w: &PfWrite, rule: &PfRuleRef, nodes: &[&PfSrcNodeRef]) -> PfStateRef {
        let mut src_nodes = OwnedList::new();
        for sn in nodes {
            let states = &sn.run.get(&**w).states;
            states.set(states.get() + 1);
            let item = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem::new((*sn).clone()));
            src_nodes.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: PF_IN,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: None,
            natrule: None,
            kif: testpf::kif("em0"),
            match_rules: OwnedList::new(),
            src_nodes,
        };
        PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap()
    }

    /// The node of `src` for `r`, of kind `type_`.
    fn insert(
        w: &mut PfWrite,
        r: &PfRuleRef,
        type_: PfSnTypes,
        src: &PfAddr,
    ) -> Option<PfSrcNodeRef> {
        let mut sn = None;
        let ok = pf_insert_src_node(w, &mut sn, r, type_, AF_INET, src, None, None);
        assert_eq!(ok, sn.is_some());
        sn
    }

    #[test]
    fn a_source_has_one_node_for_a_rule_and_a_kind() {
        let _t = testpf::setup();
        let counted = || {
            let s = &PF_STATUS.scounters;
            (
                s[SCNT_SRC_NODE_SEARCH].get(),
                s[SCNT_SRC_NODE_INSERT].get(),
                PF_STATUS.src_nodes(),
            )
        };
        let (search, inserted, nodes) = counted();
        let nout = PF_SRC_TREE_PL.nout();
        let kif = testpf::kif("em0");
        let r = rule(0, 0);
        let mut w = pf_lock();

        // A new one, whole: only an address's own bytes count.
        let mut sn = None;
        let to = v4(99, 5);
        assert!(pf_insert_src_node(
            &mut w,
            &mut sn,
            &r,
            PF_SN_NAT,
            AF_INET,
            &v4(1, 77),
            Some(&to),
            Some(&kif)
        ));
        let sn = sn.unwrap();
        assert_eq!(
            (sn.addr, sn.af, sn.naf, sn.type_),
            (v4(1, 0), AF_INET, 0, PF_SN_NAT as u8)
        );
        assert!(PoolArc::ptr_eq(&sn.rule, &r));
        assert!(PoolArc::ptr_eq(sn.kif.as_ref().unwrap(), &kif));
        assert_eq!(sn.run.get(&*w).raddr.get(), v4(99, 0));
        assert_eq!(sn.run.get(&*w).states.get(), 0);
        assert_eq!(
            (sn.conn_rate.limit.get(), sn.conn_rate.seconds.get()),
            (3000, 7)
        );
        assert_eq!(kif.run.get(&*w).pfik_srcnodes.get(), 1);
        assert_eq!(r.run.get(&*w).src_nodes.get(), 1);
        assert_eq!(counted(), (search + 1, inserted + 1, nodes + 1));

        // The same source again is the same node, and counts nothing but the search.
        let again = insert(&mut w, &r, PF_SN_NAT, &v4(1, 3)).unwrap();
        assert!(PoolArc::ptr_eq(&again, &sn));
        assert_eq!(counted(), (search + 2, inserted + 1, nodes + 1));
        // A node given is not looked for.
        let mut given = Some(again);
        assert!(pf_insert_src_node(
            &mut w,
            &mut given,
            &r,
            PF_SN_NAT,
            AF_INET,
            &v4(1, 0),
            None,
            None
        ));
        assert!(PoolArc::ptr_eq(&given.unwrap(), &sn));
        assert_eq!(counted().0, search + 2);

        // Another kind, source or rule has its own.
        let other = rule(0, 0);
        let more = [
            insert(&mut w, &r, PF_SN_RDR, &v4(1, 0)).unwrap(),
            insert(&mut w, &r, PF_SN_NAT, &v4(2, 0)).unwrap(),
            insert(&mut w, &other, PF_SN_NAT, &v4(1, 0)).unwrap(),
        ];
        assert_eq!(counted().2, nodes + 4);
        assert_eq!(r.run.get(&*w).src_nodes.get(), 3);
        assert_eq!(other.run.get(&*w).src_nodes.get(), 1);
        for sn in more.into_iter().chain([sn]) {
            unlink(&mut w, sn);
        }
        assert_eq!(PF_SRC_TREE_PL.nout(), nout);
    }

    #[test]
    fn a_rule_limits_its_sources_and_a_source_s_states() {
        let _t = testpf::setup();
        let limits = || {
            let l = &PF_STATUS.lcounters;
            (l[LCNT_SRCNODES].get(), l[LCNT_SRCSTATES].get())
        };
        let (l_nodes, l_states) = limits();
        let r = rule(2, 2);
        let mut w = pf_lock();
        let one = insert(&mut w, &r, PF_SN_NONE, &v4(1, 0)).unwrap();
        let two = insert(&mut w, &r, PF_SN_NONE, &v4(2, 0)).unwrap();
        // `max-src-nodes`: no third source, the two there still tracked.
        assert!(insert(&mut w, &r, PF_SN_NONE, &v4(3, 0)).is_none());
        assert_eq!(limits(), (l_nodes + 1, l_states));
        assert!(insert(&mut w, &r, PF_SN_NONE, &v4(2, 0)).is_some());

        // `max-src-states`: at the limit the node is found and refused.
        let states = [state(&w, &r, &[&one]), state(&w, &r, &[&one])];
        let mut sn = None;
        let ok = pf_insert_src_node(
            &mut w,
            &mut sn,
            &r,
            PF_SN_NONE,
            AF_INET,
            &v4(1, 0),
            None,
            None,
        );
        assert!(!ok && PoolArc::ptr_eq(sn.as_ref().unwrap(), &one));
        assert_eq!(limits(), (l_nodes + 1, l_states + 1));
        // One state less and it goes on.
        pf_state_rm_src_node(&w, &states[0], &one);
        assert!(insert(&mut w, &r, PF_SN_NONE, &v4(1, 0)).is_some());
        drop((states, sn));
        unlink(&mut w, one);
        unlink(&mut w, two);
    }

    #[test]
    fn a_state_s_source_node_is_found_by_its_kind() {
        let _t = testpf::setup();
        let r = rule(0, 0);
        let mut w = pf_lock();
        let nodes = [PF_SN_NONE, PF_SN_ROUTE].map(|t| insert(&mut w, &r, t, &v4(1, 0)).unwrap());
        let st = state(&w, &r, &[&nodes[0], &nodes[1]]);
        for t in 0..5 {
            let want = matches!(t, PF_SN_NONE | PF_SN_ROUTE).then_some(t);
            assert_eq!(
                pf_get_src_node(&st, t).map(|sn| usize::from(sn.type_)),
                want
            );
        }
        drop(st);
        for sn in nodes {
            unlink(&mut w, sn);
        }
    }

    /// `pf_state_rm_src_node` while a packet reads the state's nodes: the node goes from the
    /// state and counts it no more, once, and what the packet holds stays good until the
    /// state goes.
    #[test]
    fn a_node_taken_from_a_state_outlives_its_readers() {
        let _t = testpf::setup();
        let (nout, items) = (PF_SRC_TREE_PL.nout(), PF_SN_ITEM_PL.nout());
        let r = rule(0, 0);
        let mut w = pf_lock();
        let [one, two] =
            [PF_SN_NONE, PF_SN_ROUTE].map(|t| insert(&mut w, &r, t, &v4(1, 0)).unwrap());
        let st = state(&w, &r, &[&one, &two]);
        let bystander = state(&w, &r, &[&one]);
        let count = |sn: &PfSrcNode, w: &PfWrite| sn.run.get(&**w).states.get();
        assert_eq!((count(&one, &w), count(&two, &w)), (2, 1));

        // `pf_counters_inc`, half way: it holds only the state.
        let at: Vec<&PfSrcNodeRef> = st.src_nodes().collect();
        assert_eq!(at.len(), 2);

        pf_state_rm_src_node(&w, &st, &one);
        assert_eq!((count(&one, &w), count(&two, &w)), (1, 1));
        // Not had any more: nothing to take.
        pf_state_rm_src_node(&w, &st, &one);
        assert_eq!(count(&one, &w), 1);
        assert!(pf_get_src_node(&st, PF_SN_NONE).is_none());
        assert!(pf_get_src_node(&st, PF_SN_ROUTE).is_some());
        assert_eq!(st.src_nodes().count(), 1);
        assert!(pf_get_src_node(&bystander, PF_SN_NONE).is_some());

        pf_state_rm_src_node(&w, &bystander, &one);
        assert_eq!(count(&one, &w), 0);
        unlink(&mut w, one);
        // Off the tree, its last handles the items' of the two states.
        for sn in at {
            sn.packets[0].set(sn.packets[0].get() + 1);
        }
        assert_eq!(PF_SRC_TREE_PL.nout(), nout + 2);
        drop(bystander);
        assert_eq!(PF_SRC_TREE_PL.nout(), nout + 2);
        drop(st);
        assert_eq!(PF_SRC_TREE_PL.nout(), nout + 1);
        assert_eq!(PF_SN_ITEM_PL.nout(), items);
        unlink(&mut w, two);
        assert_eq!(PF_SRC_TREE_PL.nout(), nout);
    }
}
/* </TESTS> */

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
//! The packet's way through pf (`pf.c`, N8.5g2): what it counts (`pf_counters_inc`).
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A state's `match` rules count a packet as in or out by the packet, as every other rule. The
//!   C uses the way of the state for them too, having just worked it out for the state's own
//!   counters (`pf.c:8261-8267`), so that a `match` rule counted what an outgoing connection sends
//!   as in (docs/OPENBSD_BUGS.md, 854; decision 68).
//! - The packets of an af-to state count for the side that sent them ([`forward`]); the C, asking
//!   for the direction alone (`pf.c:8261`), gives them all to its client (864; decision 69).
//!
//! ## Redesign
//! - A rule's table is found by its handle, which it has exactly when its operand is a table.

use sysdefs::net::pfvar::{
    PF_AFRT, PF_DROP, PF_IN, PF_OUT, PF_PASS, PF_SK_STACK, PF_SK_WIRE, PfAddr, PfRuleAddrWire,
};
use sysdefs::net::socket::AF_INET6;

use crate::net::if_var::AtomicCell;
use crate::net::pf::pd::PfPdesc;
use crate::net::pf::pf_table::pfr_update_stats;
use crate::net::pf::pfvar::{PfAddrHandle, PfRule};
use crate::net::pf::pfvar_priv::PfState;
use crate::net::pf::track::forward;

/// One packet of `len` bytes more. Without a lock, as in the C: two at once may count as one.
#[inline]
fn count(packets: &AtomicCell<u64>, bytes: &AtomicCell<u64>, len: u64) {
    packets.set(packets.get().wrapping_add(1));
    bytes.set(bytes.get().wrapping_add(len));
}

/// The source and the destination that the statistics of a rule's tables are kept by: the
/// state's, of the side of pf that the host is on for a connection that came in and that the
/// wire is on for one that goes out; or the packet's own.
fn table_addrs(pd: &PfPdesc<'_>, st: Option<&PfState>) -> Option<[PfAddr; 2]> {
    let Some(st) = st else {
        return Some([pd.ld_addr(pd.src), pd.ld_addr(pd.dst)]);
    };
    let (side, src) = if st.conf.direction == PF_IN {
        (PF_SK_STACK, 0)
    } else {
        (PF_SK_WIRE, 1)
    };
    let k = st.key[side].get()?;
    Some([k.addr[src], k.addr[1 - src]])
}

/// The packet counted on the tables that the operands of `r` name.
fn count_tables(pd: &PfPdesc<'_>, st: Option<&PfState>, r: &PfRule) {
    let count = |h: &PfAddrHandle, op: &PfRuleAddrWire, which: usize| {
        if let PfAddrHandle::Tbl(kt) = h
            && let Some(a) = table_addrs(pd, st)
        {
            let out = pd.dir == PF_OUT;
            let not = op.neg != 0;
            pfr_update_stats(kt, &a[which], pd.af, out, pd.tot_len, r.wire.action, not);
        }
    };
    count(&r.src, &r.wire.src, 0);
    count(&r.dst, &r.wire.dst, 1);
}

/// `pf_counters_inc`: the packet that `pd` describes, on which the verdict is `action`, counted on
/// its interface; and, when it passes or a rule blocks it, on the rule `r`, the anchor's rule `a`,
/// and its state with the state's source nodes and `match` rules, and on the tables of those rules.
pub fn pf_counters_inc(
    action: u8,
    pd: &PfPdesc<'_>,
    st: Option<&PfState>,
    r: &PfRule,
    a: Option<&PfRule>,
) {
    let len = pd.tot_len;
    let way = usize::from(pd.dir == PF_OUT);
    if let Some(kif) = pd.kif {
        let v6 = usize::from(pd.af == AF_INET6);
        let refused = usize::from(action != PF_PASS);
        count(
            &kif.pfik_packets[v6][way][refused],
            &kif.pfik_bytes[v6][way][refused],
            len,
        );
    }
    if action != PF_PASS && action != PF_AFRT && r.wire.action != PF_DROP {
        return;
    }

    count(&r.packets[way], &r.bytes[way], len);
    if let Some(a) = a {
        count(&a.packets[way], &a.bytes[way], len);
    }
    if let Some(st) = st {
        for sn in st.src_nodes() {
            count(&sn.packets[way], &sn.bytes[way], len);
        }
        let side = usize::from(!forward(st, pd));
        count(&st.packets[side], &st.bytes[side], len);
        for ri in &st.match_rules {
            count(&ri.r.packets[way], &ri.r.bytes[way], len);
            count_tables(pd, Some(st), &ri.r);
        }
    }
    count_tables(pd, st, r);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::ds::owned::{OwnedEntry, OwnedList};
    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{
        PF_MATCH, PF_SN_NONE, PFR_DIR_IN, PFR_DIR_OUT, PFR_OP_MATCH, PFR_OP_PASS, PFR_OP_XPASS,
        PfRuleWire,
    };
    use sysdefs::net::socket::AF_INET;

    use super::*;
    use crate::net::pf::pd::{PfLoc, testpd};
    use crate::net::pf::pf_table_ioctl::testtable::{
        self, add_with, addr4, made_table, pf4, pf6, table,
    };
    use crate::net::pf::pfvar::{
        PF_RULE_ITEM_PL, PF_SN_ITEM_PL, PfRuleItem, PfRuleRef, PfSnItem, PfiKif, PfiKifRef,
        PfrKtableRef,
    };
    use crate::net::pf::pfvar_priv::{
        PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKeyRef, PfStateRef, pf_lock, testpf,
    };
    use crate::net::pf::src_node::{pf_insert_src_node, pf_remove_src_node};
    use crate::net::pf::state::{PfStateKeyCmp, pf_alloc_state_key};
    use crate::time::tc::getuptime;

    const UDP: u8 = 17;

    /// The key from `a` to `b`.
    fn key(af: u8, a: PfAddr, b: PfAddr) -> PfStateKeyRef {
        let k = PfStateKeyCmp {
            addr: [a, b],
            port: [1, 2],
            af,
            proto: UDP,
            ..PfStateKeyCmp::default()
        };
        pf_alloc_state_key(PR_NOWAIT, &k).unwrap()
    }

    /// A state of direction `dir`, the rule `r`, the `match` rules `matched` and the keys `wire`
    /// and `stack`.
    fn state(
        kif: &PfiKifRef,
        dir: u8,
        r: &PfRuleRef,
        matched: &[&PfRuleRef],
        nodes: OwnedList<crate::net::pf::pfvar::PfSnHead>,
        [wire, stack]: [PfStateKeyRef; 2],
    ) -> PfStateRef {
        let mut match_rules = OwnedList::new();
        for r in matched {
            let item = PF_RULE_ITEM_PL.get(PR_NOWAIT, || PfRuleItem {
                entry: OwnedEntry::new(),
                r: (*r).clone(),
            });
            match_rules.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction: dir,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: r.clone(),
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules,
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap();
        st.set_src_nodes(nodes);
        assert!(st.key[PF_SK_WIRE].set(wire).is_ok());
        assert!(st.key[PF_SK_STACK].set(stack).is_ok());
        st
    }

    /// A packet of 100 bytes of family `af` going `dir` on `kif`.
    fn pd(kif: &PfiKif, af: u8, dir: u8) -> PfPdesc<'_> {
        PfPdesc {
            kif: Some(kif),
            af,
            dir,
            tot_len: 100,
            ..PfPdesc::default()
        }
    }

    /// `[in, out]` of a rule or a node, `[its client's, its server's]` of a state; every packet
    /// here has 100 bytes.
    fn seen(packets: &[AtomicCell<u64>; 2], bytes: &[AtomicCell<u64>; 2]) -> [u64; 2] {
        let n = [packets[0].get(), packets[1].get()];
        assert_eq!([bytes[0].get(), bytes[1].get()], n.map(|n| n * 100));
        n
    }

    /// Rules, `match` rules too, and source nodes count a packet as in or out by the packet
    /// itself, whichever way its state goes; the state counts it for the side that sent it, which
    /// in an af-to state its family tells (docs/OPENBSD_BUGS.md, 854, 864).
    #[test]
    fn a_packet_counts_by_its_way_on_rules_and_by_its_sender_on_states() {
        let _s = testpd::setup();
        let em0 = testpf::TreeKif::new("em0");
        let (a, b) = (pf4([10, 0, 0, 5]), pf4([10, 0, 0, 1]));
        let (a6, b6) = (
            pf6([0xfd07, 0, 0, 0, 0, 0, 0, 5]),
            pf6([0xfd07, 0, 0, 0, 0, 0, 0, 1]),
        );
        let same = || {
            let k = key(AF_INET, a, b);
            [k.clone(), k]
        };
        let two = || [key(AF_INET6, a6, b6), key(AF_INET, b, a)];
        // Whether it is the client's, its family and its way.
        let out = [(true, AF_INET, PF_OUT), (false, AF_INET, PF_IN)];
        let inn = [(true, AF_INET, PF_IN), (false, AF_INET, PF_OUT)];
        let nat64 = [(true, AF_INET6, PF_IN), (false, AF_INET, PF_IN)];
        for (dir, keys, sides) in [
            (PF_OUT, same(), out),
            (PF_IN, same(), inn),
            (PF_IN, two(), nat64),
        ] {
            let mut wire = PfRuleWire::zeroed();
            wire.action = PF_MATCH;
            let matched = testpf::rule_of(wire, |_| {});
            let (r, anchor) = (testpf::rule(), testpf::rule());
            let mut node = None;
            assert!(pf_insert_src_node(
                &mut pf_lock(),
                &mut node,
                &r,
                PF_SN_NONE,
                AF_INET,
                &a,
                None,
                None
            ));
            let node = node.unwrap();
            let mut nodes = OwnedList::new();
            nodes.push(
                PF_SN_ITEM_PL
                    .get(PR_NOWAIT, || PfSnItem::new(node.clone()))
                    .unwrap(),
            );
            let st = state(&em0, dir, &r, &[&matched], nodes, keys);

            // Three packets of the client's, two of the server's.
            let (mut ways, mut ends) = ([0; 2], [0; 2]);
            for ((client, af, way), n) in sides.into_iter().zip([3, 2]) {
                for _ in 0..n {
                    let action = if keys_differ(&st) { PF_AFRT } else { PF_PASS };
                    pf_counters_inc(action, &pd(&em0, af, way), Some(&st), &r, Some(&anchor));
                }
                ways[usize::from(way == PF_OUT)] += n;
                ends[usize::from(!client)] += n;
            }
            assert_eq!(ends, [3, 2]);
            assert_eq!(seen(&st.packets, &st.bytes), ends);
            for r in [&r, &matched, &anchor] {
                assert_eq!(seen(&r.packets, &r.bytes), ways);
            }
            assert_eq!(seen(&node.packets, &node.bytes), ways);
            let mut w = pf_lock();
            let run = node.run.get(&*w);
            run.states.set(0);
            run.expire.set(getuptime() as i32);
            pf_remove_src_node(&mut w, &node);
        }
    }

    fn keys_differ(st: &PfState) -> bool {
        let af = |i: usize| st.key[i].get().map(|k| k.af);
        af(PF_SK_WIRE) != af(PF_SK_STACK)
    }

    /// The interface counts every packet, passed or refused; a rule those that pass, and all of
    /// them when it blocks.
    #[test]
    fn a_refused_packet_counts_on_the_rule_that_blocks_it() {
        let _s = testpd::setup();
        let kif = testpf::kif("em0");
        let mut wire = PfRuleWire::zeroed();
        wire.action = PF_DROP;
        let block = testpf::rule_of(wire, |_| {});
        let pass = testpf::rule();
        for (action, on) in [
            (PF_PASS, true),
            (PF_AFRT, true),
            (PF_DROP, false),
            (8, false),
        ] {
            for (r, on) in [(&pass, on), (&block, true)] {
                let before = seen(&r.packets, &r.bytes);
                for af in [AF_INET, AF_INET6] {
                    pf_counters_inc(action, &pd(&kif, af, PF_IN), None, r, None);
                }
                let after = seen(&r.packets, &r.bytes);
                assert_eq!(after, [before[0] + 2 * u64::from(on), before[1]]);
            }
        }
        for v6 in [0, 1] {
            let n = |way: usize, refused: usize| {
                let n = kif.pfik_packets[v6][way][refused].get();
                assert_eq!(kif.pfik_bytes[v6][way][refused].get(), n * 100);
                n
            };
            // Two rules; of the four verdicts one is PF_PASS.
            assert_eq!([n(0, 0), n(0, 1), n(1, 0), n(1, 1)], [2, 6, 0, 0]);
        }
    }

    /// What a rule's packets add to a table: `[in, out]` of the operation `op`.
    fn on_table(kt: &PfrKtableRef, op: usize) -> [u64; 2] {
        use core::sync::atomic::Ordering::Relaxed;
        [PFR_DIR_IN, PFR_DIR_OUT].map(|d| kt.pfrkt_packets[d][op].load(Relaxed))
    }

    /// A packet of no state is counted on its rule's tables by its own addresses. One of a state
    /// is by the state's, as its connection is after the translation; so `from <lan> nat-to`
    /// does not find in `<lan>` the packets that it matched there: the C's, kept
    /// (docs/OPENBSD_BUGS.md, 866).
    #[test]
    fn the_tables_of_a_rule_count_by_the_state_s_addresses() {
        let _t = testtable::setup();
        let kif = testpf::kif("em0");
        let (lan, far) = (made_table("lan", 0), made_table("far", 0));
        for (name, net) in [("lan", [10, 0, 0, 0]), ("far", [198, 51, 100, 0])] {
            add_with(&table(name, "", 0), &[addr4(net, 24, false)], 0).unwrap();
        }
        let rule = |action, not| {
            let mut wire = PfRuleWire::zeroed();
            (wire.action, wire.dst.neg) = (action, not);
            testpf::rule_of(wire, |h| {
                h.src = PfAddrHandle::Tbl(lan.clone());
                h.dst = PfAddrHandle::Tbl(far.clone());
            })
        };
        let counts = |op| (on_table(&lan, op), on_table(&far, op));
        let (host, nat, peer) = (
            pf4([10, 0, 0, 5]),
            pf4([192, 0, 2, 1]),
            pf4([198, 51, 100, 7]),
        );

        // Its own addresses: in the packet.
        let mut b = [0u8; 28];
        b[0] = 0x45;
        b[12..16].copy_from_slice(&host.addr8[..4]);
        b[16..20].copy_from_slice(&peer.addr8[..4]);
        let mut own = pd(&kif, AF_INET, PF_OUT);
        (own.m, own.src, own.dst) = (Some(testpd::mbuf(&b, true)), PfLoc::Pkt(12), PfLoc::Pkt(16));
        pf_counters_inc(PF_PASS, &own, None, &rule(PF_PASS, 0), None);
        assert_eq!(counts(PFR_OP_PASS), ([0, 1], [0, 1]));
        // `to ! <far>`: not what the rule asked for.
        pf_counters_inc(PF_PASS, &own, None, &rule(PF_PASS, 1), None);
        assert_eq!(counts(PFR_OP_PASS), ([0, 2], [0, 1]));
        assert_eq!(counts(PFR_OP_XPASS), ([0, 0], [0, 1]));

        // A connection out, seen from the wire; both ways by the same two addresses.
        let (r, m) = (rule(PF_PASS, 0), rule(PF_MATCH, 0));
        for (from, pass, xpass, matched) in [
            (host, ([1, 3], [1, 2]), ([0, 0], [0, 1]), ([1, 1], [1, 1])),
            (nat, ([1, 3], [2, 3]), ([2, 2], [0, 1]), ([1, 1], [2, 2])),
        ] {
            let keys = [key(AF_INET, peer, from), key(AF_INET, peer, host)];
            let st = state(&kif, PF_OUT, &r, &[&m], OwnedList::new(), keys);
            for dir in [PF_OUT, PF_IN] {
                pf_counters_inc(PF_PASS, &pd(&kif, AF_INET, dir), Some(&st), &r, None);
            }
            assert_eq!(counts(PFR_OP_PASS), pass);
            assert_eq!(counts(PFR_OP_XPASS), xpass);
            assert_eq!(counts(PFR_OP_MATCH), matched);
        }
    }
}
/* </TESTS> */

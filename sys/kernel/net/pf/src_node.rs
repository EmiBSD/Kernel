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
//! a rule, a state's node of a kind (a state that loses one is [`PfState::rm_src_node`]), the
//! limits of a source's connections with what happens to one over them, and a node's end.
//!
//! A node is on [`TREE_SRC_TRACKING`] with a reference of the tree's own. A state of it counts
//! in its `states`; when the last goes ([`pf_src_tree_remove_state`]) the node waits out the
//! rule's `src.track` time, and [`pf_remove_src_node`] takes it off the tree, which may leave
//! its rule with nothing to keep it.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A threshold's decay is computed in 64 bits. The C's `count * diff / seconds`
//!   (`pf.c:702`, and `pf_ioctl.c:3805`, what `DIOCGETSRCNODES` shows of it) is 32 bits: a
//!   rate over a long window (`max-src-conn-rate 100/86400`, whose count reaches 100,000)
//!   wraps the product after half a day and keeps events that should be gone, so a source is
//!   held over its limit (`docs/OPENBSD_BUGS.md` 499).
//! - A node taken from a state that lives on stays on the state's list, marked
//!   ([`PfSnItem::live`](crate::net::pf::pfvar::PfSnItem::live)), and its memory with it
//!   until the state's goes: the C frees the item, and then the node, under a packet that
//!   may be reading them (`docs/OPENBSD_BUGS.md` 500). The counts (`states`, the rule's
//!   `src_nodes`, `pf_status`) are the C's; `pf_src_tree_pl` holds such a node longer, so
//!   `DIOCSETLIMIT`'s limit of source nodes is of those that `pf_status` counts
//!   ([`PF_SRC_NODE_LIMIT`]), not the pool's.
//! - `pf_src_connlimit` takes `PF_LOCK` to add to the overload table and the state lock,
//!   shared, to look for the source's other states. The C takes neither: its callers hold no
//!   lock of pf's, so it walks `tree_id` while other CPUs insert and remove states in it
//!   (`docs/OPENBSD_BUGS.md` 651).
//! - `pf_insert_src_node` leaves `*sn` as it was when the tree refuses the new node; the C
//!   leaves the pointer to the node it has just freed. Neither happens: the lookup before it
//!   found none, under the same `PF_LOCK`.
//!
//! ## Redesign
//! - A threshold's decay is one function of its values ([`pf_threshold_decayed`], what the
//!   ioctl shows) and the event added to it another ([`pf_threshold_count`]). A source
//!   node's `conn_rate` and a rule's `pktrate` are both a [`PfThresholdCell`], words written
//!   with no lock.
//! - `pf_src_connlimit` says which address it blocked in one line, once it is done; the C
//!   builds the same line with `addlog(9)` as it goes.
//! - A node is made whole, its key and its interface set before it is on the tree. The lookup
//!   compares the values themselves ([`pf_src_order`]); the C fills a node on the stack.

use core::sync::atomic::Ordering;

use hal::mem::pool::{PR_NOWAIT, PoolArc};
use sysdefs::base::syslog::LOG_NOTICE;
use sysdefs::base::types::SaFamily;
use sysdefs::net::pfvar::{
    LCNT_OVERLOAD_FLUSH, LCNT_OVERLOAD_TABLE, LCNT_SRCCONN, LCNT_SRCCONNRATE, LCNT_SRCNODES,
    LCNT_SRCSTATES, PF_FLUSH_GLOBAL, PF_IN, PF_PEER_BOTH, PF_SK_WIRE, PF_SN_NONE,
    PF_THRESHOLD_MULT, PFI_KIF_REF_SRCNODE, PFTM_PURGE, PFTM_SRC_NODE, PfAddr, PfSnTypes,
    SCNT_SRC_NODE_INSERT, SCNT_SRC_NODE_REMOVALS, SCNT_SRC_NODE_SEARCH,
};
use sysdefs::net::socket::AF_INET6;
use sysdefs::netinet::tcp_fsm::TCPS_CLOSED;

use crate::net::if_var::AtomicCell;
use crate::net::pf::pd::pf_aneq;
use crate::net::pf::pf_if::{pfi_kif_ref, pfi_kif_unref};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table::pfr_insert_kentry;
use crate::net::pf::pfvar::{
    PF_SRC_NODE_LIMIT, PF_SRC_TREE_PL, PF_STATUS, PfRuleRef, PfSrcNode, PfSrcNodeKey, PfSrcNodeRef,
    PfThresholdCell, PfiKifRef, PfrKtable, TREE_SRC_TRACKING, pf_addrcpy, pf_src_order,
};
use crate::net::pf::pfvar_priv::{PfState, PfWrite, TREE_ID, pf_lock, pf_state_read};
use crate::net::pf::rule::{PF_DEFAULT_TIMEOUT, pf_rm_rule, pf_rule_timeout};
use crate::net::pf::state::{PfHost, pf_set_protostate, pf_update_state_timeout};
use crate::time::tc::{gettime, getuptime};

/// `pf_init_threshold`: `t` a rate of `limit` events in `seconds`, none counted.
pub(crate) fn pf_init_threshold(t: &PfThresholdCell, limit: u32, seconds: u32) {
    t.limit.set(limit.wrapping_mul(PF_THRESHOLD_MULT));
    t.seconds.set(seconds);
    t.count.set(0);
    t.last.set(getuptime() as u32);
}

/// What is left at `now` of the `count` a threshold of `seconds` had at its last event,
/// `last`: gone after its window (`pf_add_threshold`'s arithmetic, and `DIOCGETSRCNODES`').
pub(crate) fn pf_threshold_decayed(seconds: u32, count: u32, last: u32, now: u32) -> u32 {
    let diff = now.wrapping_sub(last);
    if diff >= seconds {
        return 0;
    }
    // Below `count`: it fits.
    count - (u64::from(count) * u64::from(diff) / u64::from(seconds)) as u32
}

/// `pf_add_threshold`'s arithmetic: the count after one event more at `now`.
fn pf_threshold_count(seconds: u32, count: u32, last: u32, now: u32) -> u32 {
    pf_threshold_decayed(seconds, count, last, now).wrapping_add(PF_THRESHOLD_MULT)
}

/// `pf_add_threshold`: one event more, now.
pub(crate) fn pf_add_threshold(t: &PfThresholdCell) {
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
pub(crate) fn pf_check_threshold(t: &PfThresholdCell) -> bool {
    t.count.get() > t.limit.get()
}

/// `pf_get_src_node`: the state's source node of kind `type_` (`PF_SN_*`).
fn pf_get_src_node(st: &PfState, type_: PfSnTypes) -> Option<&PfSrcNodeRef> {
    st.src_nodes().find(|sn| usize::from(sn.type_) == type_)
}

/// `RB_FIND` of `pf_src_tree`: the node that tracks the source `src` of family `af` for `rule`
/// and the kind `type_` (`PF_SN_*`).
pub(super) fn pf_find_src_node(
    w: &PfWrite,
    rule: &PfRuleRef,
    type_: PfSnTypes,
    af: SaFamily,
    src: &PfAddr,
) -> Option<PfSrcNodeRef> {
    count(&PF_STATUS.scounters[SCNT_SRC_NODE_SEARCH]);
    // Every node of the tree is an item of `PF_SRC_TREE_PL`, which is recorded. The kind is
    // below `PF_SN_MAX`.
    TREE_SRC_TRACKING
        .find_by(&**w, |e| pf_src_order(rule, type_ as u8, af, src, e))
        .and_then(PoolArc::from_ref)
}

/// `pf_insert_src_node`: `sn` the node that tracks the source `src` of family `af` for
/// `rule` and the kind `type_` (`PF_SN_*`): the one given, or the tree's, or a new one, with
/// the address `raddr` the source is mapped to and the interface `kif` it goes out of (a
/// pool's [`PfPool::chosen_kif`](super::pfvar::PfPool::chosen_kif)), on which the node takes a
/// count of its own.
/// `false` when the rule may track no more sources, when there is no memory, and when a node
/// that was there has as many states as the rule allows one (`sn` is that node then).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub(crate) fn pf_insert_src_node(
    w: &mut PfWrite,
    sn: &mut Option<PfSrcNodeRef>,
    rule: &PfRuleRef,
    type_: PfSnTypes,
    af: SaFamily,
    src: &PfAddr,
    raddr: Option<&PfAddr>,
    kif: Option<&PfiKifRef>,
) -> bool {
    if sn.is_none() {
        *sn = pf_find_src_node(w, rule, type_, af, src);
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
    if !PF_SRC_NODE_LIMIT.has_room(w) {
        return false;
    }
    let mut addr = PfAddr::zeroed();
    pf_addrcpy(&mut addr, src, af);
    let Some(new) = PF_SRC_TREE_PL.get_homed(PR_NOWAIT, || {
        PfSrcNode::new(PfSrcNodeKey {
            addr,
            rule: rule.clone(),
            kif: kif.cloned(),
            creation: getuptime() as i32,
            af,
            naf: 0,
            // Below `PF_SN_MAX`.
            type_: type_ as u8,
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
    if !pf_link_src_node(w, &new) {
        return false;
    }
    *sn = Some(new);
    true
}

/// `sn`, new or taken off by [`pf_remove_src_node`], onto the tree, counted in its rule and its
/// interface. `false`, and nothing done, when the tree has another node of its key.
///
/// One that was taken off since the caller took `PF_LOCK` comes back in its own room: no limit
/// is asked again and no memory.
pub(crate) fn pf_link_src_node(w: &mut PfWrite, sn: &PfSrcNodeRef) -> bool {
    if TREE_SRC_TRACKING.insert(&mut **w, sn.as_pin()).is_some() {
        dpfprintf(
            LOG_NOTICE,
            format_args!("src_tree insert failed: {}", PfHost(&sn.addr, 0, sn.af)),
        );
        return false;
    }
    // The tree's reference; the caller's is its own.
    PoolArc::park(sn);
    let nodes = &sn.rule.run.get(&**w).src_nodes;
    nodes.set(nodes.get().wrapping_add(1));
    if let Some(kif) = &sn.kif {
        pfi_kif_ref(w, kif, PFI_KIF_REF_SRCNODE);
    }
    count(&PF_STATUS.scounters[SCNT_SRC_NODE_INSERT]);
    PF_STATUS.src_nodes_inc(w);
    true
}

/// `pf_src_connlimit`: `st`, whose handshake is complete, is one connection more of its
/// source. Over the rule's `max-src-conn` or `max-src-conn-rate` the state is killed, and with
/// an `overload` table the source is blocked there, its other states killed too if the rule
/// says `flush`. Whether it was over. Called with none of pf's locks held, on the packet path:
/// the ones it needs it takes itself, for a source over its limit alone.
pub(crate) fn pf_src_connlimit(st: &PfState) -> bool {
    let Some(sn) = pf_get_src_node(st, PF_SN_NONE) else {
        return false;
    };
    // No lock is held: a source's other states count on other CPUs.
    let conn = sn.conn.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    st.src.tcp_est.set(1);
    pf_add_threshold(&sn.conn_rate);

    let rule = &st.rule.wire;
    let over_conn = rule.max_src_conn != 0 && rule.max_src_conn < conn;
    if over_conn {
        count(&PF_STATUS.lcounters[LCNT_SRCCONN]);
    }
    let over_rate = rule.max_src_conn_rate.limit != 0 && pf_check_threshold(&sn.conn_rate);
    if over_rate {
        count(&PF_STATUS.lcounters[LCNT_SRCCONNRATE]);
    }
    if !over_conn && !over_rate {
        return false;
    }

    if let Some(kt) = &st.rule.overload_tbl {
        overload(st, sn, kt);
    }
    kill(st);
    true
}

/// The source `sn` of `st` goes into the overload table `kt`, and its states are killed if the
/// rule asks for it.
fn overload(st: &PfState, sn: &PfSrcNode, kt: &PfrKtable) {
    // A state a packet found has both keys.
    let Some(af) = st.key[PF_SK_WIRE].get().map(|k| k.af) else {
        return;
    };
    count(&PF_STATUS.lcounters[LCNT_OVERLOAD_TABLE]);
    let net = if af == AF_INET6 { 128 } else { 32 };
    let pf = pf_lock();
    // Without memory the source is not blocked and its states go all the same, as the C.
    let _ = pfr_insert_kentry(kt, af, &sn.addr, net, gettime());

    let host = PfHost(&sn.addr, 0, af);
    if st.rule.wire.flush == 0 {
        dpfprintf(
            LOG_NOTICE,
            format_args!("pf_src_connlimit: blocking address {host}"),
        );
        return;
    }
    count(&PF_STATUS.lcounters[LCNT_OVERLOAD_FLUSH]);
    // `PF_LOCK`, then the state lock: the order.
    let states = pf_state_read();
    let src = usize::from(st.conf.direction != PF_IN);
    let global = st.rule.wire.flush & PF_FLUSH_GLOBAL != 0;
    let mut killed = 0u32;
    for other in TREE_ID.iter(&*states) {
        let from_here = other.key[PF_SK_WIRE]
            .get()
            .is_some_and(|k| k.af == af && !pf_aneq(&sn.addr, &k.addr[src], af));
        if from_here && (global || PoolArc::ptr_eq(&st.rule, &other.rule)) {
            kill(other);
            killed += 1;
        }
    }
    drop(states);
    drop(pf);
    dpfprintf(
        LOG_NOTICE,
        format_args!("pf_src_connlimit: blocking address {host}, {killed} states killed"),
    );
}

/// The purge's next pass takes `st`, and until then its connection is closed.
fn kill(st: &PfState) {
    pf_update_state_timeout(st, PFTM_PURGE as u8);
    pf_set_protostate(st, PF_PEER_BOTH, TCPS_CLOSED as u8);
}

/// Whether the node `sn` may go: no state counts in it and its time is over at `now`.
fn is_over(w: &PfWrite, now: i64, sn: &PfSrcNode) -> bool {
    let run = sn.run.get(&**w);
    run.states.get() == 0 && i64::from(run.expire.get()) <= now
}

/// `pf_remove_src_node`: `sn` off the tree, unless it has a state or time left; with it go its
/// count in its rule, and the rule if that was the last thing that kept it, and its count in
/// its interface.
pub(crate) fn pf_remove_src_node(w: &mut PfWrite, sn: &PfSrcNodeRef) {
    if !is_over(w, getuptime(), sn) {
        return;
    }
    let nodes = &sn.rule.run.get(&**w).src_nodes;
    nodes.set(nodes.get().wrapping_sub(1));
    if nodes.get() == 0 && sn.rule.states_cur() == 0 {
        pf_rm_rule(w, None, &sn.rule);
    }
    TREE_SRC_TRACKING.remove(&mut **w, sn);
    // The tree's reference: never the last, the caller holds `sn`.
    drop(PoolArc::drop_parked(&**sn));
    count(&PF_STATUS.scounters[SCNT_SRC_NODE_REMOVALS]);
    PF_STATUS.src_nodes_dec(w);
    if let Some(kif) = &sn.kif {
        pfi_kif_unref(w, kif, PFI_KIF_REF_SRCNODE);
    }
}

/// The first node from `sn` on, in the tree's order, that may go at `now`: a handle of its
/// own, since what follows changes the tree.
fn first_over(w: &PfWrite, now: i64, sn: Option<&PfSrcNode>) -> Option<PfSrcNodeRef> {
    let mut sn = sn;
    while let Some(s) = sn {
        if is_over(w, now, s) {
            // Every node of the tree is an item of `PF_SRC_TREE_PL`, which is recorded.
            return PoolArc::from_ref(s);
        }
        sn = TREE_SRC_TRACKING.next(&**w, s);
    }
    None
}

/// `pf_purge_expired_src_nodes`: removes every node with no state left whose time is over.
pub(crate) fn pf_purge_expired_src_nodes(w: &mut PfWrite) {
    let now = getuptime();
    let mut next = first_over(w, now, TREE_SRC_TRACKING.min(&**w));
    while let Some(sn) = next {
        next = first_over(w, now, TREE_SRC_TRACKING.next(&**w, &sn));
        pf_remove_src_node(w, &sn);
    }
}

/// `pf_src_tree_remove_state`: `st` counts no more in its source nodes; one it was the last
/// state of keeps its place for the `src.track` time of the state's rule.
pub(crate) fn pf_src_tree_remove_state(w: &PfWrite, st: &PfState) {
    for sn in st.take_src_nodes(w) {
        if st.src.tcp_est.get() != 0 {
            sn.conn.fetch_sub(1, Ordering::Relaxed);
        }
        let run = sn.run.get(&**w);
        let states = run.states.get().wrapping_sub(1);
        run.states.set(states);
        if states == 0 {
            let timeout = match pf_rule_timeout(&st.rule, PFTM_SRC_NODE) {
                0 => PF_DEFAULT_TIMEOUT[PFTM_SRC_NODE].get(),
                t => t,
            };
            run.expire
                .set((getuptime() as i32).wrapping_add(timeout as i32));
        }
    }
}

/// `(*c)++` on one of `pf_status`' words.
pub(super) fn count(c: &AtomicCell<u64>) {
    c.set(c.get().wrapping_add(1));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use sysdefs::base::errno::Errno;
    use sysdefs::net::pfvar::{
        PF_LIMIT_SRC_NODES, PF_OUT, PF_SN_NAT, PF_SN_RDR, PF_SN_ROUTE, PFR_REFCNT_RULE,
        PFTM_TCP_ESTABLISHED, PfRuleWire,
    };
    use sysdefs::net::socket::AF_INET;
    use sysdefs::netinet::tcp_fsm::TCPS_ESTABLISHED;

    use super::*;
    use crate::net::pf::pf_ruleset::pf_main_ruleset;
    use crate::net::pf::pf_table::pfr_kentry_byaddr;
    use crate::net::pf::pf_table_ioctl::testtable;
    use crate::net::pf::pfvar::{PF_POOL_LIMITS, PF_SN_ITEM_PL, PfSnItem};
    use crate::net::pf::pfvar_priv::{
        PF_STATE_PL, PfStateConf, PfStateHandles, PfStateKeyRef, PfStateRef, testpf,
    };
    use crate::net::pf::rule::testrule;
    use crate::net::pf::state::{pf_state_key_attach, pf_state_key_detach};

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

    /// A rule's `max-pkt-rate` is a cell of its own, begun by the numbers it was given, which
    /// stay as the ioctl gave them.
    #[test]
    fn a_rule_begins_its_packet_rate() {
        let _t = testpf::setup();
        let mut wire = PfRuleWire::zeroed();
        (wire.pktrate.limit, wire.pktrate.seconds) = (5, 20);
        (wire.pktrate.count, wire.pktrate.last) = (77, 88);
        let r = testpf::rule_of(wire, |_| {});
        let t = &r.pktrate;
        assert_eq!(
            (t.limit.get(), t.seconds.get(), t.count.get()),
            (5000, 20, 0)
        );
        assert_eq!((r.wire.pktrate.limit, r.wire.pktrate.seconds), (5, 20));
        let none = testpf::rule();
        assert_eq!(none.pktrate.limit.get(), 0);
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

    /// Removes a node whatever states count in it and whatever time it has left.
    fn unlink(w: &mut PfWrite, sn: PfSrcNodeRef) {
        let run = sn.run.get(&**w);
        run.states.set(0);
        run.expire.set(getuptime() as i32);
        pf_remove_src_node(w, &sn);
        assert!(!sn.entry.is_linked());
    }

    /// A state of `rule` that has `nodes`, each counting it.
    fn state(w: &PfWrite, rule: &PfRuleRef, nodes: &[&PfSrcNodeRef]) -> PfStateRef {
        state_dir(w, rule, nodes, PF_IN)
    }

    /// The same, of direction `direction`.
    fn state_dir(
        w: &PfWrite,
        rule: &PfRuleRef,
        nodes: &[&PfSrcNodeRef],
        direction: u8,
    ) -> PfStateRef {
        let mut src_nodes = OwnedList::new();
        for sn in nodes {
            let states = &sn.run.get(&**w).states;
            states.set(states.get() + 1);
            let item = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem::new((*sn).clone()));
            src_nodes.push(item.unwrap());
        }
        let conf = PfStateConf {
            direction,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: rule.clone(),
            anchor: None,
            natrule: None,
            kif: testpf::kif("em0"),
            match_rules: OwnedList::new(),
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap();
        st.set_src_nodes(src_nodes);
        st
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
        let kif = testpf::TreeKif::new("em0");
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
        states[0].rm_src_node(&w, &one);
        assert!(insert(&mut w, &r, PF_SN_NONE, &v4(1, 0)).is_some());
        drop((states, sn));
        unlink(&mut w, one);
        unlink(&mut w, two);
    }

    /// `set limit src-nodes`: judged on the nodes that track, whatever a gone one is held by.
    #[test]
    fn the_limit_of_source_nodes_counts_those_that_track() {
        let _t = testpf::setup();
        let limit = PF_POOL_LIMITS[PF_LIMIT_SRC_NODES].pp.get().unwrap();
        let there = u32::try_from(limit.nout()).unwrap();
        let r = rule(0, 0);
        let mut w = pf_lock();
        let one = insert(&mut w, &r, PF_SN_NONE, &v4(1, 0)).unwrap();
        assert_eq!(limit.nout(), u64::from(there) + 1);
        assert_eq!(limit.set_hardlimit(there), Err(Errno::EINVAL));
        limit.set_hardlimit(there + 1).unwrap();
        assert!(insert(&mut w, &r, PF_SN_NONE, &v4(2, 0)).is_none());
        // The one there is found, not made.
        assert!(insert(&mut w, &r, PF_SN_NONE, &v4(1, 0)).is_some());
        let held = one.clone();
        unlink(&mut w, one);
        let two = insert(&mut w, &r, PF_SN_NONE, &v4(2, 0)).unwrap();
        limit.set_hardlimit(u32::MAX).unwrap();
        unlink(&mut w, two);
        drop(held);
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

        st.rm_src_node(&w, &one);
        assert_eq!((count(&one, &w), count(&two, &w)), (1, 1));
        // Not had any more: nothing to take.
        st.rm_src_node(&w, &one);
        assert_eq!(count(&one, &w), 1);
        assert!(pf_get_src_node(&st, PF_SN_NONE).is_none());
        assert!(pf_get_src_node(&st, PF_SN_ROUTE).is_some());
        assert_eq!(st.src_nodes().count(), 1);
        assert!(pf_get_src_node(&bystander, PF_SN_NONE).is_some());

        bystander.rm_src_node(&w, &one);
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

    /// A node goes when it has no state and its time is over, and gives back its count in its
    /// rule, in its interface and in the system's.
    #[test]
    fn a_source_node_goes_when_it_has_no_state_and_no_time() {
        let _t = testpf::setup();
        let removed = || PF_STATUS.scounters[SCNT_SRC_NODE_REMOVALS].get();
        let (out, nodes, gone) = (PF_SRC_TREE_PL.nout(), PF_STATUS.src_nodes(), removed());
        let kif = testpf::TreeKif::new("em0");
        let r = rule(0, 0);
        let mut w = pf_lock();
        let mut sn = None;
        assert!(pf_insert_src_node(
            &mut w,
            &mut sn,
            &r,
            PF_SN_NAT,
            AF_INET,
            &v4(1, 0),
            None,
            Some(&kif)
        ));
        let sn = sn.unwrap();
        let there = |w: &PfWrite| {
            (
                sn.entry.is_linked(),
                r.run.get(&**w).src_nodes.get(),
                kif.run.get(&**w).pfik_srcnodes.get(),
                PF_STATUS.src_nodes() - nodes,
                removed() - gone,
            )
        };
        let now = getuptime() as i32;
        for (states, expire) in [(1, now - 5), (0, now + 100), (2, now + 100)] {
            sn.run.get(&*w).states.set(states);
            sn.run.get(&*w).expire.set(expire);
            pf_remove_src_node(&mut w, &sn);
            assert_eq!(there(&w), (true, 1, 1, 1, 0));
        }
        sn.run.get(&*w).states.set(0);
        sn.run.get(&*w).expire.set(now);
        pf_remove_src_node(&mut w, &sn);
        assert_eq!(there(&w), (false, 0, 0, 0, 1));
        assert_eq!(PoolArc::count(&sn), 1);
        drop(sn);
        assert_eq!(PF_SRC_TREE_PL.nout(), out);
    }

    /// Fifty nodes, some over: the purge takes those and leaves the rest, in one walk.
    #[test]
    fn the_purge_takes_the_nodes_that_are_over() {
        let _t = testpf::setup();
        let out = PF_SRC_TREE_PL.nout();
        let r = rule(0, 0);
        let mut w = pf_lock();
        let now = getuptime() as i32;
        let mut kept = Vec::new();
        for n in 0..50 {
            let sn = insert(&mut w, &r, PF_SN_NONE, &v4(n, 0)).unwrap();
            let run = sn.run.get(&*w);
            // Runs of neighbours, both ends of the tree among them.
            let over = n % 7 < 3;
            run.expire.set(if over { now - 1 } else { now + 1000 });
            if n % 11 == 0 {
                run.states.set(1);
                run.expire.set(now - 1);
            }
            if n % 11 == 0 || !over {
                kept.push(n);
            }
        }
        pf_purge_expired_src_nodes(&mut w);
        let left: Vec<u8> = TREE_SRC_TRACKING
            .iter(&*w)
            .map(|sn| sn.addr.addr8[3])
            .collect();
        assert_eq!(left, kept);
        assert_eq!(PF_SRC_TREE_PL.nout(), out + kept.len() as u64);
        assert_eq!(r.run.get(&*w).src_nodes.get() as usize, kept.len());
        for sn in TREE_SRC_TRACKING.iter(&*w) {
            sn.run.get(&*w).states.set(0);
            sn.run.get(&*w).expire.set(now - 1);
        }
        pf_purge_expired_src_nodes(&mut w);
        assert_eq!(PF_SRC_TREE_PL.nout(), out);
        assert_eq!(r.run.get(&*w).src_nodes.get(), 0);
        pf_purge_expired_src_nodes(&mut w);
    }

    /// A rule off its ruleset lives while a source node counts in it, and lets go of all it
    /// names with the last.
    #[test]
    fn the_last_node_of_a_dead_rule_releases_it() {
        let _t = testrule::setup();
        let rs = pf_main_ruleset().unwrap();
        let mut w = pf_lock();
        let (r, held) = testrule::full(&mut w, rs, false);
        let nodes = [1, 2].map(|n| insert(&mut w, &r, PF_SN_NONE, &v4(n, 0)).unwrap());
        pf_rm_rule(&mut w, None, &r);
        assert!(held.all(&w));
        let [one, two] = nodes;
        unlink(&mut w, one);
        assert!(held.all(&w));
        unlink(&mut w, two);
        assert!(held.none(&w));
    }

    /// The nodes of a dying state count it down, once; the last state starts the node's time,
    /// the rule's or the system's.
    #[test]
    fn a_dying_state_counts_down_its_nodes() {
        let _t = testpf::setup();
        let mut w = pf_lock();
        let before = PF_DEFAULT_TIMEOUT[PFTM_SRC_NODE].get();
        PF_DEFAULT_TIMEOUT[PFTM_SRC_NODE].set(500);
        for (own, want) in [(0, 500), (30, 30)] {
            let mut wire = PfRuleWire::zeroed();
            wire.timeout[PFTM_SRC_NODE] = own;
            let r = testpf::rule_of(wire, |_| {});
            let [one, two] =
                [PF_SN_NONE, PF_SN_ROUTE].map(|t| insert(&mut w, &r, t, &v4(1, 0)).unwrap());
            let (a, b) = (state(&w, &r, &[&one, &two]), state(&w, &r, &[&one]));
            for sn in [&one, &two] {
                sn.conn.store(1, Ordering::Relaxed);
                sn.run.get(&*w).expire.set(0);
            }
            // The first had its handshake done, the second had not.
            a.src.tcp_est.set(1);
            let seen = |w: &PfWrite, sn: &PfSrcNode| {
                let run = sn.run.get(&**w);
                let states = run.states.get();
                (states, sn.conn.load(Ordering::Relaxed), run.expire.get())
            };
            let now = getuptime() as i32;
            pf_src_tree_remove_state(&w, &a);
            assert_eq!(seen(&w, &one), (1, 0, 0));
            let (states, conn, expire) = seen(&w, &two);
            assert_eq!((states, conn), (0, 0));
            assert!((now + want..now + want + 60).contains(&expire));
            // Twice is once.
            pf_src_tree_remove_state(&w, &a);
            assert_eq!(seen(&w, &one), (1, 0, 0));
            assert_eq!(a.src_nodes().count(), 0);

            one.conn.store(4, Ordering::Relaxed);
            pf_src_tree_remove_state(&w, &b);
            let (states, conn, expire) = seen(&w, &one);
            assert_eq!((states, conn), (0, 4));
            assert!((now + want..now + want + 60).contains(&expire));
            drop((a, b));
            unlink(&mut w, one);
            unlink(&mut w, two);
        }
        PF_DEFAULT_TIMEOUT[PFTM_SRC_NODE].set(before);
    }

    /// `st` established, in the state table by `key` on the wire and in the id tree.
    fn live(st: &PfStateRef, id: u64, key: PfStateKeyRef) {
        st.id.set(id);
        pf_update_state_timeout(st, PFTM_TCP_ESTABLISHED as u8);
        pf_set_protostate(st, PF_PEER_BOTH, TCPS_ESTABLISHED as u8);
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        assert!(pf_state_key_attach(&mut w, key, st, PF_SK_WIRE).is_some());
        assert!(TREE_ID.insert(&mut *w, st.as_pin()).is_none());
    }

    /// Takes it out again.
    fn dead(st: &PfStateRef) {
        let mut pf = pf_lock();
        let mut w = pf.state_write();
        TREE_ID.remove(&mut *w, st);
        drop(pf_state_key_detach(&mut w, st, PF_SK_WIRE));
    }

    /// Whether `st` was killed; a state is, or is not, whole.
    fn killed(st: &PfState) -> bool {
        let dead = usize::from(st.timeout()) == PFTM_PURGE;
        for p in [&st.src, &st.dst] {
            assert_eq!(usize::from(p.state.get()) == TCPS_CLOSED as usize, dead);
        }
        dead
    }

    /// `max-src-conn` and `max-src-conn-rate`: the connection past the limit is killed, and
    /// each limit has its counter.
    #[test]
    fn a_source_s_connections_are_limited() {
        let _t = testpf::setup();
        let limits = || {
            let l = &PF_STATUS.lcounters;
            [LCNT_SRCCONN, LCNT_SRCCONNRATE, LCNT_OVERLOAD_TABLE].map(|i| l[i].get())
        };
        // `max-src-conn`, the rate's limit in its 1000 seconds; for each connection what it
        // counts.
        for (max, rate, want) in [
            (0, 0, [[0, 0]; 4]),
            (2, 0, [[0, 0], [0, 0], [1, 0], [1, 0]]),
            (0, 3, [[0, 0], [0, 0], [0, 0], [0, 1]]),
            (2, 3, [[0, 0], [0, 0], [1, 0], [1, 1]]),
        ] {
            let mut wire = PfRuleWire::zeroed();
            wire.max_src_conn = max;
            (wire.max_src_conn_rate.limit, wire.max_src_conn_rate.seconds) = (rate, 1000);
            let r = testpf::rule_of(wire, |_| {});
            let sn = insert(&mut pf_lock(), &r, PF_SN_NONE, &v4(1, 0)).unwrap();
            for (n, [conn, over]) in (1..).zip(want) {
                let st = state(&pf_lock(), &r, &[&sn]);
                live(&st, n, testpf::key(1, n as u16, 2, 80, n as u16));
                let [a, b, t] = limits();
                assert_eq!(pf_src_connlimit(&st), conn + over != 0);
                assert_eq!(limits(), [a + conn, b + over, t], "{max} {rate} {n}");
                assert_eq!(killed(&st), conn + over != 0);
                assert_eq!(sn.conn.load(Ordering::Relaxed), n as u32);
                assert_eq!(st.src.tcp_est.get(), 1);
                dead(&st);
            }
            unlink(&mut pf_lock(), sn);
        }
        // A state with no node of the source's is not limited, whatever others it has.
        let r = rule(0, 0);
        let mut w = pf_lock();
        let sn = insert(&mut w, &r, PF_SN_NAT, &v4(1, 0)).unwrap();
        let st = state(&w, &r, &[&sn]);
        drop(w);
        assert!(!pf_src_connlimit(&st));
        assert_eq!(
            (sn.conn.load(Ordering::Relaxed), st.src.tcp_est.get()),
            (0, 0)
        );
        unlink(&mut pf_lock(), sn);
    }

    /// `overload <table> [flush [global]]`: the source's own address goes in the table; its
    /// other states die with it as the rule says, by the address of the side the state came
    /// from; nobody else's do.
    #[test]
    fn a_source_over_its_limit_is_blocked_and_flushed() {
        let _t = testtable::setup();
        let counted = || {
            let l = &PF_STATUS.lcounters;
            [LCNT_OVERLOAD_TABLE, LCNT_OVERLOAD_FLUSH].map(|i| l[i].get())
        };
        let ip = |a: &PfAddr| a.addr32(0);
        let (src, other) = (v4(1, 0), v4(2, 0));
        for dir in [PF_IN, PF_OUT] {
            for (flush, want) in [
                (0, [false, false]),
                (1, [true, false]),
                (1 | PF_FLUSH_GLOBAL, [true, true]),
            ] {
                let mut w = pf_lock();
                let kt = testtable::attached(&mut w, b"bad");
                let mut wire = PfRuleWire::zeroed();
                (wire.max_src_conn, wire.flush) = (1, flush);
                let r = testpf::rule_of(wire, |h| h.overload_tbl = Some(kt.clone()));
                let another = rule(0, 0);
                let sn = insert(&mut w, &r, PF_SN_NONE, &src).unwrap();
                // The one over the limit; the source's others of the rule and of another;
                // another source's; the same address on the other side.
                let sts = [&r, &r, &another, &r, &r].map(|r| state_dir(&w, r, &[], dir));
                let st = state_dir(&w, &r, &[&sn], dir);
                drop(w);
                let from = [&src, &src, &src, &other, &other];
                let to = [&other, &other, &other, &src, &v4(3, 0)].map(|a| *a);
                for (i, st) in (0usize..).zip(&sts) {
                    let (a, b) = (ip(from[i]), ip(&to[i]));
                    let (p, q) = (100 + i as u16, 80);
                    let k = if dir == PF_IN {
                        testpf::key(a, p, b, q, p)
                    } else {
                        testpf::key(b, q, a, p, p)
                    };
                    live(st, 10 + i as u64, k);
                }
                let k = if dir == PF_IN {
                    testpf::key(ip(&src), 9, ip(&other), 80, 9)
                } else {
                    testpf::key(ip(&other), 80, ip(&src), 9, 9)
                };
                live(&st, 1, k);

                let [table, flushed] = counted();
                assert!(!pf_src_connlimit(&st));
                assert!(!pfr_kentry_byaddr(&kt, &src, AF_INET, true));
                assert!(pf_src_connlimit(&st));
                assert!(pfr_kentry_byaddr(&kt, &src, AF_INET, true));
                assert!(!pfr_kentry_byaddr(&kt, &other, AF_INET, true));
                assert_eq!(counted(), [table + 1, flushed + u64::from(flush != 0)]);
                let [own, global] = want;
                assert!(killed(&st));
                let got: Vec<bool> = sts.iter().map(|st| killed(st)).collect();
                assert_eq!(
                    got,
                    [own, own, global, false, false],
                    "dir {dir} flush {flush}"
                );

                for st in sts.iter().chain([&st]) {
                    dead(st);
                }
                drop((sts, st));
                let mut w = pf_lock();
                unlink(&mut w, sn);
                // The rule was the table's, as `pf_rm_rule` found it on the node's way out.
                assert_eq!(kt.run.get(&*w).pfrkt_refcnt[PFR_REFCNT_RULE].get(), 0);
            }
        }
    }
}
/* </TESTS> */

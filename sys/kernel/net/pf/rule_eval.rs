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

/*
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2013 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 2016 Alexander Bluhm <bluhm@openbsd.org>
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
//! The rules against a packet with no state (`pf.c`, N8.5g1): which rule decides about it
//! ([`pf_match_rule`]), through the anchors, and what is then done with it ([`pf_test_rule`]).
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! Upstream: sys/net/pfvar_priv.h @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//! LZ: sys/net/pfvar_priv.rs@e8249449d905
//!
//! ## Deviations
//! - A limiter's `block` ends the evaluation. The C's leaves the rules of the anchor it is in
//!   and goes on with those after the anchor, which count, log and take from their limiters a
//!   packet that is already dropped (`docs/OPENBSD_BUGS.md` 933).
//! - `quick` on an anchor's rule ends the evaluation when a `pass` or `block` rule matched
//!   anywhere within the anchor, as pf.conf(5) has it. In the C one in an anchor inside it does
//!   not (`docs/OPENBSD_BUGS.md` 934).
//! - After a `match` rule with `af-to` the rules see the packet in its new family, of which
//!   both its addresses are; the C asks for the family it came with and compares the new
//!   destination as one of that (`docs/OPENBSD_BUGS.md` 935). pfctl(8) makes no such rule.
//! - A reason to drop is counted once, when it is found. The C counts it again as it hands it
//!   to its caller (`docs/OPENBSD_BUGS.md` 931).
//! - A packet with no kif matches no rule and is dropped: the C reads through the null pointer.
//!   pf_test drops such a packet before this.
//! - There is one reason to drop, the caller's own: the C leaves the reasons found after the
//!   walk in a variable of its own, so pflog(4)'s record of a packet dropped for its IP options
//!   says "match" (`docs/OPENBSD_BUGS.md` 932).
//! - The keys of a state that is not made are given back: the C leaks them
//!   (`docs/OPENBSD_BUGS.md` 937).
//! - A state has its `match` rules and its tag before it is in the table; the C writes them
//!   after, when another CPU may have found it (`docs/OPENBSD_BUGS.md` 936).
//! - A translated packet whose first mbuf cannot be made writable, or its header not written
//!   back, for want of memory is dropped (`PFRES_MEMORY`), its state kept. The C writes the
//!   header where it is, into a shared cluster too, which cannot fail.
//! - The first packet of an `af-to` state goes out in the other family whatever it is, and an
//!   ICMP message that the other family does not have is dropped, with no state made: the C sends
//!   on as it came, by the ordinary route, a packet in which it rewrote no port and no ICMP
//!   header (`docs/OPENBSD_BUGS.md` 868). What such a rule passes without making a state is
//!   dropped (decision 70, the same row), since a state alone translates a packet to the other
//!   family: an ICMP error that nobody asked for, a fragment that is not joined, and any packet
//!   when the rule says `no state`, an echo reply among them (one that nobody asked for matches
//!   no rule that keeps state, unless it is `sloppy`). The C sends those on as they came. As of
//!   the message with no counterpart, the reason counted here is the rule's `match` alone;
//!   pf_test counts `fragment` too, as for every fragment that the rules drop.
//! - carp(4) is not configured (LZ's deviation, kept): [`pf_match_rcvif`]'s `NCARP > 0` block,
//!   for which a packet of a carp interface came in on its parent, is left out.
//! - pfsync(4)'s two calls are behind the crate's `pfsync` feature, on by default (N8.5j): the
//!   new state's, and whether its packet waits until the other firewall has it. Such a packet
//!   is `PF_DEFER`'s and stays in `pd.m`: pf_test, which still changes it, gives it to
//!   `pfsync_defer` as the last thing it does. The C hands it over here and goes on writing
//!   through the pointer it has left.
//!
//! ## Redesign
//! - A `match` rule that translates changes the source nodes, the pools and perhaps the rules'
//!   own tree, with `PF_LOCK` lent whole, while the C stands on the rule in the middle of its
//!   queue. So the walk ([`PfWalk`]) can be left and taken up again: it runs with the lock lent
//!   shared, stops at such a rule with a counted handle of it, and goes on after it. A `match`
//!   rule that translates nothing does not stop it.
//! - Within one ruleset the walk goes from rule to rule by reference, as the C, and costs no
//!   atomic operation. Handles are taken where a ruleset is left: of the anchor's rule on the
//!   way in, and of the last rule that matched, if one did.
//! - The anchor stack is a cell of `PF_LOCK`, not one per CPU: the lock is held for the whole
//!   evaluation. A frame is where to go on in the ruleset it left, the rule that calls the
//!   anchor, for `anchor "a/*"` the child evaluated, and whether a rule decided within it; the
//!   ruleset and its own anchor follow from the frame below, and no jump target is needed. It
//!   is left empty at the end, so that it keeps no rule alive.
//! - `arsm` and `aruleset`, which the C sets and never reads, are gone.
//! - A state is made in steps that each own what they took ([`pf_create_state`]): a failure
//!   drops the state and its keys with their handles, and one place gives back what the
//!   limiters and the source nodes counted, as the C's `csfailed`.
//! - What [`pf_test_rule`] finds is a value ([`PfTestOut`]) of handles, not four pointers
//!   written through: its caller reads them after `PF_LOCK` is given back.
//! - The answer of `synproxy` is in one function; the C has it twice, and the second copy is
//!   never reached.

use core::cell::Cell;
use core::sync::atomic::Ordering;

use hal::ds::owned::{Member, OwnedEntry, OwnedList, SecondaryEntry};
use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::mem::pool::{Homed, PR_NOWAIT, PoolArc};
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::rwlock::Guarded;
use hal::sync::smr;
use sysdefs::base::endian::{htonl, htons, ntohl, ntohs};
use sysdefs::base::types::SaFamily;
#[cfg(feature = "pflog")]
use sysdefs::net::pfvar::PF_LOG_MATCHES;
use sysdefs::net::pfvar::{
    LCNT_STATES, PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_NOROUTE, PF_ADDR_RANGE,
    PF_ADDR_RTLABEL, PF_ADDR_TABLE, PF_ADDR_URPFFAILED, PF_AFRT, PF_ANCHOR_STACK_MAX, PF_DROP,
    PF_IN, PF_LIMITER_BLOCK, PF_LOG_ALL, PF_LOG_FORCE, PF_MATCH, PF_OSFP_ANY, PF_PASS, PF_PEER_DST,
    PF_PEER_SRC, PF_PRIO_ZERO, PF_SK_STACK, PF_SK_WIRE, PF_SKIP_AF, PF_SKIP_DIR, PF_SKIP_DST_ADDR,
    PF_SKIP_DST_PORT, PF_SKIP_IFP, PF_SKIP_PROTO, PF_SKIP_RDOM, PF_SKIP_SRC_ADDR, PF_SKIP_SRC_PORT,
    PF_SN_NONE, PF_SOURCELIM_ID_NONE, PF_STATE_MODULATE, PF_STATE_SYNPROXY, PF_STATELIM_ID_NONE,
    PF_SYNPROXY_DROP, PF_TCPS_PROXY_SRC, PF_WSCALE_MASK, PFOTHERS_NO_TRAFFIC, PFOTHERS_SINGLE,
    PFRES_CONGEST, PFRES_IPOPTIONS, PFRES_MATCH, PFRES_MAXSTATES, PFRES_MEMORY, PFRES_NOROUTE,
    PFRES_PROTCKSUM, PFRES_SRCLIMIT, PFRES_STATEINS, PFRES_SYNPROXY, PFRES_TRANSLATE, PFRULE_AFTO,
    PFRULE_FRAGMENT, PFRULE_IFBOUND, PFRULE_NOSYNC, PFRULE_ONCE, PFRULE_PFLOW, PFRULE_RETURN,
    PFRULE_RETURNICMP, PFRULE_RETURNRST, PFRULE_SRCTRACK, PFRULE_STATESLOPPY, PFSTATE_ALLOWOPTS,
    PFSTATE_NOSYNC, PFSTATE_PFLOW, PFSTATE_SCRUB_TCP, PFSTATE_SLOPPY, PFTM_ICMP_FIRST_PACKET,
    PFTM_OTHER_FIRST_PACKET, PFTM_TCP_FIRST_PACKET, PFTM_UDP_FIRST_PACKET, PFUDPS_NO_TRAFFIC,
    PFUDPS_SINGLE, PfAddr, PfAddrWrapWire, PfRuleLimiter,
};
#[cfg(feature = "pfsync")]
use sysdefs::net::pfvar::{PF_DEFER, PF_OUT};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{ICMP6_ECHO_REQUEST, ND_NEIGHBOR_ADVERT, ND_REDIRECT};
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
use sysdefs::netinet::ip_icmp::ICMP_ECHO;
use sysdefs::netinet::ip_icmp::icmp_infotype;
use sysdefs::netinet::tcp::{TH_ACK, TH_FIN, TH_RST, TH_SYN};
use sysdefs::netinet::tcp_fsm::{TCPS_CLOSED, TCPS_SYN_SENT};

use crate::assert::kpanic;
use crate::base::log::{LOG_ERR, LOG_NOTICE};
use crate::dev::rnd::{arc4random, arc4random_uniform};
use crate::net::if_::{if_congested, if_get_smr};
#[cfg(feature = "pflog")]
use crate::net::if_pflog::pflog_packet;
use crate::net::mbuf::Mbuf;
use crate::net::pf::cksum::pf_patch_32;
use crate::net::pf::divert::pf_tag_packet;
use crate::net::pf::hdr::{pf_routable, pf_rtlabel_match};
use crate::net::pf::limiter::{
    pf_source_find, pf_source_key, pf_source_rele, pf_source_used, pf_sourcelim_find,
    pf_statelim_find,
};
use crate::net::pf::pd::{PF_VPROTO_FRAGMENT, PfLoc, PfPdesc, reason_set};
use crate::net::pf::pf_if::{pfi_kif_match, pfi_match_addr};
use crate::net::pf::pf_lb::{PfCounted, PfSns, pf_get_transaddr, pf_set_rt_ifp, pf_translates};
use crate::net::pf::pf_norm::{pf_normalize_tcp_init, pf_normalize_tcp_stateful};
use crate::net::pf::pf_osfp::{pf_osfp_fingerprint, pf_osfp_match};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table::{pf_azero, pfr_match_addr};
#[cfg(feature = "pflog")]
use crate::net::pf::pfvar::PfAnchor;
use crate::net::pf::pfvar::{
    M_PF, PF_MAIN_ANCHOR, PF_RULE_ITEM_PL, PF_SN_ITEM_PL, PF_STATUS, PFI_ALL, PfAddrHandle,
    PfAnchorRef, PfRule, PfRuleItem, PfRuleRef, PfRuleSlist, PfSnItem, PfiKif, pf_match_addr,
};
use crate::net::pf::pfvar_priv::{
    PF_LOCK, PF_SOURCE_GC, PF_SOURCE_PL, PF_STATE_LINK_PL, PF_STATE_LINK_TYPE_SOURCELIM,
    PF_STATE_LINK_TYPE_STATELIM, PF_STATE_PL, PfLimiterCounters, PfSource, PfSourceRef,
    PfSourcelim, PfSourcelimRef, PfState, PfStateConf, PfStateHandles, PfStateLink, PfStateLinkage,
    PfStateRef, PfStatelim, PfStatelimRef, PfWrite,
};
use crate::net::pf::rule::{
    PF_DEFAULT_RULE, pf_match_addr_range, pf_match_gid, pf_match_port, pf_match_uid,
};
use crate::net::pf::rule_aux::{
    PfRuleActions, pf_calc_mss, pf_check_tcp_cksum, pf_get_mss, pf_get_wscale, pf_match_tag,
    pf_rule_to_actions, pf_socket_lookup, pf_tcp_iss, pf_translate,
};
use crate::net::pf::src_node::{
    count, pf_add_threshold, pf_check_threshold, pf_insert_src_node, pf_remove_src_node,
    pf_src_tree_remove_state,
};
use crate::net::pf::state::{pf_set_protostate, pf_state_insert, pf_state_key_setup};
use crate::net::pf::tag::pf_tag_ref;
use crate::net::pf::track::{TH_SEQ, write_back};
use crate::net::pf::translate::{PfTcpSeg, pf_icmp_mapping, pf_send_icmp, pf_send_tcp};
use crate::net::rtable::rtable_l2;
use crate::netinet::tcp_subr::TCP_MSSDFLT;
use crate::proc::ProcGlue;
use crate::time::tc::{getnsecuptime, gettime, getuptime};

/// A counted handle of a thing pf's trees or lists lend: every one is an item of its pool.
fn handle<T: Homed>(e: &T) -> PoolArc<T> {
    match PoolArc::from_ref(e) {
        Some(h) => h,
        None => kpanic(format_args!("pf: not a pool's item")),
    }
}

/// `(*c)++`.
fn bump(c: &Cell<u64>) {
    c.set(c.get().wrapping_add(1));
}

/// Whether `r` has one of the flags `f` (`PFRULE_*`).
fn flag(r: &PfRule, f: u32) -> bool {
    r.rule_flag.load(Ordering::Relaxed) & f != 0
}

/// `struct pf_anchor_stackframe`: the evaluation is in an anchor's ruleset.
struct PfAnchorFrame {
    /// `sf_r`: the rule that calls the anchor.
    r: PfRuleRef,
    /// `sf_child`: which of the anchor's children, for a rule that calls them all.
    child: Option<PfAnchorRef>,
    /// A `pass` or `block` rule has matched since the ruleset was entered, in it or in an
    /// anchor it calls.
    decided: bool,
}

impl PfAnchorFrame {
    /// The evaluation enters the anchor that `r` calls, or `child` of it.
    fn new(r: PfRuleRef, child: Option<PfAnchorRef>) -> Self {
        Self {
            r,
            child,
            decided: false,
        }
    }

    /// The anchor whose rules are evaluated.
    fn anchor(&self) -> Option<&PfAnchorRef> {
        self.child.as_ref().or(self.r.anchor.as_ref())
    }
}

/// `pf_anchor_stack`: the rulesets that wait for the one evaluated, the outermost first; the
/// main one has no frame of its own (`None`).
struct PfAnchorStack {
    frames: [Option<PfAnchorFrame>; Self::DEPTH],
    top: usize,
}

impl PfAnchorStack {
    /// The C's first frame is never used, and its last holds the top.
    const DEPTH: usize = PF_ANCHOR_STACK_MAX - 1;

    const fn new() -> Self {
        Self {
            frames: [const { None }; Self::DEPTH],
            top: 0,
        }
    }

    /// `pf_anchor_stack_push`: `f` waits; `false`, and `f` is gone, when the stack is full.
    #[must_use]
    fn push(&mut self, f: Option<PfAnchorFrame>) -> bool {
        let Some(place) = self.frames.get_mut(self.top) else {
            return false;
        };
        *place = f;
        self.top += 1;
        true
    }

    /// `pf_anchor_stack_pop`: the last that waits; `None` when none does.
    fn pop(&mut self) -> Option<Option<PfAnchorFrame>> {
        self.top = self.top.checked_sub(1)?;
        Some(self.frames[self.top].take())
    }
}

/// The one evaluation there is at a time has it.
static PF_ANCHOR_STACK: Guarded<PfAnchorStack> =
    Guarded::new_static(&PF_LOCK, PfAnchorStack::new());

/// `pf_match_rcvif`: the packet `m` came in on the interface or the group that `r` names
/// (`received-on`).
fn pf_match_rcvif(w: &PfWrite, nr: &NetReader<'_>, m: &Mbuf, r: &PfRule) -> bool {
    let index = m.m_pkthdr().ph_ifidx.get();
    if index == 0 {
        return false;
    }
    let g = smr::read();
    let Some(kif) = if_get_smr(index, &g).and_then(|ifp| ifp.pf_kif(nr)) else {
        let name = &r.wire.rcv_ifname;
        let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        dpfprintf(
            LOG_ERR,
            format_args!(
                "pf_match_rcvif: kif == NULL, @{} via {}",
                r.nr.get(),
                name[..end].escape_ascii()
            ),
        );
        return false;
    };
    pfi_kif_match(w, r.rcv_kif.as_deref(), kif)
}

/// `PF_MISMATCHAW`: the address `x` of family `af` is not what the operand `aw`, with the
/// object `h` it names, asks for, or is and the rule says `!` (`neg`). `kif`: the packet's
/// interface, for the operand that asks for the way back to a source.
#[allow(clippy::too_many_arguments)] // the C's six, the operand's object and the proof
fn pf_mismatchaw(
    w: &PfWrite,
    net: &NetHeld<'_>,
    aw: &PfAddrWrapWire,
    h: &PfAddrHandle,
    x: &PfAddr,
    af: SaFamily,
    neg: bool,
    kif: Option<&PfiKif>,
    rtid: i32,
) -> bool {
    let mismatch = match (aw.type_, h) {
        (PF_ADDR_NOROUTE, _) => pf_routable(w, x, af, None, rtid, net),
        (PF_ADDR_URPFFAILED, _) => {
            kif.is_some_and(|kif| pf_routable(w, x, af, Some(kif), rtid, net))
        }
        (PF_ADDR_RTLABEL, _) => !pf_rtlabel_match(x, af, aw, rtid, net),
        (PF_ADDR_TABLE, PfAddrHandle::Tbl(t)) => !pfr_match_addr(t, x, af),
        (PF_ADDR_DYNIFTL, PfAddrHandle::Dyn(d)) => !pfi_match_addr(w, d, x, af),
        (PF_ADDR_RANGE, _) => !pf_match_addr_range(&aw.v.addr(), &aw.v.mask(), x, af),
        (PF_ADDR_ADDRMASK, _) => {
            let mask = aw.v.mask();
            !pf_azero(&mask, af) && !pf_match_addr(false, &aw.v.addr(), &mask, x, af)
        }
        // A rule is never without the object it names.
        (PF_ADDR_TABLE | PF_ADDR_DYNIFTL, _) => true,
        _ => false,
    };
    mismatch != neg
}

/// `enum pf_test_status`: how an evaluation ended. `Ok` and `Quick` leave the last rule that
/// matched to decide, `Fail` drops the packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PfTestRv {
    /// `PF_TEST_FAIL`.
    Fail,
    /// `PF_TEST_OK`.
    Ok,
    /// `PF_TEST_QUICK`.
    Quick,
}

/// The last `pass` or `block` rule that matched.
struct PfFound {
    /// `*rm`.
    r: PfRuleRef,
    /// `*am`: the rule that calls the anchor `r` is in; none for a rule of the main ruleset.
    a: Option<PfRuleRef>,
    /// `*rsm`: the anchor whose ruleset `r` is in; none for the main ruleset.
    ruleset: Option<PfAnchorRef>,
}

/// The limiters that a state of the last rule that matched counts in.
#[derive(Default)]
struct Limits {
    /// `statelim`.
    statelim: Option<PfStatelimRef>,
    /// `sourcelim`.
    sourcelim: Option<PfSourcelimRef>,
    /// `source`: the packet's source in `sourcelim`, once that has it.
    source: Option<PfSourceRef>,
}

/// `struct pf_test_ctx`: a packet, and what its evaluation has found so far.
struct PfTestCtx<'p, 'k> {
    /// `pd`.
    pd: &'p mut PfPdesc<'k>,
    /// `reason`: the caller's own. Set and counted where the reason is found.
    reason: &'p mut u16,
    /// `act`: what the matching rules ask for.
    act: PfRuleActions,
    /// `icmptype`, `icmpcode`: of an ICMP or ICMPv6 message.
    icmptype: u8,
    /// `icmpcode`.
    icmpcode: u8,
    /// `icmp_dir`: `PF_IN` for a query, `PF_OUT` for an answer.
    icmp_dir: u8,
    /// `state_icmp`: the message keeps no state of its own.
    state_icmp: bool,
    /// `virtual_type`: the type of the message's query, in network order.
    virtual_type: u16,
    /// `tag`: the packet's pf tag; -1 until a rule asks for it or sets one.
    tag: i32,
    /// `rules`: the `match` rules that matched, the first one first.
    rules: OwnedList<PfRuleSlist>,
    /// `nr`: the rule that translated the packet last.
    nr: Option<PfRuleRef>,
    /// `sns`: the source nodes its state will count in.
    sns: PfSns,
    /// The addresses that `least-states` pools count a state for, its own or not yet.
    counted: PfCounted,
    /// `*rm`, `*am` and `*rsm`; none while only the default rule stands.
    found: Option<PfFound>,
    /// `statelim`, `sourcelim` and `source`.
    limits: Limits,
}

impl<'p, 'k> PfTestCtx<'p, 'k> {
    /// The evaluation of `pd` begins: nothing matched, the routing table its domain's.
    fn new(pd: &'p mut PfPdesc<'k>, reason: &'p mut u16) -> Self {
        let act = PfRuleActions {
            rtableid: i32::from(pd.rdomain),
            ..PfRuleActions::default()
        };
        Self {
            pd,
            reason,
            act,
            icmptype: 0,
            icmpcode: 0,
            icmp_dir: 0,
            state_icmp: false,
            virtual_type: 0,
            tag: -1,
            rules: OwnedList::new(),
            nr: None,
            sns: PfSns::default(),
            counted: PfCounted::default(),
            found: None,
            limits: Limits::default(),
        }
    }

    /// `REASON_SET(&ctx->reason, x)`.
    fn reason_set(&mut self, x: u16) {
        reason_set(Some(&mut *self.reason), x);
    }
}

/// Why a rule does not match.
#[derive(Clone, Copy)]
enum Miss {
    /// The next rule is asked.
    Next,
    /// No rule matches before the end of this `skip` step (`PF_SKIP_*`).
    Skip(usize),
    /// The rule's limiter is full, and the rule says that the packet is dropped, for this
    /// reason.
    Drop(u16),
}

/// `PF_TEST_ATTRIB`: goes on unless `t`.
#[inline(always)]
fn unless(t: bool, miss: Miss) -> Result<(), Miss> {
    if t { Err(miss) } else { Ok(()) }
}

/// What a rule asks that the rules after it often ask too, so that `skip` steps tell where a
/// rule asks something else.
#[inline]
fn skip_attribs(
    w: &PfWrite,
    net: &NetHeld<'_>,
    ctx: &PfTestCtx<'_, '_>,
    kif: &PfiKif,
    r: &PfRule,
) -> Result<(), Miss> {
    let (pd, e) = (&*ctx.pd, &r.wire);
    unless(
        pfi_kif_match(w, r.kif.as_deref(), kif) == (e.ifnot != 0),
        Miss::Skip(PF_SKIP_IFP),
    )?;
    unless(
        e.direction != 0 && e.direction != pd.dir,
        Miss::Skip(PF_SKIP_DIR),
    )?;
    unless(
        e.onrdomain >= 0 && (e.onrdomain == i32::from(pd.rdomain)) == (e.ifnot != 0),
        Miss::Skip(PF_SKIP_RDOM),
    )?;
    // The packet as the rules before translated it, its family too (`docs/OPENBSD_BUGS.md`
    // 935).
    unless(e.af != 0 && e.af != pd.naf, Miss::Skip(PF_SKIP_AF))?;
    unless(
        e.proto != 0 && e.proto != pd.proto,
        Miss::Skip(PF_SKIP_PROTO),
    )?;
    let (neg, rtid) = (e.src.neg != 0, ctx.act.rtableid);
    unless(
        pf_mismatchaw(
            w,
            net,
            &e.src.addr,
            &r.src,
            &pd.nsaddr,
            pd.naf,
            neg,
            Some(kif),
            rtid,
        ),
        Miss::Skip(PF_SKIP_SRC_ADDR),
    )?;
    let neg = e.dst.neg != 0;
    unless(
        pf_mismatchaw(
            w,
            net,
            &e.dst.addr,
            &r.dst,
            &pd.ndaddr,
            pd.naf,
            neg,
            None,
            rtid,
        ),
        Miss::Skip(PF_SKIP_DST_ADDR),
    )
}

/// `pd->lookup`: the packet's socket has been looked for, once in an evaluation.
fn look_up<G: ProcGlue>(net: &NetHeld<'_>, pd: &mut PfPdesc<'_>) {
    if pd.lookup.done == 0 {
        pd.lookup.done = if pf_socket_lookup::<G>(net, pd) {
            1
        } else {
            -1
        };
    }
}

/// What a rule asks of the protocol's header.
#[inline]
fn proto_attribs<G: ProcGlue>(
    w: &PfWrite,
    net: &NetHeld<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    r: &PfRule,
) -> Result<(), Miss> {
    let e = &r.wire;
    let proto = i32::from(ctx.pd.virtual_proto);
    match proto {
        _ if ctx.pd.virtual_proto == PF_VPROTO_FRAGMENT => {
            // A fragment has no header to ask: a rule that asks anything of it does not match.
            let tcp = i32::from(ctx.pd.proto) == IPPROTO_TCP && e.flagset != 0;
            let ports = e.src.port_op | e.dst.port_op;
            let asks = ports | e.uid.op | e.gid.op != 0 || e.type_ | e.code != 0;
            unless(tcp || asks, Miss::Next)
        }
        IPPROTO_TCP | IPPROTO_UDP => {
            if proto == IPPROTO_TCP {
                unless(e.flagset & ctx.pd.tcp().th_flags != e.flags, Miss::Next)?;
                unless(
                    e.os_fingerprint != PF_OSFP_ANY
                        && !pf_osfp_match(pf_osfp_fingerprint(w, ctx.pd), e.os_fingerprint),
                    Miss::Next,
                )?;
            }
            let port = |op, [a, b]: [u16; 2], p| op != 0 && !pf_match_port(op, a, b, p);
            unless(
                port(e.src.port_op, e.src.port, ctx.pd.nsport),
                Miss::Skip(PF_SKIP_SRC_PORT),
            )?;
            unless(
                port(e.dst.port_op, e.dst.port, ctx.pd.ndport),
                Miss::Skip(PF_SKIP_DST_PORT),
            )?;
            if e.uid.op != 0 {
                look_up::<G>(net, ctx.pd);
                let [a, b] = e.uid.uid;
                unless(!pf_match_uid(e.uid.op, a, b, ctx.pd.lookup.uid), Miss::Next)?;
            }
            if e.gid.op != 0 {
                look_up::<G>(net, ctx.pd);
                let [a, b] = e.gid.gid;
                unless(!pf_match_gid(e.gid.op, a, b, ctx.pd.lookup.gid), Miss::Next)?;
            }
            Ok(())
        }
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            // A rule has 1 more than the type and the code it asks for: 0 asks for none.
            let other = |asked: u16, is: u8| asked != 0 && asked != u16::from(is) + 1;
            unless(
                other(e.type_, ctx.icmptype) || other(e.code, ctx.icmpcode),
                Miss::Next,
            )?;
            // An answer makes no state, but for a neighbour's advertisement.
            let advert = proto == IPPROTO_ICMPV6 && ctx.icmptype == ND_NEIGHBOR_ADVERT;
            unless(
                e.keep_state != 0
                    && !ctx.state_icmp
                    && !flag(r, PFRULE_STATESLOPPY)
                    && ctx.icmp_dir != PF_IN
                    && !advert,
                Miss::Next,
            )
        }
        _ => Ok(()),
    }
}

/// What a rule asks of the packet itself.
#[inline]
fn packet_attribs(
    w: &PfWrite,
    nr: &NetReader<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    r: &PfRule,
) -> Result<(), Miss> {
    let e = &r.wire;
    unless(
        flag(r, PFRULE_FRAGMENT) && ctx.pd.virtual_proto != PF_VPROTO_FRAGMENT,
        Miss::Next,
    )?;
    unless(e.tos != 0 && e.tos != ctx.pd.tos, Miss::Next)?;
    unless(
        e.prob != 0 && e.prob <= arc4random_uniform(u32::MAX - 1) + 1,
        Miss::Next,
    )?;
    let Some(m) = ctx.pd.m.as_deref() else {
        // A packet in evaluation always has its mbufs.
        return Err(Miss::Next);
    };
    unless(
        e.match_tag != 0 && !pf_match_tag(m, r, &mut ctx.tag),
        Miss::Next,
    )?;
    unless(
        r.rcv_kif.is_some() && pf_match_rcvif(w, nr, m, r) == (e.rcvifnot != 0),
        Miss::Next,
    )?;
    let prio = if e.prio == PF_PRIO_ZERO { 0 } else { e.prio };
    unless(
        e.prio != 0 && prio != m.m_pkthdr().pf.prio.get(),
        Miss::Next,
    )
}

/// Whether one more fits the rate of `token` nanoseconds each, `bucket` of them at once at
/// most, that has been used up to `ts`. A rate long unused is not saved past its bucket.
fn rate_admits(ts: &Cell<u64>, token: u64, bucket: u64) -> bool {
    let now = getnsecuptime();
    let diff = now.wrapping_sub(ts.get());
    if diff < token {
        return false;
    }
    if diff > bucket {
        ts.set(now.wrapping_sub(bucket));
    }
    true
}

/// A rule's limiter lets no state more in: the rule does not match or, with `block`, the
/// packet is dropped for `reason`.
fn limited(l: &PfRuleLimiter, reason: u16) -> Miss {
    if l.limiter_action == PF_LIMITER_BLOCK {
        Miss::Drop(reason)
    } else {
        Miss::Next
    }
}

/// The state limiter of `r`, if it has one, with room for a state more. One that is not there
/// is as one that is full: the rule can make no state.
fn statelim_admits<'a>(w: &'a PfWrite, r: &PfRule) -> Result<Option<&'a PfStatelim>, Miss> {
    let l = &r.wire.statelim;
    let id = u32::from(l.id);
    if id == PF_STATELIM_ID_NONE {
        return Ok(None);
    }
    let lim = pf_statelim_find(&**w, id).ok_or(Miss::Next)?;
    let run = lim.run.get(&**w);
    if run.pfstlim_inuse.get() >= run.pfstlim_limit.get() {
        bump(&run.pfstlim_counters.hardlimited);
        return Err(limited(l, PFRES_MAXSTATES));
    }
    if run.pfstlim_rate.limit.get() != 0
        && !rate_admits(
            &run.pfstlim_rate_ts,
            run.pfstlim_rate_token.get(),
            run.pfstlim_rate_bucket.get(),
        )
    {
        bump(&run.pfstlim_counters.ratelimited);
        return Err(limited(l, PFRES_MAXSTATES));
    }
    Ok(Some(lim))
}

/// A source limiter with room for a state of a packet's source, and that source in it if it
/// has it.
type Source<'a> = (&'a PfSourcelim, Option<&'a PfSource>);

/// The source limiter of `r`, if it has one, with room for a state more of the packet's
/// source. One that is not there is as one that is full.
fn sourcelim_admits<'a>(
    w: &'a PfWrite,
    pd: &PfPdesc<'_>,
    r: &PfRule,
) -> Result<Option<Source<'a>>, Miss> {
    let l = &r.wire.sourcelim;
    let id = u32::from(l.id);
    if id == PF_SOURCELIM_ID_NONE {
        return Ok(None);
    }
    let lim = pf_sourcelim_find(w, id).ok_or(Miss::Next)?;
    let run = lim.run.get(&**w);
    let key = pf_source_key(w, lim, pd.af, pd.rdomain, &pd.ld_addr(pd.src));
    let Some(sr) = pf_source_find(w, lim, &key) else {
        // One that is new will (should) admit a state.
        if run.pfsrlim_nsources.get() >= run.pfsrlim_entries.get() {
            bump(&run.pfsrlim_counters.addrlimited);
            return Err(limited(l, PFRES_SRCLIMIT));
        }
        return Ok(Some((lim, None)));
    };
    let src = sr.run.get(&**w);
    let counted: fn(&PfLimiterCounters) -> &Cell<u64>;
    let over = if src.pfsr_inuse.get() >= run.pfsrlim_limit.get() {
        counted = |c| &c.hardlimited;
        bump(&run.pfsrlim_counters.hardlimited);
        true
    } else {
        counted = |c| &c.ratelimited;
        let over = run.pfsrlim_rate.limit.get() != 0
            && !rate_admits(
                &src.pfsr_rate_ts,
                run.pfsrlim_rate_token.get(),
                run.pfsrlim_rate_bucket.get(),
            );
        if over {
            bump(&run.pfsrlim_counters.ratelimited);
        }
        over
    };
    if over {
        bump(counted(&src.pfsr_counters));
        return Err(limited(l, PFRES_SRCLIMIT));
    }
    Ok(Some((lim, Some(sr))))
}

/// The limiters a state of the rule that matched will count in.
type Limiters<'a> = (Option<&'a PfStatelim>, Option<Source<'a>>);

/// Whether `r` matches the packet: everything it asks, in the C's order, its limiters and,
/// last of all, its packet rate, which counts the packets that match all the rest.
#[inline]
fn matches<'a, G: ProcGlue>(
    w: &'a PfWrite,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    kif: &PfiKif,
    r: &PfRule,
) -> Result<Limiters<'a>, Miss> {
    unless(r.is_expired(), Miss::Next)?;
    bump(&r.run.get(&**w).evaluations);
    skip_attribs(w, net, ctx, kif, r)?;
    proto_attribs::<G>(w, net, ctx, r)?;
    packet_attribs(w, nr, ctx, r)?;
    let statelim = statelim_admits(w, r)?;
    let source = sourcelim_admits(w, ctx.pd, r)?;
    if r.pktrate.limit.get() != 0 {
        pf_add_threshold(&r.pktrate);
        unless(pf_check_threshold(&r.pktrate), Miss::Next)?;
    }
    Ok((statelim, source))
}

/// Where the evaluation of a ruleset goes on.
enum At {
    /// At its first rule.
    First,
    /// After this rule, an anchor's, whose rulesets are done.
    After(PfRuleRef),
    /// At this `match` rule, whose translation is done.
    Translated(PfRuleRef),
}

/// Why the evaluation of a ruleset stopped.
enum Step {
    /// Its rules are over.
    End,
    /// An anchor's rule matched: its ruleset is next.
    Enter(PfAnchorFrame),
    /// This `match` rule matched, and the packet must be translated before the next.
    Translate(PfRuleRef),
    /// The whole evaluation is over.
    Done(PfTestRv),
}

/// What a [`PfWalk`] stopped for.
enum Run {
    /// The packet is to be translated by this `match` rule ([`pf_get_transaddr`]); the walk
    /// goes on at the next [`PfWalk::run`].
    Translate(PfRuleRef),
    /// The evaluation is over.
    Done(PfTestRv),
}

/// The rule that matched last in the ruleset evaluated, lent by it.
struct Hit<'a> {
    r: &'a PfRule,
    statelim: Option<&'a PfStatelim>,
    source: Option<Source<'a>>,
}

impl Hit<'_> {
    /// The rule, its anchor and its limiters kept for `ctx`, past the lock's loan.
    fn keep(&self, ctx: &mut PfTestCtx<'_, '_>, cur: Option<&PfAnchorFrame>) {
        ctx.found = Some(PfFound {
            r: handle(self.r),
            a: cur.map(|f| f.r.clone()),
            ruleset: cur.and_then(PfAnchorFrame::anchor).cloned(),
        });
        ctx.limits = Limits {
            statelim: self.statelim.map(handle),
            sourcelim: self.source.map(|(lim, _)| handle(lim)),
            source: self.source.and_then(|(_, sr)| sr).map(handle),
        };
    }
}

/// `pf_log_matches`: the packet shown to pflog once more for each `match log (matches)` rule it
/// has matched, with the rule `rm` that matches it now, in `anchor`, called by `am`. Such a
/// rule itself has been logged already.
#[cfg(feature = "pflog")]
fn pf_log_matches<G: ProcGlue>(
    net: &NetHeld<'_>,
    pd: &mut PfPdesc<'_>,
    rm: &PfRule,
    am: Option<&PfRule>,
    anchor: Option<&PfAnchor>,
    matchrules: &OwnedList<PfRuleSlist>,
) {
    if rm.wire.log & PF_LOG_MATCHES != 0 {
        return;
    }
    // The last one matched first.
    let mut ri = matchrules.last();
    while let Some(i) = ri {
        if i.r.wire.log & PF_LOG_MATCHES != 0 {
            pflog_packet::<G>(net, pd, PFRES_MATCH as u8, rm, am, anchor, Some(&i.r));
        }
        ri = matchrules.prev(i);
    }
}

/// The walk over the rules, which can be left where a `match` rule translates and taken up
/// after it. What it stands on while it is left is kept by handles, its own and the stack's.
struct PfWalk {
    /// The anchor whose ruleset is evaluated; none for the main one.
    cur: Option<PfAnchorFrame>,
    /// Where the evaluation goes on in it.
    from: At,
}

impl PfWalk {
    /// `pf_anchor_stack_init`: the evaluation begins at the first rule of the main ruleset.
    fn new(w: &mut PfWrite) -> Self {
        debug_assert_eq!(PF_ANCHOR_STACK.get(&**w).top, 0);
        Self {
            cur: None,
            from: At::First,
        }
    }

    /// Goes on with the evaluation of the packet of `ctx` until a rule translates it or the
    /// rules are over.
    fn run<G: ProcGlue>(
        &mut self,
        w: &mut PfWrite,
        net: &NetHeld<'_>,
        nr: &NetReader<'_>,
        ctx: &mut PfTestCtx<'_, '_>,
    ) -> Run {
        loop {
            let from = core::mem::replace(&mut self.from, At::First);
            let (step, decided) = level::<G>(w, net, nr, ctx, self.cur.as_ref(), from);
            if decided && let Some(f) = &mut self.cur {
                f.decided = true;
            }
            match step {
                Step::Done(rv) => return Run::Done(rv),
                Step::Translate(r) => {
                    self.from = At::Translated(r.clone());
                    return Run::Translate(r);
                }
                Step::Enter(f) => {
                    let below = self.cur.replace(f);
                    if !PF_ANCHOR_STACK.get_mut(&mut **w).push(below) {
                        // The C hands its caller the reason it began with.
                        ctx.reason_set(PFRES_MATCH);
                        return Run::Done(PfTestRv::Fail);
                    }
                }
                Step::End => {
                    let Some(below) = PF_ANCHOR_STACK.get_mut(&mut **w).pop() else {
                        return Run::Done(PfTestRv::Ok);
                    };
                    let done = core::mem::replace(&mut self.cur, below);
                    let Some(PfAnchorFrame { r, child, decided }) = done else {
                        kpanic(format_args!("pf_match_rule: an anchor without its rule"));
                    };
                    if decided {
                        if r.wire.quick != 0 {
                            return Run::Done(PfTestRv::Quick);
                        }
                        // It was within the anchor below as well.
                        if let Some(f) = &mut self.cur {
                            f.decided = true;
                        }
                    }
                    let all = child.as_ref().zip(r.anchor.as_ref());
                    let next = all.and_then(|(c, a)| a.children.next(&**w, c)).map(handle);
                    if next.is_none() {
                        self.from = At::After(r);
                        continue;
                    }
                    // Where one was popped there is room for one.
                    let below = self.cur.replace(PfAnchorFrame::new(r, next));
                    let _ = PF_ANCHOR_STACK.get_mut(&mut **w).push(below);
                }
            }
        }
    }

    /// The evaluation is over: nothing of it is kept.
    fn end(self, w: &mut PfWrite) {
        while PF_ANCHOR_STACK.get_mut(&mut **w).pop().is_some() {}
    }
}

/// Evaluates the ruleset of `cur`, the main one without, `from` where it was left, up to its
/// end or to a rule that something else must be done for first; and whether a `pass` or `block`
/// rule matched in it meanwhile.
fn level<G: ProcGlue>(
    w: &PfWrite,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    cur: Option<&PfAnchorFrame>,
    from: At,
) -> (Step, bool) {
    let anchor = match cur {
        Some(f) => f.anchor(),
        None => PF_MAIN_ANCHOR.get(),
    };
    let (Some(anchor), Some(kif)) = (anchor, ctx.pd.kif) else {
        // No anchor: pf is not attached, and there are no rules. No kif: see the deviations.
        let rv = if ctx.pd.kif.is_some() {
            PfTestRv::Ok
        } else {
            ctx.reason_set(PFRES_MATCH);
            PfTestRv::Fail
        };
        return (Step::Done(rv), false);
    };
    let rules = anchor.ruleset.rules.get(&**w);
    let queue = &anchor.ruleset.queues[usize::from(rules.active.ptr.get())];
    let mut hit: Option<Hit<'_>> = None;

    let mut next = match &from {
        At::First => queue.first(&**w),
        At::After(r) => queue.next(&**w, r),
        At::Translated(r) => {
            if matched::<G>(net, ctx, cur, r) {
                return (Step::Done(PfTestRv::Quick), false);
            }
            queue.next(&**w, r)
        }
    };
    let step = loop {
        let Some(r) = next else {
            break Step::End;
        };
        let (statelim, source) = match matches::<G>(w, net, nr, ctx, kif, r) {
            Ok(limiters) => limiters,
            Err(Miss::Next) => {
                next = queue.next(&**w, r);
                continue;
            }
            Err(Miss::Skip(i)) => {
                next = r.skip[i].get(&**w).as_deref();
                continue;
            }
            Err(Miss::Drop(reason)) => {
                ctx.reason_set(reason);
                break Step::Done(PfTestRv::Fail);
            }
        };

        if r.wire.tag != 0 {
            ctx.tag = i32::from(r.wire.tag);
        }
        if let Some(a) = &r.anchor {
            let child = if r.wire.anchor_wildcard == 0 {
                None
            } else {
                let Some(first) = a.children.min(&**w) else {
                    next = queue.next(&**w, r);
                    continue;
                };
                Some(handle(first))
            };
            break Step::Enter(PfAnchorFrame::new(handle(r), child));
        }
        if flag(r, PFRULE_ONCE) {
            if !r.set_expired() {
                next = queue.next(&**w, r);
                continue;
            }
            r.exptime.set(gettime());
        }

        if r.wire.action == PF_MATCH {
            let item = PF_RULE_ITEM_PL.get(PR_NOWAIT, || PfRuleItem {
                entry: OwnedEntry::new(),
                r: handle(r),
            });
            let Some(item) = item else {
                ctx.reason_set(PFRES_MEMORY);
                break Step::Done(PfTestRv::Fail);
            };
            ctx.rules.push(item);
            pf_rule_to_actions(r, &mut ctx.act);
            if flag(r, PFRULE_AFTO) {
                ctx.pd.naf = r.wire.naf;
            }
            if pf_translates(r, ctx.pd) {
                break Step::Translate(handle(r));
            }
        } else {
            hit = Some(Hit {
                r,
                statelim,
                source,
            });
        }
        if matched::<G>(net, ctx, cur, r) {
            break Step::Done(PfTestRv::Quick);
        }
        next = queue.next(&**w, r);
    };
    if let Some(hit) = &hit {
        hit.keep(ctx, cur);
    }
    (step, hit.is_some())
}

/// What is left to do for `r`, which matched, and, when it is a `match` rule, translated: the
/// logs. Whether it is the last rule asked (`quick`).
fn matched<G: ProcGlue>(
    net: &NetHeld<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    cur: Option<&PfAnchorFrame>,
    r: &PfRule,
) -> bool {
    #[cfg(feature = "pflog")]
    {
        let a = cur.map(|f| &*f.r);
        let anchor = cur.and_then(PfAnchorFrame::anchor).map(|a| &**a);
        if r.wire.action == PF_MATCH && r.wire.log != 0 {
            ctx.reason_set(PFRES_MATCH);
            pflog_packet::<G>(net, ctx.pd, PFRES_MATCH as u8, r, a, anchor, None);
        }
        if ctx.act.log & PF_LOG_MATCHES != 0 {
            pf_log_matches::<G>(net, ctx.pd, r, a, anchor, &ctx.rules);
        }
    }
    #[cfg(not(feature = "pflog"))]
    let _ = (net, ctx, cur);
    r.wire.quick != 0
}

/// `pf_match_rule`: which rule decides about the packet of `ctx` (`ctx.found`), and what the
/// `match` rules before it did to the packet. The reason of a `Fail` is the caller's already.
fn pf_match_rule<G: ProcGlue>(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
) -> PfTestRv {
    let mut walk = PfWalk::new(w);
    let rv = loop {
        match walk.run::<G>(w, net, nr, ctx) {
            Run::Done(rv) => break rv,
            Run::Translate(r) => {
                let (sns, counted, rt) = (&mut ctx.sns, &mut ctx.counted, ctx.act.rtableid);
                if pf_get_transaddr(w, &r, ctx.pd, rt, sns, counted, &mut ctx.nr).is_err() {
                    ctx.reason_set(PFRES_TRANSLATE);
                    break PfTestRv::Fail;
                }
            }
        }
    };
    walk.end(w);
    rv
}

/// What [`pf_test_rule`] tells its caller beside the verdict.
#[derive(Default)]
pub struct PfTestOut {
    /// `*rm`: the rule that decided; none for the default rule.
    pub r: Option<PfRuleRef>,
    /// `*am`: the rule that calls the anchor `r` is in; none in the main ruleset.
    pub a: Option<PfRuleRef>,
    /// `*rsm`: the anchor whose ruleset `r` is in; none for the main ruleset.
    pub ruleset: Option<PfAnchorRef>,
    /// `*sm`: the state the packet made.
    pub st: Option<PfStateRef>,
}

/// `pf_test_rule`: the verdict of the rules on the packet `pd`, which has no state (`PF_*`),
/// and what it takes: the packet translated, tagged and logged, a state made for the packets
/// to come, an answer sent for one that is refused. `reason` gets why, counted.
///
/// `nr`: the reader of the net cells that lends the packet's kif.
///
/// `PF_DEFER`: the caller gives the packet to pfsync(4) (`pfsync_defer`) as the last thing it does
/// with it, and sends it on when pfsync refuses it.
pub fn pf_test_rule<G: ProcGlue>(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    pd: &mut PfPdesc<'_>,
    reason: &mut u16,
) -> (u8, PfTestOut) {
    let mut ctx = PfTestCtx::new(pd, reason);
    if ctx.pd.dir == PF_IN && if_congested() {
        ctx.reason_set(PFRES_CONGEST);
        return (PF_DROP, PfTestOut::default());
    }
    ctx.map_icmp();

    let rv = pf_match_rule::<G>(w, net, nr, &mut ctx);
    let found = ctx.found.take();
    let mut st = None;
    let action = match rv {
        PfTestRv::Fail => PF_DROP,
        PfTestRv::Ok | PfTestRv::Quick => {
            apply_rule::<G>(w, net, &mut ctx, found.as_ref(), &mut st)
        }
    };
    if st.is_none() {
        // The C's pools count a state that is not there (`docs/OPENBSD_BUGS.md` 738).
        ctx.counted.give_back_all(w);
    }
    let out = match found {
        Some(f) => PfTestOut {
            r: Some(f.r),
            a: f.a,
            ruleset: f.ruleset,
            st,
        },
        None => PfTestOut {
            st,
            ..PfTestOut::default()
        },
    };
    (action, out)
}

impl PfTestCtx<'_, '_> {
    /// An ICMP or ICMPv6 message has its identifier and its query's type for ports, as in the
    /// keys of its state.
    fn map_icmp(&mut self) {
        let pd = &mut *self.pd;
        if !matches!(i32::from(pd.virtual_proto), IPPROTO_ICMP | IPPROTO_ICMPV6) {
            return;
        }
        // Both headers begin with the type and the code.
        self.icmptype = pd.ld8(PfLoc::Hdr(0));
        self.icmpcode = pd.ld8(PfLoc::Hdr(1));
        let map = pf_icmp_mapping(pd, self.icmptype);
        self.state_icmp = map.other_state;
        self.icmp_dir = map.icmp_dir;
        self.virtual_type = map.virtual_type;
        let (sport, dport) = if map.icmp_dir == PF_IN {
            (map.virtual_id, map.virtual_type)
        } else {
            (map.virtual_type, map.virtual_id)
        };
        (pd.osport, pd.nsport) = (sport, sport);
        (pd.odport, pd.ndport) = (dport, dport);
    }
}

/// The second half of `pf_test_rule`: the rules are over, `found` is the last that matched (none:
/// the default rule stands), and this does what it says.
fn apply_rule<G: ProcGlue>(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    found: Option<&PfFound>,
    st: &mut Option<PfStateRef>,
) -> u8 {
    let Some(r) = found.map(|f| &f.r).or(PF_DEFAULT_RULE.get()) else {
        // pf is not attached.
        return PF_DROP;
    };

    // apply actions for last matching pass/block rule
    pf_rule_to_actions(r, &mut ctx.act);
    if flag(r, PFRULE_AFTO) {
        ctx.pd.naf = r.wire.naf;
    }
    let (sns, counted, rt) = (&mut ctx.sns, &mut ctx.counted, ctx.act.rtableid);
    if pf_get_transaddr(w, r, ctx.pd, rt, sns, counted, &mut ctx.nr).is_err() {
        ctx.reason_set(PFRES_TRANSLATE);
        return PF_DROP;
    }
    ctx.reason_set(PFRES_MATCH);
    #[cfg(feature = "pflog")]
    {
        let a = found.and_then(|f| f.a.as_deref());
        let anchor = found.and_then(|f| f.ruleset.as_deref());
        if r.wire.log != 0 {
            pflog_packet::<G>(net, ctx.pd, PFRES_MATCH as u8, r, a, anchor, None);
        }
        if ctx.act.log & PF_LOG_MATCHES != 0 {
            pf_log_matches::<G>(net, ctx.pd, r, a, anchor, &ctx.rules);
        }
    }

    if r.wire.action == PF_DROP {
        answer_refused(net, ctx, r);
        return PF_DROP;
    }

    let rtableid = ctx.act.rtableid;
    if let Some(m) = ctx.pd.m.as_deref() {
        pf_tag_packet(m, ctx.tag, rtableid);
    }
    if rtableid >= 0 && rtable_l2(rtableid as u32) != u32::from(ctx.pd.rdomain) {
        ctx.pd.destchg = 1;
    }

    if r.wire.action == PF_PASS && ctx.pd.badopts != 0 && r.wire.allow_opts == 0 {
        ctx.reason_set(PFRES_IPOPTIONS);
        if cfg!(feature = "pflog") {
            ctx.pd.pflog |= PF_LOG_FORCE;
        }
        dpfprintf(
            LOG_NOTICE,
            format_args!("dropping packet with ip/ipv6 options in pf_test_rule()"),
        );
        return PF_DROP;
    }

    if ctx.pd.virtual_proto == PF_VPROTO_FRAGMENT || ctx.state_icmp || r.wire.keep_state == 0 {
        // Without a state nothing takes it to the other family (docs/OPENBSD_BUGS.md, 868).
        return if ctx.pd.af == ctx.pd.naf {
            PF_PASS
        } else {
            PF_DROP
        };
    }
    keep_state(w, net, ctx, r, found, st)
}

/// The other family has the ICMP message that `af-to` gives it: of those that make a state, the
/// echo alone. Asked before anything is made for the packet, which otherwise left with neither
/// its header nor its addresses changed, and a state behind it (docs/OPENBSD_BUGS.md, 868).
fn has_counterpart(ctx: &PfTestCtx<'_, '_>) -> bool {
    let echo = match i32::from(ctx.pd.proto) {
        _ if ctx.pd.af == ctx.pd.naf => return true,
        IPPROTO_ICMP => ICMP_ECHO,
        IPPROTO_ICMPV6 => ICMP6_ECHO_REQUEST,
        _ => return true,
    };
    ctx.virtual_type == htons(u16::from(echo))
}

/// The rule `r` keeps state: the packet's is made, and the packet leaves as the state says.
fn keep_state(
    w: &mut PfWrite,
    net: &NetHeld<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    r: &PfRuleRef,
    found: Option<&PfFound>,
    out: &mut Option<PfStateRef>,
) -> u8 {
    if !has_counterpart(ctx) {
        return PF_DROP;
    }
    if flag(r, PFRULE_SRCTRACK) {
        let src = ctx.pd.ld_addr(ctx.pd.src);
        let node = &mut ctx.sns[PF_SN_NONE];
        if !pf_insert_src_node(w, node, r, PF_SN_NONE, ctx.pd.af, &src, None, None) {
            ctx.reason_set(PFRES_SRCLIMIT);
            return PF_DROP;
        }
    }
    if r.wire.max_states != 0 && r.states_cur() >= r.wire.max_states {
        count(&PF_STATUS.lcounters[LCNT_STATES]);
        ctx.reason_set(PFRES_MAXSTATES);
        return PF_DROP;
    }

    let mut rewrite = false;
    let Some(st) = pf_create_state(w, ctx, r, found, &mut rewrite) else {
        return PF_DROP;
    };
    let st = &*out.insert(st);

    let pd = &mut *ctx.pd;
    let tcp = i32::from(pd.proto) == IPPROTO_TCP;
    if tcp && r.wire.keep_state == PF_STATE_SYNPROXY && pd.dir == PF_IN {
        let action = pf_synproxy_ack(net, r, pd, st, &ctx.act, ctx.reason);
        if action != PF_PASS {
            return action; // PF_SYNPROXY_DROP
        }
    }

    let (Some(skw), Some(sks)) = (st.key[PF_SK_WIRE].get(), st.key[PF_SK_STACK].get()) else {
        kpanic(format_args!("pf_test_rule: a state without its keys"));
    };
    if !PoolArc::ptr_eq(sks, skw) {
        // The packet goes on with the addresses of the far side.
        let sk = if pd.dir == PF_IN { sks } else { skw };
        let (s, d) = (usize::from(pd.sidx), usize::from(pd.didx));
        let (s, d) = if pd.af == pd.naf { (s, d) } else { (d, s) };
        if pd.make_writable().is_err() {
            ctx.reason_set(PFRES_MEMORY);
            return PF_DROP;
        }
        rewrite |= pf_translate(
            pd,
            &sk.addr[s],
            sk.port[s],
            &sk.addr[d],
            sk.port[d],
            ctx.virtual_type,
            ctx.icmp_dir,
        ) != 0;
    }
    // Whether or not the header above the addresses changed: a tunnel's packet has nothing there
    // to rewrite, nor a connection that keeps its ports (docs/OPENBSD_BUGS.md, 868).
    let action = if skw.af != sks.af { PF_AFRT } else { PF_PASS };

    // copy back packet headers if needed
    if rewrite && write_back(pd).is_none() {
        ctx.reason_set(PFRES_MEMORY);
        return PF_DROP;
    }

    // The state is wanted, but the packet waits until the partner firewall knows of it, so that
    // the replies get through that one too. It stays in `pd.m` for the caller to hand over. One
    // that changes family does not wait: pfsync would send it as it is.
    #[cfg(feature = "pfsync")]
    if action == PF_PASS
        && pd.dir == PF_OUT
        && let Some(m) = pd.m.as_deref()
        && crate::net::if_pfsync::pfsync_would_defer(st, m)
    {
        return PF_DEFER;
    }
    action
}

/// The answer to a packet that the rule `r` refuses with one (`return`, `return-rst`,
/// `return-icmp`): a RST to a TCP segment, an ICMP error to another packet, but to an ICMP
/// error itself. None to a fragment.
fn answer_refused(net: &NetHeld<'_>, ctx: &mut PfTestCtx<'_, '_>, r: &PfRule) {
    let pd = &mut *ctx.pd;
    if pd.virtual_proto == PF_VPROTO_FRAGMENT
        || !flag(r, PFRULE_RETURNRST | PFRULE_RETURNICMP | PFRULE_RETURN)
    {
        return;
    }
    let proto = i32::from(pd.proto);
    if proto == IPPROTO_TCP
        && flag(r, PFRULE_RETURNRST | PFRULE_RETURN)
        && pd.tcp().th_flags & TH_RST == 0
    {
        let len = (pd.tot_len as u32).wrapping_sub(pd.off);
        let Some(m) = pd.m.as_deref() else {
            return;
        };
        if pf_check_tcp_cksum(m, pd.off, len, pd.af) {
            ctx.reason_set(PFRES_PROTCKSUM);
            return;
        }
        let th = pd.tcp();
        // A SYN and a FIN are one octet each.
        let marks = u32::from(th.th_flags & TH_SYN != 0) + u32::from(th.th_flags & TH_FIN != 0);
        let ack = ntohl(th.th_seq).wrapping_add(pd.p_len).wrapping_add(marks);
        let rst = PfTcpSeg {
            af: pd.af,
            saddr: pd.ld_addr(pd.dst),
            daddr: pd.ld_addr(pd.src),
            sport: th.th_dport,
            dport: th.th_sport,
            seq: ntohl(th.th_ack),
            ack,
            flags: TH_RST | TH_ACK,
            ttl: r.wire.return_ttl,
            tag: true,
            rdom: u32::from(pd.rdomain),
            ..PfTcpSeg::default()
        };
        pf_send_tcp(Some(r), &rst, Some(&mut *ctx.reason));
        return;
    }
    let what = match pd.af {
        AF_INET if proto != IPPROTO_ICMP || icmp_infotype(ctx.icmptype) => r.wire.return_icmp,
        AF_INET6
            if proto != IPPROTO_ICMPV6
                || (ctx.icmptype >= ICMP6_ECHO_REQUEST && ctx.icmptype != ND_REDIRECT) =>
        {
            r.wire.return_icmp6
        }
        _ => 0,
    };
    if what != 0
        && let Some(m) = pd.m.as_deref_mut()
    {
        let [type_, code] = what.to_be_bytes();
        let rdomain = u32::from(pd.rdomain);
        pf_send_icmp(m, type_, code, 0, pd.af, Some(r), rdomain, net);
    }
}

/// `pf_create_state`: the state of the packet of `ctx`, which `r` passes, in the state table;
/// `found` as [`apply_rule`]'s. `rewrite` is set when the packet's header changed with it. None,
/// with the reason, when the packet is dropped instead: then nothing is left of the state. A
/// source that was new to its limiter stays there with no state, for the purge.
fn pf_create_state(
    w: &mut PfWrite,
    ctx: &mut PfTestCtx<'_, '_>,
    r: &PfRuleRef,
    found: Option<&PfFound>,
    rewrite: &mut bool,
) -> Option<PfStateRef> {
    let made = new_state(ctx, r, found);
    if let Some(st) = &made {
        if fill_state(w, ctx, r, st, rewrite).is_some() {
            return made;
        }
        undo_limits(w, st, &ctx.limits);
        pf_src_tree_remove_state(w, st);
    } else {
        ctx.reason_set(PFRES_MEMORY);
    }
    for sn in ctx.sns.iter().flatten() {
        pf_remove_src_node(w, sn);
    }
    None
}

/// A state as the rule and the packet's direction have it, in no table; its first packet's
/// `match` rules are its own from here on. None without memory.
fn new_state(
    ctx: &mut PfTestCtx<'_, '_>,
    r: &PfRuleRef,
    found: Option<&PfFound>,
) -> Option<PfStateRef> {
    let (pd, act) = (&*ctx.pd, &ctx.act);
    let mut flags = act.flags;
    for (on, f) in [
        (r.wire.allow_opts != 0, PFSTATE_ALLOWOPTS),
        (flag(r, PFRULE_STATESLOPPY), PFSTATE_SLOPPY),
        (flag(r, PFRULE_PFLOW), PFSTATE_PFLOW),
        (flag(r, PFRULE_NOSYNC), PFSTATE_NOSYNC),
    ] {
        if on {
            flags |= f;
        }
    }
    // Return traffic is routed normally.
    let mut rtableid = [-1; 2];
    rtableid[usize::from(pd.didx)] = act.rtableid;
    let timeout = match i32::from(pd.proto) {
        IPPROTO_TCP => PFTM_TCP_FIRST_PACKET,
        IPPROTO_UDP => PFTM_UDP_FIRST_PACKET,
        IPPROTO_ICMP | IPPROTO_ICMPV6 => PFTM_ICMP_FIRST_PACKET,
        _ => PFTM_OTHER_FIRST_PACKET,
    };
    let now = getuptime() as i32;
    let conf = PfStateConf {
        direction: pd.dir,
        creation: now,
        rtableid,
        qid: act.qid,
        pqid: act.pqid,
        tag: u16::try_from(ctx.tag).unwrap_or(0),
        log: act.log & PF_LOG_ALL,
        min_ttl: act.min_ttl,
        set_tos: act.set_tos,
        set_prio: act.set_prio,
        max_mss: act.max_mss,
        delay: act.delay,
        statelim: ctx
            .limits
            .statelim
            .as_ref()
            .map_or(0, |l| l.pfstlim_id as u8),
        sourcelim: ctx
            .limits
            .sourcelim
            .as_ref()
            .map_or(0, |l| l.pfsrlim_id as u8),
    };
    // A packet in evaluation has its kif ([`level`]).
    let kif = match PFI_ALL.get() {
        Some(all) if !flag(r, PFRULE_IFBOUND) => all.clone(),
        _ => handle(pd.kif?),
    };
    let (natrule, rules) = (&ctx.nr, &mut ctx.rules);
    let st = PF_STATE_PL.get_homed(PR_NOWAIT, || {
        let h = PfStateHandles {
            rule: r.clone(),
            anchor: found.and_then(|f| f.a.clone()),
            natrule: natrule.clone(),
            kif,
            match_rules: core::mem::replace(rules, OwnedList::new()),
        };
        PfState::new(conf, h, timeout as u8, flags)
    })?;
    st.expire.set(now);
    Some(st)
}

/// The TCP numbers of a connection from its first segment, `pd`, which `modulate state` gives
/// another sequence number.
fn begin_tcp(w: &mut PfWrite, pd: &mut PfPdesc<'_>, r: &PfRule, st: &PfState, rewrite: &mut bool) {
    let th = pd.tcp();
    let (flags, seq, win) = (th.th_flags, ntohl(th.th_seq), ntohs(th.th_win));
    let mut seqhi = seq.wrapping_add(pd.p_len).wrapping_add(1);
    st.src.seqlo.set(seq);
    if flags & (TH_SYN | TH_ACK) == TH_SYN && r.wire.keep_state == PF_STATE_MODULATE {
        let diff = match pf_tcp_iss(w, pd).wrapping_sub(seq) {
            0 => 1,
            diff => diff,
        };
        st.src.seqdiff.set(diff);
        pf_patch_32(pd, TH_SEQ, htonl(seq.wrapping_add(diff)));
        *rewrite = true;
    }
    if flags & TH_SYN != 0 {
        seqhi = seqhi.wrapping_add(1);
        st.src.wscale.set(pf_get_wscale(pd));
    }
    // The window of the first segment is not scaled: as the scaled ones will be, rounded up.
    let scale = st.src.wscale.get() & PF_WSCALE_MASK;
    let win = (u32::from(win.max(1)) + (1 << scale) - 1) >> scale;
    st.src.max_win.set(win as u16);
    if flags & TH_FIN != 0 {
        seqhi = seqhi.wrapping_add(1);
    }
    st.src.seqhi.set(seqhi);
    st.dst.seqhi.set(1);
    st.dst.max_win.set(1);
    pf_set_protostate(st, PF_PEER_SRC, TCPS_SYN_SENT as u8);
    pf_set_protostate(st, PF_PEER_DST, TCPS_CLOSED as u8);
}

/// Fills the state `st`, just made, from the packet, and puts it into the table; None, the
/// reason set, where a step fails. `ctx.limits` gets the source the state counts in, when that
/// is new too.
fn fill_state(
    w: &mut PfWrite,
    ctx: &mut PfTestCtx<'_, '_>,
    r: &PfRuleRef,
    st: &PfStateRef,
    rewrite: &mut bool,
) -> Option<()> {
    match i32::from(ctx.pd.proto) {
        IPPROTO_TCP => {
            begin_tcp(w, ctx.pd, r, st, rewrite);
            normalize_first(ctx, st, rewrite)?;
        }
        IPPROTO_UDP => {
            pf_set_protostate(st, PF_PEER_SRC, PFUDPS_SINGLE);
            pf_set_protostate(st, PF_PEER_DST, PFUDPS_NO_TRAFFIC);
        }
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {}
        _ => {
            pf_set_protostate(st, PF_PEER_SRC, PFOTHERS_SINGLE);
            pf_set_protostate(st, PF_PEER_DST, PFOTHERS_NO_TRAFFIC);
        }
    }

    let Ok([skw, sks]) = pf_state_key_setup(ctx.pd, ctx.act.rtableid) else {
        return ctx.refuse(PFRES_MEMORY);
    };
    let src = ctx.pd.ld_addr(ctx.pd.src);
    match pf_set_rt_ifp(w, r, &src, skw.af, &mut ctx.sns, &mut ctx.counted) {
        Ok(Some(rt)) => st.set_rt(rt),
        Ok(None) => {}
        Err(_) => return ctx.refuse(PFRES_NOROUTE),
    }
    count_in_nodes(w, ctx, st)?;
    if !count_in_statelim(w, st, &ctx.limits) || !count_in_source(w, ctx.pd, st, &mut ctx.limits) {
        return ctx.refuse(PFRES_MEMORY);
    }
    // Before the insertion, after which the state may no longer be refused.
    let held = if ctx.counted.any() {
        match MBox::new(M_PF, M_NOWAIT, PfCounted::default()) {
            None => return ctx.refuse(PFRES_MEMORY),
            held => held,
        }
    } else {
        None
    };

    #[cfg(feature = "pfsync")]
    crate::net::if_pfsync::pfsync_init_state(st, &skw, 0);

    if pf_state_insert(w, skw, sks, st).is_err() {
        return ctx.refuse(PFRES_STATEINS);
    }
    // Its end, which gives them back, takes `PF_LOCK`.
    if let Some(mut held) = held {
        *held = core::mem::take(&mut ctx.counted);
        *st.counted.get_mut(&mut **w) = Some(held);
    }

    // STATE_INC_COUNTERS
    for rule in core::iter::once(&st.rule).chain(&st.anchor) {
        rule.states_inc(w);
        let tot = &rule.run.get(&**w).states_tot;
        tot.set(tot.get().wrapping_add(1));
    }
    for ri in &st.match_rules {
        ri.r.states_inc(w);
    }
    if st.conf.tag != 0 {
        pf_tag_ref(st.conf.tag);
    }
    Some(())
}

impl PfTestCtx<'_, '_> {
    /// The reason `x`, set and counted, and no state.
    fn refuse(&mut self, x: u16) -> Option<()> {
        self.reason_set(x);
        None
    }
}

/// The first segment through the normaliser, when the rule asks for `scrub (reassemble tcp)`.
fn normalize_first(ctx: &mut PfTestCtx<'_, '_>, st: &PfState, rewrite: &mut bool) -> Option<()> {
    if st.state_flags() & PFSTATE_SCRUB_TCP == 0 {
        return Some(());
    }
    if pf_normalize_tcp_init(ctx.pd, &st.src).is_err() {
        return ctx.refuse(PFRES_MEMORY);
    }
    if st.src.scrub.is_set()
        && pf_normalize_tcp_stateful(ctx.pd, ctx.reason, st, &st.src, &st.dst, rewrite) != PF_PASS
    {
        // This really shouldn't happen!!!
        dpfprintf(
            LOG_ERR,
            format_args!("pf_create_state: tcp normalize failed on first pkt"),
        );
        return None;
    }
    Some(())
}

/// The state counts in the packet's source nodes.
fn count_in_nodes(w: &PfWrite, ctx: &mut PfTestCtx<'_, '_>, st: &PfState) -> Option<()> {
    let mut nodes = OwnedList::new();
    let mut all = true;
    for sn in ctx.sns.iter().flatten() {
        let Some(sni) = PF_SN_ITEM_PL.get(PR_NOWAIT, || PfSnItem::new(sn.clone())) else {
            all = false;
            break;
        };
        nodes.push(sni);
        let states = &sn.run.get(&**w).states;
        states.set(states.get().wrapping_add(1));
    }
    // Those counted, all or not: `pf_src_tree_remove_state` gives them back.
    st.set_src_nodes(nodes);
    if all {
        Some(())
    } else {
        ctx.refuse(PFRES_MEMORY)
    }
}

/// A link of `st`, on its own list, and its membership of a limiter's.
fn link_state(w: &mut PfWrite, st: &PfStateRef, type_: u32) -> Option<Member<PfStateLinkage>> {
    let pfl = PF_STATE_LINK_PL.get(PR_NOWAIT, || PfStateLink {
        pfl_linkage: OwnedEntry::new(),
        pfl_link: SecondaryEntry::new(),
        pfl_state: st.clone(),
        pfl_type: type_,
    })?;
    let links = st.linkage.get_mut(&mut **w);
    links.push(pfl);
    links.last().map(Member::counted)
}

/// The state counts in its state limiter, if it has one; `false` without memory.
fn count_in_statelim(w: &mut PfWrite, st: &PfStateRef, limits: &Limits) -> bool {
    let Some(lim) = &limits.statelim else {
        return true;
    };
    let Some(link) = link_state(w, st, PF_STATE_LINK_TYPE_STATELIM) else {
        return false;
    };
    let run = lim.run.get(&**w);
    bump(&run.pfstlim_counters.admitted);
    run.pfstlim_inuse
        .set(run.pfstlim_inuse.get().wrapping_add(1));
    let ts = &run.pfstlim_rate_ts;
    ts.set(ts.get().wrapping_add(run.pfstlim_rate_token.get()));
    lim.pfstlim_states.get_mut(&mut **w).push_tail(link);
    true
}

/// The state counts in its source limiter, if it has one, and in the packet's source there,
/// which is made when it is the first of that source; `false` without memory.
fn count_in_source(
    w: &mut PfWrite,
    pd: &PfPdesc<'_>,
    st: &PfStateRef,
    limits: &mut Limits,
) -> bool {
    let Some(lim) = &limits.sourcelim else {
        return true;
    };
    if limits.source.is_none() {
        limits.source = new_source(w, pd, lim);
    }
    let Some(sr) = &limits.source else {
        return false;
    };
    let Some(link) = link_state(w, st, PF_STATE_LINK_TYPE_SOURCELIM) else {
        return false;
    };
    pf_source_used(w, sr);
    bump(&sr.run.get(&**w).pfsr_counters.admitted);
    let counters = &lim.run.get(&**w).pfsrlim_counters;
    bump(&counters.inuse);
    bump(&counters.admitted);
    sr.pfsr_states.get_mut(&mut **w).push_tail(link);
    true
}

/// The source of the packet `pd`, new in the limiter `lim`: with no state yet, it waits to be
/// purged like one whose states are gone.
fn new_source(w: &mut PfWrite, pd: &PfPdesc<'_>, lim: &PfSourcelimRef) -> Option<PfSourceRef> {
    let key = pf_source_key(w, lim, pd.af, pd.rdomain, &pd.ld_addr(pd.src));
    let made = PF_SOURCE_PL.get_homed(PR_NOWAIT, || {
        PfSource::new(lim.clone(), key.af, key.rdomain, key.addr)
    });
    let counters = &lim.run.get(&**w).pfsrlim_counters;
    let Some(sr) = made else {
        bump(&counters.addrnomem);
        return None;
    };
    bump(&counters.addrallocs);
    let collided = lim.pfsrlim_sources.insert(&mut **w, sr.as_pin()).is_some()
        || lim
            .pfsrlim_ioc_sources
            .insert(&mut **w, sr.as_pin())
            .is_some();
    if collided {
        kpanic(format_args!(
            "pf_create_state: source pool {} insert collision",
            lim.pfsrlim_id
        ));
    }
    // The trees' reference.
    PoolArc::park(&sr);
    sr.run.get(&**w).pfsr_empty_ts.set(getuptime());
    PF_SOURCE_GC.insert_tail(&mut **w, sr.as_pin());
    let n = &lim.run.get(&**w).pfsrlim_nsources;
    n.set(n.get().wrapping_add(1));
    Some(sr)
}

/// The state `st`, which did not get into the table, counts in its limiters no more, and gives
/// back what it took of their rates.
fn undo_limits(w: &mut PfWrite, st: &PfState, limits: &Limits) {
    let mut links = core::mem::take(st.linkage.get_mut(&mut **w));
    while let Some(pfl) = links.first() {
        match (pfl.pfl_type, &limits.statelim, &limits.source) {
            (PF_STATE_LINK_TYPE_STATELIM, Some(lim), _) => {
                let run = lim.run.get(&**w);
                run.pfstlim_inuse
                    .set(run.pfstlim_inuse.get().wrapping_sub(1));
                let ts = &run.pfstlim_rate_ts;
                ts.set(ts.get().wrapping_sub(run.pfstlim_rate_token.get()));
                drop(lim.pfstlim_states.get_mut(&mut **w).remove(pfl));
            }
            (PF_STATE_LINK_TYPE_SOURCELIM, _, Some(sr)) => {
                let lim = sr.pfsr_parent.run.get(&**w);
                let inuse = &lim.pfsrlim_counters.inuse;
                inuse.set(inuse.get().wrapping_sub(1));
                let ts = &sr.run.get(&**w).pfsr_rate_ts;
                ts.set(ts.get().wrapping_sub(lim.pfsrlim_rate_token.get()));
                pf_source_rele(w, sr);
                drop(sr.pfsr_states.get_mut(&mut **w).remove(pfl));
            }
            (t, ..) => kpanic(format_args!("pf_create_state: unexpected link type {t}")),
        }
        drop(links.pop());
    }
}

/// `pf_synproxy_ack`: pf itself answers the SYN `pd` that made the state `st`, for the host
/// behind it (`synproxy state`), with a sequence number of its own and the segment size the
/// routes to both ends allow. `PF_PASS`, and nothing is done, for another segment than a SYN.
fn pf_synproxy_ack(
    net: &NetHeld<'_>,
    r: &PfRule,
    pd: &PfPdesc<'_>,
    st: &PfState,
    act: &PfRuleActions,
    reason: &mut u16,
) -> u8 {
    let th = pd.tcp();
    if th.th_flags & (TH_SYN | TH_ACK) != TH_SYN {
        return PF_PASS;
    }
    let rtid = if act.rtableid >= 0 {
        act.rtableid
    } else {
        i32::from(pd.rdomain)
    };
    pf_set_protostate(st, PF_PEER_SRC, PF_TCPS_PROXY_SRC as u8);
    let seq = arc4random();
    st.src.seqhi.set(seq);
    let (src, dst) = (pd.ld_addr(pd.src), pd.ld_addr(pd.dst));
    let mssdflt = TCP_MSSDFLT.load(Ordering::Relaxed) as u16;
    let mss = pf_get_mss(pd, mssdflt);
    let mss = pf_calc_mss(&src, pd.af, rtid, mss, mssdflt, net);
    let mss = pf_calc_mss(&dst, pd.af, rtid, mss, mssdflt, net);
    st.src.mss.set(mss);
    let syn_ack = PfTcpSeg {
        af: pd.af,
        saddr: dst,
        daddr: src,
        sport: th.th_dport,
        dport: th.th_sport,
        seq,
        ack: ntohl(th.th_seq).wrapping_add(1),
        flags: TH_SYN | TH_ACK,
        mss,
        tag: true,
        rdom: u32::from(pd.rdomain),
        ..PfTcpSeg::default()
    };
    pf_send_tcp(Some(r), &syn_ack, Some(&mut *reason));
    reason_set(Some(reason), PFRES_SYNPROXY);
    PF_SYNPROXY_DROP
}

/// Rulesets for the tests of whatever asks pf's rules: the turns they take, the rules as a
/// commit leaves them, and what pf sends.
#[cfg(test)]
pub(crate) mod testrules {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use sysdefs::base::kernel::HZ;
    use sysdefs::net::pfvar::{PF_ADDR_NONE, PF_OP_EQ, PFI_KIF_REF_RULE, PfPoolWire, PfRuleWire};

    use super::*;
    use crate::net::if_::IFQ_CONGESTION;
    use crate::net::mbuf::{MbufBox, ml_dequeue};
    use crate::net::pf::limiter::pf_source_purge;
    use crate::net::pf::pd::testpd::port;
    use crate::net::pf::pf_if::{pfi_kif_get, pfi_kif_ref};
    use crate::net::pf::pf_ruleset::{
        pf_anchor_setup, pf_find_or_create_ruleset, pf_find_ruleset, pf_main_ruleset,
        pf_remove_if_empty_ruleset,
    };
    use crate::net::pf::pf_table_ioctl::testtable;
    use crate::net::pf::pfvar::{
        PF_ANCHOR_PL, PF_RULE_PL, PF_SRC_TREE_PL, PF_STATE_SCRUB_PL, pf_rule_link,
    };
    use crate::net::pf::pfvar_priv::testpf::{self, TreeKif};
    use crate::net::pf::pfvar_priv::{PF_STATE_ITEM_PL, PF_STATE_KEY_PL, pf_lock};
    use crate::net::pf::purge::teststate;
    use crate::net::pf::rule::{pf_calc_skip_steps, pf_default_rule_init, pf_rm_rule};
    use crate::net::pf::src_node::pf_purge_expired_src_nodes;
    use crate::net::pf::state::pf_test_reset;
    use crate::net::pf::tag::pf_tag_test_setup;
    use crate::netinet::in_pcb::testinet;
    use crate::netinet::ip_input::ip_send_test_take;
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet::udp_usrreq::udp_init;
    use crate::netinet6::ip6_input::ip6_send_test_take;
    use crate::proc::Thread;
    use crate::time::clock::ticks;
    use crate::time::tc::TIME_UPTIME;

    /// The items out of the pools a packet's evaluation takes from, by the pools' names.
    pub(crate) fn out() -> [(&'static str, u64); 11] {
        [
            ("rules", PF_RULE_PL.nout()),
            ("anchors", PF_ANCHOR_PL.nout()),
            ("rule items", PF_RULE_ITEM_PL.nout()),
            ("states", PF_STATE_PL.nout()),
            ("keys", PF_STATE_KEY_PL.nout()),
            ("items", PF_STATE_ITEM_PL.nout()),
            ("links", PF_STATE_LINK_PL.nout()),
            ("nodes", PF_SRC_TREE_PL.nout()),
            ("node items", PF_SN_ITEM_PL.nout()),
            ("sources", PF_SOURCE_PL.nout()),
            ("scrubs", PF_STATE_SCRUB_PL.nout()),
        ]
    }

    /// The turns of pf's tests and of the network's, pf with no rule, table or state, and
    /// `em0`; when it goes, everything the test made must be gone.
    pub(crate) struct World {
        pub(crate) kif: TreeKif,
        /// The running thread.
        #[cfg_attr(not(feature = "pflog"), expect(dead_code))]
        pub(crate) p: &'static Thread<testinet::G>,
        before: [(&'static str, u64); 11],
        _turns: [MutexGuard<'static, ()>; 3],
    }

    impl World {
        pub(crate) fn new() -> Self {
            // The tags' turn, pf's and the memory's, in every test's order.
            let tags = pf_tag_test_setup();
            let turn = testtable::setup();
            let (net, p) = testtcp::setup();
            // `user` looks for the packet's socket in the UDP tables too.
            udp_init::<testinet::G>();
            pf_test_reset();
            teststate::none();
            // A stale node's end is at second 1: a clock no test has started is at 0.
            TIME_UPTIME.fetch_max(1, Ordering::Relaxed);
            pf_default_rule_init(&mut pf_lock()).unwrap();
            // An earlier test that failed may have left its rules.
            unload(b"");
            drop(sent());
            congested(false);
            Self {
                kif: TreeKif::new("em0"),
                p,
                before: out(),
                _turns: [tags, turn, net],
            }
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            if std::thread::panicking() {
                return;
            }
            settle();
            unload(b"");
            // What pf sent is in this test's memory, and the queue is the process's.
            drop(sent());
            {
                let w = pf_lock();
                assert_eq!(PF_ANCHOR_STACK.get(&*w).top, 0);
                assert!(PF_ANCHOR_STACK.get(&*w).frames.iter().all(Option::is_none));
            }
            assert_eq!(out(), self.before);
        }
    }

    /// The input queues overflowed just now, or a second ago.
    pub(crate) fn congested(yes: bool) {
        let ago = if yes { 0 } else { HZ };
        IFQ_CONGESTION.store(ticks().wrapping_sub(ago), Ordering::Relaxed);
    }

    /// The packets pf sent.
    pub(crate) fn sent() -> Vec<MbufBox> {
        let mut v = Vec::new();
        for mut ml in [ip_send_test_take(), ip6_send_test_take()] {
            v.extend(core::iter::from_fn(|| ml_dequeue(&mut ml)));
        }
        v
    }

    /// A rule to load: its image, the anchor it calls, and the interfaces it names.
    #[derive(Clone)]
    pub(crate) struct Spec {
        pub(crate) wire: PfRuleWire,
        pub(crate) call: &'static [u8],
        pub(crate) on: &'static [u8],
        pub(crate) from: &'static [u8],
    }

    /// A rule of `action` that asks for nothing, as pfctl(8) makes it.
    pub(crate) fn spec(action: u8) -> Spec {
        let mut wire = PfRuleWire::zeroed();
        wire.action = action;
        (wire.onrdomain, wire.rtableid) = (-1, -1);
        for p in [&mut wire.nat, &mut wire.rdr, &mut wire.route] {
            p.addr.type_ = PF_ADDR_NONE;
        }
        Spec {
            wire,
            call: b"",
            on: b"",
            from: b"",
        }
    }

    pub(crate) fn pass() -> Spec {
        spec(PF_PASS)
    }

    pub(crate) fn block() -> Spec {
        spec(PF_DROP)
    }

    pub(crate) fn matching() -> Spec {
        spec(PF_MATCH)
    }

    /// `anchor "name"`, or `anchor "name/*"`.
    pub(crate) fn anchor(call: &'static [u8]) -> Spec {
        Spec {
            call,
            ..spec(PF_PASS)
        }
    }

    impl Spec {
        /// The rule with its image changed by `f`.
        pub(crate) fn with(mut self, f: impl FnOnce(&mut PfRuleWire)) -> Self {
            f(&mut self.wire);
            self
        }

        pub(crate) fn quick(self) -> Self {
            self.with(|w| w.quick = 1)
        }

        /// `keep state`, or another of `PF_STATE_*`.
        pub(crate) fn state(self, keep: u8) -> Self {
            self.with(|w| w.keep_state = keep)
        }

        pub(crate) fn on(self, on: &'static [u8]) -> Self {
            Self { on, ..self }
        }

        /// `to port p`.
        pub(crate) fn to(self, p: u16) -> Self {
            self.with(|w| {
                (w.dst.port_op, w.dst.port) = (PF_OP_EQ, [port(p); 2]);
            })
        }

        /// `from a`, an Internet host.
        pub(crate) fn host(self, a: [u8; 4]) -> Self {
            self.with(|w| {
                w.af = AF_INET;
                w.src.addr.v.set_addr(&addr4(a));
                w.src.addr.v.set_mask(&addr4([255; 4]));
            })
        }

        /// `nat-to a`, with the port `p`.
        pub(crate) fn nat(self, a: [u8; 4], p: u16) -> Self {
            self.with(|w| pool(&mut w.nat, a, p))
        }

        /// `rdr-to a port p`.
        pub(crate) fn rdr(self, a: [u8; 4], p: u16) -> Self {
            self.with(|w| pool(&mut w.rdr, a, p))
        }
    }

    pub(crate) fn pool(p: &mut PfPoolWire, a: [u8; 4], port: u16) {
        p.addr.type_ = PF_ADDR_ADDRMASK;
        p.addr.v.set_addr(&addr4(a));
        p.addr.v.set_mask(&addr4([255; 4]));
        p.proxy_port = [port; 2];
    }

    pub(crate) fn addr4(a: [u8; 4]) -> PfAddr {
        let mut x = PfAddr::zeroed();
        x.addr8[..4].copy_from_slice(&a);
        x
    }

    /// The rules `specs` at the end of the ruleset of the anchor `path`, as a commit leaves
    /// them.
    pub(crate) fn load(path: &[u8], specs: &[Spec]) -> Vec<PfRuleRef> {
        let mut w = pf_lock();
        let w = &mut w;
        let main = pf_main_ruleset().unwrap();
        let rs = if path.is_empty() {
            main.clone()
        } else {
            pf_find_or_create_ruleset(w, path).unwrap()
        };
        let at = usize::from(rs.ruleset.rules.get(&**w).active.ptr.get());
        let q = &rs.ruleset.queues[at];
        let mut n = q.iter(&**w).count() as u32;
        let mut v = Vec::new();
        for s in specs {
            let call = pf_anchor_setup(w, &rs, s.call).unwrap();
            let mut wire = s.wire;
            (wire.anchor_wildcard, wire.anchor_relative) = (call.wildcard, call.relative);
            let mut named = |name: &[u8]| {
                let kif = (!name.is_empty()).then(|| pfi_kif_get(w, name).unwrap());
                if let Some(kif) = &kif {
                    pfi_kif_ref(w, kif, PFI_KIF_REF_RULE);
                }
                kif
            };
            let (kif, rcv_kif) = (named(s.on), named(s.from));
            let r = testpf::rule_of(wire, |h| {
                (h.anchor, h.kif, h.rcv_kif) = (call.anchor, kif, rcv_kif);
            });
            r.nr.set(n);
            n += 1;
            pf_rule_link(w, q, &r);
            v.push(r);
        }
        pf_calc_skip_steps(w, q);
        v
    }

    /// Every rule of the anchor `path` gone, and of the ones it calls.
    pub(crate) fn unload(path: &[u8]) {
        let mut w = pf_lock();
        let w = &mut w;
        let Some(rs) = pf_find_ruleset(w, path) else {
            return;
        };
        clear(w, &rs);
    }

    fn clear(w: &mut PfWrite, rs: &PfAnchorRef) {
        for q in &rs.ruleset.queues {
            while let Some(r) = q.first(&**w).map(handle) {
                if let Some(a) = &r.anchor {
                    clear(w, a);
                    while let Some(child) = a.children.min(&**w).map(handle) {
                        clear(w, &child);
                        pf_remove_if_empty_ruleset(w, child);
                    }
                }
                pf_rm_rule(w, Some(q), &r);
            }
        }
    }

    /// Every state ended, and with them the source nodes and the limiters' sources.
    pub(crate) fn settle() {
        teststate::end_all();
        purge();
    }

    /// The source nodes and the limiters' sources that have no state gone, as if their time
    /// were over.
    pub(crate) fn purge() {
        let mut w = pf_lock();
        for sr in PF_SOURCE_GC.iter(&*w) {
            sr.run.get(&*w).pfsr_empty_ts.set(getuptime() - 1000);
        }
        pf_purge_expired_src_nodes(&mut w);
        pf_source_purge(&mut w);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::pfvar::{
        PF_LIMITER_NOMATCH, PF_OP_EQ, PF_OP_RRG, PF_OUT, PF_ROUTETO, PF_SKIP_COUNT,
        PF_STATE_NORMAL, PF_TAG_NAME_SIZE, PF_WSCALE_FLAG, PFRULE_EXPIRED, PFRULE_SETDELAY,
        PFSTATE_SETTOS, PfRuleWire, PfThreshold,
    };
    use sysdefs::netinet::icmp6::ICMP6_ECHO_REPLY;
    use sysdefs::netinet::ip::IP_MF;
    use sysdefs::netinet::ip_icmp::{ICMP_ECHOREPLY, ICMP_UNREACH};
    use sysdefs::netinet::tcp::{TH_PUSH, TH_URG};
    use sysdefs::netinet::tcp_fsm::TCPS_FIN_WAIT_2;

    use super::testrules::*;
    use super::*;
    use crate::net::if_::test_ifnet;
    use crate::net::mbuf::{M_COPYALL, M_DONTWAIT, m_copym};
    use crate::net::pf::hdr::pf_setup_pdesc;
    use crate::net::pf::limiter::testlim;
    use crate::net::pf::pd::testpd::{
        ICMP, ICMP6, Rng, TCP, UDP, cksum, contents, frag4, ip, mbuf, port, sum4,
    };
    use crate::net::pf::pf_if::{pfi_attach_ifnet, pfi_detach_ifnet};
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf::TreeKif;
    use crate::net::pf::purge::teststate;
    use crate::net::pf::tag::{pf_tag_refs, pf_tag_unref, pf_tagname2tag};
    use crate::net::pf::translate::pf_translate_af;
    use crate::netinet::in_pcb::testinet;
    use crate::netinet6::icmp6::seen;
    use crate::testutil::{fail_pool, fail_pool_after};

    type G = testinet::G;

    /// The client, the server and an address of the firewall's.
    const A: [u8; 16] = [192, 168, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const B: [u8; 16] = [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const N: [u8; 4] = [203, 0, 113, 5];
    const A6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    /// 64:ff9b::10.0.0.1.
    const B6: [u8; 16] = [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1];
    /// The client's port and the server's.
    const PA: u16 = 40000;
    const PB: u16 = 80;

    /// What an evaluation answered.
    struct Got {
        action: u8,
        reason: u16,
        /// The rule's number, none for the default rule, and the path of its anchor.
        rule: Option<(Vec<u8>, u32)>,
        st: Option<PfStateRef>,
        a: Option<PfRuleRef>,
    }

    /// `f` with the two locks an evaluation runs under.
    fn locked<R>(f: impl FnOnce(&mut PfWrite, &NetHeld<'_>, &NetReader<'_>) -> R) -> R {
        let n = NETLOCK.write();
        let net = NetHeld::of(&n).unwrap();
        f(&mut pf_lock(), &net, &net.reader())
    }

    /// The verdict on `pd`.
    fn judge(pd: &mut PfPdesc<'_>) -> Got {
        let mut reason = 99;
        let (action, o) = locked(|w, net, nr| pf_test_rule::<G>(w, net, nr, pd, &mut reason));
        let path = o.ruleset.as_ref().map_or(Vec::new(), |a| name(&a.path));
        Got {
            action,
            reason,
            rule: o.r.as_ref().map(|r| (path, r.nr.get())),
            st: o.st,
            a: o.a,
        }
    }

    fn name(b: &[u8]) -> Vec<u8> {
        b.iter().copied().take_while(|&c| c != 0).collect()
    }

    /// The packet `b` going `dir` on `kif`, described.
    fn describe<'k>(kif: &'k PfiKif, dir: u8, b: &[u8]) -> PfPdesc<'k> {
        let af = if b[0] >> 4 == 4 { AF_INET } else { AF_INET6 };
        let (v, pd) = pf_setup_pdesc(af, dir, Some(kif), mbuf(b, true), &mut 0);
        assert_eq!(v, PF_PASS);
        pd
    }

    /// A datagram from the client's port `PA` to the server's `p`.
    fn udp(p: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(PA.to_be_bytes());
        b.extend(p.to_be_bytes());
        b.extend([0, 12, 0, 0]);
        b.extend(b"data");
        ip(AF_INET, UDP, &A, &B, &b)
    }

    /// A segment from the client to the server, of sequence 1,000 and window 500.
    fn tcp(flags: u8, opts: &[u8], data: &[u8]) -> Vec<u8> {
        tcp_of(AF_INET, flags, opts, data)
    }

    fn tcp_of(af: u8, flags: u8, opts: &[u8], data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(PA.to_be_bytes());
        b.extend(PB.to_be_bytes());
        b.extend(1000u32.to_be_bytes());
        b.extend(7000u32.to_be_bytes());
        b.extend([((20 + opts.len()) as u8) << 2, flags]);
        b.extend(500u16.to_be_bytes());
        b.extend([0; 4]);
        b.extend(opts);
        b.extend(data);
        if af == AF_INET {
            ip(AF_INET, TCP, &A, &B, &b)
        } else {
            ip(AF_INET6, TCP, &A6, &B6, &b)
        }
    }

    /// An ICMP or ICMPv6 message of the client's, with the identifier 7.
    fn icmp(proto: u8, type_: u8, code: u8) -> Vec<u8> {
        let b = [type_, code, 0, 0, 0, 7, 0, 1, 1, 2, 3, 4];
        if proto == ICMP {
            ip(AF_INET, proto, &A, &B, &b)
        } else {
            ip(AF_INET6, proto, &A6, &B6, &b)
        }
    }

    /// Whether the transport checksum of the packet in `pd` is right.
    fn sum_is_right(pd: &PfPdesc<'_>) -> bool {
        cksum(pd.m.as_ref().unwrap(), pd.af, pd.proto, pd.off as usize) == 0
    }

    fn counted(reason: u16) -> u64 {
        PF_STATUS.counters[usize::from(reason)].get()
    }

    fn evaluations(r: &PfRule) -> u64 {
        r.run.get(&*pf_lock()).evaluations.get()
    }

    fn main_rule(n: u32) -> Option<(Vec<u8>, u32)> {
        Some((Vec::new(), n))
    }

    fn rule_in(path: &[u8], n: u32) -> Option<(Vec<u8>, u32)> {
        Some((path.to_vec(), n))
    }

    /// The last rule that matches decides, the first `quick` one ends it, and without any it is
    /// the default rule, which passes.
    #[test]
    fn the_last_rule_that_matches_decides() {
        let k = World::new();
        let cases: [(&[Spec], u8, Option<u32>); 7] = [
            (&[], PF_PASS, None),
            (&[block().to(53)], PF_PASS, None),
            (&[block(), pass()], PF_PASS, Some(1)),
            (&[pass(), block(), pass().to(53)], PF_DROP, Some(1)),
            (&[block().quick(), pass()], PF_DROP, Some(0)),
            (&[block().quick().to(53), pass()], PF_PASS, Some(1)),
            (&[block(), pass(), matching()], PF_PASS, Some(1)),
        ];
        for (i, (rules, action, nr)) in cases.into_iter().enumerate() {
            let loaded = load(b"", rules);
            let before = counted(PFRES_MATCH);
            let mut pd = describe(&k.kif, PF_IN, &udp(PB));
            let got = judge(&mut pd);
            assert_eq!(got.action, action, "case {i}");
            assert_eq!(got.rule, nr.map(|n| (Vec::new(), n)), "case {i}");
            assert_eq!(got.reason, PFRES_MATCH);
            assert_eq!(counted(PFRES_MATCH), before + 1);
            assert!(got.st.is_none() && got.a.is_none());
            // A rule is asked once, and after a quick one no more.
            let end = rules
                .iter()
                .position(|r| r.wire.quick != 0 && (r.wire.dst.port_op == 0));
            for (n, r) in loaded.iter().enumerate() {
                let asked = u64::from(end.is_none_or(|end| n <= end));
                assert_eq!(evaluations(r), asked, "case {i}, rule {n}");
            }
            drop((loaded, got));
            unload(b"");
        }
    }

    /// Whether the one rule `s` matches the packet `b`, going `dir` on `em0`; `f` changes the
    /// descriptor first.
    fn asks(k: &World, s: Spec, dir: u8, b: &[u8], f: impl FnOnce(&mut PfPdesc<'_>)) -> bool {
        load(b"", &[s]);
        let mut pd = describe(&k.kif, dir, b);
        f(&mut pd);
        let got = judge(&mut pd);
        assert_eq!(got.action, PF_PASS);
        let is = got.rule == main_rule(0);
        assert!(is || got.rule.is_none());
        drop(got);
        unload(b"");
        is
    }

    /// Each thing a rule asks, of a packet that has it and of one that has not.
    #[test]
    fn a_rule_asks_for_what_it_says() {
        let k = World::new();
        type F = fn(&mut PfRuleWire);
        let cases: [(&str, F, bool); 34] = [
            ("nothing", |_| {}, true),
            ("in", |w| w.direction = PF_IN, true),
            ("out", |w| w.direction = PF_OUT, false),
            ("its domain", |w| w.onrdomain = 0, true),
            ("another", |w| w.onrdomain = 1, false),
            ("not another", |w| (w.onrdomain, w.ifnot) = (1, 1), false),
            ("inet", |w| w.af = AF_INET, true),
            ("inet6", |w| w.af = AF_INET6, false),
            ("udp", |w| w.proto = UDP, true),
            ("tcp", |w| w.proto = TCP, false),
            ("from it", |w| from(w, [192, 168, 1, 5], 32), true),
            ("from its net", |w| from(w, [192, 168, 1, 0], 24), true),
            ("from others", |w| from(w, [192, 168, 2, 0], 24), false),
            (
                "not from others",
                |w| {
                    from(w, [192, 168, 2, 0], 24);
                    w.src.neg = 1;
                },
                true,
            ),
            (
                "from a range",
                |w| {
                    w.src.addr.type_ = PF_ADDR_RANGE;
                    w.src.addr.v.set_addr(&addr4([192, 168, 1, 5]));
                    w.src.addr.v.set_mask(&addr4([192, 168, 1, 9]));
                },
                true,
            ),
            (
                "from another",
                |w| {
                    w.src.addr.type_ = PF_ADDR_RANGE;
                    w.src.addr.v.set_addr(&addr4([192, 168, 1, 6]));
                    w.src.addr.v.set_mask(&addr4([192, 168, 1, 9]));
                },
                false,
            ),
            ("no-route", |w| w.src.addr.type_ = PF_ADDR_NOROUTE, true),
            (
                "urpf-failed",
                |w| w.src.addr.type_ = PF_ADDR_URPFFAILED,
                true,
            ),
            ("a label", |w| w.src.addr.type_ = PF_ADDR_RTLABEL, false),
            ("to", |w| to(w, [10, 0, 0, 1]), true),
            ("to another", |w| to(w, [10, 0, 0, 2]), false),
            ("from port", |w| ports(&mut w.src, 40000, 40000), true),
            ("from other ports", |w| ports(&mut w.src, 1, 1023), false),
            ("to ports", |w| ports(&mut w.dst, 1, 1023), true),
            ("to other ports", |w| ports(&mut w.dst, 81, 90), false),
            ("tos", |w| w.tos = 0x10, false),
            // Never is a number at most 0; the greatest is always enough.
            ("probability 0", |w| w.prob = 1, false),
            ("probability 1", |w| w.prob = u32::MAX, true),
            // What no interface or rule gave a priority has the default one.
            ("prio 0", |w| w.prio = PF_PRIO_ZERO, false),
            ("prio 3", |w| w.prio = 3, true),
            ("a fragment", |w| w.rule_flag = PFRULE_FRAGMENT, false),
            (
                "a user",
                |w| (w.uid.op, w.uid.uid) = (PF_OP_EQ, [5; 2]),
                false,
            ),
            (
                "no user",
                |w| (w.uid.op, w.uid.uid) = (PF_OP_EQ, [u32::MAX; 2]),
                true,
            ),
            (
                "a group",
                |w| (w.gid.op, w.gid.gid) = (PF_OP_EQ, [5; 2]),
                false,
            ),
        ];
        for (what, f, is) in cases {
            assert_eq!(
                asks(&k, pass().with(f), PF_IN, &udp(PB), |_| {}),
                is,
                "{what}"
            );
        }
        for (on, not, is) in [
            (&b"em0"[..], 0, true),
            (b"em1", 0, false),
            (b"em0", 1, false),
            (b"em1", 1, true),
        ] {
            let s = pass().on(on).with(|w| w.ifnot = not);
            // `on ! em1` with no `rdomain`: `ifnot` is the interface's alone.
            assert_eq!(asks(&k, s, PF_IN, &udp(PB), |_| {}), is, "on {on:?}, {not}");
        }
        for (prio, is) in [(PF_PRIO_ZERO, true), (3, false)] {
            let none = |pd: &mut PfPdesc<'_>| {
                pd.m.as_ref().unwrap().m_pkthdr().pf.prio.set(0);
            };
            let s = pass().with(|w| w.prio = prio);
            assert_eq!(asks(&k, s, PF_IN, &udp(PB), none), is);
        }
        // The socket is looked for once: the answer of an earlier rule stands.
        let user = |uid: u32| pass().with(|w| (w.uid.op, w.uid.uid) = (PF_OP_EQ, [uid; 2]));
        for (uid, is) in [(5, true), (6, false)] {
            let known = |pd: &mut PfPdesc<'_>| (pd.lookup.done, pd.lookup.uid) = (1, 5);
            assert_eq!(asks(&k, user(uid), PF_IN, &udp(PB), known), is);
        }
    }

    fn from(w: &mut PfRuleWire, a: [u8; 4], len: u32) {
        w.src.addr.v.set_addr(&addr4(a));
        w.src
            .addr
            .v
            .set_mask(&addr4((u32::MAX << (32 - len)).to_be_bytes()));
    }

    fn to(w: &mut PfRuleWire, a: [u8; 4]) {
        w.dst.addr.v.set_addr(&addr4(a));
        w.dst.addr.v.set_mask(&addr4([255; 4]));
    }

    fn ports(a: &mut sysdefs::net::pfvar::PfRuleAddrWire, low: u16, high: u16) {
        (a.port_op, a.port) = (PF_OP_RRG, [port(low), port(high)]);
    }

    /// What a rule asks of a TCP segment, of an ICMP message and of a fragment.
    #[test]
    fn a_rule_asks_the_protocol_s_header() {
        let k = World::new();
        let syn = tcp(TH_SYN, &[], &[]);
        let flags = |flags, flagset| pass().with(|w| (w.flags, w.flagset) = (flags, flagset));
        for (s, is) in [
            (flags(TH_SYN, TH_SYN | TH_ACK), true),
            (flags(TH_SYN, TH_SYN), true),
            (flags(0, TH_FIN | TH_URG | TH_PUSH), true),
            (flags(TH_SYN | TH_ACK, TH_SYN | TH_ACK), false),
            (flags(0, TH_SYN), false),
            (pass().to(PB), true),
            (pass().to(53), false),
            // No fingerprint is loaded, so every SYN is of an unknown system.
            (pass().with(|w| w.os_fingerprint = 77), false),
        ] {
            assert_eq!(asks(&k, s, PF_IN, &syn, |_| {}), is);
        }

        let of = |type_: u16, code: u16| pass().with(|w| (w.type_, w.code) = (type_, code));
        let echo = icmp(ICMP, ICMP_ECHO, 0);
        let any = u16::from(ICMP_ECHO) + 1;
        for (s, is) in [
            (of(any, 0), true),
            (of(any + 1, 0), false),
            (of(any, 1), true),
        ] {
            assert_eq!(asks(&k, s, PF_IN, &echo, |_| {}), is);
        }
        assert!(!asks(&k, of(any, 3), PF_IN, &echo, |_| {}));
        // `keep state` takes no answer without a query, but for a neighbour's advertisement.
        let keep = || pass().state(PF_STATE_NORMAL);
        let sloppy = || keep().with(|w| w.rule_flag = PFRULE_STATESLOPPY);
        let reply = icmp(ICMP, ICMP_ECHOREPLY, 0);
        let reply6 = icmp(ICMP6, ICMP6_ECHO_REPLY, 0);
        let mut advert = [0; 24];
        advert[0] = ND_NEIGHBOR_ADVERT;
        let mut advert = ip(AF_INET6, ICMP6, &A6, &B6, &advert);
        // From the link itself: pf drops another one before its rules.
        advert[7] = 255;
        for (s, b, is) in [
            (keep(), &echo, true),
            (keep(), &reply, false),
            (sloppy(), &reply, true),
            (pass(), &reply, true),
            (keep(), &reply6, false),
            (keep(), &advert, true),
        ] {
            let is_it = asks(&k, s, PF_IN, b, |_| {});
            assert_eq!(is_it, is);
            teststate::end_all();
        }

        // A fragment has no ports and no type to ask for, and a rule may ask for just it.
        let frag = frag4(9, 8, IP_MF, &[0; 16]);
        for (s, is) in [
            (pass(), true),
            (pass().with(|w| w.rule_flag = PFRULE_FRAGMENT), true),
            (pass().to(PB), false),
            (pass().with(|w| ports(&mut w.src, 0, 65535)), false),
            (pass().with(|w| w.uid.op = PF_OP_EQ), false),
            (pass().with(|w| w.gid.op = PF_OP_EQ), false),
            (pass().with(|w| w.type_ = 1), false),
            (pass().with(|w| w.code = 1), false),
            // Flags are asked of TCP alone.
            (flags(TH_SYN, TH_SYN), true),
            // No state of a fragment, whatever the rule says.
            (keep(), true),
        ] {
            assert_eq!(asks(&k, s, PF_IN, &frag, |_| {}), is);
        }
        let mut frag = frag;
        frag[9] = TCP;
        sum4(&mut frag);
        assert!(!asks(&k, flags(TH_SYN, TH_SYN), PF_IN, &frag, |_| {}));
    }

    /// `received-on` an interface, whose kif its own cell gives, and `tagged`.
    #[test]
    fn a_rule_asks_where_the_packet_came_in_and_its_tag() {
        let k = World::new();
        let (ifp, _) = test_ifnet(b"trcv0");
        // Its kif is there from pf's attach to its detach.
        let known = || locked(|_, _, nr| ifp.pf_kif(nr).map(|kif| name(&kif.pfik_name)));
        assert_eq!(known(), None);
        pfi_attach_ifnet(&NetHeld::of(&NETLOCK.write()).unwrap(), ifp);
        assert_eq!(known().unwrap(), b"trcv0");
        let index = u32::from(ifp.if_index.get());
        let (unknown, _) = test_ifnet(b"trcv2");
        let of = |from, not| {
            Spec { from, ..pass() }.with(|w| {
                w.rcvifnot = not;
                w.rcv_ifname[..5].copy_from_slice(b"trcv0");
            })
        };
        for (from, not, on, is) in [
            (&b"trcv0"[..], 0, index, true),
            (b"trcv0", 1, index, false),
            (b"trcv1", 0, index, false),
            (b"trcv1", 1, index, true),
            // The packet is this machine's, or came in on an interface that is gone or that pf
            // does not know.
            (b"trcv0", 0, 0, false),
            (b"trcv0", 1, 0, true),
            (b"trcv0", 0, index + 40, false),
            (b"trcv0", 0, u32::from(unknown.if_index.get()), false),
            (b"trcv0", 1, u32::from(unknown.if_index.get()), true),
        ] {
            let on = |pd: &mut PfPdesc<'_>| {
                let m = pd.m.as_ref().unwrap();
                m.m_pkthdr().ph_ifidx.set(on);
            };
            assert_eq!(asks(&k, of(from, not), PF_OUT, &udp(PB), on), is);
        }
        pfi_detach_ifnet(&NetHeld::of(&NETLOCK.write()).unwrap(), ifp);
        assert_eq!(known(), None);

        let mut name = [0u8; PF_TAG_NAME_SIZE];
        name[..4].copy_from_slice(b"mark");
        let tagged = |tag: u16, not| {
            // The rule's own reference, which goes with it.
            assert_eq!(pf_tagname2tag(&name, true), tag);
            pass().with(|w| (w.match_tag, w.match_tag_not) = (tag, not))
        };
        let tag = pf_tagname2tag(&name, true);
        for (not, on, is) in [(0, tag, true), (0, 0, false), (1, tag, false), (1, 0, true)] {
            let on = |pd: &mut PfPdesc<'_>| {
                pd.m.as_ref().unwrap().m_pkthdr().pf.tag.set(on);
            };
            assert_eq!(asks(&k, tagged(tag, not), PF_IN, &udp(PB), on), is);
        }
        pf_tag_unref(tag);
    }

    /// The rules of an anchor are asked where a rule calls it, and the caller's go on after
    /// them; the last match may be in either.
    #[test]
    fn an_anchor_s_rules_are_asked_where_it_is_called() {
        let k = World::new();
        let main = load(b"", &[block(), anchor(b"a").to(PB), pass().to(53)]);
        let a = load(b"a", &[pass(), anchor(b"b"), matching()]);
        let b = load(b"a/b", &[pass().to(53), block().to(53)]);
        let ask = |p: u16| judge(&mut describe(&k.kif, PF_IN, &udp(p)));

        let got = ask(PB);
        assert_eq!((got.action, got.rule), (PF_PASS, rule_in(b"a", 0)));
        assert!(PoolArc::ptr_eq(got.a.as_ref().unwrap(), &main[1]));
        // The first's port is not the packet's, nor is the second's, the same: a skip step.
        assert_eq!(b.iter().map(|r| evaluations(r)).collect::<Vec<_>>(), [1, 0]);
        // The anchor is not called.
        let got = ask(53);
        assert_eq!((got.action, got.rule), (PF_PASS, main_rule(2)));
        assert!(got.a.is_none());
        assert_eq!(evaluations(&a[0]), 1);

        // Two levels down, and the caller of the innermost.
        unload(b"");
        let main = load(b"", &[anchor(b"a"), matching()]);
        let a = load(b"a", &[pass(), anchor(b"b"), matching()]);
        load(b"a/b", &[block().to(PB)]);
        let got = ask(PB);
        assert_eq!((got.action, got.rule), (PF_DROP, rule_in(b"a/b", 0)));
        assert!(PoolArc::ptr_eq(got.a.as_ref().unwrap(), &a[1]));
        assert_eq!(evaluations(&main[1]), 1);
    }

    /// `anchor "w/*"` calls every anchor under `w`, in the order of their names.
    #[test]
    fn a_wildcard_calls_each_child_in_turn() {
        let k = World::new();
        let main = load(b"", &[pass(), anchor(b"w/*"), matching()]);
        let ask = || judge(&mut describe(&k.kif, PF_IN, &udp(PB)));
        // It has none yet.
        assert_eq!(ask().rule, main_rule(0));
        assert_eq!(evaluations(&main[2]), 1);

        let own = load(b"w", &[block()]);
        let c = load(b"w/c", &[pass(), anchor(b"in")]);
        load(b"w/c/in", &[matching()]);
        let a = load(b"w/a", &[block()]);
        load(b"w/b", &[]);
        let got = ask();
        assert_eq!((got.action, got.rule), (PF_PASS, rule_in(b"w/c", 0)));
        assert!(PoolArc::ptr_eq(got.a.as_ref().unwrap(), &main[1]));
        let asked = [&own[0], &a[0], &c[1], &main[2]].map(|r| evaluations(r));
        assert_eq!(asked, [0, 1, 1, 2]);
        // The last one that has a match.
        load(b"w/d", &[block().to(PB)]);
        assert_eq!(ask().rule, rule_in(b"w/d", 0));
        load(b"w/e", &[pass().quick()]);
        load(b"w/f", &[block()]);
        assert_eq!(ask().rule, rule_in(b"w/e", 0));
        assert_eq!(evaluations(&main[2]), 3, "a quick rule ends it all");
    }

    /// With `quick` on an anchor's rule the evaluation ends after it if a `pass` or `block`
    /// rule matched within it, however deep (`docs/OPENBSD_BUGS.md` 934).
    #[test]
    fn a_quick_anchor_ends_the_evaluation_on_a_match() {
        let k = World::new();
        let ask = |p: u16| judge(&mut describe(&k.kif, PF_IN, &udp(p)));
        let main = load(b"", &[pass(), anchor(b"q").quick(), pass()]);
        load(b"q", &[block().to(PB)]);
        let got = ask(PB);
        assert_eq!((got.action, got.rule), (PF_DROP, rule_in(b"q", 0)));
        assert_eq!(evaluations(&main[2]), 0);
        // The match before the anchor is not one within it.
        assert_eq!(ask(53).rule, main_rule(2));
        unload(b"");

        // Each child of a wildcard is one: the first that decides ends it.
        load(b"", &[anchor(b"q/*").quick(), pass()]);
        load(b"q/a", &[block().to(PB)]);
        load(b"q/b", &[pass()]);
        assert_eq!(ask(PB).rule, rule_in(b"q/a", 0));
        assert_eq!(ask(53).rule, rule_in(b"q/b", 0));
        unload(b"");

        // A `match` rule decides nothing, in the anchor or in one inside it.
        load(b"", &[anchor(b"q").quick(), block()]);
        load(b"q", &[matching(), anchor(b"in")]);
        load(b"q/in", &[matching()]);
        assert_eq!(ask(PB).rule, main_rule(1));
        unload(b"");

        // Two and three deep, whatever the anchors between ask or say.
        for deep in [&b"q/in"[..], b"q/in/er"] {
            let main = load(b"", &[pass(), anchor(b"q").quick(), pass()]);
            let q = load(b"q", &[anchor(b"in"), matching().to(PB), pass().to(53)]);
            if deep.len() > 4 {
                load(b"q/in", &[anchor(b"er"), matching()]);
            }
            load(deep, &[block().to(PB)]);
            let got = ask(PB);
            assert_eq!((got.action, got.rule.clone()), (PF_DROP, rule_in(deep, 0)));
            assert_eq!(
                evaluations(&q[1]),
                1,
                "the rest of the anchor itself is asked"
            );
            assert_eq!(evaluations(&main[2]), 0);
            assert_eq!(ask(53).rule, rule_in(b"q", 2));
            assert_eq!(ask(1).rule, main_rule(2), "nothing within it matched");
            drop((main, q, got));
            unload(b"");
        }

        // A wildcard inside it, of which the first child decides and the second does not.
        let main = load(b"", &[anchor(b"q").quick(), pass()]);
        load(b"q", &[anchor(b"w/*")]);
        load(b"q/w/a", &[block()]);
        load(b"q/w/b", &[matching(), pass().to(53)]);
        assert_eq!(ask(PB).rule, rule_in(b"q/w/a", 0));
        assert_eq!(evaluations(&main[1]), 0);
        unload(b"");

        // The walk left for a translation after the rule that decided, and in a deeper anchor.
        let main = load(b"", &[anchor(b"q").quick(), pass()]);
        load(b"q", &[anchor(b"in"), matching()]);
        load(b"q/in", &[block(), matching().nat(N, 50001), matching()]);
        let got = judge(&mut describe(&k.kif, PF_OUT, &udp(PB)));
        assert_eq!((got.action, got.rule), (PF_DROP, rule_in(b"q/in", 0)));
        assert_eq!(evaluations(&main[1]), 0);
    }

    /// The anchors nest up to 63 deep; a packet that would go deeper is dropped, and nothing
    /// is left behind.
    #[test]
    fn anchors_nest_as_deep_as_the_c_s() {
        let k = World::new();
        for (depth, action) in [(63, PF_PASS), (64, PF_DROP)] {
            let mut path: Vec<u8> = Vec::new();
            for _ in 0..depth {
                load(&path, &[anchor(b"d")]);
                path.extend(if path.is_empty() { &b"d"[..] } else { b"/d" });
            }
            let deepest = load(&path, &[pass()]);
            let before = counted(PFRES_MATCH);
            let got = judge(&mut describe(&k.kif, PF_IN, &udp(PB)));
            assert_eq!((got.action, got.reason), (action, PFRES_MATCH));
            assert_eq!(got.rule, (action == PF_PASS).then_some((path, 0)));
            assert_eq!(evaluations(&deepest[0]), u64::from(action == PF_PASS));
            assert_eq!(counted(PFRES_MATCH), before + 1);
            assert_eq!(PF_ANCHOR_STACK.get(&*pf_lock()).top, 0);
            drop((got, deepest));
            unload(b"");
        }
    }

    /// `once` passes one packet, and the rule is then no more.
    #[test]
    fn a_once_rule_matches_once() {
        let k = World::new();
        let once = |s: Spec| s.with(|w| w.rule_flag = PFRULE_ONCE);
        let v = load(b"", &[block(), once(pass().to(PB)), once(pass().quick())]);
        let ask = |p: u16| judge(&mut describe(&k.kif, PF_IN, &udp(p))).rule;
        assert_eq!(ask(PB), main_rule(2));
        assert_eq!(ask(53), main_rule(0));
        assert_eq!(ask(PB), main_rule(0));
        for r in &v[1..] {
            assert!(r.is_expired() && flag(r, PFRULE_EXPIRED));
            assert_eq!(evaluations(r), 1, "one that is over is not asked");
        }
        assert!(!v[0].is_expired());
        drop(v);

        // In an anchor it is the rule alone that is over, not the one that calls the anchor.
        unload(b"");
        let main = load(b"", &[anchor(b"a"), pass().to(53)]);
        let a = load(b"a", &[pass(), once(block())]);
        assert_eq!(ask(PB), rule_in(b"a", 1));
        assert_eq!(ask(PB), rule_in(b"a", 0));
        assert_eq!(evaluations(&main[0]), 2);
        assert!(a[1].is_expired() && !a[0].is_expired() && !main[0].is_expired());
    }

    /// `max-pkt-rate`: a rule over its rate does not match, and only the packets that match
    /// all the rest of it count.
    #[test]
    fn a_rule_over_its_packet_rate_does_not_match() {
        let k = World::new();
        let rate = PfThreshold {
            limit: 2,
            seconds: 1_000_000,
            ..PfThreshold::default()
        };
        load(b"", &[pass().to(PB).with(|w| w.pktrate = rate)]);
        let ask = |p: u16| judge(&mut describe(&k.kif, PF_IN, &udp(p))).rule;
        for _ in 0..3 {
            assert_eq!(ask(53), None);
        }
        let got: Vec<_> = (0..4).map(|_| ask(PB).is_some()).collect();
        assert_eq!(got, [true, true, false, false]);
    }

    /// The `match` rules before the one that decides leave their words and their counts to the
    /// state, the later over the earlier.
    #[test]
    fn match_rules_add_up_in_the_state() {
        let k = World::new();
        let mut tag = [0u8; PF_TAG_NAME_SIZE];
        tag[..4].copy_from_slice(b"mark");
        let id = pf_tagname2tag(&tag, true);
        // One reference of each rule that names it.
        let again = || pf_tagname2tag(&tag, true);
        let v = load(
            b"",
            &[
                matching().with(|w| {
                    (w.scrub_flags, w.set_tos) = (PFSTATE_SETTOS, 0x10);
                    (w.min_ttl, w.max_mss, w.qid) = (9, 1400, 3);
                }),
                matching().to(53).with(|w| w.max_mss = 1),
                matching().with(|w| {
                    (w.tag, w.max_mss, w.pqid) = (again(), 1300, 4);
                    (w.rule_flag, w.delay) = (PFRULE_SETDELAY, 25);
                }),
                pass().state(PF_STATE_NORMAL).with(|w| {
                    (w.match_tag, w.allow_opts) = (again(), 1);
                    w.rule_flag = PFRULE_NOSYNC | PFRULE_IFBOUND;
                }),
            ],
        );
        let mut pd = describe(&k.kif, PF_IN, &udp(PB));
        let got = judge(&mut pd);
        assert_eq!((got.action, got.rule), (PF_PASS, main_rule(3)));
        let st = got.st.unwrap();
        let matched: Vec<_> = st.match_rules.iter().map(|i| i.r.nr.get()).collect();
        assert_eq!(matched, [0, 2]);
        let c = &st.conf;
        assert_eq!((c.set_tos, c.min_ttl, c.max_mss), (0x10, 9, 1300));
        assert_eq!((c.qid, c.pqid, c.delay, c.tag), (3, 4, 25, id));
        assert_eq!(c.rtableid[usize::from(pd.sidx)], -1);
        assert_eq!(c.rtableid[usize::from(pd.didx)], 0);
        let flags = PFSTATE_SETTOS | PFSTATE_ALLOWOPTS | PFSTATE_NOSYNC;
        assert_eq!(st.state_flags() & flags, flags);
        assert!(PoolArc::ptr_eq(&st.kif, &k.kif), "if-bound");
        assert_eq!(pd.m.as_ref().unwrap().m_pkthdr().pf.tag.get(), id);
        assert!(st.natrule.is_none() && st.anchor.is_none());
        let cur = || [0, 1, 2, 3].map(|i: usize| v[i].states_cur());
        assert_eq!(cur(), [1, 0, 1, 1]);
        assert_eq!(v[3].run.get(&*pf_lock()).states_tot.get(), 1);
        drop(st);
        teststate::end_all();
        assert_eq!(cur(), [0; 4]);
        pf_tag_unref(id);
    }

    /// A `match` rule that translates does so before the next rule is asked, which sees the new
    /// address; in an anchor too, and with `quick` it is the last one.
    #[test]
    fn a_match_rule_translates_for_the_rules_after_it() {
        let k = World::new();
        let v = load(
            b"",
            &[
                matching().nat(N, 50001),
                block(),
                pass().host([192, 168, 1, 5]),
                pass().host(N).state(PF_STATE_NORMAL),
            ],
        );
        let mut pd = describe(&k.kif, PF_OUT, &udp(PB));
        let got = judge(&mut pd);
        assert_eq!((got.action, got.rule), (PF_PASS, main_rule(3)));
        let st = got.st.unwrap();
        assert!(PoolArc::ptr_eq(st.natrule.as_ref().unwrap(), &v[0]));
        let [wire, stack] = [PF_SK_WIRE, PF_SK_STACK].map(|i| st.key[i].get().unwrap());
        assert_eq!((wire.addr[1], wire.port[1]), (addr4(N), port(50001)));
        assert_eq!((stack.addr[1].addr8, stack.port[1]), (A, port(PA)));
        // The packet goes out with them.
        let b = contents(pd.m.as_ref().unwrap());
        assert_eq!(b[12..16], N);
        assert_eq!(b[20..22], 50001u16.to_be_bytes());
        assert!(sum_is_right(&pd));
        drop(st);
        teststate::end_all();
        unload(b"");

        let v = load(b"", &[block(), anchor(b"n"), pass().host(N)]);
        let n = load(b"n", &[matching().nat(N, 50002), matching().host(N)]);
        let got = judge(&mut describe(&k.kif, PF_OUT, &udp(PB)));
        assert_eq!(got.rule, main_rule(2));
        assert_eq!([&n[0], &n[1], &v[2]].map(|r| evaluations(r)), [1; 3]);
        unload(b"");

        let v = load(b"", &[pass(), matching().nat(N, 50003).quick(), block()]);
        let got = judge(&mut describe(&k.kif, PF_OUT, &udp(PB)));
        assert_eq!((got.action, got.rule), (PF_PASS, main_rule(0)));
        assert_eq!(evaluations(&v[2]), 0);
        unload(b"");

        // A pool with nothing to give drops the packet, counted once with its own reason
        // (`docs/OPENBSD_BUGS.md` 931).
        let none = |s: Spec| s.with(|w| w.nat.addr.type_ = PF_ADDR_NOROUTE);
        for s in [none(matching()), none(pass())] {
            load(b"", &[s]);
            let before = counted(PFRES_TRANSLATE);
            let got = judge(&mut describe(&k.kif, PF_OUT, &udp(PB)));
            assert_eq!((got.action, got.reason), (PF_DROP, PFRES_TRANSLATE));
            assert_eq!(counted(PFRES_TRANSLATE), before + 1);
            drop(got);
            unload(b"");
        }
    }

    /// A state limiter that lets one state in.
    fn one_state(id: u32) -> PfStatelimRef {
        let mut w = pf_lock();
        let lim = testlim::statelim(&mut w, id);
        lim.run.get(&*w).pfstlim_limit.set(1);
        lim
    }

    /// A source limiter of `entries` sources and `limit` states each.
    fn sources(id: u32, entries: u32, limit: u32) -> PfSourcelimRef {
        let mut w = pf_lock();
        let lim = testlim::sourcelim(&mut w, id);
        let run = lim.run.get(&*w);
        run.pfsrlim_entries.set(entries);
        run.pfsrlim_limit.set(limit);
        lim
    }

    /// `limiter state id`, `limiter source id`, with the word `action`.
    fn limiter(id: u8, action: i32) -> PfRuleLimiter {
        PfRuleLimiter {
            id,
            _pad: [0; 3],
            limiter_action: action,
        }
    }

    /// A state limiter counts the states of its rules, and one that is full refuses the next as
    /// its rule says; one that is not there matches nothing.
    #[test]
    fn a_state_limiter_lets_in_as_many_as_it_says() {
        let k = World::new();
        let (st, src) = (one_state(3), sources(9, 0, 0));
        let of = |id, action| {
            pass()
                .state(PF_STATE_NORMAL)
                .with(|w| w.statelim = limiter(id, action))
        };
        let numbers = || {
            let w = pf_lock();
            let run = st.run.get(&*w);
            let c = &run.pfstlim_counters;
            let counts = [&c.admitted, &c.hardlimited, &c.ratelimited].map(Cell::get);
            (run.pfstlim_inuse.get(), counts)
        };
        let ask = |p: u16| judge(&mut describe(&k.kif, PF_IN, &udp(p)));
        load(b"", &[block(), of(3, PF_LIMITER_NOMATCH)]);
        let got = ask(1);
        assert_eq!((got.action, got.rule.clone()), (PF_PASS, main_rule(1)));
        assert_eq!(got.st.as_ref().unwrap().conf.statelim, 3);
        assert_eq!(numbers(), (1, [1, 0, 0]));
        assert_eq!(ask(2).rule, main_rule(0));
        assert_eq!(numbers(), (1, [1, 1, 0]));
        drop(got);
        teststate::end_all();
        assert_eq!(numbers(), (0, [1, 1, 0]));
        assert_eq!(ask(2).action, PF_PASS);
        settle();
        unload(b"");

        load(b"", &[pass(), of(4, PF_LIMITER_BLOCK)]);
        assert_eq!(ask(1).rule, main_rule(0), "no limiter 4");
        unload(b"");

        // The rate: a state now, and the next in an hour.
        {
            let w = pf_lock();
            let run = st.run.get(&*w);
            run.pfstlim_limit.set(10);
            run.pfstlim_rate.limit.set(1);
            let hour = 3_600_000_000_000;
            run.pfstlim_rate_token.set(hour);
            run.pfstlim_rate_bucket.set(hour);
            run.pfstlim_rate_ts.set(getnsecuptime().wrapping_sub(hour));
        }
        load(b"", &[of(3, PF_LIMITER_NOMATCH)]);
        assert_eq!(ask(1).rule, main_rule(0));
        assert_eq!(ask(2).rule, None);
        assert_eq!(numbers(), (1, [3, 1, 1]));
        settle();
        testlim::gone(&mut pf_lock(), &st, &src);
    }

    /// A source limiter counts each network's states, and the networks.
    #[test]
    fn a_source_limiter_counts_the_states_of_each_network() {
        let k = World::new();
        let (st, src) = (one_state(9), sources(5, 1, 2));
        let from = |a: [u8; 4], p: u16| {
            let mut b = udp(p);
            b[12..16].copy_from_slice(&a);
            sum4(&mut b);
            judge(&mut describe(&k.kif, PF_IN, &b))
        };
        let numbers = || {
            let w = pf_lock();
            let run = src.run.get(&*w);
            let c = &run.pfsrlim_counters;
            let counts = [
                &c.inuse,
                &c.admitted,
                &c.hardlimited,
                &c.addrlimited,
                &c.addrallocs,
            ];
            (run.pfsrlim_nsources.get(), counts.map(Cell::get))
        };
        load(
            b"",
            &[pass().state(PF_STATE_NORMAL).with(|w| {
                w.sourcelim = limiter(5, PF_LIMITER_BLOCK);
            })],
        );
        let got = from([192, 168, 1, 5], 1);
        assert_eq!(got.action, PF_PASS);
        assert_eq!(got.st.as_ref().unwrap().conf.sourcelim, 5);
        assert_eq!(numbers(), (1, [1, 1, 0, 0, 1]));
        // The same network, though another host.
        assert_eq!(from([192, 168, 1, 9], 2).action, PF_PASS);
        assert_eq!(numbers(), (1, [2, 2, 0, 0, 1]));
        for (a, want) in [
            ([192, 168, 1, 5], (1, [2, 2, 1, 0, 1])),
            ([192, 168, 2, 5], (1, [2, 2, 1, 1, 1])),
        ] {
            let before = counted(PFRES_SRCLIMIT);
            let got = from(a, 3);
            assert_eq!((got.action, got.reason), (PF_DROP, PFRES_SRCLIMIT));
            assert_eq!(counted(PFRES_SRCLIMIT), before + 1, "once: row 931");
            assert_eq!(numbers(), want);
        }
        drop(got);
        settle();
        assert_eq!(numbers(), (0, [0, 2, 1, 1, 1]));
        testlim::gone(&mut pf_lock(), &st, &src);
    }

    /// `docs/OPENBSD_BUGS.md` 933: a limiter's `block` in an anchor ends the whole evaluation.
    /// The packet is dropped either way: the C goes on with the rules after the anchor, and
    /// drops it after them.
    #[test]
    fn a_limiter_s_block_is_the_end_of_it() {
        let k = World::new();
        let (st, src) = (one_state(3), sources(5, 9, 0));
        type F = fn(&mut PfRuleWire);
        let limits: [(F, u16); 2] = [
            (
                |w| w.statelim = limiter(3, PF_LIMITER_BLOCK),
                PFRES_MAXSTATES,
            ),
            (
                |w| w.sourcelim = limiter(5, PF_LIMITER_BLOCK),
                PFRES_SRCLIMIT,
            ),
        ];
        st.run.get(&*pf_lock()).pfstlim_limit.set(0);
        // The source is known, and has as many states as it may.
        let known = testlim::source(&mut pf_lock(), &src, AF_INET, 0, &addr4([192, 168, 1, 5]));
        for (f, reason) in limits {
            let once = pass().quick().with(|w| w.rule_flag = PFRULE_ONCE);
            let v = load(b"", &[block(), anchor(b"a"), once]);
            let a = load(b"a", &[anchor(b"b"), pass()]);
            load(b"a/b", &[pass().with(f), pass()]);
            let before = (counted(reason), counted(PFRES_MATCH));
            let got = judge(&mut describe(&k.kif, PF_IN, &udp(PB)));
            assert_eq!((got.action, got.reason), (PF_DROP, reason));
            let after = (counted(reason), counted(PFRES_MATCH));
            assert_eq!(after, (before.0 + 1, before.1));
            assert_eq!([&a[1], &v[2]].map(|r| evaluations(r)), [0; 2]);
            assert!(!v[2].is_expired());
            drop((got, v, a));
            unload(b"");
        }
        drop(known);
        settle();
        testlim::gone(&mut pf_lock(), &st, &src);
    }

    /// A queue that overflowed just now drops what comes in, before any rule is asked, and not
    /// what goes out.
    #[test]
    fn congestion_drops_what_comes_in() {
        let k = World::new();
        let v = load(b"", &[pass()]);
        congested(true);
        let before = counted(PFRES_CONGEST);
        let got = judge(&mut describe(&k.kif, PF_IN, &udp(PB)));
        assert_eq!((got.action, got.reason), (PF_DROP, PFRES_CONGEST));
        assert_eq!((got.rule, evaluations(&v[0])), (None, 0));
        assert_eq!(counted(PFRES_CONGEST), before + 1);
        let got = judge(&mut describe(&k.kif, PF_OUT, &udp(PB)));
        assert_eq!((got.action, got.rule), (PF_PASS, main_rule(0)));
        congested(false);
        assert_eq!(
            judge(&mut describe(&k.kif, PF_IN, &udp(PB))).action,
            PF_PASS
        );
    }

    /// A packet with IP options passes a rule that says `allow-opts` alone; one that is dropped
    /// for them says so to its caller, for the log (`docs/OPENBSD_BUGS.md` 932).
    #[test]
    fn a_packet_with_options_needs_a_rule_that_allows_them() {
        let k = World::new();
        let ask = |s: Spec| {
            load(b"", &[s.state(PF_STATE_NORMAL)]);
            let mut pd = describe(&k.kif, PF_IN, &udp(PB));
            pd.badopts = 1;
            let got = judge(&mut pd);
            assert_eq!(got.st.is_some(), got.action == PF_PASS);
            teststate::end_all();
            unload(b"");
            (got.action, got.reason, pd.pflog & PF_LOG_FORCE != 0)
        };
        let before = counted(PFRES_IPOPTIONS);
        let refused = (PF_DROP, PFRES_IPOPTIONS, cfg!(feature = "pflog"));
        assert_eq!(ask(pass()), refused);
        assert_eq!(counted(PFRES_IPOPTIONS), before + 1);
        let allowed = pass().with(|w| w.allow_opts = 1);
        assert_eq!(ask(allowed), (PF_PASS, PFRES_MATCH, false));
        assert_eq!(ask(block()), (PF_DROP, PFRES_MATCH, false));
        assert_eq!(counted(PFRES_IPOPTIONS), before + 1);
    }

    /// `max`, and the limits of `source-track`: the states and the sources of a rule.
    #[test]
    fn a_rule_s_own_limits_end_its_states() {
        let k = World::new();
        let ask = |last: u8, p: u16| {
            let mut b = udp(p);
            b[15] = last;
            sum4(&mut b);
            let got = judge(&mut describe(&k.kif, PF_IN, &b));
            (got.action, got.reason)
        };
        let passed = (PF_PASS, PFRES_MATCH);
        let track = |f: fn(&mut PfRuleWire)| {
            pass().state(PF_STATE_NORMAL).with(|w| {
                w.rule_flag = PFRULE_SRCTRACK;
                f(w);
            })
        };
        let max = pass().state(PF_STATE_NORMAL).with(|w| w.max_states = 2);
        let states = track(|w| w.max_src_states = 1);
        let nodes = track(|w| w.max_src_nodes = 1);
        // The rule, what its limit counts, its reason, and packets with whether each is let in.
        type Case<'a> = (Spec, usize, u16, &'a [(u8, u16, bool)]);
        let cases: [Case<'_>; 3] = [
            (
                max,
                LCNT_STATES,
                PFRES_MAXSTATES,
                &[(5, 1, true), (6, 1, true), (7, 1, false)],
            ),
            (
                states,
                sysdefs::net::pfvar::LCNT_SRCSTATES,
                PFRES_SRCLIMIT,
                &[(5, 1, true), (5, 2, false), (6, 1, true)],
            ),
            (
                nodes,
                sysdefs::net::pfvar::LCNT_SRCNODES,
                PFRES_SRCLIMIT,
                &[(5, 1, true), (5, 2, true), (6, 1, false)],
            ),
        ];
        for (s, limit, reason, packets) in cases {
            let v = load(b"", &[s]);
            for &(last, p, is) in packets {
                let count = || PF_STATUS.lcounters[limit].get();
                let before = (count(), counted(reason), PF_STATUS.states());
                let got = ask(last, p);
                let n = u64::from(!is);
                assert_eq!(got, if is { passed } else { (PF_DROP, reason) });
                assert_eq!((count(), counted(reason)), (before.0 + n, before.1 + n));
                assert_eq!(PF_STATUS.states(), before.2 + u32::from(is));
            }
            settle();
            // What went made room.
            let &(last, p, _) = packets.iter().find(|p| !p.2).unwrap();
            assert_eq!(ask(last, p), passed);
            settle();
            assert_eq!(v[0].run.get(&*pf_lock()).src_nodes.get(), 0);
            drop(v);
            unload(b"");
        }
    }

    /// What the state of each protocol's first packet is.
    #[test]
    fn a_state_begins_as_its_first_packet_says() {
        let k = World::new();
        let mut other = udp(PB);
        other[9] = 47;
        sum4(&mut other);
        let (syn, echo, echo6) = (
            tcp(TH_SYN, &[], &[]),
            icmp(ICMP, ICMP_ECHO, 0),
            icmp(ICMP6, ICMP6_ECHO_REQUEST, 0),
        );
        let ports = [port(PA), port(PB)];
        let query = |t: u8| [port(7), port(u16::from(t))];
        // The packet, its peers' states, its timeout, and its key's ports.
        for (b, src, dst, timeout, ports) in [
            (
                &udp(PB),
                PFUDPS_SINGLE,
                PFUDPS_NO_TRAFFIC,
                PFTM_UDP_FIRST_PACKET,
                ports,
            ),
            (&syn, 2, 0, PFTM_TCP_FIRST_PACKET, ports),
            (&echo, 0, 0, PFTM_ICMP_FIRST_PACKET, query(ICMP_ECHO)),
            (
                &echo6,
                0,
                0,
                PFTM_ICMP_FIRST_PACKET,
                query(ICMP6_ECHO_REQUEST),
            ),
            (
                &other,
                PFOTHERS_SINGLE,
                PFOTHERS_NO_TRAFFIC,
                PFTM_OTHER_FIRST_PACKET,
                [0; 2],
            ),
        ] {
            for dir in [PF_IN, PF_OUT] {
                for bound in [false, true] {
                    let v = load(
                        b"",
                        &[pass().state(PF_STATE_NORMAL).with(|w| {
                            w.rule_flag = if bound { PFRULE_IFBOUND } else { 0 };
                        })],
                    );
                    let mut pd = describe(&k.kif, dir, b);
                    let before = getuptime() as i32;
                    let got = judge(&mut pd);
                    assert_eq!((got.action, got.reason), (PF_PASS, PFRES_MATCH));
                    let st = got.st.unwrap();
                    assert_eq!((st.src.state.get(), st.dst.state.get()), (src, dst));
                    assert_eq!(usize::from(st.timeout()), timeout);
                    assert_eq!(st.conf.direction, dir);
                    assert!((before..=getuptime() as i32).contains(&st.conf.creation));
                    assert_eq!(st.expire.get(), st.conf.creation);
                    assert!(PoolArc::ptr_eq(&st.rule, &v[0]) && st.anchor.is_none());
                    let on = if bound {
                        &*k.kif
                    } else {
                        &**PFI_ALL.get().unwrap()
                    };
                    assert!(core::ptr::eq(&raw const *st.kif, on));
                    let [skw, sks] = [PF_SK_WIRE, PF_SK_STACK].map(|i| st.key[i].get().unwrap());
                    assert!(PoolArc::ptr_eq(skw, sks), "not translated");
                    // The key of what comes in is the packet's, and of what goes out as well.
                    let (s, d) = (usize::from(pd.sidx), usize::from(pd.didx));
                    assert_eq!([skw.port[s], skw.port[d]], ports);
                    assert_eq!([skw.addr[s], skw.addr[d]], [pd.nsaddr, pd.ndaddr]);
                    assert_eq!((skw.af, skw.proto), (pd.af, pd.proto));
                    assert!(PoolArc::ptr_eq(&teststate::listed()[0], &st));
                    assert_eq!(st.creatorid.get(), PF_STATUS.hostid.get());
                    assert_eq!(v[0].states_cur(), 1);
                    // The packet is as it came.
                    assert_eq!(contents(pd.m.as_ref().unwrap()), *b);
                    drop((st, v));
                    teststate::end_all();
                    unload(b"");
                }
            }
        }

        // No state, though the rule keeps one: an ICMP error about a connection, and a rule that
        // keeps none.
        let mut b = std::vec![ICMP_UNREACH, 1, 0, 0, 0, 0, 0, 0];
        b.extend(&udp(PB)[..28]);
        let error = ip(AF_INET, ICMP, &B, &A, &b);
        load(
            b"",
            &[
                pass().to(PB),
                pass().with(|w| w.keep_state = 1).with(|w| w.proto = ICMP),
            ],
        );
        for b in [error, udp(PB)] {
            let got = judge(&mut describe(&k.kif, PF_IN, &b));
            assert!(got.action == PF_PASS && got.rule.is_some() && got.st.is_none());
        }
        assert!(sent().is_empty());
    }

    /// The numbers a TCP state begins with, from its first segment.
    #[test]
    fn a_tcp_state_begins_with_its_first_segment_s_numbers() {
        let k = World::new();
        let scale = |n: u8| std::vec![1, 3, 3, n];
        const F: u8 = PF_WSCALE_FLAG;
        // Flags, options, data, sequence and window; the state's `seqhi`, `wscale`, `max_win`.
        type Case<'a> = (u8, Vec<u8>, &'a [u8], u32, u16, u32, u8, u16);
        let cases: [Case<'_>; 11] = [
            (TH_SYN, Vec::new(), b"", 1000, 500, 1002, 0, 500),
            (TH_SYN, scale(0), b"", 1000, 500, 1002, F, 500),
            // Rounded up as the scaled ones will be: 500 / 128.
            (TH_SYN, scale(7), b"", 1000, 500, 1002, F | 7, 4),
            (TH_SYN, scale(7), b"", 1000, 512, 1002, F | 7, 4),
            (TH_SYN, scale(7), b"", 1000, 513, 1002, F | 7, 5),
            // No window counts as 1.
            (TH_SYN, scale(14), b"", 1000, 0, 1002, F | 14, 1),
            (TH_SYN, scale(1), b"", 1000, 65535, 1002, F | 1, 32768),
            (TH_SYN | TH_FIN, Vec::new(), b"abc", 1000, 0, 1006, 0, 1),
            // Not of a segment without SYN: its window is scaled, by who knows what.
            (TH_ACK, scale(7), b"abcd", 1000, 500, 1005, 0, 500),
            (TH_ACK | TH_FIN, Vec::new(), b"", 1000, 500, 1002, 0, 500),
            (TH_SYN, Vec::new(), b"ab", u32::MAX, 500, 3, 0, 500),
        ];
        load(b"", &[pass().state(PF_STATE_NORMAL)]);
        for (i, (flags, opts, data, seq, win, seqhi, wscale, max_win)) in
            cases.into_iter().enumerate()
        {
            let mut b = tcp(flags, &opts, data);
            b[24..28].copy_from_slice(&seq.to_be_bytes());
            b[34..36].copy_from_slice(&win.to_be_bytes());
            let mut pd = describe(&k.kif, PF_IN, &b);
            let st = judge(&mut pd).st.unwrap();
            let s = &st.src;
            assert_eq!((s.seqlo.get(), s.seqhi.get()), (seq, seqhi), "case {i}");
            assert_eq!(
                (s.wscale.get(), s.max_win.get()),
                (wscale, max_win),
                "case {i}"
            );
            let d = &st.dst;
            assert_eq!((d.seqlo.get(), d.seqhi.get(), d.max_win.get()), (0, 1, 1));
            assert_eq!((s.seqdiff.get(), d.seqdiff.get()), (0, 0));
            assert_eq!(contents(pd.m.as_ref().unwrap()), b);
            drop(st);
            teststate::end_all();
        }
    }

    /// `modulate state` gives a SYN another sequence number, and the state the difference; it
    /// does nothing to a segment in the middle of a connection.
    #[test]
    fn modulate_changes_the_syn_s_sequence_number() {
        let k = World::new();
        load(b"", &[pass().state(PF_STATE_MODULATE)]);
        for af in [AF_INET, AF_INET6] {
            for flags in [TH_SYN, TH_ACK, TH_SYN | TH_ACK] {
                let b = tcp_of(af, flags, &[2, 4, 5, 0xb4], b"xy");
                let mut pd = describe(&k.kif, PF_OUT, &b);
                let got = judge(&mut pd);
                assert_eq!(got.action, PF_PASS);
                let st = got.st.unwrap();
                let (diff, off) = (st.src.seqdiff.get(), pd.off as usize);
                assert_eq!(diff != 0, flags == TH_SYN);
                assert_eq!(st.src.seqlo.get(), 1000);
                let mut want = b;
                want[off + 4..off + 8].copy_from_slice(&1000u32.wrapping_add(diff).to_be_bytes());
                let sum = off + 16..off + 18;
                let has = contents(pd.m.as_ref().unwrap());
                want[sum.clone()].copy_from_slice(&has[sum]);
                assert_eq!(has, want);
                assert!(sum_is_right(&pd));
                drop(st);
                teststate::end_all();
            }
        }

        // A difference of 0 is none: a SYN that has the very number pf would give it, which
        // is the last one it gave this connection and 4096 more, gets the next.
        let mut b = tcp(TH_SYN, &[], b"");
        let mut seq = 1000u32;
        for want in [None, Some(1)] {
            b[24..28].copy_from_slice(&seq.to_be_bytes());
            let st = judge(&mut describe(&k.kif, PF_OUT, &b)).st.unwrap();
            let diff = st.src.seqdiff.get();
            assert_eq!(want.unwrap_or(diff), diff);
            seq = seq.wrapping_add(diff).wrapping_add(4096);
            drop(st);
            teststate::end_all();
        }
    }

    /// `synproxy state`: pf answers the SYN itself, as the server, and the packet goes no
    /// further. Of a segment that is not a SYN, and of one that goes out, it is `keep state`.
    #[test]
    fn synproxy_answers_the_syn_itself() {
        let k = World::new();
        load(b"", &[pass().state(PF_STATE_SYNPROXY)]);
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let none = open();
        for af in [AF_INET, AF_INET6] {
            for (dir, flags, answers) in [
                (PF_IN, TH_SYN, true),
                (PF_IN, TH_ACK, false),
                (PF_IN, TH_SYN | TH_ACK, false),
                (PF_OUT, TH_SYN, false),
            ] {
                let b = tcp_of(af, flags, &[2, 4, 0, 200], b"");
                let mut pd = describe(&k.kif, dir, &b);
                let before = counted(PFRES_SYNPROXY);
                let got = judge(&mut pd);
                let st = got.st.unwrap();
                let answer = sent();
                if !answers {
                    assert_eq!((got.action, got.reason), (PF_PASS, PFRES_MATCH));
                    assert!(answer.is_empty() && open() == none + 1);
                    assert_eq!(i32::from(st.src.state.get()), TCPS_SYN_SENT);
                } else {
                    assert_eq!((got.action, got.reason), (PF_SYNPROXY_DROP, PFRES_SYNPROXY));
                    assert_eq!(counted(PFRES_SYNPROXY), before + 1);
                    assert_eq!(st.src.state.get(), PF_TCPS_PROXY_SRC);
                    assert_eq!(open(), none, "its handshake is pf's");
                    assert_eq!(st.src.mss.get(), 200, "the least of the offers");
                    let [m] = &answer[..] else {
                        panic!("one answer");
                    };
                    let (a, off) = (contents(m), pd.off as usize);
                    let (src, dst) = if af == AF_INET { (12, 16) } else { (8, 24) };
                    let n = dst - src;
                    assert_eq!(a[src..src + n], b[dst..dst + n]);
                    assert_eq!(a[dst..dst + n], b[src..src + n]);
                    let t = &a[off..];
                    assert_eq!(
                        (&t[..2], &t[2..4]),
                        (&b[off + 2..off + 4], &b[off..off + 2])
                    );
                    assert_eq!(t[4..8], st.src.seqhi.get().to_be_bytes());
                    assert_eq!(t[8..12], 1001u32.to_be_bytes());
                    assert_eq!(t[13], TH_SYN | TH_ACK);
                    assert_eq!(t[20..24], [2, 4, 0, 200]);
                }
                drop(st);
                teststate::end_all();
                assert_eq!(open(), none);
            }
        }
    }

    /// `nat-to` on the way out and `rdr-to` on the way in, on the rule that decides: the packet
    /// and the two keys of its state.
    #[test]
    fn the_rule_that_decides_translates() {
        let k = World::new();
        let to = [10, 0, 0, 9];
        for (b, proto) in [(udp(PB), UDP), (tcp(TH_SYN, &[], b""), TCP)] {
            for dir in [PF_OUT, PF_IN] {
                let s = pass().state(PF_STATE_NORMAL);
                let s = if dir == PF_OUT {
                    s.nat(N, 50001)
                } else {
                    s.rdr(to, 8080)
                };
                let v = load(b"", &[s]);
                let mut pd = describe(&k.kif, dir, &b);
                let got = judge(&mut pd);
                assert_eq!((got.action, got.reason), (PF_PASS, PFRES_MATCH));
                let st = got.st.unwrap();
                assert!(PoolArc::ptr_eq(st.natrule.as_ref().unwrap(), &v[0]));
                let side = |i: usize| {
                    let k = st.key[i].get().unwrap();
                    let (s, d) = (usize::from(pd.sidx), usize::from(pd.didx));
                    ([k.addr[s], k.addr[d]], [k.port[s], k.port[d]])
                };
                let came = (
                    [PfAddr { addr8: A }, PfAddr { addr8: B }],
                    [PA, PB].map(port),
                );
                let goes = if dir == PF_OUT {
                    ([addr4(N), came.0[1]], [port(50001), came.1[1]])
                } else {
                    ([came.0[0], addr4(to)], [came.1[0], port(8080)])
                };
                // The wire has what goes out, and what came in.
                let (wire, stack) = if dir == PF_OUT {
                    (goes, came)
                } else {
                    (came, goes)
                };
                assert_eq!((side(PF_SK_WIRE), side(PF_SK_STACK)), (wire, stack));
                let has = contents(pd.m.as_ref().unwrap());
                let at = |a: PfAddr| a.addr8[..4].to_vec();
                assert_eq!(
                    [&has[12..16], &has[16..20]],
                    [&at(goes.0[0])[..], &at(goes.0[1])]
                );
                assert_eq!(has[20..22], goes.1[0].to_ne_bytes());
                assert_eq!(has[22..24], goes.1[1].to_ne_bytes());
                assert!(sum_is_right(&pd) && has[9] == proto);
                drop((st, v));
                teststate::end_all();
                unload(b"");
            }
        }
    }

    /// A state whose translated key is another state's already translates its packet by that key:
    /// one connection that comes in by two interfaces, with `if-bound` states, and one closed and
    /// opened again, from the same port, through another address (`docs/OPENBSD_BUGS.md` 943).
    #[test]
    fn a_key_that_was_there_already_translates_the_packet() {
        let k = World::new();
        let em1 = TreeKif::new("em1");
        let server = [10, 0, 0, 9];
        let rule = |a, flags| {
            let s = pass().state(PF_STATE_NORMAL).rdr(server, 8080);
            s.with(|w| {
                w.af = AF_INET;
                to(w, a);
                w.rule_flag = flags;
            })
        };
        let syn_to = |last: u8| {
            let mut b = tcp(TH_SYN, &[], b"");
            b[19] = last;
            b
        };
        for (flags, packets) in [
            (PFRULE_IFBOUND, [(&k.kif, 1), (&em1, 1)]),
            (0, [(&k.kif, 1), (&k.kif, 2)]),
        ] {
            load(
                b"",
                &[rule([10, 0, 0, 1], flags), rule([10, 0, 0, 2], flags)],
            );
            let [one, two] = packets.map(|(kif, last)| {
                let mut pd = describe(kif, PF_IN, &syn_to(last));
                let got = judge(&mut pd);
                assert_eq!((got.action, got.reason), (PF_PASS, PFRES_MATCH), "{flags}");
                let has = contents(pd.m.as_ref().unwrap());
                assert_eq!(has[12..20], [&A[..4], &server].concat(), "{flags} {last}");
                assert_eq!(
                    has[20..24],
                    [PA.to_be_bytes(), 8080u16.to_be_bytes()].concat()
                );
                let st = got.st.unwrap();
                for peer in [&st.src, &st.dst] {
                    // Closed, for the second packet to take its place.
                    peer.state.set(TCPS_FIN_WAIT_2 as u8);
                }
                st
            });
            let key = |st: &PfStateRef| st.key[PF_SK_STACK].get().unwrap().clone();
            assert!(PoolArc::ptr_eq(&key(&one), &key(&two)), "{flags}");
            drop((one, two));
            teststate::end_all();
            unload(b"");
        }
    }

    /// `af-to`: the packet has the addresses of the other family, which its caller writes it
    /// anew with (`pf_translate_af`).
    #[test]
    fn af_to_turns_the_packet_into_the_other_family() {
        let k = World::new();
        load(b"", &[pass().state(PF_STATE_NORMAL).with(af_to_inet)]);
        let mut pd = describe(&k.kif, PF_IN, &tcp_of(AF_INET6, TH_SYN, &[], b"hello"));
        let got = judge(&mut pd);
        assert_eq!((got.action, got.reason), (PF_AFRT, PFRES_MATCH));
        let st = got.st.unwrap();
        let [skw, sks] = [PF_SK_WIRE, PF_SK_STACK].map(|i| st.key[i].get().unwrap());
        assert_eq!((skw.af, sks.af), (AF_INET6, AF_INET));
        assert_eq!((pd.af, pd.naf), (AF_INET6, AF_INET));
        assert_eq!(pd.nsaddr.addr8[..4], N);
        assert_eq!(pd.ndaddr.addr8[..4], B[..4]);
        assert_eq!(contents(pd.m.as_ref().unwrap())[0] >> 4, 6);
        pf_translate_af(&mut pd).unwrap();
        let has = contents(pd.m.as_ref().unwrap());
        assert_eq!(
            (has[0] >> 4, &has[12..20]),
            (4, &[203, 0, 113, 5, 10, 0, 0, 1][..])
        );
        assert_eq!(has[has.len() - 5..], *b"hello");
        assert_eq!(cksum(pd.m.as_ref().unwrap(), AF_INET, TCP, 20), 0);
    }

    /// `inet6 .. af-to inet from N`.
    fn af_to_inet(w: &mut PfRuleWire) {
        (w.af, w.naf, w.rule_flag) = (AF_INET6, AF_INET, PFRULE_AFTO);
        pool(&mut w.nat, N, 50001);
        let mut m = PfAddr::zeroed();
        m.addr8[..12].fill(0xff);
        w.dst.addr.v.set_mask(&m);
        w.dst.addr.v.set_addr(&PfAddr { addr8: B6 });
    }

    /// After a `match` rule with `af-to`, which only a program of root's own can load, the
    /// rules are asked about the packet in its new family (`docs/OPENBSD_BUGS.md` 935). It is
    /// then dropped, unless the rule that decides has a `nat` pool (938).
    #[test]
    fn after_a_match_af_to_the_rules_see_the_new_family() {
        let k = World::new();
        type F = fn(&mut PfRuleWire);
        // What the second rule asks, and whether it matches: of the packet that was IPv6 and is
        // IPv4 now, and of the one that was IPv4 and is IPv6.
        let cases: [(&str, F, [bool; 2]); 12] = [
            ("anything", |_| {}, [true, true]),
            ("inet", |w| w.af = AF_INET, [true, false]),
            ("inet6", |w| w.af = AF_INET6, [false, true]),
            ("from N", |w| from(w, N, 32), [true, false]),
            ("to 10.0.0.1", |w| to(w, [10, 0, 0, 1]), [true, false]),
            ("to 10.0.0.2", |w| to(w, [10, 0, 0, 2]), [false, false]),
            (
                "not to 10.0.0.2",
                |w| {
                    to(w, [10, 0, 0, 2]);
                    w.dst.neg = 1;
                },
                [true, true],
            ),
            ("from A6", |w| host6(&mut w.src, A6), [false, true]),
            (
                "to A6's network",
                |w| host6(&mut w.dst, A6_B),
                [false, true],
            ),
            // The first 4 bytes alone do not make it.
            (
                "to another there",
                |w| {
                    host6(
                        &mut w.dst,
                        [
                            A6_B[0], A6_B[1], A6_B[2], A6_B[3], 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 1,
                        ],
                    )
                },
                [false, false],
            ),
            (
                "to a range",
                |w| {
                    w.dst.addr.type_ = PF_ADDR_RANGE;
                    w.dst.addr.v.set_addr(&addr4([10, 0, 0, 0]));
                    w.dst.addr.v.set_mask(&addr4([10, 0, 0, 7]));
                },
                [true, false],
            ),
            (
                "to a table without it",
                |w| w.dst.addr.type_ = PF_ADDR_TABLE,
                [false; 2],
            ),
        ];
        let six_to_four = matching().with(af_to_inet);
        let four_to_six = matching().with(af_to_inet6);
        for (what, f, is) in cases {
            for (i, (rule, af)) in [(&six_to_four, AF_INET6), (&four_to_six, AF_INET)]
                .into_iter()
                .enumerate()
            {
                for dir in [PF_IN, PF_OUT] {
                    let v = load(b"", &[rule.clone(), block().with(f)]);
                    let before = counted(PFRES_TRANSLATE);
                    let mut pd = describe(&k.kif, dir, &tcp_of(af, TH_SYN, &[], b""));
                    let got = judge(&mut pd);
                    // The default rule has no pool either.
                    assert_eq!(got.rule, is[i].then(|| (Vec::new(), 1)), "{what} {i}");
                    assert_eq!((got.action, got.reason), (PF_DROP, PFRES_TRANSLATE));
                    assert_eq!(counted(PFRES_TRANSLATE), before + 1);
                    assert_ne!(pd.af, pd.naf);
                    drop((got, v));
                    unload(b"");
                }
            }
        }
    }

    /// `inet .. af-to inet6 from A6`.
    fn af_to_inet6(w: &mut PfRuleWire) {
        (w.af, w.naf, w.rule_flag) = (AF_INET, AF_INET6, PFRULE_AFTO);
        pool(&mut w.nat, N, 50001);
        w.nat.addr.v.set_addr(&PfAddr { addr8: A6 });
        w.nat.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
    }

    /// After such a rule, one that decides and has pools of its own translates the packet as if
    /// it were still of the old family, as the C (`docs/OPENBSD_BUGS.md` 942): its source is the
    /// new pool's and its destination may be nobody's. Whatever the pools' masks and the packet,
    /// that is all that happens.
    #[test]
    fn a_second_translation_between_families_only_gets_the_address_wrong() {
        let k = World::new();
        const M: [u8; 4] = [203, 0, 113, 9];
        const M6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9];
        let first = [matching().with(af_to_inet), matching().with(af_to_inet6)];
        let second = |i: usize| {
            let s = pass().state(PF_STATE_NORMAL).nat(M, 50002);
            if i == 0 {
                return s;
            }
            s.with(|w| {
                w.nat.addr.v.set_addr(&PfAddr { addr8: M6 });
                w.nat.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
            })
        };
        let ours = |i: usize| if i == 0 { &M[..] } else { &M6[..] };

        // The IPv4 destination is where the IPv6 one had it, by the bytes left there; an IPv6
        // one gets the first 4 bytes of an IPv6 address for an IPv4 one. RFC 6052 has byte 8
        // zero.
        let mut wrong = M6;
        wrong[8] = 0;
        wrong[12..].copy_from_slice(&A6[..4]);
        for (i, (af, to)) in [(AF_INET6, &B[..4]), (AF_INET, &wrong[..])]
            .into_iter()
            .enumerate()
        {
            load(b"", &[first[i].clone(), second(i)]);
            let mut pd = describe(&k.kif, PF_IN, &tcp_of(af, TH_SYN, &[], b""));
            let got = judge(&mut pd);
            assert_eq!((got.action, got.reason), (PF_AFRT, PFRES_MATCH), "{i}");
            assert_eq!(got.rule, Some((Vec::new(), 1)));
            assert_eq!(&pd.nsaddr.addr8[..to.len()], ours(i), "{i}");
            assert_eq!(&pd.ndaddr.addr8[..to.len()], to, "{i}");
            assert_eq!(pd.nsport, port(50002));
            drop(got);
            teststate::end_all();
            unload(b"");
        }

        let (mut passed, mut refused) = (0, 0);
        let packets = [
            [
                tcp_of(AF_INET6, TH_SYN, &[], b""),
                icmp(ICMP6, ICMP6_ECHO_REQUEST, 0),
            ],
            [udp(PB), icmp(ICMP, 8, 0)],
        ];
        for len in [0, 1, 31, 32, 33, 40, 48, 56, 64, 80, 96, 97, 128, 129] {
            // 129: a mask with a hole, which has no length.
            let mask = PfAddr {
                addr8: core::array::from_fn(|n| match len {
                    129 => [0xff, 0x0f][n % 2],
                    len => (0xff00u32 >> (len - n as i32 * 8).clamp(0, 8)) as u8,
                }),
            };
            for n in 0..32 {
                let (i, dir) = (n & 1, [PF_IN, PF_OUT][n >> 1 & 1]);
                let (to_pool, nat, b) = (n & 4 != 0, n & 8 != 0, &packets[i][n >> 4]);
                let s = second(i).with(|w| {
                    if nat {
                        w.nat.addr.v.set_mask(&mask);
                    }
                    if to_pool {
                        w.rdr = w.nat;
                        w.rdr.addr.v.set_mask(&mask);
                    } else {
                        // All of the destination that the mask asks for is as it is.
                        w.dst.addr.v.set_mask(&mask);
                        w.dst.neg = 1;
                        w.dst.addr.v.set_addr(&PfAddr { addr8: [0x55; 16] });
                    }
                });
                load(b"", &[first[i].clone(), s]);
                let mut pd = describe(&k.kif, dir, b);
                let got = judge(&mut pd);
                if got.action == PF_DROP {
                    refused += 1;
                } else {
                    passed += 1;
                    assert_eq!(got.rule.as_ref().map(|r| r.1), Some(1));
                    assert_eq!(&pd.nsaddr.addr8[..ours(i).len()], ours(i));
                }
                assert_ne!(pd.af, pd.naf);
                drop(got);
                teststate::end_all();
                unload(b"");
            }
        }
        assert!(passed > 200 && refused > 20, "{passed} {refused}");
    }

    /// 10.0.0.1 in the network of `A6`, as `af-to` makes it.
    const A6_B: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1];

    fn host6(x: &mut sysdefs::net::pfvar::PfRuleAddrWire, a: [u8; 16]) {
        x.addr.v.set_addr(&PfAddr { addr8: a });
        x.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
    }

    /// `block return`: a RST to a TCP segment, an ICMP error to others, and none where the C
    /// sends none.
    #[test]
    fn a_refused_packet_is_answered() {
        let k = World::new();
        drop(seen::take());
        const RST: u32 = PFRULE_RETURNRST;
        const ANY: u32 = PFRULE_RETURN;
        const ERR: u32 = PFRULE_RETURNICMP;
        let unreach = |code: u8| u16::from_be_bytes([ICMP_UNREACH, code]);
        let unreach6 = |code: u8| u16::from_be_bytes([1, code]);
        let mut bad = tcp(TH_SYN, &[], b"");
        bad[36] ^= 1;
        let error = ip(AF_INET, ICMP, &A, &B, &{
            let mut b = std::vec![ICMP_UNREACH, 1, 0, 0, 0, 0, 0, 0];
            b.extend(&udp(PB)[..28]);
            b
        });
        // The answer: a RST that acknowledges this, an ICMP message, or nothing.
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Back {
            Rst(u32),
            Icmp(u8, u8),
            None,
        }
        use Back::{Icmp, None as Nothing, Rst};
        let syn6 = tcp_of(AF_INET6, TH_SYN, &[], b"");
        // From the link itself, as whatever a neighbour says.
        let mut redirect = [0; 40];
        redirect[0] = ND_REDIRECT;
        let mut redirect = ip(AF_INET6, ICMP6, &A6, &B6, &redirect);
        redirect[7] = 255;
        for (i, (flags, b, back)) in [
            (RST, tcp(TH_SYN, &[], b""), Rst(1001)),
            (ANY, tcp(TH_SYN, &[], b"abc"), Rst(1004)),
            (ANY, tcp(TH_FIN | TH_ACK, &[], b"abc"), Rst(1004)),
            (ANY, tcp(TH_ACK, &[], b""), Rst(1000)),
            // No RST to a RST, but what other protocols get, as the C.
            (ANY, tcp(TH_RST, &[], b""), Icmp(ICMP_UNREACH, 3)),
            (ANY, bad, Nothing),
            (ERR, tcp(TH_SYN, &[], b""), Icmp(ICMP_UNREACH, 3)),
            (RST, udp(PB), Icmp(ICMP_UNREACH, 3)),
            (ANY, udp(PB), Icmp(ICMP_UNREACH, 3)),
            (0, udp(PB), Nothing),
            (0, tcp(TH_SYN, &[], b""), Nothing),
            (ANY, icmp(ICMP, ICMP_ECHO, 0), Icmp(ICMP_UNREACH, 3)),
            (ANY, error, Nothing),
            (ANY, frag4(9, 8, IP_MF, &[0; 16]), Nothing),
            (ANY, syn6, Rst(1001)),
            (ANY, icmp(ICMP6, ICMP6_ECHO_REQUEST, 0), Icmp(1, 4)),
            (ANY, icmp(ICMP6, 1, 0), Nothing),
            (ANY, redirect, Nothing),
        ]
        .into_iter()
        .enumerate()
        {
            load(
                b"",
                &[block().with(|w| {
                    (w.rule_flag, w.return_ttl) = (flags, 33);
                    (w.return_icmp, w.return_icmp6) = (unreach(3), unreach6(4));
                })],
            );
            let sums = counted(PFRES_PROTCKSUM);
            let mut pd = describe(&k.kif, PF_IN, &b);
            let got = judge(&mut pd);
            let wrong = i == 5;
            let reason = if wrong { PFRES_PROTCKSUM } else { PFRES_MATCH };
            assert_eq!((got.action, got.reason), (PF_DROP, reason), "case {i}");
            assert_eq!(counted(PFRES_PROTCKSUM), sums + u64::from(wrong));
            let answers = sent();
            let errors6 = seen::take();
            if let (true, Icmp(type_, code)) = (b[0] >> 4 == 6, back) {
                // Asked for: no route leads back to the client here, and an ICMPv6 error takes
                // its source from one.
                assert_eq!(errors6, [(type_, code, 0)], "case {i}");
                assert!(answers.is_empty());
                drop(got);
                unload(b"");
                continue;
            }
            assert!(errors6.is_empty(), "case {i}");
            assert_eq!(answers.len(), usize::from(back != Nothing), "case {i}");
            if let Some(m) = answers.first() {
                let a = contents(m);
                let (v6, off) = (a[0] >> 4 == 6, if a[0] >> 4 == 6 { 40 } else { 20 });
                let is = match a[if v6 { 6 } else { 9 }] {
                    TCP => {
                        assert_eq!(a[off + 13], TH_RST | TH_ACK);
                        assert_eq!(a[off + 4..off + 8], 7000u32.to_be_bytes());
                        // `return-rst (ttl 33)`, in either family (`docs/OPENBSD_BUGS.md` 939).
                        assert_eq!(a[if v6 { 7 } else { 8 }], 33);
                        Rst(u32::from_be_bytes(a[off + 8..off + 12].try_into().unwrap()))
                    }
                    _ => Icmp(a[off], a[off + 1]),
                };
                assert_eq!(is, back, "case {i}");
                let to = if v6 { &a[24..40] } else { &a[16..20] };
                assert_eq!(to, if v6 { &A6[..] } else { &A[..4] });
            }
            drop(got);
            unload(b"");
        }
    }

    /// What a state that is not made had taken is given back, at each step that can fail: every
    /// item, the limiters' and the source nodes' counts, the tag, and the half open count
    /// (`docs/OPENBSD_BUGS.md` 930, 937).
    #[test]
    fn what_a_failed_state_took_is_given_back() {
        let k = World::new();
        let (st, src) = (one_state(3), sources(5, 9, 9));
        for lim in [&st.run.get(&*pf_lock()).pfstlim_rate_token] {
            lim.set(7);
        }
        src.run.get(&*pf_lock()).pfsrlim_rate_token.set(11);
        let mut tag = [0u8; PF_TAG_NAME_SIZE];
        tag[..4].copy_from_slice(b"mark");
        let id = pf_tagname2tag(&tag, true);
        let of = |route: u8| {
            [
                matching().nat(N, 50001).with(|w| {
                    (w.tag, w.scrub_flags) = (pf_tagname2tag(&tag, true), PFSTATE_SCRUB_TCP);
                }),
                pass().state(PF_STATE_NORMAL).with(|w| {
                    w.rule_flag = PFRULE_SRCTRACK;
                    w.statelim = limiter(3, PF_LIMITER_BLOCK);
                    w.sourcelim = limiter(5, PF_LIMITER_BLOCK);
                    pool(&mut w.route, [10, 0, 0, 254], 0);
                    (w.route.addr.type_, w.rt) = (route, PF_ROUTETO);
                }),
            ]
        };
        // Its options are what the normaliser remembers.
        let b = tcp(TH_SYN, &[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0], b"");
        let open = || PF_STATUS.states_halfopen.load(Ordering::Relaxed);
        let numbers = || {
            let w = pf_lock();
            let (a, b) = (st.run.get(&*w), src.run.get(&*w));
            [
                u64::from(a.pfstlim_inuse.get()),
                a.pfstlim_rate_ts.get(),
                u64::from(b.pfsrlim_counters.inuse.get() as u32),
                u64::from(PF_STATUS.states()),
                u64::from(PF_STATUS.src_nodes()),
                u64::from(open()),
            ]
        };
        const MEM: u16 = PFRES_MEMORY;
        // A pool and how many of its items there are to have, or a failure of another kind.
        for (what, room, reason) in [
            ("pfruleitem", 0, MEM),
            ("pfsrctr", 0, PFRES_SRCLIMIT),
            ("pfstate", 0, MEM),
            ("pfstscr", 0, MEM),
            ("pfstkey", 0, MEM),
            ("pfstkey", 1, MEM),
            ("no route", 0, PFRES_NOROUTE),
            ("pfsnitem", 0, MEM),
            ("pfslink", 0, MEM),
            ("pfsrc", 0, MEM),
            ("pfslink", 1, MEM),
            ("pfstitem", 0, PFRES_STATEINS),
            ("pfstitem", 1, PFRES_STATEINS),
            ("a state there", 0, PFRES_STATEINS),
        ] {
            let route = if what == "no route" {
                PF_ADDR_NOROUTE
            } else {
                PF_ADDR_ADDRMASK
            };
            // The same connection, which is not over, on another port of the firewall's: with the
            // same one, the translation would find none left.
            let in_the_way = (what == "a state there").then(|| {
                load(b"", &[pass().state(PF_STATE_NORMAL).nat(N, 50002)]);
                let got = judge(&mut describe(&k.kif, PF_OUT, &b));
                unload(b"");
                got.st.unwrap()
            });
            let v = load(b"", &of(route));
            let tags = pf_tag_refs(id);
            let before = (out(), numbers(), counted(reason));
            if in_the_way.is_none() && what != "no route" {
                fail_pool_after(what, room, 1);
            }
            let mut pd = describe(&k.kif, PF_OUT, &b);
            let got = judge(&mut pd);
            fail_pool(what, 0);
            assert_eq!((got.action, got.reason), (PF_DROP, reason), "{what} {room}");
            assert!(got.st.is_none());
            assert_eq!(counted(reason), before.2 + 1, "{what} {room}");
            assert_eq!(v[1].states_cur() + v[0].states_cur(), 0);
            // A source that was new waits for the purge, with no state.
            let left = PF_SOURCE_GC.iter(&*pf_lock()).count();
            let new = matches!(
                (what, room),
                ("pfslink", 1) | ("pfstitem" | "a state there", _)
            );
            assert_eq!(left, usize::from(new), "{what} {room}");
            purge();
            assert_eq!((out(), numbers()), (before.0, before.1), "{what} {room}");
            assert_eq!(pf_tag_refs(id), tags, "{what} {room}");
            drop((got, v, in_the_way));
            settle();
            unload(b"");
        }

        // And without a failure all of it is the state's.
        let v = load(b"", &of(PF_ADDR_ADDRMASK));
        let before = numbers();
        let tags = pf_tag_refs(id);
        let got = judge(&mut describe(&k.kif, PF_OUT, &b));
        assert_eq!((got.action, got.reason), (PF_PASS, PFRES_MATCH));
        let n = numbers();
        let want = [1, before[1] + 7, 1, 1, 1, before[5] + 1];
        assert_eq!((n, pf_tag_refs(id)), (want, tags + 1));
        drop((got, v));
        settle();
        unload(b"");
        testlim::gone(&mut pf_lock(), &st, &src);
        pf_tag_unref(id);
    }

    /// The first packet's header is translated in a cluster of its own, and one that cannot
    /// have it is dropped, its state kept.
    #[test]
    fn a_translated_packet_has_its_own_memory() {
        let k = World::new();
        load(b"", &[pass().state(PF_STATE_NORMAL).nat(N, 50001)]);
        for fails in [false, true] {
            let b = udp(PB);
            let mut pd = describe(&k.kif, PF_OUT, &b);
            // Another has the same cluster.
            let copy = m_copym(pd.m.as_mut().unwrap(), 0, M_COPYALL, M_DONTWAIT).unwrap();
            if fails {
                fail_pool("mcl2k", 1);
            }
            let got = judge(&mut pd);
            fail_pool("mcl2k", 0);
            assert!(got.st.is_some());
            assert_eq!(contents(&copy), b, "not written through");
            if fails {
                assert_eq!((got.action, got.reason), (PF_DROP, PFRES_MEMORY));
            } else {
                assert_eq!(got.action, PF_PASS);
                assert_eq!(contents(pd.m.as_ref().unwrap())[12..16], N);
            }
            drop(got);
            teststate::end_all();
        }
    }

    /// Whatever the rules, the skip steps change nothing: the same rule decides as when each
    /// rule is asked in its turn.
    #[test]
    fn the_skip_steps_change_no_verdict() {
        let k = World::new();
        let mut g = Rng(0x5e6_1a3);
        let other = TreeKif::new("em1");
        let mut decided = [0; 2];
        for round in 0..300 {
            let n = 1 + g.below(14);
            let v: Vec<Spec> = (0..n).map(|_| random_rule(&mut g)).collect();
            let packets: Vec<_> = (0..4).map(|_| random_packet(&mut g)).collect();
            let run = |steps: bool| {
                let loaded = load(b"", &v);
                if !steps {
                    // Each rule's steps lead to the one after it.
                    let mut w = pf_lock();
                    let ends = loaded.iter().skip(1).cloned().map(Some).chain([None]);
                    for (r, next) in loaded.iter().zip(ends) {
                        for i in 0..PF_SKIP_COUNT {
                            *r.skip[i].get_mut(&mut *w) = next.clone();
                        }
                    }
                }
                let mut said = Vec::new();
                for (b, dir, em1) in &packets {
                    let kif = if *em1 { &other } else { &k.kif };
                    let got = judge(&mut describe(kif, *dir, b));
                    said.push((got.action, got.reason, got.rule));
                }
                let asked: u64 = loaded.iter().map(|r| evaluations(r)).sum();
                drop(loaded);
                unload(b"");
                (said, asked)
            };
            let (with, without) = (run(true), run(false));
            assert_eq!(with.0, without.0, "round {round}");
            assert!(with.1 <= without.1);
            decided[usize::from(with.1 < without.1)] += 1;
        }
        assert!(decided[1] > 100, "the steps did skip");
    }

    /// A rule that asks for some of the things that have a skip step, from few values.
    fn random_rule(g: &mut Rng) -> Spec {
        let mut s = if g.below(2) == 0 { pass() } else { block() };
        if g.below(8) == 0 {
            s = matching();
        }
        if g.below(3) == 0 {
            s = s.on(if g.below(2) == 0 { b"em0" } else { b"em1" });
            s.wire.ifnot = u8::from(g.below(4) == 0);
        }
        let w = &mut s.wire;
        w.quick = u8::from(g.below(6) == 0);
        w.direction = [0, 0, PF_IN, PF_OUT][g.below(4)];
        w.proto = [0, 0, TCP, UDP][g.below(4)];
        w.af = if w.proto == 0 {
            [0, AF_INET, AF_INET6][g.below(3)]
        } else {
            0
        };
        if g.below(3) == 0 {
            from(w, [192, 168, 1, g.below(3) as u8 + 4], [24, 32][g.below(2)]);
            (w.af, w.src.neg) = (AF_INET, u8::from(g.below(4) == 0));
        }
        if g.below(3) == 0 {
            to(w, [10, 0, 0, g.below(2) as u8 + 1]);
            w.af = AF_INET;
        }
        if w.proto != 0 && g.below(2) == 0 {
            ports(&mut w.src, 40000, 40000 + g.below(2) as u16);
        }
        if w.proto != 0 && g.below(2) == 0 {
            let low = [53, 80][g.below(2)];
            ports(&mut w.dst, low, low);
        }
        s
    }

    /// A packet of one of the kinds [`random_rule`] tells apart, its way, and whether it is on
    /// `em1`.
    fn random_packet(g: &mut Rng) -> (Vec<u8>, u8, bool) {
        let mut b = match g.below(5) {
            0 => tcp(TH_SYN, &[], b""),
            1 => tcp_of(AF_INET6, TH_SYN, &[], b""),
            2 => icmp(ICMP, ICMP_ECHO, 0),
            3 => udp(53),
            _ => udp(PB),
        };
        if b[0] >> 4 == 4 {
            b[15] = g.below(3) as u8 + 4;
            b[19] = g.below(2) as u8 + 1;
            sum4(&mut b);
        }
        (b, [PF_IN, PF_OUT][g.below(2)], g.below(2) == 0)
    }
}
/* </TESTS> */

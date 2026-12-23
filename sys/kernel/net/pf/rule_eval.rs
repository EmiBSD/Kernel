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
//! - carp(4) is not configured (LZ's deviation, kept): [`pf_match_rcvif`]'s `NCARP > 0` block,
//!   for which a packet of a carp interface came in on its parent, is left out.
//! - pfsync(4)'s two calls are written behind the crate's `pfsync` feature, off until N8.5j's
//!   last run has the functions: the new state's, and whether its packet waits until the other
//!   firewall has it. Such a packet is `PF_DEFER`'s and stays in `pd.m`: pf_test, which still
//!   changes it, gives it to `pfsync_defer` as the last thing it does. The C gives it away here
//!   and goes on writing into it.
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
use hal::mem::pool::{Homed, PR_NOWAIT, PoolArc};
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::rwlock::Guarded;
use hal::sync::smr;
use sysdefs::base::endian::{htonl, ntohl, ntohs};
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
use crate::net::pf::hdr::{pf_routable, pf_rtlabel_match};
use crate::net::pf::limiter::{
    pf_source_find, pf_source_key, pf_source_rele, pf_source_used, pf_sourcelim_find,
    pf_statelim_find,
};
use crate::net::pf::pd::{PF_VPROTO_FRAGMENT, PfLoc, PfPdesc, reason_set};
use crate::net::pf::pf_if::{pfi_kif_match, pfi_match_addr};
use crate::net::pf::pf_lb::{PfSns, pf_get_transaddr, pf_set_rt_ifp, pf_translates};
use crate::net::pf::pf_norm::{pf_normalize_tcp_init, pf_normalize_tcp_stateful};
use crate::net::pf::pf_osfp::{pf_osfp_fingerprint, pf_osfp_match};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table::{pf_azero, pfr_match_addr};
#[cfg(feature = "pflog")]
use crate::net::pf::pfvar::PfAnchor;
use crate::net::pf::pfvar::{
    PF_MAIN_ANCHOR, PF_RULE_ITEM_PL, PF_SN_ITEM_PL, PF_STATUS, PFI_ALL, PfAddrHandle, PfAnchorRef,
    PfRule, PfRuleItem, PfRuleRef, PfRuleSlist, PfSnItem, PfiKif, pf_match_addr,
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
use crate::net::pf_hooks::pf_tag_packet;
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
                if pf_get_transaddr(w, &r, ctx.pd, &mut ctx.sns, &mut ctx.nr).is_err() {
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
    if pf_get_transaddr(w, r, ctx.pd, &mut ctx.sns, &mut ctx.nr).is_err() {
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
        return PF_PASS;
    }
    keep_state(w, net, ctx, r, found, st)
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
    let action = if rewrite && skw.af != sks.af {
        PF_AFRT
    } else {
        PF_PASS
    };

    // copy back packet headers if needed
    if rewrite && write_back(pd).is_none() {
        ctx.reason_set(PFRES_MEMORY);
        return PF_DROP;
    }

    // The state is wanted, but the packet waits until the partner firewall knows of it, so that
    // the replies get through that one too. It stays in `pd.m` for the caller to hand over.
    #[cfg(feature = "pfsync")]
    if pd.dir == PF_OUT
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
    match pf_set_rt_ifp(w, r, &src, skw.af, &mut ctx.sns) {
        Ok(Some(rt)) => st.set_rt(rt),
        Ok(None) => {}
        Err(_) => return ctx.refuse(PFRES_NOROUTE),
    }
    count_in_nodes(w, ctx, st)?;
    if !count_in_statelim(w, st, &ctx.limits) || !count_in_source(w, ctx.pd, st, &mut ctx.limits) {
        return ctx.refuse(PFRES_MEMORY);
    }

    #[cfg(feature = "pfsync")]
    crate::net::if_pfsync::pfsync_init_state(st, &skw, 0);

    if pf_state_insert(w, skw, sks, st).is_err() {
        return ctx.refuse(PFRES_STATEINS);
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
/* </CODE> */

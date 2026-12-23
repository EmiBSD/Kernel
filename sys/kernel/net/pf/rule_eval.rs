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
//! - A reason to drop is counted once, when it is found. The C counts it again as it hands it
//!   to its caller (`docs/OPENBSD_BUGS.md` 931).
//! - A packet with no kif matches no rule and is dropped: the C reads through the null pointer.
//!   pf_test drops such a packet before this.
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
//!   anchor and, for `anchor "a/*"`, the child evaluated; the ruleset and its own anchor follow
//!   from the frame below, and no jump target is needed. It is left empty at the end, so that
//!   it keeps no rule alive.
//! - `arsm` and `aruleset`, which the C sets and never reads, are gone.

use core::cell::Cell;
use core::sync::atomic::Ordering;

use hal::ds::owned::{OwnedEntry, OwnedList};
use hal::mem::pool::{Homed, PR_NOWAIT, PoolArc};
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::rwlock::Guarded;
use hal::sync::smr;
use sysdefs::base::types::SaFamily;
#[cfg(feature = "pflog")]
use sysdefs::net::pfvar::PF_LOG_MATCHES;
use sysdefs::net::pfvar::{
    PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_NOROUTE, PF_ADDR_RANGE, PF_ADDR_RTLABEL,
    PF_ADDR_TABLE, PF_ADDR_URPFFAILED, PF_ANCHOR_STACK_MAX, PF_IN, PF_LIMITER_BLOCK, PF_MATCH,
    PF_OSFP_ANY, PF_PRIO_ZERO, PF_SKIP_AF, PF_SKIP_DIR, PF_SKIP_DST_ADDR, PF_SKIP_DST_PORT,
    PF_SKIP_IFP, PF_SKIP_PROTO, PF_SKIP_RDOM, PF_SKIP_SRC_ADDR, PF_SKIP_SRC_PORT,
    PF_SOURCELIM_ID_NONE, PF_STATELIM_ID_NONE, PFRES_MATCH, PFRES_MAXSTATES, PFRES_MEMORY,
    PFRES_SRCLIMIT, PFRES_TRANSLATE, PFRULE_AFTO, PFRULE_FRAGMENT, PFRULE_ONCE, PFRULE_STATESLOPPY,
    PfAddr, PfAddrWrapWire, PfRuleLimiter,
};
use sysdefs::netinet::icmp6::ND_NEIGHBOR_ADVERT;
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};

use crate::assert::kpanic;
use crate::base::log::LOG_ERR;
use crate::dev::rnd::arc4random_uniform;
use crate::net::if_::if_get_smr;
#[cfg(feature = "pflog")]
use crate::net::if_pflog::pflog_packet;
use crate::net::mbuf::Mbuf;
use crate::net::pf::hdr::{pf_routable, pf_rtlabel_match};
use crate::net::pf::limiter::{pf_source_find, pf_source_key, pf_sourcelim_find, pf_statelim_find};
use crate::net::pf::pd::{PF_VPROTO_FRAGMENT, PfPdesc, reason_set};
use crate::net::pf::pf_if::{pfi_kif_match, pfi_match_addr};
use crate::net::pf::pf_lb::{PfSns, pf_get_transaddr, pf_translates};
use crate::net::pf::pf_osfp::{pf_osfp_fingerprint, pf_osfp_match};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_table::{pf_azero, pfr_match_addr};
#[cfg(feature = "pflog")]
use crate::net::pf::pfvar::PfAnchor;
use crate::net::pf::pfvar::{
    PF_MAIN_ANCHOR, PF_RULE_ITEM_PL, PfAddrHandle, PfAnchorRef, PfRule, PfRuleItem, PfRuleRef,
    PfRuleSlist, PfiKif, pf_match_addr,
};
use crate::net::pf::pfvar_priv::{
    PF_LOCK, PfLimiterCounters, PfSource, PfSourceRef, PfSourcelim, PfSourcelimRef, PfStatelim,
    PfStatelimRef, PfWrite,
};
use crate::net::pf::rule::{pf_match_addr_range, pf_match_gid, pf_match_port, pf_match_uid};
use crate::net::pf::rule_aux::{PfRuleActions, pf_match_tag, pf_rule_to_actions, pf_socket_lookup};
use crate::net::pf::src_node::{pf_add_threshold, pf_check_threshold};
use crate::proc::ProcGlue;
use crate::time::tc::{getnsecuptime, gettime};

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
}

impl PfAnchorFrame {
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
pub fn pf_match_rcvif(w: &PfWrite, nr: &NetReader<'_>, m: &Mbuf, r: &PfRule) -> bool {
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
pub fn pf_mismatchaw(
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
pub enum PfTestRv {
    /// `PF_TEST_FAIL`.
    Fail,
    /// `PF_TEST_OK`.
    Ok,
    /// `PF_TEST_QUICK`.
    Quick,
}

/// The last `pass` or `block` rule that matched.
pub struct PfFound {
    /// `*rm`.
    pub r: PfRuleRef,
    /// `*am`: the rule that calls the anchor `r` is in; none for a rule of the main ruleset.
    pub a: Option<PfRuleRef>,
    /// `*rsm`: the anchor whose ruleset `r` is in; none for the main ruleset.
    pub ruleset: Option<PfAnchorRef>,
    /// `statelim`: the limiters the state of `r` counts in.
    pub statelim: Option<PfStatelimRef>,
    /// `sourcelim`.
    pub sourcelim: Option<PfSourcelimRef>,
    /// `source`: the packet's source in `sourcelim`, if that has it already.
    pub source: Option<PfSourceRef>,
}

/// `struct pf_test_ctx`: a packet, and what its evaluation has found so far.
pub struct PfTestCtx<'p, 'k> {
    /// `pd`.
    pub pd: &'p mut PfPdesc<'k>,
    /// `reason`: the caller's own. Set and counted where the reason is found.
    pub reason: &'p mut u16,
    /// `act`: what the matching rules ask for.
    pub act: PfRuleActions,
    /// `icmptype`, `icmpcode`: of an ICMP or ICMPv6 message.
    pub icmptype: u8,
    /// `icmpcode`.
    pub icmpcode: u8,
    /// `icmp_dir`: `PF_IN` for a query, `PF_OUT` for an answer.
    pub icmp_dir: u8,
    /// `state_icmp`: the message keeps no state of its own.
    pub state_icmp: bool,
    /// `tag`: the packet's pf tag; -1 until a rule asks for it or sets one.
    pub tag: i32,
    /// `rules`: the `match` rules that matched, the first one first.
    pub rules: OwnedList<PfRuleSlist>,
    /// `nr`: the rule that translated the packet last.
    pub nr: Option<PfRuleRef>,
    /// `sns`: the source nodes its state will count in.
    pub sns: PfSns,
    /// `*rm`, `*am`, `*rsm` and the limiters; none while only the default rule stands.
    pub found: Option<PfFound>,
}

impl<'p, 'k> PfTestCtx<'p, 'k> {
    /// The evaluation of `pd` begins: nothing matched, the routing table its domain's.
    pub fn new(pd: &'p mut PfPdesc<'k>, reason: &'p mut u16) -> Self {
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
            tag: -1,
            rules: OwnedList::new(),
            nr: None,
            sns: PfSns::default(),
            found: None,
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
    unless(e.af != 0 && e.af != pd.af, Miss::Skip(PF_SKIP_AF))?;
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
    // The destination is asked about in the family the packet came with, also after a
    // `match .. af-to` gave it an address of the other, as the C (`docs/OPENBSD_BUGS.md` 935).
    let neg = e.dst.neg != 0;
    unless(
        pf_mismatchaw(
            w,
            net,
            &e.dst.addr,
            &r.dst,
            &pd.ndaddr,
            pd.af,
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
pub enum Run {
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
    /// The rule and its limiters kept, past the lock's loan, with the ruleset's own.
    fn keep(&self, cur: Option<&PfAnchorFrame>) -> PfFound {
        PfFound {
            r: handle(self.r),
            a: cur.map(|f| f.r.clone()),
            ruleset: cur.and_then(PfAnchorFrame::anchor).cloned(),
            statelim: self.statelim.map(handle),
            sourcelim: self.source.map(|(lim, _)| handle(lim)),
            source: self.source.and_then(|(_, sr)| sr).map(handle),
        }
    }
}

/// `pf_log_matches`: the packet shown to pflog once more for each `match log (matches)` rule it
/// has matched, with the rule `rm` that matches it now, in `anchor`, called by `am`. Such a
/// rule itself has been logged already.
#[cfg(feature = "pflog")]
pub fn pf_log_matches<G: ProcGlue>(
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
pub struct PfWalk {
    /// The anchor whose ruleset is evaluated; none for the main one.
    cur: Option<PfAnchorFrame>,
    /// Where the evaluation goes on in it.
    from: At,
}

impl PfWalk {
    /// `pf_anchor_stack_init`: the evaluation begins at the first rule of the main ruleset.
    pub fn new(w: &mut PfWrite) -> Self {
        debug_assert_eq!(PF_ANCHOR_STACK.get(&**w).top, 0);
        Self {
            cur: None,
            from: At::First,
        }
    }

    /// Goes on with the evaluation of the packet of `ctx` until a rule translates it or the
    /// rules are over.
    pub fn run<G: ProcGlue>(
        &mut self,
        w: &mut PfWrite,
        net: &NetHeld<'_>,
        nr: &NetReader<'_>,
        ctx: &mut PfTestCtx<'_, '_>,
    ) -> Run {
        loop {
            let from = core::mem::replace(&mut self.from, At::First);
            match level::<G>(w, net, nr, ctx, self.cur.as_ref(), from) {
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
                    let Some(PfAnchorFrame { r, child }) = done else {
                        kpanic(format_args!("pf_match_rule: an anchor without its rule"));
                    };
                    // Any rule that matched ends the evaluation within a quick anchor, when it
                    // is in that anchor itself: one in an anchor within it does not, as the C
                    // (`docs/OPENBSD_BUGS.md` 934).
                    let last = ctx.found.as_ref().and_then(|f| f.a.as_ref());
                    if r.wire.quick != 0 && last.is_some_and(|a| PoolArc::ptr_eq(a, &r)) {
                        return Run::Done(PfTestRv::Quick);
                    }
                    let all = child.as_ref().zip(r.anchor.as_ref());
                    let next = all.and_then(|(c, a)| a.children.next(&**w, c)).map(handle);
                    if next.is_none() {
                        self.from = At::After(r);
                        continue;
                    }
                    // Where one was popped there is room for one.
                    let below = self.cur.replace(PfAnchorFrame { r, child: next });
                    let _ = PF_ANCHOR_STACK.get_mut(&mut **w).push(below);
                }
            }
        }
    }

    /// The evaluation is over: nothing of it is kept.
    pub fn end(self, w: &mut PfWrite) {
        while PF_ANCHOR_STACK.get_mut(&mut **w).pop().is_some() {}
    }
}

/// Evaluates the ruleset of `cur`, the main one without, `from` where it was left, up to its
/// end or to a rule that something else must be done for first.
fn level<G: ProcGlue>(
    w: &PfWrite,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    ctx: &mut PfTestCtx<'_, '_>,
    cur: Option<&PfAnchorFrame>,
    from: At,
) -> Step {
    let anchor = match cur {
        Some(f) => f.anchor(),
        None => PF_MAIN_ANCHOR.get(),
    };
    let (Some(anchor), Some(kif)) = (anchor, ctx.pd.kif) else {
        // No anchor: pf is not attached, and there are no rules. No kif: see the deviations.
        return Step::Done(if ctx.pd.kif.is_some() {
            PfTestRv::Ok
        } else {
            PfTestRv::Fail
        });
    };
    let rules = anchor.ruleset.rules.get(&**w);
    let queue = &anchor.ruleset.queues[usize::from(rules.active.ptr.get())];
    let mut hit: Option<Hit<'_>> = None;

    let mut next = match &from {
        At::First => queue.first(&**w),
        At::After(r) => queue.next(&**w, r),
        At::Translated(r) => {
            if matched::<G>(net, ctx, cur, r) {
                return Step::Done(PfTestRv::Quick);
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
            break Step::Enter(PfAnchorFrame {
                r: handle(r),
                child,
            });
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
        ctx.found = Some(hit.keep(cur));
    }
    step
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
pub fn pf_match_rule<G: ProcGlue>(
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
/* </CODE> */

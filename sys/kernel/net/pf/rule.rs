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
/* </LICENSES> */

/* <CODE> */
//! pf's rules, the parts one rule or two need (`pf.c`, `pf_ioctl.c`, N8.5e): the operands'
//! comparison and the skip steps computed from it, the operators a rule's ports, users and
//! groups match with, the default rule with its timeouts, a rule's TCP flags as pf's debug
//! lines print them, a table operand's setup and copy-out, and the release of a rule.
//!
//! A rule leaves in two steps. Off its queue ([`pf_rm_rule`] with the queue) it matches no
//! packet more; what it took is given back when its last state and its last source node are
//! gone too, by that same call or by whoever took the last of them, with no queue
//! (`pf_free_state`, `pf_remove_src_node`). What it took is every count it holds elsewhere:
//! its tags, its route labels, its tables, its dynamic addresses, its interfaces and its call
//! of an anchor. The memory goes with the last handle, later or then. Nothing but
//! [`pf_rm_rule`] gives those counts back, so a rule that is dropped without it keeps them for
//! ever, and each rule is released once: a state and a source node of a rule are counted in
//! it, so a count that comes back to zero has nobody left to do it again.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - The default rule is an item of the `pfrule` pool, made once and never given back; the
//!   C's is a global. `vmstat -m` counts one rule in use more.
//! - The interface a pool gives back is the one the rule named, which `pf_kif_setup` counted.
//!   The C gives back whichever the pool has then, the picked table entry's or a source node's
//!   once an address was chosen: that one loses a count of kind `rules` it was never given,
//!   the rule's own keeps one for ever, and both show in DIOCIGETIFACES
//!   (`docs/OPENBSD_BUGS.md` 650, fixed by the user's decision 63).
//! - `pf_rm_rule` gives back the route labels of a rule's pools too, which `pf_addr_setup`
//!   counts as its operands'; the C gives back the operands' two alone
//!   (`docs/OPENBSD_BUGS.md` 835).
//! - `pf_calc_skip_steps` counts a handle per skip step it writes (the slot keeps the rule it
//!   names, `pfvar.rs`), one per rule and field, when a ruleset is loaded; the C stores
//!   pointers. The walk reads them with no count.
//!
//! ## Redesign
//! - The default rule's timeouts, which `DIOCSETTIMEOUT` and a commit change while packets
//!   read them, are words of their own ([`PF_DEFAULT_TIMEOUT`]); a rule's configuration is
//!   immutable once shared. [`pf_rule_timeout`] reads the one or the other, as every reader
//!   of the C's `r->timeout[i]` whose `r` may be `&pf_default_rule` does.
//! - `pf_addr_wrap_neq` takes an operand's wire image with the object it names
//!   ([`PfAddrHandle`]), the C's union `p`.
//! - `pf_calc_skip_steps` walks the queue under one part of `PF_LOCK`'s witness and writes
//!   the steps under the other (`split`): the C's one pass, each field's head moving up to
//!   the rule that differs.
//! - `pf_print_flags` is a `Display` type ([`PfTcpFlags`]).
//! - `pf_rm_rule` ends counts and frees nothing: the handles stay in the rule, whose drop
//!   gives them back. "On its queue" is the link's own word ([`PinEntry::is_linked`]), the
//!   C's `tqe_prev` set to NULL by hand; the default rule, which the C keeps by a `tqe_prev`
//!   it sets at boot, is asked for by name.
//! - `pf_tbladdr_setup` answers the operand's handle, which the rule is then made with; the C
//!   writes it over the name it was asked by. `pf_tbladdr_remove` and `pf_rtlabel_remove`
//!   leave the operand as it is, where the C clears its pointer: the rule is never read again.
//!
//! [`PinEntry::is_linked`]: hal::ds::pinlist::PinEntry::is_linked

use core::fmt;
use core::sync::atomic::Ordering;

use hal::ds::pinlist::PinList;
use hal::mem::pool::{PR_WAITOK, PoolArc};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Divisible, WitnessPart};
use sysdefs::base::endian::{ntohl, ntohs};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Gid, SaFamily, Uid};
use sysdefs::net::pfvar::{
    PF_ADDR_ADDRMASK, PF_ADDR_DYNIFTL, PF_ADDR_NONE, PF_ADDR_NOROUTE, PF_ADDR_RANGE,
    PF_ADDR_RTLABEL, PF_ADDR_TABLE, PF_ADDR_URPFFAILED, PF_OP_EQ, PF_OP_GE, PF_OP_GT, PF_OP_IRG,
    PF_OP_LE, PF_OP_LT, PF_OP_NE, PF_OP_RRG, PF_OP_XRG, PF_PASS, PF_SKIP_AF, PF_SKIP_COUNT,
    PF_SKIP_DIR, PF_SKIP_DST_ADDR, PF_SKIP_DST_PORT, PF_SKIP_IFP, PF_SKIP_PROTO, PF_SKIP_RDOM,
    PF_SKIP_SRC_ADDR, PF_SKIP_SRC_PORT, PFI_KIF_REF_RULE, PFSTATE_ADAPT_END, PFSTATE_ADAPT_START,
    PFTM_ADAPTIVE_END, PFTM_ADAPTIVE_START, PFTM_FRAG, PFTM_FRAG_VAL, PFTM_ICMP_ERROR_REPLY,
    PFTM_ICMP_ERROR_REPLY_VAL, PFTM_ICMP_FIRST_PACKET, PFTM_ICMP_FIRST_PACKET_VAL, PFTM_INTERVAL,
    PFTM_INTERVAL_VAL, PFTM_MAX, PFTM_OTHER_FIRST_PACKET, PFTM_OTHER_FIRST_PACKET_VAL,
    PFTM_OTHER_MULTIPLE, PFTM_OTHER_MULTIPLE_VAL, PFTM_OTHER_SINGLE, PFTM_OTHER_SINGLE_VAL,
    PFTM_SRC_NODE, PFTM_SRC_NODE_VAL, PFTM_TCP_CLOSED, PFTM_TCP_CLOSED_VAL, PFTM_TCP_CLOSING,
    PFTM_TCP_CLOSING_VAL, PFTM_TCP_ESTABLISHED, PFTM_TCP_ESTABLISHED_VAL, PFTM_TCP_FIN_WAIT,
    PFTM_TCP_FIN_WAIT_VAL, PFTM_TCP_FIRST_PACKET, PFTM_TCP_FIRST_PACKET_VAL, PFTM_TCP_OPENING,
    PFTM_TCP_OPENING_VAL, PFTM_TS_DIFF, PFTM_TS_DIFF_VAL, PFTM_UDP_FIRST_PACKET,
    PFTM_UDP_FIRST_PACKET_VAL, PFTM_UDP_MULTIPLE, PFTM_UDP_MULTIPLE_VAL, PFTM_UDP_SINGLE,
    PFTM_UDP_SINGLE_VAL, PfAddr, PfAddrWrapWire, PfRuleAddrWire, PfRuleWire,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::tcp::{TH_ACK, TH_CWR, TH_ECE, TH_FIN, TH_PUSH, TH_RST, TH_SYN, TH_URG};

use crate::assert::kpanic;
use crate::base::log::LOG_ERR;
use crate::net::if_var::AtomicCell;
use crate::net::pf::pd::pf_aneq;
use crate::net::pf::pf_if::{pfi_dynaddr_remove, pfi_kif_unref};
use crate::net::pf::pf_ruleset::pf_remove_anchor;
use crate::net::pf::pf_table::pfr_ktable_select_active;
use crate::net::pf::pf_table_ioctl::{pfr_attach_table, pfr_detach_table};
use crate::net::pf::pfvar::{
    PF_RULE_PL, PfAddrHandle, PfAnchorRef, PfPool, PfRule, PfRuleEntries, PfRuleHandles, PfRuleRef,
    PfrKtableRef, pf_rule_unlink,
};
use crate::net::pf::pfvar_priv::PfWrite;
use crate::net::pf::tag::pf_tag_unref;
use crate::net::route::rtlabel_unref;

/// `pf_default_rule`: the rule of a packet no rule matches, and of a state that has none of
/// its own; made once by [`pf_default_rule_init`].
pub static PF_DEFAULT_RULE: OnceStatic<PfRuleRef> = OnceStatic::new();

/// `pf_default_rule.timeout[PFTM_MAX]`: the timeouts of `set timeout`, written under
/// `PF_LOCK` ([`pf_default_timeout_set`]), read with none.
pub static PF_DEFAULT_TIMEOUT: [AtomicCell<u32>; PFTM_MAX] =
    [const { AtomicCell::new() }; PFTM_MAX];

/// `pf_default_rule.timeout[i] = secs`, under `PF_LOCK`.
pub fn pf_default_timeout_set(_pf: &PfWrite, i: usize, secs: u32) {
    PF_DEFAULT_TIMEOUT[i].set(secs);
}

/// `r->timeout[i]`, `r` perhaps the default rule (whose timeouts are
/// [`PF_DEFAULT_TIMEOUT`]).
pub fn pf_rule_timeout(r: &PfRule, i: usize) -> u32 {
    if PF_DEFAULT_RULE
        .get()
        .is_some_and(|d| core::ptr::eq(&raw const **d, r))
    {
        PF_DEFAULT_TIMEOUT[i].get()
    } else {
        r.wire.timeout[i]
    }
}

/// `pfattach`'s fill of the default rule (`pf_ioctl.c:256-292`): it passes, it is no rule's
/// number, and its timeouts are the system's. A second call sets the timeouts again.
pub fn pf_default_rule_init(pf: &mut PfWrite) -> Result<(), Errno> {
    if !PF_DEFAULT_RULE.is_set() {
        let mut w = PfRuleWire::zeroed();
        w.action = PF_PASS;
        w.nr = u32::MAX;
        w.rtableid = -1;
        w.src.addr.type_ = PF_ADDR_ADDRMASK;
        w.dst.addr.type_ = PF_ADDR_ADDRMASK;
        w.rdr.addr.type_ = PF_ADDR_NONE;
        w.nat.addr.type_ = PF_ADDR_NONE;
        w.route.addr.type_ = PF_ADDR_NONE;
        let none = || PfPool::new(PfAddrHandle::None, None, 0);
        let h = PfRuleHandles {
            src: PfAddrHandle::None,
            dst: PfAddrHandle::None,
            nat: none(),
            rdr: none(),
            route: none(),
            kif: None,
            rcv_kif: None,
            anchor: None,
            overload_tbl: None,
        };
        let r = PF_RULE_PL
            .get_homed(PR_WAITOK, || PfRule::new(w, h))
            .ok_or(Errno::ENOMEM)?;
        // Another call set it meanwhile: this rule goes back.
        drop(PF_DEFAULT_RULE.set(r));
    }
    for (i, v) in [
        (PFTM_TCP_FIRST_PACKET, PFTM_TCP_FIRST_PACKET_VAL),
        (PFTM_TCP_OPENING, PFTM_TCP_OPENING_VAL),
        (PFTM_TCP_ESTABLISHED, PFTM_TCP_ESTABLISHED_VAL),
        (PFTM_TCP_CLOSING, PFTM_TCP_CLOSING_VAL),
        (PFTM_TCP_FIN_WAIT, PFTM_TCP_FIN_WAIT_VAL),
        (PFTM_TCP_CLOSED, PFTM_TCP_CLOSED_VAL),
        (PFTM_UDP_FIRST_PACKET, PFTM_UDP_FIRST_PACKET_VAL),
        (PFTM_UDP_SINGLE, PFTM_UDP_SINGLE_VAL),
        (PFTM_UDP_MULTIPLE, PFTM_UDP_MULTIPLE_VAL),
        (PFTM_ICMP_FIRST_PACKET, PFTM_ICMP_FIRST_PACKET_VAL),
        (PFTM_ICMP_ERROR_REPLY, PFTM_ICMP_ERROR_REPLY_VAL),
        (PFTM_OTHER_FIRST_PACKET, PFTM_OTHER_FIRST_PACKET_VAL),
        (PFTM_OTHER_SINGLE, PFTM_OTHER_SINGLE_VAL),
        (PFTM_OTHER_MULTIPLE, PFTM_OTHER_MULTIPLE_VAL),
        (PFTM_FRAG, PFTM_FRAG_VAL),
        (PFTM_INTERVAL, PFTM_INTERVAL_VAL),
        (PFTM_SRC_NODE, PFTM_SRC_NODE_VAL),
        (PFTM_TS_DIFF, PFTM_TS_DIFF_VAL),
        (PFTM_ADAPTIVE_START, PFSTATE_ADAPT_START),
        (PFTM_ADAPTIVE_END, PFSTATE_ADAPT_END),
    ] {
        pf_default_timeout_set(pf, i, v);
    }
    Ok(())
}

/// `pf_print_flags`: a TCP header's flags as pf's debug lines print them, a space first;
/// nothing for none.
pub struct PfTcpFlags(pub u8);

impl fmt::Display for PfTcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 != 0 {
            f.write_str(" ")?;
        }
        for (flag, name) in [
            (TH_FIN, "F"),
            (TH_SYN, "S"),
            (TH_RST, "R"),
            (TH_PUSH, "P"),
            (TH_ACK, "A"),
            (TH_URG, "U"),
            (TH_ECE, "E"),
            (TH_CWR, "W"),
        ] {
            if self.0 & flag != 0 {
                f.write_str(name)?;
            }
        }
        Ok(())
    }
}

/// Whether two handles name different objects, or only one names any.
fn handle_neq<T: Send + Sync>(a: Option<&PoolArc<T>>, b: Option<&PoolArc<T>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => !PoolArc::ptr_eq(a, b),
        (None, None) => false,
        _ => true,
    }
}

/// `pf_addr_wrap_neq`: whether two address operands, each with the object it names, match
/// different addresses.
pub fn pf_addr_wrap_neq(
    aw1: &PfAddrWrapWire,
    p1: &PfAddrHandle,
    aw2: &PfAddrWrapWire,
    p2: &PfAddrHandle,
) -> bool {
    if aw1.type_ != aw2.type_ {
        return true;
    }
    match aw1.type_ {
        PF_ADDR_ADDRMASK | PF_ADDR_RANGE => {
            pf_aneq(&aw1.v.addr(), &aw2.v.addr(), AF_INET6)
                || pf_aneq(&aw1.v.mask(), &aw2.v.mask(), AF_INET6)
        }
        PF_ADDR_DYNIFTL => {
            fn kt(p: &PfAddrHandle) -> Option<&PfrKtableRef> {
                match p {
                    PfAddrHandle::Dyn(d) => Some(&d.pfid_kt),
                    _ => None,
                }
            }
            handle_neq(kt(p1), kt(p2))
        }
        PF_ADDR_NONE | PF_ADDR_NOROUTE | PF_ADDR_URPFFAILED => false,
        PF_ADDR_TABLE => {
            fn tbl(p: &PfAddrHandle) -> Option<&PfrKtableRef> {
                match p {
                    PfAddrHandle::Tbl(t) => Some(t),
                    _ => None,
                }
            }
            handle_neq(tbl(p1), tbl(p2))
        }
        PF_ADDR_RTLABEL => aw1.v.rtlabel() != aw2.v.rtlabel(),
        t => {
            hal::prf::log(LOG_ERR, format_args!("invalid address type: {t}\n"));
            true
        }
    }
}

/// Whether two rules' ports operands differ.
fn ports_neq(a: &PfRuleAddrWire, b: &PfRuleAddrWire) -> bool {
    (a.port, a.port_op) != (b.port, b.port_op)
}

/// Which of the skip steps' fields differ between two rules (the C's nine tests).
fn skip_fields(cur: &PfRule, prev: &PfRule) -> [bool; PF_SKIP_COUNT] {
    let (c, p) = (&cur.wire, &prev.wire);
    let mut d = [false; PF_SKIP_COUNT];
    d[PF_SKIP_IFP] = handle_neq(cur.kif.as_ref(), prev.kif.as_ref()) || c.ifnot != p.ifnot;
    d[PF_SKIP_DIR] = c.direction != p.direction;
    d[PF_SKIP_RDOM] = c.onrdomain != p.onrdomain || c.ifnot != p.ifnot;
    d[PF_SKIP_AF] = c.af != p.af;
    d[PF_SKIP_PROTO] = c.proto != p.proto;
    d[PF_SKIP_SRC_ADDR] =
        c.src.neg != p.src.neg || pf_addr_wrap_neq(&c.src.addr, &cur.src, &p.src.addr, &prev.src);
    d[PF_SKIP_DST_ADDR] =
        c.dst.neg != p.dst.neg || pf_addr_wrap_neq(&c.dst.addr, &cur.dst, &p.dst.addr, &prev.dst);
    d[PF_SKIP_SRC_PORT] = ports_neq(&c.src, &p.src);
    d[PF_SKIP_DST_PORT] = ports_neq(&c.dst, &p.dst);
    d
}

/// `PF_SET_SKIP_STEPS(i)`: every rule from `head` up to `cur` skips to `cur` on field `i`;
/// `cur` is the new head.
fn set_skip_steps<'a>(
    rules: &'a PinList<PfRuleEntries>,
    walk: &'a WitnessPart<'_>,
    steps: &mut WitnessPart<'_>,
    i: usize,
    head: &mut Option<&'a PfRule>,
    cur: Option<&'a PfRule>,
) {
    while let Some(h) = *head
        && !cur.is_some_and(|c| core::ptr::eq(c, h))
    {
        // Every rule of a queue is an item of `PF_RULE_PL`, which is recorded. One that were
        // not has no handle, and none would mean the end: the rules after it never matched.
        let step = cur.map(|c| match PoolArc::from_ref(c) {
            Some(c) => c,
            None => kpanic(format_args!("pf_calc_skip_steps: a rule not in its pool")),
        });
        *h.skip[i].get_mut(steps) = step;
        *head = rules.next(walk, h);
    }
}

/// `pf_calc_skip_steps`: each rule's skip steps, the next rule of `rules` whose field of
/// that kind differs from its own (none: the end), so that a packet a field refused goes
/// straight there.
pub fn pf_calc_skip_steps(pf: &mut PfWrite, rules: &PinList<PfRuleEntries>) {
    let [walk, mut steps] = pf.split::<2>();
    let mut cur = rules.first(&walk);
    let mut head = [cur; PF_SKIP_COUNT];
    let mut prev = cur;
    while let (Some(c), Some(p)) = (cur, prev) {
        for (i, differs) in skip_fields(c, p).into_iter().enumerate() {
            if differs {
                set_skip_steps(rules, &walk, &mut steps, i, &mut head[i], cur);
            }
        }
        prev = cur;
        cur = rules.next(&walk, c);
    }
    for (i, h) in head.iter_mut().enumerate() {
        set_skip_steps(rules, &walk, &mut steps, i, h, None);
    }
}

/// `pf_match_addr_range`: whether `b <= a <= e` in host order; true for a family pf does not
/// know, as the C's.
pub fn pf_match_addr_range(b: &PfAddr, e: &PfAddr, a: &PfAddr, af: SaFamily) -> bool {
    let words = |x: &PfAddr| -> [u32; 4] { core::array::from_fn(|i| ntohl(x.addr32(i))) };
    let (b, e, a) = (words(b), words(e), words(a));
    match af {
        AF_INET => b[0] <= a[0] && a[0] <= e[0],
        AF_INET6 => b <= a && a <= e,
        _ => true,
    }
}

/// `pf_match`: whether `p` satisfies `op` over `a1` and `a2` (`PF_OP_*`); an unknown operator
/// matches nothing.
pub fn pf_match(op: u8, a1: u32, a2: u32, p: u32) -> bool {
    match op {
        PF_OP_IRG => p > a1 && p < a2,
        PF_OP_XRG => p < a1 || p > a2,
        PF_OP_RRG => p >= a1 && p <= a2,
        PF_OP_EQ => p == a1,
        PF_OP_NE => p != a1,
        PF_OP_LT => p < a1,
        PF_OP_LE => p <= a1,
        PF_OP_GT => p > a1,
        PF_OP_GE => p >= a1,
        _ => false,
    }
}

/// `pf_match_port`: [`pf_match`] of ports in network order.
pub fn pf_match_port(op: u8, a1: u16, a2: u16, p: u16) -> bool {
    pf_match(
        op,
        u32::from(ntohs(a1)),
        u32::from(ntohs(a2)),
        u32::from(ntohs(p)),
    )
}

/// `pf_match_uid`: [`pf_match`] of a user; an unknown one (-1) only equals or differs.
pub fn pf_match_uid(op: u8, a1: Uid, a2: Uid, u: Uid) -> bool {
    (u != Uid::MAX || op == PF_OP_EQ || op == PF_OP_NE) && pf_match(op, a1, a2, u)
}

/// `pf_match_gid`: [`pf_match`] of a group; an unknown one (-1) only equals or differs.
pub fn pf_match_gid(op: u8, a1: Gid, a2: Gid, g: Gid) -> bool {
    (g != Gid::MAX || op == PF_OP_EQ || op == PF_OP_NE) && pf_match(op, a1, a2, g)
}

/// `pf_tbladdr_setup`: what the operand `aw` of a rule of the ruleset `rs` names, a table
/// attached to it, made when there is none (`wait`: `PR_WAITOK` or `PR_NOWAIT`); no object
/// for an operand of another kind. `None` when there is no memory.
#[must_use = "a table is attached: a rule takes it, or `pf_tbladdr_remove` ends it"]
pub fn pf_tbladdr_setup(
    w: &mut PfWrite,
    rs: &PfAnchorRef,
    aw: &PfAddrWrapWire,
    wait: i32,
) -> Option<PfAddrHandle> {
    if aw.type_ != PF_ADDR_TABLE {
        return Some(PfAddrHandle::None);
    }
    pfr_attach_table(w, rs, aw.v.tblname(), wait).map(PfAddrHandle::Tbl)
}

/// `pf_tbladdr_remove`: detaches the table the operand `h` names, if it names one. Once for
/// each [`pf_tbladdr_setup`].
pub fn pf_tbladdr_remove(w: &mut PfWrite, h: &PfAddrHandle) {
    if let PfAddrHandle::Tbl(kt) = h {
        pfr_detach_table(w, kt);
    }
}

/// `pf_tbladdr_copyout`: the addresses of the table the operand `h` names, counted into its
/// image `aw` (`p.tblcnt`); -1 for a table that is not active, nor its root.
pub fn pf_tbladdr_copyout(h: &PfAddrHandle, aw: &mut PfAddrWrapWire) {
    if let PfAddrHandle::Tbl(kt) = h {
        let n = pfr_ktable_select_active(kt).map(|kt| kt.pfrkt_cnt.load(Ordering::Relaxed));
        aw.set_cnt(n.unwrap_or(-1));
    }
}

/// `pf_rtlabel_remove`: gives back the route label the operand `aw` names, if it names one.
pub fn pf_rtlabel_remove(aw: &PfAddrWrapWire) {
    if aw.type_ == PF_ADDR_RTLABEL {
        // An id: `rtlabel_name2id`'s, 16 bits.
        rtlabel_unref(aw.v.rtlabel() as u16);
    }
}

/// Detaches the tables of `rule`: its five operands' and the one its overloaded sources go to.
fn detach_tables(w: &mut PfWrite, rule: &PfRule) {
    let pools = [&rule.rdr, &rule.nat, &rule.route].map(|p| &p.addr);
    for h in [&rule.src, &rule.dst].into_iter().chain(pools) {
        pf_tbladdr_remove(w, h);
    }
    if let Some(kt) = &rule.overload_tbl {
        pfr_detach_table(w, kt);
    }
}

/// Whether neither a state nor a source node counts itself in `rule`.
fn is_unused(w: &PfWrite, rule: &PfRule) -> bool {
    rule.states_cur() == 0 && rule.run.get(&**w).src_nodes.get() == 0
}

/// `pf_rm_rule`: takes `rule` off `q`, when it is on one, and gives back what it took once
/// nothing else needs the rule: no state, no source node, no queue. The one who took the last
/// state or node calls it with no queue, and so does `DIOCADDRULE` for the rule it made and
/// did not link. The default rule is never given back. The rule's memory goes with its last
/// handle.
pub fn pf_rm_rule(w: &mut PfWrite, q: Option<&PinList<PfRuleEntries>>, rule: &PfRuleRef) {
    if let Some(q) = q {
        if is_unused(w, rule) {
            // Before the rule leaves its ruleset: a table that goes takes the ruleset's anchor
            // off the trees when it was the last thing there.
            detach_tables(w, rule);
        }
        // Never the last handle: `rule` is one.
        drop(pf_rule_unlink(w, q, rule));
        rule.nr.set(u32::MAX);
    }

    let is_default = PF_DEFAULT_RULE
        .get()
        .is_some_and(|d| PoolArc::ptr_eq(d, rule));
    if !is_unused(w, rule) || rule.entries.is_linked() || is_default {
        return;
    }
    pf_tag_unref(rule.wire.tag);
    pf_tag_unref(rule.wire.match_tag);
    let r = &rule.wire;
    for p in [&r.nat, &r.rdr, &r.route] {
        pf_rtlabel_remove(&p.addr);
    }
    pf_rtlabel_remove(&r.src.addr);
    pf_rtlabel_remove(&r.dst.addr);
    let pools = [&rule.rdr, &rule.nat, &rule.route];
    for h in [&rule.src, &rule.dst]
        .into_iter()
        .chain(pools.map(|p| &p.addr))
    {
        pfi_dynaddr_remove(w, h);
    }
    if q.is_none() {
        detach_tables(w, rule);
    }
    for kif in [&rule.rcv_kif, &rule.kif]
        .into_iter()
        .chain(pools.map(|p| &p.kif))
        .flatten()
    {
        pfi_kif_unref(w, kif, PFI_KIF_REF_RULE);
    }
    for pool in pools {
        // The last pick, which has no count.
        drop(pool.run.get(&**w).kif.take());
    }
    if let Some(anchor) = &rule.anchor {
        pf_remove_anchor(w, anchor);
    }
}

/// A rule that holds one of everything a rule can hold, for the tests of its release.
#[cfg(test)]
pub(crate) mod testrule {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::mem::pool::{PR_WAITOK, PoolArc};
    use sysdefs::net::pfvar::{
        PF_ADDR_DYNIFTL, PF_ADDR_RTLABEL, PF_ADDR_TABLE, PF_RESERVED_ANCHOR, PF_TAG_NAME_SIZE,
        PFI_KIF_REF_RULE, PFR_REFCNT_RULE, PfAddrWrapWire, PfRuleWire,
    };
    use sysdefs::net::socket::AF_INET;

    use super::pf_tbladdr_setup;
    use crate::net::pf::pf_if::{pfi_kif_get, pfi_kif_ref};
    use crate::net::pf::pf_ruleset::{pf_anchor_setup, pf_find_or_create_ruleset};
    use crate::net::pf::pf_table_ioctl::{pfr_attach_table, testtable};
    use crate::net::pf::pfvar::{
        PFI_ADDR_PL, PfAddrHandle, PfAnchorRef, PfPool, PfRuleRef, PfiDynaddr, PfiDynaddrRef,
        PfiKifRef, PfrKtableRef,
    };
    use crate::net::pf::pfvar_priv::{PfWrite, testpf};
    use crate::net::pf::tag::{pf_tag_test_setup, pf_tag2tagname, pf_tagname2tag};
    use crate::net::route::{rtlabel_id2name, rtlabel_name2id, rtlabel_test_reset};

    /// The tags' turn, pf's and the memory's (the route labels', and a sent segment's).
    pub(crate) struct Setup(#[allow(dead_code)] [MutexGuard<'static, ()>; 3]);

    /// The tables' fixture, with no tag and no route label.
    pub(crate) fn setup() -> Setup {
        setup_under(pf_tag_test_setup())
    }

    /// [`setup`] for a test that takes other locks between the tags' turn, the first of all,
    /// and pf's.
    pub(crate) fn setup_under(tags: MutexGuard<'static, ()>) -> Setup {
        let guards = [tags, testtable::setup(), crate::net::mbuf::tests::setup()];
        rtlabel_test_reset();
        Setup(guards)
    }

    /// What a [`full`] rule counts itself in.
    pub(crate) struct Held {
        tags: [u16; 2],
        labels: [u16; 2],
        tables: Vec<PfrKtableRef>,
        dynaddrs: Vec<PfiDynaddrRef>,
        kifs: Vec<PfiKifRef>,
        anchor: PfAnchorRef,
    }

    impl Held {
        /// How many of the counts are there, and how many there were at first.
        pub(crate) fn count(&self, w: &PfWrite) -> (usize, usize) {
            let mut name = [0; PF_TAG_NAME_SIZE];
            let tags = self.tags.map(|t| {
                name = [0; PF_TAG_NAME_SIZE];
                pf_tag2tagname(t, &mut name);
                name[0] != 0
            });
            let labels = self.labels.iter().filter(|&&l| l != 0);
            let labels: Vec<_> = labels
                .map(|&l| rtlabel_id2name(l, &mut [0; 32]).is_some())
                .collect();
            let refs = |t: &PfrKtableRef| t.run.get(&**w).pfrkt_refcnt[PFR_REFCNT_RULE].get();
            let tables = self.tables.iter().map(|t| refs(t) != 0);
            let dynaddrs = self.dynaddrs.iter().map(|d| {
                let (list, table) = (d.entry.is_linked(), refs(&d.pfid_kt) != 0);
                assert_eq!(list, table);
                list
            });
            let kifs = self.kifs.iter().map(|k| {
                let n = k.run.get(&**w).pfik_rules.get();
                assert!(n == 0 || n == 1, "{n} rules");
                n == 1
            });
            let anchor = self.anchor.run.get(&**w).refcnt.get() == 1;
            let held: Vec<bool> = tags
                .into_iter()
                .chain(labels)
                .chain(tables)
                .chain(dynaddrs)
                .chain(kifs)
                .chain([anchor])
                .collect();
            (held.iter().filter(|&&h| h).count(), held.len())
        }

        /// Whether all of the counts are there.
        pub(crate) fn all(&self, w: &PfWrite) -> bool {
            let (n, of) = self.count(w);
            n == of
        }

        /// Whether all of them went back.
        pub(crate) fn none(&self, w: &PfWrite) -> bool {
            self.count(w).0 == 0
        }
    }

    /// A rule of the ruleset `rs`, on no queue. With `names` its operands are route labels and
    /// its pools' addresses dynamic, else its operands dynamic and its pools' addresses
    /// tables. It has two tags, five interfaces, an overload table and a call of an anchor.
    pub(crate) fn full(w: &mut PfWrite, rs: &PfAnchorRef, names: bool) -> (PfRuleRef, Held) {
        let kif = |w: &mut PfWrite, name: &[u8]| {
            let k = pfi_kif_get(w, name).unwrap();
            pfi_kif_ref(w, &k, PFI_KIF_REF_RULE);
            k
        };
        let aw = |type_: u8, name: &[u8]| {
            let mut aw = PfAddrWrapWire {
                type_,
                ..PfAddrWrapWire::default()
            };
            aw.v.tblname_mut()[..name.len()].copy_from_slice(name);
            aw
        };
        let mut held = Held {
            tags: [b"t1", b"t2"].map(|n: &[u8; 2]| {
                let mut name = [0; PF_TAG_NAME_SIZE];
                name[..2].copy_from_slice(n);
                pf_tagname2tag(&name, true)
            }),
            labels: [0; 2],
            tables: Vec::new(),
            dynaddrs: Vec::new(),
            kifs: Vec::new(),
            anchor: pf_anchor_setup(w, rs, b"/called").unwrap().anchor.unwrap(),
        };
        let mut dynaddr = |w: &mut PfWrite, n: u8| {
            // Never a table of the rule's own ruleset (`pfi_dynaddr_setup`).
            let own = pf_find_or_create_ruleset(w, PF_RESERVED_ANCHOR).unwrap();
            let kt = pfr_attach_table(w, &own, &[b'd', n], PR_WAITOK).unwrap();
            let k = kif(w, &[b'd', b'y', b'n', n]);
            let d = PFI_ADDR_PL.get_homed(PR_WAITOK, || PfiDynaddr::new(kt, k, 32, AF_INET, 0));
            let d = d.unwrap();
            PoolArc::park(&d);
            d.pfid_kif.pfik_dynaddrs.insert_tail(&mut **w, d.as_pin());
            held.kifs.push(d.pfid_kif.clone());
            held.dynaddrs.push(d.clone());
            PfAddrHandle::Dyn(d)
        };
        let mut wire = PfRuleWire::zeroed();
        [wire.tag, wire.match_tag] = held.tags;
        let (src, dst, pools);
        if names {
            held.labels = [b"in", b"on"].map(|n: &[u8; 2]| rtlabel_name2id(n));
            for (addr, l) in [&mut wire.src.addr, &mut wire.dst.addr]
                .into_iter()
                .zip(held.labels)
            {
                addr.type_ = PF_ADDR_RTLABEL;
                addr.v.set_rtlabel(u32::from(l));
            }
            (src, dst) = (PfAddrHandle::None, PfAddrHandle::None);
            for p in [&mut wire.rdr, &mut wire.nat, &mut wire.route] {
                p.addr = aw(PF_ADDR_DYNIFTL, b"dyn");
            }
            pools = [b'0', b'1', b'2'].map(|n| dynaddr(w, n));
        } else {
            wire.src.addr = aw(PF_ADDR_DYNIFTL, b"dyn");
            wire.dst.addr = aw(PF_ADDR_DYNIFTL, b"dyn");
            (src, dst) = (dynaddr(w, b'0'), dynaddr(w, b'1'));
            for (p, n) in [&mut wire.rdr, &mut wire.nat, &mut wire.route]
                .into_iter()
                .zip([b"r", b"n", b"o"])
            {
                p.addr = aw(PF_ADDR_TABLE, n);
            }
            pools = [&wire.rdr, &wire.nat, &wire.route].map(|p| {
                let h = pf_tbladdr_setup(w, rs, &p.addr, PR_WAITOK).unwrap();
                let PfAddrHandle::Tbl(kt) = &h else {
                    panic!("no table");
                };
                held.tables.push(kt.clone());
                h
            });
        }
        let overload = pfr_attach_table(w, rs, b"over", PR_WAITOK).unwrap();
        held.tables.push(overload.clone());
        let kifs = [b"k0", b"k1", b"k2", b"k3", b"k4"].map(|n| kif(w, n));
        held.kifs.extend(kifs.iter().cloned());
        let anchor = held.anchor.clone();
        let r = testpf::rule_of(wire, |h| {
            let [rdr, nat, route] = pools;
            let [own, rcv, k2, k3, k4] = kifs;
            (h.src, h.dst) = (src, dst);
            h.rdr = PfPool::new(rdr, Some(k2), 0);
            h.nat = PfPool::new(nat, Some(k3), 0);
            h.route = PfPool::new(route, Some(k4), 0);
            (h.kif, h.rcv_kif) = (Some(own), Some(rcv));
            h.anchor = Some(anchor);
            h.overload_tbl = Some(overload);
        });
        assert!(held.all(w));
        (r, held)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use sysdefs::net::pfvar::{PF_ADDR_NONE, PF_OP_NONE, PFR_TFLAG_ACTIVE, PfrTable};

    use super::*;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_if::{pfi_kif_get, pfi_kif_ref};
    use crate::net::pf::pf_ruleset::{
        pf_anchor_setup, pf_find_anchor, pf_find_or_create_ruleset, pf_main_ruleset,
        pf_remove_if_empty_ruleset,
    };
    use crate::net::pf::pfvar::{
        PFI_ADDR_PL, PFR_KTABLE_PL, PfiDynaddr, PfrKtable, PfrKtableRef, pf_rule_link,
    };
    use crate::net::pf::pfvar_priv::{pf_lock, testpf};

    #[test]
    fn the_operators_match_as_the_c_s() {
        // op, and what it answers for p of 4 to 9 over (5, 8).
        for (op, want) in [
            (PF_OP_NONE, [false; 6]),
            (PF_OP_IRG, [false, false, true, true, false, false]),
            (PF_OP_EQ, [false, true, false, false, false, false]),
            (PF_OP_NE, [true, false, true, true, true, true]),
            (PF_OP_LT, [true, false, false, false, false, false]),
            (PF_OP_LE, [true, true, false, false, false, false]),
            (PF_OP_GT, [false, false, true, true, true, true]),
            (PF_OP_GE, [false, true, true, true, true, true]),
            (PF_OP_XRG, [true, false, false, false, false, true]),
            (PF_OP_RRG, [false, true, true, true, true, false]),
            (10, [false; 6]),
        ] {
            for (p, want) in (4u16..).zip(want) {
                assert_eq!(pf_match(op, 5, 8, u32::from(p)), want, "op {op}, {p}");
                let n = |v: u16| v.to_be();
                assert_eq!(
                    pf_match_port(op, n(5), n(8), n(p)),
                    want,
                    "port op {op}, {p}"
                );
                assert_eq!(pf_match_uid(op, 5, 8, u32::from(p)), want);
                assert_eq!(pf_match_gid(op, 5, 8, u32::from(p)), want);
            }
            // Nobody's socket: only equality tells.
            let eq = op == PF_OP_NE;
            assert_eq!(pf_match_uid(op, 5, 8, u32::MAX), eq);
            assert_eq!(pf_match_gid(op, 5, 8, u32::MAX), eq);
        }
        assert!(pf_match_uid(PF_OP_EQ, u32::MAX, 0, u32::MAX));
        assert!(pf_match_gid(PF_OP_EQ, u32::MAX, 0, u32::MAX));
    }

    /// The ranges compare whole addresses in host order, word by word.
    #[test]
    fn an_address_is_in_a_range_by_its_value() {
        let v6 = |hi: u64, lo: u64| {
            let mut a = PfAddr::default();
            a.addr8[..8].copy_from_slice(&hi.to_be_bytes());
            a.addr8[8..].copy_from_slice(&lo.to_be_bytes());
            a
        };
        let (b, e) = (v6(1, 5), v6(2, 3));
        for (a, want) in [
            (v6(1, 4), false),
            (v6(1, 5), true),
            (v6(1, u64::MAX), true),
            (v6(2, 0), true),
            (v6(2, 3), true),
            (v6(2, 4), false),
            (v6(0, u64::MAX), false),
            (v6(3, 0), false),
        ] {
            assert_eq!(pf_match_addr_range(&b, &e, &a, AF_INET6), want, "{a:?}");
            assert!(pf_match_addr_range(&b, &e, &a, 7));
        }
        // IPv4 is the first word alone.
        let v4 = |w: u32| v6(u64::from(w) << 32, 99);
        let (b, e) = (v4(0x0a00_00ff), v4(0x0a00_0100));
        for (w, want) in [
            (0x0a00_00fe, false),
            (0x0a00_00ff, true),
            (0x0a00_0100, true),
            (0x0a00_0101, false),
        ] {
            assert_eq!(pf_match_addr_range(&b, &e, &v4(w), AF_INET), want);
        }
    }

    #[test]
    fn the_flags_print_in_the_c_s_order() {
        assert_eq!(std::format!("{}", PfTcpFlags(0)), "");
        assert_eq!(std::format!("{}", PfTcpFlags(0x12)), " SA");
        assert_eq!(std::format!("{}", PfTcpFlags(0xff)), " FSRPAUEW");
    }

    fn table(n: u8) -> PfrKtableRef {
        let mut t = PfrTable::zeroed();
        t.pfrt_name[0] = n;
        PFR_KTABLE_PL
            .get_homed(PR_WAITOK, || PfrKtable::new(&t))
            .unwrap()
    }

    #[test]
    fn operands_differ_by_type_value_and_object() {
        let _t = testpf::setup();
        let wrap = |t: u8, b: u8| {
            let mut w = PfAddrWrapWire {
                type_: t,
                ..PfAddrWrapWire::default()
            };
            w.v.bytes[3] = b;
            w
        };
        let none = PfAddrHandle::None;
        let neq = |a: &PfAddrWrapWire, b: &PfAddrWrapWire| pf_addr_wrap_neq(a, &none, b, &none);
        for t in [PF_ADDR_ADDRMASK, PF_ADDR_RANGE, PF_ADDR_RTLABEL] {
            assert!(!neq(&wrap(t, 1), &wrap(t, 1)));
            assert!(neq(&wrap(t, 1), &wrap(t, 2)));
        }
        // The mask, and the last word of an address: IPv6's whole width whatever the family.
        for i in [15, 16, 31] {
            let mut b = wrap(PF_ADDR_ADDRMASK, 1);
            b.v.bytes[i] = 9;
            assert!(neq(&wrap(PF_ADDR_ADDRMASK, 1), &b), "byte {i}");
        }
        for t in [PF_ADDR_NONE, PF_ADDR_NOROUTE, PF_ADDR_URPFFAILED] {
            assert!(!neq(&wrap(t, 1), &wrap(t, 2)));
            assert!(neq(&wrap(t, 1), &wrap(PF_ADDR_ADDRMASK, 1)));
        }
        assert!(neq(&wrap(99, 1), &wrap(99, 1)), "an invalid type");

        // A table and a dynamic address by the table they name.
        let (a, b) = (table(b'a'), table(b'b'));
        let (tw, dw) = (wrap(PF_ADDR_TABLE, 0), wrap(PF_ADDR_DYNIFTL, 0));
        let tbl = |t: &PfrKtableRef| PfAddrHandle::Tbl(t.clone());
        assert!(!pf_addr_wrap_neq(&tw, &tbl(&a), &tw, &tbl(&a)));
        assert!(pf_addr_wrap_neq(&tw, &tbl(&a), &tw, &tbl(&b)));
        let kif = testpf::kif("em0");
        let dynaddr = |t: &PfrKtableRef| {
            PfAddrHandle::Dyn(
                PFI_ADDR_PL
                    .get_homed(PR_WAITOK, || {
                        PfiDynaddr::new(t.clone(), kif.clone(), 32, AF_INET, 0)
                    })
                    .unwrap(),
            )
        };
        assert!(!pf_addr_wrap_neq(&dw, &dynaddr(&a), &dw, &dynaddr(&a)));
        assert!(pf_addr_wrap_neq(&dw, &dynaddr(&a), &dw, &dynaddr(&b)));
    }

    /// Seeded rule lists against the definition: a rule's step on a field is the first rule
    /// after it whose field differs from its own, or the end.
    #[test]
    fn the_skip_steps_are_the_next_rule_that_differs() {
        let _t = testpf::setup();
        let kifs = [testpf::kif("em0"), testpf::kif("em1")];
        let mut r = Rng(9);
        for n in [0usize, 1, 2, 3, 17, 40] {
            let q = PinList::<PfRuleEntries>::new();
            let mut pf = pf_lock();
            let rules: Vec<PfRuleRef> = (0..n)
                .map(|_| {
                    let mut w = PfRuleWire::zeroed();
                    let mut b = || (r.next() % 8 == 0) as u8;
                    w.ifnot = b();
                    w.direction = b();
                    w.onrdomain = i32::from(b());
                    w.af = b();
                    w.proto = b();
                    w.src.neg = b();
                    w.src.addr.v.bytes[0] = b();
                    w.dst.neg = b();
                    w.dst.addr.v.bytes[31] = b();
                    w.src.port = [u16::from(b()), u16::from(b())];
                    w.dst.port_op = b();
                    let k = usize::from(b() + b());
                    testpf::rule_of(w, |h| h.kif = kifs.get(k).cloned())
                })
                .collect();
            for x in &rules {
                pf_rule_link(&mut pf, &q, x);
            }
            // Twice: the second computation replaces the first's handles with the same.
            for _ in 0..2 {
                pf_calc_skip_steps(&mut pf, &q);
                for (i, a) in rules.iter().enumerate() {
                    for f in 0..PF_SKIP_COUNT {
                        let want = rules[i + 1..].iter().find(|b| skip_fields(b, a)[f]);
                        let got = a.skip[f].get(&*pf).as_ref();
                        assert!(!handle_neq(got, want), "rule {i} of {n}, field {f}");
                    }
                }
            }
            for x in &rules {
                assert!(pf_rule_unlink(&mut pf, &q, x).is_none());
            }
            assert!(
                rules.iter().all(|x| PoolArc::count(x) == 1),
                "the steps' handles gone"
            );
        }
    }

    #[test]
    fn the_default_rule_passes_with_the_system_s_timeouts() {
        let _t = testpf::setup();
        let mut pf = pf_lock();
        pf_default_rule_init(&mut pf).unwrap();
        let d = PF_DEFAULT_RULE.get().unwrap();
        assert_eq!(
            (d.wire.action, d.nr.get(), d.wire.rtableid),
            (0, u32::MAX, -1)
        );
        assert_eq!(d.wire.nat.addr.type_, PF_ADDR_NONE);
        let want = [
            120, 30, 86400, 900, 45, 90, 60, 30, 60, 20, 10, 60, 30, 60, 60, 10, 60000, 120_000, 0,
            30,
        ];
        for (i, v) in want.into_iter().enumerate() {
            assert_eq!(pf_rule_timeout(d, i), v, "timeout {i}");
        }
        // `set timeout` reaches the default rule and no other.
        pf_default_timeout_set(&pf, PFTM_TCP_CLOSED, 7);
        let mut w = PfRuleWire::zeroed();
        w.timeout[PFTM_TCP_CLOSED] = 11;
        let r = testpf::rule_of(w, |_| {});
        assert_eq!(pf_rule_timeout(d, PFTM_TCP_CLOSED), 7);
        assert_eq!(pf_rule_timeout(&r, PFTM_TCP_CLOSED), 11);
        // Again: the same rule, the system's timeouts back.
        pf_default_rule_init(&mut pf).unwrap();
        assert!(core::ptr::eq(&**d, &**PF_DEFAULT_RULE.get().unwrap()));
        assert_eq!(pf_rule_timeout(d, PFTM_TCP_CLOSED), PFTM_TCP_CLOSED_VAL);
    }

    /// Off its queue with no state and no source node, a rule gives everything back at once;
    /// its memory waits for the last handle.
    #[test]
    fn an_unused_rule_gives_back_all_it_took() {
        let _t = testrule::setup();
        for names in [false, true] {
            let nout = PF_RULE_PL.nout();
            let mut pf = pf_lock();
            let w = &mut pf;
            let main = pf_main_ruleset().unwrap();
            let q = PinList::<PfRuleEntries>::new();
            let (r, held) = testrule::full(w, main, names);
            pf_rule_link(w, &q, &r);
            pf_rm_rule(w, Some(&q), &r);
            assert!(held.none(w), "{names}: {:?}", held.count(w));
            assert!(q.is_empty(&**w));
            assert_eq!((r.nr.get(), PF_RULE_PL.nout()), (u32::MAX, nout + 1));
            assert_eq!(PoolArc::count(&r), 1);
            drop(r);
            assert_eq!(PF_RULE_PL.nout(), nout);

            // One that `DIOCADDRULE` made and could not link.
            let (r, held) = testrule::full(w, main, names);
            pf_rm_rule(w, None, &r);
            assert!(held.none(w), "{names}: {:?}", held.count(w));
        }
    }

    /// A state or a source node keeps all of it, on the queue and off it; a rule on its queue
    /// is not released by the last of them.
    #[test]
    fn a_rule_in_use_keeps_what_it_took() {
        let _t = testrule::setup();
        let mut pf = pf_lock();
        let w = &mut pf;
        let main = pf_main_ruleset().unwrap();
        let q = PinList::<PfRuleEntries>::new();
        for by_state in [true, false] {
            let (r, held) = testrule::full(w, main, by_state);
            pf_rule_link(w, &q, &r);
            // As `pf_free_state` and `pf_remove_src_node` call it, the rule on its queue.
            pf_rm_rule(w, None, &r);
            assert!(held.all(w));
            assert!(r.entries.is_linked());

            let nodes = |n: u32| r.run.get(&**w).src_nodes.set(n);
            if by_state {
                r.states_inc(w);
            } else {
                nodes(1);
            }
            pf_rm_rule(w, Some(&q), &r);
            assert!(held.all(w), "tables too");
            assert!(!r.entries.is_linked());
            pf_rm_rule(w, None, &r);
            assert!(held.all(w));

            if by_state {
                r.states_dec(w);
            } else {
                r.run.get(&**w).src_nodes.set(0);
            }
            pf_rm_rule(w, None, &r);
            assert!(held.none(w), "{:?}", held.count(w));
        }
    }

    /// The tables leave before the rule does: the last table of an anchor's ruleset does not
    /// take the anchor away under the rule that is still there.
    #[test]
    fn a_ruleset_outlives_its_last_rule_s_tables() {
        let _t = testrule::setup();
        let mut pf = pf_lock();
        let w = &mut pf;
        let rs = pf_find_or_create_ruleset(w, b"own").unwrap();
        let (r, held) = testrule::full(w, &rs, false);
        let q = &rs.ruleset.queues[0];
        pf_rule_link(w, q, &r);
        assert!(rs.ruleset.rules.get(&**w).tables.get() > 0);
        pf_rm_rule(w, Some(q), &r);
        assert!(held.none(w));
        assert_eq!(rs.ruleset.rules.get(&**w).tables.get(), 0);
        assert!(pf_find_anchor(w, b"own").is_some());
        pf_remove_if_empty_ruleset(w, rs);
        assert!(pf_find_anchor(w, b"own").is_none());
        assert!(pf_find_anchor(w, b"called").is_none(), "the call ended");
    }

    /// A rule's call of an anchor under its own ruleset ends with the rule, and the ruleset
    /// goes with that anchor when nothing else was in it. Who took the rule off holds it still,
    /// and finds nothing left to take away.
    #[test]
    fn the_end_of_a_call_may_take_the_rule_s_own_ruleset() {
        let _t = testrule::setup();
        let mut pf = pf_lock();
        let w = &mut pf;
        let rs = pf_find_or_create_ruleset(w, b"own").unwrap();
        let call = pf_anchor_setup(w, &rs, b"called").unwrap().anchor;
        let r = testpf::rule_of(PfRuleWire::zeroed(), |h| h.anchor = call);
        let q = &rs.ruleset.queues[0];
        pf_rule_link(w, q, &r);
        assert!(pf_find_anchor(w, b"own/called").is_some());

        pf_rm_rule(w, Some(q), &r);
        assert!(pf_find_anchor(w, b"own/called").is_none());
        assert!(pf_find_anchor(w, b"own").is_none());
        // `DIOCCHANGERULE` goes on with the ruleset.
        assert!(q.is_empty(&**w));
        pf_remove_if_empty_ruleset(w, rs.clone());
        assert_eq!(PoolArc::count(&rs), 1);
    }

    /// Its pools' picks are no counts of the rule: each of its own interfaces gets back the one
    /// it was given and leaves, and the ones picked keep theirs, another rule's here.
    #[test]
    fn a_rule_gives_back_its_own_interfaces_whatever_its_pools_picked() {
        let _t = testrule::setup();
        let mut pf = pf_lock();
        let w = &mut pf;
        let main = pf_main_ruleset().unwrap();
        let q = PinList::<PfRuleEntries>::new();
        let other = pfi_kif_get(w, b"em9").unwrap();
        pfi_kif_ref(w, &other, PFI_KIF_REF_RULE);
        let (r, held) = testrule::full(w, main, false);
        pf_rule_link(w, &q, &r);
        for pool in [&r.rdr, &r.nat, &r.route] {
            drop(pool.run.get(&**w).kif.replace(Some(other.clone())));
        }
        assert!(held.all(w), "the picks counted nothing");

        pf_rm_rule(w, Some(&q), &r);
        assert!(held.none(w), "{:?}", held.count(w));
        assert_eq!(other.run.get(&**w).pfik_rules.get(), 1);
        assert!(other.pfik_tree.is_linked());
        // The tree's and this one.
        assert_eq!(PoolArc::count(&other), 2);
        pfi_kif_unref(w, &other, PFI_KIF_REF_RULE);
        assert!(!other.pfik_tree.is_linked());
    }

    #[test]
    fn the_default_rule_is_never_released() {
        let _t = testrule::setup();
        let mut pf = pf_lock();
        pf_default_rule_init(&mut pf).unwrap();
        let d = PF_DEFAULT_RULE.get().unwrap();
        let kif = testpf::kif("em7");
        pfi_kif_ref(&mut pf, &kif, PFI_KIF_REF_RULE);
        d.nat.run.get(&*pf).kif.set(Some(kif.clone()));
        pf_rm_rule(&mut pf, None, d);
        assert_eq!(kif.run.get(&*pf).pfik_rules.get(), 1);
        assert!(d.nat.run.get(&*pf).kif.take().is_some());
    }

    /// A table operand carries how many addresses its table has: the active one's, or its
    /// root's, or -1 with neither.
    #[test]
    fn a_table_operand_is_copied_out_as_a_count() {
        let _t = testrule::setup();
        let mut pf = pf_lock();
        let w = &mut pf;
        let main = pf_main_ruleset().unwrap();
        let mut aw = PfAddrWrapWire::default();
        // No table: no object, and its word is left.
        let none = pf_tbladdr_setup(w, main, &aw, PR_WAITOK).unwrap();
        assert!(matches!(none, PfAddrHandle::None));
        aw.p = 77 << 32;
        pf_tbladdr_copyout(&none, &mut aw);
        assert_eq!(aw.p, 77 << 32);
        pf_tbladdr_remove(w, &none);

        aw.type_ = PF_ADDR_TABLE;
        aw.v.tblname_mut()[..3].copy_from_slice(b"hot");
        let h = pf_tbladdr_setup(w, main, &aw, PR_WAITOK).unwrap();
        let PfAddrHandle::Tbl(kt) = &h else {
            panic!("no table");
        };
        // Referenced by a rule and defined by nobody.
        pf_tbladdr_copyout(&h, &mut aw);
        assert_eq!(aw.cnt(), -1);
        kt.pfrkt_cnt.store(5, Ordering::Relaxed);
        let flags = kt.pfrkt_flags.get();
        kt.pfrkt_flags.set(flags | PFR_TFLAG_ACTIVE);
        pf_tbladdr_copyout(&h, &mut aw);
        assert_eq!(aw.cnt(), 5);
        kt.pfrkt_flags.set(flags);
        kt.pfrkt_cnt.store(0, Ordering::Relaxed);
        pf_tbladdr_remove(w, &h);
    }
}
/* </TESTS> */

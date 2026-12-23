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
//! The packet's way through pf (`pf.c`, N8.5g2): the verdict on a packet that comes in, goes out
//! or is forwarded ([`pf_test`]), by its state or by the rules, what both do to it, and what it
//! counts ([`pf_counters_inc`]).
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
//! - A packet that leaves in the other family (`PF_AFRT`), is diverted by `divert-packet` or is
//!   held back for pfsync(4) counts as passed on its interface, and the last two on their rule and
//!   their state too ([`pf_counters_inc`]; 869, 945).
//! - The packets of a state count on a rule's table by the address that the rule matched there, and
//!   not by the translated one alone (`count_tables`; 866).
//! - A packet that `divert-to` or `divert-reply` names a socket for, and that has no memory for the
//!   tag that says so, is dropped with `PFRES_MEMORY`. The C lets it go on undiverted, to where its
//!   addresses say (`pf.c:8653-8665`; 867).
//! - A segment whose MSS is lowered, or a packet that is scrubbed, whose storage is shared and
//!   cannot be copied is dropped with `PFRES_MEMORY` (`pf_norm.rs`, `## Deviations`); the C writes
//!   on the shared storage.
//! - A neighbor advertisement has its solicitation's state here (882), and is not sent where the
//!   state's `rt` says ([`is_advert`]); its other options apply to it.
//! - Kept as the C's (docs/OPENBSD_BUGS.md, 955; open, for the user): the check of the cookies
//!   comes before the lookup of the state, with no exception for the SYN that pf itself sends to a
//!   daemon of this host, which comes in by `lo0`. Under `set syncookies always`, or a rule with
//!   `synproxy state`, such a connection opens and carries nothing unless pf.conf(5) says `set skip
//!   on lo`.
//! - A packet that is held back for pfsync(4) (`ifconfig pfsync0 defer`) is put in its rule's
//!   queue, and goes to divert(4) and not to pfsync when a `divert-packet` rule says so (923); a
//!   `dup-to` copies it, once, before it waits (924). Six packets that the C holds back are not,
//!   and pfsync tells of their states at once: the one that `route-to` sends on from the interface
//!   it came in by, which pfsync would send by the routing table instead (953); one to be forwarded
//!   that no IPsec brought where `net.inet.ip.forwarding` is 2, which pfsync would send in clear,
//!   past the check that refuses it (954); one on enc(4), whose SA is found already and which
//!   pfsync would send by a new look at the policies, in clear when `nat-to` left it no flow (961);
//!   one of a link-local address, which pfsync would look a route up for without its interface
//!   (993); one to be forwarded that is longer than the interface takes and may not be cut (of
//!   IPv4, with `IP_DF`), or that pf joined from IPv6 fragments, which pfsync would drop without a
//!   word to the sender or cut to another length (994); and one of this host's own while IPsec has
//!   flows, which pfsync would send by them although its socket bypasses them (995). Kept as the
//!   C's: a forwarded packet's route and policy are looked up again by the addresses that `nat-to`
//!   gave it (995); and one longer than its route takes, but not than its interface, waits, so an
//!   IPv4 one with `IP_DF` has no answer (994).
//! - The C's `NCARP` arm waits for carp(4), which is not configured.
//!
//! ## Redesign
//! - `pf_test` is the C's by its steps, each a function that has what it needs and no more: what
//!   the state table or the rules say ([`judge`]), what the packet takes from it ([`apply`],
//!   [`link`], [`mark`]), pflog(4) and the counters, and where the packet goes. The verdict
//!   travels in a [`Judged`], which owns the packet's state, so that no way out of the function
//!   can forget the count it holds (861).
//! - The C locks PF and remembers that it did (`have_pf_lock`) until the packet's MSS is written;
//!   the rules and the cookie take it for themselves here, and what they answer with is counted
//!   handles, not words that the net lock keeps.
//! - The packet comes and goes by value: what comes back is the caller's, what does not is gone.
//! - A rule's table is found by its handle, which it has exactly when its operand is a table.

use core::sync::atomic::Ordering;

use hal::mem::pool::{PoolArc, ThinArc};
use hal::sync::netlock::{NetHeld, NetReader};
use hal::sync::once::OnceStatic;
use sysdefs::base::endian::{htons, ntohl};
use sysdefs::base::types::{Gid, SaFamily, Uid};
use sysdefs::net::if_::IFT_ENC;
use sysdefs::net::pfvar::{
    PF_AFRT, PF_DEFER, PF_DIVERT, PF_DIVERT_PACKET, PF_DIVERT_REPLY, PF_DIVERT_TO, PF_DROP,
    PF_DUPTO, PF_FWD, PF_IN, PF_LOG_ALL, PF_LOG_FORCE, PF_MATCH, PF_OUT, PF_PASS, PF_PEER_SRC,
    PF_SK_STACK, PF_SK_WIRE, PF_SYNPROXY_DROP, PF_TCPS_PROXY_DST, PFI_IFLAG_SKIP, PFRES_FRAG,
    PFRES_IPOPTIONS, PFRES_MEMORY, PFRES_NORM, PFSTATE_ALLOWOPTS, PFSTATE_SETPRIO, PfAddr,
    PfRuleAddrWire,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::ND_NEIGHBOR_ADVERT;
use sysdefs::netinet::in_::{
    IN_CLASSA_NSHIFT, IN_LOOPBACKNET, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP,
};
use sysdefs::netinet::ip::{IP_DF, IPTOS_LOWDELAY};
use sysdefs::netinet::tcp::{TH_ACK, TH_RST, TH_SYN};
use sysdefs::netinet::tcp_fsm::TCPS_FIN_WAIT_2;
use sysdefs::netinet6::in6::{in6_is_addr_linklocal, in6_is_addr_loopback};
use sysdefs::netinet6::ip6_var::Ip6statCounters;

use crate::assert::kassert;
use crate::base::log::{LOG_ERR, LOG_NOTICE};
use crate::net::if_pflog::pflog_packet;
use crate::net::if_pfsync::{pfsync_defer, pfsync_tell, pfsync_update_state};
use crate::net::if_var::{AtomicCell, Ifnet};
use crate::net::mbuf::{
    M_FLOWID, MbufBox, PACKET_TAG_IPSEC_IN_DONE, PACKET_TAG_PF_REASSEMBLED, PF_TAG_DIVERTED,
    PF_TAG_DIVERTED_PACKET, PF_TAG_GENERATED, PF_TAG_PROCESSED, PF_TAG_REFRAGMENTED,
    PF_TAG_REROUTE, PF_TAG_TRANSLATE_LOCALHOST,
};
use crate::net::mbuf2::m_tag_find;
use crate::net::pf::divert::{PfDivert, pf_set_divert, pf_tag_packet};
use crate::net::pf::hdr::pf_setup_pdesc;
use crate::net::pf::link::{PfInp, pf_mbuf_link_state_key, pf_state_key_link_inpcb};
use crate::net::pf::pd::{PF_VPROTO_FRAGMENT, PfLoc, PfPdesc, PfPdescLookup, reason_set};
use crate::net::pf::pf_norm::{
    ip_of, pf_normalize_ip, pf_normalize_ip6, pf_normalize_mss, pf_normalize_tcp, pf_refragment6,
    pf_scrub,
};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pf_syncookies::{
    pf_syncookie_recreate_syn, pf_syncookie_send, pf_syncookie_validate, pf_synflood_check,
};
use crate::net::pf::pf_table::pfr_update_stats;
use crate::net::pf::pfvar::{PF_STATUS, PfAddrHandle, PfAnchor, PfRule};
use crate::net::pf::pfvar_priv::{PfState, PfStateRef, pf_lock, pf_state_read};
use crate::net::pf::route::{pf_route, pf_route6};
use crate::net::pf::rule::PF_DEFAULT_RULE;
use crate::net::pf::rule_eval::{PfTestOut, pf_test_rule};
use crate::net::pf::state::{PfIfName, PfStateKeyCmp, pf_set_protostate};
use crate::net::pf::track::{forward, pf_find_state, pf_test_state};
use crate::net::pf::track_icmp::pf_test_state_icmp;
use crate::net::pf::translate::pf_translate_af;
use crate::netinet::in_pcb::Inpcb;
use crate::netinet::ip_divert::divert_packet;
use crate::netinet::ip_input::{IP_DIRECTEDBCAST, ip_forward, ip_forwarding};
use crate::netinet::ip_ipsp::IPSEC_IN_USE;
use crate::netinet::ip_output::ip_output;
use crate::netinet::ip_var::{
    IP_ALLOWBROADCAST, IP_FORWARDING, IP_FORWARDING_IPSEC, IP_REDIRECT, IpstatCounters, ipstat_inc,
};
use crate::netinet6::ip6_divert::divert6_packet;
use crate::netinet6::ip6_forward::ip6_forward;
use crate::netinet6::ip6_output::ip6_output;
use crate::netinet6::ip6_var::{
    IP6_FORWARDING, IPV6_FORWARDING, IPV6_FORWARDING_IPSEC, IPV6_REDIRECT, ip6stat_inc,
};
use crate::proc::{NO_PID, ProcGlue};

/// One packet of `len` bytes more. Without a lock, as in the C: two at once may count as one.
#[inline]
fn count(packets: &AtomicCell<u64>, bytes: &AtomicCell<u64>, len: u64) {
    packets.set(packets.get().wrapping_add(1));
    bytes.set(bytes.get().wrapping_add(len));
}

/// The packet counted on the tables that the operands of `r` name.
///
/// That of a state by the source, or the destination, of the state's first packet: as it came to
/// the rules and, if the table has not that one as the rule asked, as they translated it. The rule
/// saw one of the two: the second when a `match` rule before it translates, else the first. The
/// C takes one alone (docs/OPENBSD_BUGS.md, 866).
fn count_tables(pd: &PfPdesc<'_>, st: Option<&PfState>, r: &PfRule) {
    let count = |h: &PfAddrHandle, op: &PfRuleAddrWire, own: PfLoc, which: usize| {
        let PfAddrHandle::Tbl(kt) = h else {
            return;
        };
        let (out, len, not) = (pd.dir == PF_OUT, pd.tot_len, op.neg != 0);
        let add = |addrs: &[_]| pfr_update_stats(kt, addrs, out, len, r.wire.action, not);
        let Some(st) = st else {
            return add(&[(&pd.ld_addr(own), pd.af)]);
        };
        let went_out = st.conf.direction == PF_OUT;
        let (came, went) = if went_out {
            (PF_SK_STACK, PF_SK_WIRE)
        } else {
            (PF_SK_WIRE, PF_SK_STACK)
        };
        let (Some(came), Some(went)) = (st.key[came].get(), st.key[went].get()) else {
            return;
        };
        let i = which ^ usize::from(went_out);
        // The far key of an af-to state has its ends the other way round (`pf_state_key_setup`).
        let j = i ^ usize::from(came.af != went.af);
        let both = [(&came.addr[i], came.af), (&went.addr[j], went.af)];
        add(if PoolArc::ptr_eq(came, went) {
            &both[..1]
        } else {
            &both
        });
    };
    count(&r.src, &r.wire.src, pd.src, 0);
    count(&r.dst, &r.wire.dst, pd.dst, 1);
}

/// `pf_counters_inc`: the packet that `pd` describes, on which the verdict is `action`, counted on
/// its interface; and, when it passes or a rule blocks it, on the rule `r`, the anchor's rule `a`,
/// and its state with the state's source nodes and `match` rules, and on the tables of those rules.
pub(crate) fn pf_counters_inc(
    action: u8,
    pd: &PfPdesc<'_>,
    st: Option<&PfState>,
    r: &PfRule,
    a: Option<&PfRule>,
) {
    let len = pd.tot_len;
    let way = usize::from(pd.dir == PF_OUT);
    // Also translated to the other family, diverted, or held back for pfsync(4): the C counts
    // these as blocked on the interface, and the last two on no rule (docs/OPENBSD_BUGS.md, 869,
    // 945).
    let passes = matches!(action, PF_PASS | PF_AFRT | PF_DIVERT | PF_DEFER);
    if let Some(kif) = pd.kif {
        let v6 = usize::from(pd.af == AF_INET6);
        let refused = usize::from(!passes);
        count(
            &kif.pfik_packets[v6][way][refused],
            &kif.pfik_bytes[v6][way][refused],
            len,
        );
    }
    if !passes && r.wire.action != PF_DROP {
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

/// What the state table or the rules say about a packet.
struct Judged {
    /// The verdict.
    action: u8,
    /// The packet's state, found or made. One may be here whatever the verdict.
    st: Option<PfStateRef>,
    /// The packet goes by its state, so its rule is the state's.
    by_state: bool,
    /// What the rules found, when they were asked.
    out: PfTestOut,
    /// A TCP segment without data, for the queue of the urgent ones.
    pqid: bool,
}

impl Judged {
    /// The packet refused, by no rule.
    fn refused() -> Self {
        Self {
            action: PF_DROP,
            st: None,
            by_state: false,
            out: PfTestOut::default(),
            pqid: false,
        }
    }

    /// The rule that the packet goes by, `default` when none decided, the rule of the anchor it is
    /// in and that anchor.
    fn rule<'r>(
        &'r self,
        default: &'r PfRule,
    ) -> (&'r PfRule, Option<&'r PfRule>, Option<&'r PfAnchor>) {
        match &self.st {
            Some(st) if self.by_state => (&st.rule, st.anchor.as_deref(), None),
            _ => (
                self.out.r.as_deref().unwrap_or(default),
                self.out.a.as_deref(),
                self.out.ruleset.as_deref(),
            ),
        }
    }
}

/// The packet is logged whatever its rule says: pf itself refused it.
fn force_log(pd: &mut PfPdesc<'_>) {
    pd.pflog |= PF_LOG_FORCE;
}

/// The verdict of the rules on a packet with no state.
fn by_rules<G: ProcGlue>(
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    pd: &mut PfPdesc<'_>,
    reason: &mut u16,
) -> Judged {
    let (action, mut out) = pf_test_rule::<G>(&mut pf_lock(), net, nr, pd, reason);
    Judged {
        action,
        st: out.st.take(),
        out,
        ..Judged::refused()
    }
}

/// The verdict `action` on a packet of the state `st`; that of the rules when it has none.
fn by_state<G: ProcGlue>(
    action: u8,
    st: Option<PfStateRef>,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    pd: &mut PfPdesc<'_>,
    reason: &mut u16,
) -> Judged {
    let Some(st) = st else {
        return by_rules::<G>(net, nr, pd, reason);
    };
    let by_state = matches!(action, PF_PASS | PF_AFRT);
    if by_state {
        pfsync_update_state(&st);
        pd.pflog |= st.conf.log;
    }
    Judged {
        action,
        st: Some(st),
        by_state,
        ..Judged::refused()
    }
}

/// The state of the packet `pd`, of key `key`.
fn find<I: PfInp>(pd: &PfPdesc<'_>, key: &PfStateKeyCmp) -> Option<PfStateRef> {
    pf_find_state::<I>(&pf_state_read(), pd.m.as_ref()?, pd, key)
}

/// The packet `pd` normalized, and judged by its state or by the rules. `Err` with the verdict of
/// [`pf_test`] when that is all: the packet waits in reassembly for the rest of its datagram, or
/// the connection that its cookie opened is gone already.
fn judge<G: ProcGlue, I: PfInp>(
    pd: &mut PfPdesc<'_>,
    fwdir: u8,
    ifp: &'static Ifnet,
    net: &NetHeld<'_>,
    nr: &NetReader<'_>,
    reason: &mut u16,
) -> Result<Judged, u8> {
    let af = pd.af;
    // packet normalization and reassembly
    let mut action = if af == AF_INET {
        pf_normalize_ip(pd, reason)
    } else {
        pf_normalize_ip6(pd, reason)
    };
    if pd.m.is_none() {
        return Err(PF_PASS);
    }
    // if packet has been reassembled, update packet description
    if action == PF_PASS
        && PF_STATUS.reass.get() != 0
        && pd.virtual_proto == PF_VPROTO_FRAGMENT
        && let Some(m) = pd.m.take()
    {
        (action, *pd) = pf_setup_pdesc(af, pd.dir, pd.kif, m, reason);
    }
    let Some(m) = pd.m.as_ref().filter(|_| action == PF_PASS) else {
        force_log(pd);
        return Ok(Judged::refused());
    };
    let flags = &m.m_pkthdr().pf.flags;
    flags.set(flags.get() | PF_TAG_PROCESSED);

    // Avoid pcb-lookups from the forwarding path.  They should never match and would cause MP
    // locking problems.
    if fwdir == PF_FWD {
        pd.lookup = PfPdescLookup {
            done: -1,
            uid: Uid::MAX,
            gid: Gid::MAX,
            pid: NO_PID,
        };
    }

    if pd.virtual_proto == PF_VPROTO_FRAGMENT {
        // A fragment that normalization leaves as it is.
        let j = by_rules::<G>(net, nr, pd, reason);
        if j.action != PF_PASS {
            reason_set(Some(reason), PFRES_FRAG);
        }
        return Ok(j);
    }
    let tcp = match i32::from(pd.virtual_proto) {
        proto @ (IPPROTO_ICMP | IPPROTO_ICMPV6) => {
            let of = if proto == IPPROTO_ICMP {
                AF_INET
            } else {
                AF_INET6
            };
            if af != of {
                reason_set(Some(reason), PFRES_NORM);
                let (ip, icmp) = if of == AF_INET { (6, 4) } else { (4, 6) };
                dpfprintf(
                    LOG_NOTICE,
                    format_args!("dropping IPv{ip} packet with ICMPv{icmp} payload"),
                );
                return Ok(Judged::refused());
            }
            let (action, st) = pf_test_state_icmp::<I>(&pf_state_read(), pd, reason);
            return Ok(by_state::<G>(action, st, net, nr, pd, reason));
        }
        proto => proto == IPPROTO_TCP,
    };

    let th_flags = if tcp { pd.tcp().th_flags } else { 0 };
    let pqid = th_flags & TH_ACK != 0 && pd.p_len == 0;
    if tcp {
        if pd.dir == PF_IN && th_flags & (TH_SYN | TH_ACK) == TH_SYN && pf_synflood_check(pd) {
            pf_syncookie_send(&pf_lock(), pd, reason);
            return Ok(Judged::refused());
        }
        if pf_normalize_tcp(pd) == PF_DROP {
            return Ok(Judged {
                pqid,
                ..Judged::refused()
            });
        }
    }

    let mut key = PfStateKeyCmp {
        af,
        proto: pd.virtual_proto as u8,
        rdomain: pd.rdomain,
        hash: pd.hash,
        ..PfStateKeyCmp::default()
    };
    let (s, d) = (usize::from(pd.sidx), usize::from(pd.didx));
    (key.addr[s], key.addr[d]) = (pd.ld_addr(pd.src), pd.ld_addr(pd.dst));
    (key.port[s], key.port[d]) = (pd.osport, pd.odport);

    let mut st = find::<I>(pd, &key);
    let mut action = if st.is_some() { PF_MATCH } else { PF_DROP };

    // check for syncookies if tcp ack and no active state
    let over = |st: &PfStateRef| {
        [&st.src, &st.dst]
            .iter()
            .all(|p| i32::from(p.state.get()) >= TCPS_FIN_WAIT_2)
    };
    if tcp
        && pd.dir == PF_IN
        && th_flags & (TH_SYN | TH_ACK | TH_RST) == TH_ACK
        && st.as_ref().is_none_or(over)
        && pf_syncookie_validate(pd)
    {
        action = PF_DROP;
        if let Some(msyn) = pf_syncookie_recreate_syn(pd, reason) {
            let (verdict, syn) = pf_test::<G, I>(af, fwdir, ifp, msyn, net);
            drop(syn);
            action = verdict;
        }
        if matches!(action, PF_PASS | PF_AFRT) {
            st = find::<I>(pd, &key);
            let Some(st) = &st else {
                return Err(PF_DROP);
            };
            let th = pd.tcp();
            let (seq, ack) = (ntohl(th.th_seq), ntohl(th.th_ack));
            st.src.seqhi.set(ack.wrapping_sub(1));
            st.dst.seqhi.set(ack.wrapping_sub(1));
            st.src.seqlo.set(seq.wrapping_sub(1));
            pf_set_protostate(st, PF_PEER_SRC, PF_TCPS_PROXY_DST);
            action = PF_MATCH;
        }
    }

    if action == PF_MATCH {
        action = pf_test_state(pd, &mut st, reason);
    }
    let mut j = by_state::<G>(action, st, net, nr, pd, reason);
    j.pqid = pqid;
    if tcp {
        let max_mss = match &j.st {
            Some(st) => st.conf.max_mss,
            None => j.out.r.as_ref().map_or(0, |r| r.wire.max_mss),
        };
        if max_mss != 0 && pf_normalize_mss(pd, max_mss).is_err() {
            no_memory(&mut j.action, reason);
        }
    }
    Ok(j)
}

/// The packet could not be written: it is dropped, if it was not already.
fn no_memory(action: &mut u8, reason: &mut u16) {
    if *action != PF_DROP {
        *action = PF_DROP;
        reason_set(Some(reason), PFRES_MEMORY);
    }
}

/// What the state of a packet that is not refused, or else its rule, does to it: its header
/// scrubbed, its tag, its priority, its queue and its delay.
fn apply(pd: &mut PfPdesc<'_>, j: &mut Judged, default: &PfRule, reason: &mut u16) {
    if j.action == PF_DROP {
        return;
    }
    // The others are handled in pf_test_rule().
    if let Some(st) = &j.st
        && j.action == PF_PASS
        && pd.badopts != 0
        && st.state_flags() & PFSTATE_ALLOWOPTS == 0
    {
        j.action = PF_DROP;
        reason_set(Some(reason), PFRES_IPOPTIONS);
        force_log(pd);
        dpfprintf(
            LOG_NOTICE,
            format_args!("dropping packet with ip/ipv6 options in pf_test()"),
        );
    }
    let (flags, min_ttl, tos, qids, prio, delay) = if let Some(st) = &j.st {
        let c = &st.conf;
        let (qids, prio) = ([c.qid, c.pqid].map(u32::from), c.set_prio);
        (st.state_flags(), c.min_ttl, c.set_tos, qids, prio, c.delay)
    } else {
        let r = &j.rule(default).0.wire;
        let (qids, prio) = ([r.qid, r.pqid], r.set_prio);
        (r.scrub_flags, r.min_ttl, r.set_tos, qids, prio, r.delay)
    };
    let Some(m) = pd.m.as_mut() else {
        return;
    };
    let scrubbed = pf_scrub(m, flags, pd.af, min_ttl, tos);
    if let Some(st) = &j.st {
        let rtableid = st.conf.rtableid[usize::from(pd.didx)];
        pf_tag_packet(m, st.conf.tag.into(), rtableid);
    }
    let pf = &m.m_pkthdr().pf;
    let urgent = usize::from(j.pqid || pd.tos & IPTOS_LOWDELAY != 0);
    if flags & PFSTATE_SETPRIO != 0 {
        pf.prio.set(prio[urgent]);
    }
    pf.delay.set(delay);
    if scrubbed.is_err() {
        no_memory(&mut j.action, reason);
    } else if matches!(j.action, PF_PASS | PF_DEFER) && qids[urgent] != 0 {
        pf.qid.set(qids[urgent]);
    }
}

/// The packet and its state, or its state and the packet's socket, linked: the next to look for
/// either finds it at once.
fn link<I: PfInp>(pd: &PfPdesc<'_>, st: &PfState) {
    let (Some(m), Some(stack), Some(wire)) =
        (&pd.m, st.key[PF_SK_STACK].get(), st.key[PF_SK_WIRE].get())
    else {
        return;
    };
    let hdr = m.m_pkthdr();
    let inp = hdr.pf.take_inp();
    if pd.dir == PF_IN {
        kassert!(inp.is_none());
        pf_mbuf_link_state_key(&hdr.pf, stack.clone());
    } else if let Some(inp) = inp {
        match inp.downcast::<I>() {
            Ok(inp) => {
                pf_state_key_link_inpcb(stack, &*inp);
                hdr.pf.put_inp(ThinArc::new(inp));
            }
            Err(inp) => hdr.pf.put_inp(inp),
        }
    }
    if hdr.csum_flags.get() & M_FLOWID == 0 {
        hdr.ph_flowid.set(wire.hash);
        hdr.csum_flags.set(hdr.csum_flags.get() | M_FLOWID);
    }
}

/// What pf leaves on the packet for the protocols: that its destination is not the one it had, and
/// where the rule `r` diverts it to. The verdict, which may be `PF_DIVERT` now, or `PF_DROP` when
/// there is no memory to say where.
fn mark(pd: &mut PfPdesc<'_>, mut action: u8, r: &PfRule, reason: &mut u16) -> u8 {
    let mut flags = 0;
    if pd.destchg != 0 {
        // Connections redirected to loopback should not match sockets bound specifically to
        // loopback due to security implications, see in_pcblookup_listen().
        let dst = pd.ld_addr(pd.dst);
        let loopback = match pd.af {
            AF_INET => ntohl(dst.addr32(0)) >> IN_CLASSA_NSHIFT == IN_LOOPBACKNET,
            _ => in6_is_addr_loopback(&dst.v6()),
        };
        if loopback {
            flags |= PF_TAG_TRANSLATE_LOCALHOST;
        }
        // We need to redo the route lookup on outgoing routes.
        if pd.dir == PF_OUT {
            flags |= PF_TAG_REROUTE;
        }
    }
    let to = &r.wire.divert;
    let Some(m) = pd.m.as_mut() else {
        return action;
    };
    if pd.dir == PF_IN && action == PF_PASS && matches!(to.type_, PF_DIVERT_TO | PF_DIVERT_REPLY) {
        let to = PfDivert {
            addr: to.addr.addr8,
            port: to.port,
            rdomain: pd.rdomain,
            type_: to.type_,
        };
        // The C goes on without the tag, and the packet where its addresses say
        // (docs/OPENBSD_BUGS.md, 867).
        if pf_set_divert(m, &to).is_some() {
            flags |= PF_TAG_DIVERTED;
        } else {
            no_memory(&mut action, reason);
        }
    }
    let have = &m.m_pkthdr().pf.flags;
    have.set(have.get() | flags);
    // Also one that would wait for pfsync(4), which the C sends past the program
    // (docs/OPENBSD_BUGS.md, 923).
    if matches!(action, PF_PASS | PF_DEFER) && to.type_ == PF_DIVERT_PACKET {
        return PF_DIVERT;
    }
    action
}

/// The packet shown to pflog(4) by its rule and by the `match` rules of its state, as they ask.
fn log<G: ProcGlue>(
    net: &NetHeld<'_>,
    pd: &mut PfPdesc<'_>,
    reason: u16,
    j: &Judged,
    default: &PfRule,
) {
    if pd.pflog == 0 {
        return;
    }
    let (r, a, anchor) = j.rule(default);
    let reason = reason as u8;
    if pd.pflog & PF_LOG_FORCE != 0 || r.wire.log & PF_LOG_ALL != 0 {
        pflog_packet::<G>(net, pd, reason, r, a, anchor, None);
    }
    for ri in j.st.iter().flat_map(|st| &st.match_rules) {
        if ri.r.wire.log & PF_LOG_ALL != 0 {
            pflog_packet::<G>(net, pd, reason, &ri.r, a, anchor, None);
        }
    }
}

/// The packet `pd` of an af-to state translated and sent on in its other family, as a packet that
/// is forwarded from `ifp` when it came in and as one of this host's when it goes out. `PF_DROP`,
/// and the packet left in `pd` if there still is one, when it cannot be.
fn send_translated(pd: &mut PfPdesc<'_>, ifp: &Ifnet, net: &NetHeld<'_>) -> u8 {
    if pf_translate_af(pd).is_err() {
        return PF_DROP;
    }
    let Some(m) = pd.m.take() else {
        return PF_DROP;
    };
    let flags = &m.m_pkthdr().pf.flags;
    flags.set(flags.get() | PF_TAG_GENERATED);
    let v6 = pd.naf == AF_INET6;
    if pd.dir != PF_IN {
        // What cannot be sent is freed there, and counted.
        let _ = if v6 {
            ip6_output(m, None, None, 0, None, None, net)
        } else {
            ip_output(m, None, None, 0, None, None, 0, net)
        };
        return PF_PASS;
    }
    if v6 {
        let flags = IPV6_REDIRECT
            | match IP6_FORWARDING.load(Ordering::Relaxed) {
                2 => IPV6_FORWARDING_IPSEC | IPV6_FORWARDING,
                1 => IPV6_FORWARDING,
                _ => {
                    ip6stat_inc(Ip6statCounters::Ip6sCantforward);
                    pd.m = Some(m);
                    return PF_DROP;
                }
            };
        ip6_forward(m, None, flags, net);
    } else {
        let mut flags = IP_REDIRECT
            | match ip_forwarding.load(Ordering::Relaxed) {
                2 => IP_FORWARDING_IPSEC | IP_FORWARDING,
                1 => IP_FORWARDING,
                _ => {
                    ipstat_inc(IpstatCounters::IpsCantforward);
                    pd.m = Some(m);
                    return PF_DROP;
                }
            };
        if IP_DIRECTEDBCAST.load(Ordering::Relaxed) != 0 {
            flags |= IP_ALLOWBROADCAST;
        }
        ip_forward(m, ifp, None, flags, net);
    }
    PF_PASS
}

/// Whether the packet is a neighbor advertisement. It has its solicitation's state here and none in
/// the C (docs/OPENBSD_BUGS.md, 882), where so no rule sends it elsewhere: the gateway of a
/// `reply-to` is not who asked for it, and who did would never have its answer.
fn is_advert(pd: &PfPdesc<'_>) -> bool {
    i32::from(pd.virtual_proto) == IPPROTO_ICMPV6 && pd.ld8(PfLoc::Hdr(0)) == ND_NEIGHBOR_ADVERT
}

/// Whether the packet `pd`, the first one of its state, on its way out by `ifp`, may wait until
/// pfsync(4)'s peers know the state, `routed` when it is [`pf_route`] that sends it. What waits is
/// sent later as a packet of this host's own, by its addresses alone, with nobody to hear what
/// became of it. So these may not, which the C lets wait (docs/OPENBSD_BUGS.md):
/// - one that pf itself is sending, since pfsync would send it by the routing table and not where
///   its rule says (953);
/// - one on enc(4): its caller has its SA, and pfsync, which has not, would send it by whatever
///   policy its addresses have now, or by none, in clear (961);
/// - one of a link-local address, whose interface its caller knows and the address no longer says
///   (993);
/// - one to be forwarded in clear where this host forwards nothing but what IPsec brought, since
///   the test for that is behind this one: its caller refuses it (954);
/// - one to be forwarded that `ifp` does not take whole and no router may cut (any of IPv6; of
///   IPv4, one with `IP_DF`), or that pf joined from IPv6 fragments: its caller tells the sender,
///   or cuts it as it came (994). Any other of IPv4 waits: who sends it cuts it, now or later;
/// - one of this host's own while there are flows: its caller knows whether its socket bypasses
///   them, as an IKE daemon's does (995). The packet does not say: it names the pcb of a connected
///   socket alone, which that one is not.
fn may_wait(pd: &PfPdesc<'_>, ifp: &Ifnet, fwdir: u8, routed: bool) -> bool {
    let Some(m) = &pd.m else {
        return false;
    };
    let (ph, v6) = (m.m_pkthdr(), pd.af == AF_INET6);
    let link_local = |a: &PfAddr| in6_is_addr_linklocal(&a.v6());
    let its_caller_s = if fwdir == PF_FWD {
        let forwarding = if v6 { &IP6_FORWARDING } else { &ip_forwarding };
        let of_ipsec = ph.ph_tagsset.get() & PACKET_TAG_IPSEC_IN_DONE != 0;
        let whole = v6 || ip_of(m).is_some_and(|h| h.ip_off & htons(IP_DF) != 0);
        (forwarding.load(Ordering::Relaxed) == 2 && !of_ipsec)
            || (whole && ph.len.get().cast_unsigned() > ifp.if_mtu.get())
            || (v6 && m_tag_find(m, PACKET_TAG_PF_REASSEMBLED, None).is_some())
    } else {
        IPSEC_IN_USE.load(Ordering::Relaxed) != 0
    };
    !(routed
        || ifp.if_type.get() == IFT_ENC
        || (v6 && (link_local(&pd.nsaddr) || link_local(&pd.ndaddr)))
        || its_caller_s)
}

/// The packet `pd` that passes sent where its state says, if it says so, or left in `pd`; one that
/// may wait for pfsync(4) (`waits`) handed to it.
fn send_on<G: ProcGlue, I: PfInp>(
    pd: &mut PfPdesc<'_>,
    st: &PfStateRef,
    waits: bool,
    net: &NetHeld<'_>,
) {
    let routed = st.rt().rt != 0 && !is_advert(pd);
    // The copy goes at once whatever the packet does, which the C forgets of one that waits
    // (docs/OPENBSD_BUGS.md, 924). pfsync sends the others that are routed.
    let copied = routed && st.rt().rt == PF_DUPTO;
    if routed && (copied || !waits) {
        pf_route_state::<G, I>(pd, st, net);
    }
    if waits
        && let Some(m) = pd.m.take()
        && let Err(m) = pfsync_defer(st, m)
    {
        // Nobody to wait for any more, or no memory to wait in.
        pd.m = Some(m);
        if routed && !copied {
            pf_route_state::<G, I>(pd, st, net);
        }
    }
}

/// `pf_test`: the verdict of pf on the packet `m` of family `af`, which comes in by `ifp`
/// (`PF_IN`), goes out by it as this host's own (`PF_OUT`) or as one it forwards (`PF_FWD`):
/// `PF_PASS` or `PF_DROP`, and the packet, changed as its state or its rule says, unless pf took
/// it. One that comes back with `PF_DROP` is the caller's to free.
///
/// `I` is the pcb that a packet of a socket names.
pub fn pf_test<G: ProcGlue, I: PfInp>(
    af: SaFamily,
    fwdir: u8,
    ifp: &'static Ifnet,
    m: MbufBox,
    net: &NetHeld<'_>,
) -> (u8, Option<MbufBox>) {
    verdict::<G, I>(af, fwdir, ifp, m, net, false)
}

/// [`pf_test`] for the kernel's process glue and its pcb.
type PfTestFn = fn(SaFamily, u8, &'static Ifnet, MbufBox, &NetHeld<'_>) -> (u8, Option<MbufBox>);

/// The [`PfTestFn`] once [`pf_test_attach`] has run.
static PF_TEST: OnceStatic<PfTestFn> = OnceStatic::new();

/// `pfattach`'s part: what [`pf_test_net`] calls.
pub(super) fn pf_test_attach<G: ProcGlue>() {
    // Set once: there is one glue.
    let _ = PF_TEST.set(pf_test::<G, Inpcb<G>>);
}

/// [`pf_test`] for who does not know the process glue (`ip_output`, `ip6_output`, `ip6_forward` and
/// IPsec, docs/SCAFFOLDING.md): the function `pfattach` left here. pf cannot run before that.
pub(crate) fn pf_test_net(
    af: SaFamily,
    fwdir: u8,
    ifp: &'static Ifnet,
    m: MbufBox,
    net: &NetHeld<'_>,
) -> (u8, Option<MbufBox>) {
    #[cfg(test)]
    let m = match testverdict::asked(af, fwdir, ifp, m) {
        Ok(answer) => return answer,
        Err(m) => m,
    };
    if PF_STATUS.running.get() == 0 {
        return (PF_PASS, Some(m));
    }
    match PF_TEST.get() {
        Some(test) => test(af, fwdir, ifp, m, net),
        None => (PF_DROP, Some(m)),
    }
}

/// A verdict that a host test gives in pf's place, to who asks by [`pf_test_net`].
#[cfg(test)]
pub(crate) mod testverdict {
    use std::boxed::Box;
    use std::cell::RefCell;

    use super::{Ifnet, MbufBox, SaFamily};

    /// What answers for a test.
    pub(crate) type Verdict =
        Box<dyn FnMut(SaFamily, u8, &'static Ifnet, MbufBox) -> (u8, Option<MbufBox>)>;

    std::thread_local! {
        /// What answers on this thread; none leaves the packet to pf.
        static VERDICT: RefCell<Option<Verdict>> = const { RefCell::new(None) };
    }

    /// `verdict` answers on this thread, until the next call.
    pub(crate) fn answer(verdict: Option<Verdict>) {
        VERDICT.with(|v| *v.borrow_mut() = verdict);
    }

    /// The answer, or the packet back.
    pub(super) fn asked(
        af: SaFamily,
        dir: u8,
        ifp: &'static Ifnet,
        m: MbufBox,
    ) -> Result<(u8, Option<MbufBox>), MbufBox> {
        VERDICT.with(|v| match &mut *v.borrow_mut() {
            Some(verdict) => Ok(verdict(af, dir, ifp, m)),
            None => Err(m),
        })
    }
}

/// [`pf_test`], `routed` when it is [`pf_route`] that sends the packet.
fn verdict<G: ProcGlue, I: PfInp>(
    af: SaFamily,
    fwdir: u8,
    ifp: &'static Ifnet,
    m: MbufBox,
    net: &NetHeld<'_>,
    routed: bool,
) -> (u8, Option<MbufBox>) {
    if PF_STATUS.running.get() == 0 {
        return (PF_PASS, Some(m));
    }
    let Some(default) = PF_DEFAULT_RULE.get() else {
        // pf runs and was never attached, which `pfattach` does not let be: no rule says what
        // passes, so nothing does.
        return (PF_DROP, Some(m));
    };
    // The reader lends the packet's kif, to the end.
    let nr = net.reader();
    let Some(kif) = ifp.pf_kif(&nr) else {
        let name = ifp.if_xname.get();
        dpfprintf(
            LOG_ERR,
            format_args!("pf_test: kif == NULL, if_xname {}", PfIfName(&name)),
        );
        return (PF_DROP, Some(m));
    };
    if kif.pfik_flags.get() & PFI_IFLAG_SKIP != 0 {
        return (PF_PASS, Some(m));
    }
    let flags = &m.m_pkthdr().pf.flags;
    if flags.get() & PF_TAG_GENERATED != 0 {
        return (PF_PASS, Some(m));
    }
    for once in [PF_TAG_DIVERTED_PACKET, PF_TAG_REFRAGMENTED] {
        if flags.get() & once != 0 {
            flags.set(flags.get() & !once);
            return (PF_PASS, Some(m));
        }
    }

    let dir = if fwdir == PF_FWD { PF_OUT } else { fwdir };
    let mut reason = 0;
    let (action, mut pd) = pf_setup_pdesc(af, dir, Some(kif), m, &mut reason);
    let pd = &mut pd;
    let mut j = if action == PF_PASS {
        match judge::<G, I>(pd, fwdir, ifp, net, &nr, &mut reason) {
            Ok(j) => j,
            Err(action) => return (action, pd.m.take()),
        }
    } else {
        force_log(pd);
        Judged::refused()
    };

    apply(pd, &mut j, default, &mut reason);
    if let Some(st) = &j.st {
        link::<I>(pd, st);
    }
    let action = mark(pd, j.action, j.rule(default).0, &mut reason);
    log::<G>(net, pd, reason, &j, default);
    let (r, a, _) = j.rule(default);
    let st = j.st.as_deref();
    pf_counters_inc(action, pd, st, r, a);

    let mut action = match action {
        PF_SYNPROXY_DROP => {
            pd.m = None;
            PF_PASS
        }
        PF_DIVERT => {
            let (dir, port) = (i32::from(pd.dir), r.wire.divert.port);
            if let Some(m) = pd.m.take() {
                if pd.af == AF_INET {
                    divert_packet::<G>(m, dir, port, net);
                } else {
                    divert6_packet::<G>(m, dir, port, net);
                }
            }
            PF_PASS
        }
        PF_AFRT => {
            let action = send_translated(pd, ifp, net);
            if action == PF_DROP {
                return (action, pd.m.take());
            }
            action
        }
        PF_DROP => {
            pd.m = None;
            PF_DROP
        }
        action => {
            let waits = action == PF_DEFER && may_wait(pd, ifp, fwdir, routed);
            if let Some(st) = &j.st {
                if action == PF_DEFER && !waits {
                    pfsync_tell(st);
                }
                send_on::<G, I>(pd, st, waits, net);
            }
            if action == PF_DEFER { PF_PASS } else { action }
        }
    };

    // if reassembled packet passed, create new fragments
    if PF_STATUS.reass.get() != 0
        && action == PF_PASS
        && fwdir == PF_FWD
        && pd.af == AF_INET6
        && let Some(m) =
            pd.m.take_if(|m| m_tag_find(m, PACKET_TAG_PF_REASSEMBLED, None).is_some())
    {
        action = pf_refragment6(m, None, net);
    }
    if let Some(st) = st
        && action != PF_DROP
    {
        // The first of each way.
        let index = if dir == PF_IN {
            &st.if_index_in
        } else {
            &st.if_index_out
        };
        if index.get() == 0 {
            index.set(ifp.if_index.get() as u16);
        }
    }
    (action, pd.m.take())
}

/// The packet `pd` sent where its state `st` says ([`pf_route`], [`pf_route6`]), judged again on
/// the interface it leaves by.
pub(crate) fn pf_route_state<G: ProcGlue, I: PfInp>(
    pd: &mut PfPdesc<'_>,
    st: &PfState,
    net: &NetHeld<'_>,
) {
    let test = |af, ifp, m, net: &NetHeld<'_>| verdict::<G, I>(af, PF_OUT, ifp, m, net, true);
    if pd.af == AF_INET {
        pf_route(pd, st, net, test);
    } else {
        pf_route6(pd, st, net, test);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use hal::ds::owned::{OwnedEntry, OwnedList};
    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{
        PF_MATCH, PF_SN_NONE, PFR_DIR_IN, PFR_DIR_OUT, PFR_OP_MATCH, PFR_OP_PASS, PFR_OP_XPASS,
        PfAddr, PfRuleWire,
    };
    use sysdefs::net::socket::AF_INET;

    use super::*;
    use crate::net::pf::pd::{PfLoc, testpd};
    use crate::net::pf::pf_table_ioctl::testtable::{
        self, add_with, addr, addr4, made_table, pf4, pf6, table,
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
    use crate::netinet::tcp_subr::testtcp;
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
        // The third and the fourth are counted here as what they are, passed
        // (docs/OPENBSD_BUGS.md, 869, 945).
        for (action, on) in [
            (PF_PASS, true),
            (PF_AFRT, true),
            (PF_DIVERT, true),
            (PF_DEFER, true),
            (PF_DROP, false),
            (PF_SYNPROXY_DROP, false),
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
            // Two rules; four verdicts pass.
            assert_eq!([n(0, 0), n(0, 1), n(1, 0), n(1, 1)], [8, 4, 0, 0]);
        }
    }

    /// What a rule's packets add to a table: `[in, out]` of the operation `op`.
    fn on_table(kt: &PfrKtableRef, op: usize) -> [u64; 2] {
        use core::sync::atomic::Ordering::Relaxed;
        [PFR_DIR_IN, PFR_DIR_OUT].map(|d| kt.pfrkt_packets[d][op].load(Relaxed))
    }

    /// A packet of no state is counted on its rule's tables by its own addresses.
    #[test]
    fn the_tables_of_a_rule_count_a_packet_with_no_state_by_its_addresses() {
        let _t = testtable::setup();
        // The packet's mbuf.
        let (_net, _) = testtcp::setup();
        let kif = testpf::kif("em0");
        let (lan, far) = (made_table("lan", 0), made_table("far", 0));
        for (name, net) in [("lan", [10, 0, 0, 0]), ("far", [198, 51, 100, 0])] {
            add_with(&table(name, "", 0), &[addr4(net, 24, false)], 0).unwrap();
        }
        let rule = |not| {
            let mut wire = PfRuleWire::zeroed();
            (wire.action, wire.dst.neg) = (PF_PASS, not);
            testpf::rule_of(wire, |h| {
                h.src = PfAddrHandle::Tbl(lan.clone());
                h.dst = PfAddrHandle::Tbl(far.clone());
            })
        };
        let counts = |op| (on_table(&lan, op), on_table(&far, op));

        let mut b = [0u8; 28];
        b[0] = 0x45;
        b[12..16].copy_from_slice(&[10, 0, 0, 5]);
        b[16..20].copy_from_slice(&[198, 51, 100, 7]);
        let mut own = pd(&kif, AF_INET, PF_OUT);
        (own.m, own.src, own.dst) = (Some(testpd::mbuf(&b, true)), PfLoc::Pkt(12), PfLoc::Pkt(16));
        pf_counters_inc(PF_PASS, &own, None, &rule(0), None);
        assert_eq!(counts(PFR_OP_PASS), ([0, 1], [0, 1]));
        // `to ! <far>`: not what the rule asked for.
        pf_counters_inc(PF_PASS, &own, None, &rule(1), None);
        assert_eq!(counts(PFR_OP_PASS), ([0, 2], [0, 1]));
        assert_eq!(counts(PFR_OP_XPASS), ([0, 0], [0, 1]));
    }

    /// Those of a state, both ways, are counted on a table by the address that the rule found
    /// there: the one before the translation, or, for a rule after a `match` that translates, the
    /// one after it (docs/OPENBSD_BUGS.md, 866). `XPass` when the table has neither any more.
    #[test]
    fn the_tables_of_a_rule_count_a_state_by_what_the_rule_asked() {
        let _t = testtable::setup();
        let kif = testpf::kif("em0");
        let v4 = |a| (AF_INET, pf4(a));
        let v6 = |n| (AF_INET6, pf6([0xfd07, 0, 0, 0, 0, 0, 0, n]));
        let (host, nat) = (v4([10, 0, 0, 5]), v4([192, 0, 2, 1]));
        let (peer, inner) = (v4([198, 51, 100, 7]), v4([10, 0, 0, 80]));
        // The state's way, and its first packet's source and destination, as it came and as it
        // left.
        let cases = [
            ("plain out", PF_OUT, [host, peer], [host, peer]),
            ("plain in", PF_IN, [peer, host], [peer, host]),
            ("nat-to out", PF_OUT, [host, peer], [nat, peer]),
            ("nat-to in", PF_IN, [host, peer], [nat, peer]),
            ("rdr-to in", PF_IN, [peer, nat], [peer, inner]),
            ("rdr-to out", PF_OUT, [host, nat], [host, peer]),
            ("both", PF_IN, [host, nat], [inner, peer]),
            ("af-to", PF_IN, [v6(5), v6(1)], [nat, peer]),
        ];
        let mut n = 0;
        for (what, dir, came, went) in cases {
            // As `pf_state_key_setup` has them: the source at 1 when the state goes out, and the
            // ends of an af-to state's far key the other way round.
            let of = |[a, b]: [(u8, PfAddr); 2], turned: bool| {
                let (x, y) = if turned { (b, a) } else { (a, b) };
                key(a.0, x.1, y.1)
            };
            let out = dir == PF_OUT;
            let first = of(came, out);
            let second = if came == went {
                first.clone()
            } else {
                of(went, out != (came[0].0 != went[0].0))
            };
            let keys = if out {
                [second, first]
            } else {
                [first, second]
            };
            for which in [0, 1] {
                // What the table has, and whether `<t>` and `! <t>` are as the rule asked.
                let (a, b) = (came[which], went[which]);
                let moved = a != b;
                for (has, plain, not) in [
                    (vec![a], true, moved),
                    (vec![b], true, moved),
                    (vec![a, b], true, false),
                    (vec![], false, true),
                ] {
                    n += 1;
                    let name = std::format!("t{n}");
                    let kt = made_table(&name, 0);
                    let mut has: Vec<_> = has
                        .iter()
                        .map(|(af, a)| addr(*af, *a, if *af == AF_INET { 32 } else { 128 }, false))
                        .collect();
                    if !moved {
                        has.truncate(1);
                    }
                    add_with(&table(&name, "", 0), &has, 0).unwrap();
                    for (neg, asked) in [(0, plain), (1, not)] {
                        let mut seen =
                            [PFR_OP_PASS, PFR_OP_MATCH, PFR_OP_XPASS].map(|op| on_table(&kt, op));
                        let rule = |action| {
                            let mut wire = PfRuleWire::zeroed();
                            wire.action = action;
                            (wire.src.neg, wire.dst.neg) = (neg, neg);
                            testpf::rule_of(wire, |h| {
                                let t = PfAddrHandle::Tbl(kt.clone());
                                if which == 0 {
                                    h.src = t;
                                } else {
                                    h.dst = t;
                                }
                            })
                        };
                        let (r, m) = (rule(PF_PASS), rule(PF_MATCH));
                        let st = state(&kif, dir, &r, &[&m], OwnedList::new(), keys.clone());
                        // Whatever the packet's family: that of the address looked up counts.
                        for (af, way) in [(came[0].0, PF_IN), (went[0].0, PF_OUT)] {
                            pf_counters_inc(PF_PASS, &pd(&kif, af, way), Some(&st), &r, None);
                        }
                        if asked {
                            seen[0] = seen[0].map(|n| n + 1);
                            seen[1] = seen[1].map(|n| n + 1);
                        } else {
                            seen[2] = seen[2].map(|n| n + 2);
                        }
                        assert_eq!(
                            [PFR_OP_PASS, PFR_OP_MATCH, PFR_OP_XPASS].map(|op| on_table(&kt, op)),
                            seen,
                            "{what}: operand {which}, {} in the table, neg {neg}",
                            has.len()
                        );
                    }
                }
            }
        }
    }
}

/// `pf_test` whole, over an interface whose driver keeps what it is given.
#[cfg(test)]
mod whole {
    use std::vec::Vec;

    use hal::mem::malloc::M_NOWAIT;
    use hal::mem::pool::PoolArc;
    use hal::sync::netlock::NETLOCK;
    use sysdefs::base::errno::Errno;
    use sysdefs::net::pfvar::{
        PF_ADDR_ADDRMASK, PF_STATE_NORMAL, PF_STATE_SYNPROXY, PF_SYNCOOKIES_ALWAYS,
        PF_SYNCOOKIES_NEVER, PFRES_MATCH, PFRES_MAX, PFRES_SYNPROXY, PFRULE_AFTO, PFRULE_FRAGMENT,
        PFRULE_SETDELAY, PFRULE_SRCTRACK, PfAddr,
    };
    use sysdefs::netinet::ip::IP_MF;

    use super::*;
    use crate::net::if_::{if_detach, test_ifnet, with_smr_thread};
    use crate::net::mbuf2::{m_tag_get, m_tag_prepend};
    use crate::net::pf::divert::pf_find_divert;
    use crate::net::pf::link::pf_mbuf_link_inpcb;
    use crate::net::pf::link::testinp::{self, TestInp};
    use crate::net::pf::pd::testpd::{
        ICMP, ICMP6, TCP, UDP, contents, frag4, ip, mbuf, port, sum4,
    };
    use crate::net::pf::pf_if::{pfi_attach_ifnet, pfi_detach_ifnet};
    use crate::net::pf::pf_norm::{pf_norm_test_reset, pf_normalize_init};
    use crate::net::pf::pf_syncookies::{pf_syncookies_init, pf_syncookies_setmode};
    use crate::net::pf::pfvar::PfiKif;
    use crate::net::pf::purge::teststate::{end_all, listed};
    use crate::net::pf::route::testwire::{Wire, wire};
    use crate::net::pf::rule_eval::testrules::{
        Spec, World, addr4, block, load, out, pass, sent, unload,
    };
    use crate::netinet::in_pcb::testinet;
    use crate::netinet::ip_divert::{DIVCOUNTERS, DivstatCounters};
    use crate::netinet::ip_var::IPCOUNTERS;
    use crate::netinet6::ip6_var::IP6COUNTERS;
    use crate::testutil::fail_pool;

    type G = testinet::G;

    /// A host beside the interface, 10.7.0.5 and fd07::5, and the interface's own addresses.
    const HOST: [u8; 16] = [10, 7, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const US: [u8; 16] = [10, 7, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const HOST6: [u8; 16] = [0xfd, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    const US6: [u8; 16] = [0xfd, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    /// The client's port and the server's.
    const PA: u16 = 40000;
    const PB: u16 = 80;

    /// pf running, over `pft0`, of 10.7.0.1/24 and fd07::1/64.
    struct Net {
        ifp: &'static Ifnet,
        wire: &'static Wire,
        world: World,
    }

    fn held<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
        let w = NETLOCK.write();
        f(&NetHeld::of(&w).expect("the net lock"))
    }

    impl Net {
        fn new() -> Self {
            let world = World::new();
            pf_normalize_init(64 * 1024).unwrap();
            pf_norm_test_reset();
            // The ids of the fragments that go on.
            crate::net::route::tests::test_inet();
            let (ifp, wire) = wire(b"pft0");
            held(|net| pfi_attach_ifnet(net, ifp));
            PF_STATUS.running.set(1);
            PF_STATUS.reass.set(0);
            Self { ifp, wire, world }
        }

        fn kif<R>(&self, f: impl FnOnce(&PfiKif) -> R) -> R {
            held(|net| f(self.ifp.pf_kif(&net.reader()).unwrap()))
        }

        /// The verdict on `m`, on its way in, out or through.
        fn give(&self, fwdir: u8, m: MbufBox) -> (u8, Option<MbufBox>) {
            let af = if m.data()[0] >> 4 == 4 {
                AF_INET
            } else {
                AF_INET6
            };
            held(|net| pf_test::<G, TestInp>(af, fwdir, self.ifp, m, net))
        }

        fn test(&self, fwdir: u8, b: &[u8]) -> (u8, Option<MbufBox>) {
            let m = mbuf(b, true);
            m.m_pkthdr().ph_ifidx.set(self.ifp.if_index.get());
            self.give(fwdir, m)
        }

        /// The packets that passed and were refused, of a family and a way.
        fn counts(&self, v6: usize, way: usize) -> [u64; 2] {
            self.kif(|k| [0, 1].map(|refused| k.pfik_packets[v6][way][refused].get()))
        }
    }

    impl Drop for Net {
        fn drop(&mut self) {
            PF_STATUS.running.set(0);
            PF_STATUS.reass.set(0);
            if !std::thread::panicking() {
                end_all();
                held(|net| pfi_detach_ifnet(net, self.ifp));
                with_smr_thread(|| if_detach(self.ifp));
                // Its routes with it: the count of the dead ones is the process's.
                crate::net::route::tests::grace();
            }
        }
    }

    /// Passed with the packet, taken, refused.
    fn passed(v: (u8, Option<MbufBox>)) -> MbufBox {
        assert_eq!(v.0, PF_PASS);
        v.1.expect("the packet")
    }

    fn taken(v: (u8, Option<MbufBox>)) -> bool {
        (v.0, v.1.is_none()) == (PF_PASS, true)
    }

    fn refused(v: (u8, Option<MbufBox>)) -> bool {
        (v.0, v.1.is_none()) == (PF_DROP, true)
    }

    fn counted(reason: u16) -> u64 {
        PF_STATUS.counters[usize::from(reason)].get()
    }

    fn keep(s: Spec) -> Spec {
        s.with(|w| w.keep_state = PF_STATE_NORMAL)
    }

    fn way(s: Spec, dir: u8) -> Spec {
        s.with(|w| w.direction = dir)
    }

    /// A datagram of `a`:`pa` to `b`:`pb`.
    fn udp(a: &[u8; 16], pa: u16, b: &[u8; 16], pb: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(pa.to_be_bytes());
        p.extend(pb.to_be_bytes());
        p.extend([0, 12, 0, 0]);
        p.extend(b"data");
        ip(af_of(a), UDP, a, b, &p)
    }

    fn af_of(a: &[u8; 16]) -> u8 {
        if a[0] == 10 || a[0] == 127 {
            AF_INET
        } else {
            AF_INET6
        }
    }

    /// A segment of the host's to the interface's address.
    fn tcp(seq: u32, ack: u32, flags: u8, opts: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(PA.to_be_bytes());
        p.extend(PB.to_be_bytes());
        p.extend(seq.to_be_bytes());
        p.extend(ack.to_be_bytes());
        p.extend([((20 + opts.len()) as u8) << 2, flags, 1, 244, 0, 0, 0, 0]);
        p.extend(opts);
        ip(AF_INET, TCP, &HOST, &US, &p)
    }

    /// The packets that pf lets pass unseen, and the one on an interface it does not know.
    #[test]
    fn some_packets_are_not_judged() {
        let n = Net::new();
        load(b"", &[block()]);
        let b = udp(&HOST, PA, &US, PB);
        assert!(refused(n.test(PF_IN, &b)));
        // The marks of the packets that pf made or saw already; two of them are for one time.
        for (flag, left) in [
            (PF_TAG_GENERATED, PF_TAG_GENERATED),
            (PF_TAG_DIVERTED_PACKET, 0),
            (PF_TAG_REFRAGMENTED, 0),
        ] {
            let m = mbuf(&b, true);
            m.m_pkthdr().pf.flags.set(flag);
            let m = passed(n.give(PF_IN, m));
            assert_eq!(
                (contents(&m), m.m_pkthdr().pf.flags.get()),
                (b.clone(), left)
            );
        }
        n.kif(|k| k.pfik_flags.set(k.pfik_flags.get() | PFI_IFLAG_SKIP));
        passed(n.test(PF_IN, &b));
        n.kif(|k| k.pfik_flags.set(k.pfik_flags.get() & !PFI_IFLAG_SKIP));
        assert!(refused(n.test(PF_OUT, &b)));
        PF_STATUS.running.set(0);
        passed(n.test(PF_IN, &b));
        PF_STATUS.running.set(1);
        assert_eq!((n.counts(0, 0), n.counts(0, 1)), ([0, 1], [0, 1]));

        let (unknown, _) = test_ifnet(b"pft1");
        let v = held(|net| pf_test::<G, TestInp>(AF_INET, PF_IN, unknown, mbuf(&b, true), net));
        assert_eq!(
            (v.0, v.1.is_some()),
            (PF_DROP, true),
            "the caller's to free"
        );
    }

    /// A rule's state passes the packets of both ways, with what the rule set on them, and links
    /// them to itself; others are for the rules.
    #[test]
    fn a_state_passes_its_packets_with_its_options() {
        let n = Net::new();
        load(
            b"",
            &[
                block(),
                keep(way(pass(), PF_OUT)).with(|w| {
                    (w.scrub_flags, w.rule_flag) = (PFSTATE_SETPRIO, PFRULE_SETDELAY);
                    (w.min_ttl, w.delay, w.set_prio) = (70, 9, [5, 6]);
                    (w.qid, w.pqid) = (11, 12);
                }),
            ],
        );
        let (query, answer) = (udp(&US, PA, &HOST, PB), udp(&HOST, PB, &US, PA));
        assert!(refused(n.test(PF_IN, &answer)));
        let options = |m: &MbufBox| {
            let pf = &m.m_pkthdr().pf;
            assert_eq!(pf.flags.get(), PF_TAG_PROCESSED);
            let b = contents(m);
            (b[8], pf.delay.get(), pf.prio.get(), pf.qid.get())
        };
        let m = passed(n.test(PF_OUT, &query));
        assert_eq!(options(&m), (70, 9, 5, 11));
        let [st] = &listed()[..] else {
            panic!("a state");
        };
        let ifidx = n.ifp.if_index.get() as u16;
        assert_eq!((st.if_index_in.get(), st.if_index_out.get()), (0, ifidx));
        let hdr = m.m_pkthdr();
        assert_eq!(hdr.ph_flowid.get(), st.key[PF_SK_WIRE].get().unwrap().hash);
        assert!(hdr.csum_flags.get() & M_FLOWID != 0 && hdr.pf.take_statekey().is_none());

        let m = passed(n.test(PF_IN, &answer));
        assert_eq!(options(&m), (70, 9, 5, 11));
        assert_eq!(
            (st.if_index_in.get(), st.if_index_out.get()),
            (ifidx, ifidx)
        );
        let sk = m.m_pkthdr().pf.take_statekey().expect("its key");
        assert!(PoolArc::ptr_eq(&sk, st.key[PF_SK_STACK].get().unwrap()));
        assert_eq!(st.packets.each_ref().map(|c| c.get()), [1, 1]);

        // Of low delay: the other queue and the other priority.
        let mut urgent = query.clone();
        urgent[1] = IPTOS_LOWDELAY;
        sum4(&mut urgent);
        assert_eq!(options(&passed(n.test(PF_OUT, &urgent))), (70, 9, 6, 12));
        assert!(refused(n.test(PF_IN, &udp(&HOST, 81, &US, PA))));
        assert_eq!((n.counts(0, 0), n.counts(0, 1)), ([1, 2], [2, 0]));
    }

    /// The packet of a socket links its pcb to the state it makes, so that the next is found by it.
    #[test]
    fn a_socket_s_first_packet_links_it_to_its_state() {
        let n = Net::new();
        load(b"", &[keep(pass())]);
        let inp = testinp::inp();
        let m = mbuf(&udp(&US, PA, &HOST, PB), true);
        pf_mbuf_link_inpcb(&m.m_pkthdr().pf, &*inp);
        let m = passed(n.give(PF_OUT, m));
        let sts = listed();
        let sk = sts[0].key[PF_SK_STACK].get().unwrap();
        assert!(sk.sk_inp_set.load(Ordering::Relaxed));
        assert!(m.m_pkthdr().pf.take_inp().is_some(), "it still names it");
        drop((m, sts));
        testinp::detach(inp);
    }

    /// A packet with IP options passes by its state only if the rule that made it allows them.
    #[test]
    fn options_are_refused_to_a_state_too() {
        let n = Net::new();
        for allow in [0, 1] {
            load(b"", &[keep(pass()).with(|w| w.allow_opts = allow)]);
            passed(n.test(PF_IN, &udp(&HOST, PA, &US, PB)));
            let mut b = udp(&HOST, PA, &US, PB);
            // Loose source routing.
            b.splice(20..20, [131, 7, 4, 10, 7, 0, 9, 0]);
            (b[0], b[3]) = (0x47, b.len() as u8);
            sum4(&mut b);
            let before = counted(PFRES_IPOPTIONS);
            let v = n.test(PF_IN, &b);
            assert_eq!(v.0 == PF_PASS, allow != 0);
            assert_eq!(counted(PFRES_IPOPTIONS) - before, u64::from(allow == 0));
            end_all();
            unload(b"");
        }
    }

    /// A packet whose destination changed is marked: for the loopback, and, on its way out, to be
    /// routed again.
    #[test]
    fn a_new_destination_is_marked() {
        let n = Net::new();
        for (dir, to, marks) in [
            (PF_IN, [127, 0, 0, 1], PF_TAG_TRANSLATE_LOCALHOST),
            (PF_IN, [10, 7, 0, 9], 0),
            (PF_OUT, [10, 7, 0, 9], PF_TAG_REROUTE),
        ] {
            load(b"", &[keep(pass()).rdr(to, 8080)]);
            let m = passed(n.test(dir, &udp(&HOST, PA, &US, PB)));
            assert_eq!(contents(&m)[16..20], to);
            let flags = m.m_pkthdr().pf.flags.get();
            assert_eq!(flags, marks | PF_TAG_PROCESSED);
            drop(m);
            end_all();
            unload(b"");
        }
    }

    /// Where a rule diverts a packet to goes with it; without memory for that it is dropped, not
    /// sent where its addresses say (docs/OPENBSD_BUGS.md, 867). `divert-packet` takes it.
    #[test]
    fn a_packet_is_diverted() {
        let n = Net::new();
        let b = udp(&HOST, PA, &US, PB);
        let rule = |type_| {
            keep(pass()).with(|w| {
                w.divert.type_ = type_;
                w.divert.port = port(700);
                w.divert.addr.addr8[..4].copy_from_slice(&[127, 0, 0, 1]);
            })
        };
        for type_ in [PF_DIVERT_TO, PF_DIVERT_REPLY] {
            load(b"", &[rule(type_)]);
            // The rule's packet, its state's, one without memory, and one on its way out.
            for (dir, room) in [(PF_IN, true), (PF_IN, true), (PF_IN, false), (PF_OUT, true)] {
                if !room {
                    fail_pool("mtagpl", 1);
                    let before = counted(PFRES_MEMORY);
                    assert!(refused(n.test(dir, &b)));
                    assert_eq!(counted(PFRES_MEMORY), before + 1);
                    continue;
                }
                let m = passed(n.test(dir, &b));
                let diverted = dir == PF_IN;
                let flags = m.m_pkthdr().pf.flags.get();
                assert_eq!(flags & PF_TAG_DIVERTED != 0, diverted);
                let mut addr = [0; 16];
                addr[..4].copy_from_slice(&[127, 0, 0, 1]);
                let to = PfDivert {
                    addr,
                    port: port(700),
                    rdomain: 0,
                    type_,
                };
                assert_eq!(pf_find_divert(&m), diverted.then_some(to));
            }
            end_all();
            unload(b"");
        }
        let r = load(b"", &[rule(PF_DIVERT_PACKET)]);
        let seen = || DIVCOUNTERS.read()[DivstatCounters::DivsIpackets as usize];
        let (before, passed) = (seen(), n.counts(0, 0));
        assert!(taken(n.test(PF_IN, &b)));
        assert_eq!(seen(), before + 1);
        // It passed the rule, whose state it made (docs/OPENBSD_BUGS.md, 869, 945).
        assert_eq!(n.counts(0, 0), [passed[0] + 1, passed[1]]);
        assert_eq!(r[0].packets.each_ref().map(|c| c.get()), [1, 0]);
        assert_eq!(listed()[0].packets.each_ref().map(|c| c.get()), [1, 0]);
    }

    /// A SYN that pf answers for the server is not the caller's any more.
    #[test]
    fn synproxy_takes_the_segment() {
        let n = Net::new();
        load(b"", &[pass().with(|w| w.keep_state = PF_STATE_SYNPROXY)]);
        let before = counted(PFRES_SYNPROXY);
        assert!(taken(n.test(PF_IN, &tcp(1000, 0, TH_SYN, &[]))));
        assert_eq!((sent().len(), counted(PFRES_SYNPROXY)), (1, before + 1));
    }

    /// The SYN of a flood is answered with a cookie and forgotten; the ACK that brings it back
    /// opens the connection, by the rules.
    #[test]
    fn a_cookie_opens_a_connection() {
        let n = Net::new();
        pf_syncookies_init();
        let cookie = || {
            assert!(refused(n.test(PF_IN, &tcp(1000, 0, TH_SYN, &[]))));
            let v = sent();
            let b = contents(&v[0]);
            assert_eq!(b[33], TH_SYN | TH_ACK);
            u32::from_be_bytes(b[24..28].try_into().unwrap())
        };
        pf_syncookies_setmode(PF_SYNCOOKIES_ALWAYS).unwrap();
        load(b"", &[keep(pass())]);
        let iss = cookie();
        assert!(listed().is_empty());
        // Not the cookie: a segment of no connection, for the rules.
        let ack = |iss: u32| tcp(1001, iss.wrapping_add(1), TH_ACK, &[]);
        assert!(taken(n.test(PF_IN, &ack(iss))));
        // The server has its SYN from pf.
        let v = sent();
        assert_eq!((v.len(), contents(&v[0])[33]), (1, TH_SYN));
        let [st] = &listed()[..] else {
            panic!("a state");
        };
        assert_eq!(st.src.state.get(), PF_TCPS_PROXY_DST);
        assert_eq!((st.src.seqhi.get(), st.src.seqlo.get()), (iss, 1000));
        pf_syncookies_setmode(PF_SYNCOOKIES_NEVER).unwrap();
    }

    /// pflog(4) has the packet that makes a state once, as its rule asks; the next ones for
    /// `log (all)` alone, said by the state's rule or by one that only matched; and, whatever the
    /// rules say, one that pf itself refuses.
    #[test]
    fn the_log_has_what_the_rules_ask_and_what_pf_refuses() {
        use crate::net::if_pflog::tests::Log;
        use crate::net::pf::rule_eval::testrules::matching;
        use sysdefs::net::pfvar::{PF_LOG, PFRES_SHORT};

        let n = Net::new();
        let log = Log::new(n.world.p);
        let b = udp(&HOST, PA, &US, PB);
        // The records of the packet `b`: the rule's number and action, the reason, the way.
        let records = |b: &[u8], dir: u8, pass: bool| -> Vec<(u32, u8, u16, u8)> {
            assert_eq!(n.test(dir, b).0 == PF_PASS, pass);
            let v = log.read().into_iter().map(|(h, data)| {
                assert_eq!(data, b);
                assert_eq!(h.ifname[..5], *b"pft0\0");
                (u32::from_be(h.rulenr), h.action, h.reason.into(), h.dir)
            });
            v.collect()
        };
        let logs = |s: Spec, how: u8| s.with(|w| w.log = how);
        let all = PF_LOG | PF_LOG_ALL;

        // No port of UDP is 0: no rule sees it.
        load(b"", &[block()]);
        assert!(records(&b, PF_IN, false).is_empty());
        let short = (u32::MAX, PF_DROP, PFRES_SHORT, PF_IN);
        assert_eq!(records(&udp(&HOST, PA, &US, 0), PF_IN, false), [short]);
        unload(b"");

        // Each time a packet, its state's next one, and an answer.
        let answer = udp(&US, PB, &HOST, PA);
        for (how, more) in [(0, false), (PF_LOG, false), (all, true)] {
            for by_match in [false, true] {
                let rules = if by_match {
                    [logs(matching(), how), keep(pass())]
                } else {
                    [block(), logs(keep(pass()), how)]
                };
                load(b"", &rules);
                let (nr, action) = if by_match {
                    (0, PF_MATCH)
                } else {
                    (1, PF_PASS)
                };
                let want = |is: bool, dir: u8| {
                    let one = is.then_some((nr, action, PFRES_MATCH, dir));
                    one.into_iter().collect::<Vec<_>>()
                };
                assert_eq!(records(&b, PF_IN, true), want(how != 0, PF_IN));
                assert_eq!(records(&b, PF_IN, true), want(more, PF_IN));
                assert_eq!(records(&answer, PF_OUT, true), want(more, PF_OUT));
                end_all();
                unload(b"");
            }
        }

        // IP options that the state's rule, which logs nothing, does not allow.
        load(b"", &[keep(pass())]);
        assert!(records(&b, PF_IN, true).is_empty());
        let mut opts = b.clone();
        opts.splice(20..20, [131, 7, 4, 10, 7, 0, 9, 0]);
        (opts[0], opts[3]) = (0x47, opts.len() as u8);
        sum4(&mut opts);
        let refused = (0, PF_PASS, PFRES_IPOPTIONS, PF_IN);
        assert_eq!(records(&opts, PF_IN, false), [refused]);
    }

    /// The connection that a cookie opens has no state when the rules keep none, or when it is
    /// ended before the ACK is judged: then the ACK is dropped, whatever state its key had before
    /// (docs/OPENBSD_BUGS.md, 861).
    #[test]
    fn a_cookie_s_state_may_be_gone() {
        let n = Net::new();
        pf_syncookies_init();
        for old in [false, true] {
            load(b"", &[keep(pass())]);
            let mut was = None;
            if old {
                passed(n.test(PF_IN, &tcp(1000, 0, TH_SYN, &[])));
                let st = listed().pop().unwrap();
                st.src.state.set(TCPS_FIN_WAIT_2 as u8);
                st.dst.state.set(TCPS_FIN_WAIT_2 as u8);
                was = Some(st);
            }
            let held = was.as_ref().map(PoolArc::count);
            unload(b"");
            load(b"", &[pass()]);
            pf_syncookies_setmode(PF_SYNCOOKIES_ALWAYS).unwrap();
            assert!(refused(n.test(PF_IN, &tcp(5000, 0, TH_SYN, &[]))));
            let b = contents(&sent()[0]);
            let iss = u32::from_be_bytes(b[24..28].try_into().unwrap());
            let before = n.counts(0, 0);
            let v = n.test(PF_IN, &tcp(5001, iss.wrapping_add(1), TH_ACK, &[]));
            assert_eq!((v.0, v.1.is_some()), (PF_DROP, true));
            // The SYN was counted, the ACK was not.
            assert_eq!(n.counts(0, 0), [before[0] + 1, before[1]]);
            assert_eq!(was.as_ref().map(PoolArc::count), held);
            pf_syncookies_setmode(PF_SYNCOOKIES_NEVER).unwrap();
            drop(was);
            end_all();
            unload(b"");
        }
    }

    /// The rules may refuse the SYN that a cookie brings back: then nothing opens, and the ACK is a
    /// segment of no connection, which they judge for itself.
    #[test]
    fn a_cookie_s_connection_may_be_refused() {
        let n = Net::new();
        pf_syncookies_init();
        pf_syncookies_setmode(PF_SYNCOOKIES_ALWAYS).unwrap();
        let syn = block().with(|w| (w.flags, w.flagset) = (TH_SYN, TH_SYN | TH_ACK));
        for (rules, ack_passes) in [(&[pass(), syn][..], true), (&[block()], false)] {
            let r = load(b"", rules);
            assert!(refused(n.test(PF_IN, &tcp(1000, 0, TH_SYN, &[]))));
            let b = contents(&sent()[0]);
            let iss = u32::from_be_bytes(b[24..28].try_into().unwrap());
            let before = n.counts(0, 0);
            let v = n.test(PF_IN, &tcp(1001, iss.wrapping_add(1), TH_ACK, &[]));
            assert_eq!((v.0 == PF_PASS, v.1.is_some()), (ack_passes, ack_passes));
            assert!(listed().is_empty() && sent().is_empty());
            // The SYN by the last rule, the ACK by the first.
            let seen: Vec<u64> = r.iter().map(|r| r.packets[0].get()).collect();
            let (want, passes) = if ack_passes {
                (std::vec![1, 1], 1)
            } else {
                (std::vec![2], 0)
            };
            assert_eq!(seen, want);
            assert_eq!(n.counts(0, 0), [before[0] + passes, before[1] + 2 - passes]);
            unload(b"");
        }
        pf_syncookies_setmode(PF_SYNCOOKIES_NEVER).unwrap();
    }

    /// A segment that its own state refuses is dropped by it, not shown to the rules, and counts on
    /// the interface alone.
    #[test]
    fn a_state_refuses_a_segment_out_of_its_window() {
        let n = Net::new();
        let r = load(b"", &[keep(pass())]);
        passed(n.test(PF_IN, &tcp(1000, 0, TH_SYN, &[])));
        let st = listed().pop().unwrap();
        st.src
            .state
            .set(sysdefs::netinet::tcp_fsm::TCPS_ESTABLISHED as u8);
        st.dst
            .state
            .set(sysdefs::netinet::tcp_fsm::TCPS_ESTABLISHED as u8);
        let far = tcp(0x4000_0000, 0x7000_0000, TH_ACK, &[]);
        let before = counted(sysdefs::net::pfvar::PFRES_BADSTATE);
        assert!(refused(n.test(PF_IN, &far)));
        assert_eq!(counted(sysdefs::net::pfvar::PFRES_BADSTATE), before + 1);
        assert_eq!(n.counts(0, 0), [1, 1]);
        assert_eq!(r[0].packets[0].get(), 1);
        assert_eq!(st.packets.each_ref().map(|c| c.get()), [1, 0]);
        assert_eq!(listed().len(), 1);
    }

    /// What this host sends and forwards is judged by the pf that `pfattach` left for those who do
    /// not know the process glue, while it runs: `ip_output`, `ip6_output` and `ip6_forward`.
    #[test]
    fn the_stack_asks_pf_of_what_goes_out() {
        let n = Net::new();
        pf_test_attach::<G>();
        let far6 = {
            let mut a = HOST6;
            a[15] = 9;
            a
        };
        let out4 = || {
            let m = mbuf(&udp(&US, PA, &HOST, PB), true);
            held(|net| ip_output(m, None, None, 0, None, None, 0, net))
        };
        let out6 = || {
            let m = mbuf(&udp(&US6, PA, &HOST6, PB), true);
            held(|net| ip6_output(m, None, None, 0, None, None, net))
        };
        let through6 = || {
            let m = mbuf(&udp(&HOST6, PA, &far6, PB), true);
            m.m_pkthdr().ph_ifidx.set(n.ifp.if_index.get());
            held(|net| ip6_forward(m, None, IPV6_FORWARDING, net));
        };
        let sent_by_all = || {
            let r = (out4(), out6());
            through6();
            let of = |p: &(Vec<u8>, _)| p.0[0] >> 4;
            // A redirect to the host, which goes out by the same way, is not the packet.
            let went = n.wire.take();
            let went = went.iter().filter(|p| p.0[6] != 58 || of(p) == 4);
            (r, went.map(of).collect::<Vec<_>>())
        };

        load(b"", &[block()]);
        assert_eq!(
            sent_by_all(),
            ((Err(Errno::EACCES), Err(Errno::EACCES)), std::vec![])
        );
        assert_eq!((n.counts(0, 1), n.counts(1, 1)), ([0, 1], [0, 2]));
        load(b"", &[pass()]);
        let all = ((Ok(()), Ok(())), std::vec![4, 6, 6]);
        assert_eq!(sent_by_all(), all);
        assert_eq!((n.counts(0, 1), n.counts(1, 1)), ([1, 1], [2, 2]));
        // pf stopped judges nothing.
        load(b"", &[block()]);
        PF_STATUS.running.set(0);
        assert_eq!(sent_by_all(), all);
        PF_STATUS.running.set(1);
        assert_eq!((n.counts(0, 1), n.counts(1, 1)), ([1, 1], [2, 2]));
    }

    /// `dup-to` sends a copy of every packet of the state to its next hop, and the packet goes on
    /// as it was.
    #[test]
    fn dup_to_sends_a_copy_and_leaves_the_packet() {
        let n = Net::new();
        let gw = [10, 7, 0, 9];
        load(
            b"",
            &[keep(pass()).with(|w| {
                w.rt = sysdefs::net::pfvar::PF_DUPTO;
                (w.af, w.route.addr.type_) = (AF_INET, PF_ADDR_ADDRMASK);
                w.route.addr.v.set_addr(&addr4(gw));
                w.route.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
            })],
        );
        let (query, answer) = (udp(&HOST, PA, &US, PB), udp(&US, PB, &HOST, PA));
        for (dir, b, ttl) in [
            (PF_IN, &query, 63),
            (PF_IN, &query, 63),
            (PF_OUT, &answer, 64),
        ] {
            let m = passed(n.test(dir, b));
            assert_eq!(contents(&m), *b);
            let got = n.wire.take();
            assert_eq!((got.len(), &got[0].1[4..8]), (1, &gw[..]));
            let mut copy = b.clone();
            copy[8] = ttl;
            sum4(&mut copy);
            assert_eq!(got[0].0, copy);
        }
        assert_eq!(listed()[0].packets.each_ref().map(|c| c.get()), [2, 1]);
    }

    /// `af-to` from IPv4 to IPv6: the address is put after the first 96 bits of the rule's.
    #[test]
    fn af_to_sends_an_ipv4_packet_on_as_ipv6() {
        let n = Net::new();
        load(
            b"",
            &[keep(way(pass(), PF_IN)).with(|w| {
                (w.af, w.naf, w.rule_flag) = (AF_INET, AF_INET6, PFRULE_AFTO);
                w.nat.addr.type_ = PF_ADDR_ADDRMASK;
                w.nat.addr.v.set_addr(&PfAddr { addr8: US6 });
                w.nat.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
            })],
        );
        let b = udp(
            &HOST,
            PA,
            &[10, 7, 0, 77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            PB,
        );
        let mut to = US6;
        to[12..].copy_from_slice(&[10, 7, 0, 77]);
        let refusals = || IP6COUNTERS.read()[Ip6statCounters::Ip6sCantforward as usize];
        let before = refusals();
        let was = IP6_FORWARDING.swap(0, Ordering::Relaxed);
        let v = n.test(PF_IN, &b);
        assert_eq!(
            (v.0, v.1.is_some(), refusals()),
            (PF_DROP, true, before + 1)
        );
        assert!(n.wire.take().is_empty());
        IP6_FORWARDING.store(1, Ordering::Relaxed);
        let v = n.test(PF_IN, &b);
        IP6_FORWARDING.store(was, Ordering::Relaxed);
        assert!(taken(v));
        let got = n.wire.take();
        assert_eq!(got.len(), 1);
        let p = &got[0].0;
        assert_eq!((p[0] >> 4, p[6], p[7]), (6, UDP, 63));
        assert_eq!((&p[8..24], &p[24..40]), (&US6[..], &to[..]));
        assert_eq!(
            (&p[42..44], &p[48..]),
            (&PB.to_be_bytes()[..], &b"data"[..])
        );
        assert_eq!(listed()[0].packets.each_ref().map(|c| c.get()), [2, 0]);
    }

    /// A fragment that is not reassembled is for the rules, and says so when it is refused.
    #[test]
    fn a_fragment_is_judged_by_the_rules_or_waits() {
        let n = Net::new();
        let first = frag4(
            9,
            0,
            IP_MF,
            &[0, 7, 0, 9, 0, 24, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8],
        );
        let last = frag4(9, 16, 0, &[9; 8]);
        let whole = || pass().with(|w| w.rule_flag = PFRULE_FRAGMENT);
        for (rule, is) in [(block(), false), (whole(), true)] {
            load(b"", &[rule]);
            let before = counted(PFRES_FRAG);
            assert_eq!(n.test(PF_IN, &last).0 == PF_PASS, is);
            assert_eq!(counted(PFRES_FRAG) - before, u64::from(!is));
            unload(b"");
        }
        PF_STATUS.reass.set(1);
        load(b"", &[keep(pass())]);
        assert!(taken(n.test(PF_IN, &first)));
        let m = passed(n.test(PF_IN, &last));
        assert_eq!(contents(&m).len(), 20 + 24);
        assert_eq!(listed().len(), 1, "described again, whole");
        assert_eq!(n.counts(0, 0)[0], 2, "one that waits is not counted");
    }

    /// The other family's ICMP is not even shown to the rules.
    #[test]
    fn icmp_of_the_other_family_is_refused() {
        let n = Net::new();
        load(b"", &[pass()]);
        let echo = [8, 0, 0, 0, 0, 7, 0, 1];
        for b in [
            ip(AF_INET6, ICMP, &HOST6, &US6, &echo),
            ip(AF_INET, ICMP6, &HOST, &US, &echo),
        ] {
            let before = (counted(PFRES_NORM), counted(PFRES_MATCH));
            assert!(refused(n.test(PF_IN, &b)));
            let after = (counted(PFRES_NORM), counted(PFRES_MATCH));
            assert_eq!(after, (before.0 + 1, before.1));
        }
    }

    /// `max-mss` is the state's or its rule's, on the segment that carries one.
    #[test]
    fn a_segment_s_maximum_is_lowered() {
        let n = Net::new();
        let syn = tcp(1000, 0, TH_SYN, &[2, 4, 5, 180]);
        for state in [true, false] {
            let rule = pass().with(|w| w.max_mss = 1000);
            load(b"", &[if state { keep(rule) } else { rule }]);
            let m = passed(n.test(PF_IN, &syn));
            assert_eq!(contents(&m)[40..44], [2, 4, 3, 232]);
            drop(m);
            end_all();
            unload(b"");
        }
    }

    /// A packet that pf must change, whose cluster another mbuf shares, is dropped when there is
    /// no memory for its own.
    #[test]
    fn without_memory_a_scrubbed_packet_is_dropped() {
        let n = Net::new();
        load(b"", &[pass().with(|w| w.min_ttl = 200)]);
        for room in [true, false] {
            let mut m = mbuf(&udp(&HOST, PA, &US, PB), true);
            let copy = crate::net::mbuf::m_copym(
                &mut m,
                0,
                crate::net::mbuf::M_COPYALL,
                crate::net::mbuf::M_DONTWAIT,
            );
            let before = counted(PFRES_MEMORY);
            if !room {
                fail_pool("mcl2k", 1);
            }
            let v = n.give(PF_IN, m);
            assert_eq!(v.0 == PF_PASS, room);
            assert_eq!(counted(PFRES_MEMORY) - before, u64::from(!room));
            let copy = copy.unwrap();
            assert_eq!(contents(&copy)[8], 64, "the other's is as it was");
        }
    }

    /// The packets of an af-to state leave in the other family, forwarded, if this host forwards.
    #[test]
    fn af_to_sends_the_packet_on() {
        let n = Net::new();
        // fd07::/64 to 10.7.0.0/24, the host's address in the last bytes.
        let mut to = US6;
        to[12..].copy_from_slice(&[10, 7, 0, 5]);
        load(
            b"",
            &[keep(way(pass(), PF_IN)).with(|w| {
                (w.af, w.naf, w.rule_flag) = (AF_INET6, AF_INET, PFRULE_AFTO);
                w.nat.addr.type_ = PF_ADDR_ADDRMASK;
                w.nat.addr.v.set_addr(&PfAddr { addr8: US });
                w.nat.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
            })],
        );
        let b = udp(&HOST6, PA, &to, PB);
        let refusals = || IPCOUNTERS.read()[IpstatCounters::IpsCantforward as usize];
        let before = refusals();
        ip_forwarding.store(0, Ordering::Relaxed);
        let v = n.test(PF_IN, &b);
        assert_eq!((v.0, v.1.is_some()), (PF_DROP, true));
        assert_eq!(refusals(), before + 1);
        assert!(n.wire.take().is_empty());
        ip_forwarding.store(1, Ordering::Relaxed);
        assert!(taken(n.test(PF_IN, &b)));
        ip_forwarding.store(0, Ordering::Relaxed);
        let got = n.wire.take();
        assert_eq!(got.len(), 1);
        let p = &got[0].0;
        assert_eq!((p[0], &p[12..16], &p[16..20]), (0x45, &US[..4], &HOST[..4]));
        assert_eq!(p[28..], b"data"[..]);
        let sts = listed();
        assert_eq!(sts[0].packets.each_ref().map(|c| c.get()), [2, 0]);
        // Passed, as the family they came in (docs/OPENBSD_BUGS.md, 869).
        assert_eq!(n.counts(1, 0), [2, 0]);
    }

    /// The first packet of an af-to state leaves as the next ones do, also when nothing above its
    /// addresses changes, and the message that ICMP does not have is dropped, with nothing made
    /// for it (docs/OPENBSD_BUGS.md, 868).
    #[test]
    fn the_first_packet_of_an_af_to_state_is_translated_or_dropped() {
        const GRE: u8 = 47;
        let n = Net::new();
        let mut to = US6;
        to[12..].copy_from_slice(&[10, 7, 0, 5]);
        let r = load(
            b"",
            &[keep(way(pass(), PF_IN)).with(|w| {
                (w.af, w.naf) = (AF_INET6, AF_INET);
                w.rule_flag = PFRULE_AFTO | PFRULE_SRCTRACK;
                w.nat.addr.type_ = PF_ADDR_ADDRMASK;
                w.nat.addr.v.set_addr(&PfAddr { addr8: US });
                w.nat.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
            })],
        );
        ip_forwarding.store(1, Ordering::Relaxed);
        let whole = [0, 0, 8, 0, 1, 2, 3, 4, 5];
        for data in [&whole[..], &whole[..4]] {
            let b = ip(AF_INET6, GRE, &HOST6, &to, data);
            for _ in 0..2 {
                assert!(taken(n.test(PF_IN, &b)));
                let got = n.wire.take();
                let p = &got[0].0;
                assert_eq!(got.len(), 1);
                assert_eq!((p[0], p[8], p[9]), (0x45, 63, GRE));
                assert_eq!(
                    usize::from(u16::from_be_bytes([p[2], p[3]])),
                    20 + data.len()
                );
                assert_eq!((&p[12..16], &p[16..20]), (&US[..4], &HOST[..4]));
                let mut summed = p.clone();
                sum4(&mut summed);
                assert_eq!(*p, summed);
                assert_eq!(p[20..], b[40..]);
            }
        }
        // The two ports as they were.
        assert!(taken(n.test(PF_IN, &udp(&HOST6, PA, &to, PB))));
        let got = n.wire.take();
        assert_eq!(got[0].0[20..24], udp(&HOST6, PA, &to, PB)[40..44]);
        // An echo has its counterpart; a node information query (RFC 4620) has none.
        let query = |t: u8| ip(AF_INET6, ICMP6, &HOST6, &to, &[t, 0, 0, 0, 0, 7, 0, 1]);
        assert!(taken(n.test(PF_IN, &query(128))));
        assert_eq!(n.wire.take()[0].0[20], 8);
        let made = || {
            (
                out(),
                listed().len(),
                r[0].states_cur(),
                r[0].run.get(&*pf_lock()).states_tot.get(),
                r[0].packets[0].get(),
                n.counts(1, 0),
            )
        };
        let before = made();
        assert_eq!((before.1, before.2), (3, 3));
        assert!(refused(n.test(PF_IN, &query(139))));
        ip_forwarding.store(0, Ordering::Relaxed);
        assert!(n.wire.take().is_empty());
        let mut after = before;
        after.5[1] += 1;
        assert_eq!(made(), after);
    }

    /// IPv6 rules by the source's prefix, and an echo's state: a reply comes in after its
    /// request went out, and only the one with its identifier.
    #[test]
    fn ipv6_rules_by_prefix_and_the_state_of_an_echo() {
        let n = Net::new();
        let mut prefix = [0; 16];
        prefix[..6].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 1]);
        let mut mask = [0; 16];
        mask[..6].fill(0xff);
        let quick6 = |s: Spec| {
            s.with(|w| {
                w.quick = 1;
                w.af = AF_INET6;
            })
        };
        load(
            b"",
            &[
                quick6(way(pass(), PF_IN)).with(|w| {
                    w.src.addr.type_ = PF_ADDR_ADDRMASK;
                    w.src.addr.v.set_addr(&PfAddr { addr8: prefix });
                    w.src.addr.v.set_mask(&PfAddr { addr8: mask });
                }),
                quick6(keep(way(pass(), PF_OUT))).with(|w| w.proto = ICMP6),
                quick6(way(block(), PF_IN)),
            ],
        );
        let echo = |t: u8, id: u8, a, b| ip(AF_INET6, ICMP6, a, b, &[t, 0, 0, 0, 0, id, 0, 1]);

        let mut inside = prefix;
        inside[15] = 5;
        let mut outside = inside;
        outside[5] = 2;
        passed(n.test(PF_IN, &echo(128, 7, &inside, &US6)));
        assert!(refused(n.test(PF_IN, &echo(128, 7, &outside, &US6))));

        let reply = echo(129, 9, &HOST6, &US6);
        assert!(refused(n.test(PF_IN, &reply)));
        assert!(listed().is_empty());
        passed(n.test(PF_OUT, &echo(128, 9, &US6, &HOST6)));
        assert_eq!(listed().len(), 1);
        passed(n.test(PF_IN, &reply));
        assert!(refused(n.test(PF_IN, &echo(129, 8, &HOST6, &US6))));
        let st = listed();
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].packets.each_ref().map(|c| c.get()), [1, 1]);
    }

    /// What an af-to rule passes without making a state is dropped, and does not go on in the
    /// family it came in (docs/OPENBSD_BUGS.md, 868): by the reason `match` alone, or, of a
    /// fragment, `fragment` after it, as every one that the rules drop. The same rule without
    /// af-to passes it. An echo reply is the `no state` rule's alone: one that keeps state does
    /// not match an answer, and the default rule passes it.
    #[test]
    fn af_to_drops_what_makes_no_state() {
        const FRAGMENT: u8 = 44;
        let n = Net::new();
        let mut to = US6;
        to[12..].copy_from_slice(&[10, 7, 0, 5]);
        let six = |proto, data: &[u8]| ip(AF_INET6, proto, &HOST6, &to, data);
        let datagram = udp(&HOST6, PA, &to, PB);
        // About a datagram that no state has.
        let mut error = std::vec![1, 0, 0, 0, 0, 0, 0, 0];
        error.extend(udp(&to, PB, &HOST6, PA));
        let mut first = std::vec![17, 0, 0, 1, 0, 0, 0, 9];
        first.extend(&datagram[40..]);
        let mut next = first.clone();
        next[3] = 16;
        let kept = [
            ("an ICMP error", six(ICMP6, &error)),
            ("a first fragment", six(FRAGMENT, &first)),
            ("a last fragment", six(FRAGMENT, &next)),
        ];
        let echo = |t: u8| six(ICMP6, &[t, 0, 0, 0, 0, 7, 0, 1]);
        let all = kept.clone().into_iter().chain([
            ("a datagram", datagram),
            ("an echo", echo(128)),
            ("an echo reply", echo(129)),
            ("a tunnel's", six(47, &[0, 0, 8, 0, 1, 2, 3, 4])),
        ]);
        let all: Vec<_> = all.collect();
        ip_forwarding.store(1, Ordering::Relaxed);
        for afto in [true, false] {
            for (rule, packets) in [
                (keep(way(pass(), PF_IN)), &kept[..]),
                (way(pass(), PF_IN), &all[..]),
            ] {
                load(
                    b"",
                    &[rule.with(|w| {
                        w.af = AF_INET6;
                        if afto {
                            (w.naf, w.rule_flag) = (AF_INET, PFRULE_AFTO);
                            w.nat.addr.type_ = PF_ADDR_ADDRMASK;
                            w.nat.addr.v.set_addr(&PfAddr { addr8: US });
                            w.nat.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
                        }
                    })],
                );
                for (what, b) in packets {
                    let reasons = || core::array::from_fn::<_, PFRES_MAX, _>(|i| counted(i as u16));
                    let (mut before, [passes, drops]) = (reasons(), n.counts(1, 0));
                    let v = n.test(PF_IN, b);
                    assert_eq!(v.1.is_none(), afto, "{what}");
                    assert_eq!(v.0, if afto { PF_DROP } else { PF_PASS }, "{what}");
                    before[usize::from(PFRES_MATCH)] += 1;
                    let fragment = what.ends_with("fragment");
                    before[usize::from(PFRES_FRAG)] += u64::from(afto && fragment);
                    assert_eq!(reasons(), before, "{what}");
                    let is = [passes + u64::from(!afto), drops + u64::from(afto)];
                    assert_eq!(n.counts(1, 0), is, "{what}");
                    assert!(n.wire.take().is_empty(), "{what}");
                    assert!(listed().is_empty(), "{what}");
                }
                unload(b"");
            }
        }
        ip_forwarding.store(0, Ordering::Relaxed);
    }

    /// `reply-to` sends a state's answers to its next hop, but not a neighbor advertisement, which
    /// goes to who asked (docs/OPENBSD_BUGS.md, 882).
    #[test]
    fn an_advertisement_does_not_follow_reply_to() {
        let n = Net::new();
        let gw = {
            let mut a = US6;
            a[15] = 9;
            a
        };
        load(
            b"",
            &[keep(way(pass(), PF_IN)).with(|w| {
                w.rt = sysdefs::net::pfvar::PF_REPLYTO;
                w.route.addr.type_ = PF_ADDR_ADDRMASK;
                w.route.addr.v.set_addr(&PfAddr { addr8: gw });
                w.route.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
                w.af = AF_INET6;
            })],
        );
        let echo = |t: u8, a, b| ip(AF_INET6, ICMP6, a, b, &[t, 0, 0, 0, 0, 7, 0, 1]);
        passed(n.test(PF_IN, &echo(128, &HOST6, &US6)));
        assert!(taken(n.test(PF_OUT, &echo(129, &US6, &HOST6))));
        let got = n.wire.take();
        assert_eq!((got.len(), &got[0].1[8..24]), (1, &gw[..]));

        // The solicitation goes to the group of the address, a hop limit of 255 on both.
        let nd = |t: u8, flags: u8, a: &[u8; 16], b: &[u8; 16]| {
            let mut p = std::vec![t, 0, 0, 0, flags, 0, 0, 0];
            p.extend(US6);
            let mut b = ip(AF_INET6, ICMP6, a, b, &p);
            b[7] = 255;
            b
        };
        let mut group = [0; 16];
        (group[0], group[1], group[11], group[12], group[15]) = (0xff, 2, 1, 0xff, 1);
        passed(n.test(PF_IN, &nd(135, 0, &HOST6, &group)));
        let advert = nd(136, 0x60, &US6, &HOST6);
        let before = listed().len();
        let m = passed(n.test(PF_OUT, &advert));
        assert_eq!(contents(&m), advert);
        assert!(n.wire.take().is_empty());
        let st = listed();
        assert_eq!((st.len(), before), (2, 2), "by its solicitation's state");
        assert_eq!(st[1].packets.each_ref().map(|c| c.get()), [1, 1]);
    }

    /// pf with pfsync(4), which holds back the first packet of each state that goes out.
    struct Deferring {
        // It goes down before pf's end.
        sync: crate::net::if_pfsync::tests::Deferring,
        n: Net,
        _turns: [std::sync::MutexGuard<'static, ()>; 2],
    }

    impl Deferring {
        fn new() -> Self {
            let _turns = crate::net::if_pfsync::tests::turns();
            let n = Net::new();
            let sync = crate::net::if_pfsync::tests::Deferring::new();
            Self { sync, n, _turns }
        }

        /// The peers have every state: how many packets still waited, and what left for whom, the
        /// checksum of an IPv4 header, which is right, back to the 0 it came with.
        fn release(&self) -> (usize, Vec<(Vec<u8>, Vec<u8>)>) {
            let n = self.sync.waiting().len();
            for st in listed() {
                self.sync.acked(&st);
            }
            assert!(self.sync.waiting().is_empty());
            let mut sent = self.n.wire.take();
            for (b, _) in sent.iter_mut().filter(|(b, _)| b[0] == 0x45) {
                let words = b[..20].chunks(2);
                let sum: u32 = words.map(|w| u32::from(w[0]) << 8 | u32::from(w[1])).sum();
                assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
                b[10..12].fill(0);
            }
            (n, sent)
        }
    }

    /// The rule `s` that sends its packets, or copies of them, to 10.7.0.9.
    fn to_gateway(s: Spec, rt: u8) -> Spec {
        s.with(|w| {
            (w.rt, w.af, w.route.addr.type_) = (rt, AF_INET, PF_ADDR_ADDRMASK);
            w.route.addr.v.set_addr(&addr4([10, 7, 0, 9]));
            w.route.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
        })
    }

    /// The first packet of a state waits for pfsync's peers with its rule's queue, counted as the
    /// one that passes that it is; one for divert(4) goes there, and does not wait
    /// (docs/OPENBSD_BUGS.md, 923). The packets after it do not wait, and pfsync is told of them.
    #[test]
    fn a_first_packet_waits_as_one_that_passes() {
        let g = Deferring::new();
        let b = udp(&US, PA, &HOST, PB);
        let r = load(b"", &[keep(pass()).with(|w| (w.qid, w.pqid) = (11, 12))]);
        // Not one that comes in.
        passed(g.n.test(PF_IN, &udp(&HOST, 9, &US, PB)));
        assert!(g.sync.waiting().is_empty());
        assert!(taken(g.n.test(PF_OUT, &b)));
        assert_eq!(g.sync.waiting(), [11]);
        assert!(g.n.wire.take().is_empty());
        assert_eq!(g.n.counts(0, 1), [1, 0]);
        assert_eq!(r[0].packets.each_ref().map(|c| c.get()), [1, 1]);
        let st = listed().pop().unwrap();
        assert_eq!(st.packets.each_ref().map(|c| c.get()), [1, 0]);
        let m = passed(g.n.test(PF_OUT, &b));
        assert_eq!(m.m_pkthdr().pf.qid.get(), 11);
        assert_eq!(g.sync.waiting().len(), 1);
        assert!(g.sync.tells(&st));
        let (n, sent) = g.release();
        assert_eq!((n, sent.len(), &sent[0].1[4..8]), (1, 1, &HOST[..4]));
        assert_eq!(sent[0].0, b);
        drop((m, st));
        end_all();
        unload(b"");

        let r = load(
            b"",
            &[keep(pass())
                .with(|w| (w.divert.type_, w.divert.port) = (PF_DIVERT_PACKET, port(700)))],
        );
        let seen = || DIVCOUNTERS.read()[DivstatCounters::DivsIpackets as usize];
        let before = seen();
        assert!(taken(g.n.test(PF_OUT, &b)));
        assert_eq!(seen(), before + 1);
        assert!(g.sync.waiting().is_empty() && g.n.wire.take().is_empty());
        assert_eq!(g.n.counts(0, 1), [3, 0]);
        assert_eq!(r[0].packets[1].get(), 1);
    }

    /// `dup-to` copies the first packet too, once, at once, also when there is no memory for it
    /// to wait (docs/OPENBSD_BUGS.md, 924); `route-to` sends it when it has waited, or at once
    /// when it cannot.
    #[test]
    fn a_first_packet_that_waits_goes_where_its_state_says() {
        use sysdefs::net::pfvar::{PF_DUPTO, PF_ROUTETO};
        let g = Deferring::new();
        let b = udp(&US, PA, &HOST, PB);
        let to = |v: &[(Vec<u8>, Vec<u8>)]| -> Vec<u8> { v.iter().map(|p| p.1[7]).collect() };
        for (rt, room, now, later) in [
            (PF_DUPTO, true, &[9][..], &[5][..]),
            (PF_DUPTO, false, &[9], &[]),
            (PF_ROUTETO, true, &[], &[9]),
            (PF_ROUTETO, false, &[9], &[]),
        ] {
            load(b"", &[to_gateway(keep(way(pass(), PF_OUT)), rt)]);
            if !room {
                fail_pool("pfdefer", 1);
            }
            let v = g.n.test(PF_OUT, &b);
            fail_pool("", 0);
            // Without memory the packet is the caller's again, but for one that was routed.
            assert_eq!((v.0, v.1.is_some()), (PF_PASS, !room && rt == PF_DUPTO));
            assert_eq!(to(&g.n.wire.take()), now, "{rt} {room}");
            let (n, sent) = g.release();
            assert_eq!(
                (n, to(&sent)),
                (usize::from(room), later.to_vec()),
                "{rt} {room}"
            );
            for p in &sent {
                assert_eq!(p.0, b, "{rt} {room}");
            }
            drop(v);
            end_all();
            unload(b"");
        }
    }

    /// The first packet that an inbound `route-to` sends on does not wait at the interface it
    /// leaves by: pfsync would send it by the routing table (docs/OPENBSD_BUGS.md, 953).
    #[test]
    fn a_packet_that_pf_routes_does_not_wait() {
        use sysdefs::net::pfvar::PF_ROUTETO;
        let g = Deferring::new();
        load(
            b"",
            &[
                to_gateway(keep(way(pass(), PF_IN)), PF_ROUTETO),
                keep(way(pass(), PF_OUT)),
            ],
        );
        let far = [10, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        g.sync.soon();
        assert!(taken(g.n.test(PF_IN, &udp(&HOST, PA, &far, PB))));
        assert!(g.sync.waiting().is_empty() && g.sync.soon());
        let sent = g.n.wire.take();
        assert_eq!((sent.len(), &sent[0].1[4..8]), (1, &[10, 7, 0, 9][..]));
        assert_eq!(listed().len(), 2);
    }

    /// Where nothing is forwarded but what IPsec brought, a packet that came in clear does not
    /// wait: it is its caller's, who refuses it, and pfsync would send it
    /// (docs/OPENBSD_BUGS.md, 954).
    #[test]
    fn a_packet_that_is_not_to_be_forwarded_does_not_wait() {
        let g = Deferring::new();
        load(b"", &[keep(pass())]);
        let mut port = PA;
        for (a, b, sysctl) in [
            (&US, &HOST, &ip_forwarding),
            (&US6, &HOST6, &IP6_FORWARDING),
        ] {
            let was = sysctl.load(Ordering::Relaxed);
            for (forwarding, fwdir, ipsec, waits) in [
                (2, PF_FWD, false, false),
                (2, PF_FWD, true, true),
                (2, PF_OUT, false, true),
                (1, PF_FWD, false, true),
            ] {
                sysctl.store(forwarding, Ordering::Relaxed);
                port += 1;
                let m = mbuf(&udp(a, port, b, PB), true);
                if ipsec {
                    m.m_pkthdr().ph_tagsset.set(PACKET_TAG_IPSEC_IN_DONE);
                }
                g.sync.soon();
                let v = g.n.give(fwdir, m);
                assert!(g.sync.soon());
                assert_eq!((v.0, v.1.is_none()), (PF_PASS, waits));
                assert_eq!(g.sync.waiting().len(), usize::from(waits));
                g.release();
            }
            sysctl.store(was, Ordering::Relaxed);
        }
        assert_eq!(listed().len(), 8);
    }

    /// A packet on enc(4) does not wait, this host's or one it forwards: its caller has the SA that
    /// protects it, and pfsync would look for another by the source that `nat-to` gave it, and
    /// send it in clear for want of one (docs/OPENBSD_BUGS.md, 961). pfsync tells of its state.
    #[test]
    fn a_packet_on_enc_does_not_wait() {
        let g = Deferring::new();
        let was = g.n.ifp.if_type.get();
        let nat = keep(way(pass(), PF_OUT)).nat([10, 10, 10, 1], 0);
        load(b"", &[keep(pass()), nat.with(|w| w.af = AF_INET)]);
        let mut port = PA;
        for (type_, waits) in [(IFT_ENC, false), (was, true)] {
            g.n.ifp.if_type.set(type_);
            for (a, b) in [(&US, &HOST), (&US6, &HOST6)] {
                for fwdir in [PF_OUT, PF_FWD] {
                    port += 1;
                    g.sync.soon();
                    let v = g.n.test(fwdir, &udp(a, port, b, PB));
                    assert_eq!((v.0, v.1.is_none()), (PF_PASS, waits));
                    assert_eq!(g.sync.waiting().len(), usize::from(waits));
                    let st = listed().pop().unwrap();
                    assert!(g.sync.tells(&st) && g.sync.soon());
                    if let Some(m) = &v.1 {
                        // Its caller's, for the SA it has: as pf changed it, and not pf's own.
                        assert_eq!(m.m_pkthdr().pf.flags.get() & PF_TAG_GENERATED, 0);
                        if af_of(a) == AF_INET {
                            assert_eq!(m.data()[12..16], [10, 10, 10, 1]);
                        }
                    }
                    assert!(g.n.wire.take().is_empty());
                    drop((v, st));
                    g.release();
                }
            }
        }
        assert_eq!(listed().len(), 8);
    }

    /// The verdict on `m`, a first packet that passes: whether it waits, or is its caller's with
    /// its state told at once. Nothing waits after it.
    fn waits(g: &Deferring, fwdir: u8, m: MbufBox) -> bool {
        m.m_pkthdr().ph_ifidx.set(g.n.ifp.if_index.get());
        g.sync.soon();
        let v = g.n.give(fwdir, m);
        assert_eq!(v.0, PF_PASS);
        let waits = v.1.is_none();
        assert_eq!(g.sync.waiting().len(), usize::from(waits));
        assert!(g.sync.soon());
        assert!(g.n.wire.take().is_empty());
        drop(v);
        g.release();
        waits
    }

    /// A packet to or from a link-local address does not wait: pfsync would look for its route
    /// without the interface, which the address no longer says (docs/OPENBSD_BUGS.md, 993).
    #[test]
    fn a_packet_of_a_link_local_address_does_not_wait() {
        let g = Deferring::new();
        load(b"", &[keep(pass())]);
        let near = |last| {
            let mut a = [0; 16];
            (a[0], a[1], a[15]) = (0xfe, 0x80, last);
            a
        };
        let mut ll4 = HOST;
        (ll4[0], ll4[1]) = (0xfe, 0x80);
        for (a, b, want) in [
            (US6, near(5), false),
            (near(1), HOST6, false),
            (near(1), near(5), false),
            (US6, HOST6, true),
            // The same first bytes are no address of that kind in IPv4's.
            (US, ll4, true),
        ] {
            let m = mbuf(&udp(&a, PA, &b, PB), true);
            assert_eq!(waits(&g, PF_OUT, m), want, "{a:?} {b:?}");
        }
        assert_eq!(listed().len(), 5);
    }

    /// A packet to be forwarded that is longer than the interface takes does not wait, unless it is
    /// of IPv4 without `IP_DF`, which who sends it cuts, nor one that pf joined from IPv6
    /// fragments: its caller answers the sender, or cuts it as it came, which pfsync does not
    /// (docs/OPENBSD_BUGS.md, 994). This host's own do.
    #[test]
    fn a_forwarded_packet_too_long_for_the_way_out_does_not_wait() {
        let g = Deferring::new();
        load(b"", &[keep(pass())]);
        let mut port = PA;
        let was = g.n.ifp.if_mtu.get();
        for (a, b, df) in [
            (&US, &HOST, false),
            (&US, &HOST, true),
            (&US6, &HOST6, false),
        ] {
            let cut = af_of(a) == AF_INET && !df;
            for (over, fwdir, want) in [(0, PF_FWD, true), (1, PF_FWD, cut), (1, PF_OUT, true)] {
                port += 1;
                let mut b = udp(a, port, b, PB);
                if df {
                    b[6] |= 0x40;
                    sum4(&mut b);
                }
                g.n.ifp.if_mtu.set(b.len() as u32 - over);
                assert_eq!(waits(&g, fwdir, mbuf(&b, true)), want, "{over} {fwdir}");
            }
        }
        g.n.ifp.if_mtu.set(was);
        for (a, b, fwdir, want) in [
            (&US6, &HOST6, PF_FWD, false),
            (&US6, &HOST6, PF_OUT, true),
            // One of IPv4 is cut by who sends it, whoever that is.
            (&US, &HOST, PF_FWD, true),
        ] {
            port += 1;
            let mut m = mbuf(&udp(a, port, b, PB), true);
            let tag = m_tag_get(PACKET_TAG_PF_REASSEMBLED, 8, M_NOWAIT).expect("a tag");
            m_tag_prepend(&mut m, tag);
            assert_eq!(waits(&g, fwdir, m), want, "{fwdir}");
        }
        assert_eq!(listed().len(), 12);
    }

    /// This host's own packet does not wait while IPsec has flows: its socket may bypass them, as
    /// an IKE daemon's does, and pfsync would not know (docs/OPENBSD_BUGS.md, 995). One that is
    /// forwarded has no socket, and waits.
    #[test]
    fn a_packet_of_this_host_does_not_wait_while_there_are_flows() {
        let g = Deferring::new();
        load(b"", &[keep(pass())]);
        let mut port = PA;
        for (flows, fwdir, want) in [(0, PF_OUT, true), (1, PF_OUT, false), (1, PF_FWD, true)] {
            for (a, b) in [(&US, &HOST), (&US6, &HOST6)] {
                port += 1;
                let m = mbuf(&udp(a, port, b, PB), true);
                IPSEC_IN_USE.fetch_add(flows, Ordering::Relaxed);
                let waited = waits(&g, fwdir, m);
                IPSEC_IN_USE.fetch_sub(flows, Ordering::Relaxed);
                assert_eq!(waited, want, "{flows} {fwdir}");
            }
        }
        assert_eq!(listed().len(), 6);
    }

    /// A datagram that pf joined is cut again, as it came, when it is forwarded.
    #[test]
    fn a_forwarded_datagram_is_cut_as_it_came() {
        let n = Net::new();
        PF_STATUS.reass.set(1);
        load(b"", &[pass()]);
        let frag = |off: u16, more: bool, data: &[u8]| {
            let mut p = std::vec![UDP, 0, 0, 0, 0, 0, 0, 9];
            p[2..4].copy_from_slice(&(off | u16::from(more)).to_be_bytes());
            p.extend(data);
            let mut b = ip(AF_INET6, 44, &HOST6, &US6, &p);
            // It put a checksum where the offset is.
            b[42..44].copy_from_slice(&p[2..4]);
            b
        };
        let udp = [
            0, 7, 0, 9, 0, 24, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9, 9, 9, 9, 9,
        ];
        assert!(taken(n.test(PF_IN, &frag(0, true, &udp[..16]))));
        let m = passed(n.test(PF_IN, &frag(16, false, &udp[16..])));
        assert_eq!(contents(&m).len(), 40 + 24);
        let v = n.give(PF_OUT, m);
        let m = passed(v);
        // This host's own is left whole; a forwarded one is not, by a host that is a router.
        let was = IP6_FORWARDING.swap(1, Ordering::Relaxed);
        let v = n.give(PF_FWD, m);
        IP6_FORWARDING.store(was, Ordering::Relaxed);
        assert!(taken(v));
        // The two pieces, each with its fragment header.
        let pieces: Vec<_> = n
            .wire
            .take()
            .into_iter()
            .filter(|(b, _)| b[6] == 44)
            .collect();
        assert_eq!(pieces.len(), 2);
        drop(sent());

        // Nor is one that a rule sends elsewhere: its next hop has it in the pieces it came in.
        end_all();
        unload(b"");
        let mut gw = US6;
        gw[15] = 9;
        load(
            b"",
            &[keep(way(pass(), PF_IN)).with(|w| {
                w.rt = sysdefs::net::pfvar::PF_ROUTETO;
                w.route.addr.type_ = PF_ADDR_ADDRMASK;
                w.route.addr.v.set_addr(&PfAddr { addr8: gw });
                w.route.addr.v.set_mask(&PfAddr { addr8: [0xff; 16] });
                w.af = AF_INET6;
            })],
        );
        for (off, more, data) in [(0, true, &udp[..16]), (16, false, &udp[16..])] {
            assert!(taken(n.test(PF_IN, &frag(off, more, data))));
        }
        let got = n.wire.take();
        assert_eq!(got.len(), 2);
        let at = |b: &[u8]| u16::from_be_bytes([b[42], b[43]]);
        assert_eq!([at(&got[0].0), at(&got[1].0)], [1, 16]);
        let data: Vec<u8> = got.iter().flat_map(|(b, _)| b[48..].to_vec()).collect();
        assert_eq!(data, udp);
        for (b, to) in &got {
            assert_eq!((b[6], b[7]), (44, 63));
            assert_eq!(to[8..24], gw);
        }
    }
}
/* </TESTS> */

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
//! What pf's rule evaluation asks of a packet beside the walk itself (`pf.c`, N8.5g1): the
//! window scale and the segment size in a TCP segment's options, the segment size a route
//! allows, the initial sequence number of a modulated connection,
//! the credentials of the packet's socket,
//! the packet's tag against a rule's, what the matching rules ask to be done
//! ([`PfRuleActions`]), the rewrite of a translated packet, and the TCP checksum.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! Upstream: sys/net/pfvar.h @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//! LZ: sys/net/pfvar.rs@e8249449d905
//!
//! ## Deviations
//! - A packet pf has already given away has no options (`pf_get_wscale`, `pf_get_mss`
//!   answer 0); the C dereferences its `m`. No caller asks for one.
//! - A packet whose header is not TCP has no options either, and one whose header is neither
//!   TCP nor UDP has ports of 0 (`hdr_ports`); the C reads whatever its header union holds.
//!   No caller asks: `pf_setup_pdesc` fills the header of `virtual_proto`.
//! - A control block found without a socket answers with nobody's ids; the C dereferences its
//!   `inp_socket`, which a block on a table always has.
//! - `pf_check_tcp_cksum` takes its offset and length unsigned and adds them in 64 bits, so a
//!   length past the packet is always a bad checksum; the C's `int` sum could wrap
//!   (`pf.c:7576`). Its one caller passes the descriptor's (`pf.c:5004`), which
//!   `pf_setup_pdesc` has checked against the packet.
//! - `PfRuleActions::log` is written only with the `pflog` feature, as the C's `NPFLOG > 0`
//!   (`pf.c:4440`); LZ, whose pflog(4) is always there, always writes it. The feature is on by
//!   default since the kernel's pflog(4) (N8.5i).
//!
//! ## Redesign
//! - The options are pulled once into a slice of their own length ([`tcp_options`]), which
//!   bounds every read of them; LZ sliced one 40-byte array at each use.
//! - `pf_tcp_secret_ctx`, `pf_tcp_secret_init` and `pf_tcp_iss_off` are one cell of `PF_LOCK`
//!   ([`PfTcpIss`]), opened with the lock's exclusive witness: a set context is an initialised
//!   one. `pf_tcp_secret` is gone: the C keeps the 16 bytes and never reads them again, the
//!   context holds them absorbed. They are drawn into a local that is wiped.
//! - `PF_ASSERT_LOCKED()` and `NET_ASSERT_LOCKED()` are parameters: the functions that need a
//!   lock take its witness, and a caller without one does not compile. `pf_socket_lookup`
//!   takes the net lock's alone: the C asserts pf's too, but touches nothing it guards, and
//!   pflog(4) calls it after `pf_test` gave `PF_LOCK` back (`docs/OPENBSD_BUGS.md` 600).
//! - `pf_socket_lookup` answers `true` where the C answers 1 and `false` where it answers -1;
//!   the caller keeps `pd->lookup.done`, as the C's does.

use core::sync::atomic::Ordering;

use ::crypto::hash::sha2::{SHA512_DIGEST_LENGTH, Sha512Ctx};
use hal::mem::explicit_bzero;
use hal::random::arc4random_buf;
use hal::sync::netlock::NetHeld;
use hal::sync::rwlock::Guarded;
use hal::user::bytes_of;
use sysdefs::base::types::{Gid, SaFamily, Uid};
use sysdefs::net::pfvar::{
    PF_IN, PF_WSCALE_FLAG, PFRULE_SETDELAY, PFSTATE_NODF, PFSTATE_RANDOMID, PFSTATE_SCRUB_TCP,
    PFSTATE_SETPRIO, PFSTATE_SETTOS, PfAddr,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::ICMP6_ECHO_REQUEST;
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, SockaddrIn};
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_icmp::ICMP_ECHO;
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet::tcp::{
    MAX_TCPOPTLEN, TCP_MAX_WINSHIFT, TCPOLEN_MAXSEG, TCPOLEN_WINDOW, TCPOPT_MAXSEG, TCPOPT_WINDOW,
    Tcphdr,
};
use sysdefs::netinet6::in6::SockaddrIn6;

use crate::net::if_::{IfRef, unhandled_af};
use crate::net::mbuf::{M_TCP_CSUM_IN_BAD, M_TCP_CSUM_IN_OK, M_TCP_CSUM_OUT, Mbuf};
use crate::net::pf::cksum::pf_patch_16;
use crate::net::pf::pd::{
    HDR_ICMP_ID, PfLoc, PfPdesc, PfPdescHdr, pf_aneq, pf_find_tcpopt, pf_pull_hdr,
};
use crate::net::pf::pfvar::PfRule;
use crate::net::pf::pfvar_priv::{PF_LOCK, PfWrite};
use crate::net::pf::translate::{pf_translate_a, pf_translate_icmp_af};
use crate::net::proto::SockaddrView;
use crate::net::route::rtalloc;
use crate::netinet::in_pcb::{in_pcblookup, in_pcblookup_listen};
use crate::netinet::in4_cksum::in4_cksum;
use crate::netinet::tcp_subr::TCP_ISS;
use crate::netinet::tcp_usrreq::{tcb6table, tcbtable};
use crate::netinet::tcp_var::{TcpstatCounters, tcpstat_inc};
use crate::netinet::udp_usrreq::{udb6table, udbtable};
use crate::netinet6::in6_cksum::in6_cksum;
use crate::netinet6::in6_pcb::{in6_pcblookup, in6_pcblookup_listen};
use crate::proc::{NO_PID, ProcGlue};

/// The TCP header without its options.
const TH_LEN: usize = size_of::<Tcphdr>();
/// `sizeof(pf_tcp_secret)`.
const SECRET_LEN: usize = 16;

/// `struct pf_rule_actions`: what the rules a packet matched ask to be done with it, each
/// rule's over the earlier ones' ([`pf_rule_to_actions`]). `Default` is the C's `memset`, after
/// which `pf_test_rule` makes `rtableid` the packet's routing domain (`pf.c:4923`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PfRuleActions {
    /// `rtableid`: the routing table; the readers take a negative one for the packet's own.
    pub rtableid: i32,
    /// `qid`: the queue, 0 for none.
    pub qid: u16,
    /// `pqid`: the queue of the packets with low delay, 0 for none.
    pub pqid: u16,
    /// `max_mss`.
    pub max_mss: u16,
    /// `flags`: `PFSTATE_*`.
    pub flags: u16,
    /// `delay`, in milliseconds.
    pub delay: u16,
    /// `log`.
    pub log: u8,
    /// `set_tos`.
    pub set_tos: u8,
    /// `min_ttl`.
    pub min_ttl: u8,
    /// `set_prio`: the priority, and the one for low delay.
    pub set_prio: [u8; 2],
}

/// `pf_tcp_secret_ctx`, `pf_tcp_secret_init` and `pf_tcp_iss_off`. Not `Debug`: the context
/// is the secret.
struct PfTcpIss {
    /// The hash that has absorbed the secret; none before the first use.
    ctx: Option<Sha512Ctx>,
    /// What the calls so far have added: 4,096 each.
    off: u32,
}

/// The secret and the offset of [`pf_tcp_iss`].
static PF_TCP_ISS: Guarded<PfTcpIss> =
    Guarded::new_static(&PF_LOCK, PfTcpIss { ctx: None, off: 0 });

/// `pf_match_tag`: the packet has the rule's tag, or has not and the rule says so. `tag` is
/// the packet's for the whole evaluation: -1 until it is first asked for.
pub fn pf_match_tag(m: &Mbuf, r: &PfRule, tag: &mut i32) -> bool {
    if *tag == -1 {
        *tag = i32::from(m.m_pkthdr().pf.tag.get());
    }
    (i32::from(r.wire.match_tag) == *tag) == (r.wire.match_tag_not == 0)
}

/// The ports of the packet's TCP or UDP header, in network order; 0 for another header, which
/// no caller has.
fn hdr_ports(pd: &PfPdesc<'_>) -> (u16, u16) {
    match &pd.hdr {
        PfPdescHdr::Tcp(th) => (th.th_sport, th.th_dport),
        PfPdescHdr::Udp(uh) => (uh.uh_sport, uh.uh_dport),
        _ => (0, 0),
    }
}

/// `pf_socket_lookup`: the user, the group and the process of the local socket the TCP or UDP
/// packet belongs to, the connected one or else the one that listens, into `pd.lookup`;
/// `false`, and nobody's ids there, when no socket is found. The caller sets `lookup.done`.
///
/// The packet's routing domain is the one it came with: when a rule changes the table while
/// the rules are evaluated, the socket found is not the one the packet ends at.
///
/// The control block tables have locks of their own and the ids go to the caller's descriptor,
/// so pf's lock is not asked for: pflog(4) looks a socket up without it.
pub fn pf_socket_lookup<G: ProcGlue>(_net: &NetHeld<'_>, pd: &mut PfPdesc<'_>) -> bool {
    pd.lookup.uid = Uid::MAX;
    pd.lookup.gid = Gid::MAX;
    pd.lookup.pid = NO_PID;
    let (table, table6) = match i32::from(pd.virtual_proto) {
        IPPROTO_TCP => (tcbtable::<G>(), tcb6table::<G>()),
        IPPROTO_UDP => (udbtable::<G>(), udb6table::<G>()),
        _ => return false,
    };
    // The far end and the near one: the packet's source is ours when it goes out.
    let (sport, dport) = hdr_ports(pd);
    let ((faddr, fport), (laddr, lport)) = if pd.dir == PF_IN {
        ((pd.src, sport), (pd.dst, dport))
    } else {
        ((pd.dst, dport), (pd.src, sport))
    };
    let (faddr, laddr) = (pd.ld_addr(faddr), pd.ld_addr(laddr));
    let rdomain = u32::from(pd.rdomain);
    let inp = match pd.af {
        AF_INET => {
            let (faddr, laddr) = (faddr.v4(), laddr.v4());
            in_pcblookup(table, faddr, fport, laddr, lport, rdomain)
                .or_else(|| in_pcblookup_listen(table, laddr, lport, None, rdomain))
        }
        AF_INET6 => {
            let (faddr, laddr) = (faddr.v6(), laddr.v6());
            in6_pcblookup(table6, &faddr, fport, &laddr, lport, rdomain)
                .or_else(|| in6_pcblookup_listen(table6, &laddr, lport, None, rdomain))
        }
        af => unhandled_af(i32::from(af)),
    };
    let Some(inp) = inp else {
        return false;
    };
    if let Some(so) = inp.socket_opt() {
        let (euid, _, egid, _, cpid) = so.creds();
        pd.lookup.uid = euid;
        pd.lookup.gid = egid;
        pd.lookup.pid = cpid;
    }
    true
}

/// The TCP options of the packet's segment, copied out of it into `buf`: none when the header
/// has fewer than `min` bytes of them, or the packet ends before they do.
fn tcp_options<'b>(
    pd: &PfPdesc<'_>,
    min: u8,
    buf: &'b mut [u8; MAX_TCPOPTLEN],
) -> Option<&'b [u8]> {
    let PfPdescHdr::Tcp(th) = &pd.hdr else {
        return None;
    };
    let olen = (usize::from(th.th_off()) << 2).checked_sub(TH_LEN)?;
    if olen < usize::from(min) {
        return None;
    }
    let opts = buf.get_mut(..olen)?;
    let off = i32::try_from(pd.off).ok()?.checked_add(TH_LEN as i32)?;
    pf_pull_hdr(pd.m.as_deref()?, off, opts, None, pd.af).then_some(&*opts)
}

/// The last option of kind `type_` in `opts` of at least `min` bytes, and what follows it: the
/// C reads every one and keeps the last.
fn last_tcpopt(opts: &[u8], type_: u8, min: u8) -> Option<&[u8]> {
    let mut last = None;
    let mut from = 0;
    while let Some(at) = pf_find_tcpopt(opts, from, type_, min) {
        last = opts.get(at..);
        from = at + usize::from(opts[at + 1]);
    }
    last
}

/// `pf_get_wscale`: the window scale the TCP segment offers, 14 at most, with
/// `PF_WSCALE_FLAG`; 0 when it offers none.
pub fn pf_get_wscale(pd: &PfPdesc<'_>) -> u8 {
    let mut buf = [0; MAX_TCPOPTLEN];
    let opts = tcp_options(pd, TCPOLEN_WINDOW, &mut buf);
    match opts.and_then(|o| last_tcpopt(o, TCPOPT_WINDOW, TCPOLEN_WINDOW)) {
        Some(&[_, _, shift, ..]) => shift.min(TCP_MAX_WINSHIFT) | PF_WSCALE_FLAG,
        _ => 0,
    }
}

/// `pf_get_mss`: the segment size the TCP segment offers; `mssdflt` when its options have
/// none, 0 when it has no room for one.
pub fn pf_get_mss(pd: &PfPdesc<'_>, mssdflt: u16) -> u16 {
    let mut buf = [0; MAX_TCPOPTLEN];
    let Some(opts) = tcp_options(pd, TCPOLEN_MAXSEG, &mut buf) else {
        return 0;
    };
    match last_tcpopt(opts, TCPOPT_MAXSEG, TCPOLEN_MAXSEG) {
        Some(&[_, _, hi, lo, ..]) => u16::from_be_bytes([hi, lo]),
        _ => mssdflt,
    }
}

/// `pf_calc_mss`: the segment size to answer the offer `offer` with towards `addr`: what the
/// interface of its route in table `rtableid` carries, `mssdflt` at least, `offer` at most,
/// and never less than the 64 bytes that hold the largest options.
pub fn pf_calc_mss(
    addr: &PfAddr,
    af: SaFamily,
    rtableid: i32,
    offer: u16,
    mssdflt: u16,
    net: &NetHeld<'_>,
) -> u16 {
    let route = |sa: &[u8]| rtalloc(SockaddrView::new(sa)?, 0, rtableid as u32, net);
    let (hlen, rt) = match af {
        AF_INET => {
            let dst = SockaddrIn {
                sin_len: size_of::<SockaddrIn>() as u8,
                sin_family: AF_INET,
                sin_addr: addr.v4(),
                ..SockaddrIn::default()
            };
            (size_of::<Ip>(), route(bytes_of(&[dst])))
        }
        AF_INET6 => {
            let dst = SockaddrIn6::with_addr(addr.v6());
            (size_of::<Ip6Hdr>(), route(bytes_of(&[dst])))
        }
        _ => (0, None),
    };

    let mut mss = i32::from(mssdflt);
    if let Some(ifp) = rt.as_ref().and_then(|rt| IfRef::get(rt.rt_ifidx.get())) {
        // An MTU smaller than the headers is a negative size here, as in the C.
        let room = ifp.if_mtu.get().wrapping_sub((hlen + TH_LEN) as u32);
        mss = mss.max(room as i32);
    }
    mss.min(i32::from(offer)).max(64) as u16
}

/// The hash of [`pf_tcp_iss`]: `prefix`, which has absorbed the secret, over the packet's
/// routing domain, ports and addresses; its first word as the machine reads it.
pub fn pf_tcp_iss_hash(prefix: &Sha512Ctx, pd: &PfPdesc<'_>) -> u32 {
    let (sport, dport) = hdr_ports(pd);
    // The C's struct copy: `prefix` holds the secret, so it is copied in place.
    let mut ctx = Sha512Ctx::default();
    ctx.clone_from(prefix);
    ctx.update(&pd.rdomain.to_ne_bytes());
    ctx.update(&sport.to_ne_bytes());
    ctx.update(&dport.to_ne_bytes());
    let alen = match pd.af {
        AF_INET => 4,
        AF_INET6 => 16,
        _ => 0,
    };
    if alen != 0 {
        ctx.update(&pd.ld_addr(pd.src).addr8[..alen]);
        ctx.update(&pd.ld_addr(pd.dst).addr8[..alen]);
    }
    // `finalize` wipes the context, whose buffer still holds the secret.
    let mut digest = [0u8; SHA512_DIGEST_LENGTH];
    ctx.finalize(&mut digest);
    let [a, b, c, d, ..] = digest;
    u32::from_ne_bytes([a, b, c, d])
}

/// `pf_tcp_iss`: the initial sequence number pf gives a connection whose numbers it
/// modulates: a keyed hash of the connection, the host's own `tcp_iss` and 4,096 more at each
/// call, so a peer that sees some cannot tell the next.
pub fn pf_tcp_iss(w: &mut PfWrite, pd: &PfPdesc<'_>) -> u32 {
    let iss = PF_TCP_ISS.get_mut(&mut **w);
    let ctx = match &mut iss.ctx {
        Some(ctx) => ctx,
        none => {
            // Keyed in its cell: no copy that holds the secret is left on the stack.
            let ctx = none.insert(Sha512Ctx::new());
            let mut secret = [0; SECRET_LEN];
            arc4random_buf(&mut secret);
            ctx.update(&secret);
            explicit_bzero(&mut secret);
            ctx
        }
    };
    iss.off = iss.off.wrapping_add(4096);
    pf_tcp_iss_hash(ctx, pd)
        .wrapping_add(TCP_ISS.load(Ordering::Relaxed))
        .wrapping_add(iss.off)
}

/// `pf_rule_to_actions`: adds to `a` what the matching rule `r` asks for: its values over the
/// earlier rules', its flags and its log bits beside theirs.
pub fn pf_rule_to_actions(r: &PfRule, a: &mut PfRuleActions) {
    let w = &r.wire;
    // The queue ids are 16 bits everywhere but in the rule.
    if w.qid != 0 {
        a.qid = w.qid as u16;
    }
    if w.pqid != 0 {
        a.pqid = w.pqid as u16;
    }
    if w.rtableid >= 0 {
        a.rtableid = w.rtableid;
    }
    #[cfg(feature = "pflog")]
    {
        a.log |= w.log;
    }
    if w.scrub_flags & PFSTATE_SETTOS != 0 {
        a.set_tos = w.set_tos;
    }
    if w.min_ttl != 0 {
        a.min_ttl = w.min_ttl;
    }
    if w.max_mss != 0 {
        a.max_mss = w.max_mss;
    }
    a.flags |= w.scrub_flags
        & (PFSTATE_NODF | PFSTATE_RANDOMID | PFSTATE_SETTOS | PFSTATE_SCRUB_TCP | PFSTATE_SETPRIO);
    if w.scrub_flags & PFSTATE_SETPRIO != 0 {
        a.set_prio = w.set_prio;
    }
    if r.rule_flag.load(Ordering::Relaxed) & PFRULE_SETDELAY != 0 {
        a.delay = w.delay;
    }
}

/// `pf_translate`: the packet's ports, or the id of its echo, and its addresses become the
/// ones given (network order); the number of rewrites, each with its checksum. A packet that
/// changes family (`af-to`) has its ICMP header made the other family's here and keeps its
/// addresses, which `pf_translate_af` replaces with the network header. 0 for an ICMP message
/// that is not of its family or that the other family does not have.
///
/// `virtual_type` is the packet's query as [`pf_icmp_mapping`] answers it, `icmp_dir` the side
/// of the query it is. The caller has made the packet writable ([`PfPdesc::make_writable`]).
///
/// [`pf_icmp_mapping`]: crate::net::pf::translate::pf_icmp_mapping
pub fn pf_translate(
    pd: &mut PfPdesc<'_>,
    saddr: &PfAddr,
    sport: u16,
    daddr: &PfAddr,
    dport: u16,
    virtual_type: u16,
    icmp_dir: u8,
) -> u32 {
    let mut rewrite = 0;
    let afto = pd.af != pd.naf;

    if afto || pf_aneq(daddr, &pd.ld_addr(pd.dst), pd.af) {
        pd.destchg = 1;
    }

    let proto = i32::from(pd.proto);
    match proto {
        IPPROTO_TCP | IPPROTO_UDP => {
            let (sp, dp) = (pd.sport, pd.dport);
            rewrite += pf_patch_16(pd, sp, sport);
            rewrite += pf_patch_16(pd, dp, dport);
        }
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            // The family the message belongs to, the other one's and its protocol, the echo.
            let (af, naf, nproto, echo) = if proto == IPPROTO_ICMP {
                (AF_INET, AF_INET6, IPPROTO_ICMPV6, ICMP_ECHO)
            } else {
                (AF_INET6, AF_INET, IPPROTO_ICMP, ICMP6_ECHO_REQUEST)
            };
            if pd.af != af {
                return 0;
            }
            if afto {
                if !pf_translate_icmp_af(pd, naf, None) {
                    return 0;
                }
                pd.proto = nproto as u8;
                rewrite = 1;
            }
            if virtual_type == u16::from(echo).to_be() {
                let id = if icmp_dir == PF_IN { sport } else { dport };
                rewrite += pf_patch_16(pd, PfLoc::Hdr(HDR_ICMP_ID), id);
            }
        }
        _ => {}
    }

    if !afto {
        let (src, dst) = (pd.src, pd.dst);
        rewrite += pf_translate_a(pd, src, saddr);
        rewrite += pf_translate_a(pd, dst, daddr);
    }
    rewrite
}

/// `pf_check_tcp_cksum`: the checksum of the TCP segment at `off` of the packet, `len` bytes
/// with its header, is bad (the C's 1). What the interface found is believed, a checksum the
/// interface has yet to compute is good, and what is computed here is recorded in the mbuf.
pub fn pf_check_tcp_cksum(m: &Mbuf, off: u32, len: u32, af: SaFamily) -> bool {
    let h = m.m_pkthdr();
    let flags = h.csum_flags.get();
    if flags & (M_TCP_CSUM_IN_OK | M_TCP_CSUM_OUT) != 0 {
        return false;
    }
    if flags & M_TCP_CSUM_IN_BAD != 0
        || (off as usize) < size_of::<Ip>()
        || i64::from(h.len.get()) < i64::from(off) + i64::from(len)
    {
        return true;
    }

    // It is computed here.
    tcpstat_inc(TcpstatCounters::TcpsInswcsum);
    let first = m.data().len();
    let sum = match af {
        AF_INET => {
            if first < size_of::<Ip>() {
                return true;
            }
            // The segment is inside the packet: both fit.
            in4_cksum(m, IPPROTO_TCP as u8, off as i32, len as i32)
        }
        AF_INET6 => {
            if first < size_of::<Ip6Hdr>() {
                return true;
            }
            in6_cksum(m, IPPROTO_TCP as u8, off, len)
        }
        _ => unhandled_af(i32::from(af)),
    };
    let bad = sum != 0;
    if bad {
        tcpstat_inc(TcpstatCounters::TcpsRcvbadsum);
    }
    let found = if bad {
        M_TCP_CSUM_IN_BAD
    } else {
        M_TCP_CSUM_IN_OK
    };
    h.csum_flags.set(flags | found);
    bad
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::mem::pool::PoolArc;
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::pfvar::PF_OUT;
    use sysdefs::net::pfvar::PfRuleWire;
    use sysdefs::netinet::tcp::{TCP_MSS, TCPOPT_EOL, TCPOPT_NOP};
    use sysdefs::netinet6::in6::In6Addr;

    use super::*;
    use crate::net::mbuf::{
        M_DONTWAIT, M_UDP_CSUM_OUT, M_WAIT, MChainBuilder, MT_DATA, MbufBox,
        PF_TAG_TRANSLATE_LOCALHOST, m_get, m_gethdr,
    };
    use crate::net::pf::pd::testpd::{
        ICMP, ICMP6, Rng, TCP, UDP, cksum, contents, desc, flush, ip, mbuf, port, setup,
    };
    use crate::net::pf::pfvar_priv::pf_lock;
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::rtable::{rtable_add, rtable_l2set};
    use crate::net::socket::{SoInit, SocketRef, soalloc};
    use crate::netinet::in_pcb::{InpcbRef, Inpcbtable, in_pcballoc, in_pcbset_addr, testinet};
    use crate::netinet::tcp_subr::testtcp;
    use crate::netinet::tcp_var::TCPCOUNTERS;
    use crate::netinet::udp_usrreq::testudp;
    use crate::netinet::udp_usrreq::udp_init;
    use crate::netinet6::in6_pcb::in6_pcbset_addr;

    const A: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0xff, 0xfe];
    const B: [u8; 16] = [0xfd, 3, 0xe, 0xb9, 9, 9, 8, 8, 7, 7, 6, 6, 5, 5, 0x12, 0x34];

    /// A segment with a window scale.
    const W: u8 = PF_WSCALE_FLAG;

    /// A TCP segment from port 0x1234 to port 0x5678 whose header says it has `olen` bytes of
    /// options, then `rest`: the options and the data.
    fn segment(olen: usize, rest: &[u8]) -> Vec<u8> {
        let mut s = std::vec![0u8; TH_LEN];
        s[..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1]);
        s[12] = (((TH_LEN + olen) / 4) << 4) as u8;
        s[13] = 2;
        s.extend_from_slice(rest);
        s
    }

    /// The packet `b` in a chain cut at `cuts`.
    fn chain(b: &[u8], cuts: &[usize]) -> MbufBox {
        let mut c = MChainBuilder::new();
        let mut at = 0;
        for &end in cuts.iter().chain([&b.len()]) {
            let mut m = if at == 0 {
                m_gethdr(M_DONTWAIT, MT_DATA).unwrap()
            } else {
                m_get(M_DONTWAIT, MT_DATA).unwrap()
            };
            m.m_len().set((end - at) as u32);
            m.data_mut().unwrap().copy_from_slice(&b[at..end]);
            if at == 0 {
                m.m_pkthdr().len.set(b.len() as i32);
            }
            c.push(m);
            at = end;
        }
        c.into_head().unwrap()
    }

    /// The options, the window scale and the segment size of each, `mssdflt` being 536.
    #[test]
    fn a_segments_options_give_its_scale_and_its_size() {
        let _s = setup();
        let table: [(&[u8], u8, u16); 16] = [
            (&[], 0, 0),
            (&[1, 1, 1, 1], 0, 536),
            (&[2, 4, 5, 0xb4], 0, 1460),
            (&[3, 3, 7, 1], W | 7, 536),
            (&[1, 3, 3, 0], W, 536),
            (&[3, 3, 14, 0], W | 0xe, 536),
            (&[3, 3, 15, 0], W | 0xe, 536),
            (&[3, 3, 255, 0], W | 0xe, 536),
            (&[2, 4, 0, 0], 0, 0),
            // Together, padded with the end of the options, which more options follow.
            (&[2, 4, 5, 0xb4, 0, 0, 0, 0, 3, 3, 6, 0], W | 6, 1460),
            // The last of two counts.
            (&[3, 3, 9, 1, 3, 3, 2, 1], W | 2, 536),
            (&[2, 4, 5, 0xb4, 2, 4, 2, 0x18], 0, 536),
            // Too short to be the option: stepped over by its own length, two at least.
            (&[3, 2, 1, 1, 2, 3, 1, 1], 0, 536),
            (&[8, 0, 3, 3, 4, 0, 2, 0, 2, 4, 5, 0x78], W | 4, 1400),
            // A length past the end ends the options, the option itself being whole.
            (&[3, 255, 5, 0, 2, 4, 5, 0xb4], W | 5, 536),
            (&[2, 255, 5, 0xb4, 3, 3, 7, 0], 0, 1460),
        ];
        for af in [AF_INET, AF_INET6] {
            for (opts, wscale, mss) in table {
                let pd = desc(&ip(af, TCP, &A, &B, &segment(opts.len(), opts)));
                assert_eq!(pf_get_wscale(&pd), wscale, "{af} {opts:?}");
                assert_eq!(pf_get_mss(&pd, 536), mss, "{af} {opts:?}");
            }
        }
    }

    /// The bytes that follow the options are not options, however much they look so.
    #[test]
    fn the_data_of_a_segment_is_not_read_as_options() {
        let _s = setup();
        let rest = [1, 1, 1, 1, 2, 4, 5, 0xb4, 3, 3, 7, 0];
        let pd = desc(&ip(AF_INET, TCP, &A, &B, &segment(4, &rest)));
        assert_eq!((pf_get_wscale(&pd), pf_get_mss(&pd, 536)), (0, 536));
        let pd = desc(&ip(AF_INET, TCP, &A, &B, &segment(8, &rest)));
        assert_eq!((pf_get_wscale(&pd), pf_get_mss(&pd, 536)), (0, 1460));
    }

    /// Headers no packet of `pf_setup_pdesc` has, or that lie: no option, and no panic.
    #[test]
    fn options_that_are_not_there_are_none() {
        let _s = setup();
        let opts = [2, 4, 5, 0xb4, 3, 3, 7, 0];
        let none = |pd: &PfPdesc<'_>, what: &str| {
            assert_eq!((pf_get_wscale(pd), pf_get_mss(pd, 536)), (0, 0), "{what}");
        };
        let good = ip(AF_INET, TCP, &A, &B, &segment(8, &opts));
        let pd = desc(&good);
        assert_eq!((pf_get_wscale(&pd), pf_get_mss(&pd, 536)), (0x87, 1460));

        // A header shorter than a TCP header, and one longer than the packet.
        for words in 0..5u8 {
            let mut pd = desc(&good);
            pd.hdr.bytes_mut()[12] = words << 4;
            none(&pd, "a header of fewer than five words");
        }
        let mut pd = desc(&good);
        pd.hdr.bytes_mut()[12] = 0xf0;
        none(&pd, "options past the packet");
        // Past the length of the network header, the bytes being there.
        let mut short = good.clone();
        short[2..4].copy_from_slice(&47u16.to_be_bytes());
        none(&desc(&short), "options past ip_len");
        // A later fragment.
        let mut frag = good.clone();
        frag[6..8].copy_from_slice(&1u16.to_be_bytes());
        none(&desc(&frag), "a fragment");
        // Offsets past everything.
        for off in [
            49,
            1 << 20,
            i32::MAX as u32 - 19,
            i32::MAX as u32,
            1 << 31,
            u32::MAX,
        ] {
            let mut pd = desc(&good);
            pd.off = off;
            none(&pd, "an offset past the packet");
        }
        // No packet and no TCP header.
        let mut pd = desc(&good);
        pd.m = None;
        none(&pd, "no packet");
        let mut pd = desc(&good);
        pd.hdr = PfPdescHdr::None;
        none(&pd, "no header");
        none(&desc(&ip(AF_INET, UDP, &A, &B, &[0xff; 60])), "UDP");
    }

    /// The options of a packet in any mbuf chain are those of the packet in one mbuf.
    #[test]
    fn options_cut_across_mbufs_are_whole() {
        let _s = setup();
        let opts = [1, 2, 4, 5, 0xb4, 1, 1, 3, 3, 7, 0, 0];
        for (af, h) in [(AF_INET, 20), (AF_INET6, 40)] {
            let b = ip(af, TCP, &A, &B, &segment(12, &opts));
            for cut in 1..12 {
                for more in [1, 2, 7] {
                    let at = h + TH_LEN + cut;
                    let end = (at + more).min(b.len() - 1);
                    let cuts: &[usize] = if end > at { &[h, at, end] } else { &[h, at] };
                    let mut pd = desc(&b);
                    pd.m = Some(chain(&b, cuts));
                    assert_eq!(pf_get_wscale(&pd), 0x87, "{af} {cuts:?}");
                    assert_eq!(pf_get_mss(&pd, 536), 1460, "{af} {cuts:?}");
                }
            }
        }
    }

    /// The options read as RFC 9293 lists them, one byte at a time, as a second opinion.
    fn reference(opts: &[u8]) -> (u8, Option<u16>) {
        let (mut wscale, mut mss) = (0, None);
        let mut i = 0;
        while i + 1 < opts.len() {
            let (kind, len) = (opts[i], usize::from(opts[i + 1]));
            if kind == TCPOPT_EOL || kind == TCPOPT_NOP {
                i += 1;
                continue;
            }
            if kind == 3 && len >= 3 && i + 3 <= opts.len() {
                wscale = 0x80 | opts[i + 2].min(14);
            }
            if kind == 2 && len >= 4 && i + 4 <= opts.len() {
                mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
            }
            i += len.max(2);
        }
        (wscale, mss)
    }

    /// Any bytes for options, any header length, any offset, in a packet of any length: an
    /// answer, the reference's when the options are in the packet.
    #[test]
    fn any_options_are_answered_without_a_panic() {
        let _s = setup();
        let mut r = Rng(0x5067_3161);
        let (mut scales, mut sizes, mut whole) = (0, 0, 0);
        for i in 0..4000 {
            let af = if i % 2 == 0 { AF_INET } else { AF_INET6 };
            let mut rest = r.bytes(44);
            // Half the bytes small, so that the kinds and lengths of options are common.
            for b in &mut rest {
                if r.below(2) == 0 {
                    *b %= 5;
                }
            }
            rest.truncate(r.below(45));
            let olen = 4 * r.below(11);
            let mut pd = desc(&ip(af, TCP, &A, &B, &segment(olen, &rest)));
            if r.below(8) == 0 {
                pd.hdr.bytes_mut()[12] = r.next() as u8;
            }
            if r.below(16) == 0 {
                pd.off = r.next() as u32 >> r.below(32);
            }
            let th = match pd.hdr {
                PfPdescHdr::Tcp(th) => usize::from(th.th_off()) * 4,
                _ => unreachable!(),
            };
            let (scale, size) = (pf_get_wscale(&pd), pf_get_mss(&pd, TCP_MSS as u16));
            let h = if af == AF_INET { 20 } else { 40 };
            if pd.off != h || th < TH_LEN + 4 || th - TH_LEN > rest.len() {
                if pd.off == h {
                    assert_eq!((scale, size), (0, 0), "{th} {rest:?}");
                }
                continue;
            }
            whole += 1;
            let (wscale, mss) = reference(&rest[..th - TH_LEN]);
            assert_eq!(scale, wscale, "{rest:?}");
            assert_eq!(size, mss.unwrap_or(TCP_MSS as u16), "{rest:?}");
            scales += u32::from(scale != 0);
            sizes += u32::from(mss.is_some());
        }
        assert!(
            whole > 1000 && scales > 100 && sizes > 100,
            "{whole} {scales} {sizes}"
        );
    }

    /// `pf_calc_mss` of `addr` under the net lock.
    fn calc(addr: &PfAddr, af: SaFamily, table: i32, offer: u16, dflt: u16) -> u16 {
        let w = NETLOCK.read();
        let net = NetHeld::of(&w).expect("the net lock");
        pf_calc_mss(addr, af, table, offer, dflt, &net)
    }

    /// The offers and the defaults that have no route: the smaller, 64 at least.
    #[test]
    fn a_segment_size_without_a_route_is_the_default_or_the_offer() {
        use crate::netinet::ip_input::tests as ip4;
        let _t = testpf::setup();
        let _g = ip4::setup();
        let a = PfAddr { addr8: A };
        for (offer, dflt, want) in [
            (1460, 536, 536),
            (500, 536, 500),
            (536, 536, 536),
            (0, 536, 64),
            (63, 536, 64),
            (65, 536, 65),
            (1460, 0, 64),
            (u16::MAX, u16::MAX, u16::MAX),
        ] {
            for (af, table) in [
                (AF_INET, 0),
                (AF_INET6, 0),
                (AF_INET, -1),
                (AF_INET6, -1),
                (AF_INET, i32::MAX),
                (AF_INET, i32::MIN),
                (0, 0),
                (255, 0),
            ] {
                assert_eq!(
                    calc(&a, af, table, offer, dflt),
                    want,
                    "{af} {table} {offer}"
                );
            }
        }
    }

    /// The MTU of the route's interface less the headers, between the default and the offer.
    #[test]
    fn a_segment_size_follows_the_mtu_of_the_route() {
        use crate::netinet::{ip_input::tests as ip4, ip_output::tests::iface};
        let _t = testpf::setup();
        let _g = ip4::setup();
        let (ifp, _) = iface();
        let mut a = PfAddr::default();
        a.addr8[..4].copy_from_slice(&[10, 0, 2, 2]);
        for (mtu, offer, want) in [
            (1500, 9000, 1460),
            (1500, 1460, 1460),
            (1500, 1400, 1400),
            (1500, 0, 64),
            (9000, u16::MAX, 8960),
            (u32::from(u16::MAX), u16::MAX, 65495),
            // Below the default, below the headers, none.
            (500, 1460, 536),
            (39, 1460, 536),
            (0, 1460, 536),
            // Larger than any segment.
            (1 << 20, u16::MAX, u16::MAX),
        ] {
            ifp.if_mtu.set(mtu);
            assert_eq!(calc(&a, AF_INET, 0, offer, 536), want, "{mtu} {offer}");
        }
        // Another network has no route.
        ifp.if_mtu.set(1500);
        a.addr8[..4].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(calc(&a, AF_INET, 0, 9000, 536), 536);
        ifp.if_mtu.set(1500);
    }

    #[test]
    fn an_ipv6_segment_size_allows_for_the_longer_header() {
        use crate::netinet6::icmp6::tests as ip6;
        use crate::netinet6::nd6::tests::peer6;
        let _t = testpf::setup();
        let (_g, ifp) = ip6::net6();
        let a = PfAddr::from_v6(peer6());
        assert_eq!(calc(&a, AF_INET6, 0, 9000, 536), 1440);
        ifp.if_mtu.set(1280);
        assert_eq!(calc(&a, AF_INET6, 0, 9000, 536), 1220);
        assert_eq!(calc(&a, AF_INET6, 0, 1000, 536), 1000);
        ifp.if_mtu.set(1500);
        assert_eq!(calc(&PfAddr { addr8: B }, AF_INET6, 0, 9000, 536), 536);
    }

    /// The bytes the C hashes, in its order: the secret, the routing domain, the ports, the
    /// addresses of the family.
    #[test]
    fn an_initial_sequence_number_hashes_the_secret_and_the_connection() {
        let _s = setup();
        let secret = *b"pf's own secret!";
        let mut prefix = Sha512Ctx::new();
        prefix.update(&secret);
        for (af, n) in [(AF_INET, 4), (AF_INET6, 16)] {
            let mut pd = desc(&ip(af, TCP, &A, &B, &segment(0, &[])));
            pd.rdomain = 0x0305;
            let mut b = secret.to_vec();
            b.extend(0x0305u16.to_ne_bytes());
            b.extend([0x12, 0x34, 0x56, 0x78]);
            b.extend(&A[..n]);
            b.extend(&B[..n]);
            let mut ctx = Sha512Ctx::new();
            ctx.update(&b);
            let mut d = [0u8; SHA512_DIGEST_LENGTH];
            ctx.finalize(&mut d);
            let want = u32::from_ne_bytes([d[0], d[1], d[2], d[3]]);
            assert_eq!(pf_tcp_iss_hash(&prefix, &pd), want, "{af}");
            assert_eq!(
                pf_tcp_iss_hash(&prefix, &pd),
                want,
                "the prefix is not used up"
            );

            // Every member counts, and so does the secret.
            assert_ne!(pf_tcp_iss_hash(&Sha512Ctx::new(), &pd), want);
            pd.rdomain = 0x0306;
            assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want);
            pd.rdomain = 0x0305;
            for at in [0, 1, 2, 3] {
                let mut pd = desc(&ip(af, TCP, &A, &B, &segment(0, &[])));
                pd.rdomain = 0x0305;
                pd.hdr.bytes_mut()[at] ^= 1;
                assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want, "port byte {at}");
            }
            let mut c = A;
            c[n - 1] ^= 1;
            let mut pd = desc(&ip(af, TCP, &c, &B, &segment(0, &[])));
            pd.rdomain = 0x0305;
            assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want, "the source");
            let mut pd = desc(&ip(af, TCP, &A, &c, &segment(0, &[])));
            pd.rdomain = 0x0305;
            assert_ne!(pf_tcp_iss_hash(&prefix, &pd), want, "the destination");
        }
    }

    #[test]
    fn each_initial_sequence_number_is_4096_after_the_last() {
        let _s = setup();
        let pd = desc(&ip(AF_INET, TCP, &A, &B, &segment(0, &[])));
        let mut w = pf_lock();
        pf_tcp_iss(&mut w, &pd);
        // The key was drawn at the first use, and is kept.
        let keyed = PF_TCP_ISS.get(&*w).ctx.clone();
        assert!(keyed.is_some() && keyed != Some(Sha512Ctx::new()));
        // Near the wrap of the offset.
        PF_TCP_ISS.get_mut(&mut *w).off = u32::MAX - 4096;
        let base = pf_tcp_iss(&mut w, &pd);
        for i in 1..4u32 {
            assert_eq!(pf_tcp_iss(&mut w, &pd), base.wrapping_add(4096 * i));
        }
        assert_eq!(PF_TCP_ISS.get(&*w).ctx, keyed);
        let host = TCP_ISS.load(Ordering::Relaxed);
        let key = keyed.unwrap();
        assert_eq!(
            base,
            pf_tcp_iss_hash(&key, &pd)
                .wrapping_add(host)
                .wrapping_sub(1)
        );
        // Another connection starts elsewhere.
        let other = desc(&ip(AF_INET, TCP, &B, &A, &segment(0, &[])));
        let step = pf_tcp_iss(&mut w, &other).wrapping_sub(base);
        assert_ne!(step, 4096 * 4);
    }

    type G = testinet::G;

    /// A socket opened by user `n`, group `n + 1`, process `n + 2` (the real ids differ), with
    /// a pcb in `table`.
    fn pcb(table: &'static Inpcbtable<G>, n: u32) -> (SocketRef<G>, InpcbRef<G>) {
        let so = soalloc(
            &testudp::UdpProto,
            M_WAIT,
            SoInit {
                so_type: sysdefs::net::socket::SOCK_DGRAM,
                state: 0,
                options: 0,
                linger: 0,
                timeo: 0,
                euid: n,
                ruid: 7,
                egid: n + 1,
                rgid: 8,
                cpid: n as i32 + 2,
            },
        )
        .unwrap();
        let inp = in_pcballoc(&so, table, M_WAIT).unwrap();
        (so, inp)
    }

    /// What `pf_socket_lookup` answers for the packet `b` going `dir` in domain `rdomain`:
    /// whether it found one, and the ids. `flags` are the ones pf has put on the packet.
    fn lookup_with(b: &[u8], dir: u8, rdomain: u16, flags: u8) -> (bool, u32, u32, i32) {
        let mut pd = desc(b);
        (pd.dir, pd.rdomain) = (dir, rdomain);
        pd.m.as_ref().unwrap().m_pkthdr().pf.flags.set(flags);
        pd.lookup.uid = 12345;
        let n = NETLOCK.write();
        let net = NetHeld::of(&n).unwrap();
        // As pflog(4) calls it: without pf's lock.
        let found = pf_socket_lookup::<G>(&net, &mut pd);
        assert_eq!(pd.lookup.done, 0, "the caller's");
        (found, pd.lookup.uid, pd.lookup.gid, pd.lookup.pid)
    }

    /// [`lookup_with`] of a packet pf has not marked.
    fn lookup(b: &[u8], dir: u8, rdomain: u16) -> (bool, u32, u32, i32) {
        lookup_with(b, dir, rdomain, 0)
    }

    const NOBODY: (bool, u32, u32, i32) = (false, u32::MAX, u32::MAX, NO_PID);

    /// A connected socket of each protocol and family, and the ones that listen: the packets
    /// of each, in and out, find its user. On port 80 a user's connection, a listener on our
    /// address and one on any have an owner each: the connection comes first.
    #[test]
    fn a_packet_finds_the_credentials_of_its_socket() {
        let _t = testpf::setup();
        let _g = testtcp::setup();
        udp_init::<G>();
        // Table 4 is of domain 0; 5 is a domain of its own.
        rtable_add(4).unwrap();
        rtable_add(5).unwrap();
        kernel_lock();
        rtable_l2set(5, 5, 0);
        kernel_unlock();
        let (us, them) = ([10, 0, 2, 15], [10, 0, 2, 2]);
        let (us6, them6) = (In6Addr { s6_addr: A }, In6Addr { s6_addr: B });
        let pad = |a: [u8; 4]| {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&a);
            b
        };
        // The local port 80 at our end, 0x9999 at theirs.
        let seg = |sport: u16, dport: u16| {
            let mut s = segment(0, &[]);
            s[..2].copy_from_slice(&sport.to_be_bytes());
            s[2..4].copy_from_slice(&dport.to_be_bytes());
            s
        };
        for (i, proto) in [TCP, UDP].into_iter().enumerate() {
            let n = 1000 * (i as u32 + 1);
            let (t4, t6) = if proto == TCP {
                (tcbtable::<G>(), tcb6table::<G>())
            } else {
                (udbtable::<G>(), udb6table::<G>())
            };
            // Connected 80 -> 0x9999, listening on our address at 81 and on any at 82; the
            // two listeners again at 80, and a connection alone at 84.
            let none = testudp::sin([0; 4], 0);
            let socks: Vec<_> = [
                (testudp::sin(us, 80), testudp::sin(them, 0x9999)),
                (testudp::sin(us, 81), none),
                (testudp::sin([0; 4], 82), none),
                (testudp::sin(us, 80), none),
                (testudp::sin([0; 4], 80), none),
                (testudp::sin(us, 84), testudp::sin(them, 0x9999)),
            ]
            .iter()
            .enumerate()
            .map(|(j, (l, f))| {
                let s = pcb(t4, n + 10 * j as u32);
                in_pcbset_addr(&s.1, f, l, 0).unwrap();
                s
            })
            .collect();
            let any = In6Addr::default();
            let socks6: Vec<_> = [
                (testudp::sin6(us6, 80), testudp::sin6(them6, 0x9999)),
                (testudp::sin6(us6, 81), testudp::sin6(any, 0)),
                (testudp::sin6(any, 82), testudp::sin6(any, 0)),
                (testudp::sin6(us6, 80), testudp::sin6(any, 0)),
                (testudp::sin6(any, 80), testudp::sin6(any, 0)),
                (testudp::sin6(us6, 84), testudp::sin6(them6, 0x9999)),
            ]
            .iter()
            .enumerate()
            .map(|(j, (l, f))| {
                let s = pcb(t6, n + 100 + 10 * j as u32);
                s.1.set_flags(crate::netinet::in_pcb::INP_IPV6);
                in6_pcbset_addr(&s.1, f, l, 0).unwrap();
                s
            })
            .collect();

            let held = |a: &[(SocketRef<G>, InpcbRef<G>)], b: &[(SocketRef<G>, InpcbRef<G>)]| {
                let all = a.iter().chain(b);
                all.map(|(_, inp)| PoolArc::count(inp)).collect::<Vec<_>>()
            };
            let before = held(&socks, &socks6);
            for (af, l, f, n) in [(AF_INET, pad(us), pad(them), n), (AF_INET6, A, B, n + 100)] {
                let who = |n: u32| (true, n, n + 1, n as i32 + 2);
                let pkt = |lport, fport, dir| {
                    let b = if dir == PF_IN {
                        ip(af, proto, &f, &l, &seg(fport, lport))
                    } else {
                        ip(af, proto, &l, &f, &seg(lport, fport))
                    };
                    lookup(&b, dir, 0)
                };
                for dir in [PF_IN, PF_OUT] {
                    let what = (af, proto, dir);
                    assert_eq!(pkt(80, 0x9999, dir), who(n), "connected {what:?}");
                    assert_eq!(pkt(81, 0x9999, dir), who(n + 10), "listening {what:?}");
                    assert_eq!(pkt(82, 0x9999, dir), who(n + 20), "on any {what:?}");
                    // Another peer's packet to the connection's port is the listener's, and
                    // nobody's where none listens. Nobody has port 83.
                    assert_eq!(pkt(80, 0x9998, dir), who(n + 30), "listening {what:?}");
                    assert_eq!(pkt(84, 0x9999, dir), who(n + 50), "connected {what:?}");
                    assert_eq!(pkt(84, 0x9998, dir), NOBODY, "{what:?}");
                    assert_eq!(pkt(83, 0x9999, dir), NOBODY, "{what:?}");
                }
                // At an address with no listener of its own, the one on any.
                let mut other = l;
                other[3] ^= 1;
                let b = ip(af, proto, &f, &other, &seg(0x9999, 80));
                assert_eq!(lookup(&b, PF_IN, 0), who(n + 40));
                // A redirected packet finds the same: the pcb's lookup is not given it, or it
                // would try the listener on any before ours.
                for (fport, id) in [(0x9999, n), (0x9998, n + 30)] {
                    let b = ip(af, proto, &f, &l, &seg(fport, 80));
                    let got = lookup_with(&b, PF_IN, 0, PF_TAG_TRANSLATE_LOCALHOST);
                    assert_eq!(got, who(id), "{af} {proto} {fport:#x}");
                }
                // The other way round the ends are not ours.
                let b = ip(af, proto, &f, &l, &seg(0x9999, 80));
                assert_eq!(lookup(&b, PF_OUT, 0), NOBODY);
                // A table of the socket's domain, another domain, and a protocol without
                // sockets.
                assert_eq!(lookup(&b, PF_IN, 4), who(n));
                assert_eq!(lookup(&b, PF_IN, 5), NOBODY);
                let icmp = if af == AF_INET { ICMP } else { ICMP6 };
                assert_eq!(
                    lookup(&ip(af, icmp, &f, &l, &seg(0x9999, 80)), PF_IN, 0),
                    NOBODY
                );
            }
            // The count each lookup took is given back.
            assert_eq!(held(&socks, &socks6), before);
            for (so, inp) in socks.into_iter().chain(socks6) {
                testinet::release(so, inp);
            }
        }
    }

    /// The packet's tag is read once; `!tag` matches every other.
    #[test]
    fn a_tag_matches_the_rules_or_does_not() {
        let _s = setup();
        let m = mbuf(&[0; 40], false);
        m.m_pkthdr().pf.tag.set(7);
        for (tag, not, want) in [(7, 0, true), (8, 0, false), (7, 1, false), (8, 255, true)] {
            let mut wire = PfRuleWire::zeroed();
            (wire.match_tag, wire.match_tag_not) = (tag, not);
            let r = testpf::rule_of(wire, |_| {});
            let mut t = -1;
            assert_eq!(pf_match_tag(&m, &r, &mut t), want, "{tag} {not}");
            assert_eq!(t, 7);
            // A tag an earlier rule gave the evaluation is the one that counts.
            let mut t = 8;
            assert_eq!(pf_match_tag(&m, &r, &mut t), !want, "{tag} {not}");
            assert_eq!(t, 8);
        }
        // 65,535 is a tag, not the -1 of one that is not known yet.
        m.m_pkthdr().pf.tag.set(u16::MAX);
        let mut wire = PfRuleWire::zeroed();
        wire.match_tag = u16::MAX;
        let r = testpf::rule_of(wire, |_| {});
        let mut t = -1;
        assert!(pf_match_tag(&m, &r, &mut t));
        assert_eq!(t, 65535);
    }

    #[test]
    fn the_later_rules_actions_win_and_the_flags_add_up() {
        let _t = testpf::setup();
        let rule = |f: &dyn Fn(&mut PfRuleWire)| {
            let mut wire = PfRuleWire::zeroed();
            wire.rtableid = -1;
            f(&mut wire);
            testpf::rule_of(wire, |_| {})
        };
        let mut a = PfRuleActions {
            rtableid: 3,
            ..PfRuleActions::default()
        };
        // A rule that asks for nothing changes nothing, whatever the values without a flag.
        pf_rule_to_actions(
            &rule(&|w| (w.set_tos, w.set_prio, w.delay) = (1, [2, 3], 4)),
            &mut a,
        );
        let none = PfRuleActions {
            rtableid: 3,
            ..PfRuleActions::default()
        };
        assert_eq!(a, none);

        pf_rule_to_actions(
            &rule(&|w| {
                (w.qid, w.pqid, w.rtableid) = (0x1_0005, 6, 0);
                (w.min_ttl, w.max_mss, w.log) = (32, 1400, 1);
                (w.scrub_flags, w.set_tos) = (PFSTATE_SETTOS | PFSTATE_NODF | 1, 0x10);
                (w.rule_flag, w.delay) = (PFRULE_SETDELAY, 250);
            }),
            &mut a,
        );
        let log = |v| if cfg!(feature = "pflog") { v } else { 0 };
        let mut want = PfRuleActions {
            rtableid: 0,
            // Cut to 16 bits, as the C's member.
            qid: 5,
            pqid: 6,
            max_mss: 1400,
            // Only the flags a packet or a state acts on.
            flags: PFSTATE_SETTOS | PFSTATE_NODF,
            delay: 250,
            log: log(1),
            set_tos: 0x10,
            min_ttl: 32,
            set_prio: [0, 0],
        };
        assert_eq!(a, want);

        pf_rule_to_actions(
            &rule(&|w| {
                (w.qid, w.log) = (9, 4);
                (w.scrub_flags, w.set_prio) = (PFSTATE_SETPRIO | PFSTATE_SCRUB_TCP, [3, 5]);
            }),
            &mut a,
        );
        (want.qid, want.log, want.set_prio) = (9, log(5), [3, 5]);
        want.flags |= PFSTATE_SETPRIO | PFSTATE_SCRUB_TCP;
        assert_eq!(a, want);
        // A set TOS of 0 is one.
        pf_rule_to_actions(&rule(&|w| w.scrub_flags = PFSTATE_SETTOS), &mut a);
        want.set_tos = 0;
        assert_eq!(a, want);
    }

    const C: PfAddr = PfAddr {
        addr8: [0xfd, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe],
    };
    const D: PfAddr = PfAddr {
        addr8: [0xfe, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0, 0, 0, 7],
    };

    #[test]
    fn a_translated_segment_has_its_new_ends_and_a_right_checksum() {
        let _s = setup();
        for (af, off, n) in [(AF_INET, 20, 4), (AF_INET6, 40, 16)] {
            for proto in [TCP, UDP] {
                let b = ip(af, proto, &A, &B, &segment(0, &[1, 2, 3]));
                let mut pd = desc(&b);
                let (sp, dp) = (port(4000), port(5000));
                assert_eq!(pf_translate(&mut pd, &C, sp, &D, dp, 0, PF_OUT), 4);
                assert_eq!(pd.destchg, 1);
                flush(&mut pd);
                let m = pd.m.as_ref().unwrap();
                assert_eq!(cksum(m, af, proto, off), 0, "{af} {proto}");
                let got = contents(m);
                assert_eq!(got[off - 2 * n..off - n], C.addr8[..n]);
                assert_eq!(got[off - n..off], D.addr8[..n]);
                assert_eq!(got[off..off + 2], 4000u16.to_be_bytes());
                assert_eq!(got[off + 2..off + 4], 5000u16.to_be_bytes());

                // Nothing to do: nothing done.
                pd.destchg = 0;
                assert_eq!(pf_translate(&mut pd, &C, sp, &D, dp, 0, PF_OUT), 0);
                assert_eq!(pd.destchg, 0);
                // Only the source: the destination has not changed.
                let a = PfAddr { addr8: A };
                assert_eq!(pf_translate(&mut pd, &a, port(4001), &D, dp, 0, PF_OUT), 2);
                assert_eq!(pd.destchg, 0);
                assert_eq!(
                    pf_translate(&mut pd, &a, port(4001), &D, dp + 1, 0, PF_OUT),
                    1
                );
                assert_eq!(pd.destchg, 0, "a port is not the destination");
            }
        }
        // Another protocol has addresses alone, and no checksum of them.
        let mut pd = desc(&ip(AF_INET, ICMP, &A, &B, &[9; 12]));
        pd.proto = 50;
        assert_eq!(pf_translate(&mut pd, &C, 1, &D, 2, port(8), PF_IN), 2);
        assert_eq!(contents(pd.m.as_ref().unwrap())[20..], {
            let b = ip(AF_INET, ICMP, &A, &B, &[9; 12]);
            b[20..].to_vec()
        });
    }

    /// An echo has an id for a port: the source's on its way in, the destination's out.
    #[test]
    fn a_translated_echo_has_its_new_id() {
        let _s = setup();
        for (af, proto, type_, off) in [(AF_INET, ICMP, 8, 20), (AF_INET6, ICMP6, 128, 40)] {
            let echo = [type_, 0, 0, 0, 0xab, 0xcd, 0, 1, 5, 6, 7];
            let vt = port(u16::from(type_));
            for (dir, id) in [(PF_IN, 4000u16), (PF_OUT, 5000)] {
                let mut pd = desc(&ip(af, proto, &A, &B, &echo));
                let (sp, dp) = (port(4000), port(5000));
                assert_eq!(pf_translate(&mut pd, &C, sp, &D, dp, vt, dir), 3);
                flush(&mut pd);
                let m = pd.m.as_ref().unwrap();
                assert_eq!(cksum(m, af, proto, off), 0, "{af} {dir}");
                assert_eq!(contents(m)[off + 4..off + 6], id.to_be_bytes());
            }
            // Another query keeps its own.
            let mut pd = desc(&ip(af, proto, &A, &B, &echo));
            assert_eq!(pf_translate(&mut pd, &C, 1, &D, 2, vt + 1, PF_IN), 2);
            assert_eq!(pd.icmp_id().to_ne_bytes(), [0xab, 0xcd]);
            // A message of the other family is left alone, but for the note that the
            // destination changes, which the C has made by then.
            let mut pd = desc(&ip(af, proto, &A, &B, &echo));
            let before = contents(pd.m.as_ref().unwrap());
            pd.proto = if af == AF_INET { ICMP6 } else { ICMP };
            assert_eq!(pf_translate(&mut pd, &C, 1, &D, 2, vt, PF_IN), 0);
            assert_eq!(contents(pd.m.as_ref().unwrap()), before);
            assert_eq!((pd.icmp_id().to_ne_bytes(), pd.destchg), ([0xab, 0xcd], 1));
        }
    }

    /// The segment or the message cut anywhere, with no room before the first byte: the bytes
    /// of one mbuf.
    #[test]
    fn a_translated_chain_is_the_translated_packet() {
        let _s = setup();
        let echo = |t: u8| std::vec![t, 0, 0, 0, 0xab, 0xcd, 0, 1, 5, 6, 7];
        for (af, off) in [(AF_INET, 20), (AF_INET6, 40)] {
            let (icmp, type_) = if af == AF_INET {
                (ICMP, 8)
            } else {
                (ICMP6, 128)
            };
            for (proto, pay) in [
                (TCP, segment(0, &[1, 2, 3])),
                (UDP, segment(0, &[1, 2, 3])),
                (icmp, echo(type_)),
            ] {
                let b = ip(af, proto, &A, &B, &pay);
                let run = |m: Option<MbufBox>| {
                    let mut pd = desc(&b);
                    if m.is_some() {
                        pd.m = m;
                    }
                    let vt = port(u16::from(type_));
                    let n = pf_translate(&mut pd, &C, port(4000), &D, port(5000), vt, PF_IN);
                    flush(&mut pd);
                    (n, contents(pd.m.as_ref().unwrap()))
                };
                let whole = run(None);
                assert!(whole.0 >= 3 && whole.1 != b);
                // `pf_setup_pdesc` keeps the network header in the first mbuf.
                for cut in off..off + 11 {
                    for end in [cut + 1, cut + 2, cut + 5] {
                        let cuts = &[cut, end.min(b.len() - 1)][..];
                        let cuts = if cuts[0] < cuts[1] { cuts } else { &cuts[..1] };
                        assert!(run(Some(chain(&b, cuts))) == whole, "{af} {proto} {cuts:?}");
                    }
                }
            }
        }
    }

    /// `af-to`: the ports and the ICMP header change here, the addresses with the network
    /// header later.
    #[test]
    fn a_packet_that_changes_family_keeps_its_addresses_for_now() {
        let _s = setup();
        for (af, naf, off) in [(AF_INET, AF_INET6, 20), (AF_INET6, AF_INET, 40)] {
            for proto in [TCP, UDP] {
                let b = ip(af, proto, &A, &B, &segment(0, &[]));
                let mut pd = desc(&b);
                pd.naf = naf;
                assert_eq!(pf_translate(&mut pd, &C, 1, &D, 2, 0, PF_IN), 2);
                assert_eq!((pd.destchg, pd.proto), (1, proto));
                assert_eq!(contents(pd.m.as_ref().unwrap())[..off], b[..off]);
            }
            let (proto, nproto, echo, necho) = if af == AF_INET {
                (ICMP, ICMP6, 8, 128)
            } else {
                (ICMP6, ICMP, 128, 8)
            };
            let b = ip(af, proto, &A, &B, &[echo, 0, 0, 0, 0xab, 0xcd, 0, 1]);
            let mut pd = desc(&b);
            pd.naf = naf;
            let vt = port(u16::from(echo));
            assert_eq!(
                pf_translate(&mut pd, &C, port(9), &D, port(10), vt, PF_IN),
                2
            );
            assert_eq!((pd.proto, pd.ld8(PfLoc::Hdr(0))), (nproto, necho));
            assert_eq!(pd.icmp_id(), port(9));
            assert_eq!(contents(pd.m.as_ref().unwrap())[..off], b[..off]);
            // A message the other family does not have.
            let mut pd = desc(&ip(af, proto, &A, &B, &[200, 0, 0, 0, 1, 2, 3, 4]));
            pd.naf = naf;
            let hdr = pd.hdr.bytes().to_vec();
            assert_eq!(pf_translate(&mut pd, &C, 1, &D, 2, vt, PF_IN), 0);
            assert_eq!((pd.proto, pd.hdr.bytes()), (proto, &hdr[..]));
        }
    }

    /// What is known of a TCP checksum.
    const FLAGS: u16 = M_TCP_CSUM_IN_OK | M_TCP_CSUM_IN_BAD | M_TCP_CSUM_OUT;

    /// The segments checked and found bad so far.
    fn counted() -> (u64, u64) {
        let c = TCPCOUNTERS.read();
        (
            c[TcpstatCounters::TcpsInswcsum as usize],
            c[TcpstatCounters::TcpsRcvbadsum as usize],
        )
    }

    #[test]
    fn a_checksum_is_believed_computed_and_recorded() {
        let _s = setup();
        for (af, off) in [(AF_INET, 20u32), (AF_INET6, 40)] {
            let good = ip(af, TCP, &A, &B, &segment(4, &[1, 1, 1, 0, 42, 43, 44]));
            let mut wrong = good.clone();
            wrong[good.len() - 1] ^= 1;
            let len = good.len() as u32 - off;
            for (b, bad) in [(&good, false), (&wrong, true)] {
                for cuts in [
                    &[][..],
                    &[off as usize],
                    &[off as usize + 3, off as usize + 21],
                ] {
                    let m = chain(b, cuts);
                    // Another flag stays as it is.
                    m.m_pkthdr().csum_flags.set(M_UDP_CSUM_OUT);
                    let (sw, badsum) = counted();
                    assert_eq!(pf_check_tcp_cksum(&m, off, len, af), bad, "{af} {cuts:?}");
                    assert_eq!(counted(), (sw + 1, badsum + u64::from(bad)));
                    let found = if bad {
                        M_TCP_CSUM_IN_BAD
                    } else {
                        M_TCP_CSUM_IN_OK
                    };
                    assert_eq!(m.m_pkthdr().csum_flags.get(), M_UDP_CSUM_OUT | found);
                    // The second time it is known.
                    assert_eq!(pf_check_tcp_cksum(&m, off, len, af), bad);
                    assert_eq!(counted(), (sw + 1, badsum + u64::from(bad)));
                }
                // What the interface says is believed, whatever the bytes; good over bad.
                for (flags, want) in [
                    (M_TCP_CSUM_IN_OK, false),
                    (M_TCP_CSUM_OUT, false),
                    (M_TCP_CSUM_IN_BAD, true),
                    (M_TCP_CSUM_IN_OK | M_TCP_CSUM_IN_BAD, false),
                ] {
                    let m = mbuf(b, false);
                    m.m_pkthdr().csum_flags.set(flags);
                    let before = counted();
                    assert_eq!(pf_check_tcp_cksum(&m, off, len, af), want, "{flags:#x}");
                    assert_eq!((counted(), m.m_pkthdr().csum_flags.get()), (before, flags));
                }
            }

            // Lengths and offsets the packet does not have: bad, neither counted nor recorded.
            let m = mbuf(&good, false);
            let before = counted();
            for (o, l) in [
                (off, len + 1),
                (off + 1, len),
                (0, 40),
                (19, 1),
                (off, u32::MAX),
                (u32::MAX, 0),
                (u32::MAX, u32::MAX),
                (1 << 31, 1 << 31),
                (i32::MAX as u32, i32::MAX as u32),
            ] {
                assert!(pf_check_tcp_cksum(&m, o, l, af), "{o} {l}");
            }
            assert_eq!(counted(), before);
            assert_eq!(m.m_pkthdr().csum_flags.get() & FLAGS, 0);

            // A network header that is not whole in the first mbuf: counted, not summed.
            let m = chain(&good, &[off as usize - 1]);
            assert!(pf_check_tcp_cksum(&m, off, len, af));
            assert_eq!(counted(), (before.0 + 1, before.1));
            assert_eq!(m.m_pkthdr().csum_flags.get() & FLAGS, 0);
        }
    }

    /// Any packet, any offset, any length: an answer.
    #[test]
    fn any_packet_has_its_checksum_answered_without_a_panic() {
        let _s = setup();
        let mut r = Rng(0x6373_756d);
        let mut ok = 0;
        for i in 0..2000 {
            let af = if i % 2 == 0 { AF_INET } else { AF_INET6 };
            let n = 1 + r.below(120);
            let mut b = r.bytes(n);
            // One in two is a whole packet, some with an offset and a length of their own.
            let (mut off, mut len) = (
                r.next() as u32 >> r.below(32),
                r.next() as u32 >> r.below(32),
            );
            if r.below(2) == 0 {
                let n = r.below(50);
                let rest = r.bytes(n);
                b = ip(af, TCP, &A, &B, &segment(0, &rest));
                off = if af == AF_INET { 20 } else { 40 };
                len = b.len() as u32 - off;
                if r.below(4) == 0 {
                    len = r.below(b.len()) as u32;
                }
            }
            let cut = r.below(b.len());
            let m = if cut == 0 {
                mbuf(&b, false)
            } else {
                chain(&b, &[cut])
            };
            ok += u32::from(!pf_check_tcp_cksum(&m, off, len, af));
        }
        assert!(ok > 200, "{ok}");
    }
}
/* </TESTS> */

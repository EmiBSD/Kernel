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
//! pf's rewrites of a packet and the packets it makes (`pf.c`, N8.5e): the ICMP query a type
//! belongs to, addresses and ports of a packet and of the one an ICMP error quotes, the
//! translation between address families (`af-to`), the SACK option's sequence numbers, and
//! the TCP segments and ICMP errors pf answers with.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - `pf_build_tcp` pads the options to a multiple of four bytes with zeroes (`TCPOPT_EOL`),
//!   and the segment's length with them. The C adds 2 to the length for the SACK-permitted
//!   option and writes `th_off = tlen >> 2` (`pf.c:3658-3661, 3727`): the header of the SYN
//!   pf rebuilds from a cookie (`pf_syncookies.c:370`, its one caller with `sack`) ends
//!   before the option, whose two bytes become data of the SYN (`docs/OPENBSD_BUGS.md` 498,
//!   decision 61). Latent there: no cookie of its own asks for the option, and that SYN is only
//!   judged, never sent.
//! - `pf_build_tcp` gives an IPv6 segment the hop limit its caller asks for, as an IPv4 one its
//!   time to live. The C sends every IPv6 one with `IPV6_DEFHLIM` (`pf.c:3716`), so that
//!   pf.conf(5)'s `return-rst (ttl N)` is lost (`docs/OPENBSD_BUGS.md` 939). Fixed: a peer
//!   sees it.
//! - `pf_translate_af` and `pf_change_icmp_af` fail when the new header cannot be written for
//!   want of an mbuf, and `pf_translate_af` also when the protocol header cannot be copied
//!   back; the C ignores that last failure and sends the packet with the old header under a
//!   new network header, which its checksum refutes.
//! - `pf_translate_af` leaves the packet's own length in `tot_len`. The C adds the `u_int`
//!   `hlen - ohlen` to a `u_int64_t` (`pf.c:3223`), 2^32 too much when the new header is the
//!   shorter (`docs/OPENBSD_BUGS.md` 550); nothing reads the length after it.
//! - `pf_icmp_mapping` of a family that is neither is a `panic(9)`; the C answers with what
//!   its caller left in the out parameters (no caller passes one).
//! - `pf_send_icmp` frees the copy of a packet of a family that is neither; the C leaks it (no
//!   caller passes one).
//!
//! ## Redesign
//! - `pf_icmp_mapping`'s three out parameters and its answer are one value
//!   ([`PfIcmpMapping`]).
//! - The quoted packet of an ICMP error is a descriptor of its own (`pd2`): its fields are
//!   its locations, the checksum is the outer packet's, so a rewrite takes the two
//!   descriptors as two `&mut`. `pf_translate_icmp_af`'s `void *arg` is the ICMP header of
//!   `pd` or, given one, of the quoted descriptor.
//! - `pf_build_tcp`'s and `pf_send_tcp`'s fifteen values are [`PfTcpSeg`], named where they
//!   are given.
//! - The new network headers are built as values and copied in; LZ wrote them through
//!   `mtod` casts under `unsafe`.

use core::mem::offset_of;
use core::sync::atomic::Ordering;

use hal::sync::netlock::NetHeld;
use hal::user::bytes_of;
use sysdefs::base::endian::{htonl, htons, ntohl};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::mbuf::{
    M_COPYALL, M_DONTWAIT, M_TCP_CSUM_OUT, M_UDP_CSUM_OUT, MT_HEADER, PF_TAG_GENERATED,
};
use sysdefs::net::pfvar::{PF_IN, PF_OUT, PFRES_MEMORY, PFSTATE_SETPRIO, PfAddr};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{
    ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADDR, ICMP6_DST_UNREACH_ADMIN,
    ICMP6_DST_UNREACH_BEYONDSCOPE, ICMP6_DST_UNREACH_NOPORT, ICMP6_DST_UNREACH_NOROUTE,
    ICMP6_ECHO_REPLY, ICMP6_ECHO_REQUEST, ICMP6_PACKET_TOO_BIG, ICMP6_PARAM_PROB,
    ICMP6_PARAMPROB_HEADER, ICMP6_PARAMPROB_NEXTHEADER, ICMP6_TIME_EXCEEDED, ICMP6_WRUREPLY,
    ICMP6_WRUREQUEST, MLD_LISTENER_QUERY, MLD_LISTENER_REPORT, MLD_MTRACE, MLD_MTRACE_RESP,
    ND_NEIGHBOR_ADVERT, ND_NEIGHBOR_SOLICIT,
};
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
use sysdefs::netinet::ip::{IP_DF, IPTOS_LOWDELAY, IPVERSION, Ip};
use sysdefs::netinet::ip_icmp::{
    ICMP_ECHO, ICMP_ECHOREPLY, ICMP_IPV6_IAMHERE, ICMP_IPV6_WHEREAREYOU, ICMP_IREQ, ICMP_IREQREPLY,
    ICMP_MASKREPLY, ICMP_MASKREQ, ICMP_MOBILE_REGREPLY, ICMP_MOBILE_REGREQUEST, ICMP_PARAMPROB,
    ICMP_PARAMPROB_ERRATPTR, ICMP_PARAMPROB_LENGTH, ICMP_REDIRECT, ICMP_ROUTERADVERT,
    ICMP_ROUTERSOLICIT, ICMP_SOURCEQUENCH, ICMP_TIMXCEED, ICMP_TSTAMP, ICMP_TSTAMPREPLY,
    ICMP_UNREACH, ICMP_UNREACH_FILTER_PROHIB, ICMP_UNREACH_HOST, ICMP_UNREACH_HOST_PROHIB,
    ICMP_UNREACH_HOST_UNKNOWN, ICMP_UNREACH_ISOLATED, ICMP_UNREACH_NEEDFRAG, ICMP_UNREACH_NET,
    ICMP_UNREACH_NET_PROHIB, ICMP_UNREACH_NET_UNKNOWN, ICMP_UNREACH_PORT,
    ICMP_UNREACH_PRECEDENCE_CUTOFF, ICMP_UNREACH_PROTOCOL, ICMP_UNREACH_TOSHOST,
    ICMP_UNREACH_TOSNET,
};
use sysdefs::netinet::ip6::{IPV6_DEFHLIM, IPV6_VERSION, Ip6Hdr};
use sysdefs::netinet::tcp::{
    MAX_TCPOPTLEN, TCPOLEN_SACK, TCPOPT_MAXSEG, TCPOPT_SACK, TCPOPT_SACK_PERMITTED, TH_ACK, Tcphdr,
};

use crate::net::if_::unhandled_af;
use crate::net::mbuf::{
    MAX_LINKHDR, Mbuf, MbufBox, m_adj, m_cat, m_copyback, m_copym, m_gethdr, m_prepend, m_split,
};
use crate::net::pf::cksum::{
    PF_HI, PF_LO, pf_algnmnt, pf_cksum_cover, pf_cksum_fixup, pf_cksum_fixup_a, pf_cksum_uncover,
    pf_patch_8_at, pf_patch_16_at, pf_patch_32_at, pf_patch_32_unaligned,
};
use crate::net::pf::pd::{PfLoc, PfPdesc, pf_aneq, pf_find_tcpopt, pf_pull_hdr, reason_set};
use crate::net::pf::pfvar::{PfRule, PfStatePeer};
use crate::net::pf::pfvar_priv::PfState;
use crate::netinet::in_cksum::in_cksum;
use crate::netinet::ip_icmp::icmp_error;
use crate::netinet::ip_id::ip_randomid;
use crate::netinet::ip_input::ip_send;
use crate::netinet::ip_output::in_hdr_cksum_out;
use crate::netinet::ip_var::{IP_DEFTTL, ip_mtudisc};
use crate::netinet6::icmp6::icmp6_error;
use crate::netinet6::ip6_input::ip6_send;

/// The protocols as a header's `u8` holds them.
const TCP: u8 = IPPROTO_TCP as u8;
const UDP: u8 = IPPROTO_UDP as u8;
const ICMP: u8 = IPPROTO_ICMP as u8;
const ICMPV6: u8 = IPPROTO_ICMPV6 as u8;

/// `sizeof(struct ip)`, `sizeof(struct ip6_hdr)`.
const IP_LEN: u32 = size_of::<Ip>() as u32;
const IP6_LEN: u32 = size_of::<Ip6Hdr>() as u32;

/// What [`pf_icmp_mapping`] answers: the state an ICMP message belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PfIcmpMapping {
    /// The C's answer: the message is about another connection (or keeps no state), so it is
    /// not matched to a state of its own type.
    pub other_state: bool,
    /// `*icmp_dir`: `PF_IN` for a query, which matches a state of its type, `PF_OUT` for its
    /// answer, which matches one in the opposite direction.
    pub icmp_dir: u8,
    /// `*virtual_id`.
    pub virtual_id: u16,
    /// `*virtual_type`: the query's type, in network order.
    pub virtual_type: u16,
}

/// The fake id of a neighbour discovery or listener message: its address's words folded.
fn addr_id(a: &PfAddr) -> u16 {
    let h = a.addr32(0) ^ a.addr32(1) ^ a.addr32(2) ^ a.addr32(3);
    ((h >> 16) ^ (h & 0xffff)) as u16
}

/// `pf_icmp_mapping`: the direction, id and type under which an ICMP message of `type_` finds
/// or makes its state.
pub(crate) fn pf_icmp_mapping(pd: &PfPdesc<'_>, type_: u8) -> PfIcmpMapping {
    // A query or its answer: the state is the query's.
    let own = |query: u8, id: u16| PfIcmpMapping {
        other_state: false,
        icmp_dir: if type_ == query { PF_IN } else { PF_OUT },
        virtual_id: id,
        virtual_type: htons(u16::from(query)),
    };
    // An error: it belongs to the connection of the packet it quotes.
    let error = PfIcmpMapping {
        other_state: true,
        ..own(type_, 0)
    };
    match pd.af {
        AF_INET => match type_ {
            ICMP_ECHO | ICMP_ECHOREPLY => own(ICMP_ECHO, pd.icmp_id()),
            ICMP_TSTAMP | ICMP_TSTAMPREPLY => own(ICMP_TSTAMP, pd.icmp_id()),
            ICMP_IREQ | ICMP_IREQREPLY => own(ICMP_IREQ, pd.icmp_id()),
            ICMP_MASKREQ | ICMP_MASKREPLY => own(ICMP_MASKREQ, pd.icmp_id()),
            // Nothing sane to match on in these three.
            ICMP_IPV6_WHEREAREYOU | ICMP_IPV6_IAMHERE => own(ICMP_IPV6_WHEREAREYOU, 0),
            ICMP_MOBILE_REGREQUEST | ICMP_MOBILE_REGREPLY => own(ICMP_MOBILE_REGREQUEST, 0),
            ICMP_ROUTERSOLICIT | ICMP_ROUTERADVERT => own(ICMP_ROUTERSOLICIT, 0),
            ICMP_UNREACH | ICMP_SOURCEQUENCH | ICMP_REDIRECT | ICMP_TIMXCEED | ICMP_PARAMPROB => {
                error
            }
            // Every other type gets a state of its own and matches in one direction.
            _ => own(type_, 0),
        },
        AF_INET6 => match type_ {
            ICMP6_ECHO_REQUEST | ICMP6_ECHO_REPLY => own(ICMP6_ECHO_REQUEST, pd.icmp_id()),
            // A report comes without a query too, and answers one from other addresses: both
            // are queries.
            MLD_LISTENER_QUERY | MLD_LISTENER_REPORT => PfIcmpMapping {
                icmp_dir: PF_IN,
                ..own(MLD_LISTENER_QUERY, addr_id(&pd.icmp6_addr()))
            },
            // ICMP6_FQDN's and ICMP6_NI's queries and replies are of these types too.
            ICMP6_WRUREQUEST | ICMP6_WRUREPLY => own(ICMP6_WRUREQUEST, 0),
            MLD_MTRACE | MLD_MTRACE_RESP => own(MLD_MTRACE, 0),
            // An advertisement nobody asked for makes no state, even under a rule that keeps
            // it: nobody answers one.
            ND_NEIGHBOR_SOLICIT | ND_NEIGHBOR_ADVERT => PfIcmpMapping {
                other_state: type_ == ND_NEIGHBOR_ADVERT,
                ..own(ND_NEIGHBOR_SOLICIT, addr_id(&pd.icmp6_addr()))
            },
            // ND_REDIRECT is not among the errors: the packet it quotes is optional.
            ICMP6_DST_UNREACH | ICMP6_PACKET_TOO_BIG | ICMP6_TIME_EXCEEDED | ICMP6_PARAM_PROB => {
                error
            }
            _ => own(type_, 0),
        },
        af => unhandled_af(i32::from(af)),
    }
}

/// `pf_translate_icmp`: the address at `qa` and the port at `qp` of the packet that `pd`, an
/// ICMP error, quotes (`pd2`'s; no port when `qp` is none) become `na` and `np`, and so does
/// the address at `oa` of `pd`'s own header, when given. `pd`'s checksum follows; the quoted
/// packet's own, if any, is left.
pub(crate) fn pf_translate_icmp(
    pd: &mut PfPdesc<'_>,
    pd2: &mut PfPdesc<'_>,
    qa: PfLoc,
    qp: PfLoc,
    oa: PfLoc,
    na: &PfAddr,
    np: u16,
) {
    // the quoted protocol port
    if qp != PfLoc::None {
        let mut port = pd2.ld16(qp).to_ne_bytes();
        if pf_patch_16_at(pd, &mut port, np) != 0 {
            pd2.st16(qp, np);
        }
    }

    // the quoted IP address
    let old = pd2.ld_addr(qa);
    let (af, proto) = (pd.af, pd.proto);
    pd.with_pcksum(|c| pf_cksum_fixup_a(c, &old, na, af, proto));
    pd2.st_addr(qa, na, af);

    // the network header's
    if oa != PfLoc::None {
        pf_translate_a(pd, oa, na);
    }
}

/// `pf_translate_a`: the address at `a`, the packet's own source or destination, becomes `an`,
/// and the transport checksum over the pseudo header follows; the number of rewrites.
pub(crate) fn pf_translate_a(pd: &mut PfPdesc<'_>, a: PfLoc, an: &PfAddr) -> u32 {
    let old = pd.ld_addr(a);
    let (af, proto) = (pd.af, pd.proto);
    if !pf_aneq(&old, an, af) {
        return 0;
    }
    // The other protocols have no pseudo header.
    if matches!(proto, TCP | UDP | ICMPV6) {
        pd.with_pcksum(|c| pf_cksum_fixup_a(c, &old, an, af, proto));
    }
    pd.st_addr(a, an, af);
    1
}

/// The IPv4 header pf puts before a translated packet: its checksum left zero.
fn new_ip(tos: u8, len: u32, ttl: u8, proto: u8, src: &PfAddr, dst: &PfAddr) -> Ip {
    let mut h = Ip {
        ip_tos: tos,
        ip_len: htons(len as u16),
        ip_id: htons(ip_randomid()),
        ip_off: htons(IP_DF),
        ip_ttl: ttl,
        ip_p: proto,
        ip_src: src.v4(),
        ip_dst: dst.v4(),
        ..Ip::default()
    };
    h.set_ip_v(IPVERSION);
    h.set_ip_hl((IP_LEN >> 2) as u8);
    h
}

/// The IPv6 header pf puts before a translated packet: the hop limit at most the default.
fn new_ip6(tos: u8, plen: u32, ttl: u8, proto: u8, src: &PfAddr, dst: &PfAddr) -> Ip6Hdr {
    let mut h = Ip6Hdr::zeroed();
    h.set_ip6_vfc(IPV6_VERSION);
    h.ip6_flow |= htonl(u32::from(tos) << 20);
    h.ip6_plen = htons(plen as u16);
    h.ip6_nxt = proto;
    h.ip6_hlim = if ttl == 0 || ttl > IPV6_DEFHLIM {
        IPV6_DEFHLIM
    } else {
        ttl
    };
    h.ip6_src = src.v6();
    h.ip6_dst = dst.v6();
    h
}

/// The packet `m` with `hdr` before its data.
fn prepend(m: MbufBox, hdr: &[u8]) -> Result<MbufBox, Errno> {
    let mut m = m_prepend(m, hdr.len() as i32, M_DONTWAIT).ok_or(Errno::ENOBUFS)?;
    m_copyback(&mut m, 0, hdr, M_DONTWAIT)?;
    Ok(m)
}

/// `pf_translate_af`: the packet's network header, of family `af`, replaced by one of `naf`
/// from `nsaddr` to `ndaddr`, its checksum moved to the new pseudo header and the header copy
/// written back. The packet's first mbuf changes, so its addresses have no location after it.
/// `ENOBUFS`: the packet is lost (`pd.m` none) or not whole, and its caller drops it.
pub(crate) fn pf_translate_af(pd: &mut PfPdesc<'_>) -> Result<(), Errno> {
    let zero = PfAddr::zeroed();
    let ohlen = pd.off;
    let dlen = (pd.tot_len as u32).wrapping_sub(pd.off);
    let naf_proto = pd.proto;
    // The protocol before `pf_translate_icmp_af` changed it.
    let af_proto = match naf_proto {
        ICMP => ICMPV6,
        ICMPV6 => ICMP,
        p => p,
    };
    let (af, naf) = (pd.af, pd.naf);
    let mut copyback = false;

    // The old pseudo header taken out. TCP's and UDP's protocol and length stay the same.
    if af_proto == ICMPV6 {
        pd.with_pcksum(|c| {
            pf_cksum_fixup(c, htons(u16::from(af_proto)), 0, af_proto);
            pf_cksum_fixup(c, htons(dlen as u16), 0, af_proto);
        });
    }
    if matches!(af_proto, ICMPV6 | UDP | TCP) {
        let (src, dst) = (pd.ld_addr(pd.src), pd.ld_addr(pd.dst));
        pd.with_pcksum(|c| {
            pf_cksum_fixup_a(c, &src, &zero, af, af_proto);
            pf_cksum_fixup_a(c, &dst, &zero, af, af_proto);
        });
        copyback = true;
    }

    // the network header replaced
    let Some(m) = pd.m.take() else {
        return Err(Errno::ENOBUFS);
    };
    m_adj(&m, pd.off as i32);
    pd.src = PfLoc::None;
    pd.dst = PfLoc::None;
    let (m, hlen) = match naf {
        AF_INET => {
            let h = new_ip(
                pd.tos,
                IP_LEN.wrapping_add(dlen),
                pd.ttl,
                pd.proto,
                &pd.nsaddr,
                &pd.ndaddr,
            );
            (prepend(m, bytes_of(&[h]))?, IP_LEN)
        }
        AF_INET6 => {
            let h = new_ip6(pd.tos, dlen, pd.ttl, pd.proto, &pd.nsaddr, &pd.ndaddr);
            (prepend(m, bytes_of(&[h]))?, IP6_LEN)
        }
        naf => unhandled_af(i32::from(naf)),
    };
    pd.m = Some(m);
    pd.off = hlen;
    pd.tot_len = pd
        .tot_len
        .wrapping_add(u64::from(hlen))
        .wrapping_sub(u64::from(ohlen));

    // UDP over IPv6 must be checksummed (RFC 2460, page 27): a packet without one gets it on
    // its way out.
    if naf_proto == UDP
        && naf == AF_INET6
        && pd.ld16(pd.pcksum) == 0
        && let Some(m) = &pd.m
    {
        let csum = &m.m_pkthdr().csum_flags;
        csum.set(csum.get() | M_UDP_CSUM_OUT);
    }

    // The new pseudo header covered.
    if naf_proto == ICMPV6 {
        pd.with_pcksum(|c| {
            pf_cksum_fixup(c, 0, htons(u16::from(naf_proto)), naf_proto);
            pf_cksum_fixup(c, 0, htons(dlen as u16), naf_proto);
        });
    }
    if matches!(naf_proto, ICMPV6 | UDP | TCP) {
        let (src, dst) = (pd.nsaddr, pd.ndaddr);
        pd.with_pcksum(|c| {
            pf_cksum_fixup_a(c, &zero, &src, naf, naf_proto);
            pf_cksum_fixup_a(c, &zero, &dst, naf, naf_proto);
        });
        copyback = true;
    }

    // the header copy, checksum included, written back
    if copyback {
        let hdr = &pd.hdr.bytes()[..pd.hdrlen as usize];
        if let Some(m) = pd.m.as_mut() {
            m_copyback(m, pd.off as i32, hdr, M_DONTWAIT)?;
        }
    }
    Ok(())
}

/// `pf_change_icmp_af`: the IP header at `ipoff2` that the ICMP error `pd` quotes, of the
/// packet `pd2` describes and of family `af`, replaced by one of `naf` from `src` to `dst`;
/// `pd`'s checksum and both descriptors' lengths follow. The outer header is left for
/// `pf_translate_af`. `Err` when the families are not the two, or for want of an mbuf: the
/// packet is not whole, and its caller drops it.
pub(crate) fn pf_change_icmp_af(
    pd: &mut PfPdesc<'_>,
    pd2: &mut PfPdesc<'_>,
    ipoff2: u32,
    src: &PfAddr,
    dst: &PfAddr,
    af: SaFamily,
    naf: SaFamily,
) -> Result<(), Errno> {
    if !matches!((af, naf), (AF_INET, AF_INET6) | (AF_INET6, AF_INET)) {
        return Err(Errno::EAFNOSUPPORT);
    }

    // the chain split on the quoted header's boundary
    let n = match pd.m.as_mut() {
        Some(m) => m_split(m, ipoff2 as i32, M_DONTWAIT),
        None => None,
    };
    let n = n.ok_or(Errno::ENOBUFS)?;
    let ohlen = pd2.off.wrapping_sub(ipoff2);
    let proto = pd.proto;

    // the old quoted header trimmed
    let old = in_cksum(&n, ohlen as i32);
    pd.with_pcksum(|c| pf_cksum_uncover(c, old, proto));
    m_adj(&n, ohlen as i32);

    // a new, translated one before the rest
    let plen = (pd2.tot_len as u32).wrapping_sub(ohlen);
    let (n, hlen) = if naf == AF_INET {
        let p = if pd2.proto == ICMPV6 { ICMP } else { pd2.proto };
        let h = new_ip(0, IP_LEN.wrapping_add(plen), pd2.ttl, p, src, dst);
        let mut n = prepend(n, bytes_of(&[h]))?;
        in_hdr_cksum_out(&mut n, None);
        // An IPv4 header of ours sums to zero: nothing to cover.
        (n, IP_LEN)
    } else {
        let p = if pd2.proto == ICMP { ICMPV6 } else { pd2.proto };
        let h = new_ip6(0, plen, pd2.ttl, p, src, dst);
        let n = prepend(n, bytes_of(&[h]))?;
        let new = in_cksum(&n, IP6_LEN as i32);
        pd.with_pcksum(|c| pf_cksum_cover(c, new, proto));
        (n, IP6_LEN)
    };

    // the quoted packet joined to the outer header again
    if let Some(m) = pd.m.as_mut() {
        let nlen = n.m_pkthdr().len.get();
        m_cat(m, Some(n));
        let len = &m.m_pkthdr().len;
        len.set(len.get() + nlen);
    }

    let d = hlen.wrapping_sub(ohlen);
    if proto == ICMPV6 {
        // the pseudo header's length
        let dlen = (pd.tot_len as u32).wrapping_sub(pd.off);
        let (was, now) = (htons(dlen as u16), htons(dlen.wrapping_add(d) as u16));
        pd.with_pcksum(|c| pf_cksum_fixup(c, was, now, proto));
    }
    let longer = |len: u64| {
        len.wrapping_add(u64::from(hlen))
            .wrapping_sub(u64::from(ohlen))
    };
    pd.tot_len = longer(pd.tot_len);
    pd2.tot_len = longer(pd2.tot_len);
    pd2.off = pd2.off.wrapping_add(d);
    Ok(())
}

/// The type, code and MTU of an ICMPv6 message as ICMP's, and the header byte a parameter
/// problem points at; `None` for a message ICMP does not have.
fn icmp6_to_icmp(type_: u8, code: u8, mtu: u32, pptr: u32) -> Option<(u8, u8, u32, Option<u32>)> {
    const VFC: u32 = offset_of!(Ip6Hdr, ip6_flow) as u32;
    const TC: u32 = VFC + 1;
    const PLEN: u32 = offset_of!(Ip6Hdr, ip6_plen) as u32;
    const PLEN1: u32 = PLEN + 1;
    const NXT: u32 = offset_of!(Ip6Hdr, ip6_nxt) as u32;
    const HLIM: u32 = offset_of!(Ip6Hdr, ip6_hlim) as u32;
    const SRC: u32 = offset_of!(Ip6Hdr, ip6_src) as u32;
    const DST: u32 = offset_of!(Ip6Hdr, ip6_dst) as u32;

    Some(match type_ {
        ICMP6_ECHO_REQUEST => (ICMP_ECHO, code, mtu, None),
        ICMP6_ECHO_REPLY => (ICMP_ECHOREPLY, code, mtu, None),
        ICMP6_DST_UNREACH => {
            let code = match code {
                ICMP6_DST_UNREACH_NOROUTE
                | ICMP6_DST_UNREACH_BEYONDSCOPE
                | ICMP6_DST_UNREACH_ADDR => ICMP_UNREACH_HOST,
                ICMP6_DST_UNREACH_ADMIN => ICMP_UNREACH_HOST_PROHIB,
                ICMP6_DST_UNREACH_NOPORT => ICMP_UNREACH_PORT,
                _ => return None,
            };
            (ICMP_UNREACH, code, mtu, None)
        }
        // The IPv4 header is 20 bytes shorter.
        ICMP6_PACKET_TOO_BIG => (
            ICMP_UNREACH,
            ICMP_UNREACH_NEEDFRAG,
            mtu.wrapping_sub(IP6_LEN - IP_LEN),
            None,
        ),
        ICMP6_TIME_EXCEEDED => (ICMP_TIMXCEED, code, mtu, None),
        ICMP6_PARAM_PROB => match code {
            ICMP6_PARAMPROB_HEADER => {
                let ptr = match pptr {
                    VFC => 0,
                    TC => offset_of!(Ip, ip_tos),
                    PLEN | PLEN1 => offset_of!(Ip, ip_len),
                    NXT => offset_of!(Ip, ip_p),
                    HLIM => offset_of!(Ip, ip_ttl),
                    SRC..DST => offset_of!(Ip, ip_src),
                    DST..IP6_LEN => offset_of!(Ip, ip_dst),
                    _ => return None,
                };
                (
                    ICMP_PARAMPROB,
                    ICMP_PARAMPROB_ERRATPTR,
                    mtu,
                    Some(ptr as u32),
                )
            }
            ICMP6_PARAMPROB_NEXTHEADER => (ICMP_UNREACH, ICMP_UNREACH_PROTOCOL, mtu, None),
            _ => return None,
        },
        _ => return None,
    })
}

/// The type, code and MTU of an ICMP message as ICMPv6's, and the header byte a parameter
/// problem points at; `None` for a message ICMPv6 does not have.
fn icmp_to_icmp6(type_: u8, code: u8, mtu: u16, pptr: u8) -> Option<(u8, u8, u16, Option<u32>)> {
    const TOS: usize = offset_of!(Ip, ip_tos);
    const LEN: usize = offset_of!(Ip, ip_len);
    const LEN1: usize = LEN + 1;
    const TTL: usize = offset_of!(Ip, ip_ttl);
    const P: usize = offset_of!(Ip, ip_p);
    const SRC: usize = offset_of!(Ip, ip_src);
    const DST: usize = offset_of!(Ip, ip_dst);
    const END: usize = size_of::<Ip>();
    const NXT: u32 = offset_of!(Ip6Hdr, ip6_nxt) as u32;

    Some(match type_ {
        ICMP_ECHO => (ICMP6_ECHO_REQUEST, code, mtu, None),
        ICMP_ECHOREPLY => (ICMP6_ECHO_REPLY, code, mtu, None),
        ICMP_UNREACH => match code {
            ICMP_UNREACH_NET
            | ICMP_UNREACH_HOST
            | ICMP_UNREACH_NET_UNKNOWN
            | ICMP_UNREACH_HOST_UNKNOWN
            | ICMP_UNREACH_ISOLATED
            | ICMP_UNREACH_TOSNET
            | ICMP_UNREACH_TOSHOST => (ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE, mtu, None),
            ICMP_UNREACH_PORT => (ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOPORT, mtu, None),
            ICMP_UNREACH_NET_PROHIB
            | ICMP_UNREACH_HOST_PROHIB
            | ICMP_UNREACH_FILTER_PROHIB
            | ICMP_UNREACH_PRECEDENCE_CUTOFF => {
                (ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN, mtu, None)
            }
            ICMP_UNREACH_PROTOCOL => (ICMP6_PARAM_PROB, ICMP6_PARAMPROB_NEXTHEADER, mtu, Some(NXT)),
            ICMP_UNREACH_NEEDFRAG => (
                ICMP6_PACKET_TOO_BIG,
                0,
                mtu.wrapping_add((IP6_LEN - IP_LEN) as u16),
                None,
            ),
            _ => return None,
        },
        ICMP_TIMXCEED => (ICMP6_TIME_EXCEEDED, code, mtu, None),
        ICMP_PARAMPROB => {
            if !matches!(code, ICMP_PARAMPROB_ERRATPTR | ICMP_PARAMPROB_LENGTH) {
                return None;
            }
            let ptr = match usize::from(pptr) {
                p @ (0 | TOS) => p,
                LEN | LEN1 => offset_of!(Ip6Hdr, ip6_plen),
                TTL => offset_of!(Ip6Hdr, ip6_hlim),
                P => offset_of!(Ip6Hdr, ip6_nxt),
                SRC..DST => offset_of!(Ip6Hdr, ip6_src),
                DST..END => offset_of!(Ip6Hdr, ip6_dst),
                _ => return None,
            };
            (
                ICMP6_PARAM_PROB,
                ICMP6_PARAMPROB_HEADER,
                mtu,
                Some(ptr as u32),
            )
        }
        _ => return None,
    })
}

/// `pf_translate_icmp_af`: the ICMP header of `pd`, or of the packet `quoted` it carries, made
/// a header of family `af` (`AF_INET6`: ICMP becomes ICMPv6), `pd`'s checksum following;
/// `false`, nothing changed, for a message the other family does not have.
#[must_use]
pub(crate) fn pf_translate_icmp_af(
    pd: &mut PfPdesc<'_>,
    af: SaFamily,
    quoted: Option<&mut PfPdesc<'_>>,
) -> bool {
    // The type, the code and the second word: the MTU, the pointer or the id.
    let h = quoted.as_deref().unwrap_or(&*pd);
    let (mut type_, mut code) = (h.ld8(PfLoc::Hdr(0)), h.ld8(PfLoc::Hdr(1)));
    let mut word = h.ld32(PfLoc::Hdr(4)).to_ne_bytes();
    match af {
        AF_INET => {
            let v = u32::from_be_bytes(word);
            let Some((t, c, mtu, ptr)) = icmp6_to_icmp(type_, code, v, v) else {
                return false;
            };
            pf_patch_8_at(pd, &mut type_, t, PF_HI);
            pf_patch_8_at(pd, &mut code, c, PF_LO);
            // aligns well with an ICMP nextmtu
            pf_patch_32_at(pd, &mut word, htonl(mtu));
            // ICMP's pointer is the word's first byte
            if let Some(ptr) = ptr {
                pf_patch_32_at(pd, &mut word, htonl(ptr << 24));
            }
        }
        AF_INET6 => {
            let [pptr, _, mtu @ ..] = word;
            let Some((t, c, mtu, ptr)) = icmp_to_icmp6(type_, code, u16::from_be_bytes(mtu), pptr)
            else {
                return false;
            };
            pf_patch_8_at(pd, &mut type_, t, PF_HI);
            pf_patch_8_at(pd, &mut code, c, PF_LO);
            let mut half = [word[2], word[3]];
            pf_patch_16_at(pd, &mut half, htons(mtu));
            word[2..].copy_from_slice(&half);
            if let Some(ptr) = ptr {
                pf_patch_32_at(pd, &mut word, htonl(ptr));
            }
        }
        _ => return true,
    }
    let store = |h: &mut PfPdesc<'_>| {
        h.st8(PfLoc::Hdr(0), type_);
        h.st8(PfLoc::Hdr(1), code);
        h.st32(PfLoc::Hdr(4), u32::from_ne_bytes(word));
    };
    match quoted {
        Some(q) => store(q),
        None => store(pd),
    }
    true
}

/// `TCPOLEN_MINSACK`.
const TCPOLEN_MINSACK: u8 = TCPOLEN_SACK + 2;

/// `pf_modulate_sack`: the sequence numbers in the segment's SACK options moved back by
/// `dst`'s modulation (credits to Krzysztof Pfaff for report and patch); whether there were
/// any, and so the header is to be copied back.
pub(crate) fn pf_modulate_sack(pd: &mut PfPdesc<'_>, dst: &PfStatePeer) -> bool {
    const TH_LEN: usize = size_of::<Tcphdr>();
    let th_off = usize::from(pd.ld8(PfLoc::Hdr(offset_of!(Tcphdr, th_x2_off) as u8)) >> 4) << 2;
    let Some(olen) = th_off
        .checked_sub(TH_LEN)
        .filter(|&n| n >= usize::from(TCPOLEN_MINSACK))
    else {
        return false;
    };
    let mut opts = [0u8; MAX_TCPOPTLEN];
    let opts = &mut opts[..olen];
    let optsoff = pd.off as i32 + TH_LEN as i32;
    match &pd.m {
        Some(m) if pf_pull_hdr(m, optsoff, opts, None, pd.af) => {}
        _ => return false,
    }

    let seqdiff = dst.seqdiff.get();
    let mut copyback = false;
    let mut opt = 0;
    while let Some(at) = pf_find_tcpopt(opts, opt, TCPOPT_SACK, TCPOLEN_MINSACK) {
        // The option's blocks that lie whole in it and in the options.
        let end = (at + usize::from(opts[at + 1])).min(olen);
        let (blocks, _) = opts[at + 2..end].as_chunks_mut::<4>();
        let whole = blocks.len() & !1;
        for (i, seq) in blocks[..whole].iter_mut().enumerate() {
            let v = htonl(ntohl(u32::from_ne_bytes(*seq)).wrapping_sub(seqdiff));
            pf_patch_32_unaligned(pd, seq, v, pf_algnmnt(at + 2 + 4 * i));
        }
        copyback = true;
        opt = at + usize::from(opts[at + 1]);
    }

    if copyback && let Some(m) = pd.m.as_mut() {
        // The options were read from there, so the C's copy cannot fail; here it can, when the
        // cluster is shared and there is none for a copy. The options then stay as they were,
        // and the segment, its checksum changed, is refused by its receiver.
        let _ = m_copyback(m, optsoff, opts, M_DONTWAIT);
    }
    copyback
}

/// The TCP segment [`pf_build_tcp`] builds: the C's arguments, by name.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PfTcpSeg {
    /// `af`.
    pub af: SaFamily,
    /// `saddr`.
    pub saddr: PfAddr,
    /// `daddr`.
    pub daddr: PfAddr,
    /// `sport`, in network order.
    pub sport: u16,
    /// `dport`, in network order.
    pub dport: u16,
    /// `seq`.
    pub seq: u32,
    /// `ack`.
    pub ack: u32,
    /// `flags` (`TH_*`).
    pub flags: u8,
    /// `win`.
    pub win: u16,
    /// `mss`: the maximum segment size option, 0 for none.
    pub mss: u16,
    /// `ttl`: 0 for the system's.
    pub ttl: u8,
    /// `tag`: the packet is marked as pf's own (`PF_TAG_GENERATED`), which pf lets through.
    pub tag: bool,
    /// `rtag`: the packet's pf tag.
    pub rtag: u16,
    /// `sack`: a SACK-permitted option.
    pub sack: bool,
    /// `rdom`: the routing domain.
    pub rdom: u32,
}

/// What the rule `r` gives a packet pf makes: its priority and its queue.
fn rule_to_pkt(m: &Mbuf, r: Option<&PfRule>) {
    if let Some(r) = r {
        let pf = &m.m_pkthdr().pf;
        if r.wire.scrub_flags & PFSTATE_SETPRIO != 0 {
            pf.prio.set(r.wire.set_prio[0]);
        }
        if r.wire.qid != 0 {
            pf.qid.set(r.wire.qid);
        }
    }
}

/// `pf_build_tcp`: a packet holding the segment `t`, on behalf of the rule `r`; `None`, with
/// `PFRES_MEMORY`, without an mbuf.
pub(crate) fn pf_build_tcp(
    r: Option<&PfRule>,
    t: &PfTcpSeg,
    reason: Option<&mut u16>,
) -> Option<MbufBox> {
    // The segment: the header and its options, padded to whole words.
    let mut seg = [0u8; size_of::<Tcphdr>() + 8];
    let mut tlen = size_of::<Tcphdr>();
    if t.mss != 0 {
        seg[tlen..tlen + 2].copy_from_slice(&[TCPOPT_MAXSEG, 4]);
        seg[tlen + 2..tlen + 4].copy_from_slice(&t.mss.to_be_bytes());
        tlen += 4;
    }
    if t.sack {
        seg[tlen..tlen + 2].copy_from_slice(&[TCPOPT_SACK_PERMITTED, 2]);
        tlen += 4;
    }
    let mut th = Tcphdr {
        th_sport: t.sport,
        th_dport: t.dport,
        th_seq: htonl(t.seq),
        th_ack: htonl(t.ack),
        th_flags: t.flags,
        th_win: htons(t.win),
        ..Tcphdr::default()
    };
    th.set_th_off((tlen >> 2) as u8);
    seg[..size_of::<Tcphdr>()].copy_from_slice(bytes_of(&[th]));

    let hlen = match t.af {
        AF_INET => IP_LEN,
        AF_INET6 => IP6_LEN,
        af => unhandled_af(i32::from(af)),
    } as usize;
    let len = hlen + tlen;

    // the outgoing mbuf
    let Some(mut m) = m_gethdr(M_DONTWAIT, MT_HEADER) else {
        reason_set(reason, PFRES_MEMORY);
        return None;
    };
    let h = m.m_pkthdr();
    if t.tag {
        h.pf.flags.set(h.pf.flags.get() | PF_TAG_GENERATED);
    }
    h.pf.tag.set(t.rtag);
    h.ph_rtableid.set(t.rdom);
    rule_to_pkt(&m, r);
    h.ph_ifidx.set(0);
    h.csum_flags.set(h.csum_flags.get() | M_TCP_CSUM_OUT);
    h.len.set(len as i32);
    // `m_gethdr`'s mbuf has room for the largest link header before the packet.
    m.data_add(MAX_LINKHDR.load(Ordering::Relaxed) as isize);
    m.m_len().set(len as u32);

    // The mbuf is ours alone: writable.
    let data = m.data_mut()?;
    if t.af == AF_INET {
        let mut ip = Ip {
            ip_tos: IPTOS_LOWDELAY,
            ip_len: htons(len as u16),
            ip_off: htons(if ip_mtudisc.load(Ordering::Relaxed) != 0 {
                IP_DF
            } else {
                0
            }),
            ip_ttl: if t.ttl != 0 {
                t.ttl
            } else {
                IP_DEFTTL.load(Ordering::Relaxed) as u8
            },
            ip_p: TCP,
            ip_src: t.saddr.v4(),
            ip_dst: t.daddr.v4(),
            ..Ip::default()
        };
        ip.set_ip_v(IPVERSION);
        ip.set_ip_hl((IP_LEN >> 2) as u8);
        data[..hlen].copy_from_slice(bytes_of(&[ip]));
    } else {
        let mut ip6 = new_ip6(0, tlen as u32, 0, TCP, &t.saddr, &t.daddr);
        if t.ttl != 0 {
            ip6.ip6_hlim = t.ttl;
        }
        data[..hlen].copy_from_slice(bytes_of(&[ip6]));
    }
    data[hlen..].copy_from_slice(&seg[..tlen]);
    Some(m)
}

/// `pf_send_tcp`: builds the segment `t` (never with `sack`) and queues it for output.
pub(crate) fn pf_send_tcp(r: Option<&PfRule>, t: &PfTcpSeg, reason: Option<&mut u16>) {
    let t = PfTcpSeg { sack: false, ..*t };
    let Some(m) = pf_build_tcp(r, &t, reason) else {
        return;
    };
    match t.af {
        AF_INET => ip_send(m),
        _ => ip6_send(m),
    }
}

/// `pf_send_challenge_ack`: answers a SYN that matches the existing state `st`, but for the
/// TCP window check, with an ACK on behalf of its destination: the sender stays silent, or
/// sends a RST with which both the firewall and the remote peer purge the dead state.
pub(crate) fn pf_send_challenge_ack(
    pd: &PfPdesc<'_>,
    st: &PfState,
    src: &PfStatePeer,
    dst: &PfStatePeer,
    reason: Option<&mut u16>,
) {
    let t = PfTcpSeg {
        af: pd.af,
        saddr: pd.ld_addr(pd.dst),
        daddr: pd.ld_addr(pd.src),
        sport: pd.ld16(PfLoc::Hdr(offset_of!(Tcphdr, th_dport) as u8)),
        dport: pd.ld16(PfLoc::Hdr(offset_of!(Tcphdr, th_sport) as u8)),
        seq: dst.seqlo.get(),
        ack: src.seqlo.get(),
        flags: TH_ACK,
        ttl: st.rule.wire.return_ttl,
        tag: true,
        rdom: u32::from(pd.rdomain),
        ..PfTcpSeg::default()
    };
    pf_send_tcp(Some(&*st.rule), &t, reason);
}

/// `pf_send_icmp`: answers the packet `m`, of family `af`, with an ICMP error, on behalf of
/// the rule `r`. The packet is copied: pf still drops it itself.
#[allow(clippy::too_many_arguments)] // the C's seven, and the net lock's proof
pub(crate) fn pf_send_icmp(
    m: &mut Mbuf,
    type_: u8,
    code: u8,
    param: i32,
    af: SaFamily,
    r: Option<&PfRule>,
    rdomain: u32,
    net: &NetHeld<'_>,
) {
    let Some(m0) = m_copym(m, 0, M_COPYALL, M_DONTWAIT) else {
        return;
    };
    let h = m0.m_pkthdr();
    h.pf.flags.set(h.pf.flags.get() | PF_TAG_GENERATED);
    h.ph_rtableid.set(rdomain);
    rule_to_pkt(&m0, r);
    match af {
        AF_INET => icmp_error(m0, type_, code, 0, param, net),
        AF_INET6 => icmp6_error(m0, type_, code, param, net),
        _ => drop(m0),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::pfvar::PfRuleWire;
    use sysdefs::netinet::icmp6::ND_ROUTER_ADVERT;

    use super::*;
    use crate::net::mbuf::{MChainBuilder, MbufList, m_get, m_gethdr, m_leadingspace, mclgetl};
    use crate::net::pf::pd::testpd::{
        ICMP, ICMP6, Rng, TCP, UDP, cksum, contents, desc, flush, ip, ip_len, mbuf, port, setup,
    };
    use crate::net::pf::pfvar_priv::testpf;
    use crate::netinet::ip_input::ip_send_test_take;
    use crate::netinet::ip_output::in_proto_cksum_out;
    use crate::netinet6::ip6_input::ip6_send_test_take;
    use crate::netinet6::ip6_output::in6_proto_cksum_out;
    use sysdefs::net::mbuf::{MHLEN, MT_DATA};

    const A: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0xff, 0xfe];
    const B: [u8; 16] = [0x20, 1, 0xd, 0xb8, 9, 9, 8, 8, 7, 7, 6, 6, 5, 5, 0x12, 0x34];
    const C: PfAddr = PfAddr {
        addr8: [0xfd, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe],
    };
    const D: PfAddr = PfAddr {
        addr8: [0xfe, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0, 0, 0, 7],
    };

    fn pf_iter(ml: MbufList) -> Vec<Vec<u8>> {
        let mut ml = ml;
        let mut v = Vec::new();
        while let Some(m) = crate::net::mbuf::ml_dequeue(&mut ml) {
            v.push(contents(&m));
        }
        v
    }

    /// Every type of both families against the C's table (`pf.c:2917-3120`): the queries and
    /// their answers share an id and a type, the errors keep theirs, the rest keep state alone.
    #[test]
    fn an_icmp_message_maps_to_its_query() {
        let _s = setup();
        let pd4 = desc(&ip(AF_INET, ICMP, &A, &B, &[8, 0, 0, 0, 0xab, 0xcd, 0, 1]));
        let id = u16::from_ne_bytes([0xab, 0xcd]);
        // query, answer, whether the id counts
        let v4 = [
            (8, 0, true),
            (13, 14, true),
            (15, 16, true),
            (17, 18, true),
            (33, 34, false),
            (35, 36, false),
            (10, 9, false),
        ];
        for t in 0..=255u8 {
            let q = v4.iter().find(|q| q.0 == t || q.1 == t);
            let want = PfIcmpMapping {
                other_state: matches!(t, 3 | 4 | 5 | 11 | 12),
                icmp_dir: if q.is_some_and(|q| q.1 == t) {
                    PF_OUT
                } else {
                    PF_IN
                },
                virtual_id: if q.is_some_and(|q| q.2) { id } else { 0 },
                virtual_type: port(u16::from(q.map_or(t, |q| q.0))),
            };
            assert_eq!(pf_icmp_mapping(&pd4, t), want, "ICMP type {t}");
        }

        let mut b = std::vec![128, 0, 0, 0, 0xab, 0xcd, 0, 1];
        b.extend(A);
        let mut pd6 = desc(&ip(AF_INET6, ICMP6, &A, &B, &b));
        // The address the listener and neighbour messages name.
        pd6.hdr = crate::net::pf::pd::PfPdescHdr::Mld(sysdefs::netinet::icmp6::MldHdr {
            mld_addr: C.v6(),
            ..Default::default()
        });
        pd6.st16(PfLoc::Hdr(4), id);
        let h = C.addr8.chunks(4).fold(0u32, |h, w| {
            h ^ u32::from_ne_bytes([w[0], w[1], w[2], w[3]])
        });
        let fake = (h >> 16) as u16 ^ h as u16;
        for t in 0..=255u8 {
            let (other_state, dir, vid, vt) = match t {
                128 => (false, PF_IN, id, 128),
                129 => (false, PF_OUT, id, 128),
                130 | 131 => (false, PF_IN, fake, 130),
                139 => (false, PF_IN, 0, 139),
                140 => (false, PF_OUT, 0, 139),
                201 => (false, PF_IN, 0, 201),
                200 => (false, PF_OUT, 0, 201),
                135 => (false, PF_IN, fake, 135),
                136 => (true, PF_OUT, fake, 135),
                1..=4 => (true, PF_IN, 0, t),
                _ => (false, PF_IN, 0, t),
            };
            let want = PfIcmpMapping {
                other_state,
                icmp_dir: dir,
                virtual_id: vid,
                virtual_type: port(u16::from(vt)),
            };
            assert_eq!(pf_icmp_mapping(&pd6, t), want, "ICMPv6 type {t}");
        }
    }

    #[test]
    fn an_address_rewrite_keeps_the_checksum_right() {
        let _s = setup();
        for (af, off) in [(AF_INET, 20), (AF_INET6, 40)] {
            for proto in [TCP, UDP, if af == AF_INET { ICMP } else { ICMP6 }] {
                let mut pd = desc(&ip(af, proto, &A, &B, &[3; 40]));
                let (src, dst) = (pd.src, pd.dst);
                assert_eq!(pf_translate_a(&mut pd, src, &C), 1);
                assert_eq!(pf_translate_a(&mut pd, dst, &D), 1);
                assert_eq!(pf_translate_a(&mut pd, dst, &D), 0, "already so");
                flush(&mut pd);
                let m = pd.m.as_ref().unwrap();
                assert_eq!(cksum(m, af, proto, off), 0, "{af} {proto}");
                let n = if af == AF_INET { 4 } else { 16 };
                let at = off - 2 * n;
                let b = contents(m);
                assert_eq!(b[at..at + n], C.addr8[..n]);
                assert_eq!(b[at + n..off], D.addr8[..n]);
            }
        }
    }

    /// TCP, UDP and an echo to the other family and back: the same payload, a right checksum
    /// and length each time.
    #[test]
    fn a_packet_changes_family_with_its_checksum_and_length() {
        let _s = setup();
        let mut r = Rng(5);
        for n in [8usize, 20, 33, 60, 1200] {
            for (af, naf) in [(AF_INET, AF_INET6), (AF_INET6, AF_INET)] {
                let icmp = if af == AF_INET { ICMP } else { ICMP6 };
                for proto in [TCP, UDP, icmp] {
                    let mut pay = r.bytes(n.max(if proto == TCP { 20 } else { 8 }));
                    if proto == icmp {
                        pay[..2].copy_from_slice(&[if af == AF_INET { 8 } else { 128 }, 0]);
                    }
                    let b = ip(af, proto, &A, &B, &pay);
                    let mut pd = desc(&b);
                    (pd.naf, pd.nsaddr, pd.ndaddr) = (naf, C, D);
                    (pd.ttl, pd.tos) = (200, 0xb8);
                    if proto == icmp {
                        assert!(pf_translate_icmp_af(&mut pd, naf, None));
                        pd.proto = if naf == AF_INET { ICMP } else { ICMP6 };
                    }
                    pf_translate_af(&mut pd).unwrap();
                    let m = pd.m.as_ref().unwrap();
                    let (nb, off) = (contents(m), pd.off as usize);
                    let what = (n, af, proto);
                    assert_eq!(off, if naf == AF_INET { 20 } else { 40 });
                    assert_eq!(cksum(m, naf, pd.proto, off), 0, "{what:?}");
                    assert_eq!(
                        (nb.len(), ip_len(&nb)),
                        (off + pay.len(), nb.len()),
                        "{what:?}"
                    );
                    assert_eq!(pd.tot_len, nb.len() as u64);
                    assert_eq!((pd.src, pd.dst), (PfLoc::None, PfLoc::None));
                    let old = b.len() - pay.len();
                    let from = if proto == icmp { 4 } else { 0 };
                    let c = crate::net::pf::pd::testpd::cksum_off(proto);
                    for i in (from..pay.len()).filter(|i| *i != c && *i != c + 1) {
                        assert_eq!(nb[off + i], b[old + i], "{what:?} byte {i}");
                    }
                    if naf == AF_INET {
                        assert_eq!(nb[..2], [0x45, 0xb8]);
                        assert_eq!(nb[6..10], [0x40, 0, 200, pd.proto]);
                        assert_eq!(nb[10..12], [0, 0], "the header's checksum is output's");
                        assert_eq!((&nb[12..16], &nb[16..20]), (&C.addr8[..4], &D.addr8[..4]));
                    } else {
                        // The class, then the protocol and the hop limit, cut to the default.
                        assert_eq!(nb[..4], [0x6b, 0x80, 0, 0]);
                        assert_eq!(nb[6..8], [pd.proto, 64]);
                        assert_eq!((&nb[8..24], &nb[24..40]), (&C.addr8[..], &D.addr8[..]));
                    }
                }
            }
        }
    }

    /// The packet `b` in a chain cut at `cuts`, with no room before its first byte.
    fn chain(b: &[u8], cuts: &[usize]) -> MbufBox {
        let mut c = MChainBuilder::new();
        let mut at = 0;
        for &end in cuts.iter().chain([&b.len()]) {
            let mut n = if at == 0 {
                m_gethdr(M_DONTWAIT, MT_DATA).unwrap()
            } else {
                m_get(M_DONTWAIT, MT_DATA).unwrap()
            };
            let part = &b[at..end];
            if part.len() > MHLEN {
                assert!(mclgetl(&mut n, M_DONTWAIT, part.len() as u32));
            }
            n.m_len().set(part.len() as u32);
            n.data_mut().unwrap().copy_from_slice(part);
            if at == 0 {
                assert_eq!(m_leadingspace(&n), 0);
                n.m_pkthdr().len.set(b.len() as i32);
            }
            c.push(n);
            at = end;
        }
        let m = c.into_head().unwrap();
        assert_eq!(contents(&m), b);
        m
    }

    /// The bytes of the packet in `m`, but for what a new IPv4 header at one of `ats` draws at
    /// random: its id, and the checksum over it.
    fn but_ids(m: &MbufBox, ats: &[usize]) -> Vec<u8> {
        let mut b = contents(m);
        for &at in ats
            .iter()
            .filter(|at| b[**at] >> 4 == 4)
            .collect::<Vec<_>>()
        {
            b[at + 4..at + 6].fill(0);
            b[at + 10..at + 12].fill(0);
        }
        b
    }

    /// Packets whose headers are cut anywhere past the network header, which `pf_setup_pdesc`
    /// has in the first mbuf, translate as the same packets in one mbuf with room before
    /// them: an address, the family, and an ICMP error with the packet it quotes.
    #[test]
    fn a_packet_in_a_chain_translates_as_in_one_mbuf() {
        let _s = setup();
        let mut r = Rng(6);
        for (af, naf) in [(AF_INET, AF_INET6), (AF_INET6, AF_INET)] {
            let h = if af == AF_INET { 20usize } else { 40 };
            let icmp = if af == AF_INET { ICMP } else { ICMP6 };
            let nicmp = if naf == AF_INET { ICMP } else { ICMP6 };
            for proto in [TCP, UDP, icmp] {
                let mut pay = r.bytes(300);
                if proto == icmp {
                    pay[..2].copy_from_slice(&[if af == AF_INET { 8 } else { 128 }, 0]);
                }
                let b = ip(af, proto, &A, &B, &pay);
                // The network header alone, then the transport's cut inside its ports, in
                // its checksum, at odd bytes, and whole.
                for cuts in [
                    &[h][..],
                    &[h + 1],
                    &[h + 3, h + 7],
                    &[h, h + 5, h + 17],
                    &[h + 28, h + 101],
                ] {
                    let what = (af, proto, cuts);
                    let run = |m: MbufBox| {
                        let mut pd = desc(&b);
                        pd.m = Some(m);
                        let src = pd.src;
                        assert_eq!(pf_translate_a(&mut pd, src, &D), 1);
                        flush(&mut pd);
                        let m = pd.m.as_ref().unwrap();
                        assert_eq!(cksum(m, af, proto, h), 0, "{what:?}: an address");
                        let addr = contents(m);

                        (pd.naf, pd.nsaddr, pd.ndaddr) = (naf, C, D);
                        if proto == icmp {
                            assert!(pf_translate_icmp_af(&mut pd, naf, None));
                            pd.proto = nicmp;
                        }
                        pf_translate_af(&mut pd).unwrap();
                        let m = pd.m.as_ref().unwrap();
                        assert_eq!(cksum(m, naf, pd.proto, pd.off as usize), 0, "{what:?}");
                        assert_eq!(pd.tot_len, m.m_pkthdr().len.get() as u64);
                        (addr, but_ids(m, &[0]))
                    };
                    let (one, cut) = (run(mbuf(&b, true)), run(chain(&b, cuts)));
                    assert!(one == cut, "{what:?}");
                }
            }

            // Port unreachable, quoting a UDP packet.
            let mut pay = std::vec![0u8; 8];
            pay[..2].copy_from_slice(if af == AF_INET { &[3, 3] } else { &[1, 4] });
            let mut q = ip(af, UDP, &B, &A, &r.bytes(60));
            if af == AF_INET {
                let c = in_cksum(&mbuf(&q, true), 20);
                q[10..12].copy_from_slice(&c.to_ne_bytes());
            }
            pay.extend(&q);
            let b = ip(af, icmp, &A, &B, &pay);
            let at = h + 8;
            // The quoted header at an mbuf's start, cut, and cut twice.
            for cuts in [
                &[at][..],
                &[h + 3, at, at + h],
                &[h, at + 7],
                &[h + 5, at + 3, at + 15, at + h + 1],
            ] {
                let run = |m: MbufBox| {
                    let mut pd = desc(&b);
                    pd.m = Some(m);
                    (pd.naf, pd.nsaddr, pd.ndaddr) = (naf, C, D);
                    let mut pd2 = PfPdesc {
                        af,
                        proto: UDP,
                        ttl: 33,
                        off: (at + h) as u32,
                        tot_len: q.len() as u64,
                        ..PfPdesc::default()
                    };
                    pf_change_icmp_af(&mut pd, &mut pd2, at as u32, &D, &C, af, naf).unwrap();
                    assert!(pf_translate_icmp_af(&mut pd, naf, None));
                    pd.proto = nicmp;
                    pf_translate_af(&mut pd).unwrap();
                    let (m, off) = (pd.m.as_ref().unwrap(), pd.off as usize);
                    assert_eq!(cksum(m, naf, nicmp, off), 0, "{af} {cuts:?}");
                    let v = but_ids(m, &[0, off + 8]);
                    assert_eq!((v.len() as u64, ip_len(&v)), (pd.tot_len, v.len()));
                    assert_eq!(
                        ip_len(&v[off + 8..]),
                        v.len() - off - 8,
                        "the quoted length"
                    );
                    assert_eq!(
                        v[2 * off + 8..],
                        q[h..],
                        "{af} {cuts:?}: the rest as it came"
                    );
                    v
                };
                let (one, cut) = (run(mbuf(&b, true)), run(chain(&b, cuts)));
                assert!(one == cut, "{af} {cuts:?}");
            }
        }
    }

    /// UDP without a checksum is legal in IPv4 alone: to IPv6 it is left to the output.
    #[test]
    fn a_udp_packet_without_a_checksum_gets_one_in_ipv6() {
        let _s = setup();
        let mut b = ip(AF_INET, UDP, &A, &B, &[1, 2, 3, 4, 0, 12, 0, 0, 5, 6, 7, 8]);
        b[26..28].fill(0);
        let mut pd = desc(&b);
        (pd.naf, pd.nsaddr, pd.ndaddr) = (AF_INET6, C, D);
        pf_translate_af(&mut pd).unwrap();
        let m = pd.m.as_ref().unwrap();
        assert_ne!(m.m_pkthdr().csum_flags.get() & M_UDP_CSUM_OUT, 0);
        assert_eq!(contents(m)[46..48], [0, 0]);
    }

    /// An ICMP error quoting a packet: the quoted header changes family, the outer checksum
    /// follows it, and the quoted packet's is left.
    #[test]
    fn a_quoted_header_changes_family_under_the_outer_checksum() {
        let _s = setup();
        for (af, naf) in [(AF_INET, AF_INET6), (AF_INET6, AF_INET)] {
            for qproto in [UDP, if af == AF_INET { ICMP } else { ICMP6 }] {
                let (outer, h) = if af == AF_INET {
                    (ICMP, 20u32)
                } else {
                    (ICMP6, 40)
                };
                let q = ip(af, qproto, &B, &A, &[9; 24]);
                let mut pay = std::vec![if af == AF_INET { 3 } else { 1 }, 0, 0, 0, 0, 0, 0, 0];
                // The IPv4 header a host quotes has its own checksum.
                let mut q = q;
                if af == AF_INET {
                    let c = in_cksum(&mbuf(&q, true), 20);
                    q[10..12].copy_from_slice(&c.to_ne_bytes());
                }
                pay.extend(&q);
                let mut pd = desc(&ip(af, outer, &A, &B, &pay));
                let ipoff2 = h + 8;
                let mut pd2 = PfPdesc {
                    af,
                    proto: qproto,
                    ttl: 33,
                    off: ipoff2 + h,
                    tot_len: q.len() as u64,
                    ..PfPdesc::default()
                };
                let was = pd.tot_len;
                pf_change_icmp_af(&mut pd, &mut pd2, ipoff2, &C, &D, af, naf).unwrap();
                flush(&mut pd);
                let m = pd.m.as_ref().unwrap();
                let what = (af, qproto);
                assert_eq!(cksum(m, af, outer, h as usize), 0, "{what:?}");
                let b = contents(m);
                let nq = &b[ipoff2 as usize..];
                let nh = if naf == AF_INET { 20 } else { 40 };
                assert_eq!((nq.len(), ip_len(nq)), (nh + 24, nh + 24), "{what:?}");
                assert_eq!(nq[nh..], q[h as usize..], "{what:?}: the rest as it came");
                assert_eq!(pd2.off, ipoff2 + nh as u32);
                assert_eq!(pd2.tot_len, nq.len() as u64);
                assert_eq!(pd.tot_len, was + nh as u64 - u64::from(h));
                let p = match qproto {
                    ICMP => ICMP6,
                    ICMP6 => ICMP,
                    p => p,
                };
                if naf == AF_INET {
                    assert_eq!((nq[8], nq[9]), (33, p));
                    assert_eq!(in_cksum(&mbuf(nq, true), 20), 0);
                } else {
                    assert_eq!((nq[7], nq[6]), (33, p));
                }
            }
        }
        // The same family, or another, is refused with nothing changed.
        let b = ip(AF_INET, ICMP, &A, &B, &[3; 40]);
        let mut pd = desc(&b);
        let mut pd2 = PfPdesc::default();
        for naf in [AF_INET, 7] {
            assert!(pf_change_icmp_af(&mut pd, &mut pd2, 28, &C, &D, AF_INET, naf).is_err());
        }
        assert_eq!(contents(pd.m.as_ref().unwrap()), b);
    }

    /// The quoted port and address, and the outer address, under the outer checksum.
    #[test]
    fn a_quoted_address_and_port_are_rewritten_under_the_outer_checksum() {
        let _s = setup();
        for (af, h) in [(AF_INET, 20u32), (AF_INET6, 40)] {
            let outer = if af == AF_INET { ICMP } else { ICMP6 };
            let mut pay = std::vec![3, 1, 0, 0, 0, 0, 0, 0];
            pay.extend(ip(af, UDP, &B, &A, &[9; 24]));
            let mut pd = desc(&ip(af, outer, &A, &B, &pay));
            let q = desc(&contents(pd.m.as_ref().unwrap())[h as usize + 8..]);
            let mut pd2 = q;
            let n = if af == AF_INET { 4usize } else { 16 };
            // The quoted header in the descriptor's own copy, as `pf_test_state_icmp` has it.
            let quoted = contents(pd2.m.as_ref().unwrap());
            pd2.inner = if af == AF_INET {
                let mut i = crate::net::pf::pd::PfInnerIp::Ip(Ip::default());
                i.bytes_mut().copy_from_slice(&quoted[..20]);
                i
            } else {
                let mut i = crate::net::pf::pd::PfInnerIp::Ip6(Ip6Hdr::zeroed());
                i.bytes_mut().copy_from_slice(&quoted[..40]);
                i
            };
            let at = (h as usize - 2 * n) as u8;
            let (oa, np) = (pd.dst, port(4242));
            let sport = pd2.sport;
            pf_translate_icmp(&mut pd, &mut pd2, PfLoc::Inner(at), sport, oa, &C, np);
            assert_eq!(pd2.ld16(sport), np);
            assert_eq!(pd2.inner.bytes()[usize::from(at)..][..n], C.addr8[..n]);
            // Written back, as the caller does.
            flush(&mut pd);
            let m = pd.m.as_mut().unwrap();
            m_copyback(m, h as i32 + 8, pd2.inner.bytes(), M_DONTWAIT).unwrap();
            m_copyback(m, 2 * h as i32 + 8, &pd2.hdr.bytes()[..8], M_DONTWAIT).unwrap();
            assert_eq!(cksum(m, af, outer, h as usize), 0, "{af}");
            assert_eq!(contents(m)[h as usize - n..h as usize], C.addr8[..n]);
            // No port, no outer address.
            let before = contents(m);
            pf_translate_icmp(
                &mut pd,
                &mut pd2,
                PfLoc::Inner(at),
                PfLoc::None,
                PfLoc::None,
                &D,
                7,
            );
            assert_eq!(pd2.ld16(sport), np);
            assert_eq!(contents(pd.m.as_ref().unwrap()), before);
        }
    }

    /// The header `h`, translated to `naf`: its new bytes with a checksum that is still right
    /// (without the checksum's own), or `None`.
    fn icmp_af(af: SaFamily, h: [u8; 8]) -> Option<[u8; 8]> {
        let naf = if af == AF_INET { AF_INET6 } else { AF_INET };
        let proto = if af == AF_INET { ICMP } else { ICMP6 };
        let b = ip(af, proto, &A, &B, &h);
        let mut pd = desc(&b);
        let ok = pf_translate_icmp_af(&mut pd, naf, None);
        let mut o = [0u8; 8];
        o.copy_from_slice(&pd.hdr.bytes()[..8]);
        if !ok {
            assert_eq!(o[..], b[b.len() - 8..], "refused: nothing changed");
            return None;
        }
        flush(&mut pd);
        let off = pd.off as usize;
        assert_eq!(cksum(pd.m.as_ref().unwrap(), af, proto, off), 0, "{h:?}");
        o[2..4].fill(0);
        Some(o)
    }

    /// The translation tables (`pf.c:3394-3590`), each with its checksum followed.
    #[test]
    fn icmp_types_translate_between_families() {
        let _s = setup();
        let six = |t, c, w: [u8; 4]| icmp_af(AF_INET6, [t, c, 0, 0, w[0], w[1], w[2], w[3]]);
        let four = |t, c, w: [u8; 4]| icmp_af(AF_INET, [t, c, 0, 0, w[0], w[1], w[2], w[3]]);
        let h = |t, c, w: [u8; 4]| Some([t, c, 0, 0, w[0], w[1], w[2], w[3]]);
        let w = [1, 2, 3, 4];

        // ICMPv6 to ICMP.
        assert_eq!(six(128, 0, w), h(8, 0, w));
        assert_eq!(six(129, 0, w), h(0, 0, w));
        for (c, v4) in [(0, 1), (1, 10), (2, 1), (3, 1), (4, 3)] {
            assert_eq!(six(1, c, w), h(3, v4, w), "unreach code {c}");
        }
        assert_eq!(six(1, 5, w), None);
        assert_eq!(
            six(2, 0, 1500u32.to_be_bytes()),
            h(3, 4, 1480u32.to_be_bytes())
        );
        assert_eq!(six(3, 1, w), h(11, 1, w));
        // The byte a parameter problem points at: the word becomes the pointer's byte.
        for p in 0..44u32 {
            let v4 = match p {
                0 => Some(0),
                1 => Some(1),
                4 | 5 => Some(2),
                6 => Some(9),
                7 => Some(8),
                8..=23 => Some(12),
                24..=39 => Some(16),
                _ => None,
            };
            let want = v4.and_then(|v| h(12, 0, [v, 0, 0, 0]));
            assert_eq!(six(4, 0, p.to_be_bytes()), want, "pointer {p}");
        }
        assert_eq!(six(4, 1, [0, 0, 0, 6]), h(3, 2, [0, 0, 0, 6]));
        assert_eq!(six(4, 2, w), None);
        assert_eq!(six(ND_ROUTER_ADVERT, 0, w), None);

        // ICMP to ICMPv6.
        assert_eq!(four(8, 0, w), h(128, 0, w));
        assert_eq!(four(0, 0, w), h(129, 0, w));
        for c in 0..=16u8 {
            let want = match c {
                0 | 1 | 6 | 7 | 8 | 11 | 12 => h(1, 0, w),
                3 => h(1, 4, w),
                9 | 10 | 13 | 15 => h(1, 1, w),
                2 => h(4, 1, [0, 0, 0, 6]),
                4 => h(2, 0, [1, 2, 3, 24]),
                _ => None,
            };
            assert_eq!(four(3, c, w), want, "unreach code {c}");
        }
        assert_eq!(four(11, 1, w), h(3, 1, w));
        for p in 0..24u8 {
            let v6 = match p {
                0 => Some(0),
                1 => Some(1),
                2 | 3 => Some(4),
                8 => Some(7),
                9 => Some(6),
                12..=15 => Some(8),
                16..=19 => Some(24),
                _ => None,
            };
            for (c, known) in [(0, true), (2, true), (1, false)] {
                let want = v6.filter(|_| known).and_then(|v| h(4, 0, [0, 0, 0, v]));
                assert_eq!(four(12, c, [p, 0, 0, 0]), want, "pointer {p}, code {c}");
            }
        }
        assert_eq!(four(13, 0, w), None);

        // The quoted packet's header under the outer checksum, and a family that is neither.
        let mut pd = desc(&ip(AF_INET, ICMP, &A, &B, &[3, 0, 0, 0, 0, 0, 0, 0]));
        let mut q = desc(&ip(AF_INET, ICMP, &B, &A, &[8, 0, 0, 0, 1, 2, 3, 4]));
        let (outer, sum) = (pd.hdr, pd.ld16(pd.pcksum));
        assert!(pf_translate_icmp_af(&mut pd, AF_INET6, Some(&mut q)));
        assert_eq!(q.ld8(PfLoc::Hdr(0)), 128);
        assert_ne!(pd.ld16(pd.pcksum), sum);
        pd.st16(pd.pcksum, sum);
        assert_eq!(pd.hdr.bytes(), outer.bytes());
        assert!(pf_translate_icmp_af(&mut pd, 7, None));
        assert_eq!(pd.hdr.bytes(), outer.bytes());
    }

    /// Two SACK blocks at every alignment, moved back by the modulation, the checksum right.
    #[test]
    fn sack_blocks_are_modulated_at_every_alignment() {
        let _s = setup();
        let peer = PfStatePeer::default();
        peer.seqdiff.set(0x8001_0203);
        for nops in 0..4usize {
            let mut opts = std::vec![1u8; nops];
            opts.extend([5, 18]);
            let edges = [0x1000_0000u32, 0x1000_0200, 5, 0xffff_ffff];
            opts.extend(edges.iter().flat_map(|e| e.to_be_bytes()));
            opts.resize(24, 0);
            let mut th = std::vec![0, 80, 1, 2, 0, 0, 0, 1, 0, 0, 0, 2, 11 << 4, 0x10, 1, 1];
            th.extend([0, 0, 0, 0]);
            th.extend(&opts);
            let mut pd = desc(&ip(AF_INET, TCP, &A, &B, &th));
            assert!(pf_modulate_sack(&mut pd, &peer));
            flush(&mut pd);
            let m = pd.m.as_ref().unwrap();
            assert_eq!(cksum(m, AF_INET, TCP, 20), 0, "{nops} before");
            let b = contents(m);
            for (i, e) in edges.iter().enumerate() {
                let at = 40 + nops + 2 + 4 * i;
                let got = u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
                assert_eq!(got, e.wrapping_sub(0x8001_0203), "{nops} before, edge {i}");
            }
        }
        // Without options, or with a SACK whose block is cut by the options' end.
        let plain = |off: u8, opts: &[u8]| {
            let mut th = std::vec![0u8; 20];
            th[12] = off << 4;
            th.extend(opts);
            let b = ip(AF_INET, TCP, &A, &B, &th);
            let mut pd = desc(&b);
            let r = pf_modulate_sack(&mut pd, &peer);
            flush(&mut pd);
            (r, contents(pd.m.as_ref().unwrap()) == b)
        };
        assert_eq!(plain(5, &[]), (false, true));
        assert_eq!(plain(4, &[]), (false, true), "a header shorter than itself");
        assert_eq!(plain(8, &[1; 12]), (false, true), "no SACK");
        assert_eq!(
            plain(8, &[5, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            (false, true)
        );
        assert_eq!(plain(9, &[1; 12]), (false, true), "options past the packet");
        // Ten bytes are there, the option says eighteen: its one whole block is moved.
        let (r, same) = plain(8, &[1, 1, 5, 18, 0, 0, 0, 9, 0, 0, 0, 9]);
        assert_eq!((r, same), (true, false));
    }

    #[test]
    fn a_built_segment_is_a_whole_packet() {
        let _s = setup();
        let seg = PfTcpSeg {
            af: AF_INET,
            saddr: C,
            daddr: D,
            sport: port(80),
            dport: port(1025),
            seq: 0x0102_0304,
            ack: 0x0506_0708,
            flags: 0x12,
            win: 0x1234,
            ttl: 9,
            tag: true,
            rtag: 5,
            rdom: 3,
            ..PfTcpSeg::default()
        };
        let mut wire = PfRuleWire::zeroed();
        wire.scrub_flags = PFSTATE_SETPRIO;
        wire.set_prio = [6, 7];
        wire.qid = 11;
        let r = testpf::rule_of(wire, |_| {});
        for af in [AF_INET, AF_INET6] {
            for (mss, sack, opts) in [
                (0, false, &[][..]),
                (1460, false, &[2, 4, 5, 0xb4][..]),
                (1460, true, &[2, 4, 5, 0xb4, 4, 2, 0, 0][..]),
                (0, true, &[4, 2, 0, 0][..]),
            ] {
                let t = PfTcpSeg {
                    af,
                    mss,
                    sack,
                    ..seg
                };
                let mut m = pf_build_tcp(Some(&r), &t, None).unwrap();
                let h = m.m_pkthdr();
                assert_eq!(h.pf.flags.get() & PF_TAG_GENERATED, PF_TAG_GENERATED);
                assert_eq!((h.pf.tag.get(), h.ph_rtableid.get()), (5, 3));
                assert_eq!((h.pf.prio.get(), h.pf.qid.get()), (6, 11));
                assert_ne!(h.csum_flags.get() & M_TCP_CSUM_OUT, 0);
                let b = contents(&m);
                let off = if af == AF_INET {
                    assert_eq!((b[0], b[1], b[8], b[9]), (0x45, IPTOS_LOWDELAY, 9, TCP));
                    assert_eq!((&b[12..16], &b[16..20]), (&C.addr8[..4], &D.addr8[..4]));
                    20
                } else {
                    assert_eq!((b[0], b[6], b[7]), (0x60, TCP, 9));
                    assert_eq!((&b[8..24], &b[24..40]), (&C.addr8[..], &D.addr8[..]));
                    40
                };
                assert_eq!(ip_len(&b), b.len());
                let th = &b[off..];
                assert_eq!(th[..4], [0, 80, 4, 1]);
                assert_eq!(th[4..12], [1, 2, 3, 4, 5, 6, 7, 8]);
                assert_eq!(
                    th[12..16],
                    [((20 + opts.len()) / 4 << 4) as u8, 0x12, 0x12, 0x34]
                );
                assert_eq!(&th[20..], opts, "the header holds every option");
                // Every length agrees with the header's, and so does the checksum that the
                // output fills in over them.
                assert_eq!(m.m_len().get() as usize, off + usize::from(th[12] >> 4) * 4);
                if af == AF_INET {
                    in_proto_cksum_out(&mut m, None);
                } else {
                    in6_proto_cksum_out(&mut m, None);
                }
                assert_eq!(cksum(&m, af, TCP, off), 0);
            }
        }
        // The time to live the caller asks for, above the default too, or the system's; and no
        // rule given (`docs/OPENBSD_BUGS.md` 939).
        let ip4 = IP_DEFTTL.load(Ordering::Relaxed) as u8;
        for (af, at, default) in [(AF_INET, 8, ip4), (AF_INET6, 7, IPV6_DEFHLIM)] {
            for (ttl, want) in [(0, default), (1, 1), (33, 33), (255, 255)] {
                let t = PfTcpSeg {
                    af,
                    ttl,
                    tag: false,
                    ..seg
                };
                let m = pf_build_tcp(None, &t, None).unwrap();
                assert_eq!(contents(&m)[at], want, "{af} {ttl}");
                assert_eq!(m.m_pkthdr().pf.flags.get() & PF_TAG_GENERATED, 0);
                assert_eq!(m.m_pkthdr().pf.qid.get(), 0);
            }
        }
    }

    /// The challenge ACK goes from the packet's destination to its source with the state's
    /// numbers, and each family's segments to its own queue.
    #[test]
    fn a_challenge_ack_is_sent_on_the_destination_s_behalf() {
        let _s = setup();
        drop((ip_send_test_take(), ip6_send_test_take()));
        let st = testpf::state(&testpf::kif("em0"), PF_IN, 1);
        st.src.seqlo.set(0x0a0b_0c0d);
        st.dst.seqlo.set(0x0102_0304);
        for af in [AF_INET, AF_INET6] {
            let mut th = std::vec![0u8; 20];
            th[..4].copy_from_slice(&[1, 2, 3, 4]);
            let mut pd = desc(&ip(af, TCP, &A, &B, &th));
            pd.rdomain = 2;
            pf_send_challenge_ack(&pd, &st, &st.src, &st.dst, None);
            let (v4, v6) = (pf_iter(ip_send_test_take()), pf_iter(ip6_send_test_take()));
            let (sent, none) = if af == AF_INET { (v4, v6) } else { (v6, v4) };
            assert_eq!((sent.len(), none.len()), (1, 0));
            let b = &sent[0];
            let (n, off) = if af == AF_INET { (4, 20) } else { (16, 40) };
            assert_eq!(b[off - 2 * n..off - n], B[..n]);
            assert_eq!(b[off - n..off], A[..n]);
            assert_eq!(
                b[off..off + 14],
                [3, 4, 1, 2, 1, 2, 3, 4, 0xa, 0xb, 0xc, 0xd, 0x50, TH_ACK]
            );
        }
    }

    /// `pf_send_icmp(m, ..)` for a rule with a queue, under the net lock, with the packet in
    /// another routing table than the one the error goes out by.
    fn send_icmp(m: &mut MbufBox, (type_, code, param): (u8, u8, i32), af: SaFamily) {
        let mut wire = PfRuleWire::zeroed();
        wire.qid = 11;
        let r = testpf::rule_of(wire, |_| {});
        m.m_pkthdr().ph_rtableid.set(7);
        let before = contents(m);
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock");
        pf_send_icmp(m, type_, code, param, af, Some(&*r), 0, &net);
        // The packet itself is as it was, for pf to drop.
        assert_eq!(contents(m), before);
        let h = m.m_pkthdr();
        assert_eq!(h.pf.flags.get() & PF_TAG_GENERATED, 0);
        assert_eq!((h.ph_rtableid.get(), h.pf.qid.get()), (7, 0));
    }

    /// The one packet of `ml`, tagged as pf's own and routed by table 0.
    fn one_error(mut ml: MbufList) -> Vec<u8> {
        let m = crate::net::mbuf::ml_dequeue(&mut ml).expect("an error sent");
        assert!(crate::net::mbuf::ml_dequeue(&mut ml).is_none());
        let h = m.m_pkthdr();
        assert_ne!(h.pf.flags.get() & PF_TAG_GENERATED, 0);
        assert_eq!(h.ph_rtableid.get(), 0);
        contents(&m)
    }

    #[test]
    fn a_refused_packet_is_answered_with_an_icmp_error() {
        use crate::netinet::{ip_input::tests as ip4, ip_output::tests::iface};
        let _t = testpf::setup();
        let _g = ip4::setup();
        let (ifp, _) = iface();
        drop(ip_send_test_take());
        let p = |proto| {
            let mut p = ip4::header(0x45, 36, 6, 0, proto, 0).to_vec();
            p.extend([0x30, 0x39, 0, 0x35, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
            let m = ip4::packet(&p, 20);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            (p, m)
        };
        // "Fragmentation needed", its MTU the parameter.
        let (b, mut m) = p(UDP);
        send_icmp(&mut m, (3, 4, 1400), AF_INET);
        let e = one_error(ip_send_test_take());
        assert_eq!(e[9], ICMP);
        assert_eq!(e[16..20], b[12..16], "to the sender");
        assert_eq!((e[20], e[21]), (3, 4));
        assert_eq!(e[26..28], 1400u16.to_be_bytes());
        assert_eq!(e[28..], b[..28], "the header and 8 bytes quoted");
        // A family that is neither: nothing is sent.
        send_icmp(&mut m, (3, 4, 1400), 7);
        assert!(ip_send_test_take().is_empty());
    }

    #[test]
    fn a_refused_ipv6_packet_is_answered_with_an_icmpv6_error() {
        use crate::netinet6::icmp6::{seen, tests as ip6};
        use crate::netinet6::nd6::tests::{ours6, peer6};
        // ND's fixture first: it takes the clock's lock, which comes before the memory's.
        let (_g, ifp) = ip6::net6();
        let _t = testpf::setup();
        drop(ip6_send_test_take());
        let b = ip6::packet(
            peer6(),
            ours6(),
            UDP,
            64,
            &[0x30, 0x39, 0, 0x35, 0, 8, 1, 2],
        );
        let mut m = crate::net::mbuf::m_devget(&b, 0).expect("a packet");
        m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
        let _ = seen::take();
        // "Packet too big", its MTU the parameter.
        send_icmp(&mut m, (2, 0, 1400), AF_INET6);
        assert_eq!(seen::take(), [(2, 0, 1400)]);
        let e = one_error(ip6_send_test_take());
        assert_eq!(e[6], ICMP6);
        assert_eq!(e[24..40], b[8..24], "to the sender");
        assert_eq!((e[40], e[41]), (2, 0));
        assert_eq!(e[44..48], 1400u32.to_be_bytes());
        assert_eq!(e[48..], b, "the packet quoted");
        send_icmp(&mut m, (2, 0, 1400), 7);
        assert!(seen::take().is_empty() && ip6_send_test_take().is_empty());
    }
}
/* </TESTS> */

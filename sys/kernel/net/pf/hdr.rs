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
//! What pf asks of a packet before its rules and states (`pf.c`, N8.5g2): the descriptor
//! filled from its headers (`pf_setup_pdesc`), whether an address has a route, and the label
//! of the one it has.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - carp(4) is not configured (LZ's deviation, kept): `pf_routable`'s `NCARP > 0` block, which
//!   also accepts a route out of a carp interface whose parent is the packet's, is left out.
//! - `pf_routable` of a kif without an interface (a group's) answers that the address is not
//!   routable when it has a route; the C reads `kif->pfik_ifp->if_type` before it tests
//!   `pfik_ifp` (`pf.c:7240, 7249`; docs/OPENBSD_BUGS.md, 859). No packet comes in on one.
//! - "IPv6 missing jumbo" drops the packet with hop-by-hop options and no payload length that
//!   has no jumbo option to excuse it; the C drops the one that has it (`pf.c:7946`;
//!   docs/OPENBSD_BUGS.md, 850; decision 68). Only a packet quoted in an ICMPv6 error gets
//!   there: `pf_pull_hdr` finds one of its own short before.
//! - A packet whose first mbuf does not hold its IP header is dropped with `PFRES_SHORT`; the
//!   C tests the packet's length alone and reads through `mtod` (its callers pull the header
//!   up).
//!
//! ## Redesign
//! - `PF_LOCK` and the net lock are parameters: the first opens the kif's interface, the second
//!   the routing table.
//! - The walks take the packet beside the descriptor they fill: `pf_setup_pdesc` gives the
//!   packet to its descriptor only once walked, and `pf_test_state_icmp`'s quoted packet is in
//!   the outer one's mbuf. They answer `None` for a packet to drop, its reason set, so each
//!   header pulled is a `?`; the headers are values of their types, never `memset` locals.
//! - `pf_setup_pdesc` returns the descriptor, which owns the packet, with the verdict; a
//!   dropped packet is still in it, for the caller to free or give back. The protocol header
//!   is pulled into the variant of `PfPdescHdr` it is, with its locations.
//! - `pf_hdr_limit` is an atomic, as LZ's ("arbitrary limit, tune in ddb").

use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::pool::PoolArc;
use hal::sync::netlock::NetHeld;
use hal::user::{bytes_of, bytes_of_mut, pod_from_bytes, zeroed};
use sysdefs::base::endian::{htons, ntohl, ntohs};
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslog::LOG_NOTICE;
use sysdefs::base::types::SaFamily;
use sysdefs::net::if_::IFT_ENC;
use sysdefs::net::pfvar::{
    PF_DROP, PF_IN, PF_PASS, PFRES_FRAG, PFRES_IPOPTIONS, PFRES_NORM, PFRES_SHORT, PfAddr,
    PfAddrWrapWire,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{
    Icmp6Hdr, MLD_LISTENER_DONE, MLD_LISTENER_QUERY, MLD_LISTENER_REPORT, MLDV2_LISTENER_REPORT,
    MldHdr, ND_NEIGHBOR_ADVERT, ND_NEIGHBOR_SOLICIT, ND_REDIRECT, ND_ROUTER_ADVERT,
    ND_ROUTER_SOLICIT, NdNeighborSolicit,
};
use sysdefs::netinet::in_::{
    INADDR_ALLHOSTS_GROUP, IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_HOPOPTS,
    IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_IGMP, IPPROTO_ROUTING, IPPROTO_TCP, IPPROTO_UDP,
    SockaddrIn,
};
use sysdefs::netinet::ip::{IP_MF, IP_OFFMASK, IPOPT_EOL, IPOPT_NOP, IPOPT_RA, IPTOS_ECN_MASK, Ip};
use sysdefs::netinet::ip_icmp::{ICMP_MINLEN, Icmp};
use sysdefs::netinet::ip6::{
    IP6F_MORE_FRAG, IP6F_OFF_MASK, IP6OPT_JUMBO, IP6OPT_PAD1, IP6OPT_PADN, IP6OPT_ROUTER_ALERT,
    IPV6_MAXPACKET, Ip6Ext, Ip6Frag, Ip6Hdr, Ip6Opt, Ip6OptJumbo, Ip6Rthdr,
};
use sysdefs::netinet::tcp::Tcphdr;
use sysdefs::netinet::udp::Udphdr;
use sysdefs::netinet6::in6::{
    IPV6_RTHDR_TYPE_0, SockaddrIn6, in6_is_addr_linklocal, in6_is_addr_unspecified,
    in6_is_scope_embed,
};

use crate::assert::kpanic;
use crate::net::mbuf::{Mbuf, MbufBox, m_copydata};
use crate::net::pf::pd::{
    PF_OPT_JUMBO, PF_OPT_OTHER, PF_OPT_ROUTER_ALERT, PF_VPROTO_FRAGMENT, PfLoc, PfPdesc,
    PfPdescHdr, pf_pkt_hash, pf_pull_hdr, reason_set,
};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::PfiKif;
use crate::net::pf::pfvar_priv::PfWrite;
use crate::net::proto::SockaddrView;
use crate::net::route::{RT_RESOLVE, Rtentry, rtalloc};
use crate::net::rtable::{rtable_iterate, rtable_l2};
use crate::netinet::ip_var::IPMULTIPATH;
use crate::netinet6::ip6_var::IP6_MULTIPATH;

/// `rtalloc` of the address `addr`; none for a family that is neither.
fn route_to(
    addr: &PfAddr,
    af: SaFamily,
    flags: i32,
    rtableid: i32,
    net: &NetHeld<'_>,
) -> Option<PoolArc<Rtentry>> {
    let route = |sa: &[u8]| rtalloc(SockaddrView::new(sa)?, flags, rtableid as u32, net);
    match af {
        AF_INET => route(bytes_of(&[SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_addr: addr.v4(),
            ..SockaddrIn::default()
        }])),
        AF_INET6 => route(bytes_of(&[SockaddrIn6::with_addr(addr.v6())])),
        _ => None,
    }
}

/// `pf_routable`: table `rtableid` has a route to `addr`; given the interface `kif` a packet
/// from `addr` came in on, one that goes out of it (`urpf-failed`): the best route's, or, with
/// multipath routing on for the family, any of its equals'.
///
/// An IPv6 address with its scope in it, and one seen on an enc(4) interface, always is.
pub(crate) fn pf_routable(
    w: &PfWrite,
    addr: &PfAddr,
    af: SaFamily,
    kif: Option<&PfiKif>,
    rtableid: i32,
    net: &NetHeld<'_>,
) -> bool {
    let mpath = match af {
        AF_INET => IPMULTIPATH.load(Ordering::Relaxed) != 0,
        AF_INET6 if in6_is_scope_embed(&addr.v6()) => return true,
        AF_INET6 => IP6_MULTIPATH.load(Ordering::Relaxed) != 0,
        _ => false,
    };
    let ifp = kif.map(|k| *k.pfik_ifp.get(&**w));
    if let Some(Some(ifp)) = ifp
        && ifp.if_type.get() == IFT_ENC
    {
        return true;
    }

    let mut rt = route_to(addr, af, 0, rtableid, net);
    let ifp = match ifp {
        // No interface: only whether there is a route.
        None => return rt.is_some(),
        Some(None) => return false,
        Some(Some(ifp)) => ifp,
    };
    while let Some(r) = rt {
        if r.rt_ifidx.get() == ifp.if_index.get() {
            return true;
        }
        rt = if mpath { rtable_iterate(r) } else { None };
    }
    false
}

/// `pf_rtlabel_match`: the route to `addr` in table `rtableid` has the label the operand `aw`
/// (`PF_ADDR_RTLABEL`) names.
pub(crate) fn pf_rtlabel_match(
    addr: &PfAddr,
    af: SaFamily,
    aw: &PfAddrWrapWire,
    rtableid: i32,
    net: &NetHeld<'_>,
) -> bool {
    route_to(addr, af, RT_RESOLVE, rtableid, net)
        .is_some_and(|rt| u32::from(rt.rt_labelid.get()) == aw.v.rtlabel())
}

/// `pf_hdr_limit`: arbitrary limit of the extension headers walked.
static PF_HDR_LIMIT: AtomicI32 = AtomicI32::new(20);

/// The first of the header walk's drops: `what` logged, the reason `why` set.
fn refuse<T>(reason: &mut u16, why: u16, what: &str) -> Option<T> {
    dpfprintf(LOG_NOTICE, format_args!("{what}"));
    reason_set(Some(reason), why);
    None
}

/// The header `T` at `off` of the packet; without it `what` is logged and `pf_pull_hdr`'s
/// reason stands.
pub(super) fn pull<T: AbiPod>(
    m: &Mbuf,
    off: u32,
    reason: &mut u16,
    af: SaFamily,
    what: &str,
) -> Option<T> {
    let mut h = zeroed::<T>();
    let b = bytes_of_mut(core::slice::from_mut(&mut h));
    if pf_pull_hdr(m, off as i32, b, Some(reason), af) {
        return Some(h);
    }
    dpfprintf(LOG_NOTICE, format_args!("{what}"));
    None
}

/// `pf_walk_option`: the IPv4 options from `off` to `end`, noted in `pd->badopts`.
fn pf_walk_option(
    m: &Mbuf,
    pd: &mut PfPdesc<'_>,
    off: u32,
    end: u32,
    reason: &mut u16,
) -> Option<()> {
    // The longest header `ip_hl` can tell, without its fixed part.
    let mut opts = [0u8; 15 * 4 - size_of::<Ip>()];
    // The IP header in the payload of an ICMP packet may be too short.
    if m.m_pkthdr().len.get() < end as i32 {
        return refuse(reason, PFRES_SHORT, "IP option too short");
    }
    let opts = &mut opts[..(end - off) as usize];
    m_copydata(m, off as i32, opts);

    let mut o = &*opts;
    while let Some(&type_) = o.first() {
        if type_ == IPOPT_EOL {
            break;
        }
        if type_ == IPOPT_NOP {
            o = &o[1..];
            continue;
        }
        let Some(&len) = o.get(1) else {
            return refuse(reason, PFRES_IPOPTIONS, "IP length opt");
        };
        if len < 2 {
            return refuse(reason, PFRES_IPOPTIONS, "IP short opt");
        }
        let Some(rest) = o.get(usize::from(len)..) else {
            return refuse(reason, PFRES_IPOPTIONS, "IP long opt");
        };
        pd.badopts |= match type_ {
            IPOPT_RA => PF_OPT_ROUTER_ALERT,
            _ => PF_OPT_OTHER,
        };
        o = rest;
    }
    Some(())
}

/// `pf_walk_header`: walks the IPv4 header `h`, at `pd.off` of the packet `m`, and the
/// authentication headers after it, to the protocol header: `pd.off` and `pd.proto` are its
/// own, `pd.badopts` what the options hold. `None` when the packet is to be dropped, for
/// `reason`.
pub(crate) fn pf_walk_header(
    m: &Mbuf,
    pd: &mut PfPdesc<'_>,
    h: &Ip,
    reason: &mut u16,
) -> Option<()> {
    const FIXED: u32 = size_of::<Ip>() as u32;
    let hlen = u32::from(h.ip_hl()) << 2;
    let ip_len = u32::from(ntohs(h.ip_len));
    if hlen < FIXED || hlen > ip_len {
        reason_set(Some(reason), PFRES_SHORT);
        return None;
    }
    if hlen != FIXED {
        pf_walk_option(m, pd, pd.off + FIXED, pd.off + hlen, reason)?;
        // Header options which hold only padding are fishy.
        if pd.badopts == 0 {
            pd.badopts |= PF_OPT_OTHER;
        }
    }
    let end = pd.off + ip_len;
    pd.off += hlen;
    pd.proto = h.ip_p;
    // IGMP packets have router alert options: allow them.
    if i32::from(pd.proto) == IPPROTO_IGMP {
        // RFC 1112: the ttl is 1 in all IGMP packets sent to 224.0.0.1.
        if h.ip_ttl != 1 && h.ip_dst.s_addr == INADDR_ALLHOSTS_GROUP {
            return refuse(reason, PFRES_IPOPTIONS, "Invalid IGMP");
        }
        pd.badopts &= !PF_OPT_ROUTER_ALERT;
    }
    // Nothing to walk in a fragment that is not the first.
    if h.ip_off & htons(IP_OFFMASK) != 0 {
        return Some(());
    }

    for _ in 0..PF_HDR_LIMIT.load(Ordering::Relaxed) {
        if i32::from(pd.proto) != IPPROTO_AH {
            return Some(());
        }
        // Fragments may be short.
        if h.ip_off & htons(IP_MF | IP_OFFMASK) != 0 && end < pd.off + size_of::<Ip6Ext>() as u32 {
            return Some(());
        }
        let ext: Ip6Ext = pull(m, pd.off, reason, AF_INET, "IP short exthdr")?;
        pd.off += (u32::from(ext.ip6e_len) + 2) * 4;
        pd.proto = ext.ip6e_nxt;
    }
    refuse(
        reason,
        PFRES_IPOPTIONS,
        "IPv4 nested authentication header limit",
    )
}

/// `pf_walk_option6`: the options of a hop-by-hop header from `off` to `end`, noted in
/// `pd->badopts`; a jumbo payload's length in `pd->jumbolen`.
fn pf_walk_option6(
    m: &Mbuf,
    pd: &mut PfPdesc<'_>,
    h: &Ip6Hdr,
    mut off: u32,
    end: u32,
    reason: &mut u16,
) -> Option<()> {
    const OPT: u32 = size_of::<Ip6Opt>() as u32;
    while off < end {
        let type_: u8 = pull(m, off, reason, AF_INET6, "IPv6 short opt type")?;
        if type_ == IP6OPT_PAD1 {
            off += 1;
            continue;
        }
        let opt: Ip6Opt = pull(m, off, reason, AF_INET6, "IPv6 short opt")?;
        let next = off + OPT + u32::from(opt.ip6o_len);
        if next > end {
            return refuse(reason, PFRES_IPOPTIONS, "IPv6 long opt");
        }
        match opt.ip6o_type {
            IP6OPT_PADN => {}
            IP6OPT_JUMBO => {
                pd.badopts |= PF_OPT_JUMBO;
                if pd.jumbolen != 0 {
                    return refuse(reason, PFRES_IPOPTIONS, "IPv6 multiple jumbo");
                }
                if h.ip6_plen != 0 {
                    return refuse(reason, PFRES_IPOPTIONS, "IPv6 bad jumbo plen");
                }
                let jumbo: Ip6OptJumbo = pull(m, off, reason, AF_INET6, "IPv6 short jumbo")?;
                pd.jumbolen = u32::from_be_bytes(jumbo.ip6oj_jumbo_len);
                if (pd.jumbolen as usize) < IPV6_MAXPACKET {
                    return refuse(reason, PFRES_IPOPTIONS, "IPv6 short jumbolen");
                }
            }
            IP6OPT_ROUTER_ALERT => pd.badopts |= PF_OPT_ROUTER_ALERT,
            _ => pd.badopts |= PF_OPT_OTHER,
        }
        off = next;
    }
    Some(())
}

/// Whether the MLD message `icmp6` in a packet with the header `h` is one a node may send:
/// RFC 2710 has them all with a hop limit of 1 and a link-local source; RFC 3590 lets a node
/// without an address yet send its Report and Done from the unspecified one.
fn mld_is_valid(h: &Ip6Hdr, icmp6: Icmp6Hdr) -> bool {
    h.ip6_hlim == 1
        && (in6_is_addr_linklocal(&h.ip6_src)
            || icmp6.icmp6_type != MLD_LISTENER_QUERY && in6_is_addr_unspecified(&h.ip6_src))
}

/// `pf_walk_header6`: walks the IPv6 header `h`, at `pd.off` of the packet `m`, and its
/// extension headers to the protocol header: `pd.off` and `pd.proto` are its own, or the
/// fragment header's when the fragment ends before it; `pd.fragoff` is the fragment header of
/// a packet to reassemble, `pd.extoff` the last header before it. `None` when the packet is to
/// be dropped, for `reason`.
pub(crate) fn pf_walk_header6(
    m: &Mbuf,
    pd: &mut PfPdesc<'_>,
    h: &Ip6Hdr,
    reason: &mut u16,
) -> Option<()> {
    const EXT: u32 = size_of::<Ip6Ext>() as u32;
    let (mut fraghdr, mut rthdr) = (false, false);
    pd.off += size_of::<Ip6Hdr>() as u32;
    let end = pd.off + u32::from(ntohs(h.ip6_plen));
    (pd.fragoff, pd.extoff, pd.jumbolen) = (0, 0, 0);
    pd.proto = h.ip6_nxt;

    // A fragment may end before the header it announces: it is a fragment, no more.
    let short = |pd: &mut PfPdesc<'_>, len: usize| {
        let short = pd.fragoff != 0 && end < pd.off + len as u32;
        if short {
            pd.off = pd.fragoff;
            pd.proto = IPPROTO_FRAGMENT as u8;
        }
        short
    };

    for hdr_cnt in 0..PF_HDR_LIMIT.load(Ordering::Relaxed) {
        let proto = i32::from(pd.proto);
        match proto {
            IPPROTO_ROUTING | IPPROTO_DSTOPTS => pd.badopts |= PF_OPT_OTHER,
            IPPROTO_HOPOPTS => {
                let ext: Ip6Ext = pull(m, pd.off, reason, AF_INET6, "IPv6 short exthdr")?;
                let optend = pd.off + (u32::from(ext.ip6e_len) + 1) * 8;
                pf_walk_option6(m, pd, h, pd.off + EXT, optend, reason)?;
                // An option header which holds only padding is fishy.
                if pd.badopts == 0 {
                    pd.badopts |= PF_OPT_OTHER;
                }
            }
            _ => {}
        }
        match proto {
            IPPROTO_FRAGMENT => {
                if core::mem::replace(&mut fraghdr, true) {
                    return refuse(reason, PFRES_FRAG, "IPv6 multiple fragment");
                }
                // Jumbo payload packets cannot be fragmented.
                if pd.jumbolen != 0 {
                    return refuse(reason, PFRES_FRAG, "IPv6 fragmented jumbo");
                }
                let frag: Ip6Frag = pull(m, pd.off, reason, AF_INET6, "IPv6 short fragment")?;
                // Nothing to walk in a fragment that is not the first.
                if frag.ip6f_offlg & IP6F_OFF_MASK != 0 {
                    pd.fragoff = pd.off;
                    return Some(());
                }
                // RFC 6946: only the fragments that are not atomic are reassembled.
                if frag.ip6f_offlg & IP6F_MORE_FRAG != 0 {
                    pd.fragoff = pd.off;
                }
                pd.off += size_of::<Ip6Frag>() as u32;
                pd.proto = frag.ip6f_nxt;
            }
            IPPROTO_ROUTING | IPPROTO_HOPOPTS | IPPROTO_AH | IPPROTO_DSTOPTS => {
                if proto == IPPROTO_ROUTING {
                    if core::mem::replace(&mut rthdr, true) {
                        return refuse(reason, PFRES_IPOPTIONS, "IPv6 multiple rthdr");
                    }
                    if short(pd, size_of::<Ip6Rthdr>()) {
                        return Some(());
                    }
                    let rt: Ip6Rthdr = pull(m, pd.off, reason, AF_INET6, "IPv6 short rthdr")?;
                    if i32::from(rt.ip6r_type) == IPV6_RTHDR_TYPE_0 {
                        return refuse(reason, PFRES_IPOPTIONS, "IPv6 rthdr0");
                    }
                }
                // RFC 2460 4.1: hop-by-hop options only after the IPv6 header.
                if proto == IPPROTO_HOPOPTS && hdr_cnt > 0 {
                    return refuse(reason, PFRES_IPOPTIONS, "IPv6 hopopts not first");
                }
                if short(pd, size_of::<Ip6Ext>()) {
                    return Some(());
                }
                let ext: Ip6Ext = pull(m, pd.off, reason, AF_INET6, "IPv6 short exthdr")?;
                if pd.fragoff == 0 {
                    // Reassembly needs the extension header before the fragment's.
                    pd.extoff = pd.off;
                    if proto == IPPROTO_HOPOPTS && h.ip6_plen == 0 && pd.jumbolen == 0 {
                        return refuse(reason, PFRES_IPOPTIONS, "IPv6 missing jumbo");
                    }
                }
                pd.off += if proto == IPPROTO_AH {
                    (u32::from(ext.ip6e_len) + 2) * 4
                } else {
                    (u32::from(ext.ip6e_len) + 1) * 8
                };
                pd.proto = ext.ip6e_nxt;
            }
            IPPROTO_ICMPV6 => {
                if short(pd, size_of::<Icmp6Hdr>()) {
                    return Some(());
                }
                let icmp6: Icmp6Hdr = pull(m, pd.off, reason, AF_INET6, "IPv6 short icmp6hdr")?;
                // The multicast listeners' messages have router alert options.
                if matches!(
                    icmp6.icmp6_type,
                    MLD_LISTENER_QUERY
                        | MLD_LISTENER_REPORT
                        | MLD_LISTENER_DONE
                        | MLDV2_LISTENER_REPORT
                ) {
                    if !mld_is_valid(h, icmp6) {
                        return refuse(reason, PFRES_IPOPTIONS, "Invalid MLD");
                    }
                    pd.badopts &= !PF_OPT_ROUTER_ALERT;
                }
                return Some(());
            }
            _ => {
                match proto {
                    IPPROTO_TCP => short(pd, size_of::<Tcphdr>()),
                    IPPROTO_UDP => short(pd, size_of::<Udphdr>()),
                    _ => false,
                };
                return Some(());
            }
        }
    }
    refuse(
        reason,
        PFRES_IPOPTIONS,
        "IPv6 nested extension header limit",
    )
}

/// The network half of `pf_setup_pdesc`: the IP header of `m` read, its length held against
/// the packet's, its extension headers walked.
fn setup_net(m: &Mbuf, pd: &mut PfPdesc<'_>, reason: &mut u16) -> Option<()> {
    let len = m.m_pkthdr().len.get();
    let short = |reason: &mut u16| {
        reason_set(Some(reason), PFRES_SHORT);
        None
    };
    // `VPROTO`: a packet to reassemble has no protocol of its own.
    let vproto = |frag: bool, proto: u8| {
        if frag {
            PF_VPROTO_FRAGMENT
        } else {
            proto.into()
        }
    };
    let loc = |o: usize| PfLoc::Pkt(o as u32);
    match pd.af {
        AF_INET => {
            let Some(h) = pod_from_bytes::<Ip>(m.data()) else {
                return short(reason);
            };
            if len < size_of::<Ip>() as i32 || len < i32::from(ntohs(h.ip_len)) {
                return short(reason);
            }
            pf_walk_header(m, pd, &h, reason)?;
            pd.src = loc(core::mem::offset_of!(Ip, ip_src));
            pd.dst = loc(core::mem::offset_of!(Ip, ip_dst));
            pd.nsaddr = PfAddr::from_v4(h.ip_src);
            pd.ndaddr = PfAddr::from_v4(h.ip_dst);
            pd.tot_len = ntohs(h.ip_len).into();
            pd.tos = h.ip_tos & !IPTOS_ECN_MASK;
            pd.ttl = h.ip_ttl;
            pd.virtual_proto = vproto(h.ip_off & htons(IP_MF | IP_OFFMASK) != 0, pd.proto);
        }
        AF_INET6 => {
            const FIXED: i32 = size_of::<Ip6Hdr>() as i32;
            let Some(h) = pod_from_bytes::<Ip6Hdr>(m.data()) else {
                return short(reason);
            };
            if len < FIXED || len < FIXED + i32::from(ntohs(h.ip6_plen)) {
                return short(reason);
            }
            pf_walk_header6(m, pd, &h, reason)?;
            // Jumbograms are not supported: a zero `ip6_plen` would do harm further on.
            if pd.jumbolen != 0 {
                reason_set(Some(reason), PFRES_NORM);
                return None;
            }
            pd.src = loc(core::mem::offset_of!(Ip6Hdr, ip6_src));
            pd.dst = loc(core::mem::offset_of!(Ip6Hdr, ip6_dst));
            pd.nsaddr = PfAddr::from_v6(h.ip6_src);
            pd.ndaddr = PfAddr::from_v6(h.ip6_dst);
            pd.tot_len = u64::from(ntohs(h.ip6_plen)) + FIXED as u64;
            // The traffic class, without its ECN bits.
            pd.tos = ((ntohl(h.ip6_flow) & 0x0fc0_0000) >> 20) as u8;
            pd.ttl = h.ip6_hlim;
            pd.virtual_proto = vproto(pd.fragoff != 0, pd.proto);
        }
        af => kpanic(format_args!("pf_setup_pdesc called with illegal af {af}")),
    }
    Some(())
}

/// The protocol half of `pf_setup_pdesc`: the header at `pd.off` pulled into `pd.hdr` and
/// held against the packet's length, and where its ports and its checksum are.
fn setup_proto(m: &Mbuf, pd: &mut PfPdesc<'_>, reason: &mut u16) -> Option<()> {
    /// The first `n` bytes of the header `pd.hdr` is to hold.
    fn fill(m: &Mbuf, pd: &mut PfPdesc<'_>, h: PfPdescHdr, n: usize, r: &mut u16) -> Option<()> {
        pd.hdr = h;
        let b = pd.hdr.bytes_mut().get_mut(..n)?;
        if !pf_pull_hdr(m, pd.off as i32, b, Some(r), pd.af) {
            return None;
        }
        pd.hdrlen = n as u32;
        Some(())
    }
    let loc = |o: usize| PfLoc::Hdr(o as u8);
    let off = u64::from(pd.off);
    let fits = match i32::from(pd.virtual_proto) {
        IPPROTO_TCP => {
            fill(
                m,
                pd,
                PfPdescHdr::Tcp(Tcphdr::default()),
                size_of::<Tcphdr>(),
                reason,
            )?;
            let PfPdescHdr::Tcp(th) = &pd.hdr else {
                return None;
            };
            let hlen = u64::from(th.th_off()) << 2;
            let fits =
                th.th_dport != 0 && off + hlen <= pd.tot_len && hlen >= size_of::<Tcphdr>() as u64;
            if fits {
                (pd.osport, pd.odport) = (th.th_sport, th.th_dport);
                pd.p_len = (pd.tot_len - off - hlen) as u32;
                pd.sport = loc(core::mem::offset_of!(Tcphdr, th_sport));
                pd.dport = loc(core::mem::offset_of!(Tcphdr, th_dport));
                pd.pcksum = loc(core::mem::offset_of!(Tcphdr, th_sum));
            }
            fits
        }
        IPPROTO_UDP => {
            fill(
                m,
                pd,
                PfPdescHdr::Udp(Udphdr::default()),
                size_of::<Udphdr>(),
                reason,
            )?;
            let PfPdescHdr::Udp(uh) = &pd.hdr else {
                return None;
            };
            let ulen = u64::from(ntohs(uh.uh_ulen));
            let fits =
                uh.uh_dport != 0 && off + ulen <= pd.tot_len && ulen >= size_of::<Udphdr>() as u64;
            if fits {
                (pd.osport, pd.odport) = (uh.uh_sport, uh.uh_dport);
                pd.sport = loc(core::mem::offset_of!(Udphdr, uh_sport));
                pd.dport = loc(core::mem::offset_of!(Udphdr, uh_dport));
                pd.pcksum = loc(core::mem::offset_of!(Udphdr, uh_sum));
            }
            fits
        }
        IPPROTO_ICMP => {
            fill(
                m,
                pd,
                PfPdescHdr::Icmp(Icmp::default()),
                ICMP_MINLEN,
                reason,
            )?;
            pd.pcksum = loc(core::mem::offset_of!(Icmp, icmp_cksum));
            off + ICMP_MINLEN as u64 <= pd.tot_len
        }
        IPPROTO_ICMPV6 => {
            fill(
                m,
                pd,
                PfPdescHdr::Icmp6(Icmp6Hdr::default()),
                size_of::<Icmp6Hdr>(),
                reason,
            )?;
            let PfPdescHdr::Icmp6(icmp6) = &pd.hdr else {
                return None;
            };
            // The messages pf looks further into, to match a state.
            let longer = match icmp6.icmp6_type {
                MLD_LISTENER_QUERY | MLD_LISTENER_REPORT => {
                    Some((PfPdescHdr::Mld(MldHdr::default()), size_of::<MldHdr>()))
                }
                ND_NEIGHBOR_SOLICIT | ND_NEIGHBOR_ADVERT | ND_ROUTER_SOLICIT | ND_ROUTER_ADVERT
                | ND_REDIRECT
                    if pd.ttl != 255 =>
                {
                    reason_set(Some(reason), PFRES_NORM);
                    return None;
                }
                ND_NEIGHBOR_SOLICIT | ND_NEIGHBOR_ADVERT => Some((
                    PfPdescHdr::NdNs(NdNeighborSolicit::default()),
                    size_of::<NdNeighborSolicit>(),
                )),
                _ => None,
            };
            if let Some((h, n)) = longer {
                fill(m, pd, h, n, reason)?;
            }
            pd.pcksum = loc(core::mem::offset_of!(Icmp6Hdr, icmp6_cksum));
            off + u64::from(pd.hdrlen) <= pd.tot_len
        }
        _ => true,
    };
    if !fits {
        reason_set(Some(reason), PFRES_SHORT);
        return None;
    }
    Some(())
}

/// `pf_setup_pdesc`: the descriptor of the packet `m` of family `af`, seen on `kif` (none when
/// pflog(4) describes a packet) in the direction `dir`, and `PF_PASS`; or `PF_DROP`, with
/// `reason`, for a packet whose headers are short, malformed or not allowed. The packet is the
/// descriptor's from here, dropped or not.
pub fn pf_setup_pdesc<'a>(
    af: SaFamily,
    dir: u8,
    kif: Option<&'a PfiKif>,
    m: MbufBox,
    reason: &mut u16,
) -> (u8, PfPdesc<'a>) {
    let input = dir == PF_IN;
    let mut pd = PfPdesc {
        dir,
        kif,
        sidx: u8::from(!input),
        didx: u8::from(input),
        af,
        naf: af,
        rdomain: rtable_l2(m.m_pkthdr().ph_rtableid.get()) as u16,
        ..PfPdesc::default()
    };
    let ok = setup_net(&m, &mut pd, reason).and_then(|()| setup_proto(&m, &mut pd, reason));
    pd.m = Some(m);
    if ok.is_none() {
        return (PF_DROP, pd);
    }
    (pd.nsport, pd.ndport) = (pd.osport, pd.odport);
    pd.hash = pf_pkt_hash(
        pd.af, pd.proto, &pd.nsaddr, &pd.ndaddr, pd.osport, pd.odport,
    );
    (PF_PASS, pd)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::pfvar::PF_OUT;
    use sysdefs::netinet::in_::IPPROTO_ESP;

    use super::*;
    use crate::net::if_::test_ifnet;
    use crate::net::pf::pd::testpd::{Rng, TCP, mbuf, port, setup as pd_setup};
    use crate::net::pf::pfvar_priv::{pf_lock, testpf};
    use crate::net::route::rtlabel_name2id;
    use crate::net::route::tests::set_multipath;
    use crate::netinet::ip_input::tests as ip4;
    use crate::netinet::ip_output::tests::iface;

    fn v4(a: [u8; 4]) -> PfAddr {
        let mut p = PfAddr::zeroed();
        p.addr8[..4].copy_from_slice(&a);
        p
    }

    /// `pf_routable` under its two locks.
    fn routable(addr: &PfAddr, af: SaFamily, kif: Option<&PfiKif>, table: i32) -> bool {
        let n = NETLOCK.read();
        let net = NetHeld::of(&n).expect("the net lock");
        pf_routable(&pf_lock(), addr, af, kif, table, &net)
    }

    /// Without an interface the question is whether there is a route; with one, whether the
    /// route goes out of it.
    #[test]
    fn an_address_is_routable_by_its_route_and_its_interface() {
        let _t = testpf::setup();
        let _g = ip4::setup();
        let (ifp, _) = iface();
        let (other, _) = test_ifnet(b"tst0");
        let (there, away) = (v4([10, 0, 2, 2]), v4([192, 0, 2, 1]));
        let kif = testpf::kif("ipo0");
        let set = |i| *kif.pfik_ifp.get_mut(&mut *pf_lock()) = i;

        assert!(routable(&there, AF_INET, None, 0));
        assert!(!routable(&away, AF_INET, None, 0));
        assert!(!routable(&there, AF_INET, None, -1), "no such table");
        assert!(!routable(&there, 0, None, 0), "no such family");

        assert!(!routable(&there, AF_INET, Some(&kif), 0), "no interface");
        set(Some(ifp));
        assert!(routable(&there, AF_INET, Some(&kif), 0));
        assert!(!routable(&away, AF_INET, Some(&kif), 0));
        set(Some(other));
        assert!(!routable(&there, AF_INET, Some(&kif), 0), "spoofed");
        // Multipath does not make another interface's route its own.
        set_multipath(true);
        assert!(!routable(&there, AF_INET, Some(&kif), 0));
        set_multipath(false);

        // enc(4) carries what any interface routes.
        other.if_type.set(IFT_ENC);
        assert!(routable(&away, AF_INET, Some(&kif), 0));
        set(None);
    }

    /// An address of a scope always is, whatever the table has.
    #[test]
    fn an_ipv6_address_with_its_scope_is_not_looked_up() {
        let _t = testpf::setup();
        let _g = ip4::setup();
        let mut a = PfAddr::zeroed();
        a.addr8[..4].copy_from_slice(&[0xfe, 0x80, 0, 1]);
        assert!(routable(&a, AF_INET6, None, -1));
        a.addr8[0] = 0x20;
        assert!(!routable(&a, AF_INET6, None, 0));
    }

    /// The label is the route's; an address without a route has none, not even no label.
    #[test]
    fn a_route_label_is_matched_by_its_id() {
        let _t = testpf::setup();
        let _g = ip4::setup();
        iface();
        let there = v4([10, 0, 2, 15]);
        let label = |id: u32| {
            let mut aw = PfAddrWrapWire::default();
            aw.v.set_rtlabel(id);
            aw
        };
        let n = NETLOCK.read();
        let net = NetHeld::of(&n).expect("the net lock");
        let id = rtlabel_name2id(b"uplink");
        let rt = route_to(&there, AF_INET, RT_RESOLVE, 0, &net).expect("a route");
        assert!(pf_rtlabel_match(&there, AF_INET, &label(0), 0, &net));
        assert!(!pf_rtlabel_match(
            &there,
            AF_INET,
            &label(u32::from(id)),
            0,
            &net
        ));
        rt.rt_labelid.set(id);
        assert!(pf_rtlabel_match(
            &there,
            AF_INET,
            &label(u32::from(id)),
            0,
            &net
        ));
        // The operand's 32 bits, not the id's 16.
        assert!(!pf_rtlabel_match(
            &there,
            AF_INET,
            &label(u32::from(id) | 1 << 16),
            0,
            &net
        ));
        assert!(!pf_rtlabel_match(
            &v4([192, 0, 2, 1]),
            AF_INET,
            &label(0),
            0,
            &net
        ));
    }

    /// What `pf_setup_pdesc` answers for a packet: the verdict, the reason (77: none set) and
    /// the descriptor.
    fn describe(b: &[u8]) -> (u8, u16, PfPdesc<'static>) {
        let mut why = 77;
        let af = if b[0] >> 4 == 6 { AF_INET6 } else { AF_INET };
        let (v, pd) = pf_setup_pdesc(af, PF_IN, None, mbuf(b, true), &mut why);
        (v, why, pd)
    }

    /// Verdict and reason alone.
    fn verdict(b: &[u8]) -> (u8, u16) {
        let (v, why, _) = describe(b);
        (v, why)
    }

    const PASS: (u8, u16) = (PF_PASS, 77);
    const fn dropped(why: u16) -> (u8, u16) {
        (PF_DROP, why)
    }

    /// An IPv4 packet with `opts` in its header (padded with `IPOPT_EOL`), protocol `p` and
    /// `load`.
    fn v4pkt(opts: &[u8], p: i32, load: &[u8]) -> Vec<u8> {
        let hl = 20 + opts.len().div_ceil(4) * 4;
        let mut b = std::vec![0u8; hl];
        b[0] = 0x40 | (hl / 4) as u8;
        b[2..4].copy_from_slice(&((hl + load.len()) as u16).to_be_bytes());
        (b[8], b[9]) = (64, p as u8);
        b[12..20].copy_from_slice(&[192, 168, 1, 5, 10, 0, 0, 1]);
        b[20..20 + opts.len()].copy_from_slice(opts);
        b.extend(load);
        b
    }

    /// An IPv6 packet from `fe80::1` to `ff02::1`, next header `p`, hop limit `hlim`.
    fn v6pkt(p: i32, hlim: u8, load: &[u8]) -> Vec<u8> {
        let mut b = std::vec![0u8; 40];
        b[0] = 0x60;
        b[4..6].copy_from_slice(&(load.len() as u16).to_be_bytes());
        (b[6], b[7]) = (p as u8, hlim);
        (b[8], b[9], b[23]) = (0xfe, 0x80, 1);
        (b[24], b[25], b[39]) = (0xff, 2, 1);
        b.extend(load);
        b
    }

    /// An extension header of 8 bytes: next header, length, six bytes.
    fn ext(next: i32, body: [u8; 6]) -> Vec<u8> {
        let mut e = std::vec![next as u8, 0];
        e.extend(body);
        e
    }

    /// `parts` one after the other.
    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    const PADN: [u8; 6] = [IP6OPT_PADN, 4, 0, 0, 0, 0];
    const ALERT: [u8; 6] = [IP6OPT_ROUTER_ALERT, 2, 0, 0, IP6OPT_PADN, 0];

    /// A TCP header of 20 bytes, port 1234 to 80.
    fn tcp() -> [u8; 20] {
        let mut t = [0u8; 20];
        t[..4].copy_from_slice(&[4, 0xd2, 0, 80]);
        t[12] = 5 << 4;
        (t[16], t[17]) = (0xab, 0xcd);
        t
    }

    #[test]
    fn ipv4_options_are_noted_and_bounded() {
        let _s = pd_setup();
        // The options, the verdict, `badopts`.
        let bad = dropped(PFRES_IPOPTIONS);
        let table: &[(&[u8], (u8, u16), u32)] = &[
            (&[], PASS, 0),
            (&[IPOPT_RA, 4, 0, 0], PASS, PF_OPT_ROUTER_ALERT),
            // Only padding is fishy.
            (&[IPOPT_NOP, IPOPT_NOP, IPOPT_EOL, 9], PASS, PF_OPT_OTHER),
            (&[7, 3, 4, IPOPT_NOP], PASS, PF_OPT_OTHER),
            (
                &[IPOPT_RA, 4, 0, 0, 7, 4, 4, 0],
                PASS,
                PF_OPT_OTHER | PF_OPT_ROUTER_ALERT,
            ),
            // What follows the end of the list is not read.
            (
                &[IPOPT_RA, 4, 0, 0, IPOPT_EOL, 7, 0, 0],
                PASS,
                PF_OPT_ROUTER_ALERT,
            ),
            // Its length byte past the header, below two, and longer than the header.
            (&[IPOPT_NOP, IPOPT_NOP, IPOPT_NOP, 7], bad, 0),
            (&[7, 1, 0, 0], bad, 0),
            (&[7, 0, 0, 0], bad, 0),
            (&[7, 5, 0, 0], bad, 0),
        ];
        for (opts, want, badopts) in table {
            let (v, why, pd) = describe(&v4pkt(opts, IPPROTO_TCP, &tcp()));
            assert_eq!((v, why), *want, "{opts:?}");
            if v == PF_PASS {
                assert_eq!(pd.badopts, *badopts, "{opts:?}");
                assert_eq!(pd.off as usize, 20 + opts.len());
            }
        }
        // A whole header of them.
        assert_eq!(verdict(&v4pkt(&[IPOPT_NOP; 40], IPPROTO_TCP, &tcp())), PASS);
    }

    #[test]
    fn an_igmp_packet_may_alert_routers() {
        let _s = pd_setup();
        let mut b = v4pkt(&[IPOPT_RA, 4, 0, 0], IPPROTO_IGMP, &[0; 8]);
        let (v, why, pd) = describe(&b);
        assert_eq!(((v, why), pd.badopts), (PASS, 0));
        // To every host, its ttl is 1.
        b[16..20].copy_from_slice(&[224, 0, 0, 1]);
        assert_eq!(verdict(&b), dropped(PFRES_IPOPTIONS));
        b[8] = 1;
        assert_eq!(verdict(&b), PASS);
    }

    #[test]
    fn ipv4_authentication_headers_are_walked() {
        let _s = pd_setup();
        // Length 1: (1 + 2) * 4 bytes.
        let ah = |next: i32| {
            let mut a = [0u8; 12];
            (a[0], a[1]) = (next as u8, 1);
            a
        };
        let b = v4pkt(
            &[],
            IPPROTO_AH,
            &cat(&[&ah(IPPROTO_AH), &ah(IPPROTO_TCP), &tcp()]),
        );
        let (v, why, pd) = describe(&b);
        assert_eq!(((v, why), pd.off, pd.proto), (PASS, 44, TCP));
        assert_eq!(pd.virtual_proto, u16::from(TCP));
        // Nineteen are walked to their TCP header, the twentieth is the limit.
        let chain = |n: usize| {
            let mut l = Vec::new();
            for i in 0..n {
                l.extend(ah(if i + 1 < n { IPPROTO_AH } else { IPPROTO_TCP }));
            }
            l.extend(tcp());
            v4pkt(&[], IPPROTO_AH, &l)
        };
        assert_eq!(verdict(&chain(19)), PASS);
        assert_eq!(verdict(&chain(20)), dropped(PFRES_IPOPTIONS));
        // Cut before its length: short, but not in a fragment that may go on.
        let mut b = v4pkt(&[], IPPROTO_AH, &[IPPROTO_TCP as u8]);
        assert_eq!(verdict(&b), dropped(PFRES_SHORT));
        b[6..8].copy_from_slice(&IP_MF.to_be_bytes());
        let (v, why, pd) = describe(&b);
        assert_eq!(((v, why), pd.off), (PASS, 20));
        assert_eq!(pd.virtual_proto, PF_VPROTO_FRAGMENT);
        // One that is not the first is not walked.
        b[6..8].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(verdict(&b), PASS);
    }

    #[test]
    fn an_ipv4_packet_is_as_long_as_it_says() {
        let _s = pd_setup();
        let good = v4pkt(&[], IPPROTO_TCP, &tcp());
        let with = |at: usize, v: &[u8]| {
            let mut b = good.clone();
            b[at..at + v.len()].copy_from_slice(v);
            b
        };
        assert_eq!(verdict(&good), PASS);
        for b in [
            good[..19].to_vec(),
            good[..39].to_vec(),
            // The header shorter than its fixed part, and longer than the packet.
            with(0, &[0x44]),
            with(2, &[0, 19]),
            // The port to nowhere, the data offset below the header and past the packet.
            with(22, &[0, 0]),
            with(32, &[4 << 4]),
            with(32, &[6 << 4]),
        ] {
            assert_eq!(verdict(&b), dropped(PFRES_SHORT), "{b:?}");
        }
        // The first mbuf has not the header the packet has.
        let mut m = mbuf(&good[..12], true);
        drop(m.m_next.set(mbuf(&good[12..], true)));
        m.m_pkthdr().len.set(40);
        let mut why = 77;
        let (v, _pd) = pf_setup_pdesc(AF_INET, PF_IN, None, m, &mut why);
        assert_eq!((v, why), dropped(PFRES_SHORT));
    }

    #[test]
    fn a_descriptor_has_the_packets_ports_and_addresses() {
        let _s = pd_setup();
        let mut b = v4pkt(&[], IPPROTO_TCP, &cat(&[&tcp(), b"abc"]));
        b[1] = 0xb7;
        for (dir, sidx) in [(PF_IN, 0), (PF_OUT, 1)] {
            let mut why = 77;
            let (v, pd) = pf_setup_pdesc(AF_INET, dir, None, mbuf(&b, true), &mut why);
            assert_eq!((v, why, pd.dir), (PF_PASS, 77, dir));
            assert_eq!((pd.sidx, pd.didx), (sidx, 1 - sidx));
            assert_eq!(
                (pd.af, pd.naf, pd.tot_len, pd.p_len),
                (AF_INET, AF_INET, 43, 3)
            );
            assert_eq!((pd.tos, pd.ttl, pd.off, pd.hdrlen), (0xb4, 64, 20, 20));
            assert_eq!((pd.osport, pd.odport), (port(1234), port(80)));
            assert_eq!((pd.nsport, pd.ndport), (port(1234), port(80)));
            assert_eq!(
                (pd.ld16(pd.sport), pd.ld16(pd.dport)),
                (port(1234), port(80))
            );
            assert_eq!(pd.ld16(pd.pcksum), u16::from_ne_bytes([0xab, 0xcd]));
            assert_eq!(pd.ld_addr(pd.src), v4([192, 168, 1, 5]));
            assert_eq!(pd.ld_addr(pd.dst), v4([10, 0, 0, 1]));
            assert_eq!(
                (pd.nsaddr, pd.ndaddr),
                (v4([192, 168, 1, 5]), v4([10, 0, 0, 1]))
            );
            let h = pf_pkt_hash(AF_INET, TCP, &pd.nsaddr, &pd.ndaddr, port(1234), port(80));
            assert_eq!(pd.hash, h);
        }

        // UDP: its length within the packet's, and at least its header.
        let udp = |len: u16, dport: u16| {
            let (l, d) = (len.to_be_bytes(), dport.to_be_bytes());
            v4pkt(
                &[],
                IPPROTO_UDP,
                &[0, 9, d[0], d[1], l[0], l[1], 0, 0, 1, 2],
            )
        };
        assert_eq!(verdict(&udp(10, 53)), PASS);
        assert_eq!(verdict(&udp(8, 53)), PASS);
        for b in [udp(11, 53), udp(7, 53), udp(10, 0)] {
            assert_eq!(verdict(&b), dropped(PFRES_SHORT));
        }

        // ICMP: eight bytes of it, the rest of `struct icmp` zero.
        let (v, _, pd) = describe(&v4pkt(&[], IPPROTO_ICMP, &[8, 0, 1, 2, 3, 4, 5, 6, 7]));
        assert_eq!((v, pd.hdrlen), (PF_PASS, 8));
        assert_eq!(pd.icmp_id(), u16::from_ne_bytes([3, 4]));
        assert_eq!(pd.ld16(pd.pcksum), u16::from_ne_bytes([1, 2]));
        assert!(pd.hdr.bytes()[8..].iter().all(|b| *b == 0));
        assert_eq!((pd.sport, pd.osport), (PfLoc::None, 0));
        assert_eq!(
            verdict(&v4pkt(&[], IPPROTO_ICMP, &[8; 7])),
            dropped(PFRES_SHORT)
        );
        // A protocol pf knows nothing of has no header to pull.
        let (v, _, pd) = describe(&v4pkt(&[], IPPROTO_ESP, &[]));
        assert_eq!((v, pd.hdrlen, pd.pcksum), (PF_PASS, 0, PfLoc::None));
    }

    #[test]
    fn ipv6_extension_headers_are_walked_in_order() {
        let _s = pd_setup();
        let (hop, dst, rt) = (IPPROTO_HOPOPTS, IPPROTO_DSTOPTS, IPPROTO_ROUTING);
        let opt = dropped(PFRES_IPOPTIONS);
        let t = tcp();
        // First header, payload, verdict, `badopts`, protocol offset, `extoff`.
        type Row<'a> = (i32, Vec<u8>, (u8, u16), u32, u32, u32);
        let table: &[Row<'_>] = &[
            (IPPROTO_TCP, t.to_vec(), PASS, 0, 40, 0),
            (
                hop,
                cat(&[&ext(IPPROTO_TCP, ALERT), &t]),
                PASS,
                PF_OPT_ROUTER_ALERT,
                48,
                40,
            ),
            // Only padding is fishy, in either kind.
            (
                hop,
                cat(&[&ext(IPPROTO_TCP, PADN), &t]),
                PASS,
                PF_OPT_OTHER,
                48,
                40,
            ),
            (
                hop,
                cat(&[&ext(IPPROTO_TCP, [0; 6]), &t]),
                PASS,
                PF_OPT_OTHER,
                48,
                40,
            ),
            (
                hop,
                cat(&[&ext(IPPROTO_TCP, [99, 4, 0, 0, 0, 0]), &t]),
                PASS,
                PF_OPT_OTHER,
                48,
                40,
            ),
            (
                hop,
                cat(&[&ext(dst, ALERT), &ext(IPPROTO_TCP, PADN), &t]),
                PASS,
                PF_OPT_ROUTER_ALERT | PF_OPT_OTHER,
                56,
                48,
            ),
            (
                rt,
                cat(&[&ext(IPPROTO_TCP, [2, 1, 0, 0, 0, 0]), &t]),
                PASS,
                PF_OPT_OTHER,
                48,
                40,
            ),
            // An option past its header, and one cut by the end of it.
            (
                hop,
                cat(&[&ext(IPPROTO_TCP, [99, 5, 0, 0, 0, 0]), &t]),
                opt,
                0,
                0,
                0,
            ),
            (
                hop,
                cat(&[&ext(IPPROTO_TCP, [0, 0, 0, 0, 0, 99]), &t]),
                opt,
                0,
                0,
                0,
            ),
            // Hop-by-hop options after another header, a second routing header, type 0.
            (
                dst,
                cat(&[&ext(hop, PADN), &ext(IPPROTO_TCP, PADN), &t]),
                opt,
                0,
                0,
                0,
            ),
            (
                rt,
                cat(&[&ext(rt, [2, 1, 0, 0, 0, 0]), &ext(IPPROTO_TCP, [2; 6]), &t]),
                opt,
                0,
                0,
                0,
            ),
            (
                rt,
                cat(&[&ext(IPPROTO_TCP, [0, 1, 0, 0, 0, 0]), &t]),
                opt,
                0,
                0,
                0,
            ),
            // Cut in the header itself.
            (
                dst,
                std::vec![IPPROTO_TCP as u8],
                dropped(PFRES_SHORT),
                0,
                0,
                0,
            ),
        ];
        for (first, load, want, badopts, off, extoff) in table {
            let (v, why, pd) = describe(&v6pkt(*first, 64, load));
            assert_eq!((v, why), *want, "{first} {load:?}");
            if v == PF_PASS {
                assert_eq!((pd.badopts, pd.off, pd.extoff), (*badopts, *off, *extoff));
                assert_eq!((pd.proto, pd.fragoff), (TCP, 0));
            }
        }
        // Nineteen headers, then twenty.
        let chain = |n: usize| {
            let mut l = Vec::new();
            for i in 0..n {
                l.extend(ext(if i + 1 < n { dst } else { IPPROTO_TCP }, PADN));
            }
            l.extend(t);
            v6pkt(dst, 64, &l)
        };
        assert_eq!(verdict(&chain(19)), PASS);
        assert_eq!(verdict(&chain(20)), opt);
        // AH counts its length in words, two more than it says.
        let ah = cat(&[&[TCP, 1], &[0; 10], &t]);
        assert_eq!(describe(&v6pkt(IPPROTO_AH, 64, &ah)).2.off, 52);
    }

    #[test]
    fn ipv6_fragments_are_told_apart() {
        let _s = pd_setup();
        let frag = |next: i32, off: u16, more: u16| {
            ext(next, {
                let o = (off | more).to_be_bytes();
                [o[0], o[1], 0, 0, 0, 9]
            })
            .into_iter()
            .enumerate()
            .map(|(i, b)| if i == 1 { 0 } else { b })
            .collect::<Vec<u8>>()
        };
        let (t, f) = (tcp(), IPPROTO_FRAGMENT);
        let go = |load: &[u8]| {
            let (v, why, pd) = describe(&v6pkt(f, 64, load));
            (
                (v, why),
                pd.fragoff,
                pd.off,
                i32::from(pd.proto),
                pd.virtual_proto,
            )
        };
        let vtcp = u16::from(TCP);
        // An atomic one is its packet; the first of several keeps its header's place.
        assert_eq!(
            go(&cat(&[&frag(IPPROTO_TCP, 0, 0), &t])),
            (PASS, 0, 48, IPPROTO_TCP, vtcp)
        );
        assert_eq!(
            go(&cat(&[&frag(IPPROTO_TCP, 0, 1), &t])),
            (PASS, 40, 48, IPPROTO_TCP, PF_VPROTO_FRAGMENT)
        );
        // One that is not the first is not walked, nor one that ends in the next header.
        let bare = (PASS, 40, 40, f, PF_VPROTO_FRAGMENT);
        assert_eq!(go(&cat(&[&frag(IPPROTO_TCP, 8, 1), &t])), bare);
        for (next, n) in [
            (IPPROTO_TCP, 19),
            (IPPROTO_UDP, 7),
            (IPPROTO_ICMPV6, 7),
            (IPPROTO_ROUTING, 3),
            (IPPROTO_DSTOPTS, 1),
        ] {
            assert_eq!(
                go(&cat(&[&frag(next, 0, 1), &std::vec![2; n]])),
                bare,
                "{next}"
            );
        }
        // Two fragment headers.
        let two = cat(&[&frag(f, 0, 1), &frag(IPPROTO_TCP, 0, 1), &t]);
        assert_eq!(go(&two).0, dropped(PFRES_FRAG));
        // The header before the fragment's is the one reassembly rewrites.
        let b = cat(&[&ext(f, PADN), &frag(IPPROTO_TCP, 0, 1), &t]);
        let (_, _, pd) = describe(&v6pkt(IPPROTO_DSTOPTS, 64, &b));
        assert_eq!((pd.extoff, pd.fragoff), (40, 48));
    }

    #[test]
    fn a_jumbogram_is_dropped() {
        let _s = pd_setup();
        let jumbo = |plen: u16, len: u32| {
            let l = len.to_be_bytes();
            let o = [IP6OPT_JUMBO, 4, l[0], l[1], l[2], l[3]];
            let mut b = v6pkt(IPPROTO_HOPOPTS, 64, &cat(&[&ext(IPPROTO_TCP, o), &tcp()]));
            b[4..6].copy_from_slice(&plen.to_be_bytes());
            b
        };
        // With a payload length besides.
        assert_eq!(verdict(&jumbo(28, 70000)), dropped(PFRES_IPOPTIONS));
        // Without one the IPv6 header ends the packet before the options (`pf_pull_hdr`).
        assert_eq!(verdict(&jumbo(0, 70000)), dropped(PFRES_SHORT));
    }

    /// A packet quoted in an ICMPv6 error, measured against the packet that quotes it: hop-by-hop
    /// options may go with a payload length of 0 only when one of them is the jumbo's
    /// (docs/OPENBSD_BUGS.md, 850).
    #[test]
    fn a_quoted_packet_without_a_length_needs_a_jumbo_option() {
        let _s = pd_setup();
        let l = 70_000u32.to_be_bytes();
        let jumbo = [IP6OPT_JUMBO, 4, l[0], l[1], l[2], l[3]];
        let missing = (false, PFRES_IPOPTIONS, 0);
        for (opts, plen, want) in [
            (jumbo, 0u16, (true, 77, 70_000)),
            (PADN, 0, missing),
            (ALERT, 0, missing),
            (PADN, 28, (true, 77, 0)),
        ] {
            let mut q = v6pkt(
                IPPROTO_HOPOPTS,
                64,
                &cat(&[&ext(IPPROTO_TCP, opts), &tcp()]),
            );
            q[4..6].copy_from_slice(&plen.to_be_bytes());
            let outer = mbuf(
                &v6pkt(IPPROTO_ICMPV6, 64, &cat(&[&[1, 0, 0, 0, 0, 0, 0, 0], &q])),
                true,
            );
            let mut pd = PfPdesc {
                af: AF_INET6,
                off: 48,
                ..PfPdesc::default()
            };
            let h = pod_from_bytes::<Ip6Hdr>(&q).unwrap();
            let mut why = 77;
            let passes = pf_walk_header6(&outer, &mut pd, &h, &mut why).is_some();
            assert_eq!((passes, why, pd.jumbolen), want, "{opts:?} {plen}");
            if passes {
                assert_eq!((pd.proto, pd.off), (TCP, 96));
            }
        }
    }

    #[test]
    fn the_listeners_messages_are_link_local() {
        let _s = pd_setup();
        let any = |b: &mut Vec<u8>| b[8..24].fill(0);
        let global = |b: &mut Vec<u8>| b[8] = 0x20;
        let mld = |kind: u8, hlim: u8, src: &dyn Fn(&mut Vec<u8>)| {
            let mut m = [0u8; 24];
            m[0] = kind;
            let load = cat(&[&ext(IPPROTO_ICMPV6, ALERT), &m]);
            let mut b = v6pkt(IPPROTO_HOPOPTS, hlim, &load);
            src(&mut b);
            describe(&b)
        };
        let keep = |_: &mut Vec<u8>| {};
        let bad = dropped(PFRES_IPOPTIONS);
        for kind in [
            MLD_LISTENER_QUERY,
            MLD_LISTENER_REPORT,
            MLD_LISTENER_DONE,
            MLDV2_LISTENER_REPORT,
        ] {
            let (v, why, pd) = mld(kind, 1, &keep);
            // Their router alert is not a bad option.
            assert_eq!(((v, why), pd.badopts), (PASS, 0), "{kind}");
            let v = |(v, why, _): (u8, u16, PfPdesc<'_>)| (v, why);
            assert_eq!(v(mld(kind, 2, &keep)), bad);
            assert_eq!(v(mld(kind, 1, &global)), bad);
            let unnumbered = if kind == MLD_LISTENER_QUERY {
                bad
            } else {
                PASS
            };
            assert_eq!(v(mld(kind, 1, &any)), unnumbered, "{kind}");
        }
        // Another message keeps the option.
        assert_eq!(mld(128, 64, &keep).2.badopts, PF_OPT_ROUTER_ALERT);
    }

    #[test]
    fn icmpv6_headers_are_as_long_as_pf_looks_into_them() {
        let _s = pd_setup();
        let go = |kind: u8, hlim: u8, n: usize| {
            let mut l = std::vec![0u8; n];
            l[0] = kind;
            l[n - 1] = 7;
            let (v, why, pd) = describe(&v6pkt(IPPROTO_ICMPV6, hlim, &l));
            ((v, why), pd.hdrlen, pd.icmp6_addr().addr8[15])
        };
        assert_eq!(go(128, 64, 8), (PASS, 8, 0));
        assert_eq!(go(MLD_LISTENER_QUERY, 1, 24), (PASS, 24, 7));
        assert_eq!(go(MLD_LISTENER_QUERY, 1, 23).0, dropped(PFRES_SHORT));
        for kind in [ND_NEIGHBOR_SOLICIT, ND_NEIGHBOR_ADVERT] {
            assert_eq!(go(kind, 255, 24), (PASS, 24, 7));
            assert_eq!(go(kind, 255, 23).0, dropped(PFRES_SHORT));
        }
        for kind in ND_ROUTER_SOLICIT..=ND_REDIRECT {
            // Neighbor discovery does not cross a router.
            assert_eq!(go(kind, 254, 24).0, dropped(PFRES_NORM));
            assert_eq!(go(kind, 255, 24).0, PASS);
        }
        assert_eq!(go(ND_REDIRECT, 255, 8), (PASS, 8, 0));
    }

    /// Any bytes: no panic, and a packet that passes has the header that was read inside it.
    #[test]
    fn any_packet_is_described_within_its_length() {
        let _s = pd_setup();
        let mut r = Rng(0x5e7_d0_5c);
        let mut passed = 0;
        for _ in 0..20_000 {
            let n = r.below(120) + 1;
            let mut b = r.bytes(n);
            let six = r.below(2) == 0;
            // A right version and length often, and a protocol the walk knows.
            b[0] = if six { 0x60 } else { 0x45 + r.below(3) as u8 };
            let known = [0, 1, 2, 6, 17, 43, 44, 51, 58, 60];
            let at = if six { 6 } else { 9 };
            if n > 41 {
                b[at] = known[r.below(known.len())];
                let len = if six { n - 40 } else { n } as u16;
                b[at - if six { 2 } else { 7 }..][..2].copy_from_slice(&len.to_be_bytes());
                if r.below(2) == 0 {
                    b[if six { 40 } else { 20 }] = known[r.below(known.len())];
                    b[if six { 41 } else { 21 }] = r.below(4) as u8;
                }
                if !six && r.below(2) == 0 {
                    b[6..8].fill(0);
                }
            }
            let (v, why, pd) = describe(&b);
            assert_eq!(v == PF_PASS, why == 77);
            if v == PF_PASS {
                passed += 1;
                assert!(pd.tot_len <= n as u64);
                // An authentication header may say that it ends past the packet: what follows
                // it is then unread, and pf has no header (`pf.c:7745-7751`).
                assert!(pd.hdrlen == 0 || u64::from(pd.off + pd.hdrlen) <= pd.tot_len);
            }
        }
        assert!(passed > 1000, "{passed}");
    }
}
/* </TESTS> */

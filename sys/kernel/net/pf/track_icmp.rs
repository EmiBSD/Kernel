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
//! An ICMP or ICMPv6 message against the state it belongs to (`pf.c`, N8.5g2): a query or its
//! answer against the state of its own type and id (`pf_icmp_state_lookup`), an error against
//! the state of the packet that it quotes, either translated as its state says
//! (`pf_test_state_icmp`).
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A message whose cluster another mbuf shares is written in a copy of its own, and dropped,
//!   counted as `memory`, when there is no mbuf for the copy; the C writes in the shared
//!   cluster, under the other holder.
//! - Fixed, though seen from outside (decision 68; docs/OPENBSD_BUGS.md): a query, an answer
//!   or an error is routed again when the address it goes to changes. The C compares the first
//!   two's with itself, once it is rewritten (880), and of an error the address it comes from
//!   (881). The id of a quoted ICMPv6 reply is compared with its own side's port, where the C
//!   takes the echo's type (853). The id of an echo or its reply is translated, and no other
//!   type's second word, which loses its first half in the C (883). A quoted UDP checksum is
//!   taken away in an error that changes family too (885). An error about a packet of an
//!   `af-to` state of another protocol than TCP, UDP or ICMP goes on in the other family too,
//!   when it quotes eight bytes of it, as those must; the C keeps it in its own, with the
//!   other's addresses in it (884). A neighbor advertisement is of the state of the
//!   solicitation it answers, or of none; the C reads what follows its first eight bytes, the
//!   sender's to choose, as a quoted packet, and passes it by that one's state (882).
//! - Fixed too, and seen from outside (docs/OPENBSD_BUGS.md, 886): a message, or the packet it
//!   quotes, keeps an address that its state does not translate, which its key may not have:
//!   the host that answers a query to all the nodes, the group that a solicitation is sent to.
//!   The C gives it the key's.
//!
//! ## Redesign
//! - `pf_test_state_icmp` gives back its verdict and the state, a counted handle
//!   ([`pf_find_state`]'s), where the C fills a `struct pf_state **`: `PF_DROP` with a state is
//!   a packet that its state refuses, `PF_DROP` without one a packet for the rules to judge.
//!   `pf_icmp_state_lookup`'s -1 is `Ok`, and its `PF_DROP` an `Err` with the state, if any.
//! - The quoted packet has a descriptor of its own that never owns the packet: the functions
//!   that read it take the outer packet's mbuf beside it. Its IP header and the eight bytes of
//!   its protocol header, all that an error must quote, are copies in that descriptor, and
//!   where its ports or its id are is said there ([`PfPdesc::sport`], [`PfPdesc::dport`]).
//! - The C's five paragraphs, one per quoted protocol, each with its two translations, are one
//!   lookup ([`find_quoted`]) and two translations ([`translate_quoted`],
//!   [`quoted_to_other_family`]) over those locations; TCP alone has a test more
//!   ([`tcp_is_in_window`]).
//! - The outer ICMP header is written back once, after the quoted headers; the C writes its
//!   first eight bytes before them too.

use core::fmt;
use core::mem::offset_of;

use hal::mem::pool::PoolArc;
use sysdefs::base::endian::{htonl, htons, ntohl, ntohs};
use sysdefs::base::syslog::{LOG_DEBUG, LOG_NOTICE};
use sysdefs::base::types::SaFamily;
use sysdefs::net::mbuf::M_DONTWAIT;
use sysdefs::net::pfvar::{
    PF_AFRT, PF_DROP, PF_IN, PF_OUT, PF_PASS, PF_SK_STACK, PF_SK_WIRE, PF_WSCALE_MASK,
    PFRES_BADSTATE, PFRES_FRAG, PFRES_MEMORY, PFRES_NORM, PFSTATE_SLOPPY, PFTM_ICMP_ERROR_REPLY,
};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{ICMP6_ECHO_REQUEST, Icmp6Hdr, ND_NEIGHBOR_SOLICIT};
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
use sysdefs::netinet::ip::{IP_OFFMASK, Ip};
use sysdefs::netinet::ip_icmp::{ICMP_ECHO, ICMP_MINLEN, Icmp};
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet::tcp::Tcphdr;
use sysdefs::netinet::udp::Udphdr;

use crate::assert::kpanic;
use crate::net::if_::unhandled_af;
use crate::net::mbuf::{Mbuf, m_copyback};
use crate::net::pf::cksum::{pf_patch_16, pf_patch_16_at, pf_patch_32_at};
use crate::net::pf::hdr::{pf_walk_header, pf_walk_header6, pull};
use crate::net::pf::link::PfInp;
use crate::net::pf::pd::{
    HDR_ICMP_ID, PfInnerIp, PfLoc, PfPdesc, PfPdescHdr, pf_aneq, pf_pkt_hash, reason_set,
};
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar::pf_addrcpy;
use crate::net::pf::pfvar_priv::{PfState, PfStateKey, PfStateKeyRef, PfStateRef, StRead};
use crate::net::pf::state::{
    PfHost, PfStateKeyCmp, pf_print_state, pf_state_key_addr_setup, pf_update_state_timeout,
};
use crate::net::pf::track::{far_key, forward, pf_find_state, refuse, write_back};
use crate::net::pf::translate::{
    PfIcmpMapping, pf_change_icmp_af, pf_icmp_mapping, pf_translate_a, pf_translate_icmp,
    pf_translate_icmp_af,
};
use crate::netinet::tcp_seq::seq_geq;
use crate::time::tc::getuptime;

/// The bytes of a quoted protocol header that an error must hold: a TCP header up to its
/// sequence number, and the whole of the other three.
const QUOTED: usize = 8;

/// `icmp_type` and `icmp_code`, `icmp6_type` and `icmp6_code`.
const TYPE: PfLoc = PfLoc::Hdr(offset_of!(Icmp, icmp_type) as u8);
const CODE: PfLoc = PfLoc::Hdr(offset_of!(Icmp, icmp_code) as u8);
/// `th_sport` and `uh_sport`, `th_dport` and `uh_dport`.
const SPORT: PfLoc = PfLoc::Hdr(offset_of!(Tcphdr, th_sport) as u8);
const DPORT: PfLoc = PfLoc::Hdr(offset_of!(Tcphdr, th_dport) as u8);
/// `th_seq`.
const SEQ: PfLoc = PfLoc::Hdr(offset_of!(Tcphdr, th_seq) as u8);
/// `uh_sum`.
const UH_SUM: PfLoc = PfLoc::Hdr(offset_of!(Udphdr, uh_sum) as u8);
/// `icmp_id` and `icmp6_id`.
const ID: PfLoc = PfLoc::Hdr(HDR_ICMP_ID);

const _: () = {
    assert!(QUOTED == ICMP_MINLEN && QUOTED == size_of::<Icmp6Hdr>());
    assert!(QUOTED == size_of::<Udphdr>() && QUOTED == offset_of!(Tcphdr, th_ack));
    assert!(offset_of!(Icmp, icmp_type) == offset_of!(Icmp6Hdr, icmp6_type));
    assert!(offset_of!(Icmp, icmp_code) == offset_of!(Icmp6Hdr, icmp6_code));
    assert!(offset_of!(Tcphdr, th_sport) == offset_of!(Udphdr, uh_sport));
    assert!(offset_of!(Tcphdr, th_dport) == offset_of!(Udphdr, uh_dport));
};

/// The addresses of a packet, as pf's debug lines print them.
struct Hosts<'a>(&'a PfPdesc<'a>);

impl fmt::Display for Hosts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(pd) = self;
        let (src, dst) = (pd.ld_addr(pd.src), pd.ld_addr(pd.dst));
        write!(
            f,
            "{} -> {}",
            PfHost(&src, 0, pd.af),
            PfHost(&dst, 0, pd.af)
        )
    }
}

/// The side of the state's keys whose port is the message's id (`iidx`): the source's of a
/// query, the destination's of its answer. The other side's is the query's type.
fn id_side(pd: &PfPdesc<'_>, of: PfIcmpMapping) -> usize {
    usize::from(if of.icmp_dir == PF_IN {
        pd.sidx
    } else {
        pd.didx
    })
}

/// Whether `of` is an echo's or its reply's in the family `af`: the messages whose id pf
/// translates.
fn is_echo(af: SaFamily, of: PfIcmpMapping) -> bool {
    let echo = if af == AF_INET {
        ICMP_ECHO
    } else {
        ICMP6_ECHO_REQUEST
    };
    of.virtual_type == htons(u16::from(echo))
}

/// Whether `of` is a neighbor advertisement's: `pf_icmp_mapping` has it among the errors, so
/// that one nobody asked for makes no state, but it quotes nothing and answers a solicitation.
fn is_advert(of: PfIcmpMapping) -> bool {
    of.other_state && of.virtual_type == htons(u16::from(ND_NEIGHBOR_SOLICIT))
}

/// `pf_icmp_state_lookup`: the state that the ICMP message `pd`, of the type, id and way `of`,
/// belongs to, in the packet `m` or (`inner`) quoted in it; with `multi`, as the answer to a
/// message sent to the link's all-nodes address. `Err` without one, and `Err` with the state
/// when the message goes the wrong way for it: a query goes as the state's first packet did,
/// an answer against it, and a quoted one was on its way back. A sloppy state does not ask.
fn pf_icmp_state_lookup<I: PfInp>(
    rd: &StRead,
    m: &Mbuf,
    pd: &PfPdesc<'_>,
    of: PfIcmpMapping,
    multi: bool,
    inner: bool,
) -> Result<PfStateRef, Option<PfStateRef>> {
    let (sidx, didx) = (usize::from(pd.sidx), usize::from(pd.didx));
    let mut port = [of.virtual_type; 2];
    port[id_side(pd, of)] = of.virtual_id;
    let (src, dst) = (pd.ld_addr(pd.src), pd.ld_addr(pd.dst));
    let addr = pf_state_key_addr_setup(pd, sidx, &src, didx, &dst, pd.af, multi).ok_or(None)?;
    let key = PfStateKeyCmp {
        addr,
        port,
        rdomain: pd.rdomain,
        hash: pf_pkt_hash(pd.af, pd.proto, &addr[0], &addr[1], 0, 0),
        af: pd.af,
        proto: pd.proto,
    };
    let st = pf_find_state::<I>(rd, m, pd, &key).ok_or(None)?;
    if st.state_flags() & PFSTATE_SLOPPY != 0 {
        return Ok(st);
    }

    // Is this ICMP message flowing in the right direction?
    let af = |i: usize| st.key[i].get().map(|k| k.af);
    let direction = if af(PF_SK_WIRE) == af(PF_SK_STACK) {
        st.conf.direction
    } else if af(PF_SK_WIRE) == Some(pd.af) {
        PF_IN
    } else {
        PF_OUT
    };
    let way = if (direction == pd.dir) == inner {
        PF_OUT
    } else {
        PF_IN
    };
    if way != of.icmp_dir {
        dpfprintf(
            LOG_NOTICE,
            format_args!(
                "icmp type {} in wrong direction ({}): {}",
                ntohs(of.virtual_type),
                of.icmp_dir,
                pf_print_state(&st),
            ),
        );
        return Err(Some(st));
    }
    Ok(st)
}

/// [`pf_icmp_state_lookup`], and for an ICMPv6 answer that finds none by its own source, as
/// the answer to a multicast query. A state that refused the first stays the answer's own.
fn find_icmp<I: PfInp>(
    rd: &StRead,
    m: &Mbuf,
    pd: &PfPdesc<'_>,
    of: PfIcmpMapping,
    inner: bool,
) -> Result<PfStateRef, Option<PfStateRef>> {
    match pf_icmp_state_lookup::<I>(rd, m, pd, of, false, inner) {
        Err(first) if pd.af == AF_INET6 && of.icmp_dir == PF_OUT => {
            pf_icmp_state_lookup::<I>(rd, m, pd, of, true, inner).map_err(|st| st.or(first))
        }
        r => r,
    }
}

/// The two keys of `st`; none for a state with one key for its two sides, whose packets are not
/// translated.
fn two_keys(st: &PfState) -> Option<[&PfStateKeyRef; 2]> {
    let (wire, stack) = (st.key[PF_SK_WIRE].get()?, st.key[PF_SK_STACK].get()?);
    (!PoolArc::ptr_eq(wire, stack)).then_some([wire, stack])
}

/// Whether a state with the keys `keys`, of one family, translates the address at `side`: they
/// have it otherwise. A packet's own is not asked, since a key does not always have that one:
/// it holds a solicitation's target for the group the solicitation is sent to, and all the
/// nodes' address for whoever answers a query to them (docs/OPENBSD_BUGS.md, 886).
fn moves(keys: [&PfStateKeyRef; 2], side: usize) -> bool {
    pf_aneq(&keys[0].addr[side], &keys[1].addr[side], keys[0].af)
}

/// The protocol of family `af`'s ICMP.
fn icmp_of(af: SaFamily) -> u8 {
    if af == AF_INET {
        IPPROTO_ICMP as u8
    } else {
        IPPROTO_ICMPV6 as u8
    }
}

/// The packet goes on in the routing domain of the key `nk`.
fn set_rtable(pd: &PfPdesc<'_>, nk: &PfStateKey) {
    if let Some(m) = &pd.m {
        m.m_pkthdr().ph_rtableid.set(u32::from(nk.rdomain));
    }
}

/// The query or answer `pd`, of the type, id and way `of`, keeps its state `st` alive and is
/// translated as it says. The verdict; none when there was no mbuf to write it in.
fn query(pd: &mut PfPdesc<'_>, st: &PfState, of: PfIcmpMapping) -> Option<u8> {
    st.expire.set(getuptime() as i32);
    pf_update_state_timeout(st, PFTM_ICMP_ERROR_REPLY as u8);

    // translate source/destination address, if necessary
    let (Some(keys), Some((nk, sidx, didx))) = (two_keys(st), far_key(pd, st)) else {
        return Some(PF_PASS);
    };
    let (mut iidx, echo) = (id_side(pd, of), is_echo(pd.af, of));
    let afto = pd.af != nk.af;
    let mut destchg = pd.rdomain != nk.rdomain;
    if afto {
        iidx = 1 - iidx;
        pf_addrcpy(&mut pd.nsaddr, &nk.addr[sidx], nk.af);
        pf_addrcpy(&mut pd.ndaddr, &nk.addr[didx], nk.af);
        pd.naf = nk.af;
    } else {
        destchg |= moves(keys, didx);
        pd.make_writable().ok()?;
        let (src, dst) = (pd.src, pd.dst);
        if moves(keys, sidx) {
            pf_translate_a(pd, src, &nk.addr[sidx]);
        }
        if moves(keys, didx) {
            pf_translate_a(pd, dst, &nk.addr[didx]);
        }
    }
    if destchg {
        pd.destchg = 1;
    }
    set_rtable(pd, nk);

    if afto {
        if !pf_translate_icmp_af(pd, nk.af, None) {
            return Some(PF_DROP);
        }
        pd.proto = icmp_of(nk.af);
    }
    // As `pf_translate` does for the state's first packet: the other types keep their second
    // word, which holds something else in most.
    if echo {
        pf_patch_16(pd, ID, nk.port[iidx]);
    }
    write_back(pd)?;
    Some(if afto { PF_AFRT } else { PF_PASS })
}

/// The descriptor of the packet that the ICMP error `pd` quotes, its IP header walked, and
/// that header's offset in `pd`'s packet. None, with the reason, for a quotation that is short,
/// malformed or a fragment without its protocol header, or that was not sent by the host the
/// error goes to.
fn quoted_ip<'a>(pd: &PfPdesc<'a>, reason: &mut u16) -> Option<(PfPdesc<'a>, u32)> {
    let m = pd.m.as_deref()?;
    let ipoff2 = pd.off + QUOTED as u32;
    // The quoted packet went the other way.
    let mut pd2 = PfPdesc {
        af: pd.af,
        dir: pd.dir,
        kif: pd.kif,
        rdomain: pd.rdomain,
        sidx: u8::from(pd.dir == PF_IN),
        didx: u8::from(pd.dir != PF_IN),
        off: ipoff2,
        ..PfPdesc::default()
    };
    let loc = |o: usize| PfLoc::Inner(o as u8);
    match pd.af {
        AF_INET => {
            let what = "ICMP error message too short (ip)";
            let h2: Ip = pull(m, ipoff2, reason, pd.af, what)?;
            // ICMP error messages don't refer to non-first fragments
            if h2.ip_off & htons(IP_OFFMASK) != 0 {
                reason_set(Some(reason), PFRES_FRAG);
                return None;
            }
            pf_walk_header(m, &mut pd2, &h2, reason)?;
            pd2.tot_len = ntohs(h2.ip_len).into();
            pd2.ttl = h2.ip_ttl;
            pd2.src = loc(offset_of!(Ip, ip_src));
            pd2.dst = loc(offset_of!(Ip, ip_dst));
            pd2.inner = PfInnerIp::Ip(h2);
        }
        AF_INET6 => {
            let what = "ICMP error message too short (ip6)";
            let h2: Ip6Hdr = pull(m, ipoff2, reason, pd.af, what)?;
            pf_walk_header6(m, &mut pd2, &h2, reason)?;
            pd2.tot_len = u64::from(ntohs(h2.ip6_plen)) + size_of::<Ip6Hdr>() as u64;
            pd2.ttl = h2.ip6_hlim;
            pd2.src = loc(offset_of!(Ip6Hdr, ip6_src));
            pd2.dst = loc(offset_of!(Ip6Hdr, ip6_dst));
            pd2.inner = PfInnerIp::Ip6(h2);
        }
        af => unhandled_af(i32::from(af)),
    }

    if pf_aneq(&pd.ld_addr(pd.dst), &pd2.ld_addr(pd2.src), pd.af) {
        dpfprintf(
            LOG_NOTICE,
            format_args!(
                "BAD ICMP {}:{} outer dst: {} inner src: {}",
                pd.ld8(TYPE),
                pd.ld8(CODE),
                Hosts(pd),
                Hosts(&pd2),
            ),
        );
        reason_set(Some(reason), PFRES_BADSTATE);
        return None;
    }
    Some((pd2, ipoff2))
}

/// The state of the packet that `pd2` describes, quoted in `m`, and the side of its keys whose
/// port is `pd2.sport`: the quoted protocol header is copied into `pd2`, with the locations of
/// what may be translated in it (the ports, or an echo's id). `Err` as
/// [`pf_icmp_state_lookup`]'s.
fn find_quoted<I: PfInp>(
    rd: &StRead,
    m: &Mbuf,
    pd2: &mut PfPdesc<'_>,
    reason: &mut u16,
) -> Result<(PfStateRef, usize), Option<PfStateRef>> {
    let sidx = usize::from(pd2.sidx);
    let proto = i32::from(pd2.proto);
    let icmp = matches!(proto, IPPROTO_ICMP | IPPROTO_ICMPV6);
    if icmp && pd2.proto != icmp_of(pd2.af) {
        reason_set(Some(reason), PFRES_NORM);
        return Err(None);
    }
    let known = match proto {
        IPPROTO_TCP => Some((
            PfPdescHdr::Tcp(Tcphdr::default()),
            "ICMP error message too short (tcp)",
        )),
        IPPROTO_UDP => Some((
            PfPdescHdr::Udp(Udphdr::default()),
            "ICMP error message too short (udp)",
        )),
        IPPROTO_ICMP => Some((
            PfPdescHdr::Icmp(Icmp::default()),
            "ICMP error message too short (icmp)",
        )),
        IPPROTO_ICMPV6 => Some((
            PfPdescHdr::Icmp6(Icmp6Hdr::default()),
            "ICMP error message too short (icmp6)",
        )),
        _ => None,
    };
    if let Some((hdr, what)) = known {
        pd2.hdr = hdr;
        // Only the first 8 bytes of a TCP header can be expected: nothing after `th_seq` is
        // read, and an ack skew test is not possible.
        let b: [u8; QUOTED] = pull(m, pd2.off, reason, pd2.af, what).ok_or(None)?;
        pd2.hdr.bytes_mut()[..QUOTED].copy_from_slice(&b);
        pd2.hdrlen = QUOTED as u32;
    }

    if icmp {
        let of = pf_icmp_mapping(pd2, pd2.ld8(TYPE));
        if is_echo(pd2.af, of) {
            pd2.sport = ID;
        }
        let st = find_icmp::<I>(rd, m, pd2, of, true)?;
        return Ok((st, id_side(pd2, of)));
    }

    let mut ports = [0; 2];
    if pd2.hdrlen != 0 {
        (pd2.sport, pd2.dport) = (SPORT, DPORT);
        ports = [pd2.ld16(SPORT), pd2.ld16(DPORT)];
    }
    let (src, dst) = (pd2.ld_addr(pd2.src), pd2.ld_addr(pd2.dst));
    let mut key = PfStateKeyCmp {
        rdomain: pd2.rdomain,
        hash: pf_pkt_hash(pd2.af, pd2.proto, &src, &dst, ports[0], ports[1]),
        af: pd2.af,
        proto: pd2.proto,
        ..PfStateKeyCmp::default()
    };
    let didx = usize::from(pd2.didx);
    (key.addr[sidx], key.addr[didx]) = (src, dst);
    (key.port[sidx], key.port[didx]) = (ports[0], ports[1]);
    let st = pf_find_state::<I>(rd, m, pd2, &key).ok_or(None)?;
    Ok((st, sidx))
}

/// Whether the sequence number of the TCP segment `pd2` that the error `pd` quotes is in the
/// window of its sender, as the connection `st` has it; always for a sloppy one. The number is
/// moved back by its sender's modulation.
fn tcp_is_in_window(pd: &mut PfPdesc<'_>, pd2: &mut PfPdesc<'_>, st: &PfState) -> bool {
    // An error that goes the state's way quotes a segment that went against it.
    let (src, dst) = if forward(st, pd) {
        (&st.dst, &st.src)
    } else {
        (&st.src, &st.dst)
    };
    let dws = if src.wscale.get() != 0 && dst.wscale.get() != 0 {
        dst.wscale.get() & PF_WSCALE_MASK
    } else {
        0
    };

    // Demodulate sequence number
    let was = pd2.ld32(SEQ);
    let seq = ntohl(was).wrapping_sub(src.seqdiff.get());
    if src.seqdiff.get() != 0 {
        pf_patch_32_at(pd, &mut was.to_ne_bytes(), htonl(seq));
        pd2.st32(SEQ, htonl(seq));
    }

    let win = u32::from(dst.max_win.get()) << dws;
    let fits = st.state_flags() & PFSTATE_SLOPPY != 0
        || (seq_geq(src.seqhi.get(), seq) && seq_geq(seq, src.seqlo.get().wrapping_sub(win)));
    let (level, what) = if fits {
        (LOG_DEBUG, "OK")
    } else {
        (LOG_NOTICE, "BAD")
    };
    dpfprintf(
        level,
        format_args!(
            "{what} ICMP {}:{} {} state: {} seq={seq}",
            pd.ld8(TYPE),
            pd.ld8(CODE),
            Hosts(pd),
            pf_print_state(st),
        ),
    );
    fits
}

/// The two bytes at `l` of the quoted packet `pd2` become `v`, and the checksum of the error
/// `pd` follows.
fn patch_quoted(pd: &mut PfPdesc<'_>, pd2: &mut PfPdesc<'_>, l: PfLoc, v: u16) {
    if l != PfLoc::None && pf_patch_16_at(pd, &mut pd2.ld16(l).to_ne_bytes(), v) != 0 {
        pd2.st16(l, v);
    }
}

/// The checksum of a quoted UDP header taken away: none instead of a wrong one, since a quoted
/// checksum is not computed again. UDP over IPv6 must have one (RFC 2460, page 27), but nobody
/// is expected to look at it here.
fn clear_quoted_sum(pd: &mut PfPdesc<'_>, pd2: &mut PfPdesc<'_>) {
    if i32::from(pd2.proto) == IPPROTO_UDP {
        patch_quoted(pd, pd2, UH_SUM, 0);
    }
}

/// The quoted protocol header written back into the packet; none without an mbuf for it.
fn write_quoted_hdr(pd: &mut PfPdesc<'_>, pd2: &PfPdesc<'_>) -> Option<()> {
    let hdr = pd2.hdr.bytes().get(..pd2.hdrlen as usize)?;
    if hdr.is_empty() {
        return Some(());
    }
    m_copyback(pd.m.as_mut()?, pd2.off as i32, hdr, M_DONTWAIT).ok()
}

/// The quoted packet's headers and then the error's own written back into the packet.
fn write_error(pd: &mut PfPdesc<'_>, pd2: &PfPdesc<'_>, ipoff2: u32) -> Option<()> {
    let h2 = pd2.inner.bytes();
    m_copyback(pd.m.as_mut()?, ipoff2 as i32, h2, M_DONTWAIT).ok()?;
    write_quoted_hdr(pd, pd2)?;
    write_back(pd)
}

/// The error `pd` and the packet `pd2` that it quotes at `ipoff2` translated as the state `st`
/// says. `pd2.sport` is the port of the keys' side `port`; `moved`: the quoted header has
/// changed already. The verdict, with the `reason` when the quotation is too short to change
/// family; none when there was no mbuf to write them in.
fn translate_quoted(
    pd: &mut PfPdesc<'_>,
    pd2: &mut PfPdesc<'_>,
    ipoff2: u32,
    st: &PfState,
    port: usize,
    moved: bool,
    reason: &mut u16,
) -> Option<u8> {
    let (Some(keys), Some((nk, ..))) = (two_keys(st), far_key(pd, st)) else {
        if moved {
            write_error(pd, pd2, ipoff2)?;
        }
        return Some(PF_PASS);
    };
    if pd.af != nk.af {
        // A protocol without ports or ids has had nothing read past the IP header, which is
        // about to be taken off: the packet must hold as much of it as of the others.
        if pd2.hdrlen == 0 {
            let what = "ICMP error message too short";
            let m = pd.m.as_deref()?;
            if pull::<[u8; QUOTED]>(m, pd2.off, reason, pd2.af, what).is_none() {
                return Some(PF_DROP);
            }
        }
        return quoted_to_other_family(pd, pd2, ipoff2, nk, port);
    }

    pd.make_writable().ok()?;
    let (sidx, didx) = (usize::from(pd2.sidx), usize::from(pd2.didx));
    // The port at `l` is not the one of `side`.
    let differs =
        |pd2: &PfPdesc<'_>, l: PfLoc, side: usize| l != PfLoc::None && pd2.ld16(l) != nk.port[side];

    let (src, sport) = (pd2.src, pd2.sport);
    // The error goes to the host that sent the quoted packet, and so where that one's address
    // goes.
    let changed = moves(keys, sidx);
    if changed || pd2.rdomain != nk.rdomain {
        pd.destchg = 1;
    }
    set_rtable(pd, nk);
    if changed || differs(pd2, sport, port) {
        let (dst, own) = (pd.dst, pd2.ld_addr(src));
        let to = if changed { &nk.addr[sidx] } else { &own };
        pf_translate_icmp(pd, pd2, src, sport, dst, to, nk.port[port]);
    }

    let (dst, dport) = (pd2.dst, pd2.dport);
    if pf_aneq(&pd2.ld_addr(dst), &nk.addr[didx], pd2.af) || differs(pd2, dport, didx) {
        let src = pd.src;
        pf_translate_icmp(pd, pd2, dst, dport, src, &nk.addr[didx], nk.port[didx]);
    }

    clear_quoted_sum(pd, pd2);
    write_error(pd, pd2, ipoff2)?;
    Some(PF_PASS)
}

/// [`translate_quoted`] to the key `nk` of the other family: the error's ICMP header and the
/// quoted packet are of that family then, and the outer network header is for
/// `pf_translate_af`, as the descriptor says.
fn quoted_to_other_family(
    pd: &mut PfPdesc<'_>,
    pd2: &mut PfPdesc<'_>,
    ipoff2: u32,
    nk: &PfStateKey,
    port: usize,
) -> Option<u8> {
    let (af, naf) = (pd.af, nk.af);
    let (sidx, didx) = (usize::from(pd2.sidx), usize::from(pd2.didx));
    if !pf_translate_icmp_af(pd, naf, None) {
        return Some(PF_DROP);
    }
    write_back(pd)?;
    // The two hosts are on each other's side in the other key.
    let (src, dst) = (&nk.addr[didx], &nk.addr[sidx]);
    if pf_change_icmp_af(pd, pd2, ipoff2, src, dst, af, naf).is_err() {
        return Some(PF_DROP);
    }
    pd.proto = icmp_of(naf);
    // A quoted message that the other family does not have: refused before the descriptor says
    // that the error changes family, for pflog(4) shows what it says.
    let icmp = matches!(i32::from(pd2.proto), IPPROTO_ICMP | IPPROTO_ICMPV6);
    if icmp && !pf_translate_icmp_af(pd, naf, Some(pd2)) {
        return Some(PF_DROP);
    }
    set_rtable(pd, nk);
    pd.destchg = 1;
    pf_addrcpy(&mut pd.nsaddr, &nk.addr[sidx], naf);
    pf_addrcpy(&mut pd.ndaddr, &nk.addr[didx], naf);
    if naf == AF_INET6 {
        // The IPv4 address of the router that sent the error goes in the last 32 bits of the
        // IPv6 one: traceroute(8) tells its hops apart by it.
        let hop = pd.ld_addr(pd.src).addr32(0);
        pd.nsaddr.set_addr32(3, hop);
    }
    pd.naf = naf;

    let (sport, dport) = (pd2.sport, pd2.dport);
    patch_quoted(pd, pd2, sport, nk.port[1 - port]);
    patch_quoted(pd, pd2, dport, nk.port[sidx]);
    clear_quoted_sum(pd, pd2);
    write_quoted_hdr(pd, pd2)?;
    Some(PF_AFRT)
}

/// `pf_test_state_icmp`: the ICMP or ICMPv6 message `pd` against its state, a query's or that
/// of the packet it quotes, under the state lock held shared (`rd`): the verdict and the state
/// found. `PF_PASS` for a message of it, translated as it says, and `PF_AFRT` for one that goes
/// on in the other family. `PF_DROP` with a state is its refusal of the message; without one
/// the rules are to judge it.
pub(crate) fn pf_test_state_icmp<I: PfInp>(
    rd: &StRead,
    pd: &mut PfPdesc<'_>,
    reason: &mut u16,
) -> (u8, Option<PfStateRef>) {
    if !matches!(i32::from(pd.proto), IPPROTO_ICMP | IPPROTO_ICMPV6) {
        kpanic(format_args!("unhandled proto {}", pd.proto));
    }
    let of = pf_icmp_mapping(pd, pd.ld8(TYPE));
    let (v, st) = if of.other_state && !is_advert(of) {
        // An error: the quoted headers tell its state.
        let Some((mut pd2, ipoff2)) = quoted_ip(pd, reason) else {
            return (PF_DROP, None);
        };
        let Some(m) = pd.m.as_deref() else {
            return (PF_DROP, None);
        };
        let (st, port) = match find_quoted::<I>(rd, m, &mut pd2, reason) {
            Ok(found) => found,
            Err(st) => return (PF_DROP, st),
        };
        let mut moved = false;
        if i32::from(pd2.proto) == IPPROTO_TCP {
            let seq = pd2.ld32(SEQ);
            if !tcp_is_in_window(pd, &mut pd2, &st) {
                return (refuse(reason, PFRES_BADSTATE, PF_DROP), Some(st));
            }
            moved = pd2.ld32(SEQ) != seq;
        }
        let v = translate_quoted(pd, &mut pd2, ipoff2, &st, port, moved, reason);
        (v, st)
    } else {
        // A query or an answer, not related to another packet: it has a state of its own.
        let Some(m) = pd.m.as_deref() else {
            return (PF_DROP, None);
        };
        let st = match find_icmp::<I>(rd, m, pd, of, false) {
            Ok(st) => st,
            Err(st) => return (PF_DROP, st),
        };
        (query(pd, &st, of), st)
    };
    let v = v.unwrap_or_else(|| refuse(reason, PFRES_MEMORY, PF_DROP));
    (v, Some(st))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use sysdefs::net::pfvar::{PF_WSCALE_FLAG, PFRES_SHORT, PfAddr};
    use sysdefs::netinet::icmp6::{
        ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOPORT, ICMP6_ECHO_REPLY, ND_NEIGHBOR_ADVERT,
    };
    use sysdefs::netinet::ip_icmp::{ICMP_ECHOREPLY, ICMP_UNREACH, ICMP_UNREACH_PORT};

    use super::*;
    use crate::net::mbuf::m_copym;
    use crate::net::pf::hdr::pf_setup_pdesc;
    use crate::net::pf::link::testinp::TestInp;
    use crate::net::pf::pd::testpd::{
        self, ICMP, ICMP6, Rng, TCP, UDP, cksum, contents, ip, mbuf, port, sum4,
    };
    use crate::net::pf::pfvar::PfiKifRef;
    use crate::net::pf::pfvar_priv::{
        PF_STATE_PL, PfStateConf, PfStateHandles, pf_state_read, testpf,
    };
    use crate::net::pf::purge::teststate::{end_all, insert, none};
    use crate::net::pf::state::{pf_alloc_state_key, pf_test_reset};
    use crate::net::pf::translate::pf_translate_af;
    use crate::testutil::fail_pool;
    use sysdefs::net::mbuf::M_COPYALL;

    type Addr = [u8; 16];

    const fn v4(a: [u8; 4]) -> Addr {
        [a[0], a[1], a[2], a[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    const fn v6(n: u8) -> Addr {
        [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n]
    }

    /// The hosts: a client A, that pf translates to N, its server B, and a router R.
    struct Net {
        a: Addr,
        n: Addr,
        b: Addr,
        r: Addr,
    }

    const NET4: Net = Net {
        a: v4([192, 168, 1, 5]),
        n: v4([203, 0, 113, 5]),
        b: v4([10, 0, 0, 1]),
        r: v4([172, 16, 9, 9]),
    };
    const NET6: Net = Net {
        a: v6(5),
        n: v6(0xaa),
        b: v6(1),
        r: v6(9),
    };

    fn net(af: u8) -> &'static Net {
        if af == AF_INET { &NET4 } else { &NET6 }
    }

    /// A's port or echo id, the one it is translated to, and B's port.
    const PA: u16 = 40000;
    const PN: u16 = 5000;
    const PB: u16 = 80;
    /// A protocol without ports: GRE.
    const GRE: u8 = 47;

    /// The pf tests' turn, with no state anywhere.
    fn setup() -> testpd::Setup {
        let s = testpd::setup();
        pf_test_reset();
        none();
        s
    }

    /// The ICMP of family `af`, its echo's type and its reply's.
    fn echo_types(af: u8) -> (u8, u8) {
        if af == AF_INET {
            (ICMP_ECHO, ICMP_ECHOREPLY)
        } else {
            (ICMP6_ECHO_REQUEST, ICMP6_ECHO_REPLY)
        }
    }

    fn is_icmp(proto: u8) -> bool {
        proto == ICMP || proto == ICMP6
    }

    /// The port that a key has at the server's side: its own, or an echo's type.
    fn far_port(af: u8, proto: u8) -> u16 {
        match proto {
            GRE => 0,
            p if is_icmp(p) => u16::from(echo_types(af).0),
            _ => PB,
        }
    }

    /// The key whose side 0 is `x`:`px` and side 1 `y`:`py`.
    fn key(af: u8, proto: u8, (x, px): (&Addr, u16), (y, py): (&Addr, u16)) -> PfStateKeyCmp {
        let addr = [PfAddr { addr8: *x }, PfAddr { addr8: *y }];
        let ports = [port(px), port(py)];
        PfStateKeyCmp {
            addr,
            port: ports,
            hash: pf_pkt_hash(af, proto, &addr[0], &addr[1], ports[0], ports[1]),
            af,
            proto,
            ..PfStateKeyCmp::default()
        }
    }

    /// A state of direction `dir` with the keys `wire` and `stack` (one for both when they are
    /// the same) in the tables.
    fn state(
        kif: &PfiKifRef,
        dir: u8,
        flags: u16,
        wire: &PfStateKeyCmp,
        stack: Option<&PfStateKeyCmp>,
    ) -> PfStateRef {
        let conf = PfStateConf {
            direction: dir,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: testpf::rule(),
            anchor: None,
            natrule: None,
            kif: kif.clone(),
            match_rules: OwnedList::new(),
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, flags))
            .unwrap();
        // A's numbers from 1,000 to 2,000 and B's from 5,000 to 6,000, both of window 300.
        for (p, lo) in [(&st.src, 1000), (&st.dst, 5000)] {
            (p.seqlo.set(lo), p.seqhi.set(lo + 1000), p.max_win.set(300));
        }
        let made = |k| pf_alloc_state_key(PR_NOWAIT, k).unwrap();
        let w = made(wire);
        let s = stack.map_or_else(|| w.clone(), made);
        insert(&st, w, s).unwrap();
        st
    }

    /// The state of A's connection to B that goes out through pf, translated to N: the peers of
    /// an outgoing packet are at the keys' sides 1 and 0.
    fn nat_state(kif: &PfiKifRef, af: u8, proto: u8) -> PfStateRef {
        let (h, pb) = (net(af), far_port(af, proto));
        let side = |x, p| key(af, proto, (&h.b, pb), (x, if proto == GRE { 0 } else { p }));
        state(kif, PF_OUT, 0, &side(&h.n, PN), Some(&side(&h.a, PA)))
    }

    /// The state of A's connection to B of one family that pf takes to N and B of the other.
    fn afto_state(kif: &PfiKifRef, af: u8, proto: u8) -> PfStateRef {
        let naf = if af == AF_INET { AF_INET6 } else { AF_INET };
        let (h, o) = (net(af), net(naf));
        let nproto = if is_icmp(proto) { icmp_of(naf) } else { proto };
        let p = |p| if proto == GRE { 0 } else { p };
        let wire = key(af, proto, (&h.a, p(PA)), (&h.b, far_port(af, proto)));
        let there = (&o.b, far_port(naf, nproto));
        let stack = key(naf, nproto, there, (&o.n, p(PN)));
        state(kif, PF_IN, 0, &wire, Some(&stack))
    }

    /// The first bytes of a protocol header from `sp` to `dp`; of an echo of id `sp` or, back
    /// from B, of a reply to id `dp`.
    fn head(af: u8, proto: u8, sp: u16, dp: u16, seq: u32) -> Vec<u8> {
        let mut b = Vec::new();
        if is_icmp(proto) {
            let (query, reply) = echo_types(af);
            let back = sp == PB;
            b.extend([if back { reply } else { query }, 0, 0xab, 0xcd]);
            b.extend(if back { dp } else { sp }.to_be_bytes());
            b.extend([0, 7]);
            return b;
        }
        b.extend(sp.to_be_bytes());
        b.extend(dp.to_be_bytes());
        b.extend(if proto == UDP {
            [0, 8, 0, 0]
        } else {
            seq.to_be_bytes()
        });
        b
    }

    /// What an error leaves out of the packet that it quotes, whose header counts it: with less
    /// a TCP header does not fit, and an IPv6 fragment is taken for one that ends before it.
    const REST: u8 = 40;

    /// A packet as an error quotes it: from `x` to `y`, its headers and 8 bytes.
    fn quote(af: u8, proto: u8, x: &Addr, y: &Addr, head: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        if af == AF_INET {
            b.extend([
                0x45,
                0,
                0,
                20 + head.len() as u8 + REST,
                0x77,
                0x88,
                0,
                0,
                64,
                proto,
                0x5a,
                0x5a,
            ]);
            b.extend(&x[..4]);
            b.extend(&y[..4]);
        } else {
            b.extend([0x60, 0, 0, 0, 0, head.len() as u8 + REST, proto, 64]);
            b.extend(x);
            b.extend(y);
        }
        b.extend(head);
        b
    }

    /// `q`, a packet quoted, with something between its fixed IP header and the next one: `ext`
    /// 1 is IPv4's options or an IPv6 options header, 2 an IPv4 authentication header or the
    /// header of an IPv6 packet's first fragment; 0 leaves it as it is.
    fn longer(ext: usize, mut q: Vec<u8>) -> Vec<u8> {
        let v4 = q[0] >> 4 == 4;
        let (at, len, next) = if v4 { (20, 2, 9) } else { (40, 4, 6) };
        let proto = q[next];
        let more: &[u8] = match (ext, v4) {
            (0, _) => return q,
            (1, true) => &[1, 1, 1, 0],
            (1, false) => &[proto, 0, 1, 4, 0, 0, 0, 0],
            (_, true) => &[proto, 1, 0, 0, 0, 0, 0, 9, 0, 0, 0, 1],
            (_, false) => &[proto, 0, 0, 1, 0, 0, 0, 9],
        };
        match (ext, v4) {
            (1, true) => q[0] = 0x46,
            (1, false) => q[next] = 60,
            (_, true) => q[next] = 51,
            (_, false) => q[next] = 44,
        }
        let n = u16::from_be_bytes([q[len], q[len + 1]]) + more.len() as u16;
        q[len..len + 2].copy_from_slice(&n.to_be_bytes());
        q.splice(at..at, more.iter().copied());
        q
    }

    /// `q`, a packet quoted that ends with a UDP header when `p` says so, with a checksum in it.
    fn summed(p: u8, mut q: Vec<u8>) -> Vec<u8> {
        if p == UDP {
            let at = q.len() - 2;
            q[at..].copy_from_slice(&[0xbe, 0xef]);
        }
        q
    }

    /// The error "port unreachable" from `x` to `y` about the packet `q`.
    fn error(af: u8, x: &Addr, y: &Addr, q: &[u8]) -> Vec<u8> {
        let mut b = if af == AF_INET {
            std::vec![ICMP_UNREACH, ICMP_UNREACH_PORT]
        } else {
            std::vec![ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOPORT]
        };
        b.extend([0; 6]);
        b.extend(q);
        ip(af, icmp_of(af), x, y, &b)
    }

    fn describe<'a>(kif: &'a PfiKifRef, dir: u8, b: &[u8]) -> PfPdesc<'a> {
        let af = if b[0] >> 4 == 4 { AF_INET } else { AF_INET6 };
        let (v, pd) = pf_setup_pdesc(af, dir, Some(kif), mbuf(b, true), &mut 0);
        assert_eq!(v, PF_PASS);
        pd
    }

    /// What pf makes of the packet `b`: the verdict, its reason and the state, and the packet.
    fn test<'a>(
        kif: &'a PfiKifRef,
        dir: u8,
        b: &[u8],
    ) -> ((u8, u16, Option<PfStateRef>), PfPdesc<'a>) {
        test_in(kif, dir, 0, b)
    }

    /// [`test`] of a packet in the routing domain `rd`.
    fn test_in<'a>(
        kif: &'a PfiKifRef,
        dir: u8,
        rd: u16,
        b: &[u8],
    ) -> ((u8, u16, Option<PfStateRef>), PfPdesc<'a>) {
        let mut pd = describe(kif, dir, b);
        pd.rdomain = rd;
        table(&pd).set(u32::from(rd));
        let mut why = 0;
        let (v, st) = pf_test_state_icmp::<TestInp>(&pf_state_read(), &mut pd, &mut why);
        ((v, why, st), pd)
    }

    fn bytes(pd: &PfPdesc<'_>) -> Vec<u8> {
        contents(pd.m.as_ref().unwrap())
    }

    /// The routing table that the packet goes on by.
    fn table<'a>(pd: &'a PfPdesc<'_>) -> &'a core::cell::Cell<u32> {
        &pd.m.as_ref().unwrap().m_pkthdr().ph_rtableid
    }

    /// The link's address of all its nodes, ff02::1.
    const NODES: Addr = {
        let mut a = [0; 16];
        (a[0], a[1], a[15]) = (0xff, 2, 1);
        a
    };

    /// The verdict is `v` for `why`, and it is the state `st`'s, or none's.
    #[track_caller]
    fn judged(got: &(u8, u16, Option<PfStateRef>), v: u8, why: u16, st: Option<&PfStateRef>) {
        assert_eq!((got.0, got.1), (v, why));
        assert_eq!(got.2.is_some(), st.is_some());
        if let (Some(a), Some(b)) = (&got.2, st) {
            assert!(PoolArc::ptr_eq(a, b));
        }
    }

    /// The protocols of a family that a quoted packet is translated in.
    fn protos(af: u8) -> [u8; 4] {
        [TCP, UDP, icmp_of(af), GRE]
    }

    /// An echo and its reply through nat: the whole packets are those that the other side
    /// knows, and the state gets an ICMP's timeout.
    #[test]
    fn an_echo_and_its_reply_are_translated() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let (h, p) = (net(af), icmp_of(af));
            let st = nat_state(&em0, af, p);
            let echo = |x: &Addr, id| ip(af, p, x, &h.b, &head(af, p, id, 0, 0));
            let reply = |y: &Addr, id| ip(af, p, &h.b, y, &head(af, p, PB, id, 0));
            for (dir, b, want, destchg) in [
                (PF_OUT, echo(&h.a, PA), echo(&h.n, PN), 0),
                (PF_IN, reply(&h.n, PN), reply(&h.a, PA), 1),
            ] {
                let (got, pd) = test(&em0, dir, &b);
                judged(&got, PF_PASS, 0, Some(&st));
                assert_eq!(bytes(&pd), want);
                // OPENBSD_BUGS 880: the reply goes to another host than it said.
                assert_eq!(pd.destchg, destchg);
                assert_eq!(usize::from(st.timeout()), PFTM_ICMP_ERROR_REPLY);
            }
            // Each the other way: its state refuses it.
            for (dir, b) in [(PF_OUT, reply(&h.a, PA)), (PF_IN, echo(&h.n, PN))] {
                let (got, pd) = test(&em0, dir, &b);
                judged(&got, PF_DROP, 0, None);
                assert_eq!(bytes(&pd), b);
            }
            end_all();
        }
    }

    /// OPENBSD_BUGS 880, 881: a message is routed again when the address it goes to changes, or
    /// its routing domain, and only then: an echo that comes in, its reply that goes out, and
    /// an error about each from the other side.
    #[test]
    fn what_is_translated_says_whether_to_route_again() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let (h, p) = (net(af), icmp_of(af));
            let other = &net(af).n;
            let nat = if af == AF_INET {
                v4([198, 51, 100, 7])
            } else {
                v6(0xbb)
            };
            // The echo as it comes in, from A with the id PA, and as it goes on.
            for (to, from2, id2, to2, rd) in [
                // rdr-to
                (other, &h.a, PA, &h.b, 0),
                // rdr-to and nat-to
                (other, &nat, PN, &h.b, 0),
                // to another routing domain
                (&h.b, &h.a, PA, &h.b, 1),
            ] {
                let t = far_port(af, p);
                let wire = key(af, p, (&h.a, PA), (to, t));
                let mut stack = key(af, p, (from2, id2), (to2, t));
                stack.rdomain = rd;
                let st = state(&em0, PF_IN, 0, &wire, Some(&stack));
                let (src, dst) = (*from2 != h.a, to != to2);
                let echo = |x: &Addr, y: &Addr, id| (*x, *y, head(af, p, id, 0, 0));
                let reply = |x: &Addr, y: &Addr, id| (*x, *y, head(af, p, PB, id, 0));
                let whole = |(x, y, m): &(Addr, Addr, Vec<u8>)| ip(af, p, x, y, m);
                // From a router about it, or from the address `x` that hides the router.
                let about = |x: Option<&Addr>, (a, b, m): &(Addr, Addr, Vec<u8>)| {
                    error(af, x.unwrap_or(&h.r), a, &quote(af, p, a, b, m))
                };
                let (asked, asks) = (echo(&h.a, to, PA), echo(from2, to2, id2));
                let (answers, answered) = (reply(to2, from2, id2), reply(to, &h.a, PA));
                for (dir, b, want, again) in [
                    (PF_IN, whole(&asked), whole(&asks), dst),
                    (PF_OUT, whole(&answers), whole(&answered), src),
                    (
                        PF_IN,
                        about(None, &answered),
                        about(src.then_some(from2), &answers),
                        dst,
                    ),
                    (
                        PF_OUT,
                        about(None, &asks),
                        about(dst.then_some(to), &asked),
                        src,
                    ),
                ] {
                    let (rd1, rd2) = if dir == PF_IN { (0, rd) } else { (rd, 0) };
                    let (got, pd) = test_in(&em0, dir, rd1, &b);
                    judged(&got, PF_PASS, 0, Some(&st));
                    assert_eq!(bytes(&pd), want, "{af} {dir} {src} {dst} {rd}");
                    assert_eq!(pd.destchg, u8::from(again || rd != 0));
                    assert_eq!(table(&pd).get(), u32::from(rd2));
                }
                end_all();
            }
        }
    }

    /// A query that goes against its state is refused by it, unless the state is sloppy.
    #[test]
    fn a_query_goes_its_state_s_way() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let (h, p) = (net(af), icmp_of(af));
            let t = far_port(af, p);
            let echo = ip(af, p, &h.a, &h.b, &head(af, p, PA, 0, 0));
            // The key of an echo from A that comes in, in a state that was made going out.
            let k = key(af, p, (&h.a, PA), (&h.b, t));
            for (dir, flags, v) in [
                (PF_IN, 0, PF_PASS),
                (PF_OUT, 0, PF_DROP),
                (PF_OUT, PFSTATE_SLOPPY, PF_PASS),
            ] {
                let st = state(&em0, dir, flags, &k, None);
                let (got, pd) = test(&em0, PF_IN, &echo);
                judged(&got, v, 0, Some(&st));
                assert_eq!(bytes(&pd), echo);
                end_all();
            }
        }
    }

    /// The answer to a query sent to every node of a link comes from one of them. A state that
    /// refused it by its own source answers for it when there is no such query.
    #[test]
    fn an_answer_to_a_multicast_query_finds_its_state() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let (h, t) = (&NET6, u16::from(ICMP6_ECHO_REQUEST));
        let reply = ip(
            AF_INET6,
            ICMP6,
            &h.b,
            &h.a,
            &head(AF_INET6, ICMP6, PB, PA, 0),
        );
        let me = (&h.a, PA);

        judged(&test(&em0, PF_IN, &reply).0, PF_DROP, 0, None);
        let own = key(AF_INET6, ICMP6, (&h.b, t), me);
        let wrong = state(&em0, PF_IN, 0, &own, None);
        judged(&test(&em0, PF_IN, &reply).0, PF_DROP, 0, Some(&wrong));
        let st = state(
            &em0,
            PF_OUT,
            0,
            &key(AF_INET6, ICMP6, (&NODES, t), me),
            None,
        );
        judged(&test(&em0, PF_IN, &reply).0, PF_PASS, 0, Some(&st));
        // The answer quoted in A's error about it.
        let q = quote(
            AF_INET6,
            ICMP6,
            &h.b,
            &h.a,
            &head(AF_INET6, ICMP6, PB, PA, 0),
        );
        let b = error(AF_INET6, &h.a, &h.b, &q);
        judged(&test(&em0, PF_OUT, &b).0, PF_PASS, 0, Some(&st));
        end_all();
    }

    /// An error about a translated connection, from each side and of each protocol: the whole
    /// packet, its quotation included, is the one that the host it goes to knows, whatever the
    /// quoted packet has before its protocol's header.
    #[test]
    fn an_error_is_translated_with_the_packet_it_quotes() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for (af, ext) in [AF_INET, AF_INET6]
            .map(|af| [0, 1, 2].map(|n| (af, n)))
            .concat()
        {
            let h = net(af);
            for p in protos(af) {
                let st = nat_state(&em0, af, p);
                let was = st.timeout();
                let first = |x: &Addr, sp| quote(af, p, x, &h.b, &head(af, p, sp, PB, 1500));
                let back = |y: &Addr, dp| quote(af, p, &h.b, y, &head(af, p, PB, dp, 5500));
                let err = |x: &Addr, y: &Addr, q| error(af, x, y, &longer(ext, q));
                // GRE has no port to change.
                let (pa, pn) = if p == GRE { (PN, PA) } else { (PA, PN) };
                for (dir, b, want, destchg) in [
                    // A router's, about what A sent. A quoted UDP checksum is not computed
                    // again, but taken away.
                    (
                        PF_IN,
                        err(&h.r, &h.n, summed(p, first(&h.n, PN))),
                        err(&h.r, &h.a, first(&h.a, pa)),
                        1,
                    ),
                    // A's own, about what B sent. OPENBSD_BUGS 881: this one goes where it
                    // said, from another address.
                    (
                        PF_OUT,
                        err(&h.a, &h.b, summed(p, back(&h.a, PA))),
                        err(&h.n, &h.b, back(&h.n, pn)),
                        0,
                    ),
                ] {
                    let (got, pd) = test(&em0, dir, &b);
                    judged(&got, PF_PASS, 0, Some(&st));
                    assert_eq!(bytes(&pd), want, "{af} {p} {dir} {ext}");
                    assert_eq!(pd.destchg, destchg);
                    let m = pd.m.as_ref().unwrap();
                    assert_eq!(cksum(m, af, pd.proto, pd.off as usize), 0);
                }
                // An error does not keep its state alive.
                assert_eq!(st.timeout(), was);
                end_all();
            }
        }
    }

    /// An error about a connection that is not translated passes as it is; one about none has
    /// no state.
    #[test]
    fn an_error_finds_the_state_of_the_packet_it_quotes() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let h = net(af);
            for p in protos(af) {
                let q = quote(af, p, &h.b, &h.a, &head(af, p, PB, PA, 5500));
                let b = error(af, &h.r, &h.b, &q);
                judged(&test(&em0, PF_IN, &b).0, PF_DROP, 0, None);
                let pa = if p == GRE { 0 } else { PA };
                let k = key(af, p, (&h.a, pa), (&h.b, far_port(af, p)));
                let st = state(&em0, PF_IN, 0, &k, None);
                let (got, pd) = test(&em0, PF_IN, &b);
                judged(&got, PF_PASS, 0, Some(&st));
                assert_eq!((bytes(&pd), pd.destchg), (b.clone(), 0));

                // Of another host than the one that is told.
                let b = error(af, &h.r, &h.n, &q);
                judged(&test(&em0, PF_IN, &b).0, PF_DROP, PFRES_BADSTATE, None);
                end_all();
            }
        }
    }

    /// A quoted echo or reply is held against its state's way like one of its own.
    #[test]
    fn a_quoted_query_went_its_state_s_way() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let (h, p) = (net(af), icmp_of(af));
            // The key of an echo from B to A, in a state that A's side made.
            let t = far_port(af, p);
            let k = key(af, p, (&h.a, t), (&h.b, PA));
            let b = error(
                af,
                &h.r,
                &h.b,
                &quote(af, p, &h.b, &h.a, &head(af, p, PA, 0, 0)),
            );
            for (dir, flags, v) in [
                (PF_OUT, 0, PF_PASS),
                (PF_IN, 0, PF_DROP),
                (PF_IN, PFSTATE_SLOPPY, PF_PASS),
            ] {
                let st = state(&em0, dir, flags, &k, None);
                judged(&test(&em0, PF_IN, &b).0, v, 0, Some(&st));
                end_all();
            }
        }
    }

    /// The sequence number of a quoted segment, at both ends of its sender's window, with the
    /// receiver's scale when both have one.
    #[test]
    fn a_quoted_segment_is_in_its_sender_s_window() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let scaled = PF_WSCALE_FLAG | 3;
        for af in [AF_INET, AF_INET6] {
            let h = net(af);
            let k = key(af, TCP, (&h.a, PA), (&h.b, PB));
            for (flags, wscales, [lo, hi]) in [
                (0, [0, 0], [700u32, 2000]),
                (0, [0, scaled], [700, 2000]),
                (0, [scaled, 0], [700, 2000]),
                (
                    0,
                    [PF_WSCALE_FLAG, scaled],
                    [1000u32.wrapping_sub(2400), 2000],
                ),
            ] {
                let st = state(&em0, PF_IN, flags, &k, None);
                (st.src.wscale.set(wscales[0]), st.dst.wscale.set(wscales[1]));
                let sent = |a: bool, seq: u32| {
                    // A's segments came in, so the error about one goes out.
                    let (dir, x, y, ps) = if a {
                        (PF_OUT, &h.a, &h.b, (PA, PB))
                    } else {
                        (PF_IN, &h.b, &h.a, (PB, PA))
                    };
                    let q = quote(af, TCP, x, y, &head(af, TCP, ps.0, ps.1, seq));
                    test(&em0, dir, &error(af, &h.r, x, &q)).0
                };
                for (seq, good) in [
                    (lo, true),
                    (lo.wrapping_sub(1), false),
                    (hi, true),
                    (hi + 1, false),
                ] {
                    let (v, why) = if good {
                        (PF_PASS, 0)
                    } else {
                        (PF_DROP, PFRES_BADSTATE)
                    };
                    judged(&sent(true, seq), v, why, Some(&st));
                }
                // B's are held against its own.
                judged(&sent(false, 1500), PF_DROP, PFRES_BADSTATE, Some(&st));
                judged(&sent(false, 5500), PF_PASS, 0, Some(&st));
                end_all();
            }
            let st = state(&em0, PF_IN, PFSTATE_SLOPPY, &k, None);
            let q = quote(af, TCP, &h.a, &h.b, &head(af, TCP, PA, PB, 77_000_000));
            let b = error(af, &h.r, &h.a, &q);
            judged(&test(&em0, PF_OUT, &b).0, PF_PASS, 0, Some(&st));
            end_all();
        }
    }

    /// A modulated connection's numbers are moved back in the quotation, before they are held
    /// against the window; with nat too.
    #[test]
    fn a_quoted_sequence_number_is_demodulated() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let h = net(af);
            let k = key(af, TCP, (&h.b, PB), (&h.a, PA));
            for nat in [false, true] {
                let st = if nat {
                    nat_state(&em0, af, TCP)
                } else {
                    state(&em0, PF_OUT, 0, &k, None)
                };
                st.src.seqdiff.set(0xfedc_ba98);
                let (x, px) = if nat { (&h.n, PN) } else { (&h.a, PA) };
                let seg = |x, px, seq| {
                    let q = quote(af, TCP, x, &h.b, &head(af, TCP, px, PB, seq));
                    error(af, &h.r, x, &q)
                };
                let (got, pd) = test(&em0, PF_IN, &seg(x, px, 1500u32.wrapping_add(0xfedc_ba98)));
                judged(&got, PF_PASS, 0, Some(&st));
                assert_eq!(bytes(&pd), seg(&h.a, PA, 1500));
                let got = test(&em0, PF_IN, &seg(x, px, 1500)).0;
                judged(&got, PF_DROP, PFRES_BADSTATE, Some(&st));
                end_all();
            }
        }
    }

    /// The packet `pd` once `pf_translate_af` has given it its network header; an IPv4 id is
    /// random, and the checksum of a header that holds one follows it: both cleared.
    fn other_family(pd: &mut PfPdesc<'_>) -> Vec<u8> {
        pf_translate_af(pd).unwrap();
        let m = pd.m.as_ref().unwrap();
        assert_eq!(cksum(m, pd.naf, pd.proto, pd.off as usize), 0);
        masked(bytes(pd))
    }

    fn masked(mut b: Vec<u8>) -> Vec<u8> {
        for at in [0, 28] {
            if b[0] >> 4 == 4 && b.get(at) == Some(&0x45) {
                b[at + 4..at + 6].fill(0);
                b[at + 10..at + 12].fill(0);
            }
        }
        b
    }

    /// An IPv4 packet with "don't fragment" set, its header summed: as pf makes its own.
    fn own(mut b: Vec<u8>) -> Vec<u8> {
        if b[0] >> 4 == 4 {
            b[6] = 0x40;
            sum4(&mut b[..20]);
        }
        b
    }

    /// An echo and its reply through af-to: a whole packet of the other family.
    #[test]
    fn an_echo_goes_on_in_the_other_family() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for (af, naf) in [(AF_INET, AF_INET6), (AF_INET6, AF_INET)] {
            let (h, o) = (net(af), net(naf));
            let (p, np) = (icmp_of(af), icmp_of(naf));
            let st = afto_state(&em0, af, p);
            let (echo, reply) = ((PA, 0), (PB, PN));
            for (b, want) in [
                (
                    ip(af, p, &h.a, &h.b, &head(af, p, echo.0, echo.1, 0)),
                    ip(naf, np, &o.n, &o.b, &head(naf, np, PN, 0, 0)),
                ),
                (
                    ip(naf, np, &o.b, &o.n, &head(naf, np, reply.0, reply.1, 0)),
                    ip(af, p, &h.b, &h.a, &head(af, p, PB, PA, 0)),
                ),
            ] {
                let (got, mut pd) = test(&em0, PF_IN, &b);
                judged(&got, PF_AFRT, 0, Some(&st));
                assert_eq!(other_family(&mut pd), masked(own(want)));
            }
            end_all();
        }
    }

    /// An error about a connection of two families, from either side: a whole packet of the
    /// other family that quotes one of the other family, without the options and the headers
    /// that the quoted one had before its protocol's. OPENBSD_BUGS 885: a quoted UDP checksum is
    /// taken away.
    #[test]
    fn an_error_goes_on_in_the_other_family() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for (af, ext) in [AF_INET, AF_INET6]
            .map(|af| [0, 1, 2].map(|n| (af, n)))
            .concat()
        {
            let naf = if af == AF_INET { AF_INET6 } else { AF_INET };
            let (h, o) = (net(af), net(naf));
            for p in protos(af) {
                let np = if is_icmp(p) { icmp_of(naf) } else { p };
                let st = afto_state(&em0, af, p);
                // The one that tells its hop: the router's IPv4 address in B's IPv6 one.
                let hop = |to: u8, router: &Addr, mut b: Addr| {
                    if to == AF_INET6 {
                        b[12..].copy_from_slice(&router[..4]);
                    }
                    b
                };
                // What A sent and what B sent, as each side knows them.
                let q = |af, p, x, y, (sp, dp, seq)| {
                    // GRE has no port to change.
                    let (sp, dp) = if p == GRE { (1, 2) } else { (sp, dp) };
                    quote(af, p, x, y, &head(af, p, sp, dp, seq))
                };
                let sent = [
                    q(af, p, &h.a, &h.b, (PA, PB, 1500)),
                    q(naf, np, &o.n, &o.b, (PN, PB, 1500)),
                ];
                let back = [
                    q(af, p, &h.b, &h.a, (PB, PA, 5500)),
                    q(naf, np, &o.b, &o.n, (PB, PN, 5500)),
                ];
                let long = |q: &Vec<u8>| longer(ext, summed(p, q.clone()));
                for (b, want) in [
                    // From the far side.
                    (
                        error(naf, &o.r, &o.n, &long(&sent[1])),
                        error(af, &hop(af, &o.r, h.b), &h.a, &own(sent[0].clone())),
                    ),
                    // From A's.
                    (
                        error(af, &h.r, &h.b, &long(&back[0])),
                        error(naf, &hop(naf, &h.r, o.n), &o.b, &own(back[1].clone())),
                    ),
                ] {
                    let (got, mut pd) = test(&em0, PF_IN, &b);
                    judged(&got, PF_AFRT, 0, Some(&st));
                    assert_eq!(pd.destchg, 1);
                    // The checksum a quoted echo carries is its sender's: it follows nothing.
                    assert_eq!(other_family(&mut pd), masked(own(want)), "{af} {p} {ext}");
                }
                end_all();
            }
        }
    }

    /// An error of a type that the other family does not have is refused by its state.
    #[test]
    fn a_message_the_other_family_does_not_have_is_dropped() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let st = afto_state(&em0, AF_INET6, UDP);
        let (h, q) = (&NET4, head(AF_INET, UDP, PN, PB, 0));
        let mut b = error(AF_INET, &h.r, &h.n, &quote(AF_INET, UDP, &h.n, &h.b, &q));
        // A redirect.
        b[20] = 5;
        judged(&test(&em0, PF_IN, &b).0, PF_DROP, 0, Some(&st));
        end_all();

        // One that quotes a timestamp: the descriptor says that it stays in its family.
        const TSTAMP: u8 = 13;
        let side = |x, p| key(AF_INET, ICMP, (x, p), (&h.b, u16::from(TSTAMP)));
        let stack = key(
            AF_INET6,
            ICMP6,
            (&NET6.b, u16::from(ICMP6_ECHO_REQUEST)),
            (&NET6.n, PN),
        );
        let st = state(&em0, PF_IN, 0, &side(&h.a, PA), Some(&stack));
        let mut q = head(AF_INET, ICMP, PB, PA, 0);
        q[0] = TSTAMP + 1;
        let b = error(AF_INET, &h.r, &h.b, &quote(AF_INET, ICMP, &h.b, &h.a, &q));
        let (got, pd) = test(&em0, PF_IN, &b);
        judged(&got, PF_DROP, 0, Some(&st));
        assert_eq!((pd.naf, pd.destchg), (AF_INET, 0));
        end_all();
    }

    /// What an error must quote: all of a header or nothing, of its first fragment, of its own
    /// family.
    #[test]
    fn a_short_or_strange_quotation_has_no_state() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let h = net(af);
            for p in [TCP, UDP, icmp_of(af)] {
                let k = key(af, p, (&h.a, PA), (&h.b, far_port(af, p)));
                let st = state(&em0, PF_OUT, 0, &k, None);
                st.src.seqhi.set(1u32 << 30);
                let q = quote(af, p, &h.b, &h.a, &head(af, p, PB, PA, 5500));
                let outer = error(af, &h.r, &h.b, &q).len() - q.len();
                for n in 0..q.len() {
                    let got = test(&em0, PF_IN, &error(af, &h.r, &h.b, &q[..n])).0;
                    judged(&got, PF_DROP, PFRES_SHORT, None);
                    // Longer than the outer header says.
                    let mut b = error(af, &h.r, &h.b, &q);
                    let len = (outer + n - if af == AF_INET { 0 } else { 40 }) as u16;
                    let at = if af == AF_INET { 2 } else { 4 };
                    b[at..at + 2].copy_from_slice(&len.to_be_bytes());
                    judged(&test(&em0, PF_IN, &b).0, PF_DROP, PFRES_SHORT, None);
                }
                end_all();
            }
            // The other family's ICMP.
            let p = if af == AF_INET { ICMP6 } else { ICMP };
            let q = quote(af, p, &h.b, &h.a, &[8, 0, 0, 0, 0, 0, 0, 0]);
            let got = test(&em0, PF_IN, &error(af, &h.r, &h.b, &q)).0;
            judged(&got, PF_DROP, PFRES_NORM, None);
        }
        let h = &NET4;
        let mut q = quote(AF_INET, UDP, &h.b, &h.a, &[0; 8]);
        q[7] = 1;
        let got = test(&em0, PF_IN, &error(AF_INET, &h.r, &h.b, &q)).0;
        judged(&got, PF_DROP, PFRES_FRAG, None);
        // A header length of 16, and one past the quoted length.
        q[3] = 28;
        for hl in [0x44, 0x4f] {
            (q[7], q[0]) = (0, hl);
            let got = test(&em0, PF_IN, &error(AF_INET, &h.r, &h.b, &q)).0;
            judged(&got, PF_DROP, PFRES_SHORT, None);
        }
    }

    /// A packet whose cluster another mbuf shares is rewritten in one of its own, or dropped.
    #[test]
    fn a_shared_packet_is_not_changed_under_its_other_holder() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for af in [AF_INET, AF_INET6] {
            let (h, p) = (net(af), icmp_of(af));
            nat_state(&em0, af, p);
            nat_state(&em0, af, UDP);
            let q = quote(af, UDP, &h.n, &h.b, &head(af, UDP, PN, PB, 0));
            for b in [
                ip(af, p, &h.b, &h.n, &head(af, p, PB, PN, 0)),
                error(af, &h.r, &h.n, &q),
            ] {
                for (fail, want) in [(0, (PF_PASS, 0)), (1, (PF_DROP, PFRES_MEMORY))] {
                    let mut pd = describe(&em0, PF_IN, &b);
                    let m = pd.m.as_mut().unwrap();
                    let copy = m_copym(m, 0, M_COPYALL, M_DONTWAIT).unwrap();
                    let mut why = 0;
                    fail_pool("mcl2k", fail);
                    let (v, st) =
                        pf_test_state_icmp::<TestInp>(&pf_state_read(), &mut pd, &mut why);
                    fail_pool("mcl2k", 0);
                    assert_eq!((v, why), want);
                    assert!(st.is_some());
                    assert_eq!(contents(&copy), b);
                }
            }
            end_all();
        }
    }

    /// OPENBSD_BUGS 853: the id of a quoted ICMPv6 reply is translated, and also when its number
    /// is the echo's type.
    #[test]
    fn a_quoted_icmp6_id_equal_to_the_type_is_translated() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let t = u16::from(ICMP6_ECHO_REQUEST);
        let h = &NET6;
        let k = |id| key(AF_INET6, ICMP6, (&h.b, t), (&h.a, id));
        let quoted = |id| {
            let q = head(AF_INET6, ICMP6, PB, id, 0);
            error(
                AF_INET6,
                &h.r,
                &h.b,
                &quote(AF_INET6, ICMP6, &h.b, &h.a, &q),
            )
        };
        for id in [t, PA] {
            let st = state(&em0, PF_OUT, 0, &k(PN), Some(&k(id)));
            let (got, pd) = test(&em0, PF_OUT, &quoted(id));
            judged(&got, PF_PASS, 0, Some(&st));
            assert_eq!(bytes(&pd), quoted(PN));
            end_all();
        }
    }

    /// The neighbor discovery message `type_` from `x` to `y` about `target`.
    fn nd(type_: u8, x: &Addr, y: &Addr, target: &Addr) -> Vec<u8> {
        let b = [
            &[type_, 0, 0, 0, 0, 0, 0, 0][..],
            target,
            &[2, 1, 2, 3, 4, 5, 6, 7],
        ]
        .concat();
        near(ip(AF_INET6, ICMP6, x, y, &b))
    }

    /// The packet with the hop limit of a neighbor's.
    fn near(mut b: Vec<u8>) -> Vec<u8> {
        b[7] = 255;
        b
    }

    /// The key of the solicitation of `target` by `x`, which goes out.
    fn nd_key(kif: &PfiKifRef, x: &Addr, target: &Addr) -> PfStateKeyCmp {
        let ask = nd(ND_NEIGHBOR_SOLICIT, x, target, target);
        let of = pf_icmp_mapping(&describe(kif, PF_OUT, &ask), ND_NEIGHBOR_SOLICIT);
        let mut k = key(AF_INET6, ICMP6, (target, 0), (x, 0));
        k.port = [of.virtual_type, of.virtual_id];
        k
    }

    /// OPENBSD_BUGS 882: an advertisement is of the state of the solicitation it answers, and
    /// of no other: not of another target's, nor of the state of a packet that its target and
    /// its options look like.
    #[test]
    fn a_neighbor_advertisement_answers_its_solicitation() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let h = &NET6;
        let st = state(&em0, PF_OUT, 0, &nd_key(&em0, &h.a, &h.b), None);
        let tell = |x, target| nd(ND_NEIGHBOR_ADVERT, x, &h.a, target);
        let ask = nd(ND_NEIGHBOR_SOLICIT, &h.a, &h.b, &h.b);
        // From the target, or from another address of its host.
        for (dir, b) in [
            (PF_OUT, ask),
            (PF_IN, tell(&h.b, &h.b)),
            (PF_IN, tell(&h.r, &h.b)),
        ] {
            let (got, pd) = test(&em0, dir, &b);
            judged(&got, PF_PASS, 0, Some(&st));
            assert_eq!(bytes(&pd), b);
        }
        // Another target's, and one that nobody asked for.
        judged(&test(&em0, PF_IN, &tell(&h.b, &h.r)).0, PF_DROP, 0, None);
        let b = nd(ND_NEIGHBOR_ADVERT, &h.b, &NODES, &h.b);
        judged(&test(&em0, PF_IN, &b).0, PF_DROP, 0, None);
        // The wrong way.
        let b = tell(&h.b, &h.b);
        judged(&test(&em0, PF_OUT, &b).0, PF_DROP, 0, None);

        // An error about a live connection passes; its bytes as an advertisement do not.
        let live = state(
            &em0,
            PF_OUT,
            0,
            &key(AF_INET6, UDP, (&h.b, PB), (&h.a, PA)),
            None,
        );
        let q = quote(AF_INET6, UDP, &h.a, &h.b, &head(AF_INET6, UDP, PA, PB, 0));
        let mut b = near(error(AF_INET6, &h.r, &h.a, &q));
        judged(&test(&em0, PF_IN, &b).0, PF_PASS, 0, Some(&live));
        b[40] = ND_NEIGHBOR_ADVERT;
        judged(&test(&em0, PF_IN, &b).0, PF_DROP, 0, None);
        end_all();
    }

    /// An advertisement to a translated address goes to the host that asked, from the address
    /// that it came from.
    #[test]
    fn a_neighbor_advertisement_is_translated_as_its_solicitation() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let h = &NET6;
        let [wire, stack] = [&h.n, &h.a].map(|x| nd_key(&em0, x, &h.b));
        let st = state(&em0, PF_OUT, 0, &wire, Some(&stack));
        for x in [&h.b, &h.r] {
            let tell = |y| nd(ND_NEIGHBOR_ADVERT, x, y, &h.b);
            let (got, pd) = test(&em0, PF_IN, &tell(&h.n));
            judged(&got, PF_PASS, 0, Some(&st));
            assert_eq!((bytes(&pd), pd.destchg), (tell(&h.a), 1));
        }
        end_all();
    }

    /// Duplicate address detection: a solicitation without a source is answered to all the
    /// nodes, and the answer is of its state, also when that one is of two routing domains;
    /// another address's is not.
    #[test]
    fn an_advertisement_to_all_the_nodes_answers_a_solicitation_without_a_source() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let (h, none) = (&NET6, [0; 16]);
        let ask = nd(ND_NEIGHBOR_SOLICIT, &none, &group(&h.b), &h.b);
        let tell = |target| nd(ND_NEIGHBOR_ADVERT, &h.b, &NODES, target);
        for rd in [0, 1] {
            let wire = nd_key(&em0, &none, &h.b);
            let stack = PfStateKeyCmp {
                rdomain: rd,
                ..nd_key(&em0, &none, &h.b)
            };
            let st = state(&em0, PF_OUT, 0, &wire, (rd != 0).then_some(&stack));
            for (dir, from, to, b) in [(PF_OUT, rd, 0, ask.clone()), (PF_IN, 0, rd, tell(&h.b))] {
                let (got, pd) = test_in(&em0, dir, from, &b);
                judged(&got, PF_PASS, 0, Some(&st));
                assert_eq!((bytes(&pd), table(&pd).get()), (b, u32::from(to)));
                assert_eq!(u16::from(pd.destchg), rd);
            }
            judged(&test(&em0, PF_IN, &tell(&h.r)).0, PF_DROP, 0, None);
            end_all();
        }
    }

    /// The group that a solicitation of `target` is sent to.
    fn group(target: &Addr) -> Addr {
        let mut g = [0u8; 16];
        g[..2].copy_from_slice(&[0xff, 2]);
        g[11..13].copy_from_slice(&[1, 0xff]);
        g[13..].copy_from_slice(&target[13..]);
        g
    }

    /// OPENBSD_BUGS 886: a translated message, and the packet that an error quotes, keep an
    /// address that their state does not translate, though its key has another in its place: the
    /// host that answers a query to all the nodes, and the group that a solicitation goes to.
    #[test]
    fn a_translated_message_keeps_the_address_its_state_does_not_translate() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let (h, t) = (&NET6, u16::from(ICMP6_ECHO_REQUEST));
        let answer = |id| head(AF_INET6, ICMP6, PB, id, 0);
        let reply = |x: &Addr, y: &Addr, id| ip(AF_INET6, ICMP6, x, y, &answer(id));
        // From `x`, about B's answer to `y`.
        let about = |x: &Addr, y: &Addr, id| {
            error(
                AF_INET6,
                x,
                &h.b,
                &quote(AF_INET6, ICMP6, &h.b, y, &answer(id)),
            )
        };
        // A's ping of all the nodes, with nat-to; its id is often translated too.
        for id in [PN, PA] {
            let side = |x, id| key(AF_INET6, ICMP6, (&NODES, t), (x, id));
            let st = state(&em0, PF_OUT, 0, &side(&h.n, id), Some(&side(&h.a, PA)));
            for (dir, b, want, destchg) in [
                (PF_IN, reply(&h.b, &h.n, id), reply(&h.b, &h.a, PA), 1),
                // A router's on A's side goes on to B, from A's new address.
                (PF_OUT, about(&h.r, &h.a, PA), about(&h.n, &h.n, id), 0),
            ] {
                let (got, pd) = test(&em0, dir, &b);
                judged(&got, PF_PASS, 0, Some(&st));
                assert_eq!((bytes(&pd), pd.destchg), (want, destchg));
            }
            end_all();
        }

        let [wire, stack] = [&h.n, &h.a].map(|x| nd_key(&em0, x, &h.b));
        let st = state(&em0, PF_OUT, 0, &wire, Some(&stack));
        let ask = |x| nd(ND_NEIGHBOR_SOLICIT, x, &group(&h.b), &h.b);
        let (got, pd) = test(&em0, PF_OUT, &ask(&h.a));
        judged(&got, PF_PASS, 0, Some(&st));
        assert_eq!((bytes(&pd), pd.destchg), (ask(&h.n), 0));
        end_all();

        // The address is the state's to translate: a query to all the nodes that rdr-to sends
        // to one is answered from where it was sent to, as in the C.
        let wire = key(AF_INET6, ICMP6, (&h.a, PA), (&NODES, t));
        let stack = key(AF_INET6, ICMP6, (&h.a, PA), (&h.b, t));
        let st = state(&em0, PF_IN, 0, &wire, Some(&stack));
        let (got, pd) = test(&em0, PF_OUT, &reply(&h.b, &h.a, PA));
        judged(&got, PF_PASS, 0, Some(&st));
        assert_eq!((bytes(&pd), pd.destchg), (reply(&NODES, &h.a, PA), 0));
        end_all();
    }

    /// OPENBSD_BUGS 883: a message without an id keeps its second word.
    #[test]
    fn a_translated_message_without_an_id_keeps_its_bytes() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        // Photuris: a type of its own.
        const TYPE: u8 = 40;
        let h = &NET4;
        let side = |x| key(AF_INET, ICMP, (&h.b, u16::from(TYPE)), (x, 0));
        let st = state(&em0, PF_OUT, 0, &side(&h.n), Some(&side(&h.a)));
        let msg = |x: &Addr, word: [u8; 2]| {
            let b = [TYPE, 0, 0, 0, word[0], word[1], 3, 4];
            ip(AF_INET, ICMP, x, &h.b, &b)
        };
        let (got, pd) = test(&em0, PF_OUT, &msg(&h.a, [1, 2]));
        judged(&got, PF_PASS, 0, Some(&st));
        assert_eq!(bytes(&pd), msg(&h.n, [1, 2]));
        end_all();
    }

    /// OPENBSD_BUGS 884: an error about a GRE packet changes family with it when it quotes eight
    /// bytes of it, as one about a UDP packet must; its state refuses a shorter one. In one
    /// family a shorter one passes.
    #[test]
    fn an_error_about_another_protocol_quotes_as_much_to_change_family() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        for (af, naf) in [(AF_INET, AF_INET6), (AF_INET6, AF_INET)] {
            let (h, o) = (net(af), net(naf));
            for ext in 0..3 {
                for n in 0..=8 {
                    let q = |af, x, y| longer(ext, quote(af, GRE, x, y, &[9; 8][..n]));
                    let st = afto_state(&em0, af, GRE);
                    for b in [
                        error(af, &h.r, &h.b, &q(af, &h.b, &h.a)),
                        error(naf, &o.r, &o.n, &q(naf, &o.n, &o.b)),
                    ] {
                        let (got, pd) = test(&em0, PF_IN, &b);
                        let (v, why) = if n == 8 {
                            (PF_AFRT, 0)
                        } else {
                            (PF_DROP, PFRES_SHORT)
                        };
                        judged(&got, v, why, Some(&st));
                        assert!(n == 8 || bytes(&pd) == b);
                    }
                    end_all();
                    let st = nat_state(&em0, af, GRE);
                    let b = error(af, &h.r, &h.n, &q(af, &h.n, &h.b));
                    let (got, pd) = test(&em0, PF_IN, &b);
                    judged(&got, PF_PASS, 0, Some(&st));
                    assert_eq!(bytes(&pd), error(af, &h.r, &h.a, &q(af, &h.a, &h.b)));
                    end_all();
                }
            }
        }
    }

    /// Errors with bytes of their quotation changed at random, or cut, against states of every
    /// kind: a verdict, never a panic; and a dropped one without a state is as it came.
    #[test]
    fn no_quotation_panics() {
        let _s = setup();
        let em0 = testpf::TreeKif::new("em0");
        let mut r = Rng(3);
        // Without a state, refused by one, translated, and to the other family.
        let mut seen = [0u32; 4];
        for af in [AF_INET, AF_INET6] {
            let h = net(af);
            for p in protos(af) {
                nat_state(&em0, af, p);
                let far = (&h.b, far_port(af, p));
                let near = |x, id| (x, if p == GRE { 0 } else { id });
                let wire = key(af, p, near(&h.r, PA), far);
                let stack = key(af, p, near(&h.n, PA), far);
                state(&em0, PF_IN, PFSTATE_SLOPPY, &wire, Some(&stack));
                afto_state(&em0, af, p);
                for i in 0..4_000 {
                    // Each side of the first state, then the two others.
                    let (dir, x, y, (sp, dp, seq)) = match i % 4 {
                        0 => (PF_IN, &h.n, &h.b, (PN, PB, 1500)),
                        1 => (PF_OUT, &h.b, &h.a, (PB, PA, 5500)),
                        2 => (PF_IN, &h.b, &h.r, (PB, PA, 5500)),
                        _ => (PF_IN, &h.b, &h.a, (PB, PA, 5500)),
                    };
                    let mut q = quote(af, p, x, y, &head(af, p, sp, dp, seq));
                    q.extend(r.bytes(r.0 as usize % 40));
                    for _ in 0..r.below(3) {
                        let at = r.below(q.len());
                        q[at] = r.next() as u8;
                    }
                    if r.below(4) == 0 {
                        q.truncate(r.below(q.len() + 1));
                    }
                    let b = error(af, &h.r, x, &q);
                    let ((v, _, st), mut pd) = test(&em0, dir, &b);
                    seen[match (&st, v) {
                        (None, _) => 0,
                        (_, PF_PASS) => 2,
                        (_, PF_AFRT) => 3,
                        _ => 1,
                    }] += 1;
                    if st.is_none() {
                        assert_eq!((v, bytes(&pd)), (PF_DROP, b));
                    } else if v == PF_AFRT {
                        other_family(&mut pd);
                    } else if v == PF_PASS {
                        let m = pd.m.as_ref().unwrap();
                        assert_eq!(cksum(m, af, pd.proto, pd.off as usize), 0);
                    }
                }
                end_all();
            }
        }
        assert!(
            seen[0] > 1000 && seen[1] > 100 && seen[2] > 1000 && seen[3] > 1000,
            "{seen:?}"
        );
    }
}
/* </TESTS> */

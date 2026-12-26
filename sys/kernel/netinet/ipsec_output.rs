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
 * The author of this code is Angelos D. Keromytis (angelos@cis.upenn.edu)
 *
 * Copyright (c) 2000-2001 Angelos D. Keromytis.
 *
 * Permission to use, copy, and modify this software with or without fee
 * is hereby granted, provided that this entire notice is included in
 * all copies of any software which is or includes a copy or
 * modification of this software.
 * You may use this code under the GNU public license if you so wish. Please
 * contribute changes back to the authors under this freer than GPL license
 * so that we may further the use of strong encryption without limitations to
 * all.
 *
 * THIS SOFTWARE IS BEING PROVIDED "AS IS", WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTY. IN PARTICULAR, NONE OF THE AUTHORS MAKES ANY
 * REPRESENTATION OR WARRANTY OF ANY KIND CONCERNING THE
 * MERCHANTABILITY OF THIS SOFTWARE OR ITS FITNESS FOR ANY PARTICULAR
 * PURPOSE.
 */
/* </LICENSES> */

/* <CODE> */
//! IPsec output processing: `netinet/ipsec_output.c`. `ip_output` hands a packet that a policy
//! wants protected to [`ipsp_process_packet`], which puts it inside another IP header when the
//! SA is a tunnel and has the SA's transform protect it; [`ipsp_process_done`] then adds the
//! UDP encapsulation if the SA asks for it, tags the packet with the SA, and has the next SA of
//! a bundle do its part or sends the result through `ip_output` again, where another policy
//! may match it.
//!
//! Upstream: sys/netinet/ipsec_output.c @ 3ce1f3f79392
//! LZ: sys/netinet/ipsec_output.rs@e8249449d905
//!
//! ## Deviations
//! - The outer header is brought into the first mbuf wherever it is read or written
//!   (`ENOBUFS` without an mbuf for it); the C takes it for granted when `tunalready` is set
//!   and after the transform. No caller sets `tunalready`, and the transforms leave it there.
//! - An IPComp SA without its algorithm has no smallest size to compare with; the C reads it
//!   through the `NULL` pointer. `ipcomp_init` gives every such SA one.
//! - `option ENCDEBUG` (its `DPRINTF`s) is not configured, as in GENERIC.
//! - Kept as the C, a peer would see the fix: the UDP header's place behind options or
//!   extension headers, its IPv6 checksum inside a bundle, an IPv4 length over 65535
//!   (docs/OPENBSD_BUGS.md, rows 702, 703 and 704). So is an MTU smaller than the headers,
//!   which wraps in [`ipsec_adjust_mtu`]: PF_KEY tells it to userland (row 705). And
//!   [`ipsec_hdrsz`] counts one byte too few of ESP's longest padding (row 820).
//!
//! ## Redesign
//! - `struct mbuf *`, freed at a `drop:` label -> the packet by value (`MbufBox`): each
//!   refusal is its errno, the packet freed on the way out.
//! - The transforms' tail call of `ipsp_process_done` -> `IpsecXform::output` gives the packet
//!   back and [`ipsp_process_packet`] makes the call, counting its failure in the protocol's
//!   `*_outfail` as each transform did (decision D1 of N8.6c1).
//! - LZ's `&'static Tdb` with a hand-made reference per step of a bundle -> `&Tdb` lent by the
//!   caller, and a counted handle (`tdb_onext`) for the next SA.
//! - The two pointers `ip` and `ip6`, one of them uninitialised -> headers read and written as
//!   copies (`ip_load`/`ip_store`, `ip6_load`/`ip6_store`), a function per question: whether
//!   the SA is to be used (`usable`), whether the packet needs another header (`tunnel`),
//!   where the transform's goes (`ip6_transport_offset`).
//! - The net lock is an argument (`NetHeld`). The SA's cells are read through one reader per
//!   SA applied, which [`ipsp_process_packet`] makes and gives to [`ipsp_process_done`], and
//!   which goes before the packet does: `ip_output` makes its own.
//! - `ipsec_hdrsz`'s -1 -> `None`.
//! - What `ip_output.c`'s and `ip6_output.c`'s `ipsec_lookup`, `ipsec_send` and
//!   `ipsec_pmtu_update` have line for line in common is here once (`ipsec_out_*`).
//!
//! **Cost.** Against the C, per SA applied: the same allocations and the same one tag; the
//! same lookups (none here but one `gettdb` per tag in [`ipsec_adjust_mtu`]); `tdb_mtx` taken
//! only by the first packet that gets a tunnel header, not by each; one status read for the
//! reader, the C's `NET_ASSERT_LOCKED`. The recursion over a bundle and through `ip_output` is
//! the C's (decision D5), its depth what the administrator chained.

use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod;
use hal::mem::pool::PoolArc;
use hal::sync::klock::kernel_assert_locked;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::netlock::{NetHeld, NetReader};
use sysdefs::base::endian::htons;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
use sysdefs::net::mbuf::{M_BCAST, M_MCAST, M_TCP_TSO, M_UDP_CSUM_OUT};
use sysdefs::net::pfvar::{PF_FWD, PF_OUT, PF_PASS};
use sysdefs::net::route::RTF_HOST;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{
    IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_HOPOPTS, IPPROTO_IPCOMP, IPPROTO_IPIP,
    IPPROTO_ROUTING, IPPROTO_UDP, in_nullhost,
};
use sysdefs::netinet::ip::{IP_DF, Ip};
use sysdefs::netinet::ip_ah::{AH_FLENGTH, AhstatCounters};
use sysdefs::netinet::ip_esp::EspstatCounters;
use sysdefs::netinet::ip_ipcomp::IpcompCounters;
use sysdefs::netinet::ip_ipsp::{
    IPSP_DF_INHERIT, IPSP_DF_ON, IpsecCounters, TDBF_INVALID, TDBF_TUNNELING, TDBF_UDPENCAP,
    TDBF_USEDTUNNEL, TdbCounters, TdbIdent, XF_IP4,
};
use sysdefs::netinet::ip6::{IPV6_MAXPACKET, Ip6Ext, Ip6Hdr};
use sysdefs::netinet::udp::Udphdr;
use sysdefs::netinet6::in6::{in6_are_addr_equal, in6_is_addr_unspecified};

use crate::net::if_enc::enc_getif;
use crate::net::if_var::Ifnet;
use crate::net::mbuf::{
    Mbuf, MbufBox, MbufList, PACKET_TAG_IPSEC_OUT_DONE, m_copydata, m_makespace, m_pullup,
    ml_dequeue, ml_enqueue, ml_purge,
};
use crate::net::mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use crate::net::pf::divert::pf_tag_packet;
use crate::net::pf::link::pf_pkt_addr_changed;
use crate::net::pf::pf_test::pf_test_net;
use crate::net::route::{RT_RESOLVE, Route, Rtentry, rtalloc};
use crate::netinet::in_cksum::in_cksum;
use crate::netinet::ip_ah::ahstat_inc;
use crate::netinet::ip_esp::espstat_inc;
use crate::netinet::ip_input::IP_MTUDISC_TIMEOUT;
use crate::netinet::ip_ipcomp::ipcompstat_inc;
use crate::netinet::ip_ipip::ipip_output;
use crate::netinet::ip_ipsp::{
    IpsecXform, Tdb, TdbN, gettdb, ipsecstat_add, ipsecstat_inc, ipsecstat_pkt, tdb_arm_firstuse,
    tdb_onext, tdbstat_add, tdbstat_inc, tdbstat_pkt,
};
use crate::netinet::ip_output::{in_proto_cksum_out, ip_load, ip_output, ip_store};
use crate::netinet::ip_var::IP_RAWOUTPUT;
use crate::netinet::ipsec_input::{AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE};
use crate::netinet::tcp_tso::tcp_softtso_chop;
use crate::netinet::tcp_var::{TcpstatCounters, tcpstat_inc};
use crate::netinet6::ip6_output::{in6_proto_cksum_out, ip6_load, ip6_output, ip6_store};
use crate::time::tc::gettime;

/// \[a\] `udpencap_enable`: the UDP encapsulation of ESP (`net.inet.esp.udpencap`), which
/// `udp_input` and `udp_ctlinput` ask of each datagram.
pub(crate) static UDPENCAP_ENABLE: AtomicI32 = AtomicI32::new(1);

/// \[a\] `udpencap_port`: the port whose datagrams are opened (`net.inet.esp.udpencap_port`);
/// `in_baddynamic` keeps it from being given out.
pub(crate) static UDPENCAP_PORT: AtomicI32 = AtomicI32::new(4500);

/// `AF_INET`, as `ip_output` names a family.
const INET: i32 = AF_INET as i32;
/// `sizeof(struct ip)`, as the mbuf functions take it.
const IP_HDR_LEN: i32 = size_of::<Ip>() as i32;
/// `sizeof(struct ip6_hdr)`.
const IP6_HDR_LEN: i32 = size_of::<Ip6Hdr>() as i32;
/// `sizeof(struct udphdr)`.
const UDP_HDR_LEN: i32 = size_of::<Udphdr>() as i32;

/// `ipsp_process_packet(m, tdb, af, tunalready, setdf)`: `m`, a packet of family `af`, given
/// to the SA `tdb` and sent, looping over a chain of SAs, taking into consideration protocol
/// tunneling. `tunalready` is set if the first encapsulation header is already in place.
/// `setdf` is what an outer IPv4 header has for `IP_DF`: `IPSP_DF_ON`, `IPSP_DF_OFF`, or
/// `IPSP_DF_INHERIT` for the packet's own.
///
/// The caller keeps `tdb` and holds the kernel lock (the C's transforms run under it) and the
/// net lock with no reader or writer of its cells out. `Err`: the packet was dropped, here
/// (`EHOSTUNREACH`, `ENXIO`, `EPFNOSUPPORT`, `ENOBUFS`, `EINVAL`) or further on.
pub(crate) fn ipsp_process_packet(
    m: MbufBox,
    tdb: &Tdb,
    af: i32,
    tunalready: bool,
    setdf: i32,
    net: &NetHeld<'_>,
) -> Result<(), Errno> {
    let r = net.reader();
    let n = tdb.n.get(&r);
    let xf = usable(tdb, n)?;

    // Register first use if applicable, setup relevant expiration timer.
    tdb_arm_firstuse(&r, tdb);

    // Check for tunneling if we don't have the first header in place. When doing
    // Ethernet-over-IP, we are handed an already-encapsulated frame, so we don't need to
    // re-encapsulate.
    let mut m = m;
    if !tunalready {
        m = tunnel(m, tdb, xf, af, setdf, &r)?;
    }

    // If this is just an IP-IP TDB and we're told there's already an encapsulation header or
    // ipip_output() has encapsulated it, move on.
    if xf.xf_type() == XF_IP4 {
        return ipsp_process_done(m, tdb, r, net);
    }

    // Extract some information off the headers.
    let (hlen, off);
    if n.tdb_dst.sa_family() == AF_INET {
        m = pullup(m, IP_HDR_LEN)?;
        hlen = i32::from(ip_load(&m).ip_hl()) << 2;
        off = offset_of!(Ip, ip_p) as i32;
    } else {
        m = pullup(m, IP6_HDR_LEN)?;
        (hlen, off) = ip6_transport_offset(&m)?;
    }

    let len = m.m_pkthdr().len.get();
    if len < hlen {
        return Err(Errno::EINVAL);
    }

    ipsecstat_add(IpsecCounters::IpsecOuncompbytes, len as u64);
    tdbstat_add(tdb, TdbCounters::TdbOuncompbytes, len as u64);

    // Non expansion policy for IPCOMP
    let sproto = i32::from(n.tdb_sproto);
    let minlen = n.tdb_compalgxform.map_or(0, |c| c.minlen);
    if sproto == IPPROTO_IPCOMP && ((len - hlen) as usize) < minlen {
        // No need to compress, leave the packet untouched
        ipcompstat_inc(IpcompCounters::IpcompsMinlen);
        return ipsp_process_done(m, tdb, r, net);
    }

    // Invoke the IPsec transform.
    let m = xf.output(m, tdb, hlen, off, &r)?;
    let done = ipsp_process_done(m, tdb, r, net);
    if done.is_err() {
        match sproto {
            IPPROTO_ESP => espstat_inc(EspstatCounters::EspsOutfail),
            IPPROTO_AH => ahstat_inc(AhstatCounters::AhsOutfail),
            IPPROTO_IPCOMP => ipcompstat_inc(IpcompCounters::IpcompsOutfail),
            _ => {}
        }
    }
    done
}

/// The transform of an SA a packet may be given to: its protocol allowed by the administrator
/// and its transform set (`EHOSTUNREACH`), the SA valid (`ENXIO`) and of a family there is
/// (`EPFNOSUPPORT`).
fn usable(tdb: &Tdb, n: &TdbN) -> Result<&'static dyn IpsecXform, Errno> {
    let enabled = match i32::from(n.tdb_sproto) {
        IPPROTO_ESP => ESP_ENABLE.load(Ordering::Relaxed) != 0,
        IPPROTO_AH => AH_ENABLE.load(Ordering::Relaxed) != 0,
        IPPROTO_IPCOMP => IPCOMP_ENABLE.load(Ordering::Relaxed) != 0,
        _ => true,
    };
    if !enabled {
        return Err(Errno::EHOSTUNREACH);
    }
    let xf = n.tdb_xform.ok_or(Errno::EHOSTUNREACH)?;

    // Check if the SPI is invalid.
    if tdb.has_flags(TDBF_INVALID) {
        return Err(Errno::ENXIO);
    }

    // Check that the network protocol is supported
    match n.tdb_dst.sa_family() {
        AF_INET | AF_INET6 => Ok(xf),
        _ => Err(Errno::EPFNOSUPPORT),
    }
}

/// `m`, a packet of family `af`, behind an outer header to the SA's destination when the SA
/// asks for one or the packet is not going there; as it came otherwise.
fn tunnel(
    mut m: MbufBox,
    tdb: &Tdb,
    xf: &'static dyn IpsecXform,
    af: i32,
    setdf: i32,
    r: &NetReader<'_>,
) -> Result<MbufBox, Errno> {
    let n = tdb.n.get(r);
    let family = n.tdb_dst.sa_family();
    let mut df = setdf == IPSP_DF_ON;

    // If the target protocol family is different, we know we'll be doing tunneling.
    let elsewhere = if af != i32::from(family) {
        true
    } else if af == INET {
        m = pullup(m, IP_HDR_LEN)?;
        let ip = ip_load(&m);
        // This is not a bridge packet, remember if we had IP_DF.
        if setdf == IPSP_DF_INHERIT {
            df = ip.ip_off & htons(IP_DF) != 0;
        }
        let dst = n.tdb_dst.sin_addr();
        !in_nullhost(dst) && dst != ip.ip_dst
    } else {
        m = pullup(m, IP6_HDR_LEN)?;
        let dst = n.tdb_dst.sin6_addr();
        !in6_is_addr_unspecified(&dst) && !in6_are_addr_equal(&dst, &ip6_load(&m).ip6_dst)
    };
    if !elsewhere && !tdb.has_flags(TDBF_TUNNELING) && xf.xf_type() != XF_IP4 {
        return Ok(m);
    }

    // The inner header is final from here on.
    if af == INET {
        // Fix IPv4 header checksum and length.
        m = pullup(m, IP_HDR_LEN)?;
        let mut ip = ip_load(&m);
        ip.ip_len = htons(m.m_pkthdr().len.get() as u16);
        ip.ip_sum = 0;
        store4(&mut m, &ip)?;
        ip.ip_sum = in_cksum(&m, i32::from(ip.ip_hl()) << 2);
        store4(&mut m, &ip)?;
    } else {
        // Fix IPv6 header payload length.
        m = pullup(m, IP6_HDR_LEN)?;
        let mut ip6 = ip6_load(&m);
        ip6.ip6_plen = ip6_plen(&m)?;
        store6(&mut m, &ip6)?;
    }

    let mut m = ipip_output(m, tdb, r)?;

    if family == AF_INET && df {
        let mut ip = ip_load(&m);
        ip.ip_off |= htons(IP_DF);
        store4(&mut m, &ip)?;
    }

    // Remember that we appended a tunnel header.
    if !tdb.has_flags(TDBF_USEDTUNNEL) {
        tdb.lock().set_flags(TDBF_USEDTUNNEL);
    }
    Ok(m)
}

/// Where the transform's header goes in the IPv6 packet `m`, and the offset of the byte that
/// names what follows it: behind the extension headers meant for every hop, in front of a
/// security header added beforehand.
///
/// ```text
/// IPv6 hbh dest1 rthdr ah* [esp* dest2 payload]
/// ```
fn ip6_transport_offset(m: &Mbuf) -> Result<(i32, i32), Errno> {
    const EXT_LEN: i32 = size_of::<Ip6Ext>() as i32;
    let len = m.m_pkthdr().len.get();
    let mut hlen = IP6_HDR_LEN;
    let mut off = offset_of!(Ip6Hdr, ip6_nxt) as i32;
    let mut nxt = i32::from(ip6_load(m).ip6_nxt);
    // Whether the next destination options are the second ones, for the last host alone.
    let mut dest2 = false;
    loop {
        match nxt {
            IPPROTO_HOPOPTS => {}
            IPPROTO_DSTOPTS if dest2 => break,
            IPPROTO_DSTOPTS | IPPROTO_ROUTING => dest2 = true,
            _ => break,
        }
        if len < hlen + EXT_LEN {
            return Err(Errno::EINVAL);
        }
        // skip this header
        let mut ext = [0u8; EXT_LEN as usize];
        m_copydata(m, hlen, &mut ext);
        let [next, ext_len] = ext;
        nxt = i32::from(next);
        off = hlen + offset_of!(Ip6Ext, ip6e_nxt) as i32;
        hlen += (i32::from(ext_len) + 1) << 3;
        if hlen >= len {
            break;
        }
    }
    Ok((hlen, off))
}

/// `ipsp_process_done(m, tdb)`: what follows the transform: the UDP encapsulation if the SA
/// asks for it, the outer length, the record of what was done, and the next SA of the bundle
/// or the wire. `r` is the reader the SA was applied with, gone before the packet is sent.
pub fn ipsp_process_done(
    mut m: MbufBox,
    tdb: &Tdb,
    r: NetReader<'_>,
    net: &NetHeld<'_>,
) -> Result<(), Errno> {
    let n = tdb.n.get(&r);
    let family = n.tdb_dst.sa_family();

    tdb.tdb_last_used.store(gettime(), Ordering::Relaxed);

    let udp = tdb.has_flags(TDBF_UDPENCAP);
    if udp {
        udpencap(&mut m, n)?;
    }

    // Fix the header length, for AH processing.
    let mut m = match family {
        AF_INET => {
            let mut m = pullup(m, IP_HDR_LEN)?;
            let mut ip = ip_load(&m);
            ip.ip_len = htons(m.m_pkthdr().len.get() as u16);
            if udp {
                ip.ip_p = IPPROTO_UDP as u8;
            }
            store4(&mut m, &ip)?;
            m
        }
        AF_INET6 => {
            let plen = ip6_plen(&m)?;
            let mut m = pullup(m, IP6_HDR_LEN)?;
            let mut ip6 = ip6_load(&m);
            ip6.ip6_plen = plen;
            if udp {
                ip6.ip6_nxt = IPPROTO_UDP as u8;
            }
            store6(&mut m, &ip6)?;
            m
        }
        _ => return Err(Errno::EPFNOSUPPORT),
    };

    // Add a record of what we've done or what needs to be done to the packet.
    let ident_len = size_of::<TdbIdent>() as i32;
    let mut mtag =
        m_tag_get(PACKET_TAG_IPSEC_OUT_DONE, ident_len, M_NOWAIT).ok_or(Errno::ENOMEM)?;
    pod::put(mtag.data_mut(), 0, &tdb.ident(n));
    m_tag_prepend(&mut m, mtag);

    let len = m.m_pkthdr().len.get() as u64;
    ipsecstat_pkt(
        IpsecCounters::IpsecOpackets,
        IpsecCounters::IpsecObytes,
        len,
    );
    tdbstat_pkt(tdb, TdbCounters::TdbOpackets, TdbCounters::TdbObytes, len);

    // If there's another (bundled) TDB to apply, do so.
    if let Some(tdbo) = tdb_onext(tdb) {
        kernel_assert_locked();
        drop(r);
        let af = i32::from(family);
        return ipsp_process_packet(m, &tdbo, af, false, IPSP_DF_INHERIT, net);
    }

    // Add pf tag if requested.
    pf_tag_packet(&m, i32::from(n.tdb_tag()), -1);
    pf_pkt_addr_changed(&m.m_pkthdr().pf);
    if tdb.tdb_rdomain != n.tdb_rdomain_post {
        m.m_pkthdr().ph_rtableid.set(n.tdb_rdomain_post);
    }

    // We're done with IPsec processing, transmit the packet using the appropriate network
    // protocol (IP or IPv6). SPD lookup will be performed again there.
    drop(r);
    if family == AF_INET {
        ip_output(m, None, None, IP_RAWOUTPUT, None, None, 0, net)
    } else {
        ip6_output(m, None, None, 0, None, None, net)
    }
}

/// The UDP header of an SA whose peer is behind a NAT, put in front of what the transform
/// made, right after the outer header's 20 or 40 bytes. `ENXIO` when the administrator has no
/// UDP encapsulation, `ENOMEM` without an mbuf.
fn udpencap(m: &mut MbufBox, n: &TdbN) -> Result<(), Errno> {
    let port = UDPENCAP_PORT.load(Ordering::Relaxed);
    if UDPENCAP_ENABLE.load(Ordering::Relaxed) == 0 || port == 0 {
        return Err(Errno::ENXIO);
    }

    let family = n.tdb_dst.sa_family();
    let iphlen = iphdr_len(family);
    let port = htons(port as u16);
    let uh = Udphdr {
        uh_sport: port,
        uh_dport: match n.tdb_udpencap_port {
            0 => port,
            peer => peer,
        },
        uh_ulen: htons((m.m_pkthdr().len.get() + UDP_HDR_LEN - iphlen) as u16),
        uh_sum: 0,
    };
    let (mi, roff) = m_makespace(m, iphlen, UDP_HDR_LEN).ok_or(Errno::ENOMEM)?;
    if !mi
        .data_mut()
        .is_some_and(|d| pod::put(d, roff as usize, &uh))
    {
        return Err(Errno::ENOMEM);
    }
    if family == AF_INET6 {
        let flags = &m.m_pkthdr().csum_flags;
        flags.set(flags.get() | M_UDP_CSUM_OUT);
    }
    espstat_inc(EspstatCounters::EspsUdpencout);
    Ok(())
}

/// The size of the outer header of `family`, `AF_INET` or `AF_INET6`.
const fn iphdr_len(family: SaFamily) -> i32 {
    match family {
        AF_INET => IP_HDR_LEN,
        _ => IP6_HDR_LEN,
    }
}

/// The first `len` bytes of `m` in its first mbuf.
pub(super) fn pullup(m: MbufBox, len: i32) -> Result<MbufBox, Errno> {
    if m.m_len().get() as i32 >= len {
        return Ok(m);
    }
    m_pullup(m, len).ok_or(Errno::ENOBUFS)
}

/// The payload length of the IPv6 packet `m`, for its header; `ENXIO` for one shorter than
/// the header, and for one too long: no jumbogram support.
fn ip6_plen(m: &Mbuf) -> Result<u16, Errno> {
    let plen = m.m_pkthdr().len.get() - IP6_HDR_LEN;
    if !(0..=IPV6_MAXPACKET as i32).contains(&plen) {
        return Err(Errno::ENXIO);
    }
    Ok(htons(plen as u16))
}

/// `*mtod(m, struct ip *) = *ip`; `ENOBUFS` when the header is in a shared cluster that
/// cannot be copied.
fn store4(m: &mut Mbuf, ip: &Ip) -> Result<(), Errno> {
    ip_store(m, ip).then_some(()).ok_or(Errno::ENOBUFS)
}

/// `*mtod(m, struct ip6_hdr *) = *ip6`, as [`store4`].
fn store6(m: &mut Mbuf, ip6: &Ip6Hdr) -> Result<(), Errno> {
    ip6_store(m, ip6).then_some(()).ok_or(Errno::ENOBUFS)
}

/// `ipsec_hdrsz(tdbp)`: the most bytes the SA adds to a packet, padding included, but for the
/// last byte of ESP's longest padding (`docs/OPENBSD_BUGS.md` row 820). `None` (the C's -1):
/// nothing says how many, for an SA without its algorithm or of another protocol.
pub(crate) fn ipsec_hdrsz(tdb: &Tdb, net: &NetReader<'_>) -> Option<usize> {
    let n = tdb.n.get(net);
    let own = match i32::from(n.tdb_sproto) {
        IPPROTO_IPIP => 0,
        IPPROTO_ESP => {
            let enc = n.tdb_encalgxform?;
            // The SPI, the sequence number and the IV; the authenticator; the padding.
            let udp = if tdb.has_flags(TDBF_UDPENCAP) {
                size_of::<Udphdr>()
            } else {
                0
            };
            let auth = n.tdb_authalgxform.map_or(0, |a| a.authsize);
            2 * size_of::<u32>()
                + usize::from(n.tdb_ivlen)
                + udp
                + usize::from(auth)
                + usize::from(enc.blocksize.max(4))
        }
        IPPROTO_AH => {
            let auth = n.tdb_authalgxform?;
            AH_FLENGTH + size_of::<u32>() + usize::from(auth.authsize)
        }
        _ => return None,
    };

    if !tdb.has_flags(TDBF_TUNNELING) && !tdb.has_flags(TDBF_USEDTUNNEL) {
        return Some(own);
    }
    let outer = match n.tdb_dst.sa_family() {
        AF_INET => size_of::<Ip>(),
        AF_INET6 => size_of::<Ip6Hdr>(),
        _ => 0,
    };
    Some(own + outer)
}

/// `ipsec_adjust_mtu(m, mtu)`: `mtu` is what the way out takes of `m`, which its tags say the
/// SAs made: each SA, the last one applied first, learns what it may be given for the packet
/// to fit, and for how long to believe it. It stops at an SA that is gone or whose size
/// nothing says.
pub(crate) fn ipsec_adjust_mtu(m: &Mbuf, mut mtu: u32, net: &NetHeld<'_>) {
    let r = net.reader();
    let mut from = None;
    while let Some(tag) = m_tag_find(m, PACKET_TAG_IPSEC_OUT_DONE, from) {
        from = Some(tag);
        let Some(id) = pod::at::<TdbIdent>(&tag.bytes(), 0) else {
            return;
        };
        let Some(tdb) = gettdb(&r, id.rdomain, id.spi, &id.dst, id.proto) else {
            return;
        };
        let Some(adjust) = ipsec_hdrsz(&tdb, &r) else {
            return;
        };

        // As the C: an MTU smaller than the headers wraps, and limits nothing.
        mtu = mtu.wrapping_sub(adjust as u32);
        tdb.tdb_mtu.store(mtu, Ordering::Relaxed);
        let life = i64::from(IP_MTUDISC_TIMEOUT.load(Ordering::Relaxed));
        tdb.tdb_mtutimeout
            .store(gettime() + life, Ordering::Relaxed);
    }
}

// What `ip_output.c`'s `ip_output_ipsec_*` and `ip6_output.c`'s `ip6_output_ipsec_*` have the
// same, line for line in the C.

/// The loop detection of both lookups: whether the tags of `m` say `tdb` protected it already.
pub(crate) fn ipsec_out_done(m: &Mbuf, tdb: &Tdb, net: &NetReader<'_>) -> bool {
    let id = tdb.ident(tdb.n.get(net));
    let mut from = None;
    while let Some(tag) = m_tag_find(m, PACKET_TAG_IPSEC_OUT_DONE, from) {
        if pod::at::<TdbIdent>(&tag.bytes(), 0) == Some(id) {
            return true;
        }
        from = Some(tag);
    }
    false
}

/// The packet filter on the enc(4) interface of `tdb`, which `m` of family `af` leaves by:
/// the packet as pf left it and the interface, `None` when pf took the packet. `EACCES`: pf
/// refuses it, or the SA's interface is not there.
///
/// `PF_TAG_REROUTE` handling or not... The packet is entering IPsec, so the routing is already
/// overruled by the IPsec policy.
pub(crate) fn ipsec_out_filter(
    m: MbufBox,
    tdb: &Tdb,
    af: SaFamily,
    fwd: bool,
    net: &NetHeld<'_>,
) -> Result<Option<(MbufBox, &'static Ifnet)>, Errno> {
    let encif = {
        let r = net.reader();
        enc_getif(&r, tdb.tdb_rdomain, tdb.n.get(&r).tdb_tap).ok_or(Errno::EACCES)?
    };
    let dir = if fwd { PF_FWD } else { PF_OUT };
    match pf_test_net(af, dir, encif, m, net) {
        (PF_PASS, left) => Ok(left.map(|m| (m, encif))),
        _ => Err(Errno::EACCES),
    }
}

/// The segment size to chop the TSO packet `m` by, if its segments are to go through `tdb`.
pub(crate) fn ipsec_out_mss(m: &Mbuf, tdb: &Tdb) -> Option<u32> {
    let ph = m.m_pkthdr();
    let mss = u32::from(ph.ph_mss.get());
    let tso = ph.csum_flags.get() & M_TCP_TSO != 0;
    (tso && mss <= tdb.tdb_mtu.load(Ordering::Relaxed)).then_some(mss)
}

/// Whether the way behind `tdb` is known, and not for too long, to take less than `len` bytes.
pub(crate) fn ipsec_out_exceeds(tdb: &Tdb, len: u32) -> bool {
    let mtu = tdb.tdb_mtu.load(Ordering::Relaxed);
    mtu != 0 && len > mtu && tdb.tdb_mtutimeout.load(Ordering::Relaxed) > gettime()
}

/// The end of both sends: `m`, chopped into segments of `mss` bytes if that is given, else
/// with its checksums done, goes through `tdb` a packet at a time. The first failure drops
/// what is left and is counted once.
pub(crate) fn ipsec_out_apply(
    mut m: MbufBox,
    tdb: &Tdb,
    af: SaFamily,
    encif: &'static Ifnet,
    mss: Option<u32>,
    net: &NetHeld<'_>,
) -> Result<(), Errno> {
    // Clear these -- they'll be set in the recursive invocation as needed.
    m.m_flags().set(m.flags() & !(M_MCAST | M_BCAST));

    let mut ml = MbufList::new();
    let mut done = Ok(());
    if let Some(mss) = mss {
        done = tcp_softtso_chop(&mut ml, m, encif, mss);
    } else {
        let flags = &m.m_pkthdr().csum_flags;
        flags.set(flags.get() & !M_TCP_TSO);
        if af == AF_INET {
            in_proto_cksum_out(&mut m, Some(encif));
        } else {
            in6_proto_cksum_out(&mut m, Some(encif));
        }
        ml_enqueue(&mut ml, m);
    }

    if done.is_ok() {
        kernel_lock();
        while let Some(m) = ml_dequeue(&mut ml) {
            // Callee frees mbuf
            done = ipsp_process_packet(m, tdb, i32::from(af), false, IPSP_DF_INHERIT, net);
            if done.is_err() {
                break;
            }
        }
        kernel_unlock();
    }

    if done.is_err() {
        ml_purge(&mut ml);
        ipsec_out_dropped(tdb);
    } else if mss.is_some() {
        tcpstat_inc(TcpstatCounters::TcpsOutswtso);
    }
    done
}

/// An outgoing packet of `tdb` counted as dropped.
pub(crate) fn ipsec_out_dropped(tdb: &Tdb) {
    ipsecstat_inc(IpsecCounters::IpsecOdrops);
    tdbstat_inc(tdb, TdbCounters::TdbOdrops);
}

/// The MTU `tdb` learnt stored in the host route to the packet's destination: `ro`'s if it is
/// one, else what `clone` makes. `ro` is then looked up again in the table `rtableid`, for the
/// next packet to find the route that knows. `Err`: `clone`'s, nothing stored.
pub(crate) fn ipsec_out_pmtu<E>(
    tdb: &Tdb,
    ro: &mut Route,
    rtableid: u32,
    net: &NetHeld<'_>,
    clone: impl FnOnce() -> Result<Option<PoolArc<Rtentry>>, E>,
) -> Result<(), E> {
    let mtu = tdb.tdb_mtu.load(Ordering::Relaxed);
    if let Some(rt) = ro.rt().filter(|rt| rt.rt_flags.isset(RTF_HOST)) {
        rt.rt_mtu().store(mtu, Ordering::Relaxed);
    } else {
        let Some(rt) = clone()? else {
            return Ok(());
        };
        rt.rt_mtu().store(mtu, Ordering::Relaxed);
    }
    if ro.take_rt().is_some() {
        ro.ro_tableid = rtableid;
        ro.ro_rt = rtalloc(ro.dst(), RT_RESOLVE, rtableid, net);
    }
    Ok(())
}

/// What the tests of IPsec's output share, here and beside `ip_output` and `ip6_output`: an
/// interface that keeps what is sent on it, SAs of a transform that changes a packet in a way
/// a test can predict, and the calls under the locks the C makes them with.
#[cfg(test)]
pub(crate) mod testout {
    use core::sync::atomic::Ordering;

    use std::boxed::Box;
    use std::cell::{Cell, RefCell};
    use std::sync::{Mutex, MutexGuard};
    use std::vec::Vec;

    use hal::mem::malloc::M_NOWAIT;
    use hal::mem::pod;
    use hal::mem::pool::{PR_WAITOK, PoolArc};
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::{NETLOCK, NetHeld, NetReader, NetWriter};
    use sysdefs::base::errno::Errno;
    use sysdefs::base::types::SaFamily;
    use sysdefs::net::if_::{IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_UP};
    use sysdefs::net::route::{
        RTAX_DST, RTAX_GATEWAY, RTAX_NETMASK, RTF_GATEWAY, RTF_STATIC, RTF_UP, RTM_ADD,
    };
    use sysdefs::net::socket::{AF_INET, PF_KEY};
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::{IPPROTO_ESP, InAddr, SockaddrIn};
    use sysdefs::netinet::ip_ipsp::{
        IPSP_DIRECTION_IN, IPSP_DIRECTION_OUT, SENT_IP4, SENT_IP6, SENT_LEN, SockaddrEncap,
        SockaddrUnion, TdbIdent, XF_ESP,
    };
    use sysdefs::netinet6::in6::In6Addr;

    use crate::net::if_::{IFNETLIST, if_alloc_sadl, test_ifnet_with};
    use crate::net::if_enc::{ENC_CLONER, enc_getif};
    use crate::net::if_var::{Cloner, Ifnet, NetDriver};
    use crate::net::mbuf::{
        Mbuf, MbufBox, PACKET_TAG_IPSEC_IN_DONE, PACKET_TAG_IPSEC_OUT_DONE, m_copyback, m_makespace,
    };
    use crate::net::mbuf2::{m_tag_first, m_tag_get, m_tag_next, m_tag_prepend};
    use crate::net::pf::pf_test::testverdict;
    use crate::net::proto::SockaddrView;
    use crate::net::route::{RT_RESOLVE, RtAddrinfo, Rtentry, rt_plentosa, rtalloc, rtrequest};
    use crate::net::rtable::SaCopy;
    use crate::netinet::ip_ipsp::{IpoN, IpsecInit, IpsecPolicy, IpsecXform, Tdb, TdbN, testipsec};
    use crate::netinet::ip_spd::{IPSEC_POLICY_POOL, ipsec_policy_insert};
    use crate::netinet::ip_var::ip_mtudisc;
    use crate::netinet6::in6::sin6_of;
    use crate::netinet6::in6::tests::a6;

    /// A packet as the interface got it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Sent {
        pub(crate) bytes: Vec<u8>,
        /// The family of the destination it was sent to.
        pub(crate) family: u8,
        /// `(spi, proto)` of its `PACKET_TAG_IPSEC_OUT_DONE` tags, the last SA applied first.
        pub(crate) done: Vec<(u32, u8)>,
        /// pf's tag and the routing table.
        pub(crate) tag: u16,
        pub(crate) rtableid: u32,
        pub(crate) flags: u16,
    }

    /// The driver of [`wire`].
    pub(crate) struct Wire {
        sent: Mutex<Vec<Sent>>,
    }

    impl Wire {
        /// What was sent since the last call.
        pub(crate) fn take(&self) -> Vec<Sent> {
            core::mem::take(&mut *self.sent.lock().expect("sent"))
        }

        /// The one packet sent since the last call.
        pub(crate) fn one(&self) -> Sent {
            let mut v = self.take();
            assert_eq!(v.len(), 1, "one packet sent");
            v.remove(0)
        }
    }

    impl NetDriver for Wire {
        fn ioctl(&self, ifp: &'static Ifnet, _cmd: u64, _d: &mut [u8]) -> Result<(), Errno> {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP | IFF_RUNNING);
            Ok(())
        }

        fn output(
            &self,
            _ifp: &'static Ifnet,
            m: MbufBox,
            dst: SockaddrView<'_>,
            _rt: Option<&Rtentry>,
            _net: &NetHeld<'_>,
        ) -> Result<(), Errno> {
            let ph = m.m_pkthdr();
            self.sent.lock().expect("sent").push(Sent {
                bytes: bytes(&m),
                family: dst.family(),
                done: idents(&m)
                    .iter()
                    .map(|i| (u32::from_be(i.spi), i.proto))
                    .collect(),
                tag: ph.pf.tag.get(),
                rtableid: ph.ph_rtableid.get(),
                flags: m.flags(),
            });
            Ok(())
        }
    }

    /// The bytes of a packet.
    pub(crate) fn bytes(m: &Mbuf) -> Vec<u8> {
        crate::netinet::ip_input::tests::bytes(m)
    }

    /// The SAs a packet's tags say were applied to it, the last one first.
    pub(crate) fn idents(m: &Mbuf) -> Vec<TdbIdent> {
        let mut v = Vec::new();
        let mut t = m_tag_first(m);
        while let Some(tag) = t {
            if tag.m_tag_id.get() == PACKET_TAG_IPSEC_OUT_DONE {
                assert_eq!(usize::from(tag.m_tag_len.get()), size_of::<TdbIdent>());
                v.push(pod::at::<TdbIdent>(&tag.bytes(), 0).expect("a tdb_ident"));
            }
            t = m_tag_next(m, tag);
        }
        v
    }

    /// `m` tagged as protected by `tdb`.
    pub(crate) fn tag_done(m: &mut MbufBox, tdb: &Tdb) {
        let id = sending(|net| tdb.ident(tdb.n.get(&net.reader())));
        tag_ident(m, &id);
    }

    /// `m` tagged as protected by the SA `id`.
    pub(crate) fn tag_ident(m: &mut MbufBox, id: &TdbIdent) {
        tag(m, PACKET_TAG_IPSEC_OUT_DONE, id);
    }

    /// `m` marked as opened by the SA `id`.
    pub(crate) fn tag_in(m: &mut MbufBox, id: &TdbIdent) {
        tag(m, PACKET_TAG_IPSEC_IN_DONE, id);
    }

    fn tag(m: &mut MbufBox, what: u16, id: &TdbIdent) {
        let len = size_of::<TdbIdent>() as i32;
        let mut t = m_tag_get(what, len, M_NOWAIT).expect("a tag");
        assert!(pod::put(t.data_mut(), 0, id));
        m_tag_prepend(m, t);
    }

    /// The internet's fixture, then IPsec's under its turn, the administrator's switches as
    /// the kernel boots with them.
    pub(crate) fn setup() -> (testipsec::Turn, MutexGuard<'static, ()>) {
        // Before the others: it takes the clock's lock, which ND's fixture holds as it waits
        // for the memory's.
        testipsec::clock();
        let g = crate::netinet::ip_input::tests::setup();
        let t = testipsec::setup_held(&g);
        ip_mtudisc.store(1, Ordering::Relaxed);
        FAIL.set(None);
        calls();
        seen();
        testverdict::answer(None);
        (t, g)
    }

    /// Path MTU discovery as the administrator has it, for one test: on again when it ends.
    pub(crate) struct MtuDisc;

    impl MtuDisc {
        pub(crate) fn set(&self, on: i32) {
            ip_mtudisc.store(on, Ordering::Relaxed);
        }
    }

    impl Drop for MtuDisc {
        fn drop(&mut self) {
            self.set(1);
        }
    }

    /// An interface of MTU `mtu` with 10.0.2.15/24 and 2001:db8::1/64, and its driver.
    pub(crate) fn wire(mtu: u32) -> (&'static Ifnet, &'static Wire) {
        let d: &'static Wire = Box::leak(Box::new(Wire {
            sent: Mutex::new(Vec::new()),
        }));
        let ifp = test_ifnet_with(b"wir0", d);
        ifp.if_flags
            .set(IFF_UP | IFF_RUNNING | IFF_BROADCAST | IFF_MULTICAST);
        ifp.if_mtu.set(mtu);
        if_alloc_sadl(ifp);
        {
            let _w = NETLOCK.write();
            IFNETLIST.insert_tail(ifp);
        }
        let mut r = [0u8; 64];
        let sin = |b: [u8; 4]| SockaddrIn {
            sin_len: 16,
            sin_family: AF_INET,
            sin_addr: InAddr {
                s_addr: u32::from_ne_bytes(b),
            },
            ..SockaddrIn::default()
        };
        assert!(pod::put(&mut r, 16, &sin([10, 0, 2, 15])));
        assert!(pod::put(&mut r, 48, &sin([255, 255, 255, 0])));
        crate::netinet::in_::in_ioctl(SIOCAIFADDR, &mut r, Some(ifp), true).expect("an address");
        crate::netinet6::in6::tests::add(ifp, a6("2001:db8::1"), 64).expect("an address");
        let _ = d.take();
        (ifp, d)
    }

    /// `ifconfig enc<unit> create`.
    pub(crate) fn enc(unit: u32) -> &'static Ifnet {
        kernel_lock();
        let made = ENC_CLONER.create(unit as i32);
        kernel_unlock();
        assert_eq!(made, Ok(()));
        sending(|net| enc_getif(&net.reader(), 0, unit)).expect("the interface")
    }

    /// `route add -net <dst>/<plen> <gw>`: over the interface `gw` is on.
    pub(crate) fn route_add(dst: &SockaddrUnion, plen: u32, gw: &SockaddrUnion) {
        let mut mask = SaCopy::zeroed();
        let mask = rt_plentosa(dst.sa_family(), Some(plen), &mut mask);
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock's witness");
        let near = rtalloc(view(gw), RT_RESOLVE, 0, &net).expect("the gateway is near");
        let r = net.reader();
        let mut info = RtAddrinfo::new();
        info.rti_info[RTAX_DST] = Some(view(dst));
        info.rti_info[RTAX_NETMASK] = mask;
        info.rti_info[RTAX_GATEWAY] = Some(view(gw));
        info.rti_ifa = near.ifa(&r);
        info.rti_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
        rtrequest(RTM_ADD, &mut info, 0, None, 0, &net).expect("a route");
    }

    /// `su` as the routing table takes a destination.
    pub(crate) fn view(su: &SockaddrUnion) -> SockaddrView<'_> {
        SockaddrView::new(su.sa_bytes()).expect("a socket address")
    }

    /// A policy of type `ty` for ESP to `gw`, for every packet of `af` sent.
    pub(crate) fn policy(af: SaFamily, ty: u8, gw: SockaddrUnion) -> PoolArc<IpsecPolicy> {
        policy_of(IPSP_DIRECTION_OUT, af, None, ty, gw)
    }

    /// As [`policy`], for every packet of `af` received, from `gw`.
    pub(crate) fn policy_in(af: SaFamily, ty: u8, gw: SockaddrUnion) -> PoolArc<IpsecPolicy> {
        policy_of(IPSP_DIRECTION_IN, af, None, ty, gw)
    }

    /// A policy of type `ty` for every packet received from the host `src`.
    pub(crate) fn policy_from(src: SockaddrUnion, ty: u8) -> PoolArc<IpsecPolicy> {
        policy_of(IPSP_DIRECTION_IN, src.sa_family(), Some(src), ty, src)
    }

    fn policy_of(
        dir: u8,
        af: SaFamily,
        src: Option<SockaddrUnion>,
        ty: u8,
        gw: SockaddrUnion,
    ) -> PoolArc<IpsecPolicy> {
        let (mut addr, mut mask) = (SockaddrEncap::new(), SockaddrEncap::new());
        for (sen, dir) in [(&mut addr, dir), (&mut mask, 0xff)] {
            sen.set_sen_len(SENT_LEN as u8);
            sen.set_sen_family(PF_KEY);
            if af == AF_INET {
                sen.set_sen_type(SENT_IP4);
                sen.set_sen_direction(dir);
            } else {
                sen.set_sen_type(SENT_IP6);
                sen.set_sen_ip6_direction(dir);
            }
        }
        match src {
            Some(src) if af == AF_INET => {
                addr.set_sen_ip_src(src.sin_addr());
                mask.set_sen_ip_src(InAddr { s_addr: u32::MAX });
            }
            Some(src) => {
                addr.set_sen_ip6_src(src.sin6_addr());
                mask.set_sen_ip6_src(In6Addr::new([0xff; 16]));
            }
            None => {}
        }
        let n = IpoN {
            ipo_src: SockaddrUnion::new(),
            ipo_dst: gw,
            ipo_flags: 0,
            ipo_type: ty,
            ipo_sproto: IPPROTO_ESP as u8,
            ipo_ids: None,
        };
        let ipo = IPSEC_POLICY_POOL
            .get_homed(PR_WAITOK, || IpsecPolicy::new(addr, mask, 0, n))
            .expect("a policy");
        writing(|w| ipsec_policy_insert(w, ipo.clone())).expect("in the SPD");
        ipo
    }

    /// The IPv6 address `a` as a `sockaddr_in6`.
    pub(crate) fn su6(a: &str) -> SockaddrUnion {
        SockaddrUnion::from_sin6(&sin6_of(a6(a)))
    }

    /// `f` with the net lock written and its cells' writer.
    pub(crate) fn writing<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock's witness");
        f(&mut net.writer())
    }

    /// `f` with the net lock read and the kernel lock held, as `ip_output` calls IPsec.
    pub(crate) fn sending<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
        let w = NETLOCK.read();
        kernel_lock();
        let r = f(&NetHeld::of(&w).expect("the net lock's witness"));
        kernel_unlock();
        r
    }

    /// An SA `spi` of `sproto` from `src` to `dst` with the transform [`Double`], on no table.
    pub(crate) fn sa(
        spi: u32,
        src: SockaddrUnion,
        dst: SockaddrUnion,
        sproto: i32,
    ) -> PoolArc<Tdb> {
        writing(|w| {
            let tdb = testipsec::sa(w, spi, src, dst, sproto);
            tdb.n.get_mut(w).tdb_xform = Some(&DOUBLE);
            tdb
        })
    }

    /// Changes what PF_KEY writes in `tdb`.
    pub(crate) fn edit(tdb: &Tdb, f: impl FnOnce(&mut TdbN)) {
        writing(|w| f(tdb.n.get_mut(w)));
    }

    /// A transform that puts four bytes, [`ADDED`], where the C puts ESP's or AH's header, and
    /// writes the SA's protocol where it was told the old one is.
    pub(crate) struct Double;

    /// What [`Double`] adds to a packet.
    pub(crate) const ADDED: [u8; 4] = [0xdb, 0x2c, 0x6c, 0xbd];

    pub(crate) static DOUBLE: Double = Double;

    std::thread_local! {
        /// The calls of `xf_output` on this thread: the SPI, `skip` and `protoff`.
        static CALLS: RefCell<Vec<(u32, i32, i32)>> = const { RefCell::new(Vec::new()) };
        /// A packet is refused after so many, with this errno.
        static FAIL: Cell<Option<(u32, Errno)>> = const { Cell::new(None) };
        /// `csum_flags` and `m_flags` of the packets `xf_output` got on this thread.
        static SEEN: RefCell<Vec<(u16, u16)>> = const { RefCell::new(Vec::new()) };
    }

    /// The calls of the transform since the last call of this.
    pub(crate) fn calls() -> Vec<(u32, i32, i32)> {
        CALLS.with(|c| core::mem::take(&mut *c.borrow_mut()))
    }

    /// The transform refuses its next packet with `EINVAL`.
    pub(crate) fn refuse_next() {
        refuse_after(0, Errno::EINVAL);
    }

    /// The transform refuses with `error` the packet after the next `n`.
    pub(crate) fn refuse_after(n: u32, error: Errno) {
        FAIL.set(Some((n, error)));
    }

    /// The checksum flags and the mbuf flags of the packets the transform got since the last
    /// call of this.
    pub(crate) fn seen() -> Vec<(u16, u16)> {
        SEEN.with(|c| core::mem::take(&mut *c.borrow_mut()))
    }

    impl IpsecXform for Double {
        fn xf_type(&self) -> u16 {
            XF_ESP
        }

        fn init(
            &self,
            net: &mut NetWriter<'_>,
            tdb: &Tdb,
            _ii: &IpsecInit<'_>,
        ) -> Result<(), Errno> {
            tdb.n.get_mut(net).tdb_xform = Some(&DOUBLE);
            Ok(())
        }

        fn zeroize(&self, _n: &mut TdbN) -> Result<(), Errno> {
            Ok(())
        }

        fn input(
            &self,
            m: MbufBox,
            _tdb: &Tdb,
            _skip: i32,
            _protoff: i32,
            _net: &NetReader<'_>,
        ) -> Option<MbufBox> {
            Some(m)
        }

        fn output(
            &self,
            mut m: MbufBox,
            tdb: &Tdb,
            skip: i32,
            protoff: i32,
            net: &NetReader<'_>,
        ) -> Result<MbufBox, Errno> {
            let n = tdb.n.get(net);
            CALLS.with(|c| {
                c.borrow_mut()
                    .push((u32::from_be(n.tdb_spi), skip, protoff));
            });
            SEEN.with(|c| {
                c.borrow_mut()
                    .push((m.m_pkthdr().csum_flags.get(), m.flags()));
            });
            match FAIL.take() {
                Some((0, error)) => return Err(error),
                Some((n, error)) => FAIL.set(Some((n - 1, error))),
                None => {}
            }
            let (mi, off) = m_makespace(&mut m, skip, 4).ok_or(Errno::ENOBUFS)?;
            assert!(pod::put(
                mi.data_mut().expect("writable"),
                off as usize,
                &ADDED
            ));
            m_copyback(
                &mut m,
                protoff,
                &[n.tdb_sproto],
                sysdefs::net::mbuf::M_DONTWAIT,
            )?;
            Ok(m)
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for IPsec's output over a transform that adds four known bytes and an
    // interface that keeps what it is given: each refusal with its errno, when a packet gets
    // an outer header and what `IP_DF` it has, where the transform is told to work behind
    // IPv6's extension headers (against a reference walk), the UDP encapsulation, the tag, the
    // counters and the routing domain of what is sent, IPComp's packets too short to
    // compress, bundles, who counts a failure, the size of an SA's headers and the MTU each
    // SA of a packet learns. Then the lookups and the sends of `ip_output.rs` and
    // `ip6_output.rs`, each test over both: the loop detection, pf's say, the flags and
    // checksums, the chop, the MTU of the path and the route that learns it.

    use std::boxed::Box;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    use hal::mem::malloc::M_WAITOK;
    use hal::mem::pool::PoolArc;
    use sysdefs::net::pfvar::{PF_DROP, PF_TAG_NAME_SIZE};
    use sysdefs::net::route::{RTF_DYNAMIC, RTV_MTU};
    use sysdefs::netinet::in_::{IPPROTO_DONE, IPPROTO_IPIP, IPPROTO_IPV6, IPPROTO_TCP};
    use sysdefs::netinet::ip_ipsp::{
        IPSP_DENY, IPSP_DF_OFF, IPSP_IDENTITY_FQDN, IPSP_IPSEC_DONTACQ, IPSP_IPSEC_REQUIRE,
        SockaddrUnion,
    };
    use sysdefs::netinet6::ip6_var::Ip6statCounters;

    use super::testout::{
        ADDED, MtuDisc, bytes, calls, edit, enc, idents, policy, policy_in, refuse_after,
        refuse_next, route_add, sa, seen, sending, setup, su6, tag_done, tag_ident, wire, writing,
    };
    use super::*;
    use crate::crypto::xform::{
        AuthHash, EncXform, auth_hash_gmac_aes_128 as GMAC, auth_hash_hmac_sha1_96 as SHA1,
        auth_hash_hmac_sha2_256_128 as SHA2_256, auth_hash_hmac_sha2_512_256 as SHA2_512,
        enc_xform_3des as TDES, enc_xform_aes as AES, enc_xform_aes_gcm as GCM,
        enc_xform_null as NULL,
    };
    use crate::net::mbuf::{MBUFPL, m_copyback, m_copym};
    use crate::net::pf::pf_test::testverdict;
    use crate::net::pf::tag::{pf_tag_test_setup, pf_tagname2tag};
    use crate::netinet::ip_ah::AHCOUNTERS;
    use crate::netinet::ip_esp::ESPCOUNTERS;
    use crate::netinet::ip_input::tests::{G, cksum, header, ips, packet};
    use crate::netinet::ip_input::{ip_forwarding, ip_input_if};
    use crate::netinet::ip_ipcomp::IPCOMPCOUNTERS;
    use crate::netinet::ip_ipip::IPE4;
    use crate::netinet::ip_ipsp::IpsecLevel;
    use crate::netinet::ip_ipsp::testipsec::su;
    use crate::netinet::ip_ipsp::{
        IPSEC_COUNTERS, IpsecId, IpsecIdsNew, ipsp_ids_insert, ipsp_ids_lookup, puttdb, tdb_bundle,
        tdb_delete, tdb_set_tag,
    };
    use crate::netinet::ip_output::{ip_output, ip_output_ipsec_lookup, ip_output_ipsec_send};
    use crate::netinet::ip_spd::SpdError;
    use crate::netinet::ip_spd::ipsec_delete_policy;
    use crate::netinet::ip_var::IpstatCounters;
    use crate::netinet::tcp_var::TCPCOUNTERS;
    use crate::netinet6::in6::tests::a6;
    use crate::netinet6::in6_proto::testsw6;
    use crate::netinet6::ip6_input::ip6_input_if;
    use crate::netinet6::ip6_output::{ip6_output, ip6_output_ipsec_lookup, ip6_output_ipsec_send};
    use crate::netinet6::ip6_var::{IP6_FORWARDING, IP6COUNTERS};
    use crate::testutil::fail_pool;
    use sysdefs::net::mbuf::{M_COPYALL, M_DONTWAIT, M_IPV6_DF_OUT, M_TCP_CSUM_OUT};

    const INET6: i32 = AF_INET6 as i32;
    /// Our address, the peer's gateway and a host behind it.
    const US: u32 = 0x0a00_020f;
    const GW: u32 = 0x0a00_0202;
    const FAR: u32 = 0xc0a8_0909;

    /// An IPv4 packet from us to `dst` with `off` for its `ip_off` and `payload`.
    fn v4(dst: u32, off: u16, payload: &[u8]) -> Vec<u8> {
        let len = (20 + payload.len()) as u16;
        let mut h = header(0x45, len, 7, off, IPPROTO_TCP as u8, 0x10);
        h[12..16].copy_from_slice(&US.to_be_bytes());
        h[16..20].copy_from_slice(&dst.to_be_bytes());
        h[10..12].fill(0);
        let sum = cksum(&h);
        h[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut b = h.to_vec();
        b.extend_from_slice(payload);
        b
    }

    /// An IPv6 packet from 2001:db8::1 to `dst` whose first header after IPv6's is `nxt`.
    fn v6(dst: &str, nxt: i32, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0x60, 0, 0, 0];
        b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        b.extend_from_slice(&[nxt as u8, 64]);
        b.extend_from_slice(&a6("2001:db8::1").s6_addr);
        b.extend_from_slice(&a6(dst).s6_addr);
        b.extend_from_slice(payload);
        b
    }

    /// `ipsp_process_packet` on the packet `b`, its first 20 bytes in its first mbuf.
    fn process(b: &[u8], tdb: &Tdb, af: i32, setdf: i32) -> Result<(), Errno> {
        let m = packet(b, 20);
        sending(|net| ipsp_process_packet(m, tdb, af, false, setdf, net))
    }

    fn esp(c: EspstatCounters) -> u64 {
        ESPCOUNTERS.read()[c as usize]
    }

    fn ipsec(c: IpsecCounters) -> u64 {
        IPSEC_COUNTERS.read()[c as usize]
    }

    /// An SA of ESP from us to the gateway.
    fn esp4(spi: u32) -> PoolArc<Tdb> {
        sa(spi, su(US), su(GW), IPPROTO_ESP)
    }

    /// As [`esp4`] over IPv6.
    fn esp6(spi: u32) -> PoolArc<Tdb> {
        sa(spi, su6("2001:db8::1"), su6("2001:db8::2"), IPPROTO_ESP)
    }

    /// An IPv4 header read back: its length and its sum are right.
    fn check4(b: &[u8]) {
        assert_eq!(usize::from(u16::from_be_bytes([b[2], b[3]])), b.len());
        assert_eq!(cksum(&b[..20]), 0, "the header's checksum");
    }

    #[test]
    fn an_sa_that_may_not_be_used_drops_the_packet() {
        let _g = setup();
        let (_, d) = wire(1500);
        let p = v4(GW, 0, &[1; 30]);
        let mbufs = MBUFPL.nout();
        let mut other = su(GW);
        other.set_sa_family(99);
        let refused = |tdb: &Tdb, error, what: &str| {
            assert_eq!(
                process(&p, tdb, INET, IPSP_DF_INHERIT),
                Err(error),
                "{what}"
            );
            assert!(calls().is_empty() && d.take().is_empty(), "{what}");
            assert_eq!(tdb.tdb_first_use.load(Ordering::Relaxed), 0, "{what}");
            assert_eq!(MBUFPL.nout(), mbufs, "{what}: freed");
        };

        for (proto, enable, what) in [
            (IPPROTO_ESP, &ESP_ENABLE, "ESP"),
            (IPPROTO_AH, &AH_ENABLE, "AH"),
            (IPPROTO_IPCOMP, &IPCOMP_ENABLE, "IPComp"),
        ] {
            let tdb = sa(1, su(US), su(GW), proto);
            // The switch comes before the invalid SA.
            tdb.lock().set_flags(TDBF_INVALID);
            enable.store(0, Ordering::Relaxed);
            refused(&tdb, Errno::EHOSTUNREACH, what);
            enable.store(1, Ordering::Relaxed);
            refused(&tdb, Errno::ENXIO, what);
            tdb.lock().clr_flags(TDBF_INVALID);
            assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Ok(()), "{what}");
            assert_eq!((calls().len(), d.take().len()), (1, 1), "{what}");
        }

        let tdb = esp4(2);
        edit(&tdb, |n| n.tdb_xform = None);
        tdb.lock().set_flags(TDBF_INVALID);
        refused(
            &tdb,
            Errno::EHOSTUNREACH,
            "no transform, before the invalid SA",
        );
        let tdb = sa(3, su(US), other, IPPROTO_ESP);
        refused(&tdb, Errno::EPFNOSUPPORT, "another family");
        tdb.lock().set_flags(TDBF_INVALID);
        refused(&tdb, Errno::ENXIO, "the invalid SA before its family");
    }

    #[test]
    fn a_packet_for_the_sa_s_own_end_goes_in_transport_mode() {
        let _g = setup();
        let (_, d) = wire(1500);
        let before = [
            ipsec(IpsecCounters::IpsecOpackets),
            ipsec(IpsecCounters::IpsecObytes),
            ipsec(IpsecCounters::IpsecOuncompbytes),
        ];

        let tdb = esp4(0x101);
        let p = v4(GW, 0, &[7; 30]);
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(0x101, 20, 9)]);
        let s = d.one();
        check4(&s.bytes);
        assert_eq!(s.bytes[9], IPPROTO_ESP as u8);
        assert_eq!([&s.bytes[..2], &s.bytes[4..9]], [&p[..2], &p[4..9]]);
        assert_eq!(s.bytes[12..20], p[12..20]);
        assert_eq!([&s.bytes[20..24], &s.bytes[24..]], [&ADDED[..], &p[20..]]);
        assert_eq!(
            (s.family, s.done),
            (AF_INET, vec![(0x101, IPPROTO_ESP as u8)])
        );
        assert!(!tdb.has_flags(TDBF_USEDTUNNEL));
        assert_ne!(tdb.tdb_first_use.load(Ordering::Relaxed), 0);
        assert_ne!(tdb.tdb_last_used.load(Ordering::Relaxed), 0);
        let counted = |tdb: &Tdb| {
            [
                TdbCounters::TdbOpackets,
                TdbCounters::TdbObytes,
                TdbCounters::TdbOuncompbytes,
            ]
            .map(|c| tdb.counter(c))
        };
        assert_eq!(counted(&tdb), [1, 54, 50]);

        // An SA without an address (a policy's to whoever the packet is for) as well.
        let tdb = sa(0x102, su(US), su(0), IPPROTO_AH);
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(0x102, 20, 9)]);
        assert_eq!(d.one().bytes[9], IPPROTO_AH as u8);

        let tdb = esp6(0x103);
        let p = v6("2001:db8::2", IPPROTO_TCP, &[7; 30]);
        assert_eq!(process(&p, &tdb, INET6, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(0x103, 40, 6)]);
        let s = d.one();
        assert_eq!(s.family, AF_INET6);
        assert_eq!(s.bytes[4..7], [0, 34, IPPROTO_ESP as u8]);
        assert_eq!([&s.bytes[..4], &s.bytes[7..40]], [&p[..4], &p[7..40]]);
        assert_eq!([&s.bytes[40..44], &s.bytes[44..]], [&ADDED[..], &p[40..]]);
        assert_eq!(counted(&tdb), [1, 74, 70]);
        let tdb = sa(0x104, su6("2001:db8::1"), su6("::"), IPPROTO_ESP);
        assert_eq!(process(&p, &tdb, INET6, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(0x104, 40, 6)]);

        let after = [
            ipsec(IpsecCounters::IpsecOpackets),
            ipsec(IpsecCounters::IpsecObytes),
            ipsec(IpsecCounters::IpsecOuncompbytes),
        ];
        let gain: Vec<u64> = after.iter().zip(before).map(|(a, b)| a - b).collect();
        assert_eq!(gain, [4, 54 * 2 + 74 * 2, 50 * 2 + 70 * 2]);
    }

    /// What asks for an outer header.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Why {
        /// The SA's end is another host.
        Elsewhere,
        /// The SA says so (`TDBF_TUNNELING`).
        Flag,
        /// The SA is IP in IP.
        IpIp,
    }

    #[test]
    fn a_tunnel_puts_the_packet_behind_a_header_to_the_gateway() {
        let _g = setup();
        let (_, d) = wire(1500);
        for (af, oaf) in [(INET, INET), (INET, INET6), (INET6, INET), (INET6, INET6)] {
            for why in [Why::Elsewhere, Why::Flag, Why::IpIp] {
                if why != Why::Elsewhere && af != oaf {
                    continue;
                }
                let tdb = match (oaf == INET, why) {
                    (true, Why::IpIp) => sa(5, su(US), su(GW), IPPROTO_IPIP),
                    (true, _) => esp4(5),
                    (false, Why::IpIp) => {
                        sa(5, su6("2001:db8::1"), su6("2001:db8::2"), IPPROTO_IPIP)
                    }
                    (false, _) => esp6(5),
                };
                let there = why != Why::Elsewhere;
                // A wrong length and sum in the inner header: they are put right.
                let good = match (af == INET, there) {
                    (true, true) => v4(GW, 0x4000, &[3; 25]),
                    (true, false) => v4(FAR, 0x4000, &[3; 25]),
                    (false, true) => v6("2001:db8::2", IPPROTO_TCP, &[3; 25]),
                    (false, false) => v6("fd00::9", IPPROTO_TCP, &[3; 25]),
                };
                let mut p = good.clone();
                if af == INET {
                    p[2..4].fill(0xff);
                    p[10..12].fill(0xff);
                } else {
                    p[4..6].fill(0xff);
                }
                match why {
                    Why::Flag => tdb.lock().set_flags(TDBF_TUNNELING),
                    Why::IpIp => edit(&tdb, |n| n.tdb_xform = Some(&IPE4)),
                    Why::Elsewhere => {}
                }
                assert_eq!(process(&p, &tdb, af, IPSP_DF_INHERIT), Ok(()));

                let s = d.one();
                assert!(tdb.has_flags(TDBF_USEDTUNNEL));
                let hdr = if oaf == INET { 20 } else { 40 };
                let inner = if af == INET {
                    IPPROTO_IPIP
                } else {
                    IPPROTO_IPV6
                };
                let added = if why == Why::IpIp {
                    assert!(calls().is_empty(), "no transform for IP in IP");
                    0
                } else {
                    let at = if oaf == INET { 9 } else { 6 };
                    assert_eq!(calls(), [(5, hdr as i32, at)]);
                    assert_eq!(s.bytes[hdr..hdr + 4], ADDED);
                    4
                };
                let proto = if added == 0 { inner } else { IPPROTO_ESP };
                assert_eq!(s.bytes[hdr + added..], good, "{af} {oaf} {why:?}");
                if oaf == INET {
                    check4(&s.bytes);
                    assert_eq!(s.bytes[0], 0x45);
                    assert_eq!(s.bytes[8..10], [64, proto as u8]);
                    assert_eq!(s.bytes[12..16], US.to_be_bytes());
                    assert_eq!(s.bytes[16..20], GW.to_be_bytes());
                    // The inner IP_DF, which an IPv6 packet has no word for.
                    let df = if af == INET { 0x40 } else { 0 };
                    assert_eq!(s.bytes[6..8], [df, 0]);
                } else {
                    let plen = ((s.bytes.len() - 40) as u16).to_be_bytes();
                    assert_eq!(s.bytes[4..8], [plen[0], plen[1], proto as u8, 64]);
                    assert_eq!(s.bytes[8..24], a6("2001:db8::1").s6_addr);
                    assert_eq!(s.bytes[24..40], a6("2001:db8::2").s6_addr);
                }
                assert_eq!(usize::from(s.family), oaf as usize);
            }
        }
    }

    #[test]
    fn the_outer_ip_df_is_the_caller_s_or_the_packet_s() {
        let _g = setup();
        let (_, d) = wire(1500);
        let tdb = esp4(6);
        for (setdf, inner, want) in [
            (IPSP_DF_INHERIT, 0x4000, 0x40),
            (IPSP_DF_INHERIT, 0, 0),
            (IPSP_DF_ON, 0, 0x40),
            (IPSP_DF_ON, 0x4000, 0x40),
            (IPSP_DF_OFF, 0x4000, 0),
            (IPSP_DF_OFF, 0, 0),
        ] {
            assert_eq!(process(&v4(FAR, inner, &[1]), &tdb, INET, setdf), Ok(()));
            let s = d.one();
            assert_eq!(s.bytes[6], want, "{setdf} {inner:#x}");
            // The packet's own stays as it was.
            assert_eq!(s.bytes[24 + 6], (inner >> 8) as u8);
        }
        // IPv6 has none to inherit; a caller's still counts.
        let p = v6("fd00::9", IPPROTO_TCP, &[1]);
        assert_eq!(process(&p, &tdb, INET6, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(d.one().bytes[6], 0);
        assert_eq!(process(&p, &tdb, INET6, IPSP_DF_ON), Ok(()));
        assert_eq!(d.one().bytes[6], 0x40);
    }

    #[test]
    fn a_packet_that_does_not_hold_its_headers_is_refused() {
        let _g = setup();
        let (_, d) = wire(1500);
        let (four, six) = (esp4(7), esp6(7));
        let mbufs = MBUFPL.nout();
        let hbh = |len: u8, room: usize| {
            let mut p = vec![IPPROTO_TCP as u8, len];
            p.resize(room, 0);
            p
        };
        let mut long = v4(GW, 0, &[1; 30]);
        long[0] = 0x4f;
        // (the packet, the SA, the errno)
        let six_byte = v6("2001:db8::2", IPPROTO_HOPOPTS, &[6]);
        let cases: [(&str, Vec<u8>, &Tdb, i32, Errno); 6] = [
            (
                "19 bytes",
                v4(GW, 0, &[])[..19].to_vec(),
                &four,
                INET,
                Errno::ENOBUFS,
            ),
            (
                "39 bytes",
                v6("2001:db8::2", 6, &[])[..39].to_vec(),
                &six,
                INET6,
                Errno::ENOBUFS,
            ),
            ("options past the end", long, &four, INET, Errno::EINVAL),
            ("one byte of a header", six_byte, &six, INET6, Errno::EINVAL),
            (
                "a header past the end",
                v6("2001:db8::2", IPPROTO_HOPOPTS, &hbh(1, 15)),
                &six,
                INET6,
                Errno::EINVAL,
            ),
            (
                "no room for the second header",
                v6("2001:db8::2", IPPROTO_HOPOPTS, &{
                    let mut p = hbh(0, 9);
                    p[0] = IPPROTO_DSTOPTS as u8;
                    p
                }),
                &six,
                INET6,
                Errno::EINVAL,
            ),
        ];
        for (what, p, tdb, af, error) in cases {
            assert_eq!(process(&p, tdb, af, IPSP_DF_INHERIT), Err(error), "{what}");
            assert_eq!(MBUFPL.nout(), mbufs, "{what}: freed");
        }
        // No jumbogram support: an IPv6 packet too long for ip6_plen, before its outer header.
        let m = packet(&v6("fd00::9", IPPROTO_TCP, &[1; 9]), 40);
        m.m_pkthdr().len.set(40 + 65_536);
        let r = sending(|net| ipsp_process_packet(m, &six, INET6, false, IPSP_DF_INHERIT, net));
        assert_eq!(r, Err(Errno::ENXIO));
        assert!(calls().is_empty() && d.take().is_empty());
        assert_eq!(MBUFPL.nout(), mbufs);
    }

    /// [`ip6_transport_offset`] by the C's comment, over the bytes: `None` for `EINVAL`.
    fn model_offset(p: &[u8]) -> Option<(usize, usize)> {
        let (mut at, mut named, mut nxt) = (40, 6, i32::from(p[6]));
        let mut seen = Vec::new();
        while [IPPROTO_HOPOPTS, IPPROTO_DSTOPTS, IPPROTO_ROUTING].contains(&nxt) {
            let late = seen.contains(&IPPROTO_DSTOPTS) || seen.contains(&IPPROTO_ROUTING);
            // The end of the packet ends the walk, but not before its first step.
            if (nxt == IPPROTO_DSTOPTS && late) || (at >= p.len() && !seen.is_empty()) {
                break;
            }
            seen.push(nxt);
            let h = p.get(at..at + 2)?;
            (named, nxt) = (at, i32::from(h[0]));
            at += (usize::from(h[1]) + 1) * 8;
        }
        Some((at, named))
    }

    #[test]
    fn the_transform_s_place_is_behind_the_headers_for_every_hop() {
        let _g = setup();
        const HBH: i32 = IPPROTO_HOPOPTS;
        const DST: i32 = IPPROTO_DSTOPTS;
        const RTH: i32 = IPPROTO_ROUTING;
        /// The headers named, of 8 bytes each, then TCP or what the last one names.
        fn headers(chain: &[i32]) -> Vec<u8> {
            let mut p = Vec::new();
            for next in chain.iter().skip(1).chain(&[IPPROTO_TCP]) {
                p.extend_from_slice(&[*next as u8, 0, 0, 0, 0, 0, 0, 0]);
            }
            v6("fd00::9", chain.first().copied().unwrap_or(IPPROTO_TCP), &p)
        }
        // (the chain, how many of its headers are in front of the transform's)
        for (chain, before) in [
            (&[][..], 0),
            (&[HBH], 1),
            (&[HBH, DST, RTH], 3),
            (&[HBH, DST, RTH, DST], 3),
            (&[RTH, DST], 1),
            (&[DST], 1),
            (&[DST, DST], 1),
            (&[DST, HBH, DST], 2),
            (&[RTH, RTH, HBH], 3),
            (&[HBH, IPPROTO_AH, RTH], 1),
            (&[IPPROTO_ESP, DST], 0),
            (&[HBH, IPPROTO_IPCOMP], 1),
        ] {
            let p = headers(chain);
            let named = if before == 0 { 6 } else { 32 + 8 * before };
            let got = ip6_transport_offset(&packet(&p, 40));
            assert_eq!(got, Ok((40 + 8 * before, named)), "{chain:?}");
        }

        let mut x = 0x6c2c_0e70_u64;
        let mut rnd = |n: usize| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405);
            (x >> 33) as usize % n
        };
        let mut refused = 0;
        for _ in 0..3000 {
            let kinds = [HBH, DST, RTH, IPPROTO_TCP, IPPROTO_AH, HBH, DST, RTH];
            let mut p = v6("fd00::9", kinds[rnd(8)], &[]);
            for _ in 0..rnd(6) {
                let units = rnd(3);
                p.extend_from_slice(&[kinds[rnd(8)] as u8, units as u8]);
                p.resize(p.len() + 6 + 8 * units, 0);
            }
            p.truncate(p.len() - rnd(12).min(p.len() - 40));
            let got = ip6_transport_offset(&packet(&p, 40));
            match model_offset(&p) {
                Some((hlen, off)) => assert_eq!(got, Ok((hlen as i32, off as i32)), "{p:?}"),
                None => {
                    refused += 1;
                    assert_eq!(got, Err(Errno::EINVAL), "{p:?}");
                }
            }
        }
        assert!(refused > 100, "{refused} refused");
    }

    #[test]
    fn a_nat_s_peer_gets_the_packet_in_udp() {
        let _g = setup();
        let (_, d) = wire(1500);
        let before = esp(EspstatCounters::EspsUdpencout);
        for (tdb, af, p, hdr) in [
            (esp4(8), INET, v4(FAR, 0, &[9; 40]), 20),
            (esp6(8), INET6, v6("fd00::9", IPPROTO_TCP, &[9; 40]), 40),
        ] {
            tdb.lock().set_flags(TDBF_UDPENCAP);
            for peer in [0u16, 40_001] {
                edit(&tdb, |n| n.tdb_udpencap_port = htons(peer));
                assert_eq!(process(&p, &tdb, af, IPSP_DF_INHERIT), Ok(()));
                let s = d.one();
                let at = if af == INET { 9 } else { 6 };
                assert_eq!(s.bytes[at], IPPROTO_UDP as u8);
                let uh = &s.bytes[hdr..hdr + 8];
                assert_eq!(uh[..2], 4500u16.to_be_bytes());
                let to = if peer == 0 { 4500 } else { peer };
                assert_eq!(uh[2..4], to.to_be_bytes());
                assert_eq!(uh[4..6], ((8 + 4 + p.len()) as u16).to_be_bytes());
                if af == INET {
                    check4(&s.bytes);
                    assert_eq!(uh[6..8], [0, 0], "no checksum");
                } else {
                    assert_eq!(s.bytes[4..6], ((8 + 4 + p.len()) as u16).to_be_bytes());
                    assert_ne!(uh[6..8], [0, 0], "IPv6 has no UDP without one");
                }
                assert_eq!(s.bytes[hdr + 8..hdr + 12], ADDED);
                assert_eq!(s.bytes[hdr + 12..], p);
            }
        }
        assert_eq!(esp(EspstatCounters::EspsUdpencout), before + 4);

        // The administrator has it off, or no port for it.
        let tdb = esp4(9);
        tdb.lock().set_flags(TDBF_UDPENCAP);
        let p = v4(FAR, 0, &[9; 40]);
        let (mbufs, failed) = (MBUFPL.nout(), esp(EspstatCounters::EspsOutfail));
        UDPENCAP_ENABLE.store(0, Ordering::Relaxed);
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Err(Errno::ENXIO));
        UDPENCAP_ENABLE.store(1, Ordering::Relaxed);
        UDPENCAP_PORT.store(0, Ordering::Relaxed);
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Err(Errno::ENXIO));
        UDPENCAP_PORT.store(4500, Ordering::Relaxed);
        assert_eq!(esp(EspstatCounters::EspsOutfail), failed + 2);
        assert_eq!(esp(EspstatCounters::EspsUdpencout), before + 4);
        assert!(d.take().is_empty());
        assert_eq!(MBUFPL.nout(), mbufs);
    }

    /// docs/OPENBSD_BUGS.md row 702, kept: the UDP header goes 20 or 40 bytes into the packet
    /// whatever headers precede the transform's.
    #[test]
    fn the_udp_header_cuts_options_as_the_c_does() {
        let _g = setup();
        let (_, d) = wire(1500);
        let tdb = esp4(10);
        tdb.lock().set_flags(TDBF_UDPENCAP);
        let mut p = v4(GW, 0, &[1, 1, 1, 1, 5, 5, 5, 5]);
        p[0] = 0x46;
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(10, 24, 9)]);
        let s = d.one();
        assert_eq!((s.bytes[0], s.bytes[9]), (0x46, IPPROTO_UDP as u8));
        assert_eq!(s.bytes[20..22], 4500u16.to_be_bytes());
        assert_eq!(s.bytes[28..32], [1, 1, 1, 1], "the option after it");
        assert_eq!(s.bytes[32..36], ADDED);

        let tdb = esp6(10);
        tdb.lock().set_flags(TDBF_UDPENCAP);
        let hbh = [IPPROTO_TCP as u8, 0, 1, 4, 0, 0, 0, 0, 5, 5];
        let p = v6("2001:db8::2", IPPROTO_HOPOPTS, &hbh);
        assert_eq!(process(&p, &tdb, INET6, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(10, 48, 40)]);
        let s = d.one();
        assert_eq!(
            s.bytes[6], IPPROTO_UDP as u8,
            "no hop-by-hop header any more"
        );
        assert_eq!(s.bytes[48..56], [IPPROTO_ESP as u8, 0, 1, 4, 0, 0, 0, 0]);
    }

    #[test]
    fn what_is_sent_has_the_sa_s_tags_and_routing_table() {
        crate::netinet::ip_ipsp::testipsec::clock();
        let _tags = pf_tag_test_setup();
        let _g = setup();
        let (_, d) = wire(1500);
        let tdb = esp4(11);
        let p = v4(FAR, 0, &[9; 40]);
        let mut m = packet(&p, 20);
        m.m_pkthdr().pf.tag.set(3);
        // Done to it before, by another SA.
        let other = TdbIdent {
            spi: 0x77,
            dst: su(FAR),
            proto: 0,
            _pad: [0; 3],
            rdomain: 0,
        };
        let mut t = m_tag_get(PACKET_TAG_IPSEC_OUT_DONE, 40, M_NOWAIT).expect("a tag");
        assert!(pod::put(t.data_mut(), 0, &other));
        m_tag_prepend(&mut m, t);
        let r = sending(|net| ipsp_process_packet(m, &tdb, INET, false, IPSP_DF_INHERIT, net));
        assert_eq!(r, Ok(()));
        let s = d.one();
        assert_eq!(s.done, [(11, IPPROTO_ESP as u8), (u32::from_be(0x77), 0)]);
        // An SA without a tag leaves the packet's; one with its own puts that in its place.
        assert_eq!((s.tag, s.rtableid), (3, 0));
        let mut web = [0; PF_TAG_NAME_SIZE];
        web[..3].copy_from_slice(b"web");
        let tag = pf_tagname2tag(&web, true);
        assert!(tag != 0 && tag != 3);
        writing(|w| tdb_set_tag(w, &tdb, tag));
        let m = packet(&p, 20);
        m.m_pkthdr().pf.tag.set(3);
        let r = sending(|net| ipsp_process_packet(m, &tdb, INET, false, IPSP_DF_INHERIT, net));
        assert_eq!(r, Ok(()));
        let s = d.one();
        assert_eq!((s.tag, s.rtableid), (tag, 0));
        writing(|w| tdb_set_tag(w, &tdb, 0));

        // The routing table of the domain the SA sends into: one there is not has no route.
        edit(&tdb, |n| n.tdb_rdomain_post = 9);
        let failed = esp(EspstatCounters::EspsOutfail);
        let r = process(&p, &tdb, INET, IPSP_DF_INHERIT);
        assert_eq!(r, Err(Errno::EHOSTUNREACH));
        assert_eq!(esp(EspstatCounters::EspsOutfail), failed + 1);
        edit(&tdb, |n| n.tdb_rdomain_post = 0);

        // No memory for the record of what was done: the packet does not go without it.
        let (mbufs, failed) = (MBUFPL.nout(), esp(EspstatCounters::EspsOutfail));
        fail_pool("mtagpl", 1);
        let r = process(&p, &tdb, INET, IPSP_DF_INHERIT);
        fail_pool("mtagpl", 0);
        assert_eq!(r, Err(Errno::ENOMEM));
        assert_eq!(esp(EspstatCounters::EspsOutfail), failed + 1);
        assert_eq!(MBUFPL.nout(), mbufs);
        assert!(d.take().is_empty());
    }

    #[test]
    fn a_failure_is_counted_by_the_protocol_that_met_it() {
        let _g = setup();
        let (_, d) = wire(1500);
        IPCOMP_ENABLE.store(1, Ordering::Relaxed);
        let outfail = || {
            [
                ESPCOUNTERS.read()[EspstatCounters::EspsOutfail as usize],
                AHCOUNTERS.read()[AhstatCounters::AhsOutfail as usize],
                IPCOMPCOUNTERS.read()[IpcompCounters::IpcompsOutfail as usize],
            ]
        };
        let p = v4(FAR, 0, &[9; 40]);
        // No route to the gateway: ip_output's answer comes back through the SA.
        for (i, proto) in [IPPROTO_ESP, IPPROTO_AH, IPPROTO_IPCOMP]
            .into_iter()
            .enumerate()
        {
            let tdb = sa(12, su(US), su(FAR + 1), proto);
            let mut want = outfail();
            want[i] += 1;
            let r = process(&p, &tdb, INET, IPSP_DF_INHERIT);
            assert_eq!(r, Err(Errno::EHOSTUNREACH));
            assert_eq!(outfail(), want, "{proto}");
            // The transform's own refusal is the transform's to count.
            refuse_next();
            let r = process(&p, &tdb, INET, IPSP_DF_INHERIT);
            assert_eq!(r, Err(Errno::EINVAL));
            assert_eq!(outfail(), want, "{proto}");
        }
        // Nor is IP in IP's failure anybody's.
        let tdb = sa(13, su(US), su(FAR + 1), IPPROTO_IPIP);
        edit(&tdb, |n| n.tdb_xform = Some(&IPE4));
        let want = outfail();
        let r = process(&p, &tdb, INET, IPSP_DF_INHERIT);
        assert_eq!(r, Err(Errno::EHOSTUNREACH));
        assert_eq!(outfail(), want);
        assert!(d.take().is_empty());
        IPCOMP_ENABLE.store(0, Ordering::Relaxed);
    }

    #[test]
    fn ipcomp_leaves_a_short_packet_as_it_is() {
        let _g = setup();
        let (_, d) = wire(1500);
        IPCOMP_ENABLE.store(1, Ordering::Relaxed);
        let deflate = &crate::crypto::xform::comp_algo_deflate;
        let count = |c: IpcompCounters| IPCOMPCOUNTERS.read()[c as usize];
        let (short, failed) = (
            count(IpcompCounters::IpcompsMinlen),
            count(IpcompCounters::IpcompsOutfail),
        );
        let tdb = sa(14, su(US), su(GW), IPPROTO_IPCOMP);
        edit(&tdb, |n| n.tdb_compalgxform = Some(deflate));
        let p = v4(GW, 0, &vec![9; deflate.minlen - 1]);
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Ok(()));
        assert!(calls().is_empty());
        let s = d.one();
        assert_eq!(s.bytes, p);
        assert_eq!(s.done, [(14, IPPROTO_IPCOMP as u8)]);
        assert_eq!(count(IpcompCounters::IpcompsMinlen), short + 1);
        // One byte more, and it is compressed.
        let p = v4(GW, 0, &vec![9; deflate.minlen]);
        assert_eq!(process(&p, &tdb, INET, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls().len(), 1);
        assert_eq!(count(IpcompCounters::IpcompsMinlen), short + 1);
        // A failure further on is not IPComp's when it did nothing.
        edit(&tdb, |n| n.tdb_rdomain_post = 9);
        let p = v4(GW, 0, &[9]);
        let r = process(&p, &tdb, INET, IPSP_DF_INHERIT);
        assert_eq!(r, Err(Errno::EHOSTUNREACH));
        assert_eq!(count(IpcompCounters::IpcompsOutfail), failed);
        IPCOMP_ENABLE.store(0, Ordering::Relaxed);
    }

    #[test]
    fn a_bundle_applies_its_sas_one_after_the_other() {
        let _g = setup();
        let (_, d) = wire(1500);
        // ESP to the host behind the gateway, AH to the gateway: the C's "bundled" SAs.
        let (first, second) = (
            sa(15, su(US), su(FAR), IPPROTO_ESP),
            sa(16, su(US), su(GW), IPPROTO_AH),
        );
        writing(|w| tdb_bundle(w, &first, &second)).expect("a bundle");
        let p = v4(FAR, 0x4000, &[4; 12]);
        assert_eq!(process(&p, &first, INET, IPSP_DF_INHERIT), Ok(()));
        assert_eq!(calls(), [(15, 20, 9), (16, 20, 9)]);
        let s = d.one();
        assert_eq!(s.done, [(16, IPPROTO_AH as u8), (15, IPPROTO_ESP as u8)]);
        check4(&s.bytes);
        // The second one's header, its four bytes, the first one's packet: its IP_DF too.
        assert_eq!((s.bytes[6], s.bytes[9]), (0x40, IPPROTO_AH as u8));
        assert_eq!(s.bytes[20..24], ADDED);
        let inner = &s.bytes[24..];
        check4(inner);
        assert_eq!(inner[9], IPPROTO_ESP as u8);
        assert_eq!([&inner[20..24], &inner[24..]], [&ADDED[..], &p[20..]]);
        assert_eq!(PoolArc::count(&second), 2, "the step's handle given back");

        // The second one's failure is the first one's too, each by its own counter.
        let count = || {
            (
                esp(EspstatCounters::EspsOutfail),
                AHCOUNTERS.read()[AhstatCounters::AhsOutfail as usize],
            )
        };
        let (e, a) = count();
        edit(&second, |n| n.tdb_rdomain_post = 9);
        let r = process(&p, &first, INET, IPSP_DF_INHERIT);
        assert_eq!(r, Err(Errno::EHOSTUNREACH));
        assert_eq!(count(), (e + 1, a + 1));
        writing(|_| {
            crate::netinet::ip_ipsp::tdb_unbundle(&first);
            crate::netinet::ip_ipsp::tdb_unbundle(&second);
        });
    }

    #[test]
    fn eight_nested_tunnels_send_one_packet() {
        let _g = setup();
        let (_, d) = wire(1500);
        let sas: Vec<PoolArc<Tdb>> = (0..8)
            .map(|i| {
                let tdb = esp4(0x200 + i);
                tdb.lock().set_flags(TDBF_TUNNELING);
                tdb
            })
            .collect();
        writing(|w| {
            for pair in sas.windows(2) {
                tdb_bundle(w, &pair[0], &pair[1]).expect("a bundle");
            }
        });
        let p = v4(FAR, 0, &[4; 12]);
        assert_eq!(process(&p, &sas[0], INET, IPSP_DF_INHERIT), Ok(()));
        let s = d.one();
        assert_eq!(s.bytes.len(), p.len() + 8 * 24);
        assert_eq!(s.bytes[8 * 24..], p);
        for (i, spi) in (0x200..0x208).rev().enumerate() {
            assert_eq!(s.done[i], (spi, IPPROTO_ESP as u8));
            let layer = &s.bytes[24 * i..];
            check4(layer);
            assert_eq!([layer[9], layer[20]], [IPPROTO_ESP as u8, ADDED[0]]);
        }
        writing(|_| {
            for tdb in &sas {
                crate::netinet::ip_ipsp::tdb_unbundle(tdb);
            }
        });
    }

    /// docs/OPENBSD_BUGS.md row 703, kept: over IPv6 the UDP header's checksum is left for
    /// `ip6_output`, which finds the next SA's header there and writes over it.
    #[test]
    fn a_bundle_behind_a_udp_header_over_ipv6_loses_two_bytes_as_the_c_does() {
        let _g = setup();
        let (_, d) = wire(1500);
        let (first, second) = (esp6(18), esp6(19));
        first.lock().set_flags(TDBF_UDPENCAP);
        writing(|w| tdb_bundle(w, &first, &second)).expect("a bundle");
        let p = v6("2001:db8::2", IPPROTO_TCP, &[4; 12]);
        assert_eq!(process(&p, &first, INET6, IPSP_DF_INHERIT), Ok(()));
        let s = d.one();
        assert_eq!(s.bytes[6], IPPROTO_ESP as u8);
        assert_ne!(
            s.bytes[40..42],
            ADDED[..2],
            "the second header's first bytes"
        );
        assert_eq!(s.bytes[42..44], ADDED[2..]);
        assert_eq!(s.bytes[44..46], 4500u16.to_be_bytes());
        assert_eq!(s.bytes[50..52], [0, 0], "and no checksum in the UDP header");
        writing(|_| {
            crate::netinet::ip_ipsp::tdb_unbundle(&first);
            crate::netinet::ip_ipsp::tdb_unbundle(&second);
        });
    }

    /// docs/OPENBSD_BUGS.md row 704, kept: an IPv4 packet too long for `ip_len` behind the
    /// outer header gets the length modulo 65536, where IPv6 is refused with `ENXIO`.
    #[test]
    fn an_ipv4_tunnel_wraps_the_length_as_the_c_does() {
        let _g = setup();
        let tdb = sa(20, su(US), su(GW), IPPROTO_IPIP);
        edit(&tdb, |n| n.tdb_xform = Some(&IPE4));
        for (len, want) in [(65_515, 65_535), (65_516, 0), (65_535, 19)] {
            let m = packet(&v4(FAR, 0, &[4; 12]), 20);
            m.m_pkthdr().len.set(len);
            let m = sending(|net| {
                let r = net.reader();
                ipip_output(m, &tdb, &r)
            });
            assert_eq!(ip_load(&m.expect("encapsulated")).ip_len, htons(want));
        }
    }

    #[test]
    fn the_size_of_an_sa_s_headers() {
        let _g = setup();
        let size = |tdb: &Tdb| sending(|net| ipsec_hdrsz(tdb, &net.reader()));

        // The SA's protocol, algorithms and IV, and the bytes it adds in transport mode: SPI
        // and sequence number, IV, authenticator, and a block of padding, at least 4 bytes.
        type Row = (
            i32,
            Option<&'static EncXform>,
            Option<&'static AuthHash>,
            u16,
            Option<usize>,
        );
        let rows: [Row; 14] = [
            (IPPROTO_IPIP, None, None, 0, Some(0)),
            (IPPROTO_ESP, None, None, 0, None),
            (IPPROTO_ESP, None, Some(&SHA1), 0, None),
            (IPPROTO_ESP, Some(&NULL), None, 0, Some(8 + 4)),
            (IPPROTO_ESP, Some(&AES), None, 16, Some(8 + 16 + 16)),
            (
                IPPROTO_ESP,
                Some(&AES),
                Some(&SHA2_256),
                16,
                Some(8 + 16 + 16 + 16),
            ),
            (
                IPPROTO_ESP,
                Some(&AES),
                Some(&SHA2_512),
                16,
                Some(8 + 16 + 32 + 16),
            ),
            (
                IPPROTO_ESP,
                Some(&GCM),
                Some(&GMAC),
                8,
                Some(8 + 8 + 16 + 4),
            ),
            (
                IPPROTO_ESP,
                Some(&TDES),
                Some(&SHA1),
                8,
                Some(8 + 8 + 12 + 8),
            ),
            (IPPROTO_AH, Some(&AES), None, 0, None),
            (IPPROTO_AH, None, Some(&SHA1), 0, Some(8 + 4 + 12)),
            (IPPROTO_AH, None, Some(&SHA2_256), 0, Some(8 + 4 + 16)),
            (IPPROTO_IPCOMP, Some(&AES), Some(&SHA1), 8, None),
            // Of no protocol of IPsec's.
            (99, None, None, 0, None),
        ];
        let mut other = su(GW);
        other.set_sa_family(99);
        for (i, (proto, enc, auth, ivlen, want)) in rows.into_iter().enumerate() {
            for (dst, outer) in [(su(GW), 20), (su6("2001:db8::2"), 40), (other, 0)] {
                let tdb = sa(1, su(US), dst, proto);
                edit(&tdb, |n| {
                    n.tdb_encalgxform = enc;
                    n.tdb_authalgxform = auth;
                    n.tdb_ivlen = ivlen;
                });
                assert_eq!(size(&tdb), want, "row {i}");
                for tunnel in [TDBF_TUNNELING, TDBF_USEDTUNNEL] {
                    tdb.lock().set_flags(tunnel);
                    assert_eq!(size(&tdb), want.map(|w| w + outer), "row {i}, a tunnel");
                    tdb.lock().clr_flags(tunnel);
                }
                tdb.lock().set_flags(TDBF_UDPENCAP);
                let udp = if proto == IPPROTO_ESP { 8 } else { 0 };
                assert_eq!(size(&tdb), want.map(|w| w + udp), "row {i}, in UDP");
            }
        }
    }

    #[test]
    fn a_smaller_mtu_reaches_every_sa_the_packet_went_through() {
        let _g = setup();
        let ah = |spi, dst| {
            let tdb = sa(spi, su(US), su(dst), IPPROTO_AH);
            edit(&tdb, |n| n.tdb_authalgxform = Some(&SHA1));
            tdb
        };
        let (inner, middle, outer) = (ah(1, FAR), ah(2, FAR + 1), ah(3, GW));
        middle.lock().set_flags(TDBF_USEDTUNNEL);
        outer.lock().set_flags(TDBF_TUNNELING);
        writing(|w| {
            for tdb in [&inner, &middle, &outer] {
                puttdb(w, tdb);
            }
        });
        let learnt = |tdb: &Tdb| {
            let until = tdb.tdb_mtutimeout.swap(0, Ordering::Relaxed);
            let mtu = tdb.tdb_mtu.swap(0, Ordering::Relaxed);
            assert_eq!(until != 0, mtu != 0);
            let left = until - gettime();
            let life = i64::from(IP_MTUDISC_TIMEOUT.load(Ordering::Relaxed));
            assert!(mtu == 0 || (life - 60..=life).contains(&left), "{left}");
            mtu
        };
        let adjust = |m: &Mbuf, mtu| {
            sending(|net| ipsec_adjust_mtu(m, mtu, net));
            [learnt(&outer), learnt(&middle), learnt(&inner)]
        };
        let counts = || [&inner, &middle, &outer].map(PoolArc::count);
        let held = counts();

        let mut m = packet(&v4(GW, 0, &[1; 30]), 20);
        assert_eq!(adjust(&m, 1500), [0, 0, 0], "no SA");
        for tdb in [&inner, &middle, &outer] {
            tag_done(&mut m, tdb);
        }
        // AH and SHA-1 add 24 bytes, a tunnel 20 more: from the outside in.
        assert_eq!(adjust(&m, 1500), [1456, 1412, 1388]);
        assert_eq!(adjust(&m, 576), [532, 488, 464], "the last word is kept");
        // docs/OPENBSD_BUGS.md row 705, kept: less than the headers wraps.
        assert_eq!(
            adjust(&m, 68),
            [24, 24u32.wrapping_sub(44), 24u32.wrapping_sub(68)]
        );

        // It stops at an SA whose size nothing says, and at one that is gone.
        edit(&middle, |n| n.tdb_authalgxform = None);
        assert_eq!(adjust(&m, 1500), [1456, 0, 0]);
        edit(&middle, |n| n.tdb_authalgxform = Some(&SHA1));
        assert_eq!(counts(), held, "no reference is kept");
        writing(|w| tdb_delete(w, &middle));
        assert_eq!(adjust(&m, 1500), [1456, 0, 0]);
        writing(|w| {
            tdb_delete(w, &inner);
            tdb_delete(w, &outer);
        });
        assert_eq!(adjust(&m, 1500), [0, 0, 0]);
    }

    // What `ip_output_ipsec_*` and `ip6_output_ipsec_*` share, asked of each.

    type Send = fn(&Tdb, MbufBox, &mut Route, u32, bool, &NetHeld<'_>) -> Result<(), Errno>;
    type Lookup =
        fn(&Mbuf, Option<&IpsecLevel>, &NetHeld<'_>) -> Result<Option<PoolArc<Tdb>>, SpdError>;
    type Output = fn(MbufBox, &NetHeld<'_>) -> Result<(), Errno>;

    /// One family's functions, and the addresses its tests use.
    struct Side {
        af: SaFamily,
        us: SockaddrUnion,
        gw: SockaddrUnion,
        /// A host the gateway leads to, and the length of its network's prefix.
        far: SockaddrUnion,
        plen: u32,
        /// The length of its header.
        hlen: usize,
        send: Send,
        lookup: Lookup,
        output: Output,
        /// The counters of the packets not forwarded and forwarded.
        forwards: fn() -> [u64; 2],
    }

    fn inet() -> Side {
        Side {
            af: AF_INET,
            us: su(US),
            gw: su(GW),
            far: su(FAR),
            plen: 24,
            hlen: 20,
            send: ip_output_ipsec_send,
            lookup: |m, sl, net| ip_output_ipsec_lookup(m, 20, sl, 0, net),
            output: |m, net| ip_output(m, None, None, 0, None, None, 0, net),
            forwards: || [IpstatCounters::IpsCantforward, IpstatCounters::IpsForward].map(ips),
        }
    }

    fn inet6() -> Side {
        Side {
            af: AF_INET6,
            us: su6("2001:db8::1"),
            gw: su6("2001:db8::2"),
            far: su6("2001:db8:9::9"),
            plen: 48,
            hlen: 40,
            send: ip6_output_ipsec_send,
            lookup: ip6_output_ipsec_lookup,
            output: |m, net| ip6_output(m, None, None, 0, None, None, net),
            forwards: || {
                let c = IP6COUNTERS.read();
                [
                    Ip6statCounters::Ip6sCantforward,
                    Ip6statCounters::Ip6sForward,
                ]
                .map(|i| c[i as usize])
            },
        }
    }

    impl Side {
        /// A TCP packet from us to `dst` with `len` bytes of payload and, for IPv4, `IP_DF` if
        /// `df`; its checksum is still to be done.
        fn tcp(&self, dst: &SockaddrUnion, len: usize, df: bool) -> MbufBox {
            let mut b = if self.af == AF_INET {
                let dst = u32::from_be(dst.sin_addr().s_addr);
                v4(dst, if df { IP_DF } else { 0 }, &[])
            } else {
                let mut b = vec![0x60, 0, 0, 0, 0, 0, IPPROTO_TCP as u8, 64];
                b.extend_from_slice(&self.us.sin6_addr().s6_addr);
                b.extend_from_slice(&dst.sin6_addr().s6_addr);
                b
            };
            b.extend_from_slice(&[4, 210, 0, 80, 0, 0, 1, 0, 0, 0, 0, 7, 5 << 4, 0x10]);
            b.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
            b.extend((0..len).map(|i| (i * 7) as u8));
            let total = (b.len() - if self.af == AF_INET { 0 } else { 40 }) as u16;
            let at = if self.af == AF_INET { 2 } else { 4 };
            b[at..at + 2].copy_from_slice(&total.to_be_bytes());
            let m = packet(&b, self.hlen + 20);
            m.m_pkthdr().csum_flags.set(M_TCP_CSUM_OUT);
            m
        }

        /// A packet for [`Side::far`] from a network that is not ours nor the interface's
        /// arrives on `ifp`.
        fn arrives(&self, ifp: &'static Ifnet) {
            let mut b = bytes(&self.tcp(&self.far, 100, false));
            if self.af == AF_INET {
                b[12..16].copy_from_slice(&[192, 168, 7, 7]);
                b[10..12].fill(0);
                let sum = cksum(&b[..20]);
                b[10..12].copy_from_slice(&sum.to_be_bytes());
            } else {
                b[8..24].copy_from_slice(&a6("2001:db8:7::7").s6_addr);
            }
            let m = packet(&b, self.hlen);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            let (mut mp, mut off) = (Some(m), 0);
            let r = sending(|net| {
                if self.af == AF_INET {
                    ip_input_if::<G>(&mut mp, &mut off, IPPROTO_IPIP, 0, ifp, None, net)
                } else {
                    ip6_input_if::<G>(&mut mp, &mut off, IPPROTO_IPV6, 0, ifp, None, net)
                }
            });
            assert_eq!((r, mp.is_none()), (IPPROTO_DONE, true));
        }

        /// The packet inside what was sent through a tunnel of `testout`'s transform.
        fn inner<'a>(&self, sent: &'a [u8]) -> &'a [u8] {
            assert_eq!(sent[self.hlen..self.hlen + 4], ADDED);
            &sent[self.hlen + 4..]
        }

        /// The TCP payload of `b`, whose checksum is right.
        fn payload<'a>(&self, b: &'a [u8]) -> &'a [u8] {
            let tcp = &b[self.hlen..];
            let mut sum = b[if self.af == AF_INET { 12 } else { 8 }..self.hlen].to_vec();
            sum.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
            sum.extend_from_slice(&(IPPROTO_TCP as u32).to_be_bytes());
            sum.extend_from_slice(tcp);
            if sum.len() % 2 == 1 {
                sum.push(0);
            }
            assert_eq!(cksum(&sum), 0, "TCP's checksum");
            &tcp[20..]
        }

        /// The route to `dst`, as `ip_output` has it when it calls the send.
        fn route(&self, dst: &SockaddrUnion) -> Route {
            let mut ro = Route::new();
            sending(|net| {
                let found = if self.af == AF_INET {
                    let dst = dst.sin_addr().s_addr.to_ne_bytes();
                    ro.mpath4(dst, None, 0, net).is_some()
                } else {
                    ro.mpath6(&dst.sin6_addr().s6_addr, None, 0, net).is_some()
                };
                assert!(found, "a route");
            });
            ro
        }

        /// The MTU of the host route to `dst`, if there is one.
        fn learnt(&self, dst: &SockaddrUnion) -> Option<u32> {
            let ro = self.route(dst);
            let rt = ro.rt().expect("a route");
            rt.rt_flags
                .isset(RTF_HOST)
                .then(|| rt.rt_mtu().load(Ordering::Relaxed))
        }

        fn send(&self, tdb: &Tdb, m: MbufBox, ro: &mut Route) -> Result<(), Errno> {
            sending(|net| (self.send)(tdb, m, ro, 0, false, net))
        }

        /// An SA of ESP to `dst`, on enc0.
        fn sa(&self, spi: u32, dst: &SockaddrUnion) -> PoolArc<Tdb> {
            sa(spi, self.us, *dst, IPPROTO_ESP)
        }
    }

    /// The host is a router while this lives.
    struct Router;

    impl Router {
        fn new() -> Self {
            Self::set(1);
            Self
        }

        fn set(on: i32) {
            ip_forwarding.store(on, Ordering::Relaxed);
            IP6_FORWARDING.store(on, Ordering::Relaxed);
        }
    }

    impl Drop for Router {
        fn drop(&mut self) {
            Self::set(0);
        }
    }

    #[test]
    fn a_forwarded_packet_is_checked_and_then_protected() {
        for side in sides() {
            let _g = setup();
            testsw6::install();
            let (ifp, d) = wire(1500);
            enc(0);
            route_add(&side.far, side.plen, &side.gw);
            let _router = Router::new();
            let was = (side.forwards)();
            let counts = || {
                let now = (side.forwards)();
                [now[0] - was[0], now[1] - was[1]]
            };

            side.arrives(ifp);
            let clear = d.one();
            assert_eq!((clear.done.len(), counts()), (0, [0, 1]), "no policy");

            // What comes from there must have been protected.
            let ipo = policy_in(side.af, IPSP_IPSEC_REQUIRE, side.gw);
            side.arrives(ifp);
            assert_eq!((d.take(), counts()), (vec![], [1, 1]), "refused");
            writing(|w| ipsec_delete_policy(w, &ipo)).expect("in the SPD");
            side.arrives(ifp);
            assert_eq!(d.one().bytes, clear.bytes, "the policy is gone");

            // What goes there must be.
            policy(side.af, IPSP_IPSEC_DONTACQ, side.gw);
            side.arrives(ifp);
            assert_eq!(d.take(), vec![], "no SA to go through");
            let tdb = side.sa(9, &side.gw);
            writing(|w| puttdb(w, &tdb));
            side.arrives(ifp);
            let sent = d.one();
            assert_eq!(sent.done, [(9, IPPROTO_ESP as u8)]);
            assert_eq!(side.inner(&sent.bytes), clear.bytes);
        }
    }

    #[test]
    fn what_is_sent_asks_for_its_sa() {
        for side in sides() {
            let _g = setup();
            let (_, d) = wire(1500);
            enc(0);
            let send = || {
                let m = side.tcp(&side.gw, 100, false);
                assert_eq!(sending(|net| (side.output)(m, net)), Ok(()));
                d.take()
            };
            let clear = send();
            assert_eq!((clear.len(), clear[0].done.len()), (1, 0), "no policy");
            policy(side.af, IPSP_IPSEC_DONTACQ, side.gw);
            assert_eq!(send(), vec![], "dropped without a word");
            let tdb = side.sa(9, &side.gw);
            writing(|w| puttdb(w, &tdb));
            let sent = send();
            assert_eq!(
                (sent.len(), &sent[0].done),
                (1, &vec![(9, IPPROTO_ESP as u8)])
            );
            let tcp = &side.inner(&sent[0].bytes)[..];
            assert_eq!(tcp, &clear[0].bytes[side.hlen..], "transport mode");
        }
    }

    /// The SAs learnt `mtu`, to be believed for `secs` more.
    fn learns(tdb: &Tdb, mtu: u32, secs: i64) {
        tdb.tdb_mtu.store(mtu, Ordering::Relaxed);
        tdb.tdb_mtutimeout
            .store(gettime() + secs, Ordering::Relaxed);
    }

    fn dropped(tdb: &Tdb) -> (u64, u64) {
        let own = tdb.counter(TdbCounters::TdbOdrops);
        (ipsec(IpsecCounters::IpsecOdrops), own)
    }

    #[test]
    fn pf_has_its_say_on_the_sa_s_interface() {
        for side in sides() {
            let _g = setup();
            let (ifp, d) = wire(1500);
            let out = ifp.if_index.get();
            let tdb = side.sa(1, &side.gw);
            edit(&tdb, |n| n.tdb_tap = 3);
            let before = dropped(&tdb);
            let mbufs = MBUFPL.nout();
            let send = |fwd| {
                let m = side.tcp(&side.gw, 100, true);
                let mut ro = Route::new();
                sending(|net| (side.send)(&tdb, m, &mut ro, 0, fwd, net))
            };

            assert_eq!(send(false), Err(Errno::EACCES), "no enc3");
            enc(0);
            assert_eq!(send(false), Err(Errno::EACCES), "enc0 is not it");
            let encif = enc(3).if_index.get();

            // What pf is asked, and that what it leaves is what goes on. Then `ip_output` asks
            // it about the outer packet, on the interface that leaves by.
            for (fwd, dir) in [(false, PF_OUT), (true, PF_FWD)] {
                let at = side.hlen as i32 + 20;
                let asked = Rc::new(RefCell::new(Vec::new()));
                let log = asked.clone();
                testverdict::answer(Some(Box::new(move |af, d, ifp, mut m| {
                    let on = ifp.if_index.get();
                    log.borrow_mut().push((af, d, on));
                    if on == encif {
                        m_copyback(&mut m, at, &[0xee], M_DONTWAIT).expect("written");
                    }
                    (PF_PASS, Some(m))
                })));
                assert_eq!(send(fwd), Ok(()));
                assert_eq!(
                    *asked.borrow(),
                    [(side.af, dir, encif), (side.af, PF_OUT, out)]
                );
                // The transform's four bytes are before the TCP header.
                assert_eq!(d.one().bytes[side.hlen + 4 + 20], 0xee);
            }
            for (verdict, left, want) in [
                (PF_DROP, true, Err(Errno::EACCES)),
                (PF_DROP, false, Err(Errno::EACCES)),
                (PF_PASS, false, Ok(())),
            ] {
                testverdict::answer(Some(Box::new(move |_, _, _, m| {
                    (verdict, left.then_some(m))
                })));
                assert_eq!(send(false), want);
                assert!(d.take().is_empty());
            }
            testverdict::answer(None);
            assert_eq!(MBUFPL.nout(), mbufs, "every packet freed");
            assert_eq!(dropped(&tdb), before, "none of these is counted");
        }
    }

    #[test]
    fn what_goes_through_is_ready_for_the_transform() {
        for side in sides() {
            let _g = setup();
            let (_, d) = wire(1500);
            enc(0);
            route_add(&side.far, side.plen, &side.gw);
            let tdb = side.sa(1, &side.gw);
            let discovery = MtuDisc;
            for (mtudisc, df) in [(1, true), (1, false), (0, true)] {
                discovery.set(mtudisc);
                let m = side.tcp(&side.far, 101, df);
                m.m_flags().set(m.flags() | M_BCAST | M_MCAST);
                let ph = m.m_pkthdr();
                ph.csum_flags.set(ph.csum_flags.get() | M_TCP_TSO);
                ph.ph_mss.set(1200);
                assert_eq!(side.send(&tdb, m, &mut side.route(&side.far)), Ok(()));

                // The SA has no MTU yet: the packet is not chopped, nor asks for it below.
                let [(csum, flags)] = seen()[..] else {
                    std::panic!("one packet");
                };
                assert_eq!(csum & (M_TCP_TSO | M_TCP_CSUM_OUT), 0);
                assert_eq!(flags & (M_BCAST | M_MCAST), 0);
                // IPv6 has no `IP_DF`: it is never to be fragmented on the way.
                let whole = mtudisc != 0 && (df || side.af == AF_INET6);
                assert_eq!(csum & M_IPV6_DF_OUT != 0, whole);
                let sent = d.one();
                let got = side.payload(side.inner(&sent.bytes));
                assert!(got.iter().enumerate().all(|(i, b)| *b == (i * 7) as u8));
                assert_eq!(got.len(), 101);
            }
        }
    }

    #[test]
    fn a_large_send_is_chopped_for_an_sa_that_knows_its_mtu() {
        for side in sides() {
            let _g = setup();
            let (_, d) = wire(9000);
            enc(0);
            route_add(&side.far, side.plen, &side.gw);
            let tdb = side.sa(1, &side.gw);
            let outswtso = || TCPCOUNTERS.read()[TcpstatCounters::TcpsOutswtso as usize];
            let send = |mss| {
                let m = side.tcp(&side.far, 1400, true);
                let ph = m.m_pkthdr();
                ph.csum_flags.set(ph.csum_flags.get() | M_TCP_TSO);
                ph.ph_mss.set(mss);
                let mut ro = side.route(&side.far);
                let before = outswtso();
                let r = side.send(&tdb, m, &mut ro);
                (r, outswtso() - before)
            };
            let sizes = || {
                let sent = d.take();
                let sizes = sent
                    .iter()
                    .map(|s| side.payload(side.inner(&s.bytes)).len());
                sizes.collect::<Vec<_>>()
            };

            // The segment's size alone decides, not the headers it will have.
            learns(&tdb, 600, 60);
            assert_eq!(send(600), (Ok(()), 1));
            assert_eq!(sizes(), [600, 600, 200]);
            assert_eq!(send(601), (Err(Errno::EMSGSIZE), 0), "too large a segment");
            learns(&tdb, 600, 0);
            assert_eq!(send(601), (Ok(()), 0), "what it learnt is too old");
            assert_eq!(sizes(), [1400]);
            assert_eq!(send(600), (Ok(()), 1), "but good to chop by");
            assert_eq!(sizes(), [600, 600, 200]);

            // The second segment refused: the first is gone, the third dropped, one count.
            let before = dropped(&tdb);
            let mbufs = MBUFPL.nout();
            refuse_after(1, Errno::ENOBUFS);
            assert_eq!(send(600), (Err(Errno::ENOBUFS), 0));
            assert_eq!(sizes(), [600]);
            assert_eq!(dropped(&tdb), (before.0 + 1, before.1 + 1));
            assert_eq!(MBUFPL.nout(), mbufs);

            // A packet that is no TCP segment cannot be chopped.
            let mut m = side.tcp(&side.far, 1400, true);
            let ph = m.m_pkthdr();
            ph.csum_flags.set(ph.csum_flags.get() | M_TCP_TSO);
            ph.ph_mss.set(600);
            let proto = if side.af == AF_INET { 9 } else { 6 };
            m_copyback(&mut m, proto, &[IPPROTO_ESP as u8], M_DONTWAIT).expect("written");
            let r = side.send(&tdb, m, &mut Route::new());
            assert!(r.is_err() && d.take().is_empty(), "{r:?}");
            assert_eq!(dropped(&tdb), (before.0 + 2, before.1 + 2));
            assert_eq!(MBUFPL.nout(), mbufs);
        }
    }

    #[test]
    fn a_packet_larger_than_the_path_is_told_so() {
        for side in sides() {
            let _g = setup();
            let (_, d) = wire(1500);
            enc(0);
            route_add(&side.far, side.plen, &side.gw);
            let tdb = side.sa(1, &side.gw);
            // An SA the packet went through before: it learns too.
            let inner = sa(2, side.us, side.gw, IPPROTO_AH);
            edit(&inner, |n| n.tdb_authalgxform = Some(&SHA1));
            writing(|w| puttdb(w, &inner));
            let len = 700 + side.hlen + 20;
            let mtu = len as u32;
            let before = dropped(&tdb);
            let mbufs = MBUFPL.nout();

            // The administrator's switch, IP_DF, the MTU learnt and for how long; whether the
            // packet goes on.
            let discovery = MtuDisc;
            for (mtudisc, df, mtu, secs, goes) in [
                (1, true, 0, 60, true),
                (1, true, mtu, 60, true),
                (1, true, mtu - 1, 0, true),
                (0, true, mtu - 1, 60, true),
                (1, false, mtu - 1, 60, side.af == AF_INET),
                (1, true, mtu - 1, 60, false),
            ] {
                discovery.set(mtudisc);
                learns(&tdb, mtu, secs);
                inner.tdb_mtu.store(0, Ordering::Relaxed);
                let mut m = side.tcp(&side.far, 700, df);
                tag_done(&mut m, &inner);
                let r = side.send(&tdb, m, &mut side.route(&side.far));
                let told = inner.tdb_mtu.load(Ordering::Relaxed);
                if goes {
                    assert_eq!((r, d.take().len(), told), (Ok(()), 1, 0));
                } else {
                    assert_eq!((r, d.take().len()), (Err(Errno::EMSGSIZE), 0));
                    assert_eq!(told, mtu - 24, "less its own header");
                }
            }
            assert_eq!(side.learnt(&side.far), Some(mtu - 1));
            assert_eq!(dropped(&tdb), before, "not a drop");
            assert_eq!(MBUFPL.nout(), mbufs);
        }
    }

    #[test]
    fn the_host_route_learns_the_sa_s_mtu() {
        for side in sides() {
            let _g = setup();
            let (_, d) = wire(1500);
            enc(0);
            route_add(&side.far, side.plen, &side.gw);
            let tdb = side.sa(1, &side.gw);
            let too_large = |mtu, ro: &mut Route| {
                learns(&tdb, mtu, 60);
                let m = side.tcp(&side.far, 1000, true);
                assert_eq!(side.send(&tdb, m, ro), Err(Errno::EMSGSIZE));
            };
            assert_eq!(side.learnt(&side.far), None, "only its network's");

            // Without a route of its own the caller gets none; the table gets it.
            let mut none = Route::new();
            too_large(900, &mut none);
            assert!(none.rt().is_none());
            assert_eq!(side.learnt(&side.far), Some(900));

            // The host route in hand is used, and looked up again.
            let mut ro = side.route(&side.far);
            let host = ro.rt().map(core::ptr::from_ref);
            too_large(800, &mut ro);
            assert_eq!(ro.rt().map(core::ptr::from_ref), host);
            assert_eq!(side.learnt(&side.far), Some(800));

            // docs/OPENBSD_BUGS.md row 706, kept: whoever locked its MTU.
            let rt = ro.rt().expect("the host route");
            rt.rt_locks().set(rt.rt_locks().get() | RTV_MTU);
            too_large(700, &mut ro);
            assert_eq!(side.learnt(&side.far), Some(700));

            // A route in hand to more than the host: another is made, and it is in hand.
            let mut other = side.far;
            let last = other.sa_len() as usize - if side.af == AF_INET { 9 } else { 5 };
            other.as_bytes_mut()[last] ^= 0x40;
            let mut ro = side.route(&other);
            assert!(!ro.rt().expect("a route").rt_flags.isset(RTF_HOST));
            learns(&tdb, 600, 60);
            let m = side.tcp(&other, 1000, true);
            assert_eq!(side.send(&tdb, m, &mut ro), Err(Errno::EMSGSIZE));
            let rt = ro.rt().expect("a route");
            assert!(rt.rt_flags.isset(RTF_HOST | RTF_DYNAMIC));
            assert_eq!(rt.rt_mtu().load(Ordering::Relaxed), 600);

            // The packet was small enough, but did not go through further on.
            learns(&tdb, 650, 0);
            let discovery = MtuDisc;
            for (mtudisc, error, want) in [
                (1, Errno::ENOBUFS, 600),
                (0, Errno::EMSGSIZE, 600),
                (1, Errno::EMSGSIZE, 650),
            ] {
                discovery.set(mtudisc);
                refuse_after(0, error);
                let m = side.tcp(&other, 1000, true);
                assert_eq!(side.send(&tdb, m, &mut ro), Err(error));
                assert_eq!(side.learnt(&other), Some(want), "{mtudisc} {error:?}");
            }
            assert!(d.take().is_empty());
        }
    }

    #[test]
    fn an_sa_to_the_host_itself_leaves_its_route_alone() {
        for side in sides() {
            let _g = setup();
            let (_, d) = wire(1500);
            enc(0);
            route_add(&side.far, side.plen, &side.gw);
            let tdb = side.sa(1, &side.far);
            let mut ro = side.route(&side.far);
            let send = |ro: &mut Route| {
                let m = side.tcp(&side.far, 1000, true);
                assert_eq!(side.send(&tdb, m, ro), Err(Errno::EMSGSIZE));
                side.learnt(&side.far)
            };
            learns(&tdb, 900, 60);
            assert_eq!(send(&mut ro), None);
            // docs/OPENBSD_BUGS.md row 707, kept: but not when it is the way on that is too
            // small, for IPv6.
            learns(&tdb, 900, 0);
            refuse_after(0, Errno::EMSGSIZE);
            let want = (side.af == AF_INET6).then_some(900);
            assert_eq!(send(&mut ro), want);
            assert!(d.take().is_empty());
        }
    }

    #[test]
    fn an_sa_is_applied_once_to_a_packet() {
        for side in sides() {
            let _g = setup();
            let _ = wire(1500);
            let ask = |m: &Mbuf, sl: Option<&IpsecLevel>| {
                let r = sending(|net| (side.lookup)(m, sl, net));
                r.map(|t| t.map(|t| u32::from_be(sending(|net| t.n.get(&net.reader()).tdb_spi))))
            };
            let m = side.tcp(&side.gw, 100, true);
            assert!(matches!(ask(&m, None), Ok(None)), "no policy");

            let ipo = policy(side.af, IPSP_IPSEC_DONTACQ, side.gw);
            assert!(matches!(ask(&m, None), Err(SpdError::Drop)), "no SA yet");
            let tdb = side.sa(9, &side.gw);
            writing(|w| puttdb(w, &tdb));
            assert!(matches!(ask(&m, None), Ok(Some(9))));

            // The tag of another SA, by each thing that makes it another, changes nothing.
            let id = sending(|net| tdb.ident(tdb.n.get(&net.reader())));
            let mut dst = id.dst;
            dst.as_bytes_mut()[3] ^= 1; // the port
            for other in [
                TdbIdent { spi: !id.spi, ..id },
                TdbIdent {
                    proto: IPPROTO_AH as u8,
                    ..id
                },
                TdbIdent { rdomain: 1, ..id },
                TdbIdent { dst, ..id },
            ] {
                let mut m = side.tcp(&side.gw, 100, true);
                tag_ident(&mut m, &other);
                assert!(matches!(ask(&m, None), Ok(Some(9))));
                // Its own does, wherever it is.
                tag_ident(&mut m, &id);
                tag_ident(&mut m, &other);
                assert!(matches!(ask(&m, None), Ok(None)));
            }
            let held = PoolArc::count(&tdb);
            assert!(matches!(ask(&m, None), Ok(Some(9))));
            assert_eq!(PoolArc::count(&tdb), held, "no reference is kept");

            // A policy to deny is an error.
            assert_eq!(writing(|w| ipsec_delete_policy(w, &ipo)), Ok(()));
            policy(side.af, IPSP_DENY, side.gw);
            let denied = ask(&m, None);
            assert!(matches!(denied, Err(SpdError::Errno(Errno::EHOSTUNREACH))));
        }
    }

    #[test]
    fn a_flow_s_identities_choose_the_sa() {
        let _g = setup();
        let _ = wire(1500);
        let ids = |name: &[u8]| {
            let id = |name| IpsecId::new(IPSP_IDENTITY_FQDN, name, M_WAITOK).expect("an identity");
            let pair = IpsecIdsNew {
                id_local: id(b"us"),
                id_remote: id(name),
            };
            ipsp_ids_insert(pair, M_WAITOK).expect("a pair")
        };
        let pairs = [ids(b"a"), ids(b"b")];
        policy(AF_INET, IPSP_IPSEC_DONTACQ, su(GW));
        for (spi, ids) in (1..).zip(&pairs) {
            let tdb = esp4(spi);
            edit(&tdb, |n| n.tdb_ids = ipsp_ids_lookup(ids.id_flow()));
            writing(|w| puttdb(w, &tdb));
        }
        let m = inet().tcp(&su(GW), 100, true);
        let flows = pairs.each_ref().map(|p| p.id_flow());
        for (flow, want) in [(flows[1], 2), (flows[0], 1), (flows[1], 2)] {
            let spi = sending(|net| {
                let t = ip_output_ipsec_lookup(&m, 20, None, flow, net);
                let spi = t.map(|t| t.map(|t| u32::from_be(t.n.get(&net.reader()).tdb_spi)));
                spi.expect("a verdict")
            });
            assert_eq!(spi, Some(want));
        }
        // Their last reference arms a timeout, and the wheel is the other tests' too.
        core::mem::forget(pairs);
    }

    #[test]
    fn a_scope_that_is_gone_is_an_error_and_a_drop() {
        let side = inet6();
        let _g = setup();
        let (_, d) = wire(1500);
        enc(0);
        let tdb = side.sa(1, &side.gw);
        learns(&tdb, 900, 60);
        let before = dropped(&tdb);
        let m = side.tcp(&su6("fe80::9"), 1000, true);
        m.m_pkthdr().ph_ifidx.set(250);
        assert_eq!(side.send(&tdb, m, &mut Route::new()), Err(Errno::ENXIO));
        assert_eq!(dropped(&tdb), (before.0 + 1, before.1 + 1));
        assert!(d.take().is_empty());
    }

    fn sides() -> [Side; 2] {
        [inet(), inet6()]
    }

    #[test]
    fn another_holder_of_the_cluster_keeps_its_packet() {
        let _g = setup();
        let (_, d) = wire(1500);
        let mut p4 = v4(FAR, 0, &[4; 1000]);
        // A sum to be put right in place.
        p4[10..12].fill(0);
        let p6 = v6("2001:db8::2", IPPROTO_TCP, &[4; 1000]);
        for (p, tdb, af) in [(&p4, esp4(17), INET), (&p6, esp6(17), INET6)] {
            let mut m = packet(p, 20);
            let copy = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
            assert!(m.data_mut().is_none(), "a shared cluster");
            let r = sending(|net| ipsp_process_packet(m, &tdb, af, false, IPSP_DF_INHERIT, net));
            assert_eq!(r, Ok(()));
            assert_eq!(
                d.one().bytes.len(),
                p.len() + if af == INET { 24 } else { 4 }
            );
            assert_eq!(bytes(&copy), *p);
            assert!(idents(&copy).is_empty());
        }
    }

    /// Output, the real transforms and input together (N8.6c2c, N8.6c1b, N8.6c1c and N8.6c2b). The
    /// sender's SA is on no table and the receiver's is, with the same SPI: what reached the
    /// wire finds it.
    mod end_to_end {
        use std::sync::MutexGuard;

        use ::crypto::base::testutil::XorShift;
        use hal::sync::klock::{kernel_lock, kernel_unlock};
        use sysdefs::net::pfkeyv2::{
            SADB_EXT_LIFETIME_HARD, SADB_X_AALG_SHA2_256, SADB_X_CALG_DEFLATE, SADB_X_EALG_AES,
            SADB_X_EALG_AESGCM16,
        };
        use sysdefs::netinet::in_::IPPROTO_DONE;
        use sysdefs::netinet::ip_ah::AhstatCounters;
        use sysdefs::netinet::ip_ipsp::{TDBF_BYTES, TDBF_ESN, XF_AH, XF_ESP, XF_IPCOMP};

        use super::super::testout::Sent;
        use super::*;
        use crate::crypto::crypto::crypto_test_reset;
        use crate::crypto::cryptosoft::swcr_init;
        use crate::net::if_var::Ifnet;
        use crate::netinet::ip_ah::AHCOUNTERS;
        use crate::netinet::ip_input::tests::G;
        use crate::netinet::ip_ipsp::testipsec::{self, expired};
        use crate::netinet::ip_ipsp::{IpsecInit, TDB_POOL, tdb_init, tdb_unbundle};
        use crate::netinet::ipsec_input::{
            ah46_input, esp46_input, ipcomp46_input, ipsec_protoff, udpencap_input,
        };
        use crate::testutil::crypto_serial;
        use sysdefs::net::mbuf::M_COMP;

        const SPI: u32 = 0x4321;
        const TCP: u8 = IPPROTO_TCP as u8;

        /// The output's fixture, with the software crypto driver; the kernel lock is held, as
        /// the framework is called.
        struct Host {
            _crypto: MutexGuard<'static, ()>,
            _g: (testipsec::Turn, MutexGuard<'static, ()>),
        }

        impl Drop for Host {
            fn drop(&mut self) {
                IPCOMP_ENABLE.store(0, Ordering::Relaxed);
                kernel_unlock();
            }
        }

        fn host() -> Host {
            let _g = setup();
            // Where pf looks at what comes out of transport mode.
            enc(0);
            let _crypto = crypto_serial();
            crypto_test_reset();
            kernel_lock();
            swcr_init();
            IPCOMP_ENABLE.store(1, Ordering::Relaxed);
            Host { _crypto, _g }
        }

        /// What protects the packets of an SA.
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum How {
            /// ESP with AES-128-GCM.
            Gcm,
            /// ESP with AES-128-CBC and HMAC-SHA2-256.
            CbcSha2,
            /// AH with HMAC-SHA2-256.
            AhSha2,
            /// IPComp with deflate.
            Deflate,
        }

        impl How {
            /// The protocol of its header.
            fn proto(self) -> i32 {
                match self {
                    Self::Gcm | Self::CbcSha2 => IPPROTO_ESP,
                    Self::AhSha2 => IPPROTO_AH,
                    Self::Deflate => IPPROTO_IPCOMP,
                }
            }

            /// Its count of the packets with a wrong authenticator.
            fn badauth(self) -> u64 {
                if self == Self::AhSha2 {
                    AHCOUNTERS.read()[AhstatCounters::AhsBadauth as usize]
                } else {
                    esp(EspstatCounters::EspsBadauth)
                }
            }
        }

        /// One end of an SA from us to the gateway, over the outer family `oaf`.
        fn end(how: How, oaf: i32, esn: bool) -> PoolArc<Tdb> {
            let (src, dst) = if oaf == INET {
                (su(US), su(GW))
            } else {
                (su6("2001:db8::1"), su6("2001:db8::2"))
            };
            let key: [u8; 52] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5a);
            let (alg, ii) = match how {
                How::Gcm => (
                    XF_ESP,
                    IpsecInit {
                        ii_encalg: SADB_X_EALG_AESGCM16,
                        ii_enckey: &key[..20],
                        ..IpsecInit::default()
                    },
                ),
                How::AhSha2 => (
                    XF_AH,
                    IpsecInit {
                        ii_authalg: SADB_X_AALG_SHA2_256,
                        ii_authkey: &key[20..],
                        ..IpsecInit::default()
                    },
                ),
                How::CbcSha2 => (
                    XF_ESP,
                    IpsecInit {
                        ii_encalg: SADB_X_EALG_AES,
                        ii_enckey: &key[..16],
                        ii_authalg: SADB_X_AALG_SHA2_256,
                        ii_authkey: &key[20..],
                        ..IpsecInit::default()
                    },
                ),
                How::Deflate => (
                    XF_IPCOMP,
                    IpsecInit {
                        ii_compalg: SADB_X_CALG_DEFLATE,
                        ..IpsecInit::default()
                    },
                ),
            };
            writing(|w| {
                let tdb = testipsec::sa(w, SPI, src, dst, how.proto());
                tdb.n.get_mut(w).tdb_wnd = 64;
                if esn {
                    tdb.lock().set_flags(TDBF_ESN);
                }
                assert_eq!(tdb_init(w, &tdb, alg, &ii), Ok(()), "{how:?}");
                tdb
            })
        }

        /// The sender's end, and the receiver's on the tables.
        fn pair(how: How, oaf: i32, esn: bool) -> (PoolArc<Tdb>, PoolArc<Tdb>) {
            let (tx, rx) = (end(how, oaf, esn), end(how, oaf, esn));
            writing(|w| puttdb(w, &rx));
            (tx, rx)
        }

        /// Why a packet did not come through.
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Refused {
            NoSa,
            /// By the SA that it names, or by its transform.
            BySa,
        }

        /// Where the transport header of the packet `b` is, behind the IP header and IPv6's
        /// options, and its protocol.
        fn transport(b: &[u8]) -> (usize, i32) {
            if b[0] >> 4 == 4 {
                return (20, b[9].into());
            }
            let (mut off, mut nxt) = (40, i32::from(b[6]));
            while nxt == IPPROTO_HOPOPTS {
                nxt = b[off].into();
                off += 8 * (usize::from(b[off + 1]) + 1);
            }
            (off, nxt)
        }

        fn family(b: &[u8]) -> i32 {
            if b[0] >> 4 == 4 { INET } else { INET6 }
        }

        /// The packet `m` received, as `ip_deliver` hands it to its protocol's input; `udp`: as
        /// `udp_input` does with what was in a datagram.
        fn open(m: MbufBox, udp: bool) -> Result<MbufBox, Refused> {
            let b = bytes(&m);
            let (af, (skip, proto)) = (family(&b), transport(&b));
            let mut skip = skip as i32;
            let protoff = ipsec_protoff(&m, skip, af);
            let unknown = || {
                let ipcomp = IPCOMPCOUNTERS.read()[IpcompCounters::IpcompsNotdb as usize];
                let ah = AHCOUNTERS.read()[AhstatCounters::AhsNotdb as usize];
                esp(EspstatCounters::EspsNotdb) + ipcomp + ah
            };
            let before = unknown();
            let mut mp = Some(m);
            let inside = sending(|net| match proto {
                _ if udp => udpencap_input(&mut mp, skip, af, net),
                IPPROTO_IPCOMP => ipcomp46_input::<G>(&mut mp, &mut skip, proto, af, None, net),
                IPPROTO_AH => ah46_input::<G>(&mut mp, &mut skip, proto, af, None, net),
                _ => esp46_input::<G>(&mut mp, &mut skip, proto, af, None, net),
            });
            let Some(m) = mp else {
                assert_eq!(inside, IPPROTO_DONE);
                return Err(if unknown() == before {
                    Refused::BySa
                } else {
                    Refused::NoSa
                });
            };
            assert_eq!(unknown(), before);
            assert_eq!(inside, i32::from(bytes(&m)[protoff as usize]));
            Ok(m)
        }

        /// The packet `b` received over `ifp`.
        fn received(ifp: &Ifnet, b: &[u8]) -> MbufBox {
            let m = packet(b, transport(b).0);
            m.m_pkthdr().ph_ifidx.set(ifp.if_index.get());
            m
        }

        /// What comes out of the SA of the packet `b`.
        fn arrive(ifp: &Ifnet, b: &[u8]) -> Result<Vec<u8>, Refused> {
            open(received(ifp, b), false).map(|m| bytes(&m))
        }

        /// The datagram `b` of ESP without its UDP header, as `udp_input` leaves it: the headers
        /// before that one moved over it.
        fn out_of_udp(b: &[u8]) -> Vec<u8> {
            let (at, proto) = transport(b);
            assert_eq!(proto, IPPROTO_UDP);
            let uh = &b[at..at + 8];
            let len = ((b.len() - at) as u16).to_be_bytes();
            assert_eq!(uh[..6], [0x11, 0x94, 0x11, 0x94, len[0], len[1]]);
            [&b[..at], &b[at + 8..]].concat()
        }

        /// The families of the packet and of the SA, and whether it needs a tunnel.
        const PATHS: [(i32, i32, bool); 6] = [
            (INET, INET, false),
            (INET6, INET6, false),
            (INET, INET, true),
            (INET6, INET6, true),
            (INET, INET6, true),
            (INET6, INET, true),
        ];

        /// A packet of `payload` for the gateway, or for a host behind it.
        fn clear(af: i32, tunnel: bool, payload: &[u8]) -> Vec<u8> {
            match (af == INET, tunnel) {
                (true, false) => v4(GW, 0x4000, payload),
                (true, true) => v4(FAR, 0x4000, payload),
                (false, false) => v6("2001:db8::2", IPPROTO_TCP, payload),
                (false, true) => v6("fd00::9", IPPROTO_TCP, payload),
            }
        }

        /// What the one packet `s` on the wire says without a key: that it is whole, goes to
        /// the gateway, carries `proto` and was protected by `done`. Its header's length.
        fn on_the_wire(s: &Sent, oaf: i32, proto: i32, done: &[(u32, u8)]) -> usize {
            assert_eq!((i32::from(s.family), &s.done[..]), (oaf, done));
            if oaf == INET {
                check4(&s.bytes);
                assert_eq!(s.bytes[9], proto as u8);
                assert_eq!(s.bytes[12..16], US.to_be_bytes());
                assert_eq!(s.bytes[16..20], GW.to_be_bytes());
                20
            } else {
                let plen = usize::from(u16::from_be_bytes([s.bytes[4], s.bytes[5]]));
                assert_eq!((plen, s.bytes[6]), (s.bytes.len() - 40, proto as u8));
                assert_eq!(s.bytes[8..24], a6("2001:db8::1").s6_addr);
                assert_eq!(s.bytes[24..40], a6("2001:db8::2").s6_addr);
                40
            }
        }

        /// `got`, what came out of the SA, is the packet `p`, behind the outer header (`hdr`
        /// bytes) that a tunnel leaves for `ipip_input` to take off.
        fn is_the_packet(got: &[u8], p: &[u8], af: i32, tunnel: bool, hdr: usize) {
            if !tunnel {
                assert!(got == p);
                return;
            }
            let proto = if af == INET {
                IPPROTO_IPIP
            } else {
                IPPROTO_IPV6
            };
            assert_eq!(got[if hdr == 20 { 9 } else { 6 }], proto as u8);
            assert!(got[hdr..] == *p);
        }

        /// A bit of `b` turned.
        fn altered(b: &[u8], bit: usize) -> Vec<u8> {
            let mut b = b.to_vec();
            b[bit / 8] ^= 1 << (bit % 8);
            b
        }

        #[test]
        fn esp_and_ah_bring_the_packet_back_and_refuse_an_altered_one() {
            let _h = host();
            let (ifp, d) = wire(1500);
            let mut rng = XorShift::new(11);
            let mbufs = MBUFPL.nout();
            for how in [How::Gcm, How::CbcSha2, How::AhSha2] {
                let ah = how == How::AhSha2;
                // Where the SPI is in its header, and the number after it.
                let spi = if ah { 4 } else { 0 };
                for esn in [false, true] {
                    for (af, oaf, tunnel) in PATHS {
                        let what = (how, esn, af, oaf, tunnel);
                        let (tx, rx) = pair(how, oaf, esn);
                        for (seq, len) in (1u32..).zip([1usize, 64, 1300]) {
                            let payload = rng.bytes(len);
                            let p = clear(af, tunnel, &payload);
                            let r = process(&p, &tx, af, IPSP_DF_INHERIT);
                            assert_eq!(r, Ok(()), "{what:?}");
                            let s = d.one();
                            let done = [(SPI, how.proto() as u8)];
                            let hdr = on_the_wire(&s, oaf, how.proto(), &done);
                            let spi = hdr + spi;
                            assert_eq!(s.bytes[spi..spi + 4], SPI.to_be_bytes());
                            assert_eq!(s.bytes[spi + 4..spi + 8], seq.to_be_bytes());
                            if len >= 16 {
                                // AH hides nothing.
                                let shown = s.bytes.windows(16).any(|w| *w == payload[..16]);
                                assert_eq!(shown, ah, "{what:?}: in the clear");
                            }

                            // Each bit after the IP header, the authenticator's too; and of the
                            // source address, which AH alone covers.
                            let took = || {
                                let bytes = rx.tdb_cur_bytes.load(Ordering::Relaxed);
                                (rx.lock().tdb_rpl, bytes)
                            };
                            if len == 64 {
                                let before = took();
                                let bad = how.badauth();
                                let addr = if hdr == 20 { 12..16 } else { 8..24 };
                                let addr = if ah { addr } else { 0..0 };
                                let bits = (addr.start * 8..addr.end * 8)
                                    .chain(hdr * 8..s.bytes.len() * 8);
                                for bit in bits {
                                    let got = arrive(ifp, &altered(&s.bytes, bit));
                                    let want = if (spi * 8..(spi + 4) * 8).contains(&bit) {
                                        Refused::NoSa
                                    } else {
                                        Refused::BySa
                                    };
                                    assert_eq!(got, Err(want), "{what:?} bit {bit}");
                                }
                                assert_eq!(took(), before, "{what:?}");
                                // Behind the number, which the window may refuse first.
                                let covered = (s.bytes.len() - spi - 8 + addr.len()) * 8;
                                let bad = how.badauth() - bad;
                                assert!(bad >= covered as u64, "{what:?}: {bad}");
                            }

                            let got = arrive(ifp, &s.bytes).expect("received");
                            is_the_packet(&got, &p, af, tunnel, hdr);
                            assert_eq!(took().0, u64::from(seq), "{what:?}");
                            let again = arrive(ifp, &s.bytes);
                            assert_eq!(again, Err(Refused::BySa), "{what:?}: replayed");
                        }
                        assert_eq!(tx.has_flags(TDBF_USEDTUNNEL), tunnel);
                        writing(|w| tdb_delete(w, &rx));
                    }
                }
            }
            assert_eq!(MBUFPL.nout(), mbufs);
        }

        #[test]
        fn ipcomp_brings_back_what_it_made_smaller_and_leaves_the_rest() {
            let _h = host();
            let (ifp, d) = wire(1500);
            let mut rng = XorShift::new(12);
            let mbufs = MBUFPL.nout();
            let done = [(SPI, IPPROTO_IPCOMP as u8)];
            for (af, oaf, tunnel) in PATHS {
                let what = (af, oaf, tunnel);
                let (tx, rx) = pair(How::Deflate, oaf, false);
                let text: Vec<u8> = b"the quick brown fox; ".repeat(50);
                let p = clear(af, tunnel, &text);
                assert_eq!(process(&p, &tx, af, IPSP_DF_INHERIT), Ok(()), "{what:?}");
                let s = d.one();
                let hdr = on_the_wire(&s, oaf, IPPROTO_IPCOMP, &done);
                assert!(s.bytes.len() < p.len() / 2, "{what:?}: smaller");
                // The next header, no flags and the CPI.
                let nxt = match (tunnel, af == INET) {
                    (false, _) => TCP,
                    (true, true) => IPPROTO_IPIP as u8,
                    (true, false) => IPPROTO_IPV6 as u8,
                };
                assert_eq!(s.bytes[hdr..hdr + 4], [nxt, 0, 0x43, 0x21]);
                let got = arrive(ifp, &s.bytes).expect("received");
                is_the_packet(&got, &p, af, tunnel, hdr);

                // There is no authenticator: a bit changed is refused when the rest does not
                // inflate, and gives another packet when it does.
                let mut refused = 0;
                for bit in hdr * 8..s.bytes.len() * 8 {
                    match arrive(ifp, &altered(&s.bytes, bit)) {
                        Err(Refused::NoSa) => assert!((16..32).contains(&(bit - hdr * 8))),
                        Err(Refused::BySa) => refused += 1,
                        Ok(b) => assert!(b.len() >= hdr),
                    }
                }
                assert!(refused > 0, "{what:?}");
                let got = arrive(ifp, &s.bytes).expect("received still");
                is_the_packet(&got, &p, af, tunnel, hdr);

                // What does not get smaller, or is short, leaves as it came: no IPComp in it.
                for payload in [rng.bytes(1200), text[..10].to_vec()] {
                    let p = clear(af, tunnel, &payload);
                    assert_eq!(process(&p, &tx, af, IPSP_DF_INHERIT), Ok(()), "{what:?}");
                    let s = d.one();
                    let hdr = on_the_wire(&s, oaf, i32::from(nxt), &done);
                    is_the_packet(&s.bytes, &p, af, tunnel, hdr);
                }
                writing(|w| tdb_delete(w, &rx));
            }
            assert_eq!(MBUFPL.nout(), mbufs);
        }

        /// An IPv6 extension header that the hops on the way read stays before what protects the
        /// packet and names it (for IPComp, row 755 of `docs/OPENBSD_BUGS.md`): the packet comes
        /// back whole.
        #[test]
        fn an_extension_header_stays_before_what_protects_the_packet() {
            let _h = host();
            let (ifp, d) = wire(1500);
            let mbufs = MBUFPL.nout();
            let text = b"the quick brown fox; ".repeat(20);
            let options = [TCP, 0, 1, 4, 0, 0, 0, 0];
            let p = [&options[..], &text].concat();
            let p = v6("2001:db8::2", IPPROTO_HOPOPTS, &p);
            for how in [How::Gcm, How::CbcSha2, How::AhSha2, How::Deflate] {
                let proto = how.proto();
                let (tx, rx) = pair(how, INET6, false);
                let r = process(&p, &tx, INET6, IPSP_DF_INHERIT);
                assert_eq!(r, Ok(()), "{how:?}");
                let s = d.one();
                assert_eq!(s.done, [(SPI, proto as u8)], "{how:?}");
                let plen = (s.bytes.len() - 40) as u16;
                assert_eq!(s.bytes[4..6], plen.to_be_bytes(), "{how:?}");
                assert_eq!(s.bytes[6], IPPROTO_HOPOPTS as u8, "{how:?}");
                assert_eq!(s.bytes[40], proto as u8, "{how:?}");
                assert_eq!(s.bytes[41..48], options[1..], "{how:?}");
                assert_ne!(s.bytes[48..], p[48..], "{how:?}");
                assert!(arrive(ifp, &s.bytes).expect("received") == p, "{how:?}");
                writing(|w| tdb_delete(w, &rx));
            }
            assert_eq!(MBUFPL.nout(), mbufs);
        }

        /// Two SAs of one policy, the second over what the first made: compression under ESP or
        /// AH, and ESP under AH; the last in UDP.
        #[test]
        fn a_bundle_of_two_is_undone_in_the_other_order() {
            let _h = host();
            let (ifp, d) = wire(1500);
            let mbufs = MBUFPL.nout();
            for (first, second, udp) in [
                (How::Deflate, How::Gcm, false),
                (How::Deflate, How::CbcSha2, false),
                (How::Deflate, How::AhSha2, false),
                (How::Gcm, How::AhSha2, false),
                (How::Deflate, How::Gcm, true),
            ] {
                for (af, oaf, tunnel) in PATHS {
                    let what = (first, second, udp, af, oaf, tunnel);
                    let (first_tx, first_rx) = pair(first, oaf, false);
                    let (second_tx, second_rx) = pair(second, oaf, false);
                    if udp {
                        second_tx.lock().set_flags(TDBF_UDPENCAP);
                        second_rx.lock().set_flags(TDBF_UDPENCAP);
                    }
                    writing(|w| tdb_bundle(w, &first_tx, &second_tx)).expect("a bundle");
                    let p = clear(af, tunnel, &b"the quick brown fox; ".repeat(50));
                    let r = process(&p, &first_tx, af, IPSP_DF_INHERIT);
                    assert_eq!(r, Ok(()), "{what:?}");
                    let s = d.one();
                    let done = [(SPI, second.proto() as u8), (SPI, first.proto() as u8)];
                    let proto = if udp { IPPROTO_UDP } else { second.proto() };
                    let hdr = on_the_wire(&s, oaf, proto, &done);
                    let smaller = s.bytes.len() < p.len() / 2;
                    assert_eq!(smaller, first == How::Deflate, "{what:?}");

                    let sealed = if udp { out_of_udp(&s.bytes) } else { s.bytes };
                    let bad = altered(&sealed, (sealed.len() - 40) * 8);
                    let got = open(received(ifp, &bad), udp).err();
                    assert_eq!(got, Some(Refused::BySa), "{what:?}");
                    // One packet through both, as it goes on from input to input.
                    let m = open(received(ifp, &sealed), udp).expect("the second's undone");
                    assert_eq!(transport(&bytes(&m)), (hdr, first.proto()), "{what:?}");
                    let m = open(m, false).expect("the first's undone");
                    let inflated = m.flags() & M_COMP != 0;
                    assert_eq!(inflated, first == How::Deflate, "{what:?}");
                    let got = bytes(&m);
                    drop(m);
                    is_the_packet(&got, &p, af, tunnel, hdr);

                    writing(|w| {
                        tdb_unbundle(&first_tx);
                        tdb_unbundle(&second_tx);
                        tdb_delete(w, &first_rx);
                        tdb_delete(w, &second_rx);
                    });
                }
            }
            assert_eq!(MBUFPL.nout(), mbufs);
        }

        /// `p` with the checksum of its TCP segment, at `at`.
        fn summed(mut p: Vec<u8>, at: usize) -> Vec<u8> {
            let len = (p.len() - at) as u32;
            let addrs = if family(&p) == INET {
                p[12..20].to_vec()
            } else {
                p[8..40].to_vec()
            };
            p[at + 16..at + 18].fill(0);
            let pseudo = [&addrs[..], &len.to_be_bytes(), &[0, 0, 0, TCP]].concat();
            let mut b = [&pseudo[..], &p[at..]].concat();
            if b.len() % 2 != 0 {
                b.push(0);
            }
            let sum = cksum(&b);
            p[at + 16..at + 18].copy_from_slice(&sum.to_be_bytes());
            p
        }

        /// The IPv6 packet `b` with a hop-by-hop header of padding behind its IPv6 header.
        fn with_hop(b: &[u8]) -> Vec<u8> {
            let hop = [b[6], 0, 1, 4, 0, 0, 0, 0];
            let mut out = [&b[..40], &hop, &b[40..]].concat();
            out[6] = IPPROTO_HOPOPTS as u8;
            let plen = (out.len() - 40) as u16;
            out[4..6].copy_from_slice(&plen.to_be_bytes());
            out
        }

        // The last has a hop-by-hop header before UDP, as a peer sends it: ESP is named by it,
        // not by the IPv6 header (row 716 of `docs/OPENBSD_BUGS.md`). It is put there by hand,
        // over what no key covers: our own output puts UDP before it (row 702, kept as the C).
        #[test]
        fn esp_in_udp_brings_the_packet_back() {
            let _h = host();
            let (ifp, d) = wire(1500);
            let mut rng = XorShift::new(13);
            let mbufs = MBUFPL.nout();
            for how in [How::Gcm, How::CbcSha2] {
                let plain = PATHS.map(|path| (path, false));
                for ((af, oaf, tunnel), hop) in plain.into_iter().chain([(PATHS[1], true)]) {
                    let what = (how, af, oaf, tunnel, hop);
                    let (tx, rx) = pair(how, oaf, false);
                    tx.lock().set_flags(TDBF_UDPENCAP);
                    rx.lock().set_flags(TDBF_UDPENCAP);
                    // An odd length for the sum; ports, and no options.
                    let mut tcp = rng.bytes(101);
                    tcp[12] = 0x50;
                    let mut p = clear(af, tunnel, &tcp);
                    let at = p.len() - tcp.len();
                    p = summed(p, at);
                    assert_eq!(process(&p, &tx, af, IPSP_DF_INHERIT), Ok(()), "{what:?}");
                    let mut s = d.one();
                    if hop {
                        (p, s.bytes) = (with_hop(&p), with_hop(&s.bytes));
                    }
                    let hdr = if hop { 48 } else { 0 }.max(if oaf == INET { 20 } else { 40 });
                    assert_eq!(transport(&s.bytes), (hdr, IPPROTO_UDP), "{what:?}");
                    let sealed = out_of_udp(&s.bytes);
                    assert_eq!(sealed[hdr..hdr + 4], SPI.to_be_bytes());

                    let counts = [
                        EspstatCounters::EspsUdpencin,
                        EspstatCounters::EspsUdpinval,
                        EspstatCounters::EspsUdpneeded,
                    ];
                    let was = counts.map(esp);
                    // Out of UDP this SA takes nothing.
                    let mut bare = sealed.clone();
                    let named = if hop {
                        40
                    } else {
                        [6, 9][usize::from(oaf == INET)]
                    };
                    bare[named] = IPPROTO_ESP as u8;
                    assert_eq!(arrive(ifp, &bare), Err(Refused::BySa), "{what:?}");
                    let bad = altered(&sealed, (hdr + 30) * 8);
                    let got = open(received(ifp, &bad), true).err();
                    assert_eq!(got, Some(Refused::BySa), "{what:?}");

                    let m = open(received(ifp, &sealed), true).expect("received");
                    let got = bytes(&m);
                    drop(m);
                    if hop {
                        assert!(got == p, "{what:?}");
                    } else {
                        is_the_packet(&got, &p, af, tunnel, hdr);
                    }
                    let now = counts.map(esp);
                    assert_eq!([0, 1, 2].map(|i| now[i] - was[i]), [2, 0, 1], "{what:?}");
                    writing(|w| tdb_delete(w, &rx));
                }
            }
            assert_eq!(MBUFPL.nout(), mbufs);
        }

        /// The hard limit of bytes is reached at a packet: input's reference is then the SA's
        /// last, and the drop is counted on an SA that is on no table any more.
        #[test]
        fn an_sa_that_expires_at_a_packet_lives_until_its_end() {
            let _h = host();
            let (ifp, d) = wire(1500);
            let mbufs = MBUFPL.nout();
            for (af, oaf, tunnel) in PATHS {
                let what = (af, oaf, tunnel);
                let sas = TDB_POOL.nout();
                let (tx, rx) = pair(How::CbcSha2, oaf, false);
                writing(|w| rx.n.get_mut(w).tdb_exp_bytes = 300);
                rx.lock().set_flags(TDBF_BYTES);
                let p = clear(af, tunnel, &[7; 200]);
                let sealed = [0; 3].map(|_| {
                    assert_eq!(process(&p, &tx, af, IPSP_DF_INHERIT), Ok(()), "{what:?}");
                    d.one().bytes
                });
                expired();
                let hdr = transport(&sealed[0]).0;
                let got = arrive(ifp, &sealed[0]).expect("received");
                is_the_packet(&got, &p, af, tunnel, hdr);
                assert_eq!((expired(), TDB_POOL.nout()), (vec![], sas + 2));

                drop(rx);
                let dropped = ipsec(IpsecCounters::IpsecIdrops);
                assert_eq!(arrive(ifp, &sealed[1]), Err(Refused::BySa), "{what:?}");
                assert_eq!(expired(), [(SPI, SADB_EXT_LIFETIME_HARD)], "{what:?}");
                assert_eq!(ipsec(IpsecCounters::IpsecIdrops), dropped + 1);
                assert_eq!(TDB_POOL.nout(), sas + 1, "{what:?}: freed with the packet");
                assert_eq!(arrive(ifp, &sealed[2]), Err(Refused::NoSa), "{what:?}");
            }
            assert_eq!(MBUFPL.nout(), mbufs);
        }

        /// The MTU an SA is told fits the wire, but for one byte when ESP's padding is the
        /// longest: kept as the C (row 820 of `docs/OPENBSD_BUGS.md`).
        #[test]
        fn a_packet_of_the_mtu_an_sa_is_told_fits_but_for_the_longest_padding() {
            let _h = host();
            let (_, d) = wire(9000);
            for (how, period, longest) in [
                (How::Gcm, 4, 3),
                (How::CbcSha2, 16, 11),
                (How::AhSha2, 1, 1),
            ] {
                let (tx, rx) = pair(how, INET, false);
                let mut over = Vec::new();
                for mtu in 1400usize..=1500 {
                    tx.lock().set_flags(TDBF_USEDTUNNEL);
                    let size = sending(|net| ipsec_hdrsz(&tx, &net.reader())).expect("a size");
                    let p = clear(INET, true, &vec![7; mtu - size - 20]);
                    let r = process(&p, &tx, INET, IPSP_DF_INHERIT);
                    assert_eq!(r, Ok(()), "{how:?}");
                    let len = d.one().bytes.len();
                    assert!(len <= mtu + 1, "{how:?}: {len} for {mtu}");
                    if len > mtu {
                        over.push(mtu);
                    }
                }
                let want: Vec<usize> = (1400..=1500).filter(|n| n % period == longest).collect();
                assert_eq!(over, want, "{how:?}");
                assert_eq!(how == How::AhSha2, over.is_empty());
                writing(|w| tdb_delete(w, &rx));
            }
        }
    }
}
/* </TESTS> */

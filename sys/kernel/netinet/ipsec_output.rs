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
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy serves the image.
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
//!   which wraps in [`ipsec_adjust_mtu`]: PF_KEY tells it to userland (row 705).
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
//!
//! - `ipsec_hdrsz`'s -1 -> `None`.
//! **Cost.** Against the C, per SA applied: the same allocations and the same one tag; the
//! same lookups (none here but one `gettdb` per tag in [`ipsec_adjust_mtu`]); `tdb_mtx` taken
//! only by the first packet that gets a tunnel header, not by each; one status read for the
//! reader, the C's `NET_ASSERT_LOCKED`. The recursion over a bundle and through `ip_output` is
//! the C's (decision D5), its depth what the administrator chained.

use core::mem::{offset_of, size_of};
use core::sync::atomic::Ordering;

use hal::mem::malloc::M_NOWAIT;
use hal::mem::pod;
use hal::sync::klock::kernel_assert_locked;
use hal::sync::netlock::{NetHeld, NetReader};
use sysdefs::base::endian::htons;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;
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

use crate::net::ipsec_hooks::{
    AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE, UDPENCAP_ENABLE, UDPENCAP_PORT,
};
use crate::net::mbuf::{
    M_UDP_CSUM_OUT, Mbuf, MbufBox, PACKET_TAG_IPSEC_OUT_DONE, m_copydata, m_makespace, m_pullup,
};
use crate::net::mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use crate::net::pf_hooks::{pf, pf_tag_packet};
use crate::netinet::in_cksum::in_cksum;
use crate::netinet::ip_ah::ahstat_inc;
use crate::netinet::ip_esp::espstat_inc;
use crate::netinet::ip_input::IP_MTUDISC_TIMEOUT;
use crate::netinet::ip_ipcomp::ipcompstat_inc;
use crate::netinet::ip_ipip::ipip_output;
use crate::netinet::ip_ipsp::{
    IpsecXform, Tdb, TdbN, gettdb, ipsecstat_add, ipsecstat_pkt, tdb_arm_firstuse, tdb_onext,
    tdbstat_add, tdbstat_pkt,
};
use crate::netinet::ip_output::{ip_load, ip_output, ip_store};
use crate::netinet::ip_var::IP_RAWOUTPUT;
use crate::netinet6::ip6_output::{ip6_load, ip6_output, ip6_store};
use crate::time::tc::gettime;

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
pub fn ipsp_process_packet(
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
fn ipsp_process_done(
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
    const IDENT_LEN: i32 = size_of::<TdbIdent>() as i32;
    let mut mtag =
        m_tag_get(PACKET_TAG_IPSEC_OUT_DONE, IDENT_LEN, M_NOWAIT).ok_or(Errno::ENOMEM)?;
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
    if let Some(p) = pf() {
        p.pkt_addr_changed(&m);
    }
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
fn pullup(m: MbufBox, len: i32) -> Result<MbufBox, Errno> {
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

/// `ipsec_hdrsz(tdbp)`: the most bytes the SA adds to a packet, padding included. `None` (the
/// C's -1): nothing says how many, for an SA without its algorithm or of another protocol.
pub fn ipsec_hdrsz(tdb: &Tdb, net: &NetReader<'_>) -> Option<usize> {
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
pub fn ipsec_adjust_mtu(m: &Mbuf, mut mtu: u32, net: &NetHeld<'_>) {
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
    use hal::mem::pool::PoolArc;
    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::{NETLOCK, NetHeld, NetReader, NetWriter};
    use sysdefs::base::errno::Errno;
    use sysdefs::net::if_::{IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_UP};
    use sysdefs::net::socket::AF_INET;
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::{InAddr, SockaddrIn};
    use sysdefs::netinet::ip_ipsp::{SockaddrUnion, TdbIdent, XF_ESP};

    use crate::net::if_::{IFNETLIST, if_alloc_sadl, test_ifnet_with};
    use crate::net::if_var::{Ifnet, NetDriver};
    use crate::net::ipsec_hooks::{
        AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE, UDPENCAP_ENABLE, UDPENCAP_PORT,
    };
    use crate::net::mbuf::{Mbuf, MbufBox, PACKET_TAG_IPSEC_OUT_DONE, m_copyback, m_makespace};
    use crate::net::mbuf2::{m_tag_first, m_tag_get, m_tag_next, m_tag_prepend};
    use crate::net::proto::SockaddrView;
    use crate::net::route::Rtentry;
    use crate::netinet::ip_ipsp::{IpsecInit, IpsecXform, Tdb, TdbN, testipsec};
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
        let len = size_of::<TdbIdent>() as i32;
        let mut t = m_tag_get(PACKET_TAG_IPSEC_OUT_DONE, len, M_NOWAIT).expect("a tag");
        assert!(pod::put(t.data_mut(), 0, id));
        m_tag_prepend(m, t);
    }

    /// The internet's fixture, then IPsec's under its turn, the administrator's switches as
    /// the kernel boots with them.
    pub(crate) fn setup() -> (MutexGuard<'static, ()>, MutexGuard<'static, ()>) {
        let g = crate::netinet::ip_input::tests::setup();
        let t = testipsec::setup();
        ESP_ENABLE.store(1, Ordering::Relaxed);
        AH_ENABLE.store(1, Ordering::Relaxed);
        IPCOMP_ENABLE.store(0, Ordering::Relaxed);
        UDPENCAP_ENABLE.store(1, Ordering::Relaxed);
        UDPENCAP_PORT.store(4500, Ordering::Relaxed);
        FAIL.set(false);
        calls();
        (t, g)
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
        /// The next packet is refused, as by a transform out of crypto.
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }

    /// The calls of the transform since the last call of this.
    pub(crate) fn calls() -> Vec<(u32, i32, i32)> {
        CALLS.with(|c| core::mem::take(&mut *c.borrow_mut()))
    }

    /// The transform refuses its next packet with `EINVAL`.
    pub(crate) fn refuse_next() {
        FAIL.set(true);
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
            if FAIL.replace(false) {
                return Err(Errno::EINVAL);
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
                crate::net::mbuf::M_DONTWAIT,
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
    // SA of a packet learns.

    use std::vec;
    use std::vec::Vec;

    use hal::mem::pool::PoolArc;
    use sysdefs::netinet::in_::{IPPROTO_IPIP, IPPROTO_IPV6, IPPROTO_TCP};
    use sysdefs::netinet::ip_ipsp::IPSP_DF_OFF;

    use super::testout::{
        ADDED, bytes, calls, edit, idents, refuse_next, sa, sending, setup, su6, tag_done, wire,
        writing,
    };
    use super::*;
    use crate::crypto::xform::{
        AuthHash, EncXform, auth_hash_gmac_aes_128 as GMAC, auth_hash_hmac_sha1_96 as SHA1,
        auth_hash_hmac_sha2_256_128 as SHA2_256, auth_hash_hmac_sha2_512_256 as SHA2_512,
        enc_xform_3des as TDES, enc_xform_aes as AES, enc_xform_aes_gcm as GCM,
        enc_xform_null as NULL,
    };
    use crate::net::mbuf::{M_COPYALL, M_DONTWAIT, MBUFPL, m_copym};
    use crate::netinet::ip_ah::AHCOUNTERS;
    use crate::netinet::ip_esp::ESPCOUNTERS;
    use crate::netinet::ip_input::tests::{cksum, header, packet};
    use crate::netinet::ip_ipcomp::IPCOMPCOUNTERS;
    use crate::netinet::ip_ipip::IPE4;
    use crate::netinet::ip_ipsp::testipsec::su;
    use crate::netinet::ip_ipsp::{IPSEC_COUNTERS, puttdb, tdb_bundle, tdb_delete};
    use crate::netinet6::in6::tests::a6;
    use crate::testutil::fail_pool;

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
        // An SA without a tag leaves the packet's.
        assert_eq!((s.tag, s.rtableid), (3, 0));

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
        let rows: [Row; 13] = [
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
}
/* </TESTS> */

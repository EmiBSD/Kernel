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
//! IPsec output processing: `netinet/ipsec_output.c`. `ip_output` hands a packet that a
//! policy wants protected to `ipsp_process_packet`, which encapsulates it in IP when the SA
//! is a tunnel and calls the transform; the transform's callback `ipsp_process_done` adds the
//! UDP encapsulation if asked, tags the packet with the SA, applies the next SA of a bundle
//! or sends the result through `ip_output` again.
//!
//! Upstream: sys/netinet/ipsec_output.c @ 3ce1f3f79392
//!
//! Status: `ported` (M9c).
//!
//! ## Deviations
//! - The packet is `&'static Mbuf` (consumed on every path, as in C); IP headers are read and
//!   written as copies (`mtod_ip`/`mtod_ip_store`). Errors are `Result`s.
//! - `udpencap_enable`/`udpencap_port` are `AtomicI32`s.
//! - `INET6` is configured (feature `inet6`): the IPv6 header handling and `ip6_output`;
//!   the IPv6 header is read and written as a copy (`mtod_ip6`/`mtod_ip6_store`) and the
//!   extension header chain is walked with `m_copydata` as in C. `NPF` (pf(4)) is
//!   configured: `pf_tag_packet`, `pf_pkt_addr_changed`.

use core::mem::size_of;
use core::ptr;
use core::sync::atomic::Ordering;

use crate::kern::kern_lock::{mtx_enter, mtx_leave};
use crate::kern::kern_tc::gettime;
use crate::kern::kern_timeout::timeout_add_sec;
#[cfg(feature = "inet6")]
use crate::kern::uipc_mbuf::m_copydata;
use crate::kern::uipc_mbuf::{m_freem, m_makespace, m_pullup};
use crate::kern::uipc_mbuf2::{m_tag_find, m_tag_get, m_tag_prepend};
use crate::net::pf::{pf_pkt_addr_changed, pf_tag_packet};
use crate::netinet::in_::{
    INADDR_ANY, IPPROTO_AH, IPPROTO_ESP, IPPROTO_IPCOMP, IPPROTO_IPIP, IPPROTO_UDP,
};
#[cfg(feature = "inet6")]
use crate::netinet::in_::{IPPROTO_DSTOPTS, IPPROTO_HOPOPTS, IPPROTO_ROUTING};
use crate::netinet::in_cksum::in_cksum;
use crate::netinet::ip::{IP_DF, Ip};
use crate::netinet::ip_ah::AH_FLENGTH;
use crate::netinet::ip_esp::{EspstatCounters, espstat_inc};
use crate::netinet::ip_input::IP_MTUDISC_TIMEOUT;
use crate::netinet::ip_ipcomp::{IpcompCounters, ipcompstat_inc};
use crate::netinet::ip_ipip::ipip_output;
use crate::netinet::ip_ipsp::{
    IPSP_DF_INHERIT, IPSP_DF_OFF, IPSP_DF_ON, IpsecCounters, TDBF_FIRSTUSE, TDBF_INVALID,
    TDBF_SOFT_FIRSTUSE, TDBF_TUNNELING, TDBF_UDPENCAP, TDBF_USEDTUNNEL, Tdb, TdbCounters, TdbIdent,
    XF_IP4, gettdb, ipsecstat_add, ipsecstat_pkt, ipsp_address, tdb_ref, tdb_unref, tdbstat_add,
    tdbstat_pkt,
};
use crate::netinet::ip_output::ip_output;
use crate::netinet::ip_var::{IP_RAWOUTPUT, mtod_ip, mtod_ip_store};
#[cfg(feature = "inet6")]
use crate::netinet::ip6::{IPV6_MAXPACKET, Ip6Ext, Ip6Hdr};
use crate::netinet::ipsec_input::{AH_ENABLE, ESP_ENABLE, IPCOMP_ENABLE};
use crate::netinet::udp::Udphdr;
#[cfg(feature = "inet6")]
use crate::netinet6::in6::{In6Addr, in6_are_addr_equal, in6_is_addr_unspecified};
#[cfg(feature = "inet6")]
use crate::netinet6::ip6_output::ip6_output;
#[cfg(feature = "inet6")]
use crate::netinet6::ip6_var::{mtod_ip6, mtod_ip6_store};
use crate::sys::endian::{htons, ntohl};
use crate::sys::errno::Errno;
use crate::sys::malloc::M_NOWAIT;
#[cfg(feature = "inet6")]
use crate::sys::mbuf::M_UDP_CSUM_OUT;
use crate::sys::mbuf::{Mbuf, PACKET_TAG_IPSEC_OUT_DONE, mtod};
use crate::sys::socket::AF_INET;
#[cfg(feature = "inet6")]
use crate::sys::socket::AF_INET6;
use crate::sys::systm::{kernel_assert_locked, net_assert_locked};

/// \[a\] `udpencap_enable`: enabled by default (the kernel's since N6.6b0: its `udp_input`
/// and `udp_ctlinput` load it), re-exported.
pub use kernel::net::ipsec_hooks::UDPENCAP_ENABLE;
/// \[a\] `udpencap_port`: triggers decapsulation (the kernel's, N6.4c1: `in_baddynamic`
/// reads it).
pub use kernel::net::ipsec_hooks::UDPENCAP_PORT;

/// `ipsp_process_packet`: loop over a tdb chain, taking into consideration protocol
/// tunneling. `tunalready` is set if the first encapsulation header is already in place.
pub fn ipsp_process_packet(
    m: &'static Mbuf,
    tdb: &'static Tdb,
    af: i32,
    tunalready: bool,
    setdf: i32,
) -> Result<(), Errno> {
    let mut m = m;
    let mut setdf = setdf;

    let error: Errno = 'drop: {
        // Check that the transform is allowed by the administrator.
        let sproto = i32::from(tdb.tdb_sproto.get());
        if (sproto == IPPROTO_ESP && ESP_ENABLE.load(Ordering::Relaxed) == 0)
            || (sproto == IPPROTO_AH && AH_ENABLE.load(Ordering::Relaxed) == 0)
            || (sproto == IPPROTO_IPCOMP && IPCOMP_ENABLE.load(Ordering::Relaxed) == 0)
        {
            crate::ipsec_dprintf!(
                "ipsp_process_packet",
                "IPsec outbound packet dropped due to policy (check your sysctls)"
            );
            break 'drop Errno::EHOSTUNREACH;
        }

        // Sanity check.
        let Some(xf) = tdb.tdb_xform.get() else {
            crate::ipsec_dprintf!("ipsp_process_packet", "uninitialized TDB");
            break 'drop Errno::EHOSTUNREACH;
        };

        // Check if the SPI is invalid.
        if tdb.has_flags(TDBF_INVALID) {
            crate::ipsec_dprintf!(
                "ipsp_process_packet",
                "attempt to use invalid SA {}/{:08x}/{}",
                ipsp_address(&tdb.tdb_dst.get()),
                ntohl(tdb.tdb_spi.get()),
                tdb.tdb_sproto.get()
            );
            break 'drop Errno::ENXIO;
        }

        // Check that the network protocol is supported
        let dst = tdb.tdb_dst.get();
        match dst.sa_family() {
            AF_INET => {}
            #[cfg(feature = "inet6")]
            AF_INET6 => {}
            _ => {
                crate::ipsec_dprintf!(
                    "ipsp_process_packet",
                    "attempt to use SA {}/{:08x}/{} for protocol family {}",
                    ipsp_address(&dst),
                    ntohl(tdb.tdb_spi.get()),
                    tdb.tdb_sproto.get(),
                    dst.sa_family()
                );
                break 'drop Errno::EPFNOSUPPORT;
            }
        }

        // Register first use if applicable, setup relevant expiration timer.
        if tdb.tdb_first_use.get() == 0 {
            tdb.tdb_first_use.set(gettime() as u64);
            if tdb.has_flags(TDBF_FIRSTUSE)
                && timeout_add_sec(&tdb.tdb_first_tmo, tdb.tdb_exp_first_use.get() as i32)
            {
                tdb_ref(Some(tdb));
            }
            if tdb.has_flags(TDBF_SOFT_FIRSTUSE)
                && timeout_add_sec(&tdb.tdb_sfirst_tmo, tdb.tdb_soft_first_use.get() as i32)
            {
                tdb_ref(Some(tdb));
            }
        }

        // Check for tunneling if we don't have the first header in place. When doing
        // Ethernet-over-IP, we are handed an already-encapsulated frame, so we don't need to
        // re-encapsulate.
        if !tunalready {
            let mut ip_dst = None;
            #[cfg(feature = "inet6")]
            let mut ip6_dst: Option<In6Addr> = None;
            // If the target protocol family is different, we know we'll be doing tunneling.
            if af == i32::from(dst.sa_family()) {
                let hlen = match af {
                    x if x == i32::from(AF_INET) => size_of::<Ip>() as i32,
                    #[cfg(feature = "inet6")]
                    x if x == i32::from(AF_INET6) => size_of::<Ip6Hdr>() as i32,
                    _ => 0,
                };

                // Bring the network header in the first mbuf.
                if (m.m_len().get() as i32) < hlen {
                    match m_pullup(m, hlen) {
                        Some(mm) => m = mm,
                        None => return Err(Errno::ENOBUFS),
                    }
                }

                if af == i32::from(AF_INET) {
                    let ip = mtod_ip(m);

                    // This is not a bridge packet, remember if we had IP_DF.
                    if setdf == IPSP_DF_INHERIT {
                        setdf = if ip.ip_off & htons(IP_DF) != 0 {
                            IPSP_DF_ON
                        } else {
                            IPSP_DF_OFF
                        };
                    }
                    ip_dst = Some(ip.ip_dst);
                }

                #[cfg(feature = "inet6")]
                if af == i32::from(AF_INET6) {
                    ip6_dst = Some(mtod_ip6(m).ip6_dst);
                }
            }

            #[cfg(feature = "inet6")]
            let v6_mismatch = dst.sa_family() == AF_INET6
                && !in6_is_addr_unspecified(&dst.sin6_addr())
                && ip6_dst.is_some_and(|d| !in6_are_addr_equal(&dst.sin6_addr(), &d));
            #[cfg(not(feature = "inet6"))]
            let v6_mismatch = false;

            // Do the appropriate encapsulation, if necessary.
            if i32::from(dst.sa_family()) != af // PF mismatch
                || tdb.has_flags(TDBF_TUNNELING) // Tunneling needed
                || xf.xf_type == XF_IP4 // ditto
                || (dst.sa_family() == AF_INET
                    && dst.sin_addr().s_addr != INADDR_ANY
                    && ip_dst.is_some_and(|d| dst.sin_addr().s_addr != d.s_addr))
                || v6_mismatch
            {
                // Fix IPv4 header checksum and length.
                if af == i32::from(AF_INET) {
                    if (m.m_len().get() as usize) < size_of::<Ip>() {
                        match m_pullup(m, size_of::<Ip>() as i32) {
                            Some(mm) => m = mm,
                            None => return Err(Errno::ENOBUFS),
                        }
                    }

                    let mut ip = mtod_ip(m);
                    ip.ip_len = htons(m.m_pkthdr().len.get() as u16);
                    ip.ip_sum = 0;
                    mtod_ip_store(m, &ip);
                    ip.ip_sum = in_cksum(m, i32::from(ip.ip_hl()) << 2);
                    mtod_ip_store(m, &ip);
                }

                // Fix IPv6 header payload length.
                #[cfg(feature = "inet6")]
                if af == i32::from(AF_INET6) {
                    if (m.m_len().get() as usize) < size_of::<Ip6Hdr>() {
                        match m_pullup(m, size_of::<Ip6Hdr>() as i32) {
                            Some(mm) => m = mm,
                            None => return Err(Errno::ENOBUFS),
                        }
                    }

                    if m.m_pkthdr().len.get() as usize - size_of::<Ip6Hdr>() > IPV6_MAXPACKET {
                        // No jumbogram support.
                        break 'drop Errno::ENXIO; /*?*/
                    }
                    let mut ip6 = mtod_ip6(m);
                    ip6.ip6_plen =
                        htons((m.m_pkthdr().len.get() as usize - size_of::<Ip6Hdr>()) as u16);
                    mtod_ip6_store(m, &ip6);
                }

                // Encapsulate -- m may be changed or set to NULL.
                let mut mp = Some(m);
                let r = ipip_output(&mut mp, tdb);
                match (mp, r) {
                    (None, Ok(())) => return Err(Errno::EFAULT),
                    (None, Err(e)) => return Err(e),
                    (Some(mm), Err(e)) => {
                        m = mm;
                        break 'drop e;
                    }
                    (Some(mm), Ok(())) => m = mm,
                }

                if dst.sa_family() == AF_INET && setdf == IPSP_DF_ON {
                    if (m.m_len().get() as usize) < size_of::<Ip>() {
                        match m_pullup(m, size_of::<Ip>() as i32) {
                            Some(mm) => m = mm,
                            None => return Err(Errno::ENOBUFS),
                        }
                    }

                    let mut ip = mtod_ip(m);
                    ip.ip_off |= htons(IP_DF);
                    mtod_ip_store(m, &ip);
                }

                // Remember that we appended a tunnel header.
                mtx_enter(&tdb.tdb_mtx);
                tdb.set_flags(TDBF_USEDTUNNEL);
                mtx_leave(&tdb.tdb_mtx);
            }
        }

        // If this is just an IP-IP TDB and we're told there's already an encapsulation
        // header or ipip_output() has encapsulated it, move on.
        if xf.xf_type == XF_IP4 {
            return ipsp_process_done(m, tdb);
        }

        // Extract some information off the headers.
        let (hlen, off) = match dst.sa_family() {
            AF_INET => {
                let ip = mtod_ip(m);
                (
                    i32::from(ip.ip_hl()) << 2,
                    core::mem::offset_of!(Ip, ip_p) as i32,
                )
            }
            #[cfg(feature = "inet6")]
            AF_INET6 => {
                let ip6 = mtod_ip6(m);
                let mut hlen = size_of::<Ip6Hdr>() as i32;
                let mut off = core::mem::offset_of!(Ip6Hdr, ip6_nxt) as i32;
                let mut nxt = i32::from(ip6.ip6_nxt);
                let mut dstopt = 0;

                // chase mbuf chain to find the appropriate place to put AH/ESP/IPcomp
                // header.
                //	IPv6 hbh dest1 rthdr ah* [esp* dest2 payload]
                loop {
                    match nxt {
                        // we should not skip security header added beforehand.
                        IPPROTO_AH | IPPROTO_ESP | IPPROTO_IPCOMP => break,

                        IPPROTO_HOPOPTS | IPPROTO_DSTOPTS | IPPROTO_ROUTING => {
                            // if we see 2nd destination option header, we should stop
                            // there.
                            if nxt == IPPROTO_DSTOPTS && dstopt != 0 {
                                break;
                            }

                            if nxt == IPPROTO_DSTOPTS {
                                // seen 1st or 2nd destination option. next time we see
                                // one, it must be 2nd.
                                dstopt = 1;
                            } else if nxt == IPPROTO_ROUTING {
                                // if we see destination option next time, it must be
                                // dest2.
                                dstopt = 2;
                            }
                            if (m.m_pkthdr().len.get() as usize)
                                < hlen as usize + size_of::<Ip6Ext>()
                            {
                                break 'drop Errno::EINVAL;
                            }
                            // skip this header
                            let mut ip6e = [0u8; size_of::<Ip6Ext>()];
                            m_copydata(m, hlen, &mut ip6e);
                            let ip6e = Ip6Ext {
                                ip6e_nxt: ip6e[core::mem::offset_of!(Ip6Ext, ip6e_nxt)],
                                ip6e_len: ip6e[core::mem::offset_of!(Ip6Ext, ip6e_len)],
                            };
                            nxt = i32::from(ip6e.ip6e_nxt);
                            off = hlen + core::mem::offset_of!(Ip6Ext, ip6e_nxt) as i32;
                            // we will never see nxt == IPPROTO_AH so it is safe to omit AH
                            // case.
                            hlen += (i32::from(ip6e.ip6e_len) + 1) << 3;
                        }
                        _ => break,
                    }
                    if hlen >= m.m_pkthdr().len.get() {
                        break;
                    }
                }
                (hlen, off)
            }
            _ => break 'drop Errno::EPFNOSUPPORT,
        };

        if m.m_pkthdr().len.get() < hlen {
            break 'drop Errno::EINVAL;
        }

        ipsecstat_add(
            IpsecCounters::IpsecOuncompbytes,
            m.m_pkthdr().len.get() as u64,
        );
        tdbstat_add(
            tdb,
            TdbCounters::TdbOuncompbytes,
            m.m_pkthdr().len.get() as u64,
        );

        // Non expansion policy for IPCOMP
        if sproto == IPPROTO_IPCOMP
            && let Some(comp) = tdb.tdb_compalgxform.get()
            && ((m.m_pkthdr().len.get() - hlen) as usize) < comp.minlen
        {
            // No need to compress, leave the packet untouched
            ipcompstat_inc(IpcompCounters::IpcompsMinlen);
            return ipsp_process_done(m, tdb);
        }

        // Invoke the IPsec transform.
        let Some(output) = xf.xf_output else {
            break 'drop Errno::EHOSTUNREACH;
        };
        return output(m, tdb, hlen, off);
    };
    // drop:
    m_freem(m);
    Err(error)
}

/// `ipsp_process_done`: called by the IPsec output transform callbacks, to transmit the
/// packet or do further processing, as necessary.
pub fn ipsp_process_done(m: &'static Mbuf, tdb: &'static Tdb) -> Result<(), Errno> {
    net_assert_locked("ipsp_process_done");

    tdb.tdb_last_used.set(gettime() as u64);

    let dst = tdb.tdb_dst.get();
    let error: Errno = 'drop: {
        if tdb.has_flags(TDBF_UDPENCAP) {
            let udpencap_port_local = UDPENCAP_PORT.load(Ordering::Relaxed);

            if UDPENCAP_ENABLE.load(Ordering::Relaxed) == 0 || udpencap_port_local == 0 {
                break 'drop Errno::ENXIO;
            }

            let iphlen = match dst.sa_family() {
                AF_INET => size_of::<Ip>() as i32,
                #[cfg(feature = "inet6")]
                AF_INET6 => size_of::<Ip6Hdr>() as i32,
                _ => {
                    crate::ipsec_dprintf!(
                        "ipsp_process_done",
                        "unknown protocol family ({})",
                        dst.sa_family()
                    );
                    break 'drop Errno::EPFNOSUPPORT;
                }
            };

            let Some((mi, roff)) = m_makespace(m, iphlen, size_of::<Udphdr>() as i32) else {
                break 'drop Errno::ENOMEM;
            };
            let sport = htons(udpencap_port_local as u16);
            let dport = if tdb.tdb_udpencap_port.get() != 0 {
                tdb.tdb_udpencap_port.get()
            } else {
                sport
            };
            let ulen = htons((m.m_pkthdr().len.get() - iphlen) as u16);
            let uh = Udphdr {
                uh_sport: sport,
                uh_dport: dport,
                uh_ulen: ulen,
                uh_sum: 0,
            };
            // SAFETY: `m_makespace` made `sizeof(struct udphdr)` contiguous bytes at `roff` of
            // `mi`; written unaligned.
            unsafe { ptr::write_unaligned(mtod::<u8>(mi).add(roff as usize).cast::<Udphdr>(), uh) };
            #[cfg(feature = "inet6")]
            if dst.sa_family() == AF_INET6 {
                m.m_pkthdr()
                    .csum_flags
                    .set(m.m_pkthdr().csum_flags.get() | M_UDP_CSUM_OUT);
            }
            espstat_inc(EspstatCounters::EspsUdpencout);
        }

        match dst.sa_family() {
            AF_INET => {
                // Fix the header length, for AH processing.
                let mut ip = mtod_ip(m);
                ip.ip_len = htons(m.m_pkthdr().len.get() as u16);
                if tdb.has_flags(TDBF_UDPENCAP) {
                    ip.ip_p = IPPROTO_UDP as u8;
                }
                mtod_ip_store(m, &ip);
            }
            #[cfg(feature = "inet6")]
            AF_INET6 => {
                // Fix the header length, for AH processing.
                if (m.m_pkthdr().len.get() as usize) < size_of::<Ip6Hdr>() {
                    break 'drop Errno::ENXIO;
                }
                if m.m_pkthdr().len.get() as usize - size_of::<Ip6Hdr>() > IPV6_MAXPACKET {
                    // No jumbogram support.
                    break 'drop Errno::ENXIO;
                }
                let mut ip6 = mtod_ip6(m);
                ip6.ip6_plen =
                    htons((m.m_pkthdr().len.get() as usize - size_of::<Ip6Hdr>()) as u16);
                if tdb.has_flags(TDBF_UDPENCAP) {
                    ip6.ip6_nxt = IPPROTO_UDP as u8;
                }
                mtod_ip6_store(m, &ip6);
            }
            _ => {
                crate::ipsec_dprintf!(
                    "ipsp_process_done",
                    "unknown protocol family ({})",
                    dst.sa_family()
                );
                break 'drop Errno::EPFNOSUPPORT;
            }
        }

        // Add a record of what we've done or what needs to be done to the packet.
        let Some(mtag) = m_tag_get(
            PACKET_TAG_IPSEC_OUT_DONE,
            size_of::<TdbIdent>() as i32,
            M_NOWAIT,
        ) else {
            crate::ipsec_dprintf!("ipsp_process_done", "could not allocate packet tag");
            break 'drop Errno::ENOMEM;
        };

        // SAFETY: the tag was allocated with `size_of::<TdbIdent>()` bytes of data.
        unsafe { TdbIdent::of(tdb).write(mtag.data()) };

        m_tag_prepend(m, mtag);

        ipsecstat_pkt(
            IpsecCounters::IpsecOpackets,
            IpsecCounters::IpsecObytes,
            m.m_pkthdr().len.get() as u64,
        );
        tdbstat_pkt(
            tdb,
            TdbCounters::TdbOpackets,
            TdbCounters::TdbObytes,
            m.m_pkthdr().len.get() as u64,
        );

        // If there's another (bundled) TDB to apply, do so.
        if let Some(tdbo) = tdb_ref(tdb.tdb_onext.get()) {
            kernel_assert_locked();
            let error =
                ipsp_process_packet(m, tdbo, i32::from(dst.sa_family()), false, IPSP_DF_INHERIT);
            tdb_unref(Some(tdbo));
            return error;
        }

        // Add pf tag if requested.
        pf_tag_packet(m, i32::from(tdb.tdb_tag.get()), -1);
        pf_pkt_addr_changed(m);
        if tdb.tdb_rdomain.get() != tdb.tdb_rdomain_post.get() {
            m.m_pkthdr().ph_rtableid.set(tdb.tdb_rdomain_post.get());
        }

        // We're done with IPsec processing, transmit the packet using the appropriate network
        // protocol (IP or IPv6). SPD lookup will be performed again there.
        return match dst.sa_family() {
            AF_INET => ip_output(m, None, None, IP_RAWOUTPUT, None, None, 0),
            #[cfg(feature = "inet6")]
            AF_INET6 => {
                // We don't need massage, IPv6 header fields are always in net endian.
                ip6_output(m, None, None, 0, None, None)
            }
            _ => {
                m_freem(m);
                Err(Errno::EPFNOSUPPORT)
            }
        };
    };
    // drop:
    m_freem(m);
    Err(error)
}

/// `ipsec_hdrsz`: the bytes `tdbp` adds to a packet, -1 when unknown.
pub fn ipsec_hdrsz(tdbp: &Tdb) -> isize {
    let mut adjust: isize = match i32::from(tdbp.tdb_sproto.get()) {
        IPPROTO_IPIP => 0,
        IPPROTO_ESP => {
            let Some(enc) = tdbp.tdb_encalgxform.get() else {
                return -1;
            };

            // Header length
            let mut adjust = 2 * 4 + tdbp.tdb_ivlen.get() as isize;
            if tdbp.has_flags(TDBF_UDPENCAP) {
                adjust += size_of::<Udphdr>() as isize;
            }
            // Authenticator
            if let Some(auth) = tdbp.tdb_authalgxform.get() {
                adjust += auth.authsize as isize;
            }
            // Padding
            adjust += (enc.blocksize as isize).max(4);
            adjust
        }
        IPPROTO_AH => {
            let Some(auth) = tdbp.tdb_authalgxform.get() else {
                return -1;
            };

            AH_FLENGTH as isize + 4 + auth.authsize as isize
        }
        _ => return -1,
    };

    if !tdbp.has_flags(TDBF_TUNNELING) && !tdbp.has_flags(TDBF_USEDTUNNEL) {
        return adjust;
    }

    match tdbp.tdb_dst.get().sa_family() {
        AF_INET => adjust += size_of::<Ip>() as isize,
        #[cfg(feature = "inet6")]
        AF_INET6 => adjust += size_of::<Ip6Hdr>() as isize,
        _ => {}
    }

    adjust
}

/// `ipsec_adjust_mtu`: lowers the MTU of every SA the packet went out through (its
/// `IPSEC_OUT_DONE` tags) to fit `mtu`.
pub fn ipsec_adjust_mtu(m: &Mbuf, mtu: u32) {
    net_assert_locked("ipsec_adjust_mtu");

    let mut mtu = mtu;
    let mut mtag = m_tag_find(m, PACKET_TAG_IPSEC_OUT_DONE, None);
    while let Some(t) = mtag {
        // SAFETY: `IPSEC_OUT_DONE` tags carry a `struct tdb_ident` (`ipsp_process_done`).
        let tdbi = unsafe { TdbIdent::read(t.data()) };
        let Some(tdbp) = gettdb(tdbi.rdomain, tdbi.spi, &tdbi.dst, tdbi.proto) else {
            break;
        };

        let adjust = ipsec_hdrsz(tdbp);
        if adjust == -1 {
            tdb_unref(Some(tdbp));
            break;
        }

        mtu = mtu.wrapping_sub(adjust as u32);
        tdbp.tdb_mtu.set(mtu);
        tdbp.tdb_mtutimeout
            .set(gettime() as u64 + IP_MTUDISC_TIMEOUT.load(Ordering::Relaxed) as u64);
        crate::ipsec_dprintf!(
            "ipsec_adjust_mtu",
            "spi {:08x} mtu {} adjust {} mbuf {:p}",
            ntohl(tdbp.tdb_spi.get()),
            tdbp.tdb_mtu.get(),
            adjust,
            m
        );
        tdb_unref(Some(tdbp));
        mtag = m_tag_find(m, PACKET_TAG_IPSEC_OUT_DONE, Some(t));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
#[cfg(feature = "inet6")]
mod tests {
    // Host tests for `ipsec_hdrsz`: the bytes an SA adds to a packet, with the IPv6 tunnel header
    // of an SA whose destination is IPv6.

    use super::*;
    use crate::crypto::xform::auth_hash_hmac_sha1_96;
    use crate::netinet::in_::SockaddrIn;
    use crate::netinet::ip_ipsp::SockaddrUnion;
    use crate::netinet6::in6::{In6Addr, SockaddrIn6};
    use crate::sys::socket::AF_INET6;

    fn su6() -> SockaddrUnion {
        SockaddrUnion::from_sin6(&SockaddrIn6 {
            sin6_len: size_of::<SockaddrIn6>() as u8,
            sin6_family: AF_INET6,
            sin6_addr: In6Addr::new([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            ..SockaddrIn6::default()
        })
    }

    #[test]
    fn an_ipv6_tunnel_adds_an_ipv6_header() {
        let t = Tdb::new();
        t.tdb_dst.set(su6());
        t.tdb_sproto.set(IPPROTO_AH as u8);
        t.tdb_authalgxform.set(Some(&auth_hash_hmac_sha1_96));

        // AH: its header, a word, the authenticator.
        let ah = (AH_FLENGTH + 4 + usize::from(auth_hash_hmac_sha1_96.authsize)) as isize;
        assert_eq!(ipsec_hdrsz(&t), ah);

        // A tunnel adds the outer header of the SA's family.
        t.set_flags(TDBF_TUNNELING);
        assert_eq!(ipsec_hdrsz(&t), ah + 40);
        t.tdb_dst.set(SockaddrUnion::from_sin(&SockaddrIn {
            sin_len: 16,
            sin_family: AF_INET,
            ..SockaddrIn::default()
        }));
        assert_eq!(ipsec_hdrsz(&t), ah + 20);

        // IP-in-IP alone adds only the tunnel header, and an unknown protocol has no size.
        t.tdb_dst.set(su6());
        t.tdb_sproto.set(IPPROTO_IPIP as u8);
        assert_eq!(ipsec_hdrsz(&t), 40);
        t.tdb_sproto.set(99);
        assert_eq!(ipsec_hdrsz(&t), -1);
    }
}

#[cfg(test)]
#[cfg(feature = "inet6")]
pub(crate) mod ipsec_diff {
    // The kernel's output processing (`kernel::netinet::ipsec_output`, unwired until N8.7)
    // against this file's, which runs the image: the same random packets given to the same
    // random SAs, alone and in a bundle, end in the kernel's `ip_output` and `ip6_output` on
    // both sides, at an interface that keeps what it is given: the same answers, packets,
    // tags, counters and marks on the SA. The transform is a double on both sides, since the
    // real ones have their own tests. Then `ipsec_hdrsz` over random SAs. Goes with this file.

    use std::boxed::Box;
    use std::cell::Cell;
    use std::sync::Mutex;
    use std::vec::Vec;

    use hal::sync::klock::{kernel_lock, kernel_unlock};
    use hal::sync::netlock::{NetReader, NetWriter, lend_detached};
    use kernel::net::if_var::NetDriver;
    use kernel::net::mbuf::{self as nm, MBUFPL, MbufBox};
    use kernel::net::mbuf2::{m_tag_first, m_tag_next};
    use kernel::net::proto::SockaddrView;
    use kernel::netinet::ip_ipsp as ki;
    use kernel::netinet::ipsec_output as native;

    use super::*;
    use crate::crypto::xform::{
        auth_hash_gmac_aes_128, auth_hash_hmac_sha1_96, auth_hash_hmac_sha2_256_128,
        auth_hash_hmac_sha2_512_256, comp_algo_deflate, enc_xform_3des, enc_xform_aes,
        enc_xform_aes_gcm, enc_xform_null,
    };
    use crate::kern::uipc_mbuf::{m_copyback, m_makespace};
    use crate::net::if_::tests::test_packet;
    use crate::net::if_::{IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_UP};
    use crate::net::if_var::Ifnet;
    use crate::net::route::Rtentry;
    use crate::netinet::in_::{IPPROTO_UDP, SockaddrIn};
    use crate::netinet::ip_ah::{AhstatCounters, ahstat_inc};
    use crate::netinet::ip_input::tests::{bytes, configure, sin};
    use crate::netinet::ip_ipcomp::ipcompstat_inc;
    use crate::netinet::ip_ipip::{IPIPCOUNTERS, ipe4_attach, ipe4_init, ipe4_input, ipe4_zeroize};
    use crate::netinet::ip_ipsp::{
        IPSP_DF_INHERIT, IPSP_DF_OFF, IPSP_DF_ON, SockaddrUnion, TDBF_INVALID, XF_ESP, Xformsw,
        ipsp_reset, tdb_alloc,
    };
    use crate::netinet::ip_var::IPCOUNTERS;
    use crate::netinet::ipsec_input::{AHCOUNTERS, ESPCOUNTERS, IPCOMPCOUNTERS, IPSECCOUNTERS};
    use crate::netinet6::in6::tests::a6;
    use crate::netinet6::in6::{In6Addr, SockaddrIn6};
    use crate::netinet6::ip6_input::IP6COUNTERS;
    use crate::sys::mbuf::{M_DONTWAIT, unpark};
    use crate::sys::socket::AF_UNSPEC;
    use crate::sys::systm::{net_lock, net_unlock};

    /// A random number below its argument.
    pub(crate) fn random(seed: u64) -> impl FnMut(u64) -> u64 {
        let mut x = seed;
        move |n| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405);
            (x >> 33) % n
        }
    }

    /// The sum of the IPv4 header `h`: 0xffff when its checksum is right.
    fn ip_sum(h: &[u8]) -> u32 {
        let mut sum: u32 = h
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum
    }

    /// Whether two packets are the same but for what each side draws at random: `ip_id` in a
    /// tunnel's IPv4 header, with the checksum that covers it (`summed`: right on both sides),
    /// and the id of an IPv6 packet's fragments.
    pub(crate) fn alike(a: &[u8], b: &[u8], summed: bool) -> bool {
        let tunnel = |h: usize| {
            [a, b].iter().all(|p| {
                p.get(h..h + 20)
                    .is_some_and(|p| p[0] == 0x45 && (!summed || ip_sum(p) == 0xffff))
            })
        };
        let frag6 = a.first().is_some_and(|v| v >> 4 == 6) && a[6] == 44;
        a.len() == b.len()
            && (0..a.len()).filter(|&i| a[i] != b[i]).all(|i| {
                let v4 = [4, 5, 10, 11]
                    .iter()
                    .any(|&f| i.checked_sub(f).is_some_and(tunnel));
                v4 || (frag6 && (44..48).contains(&i))
            })
    }

    /// A packet as the interface got it.
    #[derive(Debug)]
    pub(crate) struct Sent {
        bytes: Vec<u8>,
        /// Its tags: their type and data.
        tags: Vec<(u16, Vec<u8>)>,
        /// The family it was sent to, pf's tag, the routing table, the flags of the mbuf and
        /// of its checksums.
        what: (u8, u16, u32, u16, u16),
    }

    /// The driver of the interface, which keeps what it is given to send.
    pub(crate) struct Wire(Mutex<Vec<Sent>>);

    impl NetDriver for Wire {
        fn ioctl(&self, ifp: &'static Ifnet, _: u64, _: &mut [u8]) -> Result<(), Errno> {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP | IFF_RUNNING);
            Ok(())
        }

        fn output(
            &self,
            _: &'static Ifnet,
            m: MbufBox,
            dst: SockaddrView<'_>,
            _: Option<&Rtentry>,
        ) -> Result<(), Errno> {
            let mut tags = Vec::new();
            let mut t = m_tag_first(&m);
            while let Some(tag) = t {
                tags.push((tag.m_tag_id.get(), tag.bytes().to_vec()));
                t = m_tag_next(&m, tag);
            }
            let ph = m.m_pkthdr();
            self.0.lock().unwrap().push(Sent {
                bytes: bytes(&m),
                tags,
                what: (
                    dst.family(),
                    ph.pf.tag.get(),
                    ph.ph_rtableid.get(),
                    m.flags(),
                    ph.csum_flags.get(),
                ),
            });
            Ok(())
        }
    }

    impl Wire {
        fn take(&self) -> Vec<Sent> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    /// An interface of MTU 1500 with 10.0.2.15/24 and fd00:77::1/64, and its driver.
    pub(crate) fn wire() -> (&'static Ifnet, &'static Wire) {
        let d: &'static Wire = Box::leak(Box::new(Wire(Mutex::default())));
        let ifp = kernel::net::if_::test_ifnet_fresh(b"wir0", d);
        ifp.if_flags.set(IFF_BROADCAST | IFF_MULTICAST);
        ifp.if_mtu.set(1500);
        kernel::net::if_::if_alloc_sadl(ifp);
        kernel_lock();
        crate::net::if_::if_attach(ifp);
        kernel_unlock();
        configure(ifp, [10, 0, 2, 15], [255, 255, 255, 0]);
        crate::netinet::in_pcb::tests::inet6::address6(ifp);
        drop(d.take());
        (ifp, d)
    }

    /// What the transform's double puts where the real ones put their header.
    const ADDED: [u8; 4] = [0xdb, 0x2c, 0x6c, 0xbd];

    std::thread_local! {
        /// The double refuses its packet after so many, once.
        static REFUSE: Cell<Option<u32>> = const { Cell::new(None) };
    }

    /// Whether the double refuses this packet.
    fn refused() -> bool {
        let n = REFUSE.take();
        REFUSE.set(n.and_then(|n| n.checked_sub(1)));
        n == Some(0)
    }

    /// The double as `bsd`'s transform: like the C's, it calls [`ipsp_process_done`] and
    /// counts its failure.
    fn double_output(
        m: &'static Mbuf,
        tdb: &'static Tdb,
        skip: i32,
        protoff: i32,
    ) -> Result<(), Errno> {
        if refused() {
            m_freem(m);
            return Err(Errno::EINVAL);
        }
        let sproto = tdb.tdb_sproto.get();
        assert!(m_makespace(m, skip, 4).is_some());
        m_copyback(m, skip, &ADDED, M_DONTWAIT).unwrap();
        m_copyback(m, protoff, &[sproto], M_DONTWAIT).unwrap();
        let r = ipsp_process_done(m, tdb);
        if r.is_err() {
            match i32::from(sproto) {
                IPPROTO_ESP => espstat_inc(EspstatCounters::EspsOutfail),
                IPPROTO_AH => ahstat_inc(AhstatCounters::AhsOutfail),
                IPPROTO_IPCOMP => ipcompstat_inc(IpcompCounters::IpcompsOutfail),
                _ => {}
            }
        }
        r
    }

    static LEGACY: Xformsw = Xformsw {
        xf_type: XF_ESP,
        xf_flags: 0,
        xf_name: "double",
        xf_attach: ipe4_attach,
        xf_init: ipe4_init,
        xf_zeroize: ipe4_zeroize,
        xf_input: ipe4_input,
        xf_output: Some(double_output),
    };

    static LEGACY_IP4: Xformsw = Xformsw {
        xf_type: XF_IP4,
        xf_output: None,
        ..LEGACY
    };

    /// The double as the kernel's transform.
    struct Double;

    static DOUBLE: Double = Double;

    impl ki::IpsecXform for Double {
        fn xf_type(&self) -> u16 {
            XF_ESP
        }

        fn init(
            &self,
            _: &mut NetWriter<'_>,
            _: &ki::Tdb,
            _: &ki::IpsecInit<'_>,
        ) -> Result<(), Errno> {
            Err(Errno::EINVAL)
        }

        fn zeroize(&self, _: &mut ki::TdbN) -> Result<(), Errno> {
            Ok(())
        }

        fn input(
            &self,
            _: MbufBox,
            _: &ki::Tdb,
            _: i32,
            _: i32,
            _: &NetReader<'_>,
        ) -> Option<MbufBox> {
            None
        }

        fn output(
            &self,
            mut m: MbufBox,
            tdb: &ki::Tdb,
            skip: i32,
            protoff: i32,
            net: &NetReader<'_>,
        ) -> Result<MbufBox, Errno> {
            if refused() {
                return Err(Errno::EINVAL);
            }
            assert!(nm::m_makespace(&mut m, skip, 4).is_some());
            nm::m_copyback(&mut m, skip, &ADDED, M_DONTWAIT)?;
            nm::m_copyback(&mut m, protoff, &[tdb.n.get(net).tdb_sproto], M_DONTWAIT)?;
            Ok(m)
        }
    }

    /// `f` under the net lock and the kernel lock, as `ip_output` calls IPsec.
    pub(crate) fn locked<R>(f: impl FnOnce() -> R) -> R {
        net_lock();
        kernel_lock();
        let r = f();
        kernel_unlock();
        net_unlock();
        r
    }

    /// `f` with the writer of the net lock's cells.
    pub(crate) fn writing<R>(f: impl FnOnce(&mut NetWriter<'_>) -> R) -> R {
        locked(|| lend_detached(|net| f(&mut net.writer())))
    }

    /// An IPv6 socket address, of zone `scope`.
    pub(crate) fn su6(a: In6Addr, scope: u32) -> SockaddrUnion {
        SockaddrUnion::from_sin6(&SockaddrIn6 {
            sin6_scope_id: scope,
            ..SockaddrIn6::with_addr(a)
        })
    }

    /// An IPv4 socket address.
    pub(crate) fn su4(a: [u8; 4]) -> SockaddrUnion {
        SockaddrUnion::from_sin(&sin(a))
    }

    /// The same SA of random addresses, protocol, transform and flags on both sides, unused;
    /// `ifidx` is the interface's.
    fn any_sa(rnd: &mut impl FnMut(u64) -> u64, a: &'static Tdb, b: &ki::Tdb, ifidx: u32) {
        let v6 = rnd(2) == 0;
        let near = rnd(16) != 0;
        let dst = match (rnd(12), v6) {
            (0, _) if rnd(4) == 0 => SockaddrUnion::from_sin(&SockaddrIn {
                sin_family: AF_UNSPEC,
                ..sin([10, 0, 2, 2])
            }),
            (0 | 1, false) => su4([0; 4]),
            (0 | 1, true) => su6(In6Addr::default(), 0),
            (_, false) => su4(if near {
                [10, 0, 2, 2]
            } else {
                [192, 168, 9, 9]
            }),
            (2, true) => su6(a6("fe80::2"), ifidx),
            (_, true) => su6(a6(if near { "fd00:77::2" } else { "2001:db8:9::9" }), 0),
        };
        let src = match (rnd(24), v6) {
            (0, _) => su4([0; 4]),
            (1, _) => su6(In6Addr::default(), 0),
            (_, false) => su4([10, 0, 2, 15]),
            (2, true) => su6(a6("fe80::1"), ifidx),
            (_, true) => su6(a6("fd00:77::1"), 0),
        };
        let sproto = [
            IPPROTO_ESP,
            IPPROTO_ESP,
            IPPROTO_AH,
            IPPROTO_IPCOMP,
            IPPROTO_IPIP,
        ][rnd(5) as usize];
        let xf = if rnd(32) != 0 {
            Some(sproto == IPPROTO_IPIP)
        } else {
            None
        };
        let mut flags = 0;
        for (f, n) in [
            (TDBF_TUNNELING, 3),
            (TDBF_UDPENCAP, 4),
            (TDBF_INVALID, 32),
            (TDBF_USEDTUNNEL, 4),
        ] {
            if rnd(n) == 0 {
                flags |= f;
            }
        }
        let comp = (rnd(4) != 0).then_some(&comp_algo_deflate);
        let port = if rnd(2) == 0 { 0 } else { htons(4600) };
        let tag = [0, 7][rnd(2) as usize];
        // A routing table with no route.
        let post = u32::from(rnd(16) == 0);
        let spi = htons(rnd(1 << 16) as u16).into();
        let used = [0, 77][rnd(2) as usize];

        a.clr_flags(!0);
        a.set_flags(flags);
        a.tdb_spi.set(spi);
        a.tdb_sproto.set(sproto as u8);
        a.tdb_src.set(src);
        a.tdb_dst.set(dst);
        a.tdb_xform
            .set(xf.map(|ip4| if ip4 { &LEGACY_IP4 } else { &LEGACY }));
        a.tdb_compalgxform.set(comp);
        a.tdb_udpencap_port.set(port);
        a.tdb_tag.set(tag);
        a.tdb_rdomain_post.set(post);
        a.tdb_first_use.set(used as u64);
        a.tdb_last_used.set(0);

        b.lock().clr_flags(!0);
        b.lock().set_flags(flags);
        writing(|w| {
            ki::tdb_set_tag(w, b, tag);
            let n = b.n.get_mut(w);
            n.tdb_spi = spi;
            n.tdb_sproto = sproto as u8;
            n.tdb_src = src;
            n.tdb_dst = dst;
            n.tdb_xform = xf.map(|ip4| -> &'static dyn ki::IpsecXform {
                if ip4 {
                    &kernel::netinet::ip_ipip::IPE4
                } else {
                    &DOUBLE
                }
            });
            n.tdb_compalgxform = comp;
            n.tdb_udpencap_port = port;
            n.tdb_rdomain_post = post;
        });
        b.tdb_first_use.store(used, Ordering::Relaxed);
        b.tdb_last_used.store(0, Ordering::Relaxed);
    }

    /// What a packet leaves on an SA: its flags, times and counters.
    pub(crate) type Marks = (u32, [i64; 2], u64, Vec<u64>);

    pub(crate) fn legacy_marks(t: &Tdb) -> Marks {
        (
            t.tdb_flags.get(),
            [t.tdb_first_use.get() as i64, t.tdb_last_used.get() as i64],
            t.tdb_cur_bytes.get(),
            t.tdb_counters
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
        )
    }

    pub(crate) fn marks(t: &ki::Tdb) -> Marks {
        let counters = [
            TdbCounters::TdbIpackets,
            TdbCounters::TdbOpackets,
            TdbCounters::TdbIbytes,
            TdbCounters::TdbObytes,
            TdbCounters::TdbIdrops,
            TdbCounters::TdbOdrops,
            TdbCounters::TdbIdecompbytes,
            TdbCounters::TdbOuncompbytes,
        ];
        (
            t.tdb_flags(),
            [&t.tdb_first_use, &t.tdb_last_used].map(|t| t.load(Ordering::Relaxed)),
            t.tdb_cur_bytes.load(Ordering::Relaxed),
            counters.map(|c| t.counter(c)).to_vec(),
        )
    }

    /// The statistics of `bsd`'s IPsec and of the internet.
    pub(crate) fn legacy_stats() -> [Vec<u64>; 2] {
        let ipsec = [
            &IPSECCOUNTERS[..],
            &ESPCOUNTERS,
            &AHCOUNTERS,
            &IPCOMPCOUNTERS,
            &IPIPCOUNTERS,
        ];
        let ipsec = ipsec.iter().flat_map(|c| c.iter());
        [
            ipsec.map(|c| c.load(Ordering::Relaxed)).collect(),
            [&IPCOUNTERS.read()[..], &IP6COUNTERS.read()].concat(),
        ]
    }

    /// The same of the kernel's.
    pub(crate) fn stats() -> [Vec<u64>; 2] {
        [
            [
                &ki::IPSEC_COUNTERS.read()[..],
                &kernel::netinet::ip_esp::ESPCOUNTERS.read(),
                &kernel::netinet::ip_ah::AHCOUNTERS.read(),
                &kernel::netinet::ip_ipcomp::IPCOMPCOUNTERS.read(),
                &kernel::netinet::ip_ipip::IPIPSTAT.read(),
            ]
            .concat(),
            [&IPCOUNTERS.read()[..], &IP6COUNTERS.read()].concat(),
        ]
    }

    /// What was counted between `was` and `now`.
    pub(crate) fn since(was: &[Vec<u64>; 2], now: &[Vec<u64>; 2]) -> [Vec<u64>; 2] {
        core::array::from_fn(|i| {
            let words = now[i].iter().zip(&was[i]);
            words.map(|(now, was)| now.wrapping_sub(*was)).collect()
        })
    }

    /// A random IPv4 or IPv6 packet: with options or extension headers, some of these lying
    /// about their length; long enough for two fragments; to one of two hosts.
    fn any_packet(rnd: &mut impl FnMut(u64) -> u64, v6: bool) -> Vec<u8> {
        let host = 2 + u8::from(rnd(4) == 0);
        let data = if rnd(8) == 0 {
            1300 + rnd(400)
        } else {
            rnd(120)
        } as usize;
        let tos = rnd(256) as u8;
        let mut p;
        if v6 {
            p = std::vec![0; 40];
            p[0] = 0x60 | (tos >> 4);
            p[1] = tos << 4;
            p[7] = 64;
            p[8..24].copy_from_slice(&a6("fd00:77::1").s6_addr);
            p[24..40].copy_from_slice(&a6("fd00:77::").s6_addr);
            p[39] = host;
            let mut last = 6;
            for _ in 0..rnd(4) {
                p[last] = [0, 60, 43][rnd(3) as usize];
                last = p.len();
                let words = rnd(3);
                p.push(0);
                p.push(if rnd(16) == 0 { rnd(256) } else { words } as u8);
                p.resize(last + 8 * (words as usize + 1), 0);
            }
            p[last] = [IPPROTO_UDP, IPPROTO_UDP, IPPROTO_AH, IPPROTO_ESP][rnd(4) as usize] as u8;
        } else {
            let opts = if rnd(4) == 0 {
                [1, 1, 1, 0].as_slice()
            } else {
                &[]
            };
            p = std::vec![0; 20];
            p[0] = 0x45 + u8::from(!opts.is_empty());
            p[1] = tos;
            p[4..6].copy_from_slice(&(rnd(1 << 16) as u16).to_be_bytes());
            p[6] = [0x40, 0x40, 0, 0x80][rnd(4) as usize];
            (p[8], p[9]) = (64, IPPROTO_UDP as u8);
            p[12..16].copy_from_slice(&[10, 0, 2, 15]);
            p[16..20].copy_from_slice(&[10, 0, 2, host]);
            p.extend_from_slice(opts);
        }
        p.extend((0..data).map(|_| rnd(256) as u8));
        // Cut short, in a few, but not into IPv4's options, which `in_cksum` would not find.
        if (v6 || p[0] == 0x45) && rnd(16) == 0 {
            p.truncate(rnd(p.len().min(60) as u64) as usize);
        }
        p
    }

    /// `p` as a chain of mbufs.
    pub(crate) fn chain(p: &[u8]) -> &'static Mbuf {
        let m = test_packet(&p[..p.len().min(100)]);
        if let Some(rest) = p.get(100..) {
            m_copyback(m, 100, rest, M_DONTWAIT).unwrap();
        }
        m
    }

    #[test]
    fn the_same_packets_leave_through_the_same_sas() {
        let _g = crate::netinet::ip_input::tests::setup();
        ipsp_reset();
        // Made once for the process: a later call's EBUSY leaves the pool as it is.
        let _ = ki::TDB_POOL.init_recorded(hal::cpu::intr::IPL_SOFTNET, 0, "tdb");
        assert_eq!(kernel::net::rtable::rtable_add(1), Ok(()));
        let (ifp, wire) = wire();
        let ifidx = ifp.if_index.get();
        let mut rnd = random(0x6c2c);
        let old = [tdb_alloc(0), tdb_alloc(0)];
        let new = [ki::tdb_alloc(0), ki::tdb_alloc(0)];

        // The packets that left, those of a bundle, the fragments; the errors.
        let mut left = [0; 3];
        let mut errors: Vec<(Errno, u32)> = Vec::new();
        let mbufs = MBUFPL.nout();
        for n in 0..12_000 {
            if n == 6_000 {
                old[0].tdb_onext.set(tdb_ref(Some(old[1])));
                old[1].tdb_inext.set(tdb_ref(Some(old[0])));
                writing(|w| ki::tdb_bundle(w, &new[0], &new[1])).unwrap();
            }
            for (a, b) in old.into_iter().zip(&new) {
                any_sa(&mut rnd, a, b, ifidx);
            }
            let dst = old[0].tdb_dst.get().sa_family();
            let v6 = rnd(2) == 0;
            let af = if v6 { AF_INET6 } else { AF_INET };
            let p = any_packet(&mut rnd, v6);
            // A header in place is one this file reads without a look at its length.
            let whole = p.len() >= if v6 { 40 } else { 20 };
            let tunalready = whole && af == dst && rnd(6) == 0;
            let setdf = [IPSP_DF_INHERIT, IPSP_DF_ON, IPSP_DF_OFF][rnd(3) as usize];
            for (word, bound, on, off) in [
                (&ESP_ENABLE, 32, 1, 0),
                (&AH_ENABLE, 32, 1, 0),
                (&IPCOMP_ENABLE, 8, 1, 0),
                (&UDPENCAP_ENABLE, 32, 1, 0),
                (&UDPENCAP_PORT, 32, 4500, 0),
            ] {
                word.store(if rnd(bound) == 0 { off } else { on }, Ordering::Relaxed);
            }
            let refuse = (rnd(32) == 0).then(|| rnd(2) as u32);
            let what = || {
                std::format!(
                    "packet {n}: {p:02x?} {tunalready} {setdf} {:?} {:?} {:?} {:#x}",
                    old.map(|t| t.tdb_src.get()),
                    old.map(|t| t.tdb_dst.get()),
                    old.map(|t| t.tdb_sproto.get()),
                    old[0].tdb_flags.get(),
                )
            };

            REFUSE.set(refuse);
            let was = legacy_stats();
            let m = chain(&p);
            let r = locked(|| ipsp_process_packet(m, old[0], i32::from(af), tunalready, setdf));
            let counted = since(&was, &legacy_stats());
            let theirs = wire.take();

            REFUSE.set(refuse);
            let was = stats();
            let m = unpark(chain(&p));
            let ours = locked(|| {
                lend_detached(|net| {
                    native::ipsp_process_packet(m, &new[0], i32::from(af), tunalready, setdf, net)
                })
            });
            REFUSE.set(None);
            assert_eq!(ours, r, "{}", what());
            assert_eq!(since(&was, &stats()), counted, "{}", what());
            let ours = wire.take();
            assert_eq!(ours.len(), theirs.len(), "{}", what());
            for (x, y) in ours.iter().zip(&theirs) {
                assert_eq!((x.what, &x.tags), (y.what, &y.tags), "{}", what());
                assert!(
                    alike(&x.bytes, &y.bytes, true),
                    "{}: {:02x?} {:02x?}",
                    what(),
                    x.bytes,
                    y.bytes
                );
            }
            for (a, b) in old.into_iter().zip(&new) {
                assert_eq!(marks(b), legacy_marks(a), "{}", what());
            }

            match r {
                Ok(()) => {
                    left[0] += u32::from(!ours.is_empty());
                    left[1] += u32::from(ours.first().is_some_and(|s| s.tags.len() == 2));
                    left[2] += u32::from(ours.len() > 1);
                }
                Err(e) => match errors.iter_mut().find(|(x, _)| *x == e) {
                    Some((_, n)) => *n += 1,
                    None => errors.push((e, 1)),
                },
            }
        }
        assert!(
            left[0] > 3000 && left[1] > 500 && left[2] > 50,
            "{left:?} {errors:?}"
        );
        for e in [
            Errno::EHOSTUNREACH,
            Errno::ENXIO,
            Errno::EPFNOSUPPORT,
            Errno::ENOBUFS,
            Errno::EINVAL,
            Errno::EMSGSIZE,
        ] {
            let n = errors.iter().find(|(x, _)| *x == e).map_or(0, |(_, n)| *n);
            assert!(n > 10, "{e:?}: {errors:?}");
        }

        assert_eq!(MBUFPL.nout(), mbufs, "no packet is kept");

        for (word, default) in [
            (&ESP_ENABLE, 1),
            (&AH_ENABLE, 1),
            (&IPCOMP_ENABLE, 0),
            (&UDPENCAP_ENABLE, 1),
            (&UDPENCAP_PORT, 4500),
        ] {
            word.store(default, Ordering::Relaxed);
        }
        // `bsd`'s SAs are this test's memory; the kernel's go back to the process's pool.
        let used = ki::TDB_POOL.nout();
        ki::tdb_unbundle(&new[0]);
        writing(|w| new.iter().for_each(|b| ki::tdb_set_tag(w, b, 0)));
        locked(|| drop(new));
        assert_eq!(ki::TDB_POOL.nout() + 2, used, "the kernel's SAs went back");
        ipsp_reset();
    }

    #[test]
    fn the_headers_of_an_sa_have_the_same_size() {
        let _g = crate::netinet::ip_input::tests::setup();
        ipsp_reset();
        let _ = ki::TDB_POOL.init_recorded(hal::cpu::intr::IPL_SOFTNET, 0, "tdb");
        let mut rnd = random(0x6c2c);
        let (a, b) = (tdb_alloc(0), ki::tdb_alloc(0));
        let mut sizes = [0; 2];
        for n in 0..4_000 {
            any_sa(&mut rnd, a, &b, 1);
            let enc = [
                None,
                Some(&enc_xform_null),
                Some(&enc_xform_3des),
                Some(&enc_xform_aes),
                Some(&enc_xform_aes_gcm),
            ][rnd(5) as usize];
            let auth = [
                None,
                Some(&auth_hash_hmac_sha1_96),
                Some(&auth_hash_hmac_sha2_256_128),
                Some(&auth_hash_hmac_sha2_512_256),
                Some(&auth_hash_gmac_aes_128),
            ][rnd(5) as usize];
            let ivlen = [0, 8, 16][rnd(3) as usize];
            a.tdb_encalgxform.set(enc);
            a.tdb_authalgxform.set(auth);
            a.tdb_ivlen.set(ivlen);
            writing(|w| {
                let n = b.n.get_mut(w);
                n.tdb_encalgxform = enc;
                n.tdb_authalgxform = auth;
                n.tdb_ivlen = ivlen;
            });
            let ours = locked(|| lend_detached(|net| native::ipsec_hdrsz(&b, &net.reader())));
            let theirs = ipsec_hdrsz(a);
            assert_eq!(
                ours.map_or(-1, |n| n as isize),
                theirs,
                "SA {n}: {} {:#x} {ivlen}",
                a.tdb_sproto.get(),
                a.tdb_flags.get()
            );
            sizes[usize::from(theirs == -1)] += 1;
        }
        assert!(sizes.iter().all(|&n| n > 500), "{sizes:?}");
        writing(|w| ki::tdb_set_tag(w, &b, 0));
        locked(|| drop(b));
        ipsp_reset();
    }
}
/* </TESTS> */

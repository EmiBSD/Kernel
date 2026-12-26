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
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis.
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

/*
 * The authors of this code are John Ioannidis (ji@tla.org),
 * Angelos D. Keromytis (kermit@csd.uch.gr) and
 * Niels Provos (provos@physnet.uni-hamburg.de).
 *
 * The original version of this code was written by John Ioannidis
 * for BSD/OS in Athens, Greece, in November 1995.
 *
 * Ported to OpenBSD and NetBSD, with additional transforms, in December 1996,
 * by Angelos D. Keromytis.
 *
 * Additional transforms and features in 1997 and 1998 by Angelos D. Keromytis
 * and Niels Provos.
 *
 * Additional features in 1999 by Angelos D. Keromytis.
 *
 * Copyright (C) 1995, 1996, 1997, 1998, 1999 by John Ioannidis,
 * Angelos D. Keromytis and Niels Provos.
 * Copyright (c) 2001, Angelos D. Keromytis.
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
//! IP-inside-IP processing: `netinet/ip_ipip.h` and `netinet/ip_ipip.c`. Not quite all the
//! functionality of RFC 1853, but the main idea is there. Tunnel mode IPsec decapsulates
//! through here (ESP or AH hands the inner packet back as protocol `IPPROTO_IPV4` or
//! `IPPROTO_IPV6`), and gif(4) and a plain IP-in-IP packet do, when `net.inet.ipip.allow`
//! lets them; on output it puts the outer header in front of what the SA then protects
//! ([`ipip_output`]), or of what an SA of IP-in-IP alone sends ([`IPE4`], `XF_IP4`).
//!
//! Upstream: sys/netinet/ip_ipip.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipip.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipip.rs@e8249449d905
//!
//! ## Deviations
//! - A packet whose outer mbuf is a shared cluster that cannot be copied is dropped and
//!   counted in `ipips_hdrops` when the inner header's type of service must change: the C
//!   writes into the shared data. No input path hands such a packet over (`ipv4_check` and
//!   `ip6_input_if` give the packet a cluster of its own; IPsec decrypts into one).
//! - Fixed, docs/OPENBSD_BUGS.md row 572 (decision 71): what the interface or `ipv4_check` found
//!   of the outer headers' checksums ([`CSUM_IN`]) goes with them, as in wg(4). In the C the mark
//!   of a verified outer IPv4 header stays on the packet and the inner header is never summed,
//!   nor, with a network card that verifies UDP, a datagram that came by ESP in UDP.
//! - Kept as the C, docs/OPENBSD_BUGS.md row 573 (decision 71): the inner IPv6 header takes the
//!   outer's ECN field by the rule of a plain tunnel (`ECN_ALLOWED`) after IPsec too. Row 701:
//!   the embedded scope of an inner IPv6 header's addresses is cleared under an outer IPv6
//!   header, not under an IPv4 one.
//! - Fixed, docs/OPENBSD_BUGS.md row 700: the inner IPv6 header's scopes are cleared through
//!   the mbuf chain (`m_copydata`, `m_copyback`), not through `mtod`, whatever the first mbuf
//!   holds and whoever shares its cluster. So two refusals the C does not have, both counted
//!   in `ipips_hdrops`: a packet of version 6 shorter than that header, which no caller makes
//!   (`EINVAL`), and addresses in a shared cluster that cannot be copied (`ENOBUFS`).
//! - `option ENCDEBUG` (its `DPRINTF`s) is not configured, as in GENERIC. `NGIF` is 0: the
//!   `bpf_mtap_af` on a gif(4) interface is not here.
//! - `unhandled_af` is `panic(9)` on an outer family that is neither `AF_INET` nor
//!   `AF_INET6`, as in the C.
//!
//! ## Redesign
//! - `struct mbuf **` with a pointer beside it, freed at a `bad:` label -> the packet is
//!   taken out of `*mp` and owned (`MbufBox`) by [`decapsulate`], which hands it back stripped
//!   to the inner packet or drops it: every refusal is its counter and `return None`, and no
//!   path can leave a freed packet in `*mp`.
//! - The `ip` and `ip6` pointers, one of them NULL -> a function per inner family; the
//!   headers are read and written as copies (`ip_load`/`ip_store`, `ip6_load`/`ip6_store`),
//!   whatever their alignment, the inner source only when the spoofing check asks for it.
//! - LZ's `IPIPCOUNTERS`, a static array of atomics -> [`IPIPSTAT`], per CPU as the C's
//!   `cpumem`. `ipip_init` (its allocation) has nothing left to do.
//! - The net lock is an argument (`NetHeld`), which the route lookup and the inner input
//!   read their cells with; the output's is the caller's reader, for the SA's.
//! - `ipip_output`'s one `switch` with its `goto drop`s -> a function per outer family that
//!   answers the packet with its new header, or the counter and the error, counted once by
//!   [`ipip_output`]; what both take from the inner header (its protocol, its type of
//!   service, the reserved bit of its `ip_off`) is read once, in one place (`Inner`).
//! - The `xformsw` row of `XF_IP4` -> [`Ipe4`], an `IpsecXform`; its `NULL` `xf_output`
//!   answers `EINVAL` (`ipsp_process_packet` never calls it, as the C never does).
//!   `ipe4_attach`, which returned 0, is gone with `xf_attach`.
//!
//! **Lock and spl transitions** against the C: the same (`if_get`'s SMR section, `rtalloc`'s).

use core::mem::size_of;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::sync::netlock::{NetHeld, NetReader, NetWriter};
use hal::sync::percpu::Counters;
use sysdefs::base::endian::{htonl, htons, ntohl};
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::IFF_LOOPBACK;
use sysdefs::net::mbuf::{
    M_AUTH, M_CONF, M_DONTWAIT, M_ICMP_CSUM_IN_BAD, M_ICMP_CSUM_IN_OK, M_IPV4_CSUM_IN_BAD,
    M_IPV4_CSUM_IN_OK, M_TCP_CSUM_IN_BAD, M_TCP_CSUM_IN_OK, M_UDP_CSUM_IN_BAD, M_UDP_CSUM_IN_OK,
};
use sysdefs::net::route::RTF_LOCAL;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_DONE, IPPROTO_IPIP, IPPROTO_IPV4, IPPROTO_IPV6, in_nullhost};
use sysdefs::netinet::ip::{IP_DF, IP_MF, IP_OFFMASK, IPVERSION, Ip};
use sysdefs::netinet::ip_ipip::{IPIPCTL_ALLOW, IPIPCTL_STATS, Ipipstat, IpipstatCounters};
use sysdefs::netinet::ip_ipsp::XF_IP4;
use sysdefs::netinet::ip6::{IPV6_VERSION, Ip6Hdr};
use sysdefs::netinet6::in6::{In6Addr, in6_is_addr_unspecified, in6_is_scope_embed};

use crate::assert::kassert;
use crate::base::prf::printf;
use crate::base::sysctl::{SysctlReq, int_bounded, rdstruct};
use crate::net::if_::{IfRef, unhandled_af};
use crate::net::if_var::{Ifnet, Netstack};
use crate::net::mbuf::{Mbuf, MbufBox, m_adj, m_copyback, m_copydata, m_prepend, m_pullup};
use crate::net::pf::link::pf_pkt_addr_changed;
use crate::net::route::rtalloc;
use crate::netinet::in_::{sin_bytes, sin_of, sin_view};
use crate::netinet::ip_ecn::{
    ECN_ALLOWED, ECN_ALLOWED_IPSEC, ip_ecn_egress, ip_ecn_ingress, ip_tos_patch,
};
use crate::netinet::ip_id::ip_randomid;
use crate::netinet::ip_input::ip_input_if;
use crate::netinet::ip_ipsp::{IpsecInit, IpsecXform, Tdb, TdbN};
use crate::netinet::ip_output::{ip_load, ip_store};
use crate::netinet::ip_var::IP_DEFTTL;
use crate::netinet6::in6::{sin6_bytes, sin6_of, sin6_view};
use crate::netinet6::in6_src::in6_embedscope;
use crate::netinet6::ip6_input::ip6_input_if;
use crate::netinet6::ip6_output::{ip6_load, ip6_store};
use crate::netinet6::ip6_var::IP6_DEFHLIM;
use crate::proc::ProcGlue;

/// `ipips_ncounters`.
pub(crate) const IPIPS_NCOUNTERS: usize = IpipstatCounters::IpipsNcounters as usize;

/// `sizeof(struct ip)`, as `m_pullup` takes it.
const IP_HDR_LEN: i32 = size_of::<Ip>() as i32;
/// `sizeof(struct ip6_hdr)`.
const IP6_HDR_LEN: i32 = size_of::<Ip6Hdr>() as i32;

/// `ipipcounters`: the IP-in-IP statistics, per CPU.
pub(crate) static IPIPSTAT: Counters<IPIPS_NCOUNTERS> = Counters::new();

/// \[a\] `ipip_allow`: we can control the acceptance of IP4 packets by altering the sysctl
/// `net.inet.ipip.allow` value. Zero means drop them, all else is acceptance; 2 accepts a
/// local address as the inner source too.
pub(crate) static IPIP_ALLOW: AtomicI32 = AtomicI32::new(0);

/// `ipipstat_inc(c)`.
#[inline]
pub(crate) fn ipipstat_inc(c: IpipstatCounters) {
    IPIPSTAT.inc(c as usize);
}

/// `ipipstat_add(c, v)`.
#[inline]
pub(crate) fn ipipstat_add(c: IpipstatCounters, v: u64) {
    IPIPSTAT.add(c as usize, v);
}

/// `ipipstat_pkt(pcounter, bcounter, v)`: a packet of `v` bytes.
#[inline]
pub(crate) fn ipipstat_pkt(p: IpipstatCounters, b: IpipstatCounters, v: u64) {
    IPIPSTAT.pkt(p as usize, b as usize, v);
}

/// Whether IPsec processed the packet (`m_flags & (M_AUTH|M_CONF)`).
fn from_ipsec(m: &Mbuf) -> bool {
    m.flags() & (M_AUTH | M_CONF) != 0
}

/// `ipip_input(mp, offp, nxt, af, ns)`: really only a wrapper for [`ipip_input_if`], for use
/// with `pr_input`: an IP-in-IP packet no IPsec processing brought is dropped unless
/// `net.inet.ipip.allow` accepts it.
pub(crate) fn ipip_input<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    nxt: i32,
    af: i32,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    let allow = IPIP_ALLOW.load(Ordering::Relaxed);
    let Some(m) = mp.as_deref() else {
        return IPPROTO_DONE;
    };

    // If we do not accept IP-in-IP explicitly, drop.
    if allow == 0 && !from_ipsec(m) {
        ipipstat_inc(IpipstatCounters::IpipsPdrops);
        *mp = None;
        return IPPROTO_DONE;
    }

    let Some(ifp) = IfRef::get(m.m_pkthdr().ph_ifidx.get()) else {
        *mp = None;
        return IPPROTO_DONE;
    };
    ipip_input_if::<G>(mp, offp, nxt, af, allow, ifp.ifp(), ns, net)
}

/// `ipip_input_if(mp, offp, proto, oaf, allow, ifp, ns)`: called when we receive an IP{46}
/// encapsulated packet, either because we got it at a real interface, or because AH or ESP
/// were being used in tunnel mode (in which case `ifp` is the enc(4) interface associated
/// with the tunnel). The outer header of family `oaf` and what follows it, `*offp` bytes, go;
/// the inner packet, `proto`, is given to its protocol's input, which answers the next
/// protocol: no recursion past it, since that input returns to the caller's `ip_deliver`
/// loop (`af` is not `AF_UNSPEC`).
#[allow(
    clippy::too_many_arguments,
    reason = "the C's arguments and the net lock's proof"
)]
pub(crate) fn ipip_input_if<G: ProcGlue>(
    mp: &mut Option<MbufBox>,
    offp: &mut i32,
    proto: i32,
    oaf: i32,
    allow: i32,
    ifp: &'static Ifnet,
    ns: Option<&mut Netstack>,
    net: &NetHeld<'_>,
) -> i32 {
    let Some(m) = mp.take() else {
        return IPPROTO_DONE;
    };

    ipipstat_inc(IpipstatCounters::IpipsIpackets);

    let check_src = ifp.if_flags.get() & IFF_LOOPBACK == 0 && allow != 2;
    *mp = decapsulate(m, core::mem::take(offp), proto, oaf, check_src, net);
    if mp.is_none() {
        return IPPROTO_DONE;
    }

    // The inner packet comes in on the same interface: the enc(4) one after IPsec, which is
    // how a packet filter tells protected traffic from the rest.
    if proto == IPPROTO_IPV4 {
        ip_input_if::<G>(mp, offp, proto, oaf, ifp, ns, net)
    } else {
        // IPPROTO_IPV6: `decapsulate` keeps no third protocol.
        ip6_input_if::<G>(mp, offp, proto, oaf, ifp, ns, net)
    }
}

/// The marks of a packet's received checksums, verified or bad: they speak of its outermost
/// headers.
const CSUM_IN: u16 = M_IPV4_CSUM_IN_OK
    | M_IPV4_CSUM_IN_BAD
    | M_TCP_CSUM_IN_OK
    | M_TCP_CSUM_IN_BAD
    | M_UDP_CSUM_IN_OK
    | M_UDP_CSUM_IN_BAD
    | M_ICMP_CSUM_IN_OK
    | M_ICMP_CSUM_IN_BAD;

/// The body of [`ipip_input_if`] up to the inner packet: the first `off` bytes of `m` (its
/// outer header of family `oaf` first) stripped and the inner header checked, or the packet
/// dropped, the reason counted. `check_src` asks for the local address spoofing check.
fn decapsulate(
    m: MbufBox,
    off: i32,
    proto: i32,
    oaf: i32,
    check_src: bool,
    net: &NetHeld<'_>,
) -> Option<MbufBox> {
    // Bring the IP header in the first mbuf, if not there already, and keep the outer ecn
    // field.
    const INET: i32 = AF_INET as i32;
    const INET6: i32 = AF_INET6 as i32;
    let (m, otos) = match oaf {
        INET => {
            let m = pullup(m, IP_HDR_LEN)?;
            let otos = ip_load(&m).ip_tos;
            (m, otos)
        }
        INET6 => {
            let m = pullup(m, IP6_HDR_LEN)?;
            let otos = traffic_class(&ip6_load(&m));
            (m, otos)
        }
        _ => unhandled_af(oaf),
    };

    // Remove outer IP header
    kassert!(off > 0);
    m_adj(&m, off);
    let csum = &m.m_pkthdr().csum_flags;
    csum.set(csum.get() & !CSUM_IN);

    let hlen = match proto {
        IPPROTO_IPV4 => IP_HDR_LEN,
        IPPROTO_IPV6 => IP6_HDR_LEN,
        _ => {
            ipipstat_inc(IpipstatCounters::IpipsFamily);
            return None;
        }
    };

    // Sanity check
    if m.m_pkthdr().len.get() < hlen {
        ipipstat_inc(IpipstatCounters::IpipsHdrops);
        return None;
    }

    // Bring the inner header into the first mbuf, if not there already.
    let mut m = pullup(m, hlen)?;

    // The inner header's own checks. Its TTL stays as it came (RFC 1853).
    let hlen = if proto == IPPROTO_IPV4 {
        inner4(&mut m, otos)
    } else {
        inner6(&mut m, otos)
    };
    let hlen = match hlen {
        Ok(hlen) => hlen,
        Err(why) => {
            ipipstat_inc(why);
            return None;
        }
    };

    // Check for local address spoofing.
    if check_src && is_local(&m, proto, net) {
        ipipstat_inc(IpipstatCounters::IpipsSpoof);
        return None;
    }

    // Statistics
    ipipstat_add(
        IpipstatCounters::IpipsIbytes,
        (m.m_pkthdr().len.get() - hlen) as u64,
    );

    // NBPFILTER > 0 && NGIF > 0: bpf_mtap_af on a gif(4) interface; not configured.
    pf_pkt_addr_changed(&m.m_pkthdr().pf);

    Some(m)
}

/// The first `len` bytes of `m` in its first mbuf; `None`, the packet freed and counted, when
/// it holds fewer or no mbuf can be had.
fn pullup(m: MbufBox, len: i32) -> Option<MbufBox> {
    if m.m_len().get() as i32 >= len {
        return Some(m);
    }
    let m = m_pullup(m, len);
    if m.is_none() {
        ipipstat_inc(IpipstatCounters::IpipsHdrops);
    }
    m
}

/// `(ntohl(ip6->ip6_flow) >> 20) & 0xff`: the traffic class, IPv6's type of service.
fn traffic_class(ip6: &Ip6Hdr) -> u8 {
    (ntohl(ip6.ip6_flow) >> 20) as u8
}

/// The inner IPv4 header at the start of `m`: inside the packet, its ECN field the outer's
/// (`otos`) when congestion was met on the way. Its length (`ip_hl << 2`), or the counter of
/// the refusal.
fn inner4(m: &mut Mbuf, otos: u8) -> Result<i32, IpipstatCounters> {
    let mut ip = ip_load(m);
    let hlen = i32::from(ip.ip_hl()) << 2;
    if m.m_pkthdr().len.get() < hlen {
        return Err(IpipstatCounters::IpipsHdrops);
    }
    let mut itos = ip.ip_tos;
    let mode = if from_ipsec(m) {
        ECN_ALLOWED_IPSEC
    } else {
        ECN_ALLOWED
    };
    if !ip_ecn_egress(mode, &otos, &mut itos) {
        return Err(IpipstatCounters::IpipsPdrops);
    }
    // re-calculate the checksum if ip_tos was changed
    if itos != ip.ip_tos {
        ip_tos_patch(&mut ip, itos);
        if !ip_store(m, &ip) {
            return Err(IpipstatCounters::IpipsHdrops);
        }
    }

    Ok(hlen)
}

/// The inner IPv6 header at the start of `m`, as [`inner4`]. The C asks for `ECN_ALLOWED`
/// here whether IPsec brought the packet or not (ip_ipip.c:264).
fn inner6(m: &mut Mbuf, otos: u8) -> Result<i32, IpipstatCounters> {
    let mut ip6 = ip6_load(m);
    let old = traffic_class(&ip6);
    let mut itos = old;
    if !ip_ecn_egress(ECN_ALLOWED, &otos, &mut itos) {
        return Err(IpipstatCounters::IpipsPdrops);
    }
    // The C stores the field back whatever it is.
    if itos != old {
        ip6.ip6_flow &= !htonl(0xff << 20);
        ip6.ip6_flow |= htonl(u32::from(itos) << 20);
        if !ip6_store(m, &ip6) {
            return Err(IpipstatCounters::IpipsHdrops);
        }
    }

    Ok(IP6_HDR_LEN)
}

/// Whether the inner source of `m`, a packet of `proto`, is one of our addresses in its
/// routing table (an `RTF_LOCAL` route): a packet from outside that says it comes from here.
fn is_local(m: &Mbuf, proto: i32, net: &NetHeld<'_>) -> bool {
    let rtableid = m.m_pkthdr().ph_rtableid.get();
    let rt = if proto == IPPROTO_IPV4 {
        let src = sin_bytes(&sin_of(ip_load(m).ip_src));
        rtalloc(sin_view(&src), 0, rtableid, net)
    } else {
        let src = sin6_bytes(&sin6_of(ip6_load(m).ip6_src));
        rtalloc(sin6_view(&src), 0, rtableid, net)
    };
    rt.is_some_and(|rt| rt.rt_flags.isset(RTF_LOCAL))
}

/// `ipip_output(mp, tdb)`: `m` behind an outer header from the SA's source to its
/// destination, of their family, the inner type of service copied out with the ECN field as a
/// tunnel's ingress has it. The caller sets the outer IPv4 header's checksum, once it has
/// decided on `IP_DF`.
///
/// `EINVAL` when the SA has no source or no destination to put there, `EAFNOSUPPORT` for a
/// packet that is neither IPv4 nor IPv6, `EPFNOSUPPORT` for an SA of another family,
/// `ENOBUFS` without an mbuf for the header: the packet freed and counted.
pub(crate) fn ipip_output(m: MbufBox, tdb: &Tdb, net: &NetReader<'_>) -> Result<MbufBox, Errno> {
    let n = tdb.n.get(net);
    let done = match n.tdb_dst.sa_family() {
        AF_INET => outer4(m, n).map(|m| (m, IP_HDR_LEN)),
        AF_INET6 => outer6(m, n).map(|m| (m, IP6_HDR_LEN)),
        _ => Err((IpipstatCounters::IpipsFamily, Errno::EPFNOSUPPORT)),
    };
    let (m, hlen) = match done {
        Ok(done) => done,
        Err((why, error)) => {
            ipipstat_inc(why);
            return Err(error);
        }
    };

    let obytes = (m.m_pkthdr().len.get() - hlen) as u64;
    if n.tdb_xform.is_some_and(|x| x.xf_type() == XF_IP4) {
        tdb.tdb_cur_bytes.fetch_add(obytes, Ordering::Relaxed);
    }
    ipipstat_pkt(
        IpipstatCounters::IpipsOpackets,
        IpipstatCounters::IpipsObytes,
        obytes,
    );
    Ok(m)
}

/// Why [`ipip_output`] refuses a packet: the counter and the error.
type Refused = (IpipstatCounters, Errno);

/// No room for a header.
const NOBUFS: Refused = (IpipstatCounters::IpipsHdrops, Errno::ENOBUFS);
/// An SA without a source or a destination of the outer family.
const UNSPEC: Refused = (IpipstatCounters::IpipsUnspec, Errno::EINVAL);
/// Neither an IPv4 nor an IPv6 packet to encapsulate.
const FAMILY: Refused = (IpipstatCounters::IpipsFamily, Errno::EAFNOSUPPORT);

/// `m` behind an IPv4 header.
fn outer4(m: MbufBox, n: &TdbN) -> Result<MbufBox, Refused> {
    let (src, dst) = (n.tdb_src.sin_addr(), n.tdb_dst.sin_addr());
    if n.tdb_src.sa_family() != AF_INET || in_nullhost(src) || in_nullhost(dst) {
        return Err(UNSPEC);
    }

    let inner = Inner::of(&m);
    let mut m = m_prepend(m, IP_HDR_LEN, M_DONTWAIT).ok_or(NOBUFS)?;
    let inner = inner.ok_or(FAMILY)?;

    let mut ip = Ip {
        ip_vhl: 0,
        ip_tos: inner.otos(),
        ip_len: htons(m.m_pkthdr().len.get() as u16),
        // In network order, to keep a snooper from learning our endianness.
        ip_id: htons(ip_randomid()),
        ip_off: htons(inner.off),
        ip_ttl: IP_DEFTTL.load(Ordering::Relaxed) as u8,
        ip_p: inner.proto as u8,
        ip_sum: 0,
        ip_src: src,
        ip_dst: dst,
    };
    ip.set_ip_v(IPVERSION);
    ip.set_ip_hl((IP_HDR_LEN >> 2) as u8);
    if !ip_store(&mut m, &ip) {
        return Err(NOBUFS);
    }
    Ok(m)
}

/// `m` behind an IPv6 header.
fn outer6(mut m: MbufBox, n: &TdbN) -> Result<MbufBox, Refused> {
    let (src, dst) = (n.tdb_src.sin6(), n.tdb_dst.sin6());
    if in6_is_addr_unspecified(&dst.sin6_addr)
        || src.sin6_family != AF_INET6
        || in6_is_addr_unspecified(&src.sin6_addr)
    {
        return Err(UNSPEC);
    }

    let inner = Inner::of(&m);
    if inner.as_ref().is_some_and(|i| i.proto == IPPROTO_IPV6) {
        clear_scopes(&mut m)?;
    }
    let mut m = m_prepend(m, IP6_HDR_LEN, M_DONTWAIT).ok_or(NOBUFS)?;
    let inner = inner.ok_or(FAMILY)?;

    let mut ip6 = Ip6Hdr::zeroed();
    ip6.ip6_flow = htonl((u32::from(IPV6_VERSION) << 24) | (u32::from(inner.otos()) << 20));
    ip6.ip6_plen = htons((m.m_pkthdr().len.get() - IP6_HDR_LEN) as u16);
    ip6.ip6_nxt = inner.proto as u8;
    ip6.ip6_hlim = IP6_DEFHLIM.load(Ordering::Relaxed) as u8;
    // An address of a zone whose interface is gone goes out without its scope, as the C's.
    let _ = in6_embedscope(&mut ip6.ip6_src, &src, 0, 0);
    let _ = in6_embedscope(&mut ip6.ip6_dst, &dst, 0, 0);
    if !ip6_store(&mut m, &ip6) {
        return Err(NOBUFS);
    }
    Ok(m)
}

/// What the outer header takes from the packet it carries.
struct Inner {
    /// `IPPROTO_IPIP` or `IPPROTO_IPV6`.
    proto: i32,
    /// The type of service or the traffic class, with its ECN field.
    tos: u8,
    /// `ip_off` for an outer IPv4 header, in host order: the inner IPv4 one without its
    /// flags and offset (the reserved bit is what is left).
    off: u16,
}

impl Inner {
    /// The packet's, by the version of its first header; `None` for another protocol than IP.
    fn of(m: &Mbuf) -> Option<Self> {
        let mut b = [0u8; 8];
        let have = b.len().min(m.m_pkthdr().len.get().max(0) as usize);
        m_copydata(m, 0, &mut b[..have]);
        if b[0] >> 4 == IPVERSION {
            Some(Self {
                proto: IPPROTO_IPIP,
                tos: b[1],
                off: u16::from_be_bytes([b[6], b[7]]) & !(IP_DF | IP_MF | IP_OFFMASK),
            })
        } else if b[0] >> 4 == IPV6_VERSION >> 4 {
            Some(Self {
                proto: IPPROTO_IPV6,
                tos: (b[0] << 4) | (b[1] >> 4),
                off: 0,
            })
        } else {
            None
        }
    }

    /// The outer type of service.
    fn otos(&self) -> u8 {
        let mut otos = 0;
        ip_ecn_ingress(ECN_ALLOWED, &mut otos, &self.tos);
        otos
    }
}

/// The link-local scopes embedded in the addresses of `m`, an IPv6 packet about to be
/// encapsulated, cleared: they mean nothing to another host.
fn clear_scopes(m: &mut Mbuf) -> Result<(), Refused> {
    /// `offsetof(struct ip6_hdr, ip6_src)`; `ip6_dst` follows it.
    const SRC: i32 = core::mem::offset_of!(Ip6Hdr, ip6_src) as i32;
    if m.m_pkthdr().len.get() < IP6_HDR_LEN {
        return Err((IpipstatCounters::IpipsHdrops, Errno::EINVAL));
    }
    let mut b = [0u8; 2 * size_of::<In6Addr>()];
    m_copydata(m, SRC, &mut b);
    let mut embedded = false;
    for a in b.as_chunks_mut::<{ size_of::<In6Addr>() }>().0 {
        if in6_is_scope_embed(&In6Addr::new(*a)) && [a[2], a[3]] != [0, 0] {
            embedded = true;
            [a[2], a[3]] = [0, 0];
        }
    }
    if embedded {
        m_copyback(m, SRC, &b, M_DONTWAIT).map_err(|_| NOBUFS)?;
    }
    Ok(())
}

/// `XF_IP4`, the transform of an SA that is a tunnel of IP in IP and protects nothing: a
/// packet leaves through [`ipip_output`] and comes in through [`ipip_input`], so neither of
/// its packet entries is ever called.
pub(crate) struct Ipe4;

/// `xformsw`'s row of `XF_IP4`.
pub(crate) static IPE4: Ipe4 = Ipe4;

impl IpsecXform for Ipe4 {
    fn xf_type(&self) -> u16 {
        XF_IP4
    }

    /// `ipe4_init`: no algorithm, no key.
    fn init(&self, net: &mut NetWriter<'_>, tdb: &Tdb, _ii: &IpsecInit<'_>) -> Result<(), Errno> {
        tdb.n.get_mut(net).tdb_xform = Some(&IPE4);
        Ok(())
    }

    /// `ipe4_zeroize`.
    fn zeroize(&self, _n: &mut TdbN) -> Result<(), Errno> {
        Ok(())
    }

    /// `ipe4_input`: the packet dropped.
    fn input(
        &self,
        m: MbufBox,
        _tdb: &Tdb,
        _skip: i32,
        _protoff: i32,
        _net: &NetReader<'_>,
    ) -> Option<MbufBox> {
        // This is a rather serious mistake, so no conditional printing.
        printf(format_args!("ipe4_input: should never be called\n"));
        drop(m);
        None
    }

    /// The C's `NULL`: `ipsp_process_packet` sends what [`ipip_output`] made.
    fn output(
        &self,
        m: MbufBox,
        _tdb: &Tdb,
        _skip: i32,
        _protoff: i32,
        _net: &NetReader<'_>,
    ) -> Result<MbufBox, Errno> {
        drop(m);
        Err(Errno::EINVAL)
    }
}

/// `ipip_sysctl_ipipstat`: `struct ipipstat`, read only.
fn ipip_sysctl_ipipstat(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    const _: () = assert!(size_of::<Ipipstat>() == IPIPS_NCOUNTERS * size_of::<u64>());
    let mut bytes = [0u8; IPIPS_NCOUNTERS * size_of::<u64>()];
    for (b, c) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(IPIPSTAT.read()) {
        *b = c.to_ne_bytes();
    }
    rdstruct(req, &bytes)
}

/// `ipip_sysctl(name, ..)`: `net.inet.ipip`: `allow`, 0 to 2, and `stats`.
pub(crate) fn ipip_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [name] = name else {
        return Err(Errno::ENOTDIR);
    };

    match *name {
        IPIPCTL_ALLOW => int_bounded(req, &IPIP_ALLOW, 0, 2),
        IPIPCTL_STATS => ipip_sysctl_ipipstat(req),
        _ => Err(Errno::ENOPROTOOPT),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for the decapsulation of IP-in-IP: one packet per refusal of the C with the
    // counter it moves, the policy (`net.inet.ipip.allow`) and the local address check with
    // its two exemptions, the ECN field's way in, the hand-over to the inner protocol's input,
    // a property test of `decapsulate` against a plain model over random headers and mbuf
    // chains, and the sysctls. For the output, both outer headers byte by byte over both
    // inner families, each refusal with its counter and errno, the scopes an inner IPv6
    // header loses, a property test against a model, and the row of `XF_IP4`.

    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::mem::pool::PoolArc;
    use hal::sync::netlock::NETLOCK;
    use sysdefs::base::errno::Errno;
    use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};
    use sysdefs::netinet::ip_ipip::IpipstatCounters as C;
    use sysdefs::netinet::ip_ipsp::SockaddrUnion;
    use sysdefs::netinet6::ip6_var::Ip6statCounters;

    use super::*;
    use crate::net::if_::if_test_reset;
    use crate::net::mbuf::{MBUFPL, m_copym, m_devget, m_get, m_gethdr};
    use crate::netinet::ip_input::tests::{G, bytes, cksum, ips};
    use crate::netinet::ip_ipsp::tdb_init;
    use crate::netinet::ip_ipsp::testipsec::{self, su};
    use crate::netinet6::in6::tests::a6;
    use crate::netinet6::ip6_var::IP6COUNTERS;
    use crate::testutil::{USER_BASE, user_bytes};
    use sysdefs::net::mbuf::{M_COPYALL, M_PKTHDR, MT_DATA};

    const V4: i32 = AF_INET as i32;
    const V6: i32 = AF_INET6 as i32;

    /// IP's fixture, the policy at its default.
    fn setup() -> MutexGuard<'static, ()> {
        // Before the others: it takes the clock's lock, which ND's fixture holds as it waits
        // for the memory's.
        testipsec::clock();
        let g = crate::netinet::ip_input::tests::setup();
        IPIP_ALLOW.store(0, Ordering::Relaxed);
        g
    }

    /// An IPv4 packet with type of service `tos` from `src` to 10.0.2.15, of protocol `p`.
    fn v4(tos: u8, src: [u8; 4], p: i32, payload: &[u8]) -> Vec<u8> {
        let len = (20 + payload.len()) as u16;
        let mut h = crate::netinet::ip_input::tests::header(0x45, len, 7, 0, p as u8, tos);
        h[12..16].copy_from_slice(&src);
        h[10..12].copy_from_slice(&[0, 0]);
        let sum = cksum(&h);
        h[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut b = h.to_vec();
        b.extend_from_slice(payload);
        b
    }

    /// An IPv6 packet with traffic class `tc` and a flow label, from `src` to fd00::15.
    fn v6(tc: u8, src: &str, p: i32, payload: &[u8]) -> Vec<u8> {
        let flow = 0x6000_0000u32 | (u32::from(tc) << 20) | 0x000a_bcde;
        let mut b = flow.to_be_bytes().to_vec();
        b.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        b.extend_from_slice(&[p as u8, 64]);
        b.extend_from_slice(&a6(src).s6_addr);
        b.extend_from_slice(&a6("fd00::15").s6_addr);
        b.extend_from_slice(payload);
        b
    }

    /// The packet of `b` in mbufs of `cuts` bytes, the last one holding the rest.
    fn chain(b: &[u8], cuts: &[usize]) -> MbufBox {
        let mut parts = Vec::new();
        let mut rest = b;
        for &c in cuts {
            let (a, z) = rest.split_at(c.min(rest.len()));
            parts.push(a);
            rest = z;
        }
        parts.push(rest);
        let mut next = None;
        for part in parts[1..].iter().rev().filter(|p| !p.is_empty()) {
            let mut m = m_get(M_DONTWAIT, MT_DATA).expect("an mbuf");
            m.m_len().set(part.len() as u32);
            m.data_mut().expect("writable").copy_from_slice(part);
            if let Some(n) = next {
                drop(m.m_next.set(n));
            }
            next = Some(m);
        }
        let mut m = match parts[0].is_empty() {
            true => {
                let m = m_devget(&[0], 0).expect("a packet");
                m_adj(&m, 1);
                m
            }
            false => m_devget(parts[0], 0).expect("a packet"),
        };
        if let Some(n) = next {
            drop(m.m_next.set(n));
        }
        m.m_pkthdr().len.set(b.len() as i32);
        assert!(m.flags() & M_PKTHDR != 0);
        m
    }

    /// What the counters gained while `f` ran: the ones that moved.
    fn counted<R>(f: impl FnOnce() -> R) -> (R, Vec<(usize, u64)>) {
        let before = IPIPSTAT.read();
        let r = f();
        let after = IPIPSTAT.read();
        let d = (0..IPIPS_NCOUNTERS)
            .filter(|&i| after[i] != before[i])
            .map(|i| (i, after[i] - before[i]))
            .collect();
        (r, d)
    }

    /// `f` with the net lock read, as the softnet task runs the input.
    fn locked<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
        let w = NETLOCK.read();
        f(&NetHeld::of(&w).expect("the net lock's witness"))
    }

    /// The outer header of family `oaf` with type of service `tos` in front of `inner`.
    fn tunnel(oaf: i32, tos: u8, proto: i32, inner: &[u8]) -> (Vec<u8>, i32) {
        if oaf == V4 {
            (v4(tos, [10, 0, 2, 2], proto, inner), 20)
        } else {
            (v6(tos, "fd00::2", proto, inner), 40)
        }
    }

    #[test]
    fn the_inner_packet_reaches_its_protocol_input() {
        let _g = setup();
        let (ifp, _) = crate::netinet::ip_output::tests::iface();
        let inner = v4(
            0x20,
            [192, 168, 9, 9],
            IPPROTO_UDP,
            &[1, 2, 3, 4, 5, 6, 7, 8],
        );
        for oaf in [V4, V6] {
            let (p, mut off) = tunnel(oaf, 0, IPPROTO_IPV4, &inner);
            let mut mp = Some(chain(&p, &[]));
            let total = ips(crate::netinet::ip_var::IpstatCounters::IpsTotal);
            let (nxt, stats) = counted(|| {
                locked(|net| {
                    ipip_input_if::<G>(&mut mp, &mut off, IPPROTO_IPV4, oaf, 0, ifp, None, net)
                })
            });
            // The inner packet is ours (10.0.2.15): the next protocol, for the caller's loop.
            assert_eq!((nxt, off), (IPPROTO_UDP, 20));
            assert_eq!(bytes(&mp.expect("the inner packet")), inner);
            assert_eq!(
                stats,
                [(C::IpipsIpackets as usize, 1), (C::IpipsIbytes as usize, 8)]
            );
            assert_eq!(
                ips(crate::netinet::ip_var::IpstatCounters::IpsTotal),
                total + 1,
                "the inner packet is an input of its own"
            );
        }
    }

    /// `docs/OPENBSD_BUGS.md` 572: what was found of the outer headers' checksums says nothing of
    /// the inner ones, which are summed.
    #[test]
    fn the_marks_of_the_outer_checksums_go_with_its_header() {
        use crate::netinet::ip_var::IpstatCounters::{IpsBadsum, IpsInswcsum};

        let _g = setup();
        let (ifp, _) = crate::netinet::ip_output::tests::iface();
        let good = v4(0, [192, 168, 9, 9], IPPROTO_UDP, &[0; 8]);
        let mut bad = good.clone();
        // The time to live, changed on the way to the tunnel.
        bad[8] ^= 1;
        for oaf in [V4, V6] {
            for (inner, taken) in [(&good, true), (&bad, false)] {
                let (p, mut off) = tunnel(oaf, 0, IPPROTO_IPV4, inner);
                let m = chain(&p, &[]);
                m.m_pkthdr()
                    .csum_flags
                    .set(M_IPV4_CSUM_IN_OK | M_UDP_CSUM_IN_OK);
                let mut mp = Some(m);
                let (summed, wrong) = (ips(IpsInswcsum), ips(IpsBadsum));
                let nxt = locked(|net| {
                    ipip_input_if::<G>(&mut mp, &mut off, IPPROTO_IPV4, oaf, 0, ifp, None, net)
                });
                assert_eq!(nxt, if taken { IPPROTO_UDP } else { IPPROTO_DONE });
                assert_eq!(ips(IpsInswcsum), summed + 1, "{oaf} {taken}");
                assert_eq!(ips(IpsBadsum), wrong + u64::from(!taken), "{oaf} {taken}");
                // The header's mark is the inner one's; the datagram has none.
                let marks = mp.map(|m| m.m_pkthdr().csum_flags.get());
                assert_eq!(marks, taken.then_some(M_IPV4_CSUM_IN_OK));
            }
            // Whatever is inside, those marks and no other.
            let inner = v6(0, "fd00::77", IPPROTO_UDP, &[0; 8]);
            for (proto, inner) in [(IPPROTO_IPV4, &good), (IPPROTO_IPV6, &inner)] {
                let (p, off) = tunnel(oaf, 0, proto, inner);
                let m = chain(&p, &[]);
                m.m_pkthdr().csum_flags.set(u16::MAX);
                let m = locked(|net| decapsulate(m, off, proto, oaf, false, net));
                let left = m.expect("kept").m_pkthdr().csum_flags.get();
                assert_eq!(left, 0xf207, "mbuf.h's eight flags with IN in their name");
            }
        }
    }

    #[test]
    fn an_inner_ipv6_packet_reaches_ipv6_input() {
        use sysdefs::netinet6::in6_var::IN6_IFF_TENTATIVE;

        let _g = setup();
        let (ifp, _) = crate::netinet6::in6::tests::iface(b"tst0", [2, 0, 0, 0, 0, 1]);
        crate::netinet6::in6::tests::add(ifp, a6("fd00::15"), 64).expect("an address");
        // Duplicate address detection has found it unique.
        let ifa = crate::netinet6::in6::tests::withaddr(ifp, &a6("fd00::15")).expect("ours");
        let ia6 = crate::netinet6::in6_var::ifatoia6(&ifa);
        ia6.ia6_flags.set(ia6.ia6_flags.get() & !IN6_IFF_TENTATIVE);
        ifp.if_flags.set(ifp.if_flags.get() & !IFF_LOOPBACK);
        for oaf in [V4, V6] {
            // From itself: a spoofed source; from another host: taken.
            for (src, spoof) in [("fd00::15", true), ("fd00::77", false)] {
                let inner = v6(0, src, IPPROTO_TCP, &[9; 20]);
                let (p, off) = tunnel(oaf, 0, IPPROTO_IPV6, &inner);
                let (m, stats) = counted(|| {
                    locked(|net| decapsulate(chain(&p, &[]), off, IPPROTO_IPV6, oaf, true, net))
                });
                if spoof {
                    assert!(m.is_none());
                    assert_eq!(stats, [(C::IpipsSpoof as usize, 1)]);
                } else {
                    assert_eq!(bytes(&m.expect("kept")), inner);
                    assert_eq!(stats, [(C::IpipsIbytes as usize, 20)]);
                }
            }
            // The whole input: IPv6's takes it, for one of our addresses.
            let inner = v6(0, "fd00::77", IPPROTO_TCP, &[9; 20]);
            let (p, mut off) = tunnel(oaf, 0, IPPROTO_IPV6, &inner);
            let mut mp = Some(chain(&p, &[]));
            let total = || IP6COUNTERS.read()[Ip6statCounters::Ip6sTotal as usize];
            let before = total();
            let (nxt, stats) = counted(|| {
                locked(|net| {
                    ipip_input_if::<G>(&mut mp, &mut off, IPPROTO_IPV6, oaf, 0, ifp, None, net)
                })
            });
            assert_eq!((nxt, off), (IPPROTO_TCP, 40));
            assert_eq!(bytes(&mp.expect("the inner packet")), inner);
            assert_eq!(
                stats,
                [
                    (C::IpipsIpackets as usize, 1),
                    (C::IpipsIbytes as usize, 20)
                ]
            );
            assert_eq!(total(), before + 1, "an input of its own");
        }
    }

    #[test]
    fn a_local_inner_source_is_spoofed_but_from_a_loopback_or_allowed_by_2() {
        let _g = setup();
        let (ifp, _) = crate::netinet::ip_output::tests::iface();
        let inner = v4(0, [10, 0, 2, 15], IPPROTO_UDP, &[0; 8]);
        let run = |allow| {
            let (p, mut off) = tunnel(V4, 0, IPPROTO_IPV4, &inner);
            let mut mp = Some(chain(&p, &[]));
            let (nxt, stats) = counted(|| {
                locked(|net| {
                    ipip_input_if::<G>(&mut mp, &mut off, IPPROTO_IPV4, V4, allow, ifp, None, net)
                })
            });
            (nxt, mp.is_some(), stats)
        };
        let refused = (
            IPPROTO_DONE,
            false,
            std::vec![(C::IpipsIpackets as usize, 1), (C::IpipsSpoof as usize, 1)],
        );
        let taken = (
            IPPROTO_UDP,
            true,
            std::vec![(C::IpipsIpackets as usize, 1), (C::IpipsIbytes as usize, 8)],
        );
        assert_eq!(run(0), refused, "an IPsec packet's own policy");
        assert_eq!(run(1), refused);
        assert_eq!(run(2), taken);
        ifp.if_flags.set(ifp.if_flags.get() | IFF_LOOPBACK);
        assert_eq!(run(0), taken);
        assert_eq!(run(1), taken);
    }

    #[test]
    fn a_packet_no_ipsec_brought_needs_the_sysctl_s_leave() {
        let _g = setup();
        let (ifp, _) = crate::netinet::ip_output::tests::iface();
        let inner = v4(0, [192, 168, 9, 9], IPPROTO_UDP, &[0; 8]);
        // (allow, the packet's flags, its interface's index, taken)
        let idx = ifp.if_index.get();
        for (allow, flags, idx, want) in [
            (0, 0, idx, None),
            (0, M_AUTH, idx, Some(IPPROTO_UDP)),
            (0, M_CONF, idx, Some(IPPROTO_UDP)),
            (1, 0, idx, Some(IPPROTO_UDP)),
            (2, 0, idx, Some(IPPROTO_UDP)),
            // An interface that is gone: dropped, in no counter.
            (1, 0, idx + 77, None),
        ] {
            IPIP_ALLOW.store(allow, Ordering::Relaxed);
            let (p, mut off) = tunnel(V4, 0, IPPROTO_IPV4, &inner);
            let m = chain(&p, &[]);
            m.m_flags().set(m.flags() | flags);
            m.m_pkthdr().ph_ifidx.set(idx);
            let mut mp = Some(m);
            let refs = ifp.rt().if_refcnt.read();
            let (nxt, stats) = counted(|| {
                locked(|net| ipip_input::<G>(&mut mp, &mut off, IPPROTO_IPV4, V4, None, net))
            });
            assert_eq!(nxt, want.unwrap_or(IPPROTO_DONE), "{allow} {flags:#x}");
            assert_eq!(mp.is_some(), want.is_some());
            assert_eq!(ifp.rt().if_refcnt.read(), refs, "if_put");
            if want.is_none() {
                let policy: &[(usize, u64)] = &[(C::IpipsPdrops as usize, 1)];
                assert_eq!(stats, if allow == 0 { policy } else { &[] });
            }
        }
        IPIP_ALLOW.store(0, Ordering::Relaxed);
        // No packet (the C's NULL would fault): nothing to do.
        let r = locked(|net| ipip_input::<G>(&mut None, &mut 20, IPPROTO_IPV4, V4, None, net));
        assert_eq!(r, IPPROTO_DONE);
    }

    #[test]
    fn each_refusal_of_the_inner_packet_is_counted_and_frees_it() {
        let _g = setup();
        let good = v4(0, [192, 168, 9, 9], IPPROTO_UDP, &[0; 8]);
        let good6 = v6(0, "fd00::77", IPPROTO_UDP, &[0; 8]);
        let mut longhl = good.clone();
        longhl[0] = 0x4f;
        let (ce, hd, pd, fam) = (3, C::IpipsHdrops, C::IpipsPdrops, C::IpipsFamily);
        // (what, outer tos, protocol, the inner bytes, the counter)
        let cases: [(&str, u8, i32, &[u8], C); 11] = [
            ("another protocol", 0, IPPROTO_ICMP, &good, fam),
            ("no inner byte", 0, IPPROTO_IPV4, &[], hd),
            ("19 bytes of IPv4", 0, IPPROTO_IPV4, &good[..19], hd),
            ("39 bytes of IPv6", 0, IPPROTO_IPV6, &good6[..39], hd),
            ("IPv4 given as IPv6", 0, IPPROTO_IPV6, &good, hd),
            ("hl 15 in 28 bytes", 0, IPPROTO_IPV4, &longhl, hd),
            ("CE over not-ECT", ce, IPPROTO_IPV4, &good, pd),
            ("CE over not-ECT", 0xb8 | ce, IPPROTO_IPV4, &good, pd),
            ("CE over not-ECT, IPv6", ce, IPPROTO_IPV6, &good6, pd),
            ("hl 15 before the ECN", ce, IPPROTO_IPV4, &longhl, hd),
            ("the protocol before the length", 0, IPPROTO_TCP, &[], fam),
        ];
        let mbufs = MBUFPL.nout();
        for oaf in [V4, V6] {
            for (what, tos, proto, inner, c) in cases {
                for cuts in [&[][..], &[7], &[20, 1], &[40, 3, 9]] {
                    let (p, off) = tunnel(oaf, tos, proto, inner);
                    let (m, stats) = counted(|| {
                        locked(|net| decapsulate(chain(&p, cuts), off, proto, oaf, true, net))
                    });
                    assert!(m.is_none(), "{what}: refused");
                    assert_eq!(stats, [(c as usize, 1)], "{what}: counted");
                    assert_eq!(MBUFPL.nout(), mbufs, "{what}: freed");
                }
            }
            // An outer header the packet does not hold whole.
            let (p, off) = tunnel(oaf, 0, IPPROTO_IPV4, &[]);
            let (m, stats) = counted(|| {
                let short = chain(&p[..off as usize - 1], &[]);
                locked(|net| decapsulate(short, off, IPPROTO_IPV4, oaf, true, net))
            });
            assert!(m.is_none());
            assert_eq!(stats, [(C::IpipsHdrops as usize, 1)]);
            assert_eq!(MBUFPL.nout(), mbufs);
        }
    }

    #[test]
    #[should_panic(expected = "unhandled af")]
    fn an_outer_family_neither_4_nor_6_is_a_panic() {
        let _g = setup();
        let (p, off) = tunnel(V4, 0, IPPROTO_IPV4, &[0; 20]);
        let _ = locked(|net| decapsulate(chain(&p, &[]), off, IPPROTO_IPV4, 17, true, net));
    }

    #[test]
    fn a_shared_cluster_is_not_written_through() {
        let _g = setup();
        // A packet over an mbuf's size, in a cluster, and its copy sharing it.
        let inner = v4(2, [192, 168, 9, 9], IPPROTO_UDP, &[5; 900]);
        let (p, off) = tunnel(V4, 3, IPPROTO_IPV4, &inner);
        let mut orig = m_devget(&p, 0).expect("a packet");
        let copy =
            crate::net::mbuf::m_copym(&mut orig, 0, sysdefs::net::mbuf::M_COPYALL, M_DONTWAIT)
                .expect("a copy");
        assert!(copy.is_readonly(), "the copy shares the cluster");
        let m = locked(|net| decapsulate(copy, off, IPPROTO_IPV4, V4, true, net)).expect("kept");
        assert_eq!(bytes(&m)[1], 3, "CE");
        assert_eq!(bytes(&orig), p, "the other owner's bytes");
    }

    /// What the C makes of the packet `p` (ip_ipip.c:144-300 read over the bytes): the inner
    /// packet and its byte count, or the counter of its refusal.
    fn model(p: &[u8], off: usize, proto: i32, oaf: i32, ipsec: bool) -> Result<(Vec<u8>, u64), C> {
        let otos = if oaf == V4 {
            p[1]
        } else {
            (p[0] << 4) | (p[1] >> 4)
        };
        let mut b = p[off.min(p.len())..].to_vec();
        let ce = otos & 3 == 3;
        match proto {
            IPPROTO_IPV4 => {
                if b.len() < 20 {
                    return Err(C::IpipsHdrops);
                }
                let hl = usize::from(b[0] & 15) * 4;
                if b.len() < hl {
                    return Err(C::IpipsHdrops);
                }
                if ce && b[1] & 3 == 0 && !ipsec {
                    return Err(C::IpipsPdrops);
                }
                if ce && b[1] & 3 != 0 && b[1] & 3 != 3 {
                    let sum = u16::from_be_bytes([b[10], b[11]]);
                    let good = cksum(&b[..20]) == 0;
                    let old = b[1];
                    b[1] |= 3;
                    // RFC 1624's update of a ones' complement sum for the changed word.
                    let mut s = u32::from(sum) + u32::from(old) + 0xffff - u32::from(b[1]);
                    while s >> 16 != 0 {
                        s = (s & 0xffff) + (s >> 16);
                    }
                    b[10..12].copy_from_slice(&(s as u16).to_be_bytes());
                    assert!(!good || cksum(&b[..20]) == 0);
                }
                let n = (b.len() - hl) as u64;
                Ok((b, n))
            }
            IPPROTO_IPV6 => {
                if b.len() < 40 {
                    return Err(C::IpipsHdrops);
                }
                let tc = (b[0] << 4) | (b[1] >> 4);
                if ce && tc & 3 == 0 {
                    return Err(C::IpipsPdrops);
                }
                if ce {
                    b[1] |= 0x30;
                }
                let n = b.len() as u64 - 40;
                Ok((b, n))
            }
            _ => Err(C::IpipsFamily),
        }
    }

    /// The same packet but for an IPv4 header checksum of 0 or 0xffff, one number in ones'
    /// complement.
    fn same(proto: i32, a: &[u8], b: &[u8]) -> bool {
        let zero = |x: &[u8]| x[10..12] == [0, 0] || x[10..12] == [0xff, 0xff];
        a == b
            || proto == IPPROTO_IPV4
                && a[..10] == b[..10]
                && a[12..] == b[12..]
                && zero(a)
                && zero(b)
    }

    #[test]
    fn random_packets_in_random_chains_come_out_as_the_model_says() {
        let _g = setup();
        crate::testutil::set_random_seed(0x6c2a);
        let rnd = |n: usize| hal::random::arc4random() as usize % n;
        let mbufs = MBUFPL.nout();
        let mut kept = 0;
        for _ in 0..6000 {
            let oaf = [V4, V6][rnd(2)];
            let hdr = if oaf == V4 { 20 } else { 40 };
            let proto = [IPPROTO_IPV4, IPPROTO_IPV6, IPPROTO_IPV4, IPPROTO_ICMP][rnd(4)];
            // Short, about a header's length, or longer; the version is mostly right, and
            // the header length any.
            let len = [rnd(20), 18 + rnd(26), rnd(140)][rnd(3)];
            let mut p: Vec<u8> = (0..hdr + len).map(|_| rnd(256) as u8).collect();
            if len > 1 && rnd(4) != 0 {
                p[hdr] = if proto == IPPROTO_IPV6 {
                    0x60 | (p[hdr] & 15)
                } else {
                    0x40 | [5, 5, 6, rnd(16) as u8][rnd(4)]
                };
            }
            if proto == IPPROTO_IPV4 && len >= 20 && rnd(2) == 0 {
                p[hdr + 10..hdr + 12].copy_from_slice(&[0, 0]);
                let sum = cksum(&p[hdr..hdr + 20]);
                p[hdr + 10..hdr + 12].copy_from_slice(&sum.to_be_bytes());
            }
            // What the outer header's walk says follows it: extension headers or options too.
            let off = [hdr, hdr, hdr + rnd(16)][rnd(3)];
            let cuts: Vec<usize> = (0..rnd(4)).map(|_| 1 + rnd(60)).collect();
            let ipsec = rnd(2) == 0;
            let m = chain(&p, &cuts);
            if ipsec {
                m.m_flags().set(m.flags() | [M_AUTH, M_CONF][rnd(2)]);
            }
            let (got, stats) =
                counted(|| locked(|net| decapsulate(m, off as i32, proto, oaf, true, net)));
            match model(&p, off, proto, oaf, ipsec) {
                Ok((want, n)) => {
                    kept += 1;
                    let got = got.expect("the model keeps it");
                    assert!(same(proto, &bytes(&got), &want), "{p:?} {off} {cuts:?}");
                    let gain = [(C::IpipsIbytes as usize, n)];
                    assert_eq!(stats, if n == 0 { &[][..] } else { &gain });
                }
                Err(c) => {
                    assert!(got.is_none(), "{p:?} {off} {proto}");
                    assert_eq!(stats, [(c as usize, 1)]);
                }
            }
            assert_eq!(MBUFPL.nout(), mbufs, "every mbuf back");
        }
        assert!(kept > 1000, "{kept} packets kept");
    }

    /// An SA from `src` to `dst`, on no table.
    fn sa(src: SockaddrUnion, dst: SockaddrUnion) -> PoolArc<Tdb> {
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock's witness");
        testipsec::sa(&mut net.writer(), 0x1001, src, dst, IPPROTO_IPIP)
    }

    /// The IPv6 address `a` as a `sockaddr_in6`.
    fn su6(a: &str) -> SockaddrUnion {
        SockaddrUnion::from_sin6(&sin6_of(a6(a)))
    }

    /// The endpoints of a tunnel of `oaf`.
    fn ends(oaf: i32) -> (SockaddrUnion, SockaddrUnion) {
        if oaf == V4 {
            (su(0x0a00_020f), su(0x0a00_0202))
        } else {
            (su6("fd00::15"), su6("fd00::2"))
        }
    }

    /// `ipip_output` as the softnet's output runs it.
    fn output(m: MbufBox, tdb: &Tdb) -> Result<MbufBox, Errno> {
        locked(|net| ipip_output(m, tdb, &net.reader()))
    }

    /// What `ipip_output` does to `p`, by the C read again: the outer header (the random id
    /// left 0) and the inner packet, for an SA between [`ends`].
    fn model_output(p: &[u8], oaf: i32) -> Result<Vec<u8>, (C, Errno)> {
        let v = p[0] >> 4;
        let (proto, tos) = match v {
            4 => (4, p[1]),
            6 => (
                41,
                (u32::from_be_bytes([p[0], p[1], p[2], p[3]]) >> 20) as u8,
            ),
            _ => return Err((C::IpipsFamily, Errno::EAFNOSUPPORT)),
        };
        // CE does not leave the tunnel's ingress: ECT(0) does.
        let otos = if tos & 3 == 3 { tos & !1 } else { tos };
        let mut inner = p.to_vec();
        let mut out = Vec::new();
        if oaf == V4 {
            let rf = if v == 4 { p[6] & 0x80 } else { 0 };
            let len = ((20 + p.len()) as u16).to_be_bytes();
            out.extend_from_slice(&[0x45, otos, len[0], len[1], 0, 0, rf, 0, 64, proto, 0, 0]);
            out.extend_from_slice(&[10, 0, 2, 15, 10, 0, 2, 2]);
        } else {
            if v == 6 {
                for at in [8, 24] {
                    let [a, b] = [p[at], p[at + 1]];
                    if (a == 0xfe && b & 0xc0 == 0x80) || (a == 0xff && matches!(b & 15, 1 | 2)) {
                        inner[at + 2..at + 4].fill(0);
                    }
                }
            }
            let len = (p.len() as u16).to_be_bytes();
            out.extend_from_slice(&[0x60 | otos >> 4, otos << 4, 0, 0, len[0], len[1], proto, 64]);
            out.extend_from_slice(&a6("fd00::15").s6_addr);
            out.extend_from_slice(&a6("fd00::2").s6_addr);
        }
        out.extend_from_slice(&inner);
        Ok(out)
    }

    #[test]
    fn the_output_puts_an_outer_header_of_the_sa_s_family_in_front() {
        let _g = setup();
        let _t = testipsec::setup_held(&_g);
        let mut reserved = v4(0x28, [192, 168, 9, 9], IPPROTO_UDP, &[5; 9]);
        // Every bit of ip_off: the reserved one alone is copied out.
        reserved[6..8].copy_from_slice(&[0xff, 0xff]);
        for oaf in [V4, V6] {
            let (src, dst) = ends(oaf);
            let tdb = sa(src, dst);
            for tos in [0u8, 1, 2, 3, 0xb8, 0xff] {
                for inner in [
                    v4(tos, [192, 168, 9, 9], IPPROTO_UDP, &[1, 2, 3]),
                    v6(tos, "fd00::77", IPPROTO_UDP, &[4; 7]),
                    reserved.clone(),
                ] {
                    let (m, stats) = counted(|| output(chain(&inner, &[]), &tdb));
                    let m = m.expect("encapsulated");
                    let mut got = bytes(&m);
                    if oaf == V4 {
                        got[4..6].fill(0);
                    }
                    assert_eq!(got, model_output(&inner, oaf).expect("a header"));
                    let n = inner.len() as u64;
                    let want = [(C::IpipsOpackets as usize, 1), (C::IpipsObytes as usize, n)];
                    assert_eq!(stats, want);
                }
            }
            assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn an_ip_in_ip_sa_counts_the_bytes_it_carries() {
        let _g = setup();
        let _t = testipsec::setup_held(&_g);
        let inner = v4(0, [192, 168, 9, 9], IPPROTO_UDP, &[0; 80]);
        for oaf in [V4, V6] {
            let (src, dst) = ends(oaf);
            let tdb = sa(src, dst);
            {
                let w = NETLOCK.write();
                let net = NetHeld::of(&w).expect("the net lock's witness");
                let ii = IpsecInit::default();
                tdb_init(&mut net.writer(), &tdb, XF_IP4, &ii).expect("the row of XF_IP4");
            }
            drop(output(chain(&inner, &[]), &tdb).expect("encapsulated"));
            drop(output(chain(&inner, &[]), &tdb).expect("encapsulated"));
            assert_eq!(tdb.tdb_cur_bytes.load(Ordering::Relaxed), 200);
            // Its packet entries, which nothing calls, drop what they are given.
            let mbufs = MBUFPL.nout();
            locked(|net| {
                let r = net.reader();
                let x = tdb.n.get(&r).tdb_xform.expect("set by init");
                assert_eq!(x.xf_type(), XF_IP4);
                assert!(x.input(chain(&inner, &[]), &tdb, 20, 9, &r).is_none());
                let out = x.output(chain(&inner, &[]), &tdb, 20, 9, &r);
                assert_eq!(out.err(), Some(Errno::EINVAL));
            });
            assert_eq!(MBUFPL.nout(), mbufs);
        }
    }

    #[test]
    fn each_refusal_of_the_output_is_counted_and_frees_the_packet() {
        let _g = setup();
        let _t = testipsec::setup_held(&_g);
        let (any, any6) = (su(0), su6("::"));
        let ((s4, d4), (s6, d6)) = (ends(V4), ends(V6));
        let mut other = SockaddrUnion::new();
        other.set_sa_family(99);
        let good = v4(0, [192, 168, 9, 9], IPPROTO_UDP, &[0; 8]);
        let good6 = v6(0, "fe80::77", IPPROTO_UDP, &[0; 8]);
        let mut five = good.clone();
        five[0] = 0x55;
        let unspec = (C::IpipsUnspec, Errno::EINVAL);
        let family = (C::IpipsFamily, Errno::EAFNOSUPPORT);
        // (what, source, destination, the packet, the counter and the errno)
        let cases: [(&str, _, _, &[u8], _); 12] = [
            ("no source", any, d4, &good, unspec),
            ("a source of the other family", s6, d4, &good, unspec),
            ("no destination", s4, su(0), &good, unspec),
            ("no IPv6 source", any6, d6, &good, unspec),
            ("an IPv4 source to IPv6", s4, d6, &good, unspec),
            ("no IPv6 destination", s6, any6, &good, unspec),
            (
                "no endpoint comes before the family",
                any,
                d4,
                &five,
                unspec,
            ),
            ("neither IPv4 nor IPv6", s4, d4, &five, family),
            ("neither IPv4 nor IPv6, IPv6", s6, d6, &five, family),
            ("an SA of no family", s4, SockaddrUnion::new(), &good, {
                (C::IpipsFamily, Errno::EPFNOSUPPORT)
            }),
            ("an SA of another family", s4, other, &good, {
                (C::IpipsFamily, Errno::EPFNOSUPPORT)
            }),
            ("39 bytes of IPv6", s6, d6, &good6[..39], {
                (C::IpipsHdrops, Errno::EINVAL)
            }),
        ];
        let mbufs = MBUFPL.nout();
        for (what, src, dst, p, (c, error)) in cases {
            let tdb = sa(src, dst);
            for cuts in [&[][..], &[1], &[20, 1], &[3, 30]] {
                let (r, stats) = counted(|| output(chain(p, cuts), &tdb));
                assert_eq!(r.err(), Some(error), "{what}");
                assert_eq!(stats, [(c as usize, 1)], "{what}: counted");
                assert_eq!(MBUFPL.nout(), mbufs, "{what}: freed");
            }
        }

        // No mbuf for the header: the packet's first one has no room before its data.
        for (src, dst) in [(s4, d4), (s6, d6)] {
            let tdb = sa(src, dst);
            let m = full(&good);
            let (r, stats) = counted(|| {
                crate::testutil::fail_pool("mbufpl", 1);
                let r = output(m, &tdb);
                crate::testutil::fail_pool("mbufpl", 0);
                r
            });
            assert_eq!(r.err(), Some(Errno::ENOBUFS));
            assert_eq!(stats, [(C::IpipsHdrops as usize, 1)]);
            assert_eq!(MBUFPL.nout(), mbufs);
        }
    }

    /// The packet of `b` with no room before its data.
    fn full(b: &[u8]) -> MbufBox {
        let mut m = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
        m.m_len().set(b.len() as u32);
        m.m_pkthdr().len.set(b.len() as i32);
        m.data_mut().expect("writable").copy_from_slice(b);
        m
    }

    #[test]
    fn an_ipv6_tunnel_takes_the_scope_off_the_inner_addresses() {
        let _g = setup();
        let _t = testipsec::setup_held(&_g);
        // (source, destination, both as they leave)
        let cases = [
            ("fe80:3::1", "fe80:3::2", "fe80::1", "fe80::2"),
            ("fd00:3::1", "ff02:3::1", "fd00:3::1", "ff02::1"),
            ("fe80:3::1", "fd00:3::1", "fe80::1", "fd00:3::1"),
            ("fd00::1", "ff05:3::1", "fd00::1", "ff05:3::1"),
            ("ff01:3::1", "fe80::1", "ff01::1", "fe80::1"),
        ];
        let packet = |src: &str, dst: &str| {
            let mut p = v6(0, src, IPPROTO_UDP, &[7; 30]);
            p[24..40].copy_from_slice(&a6(dst).s6_addr);
            p
        };
        let ((s4, d4), (s6, d6)) = (ends(V4), ends(V6));
        let (over4, over6) = (sa(s4, d4), sa(s6, d6));
        for (src, dst, nsrc, ndst) in cases {
            let (p, want) = (packet(src, dst), packet(nsrc, ndst));
            // The addresses cut across mbufs, where the C writes past the first one.
            for cuts in [&[][..], &[8], &[9, 1, 17], &[26], &[39]] {
                let m = output(chain(&p, cuts), &over6).expect("encapsulated");
                assert_eq!(bytes(&m)[40..], want, "{src} {dst} {cuts:?}");
                // Behind an IPv4 header they stay, as the C leaves them.
                let m = output(chain(&p, cuts), &over4).expect("encapsulated");
                assert_eq!(bytes(&m)[20..], p, "{src} {dst} {cuts:?}");
            }
        }

        // Another packet that shares the cluster keeps its addresses.
        let mut p = packet("fe80:3::1", "fe80:3::2");
        p.extend_from_slice(&[9; 1000]);
        let mut m = chain(&p, &[]);
        let copy = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        assert!(m.data_mut().is_none(), "a shared cluster");
        let out = output(m, &over6).expect("encapsulated");
        assert_eq!(bytes(&out)[40 + 8..40 + 12], [0xfe, 0x80, 0, 0]);
        assert_eq!(bytes(&copy), p);
        // And without a cluster to copy it to, the packet goes, the copy stays.
        let mut m = chain(&p, &[]);
        let copy = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        let (r, stats) = counted(|| {
            crate::testutil::fail_pool("mcl2k", 1);
            let r = output(m, &over6);
            crate::testutil::fail_pool("mcl2k", 0);
            r
        });
        assert_eq!(r.err(), Some(Errno::ENOBUFS));
        assert_eq!(stats, [(C::IpipsHdrops as usize, 1)]);
        assert_eq!(bytes(&copy), p);
    }

    #[test]
    fn random_packets_leave_behind_the_model_s_header() {
        let _g = setup();
        let _t = testipsec::setup_held(&_g);
        let mut x = 0x6c2c_u64;
        let mut rnd = |n: usize| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405);
            (x >> 33) as usize % n
        };
        let mbufs = MBUFPL.nout();
        let ((s4, d4), (s6, d6)) = (ends(V4), ends(V6));
        let (over4, over6) = (sa(s4, d4), sa(s6, d6));
        for _ in 0..2000 {
            let mut p: Vec<u8> = (0..40 + rnd(120)).map(|_| rnd(256) as u8).collect();
            p[0] = [0x40, 0x60, 0x60, 0x50][rnd(4)] | rnd(16) as u8;
            for at in [8, 24] {
                let v = [[0xfe, 0x80], [0xff, 0x02], [0xfe, 0xbf], [0xff, 0x05]][rnd(4)];
                p[at..at + 2].copy_from_slice(&v);
            }
            let cuts: Vec<usize> = (0..rnd(4)).map(|_| 1 + rnd(40)).collect();
            let (oaf, tdb) = [(V4, &over4), (V6, &over6)][rnd(2)];
            let (r, stats) = counted(|| output(chain(&p, &cuts), tdb));
            match (r, model_output(&p, oaf)) {
                (Ok(m), Ok(want)) => {
                    let mut got = bytes(&m);
                    if oaf == V4 {
                        got[4..6].fill(0);
                    }
                    assert_eq!(got, want, "{oaf} {cuts:?}");
                }
                (Err(e), Err((c, want))) => {
                    assert_eq!(e, want);
                    assert_eq!(stats, [(c as usize, 1)]);
                }
                (r, want) => panic!("{:?} against {want:?}", r.map(|m| bytes(&m))),
            }
            assert_eq!(MBUFPL.nout(), mbufs, "every mbuf back");
        }
    }

    #[test]
    fn the_sysctls_answer_as_the_c() {
        let _g = setup();
        if_test_reset();
        const OLD: usize = USER_BASE + 0xc000;
        const NEW: usize = USER_BASE + 0xc800;
        let ask = |name: &[i32], oldp: usize, room: usize, newp: usize| {
            let mut len = room;
            let r = ipip_sysctl(
                name,
                &mut SysctlReq {
                    oldp,
                    oldlenp: &mut len,
                    newp,
                    newlen: if newp == 0 { 0 } else { 4 },
                },
            );
            (r, len)
        };
        let set = |v: i32| {
            hal::user::UserPtr::<i32>::new(NEW)
                .copyout(&v)
                .expect("user memory");
            ask(&[IPIPCTL_ALLOW], 0, 0, NEW).0
        };
        assert_eq!(ask(&[], 0, 0, 0).0, Err(Errno::ENOTDIR));
        assert_eq!(ask(&[IPIPCTL_ALLOW, 0], 0, 0, 0).0, Err(Errno::ENOTDIR));
        assert_eq!(ask(&[0], 0, 0, 0).0, Err(Errno::ENOPROTOOPT));
        assert_eq!(ask(&[3], 0, 0, 0).0, Err(Errno::ENOPROTOOPT));

        assert_eq!(set(2), Ok(()));
        assert_eq!(IPIP_ALLOW.load(Ordering::Relaxed), 2);
        assert_eq!(ask(&[IPIPCTL_ALLOW], OLD, 4, 0), (Ok(()), 4));
        assert_eq!(user_bytes(OLD, 4).expect("old"), 2i32.to_ne_bytes());
        assert_eq!(set(3), Err(Errno::EINVAL));
        assert_eq!(set(-1), Err(Errno::EINVAL));
        assert_eq!(IPIP_ALLOW.load(Ordering::Relaxed), 2);
        assert_eq!(set(0), Ok(()));

        ipipstat_add(C::IpipsUnspec, 5);
        assert_eq!(ask(&[IPIPCTL_STATS], OLD, 80, 0), (Ok(()), 80));
        let want: Vec<u8> = IPIPSTAT
            .read()
            .iter()
            .flat_map(|c| c.to_ne_bytes())
            .collect();
        assert_eq!(user_bytes(OLD, 80).expect("old"), want);
        assert_eq!(ask(&[IPIPCTL_STATS], OLD, 79, 0).0, Err(Errno::ENOMEM));
        assert_eq!(ask(&[IPIPCTL_STATS], 0, 0, NEW).0, Err(Errno::EPERM));
    }
}
/* </TESTS> */

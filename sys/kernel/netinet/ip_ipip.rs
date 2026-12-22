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
//! IP-inside-IP processing, the input side: `netinet/ip_ipip.h` and `netinet/ip_ipip.c`. Not
//! quite all the functionality of RFC 1853, but the main idea is there. Tunnel mode IPsec
//! decapsulates through here (ESP or AH hands the inner packet back as protocol
//! `IPPROTO_IPV4` or `IPPROTO_IPV6`), and gif(4) and a plain IP-in-IP packet do, when
//! `net.inet.ipip.allow` lets them.
//!
//! Upstream: sys/netinet/ip_ipip.h @ 3ce1f3f79392
//! Upstream: sys/netinet/ip_ipip.c @ 3ce1f3f79392
//! LZ: sys/netinet/ip_ipip.rs@e8249449d905
//!
//! Status: unwired until N8.7 (decision 59): `bsd`'s copy serves the image's
//! `inetsw[]`, and `ipip_output` and the `XF_IP4` transform stay there until N8.6c2c, which
//! writes them over the kernel's `Tdb`.
//!
//! ## Deviations
//! - A packet whose outer mbuf is a shared cluster that cannot be copied is dropped and
//!   counted in `ipips_hdrops` when the inner header's type of service must change: the C
//!   writes into the shared data. No input path hands such a packet over (`ipv4_check` and
//!   `ip6_input_if` give the packet a cluster of its own; IPsec decrypts into one).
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
//! - The `ip` and `ip6` pointers, one of them NULL -> [`Inner`], the inner source as the
//!   socket address the spoofing check looks up; both headers are read and written as
//!   copies (`ip_load`/`ip_store`, `ip6_load`/`ip6_store`), whatever their alignment.
//! - LZ's `IPIPCOUNTERS`, a static array of atomics -> [`IPIPSTAT`], per CPU as the C's
//!   `cpumem`. `ipip_init` (its allocation) has nothing left to do.
//! - The net lock is an argument (`NetHeld`), which the route lookup and the inner input
//!   read their cells with.
//!
//! **Lock and spl transitions** against the C: the same (`if_get`'s SMR section, `rtalloc`'s).

use core::mem::size_of;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::pod;
use hal::sync::netlock::NetHeld;
use hal::sync::percpu::Counters;
use sysdefs::base::endian::{htonl, ntohl};
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::IFF_LOOPBACK;
use sysdefs::net::route::RTF_LOCAL;
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::{IPPROTO_DONE, IPPROTO_IPV4, IPPROTO_IPV6, SockaddrIn};
use sysdefs::netinet::ip::Ip;
use sysdefs::netinet::ip_ipip::{IPIPCTL_ALLOW, IPIPCTL_STATS, Ipipstat, IpipstatCounters};
use sysdefs::netinet::ip6::Ip6Hdr;
use sysdefs::netinet6::in6::SockaddrIn6;

use crate::assert::kassert;
use crate::base::sysctl::{SysctlReq, int_bounded, rdstruct};
use crate::net::if_::{IfRef, unhandled_af};
use crate::net::if_var::{Ifnet, Netstack};
use crate::net::mbuf::{M_AUTH, M_CONF, Mbuf, MbufBox, m_adj, m_pullup};
use crate::net::pf_hooks::pf;
use crate::net::proto::SockaddrView;
use crate::net::route::rtalloc;
use crate::netinet::ip_ecn::{ECN_ALLOWED, ECN_ALLOWED_IPSEC, ip_ecn_egress, ip_tos_patch};
use crate::netinet::ip_input::ip_input_if;
use crate::netinet::ip_output::{ip_load, ip_store};
use crate::netinet6::ip6_input::ip6_input_if;
use crate::netinet6::ip6_output::{ip6_load, ip6_store};
use crate::proc::ProcGlue;

/// `ipips_ncounters`.
pub const IPIPS_NCOUNTERS: usize = IpipstatCounters::IpipsNcounters as usize;

/// `sizeof(struct ip)`, as `m_pullup` takes it.
const IP_HDR_LEN: i32 = size_of::<Ip>() as i32;
/// `sizeof(struct ip6_hdr)`.
const IP6_HDR_LEN: i32 = size_of::<Ip6Hdr>() as i32;

/// The inner header of a decapsulated packet, checked.
struct Inner {
    /// Its length: the IPv4 header's own (`ip_hl << 2`), `sizeof(struct ip6_hdr)`.
    hlen: i32,
    /// Its source as a socket address (the C's `struct sockaddr_storage`, whose bytes past
    /// the address `rtalloc` never reads).
    src: [u8; size_of::<SockaddrIn6>()],
}

/// `ipipcounters`: the IP-in-IP statistics, per CPU.
pub static IPIPSTAT: Counters<IPIPS_NCOUNTERS> = Counters::new();

/// \[a\] `ipip_allow`: we can control the acceptance of IP4 packets by altering the sysctl
/// `net.inet.ipip.allow` value. Zero means drop them, all else is acceptance; 2 accepts a
/// local address as the inner source too.
pub static IPIP_ALLOW: AtomicI32 = AtomicI32::new(0);

/// `ipipstat_inc(c)`.
#[inline]
pub fn ipipstat_inc(c: IpipstatCounters) {
    IPIPSTAT.inc(c as usize);
}

/// `ipipstat_add(c, v)`.
#[inline]
pub fn ipipstat_add(c: IpipstatCounters, v: u64) {
    IPIPSTAT.add(c as usize, v);
}

/// Whether IPsec processed the packet (`m_flags & (M_AUTH|M_CONF)`).
fn from_ipsec(m: &Mbuf) -> bool {
    m.flags() & (M_AUTH | M_CONF) != 0
}

/// `ipip_input(mp, offp, nxt, af, ns)`: really only a wrapper for [`ipip_input_if`], for use
/// with `pr_input`: an IP-in-IP packet no IPsec processing brought is dropped unless
/// `net.inet.ipip.allow` accepts it.
pub fn ipip_input<G: ProcGlue>(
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
pub fn ipip_input_if<G: ProcGlue>(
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
    let inner = if proto == IPPROTO_IPV4 {
        inner4(&mut m, otos)
    } else {
        inner6(&mut m, otos)
    };
    let inner = match inner {
        Ok(inner) => inner,
        Err(why) => {
            ipipstat_inc(why);
            return None;
        }
    };

    // Check for local address spoofing.
    if check_src && is_local(&inner.src, m.m_pkthdr().ph_rtableid.get(), net) {
        ipipstat_inc(IpipstatCounters::IpipsSpoof);
        return None;
    }

    // Statistics
    ipipstat_add(
        IpipstatCounters::IpipsIbytes,
        (m.m_pkthdr().len.get() - inner.hlen) as u64,
    );

    // NBPFILTER > 0 && NGIF > 0: bpf_mtap_af on a gif(4) interface; not configured.
    if let Some(p) = pf() {
        p.pkt_addr_changed(&m);
    }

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
/// (`otos`) when congestion was met on the way. The counter of the refusal otherwise.
fn inner4(m: &mut Mbuf, otos: u8) -> Result<Inner, IpipstatCounters> {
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

    let mut src = [0; size_of::<SockaddrIn6>()];
    pod::put(
        &mut src,
        0,
        &SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_addr: ip.ip_src,
            ..SockaddrIn::default()
        },
    );
    Ok(Inner { hlen, src })
}

/// The inner IPv6 header at the start of `m`, as [`inner4`]. The C asks for `ECN_ALLOWED`
/// here whether IPsec brought the packet or not (ip_ipip.c:264).
fn inner6(m: &mut Mbuf, otos: u8) -> Result<Inner, IpipstatCounters> {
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

    let mut src = [0; size_of::<SockaddrIn6>()];
    pod::put(
        &mut src,
        0,
        &SockaddrIn6 {
            sin6_len: size_of::<SockaddrIn6>() as u8,
            sin6_family: AF_INET6,
            sin6_addr: ip6.ip6_src,
            ..SockaddrIn6::default()
        },
    );
    Ok(Inner {
        hlen: IP6_HDR_LEN,
        src,
    })
}

/// Whether the address `src` is one of ours in the table `rtableid` (an `RTF_LOCAL` route):
/// a packet from outside that says it comes from here.
fn is_local(src: &[u8], rtableid: u32, net: &NetHeld<'_>) -> bool {
    SockaddrView::new(src)
        .and_then(|sa| rtalloc(sa, 0, rtableid, net))
        .is_some_and(|rt| rt.rt_flags.isset(RTF_LOCAL))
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
pub fn ipip_sysctl(name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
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
    // chains, and the sysctls.

    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::sync::netlock::NETLOCK;
    use sysdefs::base::errno::Errno;
    use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};
    use sysdefs::netinet::ip_ipip::IpipstatCounters as C;

    use super::*;
    use crate::net::if_::if_test_reset;
    use crate::net::mbuf::{M_DONTWAIT, M_PKTHDR, MBUFPL, MT_DATA, m_devget, m_get};
    use crate::netinet::ip_input::tests::{G, bytes, cksum, ips};
    use crate::netinet6::in6::tests::a6;
    use crate::testutil::{USER_BASE, user_bytes};

    const V4: i32 = AF_INET as i32;
    const V6: i32 = AF_INET6 as i32;

    /// IP's fixture, the policy at its default.
    fn setup() -> MutexGuard<'static, ()> {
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

    #[test]
    fn an_inner_ipv6_packet_reaches_ipv6_input() {
        let _g = setup();
        let (ifp, _) = crate::netinet6::in6::tests::iface(b"tst0", [2, 0, 0, 0, 0, 1]);
        crate::netinet6::in6::tests::add(ifp, a6("fd00::15"), 64).expect("an address");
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
        let copy = crate::net::mbuf::m_copym(&mut orig, 0, crate::net::mbuf::M_COPYALL, M_DONTWAIT)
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

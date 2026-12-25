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
/* </LICENSES> */

/* <CODE> */
//! The network's checks of the boot's self-tests: the first Ethernet interface configured and
//! its gateway pinged on every boot, and vio(4)'s receive interrupt (`selftest=vio`).
//!
//! [`ping_gateway`] is not only a check: the address it gives the interface is the one the
//! network smokes use. It runs after `cpu_boot_secondary_processors` and the per-CPU checks:
//! OpenBSD configures its interfaces from netstart(8), with every processor running, and a
//! driver whose queue interrupts sit on the application processors (vmx(4) through
//! intrmap(9)) calls `intr_barrier` from its `init`, which waits for those CPUs to go through
//! the scheduler.
//!
//! LZ: sys/kern/selftest.rs@e8249449d905
//!
//! ## Redesign
//! - The interface requests are typed structures handed to the kernel's `ifioctl` as their
//!   bytes ([`request`]), with no socket; LZ passed a raw pointer.
//! - The echo request is an owned mbuf whose bytes are written through its data, and the route
//!   request borrows the addresses' bytes; the net lock's proof is lent to the two calls that
//!   ask for it ([`net_locked`]).
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use core::mem::size_of;

use hal::sync::netlock::{self, NetHeld};
use hal::sync::sleep::{PWAIT, tsleep_nsec};
use hal::user::bytes_of_mut;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::net::ethertypes::{ETHERTYPE_ARP, ETHERTYPE_IP};
use sysdefs::net::if_::{IFF_RUNNING, IFF_UP, IFT_ETHER, Ifreq, link_state_is_up};
use sysdefs::net::mbuf::MT_DATA;
use sysdefs::net::route::{RTAX_DST, RTAX_GATEWAY, RTAX_NETMASK, RTF_GATEWAY, RTF_STATIC, RTM_ADD};
use sysdefs::net::socket::AF_INET;
use sysdefs::net::sockio::{SIOCAIFADDR, SIOCSIFFLAGS};
use sysdefs::netinet::if_ether::ETHER_ADDR_LEN;
use sysdefs::netinet::in_::{IPPROTO_ICMP, InAddr, SockaddrIn};
use sysdefs::netinet::in_var::InAliasreq;
use sysdefs::netinet::ip::{Ip, MAXTTL};
use sysdefs::netinet::ip_icmp::{ICMP_ECHO, ICMP_ECHOREPLY};

use super::main_thread;
use crate::base::prf::{Str, printf};
use crate::dev::pv::if_vio::{VioCtrlState, vio_lookup};
use crate::kern::Kern;
use crate::net::if_::{IFNETLIST, if_enqueue, if_put, if_unit, ifaof_ifpforaddr, ifioctl};
use crate::net::if_ethersubr::ETHERBROADCASTADDR;
use crate::net::if_var::Ifnet;
use crate::net::ifq::{ifiq_stats, ifq_stats};
use crate::net::mbuf::{M_DONTWAIT, M_ICMP_CSUM_OUT, MbufBox, m_align, m_gethdr};
use crate::net::proto::SockaddrView;
use crate::net::route::{RtAddrinfo, rtrequest};
use crate::netinet::icmp_var::{ICMPCOUNTERS, IcmpstatCounters};
use crate::netinet::in_::sin_bytes;
use crate::netinet::ip_output::{ip_output, ip_store};
use crate::proc::Thread;
use crate::time::tc::getuptime;

/// The address the ping self-test gives the interface: QEMU's user-mode network (slirp)
/// assigns 10.0.2.15 to its guest.
const PING_ADDR: [u8; 4] = [10, 0, 2, 15];
/// The gateway and the address pinged: slirp's router, 10.0.2.2, answers ICMP echo.
const PING_GATEWAY: [u8; 4] = [10, 0, 2, 2];
/// The echo payload, as ping(8)'s default.
const PING_DATALEN: usize = 56;
/// How long the self-test waits for the reply: 30 tries of 100 ms.
const PING_TRIES: u32 = 30;
/// What the ping self-test sleeps on (nothing wakes it: the sleeps time out).
static PING_WCHAN: u8 = 0;
/// What [`vio_check`] sleeps on (nothing wakes it).
static VIO_WCHAN: u8 = 0;

/// The kernel's `ifioctl(NULL, cmd, (caddr_t)req, p)` over the request structure's bytes.
fn request<T: AbiPod>(cmd: u64, req: &mut T, p: &Thread<Kern>) -> Result<(), Errno> {
    ifioctl(None, cmd, bytes_of_mut(core::slice::from_mut(req)), p)
}

/// `ifconfig <ifp> up`: `SIOCSIFFLAGS` of `ifp`'s flags with `IFF_UP`.
fn bring_up(ifp: &Ifnet, p: &Thread<Kern>) -> Result<(), Errno> {
    let mut ifr = Ifreq::zeroed();
    ifr.ifr_name = ifp.if_xname.get();
    ifr.set_ifr_flags((ifp.if_flags.get() | IFF_UP) as i16);
    request(SIOCSIFFLAGS, &mut ifr, p)
}

/// `f` with the net lock taken exclusively (`NET_LOCK()` .. `NET_UNLOCK()`).
fn net_locked<R>(f: impl FnOnce(&NetHeld<'_>) -> R) -> R {
    netlock::lock();
    let r = netlock::lend_detached(f);
    netlock::unlock();
    r
}

/// A `sockaddr_in` for `a`.
fn ping_sin(a: [u8; 4]) -> SockaddrIn {
    SockaddrIn {
        sin_len: size_of::<SockaddrIn>() as u8,
        sin_family: AF_INET,
        sin_addr: InAddr {
            s_addr: u32::from_ne_bytes(a),
        },
        ..Default::default()
    }
}

/// `route add default 10.0.2.2` through `ifp`.
fn default_route(ifp: &'static Ifnet) -> Result<(), Errno> {
    let any = sin_bytes(&ping_sin([0, 0, 0, 0]));
    let gw = sin_bytes(&ping_sin(PING_GATEWAY));
    net_locked(|net| {
        // The interface address whose subnet holds the gateway (route(8)'s rtm_getifa).
        let r = net.reader();
        let mut info = RtAddrinfo::new();
        info.rti_info[RTAX_DST] = SockaddrView::new(&any);
        info.rti_info[RTAX_NETMASK] = SockaddrView::new(&any);
        info.rti_info[RTAX_GATEWAY] = SockaddrView::new(&gw);
        info.rti_flags = RTF_GATEWAY | RTF_STATIC;
        info.rti_ifa = ifaof_ifpforaddr(net, &r, &gw, ifp);
        let mut rt = None;
        let r = rtrequest(RTM_ADD, &mut info, 0, Some(&mut rt), 0, net);
        drop(rt);
        r
    })
}

/// An ICMP echo request to 10.0.2.2 with a skeletal IP header for `ip_output`; `None`
/// without an mbuf.
fn echo_request() -> Option<MbufBox> {
    const HLEN: usize = size_of::<Ip>();
    const LEN: usize = HLEN + 8 + PING_DATALEN;

    let mut m = m_gethdr(M_DONTWAIT, MT_DATA)?;
    // Leave room in front for the link header, as a socket's send would.
    m_align(&m, LEN as i32);
    m.m_len().set(LEN as u32);
    let ph = m.m_pkthdr();
    ph.len.set(LEN as i32);
    ph.ph_rtableid.set(0);
    // The checksum is computed on output, as icmp_send asks for it.
    ph.csum_flags.set(M_ICMP_CSUM_OUT);
    let ip = Ip {
        ip_len: (LEN as u16).to_be(),
        ip_ttl: MAXTTL,
        ip_p: IPPROTO_ICMP as u8,
        ip_dst: ping_sin(PING_GATEWAY).sin_addr,
        ..Ip::default()
    };
    if !ip_store(&mut m, &ip) {
        return None;
    }
    let icmp = m.data_mut()?.get_mut(HLEN..LEN)?;
    // struct icmp: type, code, checksum, id and sequence number, then the payload.
    icmp[..2].copy_from_slice(&[ICMP_ECHO, 0]);
    icmp[2..4].copy_from_slice(&[0, 0]);
    icmp[4..6].copy_from_slice(&0x4242u16.to_be_bytes());
    icmp[6..8].copy_from_slice(&1u16.to_be_bytes());
    for (i, b) in icmp[8..].iter_mut().enumerate() {
        *b = i as u8;
    }
    Some(m)
}

/// The network check, on every default boot: what `ifconfig vio0 10.0.2.15/24 up`,
/// `route add default 10.0.2.2` and `ping -c 1 10.0.2.2` do, from the kernel. The first
/// Ethernet interface (`IFT_ETHER` on `ifnetlist`) gets 10.0.2.15/24 through `ifioctl`
/// (`SIOCAIFADDR`, which reaches `in_ioctl`, then `SIOCSIFFLAGS` with `IFF_UP`), a default
/// route through `rtrequest(RTM_ADD)`, and an ICMP echo request goes to 10.0.2.2 through
/// `ip_output`, which resolves the gateway with ARP. The test then sleeps until `icmp_input`
/// counts an echo reply (`icps_inhist[ICMP_ECHOREPLY]`), three seconds at most.
pub fn ping_gateway() {
    let Some(ifp) = IFNETLIST.iter().find(|ifp| ifp.if_type.get() == IFT_ETHER) else {
        printf(format_args!("selftest: ping skipped: no interface\n"));
        return;
    };
    let xname = ifp.if_xname.get();
    let Some(p) = main_thread() else {
        printf(format_args!(
            "selftest: ping 10.0.2.2: FAILED: no process context\n"
        ));
        return;
    };
    // ARP reads an expiry time of 0 as "permanent" (`arpresolve`), and a route's expiry is the
    // uptime in seconds when it was made: as on any OpenBSD system, networking is configured
    // after the first second of uptime.
    while getuptime() == 0 {
        let _ = tsleep_nsec(&raw const PING_WCHAN, PWAIT, "uptime", 100_000_000);
    }

    // ifconfig <if> inet 10.0.2.15/24
    let mut ifra = InAliasreq {
        ifra_name: xname,
        ifra_addr: ping_sin(PING_ADDR),
        ifra_mask: ping_sin([255, 255, 255, 0]),
        ..InAliasreq::default()
    };
    if let Err(e) = request(SIOCAIFADDR, &mut ifra, p) {
        printf(format_args!(
            "selftest: ping 10.0.2.2: FAILED: SIOCAIFADDR on {}: error {}\n",
            Str(&xname),
            e as i32
        ));
        return;
    }

    // ... up
    if let Err(e) = bring_up(ifp, p) {
        printf(format_args!(
            "selftest: ping 10.0.2.2: FAILED: SIOCSIFFLAGS on {}: error {}\n",
            Str(&xname),
            e as i32
        ));
        return;
    }

    if let Err(e) = default_route(ifp) {
        printf(format_args!(
            "selftest: ping 10.0.2.2: FAILED: default route: error {}\n",
            e as i32
        ));
        return;
    }

    // ping -c 1 10.0.2.2
    let reply = IcmpstatCounters::IcpsInhist as usize + usize::from(ICMP_ECHOREPLY);
    let before = ICMPCOUNTERS.read()[reply];
    let Some(m) = echo_request() else {
        printf(format_args!("selftest: ping 10.0.2.2: FAILED: no mbuf\n"));
        return;
    };
    if let Err(e) = net_locked(|net| ip_output(m, None, None, 0, None, None, 0, net)) {
        printf(format_args!(
            "selftest: ping 10.0.2.2: FAILED: ip_output: error {}\n",
            e as i32
        ));
        return;
    }

    for _ in 0..PING_TRIES {
        if ICMPCOUNTERS.read()[reply] != before {
            printf(format_args!(
                "selftest: ping 10.0.2.2: echo reply received\n"
            ));
            return;
        }
        let _ = tsleep_nsec(&raw const PING_WCHAN, PWAIT, "ping", 100_000_000);
    }
    printf(format_args!(
        "selftest: ping 10.0.2.2: FAILED: no echo reply on {} within {} ms\n",
        Str(&xname),
        PING_TRIES * 100
    ));
}

/// The ARP request [`vio_check`] sends: who has 10.0.2.2 (QEMU's user-mode gateway), tell
/// 10.0.2.15, from `enaddr`, broadcast; padded to the 60 bytes of a minimal frame. Built by
/// hand, so the check needs no IPv4 address (`arprequest` sends from one).
fn vio_arp_request(enaddr: &[u8; ETHER_ADDR_LEN]) -> [u8; 60] {
    let mut f = [0u8; 60];
    // Ethernet header.
    f[0..6].copy_from_slice(&ETHERBROADCASTADDR);
    f[6..12].copy_from_slice(enaddr);
    f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    // struct arphdr: Ethernet hardware, IPv4 protocol, 6 and 4 byte addresses, a request.
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // ARPHRD_ETHER
    f[16..18].copy_from_slice(&ETHERTYPE_IP.to_be_bytes());
    f[18] = ETHER_ADDR_LEN as u8;
    f[19] = 4;
    f[20..22].copy_from_slice(&1u16.to_be_bytes()); // ARPOP_REQUEST
    // struct ether_arp: sender 10.0.2.15, target 10.0.2.2 (hardware address unknown).
    f[22..28].copy_from_slice(enaddr);
    f[28..32].copy_from_slice(&PING_ADDR);
    f[38..42].copy_from_slice(&PING_GATEWAY);
    f
}

/// `frame` in an mbuf of its own; `None` without one.
fn frame_mbuf(frame: &[u8]) -> Option<MbufBox> {
    let mut m = m_gethdr(M_DONTWAIT, MT_DATA)?;
    m.m_len().set(frame.len() as u32);
    m.m_pkthdr().len.set(frame.len() as i32);
    m.data_mut()?.copy_from_slice(frame);
    Some(m)
}

/// The network card check (`selftest=vio`): `vio0` is brought up through `ifioctl`
/// (`SIOCSIFFLAGS` with `IFF_UP`, so `vio_init` fills the receive ring and programs the
/// filter over the control queue, whose answers arrive only through the device's interrupt:
/// `cold` is over), then a broadcast ARP request for 10.0.2.2 is queued with `if_enqueue`
/// (`vio_start` sends it) and the test waits for any frame to reach the interface's input
/// queue (`ifiq_input`, where `vio_rxeof` hands frames to the stack; QEMU's slirp answers
/// from 52:55:0a:00:02:02). The receive tick is stopped first, so a frame can only come
/// in through the receive interrupt (`vio_rx_intr`); `ether_input` then hands it to
/// `arpinput`, which drops it: `vio0` has no IPv4 address yet.
pub fn vio_check() {
    let Some(ifp) = if_unit(b"vio0") else {
        printf(format_args!("selftest: vio FAILED: no vio0\n"));
        return;
    };
    vio_exchange(ifp);
    if_put(Some(ifp));
}

/// [`vio_check`] on `ifp`, `vio0`, whose reference the caller holds.
fn vio_exchange(ifp: &'static Ifnet) {
    let Some(p) = main_thread() else {
        printf(format_args!("selftest: vio FAILED: no process\n"));
        return;
    };

    let up = bring_up(ifp, p);
    let Some(sc) = vio_lookup(0) else {
        printf(format_args!("selftest: vio FAILED: vio0 has no driver\n"));
        return;
    };
    let running = ifp.if_flags.get() & IFF_RUNNING != 0;
    let ctrl = sc.ctrl_state();
    if up.is_err() || !running || ctrl != VioCtrlState::Free {
        printf(format_args!(
            "selftest: vio FAILED: up {:?}, running {}, control queue {:?}\n",
            up, running, ctrl
        ));
        return;
    }
    printf(format_args!(
        "selftest: vio up ok: running, link {}, control queue answered\n",
        if link_state_is_up(ifp.if_link_state.get()) {
            "up"
        } else {
            "down"
        }
    ));

    // From here on only the receive interrupt can call vio_rxeof.
    let _ = sc.rxtick_del();
    let ifiq = ifp.ifiq(0);
    let rx_before = ifiq_stats(ifiq).0;

    let Some(m) = frame_mbuf(&vio_arp_request(&sc.enaddr())) else {
        printf(format_args!("selftest: vio FAILED: m_gethdr\n"));
        return;
    };
    if let Err(e) = if_enqueue(ifp, m) {
        printf(format_args!("selftest: vio FAILED: if_enqueue {:?}\n", e));
        return;
    }

    // Wait up to two seconds, in 10 ms sleeps, for a frame.
    for _ in 0..200 {
        if ifiq_stats(ifiq).0 != rx_before {
            break;
        }
        let _ = tsleep_nsec(&raw const VIO_WCHAN, PWAIT, "viotest", 10_000_000);
    }
    let frames = ifiq_stats(ifiq).0 - rx_before;
    let sent = ifq_stats(ifp.if_snd()).0;
    if frames > 0 {
        printf(format_args!(
            "selftest: vio rx ok: sent {} frame, received {} through the rx interrupt\n",
            sent, frames
        ));
    } else {
        printf(format_args!(
            "selftest: vio rx FAILED: sent {} frame, nothing received\n",
            sent
        ));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_echo_request_is_the_packet_ping_sends() {
        let _g = crate::net::mbuf::tests::setup();
        let mut m = echo_request().expect("an mbuf");
        assert_eq!(m.m_pkthdr().len.get(), 84);
        assert_eq!(m.m_pkthdr().csum_flags.get(), M_ICMP_CSUM_OUT);
        let b = m.data_mut().expect("the bytes");
        assert_eq!(b.len(), 84);
        // Total length, TTL and protocol, destination.
        assert_eq!((&b[2..4], b[8], b[9]), (&[0, 84][..], 255, 1));
        assert_eq!(b[16..20], PING_GATEWAY);
        // Echo, code 0, no checksum yet, id 0x4242, sequence 1, then 0, 1, 2, ...
        assert_eq!(b[20..32], [8, 0, 0, 0, 0x42, 0x42, 0, 1, 0, 1, 2, 3]);
        assert_eq!(b[83], 55);
    }

    #[test]
    fn the_arp_request_asks_for_the_gateway() {
        let f = vio_arp_request(&[2, 0, 0, 0, 0, 9]);
        assert_eq!(f[..6], [0xff; 6]);
        assert_eq!(f[6..14], [2, 0, 0, 0, 0, 9, 0x08, 0x06]);
        assert_eq!(f[14..22], [0, 1, 0x08, 0, 6, 4, 0, 1]);
        assert_eq!(f[22..32], [2, 0, 0, 0, 0, 9, 10, 0, 2, 15]);
        assert_eq!(f[32..42], [0, 0, 0, 0, 0, 0, 10, 0, 2, 2]);
        assert_eq!(f[42..], [0; 18]);
        let _g = crate::net::mbuf::tests::setup();
        let mut m = frame_mbuf(&f).expect("an mbuf");
        assert_eq!(m.m_pkthdr().len.get(), 60);
        assert_eq!(m.data_mut().expect("the bytes"), &f);
    }
}
/* </TESTS> */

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
 * Copyright (c) 1982, 1986, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)uipc_domain.c	8.2 (Berkeley) 10/18/93
 */
/* </LICENSES> */

/* <CODE> */
//! The communication domains: the kernel's `domains[]` and its protocol tables assembled for
//! the image's glue, and the `net.*` sysctl tree.
//!
//! Upstream: sys/kern/uipc_domain.c @ 3ce1f3f79392
//!
//! Every domain and protocol is the kernel's (`kernel::net::domain::Domain`,
//! `kernel::net::proto::Protocol`) since N8.7, when pfsync's row, the last of `bsd`'s
//! `inetsw[]`, went with `struct domain`, `struct protosw` and `struct pr_usrreqs`:
//! [`NET_DOMAINS`], [`INET_PROTOS`] and `INET6_PROTOS` name them for `BsdProcGlue`, and
//! [`domaininit`] hands them over.
//!
//! ## Deviations
//! - `domains[]` is a slice without the C's NULL terminator. It holds `inetdomain` and
//!   `inet6domain` (the kernel's `InetDomain` and `Inet6Domain`, their tables `inetsw[]` and
//!   `inet6sw[]` assembled here of the kernel's entries), `unixdomain` and `routedomain` (the kernel's), with `pfkeydomain`
//!   (the kernel's, `IPSEC`) first and `inet6domain` (`INET6`: the `inet6` feature) before
//!   `inetdomain`. `MPLS` and `NAF_FRAME` are not configured; their entries are comments, and so
//!   are the `PIPEX` branches of `net_sysctl`. `NPFLOW` is configured: `PF_PFLOW` goes to
//!   `pflow_sysctl`; so is `NBPFILTER`: `PF_BPF` goes to `bpf_sysctl`.
//! - `pffinddomain`, `pffindtype`, `pffindproto` and `pfctlinput` are the kernel's
//!   (`kernel::net::domain`, over its `domains[]`; `bsd`'s finders over its own tables went
//!   with their last caller, `bsd`'s `ip6_init`, at N6.5d).
//! - `net_sysctl` follows `kern_sysctl.rs`'s calling convention (`docs/C_TO_RUST.md`);
//!   `sysctl_vslock` wraps the protocol handlers that are not `PR_MPSYSCTL`, as in C.

use kernel::net::domain::Domain as KDomain;
use kernel::net::if_pflow::pflow_sysctl;
use kernel::net::ifq::net_ifiq_sysctl;
use kernel::net::pfkeyv2::PfkeyDomain;
use kernel::net::proto::{PR_MPSYSCTL, Protocol};
use kernel::netinet::in_proto::{
    DivertProtocol, EncapProtocol, IcmpProtocol, IgmpProtocol, InetDomain, IpProtocol,
    PfsyncProtocol, RipProtocol, TcpProtocol, UdpProtocol,
};
#[cfg(feature = "inet6")]
use kernel::netinet6::in6_proto::{
    Dest6Protocol, Divert6Protocol, Encap6Protocol, Frag6Protocol, Icmp6Protocol, Inet6Domain,
    Ip6Protocol, Rip6Protocol, Route6Protocol, Tcp6Protocol, Udp6Protocol,
};

use crate::kern::kern_sysctl::sysctl_vslock;
use crate::kern::proc_glue::BsdProcGlue as G;
use crate::net::bpf::bpf_sysctl;
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::socket::{NET_LINK_IFRXQ, PF_BPF, PF_LINK, PF_PFLOW, PF_UNIX, PF_UNSPEC};

/// `domains[]` as the kernel's socket layer sees it, in the C's order: the kernel's key
/// management, IPv6, internet, UNIX and route domains.
pub static NET_DOMAINS: &[&dyn KDomain<G>] = &[
    // MPLS: &mplsdomain, not configured.
    &PfkeyDomain::<G>::NEW,
    #[cfg(feature = "inet6")]
    &Inet6Domain::<G>::NEW,
    &InetDomain::<G>::NEW,
    &kernel::net::unix::Unix::<G>::NEW,
    &kernel::net::rtsock::RouteDomain::<G>::NEW,
    // NAF_FRAME: &framedomain, not configured.
];

/// `inetsw[]` as the kernel's protocols, in the C's order: the kernel's IP, UDP, TCP, raw IP,
/// ICMP, IP-in-IP, IGMP, IPsec, pfsync, divert and raw wildcard entries
/// (`kernel::netinet::in_proto`).
#[cfg(not(feature = "inet6"))]
pub(crate) static INET_PROTOS: [&dyn Protocol<G>; 13] = [
    &IpProtocol::<G>::NEW,
    &UdpProtocol::<G>::NEW,
    &TcpProtocol::<G>::NEW,
    &RipProtocol::<G>::RAW,
    &IcmpProtocol::<G>::NEW,
    &EncapProtocol::<G>::IPV4,
    &IgmpProtocol::<G>::NEW,
    &EncapProtocol::<G>::AH,
    &EncapProtocol::<G>::ESP,
    &EncapProtocol::<G>::IPCOMP,
    &PfsyncProtocol::<G>::NEW,
    &DivertProtocol::<G>::NEW,
    &RipProtocol::<G>::WILD,
];
/// `inetsw[]` as the kernel's protocols, in the C's order: the kernel's IP, UDP, TCP, raw IP,
/// ICMP, IP-in-IP, IGMP, IPsec, pfsync, divert and raw wildcard entries
/// (`kernel::netinet::in_proto`).
#[cfg(feature = "inet6")]
pub(crate) static INET_PROTOS: [&dyn Protocol<G>; 14] = [
    &IpProtocol::<G>::NEW,
    &UdpProtocol::<G>::NEW,
    &TcpProtocol::<G>::NEW,
    &RipProtocol::<G>::RAW,
    &IcmpProtocol::<G>::NEW,
    &EncapProtocol::<G>::IPV4,
    &EncapProtocol::<G>::IPV6,
    &IgmpProtocol::<G>::NEW,
    &EncapProtocol::<G>::AH,
    &EncapProtocol::<G>::ESP,
    &EncapProtocol::<G>::IPCOMP,
    &PfsyncProtocol::<G>::NEW,
    &DivertProtocol::<G>::NEW,
    &RipProtocol::<G>::WILD,
];

/// `inet6sw[]` as the kernel's protocols, in the C's order: the kernel's IPv6, UDP, TCP, raw
/// IPv6, ICMPv6, destination options, routing header, fragment header, IPsec, IP-in-IP, divert
/// and raw wildcard entries (`kernel::netinet6::in6_proto`).
#[cfg(feature = "inet6")]
pub(crate) static INET6_PROTOS: [&dyn Protocol<G>; 15] = [
    &Ip6Protocol::<G>::NEW,
    &Udp6Protocol::<G>::NEW,
    &Tcp6Protocol::<G>::NEW,
    &Rip6Protocol::<G>::RAW,
    &Icmp6Protocol::<G>::NEW,
    &Dest6Protocol::<G>::NEW,
    &Route6Protocol::<G>::NEW,
    &Frag6Protocol::<G>::NEW,
    &Encap6Protocol::<G>::AH,
    &Encap6Protocol::<G>::ESP,
    &Encap6Protocol::<G>::IPCOMP,
    &Encap6Protocol::<G>::IPV4,
    &Encap6Protocol::<G>::IPV6,
    &Divert6Protocol::<G>::NEW,
    &Rip6Protocol::<G>::WILD,
];

/// `domaininit`: the kernel's domains and their protocols initialised, the protocol timeouts started (`kernel::net::domain`).
pub fn domaininit() {
    // in_init's half that is bsd's: the key of bsd's pcb counts (the kernel's InetDomain
    // runs the kernel's in_init).
    let _ = crate::netinet::in_pcb::legacy_key();
    kernel::netinet::in_proto::inetsw_set::<G>(&INET_PROTOS);
    #[cfg(feature = "inet6")]
    kernel::netinet6::in6_proto::inet6sw_set::<G>(&INET6_PROTOS);
    kernel::net::domain::domaininit::<G>(NET_DOMAINS);
}

/// The kernel's domain table and `bsd`'s legs of the socket layer registered without the
/// protocols' initialisations, which `bsd`'s protocol tests run themselves over each test's
/// fresh memory (`domaininit` once per process would leave them in the first test's).
#[cfg(test)]
pub(crate) fn net_tables_for_tests() {
    kernel::netinet::in_proto::inetsw_set::<G>(&INET_PROTOS);
    #[cfg(feature = "inet6")]
    kernel::netinet6::in6_proto::inet6sw_set::<G>(&INET6_PROTOS);
    kernel::net::domain::domains_set::<G>(NET_DOMAINS);
}

/// `net_link_sysctl`: `net.link`.
fn net_link_sysctl(name: &[i32]) -> Result<(), Errno> {
    // All sysctl names at this level are nonterminal.
    if name.len() < 2 {
        return Err(Errno::EISDIR); // overloaded
    }
    let node = name[0];

    match node {
        NET_LINK_IFRXQ => net_ifiq_sysctl(&name[1..]),
        _ => Err(Errno::ENOPROTOOPT),
    }
}

/// `net_sysctl`: the `net.*` tree, dispatched to the protocol family and the protocol.
pub fn net_sysctl(
    name: &[i32],
    oldp: usize,
    oldlenp: &mut usize,
    newp: usize,
    newlen: usize,
    _p: &Proc,
) -> Result<(), Errno> {
    // All sysctl names at this level are nonterminal. Usually: next two components are
    // protocol family and protocol number, then at least one addition component.
    if name.len() < 2 {
        return Err(Errno::EISDIR); // overloaded
    }
    let family = name[0];

    if family == i32::from(PF_UNSPEC) {
        return Ok(());
    }
    if family == i32::from(PF_LINK) {
        return net_link_sysctl(&name[1..]);
    }
    if family == i32::from(PF_UNIX) {
        let mut req = kernel::base::sysctl::SysctlReq {
            oldp,
            oldlenp,
            newp,
            newlen,
        };
        return kernel::net::unix::uipc_sysctl::<G>(&name[1..], &mut req);
    }
    if family == i32::from(PF_BPF) {
        return bpf_sysctl(&name[1..], oldp, oldlenp, newp, newlen);
    }
    if family == i32::from(PF_PFLOW) {
        let mut req = kernel::base::sysctl::SysctlReq {
            oldp,
            oldlenp,
            newp,
            newlen,
        };
        return pflow_sysctl(&name[1..], &mut req);
    }
    // PIPEX (PF_PIPEX), MPLS (PF_MPLS): not configured.
    // The kernel's domains[].
    let Some(dp) = kernel::net::domain::pffinddomain::<G>(family) else {
        return Err(Errno::ENOPROTOOPT);
    };

    if name.len() < 3 {
        return Err(Errno::EISDIR); // overloaded
    }
    let protocol = name[1];
    for pr in dp.protocols() {
        if i32::from(pr.protocol()) == protocol && pr.has_sysctl() {
            let savelen = *oldlenp;
            // sysctl_vsunlock(oldp, savelen) is the guard's drop.
            let vs = if pr.flags() & PR_MPSYSCTL == 0 {
                Some(sysctl_vslock(oldp, savelen)?)
            } else {
                None
            };
            let mut req = kernel::base::sysctl::SysctlReq {
                oldp,
                oldlenp,
                newp,
                newlen,
            };
            let error = pr.sysctl(&name[2..], &mut req);
            drop(vs);

            return error;
        }
    }
    Err(Errno::ENOPROTOOPT)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::netinet::in_::{IPPROTO_ICMP, IPPROTO_RAW, IPPROTO_UDP};
    #[cfg(feature = "inet6")]
    use crate::sys::socket::AF_INET6;
    use crate::sys::socket::{AF_INET, AF_ROUTE, AF_UNIX, SOCK_DGRAM, SOCK_RAW};
    use core::ptr;

    #[test]
    fn the_inet_protocols_are_found_by_number_and_type() {
        use kernel::net::domain::{pffinddomain, pffindproto, pffindtype};
        net_tables_for_tests();
        let f = i32::from(AF_INET);
        assert!(pffinddomain::<G>(f).is_some_and(|d| d.name() == "inet"));
        // The UNIX and route domains are the kernel's (N6.2a, N6.3b2), and so is the internet
        // one (N6.4c2): all are in the kernel's domains[].
        assert!(pffinddomain::<G>(i32::from(AF_ROUTE)).is_some());
        assert!(pffinddomain::<G>(i32::from(AF_UNIX)).is_some());
        assert!(pffinddomain::<G>(i32::from(PF_UNSPEC)).is_none());

        let icmp = pffindproto::<G>(f, IPPROTO_ICMP, SOCK_RAW).expect("icmp");
        assert_eq!(i32::from(icmp.protocol()), IPPROTO_ICMP);
        let udp = pffindproto::<G>(f, IPPROTO_UDP, SOCK_DGRAM).expect("UDP");
        assert!(udp.usrreqs().is_some() && udp.has_ctloutput());
        assert!(udp.has_sysctl());
        // An unknown raw protocol gets the raw wildcard; IPPROTO_RAW has its own entry.
        let wild = pffindproto::<G>(f, 200, SOCK_RAW).expect("the raw wildcard");
        assert_eq!((wild.ty(), wild.protocol()), (SOCK_RAW as i16, 0));
        let raw = pffindproto::<G>(f, IPPROTO_RAW, SOCK_RAW).expect("raw IP");
        assert_eq!(i32::from(raw.protocol()), IPPROTO_RAW);
        for pr in [wild, raw, icmp] {
            assert!(pr.usrreqs().is_some() && pr.has_ctloutput());
        }
        let div =
            pffindproto::<G>(f, crate::netinet::in_::IPPROTO_DIVERT, SOCK_RAW).expect("divert");
        assert!(div.has_sysctl());
        // IPsec's and IP-in-IP's sockets are raw IP's; IP-in-IP's have no sysctls of their own
        // but IPv4's.
        for (n, sysctl) in [
            (crate::netinet::in_::IPPROTO_IPV4, true),
            (crate::netinet::in_::IPPROTO_IPV6, false),
            (crate::netinet::in_::IPPROTO_AH, true),
            (crate::netinet::in_::IPPROTO_ESP, true),
            (crate::netinet::in_::IPPROTO_IPCOMP, true),
        ] {
            let pr = pffindproto::<G>(f, n, SOCK_RAW).expect("an entry");
            assert_eq!(i32::from(pr.protocol()), n);
            assert!(pr.usrreqs().is_some() && pr.has_ctloutput());
            assert_eq!(pr.has_sysctl(), sysctl, "{n}");
        }
        // pfsync's, a raw socket with a sysctl: without its entry the number would
        // go to the raw wildcard, whose own is 0, and no peer's states would come in.
        let sync = pffindproto::<G>(f, crate::netinet::in_::IPPROTO_PFSYNC, SOCK_RAW);
        let sync = sync.expect("pfsync");
        assert_eq!(
            i32::from(sync.protocol()),
            crate::netinet::in_::IPPROTO_PFSYNC
        );
        assert!(sync.usrreqs().is_some() && sync.has_ctloutput());
        assert!(sync.has_sysctl() && sync.flags() & PR_MPSYSCTL != 0);
        // in_proto.c's order, with the options of GENERIC.
        let rows: std::vec::Vec<i32> = pffinddomain::<G>(f)
            .expect("the domain")
            .protocols()
            .iter()
            .map(|p| i32::from(p.protocol()))
            .collect();
        assert_eq!(
            rows,
            [
                0,
                IPPROTO_UDP,
                crate::netinet::in_::IPPROTO_TCP,
                IPPROTO_RAW,
                IPPROTO_ICMP,
                crate::netinet::in_::IPPROTO_IPV4,
                #[cfg(feature = "inet6")]
                crate::netinet::in_::IPPROTO_IPV6,
                crate::netinet::in_::IPPROTO_IGMP,
                crate::netinet::in_::IPPROTO_AH,
                crate::netinet::in_::IPPROTO_ESP,
                crate::netinet::in_::IPPROTO_IPCOMP,
                crate::netinet::in_::IPPROTO_PFSYNC,
                crate::netinet::in_::IPPROTO_DIVERT,
                0,
            ]
        );
        let dgram = pffindtype::<G>(f, SOCK_DGRAM).expect("a datagram protocol");
        assert!(ptr::addr_eq(dgram, udp), "UDP, the first SOCK_DGRAM entry");
        let tcp = pffindtype::<G>(f, crate::sys::socket::SOCK_STREAM).expect("TCP");
        assert_eq!(i32::from(tcp.protocol()), crate::netinet::in_::IPPROTO_TCP);
        assert!(tcp.usrreqs().is_some() && tcp.has_ctloutput());
    }

    /// The IPv6 domain the kernel's socket layer walks: the kernel's `Inet6Domain`, its table
    /// in the C's order, found by the kernel's `pffindproto`/`pffindtype`, and `ip6_init`'s
    /// `ip6_protox[]` over it.
    #[cfg(feature = "inet6")]
    #[test]
    fn the_inet6_table_is_the_kernel_s() {
        use crate::netinet::in_::{
            IPPROTO_DIVERT, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT, IPPROTO_ICMPV6, IPPROTO_IPV6,
            IPPROTO_ROUTING,
        };
        use crate::sys::socket::SOCK_STREAM;
        use kernel::net::domain::{
            pffinddomain as kfinddomain, pffindproto as kfindproto, pffindtype as kfindtype,
        };
        use kernel::net::proto::{PR_ADDR, PR_ATOMIC};
        use kernel::netinet6::in6_proto::{inet6_protocol, inet6sw_init};

        let (_g, _t, _p) = crate::netinet::in_pcb::tests::setup();
        let f = i32::from(AF_INET6);
        let dom = kfinddomain::<G>(f).expect("the IPv6 domain");
        assert_eq!(
            (dom.name(), dom.sasize(), dom.rtoffset(), dom.maxplen()),
            ("inet6", 28, 8, 128)
        );
        // Every entry sockets can be made of has its requests.
        assert_eq!(
            dom.protocols()
                .iter()
                .filter(|p| p.usrreqs().is_some())
                .count(),
            11,
            "all but IPv6's and the three extension headers'"
        );
        // (type, protocol) of each entry, in6_proto.c's order.
        let rows: std::vec::Vec<(i32, i32)> = dom
            .protocols()
            .iter()
            .map(|p| (i32::from(p.ty()), i32::from(p.protocol())))
            .collect();
        assert_eq!(
            rows,
            [
                (0, IPPROTO_IPV6),
                (SOCK_DGRAM, IPPROTO_UDP),
                (SOCK_STREAM, crate::netinet::in_::IPPROTO_TCP),
                (SOCK_RAW, IPPROTO_RAW),
                (SOCK_RAW, IPPROTO_ICMPV6),
                (SOCK_RAW, IPPROTO_DSTOPTS),
                (SOCK_RAW, IPPROTO_ROUTING),
                (SOCK_RAW, IPPROTO_FRAGMENT),
                (SOCK_RAW, crate::netinet::in_::IPPROTO_AH),
                (SOCK_RAW, crate::netinet::in_::IPPROTO_ESP),
                (SOCK_RAW, crate::netinet::in_::IPPROTO_IPCOMP),
                (SOCK_RAW, crate::netinet::in_::IPPROTO_IPV4),
                (SOCK_RAW, IPPROTO_IPV6),
                (SOCK_RAW, IPPROTO_DIVERT),
                (SOCK_RAW, 0),
            ]
        );

        let udp6 = kfindproto::<G>(f, IPPROTO_UDP, SOCK_DGRAM).expect("UDP");
        assert!(udp6.domain().family() == f && udp6.has_sysctl());
        let tcp6 = kfindtype::<G>(f, SOCK_STREAM).expect("TCP");
        assert!(tcp6.domain().family() == f);
        // Raw IPv6, divert and the raw wildcard are the kernel's (N6.6b1).
        let raw6 = kfindproto::<G>(f, IPPROTO_RAW, SOCK_RAW).expect("raw IPv6");
        let div6 = kfindproto::<G>(f, IPPROTO_DIVERT, SOCK_RAW).expect("divert6");
        let wild6 = kfindproto::<G>(f, 200, SOCK_RAW).expect("the raw wildcard");
        assert_eq!((wild6.ty(), wild6.protocol()), (SOCK_RAW as i16, 0));
        for pr in [raw6, div6, wild6] {
            assert!(pr.has_ctloutput());
        }
        assert!(raw6.has_sysctl() && !div6.has_sysctl() && !wild6.has_sysctl());
        // IPsec's and IPv4 and IPv6 in IPv6 (N8.7): raw sockets of the raw IPv6 requests.
        let encap = [
            crate::netinet::in_::IPPROTO_AH,
            crate::netinet::in_::IPPROTO_ESP,
            crate::netinet::in_::IPPROTO_IPCOMP,
            crate::netinet::in_::IPPROTO_IPV4,
            IPPROTO_IPV6,
        ];
        for n in encap {
            let pr = kfindproto::<G>(f, n, SOCK_RAW).expect("an entry");
            assert_eq!(i32::from(pr.protocol()), n);
            assert!(pr.usrreqs().is_some() && pr.has_ctloutput(), "{n}");
        }
        // ICMPv6's entry is the kernel's, the raw sockets' requests and options its own.
        let icmp6 = kfindproto::<G>(f, IPPROTO_ICMPV6, SOCK_RAW).expect("ICMPv6");
        assert_eq!(icmp6.flags(), PR_ATOMIC | PR_ADDR | PR_MPSYSCTL);
        assert!(icmp6.usrreqs().is_some() && icmp6.has_ctloutput());
        assert_eq!(icmp6.domain().family(), f);

        // ip6_init's switch over the table: each number to its entry, IPv6 in IPv6 for 41,
        // the raw protocol for the rest.
        inet6sw_init::<G>();
        assert!(inet6_protocol::<G>(IPPROTO_UDP).is_some_and(|p| ptr::addr_eq(p, udp6)));
        for n in encap {
            let pr = inet6_protocol::<G>(n).expect("an entry");
            assert_eq!((pr.ty(), i32::from(pr.protocol())), (SOCK_RAW as i16, n));
        }
        let other = inet6_protocol::<G>(99).expect("the raw entry");
        assert_eq!(
            (other.ty(), i32::from(other.protocol())),
            (SOCK_RAW as i16, IPPROTO_RAW)
        );
        for n in [
            IPPROTO_ICMPV6,
            IPPROTO_DSTOPTS,
            IPPROTO_ROUTING,
            IPPROTO_FRAGMENT,
        ] {
            let pr = inet6_protocol::<G>(n).expect("an entry");
            assert_eq!(i32::from(pr.protocol()), n);
        }

        crate::netinet::in_pcb::tests::teardown();
    }

    /// This module's window of the kernel's user-copy double (free in `bsd`'s tests at N6.5d).
    #[cfg(feature = "inet6")]
    const UNET: usize = kernel::testutil::USER_BASE + 0x2_0000;

    /// `net_sysctl(name)` as sysctl(2) asks it: `room` bytes for the old value at [`UNET`]
    /// (0: no buffer, the size alone), `new` given at `UNET + 0x100`: the answer, the length
    /// and the old value's first word (-7 when nothing was written there).
    #[cfg(feature = "inet6")]
    fn net(
        p: &Proc,
        name: &[i32],
        room: usize,
        new: Option<i32>,
    ) -> (Result<(), Errno>, usize, i32) {
        use hal::user::UserPtr;
        if let Some(v) = new {
            assert!(UserPtr::<i32>::new(UNET + 0x100).copyout(&v).is_ok());
        }
        assert!(UserPtr::<i32>::new(UNET).copyout(&-7).is_ok());
        let mut len = room;
        let r = net_sysctl(
            name,
            if room == 0 { 0 } else { UNET },
            &mut len,
            if new.is_some() { UNET + 0x100 } else { 0 },
            if new.is_some() { 4 } else { 0 },
            p,
        );
        let v = UserPtr::<i32>::new(UNET).copyin().unwrap_or(-9);
        (r, len, v)
    }

    /// `net.pflow`, `net.link.ifrxq` and `net.inet.pfsync` answer through this tree: each fails
    /// here if its leg is missing.
    #[cfg(feature = "inet6")]
    #[test]
    fn the_sysctls_of_pflow_pfsync_and_the_receive_queues_are_in_the_tree() {
        use crate::netinet::in_::IPPROTO_PFSYNC;
        use crate::sys::socket::NET_LINK_IFRXQ_PRESSURE_RETURN;
        use sysdefs::net::if_pflow::Pflowstats;
        use sysdefs::net::if_pfsync::{PFSYNCCTL_STATS, Pfsyncstats};
        use sysdefs::net::socket::NET_PFLOW_STATS;

        let (_g, _t, p) = crate::netinet::in_pcb::tests::setup();
        let pflow = |n: i32| [i32::from(PF_PFLOW), n];
        let pfsync = |n: i32| [i32::from(AF_INET), IPPROTO_PFSYNC, n];
        let link = |n: i32| [i32::from(PF_LINK), n, NET_LINK_IFRXQ_PRESSURE_RETURN];

        // Without an old buffer pfsync(4)'s says its size (`sysctl_rdstruct`) and pflow(4)'s
        // leaves the length it was given (`sysctl_struct`), here 0.
        for (name, len, size) in [
            (&pflow(NET_PFLOW_STATS)[..], size_of::<Pflowstats>(), 0),
            (
                &pfsync(PFSYNCCTL_STATS)[..],
                size_of::<Pfsyncstats>(),
                size_of::<Pfsyncstats>(),
            ),
        ] {
            let (r, n, _) = net(p, name, 0, None);
            assert_eq!((r, n), (Ok(()), size), "{name:?}: no old buffer");
            let (r, n, v) = net(p, name, len, None);
            assert_eq!((r, n), (Ok(()), len), "{name:?}: the counters");
            assert_ne!(v, -7, "{name:?}: written");
            assert_eq!(net(p, name, len, Some(1)).0, Err(Errno::EPERM));
        }
        assert_eq!(net(p, &pflow(99), 4, None).0, Err(Errno::EOPNOTSUPP));
        assert_eq!(net(p, &pfsync(99), 4, None).0, Err(Errno::ENOPROTOOPT));
        // The pressure's sysctls are there and turned off, as in the C; no other name is.
        assert_eq!(
            net(p, &link(NET_LINK_IFRXQ), 4, None).0,
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(net(p, &link(99), 4, None).0, Err(Errno::ENOPROTOOPT));

        crate::netinet::in_pcb::tests::teardown();
    }

    /// `net.inet6.*` through the IPv6 domain's table, as the C's `net_sysctl` walks
    /// `inet6sw[]`: the levels that are not terminal, the protocols without a handler, the IPv6
    /// entry's (the first of number 41: IPv6-in-IPv6's has none) and ICMPv6's names, bounds and
    /// statistics, the kernel's UDP (N6.6b0) and raw IPv6 (N6.6b1).
    #[cfg(feature = "inet6")]
    #[test]
    fn the_net_inet6_tree_answers_through_the_inet6_table() {
        use crate::netinet::in_::{IPPROTO_DIVERT, IPPROTO_ICMPV6, IPPROTO_IPV6};
        use crate::netinet::udp_var::{UDPCTL_STATS, Udpstat};
        use core::sync::atomic::Ordering::Relaxed;
        use kernel::netinet6::ip6_var::{
            ICMP6_REDIRTIMEOUT, ICMP6ERRPPSLIM, IP6_DEFHLIM, IP6_HDRNESTLIMIT,
        };
        use sysdefs::netinet::icmp6::{
            ICMPV6CTL_ERRPPSLIMIT, ICMPV6CTL_ND6_QUEUED, ICMPV6CTL_REDIRTIMEOUT, ICMPV6CTL_STATS,
            Icmp6stat,
        };
        use sysdefs::netinet6::in6::{
            IPV6CTL_DEFHLIM, IPV6CTL_HDRNESTLIMIT, IPV6CTL_MRTPROTO, IPV6CTL_STATS,
        };
        use sysdefs::netinet6::ip6_var::Ip6stat;
        use sysdefs::netinet6::raw_ip6::{RIPV6CTL_STATS, Rip6stat};

        let (_g, _t, p) = crate::netinet::in_pcb::tests::setup();
        let f = i32::from(AF_INET6);
        let ip6 = |n: i32| [f, IPPROTO_IPV6, n];
        let icmp6 = |n: i32| [f, IPPROTO_ICMPV6, n];

        // Not terminal below three names; a number without an entry, and divert6's entry
        // (no pr_sysctl in inet6sw[]): ENOPROTOOPT.
        assert_eq!(net(p, &[f], 4, None).0, Err(Errno::EISDIR));
        assert_eq!(net(p, &[f, IPPROTO_IPV6], 4, None).0, Err(Errno::EISDIR));
        assert_eq!(net(p, &[f, 99, 1], 4, None).0, Err(Errno::ENOPROTOOPT));
        assert_eq!(
            net(p, &[f, IPPROTO_DIVERT, 1], 4, None).0,
            Err(Errno::ENOPROTOOPT)
        );

        // net.inet6.ip6: a bounded name read, written (the old value answered), refused past
        // its bound; a terminal name with more below it, the multicast routing names.
        let hlim = IP6_DEFHLIM.load(Relaxed);
        assert_eq!(net(p, &ip6(IPV6CTL_DEFHLIM), 4, None), (Ok(()), 4, hlim));
        assert_eq!(
            net(p, &ip6(IPV6CTL_DEFHLIM), 4, Some(255)),
            (Ok(()), 4, hlim)
        );
        assert_eq!(IP6_DEFHLIM.load(Relaxed), 255);
        assert_eq!(
            net(p, &ip6(IPV6CTL_DEFHLIM), 4, Some(256)).0,
            Err(Errno::EINVAL)
        );
        assert_eq!(IP6_DEFHLIM.load(Relaxed), 255);
        IP6_DEFHLIM.store(hlim, Relaxed);
        let nest = IP6_HDRNESTLIMIT.load(Relaxed);
        assert_eq!(
            net(p, &ip6(IPV6CTL_HDRNESTLIMIT), 4, None),
            (Ok(()), 4, nest)
        );
        assert_eq!(
            net(p, &[f, IPPROTO_IPV6, IPV6CTL_DEFHLIM, 1], 4, None).0,
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            net(p, &ip6(IPV6CTL_MRTPROTO), 4, None).0,
            Err(Errno::EOPNOTSUPP)
        );
        let (r, len, _) = net(p, &ip6(IPV6CTL_STATS), 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Ip6stat>()));

        // net.inet6.icmp6: the bounded table, the redirect timeout, the queued count, the
        // statistics.
        let lim = ICMP6ERRPPSLIM.load(Relaxed);
        assert_eq!(
            net(p, &icmp6(ICMPV6CTL_ERRPPSLIMIT), 4, Some(-1)),
            (Ok(()), 4, lim)
        );
        assert_eq!(ICMP6ERRPPSLIM.load(Relaxed), -1);
        assert_eq!(
            net(p, &icmp6(ICMPV6CTL_ERRPPSLIMIT), 4, Some(-2)).0,
            Err(Errno::EINVAL)
        );
        ICMP6ERRPPSLIM.store(lim, Relaxed);
        assert_eq!(
            net(p, &icmp6(ICMPV6CTL_REDIRTIMEOUT), 4, None),
            (Ok(()), 4, ICMP6_REDIRTIMEOUT.load(Relaxed))
        );
        assert_eq!(net(p, &icmp6(ICMPV6CTL_ND6_QUEUED), 4, None).0, Ok(()));
        let (r, len, _) = net(p, &icmp6(ICMPV6CTL_STATS), 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Icmp6stat>()));
        assert_eq!(
            net(p, &[f, IPPROTO_ICMPV6, ICMPV6CTL_STATS, 1], 4, None).0,
            Err(Errno::ENOTDIR)
        );

        // The kernel's UDP's and raw IPv6's statistics.
        let (r, len, _) = net(p, &[f, IPPROTO_UDP, UDPCTL_STATS], 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Udpstat>()));
        let (r, len, _) = net(p, &[f, IPPROTO_RAW, RIPV6CTL_STATS], 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Rip6stat>()));

        crate::netinet::in_pcb::tests::teardown();
    }
}
/* </TESTS> */

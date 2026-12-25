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
 *	@(#)domain.h	8.1 (Berkeley) 6/2/93
 */
/* </LICENSES> */

/* <CODE> */
//! The communication domains: `struct domain` (`<sys/domain.h>`) as a trait, the table of
//! the configured ones, `domaininit`, the protocol lookups and the protocol timeouts
//! (`kern/uipc_domain.c`).
//!
//! Upstream: sys/kern/uipc_domain.c @ 3ce1f3f79392
//! Upstream: sys/sys/domain.h @ 3ce1f3f79392
//! LZ: sys/kern/uipc_domain.rs@3c62ede68802
//! LZ: sys/sys/domain.rs@3c62ede68802
//!
//! A domain is an address family (`AF_INET`, `AF_ROUTE`, ...) with its table of protocols
//! and the routing table's view of its addresses (`dom_rtoffset`, `dom_maxplen`).
//! `domaininit` runs every domain's `dom_init` and every protocol's `pr_init`, sizes the link
//! and protocol headers the mbuf code reserves (`max_linkhdr`, `max_hdr`) and starts the
//! protocols' fast (200 ms) and slow (500 ms) timeouts.
//!
//! ## Deviations
//! - `MPLS` and `NAF_FRAME` are not configured: their domains are not in [`DOMAINS`], nor their
//!   arms, and `PIPEX`'s, in [`net_sysctl`]. `NPFLOW` and `NBPFILTER` are.
//!
//! ## Redesign
//! - LZ's `struct domain` was a struct of `Option<fn>` and a `&'static [Protosw]`; here
//!   [`Domain`] is a trait whose NULL `dom_externalize`/`dom_dispose` are default methods
//!   answering as the C's callers do when the entry is NULL, and whose protocols are
//!   `&'static dyn Protocol` (decision 46, docs/ZERO_UNSAFE.md 0.11).
//! - `domains[]`, the socket pools and the protocol timeouts live in [`NetTables`], one per
//!   glue (`FileGlue::net()`, D-N6.2-7): the socket is generic over the glue, so its pools
//!   cannot be `static`s. The timeouts are made in the tables' `const fn` with the glue's
//!   function and armed through `pin_static` of the glue's `'static` tables, so no
//!   argument word is followed.
//! - N9.1: the kernel's own `domains[]` is the constant [`DOMAINS`], as `inetsw[]` and
//!   `inet6sw[]` are ([`INETSW`], [`INET6SW`]); [`kern_domaininit`] records the three
//!   (`bsd` assembled them). [`domaininit`] keeps the table as a parameter for the tests' own
//!   domains. `net_sysctl` is an arm of `kernel::base::sysctl`'s `switch`, as the C's, and
//!   takes the thread it wires `oldp` for.

use core::ptr;
use core::sync::atomic::Ordering;

use hal::cpu::intr::IPL_SOFTNET;
use hal::ds::pin::pin_static;
use hal::mem::pool::{BoxPool, TypedPool};
use hal::sync::netlock::NetHeld;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::net::socket::{
    NET_LINK_IFRXQ, PF_BPF, PF_LINK, PF_PFLOW, PF_UNIX, PF_UNSPEC, SOCK_RAW,
};

use crate::base::sysctl::{SysctlReq, sysctl_vslock};
use crate::kern::Kern;
use crate::net::mbuf::{MAX_HDR, MAX_LINKHDR, MAX_PROTOHDR, Mbuf, MbufBox};
use crate::net::pfkeyv2::PfkeyDomain;
use crate::net::proto::{PR_MPSYSCTL, Protocol, SockaddrView};
use crate::net::rtsock::RouteDomain;
use crate::net::socket::{Socket, Sosplice};
use crate::net::unix::Unix;
use crate::netinet::in_proto::{INETSW, InetDomain, inetsw_set};
use crate::netinet6::in6_proto::{INET6SW, Inet6Domain, inet6sw_set};
use crate::proc::{ProcGlue, Thread};
use crate::time::timeout::{KCLOCK_NONE, TIMEOUT_MPSAFE, TIMEOUT_PROC, Timeout};

/// `struct domain`.
pub trait Domain<G: ProcGlue>: Sync + 'static {
    /// `dom_family`: `AF_xxx`.
    fn family(&self) -> i32;
    /// `dom_name`.
    fn name(&self) -> &'static str;
    /// `dom_init`: initialize domain data structures.
    fn init(&self) {}
    /// `dom_externalize` and `dom_dispose`, the domain's access rights in control messages:
    /// both or neither, `None` for a domain without them (the C's NULL entries: `soreceive`
    /// then hands the message over as it is, lets no mutex go around them, and disposes of
    /// nothing).
    fn rights(&self) -> Option<&'static dyn DomRights> {
        None
    }
    /// `dom_protosw` .. `dom_protoswNPROTOSW`: the protocols.
    fn protocols(&self) -> &'static [&'static dyn Protocol<G>];
    /// `SO_PEERCRED`'s answer for a socket of this domain, the socket locked
    /// (`sotounpcb(so)->unp_connid` when `UNP_FEIDS` is set); `None` (`ENOTCONN`) for a
    /// domain without peer credentials.
    fn peercred(
        &self,
        _so: &Socket<G>,
        _w: &crate::net::socket::SoLocked<'_>,
    ) -> Option<sysdefs::net::socket::Sockpeercred> {
        None
    }
    /// `dom_sasize`: size of sockaddr structure.
    fn sasize(&self) -> u32 {
        0
    }
    /// `dom_rtoffset`: offset of the key, in bytes (0: no routing table).
    fn rtoffset(&self) -> u32 {
        0
    }
    /// `dom_maxplen`: maximum prefix length, in bits.
    fn maxplen(&self) -> u32 {
        0
    }
}

/// The network's tables of one glue: the configured domains, the socket pools and the
/// protocol timeouts (`uipc_domain.c`'s and `uipc_socket.c`'s globals).
pub struct NetTables<G: ProcGlue> {
    /// `domains[]`, set once by [`domaininit`].
    domains: OnceStatic<&'static [&'static dyn Domain<G>]>,
    /// `socket_pool`.
    pub(crate) sockpl: TypedPool<Socket<G>>,
    /// `sosplice_pool`.
    pub(crate) sosppl: BoxPool<Sosplice<G>>,
    /// `pffast_timeout`: the 200 ms protocol timeout.
    pffast: Timeout,
    /// `pfslow_timeout`: the 500 ms protocol timeout.
    pfslow: Timeout,
    /// The registered `so_upcall` function (nfs's server's `nfsrv_rcv_upcall`, registered by
    /// `nfs_init` since N6.7b4).
    pub(crate) upcall: OnceStatic<crate::net::socket::UpcallFn<G>>,
    /// The UNIX domain's globals (`uipc_usrreq.c`'s: the control blocks' pool, `unp_head`,
    /// the files in flight, the collector).
    pub(crate) unix: crate::net::unix::UnixTables<G>,
    /// The route domain's globals (`rtsock.c`'s: `rtpcb_pool`, `rtptable`).
    pub(crate) rtsock: crate::net::rtsock::RtsockTables<G>,
    /// The key management domain's globals (`pfkeyv2.c`'s `pkpcb_pool`, `pkptable`; N8.6d).
    pub(crate) pfkey: crate::net::pfkeyv2::PfkeyTables<G>,
    /// The Internet protocols' control blocks (`in_pcb.c`'s `inpcb_pool`).
    pub(crate) inpcb: crate::netinet::in_pcb::InpcbTables<G>,
    /// The internet protocol switch (`in_proto.c`'s `inetsw[]` and `ip_protox[]`).
    pub(crate) inet: crate::netinet::in_proto::InetTables<G>,
    /// TCP's globals (the control blocks' and the SYN cache's pools, the SYN cache, the pcb
    /// tables; N6.6a2).
    pub(crate) tcp: crate::netinet::tcp_var::TcpTables<G>,
    /// `udp_usrreq.c`'s `udbtable` (N6.6b0).
    pub(crate) udbtable: crate::netinet::in_pcb::Inpcbtable<G>,
    /// `udp_usrreq.c`'s `udb6table` (N6.6b0).
    pub(crate) udb6table: crate::netinet::in_pcb::Inpcbtable<G>,
    /// The IPv6 protocol switch (`in6_proto.c`'s `inet6sw[]` and `ip6_protox[]`, N6.5d).
    pub(crate) inet6: crate::netinet6::in6_proto::Inet6Tables<G>,
    /// Raw IP's control blocks (`raw_ip.c`'s `rawcbtable`, N6.6b1).
    pub(crate) rawcbtable: crate::netinet::in_pcb::Inpcbtable<G>,
    /// Raw IPv6's control blocks (`raw_ip6.c`'s `rawin6pcbtable`, N6.6b1).
    pub(crate) rawin6pcbtable: crate::netinet::in_pcb::Inpcbtable<G>,
    /// divert(4)'s control blocks (`ip_divert.c`'s `divbtable`, N6.6b1).
    pub(crate) divbtable: crate::netinet::in_pcb::Inpcbtable<G>,
    /// IPv6 divert's control blocks (`ip6_divert.c`'s `divb6table`, N6.6b1).
    pub(crate) divb6table: crate::netinet::in_pcb::Inpcbtable<G>,
    /// `if_input_task_locked`: `if_netisr`, the protocols' software interrupt (N6.3a: here,
    /// since its yield is the glue's scheduler's).
    pub(crate) if_input_task_locked: crate::base::task::Task,
}

impl<G: ProcGlue> NetTables<G> {
    /// The empty tables, before [`domaininit`].
    pub const fn new() -> Self {
        Self {
            domains: OnceStatic::new(),
            sockpl: TypedPool::new(),
            sosppl: BoxPool::new(),
            pffast: Timeout::new_flags(
                pffasttimo::<G>,
                ptr::null_mut(),
                KCLOCK_NONE,
                TIMEOUT_PROC | TIMEOUT_MPSAFE,
            ),
            pfslow: Timeout::new_flags(
                pfslowtimo::<G>,
                ptr::null_mut(),
                KCLOCK_NONE,
                TIMEOUT_PROC | TIMEOUT_MPSAFE,
            ),
            upcall: OnceStatic::new(),
            unix: crate::net::unix::UnixTables::new(),
            rtsock: crate::net::rtsock::RtsockTables::new(),
            pfkey: crate::net::pfkeyv2::PfkeyTables::new(),
            inpcb: crate::netinet::in_pcb::InpcbTables::new(),
            inet: crate::netinet::in_proto::InetTables::new(),
            tcp: crate::netinet::tcp_var::TcpTables::new(),
            udbtable: crate::netinet::in_pcb::Inpcbtable::new(),
            udb6table: crate::netinet::in_pcb::Inpcbtable::new(),
            inet6: crate::netinet6::in6_proto::Inet6Tables::new(),
            rawcbtable: crate::netinet::in_pcb::Inpcbtable::new(),
            rawin6pcbtable: crate::netinet::in_pcb::Inpcbtable::new(),
            divbtable: crate::netinet::in_pcb::Inpcbtable::new(),
            divb6table: crate::netinet::in_pcb::Inpcbtable::new(),
            if_input_task_locked: crate::base::task::Task::new(
                crate::net::netisr::if_netisr::<G>,
                ptr::null_mut(),
            ),
        }
    }

    /// `domains[]`: the configured domains (none before [`domaininit`]).
    pub fn domains(&self) -> &'static [&'static dyn Domain<G>] {
        self.domains.get().copied().unwrap_or(&[])
    }
}

impl<G: ProcGlue> Default for NetTables<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// The glue's network tables.
#[inline]
pub(crate) fn net<G: ProcGlue>() -> &'static NetTables<G> {
    <G::FileGlue as crate::file::FileGlue>::net()
}

/// `soinit`: the socket and splice pools (`sockpl`, `sosppl`, `IPL_SOFTNET`). A second call
/// (a test glue's) leaves them as they are.
pub fn soinit<G: ProcGlue>() {
    let t = net::<G>();
    let _ = t.sockpl.init_recorded(IPL_SOFTNET, 0, "sockpl");
    let _ = t.sosppl.init(IPL_SOFTNET, 0, "sosppl");
}

/// `domains[]`: the kernel's domains, in the C's order.
pub static DOMAINS: [&dyn Domain<Kern>; 5] = [
    // MPLS: &mplsdomain, not configured.
    &PfkeyDomain::<Kern>::NEW,
    &Inet6Domain::<Kern>::NEW,
    &InetDomain::<Kern>::NEW,
    &Unix::<Kern>::NEW,
    &RouteDomain::<Kern>::NEW,
    // NAF_FRAME: &framedomain, not configured.
];

/// `domaininit` of the kernel that boots: [`DOMAINS`] with its protocol switches.
pub fn kern_domaininit() {
    inetsw_set::<Kern>(&INETSW);
    inet6sw_set::<Kern>(&INET6SW);
    domaininit::<Kern>(&DOMAINS);
}

/// Host tests: the kernel's tables recorded without the protocols' initialisations, which the
/// tests run themselves over each test's fresh memory.
#[cfg(any(test, feature = "doubles"))]
pub fn kern_domains_set() {
    inetsw_set::<Kern>(&INETSW);
    inet6sw_set::<Kern>(&INET6SW);
    domains_set::<Kern>(&DOMAINS);
}

/// `domaininit`: records the configured domains and initialises them and their protocols.
pub fn domaininit<G: ProcGlue>(domains: &'static [&'static dyn Domain<G>]) {
    let t = net::<G>();
    if t.domains.set(domains).is_err() {
        return;
    }
    for dp in domains {
        dp.init();
        for pr in dp.protocols() {
            pr.init();
        }
    }

    // max_linkhdr of 64 was chosen to encompass tunnelling traffic in IP payloads, eg, by
    // etherip(4) or gif(4), without needing to prepend an mbuf to fit those headers.
    if MAX_LINKHDR.load(Ordering::Relaxed) < 64 {
        MAX_LINKHDR.store(64, Ordering::Relaxed);
    }

    MAX_HDR.store(
        MAX_LINKHDR.load(Ordering::Relaxed) + MAX_PROTOHDR.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
    // The kernel's own host tests share one process-wide timeout wheel, which other tests
    // tick (event.rs's timers) and whose counters others compare (timeout.rs): the protocol
    // timeouts, which re-add themselves, are not armed there (testing.md's isolation rule;
    // no test of the kernel's domains has work for them).
    #[cfg(not(test))]
    {
        pin_static(&t.pffast).add(1);
        pin_static(&t.pfslow).add(1);
    }
}

/// The domain table set without `domaininit`'s initialisations, the first call for the
/// process (`bsd`'s protocol tests, whose setups run each protocol's init over each test's
/// fresh memory themselves).
pub fn domains_set<G: ProcGlue>(domains: &'static [&'static dyn Domain<G>]) {
    let _ = net::<G>().domains.set(domains);
}

/// `pffinddomain(family)`: the domain of address family `family`.
pub fn pffinddomain<G: ProcGlue>(family: i32) -> Option<&'static dyn Domain<G>> {
    net::<G>()
        .domains()
        .iter()
        .copied()
        .find(|dp| dp.family() == family)
}

/// `pffindtype(family, type)`: the first protocol of `family` with socket type `type_`.
pub fn pffindtype<G: ProcGlue>(family: i32, type_: i32) -> Option<&'static dyn Protocol<G>> {
    let dp = pffinddomain::<G>(family)?;

    dp.protocols()
        .iter()
        .copied()
        .find(|pr| pr.ty() != 0 && i32::from(pr.ty()) == type_)
}

/// `pffindproto(family, protocol, type)`: the protocol `protocol` of `family` with socket
/// type `type_`; for raw sockets, the domain's raw wildcard when no protocol matches.
pub fn pffindproto<G: ProcGlue>(
    family: i32,
    protocol: i32,
    type_: i32,
) -> Option<&'static dyn Protocol<G>> {
    let mut maybe = None;

    if family == i32::from(PF_UNSPEC) {
        return None;
    }

    let dp = pffinddomain::<G>(family)?;

    for &pr in dp.protocols() {
        if i32::from(pr.protocol()) == protocol && i32::from(pr.ty()) == type_ {
            return Some(pr);
        }

        if type_ == SOCK_RAW
            && i32::from(pr.ty()) == SOCK_RAW
            && pr.protocol() == 0
            && maybe.is_none()
        {
            maybe = Some(pr);
        }
    }
    maybe
}

/// `net_link_sysctl`: `net.link`.
fn net_link_sysctl(name: &[i32]) -> Result<(), Errno> {
    // All sysctl names at this level are nonterminal.
    if name.len() < 2 {
        return Err(Errno::EISDIR); // overloaded
    }

    match name[0] {
        NET_LINK_IFRXQ => crate::net::ifq::net_ifiq_sysctl(&name[1..]),
        _ => Err(Errno::ENOPROTOOPT),
    }
}

/// `net_sysctl`: the `net.*` tree, handed to the protocol family and the protocol that `name`
/// begins with; `p` is the calling thread. A protocol without `PR_MPSYSCTL` runs with the old
/// value's pages wired and the kernel lock held (`sysctl_vslock`).
pub fn net_sysctl<G: ProcGlue>(
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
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
        return crate::net::unix::uipc_sysctl::<G>(&name[1..], req);
    }
    if family == i32::from(PF_BPF) {
        return crate::net::bpf::bpf_sysctl(&name[1..], req);
    }
    if family == i32::from(PF_PFLOW) {
        return crate::net::if_pflow::pflow_sysctl(&name[1..], req);
    }
    // PIPEX (PF_PIPEX), MPLS (PF_MPLS): not configured.
    let Some(dp) = pffinddomain::<G>(family) else {
        return Err(Errno::ENOPROTOOPT);
    };

    if name.len() < 3 {
        return Err(Errno::EISDIR); // overloaded
    }
    let protocol = name[1];
    let Some(pr) = dp
        .protocols()
        .iter()
        .find(|pr| i32::from(pr.protocol()) == protocol && pr.has_sysctl())
    else {
        return Err(Errno::ENOPROTOOPT);
    };

    // sysctl_vsunlock(oldp, savelen) is the guard's drop.
    let _vs = if pr.flags() & PR_MPSYSCTL == 0 {
        Some(sysctl_vslock(p, req.oldp, *req.oldlenp)?)
    } else {
        None
    };
    pr.sysctl(&name[2..], req)
}

/// `pfctlinput(cmd, sa)`: hands control input `cmd` about `sa` to every protocol that takes
/// it (`pr_ctlinput(cmd, sa, 0, NULL)`), the net lock held (`held`, the caller's proof).
pub fn pfctlinput<G: ProcGlue>(cmd: i32, sa: SockaddrView<'_>, held: &NetHeld<'_>) {
    for dp in net::<G>().domains() {
        for pr in dp.protocols() {
            pr.ctlinput(cmd, sa, 0, crate::net::proto::CtlArg::None, held);
        }
    }
}

/// `pfslowtimo`: the 500 ms protocol timeout.
fn pfslowtimo<G: ProcGlue>(_arg: *mut core::ffi::c_void) {
    let t = net::<G>();
    for dp in t.domains() {
        for pr in dp.protocols() {
            pr.slowtimo();
        }
    }
    pin_static(&t.pfslow).add_msec(500);
}

/// `pffasttimo`: the 200 ms protocol timeout.
fn pffasttimo<G: ProcGlue>(_arg: *mut core::ffi::c_void) {
    let t = net::<G>();
    for dp in t.domains() {
        for pr in dp.protocols() {
            pr.fasttimo();
        }
    }
    pin_static(&t.pffast).add_msec(200);
}

/// A domain's access rights in control messages ([`Domain::rights`]).
pub trait DomRights: Sync {
    /// `dom_externalize(m, controllen, flags)`: externalize access rights of the control
    /// message `m` for the receiving process.
    fn externalize(&self, m: &mut Mbuf, controllen: u32, flags: i32) -> Result<(), Errno>;
    /// `dom_dispose(m)`: dispose of internalized rights in the records `m` (records by
    /// `m_nextpkt`, each a chain by `m_next`).
    fn dispose(&self, m: &mut Mbuf);
}

/// `dom_dispose` of a domain, then the records freed (`sorele`'s and `sorflush`'s
/// `if (pr->pr_flags & PR_RIGHTS && dom_dispose) (*dom_dispose)(m); m_purge(m)`).
pub(crate) fn dispose_and_purge<G: ProcGlue>(pr: &dyn Protocol<G>, m: Option<MbufBox>) {
    let Some(mut m) = m else {
        return;
    };
    if pr.flags() & crate::net::proto::PR_RIGHTS != 0
        && let Some(rights) = pr.domain().rights()
    {
        rights.dispose(&mut m);
    }
    crate::net::mbuf::m_purge(Some(m));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::{assert, assert_eq};

    use hal::user::UserPtr;

    use super::*;
    use crate::net::if_::tests::UBUF;
    use crate::net::proto::Usrreqs;

    crate::test_file_glue!(Files, Procs);
    crate::test_proc_glue!(Procs, Files);

    /// The tests' family.
    const FAMILY: i32 = 9;

    struct TestDom;
    struct TestProto {
        ty: i16,
        protocol: i16,
    }

    static DGRAM: TestProto = TestProto { ty: 2, protocol: 0 };
    static STREAM: TestProto = TestProto { ty: 1, protocol: 6 };
    static RAW: TestProto = TestProto { ty: 3, protocol: 0 };
    static PROTOS: [&dyn Protocol<Procs>; 3] = [&DGRAM, &STREAM, &RAW];
    static DOMS: [&dyn Domain<Procs>; 1] = [&TestDom];

    impl Domain<Procs> for TestDom {
        fn family(&self) -> i32 {
            FAMILY
        }
        fn name(&self) -> &'static str {
            "testdom"
        }
        fn protocols(&self) -> &'static [&'static dyn Protocol<Procs>] {
            &PROTOS
        }
    }

    impl Protocol<Procs> for TestProto {
        fn domain(&self) -> &'static dyn Domain<Procs> {
            &TestDom
        }
        fn ty(&self) -> i16 {
            self.ty
        }
        fn protocol(&self) -> i16 {
            self.protocol
        }
        fn flags(&self) -> i16 {
            if self.ty == 3 { PR_MPSYSCTL } else { 0 }
        }
        fn usrreqs(&self) -> Option<&'static dyn Usrreqs<Procs>> {
            None
        }
        /// DGRAM, the first entry of number 0, has none.
        fn has_sysctl(&self) -> bool {
            self.ty != 2
        }
        /// The length says whether the kernel lock is held, as `sysctl_vslock` leaves it.
        fn sysctl(&self, _name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
            *req.oldlenp = usize::from(hal::sync::klock::kernel_lock_held());
            Ok(())
        }
    }

    /// The protocol's address, to compare the trait objects found.
    fn addr(p: &dyn Protocol<Procs>) -> *const () {
        core::ptr::from_ref(p).cast()
    }

    #[test]
    fn the_finders_walk_the_domain_table_as_the_c_does() {
        domains_set::<Procs>(&DOMS);
        // A second table set is refused: the first stays (domaininit's once).
        domains_set::<Procs>(&[]);
        assert_eq!(
            pffinddomain::<Procs>(FAMILY).map(|d| d.name()),
            Some("testdom")
        );
        assert!(pffinddomain::<Procs>(FAMILY + 1).is_none());

        // pffindtype: the first protocol of the type.
        let st = pffindtype::<Procs>(FAMILY, 1).expect("the stream protocol");
        assert_eq!(addr(st), addr(&STREAM));
        assert!(pffindtype::<Procs>(FAMILY, 5).is_none());

        // pffindproto: protocol and type; for SOCK_RAW the domain's raw wildcard.
        let tcp = pffindproto::<Procs>(FAMILY, 6, 1).expect("protocol 6");
        assert_eq!(addr(tcp), addr(&STREAM));
        let raw = pffindproto::<Procs>(FAMILY, 17, 3).expect("the raw wildcard");
        assert_eq!(addr(raw), addr(&RAW));
        assert!(pffindproto::<Procs>(FAMILY, 17, 2).is_none());
        assert!(pffindproto::<Procs>(i32::from(PF_UNSPEC), 6, 1).is_none());

        // A domain without the optional entries: the C's NULLs.
        assert!(TestDom.rights().is_none());
    }

    // `net.*` through the kernel's own tables.

    /// `net_sysctl(name)` as sysctl(2) asks it: `room` bytes for the old value at [`UBUF`]
    /// (0: no buffer, the size alone), `new` given at `UBUF + 0x100`: the answer, the length
    /// and the old value's first word (-7 when nothing was written there).
    fn net_kern(name: &[i32], room: usize, new: Option<i32>) -> (Result<(), Errno>, usize, i32) {
        if let Some(v) = new {
            assert!(UserPtr::<i32>::new(UBUF + 0x100).copyout(&v).is_ok());
        }
        assert!(UserPtr::<i32>::new(UBUF).copyout(&-7).is_ok());
        let mut len = room;
        let r = net_sysctl(
            &crate::kern::PROC0,
            name,
            &mut SysctlReq {
                oldp: if room == 0 { 0 } else { UBUF },
                oldlenp: &mut len,
                newp: if new.is_some() { UBUF + 0x100 } else { 0 },
                newlen: if new.is_some() { 4 } else { 0 },
            },
        );
        let v = UserPtr::<i32>::new(UBUF).copyin().unwrap_or(-9);
        (r, len, v)
    }

    /// The interface layer's fixture with the kernel's tables recorded.
    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::net::if_::tests::setup();
        kern_domains_set();
        g
    }

    /// `net_sysctl` runs a protocol's sysctl under `sysctl_vslock` unless it is `PR_MPSYSCTL`,
    /// skips an entry without one, and answers short names and unknown ones as the C does.
    #[test]
    fn a_protocol_without_mpsysctl_runs_under_the_vslock() {
        domains_set::<Procs>(&DOMS);
        let ask = |name: &[i32]| {
            let pr = std::boxed::Box::leak(std::boxed::Box::new(crate::proc::Process::new(77)));
            let p = Thread::<Procs>::new_static(pr);
            let mut len = 0;
            net_sysctl(
                &p,
                name,
                &mut SysctlReq {
                    oldp: 0,
                    oldlenp: &mut len,
                    newp: 0,
                    newlen: 0,
                },
            )
            .map(|()| len)
        };
        assert_eq!(ask(&[FAMILY, 6, 1]), Ok(1), "STREAM: the kernel lock held");
        assert!(!hal::sync::klock::kernel_lock_held(), "and given back");
        assert_eq!(ask(&[FAMILY, 0, 1]), Ok(0), "RAW, PR_MPSYSCTL: not held");
        assert_eq!(ask(&[FAMILY, 17, 1]), Err(Errno::ENOPROTOOPT));
        assert_eq!(ask(&[FAMILY + 1, 6, 1]), Err(Errno::ENOPROTOOPT));
        assert_eq!(ask(&[FAMILY, 6]), Err(Errno::EISDIR));
        assert_eq!(ask(&[FAMILY]), Err(Errno::EISDIR));
        assert_eq!(
            ask(&[i32::from(PF_LINK), NET_LINK_IFRXQ]),
            Err(Errno::EISDIR)
        );
        assert_eq!(ask(&[i32::from(PF_UNSPEC), 1]), Ok(0));
    }

    /// `net.pflow`, `net.link.ifrxq` and `net.inet.pfsync` answer through this tree: each fails
    /// here if its leg is missing.
    #[test]
    fn the_sysctls_of_pflow_pfsync_and_the_receive_queues_are_in_the_tree() {
        use sysdefs::net::if_pflow::Pflowstats;
        use sysdefs::net::if_pfsync::{PFSYNCCTL_STATS, Pfsyncstats};
        use sysdefs::net::socket::NET_PFLOW_STATS;
        use sysdefs::net::socket::{AF_INET, NET_LINK_IFRXQ_PRESSURE_RETURN};
        use sysdefs::netinet::in_::IPPROTO_PFSYNC;

        let _g = setup();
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
            let (r, n, _) = net_kern(name, 0, None);
            assert_eq!((r, n), (Ok(()), size), "{name:?}: no old buffer");
            let (r, n, v) = net_kern(name, len, None);
            assert_eq!((r, n), (Ok(()), len), "{name:?}: the counters");
            assert_ne!(v, -7, "{name:?}: written");
            assert_eq!(net_kern(name, len, Some(1)).0, Err(Errno::EPERM));
        }
        assert_eq!(net_kern(&pflow(99), 4, None).0, Err(Errno::EOPNOTSUPP));
        assert_eq!(net_kern(&pfsync(99), 4, None).0, Err(Errno::ENOPROTOOPT));
        // The pressure's sysctls are there and turned off, as in the C; no other name is.
        assert_eq!(
            net_kern(&link(NET_LINK_IFRXQ), 4, None).0,
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(net_kern(&link(99), 4, None).0, Err(Errno::ENOPROTOOPT));
    }

    /// `net.inet6.*` through the IPv6 domain's table, as the C's `net_sysctl` walks
    /// `inet6sw[]`: the levels that are not terminal, the protocols without a handler, the IPv6
    /// entry's (the first of number 41: IPv6-in-IPv6's has none) and ICMPv6's names, bounds and
    /// statistics, the kernel's UDP (N6.6b0) and raw IPv6 (N6.6b1).
    #[test]
    fn the_net_inet6_tree_answers_through_the_inet6_table() {
        use crate::netinet6::ip6_var::{
            ICMP6_REDIRTIMEOUT, ICMP6ERRPPSLIM, IP6_DEFHLIM, IP6_HDRNESTLIMIT,
        };
        use core::sync::atomic::Ordering::Relaxed;
        use sysdefs::net::socket::AF_INET6;
        use sysdefs::netinet::icmp6::{
            ICMPV6CTL_ERRPPSLIMIT, ICMPV6CTL_ND6_QUEUED, ICMPV6CTL_REDIRTIMEOUT, ICMPV6CTL_STATS,
            Icmp6stat,
        };
        use sysdefs::netinet::in_::{
            IPPROTO_DIVERT, IPPROTO_ICMPV6, IPPROTO_IPV6, IPPROTO_RAW, IPPROTO_UDP,
        };
        use sysdefs::netinet::udp_var::{UDPCTL_STATS, Udpstat};
        use sysdefs::netinet6::in6::{
            IPV6CTL_DEFHLIM, IPV6CTL_HDRNESTLIMIT, IPV6CTL_MRTPROTO, IPV6CTL_STATS,
        };
        use sysdefs::netinet6::ip6_var::Ip6stat;
        use sysdefs::netinet6::raw_ip6::{RIPV6CTL_STATS, Rip6stat};

        let _g = setup();
        let f = i32::from(AF_INET6);
        let ip6 = |n: i32| [f, IPPROTO_IPV6, n];
        let icmp6 = |n: i32| [f, IPPROTO_ICMPV6, n];

        // Not terminal below three names; a number without an entry, and divert6's entry
        // (no pr_sysctl in inet6sw[]): ENOPROTOOPT.
        assert_eq!(net_kern(&[f], 4, None).0, Err(Errno::EISDIR));
        assert_eq!(net_kern(&[f, IPPROTO_IPV6], 4, None).0, Err(Errno::EISDIR));
        assert_eq!(net_kern(&[f, 99, 1], 4, None).0, Err(Errno::ENOPROTOOPT));
        assert_eq!(
            net_kern(&[f, IPPROTO_DIVERT, 1], 4, None).0,
            Err(Errno::ENOPROTOOPT)
        );

        // net.inet6.ip6: a bounded name read, written (the old value answered), refused past
        // its bound; a terminal name with more below it, the multicast routing names.
        let hlim = IP6_DEFHLIM.load(Relaxed);
        assert_eq!(net_kern(&ip6(IPV6CTL_DEFHLIM), 4, None), (Ok(()), 4, hlim));
        assert_eq!(
            net_kern(&ip6(IPV6CTL_DEFHLIM), 4, Some(255)),
            (Ok(()), 4, hlim)
        );
        assert_eq!(IP6_DEFHLIM.load(Relaxed), 255);
        assert_eq!(
            net_kern(&ip6(IPV6CTL_DEFHLIM), 4, Some(256)).0,
            Err(Errno::EINVAL)
        );
        assert_eq!(IP6_DEFHLIM.load(Relaxed), 255);
        IP6_DEFHLIM.store(hlim, Relaxed);
        let nest = IP6_HDRNESTLIMIT.load(Relaxed);
        assert_eq!(
            net_kern(&ip6(IPV6CTL_HDRNESTLIMIT), 4, None),
            (Ok(()), 4, nest)
        );
        assert_eq!(
            net_kern(&[f, IPPROTO_IPV6, IPV6CTL_DEFHLIM, 1], 4, None).0,
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            net_kern(&ip6(IPV6CTL_MRTPROTO), 4, None).0,
            Err(Errno::EOPNOTSUPP)
        );
        let (r, len, _) = net_kern(&ip6(IPV6CTL_STATS), 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Ip6stat>()));

        // net.inet6.icmp6: the bounded table, the redirect timeout, the queued count, the
        // statistics.
        let lim = ICMP6ERRPPSLIM.load(Relaxed);
        assert_eq!(
            net_kern(&icmp6(ICMPV6CTL_ERRPPSLIMIT), 4, Some(-1)),
            (Ok(()), 4, lim)
        );
        assert_eq!(ICMP6ERRPPSLIM.load(Relaxed), -1);
        assert_eq!(
            net_kern(&icmp6(ICMPV6CTL_ERRPPSLIMIT), 4, Some(-2)).0,
            Err(Errno::EINVAL)
        );
        ICMP6ERRPPSLIM.store(lim, Relaxed);
        assert_eq!(
            net_kern(&icmp6(ICMPV6CTL_REDIRTIMEOUT), 4, None),
            (Ok(()), 4, ICMP6_REDIRTIMEOUT.load(Relaxed))
        );
        assert_eq!(net_kern(&icmp6(ICMPV6CTL_ND6_QUEUED), 4, None).0, Ok(()));
        let (r, len, _) = net_kern(&icmp6(ICMPV6CTL_STATS), 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Icmp6stat>()));
        assert_eq!(
            net_kern(&[f, IPPROTO_ICMPV6, ICMPV6CTL_STATS, 1], 4, None).0,
            Err(Errno::ENOTDIR)
        );

        // The kernel's UDP's and raw IPv6's statistics.
        let (r, len, _) = net_kern(&[f, IPPROTO_UDP, UDPCTL_STATS], 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Udpstat>()));
        let (r, len, _) = net_kern(&[f, IPPROTO_RAW, RIPV6CTL_STATS], 0, None);
        assert_eq!((r, len), (Ok(()), size_of::<Rip6stat>()));
    }
}
/* </TESTS> */

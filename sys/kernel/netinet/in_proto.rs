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
 * Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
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
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */
/* </LICENSES> */

/* <CODE> */
//! The Internet protocol switch as the input path reaches it: `inetsw[]` (the table of the
//! internet domain's protocols), `ip_protox[]` (an IP protocol number to its entry, every
//! number without one going to the raw entry) and the raw entry itself.
//!
//! Upstream: sys/netinet/in_proto.c @ 3ce1f3f79392
//! LZ: sys/netinet/in_proto.rs@3c62ede68802
//!
//! ## Deviations
//! - [`INETSW`]'s entries are IP, UDP, TCP, raw IP, ICMP, IGMP, divert and the raw
//!   wildcard ([`IpProtocol`], [`UdpProtocol`] since N6.6b0, [`TcpProtocol`] since N6.6a5,
//!   [`IcmpProtocol`], [`IgmpProtocol`], [`RipProtocol`] and [`DivertProtocol`] since N6.6b1)
//!   and IP in IP's, IPsec's ([`EncapProtocol`]) and pfsync's ([`PfsyncProtocol`]) since N8.7,
//!   in the C's order.
//!   `IPSEC` is configured (AH, ESP and IPComp after IGMP), `NPFSYNC` (pfsync's entry) and
//!   `NPF` (divert's); `NGIF` is 0 (`ipip_input` serves `IPPROTO_IPV4` and, with
//!   `INET6`, `IPPROTO_IPV6`); `MPLS`, `NGRE`, `NCARP` and `NETHERIP` are not configured,
//!   their entries absent as LZ's. `SMALL_KERNEL` is not set: the sysctl handlers are in the
//!   table.
//! - `INET6` is configured: `ip_deliver`'s IPv6 steps reach `inet6sw[ip6_protox[nxt]]`
//!   through `kernel::netinet6::in6_proto`'s table (N6.5d; through the `Inet` bridge's
//!   `ip6_protox` leg and a `pffinddomain` of the IPv6 domain from N6.4c2 to N6.5c).
//!
//! ## Redesign
//! - LZ's `ip_protox[]` (a static array of atomics in `bsd`'s `in_proto.rs`) and the table's
//!   address are [`InetTables`], one per glue in the network's tables (`NetTables::inet`,
//!   D-9: the protocols are generic over the glue, and a test's glue has a table of its own;
//!   the kernel's is the constant [`INETSW`] since N9.1): the table and the index of its raw
//!   entry, recorded together by [`inetsw_set`] (N6.5d: so no reader sees the table without
//!   its raw entry; until then the index was stored at `ip_init`, 0 before it), and `ip_protox[]`, filled by [`inetsw_init`] as
//!   the C's `ip_init` fills it. A lookup is two loads and an index ([`ip_protocol`],
//!   `#[inline]`: per packet), the C's `inetsw[ip_protox[nxt]]`.
//! - LZ's `inetsw[]` of `Protosw` structs of function pointers and `inetdomain` -> the
//!   `Protocol`/`Domain` traits (decision 46): [`InetDomain`] over the glue's table, it and
//!   the kernel's entries zero-sized types with an associated `NEW` (the C's NULL entries are
//!   the traits' defaults); ICMP's and IGMP's name the raw sockets' user requests and socket
//!   options (`rip_usrreqs`, `rip_ctloutput`, the kernel's since N6.6b1: until then they lent
//!   `bsd`'s through the raw entry), and IGMP's tail call is `rip_input`, as the C's rows and
//!   `igmp_input_if` name them, and ICMP's tail is `rip_input` too (`icmp_input`'s, as the
//!   C's): no lookup of the raw entry on these paths since N6.6b1.
//! - The five rows of IP in IP and IPsec, which differ in a number, two functions and whether
//!   they have a third -> one entry type over [`Encap`], which IPv6's switch shares.
//!   Nothing keys a domain or a protocol by address (`pffinddomain`, `pffindproto` compare
//!   the family, the number and the type).

use core::marker::PhantomData;
use core::mem::size_of;
use core::sync::atomic::{AtomicU8, Ordering};

use hal::sync::netlock::NetHeld;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::net::socket::{AF_INET, PF_INET, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM};
use sysdefs::netinet::in_::{
    IPPROTO_AH, IPPROTO_DIVERT, IPPROTO_DONE, IPPROTO_ESP, IPPROTO_ICMP, IPPROTO_IGMP,
    IPPROTO_IPCOMP, IPPROTO_IPV4, IPPROTO_IPV6, IPPROTO_MAX, IPPROTO_PFSYNC, IPPROTO_RAW,
    IPPROTO_TCP, IPPROTO_UDP, SockaddrIn,
};

use crate::assert::kpanic;
use crate::base::sysctl::SysctlReq;
use crate::kern::Kern;
use crate::net::domain::{Domain, net};
use crate::net::if_pfsync::pfsync_sysctl;
use crate::net::if_pfsync_input::pfsync_input4;
use crate::net::if_var::Netstack;
use crate::net::mbuf::{Mbuf, MbufBox};
use crate::net::proto::{
    CtlArg, PR_ABRTACPTDIS, PR_ADDR, PR_ATOMIC, PR_CONNREQUIRED, PR_MPINPUT, PR_MPSYSCTL,
    PR_SPLICE, PR_WANTRCVD, Protocol, SockaddrView, Usrreqs,
};
use crate::net::socket::{SoLocked, Socket};
use crate::netinet::ip_divert::{DivertUsrreqs, divert_init, divert_sysctl};
use crate::netinet::ip_ipip::{ipip_input, ipip_sysctl};
use crate::netinet::ipsec_input::{
    ah_sysctl, ah4_ctlinput, ah46_input, esp_sysctl, esp4_ctlinput, esp46_input, ipcomp_sysctl,
    ipcomp46_input,
};
use crate::netinet::raw_ip::{RipUsrreqs, rip_ctloutput, rip_init, rip_input};
use crate::netinet::tcp_input::tcp_input;
use crate::netinet::tcp_subr::{tcp_ctlinput, tcp_init};
use crate::netinet::tcp_timer::tcp_slowtimo;
use crate::netinet::tcp_usrreq::{TcpUsrreqs, tcp_ctloutput, tcp_sysctl};
use crate::netinet::udp_usrreq::{
    UdpUsrreqs, udp_ctlinput, udp_ctloutput, udp_init, udp_input, udp_sysctl,
};
use crate::proc::ProcGlue;

/// `inetsw[]` as the glue recorded it, with the index of its raw entry: one record, so no
/// reader sees the table without its raw entry (`kernel::netinet6::in6_proto`'s shape).
struct Inetsw<G: ProcGlue> {
    /// `inetsw[]`.
    sw: &'static [&'static dyn Protocol<G>],
    /// The raw entry's index (`pffindproto(PF_INET, IPPROTO_RAW, SOCK_RAW) - inetsw`), past
    /// the table when it has none.
    raw: usize,
}

/// The internet domain's switch of one glue: `inetsw[]` with its raw entry, and
/// `ip_protox[]`.
pub struct InetTables<G: ProcGlue> {
    /// `inetsw[]` and its raw entry, set once by [`inetsw_set`].
    sw: OnceStatic<Inetsw<G>>,
    /// `ip_protox[]`: the entry of each IP protocol number (`ip_init`'s, [`inetsw_init`]).
    protox: [AtomicU8; IPPROTO_MAX as usize],
}

impl<G: ProcGlue> InetTables<G> {
    /// The tables before the glue records `inetsw[]`.
    pub const fn new() -> Self {
        Self {
            sw: OnceStatic::new(),
            protox: [const { AtomicU8::new(0) }; IPPROTO_MAX as usize],
        }
    }
}

impl<G: ProcGlue> Default for InetTables<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// The glue's internet switch.
#[inline]
fn tables<G: ProcGlue>() -> &'static InetTables<G> {
    &net::<G>().inet
}

/// `inetsw[]`: the internet protocols (none before the glue records them).
pub fn inetsw<G: ProcGlue>() -> &'static [&'static dyn Protocol<G>] {
    tables::<G>().sw.get().map_or(&[], |s| s.sw)
}

/// `pffindproto(PF_INET, IPPROTO_RAW, SOCK_RAW)` over `sw`: the raw protocol's index, or the
/// raw wildcard's.
fn raw_entry<G: ProcGlue>(sw: &[&'static dyn Protocol<G>]) -> Option<usize> {
    let exact = sw
        .iter()
        .position(|pr| i32::from(pr.protocol()) == IPPROTO_RAW && pr.ty() == SOCK_RAW as i16);
    exact.or_else(|| {
        sw.iter()
            .position(|pr| pr.ty() == SOCK_RAW as i16 && pr.protocol() == 0)
    })
}

/// `inetsw[]`: the internet protocol switch, in the C's order with the options of GENERIC.
pub static INETSW: [&dyn Protocol<Kern>; 14] = [
    &IpProtocol::<Kern>::NEW,
    &UdpProtocol::<Kern>::NEW,
    &TcpProtocol::<Kern>::NEW,
    &RipProtocol::<Kern>::RAW,
    &IcmpProtocol::<Kern>::NEW,
    &EncapProtocol::<Kern>::IPV4,
    &EncapProtocol::<Kern>::IPV6,
    &IgmpProtocol::<Kern>::NEW,
    &EncapProtocol::<Kern>::AH,
    &EncapProtocol::<Kern>::ESP,
    &EncapProtocol::<Kern>::IPCOMP,
    &PfsyncProtocol::<Kern>::NEW,
    &DivertProtocol::<Kern>::NEW,
    &RipProtocol::<Kern>::WILD,
];

/// `inetsw[]` recorded with its raw entry, once (before `domaininit`; a second call, a test's,
/// keeps the first table). The raw entry is the table's from here on, before `ip_init`.
pub fn inetsw_set<G: ProcGlue>(sw: &'static [&'static dyn Protocol<G>]) {
    let raw = raw_entry(sw).unwrap_or(usize::MAX);
    let _ = tables::<G>().sw.set(Inetsw { sw, raw });
}

/// `ip_init`'s switch: `ip_protox[]` filled from `inetsw[]`: every number to the raw entry,
/// then each protocol of the table (but the raw one) to its own. `panic(9)` without a raw
/// entry (the C's `panic("ip_init")`), or before the glue recorded the table.
pub fn inetsw_init<G: ProcGlue>() {
    let t = tables::<G>();
    let Some(&Inetsw { sw, raw }) = t.sw.get().filter(|s| s.raw < s.sw.len()) else {
        kpanic(format_args!("ip_init"));
    };
    for p in &t.protox {
        p.store(raw as u8, Ordering::Relaxed);
    }
    for (i, pr) in sw.iter().enumerate() {
        let proto = i32::from(pr.protocol());
        if pr.domain().family() == i32::from(PF_INET)
            && proto != 0
            && proto != IPPROTO_RAW
            && proto < IPPROTO_MAX
        {
            t.protox[proto as usize].store(i as u8, Ordering::Relaxed);
        }
    }
}

/// `inetsw[ip_protox[nxt]]`: the protocol of IP protocol number `nxt` (`None` before the glue
/// records the table, or for a number past `IPPROTO_MAX`, which no header holds).
#[inline]
pub fn ip_protocol<G: ProcGlue>(nxt: i32) -> Option<&'static dyn Protocol<G>> {
    let t = tables::<G>();
    let i = t
        .protox
        .get(usize::try_from(nxt).ok()?)?
        .load(Ordering::Relaxed);
    t.sw.get()?.sw.get(usize::from(i)).copied()
}

/// `inetdomain`: the internet domain, its protocols the glue's `inetsw[]` ([`inetsw_set`]: the
/// kernel's is [`INETSW`]).
pub struct InetDomain<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> InetDomain<G> {
    /// The domain.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Domain<G> for InetDomain<G> {
    fn family(&self) -> i32 {
        i32::from(AF_INET)
    }
    fn name(&self) -> &'static str {
        "inet"
    }
    /// `dom_init`: `in_init`.
    fn init(&self) {
        crate::netinet::in_pcb::in_init::<G>();
    }
    fn protocols(&self) -> &'static [&'static dyn Protocol<G>] {
        inetsw::<G>()
    }
    fn sasize(&self) -> u32 {
        size_of::<SockaddrIn>() as u32
    }
    fn rtoffset(&self) -> u32 {
        core::mem::offset_of!(SockaddrIn, sin_addr) as u32
    }
    fn maxplen(&self) -> u32 {
        32
    }
}

/// `&inetdomain`: `pr_domain` of the kernel's entries.
fn inetdomain<G: ProcGlue>() -> &'static dyn Domain<G> {
    &InetDomain::<G>::NEW
}

/// `inetsw[]`'s IP entry: `ip_init`, `ip_slowtimo`, `ip_sysctl`.
pub struct IpProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> IpProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for IpProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        0
    }
    fn protocol(&self) -> i16 {
        0
    }
    fn flags(&self) -> i16 {
        PR_MPSYSCTL
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        None
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        crate::netinet::ip_input::ip_sysctl(name, req)
    }
    fn init(&self) {
        crate::netinet::ip_input::ip_init::<G>();
    }
    fn slowtimo(&self) {
        crate::netinet::ip_input::ip_slowtimo();
    }
}

/// `inetsw[]`'s TCP entry: `tcp_input`, `tcp_ctlinput`, `tcp_ctloutput`, `tcp_usrreqs`,
/// `tcp_init`, `tcp_slowtimo`, `tcp_sysctl` (N6.6a5; `bsd`'s row until then).
pub struct TcpProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> TcpProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for TcpProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_STREAM as i16
    }
    fn protocol(&self) -> i16 {
        IPPROTO_TCP as i16
    }
    fn flags(&self) -> i16 {
        PR_CONNREQUIRED | PR_WANTRCVD | PR_ABRTACPTDIS | PR_SPLICE | PR_MPINPUT | PR_MPSYSCTL
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&TcpUsrreqs::<G>::INET)
    }
    fn ctlinput(
        &self,
        cmd: i32,
        sa: SockaddrView<'_>,
        rdomain: u32,
        arg: CtlArg<'_>,
        net: &NetHeld<'_>,
    ) {
        tcp_ctlinput::<G>(cmd, sa, rdomain, arg, net);
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        tcp_input::<G>(mp, offp, proto, af, ns, net)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        tcp_ctloutput(op, so, w, level, optname, m)
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        tcp_sysctl::<G>(name, req)
    }
    fn init(&self) {
        tcp_init::<G>();
    }
    fn slowtimo(&self) {
        tcp_slowtimo();
    }
}

/// `inetsw[]`'s UDP entry: `udp_input`, `udp_ctlinput`, `ip_ctloutput`, `udp_usrreqs`,
/// `udp_init`, `udp_sysctl` (N6.6b0; `bsd`'s row until then).
pub struct UdpProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> UdpProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for UdpProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_DGRAM as i16
    }
    fn protocol(&self) -> i16 {
        IPPROTO_UDP as i16
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR | PR_SPLICE | PR_MPINPUT | PR_MPSYSCTL
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&UdpUsrreqs::<G>::INET)
    }
    fn ctlinput(
        &self,
        cmd: i32,
        sa: SockaddrView<'_>,
        rdomain: u32,
        arg: CtlArg<'_>,
        net: &NetHeld<'_>,
    ) {
        udp_ctlinput::<G>(cmd, sa, rdomain, arg, net);
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        udp_input::<G>(mp, offp, proto, af, ns, net)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    /// `ip_ctloutput`.
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        udp_ctloutput(op, so, w, level, optname, m)
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        udp_sysctl(name, req)
    }
    fn init(&self) {
        udp_init::<G>();
    }
}

/// `inetsw[]`'s raw entries (N6.6b1): the `IPPROTO_RAW` row and the raw wildcard (`wild`,
/// protocol 0, the last row, whose `pr_init` is `rip_init`): `rip_input`, `rip_ctloutput`,
/// `rip_usrreqs`.
pub struct RipProtocol<G: ProcGlue> {
    /// The raw wildcard row (protocol 0, `rip_init`).
    wild: bool,
    /// The glue.
    _g: PhantomData<fn() -> G>,
}

impl<G: ProcGlue> RipProtocol<G> {
    /// The `IPPROTO_RAW` row.
    pub const RAW: Self = Self {
        wild: false,
        _g: PhantomData,
    };
    /// The raw wildcard row.
    pub const WILD: Self = Self {
        wild: true,
        _g: PhantomData,
    };
}

impl<G: ProcGlue> Protocol<G> for RipProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        if self.wild { 0 } else { IPPROTO_RAW as i16 }
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR | PR_MPINPUT
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&RipUsrreqs::<G>::NEW)
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        rip_input::<G>(mp, offp, proto, af, ns, net)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        rip_ctloutput(op, so, w, level, optname, m)
    }
    /// `rip_init` (the wildcard row's).
    fn init(&self) {
        if self.wild {
            rip_init::<G>();
        }
    }
}

/// `inetsw[]`'s divert(4) entry (N6.6b1; `NPF`): no input (pf hands it the packets,
/// `divert_packet`), `rip_ctloutput`, `divert_usrreqs`, `divert_init`, `divert_sysctl`.
pub struct DivertProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> DivertProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for DivertProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        IPPROTO_DIVERT as i16
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR | PR_MPSYSCTL
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&DivertUsrreqs::<G>::NEW)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        rip_ctloutput(op, so, w, level, optname, m)
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        divert_sysctl(name, req)
    }
    fn init(&self) {
        divert_init::<G>();
    }
}

/// `inetsw[]`'s pfsync(4) entry (`NPFSYNC`): `pfsync_input4`, `rip_ctloutput`, `rip_usrreqs`,
/// `pfsync_sysctl`.
pub struct PfsyncProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> PfsyncProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for PfsyncProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        IPPROTO_PFSYNC as i16
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR | PR_MPSYSCTL
    }
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&RipUsrreqs::<G>::NEW)
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        _offp: &mut i32,
        _proto: i32,
        _af: i32,
        _ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        pfsync_input4(mp, net)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        rip_ctloutput(op, so, w, level, optname, m)
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        pfsync_sysctl(name, req)
    }
}

/// `inetsw[]`'s ICMP entry: `icmp_input`, `icmp_init`, `icmp_sysctl`, the raw sockets'
/// requests and options.
pub struct IcmpProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> IcmpProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for IcmpProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        IPPROTO_ICMP as i16
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR | PR_MPSYSCTL
    }
    /// `rip_usrreqs`: an ICMP socket is a raw socket.
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&RipUsrreqs::<G>::NEW)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    /// `rip_ctloutput`.
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        rip_ctloutput(op, so, w, level, optname, m)
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        crate::netinet::ip_icmp::icmp_input::<G>(mp, offp, proto, af, ns, net)
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        G::with_curproc(|p| match p {
            Some(p) => crate::netinet::ip_icmp::icmp_sysctl::<G>(p, name, req),
            None => Err(Errno::EINVAL),
        })
    }
    fn init(&self) {
        crate::netinet::ip_icmp::icmp_init::<G>();
    }
}

/// `inetsw[]`'s IGMP entry: `igmp_input` (then the raw sockets', `rip_input`), `igmp_init`,
/// the timeouts, `igmp_sysctl`, the raw sockets' requests and options.
pub struct IgmpProtocol<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> IgmpProtocol<G> {
    /// The entry.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> Protocol<G> for IgmpProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        IPPROTO_IGMP as i16
    }
    fn flags(&self) -> i16 {
        PR_ATOMIC | PR_ADDR | PR_MPSYSCTL
    }
    /// `rip_usrreqs`: an IGMP socket is a raw socket.
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&RipUsrreqs::<G>::NEW)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    /// `rip_ctloutput`.
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        rip_ctloutput(op, so, w, level, optname, m)
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        let Some(m) = mp.take() else {
            return IPPROTO_DONE;
        };
        // igmp_input_if's tail: return rip_input(mp, offp, proto, af, ns).
        match crate::netinet::igmp::igmp_input(m, *offp, net) {
            Some(m) => {
                *mp = Some(m);
                rip_input::<G>(mp, offp, proto, af, ns, net)
            }
            None => IPPROTO_DONE,
        }
    }
    fn has_sysctl(&self) -> bool {
        true
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        crate::netinet::igmp::igmp_sysctl(name, req)
    }
    fn init(&self) {
        crate::netinet::igmp::igmp_init();
    }
    fn fasttimo(&self) {
        crate::netinet::igmp::igmp_fasttimo();
    }
    fn slowtimo(&self) {
        crate::netinet::igmp::igmp_slowtimo();
    }
}
/// The protocols that carry another packet, with their entries in both switches: IP in IP and
/// IPsec's three.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encap {
    /// `IPPROTO_IPV4`.
    Ipv4,
    /// `IPPROTO_IPV6`.
    Ipv6,
    /// `IPPROTO_AH`.
    Ah,
    /// `IPPROTO_ESP`.
    Esp,
    /// `IPPROTO_IPCOMP`.
    Ipcomp,
}

impl Encap {
    /// `pr_protocol`.
    pub(crate) const fn number(self) -> i16 {
        (match self {
            Encap::Ipv4 => IPPROTO_IPV4,
            Encap::Ipv6 => IPPROTO_IPV6,
            Encap::Ah => IPPROTO_AH,
            Encap::Esp => IPPROTO_ESP,
            Encap::Ipcomp => IPPROTO_IPCOMP,
        }) as i16
    }

    /// `pr_input`, one function for both families.
    pub(crate) fn input<G: ProcGlue>(
        self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        match self {
            // NGIF > 0: in_gif_input, in6_gif_input; not configured.
            Encap::Ipv4 | Encap::Ipv6 => ipip_input::<G>(mp, offp, proto, af, ns, net),
            Encap::Ah => ah46_input::<G>(mp, offp, proto, af, ns, net),
            Encap::Esp => esp46_input::<G>(mp, offp, proto, af, ns, net),
            Encap::Ipcomp => ipcomp46_input::<G>(mp, offp, proto, af, ns, net),
        }
    }

    /// `pr_sysctl`, for an entry that has it.
    pub(crate) fn sysctl(self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        match self {
            Encap::Ipv4 | Encap::Ipv6 => ipip_sysctl(name, req),
            Encap::Ah => ah_sysctl(name, req),
            Encap::Esp => esp_sysctl(name, req),
            Encap::Ipcomp => ipcomp_sysctl(name, req),
        }
    }
}

/// `inetsw[]`'s entries of [`Encap`]'s protocols: `ipip_input` for IP in IP, `ah46_input`,
/// `esp46_input` and `ipcomp46_input`, the raw sockets' requests and options.
pub struct EncapProtocol<G: ProcGlue> {
    /// Which.
    kind: Encap,
    /// The glue.
    _g: PhantomData<fn() -> G>,
}

impl<G: ProcGlue> EncapProtocol<G> {
    /// `IPPROTO_IPV4`, whose sysctls are IP in IP's (`net.inet.ipip`).
    pub const IPV4: Self = Self::of(Encap::Ipv4);
    /// `IPPROTO_IPV6`.
    pub const IPV6: Self = Self::of(Encap::Ipv6);
    /// `IPPROTO_AH`.
    pub const AH: Self = Self::of(Encap::Ah);
    /// `IPPROTO_ESP`.
    pub const ESP: Self = Self::of(Encap::Esp);
    /// `IPPROTO_IPCOMP`.
    pub const IPCOMP: Self = Self::of(Encap::Ipcomp);

    const fn of(kind: Encap) -> Self {
        Self {
            kind,
            _g: PhantomData,
        }
    }
}

impl<G: ProcGlue> Protocol<G> for EncapProtocol<G> {
    fn domain(&self) -> &'static dyn Domain<G> {
        inetdomain::<G>()
    }
    fn ty(&self) -> i16 {
        SOCK_RAW as i16
    }
    fn protocol(&self) -> i16 {
        self.kind.number()
    }
    fn flags(&self) -> i16 {
        let mp = if self.has_sysctl() { PR_MPSYSCTL } else { 0 };
        PR_ATOMIC | PR_ADDR | mp
    }
    /// `rip_usrreqs`: its sockets are raw ones.
    fn usrreqs(&self) -> Option<&'static dyn Usrreqs<G>> {
        Some(&RipUsrreqs::<G>::NEW)
    }
    fn has_ctloutput(&self) -> bool {
        true
    }
    /// `rip_ctloutput`.
    fn ctloutput(
        &self,
        op: i32,
        so: &Socket<G>,
        w: &mut SoLocked<'_>,
        level: i32,
        optname: i32,
        m: Option<&mut Mbuf>,
    ) -> Result<(), Errno> {
        rip_ctloutput(op, so, w, level, optname, m)
    }
    fn input(
        &self,
        mp: &mut Option<MbufBox>,
        offp: &mut i32,
        proto: i32,
        af: i32,
        ns: Option<&mut Netstack>,
        net: &NetHeld<'_>,
    ) -> i32 {
        self.kind.input::<G>(mp, offp, proto, af, ns, net)
    }
    /// `ah4_ctlinput`, `esp4_ctlinput`; the others have none.
    fn ctlinput(
        &self,
        cmd: i32,
        sa: SockaddrView<'_>,
        rdomain: u32,
        arg: CtlArg<'_>,
        net: &NetHeld<'_>,
    ) {
        match self.kind {
            Encap::Ah => ah4_ctlinput(cmd, sa, rdomain, arg, net),
            Encap::Esp => esp4_ctlinput(cmd, sa, rdomain, arg, net),
            Encap::Ipv4 | Encap::Ipv6 | Encap::Ipcomp => {}
        }
    }
    fn has_sysctl(&self) -> bool {
        self.kind != Encap::Ipv6
    }
    fn sysctl(&self, name: &[i32], req: &mut SysctlReq<'_>) -> Result<(), Errno> {
        self.kind.sysctl(name, req)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The kernel's entries answer as in_proto.c's rows (type, protocol, flags, the sysctl and
    // the raw entry's requests shared), the domain as `inetdomain`, and `ip_init`'s
    // `ip_protox[]` maps every number to its entry or the raw one.

    use sysdefs::netinet::in_::{IPPROTO_TCP, IPPROTO_UDP};

    use super::*;
    use crate::netinet::ip_input::tests::{G, ICMP, RAW, SW, TCP, UDP, setup};

    #[test]
    fn the_entries_answer_as_the_c_s_rows() {
        let _g = setup();
        let ip = &IpProtocol::<G>::NEW;
        assert_eq!((ip.ty(), ip.protocol(), ip.flags()), (0, 0, PR_MPSYSCTL));
        assert!(ip.has_sysctl() && ip.usrreqs().is_none());
        let icmp = &IcmpProtocol::<G>::NEW;
        assert_eq!(
            (icmp.ty(), icmp.protocol(), icmp.flags()),
            (
                SOCK_RAW as i16,
                IPPROTO_ICMP as i16,
                PR_ATOMIC | PR_ADDR | PR_MPSYSCTL
            )
        );
        let igmp = &IgmpProtocol::<G>::NEW;
        assert_eq!(
            (igmp.ty(), igmp.protocol(), igmp.flags()),
            (
                SOCK_RAW as i16,
                IPPROTO_IGMP as i16,
                PR_ATOMIC | PR_ADDR | PR_MPSYSCTL
            )
        );
        assert!(icmp.has_sysctl() && igmp.has_sysctl());
        let pfsync = &PfsyncProtocol::<G>::NEW;
        assert_eq!(
            (pfsync.ty(), pfsync.protocol(), pfsync.flags()),
            (SOCK_RAW as i16, 240, PR_ATOMIC | PR_ADDR | PR_MPSYSCTL)
        );
        assert!(pfsync.has_sysctl() && pfsync.has_ctloutput());
        assert!(pfsync.usrreqs().is_some());
        assert_eq!(pfsync.domain().family(), i32::from(AF_INET));

        let dom = &InetDomain::<G>::NEW;
        assert_eq!((dom.family(), dom.name()), (i32::from(AF_INET), "inet"));
        assert_eq!((dom.sasize(), dom.rtoffset(), dom.maxplen()), (16, 4, 32));
        assert_eq!(dom.protocols().len(), SW.len());
        // ICMP's and IGMP's sockets are raw IP's, the kernel's (N6.6b1).
        assert!(icmp.usrreqs().is_some() && igmp.usrreqs().is_some());
        assert!(icmp.has_ctloutput() && igmp.has_ctloutput());
        assert_eq!(ip.domain().family(), i32::from(AF_INET));
    }

    #[test]
    fn ip_protox_maps_each_number_to_its_entry_or_the_raw_one() {
        let _g = setup();
        let same = |a: Option<&'static dyn Protocol<G>>, b: &'static dyn Protocol<G>| {
            a.is_some_and(|a| a.protocol() == b.protocol() && a.ty() == b.ty())
        };
        assert!(same(ip_protocol::<G>(IPPROTO_UDP), &UDP));
        assert!(same(ip_protocol::<G>(IPPROTO_TCP), &TCP));
        assert!(same(ip_protocol::<G>(IPPROTO_ICMP), &ICMP));
        assert!(same(ip_protocol::<G>(99), &RAW), "no entry: the raw one");
        assert!(ip_protocol::<G>(IPPROTO_MAX).is_none());
        assert!(ip_protocol::<G>(-1).is_none());
    }

    #[test]
    fn the_entries_that_carry_a_packet_answer_as_the_c_s_rows() {
        let _g = setup();
        type P = EncapProtocol<G>;
        let (plain, mp) = (PR_ATOMIC | PR_ADDR, PR_ATOMIC | PR_ADDR | PR_MPSYSCTL);
        // (the number, the flags), written from in_proto.c:229-316.
        let rows: [(&dyn Protocol<G>, i16, i16); 5] = [
            (&P::IPV4, 4, mp),
            (&P::IPV6, 41, plain),
            (&P::AH, 51, mp),
            (&P::ESP, 50, mp),
            (&P::IPCOMP, 108, mp),
        ];
        for (pr, number, flags) in rows {
            let row = (i32::from(pr.ty()), pr.protocol(), pr.flags());
            assert_eq!(row, (SOCK_RAW, number, flags));
            assert_eq!(pr.has_sysctl(), flags == mp, "{number}");
            assert!(pr.has_ctloutput() && pr.usrreqs().is_some());
            assert_eq!(pr.domain().family(), i32::from(AF_INET));
        }
    }

    /// The kernel's own table: each protocol found by its number and type, the raw wildcard, and
    /// the rows in in_proto.c's order.
    #[test]
    fn the_inet_protocols_are_found_by_number_and_type() {
        use crate::net::domain::{pffinddomain, pffindproto, pffindtype};
        use sysdefs::net::socket::{AF_ROUTE, AF_UNIX, PF_UNSPEC, SOCK_DGRAM};
        crate::net::domain::kern_domains_set();
        let f = i32::from(AF_INET);
        assert!(pffinddomain::<Kern>(f).is_some_and(|d| d.name() == "inet"));
        assert!(pffinddomain::<Kern>(i32::from(AF_ROUTE)).is_some());
        assert!(pffinddomain::<Kern>(i32::from(AF_UNIX)).is_some());
        assert!(pffinddomain::<Kern>(i32::from(PF_UNSPEC)).is_none());

        let icmp = pffindproto::<Kern>(f, IPPROTO_ICMP, SOCK_RAW).expect("icmp");
        assert_eq!(i32::from(icmp.protocol()), IPPROTO_ICMP);
        let udp = pffindproto::<Kern>(f, IPPROTO_UDP, SOCK_DGRAM).expect("UDP");
        assert!(udp.usrreqs().is_some() && udp.has_ctloutput());
        assert!(udp.has_sysctl());
        // An unknown raw protocol gets the raw wildcard; IPPROTO_RAW has its own entry.
        let wild = pffindproto::<Kern>(f, 200, SOCK_RAW).expect("the raw wildcard");
        assert_eq!((wild.ty(), wild.protocol()), (SOCK_RAW as i16, 0));
        let raw = pffindproto::<Kern>(f, IPPROTO_RAW, SOCK_RAW).expect("raw IP");
        assert_eq!(i32::from(raw.protocol()), IPPROTO_RAW);
        for pr in [wild, raw, icmp] {
            assert!(pr.usrreqs().is_some() && pr.has_ctloutput());
        }
        let div = pffindproto::<Kern>(f, sysdefs::netinet::in_::IPPROTO_DIVERT, SOCK_RAW)
            .expect("divert");
        assert!(div.has_sysctl());
        // IPsec's and IP-in-IP's sockets are raw IP's; IP-in-IP's have no sysctls of their own
        // but IPv4's.
        for (n, sysctl) in [
            (sysdefs::netinet::in_::IPPROTO_IPV4, true),
            (sysdefs::netinet::in_::IPPROTO_IPV6, false),
            (sysdefs::netinet::in_::IPPROTO_AH, true),
            (sysdefs::netinet::in_::IPPROTO_ESP, true),
            (sysdefs::netinet::in_::IPPROTO_IPCOMP, true),
        ] {
            let pr = pffindproto::<Kern>(f, n, SOCK_RAW).expect("an entry");
            assert_eq!(i32::from(pr.protocol()), n);
            assert!(pr.usrreqs().is_some() && pr.has_ctloutput());
            assert_eq!(pr.has_sysctl(), sysctl, "{n}");
        }
        // pfsync's, a raw socket with a sysctl: without its entry the number would
        // go to the raw wildcard, whose own is 0, and no peer's states would come in.
        let sync = pffindproto::<Kern>(f, sysdefs::netinet::in_::IPPROTO_PFSYNC, SOCK_RAW);
        let sync = sync.expect("pfsync");
        assert_eq!(
            i32::from(sync.protocol()),
            sysdefs::netinet::in_::IPPROTO_PFSYNC
        );
        assert!(sync.usrreqs().is_some() && sync.has_ctloutput());
        assert!(sync.has_sysctl() && sync.flags() & PR_MPSYSCTL != 0);
        // in_proto.c's order, with the options of GENERIC.
        let rows: std::vec::Vec<i32> = pffinddomain::<Kern>(f)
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
                sysdefs::netinet::in_::IPPROTO_TCP,
                IPPROTO_RAW,
                IPPROTO_ICMP,
                sysdefs::netinet::in_::IPPROTO_IPV4,
                sysdefs::netinet::in_::IPPROTO_IPV6,
                sysdefs::netinet::in_::IPPROTO_IGMP,
                sysdefs::netinet::in_::IPPROTO_AH,
                sysdefs::netinet::in_::IPPROTO_ESP,
                sysdefs::netinet::in_::IPPROTO_IPCOMP,
                sysdefs::netinet::in_::IPPROTO_PFSYNC,
                sysdefs::netinet::in_::IPPROTO_DIVERT,
                0,
            ]
        );
        let dgram = pffindtype::<Kern>(f, SOCK_DGRAM).expect("a datagram protocol");
        assert!(
            core::ptr::addr_eq(dgram, udp),
            "UDP, the first SOCK_DGRAM entry"
        );
        let tcp = pffindtype::<Kern>(f, sysdefs::net::socket::SOCK_STREAM).expect("TCP");
        assert_eq!(
            i32::from(tcp.protocol()),
            sysdefs::netinet::in_::IPPROTO_TCP
        );
        assert!(tcp.usrreqs().is_some() && tcp.has_ctloutput());
    }
}
/* </TESTS> */

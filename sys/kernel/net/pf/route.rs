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
//! The packets that a rule sends elsewhere than the routing table does (`route-to`, `reply-to`,
//! `dup-to`): `pf_route` and `pf_route6`.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - A packet whose first mbuf another one shares is written in a copy of its own; without memory
//!   for that it is dropped. The C writes the shared bytes (`pf.c:7364, 7393`).
//!
//! ## Redesign
//! - What the two functions do alike before they look at the header, which packet it is and
//!   whether it goes at all, is [`elsewhere`]. The packet is owned: every way out but one that
//!   gives it to the interface frees it, where the C's `goto bad` does.
//! - `pf_test` on the interface the packet leaves by is given by the caller, being generic over
//!   the glue ([`OutTest`]).
//! - A packet of an af-to state never comes here: `pf_test` forwards it itself (`case PF_AFRT`),
//!   whatever the rule's `route-to` says. So the direction test of `reply-to` needs no look at the
//!   packet's family (docs/OPENBSD_BUGS.md, 857, 864).

use core::mem::size_of;
use core::sync::atomic::Ordering;

use hal::sync::netlock::NetHeld;
use sysdefs::base::endian::{htons, ntohl};
use sysdefs::base::syslog::LOG_ERR;
use sysdefs::base::types::SaFamily;
use sysdefs::net::if_::IFF_LOOPBACK;
use sysdefs::net::mbuf::M_DONTWAIT;
use sysdefs::net::pfvar::{PF_DUPTO, PF_IN, PF_PASS, PF_REPLYTO, PfAddr};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::icmp6::{
    ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE, ICMP6_PACKET_TOO_BIG, ICMP6_TIME_EXCEED_TRANSIT,
    ICMP6_TIME_EXCEEDED,
};
use sysdefs::netinet::in_::{IN_CLASSA_NSHIFT, IN_LOOPBACKNET};
use sysdefs::netinet::ip::{IP_DF, IPTTLDEC, Ip};
use sysdefs::netinet::ip_icmp::{
    ICMP_TIMXCEED, ICMP_TIMXCEED_INTRANS, ICMP_UNREACH, ICMP_UNREACH_HOST, ICMP_UNREACH_NEEDFRAG,
};
use sysdefs::netinet::ip6::{IPV6_HLIMDEC, Ip6Hdr};
use sysdefs::netinet6::in6::in6_is_addr_loopback;
use sysdefs::netinet6::ip6_var::Ip6statCounters;

use crate::net::if_::{IfRef, if_output_ml, if_output_tso};
use crate::net::if_var::Ifnet;
use crate::net::mbuf::{
    MAX_LINKHDR, Mbuf, MbufBox, MbufList, PACKET_TAG_PF_REASSEMBLED, m_dup_pkt,
};
use crate::net::mbuf2::m_tag_find;
use crate::net::pf::pd::PfPdesc;
use crate::net::pf::pf_norm::pf_refragment6;
use crate::net::pf::pf_ruleset::dpfprintf;
use crate::net::pf::pfvar_priv::PfState;
use crate::net::pf::translate::pf_send_icmp;
use crate::net::route::{rtalloc_mpath, rtisvalid};
use crate::netinet::in_::{sin_bytes, sin_of, sin_view};
use crate::netinet::in_var::ifatoia;
use crate::netinet::ip_output::{ip_fragment, ip_load, ip_store};
use crate::netinet::ip_var::{IpstatCounters, ipstat_inc};
use crate::netinet6::in6::{sin6_bytes, sin6_of, sin6_view};
use crate::netinet6::in6_var::ifatoia6;
use crate::netinet6::ip6_output::{ip6_load, ip6_store};
use crate::netinet6::ip6_var::ip6stat_inc;

/// The largest number of times a packet may have been sent elsewhere before.
const MAX_ROUTED: u8 = 3;

/// `pf_test(af, PF_OUT, ifp, &m0)` of the packet that leaves by `ifp`: its verdict, and the packet
/// unless pf took it.
pub(crate) trait OutTest:
    FnOnce(SaFamily, &'static Ifnet, MbufBox, &NetHeld<'_>) -> (u8, Option<MbufBox>)
{
}

impl<F> OutTest for F where
    F: FnOnce(SaFamily, &'static Ifnet, MbufBox, &NetHeld<'_>) -> (u8, Option<MbufBox>)
{
}

/// The packet that the rule of `st` sends elsewhere: the one `pd` describes, taken from it, or for
/// `dup-to` a copy. `None` when it goes on as it is (a `route-to` acts on the packets of the
/// state's direction, a `reply-to` on the others), and when it was freed, sent elsewhere too often.
fn elsewhere(pd: &mut PfPdesc<'_>, st: &PfState) -> Option<MbufBox> {
    let m = pd.m.as_ref()?;
    let routed = &m.m_pkthdr().pf.routed;
    let n = routed.get();
    routed.set(n.wrapping_add(1));
    if n > MAX_ROUTED {
        pd.m = None;
        return None;
    }
    if st.rt().rt == PF_DUPTO {
        let linkhdr = MAX_LINKHDR.load(Ordering::Relaxed) as u32;
        return m_dup_pkt(m, linkhdr, M_DONTWAIT);
    }
    if (st.rt().rt == PF_REPLYTO) == (st.conf.direction == pd.dir) {
        return None;
    }
    pd.m.take()
}

/// Whether the first mbuf of `m` holds the IP header of `len` bytes; said when it does not.
fn has_header(m: &Mbuf, len: usize, func: &str, what: &str) -> bool {
    let has = m.m_len().get() as usize >= len;
    if !has {
        dpfprintf(
            LOG_ERR,
            format_args!("{func}: m0->m_len < sizeof(struct {what})"),
        );
    }
    has
}

/// `pf_route`: the IPv4 packet that `pd` describes sent, or a copy of it, to the address its state
/// `st` names. `pd` may be left without its packet.
pub(crate) fn pf_route(pd: &mut PfPdesc<'_>, st: &PfState, net: &NetHeld<'_>, test: impl OutTest) {
    let Some(mut m0) = elsewhere(pd, st) else {
        return;
    };
    let dup = st.rt().rt == PF_DUPTO;
    // The sender of a copied packet hears of the packet, not of its copy.
    let error = |m: &mut Mbuf, type_: u8, code: u8, mtu: u32| {
        if !dup {
            let rdomain = u32::from(pd.rdomain);
            pf_send_icmp(
                m,
                type_,
                code,
                mtu as i32,
                pd.af,
                Some(&st.rule),
                rdomain,
                net,
            );
        }
    };

    if !has_header(&m0, size_of::<Ip>(), "pf_route", "ip") {
        return;
    }
    let mut ip = ip_load(&m0);
    if pd.dir == PF_IN {
        if ip.ip_ttl <= IPTTLDEC {
            error(&mut m0, ICMP_TIMXCEED, ICMP_TIMXCEED_INTRANS, 0);
            return;
        }
        ip.ip_ttl -= IPTTLDEC;
        if !ip_store(&mut m0, &ip) {
            return;
        }
    }

    let dst = sin_bytes(&sin_of(st.rt().addr.v4()));
    let dst = sin_view(&dst);
    let rtableid = m0.m_pkthdr().ph_rtableid.get();
    let rt = rtalloc_mpath(dst, Some(&[ip.ip_src.s_addr]), rtableid, net);
    let Some(rt) = rt.filter(|rt| rtisvalid(Some(rt))) else {
        error(&mut m0, ICMP_UNREACH, ICMP_UNREACH_HOST, 0);
        ipstat_inc(IpstatCounters::IpsNoroute);
        return;
    };
    let Some(ifref) = IfRef::get(rt.rt_ifidx.get()) else {
        return;
    };
    let ifp = ifref.ifp();

    // A locally generated packet may have invalid source address.
    if ntohl(ip.ip_src.s_addr) >> IN_CLASSA_NSHIFT == IN_LOOPBACKNET
        && ifp.if_flags.get() & IFF_LOOPBACK == 0
        && let Some(ifa) = rt.ifa(&net.reader())
    {
        ip.ip_src = ifatoia(ifa).ia_addr.get().sin_addr;
        if !ip_store(&mut m0, &ip) {
            return;
        }
    }

    if !dup && pd.dir == PF_IN {
        let (PF_PASS, Some(m)) = test(AF_INET, ifp, m0, net) else {
            return;
        };
        if !has_header(&m, size_of::<Ip>(), "pf_route", "ip") {
            return;
        }
        m0 = m;
    }

    let mtu = ifp.if_mtu.get();
    let mut mp = Some(m0);
    let sent = if_output_tso(ifp, &mut mp, dst, Some(&rt), mtu, net);
    let (Ok(()), Some(mut m0)) = (sent, mp) else {
        return;
    };

    // Too large for interface; fragment if possible.
    // Must be able to put at least 8 bytes per fragment.
    if ip_load(&m0).ip_off & htons(IP_DF) != 0 {
        ipstat_inc(IpstatCounters::IpsCantfrag);
        error(&mut m0, ICMP_UNREACH, ICMP_UNREACH_NEEDFRAG, mtu);
        return;
    }
    let mut ml = MbufList::new();
    if ip_fragment(m0, &mut ml, ifp, mtu).is_ok()
        && if_output_ml(ifp, &mut ml, dst, Some(&rt), net).is_ok()
    {
        ipstat_inc(IpstatCounters::IpsFragmented);
    }
}

/// `pf_route6`: [`pf_route`] of an IPv6 packet. One that pf joined is cut again as it came.
pub(crate) fn pf_route6(pd: &mut PfPdesc<'_>, st: &PfState, net: &NetHeld<'_>, test: impl OutTest) {
    let Some(mut m0) = elsewhere(pd, st) else {
        return;
    };
    let dup = st.rt().rt == PF_DUPTO;
    let error = |m: &mut Mbuf, type_: u8, code: u8, mtu: u32| {
        if !dup {
            let rdomain = u32::from(pd.rdomain);
            pf_send_icmp(
                m,
                type_,
                code,
                mtu as i32,
                pd.af,
                Some(&st.rule),
                rdomain,
                net,
            );
        }
    };

    if !has_header(&m0, size_of::<Ip6Hdr>(), "pf_route6", "ip6_hdr") {
        return;
    }
    let mut ip6 = ip6_load(&m0);
    if pd.dir == PF_IN {
        if ip6.ip6_hlim <= IPV6_HLIMDEC {
            error(&mut m0, ICMP6_TIME_EXCEEDED, ICMP6_TIME_EXCEED_TRANSIT, 0);
            return;
        }
        ip6.ip6_hlim -= IPV6_HLIMDEC;
        if !ip6_store(&mut m0, &ip6) {
            return;
        }
    }

    let sin6 = sin6_of(st.rt().addr.v6());
    let dst = sin6_bytes(&sin6);
    let dst = sin6_view(&dst);
    let rtableid = m0.m_pkthdr().ph_rtableid.get();
    let src = PfAddr::from_v6(ip6.ip6_src);
    let src = [0, 1, 2, 3].map(|i| src.addr32(i));
    let rt = rtalloc_mpath(dst, Some(&src), rtableid, net);
    let Some(rt) = rt.filter(|rt| rtisvalid(Some(rt))) else {
        error(&mut m0, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOROUTE, 0);
        ip6stat_inc(Ip6statCounters::Ip6sNoroute);
        return;
    };
    let Some(ifref) = IfRef::get(rt.rt_ifidx.get()) else {
        return;
    };
    let ifp = ifref.ifp();

    // A locally generated packet may have invalid source address.
    if in6_is_addr_loopback(&ip6.ip6_src)
        && ifp.if_flags.get() & IFF_LOOPBACK == 0
        && let Some(ifa) = rt.ifa(&net.reader())
    {
        ip6.ip6_src = ifatoia6(ifa).ia_addr.addr();
        if !ip6_store(&mut m0, &ip6) {
            return;
        }
    }

    if !dup && pd.dir == PF_IN {
        let (PF_PASS, Some(m)) = test(AF_INET6, ifp, m0, net) else {
            return;
        };
        if !has_header(&m, size_of::<Ip6Hdr>(), "pf_route6", "ip6_hdr") {
            return;
        }
        m0 = m;
    }

    // If packet has been reassembled by PF earlier, we have to
    // use pf_refragment6() here to turn it back to fragments.
    if m_tag_find(&m0, PACKET_TAG_PF_REASSEMBLED, None).is_some() {
        let _ = pf_refragment6(m0, Some((ifp, &sin6, Some(&rt))), net);
        return;
    }

    let mtu = ifp.if_mtu.get();
    let mut mp = Some(m0);
    let sent = if_output_tso(ifp, &mut mp, dst, Some(&rt), mtu, net);
    let (Ok(()), Some(mut m0)) = (sent, mp) else {
        return;
    };
    ip6stat_inc(Ip6statCounters::Ip6sCantfrag);
    error(&mut m0, ICMP6_PACKET_TOO_BIG, 0, mtu);
}

/// The host tests' interface that sends: a driver that keeps what it is given.
#[cfg(test)]
pub(crate) mod testwire {
    use std::boxed::Box;
    use std::sync::Mutex;
    use std::vec::Vec;

    use hal::mem::pod;
    use hal::sync::netlock::NETLOCK;
    use sysdefs::base::errno::Errno;
    use sysdefs::net::if_::{IFF_BROADCAST, IFF_MULTICAST, IFF_RUNNING, IFF_UP, IFT_ETHER};
    use sysdefs::net::pfvar::PfAddr;
    use sysdefs::net::sockio::SIOCAIFADDR;
    use sysdefs::netinet::in_::{InAddr, SockaddrIn};

    use super::sin_of;
    use crate::net::if_::{IFNETLIST, if_alloc_sadl, if_sadl_set_lladdr, test_ifnet_with};
    use crate::net::if_var::{Ifnet, NetDriver};
    use crate::net::mbuf::MbufBox;
    use crate::net::pf::pd::testpd::contents;
    use crate::net::proto::SockaddrView;
    use crate::net::route::Rtentry;
    use crate::netinet6::in6::tests::add;

    /// A driver that keeps what it is given to send, and for whom.
    pub(crate) struct Wire(Mutex<Vec<(Vec<u8>, Vec<u8>)>>);

    impl Wire {
        pub(crate) fn take(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl NetDriver for Wire {
        fn ioctl(&self, _: &'static Ifnet, _: u64, _: &mut [u8]) -> Result<(), Errno> {
            Ok(())
        }
        fn output(
            &self,
            _: &'static Ifnet,
            m: MbufBox,
            dst: SockaddrView<'_>,
            _: Option<&Rtentry>,
            _: &hal::sync::netlock::NetHeld<'_>,
        ) -> Result<(), Errno> {
            let to = (contents(&m), dst.bytes().to_vec());
            self.0.lock().unwrap().push(to);
            Ok(())
        }
    }

    /// The Ethernet interface `name` over a [`Wire`], of 10.7.0.1/24 and fd07::1/64, on the
    /// list of the network that the caller set up, whose turn it holds.
    pub(crate) fn wire(name: &[u8]) -> (&'static Ifnet, &'static Wire) {
        let d: &'static Wire = Box::leak(Box::new(Wire(Mutex::new(Vec::new()))));
        let ifp = test_ifnet_with(name, d);
        ifp.if_type.set(IFT_ETHER);
        ifp.if_addrlen.set(6);
        ifp.if_flags
            .set(IFF_UP | IFF_RUNNING | IFF_BROADCAST | IFF_MULTICAST);
        ifp.if_mtu.set(1500);
        if_alloc_sadl(ifp);
        if_sadl_set_lladdr(ifp, &[2, 0, 0, 0, 0, 1]);
        {
            let _w = NETLOCK.write();
            IFNETLIST.insert_tail(ifp);
        }
        let mut r = [0u8; 64];
        let sin = |a: [u8; 4]| -> SockaddrIn {
            sin_of(
                PfAddr::from_v4(InAddr {
                    s_addr: u32::from_ne_bytes(a),
                })
                .v4(),
            )
        };
        assert!(pod::put(&mut r, 16, &sin([10, 7, 0, 1])));
        assert!(pod::put(&mut r, 48, &sin([255, 255, 255, 0])));
        crate::netinet::in_::in_ioctl(SIOCAIFADDR, &mut r, Some(ifp), true).expect("an address");
        add(ifp, PfAddr { addr8: US6 }.v6(), 64).expect("an IPv6 address");
        d.take();
        (ifp, d)
    }

    /// The interface's IPv6 address.
    const US6: [u8; 16] = [0xfd, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::ds::owned::OwnedList;
    use hal::mem::pool::PR_NOWAIT;
    use hal::sync::netlock::NETLOCK;
    use sysdefs::net::pfvar::{PF_DROP, PF_OUT, PF_ROUTETO};

    use super::testwire::{Wire, wire};
    use super::*;
    use crate::net::mbuf::{m_copym, ml_dequeue};
    use crate::net::pf::pd::testpd::{UDP, contents, ip, mbuf, sum4};
    use crate::net::pf::pfvar_priv::{
        PF_STATE_PL, PfStateConf, PfStateHandles, PfStateRef, PfStateRt, testpf,
    };
    use crate::net::route::tests::testroutes_setup;
    use crate::netinet::ip_input::ip_send_test_take;
    use crate::netinet::ip_var::IPCOUNTERS;
    use crate::netinet6::icmp6::seen;
    use crate::netinet6::ip6_input::ip6_send_test_take;
    use crate::testutil::fail_pool;
    use sysdefs::net::mbuf::M_COPYALL;

    /// A network with one interface, 10.7.0.1/24 and fd07::1/64, pf's turn and the memory's.
    struct Net {
        ifp: &'static Ifnet,
        d: &'static Wire,
        _g: (MutexGuard<'static, ()>, MutexGuard<'static, ()>),
    }

    const US: [[u8; 16]; 2] = [v4(10, 7, 0, 1), v6(0, 1)];
    /// The next hop of the tests' rules, and one there is no route to.
    const GW: [[u8; 16]; 2] = [v4(10, 7, 0, 9), v6(0, 9)];
    const NOWHERE: [[u8; 16]; 2] = [v4(192, 0, 2, 1), v6(5, 1)];
    /// The two ends of the tests' packets.
    const FROM: [[u8; 16]; 2] = [v4(10, 7, 0, 5), v6(0, 5)];
    const TO: [[u8; 16]; 2] = [v4(198, 51, 100, 7), v6(8, 7)];

    const fn v4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    const fn v6(net: u8, host: u8) -> [u8; 16] {
        [0xfd, 7, 0, 0, 0, 0, 0, net, 0, 0, 0, 0, 0, 0, 0, host]
    }

    fn network() -> Net {
        static IDS: std::sync::Once = std::sync::Once::new();
        let g = (testpf::setup(), testroutes_setup());
        IDS.call_once(crate::netinet::ip_id::ip_randomid_init);
        let (ifp, d) = wire(b"rto0");
        let n = Net { ifp, d, _g: g };
        let _ = errors();
        n
    }

    /// The ICMP errors sent since the last call, of either family: type, code and the MTU.
    fn errors() -> Vec<(u8, u8, i32)> {
        let mut v = seen::take();
        drop(ip6_send_test_take());
        let mut ml = ip_send_test_take();
        while let Some(m) = ml_dequeue(&mut ml) {
            let b = contents(&m);
            v.push((b[20], b[21], i32::from(u16::from_be_bytes([b[26], b[27]]))));
        }
        v
    }

    /// A state whose rule says `rt` (`PF_ROUTETO`, ...) and `to`, of direction `dir`.
    fn state(rt: u8, to: [u8; 16], dir: u8) -> PfStateRef {
        let conf = PfStateConf {
            direction: dir,
            ..PfStateConf::default()
        };
        let h = PfStateHandles {
            rule: testpf::rule(),
            anchor: None,
            natrule: None,
            kif: testpf::kif("rto0"),
            match_rules: OwnedList::new(),
        };
        let st = PF_STATE_PL
            .get_homed(PR_NOWAIT, || PfState::new(conf, h, 0, 0))
            .unwrap();
        st.set_rt(PfStateRt {
            rt,
            addr: PfAddr { addr8: to },
        });
        st
    }

    /// A UDP packet of `len` bytes of data, from `from`, of 64 (or `ttl`) hops, and its descriptor
    /// going `dir`.
    fn packet(
        i: usize,
        from: &[u8; 16],
        ttl: u8,
        len: usize,
        dir: u8,
    ) -> (Vec<u8>, PfPdesc<'static>) {
        let af = [AF_INET, AF_INET6][i];
        let mut pay = std::vec![7u8; 8 + len];
        pay[..8].copy_from_slice(&[0x30, 0x39, 0, 9, 0, 8, 0, 0]);
        pay[4..6].copy_from_slice(&(8 + len as u16).to_be_bytes());
        let mut b = ip(af, UDP, from, &TO[i], &pay);
        b[[8, 7][i]] = ttl;
        if i == 0 {
            sum4(&mut b);
        }
        let m = mbuf(&b, true);
        m.m_pkthdr().ph_ifidx.set(1);
        let pd = PfPdesc {
            af,
            dir,
            m: Some(m),
            ..PfPdesc::default()
        };
        (b, pd)
    }

    /// What `pf_test` answers for a packet on its way out.
    #[derive(Clone, Copy, PartialEq)]
    enum Out {
        Passes,
        Refused,
        Taken,
    }

    /// `pf_route` or `pf_route6`, and how many times it asked `pf_test`.
    fn route(n: &Net, pd: &mut PfPdesc<'_>, st: &PfState, out: Out) -> usize {
        let mut asked = 0;
        let w = NETLOCK.write();
        let net = NetHeld::of(&w).expect("the net lock");
        let test = |af, ifp: &'static Ifnet, m: MbufBox, _: &NetHeld<'_>| {
            asked += 1;
            assert_eq!((af, ifp.if_index.get()), (pd_af(&m), n.ifp.if_index.get()));
            match out {
                Out::Passes => (PF_PASS, Some(m)),
                Out::Refused => (PF_DROP, Some(m)),
                Out::Taken => (PF_PASS, None),
            }
        };
        if pd.af == AF_INET {
            pf_route(pd, st, &net, test);
        } else {
            pf_route6(pd, st, &net, test);
        }
        asked
    }

    fn pd_af(m: &MbufBox) -> SaFamily {
        if m.data()[0] >> 4 == 4 {
            AF_INET
        } else {
            AF_INET6
        }
    }

    /// Which packets of a state each of the three words sends elsewhere, over which of them the
    /// rules of the way out are asked, and that only what is sent on loses a hop.
    #[test]
    fn a_rule_sends_the_packets_of_its_way_to_its_next_hop() {
        let n = network();
        for i in [0, 1] {
            for (rt, st_dir, dir, sent, stays) in [
                (PF_ROUTETO, PF_IN, PF_IN, true, false),
                (PF_ROUTETO, PF_OUT, PF_OUT, true, false),
                (PF_ROUTETO, PF_IN, PF_OUT, false, true),
                (PF_REPLYTO, PF_IN, PF_OUT, true, false),
                (PF_REPLYTO, PF_OUT, PF_IN, true, false),
                (PF_REPLYTO, PF_IN, PF_IN, false, true),
                (PF_DUPTO, PF_IN, PF_IN, true, true),
                (PF_DUPTO, PF_IN, PF_OUT, true, true),
            ] {
                let st = state(rt, GW[i], st_dir);
                let (b, mut pd) = packet(i, &FROM[i], 64, 20, dir);
                let asked = route(&n, &mut pd, &st, Out::Passes);
                let forwarded = sent && !stays && dir == PF_IN;
                assert_eq!(asked, usize::from(forwarded));
                let mut want = b.clone();
                if dir == PF_IN {
                    want[[8, 7][i]] = 63;
                    if i == 0 {
                        sum4(&mut want);
                    }
                }
                let got = n.d.take();
                assert_eq!(got.len(), usize::from(sent), "{i} {rt} {st_dir} {dir}");
                for (p, to) in got {
                    // The header's checksum too, which no interface makes for this one.
                    assert_eq!(p, want);
                    let at = [4, 8][i];
                    assert_eq!(to[at..at + [4, 16][i]], GW[i][..[4, 16][i]]);
                }
                assert_eq!(pd.m.as_ref().map(contents), stays.then_some(b));
                assert!(errors().is_empty());
            }
        }
    }

    /// What pf says on the way out is the end of it: refused or taken, nothing is sent.
    #[test]
    fn the_rules_of_the_way_out_have_the_last_word() {
        let n = network();
        for i in [0, 1] {
            let st = state(PF_ROUTETO, GW[i], PF_IN);
            for out in [Out::Refused, Out::Taken] {
                let (_, mut pd) = packet(i, &FROM[i], 64, 20, PF_IN);
                assert_eq!(route(&n, &mut pd, &st, out), 1);
                assert!(pd.m.is_none() && n.d.take().is_empty() && errors().is_empty());
            }
        }
    }

    /// The packet that was sent elsewhere four times is freed the next.
    #[test]
    fn a_packet_is_not_sent_round_for_ever() {
        let n = network();
        for i in [0, 1] {
            let st = state(PF_DUPTO, GW[i], PF_OUT);
            let (_, mut pd) = packet(i, &FROM[i], 64, 20, PF_OUT);
            for there in [true, true, true, true, false] {
                route(&n, &mut pd, &st, Out::Passes);
                assert_eq!(
                    (pd.m.is_some(), n.d.take().len()),
                    (there, usize::from(there))
                );
            }
        }
    }

    /// The sender of a packet that cannot go is told why, and is not of a copy: its last hop
    /// spent, no route, too large for the link.
    #[test]
    fn a_packet_that_cannot_go_is_answered() {
        let n = network();
        let noroute = || {
            let v6 =
                crate::netinet6::ip6_var::IP6COUNTERS.read()[Ip6statCounters::Ip6sNoroute as usize];
            IPCOUNTERS.read()[IpstatCounters::IpsNoroute as usize] + v6
        };
        for i in [0, 1] {
            // Whose next hop, hops left, data, and the answer.
            for (to, ttl, len, want) in [
                (GW, 1, 20, [(11, 0, 0), (3, 0, 0)]),
                (NOWHERE, 64, 20, [(3, 1, 0), (1, 0, 0)]),
                (GW, 64, 1600, [(3, 4, 1500), (2, 0, 1500)]),
            ] {
                for (rt, told) in [(PF_ROUTETO, true), (PF_DUPTO, false)] {
                    let st = state(rt, to[i], PF_IN);
                    let (mut b, mut pd) = packet(i, &FROM[i], ttl, len, PF_IN);
                    if i == 0 {
                        b[6] = 0x40; // IP_DF
                        sum4(&mut b);
                        let m = mbuf(&b, true);
                        m.m_pkthdr().ph_ifidx.set(n.ifp.if_index.get());
                        pd.m = Some(m);
                    }
                    let before = noroute();
                    route(&n, &mut pd, &st, Out::Passes);
                    assert!(n.d.take().is_empty());
                    assert_eq!(
                        errors(),
                        told.then_some(want[i]).as_slice(),
                        "{i} {rt} {ttl}"
                    );
                    assert_eq!(pd.m.is_some(), !told);
                    assert_eq!(noroute() - before, u64::from(to == NOWHERE));
                }
            }
        }
    }

    /// An IPv4 packet too large for the link, and free to be cut, is.
    #[test]
    fn a_large_packet_is_sent_in_fragments() {
        let n = network();
        let st = state(PF_ROUTETO, GW[0], PF_OUT);
        let (b, mut pd) = packet(0, &FROM[0], 64, 1700, PF_OUT);
        route(&n, &mut pd, &st, Out::Passes);
        let got = n.d.take();
        assert_eq!(got.len(), 2);
        let data: Vec<u8> = got.iter().flat_map(|(p, _)| p[20..].to_vec()).collect();
        assert_eq!(data, b[20..]);
    }

    /// A packet of this host's that has a loopback address leaves with the interface's.
    #[test]
    fn a_loopback_source_does_not_leave_the_host() {
        let n = network();
        let mut one = [0; 16];
        one[15] = 1;
        for (i, from) in [v4(127, 0, 0, 1), one].iter().enumerate() {
            let st = state(PF_ROUTETO, GW[i], PF_OUT);
            let (_, mut pd) = packet(i, from, 64, 20, PF_OUT);
            route(&n, &mut pd, &st, Out::Passes);
            let got = n.d.take();
            let (at, len) = [(12, 4), (8, 16)][i];
            assert_eq!(got[0].0[at..at + len], US[i][..len]);

            // By a loopback interface it goes with the address it has.
            n.ifp.if_flags.set(n.ifp.if_flags.get() | IFF_LOOPBACK);
            let (_, mut pd) = packet(i, from, 64, 20, PF_OUT);
            route(&n, &mut pd, &st, Out::Passes);
            n.ifp.if_flags.set(n.ifp.if_flags.get() & !IFF_LOOPBACK);
            assert_eq!(n.d.take()[0].0[at..at + len], from[..len]);
        }
    }

    /// Somebody else who has the packet, bpf(4) for one, keeps it as it was; without memory for
    /// a copy of the header it is not sent.
    #[test]
    fn a_shared_packet_is_written_in_a_copy() {
        let n = network();
        for i in [0, 1] {
            let st = state(PF_ROUTETO, GW[i], PF_IN);
            for room in [true, false] {
                let (b, mut pd) = packet(i, &FROM[i], 64, 20, PF_IN);
                let mut m = pd.m.take().unwrap();
                let other = m_copym(&mut m, 0, M_COPYALL, M_DONTWAIT).unwrap();
                pd.m = Some(m);
                if !room {
                    fail_pool("mcl2k", 1);
                }
                assert_eq!(route(&n, &mut pd, &st, Out::Passes), usize::from(room));
                let got = n.d.take();
                assert_eq!(got.len(), usize::from(room));
                assert!(got.iter().all(|(p, _)| p[[8, 7][i]] == 63));
                assert_eq!(contents(&other), b);
                assert!(errors().is_empty());
            }
        }
    }
}
/* </TESTS> */

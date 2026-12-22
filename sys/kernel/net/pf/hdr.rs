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
//! What pf asks of a packet before its rules and states (`pf.c`, N8.5g2): whether an address
//! has a route, and the label of the one it has.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - carp(4) is not configured (LZ's deviation, kept): `pf_routable`'s `NCARP > 0` block, which
//!   also accepts a route out of a carp interface whose parent is the packet's, is left out.
//! - `pf_routable` of a kif without an interface (a group's) answers that the address is not
//!   routable when it has a route; the C reads `kif->pfik_ifp->if_type` before it tests
//!   `pfik_ifp` (`pf.c:7240, 7249`). No packet comes in on one.
//!
//! ## Redesign
//! - `PF_LOCK` and the net lock are parameters: the first opens the kif's interface, the second
//!   the routing table.

use core::sync::atomic::Ordering;

use hal::mem::pool::PoolArc;
use hal::sync::netlock::NetHeld;
use hal::user::bytes_of;
use sysdefs::base::types::SaFamily;
use sysdefs::net::if_::IFT_ENC;
use sysdefs::net::pfvar::{PfAddr, PfAddrWrapWire};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::netinet::in_::SockaddrIn;
use sysdefs::netinet6::in6::{SockaddrIn6, in6_is_scope_embed};

use crate::net::pf::pfvar::PfiKif;
use crate::net::pf::pfvar_priv::PfWrite;
use crate::net::proto::SockaddrView;
use crate::net::route::{RT_RESOLVE, Rtentry, rtalloc};
use crate::net::rtable::rtable_iterate;
use crate::netinet::ip_var::IPMULTIPATH;
use crate::netinet6::ip6_var::IP6_MULTIPATH;

/// `rtalloc` of the address `addr`; none for a family that is neither.
fn route_to(
    addr: &PfAddr,
    af: SaFamily,
    flags: i32,
    rtableid: i32,
    net: &NetHeld<'_>,
) -> Option<PoolArc<Rtentry>> {
    let route = |sa: &[u8]| rtalloc(SockaddrView::new(sa)?, flags, rtableid as u32, net);
    match af {
        AF_INET => route(bytes_of(&[SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            sin_addr: addr.v4(),
            ..SockaddrIn::default()
        }])),
        AF_INET6 => route(bytes_of(&[SockaddrIn6::with_addr(addr.v6())])),
        _ => None,
    }
}

/// `pf_routable`: table `rtableid` has a route to `addr`; given the interface `kif` a packet
/// from `addr` came in on, one that goes out of it (`urpf-failed`): the best route's, or, with
/// multipath routing on for the family, any of its equals'.
///
/// An IPv6 address with its scope in it, and one seen on an enc(4) interface, always is.
pub fn pf_routable(
    w: &PfWrite,
    addr: &PfAddr,
    af: SaFamily,
    kif: Option<&PfiKif>,
    rtableid: i32,
    net: &NetHeld<'_>,
) -> bool {
    let mpath = match af {
        AF_INET => IPMULTIPATH.load(Ordering::Relaxed) != 0,
        AF_INET6 if in6_is_scope_embed(&addr.v6()) => return true,
        AF_INET6 => IP6_MULTIPATH.load(Ordering::Relaxed) != 0,
        _ => false,
    };
    let ifp = kif.map(|k| *k.pfik_ifp.get(&**w));
    if let Some(Some(ifp)) = ifp
        && ifp.if_type.get() == IFT_ENC
    {
        return true;
    }

    let mut rt = route_to(addr, af, 0, rtableid, net);
    let ifp = match ifp {
        // No interface: only whether there is a route.
        None => return rt.is_some(),
        Some(None) => return false,
        Some(Some(ifp)) => ifp,
    };
    while let Some(r) = rt {
        if r.rt_ifidx.get() == ifp.if_index.get() {
            return true;
        }
        rt = if mpath { rtable_iterate(r) } else { None };
    }
    false
}

/// `pf_rtlabel_match`: the route to `addr` in table `rtableid` has the label the operand `aw`
/// (`PF_ADDR_RTLABEL`) names.
pub fn pf_rtlabel_match(
    addr: &PfAddr,
    af: SaFamily,
    aw: &PfAddrWrapWire,
    rtableid: i32,
    net: &NetHeld<'_>,
) -> bool {
    route_to(addr, af, RT_RESOLVE, rtableid, net)
        .is_some_and(|rt| u32::from(rt.rt_labelid.get()) == aw.v.rtlabel())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::sync::netlock::NETLOCK;

    use super::*;
    use crate::net::if_::test_ifnet;
    use crate::net::pf::pfvar_priv::{pf_lock, testpf};
    use crate::net::route::rtlabel_name2id;
    use crate::net::route::tests::set_multipath;
    use crate::netinet::ip_input::tests as ip4;
    use crate::netinet::ip_output::tests::iface;

    fn v4(a: [u8; 4]) -> PfAddr {
        let mut p = PfAddr::zeroed();
        p.addr8[..4].copy_from_slice(&a);
        p
    }

    /// `pf_routable` under its two locks.
    fn routable(addr: &PfAddr, af: SaFamily, kif: Option<&PfiKif>, table: i32) -> bool {
        let n = NETLOCK.read();
        let net = NetHeld::of(&n).expect("the net lock");
        pf_routable(&pf_lock(), addr, af, kif, table, &net)
    }

    /// Without an interface the question is whether there is a route; with one, whether the
    /// route goes out of it.
    #[test]
    fn an_address_is_routable_by_its_route_and_its_interface() {
        let _t = testpf::setup();
        let _g = ip4::setup();
        let (ifp, _) = iface();
        let (other, _) = test_ifnet(b"tst0");
        let (there, away) = (v4([10, 0, 2, 2]), v4([192, 0, 2, 1]));
        let kif = testpf::kif("ipo0");
        let set = |i| *kif.pfik_ifp.get_mut(&mut *pf_lock()) = i;

        assert!(routable(&there, AF_INET, None, 0));
        assert!(!routable(&away, AF_INET, None, 0));
        assert!(!routable(&there, AF_INET, None, -1), "no such table");
        assert!(!routable(&there, 0, None, 0), "no such family");

        assert!(!routable(&there, AF_INET, Some(&kif), 0), "no interface");
        set(Some(ifp));
        assert!(routable(&there, AF_INET, Some(&kif), 0));
        assert!(!routable(&away, AF_INET, Some(&kif), 0));
        set(Some(other));
        assert!(!routable(&there, AF_INET, Some(&kif), 0), "spoofed");
        // Multipath does not make another interface's route its own.
        set_multipath(true);
        assert!(!routable(&there, AF_INET, Some(&kif), 0));
        set_multipath(false);

        // enc(4) carries what any interface routes.
        other.if_type.set(IFT_ENC);
        assert!(routable(&away, AF_INET, Some(&kif), 0));
        set(None);
    }

    /// An address of a scope always is, whatever the table has.
    #[test]
    fn an_ipv6_address_with_its_scope_is_not_looked_up() {
        let _t = testpf::setup();
        let _g = ip4::setup();
        let mut a = PfAddr::zeroed();
        a.addr8[..4].copy_from_slice(&[0xfe, 0x80, 0, 1]);
        assert!(routable(&a, AF_INET6, None, -1));
        a.addr8[0] = 0x20;
        assert!(!routable(&a, AF_INET6, None, 0));
    }

    /// The label is the route's; an address without a route has none, not even no label.
    #[test]
    fn a_route_label_is_matched_by_its_id() {
        let _t = testpf::setup();
        let _g = ip4::setup();
        iface();
        let there = v4([10, 0, 2, 15]);
        let label = |id: u32| {
            let mut aw = PfAddrWrapWire::default();
            aw.v.set_rtlabel(id);
            aw
        };
        let n = NETLOCK.read();
        let net = NetHeld::of(&n).expect("the net lock");
        let id = rtlabel_name2id(b"uplink");
        let rt = route_to(&there, AF_INET, RT_RESOLVE, 0, &net).expect("a route");
        assert!(pf_rtlabel_match(&there, AF_INET, &label(0), 0, &net));
        assert!(!pf_rtlabel_match(
            &there,
            AF_INET,
            &label(u32::from(id)),
            0,
            &net
        ));
        rt.rt_labelid.set(id);
        assert!(pf_rtlabel_match(
            &there,
            AF_INET,
            &label(u32::from(id)),
            0,
            &net
        ));
        // The operand's 32 bits, not the id's 16.
        assert!(!pf_rtlabel_match(
            &there,
            AF_INET,
            &label(u32::from(id) | 1 << 16),
            0,
            &net
        ));
        assert!(!pf_rtlabel_match(
            &v4([192, 0, 2, 1]),
            AF_INET,
            &label(0),
            0,
            &net
        ));
    }
}
/* </TESTS> */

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
//! What pf leaves on a packet for the protocols above: where a `divert-to` or `divert-reply` rule
//! gives it (`pf_find_divert`, `pf_get_divert`), whether it is for this host whatever its
//! address says (`pf_ouraddr`); and its tag and its routing table (`pf_tag_packet`).
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! None.
//!
//! ## Redesign
//! - `struct pf_divert` is the value the pcb lookups read ([`PfDivert`]), written to its tag and
//!   read from it by explicit bytes here alone, where the C casts the tag's data. So
//!   `pf_get_divert`, which gives the tag for its one caller to fill in, is [`pf_set_divert`].

use core::sync::atomic::Ordering;

use crate::net::mbuf::{Mbuf, PACKET_TAG_PF_DIVERT, PkthdrPf};
use crate::net::mbuf2::{m_tag_find, m_tag_find_mut, m_tag_get, m_tag_prepend};
use sysdefs::net::mbuf::{M_DONTWAIT, PF_TAG_DIVERTED};

/// `struct pf_divert`, what the pcb lookups read: the address (an IPv4 one in its first four bytes),
/// the port (network order), the routing domain and the type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PfDivert {
    /// `addr`.
    pub addr: [u8; 16],
    /// `port`.
    pub port: u16,
    /// `rdomain`.
    pub rdomain: u16,
    /// `type`: `PF_DIVERT_TO` or `PF_DIVERT_REPLY`.
    pub type_: u8,
}

/// The size of the tag's data: `addr`, `port`, `rdomain`, `type`.
const LEN: usize = 21;

/// `d` as its tag has it.
fn to_bytes(d: &PfDivert) -> [u8; LEN] {
    let mut b = [0; LEN];
    b[..16].copy_from_slice(&d.addr);
    b[16..18].copy_from_slice(&d.port.to_ne_bytes());
    b[18..20].copy_from_slice(&d.rdomain.to_ne_bytes());
    b[20] = d.type_;
    b
}

/// `pf_find_divert`: where the packet `m` is diverted to, if a rule said so.
pub(crate) fn pf_find_divert(m: &Mbuf) -> Option<PfDivert> {
    let b = m_tag_find(m, PACKET_TAG_PF_DIVERT, None)?.bytes();
    let mut addr = [0; 16];
    addr.copy_from_slice(&b[..16]);
    Some(PfDivert {
        addr,
        port: u16::from_ne_bytes([b[16], b[17]]),
        rdomain: u16::from_ne_bytes([b[18], b[19]]),
        type_: b[20],
    })
}

/// `pf_get_divert` and what its caller stores: `m` is diverted to `d`, and to nowhere it was
/// before. `None` without memory for the tag.
pub(crate) fn pf_set_divert(m: &mut Mbuf, d: &PfDivert) -> Option<()> {
    let b = to_bytes(d);
    if let Some(t) = m_tag_find_mut(m, PACKET_TAG_PF_DIVERT) {
        t.data_mut()[..LEN].copy_from_slice(&b);
        return Some(());
    }
    let mut t = m_tag_get(PACKET_TAG_PF_DIVERT, LEN as i32, M_DONTWAIT)?;
    t.data_mut()[..LEN].copy_from_slice(&b);
    m_tag_prepend(m, t);
    Some(())
}

/// `pf_ouraddr`: 1 for a packet that is for this host, being diverted or of a connection that a
/// socket here took; -1 when pf does not know.
pub(crate) fn pf_ouraddr(pf: &PkthdrPf) -> i32 {
    if pf.flags.get() & PF_TAG_DIVERTED != 0 {
        return 1;
    }
    let Some(sk) = pf.take_statekey() else {
        return -1;
    };
    let taken = sk.sk_inp_set.load(Ordering::Relaxed);
    pf.put_statekey(sk);
    if taken { 1 } else { -1 }
}

/// `pf_tag_packet`: the packet's pf tag, when there is one (`tag > 0`), and its routing table
/// (`rtableid >= 0`). IPsec tags with it too, whether pf runs or not (`ipsp_process_done`).
pub(crate) fn pf_tag_packet(m: &Mbuf, tag: i32, rtableid: i32) {
    if tag > 0 {
        m.m_pkthdr().pf.tag.set(tag as u16);
    }
    if let Ok(table) = u32::try_from(rtableid) {
        m.m_pkthdr().ph_rtableid.set(table);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use sysdefs::netinet::in_::IPPROTO_UDP;

    use super::*;
    use crate::net::if_::test_packet;
    use crate::net::pf::link::pf_mbuf_link_state_key;
    use crate::net::pf::pd::testpd;
    use crate::net::pf::pfvar_priv::testpf;

    /// The divert target of a packet: none, the first, and the one that replaces it, in one tag.
    #[test]
    fn a_packet_says_where_it_is_diverted_to() {
        let _s = testpd::setup();
        let mut m = test_packet(0, 60);
        assert_eq!(pf_find_divert(&m), None);
        for n in [1u8, 2] {
            let d = PfDivert {
                addr: core::array::from_fn(|i| n * 16 + i as u8),
                port: 0x1234 + u16::from(n),
                rdomain: 0x5678 + u16::from(n),
                type_: n,
            };
            assert_eq!(pf_set_divert(&mut m, &d), Some(()));
            assert_eq!(pf_find_divert(&m), Some(d));
        }
        let first = m_tag_find(&m, PACKET_TAG_PF_DIVERT, None);
        assert!(m_tag_find(&m, PACKET_TAG_PF_DIVERT, first).is_none());
    }

    /// A packet is for this host when it is diverted, or of a connection a socket here took.
    #[test]
    fn a_packet_is_ours_when_a_socket_has_it() {
        let _s = testpd::setup();
        let m = test_packet(0, 60);
        let pf = &m.m_pkthdr().pf;
        assert_eq!(pf_ouraddr(pf), -1);
        let sk = testpf::key_of(1, 2, 3, 4, 0, IPPROTO_UDP as u8);
        pf_mbuf_link_state_key(pf, sk.clone());
        assert_eq!(pf_ouraddr(pf), -1, "no socket has it");
        sk.sk_inp_set.store(true, Ordering::Relaxed);
        assert_eq!(pf_ouraddr(pf), 1);
        sk.sk_inp_set.store(false, Ordering::Relaxed);
        assert_eq!(pf_ouraddr(pf), -1);
        assert!(pf.take_statekey().is_some(), "the packet's still");
        pf.flags.set(PF_TAG_DIVERTED);
        assert_eq!(pf_ouraddr(pf), 1);
    }

    #[test]
    fn a_packet_takes_the_tag_and_the_table_it_is_given() {
        let _g = crate::net::mbuf::tests::setup();
        let m = test_packet(0, 60);
        let ph = m.m_pkthdr();
        let now = || (ph.pf.tag.get(), ph.ph_rtableid.get());
        assert_eq!(now(), (0, 0));
        // (tag, table, what the header holds then): no tag and no table change nothing.
        for (tag, table, want) in [
            (0, -1, (0, 0)),
            (7, -1, (7, 0)),
            (0, 3, (7, 3)),
            (-1, 0, (7, 0)),
            (65535, 255, (65535, 255)),
        ] {
            pf_tag_packet(&m, tag, table);
            assert_eq!(now(), want, "{tag} {table}");
        }
    }
}
/* </TESTS> */

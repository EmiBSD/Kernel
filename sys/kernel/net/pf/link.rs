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
//! The references a packet header holds for pf (`pf.c`'s `pf_mbuf_*`, N8.5g0): the state key
//! the packet matched on its way into the stack (`pkthdr_pf.statekey`) and the pcb of the
//! socket a packet leaves from (`pkthdr_pf.inp`), each linked once and unlinked once.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - `pf_state_key_unref`'s three `KASSERT`s, on a key whose last reference goes, are made
//!   neither by an unlink here nor by the header's drop: `kernel::net::pf::state`'s
//!   `## Deviations` says what stands in their place.
//! - [`pf_pkt_addr_changed`] serves `pf_find_state` alone until **the commit that first links a
//!   typed word**. The C clears both words before a packet reaches a driver's queue
//!   (`if_enqueue` and `if_vinput`, `net/if.c:772` and `:1102`) and where its addresses change.
//!   The kernel's six places (two in `kernel::net::if_`, one each in `kernel::netinet6::icmp6`,
//!   `kernel::netinet::ip_ipip`, `kernel::netinet::ipsec_output` and `kernel::net::if_wg`) call
//!   the `Pf` leg `pkt_addr_changed`, whose `bsd` body sees
//!   the raw words alone. A typed word would pass it and reach the driver, which would free the
//!   packet at `IPL_NET` and may give a last pcb or key back to a pool of `IPL_SOFTNET` there.
//!   Nothing links one yet. That commit puts at the six places, in the leg's stead, this
//!   function (and calls the leg for the raw words until N8.7), with a test that a packet given
//!   to a driver's queue names nothing.
//! - The links between a key and a pcb (`pf_state_key_link_inpcb`, `pf_inp_link` and the rest
//!   of `pf.c`'s `inp_pf_sk` functions) stay `bsd`'s until their slice.
//!
//! ## Redesign
//! - The functions take the header's pf part, not the mbuf (`m_dup_pkthdr` and the header's
//!   drop hold a header), and a link consumes the caller's counted handle: the C's
//!   `pf_state_key_ref` and `in_pcbref` are the caller's clone, so one that is done with its own
//!   handle gives it without a count. An unlink drops the handle, where the C clears the word and
//!   calls `pf_state_key_unref` or `in_pcbunref`.
//! - The `KASSERT` that the word is empty is `HandleWord::put`'s check, made in every build
//!   (the C's under `DIAGNOSTIC`): a link over a reference would lose it.
//! - A header that goes needs no call: its words drop what they hold (the C's
//!   `pf_mbuf_unlink_*` in `m_free` and `m_clearhdr`, `kernel::net::mbuf`'s `PkthdrPf`).
//! - The pcb is a `ThinArc`: a pcb is `Inpcb<G>`, and the mbuf is not generic over the glue.

use hal::mem::pool::ThinArc;

use crate::net::mbuf::PkthdrPf;
use crate::net::pf::pfvar_priv::PfStateKeyRef;

/// `pf_mbuf_link_state_key`: the packet names the state key `sk` (the caller's reference, the
/// packet's from here on); it names none yet (`panic(9)`).
pub fn pf_mbuf_link_state_key(pf: &PkthdrPf, sk: PfStateKeyRef) {
    pf.put_statekey(sk);
}

/// `pf_mbuf_unlink_state_key`: the packet's state key, if it names one, let go.
pub fn pf_mbuf_unlink_state_key(pf: &PkthdrPf) {
    drop(pf.take_statekey());
}

/// `pf_mbuf_link_inpcb`: the packet names the pcb `inp`, as [`pf_mbuf_link_state_key`].
pub fn pf_mbuf_link_inpcb(pf: &PkthdrPf, inp: ThinArc) {
    pf.put_inp(inp);
}

/// `pf_mbuf_unlink_inpcb`: the packet's pcb, if it names one, let go.
pub fn pf_mbuf_unlink_inpcb(pf: &PkthdrPf) {
    drop(pf.take_inp());
}

/// `pf_pkt_addr_changed`: called whenever what addresses the packet (an address, a port, its
/// protocol) has changed: it names no state key and no pcb any more.
pub fn pf_pkt_addr_changed(pf: &PkthdrPf) {
    pf_mbuf_unlink_state_key(pf);
    pf_mbuf_unlink_inpcb(pf);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::panic::AssertUnwindSafe;
    use core::sync::atomic::Ordering;
    use std::panic::catch_unwind;

    use hal::mem::pool::PoolArc;

    use super::*;
    use crate::net::mbuf::{
        M_DONTWAIT, M_PKTHDR, MT_DATA, MbufBox, m_dup_pkthdr, m_get, m_gethdr, m_move_hdr,
        m_move_pkthdr, m_removehdr, m_resethdr,
    };
    use crate::net::pf::pfvar_priv::testpf;
    use crate::net::pf_hooks;
    use crate::netinet::in_pcb::{Inpcb, InpcbRef, testinet};

    type G = testinet::G;

    /// The references to a key and to a pcb.
    fn counts(sk: &PfStateKeyRef, inp: &InpcbRef<G>) -> (usize, usize) {
        (PoolArc::count(sk), PoolArc::count(inp))
    }

    /// A packet that names `sk` and `inp`.
    fn linked(sk: &PfStateKeyRef, inp: &InpcbRef<G>) -> MbufBox {
        let m = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
        pf_mbuf_link_state_key(&m.m_pkthdr().pf, sk.clone());
        pf_mbuf_link_inpcb(&m.m_pkthdr().pf, ThinArc::new(inp.clone()));
        m
    }

    /// The C's four points (`m_free`, `m_clearhdr` in `m_removehdr` and `m_resethdr`,
    /// `m_dup_pkthdr`, `M_MOVE_HDR`), over a real pcb and a real key: one count a link, one a
    /// copy, none for a move, and each given back once. `bsd`'s legs are asked nothing.
    #[test]
    fn a_header_s_references_follow_it_and_go_once() {
        let _turn = testpf::setup();
        let (_g, _p) = testinet::setup();
        let legs = pf_hooks::testpf::register();
        let asked = || {
            (
                legs.links.load(Ordering::Relaxed),
                legs.unlinks.load(Ordering::Relaxed),
            )
        };
        let before = asked();
        let (so, inp) = testinet::pcb(testinet::table(16));
        let sk = testpf::key(1, 2, 3, 4, 5);
        let (k0, i0) = counts(&sk, &inp);
        let more = |n: usize| (k0 + n, i0 + n);

        // Linked, and unlinked one at a time; an unlink of nothing does nothing.
        let mut m = linked(&sk, &inp);
        assert_eq!(counts(&sk, &inp), more(1));
        let pf = &m.m_pkthdr().pf;
        assert_eq!((pf.raw_statekey(), pf.raw_inp()), (0, 0), "no raw word");
        pf_mbuf_unlink_state_key(pf);
        assert_eq!(counts(&sk, &inp), (k0, i0 + 1));
        pf_mbuf_unlink_state_key(pf);
        pf_mbuf_unlink_inpcb(pf);
        pf_mbuf_unlink_inpcb(pf);
        assert_eq!(counts(&sk, &inp), more(0));
        pf_mbuf_link_state_key(pf, sk.clone());
        pf_mbuf_link_inpcb(pf, ThinArc::new(inp.clone()));

        // m_dup_pkthdr: one count each; the copy names the same two objects.
        let mut d = m_get(M_DONTWAIT, MT_DATA).expect("an mbuf");
        m_dup_pkthdr(&mut d, &m, M_DONTWAIT).expect("duplicated");
        assert_eq!(counts(&sk, &inp), more(2));
        let (dk, di) = (
            d.m_pkthdr().pf.take_statekey().expect("the key"),
            d.m_pkthdr().pf.take_inp().expect("the pcb"),
        );
        assert!(PoolArc::ptr_eq(&dk, &sk));
        let di = di.downcast::<Inpcb<G>>().ok().expect("this glue's pcb");
        assert!(PoolArc::ptr_eq(&di, &inp));
        pf_mbuf_link_state_key(&d.m_pkthdr().pf, dk);
        pf_mbuf_link_inpcb(&d.m_pkthdr().pf, ThinArc::new(di));
        assert_eq!(counts(&sk, &inp), more(2));

        // m_dup_pkthdr over a header that held references: the old header's go first.
        let mut e = linked(&sk, &inp);
        assert_eq!(counts(&sk, &inp), more(3));
        m_dup_pkthdr(&mut e, &m, M_DONTWAIT).expect("duplicated");
        assert_eq!(counts(&sk, &inp), more(3));

        // M_MOVE_HDR and M_MOVE_PKTHDR move them, no count; the mbuf left behind has none.
        let mut n = m_get(M_DONTWAIT, MT_DATA).expect("an mbuf");
        m_move_pkthdr(&mut n, &mut m);
        assert!(m.pkthdr().is_none());
        drop(m);
        let mut o = m_get(M_DONTWAIT, MT_DATA).expect("an mbuf");
        m_move_hdr(&mut o, &mut n);
        drop(n);
        assert_eq!(counts(&sk, &inp), more(3));

        // m_clearhdr's two callers, then m_free.
        m_removehdr(&mut o);
        assert_eq!(o.m_flags().get() & M_PKTHDR, 0);
        assert_eq!(counts(&sk, &inp), more(2));
        drop(o);
        m_resethdr(&mut d);
        assert_eq!(counts(&sk, &inp), more(1));
        assert!(d.m_pkthdr().pf.take_statekey().is_none());
        assert!(d.m_pkthdr().pf.take_inp().is_none());
        drop(d);
        drop(e);
        assert_eq!(counts(&sk, &inp), more(0));

        // The pcb of a socket that closed lives on while a packet names it.
        let last = linked(&sk, &inp);
        testinet::release(so, inp);
        let inp = last.m_pkthdr().pf.take_inp().expect("still named");
        let inp = inp.downcast::<Inpcb<G>>().ok().expect("this glue's pcb");
        assert_eq!(PoolArc::count(&inp), 1, "by the packet alone");
        drop((last, inp));
        assert_eq!(PoolArc::count(&sk), k0);
        assert_eq!(asked(), before, "bsd's legs serve bsd's words alone");
    }

    /// A packet whose addresses changed names neither key nor pcb any more, and keeps the rest;
    /// a word of `bsd`'s pf is not the kernel's to clear.
    #[test]
    fn a_packet_of_new_addresses_names_nothing() {
        let _turn = testpf::setup();
        let (_g, _p) = testinet::setup();
        let (so, inp) = testinet::pcb(testinet::table(16));
        let sk = testpf::key(1, 2, 3, 4, 5);
        let base = counts(&sk, &inp);
        let m = linked(&sk, &inp);
        let pf = &m.m_pkthdr().pf;
        pf.tag.set(6);
        pf_pkt_addr_changed(pf);
        assert_eq!(counts(&sk, &inp), base);
        assert!(pf.take_statekey().is_none() && pf.take_inp().is_none());
        assert_eq!(pf.tag.get(), 6);
        pf_pkt_addr_changed(pf);
        drop(m);
        testinet::release(so, inp);
    }

    /// `KASSERT(m->m_pkthdr.pf.statekey == NULL)` and its twin: a second link is refused,
    /// over the kernel's reference or over a word of `bsd`'s pf, and loses neither.
    #[test]
    fn a_header_is_linked_once() {
        let _turn = testpf::setup();
        let (_g, _p) = testinet::setup();
        let key = pf_hooks::testpf::key();
        let (so, inp) = testinet::pcb(testinet::table(16));
        let sk = testpf::key(1, 2, 3, 4, 5);
        let base = counts(&sk, &inp);
        let m = linked(&sk, &inp);
        let pf = &m.m_pkthdr().pf;
        let refused = |f: &dyn Fn()| catch_unwind(AssertUnwindSafe(f)).is_err();
        assert!(refused(&|| pf_mbuf_link_state_key(pf, sk.clone())));
        assert!(refused(&|| pf_mbuf_link_inpcb(
            pf,
            ThinArc::new(inp.clone())
        )));
        // Nor may bsd's pf write its word, 0 or an address, over a handle.
        for w in [0, 0x1000] {
            assert!(refused(&|| pf.set_raw_statekey(key, w)));
            assert!(refused(&|| pf.set_raw_inp(key, w)));
        }
        assert_eq!(counts(&sk, &inp), (base.0 + 1, base.1 + 1));
        pf_mbuf_unlink_state_key(pf);
        pf_mbuf_unlink_inpcb(pf);
        // A word of bsd's pf in the header: not the kernel's to unlink, nor to link over.
        pf.set_raw_statekey(key, 0x1000);
        pf.set_raw_inp(key, 0x2000);
        pf_mbuf_unlink_state_key(pf);
        pf_mbuf_unlink_inpcb(pf);
        assert_eq!((pf.raw_statekey(), pf.raw_inp()), (0x1000, 0x2000));
        assert!(refused(&|| pf_mbuf_link_state_key(pf, sk.clone())));
        assert!(refused(&|| pf_mbuf_link_inpcb(
            pf,
            ThinArc::new(inp.clone())
        )));
        drop(m);
        assert_eq!(counts(&sk, &inp), base);
        testinet::release(so, inp);
    }
}
/* </TESTS> */

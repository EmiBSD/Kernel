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
//! What ties a packet, a state key and the pcb of a socket together (`pf.c`'s `pf_mbuf_*`, N8.5g0,
//! and its `inp_pf_sk` functions, N8.5g2): the references a packet header holds for pf, the state
//! key the packet matched on its way into the stack (`pkthdr_pf.statekey`) and the pcb of the
//! socket it leaves from (`pkthdr_pf.inp`); and the link of a key and a pcb to each other, by
//! which a connection's next packet finds its socket, or its state, with no lookup.
//!
//! Upstream: sys/net/pf.c @ 3ce1f3f79392
//! LZ: sys/net/pf.rs@e8249449d905
//!
//! ## Deviations
//! - `pf_state_key_unref`'s three `KASSERT`s, on a key whose last reference goes, are made
//!   neither by an unlink here nor by the header's drop: `kernel::net::pf::state`'s
//!   `## Deviations` says what stands in their place.
//! - A key that left the state table while a pcb was being linked to it is not linked: the link is
//!   made and the key looked at again, and [`pf_state_key_unlink_inpcb`] looks for a link after the
//!   key was marked. The C links it all the same (`pf.c:8885-8890`), and when the socket has closed
//!   meanwhile too, the key and the pcb hold each other for ever (docs/OPENBSD_BUGS.md, 865).
//! - A pcb that is linked to the key of another connection than its packet's forgets it
//!   ([`pf_inp_with_key`]); the C takes the state of the key it is linked to, whatever the packet
//!   (`pf.c:1440-1450`; 865).
//! - Nothing here is called by the running stack before N8.7: a pcb's word is `bsd`'s until then
//!   (docs/SCAFFOLDING.md), so the functions take the slot, or a type that has one ([`PfInp`]).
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
//! - A key and its pcb hold a counted handle of each other, as in the C: the pcb's half is an
//!   `ArcSlot` bound to [`PF_INP`], the key's a [`PfInpLink`], the pcb's erased handle beside the
//!   way to its slot, since a key does not know the pcb's type and has to empty both halves. The
//!   cycle ends when either side goes: the socket closes ([`pf_inp_unlink`]) or the key leaves the
//!   state table ([`pf_state_key_unlink_inpcb`]). Both halves are taken under the mutex and let go
//!   after it.
//! - Both counts are taken under the mutex, once the two halves are known to be empty, as the C's.
//! - The functions that a closing socket calls take its slot, not the pcb: they need no more, and
//!   the pcb's own handle stays its caller's.
//! - [`pf_inp_with_key`] is `pf_find_state`'s look at the pcb's key (`pf.c:1440-1462`): the key is
//!   lent under the mutex and what is asked of it is asked there. The C lets the mutex go and uses
//!   the key by the state lock, which keeps it in the table; here that would cost a count of the key
//!   for every packet a socket sends. The mutex is held for the walk of the key's states, most often
//!   one, instead; it is taken as many times as in the C.

use core::sync::atomic::{Ordering, fence};

use hal::mem::pool::{AnyArc, ArcSlot, Homed, PoolArc, ThinArc};
use hal::sync::mutex::MutexedGuard;
use sysdefs::net::pfvar::{
    PF_DIVERT_REPLY, PF_DIVERT_TO, PF_PEER_BOTH, PF_SK_STACK, PF_SK_WIRE, PFSTATE_INP_UNLINKED,
    PFTM_TCP_CLOSED,
};
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::tcp_fsm::{TCPS_FIN_WAIT_2, TCPS_TIME_WAIT};

use crate::assert::kassert;
use crate::net::mbuf::PkthdrPf;
use crate::net::pf::pfvar::PfStatePeer;
use crate::net::pf::pfvar_priv::{PF_INP, PfState, PfStateKey, PfStateKeyRef, pf_lock};
use crate::net::pf::purge::pf_remove_state;
use crate::net::pf::state::{
    PfStateKeyCmp, pf_set_protostate, pf_state_key_isvalid, pf_update_state_timeout,
};
use crate::time::tc::getuptime;

/// What pf asks of the pcb type: the slot of the state key it is linked to (`inp_pf_sk`, \[L\]
/// [`PF_INP`]). A pcb is a pool's item (`Homed`), so a link can count one more handle of it.
pub trait PfInp: Homed {
    /// `inp_pf_sk`.
    fn inp_pf_sk(&self) -> &ArcSlot<PfStateKey>;
}

/// A key's half of its link to a pcb (`sk_inp`): a counted handle of the pcb, its type erased, and
/// how to come from it to the pcb's half.
pub struct PfInpLink {
    inp: AnyArc,
    slot: fn(&AnyArc) -> Option<&ArcSlot<PfStateKey>>,
}

impl PfInpLink {
    /// The link to `inp`.
    fn new<I: PfInp>(inp: PoolArc<I>) -> Self {
        Self {
            inp: PoolArc::erase(inp),
            slot: |inp| inp.downcast_ref::<I>().map(I::inp_pf_sk),
        }
    }

    /// The pcb's `inp_pf_sk`.
    fn slot(&self) -> Option<&ArcSlot<PfStateKey>> {
        (self.slot)(&self.inp)
    }
}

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

/// The packet's state key if it is one of the state table; one that left it is let go.
fn valid_statekey(pf: &PkthdrPf) -> Option<PfStateKeyRef> {
    pf.take_statekey()
        .filter(|sk| pf_state_key_isvalid(Some(sk)))
}

/// `pf_inp_lookup`: the pcb that the packet's state key is linked to, a handle more of it for the
/// caller, who names its type (`AnyArc::downcast_ref`). `None` when the packet names no key of the
/// state table (one that left it is let go) and when no socket took its connection yet.
pub fn pf_inp_lookup(pf: &PkthdrPf) -> Option<AnyArc> {
    let sk = valid_statekey(pf)?;
    let mut inp = None;
    if sk.sk_inp_set.load(Ordering::Relaxed) {
        let g = PF_INP.lock();
        inp = sk.sk_inp.get(&g).as_ref().map(|link| link.inp.clone());
    }
    pf.put_statekey(sk);
    inp
}

/// `pf_inp_link`: the socket of `inp` takes the packet, so the state key that the packet matched is
/// linked to it, for the connection's next packets; the packet's own key has done its work and is
/// let go.
pub fn pf_inp_link<I: PfInp>(pf: &PkthdrPf, inp: &I) {
    // No lock of pf's is wanted: at worst the key leaves the table now, and is not linked.
    if let Some(sk) = valid_statekey(pf) {
        pf_state_key_link_inpcb(&sk, inp);
    }
}

/// `pf_state_key_link_inpcb`: `sk` and `inp` linked to each other, unless one of them is linked
/// already, to the other or not, or `sk` left the state table.
pub fn pf_state_key_link_inpcb<I: PfInp>(sk: &PfStateKey, inp: &I) {
    if sk.sk_inp_set.load(Ordering::Relaxed) {
        return;
    }
    let slot = inp.inp_pf_sk();
    let mut g = PF_INP.lock();
    if slot.get(&g).is_some() || sk.sk_inp.get(&g).is_some() {
        return;
    }
    // Both are items of their pools, so both handles are there.
    let (Some(key), Some(inp)) = (PoolArc::from_ref(sk), PoolArc::from_ref(inp)) else {
        return;
    };
    let set = slot.set_if_none(&g, key);
    kassert!(set.is_ok());
    *sk.sk_inp.get_mut(&mut g) = Some(PfInpLink::new(inp));
    sk.sk_inp_set.store(true, Ordering::Relaxed);

    // Either this sees that the key was taken off the table, or pf_state_key_unlink_inpcb, which
    // is called after that, sees the link: each stores, passes its fence, then loads.
    fence(Ordering::SeqCst);
    if !pf_state_key_isvalid(Some(sk)) {
        let gone = unlink(&mut g, slot);
        drop(g);
        drop(gone);
    }
}

/// The two halves of a link, taken from both sides.
type Unlinked = (Option<PfStateKeyRef>, Option<PfInpLink>);

/// Empties `slot` and the key it names, whose link must be to this slot's pcb (the C's
/// `KASSERT(sk->sk_inp == inp)`). What is returned is dropped with the mutex released: the last
/// handle of either side may go with it.
fn unlink(g: &mut MutexedGuard<'_, ()>, slot: &ArcSlot<PfStateKey>) -> Unlinked {
    let Some(sk) = slot.take(g) else {
        return (None, None);
    };
    let link = sk.sk_inp.get_mut(g).take();
    sk.sk_inp_set.store(false, Ordering::Relaxed);
    let there = link.as_ref().and_then(PfInpLink::slot);
    kassert!(there.is_some_and(|s| core::ptr::eq(s, slot)));
    (Some(sk), link)
}

/// `pf_inp_unlink`: the pcb whose half is `slot` is going away, or its connection ends: its key and
/// it forget each other.
///
/// A closing pcb finds its slot empty without the mutex, and nobody fills it then. Both callers,
/// `in_pcbdetach` (a close) and `in_pcbdisconnect` (`connect(2)` to another peer too), hold the net
/// lock shared and the socket's `so_lock`; and so does who would link the pcb: TCP's input
/// ([`pf_inp_link`]) and every sender, whose packet pf links on its way out, and UDP's input, which
/// takes `so_lock` for it and sees that the pcb is still the datagram's (`udp_usrreq.rs`). The C's
/// `udp_input` holds the net lock shared alone (`udp_usrreq.c:617`), so its link can come after the
/// unlink: a pcb that closed or that has another peer by then keeps the old connection's key
/// (docs/OPENBSD_BUGS.md, 865).
///
/// A packet that waited, for pfsync(4) or an SA, is sent later by a thread that has no socket. A
/// link that it makes to a closed pcb lasts until the key leaves the state table, which every key
/// does ([`pf_state_key_unlink_inpcb`]); one to a pcb with another peer, until that sends its next
/// packet ([`pf_inp_with_key`]).
pub fn pf_inp_unlink(slot: &ArcSlot<PfStateKey>) {
    if slot.is_empty() {
        return;
    }
    let mut g = PF_INP.lock();
    let gone = unlink(&mut g, slot);
    drop(g);
    drop(gone);
}

/// `pf_state_key_unlink_inpcb`: `sk` left the state table (it is marked): its pcb, if a socket took
/// its connection, and it forget each other. A pcb that is being linked now sees the mark
/// ([`pf_state_key_link_inpcb`]).
pub fn pf_state_key_unlink_inpcb(sk: &PfStateKey) {
    fence(Ordering::SeqCst);
    if !sk.sk_inp_set.load(Ordering::Relaxed) {
        return;
    }
    let mut g = PF_INP.lock();
    let link = sk.sk_inp.get_mut(&mut g).take();
    sk.sk_inp_set.store(false, Ordering::Relaxed);
    let back = link
        .as_ref()
        .and_then(PfInpLink::slot)
        .and_then(|slot| slot.take(&mut g));
    kassert!(
        link.is_none()
            || back
                .as_ref()
                .is_some_and(|k| core::ptr::eq(&raw const **k, sk))
    );
    drop(g);
    drop(back);
    drop(link);
}

/// `pf_find_state`'s question to the pcb a packet leaves from (`pf.c:1440-1462`): what `f` says of
/// the key that `slot` names, asked under the mutex. `None` when the pcb is linked to no key, or to
/// one that left the state table or is not the packet's, `key`, which it then forgets.
///
/// The C does not compare: a packet to one peer then passes by the state of another
/// (docs/OPENBSD_BUGS.md, 865).
pub(super) fn pf_inp_with_key<R>(
    slot: &ArcSlot<PfStateKey>,
    key: &PfStateKeyCmp,
    f: impl FnOnce(&PfStateKey) -> R,
) -> Option<R> {
    let mut g = PF_INP.lock();
    let sk = slot.get(&g)?;
    if pf_state_key_isvalid(Some(sk)) && key.order(sk).is_eq() {
        return Some(f(sk));
    }
    let gone = unlink(&mut g, slot);
    drop(g);
    drop(gone);
    None
}

/// `pf_remove_divert_state`: the socket whose pcb's half is `slot` closes, or its connection ends:
/// the state that brought it its packets, if a `divert-to` or `divert-reply` rule made it, is
/// removed. One of a TCP connection with a translated address stays for `tcp.closed` instead, so
/// that its port is not taken again at once, and matches no packet.
///
/// `PF_LOCK` and the state lock are taken here; the caller holds neither. An empty slot is left with
/// no lock taken: who could be filling it, [`pf_inp_unlink`] says, and the state then ends by its
/// timeout.
pub fn pf_remove_divert_state(slot: &ArcSlot<PfStateKey>) {
    if slot.is_empty() {
        return;
    }
    let g = PF_INP.lock();
    let sk = slot.get(&g).and_then(PoolArc::from_ref);
    drop(g);
    let Some(sk) = sk else {
        return;
    };

    let mut pf = pf_lock();
    let mut w = pf.state_write();
    let is_sk =
        |st: &PfState, side: usize| st.key[side].get().is_some_and(|k| PoolArc::ptr_eq(k, &sk));
    let diverted = |st: &PfState| {
        is_sk(st, PF_SK_STACK)
            && [PF_DIVERT_TO, PF_DIVERT_REPLY].contains(&st.rule.wire.divert.type_)
    };
    let mut states = sk.sk_states.get(&*w).iter().map(|si| &si.si_st);
    let Some(st) = states.find(|st| diverted(st)).cloned() else {
        return;
    };
    if i32::from(sk.proto) != IPPROTO_TCP || is_sk(&st, PF_SK_WIRE) {
        pf_remove_state(&mut w, &st);
        return;
    }
    let open = |peer: &PfStatePeer| i32::from(peer.state.get()) < TCPS_FIN_WAIT_2;
    if open(&st.src) || open(&st.dst) {
        pf_set_protostate(&st, PF_PEER_BOTH, TCPS_TIME_WAIT as u8);
        pf_update_state_timeout(&st, PFTM_TCP_CLOSED as u8);
        st.expire.set(getuptime() as i32);
    }
    st.or_state_flags(&w, PFSTATE_INP_UNLINKED);
}

/// The host tests' pcb: a pool's item that holds the key's slot as the kernel's pcb will.
#[cfg(test)]
pub(crate) mod testinp {
    use hal::cpu::intr::IPL_SOFTNET;
    use hal::mem::pool::{ArcSlot, PR_NOWAIT, PoolArc, PoolHome, TypedPool};
    use sysdefs::base::errno::Errno;

    use super::{PfInp, pf_inp_unlink, pf_remove_divert_state};
    use crate::net::pf::pfvar_priv::PfStateKey;

    /// A pcb of the tests.
    pub(crate) struct TestInp {
        home: PoolHome<TestInp>,
        inp_pf_sk: ArcSlot<PfStateKey>,
    }

    hal::pool_home!(TestInp, home);

    impl PfInp for TestInp {
        fn inp_pf_sk(&self) -> &ArcSlot<PfStateKey> {
            &self.inp_pf_sk
        }
    }

    /// The tests' pcbs, a pool made once for the process.
    pub(crate) static POOL: TypedPool<TestInp> = TypedPool::new();

    /// A pcb linked to nothing; its caller holds pf's turn.
    pub(crate) fn inp() -> PoolArc<TestInp> {
        assert!(matches!(
            POOL.init_recorded(IPL_SOFTNET, 0, "testinp"),
            Ok(()) | Err(Errno::EBUSY)
        ));
        let new = || TestInp {
            home: PoolHome::new(),
            inp_pf_sk: ArcSlot::new(),
        };
        POOL.get_homed(PR_NOWAIT, new).expect("a pcb")
    }

    /// The end of a socket, in the one order that ends its pcb (`in_pcbdetach`): the diverted
    /// state, the link, then the socket's own handle.
    pub(crate) fn detach(inp: PoolArc<TestInp>) {
        pf_remove_divert_state(&inp.inp_pf_sk);
        pf_inp_unlink(&inp.inp_pf_sk);
        drop(inp);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::panic::AssertUnwindSafe;
    use core::sync::atomic::Ordering;
    use std::panic::catch_unwind;

    use hal::mem::pool::PoolArc;

    use sysdefs::net::pfvar::{PF_DIVERT_NONE, PF_DIVERT_PACKET, PfRuleWire};
    use sysdefs::netinet::tcp_fsm::TCPS_ESTABLISHED;

    use super::testinp::{self, TestInp};
    use super::*;
    use crate::net::if_::tests::setup as if_setup;
    use crate::net::if_::{if_enqueue, if_vinput, test_ifnet, test_packet};
    use crate::net::ifq::{ifiq_len, ifq_len};
    use crate::net::mbuf::tests::setup as mbuf_setup;
    use crate::net::mbuf::{
        M_DONTWAIT, M_PKTHDR, MT_DATA, MbufBox, m_dup_pkthdr, m_get, m_gethdr, m_move_hdr,
        m_move_pkthdr, m_removehdr, m_resethdr,
    };
    use crate::net::pf::pfvar::PFI_ALL;
    use crate::net::pf::pfvar_priv::{PF_STATE_KEY_PL, PfStateRef, testpf};
    use crate::net::pf::purge::teststate;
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

    /// A state of `rule` on `wire` and `stack`, in the state table.
    fn inserted(rule: PfRuleWire, wire: &PfStateKeyRef, stack: &PfStateKeyRef) -> PfStateRef {
        let rule = testpf::rule_of(rule, |_| {});
        let all = PFI_ALL.get().expect("the fixture's").clone();
        let st = teststate::state(&all, &rule, None, &[], 60);
        teststate::insert(&st, wire.clone(), stack.clone()).expect("inserted");
        st
    }

    /// A key of its own state in the state table.
    fn key_of_a_state(port: u16) -> PfStateKeyRef {
        let sk = testpf::key(1, port, 3, 4, 5);
        drop(inserted(PfRuleWire::zeroed(), &sk, &sk));
        sk
    }

    /// The key that `inp` is linked to.
    fn key_of(inp: &TestInp) -> Option<PfStateKeyRef> {
        inp.inp_pf_sk()
            .get(&PF_INP.lock())
            .and_then(PoolArc::from_ref)
    }

    /// A packet that matched `sk`.
    fn matched(sk: &PfStateKeyRef) -> MbufBox {
        let m = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
        pf_mbuf_link_state_key(&m.m_pkthdr().pf, sk.clone());
        m
    }

    /// The pcb that `pf_inp_lookup` answers for a packet that matched `sk`, which it still names.
    fn looked_up(sk: &PfStateKeyRef) -> Option<PoolArc<TestInp>> {
        let m = matched(sk);
        let pf = &m.m_pkthdr().pf;
        let inp = pf_inp_lookup(pf);
        assert!(PoolArc::ptr_eq(&pf.take_statekey().expect("kept"), sk));
        PoolArc::from_ref(inp?.downcast_ref::<TestInp>().expect("the tests' pcb"))
    }

    /// A connection's first packet links its key and the pcb of the socket that took it, one
    /// count of each; the next ones find that pcb. Neither is linked twice, and either side ends
    /// the link, whole.
    #[test]
    fn a_key_and_a_pcb_are_linked_once_and_part_from_either_side() {
        let _turn = teststate::setup();
        let _g = mbuf_setup();
        let (sk, other) = (key_of_a_state(1), key_of_a_state(2));
        let (inp, late) = (testinp::inp(), testinp::inp());
        let counts = || (PoolArc::count(&sk), PoolArc::count(&inp));
        let (k0, others) = (counts().0, PoolArc::count(&other));
        let link = |sk: &PfStateKeyRef, inp: &PoolArc<TestInp>| {
            let m = matched(sk);
            pf_inp_link(&m.m_pkthdr().pf, &**inp);
            assert!(m.m_pkthdr().pf.take_statekey().is_none(), "let go");
        };

        assert!(looked_up(&sk).is_none());
        link(&sk, &inp);
        assert_eq!(counts(), (k0 + 1, 2));
        assert!(PoolArc::ptr_eq(&key_of(&inp).expect("linked"), &sk));
        assert!(PoolArc::ptr_eq(&looked_up(&sk).expect("linked"), &inp));
        // Again, another pcb to the same key, another key to the same pcb: nothing changes.
        link(&sk, &inp);
        link(&sk, &late);
        link(&other, &inp);
        assert_eq!(counts(), (k0 + 1, 2));
        assert_eq!((PoolArc::count(&other), PoolArc::count(&late)), (others, 1));
        assert!(key_of(&late).is_none() && looked_up(&other).is_none());

        // The socket's side; a second time there is nothing.
        pf_inp_unlink(inp.inp_pf_sk());
        pf_inp_unlink(inp.inp_pf_sk());
        assert_eq!(counts(), (k0, 1));
        assert!(looked_up(&sk).is_none() && key_of(&inp).is_none());
        // The key is free for the pcb that came second.
        link(&sk, &late);
        assert!(PoolArc::ptr_eq(&looked_up(&sk).expect("linked"), &late));
        pf_state_key_unlink_inpcb(&sk);
        pf_state_key_unlink_inpcb(&sk);
        assert_eq!((counts().0, PoolArc::count(&late)), (k0, 1));
        assert!(key_of(&late).is_none());
        teststate::end_all();
    }

    /// The key's last state goes, under `PF_LOCK` and the state lock, `pf_inp_mtx` taken inside
    /// them: the key leaves the table and its pcb forgets it. A packet that still names such a key
    /// lets it go, finds no pcb by it, and links none to it.
    #[test]
    fn a_key_that_leaves_the_table_leaves_its_pcb() {
        let _turn = teststate::setup();
        let _g = mbuf_setup();
        let (keys, inp) = (PF_STATE_KEY_PL.nout(), testinp::inp());
        let sk = testpf::key(1, 2, 3, 4, 5);
        let st = inserted(PfRuleWire::zeroed(), &sk, &sk);
        pf_state_key_link_inpcb(&sk, &*inp);
        assert_eq!(PoolArc::count(&inp), 2);
        let (looks, links) = (matched(&sk), matched(&sk));

        teststate::remove(&st);
        assert!(!pf_state_key_isvalid(Some(&sk)));
        assert_eq!(PoolArc::count(&inp), 1);
        assert!(key_of(&inp).is_none());

        let left = PoolArc::count(&sk);
        assert!(pf_inp_lookup(&looks.m_pkthdr().pf).is_none());
        pf_inp_link(&links.m_pkthdr().pf, &*inp);
        assert_eq!(PoolArc::count(&sk), left - 2, "both packets let it go");
        // It left between the packet's look and the link (OPENBSD_BUGS 865).
        pf_state_key_link_inpcb(&sk, &*inp);
        assert_eq!((PoolArc::count(&sk), PoolArc::count(&inp)), (left - 2, 1));
        assert!(key_of(&inp).is_none() && !sk.sk_inp_set.load(Ordering::Relaxed));
        drop((st, sk));
        teststate::end_all();
        assert_eq!(PF_STATE_KEY_PL.nout(), keys);
    }

    /// A pcb is freed with its socket's handle when the link went first, as `in_pcbdetach` has it.
    /// A handle dropped before leaves the pcb to its key, until the key goes.
    #[test]
    fn a_socket_unlinks_its_pcb_before_it_lets_it_go() {
        let _turn = teststate::setup();
        let sk = key_of_a_state(1);
        let k0 = PoolArc::count(&sk);
        drop(testinp::inp());
        let free = testinp::POOL.nout();
        let inp = testinp::inp();
        pf_state_key_link_inpcb(&sk, &*inp);
        testinp::detach(inp);
        assert_eq!((testinp::POOL.nout(), PoolArc::count(&sk)), (free, k0));

        let inp = testinp::inp();
        pf_state_key_link_inpcb(&sk, &*inp);
        drop(inp);
        assert_eq!(testinp::POOL.nout(), free + 1, "the key's");
        teststate::end_all();
        assert_eq!(testinp::POOL.nout(), free);
    }

    /// `pf_inp_with_key`: a key of the table that is the packet's is lent; one that left it is
    /// forgotten by the pcb, and so is that of another connection.
    #[test]
    fn a_pcb_lends_its_key_while_it_is_in_the_table() {
        let _turn = teststate::setup();
        let sk = key_of_a_state(1);
        let inp = testinp::inp();
        let of = |port| PfStateKeyCmp {
            addr: sk.addr,
            port: [port, sk.port[1]],
            rdomain: sk.rdomain,
            hash: sk.hash,
            af: sk.af,
            proto: sk.proto,
        };
        let port = || pf_inp_with_key(inp.inp_pf_sk(), &of(1), |sk| sk.port[0]);
        assert_eq!(port(), None);
        pf_state_key_link_inpcb(&sk, &*inp);
        assert_eq!(port(), Some(1));
        // Marked, its pcb not told yet.
        sk.sk_removed.store(true, Ordering::Relaxed);
        let k = PoolArc::count(&sk);
        assert_eq!(port(), None);
        assert_eq!((PoolArc::count(&sk), PoolArc::count(&inp)), (k - 1, 1));
        assert!(key_of(&inp).is_none());
        sk.sk_removed.store(false, Ordering::Relaxed);
        // Of another peer.
        pf_state_key_link_inpcb(&sk, &*inp);
        assert_eq!(port(), Some(1));
        assert_eq!(pf_inp_with_key(inp.inp_pf_sk(), &of(2), |_| ()), None);
        assert_eq!((PoolArc::count(&sk), PoolArc::count(&inp)), (k - 1, 1));
        assert!(key_of(&inp).is_none());
        teststate::end_all();
    }

    /// `pf_remove_divert_state`: only the state of a divert rule goes with its socket, by its
    /// stack side; a TCP one of a translated address stays for `tcp.closed`, unless both its ends
    /// had closed, and is no socket's from then on.
    #[test]
    fn a_closing_socket_takes_its_diverted_state() {
        let _turn = teststate::setup();
        let rule = |type_| {
            let mut r = PfRuleWire::zeroed();
            r.divert.type_ = type_;
            r
        };
        let (tcp, udp) = (6, 17);
        let (est, fin) = (TCPS_ESTABLISHED as u8, TCPS_FIN_WAIT_2 as u8);
        // (divert, protocol, translated, the peers' states; removed, unlinked, closing now)
        for (type_, proto, nat, peers, want) in [
            (
                PF_DIVERT_NONE,
                tcp,
                false,
                (est, est),
                (false, false, false),
            ),
            (
                PF_DIVERT_PACKET,
                tcp,
                true,
                (est, est),
                (false, false, false),
            ),
            (PF_DIVERT_TO, tcp, false, (est, est), (true, false, false)),
            (PF_DIVERT_REPLY, udp, true, (1, 1), (true, false, false)),
            (PF_DIVERT_TO, tcp, true, (est, fin), (false, true, true)),
            (PF_DIVERT_REPLY, tcp, true, (fin, est), (false, true, true)),
            (PF_DIVERT_REPLY, tcp, true, (fin, fin), (false, true, false)),
        ] {
            let what = std::format!("{type_} {proto} {nat} {peers:?}");
            let key = |port| testpf::key_of(1, port, 3, 4, 5, proto);
            let stack = key(1);
            let wire = if nat { key(9) } else { stack.clone() };
            let st = inserted(rule(type_), &wire, &stack);
            st.src.state.set(peers.0);
            st.dst.state.set(peers.1);
            let inp = testinp::inp();
            pf_state_key_link_inpcb(&stack, &*inp);

            testinp::detach(inp);
            let removed = !pf_state_key_isvalid(Some(&stack));
            let unlinked = st.state_flags() & PFSTATE_INP_UNLINKED != 0;
            let closing = usize::from(st.timeout()) == PFTM_TCP_CLOSED
                && i32::from(st.src.state.get()) == TCPS_TIME_WAIT
                && i32::from(st.dst.state.get()) == TCPS_TIME_WAIT;
            assert_eq!((removed, unlinked, closing), want, "{what}");

            // On the wire side alone the key says nothing of the socket's state.
            if nat && !removed {
                st.src.state.set(peers.0);
                let inp = testinp::inp();
                pf_state_key_link_inpcb(&wire, &*inp);
                testinp::detach(inp);
                assert_eq!(st.src.state.get(), peers.0, "{what}");
                assert!(pf_state_key_isvalid(Some(&wire)));
            }
            teststate::end_all();
        }
    }

    /// A packet given to a driver's queue, or back to the stack by a virtual interface, names
    /// nothing (`if.c:772, 1102`): its key's or its pcb's last handle is never a driver's to drop.
    #[test]
    fn a_packet_given_to_a_driver_s_queue_names_nothing() {
        let _turn = teststate::setup();
        let _g = if_setup();
        let (ifp, _) = test_ifnet(b"tst0");
        let sk = testpf::key(1, 2, 3, 4, 5);
        let inp = testinp::inp();
        let packet = || {
            let m = test_packet(0, 60);
            pf_mbuf_link_state_key(&m.m_pkthdr().pf, sk.clone());
            pf_mbuf_link_inpcb(&m.m_pkthdr().pf, ThinArc::new(inp.clone()));
            assert_eq!((PoolArc::count(&sk), PoolArc::count(&inp)), (2, 2));
            m
        };
        let counts = || (PoolArc::count(&sk), PoolArc::count(&inp));
        let (snd, rcv) = (ifq_len(ifp.if_snd()), ifiq_len(ifp.if_rcv()));

        if_enqueue(ifp, packet()).expect("queued");
        assert_eq!((ifq_len(ifp.if_snd()), counts()), (snd + 1, (1, 1)));
        if_vinput(ifp, packet(), None);
        assert_eq!((ifiq_len(ifp.if_rcv()), counts()), (rcv + 1, (1, 1)));
    }
}
/* </TESTS> */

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
//! The `Pf` bridge: what the mbuf asks of pf(4), which has not moved yet (N8), at the C's four
//! points (`m_clearhdr`, `m_free`, `m_dup_pkthdr`: uipc_mbuf.c's `NPF > 0` blocks).
//!
//! A packet header carries two references of pf's, the state key it matched and the pcb of an
//! outgoing packet (`pkthdr_pf.statekey`, `.inp`). Since N8.5g0 each word holds a counted
//! handle of the kernel's pf (`kernel::net::pf::link`) or an address of `bsd`'s running pf,
//! and the four legs serve the second alone: the mbuf calls one only for a header that names
//! an object of `bsd`'s, and they go at N8.7's flip. `bsd`'s pf registers its implementation
//! at boot ([`register_pf`], bridges.toml's `Pf` row, paid by N8 when pf moves); before that
//! no header holds a word of its, the C compiled with `NPF == 0`. N6.3c adds the stack's
//! other legs to the same trait.
//!
//! `if.c`'s legs (N6.3a, the `NPF > 0` blocks of `if_enqueue`, `if_vinput`, `if_attachsetup`,
//! `if_detach` and the groups' functions) are default methods doing what the C without pf
//! does, so that `bsd`'s implementation overrides them one by one.
//!
//! N6.4a adds `pf_test` for `ip_output` (`kernel::netinet::ip_output`, ip_output.c's
//! `NPF > 0` block), a default that passes every packet, the C with `NPF == 0`.

use core::any::Any;
use core::sync::atomic::{AtomicUsize, Ordering};

use hal::bridges::AlreadyRegistered;
use hal::mem::pool::AnyArc;
use hal::sync::netlock::NetHeld;
use hal::sync::once::OnceStatic;

use sysdefs::base::errno::Errno;
use sysdefs::base::types::SaFamily;

use crate::assert::kpanic;
use crate::net::if_var::{IfgGroup, Ifnet};
use crate::net::mbuf::{Mbuf, MbufBox, PkthdrPf};
use crate::net::pf::link;

/// `PF_IN`: the packet comes in (`pfvar.h`'s direction).
pub const PF_IN: u8 = 1;
/// `PF_OUT`: the packet goes out.
pub const PF_OUT: u8 = 2;
/// `PF_FWD`: the packet is forwarded.
pub const PF_FWD: u8 = 3;
/// `PF_PASS`: pf's verdict that lets the packet go on (`pfvar.h`'s action).
pub const PF_PASS: u8 = 0;

/// The legs of pf the mbuf calls (`net/pf.c`'s `pf_mbuf_*`), over the header's pf part.
pub trait Pf: Sync {
    /// `pf_mbuf_link_state_key(to, from->m_pkthdr.pf.statekey)`: `to` takes a reference on
    /// `from`'s state key, if it has one (`to`'s word is 0).
    fn mbuf_link_state_key(&self, to: &PkthdrPf, from: &PkthdrPf);
    /// `pf_mbuf_link_inpcb(to, from->m_pkthdr.pf.inp)`: `to` takes a reference on `from`'s
    /// pcb, if it has one (`to`'s word is 0).
    fn mbuf_link_inpcb(&self, to: &PkthdrPf, from: &PkthdrPf);
    /// `pf_mbuf_unlink_state_key(m)`: the header's state key reference dropped, its word 0.
    fn mbuf_unlink_state_key(&self, pf: &PkthdrPf);
    /// `pf_mbuf_unlink_inpcb(m)`: the header's pcb reference dropped, its word 0.
    fn mbuf_unlink_inpcb(&self, pf: &PkthdrPf);

    /// `pf_delay_pkt(m, ifidx)`: a packet whose header asks for a delay (`pf.delay > 0`,
    /// which only pf's rules set) held back by pf before it is sent on. Without pf no packet
    /// asks for one: the default is `panic(9)`.
    fn delay_pkt(&self, m: MbufBox, ifidx: u32) -> Result<(), Errno> {
        drop(m);
        kpanic(format_args!("pf_delay_pkt({ifidx}): no pf"))
    }
    /// `pf_pkt_addr_changed(m)` for `bsd`'s words, called by [`pf_pkt_addr_changed`] alone.
    fn pkt_addr_changed(&self, _m: &Mbuf) {}
    /// `pfi_attach_ifnet(ifp)`, under the net lock.
    fn attach_ifnet(&self, _ifp: &'static Ifnet, _net: &NetHeld<'_>) {}
    /// `pfi_detach_ifnet(ifp)`, under the net lock.
    fn detach_ifnet(&self, _ifp: &'static Ifnet, _net: &NetHeld<'_>) {}
    /// `pfi_attach_ifgroup(ifg)`: pf's kif of a new group (`ifg_pf_kif`).
    fn attach_ifgroup(&self, _ifg: &IfgGroup) {}
    /// `pfi_detach_ifgroup(ifg)`: the group's kif let go, before the group goes.
    fn detach_ifgroup(&self, _ifg: &IfgGroup) {}
    /// `pfi_group_addmember(name)`: an interface joined the group `name`, under the net lock.
    fn group_addmember(&self, _name: &[u8], _net: &NetHeld<'_>) {}
    /// `pfi_group_delmember(name)`: an interface left the group `name`, under the net lock.
    fn group_delmember(&self, _name: &[u8], _net: &NetHeld<'_>) {}

    /// `pf_test(af, dir, ifp, &m)`: pf's verdict on the packet `m` of family `af` going in
    /// direction `dir` (`PF_IN`, `PF_OUT`, `PF_FWD`) on `ifp`, and the packet as pf left it:
    /// `None` when pf took it (dropped, diverted, queued, or a `PF_PASS` it consumed).
    /// Default: `PF_PASS` and the packet untouched, the C without pf.
    fn test(
        &self,
        _af: SaFamily,
        _dir: u8,
        _ifp: &'static Ifnet,
        m: MbufBox,
    ) -> (u8, Option<MbufBox>) {
        (PF_PASS, Some(m))
    }

    /// `pf_ouraddr(m)`: 1 when pf says the packet is for a local address (a divert-to or
    /// rdr-to-localhost state), 0 when it says it is not, -1 when pf does not know it
    /// (`in_ouraddr`'s first question). Default: -1, the C without pf.
    fn ouraddr(&self, _m: &Mbuf) -> i32 {
        -1
    }

    /// `pf_find_divert(m)`: the divert-to or divert-reply target pf recorded on a packet it
    /// tagged `PF_TAG_DIVERTED` (`in_pcblookup_listen`'s and `in6_pcblookup_listen`'s key).
    /// Default: none, the C without pf (no packet carries the tag).
    fn find_divert(&self, _m: &Mbuf) -> Option<PfDivert> {
        None
    }

    /// `pf_remove_divert_state(inp)`: the socket whose pf word is `slot` closes; a
    /// divert-to or divert-reply state pf linked to it goes (`in_pcbdetach`,
    /// `in_pcbdisconnect`). Default: nothing, the C without pf.
    fn inp_remove_divert_state(&self, _slot: &PfSlot) {}

    /// `pf_inp_unlink(inp)`: the state key linked to the socket whose pf word is `slot` is
    /// unlinked from it, and its reference to the pcb dropped. Default: nothing.
    fn inp_unlink(&self, _slot: &PfSlot) {}

    /// `pf_inp_lookup(m)` (`tcp_input`'s `#if NPF > 0` block, N6.6a0 for the kernel's TCP):
    /// the pcb the packet's state key is linked to (pf's `sk_inp`), with a reference for the
    /// caller: the kernel's pcb (`Inpcb<G>`) as an erased counted handle, which the caller
    /// downcasts. `None` when the packet's state key is not valid (then unlinked from the
    /// packet, as the C's) or names no pcb. Default: `None`, the C without pf.
    fn inp_lookup(&self, _m: &Mbuf) -> Option<AnyArc> {
        None
    }

    /// `pf_inp_link(m, inp)` (`tcp_input`'s): the packet's state key linked to `inp`, the
    /// pcb of the socket that took the packet (pf keeps its own reference of it), then the
    /// key's reference dropped from the packet; a packet without a valid key has its key
    /// unlinked only. `inp` is the kernel's `Inpcb<G>`, erased (the trait is not generic
    /// over the glue). Default: nothing.
    fn inp_link(&self, _m: &Mbuf, _inp: &(dyn Any + Sync)) {}

    /// `pf_mbuf_link_inpcb(m, inp)` (`tcp_output`'s): the outgoing packet `m` names the pcb
    /// `inp` (a reference of pf's in its header's `pkthdr_pf.inp`, so the state pf makes for
    /// it can link to the socket); `inp` erased as for [`Pf::inp_link`]. Default: nothing.
    fn mbuf_link_inpcb_of(&self, _m: &Mbuf, _inp: &(dyn Any + Sync)) {}
}

/// `PF_DIVERT_TO`: `pfvar.h`'s divert type.
pub const PF_DIVERT_TO: u8 = 1;
/// `PF_DIVERT_REPLY`.
pub const PF_DIVERT_REPLY: u8 = 2;

/// `struct pf_divert` as the pcb lookups read it: the address (an IPv4 address in its first
/// four bytes), the port (network order), the routing domain and the type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PfDivert {
    /// `addr`.
    pub addr: [u8; 16],
    /// `port`.
    pub port: u16,
    /// `rdomain`.
    pub rdomain: u16,
    /// `type`.
    pub type_: u8,
}

/// The capability to write a [`PfSlot`] and, since N8.5g0, a raw word of a packet header
/// ([`PkthdrPf::set_raw_statekey`], [`PkthdrPf::set_raw_inp`]): [`register_pf`] gives its one
/// value to the registrant, once (`bsd`'s pf, which dereferences the words it writes); nothing
/// else in the kernel can name or make one (a private field, a private static). The `TdbKey`
/// shape (`kernel::net::ipsec_hooks`).
pub struct PfKey(());

/// The one [`PfKey`].
static PF_KEY: PfKey = PfKey(());

/// `inp_pf_sk`: pf's word in a protocol control block (\[L\] `pf_inp_mtx`, pf's): the
/// address of the state key the socket's packets match, which only pf writes (with its
/// [`PfKey`]) and reads, the `pkthdr_pf.statekey` shape. The kernel hands it to pf's legs and
/// never reads it.
pub struct PfSlot(AtomicUsize);

impl PfSlot {
    /// No state key.
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// The word.
    #[inline]
    pub fn get(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    /// Stores `w`, for the holder of pf's key only (`pf_inp_link`, `pf_inp_unlink`).
    #[inline]
    pub fn set(&self, _key: &PfKey, w: usize) {
        self.0.store(w, Ordering::Release);
    }
}

impl Default for PfSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// pf's legs, once registered.
static PF: OnceStatic<&'static dyn Pf> = OnceStatic::new();

/// Registers pf's legs, once (`bsd`'s pf, at boot before the first packet), and gives the
/// registrant the [`PfKey`] that writes the pcbs' and the packet headers' pf words; a second
/// call keeps the first and names it.
pub fn register_pf(imp: &'static dyn Pf) -> Result<&'static PfKey, AlreadyRegistered> {
    PF.set(imp)
        .map(|()| &PF_KEY)
        .map_err(|_| AlreadyRegistered("Pf"))
}

/// pf's legs, `None` before registration (`NPF == 0`: nothing to link or unlink).
#[inline]
pub(crate) fn pf() -> Option<&'static dyn Pf> {
    PF.get().copied()
}

/// `pf_pkt_addr_changed(m)`, at every place where the C calls it outside pf: the packet, given to a
/// driver's queue or addressed anew, names no state key and no pcb any more. The kernel's handles go
/// here ([`crate::net::pf::link::pf_pkt_addr_changed`]), and until N8.7 `bsd`'s pf clears its own
/// words by its leg ([`Pf::pkt_addr_changed`], docs/SCAFFOLDING.md).
#[inline]
pub(crate) fn pf_pkt_addr_changed(m: &Mbuf) {
    link::pf_pkt_addr_changed(&m.m_pkthdr().pf);
    if let Some(pf) = pf() {
        pf.pkt_addr_changed(m);
    }
}

/// `pf_tag_packet(m, tag, rtableid)`: the packet's pf tag, when there is one (`tag > 0`), and
/// its routing table (`rtableid >= 0`). IPsec's output tags with it whether pf is registered
/// or not (`ipsp_process_done`, N8.6c2c); pf's own
/// copy goes when its packet path moves (docs/SCAFFOLDING.md).
pub fn pf_tag_packet(m: &Mbuf, tag: i32, rtableid: i32) {
    if tag > 0 {
        m.m_pkthdr().pf.tag.set(tag as u16);
    }
    if let Ok(table) = u32::try_from(rtableid) {
        m.m_pkthdr().ph_rtableid.set(table);
    }
}

/// The host tests' pf (the mbuf's legs and the pcb's): it links and unlinks a header's words
/// as pf's `pf_mbuf_*` legs do and counts them, and empties a pcb's word as `pf_inp_unlink`
/// does, recording what it held. One per test binary (`PF` is set once): every test that
/// needs pf registers this one.
#[cfg(test)]
pub(crate) mod testpf {
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    use std::boxed::Box;
    use std::cell::{Cell, RefCell};
    use std::sync::OnceLock;
    use std::vec::Vec;

    use hal::sync::netlock::NetHeld;
    use sysdefs::base::types::SaFamily;

    use super::{PF_PASS, Pf, PfKey, PfSlot};
    use crate::net::if_var::Ifnet;
    use crate::net::mbuf::{Mbuf, MbufBox, PkthdrPf};

    /// What answers `pf_test` for a test.
    pub(crate) type Verdict =
        Box<dyn FnMut(SaFamily, u8, &'static Ifnet, MbufBox) -> (u8, Option<MbufBox>)>;

    std::thread_local! {
        /// What answers this thread's `pf_test`; none passes every packet.
        static VERDICT: RefCell<Option<Verdict>> = const { RefCell::new(None) };
        /// How many packets this thread told pf the addresses of had changed.
        static ADDR_CHANGED: Cell<u32> = const { Cell::new(0) };
        /// The groups this thread told pf an interface joined (`true`) or left, in order.
        static GROUPS: RefCell<Vec<(bool, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    }

    /// The groups this thread told pf an interface joined (`true`) or left, since the last call
    /// of this. pf read the net cells under each one's proof, as `pfi_kif_update` does.
    pub(crate) fn groups_told() -> Vec<(bool, Vec<u8>)> {
        GROUPS.take()
    }

    /// Records a group's change, with the witness pf's walk of its members takes: `panic(9)`
    /// when the caller holds no net lock, or its cells' writer is out.
    fn tell(joined: bool, name: &[u8], net: &NetHeld<'_>) {
        let _cells = net.reader();
        GROUPS.with(|g| g.borrow_mut().push((joined, name.to_vec())));
    }

    /// `pkt_addr_changed`'s calls of this thread since the last one of this.
    pub(crate) fn addr_changed() -> u32 {
        ADDR_CHANGED.take()
    }

    /// `verdict` answers `pf_test` on this thread, until the next call.
    pub(crate) fn answer(verdict: Option<Verdict>) {
        register();
        VERDICT.with(|v| *v.borrow_mut() = verdict);
    }

    /// The counting pf.
    pub(crate) struct CountingPf {
        /// References a header took (`pf_mbuf_link_*`).
        pub(crate) links: AtomicU32,
        /// References a header dropped (`pf_mbuf_unlink_*`).
        pub(crate) unlinks: AtomicU32,
        /// `pf_inp_unlink` calls that found a state key.
        pub(crate) inp_unlinks: AtomicU32,
        /// `pf_inp_link` calls.
        pub(crate) inp_links: AtomicU32,
        /// `pf_remove_divert_state` calls.
        pub(crate) divert_removals: AtomicU32,
        /// The last state key word `pf_inp_unlink` took out of a pcb.
        pub(crate) last_unlinked: AtomicUsize,
    }

    impl Pf for CountingPf {
        fn test(
            &self,
            af: SaFamily,
            dir: u8,
            ifp: &'static Ifnet,
            m: MbufBox,
        ) -> (u8, Option<MbufBox>) {
            VERDICT.with(|v| match &mut *v.borrow_mut() {
                Some(verdict) => verdict(af, dir, ifp, m),
                None => (PF_PASS, Some(m)),
            })
        }
        fn group_addmember(&self, name: &[u8], net: &NetHeld<'_>) {
            tell(true, name, net);
        }
        fn group_delmember(&self, name: &[u8], net: &NetHeld<'_>) {
            tell(false, name, net);
        }
        fn pkt_addr_changed(&self, _: &Mbuf) {
            ADDR_CHANGED.set(ADDR_CHANGED.get() + 1);
        }
        fn mbuf_link_state_key(&self, to: &PkthdrPf, from: &PkthdrPf) {
            if from.raw_statekey() != 0 {
                to.set_raw_statekey(key(), from.raw_statekey());
                self.links.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn mbuf_link_inpcb(&self, to: &PkthdrPf, from: &PkthdrPf) {
            if from.raw_inp() != 0 {
                to.set_raw_inp(key(), from.raw_inp());
                self.links.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn mbuf_unlink_state_key(&self, pf: &PkthdrPf) {
            if pf.raw_statekey() != 0 {
                pf.set_raw_statekey(key(), 0);
                self.unlinks.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn mbuf_unlink_inpcb(&self, pf: &PkthdrPf) {
            if pf.raw_inp() != 0 {
                pf.set_raw_inp(key(), 0);
                self.unlinks.fetch_add(1, Ordering::Relaxed);
            }
        }
        fn inp_remove_divert_state(&self, _slot: &PfSlot) {
            self.divert_removals.fetch_add(1, Ordering::Relaxed);
        }
        fn inp_link(&self, m: &Mbuf, _inp: &(dyn core::any::Any + Sync)) {
            self.inp_links.fetch_add(1, Ordering::Relaxed);
            self.mbuf_unlink_state_key(&m.m_pkthdr().pf);
        }
        fn inp_unlink(&self, slot: &PfSlot) {
            let w = slot.get();
            if w != 0 {
                slot.set(key(), 0);
                self.last_unlinked.store(w, Ordering::Relaxed);
                self.inp_unlinks.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The binary's pf.
    pub(crate) static COUNTING_PF: CountingPf = CountingPf {
        links: AtomicU32::new(0),
        unlinks: AtomicU32::new(0),
        inp_unlinks: AtomicU32::new(0),
        inp_links: AtomicU32::new(0),
        divert_removals: AtomicU32::new(0),
        last_unlinked: AtomicUsize::new(0),
    };

    /// The key [`register`] got.
    static KEY: OnceLock<&'static PfKey> = OnceLock::new();

    /// [`COUNTING_PF`] registered (by the first test that asks), its key kept.
    pub(crate) fn register() -> &'static CountingPf {
        KEY.get_or_init(|| match super::register_pf(&COUNTING_PF) {
            Ok(k) => k,
            Err(e) => std::panic!("the test binary's pf was registered by another: {e:?}"),
        });
        &COUNTING_PF
    }

    /// The test pf's [`PfKey`] (as pf's `pf_inp_link` writes a pcb's word).
    pub(crate) fn key() -> &'static PfKey {
        register();
        KEY.get().copied().unwrap_or_else(|| std::unreachable!())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::pf_tag_packet;
    use crate::net::if_::test_packet;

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

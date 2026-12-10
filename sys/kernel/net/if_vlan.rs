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
 * Copyright 1998 Massachusetts Institute of Technology
 *
 * Permission to use, copy, modify, and distribute this software and
 * its documentation for any purpose and without fee is hereby
 * granted, provided that both the above copyright notice and this
 * permission notice appear in all copies, that both the above
 * copyright notice and this permission notice appear in all
 * supporting documentation, and that the name of M.I.T. not be used
 * in advertising or publicity pertaining to distribution of the
 * software without specific, written prior permission.  M.I.T. makes
 * no representations about the suitability of this software for any
 * purpose.  It is provided "as is" without express or implied
 * warranty.
 *
 * THIS SOFTWARE IS PROVIDED BY M.I.T. ``AS IS''.  M.I.T. DISCLAIMS
 * ALL EXPRESS OR IMPLIED WARRANTIES WITH REGARD TO THIS SOFTWARE,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT
 * SHALL M.I.T. BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
 * USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * $FreeBSD: src/sys/net/if_vlan.c,v 1.16 2000/03/26 15:21:40 charnier Exp $
 */

/*
 * if_vlan.c - pseudo-device driver for IEEE 802.1Q virtual LANs.
 * This is sort of sneaky in the implementation, since
 * we need to pretend to be enough of an Ethernet implementation
 * to make arp work.  The way we do this is by telling everyone
 * that we are an Ethernet, and then catch the packets that
 * ether_output() left on our output queue when it calls
 * if_start(), rewrite them for use by the real outgoing interface,
 * and ask it to send them.
 *
 * Some devices support 802.1Q tag insertion in firmware.  The
 * vlan interface behavior changes when the IFCAP_VLAN_HWTAGGING
 * capability is set on the parent.  In this case, vlan_start()
 * will not modify the ethernet header.
 */
/* </LICENSES> */

/* <CODE> */
//! IEEE 802.1Q virtual LANs, vlan(4) and svlan(4): `net/if_vlan.c`, a pseudo-device whose
//! interfaces are Ethernet interfaces stacked on a parent Ethernet interface. A frame sent on
//! a vlan is tagged with its VLAN id (`vnetid`) and priority, in software or by the parent's
//! hardware (`IFCAP_VLAN_HWTAGGING`), and handed to the parent; a tagged frame the parent
//! receives is looked up by (parent, VLAN id, ethertype) and given to the vlan untagged.
//! svlan(4) is the same with the 802.1ad service tag (`ETHERTYPE_QINQ`), never offloaded.
//!
//! Upstream: sys/net/if_vlan.c @ 3ce1f3f79392
//!
//! Written from the C: LZ never ported if_vlan.c (its `NVLAN` was 0 at every site), so this
//! module has no LZ source and is an `[[extra]]` of `lineage.toml` with `upstream`.
//!
//! ## Deviations
//! - A destroyed vlan's softc (and the `struct ifnet` inside it) is not freed (the C frees it,
//!   if_vlan.c:242): the interface list and the index map lend interfaces as `&'static Ifnet`,
//!   and no owner type gives the block back safely before the interface's owner exists (U80;
//!   docs/SCAFFOLDING.md, the loopback's row). Only `vmstat -m`'s `devbuf` shows it, one block
//!   per `ifconfig vlanN destroy`.
//! - The tag tables are two static arrays of 32 chains, where the C `mallocarray`s them at
//!   `vlanattach` (512 bytes of `devbuf` the C shows in `vmstat -m` and the kernel does not).
//! - `vlan_strip` on a frame whose storage is read-only (a cluster another mbuf shares) moves
//!   the addresses with `m_copydata`, `m_adj` and `m_copyback`, which unshares the bytes it
//!   writes, where the C `memmove`s into the shared storage (if_vlan.c:346-348) and so changes
//!   the other mbuf's frame; a frame `m_copyback` cannot allocate for is dropped, as the C's
//!   `m_pullup` failure drops one (no counter).
//! - `vlan_inject` drops the frame when `m_copyback` fails (it may allocate when the storage
//!   is read-only), counted by the caller as an output error like the C's `M_PREPEND` failure,
//!   where the C ignores the result (if_vlan.c:370) and sends a frame without its header.
//! - The C's `sc_refcnt` (never taken, `refcnt_finalize` at destroy) and `sc_proto` (never
//!   read) are not carried.
//! - A multicast record keeps the request's bytes after its name as the vlan received them
//!   (at most 256, `sizeof(struct sockaddr_storage)`), and up and down replay those, where the
//!   C copies `ifr_addr.sa_len` bytes from the 32-byte request (if_vlan.c:1108: a privileged
//!   read of up to 239 bytes past it) into a record `malloc`ed without `M_ZERO` (:1097), and
//!   replays `ss_len` bytes of it (:1212), uninitialised heap for a short `sa_len`.
//! - `SIOCDVNETID` on a vlan whose tag is already 0 answers 0 (the shortcut `SIOCSVNETID`
//!   takes for an unchanged tag, :719), where the C always asks `vlan_inuse_locked` and
//!   answers `EADDRINUSE` when a running vlan holds (parent, 0): the vlan itself when it
//!   runs, or, when it is down, another vlan of the same parent running at tag 0
//!   (:733,897; U82).
//! - The parent holds a vlan's multicast claims exactly while the vlan runs: a join reaches
//!   the parent only when the vlan runs (up replays the rest), where the C tells a set parent
//!   at once (:1112-1113) but a leave only while running (:1162-1163), so a group joined and
//!   left while the vlan was down left a claim on the parent for ever (U83). The visible
//!   corner: a parent's refusal of the address is not returned for a vlan that is down.
//! - `vlan_set_vnetid` on a running vlan makes the new key's record first and answers
//!   `ENOMEM` when it cannot (an `M_WAITOK` allocation), before anything changes; the C
//!   rewrites the key in place and cannot fail there.
//! - `ifconfig vlanN lladdr 00:00:00:00:00:00` on a vlan with a parent leaves it with the
//!   parent's address, which `vlan_setlladdr` takes back (:855-858) and writes into the
//!   request for `ifioctl`'s own write, where the C's `ifioctl` writes the request's zero
//!   address over it (if.c:2446-2448) and leaves the vlan at 00:00:00:00:00:00 (with
//!   `IFVF_LLADDR` clear) until a parent is set again. Without a parent the address stays
//!   zero, as the C's. A second visible effect follows: `ifnewlladdr` (if.c:3633-3643,
//!   `in6_purgeaddr` then `in6_ifattach`) rebuilds the vlan's IPv6 link-local address from
//!   the parent's MAC instead of the zero one, so `ifconfig vlanN` shows another `fe80::`.
//!   The fix works through `ifioctl` only: a caller that writes the address itself after the
//!   driver's call, as aggr(4)'s `aggr_p_setlladdr` does for a port (if_aggr.c:1412-1436:
//!   the port's `SIOCSIFLLADDR` with its own request, then `if_setlladdr` from its `addr`),
//!   would still leave a vlan port given a zero address at zero (a note for aggr's port).
//! - `SIOCSETVLAN` whose up is refused (`vlan_up` fails: a parent whose MTU is too small for
//!   one, ...) puts `IFF_UP` back as it was before the request, as `ifioctl`'s own
//!   `SIOCSIFFLAGS` does on an error (if.c:2326-2328), where the C sets the flag and leaves
//!   it set (:1017-1018), so the vlan showed `UP` without running. An error after the vlan
//!   came up (the parent refusing promiscuous mode in `vlan_iff`) leaves it `UP` and
//!   running, as the C.
//!
//! ## Redesign
//! Against the C's shape (there is no LZ shape):
//! - `struct if_clone vlan_cloner`, `svlan_cloner` -> [`VlanCloner`], the [`Cloner`] trait
//!   with the ethertype in the cloner (the C tells svlan by `strcmp` of the name); the
//!   interface's handles (`if_ioctl`, `if_enqueue`, `if_qstart`) -> [`Vlan`]'s [`NetDriver`]
//!   (decision 46), the softc being the driver, set in `if_driver` before `if_attach` as
//!   vio(4)'s is; `ifp->if_softc` -> [`NetDriver::as_any`] downcast to [`Vlan`]
//!   (`vlan_clone_destroy` is given only the interface).
//! - The softc's `SMR_SLIST_ENTRY` on the tag table, which `vlan_set_vnetid` moves by changing
//!   `sc_tag` in place under `vlan_tagh_lk` -> a [`VlanEntry`] per publication: an immutable,
//!   counted record (`MArc`, `devbuf`) of the key (parent index, tag, ethertype) and the
//!   softc, on an `SmrArcWord` chain (bpf's idiom, docs/IDIOMS.md); a key change publishes a
//!   new record and retires the old one, so a reader never sees a key change under it
//!   (docs/IDIOMS.md, "an immutable counted record per publication"). The softc keeps the
//!   configured key in atomics, read by the requests under the net lock.
//! - `sc_mc_listhead` -> an owned chain of [`VlanMc`] records in a `Mutexed` (`IPL_NONE`), the
//!   precedent being `Arpcom`'s list; `vlan_multi_apply` takes the chain out, calls the parent
//!   with the mutex released (a driver's request may sleep) and puts it back.
//! - The task arguments (`task_set(&sc->sc_ltask, vlan_link_hook, sc)`) -> `Task::set_ref`
//!   with the leaked softc, downcast back in the hook.
//! - `if_get`/`if_put` pairs -> `IfRef` guards; `ifp0->if_ioctl(...)` -> `if_ioctl`.
//! - `suser(curproc)` in `vlan_set_compat` -> the check [`vlanattach`] publishes for its glue
//!   (`VLAN_SUSER`, U81; the requests reach the driver with no thread), called at the C's
//!   point, so the errno order stays `ENXIO`, `EPERM`, `EFAULT`; `copyin`/`copyout` of the
//!   `struct vlanreq` -> `UserPtr<Vlanreq>`. The nested requests of the compat path are made on
//!   `Ifreq` and `IfParent` values lent as bytes, as the C's stack structures.
//!
//! **Cost against the C.** The input demultiplexer walks its chain in one read section, one
//! acquire load and three compares a step, no count taken, as the C's `SMR_SLIST_FOREACH`;
//! `vlan_inuse` and the unlink walk the same chain from the head (O(k), k the running vlans
//! whose tag shares the low 5 bits), as `SMR_SLIST_REMOVE_LOCKED`; `vlan_enqueue` reads
//! `ifq_is_priq` as one relaxed load (the C compares a pointer) and takes the C's one read
//! section; `vlan_start` the C's section and one `ifq_dequeue` a packet. **Lock and spl
//! transitions** against the C: none more on the data path; `vlan_up` and `vlan_down` take
//! the C's `vlantag` write lock and the parent's hooks' mutex, plus two uncontended pairs of
//! the multicast chain's mutex (take and put back), and `vlan_up` one `M_WAITOK` allocation
//! of the record (before any change, so its failure, `ENOMEM`, changes nothing);
//! `vlan_set_vnetid` on a running vlan the same allocation and the C's write lock; a
//! multicast request one or two uncontended pairs of the chain's mutex (the C's list has
//! none: the net lock serialises it), never per packet. The multicast find walks the owned
//! chain, O(n) with `&mut next` steps, as the C's `LIST_FOREACH`; `vlan_multi_del` walks it
//! twice (the check that the vlan added the range, then the removal by key), where the C
//! keeps the record's pointer from its one walk and `LIST_REMOVE`s it in O(1): the chain's
//! mutex is released between the two (the parent's request may sleep) and a record cannot be
//! lent across that, so the second walk is the cost of not holding the mutex over the
//! parent's request (n is the vlan's groups, a request's cost, never a packet's).
//! The tag tables' index is the frame's tag masked with `TAG_HASH_MASK` (31), as the C's
//! `TAG_HASH`: the frame chooses the chain, and the mask keeps every index inside the 32
//! chains, so no check is needed and none is made.

use core::any::Any;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{RW_INTR, RawRwlock, WriteWitness};
use hal::sync::smr::{self, SmrArcLink, SmrArcWord, SmrCounted, SmrRead, SmrRef};
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::net::bpf::BPF_DIRECTION_OUT;
use sysdefs::net::ethertypes::{ETHERTYPE_QINQ, ETHERTYPE_VLAN};
use sysdefs::net::if_::{
    IF_HDRPRIO_OUTER, IF_HDRPRIO_PACKET, IFCAP_CSUM_MASK, IFCAP_TSOv4, IFCAP_TSOv6,
    IFCAP_VLAN_HWOFFLOAD, IFCAP_VLAN_HWTAGGING, IFCAP_VLAN_MTU, IFF_BROADCAST, IFF_MULTICAST,
    IFF_PROMISC, IFF_RUNNING, IFF_SIMPLEX, IFF_UP, IFNAMSIZ, IFT_ETHER, IFXF_CLONED, IFXF_LRO,
    IFXF_MPSAFE, IfParent, Ifreq, LINK_STATE_DOWN, link_state_is_up,
};
use sysdefs::net::if_vlan_var::Vlanreq;
use sysdefs::net::sockio::{
    SIOCADDMULTI, SIOCDELMULTI, SIOCDIFPARENT, SIOCDVNETID, SIOCGETVLAN, SIOCGIFMEDIA,
    SIOCGIFPARENT, SIOCGRXHPRIO, SIOCGTXHPRIO, SIOCGVNETID, SIOCSETVLAN, SIOCSIFADDR, SIOCSIFFLAGS,
    SIOCSIFLLADDR, SIOCSIFMEDIA, SIOCSIFPARENT, SIOCSIFXFLAGS, SIOCSRXHPRIO, SIOCSTXHPRIO,
    SIOCSVNETID,
};
use sysdefs::netinet::if_ether::{
    ETHER_ADDR_LEN, ETHER_ALIGN, ETHER_HDR_LEN, EVL_ENCAPLEN, EVL_PRIO_BITS, EVL_VLID_MAX,
    EVL_VLID_MIN, EVL_VLID_NULL, EtherVlanHeader, evl_prioftag, evl_vlanoftag,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::Str;
use crate::base::task::Task;
use crate::net::bpf::bpf_mtap_ether;
use crate::net::if_::{
    IfRef, M_DEVBUF, clone_name, if_attach, if_clone_attach, if_counters_alloc, if_detach,
    if_detachhook_add, if_detachhook_del, if_enqueue, if_enqueue_ifq, if_get_smr, if_ioctl,
    if_link_state_change, if_linkstatehook_add, if_linkstatehook_del, if_rxhprio_l2_check,
    if_setlladdr, if_txhprio_l2_check, if_vinput, ifpromisc, ifsetlro,
};
use crate::net::if_ethersubr::{
    Arpcom, ETHERANYADDR, ether_addmulti, ether_brport_isset, ether_delmulti, ether_ifattach,
    ether_ifdetach, ether_ioctl, ether_multiaddr,
};
use crate::net::if_var::{Cloner, IfCounters, Ifnet, NetDriver, Netstack, counters_inc};
use crate::net::ifq::{Ifqueue, ifq_barrier, ifq_dequeue, ifq_is_priq, ifq_purge};
use crate::net::mbuf::{
    M_DONTWAIT, M_VLANTAG, MbufBox, m_adj, m_copyback, m_copydata, m_prepend, m_pullup,
};
use crate::netinet::if_ether::if_lladdr;
use crate::proc::{ProcGlue, suser};

/// `IFVF_PROMISC`: the parent should be made promisc.
const IFVF_PROMISC: i32 = 0x01;
/// `IFVF_LLADDR`: don't inherit the parent's mac.
const IFVF_LLADDR: i32 = 0x02;

/// `TAG_HASH_BITS`.
const TAG_HASH_BITS: u32 = 5;
/// `TAG_HASH_SIZE`: the chains of a tag table.
const TAG_HASH_SIZE: usize = 1 << TAG_HASH_BITS;
/// `TAG_HASH_MASK`.
const TAG_HASH_MASK: u16 = (TAG_HASH_SIZE - 1) as u16;

/// `offsetof(struct ether_vlan_header, evl_encap_proto)`: the two addresses a tag follows.
const EVL_ADDRS: usize = core::mem::offset_of!(EtherVlanHeader, evl_encap_proto);

/// `sizeof(struct ether_vlan_header)`.
const EVL_HDR_LEN: usize = size_of::<EtherVlanHeader>();

/// `sizeof(struct sockaddr_storage)`: the most of a multicast request's address a record
/// keeps.
const VLAN_MC_ADDR_MAX: usize = 256;

/// The replay's request (`vlan_multi_apply`'s `struct ifreq` with room for a
/// `struct sockaddr_storage`) in words of 8 (34: 272 bytes, no remainder).
const VLAN_MC_REQ_WORDS: usize = (IFNAMSIZ + VLAN_MC_ADDR_MAX) / size_of::<u64>();

/// `struct if_clone vlan_cloner`, `svlan_cloner`: a cloner and the ethertype its vlans tag
/// with (the C tells svlan by the name, `vlan_clone_create`).
pub struct VlanCloner {
    /// `ifc_name`.
    name: &'static [u8],
    /// The ethertype of the tag (`sc_type`).
    etype: u16,
}

/// `struct vlan_softc`: one vlan or svlan interface, its own driver.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct vlan_softc's sc_* names so the C can be grepped"
)]
pub struct Vlan {
    /// `sc_ac`: the Ethernet interface, its `ac_if` the vlan's `struct ifnet`.
    sc_ac: Arpcom,
    /// `sc_dead`: set by `vlan_clone_destroy`; the requests answer `ENXIO`.
    sc_dead: AtomicBool,
    /// `sc_ifidx0`: the parent's index, 0 for none (written under the net lock, constant while
    /// the vlan runs).
    sc_ifidx0: crate::net::if_var::AtomicCell<u32>,
    /// `sc_txprio`: the priority sent (`IF_HDRPRIO_PACKET` or 0..7).
    sc_txprio: crate::net::if_var::AtomicCell<i32>,
    /// `sc_rxprio`: the priority given to a received packet (`IF_HDRPRIO_PACKET`,
    /// `IF_HDRPRIO_OUTER` or 0..7).
    sc_rxprio: crate::net::if_var::AtomicCell<i32>,
    /// `sc_tag`: the VLAN id (written under the net lock and, while running, `vlan_tagh_lk`).
    sc_tag: crate::net::if_var::AtomicCell<u16>,
    /// `sc_type`: `ETHERTYPE_VLAN` or `ETHERTYPE_QINQ`, fixed at creation.
    sc_type: u16,
    /// `sc_flags`: `IFVF_PROMISC`, `IFVF_LLADDR` (under the net lock).
    sc_flags: crate::net::if_var::AtomicCell<i32>,
    /// `sc_mc_listhead`: the multicast addresses this vlan told its parent about.
    sc_mc: Mutexed<VlanMcs>,
    /// `sc_ltask`: the parent's link state hook ([`vlan_link_hook`]).
    sc_ltask: Task,
    /// `sc_dtask`: the parent's detach hook ([`vlan_ifdetach`]).
    sc_dtask: Task,
}

impl Vlan {
    /// What `vlan_clone_create`'s zeroed softc holds before its fields are set: a vlan of
    /// ethertype `etype`, no parent, no tag, the C's default priorities.
    const fn new(etype: u16) -> Self {
        Self {
            sc_ac: Arpcom::new(),
            sc_dead: AtomicBool::new(false),
            sc_ifidx0: crate::net::if_var::AtomicCell::new(),
            sc_txprio: crate::net::if_var::AtomicCell::new(),
            sc_rxprio: crate::net::if_var::AtomicCell::new(),
            sc_tag: crate::net::if_var::AtomicCell::new(),
            sc_type: etype,
            sc_flags: crate::net::if_var::AtomicCell::new(),
            sc_mc: Mutexed::new(IPL_NONE, VlanMcs::new()),
            sc_ltask: Task::unset(),
            sc_dtask: Task::unset(),
        }
    }

    /// `&sc->sc_if`.
    #[inline]
    fn ifp(&self) -> &Ifnet {
        &self.sc_ac.ac_if
    }

    /// Whether the vlan runs (`IFF_RUNNING`).
    #[inline]
    fn running(&self) -> bool {
        self.sc_ac.ac_if.if_flags.get() & IFF_RUNNING != 0
    }

    /// `ISSET(sc->sc_flags, f)`.
    #[inline]
    fn has(&self, f: i32) -> bool {
        self.sc_flags.get() & f != 0
    }
}

/// What a running vlan publishes on its tag table's chain: the key it answers to and the
/// softc, never changed once published (a key change publishes a new record).
pub struct VlanEntry {
    /// The parent's index (`sc_ifidx0`).
    ifidx0: u32,
    /// The VLAN id (`sc_tag`).
    tag: u16,
    /// The ethertype (`sc_type`).
    etype: u16,
    /// The vlan.
    sc: &'static Vlan,
    /// `sc_list`: the next record of the chain.
    next: EntryWord,
    /// The record's retirement link.
    smr: SmrArcLink,
}

impl SmrCounted for VlanEntry {
    fn smr_link(&self) -> &SmrArcLink {
        &self.smr
    }
}

/// A word of a tag table's chain: a bucket's head or a record's `next`.
type EntryWord = SmrArcWord<VlanEntry, MArc<VlanEntry>>;

/// `struct vlan_list[TAG_HASH_SIZE]`: a tag table.
type TagTable = [EntryWord; TAG_HASH_SIZE];

/// `struct vlan_mc_entry`: a multicast address or range a vlan told its parent about, the
/// request's address as the vlan accepted it.
struct VlanMc {
    /// The range's low address (what the C's `mc_enm` names).
    lo: [u8; 6],
    /// The range's high address.
    hi: [u8; 6],
    /// `mc_addr`: the request's `ifr_addr` and what followed it, as received.
    addr: [u8; VLAN_MC_ADDR_MAX],
    /// How many bytes of `addr` the request carried.
    len: u16,
    /// `mc_entries`: the next (older) record.
    next: Option<MBox<VlanMc>>,
}

/// `sc_mc_listhead`: the records, newest first (`LIST_INSERT_HEAD`), each a `malloc(M_DEVBUF)`
/// block.
struct VlanMcs {
    /// `LIST_FIRST`.
    head: Option<MBox<VlanMc>>,
}

impl VlanMcs {
    /// `LIST_INIT`.
    const fn new() -> Self {
        Self { head: None }
    }

    /// `LIST_INSERT_HEAD`: `mc` the newest record.
    fn push(&mut self, mut mc: MBox<VlanMc>) {
        mc.next = self.head.take();
        self.head = Some(mc);
    }

    /// Whether a record of the range (`lo`, `hi`) is on the chain (`mc->mc_enm == enm`).
    fn contains(&self, lo: [u8; 6], hi: [u8; 6]) -> bool {
        let mut p = self.head.as_deref();
        while let Some(mc) = p {
            if mc.lo == lo && mc.hi == hi {
                return true;
            }
            p = mc.next.as_deref();
        }
        false
    }

    /// `LIST_REMOVE` of the record of the range (`lo`, `hi`), if any.
    fn remove(&mut self, lo: [u8; 6], hi: [u8; 6]) -> Option<MBox<VlanMc>> {
        let mut p = &mut self.head;
        loop {
            if p.as_ref().is_none_or(|mc| mc.lo == lo && mc.hi == hi) {
                break;
            }
            p = &mut p.as_mut()?.next;
        }
        let mut mc = p.take()?;
        *p = mc.next.take();
        Some(mc)
    }
}

impl Drop for VlanMcs {
    /// `vlan_multi_free`: every record freed, one at a time (no recursion down the chain).
    fn drop(&mut self) {
        let mut p = self.head.take();
        while let Some(mut mc) = p {
            p = mc.next.take();
        }
    }
}

/// `vlan_cloner`.
pub static VLAN_CLONER: VlanCloner = VlanCloner {
    name: b"vlan",
    etype: ETHERTYPE_VLAN,
};

/// `svlan_cloner`: Service-VLAN for QinQ/802.1ad provider bridges.
pub static SVLAN_CLONER: VlanCloner = VlanCloner {
    name: b"svlan",
    etype: ETHERTYPE_QINQ,
};

/// `vlan_tagh`: normal VLAN.
static VLAN_TAGH: TagTable = [const { SmrArcWord::new() }; TAG_HASH_SIZE];

/// `svlan_tagh`: Service-VLAN for QinQ/802.1ad provider bridges.
static SVLAN_TAGH: TagTable = [const { SmrArcWord::new() }; TAG_HASH_SIZE];

/// `vlan_tagh_lk`: the writers of both tables.
static VLAN_TAGH_LK: RawRwlock = RawRwlock::new("vlantag");

/// `suser(curproc)` for `SIOCSETVLAN`, published by [`vlanattach`] with its glue (U81; the
/// request reaches the driver with no thread).
static VLAN_SUSER: OnceStatic<fn() -> Result<(), Errno>> = OnceStatic::new();

impl Cloner for VlanCloner {
    fn name(&self) -> &'static [u8] {
        self.name
    }

    fn create(&'static self, unit: i32) -> Result<(), Errno> {
        vlan_clone_create(self, unit);
        Ok(())
    }

    fn has_destroy(&self) -> bool {
        true
    }

    fn destroy(&self, ifp: &'static Ifnet) -> Result<(), Errno> {
        vlan_clone_destroy(ifp);
        Ok(())
    }
}

impl NetDriver for Vlan {
    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        vlan_ioctl(vlan_of(ifp), cmd, data)
    }

    fn enqueue(&self, ifp: &'static Ifnet, m: MbufBox) -> Result<(), Errno> {
        vlan_enqueue(self, ifp, m)
    }

    fn qstart(&self, ifq: &'static Ifqueue) {
        vlan_start(self, ifq);
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

/// `ifp->if_softc` of a vlan: the [`Vlan`] the interface's driver is. `panic(9)` for an
/// interface of another driver (the C's cast would read another softc).
fn vlan_of(ifp: &Ifnet) -> &'static Vlan {
    let sc = ifp
        .if_driver
        .get()
        .and_then(|d| (**d).as_any())
        .and_then(|a| a.downcast_ref::<Vlan>());
    match sc {
        Some(sc) => sc,
        None => ifp
            .if_xname
            .with_str(|n| kpanic(format_args!("{}: not a vlan", Str(n)))),
    }
}

/// `vlan_tagh` or `svlan_tagh`, by ethertype.
fn vlan_tagh(etype: u16) -> &'static TagTable {
    if etype == ETHERTYPE_QINQ {
        &SVLAN_TAGH
    } else {
        &VLAN_TAGH
    }
}

/// `&tagh[TAG_HASH(tag)]`.
fn vlan_list(etype: u16, tag: u16) -> &'static EntryWord {
    &vlan_tagh(etype)[usize::from(tag & TAG_HASH_MASK)]
}

/// `suser(curproc)` through the glue `G` (what [`vlanattach`] publishes): `EPERM` without a
/// current thread.
fn curproc_suser<G: ProcGlue>() -> Result<(), Errno> {
    G::with_curproc(|p| p.map_or(Err(Errno::EPERM), suser))
}

/// `vlanattach(count)`: the vlan and svlan cloners registered (the tag tables are statics)
/// and the privilege check of `SIOCSETVLAN` published for the glue `G`.
pub fn vlanattach<G: ProcGlue>(_count: i32) {
    let _ = VLAN_SUSER.set(curproc_suser::<G>);

    if_clone_attach(&VLAN_CLONER);
    if_clone_attach(&SVLAN_CLONER);
}

/// `vlan_clone_create(ifc, unit)`: `vlan<unit>` (or `svlan<unit>`) made, an Ethernet
/// interface with no parent, down.
fn vlan_clone_create(ifc: &'static VlanCloner, unit: i32) {
    let Some(b) = MBox::new(M_DEVBUF, M_WAITOK, Vlan::new(ifc.etype)) else {
        kpanic(format_args!("vlan_clone_create: out of memory"));
    };
    // Leaked: the deviation in the module's docs.
    let sc: &'static Vlan = MBox::leak(b);
    sc.sc_ltask.set_ref(vlan_link_hook, sc);
    sc.sc_dtask.set_ref(vlan_ifdetach, sc);
    let ifp = sc.ifp();
    ifp.if_xname
        .set(clone_name(ifc.name, u32::try_from(unit).unwrap_or(0)));
    // NB: flags are not set here
    // NB: mtu is not set here

    sc.sc_txprio.set(IF_HDRPRIO_PACKET);
    sc.sc_rxprio.set(IF_HDRPRIO_OUTER);

    ifp.if_flags.set(IFF_BROADCAST | IFF_MULTICAST);
    ifp.if_xflags.set(IFXF_CLONED | IFXF_MPSAFE);
    // if_qstart, if_enqueue, if_ioctl: the driver's.
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "vlan_clone_create: a fresh interface with a driver"
        ));
    }
    ifp.if_hardmtu.set(0xffff);
    ifp.if_link_state.set(LINK_STATE_DOWN);

    if_counters_alloc(ifp);
    if_attach(ifp);
    ether_ifattach(&sc.sc_ac);
    ifp.if_hdrlen.set(EVL_ENCAPLEN as u8);
}

/// `vlan_clone_destroy(ifp)`: the vlan taken down under the net lock, detached, and its
/// multicast records freed once no reader can stand on it.
fn vlan_clone_destroy(ifp: &'static Ifnet) {
    let sc = vlan_of(ifp);

    hal::sync::netlock::lock();
    sc.sc_dead.store(true, Ordering::Relaxed);

    if sc.running() {
        vlan_down(sc);
    }
    hal::sync::netlock::unlock();

    ether_ifdetach(ifp);
    if_detach(ifp);
    smr::barrier(false);
    // vlan_multi_free(sc)
    let mcs = core::mem::replace(&mut *sc.sc_mc.lock(), VlanMcs::new());
    drop(mcs);
    // free(sc, M_DEVBUF, sizeof(*sc)): kept (the module's deviations).
}

/// `vlan_transmit(sc, ifp0, m)`: `m` tapped, tagged (by the parent's hardware for an 802.1Q
/// vlan when it can, in the frame otherwise) and queued on the parent; an output error
/// counted when the tag cannot be added or the parent refuses the frame.
fn vlan_transmit(sc: &Vlan, ifp0: &'static Ifnet, mut m: MbufBox) {
    let ifp = sc.ifp();
    let txprio = sc.sc_txprio.get();

    if ifp.if_bpf.is_set() {
        let _ = bpf_mtap_ether(&ifp.if_bpf, &m, BPF_DIRECTION_OUT);
    }

    let mut prio: u8 = if txprio == IF_HDRPRIO_PACKET {
        m.m_pkthdr().pf.prio.get()
    } else {
        txprio as u8
    };

    // IEEE 802.1p has prio 0 and 1 swapped
    if prio <= 1 {
        prio = u8::from(prio == 0);
    }
    let tag = sc.sc_tag.get() | (u16::from(prio) << EVL_PRIO_BITS);

    // If the underlying interface cannot do VLAN tag insertion itself, create an encapsulation
    // header.
    if ifp0.if_capabilities.get() & IFCAP_VLAN_HWTAGGING != 0 && sc.sc_type == ETHERTYPE_VLAN {
        m.m_pkthdr().ether_vtag.set(tag);
        m.m_flags().set(m.flags() | M_VLANTAG);
    } else {
        let Some(n) = vlan_inject(m, sc.sc_type, tag) else {
            vlan_count_oerror(ifp);
            return;
        };
        m = n;
    }

    if if_enqueue(ifp0, m).is_err() {
        vlan_count_oerror(ifp);
    }
}

/// `counters_inc(ifp->if_counters, ifc_oerrors)`.
fn vlan_count_oerror(ifp: &Ifnet) {
    if let Some(c) = ifp.if_counters.get() {
        counters_inc(c, IfCounters::IfcOerrors);
    }
}

/// `vlan_enqueue(ifp, m)`: a packet sent straight to the parent (no queue of the vlan's own)
/// while the send queue is priq's; `ENETDOWN` without a running parent. Another conditioner
/// (pf's queues) queues it on the vlan as any interface (`if_enqueue_ifq`).
fn vlan_enqueue(sc: &Vlan, ifp: &'static Ifnet, m: MbufBox) -> Result<(), Errno> {
    if !ifq_is_priq(ifp.if_snd()) {
        return if_enqueue_ifq(ifp, m);
    }

    let g = smr::read();
    match if_get_smr(sc.sc_ifidx0.get(), &g) {
        Some(ifp0) if ifp0.if_flags.get() & IFF_RUNNING != 0 => {
            if let Some(c) = ifp.if_counters.get() {
                crate::net::if_var::counters_pkt(
                    c,
                    IfCounters::IfcOpackets,
                    IfCounters::IfcObytes,
                    m.m_pkthdr().len.get() as u64,
                );
            }
            vlan_transmit(sc, ifp0, m);
            Ok(())
        }
        _ => {
            drop(m);
            Err(Errno::ENETDOWN)
        }
    }
}

/// `vlan_start(ifq)`: what a non-priq conditioner queued, sent to the running parent, or
/// purged without one.
fn vlan_start(sc: &Vlan, ifq: &'static Ifqueue) {
    let g = smr::read();
    match if_get_smr(sc.sc_ifidx0.get(), &g) {
        Some(ifp0) if ifp0.if_flags.get() & IFF_RUNNING != 0 => {
            while let Some(m) = ifq_dequeue(ifq) {
                vlan_transmit(sc, ifp0, m);
            }
        }
        _ => {
            let _ = ifq_purge(ifq);
        }
    }
}

/// `vlan_strip(m)`: the tag taken off: the hardware's flag cleared, or the 4 bytes taken out
/// of the frame (the addresses moved up over them). `None` when the frame's storage is
/// shared and the copy that unshares it cannot be allocated (the module's deviations).
fn vlan_strip(mut m: MbufBox) -> Option<MbufBox> {
    if m.flags() & M_VLANTAG != 0 {
        m.m_flags().set(m.flags() & !M_VLANTAG);
        return Some(m);
    }

    if let Some(d) = m.data_mut() {
        d.copy_within(0..EVL_ADDRS, EVL_ENCAPLEN);
    } else {
        let mut addrs = [0u8; EVL_ADDRS];
        m_copydata(&m, 0, &mut addrs);
        m_adj(&m, EVL_ENCAPLEN as i32);
        m_copyback(&mut m, 0, &addrs, M_NOWAIT).ok()?;
        return Some(m);
    }
    m_adj(&m, EVL_ENCAPLEN as i32);

    Some(m)
}

/// `vlan_inject(m, type, tag)`: an 802.1Q (or 802.1ad) header of ethertype `etype` and tag
/// `tag` put in the frame's Ethernet header's place. `None` when the frame is lost (no mbuf
/// for the header, or its write failed).
pub fn vlan_inject(m: MbufBox, etype: u16, tag: u16) -> Option<MbufBox> {
    let mut eh = [0u8; ETHER_HDR_LEN];
    m_copydata(&m, 0, &mut eh);
    // struct ether_vlan_header: the addresses, the encapsulation's type and tag, the type.
    let mut evh = [0u8; EVL_HDR_LEN];
    evh[..EVL_ADDRS].copy_from_slice(&eh[..EVL_ADDRS]);
    evh[EVL_ADDRS..EVL_ADDRS + 2].copy_from_slice(&etype.to_be_bytes());
    evh[EVL_ADDRS + 2..EVL_ADDRS + 4].copy_from_slice(&tag.to_be_bytes());
    evh[EVL_ADDRS + 4..].copy_from_slice(&eh[EVL_ADDRS..]);
    m_adj(&m, ETHER_HDR_LEN as i32);
    let mut m = m_prepend(m, (EVL_HDR_LEN + ETHER_ALIGN) as i32, M_DONTWAIT)?;

    m_adj(&m, ETHER_ALIGN as i32);

    m_copyback(&mut m, 0, &evh, M_NOWAIT).ok()?;
    m.m_flags().set(m.flags() & !M_VLANTAG);

    Some(m)
}

/// `vlan_vinput(sc, vtag, m, ns)`: a frame for a vlan, untagged, its priority set by
/// `sc_rxprio`, and received on the vlan; dropped while the vlan does not run.
fn vlan_vinput(sc: &'static Vlan, vtag: u16, m: MbufBox, ns: Option<&mut Netstack>) {
    if !sc.running() {
        drop(m);
        return;
    }

    let Some(m) = vlan_strip(m) else {
        return;
    };

    let rxprio = sc.sc_rxprio.get();
    match rxprio {
        IF_HDRPRIO_PACKET => {}
        IF_HDRPRIO_OUTER => {
            let mut prio = evl_prioftag(vtag) as u8;
            // IEEE 802.1p has prio 0 and 1 swapped
            if prio <= 1 {
                prio = u8::from(prio == 0);
            }
            m.m_pkthdr().pf.prio.set(prio);
        }
        _ => m.m_pkthdr().pf.prio.set(rxprio as u8),
    }

    if_vinput(sc.ifp(), m, ns);
}

/// The running vlan of (`ifidx0`, `tag`, `etype`) on its chain, for the read section `g`.
fn vlan_lookup<'g>(
    list: &'g EntryWord,
    ifidx0: u32,
    tag: u16,
    etype: u16,
    g: &'g SmrRead,
) -> Option<&'g VlanEntry> {
    let mut cur = list.load(g);
    while let Some(e) = cur {
        let e = e.get();
        if e.ifidx0 == ifidx0 && e.tag == tag && e.etype == etype {
            return Some(e);
        }
        cur = e.next.load(g);
    }
    None
}

/// `vlan_input(ifp0, m, sdelim, ns)`: a tagged frame (the hardware's `M_VLANTAG`, or an
/// 802.1Q or 802.1ad header) received on `ifp0`, given to the vlan of its tag (`None`), or
/// back to `ether_input` with `*sdelim` set when no vlan takes it. A priority-tagged frame
/// (VLAN 0, 802.1Q) without a vlan is untagged and returned for the parent itself, unless it
/// tags again (dropped). `None` also when the frame is lost.
pub fn vlan_input(
    ifp0: &'static Ifnet,
    mut m: MbufBox,
    sdelim: &mut bool,
    ns: Option<&mut Netstack>,
) -> Option<MbufBox> {
    let (vtag, etype) = if m.flags() & M_VLANTAG != 0 {
        (m.m_pkthdr().ether_vtag.get(), ETHERTYPE_VLAN)
    } else {
        if (m.m_len().get() as usize) < EVL_HDR_LEN {
            m = m_pullup(m, EVL_HDR_LEN as i32)?;
        }

        let Some(evl) = hal::mem::pod::at::<EtherVlanHeader>(m.data(), 0) else {
            kpanic(format_args!("vlan_input: a pulled up header out of reach"));
        };
        let etype = u16::from_be(evl.evl_encap_proto);
        if etype != ETHERTYPE_VLAN && etype != ETHERTYPE_QINQ {
            kpanic(format_args!("vlan_input: unexpected etype 0x{etype:04x}"));
        }
        (u16::from_be(evl.evl_tag), etype)
    };

    let tag = evl_vlanoftag(vtag);
    let list = vlan_list(etype, tag);

    let g = smr::read();
    if let Some(e) = vlan_lookup(list, ifp0.if_index.get(), tag, etype, &g) {
        vlan_vinput(e.sc, vtag, m, ns);
        return None;
    }

    // VLAN 0 Priority Tagging
    if tag == 0 && etype == ETHERTYPE_VLAN {
        // XXX we should actually use the prio value?
        let m = vlan_strip(m)?;

        let inner = m.data().get(EVL_ADDRS..EVL_ADDRS + 2).map(|t| [t[0], t[1]]);
        if let Some(t) = inner
            && (u16::from_be_bytes(t) == ETHERTYPE_VLAN || u16::from_be_bytes(t) == ETHERTYPE_QINQ)
        {
            drop(m);
            return None;
        }
        return Some(m);
    }

    *sdelim = true;
    Some(m)
}

/// `SMR_SLIST_INSERT_HEAD_LOCKED(list, new)`: `new` at the head of its chain (its next word
/// set before it is published). Under `vlan_tagh_lk` (`w`).
fn vlan_insert(w: &WriteWitness<'_>, list: &EntryWord, new: MArc<VlanEntry>) {
    let r = smr::read();
    drop(new.next.store(w, list.load(&r).map(SmrRef::arc)));
    drop(r);
    drop(list.store(w, Some(new)));
}

/// `SMR_SLIST_REMOVE_LOCKED(list, sc)`: the record of `sc` taken off its chain (the
/// predecessor's word given the successor; the record's own next word left, so a reader
/// standing on it walks on), retired. `panic(9)` when it is not there. Under `vlan_tagh_lk`
/// (`w`).
fn vlan_unlink(w: &WriteWitness<'_>, list: &EntryWord, sc: &Vlan) {
    let r = smr::read();
    let mut word = list;
    let e = loop {
        match word.load(&r) {
            Some(e) if ptr::eq(e.get().sc, sc) => break e.get(),
            Some(e) => word = &e.get().next,
            None => kpanic(format_args!("vlan: a running vlan not on its tag's list")),
        }
    };
    drop(word.store(w, e.next.load(&r).map(SmrRef::arc)));
}

/// `vlan_up(sc)`: the vlan checked against its parent, published on its tag table and hooked
/// to the parent: `Err(ENETRESET)` when it runs (the caller's cue for `vlan_iff`), `ENXIO`
/// without a parent, `EPROTONOSUPPORT` for a parent that is not Ethernet, `ENOBUFS` when the
/// vlan's MTU does not fit, `EADDRINUSE` when another vlan runs with the same key.
fn vlan_up(sc: &'static Vlan) -> Result<(), Errno> {
    let ifp = sc.ifp();

    kassert!(!sc.running());

    let list = vlan_list(sc.sc_type, sc.sc_tag.get());

    let Some(ifp0) = IfRef::get(sc.sc_ifidx0.get()) else {
        return Err(Errno::ENXIO);
    };

    // check vlan will work on top of the parent
    if ifp0.if_type.get() != IFT_ETHER {
        return Err(Errno::EPROTONOSUPPORT);
    }

    let mut hardmtu = ifp0.if_hardmtu.get();
    if ifp0.if_capabilities.get() & IFCAP_VLAN_MTU == 0 {
        hardmtu = hardmtu.wrapping_sub(EVL_ENCAPLEN as u32);
    }

    if ifp.if_mtu.get() > hardmtu {
        return Err(Errno::ENOBUFS);
    }

    // What the table will hold, made before anything changes.
    let entry = VlanEntry {
        ifidx0: sc.sc_ifidx0.get(),
        tag: sc.sc_tag.get(),
        etype: sc.sc_type,
        sc,
        next: SmrArcWord::new(),
        smr: SmrArcLink::new(),
    };
    let Some(entry) = MArc::new(M_DEVBUF, M_WAITOK, entry) else {
        return Err(Errno::ENOMEM);
    };

    // parent is fine, let's prepare the sc to handle packets
    ifp.if_hardmtu.set(hardmtu);
    ifp.if_flags
        .set(ifp.if_flags.get() | (ifp0.if_flags.get() & IFF_SIMPLEX));

    let error = 'scrub: {
        if sc.has(IFVF_PROMISC)
            && let Err(e) = ifpromisc(ifp0.ifp(), true)
        {
            break 'scrub e;
        }

        // Note: In cases like vio(4) and em(4) where the offsets of the csum can be freely
        // defined, we could actually do csum offload for QINQ packets.
        let caps0 = ifp0.if_capabilities.get();
        if sc.sc_type != ETHERTYPE_VLAN {
            // Hardware offload only works with the default VLAN ethernet type (0x8100).
            ifp.if_capabilities.set(0);
        } else if caps0 & (IFCAP_VLAN_HWTAGGING | IFCAP_VLAN_HWOFFLOAD) != 0 {
            // Chips that can do hardware-assisted VLAN encapsulation, can calculate the
            // correct checksum for VLAN tagged packets.
            //
            // Hardware which does checksum offloading, but not VLAN tag injection, have to
            // set IFCAP_VLAN_HWOFFLOAD.
            ifp.if_capabilities
                .set(caps0 & (IFCAP_CSUM_MASK | IFCAP_TSOv4 | IFCAP_TSOv6));
        }

        // commit the sc
        let error = 'unpromisc: {
            let w = match VLAN_TAGH_LK.write_flags(RW_INTR) {
                Ok(w) => w,
                Err(e) => break 'unpromisc e,
            };

            if let Err(e) = vlan_inuse_locked(sc.sc_type, sc.sc_ifidx0.get(), sc.sc_tag.get()) {
                drop(w);
                break 'unpromisc e;
            }

            vlan_insert(&w, list, entry);
            drop(w);

            // Register callback for physical link state changes
            if_linkstatehook_add(&ifp0, Pin::static_ref(&sc.sc_ltask));

            // Register callback if parent wants to unregister
            if_detachhook_add(&ifp0, Pin::static_ref(&sc.sc_dtask));

            // configure the parent to handle packets for this vlan
            vlan_multi_apply(sc, ifp0.ifp(), SIOCADDMULTI);

            // we're running now
            ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
            vlan_link_state(sc, ifp0.if_link_state.get(), ifp0.if_baudrate.get());

            return Err(Errno::ENETRESET);
        };

        if sc.has(IFVF_PROMISC) {
            let _ = ifpromisc(ifp0.ifp(), false); // XXX
        }
        error
    };

    ifp.if_capabilities.set(0);
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_SIMPLEX);
    ifp.if_hardmtu.set(0xffff);

    Err(error)
}

/// `vlan_down(sc)`: the vlan stopped: link down, its send queue drained, unhooked from its
/// parent (promiscuous mode and multicast claims given back) and taken off its tag table.
fn vlan_down(sc: &'static Vlan) {
    let ifp = sc.ifp();
    let list = vlan_list(sc.sc_type, sc.sc_tag.get());

    kassert!(sc.running());

    vlan_link_state(sc, LINK_STATE_DOWN, 0);
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);

    ifq_barrier(ifp.if_snd());

    if let Some(ifp0) = IfRef::get(sc.sc_ifidx0.get()) {
        if sc.has(IFVF_PROMISC) {
            let _ = ifpromisc(ifp0.ifp(), false);
        }
        vlan_multi_apply(sc, ifp0.ifp(), SIOCDELMULTI);
        if_detachhook_del(&ifp0, &sc.sc_dtask);
        if_linkstatehook_del(&ifp0, &sc.sc_ltask);
    }

    {
        let w = VLAN_TAGH_LK.write();
        vlan_unlink(&w, list, sc);
    }

    ifp.if_capabilities.set(0);
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_SIMPLEX);
    ifp.if_hardmtu.set(0xffff);
}

/// The softc a hook's task was set with ([`Task::set_ref`] in `vlan_clone_create`).
fn vlan_of_task(v: &'static (dyn Any + Send + Sync)) -> &'static Vlan {
    match v.downcast_ref::<Vlan>() {
        Some(sc) => sc,
        None => kpanic(format_args!("vlan: a hook's argument is not a vlan")),
    }
}

/// `vlan_ifdetach(v)`: the parent is going away: the vlan taken down (and its `IFF_UP`
/// cleared) and forgets it. A detach hook, under the net lock.
fn vlan_ifdetach(v: &'static (dyn Any + Send + Sync)) {
    let sc = vlan_of_task(v);
    let ifp = sc.ifp();

    if sc.running() {
        vlan_down(sc);
        ifp.if_flags.set(ifp.if_flags.get() & !IFF_UP);
    }

    sc.sc_ifidx0.set(0);
}

/// `vlan_link_hook(v)`: the parent's link state (down without a parent) copied to the vlan.
fn vlan_link_hook(v: &'static (dyn Any + Send + Sync)) {
    let sc = vlan_of_task(v);

    let (link, baud) = match IfRef::get(sc.sc_ifidx0.get()) {
        Some(ifp0) => (ifp0.if_link_state.get(), ifp0.if_baudrate.get()),
        None => (LINK_STATE_DOWN, 0),
    };

    vlan_link_state(sc, link, baud);
}

/// `vlan_link_state(sc, link, baud)`: the vlan's link state and speed set, the change
/// announced.
fn vlan_link_state(sc: &'static Vlan, link: u8, baud: u64) {
    let ifp = sc.ifp();
    if ifp.if_link_state.get() == link {
        return;
    }

    ifp.if_link_state.set(link);
    ifp.if_baudrate.set(baud);

    if_link_state_change(ifp);
}

/// The request's `struct ifreq`, read and written in place (`EINVAL` for a request shorter
/// than one, which `ifioctl` never sends).
fn ifreq(data: &mut [u8]) -> Result<&mut Ifreq, Errno> {
    hal::mem::pod::view_mut::<Ifreq>(data, 0).ok_or(Errno::EINVAL)
}

/// The request's `struct if_parent`, read and written in place.
fn if_parent(data: &mut [u8]) -> Result<&mut IfParent, Errno> {
    hal::mem::pod::view_mut::<IfParent>(data, 0).ok_or(Errno::EINVAL)
}

/// `vlan_ioctl(ifp, cmd, data)`: the vlan's requests; `ENXIO` once it is being destroyed. A
/// request that leaves `ENETRESET` has the parent's promiscuous mode brought in line
/// (`vlan_iff`). Under the net lock (`ifioctl`'s, detached) and, but for the media
/// requests, the kernel lock.
fn vlan_ioctl(sc: &'static Vlan, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    let ifp = sc.ifp();

    if sc.sc_dead.load(Ordering::Relaxed) {
        return Err(Errno::ENXIO);
    }

    let error = match cmd {
        SIOCSIFADDR | SIOCSIFFLAGS => {
            if cmd == SIOCSIFADDR {
                ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            }
            if ifp.if_flags.get() & IFF_UP != 0 {
                if sc.running() {
                    Err(Errno::ENETRESET)
                } else {
                    vlan_up(sc)
                }
            } else if sc.running() {
                vlan_down(sc);
                Ok(())
            } else {
                Ok(())
            }
        }

        SIOCSIFXFLAGS => {
            let lro = i32::from(ifreq(data)?.ifr_flags()) & IFXF_LRO != 0;
            if let Some(ifp0) = IfRef::get(sc.sc_ifidx0.get()) {
                let _ = ifsetlro(ifp0.ifp(), lro);
            }
            Ok(())
        }

        SIOCSVNETID => {
            let vnetid = ifreq(data)?.ifr_vnetid();
            if vnetid < i64::from(EVL_VLID_MIN) || vnetid > i64::from(EVL_VLID_MAX) {
                Err(Errno::EINVAL)
            } else {
                let tag = vnetid as u16;
                if tag == sc.sc_tag.get() {
                    Ok(())
                } else {
                    vlan_set_vnetid(sc, tag)
                }
            }
        }

        SIOCGVNETID => {
            let tag = sc.sc_tag.get();
            if tag == EVL_VLID_NULL {
                Err(Errno::EADDRNOTAVAIL)
            } else {
                ifreq(data)?.set_ifr_vnetid(i64::from(tag));
                Ok(())
            }
        }

        SIOCDVNETID => {
            // The shortcut SIOCSVNETID takes (the module's deviations, U82).
            if sc.sc_tag.get() == EVL_VLID_NULL {
                Ok(())
            } else {
                vlan_set_vnetid(sc, EVL_VLID_NULL)
            }
        }

        SIOCSIFPARENT => {
            let parent = if_parent(data)?.ifp_parent;
            vlan_set_parent(sc, &parent)
        }

        SIOCGIFPARENT => match IfRef::get(sc.sc_ifidx0.get()) {
            None => Err(Errno::EADDRNOTAVAIL),
            Some(ifp0) => {
                if_parent(data)?.ifp_parent = ifp0.if_xname.get();
                Ok(())
            }
        },

        SIOCDIFPARENT => vlan_del_parent(sc),

        SIOCADDMULTI => vlan_multi_add(sc, data),

        SIOCDELMULTI => vlan_multi_del(sc, data),

        SIOCGIFMEDIA => vlan_media_get(sc, data),

        SIOCSIFMEDIA => Err(Errno::ENOTTY),

        SIOCSIFLLADDR => vlan_setlladdr(sc, data),

        SIOCSETVLAN => vlan_set_compat(sc, data),

        SIOCGETVLAN => vlan_get_compat(sc, data),

        SIOCSTXHPRIO => {
            let hdrprio = ifreq(data)?.ifr_hdrprio();
            if_txhprio_l2_check(hdrprio).map(|()| sc.sc_txprio.set(hdrprio))
        }

        SIOCGTXHPRIO => {
            ifreq(data)?.set_ifr_hdrprio(sc.sc_txprio.get());
            Ok(())
        }

        SIOCSRXHPRIO => {
            let hdrprio = ifreq(data)?.ifr_hdrprio();
            if_rxhprio_l2_check(hdrprio).map(|()| sc.sc_rxprio.set(hdrprio))
        }

        SIOCGRXHPRIO => {
            ifreq(data)?.set_ifr_hdrprio(sc.sc_rxprio.get());
            Ok(())
        }

        _ => ether_ioctl(ifp, &sc.sc_ac, cmd, data),
    };

    match error {
        Err(Errno::ENETRESET) => vlan_iff(sc),
        error => error,
    }
}

/// `vlan_iff(sc)`: the parent made promiscuous while the vlan is (or has its own address),
/// and not any more when it is not; nothing for a vlan that does not run but the flag.
fn vlan_iff(sc: &'static Vlan) -> Result<(), Errno> {
    let promisc = if sc.sc_ac.ac_if.if_flags.get() & IFF_PROMISC != 0 || sc.has(IFVF_LLADDR) {
        IFVF_PROMISC
    } else {
        0
    };

    if sc.sc_flags.get() & IFVF_PROMISC == promisc {
        return Ok(());
    }

    let mut error = Ok(());
    if sc.running()
        && let Some(ifp0) = IfRef::get(sc.sc_ifidx0.get())
    {
        error = ifpromisc(ifp0.ifp(), promisc != 0);
    }

    if error.is_ok() {
        sc.sc_flags
            .set((sc.sc_flags.get() & !IFVF_PROMISC) | promisc);
    }

    error
}

/// `vlan_setlladdr(sc, ifr)`: the vlan's own address (`IFVF_LLADDR`), or the parent's again
/// for 00:00:00:00:00:00; `Err(ENETRESET)` when it changed (the promiscuous mode follows
/// `IFVF_LLADDR`). The parent's address taken back is also written into the request, which
/// `ifioctl` reads after this call and sets as the interface's (`SIOCSIFLLADDR` is `_IOW`:
/// nothing of the request goes back to userland), so the zero it carried does not replace
/// the address chosen here (the C's slip, if.c:2446-2448; the module's Deviations).
fn vlan_setlladdr(sc: &'static Vlan, data: &mut [u8]) -> Result<(), Errno> {
    let ifp = sc.ifp();
    let req = ifreq(data)?;
    let mut sa = req.ifr_addr();
    let mut lladdr = [0u8; ETHER_ADDR_LEN];
    lladdr.copy_from_slice(&sa.sa_data[..ETHER_ADDR_LEN]);

    // setting the mac addr to 00:00:00:00:00:00 means reset lladdr
    let flag = if lladdr == ETHERANYADDR {
        if let Some(ifp0) = IfRef::get(sc.sc_ifidx0.get()) {
            lladdr = if_lladdr(&ifp0);
            sa.sa_data[..ETHER_ADDR_LEN].copy_from_slice(&lladdr);
            req.set_ifr_addr(&sa);
        }
        0
    } else {
        IFVF_LLADDR
    };

    if lladdr == if_lladdr(ifp) && sc.sc_flags.get() & IFVF_LLADDR == flag {
        // nop
        return Ok(());
    }

    // commit
    let _ = if_setlladdr(ifp, &lladdr);
    sc.sc_flags.set((sc.sc_flags.get() & !IFVF_LLADDR) | flag);

    Err(Errno::ENETRESET)
}

/// `vlan_set_vnetid(sc, tag)`: the VLAN id changed; a running vlan is moved to the new key's
/// chain (its link reported down meanwhile), `EADDRINUSE` when another running vlan holds the
/// key. The new key's record is made before anything changes (`ENOMEM`, which the C's
/// in-place rewrite cannot meet) and dropped unpublished when the key is taken.
fn vlan_set_vnetid(sc: &'static Vlan, tag: u16) -> Result<(), Errno> {
    let ifp = sc.ifp();
    let link = ifp.if_link_state.get();
    let baud = ifp.if_baudrate.get();
    let running = sc.running();

    let entry = if running {
        let entry = VlanEntry {
            ifidx0: sc.sc_ifidx0.get(),
            tag,
            etype: sc.sc_type,
            sc,
            next: SmrArcWord::new(),
            smr: SmrArcLink::new(),
        };
        match MArc::new(M_DEVBUF, M_WAITOK, entry) {
            Some(entry) => Some(entry),
            None => return Err(Errno::ENOMEM),
        }
    } else {
        None
    };

    let relink = running && link_state_is_up(link);
    if relink {
        vlan_link_state(sc, LINK_STATE_DOWN, 0);
    }

    let error = 'unlock: {
        let w = VLAN_TAGH_LK.write();

        if let Err(e) = vlan_inuse_locked(sc.sc_type, sc.sc_ifidx0.get(), tag) {
            break 'unlock Err(e);
        }

        match entry {
            Some(entry) => {
                vlan_unlink(&w, vlan_list(sc.sc_type, sc.sc_tag.get()), sc);
                sc.sc_tag.set(tag);
                vlan_insert(&w, vlan_list(sc.sc_type, tag), entry);
            }
            None => sc.sc_tag.set(tag),
        }
        Ok(())
    };

    if relink {
        vlan_link_state(sc, link, baud);
    }

    error
}

/// `vlan_set_parent(sc, parent)`: the vlan stacked on the Ethernet interface named `parent`
/// (its address taken unless the vlan has its own): `EINVAL` for no such interface,
/// `EPROTONOSUPPORT` for one that is not Ethernet, `EBUSY` while the vlan runs, `EADDRINUSE`
/// when a running vlan has the tag there. Under the kernel lock (`if_unit`).
fn vlan_set_parent(sc: &'static Vlan, parent: &[u8]) -> Result<(), Errno> {
    let ifp = sc.ifp();

    let Some(ifp0) = IfRef::unit(parent) else {
        return Err(Errno::EINVAL);
    };

    if ifp0.if_type.get() != IFT_ETHER {
        return Err(Errno::EPROTONOSUPPORT);
    }

    if sc.sc_ifidx0.get() == ifp0.if_index.get() {
        // nop
        return Ok(());
    }

    if sc.running() {
        return Err(Errno::EBUSY);
    }

    vlan_inuse(sc.sc_type, ifp0.if_index.get(), sc.sc_tag.get())?;

    if ether_brport_isset(ifp).is_err() {
        let _ = ifsetlro(ifp0.ifp(), false);
    }

    // commit
    sc.sc_ifidx0.set(ifp0.if_index.get());
    if !sc.has(IFVF_LLADDR) {
        let _ = if_setlladdr(ifp, &if_lladdr(&ifp0));
    }

    Ok(())
}

/// `vlan_del_parent(sc)`: the parent forgotten (and its address, unless the vlan has its
/// own); `EBUSY` while the vlan runs.
fn vlan_del_parent(sc: &'static Vlan) -> Result<(), Errno> {
    let ifp = sc.ifp();

    if sc.running() {
        return Err(Errno::EBUSY);
    }

    // commit
    sc.sc_ifidx0.set(0);
    if !sc.has(IFVF_LLADDR) {
        let _ = if_setlladdr(ifp, &ETHERANYADDR);
    }

    Ok(())
}

/// `vlan_set_compat(ifp, ifr)`: `SIOCSETVLAN`, the old configuration request: the
/// superuser's (`EPERM`, before the copy's `EFAULT`), its `struct vlanreq` at `ifr_data`
/// applied as `SIOCSVNETID`, `SIOCSIFPARENT` and `SIOCSIFFLAGS` with `IFF_UP` (put back as it
/// was when the up is refused; kept, as the C, when the vlan came up and `vlan_iff` failed
/// after it), or as `SIOCDIFPARENT` for an empty parent.
fn vlan_set_compat(sc: &'static Vlan, data: &mut [u8]) -> Result<(), Errno> {
    let ifp = sc.ifp();

    match VLAN_SUSER.get() {
        Some(suser) => suser()?,
        None => return Err(Errno::EPERM),
    }

    let uaddr = ifreq(data)?.ifr_data();
    let vlr = UserPtr::<Vlanreq>::new(uaddr as usize).copyin()?;

    if vlr.vlr_parent[0] == 0 {
        return vlan_ioctl(sc, SIOCDIFPARENT, data);
    }

    let mut req = Ifreq::zeroed();
    req.ifr_name = ifp.if_xname.get();
    req.set_ifr_vnetid(i64::from(vlr.vlr_tag));
    vlan_ioctl(
        sc,
        SIOCSVNETID,
        hal::user::bytes_of_mut(core::slice::from_mut(&mut req)),
    )?;

    let mut parent = IfParent {
        ifp_name: ifp.if_xname.get(),
        ifp_parent: vlr.vlr_parent,
    };
    vlan_ioctl(
        sc,
        SIOCSIFPARENT,
        hal::user::bytes_of_mut(core::slice::from_mut(&mut parent)),
    )?;

    let mut req = Ifreq::zeroed();
    req.ifr_name = ifp.if_xname.get();
    let was_up = ifp.if_flags.get() & IFF_UP;
    ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
    let error = vlan_ioctl(
        sc,
        SIOCSIFFLAGS,
        hal::user::bytes_of_mut(core::slice::from_mut(&mut req)),
    );
    // A refused up puts the flag back as it was, as `ifioctl`'s own `SIOCSIFFLAGS` does
    // (if.c:2326-2328), where the C leaves it set here (:1017-1018; the module's Deviations).
    // An error after the vlan came up (the parent's promiscuous mode refused in `vlan_iff`)
    // leaves it up and running, as the C.
    if error.is_err() && !sc.running() {
        ifp.if_flags.set((ifp.if_flags.get() & !IFF_UP) | was_up);
    }
    error
}

/// `vlan_get_compat(ifp, ifr)`: `SIOCGETVLAN`, the parent's name and the tag copied out to
/// `ifr_data` as a `struct vlanreq`.
fn vlan_get_compat(sc: &'static Vlan, data: &mut [u8]) -> Result<(), Errno> {
    let mut vlr = Vlanreq::default();
    if let Some(p) = IfRef::get(sc.sc_ifidx0.get()) {
        vlr.vlr_parent = p.if_xname.get();
    }

    vlr.vlr_tag = sc.sc_tag.get();

    let uaddr = ifreq(data)?.ifr_data();
    UserPtr::<Vlanreq>::new(uaddr as usize).copyout(&vlr)
}

/// `vlan_inuse(type, ifidx, tag)`: a quick check of the running vlans for the configuration
/// (`EADDRINUSE`); a vlan that is down may share it, and `vlan_up` catches it then. `EINTR`
/// when a signal interrupts the wait for the lock.
fn vlan_inuse(etype: u16, ifidx: u32, tag: u16) -> Result<(), Errno> {
    let _r = VLAN_TAGH_LK.read_flags(RW_INTR)?;
    vlan_inuse_locked(etype, ifidx, tag)
}

/// `vlan_inuse_locked(type, ifidx, tag)`: `EADDRINUSE` when a running vlan of ethertype
/// `etype` already has `tag` on the parent `ifidx`. Under `vlan_tagh_lk`.
fn vlan_inuse_locked(etype: u16, ifidx: u32, tag: u16) -> Result<(), Errno> {
    let g = smr::read();
    // "wat": the C compares the type although each table holds one.
    match vlan_lookup(vlan_list(etype, tag), ifidx, tag, etype, &g) {
        Some(_) => Err(Errno::EADDRINUSE),
        None => Ok(()),
    }
}

/// `vlan_multi_add(sc, ifr)`: a multicast address or range joined on the vlan and, when it is
/// new there, remembered (so that up and down replay it) and told to the parent while the
/// vlan runs: `ENOMEM` when the record cannot be made, the parent's error (the join undone)
/// when it refuses.
fn vlan_multi_add(sc: &'static Vlan, data: &mut [u8]) -> Result<(), Errno> {
    match ether_addmulti(data, &sc.sc_ac) {
        Err(Errno::ENETRESET) => {}
        error => return error,
    }

    // This is new multicast address. We have to tell parent about it. Also, remember this
    // multicast address so that we can delete them on unconfigure.
    let addr = data.get(IFNAMSIZ..).unwrap_or(&[]);
    // As ether_addmulti() returned ENETRESET, this cannot fail.
    let Ok((lo, hi)) = ether_multiaddr(addr) else {
        kpanic(format_args!(
            "vlan_multi_add: an address ether_addmulti took"
        ));
    };
    let len = addr.len().min(VLAN_MC_ADDR_MAX);
    let mut rec = VlanMc {
        lo,
        hi,
        addr: [0; VLAN_MC_ADDR_MAX],
        len: len as u16,
        next: None,
    };
    rec.addr[..len].copy_from_slice(&addr[..len]);
    let Some(mc) = MBox::new(M_DEVBUF, M_NOWAIT, rec) else {
        let _ = ether_delmulti(data, &sc.sc_ac);
        return Err(Errno::ENOMEM);
    };
    sc.sc_mc.lock().push(mc);

    // The parent holds the vlan's claims while it runs (the module's deviations, U83).
    let error = if sc.running()
        && let Some(ifp0) = IfRef::get(sc.sc_ifidx0.get())
    {
        if_ioctl(ifp0.ifp(), SIOCADDMULTI, data)
    } else {
        Ok(())
    };

    if let Err(e) = error {
        // ioctl_failed: the record just pushed taken off by its key. An add and the replays
        // hold the net lock exclusively, but a delete may hold it shared (`soclose` ->
        // `in_pcbdetach` -> `ip_freemoptions` -> `in_delmulti`) and removes its own record
        // by key in between, so the head is not known to be this one.
        let mc = sc.sc_mc.lock().remove(lo, hi);
        kassert!(mc.is_some());
        drop(mc);
        let _ = ether_delmulti(data, &sc.sc_ac);
        return Err(e);
    }

    Ok(())
}

/// `vlan_multi_del(sc, ifr)`: a multicast address or range the vlan joined left, the parent
/// told while the vlan runs (the leave undone when it refuses), the record forgotten with
/// the last claim: `EINVAL` for a range the vlan does not have or did not add.
fn vlan_multi_del(sc: &'static Vlan, data: &mut [u8]) -> Result<(), Errno> {
    // Find a key to lookup vlan_mc_entry. We have to do this before calling ether_delmulti
    // for obvious reason.
    let (lo, hi) = ether_multiaddr(data.get(IFNAMSIZ..).unwrap_or(&[]))?;
    let known = sc
        .sc_ac
        .multiaddrs()
        .iter()
        .any(|enm| enm.enm_addrlo == lo && enm.enm_addrhi == hi);
    if !known {
        return Err(Errno::EINVAL);
    }

    // We won't delete entries we didn't add
    if !sc.sc_mc.lock().contains(lo, hi) {
        return Err(Errno::EINVAL);
    }

    match ether_delmulti(data, &sc.sc_ac) {
        Err(Errno::ENETRESET) => {}
        error => return error,
    }

    if sc.running() {
        let error = match IfRef::get(sc.sc_ifidx0.get()) {
            Some(ifp0) => if_ioctl(ifp0.ifp(), SIOCDELMULTI, data),
            None => Ok(()),
        };

        if let Err(e) = error {
            let _ = ether_addmulti(data, &sc.sc_ac);
            return Err(e);
        }
    }

    // forget about this address
    let gone = sc.sc_mc.lock().remove(lo, hi);
    drop(gone);

    Ok(())
}

/// `vlan_media_get(sc, ifr)`: the parent's media (`ENOTTY` without a parent).
fn vlan_media_get(sc: &'static Vlan, data: &mut [u8]) -> Result<(), Errno> {
    match IfRef::get(sc.sc_ifidx0.get()) {
        Some(ifp0) => if_ioctl(ifp0.ifp(), SIOCGIFMEDIA, data),
        None => Err(Errno::ENOTTY),
    }
}

/// `vlan_multi_apply(sc, ifp0, cmd)`: every multicast address the vlan holds sent to the
/// parent (`SIOCADDMULTI` when the vlan comes up, `SIOCDELMULTI` when it goes down), the
/// parent's answers ignored. The chain is taken out of its mutex for the walk (a driver's
/// request may sleep) and put back; every caller holds the net lock, as every writer of the
/// chain does.
fn vlan_multi_apply(sc: &Vlan, ifp0: &'static Ifnet, cmd: u64) {
    let mcs = core::mem::replace(&mut *sc.sc_mc.lock(), VlanMcs::new());

    // struct ifreq with room for a struct sockaddr_storage, a union aligned as both
    // (if_vlan.c:1200-1207): words of 8 lent as bytes, so a parent that views the request as
    // its structure (`bsd`'s drivers through their bridge, which refuses an unaligned
    // request over 64 bytes) gets it aligned wherever the frame puts the buffer.
    let mut words = [0u64; VLAN_MC_REQ_WORDS];
    let ifr = hal::user::bytes_of_mut(&mut words[..]);
    ifr[..IFNAMSIZ].copy_from_slice(&ifp0.if_xname.get());
    let mut p = mcs.head.as_deref();
    while let Some(mc) = p {
        let len = usize::from(mc.len);
        ifr[IFNAMSIZ..].fill(0);
        ifr[IFNAMSIZ..IFNAMSIZ + len].copy_from_slice(&mc.addr[..len]);

        let _ = if_ioctl(ifp0, cmd, ifr);
        p = mc.next.as_deref();
    }

    let mut g = sc.sc_mc.lock();
    kassert!(g.head.is_none());
    *g = mcs;
}

const _: () = assert!(VLAN_MC_REQ_WORDS * size_of::<u64>() == IFNAMSIZ + VLAN_MC_ADDR_MAX);

/// Every reference the tag tables hold forgotten, never retired: the records live in an
/// earlier test's memory (`testing.md`, the test resets).
#[cfg(any(test, feature = "doubles"))]
pub fn vlan_test_reset() {
    let w = VLAN_TAGH_LK.write();
    for word in VLAN_TAGH.iter().chain(SVLAN_TAGH.iter()) {
        core::mem::forget(word.take(&w));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use sysdefs::net::ethertypes::ETHERTYPE_IP;
    use sysdefs::net::if_::{IFCAP_CSUM_IPv4, IFCAP_LRO, LINK_STATE_UP};

    use super::*;
    use crate::fs::testfs::TestGlue;
    use crate::net::if_::tests::{ioctl_setup, with_smr_thread};
    use crate::net::if_::{if_deactivate, if_put, if_unit, test_ifnet, test_ifnet_fresh};
    use crate::net::ifq::{IfqLocked, QueueDiscipline, ifq_attach};
    use crate::net::mbuf::{M_COPYALL, Mbuf, MbufList, m_copym, m_devget, ml_dequeue, ml_len};
    use crate::proc::Thread;

    /// The parent's address (and the frames' source).
    const PEER: [u8; 6] = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
    /// The frames' destination.
    const DST: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    /// A parent's driver: the frames it was given (with the hardware tag, when flagged) and
    /// the multicast requests it was sent; `SIOCADDMULTI` answers `EIO` while `fail` is set,
    /// `SIOCSIFFLAGS` while `fail_flags` is.
    struct Parent {
        sent: Mutex<Vec<(Vec<u8>, Option<u16>)>>,
        multi: Mutex<Vec<(u64, Vec<u8>)>>,
        fail: AtomicBool,
        fail_flags: AtomicBool,
        /// Multicast requests refused for their alignment, as `bsd`'s bridge refuses them.
        unaligned: Mutex<u32>,
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl NetDriver for Parent {
        fn ioctl(&self, _ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
            if cmd == SIOCADDMULTI || cmd == SIOCDELMULTI {
                // `bsd`'s drivers view the request as their structure: their bridge refuses
                // one over 64 bytes that is not aligned to 8 (sys/bsd/net/if_.rs).
                if data.len() > 64 && !data.as_ptr().addr().is_multiple_of(align_of::<u64>()) {
                    *lock(&self.unaligned) += 1;
                    return Err(Errno::EINVAL);
                }
                lock(&self.multi).push((cmd, data[IFNAMSIZ..].to_vec()));
                if cmd == SIOCADDMULTI && self.fail.load(Ordering::Relaxed) {
                    return Err(Errno::EIO);
                }
            }
            if cmd == SIOCSIFFLAGS && self.fail_flags.load(Ordering::Relaxed) {
                return Err(Errno::EIO);
            }
            Ok(())
        }

        fn enqueue(&self, _ifp: &'static Ifnet, m: MbufBox) -> Result<(), Errno> {
            let vtag = (m.flags() & M_VLANTAG != 0).then(|| m.m_pkthdr().ether_vtag.get());
            lock(&self.sent).push((bytes(&m), vtag));
            Ok(())
        }
    }

    /// `f` under the kernel lock (the cloners' and the requests' context).
    fn klocked<R>(f: impl FnOnce() -> R) -> R {
        hal::sync::klock::kernel_lock();
        let r = f();
        hal::sync::klock::kernel_unlock();
        r
    }

    /// The request tests' fixture with no vlan published and `curproc` the root thread.
    fn setup() -> (MutexGuard<'static, ()>, &'static Thread<TestGlue>) {
        let (g, p) = ioctl_setup();
        vlan_test_reset();
        TestGlue::set_curproc(Some(p));
        let _ = VLAN_SUSER.set(curproc_suser::<TestGlue>);
        (g, p)
    }

    /// An Ethernet parent `name` with capabilities `caps`, up and running, attached.
    fn parent(name: &[u8], caps: u32) -> (&'static Ifnet, &'static Parent) {
        let ac: &'static Arpcom = Box::leak(Box::new(Arpcom::new()));
        let d: &'static Parent = Box::leak(Box::new(Parent {
            sent: Mutex::new(Vec::new()),
            multi: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
            fail_flags: AtomicBool::new(false),
            unaligned: Mutex::new(0),
        }));
        let ifp = &ac.ac_if;
        let mut n = [0u8; IFNAMSIZ];
        n[..name.len()].copy_from_slice(name);
        ifp.if_xname.set(n);
        assert!(ifp.if_driver.set(d).is_ok());
        ifp.if_xflags.set(IFXF_MPSAFE);
        ifp.if_flags
            .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST | IFF_RUNNING | IFF_UP);
        ifp.if_capabilities.set(caps);
        ac.ac_enaddr.set(PEER);
        klocked(|| {
            if_attach(ifp);
            ether_ifattach(ac);
        });
        (ifp, d)
    }

    /// `ifconfig <cloner><unit> create`.
    fn create(c: &'static VlanCloner, unit: i32) -> &'static Vlan {
        assert_eq!(klocked(|| c.create(unit)), Ok(()));
        let name = clone_name(c.name, unit as u32);
        let ifp = klocked(|| if_unit(&name)).expect("created");
        if_put(Some(ifp));
        vlan_of(ifp)
    }

    /// The vlan's parent and tag set as the requests would (the vlan down).
    fn configure(sc: &Vlan, ifp0: &Ifnet, tag: u16) {
        sc.sc_ifidx0.set(ifp0.if_index.get());
        sc.sc_tag.set(tag);
    }

    /// `if_ioctl` as `ifioctl` calls it: under the kernel lock and the net lock, detached.
    fn req(sc: &'static Vlan, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        klocked(|| {
            hal::sync::netlock::lock();
            let r = if_ioctl(sc.ifp(), cmd, data);
            hal::sync::netlock::unlock();
            r
        })
    }

    /// `ifconfig vlanN up` (`ifioctl`'s `SIOCSIFFLAGS` sets the flag, then asks the driver).
    fn up(sc: &'static Vlan) -> Result<(), Errno> {
        let ifp = sc.ifp();
        ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
        req(sc, SIOCSIFFLAGS, &mut [0u8; 32])
    }

    /// `ifconfig vlanN down`.
    fn down(sc: &'static Vlan) -> Result<(), Errno> {
        let ifp = sc.ifp();
        ifp.if_flags.set(ifp.if_flags.get() & !IFF_UP);
        req(sc, SIOCSIFFLAGS, &mut [0u8; 32])
    }

    /// A frame to `DST` from `PEER` with an 802.1Q or 802.1ad header (`etype`, `vtag`) in
    /// front of the type `inner` and `payload`.
    fn tagged(etype: u16, vtag: u16, inner: u16, payload: &[u8]) -> MbufBox {
        let mut f = Vec::new();
        f.extend_from_slice(&DST);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&etype.to_be_bytes());
        f.extend_from_slice(&vtag.to_be_bytes());
        f.extend_from_slice(&inner.to_be_bytes());
        f.extend_from_slice(payload);
        m_devget(&f, 0).expect("an mbuf")
    }

    /// The same frame untagged.
    fn untagged(inner: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&DST);
        f.extend_from_slice(&PEER);
        f.extend_from_slice(&inner.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// The whole of a packet's bytes.
    fn bytes(m: &Mbuf) -> Vec<u8> {
        let mut b = std::vec![0u8; m.m_pkthdr().len.get() as usize];
        m_copydata(m, 0, &mut b);
        b
    }

    /// The vlan the table of `etype` publishes for (`ifidx0`, `tag`).
    fn published(etype: u16, ifidx0: u32, tag: u16) -> Option<&'static Vlan> {
        let g = smr::read();
        vlan_lookup(vlan_list(etype, tag), ifidx0, tag, etype, &g).map(|e| e.sc)
    }

    /// Whether the table of `etype` publishes `sc` for (`ifidx0`, `tag`).
    fn publishes(etype: u16, ifidx0: u32, tag: u16, sc: &Vlan) -> bool {
        published(etype, ifidx0, tag).is_some_and(|p| ptr::eq(p, sc))
    }

    #[test]
    fn a_new_vlan_is_a_down_ethernet_interface_with_the_c_s_defaults() {
        let (_g, _p) = setup();
        let sc = create(&VLAN_CLONER, 0);
        let ifp = sc.ifp();
        assert_eq!(&ifp.if_xname.get()[..6], b"vlan0\0");
        assert_eq!(ifp.if_flags.get(), IFF_BROADCAST | IFF_MULTICAST);
        assert_eq!(ifp.if_xflags.get(), IFXF_CLONED | IFXF_MPSAFE);
        assert_eq!(ifp.if_hardmtu.get(), 0xffff);
        assert_eq!(ifp.if_mtu.get(), 1500);
        assert_eq!(ifp.if_link_state.get(), LINK_STATE_DOWN);
        assert_eq!(ifp.if_type.get(), IFT_ETHER);
        assert_eq!(ifp.if_hdrlen.get(), EVL_ENCAPLEN as u8);
        assert_eq!(sc.sc_type, ETHERTYPE_VLAN);
        assert_eq!(sc.sc_txprio.get(), IF_HDRPRIO_PACKET);
        assert_eq!(sc.sc_rxprio.get(), IF_HDRPRIO_OUTER);
        assert!(ifp.if_counters.get().is_some());
        assert_eq!(sc.sc_ac.ac_enaddr.get(), [0; 6]);

        let s = create(&SVLAN_CLONER, 3);
        assert_eq!(&s.ifp().if_xname.get()[..7], b"svlan3\0");
        assert_eq!(s.sc_type, ETHERTYPE_QINQ);
    }

    #[test]
    fn up_checks_the_parent_and_takes_its_mtu_flags_and_offloads() {
        let (_g, _p) = setup();
        let sc = create(&VLAN_CLONER, 0);
        // No parent.
        assert_eq!(up(sc), Err(Errno::ENXIO));
        assert!(!sc.running());
        // A parent that is not Ethernet.
        let (tst, _) = test_ifnet(b"tst0");
        configure(sc, tst, 5);
        assert_eq!(up(sc), Err(Errno::EPROTONOSUPPORT));
        // A parent whose frames cannot grow by the tag: 1496 < 1500.
        let (small, _) = parent(b"vio0", 0);
        configure(sc, small, 5);
        assert_eq!(up(sc), Err(Errno::ENOBUFS));
        assert_eq!(sc.ifp().if_hardmtu.get(), 0xffff);
        assert!(published(ETHERTYPE_VLAN, small.if_index.get(), 5).is_none());

        let caps =
            IFCAP_VLAN_MTU | IFCAP_VLAN_HWOFFLOAD | IFCAP_CSUM_IPv4 | IFCAP_TSOv4 | IFCAP_LRO;
        let (ifp0, _) = parent(b"vio1", caps);
        ifp0.if_link_state.set(LINK_STATE_UP);
        ifp0.if_baudrate.set(1_000_000_000);
        configure(sc, ifp0, 5);
        assert_eq!(up(sc), Ok(()));
        let ifp = sc.ifp();
        let idx = ifp0.if_index.get();
        assert!(sc.running());
        assert_eq!(ifp.if_hardmtu.get(), 1500);
        assert_ne!(ifp.if_flags.get() & IFF_SIMPLEX, 0, "the parent's");
        assert_eq!(ifp.if_capabilities.get(), IFCAP_CSUM_IPv4 | IFCAP_TSOv4);
        assert_eq!(ifp.if_link_state.get(), LINK_STATE_UP);
        assert_eq!(ifp.if_baudrate.get(), 1_000_000_000);
        assert!(publishes(ETHERTYPE_VLAN, idx, 5, sc));
        // Up again: nothing but vlan_iff.
        assert_eq!(up(sc), Ok(()));

        // svlan never takes the offloads.
        let s = create(&SVLAN_CLONER, 0);
        configure(s, ifp0, 5);
        assert_eq!(up(s), Ok(()));
        assert_eq!(s.ifp().if_capabilities.get(), 0);

        // Down: the parent's things given back.
        assert_eq!(down(sc), Ok(()));
        assert!(!sc.running());
        assert_eq!(ifp.if_capabilities.get(), 0);
        assert_eq!(ifp.if_flags.get() & IFF_SIMPLEX, 0);
        assert_eq!(ifp.if_hardmtu.get(), 0xffff);
        assert_eq!(ifp.if_link_state.get(), LINK_STATE_DOWN);
        assert!(published(ETHERTYPE_VLAN, idx, 5).is_none());
        assert!(publishes(ETHERTYPE_QINQ, idx, 5, s));
    }

    #[test]
    fn a_second_running_vlan_of_the_same_key_is_refused_and_scrubbed() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        let b = create(&VLAN_CLONER, 1);
        configure(a, ifp0, 7);
        configure(b, ifp0, 7);
        assert_eq!(up(a), Ok(()));
        assert_eq!(up(b), Err(Errno::EADDRINUSE));
        assert!(!b.running());
        assert_eq!(b.ifp().if_hardmtu.get(), 0xffff);
        assert_eq!(b.ifp().if_flags.get() & IFF_SIMPLEX, 0);
        // The same tag on svlan's table, or on another parent, is another key.
        let s = create(&SVLAN_CLONER, 0);
        configure(s, ifp0, 7);
        assert_eq!(up(s), Ok(()));
        let (ifp1, _) = parent(b"vio1", IFCAP_VLAN_MTU);
        configure(b, ifp1, 7);
        assert_eq!(up(b), Ok(()));
        assert!(publishes(ETHERTYPE_VLAN, ifp0.if_index.get(), 7, a));
        assert!(publishes(ETHERTYPE_VLAN, ifp1.if_index.get(), 7, b));
        assert!(publishes(ETHERTYPE_QINQ, ifp0.if_index.get(), 7, s));
    }

    #[test]
    fn a_chain_loses_its_head_or_a_middle_record_and_keeps_the_rest() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let idx = ifp0.if_index.get();
        // Tags 1, 33 and 65 share bucket 1: the chain is 65, 33, 1.
        let v: Vec<&'static Vlan> = (0..3).map(|u| create(&VLAN_CLONER, u)).collect();
        for (sc, tag) in v.iter().zip([1u16, 33, 65]) {
            configure(sc, ifp0, tag);
            assert_eq!(up(sc), Ok(()));
        }
        for (sc, tag) in v.iter().zip([1u16, 33, 65]) {
            assert!(publishes(ETHERTYPE_VLAN, idx, tag, sc));
        }
        assert_eq!(down(v[1]), Ok(()), "the middle");
        assert!(published(ETHERTYPE_VLAN, idx, 33).is_none());
        assert!(publishes(ETHERTYPE_VLAN, idx, 1, v[0]));
        assert!(publishes(ETHERTYPE_VLAN, idx, 65, v[2]));
        assert_eq!(down(v[2]), Ok(()), "the head");
        assert!(published(ETHERTYPE_VLAN, idx, 65).is_none());
        assert!(publishes(ETHERTYPE_VLAN, idx, 1, v[0]));
    }

    #[test]
    fn a_reader_standing_on_an_unlinked_record_walks_on() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        let b = create(&VLAN_CLONER, 1);
        configure(a, ifp0, 2);
        configure(b, ifp0, 34);
        assert_eq!(up(a), Ok(()));
        assert_eq!(up(b), Ok(()));
        // A reader holds b's record (the head), then b goes.
        let held = {
            let g = smr::read();
            let head = vlan_list(ETHERTYPE_VLAN, 2).load(&g).expect("a chain");
            assert!(ptr::eq(head.get().sc, b));
            head.arc()
        };
        assert_eq!(down(b), Ok(()));
        let g = smr::read();
        let next = held.next.load(&g).expect("the record's next word is left");
        assert!(ptr::eq(next.get().sc, a));
        let head = vlan_list(ETHERTYPE_VLAN, 2).load(&g).expect("a chain");
        assert!(ptr::eq(head.get().sc, a));
    }

    #[test]
    fn a_tagged_frame_reaches_its_vlan_untagged_with_its_priority() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let sc = create(&VLAN_CLONER, 0);
        configure(sc, ifp0, 5);
        assert_eq!(up(sc), Ok(()));
        let mut ns = Netstack::new(0);
        let mut sdelim = false;
        let payload = [0x45u8, 0, 0, 20, 1, 2, 3, 4];

        // In the frame, priority 3.
        let m = tagged(
            ETHERTYPE_VLAN,
            (3 << EVL_PRIO_BITS) | 5,
            ETHERTYPE_IP,
            &payload,
        );
        assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_none());
        assert!(!sdelim);
        let got = ml_dequeue(&mut ns.ns_input).expect("delivered");
        assert_eq!(bytes(&got), untagged(ETHERTYPE_IP, &payload));
        assert_eq!(got.m_pkthdr().ph_ifidx.get(), sc.ifp().if_index.get());
        assert_eq!(got.m_pkthdr().pf.prio.get(), 3);

        // The hardware's tag, priority 0 (802.1p's 1), then 1 (its 0).
        for (p, want) in [(0u16, 1u8), (1, 0)] {
            let m = m_devget(&untagged(ETHERTYPE_IP, &payload), 0).expect("an mbuf");
            m.m_flags().set(m.flags() | M_VLANTAG);
            m.m_pkthdr().ether_vtag.set((p << EVL_PRIO_BITS) | 5);
            assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_none());
            let got = ml_dequeue(&mut ns.ns_input).expect("delivered");
            assert_eq!(got.flags() & M_VLANTAG, 0);
            assert_eq!(bytes(&got), untagged(ETHERTYPE_IP, &payload));
            assert_eq!(got.m_pkthdr().pf.prio.get(), want);
        }

        // sc_rxprio: the packet's own, or a number.
        sc.sc_rxprio.set(IF_HDRPRIO_PACKET);
        let m = tagged(
            ETHERTYPE_VLAN,
            (3 << EVL_PRIO_BITS) | 5,
            ETHERTYPE_IP,
            &payload,
        );
        m.m_pkthdr().pf.prio.set(6);
        assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_none());
        let got = ml_dequeue(&mut ns.ns_input).expect("delivered");
        assert_eq!(got.m_pkthdr().pf.prio.get(), 6);
        sc.sc_rxprio.set(4);
        let m = tagged(ETHERTYPE_VLAN, 5, ETHERTYPE_IP, &payload);
        assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_none());
        let got = ml_dequeue(&mut ns.ns_input).expect("delivered");
        assert_eq!(got.m_pkthdr().pf.prio.get(), 4);

        // Another tag: back to ether_input, service delimited, still tagged.
        let m = tagged(ETHERTYPE_VLAN, 6, ETHERTYPE_IP, &payload);
        let back = vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).expect("returned");
        assert!(sdelim);
        assert_eq!(bytes(&back)[12..14], ETHERTYPE_VLAN.to_be_bytes());
        // The svlan type is the other table.
        sdelim = false;
        let m = tagged(ETHERTYPE_QINQ, 5, ETHERTYPE_IP, &payload);
        assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_some());
        assert!(sdelim);
        assert_eq!(ml_len(&ns.ns_input), 0);

        // A vlan that stopped running drops what a reader still hands it.
        assert_eq!(down(sc), Ok(()));
        let m = tagged(ETHERTYPE_VLAN, 5, ETHERTYPE_IP, &payload);
        vlan_vinput(sc, 5, m, Some(&mut ns));
        assert_eq!(ml_len(&ns.ns_input), 0);
    }

    #[test]
    fn a_priority_tagged_frame_without_a_vlan_is_untagged_for_the_parent() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let mut ns = Netstack::new(0);
        let mut sdelim = false;
        let payload = [9u8; 30];
        let m = tagged(ETHERTYPE_VLAN, 5 << EVL_PRIO_BITS, ETHERTYPE_IP, &payload);
        let back = vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).expect("for the parent");
        assert!(!sdelim);
        assert_eq!(bytes(&back), untagged(ETHERTYPE_IP, &payload));
        // A frame tagged again inside is dropped.
        for inner in [ETHERTYPE_VLAN, ETHERTYPE_QINQ] {
            let m = tagged(ETHERTYPE_VLAN, 0, inner, &payload);
            assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_none());
            assert!(!sdelim);
        }
        // 802.1ad's VLAN 0 is not priority tagging.
        let m = tagged(ETHERTYPE_QINQ, 0, ETHERTYPE_IP, &payload);
        assert!(vlan_input(ifp0, m, &mut sdelim, Some(&mut ns)).is_some());
        assert!(sdelim);
    }

    #[test]
    fn strip_unshares_a_frame_whose_storage_is_shared() {
        let (_g, _p) = setup();
        let payload = [7u8; 600];
        let mut orig = tagged(ETHERTYPE_VLAN, 5, ETHERTYPE_IP, &payload);
        let before = bytes(&orig);
        let copy = m_copym(&mut orig, 0, M_COPYALL, M_DONTWAIT).expect("a copy");
        assert!(copy.is_readonly(), "a shared cluster");
        let stripped = vlan_strip(copy).expect("unshared");
        assert_eq!(bytes(&stripped), untagged(ETHERTYPE_IP, &payload));
        assert_eq!(bytes(&orig), before, "the other mbuf's frame is untouched");
        // Writable storage: in place.
        let m = tagged(ETHERTYPE_VLAN, 5, ETHERTYPE_IP, &payload[..10]);
        let stripped = vlan_strip(m).expect("stripped");
        assert_eq!(bytes(&stripped), untagged(ETHERTYPE_IP, &payload[..10]));
    }

    #[test]
    fn inject_puts_the_tag_between_the_addresses_and_the_type() {
        let (_g, _p) = setup();
        let payload = [1u8, 2, 3, 4, 5];
        let m = m_devget(&untagged(ETHERTYPE_IP, &payload), 0).expect("an mbuf");
        m.m_flags().set(m.flags() | M_VLANTAG);
        let m = vlan_inject(m, ETHERTYPE_QINQ, (2 << EVL_PRIO_BITS) | 0x123).expect("tagged");
        assert_eq!(m.flags() & M_VLANTAG, 0);
        let b = bytes(&m);
        assert_eq!(b.len(), ETHER_HDR_LEN + EVL_ENCAPLEN + payload.len());
        assert_eq!(&b[..6], &DST);
        assert_eq!(&b[6..12], &PEER);
        assert_eq!(&b[12..18], &[0x88, 0xa8, 0x41, 0x23, 0x08, 0x00]);
        assert_eq!(&b[18..], &payload);
    }

    /// A conditioner that is not priq and keeps nothing (pf's, in the test's place).
    struct NotPriq;

    impl QueueDiscipline for NotPriq {
        fn idx(&self, _nqueues: u32, _m: &Mbuf) -> u32 {
            0
        }
        fn alloc(&self, _idx: u32, _arg: usize) -> usize {
            0
        }
        fn free(&self, _idx: u32, _q: usize) {}
        fn enq(&self, _q: usize, _st: &mut IfqLocked<'_>, m: MbufBox) -> Option<MbufBox> {
            Some(m)
        }
        fn deq(
            &self,
            _q: usize,
            _st: &mut IfqLocked<'_>,
            _commit: &mut dyn FnMut(&Mbuf) -> bool,
        ) -> Option<MbufBox> {
            None
        }
        fn purge(&self, _q: usize, _st: &mut IfqLocked<'_>, _ml: &mut MbufList) {}
    }

    static NOT_PRIQ: NotPriq = NotPriq;

    #[test]
    fn a_sent_packet_is_tagged_in_the_frame_or_by_the_parent() {
        let (_g, _p) = setup();
        let payload = [0x45u8, 0, 0, 20];
        let frame = || m_devget(&untagged(ETHERTYPE_IP, &payload), 0).expect("an mbuf");

        // In software, the packet's priority 0 sent as 802.1p's 1.
        let (ifp0, d0) = parent(b"vio0", IFCAP_VLAN_MTU);
        let sc = create(&VLAN_CLONER, 0);
        configure(sc, ifp0, 5);
        assert_eq!(up(sc), Ok(()));
        let m = frame();
        m.m_pkthdr().pf.prio.set(0);
        assert_eq!(vlan_enqueue(sc, sc.ifp(), m), Ok(()));
        let mut want = untagged(ETHERTYPE_IP, &payload);
        want.splice(12..12, [0x81, 0x00, 0x20, 0x05]);
        assert_eq!(lock(&d0.sent).last().cloned(), Some((want, None)));
        // The default priority, 3.
        assert_eq!(vlan_enqueue(sc, sc.ifp(), frame()), Ok(()));
        let (b, _) = lock(&d0.sent).last().cloned().expect("sent");
        assert_eq!(b[14..16], [0x60, 0x05]);
        // sc_txprio fixed at 5.
        sc.sc_txprio.set(5);
        assert_eq!(vlan_enqueue(sc, sc.ifp(), frame()), Ok(()));
        let (b, _) = lock(&d0.sent).last().cloned().expect("sent");
        assert_eq!(b[14..16], [0xa0, 0x05]);

        // By the parent's hardware: the frame as it was, the tag beside it.
        let (ifp1, d1) = parent(b"vio1", IFCAP_VLAN_MTU | IFCAP_VLAN_HWTAGGING);
        let hw = create(&VLAN_CLONER, 1);
        configure(hw, ifp1, 9);
        assert_eq!(up(hw), Ok(()));
        let m = frame();
        m.m_pkthdr().pf.prio.set(1);
        assert_eq!(vlan_enqueue(hw, hw.ifp(), m), Ok(()));
        assert_eq!(
            lock(&d1.sent).last().cloned(),
            Some((untagged(ETHERTYPE_IP, &payload), Some(9)))
        );
        // svlan over the same parent: in the frame all the same.
        let s = create(&SVLAN_CLONER, 0);
        configure(s, ifp1, 9);
        assert_eq!(up(s), Ok(()));
        assert_eq!(vlan_enqueue(s, s.ifp(), frame()), Ok(()));
        let (b, vtag) = lock(&d1.sent).last().cloned().expect("sent");
        assert_eq!((vtag, &b[12..16]), (None, &[0x88, 0xa8, 0x60, 0x09][..]));

        // A parent that does not run.
        ifp0.if_flags.set(ifp0.if_flags.get() & !IFF_RUNNING);
        let n = lock(&d0.sent).len();
        assert_eq!(vlan_enqueue(sc, sc.ifp(), frame()), Err(Errno::ENETDOWN));
        assert_eq!(lock(&d0.sent).len(), n);
        ifp0.if_flags.set(ifp0.if_flags.get() | IFF_RUNNING);

        // Another conditioner queues on the vlan itself (which keeps nothing here).
        ifq_attach(sc.ifp().if_snd(), &NOT_PRIQ, 0);
        assert!(vlan_enqueue(sc, sc.ifp(), frame()).is_err());
        assert_eq!(lock(&d0.sent).len(), n);
    }

    #[test]
    fn the_parent_s_hooks_take_the_vlan_down_and_copy_its_link() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let sc = create(&VLAN_CLONER, 0);
        configure(sc, ifp0, 5);
        assert_eq!(up(sc), Ok(()));
        let ifp = sc.ifp();

        ifp0.if_link_state.set(LINK_STATE_UP);
        ifp0.if_baudrate.set(10);
        vlan_link_hook(sc);
        assert_eq!(
            (ifp.if_link_state.get(), ifp.if_baudrate.get()),
            (LINK_STATE_UP, 10)
        );

        // The parent detaches: the hook (which takes itself off the list) downs the vlan.
        if_deactivate(ifp0);
        assert!(!sc.running());
        assert_eq!(ifp.if_flags.get() & IFF_UP, 0);
        assert_eq!(sc.sc_ifidx0.get(), 0);
        assert!(published(ETHERTYPE_VLAN, ifp0.if_index.get(), 5).is_none());
        // No hook left to run.
        if_deactivate(ifp0);
        // No parent: link down.
        ifp.if_link_state.set(LINK_STATE_UP);
        vlan_link_hook(sc);
        assert_eq!(ifp.if_link_state.get(), LINK_STATE_DOWN);
    }

    #[test]
    fn destroy_takes_a_running_vlan_down_and_detaches_it() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let sc = create(&VLAN_CLONER, 2);
        configure(sc, ifp0, 5);
        assert_eq!(up(sc), Ok(()));
        let ifp = sc.ifp();
        assert_eq!(
            klocked(|| with_smr_thread(|| VLAN_CLONER.destroy(ifp))),
            Ok(())
        );
        assert!(sc.sc_dead.load(Ordering::Relaxed));
        assert!(klocked(|| if_unit(b"vlan2")).is_none());
        assert!(published(ETHERTYPE_VLAN, ifp0.if_index.get(), 5).is_none());
        // The parent's hooks are gone with it.
        if_deactivate(ifp0);
        // A request on the dead softc.
        assert_eq!(
            vlan_ioctl(sc, SIOCSIFFLAGS, &mut [0u8; 32]),
            Err(Errno::ENXIO)
        );
    }

    /// A request `T` named for the vlan `sc`, as `ifioctl` hands it to the driver.
    fn named<T: sysdefs::base::pod::AbiPod>(sc: &Vlan) -> T {
        let mut r: T = hal::user::zeroed();
        hal::user::bytes_of_mut(core::slice::from_mut(&mut r))[..IFNAMSIZ]
            .copy_from_slice(&sc.ifp().if_xname.get());
        r
    }

    /// `req` on a value `T`.
    fn req_of<T: sysdefs::base::pod::AbiPod>(
        sc: &'static Vlan,
        cmd: u64,
        r: &mut T,
    ) -> Result<(), Errno> {
        req(sc, cmd, hal::user::bytes_of_mut(core::slice::from_mut(r)))
    }

    /// `ifconfig vlanN parent <name>`.
    fn set_parent(sc: &'static Vlan, name: &[u8]) -> Result<(), Errno> {
        let mut r: IfParent = named(sc);
        r.ifp_parent[..name.len()].copy_from_slice(name);
        req_of(sc, SIOCSIFPARENT, &mut r)
    }

    /// `ifconfig vlanN vnetid <vnetid>`.
    fn set_vnetid(sc: &'static Vlan, vnetid: i64) -> Result<(), Errno> {
        let mut r: Ifreq = named(sc);
        r.set_ifr_vnetid(vnetid);
        req_of(sc, SIOCSVNETID, &mut r)
    }

    /// A multicast request for the vlan `sc`: its name, then an `AF_UNSPEC` address of `mac`
    /// whose `sa_len` claims `sa_len`, in the 44 bytes `ifioctl` copies for one.
    fn multi(sc: &Vlan, mac: [u8; 6], sa_len: u8) -> [u8; 44] {
        let mut b = [0u8; 44];
        b[..IFNAMSIZ].copy_from_slice(&sc.ifp().if_xname.get());
        b[IFNAMSIZ] = sa_len;
        b[IFNAMSIZ + 1] = sysdefs::net::socket::AF_UNSPEC;
        b[IFNAMSIZ + 2..IFNAMSIZ + 8].copy_from_slice(&mac);
        b
    }

    /// The claims the parent was given: adds less deletes, per the request log.
    fn claims(d: &Parent) -> i32 {
        lock(&d.multi)
            .iter()
            .map(|(cmd, _)| if *cmd == SIOCADDMULTI { 1 } else { -1 })
            .sum()
    }

    /// Whether the vlan's own multicast list has the address `mac`.
    fn joined(sc: &Vlan, mac: [u8; 6]) -> bool {
        sc.sc_ac
            .multiaddrs()
            .iter()
            .any(|e| e.enm_addrlo == mac && e.enm_addrhi == mac)
    }

    /// The group every test joins.
    const GROUP: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];

    #[test]
    fn every_request_answers_the_c_s_errno() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        let b = create(&VLAN_CLONER, 1);

        // SIOCSVNETID: 1..4094.
        assert_eq!(set_vnetid(a, 0), Err(Errno::EINVAL));
        assert_eq!(set_vnetid(a, 4095), Err(Errno::EINVAL));
        assert_eq!(set_vnetid(a, -1), Err(Errno::EINVAL));
        assert_eq!(set_vnetid(a, 1 << 16 | 5), Err(Errno::EINVAL));
        // SIOCGVNETID: none yet.
        let mut r: Ifreq = named(a);
        assert_eq!(req_of(a, SIOCGVNETID, &mut r), Err(Errno::EADDRNOTAVAIL));
        assert_eq!(set_vnetid(a, 5), Ok(()));
        assert_eq!(req_of(a, SIOCGVNETID, &mut r), Ok(()));
        assert_eq!(r.ifr_vnetid(), 5);

        // SIOCSIFPARENT: no such interface, not Ethernet.
        assert_eq!(set_parent(a, b"nope0"), Err(Errno::EINVAL));
        let tst = test_ifnet_fresh(
            b"tst0",
            Box::leak(Box::new(crate::net::if_::TestDriver::new())),
        );
        klocked(|| if_attach(tst));
        assert_eq!(set_parent(a, b"tst0"), Err(Errno::EPROTONOSUPPORT));
        // SIOCGIFPARENT: none yet.
        let mut par: IfParent = named(a);
        assert_eq!(
            req_of(a, SIOCGIFPARENT, &mut par),
            Err(Errno::EADDRNOTAVAIL)
        );
        // SIOCGIFMEDIA without a parent; SIOCSIFMEDIA never.
        let mut ifmr = [0u8; 64];
        assert_eq!(req(a, SIOCGIFMEDIA, &mut ifmr), Err(Errno::ENOTTY));
        assert_eq!(req(a, SIOCSIFMEDIA, &mut [0u8; 32]), Err(Errno::ENOTTY));

        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        assert_eq!(req_of(a, SIOCGIFPARENT, &mut par), Ok(()));
        assert_eq!(&par.ifp_parent[..5], b"vio0\0");
        assert_eq!(
            req(a, SIOCGIFMEDIA, &mut ifmr),
            Ok(()),
            "the parent's answer"
        );
        assert_eq!(up(a), Ok(()));

        // A running vlan keeps its parent; the same parent is no change.
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        let (_ifp1, _) = parent(b"vio1", IFCAP_VLAN_MTU);
        assert_eq!(set_parent(a, b"vio1"), Err(Errno::EBUSY));
        assert_eq!(req(a, SIOCDIFPARENT, &mut [0u8; 32]), Err(Errno::EBUSY));
        // A second vlan cannot take a running vlan's key.
        assert_eq!(set_vnetid(b, 5), Ok(()));
        assert_eq!(set_parent(b, b"vio0"), Err(Errno::EADDRINUSE));
        assert_eq!(b.sc_ifidx0.get(), 0);
        assert_eq!(set_parent(b, b"vio1"), Ok(()));
        assert_eq!(set_vnetid(a, 5), Ok(()), "the same tag is no change");

        // The priorities.
        let mut r: Ifreq = named(a);
        for bad in [-3, 8] {
            r.set_ifr_hdrprio(bad);
            assert_eq!(req_of(a, SIOCSTXHPRIO, &mut r), Err(Errno::EINVAL));
        }
        r.set_ifr_hdrprio(IF_HDRPRIO_OUTER);
        assert_eq!(req_of(a, SIOCSTXHPRIO, &mut r), Err(Errno::EINVAL));
        assert_eq!(req_of(a, SIOCSRXHPRIO, &mut r), Ok(()));
        r.set_ifr_hdrprio(6);
        assert_eq!(req_of(a, SIOCSTXHPRIO, &mut r), Ok(()));
        r.set_ifr_hdrprio(-9);
        assert_eq!(req_of(a, SIOCGTXHPRIO, &mut r), Ok(()));
        assert_eq!(r.ifr_hdrprio(), 6);
        assert_eq!(req_of(a, SIOCGRXHPRIO, &mut r), Ok(()));
        assert_eq!(r.ifr_hdrprio(), IF_HDRPRIO_OUTER);

        // Down, the parent goes.
        assert_eq!(down(a), Ok(()));
        assert_eq!(req(a, SIOCDIFPARENT, &mut [0u8; 32]), Ok(()));
        assert_eq!(a.sc_ifidx0.get(), 0);
        assert_eq!(a.sc_ac.ac_enaddr.get(), [0; 6]);
        assert!(!publishes(ETHERTYPE_VLAN, ifp0.if_index.get(), 5, a));

        // A vlan being destroyed answers nothing.
        a.sc_dead.store(true, Ordering::Relaxed);
        assert_eq!(set_vnetid(a, 7), Err(Errno::ENXIO));
        a.sc_dead.store(false, Ordering::Relaxed);
    }

    #[test]
    fn a_new_vnetid_moves_a_running_vlan_to_its_new_key() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        ifp0.if_link_state.set(LINK_STATE_UP);
        let idx = ifp0.if_index.get();
        let a = create(&VLAN_CLONER, 0);
        let b = create(&VLAN_CLONER, 1);
        assert_eq!(set_vnetid(a, 5), Ok(()));
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        assert_eq!(a.sc_ac.ac_enaddr.get(), PEER, "the parent's address");
        assert_eq!(set_vnetid(b, 9), Ok(()));
        assert_eq!(set_parent(b, b"vio0"), Ok(()));
        assert_eq!(up(a), Ok(()));
        assert_eq!(up(b), Ok(()));

        // To a free tag of another bucket: re-published, the link back up.
        assert_eq!(set_vnetid(a, 6), Ok(()));
        assert!(publishes(ETHERTYPE_VLAN, idx, 6, a));
        assert!(published(ETHERTYPE_VLAN, idx, 5).is_none());
        assert_eq!(a.ifp().if_link_state.get(), LINK_STATE_UP);
        // To a running vlan's tag: refused, the vlan where it was.
        assert_eq!(set_vnetid(a, 9), Err(Errno::EADDRINUSE));
        assert_eq!(a.sc_tag.get(), 6);
        assert!(publishes(ETHERTYPE_VLAN, idx, 6, a));
        assert!(publishes(ETHERTYPE_VLAN, idx, 9, b));
        assert_eq!(a.ifp().if_link_state.get(), LINK_STATE_UP);
        // SIOCDVNETID: tag 0.
        assert_eq!(req(a, SIOCDVNETID, &mut [0u8; 32]), Ok(()));
        assert!(publishes(ETHERTYPE_VLAN, idx, 0, a));
        // Again at tag 0 (the module's deviations, U82: the C answers EADDRINUSE).
        assert_eq!(req(a, SIOCDVNETID, &mut [0u8; 32]), Ok(()));
        assert!(publishes(ETHERTYPE_VLAN, idx, 0, a));
        let mut r: Ifreq = named(a);
        assert_eq!(req_of(a, SIOCGVNETID, &mut r), Err(Errno::EADDRNOTAVAIL));
    }

    #[test]
    fn the_compat_requests_check_the_superuser_before_the_copy() {
        let (_g, p) = setup();
        let (_ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        let ubuf = crate::net::if_::tests::UBUF;
        let mut r: Ifreq = named(a);

        // ENXIO, then EPERM, then EFAULT.
        r.set_ifr_data(0);
        a.sc_dead.store(true, Ordering::Relaxed);
        let dead = crate::net::if_::tests::as_user(p, || req_of(a, SIOCSETVLAN, &mut r));
        assert_eq!(dead, Err(Errno::ENXIO));
        a.sc_dead.store(false, Ordering::Relaxed);
        let user = crate::net::if_::tests::as_user(p, || req_of(a, SIOCSETVLAN, &mut r));
        assert_eq!(user, Err(Errno::EPERM));
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Err(Errno::EFAULT));

        // Root: tag, parent, up.
        let mut vlr = Vlanreq::default();
        vlr.vlr_parent[..4].copy_from_slice(b"vio0");
        vlr.vlr_tag = 12;
        UserPtr::<Vlanreq>::new(ubuf)
            .copyout(&vlr)
            .expect("user memory");
        r.set_ifr_data(ubuf as u64);
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Ok(()));
        assert!(a.running());
        assert_eq!(a.sc_tag.get(), 12);

        // SIOCGETVLAN needs no privilege.
        UserPtr::<Vlanreq>::new(ubuf)
            .copyout(&Vlanreq::default())
            .expect("user memory");
        let got = crate::net::if_::tests::as_user(p, || req_of(a, SIOCGETVLAN, &mut r));
        assert_eq!(got, Ok(()));
        let back = UserPtr::<Vlanreq>::new(ubuf).copyin().expect("user memory");
        assert_eq!(&back.vlr_parent[..5], b"vio0\0");
        assert_eq!(back.vlr_tag, 12);

        // An empty parent is SIOCDIFPARENT: busy while the vlan runs.
        UserPtr::<Vlanreq>::new(ubuf)
            .copyout(&Vlanreq::default())
            .expect("user memory");
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Err(Errno::EBUSY));
        assert_eq!(down(a), Ok(()));
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Ok(()));
        assert_eq!(a.sc_ifidx0.get(), 0);
    }

    #[test]
    fn a_failed_compat_up_leaves_iff_up_as_it_was() {
        let (_g, _p) = setup();
        // No IFCAP_VLAN_MTU: the parent's 1500 less the tag is too small for the vlan's 1500.
        let (_ifp0, _) = parent(b"vio0", 0);
        let a = create(&VLAN_CLONER, 0);
        let ubuf = crate::net::if_::tests::UBUF;
        let mut vlr = Vlanreq::default();
        vlr.vlr_parent[..4].copy_from_slice(b"vio0");
        vlr.vlr_tag = 12;
        UserPtr::<Vlanreq>::new(ubuf)
            .copyout(&vlr)
            .expect("user memory");
        let mut r: Ifreq = named(a);
        r.set_ifr_data(ubuf as u64);

        // Down before: down after, with the tag and the parent the request set.
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Err(Errno::ENOBUFS));
        assert!(!a.running());
        assert_eq!(a.ifp().if_flags.get() & IFF_UP, 0);
        assert_eq!(a.sc_tag.get(), 12);
        assert_ne!(a.sc_ifidx0.get(), 0);

        // IFF_UP before (an address set with no parent, say): still set after.
        let ifp = a.ifp();
        ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Err(Errno::ENOBUFS));
        assert!(!a.running());
        assert_ne!(ifp.if_flags.get() & IFF_UP, 0);
    }

    #[test]
    fn a_compat_up_that_came_up_keeps_iff_up_when_vlan_iff_fails() {
        let (_g, _p) = setup();
        let (ifp0, d) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        let ubuf = crate::net::if_::tests::UBUF;
        let mut vlr = Vlanreq::default();
        vlr.vlr_parent[..4].copy_from_slice(b"vio0");
        vlr.vlr_tag = 12;
        UserPtr::<Vlanreq>::new(ubuf)
            .copyout(&vlr)
            .expect("user memory");
        let mut r: Ifreq = named(a);
        r.set_ifr_data(ubuf as u64);

        // `ifconfig vlan0 promisc` while down: the flag only, no `vlan_iff` yet.
        let ifp = a.ifp();
        ifp.if_flags.set(ifp.if_flags.get() | IFF_PROMISC);
        // The up works; `vlan_iff` then asks the parent for promiscuous mode, refused.
        d.fail_flags.store(true, Ordering::Relaxed);
        assert_eq!(req_of(a, SIOCSETVLAN, &mut r), Err(Errno::EIO));
        d.fail_flags.store(false, Ordering::Relaxed);
        assert!(a.running());
        assert_ne!(ifp.if_flags.get() & IFF_UP, 0, "up and running, as the C");
        assert!(!a.has(IFVF_PROMISC));
        assert_eq!(ifp0.if_pcount.get(), 0);
        assert_eq!(ifp0.if_flags.get() & IFF_PROMISC, 0);
    }

    #[test]
    fn a_multicast_record_keeps_at_most_what_the_request_carried() {
        let (_g, _p) = setup();
        let (_ifp0, d) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        assert_eq!(set_vnetid(a, 5), Ok(()));
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        assert_eq!(up(a), Ok(()));

        // sa_len claims 255 in a 44-byte request: the record keeps the 28 bytes it carried.
        let mut m = multi(a, GROUP, 255);
        assert_eq!(req(a, SIOCADDMULTI, &mut m), Ok(()));
        {
            let mcs = a.sc_mc.lock();
            let mc = mcs.head.as_deref().expect("a record");
            assert_eq!(usize::from(mc.len), 28);
            assert_eq!(&mc.addr[..28], &m[IFNAMSIZ..]);
            assert!(mc.addr[28..].iter().all(|&b| b == 0));
        }
        // Down and up replay those bytes, zeros after them.
        assert_eq!(down(a), Ok(()));
        assert_eq!(up(a), Ok(()));
        let log = lock(&d.multi);
        let (cmd, sent) = log.last().expect("the replay");
        assert_eq!(*cmd, SIOCADDMULTI);
        assert_eq!(&sent[..28], &m[IFNAMSIZ..]);
        assert!(sent[28..].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_parent_holds_a_vlan_s_claims_exactly_while_it_runs() {
        let (_g, _p) = setup();
        let (_ifp0, d) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        assert_eq!(set_vnetid(a, 5), Ok(()));
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        let other = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02];

        // Joined while down (the module's deviations, U83: the C tells the parent now).
        assert_eq!(req(a, SIOCADDMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(claims(d), 0);
        assert_eq!(up(a), Ok(()));
        assert_eq!(claims(d), 1);
        assert_eq!(down(a), Ok(()));
        assert_eq!(claims(d), 0);
        // Left while down: the parent holds nothing (the C left it one claim).
        assert_eq!(req(a, SIOCDELMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(claims(d), 0);
        assert!(!joined(a, GROUP));
        assert!(a.sc_mc.lock().head.is_none());
        assert_eq!(up(a), Ok(()));
        assert_eq!(claims(d), 0);

        // While running, at once; twice on the vlan is one claim on the parent.
        assert_eq!(req(a, SIOCADDMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(req(a, SIOCADDMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(claims(d), 1);
        assert_eq!(req(a, SIOCDELMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(claims(d), 1);
        assert_eq!(req(a, SIOCDELMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(claims(d), 0);

        // The C's two EINVALs: not joined; joined on the vlan's arpcom but not by the vlan.
        assert_eq!(
            req(a, SIOCDELMULTI, &mut multi(a, GROUP, 8)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            ether_addmulti(&multi(a, other, 8), &a.sc_ac),
            Err(Errno::ENETRESET)
        );
        assert_eq!(
            req(a, SIOCDELMULTI, &mut multi(a, other, 8)),
            Err(Errno::EINVAL)
        );

        // A parent's refusal undoes the join.
        d.fail.store(true, Ordering::Relaxed);
        assert_eq!(
            req(a, SIOCADDMULTI, &mut multi(a, GROUP, 8)),
            Err(Errno::EIO)
        );
        d.fail.store(false, Ordering::Relaxed);
        assert!(!joined(a, GROUP));
        assert!(!a.sc_mc.lock().contains(GROUP, GROUP));
        assert_eq!(claims(d), 1, "the refused request is logged");
    }

    /// Up and down replay the records in a request of 272 bytes aligned to 8, as the C's
    /// union is: a parent that views it as its structure takes every one (review of N7.8d,
    /// the replay's buffer was bytes).
    #[test]
    fn the_replays_hand_the_parent_an_aligned_request() {
        let (_g, _p) = setup();
        let (_ifp0, d) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        assert_eq!(set_vnetid(a, 5), Ok(()));
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        let other = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x09];
        assert_eq!(req(a, SIOCADDMULTI, &mut multi(a, GROUP, 8)), Ok(()));
        assert_eq!(req(a, SIOCADDMULTI, &mut multi(a, other, 8)), Ok(()));
        for _ in 0..4 {
            assert_eq!(up(a), Ok(()));
            assert_eq!(claims(d), 2);
            assert_eq!(down(a), Ok(()));
            assert_eq!(claims(d), 0);
        }
        assert_eq!(*lock(&d.unaligned), 0);
        let log = lock(&d.multi);
        assert_eq!(log.len(), 16);
        assert!(log.iter().all(|(_, b)| b.len() == VLAN_MC_ADDR_MAX));
    }

    /// The undo of a refused join takes the vlan's record off by its key, whatever record
    /// is the newest (a delete under the shared net lock may change the chain meanwhile).
    #[test]
    fn a_record_is_removed_by_its_key_wherever_it_lies() {
        fn rec(mac: [u8; 6]) -> MBox<VlanMc> {
            MBox::new(
                M_DEVBUF,
                M_WAITOK,
                VlanMc {
                    lo: mac,
                    hi: mac,
                    addr: [0; VLAN_MC_ADDR_MAX],
                    len: 0,
                    next: None,
                },
            )
            .expect("a record")
        }
        let (_g, _p) = setup();
        let (x, y, z) = (
            [1, 0, 0x5e, 0, 0, 1],
            [1, 0, 0x5e, 0, 0, 2],
            [1, 0, 0x5e, 0, 0, 3],
        );
        let mut l = VlanMcs::new();
        l.push(rec(x));
        l.push(rec(y));
        l.push(rec(z));
        assert!(l.remove(y, y).is_some_and(|m| m.lo == y));
        assert!(l.remove(y, y).is_none());
        assert!(l.contains(x, x) && l.contains(z, z));
        assert!(l.remove(x, x).is_some());
        assert!(l.remove(z, z).is_some());
        assert!(l.head.is_none());
    }

    #[test]
    fn an_own_address_makes_the_parent_promiscuous_and_zero_takes_the_parent_s_back() {
        let (_g, _p) = setup();
        let (ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        assert_eq!(set_vnetid(a, 5), Ok(()));
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        assert_eq!(up(a), Ok(()));
        assert_eq!(ifp0.if_pcount.get(), 0);

        let own = [0x02, 0x00, 0x00, 0x00, 0x00, 0x07];
        let mut r: Ifreq = named(a);
        let mut sa = r.ifr_addr();
        sa.sa_len = 6;
        sa.sa_data[..6].copy_from_slice(&own);
        r.set_ifr_addr(&sa);
        assert_eq!(req_of(a, SIOCSIFLLADDR, &mut r), Ok(()));
        assert_eq!(a.sc_ac.ac_enaddr.get(), own);
        assert!(a.has(IFVF_LLADDR));
        assert!(a.has(IFVF_PROMISC));
        assert_eq!(ifp0.if_pcount.get(), 1);
        // The same again: nothing.
        assert_eq!(req_of(a, SIOCSIFLLADDR, &mut r), Ok(()));
        assert_eq!(ifp0.if_pcount.get(), 1);
        // A new parent keeps the vlan's own address.
        assert_eq!(down(a), Ok(()));
        assert_eq!(ifp0.if_pcount.get(), 0);
        let (_ifp1, _) = parent(b"vio1", IFCAP_VLAN_MTU);
        assert_eq!(set_parent(a, b"vio1"), Ok(()));
        assert_eq!(a.sc_ac.ac_enaddr.get(), own);

        // Zero: the parent's again, the flags cleared.
        sa.sa_data[..6].fill(0);
        r.set_ifr_addr(&sa);
        assert_eq!(req_of(a, SIOCSIFLLADDR, &mut r), Ok(()));
        assert_eq!(a.sc_ac.ac_enaddr.get(), PEER);
        assert!(!a.has(IFVF_LLADDR));
        assert!(!a.has(IFVF_PROMISC));
    }

    #[test]
    fn a_zero_address_through_ifioctl_leaves_the_parent_s() {
        let (_g, p) = setup();
        let (_ifp0, _) = parent(b"vio0", IFCAP_VLAN_MTU);
        let a = create(&VLAN_CLONER, 0);
        let b = create(&VLAN_CLONER, 1);
        assert_eq!(set_parent(a, b"vio0"), Ok(()));
        // `ifconfig vlanN lladdr <mac>`: ifioctl's `SIOCSIFLLADDR` on an `AF_LINK` address.
        let lladdr = |sc: &'static Vlan, mac: [u8; 6]| {
            let mut r: Ifreq = named(sc);
            let mut sa = r.ifr_addr();
            sa.sa_len = ETHER_ADDR_LEN as u8;
            sa.sa_family = sysdefs::net::socket::AF_LINK;
            sa.sa_data[..6].copy_from_slice(&mac);
            r.set_ifr_addr(&sa);
            crate::net::if_::ifioctl::<TestGlue>(
                None,
                SIOCSIFLLADDR,
                hal::user::bytes_of_mut(core::slice::from_mut(&mut r)),
                p,
            )
        };
        let sadl = |sc: &Vlan| if_lladdr(sc.ifp());

        let own = [0x02, 0x00, 0x00, 0x00, 0x00, 0x07];
        assert_eq!(lladdr(a, own), Ok(()));
        assert_eq!(sadl(a), own);
        assert!(a.has(IFVF_LLADDR));
        // Zero: the parent's, in the link name too (the C left 00:00:00:00:00:00 there).
        assert_eq!(lladdr(a, ETHERANYADDR), Ok(()));
        assert_eq!(sadl(a), PEER);
        assert_eq!(a.sc_ac.ac_enaddr.get(), PEER);
        assert!(!a.has(IFVF_LLADDR));
        // Zero again: nothing changes.
        assert_eq!(lladdr(a, ETHERANYADDR), Ok(()));
        assert_eq!(sadl(a), PEER);
        // Without a parent the zero stays, as the C's.
        assert_eq!(lladdr(b, own), Ok(()));
        assert_eq!(lladdr(b, ETHERANYADDR), Ok(()));
        assert_eq!(sadl(b), ETHERANYADDR);
        assert!(!b.has(IFVF_LLADDR));
    }
}
/* </TESTS> */

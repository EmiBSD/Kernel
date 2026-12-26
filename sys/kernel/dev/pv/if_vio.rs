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
 * Copyright (c) 2012 Stefan Fritsch, Alexander Fiveg.
 * Copyright (c) 2010 Minoura Makoto.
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `vio(4)` in the kernel: the virtio network device (`vio* at virtio?`).
//!
//! Upstream: sys/dev/pv/if_vio.c @ 3ce1f3f79392
//! LZ: sys/dev/pv/if_vio.rs@e8249449d905
//!
//! One receive and one transmit virtqueue per queue pair, plus the control queue when the
//! device has one. Receive buffers are mbuf clusters loaded into the receive queue; received
//! frames (with `VIRTIO_NET_F_MRG_RXBUF`, spread over several buffers) go to `ifiq_input`.
//! Frames to send come off the interface's send queue in `vio_start`, each behind a
//! `virtio_net_hdr` in the queue's header area. The control queue carries the receive filter,
//! the promiscuous and all-multicast switches, the guest offloads and the queue count; its
//! requests sleep until the device answers (or poll while `cold`). With `VIRTIO_NET_F_MQ`
//! (`va_nintr > 3` and more than one CPU) the queue pairs get vectors of their own (2 and
//! on, on the CPUs `intrmap(9)` picks), the configuration change and the control queue
//! vectors 0 and 1.
//!
//! ## Deviations
//! - `NBPFILTER` is configured (`vio_start` taps each packet it queues), and so are `INET6`
//!   and, since N7.8d, `NVLAN` (`IFCAP_VLAN_MTU`, `IFCAP_VLAN_HWOFFLOAD`, an 802.1Q header in
//!   `csum_start`).
//! - `offsetof(struct tcphdr, th_sum)` and `offsetof(struct udphdr, uh_sum)` are the constants
//!   16 and 6 (`netinet/tcp.h` and `netinet/udp.h`' structures are not the kernel's types).
//! - Fix 1 (the norm of 2026-11-28, U39): `vio_stop` (`if_vio.c:1099-1124`) tests
//!   `VIRTIO_NET_F_CTRL_VQ` after `virtio_reset`, which zeroes the active features
//!   (`virtio.c:151-155`), so its `vio_ctrl_wakeup(sc, RESET)` never runs: a request waiting
//!   on "viodone" is not woken (it times out after 5 seconds, prints `ctrl queue timeout` and
//!   leaves the state `RESET` until the next stop), the reinitialisation forgets its slot, and
//!   the stop's receive pass parses the buffers with no feature (a merged packet's buffers
//!   each taken for a packet); and had it run, `vio_ctrl_mq` after it would be refused
//!   (`vio_ctrl_start` under `RESET`). Here the stop works with the features negotiated
//!   before the reset (kept until the renegotiation), `Reset` wakes the waiter, whose request
//!   then answers `ENXIO` (an epoch of the control state: a later `Free` or another request's
//!   `Done` is not its answer, and its finish changes nothing), `Free` comes before the pair
//!   count, and the count is sent only by the reset that precedes use (`vio_init`'s,
//!   `disable` 0): going down sends nothing, so `boot crash`'s `if_downall` never waits on a
//!   device under ddb. The C sends it on the way down too. What changes in the race (a request
//!   sleeping while a stop runs): the waiter answers `ENXIO` at once instead of after the 5
//!   seconds, and its finish no longer frees the control structures under a later request.
//!   `ifioctl`'s `NET_LOCK` serialises `vio_ioctl`'s requests and stops, so the race is not
//!   reachable from an ioctl; the stop's features, the reinitialised slot and the pair count
//!   after a reset are, on every `vio_init`.
//! - Fix 2: `vio_alloc_mem`'s `destroy:` walks every queue's map arrays, NULL past the one
//!   that failed (`if_vio.c:571-583`); here each queue's maps are owned arrays, a failure
//!   drops what was made.
//! - Fix 3: `vio_ctrleof` stores `DONE` whatever the state (`if_vio.c:2071`): a reply after a
//!   timeout turns `RESET` into `DONE` and the next request sleeps on "viowait" for ever.
//!   Here `Done` comes only from `Inuse`; the slot is committed either way.
//! - Fix 4 (a `CD_COCOVM` driver: the host is not trusted): the used ring's `len` becomes
//!   `m_len` unchecked (`if_vio.c:1598`), `num_buffers` 0 gives -1 buffers left (`:1610`),
//!   and a first buffer shorter than the header is read anyway. Here a length past the
//!   buffer's map, `num_buffers` 0 under `MRG_RXBUF` and a first buffer shorter than the
//!   header each free the buffer and the packet in progress, count `if_ierrors` and the walk
//!   goes on; a slot the queue never gave stays the queue's own `panic(9)`.
//! - Fix 5: `VIRTIO_NET_F_MQ` offered without `VIRTIO_NET_F_CTRL_VQ` (the standard forbids
//!   it) leaves `sc_ctl_vq` NULL for `if_vio.c:890-891,931`; here the negotiation drops
//!   `MQ` and runs again (the C's own pattern for TSO and the MTU): one queue.
//! - Fix 6: the attach's error path frees `sc_vqs` and `sc_q`, not `sc_intrmap`
//!   (`if_vio.c:951-957`); here the map is a local the failure drops, its CPU set's count
//!   given back.
//! - Fix 7: a device that offers `MQ` with `VIRTIO_NET_CONFIG_MAX_QUEUES` 0 (the standard
//!   requires `1..=0x8000`): the C's `intrmap_create(.., 0, ..)` answers as many queues as
//!   CPUs while `sc_nvqs` is 1, so the queue loop and the control queue run past `sc_vqs`
//!   (`if_vio.c:709-716,847-871`). Here a count outside the range drops `MQ` and negotiates
//!   again, as fix 5: one queue.
//! - Fix 8: every queue's receive maps are sized by queue 0's receive queue (`rxqsize`,
//!   `if_vio.c:478,535,547-554`) while each queue fills its own slots: a device whose receive
//!   queues differ in size has the C write past `viq_rxdmamaps` (only the transmit sizes are
//!   compared, `:851-857`). Here each queue's maps are as many as its own queue's slots.
//! - The C's `KASSERT(vioq->viq_txfree_slots > sc->sc_tx_slots_per_req)` (`if_vio.c:850`) on
//!   the device's transmit queue size fails the attach with `%s: tx queue %d too small: %d
//!   slots, %d a request` (the host's number, fix 4's rule) instead of a `panic(9)` under
//!   `DIAGNOSTIC`.
//! - The control commands without a control queue answer `ENXIO` (the C dereferences the
//!   NULL `sc_ctl_vq`, reachable when a device offers `CTRL_RX` or `CTRL_GUEST_OFFLOADS`
//!   without `CTRL_VQ`). `vio_iff` writes the MAC tables after its request owns the control
//!   area (the C writes them first, while another request may still be out on them).
//! - `vio_txeof`'s unlocked `vq_used_idx == vq_avail_idx` is read inside its last locked
//!   section; `vio_rx_drain` and `vio_rxr_info` take the receive queue's lock the C does not
//!   (cold paths); `vio_ioctl`'s `splnet()` is the sections' own levels (each queue and the
//!   control state at `IPL_NET`).
//! - The queues are not `__aligned(CACHELINESIZE)`: `malloc(9)`'s arrays align to 16 bytes
//!   (`MALLOC_ALIGN`), so two queues' locks may share a line (one queue on every machine
//!   booted today).
//! - The transmit headers are one DMA block per queue and the control structures another,
//!   at the C's offsets inside it (U43; the C carves one area): `unable to allocate dma
//!   region` prints at the first that fails. A block is a page (`vmstat -m`'s `devbuf`).
//! - `vio_dump` (`VIRTIO_DEBUG`, 0) prints each queue's index, size and free slots where the
//!   C calls `virtio_vq_dump`, which stays the legacy transports' (`bsd`, N7.3d).
//!
//! ## Redesign
//! - LZ's `struct vio_softc` was the C's, a `#[repr(C)]` softc of `Cell`s behind an `unsafe
//!   impl Softc`, cast back from `if_softc`, `ifq_softc`, the timeouts' and the vectors'
//!   `void *`, with raw pointers to the parent's softc, its queues, the control queue and a
//!   `bus_dmamem` area carved by pointers, two `mallocarray`s per queue of `&'static
//!   bus_dmamap` and mbuf cells beside each other, and 53 `unsafe`. Here the attach builds
//!   [`VioCore`] whole and leaks it (`MBox::leak`: the C's softc is never freed, no
//!   `ca_detach`), its arpcom in a block of its own leaked at the start (the C's `sc_ac`, which
//!   `ether_fakeaddr` reaches before the core exists); the node's softc [`Vio`] names it once
//!   attached. The driver object is the trait's `&self` (`NetDriver`, `MediaCallbacks`), a
//!   ring is `ifq.idx()`, the transport's interrupt reaches it through a `ChildRef` of an
//!   `MArc<&'static VioCore>`, the ticks through the same handle (`Timeout::set_shared`).
//! - Each queue's data is inside the lock that guards it: [`VioRx`] (the receive virtqueue,
//!   its maps, `viq_rxring`) in `viq_rxmtx`, [`VioTx`] (the transmit virtqueue, its maps,
//!   its header block, `viq_txfree_slots`) in `viq_txmtx`, both `Mutexed` at `IPL_NET`; a map
//!   and the mbuf loaded in it are one [`MbufMap`] (`kernel::dev::bus_dma`, U36 = C), which
//!   owns the packet while the device may write it. The control state (`sc_ctrl_inuse`, the
//!   control virtqueue, the control structures) is a `Mutexed<Ctrl>`, the C's `splnet()`
//!   sections; the waits are `msleep`'s shape on the C's channel, the queue's absence (no
//!   `CTRL_VQ`) a `None`. The interrupt's admission to an idle queue is the queue's lock
//!   (U41, measured at the close).
//! - `vio_queue_intr`, `vio_config_intr` and `vio_ctrl_intr` (a vector's function and
//!   argument) are `VecWork`s the transport runs (`Pair`, `Config`, `Queue`);
//!   `vio_rx_intr`, `vio_tx_intr` and `vio_ctrleof` (each queue's `vq_done`) are
//!   `VirtioChild::vq_intr` of the queue's index (`VIO_VQ2Q`), with `virtio_check_vq`'s test
//!   inside the queue's first section.
//! - `vio_rxeof` builds a packet at its tail (`MChainBuilder`, the C's `mlast`), the header
//!   read out of the first buffer once the map gave it back; one buffer's step is
//!   [`vio_rx_buf`]. `vio_tx_offload` writes the TSO checksum fold through the buffer the
//!   TCP header is in (`m_copyback` when that buffer is read-only).
//! - N7.14b (U92): `vio_ca` is a `Driver` on the `Virtio` bus behind the `Typed` static [`VIO`]
//!   instead of a hand-written `DriverOps`; its softc [`Vio`] is allocated by `Typed` with the
//!   C's `M_NOWAIT` and `config_make_softc`'s panic, where the hand-written one slept
//!   (`M_WAITOK`). Its `ncpus > 1` reads `hal::cpu::ncpus`, which `cargo xtask drivers --check`
//!   allows every driver since the user's F2 of 2026-12-19.

use alloc::boxed::Box;
use core::mem::offset_of;
use core::sync::atomic::{AtomicU64, Ordering};

use hal::cpu::intr::{IPL_MPSAFE, IPL_NET};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::{INFSLP, PRIBIO, wakeup};
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::net::bpf::BPF_DIRECTION_OUT;
use sysdefs::net::if_::{
    IF_MAX_VECTORS, IFCAP_CSUM_TCPv4, IFCAP_CSUM_TCPv6, IFCAP_CSUM_UDPv4, IFCAP_CSUM_UDPv6,
    IFCAP_LRO, IFCAP_TSOv4, IFCAP_TSOv6, IFCAP_VLAN_HWOFFLOAD, IFCAP_VLAN_MTU, IFF_ALLMULTI,
    IFF_BROADCAST, IFF_DEBUG, IFF_MULTICAST, IFF_PROMISC, IFF_RUNNING, IFF_SIMPLEX, IFF_UP,
    IFXF_LRO, IFXF_MBUF_64BIT, IFXF_MPSAFE, IfRxring, IfRxringInfo, Ifmediareq, Ifreq,
    LINK_STATE_DOWN, LINK_STATE_FULL_DUPLEX, link_state_is_up,
};
use sysdefs::net::if_media::{IFM_ACTIVE, IFM_AUTO, IFM_AVALID, IFM_ETHER, IFM_FDX};
use sysdefs::net::mbuf::{
    M_DONTWAIT, M_FLOWID, M_TCP_CSUM_IN_OK, M_TCP_CSUM_OUT, M_TCP_TSO, M_UDP_CSUM_IN_OK,
    M_UDP_CSUM_OUT, MAXMCLBYTES, MCLBYTES,
};
use sysdefs::net::sockio::{
    SIOCGIFMEDIA, SIOCGIFRXR, SIOCSIFADDR, SIOCSIFFLAGS, SIOCSIFMEDIA, SIOCSIFXFLAGS,
};
use sysdefs::netinet::if_ether::{
    ETHER_ADDR_LEN, ETHER_ALIGN, ETHER_HDR_LEN, ETHER_MAX_HARDMTU_LEN, EtherVlanHeader,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
#[cfg(feature = "qemu")]
use crate::dev::autoconf::device_lookup;
use crate::dev::bus_dma::{Dir, MapReq, MbufMap};
use crate::dev::device::{
    Bus, CD_COCOVM, DV_IFNET, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intrmap::{Intrmap, intrmap_create};
use crate::dev::pv::virtio::{
    ChildRef, Features, QueueSetup, VIRTIO_DEBUG, VecWork, Virtio, VirtioArgs, VirtioChild,
    VirtioFeatureName, VirtioTransport, Virtqueue, virtio_attach_finish, virtio_reinit_begin,
    virtio_reinit_end, virtio_reset,
};
use crate::dev::pv::virtioreg::{
    PCI_PRODUCT_VIRTIO_NETWORK, VIRTIO_CONFIG_DEVICE_STATUS_DEVICE_NEEDS_RESET,
    VIRTIO_F_ANY_LAYOUT, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_RING_INDIRECT_DESC, VIRTIO_F_VERSION_1,
};
use crate::net::bpf::bpf_mtap;
use crate::net::if_::{
    if_attach, if_attach_iqueues, if_attach_queues, if_link_state_change, if_rxr_get,
    if_rxr_info_ioctl, if_rxr_init, if_rxr_livelocked,
};
use crate::net::if_ethersubr::{
    Arpcom, EtherExtracted, ether_extract_headers, ether_fakeaddr, ether_ifattach, ether_ioctl,
    ether_sprintf,
};
use crate::net::if_media::{
    Ifmedia, MediaCallbacks, ifmedia_add, ifmedia_init, ifmedia_ioctl, ifmedia_set,
};
use crate::net::if_var::{Ifnet, NetDriver, if_rxr_put};
use crate::net::ifq::{
    Ifiqueue, Ifqueue, ifiq_input, ifq_barrier, ifq_clr_oactive, ifq_dequeue, ifq_inc_errors,
    ifq_is_oactive, ifq_purge, ifq_restart, ifq_set_oactive,
};
use crate::net::mbuf::{
    MChainBuilder, Mbuf, MbufBox, MbufList, m_adj, m_clget_hdr, m_copyback, m_defrag, m_getptr_mut,
    m_removehdr, ml_enqueue,
};
use crate::netinet::tcp_var::{TcpstatCounters, tcpstat_add, tcpstat_inc};
use crate::time::timeout::{KCLOCK_NONE, Timeout};

// if_vioreg.h:

// Configuration registers

/// `VIRTIO_NET_CONFIG_MAC`: 8 bit x 6 byte.
pub const VIRTIO_NET_CONFIG_MAC: usize = 0;
/// `VIRTIO_NET_CONFIG_STATUS`: 16 bit.
pub const VIRTIO_NET_CONFIG_STATUS: usize = 6;
/// `VIRTIO_NET_CONFIG_MAX_QUEUES`: 16 bit.
pub const VIRTIO_NET_CONFIG_MAX_QUEUES: usize = 8;
/// `VIRTIO_NET_CONFIG_MTU`: 16 bit.
pub const VIRTIO_NET_CONFIG_MTU: usize = 10;
/// `VIRTIO_NET_CONFIG_SPEED`: 32 bit.
pub const VIRTIO_NET_CONFIG_SPEED: usize = 12;
/// `VIRTIO_NET_CONFIG_DUPLEX`: 8 bit.
pub const VIRTIO_NET_CONFIG_DUPLEX: usize = 16;
/// `VIRTIO_NET_CONFIG_RSS_SIZE`: 8 bit.
pub const VIRTIO_NET_CONFIG_RSS_SIZE: usize = 17;
/// `VIRTIO_NET_CONFIG_RSS_LEN`: 16 bit.
pub const VIRTIO_NET_CONFIG_RSS_LEN: usize = 18;
/// `VIRTIO_NET_CONFIG_HASH_TYPES`: 32 bit.
pub const VIRTIO_NET_CONFIG_HASH_TYPES: usize = 20;
/// `VIRTIO_NET_CONFIG_TUNNEL_TYPES`: 32 bit.
pub const VIRTIO_NET_CONFIG_TUNNEL_TYPES: usize = 24;

// Feature bits

/// `VIRTIO_NET_F_CSUM`.
pub const VIRTIO_NET_F_CSUM: u64 = 1 << 0;
/// `VIRTIO_NET_F_GUEST_CSUM`.
pub const VIRTIO_NET_F_GUEST_CSUM: u64 = 1 << 1;
/// `VIRTIO_NET_F_CTRL_GUEST_OFFLOADS`.
pub const VIRTIO_NET_F_CTRL_GUEST_OFFLOADS: u64 = 1 << 2;
/// `VIRTIO_NET_F_MTU`.
pub const VIRTIO_NET_F_MTU: u64 = 1 << 3;
/// `VIRTIO_NET_F_MAC`.
pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
/// `VIRTIO_NET_F_GUEST_TSO4`.
pub const VIRTIO_NET_F_GUEST_TSO4: u64 = 1 << 7;
/// `VIRTIO_NET_F_GUEST_TSO6`.
pub const VIRTIO_NET_F_GUEST_TSO6: u64 = 1 << 8;
/// `VIRTIO_NET_F_GUEST_ECN`.
pub const VIRTIO_NET_F_GUEST_ECN: u64 = 1 << 9;
/// `VIRTIO_NET_F_GUEST_UFO`.
pub const VIRTIO_NET_F_GUEST_UFO: u64 = 1 << 10;
/// `VIRTIO_NET_F_HOST_TSO4`.
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;
/// `VIRTIO_NET_F_HOST_TSO6`.
pub const VIRTIO_NET_F_HOST_TSO6: u64 = 1 << 12;
/// `VIRTIO_NET_F_HOST_ECN`.
pub const VIRTIO_NET_F_HOST_ECN: u64 = 1 << 13;
/// `VIRTIO_NET_F_HOST_UFO`.
pub const VIRTIO_NET_F_HOST_UFO: u64 = 1 << 14;
/// `VIRTIO_NET_F_MRG_RXBUF`.
pub const VIRTIO_NET_F_MRG_RXBUF: u64 = 1 << 15;
/// `VIRTIO_NET_F_STATUS`.
pub const VIRTIO_NET_F_STATUS: u64 = 1 << 16;
/// `VIRTIO_NET_F_CTRL_VQ`.
pub const VIRTIO_NET_F_CTRL_VQ: u64 = 1 << 17;
/// `VIRTIO_NET_F_CTRL_RX`.
pub const VIRTIO_NET_F_CTRL_RX: u64 = 1 << 18;
/// `VIRTIO_NET_F_CTRL_VLAN`.
pub const VIRTIO_NET_F_CTRL_VLAN: u64 = 1 << 19;
/// `VIRTIO_NET_F_CTRL_RX_EXTRA`.
pub const VIRTIO_NET_F_CTRL_RX_EXTRA: u64 = 1 << 20;
/// `VIRTIO_NET_F_GUEST_ANNOUNCE`.
pub const VIRTIO_NET_F_GUEST_ANNOUNCE: u64 = 1 << 21;
/// `VIRTIO_NET_F_MQ`.
pub const VIRTIO_NET_F_MQ: u64 = 1 << 22;
/// `VIRTIO_NET_F_CTRL_MAC_ADDR`.
pub const VIRTIO_NET_F_CTRL_MAC_ADDR: u64 = 1 << 23;
/// `VIRTIO_NET_F_DEVICE_STATS`.
pub const VIRTIO_NET_F_DEVICE_STATS: u64 = 1 << 50;
/// `VIRTIO_NET_F_HASH_TUNNEL`.
pub const VIRTIO_NET_F_HASH_TUNNEL: u64 = 1 << 51;
/// `VIRTIO_NET_F_VQ_NOTF_COAL`.
pub const VIRTIO_NET_F_VQ_NOTF_COAL: u64 = 1 << 52;
/// `VIRTIO_NET_F_NOTF_COAL`.
pub const VIRTIO_NET_F_NOTF_COAL: u64 = 1 << 53;
/// `VIRTIO_NET_F_GUEST_USO4`.
pub const VIRTIO_NET_F_GUEST_USO4: u64 = 1 << 54;
/// `VIRTIO_NET_F_GUEST_USO6`.
pub const VIRTIO_NET_F_GUEST_USO6: u64 = 1 << 55;
/// `VIRTIO_NET_F_HOST_USO`.
pub const VIRTIO_NET_F_HOST_USO: u64 = 1 << 56;
/// `VIRTIO_NET_F_HASH_REPORT`.
pub const VIRTIO_NET_F_HASH_REPORT: u64 = 1 << 57;
/// `VIRTIO_NET_F_GUEST_HDRLEN`.
pub const VIRTIO_NET_F_GUEST_HDRLEN: u64 = 1 << 59;
/// `VIRTIO_NET_F_RSS`.
pub const VIRTIO_NET_F_RSS: u64 = 1 << 60;
/// `VIRTIO_NET_F_RSC_EXT`.
pub const VIRTIO_NET_F_RSC_EXT: u64 = 1 << 61;
/// `VIRTIO_NET_F_STANDBY`.
pub const VIRTIO_NET_F_STANDBY: u64 = 1 << 62;
/// `VIRTIO_NET_F_SPEED_DUPLEX`.
pub const VIRTIO_NET_F_SPEED_DUPLEX: u64 = 1 << 63;

// Config(8) flags. The lowest byte is reserved for generic virtio stuff.

/// `CONFFLAG_QEMU_VLAN_BUG`: workaround for vlan related bug in qemu < version 2.0.
pub const CONFFLAG_QEMU_VLAN_BUG: i32 = 1 << 8;

/// `virtio_net_feature_names[]` (the names only with `VIRTIO_DEBUG`).
static VIRTIO_NET_FEATURE_NAMES_DEBUG: [VirtioFeatureName; 35] = [
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CSUM,
        name: "CSum",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_CSUM,
        name: "GuestCSum",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CTRL_GUEST_OFFLOADS,
        name: "CtrlGuestOffl",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_MTU,
        name: "MTU",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_MAC,
        name: "MAC",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_TSO4,
        name: "GuestTSO4",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_TSO6,
        name: "GuestTSO6",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_ECN,
        name: "GuestECN",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_UFO,
        name: "GuestUFO",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HOST_TSO4,
        name: "HostTSO4",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HOST_TSO6,
        name: "HostTSO6",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HOST_ECN,
        name: "HostECN",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HOST_UFO,
        name: "HostUFO",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_MRG_RXBUF,
        name: "MrgRXBuf",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_STATUS,
        name: "Status",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CTRL_VQ,
        name: "CtrlVQ",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CTRL_RX,
        name: "CtrlRX",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CTRL_VLAN,
        name: "CtrlVLAN",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CTRL_RX_EXTRA,
        name: "CtrlRXExtra",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_ANNOUNCE,
        name: "GuestAnnounce",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_MQ,
        name: "MQ",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_CTRL_MAC_ADDR,
        name: "CtrlMAC",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_DEVICE_STATS,
        name: "DevStats",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HASH_TUNNEL,
        name: "HashTun",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_VQ_NOTF_COAL,
        name: "VqNotfCoal",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_NOTF_COAL,
        name: "NotfCoal",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_USO4,
        name: "GuestUso4",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_USO6,
        name: "GuestUso6",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HOST_USO,
        name: "HostUso",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_HASH_REPORT,
        name: "HashRpt",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_GUEST_HDRLEN,
        name: "GuestHdrlen",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_RSS,
        name: "RSS",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_RSC_EXT,
        name: "RSSExt",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_STANDBY,
        name: "Stdby",
    },
    VirtioFeatureName {
        bit: VIRTIO_NET_F_SPEED_DUPLEX,
        name: "SpdDplx",
    },
];

/// `virtio_net_feature_names`: the table `virtio_negotiate_features` is given, empty unless
/// `VIRTIO_DEBUG`.
fn virtio_net_feature_names() -> &'static [VirtioFeatureName] {
    if VIRTIO_DEBUG > 0 {
        &VIRTIO_NET_FEATURE_NAMES_DEBUG
    } else {
        &[]
    }
}

// Status

/// `VIRTIO_NET_S_LINK_UP`.
pub const VIRTIO_NET_S_LINK_UP: u16 = 1;

/// `VIRTIO_NET_HDR_F_NEEDS_CSUM`: flags.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// `VIRTIO_NET_HDR_F_DATA_VALID`: flags.
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;
/// `VIRTIO_NET_HDR_GSO_NONE`: gso_type.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// `VIRTIO_NET_HDR_GSO_TCPV4`: gso_type.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// `VIRTIO_NET_HDR_GSO_UDP`: gso_type.
pub const VIRTIO_NET_HDR_GSO_UDP: u8 = 3;
/// `VIRTIO_NET_HDR_GSO_TCPV6`: gso_type.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// `VIRTIO_NET_HDR_GSO_ECN`: gso_type, |'ed.
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// `VIRTIO_NET_MAX_GSO_LEN`.
pub const VIRTIO_NET_MAX_GSO_LEN: usize = 65536 + ETHER_HDR_LEN;

/// `struct virtio_net_hdr`: the packet header structure.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    /// `flags`.
    pub flags: u8,
    /// `gso_type`.
    pub gso_type: u8,
    /// `hdr_len`.
    pub hdr_len: u16,
    /// `gso_size`.
    pub gso_size: u16,
    /// `csum_start`.
    pub csum_start: u16,
    /// `csum_offset`.
    pub csum_offset: u16,
    /// `num_buffers`: only present if `VIRTIO_NET_F_MRG_RXBUF` is negotiated.
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    /// The header's bytes.
    fn to_bytes(self) -> [u8; size_of::<VirtioNetHdr>()] {
        let mut b = [0u8; size_of::<VirtioNetHdr>()];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        b[10..12].copy_from_slice(&self.num_buffers.to_ne_bytes());
        b
    }

    /// A header from its first `bytes.len()` bytes, the rest 0.
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut b = [0u8; size_of::<VirtioNetHdr>()];
        let n = bytes.len().min(b.len());
        b[..n].copy_from_slice(&bytes[..n]);
        Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16::from_ne_bytes([b[2], b[3]]),
            gso_size: u16::from_ne_bytes([b[4], b[5]]),
            csum_start: u16::from_ne_bytes([b[6], b[7]]),
            csum_offset: u16::from_ne_bytes([b[8], b[9]]),
            num_buffers: u16::from_ne_bytes([b[10], b[11]]),
        }
    }
}

// Control virtqueue

/// `struct virtio_net_ctrl_cmd`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlCmd {
    /// `class`.
    pub class: u8,
    /// `command`.
    pub command: u8,
}

/// `VIRTIO_NET_CTRL_RX`.
pub const VIRTIO_NET_CTRL_RX: u8 = 0;
/// `VIRTIO_NET_CTRL_RX_PROMISC`.
pub const VIRTIO_NET_CTRL_RX_PROMISC: u8 = 0;
/// `VIRTIO_NET_CTRL_RX_ALLMULTI`.
pub const VIRTIO_NET_CTRL_RX_ALLMULTI: u8 = 1;

/// `VIRTIO_NET_CTRL_MAC`.
pub const VIRTIO_NET_CTRL_MAC: u8 = 1;
/// `VIRTIO_NET_CTRL_MAC_TABLE_SET`.
pub const VIRTIO_NET_CTRL_MAC_TABLE_SET: u8 = 0;

/// `VIRTIO_NET_CTRL_VLAN`.
pub const VIRTIO_NET_CTRL_VLAN: u8 = 2;
/// `VIRTIO_NET_CTRL_VLAN_ADD`.
pub const VIRTIO_NET_CTRL_VLAN_ADD: u8 = 0;
/// `VIRTIO_NET_CTRL_VLAN_DEL`.
pub const VIRTIO_NET_CTRL_VLAN_DEL: u8 = 1;

/// `VIRTIO_NET_CTRL_MQ`.
pub const VIRTIO_NET_CTRL_MQ: u8 = 4;
/// `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET`.
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET: u8 = 0;
/// `VIRTIO_NET_CTRL_MQ_RSS_CONFIG`.
pub const VIRTIO_NET_CTRL_MQ_RSS_CONFIG: u8 = 1;
/// `VIRTIO_NET_CTRL_MQ_HASH_CONFIG`.
pub const VIRTIO_NET_CTRL_MQ_HASH_CONFIG: u8 = 2;

/// `VIRTIO_NET_CTRL_GUEST_OFFLOADS`.
pub const VIRTIO_NET_CTRL_GUEST_OFFLOADS: u8 = 5;
/// `VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET`.
pub const VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET: u8 = 0;

/// `struct virtio_net_ctrl_status`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlStatus {
    /// `ack`.
    pub ack: u8,
}

/// `VIRTIO_NET_OK`.
pub const VIRTIO_NET_OK: u8 = 0;
/// `VIRTIO_NET_ERR`.
pub const VIRTIO_NET_ERR: u8 = 1;

/// `struct virtio_net_ctrl_rx`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlRx {
    /// `onoff`.
    pub onoff: u8,
}

/// `struct virtio_net_ctrl_mq_pairs_set`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlMqPairsSet {
    /// `virtqueue_pairs`.
    pub virtqueue_pairs: u16,
}

/// `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN`.
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN: u16 = 1;
/// `VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX`.
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX: u16 = 0x8000;

/// `struct virtio_net_ctrl_guest_offloads` (`__packed`: byte aligned).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioNetCtrlGuestOffloads {
    /// `offloads`.
    pub offloads: u64,
}

/// `struct virtio_net_ctrl_mac_tbl` (`__packed`): `nentries` and then `macs[][6]`.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioNetCtrlMacTbl {
    /// `nentries`.
    pub nentries: u32,
}

/// `struct virtio_net_ctrl_vlan`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioNetCtrlVlan {
    /// `id`.
    pub id: u16,
}

/// `VIRTIO_NET_CTRL_MAC_MC_ENTRIES`: for more entries, use ALLMULTI.
pub const VIRTIO_NET_CTRL_MAC_MC_ENTRIES: usize = 64;
/// `VIRTIO_NET_CTRL_MAC_UC_ENTRIES`: one entry for own unicast addr.
pub const VIRTIO_NET_CTRL_MAC_UC_ENTRIES: usize = 1;
/// `VIRTIO_NET_CTRL_TIMEOUT`: 5 seconds.
pub const VIRTIO_NET_CTRL_TIMEOUT: u64 = 5 * 1000 * 1000 * 1000;

/// `VIO_CTRL_MAC_INFO_SIZE`.
pub const VIO_CTRL_MAC_INFO_SIZE: usize = 2 * size_of::<VirtioNetCtrlMacTbl>()
    + (VIRTIO_NET_CTRL_MAC_MC_ENTRIES + VIRTIO_NET_CTRL_MAC_UC_ENTRIES) * ETHER_ADDR_LEN;

/// `offsetof(struct tcphdr, th_sum)`.
const TCPHDR_TH_SUM: u16 = 16;
/// `offsetof(struct udphdr, uh_sum)`.
const UDPHDR_UH_SUM: u16 = 6;

// The control structures in their block, in `vio_alloc_mem`'s order (`sc_ctrl_*`).

/// `sc_ctrl_cmd`.
const VIO_CTRL_CMD: usize = 0;
/// `sc_ctrl_status`.
const VIO_CTRL_STATUS: usize = VIO_CTRL_CMD + size_of::<VirtioNetCtrlCmd>();
/// `sc_ctrl_rx`.
const VIO_CTRL_RX: usize = VIO_CTRL_STATUS + size_of::<VirtioNetCtrlStatus>();
/// `sc_ctrl_mq_pairs`.
const VIO_CTRL_MQ: usize = VIO_CTRL_RX + size_of::<VirtioNetCtrlRx>();
/// `sc_ctrl_guest_offloads`.
const VIO_CTRL_OFFLOADS: usize = VIO_CTRL_MQ + size_of::<VirtioNetCtrlMqPairsSet>();
/// `sc_ctrl_mac_tbl_uc` (`sc_ctrl_mac_info`).
const VIO_CTRL_MAC_UC: usize = VIO_CTRL_OFFLOADS + size_of::<VirtioNetCtrlGuestOffloads>();
/// `sc_ctrl_mac_tbl_mc`.
const VIO_CTRL_MAC_MC: usize = VIO_CTRL_MAC_UC
    + size_of::<VirtioNetCtrlMacTbl>()
    + ETHER_ADDR_LEN * VIRTIO_NET_CTRL_MAC_UC_ENTRIES;
/// The control structures' bytes.
const VIO_CTRL_SIZE: usize = VIO_CTRL_MAC_MC
    + size_of::<VirtioNetCtrlMacTbl>()
    + ETHER_ADDR_LEN * VIRTIO_NET_CTRL_MAC_MC_ENTRIES;

// if_viovar.h:

/// `enum vio_ctrl_state`: who owns the control structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VioCtrlState {
    /// `FREE`: no request out.
    Free,
    /// `INUSE`: a request is being built or waits for its answer.
    Inuse,
    /// `DONE`: the device answered the request.
    Done,
    /// `RESET`: the device was reset (or timed out); requests fail until `vio_stop`.
    Reset,
}

/// The device's softc: the core the attach built, none when the attach failed.
pub struct Vio {
    /// The core, once attached.
    core: OnceStatic<&'static VioCore>,
}

/// `struct vio_softc` but `sc_dev`: what the attach builds whole and leaks.
pub struct VioCore {
    /// `sc_dev`: the node (its name, its row's `cf_flags`).
    dev: DevRef,
    /// `sc_virtio`: the transport.
    t: Box<dyn VirtioTransport>,
    /// `sc_ac`: the arpcom, leaked at the attach's start (see the redesign).
    ac: &'static Arpcom,
    /// `sc_media`.
    media: Ifmedia,
    /// `sc_driver_features`: what `vio_stop`'s renegotiation asks for.
    driver_features: u64,
    /// `sc_active_features`: the bits of the last negotiation.
    features: AtomicU64,
    /// `sc_hdr_size`.
    hdr_size: usize,
    /// `sc_rx_mbuf_size`.
    rx_mbuf_size: usize,
    /// `sc_rx_mbuf_offset`.
    rx_mbuf_offset: usize,
    /// `sc_rxr_lwm`.
    rxr_lwm: u32,
    /// `sc_tx_slots_per_req`.
    tx_slots_per_req: i32,
    /// `sc_q`, `sc_nqueues` long.
    q: MArray<VioQueue>,
    /// \[`IPL_NET`\] the control queue and its structures; `None` without `CTRL_VQ`.
    ctrl: Option<Mutexed<Ctrl>>,
    /// The control queue's index (`sc_ctl_vq->vq_index`).
    ctl_index: usize,
    /// `sc_intrmap`: with `MQ` only; held for its CPU set, which the C never destroys either.
    #[allow(
        dead_code,
        reason = "read by the attach only; the map lives with the core"
    )]
    intrmap: Option<Intrmap>,
    /// `sc_txtick`.
    txtick: MBox<Timeout>,
    /// `sc_rxtick`.
    rxtick: MBox<Timeout>,
}

/// `struct vio_queue`: one queue pair, each half inside its lock.
struct VioQueue {
    /// \[`IPL_NET`\] `viq_rxmtx` and what it guards.
    rx: Mutexed<VioRx>,
    /// \[`IPL_NET`\] `viq_txmtx` and what it guards.
    tx: Mutexed<VioTx>,
    /// `viq_ifq`, set once the interface's queues exist.
    ifq: OnceStatic<&'static Ifqueue>,
    /// `viq_ifiq`.
    ifiq: OnceStatic<&'static Ifiqueue>,
}

/// A queue pair's receive half.
struct VioRx {
    /// `viq_rxvq`.
    vq: Virtqueue,
    /// `viq_rxdmamaps` with `viq_rxmbufs`.
    maps: MArray<MbufMap>,
    /// `viq_rxring`.
    ring: IfRxring,
}

/// A queue pair's transmit half.
struct VioTx {
    /// `viq_txvq`.
    vq: Virtqueue,
    /// `viq_txdmamaps` with `viq_txmbufs`.
    maps: MArray<MbufMap>,
    /// `viq_txhdrs`: a `virtio_net_hdr` per slot.
    hdrs: DmaBuf,
    /// `viq_txfree_slots`.
    free_slots: i32,
}

/// The control queue's state: `sc_ctrl_inuse`, `sc_ctl_vq` and the `sc_ctrl_*` structures.
struct Ctrl {
    /// `sc_ctrl_inuse`.
    state: VioCtrlState,
    /// Moves at each `Reset`: a request the reset abandoned sees it (fix 1).
    epoch: u32,
    /// `sc_ctl_vq`.
    vq: Virtqueue,
    /// The control structures at `VIO_CTRL_*`.
    area: DmaBuf,
}

impl VioCore {
    /// `virtio_has_feature(vsc, ..)`'s bits as last negotiated.
    fn features(&self) -> Features {
        Features::of_active(self.features.load(Ordering::Relaxed))
    }

    /// `sc_ac.ac_if`: the interface.
    pub fn ifp(&self) -> &'static Ifnet {
        &self.ac.ac_if
    }

    /// `sc->sc_dev.dv_xname`.
    fn xname(&self) -> &str {
        self.dev.xname()
    }

    /// `sc_ctrl_inuse` (`Free` without a control queue), for `selftest=vio`.
    #[cfg(any(test, feature = "qemu"))]
    pub(crate) fn ctrl_state(&self) -> VioCtrlState {
        self.ctrl
            .as_ref()
            .map_or(VioCtrlState::Free, |c| c.lock().state)
    }

    /// `timeout_del(&sc->sc_rxtick)`, for `selftest=vio`.
    #[cfg(feature = "qemu")]
    pub(crate) fn rxtick_del(&self) -> bool {
        self.rxtick.del()
    }

    /// `sc_ac.ac_enaddr`, for `selftest=vio`.
    #[cfg(any(test, feature = "qemu"))]
    pub(crate) fn enaddr(&self) -> [u8; ETHER_ADDR_LEN] {
        self.ac.ac_enaddr.get()
    }
}

/// `vio_cd`'s `cd_devs`.
static VIO_UNITS: UnitTable = UnitTable::new();

/// `vio_ca` with `vio_cd`'s constants.
pub struct VioDriver;

/// The driver `cfdata[]`'s `vio* at virtio?` row names.
pub static VIO: Typed<VioDriver> = Typed::NEW;

/// `vio_match`: the virtio network device.
pub fn vio_match(va: &VirtioArgs) -> i32 {
    i32::from(va.devid == PCI_PRODUCT_VIRTIO_NETWORK)
}

/// `vio_cd.cd_devs[unit]`'s core, once attached, for `selftest=vio`.
#[cfg(feature = "qemu")]
pub(crate) fn vio_lookup(unit: i32) -> Option<&'static VioCore> {
    let dev = device_lookup(&VIO_UNITS, unit)?;
    let sc = dev.softc().downcast_ref::<Vio>()?;
    sc.core.get().copied()
}

/// What `vio_alloc_mem` makes for one queue pair.
struct QueueMem {
    /// `viq_txhdrs`.
    hdrs: DmaBuf,
    /// `viq_rxdmamaps`.
    rxmaps: MArray<MbufMap>,
    /// `viq_txdmamaps`.
    txmaps: MArray<MbufMap>,
}

/// `n` maps for `req` from `tag`, or the first error (the maps made so far dropped, fix 2):
/// `None` when the array itself could not be had (the C's `mallocarray` of `viq_arrays`,
/// never with `M_WAITOK`), the tag's error otherwise.
fn vio_maps(
    t: &dyn VirtioTransport,
    n: usize,
    req: &MapReq,
) -> Result<MArray<MbufMap>, Option<Errno>> {
    let tag = t.dma_maps();
    let Some(mut made) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| None::<MbufMap>) else {
        return Err(None);
    };
    for slot in made.iter_mut() {
        *slot = Some(MbufMap::create(tag, req).map_err(Some)?);
    }
    MArray::new(M_DEVBUF, M_WAITOK, n, |i| match made[i].take() {
        Some(m) => m,
        None => kpanic(format_args!("vio_maps: map {i} missing")),
    })
    .ok_or(None)
}

/// `vio_alloc_mem`: the transmit headers of each queue and the control structures (U43), then
/// each queue's receive maps (as many as its own receive queue has slots, fix 8) and
/// transmit maps; the C's message at the first failure, everything made dropped.
fn vio_alloc_mem(
    t: &dyn VirtioTransport,
    pairs: &[Option<(Virtqueue, Option<Virtqueue>)>],
    txqsize: usize,
    ctrl: bool,
    rx_mbuf_size: usize,
    tx_max_segments: usize,
    txsize: usize,
) -> Result<(MArray<Option<QueueMem>>, Option<DmaBuf>), ()> {
    // For simplicity, we always allocate the full virtio_net_hdr size even if
    // VIRTIO_NET_F_MRG_RXBUF is not negotiated and only a part of the memory is ever used.
    let req = |size| DmaReq {
        size,
        align: 16,
        nowait: true,
        zero: true,
        dma64: true,
        ..DmaReq::default()
    };
    let nqueues = pairs.len();
    let Some(mut mem) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |_| None::<DmaBuf>) else {
        return Err(());
    };
    let dma = |size| DmaBuf::alloc(t.dma(), &req(size));
    for slot in mem.iter_mut() {
        let Ok(hdrs) = dma(size_of::<VirtioNetHdr>() * txqsize) else {
            printf(format_args!("unable to allocate dma region\n"));
            return Err(());
        };
        *slot = Some(hdrs);
    }
    let area = if ctrl {
        let Ok(area) = dma(VIO_CTRL_SIZE) else {
            printf(format_args!("unable to allocate dma region\n"));
            return Err(());
        };
        Some(area)
    } else {
        None
    };

    let rxreq = MapReq {
        size: rx_mbuf_size,
        nsegments: 2,
        maxsegsz: rx_mbuf_size,
        boundary: 0,
        nowait: true,
        allocnow: true,
        dma64: true,
    };
    let txreq = MapReq {
        size: txsize,
        nsegments: tx_max_segments,
        maxsegsz: txsize,
        ..rxreq
    };
    let Some(mut out) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |_| None::<QueueMem>) else {
        return Err(());
    };
    for ((slot, m), pair) in out.iter_mut().zip(mem.iter_mut()).zip(pairs) {
        let rxqsize = pair.as_ref().map_or(0, |(rx, _)| usize::from(rx.num()));
        let maps = vio_maps(t, rxqsize, &rxreq)
            .and_then(|rx| vio_maps(t, txqsize, &txreq).map(|tx| (rx, tx)));
        let (rxmaps, txmaps) = match maps {
            Ok(m) => m,
            Err(None) => {
                printf(format_args!("unable to allocate mem for dmamaps\n"));
                return Err(());
            }
            Err(Some(e)) => {
                printf(format_args!("dmamap creation failed, error {}\n", e as i32));
                return Err(());
            }
        };
        let Some(hdrs) = m.take() else {
            return Err(());
        };
        *slot = Some(QueueMem {
            hdrs,
            rxmaps,
            txmaps,
        });
    }
    Ok((out, area))
}

/// `vio_dmamem_enqueue`: `[off, off + size)` of `buf` synced and queued as the next
/// descriptor of `slot` (`write`: the device reads it).
fn vio_dmamem_enqueue(
    vq: &mut Virtqueue,
    buf: &DmaBuf,
    slot: u16,
    off: usize,
    size: usize,
    write: bool,
) {
    let ops = if write {
        DmaSync::PREWRITE
    } else {
        DmaSync::PREREAD
    };
    buf.sync(off, size, ops);
    vq.enqueue_p(slot, buf.seg(), off as u64, size as u32, write);
}

/// `vio_get_lladdr`: the device's address.
pub fn vio_get_lladdr(ac: &Arpcom, t: &dyn VirtioTransport) {
    let mut ea = [0u8; ETHER_ADDR_LEN];
    for (i, b) in ea.iter_mut().enumerate() {
        *b = t.read_config_1(VIRTIO_NET_CONFIG_MAC + i);
    }
    ac.ac_enaddr.set(ea);
}

/// The test of `vio_needs_reset`: the device asks to be reset (the C's message).
fn device_needs_reset(sc: &VioCore) -> bool {
    if sc.t.get_status() & VIRTIO_CONFIG_DEVICE_STATUS_DEVICE_NEEDS_RESET != 0 {
        printf(format_args!("{}: device needs reset\n", sc.xname()));
        return true;
    }
    false
}

/// `vio_needs_reset`, the control state held: `Reset` when the device asks for it.
fn vio_needs_reset(sc: &VioCore, c: &mut Ctrl, chan: *const ()) -> bool {
    if device_needs_reset(sc) {
        vio_ctrl_wakeup(c, chan, VioCtrlState::Reset);
        return true;
    }
    false
}

/// The negotiation's answer and what it settled about the device.
struct Negotiated {
    /// The features.
    f: Features,
    /// `sc_driver_features`.
    driver: u64,
    /// `device_mtu`.
    device_mtu: u32,
}

/// `vio_attach`'s negotiation loop: TSO without the guest offloads and merged buffers, an MTU
/// past `ETHER_MAX_HARDMTU_LEN`, and `MQ` without the control queue (fix 5) or with a pair
/// count outside `1..=VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX` (fix 7) each drop their features and
/// negotiate again; `None` when the transport refuses.
fn vio_negotiate(t: &dyn VirtioTransport, dev: &DevRef, va: &VirtioArgs) -> Option<Negotiated> {
    let (mut want_tso, mut want_mtu, mut want_mq) = (true, true, true);
    loop {
        let mut driver = VIRTIO_F_RING_EVENT_IDX
            | VIRTIO_NET_F_MAC
            | VIRTIO_NET_F_STATUS
            | VIRTIO_NET_F_CTRL_VQ
            | VIRTIO_NET_F_CTRL_RX
            | VIRTIO_NET_F_MRG_RXBUF
            | VIRTIO_NET_F_CSUM
            | VIRTIO_NET_F_GUEST_CSUM;
        if want_tso {
            driver |= VIRTIO_NET_F_CTRL_GUEST_OFFLOADS
                | VIRTIO_NET_F_GUEST_TSO4
                | VIRTIO_NET_F_GUEST_TSO6
                | VIRTIO_NET_F_HOST_TSO4
                | VIRTIO_NET_F_HOST_TSO6;
        }
        if want_mtu {
            driver |= VIRTIO_NET_F_MTU;
        }
        if want_mq && va.nintr > 3 && hal::cpu::ncpus() > 1 {
            driver |= VIRTIO_NET_F_MQ;
        }

        let mut f = t
            .negotiate_features(driver, Some(virtio_net_feature_names()))
            .ok()?;

        if (f.has(VIRTIO_NET_F_GUEST_TSO4) || f.has(VIRTIO_NET_F_GUEST_TSO6))
            && (!f.has(VIRTIO_NET_F_CTRL_GUEST_OFFLOADS) || !f.has(VIRTIO_NET_F_MRG_RXBUF))
        {
            // We only support VIRTIO_NET_F_GUEST_TSO4/6 if we also have both
            // VIRTIO_NET_F_CTRL_GUEST_OFFLOADS and VIRTIO_NET_F_MRG_RXBUF. In order to make
            // this known to the hypervisor, we need to redo feature negotiation.
            //
            // Unfortunately, Apple Virtualisation does not work with only
            // VIRTIO_NET_F_HOST_TSO4/6. Therefore we disable all TSO in the fallback case.
            want_tso = false;
            virtio_reset(t, &mut f);
            continue;
        }

        let mut device_mtu = 0;
        if f.has(VIRTIO_NET_F_MTU) {
            device_mtu = u32::from(t.read_config_2(VIRTIO_NET_CONFIG_MTU));
            if device_mtu as usize > ETHER_MAX_HARDMTU_LEN {
                // According to the standard we MUST supply rx buffers for the MTU length, but
                // we only support up to ETHER_MAX_HARDMTU_LEN.
                printf(format_args!(
                    "{}: mtu {device_mtu} not supported\n",
                    dev.xname()
                ));
                want_mtu = false;
                virtio_reset(t, &mut f);
                continue;
            }
        }

        if f.has(VIRTIO_NET_F_MQ)
            && (!f.has(VIRTIO_NET_F_CTRL_VQ)
                || !(1..=VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX)
                    .contains(&t.read_config_2(VIRTIO_NET_CONFIG_MAX_QUEUES)))
        {
            // Fix 5: the standard forbids MQ without the control queue, which sets the count;
            // fix 7: and a pair count outside 1..=VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX.
            want_mq = false;
            virtio_reset(t, &mut f);
            continue;
        }

        return Some(Negotiated {
            f,
            driver,
            device_mtu,
        });
    }
}

/// `virtio_free_vq` of each queue an attach made before it failed: the device told it is
/// gone, its memory back.
fn vio_free_vqs(
    t: &dyn VirtioTransport,
    mut pairs: MArray<Option<(Virtqueue, Option<Virtqueue>)>>,
    ctl: Option<Virtqueue>,
) {
    for (rx, tx) in pairs.iter_mut().filter_map(Option::take) {
        let _ = rx.free(t);
        if let Some(tx) = tx {
            let _ = tx.free(t);
        }
    }
    if let Some(ctl) = ctl {
        let _ = ctl.free(t);
    }
}

/// `vio_attach`: claim the device, negotiate, the queue count and the interrupt map, the
/// address, sizes and capabilities, the queues and their vectors, `vio_alloc_mem`, then the
/// core, the interface and `virtio_attach_finish`. Each failure after the claim marks the
/// child failed after the C's message, what was made freed or dropped.
pub fn vio_attach(parent: &DevRef, dev: &DevRef, va: &VirtioArgs) {
    let t = (va.transport)(parent);

    if !t.claim(dev, IPL_NET | IPL_MPSAFE) {
        printf(format_args!(
            ": child already attached for {}; something wrong...\n",
            parent.xname()
        ));
        return;
    }

    // sc_ac, which ether_fakeaddr names through the interface before the core exists.
    let Some(acb) = MBox::new(M_DEVBUF, M_WAITOK, Arpcom::new()) else {
        kpanic(format_args!("vio_attach: allocation of the softc failed"));
    };
    let ac: &'static Arpcom = MBox::leak(acb);
    let ifp: &'static Ifnet = &ac.ac_if;
    ifp.if_arpcom.set(Some(ac));

    let Some(Negotiated {
        f,
        driver,
        device_mtu,
    }) = vio_negotiate(&*t, dev, va)
    else {
        t.child_failed();
        return;
    };

    // The queue count; with MQ the interrupt map (a local until the core: fix 6).
    let mut intrmap = None;
    let (nqueues, nvqs, ctl_index) = if f.has(VIRTIO_NET_F_MQ) {
        let max = u32::from(t.read_config_2(VIRTIO_NET_CONFIG_MAX_QUEUES));
        let i = max.min(u32::from(VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX));
        let im = intrmap_create(
            dev.unit() as u32,
            i,
            (va.nintr - 2).min(IF_MAX_VECTORS as u32),
            0,
        );
        let n = im.count() as usize;
        intrmap = Some(im);
        printf(format_args!(": {n} queue{}", if n > 1 { "s" } else { "" }));
        (n, 2 * max as usize + 1, 2 * max as usize)
    } else {
        printf(format_args!(": 1 queue"));
        let nvqs = if f.has(VIRTIO_NET_F_CTRL_VQ) { 3 } else { 2 };
        (1, nvqs, 2)
    };

    if f.has(VIRTIO_NET_F_MAC) {
        vio_get_lladdr(ac, &*t);
    } else {
        ether_fakeaddr(ifp);
    }
    printf(format_args!(
        ", address {}",
        Str(&ether_sprintf(&ac.ac_enaddr.get()))
    ));

    let hdr_size = if f.has(VIRTIO_NET_F_MRG_RXBUF) || f.version_1 {
        size_of::<VirtioNetHdr>()
    } else {
        offset_of!(VirtioNetHdr, num_buffers)
    };
    let u32sz = size_of::<u32>();
    let rx_mbuf_offset = (ETHER_ALIGN + u32sz - hdr_size % u32sz) % u32sz;

    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST);
    let mut xflags = IFXF_MPSAFE | IFXF_MBUF_64BIT;
    let mut caps = IFCAP_VLAN_MTU | IFCAP_VLAN_HWOFFLOAD;
    if f.has(VIRTIO_NET_F_CSUM) {
        caps |= IFCAP_CSUM_TCPv4 | IFCAP_CSUM_UDPv4 | IFCAP_CSUM_TCPv6 | IFCAP_CSUM_UDPv6;
    }
    let host_tso = f.has(VIRTIO_NET_F_HOST_TSO4) || f.has(VIRTIO_NET_F_HOST_TSO6);
    let guest_tso = f.has(VIRTIO_NET_F_GUEST_TSO4) || f.has(VIRTIO_NET_F_GUEST_TSO6);
    if f.has(VIRTIO_NET_F_HOST_TSO4) {
        caps |= IFCAP_TSOv4;
    }
    if f.has(VIRTIO_NET_F_HOST_TSO6) {
        caps |= IFCAP_TSOv6;
    }

    let mut rx_mbuf_size = MCLBYTES;
    if f.has(VIRTIO_NET_F_CTRL_GUEST_OFFLOADS) && guest_tso {
        xflags |= IFXF_LRO;
        caps |= IFCAP_LRO;
        rx_mbuf_size = 4 * 1024;
    }
    ifp.if_capabilities.set(caps);
    ifp.if_xflags.set(xflags);

    let mut hardmtu = ETHER_MAX_HARDMTU_LEN;
    if device_mtu != 0 {
        printf(format_args!(", mtu {device_mtu}"));
        hardmtu = device_mtu as usize;
    }
    if !f.has(VIRTIO_NET_F_MRG_RXBUF) {
        if device_mtu != 0 {
            rx_mbuf_size =
                rx_mbuf_size.max(rx_mbuf_offset + device_mtu as usize + hdr_size + ETHER_HDR_LEN);
        }
        hardmtu = hardmtu.min(rx_mbuf_size - rx_mbuf_offset - hdr_size - ETHER_HDR_LEN);
    }
    ifp.if_hardmtu.set(hardmtu as u32);

    let mut txsize = hardmtu + hdr_size + ETHER_HDR_LEN;
    if host_tso {
        txsize = MAXMCLBYTES + hdr_size;
    }
    let mut rxsize = hardmtu + rx_mbuf_offset + hdr_size + ETHER_HDR_LEN;
    if guest_tso {
        rxsize = MAXMCLBYTES + rx_mbuf_offset + hdr_size;
    }

    printf(format_args!("\n"));
    let rxr_lwm = 2 * rxsize.div_ceil(rx_mbuf_size - rx_mbuf_offset);

    // defrag for longer mbuf chains
    // With TSO, we may get 64K packets and want to be able to send longer chains without
    // defragmenting.
    let tx_max_segments: usize = if host_tso { 32 } else { 16 };
    let tx_slots_per_req = if f.has(VIRTIO_F_RING_INDIRECT_DESC) {
        1
    } else {
        tx_max_segments as i32 + 1
    };

    // The queues; err frees each one made (virtio_free_vq).
    let Some(mut pairs) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |_| {
        None::<(Virtqueue, Option<Virtqueue>)>
    }) else {
        kpanic(format_args!("vio_attach: allocation of the queues failed"));
    };
    let mut ctl: Option<Virtqueue> = None;
    let mut txnum = 0;
    let ok: Result<(), ()> = 'err: {
        for i in 0..nqueues {
            let vqidx = (2 * i) as u16;
            let Ok(mut rx) = Virtqueue::alloc(&*t, &f, vqidx, 2, "rx") else {
                break 'err Err(());
            };
            let _ = rx.start_intr();
            pairs[i] = Some((rx, None));
            let Ok(mut tx) = Virtqueue::alloc(&*t, &f, vqidx + 1, tx_max_segments + 1, "tx") else {
                break 'err Err(());
            };
            if f.has(VIRTIO_F_RING_EVENT_IDX) {
                let _ = tx.postpone_intr_far();
            } else {
                tx.stop_intr();
            }
            if i == 0 {
                txnum = tx.num();
            }
            let num = tx.num();
            if let Some((rx, slot)) = &mut pairs[i] {
                if intrmap.is_some() {
                    rx.set_intr_vec(i as u16 + 2);
                    tx.set_intr_vec(i as u16 + 2);
                }
                *slot = Some(tx);
            }
            // KASSERT(vioq->viq_txfree_slots > sc->sc_tx_slots_per_req): the device's size.
            if i32::from(num) - 1 <= tx_slots_per_req {
                printf(format_args!(
                    "{}: tx queue {i} too small: {num} slots, {tx_slots_per_req} a request\n",
                    dev.xname()
                ));
                break 'err Err(());
            }
            if num != txnum {
                printf(format_args!(
                    "inequal tx queue size {i}: {num} != {txnum}\n"
                ));
                break 'err Err(());
            }
        }

        // control queue
        if f.has(VIRTIO_NET_F_CTRL_VQ) {
            let Ok(index) = u16::try_from(ctl_index) else {
                break 'err Err(());
            };
            let Ok(mut vq) = Virtqueue::alloc(&*t, &f, index, 1, "control") else {
                break 'err Err(());
            };
            if intrmap.is_some() {
                vq.set_intr_vec(1);
            }
            let _ = vq.start_intr();
            ctl = Some(vq);
        }

        if let Some(im) = &intrmap {
            if let Err(e) = t.intr_establish(va, 0, None, VecWork::Config) {
                printf(format_args!(
                    "{}: cannot alloc config intr: {}\n",
                    dev.xname(),
                    e as i32
                ));
                break 'err Err(());
            }
            if let Err(e) = t.intr_establish(va, 1, None, VecWork::Queue(ctl_index as u16)) {
                printf(format_args!(
                    "{}: cannot alloc ctrl intr: {}\n",
                    dev.xname(),
                    e as i32
                ));
                break 'err Err(());
            }
            for i in 0..nqueues {
                let work = VecWork::Pair((2 * i + 1) as u16, (2 * i) as u16);
                if let Err(e) = t.intr_establish(va, i as u16 + 2, Some(im.cpu(i as u32)), work) {
                    printf(format_args!(
                        "{}: cannot alloc q{i} intr: {}\n",
                        dev.xname(),
                        e as i32
                    ));
                    break 'err Err(());
                }
            }
        }
        Ok(())
    };
    let mem = match ok {
        Ok(()) => vio_alloc_mem(
            &*t,
            &pairs,
            usize::from(txnum),
            ctl.is_some(),
            rx_mbuf_size,
            tx_max_segments,
            txsize,
        ),
        Err(()) => Err(()),
    };
    let Ok((mut mem, area)) = mem else {
        // err: (fix 6: the interrupt map is dropped with the locals)
        vio_free_vqs(&*t, pairs, ctl);
        t.child_failed();
        return;
    };

    // Every queue the device offers, in index order, those not used with num 0 (the C's
    // zeroed sc_vqs entries): what virtio_attach_finish hands the device.
    let Some(mut setups) = MArray::new(M_DEVBUF, M_WAITOK, nvqs, |i| QueueSetup {
        index: i as u16,
        ..QueueSetup::default()
    }) else {
        kpanic(format_args!("vio_attach: allocation of the queues failed"));
    };
    for (i, (rx, tx)) in pairs.iter_mut().flatten().enumerate() {
        setups[2 * i] = rx.setup();
        if let Some(tx) = tx {
            setups[2 * i + 1] = tx.setup();
        }
    }
    if let Some(vq) = &mut ctl
        && let Some(s) = setups.get_mut(ctl_index)
    {
        *s = vq.setup();
    }

    let Some(q) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |i| {
        let (Some((rx, Some(tx))), Some(m)) = (pairs[i].take(), mem[i].take()) else {
            kpanic(format_args!("vio_attach: queue {i} missing"));
        };
        let free_slots = i32::from(tx.num()) - 1;
        VioQueue {
            rx: Mutexed::new(
                IPL_NET,
                VioRx {
                    vq: rx,
                    maps: m.rxmaps,
                    ring: IfRxring::default(),
                },
            ),
            tx: Mutexed::new(
                IPL_NET,
                VioTx {
                    vq: tx,
                    maps: m.txmaps,
                    hdrs: m.hdrs,
                    free_slots,
                },
            ),
            ifq: OnceStatic::new(),
            ifiq: OnceStatic::new(),
        }
    }) else {
        kpanic(format_args!("vio_attach: allocation of the queues failed"));
    };
    let ctrl = match (ctl, area) {
        (Some(vq), Some(area)) => Some(Mutexed::new(
            IPL_NET,
            Ctrl {
                state: VioCtrlState::Free,
                epoch: 0,
                vq,
                area,
            },
        )),
        _ => None,
    };

    ifp.if_xname.set(*dev.xname_bytes());
    // ifq_init_maxlen(&ifp->if_snd, vsc->sc_vqs[1].vq_num - 1) before if_attach.
    ifp.if_snd_maxlen.set(u32::from(txnum) - 1);

    let (Some(txtick), Some(rxtick)) = (
        MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()),
        MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()),
    ) else {
        kpanic(format_args!("vio_attach: allocation of the softc failed"));
    };
    let Some(core) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        VioCore {
            dev: dev.clone(),
            t,
            ac,
            media: Ifmedia::new(),
            driver_features: driver,
            features: AtomicU64::new(f.active),
            hdr_size,
            rx_mbuf_size,
            rx_mbuf_offset,
            rxr_lwm: rxr_lwm as u32,
            tx_slots_per_req,
            q,
            ctrl,
            ctl_index,
            intrmap,
            txtick,
            rxtick,
        },
    ) else {
        kpanic(format_args!("vio_attach: allocation of the softc failed"));
    };
    let sc: &'static VioCore = MBox::leak(core);

    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!("vio_attach: an interface with a driver"));
    }
    ifmedia_init(&sc.media, 0, sc);
    ifmedia_add(&sc.media, IFM_ETHER | IFM_AUTO, 0, 0);
    ifmedia_set(&sc.media, IFM_ETHER | IFM_AUTO);
    let Some(handle) = MArc::new(M_DEVBUF, M_WAITOK, sc) else {
        kpanic(format_args!("vio_attach: allocation of the softc failed"));
    };
    sc.txtick
        .set_shared(vio_txtick_fn, MArc::erase(handle.clone()), KCLOCK_NONE, 0);
    sc.rxtick
        .set_shared(vio_rxtick_fn, MArc::erase(handle.clone()), KCLOCK_NONE, 0);

    if virtio_attach_finish(&*sc.t, va, ChildRef::of(&handle, dev), &setups).is_err() {
        // err: the device told each queue is gone, the child failed.
        for s in setups.iter().filter(|s| s.num != 0) {
            sc.t.setup_queue(&QueueSetup { addr: 0, ..*s });
        }
        sc.t.child_failed();
        return;
    }

    if f.has(VIRTIO_NET_F_MQ) {
        // ctrl queue works only after DRIVER_OK
        let _ = vio_ctrl_mq(sc);
    }

    if_attach(ifp);
    ether_ifattach(ac);
    vio_link_state(sc);
    if device_mtu != 0 {
        ifp.if_mtu.set(device_mtu);
    }

    if_attach_queues(ifp, nqueues as u32);
    if_attach_iqueues(ifp, nqueues as u32);

    for (i, vioq) in sc.q.iter().enumerate() {
        let _ = vioq.ifq.set(ifp.ifq(i as u32));
        let _ = vioq.ifiq.set(ifp.ifiq(i as u32));
    }

    if let Some(v) = dev.softc().downcast_ref::<Vio>() {
        let _ = v.core.set(sc);
    }
}

/// `vio_link_state`: check link status.
pub fn vio_link_state(sc: &VioCore) {
    let ifp = sc.ifp();
    let mut link_state = LINK_STATE_FULL_DUPLEX;

    if sc.features().has(VIRTIO_NET_F_STATUS) {
        let status = sc.t.read_config_2(VIRTIO_NET_CONFIG_STATUS);
        if status & VIRTIO_NET_S_LINK_UP == 0 {
            link_state = LINK_STATE_DOWN;
        }
    }
    if ifp.if_link_state.get() != link_state {
        ifp.if_link_state.set(link_state);
        if_link_state_change(ifp);
    }
}

/// `vio_config_change`: the link and the device's reset request, under the kernel lock.
pub fn vio_config_change(sc: &VioCore) -> i32 {
    kernel_lock();
    vio_link_state(sc);
    match &sc.ctrl {
        Some(m) => {
            let mut c = m.lock();
            let _ = vio_needs_reset(sc, &mut c, ctrl_chan(m));
        }
        None => {
            let _ = device_needs_reset(sc);
        }
    }
    kernel_unlock();
    1
}

/// `vio_media_status`.
pub fn vio_media_status(sc: &VioCore, imr: &mut Ifmediareq) {
    let ifp = sc.ifp();
    imr.ifm_active = IFM_ETHER | IFM_AUTO;
    imr.ifm_status = IFM_AVALID;

    vio_link_state(sc);
    if link_state_is_up(ifp.if_link_state.get()) && ifp.if_flags.get() & IFF_UP != 0 {
        imr.ifm_status |= IFM_ACTIVE | IFM_FDX;
    }
}

/// `vio_set_offloads`: the guest offloads the device may use, as `IFXF_LRO` says.
pub fn vio_set_offloads(sc: &VioCore) {
    let ifp = sc.ifp();
    let f = sc.features();
    let mut features = 0;

    if f.has(VIRTIO_NET_F_CTRL_GUEST_OFFLOADS) {
        if f.has(VIRTIO_NET_F_GUEST_CSUM) {
            features |= VIRTIO_NET_F_GUEST_CSUM;
        }

        if ifp.if_xflags.get() & IFXF_LRO != 0 {
            if f.has(VIRTIO_NET_F_GUEST_TSO4) {
                features |= VIRTIO_NET_F_GUEST_TSO4;
            }
            if f.has(VIRTIO_NET_F_GUEST_TSO6) {
                features |= VIRTIO_NET_F_GUEST_TSO6;
            }
        }

        let _ = vio_ctrl_guest_offloads(sc, features);
    }
}

/// `vio_init`: the device reset, each receive ring filled, the filters and offloads set.
pub fn vio_init(sc: &VioCore) -> Result<(), Errno> {
    let ifp = sc.ifp();

    vio_stop(sc, false);
    let f = sc.features();
    for vioq in sc.q.iter() {
        let mut g = vioq.rx.lock();
        let rx = &mut *g;
        if_rxr_init(&mut rx.ring, sc.rxr_lwm, u32::from(rx.vq.num()));
        vio_populate_rx_mbufs(sc, rx, &f);
        if let Some(&ifq) = vioq.ifq.get() {
            ifq_clr_oactive(ifq);
        }
    }
    vio_iff(sc);
    vio_link_state(sc);
    vio_set_offloads(sc);

    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);

    Ok(())
}

/// `vio_stop`: the device reset and its queues reinitialised (fix 1: see the module's
/// deviations); with `disable` the receive buffers freed too.
pub fn vio_stop(sc: &VioCore, disable: bool) {
    let ifp = sc.ifp();
    // What the buffers were filled under (fix 1: the C's reset zeroes it first).
    let f = sc.features();

    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);
    sc.txtick.del();
    sc.rxtick.del();
    // only way to stop I/O and DMA is resetting...
    let mut reset = f;
    virtio_reset(&*sc.t, &mut reset);
    sc.t.intr_barrier();
    for vioq in sc.q.iter() {
        let mut rx = vioq.rx.lock();
        vio_rxeof(sc, vioq, &mut rx, &f);
    }

    if let Some(m) = &sc.ctrl {
        vio_ctrl_wakeup(&mut m.lock(), ctrl_chan(m), VioCtrlState::Reset);
    }
    vio_tx_drain(sc);
    if disable {
        vio_rx_drain(sc);
    }

    // virtio_reinit_start, each queue under its own lock, its interrupt switched with it.
    let nf = virtio_reinit_begin(&*sc.t, sc.driver_features);
    sc.features.store(nf.active, Ordering::Relaxed);
    for vioq in sc.q.iter() {
        {
            let mut rx = vioq.rx.lock();
            rx.vq.reinit(&*sc.t, &nf);
            let _ = rx.vq.start_intr();
        }
        let mut tx = vioq.tx.lock();
        tx.vq.reinit(&*sc.t, &nf);
        tx.vq.stop_intr();
    }
    if let Some(m) = &sc.ctrl {
        let mut c = m.lock();
        c.vq.reinit(&*sc.t, &nf);
        if nf.has(VIRTIO_NET_F_CTRL_VQ) {
            let _ = c.vq.start_intr();
        }
    }
    virtio_reinit_end(&*sc.t);
    if let Some(m) = &sc.ctrl
        && nf.has(VIRTIO_NET_F_CTRL_VQ)
    {
        vio_ctrl_wakeup(&mut m.lock(), ctrl_chan(m), VioCtrlState::Free);
    }
    if nf.has(VIRTIO_NET_F_MQ) && !disable {
        let _ = vio_ctrl_mq(sc);
    }
}

/// `vio_cksum_update`: the payload length added to a 16-bit checksum, folded.
pub fn vio_cksum_update(mut cksum: u32, paylen: u16) -> u16 {
    // Add payload length
    cksum += u32::from(paylen);

    // Fold back to 16 bit
    cksum += cksum >> 16;

    cksum as u16
}

/// `vio_tx_offload`: the header's checksum and TSO requests for `m`, the TSO checksum fold
/// written into the packet.
pub fn vio_tx_offload(hdr: &mut VirtioNetHdr, m: &mut Mbuf) {
    let mut ext = EtherExtracted::new();
    let csum_flags = m.m_pkthdr().csum_flags.get();

    // Checksum Offload

    if csum_flags & M_TCP_CSUM_OUT == 0 && csum_flags & M_UDP_CSUM_OUT == 0 {
        return;
    }

    ether_extract_headers(m, &mut ext);

    // Consistency Checks
    if (ext.ip4.is_none() && ext.ip6.is_none()) || (ext.tcp.is_none() && ext.udp.is_none()) {
        return;
    }

    if (ext.tcp.is_some() && csum_flags & M_TCP_CSUM_OUT == 0)
        || (ext.udp.is_some() && csum_flags & M_UDP_CSUM_OUT == 0)
    {
        return;
    }

    hdr.csum_start = if ext.evh.is_some() {
        size_of::<EtherVlanHeader>() as u16
    } else {
        ETHER_HDR_LEN as u16
    };
    hdr.csum_start += ext.iphlen as u16;

    if ext.tcp.is_some() {
        hdr.csum_offset = TCPHDR_TH_SUM;
    } else if ext.udp.is_some() {
        hdr.csum_offset = UDPHDR_UH_SUM;
    }

    hdr.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;

    // TCP Segmentation Offload

    if csum_flags & M_TCP_TSO == 0 {
        return;
    }

    let mss = m.m_pkthdr().ph_mss.get();
    let Some(tcp) = ext.tcp.filter(|_| mss != 0) else {
        tcpstat_inc(TcpstatCounters::TcpsOutbadtso);
        return;
    };

    hdr.hdr_len = hdr.csum_start + ext.tcphlen as u16;
    hdr.gso_size = mss;

    if ext.ip4.is_some() {
        hdr.gso_type = VIRTIO_NET_HDR_GSO_TCPV4;
    } else if ext.ip6.is_some() {
        hdr.gso_type = VIRTIO_NET_HDR_GSO_TCPV6;
    }

    // VirtIO-Net needs pseudo header cksum with IP-payload length for TSO
    let off = tcp + u32::from(TCPHDR_TH_SUM);
    let paylen = ((ext.iplen - ext.iphlen) as u16).to_be();
    vio_th_sum_fold(m, off as i32, paylen);

    tcpstat_add(
        TcpstatCounters::TcpsOutpkttso,
        u64::from(ext.paylen.div_ceil(u32::from(mss))),
    );
}

/// `ext.tcp->th_sum = vio_cksum_update(ext.tcp->th_sum, paylen)` at packet offset `off`: in
/// the buffer that holds it when it can be written, else through `m_copyback`.
fn vio_th_sum_fold(m: &mut Mbuf, off: i32, paylen: u16) {
    let mut sum = [0u8; 2];
    crate::net::mbuf::m_copydata(m, off, &mut sum);
    let new = vio_cksum_update(u32::from(u16::from_ne_bytes(sum)), paylen).to_ne_bytes();
    if let Some((b, at)) = m_getptr_mut(m, off)
        && let Some(d) = b.data_mut()
        && let Some(w) = d.get_mut(at as usize..at as usize + 2)
    {
        w.copy_from_slice(&new);
        return;
    }
    let _ = m_copyback(m, off, &new, M_DONTWAIT);
}

/// `vio_start`: transmit what queue `vioq`'s send queue holds.
fn vio_start(sc: &VioCore, vioq: &VioQueue) {
    let Some(&ifq) = vioq.ifq.get() else {
        return;
    };
    let ifp = sc.ifp();
    let f = sc.features();
    let hdr_size = sc.hdr_size;
    let mut queued = 0;

    let mut g = vioq.tx.lock();
    let tx = &mut *g;
    if vio_tx_dequeue(sc, tx) != 0 && ifq_is_oactive(ifq) {
        ifq_clr_oactive(ifq);
    }

    loop {
        // again:
        let free_slots = tx.free_slots;
        kassert!(free_slots >= 0);
        let mut used_slots = 0;
        loop {
            if free_slots - used_slots < sc.tx_slots_per_req {
                ifq_set_oactive(ifq);
                break;
            }

            let Some(mut m) = ifq_dequeue(ifq) else {
                break;
            };

            let Ok(slot) = tx.vq.enqueue_prep() else {
                printf(format_args!("vio_start: virtio_enqueue_prep failed?\n"));
                drop(m);
                ifq_inc_errors(ifq);
                break;
            };
            let s = usize::from(slot);

            let mut hdr = VirtioNetHdr::default();
            vio_tx_offload(&mut hdr, &mut m);

            if let Err(m) = vio_encap(tx, s, m) {
                tx.vq.enqueue_abort(slot);
                drop(m);
                ifq_inc_errors(ifq);
                continue;
            }
            let nsegs = tx.maps[s].segs().len();
            if tx.vq.enqueue_reserve(slot, nsegs + 1).is_err() {
                printf(format_args!("vio_start: virtio_enqueue_reserve failed?\n"));
                drop(tx.maps[s].unload());
                ifq_inc_errors(ifq);
                break;
            }
            if sc.tx_slots_per_req == 1 {
                used_slots += 1;
            } else {
                used_slots += nsegs as i32 + 1;
            }

            tx.maps[s].sync(DmaSync::PREWRITE);
            let off = s * size_of::<VirtioNetHdr>();
            tx.hdrs.copy_in(off, &hdr.to_bytes()[..hdr_size]);
            vio_dmamem_enqueue(&mut tx.vq, &tx.hdrs, slot, off, hdr_size, true);
            tx.vq.enqueue(slot, tx.maps[s].segs(), true);
            tx.vq.enqueue_commit(&*sc.t, Some(slot), false);
            queued += 1;
            if let Some(m) = tx.maps[s].lent() {
                bpf_mtap(&ifp.if_bpf, m, BPF_DIRECTION_OUT);
            }
        }
        if used_slots > 0 {
            if used_slots > tx.free_slots {
                printf(format_args!(
                    "vio_start: used_slots {used_slots} viq_txfree_slots {} free_slots {free_slots}\n",
                    tx.free_slots
                ));
            }
            tx.free_slots -= used_slots;
            kassert!(tx.free_slots >= 0);
        }
        if ifq_is_oactive(ifq) && ifp.if_flags.get() & IFF_RUNNING != 0 {
            let r = if f.has(VIRTIO_F_RING_EVENT_IDX) {
                tx.vq.postpone_intr_smart()
            } else {
                tx.vq.start_intr()
            };
            if r {
                if vio_tx_dequeue(sc, tx) != 0 {
                    ifq_clr_oactive(ifq);
                }
                continue;
            }
        }
        break;
    }

    if queued > 0 {
        tx.vq.notify(&*sc.t);
        sc.txtick.as_pin().add_sec(1);
    }
}

/// `vio_dump` (`VIRTIO_DEBUG`): the driver's state.
fn vio_dump(sc: &VioCore) {
    printf(format_args!("{} status dump:\n", sc.xname()));
    printf(format_args!(
        "tx tick active: {}\n",
        i32::from(!sc.txtick.triggered())
    ));
    printf(format_args!(
        "max tx slots per req {}\n",
        sc.tx_slots_per_req
    ));
    printf(format_args!(
        "rx tick active: {}\n",
        i32::from(!sc.rxtick.triggered())
    ));
    for (i, vioq) in sc.q.iter().enumerate() {
        let tx = vioq.tx.lock();
        printf(format_args!("{i}: TX virtqueue:\n"));
        printf(format_args!("  tx free slots {}\n", tx.free_slots));
        vio_vq_dump(&tx.vq);
        drop(tx);
        printf(format_args!("{i}: RX virtqueue:\n"));
        vio_vq_dump(&vioq.rx.lock().vq);
    }
    if let Some(m) = &sc.ctrl {
        let c = m.lock();
        printf(format_args!("CTL virtqueue:\n"));
        vio_vq_dump(&c.vq);
        printf(format_args!("ctrl_inuse: {}\n", c.state as i32));
    }
}

/// What `vio_dump` prints of a queue (the module's deviations).
fn vio_vq_dump(vq: &Virtqueue) {
    printf(format_args!(
        "  index {} num {} free {}\n",
        vq.index(),
        vq.num(),
        vq.nfree()
    ));
}

/// The ring name `snprintf(.., "%u", i)` makes.
fn vio_ring_name(i: usize) -> [u8; 16] {
    let mut name = [0u8; 16];
    let mut digits = [0u8; 20];
    let (mut n, mut k) = (i, 0);
    loop {
        digits[k] = b'0' + (n % 10) as u8;
        k += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for (d, s) in name.iter_mut().take(15).zip(digits[..k].iter().rev()) {
        *d = *s;
    }
    name
}

/// `vio_rxr_info`: `SIOCGIFRXR`, one ring per queue.
fn vio_rxr_info(sc: &VioCore, ifri: usize) -> Result<(), Errno> {
    let n = sc.q.len();
    let ifrs = MArray::new(M_TEMP, M_WAITOK | hal::mem::malloc::M_CANFAIL, n, |i| {
        IfRxringInfo {
            ifr_name: vio_ring_name(i),
            ifr_size: sc.rx_mbuf_size as u32,
            ifr_info: sc.q[i].rx.lock().ring,
        }
    })
    .ok_or(Errno::ENOMEM)?;

    if_rxr_info_ioctl(ifri, n as u32, &ifrs)
}

/// `vio_ioctl`: the interface's requests.
fn vio_ioctl(sc: &VioCore, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    let mut r = Ok(());

    match cmd {
        SIOCSIFADDR => {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            if ifp.if_flags.get() & IFF_RUNNING == 0 {
                let _ = vio_init(sc);
            }
        }
        SIOCSIFFLAGS => {
            if ifp.if_flags.get() & IFF_UP != 0 {
                if VIRTIO_DEBUG > 0 && ifp.if_flags.get() & IFF_DEBUG != 0 {
                    vio_dump(sc);
                }
                if ifp.if_flags.get() & IFF_RUNNING != 0 {
                    r = Err(Errno::ENETRESET);
                } else {
                    let _ = vio_init(sc);
                }
            } else if ifp.if_flags.get() & IFF_RUNNING != 0 {
                vio_stop(sc, true);
            }
        }
        SIOCSIFXFLAGS => {
            let ifr = hal::mem::pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
            let flags = i32::from(ifr.ifr_flags());
            if flags & IFXF_LRO != ifp.if_xflags.get() & IFXF_LRO {
                if flags & IFXF_LRO != 0 {
                    ifp.if_xflags.set(ifp.if_xflags.get() | IFXF_LRO);
                } else {
                    ifp.if_xflags.set(ifp.if_xflags.get() & !IFXF_LRO);
                }

                vio_set_offloads(sc);
            }
        }
        SIOCGIFMEDIA | SIOCSIFMEDIA => {
            r = ifmedia_ioctl(ifp, data, &sc.media, cmd);
        }
        SIOCGIFRXR => {
            let ifr = hal::mem::pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
            r = vio_rxr_info(sc, ifr.ifr_data() as usize);
        }
        _ => {
            r = ether_ioctl(ifp, sc.ac, cmd, data);
        }
    }

    if r == Err(Errno::ENETRESET) {
        if ifp.if_flags.get() & IFF_RUNNING != 0 {
            vio_iff(sc);
        }
        r = Ok(());
    }
    r
}

// Receive implementation

/// `vio_add_rx_mbuf`: allocate and initialize a mbuf for receive, loaded in map `i`.
fn vio_add_rx_mbuf(sc: &VioCore, rx: &mut VioRx, i: usize) -> Result<(), Errno> {
    let m = m_clget_hdr(M_DONTWAIT, sc.rx_mbuf_size as u32).ok_or(Errno::ENOBUFS)?;
    let size = m.ext().map_or(0, crate::net::mbuf::Ext::ext_size);
    m.m_len().set(size);
    m.m_pkthdr().len.set(size as i32);
    m_adj(&m, sc.rx_mbuf_offset as i32);
    rx.maps[i].load(m, Dir::FromDevice, true).map_err(|(m, e)| {
        drop(m);
        e
    })
}

/// `vio_populate_rx_mbufs`: add mbufs for all the empty receive slots.
fn vio_populate_rx_mbufs(sc: &VioCore, rx: &mut VioRx, f: &Features) {
    let mut done = false;
    let no_split =
        f.has(VIRTIO_NET_F_MRG_RXBUF) || f.has(VIRTIO_F_VERSION_1) || f.has(VIRTIO_F_ANY_LAYOUT);
    let hdr_size = sc.hdr_size;

    let mut slots = if_rxr_get(&mut rx.ring, u32::from(rx.vq.num()));
    while slots > 0 {
        let Ok(slot) = rx.vq.enqueue_prep() else {
            break;
        };
        let s = usize::from(slot);
        if !rx.maps[s].is_loaded() && vio_add_rx_mbuf(sc, rx, s).is_err() {
            rx.vq.enqueue_abort(slot);
            break;
        }
        let nsegs = rx.maps[s].segs().len();
        if rx
            .vq
            .enqueue_reserve(slot, nsegs + usize::from(!no_split))
            .is_err()
        {
            drop(rx.maps[s].unload());
            break;
        }
        rx.maps[s].sync(DmaSync::PREREAD);
        if no_split {
            rx.vq.enqueue(slot, rx.maps[s].segs(), false);
        } else {
            // Legacy devices without VIRTIO_F_ANY_LAYOUT want a buffer of exactly the size of
            // the header in this case, so we have to split in two.
            let seg = rx.maps[s].segs()[0];
            rx.vq.enqueue_p(slot, seg, 0, hdr_size as u32, false);
            rx.vq.enqueue_p(
                slot,
                seg,
                hdr_size as u64,
                (sc.rx_mbuf_size - sc.rx_mbuf_offset - hdr_size) as u32,
                false,
            );
        }
        rx.vq.enqueue_commit(&*sc.t, Some(slot), false);
        done = true;
        slots -= 1;
    }
    if_rxr_put(&mut rx.ring, slots);

    if done {
        rx.vq.notify(&*sc.t);
    }
    sc.rxtick.as_pin().add_sec(1);
}

/// `vio_rx_offload`: the device's checksum and LRO answers as the packet's flags.
pub fn vio_rx_offload(m: &Mbuf, hdr: &VirtioNetHdr) {
    let mut ext = EtherExtracted::new();
    let ph = m.m_pkthdr();

    if hdr.flags & VIRTIO_NET_HDR_F_DATA_VALID == 0 && hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0
    {
        return;
    }

    ether_extract_headers(m, &mut ext);

    if ext.tcp.is_some() {
        ph.csum_flags.set(ph.csum_flags.get() | M_TCP_CSUM_IN_OK);
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            ph.csum_flags.set(ph.csum_flags.get() | M_TCP_CSUM_OUT);
        }
    } else if ext.udp.is_some() {
        ph.csum_flags.set(ph.csum_flags.get() | M_UDP_CSUM_IN_OK);
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            ph.csum_flags.set(ph.csum_flags.get() | M_UDP_CSUM_OUT);
        }
    }

    if hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV4 || hdr.gso_type == VIRTIO_NET_HDR_GSO_TCPV6 {
        let mss = u32::from(hdr.gso_size);

        if ext.tcp.is_none() || mss == 0 {
            tcpstat_inc(TcpstatCounters::TcpsInbadlro);
            return;
        }

        if ext.paylen.div_ceil(mss) <= 1 {
            return;
        }

        tcpstat_inc(TcpstatCounters::TcpsInhwlro);
        tcpstat_add(
            TcpstatCounters::TcpsInpktlro,
            u64::from(ext.paylen.div_ceil(mss)),
        );
        ph.csum_flags.set(ph.csum_flags.get() | M_TCP_TSO);
        ph.ph_mss.set(hdr.gso_size);
    }
}

/// The packet `vio_rxeof` is building (`m0`, `mlast`, `bufs_left`).
struct RxPkt {
    /// The chain, built at its tail.
    chain: MChainBuilder,
    /// The first buffer's header (the C's `hdr`, a pointer into it).
    hdr: VirtioNetHdr,
    /// `bufs_left`.
    bufs_left: u16,
    /// `m0->m_pkthdr.len`.
    len: u32,
}

/// One buffer of `vio_rxeof`, unloaded from a map of `mapsize` bytes, the device's `len`
/// written: the packet it completes, if any. Fix 4's checks drop the buffer and the packet in
/// progress and count an input error.
fn vio_rx_buf(
    sc: &VioCore,
    f: &Features,
    flowid: u16,
    pkt: &mut Option<RxPkt>,
    mut m: MbufBox,
    len: u32,
    mapsize: usize,
) -> Option<MbufBox> {
    let ifp = sc.ifp();
    let drop_all = |pkt: &mut Option<RxPkt>| {
        *pkt = None;
        ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
        None
    };
    if len as usize > mapsize || (pkt.is_none() && (len as usize) < sc.hdr_size) {
        return drop_all(pkt);
    }
    m.m_len().set(len);
    let ph = m.m_pkthdr();
    ph.len.set(len as i32);
    ph.csum_flags.set(0);
    match pkt {
        None => {
            let hdr = VirtioNetHdr::from_bytes(&m.data()[..sc.hdr_size]);
            m_adj(&m, sc.hdr_size as i32);
            if f.has(VIRTIO_NET_F_MQ) {
                ph.ph_flowid.set(flowid);
                ph.csum_flags.set(ph.csum_flags.get() | M_FLOWID);
            }
            let bufs_left = if f.has(VIRTIO_NET_F_MRG_RXBUF) {
                match hdr.num_buffers.checked_sub(1) {
                    Some(n) => n,
                    None => return drop_all(pkt),
                }
            } else {
                0
            };
            let len = m.m_len().get();
            let mut chain = MChainBuilder::new();
            chain.push(m);
            *pkt = Some(RxPkt {
                chain,
                hdr,
                bufs_left,
                len,
            });
        }
        Some(p) => {
            m_removehdr(&mut m);
            p.len += m.m_len().get();
            p.chain.push(m);
            p.bufs_left -= 1;
        }
    }

    let p = pkt.as_ref()?;
    if p.bufs_left != 0 {
        return None;
    }
    let p = pkt.take()?;
    let m0 = p.chain.into_head()?;
    m0.m_pkthdr().len.set(p.len as i32);
    if f.has(VIRTIO_NET_F_GUEST_CSUM) {
        vio_rx_offload(&m0, &p.hdr);
    }
    Some(m0)
}

/// `vio_rxeof`: dequeue received packets.
fn vio_rxeof(sc: &VioCore, vioq: &VioQueue, rx: &mut VioRx, f: &Features) -> i32 {
    let mut ml = MbufList::new();
    let mut pkt = None;
    let mut r = 0;
    let Some(&ifiq) = vioq.ifiq.get() else {
        kpanic(format_args!("{}: vio_rxeof before the attach", sc.xname()));
    };
    let flowid = ifiq.idx() as u16;

    while let Ok((slot, len)) = rx.vq.dequeue() {
        r = 1;
        let s = usize::from(slot);
        rx.maps[s].sync(DmaSync::POSTREAD);
        let mapsize = rx.maps[s].mapsize();
        let m = rx.maps[s].unload();
        rx.vq.dequeue_commit(slot);
        if_rxr_put(&mut rx.ring, 1);
        let Some(m) = m else {
            kpanic(format_args!("{}: vio_rxeof: slot {slot} empty", sc.xname()));
        };
        if let Some(m0) = vio_rx_buf(sc, f, flowid, &mut pkt, m, len, mapsize) {
            ml_enqueue(&mut ml, m0);
        }
    }
    if let Some(p) = pkt {
        if VIRTIO_DEBUG > 0 {
            printf(format_args!(
                "vio_rxeof: expected {} buffers, got {}\n",
                p.hdr.num_buffers,
                p.hdr.num_buffers - p.bufs_left
            ));
        }
        let ifp = sc.ifp();
        ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
        drop(p);
    }

    if ifiq_input(ifiq, &mut ml) {
        if_rxr_livelocked(&mut rx.ring);
    }

    r
}

/// `virtio_check_vq` of queue pair `i`'s receive queue with `vio_rx_intr`, its `vq_done`.
fn vio_rx_intr(sc: &VioCore, i: usize) -> i32 {
    let Some(vioq) = sc.q.get(i) else {
        return 0;
    };
    let mut g = vioq.rx.lock();
    if !g.vq.check() {
        return 0;
    }
    let f = sc.features();
    let mut sum = 0;
    loop {
        // again:
        let r = vio_rxeof(sc, vioq, &mut g, &f);
        sum += r;
        if r != 0 {
            vio_populate_rx_mbufs(sc, &mut g, &f);
            // set used event index to the next slot
            if f.has(VIRTIO_F_RING_EVENT_IDX) && g.vq.start_intr() {
                continue;
            }
        }
        break;
    }
    sum
}

/// `vio_rxtick`: each receive queue checked, then filled.
fn vio_rxtick(sc: &VioCore) {
    let f = sc.features();
    for (i, vioq) in sc.q.iter().enumerate() {
        let _ = vio_rx_intr(sc, i);
        vio_populate_rx_mbufs(sc, &mut vioq.rx.lock(), &f);
    }
}

/// The receive tick's shared function.
fn vio_rxtick_fn(arg: &AnyArc) {
    if let Some(sc) = arg.downcast_ref::<&'static VioCore>() {
        vio_rxtick(sc);
    }
}

/// `vio_rx_drain`: free all the mbufs; called from if_stop(disable).
fn vio_rx_drain(sc: &VioCore) {
    for vioq in sc.q.iter() {
        let mut rx = vioq.rx.lock();
        for map in rx.maps.iter_mut() {
            drop(map.unload());
        }
    }
}

// Transmission implementation

/// `virtio_check_vq` of queue pair `i`'s transmit queue with `vio_tx_intr`, its `vq_done`:
/// the used slots freed, then `vio_start`. The transmit interrupt is actually disabled unless
/// the queue is full (`IFF_OACTIVE`); `vio_txtick` frees the mbufs even if no further
/// transfer happens.
fn vio_tx_intr(sc: &VioCore, i: usize) -> i32 {
    let Some(vioq) = sc.q.get(i) else {
        return 0;
    };
    let Some(r) = vio_txeof(sc, vioq) else {
        return 0;
    };
    vio_start(sc, vioq);
    r
}

/// `vio_txtick`: each transmit queue checked.
fn vio_txtick(sc: &VioCore) {
    for i in 0..sc.q.len() {
        let _ = vio_tx_intr(sc, i);
    }
}

/// The transmit tick's shared function.
fn vio_txtick_fn(arg: &AnyArc) {
    if let Some(sc) = arg.downcast_ref::<&'static VioCore>() {
        vio_txtick(sc);
    }
}

/// `vio_tx_dequeue`: the slots the device used, their mbufs freed.
fn vio_tx_dequeue(sc: &VioCore, tx: &mut VioTx) -> i32 {
    let mut r = 0;
    let mut freed = 0;

    while let Ok((slot, _len)) = tx.vq.dequeue() {
        let s = usize::from(slot);
        r += 1;
        let off = s * size_of::<VirtioNetHdr>();
        tx.hdrs.sync(off, sc.hdr_size, DmaSync::POSTWRITE);
        tx.maps[s].sync(DmaSync::POSTWRITE);
        let m = tx.maps[s].unload();
        freed += tx.vq.dequeue_commit(slot);
        drop(m);
    }
    kassert!(tx.free_slots >= 0);
    tx.free_slots += freed as i32;
    r
}

/// `vio_txeof` with `virtio_check_vq`'s test in its first section: `None` when the device used
/// nothing.
fn vio_txeof(sc: &VioCore, vioq: &VioQueue) -> Option<i32> {
    let (r, mut all_used) = {
        let mut tx = vioq.tx.lock();
        if !tx.vq.check() {
            return None;
        }
        let r = vio_tx_dequeue(sc, &mut tx);
        (r, tx.vq.all_used())
    };

    if r != 0
        && let Some(&ifq) = vioq.ifq.get()
        && ifq_is_oactive(ifq)
    {
        {
            let mut tx = vioq.tx.lock();
            tx.vq.stop_intr();
            all_used = tx.vq.all_used();
        }
        ifq_restart(ifq);
    }
    if all_used {
        sc.txtick.del();
    } else if r != 0 {
        sc.txtick.as_pin().add_sec(1);
    }
    Some(r)
}

/// `vio_encap`: `m` loaded in map `slot`, defragmented once when it has too many segments;
/// the mbuf back on failure (the C's `ENOBUFS`).
#[allow(
    clippy::result_large_err,
    reason = "the packet goes back to vio_start, which frees it and counts the error"
)]
fn vio_encap(tx: &mut VioTx, slot: usize, m: MbufBox) -> Result<(), MbufBox> {
    match tx.maps[slot].load(m, Dir::ToDevice, true) {
        Ok(()) => Ok(()),
        Err((mut m, Errno::EFBIG)) => {
            if m_defrag(&mut m, M_DONTWAIT).is_err() {
                return Err(m);
            }
            tx.maps[slot]
                .load(m, Dir::ToDevice, true)
                .map_err(|(m, _)| m)
        }
        Err((m, _)) => Err(m),
    }
}

/// `vio_tx_drain`: free all the mbufs already put on the queues; called from
/// if_stop(disable).
fn vio_tx_drain(sc: &VioCore) {
    for vioq in sc.q.iter() {
        let ifq = vioq.ifq.get().copied();
        if let Some(ifq) = ifq {
            ifq_barrier(ifq);
        }
        let mut tx = vioq.tx.lock();
        for map in tx.maps.iter_mut() {
            drop(map.unload());
        }
        if let Some(ifq) = ifq {
            let _ = ifq_purge(ifq);
            ifq_clr_oactive(ifq);
        }
        tx.free_slots = i32::from(tx.vq.num()) - 1;
    }
}

// Control vq

/// The control state's wait channel (`&sc->sc_ctrl_inuse`).
fn ctrl_chan(m: &Mutexed<Ctrl>) -> *const () {
    core::ptr::from_ref(m).cast()
}

/// `vio_ctrl_start`: the control structures owned (waiting on "viowait" while another request
/// has them), the command written and a request of `nslots` parameters plus the command and
/// the status prepared: the slot and the state's epoch. The caller must then submit (or abort)
/// and finish.
fn vio_ctrl_start(
    sc: &VioCore,
    c: &mut MutexedGuard<'_, Ctrl>,
    chan: *const (),
    class: u8,
    cmd: u8,
    nslots: usize,
) -> Result<(u16, u32), Errno> {
    while c.state != VioCtrlState::Free {
        if c.state == VioCtrlState::Reset || vio_needs_reset(sc, c, chan) {
            return Err(Errno::ENXIO);
        }
        c.sleep_nsec(chan, PRIBIO, "viowait", INFSLP)?;
    }
    c.state = VioCtrlState::Inuse;
    let epoch = c.epoch;

    let Ctrl { vq, area, .. } = &mut **c;
    area.write::<u8>(VIO_CTRL_CMD, class);
    area.write::<u8>(VIO_CTRL_CMD + 1, cmd);

    let Ok(slot) = vq.enqueue_prep() else {
        kpanic(format_args!(
            "{}: vio_ctrl_start virtio_enqueue_prep: control vq busy",
            sc.xname()
        ));
    };
    if vq.enqueue_reserve(slot, nslots + 2).is_err() {
        kpanic(format_args!(
            "{}: vio_ctrl_start virtio_enqueue_reserve: control vq busy",
            sc.xname()
        ));
    }

    vio_dmamem_enqueue(
        vq,
        area,
        slot,
        VIO_CTRL_CMD,
        size_of::<VirtioNetCtrlCmd>(),
        true,
    );

    Ok((slot, epoch))
}

/// `vio_ctrl_submit`: the request at `slot` submitted and its answer waited for ("viodone",
/// `timeout` nanoseconds; `cold`: the queue polled after each turn): `EIO` when the device
/// answered an error, `ENXIO` when the state was reset or the request abandoned (fix 1).
fn vio_ctrl_submit(
    sc: &VioCore,
    c: &mut MutexedGuard<'_, Ctrl>,
    chan: *const (),
    slot: u16,
    epoch: u32,
    timeout: u64,
) -> Result<(), Errno> {
    {
        let Ctrl { vq, area, .. } = &mut **c;
        vio_dmamem_enqueue(
            vq,
            area,
            slot,
            VIO_CTRL_STATUS,
            size_of::<VirtioNetCtrlStatus>(),
            false,
        );
        vq.enqueue_commit(&*sc.t, Some(slot), true);
    }

    loop {
        if c.epoch != epoch {
            return Err(Errno::ENXIO);
        }
        if c.state == VioCtrlState::Done {
            break;
        }
        if c.state == VioCtrlState::Reset || vio_needs_reset(sc, c, chan) {
            return Err(Errno::ENXIO);
        }
        if let Err(e) = c.sleep_nsec(chan, PRIBIO, "viodone", timeout) {
            if e == Errno::EWOULDBLOCK {
                printf(format_args!("{}: ctrl queue timeout\n", sc.xname()));
            }
            vio_ctrl_wakeup(c, chan, VioCtrlState::Reset);
            return Err(Errno::ENXIO);
        }
        if hal::sync::sleep::cold() {
            let _ = vio_ctrleof_locked(c, chan);
        }
    }

    c.area.sync(
        VIO_CTRL_CMD,
        size_of::<VirtioNetCtrlCmd>(),
        DmaSync::POSTWRITE,
    );
    c.area.sync(
        VIO_CTRL_STATUS,
        size_of::<VirtioNetCtrlStatus>(),
        DmaSync::POSTREAD,
    );

    if c.area.read::<u8>(VIO_CTRL_STATUS) != VIRTIO_NET_OK {
        return Err(Errno::EIO);
    }

    Ok(())
}

/// `vio_ctrl_finish`: the control structures given back, unless the queue is marked dead
/// (`Reset`) or the request was abandoned meanwhile (fix 1).
fn vio_ctrl_finish(c: &mut Ctrl, chan: *const (), epoch: u32) {
    if c.state == VioCtrlState::Reset || c.epoch != epoch {
        return;
    }

    vio_ctrl_wakeup(c, chan, VioCtrlState::Free);
}

/// A control request: started, its parameters (`args`, offsets and lengths in the control
/// structures, which `fill` writes) queued, submitted, synced back, finished. The outer error
/// is `vio_ctrl_start`'s (the C returns it without a message), the inner the submit's.
fn vio_ctrl_cmd(
    sc: &VioCore,
    class: u8,
    cmd: u8,
    args: &[(usize, usize)],
    fill: impl FnOnce(&mut DmaBuf),
    timeout: u64,
) -> Result<Result<(), Errno>, Errno> {
    let Some(m) = &sc.ctrl else {
        return Err(Errno::ENXIO);
    };
    let chan = ctrl_chan(m);
    let mut c = m.lock();
    let (slot, epoch) = vio_ctrl_start(sc, &mut c, chan, class, cmd, args.len())?;

    {
        let Ctrl { vq, area, .. } = &mut *c;
        fill(area);
        for &(off, len) in args {
            vio_dmamem_enqueue(vq, area, slot, off, len, true);
        }
    }

    let r = vio_ctrl_submit(sc, &mut c, chan, slot, epoch, timeout);
    if c.epoch == epoch {
        for &(off, len) in args {
            c.area.sync(off, len, DmaSync::POSTWRITE);
        }
    }
    vio_ctrl_finish(&mut c, chan, epoch);
    Ok(r)
}

/// `vio_ctrl_rx`: issue a `VIRTIO_NET_CTRL_RX` class command and wait for completion.
pub fn vio_ctrl_rx(sc: &VioCore, cmd: u8, onoff: bool) -> Result<(), Errno> {
    let r = vio_ctrl_cmd(
        sc,
        VIRTIO_NET_CTRL_RX,
        cmd,
        &[(VIO_CTRL_RX, size_of::<VirtioNetCtrlRx>())],
        |a| a.write::<u8>(VIO_CTRL_RX, u8::from(onoff)),
        VIRTIO_NET_CTRL_TIMEOUT,
    )?;
    if r.is_err() {
        printf(format_args!("{}: ctrl cmd {cmd} failed\n", sc.xname()));
    }
    r
}

/// `vio_ctrl_mq`: issue a `VIRTIO_NET_CTRL_MQ` class command (the pair count) and wait for
/// completion.
pub fn vio_ctrl_mq(sc: &VioCore) -> Result<(), Errno> {
    let pairs = sc.q.len() as u16;
    let r = vio_ctrl_cmd(
        sc,
        VIRTIO_NET_CTRL_MQ,
        VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET,
        &[(VIO_CTRL_MQ, size_of::<VirtioNetCtrlMqPairsSet>())],
        |a| a.write::<u16>(VIO_CTRL_MQ, pairs),
        VIRTIO_NET_CTRL_TIMEOUT,
    )?;
    if r.is_err() {
        printf(format_args!(
            "{}: ctrl cmd {VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET} failed\n",
            sc.xname()
        ));
    }
    r
}

/// `vio_ctrl_guest_offloads`: the offload features the device may use.
pub fn vio_ctrl_guest_offloads(sc: &VioCore, features: u64) -> Result<(), Errno> {
    let r = vio_ctrl_cmd(
        sc,
        VIRTIO_NET_CTRL_GUEST_OFFLOADS,
        VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET,
        &[(VIO_CTRL_OFFLOADS, size_of::<VirtioNetCtrlGuestOffloads>())],
        |a| a.write::<u64>(VIO_CTRL_OFFLOADS, features),
        VIRTIO_NET_CTRL_TIMEOUT,
    )?;
    if r.is_err() && features != 0 {
        printf(format_args!(
            "{}: offload features {features:#x} failed\n",
            sc.xname()
        ));
    }
    r
}

/// `vio_ctrl_wakeup`: the control state set and its sleepers woken (a `Reset` moves the
/// epoch).
fn vio_ctrl_wakeup(c: &mut Ctrl, chan: *const (), new: VioCtrlState) {
    c.state = new;
    if new == VioCtrlState::Reset {
        c.epoch = c.epoch.wrapping_add(1);
    }
    wakeup(chan);
}

/// `virtio_check_vq` of the control queue with `vio_ctrleof`, its `vq_done`: the admission
/// in the queue's own section, then the kernel lock and the state (that order).
fn vio_ctrleof(sc: &VioCore) -> i32 {
    let Some(m) = &sc.ctrl else {
        return 0;
    };
    if !m.lock().vq.check() {
        return 0;
    }
    kernel_lock();
    let r = vio_ctrleof_locked(&mut m.lock(), ctrl_chan(m));
    kernel_unlock();
    r
}

/// `vio_ctrleof`'s loop, the state held: each answer committed, `Done` only for a request in
/// use (fix 3).
fn vio_ctrleof_locked(c: &mut Ctrl, chan: *const ()) -> i32 {
    let mut r = 0;
    // again:
    while let Ok((slot, _)) = c.vq.dequeue() {
        c.vq.dequeue_commit(slot);
        r += 1;
        if c.state == VioCtrlState::Inuse {
            vio_ctrl_wakeup(c, chan, VioCtrlState::Done);
        }
        if !c.vq.start_intr() {
            break;
        }
    }
    r
}

/// `struct virtio_net_ctrl_mac_tbl`'s bytes at `off`: `macs.len()` entries.
fn vio_mac_tbl(a: &mut DmaBuf, off: usize, macs: &[[u8; ETHER_ADDR_LEN]]) {
    a.write::<u32>(off, macs.len() as u32);
    for (i, mac) in macs.iter().enumerate() {
        a.copy_in(
            off + size_of::<VirtioNetCtrlMacTbl>() + i * ETHER_ADDR_LEN,
            mac,
        );
    }
}

/// `vio_set_rx_filter`: issue `VIRTIO_NET_CTRL_MAC_TABLE_SET` with the unicast table `uc` and
/// the multicast table `mc`, written once the request owns the control structures.
fn vio_set_rx_filter(
    sc: &VioCore,
    uc: &[[u8; ETHER_ADDR_LEN]],
    mc: &[[u8; ETHER_ADDR_LEN]],
) -> Result<(), Errno> {
    let len_uc = size_of::<VirtioNetCtrlMacTbl>() + uc.len() * ETHER_ADDR_LEN;
    let len_mc = size_of::<VirtioNetCtrlMacTbl>() + mc.len() * ETHER_ADDR_LEN;
    let r = vio_ctrl_cmd(
        sc,
        VIRTIO_NET_CTRL_MAC,
        VIRTIO_NET_CTRL_MAC_TABLE_SET,
        &[(VIO_CTRL_MAC_UC, len_uc), (VIO_CTRL_MAC_MC, len_mc)],
        |a| {
            vio_mac_tbl(a, VIO_CTRL_MAC_UC, uc);
            vio_mac_tbl(a, VIO_CTRL_MAC_MC, mc);
        },
        VIRTIO_NET_CTRL_TIMEOUT,
    )?;
    if r.is_err() {
        // The host's filter table is not large enough
        printf(format_args!("{}: failed setting rx filter\n", sc.xname()));
    }
    r
}

/// `vio_iff`: the receive filter, the all-multicast and promiscuous switches as the
/// interface's flags and multicast list ask.
fn vio_iff(sc: &VioCore) {
    let ifp = sc.ifp();
    let ac = sc.ac;
    let mut mc = [[0u8; ETHER_ADDR_LEN]; VIRTIO_NET_CTRL_MAC_MC_ENTRIES];
    let mut nentries = 0;
    let (mut promisc, mut allmulti, mut rxfilter) = (false, false, false);

    ifp.if_flags.set(ifp.if_flags.get() & !IFF_ALLMULTI);

    if !sc.features().has(VIRTIO_NET_F_CTRL_RX) {
        // no ctrl vq; always promisc
        ifp.if_flags
            .set(ifp.if_flags.get() | IFF_ALLMULTI | IFF_PROMISC);
        return;
    }

    if sc.dev.row().flags() & CONFFLAG_QEMU_VLAN_BUG != 0 {
        ifp.if_flags.set(ifp.if_flags.get() | IFF_PROMISC);
    }

    if ifp.if_flags.get() & IFF_PROMISC != 0
        || ac.ac_multirangecnt.get() > 0
        || ac.ac_multicnt.get() >= VIRTIO_NET_CTRL_MAC_MC_ENTRIES as i32
    {
        ifp.if_flags.set(ifp.if_flags.get() | IFF_ALLMULTI);
        if ifp.if_flags.get() & IFF_PROMISC != 0 {
            promisc = true;
        } else {
            allmulti = true;
        }
    } else {
        rxfilter = true;

        for (slot, enm) in mc.iter_mut().zip(ac.multiaddrs().iter()) {
            *slot = enm.enm_addrlo;
            nentries += 1;
        }
    }

    // set unicast address, VirtualBox wants that
    let uc = [ac.ac_enaddr.get()];
    let mc = if rxfilter { &mc[..nentries] } else { &[] };

    match vio_set_rx_filter(sc, &uc, mc) {
        Err(Errno::EIO) => allmulti = true, // fallback
        Err(_) => return,
        Ok(()) => {}
    }

    match vio_ctrl_rx(sc, VIRTIO_NET_CTRL_RX_ALLMULTI, allmulti) {
        Err(Errno::EIO) => promisc = true, // fallback
        Err(_) => return,
        Ok(()) => {}
    }

    let _ = vio_ctrl_rx(sc, VIRTIO_NET_CTRL_RX_PROMISC, promisc);
}

/// The queue `index` of the device as `VIO_VQ2Q` names it: the control queue's `vio_ctrleof`,
/// a pair's transmit (odd) or receive (even) handler.
fn vio_vq_intr(sc: &VioCore, index: usize) -> i32 {
    if sc.ctrl.is_some() && index == sc.ctl_index {
        vio_ctrleof(sc)
    } else if !index.is_multiple_of(2) {
        vio_tx_intr(sc, index / 2)
    } else {
        vio_rx_intr(sc, index / 2)
    }
}

impl VirtioChild for &'static VioCore {
    const CONFIG_CHANGE: bool = true;

    fn vq_intr(&self, index: usize) -> i32 {
        vio_vq_intr(self, index)
    }

    fn config_change(&self) -> i32 {
        vio_config_change(self)
    }
}

impl NetDriver for VioCore {
    /// `vio_start(ifq)`: the ring's queue pair.
    fn qstart(&self, ifq: &'static Ifqueue) {
        if let Some(vioq) = self.q.get(ifq.idx() as usize) {
            vio_start(self, vioq);
        }
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        vio_ioctl(self, ifp, cmd, data)
    }
}

impl MediaCallbacks for VioCore {
    /// `vio_media_change`: ignored.
    fn change(&self, _ifp: &'static Ifnet) -> Result<(), Errno> {
        Ok(())
    }

    fn status(&self, _ifp: &'static Ifnet, ifmr: &mut Ifmediareq) {
        vio_media_status(self, ifmr);
    }
}

impl Driver for VioDriver {
    const NAME: &'static [u8] = b"vio";
    const CLASS: Devclass = DV_IFNET;
    const MODE: i32 = CD_COCOVM;
    type Bus = Virtio;
    type Softc = Vio;

    fn units() -> &'static UnitTable {
        &VIO_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Vio {
        Vio {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, va: &VirtioArgs) -> i32 {
        vio_match(va)
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, _sc: &Vio, va: &VirtioArgs) {
        let Some(parent) = parent else {
            kpanic(format_args!("{}: {}", dev.xname(), Virtio::MISS));
        };
        vio_attach(parent, dev, va);
    }
}

/// Host tests and benches: the core the attach built for `dev`.
#[cfg(any(test, feature = "doubles"))]
pub fn vio_of(dev: &DevRef) -> Option<&'static VioCore> {
    dev.softc().downcast_ref::<Vio>()?.core.get().copied()
}

/// Host benches: `vio0` attached by hand under `parent` (row `row`, `nintr` vectors) over
/// this thread's `FakeTransport`, as autoconf would, under the kernel lock; its core.
#[cfg(any(test, feature = "doubles"))]
pub fn vio_test_attach(
    parent: &DevRef,
    row: &'static dyn crate::dev::device::ConfigRow,
    nintr: u32,
) -> Option<&'static VioCore> {
    let xname = *b"vio0\0\0\0\0\0\0\0\0\0\0\0\0";
    let id = Ident {
        class: DV_IFNET,
        unit: 0,
        xname: &xname,
        row,
        parent: Some(parent),
    };
    let dev = crate::dev::device::Device::new(
        &id,
        0,
        crate::dev::device::DriverOps::make_softc(&VIO, &id),
    );
    let va = VirtioArgs {
        devid: PCI_PRODUCT_VIRTIO_NETWORK,
        nintr,
        transport: crate::dev::pv::virtio::fake_transport,
    };
    kernel_lock();
    crate::dev::device::DriverOps::attach(
        &VIO,
        Some(parent),
        &dev,
        &crate::dev::device::Aux::Typed(&va),
    );
    kernel_unlock();
    vio_of(&dev)
}

/// Host tests and benches: the device uses the oldest request of queue `index` it has not
/// used yet (a pair's receive queue `2 * i`, its transmit queue `2 * i + 1`), `len` bytes
/// written; `false` when none is pending.
#[cfg(any(test, feature = "doubles"))]
pub fn vio_device_use(sc: &VioCore, index: usize, len: u32) -> bool {
    fn use_next(vq: &mut Virtqueue, len: u32) -> bool {
        let mask = vq.num() - 1;
        let mut d = vq.device();
        let next = d.used_idx();
        if next == d.avail_idx() {
            return false;
        }
        let slot = d.avail_ring(next & mask);
        d.use_slot(u32::from(slot), len);
        true
    }
    let Some(vioq) = sc.q.get(index / 2) else {
        return false;
    };
    if index.is_multiple_of(2) {
        use_next(&mut vioq.rx.lock().vq, len)
    } else {
        use_next(&mut vioq.tx.lock().vq, len)
    }
}

const _: () = {
    assert!(size_of::<VirtioNetHdr>() == 12);
    assert!(offset_of!(VirtioNetHdr, num_buffers) == 10);
    assert!(size_of::<VirtioNetCtrlGuestOffloads>() == 8);
    assert!(align_of::<VirtioNetCtrlGuestOffloads>() == 1);
    assert!(size_of::<VirtioNetCtrlMacTbl>() == 4);
    assert!(VIO_CTRL_MAC_INFO_SIZE == 398);
    assert!(VIO_CTRL_SIZE == 2 + 1 + 1 + 2 + 8 + VIO_CTRL_MAC_INFO_SIZE);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of vio(4): the device structures' layouts and constants (LZ's six), and the
    // driver over a FakeTransport, a FakeDmaTag and the kernel's network stack: the attach
    // (its line, the negotiation's fallbacks, the multiqueue vectors, each failure), a
    // buffer's step of the receive path (one buffer, a merged packet, the legacy layout, the
    // offload flags, fix 4's three answers), the transmit path (the header and the segments,
    // the checksum and TSO headers, a chain defragmented), the control queue against a device
    // thread (each command's bytes, an error, the timeout and fix 3, fix 1's pair count),
    // the media status and SIOCSIFXFLAGS.

    use core::sync::atomic::AtomicBool;
    use core::sync::atomic::Ordering;
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne};

    use super::*;
    use crate::dev::device::{Aux, ConfigRow, Device, DriverOps};
    use crate::dev::intrmap::testcpus;
    use crate::dev::pv::virtio::{FakeEvent, FakeTransport, fake_transport, test_node};
    use crate::net::mbuf::m_gethdr;
    use sysdefs::net::mbuf::MT_DATA;

    #[test]
    fn the_net_header_round_trips_through_its_bytes() {
        let h = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 54,
            gso_size: 1448,
            csum_start: 34,
            csum_offset: 16,
            num_buffers: 3,
        };
        let b = h.to_bytes();
        assert_eq!(b.len(), 12);
        assert_eq!(VirtioNetHdr::from_bytes(&b), h);
        // The 0.9 header without MRG_RXBUF stops before num_buffers.
        let short = VirtioNetHdr::from_bytes(&b[..offset_of!(VirtioNetHdr, num_buffers)]);
        assert_eq!(short.num_buffers, 0);
        assert_eq!(short.gso_size, 1448);
    }

    #[test]
    fn the_checksum_update_folds_the_carry() {
        assert_eq!(vio_cksum_update(0x1234, 0x0100), 0x1334);
        // 0xffff + 1 = 0x10000, folded: 0x0000 + 0x0001.
        assert_eq!(vio_cksum_update(0xffff, 1), 0x0001);
    }

    #[test]
    fn the_control_area_has_room_for_both_mac_tables() {
        assert_eq!(VIO_CTRL_MAC_INFO_SIZE, 2 * 4 + 65 * 6);
        // The whole control area after the transmit headers (vio_alloc_mem), at the C's
        // offsets.
        assert_eq!(VIO_CTRL_SIZE, 2 + 1 + 1 + 2 + 8 + 398);
        assert_eq!(
            (VIO_CTRL_STATUS, VIO_CTRL_RX, VIO_CTRL_MQ, VIO_CTRL_OFFLOADS),
            (2, 3, 4, 6)
        );
        assert_eq!((VIO_CTRL_MAC_UC, VIO_CTRL_MAC_MC), (14, 24));
    }

    #[test]
    fn the_rx_buffer_offset_aligns_the_ip_header() {
        // vio_attach: (ETHER_ALIGN + 4 - hdr_size % 4) % 4, so that the IP header after the
        // virtio and Ethernet headers is 4-byte aligned.
        for hdr in [10usize, 12] {
            let off = (ETHER_ALIGN + 4 - hdr % 4) % 4;
            assert_eq!((off + hdr + ETHER_HDR_LEN) % 4, 0, "hdr {hdr}");
        }
    }

    #[test]
    fn feature_bits_are_the_spec_bit_numbers() {
        assert_eq!(VIRTIO_NET_F_MAC.trailing_zeros(), 5);
        assert_eq!(VIRTIO_NET_F_MRG_RXBUF.trailing_zeros(), 15);
        assert_eq!(VIRTIO_NET_F_CTRL_VQ.trailing_zeros(), 17);
        assert_eq!(VIRTIO_NET_F_MQ.trailing_zeros(), 22);
        assert_eq!(VIRTIO_NET_F_SPEED_DUPLEX.trailing_zeros(), 63);
        assert_eq!(VIRTIO_NET_FEATURE_NAMES_DEBUG.len(), 35);
        assert!(virtio_net_feature_names().is_empty());
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_file() {
        let defs = crate::reftest::defines("sys/dev/pv/if_vio.c");
        crate::reftest::assert_defines!(defs;
            VIRTIO_NET_CONFIG_MAC, VIRTIO_NET_CONFIG_STATUS, VIRTIO_NET_CONFIG_MAX_QUEUES,
            VIRTIO_NET_CONFIG_MTU, VIRTIO_NET_CONFIG_SPEED, VIRTIO_NET_CONFIG_DUPLEX,
            VIRTIO_NET_CONFIG_RSS_SIZE, VIRTIO_NET_CONFIG_RSS_LEN, VIRTIO_NET_CONFIG_HASH_TYPES,
            VIRTIO_NET_CONFIG_TUNNEL_TYPES,
            VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_CTRL_GUEST_OFFLOADS,
            VIRTIO_NET_F_MTU, VIRTIO_NET_F_MAC, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6,
            VIRTIO_NET_F_GUEST_ECN, VIRTIO_NET_F_GUEST_UFO, VIRTIO_NET_F_HOST_TSO4,
            VIRTIO_NET_F_HOST_TSO6, VIRTIO_NET_F_HOST_ECN, VIRTIO_NET_F_HOST_UFO,
            VIRTIO_NET_F_MRG_RXBUF, VIRTIO_NET_F_STATUS, VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_CTRL_RX,
            VIRTIO_NET_F_CTRL_VLAN, VIRTIO_NET_F_CTRL_RX_EXTRA, VIRTIO_NET_F_GUEST_ANNOUNCE,
            VIRTIO_NET_F_MQ, VIRTIO_NET_F_CTRL_MAC_ADDR, VIRTIO_NET_F_DEVICE_STATS,
            VIRTIO_NET_F_HASH_TUNNEL, VIRTIO_NET_F_VQ_NOTF_COAL, VIRTIO_NET_F_NOTF_COAL,
            VIRTIO_NET_F_GUEST_USO4, VIRTIO_NET_F_GUEST_USO6, VIRTIO_NET_F_HOST_USO,
            VIRTIO_NET_F_HASH_REPORT, VIRTIO_NET_F_GUEST_HDRLEN, VIRTIO_NET_F_RSS,
            VIRTIO_NET_F_RSC_EXT, VIRTIO_NET_F_STANDBY,
            CONFFLAG_QEMU_VLAN_BUG, VIRTIO_NET_S_LINK_UP,
            VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_F_DATA_VALID, VIRTIO_NET_HDR_GSO_NONE,
            VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_HDR_GSO_TCPV6,
            VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_CTRL_RX, VIRTIO_NET_CTRL_RX_PROMISC,
            VIRTIO_NET_CTRL_RX_ALLMULTI, VIRTIO_NET_CTRL_MAC, VIRTIO_NET_CTRL_MAC_TABLE_SET,
            VIRTIO_NET_CTRL_VLAN, VIRTIO_NET_CTRL_VLAN_ADD, VIRTIO_NET_CTRL_VLAN_DEL,
            VIRTIO_NET_CTRL_MQ, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, VIRTIO_NET_CTRL_MQ_RSS_CONFIG,
            VIRTIO_NET_CTRL_MQ_HASH_CONFIG, VIRTIO_NET_CTRL_GUEST_OFFLOADS,
            VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET, VIRTIO_NET_OK, VIRTIO_NET_ERR,
            VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX,
            VIRTIO_NET_CTRL_MAC_MC_ENTRIES, VIRTIO_NET_CTRL_MAC_UC_ENTRIES,
        );
        // (1ULL<<63) does not fit an i64 as the parser reads it.
        assert_eq!(VIRTIO_NET_F_SPEED_DUPLEX, 1u64 << 63);
    }

    /// A `vio* at virtio?` row; `flags` its `cf_flags`.
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &VIO
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// What QEMU's virtio-net offers (the tests' usual device): the address, the status,
    /// the control queue with the receive filter, merged buffers, the checksums, version 1.
    const QEMU: u64 = VIRTIO_NET_F_MAC
        | VIRTIO_NET_F_STATUS
        | VIRTIO_NET_F_CTRL_VQ
        | VIRTIO_NET_F_CTRL_RX
        | VIRTIO_NET_F_MRG_RXBUF
        | VIRTIO_NET_F_CSUM
        | VIRTIO_NET_F_GUEST_CSUM
        | VIRTIO_F_RING_EVENT_IDX
        | VIRTIO_F_RING_INDIRECT_DESC
        | VIRTIO_F_VERSION_1;

    /// The address the fake device holds.
    const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    /// A transport whose first `nvqs` queues have `qsize` slots, offering `host`, with the
    /// address and the link up in its configuration, and an unattached vio node.
    fn prepare(
        qsize: u16,
        nvqs: usize,
        host: u64,
        nintr: u32,
    ) -> (&'static FakeTransport, DevRef, DevRef, VirtioArgs) {
        let t = FakeTransport::make(qsize, host);
        for q in t.qsize.iter().take(nvqs) {
            q.store(qsize, Ordering::Relaxed);
        }
        {
            let mut c = t.config.lock().unwrap();
            c[..6].copy_from_slice(&MAC);
            c[VIRTIO_NET_CONFIG_STATUS..VIRTIO_NET_CONFIG_STATUS + 2]
                .copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
        }
        let parent = test_node(&ROW, "virtio30");
        let xname = *b"vio0\0\0\0\0\0\0\0\0\0\0\0\0";
        let id = Ident {
            class: DV_IFNET,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: Some(&parent),
        };
        let dev = Device::new(&id, 0, VIO.make_softc(&id));
        let va = VirtioArgs {
            devid: PCI_PRODUCT_VIRTIO_NETWORK,
            nintr,
            transport: fake_transport,
        };
        (t, parent, dev, va)
    }

    /// The core an attach built.
    fn core_of(dev: &DevRef) -> Option<&'static VioCore> {
        vio_of(dev)
    }

    /// What a test that brought the interface up loaded, given back before its memory lock is
    /// released (testing.md: the mbuf pools' counts outlive every test, and `net::mbuf`'s
    /// tests require them at 0): `vio_stop(sc, 1)` unloads and frees every receive and
    /// transmit buffer; the leaked core holds none afterwards.
    fn drain(sc: &VioCore) {
        vio_stop(sc, true);
        for vioq in sc.q.iter() {
            assert!(!vioq.rx.lock().maps.iter().any(MbufMap::is_loaded));
            assert!(!vioq.tx.lock().maps.iter().any(MbufMap::is_loaded));
        }
    }

    /// `config_attach`'s call of the driver, under the kernel lock as autoconf holds it.
    fn attach_node(parent: &DevRef, dev: &DevRef, va: &VirtioArgs) {
        hal::sync::klock::kernel_lock();
        VIO.attach(Some(parent), dev, &Aux::Typed(va));
        hal::sync::klock::kernel_unlock();
    }

    /// A vio attached over a transport of `qsize`-slot queues offering `host`, one
    /// interrupt (virtio_mmio's).
    fn attach(qsize: u16, host: u64) -> (&'static FakeTransport, &'static VioCore) {
        let (t, parent, dev, va) = prepare(qsize, 3, host, 1);
        attach_node(&parent, &dev, &va);
        (t, core_of(&dev).expect("attached"))
    }

    #[test]
    fn the_attach_claims_negotiates_and_hands_its_queues_over() {
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let (_, ipl) = t.claimed.lock().unwrap().clone().expect("claimed");
        assert_eq!(ipl, IPL_NET | IPL_MPSAFE);
        let ev = t.events();
        let driver = match ev.first() {
            Some(FakeEvent::Negotiate(d)) => *d,
            e => panic!("first event {e:?}"),
        };
        // Without MQ (one interrupt), with TSO and the MTU asked for.
        assert_eq!(driver & VIRTIO_NET_F_MQ, 0);
        assert_ne!(driver & VIRTIO_NET_F_HOST_TSO4, 0);
        assert_ne!(driver & VIRTIO_NET_F_MTU, 0);
        assert!(ev.contains(&FakeEvent::AttachFinish(3)));
        let setups: Vec<u16> = ev
            .iter()
            .filter_map(|e| match e {
                FakeEvent::SetupQueue(q) if q.addr != 0 => Some(q.index),
                _ => None,
            })
            .collect();
        assert_eq!(setups, [0, 1, 2]);
        let ifp = sc.ifp();
        assert_eq!(sc.enaddr(), MAC);
        assert_eq!(sc.q.len(), 1);
        assert_eq!(ifp.if_snd_maxlen.get(), 63);
        assert_eq!(sc.hdr_size, 12);
        assert_eq!(sc.rx_mbuf_offset, 2);
        assert_eq!(sc.rx_mbuf_size, MCLBYTES);
        // csum but no TSO from this device; LRO needs the guest offloads.
        assert_eq!(
            ifp.if_capabilities.get(),
            IFCAP_VLAN_MTU
                | IFCAP_VLAN_HWOFFLOAD
                | IFCAP_CSUM_TCPv4
                | IFCAP_CSUM_UDPv4
                | IFCAP_CSUM_TCPv6
                | IFCAP_CSUM_UDPv6
        );
        assert_eq!(ifp.if_hardmtu.get(), ETHER_MAX_HARDMTU_LEN as u32);
        assert!(link_state_is_up(ifp.if_link_state.get()));
        assert_eq!(sc.ctrl_state(), VioCtrlState::Free);
        assert!(sc.intrmap.is_none());
    }

    #[test]
    fn guest_tso_without_merged_buffers_negotiates_again_without_tso() {
        let _g = crate::net::if_::tests::setup();
        let host = (QEMU & !VIRTIO_NET_F_MRG_RXBUF)
            | VIRTIO_NET_F_GUEST_TSO4
            | VIRTIO_NET_F_HOST_TSO4
            | VIRTIO_NET_F_CTRL_GUEST_OFFLOADS;
        let (t, sc) = attach(64, host);
        let negs: Vec<u64> = t
            .events()
            .iter()
            .filter_map(|e| match e {
                FakeEvent::Negotiate(d) => Some(*d),
                _ => None,
            })
            .collect();
        assert_eq!(negs.len(), 2);
        assert_ne!(negs[0] & VIRTIO_NET_F_HOST_TSO4, 0);
        assert_eq!(negs[1] & VIRTIO_NET_F_HOST_TSO4, 0);
        assert_eq!(sc.ifp().if_capabilities.get() & IFCAP_TSOv4, 0);
        // Neither merged buffers nor version 1 (the fake transport, as virtio_mmio's 0.9
        // devices, does not add it): the header without num_buffers.
        assert_eq!(sc.hdr_size, 10);
    }

    #[test]
    fn an_mtu_past_the_hard_limit_negotiates_again_without_it() {
        let _g = crate::net::if_::tests::setup();
        let (t, parent, dev, va) = prepare(64, 3, QEMU | VIRTIO_NET_F_MTU, 1);
        t.config.lock().unwrap()[VIRTIO_NET_CONFIG_MTU..VIRTIO_NET_CONFIG_MTU + 2]
            .copy_from_slice(&65500u16.to_le_bytes());
        attach_node(&parent, &dev, &va);
        let sc = core_of(&dev).expect("attached");
        let negs = t
            .events()
            .iter()
            .filter(|e| matches!(e, FakeEvent::Negotiate(_)))
            .count();
        assert_eq!(negs, 2);
        assert!(!sc.features().has(VIRTIO_NET_F_MTU));
        assert_eq!(sc.ifp().if_hardmtu.get(), ETHER_MAX_HARDMTU_LEN as u32);
    }

    #[test]
    fn a_device_mtu_sizes_the_buffers_without_merged_buffers() {
        let _g = crate::net::if_::tests::setup();
        let host = (QEMU & !VIRTIO_NET_F_MRG_RXBUF & !VIRTIO_F_VERSION_1) | VIRTIO_NET_F_MTU;
        let (t, parent, dev, va) = prepare(64, 3, host, 1);
        t.config.lock().unwrap()[VIRTIO_NET_CONFIG_MTU..VIRTIO_NET_CONFIG_MTU + 2]
            .copy_from_slice(&1500u16.to_le_bytes());
        attach_node(&parent, &dev, &va);
        let sc = core_of(&dev).expect("attached");
        // The 0.9 header without num_buffers, and the IP header aligned after it.
        assert_eq!(sc.hdr_size, 10);
        assert_eq!(sc.rx_mbuf_offset, 0);
        assert_eq!(sc.ifp().if_mtu.get(), 1500);
        // MCLBYTES holds 1500 + 10 + 14: the buffers stay clusters, the hard MTU the
        // device's (the smaller of it and what a cluster leaves).
        assert_eq!(sc.rx_mbuf_size, MCLBYTES);
        assert_eq!(sc.ifp().if_hardmtu.get(), 1500);
    }

    #[test]
    fn multiqueue_without_the_control_queue_attaches_one_queue() {
        // Fix 5.
        let _g = crate::net::if_::tests::setup();
        let held = testcpus::lock();
        testcpus::set(&held, &[(0, 0), (1, 0), (2, 0), (3, 0)]);
        let host = (QEMU & !VIRTIO_NET_F_CTRL_VQ & !VIRTIO_NET_F_CTRL_RX) | VIRTIO_NET_F_MQ;
        let (t, parent, dev, va) = prepare(64, 9, host, 10);
        t.msix.store(true, Ordering::Relaxed);
        t.config.lock().unwrap()[VIRTIO_NET_CONFIG_MAX_QUEUES..VIRTIO_NET_CONFIG_MAX_QUEUES + 2]
            .copy_from_slice(&4u16.to_le_bytes());
        attach_node(&parent, &dev, &va);
        let sc = core_of(&dev).expect("attached");
        let negs: Vec<u64> = t
            .events()
            .iter()
            .filter_map(|e| match e {
                FakeEvent::Negotiate(d) => Some(*d),
                _ => None,
            })
            .collect();
        assert_eq!(negs.len(), 2);
        assert_ne!(negs[0] & VIRTIO_NET_F_MQ, 0);
        assert_eq!(negs[1] & VIRTIO_NET_F_MQ, 0);
        assert_eq!(sc.q.len(), 1);
        assert!(sc.intrmap.is_none() && sc.ctrl.is_none());
        assert_eq!(t.vectors(), []);
        testcpus::set(&held, &[]);
    }

    /// A device answering the control queue from a thread of its own: every request is read
    /// (class, command, parameter bytes), answered with `ack`, and the queue's interrupt run;
    /// `stop` ends it.
    struct Device0 {
        stop: &'static AtomicBool,
        seen: &'static std::sync::Mutex<Vec<(u8, u8, Vec<u8>)>>,
        th: std::thread::JoinHandle<()>,
    }

    impl Device0 {
        fn start(t: &'static FakeTransport, sc: &'static VioCore, ack: u8) -> Device0 {
            let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
            let seen: &'static std::sync::Mutex<Vec<(u8, u8, Vec<u8>)>> =
                Box::leak(Box::new(std::sync::Mutex::new(Vec::new())));
            let th = std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let answered = {
                        let Some(m) = &sc.ctrl else { return };
                        let mut c = m.lock();
                        let Ctrl { vq, area, .. } = &mut *c;
                        let base = area.seg().addr;
                        let mask = vq.num() - 1;
                        let mut d = vq.device();
                        let mut n = 0;
                        while d.avail_idx() != d.used_idx() {
                            let slot = d.avail_ring(d.used_idx() & mask);
                            let mut descs = Vec::new();
                            let mut i = slot;
                            loop {
                                let (addr, len, flags, next) = d.desc(i);
                                descs.push(((addr - base) as usize, len as usize));
                                if flags & crate::dev::pv::virtioreg::VRING_DESC_F_NEXT == 0 {
                                    break;
                                }
                                i = next;
                            }
                            let mut params = Vec::new();
                            for &(off, len) in &descs[1..descs.len() - 1] {
                                let mut b = std::vec![0u8; len];
                                area.copy_out(off, &mut b);
                                params.extend(b);
                            }
                            let class = area.read::<u8>(descs[0].0);
                            let cmd = area.read::<u8>(descs[0].0 + 1);
                            seen.lock().unwrap().push((class, cmd, params));
                            area.write::<u8>(descs[descs.len() - 1].0, ack);
                            d.use_slot(u32::from(slot), 1);
                            n += 1;
                        }
                        n
                    };
                    if answered > 0 {
                        let (child, _) = t.child.lock().unwrap().clone().expect("finished");
                        child.check_vq(sc.ctl_index);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
            Device0 { stop, seen, th }
        }

        fn finish(self) -> Vec<(u8, u8, Vec<u8>)> {
            self.stop.store(true, Ordering::Relaxed);
            self.th.join().expect("the device thread");
            self.seen.lock().unwrap().clone()
        }
    }

    #[test]
    fn vio_init_programs_the_filter_and_answers_running() {
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let dev = Device0::start(t, sc, VIRTIO_NET_OK);
        assert_eq!(vio_init(sc), Ok(()));
        let seen = dev.finish();
        let ifp = sc.ifp();
        assert_ne!(ifp.if_flags.get() & IFF_RUNNING, 0);
        assert_eq!(sc.ctrl_state(), VioCtrlState::Free);
        // The MAC tables (one unicast entry, our address; no multicast), then ALLMULTI off and
        // PROMISC off: vio_iff's three requests, the bytes the C writes.
        let mut uc = std::vec![1, 0, 0, 0];
        uc.extend(MAC);
        uc.extend([0, 0, 0, 0]);
        assert_eq!(
            seen,
            [
                (VIRTIO_NET_CTRL_MAC, VIRTIO_NET_CTRL_MAC_TABLE_SET, uc),
                (
                    VIRTIO_NET_CTRL_RX,
                    VIRTIO_NET_CTRL_RX_ALLMULTI,
                    std::vec![0]
                ),
                (VIRTIO_NET_CTRL_RX, VIRTIO_NET_CTRL_RX_PROMISC, std::vec![0]),
            ]
        );
        // The receive ring was filled and the device kicked.
        assert!(sc.q[0].rx.lock().maps.iter().any(MbufMap::is_loaded));
        drain(sc);
    }

    #[test]
    fn an_error_answer_falls_back_as_the_c_does() {
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let dev = Device0::start(t, sc, VIRTIO_NET_ERR);
        vio_iff(sc);
        let seen = dev.finish();
        // EIO from the table: allmulti; EIO from ALLMULTI: promisc.
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[1].2, [1]);
        assert_eq!(seen[2].2, [1]);
        assert_eq!(sc.ctrl_state(), VioCtrlState::Free);
    }

    #[test]
    fn a_timeout_resets_and_a_late_answer_does_not_end_the_reset() {
        // Fix 3: the request times out (no device), the state is Reset; the device's late
        // answer leaves it Reset, and the next request fails at once.
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let r = vio_ctrl_cmd(
            sc,
            VIRTIO_NET_CTRL_RX,
            VIRTIO_NET_CTRL_RX_PROMISC,
            &[(VIO_CTRL_RX, 1)],
            |a| a.write::<u8>(VIO_CTRL_RX, 1),
            1_000_000,
        );
        assert_eq!(r, Ok(Err(Errno::ENXIO)));
        assert_eq!(sc.ctrl_state(), VioCtrlState::Reset);
        // The late answer.
        let dev = Device0::start(t, sc, VIRTIO_NET_OK);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let seen = dev.finish();
        assert_eq!(seen.len(), 1);
        assert_eq!(sc.ctrl_state(), VioCtrlState::Reset);
        assert_eq!(
            vio_ctrl_rx(sc, VIRTIO_NET_CTRL_RX_PROMISC, false),
            Err(Errno::ENXIO)
        );
    }

    #[test]
    fn the_pair_count_is_sent_after_each_init_and_never_on_the_way_down() {
        // Fix 1, with the multiqueue path: four CPUs, a device of two pairs.
        let _g = crate::net::if_::tests::setup();
        let held = testcpus::lock();
        testcpus::set(&held, &[(0, 0), (1, 0), (2, 0), (3, 0)]);
        let host = VIRTIO_NET_F_MAC | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ | VIRTIO_F_VERSION_1;
        let (t, parent, dev, va) = prepare(64, 5, host, 6);
        t.msix.store(true, Ordering::Relaxed);
        t.config.lock().unwrap()[VIRTIO_NET_CONFIG_MAX_QUEUES..VIRTIO_NET_CONFIG_MAX_QUEUES + 2]
            .copy_from_slice(&2u16.to_le_bytes());
        // Nobody answers the attach's own VQ_PAIRS_SET: it times out (5 s) and leaves the
        // state Reset, which the C's next vio_stop keeps for its count (refused); here the stop
        // sets Free before the count, so the first init already sends it.
        attach_node(&parent, &dev, &va);
        let sc = core_of(&dev).expect("attached");
        assert_eq!(sc.q.len(), 2);
        assert_eq!(sc.ctl_index, 4);
        let vecs = t.vectors();
        assert_eq!(vecs.len(), 4);
        assert_eq!(vecs[0], (0, None, VecWork::Config));
        assert_eq!(vecs[1], (1, None, VecWork::Queue(4)));
        assert_eq!(vecs[2].0, 2);
        assert_eq!(vecs[2].2, VecWork::Pair(1, 0));
        assert_eq!(vecs[3].2, VecWork::Pair(3, 2));
        assert!(t.events().contains(&FakeEvent::AttachFinish(5)));
        assert_eq!(sc.ctrl_state(), VioCtrlState::Reset);
        let device = Device0::start(t, sc, VIRTIO_NET_OK);
        // The device answers the attach's late request first (or the first stop's reinit
        // forgets it): wait for the ring to be idle, so only the inits' requests count.
        let t0 = std::time::Instant::now();
        while t0.elapsed().as_secs() < 2 {
            let idle = {
                let mut c = sc.ctrl.as_ref().expect("a control queue").lock();
                let d = c.vq.device();
                d.used_idx() == d.avail_idx()
            };
            if idle {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let before = device.seen.lock().unwrap().len();
        assert_eq!(vio_init(sc), Ok(()));
        vio_stop(sc, true);
        assert_eq!(vio_init(sc), Ok(()));
        let seen = device.finish();
        let pairs: Vec<&Vec<u8>> = seen[before..]
            .iter()
            .filter(|(c, k, _)| *c == VIRTIO_NET_CTRL_MQ && *k == VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET)
            .map(|(_, _, p)| p)
            .collect();
        assert_eq!(pairs.len(), 2);
        assert!(pairs.iter().all(|p| **p == 2u16.to_ne_bytes()));
        assert_eq!(sc.ctrl_state(), VioCtrlState::Free);
        drain(sc);
        testcpus::set(&held, &[]);
    }

    #[test]
    fn a_failed_queue_allocation_frees_what_was_made() {
        let _g = crate::net::if_::tests::setup();
        // The control queue does not exist: its allocation fails after both pair queues.
        let (t, parent, dev, va) = prepare(64, 2, QEMU, 1);
        attach_node(&parent, &dev, &va);
        assert!(core_of(&dev).is_none());
        assert!(t.failed.load(Ordering::Relaxed));
        let gone: Vec<u16> = t
            .events()
            .iter()
            .filter_map(|e| match e {
                FakeEvent::SetupQueue(q) if q.addr == 0 => Some(q.index),
                _ => None,
            })
            .collect();
        assert_eq!(gone, [0, 1]);
    }

    #[test]
    fn a_failed_map_on_the_second_queue_drops_the_first_queues_maps() {
        // Fix 2 and fix 6: two pairs of 8 slots; the second pair's fourth map fails. Every
        // map made is destroyed, every queue freed, the child failed.
        let _g = crate::net::if_::tests::setup();
        let held = testcpus::lock();
        testcpus::set(&held, &[(0, 0), (1, 0)]);
        let (t, parent, dev, va) = prepare(8, 5, QEMU | VIRTIO_NET_F_MQ, 6);
        t.msix.store(true, Ordering::Relaxed);
        t.config.lock().unwrap()[VIRTIO_NET_CONFIG_MAX_QUEUES..VIRTIO_NET_CONFIG_MAX_QUEUES + 2]
            .copy_from_slice(&2u16.to_le_bytes());
        t.maps.skip.store(16 + 3, Ordering::Relaxed);
        t.maps.fail.store(1, Ordering::Relaxed);
        attach_node(&parent, &dev, &va);
        assert!(core_of(&dev).is_none());
        assert!(t.failed.load(Ordering::Relaxed));
        assert_eq!(t.maps.creates.load(Ordering::Relaxed), 19);
        assert_eq!(t.maps.destroys.load(Ordering::Relaxed), 19);
        let gone: Vec<u16> = t
            .events()
            .iter()
            .filter_map(|e| match e {
                FakeEvent::SetupQueue(q) if q.addr == 0 => Some(q.index),
                _ => None,
            })
            .collect();
        assert_eq!(gone, [0, 1, 2, 3, 4]);
        testcpus::set(&held, &[]);
    }

    /// An attached vio (QEMU's features) and an mbuf of `len` bytes of `fill` from offset 0,
    /// in a cluster.
    fn cluster(len: usize, fill: impl Fn(usize) -> u8) -> MbufBox {
        let mut m = m_clget_hdr(M_DONTWAIT, len.max(MCLBYTES) as u32).expect("a cluster");
        m.m_len().set(len as u32);
        m.m_pkthdr().len.set(len as i32);
        let d = m.data_mut().expect("writable");
        for (i, b) in d.iter_mut().enumerate() {
            *b = fill(i);
        }
        m
    }

    #[test]
    fn a_buffer_with_its_header_is_a_packet() {
        let _g = crate::net::if_::tests::setup();
        let (_t, sc) = attach(64, QEMU);
        let f = sc.features();
        let mut pkt = None;
        let hdr = VirtioNetHdr {
            num_buffers: 1,
            ..VirtioNetHdr::default()
        };
        let hb = hdr.to_bytes();
        let m = cluster(12 + 60, |i| if i < 12 { hb[i] } else { i as u8 });
        let m0 = vio_rx_buf(sc, &f, 0, &mut pkt, m, 72, 2046).expect("a packet");
        assert!(pkt.is_none());
        assert_eq!(m0.m_pkthdr().len.get(), 60);
        assert_eq!(m0.data()[0], 12);
        assert_eq!(m0.m_pkthdr().csum_flags.get(), 0);
    }

    #[test]
    fn a_merged_packet_of_three_buffers_is_one_chain() {
        let _g = crate::net::if_::tests::setup();
        let (_t, sc) = attach(64, QEMU);
        let f = sc.features();
        let mut pkt = None;
        let hdr = VirtioNetHdr {
            num_buffers: 3,
            ..VirtioNetHdr::default()
        };
        let hb = hdr.to_bytes();
        let first = cluster(1012, |i| if i < 12 { hb[i] } else { 1 });
        assert!(vio_rx_buf(sc, &f, 0, &mut pkt, first, 1012, 2046).is_none());
        assert!(vio_rx_buf(sc, &f, 0, &mut pkt, cluster(500, |_| 2), 500, 2046).is_none());
        let m0 = vio_rx_buf(sc, &f, 0, &mut pkt, cluster(300, |_| 3), 300, 2046).expect("done");
        assert_eq!(m0.m_pkthdr().len.get(), 1000 + 500 + 300);
        let second = m0.m_next.get().expect("a second buffer");
        assert!(second.pkthdr().is_none());
        assert_eq!(second.m_len().get(), 500);
        assert_eq!(second.m_next.get().expect("a third").data()[0], 3);
    }

    #[test]
    fn the_devices_bad_lengths_drop_the_packet_and_count_an_error() {
        // Fix 4: a length past the map, num_buffers 0 under MRG_RXBUF, a first buffer
        // shorter than the header; then a good packet still comes through.
        let _g = crate::net::if_::tests::setup();
        let (_t, sc) = attach(64, QEMU);
        let f = sc.features();
        let ifp = sc.ifp();
        let errs = ifp.if_ierrors().get();
        let mut pkt = None;
        let one = VirtioNetHdr {
            num_buffers: 1,
            ..VirtioNetHdr::default()
        }
        .to_bytes();
        let zero = VirtioNetHdr::default().to_bytes();
        assert!(
            vio_rx_buf(
                sc,
                &f,
                0,
                &mut pkt,
                cluster(100, |i| one.get(i).copied().unwrap_or(0)),
                4000,
                2046
            )
            .is_none()
        );
        assert!(
            vio_rx_buf(
                sc,
                &f,
                0,
                &mut pkt,
                cluster(100, |i| zero.get(i).copied().unwrap_or(0)),
                100,
                2046
            )
            .is_none()
        );
        assert!(vio_rx_buf(sc, &f, 0, &mut pkt, cluster(100, |_| 0), 8, 2046).is_none());
        // A merged packet in progress is dropped by its second buffer's bad length.
        let two = VirtioNetHdr {
            num_buffers: 2,
            ..VirtioNetHdr::default()
        }
        .to_bytes();
        assert!(
            vio_rx_buf(
                sc,
                &f,
                0,
                &mut pkt,
                cluster(100, |i| two.get(i).copied().unwrap_or(0)),
                100,
                2046
            )
            .is_none()
        );
        assert!(pkt.is_some());
        assert!(vio_rx_buf(sc, &f, 0, &mut pkt, cluster(100, |_| 0), 3000, 2046).is_none());
        assert!(pkt.is_none());
        assert_eq!(ifp.if_ierrors().get(), errs + 4);
        let m0 = vio_rx_buf(
            sc,
            &f,
            0,
            &mut pkt,
            cluster(100, |i| one.get(i).copied().unwrap_or(7)),
            100,
            2046,
        );
        assert_eq!(m0.expect("the good one").m_pkthdr().len.get(), 88);
    }

    #[test]
    fn the_legacy_header_without_merged_buffers_is_ten_bytes() {
        let _g = crate::net::if_::tests::setup();
        let host = QEMU & !VIRTIO_NET_F_MRG_RXBUF & !VIRTIO_F_VERSION_1;
        let (_t, sc) = attach(64, host);
        assert_eq!(sc.hdr_size, 10);
        let f = sc.features();
        let mut pkt = None;
        let m0 = vio_rx_buf(sc, &f, 0, &mut pkt, cluster(70, |i| i as u8), 70, 2048)
            .expect("one buffer, one packet");
        assert_eq!(m0.m_pkthdr().len.get(), 60);
        assert_eq!(m0.data()[0], 10);
    }

    /// An Ethernet, IPv4 and TCP frame of `payload` bytes in one buffer (no options).
    fn tcp_frame(payload: usize) -> MbufBox {
        let len = 14 + 20 + 20 + payload;
        cluster(len, |i| match i {
            12 => 0x08,
            14 => 0x45,
            16 => ((len - 14) >> 8) as u8,
            17 => (len - 14) as u8,
            23 => 6,
            46 => 0x50,
            50 => 0x12,
            51 => 0x34,
            _ => 0,
        })
    }

    #[test]
    fn the_device_answers_the_checksum_and_lro_as_flags() {
        let _g = crate::net::if_::tests::setup();
        let m = tcp_frame(3000);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_DATA_VALID,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            gso_size: 1448,
            ..VirtioNetHdr::default()
        };
        vio_rx_offload(&m, &hdr);
        let ph = m.m_pkthdr();
        assert_eq!(ph.csum_flags.get(), M_TCP_CSUM_IN_OK | M_TCP_TSO);
        assert_eq!(ph.ph_mss.get(), 1448);
        // One segment's worth is no LRO.
        let m = tcp_frame(100);
        vio_rx_offload(&m, &hdr);
        assert_eq!(m.m_pkthdr().csum_flags.get(), M_TCP_CSUM_IN_OK);
    }

    #[test]
    fn the_transmit_header_asks_for_the_checksum_and_tso() {
        let _g = crate::net::if_::tests::setup();
        let mut m = tcp_frame(4000);
        let ph = m.m_pkthdr();
        ph.csum_flags.set(M_TCP_CSUM_OUT | M_TCP_TSO);
        ph.ph_mss.set(1448);
        let mut hdr = VirtioNetHdr::default();
        vio_tx_offload(&mut hdr, &mut m);
        assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(hdr.csum_start, 34);
        assert_eq!(hdr.csum_offset, 16);
        assert_eq!(hdr.hdr_len, 54);
        assert_eq!(hdr.gso_size, 1448);
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        // th_sum (0x1234) + the IP payload length (4020) in network order, folded.
        let sum = vio_cksum_update(0x3412, (4020u16).to_be()).to_ne_bytes();
        assert_eq!(&m.data()[50..52], &sum);
    }

    #[test]
    fn the_transmit_header_counts_an_802_1q_header() {
        let _g = crate::net::if_::tests::setup();
        // tcp_frame's, VLAN 5 between the addresses and the type.
        let len = 18 + 20 + 20 + 4000;
        let mut m = cluster(len, |i| match i {
            12 => 0x81,
            15 => 0x05,
            16 => 0x08,
            18 => 0x45,
            20 => ((len - 18) >> 8) as u8,
            21 => (len - 18) as u8,
            27 => 6,
            50 => 0x50,
            54 => 0x12,
            55 => 0x34,
            _ => 0,
        });
        let ph = m.m_pkthdr();
        ph.csum_flags.set(M_TCP_CSUM_OUT | M_TCP_TSO);
        ph.ph_mss.set(1448);
        let mut hdr = VirtioNetHdr::default();
        vio_tx_offload(&mut hdr, &mut m);
        assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(hdr.csum_start, 38);
        assert_eq!(hdr.csum_offset, 16);
        assert_eq!(hdr.hdr_len, 58);
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        let sum = vio_cksum_update(0x3412, (4020u16).to_be()).to_ne_bytes();
        assert_eq!(&m.data()[54..56], &sum);
    }

    #[test]
    fn a_packet_goes_out_behind_its_header() {
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let ifp = sc.ifp();
        ifp.if_flags.set(ifp.if_flags.get() | IFF_UP | IFF_RUNNING);
        let ifq = *sc.q[0].ifq.get().expect("attached");
        let m = cluster(60, |i| i as u8);
        crate::net::ifq::ifq_enqueue(ifq, m).expect("queued");
        let kicks = t.kicks.load(Ordering::Relaxed);
        vio_start(sc, &sc.q[0]);
        let mut tx = sc.q[0].tx.lock();
        assert!(tx.maps[0].is_loaded());
        let seg = tx.maps[0].segs()[0];
        assert_eq!(seg.len, 60);
        let hdrs = tx.hdrs.seg().addr;
        let mut d = tx.vq.device();
        assert_eq!(d.avail_idx(), 1);
        let slot = d.avail_ring(0);
        // Indirect descriptors: the header (12 bytes of the header block), then the packet.
        let (h, hl, _, _) = d.indirect(slot, 0);
        let (p, pl, _, _) = d.indirect(slot, 1);
        assert_eq!((h, hl), (hdrs, 12));
        assert_eq!((p, pl), (seg.addr, 60));
        d.use_slot(u32::from(slot), 0);
        drop(tx);
        assert!(t.kicks.load(Ordering::Relaxed) > kicks);
        // The interrupt frees it.
        assert_eq!(vio_tx_intr(sc, 0), 1);
        assert!(!sc.q[0].tx.lock().maps[0].is_loaded());
    }

    #[test]
    fn a_chain_past_the_segments_is_defragmented() {
        let _g = crate::net::if_::tests::setup();
        let (_t, sc) = attach(64, QEMU);
        let mut tx = sc.q[0].tx.lock();
        // 20 mbufs of 10 bytes: more than the 16 segments of a map.
        let head = m_gethdr(M_DONTWAIT, MT_DATA).expect("an mbuf");
        head.m_len().set(10);
        let mut b = MChainBuilder::new();
        b.push(head);
        for _ in 1..20 {
            let m = crate::net::mbuf::m_get(M_DONTWAIT, MT_DATA).expect("an mbuf");
            m.m_len().set(10);
            b.push(m);
        }
        let m = b.into_head().expect("a chain");
        m.m_pkthdr().len.set(200);
        assert!(vio_encap(&mut tx, 0, m).is_ok());
        assert_eq!(tx.maps[0].segs().len(), 1);
        drop(tx.maps[0].unload());
    }

    #[test]
    fn media_status_reports_the_link_and_xflags_switch_lro() {
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let ifp = sc.ifp();
        let mut imr = Ifmediareq::default();
        vio_media_status(sc, &mut imr);
        assert_eq!(imr.ifm_active, IFM_ETHER | IFM_AUTO);
        assert_eq!(imr.ifm_status, IFM_AVALID);
        ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
        vio_media_status(sc, &mut imr);
        assert_eq!(imr.ifm_status, IFM_AVALID | IFM_ACTIVE | IFM_FDX);
        // The link goes down: the config change tells the stack.
        t.config.lock().unwrap()[VIRTIO_NET_CONFIG_STATUS] = 0;
        assert_eq!(vio_config_change(sc), 1);
        assert_eq!(ifp.if_link_state.get(), LINK_STATE_DOWN);
        // SIOCSIFXFLAGS: LRO on, then off (no guest offloads: no request).
        let mut ifr = Ifreq::zeroed();
        ifr.set_ifr_flags(IFXF_LRO as i16);
        let mut data = std::vec![0u8; size_of::<Ifreq>()];
        assert!(hal::mem::pod::put(&mut data, 0, &ifr));
        assert_eq!(vio_ioctl(sc, ifp, SIOCSIFXFLAGS, &mut data), Ok(()));
        assert_ne!(ifp.if_xflags.get() & IFXF_LRO, 0);
        ifr.set_ifr_flags(0);
        assert!(hal::mem::pod::put(&mut data, 0, &ifr));
        assert_eq!(vio_ioctl(sc, ifp, SIOCSIFXFLAGS, &mut data), Ok(()));
        assert_eq!(ifp.if_xflags.get() & IFXF_LRO, 0);
    }

    #[test]
    fn multiqueue_with_no_pairs_attaches_one_queue() {
        // Fix 7: MAX_QUEUES 0 under MQ drops MQ and negotiates again.
        let _g = crate::net::if_::tests::setup();
        let held = testcpus::lock();
        testcpus::set(&held, &[(0, 0), (1, 0), (2, 0), (3, 0)]);
        let (t, parent, dev, va) = prepare(64, 3, QEMU | VIRTIO_NET_F_MQ, 10);
        t.msix.store(true, Ordering::Relaxed);
        attach_node(&parent, &dev, &va);
        let sc = core_of(&dev).expect("attached");
        let negs: Vec<u64> = t
            .events()
            .iter()
            .filter_map(|e| match e {
                FakeEvent::Negotiate(d) => Some(*d),
                _ => None,
            })
            .collect();
        assert_eq!(negs.len(), 2);
        assert_eq!(negs[1] & VIRTIO_NET_F_MQ, 0);
        assert_eq!(sc.q.len(), 1);
        assert!(sc.intrmap.is_none() && sc.ctrl.is_some());
        assert_eq!(t.vectors(), []);
        testcpus::set(&held, &[]);
    }

    #[test]
    fn each_queues_receive_maps_follow_its_own_size() {
        // Fix 8: pair 1's receive queue is twice pair 0's; each gets its own number of maps.
        let _g = crate::net::if_::tests::setup();
        let t = FakeTransport::make(64, QEMU);
        for (i, n) in [(1, 64), (2, 128), (3, 64)] {
            t.qsize[i].store(n, Ordering::Relaxed);
        }
        let f = Features::of_active(QEMU);
        let vq = |i, n, name| Virtqueue::alloc(&t, &f, i, n, name).expect("a queue");
        let Some(mut pairs) = MArray::new(M_DEVBUF, M_WAITOK, 2, |_| None) else {
            panic!("no array");
        };
        pairs[0] = Some((vq(0, 2, "rx"), Some(vq(1, 17, "tx"))));
        pairs[1] = Some((vq(2, 2, "rx"), Some(vq(3, 17, "tx"))));
        let Ok((mut mem, area)) =
            vio_alloc_mem(&t, &pairs, 64, true, MCLBYTES, 16, ETHER_MAX_HARDMTU_LEN)
        else {
            panic!("vio_alloc_mem failed");
        };
        let lens: Vec<(usize, usize)> = mem
            .iter_mut()
            .map(|m| {
                let m = m.take().expect("a queue's memory");
                (m.rxmaps.len(), m.txmaps.len())
            })
            .collect();
        assert_eq!(lens, [(64, 64), (128, 64)]);
        assert!(area.is_some());
        drop(mem);
        vio_free_vqs(&t, pairs, None);
    }

    #[test]
    fn a_transmit_queue_too_small_for_a_request_fails_the_attach() {
        // The C's KASSERT: 16 slots, 17 a request without indirect descriptors.
        let _g = crate::net::if_::tests::setup();
        let (t, parent, dev, va) = prepare(16, 3, QEMU & !VIRTIO_F_RING_INDIRECT_DESC, 1);
        attach_node(&parent, &dev, &va);
        assert!(core_of(&dev).is_none());
        assert!(t.failed.load(Ordering::Relaxed));
        assert!(
            crate::testutil::printf_count("vio0: tx queue 0 too small: 16 slots, 17 a request") > 0
        );
    }

    #[test]
    fn a_stop_answers_a_sleeping_request_at_once() {
        // Fix 1's mechanism: a request sleeps on "viodone" (nobody answers); vio_stop resets
        // the state and wakes it: ENXIO at once, not after the 5 seconds. Then the next
        // request, answered, succeeds.
        let _g = crate::net::if_::tests::setup();
        let (t, sc) = attach(64, QEMU);
        let waiter = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let r = vio_ctrl_rx(sc, VIRTIO_NET_CTRL_RX_PROMISC, true);
            (r, t0.elapsed())
        });
        let t0 = std::time::Instant::now();
        while sc.ctrl_state() != VioCtrlState::Inuse && t0.elapsed().as_secs() < 2 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        vio_stop(sc, false);
        let (r, took) = waiter.join().expect("the waiter");
        assert_eq!(r, Err(Errno::ENXIO));
        assert!(
            took.as_secs() < 2,
            "the stop's Reset did not wake the request: {took:?}"
        );
        assert_eq!(sc.ctrl_state(), VioCtrlState::Free);
        let dev = Device0::start(t, sc, VIRTIO_NET_OK);
        assert_eq!(vio_ctrl_rx(sc, VIRTIO_NET_CTRL_RX_PROMISC, false), Ok(()));
        let seen = dev.finish();
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn an_abandoned_requests_finish_changes_nothing() {
        // The epoch: a request the reset abandoned finishes after a later request started;
        // the later request keeps the control structures.
        let _g = crate::net::if_::tests::setup();
        let (_t, sc) = attach(64, QEMU);
        let m = sc.ctrl.as_ref().expect("a control queue");
        let chan = ctrl_chan(m);
        let mut c = m.lock();
        let abandoned = c.epoch;
        vio_ctrl_wakeup(&mut c, chan, VioCtrlState::Reset);
        assert_ne!(c.epoch, abandoned);
        // The stop's Free, then a later request owns the structures.
        vio_ctrl_wakeup(&mut c, chan, VioCtrlState::Free);
        c.state = VioCtrlState::Inuse;
        vio_ctrl_finish(&mut c, chan, abandoned);
        assert_eq!(c.state, VioCtrlState::Inuse);
        let current = c.epoch;
        vio_ctrl_finish(&mut c, chan, current);
        assert_eq!(c.state, VioCtrlState::Free);
    }

    #[test]
    fn rings_are_named_by_their_number() {
        assert_eq!(&vio_ring_name(0)[..2], b"0\0");
        assert_eq!(&vio_ring_name(15)[..3], b"15\0");
        assert_eq!(&vio_ring_name(65535)[..6], b"65535\0");
    }
}
/* </TESTS> */

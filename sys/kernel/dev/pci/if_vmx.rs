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
 * Copyright (c) 2013 Tsubai Masanari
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
//! vmx(4): the driver of VMware's VMXNET3 virtual NIC (`vmx* at pci?`), which QEMU emulates
//! as `vmxnet3`.
//!
//! Upstream: sys/dev/pci/if_vmx.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/if_vmx.rs@e8249449d905
//!
//! The device is driven through two BARs (BAR0 the per-queue doorbells and interrupt
//! masks, BAR1 the commands and the address of the driver-shared area) and DMA memory: the
//! driver-shared structure, one transmit and one receive queue-shared structure per queue,
//! the multicast table and, with several queues, the RSS configuration. Each queue has a
//! transmit command ring with its completion ring, and two receive command rings (heads and
//! bodies) with one completion ring; ownership of a descriptor passes by a generation bit.
//! With MSI-X and spare vectors the queues get their own vectors through `intrmap(9)`
//! (vector 0 is the event interrupt); otherwise one MSI-X, MSI or INTx vector serves
//! queue 0 and the events.
//!
//! ## Deviations
//! - `vmxnet3_attach` stops with "failed to map interrupt" when the device has MSI-X
//!   vectors but vector 0 cannot be mapped (the C leaves the switch and goes on with an
//!   uninitialised handle; docs/OPENBSD_BUGS.md 1200). `pci_intr_string` always answers, so
//!   the establish failure always ends with " at" and the string, and the success line
//!   always prints it (the C tests for NULL). `vmxnet3_dma_init` fails when the RSS
//!   configuration cannot be allocated (the C writes through NULL; 1201).
//! - `vmxnet3_rxstop` unloads a slot's map before its mbuf is freed (the C frees first;
//!   1202): `MbufMap::unload` hands the mbuf back, so the order is the type's.
//! - `vmxnet3_rxintr` applies `if_rxr_livelocked` under the queue's receive lock (the C
//!   changes the ring's accounting outside its mutex, racing `vmxnet3_rxfill_tick`; 1203).
//! - `vmxnet3_start` works out the offload words, and zeroes a TSO packet's IPv4 checksum,
//!   before the packet is loaded and synced for the device (the C writes `ip_sum` after its
//!   `BUS_DMASYNC_PREWRITE`, so a bounce buffer or a non-coherent cache can send the old
//!   checksum; 1209); the TSO counters are counted after a successful load, as the C counts
//!   them, so they are the same.
//! - `vmxnet3_evintr` prints a queue error from the event interrupt and queues the
//!   reinitialisation on `systq` (`vmxnet3_reinit`, under the kernel lock, at `IPL_NET`):
//!   the C reinitialises in the interrupt, and `vmxnet3_stop` waits there for the queues'
//!   vectors (`intr_barrier`), which with MSI-X run on other CPUs, a sleep in interrupt
//!   context (1210). An interface stopped between the event and the task stays stopped.
//! - `vmxnet3_rxintr` drops a completion whose slot is past the ring or holds no buffer,
//!   and one whose length is past the buffer it names, counting an input error and dropping
//!   the packet being built with the rest of its buffers up to its end (the C indexes
//!   `ring->m[idx]` with the device's index and sets the device's length as `m_len`,
//!   reading past the cluster; 1211).
//! - `kstat(4)` is not configured (`NKSTAT` 0): `vmx_kstat_init`, `vmx_kstat_read`,
//!   `vmx_kstat_create`, `vmx_kstat_txstats`, `vmx_kstat_rxstats`, `vmx_kstat_rate`,
//!   `struct vmx_kstat_tpl` and its tables, the softc's `sc_kstat_lock` and
//!   `sc_kstat_updated` and the queues' `txkstat`/`rxkstat` are compiled out, as in such a C
//!   kernel. `vmx_dmamem_free` is `#ifdef notyet` in C and is left out likewise.
//! - `vlan(4)` is configured (N7.8d), as in OpenBSD's GENERIC: the `#if NVLAN > 0` blocks
//!   are behind the constant [`NVLAN`] (1), so `UPT1_F_VLAN` is asked of the device,
//!   `IFCAP_VLAN_HWTAGGING` offered when it grants it, a tag inserted on transmit
//!   (`M_VLANTAG`) and taken from a receive completion (LZ compiled them out with `NVLAN`
//!   0). `NBPFILTER` is configured: the per-queue taps are attached with `bpfxattach` when
//!   the queues have their own vectors.
//! - `offsetof(struct tcphdr, th_sum)`, `offsetof(struct udphdr, uh_sum)` and
//!   `offsetof(struct ip, ip_sum)` are the constants 16, 6 and 10, `sizeof(struct ip)` and
//!   `sizeof(struct tcphdr)` 20.
//! - A queue's MSI-X interrupt (and the event's) is established under a copy of its name
//!   that is never freed: `evcount(9)` keeps the pointer.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every
//!   function) is refused with `": no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - A failed attach frees the DMA memory and maps it made (the C leaks them); the
//!   interrupts it established stay established, as the C's, their handlers answering 0.
//! - The registers are mapped and the interrupts established on arm64 only
//!   (`pci_mapreg_map`, `PciChipset::intr_establish`, until N10): elsewhere the attach
//!   fails at the map, as the C's does when the BAR cannot be mapped.
//!
//! ## Redesign
//! - N7.8c, written into the kernel from the C with LZ's `sys/dev/pci/if_vmx.rs` as the
//!   reference, a native [`Driver`] (`vmx_ca`, `vmx_cd`); `bsd`'s copy is deleted at the
//!   switch.
//! - LZ's `#[repr(C)]` softc with the device first, its `struct arpcom` inside and its
//!   `Cell`s and raw descriptor pointers -> [`Vmx`], the node's softc (the core once the
//!   attach has built it, and the interrupt cookies while it runs), and [`VmxCore`], built
//!   at the attach's end and leaked (`MBox::leak`) so the interrupt handlers, the refill
//!   timeouts and the interface's [`NetDriver`] reach it as `&'static`: the two BARs
//!   (`Mmio<Untyped>`, read and written at the register offsets), the interrupt map
//!   (owned: LZ's leaked `sc_intrmap` goes, docs/SCAFFOLDING.md), the driver-shared area,
//!   the multicast table and the RSS configuration inside one `Mutexed` at `IPL_NET`
//!   ([`VmxShared`]), the queue-shared block (written before the core is built, read only
//!   afterwards: `vmxnet3_init`, `vmxnet3_txinit` and `vmxnet3_rxinit` never write it, the
//!   device writes `stopped`, `error` and `update_rxhead`), and the queues.
//! - Each queue's transmit half (its command ring, its maps with their mbufs, its
//!   completion ring and the indices `prod`, `cons`, `next`, `gen`, LZ's atomics) is one
//!   `Mutexed` ([`VmxTxq`]); the receive half (the completion ring, both command rings with
//!   their maps and `if_rxring`s, and the packet being built, `sendmp`/`lastmp`) another
//!   ([`VmxRxq`]), which replaces the C's two ring mutexes. A slot's map and its mbuf are one
//!   `MbufMap`; the descriptors and the shared structures are `sysdefs::abi_pod!` values
//!   read and written whole in their `DmaBuf`s (`if_vmxreg.rs`).
//! - Locks against the C's: `vmxnet3_start` takes the transmit lock once per call (the C
//!   none: the send queue's serialiser and `volatile` indices), `vmxnet3_txintr` once (none
//!   in the C); `vmxnet3_rxintr` takes the receive lock to harvest, gives the packets to the
//!   stack outside it, and takes it once more for `if_rxr_livelocked`, `if_rxr_put` and the
//!   fill of every ring that gave buffers (the C: one mutex pair per such ring); the refill
//!   tick `try_lock`s it as the C's `mtx_enter_try`. `vmxnet3_intr` and
//!   `vmxnet3_intr_event` read `ds->event` under the shared lock (the C reads it bare); an
//!   MSI-X queue vector takes no shared lock. One `IPL_NET` pair per transmit batch and per
//!   completion harvest where the C takes none, and start and the harvest serialised: the
//!   N12 row of docs/ROADMAP.md (per-slot ring ownership in `hal`). No guard is held across
//!   `intr_barrier`, a timeout's barrier or the stack's input.
//! - The packet the receive path builds is a chain built at its tail (`MChainBuilder`, the
//!   C's `lastmp`), O(1) a buffer as the C's.
//! - The interrupt handlers get counted handles: the event's (or the only vector's) the
//!   node's softc, each queue's a [`VmxVec`] naming the softc and the queue; each answers 0
//!   until the core is set. LZ's `cpu_info_by_number` goes: `intr_establish` takes the CPU
//!   index `intrmap_cpu` gives.
//! - The receive and transmit taps of a queue are its own `BpfTap` (`q->bpf`); the transmit
//!   path taps it when set, which is the C's `*tq->bpfp`.
//! - The reinitialisation a queue error asks for is the core's `reinit` task, fixed on the
//!   leaked core (`Task::set_ref`) and queued on `systq` by `vmxnet3_evintr` (bug 1210):
//!   one task per device, as iavf(4) keeps its reset task (`sc_reset_task`).

use core::any::Any;
use core::fmt;
use core::mem::offset_of;
use core::pin::Pin;

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::InIrq;
use hal::cpu::intr::{IPL_MPSAFE, IPL_NET, splraise};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::dev::mmio::{Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::dev::intrmap::INTRMAP_POWEROF2;
use sysdefs::net::bpf::{BPF_DIRECTION_OUT, DLT_EN10MB};
use sysdefs::net::if_::{
    IF_MAX_VECTORS, IFCAP_CSUM_TCPv4, IFCAP_CSUM_TCPv6, IFCAP_CSUM_UDPv4, IFCAP_CSUM_UDPv6,
    IFCAP_LRO, IFCAP_TSOv4, IFCAP_TSOv6, IFCAP_VLAN_HWTAGGING, IFCAP_VLAN_MTU, IFF_ALLMULTI,
    IFF_BROADCAST, IFF_MULTICAST, IFF_PROMISC, IFF_RUNNING, IFF_SIMPLEX, IFF_UP, IFXF_LRO,
    IFXF_MBUF_64BIT, IFXF_MPSAFE, IfRxring, IfRxringInfo, Ifmediareq, Ifreq, LINK_STATE_DOWN,
    LINK_STATE_UP, if_gbps, if_mbps,
};
use sysdefs::net::if_media::{
    IFM_10G_T, IFM_1000_T, IFM_ACTIVE, IFM_AUTO, IFM_AVALID, IFM_ETHER, IFM_FDX, IFM_IMASK,
};
use sysdefs::net::sockio::{
    SIOCGIFMEDIA, SIOCGIFRXR, SIOCSIFADDR, SIOCSIFFLAGS, SIOCSIFMEDIA, SIOCSIFXFLAGS,
};
use sysdefs::netinet::if_ether::{ETHER_ADDR_LEN, ETHER_ALIGN, ETHER_HDR_LEN, EtherVlanHeader};

use crate::assert::{kassert, kpanic};
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::base::task::{SYSTQ, Task, task_add};
#[cfg(target_arch = "aarch64")]
use crate::dev::arm64::intr::{IntrHandle, intr_barrier_target, intr_barrier_wait};
use crate::dev::bus_dma::{Dir, MapReq, MbufMap};
use crate::dev::device::UnitTable;
use crate::dev::device::{DV_IFNET, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::intrmap::{Intrmap, intrmap_create};
use crate::dev::pci::if_vmxreg::{
    UPT1_F_CSUM, UPT1_F_LRO, UPT1_F_RSS, UPT1_F_VLAN, UPT1_IMOD_ADAPTIVE,
    UPT1_RSS_HASH_FUNC_TOEPLITZ, UPT1_RSS_HASH_TYPE_IPV4, UPT1_RSS_HASH_TYPE_IPV6,
    UPT1_RSS_HASH_TYPE_TCP_IPV4, UPT1_RSS_HASH_TYPE_TCP_IPV6, UPT1_RSS_MAX_IND_TABLE_SIZE,
    UPT1_RSS_MAX_KEY_SIZE, VMXNET3_BAR1_CMD, VMXNET3_BAR1_DSH, VMXNET3_BAR1_DSL,
    VMXNET3_BAR1_EVENT, VMXNET3_BAR1_INTR, VMXNET3_BAR1_MACH, VMXNET3_BAR1_MACL, VMXNET3_BAR1_UVRS,
    VMXNET3_BAR1_VRRS, VMXNET3_BTYPE_BODY, VMXNET3_BTYPE_HEAD, VMXNET3_CMD_DISABLE,
    VMXNET3_CMD_ENABLE, VMXNET3_CMD_GET_INTRCFG, VMXNET3_CMD_GET_LINK, VMXNET3_CMD_GET_MACH,
    VMXNET3_CMD_GET_MACL, VMXNET3_CMD_GET_STATUS, VMXNET3_CMD_RESET, VMXNET3_CMD_SET_FEATURE,
    VMXNET3_CMD_SET_FILTER, VMXNET3_CMD_SET_RXMODE, VMXNET3_DMADESC_ALIGN, VMXNET3_EVENT_DEBUG,
    VMXNET3_EVENT_DIC, VMXNET3_EVENT_LINK, VMXNET3_EVENT_RQERROR, VMXNET3_EVENT_TQERROR,
    VMXNET3_GOS_64BIT, VMXNET3_GOS_FREEBSD, VMXNET3_ICTRL_DISABLE_ALL, VMXNET3_INTRCFG_TYPE_AUTO,
    VMXNET3_INTRCFG_TYPE_INTX, VMXNET3_INTRCFG_TYPE_MASK, VMXNET3_INTRCFG_TYPE_MSIX,
    VMXNET3_MAX_MTU, VMXNET3_MAX_RX_QUEUES, VMXNET3_MAX_TX_QUEUES, VMXNET3_MIN_MTU,
    VMXNET3_OM_CSUM, VMXNET3_OM_TSO, VMXNET3_REV1_MAGIC, VMXNET3_RX_BTYPE_S, VMXNET3_RX_GEN_M,
    VMXNET3_RX_GEN_S, VMXNET3_RX_LEN_M, VMXNET3_RX_LEN_S, VMXNET3_RXC_CSUM_OK, VMXNET3_RXC_EOP,
    VMXNET3_RXC_ERROR, VMXNET3_RXC_FRAGMENT, VMXNET3_RXC_GEN_M, VMXNET3_RXC_GEN_S,
    VMXNET3_RXC_IDX_M, VMXNET3_RXC_IDX_S, VMXNET3_RXC_IPSUM_OK, VMXNET3_RXC_IPV4,
    VMXNET3_RXC_LEN_M, VMXNET3_RXC_LEN_S, VMXNET3_RXC_NOCSUM, VMXNET3_RXC_QID_M, VMXNET3_RXC_QID_S,
    VMXNET3_RXC_RSSTYPE_M, VMXNET3_RXC_RSSTYPE_NONE, VMXNET3_RXC_RSSTYPE_S, VMXNET3_RXC_SEG_CNT_M,
    VMXNET3_RXC_SOP, VMXNET3_RXC_TCP, VMXNET3_RXC_TYPE_M, VMXNET3_RXC_TYPE_S, VMXNET3_RXC_UDP,
    VMXNET3_RXC_VLAN, VMXNET3_RXC_VLANTAG_M, VMXNET3_RXC_VLANTAG_S, VMXNET3_RXMODE_ALLMULTI,
    VMXNET3_RXMODE_BCAST, VMXNET3_RXMODE_MCAST, VMXNET3_RXMODE_PROMISC, VMXNET3_RXMODE_UCAST,
    VMXNET3_TX_COMPREQ, VMXNET3_TX_EOP, VMXNET3_TX_GEN_M, VMXNET3_TX_GEN_S, VMXNET3_TX_HLEN_M,
    VMXNET3_TX_HLEN_S, VMXNET3_TX_LEN_M, VMXNET3_TX_LEN_S, VMXNET3_TX_OM_S, VMXNET3_TX_OP_M,
    VMXNET3_TX_OP_S, VMXNET3_TX_VLANTAG_M, VMXNET3_TX_VLANTAG_S, VMXNET3_TX_VTAG_MODE,
    VMXNET3_TXC_EOPIDX_M, VMXNET3_TXC_EOPIDX_S, VMXNET3_TXC_GEN_M, VMXNET3_TXC_GEN_S,
    Vmxnet3DriverShared, Vmxnet3Rxcompdesc, Vmxnet3Rxdesc, Vmxnet3RxqShared, Vmxnet3Txcompdesc,
    Vmxnet3Txdesc, Vmxnet3TxqShared, Vmxnet3Upt1RssConf, vmxnet3_bar0_imask, vmxnet3_bar0_rxh1,
    vmxnet3_bar0_rxh2, vmxnet3_bar0_txh,
};
use crate::dev::pci::pci::{pci_intr_msix_count, pci_matchbyid};
use crate::dev::pci::pci_map::pci_mapreg_type;
use crate::dev::pci::pcidevs::{PCI_PRODUCT_VMWARE_NET_3, PCI_VENDOR_VMWARE};
use crate::dev::pci::pcivar::{
    DmaRef, Pci, PciArgs, PciChipsetRef, PciEstablished, PciIntr, PciMatchid, Pcireg,
};
use crate::net::bpf::{BpfTap, bpf_mtap_ether, bpfxattach};
use crate::net::if_::{
    if_attach, if_attach_iqueues, if_attach_queues, if_link_state_change, if_rxr_get,
    if_rxr_info_ioctl, if_rxr_init, if_rxr_livelocked,
};
use crate::net::if_ethersubr::{
    Arpcom, EtherExtracted, ether_extract_headers, ether_ifattach, ether_ioctl, ether_sprintf,
};
use crate::net::if_media::{
    Ifmedia, MediaCallbacks, ifmedia_add, ifmedia_init, ifmedia_ioctl, ifmedia_set,
};
use crate::net::if_var::{Ifnet, NetDriver, if_rxr_inuse, if_rxr_put};
use crate::net::ifq::{
    Ifiqueue, Ifqueue, ifiq_input, ifq_clr_oactive, ifq_dequeue, ifq_inc_errors, ifq_is_oactive,
    ifq_purge, ifq_restart, ifq_set_oactive,
};
use crate::net::mbuf::{
    M_DONTWAIT, M_FLOWID, M_IPV4_CSUM_IN_OK, M_TCP_CSUM_IN_OK, M_TCP_CSUM_OUT, M_TCP_TSO,
    M_UDP_CSUM_IN_OK, M_UDP_CSUM_OUT, M_VLANTAG, MAXMCLBYTES, MChainBuilder, MHLEN, Mbuf, MbufBox,
    MbufList, m_adj, m_clget_hdr, m_copyback, m_defrag, m_getptr_mut, m_pullup, m_removehdr,
    ml_enqueue,
};
use crate::net::toeplitz::stoeplitz_to_key;
use crate::netinet::tcp_var::{TcpstatCounters, tcpstat_add, tcpstat_inc};
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `M_TEMP` (`sys/malloc.h`).
const M_TEMP: i32 = 127;

/// `NVLAN` (`vlan.h`): `vlan(4)` is configured (the kernel's `net::if_vlan`, N7.8d).
pub const NVLAN: i32 = 1;

/// `VMX_MAX_QUEUES`: `MIN(VMXNET3_MAX_TX_QUEUES, VMXNET3_MAX_RX_QUEUES)`.
pub const VMX_MAX_QUEUES: usize = if VMXNET3_MAX_TX_QUEUES < VMXNET3_MAX_RX_QUEUES {
    VMXNET3_MAX_TX_QUEUES
} else {
    VMXNET3_MAX_RX_QUEUES
};

/// `NTXDESC`: the transmit ring's descriptors.
pub const NTXDESC: u32 = 512;
/// `NTXSEGS`: the segments of one packet.
pub const NTXSEGS: u32 = 8;
/// `NRXDESC`: each receive ring's descriptors.
pub const NRXDESC: u32 = 512;
/// `NTXCOMPDESC`.
pub const NTXCOMPDESC: u32 = NTXDESC;
/// `NRXCOMPDESC`: both receive rings complete into one ring.
pub const NRXCOMPDESC: u32 = NRXDESC * 2;

/// `VMXNET3_DRIVER_VERSION`.
pub const VMXNET3_DRIVER_VERSION: u32 = 0x00010000;

/// `VMX_TX_GEN`.
pub const VMX_TX_GEN: u32 = (VMXNET3_TX_GEN_M << VMXNET3_TX_GEN_S).to_le();
/// `VMX_TXC_GEN`.
pub const VMX_TXC_GEN: u32 = (VMXNET3_TXC_GEN_M << VMXNET3_TXC_GEN_S).to_le();
/// `VMX_RX_GEN`.
pub const VMX_RX_GEN: u32 = (VMXNET3_RX_GEN_M << VMXNET3_RX_GEN_S).to_le();
/// `VMX_RXC_GEN`.
pub const VMX_RXC_GEN: u32 = (VMXNET3_RXC_GEN_M << VMXNET3_RXC_GEN_S).to_le();

/// `JUMBO_LEN`: a receive buffer's size.
pub const JUMBO_LEN: u32 = (16 * 1024) - 1;

/// The multicast table: 682 addresses (`682 * ETHER_ADDR_LEN`).
const VMX_MCAST_LEN: usize = 682 * ETHER_ADDR_LEN;
/// `offsetof(struct tcphdr, th_sum)`.
const TCPHDR_TH_SUM: u32 = 16;
/// `offsetof(struct udphdr, uh_sum)`.
const UDPHDR_UH_SUM: u32 = 6;
/// `offsetof(struct ip, ip_sum)`.
const IP_IP_SUM: u32 = 10;
/// `sizeof(struct ip)` and `sizeof(struct tcphdr)`.
const IP_LEN: usize = 20;
/// `sizeof(struct tcphdr)`.
const TCPHDR_LEN: usize = 20;

/// The size of one descriptor of every ring (`struct vmxnet3_txdesc` and the others).
const DESC: usize = 16;
/// The size of one queue-shared structure (`struct vmxnet3_txq_shared`, `..._rxq_shared`).
const QS: usize = size_of::<Vmxnet3TxqShared>();

/// `BAR0` (0x10) and `BAR1` (0x14).
const VMX_BAR0: i32 = 0x10;
/// `BAR1`.
const VMX_BAR1: i32 = 0x14;

/// `vmx_devices[]`.
pub static VMX_DEVICES: [PciMatchid; 1] = [PciMatchid {
    pm_vid: PCI_VENDOR_VMWARE as u16,
    pm_pid: PCI_PRODUCT_VMWARE_NET_3 as u16,
}];

/// The two BARs: `sc_iot0`/`sc_ioh0` and `sc_iot1`/`sc_ioh1`.
pub struct VmxRegs {
    /// BAR0: the doorbells and the interrupt masks.
    bar0: Mmio<Untyped>,
    /// BAR1: the commands.
    bar1: Mmio<Untyped>,
}

impl VmxRegs {
    /// `READ_BAR1(sc, reg)`.
    fn read_bar1(&self, reg: usize) -> u32 {
        self.bar1.read_at::<u32>(reg)
    }

    /// `WRITE_BAR0(sc, reg, val)`.
    fn write_bar0(&self, reg: usize, val: u32) {
        self.bar0.write_at::<u32>(reg, val);
    }

    /// `WRITE_BAR1(sc, reg, val)`.
    fn write_bar1(&self, reg: usize, val: u32) {
        self.bar1.write_at::<u32>(reg, val);
    }

    /// `WRITE_CMD(sc, cmd)`.
    fn write_cmd(&self, cmd: u32) {
        self.write_bar1(VMXNET3_BAR1_CMD, cmd);
    }
}

/// `sc_ds`, `sc_mcast` and `sc_rss`: the DMA memory the driver writes while the device runs.
pub struct VmxShared {
    /// `sc_ds`: `struct vmxnet3_driver_shared`.
    ds: DmaBuf,
    /// `sc_mcast`: the multicast table.
    mcast: DmaBuf,
    /// `sc_rss`: with several queues only. Written once, held for the device.
    #[allow(
        dead_code,
        reason = "the device reads it; the driver never does after the attach"
    )]
    rss: Option<DmaBuf>,
}

impl VmxShared {
    /// A member of `struct vmxnet3_driver_shared`, read.
    fn ds_read<T: sysdefs::base::pod::AbiPod>(&self, off: usize) -> T {
        self.ds.read::<T>(off)
    }

    /// A member of `struct vmxnet3_driver_shared`, written.
    fn ds_write<T: sysdefs::base::pod::AbiPod>(&mut self, off: usize, v: T) {
        self.ds.write::<T>(off, v);
    }
}

/// `struct vmxnet3_txring` with the queue's `struct vmxnet3_comp_ring`: a queue's transmit
/// half, under its lock.
pub struct VmxTxq {
    /// `cmd_ring.dmamem`: `txd`, `NTXDESC` descriptors.
    cmd: DmaBuf,
    /// `cmd_ring.dmap` with `cmd_ring.m`.
    maps: MArray<MbufMap>,
    /// `cmd_ring.gen`.
    cmd_gen: u32,
    /// `cmd_ring.prod`.
    prod: u32,
    /// `cmd_ring.cons`.
    cons: u32,
    /// `comp_ring.dmamem`: `txcd`, `NTXCOMPDESC` descriptors.
    comp: DmaBuf,
    /// `comp_ring.next`.
    next: u32,
    /// `comp_ring.gen`.
    comp_gen: u32,
}

/// `struct vmxnet3_rxring`: one receive command ring.
pub struct VmxRxRing {
    /// `dmamem`: `rxd`, `NRXDESC` descriptors.
    cmd: DmaBuf,
    /// `dmap` with `m`.
    maps: MArray<MbufMap>,
    /// `rxr`.
    rxr: IfRxring,
    /// `fill`.
    fill: u32,
    /// `gen`.
    cmd_gen: u32,
}

/// The packet the completion ring is building: `sendmp` and `lastmp`.
struct RxPkt {
    /// The chain, built at its tail.
    chain: MChainBuilder,
    /// `sendmp->m_pkthdr.len`.
    len: u32,
}

/// `struct vmxnet3_rxqueue`: a queue's receive half, under its lock (the C's two ring
/// mutexes).
pub struct VmxRxq {
    /// `cmd_ring[2]`: heads, then bodies.
    rings: [VmxRxRing; 2],
    /// `comp_ring.dmamem`: `rxcd`, `NRXCOMPDESC` descriptors.
    comp: DmaBuf,
    /// `comp_ring.next`.
    next: u32,
    /// `comp_ring.gen`.
    comp_gen: u32,
    /// `comp_ring.sendmp`/`lastmp`.
    pkt: Option<RxPkt>,
    /// The rest of a packet whose completion was bad is being thrown away, up to its end
    /// (bug 1211; the C has no such state).
    discard: bool,
}

/// `struct vmxnet3_queue`.
pub struct VmxQueue {
    /// \[`IPL_NET`\] `tx`.
    tx: Mutexed<VmxTxq>,
    /// \[`IPL_NET`\] `rx`.
    rx: Mutexed<VmxRxq>,
    /// `rx.cmd_ring[i].refill`, boxed so it can be pinned (vio(4)'s ticks).
    refill: [MBox<Timeout>; 2],
    /// `tx.ifq`, set once the interface's queues exist.
    ifq: OnceStatic<&'static Ifqueue>,
    /// `rx.ifiq`.
    ifiq: OnceStatic<&'static Ifiqueue>,
    /// `bpf`: the queue's own tap (attached with its own vector only).
    bpf: BpfTap,
    /// `intr`: the queue's vector (0 when the queues share the only one).
    intr: u32,
}

/// The interrupt cookies the attach establishes: `sc_ih` and each queue's `ih`.
#[derive(Default)]
pub struct VmxIntrs {
    /// `sc_ih`.
    ev: Option<PciEstablished>,
    /// The queues' `ih`, with an interrupt map only.
    q: Option<MArray<Option<PciEstablished>>>,
}

/// `struct vmxnet3_softc`: built at the attach's end and leaked.
pub struct VmxCore {
    /// `sc_arpcom`, leaked with the core.
    ac: &'static Arpcom,
    /// `sc_media`.
    media: Ifmedia,
    /// The two BARs.
    regs: VmxRegs,
    /// `sc_intrmap`: with MSI-X and spare vectors only; owned (the C never destroys it).
    intrmap: Option<Intrmap>,
    /// \[`IPL_NET`\] `sc_ds`, `sc_mcast`, `sc_rss`.
    shared: Mutexed<VmxShared>,
    /// The queues' `ts` then `rs`, one block: written before the core is built.
    qshared: DmaBuf,
    /// `sc_q`, `sc_nqueues` long.
    queues: MArray<VmxQueue>,
    /// `sc_ih` and the queues' `ih`, owned (never disestablished: vmx(4) has no detach).
    #[allow(dead_code, reason = "held for the device's life, as the C's cookies")]
    intrs: Mutexed<VmxIntrs>,
    /// The handles `vmxnet3_stop`'s `intr_barrier` waits on: each queue's vector with an
    /// interrupt map, else the only one; lent from `intrs` at the core's build so the stop
    /// takes no lock.
    #[cfg(target_arch = "aarch64")]
    barrier: [Option<IntrHandle>; VMX_MAX_QUEUES],
    /// The reinitialisation a queue error asks for, run on `systq` (bug 1210): fixed on
    /// the core once it is leaked.
    reinit: Task,
}

impl VmxCore {
    /// `sc_arpcom.ac_if`.
    pub fn ifp(&self) -> &'static Ifnet {
        &self.ac.ac_if
    }

    /// `sc_nqueues`.
    pub fn nqueues(&self) -> usize {
        self.queues.len()
    }

    /// Queue `i`'s `struct vmxnet3_txq_shared`'s member at `off`.
    fn ts_read<T: sysdefs::base::pod::AbiPod>(&self, i: usize, off: usize) -> T {
        self.qshared.read::<T>(i * QS + off)
    }

    /// Queue `i`'s `struct vmxnet3_rxq_shared`'s member at `off`.
    fn rs_read<T: sysdefs::base::pod::AbiPod>(&self, i: usize, off: usize) -> T {
        self.qshared.read::<T>((self.nqueues() + i) * QS + off)
    }
}

/// vmx(4)'s node softc: the core once built, the interrupt cookies while the attach runs.
pub struct Vmx {
    /// The core, set at the attach's end.
    core: OnceStatic<&'static VmxCore>,
    /// The cookies the attach established, moved into the core when it is built.
    ih: Mutexed<VmxIntrs>,
}

impl Vmx {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, VmxIntrs { ev: None, q: None }),
        }
    }

    /// The core, once the attach has built it.
    pub fn core(&self) -> Option<&'static VmxCore> {
        self.core.get().copied()
    }
}

impl Default for Vmx {
    fn default() -> Self {
        Self::new()
    }
}

/// A queue vector's argument: the node's softc and the queue.
struct VmxVec {
    /// The node's softc (a [`Vmx`]).
    sc: AnyArc,
    /// The queue.
    q: usize,
}

/// A refill timeout's argument: the core, the queue and the ring (`ring`).
struct VmxRefill {
    /// The core.
    sc: &'static VmxCore,
    /// The queue.
    q: usize,
    /// `ring->rid`.
    rid: usize,
}

/// vmx(4)'s `cfattach` (`vmx_ca`) and `cfdriver` (`vmx_cd`).
pub struct VmxDriver;

/// vmx(4).
pub static VMX: Typed<VmxDriver> = Typed::NEW;

/// `vmx_cd.cd_devs`.
static VMX_UNITS: UnitTable = UnitTable::new();

/// The core behind a node's softc handle.
fn vmx_core(arg: &AnyArc) -> Option<&'static VmxCore> {
    arg.downcast_ref::<Vmx>().and_then(Vmx::core)
}

/// `vmxnet3_match`.
pub fn vmxnet3_match(pa: &PciArgs) -> i32 {
    pci_matchbyid(pa, &VMX_DEVICES)
}

/// A name for `evcount(9)`, which keeps it: a copy never freed (`q->intrname`).
fn vmx_intr_name(args: fmt::Arguments<'_>) -> &'static str {
    let mut buf = [0u8; 16];
    let n = snprintf(&mut buf, args).min(buf.len() - 1);
    let Some(b) = MBox::new(M_DEVBUF, M_WAITOK, buf) else {
        kpanic(format_args!("vmx: malloc(M_WAITOK) failed"));
    };
    let b: &'static [u8; 16] = MBox::leak(b);
    core::str::from_utf8(&b[..n]).unwrap_or("vmx")
}

/// The handler the event vector (or the only vector) runs: `vmxnet3_intr`,
/// `vmxnet3_intr_event` or `vmxnet3_intr_intx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VmxIsr {
    /// `vmxnet3_intr`: one vector for the events and queue 0.
    Intr,
    /// `vmxnet3_intr_event`: the event vector of a device whose queues have their own.
    Event,
    /// `vmxnet3_intr_intx`: a shared line, the status register read first.
    Intx,
}

/// `vmxnet3_attach`.
#[allow(
    clippy::too_many_lines,
    reason = "the C's attach, one sequence of steps each printing its own failure"
)]
pub fn vmxnet3_attach(dev: &DevRef, psc: &Vmx, pa: &PciArgs) {
    let pc = pa.pc;

    let memtype = pci_mapreg_type(pc, pa.tag, VMX_BAR0);
    let Ok(bar0) = vmx_map(pa, VMX_BAR0, memtype) else {
        printf(format_args!(": failed to map BAR0\n"));
        return;
    };
    let memtype = pci_mapreg_type(pc, pa.tag, VMX_BAR1);
    let Ok(bar1) = vmx_map(pa, VMX_BAR1, memtype) else {
        printf(format_args!(": failed to map BAR1\n"));
        return;
    };
    let regs = VmxRegs { bar0, bar1 };

    // Vmxnet3 Revision Report and Selection
    let ver = regs.read_bar1(VMXNET3_BAR1_VRRS);
    let vrrs = if ver & 0x2 != 0 {
        2
    } else if ver & 0x1 != 0 {
        1
    } else {
        printf(format_args!(": unsupported hardware version 0x{ver:x}\n"));
        return;
    };
    regs.write_bar1(VMXNET3_BAR1_VRRS, vrrs);

    // UPT Version Report and Selection
    let ver = regs.read_bar1(VMXNET3_BAR1_UVRS);
    if ver & 0x1 == 0 {
        printf(format_args!(": incompatible UPT version 0x{ver:x}\n"));
        return;
    }
    regs.write_bar1(VMXNET3_BAR1_UVRS, 1);

    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };

    regs.write_cmd(VMXNET3_CMD_GET_INTRCFG);
    let intrcfg = regs.read_bar1(VMXNET3_BAR1_CMD);
    let Some((ih, isr, intrmap)) = vmx_intr_map(pa, intrcfg, dev.unit() as u32) else {
        printf(format_args!(": failed to map interrupt\n"));
        return;
    };
    let nqueues = intrmap.as_ref().map_or(1, |im| im.count() as usize);
    let intrstr = pc.intr_string(ih);
    let Some(cookie) = vmx_establish_event(dev, pc, ih, isr) else {
        printf(format_args!(
            ": unable to establish interrupt handler at {intrstr}\n"
        ));
        return;
    };
    psc.ih.lock().ev = Some(cookie);
    printf(format_args!(": {intrstr}"));

    // The queues' vectors, vector 0 being the events'.
    let mut vecs = [0u32; VMX_MAX_QUEUES];
    if let Some(im) = &intrmap {
        let Some(mut cookies) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |_| None) else {
            kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
        };
        let mut failed = false;
        for (i, slot) in cookies.iter_mut().enumerate() {
            let vec = i as u32 + 1;
            let Some(qih) = pc.intr_map_msix(pa, vec) else {
                printf(format_args!(", failed to map interrupt {vec}\n"));
                failed = true;
                break;
            };
            let name = vmx_intr_name(format_args!("{}:{i}", dev.xname()));
            let Some(c) = vmx_establish_queue(dev, pc, qih, im.cpu(i as u32), i, name) else {
                printf(format_args!(": unable to establish interrupt {vec}\n"));
                failed = true;
                break;
            };
            *slot = Some(c);
            vecs[i] = vec;
        }
        psc.ih.lock().q = Some(cookies);
        if failed {
            return;
        }
    }

    let Ok(dma) = vmxnet3_dma_init(&regs, dmat, nqueues, &vecs[..nqueues], intrmap.is_some())
    else {
        printf(format_args!(": failed to setup DMA\n"));
        return;
    };

    printf(format_args!(
        ", {nqueues} queue{}",
        if nqueues > 1 { "s" } else { "" }
    ));

    regs.write_cmd(VMXNET3_CMD_GET_MACL);
    let macl = regs.read_bar1(VMXNET3_BAR1_CMD);
    regs.write_cmd(VMXNET3_CMD_GET_MACH);
    let mach = regs.read_bar1(VMXNET3_BAR1_CMD);
    let enaddr = vmx_enaddr(macl, mach);

    regs.write_bar1(VMXNET3_BAR1_MACL, macl);
    regs.write_bar1(VMXNET3_BAR1_MACH, mach);
    printf(format_args!(", address {}\n", Str(&ether_sprintf(&enaddr))));

    vmx_attach_interface(dev, psc, regs, vrrs, intrmap, dma, &vecs[..nqueues], enaddr);
}

/// The station address `GET_MACL` and `GET_MACH` answer, low byte first.
fn vmx_enaddr(macl: u32, mach: u32) -> [u8; ETHER_ADDR_LEN] {
    let l = macl.to_le_bytes();
    let h = mach.to_le_bytes();
    [l[0], l[1], l[2], l[3], h[0], h[1]]
}

/// The interrupt `vmxnet3_attach`'s switch on `VMXNET3_CMD_GET_INTRCFG` maps: MSI-X vector
/// 0 (with an interrupt map when there are spare vectors for the queues), else MSI, else
/// INTx, each case falling through to the next as the C's; `None` when none maps, or when
/// the device has MSI-X vectors but vector 0 does not map (bug 1200). `unit` is the
/// device's, for the interrupt map.
fn vmx_intr_map(
    pa: &PciArgs,
    intrcfg: u32,
    unit: u32,
) -> Option<(PciIntr, VmxIsr, Option<Intrmap>)> {
    let pc = pa.pc;
    let ty = intrcfg & VMXNET3_INTRCFG_TYPE_MASK;
    if ty == VMXNET3_INTRCFG_TYPE_AUTO || ty == VMXNET3_INTRCFG_TYPE_MSIX {
        let msix = pci_intr_msix_count(pa);
        if msix > 0 {
            // Vector 0 must map: the C goes on with `ih` unset (bug 1200).
            let ih = pc.intr_map_msix(pa, 0)?;
            // are there spares for tx/rx qs?
            let msix = msix - 1;
            if msix == 0 {
                return Some((ih, VmxIsr::Intr, None));
            }
            let im = intrmap_create(
                unit,
                msix as u32,
                VMX_MAX_QUEUES.min(IF_MAX_VECTORS) as u32,
                INTRMAP_POWEROF2,
            );
            return Some((ih, VmxIsr::Event, Some(im)));
        }
        // FALLTHROUGH
    }
    if ty != VMXNET3_INTRCFG_TYPE_INTX
        && let Some(ih) = pc.intr_map_msi(pa)
    {
        return Some((ih, VmxIsr::Intr, None));
    }
    // FALLTHROUGH
    pc.intr_map(pa).map(|ih| (ih, VmxIsr::Intx, None))
}

/// `pci_intr_establish(pa->pa_pc, ih, IPL_NET | IPL_MPSAFE, isr, sc, self->dv_xname)`.
#[cfg(target_arch = "aarch64")]
fn vmx_establish_event(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    isr: VmxIsr,
) -> Option<PciEstablished> {
    let f = match isr {
        VmxIsr::Intr => vmxnet3_intr as fn(&AnyArc, &InIrq) -> i32,
        VmxIsr::Event => vmxnet3_intr_event,
        VmxIsr::Intx => vmxnet3_intr_intx,
    };
    let name = vmx_intr_name(format_args!("{}", dev.xname()));
    let h = IntrHandler::Shared(f, dev.softc().clone());
    pc.intr_establish(ih, IPL_NET | IPL_MPSAFE, None, h, name)
}

/// Interrupts are established on arm64 only until N10.
#[cfg(not(target_arch = "aarch64"))]
fn vmx_establish_event(
    _dev: &DevRef,
    _pc: PciChipsetRef,
    _ih: PciIntr,
    _isr: VmxIsr,
) -> Option<PciEstablished> {
    None
}

/// `pci_intr_establish_cpu(pa->pa_pc, ih, IPL_NET | IPL_MPSAFE, intrmap_cpu(sc->sc_intrmap,
/// i), vmxnet3_intr_queue, q, q->intrname)`.
#[cfg(target_arch = "aarch64")]
fn vmx_establish_queue(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    cpu: usize,
    q: usize,
    name: &'static str,
) -> Option<PciEstablished> {
    let Some(arg) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        VmxVec {
            sc: dev.softc().clone(),
            q,
        },
    ) else {
        kpanic(format_args!("{}: malloc(M_WAITOK) failed", dev.xname()));
    };
    let h = IntrHandler::Shared(vmxnet3_intr_queue, MArc::erase(arg));
    pc.intr_establish(ih, IPL_NET | IPL_MPSAFE, Some(cpu), h, name)
}

/// Interrupts are established on arm64 only until N10.
#[cfg(not(target_arch = "aarch64"))]
fn vmx_establish_queue(
    _dev: &DevRef,
    _pc: PciChipsetRef,
    _ih: PciIntr,
    _cpu: usize,
    _q: usize,
    _name: &'static str,
) -> Option<PciEstablished> {
    None
}

/// `pci_mapreg_map(pa, reg, memtype, 0, ..)`.
#[cfg(target_arch = "aarch64")]
fn vmx_map(pa: &PciArgs, reg: i32, memtype: Pcireg) -> Result<Mmio<Untyped>, Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map::<Untyped>(
        pa,
        reg,
        memtype,
        hal::dev::mmio::DevCache::Device,
        0,
    )
    .map(|(m, _)| m)
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn vmx_map(_pa: &PciArgs, _reg: i32, _memtype: Pcireg) -> Result<Mmio<Untyped>, Errno> {
    Err(Errno::ENXIO)
}

/// What `vmxnet3_dma_init` made: the shared memory and each queue's rings.
pub struct VmxDma {
    /// `sc_ds`, `sc_mcast`, `sc_rss`.
    shared: VmxShared,
    /// The queues' `ts` and `rs`.
    qshared: DmaBuf,
    /// Each queue's transmit and receive halves.
    queues: MArray<Option<(VmxTxq, VmxRxq)>>,
}

/// `vmxnet3_dma_allocmem(sc, size, align, &pa)`: zeroed DMA memory, not waiting.
fn vmxnet3_dma_allocmem(dmat: DmaRef, size: usize, align: usize) -> Result<DmaBuf, Errno> {
    DmaBuf::alloc(
        dmat.memory(),
        &DmaReq {
            size,
            align,
            nowait: true,
            zero: true,
            dma64: true,
            ..DmaReq::default()
        },
    )
}

/// `vmx_dmamem_alloc(sc, vdm, size, align)`: a ring's zeroed DMA memory, waiting for it.
fn vmx_dmamem_alloc(dmat: DmaRef, size: usize, align: usize) -> Result<DmaBuf, Errno> {
    DmaBuf::alloc(
        dmat.memory(),
        &DmaReq {
            size,
            align,
            zero: true,
            dma64: true,
            ..DmaReq::default()
        },
    )
}

/// `n` maps of `bus_dmamap_create(sc->sc_dmat, size, nsegs, maxsegsz, 0, BUS_DMA_NOWAIT |
/// BUS_DMA_64BIT, ..)`.
fn vmx_maps(
    dmat: DmaRef,
    n: u32,
    size: u32,
    nsegs: u32,
    maxsegsz: u32,
) -> Result<MArray<MbufMap>, Errno> {
    let req = MapReq {
        size: size as usize,
        nsegments: nsegs as usize,
        maxsegsz: maxsegsz as usize,
        boundary: 0,
        nowait: true,
        allocnow: false,
        dma64: true,
    };
    let Some(mut maps) = MArray::new(M_DEVBUF, M_WAITOK, n as usize, |_| None) else {
        return Err(Errno::ENOMEM);
    };
    for slot in maps.iter_mut() {
        *slot = Some(MbufMap::create(dmat, &req)?);
    }
    MArray::new(M_DEVBUF, M_WAITOK, n as usize, |i| match maps[i].take() {
        Some(m) => m,
        None => kpanic(format_args!("vmx: map {i} missing")),
    })
    .ok_or(Errno::ENOMEM)
}

/// `vmxnet3_alloc_txring(sc, queue, intr)`: the transmit rings and maps of queue `queue`,
/// and its `struct vmxnet3_txq_shared`.
fn vmxnet3_alloc_txring(
    dmat: DmaRef,
    qshared: &mut DmaBuf,
    queue: usize,
    intr: u32,
) -> Result<VmxTxq, Errno> {
    let cmd = vmx_dmamem_alloc(dmat, NTXDESC as usize * DESC, 512)?;
    let comp = vmx_dmamem_alloc(dmat, NTXCOMPDESC as usize * DESC, 512)?;
    let maps = vmx_maps(dmat, NTXDESC, MAXMCLBYTES as u32, NTXSEGS, VMXNET3_TX_LEN_M)?;

    let ts = Vmxnet3TxqShared {
        npending: 0,
        intr_threshold: 1,
        cmd_ring: cmd.seg().addr,
        cmd_ring_len: NTXDESC,
        comp_ring: comp.seg().addr,
        comp_ring_len: NTXCOMPDESC,
        driver_data: !0,
        driver_data_len: 0,
        intr_idx: intr as u8,
        stopped: 1,
        error: 0,
        ..Vmxnet3TxqShared::ZERO
    };
    qshared.write(queue * QS, ts);

    Ok(VmxTxq {
        cmd,
        maps,
        cmd_gen: 0,
        prod: 0,
        cons: 0,
        comp,
        next: 0,
        comp_gen: 0,
    })
}

/// `vmxnet3_alloc_rxring(sc, queue, intr)`: the receive rings and maps of queue `queue`,
/// and its `struct vmxnet3_rxq_shared` (at `rs`).
fn vmxnet3_alloc_rxring(
    dmat: DmaRef,
    qshared: &mut DmaBuf,
    rs: usize,
    intr: u32,
) -> Result<VmxRxq, Errno> {
    let cmd0 = vmx_dmamem_alloc(dmat, NRXDESC as usize * DESC, 512)?;
    let cmd1 = vmx_dmamem_alloc(dmat, NRXDESC as usize * DESC, 512)?;
    let comp = vmx_dmamem_alloc(dmat, NRXCOMPDESC as usize * DESC, 512)?;
    let maps0 = vmx_maps(dmat, NRXDESC, JUMBO_LEN, 1, JUMBO_LEN)?;
    let maps1 = vmx_maps(dmat, NRXDESC, JUMBO_LEN, 1, JUMBO_LEN)?;

    let shared = Vmxnet3RxqShared {
        cmd_ring: [cmd0.seg().addr, cmd1.seg().addr],
        cmd_ring_len: [NRXDESC, NRXDESC],
        comp_ring: comp.seg().addr,
        comp_ring_len: NRXCOMPDESC,
        driver_data: !0,
        driver_data_len: 0,
        intr_idx: intr as u8,
        stopped: 1,
        error: 0,
        ..Vmxnet3RxqShared::ZERO
    };
    qshared.write(rs, shared);

    let ring = |cmd, maps| VmxRxRing {
        cmd,
        maps,
        rxr: IfRxring::default(),
        fill: 0,
        cmd_gen: 0,
    };
    Ok(VmxRxq {
        rings: [ring(cmd0, maps0), ring(cmd1, maps1)],
        comp,
        next: 0,
        comp_gen: 0,
        pkt: None,
        discard: false,
    })
}

/// `vmxnet3_dma_init`: the queue-shared block, each queue's rings, the multicast table, the
/// driver-shared structure and, with several queues, the RSS configuration; the device told
/// where the driver-shared structure is. `vecs` are the queues' vectors.
fn vmxnet3_dma_init(
    regs: &VmxRegs,
    dmat: DmaRef,
    nqueues: usize,
    vecs: &[u32],
    intrmap: bool,
) -> Result<VmxDma, Errno> {
    let qs_len = nqueues * 2 * QS;
    let mut qshared = vmxnet3_dma_allocmem(dmat, qs_len, VMXNET3_DMADESC_ALIGN as usize)?;

    let Some(mut queues) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |_| None) else {
        return Err(Errno::ENOMEM);
    };
    for (queue, slot) in queues.iter_mut().enumerate() {
        let intr = vecs.get(queue).copied().unwrap_or(0);
        let tx = vmxnet3_alloc_txring(dmat, &mut qshared, queue, intr)?;
        let rx = vmxnet3_alloc_rxring(dmat, &mut qshared, (nqueues + queue) * QS, intr)?;
        *slot = Some((tx, rx));
    }

    let mcast = vmxnet3_dma_allocmem(dmat, VMX_MCAST_LEN, 32)?;
    let mut dsb = vmxnet3_dma_allocmem(dmat, size_of::<Vmxnet3DriverShared>(), 8)?;

    // XXX FreeBSD version uses following values (does the device behavior depend on
    // them?): major = __FreeBSD_version / 100000, minor, release_code and rev.
    let (major, minor, release_code, rev) = (0u32, 0u32, 0u32, 0u32);
    let mut ds = Vmxnet3DriverShared {
        magic: VMXNET3_REV1_MAGIC,
        version: VMXNET3_DRIVER_VERSION,
        // __LP64__
        guest: release_code << 30
            | rev << 22
            | major << 14
            | minor << 6
            | VMXNET3_GOS_FREEBSD
            | VMXNET3_GOS_64BIT,
        vmxnet3_revision: 1,
        upt_version: 1,
        upt_features: UPT1_F_CSUM,
        driver_data: !0,
        driver_data_len: 0,
        queue_shared: qshared.seg().addr,
        queue_shared_len: qs_len as u32,
        mtu: VMXNET3_MAX_MTU,
        ntxqueue: nqueues as u8,
        nrxqueue: nqueues as u8,
        mcast_table: mcast.seg().addr,
        automask: 1,
        nintr: 1 + if intrmap { nqueues as u8 } else { 0 },
        evintr: 0,
        ictrl: VMXNET3_ICTRL_DISABLE_ALL,
        ..Vmxnet3DriverShared::ZERO
    };
    if NVLAN > 0 {
        ds.upt_features |= UPT1_F_VLAN;
    }
    for level in ds.modlevel.iter_mut().take(usize::from(ds.nintr)) {
        *level = UPT1_IMOD_ADAPTIVE;
    }

    let mut rss = None;
    if nqueues > 1 {
        // The C writes through a NULL allocation (bug 1201).
        let mut rb = vmxnet3_dma_allocmem(dmat, size_of::<Vmxnet3Upt1RssConf>(), 8)?;
        let mut rsscfg = Vmxnet3Upt1RssConf {
            hash_type: UPT1_RSS_HASH_TYPE_TCP_IPV4
                | UPT1_RSS_HASH_TYPE_IPV4
                | UPT1_RSS_HASH_TYPE_TCP_IPV6
                | UPT1_RSS_HASH_TYPE_IPV6,
            hash_func: UPT1_RSS_HASH_FUNC_TOEPLITZ,
            hash_key_size: UPT1_RSS_MAX_KEY_SIZE as u16,
            ind_table_size: UPT1_RSS_MAX_IND_TABLE_SIZE as u16,
            ..Vmxnet3Upt1RssConf::ZERO
        };
        stoeplitz_to_key(&mut rsscfg.hash_key);
        for (i, e) in rsscfg.ind_table.iter_mut().enumerate() {
            *e = (i % nqueues) as u8;
        }
        rb.write(0, rsscfg);

        ds.upt_features |= UPT1_F_RSS;
        ds.rss.version = 1;
        ds.rss.len = size_of::<Vmxnet3Upt1RssConf>() as u32;
        ds.rss.paddr = rb.seg().addr;
        rss = Some(rb);
    }
    dsb.write(0, ds);

    let ds_pa = dsb.seg().addr;
    regs.write_bar1(VMXNET3_BAR1_DSL, ds_pa as u32);
    regs.write_bar1(VMXNET3_BAR1_DSH, (ds_pa >> 32) as u32);
    Ok(VmxDma {
        shared: VmxShared {
            ds: dsb,
            mcast,
            rss,
        },
        qshared,
        queues,
    })
}

/// The core, built from what the attach made and leaked; each refill timeout set to fill
/// its ring (`timeout_set(&ring->refill, vmxnet3_rxfill_tick, ring)`).
fn vmx_core_new(
    regs: VmxRegs,
    intrmap: Option<Intrmap>,
    mut dma: VmxDma,
    vecs: &[u32],
    intrs: VmxIntrs,
) -> &'static VmxCore {
    let Some(acb) = MBox::new(M_DEVBUF, M_WAITOK, Arpcom::new()) else {
        kpanic(format_args!("vmx: malloc(M_WAITOK) failed"));
    };
    let ac: &'static Arpcom = MBox::leak(acb);

    let nqueues = dma.queues.len();
    let Some(queues) = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |i| {
        let Some((tx, rx)) = dma.queues[i].take() else {
            kpanic(format_args!("vmxnet3_attach: queue {i} missing"));
        };
        VmxQueue {
            tx: Mutexed::new(IPL_NET, tx),
            rx: Mutexed::new(IPL_NET, rx),
            refill: [vmx_timeout(), vmx_timeout()],
            ifq: OnceStatic::new(),
            ifiq: OnceStatic::new(),
            bpf: BpfTap::new(),
            intr: vecs.get(i).copied().unwrap_or(0),
        }
    }) else {
        kpanic(format_args!("vmx: malloc(M_WAITOK) failed"));
    };
    #[cfg(target_arch = "aarch64")]
    let barrier = vmx_barrier_handles(&intrs);
    let Some(core) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        VmxCore {
            ac,
            media: Ifmedia::new(),
            regs,
            intrmap,
            shared: Mutexed::new(IPL_NET, dma.shared),
            qshared: dma.qshared,
            queues,
            intrs: Mutexed::new(IPL_NET, intrs),
            #[cfg(target_arch = "aarch64")]
            barrier,
            reinit: Task::unset(),
        },
    ) else {
        kpanic(format_args!("vmx: malloc(M_WAITOK) failed"));
    };
    let sc: &'static VmxCore = MBox::leak(core);
    sc.reinit.set_ref(vmxnet3_reinit, sc);

    for (i, q) in sc.queues.iter().enumerate() {
        for (rid, t) in q.refill.iter().enumerate() {
            let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, VmxRefill { sc, q: i, rid }) else {
                kpanic(format_args!("vmx: malloc(M_WAITOK) failed"));
            };
            t.set_shared(vmxnet3_rxfill_tick, MArc::erase(arg), KCLOCK_NONE, 0);
        }
    }
    sc
}

/// The rest of `vmxnet3_attach` once the address is printed: the core built and leaked,
/// the interface set up and attached, its queues tied to the core's.
#[allow(
    clippy::too_many_arguments,
    reason = "the attach's state, handed over once to build the core"
)]
fn vmx_attach_interface(
    dev: &DevRef,
    psc: &Vmx,
    regs: VmxRegs,
    vrrs: u32,
    intrmap: Option<Intrmap>,
    dma: VmxDma,
    vecs: &[u32],
    enaddr: [u8; ETHER_ADDR_LEN],
) {
    let upt_features = dma
        .shared
        .ds_read::<u64>(offset_of!(Vmxnet3DriverShared, upt_features));
    let nqueues = dma.queues.len();
    let intrs = core::mem::take(&mut *psc.ih.lock());
    let sc = vmx_core_new(regs, intrmap, dma, vecs, intrs);
    let ac = sc.ac;
    let ifp = sc.ifp();
    ac.ac_enaddr.set(enaddr);

    ifp.if_xname.set(*dev.xname_bytes());
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!("vmxnet3_attach: an interface with a driver"));
    }
    ifp.if_flags
        .set(IFF_BROADCAST | IFF_MULTICAST | IFF_SIMPLEX);
    let mut xflags = IFXF_MPSAFE | IFXF_MBUF_64BIT;
    ifp.if_hardmtu.set(VMXNET3_MAX_MTU);
    let mut caps = IFCAP_VLAN_MTU;

    if upt_features & UPT1_F_CSUM != 0 {
        caps |= IFCAP_CSUM_TCPv4 | IFCAP_CSUM_UDPv4;
        caps |= IFCAP_CSUM_TCPv6 | IFCAP_CSUM_UDPv6;
    }

    caps |= IFCAP_TSOv4 | IFCAP_TSOv6;

    if vrrs == 2 {
        xflags |= IFXF_LRO;
        caps |= IFCAP_LRO;
    }

    if NVLAN > 0 && upt_features & UPT1_F_VLAN != 0 {
        caps |= IFCAP_VLAN_HWTAGGING;
    }
    ifp.if_xflags.set(xflags);
    ifp.if_capabilities.set(caps);

    // ifq_init_maxlen(&ifp->if_snd, NTXDESC) before if_attach.
    ifp.if_snd_maxlen.set(NTXDESC);

    ifmedia_init(&sc.media, IFM_IMASK, sc);
    ifmedia_add(&sc.media, IFM_ETHER | IFM_AUTO, 0, 0);
    ifmedia_add(&sc.media, IFM_ETHER | IFM_10G_T | IFM_FDX, 0, 0);
    ifmedia_add(&sc.media, IFM_ETHER | IFM_10G_T, 0, 0);
    ifmedia_add(&sc.media, IFM_ETHER | IFM_1000_T | IFM_FDX, 0, 0);
    ifmedia_add(&sc.media, IFM_ETHER | IFM_1000_T, 0, 0);
    ifmedia_set(&sc.media, IFM_ETHER | IFM_AUTO);

    if_attach(ifp);
    ether_ifattach(ac);
    vmxnet3_link_state(sc);

    if_attach_queues(ifp, nqueues as u32);
    if_attach_iqueues(ifp, nqueues as u32);

    for (i, q) in sc.queues.iter().enumerate() {
        let ifq: &'static Ifqueue = ifp.ifq(i as u32);
        let ifiq: &'static Ifiqueue = ifp.ifiq(i as u32);
        let _ = q.ifq.set(ifq);
        let _ = q.ifiq.set(ifiq);

        if sc.intrmap.is_some() {
            // `q->intrname`, which bpf(4) copies.
            let mut name = [0u8; 16];
            let n = snprintf(&mut name, format_args!("{}:{i}", dev.xname())).min(15);
            drop(bpfxattach(
                &q.bpf,
                &name[..n],
                ifp,
                DLT_EN10MB,
                ETHER_HDR_LEN as u32,
            ));
            ifiq.ifiq_bpfp.set(Some(&q.bpf));
        }
    }

    let _ = psc.core.set(sc);
}

/// A refill timeout, unset until the core is built (`timeout_set` in the C's
/// `vmxnet3_alloc_rxring`).
fn vmx_timeout() -> MBox<Timeout> {
    let Some(t) = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()) else {
        kpanic(format_args!("vmx: malloc(M_WAITOK) failed"));
    };
    t
}

/// `vmxnet3_txinit`: queue `q`'s transmit rings emptied, the indices and generations reset.
fn vmxnet3_txinit(q: &VmxQueue) {
    let mut g = q.tx.lock();
    let ring = &mut *g;
    ring.cons = 0;
    ring.prod = 0;
    ring.cmd_gen = VMX_TX_GEN;
    ring.next = 0;
    ring.comp_gen = VMX_TXC_GEN;
    let len = ring.cmd.len();
    ring.cmd.zero(0, len);
    ring.cmd.sync(0, len, DmaSync::PREWRITE);
    let len = ring.comp.len();
    ring.comp.zero(0, len);
    ring.comp.sync(0, len, DmaSync::PREREAD);
    drop(g);

    if let Some(&ifq) = q.ifq.get() {
        ifq_clr_oactive(ifq);
    }
}

/// `vmxnet3_rxfill_tick`: the refill timeout, which fills the ring unless its lock is held.
fn vmxnet3_rxfill_tick(arg: &AnyArc) {
    let Some(r) = arg.downcast_ref::<VmxRefill>() else {
        return;
    };
    let Some(q) = r.sc.queues.get(r.q) else {
        return;
    };
    let Some(mut g) = q.rx.try_lock() else {
        return;
    };
    vmxnet3_rxfill(r.sc, r.q, &mut g.rings[r.rid], r.rid);
}

/// `vmxnet3_rxfill(ring)`: the free slots of ring `rid` of queue `qi` given buffers, the
/// device told where the ring now ends when it asks to be. Under the queue's receive lock.
fn vmxnet3_rxfill(sc: &VmxCore, qi: usize, ring: &mut VmxRxRing, rid: usize) {
    // Second ring just contains packet bodies.
    let btype = if rid == 1 {
        VMXNET3_BTYPE_BODY
    } else {
        VMXNET3_BTYPE_HEAD
    };
    let ty = (btype << VMXNET3_RX_BTYPE_S).to_le();

    let mut slots = if_rxr_get(&mut ring.rxr, NRXDESC);
    if slots == 0 {
        return;
    }

    let mut prod = ring.fill;
    let mut rgen = ring.cmd_gen;
    let rlen = ring.cmd.len();

    ring.cmd.sync(0, rlen, DmaSync::POSTWRITE);

    loop {
        let map = &mut ring.maps[prod as usize];
        kassert!(!map.is_loaded());

        let Some(m) = m_clget_hdr(M_DONTWAIT, JUMBO_LEN) else {
            break;
        };
        m.m_len().set(JUMBO_LEN);
        m.m_pkthdr().len.set(JUMBO_LEN as i32);
        m_adj(&m, ETHER_ALIGN as i32);
        let len = m.m_pkthdr().len.get() as u32;

        if map.load(m, Dir::FromDevice, true).is_err() {
            kpanic(format_args!("load mbuf"));
        }
        map.sync(DmaSync::PREREAD);
        let addr = map.segs().first().map_or(0, |s| s.addr);

        let off = prod as usize * DESC;
        ring.cmd
            .write::<u64>(off + offset_of!(Vmxnet3Rxdesc, rx_addr), addr.to_le());
        ring.cmd
            .sync(0, rlen, DmaSync::PREWRITE | DmaSync::POSTWRITE);
        ring.cmd.write::<u32>(
            off + offset_of!(Vmxnet3Rxdesc, rx_word2),
            ((len & VMXNET3_RX_LEN_M).to_le() << VMXNET3_RX_LEN_S) | ty | rgen,
        );

        prod += 1;
        if prod == NRXDESC {
            prod = 0;
            rgen ^= VMX_RX_GEN;
        }
        slots -= 1;
        if slots == 0 {
            break;
        }
    }

    ring.cmd.sync(0, rlen, DmaSync::PREWRITE);

    if_rxr_put(&mut ring.rxr, slots);

    ring.fill = prod;
    ring.cmd_gen = rgen;

    if if_rxr_inuse(&ring.rxr) == 0
        && let Some(q) = sc.queues.get(qi)
    {
        q.refill[rid].as_pin().add(1);
    }

    if sc.rs_read::<u8>(qi, offset_of!(Vmxnet3RxqShared, update_rxhead)) != 0 {
        let rxh = if rid == 0 {
            vmxnet3_bar0_rxh1(qi as u32)
        } else {
            vmxnet3_bar0_rxh2(qi as u32)
        };
        sc.regs.write_bar0(rxh, prod);
    }
}

/// `vmxnet3_rxinit`: queue `qi`'s receive rings emptied and filled, the completion ring
/// reset.
fn vmxnet3_rxinit(sc: &VmxCore, qi: usize, q: &VmxQueue) {
    let mut g = q.rx.lock();
    for (rid, ring) in g.rings.iter_mut().enumerate() {
        if_rxr_init(&mut ring.rxr, 2, NRXDESC - 1);
        ring.fill = 0;
        ring.cmd_gen = VMX_RX_GEN;

        let len = ring.cmd.len();
        ring.cmd.zero(0, len);
        ring.cmd.sync(0, len, DmaSync::PREWRITE);

        vmxnet3_rxfill(sc, qi, ring, rid);
    }

    g.next = 0;
    g.comp_gen = VMX_RXC_GEN;
    g.pkt = None;
    g.discard = false;

    let len = g.comp.len();
    g.comp.zero(0, len);
    g.comp.sync(0, len, DmaSync::PREREAD);
}

/// `vmxnet3_txstop`: queue `q`'s transmit buffers freed, its send queue purged.
fn vmxnet3_txstop(q: &VmxQueue) {
    let mut g = q.tx.lock();
    let ring = &mut *g;
    ring.comp.sync(0, ring.comp.len(), DmaSync::POSTREAD);
    ring.cmd.sync(0, ring.cmd.len(), DmaSync::POSTWRITE);

    for map in ring.maps.iter_mut() {
        drop(map.unload());
    }
    drop(g);

    if let Some(&ifq) = q.ifq.get() {
        let _ = ifq_purge(ifq);
        ifq_clr_oactive(ifq);
    }
}

/// `vmxnet3_rxstop`: queue `q`'s receive buffers freed, each map unloaded before its mbuf
/// is freed (bug 1202), the refill timeouts deleted.
fn vmxnet3_rxstop(q: &VmxQueue) {
    let mut g = q.rx.lock();
    let rx = &mut *g;
    rx.comp.sync(0, rx.comp.len(), DmaSync::POSTREAD);

    for (ring, refill) in rx.rings.iter_mut().zip(q.refill.iter()) {
        ring.cmd.sync(0, ring.cmd.len(), DmaSync::POSTWRITE);
        let _ = refill.del();
        for map in ring.maps.iter_mut() {
            drop(map.unload());
        }
    }
}

/// `vmxnet3_link_state`: the link and its speed as the device reports them.
pub fn vmxnet3_link_state(sc: &VmxCore) {
    let ifp = sc.ifp();

    sc.regs.write_cmd(VMXNET3_CMD_GET_LINK);
    let x = sc.regs.read_bar1(VMXNET3_BAR1_CMD);
    let speed = x >> 16;
    let link = if x & 1 != 0 {
        ifp.if_baudrate.set(if_mbps(u64::from(speed)));
        LINK_STATE_UP
    } else {
        LINK_STATE_DOWN
    };

    if ifp.if_link_state.get() != link {
        ifp.if_link_state.set(link);
        if_link_state_change(ifp);
    }
}

/// `vmxnet3_enable_intr(sc, irq)`.
fn vmxnet3_enable_intr(sc: &VmxCore, irq: u32) {
    sc.regs.write_bar0(vmxnet3_bar0_imask(irq), 0);
}

/// `vmxnet3_disable_intr(sc, irq)`.
fn vmxnet3_disable_intr(sc: &VmxCore, irq: u32) {
    sc.regs.write_bar0(vmxnet3_bar0_imask(irq), 1);
}

/// The offset of `ds->ictrl`.
const DS_ICTRL: usize = offset_of!(Vmxnet3DriverShared, ictrl);

/// `vmxnet3_enable_all_intrs`.
fn vmxnet3_enable_all_intrs(sc: &VmxCore) {
    {
        let mut sh = sc.shared.lock();
        let ictrl = sh.ds_read::<u32>(DS_ICTRL);
        sh.ds_write::<u32>(DS_ICTRL, ictrl & !VMXNET3_ICTRL_DISABLE_ALL);
    }
    vmxnet3_enable_intr(sc, 0);
    if sc.intrmap.is_some() {
        for q in sc.queues.iter() {
            vmxnet3_enable_intr(sc, q.intr);
        }
    }
}

/// `vmxnet3_disable_all_intrs`.
fn vmxnet3_disable_all_intrs(sc: &VmxCore) {
    {
        let mut sh = sc.shared.lock();
        let ictrl = sh.ds_read::<u32>(DS_ICTRL);
        sh.ds_write::<u32>(DS_ICTRL, ictrl | VMXNET3_ICTRL_DISABLE_ALL);
    }
    vmxnet3_disable_intr(sc, 0);
    if sc.intrmap.is_some() {
        for q in sc.queues.iter() {
            vmxnet3_disable_intr(sc, q.intr);
        }
    }
}

/// `sc->sc_ds->event`, read under the shared lock.
fn vmx_event(sc: &VmxCore) -> u32 {
    sc.shared
        .lock()
        .ds_read::<u32>(offset_of!(Vmxnet3DriverShared, event))
}

/// `vmxnet3_intr_intx`: a shared line, the device's status register read first.
#[cfg(target_arch = "aarch64")]
fn vmxnet3_intr_intx(arg: &AnyArc, irq: &InIrq) -> i32 {
    let Some(sc) = vmx_core(arg) else {
        return 0;
    };
    if sc.regs.read_bar1(VMXNET3_BAR1_INTR) == 0 {
        return 0;
    }
    vmxnet3_intr(arg, irq)
}

/// `vmxnet3_intr`: the events, then queue 0's completions.
#[cfg(target_arch = "aarch64")]
fn vmxnet3_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    let Some(sc) = vmx_core(arg) else {
        return 0;
    };
    vmx_intr(sc)
}

/// `vmxnet3_intr`'s body.
fn vmx_intr(sc: &'static VmxCore) -> i32 {
    let ifp = sc.ifp();

    if vmx_event(sc) != 0 {
        kernel_lock();
        vmxnet3_evintr(sc);
        kernel_unlock();
    }

    if ifp.if_flags.get() & IFF_RUNNING != 0
        && let Some(q) = sc.queues.first()
    {
        vmxnet3_rxintr(sc, 0);
        vmxnet3_txintr(q);
        vmxnet3_enable_intr(sc, 0);
    }

    1
}

/// `vmxnet3_intr_event`: the event vector of a device whose queues have their own.
#[cfg(target_arch = "aarch64")]
fn vmxnet3_intr_event(arg: &AnyArc, _irq: &InIrq) -> i32 {
    let Some(sc) = vmx_core(arg) else {
        return 0;
    };

    if vmx_event(sc) != 0 {
        kernel_lock();
        vmxnet3_evintr(sc);
        kernel_unlock();
    }

    vmxnet3_enable_intr(sc, 0);
    1
}

/// `vmxnet3_intr_queue`: a queue's own vector.
#[cfg(target_arch = "aarch64")]
fn vmxnet3_intr_queue(arg: &AnyArc, _irq: &InIrq) -> i32 {
    let Some(v) = arg.downcast_ref::<VmxVec>() else {
        return 0;
    };
    let Some(sc) = vmx_core(&v.sc) else {
        return 0;
    };
    let Some(q) = sc.queues.get(v.q) else {
        return 0;
    };

    vmxnet3_rxintr(sc, v.q);
    vmxnet3_txintr(q);
    vmxnet3_enable_intr(sc, q.intr);

    1
}

/// `vmxnet3_evintr`: the events the device posted, cleared and handled. Under the kernel
/// lock.
fn vmxnet3_evintr(sc: &'static VmxCore) {
    let ifp = sc.ifp();
    let event = vmx_event(sc);
    let xname = Str(&ifp.if_xname.get());

    // Clear events.
    sc.regs.write_bar1(VMXNET3_BAR1_EVENT, event);

    // Link state change?
    if event & VMXNET3_EVENT_LINK != 0 {
        vmxnet3_link_state(sc);
    }

    // Queue error?
    if event & (VMXNET3_EVENT_TQERROR | VMXNET3_EVENT_RQERROR) != 0 {
        sc.regs.write_cmd(VMXNET3_CMD_GET_STATUS);

        if sc.ts_read::<u8>(0, offset_of!(Vmxnet3TxqShared, stopped)) != 0 {
            printf(format_args!(
                "{xname}: TX error 0x{:x}\n",
                sc.ts_read::<u32>(0, offset_of!(Vmxnet3TxqShared, error))
            ));
        }
        if sc.rs_read::<u8>(0, offset_of!(Vmxnet3RxqShared, stopped)) != 0 {
            printf(format_args!(
                "{xname}: RX error 0x{:x}\n",
                sc.rs_read::<u32>(0, offset_of!(Vmxnet3RxqShared, error))
            ));
        }
        // The C reinitialises here, whose `vmxnet3_stop` waits on the queues' vectors from
        // this interrupt (bug 1210): the work goes to `systq`, which runs it with the kernel
        // lock as this handler holds it.
        let _ = task_add(&SYSTQ, Pin::static_ref(&sc.reinit));
    }

    if event & VMXNET3_EVENT_DIC != 0 {
        printf(format_args!(
            "{xname}: device implementation change event\n"
        ));
    }
    if event & VMXNET3_EVENT_DEBUG != 0 {
        printf(format_args!("{xname}: debug event\n"));
    }
}

/// The reinitialisation `vmxnet3_evintr` queues on a queue error: `vmxnet3_init` at
/// `IPL_NET`, as the C's runs in the interrupt, with the kernel lock `systq` holds. An
/// interface stopped since the event (an ioctl between the interrupt and the task) stays
/// stopped, as if the C's reinitialisation had run before that ioctl.
fn vmxnet3_reinit(target: &'static (dyn Any + Send + Sync)) {
    let Some(sc) = target.downcast_ref::<VmxCore>() else {
        return;
    };
    let _s = splraise(IPL_NET);
    if sc.ifp().if_flags.get() & IFF_RUNNING != 0 {
        let _ = vmxnet3_init(sc);
    }
}

/// `vmxnet3_txintr`: the packets the device has sent freed, the send queue restarted when
/// it was full.
fn vmxnet3_txintr(q: &VmxQueue) {
    let mut done = false;
    {
        let mut g = q.tx.lock();
        let ring = &mut *g;
        let prod = ring.prod;
        let mut cons = ring.cons;

        if cons == prod {
            return;
        }

        let mut next = ring.next;
        let mut rgen = ring.comp_gen;
        let clen = ring.comp.len();

        ring.comp.sync(0, clen, DmaSync::POSTREAD);

        loop {
            let off = next as usize * DESC;
            let word3 = ring
                .comp
                .read::<u32>(off + offset_of!(Vmxnet3Txcompdesc, txc_word3));
            if word3 & VMX_TXC_GEN != rgen {
                break;
            }
            let word0 = ring
                .comp
                .read::<u32>(off + offset_of!(Vmxnet3Txcompdesc, txc_word0));

            next += 1;
            if next == NTXCOMPDESC {
                next = 0;
                rgen ^= VMX_TXC_GEN;
            }

            let m = ring.maps[cons as usize].unload();
            kassert!(m.is_some());
            drop(m);

            cons = (u32::from_le(word0) >> VMXNET3_TXC_EOPIDX_S) & VMXNET3_TXC_EOPIDX_M;
            cons += 1;
            done = true;
            cons %= NTXDESC;
            if cons == prod {
                break;
            }
        }

        ring.comp.sync(0, clen, DmaSync::PREREAD);

        ring.next = next;
        ring.comp_gen = rgen;
        ring.cons = cons;
    }

    if done
        && let Some(&ifq) = q.ifq.get()
        && ifq_is_oactive(ifq)
    {
        ifq_restart(ifq);
    }
}

/// One completed buffer added to the packet `pkt` is building (`sendmp`, `lastmp`): the
/// first starts it, the others lose their packet header and follow the last.
fn vmx_rx_append(pkt: &mut Option<RxPkt>, mut m: MbufBox) {
    let len = m.m_len().get();
    match pkt {
        None => {
            let mut chain = MChainBuilder::new();
            chain.push(m);
            *pkt = Some(RxPkt { chain, len });
        }
        Some(p) => {
            m_removehdr(&mut m);
            p.chain.push(m);
            p.len += len;
        }
    }
}

/// `vmxnet3_rxintr`: the completed buffers made packets and given to the stack, then the
/// rings that gave buffers filled again.
fn vmxnet3_rxintr(sc: &VmxCore, qi: usize) {
    let Some(q) = sc.queues.get(qi) else {
        return;
    };
    let ifp = sc.ifp();
    let mut ml = MbufList::new();
    let mut done = [0u32; 2];
    let nqueues = sc.nqueues() as u32;

    {
        let mut g = q.rx.lock();
        let rx = &mut *g;
        let mut next = rx.next;
        let mut rgen = rx.comp_gen;
        let clen = rx.comp.len();

        rx.comp.sync(0, clen, DmaSync::POSTREAD);

        loop {
            let off = next as usize * DESC;
            let word3 = rx
                .comp
                .read::<u32>(off + offset_of!(Vmxnet3Rxcompdesc, rxc_word3));
            if word3 & VMX_RXC_GEN != rgen {
                break;
            }
            let rxcd: Vmxnet3Rxcompdesc = rx.comp.read(off);

            next += 1;
            if next == NRXCOMPDESC {
                next = 0;
                rgen ^= VMX_RXC_GEN;
            }

            let idx = u32::from_le((rxcd.rxc_word0 >> VMXNET3_RXC_IDX_S) & VMXNET3_RXC_IDX_M);
            let qid = u32::from_le((rxcd.rxc_word0 >> VMXNET3_RXC_QID_S) & VMXNET3_RXC_QID_M);
            let rid = usize::from(qid >= nqueues);

            let eop = rxcd.rxc_word0 & VMXNET3_RXC_EOP != 0;

            // A slot past the ring or one that holds no buffer is the device's error, not
            // a buffer to take (the C indexes `ring->m[idx]` with what the device wrote and
            // asserts the buffer is there; bug 1211): the packet being built goes with it,
            // and so does the rest of it, up to its end.
            let Some(map) = rx.rings[rid]
                .maps
                .get_mut(idx as usize)
                .filter(|map| map.is_loaded())
            else {
                ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
                rx.pkt = None;
                rx.discard = !eop;
                continue;
            };
            map.sync(DmaSync::POSTREAD);
            let Some(m) = map.unload() else {
                kpanic(format_args!("vmxnet3_rxintr: slot {idx} empty"));
            };

            done[rid] += 1;

            // A length past the buffer the descriptor offered is the device's error too
            // (the C sets it as `m_len` and reads past the cluster; bug 1211): the buffer
            // was taken, its slot is filled again, the packet being built goes with it, and
            // so does the rest of it.
            let len = u32::from_le((rxcd.rxc_word2 >> VMXNET3_RXC_LEN_S) & VMXNET3_RXC_LEN_M);
            if len > m.m_len().get() {
                ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
                drop(m);
                rx.pkt = None;
                rx.discard = !eop;
                continue;
            }

            // The rest of a packet a bad completion cut: its buffers are taken and freed,
            // up to its end.
            if rx.discard {
                drop(m);
                rx.discard = !eop;
                continue;
            }

            // A receive descriptor of type 4 which is flagged as start of packet, contains
            // the number of TCP segment of an LRO packet.
            if u32::from_le((rxcd.rxc_word3 & VMXNET3_RXC_TYPE_M) >> VMXNET3_RXC_TYPE_S) == 4
                && rxcd.rxc_word0 & VMXNET3_RXC_SOP != 0
            {
                m.m_pkthdr()
                    .ph_mss
                    .set(u32::from_le(rxcd.rxc_word1 & VMXNET3_RXC_SEG_CNT_M) as u16);
            }

            m.m_len().set(len);

            vmx_rx_append(&mut rx.pkt, m);

            if !eop {
                continue;
            }

            // End of Packet

            let Some(p) = rx.pkt.take() else {
                continue;
            };

            if u32::from_le(rxcd.rxc_word2 & VMXNET3_RXC_ERROR) != 0 {
                ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
                drop(p);
                continue;
            }

            if p.len < VMXNET3_MIN_MTU {
                drop(p);
                continue;
            }

            let Some(m0) = p.chain.into_head() else {
                continue;
            };
            let ph = m0.m_pkthdr();
            ph.len.set(p.len as i32);

            if (u32::from_le(rxcd.rxc_word0) >> VMXNET3_RXC_RSSTYPE_S) & VMXNET3_RXC_RSSTYPE_M
                != VMXNET3_RXC_RSSTYPE_NONE
            {
                ph.ph_flowid.set(u32::from_le(rxcd.rxc_word1) as u16);
                ph.csum_flags.set(ph.csum_flags.get() | M_FLOWID);
            }

            vmxnet3_rx_offload(&rxcd, &m0);
            ml_enqueue(&mut ml, m0);
        }

        rx.comp.sync(0, clen, DmaSync::PREREAD);

        rx.next = next;
        rx.comp_gen = rgen;
    }

    if done == [0, 0] {
        return;
    }

    let livelocked = match q.ifiq.get() {
        Some(&ifiq) => ifiq_input(ifiq, &mut ml),
        None => false,
    };

    vmx_rx_put(sc, qi, &mut q.rx.lock(), done, livelocked);
}

/// `vmxnet3_rxintr`'s end, under the queue's receive lock: each ring that gave `done`
/// buffers takes them back and is filled again. The C gives the packets to the stack at
/// the first ring that gave buffers (the second's call finds the list empty and answers
/// 0) and applies `livelocked` to that ring outside its mutex; here the answer is applied
/// to the same ring under the lock (bug 1203).
fn vmx_rx_put(sc: &VmxCore, qi: usize, rx: &mut VmxRxq, done: [u32; 2], livelocked: bool) {
    let first = usize::from(done[0] == 0);
    for (rid, ring) in rx.rings.iter_mut().enumerate() {
        if done[rid] == 0 {
            continue;
        }
        if livelocked && rid == first {
            if_rxr_livelocked(&mut ring.rxr);
        }
        if_rxr_put(&mut ring.rxr, done[rid]);
        vmxnet3_rxfill(sc, qi, ring, rid);
    }
}

/// `vmxnet3_iff`: the receive mode and the multicast filter as the interface's flags and
/// multicast list ask.
fn vmxnet3_iff(sc: &VmxCore) {
    let ifp = sc.ifp();
    let ac = sc.ac;

    let mut sh = sc.shared.lock();
    sh.ds_write::<u16>(offset_of!(Vmxnet3DriverShared, mcast_tablelen), 0);
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_ALLMULTI);

    // Always accept broadcast frames.
    // Always accept frames destined to our station address.
    let mut mode = VMXNET3_RXMODE_BCAST | VMXNET3_RXMODE_UCAST;

    if ifp.if_flags.get() & IFF_PROMISC != 0
        || ac.ac_multirangecnt.get() > 0
        || ac.ac_multicnt.get() > 682
    {
        ifp.if_flags.set(ifp.if_flags.get() | IFF_ALLMULTI);
        mode |= VMXNET3_RXMODE_ALLMULTI | VMXNET3_RXMODE_MCAST;
        if ifp.if_flags.get() & IFF_PROMISC != 0 {
            mode |= VMXNET3_RXMODE_PROMISC;
        }
    } else {
        let mut p = 0;
        for enm in ac.multiaddrs().iter() {
            sh.mcast.copy_in(p, &enm.enm_addrlo);
            p += ETHER_ADDR_LEN;
        }

        if ac.ac_multicnt.get() > 0 {
            mode |= VMXNET3_RXMODE_MCAST;
            sh.ds_write::<u16>(offset_of!(Vmxnet3DriverShared, mcast_tablelen), p as u16);
        }
    }

    sc.regs.write_cmd(VMXNET3_CMD_SET_FILTER);
    sh.ds_write::<u32>(offset_of!(Vmxnet3DriverShared, rxmode), mode);
    sc.regs.write_cmd(VMXNET3_CMD_SET_RXMODE);
}

/// `vmxnet3_rx_offload`: the device's checksum and LRO answers as the packet's flags.
pub fn vmxnet3_rx_offload(rxcd: &Vmxnet3Rxcompdesc, m: &Mbuf) {
    let ph = m.m_pkthdr();

    // VLAN Offload

    if NVLAN > 0 && rxcd.rxc_word2 & VMXNET3_RXC_VLAN != 0 {
        m.m_flags().set(m.flags() | M_VLANTAG);
        ph.ether_vtag.set(u32::from_le(
            (rxcd.rxc_word2 >> VMXNET3_RXC_VLANTAG_S) & VMXNET3_RXC_VLANTAG_M,
        ) as u16);
    }

    // Checksum Offload

    if rxcd.rxc_word0 & VMXNET3_RXC_NOCSUM != 0 {
        return;
    }

    if rxcd.rxc_word3 & VMXNET3_RXC_IPV4 != 0 && rxcd.rxc_word3 & VMXNET3_RXC_IPSUM_OK != 0 {
        ph.csum_flags.set(ph.csum_flags.get() | M_IPV4_CSUM_IN_OK);
    }

    if rxcd.rxc_word3 & VMXNET3_RXC_FRAGMENT != 0 {
        return;
    }

    if rxcd.rxc_word3 & VMXNET3_RXC_CSUM_OK != 0 {
        if rxcd.rxc_word3 & VMXNET3_RXC_TCP != 0 {
            ph.csum_flags.set(ph.csum_flags.get() | M_TCP_CSUM_IN_OK);
        } else if rxcd.rxc_word3 & VMXNET3_RXC_UDP != 0 {
            ph.csum_flags.set(ph.csum_flags.get() | M_UDP_CSUM_IN_OK);
        }
    }

    // TCP Large Receive Offload

    let pkts = u32::from(ph.ph_mss.get());
    ph.ph_mss.set(0);

    if pkts > 1 {
        let mut ext = EtherExtracted::new();
        ether_extract_headers(m, &mut ext);

        let mut paylen = ext.iplen;
        if ext.ip4.is_some() || ext.ip6.is_some() {
            paylen = paylen.wrapping_sub(ext.iphlen);
        }

        if ext.tcp.is_some() {
            paylen = paylen.wrapping_sub(ext.tcphlen);
            tcpstat_inc(TcpstatCounters::TcpsInhwlro);
            tcpstat_add(TcpstatCounters::TcpsInpktlro, u64::from(pkts));
        } else {
            tcpstat_inc(TcpstatCounters::TcpsInbadlro);
        }

        // If we gonna forward this packet, we have to mark it as TSO, set a correct mss,
        // and recalculate the TCP checksum.
        if ext.tcp.is_some() && paylen >= pkts {
            ph.csum_flags.set(ph.csum_flags.get() | M_TCP_TSO);
            ph.ph_mss.set((paylen / pkts) as u16);
        }
        if ext.tcp.is_some() && ph.csum_flags.get() & M_TCP_CSUM_IN_OK != 0 {
            ph.csum_flags.set(ph.csum_flags.get() | M_TCP_CSUM_OUT);
        }
    }
}

/// `vmxnet3_stop`: the interface down, the device disabled, the vectors waited for, every
/// buffer freed.
pub fn vmxnet3_stop(sc: &VmxCore) {
    let ifp = sc.ifp();

    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);
    ifp.if_timer.set(0);

    vmxnet3_disable_all_intrs(sc);

    sc.regs.write_cmd(VMXNET3_CMD_DISABLE);

    vmx_intr_barriers(sc);

    for q in sc.queues.iter() {
        vmxnet3_txstop(q);
    }
    for q in sc.queues.iter() {
        vmxnet3_rxstop(q);
    }
}

/// The handles `vmxnet3_stop` waits on: each queue's vector with an interrupt map, else
/// the only one (`intr_barrier(q->ih)` or `intr_barrier(sc->sc_ih)`).
#[cfg(target_arch = "aarch64")]
fn vmx_barrier_handles(intrs: &VmxIntrs) -> [Option<IntrHandle>; VMX_MAX_QUEUES] {
    let mut h = [None; VMX_MAX_QUEUES];
    match &intrs.q {
        Some(q) => {
            for (slot, e) in h.iter_mut().zip(q.iter()) {
                *slot = e.as_ref().map(PciEstablished::handle);
            }
        }
        None => h[0] = intrs.ev.as_ref().map(PciEstablished::handle),
    }
    h
}

/// `intr_barrier` of each queue's vector, or of the only one.
#[cfg(target_arch = "aarch64")]
fn vmx_intr_barriers(sc: &VmxCore) {
    for &ih in sc.barrier.iter().flatten() {
        intr_barrier_wait(intr_barrier_target(ih));
    }
}

/// No interrupt is established before N10 off arm64: nothing to wait for.
#[cfg(not(target_arch = "aarch64"))]
fn vmx_intr_barriers(_sc: &VmxCore) {}

/// `vmxnet3_reset`: the C defines it; its only call, in `vmxnet3_init`, is `#if 0`.
#[allow(dead_code, reason = "the C's vmxnet3_init calls it under #if 0")]
fn vmxnet3_reset(sc: &VmxCore) {
    sc.regs.write_cmd(VMXNET3_CMD_RESET);
}

/// `vmxnet4_set_features`: tells the device whether to do LRO (the C's name).
pub fn vmxnet4_set_features(sc: &VmxCore) {
    let ifp = sc.ifp();
    let off = offset_of!(Vmxnet3DriverShared, upt_features);

    let mut sh = sc.shared.lock();
    let f = sh.ds_read::<u64>(off);
    // TCP Large Receive Offload
    if ifp.if_xflags.get() & IFXF_LRO != 0 {
        sh.ds_write::<u64>(off, f | UPT1_F_LRO);
    } else {
        sh.ds_write::<u64>(off, f & !UPT1_F_LRO);
    }
    sc.regs.write_cmd(VMXNET3_CMD_SET_FEATURE);
}

/// `vmxnet3_init`: the interface stopped, its rings reset and filled, the device enabled.
pub fn vmxnet3_init(sc: &VmxCore) -> Result<(), Errno> {
    let ifp = sc.ifp();

    // Cancel pending I/O and free all RX/TX buffers.
    vmxnet3_stop(sc);

    // #if 0: Put controller into known state (vmxnet3_reset(sc)).

    for q in sc.queues.iter() {
        vmxnet3_txinit(q);
    }
    for (i, q) in sc.queues.iter().enumerate() {
        vmxnet3_rxinit(sc, i, q);
    }

    for queue in 0..sc.nqueues() as u32 {
        sc.regs.write_bar0(vmxnet3_bar0_rxh1(queue), 0);
        sc.regs.write_bar0(vmxnet3_bar0_rxh2(queue), 0);
    }

    sc.regs.write_cmd(VMXNET3_CMD_ENABLE);
    if sc.regs.read_bar1(VMXNET3_BAR1_CMD) != 0 {
        printf(format_args!(
            "{}: failed to initialize\n",
            Str(&ifp.if_xname.get())
        ));
        vmxnet3_stop(sc);
        return Err(Errno::EIO);
    }

    vmxnet4_set_features(sc);

    // Program promiscuous mode and multicast filters.
    vmxnet3_iff(sc);

    vmxnet3_enable_all_intrs(sc);

    vmxnet3_link_state(sc);

    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);

    Ok(())
}

/// The ring name `snprintf(.., "%u", i)` makes.
fn vmx_ring_name(i: usize) -> [u8; 16] {
    let mut name = [0u8; 16];
    let _ = snprintf(&mut name, format_args!("{i}"));
    name
}

/// `vmx_rxr_info`: `SIOCGIFRXR`, the first receive ring of each queue.
fn vmx_rxr_info(sc: &VmxCore, ifri: usize) -> Result<(), Errno> {
    let n = sc.nqueues();
    let ifrs = MArray::new(M_TEMP, M_WAITOK | hal::mem::malloc::M_CANFAIL, n, |i| {
        IfRxringInfo {
            ifr_name: vmx_ring_name(i),
            ifr_size: JUMBO_LEN,
            ifr_info: sc.queues[i].rx.lock().rings[0].rxr,
        }
    })
    .ok_or(Errno::ENOMEM)?;

    if_rxr_info_ioctl(ifri, n as u32, &ifrs)
}

/// `vmxnet3_ioctl`, at `splnet`.
fn vmxnet3_ioctl(
    sc: &VmxCore,
    ifp: &'static Ifnet,
    cmd: u64,
    data: &mut [u8],
) -> Result<(), Errno> {
    let _s = splraise(IPL_NET);
    let mut error = Ok(());

    match cmd {
        SIOCSIFADDR => {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            if ifp.if_flags.get() & IFF_RUNNING == 0 {
                error = vmxnet3_init(sc);
            }
        }
        SIOCSIFFLAGS => {
            if ifp.if_flags.get() & IFF_UP != 0 {
                if ifp.if_flags.get() & IFF_RUNNING != 0 {
                    error = Err(Errno::ENETRESET);
                } else {
                    error = vmxnet3_init(sc);
                }
            } else if ifp.if_flags.get() & IFF_RUNNING != 0 {
                vmxnet3_stop(sc);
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

                vmxnet4_set_features(sc);
            }
        }
        SIOCSIFMEDIA | SIOCGIFMEDIA => {
            error = ifmedia_ioctl(ifp, data, &sc.media, cmd);
        }
        SIOCGIFRXR => {
            let ifr = hal::mem::pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
            error = vmx_rxr_info(sc, ifr.ifr_data() as usize);
        }
        _ => {
            error = ether_ioctl(ifp, sc.ac, cmd, data);
        }
    }

    if error == Err(Errno::ENETRESET) {
        if ifp.if_flags.get() & IFF_RUNNING != 0 {
            vmxnet3_iff(sc);
        }
        error = Ok(());
    }

    error
}

/// `vmx_load_mbuf`: `m` loaded in `map`, defragmented once when it has too many segments;
/// the mbuf back on failure.
#[allow(
    clippy::result_large_err,
    reason = "the packet goes back to vmxnet3_start, which frees it and counts the error"
)]
fn vmx_load_mbuf(map: &mut MbufMap, m: MbufBox) -> Result<(), MbufBox> {
    match map.load(m, Dir::ToDevice, true) {
        Ok(()) => Ok(()),
        Err((mut m, Errno::EFBIG)) => {
            if m_defrag(&mut m, M_DONTWAIT).is_err() {
                return Err(m);
            }
            map.load(m, Dir::ToDevice, true).map_err(|(m, _)| m)
        }
        Err((m, _)) => Err(m),
    }
}

/// The counters `vmxnet3_tx_offload` adds to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxStat {
    /// Nothing counted.
    None,
    /// `tcps_outbadtso`.
    BadTso,
    /// `tcps_outpkttso` by this many.
    Tso(u64),
}

/// What `vmxnet3_tx_offload` adds to the start-of-packet descriptor's words, and the
/// counters it adds to once the packet is on the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxOffload {
    /// `sop->tx_word2 |= ..`.
    word2: u32,
    /// `sop->tx_word3 |= ..`.
    word3: u32,
    /// The counters.
    stat: TxStat,
}

impl TxOffload {
    /// Nothing to offload.
    const NONE: Self = Self {
        word2: 0,
        word3: 0,
        stat: TxStat::None,
    };

    /// The counters added to, once the packet is loaded (where the C counts them).
    fn count(self) {
        match self.stat {
            TxStat::None => {}
            TxStat::BadTso => tcpstat_inc(TcpstatCounters::TcpsOutbadtso),
            TxStat::Tso(n) => tcpstat_add(TcpstatCounters::TcpsOutpkttso, n),
        }
    }
}

/// `ext.ip4->ip_sum = 0` at packet offset `off`: in the buffer that holds it when it can be
/// written, else through `m_copyback`.
fn vmx_zero_ip_sum(m: &mut Mbuf, off: i32) {
    if let Some((b, at)) = m_getptr_mut(m, off)
        && let Some(d) = b.data_mut()
        && let Some(w) = d.get_mut(at as usize..at as usize + 2)
    {
        w.fill(0);
        return;
    }
    let _ = m_copyback(m, off, &[0, 0], M_DONTWAIT);
}

/// `vmxnet3_tx_offload(sop, m)`: the checksum and TSO words of the start-of-packet
/// descriptor for `m`, a TSO packet's IPv4 checksum zeroed (the device fills it). Before the
/// load (bug 1209); the counters are the caller's, after it.
pub fn vmxnet3_tx_offload(m: &mut Mbuf) -> TxOffload {
    let mut o = TxOffload::NONE;
    let csum_flags = m.m_pkthdr().csum_flags.get();

    // VLAN Offload

    if NVLAN > 0 && m.flags() & M_VLANTAG != 0 {
        o.word3 |= VMXNET3_TX_VTAG_MODE.to_le();
        o.word3 |= ((u32::from(m.m_pkthdr().ether_vtag.get()) & VMXNET3_TX_VLANTAG_M)
            << VMXNET3_TX_VLANTAG_S)
            .to_le();
    }

    // Checksum Offload

    if csum_flags & M_TCP_CSUM_OUT == 0 && csum_flags & M_UDP_CSUM_OUT == 0 {
        return o;
    }

    let mut ext = EtherExtracted::new();
    ether_extract_headers(m, &mut ext);

    let mut hdrlen = if ext.evh.is_some() {
        size_of::<EtherVlanHeader>() as u32
    } else {
        ETHER_HDR_LEN as u32
    };

    if ext.ip4.is_some() || ext.ip6.is_some() {
        hdrlen += ext.iphlen;
    }

    let mut offset = if ext.tcp.is_some() {
        hdrlen + TCPHDR_TH_SUM
    } else if ext.udp.is_some() {
        hdrlen + UDPHDR_UH_SUM
    } else {
        return o;
    };

    if csum_flags & M_TCP_TSO == 0 {
        hdrlen &= VMXNET3_TX_HLEN_M;
        offset &= VMXNET3_TX_OP_M;

        o.word3 |= (VMXNET3_OM_CSUM << VMXNET3_TX_OM_S).to_le();
        o.word3 |= (hdrlen << VMXNET3_TX_HLEN_S).to_le();
        o.word2 |= (offset << VMXNET3_TX_OP_S).to_le();

        return o;
    }

    // TCP Segmentation Offload

    let mss = u32::from(m.m_pkthdr().ph_mss.get());
    if ext.tcp.is_none() || mss == 0 {
        o.stat = TxStat::BadTso;
        return o;
    }

    if let Some(ip4) = ext.ip4 {
        vmx_zero_ip_sum(m, (ip4 + IP_IP_SUM) as i32);
    }

    hdrlen += ext.tcphlen;
    hdrlen &= VMXNET3_TX_HLEN_M;

    o.word3 |= (VMXNET3_OM_TSO << VMXNET3_TX_OM_S).to_le();
    o.word3 |= (hdrlen << VMXNET3_TX_HLEN_S).to_le();
    o.word2 |= (mss << VMXNET3_TX_OP_S).to_le();

    let len = m.m_pkthdr().len.get() as u32;
    o.stat = TxStat::Tso(u64::from(
        len.wrapping_sub(hdrlen).wrapping_add(mss - 1) / mss,
    ));
    o
}

/// The pullup `vmxnet3_start` makes before a TSO packet is loaded: headers for Ether, IP,
/// TCP including options must lay in the first mbuf. `None` when the pullup failed (the
/// packet is gone).
fn vmx_tso_pullup(m: MbufBox) -> Option<MbufBox> {
    // Usually our stack gets that right. To avoid packet parsing here, make a rough estimate
    // for simple IPv4. Cases seen in the wild contain only ether header in separate mbuf. To
    // support IPv6 with TCP options, move as much as possible into first mbuf. Realloc mbuf
    // before bus dma load.
    let hdrlen = (ETHER_HDR_LEN + IP_LEN + TCPHDR_LEN) as i32;
    let ph = m.m_pkthdr();
    if ph.csum_flags.get() & M_TCP_TSO == 0
        || m.m_len().get() as i32 >= hdrlen
        || hdrlen > ph.len.get()
    {
        return Some(m);
    }
    // m_pullup preserves alignment, reserve space
    let mut hdrlen = MHLEN as i32 - (m.data_raw().addr() & (size_of::<usize>() - 1)) as i32;
    if hdrlen > ph.len.get() {
        hdrlen = ph.len.get();
    }
    m_pullup(m, hdrlen)
}

/// `vmxnet3_start(ifq)`: the packets of queue `q`'s send queue put on its ring while it has
/// room for one more.
fn vmxnet3_start(sc: &VmxCore, q: &VmxQueue, ifq: &'static Ifqueue, queue: u32) {
    let ifp = sc.ifp();
    let mut g = q.tx.lock();
    let VmxTxq {
        cmd,
        maps,
        cmd_gen,
        prod: rprod,
        cons,
        ..
    } = &mut *g;

    let mut free = *cons;
    let mut prod = *rprod;
    if free <= prod {
        free += NTXDESC;
    }
    free -= prod;

    let clen = cmd.len();
    cmd.sync(0, clen, DmaSync::POSTWRITE);

    let mut rgen = *cmd_gen;
    let mut post = false;

    loop {
        if free <= NTXSEGS {
            break;
        }

        let Some(m) = ifq_dequeue(ifq) else {
            break;
        };

        let Some(mut m) = vmx_tso_pullup(m) else {
            ifq_inc_errors(ifq);
            continue;
        };

        let offload = vmxnet3_tx_offload(&mut m);

        let map = &mut maps[prod as usize];
        if let Err(m) = vmx_load_mbuf(map, m) {
            ifq_inc_errors(ifq);
            drop(m);
            continue;
        }
        offload.count();

        if let Some(m) = map.lent() {
            if ifp.if_bpf.is_set() {
                let _ = bpf_mtap_ether(&ifp.if_bpf, m, BPF_DIRECTION_OUT);
            }
            if q.bpf.is_set() {
                let _ = bpf_mtap_ether(&q.bpf, m, BPF_DIRECTION_OUT);
            }
        }

        map.sync(DmaSync::PREWRITE);

        let segs = map.segs();
        free -= segs.len() as u32;
        // set oactive here since txintr may be triggered in parallel
        if free <= NTXSEGS {
            ifq_set_oactive(ifq);
        }

        let mut dgen = rgen ^ VMX_TX_GEN;
        let sop = prod as usize * DESC;
        let mut sop_word2 = 0;
        let last = segs.len() - 1;
        for (i, seg) in segs.iter().enumerate() {
            let mut txd = Vmxnet3Txdesc {
                tx_addr: seg.addr.to_le(),
                tx_word2: ((seg.len as u32) << VMXNET3_TX_LEN_S).to_le() | dgen,
                tx_word3: 0,
            };
            if i == 0 {
                txd.tx_word2 |= offload.word2;
                txd.tx_word3 |= offload.word3;
                sop_word2 = txd.tx_word2;
            }
            if i == last {
                txd.tx_word3 |= (VMXNET3_TX_EOP | VMXNET3_TX_COMPREQ).to_le();
            }
            cmd.write(prod as usize * DESC, txd);

            prod += 1;
            if prod == NTXDESC {
                prod = 0;
                rgen ^= VMX_TX_GEN;
            }

            dgen = rgen;
        }

        *rprod = prod;
        // Change the ownership by flipping the "generation" bit
        cmd.sync(0, clen, DmaSync::PREWRITE | DmaSync::POSTWRITE);
        cmd.write::<u32>(
            sop + offset_of!(Vmxnet3Txdesc, tx_word2),
            sop_word2 ^ VMX_TX_GEN,
        );

        post = true;
    }

    cmd.sync(0, clen, DmaSync::PREWRITE);

    if !post {
        return;
    }

    *cmd_gen = rgen;

    sc.regs.write_bar0(vmxnet3_bar0_txh(queue), prod);
}

/// `vmxnet3_media_status`.
pub fn vmxnet3_media_status(sc: &VmxCore, ifmr: &mut Ifmediareq) {
    let ifp = sc.ifp();

    vmxnet3_link_state(sc);

    ifmr.ifm_status = IFM_AVALID;
    ifmr.ifm_active = IFM_ETHER;

    if ifp.if_link_state.get() != LINK_STATE_UP {
        return;
    }

    ifmr.ifm_status |= IFM_ACTIVE;

    if ifp.if_baudrate.get() >= if_gbps(10) {
        ifmr.ifm_active |= IFM_10G_T;
    }
}

impl NetDriver for VmxCore {
    /// `vmxnet3_start(ifq)`: the ring's queue.
    fn qstart(&self, ifq: &'static Ifqueue) {
        let i = ifq.idx();
        if let Some(q) = self.queues.get(i as usize) {
            vmxnet3_start(self, q, ifq, i);
        }
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        vmxnet3_ioctl(self, ifp, cmd, data)
    }

    fn has_watchdog(&self) -> bool {
        true
    }

    /// `vmxnet3_watchdog`.
    fn watchdog(&self, ifp: &'static Ifnet) {
        printf(format_args!(
            "{}: device timeout\n",
            Str(&ifp.if_xname.get())
        ));
        let _s = splraise(IPL_NET);
        let _ = vmxnet3_init(self);
    }
}

impl MediaCallbacks for VmxCore {
    /// `vmxnet3_media_change`.
    fn change(&self, _ifp: &'static Ifnet) -> Result<(), Errno> {
        Ok(())
    }

    fn status(&self, _ifp: &'static Ifnet, ifmr: &mut Ifmediareq) {
        vmxnet3_media_status(self, ifmr);
    }
}

impl Driver for VmxDriver {
    const NAME: &'static [u8] = b"vmx";
    const CLASS: Devclass = DV_IFNET;
    type Bus = Pci;
    type Softc = Vmx;
    fn units() -> &'static UnitTable {
        &VMX_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Vmx {
        Vmx::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        vmxnet3_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &Vmx, pa: &PciArgs) {
        vmxnet3_attach(dev, sc, pa);
    }
}

// notyet: vmx_dmamem_free; not compiled in C.

// NKSTAT > 0: vmx_kstat_rate, struct vmx_kstat_tpl, vmx_rx_kstat_tpl[], vmx_tx_kstat_tpl[],
// vmx_kstat_init, vmx_kstat_read, vmx_kstat_create, vmx_kstat_txstats and vmx_kstat_rxstats;
// kstat(4) is not configured.

const _: () = assert!(VMX_MAX_QUEUES == 8);
const _: () = assert!(VMX_MCAST_LEN == 4092);
const _: () = assert!(QS == 256 && size_of::<Vmxnet3RxqShared>() == QS);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of vmx(4): the device table and the generation bits; the offload words
    // `vmxnet3_tx_offload` and `vmxnet3_rx_offload` derive from real packets (bug 1209:
    // the counters are left to the caller); the receive chain; `vmxnet3_dma_init`'s shared
    // structures over a fake DMA tag and two mapped pages standing for the BARs (one queue,
    // and four with RSS, bug 1201); and a core built from them: the receive rings filled,
    // a completed packet harvested and its slot filled again, an error and a runt dropped,
    // the stop unloading every slot (bug 1202); a queue error reinitialising on `systq`,
    // not in the interrupt (1210); a bad slot index, an empty slot and a long length
    // counted as input errors (1211); the interrupt map's cases over `FakeChipset`
    // (1200) and the livelock applied to the first ring with work (1203). The
    // reference-backed test reads the constants out of `if_vmx.c` itself, where the C
    // keeps its private ones.

    use std::boxed::Box;

    use hal::dev::mmio::DevCache;
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::net::mbuf::M_TCP_TSO;
    use crate::testutil;
    use crate::vm::km::map_device;

    /// A buffer of `len` bytes of `fill` in a cluster, with its packet header.
    fn cluster(len: usize, fill: impl Fn(usize) -> u8) -> MbufBox {
        let mut m = m_clget_hdr(M_DONTWAIT, len.max(2048) as u32).expect("a cluster");
        m.m_len().set(len as u32);
        m.m_pkthdr().len.set(len as i32);
        let d = m.data_mut().expect("writable");
        for (i, b) in d.iter_mut().enumerate() {
            *b = fill(i);
        }
        m
    }

    /// An Ethernet frame with an IPv4 header (protocol `proto`, checksum 0x1234) and a
    /// transport header of `l4` bytes (TCP's with a data offset of 5 words), then 10 bytes.
    fn ipv4_packet(proto: u8, l4: usize) -> MbufBox {
        let iplen = 20 + l4 + 10;
        let len = ETHER_HDR_LEN + iplen;
        cluster(len, |i| match i {
            12 => 0x08,
            14 => 0x45,
            16 => (iplen >> 8) as u8,
            17 => iplen as u8,
            22 => 64,
            23 => proto,
            24 => 0x12,
            25 => 0x34,
            46 if proto == 6 => 0x50,
            _ => 0,
        })
    }

    #[test]
    fn the_device_table_has_the_vmxnet3() {
        assert_eq!(VMX_DEVICES.len(), 1);
        assert_eq!(VMX_DEVICES[0].pm_vid, 0x15ad);
        assert_eq!(VMX_DEVICES[0].pm_pid, 0x07b0);
    }

    #[test]
    fn the_generation_bits_are_the_descriptors_top_bits() {
        assert_eq!(VMX_TX_GEN, 1 << 14);
        assert_eq!(VMX_TXC_GEN, 1 << 31);
        assert_eq!(VMX_RX_GEN, 1 << 31);
        assert_eq!(VMX_RXC_GEN, 1 << 31);
        assert_eq!(NRXCOMPDESC, 2 * NRXDESC);
        assert_eq!(JUMBO_LEN, VMXNET3_RX_LEN_M);
        assert_eq!(size_of::<Vmxnet3Txdesc>(), DESC);
        assert_eq!(size_of::<Vmxnet3Rxcompdesc>(), DESC);
    }

    #[test]
    fn the_station_address_is_the_low_word_then_the_high() {
        assert_eq!(
            vmx_enaddr(0x5634_1200, 0xffff_9a78),
            [0x00, 0x12, 0x34, 0x56, 0x78, 0x9a]
        );
    }

    #[test]
    fn tcp_checksum_offload_names_the_header_and_the_checksum() {
        let _g = crate::net::if_::tests::setup();
        let mut m = ipv4_packet(6, 20);

        // Nothing asked: nothing set.
        assert_eq!(vmxnet3_tx_offload(&mut m), TxOffload::NONE);

        m.m_pkthdr().csum_flags.set(M_TCP_CSUM_OUT);
        let o = vmxnet3_tx_offload(&mut m);
        assert_eq!(o.word3, (VMXNET3_OM_CSUM << VMXNET3_TX_OM_S) | 34);
        assert_eq!(o.word2, 50 << VMXNET3_TX_OP_S);
        assert_eq!(o.stat, TxStat::None);
        // The IPv4 checksum is left alone without TSO.
        assert_eq!(&m.data()[24..26], &[0x12, 0x34]);
    }

    #[test]
    fn udp_checksum_offload_points_at_uh_sum() {
        let _g = crate::net::if_::tests::setup();
        let mut m = ipv4_packet(17, 8);
        m.m_pkthdr().csum_flags.set(M_UDP_CSUM_OUT);
        let o = vmxnet3_tx_offload(&mut m);
        assert_eq!(o.word3, (VMXNET3_OM_CSUM << VMXNET3_TX_OM_S) | 34);
        assert_eq!(o.word2, 40 << VMXNET3_TX_OP_S);
    }

    #[test]
    fn tso_gives_the_whole_header_the_mss_and_zeroes_the_ip_checksum_before_the_load() {
        // Bug 1209: the checksum is zeroed here, before the packet is loaded and synced;
        // the counters are returned, not counted.
        let _g = crate::net::if_::tests::setup();
        let mut m = ipv4_packet(6, 20);
        m.m_pkthdr().csum_flags.set(M_TCP_CSUM_OUT | M_TCP_TSO);
        m.m_pkthdr().ph_mss.set(5);
        let o = vmxnet3_tx_offload(&mut m);
        assert_eq!(o.word3, (VMXNET3_OM_TSO << VMXNET3_TX_OM_S) | 54);
        assert_eq!(o.word2, 5 << VMXNET3_TX_OP_S);
        // 64 bytes, 54 of headers: two segments of at most 5.
        assert_eq!(o.stat, TxStat::Tso(2));
        assert_eq!(&m.data()[24..26], &[0, 0]);

        // TSO without an mss is refused, the bad TSO counted by the caller.
        let mut m = ipv4_packet(6, 20);
        m.m_pkthdr().csum_flags.set(M_TCP_CSUM_OUT | M_TCP_TSO);
        let o = vmxnet3_tx_offload(&mut m);
        assert_eq!((o.word2, o.word3, o.stat), (0, 0, TxStat::BadTso));
        assert_eq!(&m.data()[24..26], &[0x12, 0x34]);
    }

    #[test]
    fn the_tso_pullup_moves_a_split_header_into_the_first_buffer() {
        let _g = crate::net::if_::tests::setup();
        // A 14-byte Ethernet header alone in the first buffer, the rest behind it.
        let whole = ipv4_packet(6, 20);
        let mut first = cluster(14, |i| whole.data()[i]);
        let mut rest = cluster(50, |i| whole.data()[14 + i]);
        m_removehdr(&mut rest);
        first.m_next.set(rest);
        first.m_pkthdr().len.set(64);
        first.m_pkthdr().csum_flags.set(M_TCP_TSO);
        let m = vmx_tso_pullup(first).expect("pulled up");
        assert!(m.m_len().get() >= 54);
        assert_eq!(m.m_pkthdr().len.get(), 64);
        assert_eq!(&m.data()[22..26], &[64, 6, 0x12, 0x34]);
        // Without TSO the packet is left as it is.
        let first = cluster(14, |_| 0);
        first.m_pkthdr().len.set(64);
        let m = vmx_tso_pullup(first).expect("kept");
        assert_eq!(m.m_len().get(), 14);
    }

    #[test]
    fn a_tagged_packet_asks_the_device_to_insert_its_tag() {
        // F1 (the user, 2026-12-17): NVLAN as GENERIC.
        let _g = crate::net::if_::tests::setup();
        let mut m = ipv4_packet(17, 8);
        m.m_flags().set(m.flags() | M_VLANTAG);
        m.m_pkthdr().ether_vtag.set(0x2064);
        // No checksum asked: the tag alone.
        let o = vmxnet3_tx_offload(&mut m);
        assert_eq!(
            o.word3,
            VMXNET3_TX_VTAG_MODE | (0x2064 << VMXNET3_TX_VLANTAG_S)
        );
        assert_eq!(o.word2, 0);
        // With the checksum, both.
        m.m_pkthdr().csum_flags.set(M_UDP_CSUM_OUT);
        let o = vmxnet3_tx_offload(&mut m);
        assert_eq!(
            o.word3,
            VMXNET3_TX_VTAG_MODE
                | (0x2064 << VMXNET3_TX_VLANTAG_S)
                | (VMXNET3_OM_CSUM << VMXNET3_TX_OM_S)
                | 34
        );
        assert_eq!(o.word2, 40 << VMXNET3_TX_OP_S);
    }

    #[test]
    fn a_tagged_completion_gives_the_packet_its_tag() {
        let _g = crate::net::if_::tests::setup();
        let m = ipv4_packet(6, 20);
        let mut rxcd = Vmxnet3Rxcompdesc {
            rxc_word0: VMXNET3_RXC_NOCSUM,
            ..Vmxnet3Rxcompdesc::default()
        };
        vmxnet3_rx_offload(&rxcd, &m);
        assert_eq!(m.flags() & M_VLANTAG, 0);
        // The tag is taken even when the device checked no checksum.
        rxcd.rxc_word2 = VMXNET3_RXC_VLAN | (0x0123 << VMXNET3_RXC_VLANTAG_S);
        vmxnet3_rx_offload(&rxcd, &m);
        assert_ne!(m.flags() & M_VLANTAG, 0);
        assert_eq!(m.m_pkthdr().ether_vtag.get(), 0x0123);
        assert_eq!(m.m_pkthdr().csum_flags.get(), 0);
    }

    #[test]
    fn receive_offload_reports_what_the_device_checked() {
        let _g = crate::net::if_::tests::setup();
        let m = ipv4_packet(6, 20);
        let ok = VMXNET3_RXC_IPV4 | VMXNET3_RXC_IPSUM_OK | VMXNET3_RXC_CSUM_OK | VMXNET3_RXC_TCP;

        let mut rxcd = Vmxnet3Rxcompdesc {
            rxc_word0: VMXNET3_RXC_NOCSUM,
            rxc_word3: ok,
            ..Vmxnet3Rxcompdesc::default()
        };
        vmxnet3_rx_offload(&rxcd, &m);
        assert_eq!(m.m_pkthdr().csum_flags.get(), 0);

        rxcd.rxc_word0 = 0;
        vmxnet3_rx_offload(&rxcd, &m);
        assert_eq!(
            m.m_pkthdr().csum_flags.get(),
            M_IPV4_CSUM_IN_OK | M_TCP_CSUM_IN_OK
        );

        // A fragment: the IP checksum only.
        m.m_pkthdr().csum_flags.set(0);
        rxcd.rxc_word3 = ok | VMXNET3_RXC_FRAGMENT;
        vmxnet3_rx_offload(&rxcd, &m);
        assert_eq!(m.m_pkthdr().csum_flags.get(), M_IPV4_CSUM_IN_OK);
    }

    #[test]
    fn an_lro_packet_becomes_tso_with_its_segment_size() {
        let _g = crate::net::if_::tests::setup();
        let m = ipv4_packet(6, 20);
        let rxcd = Vmxnet3Rxcompdesc {
            rxc_word3: VMXNET3_RXC_IPV4
                | VMXNET3_RXC_IPSUM_OK
                | VMXNET3_RXC_CSUM_OK
                | VMXNET3_RXC_TCP,
            ..Vmxnet3Rxcompdesc::default()
        };
        // Two segments of the 10-byte payload.
        m.m_pkthdr().ph_mss.set(2);
        vmxnet3_rx_offload(&rxcd, &m);
        let flags = m.m_pkthdr().csum_flags.get();
        assert_ne!(flags & M_TCP_TSO, 0);
        assert_ne!(flags & M_TCP_CSUM_OUT, 0);
        assert_eq!(m.m_pkthdr().ph_mss.get(), 5);
    }

    #[test]
    fn completed_buffers_make_one_chain_with_the_first_header() {
        let _g = crate::net::if_::tests::setup();
        let mut pkt = None;
        vmx_rx_append(&mut pkt, cluster(100, |_| 1));
        vmx_rx_append(&mut pkt, cluster(50, |_| 2));
        vmx_rx_append(&mut pkt, cluster(25, |_| 3));
        let p = pkt.take().expect("a packet");
        assert_eq!(p.len, 175);
        let m0 = p.chain.into_head().expect("the head");
        assert!(m0.pkthdr().is_some());
        let second = m0.m_next.get().expect("a second buffer");
        assert!(second.pkthdr().is_none());
        assert_eq!(second.m_len().get(), 50);
        let third = second.m_next.get().expect("a third");
        assert!(third.pkthdr().is_none());
        assert_eq!(third.data()[0], 3);
    }

    /// A leaked fake DMA tag.
    fn dmat() -> (&'static FakeDmaTag, DmaRef) {
        let tag = FakeDmaTag::make();
        let r: &'static &'static FakeDmaTag = Box::leak(Box::new(tag));
        (tag, r)
    }

    /// Two pages of host memory standing for the BARs: a register reads what was last
    /// written to it.
    fn regs() -> VmxRegs {
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let bar = || {
            let p = Box::into_raw(Box::new(Page([0; 4096])));
            map_device::<Untyped>(Paddr::new(p.expose_provenance()), 4096, DevCache::Device)
                .expect("mapped")
        };
        VmxRegs {
            bar0: bar(),
            bar1: bar(),
        }
    }

    #[test]
    fn one_queue_shares_its_rings_and_no_rss() {
        let _g = crate::net::if_::tests::setup();
        let (tag, dmat) = dmat();
        let regs = regs();
        let dma = vmxnet3_dma_init(&regs, dmat, 1, &[0], false).expect("dma");
        let ds: Vmxnet3DriverShared = dma.shared.ds.read(0);
        assert_eq!(ds.magic, VMXNET3_REV1_MAGIC);
        assert_eq!(ds.version, VMXNET3_DRIVER_VERSION);
        assert_eq!(ds.guest, VMXNET3_GOS_FREEBSD | VMXNET3_GOS_64BIT);
        assert_eq!(ds.upt_features, UPT1_F_CSUM | UPT1_F_VLAN);
        assert_eq!((ds.ntxqueue, ds.nrxqueue, ds.nintr), (1, 1, 1));
        assert_eq!(ds.modlevel[0], UPT1_IMOD_ADAPTIVE);
        assert_eq!(ds.modlevel[1], 0);
        assert_eq!(ds.mtu, VMXNET3_MAX_MTU);
        assert_eq!(ds.ictrl, VMXNET3_ICTRL_DISABLE_ALL);
        assert_eq!(ds.queue_shared, dma.qshared.seg().addr);
        assert_eq!(ds.queue_shared_len, 2 * QS as u32);
        assert_eq!(ds.mcast_table, dma.shared.mcast.seg().addr);
        assert!(dma.shared.rss.is_none());
        assert_eq!(ds.rss.paddr, 0);
        // The device is told where the driver-shared structure is.
        let pa = dma.shared.ds.seg().addr;
        assert_eq!(regs.read_bar1(VMXNET3_BAR1_DSL), pa as u32);
        assert_eq!(regs.read_bar1(VMXNET3_BAR1_DSH), (pa >> 32) as u32);

        let ts: Vmxnet3TxqShared = dma.qshared.read(0);
        let rs: Vmxnet3RxqShared = dma.qshared.read(QS);
        let (tx, rx) = dma.queues[0].as_ref().expect("queue 0");
        assert_eq!(ts.cmd_ring, tx.cmd.seg().addr);
        assert_eq!(ts.comp_ring, tx.comp.seg().addr);
        assert_eq!((ts.cmd_ring_len, ts.comp_ring_len), (NTXDESC, NTXCOMPDESC));
        assert_eq!((ts.intr_threshold, ts.stopped, ts.intr_idx), (1, 1, 0));
        assert_eq!(ts.driver_data, !0);
        assert_eq!(
            rs.cmd_ring,
            [rx.rings[0].cmd.seg().addr, rx.rings[1].cmd.seg().addr]
        );
        assert_eq!(rs.comp_ring_len, NRXCOMPDESC);
        assert_eq!((rs.stopped, rs.intr_idx), (1, 0));
        // NTXDESC transmit maps, NRXDESC for each receive ring.
        assert_eq!(
            tag.creates.load(core::sync::atomic::Ordering::Relaxed),
            (NTXDESC + 2 * NRXDESC) as usize
        );
    }

    #[test]
    fn several_queues_get_their_vectors_and_rss() {
        // Bug 1201: the RSS configuration is allocated, or the attach fails.
        let _g = crate::net::if_::tests::setup();
        let (_tag, dmat) = dmat();
        let regs = regs();
        let dma = vmxnet3_dma_init(&regs, dmat, 4, &[1, 2, 3, 4], true).expect("dma");
        let ds: Vmxnet3DriverShared = dma.shared.ds.read(0);
        assert_eq!(ds.upt_features, UPT1_F_CSUM | UPT1_F_VLAN | UPT1_F_RSS);
        assert_eq!(ds.nintr, 5);
        assert!(ds.modlevel[..5].iter().all(|&l| l == UPT1_IMOD_ADAPTIVE));
        assert_eq!(ds.modlevel[5], 0);
        let rss = dma.shared.rss.as_ref().expect("rss");
        assert_eq!(ds.rss.paddr, rss.seg().addr);
        assert_eq!(ds.rss.version, 1);
        assert_eq!(ds.rss.len as usize, size_of::<Vmxnet3Upt1RssConf>());
        let conf: Vmxnet3Upt1RssConf = rss.read(0);
        assert_eq!(conf.hash_func, UPT1_RSS_HASH_FUNC_TOEPLITZ);
        assert_eq!(
            usize::from(conf.ind_table_size),
            UPT1_RSS_MAX_IND_TABLE_SIZE
        );
        assert!(
            conf.ind_table
                .iter()
                .enumerate()
                .all(|(i, &q)| usize::from(q) == i % 4)
        );
        for i in 0..4 {
            let ts: Vmxnet3TxqShared = dma.qshared.read(i * QS);
            let rs: Vmxnet3RxqShared = dma.qshared.read((4 + i) * QS);
            assert_eq!(ts.intr_idx as usize, i + 1);
            assert_eq!(rs.intr_idx as usize, i + 1);
        }
    }

    /// Gives every mbuf and cluster a test core's rings hold back to the pools when dropped
    /// (also when the test fails): the core is leaked, but its buffers are counted in the
    /// mbuf pools for the whole test process, which net::mbuf's tests check. The driver's
    /// own stop unloads every slot of both halves; the packet being built goes too.
    struct GiveBack(&'static VmxCore);

    impl Drop for GiveBack {
        fn drop(&mut self) {
            for q in self.0.queues.iter() {
                vmxnet3_txstop(q);
                vmxnet3_rxstop(q);
                q.rx.lock().pkt = None;
            }
        }
    }

    /// A core of one queue over the fake tag, its interface named `vmx0`, with the guard
    /// that gives its buffers back. The fake tag loads a buffer page by page, where arm64's
    /// loads a receive cluster in the one segment the C's maps allow, so the receive maps
    /// are made again with room for its pages.
    fn core1() -> (&'static VmxCore, GiveBack) {
        let (_tag, dmat) = dmat();
        let regs = regs();
        let mut dma = vmxnet3_dma_init(&regs, dmat, 1, &[0], false).expect("dma");
        let (_, rx) = dma.queues[0].as_mut().expect("queue 0");
        for ring in &mut rx.rings {
            ring.maps = vmx_maps(dmat, NRXDESC, JUMBO_LEN, 8, JUMBO_LEN).expect("maps");
        }
        let sc = vmx_core_new(regs, None, dma, &[0], VmxIntrs::default());
        let mut name = [0u8; 16];
        name[..4].copy_from_slice(b"vmx0");
        sc.ifp().if_xname.set(name);
        (sc, GiveBack(sc))
    }

    /// A completion of slot `idx` of ring `rid` (`qid` past the queues for ring 1), `len`
    /// bytes, start and/or end of packet, the generation `gen`.
    fn completion(
        idx: u32,
        rid: u32,
        len: u32,
        sop: bool,
        eop: bool,
        rgen: u32,
    ) -> Vmxnet3Rxcompdesc {
        let mut w0 = (idx << VMXNET3_RXC_IDX_S) | (rid << VMXNET3_RXC_QID_S);
        if sop {
            w0 |= VMXNET3_RXC_SOP;
        }
        if eop {
            w0 |= VMXNET3_RXC_EOP;
        }
        Vmxnet3Rxcompdesc {
            rxc_word0: w0 | VMXNET3_RXC_NOCSUM,
            rxc_word1: 0,
            rxc_word2: len << VMXNET3_RXC_LEN_S,
            rxc_word3: rgen,
        }
    }

    #[test]
    fn the_receive_rings_are_filled_harvested_and_filled_again() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core1();
        let q = &sc.queues[0];
        vmxnet3_rxinit(sc, 0, q);
        {
            let g = q.rx.lock();
            for (rid, ring) in g.rings.iter().enumerate() {
                // if_rxr_init(2, NRXDESC - 1): the first fill gives the low water mark.
                let n = if_rxr_inuse(&ring.rxr);
                assert!(n > 0);
                assert_eq!(ring.fill, n);
                let d: Vmxnet3Rxdesc = ring.cmd.read(0);
                assert_eq!(d.rx_addr, ring.maps[0].segs()[0].addr);
                let btype = if rid == 0 {
                    VMXNET3_BTYPE_HEAD
                } else {
                    VMXNET3_BTYPE_BODY
                };
                assert_eq!(
                    d.rx_word2,
                    ((JUMBO_LEN - ETHER_ALIGN as u32) << VMXNET3_RX_LEN_S)
                        | (btype << VMXNET3_RX_BTYPE_S)
                        | VMX_RX_GEN
                );
                assert!(ring.maps[n as usize - 1].is_loaded());
                assert!(!ring.maps[n as usize].is_loaded());
            }
            assert_eq!((g.next, g.comp_gen), (0, VMX_RXC_GEN));
        }

        // A packet of two buffers (head 100 bytes, body 60), a runt, an error: the four
        // slots the first fill gave (two a ring, the rings' low water mark).
        {
            let mut g = q.rx.lock();
            let c = &mut g.comp;
            c.write(0, completion(0, 0, 100, true, false, VMX_RXC_GEN));
            c.write(DESC, completion(0, 1, 60, false, true, VMX_RXC_GEN));
            c.write(2 * DESC, completion(1, 0, 20, true, true, VMX_RXC_GEN));
            let mut err = completion(1, 1, 100, true, true, VMX_RXC_GEN);
            err.rxc_word2 |= VMXNET3_RXC_ERROR;
            c.write(3 * DESC, err);
        }
        let ierrors = sc.ifp().if_ierrors().get();
        vmxnet3_rxintr(sc, 0);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors + 1);
        {
            let g = q.rx.lock();
            assert_eq!(g.next, 4);
            assert!(g.pkt.is_none());
            // The slots taken are empty, and the rings were filled again after them.
            for ring in &g.rings {
                assert!(!ring.maps[0].is_loaded() && !ring.maps[1].is_loaded());
                assert!(ring.maps[2].is_loaded() && ring.maps[3].is_loaded());
                assert!(ring.fill >= 4);
            }
        }

        // The stop unloads every slot before its mbuf goes (bug 1202).
        vmxnet3_rxstop(q);
        let g = q.rx.lock();
        assert!(
            g.rings
                .iter()
                .all(|r| !r.maps.iter().any(MbufMap::is_loaded))
        );
    }

    #[test]
    fn the_transmit_ring_is_emptied_by_its_completions() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core1();
        let q = &sc.queues[0];
        vmxnet3_txinit(q);
        // Two packets on the ring by hand, the second ending at slot 2.
        {
            let mut g = q.tx.lock();
            for (slot, len) in [(0usize, 60usize), (1, 70)] {
                let m = cluster(len, |_| 0);
                assert!(g.maps[slot].load(m, Dir::ToDevice, true).is_ok());
            }
            g.prod = 3;
            let mut c = Vmxnet3Txcompdesc::default();
            c.txc_word0 = 0 << VMXNET3_TXC_EOPIDX_S;
            c.txc_word3 = VMX_TXC_GEN;
            g.comp.write(0, c);
        }
        vmxnet3_txintr(q);
        {
            let g = q.tx.lock();
            assert_eq!((g.cons, g.next), (1, 1));
            assert!(!g.maps[0].is_loaded());
            assert!(g.maps[1].is_loaded());
        }
        {
            let mut g = q.tx.lock();
            let mut c = Vmxnet3Txcompdesc::default();
            c.txc_word0 = 2 << VMXNET3_TXC_EOPIDX_S;
            c.txc_word3 = VMX_TXC_GEN;
            g.comp.write(DESC, c);
        }
        vmxnet3_txintr(q);
        let g = q.tx.lock();
        assert_eq!((g.cons, g.next), (3, 2));
        assert!(!g.maps.iter().any(MbufMap::is_loaded));
    }

    #[test]
    fn rings_are_named_by_their_number() {
        assert_eq!(&vmx_ring_name(0)[..2], b"0\0");
        assert_eq!(&vmx_ring_name(7)[..2], b"7\0");
        assert_eq!(&vmx_ring_name(12)[..3], b"12\0");
    }

    /// The core's interface renamed `name` (four bytes), for a test's own `printf` lines.
    fn rename(sc: &VmxCore, name: &[u8; 4]) {
        let mut n = [0u8; 16];
        n[..4].copy_from_slice(name);
        sc.ifp().if_xname.set(n);
    }

    /// Waits until `f` holds, five seconds at most.
    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !f() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    static HOLD_RELEASE: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    static HOLD_RUNNING: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    /// Holds `systq`'s thread until [`HOLD_RELEASE`].
    fn hold_systq(_arg: *mut core::ffi::c_void) {
        HOLD_RUNNING.store(true, core::sync::atomic::Ordering::SeqCst);
        while !HOLD_RELEASE.load(core::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    static HOLD: Task = Task::new(hold_systq, core::ptr::null_mut());

    /// Lets `systq`'s thread go when dropped, so a test that fails while [`HOLD`] runs
    /// does not leave the kernel lock, which that thread holds, taken for every other test.
    struct ReleaseSystq;

    impl Drop for ReleaseSystq {
        fn drop(&mut self) {
            HOLD_RELEASE.store(true, core::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn a_queue_error_reinitialises_on_systq_not_in_the_interrupt() {
        // Bug 1210: the event interrupt prints the error and queues the reinitialisation;
        // `systq` runs it (held here until the interrupt has returned, so the test sees
        // the interface as the interrupt left it).
        use core::sync::atomic::Ordering::SeqCst;

        let _g = crate::net::if_::tests::setup();
        crate::base::task::taskq_init_once();
        let (sc, _back) = core1();
        rename(sc, b"vmx9");
        let q = &sc.queues[0];
        vmxnet3_rxinit(sc, 0, q);
        let ifp = sc.ifp();
        ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
        sc.shared.lock().ds_write::<u32>(
            offset_of!(Vmxnet3DriverShared, event),
            VMXNET3_EVENT_TQERROR,
        );

        HOLD_RELEASE.store(false, SeqCst);
        HOLD_RUNNING.store(false, SeqCst);
        assert!(task_add(&SYSTQ, Pin::static_ref(&HOLD)));
        let release = ReleaseSystq;
        wait_until("systq held", || HOLD_RUNNING.load(SeqCst));

        // The fake device's queue 0 reads as stopped (the attach's value), error 0.
        let txerr = "vmx9: TX error 0x0";
        let failed = "vmx9: failed to initialize";
        let (txerr0, failed0) = (
            testutil::printf_count(txerr),
            testutil::printf_count(failed),
        );
        vmxnet3_evintr(sc);
        assert_eq!(testutil::printf_count(txerr), txerr0 + 1);
        assert!(sc.reinit.pending());
        // Nothing stopped in the interrupt.
        assert_ne!(ifp.if_flags.get() & IFF_RUNNING, 0);
        assert!(q.rx.lock().rings[0].maps[0].is_loaded());
        assert_eq!(testutil::printf_count(failed), failed0);

        // systq runs `vmxnet3_init`: its stop clears the flag, and the fake device's
        // command register reads back the command, which the init takes for a failure.
        drop(release);
        wait_until("the reinitialisation", || {
            testutil::printf_count(failed) == failed0 + 1
        });
        crate::base::task::taskq_barrier(&SYSTQ);
        assert!(!sc.reinit.pending());
        assert_eq!(ifp.if_flags.get() & IFF_RUNNING, 0);
        assert!(!q.rx.lock().rings[0].maps[0].is_loaded());

        // An interface stopped before the task runs stays stopped.
        let failed1 = testutil::printf_count(failed);
        vmxnet3_reinit(sc);
        assert_eq!(testutil::printf_count(failed), failed1);
    }

    #[test]
    fn a_completion_past_the_ring_or_of_an_empty_slot_is_an_input_error() {
        // Bug 1211: the device's index is not trusted. A packet started in slot 0 loses
        // its end to slot 600 (past the 512 of the ring), then slot 5 (never filled) ends
        // one alone; slot 1 then makes a packet. Two errors, the two real slots taken.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core1();
        let q = &sc.queues[0];
        vmxnet3_rxinit(sc, 0, q);
        let filled = {
            let mut g = q.rx.lock();
            assert!(!g.rings[0].maps[5].is_loaded());
            let c = &mut g.comp;
            c.write(0, completion(0, 0, 100, true, false, VMX_RXC_GEN));
            c.write(DESC, completion(600, 0, 60, false, true, VMX_RXC_GEN));
            c.write(2 * DESC, completion(5, 0, 60, true, true, VMX_RXC_GEN));
            c.write(3 * DESC, completion(1, 0, 80, true, true, VMX_RXC_GEN));
            if_rxr_inuse(&g.rings[0].rxr)
        };
        let ierrors = sc.ifp().if_ierrors().get();
        vmxnet3_rxintr(sc, 0);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors + 2);
        let g = q.rx.lock();
        assert_eq!(g.next, 4);
        assert!(g.pkt.is_none());
        // Slots 0 and 1 taken and the ring filled after them; ring 1 untouched.
        assert!(!g.rings[0].maps[0].is_loaded() && !g.rings[0].maps[1].is_loaded());
        assert!(g.rings[0].fill > filled);
        assert_eq!(if_rxr_inuse(&g.rings[1].rxr), g.rings[1].fill);
        assert!(g.rings[1].maps[0].is_loaded() && g.rings[1].maps[1].is_loaded());
    }

    #[test]
    fn a_bad_completion_inside_a_packet_drops_the_rest_of_it() {
        // Bug 1211: a bad completion that is not the packet's end takes the rest of the
        // packet with it, up to its end; the buffers are taken and their slots filled
        // again, and no packet is made of them. Then the next packet is built as usual.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core1();
        let q = &sc.queues[0];
        vmxnet3_rxinit(sc, 0, q);
        let ierrors = sc.ifp().if_ierrors().get();

        // Slot 0 starts a packet; slot 600 (past the ring) continues it.
        {
            let mut g = q.rx.lock();
            let c = &mut g.comp;
            c.write(0, completion(0, 0, 100, true, false, VMX_RXC_GEN));
            c.write(DESC, completion(600, 0, 60, false, false, VMX_RXC_GEN));
        }
        vmxnet3_rxintr(sc, 0);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors + 1);
        {
            let g = q.rx.lock();
            assert!(g.pkt.is_none() && g.discard);
            assert!(!g.rings[0].maps[0].is_loaded());
        }

        // A body buffer of the same packet: taken and freed, not a packet's head.
        q.rx.lock()
            .comp
            .write(2 * DESC, completion(0, 1, 60, false, false, VMX_RXC_GEN));
        vmxnet3_rxintr(sc, 0);
        {
            let g = q.rx.lock();
            assert!(g.pkt.is_none() && g.discard);
            assert!(!g.rings[1].maps[0].is_loaded());
        }

        // Its end: taken, and the throwing away stops. The next packet starts as usual.
        {
            let mut g = q.rx.lock();
            let c = &mut g.comp;
            c.write(3 * DESC, completion(1, 1, 60, false, true, VMX_RXC_GEN));
            c.write(4 * DESC, completion(1, 0, 100, true, false, VMX_RXC_GEN));
        }
        vmxnet3_rxintr(sc, 0);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors + 1);
        let g = q.rx.lock();
        assert!(!g.discard);
        assert!(!g.rings[1].maps[1].is_loaded() && !g.rings[0].maps[1].is_loaded());
        assert_eq!(g.pkt.as_ref().map(|p| p.len), Some(100));
        assert_eq!(g.next, 5);
    }

    #[test]
    fn a_completion_longer_than_its_buffer_is_an_input_error() {
        // Bug 1211: the length is at most what the descriptor offered, the cluster less
        // `ETHER_ALIGN`. One byte more is an error (its buffer taken, its slot filled
        // again); exactly that much is a packet.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core1();
        let q = &sc.queues[0];
        vmxnet3_rxinit(sc, 0, q);
        let most = JUMBO_LEN - ETHER_ALIGN as u32;
        {
            let mut g = q.rx.lock();
            let c = &mut g.comp;
            c.write(0, completion(0, 0, most + 1, true, true, VMX_RXC_GEN));
            c.write(DESC, completion(1, 0, most, true, true, VMX_RXC_GEN));
        }
        let ierrors = sc.ifp().if_ierrors().get();
        vmxnet3_rxintr(sc, 0);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors + 1);
        let g = q.rx.lock();
        assert_eq!(g.next, 2);
        assert!(g.pkt.is_none());
        assert!(!g.rings[0].maps[0].is_loaded() && !g.rings[0].maps[1].is_loaded());
    }

    /// Function 0 of device 5 of a fake bus with an MSI-X capability of `nvec` vectors,
    /// the vectors of `unmapped` refused, MSI enabled by the bus or not, INTx on pin A.
    fn msix_args(nvec: u32, unmapped: &[u32], msi: bool) -> PciArgs {
        use crate::dev::pci::pcireg::{
            PCI_CAP_MSIX, PCI_CAPLISTPTR_REG, PCI_COMMAND_STATUS_REG, PCI_STATUS_CAPLIST_SUPPORT,
        };
        use crate::dev::pci::pcivar::{FakeChipset, PCI_FLAGS_MSI_ENABLED, PciChipset, fake_bus};

        let mut fake = FakeChipset::new();
        let f = fake.add(0, 5, 0, 0x07b0_15ad, 0x0200_0000);
        f.regs[PCI_COMMAND_STATUS_REG as usize / 4] = PCI_STATUS_CAPLIST_SUPPORT;
        f.regs[PCI_CAPLISTPTR_REG as usize / 4] = 0x40;
        f.regs[0x40 / 4] = ((nvec - 1) << 16) | PCI_CAP_MSIX as u32;
        fake.msix_unmapped = unmapped.to_vec();
        let pc = fake.leak();
        let mut pa = PciArgs::new(&fake_bus(pc), 5, 0, pc.make_tag(0, 5, 0));
        pa.intrpin = 1;
        if msi {
            pa.flags |= PCI_FLAGS_MSI_ENABLED;
        }
        pa
    }

    #[test]
    fn msix_vector_0_must_map_and_one_vector_serves_everything() {
        use crate::dev::pci::if_vmxreg::VMXNET3_INTRCFG_TYPE_MSI;
        use crate::dev::pci::pcivar::PciIntrKind;

        // Bug 1200: MSI-X vectors but vector 0 does not map: no interrupt at all.
        let pa = msix_args(1, &[0], true);
        assert!(vmx_intr_map(&pa, VMXNET3_INTRCFG_TYPE_AUTO, 0).is_none());
        assert!(vmx_intr_map(&pa, VMXNET3_INTRCFG_TYPE_MSIX, 0).is_none());

        // One vector: the events' and the only queue's, with no interrupt map.
        let pa = msix_args(1, &[], true);
        let Some((ih, isr, im)) = vmx_intr_map(&pa, VMXNET3_INTRCFG_TYPE_MSIX, 0) else {
            panic!("msix not mapped");
        };
        assert_eq!((ih.kind, ih.pin, isr), (PciIntrKind::Msix, 0, VmxIsr::Intr));
        assert!(im.is_none());

        // MSI asked for: MSI-X is skipped.
        let Some((ih, isr, im)) = vmx_intr_map(&pa, VMXNET3_INTRCFG_TYPE_MSI, 0) else {
            panic!("msi not mapped");
        };
        assert_eq!((ih.kind, isr), (PciIntrKind::Msi, VmxIsr::Intr));
        assert!(im.is_none());

        // INTx asked for, or no MSI on the bus: the pin, through the status register.
        for (pa, ty) in [
            (msix_args(1, &[], true), VMXNET3_INTRCFG_TYPE_INTX),
            (msix_args(1, &[], false), VMXNET3_INTRCFG_TYPE_AUTO),
        ] {
            let Some((ih, isr, im)) = vmx_intr_map(&pa, ty, 0) else {
                panic!("intx not mapped");
            };
            assert_eq!((ih.kind, isr), (PciIntrKind::Intx, VmxIsr::Intx));
            assert!(im.is_none());
        }
    }

    #[test]
    fn livelock_lowers_the_first_ring_with_work_only() {
        // Bug 1203: `if_rxr_livelocked` applied under the queue's lock, to the first ring
        // that gave buffers (the ring the C gives the packets to the stack at). Rings set
        // so that no fill runs (as many alive as the current water mark allows) and the
        // other ring's adjustment changes nothing (above its low water mark).
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core1();
        let q = &sc.queues[0];
        let reset = |rx: &mut VmxRxq, ago: i32| {
            for ring in &mut rx.rings {
                ring.rxr = IfRxring {
                    rxr_adjusted: crate::time::clock::ticks().wrapping_sub(ago),
                    rxr_alive: 10,
                    rxr_cwm: 6,
                    rxr_lwm: 2,
                    rxr_hwm: NRXDESC - 1,
                };
            }
        };

        // Both rings gave buffers: ring 0 is lowered, ring 1 is not.
        let mut g = q.rx.lock();
        reset(&mut g, 5);
        let old = g.rings[1].rxr.rxr_adjusted;
        vmx_rx_put(sc, 0, &mut g, [2, 1], true);
        assert_eq!(g.rings[0].rxr.rxr_cwm, 5);
        assert_eq!(g.rings[0].rxr.rxr_alive, 8);
        assert_eq!(g.rings[1].rxr.rxr_cwm, 6);
        assert_eq!(g.rings[1].rxr.rxr_alive, 9);
        assert_eq!(g.rings[1].rxr.rxr_adjusted, old);

        // Only ring 1 gave buffers: it is the one lowered; ring 0 is not touched.
        reset(&mut g, 5);
        let old = g.rings[0].rxr;
        vmx_rx_put(sc, 0, &mut g, [0, 3], true);
        assert_eq!(g.rings[1].rxr.rxr_cwm, 5);
        assert_eq!(g.rings[1].rxr.rxr_alive, 7);
        assert_eq!(
            (
                g.rings[0].rxr.rxr_cwm,
                g.rings[0].rxr.rxr_alive,
                g.rings[0].rxr.rxr_adjusted
            ),
            (old.rxr_cwm, old.rxr_alive, old.rxr_adjusted)
        );

        // Not livelocked: no ring is lowered.
        reset(&mut g, 5);
        vmx_rx_put(sc, 0, &mut g, [2, 1], false);
        assert!(g.rings.iter().all(|r| r.rxr.rxr_cwm == 6));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_file() {
        let defs = crate::reftest::defines("sys/dev/pci/if_vmx.c");
        crate::reftest::assert_defines!(defs; NTXDESC, NTXSEGS, NRXDESC, NTXCOMPDESC, NRXCOMPDESC,
        VMXNET3_DRIVER_VERSION, JUMBO_LEN);
    }
}
/* </TESTS> */

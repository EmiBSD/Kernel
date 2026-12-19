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

/**************************************************************************

Copyright (c) 2001-2003, Intel Corporation
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

 3. Neither the name of the Intel Corporation nor the names of its
    contributors may be used to endorse or promote products derived from
    this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

***************************************************************************/
/* </LICENSES> */

/* <CODE> */
//! em(4): the driver of Intel's PRO/1000 Gigabit Ethernet controllers (`em* at pci?`), the
//! 8254x, 8257x, 82580, i210/i350, the ICH8 to PCH LAN MACs and their kin
//! (`<dev/pci/if_em.h>` and `if_em.c`).
//!
//! Upstream: sys/dev/pci/if_em.h @ 3ce1f3f79392, sys/dev/pci/if_em.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/if_em.rs@e8249449d905
//!
//! The MAC, PHY and NVM work is the shared code's (`if_em_hw.rs`); this file is the driver
//! proper: the PCI match against `em_devices[]`, the attach (the register BAR, the I/O and
//! flash BARs where the MAC needs them, one queue, MSI or INTx, or MSI-X when
//! `em_enable_msix` asks for it, the EEPROM checks and the MAC address, the `ifnet`), `init`
//! and `stop`, one transmit and one receive descriptor ring per queue in `bus_dma(9)`
//! memory, the interrupt handlers, the one-second timer (SmartSpeed), the transmit
//! watchdog, the ioctls, the multicast filter, the link state, checksum offload (the legacy
//! context descriptor up to the 8257x, the advanced one and TSO on the 82575 to i210) and
//! the 82547 half-duplex FIFO and 82544 PCI-X workarounds.
//!
//! ## Deviations
//! - `kstat(4)` is not configured (`NKSTAT` 0): `em_kstat_attach`, `em_kstat_read`,
//!   `em_tbi_adjust_stats`, `enum em_stat` and `em_counters[]` are compiled out, as in such
//!   a C kernel, with comments at the call sites.
//! - `vlan(4)` is configured (N7.8d), as in OpenBSD's GENERIC: the `#if NVLAN > 0` blocks
//!   are behind the constant [`NVLAN`] (1), so `IFCAP_VLAN_HWTAGGING` is offered, the
//!   controller strips and inserts the tags (`E1000_CTRL_VME`), a packet's `M_VLANTAG` tag
//!   goes in its last legacy descriptor or its advanced context descriptor, and a frame
//!   whose descriptor has `E1000_RXD_STAT_VP` gets its tag (LZ compiled them out with
//!   `NVLAN` 0; F1 of N7.8, the user's answer of 2026-12-17).
//! - `SMALL_KERNEL` is not defined: the MSI-X functions are here; `em_enable_msix` is 0 as
//!   in C (an atomic a debugger may change). The interrupt names are copies of the device's
//!   name that are never freed, as `evcount(9)` keeps them.
//! - `DEBUG_INIT`, `DEBUG_IOCTL` and `DEBUG_HW` are 0 and `EM_DEBUG`/`EM_MASTER_SLAVE` are
//!   not defined: the `*_DEBUGOUT*` macros (empty) are left out.
//! - `em_rxeof` reads the frame's last byte (for `TBI_ACCEPT`) only when the descriptor's
//!   length is not 0; the C reads the byte before the buffer then (docs/OPENBSD_BUGS.md,
//!   row 1600).
//! - `em_encap` unloads the map when `em_tso_setup` refuses the packet: the C returns 0 with
//!   the map still loaded, then `em_start` frees the mbuf the map holds, which stays mapped
//!   until the slot's next load (docs/OPENBSD_BUGS.md, row 1601). The mbuf comes back from the
//!   unload, so it cannot be freed while loaded.
//! - When `em_allocate_msix` fails after the queue's vector was mapped, the queue's vector
//!   is disestablished and `sc->msix` stays clear before the legacy interrupt is tried; the
//!   C leaves both, so the legacy handler would run with MSI-X's masks and IVARs
//!   (docs/OPENBSD_BUGS.md, row 1602; reachable only with `em_enable_msix` set, and the
//!   attach line is the C's).
//! - `intr_barrier` is skipped once the interrupt is disestablished (`em_detach`,
//!   `em_defer_attach`'s failure), where the C passes the cleared `sc_intrhand`.
//! - `offsetof(struct tcphdr, th_sum)` and `offsetof(struct udphdr, uh_sum)` are the
//!   constants 16 and 6.
//! - The BARs stay mapped after a failed attach or a detach, and the core and its
//!   descriptor rings are leaked (the C unmaps them, frees the rings with `em_dma_free` and
//!   autoconf frees the softc): nothing on arm64 detaches em(4), and the registers and the
//!   rings outlive every handle the core lends (N9's device-lifetime work).
//!
//! ## Redesign
//! - LZ's `#[repr(C)]` softc of `Cell`s, atomics and `UnsafeCell<MaybeUninit<..>>` is two
//!   values: [`EmSoftc`], the device's softc (the core once built, the chipset, the
//!   interrupt cookies), and [`EmCore`], the C's `struct em_softc` built by the attach once
//!   the registers are mapped and the interrupt established, then leaked. The interrupt
//!   handlers take the device's softc and return 0 until the core is there; the controller's
//!   interrupts are masked until `em_setup_interface` enables them.
//! - `struct em_hw`, which the C changes under the kernel lock at `splnet`, is the core's
//!   `hw: Mutexed<EmHw>` at `IPL_NET`, taken in sections: one guard per hardware operation,
//!   passed down as `&mut EmHw` and never taken twice in a call chain, never held across
//!   `intr_barrier`, `ifq_barrier`, `sfflock` or a sleep (`em_stop` takes it before its
//!   barriers and the rings after them). LZ's guard that asserted the kernel lock and
//!   panicked on a second borrow goes.
//! - The MP-safe paths (`em_start`, `em_txeof`, `em_rxeof`, the refill timeout, the
//!   interrupt handlers' register work) read the registers through `regs`, an `EmHw` with
//!   the same `osdep` handle and `mac_type`, fixed at the attach and never changed, as LZ's
//!   `regs`; it is a plain field now (no `UnsafeCell`, no init flag). The values the
//!   interrupt reads of `hw` (`TBI_ACCEPT`'s three) are an [`EmTbi`] of atomics stored at
//!   the end of each hardware section that may change them; `link_active`, `link_speed`,
//!   `link_duplex` and `smartspeed` are atomics, as the 82547 FIFO state.
//! - Each queue's rings are owned: `tx: Mutexed<EmTx>` and `rx: Mutexed<EmRx>` at
//!   `IPL_NET` hold the descriptor memory (a `DmaBuf`, read and written by value), the slots
//!   (an `MbufMap` each, holding its mbuf while loaded: `pkt_m` is the map's) and the
//!   indices. `em_start` holds the transmit lock for its batch, `em_txeof` harvests under it
//!   and restarts the queue outside; `em_rxeof` harvests under the receive lock, hands the
//!   frames to the stack outside it, and fills again under it. Lock order: `hw`, then `tx`
//!   or `rx`. The C takes no lock there (docs/ROADMAP.md, N12: start and txeof serialised).
//! - `fmp`/`lmp` are an `RxChain`: the buffers before the last in an `MChainBuilder`, the
//!   last apart (the next descriptor's `prev_len_adj` may shorten it) and the packet's
//!   length as the C keeps it in `fmp`'s header.
//! - The slots' maps and arrays are made by `init` and dropped by `stop` as the C does
//!   (`em_allocate_transmit_structures`, ...), outside the ring locks, then installed under
//!   them; a slot cannot exist without its map, so the maps are made into a scratch array
//!   first (one allocation more than the C's, at init only). The descriptor rings are
//!   `DmaBuf`s made by the attach (`em_dma_malloc`).
//! - `EmPciOps` and LZ's free `em_*_pci_cfg` callbacks are `EmOsdep`'s methods
//!   (`if_em_osdep.rs`); the osdep is built whole by `em_allocate_pci_resources` and the
//!   shared code holds a counted handle on it.
//! - The ioctl and the watchdog are `NetDriver`'s methods, the media callbacks
//!   `MediaCallbacks`'; the timeouts carry a counted handle to the core; the interrupt
//!   handlers the device's softc. `em_softc`/`em_sc`, the `EmHwGuard`, `EmDmaAlloc` and the
//!   raw descriptor accessors go.
//! - `em_init` takes several sections where the C takes one `splnet`: the hardware, then
//!   each ring after its slots are made; the interface is not running in between, so no
//!   handler touches the rings (the cost is init's, not a hot path's).

use core::fmt::{self, Write as _};
use core::mem::offset_of;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU64, Ordering};

use hal::cpu::intr::{IPL_MPSAFE, IPL_NET, IPL_NONE, InIrq, splraise};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::dev::mmio::DevCache;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{RW_INTR, Rwlocked};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::net::bpf::BPF_DIRECTION_OUT;
use sysdefs::net::ethertypes::ETHERTYPE_VLAN;
use sysdefs::net::if_::{
    IFCAP_CSUM_IPv4, IFCAP_CSUM_TCPv4, IFCAP_CSUM_TCPv6, IFCAP_CSUM_UDPv4, IFCAP_CSUM_UDPv6,
    IFCAP_TSOv4, IFCAP_TSOv6, IFCAP_VLAN_HWTAGGING, IFCAP_VLAN_MTU, IFF_ALLMULTI, IFF_BROADCAST,
    IFF_MULTICAST, IFF_PROMISC, IFF_RUNNING, IFF_SIMPLEX, IFF_UP, IFSFF_ADDR_DDM,
    IFSFF_ADDR_EEPROM, IFXF_MBUF_64BIT, IFXF_MPSAFE, IfRxring, IfSffpage, Ifmediareq, Ifreq,
    LINK_STATE_DOWN, LINK_STATE_FULL_DUPLEX, LINK_STATE_HALF_DUPLEX, if_mbps,
};
use sysdefs::net::if_media::{
    IFM_10_T, IFM_100_TX, IFM_1000_LX, IFM_1000_SX, IFM_1000_T, IFM_ACTIVE, IFM_AUTO, IFM_AVALID,
    IFM_ETH_MASTER, IFM_ETH_RXPAUSE, IFM_ETH_TXPAUSE, IFM_ETHER, IFM_FDX, IFM_FLOW, IFM_GMASK,
    IFM_HDX, IFM_IMASK, IFM_NONE, ifm_subtype, ifm_type,
};
use sysdefs::net::sockio::{
    SIOCGIFMEDIA, SIOCGIFRXR, SIOCGIFSFFPAGE, SIOCSIFADDR, SIOCSIFFLAGS, SIOCSIFMEDIA,
};
use sysdefs::netinet::if_ether::{
    ETHER_ALIGN, ETHER_CRC_LEN, ETHER_HDR_LEN, ETHER_MAX_LEN, ETHER_MIN_LEN,
};
use sysdefs::netinet::ip::Ip;

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
#[cfg(target_arch = "aarch64")]
use crate::dev::arm64::intr::{IntrHandle, intr_barrier_target, intr_barrier_wait};
use crate::dev::autoconf::config_defer;
use crate::dev::bus_dma::{Dir, MapReq, MbufMap};
use crate::dev::device::{
    DV_IFNET, DVACT_RESUME, DVACT_SUSPEND, Deferred, DevRef, Devclass, Driver, Ident, M_DEVBUF,
    Match, Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
#[allow(
    clippy::wildcard_imports,
    reason = "if_em_hw.h's registers, bits, MAC types and functions, named as the C names them"
)]
use crate::dev::pci::if_em_hw::*;
use crate::dev::pci::if_em_osdep::{
    CMD_MEM_WRT_INVALIDATE, EmFlash, EmOsdep, e1000_read_reg, e1000_read_reg_array,
    e1000_write_flush, e1000_write_reg, e1000_write_reg_array, em_read_reg, em_write_reg,
    msec_delay, usec_delay,
};
use crate::dev::pci::if_em_soc::{em_attach_miibus, em_lookup_gcu};
use crate::dev::pci::pci::{pci_get_capability, pci_matchbyid};
#[allow(
    clippy::wildcard_imports,
    reason = "em_devices[] names 197 generated ids"
)]
use crate::dev::pci::pcidevs::*;
use crate::dev::pci::pcireg::{
    PCI_CAP_PCIEXPRESS, PCI_CLASS_REG, PCI_COMMAND_STATUS_REG, PCI_MAPREG_END,
    PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_START, PCI_MAPREG_TYPE, PCI_MAPREG_TYPE_IO,
    PCI_MAPREG_TYPE_MEM, PCI_PCIE_LCSR, PCI_PCIE_LCSR_ASPM_L0S, PCI_PCIE_LCSR_ASPM_L1,
    PCI_SUBSYS_ID_REG, PciProductId, PciVendorId, pci_mapreg_mem_type, pci_product, pci_revision,
    pci_vendor,
};
use crate::dev::pci::pcivar::{
    DmaRef, PCI_FLAGS_MSI_ENABLED, Pci, PciArgs, PciChipsetRef, PciEstablished, PciIntr,
    PciMatchid, Pcitag,
};
use crate::net::bpf::bpf_mtap_ether;
use crate::net::if_::{
    if_attach, if_detach, if_link_state_change, if_rxr_get, if_rxr_init, if_rxr_ioctl,
    if_rxr_livelocked,
};
use crate::net::if_ethersubr::{
    Arpcom, EtherExtracted, ether_extract_headers, ether_ifattach, ether_ifdetach, ether_ioctl,
    ether_sprintf,
};
use crate::net::if_media::{
    Ifmedia, MediaCallbacks, ifmedia_add, ifmedia_init, ifmedia_ioctl, ifmedia_set,
};
use crate::net::if_var::{Ifnet, NetDriver, if_rxr_inuse, if_rxr_needrefill, if_rxr_put};
use crate::net::ifq::{
    Ifqueue, ifiq_input, ifq_barrier, ifq_clr_oactive, ifq_dequeue, ifq_is_oactive, ifq_purge,
    ifq_restart, ifq_set_oactive,
};
use crate::net::mbuf::{
    M_DONTWAIT, M_IPV4_CSUM_IN_OK, M_IPV4_CSUM_OUT, M_TCP_CSUM_IN_OK, M_TCP_CSUM_OUT, M_TCP_TSO,
    M_UDP_CSUM_IN_OK, M_UDP_CSUM_OUT, M_VLANTAG, MCLBYTES, MChainBuilder, Mbuf, MbufBox, MbufList,
    m_clget_hdr, m_copydata, m_defrag, m_removehdr, ml_enqueue,
};
use crate::netinet::tcp_var::{TcpstatCounters, tcpstat_add, tcpstat_inc};
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `EM_DRIVER_VERSION`.
pub const EM_DRIVER_VERSION: &str = "6.2.9";

// Tunables

/// `EM_MAX_TXD_82543`: the transmit descriptors of an 82542 or 82543.
pub const EM_MAX_TXD_82543: u32 = 256;
/// `EM_MAX_TXD`: the transmit descriptors of the others (`(num_tx_desc * sizeof(struct
/// em_tx_desc)) % 128 == 0`).
pub const EM_MAX_TXD: u32 = 512;
/// `EM_MAX_RXD_82543`: the receive descriptors of an 82542 or 82543.
pub const EM_MAX_RXD_82543: u32 = 256;
/// `EM_MAX_RXD`: the receive descriptors of the others.
pub const EM_MAX_RXD: u32 = 256;
/// `MAX_INTS_PER_SEC`: the Interrupt Throttle Register's limit.
pub const MAX_INTS_PER_SEC: u32 = 8000;
/// `DEFAULT_ITR`: `1/(MAX_INTS_PER_SEC * 256ns)`.
pub const DEFAULT_ITR: u32 = 1_000_000_000 / (MAX_INTS_PER_SEC * 256);
/// `EM_TIDV`: Transmit Interrupt Delay Value (units of 1.024 us).
pub const EM_TIDV: u32 = 64;
/// `EM_TADV`: Transmit Absolute Interrupt Delay Value (not on 82542/82543/82544).
pub const EM_TADV: u32 = 64;
/// `EM_RDTR`: Receive Interrupt Delay Timer; 0, as anything else may hang some adapters.
pub const EM_RDTR: u32 = 0;
/// `EM_RADV`: Receive Interrupt Absolute Delay Timer (not on 82542/82543/82544).
pub const EM_RADV: u32 = 64;
/// `EM_TX_TIMEOUT`: the transmit watchdog, in seconds.
pub const EM_TX_TIMEOUT: i16 = 5;
/// `DO_AUTO_NEG`: autonegotiation enabled.
pub const DO_AUTO_NEG: u8 = 1;
/// `WAIT_FOR_AUTO_NEG_DEFAULT`: do not wait for autonegotiation to complete.
pub const WAIT_FOR_AUTO_NEG_DEFAULT: u8 = 0;

// Tunables -- End

/// `AUTONEG_ADV_DEFAULT`.
pub const AUTONEG_ADV_DEFAULT: u16 = ADVERTISE_10_HALF
    | ADVERTISE_10_FULL
    | ADVERTISE_100_HALF
    | ADVERTISE_100_FULL
    | ADVERTISE_1000_FULL;
/// `EM_MMBA`: memory base address.
pub const EM_MMBA: i32 = 0x0010;
/// `EM_FLASH`: flash memory on ICH8.
pub const EM_FLASH: i32 = 0x0014;

/// `EM_ROUNDUP(size, unit)`: `size` rounded up to a multiple of `unit`, a power of two.
pub const fn em_roundup(size: u32, unit: u32) -> u32 {
    (size + unit - 1) & !(unit - 1)
}

/// `EM_SMARTSPEED_DOWNSHIFT`.
pub const EM_SMARTSPEED_DOWNSHIFT: u32 = 3;
/// `EM_SMARTSPEED_MAX`.
pub const EM_SMARTSPEED_MAX: u32 = 15;
/// `MAX_NUM_MULTICAST_ADDRESSES`.
pub const MAX_NUM_MULTICAST_ADDRESSES: usize = 128;
/// `PCICFG_DESC_RING_STATUS`.
pub const PCICFG_DESC_RING_STATUS: i32 = 0xe4;
/// `FLUSH_DESC_REQUIRED`.
pub const FLUSH_DESC_REQUIRED: u16 = 0x100;
/// `EM_DBA_ALIGN`: the descriptor rings' alignment (TDLEN/RDLEN are multiples of 128).
pub const EM_DBA_ALIGN: u32 = 128;
/// `SPEED_MODE_BIT`: on PCI-E MACs only.
pub const SPEED_MODE_BIT: u32 = 1 << 21;
/// `EM_RXBUFFER_2048`.
pub const EM_RXBUFFER_2048: u32 = 2048;
/// `EM_RXBUFFER_4096`.
pub const EM_RXBUFFER_4096: u32 = 4096;
/// `EM_RXBUFFER_8192`.
pub const EM_RXBUFFER_8192: u32 = 8192;
/// `EM_RXBUFFER_16384`.
pub const EM_RXBUFFER_16384: u32 = 16384;
/// `EM_MCLBYTES`: a receive cluster, with room to align the IP header.
pub const EM_MCLBYTES: u32 = EM_RXBUFFER_2048 + ETHER_ALIGN as u32;
/// `EM_MAX_SCATTER`.
pub const EM_MAX_SCATTER: u32 = 64;
/// `EM_TSO_SIZE`.
pub const EM_TSO_SIZE: usize = 65535;
/// `EM_TSO_SEG_SIZE`: max dma segment size.
pub const EM_TSO_SEG_SIZE: usize = 4096;
/// `EM_PBA_BYTES_SHIFT`: for the 82547 10Mb half-duplex workaround.
pub const EM_PBA_BYTES_SHIFT: u32 = 0xA;
/// `EM_TX_HEAD_ADDR_SHIFT`.
pub const EM_TX_HEAD_ADDR_SHIFT: u32 = 7;
/// `EM_PBA_TX_MASK`.
pub const EM_PBA_TX_MASK: u32 = 0xFFFF_0000;
/// `EM_FIFO_HDR`.
pub const EM_FIFO_HDR: u32 = 0x10;
/// `EM_82547_PKT_THRESH`.
pub const EM_82547_PKT_THRESH: u32 = 0x3e0;
/// `NVLAN` (`vlan.h`): `vlan(4)` is configured (the kernel's `net::if_vlan`, N7.8d).
pub const NVLAN: i32 = 1;
/// `offsetof(struct tcphdr, th_sum)`.
const TCPHDR_TH_SUM: usize = 16;
/// `offsetof(struct udphdr, uh_sum)`.
const UDPHDR_UH_SUM: usize = 6;
/// `sizeof(struct em_tx_desc)`, the size of every transmit ring slot.
const TXD: usize = size_of::<EmTxDesc>();
/// `sizeof(struct em_rx_desc)`.
const RXD: usize = size_of::<EmRxDesc>();

/// `XSUM_CONTEXT_T`: the checksum context the transmit ring's last context descriptor set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XsumContextT {
    /// `OFFLOAD_NONE`.
    #[default]
    OffloadNone,
    /// `OFFLOAD_TCP_IP`.
    OffloadTcpIp,
    /// `OFFLOAD_UDP_IP`.
    OffloadUdpIp,
}

/// `ADDRESS_LENGTH_PAIR`: for the 82544 PCI-X workaround.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressLengthPair {
    /// `address`.
    pub address: u64,
    /// `length`.
    pub length: u32,
}

/// `DESC_ARRAY`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DescArray {
    /// `descriptor`.
    pub descriptor: [AddressLengthPair; 4],
    /// `elements`.
    pub elements: u32,
}

/// `struct em_packet` of the transmit ring: the slot's map (with `pkt_m` while loaded) and
/// `pkt_eop`, the packet's last descriptor.
pub struct EmTxPacket {
    /// `pkt_map`, with `pkt_m`.
    map: MbufMap,
    /// `pkt_eop`.
    eop: u32,
}

/// `struct em_tx`, under its queue's transmit lock: the descriptors the controller reads,
/// the slots, the head `em_start` fills from and the tail `em_txeof` reclaims from.
pub struct EmTx {
    /// `sc_tx_dma`, `sc_tx_desc_ring`: made by the attach (`em_allocate_desc_rings`).
    ring: DmaBuf,
    /// `sc_tx_pkts_ring`: made by `init`, dropped by `stop`.
    pkts: Option<MArray<EmTxPacket>>,
    /// `sc_tx_desc_head`.
    head: u32,
    /// `sc_tx_desc_tail`.
    tail: u32,
    /// `sc_txd_cmd`.
    txd_cmd: u32,
    /// `active_checksum_context`.
    active_checksum_context: XsumContextT,
}

impl EmTx {
    /// The ring over its descriptor memory, no slots yet.
    fn new(ring: DmaBuf) -> Self {
        Self {
            ring,
            pkts: None,
            head: 0,
            tail: 0,
            txd_cmd: 0,
            active_checksum_context: XsumContextT::OffloadNone,
        }
    }

    /// `sc_tx_desc_ring[i]`, read.
    fn txd(&self, i: u32) -> EmTxDesc {
        self.ring.read(i as usize * TXD)
    }

    /// `bus_dmamap_sync(.., sc_tx_dma.dma_map, 0, dm_mapsize, ops)`.
    fn ring_sync(&self, ops: DmaSync) {
        self.ring.sync(0, self.ring.len(), ops);
    }
}

/// Slot `i` of `pkts`, which `init` made.
fn em_tx_pkt(pkts: &mut Option<MArray<EmTxPacket>>, i: u32) -> &mut EmTxPacket {
    match pkts {
        Some(p) => &mut p[i as usize],
        None => kpanic(format_args!("em: transmit slots used before init")),
    }
}

/// `fmp` and `lmp`: a frame the controller split over several buffers, the last one
/// apart, since the next descriptor may shorten it (`prev_len_adj`).
struct RxChain {
    /// The buffers before the last, the first with the packet header.
    chain: MChainBuilder,
    /// `lmp`.
    tail: MbufBox,
    /// `fmp->m_pkthdr.len`, the bytes so far.
    len: u32,
}

/// `struct em_rx`, under its queue's receive lock.
pub struct EmRx {
    /// `sc_rx_dma`, `sc_rx_desc_ring`.
    ring: DmaBuf,
    /// `sc_rx_pkts_ring`: each slot's map, with its cluster while loaded.
    pkts: Option<MArray<MbufMap>>,
    /// `sc_rx_desc_head`.
    head: u32,
    /// `sc_rx_desc_tail`.
    tail: u32,
    /// `sc_rx_ring`.
    rxr: IfRxring,
    /// `fmp`, `lmp`.
    chain: Option<RxChain>,
    /// `dropped_pkts`.
    dropped_pkts: u64,
}

impl EmRx {
    /// The ring over its descriptor memory, no slots yet.
    fn new(ring: DmaBuf) -> Self {
        Self {
            ring,
            pkts: None,
            head: 0,
            tail: 0,
            rxr: IfRxring::default(),
            chain: None,
            dropped_pkts: 0,
        }
    }

    /// `bus_dmamap_sync(.., sc_rx_dma.dma_map, 0, dm_mapsize, ops)`.
    fn ring_sync(&self, ops: DmaSync) {
        self.ring.sync(0, self.ring.len(), ops);
    }
}

/// Slot `i`'s map of `pkts`, which `init` made.
fn em_rx_pkt(pkts: &mut Option<MArray<MbufMap>>, i: u32) -> &mut MbufMap {
    match pkts {
        Some(p) => &mut p[i as usize],
        None => kpanic(format_args!("em: receive slots used before init")),
    }
}

/// `struct em_queue`.
pub struct EmQueue {
    /// `me`: queue index, also msix vector.
    me: u32,
    /// `eims`: msix only.
    eims: u32,
    /// \[`IPL_NET`\] `tx`.
    tx: Mutexed<EmTx>,
    /// \[`IPL_NET`\] `rx`.
    rx: Mutexed<EmRx>,
    /// `rx_refill`: `em_rxrefill`, with a counted handle to the queue.
    rx_refill: Timeout,
}

/// What `TBI_ACCEPT` reads of `struct em_hw` in `em_rxeof`, copied at the end of each
/// hardware section that may change it, so the interrupt reads it without `hw`'s lock.
#[derive(Default)]
pub struct EmTbi {
    /// `hw.tbi_compatibility_on`.
    on: AtomicBool,
    /// `hw.min_frame_size`.
    min_frame_size: AtomicU32,
    /// `hw.max_frame_size`.
    max_frame_size: AtomicU32,
}

impl EmTbi {
    /// The three values of `hw`, stored.
    fn store(&self, hw: &EmHw) {
        self.on.store(hw.tbi_compatibility_on, Ordering::Relaxed);
        self.min_frame_size
            .store(hw.min_frame_size, Ordering::Relaxed);
        self.max_frame_size
            .store(hw.max_frame_size, Ordering::Relaxed);
    }

    /// `TBI_ACCEPT(hw, status, errors, length, last_byte)` over the stored values.
    fn accept(&self, status: u8, errors: u8, length: u32, last_byte: u8) -> bool {
        tbi_accept_with(
            self.on.load(Ordering::Relaxed),
            self.min_frame_size.load(Ordering::Relaxed),
            self.max_frame_size.load(Ordering::Relaxed),
            status,
            errors,
            length,
            last_byte,
        )
    }
}

/// The interrupt cookies the attach established: the legacy or MSI one, or MSI-X's link
/// vector (`sc_intrhand`), and the queue's MSI-X vector (`que->tag`).
#[derive(Default)]
pub struct EmIntrs {
    /// `sc_intrhand`.
    ih: Option<PciEstablished>,
    /// `que->tag`.
    que: Option<PciEstablished>,
}

/// em(4)'s device softc: the core once the attach built it, the chipset and the interrupt
/// cookies.
pub struct EmSoftc {
    /// `struct em_softc`, published once built.
    core: OnceStatic<&'static EmCore>,
    /// `osdep.em_pa.pa_pc`.
    pc: OnceStatic<PciChipsetRef>,
    /// The established interrupts.
    intrs: Mutexed<EmIntrs>,
}

impl EmSoftc {
    /// The softc before the attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            pc: OnceStatic::new(),
            intrs: Mutexed::new(
                IPL_NONE,
                EmIntrs {
                    ih: None,
                    que: None,
                },
            ),
        }
    }

    /// The core, once built.
    pub fn core(&self) -> Option<&'static EmCore> {
        self.core.get().copied()
    }
}

impl Default for EmSoftc {
    fn default() -> Self {
        Self::new()
    }
}

/// What `em_allocate_pci_resources` decided about the interrupts.
struct EmIntrPlan {
    /// `msix`.
    msix: bool,
    /// `legacy_irq`.
    legacy_irq: bool,
    /// `msix_linkvec`.
    msix_linkvec: u32,
    /// The queue's `me` and `eims`.
    que_me: u32,
    /// `que->eims`.
    que_eims: u32,
    /// `sc_intrhand`'s handle, for `intr_barrier`.
    #[cfg(target_arch = "aarch64")]
    barrier: Option<IntrHandle>,
}

/// `struct em_softc`: built by the attach once the registers are mapped, the interrupt
/// established and the descriptor rings made, and leaked.
pub struct EmCore {
    /// `DEVNAME(sc)`.
    name: &'static str,
    /// `sc_ac`, leaked with the core.
    ac: &'static Arpcom,
    /// `osdep.em_pa.pa_pc`.
    pc: PciChipsetRef,
    /// `osdep.em_pa.pa_tag`.
    tag: Pcitag,
    /// `sc_dmat`.
    dmat: DmaRef,
    /// `sc_dmaflags & BUS_DMA_64BIT`: set by the attach on PCI Express.
    dma64: AtomicBool,
    /// The registers for the MP-safe paths: `hw`'s `osdep` and `mac_type`, fixed.
    regs: EmHw,
    /// `hw.mac_type`, fixed by `em_identify_hardware`.
    mac_type: EmMacType,
    /// \[`IPL_NET`\] `hw`: the shared code's state, in sections.
    hw: Mutexed<EmHw>,
    /// `TBI_ACCEPT`'s view of `hw`.
    tbi: EmTbi,
    /// `media`.
    media: Ifmedia,
    /// `timer_handle`: `em_local_timer`.
    timer_handle: Timeout,
    /// `tx_fifo_timer_handle`: `em_82547_move_tail`.
    tx_fifo_timer_handle: Timeout,
    /// `sfflock`.
    sfflock: Rwlocked<()>,
    /// `part_num`.
    part_num: AtomicU32,
    /// `link_active`.
    link_active: AtomicBool,
    /// `link_speed`.
    link_speed: AtomicU16,
    /// `link_duplex`.
    link_duplex: AtomicU16,
    /// `smartspeed`.
    smartspeed: AtomicU32,
    /// `tx_int_delay`.
    tx_int_delay: u32,
    /// `tx_abs_int_delay`.
    tx_abs_int_delay: u32,
    /// `rx_int_delay`.
    rx_int_delay: u32,
    /// `rx_abs_int_delay`.
    rx_abs_int_delay: u32,
    /// `sc_tx_slots`.
    sc_tx_slots: u32,
    /// `sc_rx_slots`.
    sc_rx_slots: u32,
    /// `sc_rx_buffer_len`.
    sc_rx_buffer_len: u32,
    /// `mbuf_cluster_failed`.
    mbuf_cluster_failed: AtomicU64,
    /// `no_tx_dma_setup`.
    no_tx_dma_setup: AtomicU64,
    /// `watchdog_events`.
    watchdog_events: AtomicU64,
    /// `tx_fifo_size`: the 82547 workaround's members.
    tx_fifo_size: AtomicU32,
    /// `tx_fifo_head`.
    tx_fifo_head: AtomicU32,
    /// `tx_fifo_reset_cnt`.
    tx_fifo_reset_cnt: AtomicU64,
    /// `tx_fifo_wrk_cnt`.
    tx_fifo_wrk_cnt: AtomicU64,
    /// `tx_head_addr`.
    tx_head_addr: AtomicU32,
    /// `pcix_82544`: set by the attach.
    pcix_82544: AtomicBool,
    /// `msix`.
    msix: bool,
    /// `legacy_irq`.
    legacy_irq: bool,
    /// `msix_linkvec`.
    msix_linkvec: u32,
    /// `msix_linkmask`.
    msix_linkmask: AtomicU32,
    /// `msix_queuesmask`.
    msix_queuesmask: AtomicU32,
    /// `num_queues`.
    num_queues: i32,
    /// `queues`.
    queues: MArray<EmQueue>,
    /// `sc_intrhand`'s handle, for `em_stop`'s `intr_barrier`, while established.
    #[cfg(target_arch = "aarch64")]
    barrier: Option<IntrHandle>,
    /// Whether `sc_intrhand` is still established.
    intr_live: AtomicBool,
    /// The core itself, once leaked: what the traits' `&self` methods and the timeouts use.
    me: OnceStatic<&'static EmCore>,
}

impl EmCore {
    /// `&sc->sc_ac.ac_if`.
    pub fn ifp(&self) -> &'static Ifnet {
        &self.ac.ac_if
    }

    /// `sc->hw.mac_type`.
    pub fn mac_type(&self) -> EmMacType {
        self.mac_type
    }

    /// `&sc->queues[i]`.
    fn que(&self, i: usize) -> &EmQueue {
        &self.queues[i]
    }

    /// `sc->link_duplex`.
    fn link_duplex(&self) -> u16 {
        self.link_duplex.load(Ordering::Relaxed)
    }

    /// `sc->sc_dmaflags & BUS_DMA_64BIT`.
    fn dma64(&self) -> bool {
        self.dma64.load(Ordering::Relaxed)
    }

    /// A hardware section: `hw` locked, `f` run on it, the TBI view stored after it.
    fn with_hw<R>(&self, f: impl FnOnce(&mut EmHw) -> R) -> R {
        let mut hw = self.hw.lock();
        let r = f(&mut hw);
        self.tbi.store(&hw);
        r
    }
}

/// The argument of a queue's refill timeout.
struct EmQueRef {
    /// The core.
    sc: &'static EmCore,
    /// The queue's index.
    que: usize,
}

/// em(4)'s PCI driver: `em_ca` with `em_cd`.
pub struct EmDriver;

/// The driver's entry, which ioconf names.
pub static EM: Typed<EmDriver> = Typed::NEW;

/// `em_cd`'s units.
static EM_UNITS: UnitTable = UnitTable::new();

/// `em_smart_pwr_down`.
static EM_SMART_PWR_DOWN: bool = false;

/// `em_enable_msix`.
pub static EM_ENABLE_MSIX: AtomicI32 = AtomicI32::new(0);

/// `{ PCI_VENDOR_INTEL, product }` of `em_devices[]`.
const fn intel(product: u32) -> PciMatchid {
    PciMatchid {
        pm_vid: PCI_VENDOR_INTEL as PciVendorId,
        pm_pid: product as PciProductId,
    }
}

/// `em_devices[]`: the PCI device id table.
pub static EM_DEVICES: [PciMatchid; 198] = [
    intel(PCI_PRODUCT_INTEL_80003ES2LAN_CPR_DPT),
    intel(PCI_PRODUCT_INTEL_80003ES2LAN_SDS_DPT),
    intel(PCI_PRODUCT_INTEL_80003ES2LAN_CPR_SPT),
    intel(PCI_PRODUCT_INTEL_80003ES2LAN_SDS_SPT),
    intel(PCI_PRODUCT_INTEL_82540EM),
    intel(PCI_PRODUCT_INTEL_82540EM_LOM),
    intel(PCI_PRODUCT_INTEL_82540EP),
    intel(PCI_PRODUCT_INTEL_82540EP_LOM),
    intel(PCI_PRODUCT_INTEL_82540EP_LP),
    intel(PCI_PRODUCT_INTEL_82541EI),
    intel(PCI_PRODUCT_INTEL_82541EI_MOBILE),
    intel(PCI_PRODUCT_INTEL_82541ER),
    intel(PCI_PRODUCT_INTEL_82541ER_LOM),
    intel(PCI_PRODUCT_INTEL_82541GI),
    intel(PCI_PRODUCT_INTEL_82541GI_LF),
    intel(PCI_PRODUCT_INTEL_82541GI_MOBILE),
    intel(PCI_PRODUCT_INTEL_82542),
    intel(PCI_PRODUCT_INTEL_82543GC_COPPER),
    intel(PCI_PRODUCT_INTEL_82543GC_FIBER),
    intel(PCI_PRODUCT_INTEL_82544EI_COPPER),
    intel(PCI_PRODUCT_INTEL_82544EI_FIBER),
    intel(PCI_PRODUCT_INTEL_82544GC_COPPER),
    intel(PCI_PRODUCT_INTEL_82544GC_LOM),
    intel(PCI_PRODUCT_INTEL_82545EM_COPPER),
    intel(PCI_PRODUCT_INTEL_82545EM_FIBER),
    intel(PCI_PRODUCT_INTEL_82545GM_COPPER),
    intel(PCI_PRODUCT_INTEL_82545GM_FIBER),
    intel(PCI_PRODUCT_INTEL_82545GM_SERDES),
    intel(PCI_PRODUCT_INTEL_82546EB_COPPER),
    intel(PCI_PRODUCT_INTEL_82546EB_FIBER),
    intel(PCI_PRODUCT_INTEL_82546EB_QUAD_CPR),
    intel(PCI_PRODUCT_INTEL_82546GB_COPPER),
    intel(PCI_PRODUCT_INTEL_82546GB_FIBER),
    intel(PCI_PRODUCT_INTEL_82546GB_PCIE),
    intel(PCI_PRODUCT_INTEL_82546GB_QUAD_CPR),
    intel(PCI_PRODUCT_INTEL_82546GB_QUAD_CPR_K),
    intel(PCI_PRODUCT_INTEL_82546GB_SERDES),
    intel(PCI_PRODUCT_INTEL_82546GB_2),
    intel(PCI_PRODUCT_INTEL_82547EI),
    intel(PCI_PRODUCT_INTEL_82547EI_MOBILE),
    intel(PCI_PRODUCT_INTEL_82547GI),
    intel(PCI_PRODUCT_INTEL_82571EB_AF),
    intel(PCI_PRODUCT_INTEL_82571EB_AT),
    intel(PCI_PRODUCT_INTEL_82571EB_COPPER),
    intel(PCI_PRODUCT_INTEL_82571EB_FIBER),
    intel(PCI_PRODUCT_INTEL_82571EB_QUAD_CPR),
    intel(PCI_PRODUCT_INTEL_82571EB_QUAD_CPR_LP),
    intel(PCI_PRODUCT_INTEL_82571EB_QUAD_FBR),
    intel(PCI_PRODUCT_INTEL_82571EB_SERDES),
    intel(PCI_PRODUCT_INTEL_82571EB_SDS_DUAL),
    intel(PCI_PRODUCT_INTEL_82571EB_SDS_QUAD),
    intel(PCI_PRODUCT_INTEL_82571PT_QUAD_CPR),
    intel(PCI_PRODUCT_INTEL_82572EI_COPPER),
    intel(PCI_PRODUCT_INTEL_82572EI_FIBER),
    intel(PCI_PRODUCT_INTEL_82572EI_SERDES),
    intel(PCI_PRODUCT_INTEL_82572EI),
    intel(PCI_PRODUCT_INTEL_82573E),
    intel(PCI_PRODUCT_INTEL_82573E_IAMT),
    intel(PCI_PRODUCT_INTEL_82573E_PM),
    intel(PCI_PRODUCT_INTEL_82573L),
    intel(PCI_PRODUCT_INTEL_82573L_PL_1),
    intel(PCI_PRODUCT_INTEL_82573L_PL_2),
    intel(PCI_PRODUCT_INTEL_82573V_PM),
    intel(PCI_PRODUCT_INTEL_82574L),
    intel(PCI_PRODUCT_INTEL_82574LA),
    intel(PCI_PRODUCT_INTEL_82575EB_COPPER),
    intel(PCI_PRODUCT_INTEL_82575EB_SERDES),
    intel(PCI_PRODUCT_INTEL_82575GB_QUAD_CPR),
    intel(PCI_PRODUCT_INTEL_82575GB_QP_PM),
    intel(PCI_PRODUCT_INTEL_82576),
    intel(PCI_PRODUCT_INTEL_82576_FIBER),
    intel(PCI_PRODUCT_INTEL_82576_SERDES),
    intel(PCI_PRODUCT_INTEL_82576_QUAD_COPPER),
    intel(PCI_PRODUCT_INTEL_82576_QUAD_CU_ET2),
    intel(PCI_PRODUCT_INTEL_82576_NS),
    intel(PCI_PRODUCT_INTEL_82576_NS_SERDES),
    intel(PCI_PRODUCT_INTEL_82576_SERDES_QUAD),
    intel(PCI_PRODUCT_INTEL_82577LC),
    intel(PCI_PRODUCT_INTEL_82577LM),
    intel(PCI_PRODUCT_INTEL_82578DC),
    intel(PCI_PRODUCT_INTEL_82578DM),
    intel(PCI_PRODUCT_INTEL_82579LM),
    intel(PCI_PRODUCT_INTEL_82579V),
    intel(PCI_PRODUCT_INTEL_I210_COPPER),
    intel(PCI_PRODUCT_INTEL_I210_COPPER_OEM1),
    intel(PCI_PRODUCT_INTEL_I210_COPPER_IT),
    intel(PCI_PRODUCT_INTEL_I210_FIBER),
    intel(PCI_PRODUCT_INTEL_I210_SERDES),
    intel(PCI_PRODUCT_INTEL_I210_SGMII),
    intel(PCI_PRODUCT_INTEL_I210_COPPER_NF),
    intel(PCI_PRODUCT_INTEL_I210_SERDES_NF),
    intel(PCI_PRODUCT_INTEL_I211_COPPER),
    intel(PCI_PRODUCT_INTEL_I217_LM),
    intel(PCI_PRODUCT_INTEL_I217_V),
    intel(PCI_PRODUCT_INTEL_I218_LM),
    intel(PCI_PRODUCT_INTEL_I218_LM_2),
    intel(PCI_PRODUCT_INTEL_I218_LM_3),
    intel(PCI_PRODUCT_INTEL_I218_V),
    intel(PCI_PRODUCT_INTEL_I218_V_2),
    intel(PCI_PRODUCT_INTEL_I218_V_3),
    intel(PCI_PRODUCT_INTEL_I219_LM),
    intel(PCI_PRODUCT_INTEL_I219_LM2),
    intel(PCI_PRODUCT_INTEL_I219_LM3),
    intel(PCI_PRODUCT_INTEL_I219_LM4),
    intel(PCI_PRODUCT_INTEL_I219_LM5),
    intel(PCI_PRODUCT_INTEL_I219_LM6),
    intel(PCI_PRODUCT_INTEL_I219_LM7),
    intel(PCI_PRODUCT_INTEL_I219_LM8),
    intel(PCI_PRODUCT_INTEL_I219_LM9),
    intel(PCI_PRODUCT_INTEL_I219_LM10),
    intel(PCI_PRODUCT_INTEL_I219_LM11),
    intel(PCI_PRODUCT_INTEL_I219_LM12),
    intel(PCI_PRODUCT_INTEL_I219_LM13),
    intel(PCI_PRODUCT_INTEL_I219_LM14),
    intel(PCI_PRODUCT_INTEL_I219_LM15),
    intel(PCI_PRODUCT_INTEL_I219_LM16),
    intel(PCI_PRODUCT_INTEL_I219_LM17),
    intel(PCI_PRODUCT_INTEL_I219_LM18),
    intel(PCI_PRODUCT_INTEL_I219_LM19),
    intel(PCI_PRODUCT_INTEL_I219_LM20),
    intel(PCI_PRODUCT_INTEL_I219_LM21),
    intel(PCI_PRODUCT_INTEL_I219_LM22),
    intel(PCI_PRODUCT_INTEL_I219_LM23),
    intel(PCI_PRODUCT_INTEL_I219_LM24),
    intel(PCI_PRODUCT_INTEL_I219_LM25),
    intel(PCI_PRODUCT_INTEL_I219_LM27),
    intel(PCI_PRODUCT_INTEL_I219_V),
    intel(PCI_PRODUCT_INTEL_I219_V2),
    intel(PCI_PRODUCT_INTEL_I219_V4),
    intel(PCI_PRODUCT_INTEL_I219_V5),
    intel(PCI_PRODUCT_INTEL_I219_V6),
    intel(PCI_PRODUCT_INTEL_I219_V7),
    intel(PCI_PRODUCT_INTEL_I219_V8),
    intel(PCI_PRODUCT_INTEL_I219_V9),
    intel(PCI_PRODUCT_INTEL_I219_V10),
    intel(PCI_PRODUCT_INTEL_I219_V11),
    intel(PCI_PRODUCT_INTEL_I219_V12),
    intel(PCI_PRODUCT_INTEL_I219_V13),
    intel(PCI_PRODUCT_INTEL_I219_V14),
    intel(PCI_PRODUCT_INTEL_I219_V15),
    intel(PCI_PRODUCT_INTEL_I219_V16),
    intel(PCI_PRODUCT_INTEL_I219_V17),
    intel(PCI_PRODUCT_INTEL_I219_V18),
    intel(PCI_PRODUCT_INTEL_I219_V19),
    intel(PCI_PRODUCT_INTEL_I219_V20),
    intel(PCI_PRODUCT_INTEL_I219_V21),
    intel(PCI_PRODUCT_INTEL_I219_V22),
    intel(PCI_PRODUCT_INTEL_I219_V23),
    intel(PCI_PRODUCT_INTEL_I219_V24),
    intel(PCI_PRODUCT_INTEL_I219_V25),
    intel(PCI_PRODUCT_INTEL_I219_V27),
    intel(PCI_PRODUCT_INTEL_82580_COPPER),
    intel(PCI_PRODUCT_INTEL_82580_FIBER),
    intel(PCI_PRODUCT_INTEL_82580_SERDES),
    intel(PCI_PRODUCT_INTEL_82580_SGMII),
    intel(PCI_PRODUCT_INTEL_82580_COPPER_DUAL),
    intel(PCI_PRODUCT_INTEL_82580_QUAD_FIBER),
    intel(PCI_PRODUCT_INTEL_DH89XXCC_SGMII),
    intel(PCI_PRODUCT_INTEL_DH89XXCC_SERDES),
    intel(PCI_PRODUCT_INTEL_DH89XXCC_BPLANE),
    intel(PCI_PRODUCT_INTEL_DH89XXCC_SFP),
    intel(PCI_PRODUCT_INTEL_82583V),
    intel(PCI_PRODUCT_INTEL_I350_COPPER),
    intel(PCI_PRODUCT_INTEL_I350_FIBER),
    intel(PCI_PRODUCT_INTEL_I350_SERDES),
    intel(PCI_PRODUCT_INTEL_I350_SGMII),
    intel(PCI_PRODUCT_INTEL_I354_BP_1GBPS),
    intel(PCI_PRODUCT_INTEL_I354_BP_2_5GBPS),
    intel(PCI_PRODUCT_INTEL_I354_SGMII),
    intel(PCI_PRODUCT_INTEL_ICH8_82567V_3),
    intel(PCI_PRODUCT_INTEL_ICH8_IFE),
    intel(PCI_PRODUCT_INTEL_ICH8_IFE_G),
    intel(PCI_PRODUCT_INTEL_ICH8_IFE_GT),
    intel(PCI_PRODUCT_INTEL_ICH8_IGP_AMT),
    intel(PCI_PRODUCT_INTEL_ICH8_IGP_C),
    intel(PCI_PRODUCT_INTEL_ICH8_IGP_M),
    intel(PCI_PRODUCT_INTEL_ICH8_IGP_M_AMT),
    intel(PCI_PRODUCT_INTEL_ICH9_BM),
    intel(PCI_PRODUCT_INTEL_ICH9_IFE),
    intel(PCI_PRODUCT_INTEL_ICH9_IFE_G),
    intel(PCI_PRODUCT_INTEL_ICH9_IFE_GT),
    intel(PCI_PRODUCT_INTEL_ICH9_IGP_AMT),
    intel(PCI_PRODUCT_INTEL_ICH9_IGP_C),
    intel(PCI_PRODUCT_INTEL_ICH9_IGP_M),
    intel(PCI_PRODUCT_INTEL_ICH9_IGP_M_AMT),
    intel(PCI_PRODUCT_INTEL_ICH9_IGP_M_V),
    intel(PCI_PRODUCT_INTEL_ICH10_D_BM_LF),
    intel(PCI_PRODUCT_INTEL_ICH10_D_BM_LM),
    intel(PCI_PRODUCT_INTEL_ICH10_D_BM_V),
    intel(PCI_PRODUCT_INTEL_ICH10_R_BM_LF),
    intel(PCI_PRODUCT_INTEL_ICH10_R_BM_LM),
    intel(PCI_PRODUCT_INTEL_ICH10_R_BM_V),
    intel(PCI_PRODUCT_INTEL_EP80579_LAN_1),
    intel(PCI_PRODUCT_INTEL_EP80579_LAN_2),
    intel(PCI_PRODUCT_INTEL_EP80579_LAN_3),
    intel(PCI_PRODUCT_INTEL_EP80579_LAN_4),
    intel(PCI_PRODUCT_INTEL_EP80579_LAN_5),
    intel(PCI_PRODUCT_INTEL_EP80579_LAN_6),
];

/// `EM_TX_OP_THRESHOLD`: the free transmit descriptors needed before a packet is tried.
pub fn em_tx_op_threshold(sc: &EmCore) -> u32 {
    sc.sc_tx_slots / 32
}

/// A copy of `args` (at most 15 bytes) that lives as long as the kernel: the interrupts'
/// names, which `evcount(9)` keeps, and the name the shared code prints.
fn em_leak_name(args: fmt::Arguments<'_>) -> &'static str {
    struct Buf {
        b: [u8; 16],
        n: usize,
    }
    impl fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for &c in s.as_bytes() {
                if self.n < self.b.len() - 1 {
                    self.b[self.n] = c;
                    self.n += 1;
                }
            }
            Ok(())
        }
    }
    let mut buf = Buf { b: [0; 16], n: 0 };
    let _ = buf.write_fmt(args);
    let n = buf.n;
    match MBox::new(M_DEVBUF, M_NOWAIT, buf.b) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("em"),
        None => "em",
    }
}

/// The core behind an interrupt handler's argument (the device's softc), once built.
#[cfg(target_arch = "aarch64")]
fn em_core_of(arg: &AnyArc) -> Option<&'static EmCore> {
    arg.downcast_ref::<EmSoftc>().and_then(EmSoftc::core)
}

/// The core itself, for the traits' `&self` methods.
fn em_static(sc: &EmCore) -> &'static EmCore {
    match sc.me.get() {
        Some(&sc) => sc,
        None => kpanic(format_args!("em: core used before it was leaked")),
    }
}

// OpenBSD Device Interface Entry Points

/// `em_probe`: whether the adapter is one of `em_devices[]`.
pub fn em_probe(pa: &PciArgs) -> i32 {
    pci_matchbyid(pa, &EM_DEVICES)
}

/// `em_defer_attach`: the EP80579's attach once its GCU (which owns the MDIO bus) is
/// attached.
pub fn em_defer_attach(dev: &DevRef, _arg: Option<&AnyArc>) {
    let Some(psc) = dev.softc().downcast_ref::<EmSoftc>() else {
        return;
    };
    let Some(sc) = psc.core() else {
        return;
    };

    let Some(gcu) = em_lookup_gcu(dev) else {
        printf(format_args!(
            "{}: No GCU found, deferred attachment failed\n",
            sc.name
        ));

        em_disestablish(psc, sc, false);

        em_stop(sc, true);

        em_free_pci_resources(psc, Some(sc));
        return;
    };

    sc.with_hw(|hw| hw.gcu = Some(gcu));

    em_attach_miibus(dev);

    em_setup_interface(sc);

    sc.with_hw(|hw| {
        let _ = em_setup_link(hw);
        em_update_link_status(sc, hw);
    });
}

/// `em_attach`: identifies the hardware, allocates the resources and initializes the
/// hardware.
pub fn em_attach(dev: &DevRef, psc: &EmSoftc, pa: &PciArgs) {
    let name = em_leak_name(format_args!("{}", dev.xname()));

    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };

    // The shared code's state, on the stack until the core is built.
    let mut hw = EmHw::new();

    // Determine hardware revision
    em_identify_hardware(&mut hw, pa, name);

    // Only use MSI on the newer PCIe parts, with the exception of 82571/82572 due to "Byte
    // Enables 2 and 3 Are Not Set" errata
    let msi_ok = pa.flags & PCI_FLAGS_MSI_ENABLED != 0 && hw.mac_type > em_82572;

    // Parameters (to be read from user)
    let (tx_slots, rx_slots) = if hw.mac_type >= em_82544 {
        (EM_MAX_TXD, EM_MAX_RXD)
    } else {
        (EM_MAX_TXD_82543, EM_MAX_RXD_82543)
    };
    hw.autoneg = DO_AUTO_NEG;
    hw.wait_autoneg_complete = WAIT_FOR_AUTO_NEG_DEFAULT;
    hw.autoneg_advertised = AUTONEG_ADV_DEFAULT;
    hw.tbi_compatibility_en = true;

    hw.phy_init_script = 1;
    hw.phy_reset_disable = false;

    // EM_MASTER_SLAVE is not defined.
    hw.master_slave = em_ms_hw_default;

    // This controls when hardware reports transmit completion status.
    hw.report_tx_early = true;

    let Ok(plan) = em_allocate_pci_resources(dev, psc, pa, &mut hw, msi_ok, name) else {
        // err_pci:
        em_free_pci_resources(psc, None);
        return;
    };

    // Initialize eeprom parameters
    let _ = em_init_eeprom_params(&mut hw);

    // Set the max frame size assuming standard Ethernet sized frames.
    hw.max_frame_size = match hw.mac_type {
        em_82573 => {
            let mut eeprom_data = [0u16; 1];

            // 82573 only supports Jumbo frames if ASPM is disabled.
            let _ = em_read_eeprom(&mut hw, EEPROM_INIT_3GIO_3, 1, &mut eeprom_data);
            if eeprom_data[0] & EEPROM_WORD1A_ASPM_MASK != 0 {
                ETHER_MAX_LEN as u32
            } else {
                // Allow Jumbo frames: 9K Jumbo Frame size
                9234
            }
        }
        em_82571 | em_82572 | em_82574 | em_82575 | em_82576 | em_82580 | em_i210 | em_i350
        | em_ich9lan | em_ich10lan | em_pch2lan | em_pch_lpt | em_pch_spt | em_pch_cnp
        | em_pch_tgp | em_pch_adp | em_pch_mtp | em_pch_ptp | em_80003es2lan => {
            // 9K Jumbo Frame size
            9234
        }
        em_pchlan => 4096,
        em_82542_rev2_0 | em_82542_rev2_1 | em_ich8lan => {
            // Adapters that do not support Jumbo frames
            ETHER_MAX_LEN as u32
        }
        _ => MAX_JUMBO_FRAME_SIZE,
    };

    hw.min_frame_size = (ETHER_MIN_LEN + ETHER_CRC_LEN) as u32;

    em_get_bus_info(&mut hw);
    let dma64 = hw.bus_type == em_bus_type_pci_express;

    let Ok((tx_ring, rx_ring)) = em_allocate_desc_rings(name, dmat, tx_slots, rx_slots, dma64)
    else {
        printf(format_args!(
            "{name}: Unable to allocate descriptor ring memory\n"
        ));
        em_free_pci_resources(psc, None);
        return;
    };

    let sc = em_core_new(EmCoreArgs {
        name,
        xname: *dev.xname_bytes(),
        pc: pa.pc,
        tag: pa.tag,
        dmat,
        dma64,
        hw,
        tx_slots,
        rx_slots,
        tx_ring,
        rx_ring,
        plan,
    });
    let _ = psc.core.set(sc);
    let mac_type = sc.mac_type;

    // Initialize the hardware
    let mut defer = false;
    match sc.with_hw(|hw| em_hardware_init(sc, hw)) {
        Ok(()) => {}
        Err(Errno::EAGAIN) => {
            defer = true;
            config_defer(
                dev,
                Deferred {
                    func: em_defer_attach,
                    arg: None,
                },
            );
        }
        Err(_) => {
            printf(format_args!("{name}: Unable to initialize the hardware\n"));
            em_free_pci_resources(psc, Some(sc));
            return;
        }
    }

    let read = sc.with_hw(|hw| {
        if matches!(
            mac_type,
            em_80003es2lan | em_82575 | em_82576 | em_82580 | em_i210 | em_i350
        ) {
            let reg = em_read_reg(&sc.regs, E1000_STATUS);
            hw.bus_func = ((reg & E1000_STATUS_FUNC_MASK) >> E1000_STATUS_FUNC_SHIFT) as u8;

            match hw.bus_func {
                0 => hw.swfw = E1000_SWFW_PHY0_SM,
                1 => hw.swfw = E1000_SWFW_PHY1_SM,
                2 => hw.swfw = E1000_SWFW_PHY2_SM,
                3 => hw.swfw = E1000_SWFW_PHY3_SM,
                _ => {}
            }
        } else {
            hw.bus_func = 0;
        }

        // Copy the permanent MAC address out of the EEPROM
        match em_read_mac_addr(hw) {
            Err(v) if v < 0 => None,
            _ => Some(hw.mac_addr),
        }
    });
    let Some(mac_addr) = read else {
        printf(format_args!(
            "{name}: EEPROM read error while reading mac address\n"
        ));
        em_free_pci_resources(psc, Some(sc));
        return;
    };

    sc.ac.ac_enaddr.set(mac_addr);

    // Setup OS specific network interface
    if !defer {
        em_setup_interface(sc);
    }

    sc.with_hw(|hw| {
        // Initialize statistics
        em_clear_hw_cntrs(hw);
        // NKSTAT > 0: em_kstat_attach(sc); kstat(4) is not configured.
        hw.get_link_status = true;
        if !defer {
            em_update_link_status(sc, hw);
        }
    });

    // EM_DEBUG is not defined: no ", mac %#x phy %#x".
    printf(format_args!(
        ", address {}\n",
        Str(&ether_sprintf(&sc.ac.ac_enaddr.get()))
    ));

    sc.with_hw(|hw| {
        // Indicate SOL/IDER usage
        if em_check_phy_reset_block(hw).is_err() {
            printf(format_args!(
                "{name}: PHY reset is blocked due to SOL/IDER session.\n"
            ));
        }

        // Identify 82544 on PCI-X
        sc.pcix_82544.store(
            hw.bus_type == em_bus_type_pcix && hw.mac_type == em_82544,
            Ordering::Relaxed,
        );

        hw.icp_xxxx_is_link_up = false;
    });
}

/// What the attach hands `em_core_new`.
struct EmCoreArgs {
    /// `DEVNAME(sc)`.
    name: &'static str,
    /// `sc_dev.dv_xname`, for the interface.
    xname: [u8; 16],
    /// `osdep.em_pa.pa_pc`.
    pc: PciChipsetRef,
    /// `osdep.em_pa.pa_tag`.
    tag: Pcitag,
    /// `sc_dmat`.
    dmat: DmaRef,
    /// `sc_dmaflags & BUS_DMA_64BIT`.
    dma64: bool,
    /// The shared code's state, its `osdep` set.
    hw: EmHw,
    /// `sc_tx_slots`.
    tx_slots: u32,
    /// `sc_rx_slots`.
    rx_slots: u32,
    /// The queue's transmit ring.
    tx_ring: DmaBuf,
    /// The queue's receive ring.
    rx_ring: DmaBuf,
    /// The interrupts.
    plan: EmIntrPlan,
}

/// The core, built from the attach's values and leaked; its timeouts fixed on it.
fn em_core_new(a: EmCoreArgs) -> &'static EmCore {
    let Some(acb) = MBox::new(M_DEVBUF, M_WAITOK, Arpcom::new()) else {
        kpanic(format_args!("em: malloc(M_WAITOK) failed"));
    };
    let ac: &'static Arpcom = MBox::leak(acb);

    let mut regs = EmHw::new();
    regs.osdep.clone_from(&a.hw.osdep);
    regs.mac_type = a.hw.mac_type;

    let tbi = EmTbi::default();
    tbi.store(&a.hw);

    let mut rings = Some((a.tx_ring, a.rx_ring));
    let plan = a.plan;
    let Some(queues) = MArray::new(M_DEVBUF, M_WAITOK, 1, |_| {
        let Some((tx, rx)) = rings.take() else {
            kpanic(format_args!("em: one queue only"));
        };
        EmQueue {
            me: plan.que_me,
            eims: plan.que_eims,
            tx: Mutexed::new(IPL_NET, EmTx::new(tx)),
            rx: Mutexed::new(IPL_NET, EmRx::new(rx)),
            rx_refill: Timeout::unset(),
        }
    }) else {
        kpanic(format_args!("em: malloc(M_WAITOK) failed"));
    };

    let Some(core) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        EmCore {
            name: a.name,
            ac,
            pc: a.pc,
            tag: a.tag,
            dmat: a.dmat,
            dma64: AtomicBool::new(a.dma64),
            mac_type: a.hw.mac_type,
            regs,
            hw: Mutexed::new(IPL_NET, a.hw),
            tbi,
            media: Ifmedia::new(),
            timer_handle: Timeout::unset(),
            tx_fifo_timer_handle: Timeout::unset(),
            sfflock: Rwlocked::new("emsff", ()),
            part_num: AtomicU32::new(0),
            link_active: AtomicBool::new(false),
            link_speed: AtomicU16::new(0),
            link_duplex: AtomicU16::new(0),
            smartspeed: AtomicU32::new(0),
            tx_int_delay: EM_TIDV,
            tx_abs_int_delay: EM_TADV,
            rx_int_delay: EM_RDTR,
            rx_abs_int_delay: EM_RADV,
            sc_tx_slots: a.tx_slots,
            sc_rx_slots: a.rx_slots,
            sc_rx_buffer_len: EM_RXBUFFER_2048,
            mbuf_cluster_failed: AtomicU64::new(0),
            no_tx_dma_setup: AtomicU64::new(0),
            watchdog_events: AtomicU64::new(0),
            tx_fifo_size: AtomicU32::new(0),
            tx_fifo_head: AtomicU32::new(0),
            tx_fifo_reset_cnt: AtomicU64::new(0),
            tx_fifo_wrk_cnt: AtomicU64::new(0),
            tx_head_addr: AtomicU32::new(0),
            pcix_82544: AtomicBool::new(false),
            msix: plan.msix,
            legacy_irq: plan.legacy_irq,
            msix_linkvec: plan.msix_linkvec,
            msix_linkmask: AtomicU32::new(0),
            msix_queuesmask: AtomicU32::new(0),
            num_queues: 1,
            queues,
            #[cfg(target_arch = "aarch64")]
            barrier: plan.barrier,
            intr_live: AtomicBool::new(true),
            me: OnceStatic::new(),
        },
    ) else {
        kpanic(format_args!("em: malloc(M_WAITOK) failed"));
    };
    let sc: &'static EmCore = MBox::leak(core);
    let _ = sc.me.set(sc);

    let mut xname = a.xname;
    if let Some(last) = xname.last_mut() {
        *last = 0;
    }
    sc.ifp().if_xname.set(xname);

    let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, sc) else {
        kpanic(format_args!("em: malloc(M_WAITOK) failed"));
    };
    let arg = MArc::erase(arg);
    sc.timer_handle
        .set_shared(em_local_timer, arg.clone(), KCLOCK_NONE, 0);
    sc.tx_fifo_timer_handle
        .set_shared(em_82547_move_tail, arg, KCLOCK_NONE, 0);
    for (i, que) in sc.queues.iter().enumerate() {
        let Some(qarg) = MArc::new(M_DEVBUF, M_WAITOK, EmQueRef { sc, que: i }) else {
            kpanic(format_args!("em: malloc(M_WAITOK) failed"));
        };
        que.rx_refill
            .set_shared(em_rxrefill, MArc::erase(qarg), KCLOCK_NONE, 0);
    }
    sc
}

// Transmit entry point

/// `em_start`: called by the stack to initiate a transmit. It stays as long as there are
/// packets to transmit and transmit resources are available; otherwise the send queue is
/// marked active and the packet waits there.
pub fn em_start(sc: &'static EmCore, ifq: &'static Ifqueue) {
    let ifp = sc.ifp();
    let que = sc.que(0); // Use only first queue.
    let mac_type = sc.mac_type;
    let slots = sc.sc_tx_slots;
    let mut post = false;

    if !sc.link_active.load(Ordering::Relaxed) {
        let _ = ifq_purge(ifq);
        return;
    }

    let mut g = que.tx.lock();
    let tx = &mut *g;

    // calculate free space
    let mut free = tx.tail;
    if free <= tx.head {
        free += slots;
    }
    free -= tx.head;

    if mac_type != em_82547 {
        tx.ring_sync(DmaSync::POSTREAD | DmaSync::POSTWRITE);
    }

    loop {
        // use 2 because cksum setup can use an extra slot
        if EM_MAX_SCATTER + 2 > free {
            ifq_set_oactive(ifq);
            break;
        }

        let Some(m) = ifq_dequeue(ifq) else {
            break;
        };

        let slot = tx.head;
        let used = match em_encap(sc, que, tx, m) {
            Ok(used) => used,
            Err(m) => {
                drop(m);
                continue;
            }
        };

        kassert!(used <= free);

        free -= used;

        let m = em_tx_pkt(&mut tx.pkts, slot).map.lent();

        // Send a copy of the frame to the BPF listener
        if let Some(m) = m
            && ifp.if_bpf.is_set()
        {
            let _ = bpf_mtap_ether(&ifp.if_bpf, m, BPF_DIRECTION_OUT);
        }

        // Set timeout in case hardware has problems transmitting
        ifp.if_timer.set(EM_TX_TIMEOUT);

        if mac_type == em_82547 {
            let len = m.map_or(0, |m| m.m_pkthdr().len.get());

            if sc.link_duplex() == HALF_DUPLEX {
                em_82547_move_tail_locked(sc, que, tx);
            } else {
                e1000_write_reg(&sc.regs, e1000_tdt(que.me), tx.head);
                em_82547_update_fifo_head(sc, len);
            }
        }

        post = true;
    }

    if mac_type != em_82547 {
        tx.ring_sync(DmaSync::PREREAD | DmaSync::PREWRITE);
        // Advance the Transmit Descriptor Tail (Tdt), this tells the E1000 that this frame
        // is available to transmit.
        if post {
            e1000_write_reg(&sc.regs, e1000_tdt(que.me), tx.head);
        }
    }
}

// Ioctl entry point

/// `em_ioctl`: called when the user wants to configure the interface; at `splnet`.
pub fn em_ioctl(
    sc: &'static EmCore,
    ifp: &'static Ifnet,
    command: u64,
    data: &mut [u8],
) -> Result<(), Errno> {
    let _s = splraise(IPL_NET);
    let mut error: Result<(), Errno> = Ok(());

    match command {
        SIOCSIFADDR => {
            if ifp.if_flags.get() & IFF_UP == 0 {
                ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
                em_init(sc);
            }
        }

        SIOCSIFFLAGS => {
            if ifp.if_flags.get() & IFF_UP != 0 {
                // If only the PROMISC or ALLMULTI flag changes, then don't do a full
                // re-init of the chip, just update the Rx filter.
                if ifp.if_flags.get() & IFF_RUNNING != 0 {
                    error = Err(Errno::ENETRESET);
                } else {
                    em_init(sc);
                }
            } else if ifp.if_flags.get() & IFF_RUNNING != 0 {
                em_stop(sc, false);
            }
        }

        SIOCSIFMEDIA | SIOCGIFMEDIA => {
            // Check SOL/IDER usage
            if command == SIOCSIFMEDIA && sc.with_hw(|hw| em_check_phy_reset_block(hw)).is_err() {
                printf(format_args!(
                    "{}: Media change is blocked due to SOL/IDER session.\n",
                    sc.name
                ));
            } else {
                error = ifmedia_ioctl(ifp, data, &sc.media, command);
            }
        }

        SIOCGIFRXR => {
            let ifr = hal::mem::pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
            // The ring's accounting, copied out of its lock before the copyout.
            let rxr = sc.que(0).rx.lock().rxr;
            error = if_rxr_ioctl(ifr.ifr_data() as usize, None, EM_MCLBYTES, &rxr);
        }

        SIOCGIFSFFPAGE => match sc.sfflock.write_flags(RW_INTR) {
            Err(e) => error = Err(e),
            Ok(_sff) => {
                let sff = hal::mem::pod::view_mut::<IfSffpage>(data, 0).ok_or(Errno::EINVAL)?;
                error = sc.with_hw(|hw| em_get_sffpage(hw, sff));
            }
        },

        _ => {
            error = ether_ioctl(ifp, sc.ac, command, data);
        }
    }

    if error == Err(Errno::ENETRESET) {
        if ifp.if_flags.get() & IFF_RUNNING != 0 {
            em_disable_intr(sc);
            em_iff(sc);
            if sc.mac_type == em_82542_rev2_0 {
                sc.with_hw(|hw| em_initialize_receive_unit(sc, hw));
            }
            em_enable_intr(sc);
        }
        error = Ok(());
    }

    error
}

// Watchdog entry point

/// `em_watchdog`: called whenever hardware quits transmitting.
pub fn em_watchdog(sc: &'static EmCore) {
    let ifp = sc.ifp();
    let que = sc.que(0); // Use only first queue.

    // If we are in this routine because of pause frames, then don't reset the hardware.
    if e1000_read_reg(&sc.regs, E1000_STATUS) & E1000_STATUS_TXOFF != 0 {
        ifp.if_timer.set(EM_TX_TIMEOUT);
        return;
    }
    let (head, tail) = {
        let tx = que.tx.lock();
        (tx.head, tx.tail)
    };
    printf(format_args!(
        "{}: watchdog: head {} tail {} TDH {} TDT {}\n",
        sc.name,
        head,
        tail,
        e1000_read_reg(&sc.regs, e1000_tdh(que.me)),
        e1000_read_reg(&sc.regs, e1000_tdt(que.me))
    ));

    em_init(sc);

    sc.watchdog_events.fetch_add(1, Ordering::Relaxed);
}

// Init entry point

/// `em_init`: the stack's init entry point, and the driver's way back to a consistent
/// state.
pub fn em_init(sc: &'static EmCore) {
    let ifp = sc.ifp();
    let mac_type = sc.mac_type;
    let _s = splraise(IPL_NET);

    em_stop(sc, false);

    let ok = sc.with_hw(|hw| {
        // Packet Buffer Allocation (PBA)
        // Writing PBA sets the receive portion of the buffer the remainder is used for the
        // transmit buffer.
        //
        // Devices before the 82547 had a Packet Buffer of 64K.
        //   Default allocation: PBA=48K for Rx, leaving 16K for Tx.
        // After the 82547 the buffer was reduced to 40K.
        //   Default allocation: PBA=30K for Rx, leaving 10K for Tx.
        //   Note: default does not leave enough room for Jumbo Frame >10k.
        let pba = match mac_type {
            em_82547 | em_82547_rev_2 => {
                // 82547: Total Packet Buffer is 40K
                let pba = if hw.max_frame_size > EM_RXBUFFER_8192 {
                    E1000_PBA_22K // 22K for Rx, 18K for Tx
                } else {
                    E1000_PBA_30K // 30K for Rx, 10K for Tx
                };
                sc.tx_fifo_head.store(0, Ordering::Relaxed);
                sc.tx_head_addr
                    .store(pba << EM_TX_HEAD_ADDR_SHIFT, Ordering::Relaxed);
                sc.tx_fifo_size.store(
                    (E1000_PBA_40K - pba) << EM_PBA_BYTES_SHIFT,
                    Ordering::Relaxed,
                );
                pba
            }
            // Total Packet Buffer on these is 48k
            em_82571 | em_82572 | em_82575 | em_82576 | em_82580 | em_80003es2lan | em_i350 => {
                E1000_PBA_32K // 32K for Rx, 16K for Tx
            }
            em_i210 => E1000_PBA_34K,
            em_82573 => {
                // 82573: Total Packet Buffer is 32K
                // Jumbo frames not supported
                E1000_PBA_12K // 12K for Rx, 20K for Tx
            }
            em_82574 => {
                // Total Packet Buffer is 40k
                E1000_PBA_20K // 20K for Rx, 20K for Tx
            }
            em_ich8lan => E1000_PBA_8K,
            em_ich9lan | em_ich10lan => {
                // Boost Receive side for jumbo frames
                if hw.max_frame_size > EM_RXBUFFER_4096 {
                    E1000_PBA_14K
                } else {
                    E1000_PBA_10K
                }
            }
            em_pchlan | em_pch2lan | em_pch_lpt | em_pch_spt | em_pch_cnp | em_pch_tgp
            | em_pch_adp | em_pch_mtp | em_pch_ptp => E1000_PBA_26K,
            _ => {
                // Devices before 82547 had a Packet Buffer of 64K.
                if hw.max_frame_size > EM_RXBUFFER_8192 {
                    E1000_PBA_40K // 40K for Rx, 24K for Tx
                } else {
                    E1000_PBA_48K // 48K for Rx, 16K for Tx
                }
            }
        };
        e1000_write_reg(&sc.regs, E1000_PBA, pba);

        // Get the latest mac address, User can use a LAA
        hw.mac_addr = sc.ac.ac_enaddr.get();

        // Initialize the hardware
        if em_hardware_init(sc, hw).is_err() {
            printf(format_args!(
                "{}: Unable to initialize the hardware\n",
                sc.name
            ));
            return false;
        }
        em_update_link_status(sc, hw);

        e1000_write_reg(&sc.regs, E1000_VET, u32::from(ETHERTYPE_VLAN));
        if ifp.if_capabilities.get() & IFCAP_VLAN_HWTAGGING != 0 {
            em_enable_hw_vlans(sc);
        }
        true
    });
    if !ok {
        return;
    }

    // Prepare transmit descriptors and buffers
    if em_setup_transmit_structures(sc).is_err() {
        printf(format_args!(
            "{}: Could not setup transmit structures\n",
            sc.name
        ));
        em_stop(sc, false);
        return;
    }
    sc.with_hw(|hw| em_initialize_transmit_unit(sc, hw));

    // Prepare receive descriptors and buffers
    if em_setup_receive_structures(sc).is_err() {
        printf(format_args!(
            "{}: Could not setup receive structures\n",
            sc.name
        ));
        em_stop(sc, false);
        return;
    }
    sc.with_hw(|hw| em_initialize_receive_unit(sc, hw));

    // SMALL_KERNEL is not defined.
    // em_setup_queues_msix never fails (it panics on a MAC without MSI-X), so the C's
    // "Can't setup msix queues" is never printed.
    if sc.msix {
        em_setup_queues_msix(sc);
    }

    // Program promiscuous mode and multicast filters.
    em_iff(sc);

    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
    ifq_clr_oactive(ifp.if_snd());

    let _ = Pin::static_ref(&sc.timer_handle).add_sec(1);
    sc.with_hw(|hw| {
        em_clear_hw_cntrs(hw);
        em_enable_intr(sc);

        // Don't reset the phy next time init gets called
        hw.phy_reset_disable = true;
    });
}

// Interrupt Service routine

/// `em_intr` through the device's softc: not mine until the core exists.
#[cfg(target_arch = "aarch64")]
fn em_intr_shared(arg: &AnyArc, _irq: &InIrq) -> i32 {
    em_core_of(arg).map_or(0, em_intr)
}

/// `em_intr`: the INTx and MSI interrupt handler (one queue).
pub fn em_intr(sc: &'static EmCore) -> i32 {
    let ifp = sc.ifp();

    let reg_icr = e1000_read_reg(&sc.regs, E1000_ICR);
    let mut test_icr = reg_icr;
    if sc.mac_type >= em_82571 {
        test_icr = reg_icr & E1000_ICR_INT_ASSERTED;
    }
    if test_icr == 0 {
        return 0;
    }

    if ifp.if_flags.get() & IFF_RUNNING != 0 {
        let que = &sc.queues[0]; // single queue
        em_txeof(sc, que);
        em_rxeof(sc, que);
    }

    // Link status change
    if reg_icr & (E1000_ICR_RXSEQ | E1000_ICR_LSC) != 0 {
        kernel_lock();
        sc.with_hw(|hw| {
            hw.get_link_status = true;
            let _ = em_check_for_link(hw);
            em_update_link_status(sc, hw);
        });
        kernel_unlock();
    }

    1
}

// Media Ioctl callback

/// `em_media_status`: what `ifconfig` shows of the media (through `ifmedia_ioctl`).
pub fn em_media_status(sc: &'static EmCore, ifmr: &mut Ifmediareq) {
    sc.with_hw(|hw| {
        let _ = em_check_for_link(hw);
        em_update_link_status(sc, hw);

        ifmr.ifm_status = IFM_AVALID;
        ifmr.ifm_active = IFM_ETHER;

        if !sc.link_active.load(Ordering::Relaxed) {
            ifmr.ifm_active |= IFM_NONE;
            return;
        }

        ifmr.ifm_status |= IFM_ACTIVE;

        if hw.media_type == em_media_type_fiber || hw.media_type == em_media_type_internal_serdes {
            let fiber_type = if sc.mac_type == em_82545 {
                IFM_1000_LX
            } else {
                IFM_1000_SX
            };
            ifmr.ifm_active |= fiber_type | IFM_FDX;
        } else {
            match sc.link_speed.load(Ordering::Relaxed) {
                10 => ifmr.ifm_active |= IFM_10_T,
                100 => ifmr.ifm_active |= IFM_100_TX,
                1000 => ifmr.ifm_active |= IFM_1000_T,
                _ => {}
            }

            if sc.link_duplex() == FULL_DUPLEX {
                ifmr.ifm_active |= em_flowstatus(hw) | IFM_FDX;
            } else {
                ifmr.ifm_active |= IFM_HDX;
            }

            if ifm_subtype(ifmr.ifm_active) == IFM_1000_T {
                let mut gsr: u16 = 0;
                let _ = em_read_phy_reg(hw, PHY_1000T_STATUS, &mut gsr);
                if u32::from(gsr) & SR_1000T_MS_CONFIG_RES != 0 {
                    ifmr.ifm_active |= IFM_ETH_MASTER;
                }
            }
        }
    });
}

/// `em_media_change`: called when the user changes speed/duplex with `ifconfig media`
/// (through `ifmedia_ioctl`).
pub fn em_media_change(sc: &'static EmCore) -> Result<(), Errno> {
    let ifm_media = sc.media.ifm_media.get();

    if ifm_type(ifm_media) != IFM_ETHER {
        return Err(Errno::EINVAL);
    }

    sc.with_hw(|hw| {
        match ifm_subtype(ifm_media) {
            IFM_AUTO => {
                hw.autoneg = DO_AUTO_NEG;
                hw.autoneg_advertised = AUTONEG_ADV_DEFAULT;
            }
            IFM_1000_LX | IFM_1000_SX | IFM_1000_T => {
                hw.autoneg = DO_AUTO_NEG;
                hw.autoneg_advertised = ADVERTISE_1000_FULL;
            }
            IFM_100_TX => {
                hw.autoneg = 0;
                hw.autoneg_advertised = 0;
                hw.forced_speed_duplex = if ifm_media & IFM_GMASK == IFM_FDX {
                    em_100_full
                } else {
                    em_100_half
                };
            }
            IFM_10_T => {
                hw.autoneg = 0;
                hw.autoneg_advertised = 0;
                hw.forced_speed_duplex = if ifm_media & IFM_GMASK == IFM_FDX {
                    em_10_full
                } else {
                    em_10_half
                };
            }
            _ => {
                printf(format_args!("{}: Unsupported media type\n", sc.name));
            }
        }

        // As the speed/duplex settings may have changed we need to reset the PHY.
        hw.phy_reset_disable = false;
    });

    em_init(sc);

    Ok(())
}

/// `em_flowstatus`: the flow control the link negotiated, as media options.
pub fn em_flowstatus(hw: &mut EmHw) -> u64 {
    let mut ar: u16 = 0;
    let mut lpar: u16 = 0;

    if hw.media_type == em_media_type_fiber || hw.media_type == em_media_type_internal_serdes {
        return 0;
    }

    let _ = em_read_phy_reg(hw, PHY_AUTONEG_ADV, &mut ar);
    let _ = em_read_phy_reg(hw, PHY_LP_ABILITY, &mut lpar);

    if ar & NWAY_AR_PAUSE != 0 && lpar & NWAY_LPAR_PAUSE != 0 {
        IFM_FLOW | IFM_ETH_TXPAUSE | IFM_ETH_RXPAUSE
    } else if ar & NWAY_AR_PAUSE == 0
        && ar & NWAY_AR_ASM_DIR != 0
        && lpar & NWAY_LPAR_PAUSE != 0
        && lpar & NWAY_LPAR_ASM_DIR != 0
    {
        IFM_FLOW | IFM_ETH_TXPAUSE
    } else if ar & NWAY_AR_PAUSE != 0
        && ar & NWAY_AR_ASM_DIR != 0
        && lpar & NWAY_LPAR_PAUSE == 0
        && lpar & NWAY_LPAR_ASM_DIR != 0
    {
        IFM_FLOW | IFM_ETH_RXPAUSE
    } else {
        0
    }
}

/// `em_encap`: maps the mbuf to transmit descriptors from the ring's head; the slots used,
/// or the mbuf back when it cannot be sent (the caller frees it). Under the transmit lock.
fn em_encap(sc: &EmCore, que: &EmQueue, tx: &mut EmTx, mut m: MbufBox) -> Result<u32, MbufBox> {
    let mac_type = sc.mac_type;
    let slots = sc.sc_tx_slots;
    let mut txd_upper: u32 = 0;
    let mut txd_lower: u32 = 0;
    let mut used: u32 = 0;

    // For 82544 Workaround
    let mut desc_array = DescArray::default();

    // get a dmamap for this packet from the next free slot
    let mut head = tx.head;
    let first = head;
    let map = &mut em_tx_pkt(&mut tx.pkts, first).map;

    match map.load(m, Dir::ToDevice, true) {
        Ok(()) => {}
        Err((mut back, Errno::EFBIG)) => {
            let r = match m_defrag(&mut back, M_DONTWAIT) {
                Ok(()) => map.load(back, Dir::ToDevice, true),
                Err(e) => Err((back, e)),
            };
            if let Err((back, _)) = r {
                sc.no_tx_dma_setup.fetch_add(1, Ordering::Relaxed);
                return Err(back);
            }
        }
        Err((back, _)) => {
            sc.no_tx_dma_setup.fetch_add(1, Ordering::Relaxed);
            return Err(back);
        }
    }

    map.sync(DmaSync::PREWRITE);

    if mac_type == em_82547 {
        tx.ring_sync(DmaSync::POSTREAD | DmaSync::POSTWRITE);
    }

    let EmTx {
        ring,
        pkts,
        txd_cmd,
        active_checksum_context,
        ..
    } = tx;
    let map = &mut em_tx_pkt(pkts, first).map;
    let Some(mb) = map.lent() else {
        kpanic(format_args!("{}: loaded map without its mbuf", sc.name));
    };

    if mac_type >= em_82575 && mac_type <= em_i210 {
        if mb.m_pkthdr().csum_flags.get() & M_TCP_TSO != 0 {
            used += em_tso_setup(sc, que, ring, mb, head, &mut txd_upper, &mut txd_lower);
            if used == 0 {
                // The C returns with the map loaded (row 1601): unload it, so the mbuf
                // goes back whole.
                m = match map.unload() {
                    Some(m) => m,
                    None => kpanic(format_args!("{}: loaded map without its mbuf", sc.name)),
                };
                return Err(m);
            }
        } else {
            used += em_tx_ctx_setup(sc, que, ring, mb, head, &mut txd_upper, &mut txd_lower);
        }
    } else if mac_type >= em_82543 {
        used += em_transmit_checksum_setup(
            ring,
            *txd_cmd,
            active_checksum_context,
            mb,
            head,
            &mut txd_upper,
            &mut txd_lower,
        );
    } else {
        txd_upper = 0;
        txd_lower = 0;
    }

    head += used;
    if head >= slots {
        head -= slots;
    }

    let pcix_82544 = sc.pcix_82544.load(Ordering::Relaxed);
    let mut last = head;
    for seg in map.segs() {
        // If sc is 82544 and on PCI-X bus
        if pcix_82544 {
            // Check the Address and Length combination and split the data accordingly
            let array_elements = em_fill_descriptors(seg.addr, seg.len as u32, &mut desc_array);
            for d in &desc_array.descriptor[..array_elements as usize] {
                ring.write(
                    head as usize * TXD,
                    EmTxDesc {
                        buffer_addr: d.address.to_le(),
                        lower: EmTxDescLower::from_data(
                            (*txd_cmd | txd_lower | u32::from(d.length as u16)).to_le(),
                        ),
                        upper: EmTxDescUpper::from_data(txd_upper.to_le()),
                    },
                );
                last = head;
                head += 1;
                if head == slots {
                    head = 0;
                }
                used += 1;
            }
        } else {
            ring.write(
                head as usize * TXD,
                EmTxDesc {
                    buffer_addr: seg.addr.to_le(),
                    lower: EmTxDescLower::from_data(
                        (*txd_cmd | txd_lower | seg.len as u32).to_le(),
                    ),
                    upper: EmTxDescUpper::from_data(txd_upper.to_le()),
                },
            );
            last = head;
            head += 1;
            if head == slots {
                head = 0;
            }
            used += 1;
        }
    }

    // Find out if we are in VLAN mode
    if NVLAN > 0 && mb.flags() & M_VLANTAG != 0 && (mac_type < em_82575 || mac_type > em_i210) {
        let mut desc: EmTxDesc = ring.read(last as usize * TXD);
        // Set the VLAN id
        let mut fields = desc.upper.fields();
        fields.special = mb.m_pkthdr().ether_vtag.get().to_le();
        desc.upper = EmTxDescUpper::from_fields(fields);
        // Tell hardware to add tag
        desc.lower = EmTxDescLower::from_data(desc.lower.data() | E1000_TXD_CMD_VLE.to_le());
        ring.write(last as usize * TXD, desc);
    }

    // mark the packet with the mbuf and last desc slot
    em_tx_pkt(pkts, first).eop = last;

    tx.head = head;

    // Last Descriptor of Packet needs End Of Packet (EOP) and Report Status (RS)
    let mut desc = tx.txd(last);
    desc.lower = EmTxDescLower::from_data(
        desc.lower.data() | (E1000_TXD_CMD_EOP | E1000_TXD_CMD_RS).to_le(),
    );
    tx.ring.write(last as usize * TXD, desc);

    if mac_type == em_82547 {
        tx.ring_sync(DmaSync::PREREAD | DmaSync::PREWRITE);
    }

    Ok(used)
}

// 82547 workaround to avoid controller hang in half-duplex environment. The workaround is to
// avoid queuing a large packet that would span the internal Tx FIFO ring boundary. We need
// to reset the FIFO pointers in this case. We do that only when FIFO is quiescent.

/// `em_82547_move_tail_locked`: hands the queued packets to the 82547 one by one, as long as
/// each fits the transmit FIFO. Under the transmit lock.
fn em_82547_move_tail_locked(sc: &EmCore, que: &EmQueue, tx: &EmTx) {
    let regs = &sc.regs;
    let slots = sc.sc_tx_slots;
    let mut length: u16 = 0;

    let mut hw_tdt = e1000_read_reg(regs, e1000_tdt(que.me)) as u16;
    let sw_tdt = tx.head as u16;

    while hw_tdt != sw_tdt {
        let tx_desc = tx.txd(u32::from(hw_tdt));
        length = length.wrapping_add(tx_desc.lower.flags().length);
        let eop = tx_desc.lower.data() & E1000_TXD_CMD_EOP != 0;
        hw_tdt += 1;
        if u32::from(hw_tdt) == slots {
            hw_tdt = 0;
        }

        if eop {
            if em_82547_fifo_workaround(sc, que, i32::from(length)) {
                sc.tx_fifo_wrk_cnt.fetch_add(1, Ordering::Relaxed);
                let _ = Pin::static_ref(&em_static(sc).tx_fifo_timer_handle).add(1);
                break;
            }
            e1000_write_reg(regs, e1000_tdt(que.me), u32::from(hw_tdt));
            em_82547_update_fifo_head(sc, i32::from(length));
            length = 0;
        }
    }
}

/// `em_82547_move_tail`: `tx_fifo_timer_handle`'s function.
fn em_82547_move_tail(arg: &AnyArc) {
    let Some(&sc) = arg.downcast_ref::<&'static EmCore>() else {
        return;
    };
    let que = sc.que(0); // single queue chip
    let tx = que.tx.lock();
    em_82547_move_tail_locked(sc, que, &tx);
}

/// `em_82547_fifo_workaround`: whether a packet of `len` bytes must wait (the FIFO could not
/// be reset).
fn em_82547_fifo_workaround(sc: &EmCore, que: &EmQueue, len: i32) -> bool {
    let fifo_pkt_len = em_roundup(len as u32 + EM_FIFO_HDR, EM_FIFO_HDR);

    if sc.link_duplex() == HALF_DUPLEX {
        let fifo_space = sc
            .tx_fifo_size
            .load(Ordering::Relaxed)
            .wrapping_sub(sc.tx_fifo_head.load(Ordering::Relaxed));

        if fifo_pkt_len >= EM_82547_PKT_THRESH.wrapping_add(fifo_space) {
            return !em_82547_tx_fifo_reset(sc, que);
        }
    }
    false
}

/// `em_82547_update_fifo_head`: accounts a packet of `len` bytes in the transmit FIFO.
fn em_82547_update_fifo_head(sc: &EmCore, len: i32) {
    let fifo_pkt_len = em_roundup(len as u32 + EM_FIFO_HDR, EM_FIFO_HDR);

    // tx_fifo_head is always 16 byte aligned
    let mut head = sc.tx_fifo_head.load(Ordering::Relaxed) + fifo_pkt_len;
    let size = sc.tx_fifo_size.load(Ordering::Relaxed);
    if head >= size {
        head -= size;
    }
    sc.tx_fifo_head.store(head, Ordering::Relaxed);
}

/// `em_82547_tx_fifo_reset`: resets the transmit FIFO pointers if the FIFO is quiescent.
fn em_82547_tx_fifo_reset(sc: &EmCore, que: &EmQueue) -> bool {
    let regs = &sc.regs;

    if e1000_read_reg(regs, e1000_tdt(que.me)) == e1000_read_reg(regs, e1000_tdh(que.me))
        && e1000_read_reg(regs, E1000_TDFT) == e1000_read_reg(regs, E1000_TDFH)
        && e1000_read_reg(regs, E1000_TDFTS) == e1000_read_reg(regs, E1000_TDFHS)
        && e1000_read_reg(regs, E1000_TDFPC) == 0
    {
        // Disable TX unit
        let tctl = e1000_read_reg(regs, E1000_TCTL);
        e1000_write_reg(regs, E1000_TCTL, tctl & !E1000_TCTL_EN);

        // Reset FIFO pointers
        let tx_head_addr = sc.tx_head_addr.load(Ordering::Relaxed);
        e1000_write_reg(regs, E1000_TDFT, tx_head_addr);
        e1000_write_reg(regs, E1000_TDFH, tx_head_addr);
        e1000_write_reg(regs, E1000_TDFTS, tx_head_addr);
        e1000_write_reg(regs, E1000_TDFHS, tx_head_addr);

        // Re-enable TX unit
        e1000_write_reg(regs, E1000_TCTL, tctl);
        e1000_write_flush(regs);

        sc.tx_fifo_head.store(0, Ordering::Relaxed);
        sc.tx_fifo_reset_cnt.fetch_add(1, Ordering::Relaxed);

        true
    } else {
        false
    }
}

/// `em_iff`: programs the promiscuous mode and the multicast filter.
pub fn em_iff(sc: &EmCore) {
    let ifp = sc.ifp();
    let ac = sc.ac;
    let regs = &sc.regs;
    let mut mta = [0u8; MAX_NUM_MULTICAST_ADDRESSES * ETH_LENGTH_OF_ADDRESS];
    let mut i = 0;

    sc.with_hw(|hw| {
        if sc.mac_type == em_82542_rev2_0 {
            let mut reg_rctl = e1000_read_reg(regs, E1000_RCTL);
            if u32::from(hw.pci_cmd_word) & CMD_MEM_WRT_INVALIDATE != 0 {
                em_pci_clear_mwi(hw);
            }
            reg_rctl |= E1000_RCTL_RST;
            e1000_write_reg(regs, E1000_RCTL, reg_rctl);
            msec_delay(5);
        }

        let mut reg_rctl = e1000_read_reg(regs, E1000_RCTL);
        reg_rctl &= !(E1000_RCTL_MPE | E1000_RCTL_UPE);
        ifp.if_flags.set(ifp.if_flags.get() & !IFF_ALLMULTI);

        if ifp.if_flags.get() & IFF_PROMISC != 0
            || ac.ac_multirangecnt.get() > 0
            || ac.ac_multicnt.get() as usize > MAX_NUM_MULTICAST_ADDRESSES
        {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_ALLMULTI);
            reg_rctl |= E1000_RCTL_MPE;
            if ifp.if_flags.get() & IFF_PROMISC != 0 {
                reg_rctl |= E1000_RCTL_UPE;
            }
        } else {
            for e in ac.multiaddrs().iter() {
                let Some(slot) = mta.get_mut(i..i + ETH_LENGTH_OF_ADDRESS) else {
                    break;
                };
                slot.copy_from_slice(&e.enm_addrlo);
                i += ETH_LENGTH_OF_ADDRESS;
            }

            em_mc_addr_list_update(hw, &mta[..i], ac.ac_multicnt.get() as u32, 0);
        }

        e1000_write_reg(regs, E1000_RCTL, reg_rctl);

        if sc.mac_type == em_82542_rev2_0 {
            let mut reg_rctl = e1000_read_reg(regs, E1000_RCTL);
            reg_rctl &= !E1000_RCTL_RST;
            e1000_write_reg(regs, E1000_RCTL, reg_rctl);
            msec_delay(5);
            if u32::from(hw.pci_cmd_word) & CMD_MEM_WRT_INVALIDATE != 0 {
                em_pci_set_mwi(hw);
            }
        }
    });
}

// Timer routine

/// `em_local_timer`: checks the link (SmartSpeed) every second.
fn em_local_timer(arg: &AnyArc) {
    let Some(&sc) = arg.downcast_ref::<&'static EmCore>() else {
        return;
    };

    let _ = Pin::static_ref(&sc.timer_handle).add_sec(1);

    let _s = splraise(IPL_NET);
    sc.with_hw(|hw| em_smartspeed(sc, hw));

    // NKSTAT > 0: em_kstat_read(sc->kstat) under kstat_mtx; kstat(4) is not configured.
}

/// `em_update_link_status`: follows the link up and down, sets the interface's link state
/// and baudrate. In a hardware section.
pub fn em_update_link_status(sc: &EmCore, hw: &mut EmHw) {
    let ifp = sc.ifp();
    let regs = &sc.regs;
    let mac_type = sc.mac_type;

    let link_state = if e1000_read_reg(regs, E1000_STATUS) & E1000_STATUS_LU != 0 {
        if !sc.link_active.load(Ordering::Relaxed) {
            let mut speed = sc.link_speed.load(Ordering::Relaxed);
            let mut duplex = sc.link_duplex();
            let _ = em_get_speed_and_duplex(hw, &mut speed, &mut duplex);
            sc.link_speed.store(speed, Ordering::Relaxed);
            sc.link_duplex.store(duplex, Ordering::Relaxed);
            // Check if we may set SPEED_MODE bit on PCI-E
            if speed == SPEED_1000
                && matches!(
                    mac_type,
                    em_82571 | em_82572 | em_82575 | em_82576 | em_82580
                )
            {
                let tarc0 = e1000_read_reg(regs, E1000_TARC0) | SPEED_MODE_BIT;
                e1000_write_reg(regs, E1000_TARC0, tarc0);
            }
            sc.link_active.store(true, Ordering::Relaxed);
            // Reset SmartSpeed state
            sc.smartspeed.store(0, Ordering::Relaxed);
            ifp.if_baudrate.set(if_mbps(u64::from(speed)));
        }
        if sc.link_duplex() == FULL_DUPLEX {
            LINK_STATE_FULL_DUPLEX
        } else {
            LINK_STATE_HALF_DUPLEX
        }
    } else {
        if sc.link_active.load(Ordering::Relaxed) {
            ifp.if_baudrate.set(0);
            sc.link_speed.store(0, Ordering::Relaxed);
            sc.link_duplex.store(0, Ordering::Relaxed);
            sc.link_active.store(false, Ordering::Relaxed);
        }
        LINK_STATE_DOWN
    };
    if ifp.if_link_state.get() != link_state {
        ifp.if_link_state.set(link_state);
        if_link_state_change(ifp);
    }

    // Disable TSO for 10/100 speeds to avoid some hardware issues
    let tso_capable = mac_type >= em_82575 && mac_type <= em_i210;
    match sc.link_speed.load(Ordering::Relaxed) {
        SPEED_10 | SPEED_100 if tso_capable => {
            ifp.if_capabilities
                .set(ifp.if_capabilities.get() & !(IFCAP_TSOv4 | IFCAP_TSOv6));
        }
        SPEED_1000 if tso_capable => {
            ifp.if_capabilities
                .set(ifp.if_capabilities.get() | IFCAP_TSOv4 | IFCAP_TSOv6);
        }
        _ => {}
    }
}

/// `em_stop`: stops all traffic on the adapter (a global reset of the MAC unless
/// `softonly`) and frees the transmit and receive buffers. The hardware section ends
/// before the barriers; the rings are freed after them.
pub fn em_stop(sc: &'static EmCore, softonly: bool) {
    let que = sc.que(0); // Use only first queue.
    let ifp = sc.ifp();

    // Tell the stack that the interface is no longer active
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);

    let _ = que.rx_refill.del();
    let _ = sc.timer_handle.del();
    let _ = sc.tx_fifo_timer_handle.del();

    sc.with_hw(|hw| {
        if !softonly {
            em_disable_intr(sc);
        }
        if sc.mac_type >= em_pch_spt {
            em_flush_desc_rings(sc);
        }
        if !softonly {
            let _ = em_reset_hw(hw);
        }
    });

    em_intr_barrier(sc);
    // Before `if_attach` (the EP80579's failed deferred attach) the send queue is not
    // made yet: the C's `ifq_barrier` returns at once on its NULL serializer
    // (ifq.c:191-194), and clearing a zeroed queue's oactive changes nothing.
    let snd = ifp.rt.get().map(|rt| &rt.if_snd);
    if let Some(snd) = snd {
        ifq_barrier(snd);
    }

    kassert!(ifp.if_flags.get() & IFF_RUNNING == 0);

    if let Some(snd) = snd {
        ifq_clr_oactive(snd);
    }
    ifp.if_timer.set(0);

    em_free_transmit_structures(sc);
    em_free_receive_structures(sc);
}

/// `intr_barrier(sc->sc_intrhand)`, while the interrupt is established.
#[cfg(target_arch = "aarch64")]
fn em_intr_barrier(sc: &EmCore) {
    if sc.intr_live.load(Ordering::Acquire)
        && let Some(ih) = sc.barrier
    {
        intr_barrier_wait(intr_barrier_target(ih));
    }
}

/// No interrupt is established off arm64 before N10: nothing to wait for.
#[cfg(not(target_arch = "aarch64"))]
fn em_intr_barrier(_sc: &EmCore) {}

/// `em_identify_hardware`: determines the hardware revision from the PCI attach arguments.
pub fn em_identify_hardware(hw: &mut EmHw, pa: &PciArgs, name: &str) {
    // Make sure our PCI config space has the necessary stuff set
    hw.pci_cmd_word = pa.pc.conf_read(pa.tag, PCI_COMMAND_STATUS_REG) as u16;

    // Save off the information about this board
    hw.vendor_id = pci_vendor(pa.id) as u16;
    hw.device_id = pci_product(pa.id) as u16;

    let reg = pa.pc.conf_read(pa.tag, PCI_CLASS_REG);
    hw.revision_id = pci_revision(reg) as u8;

    let reg = pa.pc.conf_read(pa.tag, PCI_SUBSYS_ID_REG);
    hw.subsystem_vendor_id = pci_vendor(reg) as u16;
    hw.subsystem_id = pci_product(reg) as u16;

    // Identify the MAC
    if em_set_mac_type(hw).is_err() {
        printf(format_args!("{name}: Unknown MAC Type\n"));
    }

    if hw.mac_type == em_pchlan {
        hw.revision_id = (pci_product(pa.id) & 0x0f) as u8;
    }

    if matches!(
        hw.mac_type,
        em_82541 | em_82541_rev_2 | em_82547 | em_82547_rev_2
    ) {
        hw.phy_init_script = 1;
    }
}

/// `em_legacy_irq_quirk_spt`: the SPT quirk of the legacy interrupt.
fn em_legacy_irq_quirk_spt(sc: &EmCore) {
    let regs = &sc.regs;

    // Legacy interrupt: SPT needs a quirk.
    if sc.mac_type < em_pch_spt {
        return;
    }
    if !sc.legacy_irq {
        return;
    }

    let reg = em_read_reg(regs, E1000_FEXTNVM7) | E1000_FEXTNVM7_SIDE_CLK_UNGATE;
    em_write_reg(regs, E1000_FEXTNVM7, reg);

    let reg = em_read_reg(regs, E1000_FEXTNVM9)
        | E1000_FEXTNVM9_IOSFSB_CLKGATE_DIS
        | E1000_FEXTNVM9_IOSFSB_CLKREQ_DIS;
    em_write_reg(regs, E1000_FEXTNVM9, reg);
}

/// Where the flash of `mac_type` is: none, inside the register BAR (from PCH SPT on), or a
/// BAR of its own (the ICH8 family).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EmFlashAt {
    /// No flash.
    None,
    /// `em_flashoffset` 0xe000 of the register BAR.
    InMem,
    /// The `EM_FLASH` BAR.
    Bar,
}

/// `em_allocate_pci_resources`'s choice of the flash mapping.
fn em_flash_at(mac_type: EmMacType) -> EmFlashAt {
    if mac_type >= em_pch_spt {
        EmFlashAt::InMem
    } else if is_ich8(mac_type) {
        EmFlashAt::Bar
    } else {
        EmFlashAt::None
    }
}

/// `pci_mapreg_map(pa, reg, type, 0, ..)` of a BAR, its mapping only.
#[cfg(target_arch = "aarch64")]
fn em_map(
    pa: &PciArgs,
    reg: i32,
    type_: u32,
) -> Option<hal::dev::mmio::Mmio<hal::dev::mmio::Untyped>> {
    crate::dev::pci::pci_map::pci_mapreg_map(pa, reg, type_, DevCache::Device, 0)
        .ok()
        .map(|(m, _)| m)
}

/// No BAR is mapped off arm64 before N10.
#[cfg(not(target_arch = "aarch64"))]
fn em_map(
    _pa: &PciArgs,
    _reg: i32,
    _type: u32,
) -> Option<hal::dev::mmio::Mmio<hal::dev::mmio::Untyped>> {
    let _ = DevCache::Device;
    None
}

/// `em_allocate_pci_resources`: maps the BARs, builds the osdep (`hw.osdep` set), and
/// establishes the interrupt; what it decided about the interrupts.
fn em_allocate_pci_resources(
    dev: &DevRef,
    psc: &EmSoftc,
    pa: &PciArgs,
    hw: &mut EmHw,
    msi_ok: bool,
    name: &'static str,
) -> Result<EmIntrPlan, Errno> {
    let pc = pa.pc;
    let mac_type = hw.mac_type;

    let val = pc.conf_read(pa.tag, EM_MMBA);
    if PCI_MAPREG_TYPE(val) != PCI_MAPREG_TYPE_MEM {
        printf(format_args!(": mmba is not mem space\n"));
        return Err(Errno::ENXIO);
    }
    let Some(mem) = em_map(pa, EM_MMBA, pci_mapreg_mem_type(val)) else {
        printf(format_args!(": cannot find mem space\n"));
        return Err(Errno::ENXIO);
    };
    let mut osdep = EmOsdep::new(mem, pc, pa.tag);
    osdep.devname = name;

    match mac_type {
        em_82544 | em_82540 | em_82545 | em_82546 | em_82541 | em_82541_rev_2 => {
            // Figure out where our I/O BAR is ?
            let mut rid = PCI_MAPREG_START;
            while rid < PCI_MAPREG_END {
                let val = pc.conf_read(pa.tag, rid);
                if PCI_MAPREG_TYPE(val) == PCI_MAPREG_TYPE_IO {
                    break;
                }
                rid += 4;
                if pci_mapreg_mem_type(val) == PCI_MAPREG_MEM_TYPE_64BIT {
                    rid += 4; // skip high bits, too
                }
            }

            let Some(io) = em_map(pa, rid, PCI_MAPREG_TYPE_IO) else {
                printf(format_args!(": cannot find i/o space\n"));
                return Err(Errno::ENXIO);
            };
            osdep.io = Some(io);

            hw.io_base = 0;
        }
        _ => {}
    }

    // for ICH8 and family we need to find the flash memory
    match em_flash_at(mac_type) {
        EmFlashAt::InMem => osdep.flash = EmFlash::InMem { offset: 0xe000 },
        EmFlashAt::Bar => {
            let val = pc.conf_read(pa.tag, EM_FLASH);
            if PCI_MAPREG_TYPE(val) != PCI_MAPREG_TYPE_MEM {
                printf(format_args!(": flash is not mem space\n"));
                return Err(Errno::ENXIO);
            }

            let Some(flash) = em_map(pa, EM_FLASH, pci_mapreg_mem_type(val)) else {
                printf(format_args!(": cannot find mem space\n"));
                return Err(Errno::ENXIO);
            };
            osdep.flash = EmFlash::Bar(flash);
        }
        EmFlashAt::None => {}
    }

    let Some(osdep) = MArc::new(M_DEVBUF, M_WAITOK, osdep) else {
        printf(format_args!(": unable to allocate queue memory\n"));
        return Err(Errno::ENOMEM);
    };
    hw.osdep = Some(osdep);
    let _ = psc.pc.set(pc);

    // Only one queue for the moment.
    let plan = match em_allocate_msix(dev, psc, pa, hw, msi_ok, name) {
        Some(plan) => plan,
        None => em_allocate_legacy(dev, psc, pa, msi_ok)?,
    };

    // the ICP_xxxx device has multiple, duplicate register sets for use when it is being
    // used as a network processor. Disable those registers here, as they are not necessary
    // in this context and can confuse the system
    if mac_type == em_icp_xxxx {
        let Some((offset, _)) = pci_get_capability(pc, pa.tag, PCI_CAP_ID_ST as i32) else {
            return Ok(plan);
        };
        let offset = offset + PCI_ST_SMIA_OFFSET as i32;
        pc.conf_write(pa.tag, offset, 0x06);
        e1000_write_reg(hw, E1000_IMC1, !0);
        e1000_write_reg(hw, E1000_IMC2, !0);
    }

    Ok(plan)
}

/// `pci_intr_disestablish(pc, sc->sc_intrhand)` (and, with `que`, the queue's MSI-X
/// vector), the cookies taken out of the softc first.
fn em_disestablish(psc: &EmSoftc, sc: &EmCore, que: bool) {
    sc.intr_live.store(false, Ordering::Release);
    let (ih, qtag) = {
        let mut g = psc.intrs.lock();
        (g.ih.take(), if que { g.que.take() } else { None })
    };
    #[cfg(target_arch = "aarch64")]
    if let Some(pc) = psc.pc.get() {
        for e in [ih, qtag].into_iter().flatten() {
            pc.intr_disestablish(e);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop((ih, qtag));
}

/// `em_free_pci_resources`: the interrupts disestablished. The BARs stay mapped and the
/// descriptor rings stay with the core (the module's deviations).
fn em_free_pci_resources(psc: &EmSoftc, sc: Option<&EmCore>) {
    if let Some(sc) = sc {
        em_disestablish(psc, sc, true);
        return;
    }
    let (ih, qtag) = {
        let mut g = psc.intrs.lock();
        (g.ih.take(), g.que.take())
    };
    #[cfg(target_arch = "aarch64")]
    if let Some(pc) = psc.pc.get() {
        for e in [ih, qtag].into_iter().flatten() {
            pc.intr_disestablish(e);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop((ih, qtag));
}

/// `em_hardware_init`: resets the controller, checks the EEPROM, sets the flow control
/// and runs the shared code's initialization; `EAGAIN` when it is deferred (EP80579). In a
/// hardware section.
pub fn em_hardware_init(sc: &EmCore, hw: &mut EmHw) -> Result<(), Errno> {
    let mac_type = sc.mac_type;

    if mac_type >= em_pch_spt {
        em_flush_desc_rings(sc);
    }

    // Issue a global reset
    let _ = em_reset_hw(hw);

    // When hardware is reset, fifo_head is also reset
    sc.tx_fifo_head.store(0, Ordering::Relaxed);

    // Make sure we have a good EEPROM before we read from it
    if em_get_flash_presence_i210(hw) && matches!(em_validate_eeprom_checksum(hw), Err(v) if v < 0)
    {
        // Some PCIe parts fail the first check due to the link being in sleep state, call it
        // again, if it fails a second time its a real issue.
        if matches!(em_validate_eeprom_checksum(hw), Err(v) if v < 0) {
            printf(format_args!(
                "{}: The EEPROM Checksum Is Not Valid\n",
                sc.name
            ));
            return Err(Errno::EIO);
        }
    }

    if em_get_flash_presence_i210(hw) {
        let mut part_num = sc.part_num.load(Ordering::Relaxed);
        let r = em_read_part_num(hw, &mut part_num);
        sc.part_num.store(part_num, Ordering::Relaxed);
        if matches!(r, Err(v) if v < 0) {
            printf(format_args!(
                "{}: EEPROM read error while reading part number\n",
                sc.name
            ));
            return Err(Errno::EIO);
        }
    }

    // Set up smart power down as default off on newer adapters
    if !EM_SMART_PWR_DOWN
        && matches!(
            mac_type,
            em_82571 | em_82572 | em_82575 | em_82576 | em_82580 | em_i210 | em_i350
        )
    {
        let mut phy_tmp: u16 = 0;

        // Speed up time to link by disabling smart power down
        let _ = em_read_phy_reg(hw, IGP02E1000_PHY_POWER_MGMT, &mut phy_tmp);
        phy_tmp &= !(IGP02E1000_PM_SPD as u16);
        let _ = em_write_phy_reg(hw, IGP02E1000_PHY_POWER_MGMT, phy_tmp);
    }

    em_legacy_irq_quirk_spt(sc);

    // These parameters control the automatic generation (Tx) and response (Rx) to Ethernet
    // PAUSE frames.
    // - High water mark should allow for at least two frames to be received after sending
    //   an XOFF.
    // - Low water mark works best when it is very near the high water mark. This allows the
    //   receiver to restart by sending XON when it has drained a bit. Here we use an
    //   arbitrary value of 1500 which will restart after one full frame is pulled from the
    //   buffer. There could be several smaller frames in the buffer and if so they will not
    //   trigger the XON until their total number reduces the buffer by 1500.
    // - The pause time is fairly large at 1000 x 512ns = 512 usec.
    let rx_buffer_size = ((e1000_read_reg(&sc.regs, E1000_PBA) & 0xffff) << 10) as u16;

    hw.fc_high_water = rx_buffer_size.wrapping_sub(em_roundup(hw.max_frame_size, 1024) as u16);
    hw.fc_low_water = hw.fc_high_water.wrapping_sub(1500);
    hw.fc_pause_time = if mac_type == em_80003es2lan {
        0xFFFF
    } else {
        1000
    };
    hw.fc_send_xon = true;
    hw.fc = E1000_FC_FULL;

    em_disable_aspm(sc);

    if let Err(ret_val) = em_init_hw(hw, sc.num_queues) {
        if ret_val == E1000_DEFER_INIT {
            return Err(Errno::EAGAIN);
        }
        printf(format_args!(
            "\n{}: Hardware Initialization Failed: {}\n",
            sc.name, ret_val
        ));
        return Err(Errno::EIO);
    }

    let _ = em_check_for_link(hw);

    Ok(())
}

/// The media words `em_setup_interface` adds with `ifmedia_add`, in its order, and how many
/// there are: the fiber ones or the copper ones (without 1000baseT on an IFE PHY), then
/// autoselect.
pub fn em_media_words(
    media_type: EmMediaType,
    mac_type: EmMacType,
    phy_type: EmPhyType,
) -> ([u64; 7], usize) {
    let mut words = [0u64; 7];
    let mut n = 0;
    let mut add = |w: u64| {
        words[n] = w;
        n += 1;
    };
    let mut fiber_type = IFM_1000_SX;

    if media_type == em_media_type_fiber || media_type == em_media_type_internal_serdes {
        if mac_type == em_82545 {
            fiber_type = IFM_1000_LX;
        }
        add(IFM_ETHER | fiber_type | IFM_FDX);
        add(IFM_ETHER | fiber_type);
    } else {
        add(IFM_ETHER | IFM_10_T);
        add(IFM_ETHER | IFM_10_T | IFM_FDX);
        add(IFM_ETHER | IFM_100_TX);
        add(IFM_ETHER | IFM_100_TX | IFM_FDX);
        if phy_type != em_phy_ife {
            add(IFM_ETHER | IFM_1000_T | IFM_FDX);
            add(IFM_ETHER | IFM_1000_T);
        }
    }
    add(IFM_ETHER | IFM_AUTO);
    (words, n)
}

/// `em_setup_interface`: sets up the network interface and attaches it.
pub fn em_setup_interface(sc: &'static EmCore) {
    let ifp = sc.ifp();

    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!(
            "em_setup_interface: an interface with a driver"
        ));
    }
    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST);
    let mut xflags = IFXF_MPSAFE;
    if sc.dma64() {
        xflags |= IFXF_MBUF_64BIT;
    }
    ifp.if_xflags.set(xflags);

    let (max_frame_size, media_type, phy_type) =
        sc.with_hw(|hw| (hw.max_frame_size, hw.media_type, hw.phy_type));
    let mac_type = sc.mac_type;

    ifp.if_hardmtu
        .set(max_frame_size - ETHER_HDR_LEN as u32 - ETHER_CRC_LEN as u32);
    // ifq_init_maxlen(&ifp->if_snd, ..) before if_attach: the queue is made by it.
    ifp.if_snd_maxlen.set(sc.sc_tx_slots - 1);

    let mut caps = IFCAP_VLAN_MTU;

    if NVLAN > 0 {
        caps |= IFCAP_VLAN_HWTAGGING;
    }

    if mac_type >= em_82543 {
        caps |= IFCAP_CSUM_TCPv4 | IFCAP_CSUM_UDPv4;
    }
    if mac_type >= em_82575 && mac_type <= em_i210 {
        caps |= IFCAP_CSUM_IPv4;
        caps |= IFCAP_CSUM_TCPv6 | IFCAP_CSUM_UDPv6;
        caps |= IFCAP_TSOv4 | IFCAP_TSOv6;
    }
    ifp.if_capabilities.set(caps);

    // Specify the media types supported by this adapter and register callbacks to update
    // media and link information
    ifmedia_init(&sc.media, IFM_IMASK, sc);
    let (words, nwords) = em_media_words(media_type, mac_type, phy_type);
    for &w in &words[..nwords] {
        ifmedia_add(&sc.media, w, 0, 0);
    }
    ifmedia_set(&sc.media, IFM_ETHER | IFM_AUTO);

    if_attach(ifp);
    ether_ifattach(sc.ac);
    em_enable_intr(sc);
}

/// `em_detach`.
pub fn em_detach(psc: &EmSoftc) -> Result<(), Errno> {
    let Some(sc) = psc.core() else {
        em_free_pci_resources(psc, None);
        return Ok(());
    };
    let ifp = sc.ifp();

    em_disestablish(psc, sc, false);

    em_stop(sc, true);

    em_free_pci_resources(psc, Some(sc));

    ether_ifdetach(ifp);
    if_detach(ifp);

    Ok(())
}

/// `em_activate`: stops the interface on suspend, starts it again on resume.
pub fn em_activate(psc: &EmSoftc, act: i32) -> Result<(), Errno> {
    let Some(sc) = psc.core() else {
        return Ok(());
    };
    let ifp = sc.ifp();

    match act {
        DVACT_SUSPEND if ifp.if_flags.get() & IFF_RUNNING != 0 => em_stop(sc, false),
        DVACT_RESUME if ifp.if_flags.get() & IFF_UP != 0 => em_init(sc),
        _ => {}
    }
    Ok(())
}

/// `em_smartspeed`: the SmartSpeed workaround of the 82541 and 82547 (IGP PHYs): with no
/// link at gigabit, give up master/slave and then try a 2-pair downshift. In a hardware
/// section.
fn em_smartspeed(sc: &EmCore, hw: &mut EmHw) {
    let mut phy_tmp: u16 = 0;

    if sc.link_active.load(Ordering::Relaxed)
        || hw.phy_type != em_phy_igp
        || hw.autoneg == 0
        || hw.autoneg_advertised & ADVERTISE_1000_FULL == 0
    {
        return;
    }

    let smartspeed = sc.smartspeed.load(Ordering::Relaxed);
    if smartspeed == 0 {
        // If Master/Slave config fault is asserted twice, we assume back-to-back
        let _ = em_read_phy_reg(hw, PHY_1000T_STATUS, &mut phy_tmp);
        if u32::from(phy_tmp) & SR_1000T_MS_CONFIG_FAULT == 0 {
            return;
        }
        let _ = em_read_phy_reg(hw, PHY_1000T_STATUS, &mut phy_tmp);
        if u32::from(phy_tmp) & SR_1000T_MS_CONFIG_FAULT != 0 {
            let _ = em_read_phy_reg(hw, PHY_1000T_CTRL, &mut phy_tmp);
            if phy_tmp & CR_1000T_MS_ENABLE != 0 {
                phy_tmp &= !CR_1000T_MS_ENABLE;
                let _ = em_write_phy_reg(hw, PHY_1000T_CTRL, phy_tmp);
                sc.smartspeed.fetch_add(1, Ordering::Relaxed);
                if hw.autoneg != 0
                    && em_phy_setup_autoneg(hw).is_ok()
                    && em_read_phy_reg(hw, PHY_CTRL, &mut phy_tmp).is_ok()
                {
                    phy_tmp |= MII_CR_AUTO_NEG_EN | MII_CR_RESTART_AUTO_NEG;
                    let _ = em_write_phy_reg(hw, PHY_CTRL, phy_tmp);
                }
            }
        }
        return;
    } else if smartspeed == EM_SMARTSPEED_DOWNSHIFT {
        // If still no link, perhaps using 2/3 pair cable
        let _ = em_read_phy_reg(hw, PHY_1000T_CTRL, &mut phy_tmp);
        phy_tmp |= CR_1000T_MS_ENABLE;
        let _ = em_write_phy_reg(hw, PHY_1000T_CTRL, phy_tmp);
        if hw.autoneg != 0
            && em_phy_setup_autoneg(hw).is_ok()
            && em_read_phy_reg(hw, PHY_CTRL, &mut phy_tmp).is_ok()
        {
            phy_tmp |= MII_CR_AUTO_NEG_EN | MII_CR_RESTART_AUTO_NEG;
            let _ = em_write_phy_reg(hw, PHY_CTRL, phy_tmp);
        }
    }

    // Restart process after EM_SMARTSPEED_MAX iterations
    let smartspeed = sc.smartspeed.fetch_add(1, Ordering::Relaxed);
    if smartspeed == EM_SMARTSPEED_MAX {
        sc.smartspeed.store(0, Ordering::Relaxed);
    }
}

// Manage DMA'able memory.

/// `em_dma_malloc`: a descriptor ring of `size` bytes, one segment, page aligned, zeroed
/// and mapped coherent.
fn em_dma_malloc(dmat: DmaRef, size: usize, dma64: bool) -> Result<DmaBuf, Errno> {
    DmaBuf::alloc(
        dmat.memory(),
        &DmaReq {
            size,
            align: PAGE_SIZE,
            nowait: false,
            zero: true,
            coherent: true,
            dma64,
            ..DmaReq::default()
        },
    )
}

/// `n` slots, each `wrap` of a map made by `bus_dmamap_create(sc_dmat, size, nsegs,
/// maxsegsz, 0, BUS_DMA_NOWAIT | sc_dmaflags)` outside the ring locks; `what` names them in
/// the C's messages (`TX`, `RX`; `tx_buffer`, `rx_buffer`). The maps are made into a
/// scratch array first, since a slot cannot be made without its map: one more allocation
/// than the C's, at init only.
fn em_create_maps<T>(
    sc: &EmCore,
    n: u32,
    size: usize,
    nsegs: usize,
    maxsegsz: usize,
    what: (&str, &str),
    mut wrap: impl FnMut(MbufMap) -> T,
) -> Result<MArray<T>, Errno> {
    let req = MapReq {
        size,
        nsegments: nsegs,
        maxsegsz,
        boundary: 0,
        nowait: true,
        allocnow: false,
        dma64: sc.dma64(),
    };
    let no_memory = || {
        printf(format_args!(
            "{}: Unable to allocate {} memory\n",
            sc.name, what.1
        ));
        Errno::ENOMEM
    };
    let mut maps: MArray<Option<MbufMap>> =
        MArray::new(M_DEVBUF, M_NOWAIT, n as usize, |_| None).ok_or_else(no_memory)?;
    for slot in maps.iter_mut() {
        match MbufMap::create(sc.dmat, &req) {
            Ok(m) => *slot = Some(m),
            Err(error) => {
                printf(format_args!(
                    "{}: Unable to create {} DMA map, error {}\n",
                    sc.name, what.0, error as i32
                ));
                return Err(error);
            }
        }
    }
    let mut it = maps.iter_mut();
    MArray::new(M_DEVBUF, M_NOWAIT, n as usize, |_| {
        match it.next().and_then(Option::take) {
            Some(m) => wrap(m),
            None => kpanic(format_args!("em: map missing")),
        }
    })
    .ok_or_else(no_memory)
}

/// `em_setup_transmit_structures`: the transmit slots made (`em_allocate_transmit_structures`)
/// and installed, the ring zeroed.
fn em_setup_transmit_structures(sc: &EmCore) -> Result<(), Errno> {
    let nsegments = EM_MAX_SCATTER
        / if sc.pcix_82544.load(Ordering::Relaxed) {
            2
        } else {
            1
        };

    for que in sc.queues.iter() {
        let pkts = em_create_maps(
            sc,
            sc.sc_tx_slots,
            EM_TSO_SIZE,
            nsegments as usize,
            EM_TSO_SEG_SIZE,
            ("TX", "tx_buffer"),
            |map| EmTxPacket { map, eop: 0 },
        )?;

        let mut tx = que.tx.lock();
        tx.ring_sync(DmaSync::PREREAD | DmaSync::PREWRITE);
        tx.pkts = Some(pkts);

        // Clear the old ring contents
        let len = tx.ring.len();
        tx.ring.zero(0, len);

        tx.head = 0;
        tx.tail = 0;

        // Set checksum context
        tx.active_checksum_context = XsumContextT::OffloadNone;
    }

    Ok(())
}

/// `em_initialize_transmit_unit`: enables the transmit unit after a reset. In a hardware
/// section.
fn em_initialize_transmit_unit(sc: &EmCore, hw: &EmHw) {
    let regs = &sc.regs;
    let mac_type = sc.mac_type;
    let slots = sc.sc_tx_slots;

    for que in sc.queues.iter() {
        let me = que.me;
        let mut tx = que.tx.lock();

        // Setup the Base and Length of the Tx Descriptor Ring
        let bus_addr = tx.ring.seg().addr;
        e1000_write_reg(regs, e1000_tdlen(me), slots * TXD as u32);
        e1000_write_reg(regs, e1000_tdbah(me), (bus_addr >> 32) as u32);
        e1000_write_reg(regs, e1000_tdbal(me), bus_addr as u32);

        // Setup the HW Tx Head and Tail descriptor pointers
        e1000_write_reg(regs, e1000_tdt(me), 0);
        e1000_write_reg(regs, e1000_tdh(me), 0);

        // Set the default values for the Tx Inter Packet Gap timer
        let reg_tipg = match mac_type {
            em_82542_rev2_0 | em_82542_rev2_1 => {
                DEFAULT_82542_TIPG_IPGT
                    | (DEFAULT_82542_TIPG_IPGR1 << E1000_TIPG_IPGR1_SHIFT)
                    | (DEFAULT_82542_TIPG_IPGR2 << E1000_TIPG_IPGR2_SHIFT)
            }
            em_80003es2lan => {
                DEFAULT_82543_TIPG_IPGR1
                    | (DEFAULT_80003ES2LAN_TIPG_IPGR2 << E1000_TIPG_IPGR2_SHIFT)
            }
            _ => {
                let ipgt = if hw.media_type == em_media_type_fiber
                    || hw.media_type == em_media_type_internal_serdes
                {
                    DEFAULT_82543_TIPG_IPGT_FIBER
                } else {
                    DEFAULT_82543_TIPG_IPGT_COPPER
                };
                ipgt | (DEFAULT_82543_TIPG_IPGR1 << E1000_TIPG_IPGR1_SHIFT)
                    | (DEFAULT_82543_TIPG_IPGR2 << E1000_TIPG_IPGR2_SHIFT)
            }
        };

        e1000_write_reg(regs, E1000_TIPG, reg_tipg);
        e1000_write_reg(regs, E1000_TIDV, sc.tx_int_delay);
        if mac_type >= em_82540 {
            e1000_write_reg(regs, E1000_TADV, sc.tx_abs_int_delay);
        }

        // Setup Transmit Descriptor Base Settings
        tx.txd_cmd = E1000_TXD_CMD_IFCS;

        if matches!(mac_type, em_82575 | em_82580 | em_82576 | em_i210 | em_i350) {
            // 82575/6 need to enable the TX queue and lack the IDE bit
            let reg_tctl = e1000_read_reg(regs, e1000_txdctl(me)) | E1000_TXDCTL_QUEUE_ENABLE;
            e1000_write_reg(regs, e1000_txdctl(me), reg_tctl);
        } else if sc.tx_int_delay > 0 {
            tx.txd_cmd |= E1000_TXD_CMD_IDE;
        }
    }

    // Program the Transmit Control Register
    let mut reg_tctl =
        E1000_TCTL_PSP | E1000_TCTL_EN | (E1000_COLLISION_THRESHOLD << E1000_CT_SHIFT);
    if mac_type >= em_82571 {
        reg_tctl |= E1000_TCTL_MULR;
    }
    if sc.link_duplex() == FULL_DUPLEX {
        reg_tctl |= E1000_FDX_COLLISION_DISTANCE << E1000_COLD_SHIFT;
    } else {
        reg_tctl |= E1000_HDX_COLLISION_DISTANCE << E1000_COLD_SHIFT;
    }
    // This write will effectively turn on the transmit unit
    e1000_write_reg(regs, E1000_TCTL, reg_tctl);

    // SPT Si errata workaround to avoid data corruption

    if mac_type == em_pch_spt {
        let reg_val = em_read_reg(regs, E1000_IOSFPC) | E1000_RCTL_RDMTS_HEX;
        em_write_reg(regs, E1000_IOSFPC, reg_val);

        let mut reg_val = e1000_read_reg(regs, E1000_TARC0);
        // i218-i219 Specification Update 1.5.4.5
        reg_val &= !E1000_TARC0_CB_MULTIQ_3_REQ;
        reg_val |= E1000_TARC0_CB_MULTIQ_2_REQ;
        e1000_write_reg(regs, E1000_TARC0, reg_val);
    }
}

/// `em_free_transmit_structures`: every slot unloaded, its mbuf freed with it, the slots
/// dropped.
fn em_free_transmit_structures(sc: &EmCore) {
    for que in sc.queues.iter() {
        let pkts = {
            let mut tx = que.tx.lock();
            let pkts = tx.pkts.take();
            tx.ring_sync(DmaSync::POSTREAD | DmaSync::POSTWRITE);
            pkts
        };
        let Some(mut pkts) = pkts else {
            continue;
        };
        for pkt in pkts.iter_mut() {
            if pkt.map.is_loaded() {
                pkt.map.sync(DmaSync::POSTWRITE);
                drop(pkt.map.unload());
            }
        }
    }
}

/// `em_tso_setup`: the advanced context descriptor of a TSO packet at `head`; 1, or 0 when
/// the packet cannot be segmented (the caller drops it).
fn em_tso_setup(
    sc: &EmCore,
    que: &EmQueue,
    ring: &mut DmaBuf,
    mp: &Mbuf,
    head: u32,
    olinfo_status: &mut u32,
    cmd_type_len: &mut u32,
) -> u32 {
    let mut ext = EtherExtracted::default();
    let mut vlan_macip_lens: u32 = 0;
    let mut type_tucmd_mlhl: u32 = 0;
    let mut mss_l4len_idx: u32 = 0;

    *olinfo_status = 0;
    *cmd_type_len = 0;

    if NVLAN > 0 && mp.flags() & M_VLANTAG != 0 {
        let vtag = u32::from(mp.m_pkthdr().ether_vtag.get());
        vlan_macip_lens |= vtag << E1000_ADVTXD_VLAN_SHIFT;
        *cmd_type_len |= E1000_ADVTXD_DCMD_VLE;
    }

    ether_extract_headers(mp, &mut ext);
    let ph_mss = u32::from(mp.m_pkthdr().ph_mss.get());
    let ok = 'out: {
        if ext.tcp.is_none() || ph_mss == 0 {
            break 'out false;
        }

        vlan_macip_lens |= (ETHER_HDR_LEN as u32) << E1000_ADVTXD_MACLEN_SHIFT;

        if ext.ip4.is_some() {
            type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_IPV4;
            *olinfo_status |= E1000_TXD_POPTS_IXSM << 8;
        } else if ext.ip6.is_some() {
            type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_IPV6;
        } else {
            break 'out false;
        }
        true
    };
    if !ok {
        tcpstat_inc(TcpstatCounters::TcpsOutbadtso);
        return 0;
    }

    *cmd_type_len |= E1000_ADVTXD_DTYP_DATA | E1000_ADVTXD_DCMD_IFCS;
    *cmd_type_len |= E1000_ADVTXD_DCMD_DEXT | E1000_ADVTXD_DCMD_TSE;
    *olinfo_status |= ext.paylen << E1000_ADVTXD_PAYLEN_SHIFT;
    vlan_macip_lens |= ext.iphlen;
    type_tucmd_mlhl |= E1000_ADVTXD_DCMD_DEXT | E1000_ADVTXD_DTYP_CTXT;

    type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_L4T_TCP;
    *olinfo_status |= E1000_TXD_POPTS_TXSM << 8;

    mss_l4len_idx |= ph_mss << E1000_ADVTXD_MSS_SHIFT;
    mss_l4len_idx |= ext.tcphlen << E1000_ADVTXD_L4LEN_SHIFT;
    // 82575 needs the queue index added
    if sc.mac_type == em_82575 {
        mss_l4len_idx |= (que.me & 0xff) << 4;
    }

    ring.write(
        head as usize * TXD,
        E1000AdvTxContextDesc {
            vlan_macip_lens: vlan_macip_lens.to_le(),
            u: E1000AdvTxContextDescU::default(),
            type_tucmd_mlhl: type_tucmd_mlhl.to_le(),
            mss_l4len_idx: mss_l4len_idx.to_le(),
        },
    );

    tcpstat_add(
        TcpstatCounters::TcpsOutpkttso,
        u64::from(ext.paylen.div_ceil(ph_mss)),
    );

    1
}

/// `em_tx_ctx_setup`: the advanced context descriptor of the checksum offload (82575 to
/// i210) at `head`; 1, or 0 when none is needed.
fn em_tx_ctx_setup(
    sc: &EmCore,
    que: &EmQueue,
    ring: &mut DmaBuf,
    mp: &Mbuf,
    head: u32,
    olinfo_status: &mut u32,
    cmd_type_len: &mut u32,
) -> u32 {
    let mut ext = EtherExtracted::default();
    let mut vlan_macip_lens: u32 = 0;
    let mut type_tucmd_mlhl: u32 = 0;
    let mut mss_l4len_idx: u32 = 0;
    let mut off = false;
    let csum_flags = mp.m_pkthdr().csum_flags.get();

    *olinfo_status = 0;
    *cmd_type_len = 0;

    // In advanced descriptors the vlan tag must be placed into the context descriptor.
    // Hence we need to make one even if not doing offloads.
    if NVLAN > 0 && mp.flags() & M_VLANTAG != 0 {
        let vtag = u32::from(mp.m_pkthdr().ether_vtag.get());
        vlan_macip_lens |= vtag << E1000_ADVTXD_VLAN_SHIFT;
        *cmd_type_len |= E1000_ADVTXD_DCMD_VLE;
        off = true;
    }

    ether_extract_headers(mp, &mut ext);

    vlan_macip_lens |= (ETHER_HDR_LEN as u32) << E1000_ADVTXD_MACLEN_SHIFT;

    if ext.ip4.is_some() {
        type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_IPV4;
        if csum_flags & M_IPV4_CSUM_OUT != 0 {
            *olinfo_status |= E1000_TXD_POPTS_IXSM << 8;
            off = true;
        }
    } else if ext.ip6.is_some() {
        type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_IPV6;
    }

    *cmd_type_len |= E1000_ADVTXD_DTYP_DATA | E1000_ADVTXD_DCMD_IFCS;
    *cmd_type_len |= E1000_ADVTXD_DCMD_DEXT;
    *olinfo_status |= (mp.m_pkthdr().len.get() as u32) << E1000_ADVTXD_PAYLEN_SHIFT;
    vlan_macip_lens |= ext.iphlen;
    type_tucmd_mlhl |= E1000_ADVTXD_DCMD_DEXT | E1000_ADVTXD_DTYP_CTXT;

    if ext.tcp.is_some() {
        type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_L4T_TCP;
        if csum_flags & M_TCP_CSUM_OUT != 0 {
            *olinfo_status |= E1000_TXD_POPTS_TXSM << 8;
            off = true;
        }
    } else if ext.udp.is_some() {
        type_tucmd_mlhl |= E1000_ADVTXD_TUCMD_L4T_UDP;
        if csum_flags & M_UDP_CSUM_OUT != 0 {
            *olinfo_status |= E1000_TXD_POPTS_TXSM << 8;
            off = true;
        }
    }

    if !off {
        return 0;
    }

    // 82575 needs the queue index added
    if sc.mac_type == em_82575 {
        mss_l4len_idx |= (que.me & 0xff) << 4;
    }

    ring.write(
        head as usize * TXD,
        E1000AdvTxContextDesc {
            vlan_macip_lens: vlan_macip_lens.to_le(),
            u: E1000AdvTxContextDescU::default(),
            type_tucmd_mlhl: type_tucmd_mlhl.to_le(),
            mss_l4len_idx: mss_l4len_idx.to_le(),
        },
    );

    1
}

/// `em_transmit_checksum_setup`: the legacy context descriptor at `head` when the
/// checksum context changes; 1, or 0 when the ring's context already fits (or none is
/// asked).
fn em_transmit_checksum_setup(
    ring: &mut DmaBuf,
    txd_cmd: u32,
    active_checksum_context: &mut XsumContextT,
    mp: &Mbuf,
    head: u32,
    txd_upper: &mut u32,
    txd_lower: &mut u32,
) -> u32 {
    let csum_flags = mp.m_pkthdr().csum_flags.get();

    if csum_flags & M_TCP_CSUM_OUT != 0 {
        *txd_upper = E1000_TXD_POPTS_TXSM << 8;
        *txd_lower = E1000_TXD_CMD_DEXT | E1000_TXD_DTYP_D;
        if *active_checksum_context == XsumContextT::OffloadTcpIp {
            return 0;
        }
        *active_checksum_context = XsumContextT::OffloadTcpIp;
    } else if csum_flags & M_UDP_CSUM_OUT != 0 {
        *txd_upper = E1000_TXD_POPTS_TXSM << 8;
        *txd_lower = E1000_TXD_CMD_DEXT | E1000_TXD_DTYP_D;
        if *active_checksum_context == XsumContextT::OffloadUdpIp {
            return 0;
        }
        *active_checksum_context = XsumContextT::OffloadUdpIp;
    } else {
        *txd_upper = 0;
        *txd_lower = 0;
        return 0;
    }

    // If we reach this point, the checksum offload context needs to be reset.
    ring.write(
        head as usize * TXD,
        em_checksum_context(*active_checksum_context, txd_cmd),
    );

    1
}

/// The legacy context descriptor of `ctx` (TCP or UDP over IPv4 without options).
fn em_checksum_context(ctx: XsumContextT, txd_cmd: u32) -> EmContextDesc {
    let ip_hlen = size_of::<Ip>();
    let tucso = if ctx == XsumContextT::OffloadTcpIp {
        ETHER_HDR_LEN + ip_hlen + TCPHDR_TH_SUM
    } else {
        ETHER_HDR_LEN + ip_hlen + UDPHDR_UH_SUM
    };
    EmContextDesc {
        lower_setup: EmContextDescLowerSetup::from_ip_fields(EmContextDescIpFields {
            ipcss: ETHER_HDR_LEN as u8,
            ipcso: (ETHER_HDR_LEN + offset_of!(Ip, ip_sum)) as u8,
            ipcse: ((ETHER_HDR_LEN + ip_hlen - 1) as u16).to_le(),
        }),
        upper_setup: EmContextDescUpperSetup::from_tcp_fields(EmContextDescTcpFields {
            tucss: (ETHER_HDR_LEN + ip_hlen) as u8,
            tucso: tucso as u8,
            tucse: 0u16.to_le(),
        }),
        cmd_and_length: (txd_cmd | E1000_TXD_CMD_DEXT).to_le(),
        tcp_seg_setup: EmContextDescTcpSegSetup::default(),
    }
}

/// `em_txeof`'s loop, under the transmit lock: the packets the controller finished,
/// unloaded and freed; how many, and whether the ring is empty.
fn em_tx_harvest(sc: &EmCore, tx: &mut EmTx) -> (u32, bool) {
    let slots = sc.sc_tx_slots;
    let mut free: u32 = 0;

    let head = tx.head;
    let mut tail = tx.tail;

    if head == tail {
        return (0, true);
    }

    tx.ring_sync(DmaSync::POSTREAD);

    loop {
        let eop = em_tx_pkt(&mut tx.pkts, tail).eop;
        let desc = tx.txd(eop);

        if u32::from(desc.upper.fields().status) & E1000_TXD_STAT_DD == 0 {
            break;
        }

        let map = &mut em_tx_pkt(&mut tx.pkts, tail).map;
        map.sync(DmaSync::POSTWRITE);
        let m = map.unload();
        kassert!(m.is_some());
        drop(m);

        tail = eop;

        tail += 1;
        if tail == slots {
            tail = 0;
        }

        free += 1;
        if tail == head {
            break;
        }
    }

    tx.ring_sync(DmaSync::PREREAD);

    if free == 0 {
        return (0, false);
    }

    tx.tail = tail;
    (free, tail == head)
}

/// `em_txeof`: reclaims the transmitted packets; the send queue restarted outside the
/// transmit lock.
pub fn em_txeof(sc: &EmCore, que: &EmQueue) {
    let ifp = sc.ifp();

    let (free, empty) = em_tx_harvest(sc, &mut que.tx.lock());
    if free == 0 {
        return;
    }

    if ifq_is_oactive(ifp.if_snd()) {
        ifq_restart(ifp.if_snd());
    } else if empty {
        ifp.if_timer.set(0);
    }
}

/// `em_get_buf`: a cluster for receive slot `i`, its descriptor written. Under the receive
/// lock.
fn em_get_buf(sc: &EmCore, rx: &mut EmRx, i: u32) -> Result<(), Errno> {
    let map = em_rx_pkt(&mut rx.pkts, i);

    kassert!(!map.is_loaded());

    let Some(m) = m_clget_hdr(M_DONTWAIT, EM_MCLBYTES) else {
        sc.mbuf_cluster_failed.fetch_add(1, Ordering::Relaxed);
        return Err(Errno::ENOBUFS);
    };
    m.m_len().set(EM_MCLBYTES);
    m.m_pkthdr().len.set(EM_MCLBYTES as i32);
    crate::net::mbuf::m_adj(&m, ETHER_ALIGN as i32);

    if let Err((m, error)) = map.load(m, Dir::FromDevice, true) {
        drop(m);
        return Err(error);
    }

    map.sync(DmaSync::PREREAD);
    let addr = map.segs()[0].addr;

    rx.ring.write(
        i as usize * RXD,
        EmRxDesc {
            buffer_addr: addr.to_le(),
            ..EmRxDesc::default()
        },
    );

    Ok(())
}

/// `em_setup_receive_structures`: the receive slots made (`em_allocate_receive_structures`)
/// and installed, the ring zeroed and filled.
fn em_setup_receive_structures(sc: &EmCore) -> Result<(), Errno> {
    let ifp = sc.ifp();
    let slots = sc.sc_rx_slots;

    for que in sc.queues.iter() {
        let maps = em_create_maps(
            sc,
            slots,
            EM_MCLBYTES as usize,
            1,
            EM_MCLBYTES as usize,
            ("RX", "rx_buffer"),
            |map| map,
        )?;

        let mut g = que.rx.lock();
        let rx = &mut *g;
        rx.ring_sync(DmaSync::PREREAD | DmaSync::PREWRITE);
        rx.pkts = Some(maps);

        let len = rx.ring.len();
        rx.ring.zero(0, len);

        rx.tail = 0;
        rx.head = slots - 1;

        let lwm = 4.max(2 * ((ifp.if_hardmtu.get() / MCLBYTES as u32) + 1));
        if_rxr_init(&mut rx.rxr, lwm, slots);

        if !em_rxfill(sc, rx) {
            printf(format_args!(
                "{}: unable to fill any rx descriptors\n",
                sc.name
            ));
            return Err(Errno::ENOMEM);
        }
    }

    Ok(())
}

/// `em_initialize_receive_unit`: enables the receive unit. In a hardware section.
fn em_initialize_receive_unit(sc: &EmCore, hw: &EmHw) {
    let regs = &sc.regs;
    let mac_type = sc.mac_type;
    let slots = sc.sc_rx_slots;

    // Make sure receives are disabled while setting up the descriptor ring
    e1000_write_reg(regs, E1000_RCTL, 0);

    // Set the Receive Delay Timer Register
    e1000_write_reg(regs, E1000_RDTR, sc.rx_int_delay | E1000_RDT_FPDB);

    if mac_type >= em_82540 {
        if sc.rx_int_delay != 0 {
            e1000_write_reg(regs, E1000_RADV, sc.rx_abs_int_delay);
        }

        // Set the interrupt throttling rate. Value is calculated as DEFAULT_ITR =
        // 1/(MAX_INTS_PER_SEC * 256ns)
        e1000_write_reg(regs, E1000_ITR, DEFAULT_ITR);
    }

    // Setup the Receive Control Register
    let mut reg_rctl = E1000_RCTL_EN
        | E1000_RCTL_BAM
        | E1000_RCTL_LBM_NO
        | E1000_RCTL_RDMTS_HALF
        | (hw.mc_filter_type << E1000_RCTL_MO_SHIFT);

    if hw.tbi_compatibility_on {
        reg_rctl |= E1000_RCTL_SBP;
    }

    // The i350 has a bug where it always strips the CRC whether asked to or not. So ask
    // for stripped CRC here and cope in rxeof
    if mac_type == em_i210 || mac_type == em_i350 {
        reg_rctl |= E1000_RCTL_SECRC;
    }

    reg_rctl |= match sc.sc_rx_buffer_len {
        EM_RXBUFFER_4096 => E1000_RCTL_SZ_4096 | E1000_RCTL_BSEX | E1000_RCTL_LPE,
        EM_RXBUFFER_8192 => E1000_RCTL_SZ_8192 | E1000_RCTL_BSEX | E1000_RCTL_LPE,
        EM_RXBUFFER_16384 => E1000_RCTL_SZ_16384 | E1000_RCTL_BSEX | E1000_RCTL_LPE,
        _ => E1000_RCTL_SZ_2048,
    };

    if hw.max_frame_size != ETHER_MAX_LEN as u32 {
        reg_rctl |= E1000_RCTL_LPE;
    }

    // Enable 82543 Receive Checksum Offload for TCP and UDP
    if mac_type >= em_82543 {
        let reg_rxcsum =
            e1000_read_reg(regs, E1000_RXCSUM) | E1000_RXCSUM_IPOFL | E1000_RXCSUM_TUOFL;
        e1000_write_reg(regs, E1000_RXCSUM, reg_rxcsum);
    }

    // XXX TEMPORARY WORKAROUND: on some systems with 82573 long latencies are observed,
    // like Lenovo X60.
    if mac_type == em_82573 {
        e1000_write_reg(regs, E1000_RDTR, 0x20);
    }

    for que in sc.queues.iter() {
        let me = que.me;
        if sc.num_queues > 1 {
            // Disable Drop Enable for every queue, default has it enabled for queues > 0
            let reg_srrctl = e1000_read_reg(regs, e1000_srrctl(me)) & !E1000_SRRCTL_DROP_EN;
            e1000_write_reg(regs, e1000_srrctl(me), reg_srrctl);
        }

        // Setup the Base and Length of the Rx Descriptor Ring
        let bus_addr = que.rx.lock().ring.seg().addr;
        e1000_write_reg(regs, e1000_rdlen(me), slots * RXD as u32);
        e1000_write_reg(regs, e1000_rdbah(me), (bus_addr >> 32) as u32);
        e1000_write_reg(regs, e1000_rdbal(me), bus_addr as u32);

        if matches!(mac_type, em_82575 | em_82580 | em_82576 | em_i210 | em_i350) {
            // 82575/6 need to enable the RX queue
            let reg = e1000_read_reg(regs, e1000_rxdctl(me)) | E1000_RXDCTL_QUEUE_ENABLE;
            e1000_write_reg(regs, e1000_rxdctl(me), reg);
        }
    }

    // Enable Receives
    e1000_write_reg(regs, E1000_RCTL, reg_rctl);

    // Setup the HW Rx Head and Tail Descriptor Pointers
    for que in sc.queues.iter() {
        e1000_write_reg(regs, e1000_rdh(que.me), 0);
        let head = que.rx.lock().head;
        e1000_write_reg(regs, e1000_rdt(que.me), head);
    }
}

/// `em_free_receive_structures`: every slot unloaded, its cluster freed with it, the
/// slots and the partial frame dropped.
fn em_free_receive_structures(sc: &EmCore) {
    for que in sc.queues.iter() {
        let (pkts, chain) = {
            let mut rx = que.rx.lock();
            if_rxr_init(&mut rx.rxr, 0, 0);
            rx.ring_sync(DmaSync::POSTREAD | DmaSync::POSTWRITE);
            (rx.pkts.take(), rx.chain.take())
        };
        if let Some(mut pkts) = pkts {
            for map in pkts.iter_mut() {
                if map.is_loaded() {
                    map.sync(DmaSync::POSTREAD);
                    drop(map.unload());
                }
            }
        }
        drop(chain);
    }
}

/// `em_rxfill`: clusters for the free slots after the head; whether any was posted. Under
/// the receive lock.
fn em_rxfill(sc: &EmCore, rx: &mut EmRx) -> bool {
    let slots = sc.sc_rx_slots;
    let mut post = false;

    let mut i = rx.head;

    rx.ring_sync(DmaSync::POSTWRITE);

    let mut n = if_rxr_get(&mut rx.rxr, slots);
    while n > 0 {
        i += 1;
        if i == slots {
            i = 0;
        }

        if em_get_buf(sc, rx, i).is_err() {
            break;
        }

        rx.head = i;
        post = true;
        n -= 1;
    }

    if_rxr_put(&mut rx.rxr, n);

    rx.ring_sync(DmaSync::PREWRITE);

    post
}

/// `em_rxrefill`: the refill timeout's function.
fn em_rxrefill(arg: &AnyArc) {
    let Some(q) = arg.downcast_ref::<EmQueRef>() else {
        return;
    };
    let _s = splraise(IPL_NET);
    em_rxrefill_locked(q.sc, &q.sc.queues[q.que]);
}

/// `em_rxrefill_locked`: fills the receive ring and hands it to the controller, or tries
/// again in a tick when the ring ran dry.
fn em_rxrefill_locked(sc: &'static EmCore, que: &'static EmQueue) {
    let mut rx = que.rx.lock();
    em_refill(sc, que, &mut rx);
}

/// `em_rxrefill_locked`'s body, under the receive lock.
fn em_refill(sc: &EmCore, que: &'static EmQueue, rx: &mut EmRx) {
    if em_rxfill(sc, rx) {
        e1000_write_reg(&sc.regs, e1000_rdt(que.me), rx.head);
    } else if if_rxr_needrefill(&rx.rxr) {
        let _ = Pin::static_ref(&que.rx_refill).add(1);
    }
}

/// The frame's last byte, for `TBI_ACCEPT`: 0 when the descriptor's length is 0 or past
/// the buffer (the C reads the byte before the buffer then, row 1600).
fn em_rx_last_byte(m: &Mbuf, desc_len: u16) -> u8 {
    let mut b = [0u8; 1];
    if desc_len > 0 && u32::from(desc_len) <= m.m_len().get() {
        m_copydata(m, i32::from(desc_len) - 1, &mut b);
    }
    b[0]
}

/// `em_rxeof`'s loop, under the receive lock: the completed descriptors' clusters taken,
/// the frames put on `ml`; whether any descriptor was taken.
fn em_rx_harvest(sc: &EmCore, rx: &mut EmRx, ml: &mut MbufList) -> bool {
    let mac_type = sc.mac_type;
    let slots = sc.sc_rx_slots;
    let mut rv = false;

    if if_rxr_inuse(&rx.rxr) == 0 {
        return false;
    }

    let mut i = rx.tail;

    rx.ring_sync(DmaSync::POSTREAD);

    loop {
        let desc: EmRxDesc = rx.ring.read(i as usize * RXD);
        let status = desc.status;
        if u32::from(status) & E1000_RXD_STAT_DD == 0 {
            break;
        }

        // pull the mbuf off the ring
        let map = em_rx_pkt(&mut rx.pkts, i);
        map.sync(DmaSync::POSTREAD);
        let Some(mut m) = map.unload() else {
            kpanic(format_args!("{}: no mbuf in rx slot {i}", sc.name));
        };

        if_rxr_put(&mut rx.rxr, 1);
        rv = true;

        let mut accept_frame = true;
        let mut prev_len_adj: u16 = 0;
        let desc_len = u16::from_le(desc.length);
        let eop;
        let mut len: u16;

        if u32::from(status) & E1000_RXD_STAT_EOP != 0 {
            eop = true;
            if mac_type == em_i210 || mac_type == em_i350 {
                // crc has already been stripped
                len = desc_len;
            } else if usize::from(desc_len) < ETHER_CRC_LEN {
                len = 0;
                prev_len_adj = ETHER_CRC_LEN as u16 - desc_len;
            } else {
                len = desc_len - ETHER_CRC_LEN as u16;
            }
        } else {
            eop = false;
            len = desc_len;
        }

        if u32::from(desc.errors) & E1000_RXD_ERR_FRAME_ERR_MASK != 0 {
            let mut pkt_len = u32::from(desc_len);
            if let Some(c) = &rx.chain {
                pkt_len += c.len;
            }

            let last_byte = em_rx_last_byte(&m, desc_len);
            if sc.tbi.accept(status, desc.errors, pkt_len, last_byte) {
                // NKSTAT > 0: em_tbi_adjust_stats(..); kstat(4) is not configured.
                len = len.saturating_sub(1);
            } else {
                accept_frame = false;
            }
        }

        if accept_frame {
            // Assign correct length to the current fragment
            m.m_len().set(u32::from(len));

            rx.chain = Some(match rx.chain.take() {
                None => {
                    m.m_pkthdr().len.set(u32::from(len) as i32);
                    // Store the first mbuf
                    RxChain {
                        chain: MChainBuilder::new(),
                        tail: m,
                        len: u32::from(len),
                    }
                }
                Some(mut c) => {
                    // Chain mbuf's together
                    m_removehdr(&mut m);
                    // Adjust length of previous mbuf in chain if we received less than 4
                    // bytes in the last descriptor.
                    if prev_len_adj > 0 {
                        let t = c.tail.m_len().get();
                        c.tail.m_len().set(t.wrapping_sub(u32::from(prev_len_adj)));
                        c.len = c.len.wrapping_sub(u32::from(prev_len_adj));
                    }
                    c.len += m.m_len().get();
                    c.chain.push(core::mem::replace(&mut c.tail, m));
                    c
                }
            });

            if eop && let Some(c) = rx.chain.take() {
                let mut chain = c.chain;
                chain.push(c.tail);
                if let Some(m) = chain.into_head() {
                    m.m_pkthdr().len.set(c.len as i32);

                    em_receive_checksum(sc, &desc, &m);
                    if NVLAN > 0 && u32::from(desc.status) & E1000_RXD_STAT_VP != 0 {
                        m.m_pkthdr().ether_vtag.set(u16::from_le(desc.special));
                        m.m_flags().set(m.flags() | M_VLANTAG);
                    }

                    ml_enqueue(ml, m);
                }
            }
        } else {
            rx.dropped_pkts += 1;

            rx.chain = None;

            drop(m);
        }

        // Advance our pointers to the next descriptor.
        i += 1;
        if i == slots {
            i = 0;
        }
        if if_rxr_inuse(&rx.rxr) == 0 {
            break;
        }
    }

    rx.ring_sync(DmaSync::PREREAD);

    rx.tail = i;

    rv
}

/// `em_rxeof`: hands the received frames to the stack outside the receive lock, then (as
/// the C's callers do with `em_rxrefill_locked`) fills the ring again under it; whether
/// any descriptor was taken.
pub fn em_rxeof(sc: &EmCore, que: &'static EmQueue) -> bool {
    let ifp = sc.ifp();
    let mut ml = MbufList::new();

    let rv = em_rx_harvest(sc, &mut que.rx.lock(), &mut ml);

    let livelocked = ifiq_input(ifp.if_rcv(), &mut ml);
    if livelocked || rv {
        let mut rx = que.rx.lock();
        if livelocked {
            if_rxr_livelocked(&mut rx.rxr);
        }
        if rv {
            em_refill(sc, que, &mut rx);
        }
    }

    rv
}

/// `em_receive_checksum`: the controller's checksum verdict, as the mbuf's flags.
fn em_receive_checksum(sc: &EmCore, rx_desc: &EmRxDesc, mp: &Mbuf) {
    let status = u32::from(rx_desc.status);
    let errors = u32::from(rx_desc.errors);
    let csum_flags = &mp.m_pkthdr().csum_flags;

    // 82543 or newer only
    if sc.mac_type < em_82543 ||
        // Ignore Checksum bit is set
        status & E1000_RXD_STAT_IXSM != 0
    {
        csum_flags.set(0);
        return;
    }

    if status & E1000_RXD_STAT_IPCS != 0 {
        // Did it pass?
        if errors & E1000_RXD_ERR_IPE == 0 {
            // IP Checksum Good
            csum_flags.set(M_IPV4_CSUM_IN_OK);
        } else {
            csum_flags.set(0);
        }
    }

    if status & E1000_RXD_STAT_TCPCS != 0 {
        // Did it pass?
        if errors & E1000_RXD_ERR_TCPE == 0 {
            csum_flags.set(csum_flags.get() | M_TCP_CSUM_IN_OK | M_UDP_CSUM_IN_OK);
        }
    }
}

/// `em_enable_hw_vlans`: lets the controller strip and insert the VLAN tags.
fn em_enable_hw_vlans(sc: &EmCore) {
    let ctrl = e1000_read_reg(&sc.regs, E1000_CTRL) | E1000_CTRL_VME;
    e1000_write_reg(&sc.regs, E1000_CTRL, ctrl);
}

/// `em_enable_intr`.
fn em_enable_intr(sc: &EmCore) {
    let regs = &sc.regs;
    if sc.msix {
        let mask =
            sc.msix_queuesmask.load(Ordering::Relaxed) | sc.msix_linkmask.load(Ordering::Relaxed);
        e1000_write_reg(regs, E1000_EIAC, mask);
        e1000_write_reg(regs, E1000_EIAM, mask);
        e1000_write_reg(regs, E1000_EIMS, mask);
        e1000_write_reg(regs, E1000_IMS, E1000_IMS_LSC);
    } else {
        e1000_write_reg(regs, E1000_IMS, IMS_ENABLE_MASK);
    }
}

/// `em_disable_intr`.
fn em_disable_intr(sc: &EmCore) {
    let regs = &sc.regs;
    // The first version of 82542 had an errata where when link was forced it would stay
    // up even up even if the cable was disconnected. Sequence errors were used to detect
    // the disconnect and then the driver would unforce the link. This code in the in the
    // ISR. For this to work correctly the Sequence error interrupt had to be enabled all
    // the time.
    if sc.msix {
        e1000_write_reg(regs, E1000_EIMC, !0);
        e1000_write_reg(regs, E1000_EIAC, 0);
    } else if sc.mac_type == em_82542_rev2_0 {
        e1000_write_reg(regs, E1000_IMC, !E1000_IMC_RXSEQ);
    } else {
        e1000_write_reg(regs, E1000_IMC, 0xffff_ffff);
    }
}

/// `em_fill_descriptors`: the 82544 on PCI-X must not end a buffer on some address and
/// length combinations; such a buffer is split, its last four bytes in a descriptor of
/// their own. The descriptors needed.
pub fn em_fill_descriptors(address: u64, length: u32, desc_array: &mut DescArray) -> u32 {
    // Since issue is sensitive to length and address. Let us first check the address...
    if length <= 4 {
        desc_array.descriptor[0].address = address;
        desc_array.descriptor[0].length = length;
        desc_array.elements = 1;
        return desc_array.elements;
    }
    let safe_terminator = ((address as u32 & 0x7) + (length & 0xF)) & 0xF;
    // if it does not fall between 0x1 to 0x4 and 0x9 to 0xC then return
    if safe_terminator == 0
        || (safe_terminator > 4 && safe_terminator < 9)
        || (safe_terminator > 0xC && safe_terminator <= 0xF)
    {
        desc_array.descriptor[0].address = address;
        desc_array.descriptor[0].length = length;
        desc_array.elements = 1;
        return desc_array.elements;
    }

    desc_array.descriptor[0].address = address;
    desc_array.descriptor[0].length = length - 4;
    desc_array.descriptor[1].address = address + u64::from(length - 4);
    desc_array.descriptor[1].length = 4;
    desc_array.elements = 2;
    desc_array.elements
}

/// `em_disable_aspm`: disables the PCI Express link states the 82571 to 82574 errata ask.
fn em_disable_aspm(sc: &EmCore) {
    let mac_type = sc.mac_type;

    match mac_type {
        em_82571 | em_82572 | em_82573 | em_82574 => {}
        _ => return,
    }

    let Some((offset, _)) = pci_get_capability(sc.pc, sc.tag, PCI_CAP_PCIEXPRESS) else {
        return;
    };

    // Disable PCIe Active State Power Management (ASPM).
    let mut val = sc.pc.conf_read(sc.tag, offset + PCI_PCIE_LCSR);

    match mac_type {
        em_82571 | em_82572 => val &= !PCI_PCIE_LCSR_ASPM_L1,
        em_82573 | em_82574 => val &= !(PCI_PCIE_LCSR_ASPM_L0S | PCI_PCIE_LCSR_ASPM_L1),
        _ => {}
    }

    sc.pc.conf_write(sc.tag, offset + PCI_PCIE_LCSR, val);
}

/// `em_flush_tx_ring`: a dummy descriptor at the transmit head, so the controller can
/// complete the flush of its internal descriptor cache. Under the transmit lock.
fn em_flush_tx_ring(sc: &EmCore, que: &EmQueue, tx: &mut EmTx) {
    let regs = &sc.regs;
    let txd_lower = E1000_TXD_CMD_IFCS;
    let size: u16 = 512;
    let me = que.me;

    let tctl = em_read_reg(regs, E1000_TCTL);
    em_write_reg(regs, E1000_TCTL, tctl | E1000_TCTL_EN);

    let mut head = tx.head;
    kassert!(em_read_reg(regs, e1000_tdt(me)) == head);

    let ring_addr = tx.ring.seg().addr;
    tx.ring.write(
        head as usize * TXD,
        EmTxDesc {
            buffer_addr: ring_addr,
            lower: EmTxDescLower::from_data((txd_lower | u32::from(size)).to_le()),
            upper: EmTxDescUpper::from_data(0),
        },
    );

    // flush descriptors to memory before notifying the HW
    hal::cpu::start::barrier();

    head += 1;
    if head == sc.sc_tx_slots {
        head = 0;
    }
    tx.head = head;

    em_write_reg(regs, e1000_tdt(me), head);
    hal::cpu::start::barrier();
    usec_delay(250);
}

/// `em_flush_rx_ring`: the receive unit enabled for a moment with the descriptor
/// thresholds the flush needs.
fn em_flush_rx_ring(sc: &EmCore, que: &EmQueue) {
    let regs = &sc.regs;
    let me = que.me;

    let rctl = em_read_reg(regs, E1000_RCTL);
    em_write_reg(regs, E1000_RCTL, rctl & !E1000_RCTL_EN);
    e1000_write_flush(regs);
    usec_delay(150);

    let mut rxdctl = em_read_reg(regs, e1000_rxdctl(me));
    // zero the lower 14 bits (prefetch and host thresholds)
    rxdctl &= 0xffff_c000;
    // update thresholds: prefetch threshold to 31, host threshold to 1 and make sure the
    // granularity is "descriptors" and not "cache lines"
    rxdctl |= 0x1F | (1 << 8) | E1000_RXDCTL_THRESH_UNIT_DESC;
    em_write_reg(regs, e1000_rxdctl(me), rxdctl);

    // momentarily enable the RX ring for the changes to take effect
    em_write_reg(regs, E1000_RCTL, rctl | E1000_RCTL_EN);
    e1000_write_flush(regs);
    usec_delay(150);
    em_write_reg(regs, E1000_RCTL, rctl & !E1000_RCTL_EN);
}

/// `em_flush_desc_rings`: the SPT and later descriptor ring flush before a reset, when
/// the hardware asks for it. In a hardware section; takes the transmit lock.
fn em_flush_desc_rings(sc: &EmCore) {
    let que = sc.que(0); // Use only first queue.
    let regs = &sc.regs;

    // First, disable MULR fix in FEXTNVM11
    let fextnvm11 = em_read_reg(regs, E1000_FEXTNVM11) | E1000_FEXTNVM11_DISABLE_MULR_FIX;
    em_write_reg(regs, E1000_FEXTNVM11, fextnvm11);

    // do nothing if we're not in faulty state, or if the queue is empty
    let tdlen = em_read_reg(regs, e1000_tdlen(que.me));
    let hang_state = sc.pc.conf_read(sc.tag, PCICFG_DESC_RING_STATUS) as u16;
    if hang_state & FLUSH_DESC_REQUIRED == 0 || tdlen == 0 {
        return;
    }
    em_flush_tx_ring(sc, que, &mut que.tx.lock());

    // recheck, maybe the fault is caused by the rx ring
    let hang_state = sc.pc.conf_read(sc.tag, PCICFG_DESC_RING_STATUS) as u16;
    if hang_state & FLUSH_DESC_REQUIRED != 0 {
        em_flush_rx_ring(sc, que);
    }
}

/// `pci_intr_establish(pc, ih, IPL_NET | IPL_MPSAFE, func, sc, name)` with the device's
/// softc as the argument.
#[cfg(target_arch = "aarch64")]
fn em_establish(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    func: fn(&AnyArc, &InIrq) -> i32,
    name: &'static str,
) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(func, dev.softc().clone());
    pc.intr_establish(ih, IPL_NET | IPL_MPSAFE, None, h, name)
}

/// No interrupt is established off arm64 before N10.
#[cfg(not(target_arch = "aarch64"))]
fn em_establish(
    _dev: &DevRef,
    _pc: PciChipsetRef,
    _ih: PciIntr,
    _func: fn(&AnyArc, &InIrq) -> i32,
    _name: &'static str,
) -> Option<PciEstablished> {
    let _ = (IPL_NET, IPL_MPSAFE);
    None
}

/// `em_allocate_legacy`: the MSI or INTx interrupt, `sc->msix` clear (row 1602).
fn em_allocate_legacy(
    dev: &DevRef,
    psc: &EmSoftc,
    pa: &PciArgs,
    msi_ok: bool,
) -> Result<EmIntrPlan, Errno> {
    let pc = pa.pc;
    let mut legacy_irq = false;

    // We only support MSI or legacy interrupts here
    let msi = msi_ok.then(|| pc.intr_map_msi(pa)).flatten();
    let ih = if let Some(ih) = msi {
        ih
    } else {
        let Some(ih) = pc.intr_map(pa) else {
            printf(format_args!(": couldn't map interrupt\n"));
            return Err(Errno::ENXIO);
        };
        legacy_irq = true;
        ih
    };

    let intrstr = pc.intr_string(ih);
    let name = em_leak_name(format_args!("{}", dev.xname()));
    let Some(cookie) = em_establish(dev, pc, ih, em_intr_handler, name) else {
        printf(format_args!(
            ": couldn't establish interrupt at {intrstr}\n"
        ));
        return Err(Errno::ENXIO);
    };
    #[cfg(target_arch = "aarch64")]
    let barrier = Some(cookie.handle());
    psc.intrs.lock().ih = Some(cookie);
    printf(format_args!(": {intrstr}"));

    Ok(EmIntrPlan {
        msix: false,
        legacy_irq,
        msix_linkvec: 0,
        que_me: 0,
        que_eims: 0,
        #[cfg(target_arch = "aarch64")]
        barrier,
    })
}

/// The INTx and MSI handler: `em_intr` once the core exists.
#[cfg(target_arch = "aarch64")]
fn em_intr_handler(arg: &AnyArc, irq: &InIrq) -> i32 {
    em_intr_shared(arg, irq)
}

/// No interrupt is established off arm64 before N10.
#[cfg(not(target_arch = "aarch64"))]
fn em_intr_handler(_arg: &AnyArc, _irq: &InIrq) -> i32 {
    0
}

/// `em_allocate_msix`: the queue's vector and the link vector, when `em_enable_msix` asks
/// for them and the MAC has them; `None` when the legacy interrupt is to be tried, with
/// nothing of MSI-X left: the C leaves `sc->msix` set and the queue's vector established
/// when a later step fails (row 1602), so its legacy interrupt would run with MSI-X's
/// masks.
fn em_allocate_msix(
    dev: &DevRef,
    psc: &EmSoftc,
    pa: &PciArgs,
    hw: &EmHw,
    msi_ok: bool,
    name: &'static str,
) -> Option<EmIntrPlan> {
    let pc = pa.pc;

    if EM_ENABLE_MSIX.load(Ordering::Relaxed) == 0 {
        return None;
    }

    match hw.mac_type {
        em_82576 | em_82580 | em_i350 | em_i210 => {}
        _ => return None,
    }

    let mut vec: u32 = 0;
    let ih = msi_ok.then(|| pc.intr_map_msix(pa, vec)).flatten()?;

    let que_me = vec;
    let que_eims = 1 << vec;
    let qname = em_leak_name(format_args!("{name}:{vec}"));

    let intrstr = pc.intr_string(ih);
    let Some(tag) = em_establish(dev, pc, ih, em_queue_intr_handler, qname) else {
        printf(format_args!(
            ": couldn't establish interrupt at {intrstr}\n"
        ));
        return None;
    };
    psc.intrs.lock().que = Some(tag);

    // Setup linkvector, use last queue vector + 1
    vec += 1;
    let Some(ih) = pc.intr_map_msix(pa, vec) else {
        printf(format_args!(": couldn't map link vector\n"));
        em_msix_undo(psc);
        return None;
    };

    let intrstr = pc.intr_string(ih);
    let Some(cookie) = em_establish(dev, pc, ih, em_link_intr_handler, name) else {
        printf(format_args!(
            ": couldn't establish interrupt at {intrstr}\n"
        ));
        em_msix_undo(psc);
        return None;
    };
    #[cfg(target_arch = "aarch64")]
    let barrier = Some(cookie.handle());
    psc.intrs.lock().ih = Some(cookie);

    printf(format_args!(
        ", {intrstr}, {vec} queue{}",
        if vec > 1 { "s" } else { "" }
    ));

    Some(EmIntrPlan {
        msix: true,
        legacy_irq: false,
        msix_linkvec: vec,
        que_me,
        que_eims,
        #[cfg(target_arch = "aarch64")]
        barrier,
    })
}

/// The queue's MSI-X vector disestablished when the link's fails (row 1602).
fn em_msix_undo(psc: &EmSoftc) {
    let qtag = psc.intrs.lock().que.take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(pc), Some(e)) = (psc.pc.get(), qtag) {
        pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(qtag);
}

/// The queue's MSI-X handler: `em_queue_intr_msix` once the core exists.
#[cfg(target_arch = "aarch64")]
fn em_queue_intr_handler(arg: &AnyArc, _irq: &InIrq) -> i32 {
    em_core_of(arg).map_or(0, |sc| em_queue_intr_msix(sc, &sc.queues[0]))
}

/// No interrupt is established off arm64 before N10.
#[cfg(not(target_arch = "aarch64"))]
fn em_queue_intr_handler(_arg: &AnyArc, _irq: &InIrq) -> i32 {
    0
}

/// The link's MSI-X handler: `em_link_intr_msix` once the core exists.
#[cfg(target_arch = "aarch64")]
fn em_link_intr_handler(arg: &AnyArc, _irq: &InIrq) -> i32 {
    em_core_of(arg).map_or(0, em_link_intr_msix)
}

/// No interrupt is established off arm64 before N10.
#[cfg(not(target_arch = "aarch64"))]
fn em_link_intr_handler(_arg: &AnyArc, _irq: &InIrq) -> i32 {
    0
}

/// `em_queue_intr_msix`: a queue's MSI-X interrupt.
pub fn em_queue_intr_msix(sc: &'static EmCore, que: &'static EmQueue) -> i32 {
    let ifp = sc.ifp();

    if ifp.if_flags.get() & IFF_RUNNING != 0 {
        em_txeof(sc, que);
        em_rxeof(sc, que);
    }

    em_enable_queue_intr_msix(sc, que);

    1
}

/// `em_link_intr_msix`: the link vector's interrupt.
pub fn em_link_intr_msix(sc: &'static EmCore) -> i32 {
    let regs = &sc.regs;

    let icr = e1000_read_reg(regs, E1000_ICR);

    // Link status change
    if icr & E1000_ICR_LSC != 0 {
        kernel_lock();
        sc.with_hw(|hw| {
            hw.get_link_status = true;
            let _ = em_check_for_link(hw);
            em_update_link_status(sc, hw);
        });
        kernel_unlock();
    }

    // Re-arm unconditionally
    e1000_write_reg(regs, E1000_IMS, E1000_ICR_LSC);
    e1000_write_reg(regs, E1000_EIMS, sc.msix_linkmask.load(Ordering::Relaxed));

    1
}

/// `em_setup_queues_msix`: maps the queues' and the link's causes to their vectors
/// (82576, 82580, i210, i350).
fn em_setup_queues_msix(sc: &EmCore) {
    let regs = &sc.regs;
    let mac_type = sc.mac_type;

    kassert!(sc.msix);

    if mac_type != em_82575 {
        e1000_write_reg(
            regs,
            E1000_GPIE,
            E1000_GPIE_MSIX_MODE | E1000_GPIE_EIAME | E1000_GPIE_PBA | E1000_GPIE_NSICR,
        );
    }

    // Turn on MSIX
    match mac_type {
        em_82580 | em_i350 | em_i210 => {
            // RX entries
            //
            // Note, this maps Queues into MSIX vectors, it works fine. The funky
            // calculation of offsets and checking if que->me is odd is due to the weird
            // register distribution, the datasheet explains it well.
            for que in sc.queues.iter() {
                let me = que.me;
                let index = me >> 1;
                let mut ivar = e1000_read_reg_array(regs, E1000_IVAR0, index);
                if me & 1 != 0 {
                    ivar &= 0xFF00_FFFF;
                    ivar |= (me | E1000_IVAR_VALID) << 16;
                } else {
                    ivar &= 0xFFFF_FF00;
                    ivar |= me | E1000_IVAR_VALID;
                }
                e1000_write_reg_array(regs, E1000_IVAR0, index, ivar);
            }

            // TX entries
            for que in sc.queues.iter() {
                let me = que.me;
                let index = me >> 1;
                let mut ivar = e1000_read_reg_array(regs, E1000_IVAR0, index);
                if me & 1 != 0 {
                    ivar &= 0x00FF_FFFF;
                    ivar |= (me | E1000_IVAR_VALID) << 24;
                } else {
                    ivar &= 0xFFFF_00FF;
                    ivar |= (me | E1000_IVAR_VALID) << 8;
                }
                e1000_write_reg_array(regs, E1000_IVAR0, index, ivar);
                sc.msix_queuesmask.fetch_or(que.eims, Ordering::Relaxed);
            }

            // And for the link interrupt
            let ivar = (sc.msix_linkvec | E1000_IVAR_VALID) << 8;
            sc.msix_linkmask
                .store(1 << sc.msix_linkvec, Ordering::Relaxed);
            e1000_write_reg(regs, E1000_IVAR_MISC, ivar);
        }
        em_82576 => {
            // RX entries
            for que in sc.queues.iter() {
                let me = que.me;
                let index = me & 0x7; // Each IVAR has two entries
                let mut ivar = e1000_read_reg_array(regs, E1000_IVAR0, index);
                if me < 8 {
                    ivar &= 0xFFFF_FF00;
                    ivar |= me | E1000_IVAR_VALID;
                } else {
                    ivar &= 0xFF00_FFFF;
                    ivar |= (me | E1000_IVAR_VALID) << 16;
                }
                e1000_write_reg_array(regs, E1000_IVAR0, index, ivar);
                sc.msix_queuesmask.fetch_or(que.eims, Ordering::Relaxed);
            }
            // TX entries
            for que in sc.queues.iter() {
                let me = que.me;
                let index = me & 0x7; // Each IVAR has two entries
                let mut ivar = e1000_read_reg_array(regs, E1000_IVAR0, index);
                if me < 8 {
                    ivar &= 0xFFFF_00FF;
                    ivar |= (me | E1000_IVAR_VALID) << 8;
                } else {
                    ivar &= 0x00FF_FFFF;
                    ivar |= (me | E1000_IVAR_VALID) << 24;
                }
                e1000_write_reg_array(regs, E1000_IVAR0, index, ivar);
                sc.msix_queuesmask.fetch_or(que.eims, Ordering::Relaxed);
            }

            // And for the link interrupt
            let ivar = (sc.msix_linkvec | E1000_IVAR_VALID) << 8;
            sc.msix_linkmask
                .store(1 << sc.msix_linkvec, Ordering::Relaxed);
            e1000_write_reg(regs, E1000_IVAR_MISC, ivar);
        }
        _ => kpanic(format_args!("unsupported mac")),
    }

    // Set the starting interrupt rate
    let mut newitr = (4_000_000 / MAX_INTS_PER_SEC) & 0x7FFC;

    if mac_type == em_82575 {
        newitr |= newitr << 16;
    } else {
        newitr |= E1000_EITR_CNT_IGNR;
    }

    for que in sc.queues.iter() {
        e1000_write_reg(regs, e1000_eitr(que.me), newitr);
    }
}

/// `em_enable_queue_intr_msix`.
fn em_enable_queue_intr_msix(sc: &EmCore, que: &EmQueue) {
    e1000_write_reg(&sc.regs, E1000_EIMS, que.eims);
}

/// `em_allocate_desc_rings`: the queue's transmit and receive descriptor rings.
fn em_allocate_desc_rings(
    name: &str,
    dmat: DmaRef,
    tx_slots: u32,
    rx_slots: u32,
    dma64: bool,
) -> Result<(DmaBuf, DmaBuf), Errno> {
    // Allocate Transmit Descriptor ring
    let Ok(tx) = em_dma_malloc(dmat, tx_slots as usize * TXD, dma64) else {
        printf(format_args!("{name}: Unable to allocate tx_desc memory\n"));
        return Err(Errno::ENOMEM);
    };

    // Allocate Receive Descriptor ring
    let Ok(rx) = em_dma_malloc(dmat, rx_slots as usize * RXD, dma64) else {
        printf(format_args!("{name}: Unable to allocate rx_desc memory\n"));
        return Err(Errno::ENOMEM);
    };

    Ok((tx, rx))
}

/// `em_get_sffpage`: a page of the SFP module's EEPROM or diagnostics (82575 to i350). In
/// a hardware section, under `sfflock`.
fn em_get_sffpage(hw: &EmHw, sff: &mut IfSffpage) -> Result<(), Errno> {
    // Only 82575 and newer have SFP support
    if !matches!(
        hw.mac_type,
        em_82575 | em_82580 | em_82576 | em_i210 | em_i350
    ) {
        return Err(Errno::ENODEV);
    }

    let off = if sff.sff_addr == IFSFF_ADDR_EEPROM {
        e1000_i2ccmd_sfp_data_addr(0)
    } else if sff.sff_addr == IFSFF_ADDR_DDM {
        e1000_i2ccmd_sfp_diag_addr(0)
    } else {
        return Err(Errno::EIO);
    };

    for (i, byte) in sff.sff_data.iter_mut().enumerate() {
        if em_read_sfp_data_byte(hw, (usize::from(off) + i) as u16, byte).is_err() {
            return Err(Errno::EIO);
        }
    }

    Ok(())
}

impl NetDriver for EmCore {
    /// `em_start(ifq)`.
    fn qstart(&self, ifq: &'static Ifqueue) {
        em_start(em_static(self), ifq);
    }

    /// `em_ioctl`.
    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        em_ioctl(em_static(self), ifp, cmd, data)
    }

    fn has_watchdog(&self) -> bool {
        true
    }

    /// `em_watchdog`.
    fn watchdog(&self, _ifp: &'static Ifnet) {
        em_watchdog(em_static(self));
    }
}

impl MediaCallbacks for EmCore {
    /// `em_media_change`.
    fn change(&self, _ifp: &'static Ifnet) -> Result<(), Errno> {
        em_media_change(em_static(self))
    }

    /// `em_media_status`.
    fn status(&self, _ifp: &'static Ifnet, ifmr: &mut Ifmediareq) {
        em_media_status(em_static(self), ifmr);
    }
}

impl Driver for EmDriver {
    const NAME: &'static [u8] = b"em";
    const CLASS: Devclass = DV_IFNET;
    type Bus = Pci;
    type Softc = EmSoftc;
    fn units() -> &'static UnitTable {
        &EM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> EmSoftc {
        EmSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        em_probe(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &EmSoftc, pa: &PciArgs) {
        em_attach(dev, sc, pa);
    }
    fn detach(_dev: &DevRef, sc: &EmSoftc, _flags: i32) -> Result<(), Errno> {
        em_detach(sc)
    }
    fn activate(_dev: &DevRef, sc: &EmSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(em_activate(sc, act))
    }
}

const _: () = {
    assert!(size_of::<E1000AdvTxContextDesc>() == size_of::<EmTxDesc>());
    assert!(size_of::<EmContextDesc>() == size_of::<EmTxDesc>());
    assert!(size_of::<EmTxDesc>() == 16);
    assert!(size_of::<EmRxDesc>() == 16);
    assert!(size_of::<Ip>() == 20);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The fixtures build a core over host memory (the registers pages that read what was
    // last written, the rings the fake DMA tag's, the configuration space a fake chipset's)
    // without attaching its interface, so the paths that reach the interface's queues
    // (em_start, em_rxeof's ifiq_input, em_init and em_stop) are tested through their ring
    // and hardware halves: em_encap, em_tx_harvest, em_rx_harvest, the fills and the
    // descriptor ring flush. Every test that loads a ring gives its buffers back (GiveBack),
    // the mbuf pools being counted for the whole process.

    use std::boxed::Box;

    use hal::dev::mmio::{Mmio, Untyped};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::pci::pcivar::FakeChipset;
    use crate::net::mbuf::{ml_dequeue, ml_len};
    use crate::vm::km::map_device;

    #[test]
    fn the_device_table_has_the_emulated_controllers() {
        // QEMU's e1000 (82540EM), e1000e (82574L) and igb (82576).
        for product in [0x100e, 0x10d3, 0x10c9] {
            assert!(
                EM_DEVICES
                    .iter()
                    .any(|m| m.pm_vid == 0x8086 && u32::from(m.pm_pid) == product),
                "{product:#x}"
            );
        }
        // Intel's only: virtio-net (1af4:1000) shares the 82542's product id, not its vendor.
        assert!(EM_DEVICES.iter().all(|m| m.pm_vid == 0x8086));
        assert!(EM_DEVICES.iter().any(|m| m.pm_pid == 0x1000));
    }

    #[test]
    fn the_device_table_has_no_duplicates() {
        for (i, a) in EM_DEVICES.iter().enumerate() {
            assert!(
                !EM_DEVICES[i + 1..].iter().any(|b| b.pm_pid == a.pm_pid),
                "{:#x}",
                a.pm_pid
            );
        }
    }

    #[test]
    fn tunables_follow_the_header() {
        assert_eq!(DEFAULT_ITR, 488);
        assert_eq!(EM_MCLBYTES, 2050);
        assert_eq!(AUTONEG_ADV_DEFAULT, 0x2f);
        // TDLEN/RDLEN must be multiples of 128 bytes.
        for n in [EM_MAX_TXD, EM_MAX_TXD_82543, EM_MAX_RXD, EM_MAX_RXD_82543] {
            assert_eq!(n as usize * 16 % EM_DBA_ALIGN as usize, 0);
        }
    }

    #[test]
    fn em_roundup_rounds_to_the_unit() {
        assert_eq!(em_roundup(0, 16), 0);
        assert_eq!(em_roundup(1, 16), 16);
        assert_eq!(em_roundup(16, 16), 16);
        assert_eq!(em_roundup(1518 + EM_FIFO_HDR, EM_FIFO_HDR), 1536);
        assert_eq!(em_roundup(9234, 1024), 10240);
    }

    #[test]
    fn fill_descriptors_keeps_safe_buffers_whole() {
        let mut d = DescArray::default();
        // Short buffers are never split.
        assert_eq!(em_fill_descriptors(0x1003, 4, &mut d), 1);
        assert_eq!(
            d.descriptor[0],
            AddressLengthPair {
                address: 0x1003,
                length: 4
            }
        );
        // (addr & 7) + (len & 0xf) = 0 + 0: safe.
        assert_eq!(em_fill_descriptors(0x2000, 64, &mut d), 1);
        assert_eq!(d.descriptor[0].length, 64);
        // 0 + 5: safe (5 to 8).
        assert_eq!(em_fill_descriptors(0x2000, 21, &mut d), 1);
        // 7 + 6 = 0xd: safe (0xd to 0xf).
        assert_eq!(em_fill_descriptors(0x2007, 6, &mut d), 1);
    }

    #[test]
    fn fill_descriptors_splits_the_last_four_bytes() {
        let mut d = DescArray::default();
        // 0 + 0x3 = 3: the hang case.
        assert_eq!(em_fill_descriptors(0x3000, 0x13, &mut d), 2);
        assert_eq!(
            d.descriptor[0],
            AddressLengthPair {
                address: 0x3000,
                length: 0xf
            }
        );
        assert_eq!(
            d.descriptor[1],
            AddressLengthPair {
                address: 0x300f,
                length: 4
            }
        );
        assert_eq!(d.elements, 2);
        // 2 + 8 = 0xa: the DAC case.
        assert_eq!(em_fill_descriptors(0x4002, 0x28, &mut d), 2);
        assert_eq!(d.descriptor[0].length, 0x24);
        assert_eq!(d.descriptor[1].address, 0x4026);
    }

    #[test]
    fn media_words_follow_the_phy() {
        let (w, n) = em_media_words(em_media_type_copper, em_82574, em_phy_bm);
        assert_eq!(n, 7);
        assert_eq!(w[0], IFM_ETHER | IFM_10_T);
        assert_eq!(w[5], IFM_ETHER | IFM_1000_T);
        assert_eq!(w[6], IFM_ETHER | IFM_AUTO);

        // An IFE PHY has no gigabit.
        let (w, n) = em_media_words(em_media_type_copper, em_ich8lan, em_phy_ife);
        assert_eq!(n, 5);
        assert_eq!(w[4], IFM_ETHER | IFM_AUTO);

        // Fiber: SX, or LX on the 82545.
        let (w, n) = em_media_words(em_media_type_fiber, em_82545, em_phy_m88);
        assert_eq!(n, 3);
        assert_eq!(w[0], IFM_ETHER | IFM_1000_LX | IFM_FDX);
        let (w, _) = em_media_words(em_media_type_internal_serdes, em_82571, em_phy_m88);
        assert_eq!(w[1], IFM_ETHER | IFM_1000_SX);
    }

    #[test]
    fn the_context_descriptor_offsets_are_the_ipv4_ones() {
        assert_eq!(ETHER_HDR_LEN + offset_of!(Ip, ip_sum), 24);
        assert_eq!(ETHER_HDR_LEN + size_of::<Ip>() + TCPHDR_TH_SUM, 50);
        assert_eq!(ETHER_HDR_LEN + size_of::<Ip>() + UDPHDR_UH_SUM, 40);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/pci/if_em.h");
        crate::reftest::assert_defines!(defs;
        EM_MAX_TXD_82543, EM_MAX_TXD, EM_MAX_RXD_82543, EM_MAX_RXD, MAX_INTS_PER_SEC,
        EM_TIDV, EM_TADV, EM_RDTR, EM_RADV, EM_TX_TIMEOUT, DO_AUTO_NEG,
        WAIT_FOR_AUTO_NEG_DEFAULT, EM_MMBA, EM_FLASH, EM_SMARTSPEED_DOWNSHIFT,
        EM_SMARTSPEED_MAX, MAX_NUM_MULTICAST_ADDRESSES, PCICFG_DESC_RING_STATUS,
        FLUSH_DESC_REQUIRED, EM_DBA_ALIGN,
        EM_RXBUFFER_2048, EM_RXBUFFER_4096, EM_RXBUFFER_8192, EM_RXBUFFER_16384,
        EM_MAX_SCATTER, EM_TSO_SIZE, EM_TSO_SEG_SIZE, EM_PBA_BYTES_SHIFT,
        EM_TX_HEAD_ADDR_SHIFT, EM_PBA_TX_MASK, EM_FIFO_HDR, EM_82547_PKT_THRESH);
    }

    #[test]
    fn the_flash_is_a_bar_of_its_own_on_the_ich8_family_and_inside_the_registers_after() {
        assert_eq!(em_flash_at(em_82540), EmFlashAt::None);
        assert_eq!(em_flash_at(em_82574), EmFlashAt::None);
        assert_eq!(em_flash_at(em_i350), EmFlashAt::None);
        assert_eq!(em_flash_at(em_ich8lan), EmFlashAt::Bar);
        assert_eq!(em_flash_at(em_pch_lpt), EmFlashAt::Bar);
        assert_eq!(em_flash_at(em_pch_spt), EmFlashAt::InMem);
        assert_eq!(em_flash_at(em_pch_ptp), EmFlashAt::InMem);
    }

    #[test]
    fn the_tbi_mirror_answers_as_the_hardware_state_it_was_stored_from() {
        let tbi = EmTbi::default();
        let mut hw = EmHw::new();
        hw.tbi_compatibility_on = true;
        hw.min_frame_size = 64;
        hw.max_frame_size = 1518;
        tbi.store(&hw);
        let ce = E1000_RXD_ERR_CE as u8;
        let ext = CARRIER_EXTENSION as u8;
        let vp = E1000_RXD_STAT_VP as u8;
        for (status, errors, len, last) in [
            (0, ce, 100, ext),
            (0, ce, 64, ext),
            (0, ce, 1523, ext),
            (0, ce, 1524, ext),
            (vp, ce, 61, ext),
            (vp, ce, 1520, ext),
            (0, ce, 100, 0),
            (0, 0, 100, ext),
        ] {
            assert_eq!(
                tbi.accept(status, errors, len, last),
                tbi_accept_with(true, 64, 1518, status, errors, len, last),
                "{status} {errors} {len} {last}"
            );
        }
        assert!(tbi.accept(0, ce, 100, ext));
        assert!(!tbi.accept(0, ce, 64, ext));
        // Off, nothing is accepted.
        hw.tbi_compatibility_on = false;
        tbi.store(&hw);
        assert!(!tbi.accept(0, ce, 100, ext));
    }

    /// A leaked fake DMA tag.
    fn dmat() -> DmaRef {
        let tag = FakeDmaTag::make();
        let r: &'static &'static FakeDmaTag = Box::leak(Box::new(tag));
        r
    }

    /// `pages` pages of host memory standing for the register BAR: a register reads what was
    /// last written to it.
    fn bar(pages: usize) -> Mmio<Untyped> {
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let v: Box<[Page]> = (0..pages).map(|_| Page([0; 4096])).collect();
        let p = Box::into_raw(v).cast::<Page>();
        map_device::<Untyped>(
            Paddr::new(p.expose_provenance()),
            pages * 4096,
            DevCache::Device,
        )
        .expect("mapped")
    }

    /// A frame of `len` bytes of `fill` in a cluster, with its packet header.
    fn frame(len: usize, fill: impl Fn(usize) -> u8) -> MbufBox {
        let m = m_clget_hdr(M_DONTWAIT, len.max(2048) as u32).expect("a cluster");
        m.m_len().set(len as u32);
        m.m_pkthdr().len.set(len as i32);
        let mut m = m;
        let d = m.data_mut().expect("writable");
        for (i, b) in d.iter_mut().enumerate() {
            *b = fill(i);
        }
        m
    }

    #[test]
    fn the_last_byte_of_an_empty_descriptor_is_read_as_zero() {
        // Row 1600: the C reads the byte before the buffer when the length is 0.
        let _g = crate::net::if_::tests::setup();
        let m = frame(64, |i| i as u8 + 1);
        assert_eq!(em_rx_last_byte(&m, 0), 0);
        assert_eq!(em_rx_last_byte(&m, 1), 1);
        assert_eq!(em_rx_last_byte(&m, 64), 64);
        // Past what the buffer holds, nothing is read either.
        assert_eq!(em_rx_last_byte(&m, 65), 0);
    }

    /// Gives every mbuf and cluster a test core's rings hold back to the pools when dropped
    /// (also when the test fails): the core is leaked, its buffers counted in the mbuf
    /// pools for the whole process, which net::mbuf's tests check.
    struct GiveBack(&'static EmCore);

    impl Drop for GiveBack {
        fn drop(&mut self) {
            em_free_transmit_structures(self.0);
            em_free_receive_structures(self.0);
        }
    }

    const SLOTS: u32 = 64;

    /// A core of `mac` over the fake tag and eight pages of registers, the function at
    /// 0:3:0 of a fake chipset with the configuration words `conf`, its interface named
    /// `em0`, with the guard that gives its buffers back. Its slots are made and the
    /// transmit unit programmed, as em_init does.
    fn core(mac: EmMacType, conf: &[(i32, u32)]) -> (&'static EmCore, GiveBack) {
        let mut fake = FakeChipset::new();
        let f = fake.add(0, 3, 0, 0x100e_8086, 0x0200_0000);
        for &(r, v) in conf {
            f.regs[(r / 4) as usize] = v;
        }
        let pc: PciChipsetRef = fake.leak();
        let tag = pc.make_tag(0, 3, 0);
        let dmat = dmat();
        let mut hw = EmHw::new();
        hw.osdep =
            Some(MArc::new(M_DEVBUF, M_WAITOK, EmOsdep::new(bar(8), pc, tag)).expect("osdep"));
        hw.mac_type = mac;
        hw.min_frame_size = 64;
        hw.max_frame_size = 1518;
        let (tx_ring, rx_ring) =
            em_allocate_desc_rings("em0", dmat, SLOTS, SLOTS, false).expect("rings");
        let mut xname = [0u8; 16];
        xname[..3].copy_from_slice(b"em0");
        let sc = em_core_new(EmCoreArgs {
            name: "em0",
            xname,
            pc,
            tag,
            dmat,
            dma64: false,
            hw,
            tx_slots: SLOTS,
            rx_slots: SLOTS,
            tx_ring,
            rx_ring,
            plan: EmIntrPlan {
                msix: false,
                legacy_irq: false,
                msix_linkvec: 0,
                que_me: 0,
                que_eims: 0,
                #[cfg(target_arch = "aarch64")]
                barrier: None,
            },
        });
        let back = GiveBack(sc);
        em_setup_transmit_structures(sc).expect("transmit slots");
        sc.with_hw(|hw| em_initialize_transmit_unit(sc, hw));
        (sc, back)
    }

    #[test]
    fn a_frame_is_one_descriptor_with_eop_and_rs_and_its_harvest_unloads_it() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        let que = sc.que(0);
        let mut tx = que.tx.lock();
        assert_eq!(tx.txd_cmd, E1000_TXD_CMD_IFCS | E1000_TXD_CMD_IDE);
        // The transmit unit has the ring.
        let addr = tx.ring.seg().addr;
        assert_eq!(e1000_read_reg(&sc.regs, e1000_tdbal(0)), addr as u32);
        assert_eq!(e1000_read_reg(&sc.regs, e1000_tdlen(0)), SLOTS * 16);

        let used = em_encap(sc, que, &mut tx, frame(60, |i| i as u8))
            .map_err(drop)
            .expect("mapped");
        assert_eq!(used, 1);
        assert_eq!(tx.head, 1);
        let pkt = em_tx_pkt(&mut tx.pkts, 0);
        assert!(pkt.map.is_loaded());
        assert_eq!(pkt.eop, 0);
        let seg = pkt.map.segs()[0];
        let d = tx.txd(0);
        assert_eq!(u64::from_le(d.buffer_addr), seg.addr);
        assert_eq!(
            u32::from_le(d.lower.data()),
            E1000_TXD_CMD_IFCS | E1000_TXD_CMD_IDE | E1000_TXD_CMD_EOP | E1000_TXD_CMD_RS | 60
        );

        // Not done yet: nothing is taken.
        assert_eq!(em_tx_harvest(sc, &mut tx), (0, false));
        assert_eq!(tx.tail, 0);
        // The controller reports it done.
        let mut d = tx.txd(0);
        let mut fields = d.upper.fields();
        fields.status = E1000_TXD_STAT_DD as u8;
        d.upper = EmTxDescUpper::from_fields(fields);
        tx.ring.write(0, d);
        assert_eq!(em_tx_harvest(sc, &mut tx), (1, true));
        assert_eq!(tx.tail, 1);
        assert!(!em_tx_pkt(&mut tx.pkts, 0).map.is_loaded());
    }

    #[test]
    fn a_stop_before_if_attach_skips_the_send_queue_and_frees_the_slots() {
        // em_defer_attach's failure branch (every EP80579 while NGCU is 0) stops the
        // adapter before em_setup_interface: the C's ifq_barrier returns on the queue's
        // NULL serializer; here the queue does not exist yet and is left alone.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        let ifp = sc.ifp();
        assert!(ifp.rt.get().is_none());
        {
            let que = sc.que(0);
            let mut tx = que.tx.lock();
            em_encap(sc, que, &mut tx, frame(60, |i| i as u8))
                .map_err(drop)
                .expect("mapped");
        }
        ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
        ifp.if_timer.set(5);

        em_stop(sc, true);

        assert_eq!(ifp.if_flags.get() & IFF_RUNNING, 0);
        assert_eq!(ifp.if_timer.get(), 0);
        assert!(ifp.rt.get().is_none());
        assert!(sc.que(0).tx.lock().pkts.is_none());
    }

    #[test]
    fn a_checksum_context_is_written_once_for_a_run_of_its_kind() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        let que = sc.que(0);
        let mut tx = que.tx.lock();
        let tcp = || {
            let m = frame(60, |_| 0);
            m.m_pkthdr().csum_flags.set(M_TCP_CSUM_OUT);
            m
        };
        let used = em_encap(sc, que, &mut tx, tcp())
            .map_err(drop)
            .expect("mapped");
        assert_eq!(used, 2);
        assert_eq!(tx.active_checksum_context, XsumContextT::OffloadTcpIp);
        let ctx: EmContextDesc = tx.ring.read(0);
        let want = em_checksum_context(XsumContextT::OffloadTcpIp, tx.txd_cmd);
        assert_eq!(ctx.lower_setup.ip_config(), want.lower_setup.ip_config());
        assert_eq!(ctx.upper_setup.tcp_config(), want.upper_setup.tcp_config());
        assert_eq!(ctx.cmd_and_length, want.cmd_and_length);
        // IPv4 without options: the header from 14 to 33, its checksum at 24, TCP's at 50.
        let ip = ctx.lower_setup.ip_fields();
        assert_eq!((ip.ipcss, ip.ipcso, u16::from_le(ip.ipcse)), (14, 24, 33));
        let l4 = ctx.upper_setup.tcp_fields();
        assert_eq!((l4.tucss, l4.tucso, l4.tucse), (34, 50, 0));
        assert_eq!(
            u32::from_le(ctx.cmd_and_length),
            tx.txd_cmd | E1000_TXD_CMD_DEXT
        );
        // The data descriptor asks for the TCP checksum.
        let d = tx.txd(1);
        assert_eq!(u32::from_le(d.upper.data()), E1000_TXD_POPTS_TXSM << 8);
        assert_eq!(em_tx_pkt(&mut tx.pkts, 0).eop, 1);
        // The same context again: no new context descriptor.
        let used = em_encap(sc, que, &mut tx, tcp())
            .map_err(drop)
            .expect("mapped");
        assert_eq!(used, 1);
        assert_eq!(tx.head, 3);
    }

    #[test]
    fn a_tso_packet_that_cannot_be_segmented_comes_back_with_its_map_unloaded() {
        // Row 1601: the C returns with the map loaded and its caller frees the mbuf.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82575, &[]);
        let que = sc.que(0);
        let mut tx = que.tx.lock();
        let m = frame(60, |_| 0);
        m.m_pkthdr().csum_flags.set(M_TCP_TSO);
        m.m_pkthdr().ph_mss.set(1460);
        let back = em_encap(sc, que, &mut tx, m).expect_err("not segmentable");
        assert_eq!(back.m_pkthdr().len.get(), 60);
        drop(back);
        assert!(!em_tx_pkt(&mut tx.pkts, 0).map.is_loaded());
        assert_eq!(tx.head, 0);
        assert_eq!(em_tx_harvest(sc, &mut tx), (0, true));
    }

    /// The controller's side of a receive: the descriptors from the ring's tail written
    /// with `(status, length)`, then the harvest and the refill em_rxeof does; the frames.
    fn deliver(sc: &'static EmCore, descs: &[(u32, u16)]) -> MbufList {
        let que = sc.que(0);
        let mut rx = que.rx.lock();
        let mut i = rx.tail;
        for &(status, length) in descs {
            let mut d: EmRxDesc = rx.ring.read(i as usize * RXD);
            assert_ne!(d.buffer_addr, 0, "slot {i} filled");
            d.status = status as u8;
            d.length = length.to_le();
            rx.ring.write(i as usize * RXD, d);
            i = (i + 1) % SLOTS;
        }
        let mut ml = MbufList::new();
        assert!(em_rx_harvest(sc, &mut rx, &mut ml));
        em_refill(sc, que, &mut rx);
        ml
    }

    const WHOLE: u32 = E1000_RXD_STAT_DD | E1000_RXD_STAT_EOP;

    #[test]
    fn the_receive_ring_is_filled_harvested_and_filled_again() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        em_setup_receive_structures(sc).expect("receive slots");
        let filled = {
            let mut rx = sc.que(0).rx.lock();
            let n = if_rxr_inuse(&rx.rxr);
            assert!(n >= 4);
            assert_eq!(rx.head, n - 1);
            assert_eq!(rx.tail, 0);
            let d: EmRxDesc = rx.ring.read(0);
            let map = em_rx_pkt(&mut rx.pkts, 0);
            assert_eq!(u64::from_le(d.buffer_addr), map.segs()[0].addr);
            assert!(!em_rx_pkt(&mut rx.pkts, n).is_loaded());
            n
        };

        // A 64-byte frame and its CRC.
        let mut ml = deliver(sc, &[(WHOLE, 68)]);
        assert_eq!(ml_len(&ml), 1);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.m_len().get(), 64);
        assert_eq!(m.m_pkthdr().len.get(), 64);
        assert!(m.m_next.get().is_none());
        drop(m);
        let rx = sc.que(0).rx.lock();
        assert_eq!(rx.tail, 1);
        // The slot was filled again, and the controller told.
        assert_eq!(if_rxr_inuse(&rx.rxr), filled);
        assert_eq!(e1000_read_reg(&sc.regs, e1000_rdt(0)), rx.head);
    }

    #[test]
    fn a_frame_over_two_buffers_is_one_chain_without_its_crc() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        em_setup_receive_structures(sc).expect("receive slots");

        // The second buffer holds 10 bytes, 4 of them the CRC.
        let mut ml = deliver(sc, &[(E1000_RXD_STAT_DD, 2048), (WHOLE, 10)]);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.m_pkthdr().len.get(), 2048 + 6);
        assert_eq!(m.m_len().get(), 2048);
        let second = m.m_next.get().expect("a second buffer");
        assert!(second.pkthdr().is_none());
        assert_eq!(second.m_len().get(), 6);
        assert!(second.m_next.get().is_none());
        drop(m);

        // The second buffer holds 3 bytes of the CRC: it is empty, and the first loses one.
        let mut ml = deliver(sc, &[(E1000_RXD_STAT_DD, 2048), (WHOLE, 3)]);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.m_pkthdr().len.get(), 2047);
        assert_eq!(m.m_len().get(), 2047);
        drop(m);
        assert!(sc.que(0).rx.lock().chain.is_none());
    }

    #[test]
    fn an_errored_frame_is_dropped_and_its_slot_reused() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        em_setup_receive_structures(sc).expect("receive slots");
        let que = sc.que(0);
        {
            let mut rx = que.rx.lock();
            let mut d: EmRxDesc = rx.ring.read(0);
            d.status = WHOLE as u8;
            d.errors = E1000_RXD_ERR_CE as u8;
            // Row 1600: an empty descriptor.
            d.length = 0;
            rx.ring.write(0, d);
            let mut ml = MbufList::new();
            assert!(em_rx_harvest(sc, &mut rx, &mut ml));
            assert_eq!(ml_len(&ml), 0);
            assert_eq!(rx.dropped_pkts, 1);
            em_refill(sc, que, &mut rx);
        }
        let mut ml = deliver(sc, &[(WHOLE, 68)]);
        assert_eq!(ml_len(&ml), 1);
        drop(ml_dequeue(&mut ml));
    }

    #[test]
    fn the_descriptor_ring_flush_runs_under_the_hardware_lock() {
        // em_stop's order: the hardware section, then the transmit lock inside it.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(
            em_pch_spt,
            &[(PCICFG_DESC_RING_STATUS, u32::from(FLUSH_DESC_REQUIRED))],
        );
        let que = sc.que(0);
        em_write_reg(&sc.regs, e1000_tdt(0), 0);
        sc.with_hw(|_| em_flush_desc_rings(sc));
        let tx = que.tx.lock();
        assert_eq!(tx.head, 1);
        assert_eq!(em_read_reg(&sc.regs, e1000_tdt(0)), 1);
        let d = tx.txd(0);
        assert_eq!(u64::from_le(d.buffer_addr), tx.ring.seg().addr);
        assert_eq!(u32::from_le(d.lower.data()), E1000_TXD_CMD_IFCS | 512);
        assert_ne!(
            em_read_reg(&sc.regs, E1000_FEXTNVM11) & E1000_FEXTNVM11_DISABLE_MULR_FIX,
            0
        );
        // No flush asked: nothing is written.
        drop(tx);
        let (sc, _back) = core(em_pch_spt, &[]);
        sc.with_hw(|_| em_flush_desc_rings(sc));
        assert_eq!(sc.que(0).tx.lock().head, 0);
    }
    #[test]
    fn a_tagged_frame_puts_its_tag_in_its_last_legacy_descriptor() {
        // F1: NVLAN 1, as GENERIC.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        let que = sc.que(0);
        let mut tx = que.tx.lock();
        let m = frame(60, |_| 0);
        m.m_pkthdr().ether_vtag.set(0x0123);
        m.m_flags().set(m.flags() | M_VLANTAG);
        let used = em_encap(sc, que, &mut tx, m).map_err(drop).expect("mapped");
        assert_eq!(used, 1);
        let d = tx.txd(0);
        assert_eq!(u16::from_le(d.upper.fields().special), 0x0123);
        assert_ne!(u32::from_le(d.lower.data()) & E1000_TXD_CMD_VLE, 0);
        // An untagged frame has neither.
        let used = em_encap(sc, que, &mut tx, frame(60, |_| 0))
            .map_err(drop)
            .expect("mapped");
        assert_eq!(used, 1);
        let d = tx.txd(1);
        assert_eq!(d.upper.fields().special, 0);
        assert_eq!(u32::from_le(d.lower.data()) & E1000_TXD_CMD_VLE, 0);
    }

    #[test]
    fn a_tagged_frame_on_the_82575_has_a_context_descriptor_with_its_tag() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82575, &[]);
        let que = sc.que(0);
        let mut tx = que.tx.lock();
        let m = frame(60, |_| 0);
        m.m_pkthdr().ether_vtag.set(0x0abc);
        m.m_flags().set(m.flags() | M_VLANTAG);
        let used = em_encap(sc, que, &mut tx, m).map_err(drop).expect("mapped");
        // The context descriptor, then the data.
        assert_eq!(used, 2);
        let ctx: E1000AdvTxContextDesc = tx.ring.read(0);
        assert_eq!(
            u32::from_le(ctx.vlan_macip_lens) >> E1000_ADVTXD_VLAN_SHIFT,
            0x0abc
        );
        let d = tx.txd(1);
        assert_ne!(u32::from_le(d.lower.data()) & E1000_ADVTXD_DCMD_VLE, 0);
        // Untagged and without offload: no context descriptor.
        let used = em_encap(sc, que, &mut tx, frame(60, |_| 0))
            .map_err(drop)
            .expect("mapped");
        assert_eq!(used, 1);
    }

    #[test]
    fn a_stripped_tag_is_taken_from_the_receive_descriptor() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(em_82540, &[]);
        em_setup_receive_structures(sc).expect("receive slots");
        {
            let mut rx = sc.que(0).rx.lock();
            for (i, special) in [(0usize, 0x0123u16), (1, 0x0456)] {
                let mut d: EmRxDesc = rx.ring.read(i * RXD);
                d.special = special.to_le();
                rx.ring.write(i * RXD, d);
            }
        }
        let vp = E1000_RXD_STAT_VP;
        let mut ml = deliver(sc, &[(WHOLE | vp, 68), (WHOLE, 68)]);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_ne!(m.flags() & M_VLANTAG, 0);
        assert_eq!(m.m_pkthdr().ether_vtag.get(), 0x0123);
        drop(m);
        // Without the bit, the descriptor's special word is not a tag.
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.flags() & M_VLANTAG, 0);
        drop(m);
    }
}
/* </TESTS> */

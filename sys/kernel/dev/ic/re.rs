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
 * Copyright (c) 1997, 1998-2003
 *	Bill Paul <wpaul@windriver.com>.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Bill Paul.
 * 4. Neither the name of the author nor the names of any co-contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY Bill Paul AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL Bill Paul OR THE VOICES IN HIS HEAD
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2005 Peter Valchev <pvalchev@openbsd.org>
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
//! re(4): the Realtek 8139C+/8169/8169S/8110S/8168/8101 driver, bus-independent part
//! (`dev/ic/re.c`, with the prototypes of `<dev/ic/revar.h>`). `dev/pci/if_re_pci.rs`
//! attaches it.
//!
//! Upstream: sys/dev/ic/re.c @ 3ce1f3f79392, sys/dev/ic/revar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/re.rs@e8249449d905
//!
//! The driver uses the C+ descriptor rings of these chips: one transmit and one receive ring
//! of `struct rl_desc` in `bus_dma(9)` memory, checksum offload, simulated (timer based)
//! interrupt moderation, the EEPROM or the ID registers for the station address, and the
//! mii(4) layer for the PHY (on the 8139C+ the PHY registers are MAC registers that
//! `re_miibus_readreg` maps; the gigabit chips go through `RL_PHYAR`). QEMU's `rtl8139` is
//! an 8139C+ (`RL_HWREV_8139CPLUS`).
//!
//! ## Deviations
//! - `kstat(4)` is not configured (`NKSTAT` 0): `re_kstat_attach`, `re_kstat_detach`,
//!   `re_kstat_read`, `re_kstat_copy`, `struct re_kstats`, `re_kstats_tpl`,
//!   `struct re_kstat_softc` and the `RE_DTCCR_*` registers are compiled out, as in such a C
//!   kernel; comments mark the call sites.
//! - `vlan(4)` is configured (N7.8d), as in OpenBSD's GENERIC: the `#if NVLAN > 0` blocks
//!   are behind the constant [`NVLAN`] (1), so `IFCAP_VLAN_HWTAGGING` is offered,
//!   `re_init` sets `RL_CPLUSCMD_VLANSTRIP`, a tag is inserted on transmit (`M_VLANTAG`) and
//!   taken from a receive descriptor (LZ compiled them out with `NVLAN` 0; F1 of N7.8, the
//!   user, 2026-12-17). `SMALL_KERNEL` is not defined (`re_wol` is here).
//! - `RE_DEBUG` is not defined: `redebug` and `DPRINTF` are left out.
//! - `re_encap`'s software checksum for oversized frames on `RL_FLAG_JUMBOV2` chips builds no
//!   stack mbuf: [`re_jumbo_cksum`] sums the IP header and the payload at their offsets in
//!   the chain (`in4_cksum`) and writes them back with `m_copyback`, what `in_cksum` and
//!   `in_delayed_cksum` do on the C's `mh`.
//! - `re_init`'s ID register writes read the address through an 8-byte zeroed copy (the
//!   C's union reads two bytes past the address; docs/OPENBSD_BUGS.md, provisional 1211).
//! - `re_newbuf` unloads the cluster's map before freeing it when the descriptor is still
//!   the chip's (the C frees the mbuf and leaves the map loaded; provisional 1212): the map
//!   owns the cluster, so the unload is what hands it back.
//! - `re_init` acknowledges `rl_intrs` in `RL_ISR` before `re_setup_intr`, where the C does
//!   it after (provisional 1213). `re_setup_intr` starts the simulated moderation timer
//!   (`RL_TIMERINT` 0x400, about 31 us at 33 MHz), whose one expiry is the only interrupt
//!   `RL_INTRS_TIMER` enables; when it expires before the C's acknowledgement (QEMU's
//!   8139C+ runs it in virtual time, and on arm64 one boot in three did), the
//!   acknowledgement clears it, no interrupt comes and transmissions wait for the watchdog.
//!   Acknowledging first keeps the C's intent (no stale status) without the race. A status
//!   bit pending from before `re_init` carries no work, since `re_init` has just stopped the
//!   chip and rebuilt both rings, and a bit set between the acknowledgement and
//!   `re_setup_intr` is new work that now raises its interrupt where the C would have
//!   cleared it.
//! - `re_intr`'s `RL_ISR_SYSTEM_ERR` reinitialisation runs on `systq`, not in the interrupt
//!   (provisional 1214): the C calls `re_init` from the handler, whose `re_stop` waits in
//!   `intr_barrier` for that very handler and sleeps in `ifq_barrier`. The task runs
//!   `re_init` at `IPL_NET` with the kernel lock `systq` holds, as the C's handler took it.
//! - `re_encap` syncs the first descriptor around the ownership flip; the C syncs the one
//!   after the frame's last (`RL_TXDESCSYNC(sc, curidx, ..)` where it writes `idx`;
//!   provisional 1215).
//! - `re_rxeof` checks the length a descriptor reports: a frame shorter than its CRC or
//!   longer than the buffer it was given is an input error and is dropped (the C sets a
//!   negative `m_len` or one past the cluster; provisional 1216).
//! - `re_rxeof`'s error test is the C's expression, kept as it is (provisional 1217): it
//!   reduces to "`RXERRSUM` set, longer than 8191 bytes and only `GIANT`", so a frame the
//!   chip flags with a CRC error is passed up and the long frame the comment calls valid is
//!   dropped. Fixing it changes the input error counter and what reaches the stack on real
//!   hardware: the user's decision.
//! - Attach failures: the descriptor rings are one `DmaBuf` each, so the C's four steps
//!   (allocate, map, create, load) and their four messages are one step and one message
//!   (`can't allocate tx listseg` / `rx listnseg`, with the error).
//!
//! ## Redesign
//! - `struct rl_softc` is [`RlCore`], built whole once the rings exist (re.c's attach order:
//!   before the interface and mii(4)) and leaked, so mii(4)'s `MiiData`, the `MiiBus`, the
//!   `MediaCallbacks` and the `NetDriver` are one `'static` object; LZ's softc was a
//!   `#[repr(C)]` block of `Cell`s inside the device, reached from `void *` arguments through
//!   `unsafe` casts (`re_softc`, `re_arg`, `re_dev_sc`). The PCI front holds the core in a
//!   `OnceStatic`; a detach leaks one core (its registers stay mapped).
//! - The rings are owned by their locks: [`RlTx`] (the descriptor `DmaBuf`, one `MbufMap` and
//!   last-descriptor index per slot, the producer and consumer indices) and [`RlRx`] (the
//!   descriptor `DmaBuf`, a map per slot, the indices, `rl_rx_ring` and the jumbo chain
//!   `rl_head`/`rl_tail`), each a `Mutexed` at `IPL_NET`. `re_start` holds `tx` for its
//!   batch, `ifq_dequeue` and `bpf_mtap_ether` included (the send queue's mutex and bpf's
//!   locks nest inside it; nothing takes them before `tx`), where the C holds no driver lock:
//!   each packet's room is the ring's free count, read and spent under `tx`, so dequeuing
//!   outside it would take one pair per packet instead of one per batch, and the tap reads
//!   the packet the slot's map owns. `re_txeof` holds `tx` for its harvest; `re_rxeof`
//!   holds `rx` for its harvest and again for the livelock and the refill, the stack's
//!   `ifiq_input` running between, outside it.
//!   The C takes no lock there (one transmit side and one receive side, serialised by the
//!   send queue and the interrupt): these are one `IPL_NET` mutex pair per start batch and
//!   per transmit harvest, two per receive harvest, the cost docs/ROADMAP.md's N12 row
//!   names. `ifq_serialize`, `ifq_restart` and `ifiq_input` run under no ring lock.
//! - LZ's descriptors were raw `*mut RlDesc` read and written with `read_volatile`; here they
//!   are `RlDesc` values read and written whole through `DmaBuf`. The buffers' maps own their
//!   mbufs (`MbufMap::load` takes the packet, `unload` gives it back), so a slot holds a
//!   packet exactly while its map is loaded.
//! - `re_encap` writes each descriptor once, `RL_TDESC_CMD_EOF` with the last segment's
//!   (the C ORs it into the last one afterwards, before the first is handed over).
//! - The interrupt moderation words (`rl_timerintr`, `rl_intrs`, `rl_tx_ack`, `rl_rx_ack`)
//!   and `rl_flags` are atomics: the interrupt writes them, as do `re_init` and `re_stop`
//!   under the kernel lock with the interrupt barred. `rl_imtype` is a plain word, set once
//!   at the attach (`RL_IMTYPE_SIM`) as in the C, where `re_setup_intr` only applies the type
//!   it is given. Everything else of the softc is written once at the attach. The brief's
//!   `cfg` mutex is not here: no state is left for it.
//! - `re_reinit`, the `systq` task that does `re_intr`'s reinitialisation (provisional 1214),
//!   runs `re_init` only while the interface is `IFF_RUNNING`, a test the C's inline call
//!   lacks: the task runs later than the C's call, and an interface stopped in between
//!   (`ifconfig down`, a detach's `re_stop`) stays stopped, as it would had the C's
//!   reinitialisation come first.
//! - `re_tick` takes the words `mii_tick` gathered under mii(4)'s lock (one lock pair, the
//!   C's one `splnet`).
//! - The `void *` callbacks are the traits' methods; the timeout holds a counted handle to
//!   the core, the start and reinit tasks a `'static` reference (`Task::set_ref`). The
//!   traits' `&self` methods reach the `'static` core mii(4) and the tasks need through
//!   `me`, set once right after the leak (docs/IDIOMS.md, agintc's row).
//! - Every function keeps re.c's name; the traits' methods call them.
//! - The revision switch of `re_attach`, with its fall-throughs, is `re_hwrev_flags`, which
//!   returns the flags and the maximum MTU of a chip (LZ's).
//! - No `unsafe` (LZ's file had 23).

use core::any::Any;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hal::cpu::intr::{IPL_NET, splraise};
use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::net::bpf::BPF_DIRECTION_OUT;
use sysdefs::net::if_::{
    IFCAP_CSUM_IPv4, IFCAP_CSUM_TCPv4, IFCAP_CSUM_UDPv4, IFCAP_VLAN_HWTAGGING, IFCAP_VLAN_MTU,
    IFCAP_WOL, IFF_ALLMULTI, IFF_BROADCAST, IFF_MULTICAST, IFF_PROMISC, IFF_RUNNING, IFF_SIMPLEX,
    IFF_UP, IFXF_MBUF_64BIT, IFXF_MPSAFE, IfRxring, Ifmediareq, Ifreq,
};
use sysdefs::net::if_media::{
    IFM_10_T, IFM_100_TX, IFM_1000_T, IFM_ACTIVE, IFM_AUTO, IFM_AVALID, IFM_ETHER, IFM_IMASK,
    IFM_INST_ANY, IFM_NONE, ifm_subtype,
};
use sysdefs::net::sockio::{SIOCGIFMEDIA, SIOCGIFRXR, SIOCSIFADDR, SIOCSIFFLAGS, SIOCSIFMEDIA};
use sysdefs::netinet::if_ether::{ETHER_ADDR_LEN, ETHER_CRC_LEN, ETHER_HDR_LEN};
use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::sysctl::{hw_prod, hw_vendor};
use crate::base::task::{SYSTQ, Task, task_add};
#[cfg(target_arch = "aarch64")]
use crate::dev::arm64::intr::{IntrHandle, intr_barrier_target, intr_barrier_wait};
use crate::dev::bus_dma::{Dir, MapReq, MbufMap};
use crate::dev::device::{DevRef, M_DEVBUF};
#[allow(
    clippy::wildcard_imports,
    reason = "rtl81x9reg.h's registers, bits and accessors, named as the C names them"
)]
use crate::dev::ic::rtl81x9reg::*;
use crate::dev::mii::mii::{
    BMCR_ISO, BMCR_LOOP, MII_ANAR, MII_ANER, MII_ANLPAR, MII_BMCR, MII_BMSR, MII_PHYIDR1,
    MII_PHYIDR2, mii_attach, mii_detach, mii_down, mii_mediachg, mii_pollstat, mii_tick,
};
use crate::dev::mii::miivar::{
    MII_OFFSET_ANY, MII_PHY_ANY, MIIF_DOPAUSE, MiiBus, MiiData, MiiWords,
};
use crate::dev::pci::pcidevs::PCI_PRODUCT_REALTEK_RT8101E;
use crate::dev::pci::pcivar::DmaRef;
use crate::net::bpf::bpf_mtap_ether;
use crate::net::if_::{
    if_attach, if_detach, if_rxr_get, if_rxr_init, if_rxr_ioctl, if_rxr_livelocked,
};
use crate::net::if_ethersubr::{
    Arpcom, ether_crc32_be, ether_ifattach, ether_ifdetach, ether_ioctl, ether_sprintf,
};
use crate::net::if_media::{
    MediaCallbacks, ifmedia_add, ifmedia_delete_instance, ifmedia_init, ifmedia_ioctl, ifmedia_set,
};
use crate::net::if_var::{Ifnet, NetDriver, if_rxr_inuse, if_rxr_put};
use crate::net::ifq::{
    Ifqueue, ifiq_input, ifq_barrier, ifq_clr_oactive, ifq_dequeue, ifq_is_oactive, ifq_purge,
    ifq_restart, ifq_serialize, ifq_set_oactive,
};
use crate::net::mbuf::{
    M_DONTWAIT, M_IPV4_CSUM_IN_OK, M_IPV4_CSUM_OUT, M_TCP_CSUM_IN_OK, M_TCP_CSUM_OUT,
    M_UDP_CSUM_IN_OK, M_UDP_CSUM_OUT, M_VLANTAG, MChainBuilder, Mbuf, MbufBox, MbufList,
    m_clget_hdr, m_copyback, m_copydata, m_defrag, m_removehdr, ml_enqueue,
};
use crate::netinet::in4_cksum::in4_cksum;
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `NVLAN` (`vlan.h`): `vlan(4)` is configured (the kernel's `net::if_vlan`, N7.8d).
pub const NVLAN: i32 = 1;

/// `sizeof(struct ip)`.
const IP_HDR_LEN: usize = 20;
/// `offsetof(struct ip, ip_sum)`.
const IP_SUM_OFFSET: usize = 10;
/// `offsetof(struct tcphdr, th_sum)`.
const TCPHDR_TH_SUM: usize = 16;
/// `offsetof(struct udphdr, uh_sum)`.
const UDPHDR_UH_SUM: usize = 6;
/// `offsetof(struct icmp, icmp_cksum)`.
const ICMP_CKSUM_OFFSET: usize = 2;
/// `sizeof(struct rl_desc)`.
const DESC: usize = size_of::<RlDesc>();

/// `struct re_revision`: a chip id and its name.
pub struct ReRevision {
    /// `re_chipid`.
    pub re_chipid: u32,
    /// `re_name`.
    pub re_name: &'static str,
}

/// `re_revisions[]` (without the `{ 0, NULL }` terminator).
pub static RE_REVISIONS: [ReRevision; 40] = [
    rev(RL_HWREV_8100, "RTL8100"),
    rev(RL_HWREV_8100E, "RTL8100E"),
    rev(RL_HWREV_8100E_SPIN2, "RTL8100E 2"),
    rev(RL_HWREV_8101, "RTL8101"),
    rev(RL_HWREV_8101E, "RTL8101E"),
    rev(RL_HWREV_8102E, "RTL8102E"),
    rev(RL_HWREV_8106E, "RTL8106E"),
    rev(RL_HWREV_8401E, "RTL8401E"),
    rev(RL_HWREV_8402, "RTL8402"),
    rev(RL_HWREV_8411, "RTL8411"),
    rev(RL_HWREV_8411B, "RTL8411B"),
    rev(RL_HWREV_8102EL, "RTL8102EL"),
    rev(RL_HWREV_8102EL_SPIN1, "RTL8102EL 1"),
    rev(RL_HWREV_8103E, "RTL8103E"),
    rev(RL_HWREV_8110S, "RTL8110S"),
    rev(RL_HWREV_8139CPLUS, "RTL8139C+"),
    rev(RL_HWREV_8168B_SPIN1, "RTL8168 1"),
    rev(RL_HWREV_8168B_SPIN2, "RTL8168 2"),
    rev(RL_HWREV_8168B_SPIN3, "RTL8168 3"),
    rev(RL_HWREV_8168C, "RTL8168C/8111C"),
    rev(RL_HWREV_8168C_SPIN2, "RTL8168C/8111C"),
    rev(RL_HWREV_8168CP, "RTL8168CP/8111CP"),
    rev(RL_HWREV_8168F, "RTL8168F/8111F"),
    rev(RL_HWREV_8168G, "RTL8168G/8111G"),
    rev(RL_HWREV_8168GU, "RTL8168GU/8111GU"),
    rev(RL_HWREV_8168H, "RTL8168H/8111H"),
    rev(RL_HWREV_8105E, "RTL8105E"),
    rev(RL_HWREV_8105E_SPIN1, "RTL8105E"),
    rev(RL_HWREV_8168D, "RTL8168D/8111D"),
    rev(RL_HWREV_8168DP, "RTL8168DP/8111DP"),
    rev(RL_HWREV_8168E, "RTL8168E/8111E"),
    rev(RL_HWREV_8168E_VL, "RTL8168E/8111E-VL"),
    rev(RL_HWREV_8168EP, "RTL8168EP/8111EP"),
    rev(RL_HWREV_8168FP, "RTL8168FP/8111FP"),
    rev(RL_HWREV_8169, "RTL8169"),
    rev(RL_HWREV_8169_8110SB, "RTL8169/8110SB"),
    rev(RL_HWREV_8169_8110SBL, "RTL8169SBL"),
    rev(RL_HWREV_8169_8110SCd, "RTL8169/8110SCd"),
    rev(RL_HWREV_8169_8110SCe, "RTL8169/8110SCe"),
    rev(RL_HWREV_8169S, "RTL8169S"),
];

/// `{ chipid, name }` of `re_revisions[]`.
const fn rev(re_chipid: u32, re_name: &'static str) -> ReRevision {
    ReRevision { re_chipid, re_name }
}

/// `RL_FRAMELEN(mtu)`.
pub const fn rl_framelen(mtu: u32) -> u32 {
    mtu + ETHER_HDR_LEN as u32
        + ETHER_CRC_LEN as u32
        + sysdefs::netinet::if_ether::ETHER_VLAN_ENCAP_LEN as u32
}

/// `RL_TX_LIST_SZ(sc)` and `RL_RX_LIST_SZ(sc)`: a ring of `cnt` descriptors.
pub const fn rl_list_sz(cnt: u32) -> usize {
    cnt as usize * DESC
}

/// `RL_RX_DMAMEM_SZ(sc)`: the receive ring and, after it (`RL_TXPADOFF`), the zeroed pad the
/// transmit side sends after a short frame. `RL_TX_LIST_SZ(sc)` always occupies whole pages,
/// `RL_RX_LIST_SZ` leaves room.
pub const fn rl_rx_dmamem_sz(cnt: u32) -> usize {
    rl_list_sz(cnt) + RL_IP4CSUMTX_PADLEN as usize
}

/// `struct rl_txq`: a transmit slot, indexed by its frame's first descriptor.
pub struct RlTxq {
    /// `txq_dmamap` with `txq_mbuf`: the frame, while the map is loaded.
    map: MbufMap,
    /// `txq_descidx`: the frame's last descriptor.
    descidx: u32,
}

/// The transmit half of `struct rl_list_data`, under its lock.
pub struct RlTx {
    /// `rl_tx_list`, `rl_tx_list_map`: the descriptors.
    ring: DmaBuf,
    /// `rl_txq`, `rl_tx_desc_cnt` long.
    q: MArray<RlTxq>,
    /// `rl_txq_prodidx`.
    prodidx: u32,
    /// `rl_txq_considx`.
    considx: u32,
    /// The host tests' record of the descriptor syncs, in order (the host's are no-ops).
    #[cfg(test)]
    synced: core::cell::RefCell<std::vec::Vec<(u32, DmaSync)>>,
}

impl RlTx {
    /// `RL_TXDESCSYNC(sc, idx, ops)`.
    fn desc_sync(&self, idx: u32, ops: DmaSync) {
        #[cfg(test)]
        self.synced.borrow_mut().push((idx, ops));
        self.ring.sync(idx as usize * DESC, DESC, ops);
    }
}

/// `rl_head` and `rl_tail`: a frame the chip split over several buffers, built at its
/// tail; the last buffer apart, since the end of the frame may shorten it.
struct RxChain {
    /// The buffers before the last, the first with the packet header.
    chain: MChainBuilder,
    /// `rl_tail`.
    tail: MbufBox,
}

/// The receive half of `struct rl_list_data`, under its lock.
pub struct RlRx {
    /// `rl_rx_list`, `rl_rx_list_map`: the descriptors, then the transmit pad.
    ring: DmaBuf,
    /// `rl_rxsoft`: each slot's map, with its cluster while loaded.
    maps: MArray<MbufMap>,
    /// `rl_rx_prodidx`.
    prodidx: u32,
    /// `rl_rx_considx`.
    considx: u32,
    /// `rl_rx_ring`.
    rxr: IfRxring,
    /// `rl_head` and `rl_tail`.
    head: Option<RxChain>,
}

impl RlRx {
    /// `RL_RXDESCSYNC(sc, idx, ops)`.
    fn desc_sync(&self, idx: u32, ops: DmaSync) {
        self.ring.sync(idx as usize * DESC, DESC, ops);
    }
}

/// What the bus front hands `re_attach`: the mapped registers, the DMA tag, the flags it
/// found (`RL_FLAG_MSI`, `RL_FLAG_PCIE`), the product id and the interrupt the stop waits
/// for.
pub struct RlAttach {
    /// `rl_btag`, `rl_bhandle`.
    pub regs: RlRegs,
    /// `sc_dmat`.
    pub dmat: DmaRef,
    /// `rl_flags` as the front set them.
    pub flags: u32,
    /// `sc_product`.
    pub product: u16,
    /// `sc_ih`'s handle, for `intr_barrier`.
    #[cfg(target_arch = "aarch64")]
    pub barrier: Option<IntrHandle>,
}

/// `struct rl_softc`: built at the attach once the rings exist, and leaked.
pub struct RlCore {
    /// `rl_btag`, `rl_bhandle`.
    regs: RlRegs,
    /// `sc_arpcom`, leaked with the core.
    ac: &'static Arpcom,
    /// `sc_mii`.
    pub mii: MiiData,
    /// `sc_hwrev`.
    hwrev: u32,
    /// `rl_max_mtu`.
    max_mtu: u32,
    /// `rl_cfg1`, `rl_cfg2`, `rl_cfg3`, `rl_cfg5`: the configuration registers' offsets
    /// (`rl_cfg0` and `rl_cfg4` are set by the C and never read).
    cfg1: u32,
    /// `rl_cfg2`.
    cfg2: u32,
    /// `rl_cfg3`.
    cfg3: u32,
    /// `rl_cfg5`.
    cfg5: u32,
    /// `rl_rxlenmask`.
    rxlenmask: u32,
    /// `rl_txstart`.
    txstart: u32,
    /// `rl_ldata.rl_tx_desc_cnt`.
    tx_desc_cnt: u32,
    /// `rl_ldata.rl_rx_desc_cnt`.
    rx_desc_cnt: u32,
    /// `rl_ldata.rl_tx_ndescs`: descriptors per transmitted packet.
    tx_ndescs: u32,
    /// `rl_tx_time`.
    tx_time: u32,
    /// `rl_rx_time`.
    rx_time: u32,
    /// `rl_sim_time`.
    sim_time: u32,
    /// `rl_bus_speed`.
    bus_speed: u32,
    /// The rings' device addresses: the transmit ring, the receive ring, and `RL_TXPADDADDR`.
    tx_list_pa: u64,
    /// The receive ring's.
    rx_list_pa: u64,
    /// `RL_TXPADDADDR(sc)`.
    txpad_pa: u64,
    /// `rl_flags`.
    flags: AtomicU32,
    /// `rl_intrs`.
    intrs: AtomicU32,
    /// `rl_tx_ack`.
    tx_ack: AtomicU32,
    /// `rl_rx_ack`.
    rx_ack: AtomicU32,
    /// `rl_imtype`: the moderation chosen at the attach, never changed after it.
    imtype: u32,
    /// `rl_timerintr`.
    timerintr: AtomicBool,
    /// \[`IPL_NET`\] The transmit ring.
    tx: Mutexed<RlTx>,
    /// \[`IPL_NET`\] The receive ring.
    rx: Mutexed<RlRx>,
    /// `timer_handle`: `re_tick`, with a counted handle to the core.
    tick: Timeout,
    /// `rl_start`: `re_txstart`.
    start: Task,
    /// The reinitialisation a system error asks for, run on `systq` (provisional 1214).
    reinit: Task,
    /// `sc_ih`'s handle, for `re_stop`'s `intr_barrier`.
    #[cfg(target_arch = "aarch64")]
    barrier: Option<IntrHandle>,
    /// The core itself, set once it is leaked: what the traits' `&self` methods hand the
    /// functions that need the core for ever (the tasks, mii(4)).
    me: OnceStatic<&'static RlCore>,
}

impl RlCore {
    /// `&sc->sc_arpcom.ac_if`.
    pub fn ifp(&self) -> &'static Ifnet {
        &self.ac.ac_if
    }

    /// `sc->sc_dev.dv_xname`, which the interface carries.
    fn name(&self) -> [u8; 16] {
        self.ac.ac_if.if_xname.get()
    }

    /// `sc->rl_flags`.
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }

    /// `sc->rl_flags |= f`.
    fn set_flags(&self, f: u32) {
        self.flags.fetch_or(f, Ordering::Relaxed);
    }

    /// `sc->rl_flags &= ~f`.
    fn clr_flags(&self, f: u32) {
        self.flags.fetch_and(!f, Ordering::Relaxed);
    }

    /// `RL_NEXT_TX_DESC(sc, x)`.
    fn rl_next_tx_desc(&self, x: u32) -> u32 {
        (x + 1) % self.tx_desc_cnt
    }

    /// `RL_NEXT_RX_DESC(sc, x)`.
    fn rl_next_rx_desc(&self, x: u32) -> u32 {
        (x + 1) % self.rx_desc_cnt
    }

    /// `sc->rl_imtype`.
    fn imtype(&self) -> u32 {
        self.imtype
    }
}

/// `EE_SET(x)`.
fn ee_set(regs: &RlRegs, x: u32) {
    regs.csr_write_1(RL_EECMD, regs.csr_read_1(RL_EECMD) | x);
}

/// `EE_CLR(x)`.
fn ee_clr(regs: &RlRegs, x: u32) {
    regs.csr_write_1(RL_EECMD, regs.csr_read_1(RL_EECMD) & !x);
}

/// `re_set_bufaddr`: a descriptor's buffer address, little-endian, split in two words.
#[inline]
fn re_set_bufaddr(d: &mut RlDesc, addr: u64) {
    d.rl_bufaddr_lo = (addr as u32).to_le();
    d.rl_bufaddr_hi = ((addr >> 32) as u32).to_le();
}

/// `re_eeprom_putbyte`: send a read command and address to the EEPROM of address width
/// `eewidth`.
pub fn re_eeprom_putbyte(regs: &RlRegs, eewidth: u32, addr: u32) {
    let d = addr | (RL_9346_READ << eewidth);

    // Feed in each bit and strobe the clock.
    let mut i = 1u32 << (eewidth + 3);
    while i != 0 {
        if d & i != 0 {
            ee_set(regs, RL_EE_DATAIN);
        } else {
            ee_clr(regs, RL_EE_DATAIN);
        }
        delay(100);
        ee_set(regs, RL_EE_CLK);
        delay(150);
        ee_clr(regs, RL_EE_CLK);
        delay(100);
        i >>= 1;
    }
}

/// `re_eeprom_getword`: the word of data stored in the EEPROM at address `addr`.
pub fn re_eeprom_getword(regs: &RlRegs, eewidth: u32, addr: u32) -> u16 {
    let mut word: u16 = 0;

    // Send address of word we want to read.
    re_eeprom_putbyte(regs, eewidth, addr);

    // Start reading bits from EEPROM.
    let mut i: u16 = 0x8000;
    while i != 0 {
        ee_set(regs, RL_EE_CLK);
        delay(100);
        if regs.csr_read_1(RL_EECMD) & RL_EE_DATAOUT != 0 {
            word |= i;
        }
        ee_clr(regs, RL_EE_CLK);
        delay(100);
        i >>= 1;
    }

    word
}

/// `re_read_eeprom`: a sequence of words from the EEPROM, from `off`.
pub fn re_read_eeprom(regs: &RlRegs, eewidth: u32, dest: &mut [u16], off: u32) {
    regs.csr_setbit_1(RL_EECMD, RL_EEMODE_PROGRAM);

    delay(100);

    for (i, w) in dest.iter_mut().enumerate() {
        regs.csr_setbit_1(RL_EECMD, RL_EE_SEL);
        *w = re_eeprom_getword(regs, eewidth, off + i as u32);
        regs.csr_clrbit_1(RL_EECMD, RL_EE_SEL);
    }

    regs.csr_clrbit_1(RL_EECMD, RL_EEMODE_PROGRAM);
}

/// `re_gmii_readreg`: a PHY register of the gigabit chips, through `RL_PHYAR`.
pub fn re_gmii_readreg(sc: &RlCore, phy: i32, reg: i32) -> i32 {
    if phy != 7 {
        return 0;
    }

    // Let the rgephy driver read the GMEDIASTAT register

    if reg == RL_GMEDIASTAT as i32 {
        return sc.regs.csr_read_1(RL_GMEDIASTAT) as i32;
    }

    sc.regs.csr_write_4(RL_PHYAR, (reg as u32) << 16);

    let mut rval = 0;
    let mut i = 0;
    while i < RL_PHY_TIMEOUT {
        rval = sc.regs.csr_read_4(RL_PHYAR);
        if rval & RL_PHYAR_BUSY != 0 {
            break;
        }
        delay(25);
        i += 1;
    }

    if i == RL_PHY_TIMEOUT {
        printf(format_args!("{}: PHY read failed\n", Str(&sc.name())));
        return 0;
    }

    delay(20);

    (rval & RL_PHYAR_PHYDATA) as i32
}

/// `re_gmii_writereg`.
pub fn re_gmii_writereg(sc: &RlCore, _phy: i32, reg: i32, data: i32) {
    sc.regs.csr_write_4(
        RL_PHYAR,
        ((reg as u32) << 16) | (data as u32 & RL_PHYAR_PHYDATA) | RL_PHYAR_BUSY,
    );

    let mut i = 0;
    while i < RL_PHY_TIMEOUT {
        if sc.regs.csr_read_4(RL_PHYAR) & RL_PHYAR_BUSY == 0 {
            break;
        }
        delay(25);
        i += 1;
    }

    if i == RL_PHY_TIMEOUT {
        printf(format_args!("{}: PHY write failed\n", Str(&sc.name())));
    }

    delay(20);
}

/// The 8139C+ MAC register that stands for MII register `reg`, if any.
fn re_8139_reg(reg: i32) -> Option<u32> {
    match reg {
        MII_BMCR => Some(RL_BMCR),
        MII_BMSR => Some(RL_BMSR),
        MII_ANAR => Some(RL_ANAR),
        MII_ANER => Some(RL_ANER),
        MII_ANLPAR => Some(RL_LPAR),
        _ => None,
    }
}

/// `re_miibus_readreg`: mii(4)'s `mii_readreg`, under mii(4)'s lock at `IPL_NET` (the C's
/// `splnet`).
pub fn re_miibus_readreg(sc: &RlCore, phy: i32, reg: i32) -> i32 {
    if sc.hwrev != RL_HWREV_8139CPLUS {
        return i32::from(re_gmii_readreg(sc, phy, reg) as u16);
    }

    // Pretend the internal PHY is only at address 0
    if phy != 0 {
        return 0;
    }
    let re8139_reg = match re_8139_reg(reg) {
        Some(r) => r,
        None if reg == MII_PHYIDR1 || reg == MII_PHYIDR2 => return 0,
        // Allow the rlphy driver to read the media status register. If we have a link
        // partner which does not support NWAY, this is the register which will tell us the
        // results of parallel detection.
        None if reg == RL_MEDIASTAT as i32 => {
            return i32::from(sc.regs.csr_read_1(RL_MEDIASTAT) as u16);
        }
        None => {
            printf(format_args!(
                "{}: bad phy register {:x}\n",
                Str(&sc.name()),
                reg
            ));
            return 0;
        }
    };
    let mut rval = sc.regs.csr_read_2(re8139_reg) as u16;
    if re8139_reg == RL_BMCR {
        // 8139C+ has different bit layout.
        rval &= !((BMCR_LOOP | BMCR_ISO) as u16);
    }
    i32::from(rval)
}

/// `re_miibus_writereg`: mii(4)'s `mii_writereg`.
pub fn re_miibus_writereg(sc: &RlCore, phy: i32, reg: i32, mut data: i32) {
    if sc.hwrev != RL_HWREV_8139CPLUS {
        re_gmii_writereg(sc, phy, reg, data);
        return;
    }

    // Pretend the internal PHY is only at address 0
    if phy != 0 {
        return;
    }
    let re8139_reg = match re_8139_reg(reg) {
        Some(r) => {
            if r == RL_BMCR {
                // 8139C+ has different bit layout.
                data &= !(BMCR_LOOP | BMCR_ISO);
            }
            r
        }
        None if reg == MII_PHYIDR1 || reg == MII_PHYIDR2 => return,
        None => {
            printf(format_args!(
                "{}: bad phy register {:x}\n",
                Str(&sc.name()),
                reg
            ));
            return;
        }
    };
    sc.regs.csr_write_2(re8139_reg, data as u32);
}

/// `re_miibus_statchg`: mii(4)'s `mii_statchg`, with the words its PHYs left: whether the
/// link is up at a speed the MAC does (`RL_FLAG_LINK`).
pub fn re_miibus_statchg(sc: &RlCore, words: MiiWords) {
    let ifp = sc.ifp();

    if ifp.if_flags.get() & IFF_RUNNING == 0 {
        return;
    }

    sc.clr_flags(RL_FLAG_LINK);
    if words.mii_media_status & (IFM_ACTIVE | IFM_AVALID) == IFM_ACTIVE | IFM_AVALID {
        match ifm_subtype(words.mii_media_active) {
            IFM_10_T | IFM_100_TX => sc.set_flags(RL_FLAG_LINK),
            IFM_1000_T if sc.flags() & RL_FLAG_FASTETHER == 0 => sc.set_flags(RL_FLAG_LINK),
            _ => {}
        }
    }

    // Realtek controllers do not provide an interface to Tx/Rx MACs for resolved speed,
    // duplex and flow-control parameters.
}

/// The multicast hash registers' words for the addresses `addrs`: bit `crc >> 26` of the
/// 64, the big-endian CRC of each.
fn re_mchash<'a>(addrs: impl Iterator<Item = &'a [u8; ETHER_ADDR_LEN]>) -> [u32; 2] {
    let mut hashes = [0u32; 2];
    for a in addrs {
        let h = ether_crc32_be(a) >> 26;

        if h < 32 {
            hashes[0] |= 1 << h;
        } else {
            hashes[1] |= 1 << (h - 32);
        }
    }
    hashes
}

/// `re_iff`: the receive filter: our address, broadcast, the multicast hash or all
/// multicast, promiscuous.
pub fn re_iff(sc: &RlCore) {
    let ifp = sc.ifp();
    let ac = sc.ac;

    let mut rxfilt = sc.regs.csr_read_4(RL_RXCFG);
    rxfilt &= !(RL_RXCFG_RX_ALLPHYS | RL_RXCFG_RX_BROAD | RL_RXCFG_RX_INDIV | RL_RXCFG_RX_MULTI);
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_ALLMULTI);

    // Always accept frames destined to our station address. Always accept broadcast frames.
    rxfilt |= RL_RXCFG_RX_INDIV | RL_RXCFG_RX_BROAD;

    let hashes = if ifp.if_flags.get() & IFF_PROMISC != 0 || ac.ac_multirangecnt.get() > 0 {
        ifp.if_flags.set(ifp.if_flags.get() | IFF_ALLMULTI);
        rxfilt |= RL_RXCFG_RX_MULTI;
        if ifp.if_flags.get() & IFF_PROMISC != 0 {
            rxfilt |= RL_RXCFG_RX_ALLPHYS;
        }
        [0xFFFF_FFFF; 2]
    } else {
        rxfilt |= RL_RXCFG_RX_MULTI;
        // Program new filter.
        re_mchash(ac.multiaddrs().iter().map(|enm| &enm.enm_addrlo))
    };

    // For some unfathomable reason, Realtek decided to reverse the order of the multicast
    // hash registers in the PCI Express parts. This means we have to write the hash pattern
    // in reverse order for those devices.
    if sc.flags() & RL_FLAG_PCIE != 0 {
        sc.regs.csr_write_4(RL_MAR0, hashes[1].swap_bytes());
        sc.regs.csr_write_4(RL_MAR4, hashes[0].swap_bytes());
    } else {
        sc.regs.csr_write_4(RL_MAR0, hashes[0]);
        sc.regs.csr_write_4(RL_MAR4, hashes[1]);
    }

    sc.regs.csr_write_4(RL_RXCFG, rxfilt);
}

/// `re_reset`: the chip reset, waited for; `name` for the message.
pub fn re_reset(regs: &RlRegs, flags: u32, name: &[u8]) {
    regs.csr_write_1(RL_COMMAND, RL_CMD_RESET);

    let mut i = 0;
    while i < RL_TIMEOUT {
        delay(10);
        if regs.csr_read_1(RL_COMMAND) & RL_CMD_RESET == 0 {
            break;
        }
        i += 1;
    }
    if i == RL_TIMEOUT {
        printf(format_args!("{}: reset never completed!\n", Str(name)));
    }

    if flags & RL_FLAG_MACRESET != 0 {
        regs.csr_write_1(RL_LDPS, 1);
    }
}

/// The chip flags and maximum MTU of `re_attach`'s revision switch.
#[allow(
    non_upper_case_globals,
    reason = "RL_HWREV_8169_8110SCd/SCe, the C's names"
)]
fn re_hwrev_flags(hwrev: u32, product: u16) -> (u32, Option<u32>) {
    let mut f = 0;
    let mtu = match hwrev {
        RL_HWREV_8139CPLUS => {
            f |= RL_FLAG_FASTETHER | RL_FLAG_AUTOPAD;
            Some(RL_MTU)
        }
        RL_HWREV_8100E | RL_HWREV_8100E_SPIN2 | RL_HWREV_8101E => {
            f |= RL_FLAG_PHYWAKE | RL_FLAG_FASTETHER;
            Some(RL_MTU)
        }
        RL_HWREV_8103E | RL_HWREV_8102E | RL_HWREV_8102EL | RL_HWREV_8102EL_SPIN1 => {
            if hwrev == RL_HWREV_8103E {
                f |= RL_FLAG_MACSLEEP;
            }
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_FASTETHER
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD;
            Some(RL_MTU)
        }
        RL_HWREV_8401E | RL_HWREV_8105E | RL_HWREV_8105E_SPIN1 | RL_HWREV_8106E => {
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PHYWAKE_PM
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_FASTETHER
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD;
            Some(RL_MTU)
        }
        RL_HWREV_8402 => {
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PHYWAKE_PM
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_FASTETHER
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD
                | RL_FLAG_CMDSTOP_WAIT_TXQ;
            Some(RL_MTU)
        }
        RL_HWREV_8168B_SPIN1 | RL_HWREV_8168B_SPIN2 | RL_HWREV_8168B_SPIN3 => {
            if hwrev != RL_HWREV_8168B_SPIN3 {
                f |= RL_FLAG_WOLRXENB;
            }
            f |= RL_FLAG_PHYWAKE | RL_FLAG_MACSTAT;
            Some(RL_MTU)
        }
        RL_HWREV_8168C_SPIN2 | RL_HWREV_8168C | RL_HWREV_8168CP => {
            if hwrev == RL_HWREV_8168C_SPIN2 {
                f |= RL_FLAG_MACSLEEP;
            }
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD
                | RL_FLAG_JUMBOV2
                | RL_FLAG_WOL_MANLINK;
            Some(RL_JUMBO_MTU_6K)
        }
        // The C's two cases, RL_HWREV_8168D and RL_HWREV_8168E, set the same flags.
        RL_HWREV_8168D | RL_HWREV_8168E => {
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PHYWAKE_PM
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD
                | RL_FLAG_JUMBOV2
                | RL_FLAG_WOL_MANLINK;
            Some(RL_JUMBO_MTU_9K)
        }
        RL_HWREV_8168DP => {
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_AUTOPAD
                | RL_FLAG_JUMBOV2
                | RL_FLAG_WAIT_TXPOLL
                | RL_FLAG_WOL_MANLINK;
            Some(RL_JUMBO_MTU_9K)
        }
        RL_HWREV_8168E_VL => {
            f |= RL_FLAG_EARLYOFF
                | RL_FLAG_PHYWAKE
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD
                | RL_FLAG_JUMBOV2
                | RL_FLAG_CMDSTOP_WAIT_TXQ
                | RL_FLAG_WOL_MANLINK;
            Some(RL_JUMBO_MTU_6K)
        }
        RL_HWREV_8168F | RL_HWREV_8411 => {
            if hwrev == RL_HWREV_8168F {
                f |= RL_FLAG_EARLYOFF;
            }
            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD
                | RL_FLAG_JUMBOV2
                | RL_FLAG_CMDSTOP_WAIT_TXQ
                | RL_FLAG_WOL_MANLINK;
            Some(RL_JUMBO_MTU_9K)
        }
        RL_HWREV_8168EP | RL_HWREV_8168FP | RL_HWREV_8168G | RL_HWREV_8168GU | RL_HWREV_8168H
        | RL_HWREV_8411B => {
            let mtu = if u32::from(product) == PCI_PRODUCT_REALTEK_RT8101E {
                // RTL8106EUS
                f |= RL_FLAG_FASTETHER;
                RL_MTU
            } else {
                f |= RL_FLAG_JUMBOV2 | RL_FLAG_WOL_MANLINK;
                RL_JUMBO_MTU_9K
            };

            f |= RL_FLAG_PHYWAKE
                | RL_FLAG_PAR
                | RL_FLAG_DESCV2
                | RL_FLAG_MACSTAT
                | RL_FLAG_CMDSTOP
                | RL_FLAG_AUTOPAD
                | RL_FLAG_CMDSTOP_WAIT_TXQ
                | RL_FLAG_EARLYOFFV2
                | RL_FLAG_RXDV_GATED;
            Some(mtu)
        }
        RL_HWREV_8169_8110SB
        | RL_HWREV_8169_8110SBL
        | RL_HWREV_8169_8110SCd
        | RL_HWREV_8169_8110SCe
        | RL_HWREV_8169
        | RL_HWREV_8169S
        | RL_HWREV_8110S => {
            if matches!(
                hwrev,
                RL_HWREV_8169_8110SB
                    | RL_HWREV_8169_8110SBL
                    | RL_HWREV_8169_8110SCd
                    | RL_HWREV_8169_8110SCe
            ) {
                f |= RL_FLAG_PHYWAKE;
            }
            f |= RL_FLAG_MACRESET;
            Some(RL_JUMBO_MTU_7K)
        }
        _ => None,
    };
    (f, mtu)
}

/// The name `re_revisions[]` gives chip `hwrev` (the last entry that matches, as the C's walk
/// keeps it).
fn re_revision_name(hwrev: u32) -> Option<&'static str> {
    RE_REVISIONS
        .iter()
        .rev()
        .find(|rr| rr.re_chipid == hwrev)
        .map(|rr| rr.re_name)
}

/// The station address the EEPROM's words hold, low byte first in each word (the C's
/// `letoh16` then `bcopy`).
fn re_eeprom_enaddr(words: [u16; ETHER_ADDR_LEN / 2]) -> [u8; ETHER_ADDR_LEN] {
    let mut eaddr = [0u8; ETHER_ADDR_LEN];
    for (i, w) in words.iter().enumerate() {
        eaddr[2 * i..2 * i + 2].copy_from_slice(&w.to_le_bytes());
    }
    eaddr
}

/// What `re_attach` reads of the chip before it builds the core: the revision, its flags and
/// MTU, the configuration register offsets, the timing, the descriptor counts.
struct RlChip {
    /// `sc_hwrev`.
    hwrev: u32,
    /// `rl_flags`.
    flags: u32,
    /// `rl_max_mtu`.
    max_mtu: u32,
    /// `rl_cfg0`..`rl_cfg5`, those read later.
    cfg1: u32,
    /// `rl_cfg2`.
    cfg2: u32,
    /// `rl_cfg3`.
    cfg3: u32,
    /// `rl_cfg5`.
    cfg5: u32,
    /// `rl_sim_time`.
    sim_time: u32,
    /// `rl_bus_speed`.
    bus_speed: u32,
    /// `rl_rxlenmask`.
    rxlenmask: u32,
    /// `rl_txstart`.
    txstart: u32,
    /// `rl_tx_desc_cnt`.
    tx_desc_cnt: u32,
    /// `rl_rx_desc_cnt`.
    rx_desc_cnt: u32,
    /// `rl_tx_ndescs`.
    tx_ndescs: u32,
}

/// `re_attach`'s first half on the registers alone: the revision switch, the configuration
/// registers, the reset, the moderation timing and the bus speed, the descriptor counts.
fn re_chip(regs: &RlRegs, flags: u32, product: u16, name: &[u8]) -> RlChip {
    let hwrev = regs.csr_read_4(RL_TXCFG) & RL_TXCFG_HWREV;

    let (hwflags, max_mtu) = re_hwrev_flags(hwrev, product);
    let mut flags = flags | hwflags;

    let cplus = hwrev == RL_HWREV_8139CPLUS;
    let (cfg1, cfg2, cfg3, cfg5) = if cplus {
        (RL_8139_CFG1, 0, RL_8139_CFG3, RL_8139_CFG5)
    } else {
        (RL_CFG1, RL_CFG2, RL_CFG3, RL_CFG5)
    };

    // Reset the adapter.
    re_reset(regs, flags, name);

    // rl_tx_time 5 (125us), rl_rx_time 2 (50us): constants of the core.
    let sim_time = if flags & RL_FLAG_PCIE != 0 { 75 } else { 125 };

    let bus_speed = if cplus {
        33 // XXX
    } else if flags & RL_FLAG_PCIE != 0 {
        125
    } else {
        let c2 = regs.csr_read_1(cfg2);
        let speed = match c2 & RL_CFG2_PCI_MASK {
            RL_CFG2_PCI_33MHZ => 33,
            RL_CFG2_PCI_66MHZ => 66,
            _ => {
                printf(format_args!(
                    "{}: unknown bus speed, assume 33MHz\n",
                    Str(name)
                ));
                33
            }
        };

        if c2 & RL_CFG2_PCI_64BIT != 0 {
            flags |= RL_FLAG_PCI64;
        }
        speed
    };

    // Set RX length mask, TX poll request register and descriptor count.
    let (rxlenmask, txstart, tx_desc_cnt, rx_desc_cnt, tx_ndescs) = if cplus {
        (
            RL_RDESC_STAT_FRAGLEN,
            RL_TXSTART,
            RL_8139_TX_DESC_CNT,
            RL_8139_RX_DESC_CNT,
            RL_8139_NTXSEGS,
        )
    } else {
        (
            RL_RDESC_STAT_GFRAGLEN,
            RL_GTXSTART,
            RL_8169_TX_DESC_CNT,
            RL_8169_RX_DESC_CNT,
            RL_8169_NTXSEGS,
        )
    };

    RlChip {
        hwrev,
        flags,
        // An unknown revision keeps the zeroed softc's 0.
        max_mtu: max_mtu.unwrap_or(0),
        cfg1,
        cfg2,
        cfg3,
        cfg5,
        sim_time,
        bus_speed,
        rxlenmask,
        txstart,
        tx_desc_cnt,
        rx_desc_cnt,
        tx_ndescs,
    }
}

/// The station address: the ID registers (`RL_FLAG_PAR`), else the EEPROM, whose width the
/// ID word tells.
fn re_read_enaddr(regs: &RlRegs, flags: u32) -> [u8; ETHER_ADDR_LEN] {
    if flags & RL_FLAG_PAR != 0 {
        // XXX Should have a better way to extract station address from EEPROM.
        let mut eaddr = [0u8; ETHER_ADDR_LEN];
        for (i, b) in eaddr.iter_mut().enumerate() {
            *b = regs.csr_read_1(RL_IDR0 + i as u32) as u8;
        }
        return eaddr;
    }

    let mut re_did = [0u16; 1];
    let mut eewidth = RL_9356_ADDR_LEN;
    re_read_eeprom(regs, eewidth, &mut re_did, 0);
    if re_did[0] != 0x8129 {
        eewidth = RL_9346_ADDR_LEN;
    }

    // Get station address from the EEPROM.
    let mut as_ = [0u16; ETHER_ADDR_LEN / 2];
    re_read_eeprom(regs, eewidth, &mut as_, RL_EE_EADDR);
    re_eeprom_enaddr(as_)
}

/// `re_attach`: the chip identified, the rings allocated, the core built and leaked, the
/// interface and mii(4) attached. `Err` is the C's 1, with the registers given back for the
/// front to unmap.
pub fn re_attach(dev: &DevRef, a: RlAttach, intrstr: &[u8]) -> Result<&'static RlCore, RlRegs> {
    let regs = a.regs;
    let name = dev.xname().as_bytes();
    let dma64 = a.flags & RL_FLAG_PCIE != 0;

    let chip = re_chip(&regs, a.flags, a.product, name);

    // re_config_imtype(sc, RL_IMTYPE_SIM): the core starts with its words.
    let eaddr = re_read_enaddr(&regs, chip.flags);

    match re_revision_name(chip.hwrev) {
        None => printf(format_args!(": unknown ASIC (0x{:04x})", chip.hwrev >> 16)),
        Some(n) => printf(format_args!(": {} (0x{:04x})", n, chip.hwrev >> 16)),
    }

    printf(format_args!(
        ", {}, address {}\n",
        Str(intrstr),
        Str(&ether_sprintf(&eaddr))
    ));

    let Ok((tx, rx)) = re_attach_dma(name, a.dmat, &chip, dma64) else {
        return Err(regs);
    };

    let sc = re_core_new(
        regs,
        &chip,
        tx,
        rx,
        #[cfg(target_arch = "aarch64")]
        a.barrier,
    );
    let ac = sc.ac;
    let ifp = sc.ifp();
    ac.ac_enaddr.set(eaddr);

    ifp.if_xname.set(*dev.xname_bytes());
    if ifp.if_driver.set(sc).is_err() {
        kpanic(format_args!("re_attach: an interface with a driver"));
    }
    ifp.if_flags
        .set(IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST);
    let mut xflags = IFXF_MPSAFE;
    if dma64 {
        xflags |= IFXF_MBUF_64BIT;
    }
    ifp.if_xflags.set(xflags);
    ifp.if_hardmtu.set(sc.max_mtu);
    // ifq_init_maxlen(&ifp->if_snd, rl_tx_desc_cnt) before if_attach.
    ifp.if_snd_maxlen.set(sc.tx_desc_cnt);

    let mut caps = IFCAP_VLAN_MTU | IFCAP_CSUM_TCPv4 | IFCAP_CSUM_UDPv4;

    // RTL8168/8111C generates wrong IP checksummed frame if the packet has IP options so
    // disable TX IP checksum offloading.
    match sc.hwrev {
        RL_HWREV_8168C | RL_HWREV_8168C_SPIN2 | RL_HWREV_8168CP => {}
        _ => caps |= IFCAP_CSUM_IPv4,
    }

    if NVLAN > 0 {
        caps |= IFCAP_VLAN_HWTAGGING;
    }

    // SMALL_KERNEL is not defined.
    caps |= IFCAP_WOL;
    ifp.if_capabilities.set(caps);
    let _ = re_wol(sc, false);

    // Take PHY out of power down mode.
    if sc.flags() & RL_FLAG_PHYWAKE_PM != 0 {
        sc.regs
            .csr_write_1(RL_PMCH, sc.regs.csr_read_1(RL_PMCH) | 0x80);
        if sc.hwrev == RL_HWREV_8401E {
            sc.regs.csr_write_1(0xD1, sc.regs.csr_read_1(0xD1) & !0x08);
        }
    }
    if sc.flags() & RL_FLAG_PHYWAKE != 0 {
        re_gmii_writereg(sc, 1, 0x1f, 0);
        re_gmii_writereg(sc, 1, 0x0e, 0);
    }

    // Do MII setup
    let mii = &sc.mii;
    mii.set_parent(ifp, sc);
    ifmedia_init(&mii.mii_media, IFM_IMASK, sc);
    mii_attach(
        dev,
        mii,
        0xffff_ffff_u32 as i32,
        MII_PHY_ANY,
        MII_OFFSET_ANY,
        MIIF_DOPAUSE,
    );
    if mii.has_phys() {
        ifmedia_set(&mii.mii_media, IFM_ETHER | IFM_AUTO);
    } else {
        printf(format_args!("{}: no PHY found!\n", Str(name)));
        ifmedia_add(&mii.mii_media, IFM_ETHER | IFM_NONE, 0, 0);
        ifmedia_set(&mii.mii_media, IFM_ETHER | IFM_NONE);
    }

    // Call MI attach routine.
    if_attach(ifp);
    ether_ifattach(ac);

    // NKSTAT > 0: re_kstat_attach(sc); kstat(4) is not configured.

    Ok(sc)
}

/// `n` maps of `bus_dmamap_create(sc->sc_dmat, size, nsegs, size, 0, bus_dma64, ..)`, each
/// slot taken once by the ring that owns it.
fn re_maps(
    name: &[u8],
    dmat: DmaRef,
    n: u32,
    size: u32,
    nsegs: u32,
    dma64: bool,
    what: &str,
) -> Result<MArray<Option<MbufMap>>, Errno> {
    let req = MapReq {
        size: size as usize,
        nsegments: nsegs as usize,
        maxsegsz: size as usize,
        boundary: 0,
        nowait: false,
        allocnow: false,
        dma64,
    };
    let Some(mut maps) = MArray::new(M_DEVBUF, M_WAITOK, n as usize, |_| None) else {
        return Err(Errno::ENOMEM);
    };
    for slot in maps.iter_mut() {
        match MbufMap::create(dmat, &req) {
            Ok(m) => *slot = Some(m),
            Err(e) => {
                printf(format_args!(
                    "{}: can't create DMA map for {what}\n",
                    Str(name)
                ));
                return Err(e);
            }
        }
    }
    Ok(maps)
}

/// Slot `i` of `maps`, taken once.
fn re_take_map(maps: &mut MArray<Option<MbufMap>>, i: usize) -> MbufMap {
    match maps[i].take() {
        Some(m) => m,
        None => kpanic(format_args!("re: map {i} missing")),
    }
}

/// One descriptor ring: `bus_dmamem_alloc(.., RL_RING_ALIGN, .., BUS_DMA_NOWAIT |
/// BUS_DMA_ZERO | bus_dma64)` mapped `BUS_DMA_COHERENT`, the error printed as the C's
/// first step prints it (`what`: `tx listseg`, `rx listnseg`).
fn re_ring(
    name: &[u8],
    dmat: DmaRef,
    size: usize,
    dma64: bool,
    what: &str,
) -> Result<DmaBuf, Errno> {
    DmaBuf::alloc(
        dmat.memory(),
        &DmaReq {
            size,
            align: RL_RING_ALIGN as usize,
            nowait: true,
            zero: true,
            coherent: true,
            dma64,
            ..DmaReq::default()
        },
    )
    .inspect_err(|e| {
        printf(format_args!(
            "{}: can't allocate {what}, error = {}\n",
            Str(name),
            *e as i32
        ));
    })
}

/// The DMA part of `re_attach`: the transmit ring and its buffer maps, the receive ring
/// (with the transmit pad after it) and its buffer maps. On a failure what was made is
/// dropped (the C's `fail_*` labels) and the error printed.
fn re_attach_dma(
    name: &[u8],
    dmat: DmaRef,
    chip: &RlChip,
    dma64: bool,
) -> Result<(RlTx, RlRx), Errno> {
    // Allocate DMA'able memory for the TX ring
    let txring = re_ring(
        name,
        dmat,
        rl_list_sz(chip.tx_desc_cnt),
        dma64,
        "tx listseg",
    )?;

    // Create DMA maps for TX buffers
    let n = chip.tx_desc_cnt;
    let mut txmaps = re_maps(
        name,
        dmat,
        n,
        RL_JUMBO_FRAMELEN,
        chip.tx_ndescs,
        dma64,
        "TX",
    )?;
    let Some(q) = MArray::new(M_DEVBUF, M_WAITOK, n as usize, |i| RlTxq {
        map: re_take_map(&mut txmaps, i),
        descidx: 0,
    }) else {
        return Err(Errno::ENOMEM);
    };

    // Allocate DMA'able memory for the RX ring
    let rxring = re_ring(
        name,
        dmat,
        rl_rx_dmamem_sz(chip.rx_desc_cnt),
        dma64,
        "rx listnseg",
    )?;

    // Create DMA maps for RX buffers
    let n = chip.rx_desc_cnt;
    let framelen = rl_framelen(chip.max_mtu);
    let mut rxmaps = re_maps(name, dmat, n, framelen, 1, dma64, "RX")?;
    let Some(maps) = MArray::new(M_DEVBUF, M_WAITOK, n as usize, |i| {
        re_take_map(&mut rxmaps, i)
    }) else {
        return Err(Errno::ENOMEM);
    };

    Ok((
        RlTx {
            ring: txring,
            q,
            prodidx: 0,
            considx: 0,
            #[cfg(test)]
            synced: core::cell::RefCell::new(std::vec::Vec::new()),
        },
        RlRx {
            ring: rxring,
            maps,
            prodidx: 0,
            considx: 0,
            rxr: IfRxring::default(),
            head: None,
        },
    ))
}

/// The core, built from the chip's values and the rings and leaked; the tick, the start
/// task and the reinit task fixed on it.
fn re_core_new(
    regs: RlRegs,
    chip: &RlChip,
    tx: RlTx,
    rx: RlRx,
    #[cfg(target_arch = "aarch64")] barrier: Option<IntrHandle>,
) -> &'static RlCore {
    let Some(acb) = MBox::new(M_DEVBUF, M_WAITOK, Arpcom::new()) else {
        kpanic(format_args!("re: malloc(M_WAITOK) failed"));
    };
    let ac: &'static Arpcom = MBox::leak(acb);

    let tx_list_pa = tx.ring.seg().addr;
    let rx_list_pa = rx.ring.seg().addr;
    let Some(core) = MBox::new(
        M_DEVBUF,
        M_WAITOK,
        RlCore {
            regs,
            ac,
            mii: MiiData::new(),
            hwrev: chip.hwrev,
            max_mtu: chip.max_mtu,
            cfg1: chip.cfg1,
            cfg2: chip.cfg2,
            cfg3: chip.cfg3,
            cfg5: chip.cfg5,
            rxlenmask: chip.rxlenmask,
            txstart: chip.txstart,
            tx_desc_cnt: chip.tx_desc_cnt,
            rx_desc_cnt: chip.rx_desc_cnt,
            tx_ndescs: chip.tx_ndescs,
            tx_time: 5, // 125us
            rx_time: 2, // 50us
            sim_time: chip.sim_time,
            bus_speed: chip.bus_speed,
            tx_list_pa,
            rx_list_pa,
            // RL_TXPADDADDR: the receive memory's address past its ring (RL_TXPADOFF).
            txpad_pa: rx_list_pa + rl_list_sz(chip.rx_desc_cnt) as u64,
            flags: AtomicU32::new(chip.flags),
            intrs: AtomicU32::new(0),
            tx_ack: AtomicU32::new(0),
            rx_ack: AtomicU32::new(0),
            // simulated interrupt moderation
            imtype: RL_IMTYPE_SIM,
            timerintr: AtomicBool::new(false),
            tx: Mutexed::new(IPL_NET, tx),
            rx: Mutexed::new(IPL_NET, rx),
            tick: Timeout::unset(),
            start: Task::unset(),
            reinit: Task::unset(),
            #[cfg(target_arch = "aarch64")]
            barrier,
            me: OnceStatic::new(),
        },
    ) else {
        kpanic(format_args!("re: malloc(M_WAITOK) failed"));
    };
    let sc: &'static RlCore = MBox::leak(core);
    let _ = sc.me.set(sc);

    re_config_imtype(sc, sc.imtype());

    let Some(arg) = MArc::new(M_DEVBUF, M_WAITOK, sc) else {
        kpanic(format_args!("re: malloc(M_WAITOK) failed"));
    };
    sc.tick
        .set_shared(re_tick, MArc::erase(arg), KCLOCK_NONE, 0);
    sc.start.set_ref(re_txstart, sc);
    sc.reinit.set_ref(re_reinit, sc);
    sc
}

/// `re_detach`.
pub fn re_detach(sc: &'static RlCore) {
    let ifp = sc.ifp();

    // NKSTAT > 0: re_kstat_detach(sc); kstat(4) is not configured.

    // Remove timeout handler
    let _ = sc.tick.del();

    // Detach PHY
    if sc.mii.has_phys() {
        mii_detach(&sc.mii, MII_PHY_ANY, MII_OFFSET_ANY);
    }

    // Delete media stuff
    ifmedia_delete_instance(&sc.mii.mii_media, IFM_INST_ANY);
    ether_ifdetach(ifp);
    if_detach(ifp);
}

/// `re_newbuf`: a cluster for the receive descriptor at the producer index. Under the
/// receive lock.
fn re_newbuf(sc: &RlCore, rx: &mut RlRx) -> Result<(), Errno> {
    let framelen = rl_framelen(sc.max_mtu);

    let Some(m) = m_clget_hdr(M_DONTWAIT, framelen) else {
        return Err(Errno::ENOBUFS);
    };

    // Initialize mbuf length fields and fixup alignment so that the frame payload is
    // longword aligned on strict alignment archs.
    m.m_len().set(framelen);
    m.m_pkthdr().len.set(framelen as i32);
    m.data_add(RE_ETHER_ALIGN as isize);

    let idx = rx.prodidx;
    let map = &mut rx.maps[idx as usize];
    if map.load(m, Dir::FromDevice, true).is_err() {
        // The cluster came back with the error and goes.
        return Err(Errno::ENOBUFS);
    }

    map.sync(DmaSync::PREREAD);
    let seg = map.segs()[0];

    rx.desc_sync(idx, DmaSync::POSTREAD | DmaSync::POSTWRITE);
    let d: RlDesc = rx.ring.read(idx as usize * DESC);
    let cmdstat = u32::from_le(d.rl_cmdstat);
    rx.desc_sync(idx, DmaSync::PREREAD);
    if cmdstat & RL_RDESC_STAT_OWN != 0 {
        printf(format_args!(
            "{}: tried to map busy RX descriptor\n",
            Str(&sc.name())
        ));
        // The map is unloaded before its cluster goes (provisional 1212).
        drop(rx.maps[idx as usize].unload());
        return Err(Errno::ENOBUFS);
    }

    let mut cmdstat = seg.len as u32;
    if idx == sc.rx_desc_cnt - 1 {
        cmdstat |= RL_RDESC_CMD_EOR;
    }
    let mut d = RlDesc {
        rl_cmdstat: cmdstat.to_le(),
        rl_vlanctl: 0,
        ..RlDesc::default()
    };
    re_set_bufaddr(&mut d, seg.addr);
    rx.ring.write(idx as usize * DESC, d);
    rx.desc_sync(idx, DmaSync::PREREAD | DmaSync::PREWRITE);
    cmdstat |= RL_RDESC_CMD_OWN;
    rx.ring.write::<u32>(idx as usize * DESC, cmdstat.to_le());
    rx.desc_sync(idx, DmaSync::PREREAD | DmaSync::PREWRITE);

    rx.prodidx = sc.rl_next_rx_desc(idx);

    Ok(())
}

/// `re_tx_list_init`: the transmit ring emptied, its indices reset. Under the transmit lock;
/// `re_stop` unloaded every slot.
fn re_tx_list_init(tx: &mut RlTx) {
    let len = tx.ring.len();
    tx.ring.zero(0, len);
    for q in tx.q.iter() {
        kassert!(!q.map.is_loaded());
    }

    tx.ring.sync(0, len, DmaSync::PREREAD | DmaSync::PREWRITE);
    tx.prodidx = 0;
    tx.considx = 0;
}

/// `re_rx_list_init`: the receive ring emptied and filled. Under the receive lock.
fn re_rx_list_init(sc: &RlCore, rx: &mut RlRx) {
    rx.ring.zero(0, rl_list_sz(sc.rx_desc_cnt));

    rx.prodidx = 0;
    rx.considx = 0;
    rx.head = None;

    if_rxr_init(&mut rx.rxr, 2, sc.rx_desc_cnt - 1);
    re_rx_list_fill(sc, rx);
}

/// `re_rx_list_fill`: the free slots the ring's accounting allows given clusters. Under the
/// receive lock.
fn re_rx_list_fill(sc: &RlCore, rx: &mut RlRx) {
    let mut slots = if_rxr_get(&mut rx.rxr, sc.rx_desc_cnt);
    while slots > 0 {
        if re_newbuf(sc, rx) == Err(Errno::ENOBUFS) {
            break;
        }
        slots -= 1;
    }
    if_rxr_put(&mut rx.rxr, slots);
}

/// The receive checksum flags the descriptor's status `rxstat` (already shifted on the
/// gigabit chips) and its VLAN word `rxvlan` give.
fn re_rx_csum(flags: u32, rxstat: u32, rxvlan: u32) -> u16 {
    let mut csum = 0;
    if flags & RL_FLAG_DESCV2 != 0 {
        // Check IP header checksum
        if rxvlan & RL_RDESC_IPV4 != 0 && rxstat & RL_RDESC_STAT_IPSUMBAD == 0 {
            csum |= M_IPV4_CSUM_IN_OK;
        }

        // Check TCP/UDP checksum
        if rxvlan & (RL_RDESC_IPV4 | RL_RDESC_IPV6) != 0
            && ((rxstat & RL_RDESC_STAT_TCP != 0 && rxstat & RL_RDESC_STAT_TCPSUMBAD == 0)
                || (rxstat & RL_RDESC_STAT_UDP != 0 && rxstat & RL_RDESC_STAT_UDPSUMBAD == 0))
        {
            csum |= M_TCP_CSUM_IN_OK | M_UDP_CSUM_IN_OK;
        }
    } else {
        // Check IP header checksum
        if rxstat & RL_RDESC_STAT_PROTOID != 0 && rxstat & RL_RDESC_STAT_IPSUMBAD == 0 {
            csum |= M_IPV4_CSUM_IN_OK;
        }

        // Check TCP/UDP checksum
        if (rl_tcppkt(rxstat) && rxstat & RL_RDESC_STAT_TCPSUMBAD == 0)
            || (rl_udppkt(rxstat) && rxstat & RL_RDESC_STAT_UDPSUMBAD == 0)
        {
            csum |= M_TCP_CSUM_IN_OK | M_UDP_CSUM_IN_OK;
        }
    }
    csum
}

/// `re_rxeof`'s loop, under the receive lock: the descriptors the chip gave back made frames
/// on `ml`, the consumer index advanced; whether any was taken.
fn re_rx_harvest(sc: &RlCore, rx: &mut RlRx, ml: &mut MbufList) -> bool {
    let ifp = sc.ifp();
    let framelen = rl_framelen(sc.max_mtu);
    let mut taken = false;

    let mut i = rx.considx;
    while if_rxr_inuse(&rx.rxr) > 0 {
        rx.desc_sync(i, DmaSync::POSTREAD | DmaSync::POSTWRITE);
        let cur_rx: RlDesc = rx.ring.read(i as usize * DESC);
        let mut rxstat = u32::from_le(cur_rx.rl_cmdstat);
        let rxvlan = u32::from_le(cur_rx.rl_vlanctl);
        rx.desc_sync(i, DmaSync::PREREAD);
        if rxstat & RL_RDESC_STAT_OWN != 0 {
            break;
        }
        let total_len = rxstat & sc.rxlenmask;
        if_rxr_put(&mut rx.rxr, 1);
        taken = true;

        // Invalidate the RX mbuf and unload its map
        let map = &mut rx.maps[i as usize];
        map.sync(DmaSync::POSTREAD);
        let Some(mut m) = map.unload() else {
            kpanic(format_args!("{}: no mbuf in rx slot {i}", Str(&sc.name())));
        };

        let next = sc.rl_next_rx_desc(i);
        i = next;

        if sc.flags() & RL_FLAG_JUMBOV2 != 0
            && rxstat & (RL_RDESC_STAT_SOF | RL_RDESC_STAT_EOF)
                != RL_RDESC_STAT_SOF | RL_RDESC_STAT_EOF
        {
            ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
            drop(m);
            continue;
        } else if rxstat & RL_RDESC_STAT_EOF == 0 {
            m.m_len().set(framelen);
            rx.head = Some(match rx.head.take() {
                None => RxChain {
                    chain: MChainBuilder::new(),
                    tail: m,
                },
                Some(mut c) => {
                    m_removehdr(&mut m);
                    c.chain.push(core::mem::replace(&mut c.tail, m));
                    c
                }
            });
            continue;
        }

        // NOTE: for the 8139C+, the frame length field is always 12 bits in size, but for
        // the gigE chips, it is 13 bits (since the max RX frame length is 16K).
        // Unfortunately, all 32 bits in the status word were already used, so to make room
        // for the extra length bit, Realtek took out the 'frame alignment error' bit and
        // shifted the other status bits over one slot. The OWN, EOR, FS and LS bits are still
        // in the same places. We have already extracted the frame length and checked the OWN
        // bit, so rather than using an alternate bit mapping, we shift the status bits one
        // space to the right so we can evaluate them using the 8169 status as though it was
        // in the same format as that of the 8139C+.
        if sc.hwrev != RL_HWREV_8139CPLUS {
            rxstat >>= 1;
        }

        // if total_len > 2^13-1, both _RXERRSUM and _GIANT will be set, but if CRC is clear,
        // it will still be a valid frame. The expression is the C's, kept (provisional
        // 1217); a length the buffers cannot hold is refused too (provisional 1216).
        let errsum = rxstat & RL_RDESC_STAT_RXERRSUM != 0;
        #[allow(
            clippy::nonminimal_bool,
            reason = "the C's expression, kept (bug 1217)"
        )]
        let bad = errsum
            && !(errsum
                && !(total_len > 8191 && rxstat & RL_RDESC_STAT_ERRS == RL_RDESC_STAT_GIANT));
        let impossible = total_len < ETHER_CRC_LEN as u32
            || (rx.head.is_none() && total_len - ETHER_CRC_LEN as u32 > m.m_len().get());
        if bad || impossible {
            ifp.if_ierrors().set(ifp.if_ierrors().get() + 1);
            // If this is part of a multi-fragment packet, discard all the pieces.
            rx.head = None;
            drop(m);
            continue;
        }

        let m = if let Some(mut c) = rx.head.take() {
            let mut len = total_len % framelen;
            if len == 0 {
                len = framelen;
            }
            // Special case: if there's 4 bytes or less in this buffer, the mbuf can be
            // discarded: the last 4 bytes is the CRC, which we don't care about anyway.
            if len <= ETHER_CRC_LEN as u32 {
                let t = c.tail.m_len().get();
                c.tail.m_len().set(t - (ETHER_CRC_LEN as u32 - len));
                drop(m);
                c.chain.push(c.tail);
            } else {
                m.m_len().set(len - ETHER_CRC_LEN as u32);
                m_removehdr(&mut m);
                c.chain.push(c.tail);
                c.chain.push(m);
            }
            let Some(head) = c.chain.into_head() else {
                continue;
            };
            head.m_pkthdr()
                .len
                .set((total_len - ETHER_CRC_LEN as u32) as i32);
            head
        } else {
            let len = total_len - ETHER_CRC_LEN as u32;
            m.m_pkthdr().len.set(len as i32);
            m.m_len().set(len);
            m
        };

        // Do RX checksumming
        let ph = m.m_pkthdr();
        ph.csum_flags
            .set(ph.csum_flags.get() | re_rx_csum(sc.flags(), rxstat, rxvlan));
        if NVLAN > 0 && rxvlan & RL_RDESC_VLANCTL_TAG != 0 {
            ph.ether_vtag
                .set(u16::from_be((rxvlan & RL_RDESC_VLANCTL_DATA) as u16));
            m.m_flags().set(m.flags() | M_VLANTAG);
        }

        ml_enqueue(ml, m);
    }

    rx.considx = i;
    taken
}

/// `re_rxeof`: RX handler for C+ and 8169. For the gigE chips, we support the reception of
/// jumbo frames that have been fragmented across multiple 2K mbuf cluster buffers. The
/// frames go to the stack outside the receive lock, the ring is filled again under it.
pub fn re_rxeof(sc: &RlCore) -> bool {
    let ifp = sc.ifp();
    let mut ml = MbufList::new();

    let rx = re_rx_harvest(sc, &mut sc.rx.lock(), &mut ml);

    let livelocked = ifiq_input(ifp.if_rcv(), &mut ml);

    let mut g = sc.rx.lock();
    if livelocked {
        if_rxr_livelocked(&mut g.rxr);
    }
    re_rx_list_fill(sc, &mut g);

    rx
}

/// What `re_txeof`'s harvest found: nothing, frames reclaimed up to the end, or a frame the
/// chip still owns (the C's `free` 0, 1 and 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxHarvest {
    /// Nothing to reclaim.
    None,
    /// Every frame posted was reclaimed.
    Done,
    /// The chip still owns a frame.
    Owned,
}

/// `re_txeof`'s loop, under the transmit lock.
fn re_tx_harvest(sc: &RlCore, tx: &mut RlTx) -> TxHarvest {
    let ifp = sc.ifp();
    let mut free = TxHarvest::None;

    let prod = tx.prodidx;
    let mut cons = tx.considx;

    while prod != cons {
        let idx = tx.q[cons as usize].descidx;
        tx.desc_sync(idx, DmaSync::POSTREAD);
        let txstat = u32::from_le(tx.ring.read::<u32>(idx as usize * DESC));
        tx.desc_sync(idx, DmaSync::PREREAD);
        if txstat & RL_TDESC_CMD_OWN != 0 {
            free = TxHarvest::Owned;
            break;
        }

        let map = &mut tx.q[cons as usize].map;
        map.sync(DmaSync::POSTWRITE);
        drop(map.unload());

        if txstat & (RL_TDESC_STAT_EXCESSCOL | RL_TDESC_STAT_COLCNT) != 0 {
            ifp.if_collisions().set(ifp.if_collisions().get() + 1);
        }
        if txstat & RL_TDESC_STAT_TXERRSUM != 0 {
            ifp.if_oerrors().set(ifp.if_oerrors().get() + 1);
        }

        cons = sc.rl_next_tx_desc(idx);
        free = TxHarvest::Done;
    }

    if free != TxHarvest::None {
        tx.considx = cons;
    }
    free
}

/// `re_txeof`: reclaims the transmitted frames; whether any harvest was made.
pub fn re_txeof(sc: &'static RlCore) -> bool {
    let ifp = sc.ifp();

    let free = re_tx_harvest(sc, &mut sc.tx.lock());
    if free == TxHarvest::None {
        return false;
    }

    // Some chips will ignore a second TX request issued while an existing transmission is in
    // progress. If the transmitter goes idle but there are still packets waiting to be sent,
    // we need to restart the channel here to flush them out. This only seems to be required
    // with the PCIe devices.
    let ifq = ifp.if_snd();
    if ifq_is_oactive(ifq) {
        ifq_restart(ifq);
    } else if free == TxHarvest::Owned {
        ifq_serialize(ifq, Pin::static_ref(&sc.start));
    } else {
        ifp.if_timer.set(0);
    }

    true
}

/// `re_tick`: the one-second timer: the PHY's tick and the link state.
fn re_tick(arg: &AnyArc) {
    let Some(&sc) = arg.downcast_ref::<&'static RlCore>() else {
        return;
    };

    let s = splraise(IPL_NET);

    let words = mii_tick(&sc.mii);

    if sc.flags() & RL_FLAG_LINK == 0 {
        re_miibus_statchg(sc, words);
    }

    drop(s);

    let _ = Pin::static_ref(&sc.tick).add_sec(1);
}

/// `re_intr`: the interrupt handler.
pub fn re_intr(sc: &'static RlCore) -> i32 {
    let ifp = sc.ifp();
    let mut claimed = 0;

    if ifp.if_flags.get() & IFF_RUNNING == 0 {
        return 0;
    }

    // Disable interrupts.
    sc.regs.csr_write_2(RL_IMR, 0);

    let mut rx = false;
    let mut tx = false;
    let status = sc.regs.csr_read_2(RL_ISR);
    // If the card has gone away the read returns 0xffff.
    if status == 0xffff {
        return 0;
    }
    if status != 0 {
        sc.regs.csr_write_2(RL_ISR, status);
    }

    if status & RL_ISR_TIMEOUT_EXPIRED != 0 {
        claimed = 1;
    }

    if status & RL_INTRS_CPLUS != 0 {
        if status & (sc.rx_ack.load(Ordering::Relaxed) | RL_ISR_RX_ERR | RL_ISR_FIFO_OFLOW) != 0 {
            rx |= re_rxeof(sc);
            claimed = 1;
        }

        if status & (sc.tx_ack.load(Ordering::Relaxed) | RL_ISR_TX_ERR) != 0 {
            tx |= re_txeof(sc);
            claimed = 1;
        }

        if status & RL_ISR_SYSTEM_ERR != 0 {
            // The C reinitialises here, whose re_stop waits for this handler and sleeps
            // (provisional 1214): the work goes to systq, which runs it with the kernel
            // lock as the C's handler took it.
            let _ = task_add(&SYSTQ, Pin::static_ref(&sc.reinit));
            claimed = 1;
        }
    }

    if sc.imtype() == RL_IMTYPE_SIM && re_sim_moderate(sc, tx || rx) {
        // Recollect, mainly to avoid the possible race introduced by changing interrupt
        // masks.
        re_rxeof(sc);
        re_txeof(sc);
    }

    sc.regs
        .csr_write_2(RL_IMR, sc.intrs.load(Ordering::Relaxed));

    claimed
}

/// `re_intr`'s simulated moderation (`rl_imtype` `RL_IMTYPE_SIM`), after the work of the
/// interrupt (`busy`: frames were received or reclaimed): the timer reloaded while there is
/// work, the plain transmit and receive interrupts again when the timer found none, the
/// timer armed again when work comes back. `true` when it fell back, for `re_intr`'s
/// recollection.
fn re_sim_moderate(sc: &RlCore, busy: bool) -> bool {
    if sc.timerintr.load(Ordering::Relaxed) {
        if busy {
            sc.regs.csr_write_4(RL_TIMERCNT, 1); // reload
            false
        } else {
            // Nothing needs to be processed, fallback to use TX/RX interrupts.
            re_setup_intr(sc, true, RL_IMTYPE_NONE);
            true
        }
    } else {
        if busy {
            // Assume that using simulated interrupt moderation (hardware timer based) could
            // reduce the interrupt rate.
            re_setup_intr(sc, true, RL_IMTYPE_SIM);
        }
        false
    }
}

/// The reinitialisation `re_intr` queues on a system error: `re_init` at `IPL_NET`, with
/// the kernel lock `systq` holds. An interface stopped since the interrupt stays stopped,
/// as if the C's reinitialisation had run before that stop.
fn re_reinit(target: &'static (dyn Any + Send + Sync)) {
    let Some(sc) = target.downcast_ref::<RlCore>() else {
        return;
    };
    let _s = splraise(IPL_NET);
    if sc.ifp().if_flags.get() & IFF_RUNNING != 0 {
        let _ = re_init(sc);
    }
}

/// `re_jumbo_cksum`: the checksums `re_encap` computes in software for a frame longer than
/// `RL_MTU` on a `RL_FLAG_JUMBOV2` chip: the C's `in_cksum` of the IP header and
/// `in_delayed_cksum` of the payload over a stack mbuf that starts past the Ethernet
/// header, here at their offsets in the chain.
fn re_jumbo_cksum(m: &mut Mbuf) {
    let eoff = ETHER_HDR_LEN;
    let mut iph = [0u8; IP_HDR_LEN];
    m_copydata(m, eoff as i32, &mut iph);
    let flags = m.m_pkthdr().csum_flags.get();

    if flags & M_IPV4_CSUM_OUT != 0 {
        // ip->ip_sum = in_cksum(&mh, sizeof(struct ip))
        let sum = in4_cksum(m, 0, eoff as i32, IP_HDR_LEN as i32);
        let _ = m_copyback(
            m,
            (eoff + IP_SUM_OFFSET) as i32,
            &sum.to_ne_bytes(),
            M_DONTWAIT,
        );
    }
    if flags & (M_TCP_CSUM_OUT | M_UDP_CSUM_OUT) != 0 {
        // in_delayed_cksum(&mh)
        let hl = usize::from(iph[0] & 0x0f) << 2;
        let p = i32::from(iph[9]);
        let off = eoff + hl;
        let mut csum = in4_cksum(m, 0, off as i32, m.m_pkthdr().len.get() - off as i32);
        if csum == 0 && p == IPPROTO_UDP {
            csum = 0xffff;
        }
        let field = match p {
            IPPROTO_TCP => TCPHDR_TH_SUM,
            IPPROTO_UDP => UDPHDR_UH_SUM,
            IPPROTO_ICMP => ICMP_CKSUM_OFFSET,
            _ => return,
        };
        let _ = m_copyback(m, (off + field) as i32, &csum.to_ne_bytes(), M_DONTWAIT);
    }
}

/// The checksum words of `re_encap`: the descriptors' `rl_vlanctl` bits (`RL_FLAG_DESCV2`)
/// or `rl_cmdstat` bits, for the offload `csum` asks.
fn re_tx_csum(flags: u32, csum: u16) -> (u32, u32) {
    let mut vlanctl = 0;
    let mut csum_flags = 0;
    if csum & (M_IPV4_CSUM_OUT | M_TCP_CSUM_OUT | M_UDP_CSUM_OUT) != 0 {
        if flags & RL_FLAG_DESCV2 != 0 {
            vlanctl |= RL_TDESC_CMD_IPCSUMV2;
            if csum & M_TCP_CSUM_OUT != 0 {
                vlanctl |= RL_TDESC_CMD_TCPCSUMV2;
            }
            if csum & M_UDP_CSUM_OUT != 0 {
                vlanctl |= RL_TDESC_CMD_UDPCSUMV2;
            }
        } else {
            csum_flags |= RL_TDESC_CMD_IPCSUM;
            if csum & M_TCP_CSUM_OUT != 0 {
                csum_flags |= RL_TDESC_CMD_TCPCSUM;
            }
            if csum & M_UDP_CSUM_OUT != 0 {
                csum_flags |= RL_TDESC_CMD_UDPCSUM;
            }
        }
    }
    (vlanctl, csum_flags)
}

/// `re_encap`: `m` mapped into descriptors from `idx`, the first handed to the chip last;
/// the descriptors used, or the frame back when it cannot be mapped (the caller frees it).
/// Under the transmit lock.
#[allow(
    clippy::result_large_err,
    reason = "the packet goes back to re_start, which frees it"
)]
fn re_encap(sc: &RlCore, tx: &mut RlTx, idx: u32, mut m: MbufBox) -> Result<u32, MbufBox> {
    let out = M_IPV4_CSUM_OUT | M_TCP_CSUM_OUT | M_UDP_CSUM_OUT;

    // Set up checksum offload. Note: checksum offload bits must appear in all descriptors
    // of a multi-descriptor transmit attempt. This is according to testing done with an
    // 8169 chip. This is a requirement.

    // Set RL_TDESC_CMD_IPCSUM if any checksum offloading is requested. Otherwise,
    // RL_TDESC_CMD_TCPCSUM/RL_TDESC_CMD_UDPCSUM does not take affect.

    let csum = &m.m_pkthdr().csum_flags;
    if sc.flags() & RL_FLAG_JUMBOV2 != 0
        && m.m_pkthdr().len.get() > RL_MTU as i32
        && csum.get() & out != 0
    {
        re_jumbo_cksum(&mut m);
        let csum = &m.m_pkthdr().csum_flags;
        csum.set(csum.get() & !out);
    }
    let csum = m.m_pkthdr().csum_flags.get();
    let pktlen = m.m_pkthdr().len.get() as u32;
    let (mut vlanctl, csum_flags) = re_tx_csum(sc.flags(), csum);

    // With some of the Realtek chips, using the checksum offload support in conjunction with
    // the autopadding feature results in the transmission of corrupt frames. For example, if
    // we need to send a really small IP fragment that's less than 60 bytes in size, and IP
    // header checksumming is enabled, the resulting ethernet frame that appears on the wire
    // will have garbled payload. To work around this, if TX IP checksum offload is enabled,
    // we always manually pad short frames out to the minimum ethernet frame size.
    let pad = sc.flags() & RL_FLAG_AUTOPAD == 0
        && pktlen < RL_IP4CSUMTX_PADLEN
        && csum & M_IPV4_CSUM_OUT != 0;

    // Set up hardware VLAN tagging. Note: vlan tag info must appear in all descriptors of a
    // multi-descriptor transmission attempt.
    if NVLAN > 0 && m.flags() & M_VLANTAG != 0 {
        vlanctl |= u32::from(m.m_pkthdr().ether_vtag.get().swap_bytes()) | RL_TDESC_VLANCTL_TAG;
    }

    let map = &mut tx.q[idx as usize].map;
    match map.load(m, Dir::ToDevice, true) {
        Ok(()) => {}
        Err((mut m, Errno::EFBIG)) => {
            if m_defrag(&mut m, M_DONTWAIT).is_err() {
                return Err(m);
            }
            map.load(m, Dir::ToDevice, true).map_err(|(m, _)| m)?;
        }
        Err((m, _)) => return Err(m),
    }

    map.sync(DmaSync::PREWRITE);

    let tx = &mut *tx;
    let nsegs = tx.q[idx as usize].map.segs().len() as u32;

    // Map the segment array into descriptors. Note that we set the start-of-frame and
    // end-of-frame markers for either TX or RX, but they really only have meaning in the TX
    // case. (In the RX case, it's the chip that tells us where packets begin and end.) We
    // also keep track of the end of the ring and set the end-of-ring bits as needed, and we
    // set the ownership bits in all except the very first descriptor. (The caller will set
    // this descriptor later when it start transmission or reception.)
    let last_desc = sc.tx_desc_cnt - 1;
    let mut curidx = idx;
    let mut lastidx = idx;
    let mut cmdstat = RL_TDESC_CMD_SOF;
    let mut first = 0;

    for s in 0..nsegs as usize {
        let seg = tx.q[idx as usize].map.segs()[s];
        tx.desc_sync(curidx, DmaSync::POSTWRITE);

        cmdstat |= csum_flags | seg.len as u32;
        if curidx == last_desc {
            cmdstat |= RL_TDESC_CMD_EOR;
        }
        // The frame's last descriptor ends it (the C ORs RL_TDESC_CMD_EOF in after).
        if !pad && s == nsegs as usize - 1 {
            cmdstat |= RL_TDESC_CMD_EOF;
        }
        if curidx == idx {
            first = cmdstat;
        }

        let mut d = RlDesc {
            rl_cmdstat: cmdstat.to_le(),
            rl_vlanctl: vlanctl.to_le(),
            ..RlDesc::default()
        };
        re_set_bufaddr(&mut d, seg.addr);
        tx.ring.write(curidx as usize * DESC, d);

        tx.desc_sync(curidx, DmaSync::PREWRITE);

        lastidx = curidx;
        cmdstat = RL_TDESC_CMD_OWN;
        curidx = sc.rl_next_tx_desc(curidx);
    }

    let mut used = nsegs;
    if pad {
        tx.desc_sync(curidx, DmaSync::POSTWRITE);

        let mut cmdstat =
            csum_flags | RL_TDESC_CMD_OWN | RL_TDESC_CMD_EOF | (RL_IP4CSUMTX_PADLEN + 1 - pktlen);

        if curidx == last_desc {
            cmdstat |= RL_TDESC_CMD_EOR;
        }

        let mut d = RlDesc {
            rl_cmdstat: cmdstat.to_le(),
            rl_vlanctl: vlanctl.to_le(),
            ..RlDesc::default()
        };
        re_set_bufaddr(&mut d, sc.txpad_pa);
        tx.ring.write(curidx as usize * DESC, d);

        tx.desc_sync(curidx, DmaSync::PREWRITE);

        lastidx = curidx;
        used += 1;
    }

    // Transfer ownership of packet to the chip: the first descriptor, synced (the C syncs
    // the one after the frame, provisional 1215).
    tx.desc_sync(idx, DmaSync::POSTWRITE);
    tx.ring
        .write::<u32>(idx as usize * DESC, (first | RL_TDESC_CMD_OWN).to_le());
    tx.desc_sync(idx, DmaSync::PREWRITE);

    // update info of TX queue and descriptors
    tx.q[idx as usize].descidx = lastidx;

    Ok(used)
}

/// `re_txstart`: `rl_start`'s function: kick the transmitter.
fn re_txstart(target: &'static (dyn Any + Send + Sync)) {
    let Some(sc) = target.downcast_ref::<RlCore>() else {
        return;
    };

    sc.regs.csr_write_1(sc.txstart, RL_TXSTART_START);
}

/// `re_start`: main transmit routine for C+ and gigE NICs.
pub fn re_start(sc: &'static RlCore, ifq: &'static Ifqueue) {
    let ifp = sc.ifp();
    let cnt = sc.tx_desc_cnt;

    if sc.flags() & RL_FLAG_LINK == 0 {
        let _ = ifq_purge(ifq);
        return;
    }

    let posted = {
        let mut g = sc.tx.lock();
        let tx = &mut *g;
        let mut post = false;

        let mut free = tx.considx;
        let mut idx = tx.prodidx;
        if free <= idx {
            free += cnt;
        }
        free -= idx;

        loop {
            if free < sc.tx_ndescs + 2 {
                ifq_set_oactive(ifq);
                break;
            }

            let Some(m) = ifq_dequeue(ifq) else {
                break;
            };

            let used = match re_encap(sc, tx, idx, m) {
                Ok(used) => used,
                Err(m) => {
                    drop(m);
                    continue;
                }
            };

            if let Some(m) = tx.q[idx as usize].map.lent()
                && ifp.if_bpf.is_set()
            {
                let _ = bpf_mtap_ether(&ifp.if_bpf, m, BPF_DIRECTION_OUT);
            }

            kassert!(used <= free);
            free -= used;

            idx += used;
            if idx >= cnt {
                idx -= cnt;
            }

            post = true;
        }

        if post {
            tx.prodidx = idx;
        }
        post
    };

    if !posted {
        return;
    }

    ifp.if_timer.set(5);
    ifq_serialize(ifq, Pin::static_ref(&sc.start));
}

/// `re_init`: (re)starts the controller.
pub fn re_init(sc: &'static RlCore) -> Result<(), Errno> {
    let ifp = sc.ifp();
    let regs = &sc.regs;

    let s = splraise(IPL_NET);

    // Cancel pending I/O and free all RX/TX buffers.
    re_stop(sc);

    // Put controller into known state.
    re_reset(regs, sc.flags(), &sc.name());

    // Enable C+ RX and TX mode, as well as VLAN stripping and RX checksum offload. We must
    // configure the C+ register before all others.
    let mut cfg = RL_CPLUSCMD_TXENB | RL_CPLUSCMD_PCI_MRW | RL_CPLUSCMD_RXCSUM_ENB;

    if ifp.if_capabilities.get() & IFCAP_VLAN_HWTAGGING != 0 {
        cfg |= RL_CPLUSCMD_VLANSTRIP;
    }

    if sc.flags() & RL_FLAG_MACSTAT != 0 {
        cfg |= RL_CPLUSCMD_MACSTAT_DIS;
    } else {
        cfg |= RL_CPLUSCMD_RXENB;
    }

    regs.csr_write_2(RL_CPLUS_CMD, cfg);

    // Init our MAC address. Even though the chipset documentation doesn't mention it, we
    // need to enter "Config register write enable" mode to modify the ID registers. The
    // address is read through an 8-byte zeroed copy (provisional 1211).
    let (lo, hi) = re_idr_words(sc.ac.ac_enaddr.get());
    regs.csr_write_1(RL_EECMD, RL_EEMODE_WRITECFG);
    regs.csr_write_4(RL_IDR4, hi);
    regs.csr_write_4(RL_IDR0, lo);
    // Default on PC Engines APU1 is to have all LEDs off unless there is network activity.
    // Override to provide a link status LED.
    if sc.hwrev == RL_HWREV_8168E
        && hw_vendor.read() == Some(&b"PC Engines"[..])
        && hw_prod.read() == Some(&b"APU"[..])
    {
        regs.csr_setbit_1(RL_CFG4, RL_CFG4_CUSTOM_LED);
        regs.csr_write_1(RL_LEDSEL, RL_LED_LINK | RL_LED_ACT << 4);
    }
    // Protect config register again
    regs.csr_write_1(RL_EECMD, RL_EEMODE_OFF);

    if sc.flags() & RL_FLAG_JUMBOV2 != 0 {
        re_set_jumbo(sc);
    }

    // For C+ mode, initialize the RX descriptors and mbufs.
    re_rx_list_init(sc, &mut sc.rx.lock());
    re_tx_list_init(&mut sc.tx.lock());

    // Load the addresses of the RX and TX lists into the chip.
    regs.csr_write_4(RL_RXLIST_ADDR_HI, rl_addr_hi(sc.rx_list_pa));
    regs.csr_write_4(RL_RXLIST_ADDR_LO, rl_addr_lo(sc.rx_list_pa));

    regs.csr_write_4(RL_TXLIST_ADDR_HI, rl_addr_hi(sc.tx_list_pa));
    regs.csr_write_4(RL_TXLIST_ADDR_LO, rl_addr_lo(sc.tx_list_pa));

    if sc.flags() & RL_FLAG_RXDV_GATED != 0 {
        regs.csr_write_4(RL_MISC, regs.csr_read_4(RL_MISC) & !0x0008_0000);
    }

    // Set the initial TX and RX configuration.
    regs.csr_write_4(RL_TXCFG, RL_TXCFG_CONFIG);

    regs.csr_write_1(RL_EARLY_TX_THRESH, 16);

    let mut rxcfg = RL_RXCFG_CONFIG;
    if sc.flags() & RL_FLAG_EARLYOFF != 0 {
        rxcfg |= RL_RXCFG_EARLYOFF;
    } else if sc.flags() & RL_FLAG_EARLYOFFV2 != 0 {
        rxcfg |= RL_RXCFG_EARLYOFFV2;
    }
    regs.csr_write_4(RL_RXCFG, rxcfg);

    // Enable transmit and receive.
    regs.csr_write_1(RL_COMMAND, RL_CMD_TX_ENB | RL_CMD_RX_ENB);

    // Program promiscuous mode and multicast filters.
    re_iff(sc);

    // Enable interrupts. The C acknowledges `rl_intrs` after re_setup_intr; here it is
    // acknowledged first (with the mask re_config_imtype gives), so the simulated moderation
    // timer re_setup_intr starts cannot expire into the acknowledgement (provisional 1213).
    re_config_imtype(sc, sc.imtype());
    regs.csr_write_2(RL_ISR, sc.intrs.load(Ordering::Relaxed));
    re_setup_intr(sc, true, sc.imtype());

    // Start RX/TX process.
    regs.csr_write_4(RL_MISSEDPKT, 0);

    // For 8169 gigE NICs, set the max allowed RX packet size so we can receive jumbo frames.
    if sc.hwrev != RL_HWREV_8139CPLUS {
        if sc.flags() & RL_FLAG_PCIE != 0 && sc.flags() & RL_FLAG_JUMBOV2 == 0 {
            regs.csr_write_2(RL_MAXRXPKTLEN, RE_RX_DESC_BUFLEN);
        } else {
            regs.csr_write_2(RL_MAXRXPKTLEN, 16383);
        }
    }

    regs.csr_write_1(sc.cfg1, regs.csr_read_1(sc.cfg1) | RL_CFG1_DRVLOAD);

    ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
    ifq_clr_oactive(ifp.if_snd());

    drop(s);

    sc.clr_flags(RL_FLAG_LINK);
    let _ = mii_mediachg(&sc.mii);

    let _ = Pin::static_ref(&sc.tick).add_sec(1);

    Ok(())
}

/// The words `re_init` writes to `RL_IDR0` and `RL_IDR4`: the address's bytes, low first,
/// with two zero bytes after it (the C's union reads two bytes past it; provisional 1211).
fn re_idr_words(enaddr: [u8; ETHER_ADDR_LEN]) -> (u32, u32) {
    let mut eaddr = [0u8; 8];
    eaddr[..ETHER_ADDR_LEN].copy_from_slice(&enaddr);
    (
        u32::from_le_bytes([eaddr[0], eaddr[1], eaddr[2], eaddr[3]]),
        u32::from_le_bytes([eaddr[4], eaddr[5], eaddr[6], eaddr[7]]),
    )
}

/// `re_ifmedia_upd`: set media options.
pub fn re_ifmedia_upd(sc: &'static RlCore) -> Result<(), Errno> {
    mii_mediachg(&sc.mii)
}

/// `re_ifmedia_sts`: report current media status.
pub fn re_ifmedia_sts(sc: &'static RlCore, ifmr: &mut Ifmediareq) {
    let words = mii_pollstat(&sc.mii);
    ifmr.ifm_active = words.mii_media_active;
    ifmr.ifm_status = words.mii_media_status;
}

/// `re_ioctl`, at `splnet`.
pub fn re_ioctl(
    sc: &'static RlCore,
    ifp: &'static Ifnet,
    command: u64,
    data: &mut [u8],
) -> Result<(), Errno> {
    let _s = splraise(IPL_NET);
    let mut error = Ok(());

    match command {
        SIOCSIFADDR => {
            ifp.if_flags.set(ifp.if_flags.get() | IFF_UP);
            if ifp.if_flags.get() & IFF_RUNNING == 0 {
                let _ = re_init(sc);
            }
        }
        SIOCSIFFLAGS => {
            if ifp.if_flags.get() & IFF_UP != 0 {
                if ifp.if_flags.get() & IFF_RUNNING != 0 {
                    error = Err(Errno::ENETRESET);
                } else {
                    let _ = re_init(sc);
                }
            } else if ifp.if_flags.get() & IFF_RUNNING != 0 {
                re_stop(sc);
            }
        }
        SIOCGIFMEDIA | SIOCSIFMEDIA => {
            error = ifmedia_ioctl(ifp, data, &sc.mii.mii_media, command);
        }
        SIOCGIFRXR => {
            let ifr = hal::mem::pod::at::<Ifreq>(data, 0).ok_or(Errno::EINVAL)?;
            // The ring's accounting, copied out of its lock before the copyout.
            let rxr = sc.rx.lock().rxr;
            error = if_rxr_ioctl(ifr.ifr_data() as usize, None, rl_framelen(sc.max_mtu), &rxr);
        }
        _ => {
            error = ether_ioctl(ifp, sc.ac, command, data);
        }
    }

    if error == Err(Errno::ENETRESET) {
        if ifp.if_flags.get() & IFF_RUNNING != 0 {
            re_iff(sc);
        }
        error = Ok(());
    }

    error
}

/// `re_watchdog`.
pub fn re_watchdog(sc: &'static RlCore) {
    let _s = splraise(IPL_NET);
    printf(format_args!("{}: watchdog timeout\n", Str(&sc.name())));

    let _ = re_init(sc);
}

/// `re_stop`: stop the adapter and free any mbufs allocated to the RX and TX lists.
pub fn re_stop(sc: &'static RlCore) {
    let ifp = sc.ifp();
    let regs = &sc.regs;

    ifp.if_timer.set(0);
    sc.clr_flags(RL_FLAG_LINK);
    sc.timerintr.store(false, Ordering::Relaxed);

    let _ = sc.tick.del();
    ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);

    // Disable accepting frames to put RX MAC into idle state. Otherwise it's possible to get
    // frames while stop command execution is in progress and controller can DMA the frame to
    // already freed RX buffer during that period.
    regs.csr_write_4(
        RL_RXCFG,
        regs.csr_read_4(RL_RXCFG)
            & !(RL_RXCFG_RX_ALLPHYS | RL_RXCFG_RX_BROAD | RL_RXCFG_RX_INDIV | RL_RXCFG_RX_MULTI),
    );

    if sc.flags() & RL_FLAG_WAIT_TXPOLL != 0 {
        let mut i = RL_TIMEOUT;
        while i > 0 {
            if regs.csr_read_1(sc.txstart) & RL_TXSTART_START == 0 {
                break;
            }
            delay(20);
            i -= 1;
        }
        if i == 0 {
            printf(format_args!(
                "{}: stopping TX poll timed out!\n",
                Str(&sc.name())
            ));
        }
        regs.csr_write_1(RL_COMMAND, 0x00);
    } else if sc.flags() & RL_FLAG_CMDSTOP != 0 {
        regs.csr_write_1(RL_COMMAND, RL_CMD_STOPREQ | RL_CMD_TX_ENB | RL_CMD_RX_ENB);
        if sc.flags() & RL_FLAG_CMDSTOP_WAIT_TXQ != 0 {
            let mut i = RL_TIMEOUT;
            while i > 0 {
                if regs.csr_read_4(RL_TXCFG) & RL_TXCFG_QUEUE_EMPTY != 0 {
                    break;
                }
                delay(100);
                i -= 1;
            }
            if i == 0 {
                printf(format_args!(
                    "{}: stopping TXQ timed out!\n",
                    Str(&sc.name())
                ));
            }
        }
    } else {
        regs.csr_write_1(RL_COMMAND, 0x00);
    }
    delay(1000);
    regs.csr_write_2(RL_IMR, 0x0000);
    regs.csr_write_2(RL_ISR, 0xFFFF);

    re_intr_barrier(sc);
    ifq_barrier(ifp.if_snd());

    ifq_clr_oactive(ifp.if_snd());
    mii_down(&sc.mii);

    re_free_rings(sc);
}

/// `re_stop`'s end: the jumbo chain freed, then every transmit and receive slot unloaded,
/// its mbuf freed with it.
fn re_free_rings(sc: &RlCore) {
    {
        let mut g = sc.rx.lock();
        g.head = None;
    }

    // Free the TX list buffers.
    {
        let mut g = sc.tx.lock();
        for q in g.q.iter_mut() {
            drop(q.map.unload());
        }
    }

    // Free the RX list buffers.
    let mut g = sc.rx.lock();
    for map in g.maps.iter_mut() {
        drop(map.unload());
    }
}

/// `intr_barrier(sc->sc_ih)`.
#[cfg(target_arch = "aarch64")]
fn re_intr_barrier(sc: &RlCore) {
    if let Some(ih) = sc.barrier {
        intr_barrier_wait(intr_barrier_target(ih));
    }
}

/// No interrupt is established before N10 off arm64: nothing to wait for.
#[cfg(not(target_arch = "aarch64"))]
fn re_intr_barrier(_sc: &RlCore) {}

/// `re_setup_hw_im`: hardware interrupt moderation.
pub fn re_setup_hw_im(sc: &RlCore) {
    kassert!(sc.flags() & RL_FLAG_HWIM != 0);

    // Interrupt moderation
    //
    // 0xABCD
    // A - unknown (maybe TX related)
    // B - TX timer (unit: 25us)
    // C - unknown (maybe RX related)
    // D - RX timer (unit: 25us)
    //
    //
    // re(4)'s interrupt moderation is actually controlled by two variables, like most other
    // NICs (bge, bnx etc.)
    // o  timer
    // o  number of packets [P]
    //
    // The logic relationship between these two variables is similar to other NICs too:
    // if (timer expire || packets > [P])
    //     Interrupt is delivered
    //
    // Currently we only know how to set 'timer', but not 'number of packets', which should
    // be ~30, as far as I tested (sink ~900Kpps, interrupt rate is 30KHz)
    sc.regs.csr_write_2(
        RL_IM,
        rl_im_rxtime(sc.rx_time) | rl_im_txtime(sc.tx_time) | RL_IM_MAGIC,
    );
}

/// `re_disable_hw_im`.
pub fn re_disable_hw_im(sc: &RlCore) {
    if sc.flags() & RL_FLAG_HWIM != 0 {
        sc.regs.csr_write_2(RL_IM, 0);
    }
}

/// `re_setup_sim_im`: simulated interrupt moderation with the chip's timer.
pub fn re_setup_sim_im(sc: &RlCore) {
    if sc.hwrev == RL_HWREV_8139CPLUS {
        sc.regs.csr_write_4(RL_TIMERINT, 0x400); // XXX
    } else {
        // Datasheet says tick decreases at bus speed, but it seems the clock runs a little
        // bit faster, so we do some compensation here.
        let nticks = (sc.sim_time * sc.bus_speed * 8) / 5;
        sc.regs.csr_write_4(RL_TIMERINT_8169, nticks);
    }
    sc.regs.csr_write_4(RL_TIMERCNT, 1); // reload
    sc.timerintr.store(true, Ordering::Relaxed);
}

/// `re_disable_sim_im`.
pub fn re_disable_sim_im(sc: &RlCore) {
    if sc.hwrev == RL_HWREV_8139CPLUS {
        sc.regs.csr_write_4(RL_TIMERINT, 0);
    } else {
        sc.regs.csr_write_4(RL_TIMERINT_8169, 0);
    }
    sc.timerintr.store(false, Ordering::Relaxed);
}

/// The interrupts to enable, and those that acknowledge receive and transmit work, for
/// moderation `imtype`; `None` for an unknown one.
fn re_imtype_masks(imtype: u32) -> Option<(u32, u32, u32)> {
    match imtype {
        RL_IMTYPE_HW | RL_IMTYPE_NONE => Some((
            RL_INTRS_CPLUS,
            RL_ISR_RX_OK | RL_ISR_FIFO_OFLOW | RL_ISR_RX_OVERRUN,
            RL_ISR_TX_OK,
        )),
        RL_IMTYPE_SIM => Some((
            RL_INTRS_TIMER,
            RL_ISR_TIMEOUT_EXPIRED,
            RL_ISR_TIMEOUT_EXPIRED,
        )),
        _ => None,
    }
}

/// `re_config_imtype`: the interrupts to enable and acknowledge for `imtype`.
pub fn re_config_imtype(sc: &RlCore, imtype: u32) {
    if imtype == RL_IMTYPE_HW {
        kassert!(sc.flags() & RL_FLAG_HWIM != 0);
    }
    let Some((intrs, rx_ack, tx_ack)) = re_imtype_masks(imtype) else {
        kpanic(format_args!(
            "{}: unknown imtype {}",
            Str(&sc.name()),
            imtype
        ));
    };
    sc.intrs.store(intrs, Ordering::Relaxed);
    sc.rx_ack.store(rx_ack, Ordering::Relaxed);
    sc.tx_ack.store(tx_ack, Ordering::Relaxed);
}

/// `re_set_jumbo`.
pub fn re_set_jumbo(sc: &RlCore) {
    let regs = &sc.regs;
    regs.csr_write_1(RL_EECMD, RL_EEMODE_WRITECFG);
    regs.csr_write_1(RL_CFG3, regs.csr_read_1(RL_CFG3) | RL_CFG3_JUMBO_EN0);

    match sc.hwrev {
        RL_HWREV_8168DP => {}
        RL_HWREV_8168E => {
            regs.csr_write_1(RL_CFG4, regs.csr_read_1(RL_CFG4) | RL_CFG4_8168E_JUMBO_EN1);
        }
        _ => {
            regs.csr_write_1(RL_CFG4, regs.csr_read_1(RL_CFG4) | RL_CFG4_JUMBO_EN1);
        }
    }

    regs.csr_write_1(RL_EECMD, RL_EEMODE_OFF);
}

/// `re_setup_intr`.
pub fn re_setup_intr(sc: &RlCore, enable_intrs: bool, imtype: u32) {
    re_config_imtype(sc, imtype);

    if enable_intrs {
        sc.regs
            .csr_write_2(RL_IMR, sc.intrs.load(Ordering::Relaxed));
    } else {
        sc.regs.csr_write_2(RL_IMR, 0);
    }

    match imtype {
        RL_IMTYPE_NONE => {
            re_disable_sim_im(sc);
            re_disable_hw_im(sc);
        }

        RL_IMTYPE_HW => {
            kassert!(sc.flags() & RL_FLAG_HWIM != 0);
            re_disable_sim_im(sc);
            re_setup_hw_im(sc);
        }

        RL_IMTYPE_SIM => {
            re_disable_hw_im(sc);
            re_setup_sim_im(sc);
        }

        _ => kpanic(format_args!(
            "{}: unknown imtype {}",
            Str(&sc.name()),
            imtype
        )),
    }
}

/// `re_wol`: wake on LAN (magic packet only).
pub fn re_wol(sc: &RlCore, enable: bool) -> Result<(), Errno> {
    let regs = &sc.regs;

    if enable {
        if regs.csr_read_1(sc.cfg1) & RL_CFG1_PME == 0 {
            printf(format_args!(
                "{}: power management is disabled, cannot do WOL\n",
                Str(&sc.name())
            ));
            return Err(Errno::ENOTSUP);
        }
        if regs.csr_read_1(sc.cfg2) & RL_CFG2_AUXPWR == 0 {
            printf(format_args!(
                "{}: no auxiliary power, cannot do WOL from D3 (power-off) state\n",
                Str(&sc.name())
            ));
        }
    }

    re_iff(sc);

    // Temporarily enable write to configuration registers.
    regs.csr_write_1(RL_EECMD, RL_EEMODE_WRITECFG);

    // Always disable all wake events except magic packet.
    let mut val = regs.csr_read_1(sc.cfg5);
    val &= !(RL_CFG5_WOL_UCAST | RL_CFG5_WOL_MCAST | RL_CFG5_WOL_BCAST);
    regs.csr_write_1(sc.cfg5, val);

    let mut val = regs.csr_read_1(sc.cfg3);
    if enable {
        val |= RL_CFG3_WOL_MAGIC;
        val &= !RL_CFG3_WOL_LINK;
    } else {
        val &= !(RL_CFG3_WOL_MAGIC | RL_CFG3_WOL_LINK);
    }
    regs.csr_write_1(sc.cfg3, val);

    regs.csr_write_1(RL_EECMD, RL_EEMODE_OFF);

    Ok(())
}

/// The core for ever, from a trait method's `&self` (set when the core is leaked, before
/// the interface or mii(4) can call it; docs/IDIOMS.md's `me` row).
fn re_static(sc: &RlCore) -> &'static RlCore {
    match sc.me.get() {
        Some(&sc) => sc,
        None => kpanic(format_args!("re: core used before it was leaked")),
    }
}

impl NetDriver for RlCore {
    /// `re_start(ifq)`.
    fn qstart(&self, ifq: &'static Ifqueue) {
        re_start(re_static(self), ifq);
    }

    fn ioctl(&self, ifp: &'static Ifnet, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
        re_ioctl(re_static(self), ifp, cmd, data)
    }

    fn has_watchdog(&self) -> bool {
        true
    }

    /// `re_watchdog`.
    fn watchdog(&self, _ifp: &'static Ifnet) {
        re_watchdog(re_static(self));
    }

    /// `re_wol`.
    fn wol(&self, _ifp: &'static Ifnet, on: bool) -> Option<Result<(), Errno>> {
        Some(re_wol(self, on))
    }
}

impl MediaCallbacks for RlCore {
    /// `re_ifmedia_upd`.
    fn change(&self, _ifp: &'static Ifnet) -> Result<(), Errno> {
        re_ifmedia_upd(re_static(self))
    }

    /// `re_ifmedia_sts`.
    fn status(&self, _ifp: &'static Ifnet, ifmr: &mut Ifmediareq) {
        re_ifmedia_sts(re_static(self), ifmr);
    }
}

impl MiiBus for RlCore {
    /// `re_miibus_readreg`.
    fn readreg(&self, phy: i32, reg: i32) -> i32 {
        re_miibus_readreg(self, phy, reg)
    }

    /// `re_miibus_writereg`.
    fn writereg(&self, phy: i32, reg: i32, val: i32) {
        re_miibus_writereg(self, phy, reg, val);
    }

    /// `re_miibus_statchg`.
    fn statchg(&self, words: MiiWords) {
        re_miibus_statchg(self, words);
    }
}

// NKSTAT > 0: RE_DTCCR_CMD, RE_DTCCR_LO, RE_DTCCR_HI, struct re_kstats, re_kstats_tpl,
// struct re_kstat_softc, re_kstat_read, re_kstat_copy, re_kstat_attach and
// re_kstat_detach; kstat(4) is not configured.
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The fixtures build a core over host memory (the registers a page that reads what was
    // last written, the rings the fake DMA tag's) without attaching its interface, so the
    // paths that reach the interface's queues (re_start, re_rxeof's ifiq_input, re_init and
    // re_stop) are tested through their ring halves: re_encap, re_tx_harvest,
    // re_rx_harvest and the fills. Every test that loads a ring gives its buffers back
    // (GiveBack), the mbuf pools being counted for the whole process.

    use std::boxed::Box;

    use hal::dev::mmio::{DevCache, Untyped};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::net::mbuf::{ml_dequeue, ml_len};
    use crate::testutil;
    use crate::vm::km::map_device;

    #[test]
    fn the_8139cplus_flags() {
        let (f, mtu) = re_hwrev_flags(RL_HWREV_8139CPLUS, 0x8139);
        assert_eq!(f, RL_FLAG_FASTETHER | RL_FLAG_AUTOPAD);
        assert_eq!(mtu, Some(RL_MTU));
        let (f, mtu) = re_hwrev_flags(RL_HWREV_8168B_SPIN1, 0);
        assert_eq!(f, RL_FLAG_WOLRXENB | RL_FLAG_PHYWAKE | RL_FLAG_MACSTAT);
        assert_eq!(mtu, Some(RL_MTU));
        assert_eq!(re_hwrev_flags(0x1234_0000, 0), (0, None));
        // RL_HWREV_8169 is 0.
        assert_eq!(
            re_hwrev_flags(RL_HWREV_8169, 0),
            (RL_FLAG_MACRESET, Some(RL_JUMBO_MTU_7K))
        );
        // The RTL8106EUS is the 8168's revision with the 8101E's product id.
        let (f, mtu) = re_hwrev_flags(RL_HWREV_8168G, PCI_PRODUCT_REALTEK_RT8101E as u16);
        assert_ne!(f & RL_FLAG_FASTETHER, 0);
        assert_eq!(f & RL_FLAG_JUMBOV2, 0);
        assert_eq!(mtu, Some(RL_MTU));
        assert_eq!(rl_framelen(1500), 1500 + 14 + 4 + 4);
    }

    #[test]
    fn bufaddr_splits_little_endian() {
        let mut d = RlDesc::default();
        re_set_bufaddr(&mut d, 0x1_2345_6780);
        assert_eq!(u32::from_le(d.rl_bufaddr_lo), 0x2345_6780);
        assert_eq!(u32::from_le(d.rl_bufaddr_hi), 1);
    }

    #[test]
    fn revision_names() {
        assert_eq!(re_revision_name(RL_HWREV_8139CPLUS), Some("RTL8139C+"));
        assert_eq!(
            re_revision_name(RL_HWREV_8168C_SPIN2),
            Some("RTL8168C/8111C")
        );
        assert_eq!(re_revision_name(0x1234), None);
    }

    #[test]
    fn the_eeprom_words_give_the_address_low_byte_first() {
        assert_eq!(
            re_eeprom_enaddr([0x3412, 0x7856, 0xbc9a]),
            [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]
        );
    }

    #[test]
    fn the_id_registers_get_the_address_and_two_zero_bytes() {
        // Provisional 1211: the C's union reads the two bytes past the address.
        assert_eq!(re_idr_words([1, 2, 3, 4, 5, 6]), (0x0403_0201, 0x0000_0605));
    }

    #[test]
    fn every_register_is_aligned_for_the_width_it_is_used_at() {
        // U295: the registers are one untyped window, whose accessors refuse a misaligned
        // offset at run time; each register is checked here at the width re uses it.
        let w4 = [
            RL_TXCFG,
            RL_RXCFG,
            RL_PHYAR,
            RL_MAR0,
            RL_MAR4,
            RL_IDR0,
            RL_IDR4,
            RL_TIMERCNT,
            RL_TIMERINT,
            RL_TIMERINT_8169,
            RL_MISSEDPKT,
            RL_RXLIST_ADDR_HI,
            RL_RXLIST_ADDR_LO,
            RL_TXLIST_ADDR_HI,
            RL_TXLIST_ADDR_LO,
            RL_MISC,
        ];
        let w2 = [
            RL_IMR,
            RL_ISR,
            RL_CPLUS_CMD,
            RL_MAXRXPKTLEN,
            RL_IM,
            RL_BMCR,
            RL_BMSR,
            RL_ANAR,
            RL_ANER,
            RL_LPAR,
        ];
        for r in w4 {
            assert_eq!(r % 4, 0, "register {r:#x}");
        }
        for r in w2 {
            assert_eq!(r % 2, 0, "register {r:#x}");
        }
        // The window the driver maps holds every register it names.
        assert!(w4.iter().chain(w2.iter()).all(|&r| r < 0x100));
    }

    #[test]
    fn the_interrupt_masks_follow_the_moderation_type() {
        assert_eq!(
            re_imtype_masks(RL_IMTYPE_SIM),
            Some((
                RL_INTRS_TIMER,
                RL_ISR_TIMEOUT_EXPIRED,
                RL_ISR_TIMEOUT_EXPIRED
            ))
        );
        let tx_rx = Some((
            RL_INTRS_CPLUS,
            RL_ISR_RX_OK | RL_ISR_FIFO_OFLOW | RL_ISR_RX_OVERRUN,
            RL_ISR_TX_OK,
        ));
        assert_eq!(re_imtype_masks(RL_IMTYPE_NONE), tx_rx);
        assert_eq!(re_imtype_masks(RL_IMTYPE_HW), tx_rx);
        assert_eq!(re_imtype_masks(7), None);
    }

    #[test]
    fn the_multicast_hash_sets_one_bit_per_address_in_its_word() {
        let lo = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        let hi = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];
        let hashes = re_mchash([&lo, &hi].into_iter());
        let mut want = [0u32; 2];
        for a in [&lo, &hi] {
            let h = ether_crc32_be(a) >> 26;
            want[(h / 32) as usize] |= 1 << (h % 32);
        }
        assert_eq!(hashes, want);
        assert_eq!(hashes[0].count_ones() + hashes[1].count_ones(), 2);
        assert_eq!(re_mchash(core::iter::empty()), [0, 0]);
    }

    #[test]
    fn the_transmit_checksum_bits_go_where_the_descriptor_format_wants_them() {
        let all = M_IPV4_CSUM_OUT | M_TCP_CSUM_OUT | M_UDP_CSUM_OUT;
        assert_eq!(re_tx_csum(0, 0), (0, 0));
        assert_eq!(re_tx_csum(RL_FLAG_DESCV2, 0), (0, 0));
        assert_eq!(
            re_tx_csum(0, all),
            (
                0,
                RL_TDESC_CMD_IPCSUM | RL_TDESC_CMD_TCPCSUM | RL_TDESC_CMD_UDPCSUM
            )
        );
        assert_eq!(
            re_tx_csum(RL_FLAG_DESCV2, M_TCP_CSUM_OUT),
            (RL_TDESC_CMD_IPCSUMV2 | RL_TDESC_CMD_TCPCSUMV2, 0)
        );
        // Any of them asks for the IP checksum bit, without which the others do nothing.
        assert_eq!(
            re_tx_csum(0, M_UDP_CSUM_OUT).1 & RL_TDESC_CMD_IPCSUM,
            RL_TDESC_CMD_IPCSUM
        );
    }

    #[test]
    fn the_receive_checksum_flags_follow_the_descriptor_format() {
        let ok = M_TCP_CSUM_IN_OK | M_UDP_CSUM_IN_OK;
        // The 8139C+'s format: the protocol id in the status word.
        assert_eq!(re_rx_csum(0, RL_PROTOID_TCPIP, 0), M_IPV4_CSUM_IN_OK | ok);
        assert_eq!(
            re_rx_csum(0, RL_PROTOID_TCPIP | RL_RDESC_STAT_TCPSUMBAD, 0),
            M_IPV4_CSUM_IN_OK
        );
        assert_eq!(re_rx_csum(0, RL_RDESC_STAT_IPSUMBAD, 0), 0);
        // The second format: the IP version in the VLAN word.
        assert_eq!(re_rx_csum(RL_FLAG_DESCV2, RL_RDESC_STAT_UDP, 0), 0);
        assert_eq!(
            re_rx_csum(RL_FLAG_DESCV2, RL_RDESC_STAT_UDP, RL_RDESC_IPV4),
            M_IPV4_CSUM_IN_OK | ok
        );
        assert_eq!(
            re_rx_csum(RL_FLAG_DESCV2, RL_RDESC_STAT_TCP, RL_RDESC_IPV6),
            ok
        );
    }

    /// A leaked fake DMA tag.
    fn dmat() -> DmaRef {
        let tag = FakeDmaTag::make();
        let r: &'static &'static FakeDmaTag = Box::leak(Box::new(tag));
        r
    }

    /// A page of host memory standing for the registers: a register reads what was last
    /// written to it.
    fn regs() -> RlRegs {
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let p = Box::into_raw(Box::new(Page([0; 4096])));
        RlRegs::new(
            map_device::<Untyped>(Paddr::new(p.expose_provenance()), 4096, DevCache::Device)
                .expect("mapped"),
        )
    }

    /// What `re_chip` reads of an 8139C+ (QEMU's `rtl8139`), or, with `gige`, of a
    /// gigabit chip of revision 0 with the flags `flags` and short rings.
    fn chip(gige: bool, flags: u32) -> RlChip {
        if !gige {
            return RlChip {
                hwrev: RL_HWREV_8139CPLUS,
                flags: RL_FLAG_FASTETHER | RL_FLAG_AUTOPAD,
                max_mtu: RL_MTU,
                cfg1: RL_8139_CFG1,
                cfg2: 0,
                cfg3: RL_8139_CFG3,
                cfg5: RL_8139_CFG5,
                sim_time: 125,
                bus_speed: 33,
                rxlenmask: RL_RDESC_STAT_FRAGLEN,
                txstart: RL_TXSTART,
                tx_desc_cnt: RL_8139_TX_DESC_CNT,
                rx_desc_cnt: RL_8139_RX_DESC_CNT,
                tx_ndescs: RL_8139_NTXSEGS,
            };
        }
        RlChip {
            hwrev: RL_HWREV_8169,
            flags,
            max_mtu: RL_MTU,
            cfg1: RL_CFG1,
            cfg2: RL_CFG2,
            cfg3: RL_CFG3,
            cfg5: RL_CFG5,
            sim_time: 125,
            bus_speed: 33,
            rxlenmask: RL_RDESC_STAT_GFRAGLEN,
            txstart: RL_GTXSTART,
            tx_desc_cnt: 64,
            rx_desc_cnt: 64,
            tx_ndescs: RL_8169_NTXSEGS,
        }
    }

    /// Gives every mbuf and cluster a test core's rings hold back to the pools when dropped
    /// (also when the test fails): the core is leaked, its buffers counted in the mbuf
    /// pools for the whole process, which net::mbuf's tests check.
    struct GiveBack(&'static RlCore);

    impl Drop for GiveBack {
        fn drop(&mut self) {
            re_free_rings(self.0);
        }
    }

    /// A core over the fake tag, its interface named `re0`, with the guard that gives its
    /// buffers back. The fake tag loads a buffer page by page, so the receive maps are made
    /// with room for two pages (the descriptor takes the first segment, as the C's one).
    fn core(c: RlChip) -> (&'static RlCore, GiveBack) {
        let dmat = dmat();
        let (tx, mut rx) = re_attach_dma(b"re0", dmat, &c, false).expect("dma");
        let n = c.rx_desc_cnt;
        let mut maps =
            re_maps(b"re0", dmat, n, rl_framelen(c.max_mtu), 2, false, "RX").expect("maps");
        rx.maps = MArray::new(M_DEVBUF, M_WAITOK, n as usize, |i| {
            re_take_map(&mut maps, i)
        })
        .expect("maps");
        let sc = re_core_new(
            regs(),
            &c,
            tx,
            rx,
            #[cfg(target_arch = "aarch64")]
            None,
        );
        let mut name = [0u8; 16];
        name[..3].copy_from_slice(b"re0");
        sc.ifp().if_xname.set(name);
        (sc, GiveBack(sc))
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
    fn the_8139cplus_registers_stand_for_the_phy_at_address_0() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let r = &sc.regs;
        r.csr_write_2(RL_BMCR, 0xffff);
        r.csr_write_2(RL_ANAR, 0x01e1);
        r.csr_write_1(RL_MEDIASTAT, 0x04);
        // Its BMCR has no loopback or isolate bits.
        assert_eq!(re_miibus_readreg(sc, 0, MII_BMCR), 0xffff & !0x4400);
        assert_eq!(re_miibus_readreg(sc, 0, MII_ANAR), 0x01e1);
        assert_eq!(re_miibus_readreg(sc, 0, RL_MEDIASTAT as i32), 0x04);
        // No other PHY, and no identifier.
        assert_eq!(re_miibus_readreg(sc, 1, MII_BMCR), 0);
        assert_eq!(re_miibus_readreg(sc, 0, MII_PHYIDR1), 0);
        assert_eq!(re_miibus_readreg(sc, 0, MII_PHYIDR2), 0);
        re_miibus_writereg(sc, 0, MII_BMCR, 0x7100);
        assert_eq!(r.csr_read_2(RL_BMCR), 0x3100);
        re_miibus_writereg(sc, 1, MII_ANAR, 0);
        assert_eq!(r.csr_read_2(RL_ANAR), 0x01e1);
        // An unknown register is reported and read as 0.
        let bad = "re0: bad phy register 1f";
        let n = testutil::printf_count(bad);
        assert_eq!(re_miibus_readreg(sc, 0, 0x1f), 0);
        assert_eq!(testutil::printf_count(bad), n + 1);
    }

    #[test]
    fn the_link_is_up_at_a_speed_the_mac_does() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let ifp = sc.ifp();
        let up = |active| MiiWords {
            mii_media_status: IFM_ACTIVE | IFM_AVALID,
            mii_media_active: IFM_ETHER | active,
        };
        // Not running: nothing changes.
        re_miibus_statchg(sc, up(IFM_100_TX));
        assert_eq!(sc.flags() & RL_FLAG_LINK, 0);
        ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
        re_miibus_statchg(sc, up(IFM_100_TX));
        assert_ne!(sc.flags() & RL_FLAG_LINK, 0);
        // The 8139C+ is a fast Ethernet chip: gigabit is not a link it can use.
        re_miibus_statchg(sc, up(IFM_1000_T));
        assert_eq!(sc.flags() & RL_FLAG_LINK, 0);
        re_miibus_statchg(sc, up(IFM_10_T));
        assert_ne!(sc.flags() & RL_FLAG_LINK, 0);
        re_miibus_statchg(
            sc,
            MiiWords {
                mii_media_status: IFM_AVALID,
                mii_media_active: IFM_ETHER | IFM_10_T,
            },
        );
        assert_eq!(sc.flags() & RL_FLAG_LINK, 0);
        ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);
    }

    /// The chip's side of a receive: the status words `stats` written in the next slots
    /// (each with the slot's ownership given back), then `re_rxeof`'s harvest and refill;
    /// the frames made.
    fn deliver(sc: &RlCore, stats: &[u32]) -> MbufList {
        let mut g = sc.rx.lock();
        let mut i = g.considx;
        for &st in stats {
            assert!(g.maps[i as usize].is_loaded(), "slot {i} filled");
            g.ring.write::<u32>(i as usize * DESC, st.to_le());
            i = sc.rl_next_rx_desc(i);
        }
        let mut ml = MbufList::new();
        re_rx_harvest(sc, &mut g, &mut ml);
        re_rx_list_fill(sc, &mut g);
        ml
    }

    const WHOLE: u32 = RL_RDESC_STAT_SOF | RL_RDESC_STAT_EOF;

    #[test]
    fn the_receive_ring_is_filled_harvested_and_filled_again() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let framelen = rl_framelen(RL_MTU);
        {
            let mut g = sc.rx.lock();
            re_rx_list_init(sc, &mut g);
            let n = if_rxr_inuse(&g.rxr);
            assert!(n >= 2);
            assert_eq!(g.prodidx, n);
            let d: RlDesc = g.ring.read(0);
            let seg = g.maps[0].segs()[0];
            assert_eq!(
                u32::from_le(d.rl_cmdstat),
                RL_RDESC_CMD_OWN | seg.len as u32
            );
            assert_eq!(u32::from_le(d.rl_bufaddr_lo), seg.addr as u32);
            // The cluster is the frame's length, shifted for the payload's alignment.
            assert_eq!(g.maps[0].mapsize(), framelen as usize);
            assert_eq!(seg.len, framelen as usize);
            assert!(!g.maps[n as usize].is_loaded());
        }

        // A 64-byte frame and its CRC.
        let ierrors = sc.ifp().if_ierrors().get();
        let mut ml = deliver(sc, &[WHOLE | 68]);
        assert_eq!(ml_len(&ml), 1);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.m_len().get(), 64);
        assert_eq!(m.m_pkthdr().len.get(), 64);
        assert!(m.m_next.get().is_none());
        drop(m);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors);
        assert_eq!(sc.rx.lock().considx, 1);

        // Provisional 1216: a frame shorter than its CRC, and one longer than its buffer,
        // are input errors, never a negative or overlong mbuf.
        let ml = deliver(sc, &[WHOLE | 2]);
        assert_eq!(ml_len(&ml), 0);
        let ml = deliver(sc, &[WHOLE | (framelen + 100)]);
        assert_eq!(ml_len(&ml), 0);
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors + 2);
        assert_eq!(sc.rx.lock().considx, 3);
    }

    #[test]
    fn a_busy_descriptor_leaves_its_slot_unloaded() {
        // Provisional 1212: the C frees the new cluster while the slot's map stays loaded
        // with it; here the map is unloaded and the cluster goes with it.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let mut g = sc.rx.lock();
        re_rx_list_init(sc, &mut g);
        let idx = g.prodidx;
        assert!(!g.maps[idx as usize].is_loaded());
        // The chip still owns the slot's descriptor.
        g.ring
            .write::<u32>(idx as usize * DESC, RL_RDESC_STAT_OWN.to_le());
        assert_eq!(re_newbuf(sc, &mut g), Err(Errno::ENOBUFS));
        assert!(!g.maps[idx as usize].is_loaded());
        assert_eq!(g.prodidx, idx);
        // The descriptor is left as the chip has it.
        let d: RlDesc = g.ring.read(idx as usize * DESC);
        assert_eq!(u32::from_le(d.rl_cmdstat), RL_RDESC_STAT_OWN);
        // Given back by the chip, the slot takes a cluster.
        g.ring.write::<u32>(idx as usize * DESC, 0);
        assert_eq!(re_newbuf(sc, &mut g), Ok(()));
        assert!(g.maps[idx as usize].is_loaded());
    }

    #[test]
    fn a_frame_over_two_buffers_is_one_chain_without_its_crc() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let framelen = rl_framelen(RL_MTU);
        re_rx_list_init(sc, &mut sc.rx.lock());

        // The second buffer holds 10 bytes, 4 of them the CRC.
        let mut ml = deliver(
            sc,
            &[
                RL_RDESC_STAT_SOF | framelen,
                RL_RDESC_STAT_EOF | (framelen + 10),
            ],
        );
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.m_pkthdr().len.get(), (framelen + 6) as i32);
        assert_eq!(m.m_len().get(), framelen);
        let second = m.m_next.get().expect("a second buffer");
        assert!(second.pkthdr().is_none());
        assert_eq!(second.m_len().get(), 6);
        assert!(second.m_next.get().is_none());
        drop(m);

        // The second buffer holds 3 bytes of the CRC: it goes, and the first loses one.
        let mut ml = deliver(
            sc,
            &[
                RL_RDESC_STAT_SOF | framelen,
                RL_RDESC_STAT_EOF | (framelen + 3),
            ],
        );
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.m_pkthdr().len.get(), (framelen - 1) as i32);
        assert_eq!(m.m_len().get(), framelen - 1);
        assert!(m.m_next.get().is_none());
        drop(m);
        assert!(sc.rx.lock().head.is_none());
    }

    #[test]
    fn the_error_summary_test_is_the_cs_and_passes_an_errored_frame() {
        // Provisional 1217, kept: the C's expression drops only a frame over 8191 bytes
        // flagged GIANT alone, which the 8139C+'s 12-bit length cannot report, so a frame
        // with a CRC error is passed up and no input error counted.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        re_rx_list_init(sc, &mut sc.rx.lock());
        let ierrors = sc.ifp().if_ierrors().get();
        let mut ml = deliver(
            sc,
            &[WHOLE | RL_RDESC_STAT_RXERRSUM | RL_RDESC_STAT_CRCERR | 68],
        );
        assert_eq!(ml_len(&ml), 1);
        drop(ml_dequeue(&mut ml));
        assert_eq!(sc.ifp().if_ierrors().get(), ierrors);
    }

    #[test]
    fn a_short_frame_is_one_descriptor_and_the_chip_gets_it_last() {
        // Provisional 1215: the ownership flip is on the frame's first descriptor.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let mut g = sc.tx.lock();
        re_tx_list_init(&mut g);
        let m = frame(60, |i| i as u8);
        m.m_pkthdr().csum_flags.set(M_IPV4_CSUM_OUT);
        g.synced.borrow_mut().clear();
        let used = re_encap(sc, &mut g, 0, m).map_err(drop).expect("mapped");
        assert_eq!(used, 1);
        assert_eq!(g.q[0].descidx, 0);
        // The ownership flip syncs the frame's first descriptor, 0, around its write (the
        // C syncs 1, the descriptor after the frame).
        let synced = g.synced.borrow().clone();
        assert_eq!(
            synced[synced.len() - 2..],
            [(0, DmaSync::POSTWRITE), (0, DmaSync::PREWRITE)]
        );
        assert!(synced.iter().all(|&(i, _)| i == 0));
        let seg = g.q[0].map.segs()[0];
        let d: RlDesc = g.ring.read(0);
        // The 8139C+ pads by itself: no pad descriptor.
        assert_eq!(
            u32::from_le(d.rl_cmdstat),
            RL_TDESC_CMD_OWN | RL_TDESC_CMD_SOF | RL_TDESC_CMD_EOF | RL_TDESC_CMD_IPCSUM | 60
        );
        assert_eq!(d.rl_vlanctl, 0);
        assert_eq!(u32::from_le(d.rl_bufaddr_lo), seg.addr as u32);
        let next: RlDesc = g.ring.read(DESC);
        assert_eq!(next.rl_cmdstat, 0);

        // Not sent yet: the harvest stops at it. Sent: it is reclaimed.
        g.prodidx = 1;
        assert_eq!(re_tx_harvest(sc, &mut g), TxHarvest::Owned);
        assert!(g.q[0].map.is_loaded());
        assert_eq!(g.considx, 0);
        g.ring.write::<u32>(0, 0);
        assert_eq!(re_tx_harvest(sc, &mut g), TxHarvest::Done);
        assert!(!g.q[0].map.is_loaded());
        assert_eq!(g.considx, 1);
        assert_eq!(re_tx_harvest(sc, &mut g), TxHarvest::None);
    }

    #[test]
    fn simulated_moderation_is_armed_again_after_a_quiet_timer() {
        // The review's blocking finding: re_setup_intr must not change rl_imtype, or the
        // fallback to the plain interrupts would leave the simulated moderation off for good.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        assert_eq!(sc.imtype(), RL_IMTYPE_SIM);
        re_setup_intr(sc, true, sc.imtype());
        assert!(sc.timerintr.load(Ordering::Relaxed));
        assert_eq!(sc.regs.csr_read_4(RL_TIMERINT), 0x400);

        // The timer fires with nothing done: back to the transmit and receive interrupts.
        assert!(re_sim_moderate(sc, false));
        assert!(!sc.timerintr.load(Ordering::Relaxed));
        assert_eq!(sc.regs.csr_read_4(RL_TIMERINT), 0);
        assert_eq!(sc.imtype(), RL_IMTYPE_SIM);

        // Work comes back: the timer is armed and reloaded again.
        sc.regs.csr_write_4(RL_TIMERCNT, 0);
        assert!(!re_sim_moderate(sc, true));
        assert!(sc.timerintr.load(Ordering::Relaxed));
        assert_eq!(sc.regs.csr_read_4(RL_TIMERINT), 0x400);
        assert_eq!(sc.regs.csr_read_4(RL_TIMERCNT), 1);

        // While there is work the timer is only reloaded.
        sc.regs.csr_write_4(RL_TIMERCNT, 0);
        assert!(!re_sim_moderate(sc, true));
        assert_eq!(sc.regs.csr_read_4(RL_TIMERCNT), 1);
        assert_eq!(sc.imtype(), RL_IMTYPE_SIM);
    }

    #[test]
    fn a_tagged_frame_asks_the_chip_to_insert_its_tag() {
        // F1 (the user, 2026-12-17): NVLAN as GENERIC. The tag goes in network order.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        let mut g = sc.tx.lock();
        re_tx_list_init(&mut g);
        let m = frame(60, |i| i as u8);
        m.m_flags().set(m.flags() | M_VLANTAG);
        m.m_pkthdr().ether_vtag.set(0x0123);
        let used = re_encap(sc, &mut g, 0, m).map_err(drop).expect("mapped");
        assert_eq!(used, 1);
        let d: RlDesc = g.ring.read(0);
        assert_eq!(u32::from_le(d.rl_vlanctl), RL_TDESC_VLANCTL_TAG | 0x2301);
        assert_eq!(
            u32::from_le(d.rl_cmdstat),
            RL_TDESC_CMD_OWN | RL_TDESC_CMD_SOF | RL_TDESC_CMD_EOF | 60
        );
        // Sent: reclaimed, the mbuf back in its pool.
        g.prodidx = 1;
        g.ring.write::<u32>(0, 0);
        assert_eq!(re_tx_harvest(sc, &mut g), TxHarvest::Done);
        assert!(!g.q[0].map.is_loaded());
    }

    #[test]
    fn a_stripped_tag_comes_up_with_its_frame() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        re_rx_list_init(sc, &mut sc.rx.lock());
        // The chip stripped tag 0x0123 (network order in the descriptor's low half).
        {
            let mut g = sc.rx.lock();
            let i = g.considx as usize;
            g.ring
                .write::<u32>(i * DESC + 4, (RL_RDESC_VLANCTL_TAG | 0x2301).to_le());
        }
        let mut ml = deliver(sc, &[WHOLE | 68]);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_ne!(m.flags() & M_VLANTAG, 0);
        assert_eq!(m.m_pkthdr().ether_vtag.get(), 0x0123);
        drop(m);
        // A frame without the tag bit gets none.
        let mut ml = deliver(sc, &[WHOLE | 68]);
        let m = ml_dequeue(&mut ml).expect("a frame");
        assert_eq!(m.flags() & M_VLANTAG, 0);
        drop(m);
    }

    #[test]
    fn a_short_frame_with_ip_checksum_offload_gets_a_pad_descriptor() {
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(true, 0));
        let last = sc.tx_desc_cnt - 1;
        let mut g = sc.tx.lock();
        re_tx_list_init(&mut g);
        // At the ring's last slot: its descriptor ends the ring, the pad wraps to 0.
        let m = frame(40, |_| 0);
        m.m_pkthdr()
            .csum_flags
            .set(M_IPV4_CSUM_OUT | M_UDP_CSUM_OUT);
        let used = re_encap(sc, &mut g, last, m).map_err(drop).expect("mapped");
        assert_eq!(used, 2);
        assert_eq!(g.q[last as usize].descidx, 0);
        let csum = RL_TDESC_CMD_IPCSUM | RL_TDESC_CMD_UDPCSUM;
        let d: RlDesc = g.ring.read(last as usize * DESC);
        assert_eq!(
            u32::from_le(d.rl_cmdstat),
            RL_TDESC_CMD_OWN | RL_TDESC_CMD_SOF | RL_TDESC_CMD_EOR | csum | 40
        );
        let pad: RlDesc = g.ring.read(0);
        assert_eq!(
            u32::from_le(pad.rl_cmdstat),
            RL_TDESC_CMD_OWN | RL_TDESC_CMD_EOF | csum | (RL_IP4CSUMTX_PADLEN + 1 - 40)
        );
        assert_eq!(u32::from_le(pad.rl_bufaddr_lo), sc.txpad_pa as u32);
        assert_eq!(
            sc.txpad_pa,
            sc.rx_list_pa + rl_list_sz(sc.rx_desc_cnt) as u64
        );

        // Without the IP checksum, no pad: the chip pads what it sends.
        drop(g.q[last as usize].map.unload());
        let m = frame(40, |_| 0);
        m.m_pkthdr().csum_flags.set(M_UDP_CSUM_OUT);
        assert_eq!(re_encap(sc, &mut g, 5, m).map_err(drop), Ok(1));
        // The second descriptor format puts the checksum bits in the VLAN word.
        drop(g.q[5].map.unload());
        sc.set_flags(RL_FLAG_DESCV2);
        let m = frame(80, |_| 0);
        m.m_pkthdr().csum_flags.set(M_TCP_CSUM_OUT);
        assert_eq!(re_encap(sc, &mut g, 7, m).map_err(drop), Ok(1));
        let d: RlDesc = g.ring.read(7 * DESC);
        assert_eq!(
            u32::from_le(d.rl_vlanctl),
            RL_TDESC_CMD_IPCSUMV2 | RL_TDESC_CMD_TCPCSUMV2
        );
        assert_eq!(
            u32::from_le(d.rl_cmdstat),
            RL_TDESC_CMD_OWN | RL_TDESC_CMD_SOF | RL_TDESC_CMD_EOF | 80
        );
        sc.clr_flags(RL_FLAG_DESCV2);
    }

    fn rename(sc: &RlCore, name: &[u8; 3]) {
        let mut n = [0u8; 16];
        n[..3].copy_from_slice(name);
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

    static HOLD_RELEASE: AtomicBool = AtomicBool::new(false);
    static HOLD_RUNNING: AtomicBool = AtomicBool::new(false);

    /// Holds `systq`'s thread until [`HOLD_RELEASE`].
    fn hold_systq(_arg: *mut core::ffi::c_void) {
        HOLD_RUNNING.store(true, Ordering::SeqCst);
        while !HOLD_RELEASE.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    static HOLD: Task = Task::new(hold_systq, core::ptr::null_mut());

    /// Lets `systq`'s thread go when dropped, so a test that fails while [`HOLD`] runs
    /// does not leave the kernel lock, which that thread holds, taken for every other test.
    struct ReleaseSystq;

    impl Drop for ReleaseSystq {
        fn drop(&mut self) {
            HOLD_RELEASE.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_system_error_reinitialises_on_systq_not_in_the_interrupt() {
        // Provisional 1214: the interrupt queues the reinitialisation and returns; systq
        // runs it (held here until the interrupt has returned). The interface is stopped
        // before the task runs, so the task leaves it stopped (re_init would reach the
        // interface's queues, which this unattached core has not).
        let _g = crate::net::if_::tests::setup();
        crate::base::task::taskq_init_once();
        let (sc, _back) = core(chip(false, 0));
        rename(sc, b"re9");
        let ifp = sc.ifp();
        ifp.if_flags.set(ifp.if_flags.get() | IFF_RUNNING);
        sc.regs.csr_write_2(RL_ISR, RL_ISR_SYSTEM_ERR);

        HOLD_RELEASE.store(false, Ordering::SeqCst);
        HOLD_RUNNING.store(false, Ordering::SeqCst);
        assert!(task_add(&SYSTQ, Pin::static_ref(&HOLD)));
        let release = ReleaseSystq;
        wait_until("systq held", || HOLD_RUNNING.load(Ordering::SeqCst));

        assert_eq!(re_intr(sc), 1);
        assert!(sc.reinit.pending());
        // Nothing stopped in the interrupt, and the interrupts are enabled again.
        assert_ne!(ifp.if_flags.get() & IFF_RUNNING, 0);
        assert_eq!(sc.regs.csr_read_2(RL_IMR), sc.intrs.load(Ordering::Relaxed));

        ifp.if_flags.set(ifp.if_flags.get() & !IFF_RUNNING);
        drop(release);
        crate::base::task::taskq_barrier(&SYSTQ);
        assert!(!sc.reinit.pending());
        assert_eq!(ifp.if_flags.get() & IFF_RUNNING, 0);
        // Not running: the interrupt is not ours.
        assert_eq!(re_intr(sc), 0);
    }

    #[test]
    fn the_stop_gives_every_buffer_back_unloaded() {
        // Provisional 1212: a slot's map is unloaded before its buffer goes.
        let _g = crate::net::if_::tests::setup();
        let (sc, _back) = core(chip(false, 0));
        re_rx_list_init(sc, &mut sc.rx.lock());
        {
            let mut g = sc.tx.lock();
            let m = frame(100, |_| 0);
            assert_eq!(re_encap(sc, &mut g, 0, m).map_err(drop), Ok(1));
        }
        re_free_rings(sc);
        assert!(!sc.rx.lock().maps.iter().any(MbufMap::is_loaded));
        assert!(!sc.tx.lock().q.iter().any(|q| q.map.is_loaded()));
    }
}
/* </TESTS> */

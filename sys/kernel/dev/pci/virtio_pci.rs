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
 * Copyright (c) 2012 Stefan Fritsch.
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
//! The virtio PCI transport: `virtio* at pci?`, modern (virtio 1.0, capabilities in
//! configuration space, memory BARs) and legacy (virtio 0.9, one I/O BAR), a native driver
//! that implements the core's [`VirtioTransport`] for the child it finds.
//!
//! Upstream: sys/dev/pci/virtio_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/virtio_pci.rs@e8249449d905
//!
//! XXX: Before being used on big endian arches, the access to config registers needs to be
//! reviewed/fixed. The non-device specific registers are PCI-endian while the device specific
//! registers are native endian.
//!
//! ## Deviations
//! - `virtio_pci_find_cap` follows `cap_next` only through vendor-specific capabilities, at
//!   most 48 steps, and ends at an offset below 0x40 or not a multiple of 4; the C reads any
//!   capability after the first as a virtio one and never ends on a cycle
//!   (docs/OPENBSD_BUGS.md, row 1500).
//! - A capability whose `bar` is 6 or more fails the attach (`EIO`, as LZ), where the C
//!   indexes its arrays with it (row 1501); each region (common, notify, ISR, device) is
//!   checked once against the BAR mapped and the least its registers need, the common one
//!   aligned for its 32-bit words and the notify one for its 16-bit doorbells, and a region
//!   that fails takes the C's own `can't map <what> i/o space` path (row 1502).
//! - A queue's doorbell (`queue_notify_off * notify_off_multiplier` into the notify region)
//!   is checked at `setup_queue`, before the queue is enabled: one past the region, or not
//!   aligned, leaves the queue disabled with one line, and its kick writes nothing; so does a
//!   queue index past the device's `num_queues` (rows 1503, 1504). The C writes wherever
//!   the device says at every kick.
//! - `setup_queue` reads the queue's `queue_notify_off` after writing its ring addresses and
//!   before `queue_enable`, so a doorbell outside the region leaves the queue disabled; the
//!   C writes `queue_enable` 1 first and reads the offset after (rows 1503, 1504). The
//!   specification lets a driver read it at any time once the queue is selected.
//! - A device configuration access past the device's region (or not aligned for its width)
//!   reads all ones and drops a write, with one line; the C reaches the neighbouring
//!   registers (row 1510).
//! - The attach answers `": no DMA tag\n"` for a function pci(4) handed no DMA tag
//!   (`pa_dmat`); the C's pci(4) always hands one (a boot of the kernel always does).
//! - The detach unmaps every BAR the attach mapped, whole and once, when the transport's last
//!   handle goes; the C unmaps `sc_ioh` (on 1.0 a subregion) and leaves the BARs mapped
//!   (row 1505). Every other failed attach gives its mappings back the same way, where the
//!   C keeps them ("there is no pci_mapreg_unmap()"). A failed child that keeps its
//!   transport, or an interrupt controller that keeps a disestablished handler (agintc,
//!   ampintc), keeps the mappings with it: bounded by one device.
//! - The vectors' slots (`sc_intr`) stay with the transport after a child failed, so a
//!   detach disestablishes what its `attach_finish` established; the C frees the array and
//!   leaves those interrupts established.
//! - `virtio_pci_msix_establish` answers `EPERM` where `pci_intr_map_msix` fails: the C
//!   returns that function's `1`, which is `EPERM`'s number; the callers only test for
//!   nonzero.
//! - Interrupt names (`"<child>:<vector>"`, cut at 15 bytes as the C's `sc_intr[].name`, and
//!   the child's name for the one INTx or MSI interrupt) are leaked, one per established
//!   vector: the controller keeps a `&'static str`, where the C keeps the buffer in its softc.
//! - The C's `#if defined(__i386__) || defined(__amd64__)` force of
//!   `PCI_FLAGS_MSI_ENABLED` (MSI enabled whatever the bridge says) is amd64's, written at
//!   N10 (decision 44); arm64 does as the C, nothing.
//! - Mapping a BAR (`pci_mapreg_map`) and establishing an interrupt are arm64's until N10:
//!   off arm64 the attach fails at its first mapping, as xhci(4)'s.
//!
//! ## Redesign
//! - LZ's `struct virtio_pci_softc` began with the C's `struct virtio_softc` and was cast
//!   back from it (`psc`); `struct virtio_ops` was a table of functions over that softc. Here
//!   the node's softc ([`VirtioPci`]) holds the transport's state ([`VirtioPciCore`]) once
//!   the attach mapped the device, counted (`MArc`); the child gets it as a
//!   `Box<dyn VirtioTransport>` ([`VirtioArgs::transport`]), each `virtio_pci_ops` entry the
//!   method of the same name. The softc members a child set (`sc_child`, `sc_ipl`, `sc_vqs`,
//!   `sc_config_change`) are the core's [`ChildState`] and [`Attached`].
//! - `bus_space_subregion` handles (`sc_ioh`, `sc_notify_ioh`, `sc_isr_ioh`,
//!   `sc_devcfg_ioh`) and the BAR slots (`sc_bars_*`): each BAR mapped once as an owned
//!   `Mmio<Untyped>` by its number, and each register window a `Region { bar, off, len }`
//!   checked once at attach; every access goes through `bar_read`/`bar_write` (amd64's port
//!   I/O BARs swap the storage there at N10). On 0.9 the four windows are BAR 0's.
//! - The handlers the C passes to `virtio_pci_msix_establish` with their arguments (the
//!   softc, a queue) are one record per established vector ([`VecSlot`]: the core and what
//!   the vector does, the closed [`SlotWork`]), the controller's `AnyArc`, run by one
//!   function; the child's own vectors ([`VirtioTransport::intr_establish`]) carry its
//!   [`VecWork`]. A vector answers 0 until `attach_finish` named the child.
//! - `vq_notify_off` (the doorbell, a member of the C's queue) is the core's `kick_off`, one
//!   atomic per queue the device has, the absolute offset or none; `vq_intr_vec` is derived
//!   from the interrupt type at `setup_intrs` (per-VQ `i + 1`, shared 1, a child's own vector
//!   as its [`QueueSetup`] says).
//! - `virtio_cd` is the core's [`VIRTIO_UNITS`], shared with virtio_mmio's driver.
//! - Cost against the C: the kick is lock-free as the C's (a bounds check and an atomic load
//!   more); a per-VQ interrupt is a downcast and a set-once load more; the INTx handler takes
//!   the kernel lock as the C's; the mutexes (`child`, `intr`) are taken at attach, detach and
//!   the barrier only. No spl transition is added. `virtio_check_vqs` and the MSI-X walks are
//!   index walks, O(1) a step.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use hal::cpu::intr::{IPL_NONE, InIrq};
use hal::dev::dma::DmaMemory;
use hal::dev::mmio::{Mmio, MmioWord, Untyped};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::printf;
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::bus_dma::DmaTag;
use crate::dev::device::{
    Aux, CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::{pci_get_capability, pci_intr_msix_count};
use crate::dev::pci::pci_map::pci_mapreg_type;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_OPENBSD_CONTROL, PCI_VENDOR_OPENBSD, PCI_VENDOR_QUMRANET,
};
use crate::dev::pci::pcireg::{
    PCI_CAP_VENDSPEC, PCI_MAPREG_START, PCI_SUBSYS_ID_REG, pci_product, pci_revision, pci_vendor,
};
#[cfg(any(test, feature = "doubles"))]
use crate::dev::pci::pcireg::{
    PCI_CAPLISTPTR_REG, PCI_COMMAND_STATUS_REG, PCI_STATUS_CAPLIST_SUPPORT,
};
#[cfg(all(feature = "doubles", target_arch = "aarch64"))]
use crate::dev::pci::pcireg::{PCI_MAPREG_TYPE_MEM, pci_id_code};
#[cfg(any(test, feature = "doubles"))]
use crate::dev::pci::pcivar::FakeChipset;
use crate::dev::pci::pcivar::{
    DmaRef, Pci, PciArgs, PciChipset, PciEstablished, PciIntr, PciIntrStr, Pcireg, Pcitag,
};
#[cfg(all(feature = "doubles", target_arch = "aarch64"))]
use crate::dev::pci::pcivar::{PciSpace, fake_bus};
use crate::dev::pci::virtio_pcireg::{
    COMMON_CFG_LEN, COMMON_CONFIG_MSIX_VECTOR, COMMON_DEVICE_FEATURE, COMMON_DEVICE_FEATURE_SELECT,
    COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT, COMMON_NUM_QUEUES,
    COMMON_QUEUE_AVAIL, COMMON_QUEUE_DESC, COMMON_QUEUE_ENABLE, COMMON_QUEUE_MSIX_VECTOR,
    COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE, COMMON_QUEUE_USED,
    VIRTIO_CONFIG_DEVICE_CONFIG_MSI, VIRTIO_CONFIG_DEVICE_CONFIG_NOMSI,
    VIRTIO_CONFIG_DEVICE_FEATURES, VIRTIO_CONFIG_DEVICE_STATUS, VIRTIO_CONFIG_GUEST_FEATURES,
    VIRTIO_CONFIG_ISR_CONFIG_CHANGE, VIRTIO_CONFIG_ISR_STATUS, VIRTIO_CONFIG_QUEUE_ADDRESS,
    VIRTIO_CONFIG_QUEUE_NOTIFY, VIRTIO_CONFIG_QUEUE_SELECT, VIRTIO_CONFIG_QUEUE_SIZE,
    VIRTIO_MSI_CONFIG_VECTOR, VIRTIO_MSI_NO_VECTOR, VIRTIO_MSI_QUEUE_VECTOR,
    VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_LEN, VIRTIO_PCI_CAP_NOTIFY_CFG, VirtioPciCap,
};
use crate::dev::pv::virtio::{
    AllOnes, Attached, ChildRef, ChildState, Features, QueueSetup, VIRTIO_CF_NO_EVENT_IDX,
    VIRTIO_CF_NO_INDIRECT, VIRTIO_CF_PREFER_VERSION_09, VIRTIO_DEBUG, VIRTIO_UNITS, VecWork,
    VirtioArgs, VirtioFeatureName, VirtioTransport, virtio_child_found, virtio_log_features,
};
use crate::dev::pv::virtioreg::{
    VIRTIO_CONFIG_DEVICE_STATUS_ACK, VIRTIO_CONFIG_DEVICE_STATUS_DRIVER,
    VIRTIO_CONFIG_DEVICE_STATUS_FAILED, VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK,
    VIRTIO_CONFIG_DEVICE_STATUS_RESET, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_ANY_LAYOUT,
    VIRTIO_F_NOTIFY_ON_EMPTY, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_RING_INDIRECT_DESC,
    VIRTIO_F_VERSION_1, VIRTIO_PAGE_SIZE,
};

/// `MAX_MSIX_VECS`.
const MAX_MSIX_VECS: i32 = 16;

/// `NMAPREG`: the BARs of a type 0 header.
const NMAPREG: usize = 6;

/// The most capabilities `virtio_pci_find_cap` walks: as many as fit in the 192 bytes of
/// configuration space above the header, 4 bytes each.
const FIND_CAP_STEPS: usize = 48;

/// A queue's doorbell before `setup_queue` placed it, or when the device's was refused.
const NO_KICK: u32 = u32::MAX;

/// `enum irq_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum IrqType {
    /// `IRQ_NO_MSIX`.
    NoMsix = 0,
    /// `IRQ_MSIX_SHARED`: vec 0: config irq, vec 1 shared by all vqs.
    MsixShared = 1,
    /// `IRQ_MSIX_PER_VQ`: vec 0: config irq, vec n: irq of vq\[n-1\].
    MsixPerVq = 2,
    /// `IRQ_MSIX_CHILD`: assigned by child driver.
    MsixChild = 3,
}

impl IrqType {
    /// The type an `AtomicU8` holds.
    fn of(v: u8) -> IrqType {
        match v {
            1 => IrqType::MsixShared,
            2 => IrqType::MsixPerVq,
            3 => IrqType::MsixChild,
            _ => IrqType::NoMsix,
        }
    }
}

/// A window of one mapped BAR (`bus_space_subregion`'s handle and size): checked once, at
/// attach, to lie inside the BAR's mapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Region {
    /// The BAR's number.
    bar: u8,
    /// Its first byte in the BAR.
    off: u32,
    /// Its length.
    len: u32,
}

impl Region {
    /// The window's offset `off` as an offset into the BAR, when a `size`-byte access there
    /// lies inside the window and is aligned for its width.
    fn at(self, off: usize, size: usize) -> Option<usize> {
        let end = off.checked_add(size)?;
        let at = (self.off as usize).checked_add(off)?;
        (end <= self.len as usize && at.is_multiple_of(size)).then_some(at)
    }
}

/// The BARs the attach mapped, by number (`sc_bars_*`, and 0.9's `sc_ioh`): each unmapped
/// whole, once, when the transport goes.
struct Bars([Option<Mmio<Untyped>>; NMAPREG]);

impl Bars {
    /// The mapping of BAR `bar`, when it is mapped.
    fn get(&self, bar: u8) -> Option<&Mmio<Untyped>> {
        self.0.get(usize::from(bar))?.as_ref()
    }

    /// The length mapped of BAR `bar`, 0 when it is not mapped.
    fn len(&self, bar: u8) -> usize {
        self.get(bar).map_or(0, Mmio::len)
    }
}

impl Drop for Bars {
    fn drop(&mut self) {
        for m in &mut self.0 {
            if let Some(m) = m.take() {
                unmap_bar(m);
            }
        }
    }
}

/// What the attach found and mapped: the BARs and the four windows (`virtio_pci_attach_10`'s
/// and `virtio_pci_attach_09`'s result).
struct Layout {
    /// The BARs mapped.
    bars: Bars,
    /// The common configuration (1.0), or BAR 0's legacy header (0.9).
    common: Region,
    /// The doorbells.
    notify: Region,
    /// The interrupt status byte.
    isr: Region,
    /// The device configuration (1.0; 0.9's moves with MSI-X, `devcfg_off`).
    devcfg: Region,
    /// `sc_notify_off_multiplier`.
    notify_mult: u32,
    /// `sc_version_1`.
    version_1: bool,
}

/// `struct virtio_pci_softc` once the attach mapped the device: the transport a child holds
/// (counted: the softc, the child's `Box<dyn VirtioTransport>` and each vector's record).
pub struct VirtioPciCore {
    /// `sc_dev.dv_xname`.
    xname: [u8; 16],
    /// The transport's own `cf_flags`.
    flags: i32,
    /// `vpa_pa`: the function's arguments, kept for the interrupt maps.
    pa: PciArgs,
    /// `sc_dmat`.
    dmat: DmaRef,
    /// `sc_version_1`.
    version_1: bool,
    /// `sc_nintr`.
    nintr: u32,
    /// `vpa_msix`: the function has MSI-X vectors.
    msix: bool,
    /// The BARs mapped.
    bars: Bars,
    /// `sc_ioh`: the common configuration (1.0) or the legacy header (0.9).
    common: Region,
    /// `sc_notify_ioh`.
    notify: Region,
    /// `sc_isr_ioh`.
    isr: Region,
    /// `sc_devcfg_ioh` of 1.0.
    devcfg: Region,
    /// `sc_notify_off_multiplier`.
    notify_mult: u32,
    /// Each queue's doorbell (1.0: `vq_notify_off * multiplier` into the BAR, checked; one
    /// per queue the device has), [`NO_KICK`] until `setup_queue` placed it.
    kick_off: MArray<AtomicU32>,
    /// `sc_devcfg_offset`: 0.9's device configuration after BAR 0's header (20, 24 with
    /// MSI-X); on 1.0 it stays 0, as the C's.
    devcfg_off: AtomicU32,
    /// `sc_irq_type`.
    irq_type: AtomicU8,
    /// `sc_child`, `sc_ipl`.
    child: Mutexed<ChildState>,
    /// `sc_vqs`, `sc_nvqs`, `sc_config_change`: set by `attach_finish`.
    attached: OnceStatic<Attached>,
    /// `sc_intr[]`: each vector's cookie, `sc_nintr` slots.
    intr: Mutexed<MArray<Option<PciEstablished>>>,
}

impl VirtioPciCore {
    /// `sc_dev.dv_xname`.
    fn xname(&self) -> &str {
        let n = self
            .xname
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.xname.len());
        core::str::from_utf8(&self.xname[..n]).unwrap_or("virtio")
    }

    /// `bus_space_read_N` of BAR `bar` at `off`; `None` when the BAR is not mapped there.
    fn bar_read<T: MmioWord>(&self, bar: u8, off: usize) -> Option<T> {
        let m = self.bars.get(bar)?;
        (off.checked_add(size_of::<T>())? <= m.len()).then(|| m.read_at::<T>(off))
    }

    /// `bus_space_write_N` of BAR `bar` at `off`; nothing when the BAR is not mapped there.
    fn bar_write<T: MmioWord>(&self, bar: u8, off: usize, v: T) {
        if let Some(m) = self.bars.get(bar)
            && off
                .checked_add(size_of::<T>())
                .is_some_and(|end| end <= m.len())
        {
            m.write_at::<T>(off, v);
        }
    }

    /// A `T` at `off` of window `r`, all ones when it lies outside (the windows the attach
    /// checked never do).
    fn read<T: MmioWord + AllOnes>(&self, r: Region, off: usize) -> T {
        r.at(off, size_of::<T>())
            .and_then(|at| self.bar_read::<T>(r.bar, at))
            .unwrap_or(T::ALL_ONES)
    }

    /// A `T` written at `off` of window `r`; dropped when it lies outside.
    fn write<T: MmioWord>(&self, r: Region, off: usize, v: T) {
        if let Some(at) = r.at(off, size_of::<T>()) {
            self.bar_write::<T>(r.bar, at, v);
        }
    }

    /// `CWRITE` of a 64-bit member: the low word, then the high one.
    fn cwrite_8(&self, off: usize, v: u64) {
        if VIRTIO_DEBUG >= 2 {
            printf(format_args!("cwrite: off {off:#x} size 0x8 write {v:#x}\n"));
        }
        self.write::<u32>(self.common, off, v as u32);
        self.write::<u32>(self.common, off + 4, (v >> 32) as u32);
    }

    /// The device configuration's window: 1.0's region, or 0.9's after BAR 0's header.
    fn devcfg_region(&self) -> Region {
        if self.version_1 {
            return self.devcfg;
        }
        let off = self.devcfg_off.load(Ordering::Relaxed);
        let len = (self.bars.len(0) as u64).saturating_sub(u64::from(off));
        Region {
            bar: 0,
            off,
            len: u32::try_from(len).unwrap_or(u32::MAX),
        }
    }

    /// A device configuration read; all ones and one line past the device's region (row
    /// 1510).
    fn devcfg_read<T: MmioWord + AllOnes>(&self, off: usize) -> T {
        let r = self.devcfg_region();
        if let Some(at) = r.at(off, size_of::<T>()) {
            self.bar_read::<T>(r.bar, at).unwrap_or(T::ALL_ONES)
        } else {
            self.devcfg_refused(off, size_of::<T>());
            T::ALL_ONES
        }
    }

    /// A device configuration write; dropped with one line past the device's region.
    fn devcfg_write<T: MmioWord>(&self, off: usize, v: T) {
        let r = self.devcfg_region();
        match r.at(off, size_of::<T>()) {
            Some(at) => self.bar_write::<T>(r.bar, at, v),
            None => self.devcfg_refused(off, size_of::<T>()),
        }
    }

    /// The line of a device configuration access refused.
    fn devcfg_refused(&self, off: usize, size: usize) {
        printf(format_args!(
            "{}: device config access of {size} bytes at {off:#x} outside its region\n",
            self.xname()
        ));
    }

    /// `sc_irq_type`.
    fn irq_type(&self) -> IrqType {
        IrqType::of(self.irq_type.load(Ordering::Relaxed))
    }

    /// `sc_irq_type = t`.
    fn set_irq_type(&self, t: IrqType) {
        self.irq_type.store(t as u8, Ordering::Relaxed);
    }

    /// The child's `sc_ipl` and name, for the vectors.
    fn child_ipl_and_name(&self) -> (i32, [u8; 16]) {
        let st = self.child.lock();
        (st.ipl(), st.child().map_or([0; 16], |c| *c.xname_bytes()))
    }

    /// The number of queues the child handed `attach_finish` (`sc_nvqs`), 0 before.
    fn nvqs(&self) -> usize {
        self.attached.get().map_or(0, |a| a.queues.len())
    }

    /// `virtio_pci_read_queue_size`.
    fn read_queue_size(&self, idx: u16) -> u16 {
        if self.version_1 {
            self.write::<u16>(self.common, COMMON_QUEUE_SELECT, idx);
            self.read::<u16>(self.common, COMMON_QUEUE_SIZE)
        } else {
            self.write::<u16>(self.common, VIRTIO_CONFIG_QUEUE_SELECT, idx);
            self.read::<u16>(self.common, VIRTIO_CONFIG_QUEUE_SIZE)
        }
    }

    /// `virtio_pci_setup_queue`: the rings' addresses (1.0: then the doorbell, checked, and
    /// the queue enabled; 0.9: the ring's page number).
    fn setup_queue(&self, q: &QueueSetup) {
        if !self.version_1 {
            self.write::<u16>(self.common, VIRTIO_CONFIG_QUEUE_SELECT, q.index);
            self.write::<u32>(
                self.common,
                VIRTIO_CONFIG_QUEUE_ADDRESS,
                (q.addr / VIRTIO_PAGE_SIZE as u64) as u32,
            );
            return;
        }
        let Some(kick) = self.kick_off.get(usize::from(q.index)) else {
            printf(format_args!(
                "{}: virtqueue {} past the device's {} queues; not set up\n",
                self.xname(),
                q.index,
                self.kick_off.len()
            ));
            return;
        };
        self.write::<u16>(self.common, COMMON_QUEUE_SELECT, q.index);
        if q.addr == 0 {
            self.write::<u16>(self.common, COMMON_QUEUE_ENABLE, 0);
            self.cwrite_8(COMMON_QUEUE_DESC, 0);
            self.cwrite_8(COMMON_QUEUE_AVAIL, 0);
            self.cwrite_8(COMMON_QUEUE_USED, 0);
            kick.store(NO_KICK, Ordering::Relaxed);
            return;
        }
        self.cwrite_8(COMMON_QUEUE_DESC, q.addr);
        self.cwrite_8(COMMON_QUEUE_AVAIL, q.addr + u64::from(q.avail_off));
        self.cwrite_8(COMMON_QUEUE_USED, q.addr + u64::from(q.used_off));
        // The doorbell is read before the queue is enabled, so a queue whose doorbell lies
        // outside the notify region is never enabled (rows 1503, 1504).
        let n = self.read::<u16>(self.common, COMMON_QUEUE_NOTIFY_OFF);
        let at = u32::from(n)
            .checked_mul(self.notify_mult)
            .and_then(|o| u32::try_from(self.notify.at(o as usize, 2)?).ok());
        let Some(at) = at else {
            printf(format_args!(
                "{}: virtqueue {} doorbell {n} * {} outside the notify region; not enabled\n",
                self.xname(),
                q.index,
                self.notify_mult
            ));
            kick.store(NO_KICK, Ordering::Relaxed);
            return;
        };
        self.write::<u16>(self.common, COMMON_QUEUE_ENABLE, 1);
        kick.store(at, Ordering::Relaxed);
    }

    /// `virtio_pci_kick`: notify the device of new buffers in queue `idx`.
    #[inline]
    fn kick(&self, idx: u16) {
        if !self.version_1 {
            self.write::<u16>(self.notify, 0, idx);
            return;
        }
        let at = self
            .kick_off
            .get(usize::from(idx))
            .map_or(NO_KICK, |k| k.load(Ordering::Relaxed));
        if at != NO_KICK {
            self.bar_write::<u16>(self.notify.bar, at as usize, idx);
        }
    }

    /// `virtio_pci_get_status`.
    fn get_status(&self) -> i32 {
        let off = if self.version_1 {
            COMMON_DEVICE_STATUS
        } else {
            VIRTIO_CONFIG_DEVICE_STATUS
        };
        i32::from(self.read::<u8>(self.common, off))
    }

    /// `virtio_pci_set_status`: or `status` into the device status; 0 resets the device and
    /// waits for it.
    fn set_status(&self, status: i32) {
        let off = if self.version_1 {
            COMMON_DEVICE_STATUS
        } else {
            VIRTIO_CONFIG_DEVICE_STATUS
        };
        if status == VIRTIO_CONFIG_DEVICE_STATUS_RESET {
            self.write::<u8>(self.common, off, 0);
            while self.read::<u8>(self.common, off) != 0 {
                core::hint::spin_loop(); // CPU_BUSY_CYCLE()
            }
        } else {
            let old = self.read::<u8>(self.common, off);
            self.write::<u8>(self.common, off, status as u8 | old);
        }
    }

    /// `virtio_pci_set_msix_queue_vector`.
    fn set_msix_queue_vector(&self, idx: u16, vector: u16) {
        if self.version_1 {
            self.write::<u16>(self.common, COMMON_QUEUE_SELECT, idx);
            self.write::<u16>(self.common, COMMON_QUEUE_MSIX_VECTOR, vector);
        } else {
            self.write::<u16>(self.common, VIRTIO_CONFIG_QUEUE_SELECT, idx);
            self.write::<u16>(self.common, VIRTIO_MSI_QUEUE_VECTOR, vector);
        }
    }

    /// `virtio_pci_set_msix_config_vector`.
    fn set_msix_config_vector(&self, vector: u16) {
        let off = if self.version_1 {
            COMMON_CONFIG_MSIX_VECTOR
        } else {
            VIRTIO_MSI_CONFIG_VECTOR
        };
        self.write::<u16>(self.common, off, vector);
    }

    /// `virtio_pci_setup_intrs`: each queue routed to its MSI-X vector, and the configuration
    /// change to vector 0 when the child has a handler.
    fn setup_intrs(&self) {
        let t = self.irq_type();
        if t == IrqType::NoMsix {
            return;
        }
        let Some(a) = self.attached.get() else {
            return;
        };
        for (i, q) in a.queues.iter().enumerate() {
            let vec = match t {
                IrqType::MsixPerVq => i as u16 + 1,
                IrqType::MsixShared => 1,
                _ => q.vector.unwrap_or(0),
            };
            self.set_msix_queue_vector(i as u16, vec);
        }
        if a.child.has_config_change() {
            self.set_msix_config_vector(0);
        }
    }

    /// `virtio_pci_adjust_config_region`: with 0.9, the device configuration starts after the
    /// MSI-X registers when MSI-X is on; `true` when the region does not fit in BAR 0.
    fn adjust_config_region(&self, offset: u32) -> bool {
        if self.version_1 {
            return false;
        }
        if self.devcfg_off.load(Ordering::Relaxed) == offset {
            return false;
        }
        self.devcfg_off.store(offset, Ordering::Relaxed);
        if offset as usize > self.bars.len(0) {
            printf(format_args!(
                "{}: can't map config i/o space\n",
                self.xname()
            ));
            return true;
        }
        false
    }

    /// `virtio_pci_negotiate_features` with `sc_driver_features` = `driver`.
    fn negotiate_features(
        &self,
        mut driver: u64,
        names: Option<&[VirtioFeatureName]>,
    ) -> Result<Features, Errno> {
        driver |= VIRTIO_F_ANY_LAYOUT;

        let child_flags = self.child.lock().child().map_or(0, |c| c.row().flags());

        // We enable indirect descriptors by default. They can be switched off by setting bit 1
        // in the driver flags, see config(8)
        if self.flags & VIRTIO_CF_NO_INDIRECT == 0 && child_flags & VIRTIO_CF_NO_INDIRECT == 0 {
            driver |= VIRTIO_F_RING_INDIRECT_DESC;
        } else if names.is_some() {
            printf(format_args!(" RingIndirectDesc disabled by UKC"));
        }

        // The driver must add VIRTIO_F_RING_EVENT_IDX if it supports it. If it did, check if it
        // is disabled by bit 2 in the driver flags.
        if driver & VIRTIO_F_RING_EVENT_IDX != 0
            && (self.flags & VIRTIO_CF_NO_EVENT_IDX != 0
                || child_flags & VIRTIO_CF_NO_EVENT_IDX != 0)
        {
            if names.is_some() {
                printf(format_args!(" RingEventIdx disabled by UKC"));
            }
            driver &= !VIRTIO_F_RING_EVENT_IDX;
        }

        if self.version_1 {
            return self.negotiate_features_10(driver, names);
        }

        // virtio 0.9 only
        let host = u64::from(self.read::<u32>(self.common, VIRTIO_CONFIG_DEVICE_FEATURES));
        let negotiated = host & driver;
        if VIRTIO_DEBUG > 0
            && let Some(names) = names
        {
            virtio_log_features(host, negotiated, names);
        }
        self.write::<u32>(self.common, VIRTIO_CONFIG_GUEST_FEATURES, negotiated as u32);
        Ok(Features {
            active: negotiated,
            indirect: negotiated & VIRTIO_F_RING_INDIRECT_DESC != 0,
            version_1: false,
        })
    }

    /// `virtio_pci_negotiate_features_10`: the 64-bit feature words and `FEATURES_OK`.
    fn negotiate_features_10(
        &self,
        mut driver: u64,
        names: Option<&[VirtioFeatureName]>,
    ) -> Result<Features, Errno> {
        driver |= VIRTIO_F_VERSION_1;
        // XXX Without this SEV doesn't work with a KVM/qemu hypervisor on
        // XXX amd64.
        driver |= VIRTIO_F_ACCESS_PLATFORM;
        // notify on empty is 0.9 only
        driver &= !VIRTIO_F_NOTIFY_ON_EMPTY;
        self.write::<u32>(self.common, COMMON_DEVICE_FEATURE_SELECT, 0);
        let mut host = u64::from(self.read::<u32>(self.common, COMMON_DEVICE_FEATURE));
        self.write::<u32>(self.common, COMMON_DEVICE_FEATURE_SELECT, 1);
        host |= u64::from(self.read::<u32>(self.common, COMMON_DEVICE_FEATURE)) << 32;

        let negotiated = host & driver;
        if VIRTIO_DEBUG > 0
            && let Some(names) = names
        {
            virtio_log_features(host, negotiated, names);
        }
        self.write::<u32>(self.common, COMMON_DRIVER_FEATURE_SELECT, 0);
        self.write::<u32>(self.common, COMMON_DRIVER_FEATURE, negotiated as u32);
        self.write::<u32>(self.common, COMMON_DRIVER_FEATURE_SELECT, 1);
        self.write::<u32>(
            self.common,
            COMMON_DRIVER_FEATURE,
            (negotiated >> 32) as u32,
        );
        self.set_status(VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK);

        let status = i32::from(self.read::<u8>(self.common, COMMON_DEVICE_STATUS));
        if status & VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK == 0 {
            printf(format_args!(
                "{}: Feature negotiation failed\n",
                self.xname()
            ));
            self.write::<u8>(
                self.common,
                COMMON_DEVICE_STATUS,
                VIRTIO_CONFIG_DEVICE_STATUS_FAILED as u8,
            );
            return Err(Errno::ENXIO);
        }

        if negotiated & VIRTIO_F_VERSION_1 == 0 {
            if VIRTIO_DEBUG > 0 {
                printf(format_args!(
                    "virtio_pci_negotiate_features_10: Host rejected Version_1\n"
                ));
            }
            self.write::<u8>(
                self.common,
                COMMON_DEVICE_STATUS,
                VIRTIO_CONFIG_DEVICE_STATUS_FAILED as u8,
            );
            return Err(Errno::EINVAL);
        }
        Ok(Features {
            active: negotiated,
            indirect: negotiated & VIRTIO_F_RING_INDIRECT_DESC != 0,
            version_1: true,
        })
    }

    /// `virtio_pci_poll_intr`: the configuration change, then the queues (not the ISR, which
    /// is not defined in MSI-X mode).
    fn poll_intr(&self) -> i32 {
        self.attached
            .get()
            .map_or(0, |a| a.config_change() | a.check_vqs())
    }

    /// `virtio_pci_free_irqs`: the queues' vectors cleared (0.9 with MSI-X), every vector
    /// disestablished, the device configuration back after the plain header.
    fn free_irqs(&self) {
        if self.devcfg_off.load(Ordering::Relaxed) == VIRTIO_CONFIG_DEVICE_CONFIG_MSI {
            for i in 0..self.nvqs() {
                self.set_msix_queue_vector(i as u16, VIRTIO_MSI_NO_VECTOR);
            }
        }

        for i in 0..self.nintr as usize {
            let cookie = self.intr.lock().get_mut(i).and_then(Option::take);
            if let Some(e) = cookie {
                disestablish(&self.pa, e);
            }
        }

        // XXX msix_delroute does not unset PCI_MSIX_MC_MSIXE -> leave alone?
        self.adjust_config_region(VIRTIO_CONFIG_DEVICE_CONFIG_NOMSI);
    }

    /// `virtio_pci_intr_barrier`: each established vector's handler has returned. The CPU to
    /// wait for is asked under the slots' lock, and waited for outside it.
    fn intr_barrier(&self) {
        for i in 0..self.nintr as usize {
            let target = self
                .intr
                .lock()
                .get(i)
                .and_then(|e| e.as_ref().map(barrier_target));
            if let Some(t) = target {
                barrier_wait(t);
            }
        }
    }
}

/// What an established vector does (the handler and argument pairs the C passes to
/// `virtio_pci_msix_establish` and `pci_intr_establish`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotWork {
    /// `virtio_pci_legacy_intr` (`mpsafe` false) or `virtio_pci_legacy_intr_mpsafe`: the one
    /// INTx or MSI interrupt, which reads and acks the ISR.
    Intx {
        /// The child's level is `IPL_MPSAFE`: no kernel lock.
        mpsafe: bool,
    },
    /// `virtio_pci_config_intr`: MSI-X vector 0.
    Config,
    /// `virtio_pci_queue_intr` of queue `i`: its own MSI-X vector.
    Queue(u16),
    /// `virtio_pci_shared_queue_intr`: every queue on vector 1.
    SharedQueues,
    /// A vector the child established itself, with its work.
    Child(VecWork),
}

/// One established vector: the controller's argument (an `AnyArc`) of
/// [`virtio_pci_vec_intr`].
struct VecSlot {
    /// The transport.
    core: MArc<VirtioPciCore>,
    /// What the vector does.
    work: SlotWork,
}

impl VecSlot {
    /// The vector's handler: 0 until `attach_finish` named the child.
    fn run(&self) -> i32 {
        let core = &*self.core;
        match self.work {
            SlotWork::Intx { mpsafe } => {
                // check and ack the interrupt
                let isr = core.read::<u8>(core.isr, 0);
                if isr == 0 {
                    return 0;
                }
                if !mpsafe {
                    kernel_lock();
                }
                let r = core.attached.get().map_or(0, |a| {
                    let c = if isr & VIRTIO_CONFIG_ISR_CONFIG_CHANGE != 0 {
                        a.config_change()
                    } else {
                        0
                    };
                    c | a.check_vqs()
                });
                if !mpsafe {
                    kernel_unlock();
                }
                r
            }
            SlotWork::Config => core.attached.get().map_or(0, Attached::config_change),
            SlotWork::Queue(i) => core
                .attached
                .get()
                .map_or(0, |a| a.child.check_vq(usize::from(i))),
            SlotWork::SharedQueues => core.attached.get().map_or(0, Attached::check_vqs),
            SlotWork::Child(w) => core.attached.get().map_or(0, |a| a.child.run(w)),
        }
    }
}

/// `struct virtio_pci_softc` as the node holds it: the transport once the attach mapped the
/// device, taken by the detach.
pub struct VirtioPci {
    /// The transport, `None` before the attach mapped the device.
    core: Mutexed<Option<MArc<VirtioPciCore>>>,
}

impl VirtioPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: Mutexed::new(IPL_NONE, None),
        }
    }

    /// The transport, once the attach mapped the device.
    pub fn core(&self) -> Option<MArc<VirtioPciCore>> {
        self.core.lock().clone()
    }
}

impl Default for VirtioPci {
    fn default() -> Self {
        Self::new()
    }
}

/// virtio(4)'s PCI attachment (`virtio_pci_ca`), with the `cfdriver` it shares with
/// virtio_mmio (`virtio_cd`, [`VIRTIO_UNITS`]).
pub struct VirtioPciDriver;

/// virtio(4) at pci.
pub static VIRTIO_PCI: Typed<VirtioPciDriver> = Typed::NEW;

/// The child's handle on its transport (`(struct virtio_softc *)parent`, with `virtio_pci_ops`).
struct PciHandle(MArc<VirtioPciCore>);

/// `virtio_pci_match`: Qumranet's virtio 0.9 (0x1000-0x103f, revision 0) and 1.0
/// (0x1040-0x107f) functions, and OpenBSD's VMM control device.
pub fn virtio_pci_match(pa: &PciArgs) -> i32 {
    let product = pci_product(pa.id);
    if pci_vendor(pa.id) == PCI_VENDOR_OPENBSD && product == PCI_PRODUCT_OPENBSD_CONTROL {
        return 1;
    }
    if pci_vendor(pa.id) != PCI_VENDOR_QUMRANET {
        return 0;
    }
    // virtio 0.9
    if (0x1000..=0x103f).contains(&product) && pci_revision(pa.class) == 0 {
        return 1;
    }
    // virtio 1.0
    if (0x1040..=0x107f).contains(&product) {
        return 1;
    }
    0
}

/// The vendor-specific capabilities from the first, at most [`FIND_CAP_STEPS`], each as its
/// offset and its first four registers; `f` answers `true` to stop.
fn walk_caps(pc: &dyn PciChipset, tag: Pcitag, mut f: impl FnMut(i32, &[Pcireg; 4]) -> bool) {
    let Some((mut offset, _)) = pci_get_capability(pc, tag, PCI_CAP_VENDSPEC) else {
        return;
    };
    for _ in 0..FIND_CAP_STEPS {
        if offset < 0x40 || offset & 3 != 0 {
            return;
        }
        let mut reg = [0 as Pcireg; 4];
        for (i, r) in reg.iter_mut().enumerate() {
            *r = pc.conf_read(tag, offset + i as i32 * 4);
        }
        let vcap = VirtioPciCap::from_regs(&reg);
        if i32::from(vcap.cap_vndr) == PCI_CAP_VENDSPEC && f(offset, &reg) {
            return;
        }
        offset = i32::from(vcap.cap_next);
        if offset == 0 {
            return;
        }
    }
}

/// `virtio_pci_dump_caps` (`VIRTIO_DEBUG`): every vendor-specific capability.
pub fn virtio_pci_dump_caps(pc: &dyn PciChipset, tag: Pcitag) {
    printf(format_args!("\n"));
    walk_caps(pc, tag, |offset, reg| {
        let vcap = VirtioPciCap::from_regs(reg);
        printf(format_args!(
            "virtio_pci_dump_caps: cfgoff {offset:#x} len {:#x} type {:#x} bar {:#x}: off {:#x} len {:#x}\n",
            vcap.cap_len, vcap.cfg_type, vcap.bar, vcap.offset, vcap.length
        ));
        false
    });
}

/// `virtio_pci_find_cap`: the vendor-specific capability of `cfg_type` into `buf` (whole
/// registers, the capability's length rounded up); `ENOENT` when there is none, `ERANGE`
/// when `buf` is too small.
fn virtio_pci_find_cap(
    pc: &dyn PciChipset,
    tag: Pcitag,
    cfg_type: u8,
    buf: &mut [Pcireg],
) -> Result<(), Errno> {
    if size_of_val(buf) < VIRTIO_PCI_CAP_LEN {
        return Err(Errno::ERANGE);
    }
    let mut found = None;
    walk_caps(pc, tag, |offset, reg| {
        let hit = VirtioPciCap::from_regs(reg).cfg_type == cfg_type;
        if hit {
            found = Some((offset, *reg));
        }
        hit
    });
    let (offset, reg) = found.ok_or(Errno::ENOENT)?;
    buf[..4].copy_from_slice(&reg);
    let vcap = VirtioPciCap::from_regs(&reg);

    if usize::from(vcap.cap_len) > VIRTIO_PCI_CAP_LEN {
        let len = usize::from(vcap.cap_len).next_multiple_of(size_of::<Pcireg>());
        if len > size_of_val(buf) {
            printf(format_args!("virtio_pci_find_cap: cap too large\n"));
            return Err(Errno::ERANGE);
        }
        for (i, r) in buf
            .iter_mut()
            .enumerate()
            .take(len / size_of::<Pcireg>())
            .skip(4)
        {
            *r = pc.conf_read(tag, offset + i as i32 * 4);
        }
    }
    Ok(())
}

/// A window a capability describes, checked against the BAR mapped and the least its
/// registers need (`min`, aligned to `align`); the C's "can't map" line otherwise (row 1502).
fn cap_region(
    xname: &str,
    bars: &Bars,
    cap: &VirtioPciCap,
    min: u32,
    align: u32,
    what: &str,
) -> Result<Region, Errno> {
    let fits = cap
        .offset
        .checked_add(cap.length)
        .is_some_and(|end| end as usize <= bars.len(cap.bar));
    if !fits || cap.length < min || !cap.offset.is_multiple_of(align) {
        printf(format_args!("{xname}: can't map {what} i/o space\n"));
        return Err(Errno::EIO);
    }
    Ok(Region {
        bar: cap.bar,
        off: cap.offset,
        len: cap.length,
    })
}

/// `virtio_pci_attach_10`: the virtio 1.0 layout: map the BARs the capabilities name and
/// take the common, notify, ISR and device windows out of them.
fn virtio_pci_attach_10(xname: &str, pa: &PciArgs) -> Result<Layout, Errno> {
    let (pc, tag) = (pa.pc, pa.tag);
    let mut common = [0 as Pcireg; 4];
    let mut isr = [0 as Pcireg; 4];
    let mut device = [0 as Pcireg; 4];
    let mut notify = [0 as Pcireg; 5];

    virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_COMMON_CFG, &mut common)
        .map_err(|_| Errno::ENODEV)?;
    virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_NOTIFY_CFG, &mut notify)
        .map_err(|_| Errno::ENODEV)?;
    virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_ISR_CFG, &mut isr).map_err(|_| Errno::ENODEV)?;
    let have_device_cfg =
        virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_DEVICE_CFG, &mut device).is_ok();
    if !have_device_cfg {
        device = [0; 4];
    }
    let common = VirtioPciCap::from_regs(&common);
    let isr = VirtioPciCap::from_regs(&isr);
    let device = VirtioPciCap::from_regs(&device);
    let notify_cap = VirtioPciCap::from_regs(&[notify[0], notify[1], notify[2], notify[3]]);
    let notify_off_multiplier = notify[4];

    // XXX Maybe there are devices that offer the pci caps but not the VERSION_1 feature bit?
    // XXX Then we should check the feature bit here and fall back to 0.9 out if not present.

    // Figure out which bars we need to map
    let mut sizes = [0u64; NMAPREG];
    for cap in [&common, &isr, &device, &notify_cap] {
        if cap.length == 0 {
            continue;
        }
        // The C indexes its arrays with the device's number unchecked (row 1501).
        let Some(size) = sizes.get_mut(usize::from(cap.bar)) else {
            return Err(Errno::EIO);
        };
        *size = (*size).max(u64::from(cap.offset) + u64::from(cap.length));
    }

    let mut bars = Bars([const { None }; NMAPREG]);
    for (i, &maxsize) in sizes.iter().enumerate() {
        if maxsize == 0 {
            continue;
        }
        let reg = PCI_MAPREG_START + i as i32 * 4;
        let ty = pci_mapreg_type(pc, tag, reg);
        if let Ok(m) = map_bar(pa, reg, ty, maxsize) {
            bars.0[i] = Some(m);
        } else {
            printf(format_args!("{xname}: can't map bar {i} \n"));
            return Err(Errno::EIO);
        }
    }

    let notify = cap_region(xname, &bars, &notify_cap, 2, 2, "notify")?;
    let devcfg = if have_device_cfg {
        cap_region(xname, &bars, &device, 0, 1, "devcfg")?
    } else {
        Region::default()
    };
    let isr = cap_region(xname, &bars, &isr, 1, 1, "isr")?;
    let common = cap_region(xname, &bars, &common, COMMON_CFG_LEN as u32, 4, "common")?;

    Ok(Layout {
        bars,
        common,
        notify,
        isr,
        devcfg,
        notify_mult: notify_off_multiplier,
        version_1: true,
    })
}

/// `virtio_pci_attach_09`: the virtio 0.9 layout: everything in BAR 0, the I/O BAR.
fn virtio_pci_attach_09(xname: &str, pa: &PciArgs) -> Result<Layout, Errno> {
    let ty = pci_mapreg_type(pa.pc, pa.tag, PCI_MAPREG_START);
    let Ok(m) = map_bar(pa, PCI_MAPREG_START, ty, 0) else {
        printf(format_args!("{xname}: can't map i/o space\n"));
        return Err(Errno::EIO);
    };
    let len = u32::try_from(m.len()).unwrap_or(u32::MAX);
    let mut bars = Bars([const { None }; NMAPREG]);
    bars.0[0] = Some(m);

    let within = |off: usize, n: usize| off + n <= len as usize;
    if !within(VIRTIO_CONFIG_QUEUE_NOTIFY, 2) {
        printf(format_args!("{xname}: can't map notify i/o space\n"));
        return Err(Errno::EIO);
    }
    if !within(VIRTIO_CONFIG_ISR_STATUS, 1) {
        printf(format_args!("{xname}: can't map isr i/o space\n"));
        return Err(Errno::EIO);
    }
    Ok(Layout {
        bars,
        common: Region {
            bar: 0,
            off: 0,
            len,
        },
        notify: Region {
            bar: 0,
            off: VIRTIO_CONFIG_QUEUE_NOTIFY as u32,
            len: 2,
        },
        isr: Region {
            bar: 0,
            off: VIRTIO_CONFIG_ISR_STATUS as u32,
            len: 1,
        },
        devcfg: Region::default(),
        notify_mult: 0,
        version_1: false,
    })
}

/// `virtio_pci_attach`.
pub fn virtio_pci_attach(dev: &DevRef, sc: &VirtioPci, pa: &PciArgs) {
    let mut revision = pci_revision(pa.class);
    let product = pci_product(pa.id);
    let vendor = pci_vendor(pa.id);
    let id = if vendor == PCI_VENDOR_OPENBSD
        || ((0x1000..=0x103f).contains(&product) && revision == 0)
    {
        // OpenBSD VMMCI and virtio 0.9
        pci_product(pa.pc.conf_read(pa.tag, PCI_SUBSYS_ID_REG))
    } else if (0x1040..=0x107f).contains(&product) {
        // virtio 1.0
        revision = 1;
        product - 0x1040
    } else {
        printf(format_args!(
            "unknown device prod 0x{product:04x} rev 0x{revision:02x}; giving up\n"
        ));
        return;
    };

    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };

    // i386 and amd64 force PCI_FLAGS_MSI_ENABLED here (N10); arm64 does not.

    if VIRTIO_DEBUG > 0 {
        virtio_pci_dump_caps(pa.pc, pa.tag);
    }

    let (nintr, msix) = match MAX_MSIX_VECS.min(pci_intr_msix_count(pa)) {
        n if n > 0 => (n as u32, true),
        _ => (1, false),
    };

    let xname = dev.xname();
    let flags = dev.row().flags();
    let mut ret = Err(Errno::ENODEV);
    if flags & VIRTIO_CF_PREFER_VERSION_09 == 0 {
        ret = virtio_pci_attach_10(xname, pa);
    }
    if ret.is_err() && revision == 0 {
        // revision 0 means 0.9 only or both 0.9 and 1.0
        ret = virtio_pci_attach_09(xname, pa);
    }
    if ret.is_err() && flags & VIRTIO_CF_PREFER_VERSION_09 != 0 {
        ret = virtio_pci_attach_10(xname, pa);
    }
    let layout = match ret {
        Ok(l) => l,
        Err(e) => {
            printf(format_args!(": Cannot attach ({})\n", e as i32));
            return;
        }
    };

    let core = make_core(*dev.xname_bytes(), flags, pa, dmat, layout, nintr, msix);

    core.set_irq_type(IrqType::NoMsix);
    if core.adjust_config_region(VIRTIO_CONFIG_DEVICE_CONFIG_NOMSI) {
        return;
    }

    core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_RESET);
    core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_ACK);
    core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_DRIVER);

    *sc.core.lock() = Some(core.clone());

    printf(format_args!("\n"));
    let args = VirtioArgs {
        devid: id as i32,
        nintr,
        transport: virtio_pci_transport,
    };
    config_found(dev, &Aux::Typed(&args), None);
    let child = core.child.lock().clone();
    if !virtio_child_found(core.xname(), &child) {
        // err: no pci_mapreg_unmap() or pci_intr_unmap() (the mappings stay with the softc).
        core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_FAILED);
    }
}

/// The transport's state over what the attach mapped (`layout`): one doorbell slot per queue
/// the 1.0 device has (`num_queues`, read once), `nintr` vector slots, no child yet.
fn make_core(
    xname: [u8; 16],
    flags: i32,
    pa: &PciArgs,
    dmat: DmaRef,
    layout: Layout,
    nintr: u32,
    msix: bool,
) -> MArc<VirtioPciCore> {
    let nqueues = if layout.version_1 {
        let common = layout.common;
        let at = common.off as usize + COMMON_NUM_QUEUES;
        layout
            .bars
            .get(common.bar)
            .map_or(0, |m| usize::from(m.read_at::<u16>(at)))
    } else {
        0
    };
    let kick_off = MArray::new(M_DEVBUF, M_WAITOK, nqueues, |_| AtomicU32::new(NO_KICK));
    let intr = MArray::new(M_DEVBUF, M_WAITOK, nintr as usize, |_| None);
    let (Some(kick_off), Some(intr)) = (kick_off, intr) else {
        kpanic(format_args!("virtio_pci_attach: out of memory"));
    };
    let core = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        VirtioPciCore {
            xname,
            flags,
            pa: pa.clone(),
            dmat,
            version_1: layout.version_1,
            nintr,
            msix,
            bars: layout.bars,
            common: layout.common,
            notify: layout.notify,
            isr: layout.isr,
            devcfg: layout.devcfg,
            notify_mult: layout.notify_mult,
            kick_off,
            devcfg_off: AtomicU32::new(0),
            irq_type: AtomicU8::new(IrqType::NoMsix as u8),
            child: Mutexed::new(IPL_NONE, ChildState::Vacant),
            attached: OnceStatic::new(),
            intr: Mutexed::new(IPL_NONE, intr),
        },
    );
    match core {
        Some(core) => core,
        None => kpanic(format_args!("virtio_pci_attach: out of memory")),
    }
}

/// [`VirtioArgs::transport`]: the transport of `parent`, a virtio_pci node the attach
/// mapped, for its child. `panic(9)` for any other node.
fn virtio_pci_transport(parent: &DevRef) -> Box<dyn VirtioTransport> {
    let core = parent
        .softc()
        .downcast_ref::<VirtioPci>()
        .and_then(VirtioPci::core);
    match core {
        Some(core) => Box::new(PciHandle(core)),
        None => kpanic(format_args!(
            "virtio: {} is not a virtio_pci transport",
            parent.xname()
        )),
    }
}

/// `virtio_pci_attach_finish`: the interrupts: MSI-X per queue, MSI-X shared, or one MSI or
/// INTx interrupt for everything.
fn virtio_pci_attach_finish(core: &MArc<VirtioPciCore>) -> Result<(), Errno> {
    let intrstr = if core.irq_type() == IrqType::MsixChild {
        PciIntrStr::new(format_args!("msix"))
    } else if virtio_pci_setup_msix(core, false).is_ok() {
        core.set_irq_type(IrqType::MsixPerVq);
        PciIntrStr::new(format_args!("msix per-VQ"))
    } else if virtio_pci_setup_msix(core, true).is_ok() {
        core.set_irq_type(IrqType::MsixShared);
        PciIntrStr::new(format_args!("msix shared"))
    } else {
        let pa = &core.pa;
        let Some(ih) = pa.pc.intr_map_msi(pa).or_else(|| pa.pc.intr_map(pa)) else {
            printf(format_args!("{}: couldn't map interrupt\n", core.xname()));
            return Err(Errno::EIO);
        };
        let intrstr = pa.pc.intr_string(ih);
        let (ipl, name) = core.child_ipl_and_name();
        // We always set the IPL_MPSAFE flag in order to do the relatively expensive ISR
        // read without lock, and then grab the kernel lock in the interrupt handler.
        let work = SlotWork::Intx {
            mpsafe: ipl & hal::cpu::intr::IPL_MPSAFE != 0,
        };
        let Some(e) = establish_slot(core, ih, ipl | hal::cpu::intr::IPL_MPSAFE, None, work, name)
        else {
            printf(format_args!(
                "{}: couldn't establish interrupt at {intrstr}\n",
                core.xname()
            ));
            return Err(Errno::EIO);
        };
        if let Some(slot) = core.intr.lock().get_mut(0) {
            *slot = Some(e);
        }
        intrstr
    };

    printf(format_args!("{}: {intrstr}\n", core.xname()));
    Ok(())
}

/// The slot record of a vector doing `work`, established at `level` on `cpu` with `ih` under
/// the name `name` (leaked: the controller keeps it); `None` when memory is short or the
/// controller refuses.
fn establish_slot(
    core: &MArc<VirtioPciCore>,
    ih: PciIntr,
    level: i32,
    cpu: Option<usize>,
    work: SlotWork,
    name: [u8; 16],
) -> Option<PciEstablished> {
    let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    let name: &'static [u8; 16] = MBox::leak(MBox::new(M_DEVBUF, M_NOWAIT, name)?);
    let name = core::str::from_utf8(&name[..n]).unwrap_or("virtio");
    let rec = MArc::new(
        M_DEVBUF,
        M_NOWAIT,
        VecSlot {
            core: core.clone(),
            work,
        },
    )?;
    establish(&core.pa, ih, level, cpu, MArc::erase(rec), name)
}

/// `virtio_pci_msix_establish`: MSI-X vector `idx` doing `work` on `cpu`.
fn virtio_pci_msix_establish(
    core: &MArc<VirtioPciCore>,
    idx: u16,
    cpu: Option<usize>,
    work: SlotWork,
) -> Result<(), Errno> {
    if u32::from(idx) >= core.nintr {
        kpanic(format_args!(
            "{}: vector {idx} of {}",
            core.xname(),
            core.nintr
        ));
    }

    if !core.msix {
        return Err(Errno::ENXIO);
    }

    let pa = &core.pa;
    let Some(ih) = pa.pc.intr_map_msix(pa, u32::from(idx)) else {
        if VIRTIO_DEBUG > 0 {
            printf(format_args!(
                "{}[{idx}]: pci_intr_map_msix failed\n",
                core.xname()
            ));
        }
        return Err(Errno::EPERM);
    };
    let (ipl, child) = core.child_ipl_and_name();
    let cn = child.iter().position(|&c| c == 0).unwrap_or(child.len());
    let child = core::str::from_utf8(&child[..cn]).unwrap_or("");
    let mut name = [0u8; 16];
    snprintf(&mut name, format_args!("{child}:{idx}"));
    let Some(e) = establish_slot(core, ih, ipl, cpu, work, name) else {
        printf(format_args!(
            "{child}[{idx}]: couldn't establish msix interrupt\n"
        ));
        return Err(Errno::ENOMEM);
    };
    if let Some(slot) = core.intr.lock().get_mut(usize::from(idx)) {
        *slot = Some(e);
    }
    core.adjust_config_region(VIRTIO_CONFIG_DEVICE_CONFIG_MSI);
    Ok(())
}

/// `virtio_pci_setup_msix`: vector 0 for configuration changes, then one vector per queue
/// or, `shared`, one for all of them; on failure every vector given back.
fn virtio_pci_setup_msix(core: &MArc<VirtioPciCore>, shared: bool) -> Result<(), Errno> {
    let nvqs = core.nvqs();

    // Shared needs config + queue
    if shared && core.nintr < 1 + 1 {
        return Err(Errno::ERANGE);
    }
    // Per VQ needs config + N * queue
    if !shared && (core.nintr as usize) < 1 + nvqs {
        return Err(Errno::ERANGE);
    }

    let r = virtio_pci_msix_establish(core, 0, None, SlotWork::Config).and_then(|()| {
        if shared {
            virtio_pci_msix_establish(core, 1, None, SlotWork::SharedQueues)
        } else {
            (0..nvqs).try_for_each(|i| {
                let i = i as u16;
                virtio_pci_msix_establish(core, i + 1, None, SlotWork::Queue(i))
            })
        }
    });
    if r.is_err() {
        // fail:
        core.free_irqs();
    }
    r
}

/// `virtio_pci_detach`: the child first (its error returned, as the C), then the vectors;
/// the BARs go with the transport's last handle.
pub fn virtio_pci_detach(sc: &VirtioPci, flags: i32) -> Result<(), Errno> {
    let Some(core) = sc.core() else {
        return Ok(());
    };
    let child = core.child.lock().child().cloned();
    if let Some(child) = child {
        config_detach(child, flags)?;
    }
    core.free_irqs();
    *sc.core.lock() = None;
    Ok(())
}

/// Every vector's handler: its record's work.
fn virtio_pci_vec_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<VecSlot>().map_or(0, VecSlot::run)
}

/// `pci_mapreg_map(pa, reg, type, 0, ..., maxsize)`: BAR `reg` mapped, as long as the BAR or
/// `maxsize`.
#[cfg(target_arch = "aarch64")]
fn map_bar(pa: &PciArgs, reg: i32, ty: Pcireg, maxsize: u64) -> Result<Mmio<Untyped>, Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map::<Untyped>(
        pa,
        reg,
        ty,
        hal::dev::mmio::DevCache::Device,
        maxsize,
    )
    .map(|(m, _)| m)
}

/// BARs are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn map_bar(_pa: &PciArgs, _reg: i32, _ty: Pcireg, _maxsize: u64) -> Result<Mmio<Untyped>, Errno> {
    Err(Errno::ENXIO)
}

/// `bus_space_unmap` of a whole BAR.
#[cfg(target_arch = "aarch64")]
fn unmap_bar(m: Mmio<Untyped>) {
    crate::vm::km::unmap_device(m);
}

/// No BAR is mapped off arm64 until N10.
#[cfg(not(target_arch = "aarch64"))]
fn unmap_bar(m: Mmio<Untyped>) {
    drop(m);
}

/// `pci_intr_establish_cpu(pc, ih, level, ci, virtio_pci_vec_intr, rec, name)`.
#[cfg(target_arch = "aarch64")]
fn establish(
    pa: &PciArgs,
    ih: PciIntr,
    level: i32,
    cpu: Option<usize>,
    rec: AnyArc,
    name: &'static str,
) -> Option<PciEstablished> {
    pa.pc.intr_establish(
        ih,
        level,
        cpu,
        IntrHandler::Shared(virtio_pci_vec_intr, rec),
        name,
    )
}

/// Interrupts are established on arm64 only until N10.
#[cfg(not(target_arch = "aarch64"))]
fn establish(
    _pa: &PciArgs,
    _ih: PciIntr,
    _level: i32,
    _cpu: Option<usize>,
    _rec: AnyArc,
    _name: &'static str,
) -> Option<PciEstablished> {
    None
}

/// `pci_intr_disestablish(pc, cookie)`.
#[cfg(target_arch = "aarch64")]
fn disestablish(pa: &PciArgs, e: PciEstablished) {
    pa.pc.intr_disestablish(e);
}

/// No interrupt is established off arm64 until N10.
#[cfg(not(target_arch = "aarch64"))]
fn disestablish(_pa: &PciArgs, e: PciEstablished) {
    drop(e);
}

/// `intr_barrier`'s first half: the CPU to wait for, asked while the handler is established.
#[cfg(target_arch = "aarch64")]
fn barrier_target(e: &PciEstablished) -> crate::dev::arm64::intr::BarrierWait {
    crate::dev::arm64::intr::intr_barrier_target(e.handle())
}

/// `intr_barrier`'s second half.
#[cfg(target_arch = "aarch64")]
fn barrier_wait(t: crate::dev::arm64::intr::BarrierWait) {
    crate::dev::arm64::intr::intr_barrier_wait(t);
}

/// No interrupt to wait for off arm64 until N10.
#[cfg(not(target_arch = "aarch64"))]
fn barrier_target(_e: &PciEstablished) {}

/// No interrupt to wait for off arm64 until N10.
#[cfg(not(target_arch = "aarch64"))]
fn barrier_wait(_t: ()) {}

impl VirtioTransport for PciHandle {
    #[inline]
    fn kick(&self, index: u16) {
        self.0.kick(index);
    }
    /// `virtio_pci_read_device_config_1`.
    fn read_config_1(&self, off: usize) -> u8 {
        self.0.devcfg_read::<u8>(off)
    }
    /// `virtio_pci_read_device_config_2`.
    fn read_config_2(&self, off: usize) -> u16 {
        self.0.devcfg_read::<u16>(off)
    }
    /// `virtio_pci_read_device_config_4`.
    fn read_config_4(&self, off: usize) -> u32 {
        self.0.devcfg_read::<u32>(off)
    }
    /// `virtio_pci_read_device_config_8`: the high word, then the low one.
    fn read_config_8(&self, off: usize) -> u64 {
        let hi = u64::from(self.0.devcfg_read::<u32>(off + 4));
        (hi << 32) | u64::from(self.0.devcfg_read::<u32>(off))
    }
    /// `virtio_pci_write_device_config_1`.
    fn write_config_1(&self, off: usize, v: u8) {
        self.0.devcfg_write::<u8>(off, v);
    }
    /// `virtio_pci_write_device_config_2`.
    fn write_config_2(&self, off: usize, v: u16) {
        self.0.devcfg_write::<u16>(off, v);
    }
    /// `virtio_pci_write_device_config_4`.
    fn write_config_4(&self, off: usize, v: u32) {
        self.0.devcfg_write::<u32>(off, v);
    }
    /// `virtio_pci_write_device_config_8`: the low word, then the high one.
    fn write_config_8(&self, off: usize, v: u64) {
        self.0.devcfg_write::<u32>(off, v as u32);
        self.0.devcfg_write::<u32>(off + 4, (v >> 32) as u32);
    }
    fn read_queue_size(&self, index: u16) -> u16 {
        self.0.read_queue_size(index)
    }
    fn setup_queue(&self, q: &QueueSetup) {
        self.0.setup_queue(q);
    }
    fn setup_intrs(&self) {
        self.0.setup_intrs();
    }
    fn get_status(&self) -> i32 {
        self.0.get_status()
    }
    fn set_status(&self, status: i32) {
        self.0.set_status(status);
    }
    fn negotiate_features(
        &self,
        driver: u64,
        names: Option<&[VirtioFeatureName]>,
    ) -> Result<Features, Errno> {
        self.0.negotiate_features(driver, names)
    }
    /// `sc_vqs`, `sc_nvqs` and `sc_config_change` from the child, then the interrupts.
    fn attach_finish(
        &self,
        _va: &VirtioArgs,
        child: ChildRef,
        queues: &[QueueSetup],
    ) -> Result<(), Errno> {
        let a = Attached::new(self.0.xname(), child, queues)?;
        if self.0.attached.set(a).is_err() {
            kpanic(format_args!("{}: a second child", self.0.xname()));
        }
        virtio_pci_attach_finish(&self.0)
    }
    fn poll_intr(&self) -> i32 {
        self.0.poll_intr()
    }
    fn intr_barrier(&self) {
        self.0.intr_barrier();
    }
    fn dma(&self) -> &'static dyn DmaMemory {
        self.0.dmat.memory()
    }
    fn dma_maps(&self) -> &'static dyn DmaTag {
        self.0.dmat
    }
    /// `virtio_pci_intr_establish`: the child's own MSI-X vector `vec`.
    fn intr_establish(
        &self,
        _va: &VirtioArgs,
        vec: u16,
        cpu: Option<usize>,
        work: VecWork,
    ) -> Result<(), Errno> {
        let core = &self.0;
        if u32::from(vec) >= core.nintr || core.nintr <= 1 {
            return Err(Errno::ERANGE);
        }
        core.set_irq_type(IrqType::MsixChild);
        virtio_pci_msix_establish(core, vec, cpu, SlotWork::Child(work))
    }
    fn claim(&self, child: &DevRef, ipl: i32) -> bool {
        self.0.child.lock().claim(child, ipl)
    }
    fn child_failed(&self) {
        self.0.child.lock().fail();
    }
    fn xname(&self) -> &str {
        self.0.xname()
    }
}

impl Driver for VirtioPciDriver {
    const NAME: &'static [u8] = b"virtio";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Pci;
    type Softc = VirtioPci;
    fn units() -> &'static UnitTable {
        &VIRTIO_UNITS
    }
    fn softc(_id: &Ident<'_>) -> VirtioPci {
        VirtioPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        virtio_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &VirtioPci, pa: &PciArgs) {
        virtio_pci_attach(dev, sc, pa);
    }
    fn detach(_dev: &DevRef, sc: &VirtioPci, flags: i32) -> Result<(), Errno> {
        virtio_pci_detach(sc, flags)
    }
    fn activate(_dev: &DevRef, _sc: &VirtioPci, _act: i32) -> Option<Result<(), Errno>> {
        None
    }
}
#[cfg(any(test, feature = "doubles"))]
/// The four registers of a virtio capability: `next`, its length and type, the window.
pub(crate) fn vcap(next: u32, len: u32, ty: u32, bar: u32, off: u32, length: u32) -> [u32; 4] {
    [0x09 | next << 8 | len << 16 | ty << 24, bar, off, length]
}

#[cfg(any(test, feature = "doubles"))]
/// Writes registers of function 0:3:0.
pub(crate) fn set_regs(fake: &mut FakeChipset, regs: &[(i32, u32)]) {
    let funcs = fake
        .funcs
        .get_mut()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let func = funcs.entry((0, 3, 0)).or_default();
    for &(reg, v) in regs {
        func.regs[(reg / 4) as usize] = v;
    }
}

#[cfg(any(test, feature = "doubles"))]
/// The capability list of a 1.0 function: common at 0x40 (BAR 1), then an MSI-X
/// capability of `msix` vectors (a power management one without), notify (BAR 1, 0x3000)
/// at 0x5c with a multiplier of 4, ISR (0x1000) at 0x70, device (0x2000) at 0x80.
pub(crate) fn caps_10(fake: &mut FakeChipset, msix: Option<u32>) {
    let mut regs = alloc::vec![
        (PCI_COMMAND_STATUS_REG, PCI_STATUS_CAPLIST_SUPPORT),
        (PCI_CAPLISTPTR_REG, 0x40),
    ];
    let mut at = |off: i32, words: &[u32]| {
        for (i, &w) in words.iter().enumerate() {
            regs.push((off + 4 * i as i32, w));
        }
    };
    at(0x40, &vcap(0x50, 16, 1, 1, 0, COMMON_CFG_LEN as u32));
    let other = match msix {
        Some(n) => 0x11 | 0x5c << 8 | (n - 1) << 16,
        None => 0x01 | 0x5c << 8,
    };
    at(0x50, &[other, 0, 0]);
    at(0x5c, &vcap(0x70, 20, 2, 1, 0x3000, 0x1000));
    at(0x6c, &[4]);
    at(0x70, &vcap(0x80, 16, 3, 1, 0x1000, 1));
    at(0x80, &vcap(0, 16, 4, 1, 0x2000, 0x100));
    set_regs(fake, &regs);
}

/// Benches (feature `doubles`, `sys/kernel/benches/dev.rs`'s `virtio_pci.*` rows): a 1.0
/// function of two queues of 8 (no MSI-X capability) behind the tests' fake host bridge
/// (`FakeChipset`), BAR 1 four leaked host pages, mapped and laid out by
/// `virtio_pci_attach_10` and made a transport as the attach makes it, without autoconf;
/// [`VirtioPciBench::finish`] hands it the child's queues as `attach_finish` does and keeps
/// queue 0's per-VQ vector record, which [`VirtioPciBench::queue_intr`] runs as the
/// controller would. The caller installed the page system and the kernel maps
/// (`testutil::pages_install`, `testutil::kernel_maps_install`).
#[cfg(all(feature = "doubles", target_arch = "aarch64"))]
pub struct VirtioPciBench {
    /// The transport.
    core: MArc<VirtioPciCore>,
    /// Queue 0's vector record, once [`VirtioPciBench::finish`] made it.
    slot: Option<AnyArc>,
}

#[cfg(all(feature = "doubles", target_arch = "aarch64"))]
impl VirtioPciBench {
    /// The function's transport over `dmat`; `None` when its layout is refused.
    pub fn make(dmat: DmaRef) -> Option<Self> {
        #[repr(C, align(4096))]
        struct DevPages([u8; 0x4000]);
        let mut pages = Box::new(DevPages([0; 0x4000]));
        for (off, v) in [
            (COMMON_NUM_QUEUES, 2u16),
            (COMMON_QUEUE_SIZE, 8),
            (COMMON_QUEUE_NOTIFY_OFF, 1),
        ] {
            pages.0[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
        let frames = Box::leak(pages).0.as_ptr().expose_provenance() as u64;
        let mut fake = FakeChipset::new();
        fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1041), 0x0200_0001)
            .bar(1, 0x4000, PCI_MAPREG_TYPE_MEM, 0xfe00_0000);
        caps_10(&mut fake, None);
        fake.ranges
            .push((PciSpace::Mem, 0xfe00_0000, frames, 0x4000));
        let pc = fake.leak();
        let mut bus = fake_bus(pc);
        bus.dmat = Some(dmat);
        let mut pa = PciArgs::new(&bus, 3, 0, pc.make_tag(0, 3, 0));
        pa.id = pci_id_code(0x1af4, 0x1041);
        pa.class = 0x0200_0001;
        let layout = virtio_pci_attach_10("vbench0", &pa).ok()?;
        let mut xname = [0u8; 16];
        xname[..7].copy_from_slice(b"vbench0");
        let core = make_core(xname, 0, &pa, dmat, layout, 1, false);
        Some(Self { core, slot: None })
    }

    /// The child's handle on the transport.
    pub fn transport(&self) -> Box<dyn VirtioTransport> {
        Box::new(PciHandle(self.core.clone()))
    }

    /// `attach_finish`'s first half (the child and its queues recorded, each queue set up and
    /// its doorbell placed) and queue 0's per-VQ vector record.
    pub fn finish(&mut self, child: ChildRef, queues: &[QueueSetup]) -> Result<(), Errno> {
        let a = Attached::new(self.core.xname(), child, queues)?;
        if self.core.attached.set(a).is_err() {
            return Err(Errno::EBUSY);
        }
        for q in queues {
            self.core.setup_queue(q);
        }
        self.core.set_irq_type(IrqType::MsixPerVq);
        let rec = MArc::new(
            M_DEVBUF,
            M_NOWAIT,
            VecSlot {
                core: self.core.clone(),
                work: SlotWork::Queue(0),
            },
        )
        .ok_or(Errno::ENOMEM)?;
        self.slot = Some(MArc::erase(rec));
        Ok(())
    }

    /// Queue 0's MSI-X vector (`virtio_pci_queue_intr`), as its controller runs it; 0
    /// before [`VirtioPciBench::finish`].
    pub fn queue_intr(&self) -> i32 {
        self.slot
            .as_ref()
            .map_or(0, |rec| virtio_pci_vec_intr(rec, &InIrq::host()))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The transport over the fake host (`FakeChipset`): the match table, the capability walk
    // and its bounds (row 1500), the windows; then, on arm64, 1.0 and 0.9 functions attached
    // end to end at the root of a test machine with a recording child (`tvc`) and a recording
    // interrupt controller, the BAR as host frames: the status sequence, the features, the
    // queues' registers, the doorbells and their check (rows 1503, 1504), the device
    // configuration window (row 1510), each interrupt type in the C's fallback order and each
    // vector's work, the barrier, the refused BAR (row 1501), the failed and missing child,
    // and the detach.

    use super::*;
    use crate::dev::pci::pcireg::pci_id_code;
    use crate::dev::pci::pcivar::{PciChipsetRef, fake_bus};
    use crate::dev::pci::virtio_pcireg::VIRTIO_PCI_CAP_PCI_CFG;

    #[test]
    fn the_match_table_is_the_c_s() {
        let pc: &'static FakeChipset = FakeChipset::new().leak();
        let r: PciChipsetRef = pc;
        let bus = fake_bus(r);
        for &(id, class, want) in &[
            (pci_id_code(0x1af4, 0x1000), 0x0200_0000, 1), // 0.9, revision 0
            (pci_id_code(0x1af4, 0x1000), 0x0200_0001, 0), // 0.9 ids want revision 0
            (pci_id_code(0x1af4, 0x103f), 0x0200_0000, 1),
            (pci_id_code(0x1af4, 0x1040), 0x0200_0001, 1), // 1.0, any revision
            (pci_id_code(0x1af4, 0x107f), 0x0200_0000, 1),
            (pci_id_code(0x1af4, 0x1080), 0x0200_0000, 0),
            (pci_id_code(0x1af4, 0x0fff), 0x0200_0000, 0),
            (pci_id_code(0x0b5d, 0x0777), 0x0880_0005, 1), // OpenBSD's VMM control
            (pci_id_code(0x0b5d, 0x0778), 0x0880_0000, 0),
            (pci_id_code(0x1b36, 0x1041), 0x0200_0000, 0),
        ] {
            let mut pa = PciArgs::new(&bus, 3, 0, pc.make_tag(0, 3, 0));
            pa.id = id;
            pa.class = class;
            assert_eq!(virtio_pci_match(&pa), want, "{id:#x} {class:#x}");
        }
    }

    #[test]
    fn the_walk_skips_other_capabilities_and_stops_on_bad_lists() {
        let mut fake = FakeChipset::new();
        fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1041), 0x0200_0001);
        caps_10(&mut fake, Some(4));
        let pc = fake.leak();
        let tag = pc.make_tag(0, 3, 0);
        let mut buf = [0u32; 5];
        assert_eq!(
            virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_NOTIFY_CFG, &mut buf),
            Ok(())
        );
        assert_eq!(buf[2..], [0x3000, 0x1000, 4], "the window, its multiplier");
        let mut small = [0u32; 4];
        let large = "virtio_pci_find_cap: cap too large\n";
        let before = crate::testutil::printf_count(large);
        assert_eq!(
            virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_NOTIFY_CFG, &mut small),
            Err(Errno::ERANGE)
        );
        assert!(crate::testutil::printf_count(large) > before);
        assert_eq!(
            virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_COMMON_CFG, &mut [0u32; 3]),
            Err(Errno::ERANGE),
            "a buffer shorter than a capability"
        );
        assert_eq!(
            virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_PCI_CFG, &mut buf),
            Err(Errno::ENOENT)
        );
        // The MSI-X capability (0x50) is passed over, not read as a virtio one.
        let mut types = std::vec::Vec::new();
        walk_caps(pc, tag, |off, reg| {
            types.push((off, VirtioPciCap::from_regs(reg).cfg_type));
            false
        });
        assert_eq!(types, [(0x40, 1), (0x5c, 2), (0x70, 3), (0x80, 4)]);

        // A cycle (0x80 back to 0x40) ends after FIND_CAP_STEPS capabilities: nine turns of
        // five (four of them virtio's) and three more (two).
        let mut fake = FakeChipset::new();
        fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1041), 0x0200_0001);
        caps_10(&mut fake, None);
        set_regs(&mut fake, &[(0x80, vcap(0x40, 16, 4, 1, 0x2000, 0x100)[0])]);
        let pc = fake.leak();
        let mut n = 0;
        walk_caps(pc, tag, |_, _| {
            n += 1;
            false
        });
        assert_eq!(n, 38);
        assert_eq!(
            virtio_pci_find_cap(pc, tag, VIRTIO_PCI_CAP_PCI_CFG, &mut buf),
            Err(Errno::ENOENT)
        );

        // A link into the header, or an unaligned one, ends the walk.
        for next in [0x30, 0x52] {
            let mut fake = FakeChipset::new();
            fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1041), 0x0200_0001);
            caps_10(&mut fake, None);
            set_regs(&mut fake, &[(0x40, vcap(next, 16, 1, 1, 0, 0x38)[0])]);
            let pc = fake.leak();
            let mut offs = std::vec::Vec::new();
            walk_caps(pc, tag, |off, _| {
                offs.push(off);
                false
            });
            assert_eq!(offs, [0x40], "next {next:#x}");
        }
    }

    #[test]
    fn a_window_is_inside_and_aligned() {
        let r = Region {
            bar: 1,
            off: 0x2000,
            len: 0x10,
        };
        assert_eq!(r.at(0, 4), Some(0x2000));
        assert_eq!(r.at(0xc, 4), Some(0x200c));
        assert_eq!(r.at(0xe, 2), Some(0x200e));
        assert_eq!(r.at(0xd, 4), None, "past the end");
        assert_eq!(r.at(2, 4), None, "unaligned");
        assert_eq!(r.at(usize::MAX, 1), None);
        assert_eq!(Region::default().at(0, 1), None, "no window");
    }

    /// The attach on arm64, where BARs are mapped and interrupts established (until N10).
    #[cfg(target_arch = "aarch64")]
    mod attach {
        use core::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::{Mutex as StdMutex, MutexGuard};
        use std::vec::Vec;

        use hal::cpu::intr::{IPL_BIO, IPL_MPSAFE};
        use sysdefs::base::param::PAGE_SIZE;
        use sysdefs::base::types::{Paddr, Vaddr};

        use super::*;
        use crate::dev::arm64::intr::{
            BarrierWait, IcCookie, IcDesc, InterruptController, test_register,
        };
        use crate::dev::autoconf::config_rootfound;
        use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
        use crate::dev::bus_dma::FakeDmaTag;
        use crate::dev::device::FSTATE_STAR;
        use crate::dev::pci::pcireg::{PCI_MAPREG_TYPE_IO, PCI_MAPREG_TYPE_MEM};
        use crate::dev::pci::pcivar::{PCI_FLAGS_MSI_ENABLED, PciSpace};
        use crate::dev::pv::virtio::{Virtio, VirtioChild, Virtqueue, virtio_attach_finish};
        use crate::testutil;

        /// An interrupt controller that records what it is given and keeps every handler.
        struct RecIc {
            handlers: StdMutex<Vec<(IntrHandler, &'static str, i32)>>,
            disestablished: AtomicUsize,
            barriers: AtomicUsize,
        }

        impl InterruptController for RecIc {
            fn establish(
                &self,
                _cell: &[u32],
                level: i32,
                _cpu: Option<usize>,
                h: IntrHandler,
                name: &'static str,
            ) -> Option<IcCookie> {
                let mut v = self.handlers.lock().unwrap();
                v.push((h, name, level));
                Some(IcCookie::Word(v.len() - 1))
            }
            fn disestablish(&self, _ih: IcCookie) {
                self.disestablished.fetch_add(1, Ordering::Relaxed);
            }
            fn barrier(&self, _ih: IcCookie) -> BarrierWait {
                self.barriers.fetch_add(1, Ordering::Relaxed);
                BarrierWait::Nothing
            }
        }

        impl RecIc {
            /// Handler `i` run as the controller would.
            fn fire(&self, i: usize) -> i32 {
                let (f, arg) = {
                    let v = self.handlers.lock().unwrap();
                    let IntrHandler::Shared(f, arg) = &v[i].0 else {
                        panic!("not a shared handler");
                    };
                    (*f, arg.clone())
                };
                f(&arg, &InIrq::host())
            }

            /// The names and levels of the handlers, in order.
            fn names(&self) -> Vec<(&'static str, i32)> {
                self.handlers
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(_, n, l)| (*n, *l))
                    .collect()
            }
        }

        /// The test child's knobs, set before each attach (the tests hold the machine's
        /// lock): fail its attach, establish its own vector, run at `IPL_MPSAFE`.
        static FAIL: AtomicBool = AtomicBool::new(false);
        static OWN: AtomicBool = AtomicBool::new(false);
        static MPSAFE: AtomicBool = AtomicBool::new(false);
        /// What its attach got: the features.
        static FEATURES: StdMutex<Option<Features>> = StdMutex::new(None);
        /// `virtio_attach_finish`'s result.
        static FINISH: StdMutex<Option<Result<(), Errno>>> = StdMutex::new(None);
        /// Its own vector's.
        static OWN_RESULT: StdMutex<Option<Result<(), Errno>>> = StdMutex::new(None);

        /// The test child's state: the queues' indices its handlers saw (-1: a
        /// configuration change), and its queues.
        struct TState {
            seen: StdMutex<Vec<i32>>,
            vqs: StdMutex<Vec<Virtqueue>>,
        }

        impl VirtioChild for TState {
            const CONFIG_CHANGE: bool = true;
            fn vq_intr(&self, index: usize) -> i32 {
                self.seen.lock().unwrap().push(index as i32);
                1
            }
            fn config_change(&self) -> i32 {
                self.seen.lock().unwrap().push(-1);
                7
            }
        }

        /// The test child's softc.
        #[derive(Default)]
        struct TSc {
            st: OnceStatic<MArc<TState>>,
        }

        /// The test child, `tvc* at virtio?`: two queues of one segment.
        struct TChild;

        static TCHILD: Typed<TChild> = Typed::NEW;
        static TCHILD_UNITS: UnitTable = UnitTable::new();

        impl Driver for TChild {
            const NAME: &'static [u8] = b"tvc";
            const CLASS: Devclass = DV_DULL;
            type Bus = Virtio;
            type Softc = TSc;
            fn units() -> &'static UnitTable {
                &TCHILD_UNITS
            }
            fn softc(_id: &Ident<'_>) -> TSc {
                TSc::default()
            }
            fn probe(_parent: Option<&DevRef>, _m: &Match, _va: &VirtioArgs) -> i32 {
                1
            }
            fn attach(parent: Option<&DevRef>, dev: &DevRef, sc: &TSc, va: &VirtioArgs) {
                let Some(parent) = parent else {
                    panic!("a parent");
                };
                let t = (va.transport)(parent);
                let mpsafe = if MPSAFE.load(Ordering::Relaxed) {
                    IPL_MPSAFE
                } else {
                    0
                };
                assert!(t.claim(dev, IPL_BIO | mpsafe));
                assert!(!t.claim(dev, IPL_BIO), "one child");
                if FAIL.load(Ordering::Relaxed) {
                    t.child_failed();
                    return;
                }
                let f = t.negotiate_features(0, None).unwrap();
                *FEATURES.lock().unwrap() = Some(f);
                let mut vqs = Vec::new();
                let mut qs = Vec::new();
                for i in 0..2 {
                    let mut vq = Virtqueue::alloc(&*t, &f, i, 1, "tq").unwrap();
                    qs.push(vq.setup());
                    vqs.push(vq);
                }
                if OWN.load(Ordering::Relaxed) {
                    *OWN_RESULT.lock().unwrap() =
                        Some(t.intr_establish(va, 1, None, VecWork::Pair(0, 1)));
                }
                let st = MArc::new(
                    M_DEVBUF,
                    M_NOWAIT,
                    TState {
                        seen: StdMutex::new(Vec::new()),
                        vqs: StdMutex::new(vqs),
                    },
                )
                .unwrap();
                let r = virtio_attach_finish(&*t, va, ChildRef::of(&st, dev), &qs);
                *FINISH.lock().unwrap() = Some(r);
                let _ = sc.st.set(st);
            }
            fn detach(_dev: &DevRef, _sc: &TSc, _flags: i32) -> Result<(), Errno> {
                Ok(())
            }
        }

        /// The test machine: `virtio0 at root` over the transport, `tvc* at virtio?` unless
        /// `no_child`; the page system for the BARs' mappings; the knobs at their defaults.
        fn machine(no_child: bool) -> MutexGuard<'static, ()> {
            let mem = setup_root(&VIRTIO_PCI);
            testutil::pages_install_held(&mem, 4 << 20);
            testutil::kernel_maps_install();
            if !no_child {
                add_row(row_loc(&TCHILD, &[0], &[], 0, FSTATE_STAR, 0));
            }
            FAIL.store(false, Ordering::Relaxed);
            OWN.store(false, Ordering::Relaxed);
            MPSAFE.store(false, Ordering::Relaxed);
            *FINISH.lock().unwrap() = None;
            *FEATURES.lock().unwrap() = None;
            *OWN_RESULT.lock().unwrap() = None;
            mem
        }

        /// The device's BAR: 16 KiB of host memory, page aligned, filled by `fill`.
        fn frames(fill: impl FnOnce(&mut [u8])) -> Paddr {
            #[repr(C, align(4096))]
            struct DevPages([u8; 0x4000]);
            let mut p = std::boxed::Box::new(DevPages([0; 0x4000]));
            fill(&mut p.0);
            Paddr::new(std::boxed::Box::into_raw(p).expose_provenance())
        }

        /// `v` written little-endian at `off` of `b`.
        fn put(b: &mut [u8], off: usize, v: &[u8]) {
            b[off..off + v.len()].copy_from_slice(v);
        }

        /// A 1.0 network function (1af4:1041, revision 1) at 0:3:0, BAR 1 the frames `fill`
        /// prepares at bus address 0xfe00_0000 (two queues of 8, both doorbells at 4, the
        /// device configuration's words at 0x10), `msix` vectors (those of `unmapped` never
        /// mapped), MSI on the bus when `msi`: the controller and the function's arguments.
        fn device_10(
            msix: Option<u32>,
            msi: bool,
            unmapped: &[u32],
            fill: impl FnOnce(&mut [u8]),
        ) -> (&'static RecIc, PciArgs) {
            let mut fake = FakeChipset::new();
            fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1041), 0x0200_0001)
                .bar(1, 0x4000, PCI_MAPREG_TYPE_MEM, 0xfe00_0000);
            caps_10(&mut fake, msix);
            fake.msix_unmapped.extend_from_slice(unmapped);
            let f = frames(|b| {
                put(b, COMMON_DEVICE_FEATURE, &((1u32 << 28) | 1).to_le_bytes());
                put(b, COMMON_NUM_QUEUES, &2u16.to_le_bytes());
                put(b, COMMON_QUEUE_SIZE, &8u16.to_le_bytes());
                put(b, COMMON_QUEUE_NOTIFY_OFF, &1u16.to_le_bytes());
                put(b, COMMON_CONFIG_MSIX_VECTOR, &0xffffu16.to_le_bytes());
                put(b, 0x2010, &0xdead_beefu32.to_le_bytes());
                put(b, 0x2014, &0x0123_4567u32.to_le_bytes());
                fill(b);
            });
            fake.ranges
                .push((PciSpace::Mem, 0xfe00_0000, f.as_usize() as u64, 0x4000));
            host(fake, msi, pci_id_code(0x1af4, 0x1041), 0x0200_0001)
        }

        /// The function's host with a recording controller, and the function's arguments
        /// (the interrupt pin A, MSI enabled when `msi`, a fake DMA tag).
        fn host(
            mut fake: FakeChipset,
            msi: bool,
            id: u32,
            class: u32,
        ) -> (&'static RecIc, PciArgs) {
            let ic: &'static RecIc = std::boxed::Box::leak(std::boxed::Box::new(RecIc {
                handlers: StdMutex::new(Vec::new()),
                disestablished: AtomicUsize::new(0),
                barriers: AtomicUsize::new(0),
            }));
            fake.ic = Some(test_register(IcDesc {
                node: 0,
                gic_its_id: 0,
                ops: ic,
            }));
            let pc = fake.leak();
            let r: PciChipsetRef = pc;
            let mut bus = fake_bus(r);
            let dmat: DmaRef = std::boxed::Box::leak(std::boxed::Box::new(FakeDmaTag::make()));
            bus.dmat = Some(dmat);
            if msi {
                bus.flags |= PCI_FLAGS_MSI_ENABLED;
            }
            let mut pa = PciArgs::new(&bus, 3, 0, pc.make_tag(0, 3, 0));
            pa.id = id;
            pa.class = class;
            pa.intrpin = 1;
            (ic, pa)
        }

        /// `virtio0` over `pa`: its node, and its transport when the attach mapped it.
        fn attach(pa: &PciArgs) -> (DevRef, Option<MArc<VirtioPciCore>>) {
            let Some(dev) = config_rootfound(b"virtio", &Aux::Typed(pa)) else {
                panic!("virtio0");
            };
            let core = dev
                .softc()
                .downcast_ref::<VirtioPci>()
                .and_then(VirtioPci::core);
            (dev, core)
        }

        /// `virtio0` over `pa`, mapped: its node and transport.
        fn attached(pa: &PciArgs) -> (DevRef, MArc<VirtioPciCore>) {
            match attach(pa) {
                (dev, Some(core)) => (dev, core),
                (_, None) => panic!("virtio0 not mapped"),
            }
        }

        /// The child's state.
        fn child_state(core: &VirtioPciCore) -> MArc<TState> {
            let Some(child) = core.child.lock().child().cloned() else {
                panic!("no child");
            };
            let Some(sc) = child.softc().downcast_ref::<TSc>() else {
                panic!("not tvc's softc");
            };
            match sc.st.get() {
                Some(st) => st.clone(),
                None => panic!("tvc not attached"),
            }
        }

        /// The handlers' work seen, taken.
        fn seen(st: &TState) -> Vec<i32> {
            core::mem::take(&mut *st.seen.lock().unwrap())
        }

        // A 1.0 function with eight MSI-X vectors and a child of two queues: the C's status
        // sequence, both feature words, the queues' registers, a vector per queue named
        // after the child, each vector's work, the doorbells, the device configuration, the
        // barrier and the detach.
        #[test]
        fn a_modern_function_attaches_per_vq_and_detaches() {
            let _m = machine(false);
            let (ic, pa) = device_10(Some(8), true, &[], |_| {});
            let line = "virtio0: msix per-VQ\n";
            let before = testutil::printf_count(line);
            // BAR 1's four pages are the device window's next ones.
            let w = crate::vm::km::device_window_next();
            let (dev, core) = attached(&pa);
            let bar1: Vec<Vaddr> = (1..=4)
                .map(|i| Vaddr::new(w.as_usize() + i * PAGE_SIZE))
                .collect();
            let mapped = |va: &Vaddr| hal::vm::pmap::kernel().extract(*va).is_some();
            assert!(bar1.iter().all(mapped), "BAR 1 mapped");
            assert_eq!(testutil::printf_count(line), before + 1);
            assert_eq!(*FINISH.lock().unwrap(), Some(Ok(())));
            let Some(f) = *FEATURES.lock().unwrap() else {
                panic!("not negotiated");
            };
            assert_eq!(f.active, (1 << 28) | (1 << 32));
            assert!(f.indirect && f.version_1);
            assert_eq!(core.irq_type(), IrqType::MsixPerVq);
            assert_eq!((core.nintr, core.kick_off.len()), (8, 2));

            // ACK | DRIVER | FEATURES_OK | DRIVER_OK; the high driver word written last.
            assert_eq!(core.bar_read::<u8>(1, COMMON_DEVICE_STATUS), Some(15));
            assert_eq!(core.bar_read::<u32>(1, COMMON_DRIVER_FEATURE), Some(1));
            assert_eq!(
                core.bar_read::<u32>(1, COMMON_DRIVER_FEATURE_SELECT),
                Some(1)
            );
            // The last queue: enabled, its rings', its vector (2); the configuration's 0.
            assert_eq!(core.bar_read::<u16>(1, COMMON_QUEUE_SELECT), Some(1));
            assert_eq!(core.bar_read::<u16>(1, COMMON_QUEUE_ENABLE), Some(1));
            assert_eq!(core.bar_read::<u16>(1, COMMON_QUEUE_MSIX_VECTOR), Some(2));
            assert_eq!(core.bar_read::<u16>(1, COMMON_CONFIG_MSIX_VECTOR), Some(0));
            let desc = core.bar_read::<u32>(1, COMMON_QUEUE_DESC).unwrap();
            assert_ne!(desc, 0);
            assert!(core.bar_read::<u32>(1, COMMON_QUEUE_USED).unwrap() > desc);

            assert_eq!(
                ic.names(),
                [
                    ("tvc0:0", IPL_BIO),
                    ("tvc0:1", IPL_BIO),
                    ("tvc0:2", IPL_BIO)
                ]
            );
            let st = child_state(&core);
            assert_eq!(st.vqs.lock().unwrap().len(), 2);
            assert_eq!(ic.fire(1), 1);
            assert_eq!(ic.fire(2), 1);
            assert_eq!(ic.fire(0), 7);
            assert_eq!(seen(&st), [0, 1, -1]);
            // The configuration first, then the queues backwards (`virtio_check_vqs`).
            assert_eq!(core.poll_intr(), 7);
            assert_eq!(seen(&st), [-1, 1, 0]);

            // Both queues' doorbell is 0x3000 + 1 * 4.
            let t = virtio_pci_transport(&dev);
            t.kick(0);
            assert_eq!(core.bar_read::<u16>(1, 0x3004), Some(0));
            t.kick(1);
            assert_eq!(core.bar_read::<u16>(1, 0x3004), Some(1));
            t.kick(5); // no such queue: nothing
            assert_eq!(core.bar_read::<u16>(1, 0x3004), Some(1));

            // The device configuration window (0x2000, 0x100 bytes), row 1510 past it.
            assert_eq!(t.read_config_4(0x10), 0xdead_beef);
            assert_eq!(t.read_config_8(0x10), 0x0123_4567_dead_beef);
            t.write_config_2(0xfe, 0x1234);
            assert_eq!(t.read_config_2(0xfe), 0x1234);
            let past = "virtio0: device config access of 4 bytes at 0x100 outside its region\n";
            let p0 = testutil::printf_count(past);
            assert_eq!(t.read_config_4(0x100), u32::MAX);
            t.write_config_4(0x100, 0);
            assert_eq!(testutil::printf_count(past), p0 + 2);
            assert_eq!(t.read_config_2(1), u16::MAX, "unaligned");

            t.intr_barrier();
            assert_eq!(ic.barriers.load(Ordering::Relaxed), 3);
            drop(t);

            let Some(sc) = dev.softc().downcast_ref::<VirtioPci>() else {
                panic!("virtio0's softc");
            };
            assert_eq!(virtio_pci_detach(sc, 0), Ok(()));
            assert_eq!(ic.disestablished.load(Ordering::Relaxed), 3);
            assert!(sc.core().is_none());
            assert!(core.intr.lock().iter().all(Option::is_none));

            // Row 1505: the BAR stays mapped while a handle lives and is unmapped whole with
            // the last one (the C unmaps a subregion and leaves the BAR). The recording
            // controller keeps its disestablished handlers' records; a controller that frees
            // them (the C's) lets the transport go with the test's own handle.
            assert!(bar1.iter().all(mapped), "still held");
            ic.handlers.lock().unwrap().clear();
            drop(st);
            drop(core);
            assert!(
                !bar1.iter().any(mapped),
                "BAR 1 unmapped with the last handle"
            );
        }

        // Per-VQ refused at vector 2 (the host does not map it): the two vectors given back,
        // then the shared pair: the configuration on 0, every queue on 1.
        #[test]
        fn per_vq_falls_back_to_shared() {
            let _m = machine(false);
            let (ic, pa) = device_10(Some(8), true, &[2], |_| {});
            let line = "virtio0: msix shared\n";
            let before = testutil::printf_count(line);
            let (_dev, core) = attached(&pa);
            assert_eq!(testutil::printf_count(line), before + 1);
            assert_eq!(core.irq_type(), IrqType::MsixShared);
            assert_eq!(
                ic.names(),
                [
                    ("tvc0:0", IPL_BIO),
                    ("tvc0:1", IPL_BIO),
                    ("tvc0:0", IPL_BIO),
                    ("tvc0:1", IPL_BIO)
                ]
            );
            assert_eq!(ic.disestablished.load(Ordering::Relaxed), 2);
            assert_eq!(core.bar_read::<u16>(1, COMMON_QUEUE_MSIX_VECTOR), Some(1));
            let st = child_state(&core);
            assert_eq!(ic.fire(3), 1);
            assert_eq!(seen(&st), [1, 0], "backwards");
            assert_eq!(ic.fire(2), 7);
            assert_eq!(seen(&st), [-1]);
        }

        // No MSI-X: one MSI when the bus enables MSI, else INTx, at the child's level made
        // `IPL_MPSAFE`; the handler reads the ISR: nothing when it is clear, the
        // configuration change and the queues when it says so.
        #[test]
        fn without_msix_one_interrupt_reads_the_isr() {
            for (msi, s) in [(true, "msi"), (false, "irq 1")] {
                let _m = machine(false);
                let (ic, pa) = device_10(None, msi, &[], |_| {});
                let line = std::format!("virtio0: {s}\n");
                let before = testutil::printf_count(&line);
                let (_dev, core) = attached(&pa);
                assert_eq!(testutil::printf_count(&line), before + 1, "{s}");
                assert_eq!((core.nintr, core.irq_type()), (1, IrqType::NoMsix));
                assert_eq!(ic.names(), [("tvc0", IPL_BIO | IPL_MPSAFE)]);
                // The queues' vectors are never written.
                assert_eq!(core.bar_read::<u16>(1, COMMON_QUEUE_MSIX_VECTOR), Some(0));
                let st = child_state(&core);
                assert_eq!(ic.fire(0), 0, "ISR clear");
                assert_eq!(seen(&st), [] as [i32; 0]);
                core.bar_write::<u8>(1, 0x1000, 1);
                assert_eq!(ic.fire(0), 1);
                assert_eq!(seen(&st), [1, 0], "backwards");
                core.bar_write::<u8>(1, 0x1000, VIRTIO_CONFIG_ISR_CONFIG_CHANGE | 1);
                assert_eq!(ic.fire(0), 7);
                assert_eq!(seen(&st), [-1, 1, 0]);
            }
        }

        // A child that establishes its own vector (vio's per-pair interrupts): the
        // transport's own setup is skipped ("msix"), the vector named after the child, its
        // work the child's.
        #[test]
        fn a_child_may_establish_its_own_vector() {
            let _m = machine(false);
            OWN.store(true, Ordering::Relaxed);
            MPSAFE.store(true, Ordering::Relaxed);
            let (ic, pa) = device_10(Some(4), true, &[], |_| {});
            let line = "virtio0: msix\n";
            let before = testutil::printf_count(line);
            let (dev, core) = attached(&pa);
            assert_eq!(testutil::printf_count(line), before + 1);
            assert_eq!(*OWN_RESULT.lock().unwrap(), Some(Ok(())));
            assert_eq!(core.irq_type(), IrqType::MsixChild);
            assert_eq!(ic.names(), [("tvc0:1", IPL_BIO | IPL_MPSAFE)]);
            let st = child_state(&core);
            assert_eq!(ic.fire(0), 1);
            assert_eq!(seen(&st), [0, 1]);
            // Vector 4 is past the device's four.
            let t = virtio_pci_transport(&dev);
            let va = VirtioArgs {
                devid: 1,
                nintr: 4,
                transport: virtio_pci_transport,
            };
            assert_eq!(
                t.intr_establish(&va, 4, None, VecWork::Queue(0)),
                Err(Errno::ERANGE)
            );
        }

        // Rows 1503 and 1504: a queue whose doorbell lies past the notify region is not
        // enabled and never kicked, with one line each.
        #[test]
        fn a_doorbell_outside_the_notify_region_is_refused() {
            let _m = machine(false);
            let (_ic, pa) = device_10(Some(8), true, &[], |b| {
                put(b, COMMON_QUEUE_NOTIFY_OFF, &0x400u16.to_le_bytes());
            });
            let line = "virtio0: virtqueue 1 doorbell 1024 * 4 outside the notify region; \
                        not enabled\n";
            let before = testutil::printf_count(line);
            let (dev, core) = attached(&pa);
            assert_eq!(testutil::printf_count(line), before + 1);
            assert_eq!(core.bar_read::<u16>(1, COMMON_QUEUE_ENABLE), Some(0));
            assert!(
                core.kick_off
                    .iter()
                    .all(|k| k.load(Ordering::Relaxed) == NO_KICK)
            );
            let t = virtio_pci_transport(&dev);
            t.kick(0);
            t.kick(1);
            assert!(
                (0x3000..0x4000)
                    .step_by(2)
                    .all(|o| core.bar_read::<u16>(1, o) == Some(0))
            );
        }

        // Row 1501: a capability naming BAR 6 is refused (EIO) instead of indexing past the
        // six BARs; a revision 1 function has no 0.9 to fall back to.
        #[test]
        fn a_capability_past_the_bars_is_refused() {
            let _m = machine(false);
            let (_ic, pa) = device_10(Some(8), true, &[], |_| {});
            pa.pc.conf_write(pa.tag, 0x84, 6);
            let line = ": Cannot attach (5)\n";
            let before = testutil::printf_count(line);
            let (_dev, core) = attach(&pa);
            assert_eq!(testutil::printf_count(line), before + 1);
            assert!(core.is_none());
        }

        // Row 1502: a region past its BAR, a common region shorter than its 56 bytes of
        // registers and a notify region not aligned for its 16-bit doorbells each take the
        // C's `can't map <what> i/o space` path, and the attach fails (`EIO`).
        #[test]
        fn a_region_outside_its_bar_or_too_short_is_refused() {
            // (the capability word, its value, the line)
            for (reg, v, line) in [
                (0x48, 0x4000, "virtio0: can't map common i/o space\n"),
                (0x4c, 0x30, "virtio0: can't map common i/o space\n"),
                (0x64, 0x3001, "virtio0: can't map notify i/o space\n"),
            ] {
                let _m = machine(false);
                let (_ic, pa) = device_10(Some(8), true, &[], |_| {});
                pa.pc.conf_write(pa.tag, reg, v);
                let before = testutil::printf_count(line);
                let failed = testutil::printf_count(": Cannot attach (5)\n");
                let (_dev, core) = attach(&pa);
                assert_eq!(testutil::printf_count(line), before + 1, "{line}");
                assert_eq!(
                    testutil::printf_count(": Cannot attach (5)\n"),
                    failed + 1,
                    "{line}"
                );
                assert!(core.is_none(), "{line}");
            }
        }

        // The C's two endings of a function without a working child: no driver matched, or
        // its attach failed; the device is told FAILED either way.
        #[test]
        fn a_missing_or_failed_child_fails_the_device() {
            for (no_child, line) in [
                (true, "virtio0: no matching child driver; not configured\n"),
                (false, "virtio0: virtio configuration failed\n"),
            ] {
                let _m = machine(no_child);
                FAIL.store(!no_child, Ordering::Relaxed);
                let (ic, pa) = device_10(Some(8), true, &[], |_| {});
                let before = testutil::printf_count(line);
                let (_dev, core) = attached(&pa);
                assert_eq!(testutil::printf_count(line), before + 1);
                let status = core.bar_read::<u8>(1, COMMON_DEVICE_STATUS).unwrap();
                assert_eq!(
                    i32::from(status),
                    VIRTIO_CONFIG_DEVICE_STATUS_ACK
                        | VIRTIO_CONFIG_DEVICE_STATUS_DRIVER
                        | VIRTIO_CONFIG_DEVICE_STATUS_FAILED
                );
                assert_eq!(ic.names(), [] as [(&str, i32); 0]);
            }
        }

        // A 0.9 function (1af4:1000, revision 0; its kind in the subsystem id): BAR 0's I/O
        // header, the 32-bit features, the ring's page number, the doorbell at 16, the device
        // configuration after the 20-byte header.
        #[test]
        fn a_legacy_function_uses_bar_0() {
            let _m = machine(false);
            let mut fake = FakeChipset::new();
            fake.add(0, 3, 0, pci_id_code(0x1af4, 0x1000), 0x0200_0000)
                .bar(0, 0x100, PCI_MAPREG_TYPE_IO, 0xc000);
            set_regs(&mut fake, &[(PCI_SUBSYS_ID_REG, 0x0001_1af4)]);
            let f = frames(|b| {
                put(
                    b,
                    VIRTIO_CONFIG_DEVICE_FEATURES,
                    &((1u32 << 28) | 1).to_le_bytes(),
                );
                put(b, VIRTIO_CONFIG_QUEUE_SIZE, &8u16.to_le_bytes());
                put(b, 20, &0xdead_beefu32.to_le_bytes());
            });
            fake.ranges
                .push((PciSpace::Io, 0xc000, f.as_usize() as u64, 0x1000));
            let (ic, pa) = host(fake, false, pci_id_code(0x1af4, 0x1000), 0x0200_0000);
            let line = "virtio0: irq 1\n";
            let before = testutil::printf_count(line);
            let (dev, core) = attached(&pa);
            assert_eq!(testutil::printf_count(line), before + 1);
            assert!(!core.version_1);
            assert_eq!(ic.names(), [("tvc0", IPL_BIO | IPL_MPSAFE)]);
            let Some(f) = *FEATURES.lock().unwrap() else {
                panic!("not negotiated");
            };
            assert_eq!((f.active, f.indirect, f.version_1), (1 << 28, true, false));
            assert_eq!(
                core.bar_read::<u32>(0, VIRTIO_CONFIG_GUEST_FEATURES),
                Some(1 << 28)
            );
            // ACK | DRIVER | DRIVER_OK: 0.9 has no FEATURES_OK.
            assert_eq!(core.bar_read::<u8>(0, VIRTIO_CONFIG_DEVICE_STATUS), Some(7));
            assert_eq!(core.bar_read::<u16>(0, VIRTIO_CONFIG_QUEUE_SELECT), Some(1));
            assert_ne!(
                core.bar_read::<u32>(0, VIRTIO_CONFIG_QUEUE_ADDRESS),
                Some(0)
            );
            let t = virtio_pci_transport(&dev);
            t.kick(1);
            assert_eq!(core.bar_read::<u16>(0, VIRTIO_CONFIG_QUEUE_NOTIFY), Some(1));
            assert_eq!(t.read_config_4(0), 0xdead_beef);
            let past = "virtio0: device config access of 4 bytes at 0xec outside its region\n";
            let p0 = testutil::printf_count(past);
            assert_eq!(t.read_config_4(0xec), u32::MAX, "BAR 0 ends at 0x100");
            assert_eq!(testutil::printf_count(past), p0 + 1);
        }
    }
}
/* </TESTS> */

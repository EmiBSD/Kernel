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
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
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
//! The virtio MMIO transport: `virtio* at fdt?`, the `virtio,mmio` nodes of a device tree
//! (QEMU `virt` has 32 of them), legacy (version 1) and modern (version 2) register layouts,
//! a native driver that implements the core's [`VirtioTransport`] for the child it finds.
//!
//! Upstream: sys/dev/fdt/virtio_mmio.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/virtio_mmio.rs@e8249449d905
//!
//! XXX: Before being used on big endian arches, the access to config registers needs to be
//! reviewed/fixed. The non-device specific registers are PCI-endian while the device specific
//! registers are native endian.
//!
//! ## Deviations
//! - A node whose registers are not a virtio device (wrong magic, unknown version) gives its
//!   mapping back before the attach returns, and so does a node with no device behind it
//!   (device id 0, most of QEMU's 32 nodes); the C returns with the registers mapped
//!   (docs/OPENBSD_BUGS.md, row 1506). The lines printed are the C's.
//! - The registers are mapped as `bus_space_map` maps them, the whole pages that hold `reg`,
//!   so a `reg` shorter than the 0x100 bytes of registers reads them inside its page, as the
//!   C. A `reg` whose page ends before the registers do (it starts in the last 0x100 bytes
//!   of a page and is shorter than they are) is answered `": no register data\n"` with
//!   nothing mapped, where the C reads the registers past its mapping (row 1512).
//! - A device configuration access past the mapping (the end of `reg`'s last page) or not
//!   aligned for its width reads all ones and drops a write, with one line; the C reaches
//!   past the mapping (row 1510).
//! - A device id of 2^31 or more is named "Unknown"; the C hands mmio's `uint32_t` to
//!   `virtio_device_string(int)`, which indexes its table with the negative value (row 1511,
//!   fixed by the lookup's type).
//! - A failed mapping of the registers (a `reg` the node's bus cannot translate, a window
//!   past the end of the address space, a mapping the kernel cannot make) is answered
//!   `": can't map registers\n"` and the attach returns with nothing mapped, the line and
//!   the give-up of the fdt drivers whose `bus_space_map` fails (amliic.c); the C panics
//!   (row 1507).
//! - A version 2 (modern) device negotiates as virtio 1.0 asks and as virtio_pci does for
//!   its 1.0 devices: both feature words, `VERSION_1` (and `ACCESS_PLATFORM`) offered,
//!   `FEATURES_OK` set and checked, `"<xname>: Feature negotiation failed\n"` and `FAILED`
//!   when the device refuses; the C reads and writes feature word 0 only and never sets
//!   `FEATURES_OK`, so a modern device runs with no feature applied (row 1508). Its
//!   `setup_queue` of a queue with no ring (address 0) writes `QUEUE_READY` 0; the C writes
//!   1 (row 1509).
//! - The DMA tag is asked of the node's offer ([`FdtArgs::dmat`]) once a device was found
//!   (the C copies `fa_dmat` first; an offer makes its tag when asked, and most nodes have no
//!   device), and a node whose offer made none is answered `"<xname>: no DMA tag\n"`; the
//!   C's buses always have one (a boot of the kernel always does).
//! - The detach disestablishes the interrupt; the registers are unmapped when the transport's
//!   last handle goes. An interrupt controller that keeps a disestablished handler (agintc,
//!   ampintc) keeps the transport, and so the mapping, with it: bounded by one device.
//! - The interrupt's name, the transport's xname, is leaked (the controller keeps a
//!   `&'static str`; the C hands it `sc_dev.dv_xname`, which lives in the softc).
//!
//! ## Redesign
//! - LZ's `struct virtio_mmio_softc` began with the C's `struct virtio_softc` and was cast
//!   back from it (`msc`), with `struct virtio_ops` a table of functions over that softc and
//!   `struct virtio_mmio_attach_args` a cast of the child's arguments to reach the node. Here
//!   the node's softc ([`VirtioMmio`]) holds the transport ([`VirtioMmioCore`], counted)
//!   once the attach found a device; the child gets it as a `Box<dyn VirtioTransport>`
//!   ([`VirtioArgs::transport`]), each `virtio_mmio_ops` entry the method of the same name
//!   (`intr_establish` the trait's default, the C's `ENXIO`). The node is the core's.
//! - `sc_iot`/`sc_ioh`/`sc_iosize`: one owned `Mmio<VirtioMmioRegs>` over the pages that
//!   hold `reg` (`bus_space_map`'s window, translated by the node's bus and mapped by
//!   `km::map_device`), the registers typed `Reg` constants of a 0x100-byte block (an access
//!   past it does not compile), the device configuration read past them at `0x100 + off`,
//!   checked against the window.
//! - The interrupt's argument is the transport itself (an `AnyArc` of the core), run by
//!   [`virtio_mmio_vec_intr`]; `sc_ih` is an `IntrHandle` under the core's lock, taken by the
//!   detach.
//! - `virtio_cd` is the core's [`VIRTIO_UNITS`], shared with virtio_pci's driver, so the unit
//!   numbers run on across the two attachments as the C's.
//! - Cost against the C: every register access is one volatile access, as the C's; the kick
//!   takes no lock; the interrupt reads and acks the status as the C, plus one set-once load;
//!   the mutexes (`child`, `ih`) are taken at attach, detach and the barrier only. No spl
//!   transition is added.

use alloc::boxed::Box;

use hal::cpu::intr::{IPL_NONE, InIrq};
use hal::dev::dma::DmaMemory;
use hal::dev::mmio::{DevCache, Mmio, MmioWord, Reg, RegBlock};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::arm64::fdt::{Fdt, FdtArgs};
use crate::dev::arm64::intr::{
    IntrHandle, arm_intr_disestablish_fdt, arm_intr_establish_fdt, intr_barrier_target,
    intr_barrier_wait,
};
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::bus_dma::{DmaRef, DmaTag};
use crate::dev::device::{
    Aux, CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::OF_is_compatible;
use crate::dev::pv::virtio::{
    AllOnes, Attached, ChildRef, ChildState, Features, QueueSetup, VIRTIO_CF_NO_EVENT_IDX,
    VIRTIO_CF_NO_INDIRECT, VIRTIO_DEBUG, VIRTIO_UNITS, VirtioArgs, VirtioFeatureName,
    VirtioTransport, virtio_child_found, virtio_device_string, virtio_log_features,
};
use crate::dev::pv::virtioreg::{
    VIRTIO_CONFIG_DEVICE_STATUS_ACK, VIRTIO_CONFIG_DEVICE_STATUS_DRIVER,
    VIRTIO_CONFIG_DEVICE_STATUS_FAILED, VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK,
    VIRTIO_CONFIG_DEVICE_STATUS_RESET, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_ANY_LAYOUT,
    VIRTIO_F_NOTIFY_ON_EMPTY, VIRTIO_F_RING_EVENT_IDX, VIRTIO_F_RING_INDIRECT_DESC,
    VIRTIO_F_VERSION_1, VIRTIO_PAGE_SIZE,
};

/// `VIRTIO_MMIO_MAGIC`: "virt" in little-endian order.
pub const VIRTIO_MMIO_MAGIC: u32 =
    b'v' as u32 | (b'i' as u32) << 8 | (b'r' as u32) << 16 | (b't' as u32) << 24;

/// `VIRTIO_MMIO_CONFIG`: the device configuration's offset, the end of the transport's
/// registers.
pub const VIRTIO_MMIO_CONFIG: usize = 0x100;

/// The transport's registers, `[0, VIRTIO_MMIO_CONFIG)` of the node's `reg`.
pub struct VirtioMmioRegs;

impl RegBlock for VirtioMmioRegs {
    const SIZE: usize = VIRTIO_MMIO_CONFIG;
}

/// `VIRTIO_MMIO_MAGIC_VALUE`.
pub const VIRTIO_MMIO_MAGIC_VALUE: Reg<VirtioMmioRegs, u32> = Reg::new(0x000);
/// `VIRTIO_MMIO_VERSION`.
pub const VIRTIO_MMIO_VERSION: Reg<VirtioMmioRegs, u32> = Reg::new(0x004);
/// `VIRTIO_MMIO_DEVICE_ID`.
pub const VIRTIO_MMIO_DEVICE_ID: Reg<VirtioMmioRegs, u32> = Reg::new(0x008);
/// `VIRTIO_MMIO_VENDOR_ID`.
pub const VIRTIO_MMIO_VENDOR_ID: Reg<VirtioMmioRegs, u32> = Reg::new(0x00c);
/// `VIRTIO_MMIO_HOST_FEATURES`.
pub const VIRTIO_MMIO_HOST_FEATURES: Reg<VirtioMmioRegs, u32> = Reg::new(0x010);
/// `VIRTIO_MMIO_HOST_FEATURES_SEL`.
pub const VIRTIO_MMIO_HOST_FEATURES_SEL: Reg<VirtioMmioRegs, u32> = Reg::new(0x014);
/// `VIRTIO_MMIO_GUEST_FEATURES`.
pub const VIRTIO_MMIO_GUEST_FEATURES: Reg<VirtioMmioRegs, u32> = Reg::new(0x020);
/// `VIRTIO_MMIO_GUEST_FEATURES_SEL`.
pub const VIRTIO_MMIO_GUEST_FEATURES_SEL: Reg<VirtioMmioRegs, u32> = Reg::new(0x024);
/// `VIRTIO_MMIO_GUEST_PAGE_SIZE`.
pub const VIRTIO_MMIO_GUEST_PAGE_SIZE: Reg<VirtioMmioRegs, u32> = Reg::new(0x028);
/// `VIRTIO_MMIO_QUEUE_SEL`.
pub const VIRTIO_MMIO_QUEUE_SEL: Reg<VirtioMmioRegs, u32> = Reg::new(0x030);
/// `VIRTIO_MMIO_QUEUE_NUM_MAX`.
pub const VIRTIO_MMIO_QUEUE_NUM_MAX: Reg<VirtioMmioRegs, u32> = Reg::new(0x034);
/// `VIRTIO_MMIO_QUEUE_NUM`.
pub const VIRTIO_MMIO_QUEUE_NUM: Reg<VirtioMmioRegs, u32> = Reg::new(0x038);
/// `VIRTIO_MMIO_QUEUE_ALIGN`.
pub const VIRTIO_MMIO_QUEUE_ALIGN: Reg<VirtioMmioRegs, u32> = Reg::new(0x03c);
/// `VIRTIO_MMIO_QUEUE_PFN`.
pub const VIRTIO_MMIO_QUEUE_PFN: Reg<VirtioMmioRegs, u32> = Reg::new(0x040);
/// `VIRTIO_MMIO_QUEUE_READY`.
pub const VIRTIO_MMIO_QUEUE_READY: Reg<VirtioMmioRegs, u32> = Reg::new(0x044);
/// `VIRTIO_MMIO_QUEUE_NOTIFY`.
pub const VIRTIO_MMIO_QUEUE_NOTIFY: Reg<VirtioMmioRegs, u32> = Reg::new(0x050);
/// `VIRTIO_MMIO_INTERRUPT_STATUS`.
pub const VIRTIO_MMIO_INTERRUPT_STATUS: Reg<VirtioMmioRegs, u32> = Reg::new(0x060);
/// `VIRTIO_MMIO_INTERRUPT_ACK`.
pub const VIRTIO_MMIO_INTERRUPT_ACK: Reg<VirtioMmioRegs, u32> = Reg::new(0x064);
/// `VIRTIO_MMIO_STATUS`.
pub const VIRTIO_MMIO_STATUS: Reg<VirtioMmioRegs, u32> = Reg::new(0x070);
/// `VIRTIO_MMIO_QUEUE_DESC_LOW`.
pub const VIRTIO_MMIO_QUEUE_DESC_LOW: Reg<VirtioMmioRegs, u32> = Reg::new(0x080);
/// `VIRTIO_MMIO_QUEUE_DESC_HIGH`.
pub const VIRTIO_MMIO_QUEUE_DESC_HIGH: Reg<VirtioMmioRegs, u32> = Reg::new(0x084);
/// `VIRTIO_MMIO_QUEUE_AVAIL_LOW`.
pub const VIRTIO_MMIO_QUEUE_AVAIL_LOW: Reg<VirtioMmioRegs, u32> = Reg::new(0x090);
/// `VIRTIO_MMIO_QUEUE_AVAIL_HIGH`.
pub const VIRTIO_MMIO_QUEUE_AVAIL_HIGH: Reg<VirtioMmioRegs, u32> = Reg::new(0x094);
/// `VIRTIO_MMIO_QUEUE_USED_LOW`.
pub const VIRTIO_MMIO_QUEUE_USED_LOW: Reg<VirtioMmioRegs, u32> = Reg::new(0x0a0);
/// `VIRTIO_MMIO_QUEUE_USED_HIGH`.
pub const VIRTIO_MMIO_QUEUE_USED_HIGH: Reg<VirtioMmioRegs, u32> = Reg::new(0x0a4);

/// `VIRTIO_MMIO_INT_VRING`: a queue has used buffers.
pub const VIRTIO_MMIO_INT_VRING: u32 = 1 << 0;
/// `VIRTIO_MMIO_INT_CONFIG`: the device configuration changed.
pub const VIRTIO_MMIO_INT_CONFIG: u32 = 1 << 1;

/// The node's registers mapped (`sc_ioh`, `sc_iosize`), unmapped whole, once, when the
/// transport goes.
struct Regs(Option<Mmio<VirtioMmioRegs>>);

impl Regs {
    /// The mapping; present from the attach until the drop.
    fn get(&self) -> &Mmio<VirtioMmioRegs> {
        match &self.0 {
            Some(m) => m,
            None => kpanic(format_args!(
                "virtio_mmio: registers used after their unmap"
            )),
        }
    }
}

impl Drop for Regs {
    fn drop(&mut self) {
        if let Some(m) = self.0.take() {
            crate::vm::km::unmap_device(m);
        }
    }
}

/// `struct virtio_mmio_softc` once the attach found a device: the transport a child holds
/// (counted: the softc, the child's `Box<dyn VirtioTransport>` and the interrupt's record).
pub struct VirtioMmioCore {
    /// `sc_dev.dv_xname`.
    xname: [u8; 16],
    /// The transport's own `cf_flags`.
    flags: i32,
    /// `vma_fa->fa_node`: the node, for the interrupt.
    node: i32,
    /// `sc_version`: 1 (legacy) or 2.
    version: u32,
    /// `sc_ioh`.
    regs: Regs,
    /// `sc_dmat`.
    dmat: DmaRef,
    /// `sc_child` and `sc_ipl`.
    child: Mutexed<ChildState>,
    /// `sc_vqs`, `sc_nvqs`, `sc_config_change`: what the child handed `attach_finish`.
    attached: OnceStatic<Attached>,
    /// `sc_ih`: the node's interrupt, once established.
    ih: Mutexed<Option<IntrHandle>>,
}

impl VirtioMmioCore {
    /// `sc_dev.dv_xname`.
    fn xname(&self) -> &str {
        let n = self
            .xname
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.xname.len());
        core::str::from_utf8(&self.xname[..n]).unwrap_or("virtio")
    }

    /// `bus_space_read_4` of a register.
    fn read(&self, r: Reg<VirtioMmioRegs, u32>) -> u32 {
        self.regs.get().read(r)
    }

    /// `bus_space_write_4` of a register.
    fn write(&self, r: Reg<VirtioMmioRegs, u32>, v: u32) {
        self.regs.get().write(r, v);
    }

    /// The offset in the mapping of a `size`-byte device configuration access at `off`, when
    /// it lies inside the node's registers and is aligned for its width.
    fn devcfg_at(&self, off: usize, size: usize) -> Option<usize> {
        let at = VIRTIO_MMIO_CONFIG.checked_add(off)?;
        let end = at.checked_add(size)?;
        (end <= self.regs.get().len() && at.is_multiple_of(size)).then_some(at)
    }

    /// A device configuration read; all ones and one line past the registers (row 1510).
    fn devcfg_read<T: MmioWord + AllOnes>(&self, off: usize) -> T {
        if let Some(at) = self.devcfg_at(off, size_of::<T>()) {
            self.regs.get().read_at::<T>(at)
        } else {
            self.devcfg_refused(off, size_of::<T>());
            T::ALL_ONES
        }
    }

    /// A device configuration write; dropped with one line past the registers.
    fn devcfg_write<T: MmioWord>(&self, off: usize, v: T) {
        match self.devcfg_at(off, size_of::<T>()) {
            Some(at) => self.regs.get().write_at::<T>(at, v),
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

    /// `virtio_mmio_read_queue_size`.
    fn read_queue_size(&self, idx: u16) -> u16 {
        self.write(VIRTIO_MMIO_QUEUE_SEL, u32::from(idx));
        self.read(VIRTIO_MMIO_QUEUE_NUM_MAX) as u16
    }

    /// `virtio_mmio_setup_queue`: the queue's size, then version 1's page number of the
    /// ring, or version 2's three addresses and `QUEUE_READY`: 1 for a ring, 0 for a queue
    /// with no ring (address 0), which the C also told ready (row 1509).
    fn setup_queue(&self, q: &QueueSetup) {
        self.write(VIRTIO_MMIO_QUEUE_SEL, u32::from(q.index));
        self.write(VIRTIO_MMIO_QUEUE_NUM, self.read(VIRTIO_MMIO_QUEUE_NUM_MAX));
        if self.version == 1 {
            self.write(VIRTIO_MMIO_QUEUE_ALIGN, PAGE_SIZE as u32);
            self.write(
                VIRTIO_MMIO_QUEUE_PFN,
                (q.addr / VIRTIO_PAGE_SIZE as u64) as u32,
            );
        } else {
            let avail = q.addr + u64::from(q.avail_off);
            let used = q.addr + u64::from(q.used_off);
            self.write(VIRTIO_MMIO_QUEUE_DESC_LOW, q.addr as u32);
            self.write(VIRTIO_MMIO_QUEUE_DESC_HIGH, (q.addr >> 32) as u32);
            self.write(VIRTIO_MMIO_QUEUE_AVAIL_LOW, avail as u32);
            self.write(VIRTIO_MMIO_QUEUE_AVAIL_HIGH, (avail >> 32) as u32);
            self.write(VIRTIO_MMIO_QUEUE_USED_LOW, used as u32);
            self.write(VIRTIO_MMIO_QUEUE_USED_HIGH, (used >> 32) as u32);
            self.write(VIRTIO_MMIO_QUEUE_READY, u32::from(q.addr != 0));
        }
    }

    /// `virtio_mmio_get_status`.
    fn get_status(&self) -> i32 {
        self.read(VIRTIO_MMIO_STATUS) as i32
    }

    /// `virtio_mmio_set_status`: or `status` into the device status; 0 resets the device and
    /// waits for it.
    fn set_status(&self, status: i32) {
        if status == VIRTIO_CONFIG_DEVICE_STATUS_RESET {
            self.write(VIRTIO_MMIO_STATUS, 0);
            while self.read(VIRTIO_MMIO_STATUS) != 0 {
                core::hint::spin_loop(); // CPU_BUSY_CYCLE()
            }
        } else {
            let old = self.read(VIRTIO_MMIO_STATUS);
            self.write(VIRTIO_MMIO_STATUS, status as u32 | old);
        }
    }

    /// `virtio_mmio_negotiate_features` with `sc_driver_features` = `driver`: version 1's
    /// feature word 0, or version 2's virtio 1.0 handshake ([`Self::negotiate_features_10`];
    /// the C negotiates word 0 on both, row 1508).
    fn negotiate_features(
        &self,
        mut driver: u64,
        names: Option<&[VirtioFeatureName]>,
    ) -> Result<Features, Errno> {
        let child_flags = self.child.lock().child().map_or(0, |c| c.row().flags());

        // We enable indirect descriptors by default. They can be switched off by setting bit 1
        // in the driver flags, see config(8).
        if self.flags & VIRTIO_CF_NO_INDIRECT == 0 && child_flags & VIRTIO_CF_NO_INDIRECT == 0 {
            driver |= VIRTIO_F_RING_INDIRECT_DESC;
        } else if names.is_some() {
            printf(format_args!("RingIndirectDesc disabled by UKC\n"));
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

        driver |= VIRTIO_F_ANY_LAYOUT;
        if self.version != 1 {
            return self.negotiate_features_10(driver, names);
        }

        self.write(VIRTIO_MMIO_HOST_FEATURES_SEL, 0);
        let host = u64::from(self.read(VIRTIO_MMIO_HOST_FEATURES));
        let negotiated = host & driver;
        if VIRTIO_DEBUG > 0
            && let Some(names) = names
        {
            virtio_log_features(host, negotiated, names);
        }
        self.write(VIRTIO_MMIO_GUEST_FEATURES_SEL, 0);
        self.write(VIRTIO_MMIO_GUEST_FEATURES, negotiated as u32);
        Ok(Features {
            active: negotiated,
            indirect: negotiated & VIRTIO_F_RING_INDIRECT_DESC != 0,
            version_1: false,
        })
    }

    /// Version 2's virtio 1.0 negotiation (virtio 1.0, 3.1.1 and 4.2.3.1; virtio_pci's
    /// `virtio_pci_negotiate_features_10` over mmio's registers): both feature words read
    /// and written through their selectors, `VERSION_1` offered, `FEATURES_OK` set and read
    /// back. A device that clears it, or does not offer `VERSION_1`, is told `FAILED` and the
    /// child's attach fails, as virtio_pci's (row 1508).
    fn negotiate_features_10(
        &self,
        mut driver: u64,
        names: Option<&[VirtioFeatureName]>,
    ) -> Result<Features, Errno> {
        driver |= VIRTIO_F_VERSION_1;
        // As virtio_pci's: accepted when offered, since every DMA goes through the tag.
        driver |= VIRTIO_F_ACCESS_PLATFORM;
        // notify on empty is 0.9 only
        driver &= !VIRTIO_F_NOTIFY_ON_EMPTY;
        self.write(VIRTIO_MMIO_HOST_FEATURES_SEL, 0);
        let mut host = u64::from(self.read(VIRTIO_MMIO_HOST_FEATURES));
        self.write(VIRTIO_MMIO_HOST_FEATURES_SEL, 1);
        host |= u64::from(self.read(VIRTIO_MMIO_HOST_FEATURES)) << 32;

        let negotiated = host & driver;
        if VIRTIO_DEBUG > 0
            && let Some(names) = names
        {
            virtio_log_features(host, negotiated, names);
        }
        self.write(VIRTIO_MMIO_GUEST_FEATURES_SEL, 0);
        self.write(VIRTIO_MMIO_GUEST_FEATURES, negotiated as u32);
        self.write(VIRTIO_MMIO_GUEST_FEATURES_SEL, 1);
        self.write(VIRTIO_MMIO_GUEST_FEATURES, (negotiated >> 32) as u32);
        self.set_status(VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK);

        if self.get_status() & VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK == 0 {
            printf(format_args!(
                "{}: Feature negotiation failed\n",
                self.xname()
            ));
            self.write(
                VIRTIO_MMIO_STATUS,
                VIRTIO_CONFIG_DEVICE_STATUS_FAILED as u32,
            );
            return Err(Errno::ENXIO);
        }

        if negotiated & VIRTIO_F_VERSION_1 == 0 {
            if VIRTIO_DEBUG > 0 {
                printf(format_args!(
                    "virtio_mmio_negotiate_features_10: Host rejected Version_1\n"
                ));
            }
            self.write(
                VIRTIO_MMIO_STATUS,
                VIRTIO_CONFIG_DEVICE_STATUS_FAILED as u32,
            );
            return Err(Errno::EINVAL);
        }
        Ok(Features {
            active: negotiated,
            indirect: negotiated & VIRTIO_F_RING_INDIRECT_DESC != 0,
            version_1: true,
        })
    }

    /// `virtio_mmio_intr`: check and ack the interrupt, then the configuration change and the
    /// queues it names. Also the transport's `poll_intr`, as the C's ops table.
    fn intr(&self) -> i32 {
        let isr = self.read(VIRTIO_MMIO_INTERRUPT_STATUS);
        self.write(VIRTIO_MMIO_INTERRUPT_ACK, isr);
        let Some(a) = self.attached.get() else {
            return 0;
        };
        let mut r = 0;
        if isr & VIRTIO_MMIO_INT_CONFIG != 0 {
            r = a.config_change();
        }
        if isr & VIRTIO_MMIO_INT_VRING != 0 {
            r |= a.check_vqs();
        }
        r
    }

    /// `virtio_mmio_intr_barrier`: the interrupt's handler has returned. The CPU to wait for
    /// is asked under the handle's lock, and waited for outside it.
    fn intr_barrier(&self) {
        let target = self.ih.lock().map(intr_barrier_target);
        if let Some(t) = target {
            intr_barrier_wait(t);
        }
    }
}

/// `struct virtio_mmio_softc` as the node holds it: the transport once the attach found a
/// device, taken by the detach.
pub struct VirtioMmio {
    /// The transport, `None` before the attach found a device.
    core: Mutexed<Option<MArc<VirtioMmioCore>>>,
}

impl VirtioMmio {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: Mutexed::new(IPL_NONE, None),
        }
    }

    /// The transport, once the attach found a device.
    pub fn core(&self) -> Option<MArc<VirtioMmioCore>> {
        self.core.lock().clone()
    }
}

impl Default for VirtioMmio {
    fn default() -> Self {
        Self::new()
    }
}

/// virtio(4)'s FDT attachment (`virtio_mmio_ca`), with the `cfdriver` it shares with
/// virtio_pci (`virtio_cd`, [`VIRTIO_UNITS`]).
pub struct VirtioMmioDriver;

/// virtio(4) at fdt.
pub static VIRTIO_MMIO: Typed<VirtioMmioDriver> = Typed::NEW;

/// The child's handle on the transport ([`VirtioArgs::transport`]).
struct MmioHandle(MArc<VirtioMmioCore>);

/// `virtio_mmio_match`: a `virtio,mmio` node.
pub fn virtio_mmio_match(fa: &FdtArgs) -> i32 {
    i32::from(OF_is_compatible(fa.node, b"virtio,mmio"))
}

/// `virtio_mmio_attach` with the node's DMA tag (`faa->fa_dmat`, [`FdtArgs::dmat`]), asked
/// for once a device was found: an offer makes a tag when asked, and most of QEMU's 32 nodes
/// have no device.
pub fn virtio_mmio_attach(
    dev: &DevRef,
    sc: &VirtioMmio,
    fa: &FdtArgs,
    dmat: impl FnOnce() -> Option<DmaRef>,
) {
    let Some(reg) = fa.reg().first() else {
        printf(format_args!(": no register data\n"));
        return;
    };

    // `bus_space_map` of `reg` maps the whole pages that hold it, and the C reads its 0x100
    // bytes of registers and the device configuration after them inside those pages whatever
    // `reg`'s size: the mapping is that page-rounded window (row 1512).
    let Ok(pa) = fa.bus.translate(reg.addr, reg.size) else {
        printf(format_args!(": can't map registers\n"));
        return;
    };
    let window = usize::try_from(reg.size)
        .ok()
        .and_then(|size| pa.as_usize().checked_add(size.max(1)))
        .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
        .map(|end| end - pa.as_usize());
    let Some(window) = window else {
        printf(format_args!(": can't map registers\n"));
        return;
    };
    if window < VIRTIO_MMIO_CONFIG {
        // The registers would run past the node's last page, where the C reads unmapped
        // space: refused as a node without registers (row 1512).
        printf(format_args!(": no register data\n"));
        return;
    }
    let Ok(m) = crate::vm::km::map_device::<VirtioMmioRegs>(pa, window, DevCache::Device) else {
        printf(format_args!(": can't map registers\n"));
        return;
    };
    let regs = Regs(Some(m));

    let magic = regs.get().read(VIRTIO_MMIO_MAGIC_VALUE);
    if magic != VIRTIO_MMIO_MAGIC {
        printf(format_args!(
            ": wrong magic value 0x{magic:08x}; giving up\n"
        ));
        return;
    }

    let version = regs.get().read(VIRTIO_MMIO_VERSION);
    if !(1..=2).contains(&version) {
        printf(format_args!(
            ": unknown version 0x{version:02x}; giving up\n"
        ));
        return;
    }

    let id = regs.get().read(VIRTIO_MMIO_DEVICE_ID);
    printf(format_args!(
        ": Virtio {} Device",
        virtio_device_string(id as i32)
    ));

    printf(format_args!("\n"));

    // No device connected.
    if id == 0 {
        return;
    }

    let Some(dmat) = dmat() else {
        printf(format_args!("{}: no DMA tag\n", dev.xname()));
        return;
    };

    if version == 1 {
        regs.get()
            .write(VIRTIO_MMIO_GUEST_PAGE_SIZE, PAGE_SIZE as u32);
    }

    let core = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        VirtioMmioCore {
            xname: *dev.xname_bytes(),
            flags: dev.row().flags(),
            node: fa.node,
            version,
            regs,
            dmat,
            child: Mutexed::new(IPL_NONE, ChildState::Vacant),
            attached: OnceStatic::new(),
            ih: Mutexed::new(IPL_NONE, None),
        },
    );
    let Some(core) = core else {
        kpanic(format_args!("virtio_mmio_attach: out of memory"));
    };

    // virtio_device_reset
    core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_RESET);
    core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_ACK);
    core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_DRIVER);

    *sc.core.lock() = Some(core.clone());

    let args = VirtioArgs {
        devid: id as i32,
        nintr: 1,
        transport: virtio_mmio_transport,
    };
    config_found(dev, &Aux::Typed(&args), None);
    let child = core.child.lock().clone();
    if !virtio_child_found(core.xname(), &child) {
        // fail:
        core.set_status(VIRTIO_CONFIG_DEVICE_STATUS_FAILED);
    }
}

/// [`VirtioArgs::transport`]: the transport of `parent`, a virtio_mmio node the attach
/// found a device at, for its child. `panic(9)` for any other node.
fn virtio_mmio_transport(parent: &DevRef) -> Box<dyn VirtioTransport> {
    let core = parent
        .softc()
        .downcast_ref::<VirtioMmio>()
        .and_then(VirtioMmio::core);
    match core {
        Some(core) => Box::new(MmioHandle(core)),
        None => kpanic(format_args!(
            "virtio: {} is not a virtio_mmio transport",
            parent.xname()
        )),
    }
}

/// `virtio_mmio_attach_finish`: the node's interrupt at the child's level, named after the
/// transport.
fn virtio_mmio_attach_finish(core: &MArc<VirtioMmioCore>) -> Result<(), Errno> {
    let ipl = core.child.lock().ipl();
    let ih = MBox::new(M_DEVBUF, M_NOWAIT, core.xname).and_then(|name| {
        let name: &'static [u8; 16] = MBox::leak(name);
        let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        let name = core::str::from_utf8(&name[..n]).unwrap_or("virtio");
        arm_intr_establish_fdt(
            core.node,
            ipl,
            IntrHandler::Shared(virtio_mmio_vec_intr, MArc::erase(core.clone())),
            name,
        )
    });
    let Some(ih) = ih else {
        printf(format_args!(
            "{}: couldn't establish interrupt\n",
            core.xname()
        ));
        return Err(Errno::EIO);
    };
    *core.ih.lock() = Some(ih);
    Ok(())
}

/// `virtio_mmio_detach`: the child first (its error returned, as the C), then the
/// interrupt; the registers go with the transport's last handle.
pub fn virtio_mmio_detach(sc: &VirtioMmio, flags: i32) -> Result<(), Errno> {
    let Some(core) = sc.core() else {
        return Ok(());
    };
    let child = core.child.lock().child().cloned();
    if let Some(child) = child {
        config_detach(child, flags)?;
    }
    let ih = core.ih.lock().take();
    if let Some(ih) = ih {
        arm_intr_disestablish_fdt(ih);
    }
    *sc.core.lock() = None;
    Ok(())
}

/// The interrupt's handler: its transport's [`VirtioMmioCore::intr`].
fn virtio_mmio_vec_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<VirtioMmioCore>()
        .map_or(0, VirtioMmioCore::intr)
}

impl VirtioTransport for MmioHandle {
    /// `virtio_mmio_kick`.
    #[inline]
    fn kick(&self, index: u16) {
        self.0.write(VIRTIO_MMIO_QUEUE_NOTIFY, u32::from(index));
    }
    /// `virtio_mmio_read_device_config_1`.
    fn read_config_1(&self, off: usize) -> u8 {
        self.0.devcfg_read::<u8>(off)
    }
    /// `virtio_mmio_read_device_config_2`.
    fn read_config_2(&self, off: usize) -> u16 {
        self.0.devcfg_read::<u16>(off)
    }
    /// `virtio_mmio_read_device_config_4`.
    fn read_config_4(&self, off: usize) -> u32 {
        self.0.devcfg_read::<u32>(off)
    }
    /// `virtio_mmio_read_device_config_8`: the high word, then the low one.
    fn read_config_8(&self, off: usize) -> u64 {
        let hi = u64::from(self.0.devcfg_read::<u32>(off + 4));
        (hi << 32) | u64::from(self.0.devcfg_read::<u32>(off))
    }
    /// `virtio_mmio_write_device_config_1`.
    fn write_config_1(&self, off: usize, v: u8) {
        self.0.devcfg_write::<u8>(off, v);
    }
    /// `virtio_mmio_write_device_config_2`.
    fn write_config_2(&self, off: usize, v: u16) {
        self.0.devcfg_write::<u16>(off, v);
    }
    /// `virtio_mmio_write_device_config_4`.
    fn write_config_4(&self, off: usize, v: u32) {
        self.0.devcfg_write::<u32>(off, v);
    }
    /// `virtio_mmio_write_device_config_8`: the low word, then the high one.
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
    /// `virtio_mmio_setup_intrs`: one interrupt for everything; nothing to route.
    fn setup_intrs(&self) {}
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
    /// `sc_vqs`, `sc_nvqs` and `sc_config_change` from the child, then the interrupt.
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
        virtio_mmio_attach_finish(&self.0)
    }
    /// The ops table's `poll_intr`: `virtio_mmio_intr`.
    fn poll_intr(&self) -> i32 {
        self.0.intr()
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

impl Driver for VirtioMmioDriver {
    const NAME: &'static [u8] = b"virtio";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Fdt;
    type Softc = VirtioMmio;
    fn units() -> &'static UnitTable {
        &VIRTIO_UNITS
    }
    fn softc(_id: &Ident<'_>) -> VirtioMmio {
        VirtioMmio::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        virtio_mmio_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &VirtioMmio, fa: &FdtArgs) {
        virtio_mmio_attach(dev, sc, fa, || fa.dmat());
    }
    fn detach(_dev: &DevRef, sc: &VirtioMmio, flags: i32) -> Result<(), Errno> {
        virtio_mmio_detach(sc, flags)
    }
    fn activate(_dev: &DevRef, _sc: &VirtioMmio, _act: i32) -> Option<Result<(), Errno>> {
        None
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The transport over a node of a test tree whose `reg` is host frames standing for the
    // registers, attached at the root of a test machine with a recording child (`tvc`): the
    // match, the attach's failure lines (no `reg`, no DMA tag, wrong magic, unknown version,
    // no device), version 1 and version 2 end to end (the status sequence, the guest page
    // size, feature word 0, the queue registers of each layout), the interrupt's status and
    // ack with the configuration change and the queues, the doorbell, the device
    // configuration window (row 1510), `intr_establish`'s `ENXIO`, a missing child, the
    // detach. No controller serves a test tree's node, so the interrupt is never established
    // here (the C's line for it is checked); its handler is run directly.

    use core::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex as StdMutex, MutexGuard};
    use std::vec::Vec;

    use hal::cpu::intr::IPL_BIO;
    use sysdefs::base::types::{Paddr, Vaddr};

    use super::*;
    use crate::dev::arm64::fdt::FdtBus;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::{add_row, row_loc, setup_root};
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::device::FSTATE_STAR;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, TreeGuard, install};
    use crate::dev::pv::virtio::{VecWork, Virtio, VirtioChild, Virtqueue, virtio_attach_finish};
    use crate::testutil;

    /// The DMA tag the test root's attach hands the transport (`fa_dmat`).
    static DMAT: StdMutex<Option<DmaRef>> = StdMutex::new(None);

    /// The test root: virtio_mmio's probe and attach with the test's DMA tag in place of the
    /// offer's (the one line of `Driver::attach` it stands for).
    struct TMmio;

    static TMMIO: Typed<TMmio> = Typed::NEW;

    impl Driver for TMmio {
        const NAME: &'static [u8] = b"virtio";
        const CLASS: Devclass = DV_DULL;
        type Bus = Fdt;
        type Softc = VirtioMmio;
        fn units() -> &'static UnitTable {
            &VIRTIO_UNITS
        }
        fn softc(_id: &Ident<'_>) -> VirtioMmio {
            VirtioMmio::new()
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
            virtio_mmio_match(fa)
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &VirtioMmio, fa: &FdtArgs) {
            virtio_mmio_attach(dev, sc, fa, || *DMAT.lock().unwrap());
        }
        fn detach(_dev: &DevRef, sc: &VirtioMmio, flags: i32) -> Result<(), Errno> {
            virtio_mmio_detach(sc, flags)
        }
    }

    /// The child's knob: fail its attach.
    static FAIL: AtomicBool = AtomicBool::new(false);
    /// What its attach got: the features and `virtio_attach_finish`'s result.
    static FEATURES: StdMutex<Option<Features>> = StdMutex::new(None);
    static FINISH: StdMutex<Option<Result<(), Errno>>> = StdMutex::new(None);

    /// The test child's state: the queues' indices its handlers saw (-1: a configuration
    /// change), and its queues.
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
            assert!(t.claim(dev, IPL_BIO));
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

    /// The node's registers: a page of host memory filled by `fill`, its address.
    fn frames(fill: impl FnOnce(&mut [u8])) -> u64 {
        #[repr(C, align(4096))]
        struct DevPage([u8; 0x1000]);
        let mut p = std::boxed::Box::new(DevPage([0; 0x1000]));
        fill(&mut p.0);
        std::boxed::Box::into_raw(p).expose_provenance() as u64
    }

    /// `v` written little-endian at `off` of `b`.
    fn put(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Registers of a `version` device of type `id`: the magic, feature word 0 (bit 28,
    /// indirect descriptors, and bit 0), queues of 8, the configuration's words at 0x10.
    fn device(version: u32, id: u32) -> u64 {
        frames(|b| {
            put(b, VIRTIO_MMIO_MAGIC_VALUE.offset(), VIRTIO_MMIO_MAGIC);
            put(b, VIRTIO_MMIO_VERSION.offset(), version);
            put(b, VIRTIO_MMIO_DEVICE_ID.offset(), id);
            put(b, VIRTIO_MMIO_HOST_FEATURES.offset(), (1 << 28) | 1);
            put(b, VIRTIO_MMIO_QUEUE_NUM_MAX.offset(), 8);
            put(b, 0x110, 0xdead_beef);
            put(b, 0x114, 0x0123_4567);
        })
    }

    /// The test machine: `virtio0 at root` over the transport with a fake DMA tag (none when
    /// `no_dmat`), `tvc* at virtio?` unless `no_child`, the page system for the mapping, and
    /// a tree whose `/virtio_mmio@a000000` has `reg` at `addr`, 0x200 bytes (none when `addr`
    /// is 0).
    fn machine(
        no_child: bool,
        no_dmat: bool,
        addr: u64,
    ) -> (MutexGuard<'static, ()>, TreeGuard, FdtArgs) {
        machine_reg(no_child, no_dmat, addr, 0x200)
    }

    /// [`machine`] with a `reg` of `size` bytes.
    fn machine_reg(
        no_child: bool,
        no_dmat: bool,
        addr: u64,
        size: u32,
    ) -> (MutexGuard<'static, ()>, TreeGuard, FdtArgs) {
        let mem = setup_root(&TMMIO);
        testutil::pages_install_held(&mem, 4 << 20);
        testutil::kernel_maps_install();
        if !no_child {
            add_row(row_loc(&TCHILD, &[0], &[], 0, FSTATE_STAR, 0));
        }
        let dmat: Option<DmaRef> = if no_dmat {
            None
        } else {
            Some(std::boxed::Box::leak(std::boxed::Box::new(
                FakeDmaTag::make(),
            )))
        };
        *DMAT.lock().unwrap() = dmat;
        FAIL.store(false, Ordering::Relaxed);
        *FEATURES.lock().unwrap() = None;
        *FINISH.lock().unwrap() = None;
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"virtio_mmio@a000000");
        b.prop(b"compatible", b"virtio,mmio\0");
        if addr != 0 {
            b.prop_cells(b"reg", &[(addr >> 32) as u32, addr as u32, 0, size]);
        }
        b.end();
        b.begin(b"other@0");
        b.prop(b"compatible", b"arm,pl031\0");
        b.end();
        b.end();
        let t = install(b.finish());
        let fa = FdtArgs::of_node(
            OF_finddevice(b"/virtio_mmio@a000000"),
            &FdtBus::root(),
            2,
            2,
        );
        (mem, t, fa)
    }

    /// `virtio0` over `fa`: its node, and its transport when the attach found a device.
    fn attach(fa: &FdtArgs) -> (DevRef, Option<MArc<VirtioMmioCore>>) {
        let Some(dev) = config_rootfound(b"virtio", &Aux::Typed(fa)) else {
            panic!("virtio0");
        };
        let core = dev
            .softc()
            .downcast_ref::<VirtioMmio>()
            .and_then(VirtioMmio::core);
        (dev, core)
    }

    /// `virtio0` over `fa`, with a device: its node and transport.
    fn attached(fa: &FdtArgs) -> (DevRef, MArc<VirtioMmioCore>) {
        match attach(fa) {
            (dev, Some(core)) => (dev, core),
            (_, None) => panic!("virtio0 found no device"),
        }
    }

    /// The child's state.
    fn child_state(core: &VirtioMmioCore) -> MArc<TState> {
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

    /// The frame the kernel pmap maps at `va`, if any.
    fn extract(va: Vaddr) -> Option<usize> {
        hal::vm::pmap::kernel().extract(va).map(Paddr::as_usize)
    }

    /// The page after `w`: where the device window puts the next mapping once `w` is taken.
    fn after(w: Vaddr) -> Vaddr {
        Vaddr::new(w.as_usize() + PAGE_SIZE)
    }

    #[test]
    fn only_virtio_mmio_nodes_match() {
        let (_m, _t, fa) = machine(true, false, 0);
        assert_eq!(virtio_mmio_match(&fa), 1);
        let other = FdtArgs::of_node(OF_finddevice(b"/other@0"), &FdtBus::root(), 2, 2);
        assert_eq!(virtio_mmio_match(&other), 0);
    }

    // The C's lines of a node that is not a usable device; no transport is kept, and the
    // registers, mapped at the device window's next page, are unmapped before the attach
    // returns (row 1506: the C keeps them mapped).
    #[test]
    fn the_attach_gives_up_with_the_c_s_lines() {
        for (version, id, magic, no_dmat, no_reg, line) in [
            (1, 2, true, false, true, ": no register data\n"),
            (1, 2, true, true, false, "virtio0: no DMA tag\n"),
            (
                1,
                2,
                false,
                false,
                false,
                ": wrong magic value 0x00000000; giving up\n",
            ),
            (
                3,
                2,
                true,
                false,
                false,
                ": unknown version 0x03; giving up\n",
            ),
            (
                0,
                2,
                true,
                false,
                false,
                ": unknown version 0x00; giving up\n",
            ),
            (1, 0, true, false, false, ": Virtio Unknown (0) Device\n"),
        ] {
            let addr = if no_reg {
                0
            } else if magic {
                device(version, id)
            } else {
                frames(|_| {})
            };
            let (_m, _t, fa) = machine(false, no_dmat, addr);
            let before = testutil::printf_count(line);
            let w = crate::vm::km::device_window_next();
            let (_dev, core) = attach(&fa);
            assert_eq!(testutil::printf_count(line), before + 1, "{line}");
            assert!(core.is_none(), "{line}");
            assert!(FEATURES.lock().unwrap().is_none(), "no child attached");
            // The registers' page was the window's next (none without `reg`), and no longer
            // maps anything.
            let next = crate::vm::km::device_window_next();
            let pages = if no_reg { 1 } else { 2 };
            assert_eq!(next.as_usize(), w.as_usize() + pages * PAGE_SIZE, "{line}");
            assert_eq!(extract(after(w)), None, "{line}: unmapped");
        }
    }

    // Version 1 end to end: the guest page size, the status sequence up to the interrupt the
    // test tree cannot give (the C's line, `EIO` to the child), feature word 0, the legacy
    // queue registers, the doorbell, the interrupt's status and ack, the configuration window,
    // the barrier with nothing established, and the detach.
    #[test]
    fn a_version_1_device_attaches() {
        let frame = device(1, 2);
        let (_m, _t, fa) = machine(false, false, frame);
        let line = "virtio0: couldn't establish interrupt\n";
        let before = testutil::printf_count(line);
        let found = ": Virtio Block Device\n";
        let f0 = testutil::printf_count(found);
        let w = crate::vm::km::device_window_next();
        let (dev, core) = attached(&fa);
        assert_eq!(
            extract(after(w)),
            Some(frame as usize),
            "the registers' page"
        );
        assert_eq!(testutil::printf_count(found), f0 + 1);
        assert_eq!(testutil::printf_count(line), before + 1);
        assert_eq!(*FINISH.lock().unwrap(), Some(Err(Errno::EIO)));
        assert_eq!(core.version, 1);
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_PAGE_SIZE), PAGE_SIZE as u32);
        // RESET, ACK, DRIVER; DRIVER_OK never came.
        assert_eq!(core.get_status(), 3);
        let Some(f) = *FEATURES.lock().unwrap() else {
            panic!("not negotiated");
        };
        assert_eq!((f.active, f.indirect, f.version_1), (1 << 28, true, false));
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_FEATURES), 1 << 28);
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_FEATURES_SEL), 0);
        assert!(core.ih.lock().is_none());

        let t = virtio_mmio_transport(&dev);
        assert_eq!(t.read_queue_size(1), 8);
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_SEL), 1);
        t.setup_queue(&QueueSetup {
            index: 0,
            num: 8,
            addr: 0x12_3000,
            avail_off: 0x80,
            used_off: 0x1000,
            vector: None,
        });
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_SEL), 0);
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_NUM), 8);
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_ALIGN), PAGE_SIZE as u32);
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_PFN), 0x123);
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_READY), 0, "version 2's only");
        t.kick(1);
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_NOTIFY), 1);

        // The interrupt: both causes, then the queues alone (backwards, as virtio_check_vqs).
        let st = child_state(&core);
        assert_eq!(st.vqs.lock().unwrap().len(), 2);
        let rec = MArc::erase(core.clone());
        core.write(VIRTIO_MMIO_INTERRUPT_STATUS, 3);
        assert_eq!(virtio_mmio_vec_intr(&rec, &InIrq::host()), 7);
        assert_eq!(core.read(VIRTIO_MMIO_INTERRUPT_ACK), 3);
        assert_eq!(seen(&st), [-1, 1, 0]);
        core.write(VIRTIO_MMIO_INTERRUPT_STATUS, VIRTIO_MMIO_INT_VRING);
        assert_eq!(t.poll_intr(), 1);
        assert_eq!(core.read(VIRTIO_MMIO_INTERRUPT_ACK), VIRTIO_MMIO_INT_VRING);
        assert_eq!(seen(&st), [1, 0]);
        core.write(VIRTIO_MMIO_INTERRUPT_STATUS, 0);
        assert_eq!(t.poll_intr(), 0);
        assert_eq!(seen(&st), [] as [i32; 0]);

        // The device configuration after the registers, up to the end of `reg`'s page (the
        // window `bus_space_map` maps), row 1510 past it.
        assert_eq!(t.read_config_4(0x10), 0xdead_beef);
        assert_eq!(t.read_config_8(0x10), 0x0123_4567_dead_beef);
        t.write_config_8(0x20, 0x1122_3344_5566_7788);
        assert_eq!(t.read_config_8(0x20), 0x1122_3344_5566_7788);
        t.write_config_2(0xfe, 0x1234);
        assert_eq!(t.read_config_2(0xfe), 0x1234);
        t.write_config_1(0xff, 0x56);
        assert_eq!(t.read_config_1(0xff), 0x56);
        t.write_config_4(0x400, 0x7777_8888);
        assert_eq!(
            t.read_config_4(0x400),
            0x7777_8888,
            "past reg, inside its page"
        );
        assert_eq!(t.read_config_4(0xefc), 0);
        let past = "virtio0: device config access of 4 bytes at 0xf00 outside its region\n";
        let p0 = testutil::printf_count(past);
        assert_eq!(t.read_config_4(0xf00), u32::MAX);
        t.write_config_4(0xf00, 0);
        assert_eq!(testutil::printf_count(past), p0 + 2);
        assert_eq!(t.read_config_2(1), u16::MAX, "unaligned");

        let va = VirtioArgs {
            devid: 2,
            nintr: 1,
            transport: virtio_mmio_transport,
        };
        assert_eq!(
            t.intr_establish(&va, 0, None, VecWork::Queue(0)),
            Err(Errno::ENXIO)
        );
        t.intr_barrier();
        drop(t);

        let Some(sc) = dev.softc().downcast_ref::<VirtioMmio>() else {
            panic!("virtio0's softc");
        };
        assert_eq!(virtio_mmio_detach(sc, 0), Ok(()));
        assert!(sc.core().is_none());
        // The registers stay mapped while a handle lives, and go with the last one.
        assert_eq!(extract(after(w)), Some(frame as usize));
        drop(rec);
        drop(core);
        assert_eq!(extract(after(w)), None, "unmapped with the last handle");
    }

    // A `reg` shorter than the 0x100 bytes of registers: the C maps its page and reads them
    // there, and so does the transport; a `reg` whose page ends before the registers do is
    // refused as a node without registers (row 1512), with nothing mapped.
    #[test]
    fn a_short_reg_maps_its_page() {
        let frame = device(1, 2);
        {
            let (_m, _t, fa) = machine_reg(false, false, frame, 0x10);
            let (_dev, core) = attached(&fa);
            assert_eq!(core.version, 1);
            assert_eq!(core.read(VIRTIO_MMIO_DEVICE_ID), 2);
            assert_eq!(core.regs.get().len(), PAGE_SIZE);
        }

        let (_m, _t, fa) = machine_reg(false, false, frame + 0xf80, 0x10);
        let line = ": no register data\n";
        let before = testutil::printf_count(line);
        let w = crate::vm::km::device_window_next();
        let (_dev, core) = attach(&fa);
        assert!(core.is_none());
        assert_eq!(testutil::printf_count(line), before + 1);
        assert_eq!(
            crate::vm::km::device_window_next(),
            after(w),
            "nothing mapped"
        );
    }

    // A `reg` the node's bus cannot translate (a parent without `ranges`) and one whose
    // window runs past the address space: the C's `bus_space_map` fails and it panics; the
    // transport answers `": can't map registers\n"`, maps nothing and keeps no transport
    // (row 1507).
    #[test]
    fn a_failed_map_is_answered_not_a_panic() {
        let line = ": can't map registers\n";
        {
            let (_m, _t, fa) = machine(false, false, device(1, 2));
            let nobus = FdtBus::child(&FdtBus::root(), OF_finddevice(b"/other@0"), 2, 2);
            let fa = FdtArgs::of_node(fa.node, &nobus, 2, 2);
            let before = testutil::printf_count(line);
            let w = crate::vm::km::device_window_next();
            let (_dev, core) = attach(&fa);
            assert!(core.is_none());
            assert_eq!(testutil::printf_count(line), before + 1);
            assert_eq!(
                crate::vm::km::device_window_next(),
                after(w),
                "nothing mapped"
            );
        }

        let (_m, _t, fa) = machine(false, false, 0xffff_ffff_ffff_ff00);
        let before = testutil::printf_count(line);
        let w = crate::vm::km::device_window_next();
        let (_dev, core) = attach(&fa);
        assert!(core.is_none());
        assert_eq!(testutil::printf_count(line), before + 1);
        assert_eq!(
            crate::vm::km::device_window_next(),
            after(w),
            "nothing mapped"
        );
    }

    // A device id of 2^31 or more: the C passes mmio's `uint32_t` to
    // `virtio_device_string(int)`, which indexes its table with the negative value; the
    // kernel's lookup names it "Unknown" (row 1511).
    #[test]
    fn a_high_device_id_is_unknown() {
        let frame = device(1, 0x8000_0000);
        let (_m, _t, fa) = machine(true, false, frame);
        let line = ": Virtio Unknown Device\n";
        let before = testutil::printf_count(line);
        let (_dev, _core) = attach(&fa);
        assert_eq!(testutil::printf_count(line), before + 1);
    }

    // Version 2: no guest page size; virtio 1.0's negotiation (row 1508: the C wrote word 0
    // only and never `FEATURES_OK`); the queue's three addresses, high and low words, and
    // `QUEUE_READY` 1, and 0 for a queue with no ring (row 1509: the C wrote 1). The fake
    // registers have one feature word, so the device offers `(1 << 28) | 1` in both: word 1's
    // bit 0 is `VERSION_1`.
    #[test]
    fn a_version_2_device_writes_the_ring_addresses() {
        let (_m, _t, fa) = machine(false, false, device(2, 1));
        let (dev, core) = attached(&fa);
        assert_eq!(core.version, 2);
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_PAGE_SIZE), 0);
        let Some(f) = *FEATURES.lock().unwrap() else {
            panic!("not negotiated");
        };
        assert_eq!(
            (f.active, f.indirect, f.version_1),
            ((1 << 28) | VIRTIO_F_VERSION_1, true, true)
        );
        // Word 1 last: `VERSION_1`'s bit.
        assert_eq!(core.read(VIRTIO_MMIO_HOST_FEATURES_SEL), 1);
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_FEATURES_SEL), 1);
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_FEATURES), 1);
        // RESET, ACK, DRIVER, FEATURES_OK; DRIVER_OK never came (no interrupt).
        assert_eq!(
            core.get_status(),
            VIRTIO_CONFIG_DEVICE_STATUS_ACK
                | VIRTIO_CONFIG_DEVICE_STATUS_DRIVER
                | VIRTIO_CONFIG_DEVICE_STATUS_FEATURES_OK
        );
        let t = virtio_mmio_transport(&dev);
        t.setup_queue(&QueueSetup {
            index: 1,
            num: 8,
            addr: 0x1_2345_6000,
            avail_off: 0x80,
            used_off: 0x1000,
            vector: None,
        });
        assert_eq!(
            [
                core.read(VIRTIO_MMIO_QUEUE_SEL),
                core.read(VIRTIO_MMIO_QUEUE_NUM),
                core.read(VIRTIO_MMIO_QUEUE_DESC_LOW),
                core.read(VIRTIO_MMIO_QUEUE_DESC_HIGH),
                core.read(VIRTIO_MMIO_QUEUE_AVAIL_LOW),
                core.read(VIRTIO_MMIO_QUEUE_AVAIL_HIGH),
                core.read(VIRTIO_MMIO_QUEUE_USED_LOW),
                core.read(VIRTIO_MMIO_QUEUE_USED_HIGH),
                core.read(VIRTIO_MMIO_QUEUE_READY),
                core.read(VIRTIO_MMIO_QUEUE_PFN),
            ],
            [1, 8, 0x2345_6000, 1, 0x2345_6080, 1, 0x2345_7000, 1, 1, 0]
        );
        core.write(VIRTIO_MMIO_QUEUE_READY, 0);
        t.setup_queue(&QueueSetup {
            index: 1,
            num: 8,
            addr: 0,
            avail_off: 0x80,
            used_off: 0x1000,
            vector: None,
        });
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_DESC_LOW), 0);
        core.write(VIRTIO_MMIO_QUEUE_READY, 1);
        t.setup_queue(&QueueSetup {
            index: 1,
            num: 8,
            addr: 0,
            avail_off: 0x80,
            used_off: 0x1000,
            vector: None,
        });
        assert_eq!(core.read(VIRTIO_MMIO_QUEUE_READY), 0, "no ring, not ready");
    }

    // A version 2 device that does not offer `VERSION_1`: told `FAILED`, `EINVAL` to the
    // child, as virtio_pci's 1.0 path. A version 1 device is not asked for it: word 0 only.
    #[test]
    fn a_version_2_device_without_version_1_is_failed() {
        {
            let (_m, _t, fa) = machine(true, false, device(2, 1));
            let (_dev, core) = attached(&fa);
            core.write(VIRTIO_MMIO_HOST_FEATURES, 1 << 28);
            core.write(VIRTIO_MMIO_STATUS, 0);
            assert!(matches!(
                core.negotiate_features(0, None),
                Err(Errno::EINVAL)
            ));
            assert_eq!(core.get_status(), VIRTIO_CONFIG_DEVICE_STATUS_FAILED);
            assert_eq!(core.read(VIRTIO_MMIO_GUEST_FEATURES_SEL), 1);
        }

        let (_m, _t, fa) = machine(true, false, device(1, 1));
        let (_dev, core) = attached(&fa);
        core.write(VIRTIO_MMIO_HOST_FEATURES, 1 << 28);
        core.write(VIRTIO_MMIO_STATUS, 0);
        let Ok(f) = core.negotiate_features(0, None) else {
            panic!("version 1 refused");
        };
        assert_eq!((f.active, f.version_1), (1 << 28, false));
        assert_eq!(core.get_status(), 0, "no FEATURES_OK on version 1");
        assert_eq!(core.read(VIRTIO_MMIO_GUEST_FEATURES_SEL), 0);
    }

    // The C's two endings of a device without a working child: no driver matched, or its
    // attach failed; the device is told FAILED either way.
    #[test]
    fn a_missing_or_failed_child_fails_the_device() {
        for (no_child, line) in [
            (true, "virtio0: no matching child driver; not configured\n"),
            (false, "virtio0: virtio configuration failed\n"),
        ] {
            let (_m, _t, fa) = machine(no_child, false, device(1, 4));
            FAIL.store(!no_child, Ordering::Relaxed);
            let before = testutil::printf_count(line);
            let (_dev, core) = attached(&fa);
            assert_eq!(testutil::printf_count(line), before + 1);
            assert_eq!(
                core.get_status(),
                VIRTIO_CONFIG_DEVICE_STATUS_ACK
                    | VIRTIO_CONFIG_DEVICE_STATUS_DRIVER
                    | VIRTIO_CONFIG_DEVICE_STATUS_FAILED
            );
        }
    }
}
/* </TESTS> */

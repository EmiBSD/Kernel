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
 * Copyright (c) 2014 David Gwynne <dlg@openbsd.org>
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
//! `nvme* at pci?`: the PCI front of nvme(4): maps the register BAR, establishes the
//! interrupt (MSI-X, else MSI, else INTx) and attaches the controller
//! (`kernel::dev::ic::nvme`).
//!
//! Upstream: sys/dev/pci/nvme_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/nvme_pci.rs@e8249449d905
//!
//! ## Deviations
//! - The registers of a controller whose attach failed after the core was made stay mapped
//!   with the core (the C's `bus_space_unmap` at `unmap:`): the core is kept for the
//!   kernel's life once the controller may have been told of its memory (`nvme_attach`'s
//!   second stage). The interrupt is disestablished as the C's. A failure before the core
//!   (an invalid mapping, a page size, the first disable, the first allocations) unmaps them
//!   as the C does.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every function)
//!   is refused with `"no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, as xhci(4)'s
//!   and ppb(4)'s, until N10): elsewhere the establish fails as the C's does.
//! - `nvme_pci_activate` of a function whose attach never made a core activates the
//!   children alone (the C would shut down a controller it never set up).
//!
//! ## Redesign
//! - LZ's `NvmePciSoftc` (the machine-independent softc embedded first and cast back from
//!   the device, `psc_pc` a `Cell`) -> [`NvmePci`], the softc of a native [`Driver`]: the
//!   core (`MArc<Nvme>`) the attach publishes once it exists, the chipset set once, the
//!   interrupt's cookie under a lock. The interrupt handler gets the softc's counted handle
//!   (`IntrHandler::Shared`) and reads the core from it, so an interrupt before the core
//!   exists is "not mine" (docs/OPENBSD_BUGS.md 1303).
//! - bio(4)'s entry is [`nvme_pci_bioctl`], a function of the device that finds the core in
//!   this softc (the registry keeps a `fn(&DevRef, ..)`, mpi(4)'s shape).
//! - nvme.c's `nvme_cd` (`"nvme"`, `DV_DULL`) is this driver's identity: the only
//!   `cfattach` of nvme in the arm64 kernel is this one.

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::{IPL_BIO, InIrq};
use hal::mem::malloc::MArc;
#[cfg(target_arch = "aarch64")]
use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_detach_children};
#[cfg(target_arch = "aarch64")]
use crate::dev::device::M_DEVBUF;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
use crate::dev::ic::nvme::{Nvme, NvmeRegs, Regs, nvme_activate, nvme_attach};
#[cfg(target_arch = "aarch64")]
use crate::dev::ic::nvme::{nvme_intr, nvme_intr_intx};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci_map::pci_mapreg_type;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_APPLE_NVME1, PCI_PRODUCT_APPLE_NVME2, PCI_PRODUCT_APPLE_NVME3, PCI_VENDOR_APPLE,
};
use crate::dev::pci::pcireg::{
    PCI_CLASS_MASS_STORAGE, PCI_SUBCLASS_MASS_STORAGE_NVM, pci_class, pci_interface, pci_product,
    pci_subclass, pci_vendor,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{Pci, PciArgs, PciChipsetRef, PciEstablished, Pcireg};
use crate::vm::km;

/// `NVME_PCI_BAR`: the register BAR.
pub const NVME_PCI_BAR: i32 = 0x10;
/// `NVME_PCI_INTERFACE`: the NVM Express programming interface.
pub const NVME_PCI_INTERFACE: u32 = 0x02;

/// `struct nvme_pci_softc`.
pub struct NvmePci {
    /// `psc_nvme`: the controller's core, once the attach made it.
    core: OnceStatic<MArc<Nvme>>,
    /// `psc_pc`.
    pc: OnceStatic<PciChipsetRef>,
    /// `sc_ih`: interrupt vectoring.
    ih: Mutexed<Option<PciEstablished>>,
}

impl NvmePci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            pc: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The controller's core, once the attach made it.
    pub fn core(&self) -> Option<&MArc<Nvme>> {
        self.core.get()
    }
}

impl Default for NvmePci {
    fn default() -> Self {
        Self::new()
    }
}

/// nvme(4)'s `cfattach` (`nvme_pci_ca`) and `cfdriver` (nvme.c's `nvme_cd`).
pub struct NvmePciDriver;

/// nvme(4).
pub static NVME_PCI: Typed<NvmePciDriver> = Typed::NEW;

/// `nvme_cd.cd_devs`.
static NVME_UNITS: UnitTable = UnitTable::new();

/// Whether a function with class register `class` and ID register `id` is an NVMe
/// controller: the NVM Express class, or one of Apple's controllers.
pub fn nvme_pci_is_nvme(class: Pcireg, id: Pcireg) -> bool {
    if pci_class(class) == PCI_CLASS_MASS_STORAGE
        && pci_subclass(class) == PCI_SUBCLASS_MASS_STORAGE_NVM
        && pci_interface(class) == NVME_PCI_INTERFACE
    {
        return true;
    }

    pci_vendor(id) == PCI_VENDOR_APPLE
        && matches!(
            pci_product(id),
            PCI_PRODUCT_APPLE_NVME1 | PCI_PRODUCT_APPLE_NVME2 | PCI_PRODUCT_APPLE_NVME3
        )
}

/// `nvme_pci_match`.
pub fn nvme_pci_match(pa: &PciArgs) -> i32 {
    i32::from(nvme_pci_is_nvme(pa.class, pa.id))
}

/// The core of the softc behind `arg`, the interrupt's argument.
#[cfg(target_arch = "aarch64")]
fn nvme_pci_core(arg: &AnyArc) -> Option<&MArc<Nvme>> {
    arg.downcast_ref::<NvmePci>().and_then(NvmePci::core)
}

/// `nvme_intr` through the softc's counted handle (MSI-X and MSI).
#[cfg(target_arch = "aarch64")]
fn nvme_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    nvme_pci_core(arg).map_or(0, |sc| nvme_intr(sc))
}

/// `nvme_intr_intx` through the softc's counted handle.
#[cfg(target_arch = "aarch64")]
fn nvme_pci_intr_intx(arg: &AnyArc, _irq: &InIrq) -> i32 {
    nvme_pci_core(arg).map_or(0, |sc| nvme_intr_intx(sc))
}

/// The interrupt's name (`DEVNAME(sc)`), kept for good: an interrupt's name is `&'static`
/// (its event counter keeps it).
#[cfg(target_arch = "aarch64")]
fn nvme_pci_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("nvme"),
        None => "nvme",
    }
}

/// `pci_intr_establish(pa->pa_pc, ih, IPL_BIO, msi ? nvme_intr : nvme_intr_intx, sc,
/// DEVNAME(sc))`.
#[cfg(target_arch = "aarch64")]
fn nvme_pci_establish(
    dev: &DevRef,
    pc: PciChipsetRef,
    ih: PciIntr,
    msi: bool,
) -> Option<PciEstablished> {
    let func = if msi {
        nvme_pci_intr
    } else {
        nvme_pci_intr_intx
    };
    let h = IntrHandler::Shared(func, dev.softc().clone());
    pc.intr_establish(ih, IPL_BIO, None, h, nvme_pci_intrname(dev))
}

/// bio(4)'s entry for the controller: `nvme_bioctl` on the core of `dev`'s softc.
pub fn nvme_pci_bioctl(dev: &DevRef, cmd: u64, data: &mut [u8]) -> Result<(), Errno> {
    match dev
        .softc()
        .downcast_ref::<NvmePci>()
        .and_then(NvmePci::core)
    {
        Some(sc) => sc.bioctl(dev, cmd, data),
        None => Err(Errno::ENOTTY),
    }
}

/// `nvme_pci_attach`.
pub fn nvme_pci_attach(dev: &DevRef, psc: &NvmePci, pa: &PciArgs) {
    let pc = pa.pc;
    let _ = psc.pc.set(pc);

    printf(format_args!(": "));

    let maptype = pci_mapreg_type(pc, pa.tag, NVME_PCI_BAR);
    let Ok((regs, _size)) = nvme_pci_map(pa, maptype) else {
        printf(format_args!("unable to map registers\n"));
        return;
    };
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!("no DMA tag\n"));
        km::unmap_device(regs);
        return;
    };

    let (ih, msi) = match pc.intr_map_msix(pa, 0).or_else(|| pc.intr_map_msi(pa)) {
        Some(ih) => (Some(ih), true),
        None => (pc.intr_map(pa), false),
    };
    let Some(ih) = ih else {
        printf(format_args!("unable to map interrupt\n"));
        km::unmap_device(regs);
        return;
    };

    #[cfg(target_arch = "aarch64")]
    let cookie = nvme_pci_establish(dev, pc, ih, msi);
    #[cfg(not(target_arch = "aarch64"))]
    let cookie: Option<PciEstablished> = {
        let _ = msi;
        None
    };
    let Some(cookie) = cookie else {
        printf(format_args!("unable to establish interrupt\n"));
        km::unmap_device(regs);
        return;
    };
    *psc.ih.lock() = Some(cookie);

    printf(format_args!("{}, ", pc.intr_string(ih)));

    // Apple T2 requires 128-byte submission queue entries.
    let sqe_size =
        if pci_vendor(pa.id) == PCI_VENDOR_APPLE && pci_product(pa.id) == PCI_PRODUCT_APPLE_NVME3 {
            128
        } else {
            0
        };

    let regs = Regs::Hw(regs);
    if let Err(regs) = nvme_attach(dev, &psc.core, regs, dmat, sqe_size, nvme_pci_bioctl) {
        // error printed by nvme_attach()
        nvme_pci_disestablish(psc);
        if let Some(Regs::Hw(m)) = regs {
            km::unmap_device(m);
        }
    }
}

/// `pci_mapreg_map(pa, NVME_PCI_BAR, maptype, 0, ..)`: the registers and their size.
#[cfg(target_arch = "aarch64")]
fn nvme_pci_map(
    pa: &PciArgs,
    maptype: Pcireg,
) -> Result<(hal::dev::mmio::Mmio<NvmeRegs>, u64), Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        NVME_PCI_BAR,
        maptype,
        hal::dev::mmio::DevCache::Device,
        0,
    )
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn nvme_pci_map(
    _pa: &PciArgs,
    _maptype: Pcireg,
) -> Result<(hal::dev::mmio::Mmio<NvmeRegs>, u64), Errno> {
    Err(Errno::ENXIO)
}

/// `pci_intr_disestablish(pa->pa_pc, sc->sc_ih)`, once.
fn nvme_pci_disestablish(psc: &NvmePci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(e), Some(pc)) = (cookie, psc.pc.get()) {
        pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `nvme_pci_detach`.
pub fn nvme_pci_detach(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    config_detach_children(dev, flags)
}

/// `nvme_pci_activate`.
pub fn nvme_pci_activate(dev: &DevRef, psc: &NvmePci, act: i32) -> Result<(), Errno> {
    match psc.core() {
        Some(sc) => nvme_activate(sc, dev, act),
        None => config_activate_children(dev, act),
    }
}

impl Driver for NvmePciDriver {
    const NAME: &'static [u8] = b"nvme";
    const CLASS: Devclass = DV_DULL;
    type Bus = Pci;
    type Softc = NvmePci;
    fn units() -> &'static UnitTable {
        &NVME_UNITS
    }
    fn softc(_id: &Ident<'_>) -> NvmePci {
        NvmePci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        nvme_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &NvmePci, pa: &PciArgs) {
        nvme_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, _sc: &NvmePci, flags: i32) -> Result<(), Errno> {
        nvme_pci_detach(dev, flags)
    }
    fn activate(dev: &DevRef, sc: &NvmePci, act: i32) -> Option<Result<(), Errno>> {
        Some(nvme_pci_activate(dev, sc, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert;

    use super::*;

    #[test]
    fn matches_the_nvme_class_and_apple_controllers() {
        assert_eq!(NVME_PCI_BAR, 0x10);
        assert_eq!(NVME_PCI_INTERFACE, 0x02);
        // QEMU's nvme: 1b36:0010, class 01 08 02.
        assert!(nvme_pci_is_nvme(0x0108_0200, 0x0010_1b36));
        // AHCI (01 06 01) is not NVMe, nor an NVM device with another interface.
        assert!(!nvme_pci_is_nvme(0x0106_0100, 0x2922_8086));
        assert!(!nvme_pci_is_nvme(0x0108_0100, 0x0010_1b36));
        // Apple's controllers match by ID whatever their class.
        assert!(nvme_pci_is_nvme(0x0180_0000, 0x2005_106b));
        assert!(nvme_pci_is_nvme(0x0180_0000, 0x2001_106b));
        assert!(!nvme_pci_is_nvme(0x0180_0000, 0x2004_106b));
    }

    #[test]
    fn a_new_softc_has_no_core_and_no_interrupt() {
        let p = NvmePci::new();
        assert!(p.core().is_none());
        assert!(p.ih.lock().is_none());
        assert!(!p.pc.is_set());
    }
}
/* </TESTS> */

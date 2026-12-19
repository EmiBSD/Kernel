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
 * Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>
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
//! `sdhc* at pci?`: the PCI front of sdhc(4): it matches the SD host controller class (and
//! two Ricoh parts), applies the vendor fixups (TI, ENE, Ricoh, Genesys Logic GL9755),
//! establishes the interrupt (MSI, else INTx) and maps one standard register set per slot,
//! each handed to `sdhc_host_found` (`kernel::dev::sdmmc::sdhc`).
//!
//! Upstream: sys/dev/pci/sdhc_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/sdhc_pci.rs@e8249449d905
//!
//! ## Deviations
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every function)
//!   is refused with `": no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, as ahci(4)'s
//!   and nvme(4)'s fronts, until N10): elsewhere the establish fails as the C's does.
//! - The GL9755's clock hook skips host 0's clock register when there is no host 0 (the C
//!   writes through `sc_host[0]`, NULL when that slot failed); the controller has one slot.
//! - `sdhc_pci_activate` of a function whose attach never made the controller activates the
//!   children alone (the C's `sdhc_activate` walks no host then).
//! - The registers of a slot whose host fails stay mapped, as the C's (bug 1811,
//!   docs/OPENBSD_BUGS.md). The failed host is the attach's alone once unpublished, but its
//!   `MArc` pins it and has no `into_inner`, so the mapping cannot be moved out to
//!   `km::unmap_device` without a `hal` piece, or a placeholder `Regs` every register access
//!   would branch on. On arm64 the mapping comes from the device window first, where an unmap
//!   is only a `kremove` (the window is never given back); past it, the space stays taken.
//!
//! ## Redesign
//! - LZ's `SdhcPciSoftc` (the `struct sdhc_softc` embedded first and cast back from the
//!   device and from the GL9755's hook, the chipset, tag, id and capability masks in
//!   `Cell`s) -> [`SdhcPci`], the softc of a native [`Driver`]: the controller (`MArc<Sdhc>`)
//!   the attach publishes once it exists, the chipset, tag and id set once, the interrupt's
//!   cookie under a lock. The capability masks and the controller flags the fixups set are
//!   the attach's locals ([`SdhcPciQuirks`]), handed to `Sdhc::new` and `sdhc_host_found`.
//! - The GL9755's `sc_bus_clock_pre` is the [`Gl9755`] front (`SdhcFront`), which holds the
//!   chipset and the tag it programs; every other controller gets `NoFront`.
//! - The interrupt handler gets the softc's counted handle (`IntrHandler::Shared`) and
//!   reads the controller from it, so an interrupt before the controller exists (the C
//!   establishes it before `sc_host` is allocated) is "not mine", as the C's walk of no host.
//! - sdhc.c's `sdhc_cd` (`"sdhc"`, `DV_DULL`) is this driver's identity: the only
//!   `cfattach` of sdhc in the arm64 kernel is this one.

use alloc::boxed::Box;

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::InIrq;
use hal::mem::malloc::MArc;
#[cfg(target_arch = "aarch64")]
use hal::mem::malloc::{M_NOWAIT, MBox};
#[cfg(target_arch = "aarch64")]
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::config_activate_children;
#[cfg(target_arch = "aarch64")]
use crate::dev::device::M_DEVBUF;
use crate::dev::device::{
    DV_DULL, DVACT_RESUME, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::OF_getpropbool;
use crate::dev::pci::pci_map::pci_mapreg_probe;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_ENE_SDCARD, PCI_PRODUCT_GENESYS_GL9755, PCI_PRODUCT_REALTEK_RTS5209,
    PCI_PRODUCT_RICOH_R5U822, PCI_PRODUCT_RICOH_R5U823, PCI_PRODUCT_TI_PCI7XX1_FLASH,
    PCI_PRODUCT_TI_PCI7XX1_SD, PCI_VENDOR_ENE, PCI_VENDOR_GENESYS, PCI_VENDOR_REALTEK,
    PCI_VENDOR_RICOH, PCI_VENDOR_TI,
};
use crate::dev::pci::pcireg::{
    PCI_CLASS_SYSTEM, PCI_ID_REG, PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_TYPE_IO,
    PCI_SUBCLASS_SYSTEM_SDHC, pci_class, pci_interface, pci_product, pci_subclass, pci_vendor,
};
use crate::dev::pci::pcivar::{
    Pci, PciArgs, PciChipsetRef, PciEstablished, PciIntr, Pcireg, Pcitag,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::sdmmc::sdhc::sdhc_intr;
use crate::dev::sdmmc::sdhc::{sdhc_activate, sdhc_host_found, sdhc_write_2};
use crate::dev::sdmmc::sdhcreg::{
    SDHC_64BIT_DMA_SUPP, SDHC_CLOCK_CTL, SDHC_DDR50_SUPP, SDHC_PCI_BAR_END, SDHC_PCI_BAR_START,
    SDHC_PCI_INTERFACE_DMA,
};
use crate::dev::sdmmc::sdhcvar::{
    NoFront, Regs, SDHC_F_32BIT_ACCESS, SDHC_F_NOPWR0, Sdhc, SdhcFront, SdhcRegs,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::sdmmc::sdmmcvar::IPL_SDMMC;
use crate::time::clock::delay;

/// `SDHC_PCI_CONF_SLOT_INFO`: 8-bit PCI configuration register that tells us how many slots
/// there are and which BAR entry corresponds to the first slot.
pub const SDHC_PCI_CONF_SLOT_INFO: i32 = 0x40;

/* TI specific register */

/// `SDHC_PCI_GENERAL_CTL`.
pub const SDHC_PCI_GENERAL_CTL: i32 = 0x4c;
/// `MMC_SD_DIS`.
pub const MMC_SD_DIS: Pcireg = 0x02;

/* RICOH specific registers */

/// `SDHC_PCI_MODE_KEY`.
pub const SDHC_PCI_MODE_KEY: i32 = 0xf9;
/// `SDHC_PCI_MODE`.
pub const SDHC_PCI_MODE: i32 = 0x150;
/// `SDHC_PCI_MODE_SD20`.
pub const SDHC_PCI_MODE_SD20: u8 = 0x10;
/// `SDHC_PCI_BASE_FREQ_KEY`.
pub const SDHC_PCI_BASE_FREQ_KEY: i32 = 0xfc;
/// `SDHC_PCI_BASE_FREQ`.
pub const SDHC_PCI_BASE_FREQ: i32 = 0xe1;

/* Genesys Logic GL9755 */

/// `GL9755_PECONF`.
pub const GL9755_PECONF: i32 = 0x044;
/// `GL9755_PECONF_LFCLK`.
pub const GL9755_PECONF_LFCLK: Pcireg = 0x7 << 12;
/// `GL9755_PECONF_DMACLK`.
pub const GL9755_PECONF_DMACLK: Pcireg = 1 << 29;
/// `GL9755_PECONF_INVERT_CD`.
pub const GL9755_PECONF_INVERT_CD: Pcireg = 1 << 30;
/// `GL9755_PECONF_INVERT_WP`.
pub const GL9755_PECONF_INVERT_WP: Pcireg = 1 << 31;
/// `GL9755_PLL`.
pub const GL9755_PLL: i32 = 0x064;
/// `GL9755_PLL_LDIV_MASK`.
pub const GL9755_PLL_LDIV_MASK: Pcireg = 0x3ff;
/// `GL9755_PLL_LDIV_SHIFT`.
pub const GL9755_PLL_LDIV_SHIFT: u32 = 0;
/// `GL9755_PLL_PDIV_MASK`.
pub const GL9755_PLL_PDIV_MASK: Pcireg = 0x7 << 12;
/// `GL9755_PLL_PDIV_SHIFT`.
pub const GL9755_PLL_PDIV_SHIFT: u32 = 12;
/// `GL9755_PLL_DIR`.
pub const GL9755_PLL_DIR: Pcireg = 1 << 15;
/// `GL9755_PLL_SSC_STEP_MASK`.
pub const GL9755_PLL_SSC_STEP_MASK: Pcireg = 0x1f << 24;
/// `GL9755_PLL_SSC_STEP_SHIFT`.
pub const GL9755_PLL_SSC_STEP_SHIFT: u32 = 24;
/// `GL9755_PLL_SSC_EN`.
pub const GL9755_PLL_SSC_EN: Pcireg = 1 << 31;
/// `GL9755_PLLSSC`.
pub const GL9755_PLLSSC: i32 = 0x068;
/// `GL9755_PLLSSC_PPM_MASK`.
pub const GL9755_PLLSSC_PPM_MASK: Pcireg = 0xffff;
/// `GL9755_PLLSSC_PPM_SHIFT`.
pub const GL9755_PLLSSC_PPM_SHIFT: u32 = 0;
/// `GL9755_SERDES`.
pub const GL9755_SERDES: i32 = 0x070;
/// `GL9755_SERDES_SCP_DIS`.
pub const GL9755_SERDES_SCP_DIS: Pcireg = 1 << 19;
/// `GL9755_MISC`.
pub const GL9755_MISC: i32 = 0x078;
/// `GL9755_MISC_SSC_OFF`.
pub const GL9755_MISC_SSC_OFF: Pcireg = 1 << 26;
/// `GL9755_WT`.
pub const GL9755_WT: i32 = 0x800;
/// `GL9755_WT_EN`.
pub const GL9755_WT_EN: Pcireg = 1 << 0;

/// `struct sdhc_pci_softc` without the controller's state, which is the [`Sdhc`].
pub struct SdhcPci {
    /// `sc`: the controller, once the attach made it.
    core: OnceStatic<MArc<Sdhc>>,
    /// `sc_pc`, `sc_tag` and `sc_id`, set first by the attach.
    func: OnceStatic<PciFunc>,
    /// `sc_ih`: the interrupt's cookie, written once by the attach and never read (there is
    /// no detach), held so that an MSI's doorbell map, which the cookie owns and destroys
    /// when dropped, lives as long as the interrupt. A `Mutexed` and not a `OnceStatic`: the
    /// map is a `Box<dyn DmaMap>`, `Send` but not `Sync`, and the lock makes the slot `Sync`
    /// (xhci_pci's and nvme_pci's shape).
    ih: Mutexed<Option<PciEstablished>>,
}

/// The function a softc drives: `sc_pc`, `sc_tag`, `sc_id`.
#[derive(Clone, Copy)]
pub struct PciFunc {
    /// `sc_pc`.
    pub pc: PciChipsetRef,
    /// `sc_tag`.
    pub tag: Pcitag,
    /// `sc_id`.
    pub id: Pcireg,
}

impl SdhcPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            func: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The controller, once the attach made it.
    pub fn core(&self) -> Option<&MArc<Sdhc>> {
        self.core.get()
    }
}

impl Default for SdhcPci {
    fn default() -> Self {
        Self::new()
    }
}

/// What the vendor fixups decide before the controller is made: `sc.sc_flags`,
/// `sc_capmask`, `sc_capmask2` and `sc.sc_bus_clock_pre`.
pub struct SdhcPciQuirks {
    /// `SDHC_F_*` for the controller.
    pub flags: u32,
    /// `sc_capmask`: capability bits cleared.
    pub capmask: u32,
    /// `sc_capmask2`: second capability register bits cleared.
    pub capmask2: u32,
    /// The attachment's hooks.
    pub front: Box<dyn SdhcFront>,
}

/// The GL9755's hook (`sdhc_gl9755_bus_clock_pre`) with the function it programs.
pub struct Gl9755 {
    /// The function's chipset and tag.
    func: PciFunc,
}

/// sdhc(4)'s `cfattach` (`sdhc_pci_ca`) and `cfdriver` (sdhc.c's `sdhc_cd`).
pub struct SdhcPciDriver;

/// sdhc(4).
pub static SDHC_PCI: Typed<SdhcPciDriver> = Typed::NEW;

/// `sdhc_cd.cd_devs`.
static SDHC_UNITS: UnitTable = UnitTable::new();

/// `SDHC_PCI_NUM_SLOTS(info)`.
pub const fn sdhc_pci_num_slots(info: Pcireg) -> usize {
    (((info >> 4) & 0x7) + 1) as usize
}

/// `SDHC_PCI_FIRST_BAR(info)`.
pub const fn sdhc_pci_first_bar(info: Pcireg) -> i32 {
    (info & 0x7) as i32
}

/// `sdhc_pci_match` on the function's ID and class registers.
pub fn sdhc_pci_match(pa: &PciArgs) -> i32 {
    // The Realtek RTS5209 is supported by rtsx(4). Usually the device class for these is
    // UNDEFINED but there are RTS5209 devices which are advertising an SYSTEM/SDHC device
    // class in addition to a separate device advertising the UNDEFINED class. Such devices
    // are not compatible with sdhc(4), so ignore them.
    if pci_vendor(pa.id) == PCI_VENDOR_REALTEK && pci_product(pa.id) == PCI_PRODUCT_REALTEK_RTS5209
    {
        return 0;
    }

    if pci_class(pa.class) == PCI_CLASS_SYSTEM && pci_subclass(pa.class) == PCI_SUBCLASS_SYSTEM_SDHC
    {
        return 1;
    }

    i32::from(sdhc_pci_is_ricoh(pa.id))
}

/// One of the Ricoh controllers that `sdhc_ricohfix` bumps into the right mode.
fn sdhc_pci_is_ricoh(id: Pcireg) -> bool {
    pci_vendor(id) == PCI_VENDOR_RICOH
        && (pci_product(id) == PCI_PRODUCT_RICOH_R5U822
            || pci_product(id) == PCI_PRODUCT_RICOH_R5U823)
}

/// The vendor fixups of `sdhc_pci_attach`, in the C's order.
pub fn sdhc_pci_quirks(pa: &PciArgs, func: PciFunc) -> SdhcPciQuirks {
    let mut q = SdhcPciQuirks {
        flags: 0,
        capmask: 0,
        capmask2: 0,
        front: Box::new(NoFront),
    };

    // Some TI controllers needs special treatment.
    if pci_vendor(pa.id) == PCI_VENDOR_TI
        && pci_product(pa.id) == PCI_PRODUCT_TI_PCI7XX1_SD
        && pa.function == 4
    {
        sdhc_takecontroller(pa);
    }

    // ENE controllers break if set to 0V bus power.
    if pci_vendor(pa.id) == PCI_VENDOR_ENE && pci_product(pa.id) == PCI_PRODUCT_ENE_SDCARD {
        q.flags |= SDHC_F_NOPWR0;
    }

    // Some RICOH controllers need to be bumped into the right mode.
    if sdhc_pci_is_ricoh(pa.id) {
        sdhc_ricohfix(func);
    }

    // Genesys Logic controllers need special handling.
    if pci_vendor(pa.id) == PCI_VENDOR_GENESYS && pci_product(pa.id) == PCI_PRODUCT_GENESYS_GL9755 {
        sdhc_gl9755_init(func, &mut q);
    }
    q
}

/// `sdhc_intr` through the softc's counted handle; "not mine" before the controller exists.
#[cfg(target_arch = "aarch64")]
fn sdhc_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<SdhcPci>()
        .and_then(SdhcPci::core)
        .map_or(0, |sc| sdhc_intr(sc))
}

/// The interrupt's name (`sc->sc.sc_dev.dv_xname`), kept for good: an interrupt's name is
/// `&'static` (its event counter keeps it).
#[cfg(target_arch = "aarch64")]
fn sdhc_pci_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("sdhc"),
        None => "sdhc",
    }
}

/// `pci_intr_establish(pa->pa_pc, ih, IPL_SDMMC, sdhc_intr, sc, DEVNAME(sc))`.
#[cfg(target_arch = "aarch64")]
fn sdhc_pci_establish(dev: &DevRef, pc: PciChipsetRef, ih: PciIntr) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(sdhc_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_SDMMC, None, h, sdhc_pci_intrname(dev))
}

/// The interrupt is established on arm64 only until N10.
#[cfg(not(target_arch = "aarch64"))]
fn sdhc_pci_establish(_dev: &DevRef, _pc: PciChipsetRef, _ih: PciIntr) -> Option<PciEstablished> {
    None
}

/// `pci_mapreg_map(pa, reg, type, 0, ..)`: one slot's registers.
#[cfg(target_arch = "aarch64")]
fn sdhc_pci_map(pa: &PciArgs, reg: i32, type_: Pcireg) -> Result<Regs, Errno> {
    let (m, _base) = crate::dev::pci::pci_map::pci_mapreg_map::<SdhcRegs>(
        pa,
        reg,
        type_,
        hal::dev::mmio::DevCache::Device,
        0,
    )?;
    Ok(Regs::Hw(m))
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn sdhc_pci_map(_pa: &PciArgs, _reg: i32, _type: Pcireg) -> Result<Regs, Errno> {
    Err(Errno::ENXIO)
}

/// `sdhc_pci_attach`.
pub fn sdhc_pci_attach(dev: &DevRef, psc: &SdhcPci, pa: &PciArgs) {
    let pc = pa.pc;
    let func = PciFunc {
        pc,
        tag: pa.tag,
        id: pa.id,
    };
    let _ = psc.func.set(func);
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };

    let q = sdhc_pci_quirks(pa, func);

    let Some(ih) = pc.intr_map_msi(pa).or_else(|| pc.intr_map(pa)) else {
        printf(format_args!(": can't map interrupt\n"));
        return;
    };

    let intrstr = pc.intr_string(ih);
    let Some(cookie) = sdhc_pci_establish(dev, pc, ih) else {
        printf(format_args!(": can't establish interrupt\n"));
        return;
    };
    *psc.ih.lock() = Some(cookie);
    printf(format_args!(": {intrstr}\n"));

    // Enable use of DMA if supported by the interface.
    let usedma = pci_interface(pa.class) == SDHC_PCI_INTERFACE_DMA;

    // Map and attach all hosts supported by the host controller.
    let slotinfo = pc.conf_read(pa.tag, SDHC_PCI_CONF_SLOT_INFO);
    let mut nslots = sdhc_pci_num_slots(slotinfo);

    // Allocate an array big enough to hold all the possible hosts.
    let Some(sc) = Sdhc::new(dev.clone(), nslots, q.flags, 0, Some(dmat), 0, q.front) else {
        kpanic(format_args!("sdhc_pci_attach: M_WAITOK allocation failed"));
    };
    let _ = psc.core.set(sc);
    let Some(sc) = psc.core.get() else {
        return;
    };

    let capmask = (u64::from(q.capmask2) << 32) | u64::from(q.capmask);
    let mut reg = SDHC_PCI_BAR_START + sdhc_pci_first_bar(slotinfo) * 4;
    while reg < SDHC_PCI_BAR_END && nslots > 0 {
        let Some(type_) = pci_mapreg_probe(pc, pa.tag, reg) else {
            break;
        };

        let regs = if type_ == PCI_MAPREG_TYPE_IO {
            Err(Errno::EINVAL)
        } else {
            sdhc_pci_map(pa, reg, type_)
        };
        let Ok(regs) = regs else {
            printf(format_args!(
                "{} at 0x{:x}: can't map registers\n",
                dev.xname(),
                reg
            ));
            break;
        };

        if sdhc_host_found(sc, regs, usedma, capmask, 0).is_err() {
            printf(format_args!(
                "{} at 0x{:x}: can't initialize host\n",
                dev.xname(),
                reg
            ));
        }

        if type_ & PCI_MAPREG_MEM_TYPE_64BIT != 0 {
            reg += 4;
        }
        reg += 4;
        nslots -= 1;
    }
}

/// `sdhc_pci_activate`.
pub fn sdhc_pci_activate(dev: &DevRef, psc: &SdhcPci, act: i32) -> Result<(), Errno> {
    // Some RICOH controllers need to be bumped into the right mode.
    if act == DVACT_RESUME
        && let Some(&func) = psc.func.get()
        && sdhc_pci_is_ricoh(func.id)
    {
        sdhc_ricohfix(func);
    }
    match psc.core() {
        Some(sc) => sdhc_activate(sc, act),
        None => config_activate_children(dev, act),
    }
}

/// `sdhc_takecontroller`: MMC/SD disabled on the TI flash media controller (function 3), so
/// the SD host takes over.
pub fn sdhc_takecontroller(pa: &PciArgs) {
    let pc = pa.pc;

    // Look at func 3 for the flash device.
    let tag = pc.make_tag(pa.bus, pa.device, 3);
    let id = pc.conf_read(tag, PCI_ID_REG);
    if pci_product(id) != PCI_PRODUCT_TI_PCI7XX1_FLASH {
        return;
    }

    // Disable MMC/SD on the flash media controller so the SD host takes over.
    let reg = pc.conf_read(tag, SDHC_PCI_GENERAL_CTL) | MMC_SD_DIS;
    pc.conf_write(tag, SDHC_PCI_GENERAL_CTL, reg);
}

/// `sdhc_ricohfix`: SD 2.0 mode, and the base clock lowered to 50 MHz.
pub fn sdhc_ricohfix(f: PciFunc) {
    // Enable SD2.0 mode.
    sdhc_pci_conf_write(f, SDHC_PCI_MODE_KEY, 0xfc);
    sdhc_pci_conf_write(f, SDHC_PCI_MODE, SDHC_PCI_MODE_SD20);
    sdhc_pci_conf_write(f, SDHC_PCI_MODE_KEY, 0x00);

    // Some SD/MMC cards don't work with the default base clock frequency of 200MHz. Lower
    // it to 50Hz.
    sdhc_pci_conf_write(f, SDHC_PCI_BASE_FREQ_KEY, 0x01);
    sdhc_pci_conf_write(f, SDHC_PCI_BASE_FREQ, 50);
    sdhc_pci_conf_write(f, SDHC_PCI_BASE_FREQ_KEY, 0x00);
}

/// `sdhc_pci_conf_write`: one byte of configuration space written (its dword read, the byte
/// replaced, the dword written back).
pub fn sdhc_pci_conf_write(f: PciFunc, reg: i32, val: u8) {
    let tmp = f.pc.conf_read(f.tag, reg & !0x3);
    f.pc.conf_write(f.tag, reg & !0x3, sdhc_pci_conf_merge(tmp, reg, val));
}

/// The dword `sdhc_pci_conf_write` writes back: `tmp` with byte `reg & 3` replaced by `val`.
pub const fn sdhc_pci_conf_merge(tmp: Pcireg, reg: i32, val: u8) -> Pcireg {
    let shift = ((reg & 0x3) * 8) as u32;
    (tmp & !(0xff << shift)) | ((val as Pcireg) << shift)
}

/// `sdhc_gl9755_wt_enable`.
pub fn sdhc_gl9755_wt_enable(f: PciFunc) {
    let reg = f.pc.conf_read(f.tag, GL9755_WT) | GL9755_WT_EN;
    f.pc.conf_write(f.tag, GL9755_WT, reg);
}

/// `sdhc_gl9755_wt_disable`.
pub fn sdhc_gl9755_wt_disable(f: PciFunc) {
    let reg = f.pc.conf_read(f.tag, GL9755_WT) & !GL9755_WT_EN;
    f.pc.conf_write(f.tag, GL9755_WT, reg);
}

/// `sdhc_gl9755_bus_clock_pre`: the PLL (and the spread spectrum) reprogrammed for `freq`.
pub fn sdhc_gl9755_bus_clock_pre(f: PciFunc, sc: &Sdhc, freq: i32) {
    let (pc, tag) = (f.pc, f.tag);

    sdhc_gl9755_wt_enable(f);

    // Disable SSC.
    let pll = pc.conf_read(tag, GL9755_PLL) & !(GL9755_PLL_DIR | GL9755_PLL_SSC_EN);
    pc.conf_write(tag, GL9755_PLL, pll);

    sdhc_gl9755_wt_disable(f);

    let (step, ppm, ldiv, pdiv, dir): (Pcireg, Pcireg, Pcireg, Pcireg, bool) = match freq {
        208_000 => (0xf, 0x5a1d, 0x246, 0x0, true),
        100_000 => (0xe, 0x51ec, 0x244, 0x1, true),
        50_000 => (0xe, 0x51ec, 0x244, 0x3, true),
        _ => return,
    };

    // Disable the clock here before we start changing the PLL. It will be disabled again
    // by our caller, but that should be a no-op.
    if let Some(hp) = sc.host(0) {
        sdhc_write_2(&hp, SDHC_CLOCK_CTL, 0);
    }

    sdhc_gl9755_wt_enable(f);

    // Set SSC.
    let misc = pc.conf_read(tag, GL9755_MISC);
    let enable = misc & GL9755_MISC_SSC_OFF == 0;
    let mut pll = pc.conf_read(tag, GL9755_PLL);
    let mut pllssc = pc.conf_read(tag, GL9755_PLLSSC);
    pll &= !(GL9755_PLL_SSC_STEP_MASK | GL9755_PLL_SSC_EN);
    pll |= step << GL9755_PLL_SSC_STEP_SHIFT;
    if enable {
        pll |= GL9755_PLL_SSC_EN;
    }
    pllssc &= !GL9755_PLLSSC_PPM_MASK;
    pllssc |= ppm << GL9755_PLLSSC_PPM_SHIFT;
    pc.conf_write(tag, GL9755_PLLSSC, pllssc);
    pc.conf_write(tag, GL9755_PLL, pll);

    // Set PLL.
    let mut pll = pc.conf_read(tag, GL9755_PLL);
    pll &= !(GL9755_PLL_LDIV_MASK | GL9755_PLL_PDIV_MASK);
    pll &= !GL9755_PLL_DIR;
    pll |= ldiv << GL9755_PLL_LDIV_SHIFT;
    pll |= pdiv << GL9755_PLL_PDIV_SHIFT;
    if dir {
        pll |= GL9755_PLL_DIR;
    }
    pc.conf_write(tag, GL9755_PLL, pll);

    sdhc_gl9755_wt_disable(f);

    delay(1000);
}

/// `sdhc_gl9755_init`: the clocks, the card detect and write protect polarity (from the
/// device tree, `__HAVE_FDT`: the tag's node is 0 where there is none) and the short
/// circuit protection set, and the controller's quirks recorded in `q`.
pub fn sdhc_gl9755_init(f: PciFunc, q: &mut SdhcPciQuirks) {
    let (pc, tag) = (f.pc, f.tag);

    sdhc_gl9755_wt_enable(f);

    let mut reg = pc.conf_read(tag, GL9755_PECONF);
    reg &= !GL9755_PECONF_LFCLK;
    reg &= !GL9755_PECONF_DMACLK;
    let node = tag.node();
    if node != 0 {
        if OF_getpropbool(node, b"cd-inverted") {
            reg |= GL9755_PECONF_INVERT_CD;
        }
        if OF_getpropbool(node, b"wp-inverted") {
            reg |= GL9755_PECONF_INVERT_WP;
        }
    }
    pc.conf_write(tag, GL9755_PECONF, reg);

    // Enable short circuit protection.
    let reg = pc.conf_read(tag, GL9755_SERDES) & !GL9755_SERDES_SCP_DIS;
    pc.conf_write(tag, GL9755_SERDES, reg);

    sdhc_gl9755_wt_disable(f);

    q.front = Box::new(Gl9755 { func: f });

    // We need to use 32-bit register access on Apple Silicon. This shouldn't hurt on other
    // platforms.
    q.flags |= SDHC_F_32BIT_ACCESS;

    // V3-compatible 64-bit DMA isn't supported.
    q.capmask |= SDHC_64BIT_DMA_SUPP;

    // DDR50 is apparently broken on this controller.
    q.capmask2 |= SDHC_DDR50_SUPP;
}

impl SdhcFront for Gl9755 {
    fn bus_clock_pre(&self, sc: &Sdhc, freq: i32, _timing: i32) {
        sdhc_gl9755_bus_clock_pre(self.func, sc, freq);
    }
}

impl Driver for SdhcPciDriver {
    const NAME: &'static [u8] = b"sdhc";
    const CLASS: Devclass = DV_DULL;
    type Bus = Pci;
    type Softc = SdhcPci;
    fn units() -> &'static UnitTable {
        &SDHC_UNITS
    }
    fn softc(_id: &Ident<'_>) -> SdhcPci {
        SdhcPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        sdhc_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &SdhcPci, pa: &PciArgs) {
        sdhc_pci_attach(dev, sc, pa);
    }
    fn activate(dev: &DevRef, sc: &SdhcPci, act: i32) -> Option<Result<(), Errno>> {
        Some(sdhc_pci_activate(dev, sc, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the front: LZ's match and slot-info tests, each vendor fixup's
    // configuration writes and quirks, the GL9755's clock hook, the attach's three early
    // refusals and a Ricoh resume without a controller.

    use std::sync::MutexGuard;
    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::autoconf::tests::setup_root;
    use crate::dev::bus_dma::{DmaRef, FakeDmaTag};
    use crate::dev::device::{Aux, Bus};
    use crate::dev::pci::pcidevs::PCI_VENDOR_QUMRANET;
    use crate::dev::pci::pcivar::{FakeChipset, PCI_FLAGS_MSI_ENABLED, fake_bus};
    use crate::testutil;

    /// QEMU's sdhci-pci: Red Hat 1b36:0007, class 08 05 01 (system, SDHC, DMA).
    const QEMU_ID: Pcireg = (0x0007 << 16) | 0x1b36;
    const QEMU_CLASS: Pcireg = (0x08 << 24) | (0x05 << 16) | (0x01 << 8);

    /// Function `func` of device 1 of a fake bus with these ID and class registers (and a TI
    /// flash function 3 beside it), INTx on pin A when `pin`; and the chipset.
    fn args(id: Pcireg, class: Pcireg, func: u32, pin: bool) -> (PciArgs, &'static FakeChipset) {
        let mut fake = FakeChipset::new();
        fake.add(0, 1, func, id, class);
        fake.add(
            0,
            1,
            3,
            (PCI_PRODUCT_TI_PCI7XX1_FLASH << 16) | PCI_VENDOR_TI,
            0,
        );
        let fake = fake.leak();
        let pc: PciChipsetRef = fake;
        let mut pa = PciArgs::new(&fake_bus(pc), 1, func, pc.make_tag(0, 1, func));
        pa.id = id;
        pa.class = class;
        pa.intrpin = u8::from(pin);
        (pa, fake)
    }

    /// The function the softc would record.
    fn func(pa: &PciArgs) -> PciFunc {
        PciFunc {
            pc: pa.pc,
            tag: pa.tag,
            id: pa.id,
        }
    }

    #[test]
    fn qemus_sdhci_pci_matches() {
        assert_eq!(sdhc_pci_match(&args(QEMU_ID, QEMU_CLASS, 0, true).0), 1);
        assert_eq!(pci_interface(QEMU_CLASS), SDHC_PCI_INTERFACE_DMA);
        // The RTS5209 is refused even with the SDHC class.
        let rts = (PCI_PRODUCT_REALTEK_RTS5209 << 16) | PCI_VENDOR_REALTEK;
        assert_eq!(sdhc_pci_match(&args(rts, QEMU_CLASS, 0, true).0), 0);
        // A Ricoh R5U822 matches whatever its class; a virtio disk does not.
        let ricoh = (PCI_PRODUCT_RICOH_R5U822 << 16) | PCI_VENDOR_RICOH;
        assert_eq!(sdhc_pci_match(&args(ricoh, 0, 0, true).0), 1);
        let virtio = (0x1001 << 16) | PCI_VENDOR_QUMRANET;
        assert_eq!(sdhc_pci_match(&args(virtio, 0x0100_0000, 0, true).0), 0);
    }

    #[test]
    fn slot_info_and_byte_writes() {
        // One slot, first BAR 0 (QEMU); 6 slots from BAR 2.
        assert_eq!((sdhc_pci_num_slots(0x00), sdhc_pci_first_bar(0x00)), (1, 0));
        assert_eq!((sdhc_pci_num_slots(0x52), sdhc_pci_first_bar(0x52)), (6, 2));
        assert_eq!(sdhc_pci_conf_merge(0x1122_3344, 0xf9, 0xfc), 0x1122_fc44);
        assert_eq!(sdhc_pci_conf_merge(0x1122_3344, 0x150, 0x10), 0x1122_3310);
        assert_eq!(sdhc_pci_conf_merge(0x1122_3344, 0xe1 + 2, 50), 0x3222_3344);
    }

    #[test]
    fn qemus_function_needs_no_fixup() {
        let (pa, _) = args(QEMU_ID, QEMU_CLASS, 0, true);
        let q = sdhc_pci_quirks(&pa, func(&pa));
        assert_eq!((q.flags, q.capmask, q.capmask2), (0, 0, 0));
    }

    #[test]
    fn ti_function_4_takes_the_controller() {
        let ti = (PCI_PRODUCT_TI_PCI7XX1_SD << 16) | PCI_VENDOR_TI;
        let (pa, fake) = args(ti, QEMU_CLASS, 4, true);
        let _ = sdhc_pci_quirks(&pa, func(&pa));
        assert_eq!(fake.reg(0, 1, 3, SDHC_PCI_GENERAL_CTL), Some(MMC_SD_DIS));
        // Another function number leaves the flash controller alone.
        let (pa, fake) = args(ti, QEMU_CLASS, 2, true);
        let _ = sdhc_pci_quirks(&pa, func(&pa));
        assert_eq!(fake.reg(0, 1, 3, SDHC_PCI_GENERAL_CTL), Some(0));
    }

    #[test]
    fn ene_keeps_bus_power_on() {
        let ene = (PCI_PRODUCT_ENE_SDCARD << 16) | PCI_VENDOR_ENE;
        let (pa, _) = args(ene, QEMU_CLASS, 0, true);
        assert_eq!(sdhc_pci_quirks(&pa, func(&pa)).flags, SDHC_F_NOPWR0);
    }

    #[test]
    fn ricoh_is_switched_to_sd20_at_50_mhz() {
        let ricoh = (PCI_PRODUCT_RICOH_R5U823 << 16) | PCI_VENDOR_RICOH;
        let (pa, fake) = args(ricoh, QEMU_CLASS, 0, true);
        let _ = sdhc_pci_quirks(&pa, func(&pa));
        let byte = |reg: i32| {
            fake.reg(0, 1, 0, reg & !3)
                .map(|w| (w >> ((reg & 3) * 8)) as u8)
        };
        assert_eq!(byte(SDHC_PCI_MODE), Some(SDHC_PCI_MODE_SD20));
        assert_eq!(byte(SDHC_PCI_BASE_FREQ), Some(50));
        // The keys are locked again.
        assert_eq!(byte(SDHC_PCI_MODE_KEY), Some(0));
        assert_eq!(byte(SDHC_PCI_BASE_FREQ_KEY), Some(0));
    }

    #[test]
    fn gl9755_init_sets_its_quirks() {
        let gl = (PCI_PRODUCT_GENESYS_GL9755 << 16) | PCI_VENDOR_GENESYS;
        let (pa, fake) = args(gl, QEMU_CLASS, 0, true);
        {
            let mut funcs = fake
                .funcs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let f = funcs.get_mut(&(0, 1, 0)).expect("the function");
            f.regs[GL9755_PECONF as usize / 4] = GL9755_PECONF_LFCLK | GL9755_PECONF_DMACLK | 0x5;
            f.regs[GL9755_SERDES as usize / 4] = GL9755_SERDES_SCP_DIS | 0x10;
        }
        let q = sdhc_pci_quirks(&pa, func(&pa));
        assert_eq!(q.flags, SDHC_F_32BIT_ACCESS);
        assert_eq!(q.capmask, SDHC_64BIT_DMA_SUPP);
        assert_eq!(q.capmask2, SDHC_DDR50_SUPP);
        // The fake bus has no device tree: the polarity bits stay clear.
        assert_eq!(fake.reg(0, 1, 0, GL9755_PECONF), Some(0x5));
        assert_eq!(fake.reg(0, 1, 0, GL9755_SERDES), Some(0x10));
        assert_eq!(fake.reg(0, 1, 0, GL9755_WT), Some(0));
    }

    /// The test root's bus: no arguments.
    struct RootBus;

    impl Bus for RootBus {
        type Args = ();
        const MISS: &'static str = "not sdhc_pci's tests' root";
    }

    /// The root the tests attach the controller to: `sdhc0`.
    struct RootDriver;

    static ROOT_UNITS: UnitTable = UnitTable::new();
    static ROOT: Typed<RootDriver> = Typed::NEW;

    impl Driver for RootDriver {
        const NAME: &'static [u8] = b"sdhc";
        const CLASS: Devclass = DV_DULL;
        type Bus = RootBus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &ROOT_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), _args: &()) {}
    }

    /// `sdhc0` at the root, the memory lock held.
    fn device() -> (DevRef, MutexGuard<'static, ()>) {
        let mem = setup_root(&ROOT);
        let Some(dev) = config_rootfound(b"sdhc", &Aux::Typed(&())) else {
            panic!("sdhc0");
        };
        (dev, mem)
    }

    #[test]
    fn gl9755_reprograms_its_pll() {
        let (dev, _mem) = device();
        let gl = (PCI_PRODUCT_GENESYS_GL9755 << 16) | PCI_VENDOR_GENESYS;
        let (pa, fake) = args(gl, QEMU_CLASS, 0, true);
        let Some(sc) = Sdhc::new(dev, 1, 0, 0, None, 0, Box::new(NoFront)) else {
            panic!("the controller");
        };
        // A clock the table does not know only turns the spread spectrum off.
        {
            let mut funcs = fake
                .funcs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let f = funcs.get_mut(&(0, 1, 0)).expect("the function");
            f.regs[GL9755_PLL as usize / 4] = GL9755_PLL_SSC_EN | GL9755_PLL_DIR | 0x7;
        }
        sdhc_gl9755_bus_clock_pre(func(&pa), &sc, 25_000);
        assert_eq!(fake.reg(0, 1, 0, GL9755_PLL), Some(0x7));

        sdhc_gl9755_bus_clock_pre(func(&pa), &sc, 50_000);
        assert_eq!(
            fake.reg(0, 1, 0, GL9755_PLL),
            Some(
                (0xe << GL9755_PLL_SSC_STEP_SHIFT)
                    | GL9755_PLL_SSC_EN
                    | GL9755_PLL_DIR
                    | (3 << 12)
                    | 0x244
            )
        );
        assert_eq!(fake.reg(0, 1, 0, GL9755_PLLSSC), Some(0x51ec));
        assert_eq!(fake.reg(0, 1, 0, GL9755_WT), Some(0));
    }

    #[test]
    fn the_attach_refuses_early() {
        let (dev, _mem) = device();
        // No DMA tag.
        let (pa, _) = args(QEMU_ID, QEMU_CLASS, 0, true);
        let psc = SdhcPci::new();
        let before = testutil::printf_count_here(": no DMA tag\n");
        sdhc_pci_attach(&dev, &psc, &pa);
        assert_eq!(testutil::printf_count_here(": no DMA tag\n"), before + 1);
        assert!(psc.core().is_none());

        // No pin and no MSI: no interrupt to map.
        let tag: DmaRef = Box::leak(Box::new(FakeDmaTag::make()));
        let (mut pa, _) = args(QEMU_ID, QEMU_CLASS, 0, false);
        pa.dmat = Some(tag);
        let psc = SdhcPci::new();
        let before = testutil::printf_count_here(": can't map interrupt\n");
        sdhc_pci_attach(&dev, &psc, &pa);
        assert_eq!(
            testutil::printf_count_here(": can't map interrupt\n"),
            before + 1
        );

        // MSI maps, but the fake bus has no interrupt controller to establish it on.
        let (mut pa, _) = args(QEMU_ID, QEMU_CLASS, 0, true);
        pa.dmat = Some(tag);
        pa.flags |= PCI_FLAGS_MSI_ENABLED;
        let psc = SdhcPci::new();
        let before = testutil::printf_count_here(": can't establish interrupt\n");
        sdhc_pci_attach(&dev, &psc, &pa);
        assert_eq!(
            testutil::printf_count_here(": can't establish interrupt\n"),
            before + 1
        );
        assert!(psc.core().is_none());
        assert!(psc.ih.lock().is_none());
    }

    #[test]
    fn a_ricoh_resume_without_a_controller() {
        let (dev, _mem) = device();
        let ricoh = (PCI_PRODUCT_RICOH_R5U822 << 16) | PCI_VENDOR_RICOH;
        let (pa, fake) = args(ricoh, QEMU_CLASS, 0, false);
        let psc = SdhcPci::new();
        sdhc_pci_attach(&dev, &psc, &pa);
        // The attach stopped at the DMA tag, the function recorded.
        {
            let mut funcs = fake
                .funcs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let f = funcs.get_mut(&(0, 1, 0)).expect("the function");
            f.regs[SDHC_PCI_MODE as usize / 4] = 0;
        }
        assert_eq!(sdhc_pci_activate(&dev, &psc, DVACT_RESUME), Ok(()));
        assert_eq!(
            fake.reg(0, 1, 0, SDHC_PCI_MODE),
            Some(u32::from(SDHC_PCI_MODE_SD20))
        );
    }
}
/* </TESTS> */

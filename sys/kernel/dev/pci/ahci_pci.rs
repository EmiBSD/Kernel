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
 * Copyright (c) 2006 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2010 Conformal Systems LLC <info@conformal.com>
 * Copyright (c) 2010 Jonathan Matthew <jonathan@d14n.org>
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
//! `ahci* at pci?`: the PCI front of ahci(4): the controller quirks by vendor and product,
//! the interrupt (MSI, else INTx), the register BAR, and `ahci_attach`
//! (`kernel::dev::ic::ahci`).
//!
//! Upstream: sys/dev/pci/ahci_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/ahci_pci.rs@e8249449d905
//!
//! ## Deviations
//! - A failed `ahci_attach` disestablishes the interrupt before the registers are unmapped,
//!   where the C leaves its handler established over unmapped registers (bug 1466,
//!   docs/OPENBSD_BUGS.md).
//! - `ahci_pci_detach` returns `ahci_detach`'s error and keeps the controller as it is, where
//!   the C ignores the error and tears the interrupt and the registers down under a
//!   controller still attached (bug 1467). A detach that succeeds disestablishes the
//!   interrupt as the C's; the registers stay mapped with the core (the C's
//!   `ahci_unmap_regs`), which is kept for the kernel's life once made, as nvme(4)'s front.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every function)
//!   is refused with `": no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, as nvme(4)'s
//!   front, until N10): elsewhere the establish fails as the C's does.
//! - `ahci_pci_activate` of a function whose attach never made a core activates the
//!   children alone (the C would resume a controller it never set up).
//! - `ahci_jmb_ca`, the attachment jmb(4) gives its AHCI function, is not written: jmb(4)
//!   is not in the arm64 kernel (`GENERIC` has no `jmb*`).
//!
//! ## Redesign
//! - LZ's `AhciPciSoftc` (the controller's softc embedded first and cast back from the
//!   device, `psc_pc` a `Cell`) -> [`AhciPci`], the softc of a native [`Driver`]: the core
//!   (`MArc<Ahci>`) the attach publishes once it exists, the chipset set once, the
//!   interrupt's cookie under a lock. The interrupt handler gets the softc's counted handle
//!   (`IntrHandler::Shared`) and reads the core from it, so an interrupt before the core
//!   exists (the C establishes it before `ahci_attach`) is "not mine".
//! - `ahci_devices[]`'s `ad_match` and `ad_attach` are safe function pointers; an
//!   `ad_attach` sets the controller's `sc_flags`, which the front hands to `ahci_attach`.
//!   `AHCI_F_NO_MSI` skips `pci_intr_map_msi` where the C clears `PCI_FLAGS_MSI_ENABLED` in
//!   the attach arguments first (the same answer: no MSI vector).
//! - ahci.c's `ahci_cd` (`"ahci"`, `DV_DULL`) is this driver's identity: the only
//!   `cfattach` of ahci in the arm64 kernel is this one.

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::{IPL_BIO, InIrq};
use hal::mem::malloc::MArc;
#[cfg(target_arch = "aarch64")]
use hal::mem::malloc::{M_NOWAIT, MBox};
#[cfg(target_arch = "aarch64")]
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::autoconf::config_activate_children;
#[cfg(target_arch = "aarch64")]
use crate::dev::device::M_DEVBUF;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
#[cfg(target_arch = "aarch64")]
use crate::dev::ic::ahci::ahci_intr;
use crate::dev::ic::ahci::{ahci_activate, ahci_attach, ahci_detach};
use crate::dev::ic::ahcivar::{
    AHCI_F_IPMS_PROBE, AHCI_F_NO_MSI, AHCI_F_NO_NCQ, AHCI_F_NO_PMP, Ahci, AhciRegs, Regs,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci_map::pci_mapreg_type;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_AMD_HUDSON2_SATA_1, PCI_PRODUCT_AMD_HUDSON2_SATA_2, PCI_PRODUCT_AMD_HUDSON2_SATA_3,
    PCI_PRODUCT_AMD_HUDSON2_SATA_4, PCI_PRODUCT_AMD_HUDSON2_SATA_5, PCI_PRODUCT_AMD_HUDSON2_SATA_6,
    PCI_PRODUCT_ASMEDIA_ASM1061_SATA, PCI_PRODUCT_ATI_SB600_SATA, PCI_PRODUCT_ATI_SBX00_SATA_1,
    PCI_PRODUCT_ATI_SBX00_SATA_2, PCI_PRODUCT_ATI_SBX00_SATA_3, PCI_PRODUCT_ATI_SBX00_SATA_4,
    PCI_PRODUCT_ATI_SBX00_SATA_5, PCI_PRODUCT_ATI_SBX00_SATA_6, PCI_PRODUCT_INTEL_6SERIES_AHCI_1,
    PCI_PRODUCT_INTEL_6SERIES_AHCI_2, PCI_PRODUCT_INTEL_3400_AHCI_1, PCI_PRODUCT_INTEL_3400_AHCI_2,
    PCI_PRODUCT_INTEL_3400_AHCI_3, PCI_PRODUCT_INTEL_3400_AHCI_4, PCI_PRODUCT_INTEL_6321ESB_AHCI,
    PCI_PRODUCT_INTEL_82801GBM_AHCI, PCI_PRODUCT_INTEL_82801GR_AHCI,
    PCI_PRODUCT_INTEL_82801H_AHCI_4P, PCI_PRODUCT_INTEL_82801H_AHCI_6P,
    PCI_PRODUCT_INTEL_82801HBM_AHCI, PCI_PRODUCT_INTEL_82801I_AHCI_1,
    PCI_PRODUCT_INTEL_82801I_AHCI_2, PCI_PRODUCT_INTEL_82801I_AHCI_3,
    PCI_PRODUCT_INTEL_82801JD_AHCI, PCI_PRODUCT_INTEL_82801JI_AHCI, PCI_PRODUCT_INTEL_EP80579_AHCI,
    PCI_PRODUCT_SAMSUNG2_S4LN053X01, PCI_PRODUCT_SAMSUNG2_SM951_AHCI, PCI_PRODUCT_SAMSUNG2_XP941,
    PCI_PRODUCT_VIATECH_VT8251_SATA, PCI_PRODUCT_ZHAOXIN_STORX_AHCI, PCI_VENDOR_AMD,
    PCI_VENDOR_ASMEDIA, PCI_VENDOR_ATI, PCI_VENDOR_INTEL, PCI_VENDOR_SAMSUNG2, PCI_VENDOR_VIATECH,
    PCI_VENDOR_ZHAOXIN,
};
use crate::dev::pci::pcireg::{
    PCI_CLASS_MASS_STORAGE, PCI_CLASS_REG, PCI_CLASS_SHIFT, PCI_INTERFACE_SATA_AHCI10,
    PCI_INTERFACE_SHIFT, PCI_REVISION_SHIFT, PCI_SUBCLASS_MASS_STORAGE_IDE,
    PCI_SUBCLASS_MASS_STORAGE_SATA, PCI_SUBCLASS_SHIFT, pci_class, pci_interface, pci_product,
    pci_revision, pci_subclass, pci_vendor,
};
use crate::dev::pci::pcivar::{Pci, PciArgs, PciChipsetRef, PciEstablished, PciIntr, Pcireg};
use crate::vm::km;

/// `AHCI_PCI_BAR`: the register BAR (ABAR).
pub const AHCI_PCI_BAR: i32 = 0x24;
/// `AHCI_PCI_ATI_SB600_MAGIC`: the ATI SB600's configuration lock register.
pub const AHCI_PCI_ATI_SB600_MAGIC: i32 = 0x40;
/// `AHCI_PCI_ATI_SB600_LOCKED`: the class register unlocked for writing.
pub const AHCI_PCI_ATI_SB600_LOCKED: Pcireg = 0x01;

/// `struct ahci_pci_softc`.
pub struct AhciPci {
    /// `psc_ahci`: the controller's core, once the attach made it.
    core: OnceStatic<MArc<Ahci>>,
    /// `psc_pc`.
    pc: OnceStatic<PciChipsetRef>,
    /// `sc_ih`: the interrupt's cookie.
    ih: Mutexed<Option<PciEstablished>>,
}

impl AhciPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            pc: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The controller's core, once the attach made it.
    pub fn core(&self) -> Option<&MArc<Ahci>> {
        self.core.get()
    }
}

impl Default for AhciPci {
    fn default() -> Self {
        Self::new()
    }
}

/// `ad_match`'s type: whether the function matches after all.
pub type AhciMatchFn = fn(&PciArgs) -> i32;

/// `ad_attach`'s type: the quirk, which sets the controller's flags.
pub type AhciAttachFn = fn(&mut i32, &PciArgs) -> Result<(), Errno>;

/// `struct ahci_device`: a controller that needs special handling.
pub struct AhciDevice {
    /// `ad_vendor`.
    pub ad_vendor: Pcireg,
    /// `ad_product`.
    pub ad_product: Pcireg,
    /// `ad_match`: whether the function matches after all (`NULL`: it does).
    pub ad_match: Option<AhciMatchFn>,
    /// `ad_attach`: the quirk, which sets the controller's `sc_flags`; an error stops the
    /// attach (printed by the quirk).
    pub ad_attach: Option<AhciAttachFn>,
}

/// A row of [`AHCI_DEVICES`].
const fn ad(
    ad_vendor: Pcireg,
    ad_product: Pcireg,
    ad_match: Option<AhciMatchFn>,
    ad_attach: Option<AhciAttachFn>,
) -> AhciDevice {
    AhciDevice {
        ad_vendor,
        ad_product,
        ad_match,
        ad_attach,
    }
}

/// `ahci_devices[]`.
pub static AHCI_DEVICES: [AhciDevice; 37] = [
    ad(
        PCI_VENDOR_AMD,
        PCI_PRODUCT_AMD_HUDSON2_SATA_1,
        None,
        Some(ahci_amd_hudson2_attach),
    ),
    ad(
        PCI_VENDOR_AMD,
        PCI_PRODUCT_AMD_HUDSON2_SATA_2,
        None,
        Some(ahci_amd_hudson2_attach),
    ),
    ad(
        PCI_VENDOR_AMD,
        PCI_PRODUCT_AMD_HUDSON2_SATA_3,
        None,
        Some(ahci_amd_hudson2_attach),
    ),
    ad(
        PCI_VENDOR_AMD,
        PCI_PRODUCT_AMD_HUDSON2_SATA_4,
        None,
        Some(ahci_amd_hudson2_attach),
    ),
    ad(
        PCI_VENDOR_AMD,
        PCI_PRODUCT_AMD_HUDSON2_SATA_5,
        None,
        Some(ahci_amd_hudson2_attach),
    ),
    ad(
        PCI_VENDOR_AMD,
        PCI_PRODUCT_AMD_HUDSON2_SATA_6,
        None,
        Some(ahci_amd_hudson2_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SB600_SATA,
        None,
        Some(ahci_ati_sb600_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SBX00_SATA_1,
        None,
        Some(ahci_ati_sb700_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SBX00_SATA_2,
        None,
        Some(ahci_ati_sb700_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SBX00_SATA_3,
        None,
        Some(ahci_ati_sb700_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SBX00_SATA_4,
        None,
        Some(ahci_ati_sb700_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SBX00_SATA_5,
        None,
        Some(ahci_ati_sb700_attach),
    ),
    ad(
        PCI_VENDOR_ATI,
        PCI_PRODUCT_ATI_SBX00_SATA_6,
        None,
        Some(ahci_ati_sb700_attach),
    ),
    ad(
        PCI_VENDOR_ASMEDIA,
        PCI_PRODUCT_ASMEDIA_ASM1061_SATA,
        None,
        None,
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_6SERIES_AHCI_1,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_6SERIES_AHCI_2,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_6321ESB_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801GR_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801GBM_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801H_AHCI_6P,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801H_AHCI_4P,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801HBM_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801I_AHCI_1,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801I_AHCI_2,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801I_AHCI_3,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801JD_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_82801JI_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_3400_AHCI_1,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_3400_AHCI_2,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_3400_AHCI_3,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_3400_AHCI_4,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_INTEL,
        PCI_PRODUCT_INTEL_EP80579_AHCI,
        None,
        Some(ahci_intel_attach),
    ),
    ad(
        PCI_VENDOR_SAMSUNG2,
        PCI_PRODUCT_SAMSUNG2_S4LN053X01,
        None,
        Some(ahci_samsung_attach),
    ),
    ad(
        PCI_VENDOR_SAMSUNG2,
        PCI_PRODUCT_SAMSUNG2_XP941,
        None,
        Some(ahci_samsung_attach),
    ),
    ad(
        PCI_VENDOR_SAMSUNG2,
        PCI_PRODUCT_SAMSUNG2_SM951_AHCI,
        None,
        Some(ahci_samsung_attach),
    ),
    ad(
        PCI_VENDOR_VIATECH,
        PCI_PRODUCT_VIATECH_VT8251_SATA,
        Some(ahci_no_match),
        Some(ahci_vt8251_attach),
    ),
    ad(
        PCI_VENDOR_ZHAOXIN,
        PCI_PRODUCT_ZHAOXIN_STORX_AHCI,
        None,
        Some(ahci_storx_attach),
    ),
];

/// ahci(4)'s `cfattach` (`ahci_pci_ca`) and `cfdriver` (ahci.c's `ahci_cd`).
pub struct AhciPciDriver;

/// ahci(4).
pub static AHCI_PCI: Typed<AhciPciDriver> = Typed::NEW;

/// `ahci_cd.cd_devs`.
static AHCI_UNITS: UnitTable = UnitTable::new();

/// `ahci_lookup_device`: the quirk row of the function with ID register `id`.
pub fn ahci_lookup_device(id: Pcireg) -> Option<&'static AhciDevice> {
    AHCI_DEVICES
        .iter()
        .find(|ad| ad.ad_vendor == pci_vendor(id) && ad.ad_product == pci_product(id))
}

/// `ahci_no_match`.
pub fn ahci_no_match(_pa: &PciArgs) -> i32 {
    0
}

/// `ahci_vt8251_attach`: no NCQ.
pub fn ahci_vt8251_attach(flags: &mut i32, _pa: &PciArgs) -> Result<(), Errno> {
    *flags |= AHCI_F_NO_NCQ;
    Ok(())
}

/// `ahci_ati_sb_idetoahci`: a function the firmware set to IDE switched to AHCI 1.0 (its
/// class register unlocked, rewritten with its revision kept, locked again).
pub fn ahci_ati_sb_idetoahci(pa: &PciArgs) {
    if pci_subclass(pa.class) != PCI_SUBCLASS_MASS_STORAGE_IDE {
        return;
    }
    let pc = pa.pc;
    let magic = pc.conf_read(pa.tag, AHCI_PCI_ATI_SB600_MAGIC);
    pc.conf_write(
        pa.tag,
        AHCI_PCI_ATI_SB600_MAGIC,
        magic | AHCI_PCI_ATI_SB600_LOCKED,
    );
    pc.conf_write(
        pa.tag,
        PCI_CLASS_REG,
        (PCI_CLASS_MASS_STORAGE << PCI_CLASS_SHIFT)
            | (PCI_SUBCLASS_MASS_STORAGE_SATA << PCI_SUBCLASS_SHIFT)
            | (PCI_INTERFACE_SATA_AHCI10 << PCI_INTERFACE_SHIFT)
            | (pci_revision(pa.class) << PCI_REVISION_SHIFT),
    );
    pc.conf_write(pa.tag, AHCI_PCI_ATI_SB600_MAGIC, magic);
}

/// `ahci_ati_sb600_attach`.
pub fn ahci_ati_sb600_attach(flags: &mut i32, pa: &PciArgs) -> Result<(), Errno> {
    ahci_ati_sb_idetoahci(pa);
    *flags |= AHCI_F_IPMS_PROBE;
    Ok(())
}

/// `ahci_ati_sb700_attach`.
pub fn ahci_ati_sb700_attach(flags: &mut i32, pa: &PciArgs) -> Result<(), Errno> {
    ahci_ati_sb_idetoahci(pa);
    *flags |= AHCI_F_IPMS_PROBE;
    Ok(())
}

/// `ahci_amd_hudson2_attach`.
pub fn ahci_amd_hudson2_attach(flags: &mut i32, pa: &PciArgs) -> Result<(), Errno> {
    ahci_ati_sb_idetoahci(pa);
    *flags |= AHCI_F_IPMS_PROBE;
    Ok(())
}

/// `ahci_intel_attach`: no port multipliers.
pub fn ahci_intel_attach(flags: &mut i32, _pa: &PciArgs) -> Result<(), Errno> {
    *flags |= AHCI_F_NO_PMP;
    Ok(())
}

/// `ahci_samsung_attach`: no MSI with the Samsung S4LN053X01 SSD controller of some
/// MacBook Air models (6,1 and 6,2) and the XP941 (Linux bugzilla 60731, 89171).
pub fn ahci_samsung_attach(flags: &mut i32, _pa: &PciArgs) -> Result<(), Errno> {
    *flags |= AHCI_F_NO_MSI;
    Ok(())
}

/// `ahci_storx_attach`: no MSI with the ZX-100/ZX-200/ZX-E StorX controller of the
/// Unchartevice 6640MA, which otherwise hangs with SATA set to Gen3 in the firmware.
pub fn ahci_storx_attach(flags: &mut i32, _pa: &PciArgs) -> Result<(), Errno> {
    *flags |= AHCI_F_NO_MSI;
    Ok(())
}

/// `ahci_pci_match`: 2 (above pciide) for a controller of the table whose `ad_match`
/// agrees, or any SATA AHCI 1.0 function.
pub fn ahci_pci_match(pa: &PciArgs) -> i32 {
    if let Some(ad) = ahci_lookup_device(pa.id) {
        // The device may need special checks to see if it matches.
        return match ad.ad_match {
            Some(m) => m(pa),
            None => 2,
        };
    }

    if pci_class(pa.class) == PCI_CLASS_MASS_STORAGE
        && pci_subclass(pa.class) == PCI_SUBCLASS_MASS_STORAGE_SATA
        && pci_interface(pa.class) == PCI_INTERFACE_SATA_AHCI10
    {
        return 2;
    }

    0
}

/// `pci_intr_map_msi(pa, &ih) != 0 && pci_intr_map(pa, &ih) != 0`, MSI left out under
/// `AHCI_F_NO_MSI` (the C's `pa_flags &= ~PCI_FLAGS_MSI_ENABLED`).
fn ahci_pci_intr_map(pa: &PciArgs, flags: i32) -> Option<PciIntr> {
    let msi = if flags & AHCI_F_NO_MSI == 0 {
        pa.pc.intr_map_msi(pa)
    } else {
        None
    };
    msi.or_else(|| pa.pc.intr_map(pa))
}

/// `ahci_intr` through the softc's counted handle; "not mine" before the core exists.
#[cfg(target_arch = "aarch64")]
fn ahci_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<AhciPci>()
        .and_then(AhciPci::core)
        .map_or(0, |sc| ahci_intr(sc))
}

/// The interrupt's name (`DEVNAME(sc)`), kept for good: an interrupt's name is `&'static`
/// (its event counter keeps it).
#[cfg(target_arch = "aarch64")]
fn ahci_pci_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("ahci"),
        None => "ahci",
    }
}

/// `ahci_map_intr`'s `pci_intr_establish(psc_pc, ih, IPL_BIO, ahci_intr, sc, DEVNAME(sc))`.
#[cfg(target_arch = "aarch64")]
fn ahci_pci_establish(dev: &DevRef, pc: PciChipsetRef, ih: PciIntr) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(ahci_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_BIO, None, h, ahci_pci_intrname(dev))
}

/// The interrupt is established on arm64 only until N10.
#[cfg(not(target_arch = "aarch64"))]
fn ahci_pci_establish(_dev: &DevRef, _pc: PciChipsetRef, _ih: PciIntr) -> Option<PciEstablished> {
    None
}

/// `ahci_pci_attach`.
pub fn ahci_pci_attach(dev: &DevRef, psc: &AhciPci, pa: &PciArgs) {
    let pc = pa.pc;
    let _ = psc.pc.set(pc);
    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        return;
    };

    let mut flags = 0;
    if let Some(attach) = ahci_lookup_device(pa.id).and_then(|ad| ad.ad_attach)
        && attach(&mut flags, pa).is_err()
    {
        // error should be printed by ad_attach
        return;
    }

    let Some(ih) = ahci_pci_intr_map(pa, flags) else {
        printf(format_args!(": unable to map interrupt\n"));
        return;
    };
    printf(format_args!(": {},", pc.intr_string(ih)));

    // ahci_map_regs
    let maptype = pci_mapreg_type(pc, pa.tag, AHCI_PCI_BAR);
    let Ok((regs, _size)) = ahci_pci_map(pa, maptype) else {
        printf(format_args!(" unable to map registers\n"));
        return;
    };

    // ahci_map_intr
    let Some(cookie) = ahci_pci_establish(dev, pc, ih) else {
        printf(format_args!("{}: unable to map interrupt\n", dev.xname()));
        km::unmap_device(regs);
        return;
    };
    *psc.ih.lock() = Some(cookie);

    if let Err(regs) = ahci_attach(dev, &psc.core, Regs::Hw(regs), dmat, flags) {
        // error printed by ahci_attach; the handler goes before the registers (bug 1466)
        ahci_pci_disestablish(psc);
        regs.unmap();
    }
}

/// `pci_mapreg_map(pa, AHCI_PCI_BAR, maptype, 0, ..)`: the registers and their size.
#[cfg(target_arch = "aarch64")]
fn ahci_pci_map(
    pa: &PciArgs,
    maptype: Pcireg,
) -> Result<(hal::dev::mmio::Mmio<AhciRegs>, u64), Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map(
        pa,
        AHCI_PCI_BAR,
        maptype,
        hal::dev::mmio::DevCache::Device,
        0,
    )
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn ahci_pci_map(
    _pa: &PciArgs,
    _maptype: Pcireg,
) -> Result<(hal::dev::mmio::Mmio<AhciRegs>, u64), Errno> {
    Err(Errno::ENXIO)
}

/// `ahci_unmap_intr`: `pci_intr_disestablish(psc_pc, sc_ih)`, once.
fn ahci_pci_disestablish(psc: &AhciPci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let (Some(e), Some(pc)) = (cookie, psc.pc.get()) {
        pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `ahci_pci_detach`: the controller detached, then its interrupt; `ahci_detach`'s error
/// returned with nothing torn down (bug 1467).
pub fn ahci_pci_detach(psc: &AhciPci, flags: i32) -> Result<(), Errno> {
    if let Some(sc) = psc.core() {
        ahci_detach(sc, flags)?;
    }
    ahci_pci_disestablish(psc);
    Ok(())
}

/// `ahci_pci_activate`.
pub fn ahci_pci_activate(dev: &DevRef, psc: &AhciPci, act: i32) -> Result<(), Errno> {
    match psc.core() {
        Some(sc) => ahci_activate(sc, dev, act),
        None => config_activate_children(dev, act),
    }
}

impl Driver for AhciPciDriver {
    const NAME: &'static [u8] = b"ahci";
    const CLASS: Devclass = DV_DULL;
    type Bus = Pci;
    type Softc = AhciPci;
    fn units() -> &'static UnitTable {
        &AHCI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> AhciPci {
        AhciPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        ahci_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &AhciPci, pa: &PciArgs) {
        ahci_pci_attach(dev, sc, pa);
    }
    fn detach(_dev: &DevRef, sc: &AhciPci, flags: i32) -> Result<(), Errno> {
        ahci_pci_detach(sc, flags)
    }
    fn activate(dev: &DevRef, sc: &AhciPci, act: i32) -> Option<Result<(), Errno>> {
        Some(ahci_pci_activate(dev, sc, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the front: LZ's match test, the quirk table's flags and the ATI class
    // switch, the interrupt's MSI-or-INTx choice under the quirks, a detach without a core.

    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::pci::pcivar::{FakeChipset, PCI_FLAGS_MSI_ENABLED, PciIntrKind, fake_bus};

    /// Function 0 of device 1 of a fake bus with these ID and class registers, MSI enabled
    /// by the bus or not, INTx on pin A; and the chipset, to read the registers back.
    fn args(id: Pcireg, class: Pcireg, msi: bool) -> (PciArgs, &'static FakeChipset) {
        let mut fake = FakeChipset::new();
        let f = fake.add(0, 1, 0, id, class);
        f.regs[AHCI_PCI_ATI_SB600_MAGIC as usize / 4] = 0x10;
        let fake = fake.leak();
        let pc: PciChipsetRef = fake;
        let mut pa = PciArgs::new(&fake_bus(pc), 1, 0, pc.make_tag(0, 1, 0));
        pa.id = id;
        pa.class = class;
        pa.intrpin = 1;
        if msi {
            pa.flags |= PCI_FLAGS_MSI_ENABLED;
        }
        (pa, fake)
    }

    /// The flags a function's quirk sets.
    fn quirk_flags(pa: &PciArgs) -> i32 {
        let mut flags = 0;
        if let Some(attach) = ahci_lookup_device(pa.id).and_then(|ad| ad.ad_attach) {
            assert!(attach(&mut flags, pa).is_ok());
        }
        flags
    }

    #[test]
    fn matches_ahci_controllers() {
        // QEMU's ich9-ahci: 8086:2922 (82801I AHCI), class 01 06 01.
        assert_eq!(ahci_pci_match(&args(0x2922_8086, 0x0106_0102, true).0), 2);
        assert!(ahci_lookup_device(0x2922_8086).is_some_and(|ad| ad.ad_attach.is_some()));
        // Any AHCI 1.0 SATA function matches by class.
        assert_eq!(ahci_pci_match(&args(0x1234_1af4, 0x0106_0100, true).0), 2);
        // NVMe (01 08 02) and IDE (01 01 8a) functions do not.
        assert_eq!(ahci_pci_match(&args(0x0010_1b36, 0x0108_0200, true).0), 0);
        assert_eq!(ahci_pci_match(&args(0x7010_8086, 0x0101_8a00, true).0), 0);
        // The VT8251 is in the table, but its ad_match refuses it, AHCI class or not.
        assert_eq!(ahci_pci_match(&args(0x3349_1106, 0x0106_0100, true).0), 0);
        // A table entry matches whatever its class (the ASM1061 has no quirk).
        assert_eq!(ahci_pci_match(&args(0x0611_1b21, 0x0101_8f00, true).0), 2);
        assert_eq!(AHCI_DEVICES.len(), 37);
    }

    #[test]
    fn quirks_set_the_controller_flags() {
        assert_eq!(
            quirk_flags(&args(0x2922_8086, 0x0106_0102, true).0),
            AHCI_F_NO_PMP
        );
        assert_eq!(
            quirk_flags(&args(0x3349_1106, 0x0106_0100, true).0),
            AHCI_F_NO_NCQ
        );
        assert_eq!(
            quirk_flags(&args(0x1600_144d, 0x0106_0100, true).0),
            AHCI_F_NO_MSI
        );
        assert_eq!(
            quirk_flags(&args(0x9083_1d17, 0x0106_0100, true).0),
            AHCI_F_NO_MSI
        );
        assert_eq!(quirk_flags(&args(0x0611_1b21, 0x0106_0100, true).0), 0);
        assert_eq!(quirk_flags(&args(0x1234_1af4, 0x0106_0100, true).0), 0);
    }

    #[test]
    fn ati_function_in_ide_mode_switches_to_ahci() {
        // SB600 SATA (1002:4380) set to IDE by the firmware, revision 0x40.
        let (pa, fake) = args(0x4380_1002, 0x0101_8f40, true);
        assert_eq!(quirk_flags(&pa), AHCI_F_IPMS_PROBE);
        assert_eq!(fake.reg(0, 1, 0, PCI_CLASS_REG), Some(0x0106_0140));
        // The lock register is back as it was.
        assert_eq!(fake.reg(0, 1, 0, AHCI_PCI_ATI_SB600_MAGIC), Some(0x10));

        // Already AHCI: the class is left alone.
        let (pa, fake) = args(0x4391_1002, 0x0106_0140, true);
        assert_eq!(quirk_flags(&pa), AHCI_F_IPMS_PROBE);
        assert_eq!(fake.reg(0, 1, 0, PCI_CLASS_REG), Some(0x0106_0140));
    }

    #[test]
    fn msi_unless_the_quirk_or_the_bus_says_no() {
        let (pa, _) = args(0x2922_8086, 0x0106_0102, true);
        let ih = ahci_pci_intr_map(&pa, quirk_flags(&pa)).expect("an interrupt");
        assert_eq!(ih.kind, PciIntrKind::Msi);
        // Samsung's controllers run on INTx.
        let (pa, _) = args(0x1600_144d, 0x0106_0100, true);
        let ih = ahci_pci_intr_map(&pa, quirk_flags(&pa)).expect("an interrupt");
        assert_eq!(ih.kind, PciIntrKind::Intx);
        // A bus without MSI.
        let (pa, _) = args(0x2922_8086, 0x0106_0102, false);
        let ih = ahci_pci_intr_map(&pa, 0).expect("an interrupt");
        assert_eq!(ih.kind, PciIntrKind::Intx);
        // No pin, no MSI: nothing to map.
        let (mut pa, _) = args(0x2922_8086, 0x0106_0102, false);
        pa.intrpin = 0;
        assert!(ahci_pci_intr_map(&pa, 0).is_none());
    }

    #[test]
    fn detach_without_a_core() {
        let psc = AhciPci::new();
        assert!(ahci_pci_detach(&psc, 0).is_ok());
        assert!(psc.core().is_none());
    }
}
/* </TESTS> */

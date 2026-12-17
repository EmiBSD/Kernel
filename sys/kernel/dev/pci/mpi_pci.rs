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
 * Copyright (c) 2005 David Gwynne <dlg@openbsd.org>
 * Copyright (c) 2005 Marco Peereboom <marco@openbsd.org>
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
//! `mpi* at pci?`: the PCI front of mpi(4). It finds and maps the system interface
//! registers (the first memory BAR), turns the expansion ROM off, establishes the interrupt
//! (MSI, else INTx, at `IPL_BIO | IPL_MPSAFE`) and hands the IOC to the core
//! (`kernel::dev::ic::mpi`).
//!
//! Upstream: sys/dev/pci/mpi_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/mpi_pci.rs@e8249449d905
//!
//! ## Deviations
//! - The `__sparc64__` Open Firmware walk for `scsi-initiator-id` is not ported: there is no
//!   such machine here, and `sc_target` stays -1 as on every other machine.
//! - The registers stay mapped after a failed attach or a detach (the C's
//!   `bus_space_unmap`): the mapping moved into the core, which `mpi_attach` keeps when the
//!   IOC may own its frames, and the device window is not reused (as xhci(4)'s and vio(4)'s
//!   fronts). A failed attach and a detach disestablish the interrupt as the C's.
//! - A function attached with no DMA tag (none is: pci(4) passes its own to every function)
//!   is refused with `": no DMA tag"`; the C reads `pa_dmat` unchecked.
//! - `pci_intr_string` always has an answer here, so the establish failure always says
//!   `" at <intrstr>"`.
//! - The interrupt is established on arm64 only (`PciChipset::intr_establish`, until N10):
//!   elsewhere the establish fails as the C's does when the controller refuses.
//! - The detach fails with a child's errno when a child of the adapter (its scsibus and
//!   the disks below) refuses its own detach, where the C returns 0: the C's `mpi_detach`
//!   is empty and unmaps the registers under live children (`docs/OPENBSD_BUGS.md` row
//!   1117); here [`mpi_detach`] detaches them first and the front keeps its interrupt and
//!   the core when one refuses, as autoconf(9) expects of a parent.
//!
//! ## Redesign
//! - LZ's `MpiPciSoftc` with `struct mpi_softc` embedded first and cast back from the device
//!   -> [`MpiPci`], the softc of a native [`Driver`]: the core ([`MpiCore`]) is a counted
//!   handle the core's attach sets once the IOC knows its frames, and the interrupt's cookie
//!   sits under a lock. The chipset and tag are read from the attach arguments where the C
//!   kept them in the softc (`psc_pc`, `psc_tag`): the detach needs only the chipset, which
//!   the cookie's lock keeps beside it.
//! - The interrupt handler gets the softc's counted handle (`IntrHandler::Shared`) and runs
//!   `mpi_intr` once the core is set (0 before: the IOC's interrupts are masked until then).
//! - bio(4)'s entry is [`mpi_pci_bio`], which reads the core from the device's softc: the C
//!   registers `mpi_ioctl` with the softc as its cookie.
//! - mpi.c's `mpi_cd` (`"mpi"`, `DV_DULL`) is this driver's identity: the only `cfattach`
//!   of mpi in the arm64 kernel is this one.

#[cfg(target_arch = "aarch64")]
use hal::cpu::intr::{IPL_BIO, IPL_MPSAFE, InIrq};
use hal::mem::malloc::MArc;
#[cfg(target_arch = "aarch64")]
use hal::mem::malloc::{M_NOWAIT, MBox};
#[cfg(target_arch = "aarch64")]
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
#[cfg(target_arch = "aarch64")]
use crate::dev::device::M_DEVBUF;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
#[cfg(target_arch = "aarch64")]
use crate::dev::ic::mpi::mpi_intr;
use crate::dev::ic::mpi::{MpiAttach, MpiCore, MpiRegs, Regs, mpi_attach, mpi_detach, mpi_ioctl};
#[cfg(target_arch = "aarch64")]
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::pci_matchbyid;
use crate::dev::pci::pci_map::pci_mapreg_type;
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_SYMBIOS_1030, PCI_PRODUCT_SYMBIOS_FC909, PCI_PRODUCT_SYMBIOS_FC909A,
    PCI_PRODUCT_SYMBIOS_FC919, PCI_PRODUCT_SYMBIOS_FC919_1, PCI_PRODUCT_SYMBIOS_FC919X,
    PCI_PRODUCT_SYMBIOS_FC929, PCI_PRODUCT_SYMBIOS_FC929_1, PCI_PRODUCT_SYMBIOS_FC929X,
    PCI_PRODUCT_SYMBIOS_FC939X, PCI_PRODUCT_SYMBIOS_FC949E, PCI_PRODUCT_SYMBIOS_FC949X,
    PCI_PRODUCT_SYMBIOS_SAS1064, PCI_PRODUCT_SYMBIOS_SAS1064A, PCI_PRODUCT_SYMBIOS_SAS1064E,
    PCI_PRODUCT_SYMBIOS_SAS1064E_2, PCI_PRODUCT_SYMBIOS_SAS1066, PCI_PRODUCT_SYMBIOS_SAS1066E,
    PCI_PRODUCT_SYMBIOS_SAS1068, PCI_PRODUCT_SYMBIOS_SAS1068_2, PCI_PRODUCT_SYMBIOS_SAS1068E,
    PCI_PRODUCT_SYMBIOS_SAS1068E_2, PCI_VENDOR_SYMBIOS,
};
use crate::dev::pci::pcireg::{
    PCI_ID_REG, PCI_MAPREG_END, PCI_MAPREG_START, PCI_MAPREG_TYPE_MASK, PCI_MAPREG_TYPE_MEM,
    PCI_ROM_ENABLE, PCI_ROM_REG, pci_id_code,
};
#[cfg(target_arch = "aarch64")]
use crate::dev::pci::pcivar::PciIntr;
use crate::dev::pci::pcivar::{
    Pci, PciArgs, PciChipsetRef, PciEstablished, PciMatchid, Pcireg, Pcitag,
};

/// `struct mpi_pci_softc`.
pub struct MpiPci {
    /// `psc_mpi`: the core, set by `mpi_attach` once the IOC knows its frames.
    core: OnceStatic<MArc<MpiCore>>,
    /// `psc_pc` and `psc_ih`: the chipset and the interrupt's cookie, or `None`.
    ih: Mutexed<Option<(PciChipsetRef, PciEstablished)>>,
}

impl MpiPci {
    /// A softc before its attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The core, once the attach set it.
    pub fn core(&self) -> Option<&MArc<MpiCore>> {
        self.core.get()
    }
}

impl Default for MpiPci {
    fn default() -> Self {
        Self::new()
    }
}

/// mpi(4)'s `cfattach` (`mpi_pci_ca`) and `cfdriver` (mpi.c's `mpi_cd`).
pub struct MpiPciDriver;

/// mpi(4).
pub static MPI: Typed<MpiPciDriver> = Typed::NEW;

/// `mpi_cd.cd_devs`.
static MPI_UNITS: UnitTable = UnitTable::new();

/// One SYMBIOS entry of `mpi_devices`.
const fn mpi_device(pid: u32) -> PciMatchid {
    PciMatchid {
        pm_vid: PCI_VENDOR_SYMBIOS as u16,
        pm_pid: pid as u16,
    }
}

/// `mpi_devices`.
static MPI_DEVICES: [PciMatchid; 22] = [
    mpi_device(PCI_PRODUCT_SYMBIOS_1030),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC909),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC909A),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC919),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC919_1),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC919X),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC929),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC929_1),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC929X),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC939X),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC949E),
    mpi_device(PCI_PRODUCT_SYMBIOS_FC949X),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1064),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1064A),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1064E_2),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1064E),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1066),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1066E),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1068),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1068_2),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1068E),
    mpi_device(PCI_PRODUCT_SYMBIOS_SAS1068E_2),
];

/// `mpi_pci_match`.
pub fn mpi_pci_match(pa: &PciArgs) -> i32 {
    pci_matchbyid(pa, &MPI_DEVICES)
}

/// The attach's "find the appropriate memory base": the first BAR from
/// `PCI_MAPREG_START` whose type is memory, with its type bits.
fn mpi_pci_membar(pc: PciChipsetRef, tag: Pcitag) -> Option<(i32, Pcireg)> {
    (PCI_MAPREG_START..PCI_MAPREG_END)
        .step_by(size_of::<Pcireg>())
        .map(|r| (r, pci_mapreg_type(pc, tag, r)))
        .find(|&(_, memtype)| memtype & PCI_MAPREG_TYPE_MASK == PCI_MAPREG_TYPE_MEM)
}

/// `mpi_intr` through the softc's counted handle: nothing before the core is set.
#[cfg(target_arch = "aarch64")]
fn mpi_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<MpiPci>()
        .and_then(MpiPci::core)
        .map_or(0, mpi_intr)
}

/// The interrupt's name (`sc->sc_dev.dv_xname`), kept for good: an interrupt's name is
/// `&'static` (its event counter keeps it).
#[cfg(target_arch = "aarch64")]
fn mpi_pci_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("mpi"),
        None => "mpi",
    }
}

/// `pci_intr_establish(psc->psc_pc, ih, IPL_BIO | IPL_MPSAFE, mpi_intr, sc, DEVNAME(sc))`.
#[cfg(target_arch = "aarch64")]
fn mpi_pci_establish(dev: &DevRef, pc: PciChipsetRef, ih: PciIntr) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(mpi_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_BIO | IPL_MPSAFE, None, h, mpi_pci_intrname(dev))
}

/// `pci_mapreg_map(pa, r, memtype, 0, ..)`: the system interface registers.
#[cfg(target_arch = "aarch64")]
fn mpi_pci_map(
    pa: &PciArgs,
    r: i32,
    memtype: Pcireg,
) -> Result<hal::dev::mmio::Mmio<MpiRegs>, Errno> {
    crate::dev::pci::pci_map::pci_mapreg_map(pa, r, memtype, hal::dev::mmio::DevCache::Device, 0)
        .map(|(regs, _size)| regs)
}

/// The registers are mapped on arm64 only until N10 (`pci_mapreg_map`).
#[cfg(not(target_arch = "aarch64"))]
fn mpi_pci_map(
    _pa: &PciArgs,
    _r: i32,
    _memtype: Pcireg,
) -> Result<hal::dev::mmio::Mmio<MpiRegs>, Errno> {
    Err(Errno::ENXIO)
}

/// bio(4)'s entry for an mpi device: `mpi_ioctl` on the core of the device's softc.
/// `ENXIO` for a device without one (none: bio(4) knows the device only once the core is
/// set).
fn mpi_pci_bio(dev: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
    let core = dev
        .softc()
        .downcast_ref::<MpiPci>()
        .and_then(MpiPci::core)
        .ok_or(Errno::ENXIO)?;
    mpi_ioctl(core, cmd, addr)
}

/// `mpi_pci_attach`.
pub fn mpi_pci_attach(dev: &DevRef, psc: &MpiPci, pa: &PciArgs) {
    let (pc, tag) = (pa.pc, pa.tag);

    // find the appropriate memory base
    let Some((r, memtype)) = mpi_pci_membar(pc, tag) else {
        printf(format_args!(
            ": unable to locate system interface registers\n"
        ));
        return;
    };

    let Ok(regs) = mpi_pci_map(pa, r, memtype) else {
        printf(format_args!(": unable to map system interface registers\n"));
        return;
    };

    // disable the expansion rom
    pc.conf_write(
        tag,
        PCI_ROM_REG,
        pc.conf_read(tag, PCI_ROM_REG) & !PCI_ROM_ENABLE,
    );

    // hook up the interrupt
    let Some(ih) = pc.intr_map_msi(pa).or_else(|| pc.intr_map(pa)) else {
        printf(format_args!(": unable to map interrupt\n"));
        return;
    };
    let intrstr = pc.intr_string(ih);
    #[cfg(target_arch = "aarch64")]
    let cookie = mpi_pci_establish(dev, pc, ih);
    #[cfg(not(target_arch = "aarch64"))]
    let cookie: Option<PciEstablished> = None;
    let Some(cookie) = cookie else {
        printf(format_args!(": unable to map interrupt at {intrstr}\n"));
        return;
    };
    *psc.ih.lock() = Some((pc, cookie));
    printf(format_args!(": {intrstr}"));

    let spi =
        pc.conf_read(tag, PCI_ID_REG) == pci_id_code(PCI_VENDOR_SYMBIOS, PCI_PRODUCT_SYMBIOS_1030);

    // pci(4) passes its tag to every function; a function without one is refused.
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        mpi_pci_disestablish(psc);
        return;
    };

    let a = MpiAttach {
        dev,
        xname: *dev.xname_bytes(),
        regs: Regs::Hw(regs),
        dmat,
        spi,
        cell: &psc.core,
        bio: mpi_pci_bio,
    };
    if mpi_attach(a).is_err() {
        // error printed by mpi_attach
        mpi_pci_disestablish(psc);
    }
}

/// `pci_intr_disestablish(psc->psc_pc, psc->psc_ih)`, once.
fn mpi_pci_disestablish(psc: &MpiPci) {
    let cookie = psc.ih.lock().take();
    #[cfg(target_arch = "aarch64")]
    if let Some((pc, e)) = cookie {
        pc.intr_disestablish(e);
    }
    #[cfg(not(target_arch = "aarch64"))]
    drop(cookie);
}

/// `mpi_pci_detach`: the core's children, bio(4) and sensors first, then the interrupt.
///
/// # Errors
///
/// A child's refusal to detach (`mpi_detach`); the interrupt stays then.
pub fn mpi_pci_detach(dev: &DevRef, psc: &MpiPci, flags: i32) -> Result<(), Errno> {
    if let Some(core) = psc.core() {
        mpi_detach(core, dev, flags)?;
    }
    mpi_pci_disestablish(psc);
    Ok(())
}

impl Driver for MpiPciDriver {
    const NAME: &'static [u8] = b"mpi";
    const CLASS: Devclass = DV_DULL;
    type Bus = Pci;
    type Softc = MpiPci;
    fn units() -> &'static UnitTable {
        &MPI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> MpiPci {
        MpiPci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        mpi_pci_match(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &MpiPci, pa: &PciArgs) {
        mpi_pci_attach(dev, sc, pa);
    }
    fn detach(dev: &DevRef, sc: &MpiPci, flags: i32) -> Result<(), Errno> {
        mpi_pci_detach(dev, sc, flags)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dev::pci::pcivar::{FakeChipset, PciChipset, fake_bus};

    /// The arguments of function `dev` of bus 0 of `pc`, with `id`.
    fn args(pc: &'static FakeChipset, dev: u32, id: u32) -> PciArgs {
        let mut pa = PciArgs::new(&fake_bus(pc), dev, 0, pc.make_tag(0, dev, 0));
        pa.id = id;
        pa
    }

    #[test]
    fn every_symbios_mpt_id_matches_and_nothing_else() {
        let pc = FakeChipset::new().leak();
        let products = [
            PCI_PRODUCT_SYMBIOS_1030,
            PCI_PRODUCT_SYMBIOS_FC909,
            PCI_PRODUCT_SYMBIOS_FC909A,
            PCI_PRODUCT_SYMBIOS_FC919,
            PCI_PRODUCT_SYMBIOS_FC919_1,
            PCI_PRODUCT_SYMBIOS_FC919X,
            PCI_PRODUCT_SYMBIOS_FC929,
            PCI_PRODUCT_SYMBIOS_FC929_1,
            PCI_PRODUCT_SYMBIOS_FC929X,
            PCI_PRODUCT_SYMBIOS_FC939X,
            PCI_PRODUCT_SYMBIOS_FC949E,
            PCI_PRODUCT_SYMBIOS_FC949X,
            PCI_PRODUCT_SYMBIOS_SAS1064,
            PCI_PRODUCT_SYMBIOS_SAS1064A,
            PCI_PRODUCT_SYMBIOS_SAS1064E_2,
            PCI_PRODUCT_SYMBIOS_SAS1064E,
            PCI_PRODUCT_SYMBIOS_SAS1066,
            PCI_PRODUCT_SYMBIOS_SAS1066E,
            PCI_PRODUCT_SYMBIOS_SAS1068,
            PCI_PRODUCT_SYMBIOS_SAS1068_2,
            PCI_PRODUCT_SYMBIOS_SAS1068E,
            PCI_PRODUCT_SYMBIOS_SAS1068E_2,
        ];
        for p in products {
            let pa = args(pc, 0, pci_id_code(PCI_VENDOR_SYMBIOS, p));
            assert_eq!(mpi_pci_match(&pa), 1, "product {p:#x}");
            // The same product of another vendor is not an mpi.
            let pa = args(pc, 0, pci_id_code(0x1af4, p));
            assert_eq!(mpi_pci_match(&pa), 0, "vendor 0x1af4, product {p:#x}");
        }
        // Symbios's mpii(4) and siop(4) parts are not mpi's.
        for p in [0x0072, 0x0086, 0x000f, 0x0012] {
            let pa = args(pc, 0, pci_id_code(PCI_VENDOR_SYMBIOS, p));
            assert_eq!(mpi_pci_match(&pa), 0, "product {p:#x}");
        }
    }

    #[test]
    fn the_registers_are_the_first_memory_bar() {
        // (the BARs' type bits by index, the BAR found): I/O BARs are skipped.
        let cases: &[(&[(usize, u32)], Option<i32>)] = &[
            (&[(0, 1), (1, 0)], Some(0x14)),
            (&[(0, 0), (1, 1)], Some(0x10)),
            (&[(0, 1), (1, 4), (3, 0)], Some(0x14)),
            (&[(0, 1), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1)], None),
        ];
        for (n, &(bars, want)) in cases.iter().enumerate() {
            let mut fake = FakeChipset::new();
            let f = fake.add(0, 1, 0, pci_id_code(PCI_VENDOR_SYMBIOS, 0x0054), 0);
            // Every BAR an I/O space first (a zero register would read as memory).
            for i in 0..6 {
                f.regs[4 + i] = 1;
            }
            for &(i, ty) in bars {
                f.regs[4 + i] = ty;
            }
            let pc = fake.leak();
            let got = mpi_pci_membar(pc, pc.make_tag(0, 1, 0)).map(|(r, _)| r);
            assert_eq!(got, want, "case {n}");
        }
    }

    #[test]
    fn a_new_softc_has_no_core_and_no_interrupt() {
        let p = MpiPci::new();
        assert!(p.core().is_none());
        assert!(p.ih.lock().is_none());
        // Its detach then has nothing to undo (`mpi_detach` is not reached).
        mpi_pci_disestablish(&p);
        assert!(p.ih.lock().is_none());
    }
}
/* </TESTS> */

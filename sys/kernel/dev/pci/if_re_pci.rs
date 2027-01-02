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
//! `re* at pci?`: the PCI front of re(4) for the Realtek 8169 and the 8139C+: powers the
//! function up, maps its registers, establishes the interrupt (MSI, else INTx), turns PCIe
//! power saving off and attaches the chip (`kernel::dev::ic::re`).
//!
//! Upstream: sys/dev/pci/if_re_pci.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/if_re_pci.rs@e8249449d905
//!
//! It matches `re_pci_devices[]`, the Linksys EG1032 by its subsystem id, and the RT8139 at
//! PCI revision 0x20 (an 8139C+; rl(4) takes it only at revision 0x10). QEMU's `rtl8139` is
//! such an 8139C+.
//!
//! ## Deviations
//! - `SMALL_KERNEL` is not defined: the PMCSR write for wake on LAN is here.
//! - The registers are unmapped when the interrupt cannot be mapped or established (the C
//!   returns with them mapped) and when `re_attach` fails, as the C does there.
//! - A detach leaves the core and its registers mapped (`kernel::dev::ic::re`'s deviations):
//!   the C's `bus_space_unmap` of `re_pci_detach` is not made.
//! - `re_pci_activate` of a function whose attach never made a core does nothing.
//!
//! ## Redesign
//! - LZ's `RePciSoftc` (`struct rl_softc` embedded first, cast back from the device by
//!   `re_pci_sc`, `unsafe impl Softc`) -> [`RePci`], the softc of a native [`Driver`]: the
//!   core the attach publishes once it exists (`&'static RlCore`, leaked by `re_attach`), the
//!   chipset set once, the interrupt's cookie under a lock. The handler gets the softc's
//!   counted handle (`IntrHandler::Shared`) and reads the core from it, so an interrupt
//!   before the core exists is "not mine" (nvme(4)'s front, OPENBSD_BUGS 323).
//! - `re_pci_ca` is [`RePciDriver`] (`RE`); re.c's `re_cd` (`"re"`, `DV_IFNET`) is its
//!   identity, the one `cfattach` of re in the arm64 kernel.
//! - The flags the front finds (`RL_FLAG_MSI`, `RL_FLAG_PCIE`) and the product id travel to
//!   `re_attach` in [`RlAttach`] instead of being written into a softc it shares.

use hal::cpu::intr::{IPL_MPSAFE, IPL_NET, InIrq};
use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::net::if_::{IFF_RUNNING, IFF_UP};

use crate::base::prf::printf;
use crate::dev::device::{
    DV_IFNET, DVACT_RESUME, DVACT_SUSPEND, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed,
    UnitTable,
};
use crate::dev::ic::re::{RlAttach, RlCore, re_attach, re_detach, re_init, re_intr, re_stop};
use crate::dev::ic::rtl81x9reg::{
    RL_CFG2, RL_CFG2_MSI, RL_EE_MODE, RL_EECMD, RL_EEMODE_OFF, RL_FLAG_MSI, RL_FLAG_PCIE,
    RL_PCI_LOIO, RL_PCI_LOMEM, RL_PCI_LOMEM64, RL_PCI_PMCSR, RL_PME_EN, RlRegs,
};
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::{pci_get_capability, pci_matchbyid, pci_set_powerstate};
use crate::dev::pci::pci_map::{pci_mapreg_map_regs, pci_mapreg_unmap_regs};
use crate::dev::pci::pcidevs::{
    PCI_PRODUCT_COREGA_CGLAPCIGT, PCI_PRODUCT_DLINK_DGE528T, PCI_PRODUCT_DLINK_DGE530T_C1,
    PCI_PRODUCT_LINKSYS_EG1032, PCI_PRODUCT_REALTEK_E2500V2, PCI_PRODUCT_REALTEK_E2600,
    PCI_PRODUCT_REALTEK_RT8101E, PCI_PRODUCT_REALTEK_RT8139, PCI_PRODUCT_REALTEK_RT8168,
    PCI_PRODUCT_REALTEK_RT8168_2, PCI_PRODUCT_REALTEK_RT8169, PCI_PRODUCT_REALTEK_RT8169SC,
    PCI_PRODUCT_TTTECH_MC322, PCI_PRODUCT_USR2_USR997902, PCI_VENDOR_COREGA, PCI_VENDOR_DLINK,
    PCI_VENDOR_LINKSYS, PCI_VENDOR_REALTEK, PCI_VENDOR_TTTECH, PCI_VENDOR_USR2,
};
use crate::dev::pci::pcireg::{
    PCI_CAP_PCIEXPRESS, PCI_MAPREG_MEM_TYPE_32BIT, PCI_MAPREG_MEM_TYPE_64BIT, PCI_MAPREG_TYPE_IO,
    PCI_MAPREG_TYPE_MEM, PCI_PCIE_LCSR, PCI_PCIE_LCSR_ASPM_L0S, PCI_PCIE_LCSR_ASPM_L1,
    PCI_PCIE_LCSR_ECPM, PCI_PMCSR_STATE_D0, PCI_SUBSYS_ID_REG, PciProductId, PciVendorId,
    pci_product, pci_revision, pci_vendor,
};
use crate::dev::pci::pcivar::{
    Pci, PciArgs, PciChipsetRef, PciEstablished, PciIntr, PciMatchid, Pcireg,
};

/// `RE_LINKSYS_EG1032_SUBID`.
pub const RE_LINKSYS_EG1032_SUBID: u32 = 0x00241737;

/// `struct re_pci_softc`: the core once `re_attach` made it, the chipset, the interrupt.
pub struct RePci {
    /// The chip half, published once attached.
    core: OnceStatic<&'static RlCore>,
    /// `sc_pc`.
    pc: OnceStatic<PciChipsetRef>,
    /// `sc_ih`: the established interrupt.
    ih: Mutexed<Option<PciEstablished>>,
}

impl RePci {
    /// The softc before the attach.
    pub const fn new() -> Self {
        Self {
            core: OnceStatic::new(),
            pc: OnceStatic::new(),
            ih: Mutexed::new(hal::cpu::intr::IPL_NONE, None),
        }
    }

    /// The chip half, once attached.
    pub fn core(&self) -> Option<&'static RlCore> {
        self.core.get().copied()
    }
}

impl Default for RePci {
    fn default() -> Self {
        Self::new()
    }
}

/// re(4)'s PCI driver: `re_pci_ca` with `re_cd`.
pub struct RePciDriver;

/// The driver's entry, which ioconf names.
pub static RE: Typed<RePciDriver> = Typed::NEW;

/// `re_cd`'s units.
static RE_UNITS: UnitTable = UnitTable::new();

/// `{ vendor, product }` of `re_pci_devices[]`.
const fn id(vendor: u32, product: u32) -> PciMatchid {
    PciMatchid {
        pm_vid: vendor as PciVendorId,
        pm_pid: product as PciProductId,
    }
}

/// `re_pci_devices[]`.
pub static RE_PCI_DEVICES: [PciMatchid; 12] = [
    id(PCI_VENDOR_COREGA, PCI_PRODUCT_COREGA_CGLAPCIGT),
    id(PCI_VENDOR_DLINK, PCI_PRODUCT_DLINK_DGE528T),
    id(PCI_VENDOR_DLINK, PCI_PRODUCT_DLINK_DGE530T_C1),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_E2500V2),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_E2600),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_RT8101E),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_RT8168),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_RT8168_2),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_RT8169),
    id(PCI_VENDOR_REALTEK, PCI_PRODUCT_REALTEK_RT8169SC),
    id(PCI_VENDOR_TTTECH, PCI_PRODUCT_TTTECH_MC322),
    id(PCI_VENDOR_USR2, PCI_PRODUCT_USR2_USR997902),
];

/// Whether a function with id `pa_id`, class `pa_class` and subsystem id `subid` is one
/// `re_pci_probe` takes beside `re_pci_devices[]`: the C+ mode 8139 (revision 0x20) and the
/// Linksys EG1032 with its own subsystem id.
pub fn re_pci_probe_quirk(pa_id: u32, pa_class: u32, subid: u32) -> bool {
    // C+ mode 8139's
    if pci_vendor(pa_id) == PCI_VENDOR_REALTEK
        && pci_product(pa_id) == PCI_PRODUCT_REALTEK_RT8139
        && pci_revision(pa_class) == 0x20
    {
        return true;
    }

    pci_vendor(pa_id) == PCI_VENDOR_LINKSYS
        && pci_product(pa_id) == PCI_PRODUCT_LINKSYS_EG1032
        && subid == RE_LINKSYS_EG1032_SUBID
}

/// `re_pci_probe`: probe for a Realtek 8169/8110 chip. Check the PCI vendor and device IDs
/// against our list and return a device name if we find a match.
pub fn re_pci_probe(pa: &PciArgs) -> i32 {
    let subid = pa.pc.conf_read(pa.tag, PCI_SUBSYS_ID_REG);

    if re_pci_probe_quirk(pa.id, pa.class, subid) {
        return 1;
    }

    pci_matchbyid(pa, &RE_PCI_DEVICES)
}

/// The core behind the handler's argument, once attached.
fn re_pci_core(arg: &AnyArc) -> Option<&'static RlCore> {
    arg.downcast_ref::<RePci>().and_then(RePci::core)
}

/// `re_intr` through the softc: not mine until the core exists.
fn re_pci_intr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    re_pci_core(arg).map_or(0, re_intr)
}

/// `sc->sc_dev.dv_xname` for the interrupt's name, which must outlive the handler: a copy
/// leaked once per attach (an attach is once per device).
fn re_pci_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("re"),
        None => "re",
    }
}

/// `pci_intr_establish(pc, ih, IPL_NET | IPL_MPSAFE, re_intr, sc, dv_xname)`.
fn re_pci_establish(dev: &DevRef, pc: PciChipsetRef, ih: PciIntr) -> Option<PciEstablished> {
    let h = IntrHandler::Shared(re_pci_intr, dev.softc().clone());
    pc.intr_establish(ih, IPL_NET | IPL_MPSAFE, None, h, re_pci_intrname(dev))
}

/// The register BAR: the 64-bit memory BAR, else the 32-bit one, else the I/O BAR (ports on
/// amd64).
fn re_pci_map(pa: &PciArgs) -> Result<RlRegs, Errno> {
    use hal::dev::mmio::DevCache;

    let map = |reg: u32, type_: Pcireg| {
        pci_mapreg_map_regs(pa, reg as i32, type_, DevCache::Device, 0).map(|(m, _)| RlRegs::new(m))
    };
    map(
        RL_PCI_LOMEM64,
        PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_64BIT,
    )
    .or_else(|_| {
        map(
            RL_PCI_LOMEM,
            PCI_MAPREG_TYPE_MEM | PCI_MAPREG_MEM_TYPE_32BIT,
        )
    })
    .or_else(|_| map(RL_PCI_LOIO, PCI_MAPREG_TYPE_IO))
}

/// `re_pci_attach`: PCI-specific attach routine.
pub fn re_pci_attach(dev: &DevRef, psc: &RePci, pa: &PciArgs) {
    let pc = pa.pc;
    let mut flags = 0;

    pci_set_powerstate(pc, pa.tag, PCI_PMCSR_STATE_D0 as i32);

    // SMALL_KERNEL is not defined: enable power management for wake on lan.
    pc.conf_write(pa.tag, RL_PCI_PMCSR as i32, RL_PME_EN);

    // Map control/status registers.
    let Ok(regs) = re_pci_map(pa) else {
        printf(format_args!(": can't map mem or i/o space\n"));
        return;
    };
    let Some(dmat) = pa.dmat else {
        printf(format_args!(": no DMA tag\n"));
        pci_mapreg_unmap_regs(regs.into_regs());
        return;
    };

    // Allocate interrupt
    let ih = match pc.intr_map_msi(pa) {
        Some(ih) => {
            flags |= RL_FLAG_MSI;
            Some(ih)
        }
        None => pc.intr_map(pa),
    };
    let Some(ih) = ih else {
        printf(format_args!(": couldn't map interrupt\n"));
        pci_mapreg_unmap_regs(regs.into_regs());
        return;
    };
    let intrstr = pc.intr_string(ih);

    let cookie = re_pci_establish(dev, pc, ih);
    let Some(cookie) = cookie else {
        printf(format_args!(": couldn't establish interrupt at {intrstr}"));
        pci_mapreg_unmap_regs(regs.into_regs());
        return;
    };
    let barrier = Some(cookie.handle());
    *psc.ih.lock() = Some(cookie);
    let _ = psc.pc.set(pc);

    // PCI Express check.
    if let Some((offset, _)) = pci_get_capability(pc, pa.tag, PCI_CAP_PCIEXPRESS) {
        // Disable PCIe ASPM and ECPM.
        let mut reg = pc.conf_read(pa.tag, offset + PCI_PCIE_LCSR);
        reg &= !(PCI_PCIE_LCSR_ASPM_L0S | PCI_PCIE_LCSR_ASPM_L1 | PCI_PCIE_LCSR_ECPM);
        pc.conf_write(pa.tag, offset + PCI_PCIE_LCSR, reg);
        flags |= RL_FLAG_PCIE;
    }

    if !(pci_vendor(pa.id) == PCI_VENDOR_REALTEK
        && pci_product(pa.id) == PCI_PRODUCT_REALTEK_RT8139)
    {
        regs.csr_write_1(RL_EECMD, RL_EE_MODE);
        let mut cfg = regs.csr_read_1(RL_CFG2);
        if flags & RL_FLAG_MSI != 0 {
            cfg |= RL_CFG2_MSI;
            regs.csr_write_1(RL_CFG2, cfg);
        } else if cfg & RL_CFG2_MSI != 0 {
            cfg &= !RL_CFG2_MSI;
            regs.csr_write_1(RL_CFG2, cfg);
        }
        regs.csr_write_1(RL_EECMD, RL_EEMODE_OFF);
    }

    let a = RlAttach {
        regs,
        dmat,
        flags,
        product: pci_product(pa.id) as u16,
        barrier,
    };

    // Call bus-independent attach routine
    match re_attach(dev, a, intrstr.as_bytes()) {
        Ok(sc) => {
            let _ = psc.core.set(sc);
        }
        Err(regs) => {
            re_pci_disestablish(psc);
            pci_mapreg_unmap_regs(regs.into_regs());
        }
    }
}

/// `pci_intr_disestablish(sc_pc, sc_ih)`, the cookie taken out of the softc first.
fn re_pci_disestablish(psc: &RePci) {
    let cookie = psc.ih.lock().take();
    if let (Some(e), Some(pc)) = (cookie, psc.pc.get()) {
        pc.intr_disestablish(e);
    }
}

/// `re_pci_detach`.
pub fn re_pci_detach(psc: &RePci) -> Result<(), Errno> {
    if let Some(sc) = psc.core() {
        re_detach(sc);
    }

    // Disable interrupts
    re_pci_disestablish(psc);

    // Free pci resources: the core keeps its registers (the module's deviations).
    Ok(())
}

/// `re_pci_activate`.
pub fn re_pci_activate(psc: &RePci, act: i32) -> Result<(), Errno> {
    let Some(sc) = psc.core() else {
        return Ok(());
    };
    let ifp = sc.ifp();

    match act {
        DVACT_SUSPEND if ifp.if_flags.get() & IFF_RUNNING != 0 => re_stop(sc),
        DVACT_RESUME if ifp.if_flags.get() & IFF_UP != 0 => {
            let _ = re_init(sc);
        }
        _ => {}
    }
    Ok(())
}

impl Driver for RePciDriver {
    const NAME: &'static [u8] = b"re";
    const CLASS: Devclass = DV_IFNET;
    type Bus = Pci;
    type Softc = RePci;
    fn units() -> &'static UnitTable {
        &RE_UNITS
    }
    fn softc(_id: &Ident<'_>) -> RePci {
        RePci::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, pa: &PciArgs) -> i32 {
        re_pci_probe(pa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &RePci, pa: &PciArgs) {
        re_pci_attach(dev, sc, pa);
    }
    fn detach(_dev: &DevRef, sc: &RePci, _flags: i32) -> Result<(), Errno> {
        re_pci_detach(sc)
    }
    fn activate(_dev: &DevRef, sc: &RePci, act: i32) -> Option<Result<(), Errno>> {
        Some(re_pci_activate(sc, act))
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_8139cplus_is_taken_at_revision_0x20_only() {
        let id = (PCI_PRODUCT_REALTEK_RT8139 << 16) | PCI_VENDOR_REALTEK;
        assert!(re_pci_probe_quirk(id, 0x0200_0020, 0));
        assert!(!re_pci_probe_quirk(id, 0x0200_0010, 0));
        let eg = (PCI_PRODUCT_LINKSYS_EG1032 << 16) | PCI_VENDOR_LINKSYS;
        assert!(re_pci_probe_quirk(eg, 0, RE_LINKSYS_EG1032_SUBID));
        assert!(!re_pci_probe_quirk(eg, 0, 0));
    }

    // The register BAR: memory where the card has it, else the I/O BAR, which is ports on a
    // host whose I/O space is the CPU's.
    #[test]
    fn a_card_without_a_memory_bar_is_reached_through_its_ports() {
        use crate::dev::pci::pcivar::{FakeChipset, PciSpace, fake_bus};
        use crate::testutil;
        use hal::dev::pio::{peek, port_test_reset};
        use hal::dev::regs::BusRegs;

        testutil::install();
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        port_test_reset();
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);
        let frame = std::boxed::Box::into_raw(std::boxed::Box::new(Page([0; 4096])));

        let id = (PCI_PRODUCT_REALTEK_RT8169 << 16) | PCI_VENDOR_REALTEK;
        let mut fake = FakeChipset::new();
        fake.io_ports = true;
        let cpu = frame.expose_provenance() as u64;
        fake.ranges.push((PciSpace::Mem, 0xfebd_0000, cpu, 0x1000));
        fake.add(0, 3, 0, id, 0x0200_0000)
            .bar(0, 0x100, PCI_MAPREG_TYPE_IO, 0xc100);
        fake.add(0, 4, 0, id, 0x0200_0000)
            .bar(0, 0x100, PCI_MAPREG_TYPE_IO, 0xc200)
            .bar(1, 0x100, PCI_MAPREG_TYPE_MEM, 0xfebd_0000);
        let pc: PciChipsetRef = fake.leak();
        let args = |dev| PciArgs::new(&fake_bus(pc), dev, 0, pc.make_tag(0, dev, 0));

        let Ok(regs) = re_pci_map(&args(3)) else {
            panic!("the I/O BAR not mapped");
        };
        regs.csr_write_1(RL_EECMD, RL_EE_MODE);
        assert_eq!(u32::from(peek(0xc100 + RL_EECMD as u16)), RL_EE_MODE);
        assert_eq!(regs.csr_read_1(RL_EECMD), RL_EE_MODE);
        // Given back, the ports can be mapped again.
        pci_mapreg_unmap_regs(regs.into_regs());
        let again = re_pci_map(&args(3)).map(RlRegs::into_regs);
        assert!(matches!(again, Ok(BusRegs::Port(_))));

        let mem = re_pci_map(&args(4)).map(RlRegs::into_regs);
        assert!(matches!(mem, Ok(BusRegs::Mem(_))));
    }
}
/* </TESTS> */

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
 * Copyright (c) 2021 Patrick Wildt <patrick@blueri.se>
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
//! The System MMU on the device tree: `arch/arm64/dev/smmu_fdt.c` (`smmu* at fdt?`).
//!
//! Upstream: sys/arch/arm64/dev/smmu_fdt.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/smmu_fdt.rs@e8249449d905
//!
//! Matches `arm,mmu-500`, `arm,smmu-v2` and `arm,smmu-v3`, maps the registers, attaches the
//! version's core (`smmu.rs`), establishes its interrupts and registers it as the node's
//! IOMMU (`ofw_misc`), so the nodes whose `iommus` (and the host bridges whose `iommu-map`)
//! name it get their DMA tags through it.
//!
//! ## Deviations
//! - A node compatible with both an SMMUv2 and an SMMUv3 is attached as an SMMUv3 only (the
//!   C runs both attaches on one softc, the second's answer deciding); no device tree has
//!   such a node.
//! - A node offered without a DMA tag (`fa_dmat`, which the C always has) is `panic(9)`:
//!   the SMMU's tables and queues are allocated through it.
//!
//! ## Redesign
//! - `struct smmu_fdt_softc` (the SMMU's softc first, an `struct iommu_device` written once
//!   by the attach in an `UnsafeCell<MaybeUninit<_>>`, the v3 interrupt handles as raw
//!   pointer cells) is split: the core is a [`SmmuCore`] made whole by the attach and leaked
//!   (an SMMU never detaches), registered as the node's [`Iommu`] (the core is the cookie;
//!   `id_map` and `id_reserve` are the trait's methods, which call [`smmu_fdt_map`] and
//!   [`smmu_fdt_reserve`]); the device's softc ([`SmmuFdtDev`]) keeps the v3 handles.
//! - `smmu_fdt_ca` -> [`SMMU_FDT`], a `Driver` over the `fdt` bus (decision 46); its units
//!   are [`SMMU_UNITS`], the C's `smmu_cd`'s.
//! - The interrupt cookies are counted ([`smmu_irq_cookie`]): a context bank's whose
//!   establish fails is dropped there (the C's `free`).
//! - The interrupts' name is the device's name copied once into a leaked `M_DEVBUF` block
//!   (the C lends `dv_xname`, which lives as long).

use hal::cpu::intr::IPL_TTY;
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::arm64::fdt::{Fdt, FdtArgs};
use crate::dev::arm64::intr::{IntrHandle, arm_intr_establish_fdt_idx};
use crate::dev::arm64::smmu::{
    smmu_device_map, smmu_irq_cookie, smmu_reserve_region, smmu_v2_attach, smmu_v2_context_irq,
    smmu_v2_global_irq, smmu_v3_attach, smmu_v3_event_irq, smmu_v3_gerr_irq, smmu_v3_priq_irq,
};
use crate::dev::arm64::smmuvar::SmmuCore;
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{
    DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intr::IntrHandler;
use crate::dev::ofw::fdt::{OF_getindex, OF_getpropint, OF_getproplen, OF_is_compatible};
use crate::dev::ofw::ofw_misc::{Iommu, iommu_device_register};

/// `struct smmu_fdt_softc`'s own part: `struct smmu_v3_fdt_softc`'s interrupt handles (the
/// v2 softc is empty). The SMMU itself is the leaked [`SmmuCore`].
pub struct SmmuFdtDev {
    /// `sc_eih`: the event queue's interrupt.
    eih: OnceStatic<IntrHandle>,
    /// `sc_gih`: the global error interrupt.
    gih: OnceStatic<IntrHandle>,
    /// `sc_pih`: the PRI queue's interrupt.
    pih: OnceStatic<IntrHandle>,
}

/// `smmu_fdt_ca` with `smmu_cd`'s constants.
pub struct SmmuFdtDriver;

/// The driver `cfdata[]`'s `smmu* at fdt?` row names (`Cfdata::native`).
pub static SMMU_FDT: Typed<SmmuFdtDriver> = Typed::NEW;

/// `smmu_cd`'s `cd_devs`: the SMMUs of every attachment.
pub static SMMU_UNITS: UnitTable = UnitTable::new();

impl Driver for SmmuFdtDriver {
    const NAME: &'static [u8] = b"smmu";
    const CLASS: Devclass = DV_DULL;
    type Bus = Fdt;
    type Softc = SmmuFdtDev;
    fn units() -> &'static UnitTable {
        &SMMU_UNITS
    }
    fn softc(_id: &Ident<'_>) -> SmmuFdtDev {
        SmmuFdtDev {
            eih: OnceStatic::new(),
            gih: OnceStatic::new(),
            pih: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        smmu_fdt_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &SmmuFdtDev, fa: &FdtArgs) {
        smmu_fdt_attach(dev, sc, fa);
    }
}

/// `smmu_fdt_match`: an MMU-500, an SMMUv2 or an SMMUv3.
pub fn smmu_fdt_match(fa: &FdtArgs) -> i32 {
    i32::from(smmu_fdt_compatible(fa.node))
}

/// The node is one of the three SMMUs this driver knows.
fn smmu_fdt_compatible(node: i32) -> bool {
    OF_is_compatible(node, b"arm,mmu-500")
        || OF_is_compatible(node, b"arm,smmu-v2")
        || OF_is_compatible(node, b"arm,smmu-v3")
}

/// `smmu_fdt_attach`'s mapping: the node's first `reg` through its bus, or the line the C
/// prints when there is none or it cannot be mapped.
fn smmu_fdt_map_regs(fa: &FdtArgs) -> Result<Mmio<Untyped>, &'static str> {
    let Some(reg) = fa.reg().first() else {
        return Err(": no registers\n");
    };
    fa.bus
        .map::<Untyped>(reg.addr, reg.size, DevCache::Device)
        .map_err(|_| ": can't map registers\n")
}

/// `smmu_fdt_attach`: map the registers, attach the version's core with its interrupts,
/// and register it as the node's IOMMU.
pub fn smmu_fdt_attach(dev: &DevRef, sc: &SmmuFdtDev, fa: &FdtArgs) {
    let regs = match smmu_fdt_map_regs(fa) {
        Ok(regs) => regs,
        Err(line) => {
            printf(format_args!("{line}"));
            return;
        }
    };
    let Some(dmat) = fa.dmat() else {
        kpanic(format_args!("{}: no DMA tag", dev.xname()));
    };

    let node = fa.node;
    let ret = if OF_is_compatible(node, b"arm,smmu-v3") {
        smmu_v3_fdt_attach(dev, sc, node, regs, dmat)
    } else if OF_is_compatible(node, b"arm,mmu-500") || OF_is_compatible(node, b"arm,smmu-v2") {
        smmu_v2_fdt_attach(dev, node, regs, dmat)
    } else {
        Err(Errno::ENXIO)
    };
    let Ok(core) = ret else {
        return;
    };

    iommu_device_register(node, core);
}

/// The core over `regs`, leaked: an SMMU never detaches, and its domains, tags and
/// interrupt cookies name it for good.
fn smmu_fdt_core(core: SmmuCore) -> &'static SmmuCore {
    let Some(core) = MBox::new(M_DEVBUF, hal::mem::malloc::M_WAITOK, core) else {
        kpanic(format_args!("smmu_fdt_attach: out of memory"));
    };
    MBox::leak(core)
}

/// `dv_xname` for the interrupts' names: a copy leaked once per device (`"smmu"` when
/// memory is short, as the PCI drivers' names).
pub fn smmu_fdt_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("smmu"),
        None => "smmu",
    }
}

/// `smmu_v2_fdt_attach`: an MMU-500 or SMMUv2 with its quirks, its global interrupts and
/// one interrupt per context bank, until the node has no more.
fn smmu_v2_fdt_attach(
    dev: &DevRef,
    node: i32,
    regs: Mmio<Untyped>,
    dmat: DmaRef,
) -> Result<&'static SmmuCore, Errno> {
    let mut core = SmmuCore::new(dev.clone(), regs, dmat, false);
    core.is_mmu500 = OF_is_compatible(node, b"arm,mmu-500");
    core.is_ap806 = OF_is_compatible(node, b"marvell,ap806-smmu-500");
    core.is_qcom = OF_is_compatible(node, b"qcom,sc7280-smmu-500")
        || OF_is_compatible(node, b"qcom,sc8280xp-smmu-500")
        || OF_is_compatible(node, b"qcom,x1e80100-smmu-500");
    core.coherent = OF_getproplen(node, b"dma-coherent") == 0;

    if core.is_qcom {
        printf(format_args!(": disabled\n"));
        return Err(Errno::ENXIO);
    }

    let core = smmu_fdt_core(core);
    smmu_v2_attach(core).map_err(|_| Errno::ENXIO)?;

    let name = smmu_fdt_intrname(dev);
    let ngirq = OF_getpropint(node, b"#global-interrupts", 1) as usize;
    for i in 0..ngirq {
        let h = IntrHandler::Shared(smmu_v2_global_irq, smmu_irq_cookie(core, 0));
        let _ = arm_intr_establish_fdt_idx(node, i, IPL_TTY, h, name);
    }
    for i in ngirq.. {
        let h = IntrHandler::Shared(smmu_v2_context_irq, smmu_irq_cookie(core, i - ngirq));
        if arm_intr_establish_fdt_idx(node, i, IPL_TTY, h, name).is_none() {
            break;
        }
    }

    Ok(core)
}

/// `smmu_v3_fdt_attach`: an SMMUv3 with its event queue and global error interrupts and,
/// with PRI, its PRI queue's, found by name.
fn smmu_v3_fdt_attach(
    dev: &DevRef,
    sc: &SmmuFdtDev,
    node: i32,
    regs: Mmio<Untyped>,
    dmat: DmaRef,
) -> Result<&'static SmmuCore, Errno> {
    let mut core = SmmuCore::new(dev.clone(), regs, dmat, true);
    core.coherent = OF_getproplen(node, b"dma-coherent") == 0;

    let core = smmu_fdt_core(core);
    smmu_v3_attach(core).map_err(|_| Errno::ENXIO)?;

    let name = smmu_fdt_intrname(dev);
    let xname = core.xname();
    let establish = |what: &str, slot: &OnceStatic<IntrHandle>, f| -> Result<(), Errno> {
        let idx = OF_getindex(node, Some(what.as_bytes()), b"interrupt-names");
        let Ok(idx) = usize::try_from(idx) else {
            printf(format_args!("{xname}: no {what} interrupt\n"));
            return Err(Errno::ENXIO);
        };
        let h = IntrHandler::Shared(f, smmu_irq_cookie(core, 0));
        let Some(ih) = arm_intr_establish_fdt_idx(node, idx, IPL_TTY, h, name) else {
            printf(format_args!("{xname}: can't establish {what} interrupt\n"));
            return Err(Errno::ENXIO);
        };
        let _ = slot.set(ih);
        Ok(())
    };

    establish("eventq", &sc.eih, smmu_v3_event_irq)?;
    establish("gerror", &sc.gih, smmu_v3_gerr_irq)?;

    if core.cfg().has_pri {
        // No priq interrupt, PRI will be broken.
        if OF_getindex(node, Some(b"priq"), b"interrupt-names") < 0 {
            return Ok(core);
        }
        establish("priq", &sc.pih, smmu_v3_priq_irq)?;
    }

    Ok(core)
}

/// `smmu_fdt_map(cookie, cells, dmat)`: the tag of the stream ID `cells[0]`.
pub fn smmu_fdt_map(core: &'static SmmuCore, cells: &[u32], dmat: DmaRef) -> DmaRef {
    smmu_device_map(core, stream(cells), dmat)
}

/// `smmu_fdt_reserve(cookie, cells, addr, size)`.
pub fn smmu_fdt_reserve(core: &'static SmmuCore, cells: &[u32], addr: u64, size: u64) {
    smmu_reserve_region(core, stream(cells), addr, size);
}

/// `cells[0]`: the registry always hands an IOMMU its two cells (the C reads the first
/// regardless); 0 for none.
fn stream(cells: &[u32]) -> u32 {
    cells.first().copied().unwrap_or(0)
}

/// The SMMU as the IOMMU of its node (`sc_id`'s cookie and functions); acpiiort(4)'s
/// `as_map` and `as_reserve` are the same calls on the stream ID (`smmu_acpi.c`).
impl Iommu for SmmuCore {
    fn map(&'static self, cells: &[u32], dmat: DmaRef) -> DmaRef {
        smmu_fdt_map(self, cells, dmat)
    }

    fn reserve(&'static self, cells: &[u32], addr: u64, size: u64) {
        smmu_fdt_reserve(self, cells, addr, size);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The match over a tree of the three SMMUs and a stranger; the registry path from a
    // device's `iommus` to the core's domain, over smmu.rs's core fixture.

    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::arm64::smmu::tests::machine;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::dev::ofw::ofw_misc::{
        iommu_device_map, iommu_device_map_pci, iommu_reserve_region_pci,
    };

    /// `/a` an MMU-500, `/b` an SMMUv2, `/c` an SMMUv3 (phandle `ph`, one cell), `/d` a
    /// stranger; `/dev` names `/c`'s stream 0x31 and `/pcie` maps requester IDs 0..0x10 to
    /// streams 0x40 on.
    fn tree(ph: u32) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        for (name, compat) in [
            (&b"a"[..], &b"arm,mmu-500\0"[..]),
            (b"b", b"arm,smmu-v2\0"),
            (b"c", b"arm,smmu-v3\0"),
            (b"d", b"arm,pl061\0"),
        ] {
            b.begin(name);
            b.prop(b"compatible", compat);
            if name == b"c" {
                b.prop_cells(b"#iommu-cells", &[1]);
                b.prop_cells(b"phandle", &[ph]);
            }
            b.end();
        }
        b.begin(b"dev");
        b.prop_cells(b"iommus", &[ph, 0x31]);
        b.end();
        b.begin(b"pcie");
        b.prop_cells(b"iommu-map", &[0, ph, 0x40, 0x10]);
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn matches_the_three_smmus() {
        crate::testutil::install();
        let _t = install(tree(0xb300));
        for (path, want) in [
            (&b"/a"[..], true),
            (b"/b", true),
            (b"/c", true),
            (b"/d", false),
        ] {
            assert_eq!(smmu_fdt_compatible(OF_finddevice(path)), want);
        }
    }

    #[test]
    fn a_registered_smmu_gives_its_streams_their_domains() {
        let (_g, core, fake) = machine(false);
        let _t = install(tree(0xb301));
        let dmat: &'static &'static FakeDmaTag = Box::leak(Box::new(fake));
        iommu_device_register(OF_finddevice(b"/c"), core);

        let got = iommu_device_map(OF_finddevice(b"/dev"), dmat);
        assert!(!core::ptr::addr_eq(got, dmat));
        assert!(core::ptr::addr_eq(got, smmu_device_map(core, 0x31, dmat)));

        // A function below the host bridge: requester ID 3 is stream 0x43; its window is
        // kept out of the stream's I/O space.
        let pcie = OF_finddevice(b"/pcie");
        let f = iommu_device_map_pci(pcie, 3, dmat);
        assert!(core::ptr::addr_eq(f, smmu_device_map(core, 0x43, dmat)));
        iommu_reserve_region_pci(pcie, 3, 0x10_0000, 0x1000);
        let dom = crate::dev::arm64::smmu::smmu_domain_lookup(core, 0x43).expect("a domain");
        assert!(
            dom.iova
                .alloc_region(0x10_0000, 0x1000, crate::base::extent::EX_NOWAIT)
                .is_err()
        );
        assert_eq!(stream(&[]), 0);
    }
}
/* </TESTS> */

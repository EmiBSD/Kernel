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
//! The System MMU through the IORT in the kernel: `arch/arm64/dev/smmu_acpi.c` (`smmu* at
//! acpiiort?`).
//!
//! Upstream: sys/arch/arm64/dev/smmu_acpi.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/smmu_acpi.rs@e8249449d905
//!
//! acpiiort0 offers each IORT node; an SMMU node's driver maps the registers the node
//! names, attaches the version's core ([`smmu`](super::smmu)) with the node's interrupts
//! and registers it with acpiiort ([`acpiiort_smmu_register`]), through which acpipci(4)
//! and the ACPI devices get their DMA tags. At the pin `smmu_acpi_match` takes only
//! `ACPI_IORT_SMMU` (v2) nodes: an SMMUv3 node (QEMU `virt,acpi=on,iommu=smmuv3`) is not
//! matched, so its devices keep their tags and the SMMU stays as the firmware left it; the
//! v3 attach is written for when the match takes it.
//!
//! ## Deviations
//! - The node's data, its global and context interrupt records are read from acpi0's copy
//!   of the IORT in bounds (acpiiort's [`iort_read`]), where the C follows the offsets
//!   unchecked. A node or global interrupt record past the table fails the attach; a
//!   context interrupt record past it ends the establishing loop there (the contexts before
//!   it keep their interrupts) and the attach goes on.
//! - `smmu_acpi_foundqcom` reads each `_HID` with [`acpi_parsehid`], which needs no softc:
//!   the C passes the SMMU's softc where `acpi_parsehid` takes acpi0's
//!   (`docs/OPENBSD_BUGS.md` 1990), which the C's `aml_evalname` never reads.
//! - An SMMU node offered without a DMA tag (`aia_dmat`, which acpi0 always gives) is
//!   `panic(9)`: the SMMU's tables and queues are allocated through it.
//!
//! ## Redesign
//! - `struct smmu_acpi_softc` (LZ: the SMMU's softc first, the union of the v2 and v3
//!   softcs as a struct with both, the interrupt handles as raw pointer cells) is split as
//!   smmu_fdt's: the core is a [`SmmuCore`] made whole by the attach and leaked (an SMMU
//!   never detaches), registered with acpiiort as its node's [`Iommu`](crate::dev::ofw::ofw_misc::Iommu);
//!   the device's softc ([`SmmuAcpiDev`]) keeps the interrupt handles.
//! - The SMMUv3's coherent override (the C `malloc`s a copy of the tag with
//!   `BUS_DMA_COHERENT`) is the tag's [`coherent`](crate::dev::bus_dma::DmaTag::coherent)
//!   twin.
//! - The context interrupts' cookies (`struct smmu_cb_irq`, one `malloc` each) are the
//!   core's counted cookies ([`smmu_irq_cookie`]), as smmu_fdt's.
//! - `smmu_acpi_ca` -> [`SMMU_ACPI`], a [`Driver`] on acpiiort's [`AcpiiortBus`]; its units
//!   are [`SMMU_UNITS`], `smmu_cd`'s, shared with the device tree's attachment.

use hal::cpu::intr::IPL_TTY;
use hal::dev::mmio::{Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::acpi::acpi::{acpi_lock, acpi_parsehid};
use crate::dev::acpi::acpireg::{
    ACPI_IORT_SMMU, ACPI_IORT_SMMU_CAVIUM_THUNDERX, ACPI_IORT_SMMU_COHERENT,
    ACPI_IORT_SMMU_CORELINK_MMU400, ACPI_IORT_SMMU_CORELINK_MMU401, ACPI_IORT_SMMU_CORELINK_MMU500,
    ACPI_IORT_SMMU_INTR_EDGE, ACPI_IORT_SMMU_V1, ACPI_IORT_SMMU_V2, ACPI_IORT_SMMU_V3,
    ACPI_IORT_SMMU_V3_GENERIC, AcpiIortNode, AcpiIortSmmuContextInterrupt,
    AcpiIortSmmuGlobalInterrupt, AcpiIortSmmuNode, AcpiIortSmmuV3Node,
    acpi_iort_smmu_v3_cohacc_override,
};
use crate::dev::acpi::dsdt::{LR_EXTIRQ_MODE, aml_find_node, aml_root};
use crate::dev::arm64::acpi_machdep::{acpi_bus_space_map, acpi_intr_establish};
use crate::dev::arm64::acpiiort::{
    AcpiiortAttachArgs, AcpiiortBus, acpiiort_smmu_register, iort_read,
};
use crate::dev::arm64::intr::IntrHandle;
use crate::dev::arm64::smmu::{
    smmu_irq_cookie, smmu_v2_attach, smmu_v2_context_irq, smmu_v2_global_irq, smmu_v3_attach,
    smmu_v3_event_irq, smmu_v3_gerr_irq, smmu_v3_priq_irq,
};
use crate::dev::arm64::smmu_fdt::{SMMU_UNITS, smmu_fdt_intrname};
use crate::dev::arm64::smmuvar::SmmuCore;
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{
    DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intr::IntrHandler;

/// The `_HID`s of the Qualcomm SoCs whose SMMU is left alone (`smmu_acpi_foundqcom`).
const SMMU_ACPI_QCOM_HIDS: [&[u8]; 5] = [
    b"QCOM0409", // SC8180X/XP
    b"QCOM0609", // SC8280XP
    b"QCOM0809", // SC7180
    b"QCOM0C09", // X1E80100
    b"QCOM0E09", // QSC6490
];

/// `struct smmu_acpi_softc`'s own part: the interrupt handles of `struct
/// smmu_v2_acpi_softc` and `struct smmu_v3_acpi_softc`. The SMMU itself is the leaked
/// [`SmmuCore`].
pub struct SmmuAcpiDev {
    /// `sc_eih`: the SMMUv3's event queue interrupt.
    eih: OnceStatic<IntrHandle>,
    /// `sc_gih`: the global (v2) or global error (v3) interrupt.
    gih: OnceStatic<IntrHandle>,
    /// `sc_pih`: the SMMUv3's PRI queue interrupt.
    pih: OnceStatic<IntrHandle>,
}

/// `smmu_acpi_ca` with `smmu_cd`'s constants.
pub struct SmmuAcpiDriver;

/// The driver `cfdata[]`'s `smmu* at acpiiort?` row names (`Cfdata::native`).
pub static SMMU_ACPI: Typed<SmmuAcpiDriver> = Typed::NEW;

/// `smmu_acpi_match(parent, match, aux)`: an SMMUv2 node.
pub fn smmu_acpi_match(aia: &AcpiiortAttachArgs) -> i32 {
    i32::from(aia.node_hdr().is_some_and(|n| n.r#type == ACPI_IORT_SMMU))
}

/// `smmu_acpi_attach(parent, self, aux)`: the version's attach, then the SMMU registered
/// with acpiiort for its node.
pub fn smmu_acpi_attach(dev: &DevRef, sc: &SmmuAcpiDev, aia: &AcpiiortAttachArgs) {
    let Some(node) = aia.node_hdr() else {
        return;
    };
    let Some(dmat) = aia.dmat else {
        kpanic(format_args!("{}: no DMA tag", dev.xname()));
    };

    let ret = match node.r#type {
        ACPI_IORT_SMMU => smmu_v2_acpi_attach(dev, sc, aia, dmat),
        ACPI_IORT_SMMU_V3 => smmu_v3_acpi_attach(dev, sc, aia, dmat),
        _ => Err(Errno::ENXIO),
    };
    let Ok(core) = ret else {
        return;
    };

    acpiiort_smmu_register(aia.node, core);
}

/// The SMMUv2 models: `Ok(true)` for an MMU-500, `Ok(false)` for the others the driver
/// takes, else the line the attach ends with.
pub fn smmu_v2_acpi_model(model: u32) -> Result<bool, SmmuModelRefused> {
    match model {
        ACPI_IORT_SMMU_V1 | ACPI_IORT_SMMU_CORELINK_MMU400 | ACPI_IORT_SMMU_CORELINK_MMU401 => {
            Err(SmmuModelRefused::V1)
        }
        ACPI_IORT_SMMU_CORELINK_MMU500 => Ok(true),
        ACPI_IORT_SMMU_V2 | ACPI_IORT_SMMU_CAVIUM_THUNDERX => Ok(false),
        _ => Err(SmmuModelRefused::Unknown(model)),
    }
}

/// Why `smmu_v2_acpi_attach` refuses a model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmmuModelRefused {
    /// `": SMMUv1 is unsupported\n"`.
    V1,
    /// `": unknown model %u\n"`.
    Unknown(u32),
}

/// The `_CRS`-style flags of an IORT interrupt's: edge when the record says so.
pub fn smmu_acpi_intr_flags(flags: u32) -> i32 {
    if flags & ACPI_IORT_SMMU_INTR_EDGE != 0 {
        i32::from(LR_EXTIRQ_MODE)
    } else {
        0
    }
}

/// The SMMU's registers, `size` bytes at `addr` on acpi0's memory space, or the C's line.
fn smmu_acpi_map(addr: u64, size: u64) -> Result<Mmio<Untyped>, Errno> {
    let mapped = usize::try_from(size)
        .map_err(|_| Errno::EIO)
        .and_then(|size| acpi_bus_space_map(addr, size).map_err(|_| Errno::EIO));
    if mapped.is_err() {
        printf(format_args!(": can't map registers\n"));
    }
    mapped
}

/// The core, leaked: an SMMU never detaches, and its domains, tags and interrupt cookies
/// name it for good.
fn smmu_acpi_core(core: SmmuCore) -> &'static SmmuCore {
    let Some(core) = MBox::new(M_DEVBUF, M_WAITOK, core) else {
        kpanic(format_args!("smmu_acpi_attach: out of memory"));
    };
    MBox::leak(core)
}

/// `smmu_v2_acpi_attach(asc, node)`: an SMMUv2 with its global interrupt and one interrupt
/// per context bank.
fn smmu_v2_acpi_attach(
    dev: &DevRef,
    sc: &SmmuAcpiDev,
    aia: &AcpiiortAttachArgs,
    dmat: DmaRef,
) -> Result<&'static SmmuCore, Errno> {
    let at = aia.node + size_of::<AcpiIortNode>();
    let smmu = iort_read::<AcpiIortSmmuNode>(aia.iort, at).ok_or(Errno::ENXIO)?;

    printf(format_args!(
        " addr 0x{:x}/0x{:x}",
        { smmu.base_address },
        { smmu.span }
    ));

    let regs = smmu_acpi_map(smmu.base_address, smmu.span)?;

    let mut core = SmmuCore::new(dev.clone(), regs, dmat, false);
    match smmu_v2_acpi_model(smmu.model) {
        Ok(mmu500) => core.is_mmu500 = mmu500,
        Err(SmmuModelRefused::V1) => {
            printf(format_args!(": SMMUv1 is unsupported\n"));
            return Err(Errno::ENXIO);
        }
        Err(SmmuModelRefused::Unknown(model)) => {
            printf(format_args!(": unknown model {model}\n"));
            return Err(Errno::ENXIO);
        }
    }

    if smmu.flags & ACPI_IORT_SMMU_COHERENT != 0 {
        core.coherent = true;
    }

    // Check for QCOM devices to enable quirk.
    core.is_qcom = smmu_acpi_foundqcom();

    // FIXME: Don't configure on QCOM until its runtime use is fixed.
    if core.is_qcom {
        printf(format_args!(": disabled\n"));
        return Err(Errno::ENXIO);
    }

    let core = smmu_acpi_core(core);
    smmu_v2_attach(core).map_err(|_| Errno::ENXIO)?;

    let name = smmu_fdt_intrname(dev);
    let girq_at = aia.node + smmu.global_interrupt_offset as usize;
    let girq = iort_read::<AcpiIortSmmuGlobalInterrupt>(aia.iort, girq_at).ok_or(Errno::ENXIO)?;
    let h = IntrHandler::Shared(smmu_v2_global_irq, smmu_irq_cookie(core, 0));
    let gih = acpi_intr_establish(
        girq.nsgirpt_gsiv as i32,
        smmu_acpi_intr_flags(girq.nsgirpt_flags),
        IPL_TTY,
        h,
        name,
    )
    .ok_or(Errno::ENXIO)?;
    let _ = sc.gih.set(gih);

    let cirq_at = aia.node + smmu.context_interrupt_offset as usize;
    for i in 0..smmu.number_of_context_interrupts as usize {
        let at = cirq_at + i * size_of::<AcpiIortSmmuContextInterrupt>();
        let Some(cirq) = iort_read::<AcpiIortSmmuContextInterrupt>(aia.iort, at) else {
            break;
        };
        let h = IntrHandler::Shared(smmu_v2_context_irq, smmu_irq_cookie(core, i));
        let _ = acpi_intr_establish(
            cirq.gsiv as i32,
            smmu_acpi_intr_flags(cirq.flags),
            IPL_TTY,
            h,
            name,
        );
    }

    Ok(core)
}

/// Whether `dev` is the `_HID` of a Qualcomm SoC whose SMMU is left alone.
pub fn smmu_acpi_is_qcom(dev: &[u8]) -> bool {
    SMMU_ACPI_QCOM_HIDS.contains(&dev)
}

/// `aml_find_node(acpi_softc->sc_root, "_HID", smmu_acpi_foundqcom, sc)`: whether some
/// device of the namespace is one of the Qualcomm SoCs.
fn smmu_acpi_foundqcom() -> bool {
    let mut qcom = false;
    let mut w = acpi_lock();
    aml_find_node(&mut w, aml_root(), b"_HID", &mut |w, n| {
        if let Some((_, dev)) = acpi_parsehid(w, n)
            && smmu_acpi_is_qcom(dev.as_bytes())
        {
            qcom = true;
        }
        0
    });
    qcom
}

/// `smmu_v3_acpi_attach(asc, node)`: an SMMUv3 with its event queue, global error and PRI
/// queue interrupts.
fn smmu_v3_acpi_attach(
    dev: &DevRef,
    sc: &SmmuAcpiDev,
    aia: &AcpiiortAttachArgs,
    dmat: DmaRef,
) -> Result<&'static SmmuCore, Errno> {
    let at = aia.node + size_of::<AcpiIortNode>();
    let smmu = iort_read::<AcpiIortSmmuV3Node>(aia.iort, at).ok_or(Errno::ENXIO)?;
    let span: u64 = 0x20000;

    printf(format_args!(
        " addr 0x{:x}/0x{:x}",
        { smmu.base_address },
        span
    ));

    let regs = smmu_acpi_map(smmu.base_address, span)?;

    if smmu.model != ACPI_IORT_SMMU_V3_GENERIC {
        printf(format_args!(": unknown model {}\n", { smmu.model }));
        return Err(Errno::ENXIO);
    }

    let override_ = acpi_iort_smmu_v3_cohacc_override(smmu.flags) != 0;
    let dmat = if override_ { dmat.coherent() } else { dmat };
    let mut core = SmmuCore::new(dev.clone(), regs, dmat, true);
    core.coherent = override_;

    // Check for QCOM devices to enable quirk.
    core.is_qcom = smmu_acpi_foundqcom();

    // FIXME: Don't configure on QCOM until its runtime use is fixed.
    if core.is_qcom {
        printf(format_args!(": disabled\n"));
        return Err(Errno::ENXIO);
    }

    let core = smmu_acpi_core(core);
    smmu_v3_attach(core).map_err(|_| Errno::ENXIO)?;

    let name = smmu_fdt_intrname(dev);
    let establish = |gsiv: u32, slot: &OnceStatic<IntrHandle>, f| {
        if gsiv == 0 {
            return;
        }
        let h = IntrHandler::Shared(f, smmu_irq_cookie(core, 0));
        let mode = i32::from(LR_EXTIRQ_MODE);
        if let Some(ih) = acpi_intr_establish(gsiv as i32, mode, IPL_TTY, h, name) {
            let _ = slot.set(ih);
        }
    };
    establish(smmu.event, &sc.eih, smmu_v3_event_irq);
    establish(smmu.gerr, &sc.gih, smmu_v3_gerr_irq);
    let has_pri = core.cfg().has_pri;
    if has_pri {
        establish(smmu.pri, &sc.pih, smmu_v3_priq_irq);
    }

    let (e, g, p) = (
        sc.eih.get().is_none(),
        sc.gih.get().is_none(),
        sc.pih.get().is_none(),
    );
    if e || g || (has_pri && p) {
        printf(format_args!(
            "{}: couldn't establish all interrupts:{}{}{}\n",
            core.xname(),
            if e { " event" } else { "" },
            if g { " gerr" } else { "" },
            if p { " pri" } else { "" }
        ));
    }

    Ok(core)
}

impl Driver for SmmuAcpiDriver {
    const NAME: &'static [u8] = b"smmu";
    const CLASS: Devclass = DV_DULL;
    type Bus = AcpiiortBus;
    type Softc = SmmuAcpiDev;
    fn units() -> &'static UnitTable {
        &SMMU_UNITS
    }
    fn softc(_id: &Ident<'_>) -> SmmuAcpiDev {
        SmmuAcpiDev {
            eih: OnceStatic::new(),
            gih: OnceStatic::new(),
            pih: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, aia: &AcpiiortAttachArgs) -> i32 {
        smmu_acpi_match(aia)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &SmmuAcpiDev, aia: &AcpiiortAttachArgs) {
        smmu_acpi_attach(dev, sc, aia);
    }
}

sysdefs::abi_pod!(AcpiIortSmmuNode {
    base_address: u64,
    span: u64,
    model: u32,
    flags: u32,
    global_interrupt_offset: u32,
    number_of_context_interrupts: u32,
    context_interrupt_offset: u32,
    number_of_pmu_interrupts: u32,
    pmu_interrupt_offset: u32,
});
sysdefs::abi_pod!(AcpiIortSmmuGlobalInterrupt {
    nsgirpt_gsiv: u32,
    nsgirpt_flags: u32,
    nscfgirpt_gsiv: u32,
    nscfgirpt_flags: u32,
});
sysdefs::abi_pod!(AcpiIortSmmuContextInterrupt {
    gsiv: u32,
    flags: u32,
});
sysdefs::abi_pod!(AcpiIortSmmuV3Node {
    base_address: u64,
    flags: u32,
    reserved: u32,
    vatos_address: u64,
    model: u32,
    event: u32,
    pri: u32,
    gerr: u32,
    sync: u32,
    proximity_domain: u32,
    deviceid_mapping_index: u32,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The match (v2 nodes only), the models, the interrupt flags and the Qualcomm ids.

    use std::vec::Vec;

    use super::*;

    fn args(ty: u8) -> AcpiiortAttachArgs {
        let mut t: Vec<u8> = std::vec![ty];
        t.extend_from_slice(&[0; 15]);
        AcpiiortAttachArgs {
            iort: t.leak(),
            node: 0,
            dmat: None,
        }
    }

    #[test]
    fn only_an_smmuv2_node_matches() {
        assert_eq!(smmu_acpi_match(&args(ACPI_IORT_SMMU)), 1);
        assert_eq!(smmu_acpi_match(&args(ACPI_IORT_SMMU_V3)), 0);
        assert_eq!(smmu_acpi_match(&args(0)), 0);
        let mut short = args(ACPI_IORT_SMMU);
        short.iort = &short.iort[..8];
        assert_eq!(smmu_acpi_match(&short), 0);
    }

    #[test]
    fn the_models_are_the_cs() {
        assert_eq!(smmu_v2_acpi_model(ACPI_IORT_SMMU_CORELINK_MMU500), Ok(true));
        assert_eq!(smmu_v2_acpi_model(ACPI_IORT_SMMU_V2), Ok(false));
        assert_eq!(
            smmu_v2_acpi_model(ACPI_IORT_SMMU_CAVIUM_THUNDERX),
            Ok(false)
        );
        for v1 in [
            ACPI_IORT_SMMU_V1,
            ACPI_IORT_SMMU_CORELINK_MMU400,
            ACPI_IORT_SMMU_CORELINK_MMU401,
        ] {
            assert_eq!(smmu_v2_acpi_model(v1), Err(SmmuModelRefused::V1));
        }
        assert_eq!(smmu_v2_acpi_model(9), Err(SmmuModelRefused::Unknown(9)));
    }

    #[test]
    fn an_edge_interrupt_is_the_extirq_mode() {
        assert_eq!(
            smmu_acpi_intr_flags(ACPI_IORT_SMMU_INTR_EDGE),
            i32::from(LR_EXTIRQ_MODE)
        );
        assert_eq!(smmu_acpi_intr_flags(0), 0);
        assert_eq!(smmu_acpi_intr_flags(2), 0);
    }

    #[test]
    fn the_qualcomm_ids_are_the_cs() {
        for id in SMMU_ACPI_QCOM_HIDS {
            assert!(smmu_acpi_is_qcom(id));
        }
        assert!(!smmu_acpi_is_qcom(b"QCOM0A09"));
        assert!(!smmu_acpi_is_qcom(b"ARMH0011"));
    }
}
/* </TESTS> */

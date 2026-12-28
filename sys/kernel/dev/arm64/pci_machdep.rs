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
 * Copyright (c) 2019 Mark Kettenis <kettenis@openbsd.org>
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
//! arm64's PCI functions every host bridge shares, in the kernel: `arch/arm64/dev/
//! pci_machdep.c`. The `_pci_intr_map_msi*` functions are what a host bridge answers for
//! `PciChipset::intr_map_msi`, `PciChipset::intr_map_msivec` and
//! `PciChipset::intr_map_msix`; `pci_intr_enable_msivec` enables a function's MSI vectors.
//! Pointing the function's capability and its MSI-X table at a message (`pci_msi_enable`,
//! `pci_msix_enable`) is `dev::pci::pci`'s: every machine writes the same registers.
//!
//! Upstream: sys/arch/arm64/dev/pci_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/pci_machdep.rs@e8249449d905
//!
//! Written beside `bsd`'s (`arch/arm64/dev/pci_machdep.rs`), which the image uses until
//! N7.5d; the kernel's pciecam (`dev::fdt::pciecam`) is its user.
//!
//! ## Deviations
//! - `pci_intr_enable_msivec` answers `Ok(())` when it enabled the vectors and an error when
//!   it refused (`ENODEV`: the bus does not allow multiple vectors or the function has no
//!   MSI capability; `EINVAL`: more vectors than its Multiple Message Capable), where the C
//!   returns 0 and 1 (`bsd`'s answers a `bool`, `true` for refused); the
//!   `_pci_intr_map_msi*` functions answer the handle, `None` for the C's `-1`.
//! - An MSI-X vector is given when the table is inside a memory BAR (`OPENBSD_BUGS` 1596).
//!
//! ## Redesign
//! - N7.5b: the functions take the host's chipset as `&dyn PciChipset` and the function's
//!   arguments as [`PciArgs`] (N7.5a's types); a mapped interrupt is a [`PciIntr`] by value.
//! - N10.2: `pci_msi_enable`, `pci_msix_enable` and `pci_msix_table_map` are in
//!   `dev::pci::pci`, one for every machine.
//! - N10.4.9: what `<machine/pci_machdep.h>` defines for every host bridge (the addresses a BAR is
//!   placed at, `pci_min_powerstate` and its kin) is here; it was in `dev/pci`.

use sysdefs::base::errno::Errno;

use crate::dev::device::DevRef;
use crate::dev::pci::pci::{pci_get_capability, pci_msix_table_assign};
use crate::dev::pci::pcireg::{
    PCI_CAP_MSI, PCI_COMMAND_MASTER_ENABLE, PCI_COMMAND_MEM_ENABLE, PCI_MSI_MC_MMC_MASK,
    PCI_MSI_MC_MMC_SHIFT, PCI_MSI_MC_MME_MASK, PCI_MSI_MC_MME_SHIFT, PCI_PMCSR_STATE_D3,
};
use crate::dev::pci::pcivar::{
    PCI_FLAGS_MSI_ENABLED, PCI_FLAGS_MSIVEC_ENABLED, PciArgs, PciChipset, PciIntr, PciIntrKind,
    Pcireg, Pcitag,
};

/// `PCI_IO_START`: the lowest I/O address a BAR is placed at (the C's default).
pub const PCI_IO_START: u64 = 0;
/// `PCI_IO_END`: the highest I/O address a BAR is placed at.
pub const PCI_IO_END: u64 = 0xffff_ffff;
/// `PCI_MEM_START`: the lowest memory address a BAR is placed at.
pub const PCI_MEM_START: u64 = 0;
/// `PCI_MEM_END`: the highest memory address a BAR is placed at.
pub const PCI_MEM_END: u64 = 0xffff_ffff;

/// `pci_dev_postattach`: nothing is told of a device that attached.
pub fn pci_dev_postattach(_dev: &DevRef, _pa: &PciArgs) {}

/// `pci_min_powerstate`: the lowest state is D3.
pub fn pci_min_powerstate(_pc: &dyn PciChipset, _tag: Pcitag) -> Pcireg {
    PCI_PMCSR_STATE_D3
}

/// `pci_set_powerstate_md`: the firmware is told nothing.
pub fn pci_set_powerstate_md(_pc: &dyn PciChipset, _tag: Pcitag, _state: i32, _pre: i32) {}

/// `pci_intr_enable_msivec`: `num_vec` MSI vectors of the function enabled (its Multiple
/// Message Enable raised to the first power of two that holds them). Nothing written and
/// `ENODEV` when the bus does not allow multiple vectors or the function has no MSI
/// capability, `EINVAL` when it cannot take that many (its Multiple Message Capable): the
/// C's 1.
pub fn pci_intr_enable_msivec(pa: &PciArgs, num_vec: i32) -> Result<(), Errno> {
    let pc = pa.pc;
    let tag = pa.tag;

    if pa.flags & PCI_FLAGS_MSIVEC_ENABLED == 0 {
        return Err(Errno::ENODEV);
    }
    let Some((off, mut reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) else {
        return Err(Errno::ENODEV);
    };

    let mmc = (reg & PCI_MSI_MC_MMC_MASK) >> PCI_MSI_MC_MMC_SHIFT;
    if i64::from(num_vec) > 1i64 << mmc {
        return Err(Errno::EINVAL);
    }

    let mut mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    while (1i64 << mme) < i64::from(num_vec) {
        mme += 1;
    }
    reg &= !PCI_MSI_MC_MME_MASK;
    reg |= mme << PCI_MSI_MC_MME_SHIFT;
    pc.conf_write(tag, off, reg);

    Ok(())
}

/// The handle of a message interrupt of the function `pa` describes.
fn msi_handle(pa: &PciArgs, vec: u32, kind: PciIntrKind) -> PciIntr {
    PciIntr {
        tag: pa.tag,
        pin: vec,
        line: 0,
        kind,
        dmat: pa.dmat,
    }
}

/// `_pci_intr_map_msi`: the function's MSI, when its bus allows MSI and it has the
/// capability.
pub fn _pci_intr_map_msi(pa: &PciArgs) -> Option<PciIntr> {
    if pa.flags & PCI_FLAGS_MSI_ENABLED == 0 {
        return None;
    }
    pci_get_capability(pa.pc, pa.tag, PCI_CAP_MSI)?;

    Some(msi_handle(pa, 0, PciIntrKind::Msi))
}

/// `_pci_intr_map_msivec`: MSI vector `vec`, one of those `pci_intr_enable_msivec` enabled.
pub fn _pci_intr_map_msivec(pa: &PciArgs, vec: u32) -> Option<PciIntr> {
    if pa.flags & PCI_FLAGS_MSIVEC_ENABLED == 0 {
        return None;
    }
    let (_, reg) = pci_get_capability(pa.pc, pa.tag, PCI_CAP_MSI)?;

    let mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    if u64::from(vec) >= 1u64 << mme {
        return None;
    }

    Some(msi_handle(pa, vec, PciIntrKind::Msi))
}

/// `_pci_intr_map_msix`: MSI-X table entry `vec`, when the table has it and is inside a memory BAR
/// that can be assigned (decoding and bus mastering then enabled).
pub fn _pci_intr_map_msix(pa: &PciArgs, vec: u32) -> Option<PciIntr> {
    let on = PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE;
    pci_msix_table_assign(pa, vec, on).then(|| msi_handle(pa, vec, PciIntrKind::Msix))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The C's MSI and MSI-X mapping over the kernel's fake host (`FakeChipset`): Multiple
    // Message Enable raised to the power of two that holds the vectors and refused past
    // Multiple Message Capable; the three mapping functions' refusals (the bus's flags, the
    // capability, the vector bound, a table BAR that cannot be assigned).

    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::pci::pcireg::{
        PCI_CAP_MSIX, PCI_CAPLISTPTR_REG, PCI_COMMAND_MEM_ENABLE, PCI_COMMAND_STATUS_REG,
        PCI_MAPREG_TYPE_MEM, PCI_MSI_MC_MME_SHIFT, PCI_MSIX_MC_TBLSZ_SHIFT, PCI_MSIX_TABLE,
        PCI_STATUS_CAPLIST_SUPPORT, pci_id_code,
    };
    use crate::dev::pci::pcivar::{FakeChipset, PciChipset, fake_bus};

    const F: (u32, u32, u32) = (0, 3, 0);

    /// A function at 0:3:0 with an MSI capability at 0x50 (`msi`, its message control and
    /// ID) and an MSI-X capability at 0x60 (`msix`), its table at 0x100 of BAR 0.
    fn host(msi: u32, msix: u32) -> FakeChipset {
        let mut fake = FakeChipset::new();
        let f = fake.add(F.0, F.1, F.2, pci_id_code(0x1b36, 0x0010), 0x0108_0200);
        f.regs[1] = PCI_STATUS_CAPLIST_SUPPORT;
        f.regs[(PCI_CAPLISTPTR_REG / 4) as usize] = 0x50;
        f.regs[0x50 / 4] = 0x6000 | msi | PCI_CAP_MSI as u32;
        f.regs[0x60 / 4] = msix | PCI_CAP_MSIX as u32;
        f.regs[(0x60 + PCI_MSIX_TABLE) as usize / 4] = 0x100;
        fake
    }

    fn reg(pc: &FakeChipset, r: i32) -> u32 {
        pc.reg(F.0, F.1, F.2, r).unwrap()
    }

    fn args(pc: &'static FakeChipset, flags: i32) -> PciArgs {
        let mut pa = PciArgs::new(&fake_bus(pc), F.1, F.2, pc.make_tag(F.0, F.1, F.2));
        pa.flags |= flags;
        pa
    }

    #[test]
    fn msivec_rounds_up_to_a_power_of_two_within_the_capable() {
        // Multiple Message Capable 3: up to eight vectors.
        let pc = host(3 << PCI_MSI_MC_MMC_SHIFT, 0).leak();
        let mme = |pc: &FakeChipset| (reg(pc, 0x50) & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;

        // The bus must allow multiple vectors.
        assert_eq!(
            pci_intr_enable_msivec(&args(pc, PCI_FLAGS_MSI_ENABLED), 2),
            Err(Errno::ENODEV)
        );
        let pa = args(pc, PCI_FLAGS_MSI_ENABLED | PCI_FLAGS_MSIVEC_ENABLED);
        assert!(_pci_intr_map_msivec(&pa, 0).is_some());
        assert!(_pci_intr_map_msivec(&pa, 1).is_none());

        for (n, want) in [(1, 0), (2, 1), (3, 2), (5, 3), (8, 3)] {
            let pc = host(3 << PCI_MSI_MC_MMC_SHIFT, 0).leak();
            let pa = args(pc, PCI_FLAGS_MSI_ENABLED | PCI_FLAGS_MSIVEC_ENABLED);
            assert_eq!(pci_intr_enable_msivec(&pa, n), Ok(()), "{n} vectors");
            assert_eq!(mme(pc), want, "{n} vectors");
            // The vectors enabled map; the next does not.
            let last = (1u32 << want) - 1;
            let ih = _pci_intr_map_msivec(&pa, last).unwrap();
            assert_eq!((ih.pin, ih.kind), (last, PciIntrKind::Msi));
            assert!(_pci_intr_map_msivec(&pa, last + 1).is_none());
        }

        // Nine is past the capable: refused, nothing written.
        let pc = host(3 << PCI_MSI_MC_MMC_SHIFT, 0).leak();
        let pa = args(pc, PCI_FLAGS_MSI_ENABLED | PCI_FLAGS_MSIVEC_ENABLED);
        assert_eq!(pci_intr_enable_msivec(&pa, 9), Err(Errno::EINVAL));
        assert_eq!(mme(pc), 0);
    }

    #[test]
    fn msi_and_msix_map_only_when_the_bus_allows_and_the_function_has_them() {
        let pc = host(0, 3 << PCI_MSIX_MC_TBLSZ_SHIFT).leak();
        {
            let mut funcs = pc.funcs.lock().unwrap();
            funcs
                .get_mut(&F)
                .unwrap()
                .bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0x1000_0000);
        }
        // MSI off on the bus: nothing maps.
        let pa = args(pc, 0);
        assert!(_pci_intr_map_msi(&pa).is_none());
        assert!(_pci_intr_map_msix(&pa, 0).is_none());

        let pa = args(pc, PCI_FLAGS_MSI_ENABLED);
        let ih = _pci_intr_map_msi(&pa).unwrap();
        assert_eq!((ih.pin, ih.kind, ih.tag), (0, PciIntrKind::Msi, pa.tag));
        // Four entries: 0 to 3.
        let ih = _pci_intr_map_msix(&pa, 3).unwrap();
        assert_eq!((ih.pin, ih.kind), (3, PciIntrKind::Msix));
        assert!(_pci_intr_map_msix(&pa, 4).is_none());
        // The table's BAR is assigned: memory decoding and bus mastering on.
        let on = PCI_COMMAND_MEM_ENABLE | PCI_COMMAND_MASTER_ENABLE;
        assert_eq!(reg(pc, PCI_COMMAND_STATUS_REG) & on, on);

        // A table in a BAR the firmware left at 0, with no window to place it: refused.
        let pc = host(0, 3 << PCI_MSIX_MC_TBLSZ_SHIFT).leak();
        {
            let mut funcs = pc.funcs.lock().unwrap();
            funcs
                .get_mut(&F)
                .unwrap()
                .bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0);
        }
        assert!(_pci_intr_map_msix(&args(pc, PCI_FLAGS_MSI_ENABLED), 0).is_none());

        // A table that ends past its BAR: refused.
        let pc = host(0, 3 << PCI_MSIX_MC_TBLSZ_SHIFT).leak();
        {
            let mut funcs = pc.funcs.lock().unwrap();
            let f = funcs.get_mut(&F).unwrap();
            f.bar(0, 0x1000, PCI_MAPREG_TYPE_MEM, 0x1000_0000);
            f.regs[(0x60 + PCI_MSIX_TABLE) as usize / 4] = 0xfc8;
        }
        assert!(_pci_intr_map_msix(&args(pc, PCI_FLAGS_MSI_ENABLED), 0).is_none());

        // No capability at all: the list unsupported.
        let pc = host(0, 0).leak();
        pc.funcs.lock().unwrap().get_mut(&F).unwrap().regs[1] = 0;
        let pa = args(pc, PCI_FLAGS_MSI_ENABLED | PCI_FLAGS_MSIVEC_ENABLED);
        assert!(_pci_intr_map_msi(&pa).is_none());
        assert!(_pci_intr_map_msivec(&pa, 0).is_none());
        assert!(_pci_intr_map_msix(&pa, 0).is_none());
        assert_eq!(pci_intr_enable_msivec(&pa, 1), Err(Errno::ENODEV));
    }
}
/* </TESTS> */

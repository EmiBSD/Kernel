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
//! pci_machdep.c`. MSI and MSI-X are programmed here into the function's capability and
//! MSI-X table (the address and the data come from the host's MSI controller), and the
//! `_pci_intr_map_msi*` functions are what a host bridge answers for
//! [`PciChipset::intr_map_msi`], [`PciChipset::intr_map_msivec`] and
//! [`PciChipset::intr_map_msix`].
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
//!   `_pci_intr_map_msi*` functions answer the handle, `None` for the C's `-1`;
//!   `pci_msix_table_map` answers the mapping, or the error of `pci_mapreg_info`, of the
//!   host's translation or of the map, where the C answers `-1`.
//! - The "no msi capability", "no msix capability" and "cannot map registers" panics keep
//!   the C's text, with the function's name where the C prints `__func__`.
//! - Every map of an MSI-X table (one per MSI-X vector established, and one per suspend and
//!   per resume of a function that has the capability, `pci.rs`) takes whole pages of the
//!   kernel's device window (`km::map_device`), which `km::unmap_device` never gives back
//!   (LZ's vmmap deviation of `bus_space_map`, kept by the kernel's `km`; the C's
//!   `bus_space_unmap` frees the space). The cost is bounded: the window is 1,024 pages
//!   (arm64's `VMMAP_SIZE`), and once it is spent `km::map_device` takes `km_alloc` space,
//!   which the unmap gives back, so the table maps then stop taking any. A boot of QEMU's
//!   `virt` with nvme, vio and xhci on MSI-X takes about one page a vector from it.
//!
//! ## Redesign
//! - N7.5b: the functions take the host's chipset as `&dyn PciChipset` and the function's
//!   arguments as [`PciArgs`] (N7.5a's types); a mapped interrupt is a [`PciIntr`] by value.
//! - `pci_msix_table_map` translates the BAR through the host ([`PciChipset::translate`],
//!   the step the C's `memt`, the host's own bus space, took in its `_space_map`) and maps
//!   it with `km::map_device`, so `pci_msix_enable` takes no bus space tag;
//!   `pci_msix_table_unmap` is the mapping handed back to `km::unmap_device` by its callers
//!   (here and in `pci.rs`'s suspend and resume), the table's size being the mapping's own.
//!   It moved here from `pci.rs` (N7.5a), which calls it.
//! - `bus_space_barrier(.., BUS_SPACE_BARRIER_WRITE)` before the unmask is the full system
//!   barrier arm64's is (`dsb sy`), as `pci.rs`'s resume of the table writes it.

use hal::dev::mmio::{DevCache, Mmio, Untyped};
use sysdefs::base::errno::Errno;

use crate::assert::{kassert, kpanic};
use crate::dev::pci::pci::pci_get_capability;
use crate::dev::pci::pci_map::{pci_mapreg_assign, pci_mapreg_info, pci_mapreg_type};
use crate::dev::pci::pcireg::{
    PCI_CAP_MSI, PCI_CAP_MSIX, PCI_MAPREG_START, PCI_MSI_MA, PCI_MSI_MAU32, PCI_MSI_MC_C64,
    PCI_MSI_MC_MMC_MASK, PCI_MSI_MC_MMC_SHIFT, PCI_MSI_MC_MME_MASK, PCI_MSI_MC_MME_SHIFT,
    PCI_MSI_MC_MSIE, PCI_MSI_MD32, PCI_MSI_MD64, PCI_MSIX_MC_MSIXE, PCI_MSIX_TABLE,
    PCI_MSIX_TABLE_BIR, PCI_MSIX_TABLE_OFF, PCI_MSIX_VC_MASK, pci_msix_ma, pci_msix_mau32,
    pci_msix_mc_tblsz, pci_msix_md, pci_msix_vc,
};
use crate::dev::pci::pcivar::{
    PCI_FLAGS_MSI_ENABLED, PCI_FLAGS_MSIVEC_ENABLED, PciArgs, PciChipset, PciIntr, PciIntrKind,
    PciSpace, Pcitag,
};
use crate::vm::km;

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

/// `pci_msi_enable`: the function's MSI pointed at `addr` with `data` (its low bits left
/// for the vectors the function has enabled), in the 64-bit or the 32-bit layout its
/// capability has, then MSI enabled.
pub fn pci_msi_enable(pc: &dyn PciChipset, tag: Pcitag, addr: u64, data: u32) {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSI) else {
        kpanic(format_args!("pci_msi_enable: no msi capability"));
    };

    let mme = (reg & PCI_MSI_MC_MME_MASK) >> PCI_MSI_MC_MME_SHIFT;
    let data = data & !((1u32 << mme) - 1);

    if reg & PCI_MSI_MC_C64 != 0 {
        pc.conf_write(tag, off + PCI_MSI_MA, addr as u32);
        pc.conf_write(tag, off + PCI_MSI_MAU32, (addr >> 32) as u32);
        pc.conf_write(tag, off + PCI_MSI_MD64, data);
    } else {
        pc.conf_write(tag, off + PCI_MSI_MA, addr as u32);
        pc.conf_write(tag, off + PCI_MSI_MD32, data);
    }
    pc.conf_write(tag, off, reg | PCI_MSI_MC_MSIE);
}

/// `pci_msix_table_map`: the function's MSI-X table, in the BAR its capability names at the
/// offset it gives, translated by the host and mapped as device memory; the caller hands it
/// back to `km::unmap_device` (`pci_msix_table_unmap`).
pub fn pci_msix_table_map(pc: &dyn PciChipset, tag: Pcitag) -> Result<Mmio<Untyped>, Errno> {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSIX) else {
        kpanic(format_args!("pci_msix_table_map: no msix capability"));
    };

    let table = pc.conf_read(tag, off + PCI_MSIX_TABLE);
    let bir = table & PCI_MSIX_TABLE_BIR;
    let offset = u64::from(table & PCI_MSIX_TABLE_OFF);
    let tblsz = pci_msix_mc_tblsz(reg) as usize + 1;

    let bir = PCI_MAPREG_START + bir as i32 * 4;
    let type_ = pci_mapreg_type(pc, tag, bir);
    let (base, _, _) = pci_mapreg_info(pc, tag, bir, type_)?;
    let pa = pc.translate(PciSpace::Mem, base + offset, (tblsz * 16) as u64)?;
    km::map_device::<Untyped>(pa, tblsz * 16, DevCache::Device)
}

/// `pci_msix_enable`: MSI-X table entry `vec` pointed at `addr` with `data` and unmasked,
/// then MSI-X enabled; the table mapped for the writes and unmapped after them.
pub fn pci_msix_enable(pc: &dyn PciChipset, tag: Pcitag, vec: u32, addr: u64, data: u32) {
    let Some((off, reg)) = pci_get_capability(pc, tag, PCI_CAP_MSIX) else {
        kpanic(format_args!("pci_msix_enable: no msix capability"));
    };

    kassert!(vec <= pci_msix_mc_tblsz(reg));

    let Ok(memh) = pci_msix_table_map(pc, tag) else {
        kpanic(format_args!("pci_msix_enable: cannot map registers"));
    };

    let vec = vec as usize;
    memh.write_at::<u32>(pci_msix_ma(vec), addr as u32);
    memh.write_at::<u32>(pci_msix_mau32(vec), (addr >> 32) as u32);
    memh.write_at::<u32>(pci_msix_md(vec), data);
    // bus_space_barrier(BUS_SPACE_BARRIER_WRITE): arm64's is `dsb sy`.
    hal::cpu::start::barrier();
    let ctrl = memh.read_at::<u32>(pci_msix_vc(vec));
    memh.write_at::<u32>(pci_msix_vc(vec), ctrl & !PCI_MSIX_VC_MASK);

    km::unmap_device(memh);

    pc.conf_write(tag, off, reg | PCI_MSIX_MC_MSIXE);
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

/// `_pci_intr_map_msix`: MSI-X table entry `vec`, when the table has it and the BAR that
/// holds the table can be assigned (decoding and bus mastering then enabled).
pub fn _pci_intr_map_msix(pa: &PciArgs, vec: u32) -> Option<PciIntr> {
    let pc = pa.pc;
    let tag = pa.tag;

    if pa.flags & PCI_FLAGS_MSI_ENABLED == 0 {
        return None;
    }
    let (off, reg) = pci_get_capability(pc, tag, PCI_CAP_MSIX)?;

    if vec > pci_msix_mc_tblsz(reg) {
        return None;
    }

    let table = pc.conf_read(tag, off + PCI_MSIX_TABLE);
    let bir = PCI_MAPREG_START + (table & PCI_MSIX_TABLE_BIR) as i32 * 4;
    let type_ = pci_mapreg_type(pc, tag, bir);
    pci_mapreg_assign(pa, bir, type_).ok()?;

    Some(msi_handle(pa, vec, PciIntrKind::Msix))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The C's MSI and MSI-X programming over the kernel's fake host (`FakeChipset`): the
    // 32-bit and the 64-bit MSI layouts with the data's vector bits cleared and MSIE set;
    // Multiple Message Enable raised to the power of two that holds the vectors and refused
    // past Multiple Message Capable; the MSI-X entry written, unmasked and MSIXE set through
    // the host's translation of the table's BAR; the three mapping functions' refusals (the
    // bus's flags, the capability, the vector bound, a table BAR that cannot be assigned).

    use std::{assert, assert_eq};

    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::pci::pcireg::{
        PCI_CAPLISTPTR_REG, PCI_COMMAND_MEM_ENABLE, PCI_COMMAND_STATUS_REG, PCI_MAPREG_TYPE_MEM,
        PCI_MSI_MC_MME_SHIFT, PCI_MSIX_MC_TBLSZ_SHIFT, PCI_STATUS_CAPLIST_SUPPORT, pci_id_code,
    };
    use crate::dev::pci::pcivar::{FakeChipset, fake_bus};
    use crate::testutil;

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
    fn msi_is_programmed_in_the_capability_s_layout() {
        // 32-bit: address and data at MA and MD32; one vector enabled, the data whole.
        let pc = host(0, 0).leak();
        let tag = pc.make_tag(F.0, F.1, F.2);
        pci_msi_enable(pc, tag, 0x0802_0040, 0x41);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MA), 0x0802_0040);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MD32), 0x41);
        assert_eq!(reg(pc, 0x50) & PCI_MSI_MC_MSIE, PCI_MSI_MC_MSIE);

        // 64-bit, four vectors enabled: the high half at MAU32, the data's two low bits
        // left to the vectors.
        let pc = host(PCI_MSI_MC_C64 | (2 << PCI_MSI_MC_MME_SHIFT), 0).leak();
        pci_msi_enable(pc, tag, 0x1_0802_0040, 0x47);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MA), 0x0802_0040);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MAU32), 0x1);
        assert_eq!(reg(pc, 0x50 + PCI_MSI_MD64), 0x44);
        assert_eq!(
            reg(pc, 0x50),
            0x6000 | PCI_MSI_MC_C64 | (2 << PCI_MSI_MC_MME_SHIFT) | PCI_MSI_MC_MSIE | 0x05
        );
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
        assert_eq!(
            reg(pc, PCI_COMMAND_STATUS_REG) & PCI_COMMAND_MEM_ENABLE,
            PCI_COMMAND_MEM_ENABLE
        );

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

        // No capability at all: the list unsupported.
        let pc = host(0, 0).leak();
        pc.funcs.lock().unwrap().get_mut(&F).unwrap().regs[1] = 0;
        let pa = args(pc, PCI_FLAGS_MSI_ENABLED | PCI_FLAGS_MSIVEC_ENABLED);
        assert!(_pci_intr_map_msi(&pa).is_none());
        assert!(_pci_intr_map_msivec(&pa, 0).is_none());
        assert!(_pci_intr_map_msix(&pa, 0).is_none());
        assert_eq!(pci_intr_enable_msivec(&pa, 1), Err(Errno::ENODEV));
    }

    /// Two pages of host memory, page aligned, as a device's frames.
    fn device_frames() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPages([u8; 8192]);
        let p = std::boxed::Box::into_raw(std::boxed::Box::new(DevPages([0; 8192])));
        Paddr::new(p.expose_provenance())
    }

    #[test]
    fn msix_writes_the_entry_unmasks_it_and_enables_msix() {
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let frames = device_frames();
        let mut fake = host(0, 7 << PCI_MSIX_MC_TBLSZ_SHIFT);
        fake.funcs.get_mut().unwrap().get_mut(&F).unwrap().bar(
            0,
            0x1000,
            PCI_MAPREG_TYPE_MEM,
            0x1000_1000,
        );
        // The host's memory window: bus 0x1000_0000 is the frames' first page.
        fake.ranges
            .push((PciSpace::Mem, 0x1000_0000, frames.as_usize() as u64, 0x2000));
        let pc = fake.leak();
        let tag = pc.make_tag(F.0, F.1, F.2);

        // The table as the device holds it: every entry masked.
        let Ok(table) = km::map_device::<Untyped>(
            Paddr::new(frames.as_usize() + 0x1100),
            8 * 16,
            DevCache::Device,
        ) else {
            panic!("the table's frames");
        };
        for i in 0..8 {
            table.write_at::<u32>(pci_msix_vc(i), PCI_MSIX_VC_MASK | 0x100);
        }

        pci_msix_enable(pc, tag, 5, 0x8_0808_0040, 0x2a);

        assert_eq!(table.read_at::<u32>(pci_msix_ma(5)), 0x0808_0040);
        assert_eq!(table.read_at::<u32>(pci_msix_mau32(5)), 0x8);
        assert_eq!(table.read_at::<u32>(pci_msix_md(5)), 0x2a);
        // Unmasked, the other control bits kept; the other entries untouched.
        assert_eq!(table.read_at::<u32>(pci_msix_vc(5)), 0x100);
        assert_eq!(
            table.read_at::<u32>(pci_msix_vc(4)),
            PCI_MSIX_VC_MASK | 0x100
        );
        assert_eq!(table.read_at::<u32>(pci_msix_md(4)), 0);
        assert_eq!(
            reg(pc, 0x60),
            PCI_MSIX_MC_MSIXE | (7 << PCI_MSIX_MC_TBLSZ_SHIFT) | PCI_CAP_MSIX as u32
        );

        // The table map itself: the BAR translated, the table's offset added.
        let Ok(m) = pci_msix_table_map(pc, tag) else {
            panic!("the table's map");
        };
        assert_eq!(m.len(), 8 * 16);
        assert_eq!(m.read_at::<u32>(pci_msix_md(5)), 0x2a);
        km::unmap_device(m);
        km::unmap_device(table);
    }
}
/* </TESTS> */

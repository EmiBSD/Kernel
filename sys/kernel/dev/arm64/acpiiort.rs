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
//! The IORT (I/O Remapping Table) on arm64 in the kernel: `arch/arm64/dev/acpiiort.c` and
//! its header `acpiiort.h`. acpiiort0 attaches to the IORT and offers each of its nodes to
//! the IOMMU drivers (`smmu* at acpiiort?`, [`smmu_acpi`](super::smmu_acpi)); those register
//! themselves here, and the PCI host bridges ([`acpipci`](super::acpipci)) and the ACPI
//! devices (`acpi_iommu_device_map`) map their DMA through the SMMU a requester ID or a named
//! component leads to.
//!
//! Upstream: sys/arch/arm64/dev/acpiiort.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/dev/acpiiort.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/acpiiort.rs@e8249449d905
//!
//! The header's types (`struct acpiiort_attach_args`, `struct acpiiort_smmu`) live here with
//! the functions, as in LZ. On QEMU's `virt` the IORT has an ITS group, a root complex and,
//! with `iommu=smmuv3`, an SMMUv3 node, which `smmu_acpi_match` refuses at the pin: every map
//! hands the tag back.
//!
//! ## Deviations
//! - The `SIMPLEQ_FOREACH` over `acpi_softc->sc_tables` looking for `IORT_SIG` is
//!   [`acpiiort_table`], shared with acpipci(4)'s two copies of it.
//! - The table is read in bounds ([`iort_read`]): a node, a mapping or a name past the table
//!   ends the walk as "not found", where the C reads past it.
//! - `rid` in `acpiiort_device_map` starts at 0 (the C leaves it unset when a node has
//!   several mappings and none is single, a path that returns before reading it).
//!
//! ## Redesign
//! - The packed IORT layouts are read by value out of acpi0's copy of the table
//!   ([`iort_read`], `hal::user::pod_from_bytes` over the layouts' `abi_pod!`): LZ's `unsafe
//!   trait IortPlain` with its seven `unsafe impl`s and its `read_unaligned` go.
//! - A node is named by its offset in the IORT (`aia_node`, `as_node`: the C's pointer into
//!   the one copy of the table, so the same identity): [`AcpiiortAttachArgs`] carries the
//!   table and the offset, [`AcpiiortSmmu`] the offset.
//! - `struct acpiiort_smmu`'s cookie and its two functions (`as_cookie`, `as_map`,
//!   `as_reserve`) are the kernel's [`Iommu`] (decision 46, `ofw_misc`): the driver
//!   registers `&'static dyn Iommu`, and the IORT's stream ID is the one cell it is handed.
//!   The record is `malloc`ed from `M_DEVBUF` and kept for good, as the C's.
//! - `acpiiort_smmu_list` (an unlocked `SIMPLEQ`) is a `hal` [`List`] of `'static` records:
//!   the SMMU drivers append while acpi0 attaches its table devices, and the walks only read
//!   afterwards, the C's protocol; a link is an atomic, so the list needs no `unsafe impl
//!   Sync` (LZ had one).
//! - `aia_iot` and `aia_memt` are gone: arm64's acpi0 has no I/O space, and its memory space
//!   is the kernel's device mapping, which the SMMU driver calls itself.
//! - `acpiiort_ca`/`acpiiort_cd` -> [`ACPIIORT`], a [`Driver`] on acpi0's [`Acpi`] bus; its
//!   children attach on the [`AcpiiortBus`] bus with typed arguments.

use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::user::pod_from_bytes;
use sysdefs::base::pod::AbiPod;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::acpi::acpi::{AmlLock, acpi_softc};
use crate::dev::acpi::acpireg::{
    ACPI_IORT_MAPPING_SINGLE, ACPI_IORT_NAMED_COMPONENT, ACPI_IORT_SMMU, ACPI_IORT_SMMU_V3,
    AcpiIort, AcpiIortItsNode, AcpiIortMapping, AcpiIortNcNode, AcpiIortNode, AcpiIortRcNode,
    IORT_SIG,
};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs, AcpiSoftc};
use crate::dev::acpi::amltypes::NodeId;
use crate::dev::acpi::dsdt::{aml_root, aml_searchname};
use crate::dev::autoconf::config_found;
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{
    Aux, Bus, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::ofw::ofw_misc::Iommu;

/// `struct acpiiort_attach_args`: what an IOMMU driver attaches with, one IORT node.
pub struct AcpiiortAttachArgs {
    /// The IORT, acpi0's copy, whole.
    pub iort: &'static [u8],
    /// `aia_node`: the node's offset in [`iort`](Self::iort).
    pub node: usize,
    /// `aia_dmat`.
    pub dmat: Option<DmaRef>,
}

impl AcpiiortAttachArgs {
    /// `*aia_node`: the node's header, `None` past the table.
    pub fn node_hdr(&self) -> Option<AcpiIortNode> {
        iort_read(self.iort, self.node)
    }
}

/// acpiiort(4)'s children: the bus the IOMMU drivers attach on (`smmu* at acpiiort?`).
pub struct AcpiiortBus;

impl Bus for AcpiiortBus {
    type Args = AcpiiortAttachArgs;
    const MISS: &'static str = "acpiiort";
}

/// `struct acpiiort_smmu`: an IOMMU an SMMU driver registered for its IORT node.
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct acpiiort_smmu's as_* names so the C can be grepped"
)]
pub struct AcpiiortSmmu {
    /// `as_node`: the SMMU's IORT node, by its offset in the IORT.
    as_node: usize,
    /// `as_cookie`, `as_map` and `as_reserve`: the driver.
    as_dev: &'static dyn Iommu,
    /// `as_list`: the link in `acpiiort_smmu_list`.
    as_list: ListEntry<AcpiiortSmmu>,
}

hal::list_adapter!(
    /// `SIMPLEQ_HEAD(, acpiiort_smmu)` through `as_list`.
    AcpiiortSmmuList: AcpiiortSmmu, as_list
);

/// `acpiiort_ca` with `acpiiort_cd`'s constants.
pub struct AcpiiortDriver;

/// `acpiiort_smmu_list`: appended while acpi0 attaches its tables, read afterwards (the
/// module docs).
static ACPIIORT_SMMU_LIST: List<AcpiiortSmmuList> = List::new();

/// `acpiiort_cd`'s `cd_devs`.
static ACPIIORT_UNITS: UnitTable = UnitTable::new();

/// The driver `cfdata[]`'s `acpiiort* at acpi?` row names (`Cfdata::native`).
pub static ACPIIORT: Typed<AcpiiortDriver> = Typed::NEW;

/// Reads a `T` at `offset` in the table `iort`; `None` when it does not fit.
pub fn iort_read<T: AbiPod>(iort: &[u8], offset: usize) -> Option<T> {
    pod_from_bytes(iort.get(offset..)?)
}

/// The `i`th mapping of the IORT node `node`, at `offset`.
pub fn iort_mapping(
    iort: &[u8],
    offset: usize,
    node: &AcpiIortNode,
    i: usize,
) -> Option<AcpiIortMapping> {
    let base = offset.checked_add(node.mapping_offset as usize)?;
    iort_read(
        iort,
        base.checked_add(i.checked_mul(size_of::<AcpiIortMapping>())?)?,
    )
}

/// The IORT among acpi0's tables (`SIMPLEQ_FOREACH(entry, &sc->sc_tables, q_next)` with
/// `strncmp(hdr->signature, IORT_SIG, 4) == 0`).
pub fn acpiiort_table(w: &AmlLock, sc: &AcpiSoftc) -> Option<&'static [u8]> {
    sc.sc_tables
        .get(w)
        .iter()
        .map(|q| q.q_table)
        .find(|t| t.starts_with(IORT_SIG))
}

/// `acpiiort_match(parent, match, aux)`: the IORT table.
pub fn acpiiort_match(aaa: &AcpiAttachArgs) -> i32 {
    // If we do not have a table, it is not us
    let Some(table) = aaa.table else {
        return 0;
    };

    // If it is an IORT table, we can attach
    i32::from(table.starts_with(IORT_SIG))
}

/// `acpiiort_attach(parent, self, aux)`: offers each IORT node to the IOMMU drivers.
pub fn acpiiort_attach(dev: &DevRef, aaa: &AcpiAttachArgs) {
    printf(format_args!("\n"));

    let Some(iort) = aaa.table else {
        return;
    };
    let Some(hdr) = iort_read::<AcpiIort>(iort, 0) else {
        return;
    };
    let mut aia = AcpiiortAttachArgs {
        iort,
        node: hdr.offset as usize,
        dmat: aaa.dmat,
    };
    for _ in 0..hdr.number_of_nodes {
        let Some(node) = aia.node_hdr() else {
            return;
        };
        let _ = config_found(dev, &Aux::Typed(&aia), None);
        aia.node += usize::from(node.length);
    }
}

impl Driver for AcpiiortDriver {
    const NAME: &'static [u8] = b"acpiiort";
    const CLASS: Devclass = DV_DULL;
    type Bus = Acpi;
    type Softc = ();
    fn units() -> &'static UnitTable {
        &ACPIIORT_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        acpiiort_match(aaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), aaa: &AcpiAttachArgs) {
        acpiiort_attach(dev, aaa);
    }
}

/// `acpiiort_smmu_register(as)`: the IOMMU `dev` of the SMMU at IORT offset `node`, for
/// good.
pub fn acpiiort_smmu_register(node: usize, dev: &'static dyn Iommu) {
    let as_ = AcpiiortSmmu {
        as_node: node,
        as_dev: dev,
        as_list: ListEntry::new(),
    };
    let Some(as_) = MBox::new(M_DEVBUF, M_WAITOK, as_) else {
        kpanic(format_args!("acpiiort_smmu_register: out of memory"));
    };
    ACPIIORT_SMMU_LIST.insert_tail(MBox::leak(as_));
}

/// The IOMMU registered for the IORT node at `node`.
fn acpiiort_smmu(node: usize) -> Option<&'static dyn Iommu> {
    ACPIIORT_SMMU_LIST
        .iter()
        .find(|as_| as_.as_node == node)
        .map(|as_| as_.as_dev)
}

/// `acpiiort_smmu_map(node, rid, dmat)`: the tag of stream `rid` behind the SMMU of the node
/// at `node`, or `dmat` when no driver registered it.
pub fn acpiiort_smmu_map(node: usize, rid: u32, dmat: DmaRef) -> DmaRef {
    match acpiiort_smmu(node) {
        Some(dev) => dev.map(&[rid], dmat),
        None => dmat,
    }
}

/// `acpiiort_smmu_reserve_region(node, rid, addr, size)`.
pub fn acpiiort_smmu_reserve_region(node: usize, rid: u32, addr: u64, size: u64) {
    if let Some(dev) = acpiiort_smmu(node) {
        dev.reserve(&[rid], addr, size);
    }
}

/// The output of the named component at `offset` towards its SMMU: the single mapping's
/// output base and reference, or the only mapping's when the node has just one (the IORT
/// spec lets a named component use implementation-defined IDs; the C takes the mapping
/// when there is only one); `None` when neither.
pub fn iort_nc_output(iort: &[u8], offset: usize, node: &AcpiIortNode) -> Option<(u32, usize)> {
    // Find our output base towards SMMU.
    for i in 0..node.number_of_mappings as usize {
        let map = iort_mapping(iort, offset, node, i)?;
        if map.flags & ACPI_IORT_MAPPING_SINGLE != 0 {
            return Some((map.output_base, map.output_reference as usize));
        }
    }

    // The IORT spec allows NCs to use implementation-defined IDs, whose interpretation is
    // up to the device driver. For now simply take the mapping if there's a single one.
    // This might change in the future.
    if node.number_of_mappings == 1 {
        let map = iort_mapping(iort, offset, node, 0)?;
        return Some((map.output_base, map.output_reference as usize));
    }

    None
}

/// The NUL-terminated device object name of the named component at `offset`.
fn iort_nc_name(iort: &[u8], offset: usize) -> &[u8] {
    let at = offset + size_of::<AcpiIortNode>() + size_of::<AcpiIortNcNode>();
    let name = iort.get(at..).unwrap_or(&[]);
    &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())]
}

/// `acpiiort_device_map(root, dmat)`: the DMA tag of the ACPI device `root` through the SMMU
/// its IORT named component maps to; `dmat` otherwise.
pub fn acpiiort_device_map(w: &AmlLock, root: NodeId, dmat: Option<DmaRef>) -> Option<DmaRef> {
    let Some(sc) = acpi_softc() else {
        return dmat;
    };

    // Look for IORT table.
    let Some(iort) = acpiiort_table(w, sc) else {
        return dmat;
    };
    let Some(hdr) = iort_read::<AcpiIort>(iort, 0) else {
        return dmat;
    };

    // Find our named component.
    let mut offset = hdr.offset as usize;
    let mut found = None;
    for _ in 0..hdr.number_of_nodes {
        let Some(node) = iort_read::<AcpiIortNode>(iort, offset) else {
            return dmat;
        };
        if node.r#type == ACPI_IORT_NAMED_COMPONENT {
            let anc = aml_searchname(w, Some(aml_root()), iort_nc_name(iort, offset));
            if anc == Some(root) {
                found = Some((offset, node));
                break;
            }
        }
        offset += usize::from(node.length);
    }

    // No NC found? Weird.
    let Some((noffset, node)) = found else {
        return dmat;
    };

    // No mapping found? Even weirder.
    let Some((rid, out)) = iort_nc_output(iort, noffset, &node) else {
        return dmat;
    };

    let node = iort_read::<AcpiIortNode>(iort, out);
    if node.is_some_and(|n| n.r#type == ACPI_IORT_SMMU || n.r#type == ACPI_IORT_SMMU_V3) {
        return dmat.map(|dmat| acpiiort_smmu_map(out, rid, dmat));
    }

    dmat
}

sysdefs::abi_pod!(AcpiIort {
    hdr: crate::dev::acpi::acpireg::AcpiTableHeader,
    number_of_nodes: u32,
    offset: u32,
    reserved: u32,
});
sysdefs::abi_pod!(AcpiIortNode {
    r#type: u8,
    length: u16,
    revision: u8,
    reserved1: u32,
    number_of_mappings: u32,
    mapping_offset: u32,
});
sysdefs::abi_pod!(AcpiIortItsNode {
    number_of_itss: u32,
    its_ids: [u32; 0],
});
sysdefs::abi_pod!(AcpiIortNcNode {
    node_flags: u32,
    memory_access_properties: u64,
    device_memory_address_size_limit: u8,
    device_object_name: [u8; 0],
});
sysdefs::abi_pod!(AcpiIortRcNode {
    memory_access_properties: u64,
    ats_attributes: u32,
    segment: u32,
    memory_address_size_limit: u8,
    reserved2: [u8; 3],
});
sysdefs::abi_pod!(AcpiIortMapping {
    input_base: u32,
    number_of_ids: u32,
    output_base: u32,
    output_reference: u32,
    flags: u32,
});

/// Host tests: forgets the registered IOMMUs (their records are leaked, never freed).
#[cfg(test)]
pub(crate) fn acpiiort_test_reset() {
    while ACPIIORT_SMMU_LIST.pop_head().is_some() {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // An IORT built by hand: the bounded reads, a named component's output, and the
    // registry's map and reserve by node.

    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::vec::Vec;

    use super::*;
    use crate::dev::bus_dma::FakeDmaTag;

    /// The registry is one list for the process: its tests take turns.
    static REGISTRY: Mutex<()> = Mutex::new(());

    fn mapping(input: u32, n: u32, output: u32, out_ref: u32, flags: u32) -> Vec<u8> {
        [input, n, output, out_ref, flags]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect()
    }

    /// A node header of type `ty`, `len` bytes long, with `nmap` mappings at `mapoff`.
    fn node(ty: u8, len: u16, nmap: u32, mapoff: u32) -> Vec<u8> {
        let mut v = std::vec![ty];
        v.extend_from_slice(&len.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&nmap.to_le_bytes());
        v.extend_from_slice(&mapoff.to_le_bytes());
        v
    }

    #[test]
    fn reads_stop_at_the_end_of_the_table() {
        let t = node(ACPI_IORT_NAMED_COMPONENT, 16, 0, 0);
        assert!(iort_read::<AcpiIortNode>(&t, 0).is_some());
        assert!(iort_read::<AcpiIortNode>(&t, 1).is_none());
        assert!(iort_read::<AcpiIortNode>(&t, usize::MAX).is_none());
        let n = iort_read::<AcpiIortNode>(&t, 0).expect("node");
        assert!(iort_mapping(&t, 0, &n, 0).is_none());
    }

    #[test]
    fn a_named_component_takes_its_single_or_its_only_mapping() {
        // Two mappings, the second single: its output.
        let mut t = node(ACPI_IORT_NAMED_COMPONENT, 56, 2, 16);
        t.extend(mapping(0, 9, 0x100, 0x80, 0));
        t.extend(mapping(0, 0, 0x200, 0x90, ACPI_IORT_MAPPING_SINGLE));
        let n = iort_read::<AcpiIortNode>(&t, 0).expect("node");
        assert_eq!(iort_nc_output(&t, 0, &n), Some((0x200, 0x90)));

        // One mapping, not single: taken all the same.
        let mut t = node(ACPI_IORT_NAMED_COMPONENT, 36, 1, 16);
        t.extend(mapping(0, 9, 0x300, 0xa0, 0));
        let n = iort_read::<AcpiIortNode>(&t, 0).expect("node");
        assert_eq!(iort_nc_output(&t, 0, &n), Some((0x300, 0xa0)));

        // Two, none single: no output.
        let mut t = node(ACPI_IORT_NAMED_COMPONENT, 56, 2, 16);
        t.extend(mapping(0, 9, 0x100, 0x80, 0));
        t.extend(mapping(0, 9, 0x200, 0x90, 0));
        let n = iort_read::<AcpiIortNode>(&t, 0).expect("node");
        assert_eq!(iort_nc_output(&t, 0, &n), None);
    }

    #[test]
    fn the_name_ends_at_its_nul_or_the_table() {
        let mut t = node(ACPI_IORT_NAMED_COMPONENT, 0, 0, 0);
        t.extend_from_slice(&[0; 13]);
        t.extend_from_slice(b"\\_SB.ETH0\0xx");
        assert_eq!(iort_nc_name(&t, 0), b"\\_SB.ETH0");
        assert_eq!(iort_nc_name(&t[..t.len() - 3], 0), b"\\_SB.ETH0");
        assert_eq!(iort_nc_name(&t[..20], 0), b"");
    }

    /// An IOMMU that counts and remembers its last stream and range.
    struct FakeIommu {
        tag: DmaRef,
        maps: AtomicU32,
        stream: AtomicU32,
        reserved: AtomicU64,
    }

    impl Iommu for FakeIommu {
        fn map(&'static self, cells: &[u32], _dmat: DmaRef) -> DmaRef {
            self.maps.fetch_add(1, Ordering::Relaxed);
            self.stream.store(cells[0], Ordering::Relaxed);
            self.tag
        }
        fn reserve(&'static self, cells: &[u32], addr: u64, size: u64) {
            self.stream.store(cells[0], Ordering::Relaxed);
            self.reserved.store(addr + size, Ordering::Relaxed);
        }
    }

    #[test]
    fn the_registry_maps_through_the_node_that_registered() {
        let _g = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        // The registry's records are malloc(9) blocks: the doubles first.
        crate::testutil::install();
        acpiiort_test_reset();
        let mapped: DmaRef = std::boxed::Box::leak(std::boxed::Box::new(FakeDmaTag::make()));
        let plain: DmaRef = std::boxed::Box::leak(std::boxed::Box::new(FakeDmaTag::make()));
        let smmu: &'static FakeIommu = std::boxed::Box::leak(std::boxed::Box::new(FakeIommu {
            tag: mapped,
            maps: AtomicU32::new(0),
            stream: AtomicU32::new(0),
            reserved: AtomicU64::new(0),
        }));
        acpiiort_smmu_register(0x80, smmu);

        let got = acpiiort_smmu_map(0x80, 7, plain);
        assert!(core::ptr::addr_eq(got, mapped));
        assert_eq!(smmu.stream.load(Ordering::Relaxed), 7);
        let got = acpiiort_smmu_map(0x90, 7, plain);
        assert!(core::ptr::addr_eq(got, plain));
        assert_eq!(smmu.maps.load(Ordering::Relaxed), 1);

        acpiiort_smmu_reserve_region(0x80, 9, 0x1000, 0x10);
        assert_eq!(smmu.stream.load(Ordering::Relaxed), 9);
        assert_eq!(smmu.reserved.load(Ordering::Relaxed), 0x1010);
        acpiiort_smmu_reserve_region(0x90, 3, 0, 0);
        assert_eq!(smmu.stream.load(Ordering::Relaxed), 9);
        acpiiort_test_reset();
    }

    #[test]
    fn the_driver_matches_the_iort_only() {
        let mut aaa = AcpiAttachArgs::new();
        assert_eq!(acpiiort_match(&aaa), 0);
        aaa.table = Some(b"IORTxxxx");
        assert_eq!(acpiiort_match(&aaa), 1);
        aaa.table = Some(b"MCFGxxxx");
        assert_eq!(acpiiort_match(&aaa), 0);
    }
}
/* </TESTS> */

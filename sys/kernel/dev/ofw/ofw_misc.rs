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
 * Copyright (c) 2017-2021 Mark Kettenis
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
 * Copyright (c) 2017-2021 Mark Kettenis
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
//! Miscellaneous device-tree frameworks: `dev/ofw/ofw_misc.c` and its header `ofw_misc.h`.
//! Drivers register a provider (a register map, an IOMMU) for their node, and the consumers
//! find it by node, phandle or `compatible` string.
//!
//! Upstream: sys/dev/ofw/ofw_misc.c @ 3ce1f3f79392
//! Upstream: sys/dev/ofw/ofw_misc.h @ 3ce1f3f79392
//! LZ: sys/dev/ofw/ofw_misc.rs@e8249449d905
//!
//! Two frameworks so far: the register maps (`struct regmap`, `regmap_register`,
//! `regmap_bycompatible`, `regmap_bynode`, `regmap_byphandle`, `regmap_read_4`,
//! `regmap_write_4`) and the IOMMUs (`struct iommu_device` and its registry,
//! `iommu_device_lookup*`, `iommu_device_map*`, `iommu_device_mirror_idx`,
//! `iommu_reserve_region_pci`). An IOMMU driver (smmu(4)) registers an [`Iommu`] for its
//! node; a device whose `iommus` property, or a PCI function whose requester ID in its host
//! bridge's `iommu-map`, names that node gets the DMA tag the IOMMU hands back, and a host
//! bridge reserves its windows in the function's I/O virtual space.
//!
//! ## Deviations
//! - Left for the boards that use them (no driver of QEMU `virt` does): the interface
//!   (`if_register`, `if_bynode`, `if_byphandle`), PHY (`phy_*`), I2C (`i2c_*`), SFP
//!   (`sfp_*`), PWM (`pwm_*`), NVMEM (`nvmem_*`), port/endpoint and DAI (`device_port*`,
//!   `endpoint_*`, `dai_*`), MII (`mii_*`), mailbox (`mbox_*`) and hardware lock (`hwlock_*`)
//!   frameworks and their header types. Nothing calls them yet.
//! - The lookups return `Option<(phandle, cells)>` where the C returns 0 or 1 and fills
//!   `*phandle` and `cells[]`; the property walks are [`iommus_lookup`] and
//!   [`iommu_map_lookup`], over the property's cells, so the host tests drive them.
//! - At most two IOMMU cells are copied (the C's `KASSERT(icells <= 2)`): without
//!   `DIAGNOSTIC` the C would write past its two-cell array.
//! - Bug 1950 (`docs/OPENBSD_BUGS.md`, fixed as LZ's port does): `iommu_device_mirror_idx`
//!   calls `id_mirror` without a test, and only apldart(4) sets it; here an IOMMU without a
//!   mirror hands the tag back unchanged ([`Iommu::mirror`]'s default).
//! - The provider lists are never emptied (the C has no unregister either); the registered
//!   records are `&'static`.
//!
//! ## Redesign
//! - `struct iommu_device`'s cookie and three function pointers are the trait [`Iommu`]
//!   (decision 46: one trait for the C's two tables, `struct iommu_device` here and
//!   `struct acpiiort_smmu` of acpiiort(4), which registers the same `&'static dyn Iommu`);
//!   the record the list holds, [`IommuDevice`], keeps the node, the phandle and the link,
//!   and [`iommu_device_register`] makes it from the node and the IOMMU (the C's caller fills
//!   `id_node`, `id_cookie` and the functions of a member of its softc).
//! - DMA tags are the kernel's [`DmaRef`]s (`bus_dma_tag_t`); a map hands back another tag
//!   for the device, or the same one.
//! - A register map holds its mapped window, an `Mmio<Untyped>` (`rm_tag`, `rm_handle` and
//!   `rm_size` in one value); `regmap_read_4`/`regmap_write_4` keep the C's `KASSERT` and the
//!   window's own bound check panics past its end.
//! - The two lists are `hal::ds::list::List`s of leaked records (`LIST_INSERT_HEAD`, a walk
//!   from the head without a lock, as the C's): LZ's `ProviderList` wrapper (its `unsafe impl
//!   Sync`) and its `queue_adapter!` lists go, and the registrations take no `unsafe`.

use alloc::vec;
use alloc::vec::Vec;

use hal::dev::mmio::{Mmio, Untyped};
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};

use crate::assert::{kassert, kpanic};
use crate::dev::bus_dma::DmaRef;
use crate::dev::device::M_DEVBUF;
use crate::dev::ofw::fdt::{
    OF_getnodebyphandle, OF_getpropint, OF_getpropintarray, OF_getproplen, OF_is_compatible,
};

/// `struct regmap`: a register window a driver shares with others (a syscon).
pub struct Regmap {
    /// `rm_node`.
    pub rm_node: i32,
    /// `rm_phandle`: the node's phandle, 0 when it has none.
    pub rm_phandle: u32,
    /// `rm_tag`, `rm_handle` and `rm_size`: the mapped window.
    rm_regs: Mmio<Untyped>,
    /// `rm_list`: the link in `regmaps`.
    rm_list: ListEntry<Regmap>,
}

impl Regmap {
    /// `rm_size`: the window's length in bytes.
    pub fn size(&self) -> usize {
        self.rm_regs.len()
    }
}

hal::list_adapter!(
    /// `LIST_HEAD(, regmap)` through `rm_list`.
    RegmapList: Regmap, rm_list
);

/// `struct iommu_device`: an IOMMU registered for its node, as the list holds it.
pub struct IommuDevice {
    /// `id_node`.
    pub id_node: i32,
    /// `id_phandle`: the node's phandle, never 0 on the list.
    pub id_phandle: u32,
    /// `id_cookie` and its functions: the IOMMU's driver.
    id_dev: &'static dyn Iommu,
    /// `id_list`: the link in `iommu_devices`.
    id_list: ListEntry<IommuDevice>,
}

hal::list_adapter!(
    /// `LIST_HEAD(, iommu_device)` through `id_list`.
    IommuDeviceList: IommuDevice, id_list
);

/// `regmaps`.
static REGMAPS: List<RegmapList> = List::new();

/// `iommu_devices`.
static IOMMU_DEVICES: List<IommuDeviceList> = List::new();

/// An IOMMU's driver: `struct iommu_device`'s `id_cookie` with its `id_map`, `id_mirror` and
/// `id_reserve`, and acpiiort(4)'s `struct acpiiort_smmu` with its `as_map` and `as_reserve`
/// (decision 46). `cells` are the IOMMU's cells of the device's entry (`#iommu-cells` of them,
/// two at most; IORT passes the requester ID's stream ID).
pub trait Iommu: Sync + 'static {
    /// `id_map(cookie, cells, dmat)`: the DMA tag of the device `cells` names, whose tag
    /// without the IOMMU is `dmat`. May sleep (a new translation domain).
    fn map(&'static self, cells: &[u32], dmat: DmaRef) -> DmaRef;

    /// `id_mirror(cookie, cells, dmat)`: a tag mirroring the mappings of the device `cells`
    /// names. An IOMMU without one hands `dmat` back (bug 1950: the C calls the NULL
    /// pointer).
    fn mirror(&'static self, _cells: &[u32], dmat: DmaRef) -> DmaRef {
        dmat
    }

    /// `id_reserve(cookie, cells, addr, size)`: keeps `[addr, addr + size)` out of the I/O
    /// virtual space of the device `cells` names.
    fn reserve(&'static self, cells: &[u32], addr: u64, size: u64);
}

/// `regmap_register(node, tag, handle, size)`: offers `node`'s mapped window `regs`, for good.
pub fn regmap_register(node: i32, regs: Mmio<Untyped>) {
    let rm = Regmap {
        rm_node: node,
        rm_phandle: OF_getpropint(node, b"phandle", 0),
        rm_regs: regs,
        rm_list: ListEntry::new(),
    };
    let Some(rm) = MBox::new(M_DEVBUF, M_WAITOK, rm) else {
        kpanic(format_args!("regmap_register: out of memory"));
    };
    REGMAPS.insert_head(MBox::leak(rm));
}

/// `regmap_bycompatible(compatible)`.
pub fn regmap_bycompatible(compatible: &[u8]) -> Option<&'static Regmap> {
    REGMAPS
        .iter()
        .find(|rm| OF_is_compatible(rm.rm_node, compatible))
}

/// `regmap_bynode(node)`.
pub fn regmap_bynode(node: i32) -> Option<&'static Regmap> {
    REGMAPS.iter().find(|rm| rm.rm_node == node)
}

/// `regmap_byphandle(phandle)`: `None` for phandle 0, which names no node.
pub fn regmap_byphandle(phandle: u32) -> Option<&'static Regmap> {
    if phandle == 0 {
        return None;
    }

    REGMAPS.iter().find(|rm| rm.rm_phandle == phandle)
}

/// `regmap_write_4(rm, offset, value)`.
pub fn regmap_write_4(rm: &Regmap, offset: usize, value: u32) {
    kassert!(offset <= rm.size().wrapping_sub(size_of::<u32>()));
    rm.rm_regs.write_at::<u32>(offset, value);
}

/// `regmap_read_4(rm, offset)`.
pub fn regmap_read_4(rm: &Regmap, offset: usize) -> u32 {
    kassert!(offset <= rm.size().wrapping_sub(size_of::<u32>()));
    rm.rm_regs.read_at::<u32>(offset)
}

/// `iommu_device_register(id)`: registers `dev` as the IOMMU of `node`; one whose node has no
/// phandle can be named by nobody and is left out.
pub fn iommu_device_register(node: i32, dev: &'static dyn Iommu) {
    let phandle = OF_getpropint(node, b"phandle", 0);
    if phandle == 0 {
        return;
    }

    let id = IommuDevice {
        id_node: node,
        id_phandle: phandle,
        id_dev: dev,
        id_list: ListEntry::new(),
    };
    let Some(id) = MBox::new(M_DEVBUF, M_WAITOK, id) else {
        kpanic(format_args!("iommu_device_register: out of memory"));
    };
    IOMMU_DEVICES.insert_head(MBox::leak(id));
}

/// The IOMMU registered for `phandle`.
fn iommu_device_byphandle(phandle: u32) -> Option<&'static dyn Iommu> {
    IOMMU_DEVICES
        .iter()
        .find(|id| id.id_phandle == phandle)
        .map(|id| id.id_dev)
}

/// `iommu_device_do_map(phandle, cells, dmat)`: the tag the IOMMU `phandle` gives the device
/// `cells` names, or `dmat` when no driver registered it.
pub fn iommu_device_do_map(phandle: u32, cells: &[u32], dmat: DmaRef) -> DmaRef {
    match iommu_device_byphandle(phandle) {
        Some(dev) => dev.map(cells, dmat),
        None => dmat,
    }
}

/// `#iommu-cells` of the IOMMU `phandle`, `None` when no node has that phandle.
fn iommu_cells_of(phandle: u32) -> Option<u32> {
    let node = OF_getnodebyphandle(phandle);
    if node == 0 {
        return None;
    }
    Some(OF_getpropint(node, b"#iommu-cells", 1))
}

/// A property of 32-bit cells, read whole (the C's `malloc`ed copy); `None` when it is
/// missing or empty.
fn getpropcells(node: i32, prop: &[u8]) -> Option<Vec<u32>> {
    let len = OF_getproplen(node, prop);
    if len <= 0 {
        return None;
    }

    let mut map = vec![0u32; len as usize / size_of::<u32>()];
    OF_getpropintarray(node, prop, &mut map);
    Some(map)
}

/// The walk of `iommu_device_lookup_idx` over an `iommus` property `map`: the `idx`th
/// `<phandle cells...>` entry, its cell count from `icells_of(phandle)` (`None`: no such
/// node, the walk stops).
pub fn iommus_lookup(
    map: &[u32],
    mut idx: usize,
    icells_of: impl Fn(u32) -> Option<u32>,
) -> Option<(u32, [u32; 2])> {
    let mut cell = map;
    while cell.len() > 1 {
        let icells = icells_of(cell[0])? as usize;
        if cell.len() < icells + 1 {
            return None;
        }

        kassert!(icells <= 2);

        if idx == 0 {
            let mut cells = [0u32; 2];
            let n = icells.min(cells.len());
            cells[..n].copy_from_slice(&cell[1..=n]);
            return Some((cell[0], cells));
        }

        cell = &cell[1 + icells..];
        idx -= 1;
    }

    None
}

/// `iommu_device_lookup_idx(node, &phandle, cells, idx)`: the `idx`th IOMMU of `node`'s
/// `iommus` property and its cells.
pub fn iommu_device_lookup_idx(node: i32, idx: usize) -> Option<(u32, [u32; 2])> {
    let map = getpropcells(node, b"iommus")?;
    iommus_lookup(&map, idx, iommu_cells_of)
}

/// `iommu_device_lookup(node, &phandle, cells)`: the first IOMMU of `node`.
pub fn iommu_device_lookup(node: i32) -> Option<(u32, [u32; 2])> {
    iommu_device_lookup_idx(node, 0)
}

/// The walk of `iommu_device_lookup_pci` over an `iommu-map` property `map` of
/// `<rid-base iommu-phandle iommu-base length>` entries: the IOMMU and stream ID of
/// requester ID `rid` once `iommu-map-mask` `mask` is applied; `icells_of` as in
/// [`iommus_lookup`].
pub fn iommu_map_lookup(
    map: &[u32],
    rid: u32,
    mask: u32,
    icells_of: impl Fn(u32) -> Option<u32>,
) -> Option<(u32, [u32; 2])> {
    let rid = rid & mask;

    for entry in map.as_chunks::<4>().0 {
        let icells = icells_of(entry[1])?;
        kassert!(icells <= 2);
        let _ = icells;

        let rid_base = entry[0];
        let sid_base = entry[2];
        let length = entry[3];
        if rid >= rid_base && rid < rid_base.wrapping_add(length) {
            return Some((entry[1], [sid_base.wrapping_add(rid - rid_base), 0]));
        }
    }

    None
}

/// `iommu_device_lookup_pci(node, rid, &phandle, cells)`: the IOMMU and stream ID the host
/// bridge `node`'s `iommu-map` gives requester ID `rid`.
pub fn iommu_device_lookup_pci(node: i32, rid: u32) -> Option<(u32, [u32; 2])> {
    let map = getpropcells(node, b"iommu-map")?;
    let mask = OF_getpropint(node, b"iommu-map-mask", 0xffff);
    iommu_map_lookup(&map, rid, mask, iommu_cells_of)
}

/// `iommu_device_map_idx(node, dmat, idx)`: `node`'s DMA tag through its `idx`th IOMMU.
pub fn iommu_device_map_idx(node: i32, dmat: DmaRef, idx: usize) -> DmaRef {
    match iommu_device_lookup_idx(node, idx) {
        Some((phandle, cells)) => iommu_device_do_map(phandle, &cells, dmat),
        None => dmat,
    }
}

/// `iommu_device_map(node, dmat)`: `node`'s DMA tag through its first IOMMU, or `dmat`.
pub fn iommu_device_map(node: i32, dmat: DmaRef) -> DmaRef {
    iommu_device_map_idx(node, dmat, 0)
}

/// `iommu_device_mirror_idx(node, dmat, idx)`: a tag mirroring the mappings of `node`'s
/// `idx`th IOMMU stream, or `dmat`.
pub fn iommu_device_mirror_idx(node: i32, dmat: DmaRef, idx: usize) -> DmaRef {
    let Some((phandle, cells)) = iommu_device_lookup_idx(node, idx) else {
        return dmat;
    };

    match iommu_device_byphandle(phandle) {
        Some(dev) => dev.mirror(&cells, dmat),
        None => dmat,
    }
}

/// `iommu_device_map_pci(node, rid, dmat)`: the DMA tag of the PCI function `rid` below the
/// host bridge `node`, or `dmat`.
pub fn iommu_device_map_pci(node: i32, rid: u32, dmat: DmaRef) -> DmaRef {
    match iommu_device_lookup_pci(node, rid) {
        Some((phandle, cells)) => iommu_device_do_map(phandle, &cells, dmat),
        None => dmat,
    }
}

/// `iommu_device_do_reserve(phandle, cells, addr, size)`.
pub fn iommu_device_do_reserve(phandle: u32, cells: &[u32], addr: u64, size: u64) {
    if phandle == 0 {
        return;
    }

    if let Some(dev) = iommu_device_byphandle(phandle) {
        dev.reserve(cells, addr, size);
    }
}

/// `iommu_reserve_region_pci(node, rid, addr, size)`: keeps `[addr, addr + size)` out of the
/// I/O virtual space of the PCI function `rid` below the host bridge `node`.
pub fn iommu_reserve_region_pci(node: i32, rid: u32, addr: u64, size: u64) {
    if let Some((phandle, cells)) = iommu_device_lookup_pci(node, rid) {
        iommu_device_do_reserve(phandle, &cells, addr, size);
    }
}

/// Forgets every register map and IOMMU an earlier test registered (unlinked, not freed: the
/// records are that test's memory, leaked with it), for the host tests (`testing.md`). The
/// registries name nodes and phandles of the tree a test installs, so the tree's fixture
/// (`testfdt::install`, under the tree's lock) calls it.
#[cfg(any(test, feature = "doubles"))]
pub fn ofw_misc_test_reset() {
    while REGMAPS.pop_head().is_some() {}
    while IOMMU_DEVICES.pop_head().is_some() {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The property walks over cell arrays (LZ's), then the two registries over a tree with an
    // IOMMU, a syscon, a device naming the IOMMU and a host bridge with an `iommu-map`. The
    // lists are the process's, so each test's providers have phandles of their own.

    use alloc::boxed::Box;
    use std::sync::Mutex;
    use std::{assert, assert_eq};

    use hal::dev::mmio::DevCache;
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::{DmaTag, FakeDmaTag};
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, install};
    use crate::testutil;

    /// Two IOMMUs: phandle 1 with one cell, phandle 2 with two; phandle 9 does not exist.
    fn icells(ph: u32) -> Option<u32> {
        match ph {
            1 => Some(1),
            2 => Some(2),
            _ => None,
        }
    }

    #[test]
    fn iommus_walks_entries_of_each_width() {
        let map = [1, 0x10, 2, 0x20, 0x21, 1, 0x30];
        assert_eq!(iommus_lookup(&map, 0, icells), Some((1, [0x10, 0])));
        assert_eq!(iommus_lookup(&map, 1, icells), Some((2, [0x20, 0x21])));
        assert_eq!(iommus_lookup(&map, 2, icells), Some((1, [0x30, 0])));
        assert_eq!(iommus_lookup(&map, 3, icells), None);
    }

    #[test]
    fn iommus_stops_at_unknown_or_truncated_entries() {
        assert_eq!(iommus_lookup(&[9, 0x10, 1, 0x20], 1, icells), None);
        assert_eq!(iommus_lookup(&[2, 0x20], 0, icells), None);
        assert_eq!(iommus_lookup(&[1], 0, icells), None);
        assert_eq!(iommus_lookup(&[], 0, icells), None);
    }

    #[test]
    fn iommu_map_translates_rids_in_range() {
        // QEMU virt with iommu=smmuv3: <0x0 &smmu 0x0 0x10000>.
        let map = [0, 1, 0, 0x10000];
        assert_eq!(
            iommu_map_lookup(&map, 0x08, 0xffff, icells),
            Some((1, [0x08, 0]))
        );
        // Two ranges, the second with an offset stream base.
        let map = [0, 1, 0x100, 0x10, 0x20, 2, 0x400, 0x8];
        assert_eq!(
            iommu_map_lookup(&map, 0x0f, 0xffff, icells),
            Some((1, [0x10f, 0]))
        );
        assert_eq!(iommu_map_lookup(&map, 0x10, 0xffff, icells), None);
        assert_eq!(
            iommu_map_lookup(&map, 0x23, 0xffff, icells),
            Some((2, [0x403, 0]))
        );
    }

    #[test]
    fn iommu_map_applies_the_mask() {
        let map = [0, 1, 0, 0x100];
        // Bus 1 masked away: only the devfn is kept.
        assert_eq!(
            iommu_map_lookup(&map, 0x108, 0xff, icells),
            Some((1, [0x08, 0]))
        );
        assert_eq!(iommu_map_lookup(&map, 0x108, 0xffff, icells), None);
    }

    #[test]
    fn iommu_map_stops_at_an_unknown_iommu() {
        let map = [0, 9, 0, 0x10, 0, 1, 0, 0x10];
        assert_eq!(iommu_map_lookup(&map, 0x1, 0xffff, icells), None);
    }

    /// An IOMMU that hands every device `tag` and records what it was asked.
    struct Recorder {
        tag: DmaRef,
        maps: Mutex<Vec<([u32; 2], usize)>>,
        reserves: Mutex<Vec<([u32; 2], u64, u64)>>,
    }

    fn cells2(cells: &[u32]) -> [u32; 2] {
        [cells[0], cells.get(1).copied().unwrap_or(0)]
    }

    /// A tag's address, to tell tags apart.
    fn addr(t: DmaRef) -> usize {
        core::ptr::from_ref(t).cast::<u8>().addr()
    }

    impl Iommu for Recorder {
        fn map(&'static self, cells: &[u32], dmat: DmaRef) -> DmaRef {
            self.maps.lock().unwrap().push((cells2(cells), addr(dmat)));
            self.tag
        }
        fn reserve(&'static self, cells: &[u32], addr: u64, size: u64) {
            self.reserves
                .lock()
                .unwrap()
                .push((cells2(cells), addr, size));
        }
    }

    fn tag() -> DmaRef {
        let t: &'static dyn DmaTag = Box::leak(Box::new(FakeDmaTag::make()));
        t
    }

    fn recorder() -> &'static Recorder {
        Box::leak(Box::new(Recorder {
            tag: tag(),
            maps: Mutex::new(Vec::new()),
            reserves: Mutex::new(Vec::new()),
        }))
    }

    /// `/smmu` (phandle `ph`, one cell), `/nophandle` (an IOMMU no one can name), `/dev`
    /// naming `/smmu` with stream 0x42, `/plain` naming nothing, and `/pcie`'s `iommu-map`
    /// with the mask 0xff: requester IDs 0..0x100 are streams 0x1000 on.
    fn tree(ph: u32) -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"smmu");
        b.prop_cells(b"#iommu-cells", &[1]);
        b.prop_cells(b"phandle", &[ph]);
        b.end();
        b.begin(b"nophandle");
        b.prop_cells(b"#iommu-cells", &[1]);
        b.end();
        b.begin(b"dev");
        b.prop_cells(b"iommus", &[ph, 0x42]);
        b.end();
        b.begin(b"plain");
        b.end();
        b.begin(b"pcie");
        b.prop_cells(b"iommu-map", &[0, ph, 0x1000, 0x100]);
        b.prop_cells(b"iommu-map-mask", &[0xff]);
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn a_registered_iommu_maps_its_devices_and_reserves_their_windows() {
        testutil::install();
        let _t = install(tree(0xb100));
        let smmu = OF_finddevice(b"/smmu");
        let r = recorder();
        iommu_device_register(smmu, r);
        let other = recorder();
        iommu_device_register(OF_finddevice(b"/nophandle"), other);
        assert!(IOMMU_DEVICES.iter().all(|id| id.id_phandle != 0));
        assert!(IOMMU_DEVICES.iter().any(|id| id.id_node == smmu));

        let dmat = tag();
        // A device the IOMMU names gets its tag; the IOMMU saw the stream and the old tag.
        let got = iommu_device_map(OF_finddevice(b"/dev"), dmat);
        assert_eq!(addr(got), addr(r.tag));
        assert_eq!(*r.maps.lock().unwrap(), [([0x42, 0], addr(dmat))]);
        assert_eq!(
            iommu_device_lookup(OF_finddevice(b"/dev")),
            Some((0xb100, [0x42, 0]))
        );
        // One that names none, or a second IOMMU it does not have, keeps its tag.
        assert_eq!(
            addr(iommu_device_map(OF_finddevice(b"/plain"), dmat)),
            addr(dmat)
        );
        assert_eq!(
            addr(iommu_device_map_idx(OF_finddevice(b"/dev"), dmat, 1)),
            addr(dmat)
        );
        // No mirror: the tag comes back (bug 1950), and the IOMMU's map was not called.
        assert_eq!(
            addr(iommu_device_mirror_idx(OF_finddevice(b"/dev"), dmat, 0)),
            addr(dmat)
        );
        assert_eq!(r.maps.lock().unwrap().len(), 1);

        // A PCI function: bus 1 masked away, devfn 0x08 is stream 0x1008.
        let pcie = OF_finddevice(b"/pcie");
        let got = iommu_device_map_pci(pcie, 0x108, dmat);
        assert_eq!(addr(got), addr(r.tag));
        assert_eq!(r.maps.lock().unwrap()[1], ([0x1008, 0], addr(dmat)));
        iommu_reserve_region_pci(pcie, 0x108, 0x4000_0000, 0x1000_0000);
        assert_eq!(
            *r.reserves.lock().unwrap(),
            [([0x1008, 0], 0x4000_0000, 0x1000_0000)]
        );
        // Phandle 0 names no IOMMU.
        iommu_device_do_reserve(0, &[0x1008], 0, 0x1000);
        assert_eq!(r.reserves.lock().unwrap().len(), 1);
        assert!(other.maps.lock().unwrap().is_empty());
    }

    #[test]
    fn a_new_tree_starts_with_empty_registries() {
        testutil::install();
        {
            let _t = install(tree(0xb101));
            iommu_device_register(OF_finddevice(b"/smmu"), recorder());
            assert!(!IOMMU_DEVICES.is_empty());
        }
        let _t = install(tree(0xb102));
        assert!(IOMMU_DEVICES.is_empty());
        assert!(REGMAPS.is_empty());
        // No IOMMU is registered for the new tree's phandle: the tag is kept.
        let dmat = tag();
        assert_eq!(
            addr(iommu_device_map(OF_finddevice(b"/dev"), dmat)),
            addr(dmat)
        );
    }

    /// A page of the host's device window over leaked host memory.
    fn page() -> Mmio<Untyped> {
        #[repr(C, align(4096))]
        struct DevPage([u8; 4096]);
        let p = Box::into_raw(Box::new(DevPage([0; 4096])));
        crate::vm::km::map_device(Paddr::new(p.expose_provenance()), 0x100, DevCache::Device)
            .expect("map the fixture's page")
    }

    #[test]
    fn a_register_map_is_found_by_node_phandle_and_compatible() {
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"syscon");
        b.prop(b"compatible", b"emibsd,test-syscon\0syscon\0");
        b.prop_cells(b"phandle", &[0xb200]);
        b.end();
        b.begin(b"bare");
        b.end();
        b.end();
        let _t = install(b.finish());
        let node = OF_finddevice(b"/syscon");
        let bare = OF_finddevice(b"/bare");
        regmap_register(node, page());
        regmap_register(bare, page());

        let rm = regmap_bynode(node).expect("registered");
        assert_eq!(rm.rm_phandle, 0xb200);
        assert_eq!(rm.size(), 0x100);
        assert!(core::ptr::eq(regmap_byphandle(0xb200).unwrap(), rm));
        assert!(core::ptr::eq(
            regmap_bycompatible(b"emibsd,test-syscon").unwrap(),
            rm
        ));
        // A node without a phandle is found by node alone; phandle 0 names nothing.
        assert_eq!(regmap_bynode(bare).unwrap().rm_phandle, 0);
        assert!(regmap_byphandle(0).is_none());

        regmap_write_4(rm, 0xfc, 0xdead_beef);
        assert_eq!(regmap_read_4(rm, 0xfc), 0xdead_beef);
        assert_eq!(regmap_read_4(rm, 0), 0);
    }
}
/* </TESTS> */

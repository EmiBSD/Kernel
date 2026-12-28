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
 * Copyright (c) 2013,2017 Patrick Wildt <patrick@blueri.se>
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
//! The generic PCIe host bridge with an ECAM configuration space (`pci-host-ecam-generic`,
//! QEMU `virt`'s, and the DesignWare `snps,dw-pcie-ecam`) in the kernel: `dev/fdt/pciecam.c`.
//! It maps the ECAM region, translates the bus's memory and I/O addresses through the node's
//! `ranges`, routes INTx through the node's `interrupt-map` and MSI/MSI-X through its
//! `msi-map` or `msi-parent`, and attaches `pci*` below it.
//!
//! Upstream: sys/dev/fdt/pciecam.c @ 3ce1f3f79392
//! LZ: sys/dev/fdt/pciecam.rs@e8249449d905
//!
//! Written beside `bsd`'s (`dev/fdt/pciecam.rs`), which the image uses until N7.5d: no
//! `cfdata[]` row names [`PCIECAM`] yet.
//!
//! ## Deviations
//! - The extents (`sc_ioex`, `sc_memex`) are made and filled from `ranges` as in the C and
//!   handed to the bus; a failed `extent_create` (`EX_NOWAIT`) leaves the member `None` and
//!   skips its ranges, where the C passes the NULL on to `extent_free`.
//! - A range is freed as far as the addresses go, and may overlap another (`OPENBSD_BUGS`
//!   1603).
//! - A `ranges` property shorter than the cells the C reads for its last entry (an
//!   `#address-cells` that is not 3, a malformed tree) reads the missing cells as 0, where
//!   the C reads past its buffer; a zero cell count per entry panics as an invalid `ranges`
//!   (the C divides by zero).
//! - A node with no `reg` panics with the C's "bus_space_map failed!" (the C reads
//!   `fa_reg[0]` regardless).
//! - [`PciecamHost::make_tag`] builds the tag in 64 bits, where the C's `int` shift
//!   sign-extends a bus number of 128 or more; only `decompose_tag` reads tags, and it masks
//!   the same bits either way.
//! - A configuration access outside the mapped ECAM region (a bus number past the region's
//!   buses) is `panic(9)` (`Mmio::read_at`'s bound), where the C reads or writes past its
//!   mapping and faults.
//! - `pciecam_intr_map` fills the handle's DMA tag with the function's, which the C leaves
//!   unset for INTx (only an MSI reads it).
//! - An MSI or MSI-X establish on a function with no DMA tag (`ih.dmat` `None`: the host's
//!   node was offered without one) is refused, the controller's handle disestablished, where
//!   the C would create the doorbell's map through a NULL tag.
//! - The bus's DMA tag (`pba_dmat`, the C's `faa->fa_dmat`) is `FdtArgs::dmat` (never absent
//!   since N7.11c); a function with no tag (a host test's bus) keeps `None` through the probe
//!   hook, which still reserves the windows.
//!
//! ## Redesign
//! - N7.5b: `struct pciecam_softc` (LZ: a `#[repr(C)]` softc of `Cell`s, the bus space copy
//!   and the chipset as `MaybeUninit` behind `UnsafeCell`s, the ranges as a raw array, the
//!   extent names in softc buffers lent as `&'static`) is split in two. [`PciecamHost`] is
//!   the host bridge itself, made whole at attach and leaked once (a host bridge has no
//!   detach, so `'static` is the truth): the node, the ECAM mapping (`Mmio<Untyped>`, read
//!   at computed offsets), the bus it sits on (`FdtBusRef`, the C's `sc_iot`), the ranges
//!   (`MArray`), the DesignWare quirk and the extents' names. It implements the kernel's
//!   [`PciChipset`] (N7.5a), which replaces the C's `struct machine_pci_chipset` that the
//!   attach filled with seventeen function pointers and two cookies naming the softc: the
//!   cookies are `&self`, so no cast. The device's softc ([`PciecamSoftc`]) only names its
//!   host.
//! - The C's bus space copy (`sc_bus`, its `_space_map` and `_space_mmap` replaced by
//!   `pciecam_bs_map` and `pciecam_bs_mmap`, `bus_private` the softc) is
//!   [`PciecamHost::translate`]: the first range that holds `[addr, addr + size)` gives the
//!   address on the parent bus, then the parent bus's own translation (`FdtBus::translate`);
//!   the driver maps the physical address. `pciecam_bs_mmap` is the same walk for one byte
//!   (`bpa < pcibase + psize`), so it is the translation of `[addr, addr + 1)` and needs no
//!   method of its own. As the C, the walk does not look at the range's space code (the C
//!   hands the same bus space as `pba_iot` and `pba_memt`).
//! - `struct pciecam_intr_handle` (a `malloc`ed record whose first member is a
//!   `struct machine_intr_handle` naming `pciecam_ic`, a controller whose only entry is
//!   `ic_barrier`, so that `intr_barrier` finds the parent's cookie) is the kernel's
//!   [`PciEstablished`]: the parent controller's handle by value, lent to `intr_barrier` by
//!   `PciEstablished::handle`, and the doorbell's DMA map owned beside it. `pciecam_ic`, its
//!   barrier and the allocation are gone (one allocation less per establish).
//! - The MSI doorbell (`bus_dmamap_create` of four bytes, `bus_dmamap_load_raw` of the
//!   controller's address) goes through the kernel's `DmaTag`/`DmaMap` (`load_raw`, N7.5a)
//!   on the function's tag; a failure unwinds as the C: the map dropped (destroyed) and the
//!   controller's handle disestablished.
//! - `pciecam_probe_device_hook` calls the kernel's IOMMU registry (`ofw_misc`, N7.11b):
//!   the `PciOffer` bridge of N7.5d, through which `bsd`'s registry gave each function its
//!   tag and its legacy tags, is gone with `bsd`'s last legacy PCI row on arm64 (N7.7d).
//!   The chipset's legacy slot (`PciChipset::legacy`), left empty since, went at N7.11b
//!   part G.
//! - `pciecam_ca`/`pciecam_cd` -> [`PCIECAM`], a `DriverOps` (decision 46) whose probe reads
//!   the bus's `FdtArgs`; the child bus gets typed arguments ([`PciBusArgs`] as
//!   `Aux::Typed`).
//! - N7.14b (U92): `pciecam_ca` is a `Driver` on the `Fdt` bus behind the `Typed` static
//!   [`PCIECAM`] instead of a hand-written `DriverOps`; `Typed` allocates [`PciecamSoftc`] as
//!   `config_make_softc` does, and its attach still takes the node's softc through `dev`, as
//!   the bus methods do.

use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use hal::dev::dma::DmaSeg;
use hal::dev::mmio::{DevCache, Mmio, Untyped};
use hal::mem::malloc::{M_WAITOK, MArray, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::base::types::Paddr;

use crate::assert::{kassert, kpanic};
use crate::base::extent::{EX_FILLED, EX_NOWAIT, Extent};
use crate::base::prf::{printf, snprintf};
use crate::dev::autoconf::config_found;
use crate::dev::bus_dma::{DmaMap, MapReq};
use crate::dev::device::{
    Aux, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intr::IntrHandler;
use crate::dev::machine::fdt::{Fdt, FdtArgs, FdtBusRef};
use crate::dev::machine::intr::{
    arm_intr_disestablish_fdt, arm_intr_establish_fdt_imap_cpu, arm_intr_establish_fdt_msi_cpu,
};
use crate::dev::machine::pci_machdep::{
    _pci_intr_map_msi, _pci_intr_map_msivec, _pci_intr_map_msix,
};
use crate::dev::ofw::fdt::{OF_getpropint, OF_getpropintarray, OF_getproplen, OF_is_compatible};
use crate::dev::ofw::ofw_misc::{iommu_device_map_pci, iommu_reserve_region_pci};
use crate::dev::pci::pci::{PCI_NDOMAINS, pci_msi_enable, pci_msix_enable, pci_requester_id};
use crate::dev::pci::pcireg::PCIE_CONFIG_SPACE_SIZE;
use crate::dev::pci::pcivar::{
    PCI_FLAGS_MSI_ENABLED, PciArgs, PciBusArgs, PciChipset, PciEstablished, PciIntr, PciIntrKind,
    PciIntrStr, PciSpace, Pcireg, Pcitag,
};

// Assembling ECAM Configuration Address

/// `PCIE_BUS_SHIFT`.
const PCIE_BUS_SHIFT: u32 = 20;
/// `PCIE_SLOT_SHIFT`.
const PCIE_SLOT_SHIFT: u32 = 15;
/// `PCIE_FUNC_SHIFT`.
const PCIE_FUNC_SHIFT: u32 = 12;
/// `PCIE_BUS_MASK`.
const PCIE_BUS_MASK: u32 = 0xff;
/// `PCIE_SLOT_MASK`.
const PCIE_SLOT_MASK: u32 = 0x1f;
/// `PCIE_FUNC_MASK`.
const PCIE_FUNC_MASK: u32 = 0x7;
/// `PCIE_REG_MASK`.
const PCIE_REG_MASK: u32 = 0xfff;

/// `PCIE_ADDR_OFFSET(bus, slot, func, reg)`: the register's offset in the ECAM region.
const fn pcie_addr_offset(bus: u32, slot: u32, func: u32, reg: u32) -> usize {
    (((bus & PCIE_BUS_MASK) << PCIE_BUS_SHIFT)
        | ((slot & PCIE_SLOT_MASK) << PCIE_SLOT_SHIFT)
        | ((func & PCIE_FUNC_MASK) << PCIE_FUNC_SHIFT)
        | (reg & PCIE_REG_MASK)) as usize
}

/// `BUS_SHIFT`: the bus number's place in a tag.
const BUS_SHIFT: u32 = 24;
/// `DEVICE_SHIFT`.
const DEVICE_SHIFT: u32 = 19;
/// `FNC_SHIFT`.
const FNC_SHIFT: u32 = 16;

/// `struct pciecam_range`: one entry of the node's `ranges`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciecamRange {
    /// `flags`: the PCI address's `phys.hi` cell (the space code in bits 24-25: 0
    /// configuration, 1 I/O, 2 and 3 memory).
    pub flags: u32,
    /// `pci_base`: the address on the PCI bus.
    pub pci_base: u64,
    /// `phys_base`: the address on the parent bus.
    pub phys_base: u64,
    /// `size`.
    pub size: u64,
}

impl PciecamRange {
    /// `flags >> 24`: the space code with the prefetchable and relocatable bits.
    fn space(&self) -> u32 {
        self.flags >> 24
    }
}

/// The host bridge: what `struct pciecam_softc` holds for the bus once attached, the
/// chipset its PCI bus dispatches through. Made whole at attach and leaked once.
pub struct PciecamHost {
    /// `sc_node`.
    node: i32,
    /// `sc_ioh`: the ECAM region.
    ecam: Mmio<Untyped>,
    /// `sc_iot`: the bus the bridge sits on, which translates what the ranges give.
    bus: FdtBusRef,
    /// `sc_pciranges[0 .. sc_pcirangeslen]`.
    ranges: MArray<PciecamRange>,
    /// `sc_dw_quirk`: a Synopsys DesignWare root port, with one device on bus 0.
    dw_quirk: bool,
    /// `sc_ioex_name`, its length.
    ioex_name: ([u8; 32], usize),
    /// `sc_memex_name`, its length.
    memex_name: ([u8; 32], usize),
}

impl PciecamHost {
    /// The ranges, as the attach read them.
    pub fn ranges(&self) -> &[PciecamRange] {
        &self.ranges
    }

    /// `sc_node`: the host's device tree node.
    pub fn node(&self) -> i32 {
        self.node
    }

    /// `HREAD4(sc, PCIE_ADDR_OFFSET(bus, dev, fn, reg & ~0x3))`.
    fn hread4(&self, tag: Pcitag, reg: i32) -> Pcireg {
        let (bus, dev, fn_) = self.decompose_tag(tag);
        self.ecam
            .read_at::<u32>(pcie_addr_offset(bus, dev, fn_, reg as u32 & !0x3))
    }

    /// `HWRITE4(sc, PCIE_ADDR_OFFSET(bus, dev, fn, reg & ~0x3), data)`.
    fn hwrite4(&self, tag: Pcitag, reg: i32, data: Pcireg) {
        let (bus, dev, fn_) = self.decompose_tag(tag);
        self.ecam
            .write_at::<u32>(pcie_addr_offset(bus, dev, fn_, reg as u32 & !0x3), data);
    }

    /// The MSI half of `pciecam_intr_establish` once the controller gave the doorbell's
    /// `addr` and the message's `data`: the doorbell mapped for the device through the
    /// function's DMA tag (four bytes, one segment, `bus_dmamap_load_raw`), then the function
    /// told the address the map gave (its MSI capability, or MSI-X table entry `ih.pin`).
    /// `None` when there is no tag or the tag refuses (the map, if made, destroyed).
    fn msi_doorbell(&self, ih: &PciIntr, addr: u64, data: u32) -> Option<Box<dyn DmaMap>> {
        let dmat = ih.dmat?;
        let req = MapReq {
            size: size_of::<u32>(),
            nsegments: 1,
            maxsegsz: size_of::<u32>(),
            ..MapReq::default()
        };
        let mut map = dmat.map_create(&req).ok()?;
        let seg = DmaSeg {
            addr,
            len: size_of::<u32>(),
        };
        let mut segs = [DmaSeg::default()];
        map.load_raw(&[seg], size_of::<u32>(), false, &mut segs)
            .ok()?;

        let addr = segs[0].addr;
        if ih.kind == PciIntrKind::Msix {
            pci_msix_enable(self, ih.tag, ih.pin, addr, data);
        } else {
            pci_msi_enable(self, ih.tag, addr, data);
        }
        Some(map)
    }
}

/// The device's softc: the host it made.
pub struct PciecamSoftc {
    /// The host, set once by the attach.
    host: OnceStatic<&'static PciecamHost>,
}

impl PciecamSoftc {
    /// The host the attach made, `None` before.
    pub fn host(&self) -> Option<&'static PciecamHost> {
        self.host.get().copied()
    }
}

/// `pciecam_ca` with `pciecam_cd`'s constants.
pub struct PciecamDriver;

/// The driver a `pciecam* at fdt?` row names (N7.5d).
pub static PCIECAM: Typed<PciecamDriver> = Typed::NEW;

/// `pciecam_cd`'s `cd_devs`.
static PCIECAM_UNITS: UnitTable = UnitTable::new();

/// `pciecam_match`: a node compatible with `pci-host-ecam-generic` or `snps,dw-pcie-ecam`.
pub fn pciecam_match(fa: &FdtArgs) -> i32 {
    i32::from(
        OF_is_compatible(fa.node, b"pci-host-ecam-generic")
            || OF_is_compatible(fa.node, b"snps,dw-pcie-ecam"),
    )
}

impl Driver for PciecamDriver {
    const NAME: &'static [u8] = b"pciecam";
    const CLASS: Devclass = DV_DULL;
    type Bus = Fdt;
    type Softc = PciecamSoftc;

    fn units() -> &'static UnitTable {
        &PCIECAM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> PciecamSoftc {
        PciecamSoftc {
            host: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, fa: &FdtArgs) -> i32 {
        pciecam_match(fa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &PciecamSoftc, fa: &FdtArgs) {
        pciecam_attach(dev, fa);
    }
}

/// The node's `ranges` with `acells` PCI address cells, `pacells` parent address cells and
/// `scells` size cells per entry, parsed as the C reads them (the first PCI cell the
/// flags, then the PCI address in one or two cells, the parent address and the size in one
/// or two); `panic(9)` when the property is missing or not a whole number of entries.
fn pciecam_ranges(node: i32, acells: i32, pacells: i32, scells: i32) -> MArray<PciecamRange> {
    let line = acells + pacells + scells;
    let rangeslen = OF_getproplen(node, b"ranges");
    if rangeslen <= 0 || rangeslen % 4 != 0 || line <= 0 || (rangeslen / 4) % line != 0 {
        kpanic(format_args!("pciecam_attach: invalid ranges property"));
    }
    let ncells = rangeslen as usize / 4;

    let Some(mut cells) = MArray::new(M_TEMP, M_WAITOK, ncells, |_| 0u32) else {
        kpanic(format_args!("pciecam_attach: out of memory"));
    };
    OF_getpropintarray(node, b"ranges", &mut cells);

    let nranges = ncells / line as usize;
    let mut j = 0;
    let mut next = || {
        let c = cells.get(j).copied().unwrap_or(0);
        j += 1;
        u64::from(c)
    };
    let ranges = MArray::new(M_TEMP, M_WAITOK, nranges, |_| {
        let mut r = PciecamRange {
            flags: next() as u32,
            ..PciecamRange::default()
        };
        r.pci_base = next();
        if acells - 1 == 2 {
            r.pci_base = (r.pci_base << 32) | next();
        }
        r.phys_base = next();
        if pacells == 2 {
            r.phys_base = (r.phys_base << 32) | next();
        }
        r.size = next();
        if scells == 2 {
            r.size = (r.size << 32) | next();
        }
        r
    });
    match ranges {
        Some(r) => r,
        None => kpanic(format_args!("pciecam_attach: out of memory")),
    }
}

/// `snprintf(buf, sizeof(buf), ...)` into a name buffer: the buffer and the bytes that fit
/// before its last (the C's terminated string).
fn exname(args: core::fmt::Arguments<'_>) -> ([u8; 32], usize) {
    let mut buf = [0u8; 32];
    let n = snprintf(&mut buf, args).min(buf.len() - 1);
    (buf, n)
}

/// `pciecam_attach`'s map of the PCIe address space: the I/O and the memory extents over the
/// whole range, filled, then each I/O range freed in the first and each memory range in the
/// second (the configuration space's skipped).
fn pciecam_extents(
    host: &'static PciecamHost,
) -> (
    Option<crate::base::extent::ExtentHandle>,
    Option<crate::base::extent::ExtentHandle>,
) {
    let ioex = Extent::create_shared(
        &host.ioex_name.0[..host.ioex_name.1],
        0,
        u64::MAX,
        M_DEVBUF,
        EX_NOWAIT | EX_FILLED,
    );
    let memex = Extent::create_shared(
        &host.memex_name.0[..host.memex_name.1],
        0,
        u64::MAX,
        M_DEVBUF,
        EX_NOWAIT | EX_FILLED,
    );

    for r in host.ranges() {
        if r.space() == 0 {
            continue;
        }
        let ex = if r.space() == 1 { &ioex } else { &memex };
        // The C ignores extent_free's answer.
        if let Some(ex) = ex {
            let _ = ex.free_window(r.pci_base, r.size, EX_NOWAIT);
        }
    }
    (ioex, memex)
}

/// `pciecam_attach`'s map of the ECAM region, the node's first `reg` through its bus;
/// `panic(9)` with the C's text when the node has no `reg` (which the C reads regardless)
/// or the map fails.
fn pciecam_map_ecam(fa: &FdtArgs) -> Mmio<Untyped> {
    let Some(reg) = fa.reg().first() else {
        kpanic(format_args!("pciecam_attach: bus_space_map failed!"));
    };
    let Ok(ecam) = fa.bus.map::<Untyped>(reg.addr, reg.size, DevCache::Device) else {
        kpanic(format_args!("pciecam_attach: bus_space_map failed!"));
    };
    ecam
}

/// `pciecam_attach`: the ranges read, the ECAM region mapped, the host made, the I/O and
/// memory extents made from the ranges, and the PCI bus attached.
pub fn pciecam_attach(dev: &DevRef, fa: &FdtArgs) {
    let node = fa.node;
    let dw_quirk = OF_is_compatible(node, b"snps,dw-pcie-ecam");

    let acells = OF_getpropint(node, b"#address-cells", fa.acells as u32) as i32;
    let scells = OF_getpropint(node, b"#size-cells", fa.scells as u32) as i32;
    let pacells = fa.acells;

    let ranges = pciecam_ranges(node, acells, pacells, scells);
    let ecam = pciecam_map_ecam(fa);

    printf(format_args!("\n"));

    let xname = dev.xname();
    let host = PciecamHost {
        node,
        ecam,
        bus: fa.bus.clone(),
        ranges,
        dw_quirk,
        ioex_name: exname(format_args!("{xname} pciio")),
        memex_name: exname(format_args!("{xname} pcimem")),
    };
    let Some(host) = MBox::new(M_DEVBUF, M_WAITOK, host) else {
        kpanic(format_args!("pciecam_attach: out of memory"));
    };
    let host: &'static PciecamHost = MBox::leak(host);
    if let Some(sc) = dev.softc().downcast_ref::<PciecamSoftc>() {
        let _ = sc.host.set(host);
    }

    // Map PCIe address space.
    let (ioex, memex) = pciecam_extents(host);

    let mut pba = PciBusArgs {
        busname: b"pci",
        dmat: Some(fa.dmat()),
        pc: host,
        flags: 0,
        ioex,
        memex: memex.clone(),
        pmemex: memex,
        busex: None,
        domain: PCI_NDOMAINS.fetch_add(1, Ordering::Relaxed),
        bus: 0,
        bridge: None,
        intrswiz: 0,
        intrtag: Pcitag(0),
    };

    if OF_getproplen(node, b"msi-map") > 0 || OF_getproplen(node, b"msi-parent") > 0 {
        pba.flags |= PCI_FLAGS_MSI_ENABLED;
    }

    let _ = config_found(dev, &Aux::Typed(&pba), None);
}

/// The `interrupt-map` unit address and pin of `pciecam_intr_establish`'s INTx: `phys.hi`
/// with the bus, device and function, `phys.mid` and `phys.lo` 0, the pin.
fn pciecam_intx_reg(bus: u32, dev: u32, fn_: u32, pin: u32) -> [u32; 4] {
    [(bus << 16) | (dev << 11) | (fn_ << 8), 0, 0, pin]
}

impl PciChipset for PciecamHost {
    /// `pciecam_attach_hook`: nothing to do.
    fn attach_hook(&self, _parent: Option<&DevRef>, _bus: &DevRef, _pba: &PciBusArgs) {}

    /// `pciecam_bus_maxdevs`: a DesignWare root port has one device on bus 0.
    fn bus_maxdevs(&self, bus: u32) -> u32 {
        if bus == 0 && self.dw_quirk {
            return 1;
        }
        32
    }

    /// `pciecam_make_tag`.
    fn make_tag(&self, bus: u32, dev: u32, func: u32) -> Pcitag {
        Pcitag(
            (u64::from(bus) << BUS_SHIFT)
                | (u64::from(dev) << DEVICE_SHIFT)
                | (u64::from(func) << FNC_SHIFT),
        )
    }

    /// `pciecam_decompose_tag`.
    fn decompose_tag(&self, tag: Pcitag) -> (u32, u32, u32) {
        (
            ((tag.0 >> BUS_SHIFT) & 0xff) as u32,
            ((tag.0 >> DEVICE_SHIFT) & 0x1f) as u32,
            ((tag.0 >> FNC_SHIFT) & 0x7) as u32,
        )
    }

    /// `pciecam_conf_size`: the whole extended configuration space.
    fn conf_size(&self, _tag: Pcitag) -> i32 {
        PCIE_CONFIG_SPACE_SIZE
    }

    /// `pciecam_conf_read`.
    fn conf_read(&self, tag: Pcitag, reg: i32) -> Pcireg {
        self.hread4(tag, reg)
    }

    /// `pciecam_conf_write`.
    fn conf_write(&self, tag: Pcitag, reg: i32, data: Pcireg) {
        self.hwrite4(tag, reg, data);
    }

    /// `pciecam_probe_device_hook`: the function's DMA tag through the IOMMU its requester
    /// ID maps to, with the bridge's windows reserved in it.
    fn probe_device_hook(&self, pa: &mut PciArgs) -> bool {
        let rid = u32::from(pci_requester_id(self, pa.tag));
        pa.dmat = pa
            .dmat
            .map(|dmat| iommu_device_map_pci(self.node, rid, dmat));

        for r in self.ranges() {
            if r.space() == 0 {
                continue;
            }
            iommu_reserve_region_pci(self.node, rid, r.pci_base, r.size);
        }

        false
    }

    /// `pciecam_intr_map`: the function's INTx pin.
    fn intr_map(&self, pa: &PciArgs) -> Option<PciIntr> {
        Some(PciIntr {
            tag: pa.intrtag,
            pin: u32::from(pa.intrpin),
            line: 0,
            kind: PciIntrKind::Intx,
            dmat: pa.dmat,
        })
    }

    /// `_pci_intr_map_msi`.
    fn intr_map_msi(&self, pa: &PciArgs) -> Option<PciIntr> {
        _pci_intr_map_msi(pa)
    }

    /// `_pci_intr_map_msivec`.
    fn intr_map_msivec(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr> {
        _pci_intr_map_msivec(pa, vec)
    }

    /// `_pci_intr_map_msix`.
    fn intr_map_msix(&self, pa: &PciArgs, vec: u32) -> Option<PciIntr> {
        _pci_intr_map_msix(pa, vec)
    }

    /// `pciecam_intr_string`.
    fn intr_string(&self, ih: PciIntr) -> PciIntrStr {
        match ih.kind {
            PciIntrKind::Msi => PciIntrStr::new(format_args!("msi")),
            PciIntrKind::Msix => PciIntrStr::new(format_args!("msix")),
            _ => PciIntrStr::new(format_args!("irq")),
        }
    }

    /// `pciecam_intr_establish`: an MSI or MSI-X through the node's MSI controller, the
    /// doorbell mapped for the device and programmed into it ([`PciecamHost::msi_doorbell`]);
    /// or the INTx pin through the node's `interrupt-map`.
    fn intr_establish(
        &self,
        ih: PciIntr,
        level: i32,
        cpu: Option<usize>,
        h: IntrHandler,
        name: &'static str,
    ) -> Option<PciEstablished> {
        kassert!(ih.kind != PciIntrKind::None);

        if ih.kind == PciIntrKind::Intx {
            let (bus, dev, fn_) = self.decompose_tag(ih.tag);
            let reg = pciecam_intx_reg(bus, dev, fn_, ih.pin);
            let cookie = arm_intr_establish_fdt_imap_cpu(self.node, &reg, level, cpu, h, name)?;
            return Some(PciEstablished::new(cookie, None));
        }

        let mut addr: u64 = 0;
        // Assume hardware passes Requester ID as sideband data.
        let mut data = u64::from(pci_requester_id(self, ih.tag));
        let cookie =
            arm_intr_establish_fdt_msi_cpu(self.node, &mut addr, &mut data, level, cpu, h, name)?;
        let Some(map) = self.msi_doorbell(&ih, addr, data as u32) else {
            arm_intr_disestablish_fdt(cookie);
            return None;
        };
        Some(PciEstablished::new(cookie, Some(map)))
    }

    /// `pciecam_intr_disestablish`: the controller's handle, then the doorbell's map
    /// unloaded and destroyed (dropped).
    fn intr_disestablish(&self, e: PciEstablished) {
        let (ih, map) = e.into_parts();
        arm_intr_disestablish_fdt(ih);
        if let Some(mut map) = map {
            map.unload();
        }
    }

    /// The host's I/O space is a window of memory, one of its ranges.
    fn io_is_ports(&self) -> bool {
        false
    }

    /// `pciecam_bs_map`'s translation (and `pciecam_bs_mmap`'s, for one byte): the first
    /// range that holds `[addr, addr + size)`, then the parent bus's; `ENXIO` when no range
    /// holds it.
    fn translate(&self, _space: PciSpace, addr: u64, size: u64) -> Result<Paddr, Errno> {
        for r in self.ranges() {
            if addr >= r.pci_base && addr.wrapping_add(size) <= r.pci_base.wrapping_add(r.size) {
                return self.bus.translate(
                    addr.wrapping_sub(r.pci_base).wrapping_add(r.phys_base),
                    size,
                );
            }
        }
        Err(Errno::ENXIO)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The C's behaviour over a host built here: `ranges` read for QEMU `virt`'s cells and
    // for one-cell parents and sizes, a `ranges` of a bad length refused; the I/O and memory
    // extents holding the windows (the configuration range skipped); the translation
    // through the first range that holds the block, then the parent bus (`pciecam_bs_map`),
    // the one-byte bound of `pciecam_bs_mmap`, `ENXIO` outside; the ECAM offset of a tag's
    // register, the tag's fields, the DesignWare quirk; `intr_string` and the INTx
    // `interrupt-map` cells; the MSI doorbell mapped through the function's tag (the IOMMU's
    // address programmed, a sync of the raw load only a fence) and its refusals unwound; the
    // probe hook handing the function and the windows to the offer.

    use std::boxed::Box;
    use std::sync::{Mutex as StdMutex, MutexGuard};
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use core::sync::atomic::AtomicUsize;

    use hal::dev::dma::DmaSync;

    use super::*;
    use crate::base::extent::EXTENT_TEST_LOCK;
    use crate::dev::bus_dma::FakeDmaTag;
    use crate::dev::machine::fdt::FdtBus;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, TreeGuard, install};
    use crate::dev::ofw::ofw_misc::{Iommu, iommu_device_register};
    use crate::dev::pci::pcireg::{
        PCI_CAP_MSI, PCI_CAPLISTPTR_REG, PCI_COMMAND_STATUS_REG, PCI_MSI_MA, PCI_MSI_MAU32,
        PCI_MSI_MC_C64, PCI_MSI_MC_MSIE, PCI_MSI_MD64, PCI_STATUS_CAPLIST_SUPPORT,
    };
    use crate::dev::pci::pcivar::DmaRef;
    use crate::testutil;
    use crate::vm::km;

    /// A host bridge's ranges as some trees list them: configuration space, I/O, 32-bit and
    /// 64-bit memory (QEMU `virt`'s last three).
    const VIRT: [PciecamRange; 4] = [
        PciecamRange {
            flags: 0x0000_0000,
            pci_base: 0,
            phys_base: 0x40_1000_0000,
            size: 0x1000_0000,
        },
        PciecamRange {
            flags: 0x0100_0000,
            pci_base: 0,
            phys_base: 0x3eff_0000,
            size: 0x1_0000,
        },
        PciecamRange {
            flags: 0x0200_0000,
            pci_base: 0x1000_0000,
            phys_base: 0x1000_0000,
            size: 0x2eff_0000,
        },
        PciecamRange {
            flags: 0x0300_0000,
            pci_base: 0x80_0000_0000,
            phys_base: 0x80_0000_0000,
            size: 0x80_0000_0000,
        },
    ];

    /// A tree whose root has two address and two size cells and one `pcie@0` node, an ECAM
    /// host with `ranges`.
    fn tree(ranges: &[u32]) -> (TreeGuard, i32) {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"pcie@0");
        b.prop(b"compatible", b"pci-host-ecam-generic\0");
        b.prop_cells(b"ranges", ranges);
        b.end();
        b.end();
        let g = install(b.finish());
        let node = OF_finddevice(b"/pcie@0");
        (g, node)
    }

    /// `ranges`' cells for `r`: three PCI cells, `pacells` parent and `scells` size cells.
    fn cells(r: &[PciecamRange], pacells: usize, scells: usize) -> Vec<u32> {
        let mut c = Vec::new();
        for e in r {
            c.extend([e.flags, (e.pci_base >> 32) as u32, e.pci_base as u32]);
            if pacells == 2 {
                c.push((e.phys_base >> 32) as u32);
            }
            c.push(e.phys_base as u32);
            if scells == 2 {
                c.push((e.size >> 32) as u32);
            }
            c.push(e.size as u32);
        }
        c
    }

    #[test]
    fn ranges_are_read_as_the_c_reads_them() {
        testutil::install();
        // Two parent and two size cells.
        let (g, node) = tree(&cells(&VIRT, 2, 2));
        assert_eq!(&*pciecam_ranges(node, 3, 2, 2), &VIRT);
        let root = FdtBus::root();
        let fa = FdtArgs::of_node(node, &root, 2, 2);
        assert_eq!(pciecam_match(&fa), 1);
        drop((fa, g));

        // One parent and one size cell: the addresses and sizes that fit in 32 bits.
        let small = &VIRT[1..3];
        let (_g, node) = tree(&cells(small, 1, 1));
        assert_eq!(&*pciecam_ranges(node, 3, 1, 1), small);
    }

    #[test]
    #[should_panic(expected = "pciecam_attach: invalid ranges property")]
    fn a_ranges_of_a_bad_length_panics() {
        testutil::install();
        let mut c = cells(&VIRT[1..2], 2, 2);
        c.pop();
        let (_g, node) = tree(&c);
        let _ = pciecam_ranges(node, 3, 2, 2);
    }

    #[test]
    fn a_ranges_with_too_few_pci_cells_reads_the_missing_ones_as_zero() {
        // OPENBSD_BUGS row 77: one PCI address cell (a malformed tree). The C still reads two
        // PCI cells, then the parent's and the size's, one past the property for the last
        // entry; here the missing size cell reads as 0.
        testutil::install();
        let (_g, node) = tree(&[0x0100_0000, 0x1000, 0x3eff_0000]);
        assert_eq!(
            &*pciecam_ranges(node, 1, 1, 1),
            &[PciecamRange {
                flags: 0x0100_0000,
                pci_base: 0x1000,
                phys_base: 0x3eff_0000,
                size: 0,
            }]
        );
    }

    #[test]
    #[should_panic(expected = "pciecam_attach: invalid ranges property")]
    fn a_zero_cell_count_panics_as_an_invalid_ranges() {
        // OPENBSD_BUGS row 77: no cells at all per entry, where the C divides by zero.
        testutil::install();
        let (_g, node) = tree(&cells(&VIRT[1..2], 2, 2));
        let _ = pciecam_ranges(node, 0, 0, 0);
    }

    #[test]
    #[should_panic(expected = "pciecam_attach: bus_space_map failed!")]
    fn a_node_without_reg_panics_as_a_failed_map() {
        // OPENBSD_BUGS row 78: the C reads fa_reg[0] whatever fa_nreg is.
        let _mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        testutil::install();
        let (_g, node) = tree(&cells(&VIRT, 2, 2));
        let root = FdtBus::root();
        let fa = FdtArgs::of_node(node, &root, 2, 2);
        assert!(fa.reg().is_empty());
        let _ = pciecam_map_ecam(&fa);
    }

    /// Two pages of host memory, page aligned, as the ECAM region's first two functions.
    fn ecam_frames() -> Paddr {
        #[repr(C, align(4096))]
        struct Pages([u8; 8192]);
        let p = Box::into_raw(Box::new(Pages([0; 8192])));
        Paddr::new(p.expose_provenance())
    }

    /// A host over two pages of ECAM (functions 0:0:0 and 0:0:1) below the root bus, with
    /// `ranges`; the memory system set up for the map (the guard serialises).
    fn host(
        ranges: &[PciecamRange],
        dw_quirk: bool,
    ) -> (MutexGuard<'static, ()>, &'static PciecamHost) {
        let mem = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        testutil::install();
        (mem, host_with(7, ranges, dw_quirk))
    }

    /// A second host on `node`, in the memory [`host`] set up.
    fn host_at(node: i32, ranges: &[PciecamRange]) -> &'static PciecamHost {
        host_with(node, ranges, false)
    }

    /// The host of [`host`] at `node`.
    fn host_with(node: i32, ranges: &[PciecamRange], dw_quirk: bool) -> &'static PciecamHost {
        let Ok(ecam) = km::map_device::<Untyped>(ecam_frames(), 0x2000, DevCache::Device) else {
            panic!("the ECAM frames");
        };
        let Some(r) = MArray::new(M_TEMP, M_WAITOK, ranges.len(), |i| ranges[i]) else {
            panic!("the ranges");
        };
        let host = PciecamHost {
            node,
            ecam,
            bus: FdtBus::root(),
            ranges: r,
            dw_quirk,
            ioex_name: exname(format_args!("pciecam{} pciio", 0)),
            memex_name: exname(format_args!("pciecam{} pcimem", 0)),
        };
        Box::leak(Box::new(host))
    }

    /// The arguments of `h`'s bus `bus`.
    fn bus_args(h: &'static PciecamHost, bus: u32) -> PciBusArgs {
        PciBusArgs {
            busname: b"pci",
            dmat: None,
            pc: h,
            flags: 0,
            ioex: None,
            memex: None,
            pmemex: None,
            busex: None,
            domain: 0,
            bus,
            bridge: None,
            intrswiz: 0,
            intrtag: Pcitag(0),
        }
    }

    #[test]
    fn the_extents_hold_the_io_and_memory_windows() {
        let (_mem, h) = host(&VIRT, false);
        let _ex = EXTENT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(&h.ioex_name.0[..h.ioex_name.1], b"pciecam0 pciio");
        assert_eq!(&h.memex_name.0[..h.memex_name.1], b"pciecam0 pcimem");
        // A name longer than the buffer is cut before its last byte.
        let long = exname(format_args!("{:40}", "x"));
        assert_eq!(long.1, 31);

        let (Some(io), Some(mem)) = pciecam_extents(h) else {
            panic!("the extents");
        };
        // The I/O window is free in the I/O extent only.
        assert_eq!(io.alloc_region(0x1000, 0x100, EX_NOWAIT), Ok(()));
        assert!(io.alloc_region(0x1_0000, 0x100, EX_NOWAIT).is_err());
        assert!(mem.alloc_region(0x1000, 0x100, EX_NOWAIT).is_err());
        // Both memory windows are free in the memory extent; the configuration range's
        // bus addresses are not (its space code 0 is skipped).
        assert_eq!(mem.alloc_region(0x1000_0000, 0x1000, EX_NOWAIT), Ok(()));
        assert_eq!(mem.alloc_region(0x80_0000_0000, 0x1000, EX_NOWAIT), Ok(()));
        assert!(mem.alloc_region(0x0800_0000, 0x1000, EX_NOWAIT).is_err());

        // Two memory windows that overlap, the second past the last address.
        let mut over = VIRT;
        over[2].pci_base = u64::MAX - 0x1fff;
        over[2].size = 0x1800;
        over[3].pci_base = u64::MAX - 0xfff;
        over[3].size = 0x2000;
        let (_, Some(mem)) = pciecam_extents(host_at(7, &over)) else {
            panic!("the extents");
        };
        assert_eq!(
            mem.alloc_region(u64::MAX - 0x1fff, 0x2000, EX_NOWAIT),
            Ok(())
        );
        assert!(mem.alloc_region(u64::MAX - 0x2000, 1, EX_NOWAIT).is_err());
    }

    #[test]
    fn translation_walks_the_ranges_then_the_parent_bus() {
        let (_mem, h) = host(&VIRT, false);
        // The first range that holds the block, whatever the space: the configuration range
        // at bus address 0 shadows the I/O window there, as in the C.
        assert_eq!(
            h.translate(PciSpace::Io, 0x1000, 4),
            Ok(Paddr::new(0x40_1000_1000))
        );
        assert_eq!(
            h.translate(PciSpace::Mem, 0x1000_0100, 0x10),
            Ok(Paddr::new(0x1000_0100))
        );
        assert_eq!(
            h.translate(PciSpace::Mem, 0x80_0000_2000, 0x1000),
            Ok(Paddr::new(0x80_0000_2000))
        );
        // A block that runs past the window's end is in no range.
        assert_eq!(
            h.translate(PciSpace::Mem, 0x3efe_fff0, 0x20),
            Err(Errno::ENXIO)
        );
        // pciecam_bs_mmap's bound: the window's last byte is inside, the next is not.
        assert_eq!(
            h.translate(PciSpace::Mem, 0x3efe_ffff, 1),
            Ok(Paddr::new(0x3efe_ffff))
        );
        assert_eq!(
            h.translate(PciSpace::Mem, 0x3eff_0000, 1),
            Err(Errno::ENXIO)
        );
        drop(_mem);

        // Without the configuration range the I/O window answers from bus address 0.
        let (_mem, h) = host(&VIRT[1..], false);
        assert_eq!(
            h.translate(PciSpace::Io, 0x1000, 4),
            Ok(Paddr::new(0x3eff_1000))
        );
    }

    #[test]
    fn config_space_is_addressed_as_ecam() {
        // PCIE_ADDR_OFFSET, table-driven: (bus, slot, func, reg) -> offset; each field
        // masked to its width.
        for (b, s, f, r, off) in [
            (0, 0, 0, 0x000, 0x0000_0000),
            (0, 0, 1, 0x010, 0x0000_1010),
            (1, 2, 3, 0x104, 0x0011_3104),
            (255, 31, 7, 0xffc, 0x0fff_fffc),
            (256, 32, 8, 0x1000, 0x0000_0000),
        ] {
            assert_eq!(pcie_addr_offset(b, s, f, r), off, "{b}:{s}:{f} {r:#x}");
        }

        let (_mem, h) = host(&VIRT, false);
        for (b, d, f) in [(0, 0, 0), (1, 2, 3), (255, 31, 7)] {
            let tag = h.make_tag(b, d, f);
            assert_eq!(
                tag.0,
                (u64::from(b) << 24) | (u64::from(d) << 19) | (u64::from(f) << 16)
            );
            assert_eq!(h.decompose_tag(tag), (b, d, f));
        }
        assert_eq!(h.conf_size(h.make_tag(0, 0, 0)), 0x1000);

        // A register of function 0:0:1 lands in the second page; the low bits of `reg` are
        // dropped.
        let t1 = h.make_tag(0, 0, 1);
        h.conf_write(t1, 0x12, 0x1234_5678);
        assert_eq!(h.ecam.read_at::<u32>(0x1010), 0x1234_5678);
        assert_eq!(h.conf_read(t1, 0x10), 0x1234_5678);
        assert_eq!(h.conf_read(h.make_tag(0, 0, 0), 0x10), 0);
        drop(_mem);

        // Thirty-two devices a bus, but one on a DesignWare root port's bus 0.
        let (_mem, dw) = host(&VIRT, true);
        assert_eq!((dw.bus_maxdevs(0), dw.bus_maxdevs(1)), (1, 32));
        assert_eq!((h.bus_maxdevs(0), h.bus_maxdevs(1)), (32, 32));
    }

    #[test]
    fn interrupts_are_named_and_intx_is_routed_by_the_function() {
        let (_mem, h) = host(&VIRT, false);
        let ih = |kind| PciIntr {
            tag: Pcitag(0),
            pin: 3,
            line: 0,
            kind,
            dmat: None,
        };
        for (kind, s) in [
            (PciIntrKind::Msi, &b"msi"[..]),
            (PciIntrKind::Msix, b"msix"),
            (PciIntrKind::Intx, b"irq"),
        ] {
            assert_eq!(h.intr_string(ih(kind)).as_bytes(), s);
        }
        // The interrupt-map unit address: phys.hi with bus, device and function.
        assert_eq!(pciecam_intx_reg(1, 2, 3, 4), [0x0001_1300, 0, 0, 4]);
        assert_eq!(pciecam_intx_reg(0, 31, 7, 1), [0x0000_ff00, 0, 0, 1]);

        // INTx maps the swizzled pin, for the tag interrupts are routed for.
        let bus = bus_args(h, 1);
        let mut pa = PciArgs::new(&bus, 2, 0, h.make_tag(1, 2, 0));
        pa.intrtag = h.make_tag(0, 1, 0);
        pa.intrpin = 2;
        let Some(ih) = h.intr_map(&pa) else {
            panic!("no INTx");
        };
        assert_eq!(
            (ih.kind, ih.pin, ih.tag),
            (PciIntrKind::Intx, 2, h.make_tag(0, 1, 0))
        );
    }

    /// Function 0:0:0 with a 64-bit MSI capability at 0x50, disabled.
    fn with_msi(h: &PciecamHost) -> Pcitag {
        let tag = h.make_tag(0, 0, 0);
        h.conf_write(tag, PCI_COMMAND_STATUS_REG, PCI_STATUS_CAPLIST_SUPPORT);
        h.conf_write(tag, PCI_CAPLISTPTR_REG, 0x50);
        h.conf_write(tag, 0x50, PCI_MSI_MC_C64 | PCI_CAP_MSI as u32);
        tag
    }

    fn n(c: &AtomicUsize) -> usize {
        c.load(Ordering::Relaxed)
    }

    #[test]
    fn the_msi_doorbell_is_mapped_through_the_function_s_tag() {
        let (_mem, h) = host(&VIRT, false);
        let tag = with_msi(h);
        let fake = FakeDmaTag::make();
        // The IOMMU's window: the device is told the doorbell's address plus this.
        fake.iova.store(0x1_0000_0000, Ordering::Relaxed);
        let dmat: DmaRef = Box::leak(Box::new(fake));
        let ih = PciIntr {
            tag,
            pin: 0,
            line: 0,
            kind: PciIntrKind::Msi,
            dmat: Some(dmat),
        };
        let Some(map) = h.msi_doorbell(&ih, 0x0802_0040, 0x41) else {
            panic!("the doorbell");
        };
        assert_eq!(h.conf_read(tag, 0x50 + PCI_MSI_MA), 0x0802_0040);
        assert_eq!(h.conf_read(tag, 0x50 + PCI_MSI_MAU32), 0x1);
        assert_eq!(h.conf_read(tag, 0x50 + PCI_MSI_MD64), 0x41);
        assert_eq!(h.conf_read(tag, 0x50) & PCI_MSI_MC_MSIE, PCI_MSI_MC_MSIE);
        assert_eq!((n(&fake.creates), n(&fake.loads)), (1, 1));
        // A raw load holds no CPU address: its sync is only a fence.
        map.sync(0, 4, DmaSync::PREWRITE);
        assert_eq!((n(&fake.fences), n(&fake.syncs)), (1, 0));
        drop(map);
        assert_eq!(n(&fake.destroys), 1);

        // The tag refuses the map: nothing programmed, nothing left.
        h.conf_write(tag, 0x50, PCI_MSI_MC_C64 | PCI_CAP_MSI as u32);
        fake.fail.store(1, Ordering::Relaxed);
        assert!(h.msi_doorbell(&ih, 0x0802_0040, 0x42).is_none());
        assert_eq!(h.conf_read(tag, 0x50) & PCI_MSI_MC_MSIE, 0);
        assert_eq!(n(&fake.creates), 1);

        // The tag makes the map but refuses the load: the map is dropped (destroyed),
        // nothing programmed, as the C's bus_dmamap_destroy before its failure.
        fake.refuse_raw.store(true, Ordering::Relaxed);
        assert!(h.msi_doorbell(&ih, 0x0802_0040, 0x42).is_none());
        assert_eq!((n(&fake.creates), n(&fake.destroys)), (2, 2));
        assert_eq!(n(&fake.loads), 1);
        assert_eq!(h.conf_read(tag, 0x50) & PCI_MSI_MC_MSIE, 0);

        // No tag at all: refused.
        let ih = PciIntr { dmat: None, ..ih };
        assert!(h.msi_doorbell(&ih, 0x0802_0040, 0x42).is_none());
        assert_eq!(h.conf_read(tag, 0x50) & PCI_MSI_MC_MSIE, 0);
    }

    /// The IOMMU the probe hook reaches in these tests: it records its calls and gives each
    /// stream its tag.
    struct Recorder {
        calls: StdMutex<Vec<(u32, Option<(u64, u64)>)>>,
        dmat: OnceStatic<DmaRef>,
    }

    impl Iommu for Recorder {
        fn map(&'static self, cells: &[u32], _dmat: DmaRef) -> DmaRef {
            self.calls.lock().unwrap().push((cells[0], None));
            *self.dmat.get().expect("the recorder's tag")
        }
        fn reserve(&'static self, cells: &[u32], addr: u64, size: u64) {
            self.calls
                .lock()
                .unwrap()
                .push((cells[0], Some((addr, size))));
        }
    }

    static RECORDER: Recorder = Recorder {
        calls: StdMutex::new(Vec::new()),
        dmat: OnceStatic::new(),
    };

    /// `/smmu` (phandle 0xb400, one cell) and `/pcie`, whose `iommu-map` gives requester IDs
    /// from 0x100 on the streams from 0x2000 on.
    fn iommu_tree() -> Vec<u8> {
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.begin(b"smmu");
        b.prop_cells(b"#iommu-cells", &[1]);
        b.prop_cells(b"phandle", &[0xb400]);
        b.end();
        b.begin(b"pcie");
        b.prop_cells(b"iommu-map", &[0x100, 0xb400, 0x2000, 0x100]);
        b.end();
        b.end();
        b.finish()
    }

    #[test]
    fn the_probe_hook_maps_the_function_and_reserves_the_windows_in_its_iommu() {
        let (_mem, _) = host(&VIRT, false);
        let _t = install(iommu_tree());
        let h = host_at(OF_finddevice(b"/pcie"), &VIRT);
        let fake = FakeDmaTag::make();
        let up: DmaRef = Box::leak(Box::new(fake));
        let _ = RECORDER.dmat.set(Box::leak(Box::new(FakeDmaTag::make())));
        iommu_device_register(OF_finddevice(b"/smmu"), &RECORDER);
        RECORDER.calls.lock().unwrap().clear();

        let mut bus = bus_args(h, 1);
        bus.dmat = Some(up);
        let mut pa = PciArgs::new(&bus, 2, 1, h.make_tag(1, 2, 1));
        assert_eq!(pa.dmat.map(addr), Some(addr(up)));
        assert!(!h.probe_device_hook(&mut pa));
        assert_eq!(pa.dmat.map(addr), RECORDER.dmat.get().copied().map(addr));
        // The requester ID 1:2.1 is stream 0x2000 + 0xa; the I/O and the two memory windows
        // reserved, not the configuration range.
        let sid = 0x2000 + ((1 << 8) | (2 << 3) | 1) - 0x100;
        assert_eq!(
            *RECORDER.calls.lock().unwrap(),
            [
                (sid, None),
                (sid, Some((0, 0x1_0000))),
                (sid, Some((0x1000_0000, 0x2eff_0000))),
                (sid, Some((0x80_0000_0000, 0x80_0000_0000))),
            ]
        );

        // A function the map does not name keeps its tag; one with none keeps none.
        let bus0 = PciBusArgs {
            dmat: Some(up),
            ..bus_args(h, 0)
        };
        let mut pa = PciArgs::new(&bus0, 2, 1, h.make_tag(0, 2, 1));
        assert!(!h.probe_device_hook(&mut pa));
        assert_eq!(pa.dmat.map(addr), Some(addr(up)));
        let mut pa = PciArgs::new(&bus_args(h, 1), 2, 1, h.make_tag(1, 2, 1));
        assert!(!h.probe_device_hook(&mut pa));
        assert!(pa.dmat.is_none());
    }

    /// A tag's address, to compare tags.
    fn addr(d: DmaRef) -> usize {
        core::ptr::from_ref(d).cast::<()>().addr()
    }
}
/* </TESTS> */

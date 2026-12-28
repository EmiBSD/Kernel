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
 * Copyright (c) 2018 Mark Kettenis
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
//! acpipci(4) on arm64 in the kernel: the PCI host bridges ACPI describes (`PNP0A08`),
//! `arch/arm64/dev/acpipci.c`. The configuration space is the ECAM window the MCFG table
//! names ([`pci_mcfg_init`], called by acpimcfg(4); [`pci_lookup_segment`] finds it); the
//! bridge's `_CRS` gives its bus range and the memory and I/O windows, with the offset
//! (`_TRA`) at which the CPU sees them, which the window's chipset translates; INTx comes
//! from `_PRT` (or the bridge swizzle), MSI and MSI-X from the GIC's MSI frame (v2m) or ITS,
//! the requester ID mapped through the IORT; the IORT also leads a function's DMA to an SMMU
//! ([`acpiiort`](super::acpiiort)).
//!
//! Upstream: sys/arch/arm64/dev/acpipci.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/acpipci.rs@e8249449d905
//!
//! ## Deviations
//! - `acpipci_intr_string` returns its text by value (the C's static buffer).
//! - The IORT is read in bounds through acpiiort's helpers; a node or mapping past the table
//!   ends the walk as "not found".
//! - The IORT is looked up once, when the bridge attaches ([`AcpipciHost`]), where the C
//!   walks acpi0's tables again at each probe hook and each MSI establish: acpi0 loads its
//!   tables before any child attaches and never again, so the answer is the same.
//! - A second host bridge whose `_SEG`/bus resolves to a chipset that already has a host
//!   (one MCFG window covering two bridges' buses, or `acpipci_dummy_chipset`, shared by
//!   every bridge no window covers) keeps the first bridge's host: the set fails and the
//!   second bridge's functions route through the first's `_PRT`, windows and IORT. The C
//!   panics there under `DIAGNOSTIC` (`KASSERT(pc_intr_v == NULL)`, `acpipci.c:203`) and,
//!   without it, overwrites `pc_intr_v`, so the first bridge's functions route through the
//!   second's (`OPENBSD_BUGS` row 458): neither is right, and one chipset per
//!   bridge is a change of shape left open.
//! - A range of `_CRS` is freed as far as its extent goes, and may overlap another
//!   (`OPENBSD_BUGS` 1603).
//!
//! ## Redesign
//! N7.11a part D moved LZ's N7.5d port into the kernel and deleted `bsd`'s copy.
//! - LZ kept the C's `struct machine_pci_chipset` as the trait implemented on the window
//!   (`impl PciChipset for AcpipciMcfg`), the bridge as a raw pointer set once (`am_sc`, an
//!   `AtomicPtr`) and the window list as `bsd`'s `SLIST` with an `unsafe impl Sync`. The
//!   window keeps the trait; what the C's attach writes into its chipset (`pc_intr_v` and
//!   the members) is the window's [`AcpipciHost`], set once (the C's `KASSERT(pc_intr_v ==
//!   NULL)` is the set's answer), on an MCFG window and on `acpipci_dummy_chipset` alike,
//!   as the C (LZ left the dummy alone). The host is `malloc`ed from `M_DEVBUF` and kept
//!   for good, as pciecam(4)'s: a host bridge never detaches.
//! - `acpipci_mcfgs` is a `hal` [`List`] of leaked windows (`M_DEVBUF`, as the C's
//!   `malloc`): [`pci_mcfg_init`] inserts at the head while acpi0 attaches its tables, and
//!   [`pci_lookup_segment`] walks from the head, newest first, as the C's `SLIST`; the links
//!   are atomics, so no `unsafe impl Sync`. [`pci_lookup_segment`] always answers a chipset,
//!   `acpipci_dummy_chipset` when no window covers the bus (the C's), which closes the
//!   kernel acpi(4)'s gap.
//! - The window's mapping is the kernel's device mapping ([`acpi_bus_space_map`], an
//!   `Mmio<Untyped>` read at the tag's offset): no tag, no handle, no `unsafe`.
//! - `struct acpipci_trans` (one `malloc` per window of the bridge, linked head first) is
//!   one `M_DEVBUF` record per window on a `hal` [`List`] of the host, inserted at the head:
//!   the walks run last first, as the C's. `acpipci_bs_map` and `acpipci_bs_mmap` are
//!   [`PciChipset::translate`]; the CPU address is mapped on acpi0's memory space, the
//!   kernel's device mapping, as LZ.
//! - The softc's extent names (`sc_busex_name`, ...) are the host's, which outlives the
//!   extents that name them.
//! - The AML the interrupt routing reads (`_PRT`, a link device's `_STA` and `_CRS`) is read
//!   under acpi(4)'s lock ([`acpi_lock`]), taken by [`acpipci_intr_map`] for the walk: the C
//!   reads the namespace with no lock (the kernel lock serialises it). One lock pair per
//!   `pci_intr_map` of a function, at its attach (docs/ROADMAP.md, N12).
//! - The interrupt cookie `struct acpipci_intr_handle` is the kernel's [`PciEstablished`]
//!   (the controller's handle and an MSI's doorbell map), as LZ.
//! - The probe hook writes `pa_dmat` only when an SMMU maps the function, as the C: LZ's
//!   offer of the legacy tags (`pci_legacy_offer`) went with `bsd`'s last legacy PCI row on
//!   arm64 (N7.7d), as pciecam(4)'s did.
//! - `acpipci_ca`/`acpipci_cd` -> [`ACPIPCI`], a [`Driver`] on acpi0's [`Acpi`] bus; the
//!   child bus gets typed arguments ([`PciBusArgs`] as `Aux::Typed`).

use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use hal::dev::dma::DmaSeg;
use hal::dev::mmio::{Mmio, Untyped};
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::assert::{kassert, kpanic};
use crate::base::extent::{EX_FILLED, EX_WAITOK, Extent, ExtentHandle};
use crate::base::prf::{Str, printf, snprintf};
use crate::dev::acpi::acpi::{
    AmlLock, acpi_bus_space_map, acpi_find_pci, acpi_getsta, acpi_lock, acpi_matchhids, acpi_softc,
};
use crate::dev::acpi::acpidev::STA_PRESENT;
use crate::dev::acpi::acpireg::{
    ACPI_IORT_ITS, ACPI_IORT_MAPPING_SINGLE, ACPI_IORT_ROOT_COMPLEX, ACPI_IORT_SMMU,
    ACPI_IORT_SMMU_V3, AcpiIort, AcpiIortItsNode, AcpiIortNode, AcpiIortRcNode, acpi_adr_pcidev,
    acpi_adr_pcifun,
};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
use crate::dev::acpi::amltypes::{
    AML_OBJTYPE_DEVICE, AML_OBJTYPE_INTEGER, AML_OBJTYPE_NAMEREF, AML_OBJTYPE_OBJREF,
    AML_OBJTYPE_PACKAGE, AmlValueRef, NodeId,
};
use crate::dev::acpi::dsdt::{
    AcpiResource, LR_DWORD, LR_EXTIRQ, LR_MEM32FIXED, LR_MEMORY_TTP, LR_QWORD, LR_TYPE_BUS,
    LR_TYPE_IO, LR_TYPE_MEMORY, LR_WORD, SR_IRQ, aml_crstype, aml_evalinteger, aml_evalname,
    aml_getname, aml_node, aml_nodevalue, aml_parse_resource, aml_searchrel, cstr,
};
use crate::dev::arm64::acpi_machdep::acpi_intr_establish;
use crate::dev::arm64::acpiiort::{
    acpiiort_smmu_map, acpiiort_smmu_reserve_region, acpiiort_table, iort_mapping, iort_read,
};
use crate::dev::arm64::cpu::is_primary;
use crate::dev::arm64::intr::{IcRef, arm_intr_disestablish_fdt, controllers};
use crate::dev::arm64::pci_machdep::{_pci_intr_map_msi, _pci_intr_map_msivec, _pci_intr_map_msix};
use crate::dev::autoconf::config_found;
use crate::dev::bus_dma::{DmaMap, DmaRef, MapReq};
use crate::dev::device::{
    Aux, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::intr::IntrHandler;
use crate::dev::pci::pci::{PCI_NDOMAINS, pci_msi_enable, pci_msix_enable, pci_requester_id};
use crate::dev::pci::pcidevs::{PCI_PRODUCT_QUALCOMM_SC8280XP_PCIE, PCI_VENDOR_QUALCOMM};
use crate::dev::pci::pcireg::{PCI_ID_REG, PCIE_CONFIG_SPACE_SIZE, pci_product, pci_vendor};
use crate::dev::pci::pcivar::{
    PCI_FLAGS_MSI_ENABLED, PCI_FLAGS_MSIVEC_ENABLED, PciArgs, PciBusArgs, PciChipset,
    PciEstablished, PciIntr, PciIntrKind, PciIntrStr, PciSpace, Pcireg, Pcitag,
};
use crate::dev::pci::ppbreg::ppb_interrupt_swizzle;

/// `acpipci_hids[]`.
pub const ACPIPCI_HIDS: [&str; 1] = ["PNP0A08"];

/// `struct acpipci_mcfg`: an MCFG window, the configuration space of a segment's buses,
/// and the chipset of its buses (the C's `am_pc`, here the window itself).
#[allow(
    clippy::struct_field_names,
    reason = "the fields keep the C struct acpipci_mcfg's am_* names so the C can be grepped"
)]
pub struct AcpipciMcfg {
    /// `am_segment`.
    am_segment: u16,
    /// `am_min_bus`.
    am_min_bus: u8,
    /// `am_max_bus`.
    am_max_bus: u8,
    /// `am_iot` and `am_ioh`: the window, mapped; `None` for `acpipci_dummy_chipset`, whose
    /// configuration space reads all ones.
    am_ioh: Option<Mmio<Untyped>>,
    /// What the host bridge's attach writes into the chipset (`pc_intr_v` and the
    /// members), once.
    am_host: OnceStatic<&'static AcpipciHost>,
    /// `am_list`: the link in `acpipci_mcfgs`.
    am_list: ListEntry<AcpipciMcfg>,
}

hal::list_adapter!(
    /// `SLIST_HEAD(, acpipci_mcfg)` through `am_list`.
    AcpipciMcfgList: AcpipciMcfg, am_list
);

impl AcpipciMcfg {
    /// The host bridge that attached on the window (the C's `pc_intr_v`), once attached.
    fn host(&self) -> Option<&'static AcpipciHost> {
        self.am_host.get().copied()
    }

    /// Whether `tag` addresses a bus the window covers.
    fn covers(&self, tag: Pcitag) -> bool {
        tag.0 >= u64::from(self.am_min_bus) << 20 && tag.0 < (u64::from(self.am_max_bus) + 1) << 20
    }
}

/// `struct acpipci_trans`: a window of the bridge and the offset the CPU sees it at (the
/// C's `at_iot` is acpi0's memory space, the kernel's device mapping).
pub struct AcpipciTrans {
    /// `at_base`: the window on the PCI bus.
    pub at_base: u64,
    /// `at_size`.
    pub at_size: u64,
    /// `at_offset`: `_TRA`, added for the CPU's address.
    pub at_offset: u64,
    /// `at_next`.
    at_next: ListEntry<AcpipciTrans>,
}

hal::list_adapter!(
    /// `at_next`'s list: a bridge's windows of one space, the last of `_CRS` first.
    AcpipciTransList: AcpipciTrans, at_next
);

/// What the C's softc keeps of its host bridge for the chipset: the windows, the node, the
/// segment, the MSI controller, the IORT, and the extents' names.
pub struct AcpipciHost {
    /// `sc_node`: the host bridge's node.
    sc_node: NodeId,
    /// `sc_seg`.
    sc_seg: u32,
    /// `sc_msi_ic`: the first controller that establishes MSIs (`None`: the C's NULL).
    sc_msi_ic: Option<IcRef>,
    /// The IORT among acpi0's tables, looked up once (the module docs).
    iort: Option<&'static [u8]>,
    /// `sc_io_trans`.
    io_trans: List<AcpipciTransList>,
    /// `sc_mem_trans`.
    mem_trans: List<AcpipciTransList>,
    /// `sc_busex_name`, its length.
    busex_name: ([u8; 32], usize),
    /// `sc_ioex_name`.
    ioex_name: ([u8; 32], usize),
    /// `sc_memex_name`.
    memex_name: ([u8; 32], usize),
}

impl AcpipciHost {
    /// One of the extents' names.
    fn name(n: &'static ([u8; 32], usize)) -> &'static [u8] {
        &n.0[..n.1]
    }
}

/// `acpipci_ca` with `acpipci_cd`'s constants.
pub struct AcpipciDriver;

/// `acpipci_cd`'s `cd_devs`.
static ACPIPCI_UNITS: UnitTable = UnitTable::new();

/// The driver `cfdata[]`'s `acpipci* at acpi?` row names.
pub static ACPIPCI: Typed<AcpipciDriver> = Typed::NEW;

/// `acpipci_mcfgs`: appended while acpi0 attaches its tables, read afterwards.
static ACPIPCI_MCFGS: List<AcpipciMcfgList> = List::new();

/// `acpipci_dummy_chipset`: the chipset of a segment no MCFG window covers; every
/// configuration read gives all ones, every write is lost.
static ACPIPCI_DUMMY_CHIPSET: AcpipciMcfg = AcpipciMcfg {
    am_segment: 0,
    am_min_bus: 0,
    am_max_bus: 0,
    am_ioh: None,
    am_host: OnceStatic::new(),
    am_list: ListEntry::new(),
};

/// `acpipci_match(parent, match, aux)`.
pub fn acpipci_match(aaa: &AcpiAttachArgs) -> i32 {
    acpi_matchhids(aaa, &ACPIPCI_HIDS, "acpipci")
}

/// `snprintf(buf, sizeof(buf), ...)` of an extent's name.
fn exname(args: core::fmt::Arguments<'_>) -> ([u8; 32], usize) {
    let mut buf = [0u8; 32];
    let n = snprintf(&mut buf, args).min(buf.len() - 1);
    (buf, n)
}

/// `acpipci_attach(parent, self, aux)`.
pub fn acpipci_attach(dev: &DevRef, aaa: &AcpiAttachArgs) {
    let Some(node) = aaa.node else {
        return;
    };
    let mut w = acpi_lock();
    let name = aml_node(&w, node).map_or(&[][..], |n| cstr(n.name()));
    printf(format_args!(" {}", Str(name)));

    let Ok(res) = aml_evalname(&mut w, Some(node), b"_CRS", &[]) else {
        printf(format_args!(": can't find resources\n"));
        return;
    };

    let bbn = aml_evalinteger(&mut w, Some(node), b"_BBN", &[]).unwrap_or(0);
    let seg = aml_evalinteger(&mut w, Some(node), b"_SEG", &[]).unwrap_or(0);

    printf(format_args!("\n"));

    // Create extents for our address spaces.
    let xname = dev.xname();
    let host = AcpipciHost {
        sc_node: node,
        sc_seg: seg as u32,
        sc_msi_ic: controllers().find(|ic| ic.ops().has_msi()),
        iort: acpi_softc().and_then(|asc| acpiiort_table(&w, asc)),
        io_trans: List::new(),
        mem_trans: List::new(),
        busex_name: exname(format_args!("{xname} pcibus")),
        ioex_name: exname(format_args!("{xname} pciio")),
        memex_name: exname(format_args!("{xname} pcimem")),
    };
    let Some(host) = MBox::new(M_DEVBUF, M_WAITOK, host) else {
        kpanic(format_args!("acpipci_attach: out of memory"));
    };
    let host: &'static AcpipciHost = MBox::leak(host);
    let ex = AcpipciExtents {
        busex: Extent::create_shared(
            AcpipciHost::name(&host.busex_name),
            0,
            255,
            M_DEVBUF,
            EX_WAITOK | EX_FILLED,
        ),
        ioex: Extent::create_shared(
            AcpipciHost::name(&host.ioex_name),
            0,
            0xffff_ffff,
            M_DEVBUF,
            EX_WAITOK | EX_FILLED,
        ),
        memex: Extent::create_shared(
            AcpipciHost::name(&host.memex_name),
            0,
            u64::MAX,
            M_DEVBUF,
            EX_WAITOK | EX_FILLED,
        ),
    };

    let mut bus = bbn as i32;
    aml_parse_resource(&w, &res, &mut |_, crs| {
        acpipci_parse_resources(crs, host, &ex, &mut bus)
    });
    drop(w);

    let am = acpipci_lookup_segment(seg as i32, bus);
    let fresh = am.am_host.set(host).is_ok();
    kassert!(fresh);

    let mut pba = PciBusArgs {
        busname: b"pci",
        dmat: aaa.dmat,
        pc: am,
        flags: 0,
        ioex: ex.ioex,
        memex: ex.memex.clone(),
        pmemex: ex.memex,
        busex: ex.busex,
        domain: PCI_NDOMAINS.fetch_add(1, Ordering::Relaxed),
        bus: bus as u32,
        bridge: None,
        intrswiz: 0,
        intrtag: Pcitag(0),
    };
    if host.sc_msi_ic.is_some() {
        pba.flags |= PCI_FLAGS_MSI_ENABLED;
        pba.flags |= PCI_FLAGS_MSIVEC_ENABLED;
    }

    let _ = config_found(dev, &Aux::Typed(&pba), None);
}

/// The softc's extents (`sc_busex`, `sc_ioex`, `sc_memex`), which the windows of `_CRS` are
/// freed in.
struct AcpipciExtents {
    /// `sc_busex`.
    busex: Option<ExtentHandle>,
    /// `sc_ioex`.
    ioex: Option<ExtentHandle>,
    /// `sc_memex`.
    memex: Option<ExtentHandle>,
}

/// One address space descriptor of a bridge's `_CRS`: its resource type, its type-specific
/// flags, its minimum, its length and its translation (`len` 0 for any other descriptor,
/// as the C leaves it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpipciWindow {
    /// `restype`.
    pub restype: u8,
    /// `tflags`.
    pub tflags: u8,
    /// `min`.
    pub min: u64,
    /// `len`.
    pub len: u64,
    /// `tra`.
    pub tra: u64,
}

/// `acpipci_parse_resources`'s decode of a descriptor.
pub fn acpipci_window(crs: &AcpiResource<'_>) -> AcpipciWindow {
    let (restype, tflags, min, len, tra) = match aml_crstype(crs) {
        LR_WORD => (
            crs.lr_word_type(),
            crs.lr_word_tflags(),
            u64::from(crs.lr_word__min()),
            u64::from(crs.lr_word__len()),
            u64::from(crs.lr_word__tra()),
        ),
        LR_DWORD => (
            crs.lr_dword_type(),
            crs.lr_dword_tflags(),
            u64::from(crs.lr_dword__min()),
            u64::from(crs.lr_dword__len()),
            u64::from(crs.lr_dword__tra()),
        ),
        LR_QWORD => (
            crs.lr_qword_type(),
            crs.lr_qword_tflags(),
            crs.lr_qword__min(),
            crs.lr_qword__len(),
            crs.lr_qword__tra(),
        ),
        LR_MEM32FIXED => (
            LR_TYPE_MEMORY,
            0,
            u64::from(crs.lr_m32fixed__bas()),
            u64::from(crs.lr_m32fixed__len()),
            0,
        ),
        _ => (0xff, 0, 0, 0, 0),
    };
    AcpipciWindow {
        restype,
        tflags,
        min,
        len,
        tra,
    }
}

/// `acpipci_parse_resources(crsidx, crs, arg)`: one window of the bridge's `_CRS`, freed in
/// its extent and recorded with its translation; a bus range's minimum overrides `_BBN`
/// (`bus`).
fn acpipci_parse_resources(
    crs: &AcpiResource<'_>,
    host: &AcpipciHost,
    ex: &AcpipciExtents,
    bus: &mut i32,
) -> i32 {
    let win = acpipci_window(crs);
    if win.len == 0 {
        return 0;
    }

    // The C ignores extent_free's answer.
    let free = |ex: &Option<ExtentHandle>| {
        if let Some(ex) = ex {
            let _ = ex.free_window(win.min, win.len, EX_WAITOK);
        }
    };
    match win.restype {
        LR_TYPE_MEMORY => {
            if win.tflags & LR_MEMORY_TTP != 0 {
                return 0;
            }
            free(&ex.memex);
            acpipci_trans_push(&host.mem_trans, &win);
        }
        LR_TYPE_IO => {
            // Don't check _TTP as various firmwares don't set it, even though they should!!
            free(&ex.ioex);
            acpipci_trans_push(&host.io_trans, &win);
        }
        LR_TYPE_BUS => {
            free(&ex.busex);
            // Let _CRS minimum bus number override _BBN.
            *bus = win.min as i32;
        }
        _ => {}
    }

    0
}

/// The window `win` at the head of `list` (`malloc` from `M_DEVBUF`, kept for good).
fn acpipci_trans_push(list: &List<AcpipciTransList>, win: &AcpipciWindow) {
    let at = AcpipciTrans {
        at_base: win.min,
        at_size: win.len,
        at_offset: win.tra,
        at_next: ListEntry::new(),
    };
    let Some(at) = MBox::new(M_DEVBUF, M_WAITOK, at) else {
        kpanic(format_args!("acpipci_parse_resources: out of memory"));
    };
    list.insert_head(MBox::leak(at));
}

/// `acpipci_bus_maxdevs`: 32 devices per bus.
pub fn acpipci_bus_maxdevs(_bus: u32) -> u32 {
    32
}

/// `acpipci_make_tag`: the function's offset in an ECAM window.
pub fn acpipci_make_tag(bus: u32, device: u32, function: u32) -> Pcitag {
    Pcitag((u64::from(bus) << 20) | (u64::from(device) << 15) | (u64::from(function) << 12))
}

/// `acpipci_decompose_tag`: `(bus, device, function)`.
pub fn acpipci_decompose_tag(tag: Pcitag) -> (u32, u32, u32) {
    (
        ((tag.0 >> 20) & 0xff) as u32,
        ((tag.0 >> 15) & 0x1f) as u32,
        ((tag.0 >> 12) & 0x7) as u32,
    )
}

/// `acpipci_conf_read`: all ones outside the window's buses, and on the dummy chipset
/// (`acpipci_dummy_conf_read`).
pub fn acpipci_conf_read(am: &AcpipciMcfg, tag: Pcitag, reg: i32) -> Pcireg {
    let Some(ioh) = &am.am_ioh else {
        return 0xffff_ffff;
    };

    if !am.covers(tag) {
        return 0xffff_ffff;
    }

    ioh.read_at::<u32>((tag.0 | reg as u64) as usize)
}

/// `acpipci_conf_write`: nothing outside the window's buses, nor on the dummy chipset
/// (`acpipci_dummy_conf_write`).
pub fn acpipci_conf_write(am: &AcpipciMcfg, tag: Pcitag, reg: i32, data: Pcireg) {
    let Some(ioh) = &am.am_ioh else {
        return;
    };

    if !am.covers(tag) {
        return;
    }

    ioh.write_at::<u32>((tag.0 | reg as u64) as usize, data);
}

/// The root complex of `segment` in the IORT and the output of requester ID `rid` towards
/// its SMMU: the stream ID and the output node's offset; `None` when there is no root
/// complex for the segment or no mapping of the ID (`acpipci_probe_device_hook`'s walk).
pub fn iort_rc_output(iort: &[u8], segment: u32, rid: u32) -> Option<(u32, usize)> {
    let hdr = iort_read::<AcpiIort>(iort, 0)?;

    // Find our root complex.
    let mut offset = hdr.offset as usize;
    let mut found = None;
    for _ in 0..hdr.number_of_nodes {
        let node = iort_read::<AcpiIortNode>(iort, offset)?;
        if node.r#type == ACPI_IORT_ROOT_COMPLEX
            && iort_read::<AcpiIortRcNode>(iort, offset + size_of::<AcpiIortNode>())
                .is_some_and(|rc| rc.segment == segment)
        {
            found = Some((offset, node));
            break;
        }
        offset += usize::from(node.length);
    }

    // No RC found? Weird.
    let (noffset, node) = found?;

    // Find our output base towards SMMU.
    for i in 0..node.number_of_mappings as usize {
        let map = iort_mapping(iort, noffset, &node, i)?;
        let out = map.output_reference as usize;

        if map.flags & ACPI_IORT_MAPPING_SINGLE != 0 {
            return Some((map.output_base, out));
        }

        // Mapping encodes number of IDs in the range minus one.
        if map.input_base <= rid && rid <= map.input_base.wrapping_add(map.number_of_ids) {
            return Some((map.output_base.wrapping_add(rid - map.input_base), out));
        }
    }

    // No mapping found? Even weirder.
    None
}

/// `acpipci_probe_device_hook(v, pa)`: the function's DMA through the SMMU its requester ID
/// maps to in the IORT, with the bridge's windows reserved there.
pub fn acpipci_probe_device_hook(am: &AcpipciMcfg, pa: &mut PciArgs) -> bool {
    let Some(host) = am.host() else {
        return false;
    };
    let rid = u32::from(pci_requester_id(pa.pc, pa.tag));

    // Look for IORT table.
    let Some(iort) = host.iort else {
        return false;
    };
    let Some((rid, offset)) = iort_rc_output(iort, u32::from(am.am_segment), rid) else {
        return false;
    };

    let node = iort_read::<AcpiIortNode>(iort, offset);
    if node.is_some_and(|n| n.r#type == ACPI_IORT_SMMU || n.r#type == ACPI_IORT_SMMU_V3) {
        pa.dmat = pa.dmat.map(|dmat| acpiiort_smmu_map(offset, rid, dmat));
        for at in &host.io_trans {
            acpiiort_smmu_reserve_region(offset, rid, at.at_base, at.at_size);
        }
        for at in &host.mem_trans {
            acpiiort_smmu_reserve_region(offset, rid, at.at_base, at.at_size);
        }
    }

    false
}

/// `acpipci_intr_swizzle(pa, ihp)`: the bridge's handle for the swizzled pin.
pub fn acpipci_intr_swizzle(am: &AcpipciMcfg, pa: &PciArgs) -> Option<PciIntr> {
    let bridge = pa.bridge.as_ref()?;

    let (_, dev, _) = acpipci_decompose_tag(pa.tag);
    let mut swizpin = ppb_interrupt_swizzle(i32::from(pa.rawintrpin), dev as i32);

    // Qualcomm SC8280XP Root Complex violates PCI bridge interrupt swizzling rules.
    let id = acpipci_conf_read(am, bridge.tag, PCI_ID_REG);
    if pci_vendor(id) == PCI_VENDOR_QUALCOMM
        && pci_product(id) == PCI_PRODUCT_QUALCOMM_SC8280XP_PCIE
    {
        swizpin = (((swizpin - 1) + 3) % 4) + 1;
    }

    let ih = (*bridge.ih.get(usize::try_from(swizpin - 1).ok()?)?)?;
    if ih.kind == PciIntrKind::None {
        return None;
    }
    Some(ih)
}

/// `acpipci_getirq(crsidx, crs, arg)`: the interrupt of a link device's `_CRS`.
pub fn acpipci_getirq(crs: &AcpiResource<'_>, irq: &mut i32) -> i32 {
    match aml_crstype(crs) {
        SR_IRQ => {
            // ffs(letoh16(irq_mask)) - 1
            let mask = crs.sr_irq_irq_mask();
            *irq = if mask == 0 {
                -1
            } else {
                mask.trailing_zeros() as i32
            };
        }
        LR_EXTIRQ => {
            *irq = crs.lr_extirq_irq(0) as i32;
        }
        _ => {}
    }

    0
}

/// `acpipci_intr_link(sc, node, val)`: the interrupt of the link device a `_PRT` entry
/// names, looked up from `node`; -1 for none.
pub fn acpipci_intr_link(w: &mut AmlLock, node: NodeId, val: AmlValueRef) -> i32 {
    let mut val = val;

    if val.r#type(w) == AML_OBJTYPE_NAMEREF {
        let name = val
            .v_nameref(w)
            .map(|p| aml_getname(p.tail()))
            .unwrap_or_default();
        if let Some(v) = aml_searchrel(w, Some(node), &name).and_then(|n| aml_nodevalue(w, n)) {
            val = v;
        }
    }
    if val.r#type(w) == AML_OBJTYPE_OBJREF
        && let Some(r) = val.v_objref(w).and_then(|o| o.r#ref)
    {
        val = r;
    }
    if val.r#type(w) != AML_OBJTYPE_DEVICE {
        return -1;
    }
    let Some(dev) = val.node(w) else {
        return -1;
    };

    let sta = acpi_getsta(w, Some(dev));
    if sta & i64::from(STA_PRESENT) == 0 {
        return -1;
    }

    let Ok(res) = aml_evalname(w, Some(dev), b"_CRS", &[]) else {
        return -1;
    };
    let mut irq = -1;
    aml_parse_resource(w, &res, &mut |_, crs| acpipci_getirq(crs, &mut irq));

    irq
}

/// `acpipci_intr_map(pa, ihp)`: the INTx line from the `_PRT` of the bridge above the
/// function (or of the host bridge), or the swizzle when there is none.
pub fn acpipci_intr_map(am: &AcpipciMcfg, pa: &PciArgs) -> Option<PciIntr> {
    let host = am.host()?;
    let mut w = acpi_lock();
    let mut node = host.sc_node;

    // If we're behind a bridge, we need to look for a _PRT for it. If we don't find a
    // _PRT, we need to swizzle. If we're not behind a bridge we need to look for a _PRT on
    // the host bridge node itself.
    if let Some(bridge) = &pa.bridge {
        let Some(n) = acpi_find_pci(&w, pa.pc, bridge.tag) else {
            drop(w);
            return acpipci_intr_swizzle(am, pa);
        };
        node = n;
    }

    let Ok(res) = aml_evalname(&mut w, Some(node), b"_PRT", &[]) else {
        drop(w);
        return acpipci_intr_swizzle(am, pa);
    };

    if res.r#type(&w) != AML_OBJTYPE_PACKAGE {
        return None;
    }

    for i in 0..res.length(&w).max(0) as usize {
        let Some(val) = res.v_package(&w, i) else {
            continue;
        };

        if val.r#type(&w) != AML_OBJTYPE_PACKAGE || val.length(&w) != 4 {
            continue;
        }
        let (Some(e0), Some(e1), Some(e2), Some(e3)) = (
            val.v_package(&w, 0),
            val.v_package(&w, 1),
            val.v_package(&w, 2),
            val.v_package(&w, 3),
        ) else {
            continue;
        };
        if e0.r#type(&w) != AML_OBJTYPE_INTEGER
            || e1.r#type(&w) != AML_OBJTYPE_INTEGER
            || e3.r#type(&w) != AML_OBJTYPE_INTEGER
        {
            continue;
        }

        let addr = e0.v_integer(&w) as u64;
        let pin = e1.v_integer(&w) as u64;
        if u32::from(acpi_adr_pcidev(addr)) != pa.device
            || acpi_adr_pcifun(addr) != 0xffff
            || pin != u64::from(pa.intrpin).wrapping_sub(1)
        {
            continue;
        }

        let (source, index): (u64, u64) = if e2.r#type(&w) == AML_OBJTYPE_INTEGER {
            (e2.v_integer(&w) as u64, e3.v_integer(&w) as u64)
        } else {
            (0, i64::from(acpipci_intr_link(&mut w, node, e2)) as u64)
        };
        if source != 0 || index == u64::MAX {
            continue;
        }

        return Some(PciIntr {
            tag: pa.tag,
            pin: index as u32,
            line: 0,
            kind: PciIntrKind::Intx,
            dmat: pa.dmat,
        });
    }

    None
}

/// `acpipci_intr_string(v, ih)`.
pub fn acpipci_intr_string(ih: PciIntr) -> PciIntrStr {
    match ih.kind {
        PciIntrKind::Msi => PciIntrStr::new(format_args!("msi")),
        PciIntrKind::Msix => PciIntrStr::new(format_args!("msix")),
        _ => PciIntrStr::new(format_args!("irq {}", ih.pin)),
    }
}

/// `acpipci_intr_establish(v, ih, level, ci, func, arg, name)`: an MSI or MSI-X through
/// the MSI controller (the requester ID mapped through the IORT as sideband data), the
/// doorbell mapped for the device and programmed into it; or the INTx line through
/// `acpi_intr_establish`, on the primary CPU only.
pub fn acpipci_intr_establish(
    am: &AcpipciMcfg,
    ih: PciIntr,
    level: i32,
    cpu: Option<usize>,
    h: IntrHandler,
    name: &'static str,
) -> Option<PciEstablished> {
    let host = am.host()?;

    kassert!(ih.kind != PciIntrKind::None);

    if ih.kind == PciIntrKind::Intx {
        // Only the primary CPU can route ACPI interrupts.
        if cpu.is_some_and(|n| !is_primary(n)) {
            return None;
        }
        let cookie = acpi_intr_establish(ih.pin as i32, 0, level, h, name)?;
        return Some(PciEstablished::new(cookie, None));
    }

    // MSI or MSI-X.
    let mut ic: IcRef = host.sc_msi_ic?;
    let mut addr: u64 = 0;

    // Map Requester ID through IORT to get sideband data.
    let mut data = u64::from(acpipci_iort_map_msi(am, ih.tag, &mut ic));
    let cookie = ic.establish_msi(&mut addr, &mut data, level, cpu, h, name)?;

    let Some(map) = acpipci_msi_doorbell(am, &ih, addr, data as u32) else {
        arm_intr_disestablish_fdt(cookie);
        return None;
    };
    Some(PciEstablished::new(cookie, Some(map)))
}

/// The MSI half of `acpipci_intr_establish` once the controller gave the doorbell's `addr`
/// and the message's `data`: the doorbell mapped for the device through the function's DMA
/// tag (`bus_dmamap_create` of four bytes, `bus_dmamap_load_raw`), then the function told
/// the address the map gave (its MSI capability, or MSI-X table entry `ih.pin`). `None`
/// when there is no tag or the tag refuses (the map, if made, destroyed).
fn acpipci_msi_doorbell(
    am: &AcpipciMcfg,
    ih: &PciIntr,
    addr: u64,
    data: u32,
) -> Option<Box<dyn DmaMap>> {
    let dmat: DmaRef = ih.dmat?;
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
        pci_msix_enable(am, ih.tag, ih.pin, addr, data);
    } else {
        pci_msi_enable(am, ih.tag, addr, data);
    }
    Some(map)
}

/// `acpipci_intr_disestablish(v, cookie)`: the controller's handle, then an MSI's doorbell
/// map unloaded and destroyed (dropped).
pub fn acpipci_intr_disestablish(e: PciEstablished) {
    let (ih, map) = e.into_parts();
    arm_intr_disestablish_fdt(ih);
    if let Some(mut map) = map {
        map.unload();
    }
}

/// The translation of `addr` through a bridge's windows of one space, walked as the C's
/// (the last window first); `acpipci_bs_map`'s and `acpipci_bs_mmap`'s lookup.
fn acpipci_trans_find(list: &List<AcpipciTransList>, addr: u64) -> Option<&'static AcpipciTrans> {
    list.iter()
        .find(|at| addr >= at.at_base && addr < at.at_base.wrapping_add(at.at_size))
}

/// `pci_mcfg_init(iot, addr, segment, min_bus, max_bus)`: maps the ECAM window of a segment
/// the MCFG table describes and makes its chipset (acpimcfg(4)).
pub fn pci_mcfg_init(addr: u64, segment: i32, min_bus: i32, max_bus: i32) {
    let size = ((max_bus + 1) as usize) << 20;
    let Ok(ioh) = acpi_bus_space_map(addr, size) else {
        kpanic(format_args!("pci_mcfg_init: can't map config space"));
    };

    let am = AcpipciMcfg {
        am_segment: segment as u16,
        am_min_bus: min_bus as u8,
        am_max_bus: max_bus as u8,
        am_ioh: Some(ioh),
        am_host: OnceStatic::new(),
        am_list: ListEntry::new(),
    };
    let Some(am) = MBox::new(M_DEVBUF, M_WAITOK, am) else {
        kpanic(format_args!("pci_mcfg_init: out of memory"));
    };
    ACPIPCI_MCFGS.insert_head(MBox::leak(am));
}

/// The MCFG window covering `bus` of `segment`, the newest first, or
/// `acpipci_dummy_chipset`.
fn acpipci_lookup_segment(segment: i32, bus: i32) -> &'static AcpipciMcfg {
    ACPIPCI_MCFGS
        .iter()
        .find(|am| {
            segment == i32::from(am.am_segment)
                && bus >= i32::from(am.am_min_bus)
                && bus <= i32::from(am.am_max_bus)
        })
        .unwrap_or(&ACPIPCI_DUMMY_CHIPSET)
}

/// `pci_lookup_segment(segment, bus)`: the chipset of the MCFG window covering `bus` of
/// `segment`, or `acpipci_dummy_chipset`.
pub fn pci_lookup_segment(segment: i32, bus: i32) -> &'static dyn PciChipset {
    acpipci_lookup_segment(segment, bus)
}

impl PciChipset for AcpipciMcfg {
    /// `acpipci_attach_hook`: nothing to do.
    fn attach_hook(&self, _parent: Option<&DevRef>, _bus: &DevRef, _pba: &PciBusArgs) {}

    fn bus_maxdevs(&self, bus: u32) -> u32 {
        acpipci_bus_maxdevs(bus)
    }

    fn make_tag(&self, bus: u32, dev: u32, func: u32) -> Pcitag {
        acpipci_make_tag(bus, dev, func)
    }

    fn decompose_tag(&self, tag: Pcitag) -> (u32, u32, u32) {
        acpipci_decompose_tag(tag)
    }

    /// `acpipci_conf_size`: the whole extended configuration space.
    fn conf_size(&self, _tag: Pcitag) -> i32 {
        PCIE_CONFIG_SPACE_SIZE
    }

    fn conf_read(&self, tag: Pcitag, reg: i32) -> Pcireg {
        acpipci_conf_read(self, tag, reg)
    }

    fn conf_write(&self, tag: Pcitag, reg: i32, v: Pcireg) {
        acpipci_conf_write(self, tag, reg, v);
    }

    fn probe_device_hook(&self, pa: &mut PciArgs) -> bool {
        acpipci_probe_device_hook(self, pa)
    }

    fn intr_map(&self, pa: &PciArgs) -> Option<PciIntr> {
        acpipci_intr_map(self, pa)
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

    fn intr_string(&self, ih: PciIntr) -> PciIntrStr {
        acpipci_intr_string(ih)
    }

    fn intr_establish(
        &self,
        ih: PciIntr,
        level: i32,
        cpu: Option<usize>,
        h: IntrHandler,
        name: &'static str,
    ) -> Option<PciEstablished> {
        acpipci_intr_establish(self, ih, level, cpu, h, name)
    }

    fn intr_disestablish(&self, e: PciEstablished) {
        acpipci_intr_disestablish(e);
    }

    /// The bridge's I/O space is a window of memory (`_TRA` places it).
    fn io_is_ports(&self) -> bool {
        false
    }

    /// `acpipci_bs_map`'s translation (and `acpipci_bs_mmap`'s): the window of the bridge
    /// that holds `addr` plus its `_TRA` offset, on acpi0's memory space (`at_iot`, which
    /// maps the CPU's address as it is); `ENXIO` when no window holds it, or before the
    /// bridge attached.
    fn translate(&self, space: PciSpace, addr: u64, _size: u64) -> Result<Paddr, Errno> {
        let host = self.host().ok_or(Errno::ENXIO)?;
        let list = match space {
            PciSpace::Io => &host.io_trans,
            PciSpace::Mem => &host.mem_trans,
        };
        let at = acpipci_trans_find(list, addr).ok_or(Errno::ENXIO)?;
        let pa = usize::try_from(addr.wrapping_add(at.at_offset)).map_err(|_| Errno::ENXIO)?;
        Ok(Paddr::new(pa))
    }
}

// IORT support.

/// `acpipci_iort_map_node(iort, node, id, ic)`: follows the node's mapping of `id`.
pub fn acpipci_iort_map_node(iort: &[u8], offset: usize, id: u32, ic: &mut Option<IcRef>) -> u32 {
    let Some(node) = iort_read::<AcpiIortNode>(iort, offset) else {
        return id;
    };

    for i in 0..node.number_of_mappings as usize {
        let Some(map) = iort_mapping(iort, offset, &node, i) else {
            return id;
        };
        let out = map.output_reference as usize;

        if map.flags & ACPI_IORT_MAPPING_SINGLE != 0 {
            return acpipci_iort_map(iort, out, map.output_base, ic);
        }

        // Mapping encodes number of IDs in the range minus one.
        if map.input_base <= id && id <= map.input_base.wrapping_add(map.number_of_ids) {
            let id = map.output_base.wrapping_add(id - map.input_base);
            return acpipci_iort_map(iort, out, id, ic);
        }
    }

    id
}

/// `acpipci_iort_map(iort, offset, id, ic)`: `id` through the node at `offset`; an ITS
/// group picks the controller with its ID (the last controller of the registry whose ITS
/// the group lists, as the C's loops).
pub fn acpipci_iort_map(iort: &[u8], offset: usize, id: u32, ic: &mut Option<IcRef>) -> u32 {
    let Some(node) = iort_read::<AcpiIortNode>(iort, offset) else {
        return id;
    };

    match node.r#type {
        ACPI_IORT_ITS => {
            let itsn_at = offset + size_of::<AcpiIortNode>();
            let Some(itsn) = iort_read::<AcpiIortItsNode>(iort, itsn_at) else {
                return id;
            };
            let ids = itsn_at + size_of::<AcpiIortItsNode>();
            for icl in controllers() {
                for i in 0..itsn.number_of_itss as usize {
                    let Some(its_id) = iort_read::<u32>(iort, ids + 4 * i) else {
                        break;
                    };
                    if icl.ops().has_msi() && icl.gic_its_id() == its_id {
                        *ic = Some(icl);
                        break;
                    }
                }
            }

            id
        }
        ACPI_IORT_SMMU | ACPI_IORT_SMMU_V3 => acpipci_iort_map_node(iort, offset, id, ic),
        _ => id,
    }
}

/// `acpipci_iort_map_msi(pc, tag, ic)`: the MSI sideband data of a function: its requester
/// ID through the IORT mapping of the bridge's root complex.
pub fn acpipci_iort_map_msi(am: &AcpipciMcfg, tag: Pcitag, ic: &mut IcRef) -> u32 {
    let rid = u32::from(pci_requester_id(am, tag));
    let Some(host) = am.host() else {
        return rid;
    };

    // Look for IORT table.
    let Some(iort) = host.iort else {
        return rid;
    };
    let Some(hdr) = iort_read::<AcpiIort>(iort, 0) else {
        return rid;
    };

    // Find our root complex and map.
    let mut offset = hdr.offset as usize;
    for _ in 0..hdr.number_of_nodes {
        let Some(node) = iort_read::<AcpiIortNode>(iort, offset) else {
            return rid;
        };
        if node.r#type == ACPI_IORT_ROOT_COMPLEX
            && iort_read::<AcpiIortRcNode>(iort, offset + size_of::<AcpiIortNode>())
                .is_some_and(|rc| rc.segment == host.sc_seg)
        {
            let mut found = Some(*ic);
            let rid = acpipci_iort_map_node(iort, offset, rid, &mut found);
            if let Some(found) = found {
                *ic = found;
            }
            return rid;
        }
        offset += usize::from(node.length);
    }

    rid
}

impl Driver for AcpipciDriver {
    const NAME: &'static [u8] = b"acpipci";
    const CLASS: Devclass = DV_DULL;
    type Bus = Acpi;
    type Softc = ();
    fn units() -> &'static UnitTable {
        &ACPIPCI_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        acpipci_match(aaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), aaa: &AcpiAttachArgs) {
        acpipci_attach(dev, aaa);
    }
}

/// Host tests: forgets the MCFG windows (leaked, never freed).
#[cfg(test)]
pub(crate) fn acpipci_test_reset() {
    while ACPIPCI_MCFGS.pop_head().is_some() {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The decode of `_CRS`'s windows, the tags, the windows' lookup (newest first, the dummy
    // past them) and the IORT walks of the probe hook and the MSI map.

    use std::boxed::Box;
    use std::sync::Mutex;
    use std::vec::Vec;

    use super::*;
    use crate::base::extent::{EX_NOWAIT, EXTENT_TEST_LOCK};
    use crate::dev::acpi::dsdt::aml_root;

    /// The window list is one for the process: its tests take turns.
    static WINDOWS: Mutex<()> = Mutex::new(());

    /// `QWordMemory(.., min, max, tra, len)` with type `ty` and type flags `tflags`.
    fn qword(ty: u8, tflags: u8, min: u64, len: u64, tra: u64) -> Vec<u8> {
        let mut d = std::vec![0x8a, 43, 0, ty, 0, tflags];
        for v in [0u64, min, min + len - 1, tra, len] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d
    }

    /// `WordBusNumber(.., min, max, 0, len)`.
    fn word_bus(min: u16, len: u16) -> Vec<u8> {
        let mut d = std::vec![0x88, 13, 0, LR_TYPE_BUS, 0, 0];
        for v in [0u16, min, min + len - 1, 0, len] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        d
    }

    #[test]
    fn the_crs_windows_decode_as_the_c_reads_them() {
        let d = qword(LR_TYPE_MEMORY, 0, 0x80_0000_0000, 0x1_0000_0000, 0x10);
        assert_eq!(
            acpipci_window(&AcpiResource::new(&d)),
            AcpipciWindow {
                restype: LR_TYPE_MEMORY,
                tflags: 0,
                min: 0x80_0000_0000,
                len: 0x1_0000_0000,
                tra: 0x10,
            }
        );
        let d = word_bus(0, 256);
        let w = acpipci_window(&AcpiResource::new(&d));
        assert_eq!((w.restype, w.min, w.len), (LR_TYPE_BUS, 0, 256));
        // Memory32Fixed: a memory window with no translation.
        let mut d = std::vec![0x86, 9, 0, 1];
        d.extend_from_slice(&0x1000u32.to_le_bytes());
        d.extend_from_slice(&0x2000u32.to_le_bytes());
        let w = acpipci_window(&AcpiResource::new(&d));
        assert_eq!(
            (w.restype, w.min, w.len, w.tra),
            (LR_TYPE_MEMORY, 0x1000, 0x2000, 0)
        );
        // An IRQ descriptor: no window (`len` 0).
        let d = [0x22, 0x00, 0x04];
        assert_eq!(acpipci_window(&AcpiResource::new(&d)).len, 0);
    }

    #[test]
    fn a_window_past_its_extent_is_freed_as_far_as_it_goes() {
        let _ex = EXTENT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::testutil::install();
        let filled =
            |name, end| Extent::create_shared(name, 0, end, M_DEVBUF, EX_NOWAIT | EX_FILLED);
        let ex = AcpipciExtents {
            busex: filled(b"t pcibus", 255),
            ioex: filled(b"t pciio", u64::MAX),
            memex: filled(b"t pcimem", u64::MAX),
        };
        let host = AcpipciHost {
            sc_node: aml_root(),
            sc_seg: 0,
            sc_msi_ic: None,
            iort: None,
            io_trans: List::new(),
            mem_trans: List::new(),
            busex_name: exname(format_args!("t")),
            ioex_name: exname(format_args!("t")),
            memex_name: exname(format_args!("t")),
        };
        let mut bus = 0;
        // Two that overlap, the second past the last bus; one of no bus there is.
        for d in [
            word_bus(0xe0, 0x10),
            word_bus(0xe8, 0x100),
            word_bus(0x200, 1),
        ] {
            acpipci_parse_resources(&AcpiResource::new(&d), &host, &ex, &mut bus);
        }
        let busex = ex.busex.as_ref().expect("an extent");
        assert_eq!(busex.alloc_region(0xe0, 0x20, EX_NOWAIT), Ok(()));
        assert!(busex.alloc_region(0xdf, 1, EX_NOWAIT).is_err());
        assert_eq!(bus, 0x200);
    }

    #[test]
    fn the_tags_are_ecam_offsets() {
        let tag = acpipci_make_tag(3, 31, 7);
        assert_eq!(tag.0, (3 << 20) | (31 << 15) | (7 << 12));
        assert_eq!(acpipci_decompose_tag(tag), (3, 31, 7));
    }

    fn window(segment: u16, min: u8, max: u8) -> &'static AcpipciMcfg {
        Box::leak(Box::new(AcpipciMcfg {
            am_segment: segment,
            am_min_bus: min,
            am_max_bus: max,
            am_ioh: None,
            am_host: OnceStatic::new(),
            am_list: ListEntry::new(),
        }))
    }

    #[test]
    fn the_newest_window_answers_and_the_dummy_past_them() {
        let _g = WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
        acpipci_test_reset();
        let old = window(0, 0, 255);
        let new = window(0, 0, 15);
        let other = window(1, 0, 255);
        ACPIPCI_MCFGS.insert_head(old);
        ACPIPCI_MCFGS.insert_head(new);
        ACPIPCI_MCFGS.insert_head(other);

        assert!(core::ptr::eq(acpipci_lookup_segment(0, 3), new));
        assert!(core::ptr::eq(acpipci_lookup_segment(0, 16), old));
        assert!(core::ptr::eq(acpipci_lookup_segment(1, 200), other));
        assert!(core::ptr::eq(
            acpipci_lookup_segment(2, 0),
            &ACPIPCI_DUMMY_CHIPSET
        ));

        // The dummy reads all ones and drops the writes; so does a window outside its buses.
        let dummy = pci_lookup_segment(2, 0);
        assert_eq!(dummy.conf_read(acpipci_make_tag(0, 0, 0), 0), 0xffff_ffff);
        dummy.conf_write(acpipci_make_tag(0, 0, 0), 0, 0);
        assert_eq!(dummy.conf_size(Pcitag(0)), PCIE_CONFIG_SPACE_SIZE);
        // No bridge attached: no translation, no interrupt.
        assert_eq!(dummy.translate(PciSpace::Mem, 0x1000, 4), Err(Errno::ENXIO));
        acpipci_test_reset();
    }

    fn u32s(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    /// An IORT: a root complex of segment 0 whose IDs 0..=0xff go to an SMMUv3 node from
    /// stream 0x100, and an ITS group; the SMMU maps every ID to the ITS from 0x2000.
    fn iort() -> (Vec<u8>, usize, usize) {
        let mut t = std::vec![0u8; 48];
        t[..4].copy_from_slice(b"IORT");
        // number_of_nodes, offset
        t[36..40].copy_from_slice(&3u32.to_le_bytes());
        t[40..44].copy_from_slice(&48u32.to_le_bytes());

        // The root complex at 48: header (16) + rc (20) + one mapping (20).
        let rc_at = t.len();
        let smmu_at = rc_at + 56;
        let its_at = smmu_at + 16 + 44 + 20;
        t.push(ACPI_IORT_ROOT_COMPLEX);
        t.extend_from_slice(&56u16.to_le_bytes());
        t.push(0);
        t.extend(u32s(&[0, 1, 36]));
        t.extend_from_slice(&[0; 8]); // memory_access_properties
        t.extend(u32s(&[0, 0])); // ats_attributes, segment 0
        t.extend_from_slice(&[0; 4]); // size limit, reserved2
        t.extend(u32s(&[0, 0xff, 0x100, smmu_at as u32, 0]));

        // The SMMUv3 at smmu_at: header (16) + a node body of 44 + one mapping.
        t.push(ACPI_IORT_SMMU_V3);
        t.extend_from_slice(&80u16.to_le_bytes());
        t.push(0);
        t.extend(u32s(&[0, 1, 60]));
        t.extend_from_slice(&[0; 44]);
        t.extend(u32s(&[0, 0xffff, 0x2000, its_at as u32, 0]));

        // The ITS group at its_at: header + one ITS id.
        t.push(ACPI_IORT_ITS);
        t.extend_from_slice(&24u16.to_le_bytes());
        t.push(0);
        t.extend(u32s(&[0, 0, 0]));
        t.extend(u32s(&[1, 7]));

        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        (t, smmu_at, its_at)
    }

    #[test]
    fn a_requester_id_reaches_its_smmu_through_its_root_complex() {
        let (t, smmu_at, _) = iort();
        assert_eq!(iort_rc_output(&t, 0, 0x08), Some((0x108, smmu_at)));
        assert_eq!(iort_rc_output(&t, 0, 0xff), Some((0x1ff, smmu_at)));
        // Past the mapping's range, or another segment: none.
        assert_eq!(iort_rc_output(&t, 0, 0x100), None);
        assert_eq!(iort_rc_output(&t, 1, 0x08), None);
        // A table cut short ends the walk.
        assert_eq!(iort_rc_output(&t[..60], 0, 0x08), None);
    }

    #[test]
    fn the_msi_data_follows_the_mappings_to_the_its() {
        let (t, smmu_at, _) = iort();
        let mut ic = None;
        // Root complex -> SMMU (0x108) -> ITS (0x2108); no controller registered here.
        assert_eq!(acpipci_iort_map_node(&t, 48, 0x08, &mut ic), 0x2108);
        assert!(ic.is_none());
        assert_eq!(acpipci_iort_map(&t, smmu_at, 0x5, &mut ic), 0x2005);
        // A named component is not followed.
        let mut nc = t.clone();
        nc[smmu_at] = 1;
        assert_eq!(acpipci_iort_map(&nc, smmu_at, 0x5, &mut ic), 0x5);
    }

    #[test]
    fn the_intr_string_is_the_cs() {
        let ih = |kind, pin| PciIntr {
            tag: Pcitag(0),
            pin,
            line: 0,
            kind,
            dmat: None,
        };
        assert_eq!(
            acpipci_intr_string(ih(PciIntrKind::Intx, 37)).as_bytes(),
            b"irq 37"
        );
        assert_eq!(
            acpipci_intr_string(ih(PciIntrKind::Msi, 0)).as_bytes(),
            b"msi"
        );
        assert_eq!(
            acpipci_intr_string(ih(PciIntrKind::Msix, 2)).as_bytes(),
            b"msix"
        );
    }

    #[test]
    fn a_link_device_s_irq_is_its_first_interrupt() {
        let mut irq = -1;
        // IRQNoFlags() {5}
        acpipci_getirq(&AcpiResource::new(&[0x22, 0x20, 0x00]), &mut irq);
        assert_eq!(irq, 5);
        // An empty mask: -1.
        acpipci_getirq(&AcpiResource::new(&[0x22, 0x00, 0x00]), &mut irq);
        assert_eq!(irq, -1);
        // Interrupt(..) {0x2c}
        let mut d = std::vec![0x89, 6, 0, 0, 1];
        d.extend_from_slice(&0x2cu32.to_le_bytes());
        acpipci_getirq(&AcpiResource::new(&d), &mut irq);
        assert_eq!(irq, 0x2c);
    }
}
/* </TESTS> */

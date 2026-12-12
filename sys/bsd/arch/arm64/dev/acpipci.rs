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
//! acpipci(4) on arm64: the PCI host bridges ACPI describes (`PNP0A08`),
//! `arch/arm64/dev/acpipci.c`. The configuration space is the ECAM window the MCFG table
//! names (`pci_mcfg_init`, called by `acpimcfg`; `pci_lookup_segment` finds it); the bridge's
//! `_CRS` gives its bus range and the memory and I/O windows, with the offset (`_TRA`) at
//! which the CPU sees them, which the window's chipset translates; INTx comes from `_PRT`
//! (or the bridge swizzle), MSI and MSI-X from the GIC's MSI frame (v2m) or ITS, the
//! requester ID mapped through the IORT; the IORT also leads a function's DMA to an SMMU
//! (`acpiiort`).
//!
//! Upstream: sys/arch/arm64/dev/acpipci.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/dev/acpipci.rs@e8249449d905
//!
//! ## Deviations
//! - The chipset of an MCFG window gets the host bridge through the window's `am_sc`
//!   and `am_host`, which `acpipci_attach` sets (the C writes `pc_intr_v` and the members
//!   into the chipset at attach time). Before that, and on `acpipci_dummy_chipset` (whose
//!   interrupt members the C leaves NULL and which `acpipci_attach` leaves alone here), they
//!   find no bridge: no mapping, no handle, no translation.
//! - The bridge's windows (`struct acpipci_trans`) are kept by the window's chipset
//!   (`AcpipciHost`), in the C's list order (the last `_CRS` window first); a BAR is
//!   translated by the chipset (`PciChipset::translate`, the C's `acpipci_bs_map` and
//!   `acpipci_bs_mmap` overrides) and mapped on acpi0's memory space, which is the C's
//!   `at_iot`. The MCFG windows are leaked boxes, never freed, as the C's `malloc`s.
//! - The probe hook offers each function its legacy tags (`pci_legacy_offer`: acpi0's
//!   memory space for `pa_iot` and `pa_memt`, and the SMMU's DMA tag or else the incoming
//!   one, the bridge's function's behind a ppb(4) and acpi0's on the host's own bus), on
//!   every path, where the C only writes `pa_dmat` when an SMMU maps the function.
//! - `acpipci_intr_string` returns its text by value (the C's static buffer).
//! - The IORT is read in bounds through `acpiiort.rs`'s helpers; a node or mapping past the
//!   table ends the walk as "not found".
//!
//! ## Redesign
//! N7.5d (the flip of PCI): an MCFG window is the kernel's `PciChipset`
//! (`kernel::dev::pci::pcivar`), so the kernel's pci(4) attaches on the bridge.
//! - LZ kept the C's `struct machine_pci_chipset`, a table of function pointers with two
//!   `void *` cookies (`pc_conf_v`, the window, and `pc_intr_v`, the bridge), and found
//!   them again with `mcfg_of` and `softc_of`. The table becomes the trait implemented on
//!   the window itself (`impl PciChipset for AcpipciMcfg`): the free functions keep their
//!   C names and take `&AcpipciMcfg`, and the bridge is the window's `am_sc`, set once by
//!   the attach (an `AtomicPtr`, Release after `am_host`).
//! - LZ's softc kept the bridge's bus spaces and the translation lists (`acpipci_trans`
//!   linked by `acpipci_trans_push`) behind the overridden `bs_map` and `bs_mmap` of a
//!   copied bus space tag. The windows are now two `Vec<AcpipciTrans>` of the window's
//!   `AcpipciHost` (set once), the chipset translates a BAR (`PciChipset::translate`) and
//!   `bsd`'s PCI edge maps the CPU address on acpi0's memory space: no copied tag.
//! - The interrupt cookie `AcpipciIntrHandle` goes: an INTx is established on the CPU the
//!   kernel names through `acpi_intr_establish_cpu`, an MSI through the controller's
//!   `establish_msi` and the doorbell's map, and the kernel's `PciEstablished` owns both.
//! - The probe hook offers each function its legacy tags (`pci_legacy_offer`), starting
//!   from the incoming tag (`pci_legacy_dmat`) as the C's `pa->pa_dmat` does.
//! - `acpipci_dummy_conf_write` is the window's early return when it has no mapping.
//! - Left for N7.11b (`lineage.toml`, `unsafe_left`): the window list (`am_list`, and with
//!   it `unsafe impl Sync`), `am_sc`'s and `sc_acpi`'s pointers, the softc's zero-bits
//!   `Softc` impl and its name buffers, the attach's `aux` and softc casts, and the window's
//!   `bus_space_map`; they go with the IORT registry and the ACPI device move.

use core::cell::{Cell, RefCell, UnsafeCell};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use alloc::boxed::Box;
use alloc::vec::Vec;
use hal::mem::pool::AnyArc;
use hal::sync::once::OnceStatic;
use kernel::base::extent::{EX_FILLED, EX_WAITOK, Extent, ExtentHandle};
use kernel::dev::arm64::intr::{self as core_intr, IcRef};
use kernel::dev::arm64::pci_machdep::{
    _pci_intr_map_msi, _pci_intr_map_msivec, _pci_intr_map_msix, pci_msi_enable, pci_msix_enable,
};
use kernel::dev::bus_dma::{DmaMap, MapReq};
use kernel::dev::device::DevRef;
use kernel::dev::intr::IntrHandler;
use kernel::dev::pci::pci::{PCI_NDOMAINS, pci_requester_id};
use kernel::dev::pci::pcivar::{
    PCI_FLAGS_MSI_ENABLED, PCI_FLAGS_MSIVEC_ENABLED, PciArgs, PciBusArgs, PciChipset,
    PciEstablished, PciIntr, PciIntrKind, PciSpace, Pcitag,
};
use kernel::dev::pci::ppbreg::ppb_interrupt_swizzle;

use crate::arch::arm64::arm64::acpi_machdep::acpi_intr_establish_cpu;
use crate::arch::arm64::dev::acpiiort::{
    acpiiort_smmu_map, acpiiort_smmu_reserve_region, acpiiort_table, iort_mapping, iort_read,
};
use crate::dev::acpi::acpi::{acpi_find_pci, acpi_getsta, acpi_matchhids};
use crate::dev::acpi::acpidev::STA_PRESENT;
use crate::dev::acpi::acpireg::{
    ACPI_IORT_ITS, ACPI_IORT_MAPPING_SINGLE, ACPI_IORT_ROOT_COMPLEX, ACPI_IORT_SMMU,
    ACPI_IORT_SMMU_V3, AcpiIort, AcpiIortItsNode, AcpiIortNode, AcpiIortRcNode, acpi_adr_pcidev,
    acpi_adr_pcifun,
};
use crate::dev::acpi::acpivar::{AcpiAttachArgs, AcpiSoftc, acpi_softc};
use crate::dev::acpi::amltypes::{
    AML_OBJTYPE_DEVICE, AML_OBJTYPE_INTEGER, AML_OBJTYPE_NAMEREF, AML_OBJTYPE_OBJREF,
    AML_OBJTYPE_PACKAGE, AmlNodeRef, AmlValue, AmlValueRef,
};
use crate::dev::acpi::dsdt::{
    AcpiResource, LR_DWORD, LR_EXTIRQ, LR_MEM32FIXED, LR_MEMORY_TTP, LR_QWORD, LR_TYPE_BUS,
    LR_TYPE_IO, LR_TYPE_MEMORY, LR_WORD, SR_IRQ, aml_crstype, aml_evalinteger, aml_evalname,
    aml_getname, aml_parse_resource, aml_searchrel, cstr,
};
use crate::dev::pci::pci_native::{PciIntrStr, PciLegacyTags, pci_legacy_dmat, pci_legacy_offer};
use crate::dev::pci::pcidevs::{PCI_PRODUCT_QUALCOMM_SC8280XP_PCIE, PCI_VENDOR_QUALCOMM};
use crate::dev::pci::pcireg::{PCI_ID_REG, PCIE_CONFIG_SPACE_SIZE, pci_product, pci_vendor};
use crate::dev::pci::pcivar::Pcireg;
use crate::kassert;
use crate::kern::subr_autoconf::config_found_typed;
use crate::kern::subr_prf::{Str, panic, printf, snprintf};
use crate::machine::bus::{
    BusAddr, BusDmaTag, BusSize, BusSpaceHandle, BusSpaceTag, bus_space_map, bus_space_read_4,
    bus_space_write_4,
};
use crate::sys::device::{CfMatch, Cfattach, Cfdriver, DV_DULL, Device, Softc};
use crate::sys::errno::Errno;
use crate::sys::malloc::M_DEVBUF;
use crate::sys::queue::{SlistEntry, SlistHead};
use crate::sys::types::Paddr;

/// `struct acpipci_mcfg`: an MCFG window, the configuration space of a segment's buses,
/// and the chipset of its buses (the C's `am_pc`, here the window itself).
pub struct AcpipciMcfg {
    /// `am_list`: link in `acpipci_mcfgs`.
    pub am_list: SlistEntry<AcpipciMcfg>,
    /// `am_segment`.
    pub am_segment: u16,
    /// `am_min_bus`.
    pub am_min_bus: u8,
    /// `am_max_bus`.
    pub am_max_bus: u8,
    /// `am_iot` and `am_ioh`: the window, mapped; `None` for `acpipci_dummy_chipset`, whose
    /// configuration space reads all ones.
    pub am_window: Option<(BusSpaceTag, BusSpaceHandle)>,
    /// The host bridge that attached on this window (the C's `pc_intr_v`), set once by
    /// `acpipci_attach` (a Release store after `am_host`; read with Acquire).
    pub am_sc: AtomicPtr<AcpipciSoftc>,
    /// The bridge's windows and tags, set once by `acpipci_attach` with `am_sc`.
    pub am_host: OnceStatic<AcpipciHost>,
    /// Scaffolding (docs/SCAFFOLDING.md): the chipset's legacy slot, unused (the probe hook
    /// offers each function its tags itself).
    am_legacy: OnceStatic<AnyArc>,
}

// SAFETY: `Sync` is what a `&'static dyn PciChipset` and the `static` dummy need. The one
// member that is not `Sync` by itself is `am_list`, the `SlistEntry` link of
// `ACPIPCI_MCFGS`: its `Cell` is written only by `pci_mcfg_init`'s `insert_head`, while the
// window is new and reachable from no other CPU (it is linked during acpi0's attach, under
// the kernel lock, before any bus of the segment exists, and a window is never unlinked),
// and afterwards only read, by `acpipci_lookup_segment`'s walk. No `&AcpipciMcfg` shared
// with another thread can therefore observe a write to it. Every other member is `Sync`
// (`am_sc` an `AtomicPtr`, `am_host` and `am_legacy` `OnceStatic`s, the rest plain data).
// N7.11b replaces the list with a set-once `Mutexed<Vec<..>>` and drops this impl.
unsafe impl Sync for AcpipciMcfg {}

crate::queue_adapter!(
    /// `SLIST_HEAD(, acpipci_mcfg)`: through `am_list`.
    pub AcpipciMcfgList: AcpipciMcfg, am_list => SlistEntry<AcpipciMcfg>
);

/// `struct acpipci_trans`: a window of the bridge and the offset the CPU sees it at (the
/// C's `at_iot`, the parent's bus space, is `AcpipciHost::iot`).
#[derive(Clone, Copy)]
pub struct AcpipciTrans {
    /// `at_base`: the window on the PCI bus.
    pub at_base: BusAddr,
    /// `at_size`.
    pub at_size: BusSize,
    /// `at_offset`: `_TRA`, added for the CPU's address.
    pub at_offset: BusSize,
}

/// What the window's chipset keeps of its host bridge: the C's `sc_io_trans`,
/// `sc_mem_trans` (in `_CRS` order; the C's lists, and the walks here, run last first),
/// acpi0's memory space (`sc_iot`, every window's `at_iot`) and its DMA tag.
pub struct AcpipciHost {
    /// `sc_io_trans`.
    io_trans: Vec<AcpipciTrans>,
    /// `sc_mem_trans`.
    mem_trans: Vec<AcpipciTrans>,
    /// `sc_iot`.
    iot: BusSpaceTag,
    /// `aaa_dmat`: the bus's DMA tag.
    dmat: BusDmaTag,
}

/// `struct acpipci_softc`.
#[repr(C)]
pub struct AcpipciSoftc {
    /// `sc_dev`.
    pub sc_dev: Device,
    /// `sc_acpi`: acpi0.
    pub sc_acpi: Cell<*const AcpiSoftc>,
    /// `sc_node`: the host bridge's node.
    pub sc_node: RefCell<Option<AmlNodeRef>>,
    /// `sc_iot`: acpi0's memory space.
    pub sc_iot: Cell<Option<BusSpaceTag>>,
    /// `sc_busex_name[32]`, written once by the attach.
    pub sc_busex_name: UnsafeCell<[u8; 32]>,
    /// `sc_ioex_name[32]`.
    pub sc_ioex_name: UnsafeCell<[u8; 32]>,
    /// `sc_memex_name[32]`.
    pub sc_memex_name: UnsafeCell<[u8; 32]>,
    /// `sc_bus`.
    pub sc_bus: Cell<i32>,
    /// `sc_seg`.
    pub sc_seg: Cell<u32>,
    /// `sc_msi_ic`: the first controller that establishes MSIs (`None`: the C's NULL), a
    /// registration of the kernel's registry, never freed.
    pub sc_msi_ic: Cell<Option<IcRef>>,
}

impl AcpipciSoftc {
    /// acpi0, set by the attach.
    fn acpi(&self) -> Option<&'static AcpiSoftc> {
        // SAFETY: set by `acpipci_attach` to acpi0's softc, which is never freed.
        unsafe { self.sc_acpi.get().as_ref() }
    }

    /// One of the extent names, formatted once into its buffer.
    fn exname(
        cell: &'static UnsafeCell<[u8; 32]>,
        args: core::fmt::Arguments<'_>,
    ) -> &'static [u8] {
        // SAFETY: the attach formats each name once, before the extent that keeps it exists;
        // nothing writes it afterwards.
        let buf = unsafe { &mut *cell.get() };
        let n = snprintf(buf, args).min(buf.len() - 1);
        &buf[..n]
    }
}

// SAFETY: `#[repr(C)]` with the device first; the other members are `Cell`s of null
// pointers, `None` (`sc_msi_ic`'s `Option<&IcReg>` among them, whose `None` is the null
// pointer) and 0, an unborrowed `RefCell` of `None` and zeroed byte arrays: all valid as
// zero bits.
unsafe impl Softc for AcpipciSoftc {}

/// `acpipci_ca`.
pub static ACPIPCI_CA: Cfattach = Cfattach {
    ca_devsize: size_of::<AcpipciSoftc>(),
    ca_match: Some(acpipci_match),
    ca_attach: acpipci_attach,
    ca_detach: None,
    ca_activate: None,
};

/// `acpipci_cd`.
pub static ACPIPCI_CD: Cfdriver = Cfdriver::new(b"acpipci", DV_DULL, 0);

/// `acpipci_hids[]`.
pub const ACPIPCI_HIDS: [&str; 1] = ["PNP0A08"];

/// `acpipci_mcfgs`, behind a wrapper that can be a `static`.
pub struct AcpipciMcfgs(SlistHead<AcpipciMcfgList>);

// SAFETY: `pci_mcfg_init` inserts while acpi0 attaches its table devices (kernel lock,
// autoconfiguration); the list is only read afterwards, as the C's unlocked list.
unsafe impl Sync for AcpipciMcfgs {}

/// `acpipci_mcfgs`.
pub static ACPIPCI_MCFGS: AcpipciMcfgs = AcpipciMcfgs(SlistHead::new());

/// `acpipci_dummy_chipset`: the chipset of a segment no MCFG window covers; every
/// configuration read gives all ones.
pub static ACPIPCI_DUMMY_CHIPSET: AcpipciMcfg = AcpipciMcfg {
    am_list: SlistEntry::new(),
    am_segment: 0,
    am_min_bus: 0,
    am_max_bus: 0,
    am_window: None,
    am_sc: AtomicPtr::new(ptr::null_mut()),
    am_host: OnceStatic::new(),
    am_legacy: OnceStatic::new(),
};

impl AcpipciMcfg {
    /// The host bridge that attached on the window (the C's `pc_intr_v`), once attached.
    fn softc(&self) -> Option<&'static AcpipciSoftc> {
        // SAFETY: `am_sc` is null or the softc of the bridge that attached on the window
        // (`acpipci_attach`'s Release store, which this Acquire load pairs with), a softc
        // never freed (acpipci has no detach) and only read through `&`.
        unsafe { self.am_sc.load(Ordering::Acquire).as_ref() }
    }
}

/// The IORT node at `offset`, as the pointer `acpiiort_smmu_map` compares.
fn iort_node_ptr(iort: &[u8], offset: usize) -> *const AcpiIortNode {
    iort[offset..].as_ptr().cast()
}

/// `acpipci_match(parent, match, aux)`.
pub fn acpipci_match(_parent: Option<&Device>, _match: &CfMatch, aux: *mut c_void) -> i32 {
    // SAFETY: acpi0 hands its children `struct acpi_attach_args`.
    let aaa = unsafe { &*aux.cast_const().cast::<AcpiAttachArgs>() };

    acpi_matchhids(aaa, &ACPIPCI_HIDS, "acpipci")
}

/// What `acpipci_parse_resources` fills from the bridge's `_CRS`: the extents it frees
/// windows in and the translations it records (the C's softc members of the same names).
struct AcpipciCrs {
    /// `sc_busex`.
    busex: Option<ExtentHandle>,
    /// `sc_ioex`.
    ioex: Option<ExtentHandle>,
    /// `sc_memex`.
    memex: Option<ExtentHandle>,
    /// `sc_io_trans`, in `_CRS` order.
    io_trans: Vec<AcpipciTrans>,
    /// `sc_mem_trans`, in `_CRS` order.
    mem_trans: Vec<AcpipciTrans>,
}

/// `acpipci_attach(parent, self, aux)`.
pub fn acpipci_attach(parent: Option<&Device>, self_: &Device, aux: *mut c_void) {
    // SAFETY: as in `acpipci_match`.
    let aaa = unsafe { &*aux.cast_const().cast::<AcpiAttachArgs>() };
    // SAFETY: `acpipci_ca` made the device, as an `AcpipciSoftc`; never detached, so the
    // softc lives as long as the kernel.
    let sc: &'static AcpipciSoftc = unsafe { &*ptr::from_ref(self_.softc::<AcpipciSoftc>()) };
    let mut bbn: i64 = 0;
    let mut seg: i64 = 0;

    let Some(parent) = parent else {
        return;
    };
    // SAFETY: acpipci attaches at acpi0, whose softc is an `AcpiSoftc`.
    let acpi: &'static AcpiSoftc = unsafe { &*ptr::from_ref(parent.softc::<AcpiSoftc>()) };
    sc.sc_acpi.set(ptr::from_ref(acpi));
    *sc.sc_node.borrow_mut() = aaa.aaa_node.clone();
    let Some(node) = aaa.aaa_node.clone() else {
        return;
    };
    printf(format_args!(" {}", Str(cstr(&node.name))));

    let res = AmlValue::new();
    if aml_evalname(Some(acpi), Some(&node), b"_CRS", &[], Some(&res)) != 0 {
        printf(format_args!(": can't find resources\n"));
        return;
    }

    aml_evalinteger(Some(acpi), Some(&node), b"_BBN", &[], &mut bbn);
    sc.sc_bus.set(bbn as i32);

    aml_evalinteger(Some(acpi), Some(&node), b"_SEG", &[], &mut seg);
    sc.sc_seg.set(seg as u32);

    let Some(iot) = aaa.aaa_memt else {
        printf(format_args!(": no memory space\n"));
        return;
    };
    sc.sc_iot.set(Some(iot));

    printf(format_args!("\n"));

    // Create extents for our address spaces.
    let xname = sc.sc_dev.xname();
    let busex_name = AcpipciSoftc::exname(&sc.sc_busex_name, format_args!("{} pcibus", xname));
    let ioex_name = AcpipciSoftc::exname(&sc.sc_ioex_name, format_args!("{} pciio", xname));
    let memex_name = AcpipciSoftc::exname(&sc.sc_memex_name, format_args!("{} pcimem", xname));
    let mut crs = AcpipciCrs {
        busex: Extent::create_shared(busex_name, 0, 255, M_DEVBUF, EX_WAITOK | EX_FILLED),
        ioex: Extent::create_shared(ioex_name, 0, 0xffff_ffff, M_DEVBUF, EX_WAITOK | EX_FILLED),
        memex: Extent::create_shared(memex_name, 0, u64::MAX, M_DEVBUF, EX_WAITOK | EX_FILLED),
        io_trans: Vec::new(),
        mem_trans: Vec::new(),
    };

    aml_parse_resource(&res, &mut |i, r| {
        acpipci_parse_resources(i, r, sc, &mut crs)
    });

    let Some(dmat) = aaa.aaa_dmat else {
        panic(format_args!("acpipci_attach: no DMA tag"));
    };

    sc.sc_msi_ic
        .set(core_intr::controllers().find(|ic| ic.ops().has_msi()));

    let am = acpipci_lookup_segment(sc.sc_seg.get() as i32, sc.sc_bus.get());
    if am.am_window.is_some() {
        kassert!(am.am_sc.load(Ordering::Relaxed).is_null());
        // pc_probe_device_hook, pc_intr_v and the interrupt members: see the deviations.
        let _ = am.am_host.set(AcpipciHost {
            io_trans: crs.io_trans,
            mem_trans: crs.mem_trans,
            iot,
            dmat,
        });
        am.am_sc
            .store(ptr::from_ref(sc).cast_mut(), Ordering::Release);
    }

    let mut pba = PciBusArgs {
        busname: b"pci",
        dmat: None,
        pc: am,
        flags: 0,
        ioex: crs.ioex,
        memex: crs.memex.clone(),
        pmemex: crs.memex,
        busex: crs.busex,
        domain: PCI_NDOMAINS.fetch_add(1, Ordering::Relaxed),
        bus: sc.sc_bus.get() as u32,
        bridge: None,
        intrswiz: 0,
        intrtag: Pcitag(0),
    };
    if sc.sc_msi_ic.get().is_some() {
        pba.flags |= PCI_FLAGS_MSI_ENABLED;
        pba.flags |= PCI_FLAGS_MSIVEC_ENABLED;
    }

    let _ = config_found_typed(self_, &pba, None);
}

/// `acpipci_parse_resources(crsidx, crs, arg)`: one window of the bridge's `_CRS`, freed in
/// its extent and recorded with its translation.
fn acpipci_parse_resources(
    _crsidx: i32,
    crs: &AcpiResource<'_>,
    sc: &AcpipciSoftc,
    out: &mut AcpipciCrs,
) -> i32 {
    let typ = aml_crstype(crs);
    let (restype, tflags, min, len, tra): (u8, u8, u64, u64, u64) = match typ {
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
        // The C leaves `len` at 0 for the other descriptors.
        _ => (0xff, 0, 0, 0, 0),
    };

    if len == 0 {
        return 0;
    }

    let window = AcpipciTrans {
        at_base: min as BusAddr,
        at_size: len as BusSize,
        at_offset: tra as BusSize,
    };

    // The C ignores extent_free's answer.
    match restype {
        LR_TYPE_MEMORY => {
            if tflags & LR_MEMORY_TTP != 0 {
                return 0;
            }
            if let Some(ex) = &out.memex {
                let _ = ex.free(min, len, EX_WAITOK);
            }
            out.mem_trans.push(window);
        }
        LR_TYPE_IO => {
            // Don't check _TTP as various firmwares don't set it, even though they should!!
            if let Some(ex) = &out.ioex {
                let _ = ex.free(min, len, EX_WAITOK);
            }
            out.io_trans.push(window);
        }
        LR_TYPE_BUS => {
            if let Some(ex) = &out.busex {
                let _ = ex.free(min, len, EX_WAITOK);
            }
            // Let _CRS minimum bus number override _BBN.
            sc.sc_bus.set(min as i32);
        }
        _ => {}
    }

    0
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

/// Whether `tag` addresses a bus the window covers.
fn acpipci_tag_in_window(am: &AcpipciMcfg, tag: Pcitag) -> bool {
    tag.0 >= u64::from(am.am_min_bus) << 20 && tag.0 < (u64::from(am.am_max_bus) + 1) << 20
}

/// `acpipci_conf_read`: all ones outside the window's buses (and on the dummy chipset,
/// `acpipci_dummy_conf_read`).
pub fn acpipci_conf_read(am: &AcpipciMcfg, tag: Pcitag, reg: i32) -> Pcireg {
    let Some((iot, ioh)) = am.am_window else {
        return acpipci_dummy_conf_read();
    };

    if !acpipci_tag_in_window(am, tag) {
        return 0xffff_ffff;
    }

    bus_space_read_4(iot, ioh, (tag.0 | reg as u64) as usize)
}

/// `acpipci_conf_write`: nothing outside the window's buses (nor on the dummy chipset,
/// `acpipci_dummy_conf_write`).
pub fn acpipci_conf_write(am: &AcpipciMcfg, tag: Pcitag, reg: i32, data: Pcireg) {
    let Some((iot, ioh)) = am.am_window else {
        return;
    };

    if !acpipci_tag_in_window(am, tag) {
        return;
    }

    bus_space_write_4(iot, ioh, (tag.0 | reg as u64) as usize, data);
}

/// `acpipci_probe_device_hook(v, pa)`: the function's DMA through the SMMU its requester ID
/// maps to in the IORT, with the bridge's windows reserved there; then the function's
/// legacy tags offered (see the deviations).
pub fn acpipci_probe_device_hook(am: &AcpipciMcfg, pa: &mut PciArgs) -> bool {
    let Some(host) = am.am_host.get() else {
        return false;
    };
    // The C's incoming `pa->pa_dmat`: behind a ppb(4) the bridge's (perhaps an SMMU's).
    let up = pci_legacy_dmat(pa).unwrap_or(host.dmat);
    let dmat = acpipci_iort_dmat(am, host, pa, up).unwrap_or(up);
    pci_legacy_offer(
        pa,
        PciLegacyTags {
            iot: host.iot,
            memt: host.iot,
            dmat,
        },
        ptr::from_ref(dmat).addr(),
    );

    false
}

/// The C's probe hook proper: the SMMU's tag of the function `pa` describes, mapped from
/// `up` (the incoming `pa_dmat`), its windows reserved in that SMMU; `None` when no SMMU
/// maps it (no IORT, no root complex for the segment, no mapping of its requester ID, or an
/// output that is no SMMU), where `pa_dmat` stays `up`.
fn acpipci_iort_dmat(
    am: &AcpipciMcfg,
    host: &AcpipciHost,
    pa: &PciArgs,
    up: BusDmaTag,
) -> Option<BusDmaTag> {
    let mut rid = u32::from(pci_requester_id(pa.pc, pa.tag));

    // Look for IORT table.
    let iort = acpi_softc().and_then(acpiiort_table)?;
    let hdr = iort_read::<AcpiIort>(iort, 0)?;

    // Find our root complex.
    let mut offset = hdr.offset as usize;
    let mut found = None;
    for _ in 0..hdr.number_of_nodes {
        let node = iort_read::<AcpiIortNode>(iort, offset)?;
        if node.r#type == ACPI_IORT_ROOT_COMPLEX
            && let Some(rc) = iort_read::<AcpiIortRcNode>(iort, offset + size_of::<AcpiIortNode>())
            && rc.segment == u32::from(am.am_segment)
        {
            found = Some((offset, node));
            break;
        }
        offset += usize::from(node.length);
    }

    // No RC found? Weird.
    let (noffset, node) = found?;

    // Find our output base towards SMMU.
    let mut out = None;
    for i in 0..node.number_of_mappings as usize {
        let map = iort_mapping(iort, noffset, &node, i)?;

        if map.flags & ACPI_IORT_MAPPING_SINGLE != 0 {
            rid = map.output_base;
            out = Some(map.output_reference);
            break;
        }

        // Mapping encodes number of IDs in the range minus one.
        if map.input_base <= rid && rid <= map.input_base.wrapping_add(map.number_of_ids) {
            rid = map.output_base.wrapping_add(rid - map.input_base);
            out = Some(map.output_reference);
            break;
        }
    }

    // No mapping found? Even weirder.
    let offset = out? as usize;
    let node = iort_read::<AcpiIortNode>(iort, offset)?;
    if node.r#type != ACPI_IORT_SMMU && node.r#type != ACPI_IORT_SMMU_V3 {
        return None;
    }
    let np = iort_node_ptr(iort, offset);
    let dmat = acpiiort_smmu_map(np, rid, Some(up)).unwrap_or(up);
    for t in host
        .io_trans
        .iter()
        .rev()
        .chain(host.mem_trans.iter().rev())
    {
        acpiiort_smmu_reserve_region(np, rid, t.at_base, t.at_size);
    }
    Some(dmat)
}

/// `acpipci_intr_swizzle(pa, ihp)`: the bridge's handle for the swizzled pin.
pub fn acpipci_intr_swizzle(am: &AcpipciMcfg, pa: &PciArgs) -> Option<PciIntr> {
    let bridge = pa.bridge?;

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
pub fn acpipci_getirq(_crsidx: i32, crs: &AcpiResource<'_>, irq: &mut i32) -> i32 {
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
/// names; -1 for none.
pub fn acpipci_intr_link(sc: &AcpipciSoftc, node: &AmlNodeRef, val: &AmlValueRef) -> i32 {
    let Some(acpi) = sc.acpi() else {
        return -1;
    };
    let mut val = val.clone();

    if val.r#type() == AML_OBJTYPE_NAMEREF {
        let name = val
            .v_nameref()
            .map(|p| aml_getname(p.tail()))
            .unwrap_or_default();
        if let Some(n) = aml_searchrel(Some(node), &name)
            && let Some(v) = n.value()
        {
            val = v;
        }
    }
    if val.r#type() == AML_OBJTYPE_OBJREF
        && let Some(r) = val.v_objref().and_then(|o| o.r#ref)
    {
        val = r;
    }
    if val.r#type() != AML_OBJTYPE_DEVICE {
        return -1;
    }
    let Some(dev) = val.node() else {
        return -1;
    };

    let sta = acpi_getsta(acpi, Some(&dev));
    if sta & i64::from(STA_PRESENT) == 0 {
        return -1;
    }

    let res = AmlValue::new();
    if aml_evalname(Some(acpi), Some(&dev), b"_CRS", &[], Some(&res)) != 0 {
        return -1;
    }
    let mut irq = -1;
    aml_parse_resource(&res, &mut |i, crs| acpipci_getirq(i, crs, &mut irq));

    irq
}

/// `acpipci_intr_map(pa, ihp)`: the INTx line from the `_PRT` of the bridge above the
/// function (or of the host bridge), or the swizzle when there is none.
pub fn acpipci_intr_map(am: &AcpipciMcfg, pa: &PciArgs) -> Option<PciIntr> {
    let sc = am.softc()?;
    let acpi = sc.acpi()?;
    let mut node = sc.sc_node.borrow().clone()?;

    // If we're behind a bridge, we need to look for a _PRT for it. If we don't find a
    // _PRT, we need to swizzle. If we're not behind a bridge we need to look for a _PRT on
    // the host bridge node itself.
    if let Some(bridge) = pa.bridge {
        match acpi_find_pci(pa.pc, bridge.tag.0) {
            Some(n) => node = n,
            None => return acpipci_intr_swizzle(am, pa),
        }
    }

    let res = AmlValue::new();
    if aml_evalname(Some(acpi), Some(&node), b"_PRT", &[], Some(&res)) != 0 {
        return acpipci_intr_swizzle(am, pa);
    }

    if res.r#type() != AML_OBJTYPE_PACKAGE {
        return None;
    }

    for i in 0..res.length().max(0) as usize {
        let Some(val) = res.v_package(i) else {
            continue;
        };

        if val.r#type() != AML_OBJTYPE_PACKAGE {
            continue;
        }
        if val.length() != 4 {
            continue;
        }
        let elem = |j: usize| val.v_package(j);
        let (Some(e0), Some(e1), Some(e2), Some(e3)) = (elem(0), elem(1), elem(2), elem(3)) else {
            continue;
        };
        if e0.r#type() != AML_OBJTYPE_INTEGER
            || e1.r#type() != AML_OBJTYPE_INTEGER
            || e3.r#type() != AML_OBJTYPE_INTEGER
        {
            continue;
        }

        let addr = e0.v_integer() as u64;
        let pin = e1.v_integer() as u64;
        if u32::from(acpi_adr_pcidev(addr)) != pa.device
            || acpi_adr_pcifun(addr) != 0xffff
            || pin != u64::from(pa.intrpin).wrapping_sub(1)
        {
            continue;
        }

        let (source, index): (u64, u64) = if e2.r#type() == AML_OBJTYPE_INTEGER {
            (e2.v_integer() as u64, e3.v_integer() as u64)
        } else {
            (0, acpipci_intr_link(sc, &node, &e2) as i64 as u64)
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
    let sc = am.softc()?;

    kassert!(ih.kind != PciIntrKind::None);

    if ih.kind != PciIntrKind::Intx {
        let mut ic: IcRef = sc.sc_msi_ic.get()?;
        let mut addr: u64 = 0;

        // Map Requester ID through IORT to get sideband data.
        let mut data = u64::from(acpipci_iort_map_msi(am, ih.tag, &mut ic));
        let cookie = ic.establish_msi(&mut addr, &mut data, level, cpu, h, name)?;

        let Some(map) = acpipci_msi_doorbell(am, &ih, addr, data as u32) else {
            core_intr::arm_intr_disestablish_fdt(cookie);
            return None;
        };
        Some(PciEstablished::new(cookie, Some(map)))
    } else {
        if cpu.is_some_and(|n| !kernel::dev::arm64::cpu::is_primary(n)) {
            return None;
        }
        let cookie = acpi_intr_establish_cpu(ih.pin as i32, 0, level, None, h, name)?;
        Some(PciEstablished::new(cookie, None))
    }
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
    let dmat = ih.dmat?;
    let req = MapReq {
        size: size_of::<u32>(),
        nsegments: 1,
        maxsegsz: size_of::<u32>(),
        ..MapReq::default()
    };
    let mut map = dmat.map_create(&req).ok()?;
    let seg = hal::dev::dma::DmaSeg {
        addr,
        len: size_of::<u32>(),
    };
    let mut segs = [hal::dev::dma::DmaSeg::default()];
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
    core_intr::arm_intr_disestablish_fdt(ih);
    if let Some(mut map) = map {
        map.unload();
    }
}

/// The translation of `addr` through a window list, walked as the C's (last window
/// first); `acpipci_bs_map`'s and `acpipci_bs_mmap`'s lookup.
fn acpipci_trans_find(list: &[AcpipciTrans], addr: BusAddr) -> Option<&AcpipciTrans> {
    list.iter()
        .rev()
        .find(|t| addr >= t.at_base && addr < t.at_base + t.at_size)
}

/// `pci_mcfg_init(iot, addr, segment, min_bus, max_bus)`: maps the ECAM window of a segment
/// the MCFG table describes and makes its chipset (`acpimcfg`).
pub fn pci_mcfg_init(iot: BusSpaceTag, addr: BusAddr, segment: i32, min_bus: i32, max_bus: i32) {
    // SAFETY: the firmware's MCFG window, which only this chipset drives.
    let Ok(ioh) = (unsafe { bus_space_map(iot, addr, ((max_bus + 1) as usize) << 20, 0) }) else {
        panic(format_args!("pci_mcfg_init: can't map config space"));
    };

    let am: &'static AcpipciMcfg = Box::leak(Box::new(AcpipciMcfg {
        am_list: SlistEntry::new(),
        am_segment: segment as u16,
        am_min_bus: min_bus as u8,
        am_max_bus: max_bus as u8,
        am_window: Some((iot, ioh)),
        am_sc: AtomicPtr::new(ptr::null_mut()),
        am_host: OnceStatic::new(),
        am_legacy: OnceStatic::new(),
    }));
    // SAFETY: a new window, in no list, leaked for good.
    unsafe { ACPIPCI_MCFGS.0.insert_head(am) };
}

/// `acpipci_dummy_conf_read`: all ones.
pub fn acpipci_dummy_conf_read() -> Pcireg {
    0xffff_ffff
}

/// The MCFG window covering `bus` of `segment`, or `acpipci_dummy_chipset`.
fn acpipci_lookup_segment(segment: i32, bus: i32) -> &'static AcpipciMcfg {
    for am in ACPIPCI_MCFGS.0.iter() {
        if segment == i32::from(am.am_segment)
            && bus >= i32::from(am.am_min_bus)
            && bus <= i32::from(am.am_max_bus)
        {
            return am;
        }
    }

    &ACPIPCI_DUMMY_CHIPSET
}

/// `pci_lookup_segment(segment, bus)`: the chipset of the MCFG window covering `bus` of
/// `segment`, or `acpipci_dummy_chipset`; never `None` on arm64.
pub fn pci_lookup_segment(segment: i32, bus: i32) -> Option<&'static dyn PciChipset> {
    Some(acpipci_lookup_segment(segment, bus))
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

    /// `acpipci_bs_map`'s translation (and `acpipci_bs_mmap`'s): the window of the bridge
    /// that holds `addr` plus its `_TRA` offset, on acpi0's memory space (`at_iot`, which
    /// maps the CPU's address as it is); `ENXIO` when no window holds it, or before the
    /// bridge attached.
    fn translate(&self, space: PciSpace, addr: u64, _size: u64) -> Result<Paddr, Errno> {
        let host = self.am_host.get().ok_or(Errno::ENXIO)?;
        let list = match space {
            PciSpace::Io => &host.io_trans,
            PciSpace::Mem => &host.mem_trans,
        };
        let at = acpipci_trans_find(list, addr as BusAddr).ok_or(Errno::ENXIO)?;
        Ok(Paddr::new(addr as BusAddr + at.at_offset))
    }

    fn legacy(&self) -> &OnceStatic<AnyArc> {
        &self.am_legacy
    }
}

// IORT support.

/// `acpipci_iort_map_node(iort, node, id, ic)`: follows the node's mapping of `id`.
pub fn acpipci_iort_map_node(iort: &[u8], offset: usize, id: u32, ic: &mut IcRef) -> u32 {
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
/// group picks the controller with its ID.
pub fn acpipci_iort_map(iort: &[u8], offset: usize, id: u32, ic: &mut IcRef) -> u32 {
    let Some(node) = iort_read::<AcpiIortNode>(iort, offset) else {
        return id;
    };

    match node.r#type {
        ACPI_IORT_ITS => {
            let itsn_at = offset + size_of::<AcpiIortNode>();
            let Some(itsn) = iort_read::<AcpiIortItsNode>(iort, itsn_at) else {
                return id;
            };
            for icl in core_intr::controllers() {
                for i in 0..itsn.number_of_itss as usize {
                    let Some(its_id) =
                        iort_read::<u32>(iort, itsn_at + size_of::<AcpiIortItsNode>() + 4 * i)
                    else {
                        break;
                    };
                    if icl.ops().has_msi() && icl.gic_its_id() == its_id {
                        *ic = icl;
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
    let Some(sc) = am.softc() else {
        return rid;
    };

    // Look for IORT table.
    let Some(iort) = sc.acpi().and_then(acpiiort_table) else {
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
            && let Some(rc) = iort_read::<AcpiIortRcNode>(iort, offset + size_of::<AcpiIortNode>())
            && rc.segment == sc.sc_seg.get()
        {
            return acpipci_iort_map_node(iort, offset, rid, ic);
        }
        offset += usize::from(node.length);
    }

    rid
}
/* </CODE> */

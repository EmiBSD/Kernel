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
//! acpipci(4): the PCI host bridges that ACPI describes, amd64's.
//!
//! Upstream: sys/arch/amd64/pci/acpipci.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/pci/acpipci.rs@e8249449d905
//!
//! acpi0 attaches one for each bridge: it tells the firmware what the kernel supports (`_OSC`) and
//! reads the addresses and the buses that go through the bridge (`_CRS`). Their buses attach later,
//! at mainbus0, once every processor has ([`acpipci_attach_busses`]).
//!
//! ## Deviations
//! - A range of `_CRS` is given to an extent as far as the extent has it, and one of buses may
//!   overlap another (OPENBSD_BUGS 1603).
//! - A bridge whose first bus is not a number from 0 to 255 has no bus attached (OPENBSD_BUGS 1604).
//! - The configuration space of a segment other than the first is not there (`pci_machdep`).
//! - `acpipci_domain_to_seg`, which only acpidmar(4) asks, comes with it (N10.6.14): the softc keeps
//!   the segment and the domain for it.
//!
//! ## Redesign
//! - The softc's fields that the attach writes are one value, [`Host`], written once.
//! - Whether a bus may use messages is a function of what is read ([`msi_allowed`]).

use crate::base::extent::{EX_CONFLICTOK, EX_WAITOK, ExtentHandle};
use crate::dev::acpi::acpireg::FADT_NO_MSI;
use crate::dev::acpi::dsdt::{
    AcpiResource, LR_DWORD, LR_IO_TTP, LR_MEM32FIXED, LR_MEMORY_TTP, LR_QWORD, LR_TYPE_BUS,
    LR_TYPE_IO, LR_TYPE_MEMORY, LR_WORD, aml_crstype,
};
use crate::dev::amd64::pci_machdep::PciExtents;
use crate::dev::pci::pci::pci_get_capability;
use crate::dev::pci::pcidevs::{
    PCI_VENDOR_AMD, PCI_VENDOR_INTEL, PCI_VENDOR_NVIDIA, PCI_VENDOR_QUMRANET,
};
use crate::dev::pci::pcireg::{
    PCI_CAP_HT, PCI_CLASS_BRIDGE, PCI_CLASS_REG, PCI_ID_REG, PCI_SUBCLASS_BRIDGE_HOST,
    PCI_SUBSYS_ID_REG, pci_class, pci_subclass, pci_vendor,
};
use crate::dev::pci::pcivar::PciChipset;

#[cfg(target_arch = "x86_64")]
pub use super::pci_machdep::{pci_lookup_segment, pci_mcfg_init};
#[cfg(target_arch = "x86_64")]
pub use attach::{ACPIPCI, acpipci_attach_busses, pci_found};

/// What a descriptor of `_CRS` says goes through the bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// Memory: its first address and its length.
    Mem(u64, u64),
    /// Ports.
    Io(u64, u64),
    /// Buses.
    Bus(u64, u64),
}

/// `acpipci_parse_resources`' reading of `crs`; `None` for what is not the bridge's, a range that is
/// empty and one that the bridge translates between memory and ports.
pub fn window(crs: &AcpiResource<'_>) -> Option<Window> {
    let (restype, tflags, min, len) = match aml_crstype(crs) {
        LR_WORD => (
            crs.lr_word_type(),
            crs.lr_word_tflags(),
            u64::from(crs.lr_word__min()),
            u64::from(crs.lr_word__len()),
        ),
        LR_DWORD => (
            crs.lr_dword_type(),
            crs.lr_dword_tflags(),
            u64::from(crs.lr_dword__min()),
            u64::from(crs.lr_dword__len()),
        ),
        LR_QWORD => (
            crs.lr_qword_type(),
            crs.lr_qword_tflags(),
            crs.lr_qword__min(),
            crs.lr_qword__len(),
        ),
        // Coreboot on the PC Engines apu2 says the memory that goes to the bus with this one.
        LR_MEM32FIXED => (
            LR_TYPE_MEMORY,
            0,
            u64::from(crs.lr_m32fixed__bas()),
            u64::from(crs.lr_m32fixed__len()),
        ),
        _ => return None,
    };
    match restype {
        _ if len == 0 => None,
        LR_TYPE_MEMORY if tflags & LR_MEMORY_TTP == 0 => Some(Window::Mem(min, len)),
        LR_TYPE_IO if tflags & LR_IO_TTP == 0 => Some(Window::Io(min, len)),
        LR_TYPE_BUS => Some(Window::Bus(min, len)),
        _ => None,
    }
}

/// Makes `win` available in its extent of `ex`, as far as the extent goes.
pub fn give(ex: &PciExtents, win: Window) {
    let (ex, end, (min, len)) = match win {
        Window::Mem(min, len) => (&ex.mem, u64::MAX, (min, len)),
        Window::Io(min, len) => (&ex.io, 0xffff_ffff, (min, len)),
        Window::Bus(min, len) => (&ex.bus, 0xff, (min, len)),
    };
    let last = min.saturating_add(len - 1).min(end);
    let free = |ex: &ExtentHandle| ex.free(min, last - min + 1, EX_WAITOK | EX_CONFLICTOK);
    if min <= last {
        // No memory for the extent's record: the range stays taken.
        let _ = ex.as_ref().map(free);
    }
}

/// Whether the functions of bus `bus` may interrupt by messages, by the FADT's revision and its
/// `iapc_boot_arch`, and by who made the bus.
pub fn msi_allowed(pc: &dyn PciChipset, bus: u8, revision: u8, boot_arch: u16) -> bool {
    let tag = pc.make_tag(bus.into(), 0, 0);

    // ACPI 2.0 and above, unless we're told not to; and QEMU claiming ACPI 1.0.
    let new = revision >= 2 && boot_arch & FADT_NO_MSI == 0;
    let qemu = || pci_vendor(pc.conf_read(tag, PCI_SUBSYS_ID_REG)) == PCI_VENDOR_QUMRANET;
    if !(new || revision == 1 && qemu()) {
        return false;
    }

    // Not on chipsets from low-end manufacturers like VIA and SiS: we look at the host bridge,
    // which should be device 0 function 0.
    let vendor = pci_vendor(pc.conf_read(tag, PCI_ID_REG));
    let class = pc.conf_read(tag, PCI_CLASS_REG);
    if pci_class(class) == PCI_CLASS_BRIDGE
        && pci_subclass(class) != PCI_SUBCLASS_BRIDGE_HOST
        && ![PCI_VENDOR_AMD, PCI_VENDOR_NVIDIA, PCI_VENDOR_INTEL].contains(&vendor)
    {
        return false;
    }

    // Not on a HyperTransport bus: its device 24 function 0 is the host/primary interface integrated
    // on most 64-bit AMD CPUs, with a HyperTransport capability.
    pci_get_capability(pc, pc.make_tag(bus.into(), 24, 0), PCI_CAP_HT).is_none()
}

/// The driver: it needs the machine's acpi0 and mainbus0.
#[cfg(target_arch = "x86_64")]
mod attach {
    use core::sync::atomic::Ordering;

    use hal::mem::malloc::{M_WAITOK, MBox};
    use hal::sync::once::OnceStatic;

    use super::{Window, give, msi_allowed, window};
    use crate::assert::kpanic;
    use crate::base::extent::{EX_FILLED, EX_WAITOK, Extent};
    use crate::base::prf::{Str, printf, snprintf};
    use crate::dev::acpi::acpi::{ACPI_HASPCI, AmlLock, acpi_lock, acpi_matchhids, acpi_softc};
    use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
    use crate::dev::acpi::amltypes::{AML_OBJTYPE_BUFFER, AmlValue, NodeId};
    use crate::dev::acpi::dsdt::{
        aml_evalinteger, aml_evalname, aml_node, aml_parse_resource, cstr,
    };
    use crate::dev::amd64::cpu::boot_cpu;
    use crate::dev::amd64::pci_machdep::{PciExtents, pci_init_extents, pci_lookup_segment};
    use crate::dev::autoconf::config_found;
    use crate::dev::bus_dma::DmaRef;
    use crate::dev::device::{
        Aux, CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UNCONF,
        UnitTable,
    };
    use crate::dev::pci::pci::PCI_NDOMAINS;
    use crate::dev::pci::pcivar::{PCI_FLAGS_MSI_ENABLED, PciBusArgs, Pcitag};

    /// `acpipci_hids[]`.
    const ACPIPCI_HIDS: [&str; 2] = ["PNP0A08", "PNP0A03"];

    /// `ACPI_PCI_UUID`: whose `_OSC` it is, a PCI host bridge's.
    const ACPI_PCI_UUID: [u8; 16] = [
        0x5b, 0x4d, 0xdb, 0x33, 0xf7, 0x1f, 0x1c, 0x40, 0x96, 0x57, 0x74, 0x41, 0xc0, 0x3d, 0xd7,
        0x66,
    ];
    /// Support field: `ACPI_PCI_PCIE_CONFIG` and `ACPI_PCI_MSI`.
    const ACPI_PCI_SUPPORT: u32 = 0x1 | 0x10;
    /// Control field: `ACPI_PCI_PCIE_HOTPLUG`.
    const ACPI_PCI_PCIE_HOTPLUG: u32 = 0x1;

    /// `struct acpipci_softc`, once `_CRS` is read.
    pub struct AcpipciSoftc(OnceStatic<Host>);

    /// What a bridge is.
    struct Host {
        /// `sc_dmat`.
        dmat: Option<DmaRef>,
        /// `sc_busex`, `sc_ioex`, `sc_memex`.
        ex: PciExtents,
        /// `sc_bus`: `_BBN`, or the first bus of `_CRS`.
        bus: u64,
        /// `sc_seg`.
        seg: i64,
    }

    /// `acpipci_ca` with `acpipci_cd`'s constants.
    pub struct AcpipciDriver;

    /// The driver `cfdata[]`'s `acpipci* at acpi?` row names.
    pub static ACPIPCI: Typed<AcpipciDriver> = Typed::NEW;

    /// `acpipci_cd`'s `cd_devs`.
    static ACPIPCI_UNITS: UnitTable = UnitTable::new();

    impl Driver for AcpipciDriver {
        const NAME: &'static [u8] = b"acpipci";
        const CLASS: Devclass = DV_DULL;
        const MODE: i32 = CD_COCOVM;
        type Bus = Acpi;
        type Softc = AcpipciSoftc;

        fn units() -> &'static UnitTable {
            &ACPIPCI_UNITS
        }
        fn softc(_id: &Ident<'_>) -> AcpipciSoftc {
            AcpipciSoftc(OnceStatic::new())
        }
        /// `acpipci_match`.
        fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
            acpi_matchhids(aaa, &ACPIPCI_HIDS, "acpipci")
        }
        fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &AcpipciSoftc, aaa: &AcpiAttachArgs) {
            if let Some(node) = aaa.node {
                let _ = sc.0.set(acpipci_attach(dev, node, aaa.dmat));
            }
        }
    }

    /// `acpipci_attach(parent, self, aux)`: the bridge that `node` describes.
    fn acpipci_attach(dev: &DevRef, node: NodeId, dmat: Option<DmaRef>) -> Host {
        ACPI_HASPCI.store(1, Ordering::Relaxed);
        let mut w = acpi_lock();
        let name = aml_node(&w, node).map_or(&[][..], |n| cstr(n.name()));
        printf(format_args!(" {}", Str(name)));

        acpipci_osc(&mut w, node);

        let mut host = Host {
            dmat,
            ex: pci_init_extents(),
            bus: aml_evalinteger(&mut w, Some(node), b"_BBN", &[]).unwrap_or(0) as u64,
            seg: aml_evalinteger(&mut w, Some(node), b"_SEG", &[]).unwrap_or(0) as i64,
        };
        let Ok(res) = aml_evalname(&mut w, Some(node), b"_CRS", &[]) else {
            printf(format_args!(": can't find resources\n"));
            return host;
        };

        // Create extents for our address spaces.
        let filled = |what: &str, end| {
            let name = exname(format_args!("{} {what}", dev.xname()));
            Extent::create_shared(name, 0, end, M_DEVBUF, EX_WAITOK | EX_FILLED)
        };
        let ex = PciExtents {
            bus: filled("pcibus", 0xff),
            io: filled("pciio", 0xffff_ffff),
            mem: filled("pcimem", u64::MAX),
        };
        aml_parse_resource(&w, &res, &mut |_, crs| {
            if let Some(win) = window(crs) {
                give(&ex, win);
                if let Window::Bus(min, _) = win {
                    // Let _CRS minimum bus number override _BBN.
                    host.bus = min;
                }
            }
            0
        });

        // Machines older than ACPI 5 say too little: theirs are the machine's, unless a hypervisor
        // wrote the tables.
        let major = acpi_softc().map_or(0, |sc| sc.sc_major.load(Ordering::Relaxed));
        if major < 5 && !boot_cpu().is_guest() {
            host.ex.bus = ex.bus;
        } else {
            host.ex = ex;
        }
        printf(format_args!("\n"));
        host
    }

    /// An extent's name, kept for good as the extent keeps it.
    fn exname(args: core::fmt::Arguments<'_>) -> &'static [u8] {
        let mut buf = [0u8; 32];
        let n = snprintf(&mut buf, args).min(buf.len() - 1);
        match MBox::new(M_DEVBUF, M_WAITOK, buf) {
            Some(buf) => &MBox::leak(buf)[..n],
            None => kpanic(format_args!("acpipci_attach: out of memory")),
        }
    }

    /// `acpipci_osc(sc)`: asks the firmware for what the kernel supports, and prints its answer.
    fn acpipci_osc(w: &mut AmlLock, node: NodeId) {
        let caps = [0, ACPI_PCI_SUPPORT, ACPI_PCI_PCIE_HOTPLUG].map(u32::to_le_bytes);
        let args = [
            AmlValue::buffer(&ACPI_PCI_UUID).into_ref(),
            AmlValue::integer(1).into_ref(),
            AmlValue::integer(3).into_ref(),
            AmlValue::buffer(caps.as_flattened()).into_ref(),
        ];
        let Ok(res) = aml_evalname(w, Some(node), b"_OSC", &args) else {
            return;
        };
        if res.r#type(w) == AML_OBJTYPE_BUFFER {
            printf(format_args!(":"));
            for b in res.v_buffer(w).as_chunks::<4>().0 {
                printf(format_args!(" 0x{:08x}", u32::from_le_bytes(*b)));
            }
        }
    }

    /// `acpipci_attach_busses(parent)`: the bus of each bridge, at mainbus0.
    pub fn acpipci_attach_busses(mainbus: &DevRef) {
        for unit in 0..ACPIPCI_UNITS.len() {
            let dev = i32::try_from(unit).ok().and_then(|u| ACPIPCI_UNITS.get(u));
            if let Some(dev) = dev
                && let Some(sc) = dev.softc().downcast_ref::<AcpipciSoftc>()
                && let Some(host) = sc.0.get()
            {
                acpipci_attach_bus(mainbus, &dev, host);
            }
        }
    }

    /// `acpipci_attach_bus(parent, sc)`.
    fn acpipci_attach_bus(mainbus: &DevRef, dev: &DevRef, host: &Host) {
        let (Ok(bus), Ok(seg)) = (u8::try_from(host.bus), i32::try_from(host.seg)) else {
            printf(format_args!(
                "{}: segment {} has no bus {}\n",
                dev.xname(),
                host.seg,
                host.bus
            ));
            return;
        };
        let pc = pci_lookup_segment(seg, bus.into());
        let msi = acpi_softc().is_some_and(|sc| {
            let fadt = sc.fadt();
            msi_allowed(pc, bus, fadt.hdr.revision, fadt.iapc_boot_arch)
        });
        let pba = PciBusArgs {
            busname: b"pci",
            dmat: host.dmat,
            pc,
            flags: if msi { PCI_FLAGS_MSI_ENABLED } else { 0 },
            ioex: host.ex.io.clone(),
            memex: host.ex.mem.clone(),
            pmemex: host.ex.mem.clone(),
            busex: host.ex.bus.clone(),
            domain: PCI_NDOMAINS.fetch_add(1, Ordering::Relaxed),
            bus: bus.into(),
            bridge: None,
            intrswiz: 0,
            intrtag: Pcitag(0),
        };
        pci_found(mainbus, &pba);
    }

    /// `config_found(parent, &pba, acpipci_print)`: a PCI bus at `mainbus`.
    pub fn pci_found(mainbus: &DevRef, pba: &PciBusArgs) {
        let print = |_: &Aux<'_>, pnp: Option<&[u8]>| {
            if let Some(pnp) = pnp {
                printf(format_args!("{} at {}", Str(pba.busname), Str(pnp)));
            }
            printf(format_args!(" bus {}", pba.bus));
            UNCONF
        };
        let _ = config_found(mainbus, &Aux::Typed(pba), Some(&print));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // What a bridge's `_CRS` says and where it goes, and who may use messages.

    use std::vec::Vec;

    use super::*;
    use crate::base::extent::{EX_FILLED, EX_NOWAIT, EXTENT_TEST_LOCK, Extent};
    use crate::dev::device::M_DEVBUF;
    use crate::dev::pci::pcivar::FakeChipset;
    use crate::testutil;

    /// A descriptor `tag` of type `ty`, with type flags `tflags`, whose five numbers have `width`
    /// bytes.
    fn descriptor(tag: u8, width: usize, ty: u8, tflags: u8, min: u64, len: u64) -> Vec<u8> {
        let mut d = std::vec![tag, (3 + 5 * width) as u8, 0, ty, 0, tflags];
        for v in [0, min, min.wrapping_add(len).wrapping_sub(1), 0, len] {
            d.extend_from_slice(&v.to_le_bytes()[..width]);
        }
        d
    }

    #[test]
    fn a_descriptor_says_what_goes_through_the_bridge() {
        let read = |d: Vec<u8>| window(&AcpiResource::new(&d));
        let word = |ty, tflags, min, len| read(descriptor(0x88, 2, ty, tflags, min, len));
        let dword = |ty, tflags, min, len| read(descriptor(0x87, 4, ty, tflags, min, len));
        let qword = |ty, tflags, min, len| read(descriptor(0x8a, 8, ty, tflags, min, len));
        // QEMU's: the buses, the ports on both sides of 0xcf8, the memory.
        assert_eq!(word(LR_TYPE_BUS, 0, 0, 0x100), Some(Window::Bus(0, 0x100)));
        let io = Some(Window::Io(0xd00, 0xf300));
        assert_eq!(word(LR_TYPE_IO, 0, 0xd00, 0xf300), io);
        let mem = Some(Window::Mem(0xc000_0000, 0x3ec0_0000));
        assert_eq!(dword(LR_TYPE_MEMORY, 0, 0xc000_0000, 0x3ec0_0000), mem);
        let mem = Some(Window::Mem(0x80_0000_0000, 0x8_0000_0000));
        assert_eq!(qword(LR_TYPE_MEMORY, 0, 0x80_0000_0000, 0x8_0000_0000), mem);
        // Empty, translated, and none of the three.
        assert_eq!(dword(LR_TYPE_MEMORY, 0, 0xc000_0000, 0), None);
        assert_eq!(dword(LR_TYPE_MEMORY, LR_MEMORY_TTP, 0, 0x1000), None);
        assert_eq!(dword(LR_TYPE_IO, LR_IO_TTP, 0, 0x1000), None);
        assert_eq!(dword(0xc0, 0, 0, 0x1000), None);
        let fixed = [&[0x86, 9, 0, 1][..], &[0, 0x10, 0, 0, 0, 0x20, 0, 0]].concat();
        assert_eq!(read(fixed), Some(Window::Mem(0x1000, 0x2000)));
        assert_eq!(read(std::vec![0x47, 1, 0xf8, 0xc, 0xf8, 0xc, 1, 8]), None);
    }

    #[test]
    fn a_window_is_given_as_far_as_its_extent_goes() {
        testutil::install();
        let _g = testutil::memory();
        let _l = EXTENT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let filled =
            |name, end| Extent::create_shared(name, 0, end, M_DEVBUF, EX_NOWAIT | EX_FILLED);
        let ex = PciExtents {
            io: filled(b"t pciio", 0xffff_ffff),
            mem: filled(b"t pcimem", u64::MAX),
            bus: filled(b"t pcibus", 0xff),
        };
        for win in [
            // Twice the same; past the last bus, wholly and in part; to the end of the addresses.
            Window::Bus(0, 0x10),
            Window::Bus(8, 0x10),
            Window::Bus(0x100, 1),
            Window::Bus(0xf0, 0x100),
            Window::Io(0xffff_f000, u64::MAX),
            Window::Mem(u64::MAX - 0xfff, 0x2000),
            Window::Mem(0, 0x1000),
        ] {
            give(&ex, win);
        }
        let free = |ex: &Option<ExtentHandle>, at| {
            let ex = ex.as_ref().expect("an extent");
            ex.alloc_region(at, 1, EX_NOWAIT).is_ok()
        };
        for (at, want) in [
            (0, true),
            (0x17, true),
            (0x18, false),
            (0xef, false),
            (0xff, true),
        ] {
            assert_eq!(free(&ex.bus, at), want, "bus {at:#x}");
        }
        assert!(free(&ex.io, 0xffff_ffff) && !free(&ex.io, 0xffff_efff));
        assert!(free(&ex.mem, u64::MAX) && free(&ex.mem, 0xfff) && !free(&ex.mem, 0x1000));
    }

    #[test]
    fn messages_are_for_the_buses_that_carry_them() {
        const HOST: u32 = 0x0600_0000;
        const ISA: u32 = 0x0601_0000;
        let allowed = |vendor: u32, class, subsys: u32, ht, revision, boot_arch| {
            let mut fake = FakeChipset::new();
            fake.add(0, 0, 0, vendor, class).regs[PCI_SUBSYS_ID_REG as usize / 4] = subsys;
            if ht {
                let f = fake.add(0, 24, 0, 0x1100_1022, HOST);
                f.regs[1] = 0x10 << 16;
                f.regs[0x34 / 4] = 0x80;
                f.regs[0x80 / 4] = PCI_CAP_HT as u32;
            }
            msi_allowed(&fake, 0, revision, boot_arch)
        };
        let (via, qemu) = (0x1106, PCI_VENDOR_QUMRANET);
        for (vendor, class, subsys, ht, revision, boot_arch, want) in [
            (0x8086, HOST, 0, false, 3, 0, true),
            (0x8086, HOST, 0, false, 3, FADT_NO_MSI, false),
            (0x8086, HOST, 0, false, 1, 0, false),
            (0x8086, HOST, qemu, false, 1, 0, true),
            (0x8086, HOST, qemu, false, 0, 0, false),
            (via, ISA, 0, false, 3, 0, false),
            (via, HOST, 0, false, 3, 0, true),
            (PCI_VENDOR_AMD, ISA, 0, false, 3, 0, true),
            (PCI_VENDOR_AMD, HOST, 0, true, 3, 0, false),
        ] {
            let got = allowed(vendor, class, subsys, ht, revision, boot_arch);
            assert_eq!(
                got, want,
                "{vendor:#x} {class:#x} {subsys:#x} {ht} {revision}"
            );
        }
    }
}
/* </TESTS> */

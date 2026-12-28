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
/* </LICENSES> */

/* <CODE> */
//! What `config(8)` would generate from amd64's GENERIC: the rows of the drivers there are.
//! Not an OpenBSD file; arm64's (`kernel::dev::arm64::ioconf`) says how the tables are laid out.
//!
//! ## Deviations
//! - The rows are those of the drivers that N10.4 has brought, in the order in which `config(8)` puts
//!   GENERIC's. A row comes with its driver; LZ's table, whole, stays in the frozen tree until the
//!   last one is here.

use crate::dev::acpi::acpihpet::ACPIHPET;
use crate::dev::acpi::acpimadt::ACPIMADT;
use crate::dev::acpi::acpimcfg::ACPIMCFG;
use crate::dev::acpi::acpiprt::ACPIPRT;
use crate::dev::acpi::acpitimer::ACPITIMER;
use crate::dev::amd64::acpi_machdep::AcpiBiosDriver;
use crate::dev::amd64::acpipci::ACPIPCI;
use crate::dev::amd64::bios::BIOS;
use crate::dev::amd64::cpu::CPU;
use crate::dev::amd64::ioapic::IOAPIC;
use crate::dev::amd64::mainbus::MAINBUS;
use crate::dev::amd64::nvram::nvramattach;
use crate::dev::device::{Cfdata, FSTATE_NOTFOUND, FSTATE_STAR, Ioconf, Pdevinit, Typed};
use crate::dev::disk::Nam2blk;
use crate::dev::isa::isa::IsaDriver;
use crate::dev::pci::ahci_pci::AHCI_PCI;
use crate::dev::pci::pci::PCI;
use crate::dev::pci::ppb::PPB;
use crate::dev::pci::virtio_pci::VIRTIO_PCI;
use crate::dev::pv::if_vio::VIO;
use crate::dev::pv::vioblk::VIOBLK;
use crate::dev::rd::rdattach;
use crate::dev::scsi::cd::CdDriver;
use crate::dev::scsi::scsiconf::SCSIBUS;
use crate::dev::scsi::sd::SdDriver;
use crate::kern::Kern;

/// `acpi_ca`, with the kernel's glue (docs/SCAFFOLDING.md, the glue generic).
static ACPI_BIOS: Typed<AcpiBiosDriver<Kern>> = Typed::NEW;
/// `cd_cd`/`cd_ca`, with the kernel's glue.
static CD: Typed<CdDriver<Kern>> = Typed::NEW;
/// `sd_cd`/`sd_ca`, with the kernel's glue.
static SD: Typed<SdDriver<Kern>> = Typed::NEW;
/// `isa_ca`.
static ISA: Typed<IsaDriver> = Typed::NEW;

/// `pv[]` for children of `mainbus0` (`cfdata[0]`).
const PV_MAINBUS: &[i16] = &[0];
/// `pv[]` for children of `pci*`, at mainbus0 and at ppb (`cfdata[2]`, `cfdata[20]`).
const PV_PCI: &[i16] = &[2, 20];
/// `pv[]` for children of `virtio*` (`cfdata[3]`).
const PV_VIRTIO: &[i16] = &[3];
/// `pv[]` for children of the `scsi` attribute, carried by `vioblk*` (`cfdata[5]`) and by
/// `ahci*`, through its atascsi (`cfdata[9]`).
const PV_SCSI: &[i16] = &[5, 9];
/// `pv[]` for children of `scsibus*` (`cfdata[6]`).
const PV_SCSIBUS: &[i16] = &[6];
/// `pv[]` for children of `bios0` (`cfdata[10]`).
const PV_BIOS: &[i16] = &[10];
/// `pv[]` for children of `acpi0` (`cfdata[11]`).
const PV_ACPI: &[i16] = &[11];

/// `pv[]` for children of `ppb*` (`cfdata[19]`).
const PV_PPB: &[i16] = &[19];

/// `loc[]` at `pcibus` with the default `bus = -1`.
const LOC_PCIBUS_UNK: &[i64] = &[-1];
/// `loc[]` at `pci` with the defaults `dev = -1, function = -1`.
const LOC_PCI_UNK: &[i64] = &[-1, -1];
/// `loc[]` at `scsibus` with the defaults `target = -1, lun = -1`.
const LOC_SCSIBUS_UNK: &[i64] = &[-1, -1];

/// `cf_locnames` at `pcibus`: `bus`.
const LN_PCIBUS: i32 = 1;
/// `cf_locnames` at `pci`: `dev`, `function`.
const LN_PCI: i32 = 3;
/// `cf_locnames` at `scsibus`: `target`, `lun`.
const LN_SCSIBUS: i32 = 6;

/// `cfdata[]`.
static CFDATA: [Cfdata; 22] = [
    // 0: mainbus0 at root
    Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 1: cpu0 at mainbus?
    Cfdata::new(&CPU, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 2: pci* at mainbus0
    Cfdata::new(
        &PCI,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_MAINBUS,
        LN_PCIBUS,
        0,
    ),
    // 3: virtio* at pci?
    Cfdata::new(
        &VIRTIO_PCI,
        0,
        FSTATE_STAR,
        LOC_PCI_UNK,
        0,
        PV_PCI,
        LN_PCI,
        0,
    ),
    // 4: vio* at virtio?
    Cfdata::new(&VIO, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 5: vioblk* at virtio?
    Cfdata::new(&VIOBLK, 0, FSTATE_STAR, &[], 0, PV_VIRTIO, 0, 0),
    // 6: scsibus* at scsi? (vioblk, ahci)
    Cfdata::new(&SCSIBUS, 0, FSTATE_STAR, &[], 0, PV_SCSI, 0, 0),
    // 7: sd* at scsibus?
    Cfdata::new(
        &SD,
        0,
        FSTATE_STAR,
        LOC_SCSIBUS_UNK,
        0,
        PV_SCSIBUS,
        LN_SCSIBUS,
        0,
    ),
    // 8: cd* at scsibus?
    Cfdata::new(
        &CD,
        0,
        FSTATE_STAR,
        LOC_SCSIBUS_UNK,
        0,
        PV_SCSIBUS,
        LN_SCSIBUS,
        0,
    ),
    // 9: ahci* at pci? flags 0x0000
    Cfdata::new(&AHCI_PCI, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 10: bios0 at mainbus0
    Cfdata::new(&BIOS, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 11: acpi0 at bios0
    Cfdata::new(&ACPI_BIOS, 0, FSTATE_NOTFOUND, &[], 0, PV_BIOS, 0, 0),
    // 12: acpitimer* at acpi?
    Cfdata::new(&ACPITIMER, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 13: acpihpet* at acpi?
    Cfdata::new(&ACPIHPET, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 14: acpimadt0 at acpi?
    Cfdata::new(&ACPIMADT, 0, FSTATE_NOTFOUND, &[], 0, PV_ACPI, 0, 0),
    // 15: ioapic* at mainbus?
    Cfdata::new(&IOAPIC, 0, FSTATE_STAR, &[], 0, PV_MAINBUS, 0, 0),
    // 16: acpiprt* at acpi?
    Cfdata::new(&ACPIPRT, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 17: acpipci* at acpi?
    Cfdata::new(&ACPIPCI, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 18: acpimcfg* at acpi?
    Cfdata::new(&ACPIMCFG, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 19: ppb* at pci?
    Cfdata::new(&PPB, 0, FSTATE_STAR, LOC_PCI_UNK, 0, PV_PCI, LN_PCI, 0),
    // 20: pci* at ppb?
    Cfdata::new(
        &PCI,
        0,
        FSTATE_STAR,
        LOC_PCIBUS_UNK,
        0,
        PV_PPB,
        LN_PCIBUS,
        0,
    ),
    // 21: isa0 at mainbus0
    Cfdata::new(&ISA, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
];

/// `nam2blk[]` (autoconf.c:286): the block majors, by the driver's name.
static NAM2BLK: [Nam2blk; 6] = [
    Nam2blk {
        name: b"wd",
        maj: 0,
    },
    Nam2blk {
        name: b"fd",
        maj: 2,
    },
    Nam2blk {
        name: b"sd",
        maj: 4,
    },
    Nam2blk {
        name: b"cd",
        maj: 6,
    },
    Nam2blk {
        name: b"vnd",
        maj: 14,
    },
    Nam2blk {
        name: b"rd",
        maj: 17,
    },
];

/// `pdevinit[]`: GENERIC's pseudo-devices, and `rd 1`, which is the RAMDISK kernels': as arm64's,
/// this kernel can boot its root from rd0a.
static PDEVINIT: [Pdevinit; 2] = [
    Pdevinit::new(b"nvram", nvramattach, 1),
    Pdevinit::new(b"rd", rdattach, 1),
];

/// The tables `kernel::dev::autoconf` reads.
pub static IOCONF: Ioconf = Ioconf {
    cfdata: &CFDATA,
    roots: &[0],
    pdevinit: &PDEVINIT,
    locnames: &[b"bus", b"dev", b"function", b"target", b"lun"],
    // The empty run, then pcibus's, pci's and scsibus's.
    locnamp: &[-1, 0, -1, 1, 2, -1, 3, 4, -1],
    nam2blk: &NAM2BLK,
};
/* </CODE> */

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
use crate::dev::acpi::acpitimer::ACPITIMER;
use crate::dev::amd64::acpi_machdep::AcpiBiosDriver;
use crate::dev::amd64::bios::BIOS;
use crate::dev::amd64::cpu::CPU;
use crate::dev::amd64::ioapic::IOAPIC;
use crate::dev::amd64::mainbus::MAINBUS;
use crate::dev::amd64::nvram::nvramattach;
use crate::dev::device::{Cfdata, FSTATE_NOTFOUND, FSTATE_STAR, Ioconf, Pdevinit, Typed};
use crate::dev::disk::Nam2blk;
use crate::kern::Kern;

/// `acpi_ca`, with the kernel's glue (docs/SCAFFOLDING.md, the glue generic).
static ACPI_BIOS: Typed<AcpiBiosDriver<Kern>> = Typed::NEW;

/// `pv[]` for children of `mainbus0` (`cfdata[0]`).
const PV_MAINBUS: &[i16] = &[0];
/// `pv[]` for children of `bios0` (`cfdata[2]`).
const PV_BIOS: &[i16] = &[2];
/// `pv[]` for children of `acpi0` (`cfdata[3]`).
const PV_ACPI: &[i16] = &[3];

/// `cfdata[]`.
static CFDATA: [Cfdata; 8] = [
    // 0: mainbus0 at root
    Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
    // 1: cpu0 at mainbus?
    Cfdata::new(&CPU, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 2: bios0 at mainbus0
    Cfdata::new(&BIOS, 0, FSTATE_NOTFOUND, &[], 0, PV_MAINBUS, 0, 0),
    // 3: acpi0 at bios0
    Cfdata::new(&ACPI_BIOS, 0, FSTATE_NOTFOUND, &[], 0, PV_BIOS, 0, 0),
    // 4: acpitimer* at acpi?
    Cfdata::new(&ACPITIMER, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 5: acpihpet* at acpi?
    Cfdata::new(&ACPIHPET, 0, FSTATE_STAR, &[], 0, PV_ACPI, 0, 0),
    // 6: acpimadt0 at acpi?
    Cfdata::new(&ACPIMADT, 0, FSTATE_NOTFOUND, &[], 0, PV_ACPI, 0, 0),
    // 7: ioapic* at mainbus?
    Cfdata::new(&IOAPIC, 0, FSTATE_STAR, &[], 0, PV_MAINBUS, 0, 0),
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

/// `pdevinit[]`: GENERIC's pseudo-devices.
static PDEVINIT: [Pdevinit; 1] = [Pdevinit::new(b"nvram", nvramattach, 1)];

/// The tables `kernel::dev::autoconf` reads.
pub static IOCONF: Ioconf = Ioconf {
    cfdata: &CFDATA,
    roots: &[0],
    pdevinit: &PDEVINIT,
    locnames: &[],
    // No row has a locator: one empty run.
    locnamp: &[-1],
    nam2blk: &NAM2BLK,
};
/* </CODE> */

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
 * Copyright (c) 2010 Mark Kettenis <kettenis@openbsd.org>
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
//! acpimcfg(4) in the kernel: the MCFG table, the PCI Express configuration space windows
//! (ECAM) of the PCI segments: `dev/acpi/acpimcfg.c`. Each entry goes to the machine's
//! `pci_mcfg_init` (arm64's acpipci(4), [`pci_mcfg_init`]).
//!
//! Upstream: sys/dev/acpi/acpimcfg.c @ 3ce1f3f79392
//! LZ: sys/dev/acpi/acpimcfg.rs@e8249449d905
//!
//! ## Deviations
//! - The entries are read whole, within the table's `hdr.length` (the C walks `struct
//!   acpi_mcfg_entry` pointers while their start is below that end, so a table cut inside
//!   its last entry would have it read past the end; LZ's reading, kept).
//!
//! ## Redesign
//! - `acpimcfg_ca` and `acpimcfg_cd` (LZ: a `Cfattach` over a bare `Device`, two `unsafe`
//!   for the aux, three for the table's bytes) -> [`ACPIMCFG`], a typed driver of the
//!   [`Acpi`] bus with no softc of its own; the table is acpi0's `aaa_table` slice, its
//!   entries read through a `sysdefs::abi_pod!` layout ([`mcfg_entries`]).
//! - LZ's early return when acpi0 handed no memory tag (`aaa_memt`) goes: arm64's
//!   acpi0 always hands one, and the kernel's [`pci_mcfg_init`] maps the window itself.

use hal::user::pod_from_bytes;

use crate::base::prf::printf;
use crate::dev::acpi::acpireg::{AcpiMcfg, AcpiMcfgEntry, AcpiTableHeader, MCFG_SIG};
use crate::dev::acpi::acpivar::{Acpi, AcpiAttachArgs};
use crate::dev::arm64::acpipci::pci_mcfg_init;
use crate::dev::device::{
    CD_COCOVM, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
};

sysdefs::abi_pod!(AcpiMcfgEntry {
    base_address: u64,
    segment: u16,
    min_bus_number: u8,
    max_bus_number: u8,
    reserved1: u32,
});

/// `acpimcfg_ca` with `acpimcfg_cd`'s constants.
pub struct AcpimcfgDriver;

/// `acpimcfg_cd`'s `cd_devs`.
static ACPIMCFG_UNITS: UnitTable = UnitTable::new();

/// The driver `cfdata[]`'s `acpimcfg* at acpi?` row names (`Cfdata::native`).
pub static ACPIMCFG: Typed<AcpimcfgDriver> = Typed::NEW;

/// `acpimcfg_match(parent, match, aux)`: the MCFG table.
pub fn acpimcfg_match(aaa: &AcpiAttachArgs) -> i32 {
    // If we do not have a table, it is not us
    let Some(table) = aaa.table else {
        return 0;
    };

    // If it is an MCFG table, we can attach
    i32::from(table.starts_with(MCFG_SIG))
}

/// The entries of the MCFG `table`, each whole within its `hdr.length`.
pub fn mcfg_entries(table: &[u8]) -> impl Iterator<Item = AcpiMcfgEntry> + '_ {
    let len = pod_from_bytes::<AcpiTableHeader>(table)
        .map_or(0, |hdr| (hdr.length as usize).min(table.len()));
    let table = &table[..len];
    table
        .get(size_of::<AcpiMcfg>()..)
        .unwrap_or_default()
        .as_chunks::<{ size_of::<AcpiMcfgEntry>() }>()
        .0
        .iter()
        .filter_map(|entry| pod_from_bytes::<AcpiMcfgEntry>(entry))
}

/// `acpimcfg_attach(parent, self, aux)`: prints and registers each window.
pub fn acpimcfg_attach(dev: &DevRef, aaa: &AcpiAttachArgs) {
    printf(format_args!("\n"));

    let Some(table) = aaa.table else {
        return;
    };
    for entry in mcfg_entries(table) {
        let base = entry.base_address;
        printf(format_args!(
            "{}: addr 0x{:x}, bus {}-{}\n",
            dev.xname(),
            base,
            entry.min_bus_number,
            entry.max_bus_number
        ));

        pci_mcfg_init(
            base,
            i32::from(entry.segment),
            i32::from(entry.min_bus_number),
            i32::from(entry.max_bus_number),
        );
    }
}

impl Driver for AcpimcfgDriver {
    const NAME: &'static [u8] = b"acpimcfg";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Acpi;
    type Softc = ();
    fn units() -> &'static UnitTable {
        &ACPIMCFG_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    fn probe(_parent: Option<&DevRef>, _m: &Match, aaa: &AcpiAttachArgs) -> i32 {
        acpimcfg_match(aaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), aaa: &AcpiAttachArgs) {
        acpimcfg_attach(dev, aaa);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// An MCFG of `n` entries, `hdr.length` set to `len` (or the whole table).
    fn mcfg(entries: &[(u64, u16, u8, u8)], len: Option<u32>) -> Vec<u8> {
        let mut t = vec![0u8; size_of::<AcpiMcfg>()];
        t[..4].copy_from_slice(MCFG_SIG);
        for &(base, seg, min, max) in entries {
            t.extend_from_slice(&base.to_le_bytes());
            t.extend_from_slice(&seg.to_le_bytes());
            t.push(min);
            t.push(max);
            t.extend_from_slice(&[0; 4]);
        }
        let l = len.unwrap_or(t.len() as u32);
        t[4..8].copy_from_slice(&l.to_le_bytes());
        t
    }

    #[test]
    fn each_whole_entry_is_read_in_order() {
        let t = mcfg(
            &[(0x4010_0000_00, 0, 0, 255), (0x3f00_0000, 1, 0, 15)],
            None,
        );
        let e: Vec<_> = mcfg_entries(&t)
            .map(|e| {
                (
                    { e.base_address },
                    { e.segment },
                    e.min_bus_number,
                    e.max_bus_number,
                )
            })
            .collect();
        assert_eq!(e, [(0x4010_0000_00, 0, 0, 255), (0x3f00_0000, 1, 0, 15)]);
    }

    #[test]
    fn the_header_length_bounds_the_walk() {
        // `hdr.length` stops inside the second entry: only the first is whole.
        let t = mcfg(&[(0x1000, 0, 0, 1), (0x2000, 0, 2, 3)], Some(44 + 16 + 8));
        assert_eq!(mcfg_entries(&t).count(), 1);
        // A length past the bytes is cut at the bytes.
        let t = mcfg(&[(0x1000, 0, 0, 1)], Some(4096));
        assert_eq!(mcfg_entries(&t).count(), 1);
        // A table shorter than its header names nothing.
        assert_eq!(mcfg_entries(&t[..20]).count(), 0);
    }

    #[test]
    fn the_driver_is_acpimcfg_cd() {
        use crate::dev::device::DriverOps;
        assert_eq!(
            (ACPIMCFG.name(), ACPIMCFG.class(), ACPIMCFG.mode()),
            (&b"acpimcfg"[..], DV_DULL, CD_COCOVM)
        );
    }

    #[test]
    fn match_wants_an_mcfg() {
        let mut aaa = AcpiAttachArgs::new();
        assert_eq!(acpimcfg_match(&aaa), 0);
        let t: &'static [u8] = Vec::leak(mcfg(&[], None));
        aaa.table = Some(t);
        assert_eq!(acpimcfg_match(&aaa), 1);
        let mut other = mcfg(&[], None);
        other[..4].copy_from_slice(b"IORT");
        aaa.table = Some(Vec::leak(other));
        assert_eq!(acpimcfg_match(&aaa), 0);
    }
}
/* </TESTS> */

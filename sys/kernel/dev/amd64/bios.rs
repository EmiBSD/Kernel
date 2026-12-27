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
 * Copyright (c) 2006 Gordon Willem Klok <gklok@cogeco.ca>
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
//! bios(4), what the firmware says of an amd64 machine: its SMBIOS tables, found, copied and read
//! for `hw.vendor`, `hw.product`, `hw.version`, `hw.serialno` and `hw.uuid`; and the devices that are
//! found through it, efi0, acpi0 and mpbios0.
//!
//! Upstream: sys/arch/amd64/amd64/bios.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/bios.rs@e8249449d905
//!
//! The readers of the tables, and what they make sure of, are `kernel::dev::smbios`'s. Here are the
//! two places a table may be (the address the EFI firmware gave the loader, and the BIOS's memory
//! under 1 MB), and the memory it is read from ([`firmware_copy`]).
//!
//! ## Deviations
//! - A table in memory that the kernel uses ([`amd64_pa_used`]), wherever the firmware says it is, is
//!   not mapped: that is said, and it is as if there were no room to map it.
//! - A table is read whole, for the length its entry point says (64 KB at most), wherever it starts.
//! - acpi0 is a `panic(9)` that names its step (N10.4.5). efi0 (the firmware's run-time services) and
//!   mpbios0 (the processors' table of a machine without ACPI) are not ported: each is said.
//!
//! ## Redesign
//! - The C keeps the table mapped for the life of the kernel, and reads the BIOS's memory through the
//!   ISA hole's mapping. Here the firmware's bytes are mapped, copied to the kernel's own memory and
//!   unmapped; what is kept is the copy (`kernel::dev::smbios::smbios`).
//! - `smbios_info` is in two: the strings (`Smbios::info`), and what is done with them
//!   ([`smbios_info`]).

use hal::dev::mmio::{DevCache, Untyped};
use hal::mem::malloc::{M_NOWAIT, MArray, MBox};
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Paddr;

use super::mainbus::{MainbusArgs, MainbusBus};
use super::mem::PA_END;
use crate::assert::kpanic;
use crate::base::machine::machdep::bios_efiinfo;
use crate::base::memmap::amd64_pa_used;
use crate::base::prf::{Str, printf, unported};
use crate::base::sysctl::{hw_prod, hw_serial, hw_uuid, hw_vendor, hw_ver};
use crate::dev::device::{
    DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UnitTable,
};
use crate::dev::rnd::enqueue_randomness;
use crate::dev::smbios::{
    EntryPoint, SMBHDR_LEN, SMBHDR_LEN_AT, SMBIOS_END, SMBIOS_START, SMBIOS_TYPE_BIOS, Smbios,
    SmbiosString, SmbiosUuid, bios_info, smbios, smbios_find, smbios_keep, smbios_search,
    smbios_uuid_rep, soekris_search,
};
use crate::vm::km;

/// `bios_ca` with `bios_cd`'s constants.
pub struct BiosDriver;

/// The driver `cfdata[]`'s `bios0 at mainbus0` row names.
pub static BIOS: Typed<BiosDriver> = Typed::NEW;

/// `bios_cd`'s `cd_devs`.
static BIOS_UNITS: UnitTable = UnitTable::new();

impl Driver for BiosDriver {
    const NAME: &'static [u8] = b"bios";
    const CLASS: Devclass = DV_DULL;
    type Bus = MainbusBus;
    type Softc = ();

    fn units() -> &'static UnitTable {
        &BIOS_UNITS
    }
    fn softc(_id: &Ident<'_>) {}
    /// `bios_match`: only one.
    fn probe(_parent: Option<&DevRef>, _m: &Match, args: &MainbusArgs) -> i32 {
        match args {
            MainbusArgs::Bios => i32::from(BIOS_UNITS.is_empty()),
        }
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), _args: &MainbusArgs) {
        bios_attach(dev);
    }
}

/// The `len` bytes of the firmware's memory at `pa`, copied; `None` when they are past what a
/// physical address reaches, when a page of them is the kernel's, or when there is no room.
fn firmware_copy(pa: u64, len: usize) -> Option<MArray<u8>> {
    let pa = usize::try_from(pa).ok()?;
    if len == 0 {
        return MArray::new(M_DEVBUF, M_NOWAIT, 0, |_| 0);
    }
    let last = pa.checked_add(len - 1).filter(|&l| (l as u64) < PA_END)?;
    let first = pa - pa % PAGE_SIZE;
    if (first..=last)
        .step_by(PAGE_SIZE)
        .any(|page| amd64_pa_used(Paddr::new(page)))
    {
        printf(format_args!(
            "\nbios0: the firmware's table at 0x{pa:x} is in the kernel's memory"
        ));
        return None;
    }
    let m = km::map_device(Paddr::new(pa), len, DevCache::Cacheable).ok()?;
    let copy = MArray::new(M_DEVBUF, M_NOWAIT, len, |i| m.read_at::<u8>(i));
    km::unmap_device::<Untyped>(m);
    copy
}

/// `smbios_find(pa)`: the entry point there, whose length, which its checksum covers, is in it.
fn entry_at(pa: u64) -> Option<EntryPoint> {
    let len = usize::from(firmware_copy(pa, SMBHDR_LEN)?[SMBHDR_LEN_AT]);
    smbios_find(&firmware_copy(pa, len.max(SMBHDR_LEN))?)
}

/// The BIOS's memory, from `SMBIOS_START` to `SMBIOS_END`.
fn bios_area() -> Option<MArray<u8>> {
    firmware_copy(SMBIOS_START as u64, SMBIOS_END + 1 - SMBIOS_START)
}

/// `s = malloc(len + 1, M_DEVBUF, M_NOWAIT); if (s) strlcpy(s, ...)`: a copy of `s` that lives as
/// long as the kernel, or `None` when memory is short.
fn kept_string(s: &[u8]) -> Option<&'static [u8]> {
    let copy = MArray::new(M_DEVBUF, M_NOWAIT, s.len(), |i| s[i])?;
    // Never freed, as the C never frees hw_vendor and the others.
    let copy: &'static MArray<u8> = MBox::leak(MBox::new(M_DEVBUF, M_NOWAIT, copy)?);
    Some(copy)
}

/// `bios_attach`: the SMBIOS tables, or the Soekris comBIOS; then what is found through the firmware.
fn bios_attach(dev: &DevRef) {
    let efi = bios_efiinfo();
    let mut area = None;

    let entry = efi
        .filter(|e| e.config_smbios != 0)
        .and_then(|e| entry_at(e.config_smbios))
        .or_else(|| {
            // see if we have SMBIOS extensions
            area = bios_area();
            smbios_search(area.as_deref()?)
        });
    let smbiosrev = entry.map_or(0, |e| smbios_attach(dev, e));
    printf(format_args!("\n"));

    // No SMBIOS extensions, go looking for Soekris comBIOS
    if smbiosrev == 0
        && let Some(area) = area.or_else(bios_area)
        && let Some((vendor, prod)) = soekris_search(&area)
    {
        hw_vendor.write(kept_string(vendor));
        if hw_vendor.read().is_some()
            && let Some(prod) = prod
        {
            hw_prod.write(kept_string(prod));
        }
    }

    if efi.is_some() {
        let _ = unported!("efi0 at bios0 (efi_machdep.c)");
    }
    acpi_attach();
    let _ = unported!("mpbios0 at bios0 (mpbios.c)");
}

/// acpi0, at the address the EFI firmware gave its root pointer (`config_acpi`), or found in the
/// BIOS's memory.
fn acpi_attach() {
    kpanic(format_args!("amd64 gap N10.4.5: acpi0 at bios0"))
}

/// Copies the table that `e` names, says what it is, and reads it: the C's `smbiosrev`, 0 when the
/// table is not to be had.
fn smbios_attach(dev: &DevRef, e: EntryPoint) -> u32 {
    let Some(table) = firmware_copy(u64::from(e.addr), usize::from(e.size)) else {
        return 0;
    };
    smbios_keep(e, table);
    let Some(tables) = smbios() else {
        return 0;
    };
    let (major, minor) = (u32::from(e.major), u32::from(e.minor));
    printf(format_args!(
        ": SMBIOS rev. {major}.{minor} @ 0x{:x} ({} entries)",
        e.addr, e.count
    ));

    if let Some(sb) = tables.first(SMBIOS_TYPE_BIOS) {
        printf(format_args!("\n{}:", dev.xname()));
        if let Some(s) = sb.named(bios_info::VENDOR) {
            // A vendor's string with no text in it is printed as `(null)`.
            let s = s.as_ref().map_or(&b"(null)"[..], SmbiosString::as_bytes);
            printf(format_args!(" vendor {}", Str(s)));
        }
        if let Some(s) = sb.named(bios_info::VERSION).flatten() {
            printf(format_args!(" version \"{}\"", Str(s.as_bytes())));
        }
        if let Some(s) = sb.named(bios_info::RELEASE).flatten() {
            printf(format_args!(" date {}", Str(s.as_bytes())));
        }
    }

    smbios_info(dev, tables);

    major * 100 + if minor < 10 { minor * 10 } else { minor }
}

/// `smbios_info(str)`: the machine's names, from its tables.
fn smbios_info(dev: &DevRef, tables: Smbios<'_>) {
    let Some(info) = tables.info() else {
        return;
    };
    let kept = |s: Option<SmbiosString>| kept_string(s?.as_bytes());

    hw_vendor.write(kept(info.vendor));
    hw_prod.write(kept(info.prod));
    if let (Some(vendor), Some(prod)) = (hw_vendor.read(), hw_prod.read()) {
        printf(format_args!(
            "\n{}: {} {}",
            dev.xname(),
            Str(vendor),
            Str(prod)
        ));
    }
    hw_ver.write(kept(info.ver));
    if let Some(s) = &info.serial {
        for &c in s.as_bytes() {
            enqueue_randomness(u32::from(c));
        }
    }
    hw_serial.write(kept(info.serial));
    match info.uuid {
        None | Some(SmbiosUuid::NotPresent) => hw_uuid.write(None),
        Some(SmbiosUuid::NotSet) => hw_uuid.write(Some(b"Not Set")),
        Some(SmbiosUuid::Set(uuid)) => {
            for b in uuid {
                enqueue_randomness(u32::from(b));
            }
            hw_uuid.write(kept_string(&smbios_uuid_rep(&uuid)));
        }
    }
}
/* </CODE> */

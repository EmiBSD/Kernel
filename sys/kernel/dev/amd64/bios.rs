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
//! under 1 MB), and the memory it is read from ([`firmware_copy`]). A table that the EFI firmware
//! names may be in memory which the loader's map calls free: the start copies it before the kernel
//! takes that memory ([`keep_firmware_smbios`]).
//!
//! ## Deviations
//! - A table in memory that the kernel uses ([`firmware_pa_used`]) and that the start did not copy (it is
//!   past 4 GB, or in the kernel's own block) is not mapped: that is said, and it is as if there were
//!   no room to map it.
//! - A table is read whole, for the length its entry point says (64 KB at most), wherever it starts.
//! - efi0 (the firmware's run-time services) and mpbios0 (the processors' table of a machine without
//!   ACPI) are not ported: each is said.
//!
//! ## Redesign
//! - The C keeps the table mapped for the life of the kernel, and reads the BIOS's memory through the
//!   ISA hole's mapping. Here the firmware's bytes are mapped, copied to the kernel's own memory and
//!   unmapped; what is kept is the copy (`kernel::dev::smbios::smbios`), be it made here or by the
//!   start.
//! - `struct bios_attach_args` is [`BiosArgs`], a child by its kind, with what only that child has.
//! - `smbios_info` is in two: the strings (`Smbios::info`), and what is done with them
//!   ([`smbios_info`]).

use core::sync::atomic::AtomicU64;

use hal::cpu::intr::IPL_NONE;
use hal::dev::mmio::{DevCache, Untyped};
use hal::mem::malloc::{M_NOWAIT, MArray, MBox};
use hal::sync::mutex::Mutexed;
use sysdefs::base::types::Paddr;
use sysdefs::dev::biosvar::BiosEfiinfo;

use super::mainbus::{MainbusArgs, MainbusBus};
use crate::base::machine::machdep::bios_efiinfo;
use crate::base::memmap::{NotFirmware, firmware_pa_used, firmware_range};
use crate::base::prf::{Str, printf, unported};
use crate::base::sysctl::{hw_prod, hw_serial, hw_uuid, hw_vendor, hw_ver};
use crate::dev::autoconf::config_found;
use crate::dev::device::{
    Aux, Bus, DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, Typed, UNCONF, UnitTable,
};
use crate::dev::rnd::enqueue_randomness;
use crate::dev::smbios::{
    EntryPoint, SMBIOS_END, SMBIOS_START, SMBIOS_TYPE_BIOS, Smbios, SmbiosString, SmbiosUuid,
    bios_info, smbios, smbios_copy, smbios_find_at, smbios_keep, smbios_search, smbios_uuid_rep,
    soekris_search,
};
use crate::vm::km;

/// `struct bios_attach_args`: what bios0 offers its drivers.
pub enum BiosArgs {
    /// `ba_name` "acpi".
    Acpi {
        /// `ba_acpipbase`: where the root pointer is, 0 for not known; the driver's probe finds it.
        base: AtomicU64,
    },
}

/// bios0, as its children's bus.
pub struct BiosBus;

impl Bus for BiosBus {
    type Args = BiosArgs;
    const MISS: &'static str = "not at bios";
}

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
            MainbusArgs::Cpu(_) | MainbusArgs::Ioapic(_) => 0,
        }
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &(), _args: &MainbusArgs) {
        bios_attach(dev);
    }
}

/// What the start copied of the EFI firmware's SMBIOS tables.
struct FirmwareSmbios {
    /// The entry point, once its table is here.
    entry: Option<EntryPoint>,
    /// The table, in the first bytes: room for any, since its length is a `u16`.
    table: [u8; u16::MAX as usize],
}

/// The machine's, filled in place by the boot.
static FIRMWARE_SMBIOS: Mutexed<FirmwareSmbios> = Mutexed::new(
    IPL_NONE,
    FirmwareSmbios {
        entry: None,
        table: [0; u16::MAX as usize],
    },
);

/// Copies the SMBIOS tables that `efi` names, before anything takes a page of the memory they may
/// be in. `read` is the start's, which copies what is at a physical address and answers false for
/// one that it does not reach.
pub fn keep_firmware_smbios(efi: &BiosEfiinfo, read: &dyn Fn(u64, &mut [u8]) -> bool) {
    if efi.config_smbios != 0 {
        let mut kept = FIRMWARE_SMBIOS.lock();
        kept.entry = smbios_copy(efi.config_smbios, &mut kept.table, read);
    }
}

/// What it copied, in memory of its own; `None` when there is nothing, or no room.
fn kept_smbios() -> Option<(EntryPoint, MArray<u8>)> {
    let kept = FIRMWARE_SMBIOS.lock();
    let entry = kept.entry?;
    let table = MArray::new(M_DEVBUF, M_NOWAIT, entry.size.into(), |i| kept.table[i])?;
    Some((entry, table))
}

/// The `len` bytes of the firmware's memory at `pa`, copied; `None` when they are past what a
/// physical address reaches, when a page of them is the kernel's, or when there is no room.
pub(super) fn firmware_copy(pa: u64, len: usize) -> Option<MArray<u8>> {
    match firmware_range(pa, len, firmware_pa_used) {
        Ok(()) if len == 0 => return MArray::new(M_DEVBUF, M_NOWAIT, 0, |_| 0),
        Ok(()) => {}
        Err(NotFirmware::Past) => return None,
        Err(NotFirmware::Used) => {
            printf(format_args!(
                "\nbios0: the firmware's table at 0x{pa:x} is in the kernel's memory"
            ));
            return None;
        }
    }
    let m = km::map_device(Paddr::new(pa as usize), len, DevCache::Cacheable).ok()?;
    let copy = MArray::new(M_DEVBUF, M_NOWAIT, len, |i| m.read_at::<u8>(i));
    km::unmap_device::<Untyped>(m);
    copy
}

/// `smbios_find(pa)`: the entry point there.
fn entry_at(pa: u64) -> Option<EntryPoint> {
    smbios_find_at(pa, &|at, dst| {
        firmware_copy(at, dst.len()).is_some_and(|b| {
            dst.copy_from_slice(&b);
            true
        })
    })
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

    let smbiosrev = if let Some((e, table)) = kept_smbios() {
        smbios_attach(dev, e, Some(table))
    } else {
        efi.filter(|e| e.config_smbios != 0)
            .and_then(|e| entry_at(e.config_smbios))
            .or_else(|| {
                // see if we have SMBIOS extensions
                area = bios_area();
                smbios_search(area.as_deref()?)
            })
            .map_or(0, |e| {
                smbios_attach(
                    dev,
                    e,
                    firmware_copy(u64::from(e.addr), usize::from(e.size)),
                )
            })
    };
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
    // acpi0, at the address the EFI firmware gave its root pointer, or as its driver finds it.
    let acpi = BiosArgs::Acpi {
        base: AtomicU64::new(efi.map_or(0, |e| e.config_acpi)),
    };
    let print = |_: &Aux<'_>, pnp: Option<&[u8]>| bios_print(&acpi, pnp);
    let _ = config_found(dev, &Aux::Typed(&acpi), Some(&print));

    let _ = unported!("mpbios0 at bios0 (mpbios.c)");
}

/// `bios_print`: names a child that no driver took.
fn bios_print(args: &BiosArgs, pnp: Option<&[u8]>) -> i32 {
    let BiosArgs::Acpi { .. } = args;
    if let Some(pnp) = pnp {
        printf(format_args!("acpi at {}", Str(pnp)));
    }
    UNCONF
}

/// Keeps `table`, the copy of the table that `e` names, says what it is, and reads it: the C's
/// `smbiosrev`, 0 when the table is not to be had.
fn smbios_attach(dev: &DevRef, e: EntryPoint, table: Option<MArray<u8>>) -> u32 {
    let Some(table) = table else {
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

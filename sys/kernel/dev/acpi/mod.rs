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
//! ACPI: OpenBSD `sys/dev/acpi/` (N7.11a). Part A moved the three files that hold data and
//! no logic: `acpireg`, the register and table layouts of `acpireg.h`; `acpidev`, the
//! device constants and structures of `acpidev.h`; and `acpiutil`, the table checksum.
//! `bsd` re-exports them under their old paths until the files that name them move too.
//! Part B brings the AML interpreter: `amltypes` (`amltypes.h`), `dsdt` (`dsdt.c`), the
//! types of `acpivar.h` it names, and the seed of `acpi` (`acpi.c`'s lock and the I/O
//! the interpreter calls). The interpreter reaches the machine through its
//! `acpi_machdep` (`kernel::dev::machine`); pluart(4)'s attachment alone is arm64's, whose
//! device it is. Part D brings acpi(4)'s machine-independent children of arm64's kernel
//! configuration: acpimcfg(4) (`acpimcfg`), ipmi(4)'s and pluart(4)'s ACPI attachments
//! (`ipmi_acpi`, `pluart_acpi`). N7.14c adds acpige(4) (`acpige`), the Generic Event Device,
//! which LZ never ported, written from the C. N10.4.5 adds acpimadt(4) (`acpimadt`), amd64's, whose
//! reading of its table the host tests compile too, and N10.4.8 the two clocks, acpihpet(4)
//! (`acpihpet`) and acpitimer(4) (`acpitimer`), likewise, N10.4.9 acpiprt(4) (`acpiprt`), and
//! N10.4.13 com(4)'s attachment (`com_acpi`).

pub mod acpidev;
pub mod acpireg;
pub mod acpiutil;

#[allow(clippy::module_inception)] // OpenBSD's sys/dev/acpi/acpi.c
pub mod acpi;
pub mod acpige;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod acpihpet;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod acpimadt;
pub mod acpimcfg;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod acpiprt;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod acpitimer;
pub mod acpivar;
pub mod amltypes;
#[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
pub mod com_acpi;
pub mod dsdt;
pub mod ipmi_acpi;
#[cfg(target_arch = "aarch64")]
pub mod pluart_acpi;
/* </CODE> */

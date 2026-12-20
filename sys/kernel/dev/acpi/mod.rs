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
//! the interpreter calls). The interpreter reaches the machine through arm64's
//! `acpi_machdep`, so it is built where that is, with `acpivar`, whose types name the
//! interpreter's (`NodeId`); N10 brings amd64's `acpi_machdep`. The three files of part A
//! stay built everywhere: `bsd`'s re-export of them serves its legacy files on every
//! target. Part D brings acpi(4)'s machine-independent children of arm64's kernel
//! configuration: acpimcfg(4) (`acpimcfg`), ipmi(4)'s and pluart(4)'s ACPI attachments
//! (`ipmi_acpi`, `pluart_acpi`). N7.14c adds acpige(4) (`acpige`), the Generic Event Device,
//! which LZ never ported, written from the C.

pub mod acpidev;
pub mod acpireg;
pub mod acpiutil;

#[cfg(target_arch = "aarch64")]
#[allow(clippy::module_inception)] // OpenBSD's sys/dev/acpi/acpi.c
pub mod acpi;
#[cfg(target_arch = "aarch64")]
pub mod acpige;
#[cfg(target_arch = "aarch64")]
pub mod acpimcfg;
#[cfg(target_arch = "aarch64")]
pub mod acpivar;
#[cfg(target_arch = "aarch64")]
pub mod amltypes;
#[cfg(target_arch = "aarch64")]
pub mod dsdt;
#[cfg(target_arch = "aarch64")]
pub mod ipmi_acpi;
#[cfg(target_arch = "aarch64")]
pub mod pluart_acpi;
/* </CODE> */

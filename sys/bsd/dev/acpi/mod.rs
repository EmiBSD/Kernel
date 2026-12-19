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
//! ACPI: OpenBSD `sys/dev/acpi/`, the files of it still in `bsd`: amd64's. M13 brought the
//! headers, the AML interpreter, the core (acpi0), the timers (`acpitimer`, `acpihpet`), the
//! MADT (`acpimadt`) and the PCI interrupt routing (`acpiprt`); M16e the DMA remapping units
//! (`acpidmar`, with `amd_iommu`), the TPM (`tpm`) and the x86 processor power management
//! (`acpicpu_x86`).
//!
//! acpi(4) itself, its interpreter and arm64's children of it are the kernel's
//! (`kernel::dev::acpi`, N7.11a): the headers and the checksum since part A, the interpreter
//! since part B, acpi0 since part C, and `acpimcfg`, `pluart_acpi` and `ipmi_acpi` since part
//! D, which deleted `bsd`'s copies. The eight files left are amd64's (the timers are in
//! amd64's and i386's GENERIC, not arm64's): they are built for `machine_x86` only and name
//! the legacy acpi(4) LZ's text knows, gone from `bsd`, so they wait for N10 (decision 44),
//! which re-points them at the kernel's.

#[cfg(machine_x86)]
pub mod acpicpu_x86;
#[cfg(machine_x86)]
pub mod acpidmar;
#[cfg(machine_x86)]
pub mod acpihpet;
#[cfg(machine_x86)]
pub mod acpimadt;
#[cfg(machine_x86)]
pub mod acpiprt;
#[cfg(machine_x86)]
pub mod acpitimer;
#[cfg(machine_x86)]
#[forbid(unsafe_code)]
pub mod amd_iommu;
#[cfg(machine_x86)]
pub mod tpm;

#[cfg(machine_x86)]
pub use kernel::dev::acpi::{acpidev, acpireg, acpiutil};
/* </CODE> */

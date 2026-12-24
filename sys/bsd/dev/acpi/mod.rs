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
//! ACPI: OpenBSD `sys/dev/acpi/`.
//!
//! Nothing of it is left here. acpi(4), its interpreter and arm64's children of it are the
//! kernel's (`kernel::dev::acpi`, N7.11a); the eight files only amd64's GENERIC configures (the
//! timers, `acpimadt`, `acpiprt`, `acpidmar` with `amd_iommu`, `tpm`, `acpicpu_x86`) are frozen
//! until N10 in `sys/frozen/dev/acpi/`, in no crate (N9.0.4).

#[cfg(machine_x86)]
pub use kernel::dev::acpi::{acpidev, acpireg, acpiutil};
/* </CODE> */

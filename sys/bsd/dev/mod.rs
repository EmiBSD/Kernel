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
//! Device drivers: OpenBSD `sys/dev/`.
//!
//! What is left of them in `bsd`: `rd`, `rnd`, the names of `cfdata[]` (`cfdrivers`) and
//! register headers. Every other driver arm64 configures is the kernel's (`kernel::dev`);
//! the drivers only amd64 configures (`ata/`, `isa/`, `pckbc/`, `puc/` and files of `acpi/`,
//! `ic/`, `mii/`, `pci/`, `pv/`) are frozen until N10 in `sys/frozen/dev/`, in no crate
//! (N9.0.4), and so are the drivers arm64 configures and gives no unit (`gpio/`, `i2c/`, `midi`,
//! com(4) and lpt(4) of `ic/`) and amd64's part of `ipmi` (N9.1).

#[forbid(unsafe_code)]
pub mod cfdrivers;
pub mod ic;
pub mod microcode;
pub mod mii;
pub mod pci;
pub mod rd;
#[forbid(unsafe_code)]
pub mod rnd;
/* </CODE> */

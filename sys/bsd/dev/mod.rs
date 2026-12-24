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
//! What is left of them in `bsd`: `cons` (the console's device switch row), `consfile` (the
//! console-as-a-file stand-in, not OpenBSD code, an `[[extra]]`), `ic/` (com(4), lpt(4)), `i2c/`
//! (iic(4), M16e), `gpio/`, `midi`, `rd`, `rnd`, the names of `cfdata[]` (`cfdrivers`, `ipmi`)
//! and register headers. Every other driver arm64 configures is the kernel's (`kernel::dev`);
//! the drivers only amd64 configures (`ata/`, `isa/`, `pckbc/`, `puc/` and files of `acpi/`,
//! `ic/`, `mii/`, `pci/`, `pv/`) are frozen until N10 in `sys/frozen/dev/`, in no crate
//! (N9.0.4).

pub mod acpi;
#[forbid(unsafe_code)]
pub mod cfdrivers;
#[forbid(unsafe_code)]
pub mod cons;
#[forbid(unsafe_code)]
pub mod consfile;
pub mod fdt;
pub mod gpio;
pub mod i2c;
pub mod ic;
pub mod ipmi;
pub mod microcode;
pub mod midi;
pub mod midi_if;
pub mod midivar;
pub mod mii;
pub mod pci;
pub mod pv;
pub mod rd;
#[forbid(unsafe_code)]
pub mod rnd;
pub mod usb;
/* </CODE> */

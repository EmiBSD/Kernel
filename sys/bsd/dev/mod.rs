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
//! Only drivers for hardware QEMU exposes are ported; others are `skipped: deferred-driver`.
//! `cons` is the console framework, `ic/` the chip drivers (`com(4)`, `pluart(4)`), `isa/` the
//! ISA bus definitions amd64 still needs.
//! `i2c/` is the I2C bus (`iic(4)`, M16e).
//! `bus_dma_native` is the legacy DMA edge: a legacy tag as the kernel's `DmaMemory` and
//! `DmaTag` (scaffolding, N7.11; `pv/virtio_native.rs` until N7.3d).
//! `consfile` is the console-as-a-file stand-in until `/dev/console` exists (not OpenBSD
//! code, `ports.toml` `[[extra]]`).
//! ISA bus definitions amd64 still needs, `pci/` the PCI bus, `puc/` the port drivers of
//! `puc(4)` (`com_puc`), `pv/` the paravirtual devices (`virtio(4)`); the raster operations
//! frame buffers draw text with and their fonts are the kernel's since N7.9a/c
//! (`kernel::dev::rasops`, `kernel::dev::wsfont`).
//! `ata/` (wd(4) and the IDE side of `sys/dev/ata/`) is built for `machine_x86` only since
//! N7.7h: no arm64 row attaches wdc(4), arm64's device switch writes wd's slots in the C's
//! `NWD` 0 form, and wdc's pool stood on `bsd`'s SCSI edge, which went with its last arm64
//! user; N10 writes them native.

pub mod acpi;
#[cfg(machine_x86)]
pub mod ata;
#[forbid(unsafe_code)]
pub mod audio;
#[forbid(unsafe_code)]
pub mod bio;
#[forbid(unsafe_code)]
pub mod biovar;
pub mod bus_dma_native;
#[forbid(unsafe_code)]
pub mod cons;
#[forbid(unsafe_code)]
pub mod consfile;
#[forbid(unsafe_code)]
pub mod diskmap;
pub mod fdt;
pub mod gpio;
pub mod i2c;
pub mod ic;
pub mod ipmi;
pub mod isa;
pub mod microcode;
pub mod midi;
pub mod midi_if;
pub mod midivar;
pub mod mii;
pub mod ofw;
pub mod pci;
#[cfg(machine_x86)]
pub mod pckbc;
#[cfg(machine_x86)] // com_puc: puc(4) is amd64's only (decision 51, N7.5 U90)
pub mod puc;
pub mod pv;
pub mod rd;
#[forbid(unsafe_code)]
pub mod rnd;
#[forbid(unsafe_code)]
pub mod softraid;
pub mod softraid_crypto;
#[forbid(unsafe_code)]
pub mod softraid_raid1c;
pub mod usb;
#[forbid(unsafe_code)]
pub mod vnd;
pub mod wscons;
/* </CODE> */

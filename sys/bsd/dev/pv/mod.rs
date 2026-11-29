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
//! Paravirtual devices: OpenBSD `sys/dev/pv/`.
//!
//! `virtioreg` and `virtiovar` are the virtio headers, `virtio` the core the transports
//! (`dev/pci/virtio_pci.rs`, `dev/fdt/virtio_mmio.rs`) and the device drivers share;
//! `vioblk` the block driver, `vioblk(4)` (a SCSI
//! adapter), with its header `vioblkreg`, and `vioscsi` the SCSI host adapter driver,
//! `vioscsi(4)`, with `vioscsireg` (the entropy source, `viornd(4)`, and the memory balloon,
//! `viomb(4)`, are the kernel's since N7.3a: `kernel::dev::pv::viornd`, `viomb`; the network driver, `vio(4)`, since N7.3b: `kernel::dev::pv::if_vio`); `viogpu` the GPU frame buffer, `viogpu(4)`, with its header;
//! `viocon` the console, `viocon(4)`, compiled on every build but configured only with the
//! cargo feature `viocon` (amd64 GENERIC's commented-out line). `virtio_native` (N7.3a) is the
//! legacy edge of the kernel's virtio core: a kernel child (`kernel::dev::pv`) under these
//! transports.

pub mod vioblk;
#[forbid(unsafe_code)]
pub mod vioblkreg;
pub mod viocon;
pub mod viogpu;
pub mod vioscsi;
#[forbid(unsafe_code)]
pub mod vioscsireg;
pub mod virtio;
pub mod virtio_native;
#[forbid(unsafe_code)]
pub mod virtioreg;
pub mod virtiovar;
/* </CODE> */

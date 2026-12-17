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
//! The virtio core, its headers and both transports are the kernel's since N7.3d
//! (`kernel::dev::pv::virtio`, `virtioreg`, `kernel::dev::pci::virtio_pci`,
//! `kernel::dev::fdt::virtio_mmio`); the block driver, `vioblk(4)`, and the SCSI host adapter driver, `vioscsi(4)`, are the
//! kernel's since N7.4c (`kernel::dev::pv::vioblk`, `vioscsi`, with their registers; the
//! entropy source, `viornd(4)`, and the memory balloon,
//! `viomb(4)`, are the kernel's since N7.3a: `kernel::dev::pv::viornd`, `viomb`; the network driver, `vio(4)`, since N7.3b: `kernel::dev::pv::if_vio`; the GPU frame buffer, `viogpu(4)`, since N7.9a/c);
//! `viocon` the console, `viocon(4)`, configured only with the cargo feature `viocon` (amd64
//! GENERIC's commented-out line) and built for `machine_x86` only since N7.3d (decision 51,
//! U1 = B: it is a client of the legacy virtio core, which went with bsd's transports; it
//! comes back with amd64 at N10). `virtio_native` is the legacy DMA edge (a legacy
//! `bus_dma_tag_t` as the kernel's `DmaMemory` and `DmaTag`), the transports' half gone at
//! N7.3d.

#[cfg(machine_x86)]
pub mod viocon;
pub mod virtio_native;
/* </CODE> */

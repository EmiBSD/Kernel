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
//! The machine-independent device-tree drivers in the kernel: OpenBSD's `sys/dev/fdt/`. psci(4)
//! (`psci`, with `pscivar`) and plrtc(4) (`plrtc`) since N7.2b2a; the ECAM PCIe host bridge
//! (`pciecam`, N7.5b); the firmware's frame buffer (`simplefb`, N7.9a/c); virtio(4)'s
//! FDT transport (`virtio_mmio`, N7.3d); the PL061 GPIO controller (`plgpio`), the keys on
//! GPIO pins (`gpiokeys`) and ipmi(4)'s attachment (`ipmi_fdt`), N7.12b. Built where the
//! device tree's attach arguments are (`dev::arm64::fdt::FdtArgs`, arm64).

pub mod gpiokeys;
pub mod ipmi_fdt;
pub mod pciecam;
pub mod plgpio;
pub mod plrtc;
pub mod pluart_fdt;
pub mod psci;
pub mod pscivar;
pub mod simplefb;
pub mod virtio_mmio;
/* </CODE> */

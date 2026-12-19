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
//! Open Firmware and the flattened device tree: OpenBSD `sys/dev/ofw/`.
//!
//! `fdt` is LZ's names over the kernel's reader (`kernel::dev::ofw::fdt`, N7.2b0); `openfirm`
//! the interface header; `ofw_misc` the provider registries (register maps, IOMMUs) (M16f).
//! The pin controllers' registry is the kernel's (`kernel::dev::ofw::ofw_pinctrl`, N7.3c), and
//! so is the GPIO controllers' (`kernel::dev::ofw::ofw_gpio`, N7.12b).

#[forbid(unsafe_code)]
pub mod fdt;
pub mod ofw_misc;
#[forbid(unsafe_code)]
pub mod openfirm;
/* </CODE> */

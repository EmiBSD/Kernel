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
//! Open Firmware and the flattened device tree: OpenBSD `sys/dev/ofw/` (N7.2b0): `fdt`, the
//! reader of the bootloader's blob with the `OF_*` accessors, and `openfirm`, the interface
//! header; `ofw_pinctrl`, the pin controllers' registry, with its first native reader,
//! pluart(4) (N7.3c); `ofw_clock`, the clock and reset controllers' registry and readers,
//! written from the C that LandingZone never ported (N7.3e; pluart(4) and arm64's
//! `cpu_clockspeed` read it); `ofw_gpio`, the GPIO controllers' registry (N7.12b; plgpio(4)
//! registers in it, gpiokeys(4) reads it), built with the C's `fdt` option, whose interrupt
//! handles are arm64's; `ofw_misc`, the register maps and the IOMMUs' registry (N7.11b; smmu(4)
//! registers in it, the FDT buses and pciecam(4) read it), also the `fdt` option's. amd64's
//! GENERIC has no `fdt`: neither of the last two is built for it.

pub mod fdt;
pub mod ofw_clock;
#[cfg(target_arch = "aarch64")]
pub mod ofw_gpio;
#[cfg(target_arch = "aarch64")]
pub mod ofw_misc;
pub mod ofw_pinctrl;
pub mod openfirm;
/* </CODE> */

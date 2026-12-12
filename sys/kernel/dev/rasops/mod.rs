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
//! rasops, the raster operations: OpenBSD `sys/dev/rasops/` (N7.9a/c).
//!
//! The text console drawn in software on a linear frame buffer (`rasops(9)`): `rasops` is
//! the core (`rasops.c`, the geometry, the generic row and column operations, the virtual
//! screens, the fonts), `rasops1` to `rasops32` each depth's `putchar` (`rasops15` the 15 and
//! 16-bit ones), `rasops_bitops` and `rasops_masks` the column operations of the depths below
//! 8 bits, `cells` the character cells the virtual screens and the write-only console keep.
//! The image's displays (simplefb, viogpu) draw with it since the flip (N7.9ac4), which
//! deleted `bsd`'s copy.
//! `fbtest` is the frame buffer self-test of QEMU's smokes (`selftest=fb`, `selftest=wscons`),
//! built with feature `qemu` and for the host tests.

pub mod cells;
#[cfg(any(test, feature = "qemu"))]
pub mod fbtest;
#[allow(
    clippy::module_inception,
    reason = "OpenBSD's layout: sys/dev/rasops/rasops.c in the rasops directory"
)]
pub mod rasops;
pub mod rasops1;
pub mod rasops15;
pub mod rasops24;
pub mod rasops32;
pub mod rasops4;
pub mod rasops8;
pub mod rasops_bitops;
pub mod rasops_masks;
/* </CODE> */

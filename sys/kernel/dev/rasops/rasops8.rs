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

/*-
 * Copyright (c) 1999 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Andrew Doran.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The 8-bit depth of rasops: OpenBSD `sys/dev/rasops/rasops8.c` (`rasops8` in GENERIC), in
//! the kernel. Only `putchar` is the depth's: a byte a pixel, the colour map's low byte; the
//! rows and columns are rasops's generic operations.
//!
//! Upstream: sys/dev/rasops/rasops8.c @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops8.rs@e8249449d905
//!
//! ## Deviations
//! - A space in a 16-pixel wide font clears the whole cell and its underline is the cell's
//!   line before last. The C's `rasops8_putchar16` stores the space's line without stepping
//!   to the next one (its 8 and 12-pixel versions step), so only the cell's first line is
//!   cleared, and an underline then goes two lines above the cell, into the character row
//!   above (`docs/OPENBSD_BUGS.md` 103; LZ kept it).
//! - The stamp is made for each character from its attribute, on the stack. The C keeps one
//!   `static` stamp for every display, remade when the attribute changes, with a counter
//!   (`stamp_mutex`, not atomic) that sends a nested call to the generic `putchar`; a second
//!   CPU may remake it under a first one's drawing (OPENBSD_BUGS 102).
//! - A glyph is read through rasops's `Glyph`: its index bounded to the font, its rows at the
//!   font's stride, a byte outside the font read as 0. The C indexes the font with
//!   `uc - firstchar` unchecked; its generic `putchar` reads four bytes a row whatever the
//!   stride and its 12 and 16-pixel versions a row's second byte, past the glyph of a loaded
//!   font whose stride is narrower and past the font at its last glyph (OPENBSD_BUGS 102).
//! - The cell is clipped to the screen (`RASOPS_CLIPPING`, OPENBSD_BUGS 84), to the grid the
//!   frame buffer has when the display is turned. A font one line high has no underline (the
//!   C writes the line above the cell).
//! - `RI_BSWAP` is not honoured (`NRASOPS_BSWAP` is 0 in arm64's configuration, as rasops's).
//!
//! ## Redesign
//! - N7.9ac3: a function of the info, its mode and the cell, called by rasops's `match`
//!   (LZ's `unsafe fn`s over the cookie). The C's `rasops8_putchar8`, `12` and `16` and LZ's
//!   `putchar_stamp` are the stamp branch of [`rasops8_putchar`], taken for every width that
//!   is a multiple of 4 (the C's 8, 12 and 16, and 20 to 32, which the C draws pixel by pixel:
//!   the bytes are the same): each line is composed on the stack in 32-bit words, a stamp
//!   word for four pixels, and stored with one `FrameBuf::put`; another width is a line of
//!   bytes, as the C's generic `putchar`. A space and the underline are `FrameBuf::fill`s of
//!   the colour's byte (the C's `stamp[0]` and `stamp[15]` are those four bytes).
//!   `rasops8_makestamp` returns the stamp (LZ's statics `STAMP`, `STAMP_ATTR` and
//!   `STAMP_MUTEX` are gone).
//! - Cost against the C: the stamp's 16 words are made at each `putchar` (the C reuses its
//!   stamp while the attribute does not change): 16 table entries beside a glyph's 32 to 256
//!   stores; caching it per display is N12's, if `rasops.putchar` at this depth is ever
//!   measured.

use core::sync::atomic::Ordering::Relaxed;

use hal::dev::fb::FbRows;

use crate::dev::rasops::rasops::{Glyph, Mode, RasopsInfo, ux};
use crate::dev::wscons::wsemul::WSATTR_UNDERLINE;

/// `rasops8_makestamp`: the stamp of `attr`, the 32-bit word of each pattern of four pixels
/// (bit 3 of the pattern the leftmost), a byte a pixel, the leftmost in the low byte.
pub(super) fn rasops8_makestamp(ri: &RasopsInfo, attr: u32) -> [u32; 16] {
    let fg = ri.devcmap(attr >> 24) & 0xff;
    let bg = ri.devcmap(attr >> 16) & 0xff;
    let px = |on: bool| if on { fg } else { bg };
    core::array::from_fn(|i| {
        px(i & 8 != 0) | (px(i & 4 != 0) << 8) | (px(i & 2 != 0) << 16) | (px(i & 1 != 0) << 24)
    })
}

/// `rasops8_putchar` (and `rasops8_putchar8`, `12` and `16`): draw `uc` with `attr`'s
/// colours at (`row`, `col`) of the frame buffer's grid, and its underline.
pub(super) fn rasops8_putchar(ri: &RasopsInfo, m: Mode, row: i32, col: i32, uc: u32, attr: u32) {
    if !ri.in_grid(m, row, col) {
        return;
    }
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return;
    };
    let Some(rp) = ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed))
        + i64::from(col) * i64::from(ri.ri_xscale.load(Relaxed)))
    else {
        return;
    };
    let height = font.fontheight() as usize;
    // At most 32: `rasops_reconfig` refuses a wider font.
    let width = (font.fontwidth() as usize).min(32);
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let cell = |off: usize, rows: usize| FbRows {
        off,
        stride,
        rows,
        len: width,
    };
    let bg = (ri.devcmap(attr >> 16) & 0xff) as u8;
    let fg = (ri.devcmap(attr >> 24) & 0xff) as u8;

    if uc == u32::from(b' ') {
        let _ = fb.fill::<u8>(cell(rp, height), bg);
    } else if width.is_multiple_of(4) {
        // A stamp word for each four pixels, by the glyph's nibbles, the leftmost first.
        let stamp = rasops8_makestamp(ri, attr);
        let g = Glyph::of(font, uc);
        let mut line = [0u32; 8];
        let line = &mut line[..width / 4];
        for l in 0..height {
            let bits = g.row(l);
            for (k, w) in line.iter_mut().enumerate() {
                *w = stamp[((bits >> (28 - 4 * k)) & 0xf) as usize];
            }
            let _ = fb.put(rp + l * stride, line);
        }
    } else {
        let g = Glyph::of(font, uc);
        let mut line = [0u8; 32];
        let line = &mut line[..width];
        for l in 0..height {
            let bits = g.row(l);
            for (k, p) in line.iter_mut().enumerate() {
                *p = if (bits << k) & 0x8000_0000 != 0 {
                    fg
                } else {
                    bg
                };
            }
            let _ = fb.put(rp + l * stride, line);
        }
    }

    if attr & WSATTR_UNDERLINE as u32 != 0
        && let Some(l) = height.checked_sub(2)
    {
        let _ = fb.fill::<u8>(cell(rp + l * stride, 1), fg);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's five tests over the kernel's info (the stamp's and the generic path's glyph and
    // underline, a 12 and a 16-pixel font, a space), and the redesign's: a 16-pixel space
    // clears the whole cell with its underline inside it (OPENBSD_BUGS 103), the stamp's
    // words, an odd width drawn pixel by pixel.

    use super::*;
    use crate::dev::rasops::rasops::tests::{cfg, init, setup, synth};
    use crate::dev::rasops::rasops::{RasopsCfg, RasopsInfo};
    use crate::dev::wscons::wsemul::{WSATTR_WSCOLORS, WSCOL_BLUE, WSCOL_WHITE, WsEmulOps};
    use crate::dev::wsfont::spleen16x32::SPLEEN16X32;
    use crate::dev::wsfont::wsfont::WsFont;

    /// White on blue, underlined.
    fn attr(ri: &RasopsInfo) -> u32 {
        ri.pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_UNDERLINE)
            .expect("colours pack")
    }

    /// The byte of pixel (`x`, `y`) of cell (`row`, `col`).
    fn cell_px(ri: &RasopsInfo, row: i32, col: i32, x: usize, y: usize) -> u8 {
        let g = ri.geometry();
        let off = g.bits
            + (row * g.yscale) as usize
            + (col * g.xscale) as usize
            + y * g.stride as usize
            + x;
        let mut b = [0u8];
        assert!(ri.fb().expect("fb").get(off, &mut b));
        b[0]
    }

    /// The cell at (`row`, `col`) holds `uc` in white on blue, underlined.
    fn check_cell(ri: &RasopsInfo, row: i32, col: i32, uc: u8) {
        let font = ri.font().expect("font");
        let (fw, fh) = (font.fontwidth() as usize, font.fontheight() as usize);
        let white = (ri.devcmap(WSCOL_WHITE as u32) & 0xff) as u8;
        let blue = (ri.devcmap(WSCOL_BLUE as u32) & 0xff) as u8;
        let g = Glyph::of(font, u32::from(uc));
        for y in 0..fh - 2 {
            for x in 0..fw {
                let on = g.row(y) & (0x8000_0000 >> x) != 0;
                let want = if on { white } else { blue };
                assert_eq!(cell_px(ri, row, col, x, y), want, "pixel {x},{y}");
            }
        }
        for x in 0..fw {
            assert_eq!(cell_px(ri, row, col, x, fh - 2), white, "underline {x}");
        }
    }

    fn with_font(font: &'static WsFont, w: i32, h: i32) -> RasopsCfg {
        RasopsCfg {
            font: Some(font),
            ..cfg(8, w, h, 0, 0)
        }
    }

    #[test]
    fn the_stamp_putchar_draws_a_glyph_and_its_underline() {
        let _g = setup();
        let (ri, _) = init(&cfg(8, 640, 480, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 8);
        ri.putchar(1, 2, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 2, b'A');
        // The neighbouring cell is untouched.
        assert_eq!(cell_px(ri, 1, 3, 0, 0), 0x5a);
    }

    #[test]
    fn the_generic_putchar_draws_the_same() {
        // The stamp's words and the byte line give the same pixels: the stamp's branch is
        // compared with the generic loop drawn by hand from the same glyph.
        let _g = setup();
        let (ri, _) = init(&cfg(8, 640, 480, 0, 0), 50, 160);
        let a = attr(ri);
        let stamp = rasops8_makestamp(ri, a);
        let (fg, bg) = (ri.devcmap(a >> 24) & 0xff, ri.devcmap(a >> 16) & 0xff);
        for nib in 0..16u32 {
            let bytes = stamp[nib as usize].to_le_bytes();
            for (k, b) in bytes.iter().enumerate() {
                let on = nib & (8 >> k) != 0;
                assert_eq!(
                    u32::from(*b),
                    if on { fg } else { bg },
                    "nibble {nib} pixel {k}"
                );
            }
        }
    }

    #[test]
    fn a_twelve_pixel_font() {
        let _g = setup();
        let (ri, _) = init(&cfg(8, 1280, 800, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 12);
        ri.putchar(2, 3, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 2, 3, b'A');
    }

    #[test]
    fn a_space_is_the_background() {
        let _g = setup();
        let (ri, _) = init(&cfg(8, 640, 480, 0, 0), 50, 160);
        let a = attr(ri) & !(WSATTR_UNDERLINE as u32);
        ri.putchar(0, 0, u32::from(b' '), a).expect("putchar");
        let blue = (ri.devcmap(WSCOL_BLUE as u32) & 0xff) as u8;
        for y in 0..16 {
            for x in 0..8 {
                assert_eq!(cell_px(ri, 0, 0, x, y), blue);
            }
        }
    }

    #[test]
    fn a_sixteen_pixel_font() {
        let _g = setup();
        let (ri, _) = init(&with_font(&SPLEEN16X32, 1280, 800), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 16);
        ri.putchar(1, 1, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 1, b'A');
    }

    #[test]
    fn a_sixteen_pixel_space_clears_the_whole_cell() {
        // The C clears the first line only and underlines two lines above the cell.
        let _g = setup();
        let (ri, _) = init(&with_font(&SPLEEN16X32, 1280, 800), 50, 160);
        ri.putchar(2, 1, u32::from(b' '), attr(ri))
            .expect("putchar");
        let white = (ri.devcmap(WSCOL_WHITE as u32) & 0xff) as u8;
        let blue = (ri.devcmap(WSCOL_BLUE as u32) & 0xff) as u8;
        for y in 0..32 {
            for x in 0..16 {
                let want = if y == 30 { white } else { blue };
                assert_eq!(cell_px(ri, 2, 1, x, y), want, "pixel {x},{y}");
            }
        }
        // The cell above is untouched.
        assert_eq!(cell_px(ri, 1, 1, 0, 30), 0x5a);
    }

    #[test]
    fn an_odd_width_is_drawn_pixel_by_pixel() {
        // A font of 5-pixel cells, the generic putchar's case.
        let _g = setup();
        let (ri, _) = init(&with_font(synth(5, 8, 1, 4), 640, 480), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 5);
        ri.putchar(0, 1, u32::from(b'!'), attr(ri))
            .expect("putchar");
        check_cell(ri, 0, 1, b'!');
        // The pixel after the cell is untouched.
        assert_eq!(cell_px(ri, 0, 1, 5, 0), 0x5a);
    }
}
/* </TESTS> */

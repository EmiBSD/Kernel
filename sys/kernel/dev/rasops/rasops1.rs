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
//! The 1-bit depth of rasops: OpenBSD `sys/dev/rasops/rasops1.c` (`rasops1` in GENERIC), in
//! the kernel.
//!
//! Upstream: sys/dev/rasops/rasops1.c @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops1.rs@e8249449d905
//!
//! `putchar` for any font width, in the one or two 32-bit words a cell's line spans, and,
//! for a font whose width is not a multiple of 8, the column operations of
//! [`rasops_bitops`](super::rasops_bitops) with `PIXEL_SHIFT` 0. Pixel `x` of a line is bit
//! `x % 8` of its byte `x / 8`, the order the C's flipped masks give on a little-endian
//! machine.
//!
//! ## Deviations
//! - `rasops1_putchar8` and `rasops1_putchar16`, which the C compiles on big-endian machines
//!   only, are not here: neither arm64 nor amd64 is one, and the generic `putchar` draws
//!   every width.
//! - A glyph is read through rasops's `Glyph`: its index bounded to the font, its rows at
//!   the font's stride, a byte outside the font read as 0. The C indexes the font with
//!   `uc - firstchar` unchecked and reads four bytes a row whatever the stride, past the
//!   glyph of a loaded font whose stride is narrower than four bytes and past the font at its
//!   last glyph (`docs/OPENBSD_BUGS.md` 94).
//! - The cell is clipped to the screen (`RASOPS_CLIPPING`, OPENBSD_BUGS 84), to the grid the
//!   frame buffer has when the display is turned. The underline is the cell's line before
//!   last, as the C's; a font one line high has none (the C writes the line above the cell).
//! - A 32-pixel glyph is drawn: the C masks it off whole (`rasops_masks.rs`, OPENBSD_BUGS 90).
//!
//! ## Redesign
//! - N7.9ac3: a function of the info, its mode and the cell, called by rasops's `match`
//!   (LZ's `unsafe fn` over the cookie in `ri_ops.putchar`); each line of the cell is one
//!   checked load and one checked store of its one or two words, as the C's. `rasops1_init`
//!   tells rasops whether the column operations are the bit operations, which rasops keeps
//!   in its mode word. LZ's `row_bits` is `Glyph::row`.

use core::sync::atomic::Ordering::Relaxed;

use sysdefs::base::errno::Errno;

use crate::dev::rasops::rasops::{Glyph, Mode, RasopsInfo, ux};
use crate::dev::rasops::rasops_bitops;
use crate::dev::rasops::rasops_masks::{RASOPS_LMASK, RASOPS_RMASK, mbe, pmask};
use crate::dev::wscons::wsemul::WSATTR_UNDERLINE;

/// `rasops1_init`: whether the column operations and the cursor are the bit operations (a
/// font whose width is not a multiple of 8, whose cells do not fall on whole bytes).
pub(super) fn rasops1_init(ri: &RasopsInfo) -> bool {
    ri.font().is_some_and(|f| f.fontwidth() & 7 != 0)
}

/// `rasops1_putchar`: draw `uc` with `attr`'s colours at (`row`, `col`) of the frame buffer's
/// grid, and its underline.
pub(super) fn rasops1_putchar(ri: &RasopsInfo, m: Mode, row: i32, col: i32, uc: u32, attr: u32) {
    if !ri.in_grid(m, row, col) {
        return;
    }
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return;
    };
    // At most 32: `rasops_reconfig` refuses a wider font.
    let width = font.fontwidth().min(32);
    let height = font.fontheight() as usize;
    let x = i64::from(col) * i64::from(width);
    let Some(rp) = ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed)) + ((x >> 3) & !3))
    else {
        return;
    };
    let c = (x & 31) as u32;
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let pick = |on: bool| if on { ri.devcmap(1) } else { ri.devcmap(0) };
    let bg = pick(attr & 0x000f_0000 != 0);
    let fg = pick(attr & 0x0f00_0000 != 0);
    // If fg and bg match this becomes a space character.
    let glyph = (fg != bg && uc != u32::from(b' ')).then(|| Glyph::of(font, uc));
    // Line `l` of the glyph, its first pixel in bit 31: NOT the font's bits on a set
    // background.
    let bits = |l: usize| {
        glyph.as_ref().map(|g| {
            let b = g.row(l);
            if bg != 0 { !b } else { b }
        })
    };
    let ul = (attr & WSATTR_UNDERLINE as u32 != 0)
        .then(|| height.checked_sub(2))
        .flatten();

    if c + width <= 32 {
        // Single word, one mask.
        let rmask = pmask(c, width);
        let lmask = !rmask;
        let mut w = [0u32];
        for l in 0..height {
            let off = rp + l * stride;
            if fb.get(off, &mut w) {
                let px = bits(l).map_or(bg, |b| mbe(b >> c));
                w[0] = (w[0] & lmask) | (px & rmask);
                let _ = fb.put(off, &w);
            }
        }
        if let Some(l) = ul
            && fb.get(rp + l * stride, &mut w)
        {
            w[0] = (w[0] & lmask) | (fg & rmask);
            let _ = fb.put(rp + l * stride, &w);
        }
    } else {
        // Two words, a mask each.
        let lmask = !RASOPS_LMASK[c as usize];
        let rmask = !RASOPS_RMASK[((c + width) & 31) as usize];
        let mut w = [0u32; 2];
        for l in 0..height {
            let off = rp + l * stride;
            if fb.get(off, &mut w) {
                match bits(l) {
                    None => {
                        w[0] = (w[0] & lmask) | (bg & !lmask);
                        w[1] = (w[1] & rmask) | (bg & !rmask);
                    }
                    Some(b) => {
                        w[0] = (w[0] & lmask) | mbe(b >> c);
                        w[1] = (w[1] & rmask) | (mbe(b << (32 - c)) & !rmask);
                    }
                }
                let _ = fb.put(off, &w);
            }
        }
        if let Some(l) = ul
            && fb.get(rp + l * stride, &mut w)
        {
            w[0] = (w[0] & lmask) | (fg & !lmask);
            w[1] = (w[1] & rmask) | (fg & !rmask);
            let _ = fb.put(rp + l * stride, &w);
        }
    }
}

/// `rasops1_erasecols`: the bit operations' `erasecols`.
pub(super) fn rasops1_erasecols(
    ri: &RasopsInfo,
    row: i32,
    col: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    rasops_bitops::erasecols::<0>(ri, row, col, num, attr)
}

/// `rasops1_do_cursor`: the bit operations' cursor.
pub(super) fn rasops1_do_cursor(ri: &RasopsInfo, m: Mode) {
    rasops_bitops::do_cursor::<0>(ri, m);
}

/// `rasops1_copycols`: the bit operations' `copycols`.
pub(super) fn rasops1_copycols(
    ri: &RasopsInfo,
    row: i32,
    src: i32,
    dst: i32,
    num: i32,
) -> Result<(), Errno> {
    rasops_bitops::copycols::<0>(ri, row, src, dst, num)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's four tests over the kernel's info, and the redesign's: a 32-pixel glyph drawn
    // whole.

    use super::*;
    use crate::dev::rasops::rasops::RasopsCfg;
    use crate::dev::rasops::rasops::tests::{cfg, init, setup, words};
    use crate::dev::wscons::wsemul::WsEmulOps;
    use crate::dev::wsfont::spleen32x64::SPLEEN32X64;
    use crate::dev::wsfont::wsfont::WsFont;

    /// Pixel `x` of line `y` of the frame buffer: bit `x % 32` of the line's word `x / 32`
    /// (bit `x % 8` of byte `x / 8`).
    fn pixel(words: &[u32], stride_words: usize, x: usize, y: usize) -> bool {
        (words[y * stride_words + x / 32] >> (x % 32)) & 1 != 0
    }

    /// Checks the cell at (`row`, `col`) of an 'A': `on` is the colour of the set bits of the
    /// glyph, `off` that of the others. The last two lines (the underline's) are not looked at.
    fn check_cell(ri: &RasopsInfo, font: &WsFont, row: usize, col: usize, on: bool, off: bool) {
        let (fw, fh) = (font.fontwidth() as usize, font.fontheight() as usize);
        let g = Glyph::of(font, u32::from(b'A'));
        let stride_words = ri.geometry().stride as usize / 4;
        let w = words(ri);
        for y in 0..fh - 2 {
            for x in 0..fw {
                let set = g.row(y) & (0x8000_0000 >> x) != 0;
                let px = pixel(&w, stride_words, col * fw + x, row * fh + y);
                assert_eq!(px, if set { on } else { off }, "pixel {x},{y}");
            }
        }
    }

    #[test]
    fn draws_a_glyph_and_its_underline() {
        let _g = setup();
        // 1 bpp, 8x16 font: 'A' with the foreground on (white), at cell (1, 2).
        let (ri, _) = init(&cfg(1, 640, 480, 0, 0), 50, 160);
        let font = ri.font().expect("font");
        assert_eq!(font.fontwidth(), 8);
        rasops1_putchar(ri, ri.mode(), 1, 2, u32::from(b'A'), 0x0100_0000 | 8);
        check_cell(ri, font, 1, 2, true, false);
        // The underline is the second line from the bottom, in the foreground.
        let w = words(ri);
        let stride_words = ri.geometry().stride as usize / 4;
        for x in 0..8 {
            assert!(pixel(&w, stride_words, 16 + x, 16 + 14), "underline {x}");
        }
        // The pixels around the cell are as they were.
        let old = 0x5a5a_5a5au32;
        for y in 0..16 {
            let word = w[(16 + y) * stride_words];
            assert_eq!(word & !0x00ff_0000, old & !0x00ff_0000, "line {y}");
        }
    }

    #[test]
    fn background_on_draws_the_inverse() {
        let _g = setup();
        // bg on, fg off: the set bits of the glyph are the off pixels.
        let (ri, _) = init(&cfg(1, 640, 480, 0, 0), 50, 160);
        rasops1_putchar(ri, ri.mode(), 3, 4, u32::from(b'A'), 0x0001_0000);
        check_cell(ri, ri.font().expect("font"), 3, 4, false, true);
    }

    #[test]
    fn a_space_fills_with_the_background() {
        let _g = setup();
        let (ri, _) = init(&cfg(1, 640, 480, 0, 0), 50, 160);
        rasops1_putchar(ri, ri.mode(), 0, 1, u32::from(b' '), 0x0001_0000);
        let stride_words = ri.geometry().stride as usize / 4;
        let w = words(ri);
        for y in 0..16 {
            for x in 8..16 {
                assert!(pixel(&w, stride_words, x, y));
            }
        }
    }

    #[test]
    fn a_cell_that_straddles_two_words() {
        let _g = setup();
        // 1280x800 picks the 12x24 font: cell 2 is pixels 24..36, across words 0 and 1. Its
        // width is not a multiple of 8, so init chooses the bit-operation column routines.
        let (ri, _) = init(&cfg(1, 1280, 800, 0, 0), 50, 160);
        let font = ri.font().expect("font");
        assert_eq!(font.fontwidth(), 12);
        assert!(rasops1_init(ri) && ri.mode().bitops);
        ri.putchar(0, 2, u32::from(b'A'), 0x0100_0000)
            .expect("putchar");
        check_cell(ri, font, 0, 2, true, false);
    }

    #[test]
    fn a_thirty_two_pixel_glyph_is_drawn() {
        let _g = setup();
        let c = RasopsCfg {
            font: Some(&SPLEEN32X64),
            ..cfg(1, 640, 480, 0, 0)
        };
        let (ri, _) = init(&c, 5, 20);
        rasops1_putchar(ri, ri.mode(), 1, 2, u32::from(b'A'), 0x0100_0000);
        check_cell(ri, &SPLEEN32X64, 1, 2, true, false);
    }
}
/* </TESTS> */

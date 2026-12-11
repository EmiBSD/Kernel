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
//! The 15 and 16-bit depths of rasops: OpenBSD `sys/dev/rasops/rasops15.c` (`rasops15` and
//! `rasops16` in GENERIC), in the kernel. Only `putchar` and the channels' default layout
//! are the depth's: a 16-bit word a pixel; the rows and columns are rasops's generic
//! operations.
//!
//! Upstream: sys/dev/rasops/rasops15.c @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops15.rs@e8249449d905
//!
//! ## Deviations
//! - The C keeps one `static` stamp for every display, remade when the attribute changes,
//!   with a counter (`stamp_mutex`, not atomic) that sends a nested call to the generic
//!   `putchar`; a second CPU may remake it under a first one's drawing. Here no stamp is
//!   shared: each pixel is its colour's 16-bit word (`docs/OPENBSD_BUGS.md` 104).
//! - A glyph is read through rasops's `Glyph`: its index bounded to the font, its rows at the
//!   font's stride, a byte outside the font read as 0. The C indexes the font with
//!   `uc - firstchar` unchecked; its generic `putchar` reads four bytes a row whatever the
//!   stride and its 12 and 16-pixel versions a row's second byte, past the glyph of a loaded
//!   font whose stride is narrower and past the font at its last glyph (OPENBSD_BUGS 104).
//! - The cell is clipped to the screen (`RASOPS_CLIPPING`, OPENBSD_BUGS 84), to the grid the
//!   frame buffer has when the display is turned. A font one line high has no underline (the
//!   C writes the line above the cell).
//! - Kept as the C: for the widths the C draws with its stamp (8, 12 and 16 pixels), the
//!   blank cell is `uc == -1` (`(u_int)-1`, which no caller passes) and a space is drawn from
//!   the font's glyph for it; for the other widths, as the generic `putchar`, a space is the
//!   blank cell. The pixels differ only for a loaded font whose space is not blank.
//!
//! ## Redesign
//! - N7.9ac3: a function of the info, its mode and the cell, called by rasops's `match`
//!   (LZ's `unsafe fn`s over the cookie). The C's `rasops15_putchar8`, `12` and `16` (LZ's
//!   `putchar_stamp`) and the generic `rasops15_putchar` are one function: each line is
//!   composed on the stack, a 16-bit word a pixel, and stored with one `FrameBuf::put`, the
//!   blank cell and the underline with `FrameBuf::fill`. The C's (2x2)x1 stamp, two 32-bit
//!   words for each pattern of four pixels, holds those same words two by two, so it is
//!   not kept: a pixel is one select between two words, as cheap as the stamp's lookup per
//!   four pixels and without making 32 entries per character.

use core::sync::atomic::Ordering::Relaxed;

use hal::dev::fb::FbRows;

use crate::dev::rasops::rasops::{Glyph, Mode, RasopsInfo, ux};
use crate::dev::wscons::wsemul::WSATTR_UNDERLINE;

/// `rasops15_init`: the channels' default layout when the driver gave none, 5 bits each
/// with red low, green 6 bits at 16 bits a pixel.
pub(super) fn rasops15_init(ri: &RasopsInfo) {
    if ri.ri_rnum.load(Relaxed) == 0 {
        let sixteen = u8::from(ri.ri_depth.load(Relaxed) == 16);
        ri.ri_rnum.store(5, Relaxed);
        ri.ri_rpos.store(0, Relaxed);
        ri.ri_gnum.store(5 + sixteen, Relaxed);
        ri.ri_gpos.store(5, Relaxed);
        ri.ri_bnum.store(5, Relaxed);
        ri.ri_bpos.store(10 + sixteen, Relaxed);
    }
}

/// `rasops15_putchar` (and `rasops15_putchar8`, `12` and `16`): draw `uc` with `attr`'s
/// colours at (`row`, `col`) of the frame buffer's grid, and its underline.
pub(super) fn rasops15_putchar(ri: &RasopsInfo, m: Mode, row: i32, col: i32, uc: u32, attr: u32) {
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
        len: width * 2,
    };
    let bg = ri.devcmap(attr >> 16) as u16;
    let fg = ri.devcmap(attr >> 24) as u16;
    // The C's stamp versions test `(u_int)-1`, its generic one a space.
    let blank = if matches!(width, 8 | 12 | 16) {
        uc == u32::MAX
    } else {
        uc == u32::from(b' ')
    };

    if blank {
        let _ = fb.fill::<u16>(cell(rp, height), bg);
    } else {
        let g = Glyph::of(font, uc);
        let mut line = [0u16; 32];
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
        let _ = fb.fill::<u16>(cell(rp + l * stride, 1), fg);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's six tests over the kernel's info (the channels' defaults at 15 and 16 bits, the
    // stamp width's glyph and underline, the generic width drawing the same pixels, a space,
    // a 12 and a 16-pixel font), and the redesign's: the blank cell of the stamp widths and
    // of the others as the C's.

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

    /// The 16-bit word of pixel (`x`, `y`) of cell (`row`, `col`).
    fn cell_px(ri: &RasopsInfo, row: i32, col: i32, x: usize, y: usize) -> u16 {
        let g = ri.geometry();
        let off = g.bits
            + (row * g.yscale) as usize
            + (col * g.xscale) as usize
            + y * g.stride as usize
            + 2 * x;
        let mut b = [0u16];
        assert!(ri.fb().expect("fb").get(off, &mut b));
        b[0]
    }

    fn colours(ri: &RasopsInfo) -> (u16, u16) {
        let white = ri.devcmap(WSCOL_WHITE as u32) as u16;
        let blue = ri.devcmap(WSCOL_BLUE as u32) as u16;
        assert_ne!(white, blue);
        (white, blue)
    }

    /// The cell at (`row`, `col`) holds `uc` in white on blue, underlined.
    fn check_cell(ri: &RasopsInfo, row: i32, col: i32, uc: u8) {
        let font = ri.font().expect("font");
        let (fw, fh) = (font.fontwidth() as usize, font.fontheight() as usize);
        let (white, blue) = colours(ri);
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

    fn with_font(depth: i32, font: &'static WsFont, w: i32, h: i32) -> RasopsCfg {
        RasopsCfg {
            font: Some(font),
            ..cfg(depth, w, h, 0, 0)
        }
    }

    #[test]
    fn init_defaults_the_channel_layout() {
        let _g = setup();
        let (ri, _) = init(&cfg(16, 640, 480, 0, 0), 50, 160);
        let chans = |ri: &RasopsInfo| {
            [
                ri.ri_rnum.load(Relaxed),
                ri.ri_gnum.load(Relaxed),
                ri.ri_bnum.load(Relaxed),
                ri.ri_rpos.load(Relaxed),
                ri.ri_gpos.load(Relaxed),
                ri.ri_bpos.load(Relaxed),
            ]
        };
        assert_eq!(chans(ri), [5, 6, 5, 0, 5, 11]);
        let (ri, _) = init(&cfg(15, 640, 480, 0, 0), 50, 160);
        assert_eq!(chans(ri), [5, 5, 5, 0, 5, 10]);
    }

    #[test]
    fn the_stamp_putchar_draws_a_glyph_and_its_underline() {
        let _g = setup();
        let (ri, _) = init(&cfg(16, 640, 480, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 8);
        ri.putchar(1, 2, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 2, b'A');
        // The neighbouring cell is untouched.
        assert_eq!(cell_px(ri, 1, 3, 0, 0), 0x5a5a);
    }

    #[test]
    fn the_generic_putchar_draws_the_same() {
        // A width the C draws pixel by pixel: the same glyph pixels as the stamp's.
        let _g = setup();
        let (ri, _) = init(&with_font(16, synth(10, 16, 2, 8), 640, 480), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 10);
        ri.putchar(1, 2, u32::from(b'#'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 2, b'#');
        assert_eq!(cell_px(ri, 1, 2, 10, 0), 0x5a5a);
    }

    #[test]
    fn a_space_is_the_background() {
        // 15 bits, its own colours, the underline off.
        let _g = setup();
        let (ri, _) = init(&cfg(15, 640, 480, 0, 0), 50, 160);
        let a = (3 << 24) | (1 << 16);
        ri.putchar(0, 0, u32::from(b' '), a).expect("putchar");
        let blue = ri.devcmap(1) as u16;
        for y in 0..16 {
            for x in 0..8 {
                assert_eq!(cell_px(ri, 0, 0, x, y), blue);
            }
        }
    }

    #[test]
    fn a_twelve_pixel_font() {
        let _g = setup();
        let (ri, _) = init(&cfg(16, 1280, 800, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 12);
        ri.putchar(2, 3, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 2, 3, b'A');
    }

    #[test]
    fn a_sixteen_pixel_font() {
        let _g = setup();
        let (ri, _) = init(&with_font(16, &SPLEEN16X32, 1280, 800), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 16);
        ri.putchar(1, 1, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 1, b'A');
    }

    #[test]
    fn the_blank_cell_is_the_c_s_at_every_width() {
        // A font whose space glyph is not blank: at a stamp width the space is drawn from
        // it and `-1` is the blank cell; at another width the space is the blank cell.
        let _g = setup();
        let (ri, _) = init(&with_font(16, synth(8, 16, 1, 8), 640, 480), 50, 160);
        ri.putchar(0, 0, u32::from(b' '), attr(ri))
            .expect("putchar");
        check_cell(ri, 0, 0, b' ');
        ri.putchar(0, 1, u32::MAX, attr(ri)).expect("putchar");
        let (white, blue) = colours(ri);
        for x in 0..8 {
            assert_eq!(cell_px(ri, 0, 1, x, 0), blue);
            assert_eq!(cell_px(ri, 0, 1, x, 14), white);
        }

        let (ri, _) = init(&with_font(15, synth(10, 16, 2, 8), 640, 480), 50, 160);
        ri.putchar(0, 0, u32::from(b' '), attr(ri))
            .expect("putchar");
        let (white, blue) = colours(ri);
        for x in 0..10 {
            assert_eq!(cell_px(ri, 0, 0, x, 0), blue);
            assert_eq!(cell_px(ri, 0, 0, x, 14), white);
        }
    }
}
/* </TESTS> */

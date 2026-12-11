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
//! The 24-bit depth of rasops: OpenBSD `sys/dev/rasops/rasops24.c` (`rasops24` in GENERIC),
//! in the kernel. `putchar`, the channels' default layout and the fill of a pixel's three
//! bytes are the depth's: a pixel is the colour's bytes `c >> 16`, `c >> 8`, `c`; the rows
//! and columns are rasops's generic operations, whose erases fill through [`rasops24_fill`]
//! at this depth.
//!
//! Upstream: sys/dev/rasops/rasops24.c @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops24.rs@e8249449d905
//!
//! ## Deviations
//! - The underline of the 8, 12 and 16-pixel fonts is the foreground's pixels. The C's
//!   `rasops24_putchar8`, `12` and `16` write `STAMP_READ(52)`, the stamp's 14th word (two
//!   bytes of the background and two of the foreground), to every word of the line, and
//!   their blank cell writes the stamp's first word to every word: a word holds a pixel and
//!   a third, so the underline is a stripe of background and foreground bytes whenever
//!   the two colours differ, and the blank cell is stripes of its colour's channels when
//!   that colour is not a grey (`docs/OPENBSD_BUGS.md` 101; LZ kept the underline).
//! - rasops's erases fill a pixel's three bytes at this depth ([`rasops24_fill`]): the C's
//!   `rasops_eraserows` and `rasops_erasecols` fill 32-bit words of `ri_devcmap`, which at 24
//!   bits is the colour with its low byte again on top (`rasops_init_devcmap`), so an erased
//!   cell has a period of four bytes, not three, and its first pixel's bytes in the other
//!   order than `putchar`'s (OPENBSD_BUGS 102). The pixels differ only for a colour that is
//!   not a grey.
//! - Centred (`RI_CENTER`), the text area may start on a byte that is not a pixel's first
//!   (the C's `& ~3` of half the spare bytes), and the C's full clear fills from each
//!   line's first byte, out of step with the cells; here the full clear's pixels are in
//!   step with the cells' (`rasops24_fill`'s `phase`), `ri_bits` staying the C's
//!   (OPENBSD_BUGS 103). It differs only for a colour that is not a grey.
//! - The C keeps one `static` stamp for every display, remade when the attribute changes,
//!   with a counter (`stamp_mutex`, not atomic) that sends a nested call to the generic
//!   `putchar`; a second CPU may remake it under a first one's drawing. Here no stamp is
//!   shared: each pixel is its colour's three bytes (OPENBSD_BUGS 100).
//! - A glyph is read through rasops's `Glyph`: its index bounded to the font, its rows at the
//!   font's stride, a byte outside the font read as 0. The C indexes the font with
//!   `uc - firstchar` unchecked; its generic `putchar` reads four bytes a row whatever the
//!   stride and its 12 and 16-pixel versions a row's second byte, past the glyph of a loaded
//!   font whose stride is narrower and past the font at its last glyph (OPENBSD_BUGS 100).
//! - The cell is clipped to the screen (`RASOPS_CLIPPING`, OPENBSD_BUGS 84), to the grid the
//!   frame buffer has when the display is turned. A font one line high has no underline (the
//!   C writes the line above the cell).
//! - Kept as the C: for the widths the C draws with its stamp (8, 12 and 16 pixels), the
//!   blank cell is `uc == -1` (`(u_int)-1`, which no caller passes) and a space is drawn from
//!   the font's glyph for it; for the other widths, as the generic `putchar`, a space is the
//!   blank cell. The pixels differ only for a loaded font whose space is not blank.
//! - `RI_BSWAP` is not honoured: the C's stamp words are byte-swapped on a little-endian
//!   machine unless it is set (no arm64 driver sets it; rasops's Deviations).
//!
//! ## Redesign
//! - N7.9ac3: a function of the info, its mode and the cell, called by rasops's `match`
//!   (LZ's `unsafe fn`s over the cookie). The C's `rasops24_putchar8`, `12` and `16` (LZ's
//!   `putchar_stamp`) and the generic `rasops24_putchar` are one function: each line is
//!   composed on the stack, three bytes a pixel, and stored with one `FrameBuf::put`; the
//!   blank cell and the underline are [`rasops24_fill`]s. The C's stamp holds those same
//!   bytes in three 32-bit words for each pattern of four pixels, so it is not kept: a
//!   pixel is one select between two colours' bytes.
//! - [`rasops24_fill`] is the fill of a rectangle with one colour's pixels, for this
//!   module and rasops's erases: each line is stored from a 64-pixel pattern on the stack,
//!   one `FrameBuf::put` for each 192 bytes (the C's erases store a 32-bit word at a time).

use core::sync::atomic::Ordering::Relaxed;

use hal::dev::fb::{FbRows, FrameBuf};

use crate::dev::rasops::rasops::{Glyph, Mode, RasopsInfo, ux};
use crate::dev::wscons::wsemul::WSATTR_UNDERLINE;

/// The pixels of [`rasops24_fill`]'s pattern: 64, a multiple of 4 and of the 3 bytes of a
/// pixel, so the pattern starts each store on a pixel.
const FILL_PIXELS: usize = 64;

/// `rasops24_init`: the channels' default layout (red in the low byte, then green and blue)
/// when the driver gave none.
pub(super) fn rasops24_init(ri: &RasopsInfo) {
    if ri.ri_rnum.load(Relaxed) == 0 {
        ri.ri_rnum.store(8, Relaxed);
        ri.ri_rpos.store(0, Relaxed);
        ri.ri_gnum.store(8, Relaxed);
        ri.ri_gpos.store(8, Relaxed);
        ri.ri_bnum.store(8, Relaxed);
        ri.ri_bpos.store(16, Relaxed);
    }
}

/// The three bytes of colour `c`'s pixel, as `putchar` stores them.
const fn pixel(c: u32) -> [u8; 3] {
    [(c >> 16) as u8, (c >> 8) as u8, c as u8]
}

/// Fill `r` with colour `c`'s pixels, each line from `r.off + l * r.stride` on, `r.len`
/// bytes, the first of them byte `phase` (0, 1 or 2) of a pixel: 0 where the line starts
/// on a pixel (a cell, an erase), the frame buffer's own phase for the full clear, whose
/// lines start at the frame buffer's first byte and whose pixels must meet the cells'.
pub(super) fn rasops24_fill(fb: &FrameBuf, r: FbRows, c: u32, phase: usize) {
    let px = pixel(c);
    let mut pat = [0u8; FILL_PIXELS * 3];
    for (i, b) in pat.iter_mut().enumerate() {
        *b = px[i % 3];
    }
    let phase = phase % 3;
    // Whole pixels a store, so every store starts at the same byte of a pixel.
    let most = pat.len() - 3;
    for l in 0..r.rows {
        let mut off = r.off + l * r.stride;
        let mut left = r.len;
        while left > 0 {
            let n = left.min(most);
            let _ = fb.put(off, &pat[phase..phase + n]);
            off += n;
            left -= n;
        }
    }
}

/// `rasops24_putchar` (and `rasops24_putchar8`, `12` and `16`): draw `uc` with `attr`'s
/// colours at (`row`, `col`) of the frame buffer's grid, and its underline.
pub(super) fn rasops24_putchar(ri: &RasopsInfo, m: Mode, row: i32, col: i32, uc: u32, attr: u32) {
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
        len: width * 3,
    };
    let bg = ri.devcmap(attr >> 16);
    let fg = ri.devcmap(attr >> 24);
    // The C's stamp versions test `(u_int)-1`, its generic one a space.
    let blank = if matches!(width, 8 | 12 | 16) {
        uc == u32::MAX
    } else {
        uc == u32::from(b' ')
    };

    if blank {
        rasops24_fill(fb, cell(rp, height), bg, 0);
    } else {
        let (on, off) = (pixel(fg), pixel(bg));
        let g = Glyph::of(font, uc);
        let mut line = [0u8; 32 * 3];
        let line = &mut line[..width * 3];
        for l in 0..height {
            let bits = g.row(l);
            for (k, p) in line.as_chunks_mut::<3>().0.iter_mut().enumerate() {
                *p = if (bits << k) & 0x8000_0000 != 0 {
                    on
                } else {
                    off
                };
            }
            let _ = fb.put(rp + l * stride, line);
        }
    }

    if attr & WSATTR_UNDERLINE as u32 != 0
        && let Some(l) = height.checked_sub(2)
    {
        rasops24_fill(fb, cell(rp + l * stride, 1), fg, 0);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's six tests over the kernel's info (the channels' defaults, the generic width's
    // glyph and underline, a stamp width drawing the same glyph, a 12 and a 16-pixel font, a
    // space), and the redesign's: the stamp widths' underline in the foreground
    // (OPENBSD_BUGS 101), the erases in whole pixels of a colour that is not a grey
    // (OPENBSD_BUGS 102), the blank cell as the C's.

    use super::*;
    use std::vec;

    use crate::dev::rasops::rasops::tests::{cfg, init, setup, synth};
    use crate::dev::rasops::rasops::{RI_CENTER, RI_FULLCLEAR, RasopsCfg, RasopsInfo};
    use crate::dev::wscons::wsemul::{
        WSATTR_WSCOLORS, WSCOL_BLUE, WSCOL_RED, WSCOL_WHITE, WsEmulOps,
    };
    use crate::dev::wsfont::spleen16x32::SPLEEN16X32;
    use crate::dev::wsfont::wsfont::WsFont;

    /// White on blue, underlined.
    fn attr(ri: &RasopsInfo) -> u32 {
        ri.pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_UNDERLINE)
            .expect("colours pack")
    }

    /// The three bytes at byte `off` of the frame buffer.
    fn bytes_at(ri: &RasopsInfo, off: usize) -> [u8; 3] {
        let mut b = [0u8; 3];
        assert!(ri.fb().expect("fb").get(off, &mut b));
        b
    }

    /// The three bytes of pixel (`x`, `y`) of cell (`row`, `col`).
    fn cell_px(ri: &RasopsInfo, row: i32, col: i32, x: usize, y: usize) -> [u8; 3] {
        let g = ri.geometry();
        bytes_at(
            ri,
            g.bits
                + (row * g.yscale) as usize
                + (col * g.xscale) as usize
                + y * g.stride as usize
                + 3 * x,
        )
    }

    fn colours(ri: &RasopsInfo) -> ([u8; 3], [u8; 3]) {
        let white = pixel(ri.devcmap(WSCOL_WHITE as u32));
        let blue = pixel(ri.devcmap(WSCOL_BLUE as u32));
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

    fn with_font(font: &'static WsFont, w: i32, h: i32, flg: i32) -> RasopsCfg {
        RasopsCfg {
            font: Some(font),
            ..cfg(24, w, h, 0, flg)
        }
    }

    #[test]
    fn init_defaults_the_channel_layout() {
        let _g = setup();
        let (ri, _) = init(&cfg(24, 640, 480, 0, 0), 50, 160);
        let chans = [
            ri.ri_rnum.load(Relaxed),
            ri.ri_gnum.load(Relaxed),
            ri.ri_bnum.load(Relaxed),
            ri.ri_rpos.load(Relaxed),
            ri.ri_gpos.load(Relaxed),
            ri.ri_bpos.load(Relaxed),
        ];
        assert_eq!(chans, [8, 8, 8, 0, 8, 16]);
    }

    #[test]
    fn the_generic_putchar_draws_a_glyph_and_its_underline() {
        let _g = setup();
        let (ri, _) = init(&with_font(synth(10, 16, 2, 8), 640, 480, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 10);
        ri.putchar(1, 2, u32::from(b'#'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 2, b'#');
        // The pixel after the cell is untouched.
        assert_eq!(cell_px(ri, 1, 2, 10, 0), [0x5a; 3]);
    }

    #[test]
    fn the_stamp_putchar_draws_the_same_glyph() {
        // The stamp's width, with its underline in the foreground (the C's is striped).
        let _g = setup();
        let (ri, _) = init(&cfg(24, 640, 480, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 8);
        ri.putchar(1, 2, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 2, b'A');
    }

    #[test]
    fn a_twelve_pixel_font() {
        let _g = setup();
        let (ri, _) = init(&cfg(24, 1280, 800, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 12);
        ri.putchar(2, 3, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 2, 3, b'A');
    }

    #[test]
    fn a_space_is_the_background() {
        let _g = setup();
        let (ri, _) = init(&cfg(24, 640, 480, 0, 0), 50, 160);
        let a = attr(ri) & !(WSATTR_UNDERLINE as u32);
        ri.putchar(0, 0, u32::from(b' '), a).expect("putchar");
        let (_, blue) = colours(ri);
        for y in 0..16 {
            for x in 0..8 {
                assert_eq!(cell_px(ri, 0, 0, x, y), blue);
            }
        }
    }

    #[test]
    fn a_sixteen_pixel_font() {
        let _g = setup();
        let (ri, _) = init(&with_font(&SPLEEN16X32, 1280, 800, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 16);
        ri.putchar(1, 1, u32::from(b'A'), attr(ri))
            .expect("putchar");
        check_cell(ri, 1, 1, b'A');
    }

    #[test]
    fn the_blank_cell_is_the_c_s_at_every_width() {
        let _g = setup();
        let (ri, _) = init(&with_font(synth(8, 16, 1, 8), 640, 480, 0), 50, 160);
        ri.putchar(0, 0, u32::from(b' '), attr(ri))
            .expect("putchar");
        check_cell(ri, 0, 0, b' ');
        ri.putchar(0, 1, u32::MAX, attr(ri)).expect("putchar");
        let (white, blue) = colours(ri);
        for x in 0..8 {
            assert_eq!(cell_px(ri, 0, 1, x, 0), blue);
            assert_eq!(cell_px(ri, 0, 1, x, 14), white);
        }

        let (ri, _) = init(&with_font(synth(10, 16, 2, 8), 640, 480, 0), 50, 160);
        ri.putchar(0, 0, u32::from(b' '), attr(ri))
            .expect("putchar");
        let (white, blue) = colours(ri);
        for x in 0..10 {
            assert_eq!(cell_px(ri, 0, 0, x, 0), blue);
            assert_eq!(cell_px(ri, 0, 0, x, 14), white);
        }
    }

    #[test]
    fn the_erases_fill_whole_pixels() {
        // Red, not a grey: every erased pixel is red's three bytes, in putchar's order.
        let _g = setup();
        let (ri, _) = init(&cfg(24, 640, 480, 0, 0), 50, 160);
        let red = ri
            .pack_attr(WSCOL_WHITE, WSCOL_RED, WSATTR_WSCOLORS)
            .expect("attr");
        let want = pixel(ri.devcmap(WSCOL_RED as u32));
        assert_ne!(want[0], want[2]);
        // One cell (24 bytes, the C's word loop), then a run of columns (its slop path).
        ri.erasecols(2, 3, 1, red).expect("erasecols");
        ri.erasecols(3, 1, 7, red).expect("erasecols");
        for y in 0..16 {
            for x in 0..8 {
                assert_eq!(cell_px(ri, 2, 3, x, y), want, "cell pixel {x},{y}");
            }
            for x in 0..56 {
                assert_eq!(cell_px(ri, 3, 1, x, y), want, "run pixel {x},{y}");
            }
        }
        assert_eq!(cell_px(ri, 2, 4, 0, 0), [0x5a; 3]);
        assert_eq!(cell_px(ri, 3, 8, 0, 0), [0x5a; 3]);
        ri.eraserows(5, 2, red).expect("eraserows");
        let g = ri.geometry();
        for x in 0..g.emuwidth as usize {
            assert_eq!(cell_px(ri, 5, 0, x, 0), want, "row pixel {x}");
            assert_eq!(cell_px(ri, 6, 0, x, 15), want, "row pixel {x}");
        }
        assert_eq!(cell_px(ri, 7, 0, 0, 0), [0x5a; 3]);

        // The full clear: every line of the frame buffer from its first byte.
        let (ri, _) = init(&cfg(24, 640, 480, 0, RI_FULLCLEAR), 50, 160);
        let rows = ri.geometry().rows;
        ri.eraserows(0, rows, red).expect("eraserows");
        let stride = ri.geometry().stride as usize;
        for y in [0, 239, 479] {
            for x in [0, 1, 213, 639] {
                assert_eq!(bytes_at(ri, y * stride + 3 * x), want, "pixel {x},{y}");
            }
        }

        // A stride that is not whole pixels (1928 bytes: 642 pixels and 2): the full clear
        // writes the whole line, as the C's words do, so a grey leaves no byte of the
        // padding behind (the C's bytes exactly, a grey's being all equal).
        let (ri, _) = init(&cfg(24, 640, 480, 8, RI_FULLCLEAR), 50, 160);
        let grey = ri
            .pack_attr(WSCOL_BLUE, WSCOL_WHITE, WSATTR_WSCOLORS)
            .expect("grey");
        let g = pixel(ri.devcmap(WSCOL_WHITE as u32));
        assert_eq!(g, [g[0]; 3], "white is a grey");
        let rows = ri.geometry().rows;
        ri.eraserows(0, rows, grey).expect("eraserows");
        let stride = ri.geometry().stride as usize;
        assert_eq!(stride % 3, 2);
        for y in [0, 1, 479] {
            let mut line = vec![0u8; stride];
            assert!(ri.fb().expect("fb").get(y * stride, &mut line));
            assert!(line.iter().all(|&b| b == g[0]), "line {y}");
        }

        // 80 columns of 8 pixels centred on a 644-pixel line: the text area starts 4 bytes
        // in (the C's `& ~3` of 6), not on a pixel of the line: the full clear's pixels are in step with the
        // cells', so a colour that is not a grey is that colour under the text area and in
        // the left margin (docs/OPENBSD_BUGS.md 103).
        let (ri, _) = init(&cfg(24, 644, 480, 0, RI_CENTER | RI_FULLCLEAR), 30, 80);
        let g = ri.geometry();
        let (bits, stride) = (g.bits, g.stride as usize);
        assert_eq!(bits % stride, 4);
        let rows = g.rows;
        ri.eraserows(0, rows, red).expect("eraserows");
        for y in [0, 7, 479 - g.yorigin as usize] {
            for x in [0, 1, 300, g.emuwidth as usize - 1] {
                assert_eq!(
                    bytes_at(ri, bits + y * stride + 3 * x),
                    want,
                    "cell pixel {x},{y}"
                );
            }
            assert_eq!(
                bytes_at(ri, bits + y * stride - 3),
                want,
                "margin, line {y}"
            );
        }
    }
}
/* </TESTS> */

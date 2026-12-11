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
//! The 32-bit depth of rasops: OpenBSD `sys/dev/rasops/rasops32.c` (`rasops32` in GENERIC),
//! in the kernel. Only `putchar` is the depth's; the rows and columns are rasops's generic
//! operations.
//!
//! Upstream: sys/dev/rasops/rasops32.c @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops32.rs@e8249449d905
//!
//! ## Deviations
//! - A glyph's rows are `ri_stride` bytes apart: the C steps through the frame buffer in
//!   64-bit words (`ri_stride >> 3`), which shears every glyph on a frame buffer whose
//!   stride is not a multiple of 8 bytes (`docs/OPENBSD_BUGS.md` 77).
//! - A glyph is read through rasops's `Glyph`: its index bounded to the font (the C reads
//!   past the font for a character it lacks, OPENBSD_BUGS 78) and its rows at the font's
//!   stride, a byte outside the font read as 0 (the C's two-pixel cases step by the width's
//!   bytes, not the stride: the wrong rows of a loaded font whose stride is wider, past the
//!   glyph of one whose stride is narrower; its per-pixel case reads four bytes a row
//!   whatever the stride, past the font at its last glyph's last row; OPENBSD_BUGS 79).
//! - The cell is clipped to the screen (`RASOPS_CLIPPING`, the C's own test), to the grid
//!   the frame buffer has when the display is turned.
//!
//! ## Redesign
//! - N7.9ac2: a function of the info, its mode and the cell, called by rasops's `match`
//!   (LZ's `unsafe fn` over the cookie in `ri_ops.putchar`). The C's two-pixel table is kept
//!   for every even width (the C's cases are 6, 8, 12, 16 and 32; the pixels are the same):
//!   each glyph row is composed in a line of 64-bit words and stored with one
//!   `FrameBuf::put`, two pixels a word as the C's stores; an odd width is one 32-bit word a
//!   pixel, as the C's default case. A space and the underline are `FrameBuf::fill`s.

use core::sync::atomic::Ordering::Relaxed;

use hal::dev::fb::FbRows;
use sysdefs::base::errno::Errno;

use crate::dev::rasops::rasops::{Glyph, Mode, RasopsInfo, Rot};
use crate::dev::wscons::wsemul::WSATTR_UNDERLINE;

/// `rasops32_init`: the channels' default layout (red in the low byte, then green and blue)
/// when the driver gave none.
pub(super) fn rasops32_init(ri: &RasopsInfo) {
    if ri.ri_rnum.load(Relaxed) == 0 {
        ri.ri_rnum.store(8, Relaxed);
        ri.ri_rpos.store(0, Relaxed);
        ri.ri_gnum.store(8, Relaxed);
        ri.ri_gpos.store(8, Relaxed);
        ri.ri_bnum.store(8, Relaxed);
        ri.ri_bpos.store(16, Relaxed);
    }
}

/// Two pixels, `a` then `b`, as one little-endian 64-bit word.
const fn pair(a: u32, b: u32) -> u64 {
    (a as u64) | ((b as u64) << 32)
}

/// `rasops32_putchar`: draw `uc` with `attr`'s colours at (`row`, `col`) of the frame
/// buffer's grid, and its underline.
pub(super) fn rasops32_putchar(
    ri: &RasopsInfo,
    m: Mode,
    row: i32,
    col: i32,
    uc: u32,
    attr: u32,
) -> Result<(), Errno> {
    // The frame buffer's own grid: the turned screen's columns are its rows.
    let (rows, cols) = (ri.ri_rows.load(Relaxed), ri.ri_cols.load(Relaxed));
    let (rows, cols) = if m.rot == Rot::None {
        (rows, cols)
    } else {
        (cols, rows)
    };
    if !(0..rows).contains(&row) || !(0..cols).contains(&col) {
        return Ok(());
    }
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return Ok(());
    };
    let Some(rp) = ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed))
        + i64::from(col) * i64::from(ri.ri_xscale.load(Relaxed)))
    else {
        return Ok(());
    };
    let height = font.fontheight() as usize;
    // At most 32: `rasops_reconfig` refuses a wider font.
    let width = (font.fontwidth() as usize).min(32);
    let stride = usize::try_from(ri.ri_stride.load(Relaxed)).unwrap_or(0);
    let b = ri.devcmap(attr >> 16);
    let f = ri.devcmap(attr >> 24);

    if uc == u32::from(b' ') {
        let _ = fb.fill::<u32>(
            FbRows {
                off: rp,
                stride,
                rows: height,
                len: width * 4,
            },
            b,
        );
    } else if width % 2 == 0 {
        // Two pixels a word, by the glyph's bits two at a time, the leftmost first.
        let q = [pair(b, b), pair(b, f), pair(f, b), pair(f, f)];
        let g = Glyph::of(font, uc);
        let mut line = [0u64; 16];
        let line = &mut line[..width / 2];
        for l in 0..height {
            let bits = g.row(l);
            for (k, w) in line.iter_mut().enumerate() {
                *w = q[((bits >> (30 - 2 * k)) & 3) as usize];
            }
            let _ = fb.put(rp + l * stride, line);
        }
    } else {
        let g = Glyph::of(font, uc);
        let mut line = [0u32; 32];
        let line = &mut line[..width];
        for l in 0..height {
            let bits = g.row(l);
            for (k, p) in line.iter_mut().enumerate() {
                *p = if (bits << k) & 0x8000_0000 != 0 { f } else { b };
            }
            let _ = fb.put(rp + l * stride, line);
        }
    }

    if attr & WSATTR_UNDERLINE as u32 != 0
        && let Some(last) = height.checked_sub(1)
    {
        let _ = fb.fill::<u32>(
            FbRows {
                off: rp + last * stride,
                stride,
                rows: 1,
                len: width * 4,
            },
            f,
        );
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's test of a glyph and its underline, and the redesign's: every even width drawn
    // two pixels a word and the odd ones a pixel at a time against a reference drawn from
    // the font's bits, on a frame buffer whose stride is not a multiple of 8 bytes (the C's
    // shear), with characters outside the font and a font whose stride is narrower than its
    // width (bounded reads).

    use std::boxed::Box;

    use hal::mem::malloc::{M_WAITOK, MArray};
    use sysdefs::dev::wscons::io::{WSDISPLAY_FONTENC_ISO, WSDISPLAY_FONTORDER_L2R, WsdisplayFont};

    use super::*;
    use crate::dev::device::M_DEVBUF;
    use crate::dev::rasops::rasops::tests::{cell_px, cfg, init, px, setup};
    use crate::dev::rasops::rasops::{RI_CENTER, RasopsCfg};
    use crate::dev::wscons::wsemul::{
        WSATTR_HILIT, WSATTR_REVERSE, WSATTR_WSCOLORS, WSCOL_BLUE, WSCOL_RED, WSCOL_WHITE,
        WsEmulOps,
    };
    use crate::dev::wsfont::spleen8x16::SPLEEN8X16;
    use crate::dev::wsfont::spleen12x24::SPLEEN12X24;
    use crate::dev::wsfont::spleen16x32::SPLEEN16X32;
    use crate::dev::wsfont::spleen32x64::SPLEEN32X64;
    use crate::dev::wsfont::wsfont::WsFont;

    /// A font of `numchars` glyphs from `firstchar` 32, `w` by `h`, `stride` bytes a row, its
    /// bytes a pattern, as LDFONT would give it.
    fn synth(w: u32, h: u32, stride: u32, numchars: i32) -> &'static WsFont {
        let mut f = WsdisplayFont {
            firstchar: 32,
            numchars,
            encoding: WSDISPLAY_FONTENC_ISO,
            fontwidth: w,
            fontheight: h,
            stride,
            bitorder: WSDISPLAY_FONTORDER_L2R,
            byteorder: WSDISPLAY_FONTORDER_L2R,
            ..WsdisplayFont::default()
        };
        f.name[..5].copy_from_slice(b"synth");
        let n = (h * stride) as usize * numchars as usize;
        let data = MArray::new(M_DEVBUF, M_WAITOK, n, |i| (i as u8).wrapping_mul(37) ^ 0x5a)
            .expect("glyphs");
        Box::leak(Box::new(WsFont::loaded(&f, data).expect("font")))
    }

    /// The pixel (`x`, `y`) of `uc` drawn with `fg` on `bg`, from the font's bits: the glyph
    /// bounded to the font, a bit past the row's stride or the font's data clear.
    fn reference(font: &WsFont, uc: u32, x: usize, y: usize, fg: u32, bg: u32, ul: bool) -> u32 {
        if ul && y + 1 == font.fontheight() as usize {
            return fg;
        }
        if uc == u32::from(b' ') {
            return bg;
        }
        let idx = (i64::from(uc) - i64::from(font.firstchar))
            .clamp(0, i64::from(font.numchars()) - 1) as usize;
        let stride = font.stride() as usize;
        let byte = x / 8;
        if byte >= stride || byte >= 4 {
            return bg;
        }
        let at = idx * font.fontheight() as usize * stride + y * stride + byte;
        let set = font
            .data()
            .get(at)
            .is_some_and(|b| b & (0x80 >> (x % 8)) != 0);
        if set { fg } else { bg }
    }

    #[test]
    fn draws_a_glyph_and_its_underline() {
        let _g = setup();
        let (ri, _) = init(&cfg(32, 640, 480, 0, 0), 25, 80);
        let attr = ri
            .pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_UNDERLINE)
            .expect("attr");
        ri.putchar(1, 2, u32::from(b'A'), attr).expect("putchar");
        let (white, blue) = (
            ri.devcmap(WSCOL_WHITE as u32),
            ri.devcmap(WSCOL_BLUE as u32),
        );
        assert!((0..8).all(|x| px(ri, cell_px(ri, 1, 2, x, 15)) == white));
        let body: std::vec::Vec<u32> = (0..15)
            .flat_map(|y| (0..8).map(move |x| (x, y)))
            .map(|(x, y)| px(ri, cell_px(ri, 1, 2, x, y)))
            .collect();
        assert!(body.contains(&white) && body.contains(&blue));
        assert!(body.iter().all(|&p| p == white || p == blue));
    }

    #[test]
    fn putchar_matches_the_reference_renderer() {
        let _g = setup();
        let fonts: [&'static WsFont; 9] = [
            synth(6, 10, 1, 96),
            synth(7, 9, 1, 96),
            synth(5, 8, 1, 3),
            synth(16, 4, 1, 3),
            synth(10, 6, 2, 96),
            &SPLEEN8X16,
            &SPLEEN12X24,
            &SPLEEN16X32,
            &SPLEEN32X64,
        ];
        for font in fonts {
            // 4 bytes past each line: a stride that is not a multiple of 8.
            let c = RasopsCfg {
                font: Some(font),
                ..cfg(32, 700, 660, 4, RI_CENTER)
            };
            let (ri, _) = init(&c, 10, 20);
            let (fw, fh) = (font.fontwidth() as usize, font.fontheight() as usize);
            let attrs = [
                ri.pack_attr(WSCOL_WHITE, WSCOL_BLUE, WSATTR_WSCOLORS)
                    .expect("attr"),
                ri.pack_attr(WSCOL_RED, WSCOL_BLUE, WSATTR_WSCOLORS | WSATTR_HILIT)
                    .expect("attr"),
                ri.pack_attr(WSCOL_RED, WSCOL_WHITE, WSATTR_WSCOLORS | WSATTR_REVERSE)
                    .expect("attr"),
                ri.pack_attr(0, 0, WSATTR_UNDERLINE).expect("attr"),
            ];
            let last = font.firstchar as u32 + font.numchars() as u32 - 1;
            let chars = [
                u32::from(b' '),
                u32::from(b'A'),
                u32::from(b'g'),
                33,
                last,
                last + 9,
                3,
            ];
            for (i, &attr) in attrs.iter().enumerate() {
                for (j, &uc) in chars.iter().enumerate() {
                    let (row, col) = (i as i32 + 1, j as i32 + 2);
                    ri.putchar(row, col, uc, attr).expect("putchar");
                    let fg = ri.devcmap(attr >> 24);
                    let bg = ri.devcmap(attr >> 16);
                    let ul = attr & WSATTR_UNDERLINE as u32 != 0;
                    for y in 0..fh {
                        for x in 0..fw {
                            assert_eq!(
                                px(ri, cell_px(ri, row, col, x, y)),
                                reference(font, uc, x, y, fg, bg, ul),
                                "font {fw}x{fh}, char {uc}, attr {attr:#x}, pixel ({x}, {y})"
                            );
                        }
                    }
                    // Nothing past the cell: the next one is not drawn yet.
                    assert!(
                        (0..fh).all(|y| px(ri, cell_px(ri, row, col + 1, 0, y)) == 0x5a5a_5a5a)
                    );
                }
            }
        }
    }
}
/* </TESTS> */

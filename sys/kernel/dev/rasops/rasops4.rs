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
//! The 4-bit depth of rasops: OpenBSD `sys/dev/rasops/rasops4.c` (no arm64 or amd64 driver
//! asks for it), in the kernel.
//!
//! Upstream: sys/dev/rasops/rasops4.c @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops4.rs@e8249449d905
//!
//! `putchar` for 8, 12 and 16 pixel wide fonts through a 4x1 stamp, the 16 patterns of four
//! pixels as 16-bit words: two pixels a byte, the left one in the high nibble. The row and
//! column operations are rasops's generic ones.
//!
//! ## Deviations
//! - A font of another width is refused by `rasops_reconfig` (`EINVAL`, and the C's message
//!   printed), where the C panics (`docs/OPENBSD_BUGS.md` 100): its generic `putchar` is a
//!   stub that answers `EAGAIN` ("XXX punt") and its `#ifdef notyet` body was never
//!   finished. So the C's choice of the bit operations for an odd width
//!   (`rasops4_erasecols`, `rasops4_copycols`, `rasops4_do_cursor`, after the panic) is
//!   never reached, and they are not here.
//! - The stamp is made for each character from its attribute, on the stack. The C keeps one
//!   `static` stamp for every display, remade when the attribute changes, with a counter
//!   (`stamp_mutex`, not atomic) that sends a nested call to the generic stub; a second CPU
//!   may remake it under a first one's drawing (OPENBSD_BUGS 101). So no call here answers
//!   `EAGAIN`.
//! - A glyph is read through rasops's `Glyph`: its index bounded to the font, its rows at the
//!   font's stride, a byte outside the font read as 0; the C indexes the font with
//!   `uc - firstchar` unchecked and reads a 12 or 16-pixel row's second byte whatever the
//!   stride, past the glyph of a loaded font one byte a row and past the font at its last
//!   glyph (OPENBSD_BUGS 101).
//! - The cell is clipped to the screen (`RASOPS_CLIPPING`, OPENBSD_BUGS 84), to the grid the
//!   frame buffer has when the display is turned. The underline is the cell's line before
//!   last, as the C's; a font one line high has none (the C writes the line above the cell).
//!
//! ## Redesign
//! - N7.9ac3: a function of the info, its mode and the cell, called by rasops's `match`
//!   (LZ's `unsafe fn`s over the cookie). The C's `rasops4_putchar8`, `12` and `16` are one
//!   function of the number of 16-bit words a line ([`rasops4_putchar`]), as LZ's
//!   `putchar_stamp`; each line is composed on the stack and stored with one
//!   `FrameBuf::put` of its 2, 3 or 4 words, a space and the underline with `FrameBuf::fill`.
//!   `rasops4_makestamp` returns the stamp (LZ's statics `STAMP`, `STAMP_ATTR` and
//!   `STAMP_MUTEX` are gone).
//! - The name [`rasops4_putchar`] is the merged `putchar8`, `12` and `16`, not LZ's item of
//!   that name: that one was the C's generic `rasops4_putchar`, a stub answering `EAGAIN`
//!   ("XXX punt"), which no configuration reaches here since `rasops4_init` refuses the
//!   widths it served (Deviations).
//! - Cost against the C: the stamp's 16 words are made at each `putchar` (the C reuses its
//!   stamp while the attribute does not change): 16 table entries beside a glyph's 16 to 128
//!   stores; caching it per display under the draw's own words is N12's, if
//!   `rasops.putchar` at this depth is ever measured.

use core::sync::atomic::Ordering::Relaxed;

use hal::dev::fb::FbRows;
use sysdefs::base::errno::Errno;

use crate::base::prf::printf;
use crate::dev::rasops::rasops::{Glyph, Mode, RasopsInfo, ux};
use crate::dev::wscons::wsemul::WSATTR_UNDERLINE;
use crate::dev::wsfont::wsfont::WsFont;

/// `rasops4_init`: the font's width checked: 8, 12 or 16 pixels, those the stamp draws.
pub(super) fn rasops4_init(ri: &RasopsInfo) -> Result<(), Errno> {
    if let Some(8 | 12 | 16) = ri.font().map(WsFont::fontwidth) {
        Ok(())
    } else {
        printf(format_args!(
            "fontwidth not 8/12/16 or RASOPS_SMALL - fixme!\n"
        ));
        Err(Errno::EINVAL)
    }
}

/// `rasops4_makestamp`: the stamp of `attr`, the 16-bit word of each pattern of four pixels
/// (bit 3 of the pattern the leftmost): two pixels a byte, the left one in the high nibble.
pub(super) fn rasops4_makestamp(ri: &RasopsInfo, attr: u32) -> [u16; 16] {
    let fg = (ri.devcmap(attr >> 24) & 0xf) as u16;
    let bg = (ri.devcmap(attr >> 16) & 0xf) as u16;
    let px = |on: bool| if on { fg } else { bg };
    core::array::from_fn(|i| {
        (px(i & 8 != 0) << 4) | px(i & 4 != 0) | (px(i & 2 != 0) << 12) | (px(i & 1 != 0) << 8)
    })
}

/// `rasops4_putchar8`, `12` and `16`: draw `uc` with `attr`'s colours at (`row`, `col`) of the
/// frame buffer's grid with the stamp, and its underline.
pub(super) fn rasops4_putchar(ri: &RasopsInfo, m: Mode, row: i32, col: i32, uc: u32, attr: u32) {
    if !ri.in_grid(m, row, col) {
        return;
    }
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return;
    };
    // One word a glyph nibble: 2, 3 or 4 (`rasops4_init` refuses any other width).
    let n = match font.fontwidth() {
        w @ (8 | 12 | 16) => w as usize / 4,
        _ => return,
    };
    let Some(rp) = ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed))
        + i64::from(col) * i64::from(ri.ri_xscale.load(Relaxed)))
    else {
        return;
    };
    let height = font.fontheight() as usize;
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let stamp = rasops4_makestamp(ri, attr);
    let line = |off: usize, rows: usize| FbRows {
        off,
        stride,
        rows,
        len: n * 2,
    };

    if uc == u32::from(b' ') {
        let _ = fb.fill::<u16>(line(rp, height), stamp[0]);
    } else {
        let g = Glyph::of(font, uc);
        let mut w = [0u16; 4];
        let w = &mut w[..n];
        for l in 0..height {
            let bits = g.row(l);
            for (k, x) in w.iter_mut().enumerate() {
                *x = stamp[((bits >> (28 - 4 * k)) & 0xf) as usize];
            }
            let _ = fb.put(rp + l * stride, w);
        }
    }

    if attr & WSATTR_UNDERLINE as u32 != 0
        && let Some(l) = height.checked_sub(2)
    {
        let _ = fb.fill::<u16>(line(rp + l * stride, 1), stamp[15]);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's four tests over the kernel's info (the stamp, a glyph and its underline, a space,
    // the columns erased and copied, here by rasops's generic operations, which the C uses
    // for every width it draws), and the redesign's: a width the stamp cannot draw refused.

    use std::vec::Vec;

    use super::*;
    use crate::dev::rasops::rasops::tests::{cfg, fb, info, init, setup, words};
    use crate::dev::rasops::rasops::{RasopsCfg, rasops_init};
    use crate::dev::wscons::wsemul::WsEmulOps;
    use crate::dev::wsfont::spleen32x64::SPLEEN32X64;

    /// The colour index (0..16) of pixel `x` on line `y`: two pixels a byte, the left one in
    /// the high nibble.
    fn pixel(bytes: &[u8], stride: usize, x: usize, y: usize) -> u8 {
        (bytes[y * stride + x / 2] >> (4 * (1 - x % 2))) & 0xf
    }

    fn bytes(ri: &RasopsInfo) -> Vec<u8> {
        words(ri).iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// Foreground colour 7, background 4, underlined: a 4-bit info packs mono attributes, so
    /// the colour indices are put in by hand.
    const ATTR: u32 = (7 << 24) | (4 << 16) | 8;

    #[test]
    fn draws_a_glyph_and_its_underline() {
        let _g = setup();
        let (ri, _) = init(&cfg(4, 640, 480, 0, 0), 50, 160);
        let font = ri.font().expect("font");
        assert_eq!(font.fontwidth(), 8);
        ri.putchar(1, 2, u32::from(b'A'), ATTR).expect("putchar");

        let b = bytes(ri);
        let stride = ri.geometry().stride as usize;
        let g = Glyph::of(font, u32::from(b'A'));
        for y in 0..14 {
            for x in 0..8 {
                let on = g.row(y) & (0x8000_0000 >> x) != 0;
                let want = if on { 7 } else { 4 };
                assert_eq!(pixel(&b, stride, 16 + x, 16 + y), want, "pixel {x},{y}");
            }
        }
        // The underline is the second line from the bottom, in the foreground.
        for x in 0..8 {
            assert_eq!(pixel(&b, stride, 16 + x, 16 + 14), 7, "underline {x}");
        }
        // The neighbouring cell is untouched.
        assert_eq!(pixel(&b, stride, 24, 16), 0x5);
    }

    #[test]
    fn a_space_is_the_background() {
        let _g = setup();
        let (ri, _) = init(&cfg(4, 640, 480, 0, 0), 50, 160);
        ri.putchar(0, 0, u32::from(b' '), ATTR).expect("putchar");
        let b = bytes(ri);
        let stride = ri.geometry().stride as usize;
        for y in 0..14 {
            for x in 0..8 {
                assert_eq!(pixel(&b, stride, x, y), 4);
            }
        }
    }

    #[test]
    fn the_stamp_follows_the_attribute() {
        let _g = setup();
        let (ri, _) = init(&cfg(4, 640, 480, 0, 0), 50, 160);
        let stamp = rasops4_makestamp(ri, ATTR);
        // Nibble 0 is all background, 15 all foreground, 8 is the first pixel only (the
        // high nibble of the low byte on little-endian).
        assert_eq!(stamp[0], 0x4444);
        assert_eq!(stamp[15], 0x7777);
        assert_eq!(stamp[8], 0x4474);
    }

    #[test]
    fn erase_and_copy_columns() {
        let _g = setup();
        let (ri, _) = init(&cfg(4, 640, 480, 0, 0), 50, 160);
        ri.putchar(1, 3, u32::from(b'A'), ATTR).expect("putchar");
        // Copy cell 3 to cell 0 and erase cells 5 and 6.
        ri.copycols(1, 3, 0, 1).expect("copycols");
        ri.erasecols(1, 5, 2, ATTR).expect("erasecols");
        let b = bytes(ri);
        let stride = ri.geometry().stride as usize;
        for y in 0..16 {
            for x in 0..8 {
                assert_eq!(
                    pixel(&b, stride, x, 16 + y),
                    pixel(&b, stride, 24 + x, 16 + y),
                    "copied pixel {x},{y}"
                );
                assert_eq!(pixel(&b, stride, 40 + x, 16 + y), 4, "erased pixel {x},{y}");
                assert_eq!(pixel(&b, stride, 48 + x, 16 + y), 4, "erased pixel {x},{y}");
            }
        }
        // The cell after them is untouched.
        assert_eq!(pixel(&b, stride, 56, 16), 0x5);
    }

    #[test]
    fn a_width_the_stamp_cannot_draw_is_refused() {
        let _g = setup();
        let c = RasopsCfg {
            font: Some(&SPLEEN32X64),
            ..cfg(4, 640, 480, 0, 0)
        };
        let ri = info();
        let r = rasops_init(ri, &c, fb(640 * 480 / 2), 5, 20);
        assert_eq!(r.err(), Some(Errno::EINVAL));
        assert_eq!(ri.putchar(0, 0, u32::from(b'A'), ATTR), Err(Errno::EINVAL));
    }
}
/* </TESTS> */

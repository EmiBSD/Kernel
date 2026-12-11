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
//! The column operations of the depths below 8 bits: OpenBSD
//! `sys/dev/rasops/rasops_bitops.h`, in the kernel.
//!
//! Upstream: sys/dev/rasops/rasops_bitops.h @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops_bitops.rs@e8249449d905
//!
//! The C's template, included by `rasops1.c` and `rasops4.c` with `NAME(ident)` naming the
//! functions and `PIXEL_SHIFT` the log2 of the bits a pixel: `erasecols`, `do_cursor` and
//! `copycols` for cells that do not fall on whole bytes, in 32-bit words whose pixel `p` is
//! bit `p << PIXEL_SHIFT` (`rasops_masks.rs`). Here generic functions over the
//! `PIXEL_SHIFT` constant; `rasops1` instantiates them with 0, and `rasops4` never does (its
//! odd widths are refused first, `rasops4.rs`).
//!
//! ## Deviations
//! - Every operation clips its arguments to the screen with the C's `RASOPS_CLIPPING`
//!   formulas, as rasops's generic ones (`docs/OPENBSD_BUGS.md` 84).
//! - [`copycols`] moves each word of the destination from the source's pixels the same
//!   distance before it, the words walked right to left when the source lies before the
//!   destination and overlaps it, left to right otherwise. The C's right-to-left copy takes
//!   the source a word too far whenever the destination's end lies further into its word
//!   than the source's end (`(src + num) & 31 < (dst + num) & 31`), both a word too far
//!   when the destination ends on a word, writing the word after the run, and its last
//!   part (the run's first pixels) from the word the walk stopped at, not the run's first
//!   source word (the C's own correction is left under `#if 0`) (OPENBSD_BUGS 92; a model
//!   of the C's walk over 20,000 random runs moves wrong pixels in every one of the three
//!   cases, and none once all three are corrected); its left-to-right copy is kept as it
//!   moves the pixels.
//! - [`do_cursor`] checks the cursor's cell again where it draws it, as `rasops_do_cursor`
//!   (OPENBSD_BUGS 84), and maps it as a turned display does: the C's draws the cell the
//!   screen's own row and column name on a turned display (OPENBSD_BUGS 93).
//! - A run of a whole word is the whole word (`rasops_masks.rs`, OPENBSD_BUGS 90).
//!
//! ## Redesign
//! - N7.9ac3: functions of the info and a `PIXEL_SHIFT` constant (LZ's `unsafe fn` over the
//!   cookie), every word through the info's [`FrameBuf`]: a word the C reads and writes is
//!   one checked load and one checked store, the whole words of an erased run one
//!   [`FrameBuf::fill`] of the rectangle, a copied word one or two checked loads and one
//!   store. LZ's `delta` (the C's `DELTA`) is gone: rows are offsets.

use core::sync::atomic::Ordering::Relaxed;

use hal::dev::fb::{FbRows, FrameBuf};
use sysdefs::base::errno::Errno;

use crate::dev::rasops::rasops::{Mode, RasopsInfo, clip_copy, clip_erase, row_in, ux};
use crate::dev::rasops::rasops_masks::{RASOPS_LMASK, RASOPS_RMASK, getbits, pmask, putbits};

/// The word at byte `off` of `fb`, its pixels in `keep` kept and the others set from `set`
/// (nothing done outside the frame buffer).
fn rmw(fb: &FrameBuf, off: usize, keep: u32, set: u32) {
    let mut w = [0u32];
    if fb.get(off, &mut w) {
        w[0] = (w[0] & keep) | (set & !keep);
        let _ = fb.put(off, &w);
    }
}

/// `NAME(erasecols)`: fill `num` cells of `row` from `col` with the attribute's background.
pub(super) fn erasecols<const PIXEL_SHIFT: u32>(
    ri: &RasopsInfo,
    row: i32,
    col: i32,
    num: i32,
    attr: u32,
) -> Result<(), Errno> {
    if !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((col, num)) = clip_erase(col.into(), num.into(), cols) else {
        return Ok(());
    };
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return Ok(());
    };
    // In bits from here on.
    let cw = i64::from(font.fontwidth()) << PIXEL_SHIFT;
    let (col, num) = (col * cw, num * cw);
    let height = font.fontheight() as usize;
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let clr = ri.devcmap(attr >> 16);
    let Some(rp) =
        ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed)) + ((col >> 3) & !3))
    else {
        return Ok(());
    };
    let c = (col & 31) as u32;

    if i64::from(c) + num <= 32 {
        let keep = !pmask(c, num as u32);
        for l in 0..height {
            rmw(fb, rp + l * stride, keep, clr);
        }
        return Ok(());
    }
    let lmask = RASOPS_RMASK[c as usize];
    let rmask = RASOPS_LMASK[((col + num) & 31) as usize];
    let full = ux(if lmask != 0 {
        (num - (32 - i64::from(c))) >> 5
    } else {
        num >> 5
    });
    let body = rp + if lmask != 0 { 4 } else { 0 };
    for l in 0..height {
        if lmask != 0 {
            rmw(fb, rp + l * stride, lmask, clr);
        }
        if rmask != 0 {
            rmw(fb, body + l * stride + full * 4, rmask, clr);
        }
    }
    if full > 0 {
        let _ = fb.fill::<u32>(
            FbRows {
                off: body,
                stride,
                rows: height,
                len: full * 4,
            },
            clr,
        );
    }
    Ok(())
}

/// `NAME(do_cursor)`: invert the pixels of the cursor's cell (`ri_crow`, `ri_ccol`), mapped
/// as the display is turned.
pub(super) fn do_cursor<const PIXEL_SHIFT: u32>(ri: &RasopsInfo, m: Mode) {
    let Some((row, col)) = ri.cursor_cell(m) else {
        return;
    };
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return;
    };
    let num = i64::from(font.fontwidth()) << PIXEL_SHIFT;
    let col = col * num;
    let Some(rp) = ri.at(row * i64::from(ri.ri_yscale.load(Relaxed)) + ((col >> 3) & !3)) else {
        return;
    };
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let c = (col & 31) as u32;
    let xor = |off: usize, mask: u32| {
        let mut w = [0u32];
        if fb.get(off, &mut w) {
            w[0] ^= mask;
            let _ = fb.put(off, &w);
        }
    };

    if i64::from(c) + num <= 32 {
        let mask = pmask(c, num as u32);
        for l in 0..font.fontheight() as usize {
            xor(rp + l * stride, mask);
        }
        return;
    }
    let lmask = !RASOPS_RMASK[c as usize];
    let rmask = !RASOPS_LMASK[((col + num) & 31) as usize];
    for l in 0..font.fontheight() as usize {
        let mut dp = rp + l * stride;
        if lmask != u32::MAX {
            xor(dp, lmask);
            dp += 4;
        }
        if rmask != u32::MAX {
            xor(dp, rmask);
        }
    }
}

/// `NAME(copycols)`: copy `num` cells of `row` from column `src` to `dst`, a word of the
/// destination at a time from the source's pixels, in the order that reads every pixel
/// before it is overwritten.
pub(super) fn copycols<const PIXEL_SHIFT: u32>(
    ri: &RasopsInfo,
    row: i32,
    src: i32,
    dst: i32,
    num: i32,
) -> Result<(), Errno> {
    if src == dst || !row_in(ri, row) {
        return Ok(());
    }
    let cols = i64::from(ri.ri_cols.load(Relaxed));
    let Some((src, dst, num)) = clip_copy(src.into(), dst.into(), num.into(), cols) else {
        return Ok(());
    };
    let (Some(fb), Some(font)) = (ri.fb(), ri.font()) else {
        return Ok(());
    };
    // In bits from here on.
    let cw = i64::from(font.fontwidth()) << PIXEL_SHIFT;
    let (src, dst, num) = (src * cw, dst * cw, num * cw);
    let Some(line) = ri.at(i64::from(row) * i64::from(ri.ri_yscale.load(Relaxed))) else {
        return Ok(());
    };
    let stride = ux(ri.ri_stride.load(Relaxed).into());
    let (first, last) = (dst >> 5, (dst + num - 1) >> 5);
    let rtl = src < dst && src + num > dst;

    for l in 0..font.fontheight() as usize {
        let base = line + l * stride;
        // Destination word `k`: its pixels of the run, from the source's the same distance
        // before them.
        let word = |k: i64| {
            let a = dst.max(k * 32);
            let b = (dst + num).min((k + 1) * 32);
            let s = a - dst + src;
            let w = (b - a) as u32;
            let tmp = getbits(fb, base + ux(s >> 5) * 4, (s & 31) as u32, w);
            let d = base + ux(k) * 4;
            if w == 32 {
                let _ = fb.put(d, &[tmp]);
            } else {
                putbits(fb, tmp, (a & 31) as u32, w, d);
            }
        };
        if rtl {
            (first..=last).rev().for_each(word);
        } else {
            (first..=last).for_each(word);
        }
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's test of an erase and a cursor across two words, and the redesign's: copies both
    // ways against a model of the pixels, whatever the alignment of the source and the
    // destination.

    use std::vec::Vec;

    use super::*;
    use crate::dev::rasops::rasops::tests::{cfg, init, setup, words};
    use crate::dev::wscons::wsemul::WsEmulOps;

    #[test]
    fn erase_and_cursor_on_one_bit_cells() {
        let _g = setup();
        // 1 bpp, 8x16 font; columns 3 and 4 are bits 24..40 of the line: the two-word path.
        let (ri, _) = init(&cfg(1, 640, 480, 0, 0), 50, 160);
        let attr = ri.pack_attr(0, 0, 0).expect("attr");
        erasecols::<0>(ri, 2, 3, 2, attr).expect("erase");
        let stride = ri.geometry().stride as usize / 4;
        let w = words(ri);
        let word = |w: &[u32], y: usize, i: usize| w[(2 * 16 + y) * stride + i];
        let old = 0x5a5a_5a5au32;
        let in0 = !RASOPS_RMASK[24]; // the bits of word 0 that are in the run
        let in1 = !RASOPS_LMASK[8]; // and of word 1
        assert_eq!(in0.count_ones(), 8);
        assert_eq!(in1.count_ones(), 8);
        // The background of black is 0: the run is cleared, the rest is as it was.
        assert_eq!(word(&w, 0, 0), old & !in0);
        assert_eq!(word(&w, 0, 1), old & !in1);
        assert_eq!(word(&w, 15, 0), old & !in0);
        // The line below the cell, and the next word, are untouched.
        assert_eq!(word(&w, 16, 0), old);
        assert_eq!(word(&w, 0, 2), old);

        // The cursor of column 3 inverts the bits of its cell, those of word 0.
        ri.ri_crow.store(2, Relaxed);
        ri.ri_ccol.store(3, Relaxed);
        do_cursor::<0>(ri, ri.mode());
        let w = words(ri);
        assert_eq!(word(&w, 0, 0), (old & !in0) | in0);
        assert_eq!(word(&w, 0, 1), old & !in1);
    }

    /// Pixel `x` of line `y` of a 1-bit frame buffer of `stride` words.
    fn bit(w: &[u32], stride: usize, x: usize, y: usize) -> bool {
        (w[y * stride + x / 32] >> (x % 32)) & 1 != 0
    }

    #[test]
    fn copies_move_the_pixels_both_ways() {
        let _g = setup();
        // 1 bpp, a 12-pixel font: no cell falls on a byte; every bit its own value.
        let (ri, _) = init(&cfg(1, 1280, 800, 0, 0), 50, 160);
        assert_eq!(ri.font().expect("font").fontwidth(), 12);
        let g = ri.geometry();
        let stride = g.stride as usize / 4;
        let fill: Vec<u32> = (0..(g.stride * g.height / 4) as u32)
            .map(|i| i.wrapping_mul(0x9e37_79b9) ^ 0x5a5a_5a5a)
            .collect();
        let cases = [
            (1, 2, 3),
            (2, 1, 3),
            (0, 5, 8),
            (5, 0, 8),
            (3, 4, 20),
            (4, 3, 20),
            (7, 13, 1),
            (13, 7, 2),
            (0, 8, 8),
            (8, 0, 8),
        ];
        for (src, dst, num) in cases {
            assert!(ri.fb().expect("fb").put(0, &fill));
            ri.copycols(1, src, dst, num).expect("copycols");
            let w = words(ri);
            // The row copied and the rows around it.
            for y in 0..72 {
                for x in 0..g.width as usize {
                    let (s, d, n) = (src as usize * 12, dst as usize * 12, num as usize * 12);
                    let want = if (24..48).contains(&y) && (d..d + n).contains(&x) {
                        bit(&fill, stride, x - d + s, y)
                    } else {
                        bit(&fill, stride, x, y)
                    };
                    assert_eq!(
                        bit(&w, stride, x, y),
                        want,
                        "copy {src}->{dst} x{num}: ({x}, {y})"
                    );
                }
            }
        }
    }
}
/* </TESTS> */

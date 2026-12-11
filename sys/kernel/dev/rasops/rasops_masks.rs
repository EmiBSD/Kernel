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
//! The bit masks of the depths below 8 bits: OpenBSD `sys/dev/rasops/rasops_masks.c` and
//! `rasops_masks.h`, in the kernel.
//!
//! Upstream: sys/dev/rasops/rasops_masks.c @ 3ce1f3f79392
//! Upstream: sys/dev/rasops/rasops_masks.h @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops_masks.rs@e8249449d905
//!
//! The C writes its masks big-endian, pixel 0 in the most significant bit, and on a
//! little-endian machine flips every entry once (`MBE`, a bit reversal), so that the masks,
//! `MBL` (a right shift) and `MBR` (a left shift) all work on a frame buffer word as it is
//! loaded: pixel `p` of a 32-bit word is its bit `p`, the first byte's least significant bit
//! first. The tables here are built in that order at compile time ([`RASOPS_LMASK`],
//! [`RASOPS_RMASK`], [`RASOPS_PMASK`]); `rasops1` puts a glyph's bits, read most significant
//! first, through [`mbe`] to that order.
//!
//! ## Deviations
//! - A run of a whole word (`rasops_pmask[0][32]`: a 32-pixel glyph at 1 bit, 32 bits of
//!   columns erased or a cursor 32 pixels wide) is the whole word ([`pmask`]); the C indexes
//!   one past the row and reads `rasops_pmask[1][0]`, 0, so such a run draws nothing
//!   (`docs/OPENBSD_BUGS.md` 90).
//! - [`putbits`] across two words keeps the second word's pixels past the run and writes the
//!   run's last pixels into its first ones; the C's `PUTBITS` keeps the first ones
//!   (`rasops_rmask[n]`) and masks the run's bits into the others (`rasops_lmask[n]`), the
//!   halves swapped (OPENBSD_BUGS 91). No caller of the C reaches that branch (every
//!   `PUTBITS` of `rasops_bitops.h` stays inside one word), and none here does.
//!
//! ## Redesign
//! - N7.9ac3: `GETBITS` and `PUTBITS` are [`getbits`] and [`putbits`] over the info's
//!   [`FrameBuf`]: one checked load of the word or the two words the run spans, and for
//!   `putbits` one checked store of them, as many accesses as the C's (LZ's raw pointers and
//!   `fb_r32`/`fb_w32` are gone). A run outside the frame buffer reads as 0 and writes
//!   nothing.
//! - `rasops_masks_init` is gone: the tables are built in the target's order at compile time
//!   (LZ's empty function, the C's flip of its writable tables).

use hal::dev::fb::FrameBuf;

/// `BYTE_ORDER == BIG_ENDIAN`.
const BIG_ENDIAN: bool = cfg!(target_endian = "big");

/// `MBL(x, y)`: move bits left (`x >> y`, 0 past the word).
pub(super) const fn mbl(x: u32, y: u32) -> u32 {
    if y > 31 { 0 } else { x >> y }
}

/// `MBR(x, y)`: move bits right (`x << y`, 0 past the word).
pub(super) const fn mbr(x: u32, y: u32) -> u32 {
    if y > 31 { 0 } else { x << y }
}

/// `MBE(x)`: make big-endian: a word whose pixel 0 is its most significant bit in the order
/// a frame buffer word is loaded in (a bit reversal on a little-endian machine).
pub(super) const fn mbe(x: u32) -> u32 {
    if BIG_ENDIAN { x } else { x.reverse_bits() }
}

/// An entry of `rasops_lmask` as the C writes it (big-endian): the pixels from `i` on, none
/// for 0 and 32.
const fn lmask_be(i: u32) -> u32 {
    if i == 0 || i >= 32 { 0 } else { u32::MAX >> i }
}

/// An entry of `rasops_rmask`, big-endian: the first `i` pixels.
const fn rmask_be(i: u32) -> u32 {
    if i == 0 { 0 } else { u32::MAX << (32 - i) }
}

/// An entry of `rasops_pmask[x][w]`, big-endian: the `w` pixels from `x`; `w == 0` is the
/// whole word for `x == 0` (the C's `w & 31` of a whole word) and nothing otherwise; nothing
/// where the run does not fit.
const fn pmask_be(x: u32, w: u32) -> u32 {
    if w == 0 {
        if x == 0 { u32::MAX } else { 0 }
    } else if x + w <= 32 {
        (u32::MAX << (32 - w)) >> x
    } else {
        0
    }
}

/// `rasops_lmask`: the `ragged edge' masks, the pixels from `i` on.
pub(super) static RASOPS_LMASK: [u32; 33] = {
    let mut t = [0u32; 33];
    let mut i = 0;
    while i < 33 {
        t[i] = mbe(lmask_be(i as u32));
        i += 1;
    }
    t
};

/// `rasops_rmask`: the `ragged edge' masks, the first `i` pixels.
pub(super) static RASOPS_RMASK: [u32; 33] = {
    let mut t = [0u32; 33];
    let mut i = 0;
    while i < 33 {
        t[i] = mbe(rmask_be(i as u32));
        i += 1;
    }
    t
};

/// `rasops_pmask`: the part masks, `[x][w]` the `w` pixels from `x`.
pub(super) static RASOPS_PMASK: [[u32; 32]; 32] = {
    let mut t = [[0u32; 32]; 32];
    let mut x = 0;
    while x < 32 {
        let mut w = 0;
        while w < 32 {
            t[x][w] = mbe(pmask_be(x as u32, w as u32));
            w += 1;
        }
        x += 1;
    }
    t
};

/// `rasops_pmask[x][w]` for a run of `w` pixels from `x`, `w` up to 32: a run of the whole
/// word (`x == 0`, `w == 32`) is the whole word, where the C reads past the row (see the
/// deviations); nothing for a run that does not fit.
pub(super) fn pmask(x: u32, w: u32) -> u32 {
    if x == 0 && w == 32 {
        return u32::MAX;
    }
    match (RASOPS_PMASK.get(x as usize), w) {
        (Some(row), 0..32) => row[w as usize],
        _ => 0,
    }
}

/// `GETBITS(sp, x, w, dw)`: `w` pixels (`w <= 32`) from pixel `x` of the word at byte `off`
/// of `fb` and the next one, in pixels 0 on of the result (0 where the words lie outside
/// the frame buffer).
pub(super) fn getbits(fb: &FrameBuf, off: usize, x: u32, w: u32) -> u32 {
    let mut d = [0u32; 2];
    let n = if x + w > 32 { 2 } else { 1 };
    if !fb.get(off, &mut d[..n]) {
        return 0;
    }
    let mut dw = mbl(d[0], x);
    if n == 2 {
        dw |= mbr(d[1], 32 - x);
    }
    dw
}

/// `PUTBITS(sw, x, w, dp)`: pixels 0 to `w - 1` of `sw` (`w <= 32`) stored at pixel `x` on of
/// the word at byte `off` of `fb`, and of the next one past its end; the other pixels kept
/// (nothing written outside the frame buffer).
pub(super) fn putbits(fb: &FrameBuf, sw: u32, x: u32, w: u32, off: usize) {
    if x + w <= 32 {
        let n = RASOPS_PMASK[(x & 31) as usize][(w & 31) as usize];
        let mut d = [0u32];
        if fb.get(off, &mut d) {
            d[0] = (d[0] & !n) | (mbr(sw, x) & n);
            let _ = fb.put(off, &d);
        }
    } else {
        let n = (x + w - 32) as usize;
        let mut d = [0u32; 2];
        if fb.get(off, &mut d) {
            d[0] = (d[0] & RASOPS_RMASK[x as usize]) | mbr(sw, x);
            d[1] = (d[1] & RASOPS_LMASK[n]) | (mbl(sw, 32 - x) & RASOPS_RMASK[n]);
            let _ = fb.put(off, &d);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // LZ's two tests (the tables' entries, one run in one word) over a frame buffer, and the
    // redesign's: the whole word's mask and a run across two words.

    use super::*;
    use crate::dev::rasops::rasops::tests::fb;

    #[test]
    fn tables() {
        assert_eq!(RASOPS_LMASK[0], 0);
        assert_eq!(RASOPS_LMASK[32], 0);
        assert_eq!(RASOPS_RMASK[0], 0);
        assert_eq!(RASOPS_RMASK[32], u32::MAX);
        // The big-endian values of the C, bit-reversed on little-endian.
        assert_eq!(RASOPS_LMASK[1], mbe(0x7fff_ffff));
        assert_eq!(RASOPS_RMASK[4], mbe(0xf000_0000));
        assert_eq!(RASOPS_PMASK[0][0], mbe(0xffff_ffff));
        assert_eq!(RASOPS_PMASK[1][0], 0);
        assert_eq!(RASOPS_PMASK[2][3], mbe(0x3800_0000));
        assert_eq!(RASOPS_PMASK[30][2], mbe(0x0000_0003));
        assert_eq!(RASOPS_PMASK[30][3], 0);
        assert_eq!(RASOPS_PMASK[31][1], mbe(1));
        // Pixel 0 is the first byte's least significant bit on little-endian.
        assert_eq!(RASOPS_RMASK[1], 1);
        // A whole word is the whole word (the C reads 0 past the row).
        assert_eq!(pmask(0, 32), u32::MAX);
        assert_eq!(pmask(4, 8), RASOPS_PMASK[4][8]);
        assert_eq!(pmask(30, 3), 0);
    }

    #[test]
    fn get_and_put_bits_in_one_word() {
        let f = fb(8);
        assert!(f.put(0, &[u32::MAX; 2]));
        // Clear 8 bits at bit 4, then put a pattern over them.
        putbits(&f, 0, 4, 8, 0);
        let mut w = [0u32; 2];
        assert!(f.get(0, &mut w));
        assert_eq!(w[0], !RASOPS_PMASK[4][8]);
        putbits(&f, 0b1010_0101, 4, 8, 0);
        assert_eq!(getbits(&f, 0, 4, 8) & 0xff, 0b1010_0101);
        assert!(f.get(0, &mut w));
        assert_eq!(w[1], u32::MAX);
        // A whole word.
        assert_eq!(getbits(&f, 4, 0, 32), u32::MAX);
        // Outside the frame buffer: 0, and nothing written.
        assert_eq!(getbits(&f, 8, 0, 32), 0);
        putbits(&f, 0, 0, 32, 8);
    }

    #[test]
    fn a_run_across_two_words() {
        let f = fb(8);
        assert!(f.put(0, &[0u32; 2]));
        // 12 pixels from pixel 26: 6 in the first word, 6 in the second.
        putbits(&f, 0xfff, 26, 12, 0);
        let mut w = [0u32; 2];
        assert!(f.get(0, &mut w));
        assert_eq!(w, [0xfc00_0000, 0x0000_003f]);
        assert_eq!(getbits(&f, 0, 26, 12), 0xfff);
        // The pixels around the run are kept.
        assert!(f.put(0, &[u32::MAX; 2]));
        putbits(&f, 0, 26, 12, 0);
        assert!(f.get(0, &mut w));
        assert_eq!(w, [0x03ff_ffff, 0xffff_ffc0]);
    }
}
/* </TESTS> */

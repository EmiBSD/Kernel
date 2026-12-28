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
//! amd64 `<machine/fpu.h>`: the area a thread's floating point registers are saved in.
//!
//! Upstream: sys/arch/amd64/include/fpu.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/fpu.rs@e8249449d905
//!
//! If the CPU supports `xsave` then we use it, so that we can provide AVX support. Otherwise we
//! require `fxsave`, as the SSE registers are part of the ABI for passing floating point values.
//! While `fxsave` only requires the area to be on a 16-byte boundary, `xsave` wants 64.
//!
//! ## Redesign
//! - `struct savefpu` is words in cells: what is in them is the instruction's to lay out, and the
//!   members that the kernel itself reads or writes (`fx_fcw`, `fx_fsw`, `fx_mxcsr`,
//!   `fx_mxcsr_mask`) are functions here. An area is inside a pcb, which is only ever shared, and
//!   cells need no promise.
//! - The routines and the instructions are `fpu.rs`'s, one directory up.
//!
//! ## Deviations
//! - The seven words of a header after the first are zero in the thread's area once the processor
//!   has a state that a program gave ([`Savefpu::clear_header`]; OPENBSD_BUGS 1710).

use core::cell::Cell;

use super::specialreg::{XFEATURE_COMPRESSED, XFEATURE_XCR0_MASK};

/// `sizeof(struct fxsave64)`.
pub const FXSAVE_SIZE: usize = 512;

/// `sizeof(struct savefpu)`: `fxsave`'s, the header's 64 (`struct xstate_hdr`), the upper halves of
/// the sixteen `%ymm`, and enough for AVX-512.
pub const SAVEFPU_SIZE: usize = FXSAVE_SIZE + 64 + 16 * 16 + 1856;

/// The word of `fx_fcw`, its low half, and `fx_fsw`, the next.
const FCW_WORD: usize = 0;
/// The word of `fx_mxcsr`, its low half, and `fx_mxcsr_mask`.
const MXCSR_WORD: usize = 3;

/// The word of `fp_xstate.xstate_bv`, the first of the header after `fxsave`'s 512 bytes: which
/// states the area has.
const XSTATE_BV_WORD: usize = FXSAVE_SIZE / size_of::<u64>();
/// The word of `fp_xstate.xstate_xcomp_bv`: which states it has a place for, in the compact form.
const XCOMP_BV_WORD: usize = XSTATE_BV_WORD + 1;
/// The word after the header (`struct xstate_hdr`, 64 bytes).
const HEADER_END: usize = XSTATE_BV_WORD + 8;

/// `__INITIAL_NPXCW__`: the i387 defaults to Intel extended precision mode and round to nearest,
/// with all exceptions masked.
pub const INITIAL_NPXCW: u16 = 0x037f;
/// `__INITIAL_MXCSR__`.
pub const INITIAL_MXCSR: u32 = 0x1f80;
/// `__INITIAL_MXCSR_MASK__`.
pub const INITIAL_MXCSR_MASK: u32 = 0xffbf;

/// `struct savefpu`.
#[repr(C, align(64))]
pub struct Savefpu([Cell<u64>; SAVEFPU_SIZE / size_of::<u64>()]);

impl Savefpu {
    /// All zero.
    pub const fn new() -> Self {
        Self([const { Cell::new(0) }; SAVEFPU_SIZE / size_of::<u64>()])
    }

    /// `memcpy(self, other, sizeof(struct savefpu))`.
    pub fn copy_from(&self, other: &Self) {
        for (to, from) in self.0.iter().zip(&other.0) {
            to.set(from.get());
        }
    }

    /// What `fpu_cleandata` is made of: zero, but for the two control words.
    pub fn set_initial(&self) {
        for word in &self.0 {
            word.set(0);
        }
        self.0[FCW_WORD].set(INITIAL_NPXCW.into());
        self.0[MXCSR_WORD].set(INITIAL_MXCSR.into());
    }

    /// Words `at` and on of the area as a program may see them (`copyoutfpu`): the header names no
    /// state of the kernel's alone.
    pub fn get_for_user(&self, at: usize, to: &mut [u64]) {
        for ((i, word), to) in self.0.iter().enumerate().skip(at).zip(to) {
            *to = word.get()
                & match i {
                    XSTATE_BV_WORD => XFEATURE_XCR0_MASK,
                    XCOMP_BV_WORD => XFEATURE_XCR0_MASK | XFEATURE_COMPRESSED,
                    _ => u64::MAX,
                };
        }
    }

    /// Words `at` and on of the area, as a program gave them: for `xrstor_user` alone to load.
    pub fn set(&self, at: usize, from: &[u64]) {
        for (word, from) in self.0.iter().skip(at).zip(from) {
            word.set(*from);
        }
    }

    /// The seven words of the header after the first, zero: the kernel's, once the processor has the
    /// state that a program gave (OPENBSD_BUGS 1710).
    pub fn clear_header(&self) {
        for word in &self.0[XCOMP_BV_WORD..HEADER_END] {
            word.set(0);
        }
    }

    /// `fp_fxsave`: the bytes of `struct fxsave64`.
    pub fn fxsave(&self) -> [u8; FXSAVE_SIZE] {
        let mut bytes = [0; FXSAVE_SIZE];
        let (words, _) = bytes.as_chunks_mut(); // whole words: asserted below
        for (to, word) in words.iter_mut().zip(&self.0) {
            *to = word.get().to_le_bytes();
        }
        bytes
    }

    /// Word `i` of the area.
    #[cfg(feature = "qemu")]
    pub(crate) fn word(&self, i: usize) -> &Cell<u64> {
        &self.0[i]
    }

    /// `fp_fxsave.fx_fcw`.
    pub fn fcw(&self) -> u16 {
        self.0[FCW_WORD].get() as u16
    }

    /// `fp_fxsave.fx_fsw`.
    pub fn fsw(&self) -> u16 {
        (self.0[FCW_WORD].get() >> 16) as u16
    }

    /// `fp_fxsave.fx_mxcsr`.
    pub fn mxcsr(&self) -> u32 {
        self.0[MXCSR_WORD].get() as u32
    }

    /// `fp_fxsave.fx_mxcsr_mask`.
    pub fn mxcsr_mask(&self) -> u32 {
        (self.0[MXCSR_WORD].get() >> 32) as u32
    }
}

impl Default for Savefpu {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(size_of::<Savefpu>() == 2688 && align_of::<Savefpu>() == 64);
    assert!(FXSAVE_SIZE.is_multiple_of(size_of::<u64>()));
};
/* </CODE> */
/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::{vec, vec::Vec};

    use super::*;

    /// The bytes of the area, as an instruction would find them.
    fn bytes(area: &Savefpu) -> Vec<u8> {
        area.0
            .iter()
            .flat_map(|word| word.get().to_le_bytes())
            .collect()
    }

    /// The first state: every byte zero but `fx_fcw` (0) and `fx_mxcsr` (24).
    #[test]
    fn the_first_state_is_two_control_words() {
        let area = Savefpu::new();
        for word in &area.0 {
            word.set(u64::MAX);
        }
        area.set_initial();
        let mut expected = vec![0u8; SAVEFPU_SIZE];
        expected[..2].copy_from_slice(&INITIAL_NPXCW.to_le_bytes());
        expected[24..28].copy_from_slice(&INITIAL_MXCSR.to_le_bytes());
        assert_eq!(bytes(&area), expected);
        assert_eq!((area.fcw(), area.fsw()), (INITIAL_NPXCW, 0));
        assert_eq!((area.mxcsr(), area.mxcsr_mask()), (INITIAL_MXCSR, 0));
    }

    /// Each member is read at its place in `struct fxsave64`: 0, 2, 24 and 28.
    #[test]
    fn the_members_are_at_their_offsets() {
        let area = Savefpu::new();
        area.0[0].set(0x7766_5544_3322_1100);
        area.0[3].set(0xffee_ddcc_bbaa_9988);
        assert_eq!((area.fcw(), area.fsw()), (0x1100, 0x3322));
        assert_eq!(
            (area.mxcsr(), area.mxcsr_mask()),
            (0xbbaa_9988, 0xffee_ddcc)
        );
    }

    /// A copy is the whole area, its last word too.
    #[test]
    fn a_copy_takes_every_word() {
        let (from, to) = (Savefpu::new(), Savefpu::default());
        for (word, i) in from.0.iter().zip(1u64..) {
            word.set(i);
        }
        to.copy_from(&from);
        assert_eq!(bytes(&to), bytes(&from));
        assert_eq!(bytes(&to).len(), SAVEFPU_SIZE);
    }

    /// An area with every bit set but for three words that say where they are.
    fn numbered() -> Savefpu {
        let area = Savefpu::new();
        for word in &area.0 {
            word.set(u64::MAX);
        }
        area.0[0].set(0x1111);
        area.0[63].set(0x6363);
        area.0[66].set(0x6666);
        area
    }

    /// What a program sees of an area: every word, at any place it is read from, but for the two of
    /// the header that name states, where a state that is the kernel's alone is not told.
    #[test]
    fn a_program_sees_no_state_of_the_kernels() {
        let area = numbered();
        let mut whole = vec![0; 72];
        area.get_for_user(0, &mut whole);
        assert_eq!((whole[0], whole[63], whole[66]), (0x1111, 0x6363, 0x6666));
        assert_eq!(whole[64], 0x602ff);
        assert_eq!(whole[65], 1 << 63 | 0x602ff);
        assert_eq!(
            (whole[1], whole[67], whole[71]),
            (u64::MAX, u64::MAX, u64::MAX)
        );
        // in two pieces, as a longer area goes out
        let mut pieces = vec![0; 72];
        let (first, second) = pieces.split_at_mut(65);
        area.get_for_user(0, first);
        area.get_for_user(65, second);
        assert_eq!(pieces, whole);
        // fxsave's area has no header
        let mut fx = vec![0; 64];
        area.get_for_user(0, &mut fx);
        assert_eq!(fx, whole[..64]);
    }

    /// What a program gives goes in as it is, at its place, and past the end of nothing.
    #[test]
    fn what_a_program_gives_goes_in() {
        let area = Savefpu::new();
        area.set(63, &[1, 2, 3]);
        assert_eq!(
            (62..67).map(|i| area.0[i].get()).collect::<Vec<_>>(),
            [0, 1, 2, 3, 0]
        );
        let last = SAVEFPU_SIZE / 8 - 1;
        area.set(last, &[7, 8]);
        assert_eq!(area.0[last].get(), 7);
    }

    /// The seven words of the header after `xstate_bv` go, and no other.
    #[test]
    fn seven_words_of_the_header_are_zeroed() {
        let area = numbered();
        area.clear_header();
        for (i, word) in area.0.iter().enumerate() {
            assert_eq!(word.get() == 0, (65..72).contains(&i), "word {i}");
        }
    }

    /// The first 512 bytes, in order.
    #[test]
    fn fxsaves_part_is_the_first_512_bytes() {
        let area = numbered();
        assert_eq!(area.fxsave()[..], bytes(&area)[..FXSAVE_SIZE]);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/arch/amd64/include/fpu.h");
        let ours: &[(&str, i64)] = &[
            ("__INITIAL_NPXCW__", INITIAL_NPXCW.into()),
            ("__INITIAL_MXCSR__", INITIAL_MXCSR.into()),
            ("__INITIAL_MXCSR_MASK__", INITIAL_MXCSR_MASK.into()),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
    }
}
/* </TESTS> */

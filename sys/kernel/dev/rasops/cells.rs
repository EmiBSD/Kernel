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
//! The character cells of a rasops screen: a virtual screen's backing store with its
//! scrollback (`rs_bs`) and the write-only console's store (`ri_bs`), arrays of `struct
//! wsdisplay_charcell` in the C, here words of relaxed atomics behind the view [`Cells`].
//!
//! Upstream: sys/dev/rasops/rasops.c @ 3ce1f3f79392
//! Upstream: sys/dev/rasops/rasops.h @ 3ce1f3f79392
//! LZ: sys/dev/rasops/rasops.rs@e8249449d905
//!
//! A cell is one `u64`, the character in its low half and the attribute in its high half
//! ([`pack`], [`unpack`]): a console write (`cnputc`, which takes no lock, as in the C) that
//! barges into a userland write on the same screen leaves a cell of one write or the other,
//! never a torn one. The storage stays its owner's: a screen's `MArray<AtomicU64>`, or a
//! driver's `static` array made before the allocator (the early console's).
//!
//! ## Deviations
//! - None of behaviour: every operation stores the cells the C's loops and `memmove`s store,
//!   in the same order where they overlap. An index or a length past the end is refused
//!   (`false` or `None`, nothing written) where the C would write past the array.
//!
//! ## Redesign
//! - N7.9ac2 (U79 as the user reversed it on 2026-12-10): LZ's `*mut WsdisplayCharcell` and
//!   `ptr::copy` over a `malloc`ed array (`rs_bs`, `ri_bs`) are a view over `[AtomicU64]`:
//!   every access is a relaxed load or store of one cell, so a console write never tears
//!   one; `copy_within` is the C's `memmove` as a word loop, ascending or descending by
//!   overlap. On arm64 the C's `memmove` is libkern's byte loop (16 accesses a cell); the
//!   loop here makes 2, a paired-load block move in `hal` the option if the scroll ever
//!   matters (`docs/ROADMAP.md`, N12).
//! - The view is the kernel's, safe code with no `hal` type and no assembly (the user's
//!   reversal of U79): one owner of each store, many views lent for an operation.

use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

/// A cell: character `uc` with attribute `attr` (`struct wsdisplay_charcell`).
pub const fn pack(uc: u32, attr: u32) -> u64 {
    (uc as u64) | ((attr as u64) << 32)
}

/// A cell's character and attribute.
pub const fn unpack(cell: u64) -> (u32, u32) {
    (cell as u32, (cell >> 32) as u32)
}

/// A view of an array of cells: every access one relaxed load or store of a whole cell,
/// every index and length checked against the array (`false` or `None` past its end, and
/// nothing written).
#[derive(Clone, Copy)]
pub struct Cells<'a>(&'a [AtomicU64]);

impl<'a> Cells<'a> {
    /// The view of `cells`.
    pub const fn of(cells: &'a [AtomicU64]) -> Self {
        Self(cells)
    }

    /// How many cells.
    pub const fn len(self) -> usize {
        self.0.len()
    }

    /// Whether there is no cell.
    pub const fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// The cells from `off` on (the view of a screen's display area inside its store with
    /// the scrollback); empty past the end.
    #[must_use]
    pub fn from(self, off: usize) -> Cells<'a> {
        Cells(self.0.get(off..).unwrap_or(&[]))
    }

    /// Cell `i`.
    pub fn get(self, i: usize) -> Option<u64> {
        self.0.get(i).map(|c| c.load(Ordering::Relaxed))
    }

    /// Cell `i` set to `v`.
    pub fn set(self, i: usize, v: u64) -> bool {
        self.0
            .get(i)
            .map(|c| c.store(v, Ordering::Relaxed))
            .is_some()
    }

    /// The `n` cells from `off` set to `v`, in order (the C's per-cell erase loops).
    pub fn fill(self, off: usize, n: usize, v: u64) -> bool {
        let Some(run) = self.run(off, n) else {
            return false;
        };
        for c in run {
            c.store(v, Ordering::Relaxed);
        }
        true
    }

    /// The `n` cells from `src` copied onto the `n` from `dst`, as `memmove` would: every
    /// cell read before the copy overwrites it (ascending when `dst` is below `src`,
    /// descending otherwise).
    pub fn copy_within(self, src: usize, dst: usize, n: usize) -> bool {
        let (Some(from), Some(to)) = (self.run(src, n), self.run(dst, n)) else {
            return false;
        };
        move_cells(from, to);
        true
    }

    /// The `n` cells from `src` of `from` copied onto the `n` from `dst` of this view
    /// (`rasops_alloc_screen`'s copy of `ri_bs`), as `memmove` would when the two views
    /// share cells.
    pub fn copy_from(self, dst: usize, from: Cells<'_>, src: usize, n: usize) -> bool {
        let (Some(from), Some(to)) = (from.run(src, n), self.run(dst, n)) else {
            return false;
        };
        move_cells(from, to);
        true
    }

    /// The `n` cells from `off`, when they lie inside the array.
    fn run(self, off: usize, n: usize) -> Option<&'a [AtomicU64]> {
        self.0.get(off..off.checked_add(n)?)
    }
}

/// `to[i] = from[i]` for every `i`, each one relaxed load and one relaxed store, in the
/// order `memmove` needs when the two runs overlap: ascending when `to` starts below `from`
/// (by address), descending otherwise.
fn move_cells(from: &[AtomicU64], to: &[AtomicU64]) {
    let pairs = from.iter().zip(to);
    if ptr::from_ref(to).addr() <= ptr::from_ref(from).addr() {
        for (s, d) in pairs {
            d.store(s.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    } else {
        for (s, d) in pairs.rev() {
            d.store(s.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The view against a model `Vec<u64>` (brief section 3b's list): `copy_within` for every
    // source, destination and length of a 40-cell array, both directions and every overlap;
    // `copy_from` between two arrays and inside one; `fill`, `get` and `set`; and every
    // refusal leaving the cells as they were.
    use std::vec::Vec;

    use super::*;

    /// 40 cells, cell `i` holding `i + 1000`.
    fn cells(n: usize) -> Vec<AtomicU64> {
        (0..n).map(|i| AtomicU64::new(i as u64 + 1000)).collect()
    }

    /// The cells' values.
    fn values(c: &[AtomicU64]) -> Vec<u64> {
        c.iter().map(|c| c.load(Ordering::Relaxed)).collect()
    }

    #[test]
    fn pack_and_unpack() {
        assert_eq!(pack(u32::from(b'A'), 0x0700_0000), 0x0700_0000_0000_0041);
        assert_eq!(unpack(0x0700_0000_0000_0041), (0x41, 0x0700_0000));
        assert_eq!(unpack(pack(u32::MAX, 1)), (u32::MAX, 1));
    }

    #[test]
    fn copy_within_matches_memmove() {
        const N: usize = 40;
        for n in 0..=N {
            for src in 0..=N {
                for dst in 0..=N {
                    let a = cells(N);
                    let mut model = values(&a);
                    let ok = Cells::of(&a).copy_within(src, dst, n);
                    if src + n <= N && dst + n <= N {
                        assert!(ok, "src {src} dst {dst} n {n}");
                        model.copy_within(src..src + n, dst);
                    } else {
                        assert!(!ok, "src {src} dst {dst} n {n}");
                    }
                    assert_eq!(values(&a), model, "src {src} dst {dst} n {n}");
                }
            }
        }
    }

    #[test]
    fn copy_from_another_array_and_the_same() {
        let a = cells(40);
        let b: Vec<AtomicU64> = (0..10).map(|i| AtomicU64::new(i)).collect();
        assert!(Cells::of(&a).copy_from(5, Cells::of(&b), 2, 8));
        let mut model: Vec<u64> = (0..40).map(|i| i + 1000).collect();
        model[5..13].copy_from_slice(&[2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(values(&a), model);

        // The same array through two views: memmove's order.
        let v = Cells::of(&a);
        assert!(v.copy_from(10, v, 8, 20));
        model.copy_within(8..28, 10);
        assert_eq!(values(&a), model);
        assert!(v.copy_from(3, v.from(4), 4, 20));
        model.copy_within(8..28, 3);
        assert_eq!(values(&a), model);

        // Refused: past either end; nothing written.
        assert!(!Cells::of(&a).copy_from(35, Cells::of(&b), 0, 6));
        assert!(!Cells::of(&a).copy_from(0, Cells::of(&b), 5, 6));
        assert!(!Cells::of(&a).copy_from(usize::MAX, Cells::of(&b), 0, 1));
        assert_eq!(values(&a), model);
    }

    #[test]
    fn fill_get_and_set() {
        let a = cells(40);
        let v = Cells::of(&a);
        assert_eq!(v.len(), 40);
        assert!(!v.is_empty());
        assert!(v.fill(3, 4, 7));
        assert!(v.set(39, 9));
        assert_eq!(v.get(3), Some(7));
        assert_eq!(v.get(6), Some(7));
        assert_eq!(v.get(7), Some(1007));
        assert_eq!(v.get(39), Some(9));
        assert_eq!(v.get(40), None);
        assert!(v.fill(40, 0, 1));
        let before = values(&a);
        assert!(!v.set(40, 1));
        assert!(!v.fill(38, 3, 1));
        assert!(!v.fill(usize::MAX, 2, 1));
        assert_eq!(values(&a), before);
        assert_eq!(v.from(38).len(), 2);
        assert!(v.from(41).is_empty());
        assert_eq!(v.from(38).get(1), Some(9));
    }
}
/* </TESTS> */

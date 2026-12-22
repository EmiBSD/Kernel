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

/*
 * Public domain.
 * Written by Matthew Dempsky.
 */
/* </LICENSES> */

/* <CODE> */
//! `explicit_bzero(3)`: zero a buffer in a way the compiler cannot remove.
//!
//! Upstream: sys/lib/libkern/explicit_bzero.c @ 3ce1f3f79392
//! LZ: sys/lib/libkern/explicit_bzero.rs@f5985f1d055a
//!
//! The C version calls `memset` and then a weak, empty `__explicit_bzero_hook` so that the
//! optimizer cannot prove the stores dead. Rust has no weak symbols on stable, so each byte is
//! stored with `write_volatile`, which the optimizer must keep.
//!
//! ## Deviations
//! - No `__explicit_bzero_hook`; volatile stores give the same guarantee.
//! - Takes a slice; the length is `buf.len()`.
//!
//! ## Redesign
//! - The stores stay volatile, one per byte, and a `compiler_fence(SeqCst)` follows the loop so
//!   the compiler cannot move later code (freeing the buffer, reusing the allocation) ahead of the
//!   zeroing; the C gets the same ordering from its opaque hook call. `core::hint::black_box` is
//!   not used: it is documented as best effort, not a guarantee.
//! - The SAFETY argument is spelled out (the only `unsafe` here is the volatile store).
//! - New tests: every length 0..=64 at every alignment offset, and that neighbours are untouched.
//! - Decision 55 (the user, 2026-11-26): moved from `libkern` into `hal::mem`, which is where the
//!   crate's `unsafe` lives; every `sys/lib` crate of the kernel is `forbid(unsafe_code)`. The
//!   function is safe to call, as before, and `libkern` re-exports nothing of it any more.
//! - N8.1 (decision 59): [`explicit_bzero_pod`], the C's `explicit_bzero(&x, sizeof(x))` of one
//!   plain value (an integer, an array of them, any `AbiPod`), for the crypto leaf crate's
//!   contexts and scratch words. It is [`explicit_bzero`] over `crate::user::bytes_of_mut` of
//!   the value, so it adds no `unsafe` of its own: an `AbiPod` has no padding and accepts
//!   every bit pattern, zero included (that function's proof).
//! - [`explicit_bzero`] is never inlined (N8.1b), as the C's, which is another object file, so
//!   the wiped array exists in memory and the zeros are written there. Inlined, the release
//!   image kept arrays of up to 32 bytes in registers and spill slots, a slot a byte, and the
//!   zeros went to slots that had never held them. That is all the attribute gives: the
//!   compiler may still load the array into registers between two calls and spill those, which
//!   no wipe reaches (measured: 37 of the 40 bytes of `rnd(4)`'s seed, 184 bytes of X25519's
//!   limbs). Where it does, the functions that fill and read the array are kept out of line
//!   too, and the image is read again. [`explicit_bzero_pod`] may be inlined: it is that call.

use sysdefs::base::pod::AbiPod;

/// Overwrites `buf` with zeros. The stores are volatile, so they survive even when the buffer is
/// never read again (the usual case for a secret about to be freed).
#[inline(never)]
pub fn explicit_bzero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is the `&mut u8` that `iter_mut` yields for one element of `buf`: it is
        // non-null, aligned (`u8` has alignment 1), inside the slice (the iterator stops at its
        // end, so no store leaves the `buf.len()` bytes the caller lent), initialised and
        // exclusively borrowed for this write, which is what `write_volatile` requires of its
        // pointer; `u8` has no drop glue and every bit pattern is a valid `u8`, so replacing the
        // old value with 0 cannot violate an invariant. The store is volatile because the
        // compiler may neither remove it (the buffer is usually never read again: a secret about
        // to be freed) nor merge or reorder it with other volatile accesses; that is the property
        // this function exists for (the C gets it from an opaque weak hook call after `memset`).
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    // Keep later code (a free, a reuse of the memory) from moving above the stores.
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// `explicit_bzero(&x, sizeof(x))` of one plain value: every byte of `x` is overwritten with
/// zero by volatile stores, which the compiler may not remove. `T` is an integer, an array of
/// integers or any other `AbiPod` type, whose all-zero pattern is a valid value.
pub fn explicit_bzero_pod<T: AbiPod>(x: &mut T) {
    explicit_bzero(crate::user::bytes_of_mut(core::slice::from_mut(x)));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroes_everything() {
        let mut secret = *b"hunter2";
        explicit_bzero(&mut secret);
        assert_eq!(secret, [0; 7]);

        let mut empty: [u8; 0] = [];
        explicit_bzero(&mut empty);

        let mut partial = [0xffu8; 8];
        explicit_bzero(&mut partial[2..5]);
        assert_eq!(partial, [0xff, 0xff, 0, 0, 0, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn every_window_is_zeroed_and_nothing_else() {
        for start in 0..8usize {
            for len in 0..=64usize {
                let mut buf = [0xa5u8; 80];
                explicit_bzero(&mut buf[start..start + len]);
                for (i, &b) in buf.iter().enumerate() {
                    let inside = i >= start && i < start + len;
                    assert_eq!(
                        b,
                        if inside { 0 } else { 0xa5 },
                        "start {start} len {len} i {i}"
                    );
                }
            }
        }
    }

    #[test]
    fn explicit_bzero_pod_zeroes_the_whole_value() {
        let mut word = 0xdead_beef_u32;
        explicit_bzero_pod(&mut word);
        assert_eq!(word, 0);

        let mut wide = u64::MAX;
        explicit_bzero_pod(&mut wide);
        assert_eq!(wide, 0);

        let mut schedule = [[0xa5a5_a5a5_u32; 256]; 4];
        explicit_bzero_pod(&mut schedule);
        assert!(schedule.iter().flatten().all(|&w| w == 0));

        let mut signed = [-1i64; 5];
        explicit_bzero_pod(&mut signed);
        assert_eq!(signed, [0; 5]);

        // Only the value lent is touched: its neighbours in a larger array keep their bytes.
        let mut row = [[0xffu8; 3]; 3];
        explicit_bzero_pod(&mut row[1]);
        assert_eq!(row, [[0xff; 3], [0; 3], [0xff; 3]]);
    }
}
/* </TESTS> */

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
//! The crate's `KASSERT(9)`.
//!
//! The primitives name nothing of the kernel, so the `kassert!` of `bsd`'s `subr_prf.rs` and
//! `kernel`'s `assert.rs` are out of reach. The shape is `hal`'s (`sys/hal/assert.rs`): active
//! under feature `diagnostic` (OpenBSD's `option DIAGNOSTIC`, which `kernel`'s and `bsd`'s
//! features of the same name turn on here), where a failed check panics with the message
//! `__assert` prints (`kernel diagnostic assertion "e" failed: file "f", line n`), and through
//! the image's panic handler that is `panic(9)`; without the feature the expression is
//! type-checked and not evaluated, as the C's empty macro.

/// `KASSERT(e)`: under feature `diagnostic`, panics with `__assert`'s message when `e` is
/// false; otherwise `e` is checked by the compiler and never evaluated.
macro_rules! kassert {
    ($e:expr) => {
        #[cfg(feature = "diagnostic")]
        {
            if !$e {
                $crate::base::assert::assert_failed(
                    ::core::file!(),
                    ::core::line!(),
                    ::core::stringify!($e),
                );
            }
        }
        #[cfg(not(feature = "diagnostic"))]
        {
            let _ = || -> bool { $e };
        }
    };
}
pub(crate) use kassert;

/// `__assert("diagnostic ", file, line, expr)`: the failed assertion's `panic(9)`.
#[cfg(feature = "diagnostic")]
#[cold]
#[inline(never)]
#[allow(
    clippy::panic,
    reason = "KASSERT(9) ends in panic(9), here the image's panic handler"
)]
pub(crate) fn assert_failed(file: &str, line: u32, expr: &str) -> ! {
    core::panic!("kernel diagnostic assertion \"{expr}\" failed: file \"{file}\", line {line}")
}
/* </CODE> */

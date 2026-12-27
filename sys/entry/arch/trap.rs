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
//! The function `hal`'s assembly calls for every trap from user mode, `entry_user_trap`, one for
//! all the machines: it hands the frame `hal` saved (its `Arrival`) and the vector the CPU took to
//! the machine's own `user_trap` (`arch/<machine>/trap.rs`), the closed match that says where each
//! trap goes.
//!
//! **The export.** `entry_user_trap` is the one symbol of a trap `hal`'s assembly names, resolved
//! when the image is linked; nothing stores its address. It is not `pub`: rustc gives a
//! `#[no_mangle]` function external linkage whatever its visibility, so the linker finds it and no
//! Rust code can call it. Its attribute is one of the crate's two `unsafe` (decision 58), and its
//! signature is pinned to the one the assembly assumes, `hal`'s `UserTrapFn`. What it returns is
//! the token of `hal`'s exit gate (`hal::cpu::usertrap::UserExit`).
//!
//! It is here, and not in each machine's file, so that the crate's exported items stay two
//! whatever the machines are.

use hal::arch::current::usertrap::{Arrival, UserTrapFn, UserVector};
use hal::cpu::usertrap::UserExit;

#[cfg(target_arch = "x86_64")]
use super::amd64::trap::user_trap;
#[cfg(target_arch = "aarch64")]
use super::arm64::trap::user_trap;

/// The trap `hal`'s stubs took from user mode, after the save: the machine's match, then the exit
/// token for the restore.
// The one item of this file the root's `deny(unsafe_code)` allows (decision 58): its attribute
// exports the symbol `hal`'s assembly calls.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn entry_user_trap(a: Arrival, v: UserVector) -> UserExit {
    user_trap(a, v)
}

// The signature `hal`'s assembly assumes (the frame first, the vector second, the exit token
// back): the compiler refuses another (decision 58). A coercion, not a stored pointer.
const _: UserTrapFn = entry_user_trap;
/* </CODE> */

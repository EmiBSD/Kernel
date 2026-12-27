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
//! amd64's signal trampoline (`locore.S`'s `sigcode`), behind `hal::cpu::sig`: the code a signal
//! handler returns through, which calls `sigreturn(2)`. `exec` copies its bytes into the object
//! it maps in every process.
//!
//! Upstream: sys/arch/amd64/amd64/locore.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/locore.rs@e8249449d905
//!
//! ## Redesign
//! - arm64's shape (`arch/arm64/sigcode.rs`): the sizes and the two offsets are constants that
//!   `sigcode.S` checks while it is assembled, so the bytes are arrays of a known length and the
//!   declaration is the one `unsafe`; LZ made its views of them at run time from two symbols.
//!
//! ## Deviations
//! - The retpoline is the C's, expanded in place, and stays one: the C replaces it by a plain
//!   `jmp *%rax` on a CPU that does not need it, with the code patcher (N10.4.11).

use core::arch::global_asm;

use sysdefs::proc::syscall::SYS_sigreturn;

/// `esigcode - sigcode`.
const SIGCODE_SIZE: usize = 56;
/// `sigcoderet - sigcode`: after the `syscall` instruction.
pub(crate) const SIGCODERET: usize = 22;
/// `sigcodecall - sigcode`: that instruction.
pub(crate) const SIGCODECALL: usize = SIGCODERET - 2;
/// `esigfill - sigfill`: an `int3`.
const SIGFILL_SIZE: usize = 1;

global_asm!(
    include_str!("sigcode.S"),
    SYS_SIGRETURN = const SYS_sigreturn,
    SIGCODE_SIZE = const SIGCODE_SIZE,
    SIGCODERET = const SIGCODERET,
    SIGCODECALL = const SIGCODECALL,
    SIGFILL_SIZE = const SIGFILL_SIZE,
    options(att_syntax),
);

// SAFETY: the two symbols are `sigcode.S`'s, in read-only data that nothing writes, whose
// lengths its last lines check against these constants as it is assembled; every byte is a `u8`.
unsafe extern "C" {
    /// `sigcode` .. `esigcode`.
    #[link_name = "sigcode"]
    safe static SIGCODE: [u8; SIGCODE_SIZE];
    /// `sigfill` .. `esigfill`.
    #[link_name = "sigfill"]
    safe static SIGFILL: [u8; SIGFILL_SIZE];
}

/// `sigcode` .. `esigcode`.
pub(crate) fn sigcode() -> &'static [u8] {
    &SIGCODE
}

/// `sigfill` .. `esigfill`.
pub(crate) fn sigfill() -> &'static [u8] {
    &SIGFILL
}
/* </CODE> */

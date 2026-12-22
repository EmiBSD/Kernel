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
//! arm64's signal trampoline (`locore.S`'s `sigcode`), behind `hal::cpu::sig`: the code a
//! signal handler returns through, which saves and restores the floating-point registers
//! around the handler and calls `sigreturn(2)`. `exec` copies its bytes into the object it
//! maps in every process.
//!
//! Upstream: sys/arch/arm64/arm64/locore.S @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/locore.rs@e8249449d905
//!
//! ## Deviations
//! - The trampoline is assembled inside the softfloat kernel: `.arch_extension fp` enables
//!   the `q` register moves for it alone, as the C file does, and `.arch_extension nofp`
//!   switches them off again. The kernel never runs it.
//!
//! ## Redesign
//! - N8.9b (U7c): from `bsd`'s `locore.S`. LZ made each view of it at run time from two
//!   symbols (two slices and the read of `sigfillsiz`, four `unsafe` with the `extern` block);
//!   here the sizes and the two offsets are constants that `sigcode.S` checks while it is
//!   assembled (a wrong one does not build), so the bytes are arrays of a known length and
//!   the declaration is the one `unsafe`. `sigfillsiz` and the symbols' subtraction on every
//!   system call (`pin_check`) are gone.

use core::arch::global_asm;
use core::mem::offset_of;

use super::include::frame::Sigframe;
use sysdefs::proc::syscall::SYS_sigreturn;

/// `esigcode - sigcode`: 49 instructions.
const SIGCODE_SIZE: usize = 49 * 4;
/// `sigcoderet - sigcode`: nothing follows the instruction after the system call's barrier.
pub(crate) const SIGCODERET: usize = SIGCODE_SIZE;
/// `sigcodecall - sigcode`: the `svc`, then `dsb nsh` and `isb`.
pub(crate) const SIGCODECALL: usize = SIGCODERET - 3 * 4;
/// `sigfillsiz`: one `udf`.
const SIGFILL_SIZE: usize = 4;

global_asm!(
    include_str!("sigcode.S"),
    SF_SC = const offset_of!(Sigframe, sf_sc),
    SYS_SIGRETURN = const SYS_sigreturn,
    SIGCODE_SIZE = const SIGCODE_SIZE,
    SIGCODERET = const SIGCODERET,
    SIGCODECALL = const SIGCODECALL,
    SIGFILL_SIZE = const SIGFILL_SIZE,
);

// SAFETY: `sigcode.S`, assembled into this crate just above, defines both symbols, each
// followed by exactly the bytes its type says: the `.org` pairs at its end do not assemble
// when `esigcode - sigcode` is not `SIGCODE_SIZE` or `esigfill - sigfill` not `SIGFILL_SIZE`
// (one move of the pair would be backwards), and an array of `u8` has no alignment or validity to respect. Both lie in the kernel's
// text, which the kernel's tables map readable and nothing ever writes and which lives as
// long as the kernel, so a shared `'static` view of them aliases no write.
unsafe extern "C" {
    /// `sigcode[]`: the signal trampoline.
    #[link_name = "sigcode"]
    safe static SIGCODE: [u8; SIGCODE_SIZE];
    /// `sigfill[]`: the trap instruction the rest of the trampoline's page is filled with.
    #[link_name = "sigfill"]
    safe static SIGFILL: [u8; SIGFILL_SIZE];
}

/// `sigcode` .. `esigcode` (`hal::cpu::sig::sigcode`).
pub(crate) fn sigcode() -> &'static [u8] {
    &SIGCODE
}

/// `sigfill` .. `esigfill` (`hal::cpu::sig::sigfill`).
pub(crate) fn sigfill() -> &'static [u8] {
    &SIGFILL
}
/* </CODE> */

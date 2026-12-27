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
//! amd64's general registers by name, as a system call convention reads them
//! (`hal::syscall::Gpr`, decision 53): the fifteen that `struct trapframe` keeps
//! (`<machine/frame.h>`), in its order, whose first six are a system call's arguments. The stack
//! pointer is `tf_rsp` and not one of them, as on arm64.

use super::include::frame::Trapframe;

/// A general register of amd64.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Gpr {
    /// `rdi`: the first argument of a function and of a system call.
    Rdi,
    /// `rsi`.
    Rsi,
    /// `rdx`.
    Rdx,
    /// `r10`: a system call's fourth argument, where a function's is `rcx`, which the `syscall`
    /// instruction overwrites with the return address.
    R10,
    /// `r8`.
    R8,
    /// `r9`.
    R9,
    /// `rcx`.
    Rcx,
    /// `r11`: the `syscall` instruction overwrites it with the flags.
    R11,
    /// `r12`.
    R12,
    /// `r13`.
    R13,
    /// `r14`.
    R14,
    /// `r15`.
    R15,
    /// `rbx`.
    Rbx,
    /// `rax`: the number of a system call, and the result of it and of a function.
    Rax,
    /// `rbp`.
    Rbp,
}

impl Gpr {
    /// The register's word in a trap frame.
    #[inline]
    pub(super) fn word(self, tf: &mut Trapframe) -> &mut i64 {
        match self {
            Gpr::Rdi => &mut tf.tf_rdi,
            Gpr::Rsi => &mut tf.tf_rsi,
            Gpr::Rdx => &mut tf.tf_rdx,
            Gpr::R10 => &mut tf.tf_r10,
            Gpr::R8 => &mut tf.tf_r8,
            Gpr::R9 => &mut tf.tf_r9,
            Gpr::Rcx => &mut tf.tf_rcx,
            Gpr::R11 => &mut tf.tf_r11,
            Gpr::R12 => &mut tf.tf_r12,
            Gpr::R13 => &mut tf.tf_r13,
            Gpr::R14 => &mut tf.tf_r14,
            Gpr::R15 => &mut tf.tf_r15,
            Gpr::Rbx => &mut tf.tf_rbx,
            Gpr::Rax => &mut tf.tf_rax,
            Gpr::Rbp => &mut tf.tf_rbp,
        }
    }
}
/* </CODE> */

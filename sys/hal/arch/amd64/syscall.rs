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
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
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

/*-
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the University of Utah, and William Jolitz.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)trap.c	7.4 (Berkeley) 5/13/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's `syscall()`, its machine half: [`UserRegs`], the view of the trapping thread's user
//! registers that the ABI's handler gets, and the write of a return register with the carry,
//! which a forked child's frame also takes.
//!
//! Upstream: sys/arch/amd64/amd64/trap.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/trap.rs@e8249449d905
//!
//! What is OpenBSD's system call convention (the number in `rax`, whole; the arguments in `rdi`,
//! `rsi`, `rdx`, `r10`, `r8`, `r9`; the result in `rax` and the carry; when to run the call
//! again) is the ABI's (`abi::arch::amd64`, decision 53), as on arm64, whose file this one
//! follows: three methods, and none writes a program counter of its caller's choice, the stack
//! pointer or a segment.
//!
//! ## Redesign
//! - LZ's `syscall()` read the frame's words by name, ran the table and wrote the result in one
//!   function of `bsd`. The entry (`Xsyscall`) is `vector.S`'s and what it hands here
//!   `usertrap.rs`'s.

use super::gpr::Gpr;
use super::include::frame::Trapframe;
use super::include::psl::PSL_C;
use super::trap::UserFrame;
use crate::syscall::Register;

/// The bytes of the `syscall` instruction (`0f 05`), which `ERESTART` moves the program counter
/// back over (`frame->tf_rip -= 2`).
const SYSCALL_LEN: i64 = 2;

/// The user registers of the thread that made a system call, for the call of the ABI's handler
/// only: each method borrows the thread's frame while it runs.
pub struct UserRegs(pub(super) UserFrame);

impl UserRegs {
    /// The registers named, in the order asked.
    #[inline]
    pub fn gprs<const N: usize>(&self, which: [Gpr; N]) -> [Register; N] {
        self.0.with(|tf| which.map(|r| *r.word(tf) as Register))
    }

    /// Writes `reg` and the error flag, the carry: no other register and no other flag.
    #[inline]
    pub fn set_return(&self, reg: Gpr, value: Register, error: bool) {
        self.0.with(|tf| set_return(tf, reg, value, error));
    }

    /// Moves the program counter back to the `syscall` instruction (`ERESTART`).
    #[inline]
    pub fn restart(&self) {
        self.0.with(|tf| tf.tf_rip -= SYSCALL_LEN);
    }
}

/// `frame->tf_rax = value` and the carry, in a frame at hand.
#[inline]
pub(super) fn set_return(tf: &mut Trapframe, reg: Gpr, value: Register, error: bool) {
    *reg.word(tf) = value as i64;
    if error {
        tf.tf_rflags |= PSL_C.cast_signed(); // carry bit
    } else {
        tf.tf_rflags &= !PSL_C.cast_signed(); // carry bit
    }
}
/* </CODE> */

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
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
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
 *	@(#)reg.h	5.5 (Berkeley) 1/18/91
 */
/* </LICENSES> */

/* <CODE> */
//! What amd64 alone shows a program of a thread: its registers in a core dump (`struct reg`,
//! `struct fpreg`, `<machine/reg.h>`) and the one operation of sysarch(2)
//! (`<machine/sysarch.h>`).
//!
//! Upstream: sys/arch/amd64/include/reg.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/sysarch.h @ 3ce1f3f79392
//!
//! ## Deviations
//! - The `tR*` numbers are not here: they index a trap frame as an array of words, which no code
//!   here does. `fp_fcw` and its kin are names of the C's for members of `fxstate`.
//!
//! ## Redesign
//! - N10.1: written from the C, since LZ never ported either header (its `sys_machdep.rs` has
//!   `AMD64_IOPL` alone). The structures are [`AbiPod`](crate::base::pod::AbiPod), and `c_abi!`
//!   holds them to the headers.

use crate::sig::amd64::Fxsave64;

crate::c_abi! {
    after "sys/types.h";
    struct reg = Reg;
    struct fpreg = Fpreg;
    struct amd64_iopl_args = Amd64IoplArgs;
}

/// `struct reg`: a thread's general registers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reg {
    /// `r_rdi`.
    pub r_rdi: i64,
    /// `r_rsi`.
    pub r_rsi: i64,
    /// `r_rdx`.
    pub r_rdx: i64,
    /// `r_rcx`.
    pub r_rcx: i64,
    /// `r_r8`.
    pub r_r8: i64,
    /// `r_r9`.
    pub r_r9: i64,
    /// `r_r10`.
    pub r_r10: i64,
    /// `r_r11`.
    pub r_r11: i64,
    /// `r_r12`.
    pub r_r12: i64,
    /// `r_r13`.
    pub r_r13: i64,
    /// `r_r14`.
    pub r_r14: i64,
    /// `r_r15`.
    pub r_r15: i64,
    /// `r_rbp`.
    pub r_rbp: i64,
    /// `r_rbx`.
    pub r_rbx: i64,
    /// `r_rax`.
    pub r_rax: i64,
    /// `r_rsp`.
    pub r_rsp: i64,
    /// `r_rip`.
    pub r_rip: i64,
    /// `r_rflags`.
    pub r_rflags: i64,
    /// `r_cs`.
    pub r_cs: i64,
    /// `r_ss`.
    pub r_ss: i64,
    /// `r_ds`.
    pub r_ds: i64,
    /// `r_es`.
    pub r_es: i64,
    /// `r_fs`.
    pub r_fs: i64,
    /// `r_gs`.
    pub r_gs: i64,
}

crate::abi_pod!(Reg {
    r_rdi: i64,
    r_rsi: i64,
    r_rdx: i64,
    r_rcx: i64,
    r_r8: i64,
    r_r9: i64,
    r_r10: i64,
    r_r11: i64,
    r_r12: i64,
    r_r13: i64,
    r_r14: i64,
    r_r15: i64,
    r_rbp: i64,
    r_rbx: i64,
    r_rax: i64,
    r_rsp: i64,
    r_rip: i64,
    r_rflags: i64,
    r_cs: i64,
    r_ss: i64,
    r_ds: i64,
    r_es: i64,
    r_fs: i64,
    r_gs: i64,
});

/// `struct fpreg`: a thread's floating-point and SSE registers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Fpreg {
    /// `fxstate`.
    pub fxstate: Fxsave64,
}

crate::abi_pod!(Fpreg { fxstate: Fxsave64 });

/// `AMD64_IOPL`: sysarch(2)'s operation that sets the I/O privilege level.
pub const AMD64_IOPL: i32 = 2;

/// `struct amd64_iopl_args`: its argument.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Amd64IoplArgs {
    /// `iopl`: 0 for the kernel alone, anything else for the program too.
    pub iopl: i32,
}

crate::abi_pod!(Amd64IoplArgs { iopl: i32 });
/* </CODE> */

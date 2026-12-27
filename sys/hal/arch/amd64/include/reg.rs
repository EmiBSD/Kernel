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
//! amd64 `<machine/reg.h>`: the register sets that `ptrace(2)` and a core dump show, and
//! `struct fxsave64` (`<machine/fpu.h>`), which the floating point one is.
//!
//! Upstream: sys/arch/amd64/include/reg.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/fpu.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/fpu.rs@e8249449d905
//!
//! ## Redesign
//! - LZ never ported `reg.h`: the two structures are from the C. `struct fxsave64` is LZ's
//!   (`fpu.rs`), a copy until N10.4.6 brings `struct savefpu` and the rest of that file.
//! - Both are `AbiPod`, as arm64's are: a core dump's notes are written as the bytes they are.
//! - The C's `#define`s of the register numbers (`tRDI`, ...) are for programs that still use
//!   them, not for the kernel.

/// `struct reg`.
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

sysdefs::abi_pod!(Reg {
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

/// `struct fpreg`, a `struct fxsave64`: the state `fxsave` writes. The C packs it, which moves no
/// member: each is where its alignment wants it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fpreg {
    /// `fx_fcw`: the x87 control word.
    pub fx_fcw: u16,
    /// `fx_fsw`: its status word.
    pub fx_fsw: u16,
    /// `fx_ftw`: which of its registers are in use.
    pub fx_ftw: u8,
    /// `fx_unused1`.
    pub fx_unused1: u8,
    /// `fx_fop`: the last x87 instruction's opcode.
    pub fx_fop: u16,
    /// `fx_rip`: its address.
    pub fx_rip: u64,
    /// `fx_rdp`: its operand's.
    pub fx_rdp: u64,
    /// `fx_mxcsr`: SSE's control and status.
    pub fx_mxcsr: u32,
    /// `fx_mxcsr_mask`.
    pub fx_mxcsr_mask: u32,
    /// `fx_st`: the eight x87 registers.
    pub fx_st: [[u64; 2]; 8],
    /// `fx_xmm`: the sixteen SSE2 registers.
    pub fx_xmm: [[u64; 2]; 16],
    /// `fx_unused3`.
    pub fx_unused3: [u8; 96],
}

sysdefs::abi_pod!(Fpreg {
    fx_fcw: u16,
    fx_fsw: u16,
    fx_ftw: u8,
    fx_unused1: u8,
    fx_fop: u16,
    fx_rip: u64,
    fx_rdp: u64,
    fx_mxcsr: u32,
    fx_mxcsr_mask: u32,
    fx_st: [[u64; 2]; 8],
    fx_xmm: [[u64; 2]; 16],
    fx_unused3: [u8; 96],
});

const _: () = {
    assert!(size_of::<Reg>() == 24 * 8);
    assert!(size_of::<Fpreg>() == 512);
    assert!(core::mem::offset_of!(Fpreg, fx_st) == 32);
    assert!(core::mem::offset_of!(Fpreg, fx_xmm) == 160);
};
/* </CODE> */

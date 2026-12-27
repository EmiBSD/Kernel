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
 * Copyright (c) 1982, 1986, 1989, 1991 Regents of the University of California.
 * All rights reserved.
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
 *	@(#)signal.h	7.16 (Berkeley) 3/17/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's `struct sigcontext` (`<machine/signal.h>`), which the kernel writes on the stack of a
//! program for its signal handler, and `struct fxsave64` (`<machine/fpu.h>`), which its
//! `sc_fpstate` points at and `struct fpreg` is (`crate::proc::amd64`).
//!
//! Upstream: sys/arch/amd64/include/signal.h @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/include/fpu.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/signal.rs@e8249449d905
//! LZ: sys/arch/amd64/include/fpu.rs@e8249449d905
//!
//! ## Deviations
//! - `sc_fpstate` (`struct fxsave64 *`) is a user address, a `usize`.
//! - `sig_atomic_t` is not here: no code of the kernel names it. `struct xstate_hdr`, `struct
//!   savefpu` and the FPU's initial control words are the kernel's own save area, not a
//!   program's view: they stay in the frozen `fpu.rs` until `hal` takes them.
//!
//! ## Redesign
//! - N10.1: the two structures that a program sees, out of LZ's header modules of the amd64 tree,
//!   where `hal` and `kernel` both read them and a C compiler holds them to the headers
//!   (`c_abi!`). LZ's `unsafe impl AbiPod` is `abi_pod!`, which proves that the fields tile each
//!   structure.

crate::c_abi! {
    after "sys/types.h";
    struct fxsave64 = Fxsave64;
    struct sigcontext = Sigcontext;
}

/// `struct fxsave64`: the floating-point and SSE registers as `fxsave64` stores them.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Fxsave64 {
    /// `fx_fcw`.
    pub fx_fcw: u16,
    /// `fx_fsw`.
    pub fx_fsw: u16,
    /// `fx_ftw`.
    pub fx_ftw: u8,
    /// `fx_unused1`.
    pub fx_unused1: u8,
    /// `fx_fop`.
    pub fx_fop: u16,
    /// `fx_rip`.
    pub fx_rip: u64,
    /// `fx_rdp`.
    pub fx_rdp: u64,
    /// `fx_mxcsr`.
    pub fx_mxcsr: u32,
    /// `fx_mxcsr_mask`.
    pub fx_mxcsr_mask: u32,
    /// `fx_st`: 8 normal FP regs.
    pub fx_st: [[u64; 2]; 8],
    /// `fx_xmm`: 16 SSE2 registers.
    pub fx_xmm: [[u64; 2]; 16],
    /// `fx_unused3`.
    pub fx_unused3: [u8; 96],
}

crate::abi_pod!(Fxsave64 {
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

/// `struct sigcontext`: information pushed on stack when a signal is delivered. This is used
/// by the kernel to restore state following execution of the signal handler. It is also made
/// available to the handler to allow it to restore state properly if a non-standard exit is
/// performed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sigcontext {
    // plain match trapframe
    /// `sc_rdi`.
    pub sc_rdi: i64,
    /// `sc_rsi`.
    pub sc_rsi: i64,
    /// `sc_rdx`.
    pub sc_rdx: i64,
    /// `sc_rcx`.
    pub sc_rcx: i64,
    /// `sc_r8`.
    pub sc_r8: i64,
    /// `sc_r9`.
    pub sc_r9: i64,
    /// `sc_r10`.
    pub sc_r10: i64,
    /// `sc_r11`.
    pub sc_r11: i64,
    /// `sc_r12`.
    pub sc_r12: i64,
    /// `sc_r13`.
    pub sc_r13: i64,
    /// `sc_r14`.
    pub sc_r14: i64,
    /// `sc_r15`.
    pub sc_r15: i64,
    /// `sc_rbp`.
    pub sc_rbp: i64,
    /// `sc_rbx`.
    pub sc_rbx: i64,
    /// `sc_rax`.
    pub sc_rax: i64,
    /// `sc_gs`.
    pub sc_gs: i64,
    /// `sc_fs`.
    pub sc_fs: i64,
    /// `sc_es`.
    pub sc_es: i64,
    /// `sc_ds`.
    pub sc_ds: i64,
    /// `sc_trapno`.
    pub sc_trapno: i64,
    /// `sc_err`.
    pub sc_err: i64,
    /// `sc_rip`.
    pub sc_rip: i64,
    /// `sc_cs`.
    pub sc_cs: i64,
    /// `sc_rflags`.
    pub sc_rflags: i64,
    /// `sc_rsp`.
    pub sc_rsp: i64,
    /// `sc_ss`.
    pub sc_ss: i64,

    /// `sc_fpstate`: the user address of the saved `struct fxsave64`.
    pub sc_fpstate: usize,
    /// `__sc_unused`.
    pub __sc_unused: i32,
    /// `sc_mask`.
    pub sc_mask: i32,
    /// `sc_cookie`.
    pub sc_cookie: i64,
}

crate::abi_pod!(Sigcontext {
    sc_rdi: i64,
    sc_rsi: i64,
    sc_rdx: i64,
    sc_rcx: i64,
    sc_r8: i64,
    sc_r9: i64,
    sc_r10: i64,
    sc_r11: i64,
    sc_r12: i64,
    sc_r13: i64,
    sc_r14: i64,
    sc_r15: i64,
    sc_rbp: i64,
    sc_rbx: i64,
    sc_rax: i64,
    sc_gs: i64,
    sc_fs: i64,
    sc_es: i64,
    sc_ds: i64,
    sc_trapno: i64,
    sc_err: i64,
    sc_rip: i64,
    sc_cs: i64,
    sc_rflags: i64,
    sc_rsp: i64,
    sc_ss: i64,
    sc_fpstate: usize,
    __sc_unused: i32,
    sc_mask: i32,
    sc_cookie: i64,
});
/* </CODE> */

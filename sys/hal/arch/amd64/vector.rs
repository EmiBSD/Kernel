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
//! The exceptions' entry points on amd64, `vector.S`, and what that file is assembled with.
//!
//! Upstream: sys/arch/amd64/amd64/vector.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/vector.rs@e8249449d905
//!
//! **The frame.** A gate masks the interrupts, and its stub builds a `Trapframe` below the words
//! the CPU pushed, on the stack the gate says (`gdt.rs`), and calls one of two functions of
//! `trap.rs` with it and with `%cr2`:
//! - `kerntrap`, for an exception of the kernel's code: on its stack, with its `%gs`;
//! - `special_trap`, for a non-maskable interrupt, a double fault, a machine check and any trap
//!   from user mode, on a stack that no other code uses, with `%gs` made this CPU's core and the
//!   interrupted code's `%gs` and `%cr2` put back at the end.
//!
//! Each register goes back from its own place in the frame, which the function may have changed.
//! There is no red zone (the target's), so a frame below the stack pointer is over nothing.
//!
//! ## Deviations
//! - The special path restores every register from its own member of the frame, and `%cr2` too
//!   (OPENBSD_BUGS 1537, 1538).
//! - The machine check takes the special path, on a stack of its own (`gdt.rs`).
//! - An exception taken on the NMI's stack that comes by `kerntrap` ends without `iretq`, so the
//!   CPU keeps the next NMI out until the first is served (OPENBSD_BUGS 1542). Two cases do leave
//!   by `iretq`: while that code is single-stepped, since `iretq` alone restores the step's flag;
//!   and a double fault or a machine check there, whose way out is the special path's, and
//!   which is fatal unless the debugger goes on from it.
//! - `sti` is the handler's (`trap.rs`), and so is the check that the priority level is as it was.
//! - Not here: the traps from user mode and the interrupts (N10.4.7, N10.4.11), with the
//!   protection fault's special cases, each of an instruction that comes with its step
//!   (`rdmsr_safe` N10.4.5, `xrstor` and `xsetbv` N10.4.6, `iretq` to user mode N10.4.11); the
//!   change to the kernel's `%cr3`, the prediction barrier and the protection key on the special
//!   path (N10.7).
//! - `CLAC` and `FENCE_NO_SAFE_SMAP` are places of the `.codepatch` table, `lfence` until
//!   somebody patches them, as the C's are before `cpu_attach` (N10.7).
//!
//! ## Redesign
//! - LZ sent the NMI and the double fault through the ordinary path. Here is the C's.

use core::arch::global_asm;
use core::mem::offset_of;

use super::include::frame::{FRAMESIZE, Trapframe};
use super::include::segments::{NRSVIDT, SEL_RPL};
use super::include::specialreg::MSR_GSBASE;
use super::include::trap::{
    T_ALIGNFLT, T_ARITHTRAP, T_BOUND, T_BPTFLT, T_CP, T_DIVIDE, T_DNA, T_DOUBLEFLT, T_FPOPFLT,
    T_MCA, T_NMI, T_OFLOW, T_PAGEFLT, T_PRIVINFLT, T_PROTFLT, T_RESERVED, T_SEGNPFLT, T_STKFLT,
    T_TRCTRAP, T_TSSFLT, T_VE, T_XMM,
};
use super::trap::{kerntrap, special_trap};

/// `CPTAG_CLAC` (`<machine/codepatch.h>`): where user memory is closed again.
pub(super) const CPTAG_CLAC: u32 = 2;
/// `CPTAG_FENCE_NO_SAFE_SMAP`: a fence that a CPU with a safe SMAP does without.
const CPTAG_FENCE_NO_SAFE_SMAP: u32 = 12;

global_asm!(
    include_str!("vector.S"),
    TF_RDI = const offset_of!(Trapframe, tf_rdi),
    TF_RSI = const offset_of!(Trapframe, tf_rsi),
    TF_RDX = const offset_of!(Trapframe, tf_rdx),
    TF_R10 = const offset_of!(Trapframe, tf_r10),
    TF_R8 = const offset_of!(Trapframe, tf_r8),
    TF_R9 = const offset_of!(Trapframe, tf_r9),
    TF_RCX = const offset_of!(Trapframe, tf_rcx),
    TF_R11 = const offset_of!(Trapframe, tf_r11),
    TF_R12 = const offset_of!(Trapframe, tf_r12),
    TF_R13 = const offset_of!(Trapframe, tf_r13),
    TF_R14 = const offset_of!(Trapframe, tf_r14),
    TF_R15 = const offset_of!(Trapframe, tf_r15),
    TF_ERR = const offset_of!(Trapframe, tf_err),
    TF_RBX = const offset_of!(Trapframe, tf_rbx),
    TF_RAX = const offset_of!(Trapframe, tf_rax),
    TF_TRAPNO = const offset_of!(Trapframe, tf_trapno),
    TF_RBP = const offset_of!(Trapframe, tf_rbp),
    TF_RIP = const offset_of!(Trapframe, tf_rip),
    TF_RFLAGS = const offset_of!(Trapframe, tf_rflags),
    TF_RSP = const offset_of!(Trapframe, tf_rsp),
    FRAMESIZE = const FRAMESIZE,
    SEL_RPL = const SEL_RPL,
    MSR_GSBASE = const MSR_GSBASE,
    CPTAG_CLAC = const CPTAG_CLAC,
    CPTAG_FENCE_NO_SAFE_SMAP = const CPTAG_FENCE_NO_SAFE_SMAP,
    T_PRIVINFLT = const T_PRIVINFLT,
    T_BPTFLT = const T_BPTFLT,
    T_ARITHTRAP = const T_ARITHTRAP,
    T_RESERVED = const T_RESERVED,
    T_PROTFLT = const T_PROTFLT,
    T_TRCTRAP = const T_TRCTRAP,
    T_PAGEFLT = const T_PAGEFLT,
    T_ALIGNFLT = const T_ALIGNFLT,
    T_DIVIDE = const T_DIVIDE,
    T_NMI = const T_NMI,
    T_OFLOW = const T_OFLOW,
    T_BOUND = const T_BOUND,
    T_DNA = const T_DNA,
    T_DOUBLEFLT = const T_DOUBLEFLT,
    T_FPOPFLT = const T_FPOPFLT,
    T_TSSFLT = const T_TSSFLT,
    T_SEGNPFLT = const T_SEGNPFLT,
    T_STKFLT = const T_STKFLT,
    T_MCA = const T_MCA,
    T_XMM = const T_XMM,
    T_VE = const T_VE,
    T_CP = const T_CP,
    KERNTRAP = sym kerntrap,
    SPECIAL_TRAP = sym special_trap,
    options(att_syntax)
);

// SAFETY: `hal_exceptions` is `vector.S`'s table above: `NRSVIDT` quadwords in the read-only data,
// 8-byte aligned (`.balign`), each the address of a stub, that the linker writes and nobody
// changes. Any word is a `u64`, so the static is what it says and a safe read of it is sound.
unsafe extern "C" {
    /// `Xexceptions[]`: the entry point of each exception's vector.
    safe static hal_exceptions: [u64; NRSVIDT];
}

/// `Xexceptions[vec]`: the address that the gate of exception `vec` names.
pub(super) fn exception_stub(vec: usize) -> u64 {
    hal_exceptions[vec]
}

const _: () = {
    // `TRAP_ENTRY_KERN`: the trap's number is the word its first instruction leaves above the
    // general registers, and the error code the one after it, where `%rbp` goes.
    assert!(offset_of!(Trapframe, tf_trapno) + 8 == offset_of!(Trapframe, tf_rbp));
    assert!(offset_of!(Trapframe, tf_rbp) + 8 == offset_of!(Trapframe, tf_rip));
    assert!(offset_of!(Trapframe, tf_rip) == 17 * 8 && FRAMESIZE == 22 * 8);
};
/* </CODE> */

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
//! The entry points of the exceptions and the interrupts on amd64, `vector.S`, and what that file
//! is assembled with.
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
//! **An interrupt** of the kernel's code goes to `trap.rs`'s `kernintr` on the interrupted stack,
//! which the CPU aligned, with its `%gs`, the direction flag clear and the interrupts masked, by
//! an entry of its vector's own ([`intr_stub`]); nothing else tells it which vector that was. It
//! comes back masked and the `iretq` gives the interrupted code its flags. The spurious interrupt's
//! entry only returns.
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
//! - Not here: the traps and the interrupts from user mode (N10.4.11), with the
//!   protection fault of the `iretq` to user mode; the one of an `xrstor` that the processor refuses
//!   is `trap.rs`'s to send back, and `xsetbv_user` is vmm(4)'s, not ported; the
//!   change to the kernel's `%cr3`, the prediction barrier and the protection key on the special
//!   path (N10.7).
//! - `CLAC` and `FENCE_NO_SAFE_SMAP` are places of the `.codepatch` table, `lfence` until
//!   somebody patches them, as the C's are before `cpu_attach` (N10.7).
//!
//! ## Redesign
//! - LZ sent the NMI and the double fault through the ordinary path. Here is the C's.
//! - The C writes a stub for each vector of each kind of controller, three times (to come in, to
//!   run what waited, to go on): 224 entries of 16 bytes and one way in are here, and what those
//!   stubs do with the level, the depth, the controller and the handlers is Rust, in
//!   `kernel::dev::amd64::intr`.

use core::arch::global_asm;
use core::mem::offset_of;

use super::include::codepatch::{CPTAG_CLAC, CPTAG_FENCE_NO_SAFE_SMAP};
use super::include::frame::{FRAMESIZE, Intrframe, Trapframe};
use super::include::i82489var::LAPIC_SPURIOUS_VECTOR;
use super::include::segments::{GUCODE_SEL, GUDATA_SEL, NIDT, NRSVIDT, SEL_RPL, SEL_UPL, gsel};
use super::include::specialreg::MSR_GSBASE;
use super::include::trap::{
    T_ALIGNFLT, T_ARITHTRAP, T_BOUND, T_BPTFLT, T_CP, T_DIVIDE, T_DNA, T_DOUBLEFLT, T_FPOPFLT,
    T_MCA, T_NMI, T_OFLOW, T_PAGEFLT, T_PRIVINFLT, T_PROTFLT, T_RESERVED, T_SEGNPFLT, T_STKFLT,
    T_TRCTRAP, T_TSSFLT, T_VE, T_XMM,
};
use super::trap::{kernintr, kerntrap, special_trap};

/// The vectors after the exceptions'.
const INTR_VECTORS: usize = NIDT - NRSVIDT;
/// How many bytes each of their entries has.
const INTR_STUB: usize = 16;
/// The exceptions' vector 15, whose entry is the spurious interrupt's.
const VEC_SPURIOUS: usize = 15;
/// The code segment that a program runs with.
pub(super) const GSEL_UCODE: u16 = gsel(GUCODE_SEL, SEL_UPL);
/// Its data and stack segment.
pub(super) const GSEL_UDATA: u16 = gsel(GUDATA_SEL, SEL_UPL);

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
    INTR_VECTORS = const INTR_VECTORS,
    INTR_STUB = const INTR_STUB,
    KERNINTR = sym kernintr,
    options(att_syntax)
);

// SAFETY: `hal_exceptions` is `vector.S`'s table above: `NRSVIDT` quadwords in the read-only data,
// 8-byte aligned (`.balign`), each the address of a stub, that the linker writes and nobody
// changes. Any word is a `u64`, so the static is what it says and a safe read of it is sound.
// `hal_intr_stubs` is the interrupts' entries: `INTR_VECTORS` of `INTR_STUB` bytes in the kernel's
// text, which is mapped to be read and never written; any byte is a `u8`.
unsafe extern "C" {
    /// `Xexceptions[]`: the entry point of each exception's vector.
    safe static hal_exceptions: [u64; NRSVIDT];
    /// The entries of the vectors from 32 on.
    safe static hal_intr_stubs: [[u8; INTR_STUB]; INTR_VECTORS];
}

/// The address that the gate of interrupt `vec` names: the entry of its own, or the spurious
/// interrupt's, which returns at once and tells the local APIC nothing.
pub(super) fn intr_stub(vec: usize) -> u64 {
    if vec == LAPIC_SPURIOUS_VECTOR as usize {
        return exception_stub(VEC_SPURIOUS);
    }
    core::ptr::from_ref(&hal_intr_stubs[vec - NRSVIDT]).addr() as u64
}

/// The vector whose entry pushed `at`, how far it is from the first; [`intr_stub`]'s other way.
pub(super) fn stub_vector(at: i64) -> u8 {
    (NRSVIDT + at as usize / INTR_STUB) as u8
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
    // An interrupt's frame is a trap's: the words the two entries push are the same.
    assert!(size_of::<Intrframe>() == FRAMESIZE);
    assert!(offset_of!(Intrframe, if_ppl) == offset_of!(Trapframe, tf_trapno));
    assert!(offset_of!(Intrframe, if_rip) == offset_of!(Trapframe, tf_rip));
};
/* </CODE> */

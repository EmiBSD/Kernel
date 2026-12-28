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
//! Upstream: sys/arch/amd64/amd64/locore.S @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/vector.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/locore.rs@e8249449d905
//!
//! **The frame.** A gate masks the interrupts, and its stub builds a `Trapframe` below the words
//! the CPU pushed, on the stack the gate says (`gdt.rs`), and for the kernel's code calls one of
//! two functions of `trap.rs` with it and with `%cr2`:
//! - `kerntrap`, for an exception of the kernel's code: on its stack, with its `%gs`;
//! - `special_trap`, for a non-maskable interrupt, a double fault and a machine check, on a stack that
//!   no other code uses, with `%gs` made this CPU's core and the interrupted code's `%gs` and `%cr2`
//!   put back at the end.
//!
//! **From a program** every way in is a call of the image's one symbol, `entry_user_trap`, with the
//! frame and which way it was ([`UserVector`]); `cargo xtask entry-check` counts the calls, one in
//! each of the four arms. A trap and an interrupt arrive on the CPU's trampoline stack and a system
//! call on the program's own, which nothing here writes; all three go on with the kernel's `%gs` on
//! the thread's kernel stack, whose top is the frame: the same address each time
//! (`pcb_kstack` less a frame). The special three stay on their stacks, and leave as they came.
//!
//! **Out to a program** there are two ways, `sysretq` and `iretq`. Each register that a program gets
//! is one of its frame's, and each selector a constant. Both begin with the interrupts masked, which
//! the exit gate's token says (`hal::cpu::usertrap`), and call Rust only for what is not in the CPU
//! yet ([`user_state`]). An `iretq` that the processor refuses goes on as a protection fault of the
//! program (`Xtrap0d`).
//!
//! Each register goes back from its own place in the frame, which the function may have changed.
//! There is no red zone (the target's), so a frame below the stack pointer is over nothing.
//!
//! **An interrupt** of the kernel's code goes to `trap.rs`'s `kernintr` on the interrupted stack,
//! which the CPU aligned, with its `%gs`, the direction flag clear and the interrupts masked, by
//! an entry of its vector's own ([`intr_stub`]); nothing else tells it which vector that was. It
//! comes back masked and the `iretq` gives the interrupted code its flags. The spurious interrupt's
//! entry only returns. The three of a TLB shootdown do it all themselves, in assembly, on the
//! interrupted stack: they need no `%gs`, so they do not ask where they come from.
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
//! - A trap's way in from a program changes the page table at the place where an interrupt's does. The
//!   C has a second `alltraps`, in a page of its own, for the processors with Meltdown (N10.7.3).
//! - With `DIAGNOSTIC`, a way out that finds the interrupts on or the level raised says so and puts it
//!   right, as in the C, but does not look for an AST again: the exit gate has just looked.
//! - Not here, each at its place in a comment: the prediction barrier and the MDS buffers (N10.7.4), and
//!   the protection key (N10.7.2). `xsetbv_user` is vmm(4)'s, not ported.
//! - `CLAC`, `FENCE_NO_SAFE_SMAP` and `FENCE_SWAPGS_MIS_TAKEN` are places of the `.codepatch` table,
//!   `lfence` until somebody patches them, as the C's are before `cpu_attach` (N10.7). The changes of
//!   `%cr3` are places too, which the boot fills with no-ops before the first program (`codepatch.rs`).
//!
//! ## Redesign
//! - LZ sent the NMI and the double fault through the ordinary path. Here is the C's.
//! - The C writes a stub for each vector of each kind of controller, three times (to come in, to
//!   run what waited, to go on): 224 entries of 16 bytes and one way in are here, and what those
//!   stubs do with the level, the depth, the controller and the handlers is Rust, in
//!   `kernel::dev::amd64::intr`.
//! - The C tests for an AST and calls `ast` in four places of the assembly. Here the loop is the
//!   kernel's (`kernel::trap`), before the return to these stubs; and the CPU is told the thread's
//!   segments and state by a function of Rust, where the C has a branch of assembly for each.
//! - What `sysretq` needs of a `%rip` is tested where it is used, beside the C's `MDP_IRET`, which
//!   says it already for every register that a program or its debugger chose.

use core::arch::global_asm;
use core::mem::offset_of;

use super::include::codepatch::{
    CPTAG_CLAC, CPTAG_FENCE_NO_SAFE_SMAP, CPTAG_FENCE_SWAPGS_MIS_TAKEN, CPTAG_MELTDOWN_NOP,
};
use super::include::frame::{FRAMESIZE, Intrframe, IretqFrame, Trapframe};
use super::include::i82489var::{
    LAPIC_IPI_INVLPG, LAPIC_IPI_INVLRANGE, LAPIC_IPI_INVLTLB, LAPIC_SPURIOUS_VECTOR,
};
use super::include::proc::{MDP_IRET, Mdproc};
use super::include::psl::PSL_I;
use super::include::segments::{
    GUCODE_SEL, GUDATA_SEL, NIDT, NRSVIDT, SEL_RPL, SEL_UPL, gsel, usermode,
};
use super::include::specialreg::MSR_GSBASE;
use super::include::trap::{
    T_ALIGNFLT, T_ARITHTRAP, T_BOUND, T_BPTFLT, T_CP, T_DIVIDE, T_DNA, T_DOUBLEFLT, T_FPOPFLT,
    T_MCA, T_NMI, T_OFLOW, T_PAGEFLT, T_PRIVINFLT, T_PROTFLT, T_RESERVED, T_SEGNPFLT, T_STKFLT,
    T_TRCTRAP, T_TSSFLT, T_VE, T_XMM,
};
use super::include::vmparam::VM_MAXUSER_ADDRESS;
use super::msr::MSR_X2APIC_EOI;
use super::pmap::{
    TLB_SHOOT_ADDR1, TLB_SHOOT_ADDR2, TLB_SHOOT_COUNTS, TLB_SHOOT_CPU, TLB_SHOOT_LOCK,
};
use super::trap::{kernintr, kerntrap, special_trap};
use super::usertrap::{UserVector, exit_wrong, user_state};
use crate::cpu::intr::IPL_NONE;
use crate::cpu::ipi::APIC_EOI;
use crate::cpu::thread::MachineSlot;
use crate::cpu::{
    CORE_CPL, CORE_CURPROC, CORE_INTR_RSP, CORE_KERN_CR3, CORE_KERN_RSP, CORE_PFLAGS, CORE_SCRATCH,
    CORE_USER_CR3, CPUPF_USERSEGS, CPUPF_USERXSTATE,
};
use sysdefs::base::param::PAGE_SIZE;

/// The vectors after the exceptions'.
const INTR_VECTORS: usize = NIDT - NRSVIDT;
/// How many bytes each of their entries has.
const INTR_STUB: usize = 16;
/// The exceptions' vector 15, whose entry is the spurious interrupt's.
const VEC_SPURIOUS: usize = 15;
/// The vectors of a TLB shootdown.
const TLB_VECTORS: [i32; 3] = [LAPIC_IPI_INVLTLB, LAPIC_IPI_INVLPG, LAPIC_IPI_INVLRANGE];
/// The code segment that a program runs with.
pub(super) const GSEL_UCODE: u16 = gsel(GUCODE_SEL, SEL_UPL);
/// Its data and stack segment.
pub(super) const GSEL_UDATA: u16 = gsel(GUDATA_SEL, SEL_UPL);
/// The bits of an address in the lower half, a program's: `sysretq` faults on any other `%rip`.
const USER_BITS: u32 = 47;

global_asm!(
    include_str!("asm.S"),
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
    TF_CS = const offset_of!(Trapframe, tf_cs),
    TF_RFLAGS = const offset_of!(Trapframe, tf_rflags),
    TF_RSP = const offset_of!(Trapframe, tf_rsp),
    TF_SS = const offset_of!(Trapframe, tf_ss),
    IRETQ_RIP = const offset_of!(IretqFrame, iretq_rip),
    IRETQ_CS = const offset_of!(IretqFrame, iretq_cs),
    IRETQ_RFLAGS = const offset_of!(IretqFrame, iretq_rflags),
    IRETQ_RSP = const offset_of!(IretqFrame, iretq_rsp),
    IRETQ_SS = const offset_of!(IretqFrame, iretq_ss),
    CI_CURPROC = const CORE_CURPROC,
    CI_CPL = const CORE_CPL,
    CI_PFLAGS = const CORE_PFLAGS,
    CI_KERN_RSP = const CORE_KERN_RSP,
    CI_INTR_RSP = const CORE_INTR_RSP,
    CI_SCRATCH = const CORE_SCRATCH,
    CI_KERN_CR3 = const CORE_KERN_CR3,
    CI_USER_CR3 = const CORE_USER_CR3,
    P_MD_FLAGS = const offset_of!(MachineSlot, md) + offset_of!(Mdproc, md_flags),
    MDP_IRET = const MDP_IRET,
    CPUPF_USERSEGS = const CPUPF_USERSEGS,
    CPUPF_USERXSTATE = const CPUPF_USERXSTATE,
    PSL_I = const PSL_I,
    IPL_NONE = const IPL_NONE,
    DIAGNOSTIC = const cfg!(feature = "diagnostic") as u32,
    USER_BITS = const USER_BITS,
    GSEL_UCODE = const GSEL_UCODE,
    GSEL_UDATA = const GSEL_UDATA,
    FRAMESIZE = const FRAMESIZE,
    SEL_RPL = const SEL_RPL,
    MSR_GSBASE = const MSR_GSBASE,
    CPTAG_CLAC = const CPTAG_CLAC,
    CPTAG_FENCE_NO_SAFE_SMAP = const CPTAG_FENCE_NO_SAFE_SMAP,
    CPTAG_FENCE_SWAPGS_MIS_TAKEN = const CPTAG_FENCE_SWAPGS_MIS_TAKEN,
    CPTAG_MELTDOWN_NOP = const CPTAG_MELTDOWN_NOP,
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
    APIC_EOI = sym APIC_EOI,
    MSR_X2APIC_EOI = const MSR_X2APIC_EOI,
    NBPG = const PAGE_SIZE,
    TLB_SHOOT_LOCK = sym TLB_SHOOT_LOCK,
    TLB_SHOOT_CPU = sym TLB_SHOOT_CPU,
    TLB_SHOOT_COUNTS = sym TLB_SHOOT_COUNTS,
    TLB_SHOOT_ADDR1 = sym TLB_SHOOT_ADDR1,
    TLB_SHOOT_ADDR2 = sym TLB_SHOOT_ADDR2,
    USER_SYSCALL = const UserVector::Syscall as u64,
    USER_TRAP = const UserVector::Trap as u64,
    USER_INTR = const UserVector::Intr as u64,
    USER_NMI = const UserVector::Nmi as u64,
    USER_DOUBLE_FAULT = const UserVector::DoubleFault as u64,
    USER_MACHINE_CHECK = const UserVector::MachineCheck as u64,
    USER_STATE = sym user_state,
    EXIT_WRONG = sym exit_wrong,
    options(att_syntax)
);

// SAFETY: `hal_exceptions` is `vector.S`'s table above: `NRSVIDT` quadwords in the read-only data,
// 8-byte aligned (`.balign`), each the address of a stub, that the linker writes and nobody
// changes. Any word is a `u64`, so the static is what it says and a safe read of it is sound.
// `hal_intr_stubs` is the interrupts' entries: `INTR_VECTORS` of `INTR_STUB` bytes in the kernel's
// text, which is mapped to be read and never written; any byte is a `u8`. `hal_tlb_stubs` is as the
// first, of `TLB_VECTORS`' entries. `hal_syscall` is declared
// for its address and never called: the processor alone goes there.
unsafe extern "C" {
    /// `Xexceptions[]`: the entry point of each exception's vector.
    safe static hal_exceptions: [u64; NRSVIDT];
    /// The entries of the vectors from 32 on.
    safe static hal_intr_stubs: [[u8; INTR_STUB]; INTR_VECTORS];
    /// The entries of [`TLB_VECTORS`], in that order.
    safe static hal_tlb_stubs: [u64; TLB_VECTORS.len()];
    /// `Xsyscall`: where the `syscall` instruction goes.
    fn hal_syscall();
}

/// `Xsyscall`, for the register that has it.
pub(super) fn syscall_entry() -> u64 {
    hal_syscall as *const () as u64
}

/// The address that the gate of interrupt `vec` names: the entry of its own, a shootdown's, or the
/// spurious interrupt's, which returns at once and tells the local APIC nothing.
pub(super) fn intr_stub(vec: usize) -> u64 {
    if vec == LAPIC_SPURIOUS_VECTOR as usize {
        return exception_stub(VEC_SPURIOUS);
    }
    if let Some(i) = TLB_VECTORS.iter().position(|&v| v as usize == vec) {
        return hal_tlb_stubs[i];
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
    // `TRAP_ENTRY_USER` copies the seven words that an entry left: the trap's number, the error
    // code and the CPU's five, in the order of the hardware.
    assert!(size_of::<IretqFrame>() == 5 * 8);
    // A program's addresses are all in the lower half, and both its segments ask for ring 3.
    assert!(VM_MAXUSER_ADDRESS < 1 << USER_BITS);
    assert!(usermode(GSEL_UCODE as u64) && usermode(GSEL_UDATA as u64));
};
/* </CODE> */

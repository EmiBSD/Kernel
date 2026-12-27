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
 * Mach Operating System
 * Copyright (c) 1991,1990 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND FOR
 * ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie Mellon
 * the rights to redistribute these changes.
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 `<machine/db_machdep.h>`: machine-dependent defines for the kernel debugger.
//!
//! Upstream: sys/arch/amd64/include/db_machdep.h @ 3ce1f3f79392
//! LZ: sys/arch/amd64/include/db_machdep.rs@e8249449d905
//!
//! ## Redesign
//! - `db_regs_t` is [`DbRegs`], the debugger's own copy of the registers, not a trap frame, as
//!   arm64's: nothing of the frame is reached from a command.
//! - A register is a [`Reg`], which the debugger's variables read and write.

use hal::arch::current::include::psl::PSL_T;
use hal::arch::current::include::trap::T_BPTFLT;
use hal::cpu::trap::Trapframe;

/// `db_expr_t`: expression - signed (`long`).
pub type DbExpr = i64;

/// `BKPT_SIZE`: size of the breakpoint instruction, `int3`.
const BKPT_SIZE: DbExpr = 1;

/// `I_CALL`: `call rel32`.
const I_CALL: DbExpr = 0xe8;
/// `I_CALLI`: the group of a call through a register or memory.
const I_CALLI: DbExpr = 0xff;
/// `I_RET`: `ret`.
const I_RET: DbExpr = 0xc3;
/// `I_IRET`: `iret`.
const I_IRET: DbExpr = 0xcf;

/// A register of [`DbRegs`], in `db_regs[]`'s order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "each is the register of its name")]
pub enum Reg {
    Rdi,
    Rsi,
    Rbp,
    Rbx,
    Rdx,
    Rcx,
    Rax,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    Rip,
    Cs,
    Rflags,
    Rsp,
    Ss,
}

/// How many registers there are.
const NREGS: usize = Reg::Ss as usize + 1;

/// `db_regs_t`: the register state the debugger works on, a trap frame's, by [`Reg`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbRegs([DbExpr; NREGS]);

impl DbRegs {
    /// All zero: the debugger was not entered.
    pub(in crate::ddb) const fn new() -> Self {
        Self([0; NREGS])
    }

    /// The registers of `frame`; of the segments' words, the selectors.
    pub fn load(frame: &Trapframe) -> Self {
        Self([
            frame.tf_rdi,
            frame.tf_rsi,
            frame.tf_rbp,
            frame.tf_rbx,
            frame.tf_rdx,
            frame.tf_rcx,
            frame.tf_rax,
            frame.tf_r8,
            frame.tf_r9,
            frame.tf_r10,
            frame.tf_r11,
            frame.tf_r12,
            frame.tf_r13,
            frame.tf_r14,
            frame.tf_r15,
            frame.tf_rip,
            frame.tf_cs & 0xffff,
            frame.tf_rflags,
            frame.tf_rsp,
            frame.tf_ss & 0xffff,
        ])
    }

    /// Puts the registers in `frame`.
    pub fn store(&self, frame: &mut Trapframe) {
        [
            frame.tf_rdi,
            frame.tf_rsi,
            frame.tf_rbp,
            frame.tf_rbx,
            frame.tf_rdx,
            frame.tf_rcx,
            frame.tf_rax,
            frame.tf_r8,
            frame.tf_r9,
            frame.tf_r10,
            frame.tf_r11,
            frame.tf_r12,
            frame.tf_r13,
            frame.tf_r14,
            frame.tf_r15,
            frame.tf_rip,
            frame.tf_cs,
            frame.tf_rflags,
            frame.tf_rsp,
            frame.tf_ss,
        ] = self.0;
    }

    /// The register `reg`.
    pub fn reg(&mut self, reg: Reg) -> &mut DbExpr {
        &mut self.0[reg as usize]
    }

    /// `PC_REGS(regs)`: the program counter.
    pub const fn pc(&self) -> usize {
        self.0[Reg::Rip as usize] as usize
    }

    /// `SET_PC_REGS(regs, value)`.
    pub fn set_pc(&mut self, value: usize) {
        *self.reg(Reg::Rip) = value as DbExpr;
    }

    /// The stack pointer, `%rsp`: at the return address of a function that has pushed nothing.
    pub(super) const fn sp(&self) -> usize {
        self.0[Reg::Rsp as usize] as usize
    }

    /// The registers that carry a call's first six arguments (`db_reg_args[]`, db_trace.c:77).
    pub(super) fn args(&self) -> [DbExpr; 6] {
        use Reg::{R8, R9, Rcx, Rdi, Rdx, Rsi};
        [Rdi, Rsi, Rdx, Rcx, R8, R9].map(|reg| self.0[reg as usize])
    }

    /// The frame pointer, `%rbp`: where a trace from these registers starts.
    pub const fn frame(&self) -> usize {
        self.0[Reg::Rbp as usize] as usize
    }

    /// `FIXUP_PC_AFTER_BREAK(regs)`: `int3` is a trap, so the saved `%rip` is past it.
    pub fn fixup_pc_after_break(&mut self) {
        *self.reg(Reg::Rip) -= BKPT_SIZE;
    }

    /// `db_clear_single_step(regs)`.
    pub fn clear_single_step(&mut self) {
        *self.reg(Reg::Rflags) &= !(PSL_T as DbExpr);
    }

    /// `db_set_single_step(regs)`.
    pub fn set_single_step(&mut self) {
        *self.reg(Reg::Rflags) |= PSL_T as DbExpr;
    }
}

/// `IS_BREAKPOINT_TRAP(type, code)`.
pub const fn is_breakpoint_trap(kind: i32) -> bool {
    kind == T_BPTFLT
}

/// `IS_WATCHPOINT_TRAP(type, code)`: a debug trap (`T_TRCTRAP`) whose code has one of `%dr6`'s
/// `B0` to `B3`. The code is the trap frame's, and a debug trap has none, so the C's `db_ktrap`
/// passes a 0 and it is never one; nor is a hardware watchpoint ever set.
pub const fn is_watchpoint_trap(_kind: i32) -> bool {
    false
}

/// `inst_trap_return(ins)`.
pub const fn inst_trap_return(ins: DbExpr) -> bool {
    ins & 0xff == I_IRET
}

/// `inst_return(ins)`.
pub const fn inst_return(ins: DbExpr) -> bool {
    ins & 0xff == I_RET
}

/// `inst_call(ins)`: `call rel32`, or `0xff /2`, whose second byte's middle three bits are 2.
pub const fn inst_call(ins: DbExpr) -> bool {
    ins & 0xff == I_CALL || (ins & 0xff == I_CALLI && ins & 0x3800 == 0x1000)
}
/* </CODE> */

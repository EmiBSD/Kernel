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
 * Copyright (c) 1996 Scott K Stevens
 *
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
//! arm64 `<machine/db_machdep.h>`: machine-dependent defines for the kernel debugger.
//!
//! Upstream: sys/arch/arm64/include/db_machdep.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/db_machdep.rs@e8249449d905
//!
//! ## Deviations
//! - `FIXUP_PC_AFTER_BREAK` is not defined for arm64: a `brk` traps with the PC on it.
//! - `inst_trap_return`, `inst_return` and `inst_call` are never true, as in the C, which marks
//!   them "ALL BROKEN!!!".
//!
//! ## Redesign
//! - `db_regs_t` is [`DbRegs`], the debugger's own copy of the registers, not a trap frame:
//!   `db_ktrap` takes them out of the frame and puts them back, so nothing of the frame is
//!   reached from a command.
//! - A register is a [`Reg`], which the debugger's variables read and write.

use hal::cpu::ident::armreg::{EXCP_BRK, EXCP_WATCHPT_EL1, PSR_SS};
use hal::cpu::trap::Trapframe;

/// `db_expr_t`: expression - signed (`long`).
pub type DbExpr = i64;

/// `BKPT_INST`: breakpoint instruction (`brk #0`).
pub const BKPT_INST: u32 = 0xd420_0000;
/// `BKPT_SIZE`: size of breakpoint inst.
pub const BKPT_SIZE: usize = 4;

/// `DDB_STATE_NOT_RUNNING`: no CPU is in ddb.
pub const DDB_STATE_NOT_RUNNING: i32 = 0;
/// `DDB_STATE_RUNNING`: one CPU runs ddb, the others are held.
pub const DDB_STATE_RUNNING: i32 = 1;
/// `DDB_STATE_EXITING`: the ddb CPU is leaving; the others resume.
pub const DDB_STATE_EXITING: i32 = 2;

/// A register of [`DbRegs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reg {
    /// `x0` to `x29`.
    X(usize),
    /// `lr`.
    Lr,
    /// `sp`.
    Sp,
    /// `elr`: the program counter.
    Elr,
    /// `spsr`.
    Spsr,
}

/// `db_regs_t`: the register state the debugger works on, a trap frame's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbRegs {
    /// `tf_x`: `x0` to `x29`.
    x: [DbExpr; 30],
    /// `tf_lr`.
    lr: DbExpr,
    /// `tf_sp`.
    sp: DbExpr,
    /// `tf_elr`.
    elr: DbExpr,
    /// `tf_spsr`.
    spsr: DbExpr,
}

impl DbRegs {
    /// All zero: the debugger was not entered.
    pub(in crate::ddb) const fn new() -> Self {
        Self {
            x: [0; 30],
            lr: 0,
            sp: 0,
            elr: 0,
            spsr: 0,
        }
    }

    /// The registers of `frame`.
    #[cfg(target_os = "none")]
    pub fn load(frame: &Trapframe) -> Self {
        Self {
            x: frame.tf_x.map(|x| x as DbExpr),
            lr: frame.tf_lr as DbExpr,
            sp: frame.tf_sp as DbExpr,
            elr: frame.tf_elr as DbExpr,
            spsr: frame.tf_spsr as DbExpr,
        }
    }

    /// Puts the registers in `frame`.
    #[cfg(target_os = "none")]
    pub fn store(&self, frame: &mut Trapframe) {
        frame.tf_x = self.x.map(|x| x as isize);
        frame.tf_lr = self.lr as isize;
        frame.tf_sp = self.sp as isize;
        frame.tf_elr = self.elr as isize;
        frame.tf_spsr = self.spsr as isize;
    }

    /// The registers of the host's `frame`, which holds none.
    #[cfg(not(target_os = "none"))]
    pub fn load(_frame: &Trapframe) -> Self {
        Self::new()
    }

    /// Puts the registers in the host's `frame`, which holds none.
    #[cfg(not(target_os = "none"))]
    pub fn store(&self, _frame: &mut Trapframe) {}

    /// The register `reg`; one past `x29` is none, and reads as `x29`.
    pub fn reg(&mut self, reg: Reg) -> &mut DbExpr {
        match reg {
            Reg::X(n) => &mut self.x[n.min(29)],
            Reg::Lr => &mut self.lr,
            Reg::Sp => &mut self.sp,
            Reg::Elr => &mut self.elr,
            Reg::Spsr => &mut self.spsr,
        }
    }

    /// `PC_REGS(regs)`: the program counter.
    pub const fn pc(&self) -> usize {
        self.elr as usize
    }

    /// `SET_PC_REGS(regs, value)`.
    pub fn set_pc(&mut self, value: usize) {
        self.elr = value as DbExpr;
    }

    /// The frame pointer, `x29`: where a trace from these registers starts.
    pub const fn frame(&self) -> usize {
        self.x[29] as usize
    }

    /// `FIXUP_PC_AFTER_BREAK(regs)`: nothing (the module's deviations).
    pub fn fixup_pc_after_break(&mut self) {}

    /// `db_clear_single_step(regs)`.
    pub fn clear_single_step(&mut self) {
        self.spsr &= !(PSR_SS as DbExpr);
    }

    /// `db_set_single_step(regs)`.
    pub fn set_single_step(&mut self) {
        self.spsr |= PSR_SS as DbExpr;
    }

    /// Whether the kernel stops after one instruction.
    #[cfg(test)]
    pub fn single_steps(&self) -> bool {
        self.spsr & PSR_SS as DbExpr != 0
    }
}

/// `IS_BREAKPOINT_TRAP(type, code)`.
pub const fn is_breakpoint_trap(kind: i32) -> bool {
    kind == EXCP_BRK as i32
}

/// `IS_WATCHPOINT_TRAP(type, code)`.
pub const fn is_watchpoint_trap(kind: i32) -> bool {
    kind == EXCP_WATCHPT_EL1 as i32
}

/// `inst_trap_return(ins)`: `((ins) == 0 && (ins) == 1)` in C ("ALL BROKEN!!!"), never true.
pub const fn inst_trap_return(_ins: DbExpr) -> bool {
    false
}

/// `inst_return(ins)`: never true, as in C.
pub const fn inst_return(_ins: DbExpr) -> bool {
    false
}

/// `inst_call(ins)`: never true, as in C.
pub const fn inst_call(_ins: DbExpr) -> bool {
    false
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pc_and_single_step() {
        let mut regs = DbRegs::new();
        regs.set_pc(0x4000);
        assert_eq!(regs.pc(), 0x4000);
        assert_eq!(*regs.reg(Reg::Elr), 0x4000);
        regs.set_single_step();
        assert_ne!(*regs.reg(Reg::Spsr) & PSR_SS as DbExpr, 0);
        regs.clear_single_step();
        assert_eq!(*regs.reg(Reg::Spsr) & PSR_SS as DbExpr, 0);
        assert!(is_breakpoint_trap(EXCP_BRK as i32));
        assert!(is_watchpoint_trap(EXCP_WATCHPT_EL1 as i32));
        assert!(!is_breakpoint_trap(EXCP_WATCHPT_EL1 as i32));
        assert_eq!(BKPT_SIZE, 4);
    }

    /// Each register is a word of its own, and the frame pointer is `x29`.
    #[test]
    fn each_register_is_its_own() {
        let mut regs = DbRegs::new();
        let all = || {
            (0..30)
                .map(Reg::X)
                .chain([Reg::Lr, Reg::Sp, Reg::Elr, Reg::Spsr])
        };
        for (i, r) in all().enumerate() {
            *regs.reg(r) = i as DbExpr + 1;
        }
        for (i, r) in all().enumerate() {
            assert_eq!(*regs.reg(r), i as DbExpr + 1, "{r:?}");
        }
        assert_eq!(regs.frame(), 30);
    }
}
/* </TESTS> */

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
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 *
 *	db_interface.c,v 2.4 1991/02/05 17:11:13 mrt (CMU)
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
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 */
/* </LICENSES> */

/* <CODE> */
//! Interface to the debugger: `arch/amd64/amd64/db_interface.c`, with the registers' table of
//! `db_trace.c`.
//!
//! Upstream: sys/arch/amd64/amd64/db_interface.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/db_trace.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/db_interface.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/db_trace.rs@e8249449d905
//!
//! [`db_ktrap`] is the debugger's entry from a trap: it says which are the debugger's. What it does
//! with one and the four commands of `MULTIPROCESSOR` are every machine's, [`crate::ddb::cpus`].
//!
//! ## Deviations
//! - A fault of the debugger's own while a command loop runs (`db_recover`) cannot `longjmp` back
//!   into `db_command_loop`: [`db_ktrap`] prints `Faulted in DDB` and returns, and the trap
//!   panics. What a command calls, reads or writes is recovered before it gets here
//!   (`DbCallToken`).
//! - The mark of the debugger's interrupt is not an NMI's to take: an NMI may come between the
//!   interrupt and its breakpoint ([`crate::ddb::cpus`]).
//! - An NMI that comes while its CPU holds `ddb_mp_mutex`, for the few instructions of a CPU that
//!   enters the debugger or leaves it, is served without a session of its own (OPENBSD_BUGS 1772).
//! - The console display changes to its ddb screen (`wsdisplay_enter_ddb`) once this CPU has the
//!   debugger ([`crate::ddb::cpus`]'s deviations).
//! - Of `db_machine_command_table[]`, `machine acpi` has no row, since `acpidebug.c` is not ported and
//!   is of no step: ddb answers that there is no such command.
//!
//! ## Redesign
//! - As arm64's: `ddb_regs` is a member of the debugger's state, a register is a variable of
//!   its own, and `db_ktrap` is the one method of `hal`'s `Debugger` ([`KernDebugger`]).
//! - `db_ktrap`'s `code` is the trap frame's own (`tf_err`), as at its every call in the C.
//! - `machine sysregs` prints a copy of the registers that `hal` reads at once (`Sysregs`).

use core::sync::atomic::Ordering;

use hal::arch::current::cpufunc::Sysregs;
use hal::arch::current::fault::db_printtrap;
use hal::arch::current::include::trap::{T_BPTFLT, T_NMI, T_TRCTRAP};
use hal::cpu::ipi::{X86_IPI_DDB, x86_send_ipi};
use hal::cpu::trap::{Debugger, KernelException, Trapframe, breakpoint};

use super::machdep::{DbExpr, Reg};
use crate::base::panic::DB_PANIC;
use crate::ddb::command::{DbOut, DbRow};
use crate::ddb::cpus::{
    DB_CPUS, db_cpuinfo_cmd, db_ddbproc_cmd, db_ktrap_session, db_startproc_cmd, db_stopproc_cmd,
    take_ipi_entry,
};
use crate::ddb::output::db_printf;
use crate::ddb::var::{Ddb, ddb};
use crate::ddb::variables::{DbVar, DbVariable};

/// The kernel debugger, as `hal`'s trap code enters it (`hal::cpu::trap::install_debugger`).
pub struct KernDebugger;

/// A machine register as a debugger variable: the registers the debugger was entered with.
impl DbVariable for Reg {
    fn get(&self, ddb: &Ddb) -> DbExpr {
        ddb.with(|s| *s.regs.reg(*self))
    }

    fn set(&self, ddb: &Ddb, value: DbExpr) {
        ddb.with(|s| *s.regs.reg(*self) = value);
    }
}

/// A row of [`DB_REGS`].
const fn reg(name: &'static str, var: &'static dyn DbVariable) -> DbVar {
    DbVar { name, var }
}

/// `db_regs[]` (db_trace.c:48): the registers of `ddb_regs` as debugger variables.
pub static DB_REGS: [DbVar; 20] = [
    reg("rdi", &Reg::Rdi),
    reg("rsi", &Reg::Rsi),
    reg("rbp", &Reg::Rbp),
    reg("rbx", &Reg::Rbx),
    reg("rdx", &Reg::Rdx),
    reg("rcx", &Reg::Rcx),
    reg("rax", &Reg::Rax),
    reg("r8", &Reg::R8),
    reg("r9", &Reg::R9),
    reg("r10", &Reg::R10),
    reg("r11", &Reg::R11),
    reg("r12", &Reg::R12),
    reg("r13", &Reg::R13),
    reg("r14", &Reg::R14),
    reg("r15", &Reg::R15),
    reg("rip", &Reg::Rip),
    reg("cs", &Reg::Cs),
    reg("rflags", &Reg::Rflags),
    reg("rsp", &Reg::Rsp),
    reg("ss", &Reg::Ss),
];

/// `db_machine_command_table[]`: the `machine` commands (see the module's deviations).
pub const DB_MACHINE_COMMAND_TABLE: &[DbRow] = &[
    DbRow::new("cpuinfo", 0, &db_cpuinfo_cmd),
    DbRow::new("startcpu", 0, &db_startproc_cmd),
    DbRow::new("stopcpu", 0, &db_stopproc_cmd),
    DbRow::new("ddbcpu", 0, &db_ddbproc_cmd),
    DbRow::new("sysregs", 0, &db_sysregs_cmd),
];

impl Debugger for KernDebugger {
    fn ktrap(&self, kind: i32, frame: &mut Trapframe) -> bool {
        db_ktrap(ddb(), kind, frame)
    }
}

/// `db_ktrap`: field a trap of `kind`: whether the kernel goes on with the registers of `frame`,
/// which the debugger may have changed. A breakpoint, a step, an NMI and the keyboard interrupt are
/// always the debugger's; any other trap is one that ends the kernel, and the debugger's when
/// `ddb.panic` says so.
pub fn db_ktrap(ddb: &Ddb, kind: i32, frame: &mut Trapframe) -> bool {
    if !matches!(kind, T_BPTFLT | T_TRCTRAP | T_NMI | -1) {
        if !DB_PANIC.load(Ordering::Relaxed) {
            return false;
        }
        let _ = db_printtrap(
            &mut DbOut(ddb),
            KernelException(kind as u32),
            frame.tf_err as u64,
        );
        if ddb.recover.load(Ordering::Relaxed) {
            // The C goes back to the command loop (see the module's deviations).
            db_printf(ddb, format_args!("Faulted in DDB\n"));
            return false;
        }
    }
    // A second NMI on a CPU that is on its way into the debugger or out of it: it has nothing to add,
    // and what it interrupted holds the mutex that it would wait for.
    if kind == T_NMI && DB_CPUS.in_the_middle() {
        return true;
    }
    db_ktrap_session(ddb, kind, frame, kind != T_NMI && take_ipi_entry());
    true
}

/// `db_sysregs_cmd`: `machine sysregs`, the registers of this CPU that a trap does not save.
fn db_sysregs_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) {
    let r = Sysregs::read();
    for (name, (base, limit)) in [("idtr:", r.idtr), ("gdtr:", r.gdtr)] {
        db_printf(ddb, format_args!("{name:<8}0x{base:08x}/{limit:04x}\n"));
    }
    for (name, selector) in [("ldtr:", r.ldtr), ("tr:", r.tr)] {
        db_printf(ddb, format_args!("{name:<8}0x{selector:04x}\n"));
    }
    for (name, value) in [
        ("cr0:", r.cr0),
        ("cr2:", r.cr2),
        ("cr3:", r.cr3),
        ("cr4:", r.cr4),
        ("gsb:", r.gsbase),
        ("kgsb:", r.kgsbase),
    ] {
        db_printf(ddb, format_args!("{name:<8}0x{value:016x}\n"));
    }
}

/// `db_enter`: enters the debugger with a breakpoint, which the trap code hands to `db_ktrap`.
/// In its caller's frame: ddb's stack trace starts at who entered it.
#[inline(always)]
pub fn db_enter() {
    breakpoint();
}

/// `x86_send_ipi(ci, X86_IPI_DDB)`: asks `cpu` to enter the debugger ([`crate::ddb::cpus`]).
pub(in crate::ddb) fn db_send_ipi(cpu: usize) {
    if let Some(core) = hal::cpu::by_number(cpu) {
        x86_send_ipi(core, X86_IPI_DDB);
    }
}
/* </CODE> */

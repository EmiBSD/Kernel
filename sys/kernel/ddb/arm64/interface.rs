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
 * Copyright (c) 1996 Scott K. Stevens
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
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 *
 *	From: db_interface.c,v 2.4 1991/02/05 17:11:13 mrt (CMU)
 */
/* </LICENSES> */

/* <CODE> */
//! Interface to the debugger: `arch/arm64/arm64/db_interface.c`.
//!
//! Upstream: sys/arch/arm64/arm64/db_interface.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/db_interface.rs@e8249449d905
//!
//! [`db_ktrap`] is the debugger's entry from an exception: it stops the other CPUs
//! (`DbCpus::enter_ddb`), copies the trap's registers into the debugger's state, runs
//! `db_trap` with the console polled, and hands the registers back. The CPUs' turns and the
//! `machine` commands are every machine's, [`crate::ddb::cpus`]; [`db_send_ipi`] is how arm64
//! asks a CPU to stop.
//! `db_validate_address`, `db_read_bytes`/`db_write_bytes`, `db_write_text` and
//! `db_branch_taken` (single-stepping over branches) are not ported.
//!
//! ## Deviations
//! - A fault while a command loop runs (`db_recover`) cannot `longjmp` back into
//!   `db_command_loop`: `db_ktrap` prints `Faulted in DDB` and returns at once (before the
//!   loop over `db_enter_ddb`, where the C checks inside it), and `do_el1h_sync` panics.
//!   `db_active` is a session of `hal`'s token (`DbCallToken::session`), not a counter.
//! - `db_ktrap` stays at `splhigh` for its whole `db_enter_ddb` loop,
//!   where the C drops back to the trapped level between iterations. A CPU that handed the
//!   debugger to another one (`machine ddbcpu`) waits in `db_enter_ddb` with interrupts on;
//!   at a low level it would run the console's interrupt and eat the active CPU's input.
//! - `db_regs[]`'s `x30` is `tf_lr`: the C's `tf_x[30]` is one past the end of `tf_x`.
//! - The deviations of the CPUs' turns (a stale debugger IPI, a trap nested in its own CPU's
//!   session) are [`crate::ddb::cpus`]'s.
//!
//! ## Redesign
//! - `ddb_regs` is a member of the debugger's state: a nested trap keeps the outer level's
//!   registers by value and puts them back.
//! - `MDSCR_EL1` is armed or disarmed by `hal`, on the way out of the trap, from the `spsr`
//!   of the frame it is about to restore (`hal::cpu::trap`).
//! - `db_ktrap` is the one method of `hal`'s `Debugger` ([`KernDebugger`]).

use core::sync::atomic::Ordering;

use hal::cpu::ident::armreg::{EXCP_BRK, EXCP_SOFTSTP_EL1, EXCP_WATCHPT_EL1};
use hal::cpu::intr::splhigh;
use hal::cpu::trap::{Debugger, Trapframe, breakpoint};

use super::machdep::{DbExpr, DbRegs, Reg};
use crate::ddb::command::{DbRow, db_call_token};
use crate::ddb::cpus::{
    DB_CPUS, db_cpuinfo_cmd, db_ddbproc_cmd, db_startproc_cmd, db_stopproc_cmd, take_ipi_entry,
};
use crate::ddb::output::db_printf;
use crate::ddb::trap::db_trap;
use crate::ddb::var::{Ddb, ddb};
use crate::ddb::variables::{DbVar, DbVariable};
use crate::dev::arm64::cpu::arm_send_ipi;
use crate::dev::arm64::intr::ARM_IPI_DDB;
use crate::dev::cons::cnpollc;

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
const fn reg(name: &'static str, reg: &'static Reg) -> DbVar {
    DbVar { name, var: reg }
}

/// `db_regs[]`: the registers of `ddb_regs` as debugger variables.
pub static DB_REGS: [DbVar; 35] = [
    reg("x0", &Reg::X(0)),
    reg("x1", &Reg::X(1)),
    reg("x2", &Reg::X(2)),
    reg("x3", &Reg::X(3)),
    reg("x4", &Reg::X(4)),
    reg("x5", &Reg::X(5)),
    reg("x6", &Reg::X(6)),
    reg("x7", &Reg::X(7)),
    reg("x8", &Reg::X(8)),
    reg("x9", &Reg::X(9)),
    reg("x10", &Reg::X(10)),
    reg("x11", &Reg::X(11)),
    reg("x12", &Reg::X(12)),
    reg("x13", &Reg::X(13)),
    reg("x14", &Reg::X(14)),
    reg("x15", &Reg::X(15)),
    reg("x16", &Reg::X(16)),
    reg("x17", &Reg::X(17)),
    reg("x18", &Reg::X(18)),
    reg("x19", &Reg::X(19)),
    reg("x20", &Reg::X(20)),
    reg("x21", &Reg::X(21)),
    reg("x22", &Reg::X(22)),
    reg("x23", &Reg::X(23)),
    reg("x24", &Reg::X(24)),
    reg("x25", &Reg::X(25)),
    reg("x26", &Reg::X(26)),
    reg("x27", &Reg::X(27)),
    reg("x28", &Reg::X(28)),
    reg("x29", &Reg::X(29)),
    reg("x30", &Reg::Lr),
    reg("sp", &Reg::Sp),
    reg("spsr", &Reg::Spsr),
    reg("elr", &Reg::Elr),
    reg("lr", &Reg::Lr),
];

/// `db_machine_command_table[]`: the `machine` commands, all of them `MULTIPROCESSOR` ones.
pub const DB_MACHINE_COMMAND_TABLE: &[DbRow] = &[
    DbRow::new("cpuinfo", 0, &db_cpuinfo_cmd),
    DbRow::new("startcpu", 0, &db_startproc_cmd),
    DbRow::new("stopcpu", 0, &db_stopproc_cmd),
    DbRow::new("ddbcpu", 0, &db_ddbproc_cmd),
];

impl Debugger for KernDebugger {
    fn ktrap(&self, kind: i32, frame: &mut Trapframe) -> bool {
        db_ktrap(ddb(), kind, frame)
    }
}

/// `db_ktrap`: the debugger's entry from an exception of class `kind`: whether the kernel goes
/// on with the registers of `frame`, which the debugger may have changed; `false` for a fault of
/// the debugger's own, which it leaves to the trap.
pub fn db_ktrap(ddb: &Ddb, kind: i32, frame: &mut Trapframe) -> bool {
    let kind_is = |k: u32| kind == k as i32;
    // breakpoint, watchpoint, single-step, keyboard interrupt
    let fault = !(kind_is(EXCP_BRK)
        || kind_is(EXCP_WATCHPT_EL1)
        || kind_is(EXCP_SOFTSTP_EL1)
        || kind == -1);
    if fault && ddb.recover.load(Ordering::Relaxed) {
        // db_error("Faulted in DDB; continuing...\n") longjmps back into the command loop in
        // C; without a longjmp the fault cannot be unwound (see the module's deviations).
        db_printf(ddb, format_args!("Faulted in DDB\n"));
        return false;
    }

    let cpus = &DB_CPUS;
    let (stale, nested) = cpus.trapped(take_ipi_entry());
    // Held across the loop, not only around db_trap (see the module's deviations).
    let _s = splhigh();
    if nested {
        cpus.nested(ddb, || db_ktrap_inddb(ddb, kind, frame, true));
    } else {
        while !stale && cpus.enter_ddb() {
            db_ktrap_inddb(ddb, kind, frame, false);
            cpus.left();
        }
    }
    true
}

/// The part of `db_ktrap` the C repeats inside its `MULTIPROCESSOR` loop: this CPU is the one
/// in the debugger, with the exception frame in `ddb_regs`, at `splhigh`, with the console
/// polled. A `nested` trap (`db_trap_nested`) gives the outer level its `ddb_regs` back on
/// the way out; any other writes nothing to it after its session.
fn db_ktrap_inddb(ddb: &Ddb, kind: i32, frame: &mut Trapframe, nested: bool) {
    // Should switch to kdb`s own stack here.

    let entered = DbRegs::load(frame);
    let outer = ddb.with(|s| core::mem::replace(&mut s.regs, entered));

    let s = splhigh();
    // A nested trap leaves the outer level in the debugger (`ddb::cpus`'s deviations).
    let session = db_call_token().session();
    cnpollc(true);
    db_trap(ddb, kind);
    cnpollc(false);
    drop(session);
    drop(s);

    let ours = ddb.with(|s| {
        let ours = s.regs;
        if nested {
            s.regs = outer;
        }
        ours
    });
    ours.store(frame);
}

/// `db_enter`: enters the debugger with a breakpoint, which the trap code hands to `db_ktrap`
/// and then steps over. In its caller's frame: ddb's stack trace starts at who entered it.
#[inline(always)]
pub fn db_enter() {
    breakpoint();
}

/// `arm_send_ipi(ci, ARM_IPI_DDB)`: asks `cpu` to enter the debugger ([`crate::ddb::cpus`]);
/// its interrupt controller's handler calls `db_ipi_enter`.
pub(in crate::ddb) fn db_send_ipi(cpu: usize) {
    arm_send_ipi(cpu, ARM_IPI_DDB);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// Each register variable is its own word of the registers, `x30` and `lr` the same one.
    #[test]
    fn the_registers_are_variables() {
        let ddb = &Ddb::new();
        for (i, v) in DB_REGS.iter().enumerate() {
            v.var.set(ddb, i as DbExpr + 100);
        }
        for (i, v) in DB_REGS.iter().enumerate() {
            let want = if v.name == "x30" { 34 } else { i as DbExpr };
            assert_eq!(v.var.get(ddb), want + 100, "{}", v.name);
        }
        assert_eq!(ddb.with(|s| s.regs.pc()), 133);
    }
}
/* </TESTS> */

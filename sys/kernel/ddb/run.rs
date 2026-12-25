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
 * Copyright (c) 1993,1992,1991,1990 Carnegie Mellon University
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
 *
 * 	Author: David B. Golub, Carnegie Mellon University
 *	Date:	7/90
 */
/* </LICENSES> */

/* <CODE> */
//! Commands to run the stopped kernel: `ddb/db_run.c` and `<ddb/db_run.h>`.
//!
//! Upstream: sys/ddb/db_run.c @ 3ce1f3f79392
//! Upstream: sys/ddb/db_run.h @ 3ce1f3f79392
//! LZ: sys/ddb/db_run.rs@e8249449d905
//!
//! `continue`, `step`, `until` and `next`/`match` set a run mode and end the command loop.
//! `db_restart_at_pc` then arms the hardware single step (or the breakpoints) before the
//! kernel resumes, and `db_stop_at_pc`, on the next debugger trap, decides from the mode
//! whether to stop there or to continue silently.
//!
//! ## Deviations
//! - `db_regs_t *regs` is always `&ddb_regs` (`db_trap` is the only caller): the registers of
//!   the debugger's state.
//! - Breakpoints (`db_break.c`: `db_find_breakpoint`, `db_set_breakpoints`,
//!   `db_clear_breakpoints`) and watchpoints (`db_watch.c`: `db_set_watchpoints`,
//!   `db_clear_watchpoints`) are not ported: visible stubs with an empty table, so no
//!   breakpoint is ever found, set or cleared.
//! - `db_get_value` (`db_access.c`) is not ported: `STEP_RETURN` and `STEP_CALLT` (`next`,
//!   `match`, `until`), which read the instruction at the PC, stop at the first instruction
//!   instead. `db_restart_at_pc`'s read of the instruction is only used by `SOFTWARE_SSTEP`,
//!   so it only counts it. `db_print_loc_and_inst` (`db_examine.c`) prints the address.
//! - `SOFTWARE_SSTEP` (software single step with temporary breakpoints) is not defined for
//!   amd64 or arm64; its code is not compiled here either.
//! - `step`'s count is an `int` as in the C: `step ,80000000` is the most negative one, whose
//!   first step overflows in the C and stays there here (docs/OPENBSD_BUGS.md, row 1166).
//! - `q` at the end of a page of `step/p`'s lines stops the kernel there. The C's `db_error` has
//!   no command loop to go back to then and returns, so the steps go on to their count.
//!
//! ## Redesign
//! - The run state is a [`DbRun`], a member of the debugger's state, and `db_run_mode` a
//!   [`RunMode`]: a mode that does not exist cannot be held.
//! - What `db_stop_at_pc` does with the mode is one step on the state
//!   ([`DbRun::stop_at`]); the caller prints what it says, with the state free again.

use core::sync::atomic::Ordering;

use super::command::{db_get_value, db_print_loc_and_inst};
use super::machine::{DbExpr, inst_call, inst_return, inst_trap_return};
use super::output::db_printf;
use super::var::Ddb;
use crate::base::prf::unported;

/// `db_run_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunMode {
    /// `STEP_NONE`: stopped.
    None,
    /// `STEP_ONCE`: so many instructions.
    Once,
    /// `STEP_RETURN`: until the matching return.
    Return,
    /// `STEP_CALLT`: until a call or a return.
    Callt,
    /// `STEP_CONTINUE`: until a breakpoint.
    Continue,
    /// `STEP_INVISIBLE`: over a breakpoint, then on.
    Invisible,
    /// `STEP_COUNT`: on, counting instructions.
    Count,
}

/// The run state of `db_run.c`.
pub struct DbRun {
    /// `db_run_mode`.
    mode: RunMode,
    /// `db_sstep_print`: print each step.
    sstep_print: bool,
    /// `db_loop_count`: steps left.
    loop_count: i32,
    /// `db_call_depth`: calls not returned from.
    call_depth: i32,
    /// `db_inst_count`: instructions executed since the last run command.
    pub inst_count: i32,
}

/// What a debugger trap comes to (`db_stop_at_pc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// Stop here.
    Here,
    /// Go on.
    GoOn,
    /// Go on, and print the instruction.
    Step,
    /// Go on, and print the instruction with the count, this deep in calls.
    Call {
        /// `db_inst_count`.
        after: i32,
        /// `db_call_depth`.
        depth: i32,
    },
}

impl DbRun {
    /// Nothing runs.
    pub(super) const fn new() -> Self {
        Self {
            mode: RunMode::None,
            sstep_print: false,
            loop_count: 0,
            call_depth: 0,
            inst_count: 0,
        }
    }

    /// A run command: `mode` from the next instruction on.
    fn start(&mut self, mode: RunMode, print: bool) {
        self.mode = mode;
        self.sstep_print = print;
        self.inst_count = 0;
    }

    /// Whether the mode reads the instruction the kernel stopped at.
    fn reads_inst(&self) -> bool {
        matches!(self.mode, RunMode::Return | RunMode::Callt)
    }

    /// The mode's word on a trap that is no breakpoint, at the instruction `ins` (`None` when
    /// it cannot be read).
    fn stop_at(&mut self, ins: Option<DbExpr>) -> Stop {
        match (self.mode, ins) {
            (RunMode::Invisible, _) => {
                self.mode = RunMode::Continue;
                return Stop::GoOn;
            }
            (RunMode::Count, _) => return Stop::GoOn,
            (RunMode::Once, _) => {
                self.loop_count = self.loop_count.saturating_sub(1);
                if self.loop_count > 0 {
                    return if self.sstep_print {
                        Stop::Step
                    } else {
                        Stop::GoOn
                    };
                }
            }
            (RunMode::Return, Some(ins)) if !inst_trap_return(ins) => {
                // continue until matching return
                let returns = inst_return(ins);
                if returns {
                    self.call_depth = self.call_depth.wrapping_sub(1);
                }
                if !returns || self.call_depth != 0 {
                    let shown = self.sstep_print && (inst_call(ins) || returns);
                    let depth = self.call_depth;
                    if inst_call(ins) {
                        self.call_depth = self.call_depth.wrapping_add(1);
                    }
                    return if shown {
                        Stop::Call {
                            after: self.inst_count,
                            depth,
                        }
                    } else {
                        Stop::GoOn
                    };
                }
            }
            (RunMode::Callt, Some(ins))
                if !inst_call(ins) && !inst_return(ins) && !inst_trap_return(ins) =>
            {
                // continue until call or return
                return Stop::GoOn;
            }
            _ => {}
        }
        self.mode = RunMode::None;
        Stop::Here
    }
}

/// `db_find_breakpoint(pc)` (`db_break.c`): whether a breakpoint is set at `pc`. Not ported:
/// the table is empty.
fn db_find_breakpoint(pc: usize) -> bool {
    let _ = pc;
    let _ = unported!("db_find_breakpoint (db_break.c)");
    false
}

/// `db_set_breakpoints` (`db_break.c`): not ported, the table is empty.
fn db_set_breakpoints() {
    let _ = unported!("db_set_breakpoints (db_break.c)");
}

/// `db_clear_breakpoints` (`db_break.c`): not ported, the table is empty.
fn db_clear_breakpoints() {
    let _ = unported!("db_clear_breakpoints (db_break.c)");
}

/// `db_set_watchpoints` (`db_watch.c`): not ported, the table is empty.
fn db_set_watchpoints() {
    let _ = unported!("db_set_watchpoints (db_watch.c)");
}

/// `db_clear_watchpoints` (`db_watch.c`): not ported, the table is empty.
fn db_clear_watchpoints() {
    let _ = unported!("db_clear_watchpoints (db_watch.c)");
}

/// `db_stop_at_pc`: whether the debugger stops at the trap in `ddb_regs`. `is_breakpoint`
/// says whether it was a breakpoint trap, and on return whether it was one of ddb's.
pub fn db_stop_at_pc(ddb: &Ddb, is_breakpoint: &mut bool) -> bool {
    db_clear_breakpoints();
    db_clear_watchpoints();
    let old_pc = ddb.with(|s| s.regs.pc());
    let mut pc = old_pc;

    if *is_breakpoint {
        // Breakpoint trap. Fix up the PC if the machine requires it.
        pc = ddb.with(|s| {
            s.regs.fixup_pc_after_break();
            s.regs.pc()
        });
    }

    // Now check for a breakpoint at this address.
    if db_find_breakpoint(pc) {
        // db_break.c's per-breakpoint count would decide here; there are none.
        ddb.with(|s| s.regs.clear_single_step());
        *is_breakpoint = true;
        return true; // stop here
    }
    let reads_inst = ddb.with(|s| {
        if *is_breakpoint {
            s.regs.set_pc(old_pc);
        }
        s.regs.clear_single_step();
        s.run.reads_inst()
    });
    *is_breakpoint = false;

    // The instruction at `pc`: `db_get_value` is not ported, so it cannot be read.
    let ins = if reads_inst {
        db_get_value(ddb, pc, size_of::<i32>(), false).ok()
    } else {
        None
    };
    match ddb.with(|s| s.run.stop_at(ins)) {
        Stop::Here => return true,
        Stop::GoOn => return false,
        Stop::Step => {
            db_printf(ddb, format_args!("\t\t"));
        }
        Stop::Call { after, depth } => {
            db_printf(ddb, format_args!("[after {after:6}]     "));
            for _ in 1..depth {
                db_printf(ddb, format_args!("  "));
            }
        }
    }
    db_print_loc_and_inst(ddb, pc);
    db_printf(ddb, format_args!("\n"));
    // continue, unless the operator has seen enough
    let quit = ddb.out.quit.swap(false, Ordering::Relaxed);
    if quit {
        ddb.with(|s| s.run.mode = RunMode::None);
    }
    quit
}

/// `db_restart_at_pc`: arms the run mode before the kernel resumes from `ddb_regs`.
pub fn db_restart_at_pc(ddb: &Ddb, watchpt: bool) {
    let (pc, mode) = ddb.with(|s| {
        if matches!(
            s.run.mode,
            RunMode::Count | RunMode::Return | RunMode::Callt
        ) {
            // We are about to execute this instruction, so count it now.
            s.run.inst_count = s.run.inst_count.wrapping_add(1);
        }
        (s.regs.pc(), s.run.mode)
    });

    if mode == RunMode::Continue {
        if watchpt || db_find_breakpoint(pc) {
            // Step over breakpoint/watchpoint.
            db_single_step(ddb);
        } else {
            db_set_breakpoints();
            db_set_watchpoints();
        }
    } else if mode != RunMode::None {
        ddb.with(|s| s.regs.set_single_step());
    }
}

/// `db_single_step`: steps over the instruction at a breakpoint before continuing.
pub fn db_single_step(ddb: &Ddb) {
    ddb.with(|s| {
        if s.run.mode == RunMode::Continue {
            s.run.mode = RunMode::Invisible;
            s.regs.set_single_step();
        }
    });
}

/// A run command: sets the run state and ends the command loop.
fn run(ddb: &Ddb, start: impl FnOnce(&mut DbRun)) {
    ddb.with(|s| start(&mut s.run));
    ddb.end_command_loop();
}

/// `db_single_step_cmd`: `step[/p] [,count]`, single-step.
pub fn db_single_step_cmd(ddb: &Ddb, _addr: DbExpr, _have_addr: bool, count: DbExpr, modif: &[u8]) {
    let print = modif.first() == Some(&b'p');
    run(ddb, |r| {
        r.start(RunMode::Once, print);
        r.loop_count = if count == -1 { 1 } else { count as i32 };
    });
}

/// `db_trace_until_call_cmd`: `until[/p]`, trace and print until call/return.
pub fn db_trace_until_call_cmd(
    ddb: &Ddb,
    _addr: DbExpr,
    _have_addr: bool,
    _count: DbExpr,
    modif: &[u8],
) {
    let print = modif.first() == Some(&b'p');
    run(ddb, |r| r.start(RunMode::Callt, print));
}

/// `db_trace_until_matching_cmd`: `next[/p]` and `match[/p]`, until the matching return.
pub fn db_trace_until_matching_cmd(
    ddb: &Ddb,
    _addr: DbExpr,
    _have_addr: bool,
    _count: DbExpr,
    modif: &[u8],
) {
    let print = modif.first() == Some(&b'p');
    run(ddb, |r| {
        r.start(RunMode::Return, print);
        r.call_depth = 1;
    });
}

/// `db_continue_cmd`: `continue[/c]`, the `c` modifier counts instructions.
pub fn db_continue_cmd(ddb: &Ddb, _addr: DbExpr, _have_addr: bool, _count: DbExpr, modif: &[u8]) {
    let mode = if modif.first() == Some(&b'c') {
        RunMode::Count
    } else {
        RunMode::Continue
    };
    run(ddb, |r| {
        let print = r.sstep_print;
        r.start(mode, print);
    });
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ddb::command::DbCommand;
    use crate::dev::cons::tests::{recording_console, type_keys};

    /// A run command (`count` as typed, -1 for none) and what the traps that follow it do, one
    /// character each: `S`top or `c`ontinue.
    fn traps<const N: usize>(cmd: &dyn DbCommand, count: DbExpr, modif: &[u8]) -> [u8; N] {
        let ddb = &Ddb::new();
        assert_eq!(cmd.run(ddb, 0, false, count, modif), Ok(()));
        assert!(ddb.cmd_loop_done.load(Ordering::Relaxed));
        core::array::from_fn(|_| {
            db_restart_at_pc(ddb, false);
            let mut bkpt = false;
            if db_stop_at_pc(ddb, &mut bkpt) {
                b'S'
            } else {
                b'c'
            }
        })
    }

    #[test]
    fn a_step_stops_after_its_count() {
        assert_eq!(&traps(&db_single_step_cmd, -1, b""), b"SSS");
        assert_eq!(&traps(&db_single_step_cmd, 3, b"p"), b"ccSS");
        assert_eq!(&traps(&db_single_step_cmd, 0, b""), b"SS");
        // `step ,80000000`: the C's first step overflows.
        assert_eq!(&traps(&db_single_step_cmd, 0x8000_0000, b""), b"SS");
        assert_eq!(&traps(&db_single_step_cmd, DbExpr::MIN, b""), b"SS");
        // Their instruction cannot be read: they stop at the first.
        assert_eq!(&traps(&db_trace_until_call_cmd, -1, b"p"), b"SS");
        assert_eq!(&traps(&db_trace_until_matching_cmd, -1, b"p"), b"SS");
        assert_eq!(&traps(&db_continue_cmd, -1, b"c"), b"ccc");
        // `continue` runs until a trap that is not a step's.
        assert_eq!(&traps(&db_continue_cmd, -1, b""), b"SS");
    }

    /// `step/p`'s lines are pages too, and `q` ends the steps, not their lines alone.
    #[test]
    fn the_operator_s_q_ends_the_steps() {
        let _console = recording_console();
        let ddb = &Ddb::new();
        ddb.log.store(0, Ordering::Relaxed);
        ddb.out.max_line.store(4, Ordering::Relaxed);
        type_keys(b"q");
        db_single_step_cmd(ddb, 0, false, 1000, b"p");
        let mut steps = 0;
        let mut stopped = false;
        while !stopped {
            db_restart_at_pc(ddb, false);
            stopped = db_stop_at_pc(ddb, &mut false);
            steps += 1;
        }
        assert!((2..=4).contains(&steps), "{steps}");
        assert_eq!(ddb.with(|s| s.run.mode), RunMode::None);
        assert!(!ddb.out.quit.load(Ordering::Relaxed));
    }

    /// The hardware's single step is armed for a stepping mode and never for `continue`, but
    /// to get over a watchpoint, which is invisible.
    #[test]
    fn the_single_step_follows_the_mode() {
        let ddb = &Ddb::new();
        let armed = || ddb.with(|s| s.regs.single_steps());
        db_restart_at_pc(ddb, false);
        assert!(!armed());
        db_single_step_cmd(ddb, 0, false, -1, b"");
        db_restart_at_pc(ddb, false);
        assert!(armed());
        assert!(db_stop_at_pc(ddb, &mut false));
        assert!(!armed());
        db_continue_cmd(ddb, 0, false, -1, b"");
        db_restart_at_pc(ddb, false);
        assert!(!armed());
        db_restart_at_pc(ddb, true);
        assert!(armed());
        assert!(!db_stop_at_pc(ddb, &mut false));
        assert!(!armed());
        assert_eq!(ddb.with(|s| s.run.mode), RunMode::Continue);
    }

    /// `continue/c` counts the instructions, the one it starts at too.
    #[test]
    fn instructions_are_counted() {
        let ddb = &Ddb::new();
        db_continue_cmd(ddb, 0, false, -1, b"c");
        for _ in 0..3 {
            db_restart_at_pc(ddb, false);
            assert!(!db_stop_at_pc(ddb, &mut true));
        }
        assert_eq!(ddb.with(|s| s.run.inst_count), 3);
        db_continue_cmd(ddb, 0, false, -1, b"");
        assert_eq!(ddb.with(|s| s.run.inst_count), 0);
    }
}
/* </TESTS> */

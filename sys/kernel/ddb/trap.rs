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
//! Trap entry point to kernel debugger: `ddb/db_trap.c`.
//!
//! Upstream: sys/ddb/db_trap.c @ 3ce1f3f79392
//! LZ: sys/ddb/db_trap.rs@e8249449d905
//!
//! The per-arch `db_ktrap` lands here with the trap's registers in the debugger's state.
//! `db_trap` asks `db_stop_at_pc` whether to stop (a run command may want to go on silently),
//! says where the kernel stopped, prints the stack trace when the kernel panicked, and runs the
//! command loop; `db_restart_at_pc` then arms the run mode before the trap handler resumes.
//!
//! ## Deviations
//! - `db_print_loc_and_inst` (`db_examine.c`, the symbol table and the disassembler) prints
//!   the address (`command.rs`'s stand-in). `db_show_all_procs(0, 0, 0, "o")`, which lists
//!   the threads on a CPU after a panic, is `kern_proc.c`'s and a visible stub.
//! - The "ddb.html" notice, which asks for an OpenBSD bug report, is not printed by this
//!   kernel; `ddb_msg_shown` is still set, so the thread list prints once.
//! - The backtrace after a panic asks for 20, not the C's 14. The limit counts two a frame on
//!   arm64, as the C's loop does, and a panic has three frames of Rust's between the one that
//!   prints (the C's `panic`) and the caller: the panic handler, `core`'s `panic_fmt` and
//!   `kpanic` or `hal_panic`. So as many callers are shown as in OpenBSD.
//!
//! ## Redesign
//! - `ddb_msg_shown` and the registers are members of the debugger, which is an argument.
//! - Not in the C: [`console_break`], the test every console driver makes before `db_enter()`.

use core::sync::atomic::Ordering;

use super::command::{db_command_loop, db_print_loc_and_inst, db_show_all_procs};
use super::machine::{
    DbExpr, db_enter, db_stack_trace_print, is_breakpoint_trap, is_watchpoint_trap,
};
use super::output::{db_print_position, db_printf};
use super::run::{db_restart_at_pc, db_stop_at_pc};
use super::var::Ddb;
use crate::base::panic::DB_CONSOLE;

/// The backtrace's limit after a panic: the C's arbitrary 14, and two for each of the three
/// frames Rust's panic adds (see the module's deviations).
const PANIC_TRACE: DbExpr = 14 + 2 * 3;

/// `db_trap`: the debugger's entry from a trap of `kind`, with its registers in the debugger's
/// state.
pub fn db_trap(ddb: &Ddb, kind: i32) {
    let mut bkpt = is_breakpoint_trap(kind);
    let watchpt = is_watchpoint_trap(kind);

    if db_stop_at_pc(ddb, &mut bkpt) {
        let inst_count = ddb.with(|s| s.run.inst_count);
        if inst_count != 0 {
            db_printf(ddb, format_args!("After {inst_count} instructions\n"));
        }
        let what = if bkpt {
            "Breakpoint"
        } else if watchpt {
            "Watchpoint"
        } else {
            "Stopped"
        };
        db_printf(ddb, format_args!("{what} at\t"));
        let pc = ddb.with(|s| {
            s.loc.dot = s.regs.pc();
            s.loc.dot
        });
        db_print_loc_and_inst(ddb, pc);

        if hal::cpu::panicking() {
            if !ddb.msg_shown.load(Ordering::Relaxed) {
                // show on-proc threads
                let _ = db_show_all_procs(ddb, 0, false, 0, b"o");
            }
            // then the backtrace
            db_stack_trace_print(ddb, pc, false, PANIC_TRACE, b"", &mut |args| {
                db_printf(ddb, args);
            });

            if db_print_position(ddb) != 0 {
                db_printf(ddb, format_args!("\n"));
            }
            // The ddb.html notice: not printed (see the deviations).
            ddb.msg_shown.store(true, Ordering::Relaxed);
        }

        db_command_loop(ddb);
    }

    db_restart_at_pc(ddb, watchpt);
}

/// `if (db_console) db_enter()`: the console asks for the debugger (a BREAK on the serial line,
/// the debugger key of a keyboard), which it gets when `ddb.console` allows it.
pub fn console_break() {
    if DB_CONSOLE.load(Ordering::Relaxed) != 0 {
        db_enter();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::string::String;

    use hal::cpu::ident::armreg::{EXCP_BRK, EXCP_SOFTSTP_EL1};
    use hal::cpu::trap::breakpoints;

    use super::*;
    use crate::base::panic::tests::switches;
    use crate::ddb::var::tests::shown;
    use crate::dev::cons::tests::{recording_console, type_keys};

    /// A trap at `pc`, answered with `keys`; what the operator reads.
    fn trap(ddb: &Ddb, kind: u32, pc: usize, keys: &[u8]) -> String {
        ddb.with(|s| s.regs.set_pc(pc));
        type_keys(keys);
        db_trap(ddb, kind as i32);
        String::from_utf8(shown()).unwrap()
    }

    /// A trap stops the kernel, says where and asks; `step ,3` goes on without a word for two
    /// steps and stops at the third.
    #[test]
    fn a_trap_stops_and_a_run_command_goes_on() {
        let _console = recording_console();
        let ddb = &Ddb::new();
        ddb.log.store(0, Ordering::Relaxed);
        // The stubs' lines, which say themselves once in a process.
        let _ = trap(ddb, EXCP_BRK, 0, b"c\n");
        let prompt = std::format!("ddb{{{}}}> ", hal::cpu::cpu_number());

        assert_eq!(
            trap(ddb, EXCP_BRK, 0x1000, b"step ,3\n"),
            std::format!("Stopped at\t0x1000\n{prompt}step ,3\n").replace('\t', "      ")
        );
        assert_eq!(ddb.loc().dot, 0x1000);
        assert_eq!(trap(ddb, EXCP_SOFTSTP_EL1, 0x1004, b""), "");
        assert_eq!(trap(ddb, EXCP_SOFTSTP_EL1, 0x1008, b""), "");
        assert_eq!(
            trap(ddb, EXCP_SOFTSTP_EL1, 0x100c, b"c\n"),
            std::format!("Stopped at      0x100c\n{prompt}c\n")
        );
        // `$elr` is where the kernel goes on.
        let moved = trap(ddb, EXCP_BRK, 0x1000, b"set $elr = 0x2000\nc\n");
        assert!(moved.starts_with("Stopped at"));
        assert_eq!(ddb.with(|s| s.regs.pc()), 0x2000);
    }

    /// The console enters the debugger only while `ddb.console` is set.
    #[test]
    fn the_console_enters_when_it_may() {
        let _switches = switches();
        let before = breakpoints();
        console_break();
        assert_eq!(breakpoints(), before);
        DB_CONSOLE.store(1, Ordering::Relaxed);
        console_break();
        DB_CONSOLE.store(0, Ordering::Relaxed);
        assert_eq!(breakpoints(), before + 1);
    }
}
/* </TESTS> */

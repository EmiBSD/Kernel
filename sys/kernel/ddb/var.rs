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
 * Copyright (c) 1996 Michael Shalayeff.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! Different parameters, structures and functions of the debugger: `<ddb/db_var.h>`, and the
//! debugger itself ([`Ddb`]): every variable `sys/ddb/` keeps between two characters.
//!
//! Upstream: sys/ddb/db_var.h @ 3ce1f3f79392
//! LZ: sys/ddb/db_var.rs@e8249449d905
//!
//! ## Deviations
//! - `CTL_DDB_NAMES` is a [`Ctlname`] array, as the other `CTL_*_NAMES` are.
//! - `DDBPROF` is not configured: `db_profile` does not exist (`usrreq.rs`).
//!
//! ## Redesign
//! - What the C's files keep in statics is one value, [`Ddb`], which every function of the
//!   debugger takes. The kernel has one ([`ddb`]); a test makes its own.
//! - What takes more than a word (the lexer, the history, the registers, the run mode, the
//!   location) is a [`DbState`] in a [`Mutexed`], **taken for one access**
//!   ([`Ddb::with`]) and never held across what can trap, print or read a key: ddb can be
//!   entered from inside ddb (`call` of a function that calls `db_enter`), on the CPU that
//!   would hold it. The CPUs exclude each other by the session (`ddb_mp_mutex`,
//!   `db_enter_ddb`), as in the C, and a nested entry keeps the outer one's registers by value
//!   (`arm64/interface.rs`).
//! - A single word is an atomic: `sysctl ddb` and `printf(9)` reach those from any CPU.

use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::cpu::intr::IPL_HIGH;
use hal::sync::mutex::Mutexed;
use sysdefs::proc::sysctl::{CTLTYPE_INT, Ctlname};

use super::command::DbRow;
use super::input::DbHistory;
use super::lex::DbLex;
use super::machine::DbRegs;
use super::output::DbOutput;
use super::run::DbRun;

/// `DB_HISTORY_SIZE`: the size of `db_input.c`'s command history ring.
pub const DB_HISTORY_SIZE: usize = 4000;

/// `DBCTL_RADIX`: `ddb.radix`.
pub const DBCTL_RADIX: i32 = 1;
/// `DBCTL_MAXWIDTH`: `ddb.max_width`.
pub const DBCTL_MAXWIDTH: i32 = 2;
/// `DBCTL_MAXLINE`: `ddb.max_line`.
pub const DBCTL_MAXLINE: i32 = 3;
/// `DBCTL_TABSTOP`: `ddb.tab_stop_width`.
pub const DBCTL_TABSTOP: i32 = 4;
/// `DBCTL_PANIC`: `ddb.panic`.
pub const DBCTL_PANIC: i32 = 5;
/// `DBCTL_CONSOLE`: `ddb.console`.
pub const DBCTL_CONSOLE: i32 = 6;
/// `DBCTL_LOG`: `ddb.log`.
pub const DBCTL_LOG: i32 = 7;
/// `DBCTL_TRIGGER`: `ddb.trigger`.
pub const DBCTL_TRIGGER: i32 = 8;
/// `DBCTL_PROFILE`: `ddb.profile`.
pub const DBCTL_PROFILE: i32 = 9;
/// `DBCTL_SUSPEND`: `ddb.suspend`.
pub const DBCTL_SUSPEND: i32 = 10;
/// `DBCTL_MAXID`: number of `ddb` names.
pub const DBCTL_MAXID: usize = 11;

/// `CTL_DDB_NAMES`: the names of the `ddb` sysctl level.
pub const CTL_DDB_NAMES: [Ctlname; DBCTL_MAXID] = [
    Ctlname::NONE,
    Ctlname::new(b"radix", CTLTYPE_INT),
    Ctlname::new(b"max_width", CTLTYPE_INT),
    Ctlname::new(b"max_line", CTLTYPE_INT),
    Ctlname::new(b"tab_stop_width", CTLTYPE_INT),
    Ctlname::new(b"panic", CTLTYPE_INT),
    Ctlname::new(b"console", CTLTYPE_INT),
    Ctlname::new(b"log", CTLTYPE_INT),
    Ctlname::new(b"trigger", CTLTYPE_INT),
    Ctlname::new(b"profile", CTLTYPE_INT),
    Ctlname::new(b"suspend", CTLTYPE_INT),
];

/// Where the debugger is: `db_dot`, `db_last_addr`, `db_prev` and `db_next` of `db_command.c`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbLoc {
    /// `db_dot`: current location.
    pub dot: usize,
    /// `db_last_addr`: last explicit address typed.
    pub last_addr: usize,
    /// `db_prev`: last address examined or written.
    pub prev: usize,
    /// `db_next`: next address to be examined or written.
    pub next: usize,
}

/// The debugger's state of more than a word, lent for one access ([`Ddb::with`]).
pub struct DbState {
    /// The lexer: `db_lex.c`'s variables.
    pub lex: DbLex,
    /// The command history: `db_input.c`'s variables.
    pub history: DbHistory,
    /// `ddb_regs`: the registers the debugger was entered with.
    pub regs: DbRegs,
    /// The run mode: `db_run.c`'s variables.
    pub run: DbRun,
    /// `db_dot` and its kin.
    pub loc: DbLoc,
    /// `db_last_command`: the command an empty line repeats.
    pub last_command: Option<&'static DbRow>,
}

/// The kernel debugger's variables.
pub struct Ddb {
    /// The state of more than a word.
    state: Mutexed<DbState>,
    /// The output: `db_output.c`'s variables.
    pub out: DbOutput,
    /// `db_cmd_loop_done`: set by the run commands (and `machine ddbcpu`) to leave the command
    /// loop.
    pub cmd_loop_done: AtomicBool,
    /// `db_recover != NULL`: a command loop runs, and `db_error` returns to it.
    pub recover: AtomicBool,
    /// `db_ed_style`: if 'ed' style, 'dot' is set at start of last item printed, and '+' points
    /// to next line. Otherwise 'dot' points to next item, '..' points to last.
    pub ed_style: AtomicBool,
    /// `ddb_msg_shown`: the thread list was printed after a panic.
    pub msg_shown: AtomicBool,
    /// `db_log`: copy `ddb(4)` output into the kernel message buffer (0 or 1).
    pub log: AtomicI32,
    /// `db_suspend`: allow suspend from ddb.
    pub suspend: AtomicI32,
    /// `db_maxoff` (`db_sym.c`): like gdb's "max-symbolic-offset".
    pub maxoff: AtomicI32,
}

impl Ddb {
    /// A debugger no CPU has entered.
    pub(super) const fn new() -> Self {
        Self {
            state: Mutexed::new(
                IPL_HIGH,
                DbState {
                    lex: DbLex::new(),
                    history: DbHistory::new(),
                    regs: DbRegs::new(),
                    run: DbRun::new(),
                    loc: DbLoc {
                        dot: 0,
                        last_addr: 0,
                        prev: 0,
                        next: 0,
                    },
                    last_command: None,
                },
            ),
            out: DbOutput::new(),
            cmd_loop_done: AtomicBool::new(false),
            recover: AtomicBool::new(false),
            ed_style: AtomicBool::new(true),
            msg_shown: AtomicBool::new(false),
            log: AtomicI32::new(1),
            suspend: AtomicI32::new(0),
            maxoff: AtomicI32::new(0x1000_0000),
        }
    }

    /// One access to the state. `access` neither prints, nor reads the console, nor calls what
    /// can trap: ddb entered inside it would wait for itself.
    pub fn with<R>(&self, access: impl FnOnce(&mut DbState) -> R) -> R {
        access(&mut self.state.lock())
    }

    /// `db_dot`, `db_last_addr`, `db_prev` and `db_next`.
    pub fn loc(&self) -> DbLoc {
        self.with(|s| s.loc)
    }

    /// Moves `db_dot` and its kin.
    pub fn set_loc(&self, set: impl FnOnce(&mut DbLoc)) {
        self.with(|s| set(&mut s.loc));
    }

    /// `db_cmd_loop_done = 1`: the command loop ends after the command that runs.
    pub fn end_command_loop(&self) {
        self.cmd_loop_done.store(true, Ordering::Relaxed);
    }
}

/// The kernel's debugger.
#[cfg(not(any(test, feature = "doubles")))]
static DDB: Ddb = Ddb::new();

/// The kernel's debugger.
#[cfg(not(any(test, feature = "doubles")))]
pub fn ddb() -> &'static Ddb {
    &DDB
}

/// The kernel's debugger on the host: one for each thread, so that two tests' output does not
/// share a column, and without pages, since no one answers `--db_more--`.
#[cfg(any(test, feature = "doubles"))]
pub fn ddb() -> &'static Ddb {
    std::thread_local! {
        static DDB: &'static Ddb = {
            let ddb = std::boxed::Box::leak(std::boxed::Box::new(Ddb::new()));
            super::output::db_resize(ddb, super::output::DB_MAX_WIDTH, 0);
            ddb
        };
    }
    DDB.with(|d| *d)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::vec::Vec;

    use hal::mem::pool::PoolBox;

    use super::*;
    use crate::dev::cons::tests::printed;
    use crate::proc::{ProcessRef, Thread, process_alloc, procinit, thread_alloc};
    use crate::testutil;

    crate::test_file_glue!(TestFiles, TestGlue);
    crate::test_proc_glue!(TestGlue, TestFiles);

    /// What the operator reads: the recording console's bytes without the carriage return that
    /// follows each line.
    pub fn shown() -> Vec<u8> {
        printed().into_iter().filter(|&c| c != b'\r').collect()
    }

    /// A thread of a new process `pid`, for the debugger's tests.
    pub fn thread(pid: i32) -> (ProcessRef<TestGlue>, PoolBox<Thread<TestGlue>>) {
        std::thread_local! {
            static MADE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
        }
        testutil::install();
        if !MADE.with(|m| m.replace(true)) {
            procinit::<TestGlue>(64, 64);
        }
        let pr = process_alloc::<TestGlue>(pid);
        let t = thread_alloc::<TestGlue>(&pr);
        (pr, t)
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/ddb/db_var.h");
        let ours: &[(&str, i64)] = &[
            ("DB_HISTORY_SIZE", DB_HISTORY_SIZE as i64),
            ("DBCTL_RADIX", DBCTL_RADIX.into()),
            ("DBCTL_MAXWIDTH", DBCTL_MAXWIDTH.into()),
            ("DBCTL_MAXLINE", DBCTL_MAXLINE.into()),
            ("DBCTL_TABSTOP", DBCTL_TABSTOP.into()),
            ("DBCTL_PANIC", DBCTL_PANIC.into()),
            ("DBCTL_CONSOLE", DBCTL_CONSOLE.into()),
            ("DBCTL_LOG", DBCTL_LOG.into()),
            ("DBCTL_TRIGGER", DBCTL_TRIGGER.into()),
            ("DBCTL_PROFILE", DBCTL_PROFILE.into()),
            ("DBCTL_SUSPEND", DBCTL_SUSPEND.into()),
            ("DBCTL_MAXID", DBCTL_MAXID as i64),
        ];
        for (name, value) in ours {
            assert_eq!(crate::reftest::int(&defs, name), Some(*value), "{name}");
        }
        assert_eq!(
            CTL_DDB_NAMES[DBCTL_TABSTOP as usize].ctl_name,
            Some(&b"tab_stop_width"[..])
        );
    }
}
/* </TESTS> */

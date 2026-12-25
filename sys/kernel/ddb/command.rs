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
 *	Author: David B. Golub, Carnegie Mellon University
 *	Date:	7/90
 */
/* </LICENSES> */

/* <CODE> */
//! Command dispatcher of the debugger: `ddb/db_command.c` and `<ddb/db_command.h>`.
//!
//! Upstream: sys/ddb/db_command.c @ 3ce1f3f79392
//! Upstream: sys/ddb/db_command.h @ 3ce1f3f79392
//! LZ: sys/ddb/db_command.rs@e8249449d905
//!
//! `db_command_loop` prints the prompt (`ddb{N}> `), reads a line and hands it to `db_command`,
//! which looks the first word up in the command table (a prefix is enough; `show`, `show all`,
//! `boot` and `machine` have a second level) and parses the standard syntax
//! `command[/modifier] [addr][,count]` before it runs the command. An empty line repeats the
//! last command at `db_next`. `continue` and the other run commands end the loop.
//!
//! ## Deviations
//! - U28 (the user, 2026-11-28, option B): `call` (`db_fncall`) runs its function through
//!   `hal::cpu::trap::DbCallToken::call` (the token taken at boot, [`db_call_take`]), so a
//!   fault in it prints what the C prints (for a user address the trap's `attempt to execute
//!   user address 0x8 from EL1`; for a kernel exception such as a misaligned pc `fault()`'s
//!   line and the syndrome line; then `Faulted in DDB; continuing...`)
//!   and returns to this level's prompt, with the session as it was. The
//!   C recovers through `db_recover`'s `longjmp` out of its trap entry (ddb/db_command.c:
//!   729-731, :753-760; arm64 db_interface.c:142-144), which abandons the debugger's own
//!   frames too; here only the called function's are abandoned. The C recovers at any
//!   interrupt depth; here the trap honours the call at the depth it started at, so a
//!   session on a CPU stopped by an IPI recovers too, and a fault in an interrupt taken during
//!   the call panics. A fault at a kernel address or by an unprivileged access, which the C
//!   does not recover (it panics), comes back too, with the second line only. The C's
//!   `fault()` claims `panicstr` for the first line; this claims nothing. With no thread
//!   running on the CPU (no pcb: `boot -d`'s session at `initarm`) nothing is armed: the call
//!   is a plain one and a fault in it is not recovered (the trap enters the debugger again,
//!   then panics; the C recovers it through `db_recover`). `trace ADDR` (its own deviation) and
//!   the printers of an address the operator typed (`show mbuf`, `socket`, `route`: `peek.rs`)
//!   read through the same checkpoint (`DbCallToken::peek`); faults in other commands are not
//!   recovered: `x` and `w` do not read memory (`db_get_value`/`db_put_value` not ported).
//! - N4.2 (`kernel::proc`): `show proc /t` answers "kernel lock not held" when ddb was
//!   entered on a CPU that does not hold the kernel lock (the tid hash opens only through
//!   the lock's reader).
//! - `show route` and `show all routes` say "the net lock is not held" when nobody holds it.
//! - `db_error` does not `longjmp` to `db_recover`: it returns a [`DbError`], which every
//!   function that can reach it propagates as the `Err` of a [`DbResult`] up to
//!   `db_command_loop`, where the C's `setjmp` was (`docs/C_TO_RUST.md`). Commands return a
//!   `DbResult` too. `Ddb::recover` says whether a loop runs (the C's `db_recover != NULL`).
//! - With `CS_OWN` the command gets 0, 0 and an empty modifier where C passes uninitialised
//!   ones.
//! - `db_command_loop` clears the output's `quit` (`output.rs`: `db_more`'s `q`) before each
//!   prompt.
//! - Commands whose code is not ported stay in the tables as visible stubs: they say so,
//!   report the gap once (`unported!`) and flush the line: the `db_examine.c` ones (`print`,
//!   `examine`, `search`), breakpoints and watchpoints (`db_break.c`, `db_watch.c`),
//!   `pprint` and `show struct` (`db_ctf.c`), `hangman` (`db_hangman.c`), `kill`, `stop`,
//!   `ps`/`show all procs` and `proc_printit` (`kern_proc.c`), `callout` (`kern_timeout.c`),
//!   `show all clockintr` (`kern_clockintr.c`), `show all pools`/`show pool`
//!   (`subr_pool.c`), the `vfs_subr.c` printers (`show buf`, `vnode`, `mount`,
//!   `all mounts`, `all vnodes`, `all bufs`), the `uvm` ones (`map`, `object`, `page`,
//!   `swap`), `malloc`, `extents`, `bcstats`. `WITNESS` is not configured: its commands are
//!   left out, as the C's `#ifdef` does.
//! - `db_access.c`, `db_sym.c` and `db_examine.c` are not ported: [`db_get_value`],
//!   [`db_put_value`], [`db_printsym`] and [`db_print_loc_and_inst`] are visible stand-ins
//!   (the first two fail the command, the last two print the address as a number);
//!   `db_find_xtrn_sym_and_offset` finds no symbol, as the C does with an empty table.
//! - `db_fncall` refuses the address 0 ("Bad function"); any other
//!   address is called as C does, with ten `long` arguments.
//! - `show tdb` and `show all tdbs` (N8.7) look for the
//!   operator's address among the SAs on the tables and never follow it: an address that is
//!   no SA's prints nothing where the C reads what is there.
//!
//! ## Redesign
//! - A command is a value that implements [`DbCommand`], as every function of the right shape
//!   does, and a table's entry ([`DbRow`]) holds one or another table, never both or neither.
//!   The tables that name code over the process glue are [`Tables`]' constants.
//! - The printers of the operator's address no longer make a reference of it (`db_addr_as`): each
//!   reads the words it prints through ddb's token ([`db_peeked`]).
//! - A printer's `fmt::Write` ([`DbOut`]) fails once the operator answered `q`, so a walk ends
//!   there as the C's `longjmp` ends it.

use core::fmt;
use core::marker::PhantomData;
use core::sync::atomic::Ordering;

use hal::cpu::intr::IPL_NONE;
use hal::cpu::trap::{DbCallToken, Faulted};
use hal::mem::peek::Peek;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{RW_READ, RW_WRITE};
use sysdefs::net::socket::{AF_INET, AF_INET6};
use sysdefs::proc::reboot::{
    RB_AUTOBOOT, RB_DUMP, RB_HALT, RB_NOSYNC, RB_POWERDOWN, RB_RESET, RB_TIMEBAD, RB_USERREQ,
};

use super::expr::db_expression;
use super::lex::tokens::{tCOMMA, tEOL, tEXCL, tIDENT, tLPAREN, tRPAREN, tSLASH};
use super::lex::{
    TOK_STRING_SIZE, db_flush_lex, db_read_line, db_read_token, db_tok_string, db_unread_token,
};
use super::machine::{DB_MACHINE_COMMAND_TABLE, DB_REGS, DbExpr, db_stack_trace_print};
use super::output::{
    DB_FORMAT_BUF_SIZE, DB_FORMAT_N, DB_FORMAT_R, db_end_line, db_format, db_print_position,
    db_printf, db_putchar,
};
use super::peek::Stopped;
use super::run::{
    db_continue_cmd, db_single_step_cmd, db_trace_until_call_cmd, db_trace_until_matching_cmd,
};
use super::var::Ddb;
use super::variables::db_set_cmd;
use crate::base::log::{Buf, msgbuf_header, msgbuf_read};
use crate::base::prf::{Str, unported};
use crate::base::reboot::reboot;
use crate::net::mbuf::{m_print, m_print_chain, m_print_packet};
use crate::net::route::{db_show_rtable, db_show_rtentry};
use crate::net::socket::so_print;
use crate::netinet::ip_ipsp::db_show_tdb;
use crate::proc::{ProcGlue, tfind};
use crate::vm::meter::uvmexp_print;

/// `CS_OWN`: non-standard syntax.
pub const CS_OWN: i32 = 0x1;
/// `CS_MORE`: standard syntax, but may have other words at end.
pub const CS_MORE: i32 = 0x2;
/// `CS_SET_DOT`: set dot after command.
pub const CS_SET_DOT: i32 = 0x100;

/// `MAXARGS`: the arguments `call` takes at most.
const MAXARGS: usize = 11;

/// "`db_error` was called": its message is printed and the lexer flushed; the command is
/// abandoned and control goes back to the command loop (C's `longjmp(db_recover)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbError;

/// The result of a debugger function that can reach `db_error`.
pub type DbResult<T = ()> = Result<T, DbError>;

/// What an entry of a command table does.
#[derive(Clone, Copy)]
enum DbKind {
    /// `fcn`: function to call.
    Run(&'static dyn DbCommand),
    /// `more`: another level of command.
    More(&'static [DbRow]),
}

/// `struct db_command`: an entry of a command table.
pub struct DbRow {
    /// `name`: command name.
    pub name: &'static str,
    /// `flag`: extra info: `CS_OWN`, `CS_MORE`, `CS_SET_DOT`.
    flag: i32,
    /// `fcn` or `more`.
    kind: DbKind,
}

impl DbRow {
    /// A command.
    pub const fn new(name: &'static str, flag: i32, fcn: &'static dyn DbCommand) -> Self {
        Self {
            name,
            flag,
            kind: DbKind::Run(fcn),
        }
    }

    /// Another level of commands.
    const fn more(name: &'static str, more: &'static [DbRow]) -> Self {
        Self {
            name,
            flag: 0,
            kind: DbKind::More(more),
        }
    }
}

/// The results of `db_cmd_search`.
#[derive(Clone, Copy)]
enum CmdSearch {
    /// `CMD_UNIQUE`: the whole name matched.
    Unique(&'static DbRow),
    /// `CMD_FOUND`: a command starts with the name.
    Found(&'static DbRow),
    /// `CMD_NONE`: no command starts with the name.
    None,
    /// `CMD_AMBIGUOUS`: two commands in a row start with the name.
    Ambiguous,
}

/// The command tables, over the process glue `G`.
struct Tables<G>(PhantomData<G>);

impl<G: ProcGlue> Tables<G> {
    /// 'show all' commands.
    const DB_SHOW_ALL_CMDS: &'static [DbRow] = &[
        DbRow::new("procs", 0, &db_show_all_procs),
        DbRow::new("callout", 0, &db_show_callout),
        DbRow::new("clockintr", 0, &db_show_all_clockintr),
        DbRow::new("pools", 0, &db_show_all_pools),
        DbRow::new("mounts", 0, &db_show_all_mounts),
        DbRow::new("vnodes", 0, &db_show_all_vnodes),
        DbRow::new("bufs", 0, &db_show_all_bufs),
        DbRow::new("routes", 0, &db_show_all_routes),
        #[cfg(feature = "nfsclient")]
        DbRow::new("nfsreqs", 0, &db_show_all_nfsreqs::<G>),
        #[cfg(feature = "nfsclient")]
        DbRow::new("nfsnodes", 0, &db_show_all_nfsnodes::<G>),
        DbRow::new("tdbs", 0, &db_show_all_tdbs),
    ];

    /// 'show' commands.
    const DB_SHOW_CMDS: &'static [DbRow] = &[
        DbRow::more("all", Self::DB_SHOW_ALL_CMDS),
        DbRow::new("bcstats", 0, &db_bcstats_print_cmd),
        DbRow::new("breaks", 0, &db_listbreak_cmd),
        DbRow::new("buf", 0, &db_buf_print_cmd),
        DbRow::new("extents", 0, &db_extent_print_cmd),
        DbRow::new("malloc", 0, &db_malloc_print_cmd),
        DbRow::new("map", 0, &db_map_print_cmd),
        DbRow::new("mbuf", 0, &db_mbuf_print_cmd),
        DbRow::new("mount", 0, &db_mount_print_cmd),
        #[cfg(feature = "nfsclient")]
        DbRow::new("nfsreq", 0, &db_nfsreq_print_cmd::<G>),
        #[cfg(feature = "nfsclient")]
        DbRow::new("nfsnode", 0, &db_nfsnode_print_cmd::<G>),
        DbRow::new("object", 0, &db_object_print_cmd),
        DbRow::new("page", 0, &db_page_print_cmd),
        DbRow::new("panic", 0, &db_show_panic_cmd),
        DbRow::new("pool", 0, &db_pool_print_cmd),
        DbRow::new("proc", 0, &db_proc_print_cmd::<G>),
        DbRow::new("registers", 0, &db_show_regs),
        DbRow::new("route", 0, &db_show_route),
        DbRow::new("socket", 0, &db_socket_print_cmd::<G>),
        DbRow::new("struct", CS_OWN, &db_ctf_show_struct),
        DbRow::new("swap", 0, &db_swap_print_cmd),
        DbRow::new("tdb", 0, &db_tdb_print_cmd),
        DbRow::new("uvmexp", 0, &db_uvmexp_print_cmd),
        DbRow::new("vnode", 0, &db_vnode_print_cmd),
        DbRow::new("watches", 0, &db_listwatch_cmd),
    ];

    /// 'boot' commands.
    const DB_BOOT_CMDS: &'static [DbRow] = &[
        DbRow::new("sync", 0, &db_boot_sync_cmd::<G>),
        DbRow::new("crash", 0, &db_boot_crash_cmd::<G>),
        DbRow::new("dump", 0, &db_boot_dump_cmd::<G>),
        DbRow::new("halt", 0, &db_boot_halt_cmd::<G>),
        DbRow::new("reboot", 0, &db_boot_reboot_cmd::<G>),
        DbRow::new("poweroff", 0, &db_boot_poweroff_cmd::<G>),
    ];

    /// `db_command_table[]`: the top-level commands; `machine` (`DB_MACHINE_COMMANDS`) must be
    /// the first entry.
    const DB_COMMAND_TABLE: &'static [DbRow] = &[
        DbRow::more("machine", DB_MACHINE_COMMAND_TABLE),
        DbRow::new("kill", 0, &db_kill_cmd),
        DbRow::new("stop", 0, &db_stop_cmd),
        DbRow::new("print", 0, &db_print_cmd),
        DbRow::new("p", 0, &db_print_cmd),
        DbRow::new("pprint", CS_OWN, &db_ctf_pprint_cmd),
        DbRow::new("examine", CS_SET_DOT, &db_examine_cmd),
        DbRow::new("x", CS_SET_DOT, &db_examine_cmd),
        DbRow::new("search", CS_OWN | CS_SET_DOT, &db_search_cmd),
        DbRow::new("set", CS_OWN, &db_set_cmd),
        DbRow::new("write", CS_MORE | CS_SET_DOT, &db_write_cmd),
        DbRow::new("w", CS_MORE | CS_SET_DOT, &db_write_cmd),
        DbRow::new("delete", 0, &db_delete_cmd),
        DbRow::new("d", 0, &db_delete_cmd),
        DbRow::new("break", 0, &db_breakpoint_cmd),
        DbRow::new("dwatch", 0, &db_deletewatch_cmd),
        DbRow::new("watch", CS_MORE, &db_watchpoint_cmd),
        DbRow::new("step", 0, &db_single_step_cmd),
        DbRow::new("s", 0, &db_single_step_cmd),
        DbRow::new("continue", 0, &db_continue_cmd),
        DbRow::new("c", 0, &db_continue_cmd),
        DbRow::new("until", 0, &db_trace_until_call_cmd),
        DbRow::new("next", 0, &db_trace_until_matching_cmd),
        DbRow::new("match", 0, &db_trace_until_matching_cmd),
        DbRow::new("trace", 0, &db_stack_trace_cmd),
        DbRow::new("bt", 0, &db_stack_trace_cmd),
        DbRow::new("call", CS_OWN, &db_fncall),
        DbRow::new("ps", 0, &db_show_all_procs),
        DbRow::new("callout", 0, &db_show_callout),
        DbRow::new("reboot", 0, &db_boot_reboot_cmd::<G>),
        DbRow::more("show", Self::DB_SHOW_CMDS),
        DbRow::more("boot", Self::DB_BOOT_CMDS),
        DbRow::new("help", 0, &db_help_cmd::<G>),
        DbRow::new("hangman", 0, &db_hangman),
        DbRow::new("dmesg", 0, &db_dmesg_cmd),
    ];
}

/// The debugger's console as a `core::fmt::Write`, for the kernel's printers; it fails once the
/// operator has seen enough (`db_more`'s `q`), which ends the printer.
struct DbOut<'a>(&'a Ddb);

impl fmt::Write for DbOut<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        db_printf(self.0, format_args!("{s}"));
        if self.0.out.quit.load(Ordering::Relaxed) {
            return Err(fmt::Error);
        }
        Ok(())
    }
}

/// The one `hal::cpu::trap::DbCallToken`, ddb's `call` and reads (U28).
static DB_CALL: OnceStatic<&'static DbCallToken> = OnceStatic::new();

/// `db_command`'s `fcn(addr, have_addr, count, modif)`: a command of the debugger, which every
/// function of that shape is.
pub trait DbCommand: Sync {
    /// Runs the command: at `addr`, which `have_addr` says the operator typed, `count` times
    /// (-1: no count), modified by `modif` (what followed the `/`).
    fn run(
        &self,
        ddb: &Ddb,
        addr: DbExpr,
        have_addr: bool,
        count: DbExpr,
        modif: &[u8],
    ) -> DbResult;
}

impl<F> DbCommand for F
where
    F: Fn(&Ddb, DbExpr, bool, DbExpr, &[u8]) -> DbResult + Sync,
{
    fn run(
        &self,
        ddb: &Ddb,
        addr: DbExpr,
        have_addr: bool,
        count: DbExpr,
        modif: &[u8],
    ) -> DbResult {
        self(ddb, addr, have_addr, count, modif)
    }
}

/// `db_stub!(ddb, "what (file.c)")`: the body of a command whose code is not ported: says so on
/// the ddb console, reports the gap once and drops the rest of the line.
macro_rules! db_stub {
    ($ddb:ident, $what:literal) => {{
        db_printf($ddb, format_args!(concat!($what, ": not ported\n")));
        let _ = unported!($what);
        db_flush_lex($ddb);
        Ok(())
    }};
}

/// `db_skip_to_eol`: utility routine - discard tokens through end-of-line.
pub fn db_skip_to_eol(ddb: &Ddb) -> DbResult {
    while db_read_token(ddb)? != tEOL {}
    Ok(())
}

/// `db_cmd_search`: search for command prefix.
fn db_cmd_search(name: &[u8], table: &'static [DbRow]) -> CmdSearch {
    let mut result = CmdSearch::None;

    for cmd in table {
        let cname = cmd.name.as_bytes();
        if name == cname {
            // complete match
            return CmdSearch::Unique(cmd);
        }
        if cname.starts_with(name) {
            // end of name, not end of command - partial match
            if let CmdSearch::Found(_) = result {
                // but keep looking for a full match - this lets us match single letters
                result = CmdSearch::Ambiguous;
            } else {
                result = CmdSearch::Found(cmd);
            }
        }
    }
    result
}

/// `db_cmd_list`: prints the names of `table`'s commands in columns.
fn db_cmd_list(ddb: &Ddb, table: &[DbRow]) {
    for cmd in table {
        db_printf(ddb, format_args!("{:<12}", cmd.name));
        db_end_line(ddb, 12);
    }
}

/// `db_command`: reads and runs one command of `cmd_table`; `last_cmdp` is the command an
/// empty line repeats.
fn db_command(
    ddb: &Ddb,
    last_cmdp: &mut Option<&'static DbRow>,
    mut cmd_table: &'static [DbRow],
) -> DbResult {
    let mut modif = [0u8; TOK_STRING_SIZE];
    let mut modif_len = 0;
    // CS_OWN: the command reads its own line.
    let mut addr: DbExpr = 0;
    let mut count: DbExpr = 0;
    let mut have_addr = false;
    let cmd: Option<&'static DbRow>;

    let give_up = |why: &str| {
        db_printf(ddb, format_args!("{why}\n"));
        db_flush_lex(ddb);
        Ok(())
    };

    let mut t = db_read_token(ddb)?;
    if t == tEOL {
        // empty line repeats last command, at 'next'
        cmd = *last_cmdp;
        addr = ddb.loc().next as DbExpr;
        count = 1;
    } else if t == tEXCL {
        return db_fncall(ddb, 0, false, 0, b"");
    } else if t != tIDENT {
        return give_up("?");
    } else {
        // Search for command
        let found = loop {
            let found = match db_cmd_search(db_tok_string(ddb).as_bytes(), cmd_table) {
                CmdSearch::None => return give_up("No such command"),
                CmdSearch::Ambiguous => return give_up("Ambiguous"),
                CmdSearch::Unique(c) | CmdSearch::Found(c) => c,
            };
            let DbKind::More(more) = found.kind else {
                break found;
            };
            cmd_table = more;
            t = db_read_token(ddb)?;
            if t != tIDENT {
                db_cmd_list(ddb, cmd_table);
                db_flush_lex(ddb);
                return Ok(());
            }
        };
        cmd = Some(found);

        if (found.flag & CS_OWN) == 0 {
            // Standard syntax: command [/modifier] [addr] [,count]
            t = db_read_token(ddb)?;
            if t == tSLASH {
                if db_read_token(ddb)? != tIDENT {
                    return give_up("Bad modifier");
                }
                // db_strlcpy(modif, db_tok_string, sizeof(modif))
                let tok = db_tok_string(ddb);
                let s = tok.as_bytes();
                modif_len = s.len().min(modif.len() - 1);
                modif[..modif_len].copy_from_slice(&s[..modif_len]);
            } else {
                db_unread_token(ddb, t);
            }

            if let Some(a) = db_expression(ddb)? {
                addr = a;
                ddb.set_loc(|l| {
                    l.dot = a as usize;
                    l.last_addr = a as usize;
                });
                have_addr = true;
            } else {
                addr = ddb.loc().dot as DbExpr;
            }
            t = db_read_token(ddb)?;
            if t == tCOMMA {
                let Some(c) = db_expression(ddb)? else {
                    return give_up("Count missing");
                };
                count = c;
            } else {
                db_unread_token(ddb, t);
                count = -1;
            }
            if (found.flag & CS_MORE) == 0 {
                db_skip_to_eol(ddb)?;
            }
        }
    }
    *last_cmdp = cmd;
    if let Some(cmd) = cmd {
        // Execute the command.
        if let DbKind::Run(fcn) = cmd.kind {
            fcn.run(ddb, addr, have_addr, count, &modif[..modif_len])?;
        }

        if cmd.flag & CS_SET_DOT != 0 {
            // If command changes dot, set dot to previous address displayed (if 'ed' style).
            let ed_style = ddb.ed_style.load(Ordering::Relaxed);
            ddb.set_loc(|l| l.dot = if ed_style { l.prev } else { l.next });
        }
    } else {
        // If command does not change dot, set 'next' location to be the same.
        ddb.set_loc(|l| l.next = l.dot);
    }
    Ok(())
}

/// What a printer of raw memory (`peek.rs`) is given: ddb's reads and its console. A read that
/// faults ends the command with the C's lines, the operator's `q` in silence.
fn db_peeked(
    ddb: &Ddb,
    print: impl FnOnce(&Peek<'_>, &mut dyn fmt::Write) -> Result<(), Stopped>,
) -> DbResult {
    let token = db_call_token();
    match print(&Peek::new(&|addr| token.peek(addr)), &mut DbOut(ddb)) {
        Err(Stopped::Fault(fault)) => Err(db_faulted(ddb, fault)),
        Ok(()) | Err(Stopped::Fmt) => Ok(()),
    }
}

/// A fault of what a command called or read, recovered: the C's lines, then its `db_error`.
fn db_faulted(ddb: &Ddb, fault: Faulted) -> DbError {
    db_printf(ddb, format_args!("{fault}"));
    db_error(ddb, Some("Faulted in DDB; continuing...\n"))
}

/// `db_buf_print_cmd`: `show buf[/f] addr`.
fn db_buf_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "vfs_buf_print (vfs_subr.c)")
}

/// `db_map_print_cmd`: `show map[/f] addr`.
fn db_map_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "uvm_map_printit (uvm_map.c)")
}

/// `db_malloc_print_cmd`: `show malloc`.
fn db_malloc_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "malloc_printit (kern_malloc.c)")
}

/// `db_mbuf_print_cmd`: `show mbuf[/cp] addr`: one mbuf, its chain (`c`) or its packet
/// (`p`; `cp` deep).
fn db_mbuf_print_cmd(ddb: &Ddb, addr: DbExpr, _: bool, _: DbExpr, modif: &[u8]) -> DbResult {
    let m = addr as usize;
    if m == 0 {
        return Ok(());
    }
    db_peeked(ddb, |p, pr| match modif {
        [b'c', b'p', ..] | [b'p', b'c', ..] => m_print_packet(p, m, true, pr),
        [b'c', ..] => m_print_chain(p, m, false, pr),
        [b'p', ..] => m_print_packet(p, m, false, pr),
        _ => m_print(p, m, pr),
    })
}

/// `db_socket_print_cmd`: `show socket addr`.
fn db_socket_print_cmd<G: ProcGlue>(
    ddb: &Ddb,
    addr: DbExpr,
    _: bool,
    _: DbExpr,
    _: &[u8],
) -> DbResult {
    if addr == 0 {
        return Ok(());
    }
    db_peeked(ddb, |p, pr| so_print::<G>(p, addr as usize, pr))
}

/// `db_mount_print_cmd`: `show mount[/f] addr`.
fn db_mount_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "vfs_mount_print (vfs_subr.c)")
}

/// `db_show_all_mounts`: `show all mounts[/f]`.
fn db_show_all_mounts(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "vfs_mount_print (vfs_subr.c)")
}

/// `db_show_all_vnodes`: `show all vnodes[/f]`.
fn db_show_all_vnodes(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "vfs_vnode_print (vfs_subr.c)")
}

/// `db_show_all_bufs`: `show all bufs[/f]`.
fn db_show_all_bufs(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "vfs_buf_print (vfs_subr.c)")
}

/// `db_show_all_tdbs`: `show all tdbs[/f]`.
fn db_show_all_tdbs(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, modif: &[u8]) -> DbResult {
    let full = modif.first() == Some(&b'f');

    // The printer never fails.
    let _ = db_show_tdb(None, full, &mut DbOut(ddb));
    Ok(())
}

/// Whether the net lock is held, by this thread or by a reader: the routes do not change while
/// they are printed.
fn net_lock_held() -> bool {
    matches!(hal::sync::netlock::status(), RW_WRITE | RW_READ)
}

/// `db_show_all_routes`: `show all routes[/iI] [rtableid][,count]`: the IPv4 and IPv6 trees
/// (`i`: IPv4 only, `I`: IPv6 only) of `count` routing tables. The operator's `q` ends it, as
/// the C's `longjmp` does, which a count below -1 needs.
fn db_show_all_routes(
    ddb: &Ddb,
    addr: DbExpr,
    have_addr: bool,
    count: DbExpr,
    modif: &[u8],
) -> DbResult {
    let mut rtableid = if have_addr { addr as u32 } else { 0 };
    let mut count = if count == -1 { 1 } else { count };

    while count != 0 && !ddb.out.quit.load(Ordering::Relaxed) {
        count = count.wrapping_sub(1);
        for (af, other) in [(AF_INET, b'I'), (AF_INET6, b'i')] {
            if modif.first() != Some(&other) {
                if !net_lock_held() {
                    db_printf(
                        ddb,
                        format_args!("rtable {rtableid}: the net lock is not held\n"),
                    );
                    continue;
                }
                db_peeked(ddb, |p, pr| db_show_rtable(pr, p, af, rtableid))?;
            }
        }
        rtableid = rtableid.wrapping_add(1);
    }
    Ok(())
}

/// `db_show_route`: `show route addr`.
fn db_show_route(ddb: &Ddb, addr: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    if addr == 0 {
        return Ok(());
    }
    if !net_lock_held() {
        db_printf(
            ddb,
            format_args!("rtentry={addr:#x}: the net lock is not held\n"),
        );
        return Ok(());
    }
    db_peeked(ddb, |p, pr| db_show_rtentry(pr, p, addr as usize))
}

/// `db_object_print_cmd`: `show object[/f] addr`.
fn db_object_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "uvm_object_printit (uvm_object.c)")
}

/// `db_page_print_cmd`: `show page[/f] addr`.
fn db_page_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "uvm_page_printit (uvm_page.c)")
}

/// `db_vnode_print_cmd`: `show vnode[/f] addr`.
fn db_vnode_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "vfs_vnode_print (vfs_subr.c)")
}

/// `db_show_all_nfsreqs`: `show all nfsreqs[/f]`, the kernel's (N6.7a5).
#[cfg(feature = "nfsclient")]
fn db_show_all_nfsreqs<G: ProcGlue>(
    ddb: &Ddb,
    _: DbExpr,
    _: bool,
    _: DbExpr,
    modif: &[u8],
) -> DbResult {
    let full = modif.first() == Some(&b'f');
    let _ = crate::fs::nfs::nfs_debug::db_show_all_nfsreqs::<G>(full, &mut DbOut(ddb));
    Ok(())
}

/// `db_show_all_nfsnodes`: `show all nfsnodes[/f]`, the kernel's (N6.7a5).
#[cfg(feature = "nfsclient")]
fn db_show_all_nfsnodes<G: ProcGlue>(
    ddb: &Ddb,
    _: DbExpr,
    _: bool,
    _: DbExpr,
    modif: &[u8],
) -> DbResult {
    let full = modif.first() == Some(&b'f');
    let _ = crate::fs::nfs::nfs_debug::db_show_all_nfsnodes::<G>(full, &mut DbOut(ddb));
    Ok(())
}

/// `db_nfsreq_print_cmd`: `show nfsreq[/f] addr`, the kernel's (N6.7a5).
#[cfg(feature = "nfsclient")]
fn db_nfsreq_print_cmd<G: ProcGlue>(
    ddb: &Ddb,
    addr: DbExpr,
    _: bool,
    _: DbExpr,
    modif: &[u8],
) -> DbResult {
    let full = modif.first() == Some(&b'f');
    let _ = crate::fs::nfs::nfs_debug::db_nfsreq_print::<G>(addr as usize, full, &mut DbOut(ddb));
    Ok(())
}

/// `db_nfsnode_print_cmd`: `show nfsnode[/f] addr`, the kernel's (N6.7a5).
#[cfg(feature = "nfsclient")]
fn db_nfsnode_print_cmd<G: ProcGlue>(
    ddb: &Ddb,
    addr: DbExpr,
    _: bool,
    _: DbExpr,
    modif: &[u8],
) -> DbResult {
    let full = modif.first() == Some(&b'f');
    let _ = crate::fs::nfs::nfs_debug::db_nfsnode_print::<G>(addr as usize, full, &mut DbOut(ddb));
    Ok(())
}

/// `db_swap_print_cmd`: `show swap`.
fn db_swap_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "swap_print_all (uvm_swap.c)")
}

/// `db_show_panic_cmd`: `show panic`: the message of each CPU that panicked, `*` before the
/// first.
fn db_show_panic_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    let mut panicked = false;
    for (first, cpu, msg) in hal::panic::messages() {
        let prefix = if first { "*" } else { " " };
        db_printf(ddb, format_args!("{prefix}cpu{}: {msg}\n", cpu.number()));
        panicked = true;
    }
    if !panicked {
        db_printf(ddb, format_args!("the kernel did not panic\n")); // yet
    }
    Ok(())
}

/// `db_extent_print_cmd`: `show extents`.
fn db_extent_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "extent_print_all (subr_extent.c)")
}

/// `db_pool_print_cmd`: `show pool[/clp] addr`.
fn db_pool_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "pool_printit (subr_pool.c)")
}

/// `db_proc_print_cmd`: `show proc[/t] [addr]`: the current thread, the one at `addr`, or
/// with `t` the one whose thread id is `addr`.
fn db_proc_print_cmd<G: ProcGlue>(
    ddb: &Ddb,
    addr: DbExpr,
    have_addr: bool,
    _: DbExpr,
    modif: &[u8],
) -> DbResult {
    let tid = if have_addr {
        addr as i32
    } else {
        hal::sync::sleep::curproc_word() as i32
    };
    if modif.first() == Some(&b't') {
        // The tid hash is `[K]`: it opens through a reader of the kernel lock, which only
        // the CPU holding that lock can make; ddb entered without it says so.
        if !hal::sync::klock::kernel_lock_held() {
            db_printf(ddb, format_args!("kernel lock not held\n"));
            return Ok(());
        }
        if tfind::<G, _>(&hal::sync::klock::reader(), tid).is_none() {
            db_printf(ddb, format_args!("not found\n"));
            return Ok(());
        }
    }

    db_stub!(ddb, "proc_printit (kern_proc.c)")
}

/// `db_tdb_print_cmd`: `show tdb[/f] addr`.
fn db_tdb_print_cmd(ddb: &Ddb, addr: DbExpr, _: bool, _: DbExpr, modif: &[u8]) -> DbResult {
    let full = modif.first() == Some(&b'f');

    let _ = db_show_tdb(Some(addr as usize), full, &mut DbOut(ddb));
    Ok(())
}

/// `db_uvmexp_print_cmd`: `show uvmexp`.
fn db_uvmexp_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    uvmexp_print(&mut |args| {
        db_printf(ddb, args);
    });
    Ok(())
}

/// `db_bcstats_print_cmd`: `show bcstats`.
fn db_bcstats_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "bcstats_print (vfs_bio.c)")
}

/// `db_show_all_procs` (`kern_proc.c`): `ps[/anowt]`, `show all procs`.
pub fn db_show_all_procs(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_show_all_procs (kern_proc.c)")
}

/// `db_show_callout` (`kern_timeout.c`): `callout`, `show all callout`.
fn db_show_callout(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_show_callout (kern_timeout.c)")
}

/// `db_show_all_clockintr` (`kern_clockintr.c`): `show all clockintr`.
fn db_show_all_clockintr(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_show_all_clockintr (kern_clockintr.c)")
}

/// `db_show_all_pools` (`subr_pool.c`): `show all pools`.
fn db_show_all_pools(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_show_all_pools (subr_pool.c)")
}

/// `db_listbreak_cmd` (`db_break.c`): `show breaks`.
fn db_listbreak_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_listbreak_cmd (db_break.c)")
}

/// `db_listwatch_cmd` (`db_watch.c`): `show watches`.
fn db_listwatch_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_listwatch_cmd (db_watch.c)")
}

/// `db_ctf_show_struct` (`db_ctf.c`): `show struct`.
fn db_ctf_show_struct(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_ctf_show_struct (db_ctf.c)")
}

/// `db_kill_cmd` (`kern_proc.c`): `kill pid`.
fn db_kill_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_kill_cmd (kern_proc.c)")
}

/// `db_stop_cmd` (`kern_proc.c`): `stop pid`.
fn db_stop_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_stop_cmd (kern_proc.c)")
}

/// `db_print_cmd` (`db_examine.c`): `print[/axzodurc] expr`.
fn db_print_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_print_cmd (db_examine.c)")
}

/// `db_ctf_pprint_cmd` (`db_ctf.c`): `pprint`.
fn db_ctf_pprint_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_ctf_pprint_cmd (db_ctf.c)")
}

/// `db_examine_cmd` (`db_examine.c`): `examine[/modifiers] addr[,count]`.
fn db_examine_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_examine_cmd (db_examine.c)")
}

/// `db_search_cmd` (`db_examine.c`): `search[/bhl] addr value [mask] [,count]`.
fn db_search_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_search_cmd (db_examine.c)")
}

/// `db_delete_cmd` (`db_break.c`): `delete addr`.
fn db_delete_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_delete_cmd (db_break.c)")
}

/// `db_breakpoint_cmd` (`db_break.c`): `break addr[,count]`.
fn db_breakpoint_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_breakpoint_cmd (db_break.c)")
}

/// `db_deletewatch_cmd` (`db_watch.c`): `dwatch addr`.
fn db_deletewatch_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_deletewatch_cmd (db_watch.c)")
}

/// `db_watchpoint_cmd` (`db_watch.c`): `watch addr[,size]`.
fn db_watchpoint_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_watchpoint_cmd (db_watch.c)")
}

/// `db_hangman` (`db_hangman.c`): `hangman`.
fn db_hangman(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_stub!(ddb, "db_hangman (db_hangman.c)")
}

/// `db_help_cmd`: `help`, the list of commands.
fn db_help_cmd<G: ProcGlue>(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_cmd_list(ddb, Tables::<G>::DB_COMMAND_TABLE);
    Ok(())
}

/// `db_command_loop`: the debugger's read-eval loop, until a command sets
/// `db_cmd_loop_done`.
pub fn db_command_loop<G: ProcGlue>(ddb: &Ddb) {
    // Initialize 'prev' and 'next' to dot.
    ddb.set_loc(|l| {
        l.prev = l.dot;
        l.next = l.dot;
    });

    ddb.cmd_loop_done.store(false, Ordering::Relaxed);

    // savejmp = db_recover; db_recover = &db_jmpbuf; setjmp: a DbError ends up here.
    let savejmp = ddb.recover.swap(true, Ordering::Relaxed);

    while !ddb.cmd_loop_done.load(Ordering::Relaxed) {
        ddb.out.quit.store(false, Ordering::Relaxed);
        if db_print_position(ddb) != 0 {
            db_printf(ddb, format_args!("\n"));
        }
        ddb.out.new_page();

        db_printf(ddb, format_args!("ddb{{{}}}> ", hal::cpu::cpu_number()));
        let _ = db_read_line(ddb);
        db_call_token().answered();

        let mut last = ddb.with(|s| s.last_command);
        // An Err is a db_error, already printed: back to the prompt, as the longjmp did.
        let _ = db_command(ddb, &mut last, Tables::<G>::DB_COMMAND_TABLE);
        ddb.with(|s| s.last_command = last);
    }

    ddb.recover.store(savejmp, Ordering::Relaxed);
}

/// `db_error`: prints `s` (if any), flushes the lexer and returns the [`DbError`] the caller
/// propagates back to the command loop: `return Err(db_error(ddb, Some("...")))`.
pub fn db_error(ddb: &Ddb, s: Option<&str>) -> DbError {
    if let Some(s) = s {
        db_printf(ddb, format_args!("{s}"));
    }
    db_flush_lex(ddb);
    DbError
}

/// How long [`db_call_token`] waits for a concurrent first taker's store before it calls the
/// token stolen.
const TOKEN_TAKE_SPINS: u32 = 1 << 20;

/// Takes `hal`'s one `DbCallToken` for ddb's `call` and its reads. The boot calls it beside the
/// other tokens' takes, before any user process runs, so nothing else can hold the token (a
/// call of any kernel address); another call keeps what is held. `panic(9)` when the token is
/// gone and was not stored here: someone else took it.
pub fn db_call_take() {
    let _ = db_call_token();
}

/// The token [`db_call_take`] stored at boot (the host tests, which have no boot, take it
/// here): `call`'s, the trace's and the reads'.
pub(super) fn db_call_token() -> &'static DbCallToken {
    if let Some(t) = DB_CALL.get() {
        return t;
    }
    if let Some(t) = DbCallToken::take() {
        let _ = DB_CALL.set(t);
        return t;
    }
    // Taken already: by a first caller about to store it (two host test threads at once), or
    // by someone else.
    for _ in 0..TOKEN_TAKE_SPINS {
        if let Some(t) = DB_CALL.get() {
            return t;
        }
        core::hint::spin_loop();
    }
    crate::assert::kpanic(format_args!(
        "ddb call: hal's token was taken by someone else"
    ))
}

/// `db_fncall`: call random function: `!expr(arg,arg,arg)` or `call expr(...)`.
fn db_fncall(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    let mut args: [DbExpr; MAXARGS] = [0; MAXARGS];
    let mut nargs = 0;
    let give_up = |why: &str| {
        db_printf(ddb, format_args!("{why}\n"));
        db_flush_lex(ddb);
        Ok(())
    };

    let Some(fn_addr) = db_expression(ddb)?.filter(|&a| a != 0) else {
        return give_up("Bad function");
    };

    let mut t = db_read_token(ddb)?;
    if t == tLPAREN {
        if let Some(a) = db_expression(ddb)? {
            args[0] = a;
            nargs += 1;
            loop {
                t = db_read_token(ddb)?;
                if t != tCOMMA {
                    break;
                }
                if nargs == MAXARGS {
                    return give_up("Too many arguments");
                }
                let Some(a) = db_expression(ddb)? else {
                    return give_up("Argument missing");
                };
                args[nargs] = a;
                nargs += 1;
            }
            db_unread_token(ddb, t);
        }
        if db_read_token(ddb)? != tRPAREN {
            return give_up("?");
        }
    }
    db_skip_to_eol(ddb)?;

    // The function of ten `long`s at the operator's address, as the C; a fault in it comes
    // back here (U28, see the module's deviations).
    let words: [u64; 10] = core::array::from_fn(|i| args[i] as u64);
    let retval = match db_call_token().call(fn_addr as usize, words) {
        Ok(v) => v as DbExpr,
        Err(fault) => return Err(db_faulted(ddb, fault)),
    };
    let mut tmpfmt = [0u8; DB_FORMAT_BUF_SIZE];
    let retval = db_format(ddb, &mut tmpfmt, retval, DB_FORMAT_N, true, 0);
    db_printf(ddb, format_args!("{}\n", Str(retval)));
    Ok(())
}

/// `db_reboot`: reboots with `howto` from the debugger.
fn db_reboot<G: ProcGlue>(howto: i32) -> ! {
    let mut howto = howto;
    hal::cpu::intr::spllower(IPL_NONE);
    if hal::sync::sleep::curproc_word() == 0 {
        match G::tables().proc0_recorded() {
            Some(p) => hal::cpu::thread::set_current_static(Some(p)),
            // Before `main` recorded it (`boot -d`) the system is cold: nothing to sync, and
            // no thread to do it on.
            None => howto |= RB_NOSYNC,
        }
    }
    reboot::<G>(howto)
}

/// `db_boot_sync_cmd`: `boot sync`.
fn db_boot_sync_cmd<G: ProcGlue>(_: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_reboot::<G>(RB_AUTOBOOT | RB_TIMEBAD | RB_USERREQ)
}

/// `db_boot_crash_cmd`: `boot crash`.
fn db_boot_crash_cmd<G: ProcGlue>(_: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_reboot::<G>(RB_NOSYNC | RB_DUMP | RB_TIMEBAD | RB_USERREQ)
}

/// `db_boot_dump_cmd`: `boot dump`.
fn db_boot_dump_cmd<G: ProcGlue>(_: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_reboot::<G>(RB_DUMP | RB_TIMEBAD | RB_USERREQ)
}

/// `db_boot_halt_cmd`: `boot halt`.
fn db_boot_halt_cmd<G: ProcGlue>(_: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_reboot::<G>(RB_NOSYNC | RB_HALT | RB_TIMEBAD | RB_USERREQ)
}

/// `db_boot_reboot_cmd`: `boot reboot`, `reboot`.
fn db_boot_reboot_cmd<G: ProcGlue>(_: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    crate::base::boot::boot::<G>(RB_RESET | RB_AUTOBOOT | RB_NOSYNC | RB_TIMEBAD | RB_USERREQ)
}

/// `db_boot_poweroff_cmd`: `boot poweroff`.
fn db_boot_poweroff_cmd<G: ProcGlue>(_: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    db_reboot::<G>(RB_NOSYNC | RB_HALT | RB_POWERDOWN | RB_TIMEBAD | RB_USERREQ)
}

/// `db_dmesg_cmd`: `dmesg`, the kernel message buffer from its oldest byte.
fn db_dmesg_cmd(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    // msgbufp == NULL or a corrupted buffer: nothing (the kernel's reader answers both).
    let Some(h) = msgbuf_header(Buf::Msgbuf) else {
        return Ok(());
    };
    let bufs = usize::try_from(h.msg_bufs).unwrap_or(0);
    let mut off = usize::try_from(h.msg_bufx).unwrap_or(0);
    if off > bufs {
        off = 0;
    }
    // From the write pointer to the ring's end, then from its start: the oldest byte first.
    let mut chunk = [0u8; 64];
    for (from, to) in [(off, bufs), (0, off)] {
        let mut p = from;
        while p < to {
            let want = (to - p).min(chunk.len());
            let n = msgbuf_read(Buf::Msgbuf, p, &mut chunk[..want]);
            if n == 0 {
                break;
            }
            for &c in &chunk[..n] {
                if c != 0 {
                    db_putchar(ddb, i32::from(c));
                }
            }
            p += n;
        }
    }
    db_putchar(ddb, i32::from(b'\n'));
    Ok(())
}

/// `db_stack_trace_cmd`: `trace[/tu] [addr][,count]`, `bt`. A count of -1 (none given) is "no
/// limit", as the C's signed counter makes it.
fn db_stack_trace_cmd(
    ddb: &Ddb,
    addr: DbExpr,
    have_addr: bool,
    count: DbExpr,
    modif: &[u8],
) -> DbResult {
    db_stack_trace_print(ddb, addr as usize, have_addr, count, modif, &mut |args| {
        db_printf(ddb, args);
    });
    Ok(())
}

/// `db_find_xtrn_sym_and_offset` (`db_sym.c`): the symbol at or before `value` and the
/// offset from it. Not ported (`db_show_regs` reports the gap): no symbol table, so no
/// symbol, as the C with an empty one.
fn db_find_xtrn_sym_and_offset(_value: usize) -> Option<(&'static str, DbExpr)> {
    None
}

/// `db_show_regs`: `show registers`, the registers of `ddb_regs` and where the PC is.
fn db_show_regs(ddb: &Ddb, _: DbExpr, _: bool, _: DbExpr, _: &[u8]) -> DbResult {
    let mut tmpfmt = [0u8; DB_FORMAT_BUF_SIZE];

    // Reported before the listing, so the console line does not land inside it.
    let _ = unported!("db_find_xtrn_sym_and_offset (db_sym.c)");

    for regp in &DB_REGS {
        let value = regp.var.get(ddb);
        let width = size_of::<i64>() * 3;
        let shown = db_format(ddb, &mut tmpfmt, value, DB_FORMAT_N, true, width);
        db_printf(ddb, format_args!("{:<12}{}", regp.name, Str(shown)));
        if let Some((name, offset)) = db_find_xtrn_sym_and_offset(value as usize)
            && offset <= DbExpr::from(ddb.maxoff.load(Ordering::Relaxed))
            && offset != value
        {
            db_printf(ddb, format_args!("\t{name}"));
            if offset != 0 {
                let shown = db_format(ddb, &mut tmpfmt, offset, DB_FORMAT_R, true, 0);
                db_printf(ddb, format_args!("+{}", Str(shown)));
            }
        }
        db_printf(ddb, format_args!("\n"));
    }
    db_print_loc_and_inst(ddb, ddb.with(|s| s.regs.pc()));
    Ok(())
}

/// `db_write_cmd`: `write[/bhlq] addr expr [expr ...]`, write to memory.
fn db_write_cmd(ddb: &Ddb, address: DbExpr, _: bool, _: DbExpr, modif: &[u8]) -> DbResult {
    let mut addr = address as usize;
    let mut wrote_one = false;
    let mut tmpfmt = [0u8; DB_FORMAT_BUF_SIZE];

    let size: usize = match modif.first() {
        Some(b'b') => 1,
        Some(b'h') => 2,
        Some(b'l') | None => 4,
        Some(b'q') => 8,
        _ => return Err(db_error(ddb, Some("Unknown size\n"))),
    };

    while let Some(new_value) = db_expression(ddb)? {
        let old_value = db_get_value(ddb, addr, size, false)?;
        db_printsym(ddb, addr);
        let old = db_format(ddb, &mut tmpfmt, old_value, DB_FORMAT_N, false, 8);
        db_printf(ddb, format_args!("\t\t{}\t", Str(old)));
        let new = db_format(ddb, &mut tmpfmt, new_value, DB_FORMAT_N, false, 8);
        db_printf(ddb, format_args!("=\t{}\n", Str(new)));
        db_put_value(ddb, addr, size, new_value)?;
        addr = addr.wrapping_add(size);

        wrote_one = true;
    }

    if !wrote_one {
        return Err(db_error(ddb, Some("Nothing written.\n")));
    }

    ddb.set_loc(|l| {
        l.next = addr;
        l.prev = addr.wrapping_sub(size);
    });

    db_skip_to_eol(ddb)
}

// Stand-ins for the ddb files that are not ported yet (db_access.c, db_sym.c, db_examine.c).
// Each is a visible stub: it reports the gap, and fails the command where the C would have
// read or written memory.

/// `db_get_value` (`db_access.c`): reads `size` bytes at `addr`. Not ported: fails the
/// command.
pub fn db_get_value(ddb: &Ddb, addr: usize, size: usize, is_signed: bool) -> DbResult<DbExpr> {
    let _ = (addr, size, is_signed);
    let _ = unported!("db_get_value (db_access.c)");
    Err(db_error(
        ddb,
        Some("db_get_value: memory access is not ported\n"),
    ))
}

/// `db_put_value` (`db_access.c`): writes `size` bytes of `value` at `addr`. Not ported:
/// fails the command.
fn db_put_value(ddb: &Ddb, addr: usize, size: usize, value: DbExpr) -> DbResult {
    let _ = (addr, size, value);
    let _ = unported!("db_put_value (db_access.c)");
    Err(db_error(
        ddb,
        Some("db_put_value: memory access is not ported\n"),
    ))
}

/// `db_printsym(off, DB_STGY_ANY, db_printf)` (`db_sym.c`): the symbol for `off`. Not ported: no
/// symbol table, so the address as a number, as the C prints an address without a symbol.
fn db_printsym(ddb: &Ddb, off: usize) {
    let _ = unported!("db_printsym (db_sym.c)");
    let mut buf = [0u8; DB_FORMAT_BUF_SIZE];
    let off = db_format(ddb, &mut buf, off as DbExpr, DB_FORMAT_N, true, 0);
    db_printf(ddb, format_args!("{}", Str(off)));
}

/// `db_print_loc_and_inst` (`db_examine.c`): the symbol and the disassembled instruction at
/// `loc`. Not ported: prints the address and ends the line.
pub fn db_print_loc_and_inst(ddb: &Ddb, loc: usize) {
    db_printf(ddb, format_args!("{loc:#x}\n"));
    let _ = unported!("db_print_loc_and_inst (db_examine.c: symbols, disassembler)");
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::string::String;
    use std::vec::Vec;

    use super::*;
    use crate::ddb::lex::db_set_line;
    use crate::ddb::var::{self, tests::TestGlue};
    use crate::dev::cons::tests::{recording_console, type_keys};

    /// The commands, over the test glue.
    type T = Tables<TestGlue>;

    /// Runs `line` as the operator's.
    fn run(ddb: &Ddb, last: &mut Option<&'static DbRow>, line: &str) -> DbResult {
        db_set_line(ddb, line.as_bytes());
        db_command(ddb, last, T::DB_COMMAND_TABLE)
    }

    /// What the console got, without its carriage returns.
    fn shown() -> String {
        String::from_utf8(var::tests::shown()).unwrap()
    }

    /// The name of the command `db_cmd_search` found for `name` in `table`, with its kind.
    fn search(name: &str, table: &'static [DbRow]) -> (&'static str, &'static str) {
        match db_cmd_search(name.as_bytes(), table) {
            CmdSearch::Unique(c) => ("unique", c.name),
            CmdSearch::Found(c) => ("found", c.name),
            CmdSearch::None => ("none", ""),
            CmdSearch::Ambiguous => ("ambiguous", ""),
        }
    }

    #[test]
    fn search_prefixes() {
        // a whole name wins even when longer names start with it
        assert_eq!(search("c", T::DB_COMMAND_TABLE), ("unique", "c"));
        assert_eq!(
            search("continue", T::DB_COMMAND_TABLE),
            ("unique", "continue")
        );
        // a unique prefix
        assert_eq!(search("cont", T::DB_COMMAND_TABLE), ("found", "continue"));
        assert_eq!(search("he", T::DB_COMMAND_TABLE), ("found", "help"));
        assert_eq!(search("reg", T::DB_SHOW_CMDS), ("found", "registers"));
        // two prefixes in a row are ambiguous ...
        assert_eq!(search("tr", T::DB_COMMAND_TABLE), ("found", "trace"));
        assert_eq!(search("wa", T::DB_COMMAND_TABLE), ("found", "watch"));
        assert_eq!(search("st", T::DB_COMMAND_TABLE), ("ambiguous", ""));
        // ... and, as in C, a third one makes it "found" again (break, bt, boot: boot)
        assert_eq!(search("b", T::DB_COMMAND_TABLE), ("found", "boot"));
        // not found
        assert_eq!(search("frobnicate", T::DB_COMMAND_TABLE), ("none", ""));
        assert_eq!(
            search("machine", T::DB_COMMAND_TABLE),
            ("unique", "machine")
        );
    }

    /// The tables have the commands of `db_command.c`, in its order, which `help` lists and an
    /// ambiguous prefix depends on.
    #[test]
    fn the_tables_are_the_c_s() {
        let names = |t: &'static [DbRow]| t.iter().map(|c| c.name).collect::<Vec<_>>().join(" ");
        assert_eq!(
            names(T::DB_COMMAND_TABLE),
            "machine kill stop print p pprint examine x search set write w delete d break dwatch \
             watch step s continue c until next match trace bt call ps callout reboot show boot \
             help hangman dmesg"
        );
        let show = names(T::DB_SHOW_CMDS);
        assert_eq!(
            show.replace(" nfsreq nfsnode", ""),
            "all bcstats breaks buf extents malloc map mbuf mount object page panic pool proc \
             registers route socket struct swap tdb uvmexp vnode watches"
        );
        assert_eq!(
            names(T::DB_SHOW_ALL_CMDS).replace(" nfsreqs nfsnodes", ""),
            "procs callout clockintr pools mounts vnodes bufs routes tdbs"
        );
        assert_eq!(
            names(T::DB_BOOT_CMDS),
            "sync crash dump halt reboot poweroff"
        );
        assert_eq!(
            names(DB_MACHINE_COMMAND_TABLE),
            "cpuinfo startcpu stopcpu ddbcpu"
        );
    }

    #[test]
    fn run_commands() {
        let ddb = &Ddb::new();
        let mut last = None;
        let tabstops = || ddb.out.tab_stop_width.load(Ordering::Relaxed);

        // `set` runs with its own syntax
        assert_eq!(run(ddb, &mut last, "set $tabstops = 4\n"), Ok(()));
        assert_eq!(tabstops(), 4);
        assert_eq!(last.map(|c| c.name), Some("set"));
        assert_eq!(run(ddb, &mut last, "set $tabstops 8\n"), Ok(()));
        assert_eq!(tabstops(), 8);

        // the standard syntax sets dot and the last address; errors come back as DbError
        assert_eq!(run(ddb, &mut last, "help 0x1234\n"), Ok(()));
        assert_eq!((ddb.loc().dot, ddb.loc().last_addr), (0x1234, 0x1234));
        assert_eq!(run(ddb, &mut last, "help 4/0\n"), Err(DbError));
        assert_eq!(run(ddb, &mut last, "write/z 1 2\n"), Err(DbError));

        // unknown, ambiguous and bad lines print and return
        for line in ["frobnicate\n", "st\n", "5\n", "show\n", "help/5\n"] {
            assert_eq!(run(ddb, &mut last, line), Ok(()));
        }

        // continue ends the loop; an empty line repeats it
        for line in ["c\n", "\n"] {
            ddb.cmd_loop_done.store(false, Ordering::Relaxed);
            assert_eq!(run(ddb, &mut last, line), Ok(()));
            assert!(ddb.cmd_loop_done.load(Ordering::Relaxed));
        }
    }

    /// What the operator reads for a line that is wrong, a command that is not ported and an
    /// address that cannot be read or called.
    #[test]
    fn what_a_command_answers() {
        let _console = recording_console();
        let ddb = &Ddb::new();
        ddb.log.store(0, Ordering::Relaxed);
        let mut last = None;
        let mut answer = |line: &str| {
            let _ = run(ddb, &mut last, line);
            shown()
        };
        assert_eq!(answer("frobnicate\n"), "No such command\n");
        assert_eq!(answer("st\n"), "Ambiguous\n");
        assert_eq!(answer("5\n"), "?\n");
        assert_eq!(answer("help/5\n"), "Bad modifier\n");
        assert_eq!(answer("trace 1,\n"), "Count missing\n");
        assert_eq!(answer("call\n"), "Bad function\n");
        assert_eq!(answer("call 1(2,)\n"), "Argument missing\n");
        assert_eq!(
            answer("call 1(1,2,3,4,5,6,7,8,9,1,2,3)\n"),
            "Too many arguments\n"
        );
        assert_eq!(answer("machine ddbcpu\n"), "CPU not specified\n");
        assert_eq!(answer("machine stopcpu 1000\n"), "Invalid cpu 4096\n");
        assert_eq!(answer("trace/t 1\n").lines().last(), Some("not found"));
        // The stub's own line, and the gap once.
        assert!(answer("hangman\n").starts_with("db_hangman (db_hangman.c): not ported\n"));
        assert_eq!(
            answer("hangman\n"),
            "db_hangman (db_hangman.c): not ported\n"
        );
        let gone = "from EL1\nFaulted in DDB; continuing...\n";
        assert_eq!(
            answer("call 8\n"),
            std::format!("attempt to execute user address 0x8 {gone}")
        );
        for line in [
            "show mbuf 1000\n",
            "show mbuf/cp 1000\n",
            "show socket 1000\n",
        ] {
            let answer = answer(line);
            assert!(
                answer.contains("attempt to access user address 0x1") && answer.ends_with(gone),
                "{line}{answer}"
            );
        }
        // No address is no object.
        for line in ["show mbuf 0\n", "show socket 0\n", "show route 0\n"] {
            assert_eq!(answer(line), "");
        }
    }

    /// The loop: a prompt for each line, the lines' commands, `continue` to leave; and `q` ends
    /// a command's output, which the next prompt starts again.
    #[test]
    fn the_loop_answers_until_continue() {
        let _console = recording_console();
        let ddb = &Ddb::new();
        ddb.log.store(0, Ordering::Relaxed);
        type_keys(b"5\nset $lines = 4\nshow registers\nq5\nc\n");
        db_command_loop::<TestGlue>(ddb);
        let shown = shown();
        let prompt = std::format!("ddb{{{}}}> ", hal::cpu::cpu_number());
        assert_eq!(shown.matches(&prompt).count(), 5, "{shown}");
        assert!(shown.starts_with(&std::format!("{prompt}5\n?\n{prompt}set")));
        assert!(shown.contains("--db_more--"));
        assert!(!shown.contains("spsr"), "the rest was dropped");
        assert!(shown.ends_with(&std::format!("{prompt}5\n?\n{prompt}c\n")));
        assert!(!ddb.recover.load(Ordering::Relaxed));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/ddb/db_command.h");
        for (name, value) in [
            ("CS_OWN", CS_OWN),
            ("CS_MORE", CS_MORE),
            ("CS_SET_DOT", CS_SET_DOT),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(i64::from(value)),
                "{name}"
            );
        }
    }
}
/* </TESTS> */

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
//! amd64's half of ddb(4), arm64's twin by name: how the CPU enters the debugger
//! ([`interface`]), the registers it works on ([`machdep`]), how it reads and writes memory
//! ([`memrw`]), its stack traces ([`trace`]).

pub mod interface;
pub mod machdep;
pub mod memrw;
pub mod trace;

pub(in crate::ddb) use self::interface::db_send_ipi;
pub use self::interface::{DB_MACHINE_COMMAND_TABLE, DB_REGS, KernDebugger, db_enter};
pub use self::machdep::{
    DbExpr, DbRegs, inst_call, inst_return, inst_trap_return, is_breakpoint_trap,
    is_watchpoint_trap,
};
pub(in crate::ddb) use self::memrw::{db_read_bytes, db_write_bytes};
pub use self::trace::db_stack_trace_print;
/* </CODE> */

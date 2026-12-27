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
//! The debugger's arm64 half: the registers and traps of `<machine/db_machdep.h>`, the entry
//! and the debugger IPI's sender of `db_interface.c`, the stack trace of `db_trace.c`. What the
//! CPUs share to take turns is [`super::cpus`].

pub mod interface;
pub mod machdep;
pub mod trace;

pub use interface::{DB_MACHINE_COMMAND_TABLE, DB_REGS, KernDebugger, db_enter, db_ktrap};
pub(in crate::ddb) use interface::{db_read_bytes, db_send_ipi, db_write_bytes};
pub use machdep::{
    DbExpr, DbRegs, inst_call, inst_return, inst_trap_return, is_breakpoint_trap,
    is_watchpoint_trap,
};
pub use trace::db_stack_trace_print;
/* </CODE> */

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
 */
/* </LICENSES> */

/* <CODE> */
//! amd64 stack traces for `ddb(4)`: `arch/amd64/amd64/db_trace.c`.
//!
//! Upstream: sys/arch/amd64/amd64/db_trace.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/db_trace.rs@e8249449d905
//!
//! ## Deviations
//! - N10.4.1 prints no frame: the walk reads words that may fault, and nothing takes a fault
//!   before N10.4.3. It says so in the trace's place, and does not panic: every `panic(9)`
//!   asks for a trace.
//!
//! ## Redesign
//! - The lines go to a `core::fmt::Write`, as arm64's.

use core::fmt::Write;

use super::machdep::DbExpr;
use crate::ddb::var::Ddb;

/// `db_stack_trace_print`: prints the frames from `addr`, or from the registers the debugger was
/// entered with, to `pr`: a gap (the module's deviations).
pub fn db_stack_trace_print(
    _ddb: &Ddb,
    _addr: usize,
    _have_addr: bool,
    _count: DbExpr,
    _modif: &[u8],
    pr: &mut dyn Write,
) {
    // The console's writer never fails; ddb's does once the operator answered `q`.
    let _ = pr.write_str("amd64 gap N10.4.3: db_stack_trace_print\n");
}
/* </CODE> */

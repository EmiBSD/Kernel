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
 * 	Author: David B. Golub, Carnegie Mellon University
 *	Date:	7/90
 */
/* </LICENSES> */

/* <CODE> */
//! Debugger variables: `ddb/db_variables.c` and `<ddb/db_variables.h>`.
//!
//! Upstream: sys/ddb/db_variables.c @ 3ce1f3f79392
//! Upstream: sys/ddb/db_variables.h @ 3ce1f3f79392
//! LZ: sys/ddb/db_variables.rs@e8249449d905
//!
//! `$name` in an expression reads a debugger variable: one of `db_vars` (`radix`, `maxoff`,
//! `maxwidth`, `tabstops`, `lines`, `log`, the tunables of `db_output.c`, `db_sym.c` and
//! `db_usrreq.c`) or one of the machine's registers, `db_regs[]`, as the debugger was entered
//! with them. `set $name = value` writes one.
//!
//! ## Deviations
//! - `db_find_variable` returns the variable, `db_get_variable` its value and
//!   `db_set_variable` nothing, in a [`DbResult`]: their C return value 0 is unreachable
//!   (`db_find_variable` calls `db_error` first).
//!
//! ## Redesign
//! - `struct db_variable`'s `valuep` and `fcn(vp, valuep, op)` are the trait [`DbVariable`]: a
//!   variable reads and writes itself, given the debugger it belongs to. The tables hold
//!   [`DbVar`] rows, a name and its variable: [`IntVar`] for the tunables, the machine's own
//!   type for a register.
//! - `db_reg_var!`, which wrote one function per register over the trap frame's cell, went with
//!   the cell: the registers are values in the debugger's state.

use core::sync::atomic::{AtomicI32, Ordering};

use super::command::{DbResult, db_error};
use super::expr::db_expression;
use super::lex::{db_read_token, db_tok_string, db_unread_token, tDOLLAR, tEOL, tEQ, tIDENT};
use super::machine::{DB_REGS, DbExpr};
use super::var::Ddb;

/// `struct db_variable`: a debugger variable's name and the variable.
pub struct DbVar {
    /// `name`: name of variable.
    pub name: &'static str,
    /// `valuep` and `fcn`: how it is read and written.
    pub var: &'static dyn DbVariable,
}

/// A tunable of the debugger, an `int`: which one of a [`Ddb`] (`db_var_rw_int`).
pub struct IntVar(pub fn(&Ddb) -> &AtomicI32);

/// `db_vars[]`: the debugger's own variables.
pub static DB_VARS: [DbVar; 6] = [
    DbVar {
        name: "radix",
        var: &IntVar(|ddb| &ddb.out.radix),
    },
    DbVar {
        name: "maxoff",
        var: &IntVar(|ddb| &ddb.maxoff),
    },
    DbVar {
        name: "maxwidth",
        var: &IntVar(|ddb| &ddb.out.max_width),
    },
    DbVar {
        name: "tabstops",
        var: &IntVar(|ddb| &ddb.out.tab_stop_width),
    },
    DbVar {
        name: "lines",
        var: &IntVar(|ddb| &ddb.out.max_line),
    },
    DbVar {
        name: "log",
        var: &IntVar(|ddb| &ddb.log),
    },
];

/// How a debugger variable is read and written (`fcn` with `DB_VAR_GET` and `DB_VAR_SET`).
pub trait DbVariable: Sync {
    /// The variable's value.
    fn get(&self, ddb: &Ddb) -> DbExpr;
    /// Sets the variable, which keeps as much of `value` as it holds.
    fn set(&self, ddb: &Ddb, value: DbExpr);
}

impl DbVariable for IntVar {
    fn get(&self, ddb: &Ddb) -> DbExpr {
        DbExpr::from(self.0(ddb).load(Ordering::Relaxed))
    }

    fn set(&self, ddb: &Ddb, value: DbExpr) {
        self.0(ddb).store(value as i32, Ordering::Relaxed);
    }
}

/// `db_find_variable`: reads a variable name and finds it among `db_vars` and `db_regs`.
pub fn db_find_variable(ddb: &Ddb) -> DbResult<&'static dyn DbVariable> {
    if db_read_token(ddb)? == tIDENT {
        let tok = db_tok_string(ddb);
        let mut vars = DB_VARS.iter().chain(&DB_REGS);
        if let Some(v) = vars.find(|v| v.name.as_bytes() == tok.as_bytes()) {
            return Ok(v.var);
        }
    }
    Err(db_error(ddb, Some("Unknown variable\n")))
}

/// `db_get_variable`: reads a variable name and the variable's value.
pub fn db_get_variable(ddb: &Ddb) -> DbResult<DbExpr> {
    Ok(db_find_variable(ddb)?.get(ddb))
}

/// `db_set_variable`: reads a variable name and sets the variable to `value`.
pub fn db_set_variable(ddb: &Ddb, value: DbExpr) -> DbResult {
    db_find_variable(ddb)?.set(ddb, value);
    Ok(())
}

/// `db_set_cmd`: `set $name [=] value`.
pub fn db_set_cmd(
    ddb: &Ddb,
    _addr: DbExpr,
    _have_addr: bool,
    _count: DbExpr,
    _modif: &[u8],
) -> DbResult {
    if db_read_token(ddb)? != tDOLLAR {
        return Err(db_error(ddb, Some("Unknown variable\n")));
    }
    let var = db_find_variable(ddb)?;

    let t = db_read_token(ddb)?;
    if t != tEQ {
        db_unread_token(ddb, t);
    }

    let Some(value) = db_expression(ddb)? else {
        return Err(db_error(ddb, Some("No value\n")));
    };
    if db_read_token(ddb)? != tEOL {
        return Err(db_error(ddb, Some("?\n")));
    }

    var.set(ddb, value);
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ddb::lex::db_set_line;

    /// `set` with the rest of its line.
    fn set(ddb: &Ddb, line: &[u8]) -> DbResult {
        db_set_line(ddb, line);
        db_set_cmd(ddb, 0, false, -1, b"")
    }

    /// `$name`'s value.
    fn get(ddb: &Ddb, name: &[u8]) -> DbResult<DbExpr> {
        db_set_line(ddb, name);
        db_get_variable(ddb)
    }

    #[test]
    fn get_and_set() {
        let ddb = &Ddb::new();
        assert_eq!(get(ddb, b"tabstops\n"), Ok(8));
        assert_eq!(set(ddb, b"$tabstops = 4\n"), Ok(()));
        assert_eq!(ddb.out.tab_stop_width.load(Ordering::Relaxed), 4);
        assert_eq!(set(ddb, b"$tabstops 8\n"), Ok(()));
        assert_eq!(ddb.out.tab_stop_width.load(Ordering::Relaxed), 8);
        assert!(get(ddb, b"nosuchvar\n").is_err());
        assert!(set(ddb, b"radix\n").is_err());
        assert!(set(ddb, b"$radix\n").is_err());
        assert!(set(ddb, b"$radix 1 2\n").is_err());
        // An `int` keeps the low 32 bits.
        assert_eq!(set(ddb, b"$maxoff = 0x1ffffffff\n"), Ok(()));
        assert_eq!(get(ddb, b"maxoff\n"), Ok(-1));
    }

    /// Every variable is its own: what is written to one is read from it and no other, but for
    /// a register with two names.
    #[test]
    fn each_name_is_one_variable() {
        let ddb = &Ddb::new();
        let mut vars: std::vec::Vec<_> = DB_VARS.iter().chain(&DB_REGS).collect();
        for (i, v) in (0..).zip(&vars) {
            v.var.set(ddb, i);
        }
        // Written last, `lr` is what `x30` reads.
        vars.retain(|v| v.name != "x30");
        for v in vars {
            let i = DB_VARS
                .iter()
                .chain(&DB_REGS)
                .position(|w| w.name == v.name);
            assert_eq!(i.map(|i| i as DbExpr), Some(v.var.get(ddb)), "${}", v.name);
        }
        assert_eq!(get(ddb, b"x30\n"), get(ddb, b"lr\n"));
    }
}
/* </TESTS> */

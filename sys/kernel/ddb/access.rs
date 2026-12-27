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
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS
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
 * the rights to redistribute these changes.
 *
 *	Author: David B. Golub, Carnegie Mellon University
 *	Date:	7/90
 */
/* </LICENSES> */

/* <CODE> */
//! The values that ddb's commands read from and write to memory: `ddb/db_access.c`, which
//! LandingZone never ported, written here from the C.
//!
//! Upstream: sys/ddb/db_access.c @ 3ce1f3f79392
//!
//! The machine reads and writes the bytes (`ddb::machine::{db_read_bytes, db_write_bytes}`).
//!
//! ## Redesign
//! - A value goes to the machine as a number and comes back as one: both machines are little
//!   endian, so the C's array of bytes between them says nothing more.
//! - What faults ends the command as an `Err`, where the C's `longjmp` ends it.

use super::command::DbResult;
use super::machine::{DbExpr, db_read_bytes, db_write_bytes};
use super::var::Ddb;

/// `db_get_value(addr, size, is_signed)`: the `size` bytes at `addr`, at most eight.
pub fn db_get_value(ddb: &Ddb, addr: usize, size: usize, is_signed: bool) -> DbResult<DbExpr> {
    Ok(extend(db_read_bytes(ddb, addr, size)?, size, is_signed))
}

/// `db_put_value(addr, size, value)`: the low `size` bytes of `value` written at `addr`.
pub(super) fn db_put_value(ddb: &Ddb, addr: usize, size: usize, value: DbExpr) -> DbResult {
    db_write_bytes(ddb, addr, size, value)
}

/// The number in the low `size` bytes of `bytes`, its sign carried up when it `is_signed`.
const fn extend(bytes: u64, size: usize, is_signed: bool) -> DbExpr {
    if size == 0 {
        return 0;
    }
    if size >= size_of::<DbExpr>() {
        return bytes as DbExpr;
    }
    let unused = (size_of::<DbExpr>() - size) * 8;
    if is_signed {
        (bytes << unused) as DbExpr >> unused
    } else {
        (bytes << unused >> unused) as DbExpr
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// `db_access.c`'s arithmetic: the bytes above the value are gone, and its sign goes up only
    /// when it is asked for.
    #[test]
    fn a_value_is_as_wide_as_asked() {
        for (bytes, size, signed, value) in [
            (0x1234_5678_9abc_def0, 1, false, 0xf0),
            (0x1234_5678_9abc_def0, 1, true, -0x10),
            (0x1234_5678_9abc_def0, 2, false, 0xdef0),
            (0x1234_5678_9abc_def0, 2, true, -0x2110),
            (0x1234_5678_9abc_def0, 4, false, 0x9abc_def0),
            (0x1234_5678_9abc_def0, 4, true, -0x6543_2110),
            (0x7f, 1, true, 0x7f),
            (0xffff_ffff_ffff_fffe, 8, false, -2),
            (0xffff_ffff_ffff_fffe, 8, true, -2),
            (0xffff_ffff_ffff_fffe, 0, true, 0),
        ] {
            assert_eq!(
                extend(bytes, size, signed),
                value,
                "{bytes:#x} {size} {signed}"
            );
        }
    }
}
/* </TESTS> */

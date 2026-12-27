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

/*-
 * Copyright (c) 1996, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Gordon W. Ross and Jason R. Thorpe.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Interface to the debugger for virtual memory read/write.
 *
 * To write in the text segment, we have to first make
 * the page writable, do the write, then restore the PTE.
 * For writes outside the text segment, and all reads,
 * just do the access -- if it causes a fault, the debugger
 * will recover with a longjmp to an appropriate place.
 *
 * ALERT!  If you want to access device registers with a
 * specific size, then the read/write functions have to
 * make sure to do the correct sized pointer access.
 *
 * Modified for i386 from hp300 version by
 * Jason R. Thorpe <thorpej@zembu.com>.
 *
 * Basic copy to amd64 by fvdl.
 */
/* </LICENSES> */

/* <CODE> */
//! Interface to the debugger for virtual memory read/write: `arch/amd64/amd64/db_memrw.c`,
//! which LandingZone never ported, written here from the C.
//!
//! Upstream: sys/arch/amd64/amd64/db_memrw.c @ 3ce1f3f79392
//!
//! What is written in the kernel's text goes through a page of `hal`'s that names the frame for
//! as long as it takes. For writes outside the text, and all reads, `hal` just does the access: if
//! it faults, the command ends with the C's lines. Each is one access of the size asked for, as a
//! device's register needs.
//!
//! ## Redesign
//! - The accesses are `hal`'s, by ddb's token (`hal::arch::current::{trap, pmap}`), and a fault
//!   comes back as a value.
//! - `db_write_text` makes the page itself writable and puts its entry back. Here the text stays
//!   read-only at its address: `hal::arch::current::pmap::write_text` writes through another one,
//!   which nothing executes.
//! - A size that is none of 1, 2, 4 and 8 is not asked for (`db_write_cmd`, `db_expression`), and
//!   is read and written as 8.

use hal::arch::current::pmap::{is_text, write_text};
use hal::arch::current::trap::{db_load, db_store};

use super::machdep::DbExpr;
use crate::ddb::command::{DbResult, db_call_token, db_faulted};
use crate::ddb::output::db_printf;
use crate::ddb::var::Ddb;

/// `db_read_bytes`: the `size` bytes of kernel address space at `addr`.
pub(in crate::ddb) fn db_read_bytes(ddb: &Ddb, addr: usize, size: usize) -> DbResult<u64> {
    db_load(db_call_token(), addr, size).map_err(|fault| db_faulted(ddb, fault))
}

/// `db_write_bytes`: the low `size` bytes of `value` to kernel address space at `addr`. An address
/// of the text that is not mapped is said and nothing more, as in the C.
pub(in crate::ddb) fn db_write_bytes(
    ddb: &Ddb,
    addr: usize,
    size: usize,
    value: DbExpr,
) -> DbResult {
    let token = db_call_token();
    if is_text(addr) {
        let bytes = value.to_le_bytes();
        if let Err(at) = write_text(token, addr, &bytes[..size.min(bytes.len())]) {
            db_printf(ddb, format_args!(" address {at:#x} not a valid page\n"));
        }
        return Ok(());
    }
    db_store(token, addr, size, value as u64).map_err(|fault| db_faulted(ddb, fault))
}
/* </CODE> */

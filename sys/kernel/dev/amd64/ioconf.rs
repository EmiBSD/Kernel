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
//! What `config(8)` would generate from amd64's GENERIC: the rows of the drivers there are.
//! Not an OpenBSD file; arm64's (`kernel::dev::arm64::ioconf`) says how the tables are laid out.
//!
//! ## Deviations
//! - N10.4.1 has the root's one row, `mainbus0 at root`. A row comes with its driver, from
//!   N10.4.4 on; LZ's table, whole, stays in the frozen tree until the last one is here.

use super::mainbus::MAINBUS;
use crate::dev::device::{Cfdata, FSTATE_NOTFOUND, Ioconf};

/// `cfdata[]`.
static CFDATA: [Cfdata; 1] = [
    // 0: mainbus0 at root
    Cfdata::new(&MAINBUS, 0, FSTATE_NOTFOUND, &[], 0, &[], 0, 0),
];

/// The tables `kernel::dev::autoconf` reads.
pub static IOCONF: Ioconf = Ioconf {
    cfdata: &CFDATA,
    roots: &[0],
    pdevinit: &[],
    locnames: &[],
    // No row has a locator: one empty run.
    locnamp: &[-1],
    nam2blk: &[],
};
/* </CODE> */

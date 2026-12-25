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
//! The machine of `bsd`'s host tests and benches: a console. Not an OpenBSD architecture.
//!
//! Compiled whenever `target_os != "none"`. The console is a `ConsDev` entry of the kernel's
//! console table that writes to stdout and reads nothing, so what a test prints shows up with
//! `--nocapture`. It goes with the tests (N9.15).

use std::io::Write;

use kernel::dev::cons::{CN_LOWPRI, ConsDev, ConsReg, cn_register, cn_select};

use crate::sys::types::Dev;

/// The host console device: writes to stdout, reads nothing.
struct HostCons;

/// The one host console.
static HOSTCONS: HostCons = HostCons;

/// The host console's entry in the console table.
static HOSTCN: ConsReg = ConsReg::new();

impl ConsDev for HostCons {
    fn getc(&self, _dev: Dev) -> i32 {
        0
    }

    fn putc(&self, _dev: Dev, c: i32) {
        // A failed write to stdout has nowhere to be reported; the console is best effort.
        let _ = std::io::stdout().write_all(&[c as u8]);
    }
}

/// `consinit()` of the host: attaches its console.
pub fn consinit() {
    cn_select(cn_register(&HOSTCN, &HOSTCONS, CN_LOWPRI));
}
/* </CODE> */

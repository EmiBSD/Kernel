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
//! What `main` needs from the machine's `autoconf.c`. The tables `config(8)` generates and the
//! other hooks `subr_autoconf.c` calls are the kernel's
//! (`kernel::dev::arm64::{ioconf, autoconf}`, N9.1).

use crate::machine::Machine;

/// The machine's autoconfiguration hook.
pub trait Autoconf {
    /// `diskconf()`: finds the boot device and configures the root, swap and dump devices
    /// (`setroot`); `main` calls it once autoconfiguration is done.
    fn diskconf();
}

/// `diskconf` on the selected machine.
pub fn diskconf() {
    Machine::diskconf()
}
/* </CODE> */

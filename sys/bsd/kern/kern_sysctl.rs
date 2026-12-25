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
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Mike Karels at Berkeley Software Design, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)kern_sysctl.c	8.4 (Berkeley) 4/14/94
 */
/* </LICENSES> */

/* <CODE> */
//! The `sysctl(2)` system call's `bsd` half: `kern/kern_sysctl.c` is the kernel crate's
//! (`kernel::base::sysctl`: the dispatcher, the helpers, the vslock, `kern` and `hw`;
//! `kernel::base::sysctl_file`: `kern.file`). What is left here is the image's identity
//! (`VERS`), handed to `kernel::base::vers`, until the image is a crate of its own (N9.14).
//!
//! Upstream: sys/kern/kern_sysctl.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sysctl.rs@3c62ede68802
//!
//! ## Redesign
//! - N4.6b: the dispatch is `kernel::base::sysctl`'s, and since N9.12 it names every tree
//!   itself, the machine's too: nothing is registered with it any more.

use crate::conf::vers::{CODENAME, OSRELEASE, OSTYPE, OSVERSION, VERSION};
use kernel::base::vers::Vers;

/// The system's identity, for the kernel's sysctl nodes: the strings the build wrote into
/// `conf/vers.rs`, and the machine's name.
static VERS: Vers = Vers {
    ostype: OSTYPE,
    osrelease: OSRELEASE,
    osversion: OSVERSION,
    version: VERSION,
    codename: CODENAME,
    machine: hal::arch::current::param::MACHINE,
};

/// Tells the kernel the system's identity, once, before the first `sysctl(2)` (`main`, with the
/// bridges); a second call changes nothing.
pub fn sysctl_register_legacy() {
    let _ = kernel::base::vers::set(&VERS);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `sysctl(2)` over the identity is `kernel::base::sysctl`'s to test.

    use std::assert_eq;

    use super::*;

    /// The kernel's identity is the image's: the strings the build wrote and the machine.
    #[test]
    fn the_kernel_has_the_image_s_identity() {
        sysctl_register_legacy();
        let v = kernel::base::vers::get();
        assert_eq!((v.ostype, v.osrelease), ("EmiBSD", "8.0"));
        assert_eq!((v.osversion, v.version), (OSVERSION, VERSION));
        assert_eq!(v.machine, "host");
    }
}
/* </TESTS> */

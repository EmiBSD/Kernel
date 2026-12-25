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
 * Copyright (c) 1984, 1986, 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)newvers.sh	8.1 (Berkeley) 4/20/94
 */
/* </LICENSES> */

/* <CODE> */
//! The system's identity as the kernel's code reads it: `ostype`, `osrelease`, `osversion` and
//! `version` (what `conf/newvers.sh` writes into every OpenBSD kernel's `vers.c`, `extern` in
//! `<sys/systm.h>` and `<sys/sysctl.h>`) and `MACHINE` (`<machine/param.h>`), for `kern.ostype`,
//! `kern.osrelease`, `kern.osversion`, `kern.version` and `hw.machine`.
//!
//! Upstream: sys/conf/newvers.sh @ 3ce1f3f79392 (replaced: see below)
//! LZ: sys/conf/vers.rs@e8249449d905
//!
//! ## Redesign
//! - The strings are the image's: its `conf/vers.rs` builds them from the build's environment
//!   (`build.rs`: the number, the date, the user, the host, the directory), so a new build
//!   number compiles that file again and not this crate. It hands them over once, with
//!   [`set`], before the first `sysctl(2)`; [`get`] is empty strings until then (the C links
//!   them in, so it has no such moment).

use hal::bridges::AlreadyRegistered;
use hal::sync::once::OnceStatic;

/// The identity: strings without their NUL.
pub struct Vers {
    /// `ostype`: the system's name.
    pub ostype: &'static str,
    /// `osrelease`: its release.
    pub osrelease: &'static str,
    /// `osversion`: the configuration and the build's number (`GENERIC#<n>`).
    pub osversion: &'static str,
    /// `version`: the two lines printed at boot.
    pub version: &'static str,
    /// The release's code name, which only the boot prints.
    pub codename: &'static str,
    /// `MACHINE`: the machine's name.
    pub machine: &'static str,
}

/// What [`get`] answers until the image says who it is.
static UNSET: Vers = Vers {
    ostype: "",
    osrelease: "",
    osversion: "",
    version: "",
    codename: "",
    machine: "",
};

/// The image's identity.
static VERS: OnceStatic<&'static Vers> = OnceStatic::new();

/// The image says who it is, once; a second identity is refused.
pub fn set(v: &'static Vers) -> Result<(), AlreadyRegistered> {
    VERS.set(v).map_err(|_| AlreadyRegistered("Vers"))
}

/// The system's identity.
pub fn get() -> &'static Vers {
    VERS.get().copied().unwrap_or(&UNSET)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The identity of the tests' kernel, the same for every test of the process.
    pub(crate) static TEST: Vers = Vers {
        ostype: "EmiBSD",
        osrelease: "8.0",
        osversion: "GENERIC#0",
        version: "EmiBSD 8.0 (GENERIC) #0: Thu Jan  1 00:00:00 UTC 1970\n    a@b:/sys\n",
        codename: "Test",
        machine: "host",
    };

    #[test]
    fn the_first_identity_stays() {
        static OTHER: Vers = Vers {
            ostype: "other",
            osrelease: "",
            osversion: "",
            version: "",
            codename: "",
            machine: "",
        };
        let _ = set(&TEST);
        assert!(set(&OTHER).is_err());
        assert!(core::ptr::eq(get(), &raw const TEST));
    }
}
/* </TESTS> */

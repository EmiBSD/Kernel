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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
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
/* </LICENSES> */

/* <CODE> */
//! What amd64 has of sysarch(2): `AMD64_IOPL`, the access of a program to every I/O port, for an X
//! server that drives the display itself.
//!
//! Upstream: sys/arch/amd64/amd64/sys_machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/sys_machdep.rs@e8249449d905
//!
//! It is the superuser's, and only while `kern.securelevel` is 0 or less or `machdep.allowaperture`
//! allows it (`option APERTURE`, as GENERIC has it). It holds for the thread that asks, until its next
//! exec(2). The other half, what both machines have, is `kernel::proc::sysarch`'s.
//!
//! ## Redesign
//! - The two answers are one test over their words ([`iopl_allowed`]); the program's flags are `hal`'s,
//!   which sets or clears the level in the frame of the thread that asks and nothing else.
//!
//! ## Deviations
//! - `allowaperture` stays 0 until its variable is here (N10.4.14), as it starts.

use core::sync::atomic::Ordering;

use hal::cpu::trap::set_iopl;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::proc::amd64::{AMD64_IOPL, Amd64IoplArgs};

use crate::base::sysctl::SECURELEVEL;
use crate::dev::amd64::mem::ALLOWAPERTURE;
use crate::proc::{ProcGlue, Thread, suser};

/// Whether the security of the running system leaves the ports to a superuser's program.
const fn iopl_allowed(allowaperture: i32, securelevel: i32) -> bool {
    allowaperture != 0 || securelevel <= 0
}

/// `sys_sysarch`'s `switch`: the operations amd64 has. The shared half has refused a pledged process
/// already.
pub fn sysarch<G: ProcGlue>(p: &Thread<G>, op: i32, parms: usize) -> Result<(), Errno> {
    match op {
        AMD64_IOPL => amd64_iopl(p, parms),
        _ => Err(Errno::EINVAL),
    }
}

/// `amd64_iopl(p, args)`: the I/O privilege level of the thread that asks, up for an `iopl` that is
/// not 0, else down.
fn amd64_iopl<G: ProcGlue>(p: &Thread<G>, args: usize) -> Result<(), Errno> {
    suser(p)?;
    if !iopl_allowed(
        ALLOWAPERTURE.load(Ordering::Relaxed),
        SECURELEVEL.load(Ordering::Relaxed),
    ) {
        return Err(Errno::EPERM);
    }
    let ua = UserPtr::<Amd64IoplArgs>::new(args).copyin()?;
    set_iopl(ua.iopl != 0);
    Ok(())
}

const _: () = {
    // The C's `!allowaperture && securelevel > 0`.
    assert!(iopl_allowed(0, -1) && iopl_allowed(0, 0));
    assert!(!iopl_allowed(0, 1) && !iopl_allowed(0, 2));
    assert!(iopl_allowed(1, 1) && iopl_allowed(2, 2));
};
/* </CODE> */

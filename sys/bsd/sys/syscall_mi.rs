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
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)kern_xxx.c	8.2 (Berkeley) 11/14/93
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/syscall_mi.h>`: `bsd`'s names over the kernel's (`kernel::syscall`, N4.8b), for the
//! callers still here: the `Legacy` path and the `Native` wrappers that run a `sysent[]`
//! row through the prologue (`abi_module.rs`, `vm_bsd.rs`, `kern_descrip.rs`,
//! `pipe_glue.rs`), and the machine trap code that still calls the return paths by name
//! (amd64's, N10).
//!
//! Upstream: sys/sys/syscall_mi.h @ 3ce1f3f79392
//! LZ: sys/sys/syscall_mi.rs@3c62ede68802
//!
//! ## Redesign
//! - N4.8b: `pin_check`, `mi_syscall`, `mi_syscall_return`, `mi_child_return`, `mi_ast` and
//!   `SY_NOLOCK_DEFERRED` are `kernel::syscall`'s; each function here is one call to its
//!   kernel namesake on the thread pinned (by its caller),
//!   `mi_syscall` passing the row's lock (`syscall_lock` of its `sy_flags`) and its function as
//!   the body. The `MAP_STACK` check LZ reported is made there (the module's redesign).

use core::pin::Pin;

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::systm::{SysArgs, Sysent};
use crate::sys::types::Register;

pub use kernel::syscall::SY_NOLOCK_DEFERRED;

/// `pin_check(p, code)` (`kernel::syscall::pin_check`).
#[inline]
pub fn pin_check(p: Pin<&Proc>, code: Register) -> Result<(), Errno> {
    kernel::syscall::pin_check(p, code)
}

/// `mi_syscall(p, code, callp, argp, retval)`: the prologue around row `callp`'s function
/// (`kernel::syscall::mi_syscall`, under the kernel lock unless the row is `SY_NOLOCK`).
#[inline]
pub fn mi_syscall(
    p: Pin<&Proc>,
    code: Register,
    callp: &Sysent,
    argp: &SysArgs,
    retval: &mut [Register; 2],
) -> Result<(), Errno> {
    let lock = kernel::syscall::syscall_lock(callp.sy_flags as u8, code);
    kernel::syscall::mi_syscall(p, code, lock, argp, retval, |args, rval| {
        (callp.sy_call)(&p, args, rval)
    })
}

/* </CODE> */

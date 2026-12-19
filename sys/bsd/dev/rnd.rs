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
 * Copyright (c) 2011,2020 Theo de Raadt.
 * Copyright (c) 2008 Damien Miller.
 * Copyright (c) 1996, 1997, 2000-2002 Michael Shalayeff.
 * Copyright (c) 2013 Markus Friedl.
 * Copyright Theodore Ts'o, 1994, 1995, 1996, 1997, 1998, 1999.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, and the entire permission notice in its entirety,
 *    including the disclaimer of warranties.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 *    products derived from this software without specific prior
 *    written permission.
 *
 * ALTERNATIVELY, this product may be distributed under the terms of
 * the GNU Public License, in which case the provisions of the GPL are
 * required INSTEAD OF the above restrictions.  (This clause is
 * necessary due to a potential bad interaction between the GPL and
 * the restrictions contained in a BSD-style copyright.)
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! rnd(4)'s `bsd` side, `dev/rnd.c`: the names `bsd`'s callers, the device switch
//! (`cdevsw[45]`, `cdev_random_init`) and the system call table (`getentropy`) know, bound to
//! the kernel's generator (`kernel::dev::rnd`, N7.13).
//!
//! Upstream: sys/dev/rnd.c @ 3ce1f3f79392
//! LZ: sys/dev/rnd.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the generator's are the kernel module's.
//!
//! ## Redesign
//! - N7.13: the generator, its entropy pool and input ring, `/dev/random`'s reads, writes
//!   and filters and `getentropy(2)` are the kernel's (`kernel::dev::rnd`'s documentation has
//!   the shape); the boot seed, `__guard_local` and the text sample are
//!   `hal::mem::randomdata`'s. LZ's `bsd` copy and its `unsafe` are gone. What stays is what
//!   `bsd` still names until its callers move: the generator's functions re-exported for
//!   `bsd`'s callers (N9), the switch's entry points over the kernel's with `bsd`'s glue
//!   (`BsdProcGlue`, `TtyUio`; N8, `Devsw`), in the shape of ugen's (`dev/usb/ugen.rs`), and
//!   `getentropy`'s row function, which decodes its arguments for the kernel's (N9,
//!   `LegacySyscalls`).

use kernel::dev::rnd as krnd;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::SysGetentropyArgs;
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::{Dev, Register};
use crate::sys::uio::Uio;

pub use kernel::dev::rnd::{
    Arc4randomCtx, arc4random, arc4random_buf, arc4random_ctx_buf, arc4random_ctx_free,
    arc4random_ctx_new, arc4random_uniform, enqueue_randomness, random_start, resume_randomness,
    suspend_randomness,
};

/// `randomopen`.
pub fn randomopen(dev: Dev, flag: i32, mode: i32, _p: &Proc) -> Result<(), Errno> {
    krnd::randomopen(dev, flag, mode)
}

/// `randomclose`.
pub fn randomclose(dev: Dev, flag: i32, mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    krnd::randomclose(dev, flag, mode)
}

/// `randomread`.
pub fn randomread(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    krnd::randomread::<BsdProcGlue>(dev, &mut TtyUio { uio }, ioflag)
}

/// `randomwrite`.
pub fn randomwrite(dev: Dev, uio: &mut Uio<'_>, flags: i32) -> Result<(), Errno> {
    krnd::randomwrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, flags)
}

/// `randomioctl`.
pub fn randomioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, _p: &Proc) -> Result<(), Errno> {
    krnd::randomioctl(dev, cmd, data, flag)
}

/// `randomkqfilter`.
pub fn randomkqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    krnd::randomkqfilter::<BsdProcGlue>(dev, kn)
}

/// `getentropy(2)`'s row (`sys_getentropy(p, v, retval)`): the arguments decoded for the
/// kernel's [`krnd::sys_getentropy`].
pub fn sys_getentropy(_p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetentropyArgs = sysargs(v);
    krnd::sys_getentropy(uap.buf.get() as usize, uap.nbyte.get())?;
    retval[0] = 0;
    Ok(())
}
/* </CODE> */

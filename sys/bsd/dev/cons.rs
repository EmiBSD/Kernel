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
 * Copyright (c) 1988 University of Utah.
 * Copyright (c) 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 * from: Utah $Hdr: cons.h 1.6 92/01/21$
 * from: Utah $Hdr: cons.c 1.7 92/01/21$
 *
 *	@(#)cons.h	8.1 (Berkeley) 6/10/93
 *	@(#)cons.c	8.2 (Berkeley) 1/12/94
 */
/* </LICENSES> */

/* <CODE> */
//! `dev/cons.c` as `bsd`'s device switch names it: row 0's entry points (`cnopen` ..
//! `cnkqfilter`, `CONSMAJOR`) over the kernel's console table (`kernel::dev::cons`, N7.9b1)
//! with `bsd`'s glue, and `constty` on that glue.
//!
//! Upstream: sys/dev/cons.h @ 3ce1f3f79392
//! Upstream: sys/dev/cons.c @ 3ce1f3f79392
//! LZ: sys/dev/cons.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own: the behaviour is `kernel::dev::cons`'s (its deviations).
//!
//! ## Redesign
//! - N7.9b1: the table (`struct consdev`, `cn_tab`, `cn_devvp`, the `CN_*` priorities) and
//!   the polled routines are the kernel's; LZ's three unchecked sites (the `Sync` of
//!   `Consdev`, the two atomic pointers read back) are gone. What stays is what the device switch's row 0
//!   names until the switch moves (N8): the seven entry points with `bsd`'s signatures, each
//!   one call into the kernel's over [`BsdProcGlue`], and the glue's `constty`
//!   ([`constty`], [`set_constty`], for `subr_prf`). `bsd`'s readers of the table call the
//!   kernel's functions directly; the re-export below is for the frozen amd64 machine code
//!   only (decision 44, N10).

pub use kernel::dev::cons::CONSMAJOR;
/// The kernel's console table for the frozen amd64 machine code, which names it here
/// (`machdep.rs`, `db_interface.rs`; decision 44: not edited before N10).
#[cfg(machine_x86)]
pub use kernel::dev::cons::{cn_tab, cngetc, cnpollc};

use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::tty::Tty;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// A counted reference to a tty (`constty`'s).
type TtyRef = kernel::tty::TtyRef<BsdProcGlue>;

/// `constty`: the terminal console output is redirected to (`TIOCCONS`), if any: the
/// kernel's (`kernel::tty::constty`, a counted handle, N4.7b).
pub fn constty() -> Option<TtyRef> {
    kernel::tty::constty::<BsdProcGlue>()
}

/// `constty = tp` (the kernel's, counted: `tp` is a tty of `ttymalloc`, which every tty is).
pub fn set_constty(tp: Option<&Tty>) {
    kernel::tty::set_constty::<BsdProcGlue>(tp.and_then(hal::mem::pool::PoolArc::from_ref));
}

/// `cnopen` (the kernel's).
pub fn cnopen(dev: Dev, flag: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kernel::dev::cons::cnopen(dev, flag, mode, p)
}

/// `cnclose` (the kernel's).
pub fn cnclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kernel::dev::cons::cnclose(dev, flag, mode, p)
}

/// `cnread` (the kernel's).
pub fn cnread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kernel::dev::cons::cnread(dev, uio, flag)
}

/// `cnwrite` (the kernel's).
pub fn cnwrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kernel::dev::cons::cnwrite(dev, uio, flag)
}

/// `cnstop` (the kernel's).
pub fn cnstop(tp: &Tty, flag: i32) -> Result<(), Errno> {
    kernel::dev::cons::cnstop(tp, flag)
}

/// `cnioctl` (the kernel's).
pub fn cnioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kernel::dev::cons::cnioctl(dev, cmd, data, flag, p)
}

/// `cnkqfilter` (the kernel's).
pub fn cnkqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kernel::dev::cons::cnkqfilter(dev, kn)
}
/* </CODE> */

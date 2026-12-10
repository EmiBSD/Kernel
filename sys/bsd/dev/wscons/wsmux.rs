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
 * Copyright (c) 1998, 2005 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * Author: Lennart Augustsson <augustss@carlstedt.se>
 *         Carlstedt Research & Technology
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
//! `wsmux(4)`'s `bsd` side, `dev/wscons/wsmux.c`: the names the device switch
//! (`cdevsw[69]`) and `pdevinit[]` know, bound to the kernel's multiplexor
//! (`kernel::dev::wscons::wsmux`, N7.9b3): `NWSMUX`, `wsmuxattach` and `wsmuxopen` ..
//! `wsmuxkqfilter`.
//!
//! Upstream: sys/dev/wscons/wsmux.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsmux.rs@e8249449d905
//!
//! ## Redesign
//! - N7.9b5 (the flip): the muxes, their children and the ioctls are the kernel's
//!   (`kernel::dev::wscons::wsmux`'s documentation has the shape); LZ's `bsd` copy and its
//!   `unsafe` are gone. What stays is what the device switch (N8) and `pdevinit[]` (N9)
//!   name, in the shape of pluart's (`dev/ic/pluart.rs`).

use kernel::dev::wscons::wsmux as kwsmux;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// `NWSMUX`: `pseudo-device wsmux` is configured (`needs-flag`; GENERIC's count, 2, is the
/// `pdevinit[]` entry's).
pub const NWSMUX: i32 = 1;

/// `wsmuxattach`: the pseudo-device's attach (the kernel's: the muxes are made on demand).
pub fn wsmuxattach(n: i32) {
    kwsmux::wsmuxattach(n);
}

/// `wsmuxopen`: open a mux (the kernel's).
pub fn wsmuxopen(dev: Dev, flags: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kwsmux::wsmuxopen::<BsdProcGlue>(dev, flags, mode, p)
}

/// `wsmuxclose`.
pub fn wsmuxclose(dev: Dev, flags: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kwsmux::wsmuxclose::<BsdProcGlue>(dev, flags, mode, p)
}

/// `wsmuxread`.
pub fn wsmuxread(dev: Dev, uio: &mut Uio<'_>, flags: i32) -> Result<(), Errno> {
    kwsmux::wsmuxread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flags)
}

/// `wsmuxioctl`.
pub fn wsmuxioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kwsmux::wsmuxioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}

/// `wsmuxkqfilter`.
pub fn wsmuxkqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kwsmux::wsmuxkqfilter::<BsdProcGlue>(dev, kn)
}
/* </CODE> */

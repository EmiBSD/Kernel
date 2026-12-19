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
 * Copyright (c) 1996, 1997 Christopher G. Demetriou.  All rights reserved.
 *
 * Keysym translator:
 * Contributed to The NetBSD Foundation by Juergen Hannken-Illjes.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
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
 *	@(#)kbd.c	8.2 (Berkeley) 10/30/93
 */
/* </LICENSES> */

/* <CODE> */
//! `wskbd(4)`'s `bsd` side, `dev/wscons/wskbd.c`: the names the device switch
//! (`cdevsw[67]`) and `cfdata[]` know, bound to the kernel's driver
//! (`kernel::dev::wscons::wskbd`, N7.9b4a): `NWSKBD`, `wskbd_cd`, [`WSKBD`] (`cfdata[]`'s
//! row, `Cfdata::native`) and `wskbdopen` .. `wskbdkqfilter`.
//!
//! Upstream: sys/dev/wscons/wskbd.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wskbd.rs@e8249449d905
//!
//! ## Redesign
//! - N7.9b5 (the flip): the driver, the keymaps, the console keyboard and the ioctls are the
//!   kernel's (`kernel::dev::wscons::wskbd`'s documentation has the shape); LZ's `bsd` copy
//!   and its `unsafe` are gone. What stays is what the device switch (N8) and `cfdata[]`
//!   (N9) name, in the shape of pluart's (`dev/ic/pluart.rs`). The keyboard drivers' side
//!   (`config_found`, `wskbd_input`, `wskbd_cnattach`) is the kernel's since N7.10b
//!   (`kernel::dev::usb::ukbd`).

use kernel::dev::device::Typed;
use kernel::dev::wscons::wskbd as kwskbd;
use kernel::dev::wscons::wskbd::WskbdDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::device::{Cfdriver, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// `NWSKBD`: `wskbd* at ...` is configured (`needs-flag`).
pub const NWSKBD: i32 = 1;

/// `wskbd_cd`'s name, which `cfdata[]`'s `wskbd*` row prints (UKC); the row's driver is the
/// kernel's ([`WSKBD`], `Cfdata::native`).
pub static WSKBD_CD: Cfdriver = Cfdriver::new(b"wskbd", DV_TTY, 0);

/// The kernel's wskbd(4) over `bsd`'s glue: `cfdata[]`'s row names it.
pub static WSKBD: Typed<WskbdDriver<BsdProcGlue>> = Typed::NEW;

/// `wskbdopen`: open a keyboard (the kernel's).
pub fn wskbdopen(dev: Dev, flags: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kwskbd::wskbdopen::<BsdProcGlue>(dev, flags, mode, p)
}

/// `wskbdclose`.
pub fn wskbdclose(dev: Dev, flags: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kwskbd::wskbdclose::<BsdProcGlue>(dev, flags, mode, p)
}

/// `wskbdread`.
pub fn wskbdread(dev: Dev, uio: &mut Uio<'_>, flags: i32) -> Result<(), Errno> {
    kwskbd::wskbdread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flags)
}

/// `wskbdioctl`.
pub fn wskbdioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kwskbd::wskbdioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}

/// `wskbdkqfilter`.
pub fn wskbdkqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kwskbd::wskbdkqfilter::<BsdProcGlue>(dev, kn)
}
/* </CODE> */

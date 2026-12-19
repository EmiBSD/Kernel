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
 *	@(#)ms.c	8.1 (Berkeley) 6/11/93
 */

/*
 * Copyright (c) 2015, 2016 Ulf Brosziewski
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
//! `wsmouse(4)`'s `bsd` side, `dev/wscons/wsmouse.c`: the names the device switch
//! (`cdevsw[68]`) and `cfdata[]` know, bound to the kernel's driver
//! (`kernel::dev::wscons::wsmouse`, N7.9b3): `NWSMOUSE`, `wsmouse_cd`, [`WSMOUSE`]
//! (`cfdata[]`'s rows, `Cfdata::native`) and `wsmouseopen` .. `wsmousekqfilter`.
//!
//! Upstream: sys/dev/wscons/wsmouse.c @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsmouse.rs@e8249449d905
//!
//! ## Redesign
//! - N7.9b5 (the flip): the driver, its input state, the touchpad layer and the ioctls are
//!   the kernel's (`kernel::dev::wscons::wsmouse`'s documentation has the shape); LZ's
//!   `bsd` copy and its `unsafe` are gone. What stays is what the device switch (N8) and
//!   `cfdata[]` (N9) name, in the shape of pluart's (`dev/ic/pluart.rs`). The mouse drivers'
//!   side (`config_found`, `wsmouse_buttons`, `WSMOUSE_INPUT!`) is the kernel's since
//!   N7.10b (`kernel::dev::usb::{ums, uwacom}`).

use kernel::dev::device::Typed;
use kernel::dev::wscons::wsmouse as kwsmouse;
use kernel::dev::wscons::wsmouse::WsmouseDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::device::{Cfdriver, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// `NWSMOUSE`: `wsmouse* at ...` is configured (`needs-flag`).
pub const NWSMOUSE: i32 = 1;

/// `wsmouse_cd`'s name, which `cfdata[]`'s `wsmouse*` rows print (UKC); the rows' driver is
/// the kernel's ([`WSMOUSE`], `Cfdata::native`).
pub static WSMOUSE_CD: Cfdriver = Cfdriver::new(b"wsmouse", DV_TTY, 0);

/// The kernel's wsmouse(4) over `bsd`'s glue: `cfdata[]`'s rows name it.
pub static WSMOUSE: Typed<WsmouseDriver<BsdProcGlue>> = Typed::NEW;

/// `wsmouseopen`: open a mouse (the kernel's).
pub fn wsmouseopen(dev: Dev, flags: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kwsmouse::wsmouseopen::<BsdProcGlue>(dev, flags, mode, p)
}

/// `wsmouseclose`.
pub fn wsmouseclose(dev: Dev, flags: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kwsmouse::wsmouseclose::<BsdProcGlue>(dev, flags, mode, p)
}

/// `wsmouseread`.
pub fn wsmouseread(dev: Dev, uio: &mut Uio<'_>, flags: i32) -> Result<(), Errno> {
    kwsmouse::wsmouseread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flags)
}

/// `wsmouseioctl`.
pub fn wsmouseioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kwsmouse::wsmouseioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}

/// `wsmousekqfilter`.
pub fn wsmousekqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kwsmouse::wsmousekqfilter::<BsdProcGlue>(dev, kn)
}
/* </CODE> */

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
 * Copyright (c) 2001 Jean-Baptiste Marchand, Julien Montagne and Jerome Verdon
 *
 * All rights reserved.
 *
 * This code is for mouse console support under the wscons console driver.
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
 *	This product includes software developed by
 *	Hellmuth Michaelis, Brian Dunford-Shore, Joerg Wunsch, Scott Turner
 *	and Charles Hannum.
 * 4. The name authors may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `wsdisplay(4)`'s `bsd` side, `dev/wscons/wsdisplay.c`: the names the device switch
//! (`cdevsw[12]`) and `cfdata[]` know, bound to the kernel's driver
//! (`kernel::dev::wscons::wsdisplay`, N7.9b2): `wsdisplay_cd`, [`WSDISPLAY`] (`cfdata[]`'s
//! row, `Cfdata::native`) and `wsdisplayopen` .. `wsdisplaykqfilter`.
//!
//! Upstream: sys/dev/wscons/wsdisplay.c @ 3ce1f3f79392
//! Upstream: sys/dev/wscons/wsmoused.h @ 3ce1f3f79392
//! LZ: sys/dev/wscons/wsdisplay.rs@e8249449d905
//!
//! ## Deviations
//! - New at N7.9b5 (the flip), not LZ's: [`wsdisplaytty`] hands the switch the `&'static`
//!   tty its `d_tty` type wants, so it keeps one count of the kernel's counted tty for good
//!   at each call. It is unreachable: `ttkqfilter` is its only caller, and row 12's
//!   `d_kqfilter` is the kernel's own [`wsdisplaykqfilter`]. N8's switch takes the counted
//!   handle and pays it.
//!
//! ## Redesign
//! - N7.9b5 (the flip): the driver, its screens, the console and the ioctls are the
//!   kernel's (`kernel::dev::wscons::wsdisplay`'s documentation has the shape); LZ's `bsd`
//!   copy and its `unsafe` are gone. What stays is what the device switch (N8) and
//!   `cfdata[]` (N9) name, in the shape of pluart's (`dev/ic/pluart.rs`): the switch's entry
//!   points over the kernel's with `bsd`'s glue (`TtyUio` for the `uio`), and
//!   `wsdisplay_cd`'s name. The display drivers (simplefb, viogpu) are the kernel's since
//!   N7.9ac4 and find and attach the kernel's wsdisplay themselves.

use hal::mem::pool::PoolArc;
use kernel::dev::device::Typed;
use kernel::dev::wscons::wsdisplay as kwsdisplay;
use kernel::dev::wscons::wsdisplay::WsdisplayDriver;
use sysdefs::base::types::Paddr;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::device::{Cfdriver, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::tty::Tty;
use crate::sys::types::{Dev, Off};
use crate::sys::uio::Uio;

/// `wsdisplay_cd`'s name, which `cfdata[]`'s `wsdisplay*` row prints (UKC); the row's
/// driver is the kernel's ([`WSDISPLAY`], `Cfdata::native`).
pub static WSDISPLAY_CD: Cfdriver = Cfdriver::new(b"wsdisplay", DV_TTY, 0);

/// The kernel's wsdisplay(4) over `bsd`'s glue: `cfdata[]`'s row names it.
pub static WSDISPLAY: Typed<WsdisplayDriver<BsdProcGlue>> = Typed::NEW;

/// `wsdisplayopen`: open a screen (the kernel's).
pub fn wsdisplayopen(dev: Dev, flag: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kwsdisplay::wsdisplayopen::<BsdProcGlue>(dev, flag, mode, p)
}

/// `wsdisplayclose`.
pub fn wsdisplayclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kwsdisplay::wsdisplayclose::<BsdProcGlue>(dev, flag, mode, p)
}

/// `wsdisplayread`.
pub fn wsdisplayread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kwsdisplay::wsdisplayread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `wsdisplaywrite`.
pub fn wsdisplaywrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kwsdisplay::wsdisplaywrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `wsdisplayioctl`.
pub fn wsdisplayioctl(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Proc,
) -> Result<(), Errno> {
    kwsdisplay::wsdisplayioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}

/// `wsdisplaystop`.
pub fn wsdisplaystop(tp: &Tty, flag: i32) -> Result<(), Errno> {
    kwsdisplay::wsdisplaystop::<BsdProcGlue>(tp, flag)
}

/// `wsdisplaytty`: the screen's tty, kept for good (the module's deviations).
pub fn wsdisplaytty(dev: Dev) -> Option<&'static Tty> {
    kwsdisplay::wsdisplaytty::<BsdProcGlue>(dev).map(PoolArc::leak)
}

/// `wsdisplaymmap`: the display's physical address behind `offset`, `None` for the C's -1.
pub fn wsdisplaymmap(dev: Dev, offset: Off, prot: i32) -> Option<Paddr> {
    kwsdisplay::wsdisplaymmap::<BsdProcGlue>(dev, offset, prot)
        .and_then(|pa| usize::try_from(pa).ok())
        .map(Paddr::new)
}

/// `wsdisplaykqfilter`.
pub fn wsdisplaykqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kwsdisplay::wsdisplaykqfilter::<BsdProcGlue>(dev, kn)
}
/* </CODE> */

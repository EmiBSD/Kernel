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
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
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
//! ucom(4)'s `bsd` side, `dev/usb/ucom.c`: the names the device switch (`cdevsw[66]`),
//! `cfdata[]` and `hw.ucomnames` know, bound to the kernel's driver
//! (`kernel::dev::usb::ucom`, N7.10e): `NUCOM`, `ucom_cd`, [`UCOM`] (`cfdata[]`'s row,
//! `Cfdata::native`), `ucomopen` .. `ucomtty`, [`ucomkqfilter`] and `sysctl_ucominit`.
//!
//! Upstream: sys/dev/usb/ucom.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ucom.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.10e: the driver, its tty, its transfers and `hw.ucomnames` are the kernel's
//!   (`kernel::dev::usb::ucom`'s documentation has the shape); LZ's `bsd` copy and its
//!   `unsafe` are gone. What stays is what the device switch (N8) and `cfdata[]` (N9) name,
//!   in the shape of uhid's (`dev/usb/uhid.rs`): the switch's entry points over the kernel's
//!   with `bsd`'s glue (`BsdProcGlue`).
//! - `cdevsw[66]`'s `d_kqfilter` is [`ucomkqfilter`], the kernel's `ttkqfilter` over the port's
//!   counted tty, in place of `cdev_tty_init`'s `ttkqfilter` over `d_tty`: the switch's
//!   `d_tty` answers a `&'static Tty`, which [`ucomtty`] makes by leaking one count of the
//!   tty per call (as wsdisplay's `wsdisplaytty`); with the row's own filter nothing calls it
//!   (docs/SCAFFOLDING.md, until N8's `CharDevice`).

use alloc::vec::Vec;

use hal::mem::pool::PoolArc;
use kernel::dev::device::Typed;
use kernel::dev::usb::ucom as kucom;
use kernel::dev::usb::ucom::UcomDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::device::{Cfdriver, DV_TTY};
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::tty::Tty;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// `NUCOM`: `ucom* at uftdi?` is configured (`needs-flag`; GENERIC has it).
pub const NUCOM: i32 = 1;

/// `ucom_cd`'s name, which `cfdata[]`'s `ucom*` row prints (UKC); the row's driver is the
/// kernel's ([`UCOM`], `Cfdata::native`).
pub static UCOM_CD: Cfdriver = Cfdriver::new(b"ucom", DV_TTY, 0);

/// ucom(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UCOM: Typed<UcomDriver<BsdProcGlue>> = Typed::NEW;

/// `ucomopen`.
pub fn ucomopen(dev: Dev, flag: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kucom::ucomopen::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ucomclose`.
pub fn ucomclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kucom::ucomclose::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ucomread`.
pub fn ucomread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kucom::ucomread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ucomwrite`.
pub fn ucomwrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kucom::ucomwrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ucomioctl`.
pub fn ucomioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kucom::ucomioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}

/// `ucomstop`.
pub fn ucomstop(tp: &Tty, flag: i32) -> Result<(), Errno> {
    kucom::ucomstop::<BsdProcGlue>(tp, flag)
}

/// `ucomtty`: the port's tty for the switch's `d_tty`, one count of it leaked per call (a
/// `&'static`; the row's [`ucomkqfilter`] does not use it).
pub fn ucomtty(dev: Dev) -> Option<&'static Tty> {
    kucom::ucomtty::<BsdProcGlue>(dev).map(PoolArc::leak)
}

/// `cdevsw[66].d_kqfilter`: the tty's filters, the knote holding a counted tty.
pub fn ucomkqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kucom::ucomkqfilter::<BsdProcGlue>(dev, kn)
}

/// `sysctl_ucominit`: `hw.ucomnames`.
pub fn sysctl_ucominit() -> Vec<u8> {
    kucom::sysctl_ucominit::<BsdProcGlue>()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert_eq;

    use super::*;

    #[test]
    fn the_switch_names_are_the_c_s() {
        assert_eq!(UCOM_CD.cd_name, b"ucom".as_slice());
        assert_eq!(NUCOM, 1);
        let _: fn(Dev, i32, i32, &Proc) -> Result<(), Errno> = ucomopen;
        let _: fn(Dev, &mut Uio<'_>, i32) -> Result<(), Errno> = ucomread;
        let _: fn(Dev) -> Option<&'static Tty> = ucomtty;
        let _: fn(Dev, &Knote) -> Result<(), Errno> = ucomkqfilter;
    }
}
/* </TESTS> */

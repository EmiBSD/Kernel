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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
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
//! ugen(4)'s `bsd` side, `dev/usb/ugen.c`: the names the device switch (`cdevsw[63]`) and
//! `cfdata[]` know, bound to the kernel's driver (`kernel::dev::usb::ugen`, N7.10e):
//! `NUGEN`, `ugen_cd`, [`UGEN`] (`cfdata[]`'s row, `Cfdata::native`) and `ugenopen` ..
//! `ugenkqfilter`.
//!
//! Upstream: sys/dev/usb/ugen.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ugen.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.10e (the flip): the driver, its endpoints, the isochronous ring, the filters and the
//!   ioctls are the kernel's (`kernel::dev::usb::ugen`'s documentation has the shape); LZ's
//!   `bsd` copy and its `unsafe` are gone. What stays is what the device switch (N8) and
//!   `cfdata[]` (N9) name, in the shape of uhid's (`dev/usb/uhid.rs`): the switch's entry
//!   points over the kernel's with `bsd`'s glue (`BsdProcGlue`).

use kernel::dev::device::Typed;
use kernel::dev::usb::ugen as kugen;
use kernel::dev::usb::ugen::UgenDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::sys::device::{Cfdriver, DV_DULL};
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;
use crate::sys::uio::Uio;

/// `NUGEN`: `ugen* at uhub?` is configured (`needs-flag`).
pub const NUGEN: i32 = kugen::NUGEN;

/// `ugen_cd`'s name, which `cfdata[]`'s `ugen*` row prints (UKC); the row's driver is the
/// kernel's ([`UGEN`], `Cfdata::native`).
pub static UGEN_CD: Cfdriver = Cfdriver::new(b"ugen", DV_DULL, 0);

/// ugen(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static UGEN: Typed<UgenDriver<BsdProcGlue>> = Typed::NEW;

/// `ugenopen`.
pub fn ugenopen(dev: Dev, flag: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kugen::ugenopen::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ugenclose`.
pub fn ugenclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kugen::ugenclose::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ugenread`.
pub fn ugenread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kugen::ugenread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ugenwrite`.
pub fn ugenwrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kugen::ugenwrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ugenioctl`.
pub fn ugenioctl(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kugen::ugenioctl::<BsdProcGlue>(dev, cmd, addr, flag, p)
}

/// `ugenkqfilter`.
pub fn ugenkqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kugen::ugenkqfilter::<BsdProcGlue>(dev, kn)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert_eq;

    use super::*;

    #[test]
    fn the_switch_names_are_the_c_s() {
        assert_eq!(UGEN_CD.cd_name, b"ugen".as_slice());
        assert_eq!(NUGEN, 1);
        let _: fn(Dev, i32, i32, &Proc) -> Result<(), Errno> = ugenopen;
        let _: fn(Dev, i32, i32, Option<&Proc>) -> Result<(), Errno> = ugenclose;
        let _: fn(Dev, &mut Uio<'_>, i32) -> Result<(), Errno> = ugenread;
        let _: fn(Dev, &mut Uio<'_>, i32) -> Result<(), Errno> = ugenwrite;
        let _: fn(Dev, u64, &mut [u8], i32, &Proc) -> Result<(), Errno> = ugenioctl;
        let _: fn(Dev, &Knote) -> Result<(), Errno> = ugenkqfilter;
    }
}
/* </TESTS> */

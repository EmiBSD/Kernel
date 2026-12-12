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
 * Copyright (c) 1998, 2003, 2004 The NetBSD Foundation, Inc.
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

/*
 * Originally written by Julian Elischer (julian@dialix.oz.au)
 * for TRW Financial Systems for use under the MACH(2.5) operating system.
 *
 * TRW Financial Systems, in accordance with their agreement with Carnegie
 * Mellon University, makes this software available to CMU to distribute
 * or use in any manner that they see fit as long as this message is kept with
 * the software. For this reason TFS also grants any other persons or
 * organisations permission to use or modify this software.
 *
 * TFS supplies this software to be publicly redistributed
 * on the understanding that TFS is not responsible for the correct
 * functioning of this software in any circumstances.
 *
 * Ported to run under 386BSD by Julian Elischer (julian@dialix.oz.au) Sept 1992
 */
/* </LICENSES> */

/* <CODE> */
//! sd(4)'s `bsd` side, `scsi/sd.c`: the names the device switch (`bdevsw[4]`, `cdevsw[13]`)
//! and `cfdata[]` know, bound to the kernel's driver (`kernel::dev::scsi::sd`, N7.4b1):
//! `sd_cd`, [`SD`] (`cfdata[]`'s row, `Cfdata::native`), `NSD` and `sdopen` .. `sddump`.
//!
//! Upstream: sys/scsi/sd.c @ 3ce1f3f79392
//! LZ: sys/scsi/sd.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.4f (the flip): the driver, its softc, the strategy and the ioctls are the kernel's
//!   (`kernel::dev::scsi::sd`'s documentation has the shape); LZ's `bsd` copy, `sdvar.rs`
//!   and their `unsafe` are gone. What stays is what the device switch (N8) and `cfdata[]`
//!   (N9) name, in the shape of wsdisplay's (`dev/wscons/wsdisplay.rs`): the switch's entry
//!   points over the kernel's with `bsd`'s glue (`BsdProcGlue`), a buffer lent to the kernel
//!   as its counted token (`token_of`) and the dump's address as a number.

use kernel::dev::device::Typed;
use kernel::dev::scsi::sd as ksd;
use kernel::dev::scsi::sd::SdDriver;

use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::buf::{Buf, token_of};
use crate::sys::device::{CD_COCOVM, Cfdriver, DV_DISK};
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::types::{Daddr, Dev};
use crate::sys::uio::Uio;

/// `NSD`: the count `config(8)` writes for `sd* at scsibus?`.
pub const NSD: i32 = 1;

/// `sd_cd`'s name, which `cfdata[]`'s `sd*` row prints (UKC); the row's driver is the
/// kernel's ([`SD`], `Cfdata::native`).
pub static SD_CD: Cfdriver = Cfdriver::new(b"sd", DV_DISK, CD_COCOVM);

/// sd(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static SD: Typed<SdDriver<BsdProcGlue>> = Typed::NEW;

/// `sdopen`.
pub fn sdopen(dev: Dev, flag: i32, fmt: i32, _p: &Proc) -> Result<(), Errno> {
    ksd::sdopen::<BsdProcGlue>(dev, flag, fmt)
}

/// `sdclose`.
pub fn sdclose(dev: Dev, flag: i32, fmt: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    ksd::sdclose(dev, flag, fmt)
}

/// `sdstrategy`: the buffer goes to the kernel as its counted token.
pub fn sdstrategy(bp: &'static Buf) {
    ksd::sdstrategy(token_of(bp));
}

/// `sdread`.
pub fn sdread(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    ksd::sdread(dev, uio, ioflag)
}

/// `sdwrite`.
pub fn sdwrite(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    ksd::sdwrite(dev, uio, ioflag)
}

/// `sdioctl`.
pub fn sdioctl(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32, _p: &Proc) -> Result<(), Errno> {
    ksd::sdioctl::<BsdProcGlue>(dev, cmd, addr, flag)
}

/// `sdsize`.
pub fn sdsize(dev: Dev) -> Daddr {
    ksd::sdsize::<BsdProcGlue>(dev)
}

/// `sddump`: the dump's address as a number (the kernel's transfer reads the range).
pub fn sddump(dev: Dev, blkno: Daddr, va: *mut u8, size: usize) -> Result<(), Errno> {
    ksd::sddump(dev, blkno, va.expose_provenance(), size)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_names_are_the_c_s() {
        assert_eq!(SD_CD.cd_name, b"sd".as_slice());
        assert_eq!(NSD, 1);
        let _: fn(Dev, i32, i32, &Proc) -> Result<(), Errno> = sdopen;
        let _: fn(&'static Buf) = sdstrategy;
        let _: fn(Dev, Daddr, *mut u8, usize) -> Result<(), Errno> = sddump;
    }
}
/* </TESTS> */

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
 * Copyright (c) 1994, 1995, 1997 Charles M. Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles M. Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
 * Originally written by Julian Elischer (julian@tfs.com)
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
 * Ported to run under 386BSD by Julian Elischer (julian@tfs.com) Sept 1992
 */
/*
 * Written by Julian Elischer (julian@tfs.com)
 * for TRW Financial Systems.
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
 * Ported to run under 386BSD by Julian Elischer (julian@tfs.com) Sept 1992
 */
/* </LICENSES> */

/* <CODE> */
//! cd(4)'s `bsd` side, `scsi/cd.c`: the names the device switch (`bdevsw[6]`, `cdevsw[15]`)
//! and `cfdata[]` know, bound to the kernel's driver (`kernel::dev::scsi::cd`, N7.4b2):
//! `cd_cd`, [`CD`] (`cfdata[]`'s row, `Cfdata::native`), `NCD` and `cdopen` .. `cddump`.
//!
//! Upstream: sys/scsi/cd.c @ 3ce1f3f79392, sys/scsi/cd.h @ 3ce1f3f79392
//! LZ: sys/scsi/cd.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.4f (the flip): the driver, its softc, the strategy, the TOC, audio and DVD ioctls
//!   are the kernel's (`kernel::dev::scsi::cd`'s documentation has the shape); LZ's `bsd`
//!   copy and its `unsafe` are gone. What stays is what the device switch (N8) and
//!   `cfdata[]` (N9) name, as sd's (`scsi/sd.rs`): the switch's entry points over the
//!   kernel's with `bsd`'s glue (`BsdProcGlue`), a buffer lent to the kernel as its counted
//!   token (`token_of`) and the dump's address as a number.

use kernel::dev::device::Typed;
use kernel::dev::scsi::cd as kcd;
use kernel::dev::scsi::cd::CdDriver;
use kernel::proc::ProcGlue;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::subr_prf::panic;
use crate::sys::buf::{Buf, token_of};
use crate::sys::device::{CD_COCOVM, Cfdriver, DV_DISK};
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::types::{Daddr, Dev};
use crate::sys::uio::Uio;

/// `NCD`: the count `config(8)` writes for `cd* at scsibus?`.
pub const NCD: i32 = 1;

/// `cd_cd`'s name, which `cfdata[]`'s `cd*` row prints (UKC); the row's driver is the
/// kernel's ([`CD`], `Cfdata::native`).
pub static CD_CD: Cfdriver = Cfdriver::new(b"cd", DV_DISK, CD_COCOVM);

/// cd(4), the kernel's driver over `bsd`'s glue: `cfdata[]`'s row.
pub static CD: Typed<CdDriver<BsdProcGlue>> = Typed::NEW;

/// `cdopen`.
pub fn cdopen(dev: Dev, flag: i32, fmt: i32, _p: &Proc) -> Result<(), Errno> {
    kcd::cdopen::<BsdProcGlue>(dev, flag, fmt)
}

/// `cdclose`.
pub fn cdclose(dev: Dev, flag: i32, fmt: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    kcd::cdclose(dev, flag, fmt)
}

/// `cdstrategy`: the buffer goes to the kernel as its counted token.
pub fn cdstrategy(bp: &'static Buf) {
    kcd::cdstrategy(token_of(bp));
}

/// `cdread`: physio(9) for the current thread (the C's `curproc`).
pub fn cdread(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    BsdProcGlue::with_curproc(|p| match p {
        Some(p) => kcd::cdread(dev, uio, ioflag, p),
        None => panic(format_args!("physio: no curproc")),
    })
}

/// `cdwrite`: physio(9) for the current thread (the C's `curproc`).
pub fn cdwrite(dev: Dev, uio: &mut Uio<'_>, ioflag: i32) -> Result<(), Errno> {
    BsdProcGlue::with_curproc(|p| match p {
        Some(p) => kcd::cdwrite(dev, uio, ioflag, p),
        None => panic(format_args!("physio: no curproc")),
    })
}

/// `cdioctl`.
pub fn cdioctl(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32, _p: &Proc) -> Result<(), Errno> {
    kcd::cdioctl::<BsdProcGlue>(dev, cmd, addr, flag)
}

/// `cdsize`: -1, as the C (a CD is no swap device).
pub fn cdsize(dev: Dev) -> Daddr {
    kcd::cdsize(dev)
}

/// `cddump`: `ENXIO`, as the C (not implemented).
pub fn cddump(dev: Dev, blkno: Daddr, va: *mut u8, size: usize) -> Result<(), Errno> {
    kcd::cddump(dev, blkno, va.expose_provenance(), size)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_names_are_the_c_s() {
        assert_eq!(CD_CD.cd_name, b"cd".as_slice());
        assert_eq!(NCD, 1);
        assert_eq!(cdsize(0), -1);
        assert!(cddump(0, 0, core::ptr::null_mut(), 0).is_err());
    }
}
/* </TESTS> */

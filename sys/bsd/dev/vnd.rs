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
 */
/* </LICENSES> */

/* <CODE> */
//! vnd(4)'s `bsd` side, `dev/vnd.c`: `vndattach` (`pdevinit[]`) and the names the device
//! switch (`bdevsw[14]`, `cdevsw[41]`) knows, bound to the kernel's driver
//! (`kernel::dev::vnd`, N7.12b part E).
//!
//! Upstream: sys/dev/vnd.c @ 3ce1f3f79392
//! LZ: sys/dev/vnd.rs@e8249449d905
//!
//! ## Deviations
//! - None of its own; the driver's are the kernel module's.
//!
//! ## Redesign
//! - N7.12b part E (the flip): the units, their configuration, the strategy, the label and
//!   the ioctls are the kernel's (`kernel::dev::vnd`'s documentation has the shape); LZ's
//!   softc array behind an `AtomicPtr`, its `Cell`s, the `malloc`'d key, `vnd_rdwr` (an
//!   iovec made from `b_data`'s address), `vndbdevsize`'s read through `DIOCGPART`'s
//!   pointer and their `unsafe` are gone. What stays is what the device switch (N8) and
//!   `pdevinit[]` (N9) name, in sd's shape (`scsi/sd.rs`): `NVND`, `vndattach` and the
//!   eight entry points under LZ's names over the kernel's, so arm64's and amd64's
//!   `conf.rs` and `ioconf.rs` keep their imports. `dev/vndioctl.rs`, LZ's header, went
//!   with it: `sysdefs::dev::vndioctl` holds the structures.

use kernel::dev::vnd as kvnd;

use crate::kern::proc_glue::BsdProcGlue;
use crate::sys::buf::{Buf, token_of};
use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::types::{Daddr, Dev};
use crate::sys::uio::Uio;

/// `NVND`: vnd(4) units (`pseudo-device vnd 4` in GENERIC).
pub const NVND: i32 = 4;

/// `vndattach(num)`: the kernel's units; called by `main()` at boot time.
pub fn vndattach(num: i32) {
    kvnd::vndattach(num);
}

/// `vndopen`.
pub fn vndopen(dev: Dev, flags: i32, mode: i32, _p: &Proc) -> Result<(), Errno> {
    kvnd::vndopen::<BsdProcGlue>(dev, flags, mode)
}

/// `vndclose`.
pub fn vndclose(dev: Dev, flags: i32, mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    kvnd::vndclose(dev, flags, mode)
}

/// `vndstrategy`: the buffer goes to the kernel as its counted token.
pub fn vndstrategy(bp: &'static Buf) {
    kvnd::vndstrategy::<BsdProcGlue>(token_of(bp));
}

/// `vndread`.
pub fn vndread(dev: Dev, uio: &mut Uio<'_>, flags: i32) -> Result<(), Errno> {
    kvnd::vndread(dev, uio, flags)
}

/// `vndwrite`.
pub fn vndwrite(dev: Dev, uio: &mut Uio<'_>, flags: i32) -> Result<(), Errno> {
    kvnd::vndwrite(dev, uio, flags)
}

/// `vndioctl`.
pub fn vndioctl(dev: Dev, cmd: u64, addr: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kvnd::vndioctl(dev, cmd, addr, flag, p)
}

/// `vndsize`.
pub fn vndsize(dev: Dev) -> Daddr {
    kvnd::vndsize(dev)
}

/// `vnddump`: the dump's address as a number.
pub fn vnddump(dev: Dev, blkno: Daddr, va: *mut u8, size: usize) -> Result<(), Errno> {
    kvnd::vnddump(dev, blkno, va.expose_provenance(), size)
}
/* </CODE> */

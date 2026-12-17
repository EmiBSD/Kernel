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
 * Copyright (c) 2002 Niklas Hallqvist.  All rights reserved.
 * Copyright (c) 2012 Joel Sing <jsing@openbsd.org>.  All rights reserved.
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
/* </LICENSES> */

/* <CODE> */
//! bio(4)'s glue over the kernel's (`kernel::dev::bio`): the pseudo-device's entry points of
//! `cdevsw[79]`.
//!
//! Upstream: sys/dev/bio.c @ 3ce1f3f79392
//! LZ: sys/dev/bio.rs@e8249449d905
//!
//! `pseudo-device bio 1` is configured ([`NBIO`]); the `bioattach` pseudo-device attach
//! function is in `pdevinit[]` and `bioopen`/`bioclose`/`bioioctl` are `cdevsw[79]`
//! (`cdev_bio_init`), which call the kernel's [`kernel::dev::bio::bioioctl`]. Every
//! controller (nvme(4), mpi(4), softraid(4), scsibus(4)) is the kernel's and registers its
//! node with the kernel's registry itself.
//!
//! ## Deviations
//! - None of its own; bio(4)'s are the kernel module's.
//!
//! ## Redesign
//! - N7.7f (U201): bio(4) is the kernel's (`kernel::dev::bio`: the registry, `bioioctl`,
//!   `bio_status`); this file keeps the device switch's entry points, scaffolding until
//!   `cdevsw` is the kernel's (N8): docs/SCAFFOLDING.md.
//! - N7.7f part D: the legacy registration (`bio_register` of a `&'static Device` with a
//!   `BioIoctl`, its table `LEGACY` and the kernel's trampoline into it, `bio_unregister`,
//!   `bio_status_init`) is gone with its last user, `bsd`'s softraid; nvme(4) (N7.7a) and
//!   mpi(4) (N7.7c) had left before. So are the re-exports of the status messages.

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::types::Dev;

/// `NBIO`: the count `config(8)` writes into `bio.h` for `pseudo-device bio 1`.
pub const NBIO: i32 = 1;

/// `bioattach`: the pseudo-device's attach function; nothing to do.
pub fn bioattach(_nunits: i32) {}

/// `bioopen`.
pub fn bioopen(_dev: Dev, _flags: i32, _mode: i32, _p: &Proc) -> Result<(), Errno> {
    Ok(())
}

/// `bioclose`.
pub fn bioclose(_dev: Dev, _flags: i32, _mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    Ok(())
}

/// `bioioctl`: the kernel's.
pub fn bioioctl(_dev: Dev, cmd: u64, addr: &mut [u8], _flag: i32, _p: &Proc) -> Result<(), Errno> {
    kernel::dev::bio::bioioctl(cmd, addr)
}

/// Host tests: the kernel's registry forgotten, the devices' handles not dropped (nodes of
/// an earlier test's memory), from `setup_real_memory`.
#[cfg(test)]
pub(crate) fn bio_test_reset() {
    kernel::dev::bio::bio_test_reset();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the glue: the pseudo-device's count and entry points. The registry's
    // own cases and the status messages are the kernel's tests (kernel::dev::bio).

    use super::*;
    use crate::kern::subr_pool::tests::setup_real_memory;
    use crate::sys::types::makedev;

    #[test]
    fn bioattach_and_the_pseudo_device_count() {
        bioattach(NBIO);
        assert_eq!(NBIO, 1);
    }

    #[test]
    fn the_device_switch_reaches_the_kernel() {
        let _g = setup_real_memory();
        let p = crate::kern::proc_glue::test_thread(crate::kern::proc_glue::test_process(1));
        let dev = makedev(79, 0);
        bioopen(dev, 0, 0, p).expect("open");
        assert_eq!(
            bioioctl(dev, 0x2000_7401, &mut [0u8; 64], 0, p),
            Err(Errno::ENOTTY)
        );
        bioclose(dev, 0, 0, Some(p)).expect("close");
    }
}
/* </TESTS> */

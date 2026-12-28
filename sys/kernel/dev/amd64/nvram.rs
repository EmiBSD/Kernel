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
 * Copyright (c) 2004 Joshua Stein <jcs@openbsd.org>
 * All rights reserved.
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
//! nvram(4): the memory of the PC's battery clock, `/dev/nvram`, to be read.
//!
//! Upstream: sys/arch/amd64/amd64/nvram.c @ 3ce1f3f79392
//!
//! The 114 bytes after the clock's fourteen registers (`dev::amd64::rtc`), as the firmware left them.
//! There is a device when their checksum is the firmware's.
//!
//! ## Deviations
//! - No program opens it before N10.4.11's `execve(2)` and a root with its node: the host tests are
//!   its proof until then.
//! - `NVRAM_DEBUG` is not configured.
//!
//! ## Redesign
//! - The functions of `cdevsw[85]` are the entries of the row [`NvramDev`], over any process glue. What
//!   they do with the chip is given the reading of a byte, so that the host runs it.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, minor};
use sysdefs::file::fcntl::FWRITE;

use super::rtc::mc146818_read;
use crate::dev::conf::CharDevice;
use crate::dev::ic::mc146818reg::MC_NVRAM_START;
use crate::file::uio::{Uio, UioMove};
use crate::proc::{ProcGlue, Thread};

/// `NVRAM_CSUM_START`: the checksum is of bytes 2 to 31.
const NVRAM_CSUM_START: u32 = MC_NVRAM_START + 2;
/// `NVRAM_CSUM_END`.
const NVRAM_CSUM_END: u32 = MC_NVRAM_START + 31;
/// `NVRAM_CSUM_LOC`: where it is, its high byte first.
const NVRAM_CSUM_LOC: u32 = MC_NVRAM_START + 32;
/// `NVRAM_SIZE`.
const NVRAM_SIZE: usize = 128 - MC_NVRAM_START as usize;

/// `nvram_initialized`: there is a device.
static NVRAM_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// `cdev_nvram_init(NNVRAM,nvram)`: nvram(4)'s row of the device switch.
pub struct NvramDev<G>(PhantomData<fn() -> G>);

impl<G> NvramDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `nvramattach(num)`: the pseudo-device, one of it.
pub fn nvramattach(num: i32) {
    if num <= 1 && nvram_csum_valid(mc146818_read) {
        NVRAM_INITIALIZED.store(true, Ordering::Relaxed);
    }
}

/// `nvram_csum_valid()`, `read` being `mc146818_read`.
fn nvram_csum_valid(read: impl Fn(u32) -> u32) -> bool {
    let csum = (NVRAM_CSUM_START..=NVRAM_CSUM_END)
        .fold(0, |sum: u16, reg| sum.wrapping_add(read(reg) as u16));
    let expect = read(NVRAM_CSUM_LOC) << 8 | read(NVRAM_CSUM_LOC + 1);
    u32::from(csum) == expect
}

/// `nvramopen(dev, flag)`, `initialized` being [`NVRAM_INITIALIZED`].
fn nvramopen(dev: Dev, flag: i32, initialized: bool) -> Result<(), Errno> {
    // TODO: re-calc checksum on every open?
    if minor(dev) != 0 || !initialized {
        return Err(Errno::ENXIO);
    }
    if flag & FWRITE != 0 {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// `nvramread(uio)`, `read` being `mc146818_read`. A file read past the end is at the end of what was
/// asked for.
fn nvramread<G: ProcGlue>(
    uio: &mut Uio<'_, G>,
    initialized: bool,
    read: impl Fn(u32) -> u32,
) -> Result<(), Errno> {
    if !initialized {
        return Err(Errno::ENXIO);
    }
    let pos = usize::try_from(uio.uio_offset).map_err(|_| Errno::EINVAL)?;
    if uio.uio_resid == 0 {
        return Ok(());
    }
    let mut buf = [0; NVRAM_SIZE];
    let count = NVRAM_SIZE.saturating_sub(pos).min(uio.uio_resid);
    let bytes = &mut buf[..count];
    for (byte, at) in bytes.iter_mut().zip(pos..) {
        *byte = read(MC_NVRAM_START + at as u32) as u8;
    }
    let ret = uio.uiomove(bytes);
    uio.uio_offset = uio.uio_offset.wrapping_add_unsigned(uio.uio_resid as u64);
    ret
}

impl<G: ProcGlue> CharDevice<G> for NvramDev<G> {
    fn open(&self, dev: Dev, oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        nvramopen(dev, oflags, NVRAM_INITIALIZED.load(Ordering::Relaxed))
    }

    /// `nvramclose`.
    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Ok(())
    }

    fn read(&self, _dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        nvramread(
            uio,
            NVRAM_INITIALIZED.load(Ordering::Relaxed),
            mc146818_read,
        )
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testfs::{TestGlue, test_thread};
    use sysdefs::base::types::makedev;
    use sysdefs::file::fcntl::FREAD;
    use sysdefs::file::uio::Iovec;

    /// Byte `reg` of a chip whose memory counts up.
    fn chip(reg: u32) -> u32 {
        reg
    }

    #[test]
    fn the_checksum_is_the_firmwares() {
        // Bytes 16 to 45 sum 915, 0x393, whose bytes the chip has at 46 and 47.
        let good = |reg| match reg {
            46 => 0x03,
            47 => 0x93,
            r => r,
        };
        assert!(nvram_csum_valid(good));
        assert!(!nvram_csum_valid(chip));
        for bad in 16..=47 {
            assert!(
                !nvram_csum_valid(|r| good(r) ^ u32::from(r == bad)),
                "{bad}"
            );
        }
        // What is not summed changes nothing.
        for other in [0, 14, 15, 48, 127] {
            assert!(nvram_csum_valid(|r| good(r) ^ u32::from(r == other)));
        }
    }

    #[test]
    fn it_opens_to_be_read() {
        for (m, flag, initialized, want) in [
            (0, FREAD, true, Ok(())),
            (0, FREAD, false, Err(Errno::ENXIO)),
            (1, FREAD, true, Err(Errno::ENXIO)),
            (0, FWRITE, true, Err(Errno::EPERM)),
            (0, FREAD | FWRITE, true, Err(Errno::EPERM)),
            (0, FWRITE, false, Err(Errno::ENXIO)),
        ] {
            assert_eq!(nvramopen(makedev(85, m), flag, initialized), want);
        }
    }

    #[test]
    fn a_read_gives_what_there_is() {
        let (_g, p) = test_thread();
        // Where, how much: how much came, and where the file is after it.
        for (off, len, came, after) in [
            (0, 10, 10, 10),
            (0, 114, 114, 114),
            (0, 200, 114, 200),
            (100, 20, 14, 120),
            (113, 1, 1, 114),
            (114, 5, 0, 119),
            (i64::MAX, 1, 0, i64::MIN),
        ] {
            let mut buf = [0xee; 200];
            let mut iov = [Iovec::default()];
            let mut uio = Uio::<TestGlue>::kernel_read(&mut iov, &mut buf[..len], Some(p));
            uio.uio_offset = off;
            // The test glue's uiomove copies a kernel iovec's bytes only if asked.
            crate::testutil::set_copy_kernel(true);
            let read = nvramread(&mut uio, true, chip);
            crate::testutil::set_copy_kernel(false);
            assert_eq!(read, Ok(()));
            assert_eq!((uio.uio_resid, uio.uio_offset), (len - came, after));
            for (i, &b) in buf.iter().enumerate() {
                let want = if i < came {
                    14 + off as usize + i
                } else {
                    0xee
                };
                assert_eq!(usize::from(b), want, "{off} {len} {i}");
            }
        }
    }

    #[test]
    fn a_read_that_may_not_be() {
        let (_g, p) = test_thread();
        for (off, len, initialized, want) in [
            (0, 1, false, Err(Errno::ENXIO)),
            (-1, 1, true, Err(Errno::EINVAL)),
            (i64::MIN, 0, true, Err(Errno::EINVAL)),
            (0, 0, true, Ok(())),
        ] {
            let mut buf = [0; 1];
            let mut iov = [Iovec::default()];
            let mut uio = Uio::<TestGlue>::kernel_read(&mut iov, &mut buf[..len], Some(p));
            uio.uio_offset = off;
            assert_eq!(nvramread(&mut uio, initialized, chip), want);
            assert_eq!((uio.uio_resid, uio.uio_offset), (len, off));
        }
    }
}
/* </TESTS> */

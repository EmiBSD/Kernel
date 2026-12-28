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
/* </LICENSES> */

/* <CODE> */
//! The check of the first disk of the boot's self-tests (`selftest=disk`): the first blocks of `sd0`
//! are read through its driver, and `xtask` compares their checksum with the image's own; then the
//! blocks that no partition has, between the MBR and the first one, are written, read back with
//! everything around them as it was, and put back. Each transfer sleeps until the disk interrupts,
//! and the interrupts are counted: by a vector of the queue's, or by the pin (`--virtio-pin`).
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use sysdefs::base::errno::Errno;
use sysdefs::base::param::{DEV_BSIZE, NODEV};
use sysdefs::base::types::Dev;
use sysdefs::dev::disklabel::RAW_PART;
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::stat::S_IFCHR;

use libz::check::crc32::crc32;

use super::main_thread;
use crate::base::prf::printf;
use crate::dev::disk::{LabelBuf, parsedisk};
use crate::dev::evcount::evcount_named;
use crate::dev::machine::dkcsum::strategy;
use crate::fs::buf::{B_BUSY, B_DONE, B_ERROR, B_RAW, B_READ, B_WRITE};
use crate::fs::spec::devsw;
use crate::kern::Kern;

/// The blocks read: the MBR, the gap after it, and the first of the OpenBSD partition with its label
/// and the superblock (`tools/xtask/src/efiboot.rs`, `LEAD`).
const LEAD: usize = 128;
/// The scratch blocks, the second to the 62nd: the first partition starts at block 64.
const SCRATCH: core::ops::Range<usize> = 2..63;

/// The bytes of [`SCRATCH`].
fn scratch() -> core::ops::Range<usize> {
    SCRATCH.start * DEV_BSIZE..SCRATCH.end * DEV_BSIZE
}

/// The byte written at `i` of the scratch blocks: another in each block and at each place of it.
fn pattern(i: usize) -> u8 {
    (i ^ (i >> 8).wrapping_mul(29)) as u8
}

/// One transfer of `bp`'s length of bytes, from block `blkno` of `dev`.
fn transfer(bp: &mut LabelBuf<'_>, dev: Dev, blkno: usize, write: bool) -> Result<(), Errno> {
    let len = bp.bytes().len();
    let b = bp.buf();
    b.set_dev(dev);
    b.set_blkno(blkno as i64);
    b.set_bcount(len as i64);
    b.set_error(None);
    b.clr(B_READ | B_WRITE | B_DONE | B_ERROR);
    b.set(B_BUSY | B_RAW | if write { B_WRITE } else { B_READ });
    bp.strategy()
}

/// What the check does with the open disk `dev`; what went wrong, or the checksum of its first
/// blocks.
fn check_open(dev: Dev) -> Result<u32, &'static str> {
    let mut io = strategy::<Kern>;
    let mut first = LabelBuf::new(NODEV, LEAD * DEV_BSIZE, &mut io);
    transfer(&mut first, dev, 0, false).map_err(|_| "the first blocks do not read")?;
    let sum = crc32(0, first.bytes());
    if first.bytes()[scratch()].iter().any(|&b| b != 0) {
        return Err("the blocks after the MBR are in use");
    }

    let mut io = strategy::<Kern>;
    let mut part = LabelBuf::new(NODEV, SCRATCH.len() * DEV_BSIZE, &mut io);
    let mut io = strategy::<Kern>;
    let mut again = LabelBuf::new(NODEV, LEAD * DEV_BSIZE, &mut io);

    let bytes = part.data().iter_mut().enumerate();
    bytes.for_each(|(i, b)| *b = pattern(i));
    first.data()[scratch()].copy_from_slice(part.bytes());
    let wrote = transfer(&mut part, dev, SCRATCH.start, true);
    again.data().fill(0xa5);
    let read = transfer(&mut again, dev, 0, false);
    let same = again.bytes() == first.bytes();

    // As they were, whatever came of it.
    part.data().fill(0);
    let back = transfer(&mut part, dev, SCRATCH.start, true);
    let last = transfer(&mut again, dev, 0, false);

    if wrote.is_err() || back.is_err() {
        Err("the scratch blocks do not write")
    } else if read.is_err() || last.is_err() {
        Err("the first blocks do not read again")
    } else if !same {
        Err("what was read is not what was written")
    } else if crc32(0, again.bytes()) != sum {
        Err("the scratch blocks are not as they were")
    } else {
        Ok(sum)
    }
}

/// The check, from `main` once the disks have attached.
pub fn disk_check() {
    let failed = |why: &str| printf(format_args!("selftest: disk FAILED: {why}\n"));
    let Some(p) = main_thread() else {
        return failed("no process");
    };
    let Some((_, dev)) = parsedisk(b"sd0", RAW_PART) else {
        return failed("no sd0");
    };
    let sw = devsw::<Kern>();
    if sw
        .bdev_open(dev, FREAD | FWRITE, S_IFCHR as i32, p)
        .is_err()
    {
        return failed("sd0 does not open");
    }
    let before = evcount_named(b"vioblk0");
    let r = check_open(dev);
    let came = evcount_named(b"vioblk0") - before;
    let closed = sw.bdev_close(dev, FREAD | FWRITE, S_IFCHR as i32, Some(p));

    match r {
        Err(why) => failed(why),
        Ok(_) if came < 5 => failed("five transfers and fewer interrupts"),
        Ok(_) if closed.is_err() => failed("sd0 does not close"),
        Ok(sum) => printf(format_args!(
            "selftest: disk ok: sd0's first {LEAD} blocks have crc32 {sum:08x}, \
             {} written and read back, {came} interrupts\n",
            SCRATCH.len()
        )),
    }
}
/* </CODE> */

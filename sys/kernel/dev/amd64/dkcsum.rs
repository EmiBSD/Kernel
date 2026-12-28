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
 * Copyright (c) 1997 Niklas Hallqvist.  All rights reserved.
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

/*
 * A checksumming pseudo device used to get unique labels of each disk
 * that needs to be matched to BIOS disks.
 */
/* </LICENSES> */

/* <CODE> */
//! Which of the kernel's disks is each of the BIOS's: a disk's first blocks are read and their
//! checksum is compared with those that boot(8) made of the disks it saw ([`dkcsumattach`]). So
//! `bootdev`, a disk as the loader counts them, becomes the kernel's.
//!
//! Upstream: sys/arch/amd64/amd64/dkcsum.c @ 3ce1f3f79392
//!
//! ## Deviations
//! - A disk whose checksum the loader could not finish (`BDI_INVALID`) is matched with none
//!   (OPENBSD_BUGS 1651).
//! - A length of no block, or one whose bytes do not fit the buffer, is a bad length, however it
//!   is written (OPENBSD_BUGS 1652).
//! - The adaptor and the controller of `bootdev` go back each to its own field (OPENBSD_BUGS 1653).
//! - The `DEBUG` lines are not printed: no kernel has that option.
//!
//! ## Redesign
//! - What the loader said is one record under its lock (`base::bootinfo::BIOS_DISKS`), where the C
//!   has three globals. The match ([`Found::pick`]) is apart from the reading of a disk, for the
//!   tests; the lock is not held while a disk is read.

use sysdefs::base::errno::Errno;
use sysdefs::base::param::{DEV_BSIZE, MAXBSIZE, NODEV};
use sysdefs::base::types::{Dev, major};
use sysdefs::dev::biosvar::{BDI_INVALID, BDI_PICKED, BiosDiskinfo};
use sysdefs::dev::disklabel::{RAW_PART, diskunit, makediskdev};
use sysdefs::file::fcntl::FREAD;
use sysdefs::file::stat::S_IFCHR;
use sysdefs::proc::reboot::{b_adaptor, b_controller, b_partition, b_type, b_unit, makebootdev};

use libz::check::adler32::adler32;

use crate::assert::kpanic;
use crate::base::bootinfo::BIOS_DISKS;
use crate::dev::autoconf::alldevs_next;
use crate::dev::device::{DV_DISK, Device};
use crate::dev::disk::{LabelBuf, findblkmajor};
use crate::fs::bio::biowait;
use crate::fs::buf::{B_BUSY, B_DONE, B_ERROR, B_RAW, B_READ, B_WRITE, BufRef};
use crate::fs::spec::devsw;
use crate::fs::vops::IoBuf;
use crate::proc::{ProcGlue, Thread};

/// The major of cd(4), a boot device that has no checksum.
const CD_MAJOR: u32 = 6;

/// `dkcsumattach()`: matches the kernel's disks with the BIOS's, and makes `bootdev` one of the
/// kernel's. Nothing when boot(8) named no disk or no good length, or when it booted from a CD.
/// Called by the machine's `diskconf`, once the disks have attached.
pub fn dkcsumattach<G: ProcGlue>() {
    let (len, bootdev) = {
        let disks = BIOS_DISKS.lock();
        if disks.all().is_empty() {
            return;
        }
        (checksum_bytes(disks.cksumlen), disks.bootdev)
    };
    let Some(len) = len else { return };
    if b_type(bootdev) == CD_MAJOR {
        return;
    }

    let mut found = Found::default();
    G::with_curproc(|p| {
        // proc0's, in main.
        let Some(p) = p else { return };
        let mut io = strategy::<G>;
        let mut bp = LabelBuf::new(NODEV, len, &mut io);
        let mut next = alldevs_next(None);
        while let Some(dv) = next {
            if let Some(dev) = dev_rawpart(&dv)
                && let Some(csum) = checksum(&mut bp, len, dev, p)
            {
                found.pick(BIOS_DISKS.lock().all_mut(), bootdev, dev, csum);
            }
            next = alldevs_next(Some(&dv));
        }
    });
    BIOS_DISKS.lock().bootdev = found.bootdev(bootdev);
}

/// The bytes that `cksumlen` blocks are, when they fit the buffer.
fn checksum_bytes(cksumlen: u32) -> Option<usize> {
    let len = (cksumlen as usize).checked_mul(DEV_BSIZE)?;
    (1..=MAXBSIZE).contains(&len).then_some(len)
}

/// `dev_rawpart(dv)`: the block device of the raw partition of a disk that is summed, `None` for
/// any other device.
fn dev_rawpart(dv: &Device) -> Option<Dev> {
    if dv.class() != DV_DISK {
        return None;
    }
    raw_of(findblkmajor(dv), dv.unit() as u32)
}

/// The raw partition of the unit `unit` of a block major that is summed: wd(4)'s and sd(4)'s, the
/// disks that a BIOS has. No other is opened, or read, for this: not a CD drive, which may be empty.
fn raw_of(maj: i32, unit: u32) -> Option<Dev> {
    match maj {
        0 | 4 => Some(makediskdev(maj as u32, unit, RAW_PART)),
        _ => None,
    }
}

/// The device's strategy routine, then `biowait`.
pub(crate) fn strategy<G: ProcGlue>(t: BufRef) -> (BufRef, Result<(), Errno>) {
    let Some(r) = t.counted() else {
        kpanic(format_args!("dkcsum: a buffer outside the cache"));
    };
    devsw::<G>().bdev_strategy(IoBuf::Token(t));
    biowait(r)
}

/// The checksum of the first `len` bytes of `dev`, read into `bp`, a buffer of that size; `None`
/// when they cannot be read or the disk opened or closed. A disk that has fewer ends the transfer
/// short, with a count of its own in the buffer: the count is `len` again for the sum, as for the
/// next disk.
fn checksum<G: ProcGlue>(
    bp: &mut LabelBuf<'_>,
    len: usize,
    dev: Dev,
    p: &Thread<G>,
) -> Option<u32> {
    let sw = devsw::<G>();
    // This open operation guarantees a proper initialization of the device, for future strategy
    // calls.
    sw.bdev_open(dev, FREAD, S_IFCHR as i32, p).ok()?;

    let b = bp.buf();
    b.set_dev(dev);
    b.set_blkno(0);
    b.set_bcount(len as i64);
    // B_ERROR and b_error may have stale data.
    b.set_error(None);
    b.clr(B_READ | B_WRITE | B_DONE | B_ERROR);
    b.set(B_BUSY | B_READ | B_RAW);
    if bp.strategy().is_err() {
        let _ = sw.bdev_close(dev, 0, S_IFCHR as i32, Some(p));
        return None;
    }
    sw.bdev_close(dev, FREAD, S_IFCHR as i32, Some(p)).ok()?;
    bp.buf().set_bcount(len as i64);
    Some(adler32(0, Some(bp.bytes())))
}

/// `pribootdev` and `altbootdev`: the boot disk among the disks matched so far, 0 for none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Found {
    pri: u32,
    alt: u32,
}

impl Found {
    /// Matches the kernel's disk `dev`, whose checksum is `csum`, with the first of the BIOS's hard
    /// disks that has it and is not another's yet; notes whether that is the one of `bootdev`. The
    /// kernel can see many more disks than the BIOS: none is a normal answer.
    fn pick(&mut self, disks: &mut [BiosDiskinfo], bootdev: u32, dev: Dev, csum: u32) {
        let hit = disks.iter_mut().find(|bdi| {
            // Skip non-harddrives.
            bdi.bios_number & 0x80 != 0
                && bdi.flags & (BDI_PICKED | BDI_INVALID) == 0
                && bdi.checksum == csum
        });
        let Some(hit) = hit else { return };

        let (maj, unit) = (major(dev), diskunit(dev));
        let boot = makebootdev(
            maj,
            b_adaptor(bootdev),
            b_controller(bootdev),
            unit,
            b_partition(bootdev),
        );
        // Fixup bootdev if units match. This means that all of hd*, sd*, wd*, will be interpreted
        // the same.
        let told = hit.bsd_dev as u32;
        let same = |f: fn(u32) -> u32| f(bootdev) == f(told);
        // B_TYPE dependent hd unit counting bootblocks
        if same(b_adaptor) && same(b_controller) && same(b_type) && same(b_unit) {
            self.pri = boot;
        }
        // B_TYPE independent hd unit counting bootblocks
        if b_unit(bootdev) == hit.bios_number as u32 & 0x7f {
            self.alt = boot;
        }
        // This will overwrite /boot's guess, just so you remember.
        hit.bsd_dev = makebootdev(maj, 0, 0, unit, RAW_PART) as i32;
        hit.flags |= BDI_PICKED;
    }

    /// `bootdev`, as the kernel counts the disks; as it was when no disk is the one.
    fn bootdev(self, was: u32) -> u32 {
        [self.pri, self.alt]
            .into_iter()
            .find(|&d| d != 0)
            .unwrap_or(was)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::bootinfo::BiosDisks;
    use crate::fs::bio::biodone;
    use crate::fs::testfs::{self, TestGlue};

    /// The BIOS's hard disk `n`, which the loader calls `hd<n>` (major 0) or `sd<n>` (4).
    fn bios(n: i32, maj: u32, checksum: u32) -> BiosDiskinfo {
        BiosDiskinfo {
            bios_number: 0x80 + n,
            checksum,
            bsd_dev: makebootdev(maj, 0, 0, n as u32, RAW_PART) as i32,
            ..BiosDisks::NONE
        }
    }

    /// `sd<unit>` of the kernel.
    fn sd(unit: u32) -> Dev {
        makediskdev(4, unit, RAW_PART)
    }

    /// The boot disk that the kernel finds when its disks have the checksums of `csums`.
    fn boot(disks: &mut [BiosDiskinfo], bootdev: u32, csums: &[u32]) -> u32 {
        let mut found = Found::default();
        for (unit, &csum) in csums.iter().enumerate() {
            found.pick(disks, bootdev, sd(unit as u32), csum);
        }
        found.bootdev(bootdev)
    }

    /// The loader's first disk is the kernel's third: `bootdev`, partition kept, says so, and so
    /// does the BIOS's record.
    #[test]
    fn the_boot_disk_is_the_one_with_its_checksum() {
        let mut disks = [bios(0, 4, 0xaaaa), bios(1, 4, 0xbbbb)];
        let bootdev = makebootdev(4, 0, 0, 0, 3);
        let got = boot(&mut disks, bootdev, &[0xbbbb, 0xcccc, 0xaaaa]);
        assert_eq!(got, makebootdev(4, 0, 0, 2, 3));
        let devs = disks.map(|d| d.bsd_dev as u32);
        assert_eq!(devs[0], makebootdev(4, 0, 0, 2, RAW_PART));
        assert_eq!(devs[1], makebootdev(4, 0, 0, 0, RAW_PART));
        assert!(disks.iter().all(|d| d.flags & BDI_PICKED != 0));

        // hd0a, a loader that calls every disk so: by the BIOS's number.
        let mut disks = [bios(0, 4, 0xaaaa), bios(1, 4, 0xbbbb)];
        let got = boot(&mut disks, makebootdev(0, 0, 0, 1, 0), &[0xaaaa, 0xbbbb]);
        assert_eq!(got, makebootdev(4, 0, 0, 1, 0));
    }

    /// Of the block majors, wd(4)'s and sd(4)'s are summed, and no other (cd(4)'s is 6), nor a disk
    /// that has none (-1).
    #[test]
    fn only_wd_and_sd_are_summed() {
        for maj in -1..64 {
            let raw = matches!(maj, 0 | 4).then(|| makediskdev(maj as u32, 2, RAW_PART));
            assert_eq!(raw_of(maj, 2), raw, "{maj}");
        }
        assert_eq!(raw_of(4, 2), Some(sd(2)));
    }

    /// Two disks of one checksum are two; what is not a hard disk, or was not summed, is none, and
    /// `bootdev` stays when nothing matches.
    #[test]
    fn a_disk_is_matched_once_and_a_bad_one_never() {
        let mut disks = [bios(0, 4, 7), bios(1, 4, 7)];
        let got = boot(&mut disks, makebootdev(4, 0, 0, 1, 0), &[7, 7, 7]);
        assert_eq!(got, makebootdev(4, 0, 0, 1, 0));
        assert_eq!(disks[1].bsd_dev as u32, makebootdev(4, 0, 0, 1, RAW_PART));

        let bootdev = makebootdev(4, 0, 0, 0, 0);
        let mut floppy = [bios(0, 4, 7)];
        floppy[0].bios_number = 0;
        let mut bad = [bios(0, 4, 7)];
        bad[0].flags = BDI_INVALID;
        for disks in [&mut floppy[..], &mut bad, &mut [bios(0, 4, 8)], &mut []] {
            assert_eq!(boot(disks, bootdev, &[9, 7]), bootdev);
            assert!(disks.iter().all(|d| d.flags & BDI_PICKED == 0));
        }
        // The adaptor and the controller stay where they were.
        let odd = makebootdev(4, 1, 2, 0, 0);
        let mut disks = [bios(0, 4, 7)];
        disks[0].bsd_dev = odd as i32;
        assert_eq!(boot(&mut disks, odd, &[1, 7]), makebootdev(4, 1, 2, 1, 0));
    }

    #[test]
    fn the_length_is_one_that_the_buffer_holds() {
        for (blocks, bytes) in [
            (0, None),
            (1, Some(512)),
            (8, Some(4096)),
            (128, Some(MAXBSIZE)),
            (129, None),
            (1 << 23, None),
            (u32::MAX, None),
        ] {
            assert_eq!(checksum_bytes(blocks), bytes, "{blocks}");
        }
    }

    /// The bytes read through the device's strategy; a read that fails has no checksum, and the
    /// next disk's does not feel it.
    #[test]
    fn a_disk_s_checksum_is_of_its_first_blocks() {
        fn disk_io(mut t: BufRef) {
            assert_eq!((t.buf().blkno(), t.buf().bcount()), (0, 1024));
            if diskunit(t.buf().dev()) == 3 {
                // A disk of one block: what bounds_check_with_label does to the transfer.
                t.buf().set_bcount(512);
            }
            if diskunit(t.buf().dev()) == 1 {
                t.buf().set(B_ERROR);
                t.buf().set_error(Some(Errno::EIO));
            } else {
                t.data().fill(0x5a);
            }
            biodone(t);
        }
        let (_g, p) = testfs::test_thread_cached(1 << 20, 64);
        testfs::set_bdev_strategy(Some(disk_io));
        let mut io = strategy::<TestGlue>;
        let mut bp = LabelBuf::new(NODEV, 1024, &mut io);
        let of = |unit| makediskdev(2, unit, RAW_PART);
        let want = adler32(0, Some(&[0x5a; 1024]));
        assert_eq!(checksum(&mut bp, 1024, of(0), p), Some(want));
        assert_eq!(checksum(&mut bp, 1024, of(1), p), None);
        assert_eq!(checksum(&mut bp, 1024, of(2), p), Some(want));
        // Nor does the one after a disk that is shorter than what is asked of it.
        assert!(checksum(&mut bp, 1024, of(3), p).is_some());
        assert_eq!(checksum(&mut bp, 1024, of(2), p), Some(want));
        drop(bp);
        testfs::set_bdev_strategy(None);
    }
}
/* </TESTS> */

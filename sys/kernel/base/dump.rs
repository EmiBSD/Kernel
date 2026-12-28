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
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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

/*-
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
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
 *
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */

/*
 * Copyright (c) 2014 Patrick Wildt <patrick@blueri.se>
 * Copyright (c) 2021 Mark Kettenis <kettenis@openbsd.org>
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
//! Where a crash dump goes: the end of the dump partition, past room for a label in its first page
//! ([`dumpconf`]), and what it takes there: the headers' blocks ([`cpu_dumpsize`]) and the
//! machine's memory ([`cpu_dump_mempagecnt`]). boot(9)'s `dumpsys` writes it.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//! LZ: sys/arch/arm64/arm64/machdep.rs@e8249449d905
//!
//! ## Deviations
//! - The variables savecore(8) reads ([`DUMPMAG`], [`DUMPSIZE`], [`DUMPLO`], with `dumpdev`,
//!   `version`, `time_second` and `panicstr`) are not exported under their C names: savecore
//!   finds them with `kvm_nlist(3)`, and the image's symbols are Rust's (no file of the
//!   kernel crate may write `no_mangle`). Inherited.
//! - The partition's size and the dump's are 64-bit numbers of blocks (OPENBSD_BUGS 1650).
//!
//! ## Redesign
//! - N7.boot9 wrote `dumpconf` from arm64's C, for arm64; the two machines' are one text. What
//!   differs is the memory: `mem_clusters[]` is what amd64's start found
//!   (`base::memmap::mem_clusters`), and arm64's C never fills it, so that its dump holds no page
//!   (`cpu_dump_mempagecnt` returns 0 there).
//! - The place is arithmetic of its own ([`place`]), which the tests ask.

use core::sync::atomic::{AtomicI32, AtomicI64, Ordering};

use hal::vm::param::ptoa;
use sysdefs::base::param::{DEV_BSIZE, NODEV};
use sysdefs::base::types::Daddr;

use crate::dev::disk::DUMPDEV;
use crate::fs::spec::devsw;
use crate::proc::ProcGlue;

/// `ALIGN(sizeof(kcore_seg_t))` (`<sys/kcore.h>`: two `u_int32_t`, `c_midmag` and `c_size`,
/// aligned to the machine's `long`).
const KCORE_SEG_ALIGNED: usize = 8;

/// `sizeof(phys_ram_seg_t)` (`<sys/kcore.h>`: a `paddr_t` start and a `psize_t` size).
const PHYS_RAM_SEG_SIZE: usize = 16;

/// `dumpmag`: the magic number of a dump (needed by /sbin/savecore).
pub static DUMPMAG: u64 = 0x8fca_0101;

/// `dumpsize`: the dump's size in pages, without its headers (needed by /sbin/savecore).
pub static DUMPSIZE: AtomicI32 = AtomicI32::new(0);

/// `dumplo`: the dump's first block in the dump partition (needed by /sbin/savecore).
pub static DUMPLO: AtomicI64 = AtomicI64::new(0);

/// `mem_cluster_cnt` and the pages of `mem_clusters[]`: the memory a dump describes and holds.
fn memory() -> (usize, u64) {
    #[cfg(target_arch = "x86_64")]
    {
        let all = super::memmap::mem_clusters();
        let page = sysdefs::base::param::PAGE_SIZE as u64;
        (
            all.len(),
            all.iter().map(|r| (r.end - r.start) / page).sum(),
        )
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        (0, 0)
    }
}

/// `ctod(x)`: `x` pages in `DEV_BSIZE` disk blocks.
fn ctod(pages: u64) -> Daddr {
    (ptoa(pages as usize) / DEV_BSIZE) as Daddr
}

/// The first block of a dump of `pages` pages behind `headers` blocks, at the end of a partition
/// of `nblks`; `None` when the partition has no size, is not for dumps (-1) or is too small, room
/// for a possible label included.
fn place(nblks: Daddr, headers: Daddr, pages: u64) -> Option<Daddr> {
    if nblks <= ctod(1) {
        return None;
    }
    let dumpblks = headers.checked_add(ctod(pages))?;
    // If dump won't fit (incl. room for possible label), punt.
    (dumpblks <= nblks - ctod(1)).then(|| nblks - dumpblks)
}

/// `dumpconf()`: places the dump at the end of the dump partition, past room for a label in
/// its first page, if it fits: `dumplo` and `dumpsize` (pages, headers excluded). Called by
/// `diskconf` once the root is chosen, and by `dumpsys` while `dumpsize` is 0. Nothing when
/// there is no dump device, the partition has no size or is too small.
pub fn dumpconf<G: ProcGlue>() {
    let dumpdev = DUMPDEV.load(Ordering::Relaxed);
    if dumpdev == NODEV {
        return;
    }
    let nblks = devsw::<G>().bdev_psize(dumpdev);
    let headers = cpu_dumpsize();
    if headers < 0 {
        return;
    }
    let pages = cpu_dump_mempagecnt();
    if let Some(lo) = place(nblks, Daddr::from(headers), pages) {
        // Put dump at end of partition.
        DUMPLO.store(lo, Ordering::Relaxed);
        // dumpsize is in page units, and doesn't include headers.
        DUMPSIZE.store(pages as i32, Ordering::Relaxed);
    }
}

/// `cpu_dumpsize()`: the dump's machine-dependent headers in disk blocks: 1 when the segment
/// header and the memory clusters' descriptors fit one block, else -1.
pub fn cpu_dumpsize() -> i32 {
    let (clusters, _) = memory();
    headers(clusters)
}

/// [`cpu_dumpsize`] of a machine with `clusters` ranges of memory.
fn headers(clusters: usize) -> i32 {
    let size = KCORE_SEG_ALIGNED + (clusters * PHYS_RAM_SEG_SIZE).next_multiple_of(8);
    if size.next_multiple_of(DEV_BSIZE) != DEV_BSIZE {
        return -1;
    }
    1
}

/// `cpu_dump_mempagecnt()`: the pages of memory a dump holds: none on arm64.
pub fn cpu_dump_mempagecnt() -> u64 {
    memory().1
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testfs::{self, TestGlue};

    /// The dump's places, with the device's size.
    fn dumpconf_with(dumpdev: i32, blocks: Daddr) -> (i64, i32) {
        DUMPDEV.store(dumpdev, Ordering::Relaxed);
        DUMPLO.store(0, Ordering::Relaxed);
        DUMPSIZE.store(0, Ordering::Relaxed);
        testfs::set_psize(blocks);
        dumpconf::<TestGlue>();
        (
            DUMPLO.load(Ordering::Relaxed),
            DUMPSIZE.load(Ordering::Relaxed),
        )
    }

    /// `dumpconf` places nothing without a dump device, for a partition of no size, of one
    /// page or less, or that cannot be a dump area (-1: not swap); for 1000 blocks the one
    /// header block sits at the end (`dumplo` 999) and the dump holds no page (this host is
    /// arm64). `testfs::test_thread`'s lock is the one for `DUMPDEV`, `DUMPLO` and `DUMPSIZE`,
    /// which are the process's.
    #[test]
    fn dumpconf_places_the_header_at_the_end() {
        let (_g, _p) = testfs::test_thread();
        let dev = sysdefs::base::types::makedev(4, 17);
        assert_eq!(dumpconf_with(NODEV, 1000), (0, 0));
        assert_eq!(dumpconf_with(dev, 0), (0, 0));
        assert_eq!(dumpconf_with(dev, -1), (0, 0));
        assert_eq!(dumpconf_with(dev, ctod(1)), (0, 0));
        assert_eq!(dumpconf_with(dev, 1000), (999, 0));
        DUMPDEV.store(NODEV, Ordering::Relaxed);
    }

    /// The dump ends where the partition ends, and leaves its first page alone; the largest
    /// numbers a disk can say wrap nothing.
    #[test]
    fn a_dump_goes_at_the_end_and_leaves_the_label() {
        assert_eq!(ctod(1), 8);
        // 100 pages and a header: 801 blocks and the label's 8.
        assert_eq!(place(809, 1, 100), Some(8));
        assert_eq!(place(808, 1, 100), None);
        assert_eq!(place(1 << 20, 1, 100), Some((1 << 20) - 801));
        for nblks in [0, 8, -1, Daddr::MIN] {
            assert_eq!(place(nblks, 1, 0), None, "{nblks}");
        }
        // A swap of 2 TB and 16 GB of memory.
        assert_eq!(place(1 << 32, 1, 4 << 20), Some((1 << 32) - (32 << 20) - 1));
        assert_eq!(place(Daddr::MAX, 1, 0), Some(Daddr::MAX - 1));
    }

    /// The headers fit one block with every cluster there can be (16), and up to 31; arm64
    /// describes none.
    #[test]
    fn the_headers_are_one_block() {
        assert_eq!(cpu_dumpsize(), 1);
        assert_eq!(cpu_dump_mempagecnt(), 0);
        for (clusters, blocks) in [(0, 1), (1, 1), (16, 1), (31, 1), (32, -1)] {
            assert_eq!(headers(clusters), blocks, "{clusters}");
        }
    }
}
/* </TESTS> */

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
/* </LICENSES> */

/* <CODE> */
//! What a crash dump of amd64 holds, as savecore(8) and libkvm(3) read it: a block of headers
//! (`cpu_dump`), then the machine's memory, range after range ([`write()`], the loop of `dumpsys`).
//! Where it goes and what the console says are [`base::dump`](crate::base::dump)'s.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! The machine is going down when this runs, and the other processors may be anywhere: nothing
//! sleeps, since the disk's driver polls, and says how large the partition is by the label it has in
//! core. The bytes of a page are only read, by the disk itself or by `hal`'s copy, and never through a
//! reference of Rust's: whatever its owner was doing to it is what the dump says of it. Nothing of it
//! needs a thread on the CPU, which a panic between two threads has not.
//!
//! The headers are 512 bytes, so a disk whose sectors are larger (4096 bytes) takes no dump: its
//! driver answers `EFAULT` to their transfer, "device not ready".
//!
//! ## Deviations
//! - libkvm(3) reads the whole layout, but cannot open the dump: it finds the direct map by the names
//!   `pmap_direct_base` and `pmap_direct_end`, and the image's symbols are Rust's.
//! - The registers of who asked (`savectx(&dumppcb)`) are not kept: a debugger finds them by the
//!   name `dumppcb` (the same gap, as savecore's variables are, in
//!   [`base::dump`](crate::base::dump)).
//! - A transfer from below 4 GB ends there (OPENBSD_BUGS 1744).
//!
//! ## Redesign
//! - The loop ([`transfers`]) knows no device: which page goes to which block is arithmetic that the
//!   tests ask, and the caller writes.
//! - The headers' block is a static of the image, which is below 4 GB, where every disk reaches it:
//!   the C builds it on the stack and copies it to `dumpmem` when there is one.
//! - `dumpmem` is `hal`'s [`DumpBounce`], which alone can be written: there is no other way here to
//!   copy to a physical address.

use hal::sync::once::OnceStatic;
use hal::user::DumpBounce;
use hal::vm::pmap;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::DEV_BSIZE;
use sysdefs::base::types::{Daddr, Dev, Paddr};
use sysdefs::proc::exec::MID_AMD64;

use crate::base::dump::{DUMP_HEADERS, DUMP_RANGE, cpu_dumpsize};
use crate::base::memmap::{Range, mem_clusters};
use crate::base::prf::printf;
use crate::fs::buf::MAXPHYS;
use crate::fs::spec::devsw;
use crate::proc::ProcGlue;

/// `KCORE_MAGIC` (`<sys/kcore.h>`).
const KCORE_MAGIC: u32 = 0x8fca;
/// `CORE_CPU` (`<sys/core.h>`): the segment is the machine's.
const CORE_CPU: u32 = 1;

/// The first address that a disk may not reach.
const HIGH: u64 = 1 << 32;

/// `dumpmem_vaddr` and `dumpmem_sz`: memory below 4 GB that a dump's pages go through, on a machine
/// that has pages above. `init_x86_64` takes it out of the memory, for good.
pub static DUMPMEM: OnceStatic<&'static DumpBounce> = OnceStatic::new();

/// The headers' block, on an address of a block: the disk's controller is given it as it is, and some
/// take none that is odd or that crosses a page.
#[repr(C, align(512))]
struct Block([u8; DEV_BSIZE]);
const _: () = assert!(align_of::<Block>() == DEV_BSIZE && size_of::<Block>() == DEV_BSIZE);

/// The headers' block, as the first dump built it.
static HEADERS: OnceStatic<Block> = OnceStatic::new();

/// `cpu_dump`'s block: `kcore_seg_t`, `cpu_kcore_hdr_t` and one `phys_ram_seg_t` for each range of
/// `memory`, with the top page table at `ptdpaddr`; `None` when they do not fit.
fn headers(ptdpaddr: u64, memory: &[Range]) -> Option<[u8; DEV_BSIZE]> {
    let mut b = [0u8; DEV_BSIZE];
    // CORE_SETMAGIC(*segp, KCORE_MAGIC, MID_MACHINE, CORE_CPU): in network order.
    let midmag = CORE_CPU << 26 | MID_AMD64 << 16 | KCORE_MAGIC;
    b[..4].copy_from_slice(&midmag.to_be_bytes());
    let c_size = (DEV_BSIZE - 8) as u32;
    b[4..8].copy_from_slice(&c_size.to_le_bytes());
    b[8..16].copy_from_slice(&ptdpaddr.to_le_bytes());
    b[16..DUMP_HEADERS].copy_from_slice(&(memory.len() as u64).to_le_bytes());
    for (i, r) in memory.iter().enumerate() {
        let seg = b.get_mut(DUMP_HEADERS + i * DUMP_RANGE..)?;
        let (start, size) = seg.get_mut(..DUMP_RANGE)?.split_at_mut(DUMP_RANGE / 2);
        start.copy_from_slice(&r.start.to_le_bytes());
        size.copy_from_slice(&(r.end - r.start).to_le_bytes());
    }
    Some(b)
}

/// The loop of `dumpsys` over the memory: each page of `memory`, in its order, goes to the blocks from
/// `blkno` on, by `write(blkno, pa, len)`: `MAXPHYS` bytes at most, and above 4 GB no more than the
/// `bounce` bytes there are to go through. The megabytes that are left are counted down on the
/// console. The first error ends it.
fn transfers(
    memory: &[Range],
    mut blkno: Daddr,
    bounce: usize,
    mut write: impl FnMut(Daddr, Paddr, usize) -> Result<(), Errno>,
) -> Result<(), Errno> {
    /// `BYTES_PER_DUMP`: a multiple of the page.
    const MOST: u64 = MAXPHYS as u64;
    const MB: u64 = 1024 * 1024;

    let mut left: u64 = memory.iter().map(|r| r.end - r.start).sum();
    for r in memory {
        let mut pa = r.start;
        while pa < r.end {
            // Print out how many MBs we have left to go.
            if left % MB < MOST {
                printf(format_args!("{} ", left / MB));
            }
            let reach = if pa < HIGH { HIGH - pa } else { bounce as u64 };
            let n = (r.end - pa).min(MOST).min(reach);
            if n == 0 {
                // Nothing to go through: `init_x86_64` stops a machine that would be here.
                return Err(Errno::EFAULT);
            }
            write(blkno, Paddr::new(pa as usize), n as usize)?;
            pa += n;
            left -= n;
            blkno += (n / DEV_BSIZE as u64) as Daddr;
        }
    }
    Ok(())
}

/// The page tables that a dump's kernel addresses are read by: process 0's, which are the kernel's
/// own. The host has none.
fn kernel_cr3() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        pmap::kernel().cr3()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// Writes the dump to `dev`, from block `dumplo` on: `cpu_dump`'s headers, then the memory.
pub(super) fn write<G: ProcGlue>(dev: Dev, dumplo: Daddr) -> Result<(), Errno> {
    let (memory, sw) = (mem_clusters(), devsw::<G>());
    if HEADERS.get().is_none() {
        let _ = HEADERS.set(Block(headers(kernel_cr3(), memory).ok_or(Errno::EINVAL)?));
    }
    let Block(block) = HEADERS.get().ok_or(Errno::EINVAL)?;
    sw.bdev_dump(dev, dumplo, block.as_ptr().expose_provenance(), block.len())?;

    let bounce = DUMPMEM.get();
    let room = bounce.map_or(0, |b| b.size());
    let first = dumplo + Daddr::from(cpu_dumpsize());
    transfers(memory, first, room, |blkno, pa, len| {
        let va = match bounce {
            Some(b) if pa.as_usize() as u64 >= HIGH => b.fill(pa, len)?,
            _ => pmap::direct_map(pa).as_usize(),
        };
        sw.bdev_dump(dev, blkno, va, len)
    })
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;
    use std::vec::Vec;

    const fn range(start: u64, end: u64) -> Range {
        Range { start, end }
    }

    /// The block, byte by byte, as `<sys/kcore.h>` and `<machine/kcore.h>` lay it out: 30 ranges fit
    /// and 31 do not, which is where `cpu_dumpsize` says that there is no dump.
    #[test]
    fn the_headers_are_laid_out_as_libkvm_reads_them() {
        let memory = [range(0x1000, 0x9_f000), range(0x10_0000, 0x1_4000_0000)];
        let b = headers(0x123_4000, &memory).unwrap();
        assert_eq!(b[..4], [0x04, 0x9d, 0x8f, 0xca]);
        assert_eq!(b[4..8], 504u32.to_le_bytes());
        let words: Vec<u64> = b[8..]
            .chunks_exact(8)
            .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
            .collect();
        let want = [0x123_4000, 2, 0x1000, 0x9_e000, 0x10_0000, 0x1_3ff0_0000];
        assert_eq!(words[..6], want);
        assert!(words[6..].iter().all(|&w| w == 0));

        // Where a controller takes it: the static's, whatever else the static has.
        let _ = HEADERS.set(Block(b));
        let Block(kept) = HEADERS.get().unwrap();
        assert!(kept.as_ptr().addr().is_multiple_of(DEV_BSIZE));

        let many = [range(0x1000, 0x2000); 31];
        assert!(headers(0, &many[..30]).is_some());
        assert!(headers(0, &many).is_none());
    }

    /// Every page once, in order and to blocks that follow each other, no transfer over `MAXPHYS`
    /// nor, above 4 GB, over the bounce; none on both sides of the 4 GB.
    #[test]
    fn each_page_goes_to_its_blocks_once() {
        const PAGE: u64 = 4096;
        let memory = [
            range(PAGE, 0x9_f000),
            range(HIGH - 3 * PAGE, HIGH + 5 * PAGE),
            range(2 * HIGH, 2 * HIGH + 40 * PAGE),
        ];
        for bounce in [PAGE as usize, 3 * PAGE as usize, MAXPHYS] {
            let (mut block, mut pages) = (100, Vec::new());
            let r = transfers(&memory, block, bounce, |blkno, pa, len| {
                let (pa, len) = (pa.as_usize() as u64, len as u64);
                assert_eq!(blkno, block);
                assert!(len <= MAXPHYS as u64 && len.is_multiple_of(PAGE));
                assert!(pa + len <= HIGH || pa >= HIGH && len <= bounce as u64);
                block += (len / DEV_BSIZE as u64) as Daddr;
                pages.extend((pa..pa + len).step_by(PAGE as usize));
                Ok(())
            });
            assert_eq!(r, Ok(()));
            let all: Vec<u64> = memory
                .iter()
                .flat_map(|r| (r.start..r.end).step_by(PAGE as usize))
                .collect();
            assert_eq!(pages, all);
            assert_eq!(block, 100 + all.len() as Daddr * 8);
        }
    }

    /// The first error stops the disk; and with nothing to go through, no page above 4 GB is sent.
    #[test]
    fn an_error_ends_the_dump() {
        let mut n = 0;
        let r = transfers(&[range(0, 0x10_0000)], 1, 0, |_, _, _| {
            n += 1;
            if n == 3 { Err(Errno::EIO) } else { Ok(()) }
        });
        assert_eq!((r, n), (Err(Errno::EIO), 3));
        let high = [range(HIGH, HIGH + 0x1000)];
        let r = transfers(&high, 1, 0, |_, _, _| panic!("sent"));
        assert_eq!(r, Err(Errno::EFAULT));
    }

    /// The megabytes left, each once, from the whole to 0.
    #[test]
    fn the_console_counts_the_megabytes_down() {
        testutil::install(); // printf's double
        // A length that no other test's memory has.
        let memory = [range(0, 7003 << 20)];
        let before = [7003, 7002, 1].map(|mb| testutil::printf_count_here(&std::format!("{mb} ")));
        assert_eq!(transfers(&memory, 1, MAXPHYS, |_, _, _| Ok(())), Ok(()));
        let after = [7003, 7002, 1].map(|mb| testutil::printf_count_here(&std::format!("{mb} ")));
        assert_eq!(after[0] - before[0], 1);
        assert_eq!(after[1] - before[1], 1);
        assert!(after[2] > before[2]);
    }

    /// The numbers of the headers are the C's, read from `$OPENBSD_SRC`.
    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_magic_matches_reference() {
        use crate::reftest::{defines, int};

        let kcore = defines("sys/sys/kcore.h");
        assert_eq!(int(&kcore, "KCORE_MAGIC"), Some(KCORE_MAGIC.into()));
        let core = defines("sys/sys/core.h");
        assert_eq!(int(&core, "CORE_CPU"), Some(CORE_CPU.into()));
        let exec = defines("sys/sys/exec.h");
        assert_eq!(int(&exec, "MID_AMD64"), Some(MID_AMD64.into()));
    }
}
/* </TESTS> */

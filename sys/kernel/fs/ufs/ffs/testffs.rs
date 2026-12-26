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
//! The kernel ffs's test fixtures (host tests and benches only, `cfg(any(test, feature =
//! "doubles"))`; not an OpenBSD file): [`newfs`], the image builder (`newfs(8)`'s `mkfs.c`
//! in small: the super-block, the cylinder groups, the root directory, files in it), and
//! [`setup`], an image mounted by the kernel's `ffs_mountfs` (since N5.5b2; N5.5b1's mount
//! of its own steps and its `vget` went), its inodes made by `ffs_vget`, over a block device
//! of testfs's switch whose strategy reads and writes the image ([`disk`]).

use core::cell::{Cell, RefCell};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::DEV_BSIZE;
use sysdefs::base::types::{Daddr, Mode};
use sysdefs::fs::mount::{MNT_LOCAL, MNT_SWAPPABLE, MOUNT_FFS, UfsArgs, VB_WAIT, VB_WRITE};

use std::boxed::Box;
use std::sync::MutexGuard;
use std::vec;
use std::vec::Vec;

use hal::user::{pod_from_bytes, pod_to_bytes};

use super::ffs_subr::{ffs_clrblock, ffs_isblock, ffs_setblock};
use super::ffs_vfsops::{Ffs, ffs_init, ffs_mountfs, ffs_vget};
use super::fs::*;
use crate::fs::bio::biodone;
use crate::fs::buf::{B_ERROR, B_READ, BufRef};
use crate::fs::init::{rootvnode, set_rootvnode};
use crate::fs::mount::{
    Mount, Vfsconf, mountlist_insert_tail, vfs_busy, vfs_mount_alloc, vfs_mount_free, vfs_unbusy,
};
use crate::fs::subr::{bdevvp, vflushbuf, vget, vput, vref, vrele};
use crate::fs::syscalls::dounmount;
use crate::fs::testfs::{TestGlue, set_bdev_strategy, test_thread_cached};
use crate::fs::ufs::ufs::dinode::*;
use crate::fs::ufs::ufs::dir::{
    DIRBLKSIZ, DT_DIR, DT_REG, Direct, d_namlen, d_reclen, dirsiz, set_d_reclen,
};
use crate::fs::ufs::ufs::inode::{dinode1_at, dinode2_at, set_dinode1_at, set_dinode2_at, vtoi};
use crate::fs::ufs::ufs::testufs::TEST_DEV;
use crate::fs::vnode::{VREG, Vnode};
use crate::fs::vops::{Cred, VFS_ROOT, VFS_STATFS, vop_unlock};
use crate::proc::{ProcGlue, Thread};

/// The `int32_t` at byte `off` of `b`.
fn i32_at(b: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// `newfs`: an FFS image built in memory the way `newfs(8)` (`sbin/newfs/mkfs.c`) builds one,
/// for the tests and as a record of the on-disk layout.
pub mod newfs {
    use super::*;

    /// The geometry to build: the format, the image size, the block and fragment sizes, the
    /// fragments and inodes per cylinder group.
    #[derive(Clone, Copy, Debug)]
    pub struct Params {
        /// FFS2 (UFS2 dinodes, super-block at 64 KB) or FFS1 (super-block at 8 KB).
        pub ufs2: bool,
        /// The image's size in bytes (a multiple of `fpg * fsize` keeps every group full).
        pub size: usize,
        /// `fs_bsize`.
        pub bsize: i32,
        /// `fs_fsize`.
        pub fsize: i32,
        /// `fs_fpg`.
        pub fpg: i32,
        /// `fs_ipg` (a multiple of `INOPB`).
        pub ipg: u32,
        /// `fs_contigsumsize`: the longest cluster the summary counts, 0 for none (`newfs
        /// -a`'s `maxcontig`, capped at `FS_MAXCONTIG`).
        pub contigsumsize: i32,
    }

    /// FFS2, 4 MB: 8 KB blocks, 1 KB fragments, two cylinder groups of 512 inodes.
    pub const FFS2_4M: Params = Params {
        ufs2: true,
        size: 4 << 20,
        bsize: 8192,
        fsize: 1024,
        fpg: 2048,
        ipg: 512,
        contigsumsize: 0,
    };

    /// FFS1, 4 MB, as `makefs` builds the install ramdisks: 4 KB blocks, 512-byte fragments,
    /// two cylinder groups of 512 inodes.
    pub const FFS1_4M: Params = Params {
        ufs2: false,
        size: 4 << 20,
        bsize: 4096,
        fsize: 512,
        fpg: 4096,
        ipg: 512,
        contigsumsize: 0,
    };

    /// FFS2, 2 MB in one cylinder group: the allocator tests' image.
    pub const FFS2_1G: Params = Params {
        size: 2 << 20,
        ..FFS2_4M
    };

    /// FFS1, 2 MB in one cylinder group.
    pub const FFS1_1G: Params = Params {
        size: 2 << 20,
        ..FFS1_4M
    };

    /// FFS2, 2 MB in one cylinder group, with a cluster summary of runs up to 4 blocks.
    pub const FFS2_1G_CLUSTERS: Params = Params {
        contigsumsize: 4,
        ..FFS2_1G
    };

    /// The fixed time stamp of everything `newfs` writes.
    pub const TIME: i64 = 1_700_000_000;

    /// An image under construction: the bytes, the super-block and each cylinder group
    /// block, which [`Image::finish`] writes into the bytes (the summaries are in the bytes
    /// all along).
    pub struct Image {
        /// The disk.
        pub disk: Vec<u8>,
        /// The super-block.
        fs: Fs,
        /// Each cylinder group block (`fs_cgsize` bytes).
        cgs: Vec<Vec<u8>>,
        /// The next generation number handed out.
        gen_seed: u32,
    }

    /// A dinode of either format, as [`Image::with_dinode`] hands it.
    pub enum Din {
        /// FFS1.
        Ufs1(Ufs1Dinode),
        /// FFS2.
        Ufs2(Ufs2Dinode),
    }

    /// `ilog2`.
    fn ilog2(v: i32) -> i32 {
        31 - v.leading_zeros() as i32
    }

    /// An in-core super-block with the memory's lock, held from before it is made until after it
    /// is dropped: what the mounts hold (`UfsmntHold`) is counted for the process, and an image
    /// is made before its fixture takes that lock.
    pub struct Incore {
        /// The super-block: before the guard, so dropped under it.
        sb: Superblock,
        /// The lock.
        _mem: MutexGuard<'static, ()>,
    }

    impl core::ops::Deref for Incore {
        type Target = Superblock;

        fn deref(&self) -> &Superblock {
            &self.sb
        }
    }

    /// The in-core copy of `fs` (for the kernel's macros and map functions), made under the
    /// kernel lock as a mount makes it. The memory's lock comes before the kernel's: a test that
    /// holds the kernel's alone takes the memory's first.
    pub fn incore(fs: &Fs) -> Incore {
        let mem = crate::testutil::memory();
        crate::testutil::install();
        let _locked = crate::testutil::kernel_locked();
        let mut b = vec![0u8; size_of::<Fs>()];
        assert!(pod_to_bytes(fs, &mut b));
        Incore {
            sb: Superblock::new(&b).unwrap(),
            _mem: mem,
        }
    }

    impl Image {
        /// The super-block.
        pub fn fs(&self) -> &Fs {
            &self.fs
        }

        /// The view of cylinder group `cg`'s block.
        fn cg(&mut self, cg: u32) -> CgView<'_> {
            CgView::new(&mut self.cgs[cg as usize])
        }

        /// `fs_cs(fs, cg)` field `field` `+= d`, kept in the image's summary area.
        fn cs_add(&mut self, cg: u32, field: usize, d: i32) {
            let off = self.cs_off(cg) + field * 4;
            let v = i32_at(&self.disk, off) + d;
            self.disk[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        }

        /// The byte offset in the image of `fs_cs(fs, cg)`.
        fn cs_off(&self, cg: u32) -> usize {
            (self.fs.fs_csaddr << self.fs.fs_fsbtodb) as usize * DEV_BSIZE + cg as usize * 16
        }

        /// `mkfs` and `fsinit`: an empty file system with a root directory.
        pub fn new(p: Params) -> Self {
            let mut fs = Fs::zeroed();
            let frag = p.bsize / p.fsize;
            fs.fs_postblformat = FS_DYNAMICPOSTBLFMT;
            fs.fs_avgfilesize = AVFILESIZ;
            fs.fs_avgfpdir = AFPDIR;
            fs.fs_bsize = p.bsize;
            fs.fs_fsize = p.fsize;
            fs.fs_bmask = !(p.bsize - 1);
            fs.fs_fmask = !(p.fsize - 1);
            fs.fs_qbmask = i64::from(!fs.fs_bmask);
            fs.fs_qfmask = i64::from(!fs.fs_fmask);
            fs.fs_bshift = ilog2(p.bsize);
            fs.fs_fshift = ilog2(p.fsize);
            fs.fs_frag = frag;
            fs.fs_fragshift = ilog2(frag);
            fs.fs_fsbtodb = ilog2(p.fsize / DEV_BSIZE as i32);
            fs.fs_size = (p.size / p.fsize as usize) as i64;
            fs.fs_nspf = p.fsize / DEV_BSIZE as i32;
            fs.fs_maxcontig = p.contigsumsize.max(1);
            fs.fs_contigsumsize = p.contigsumsize;
            fs.fs_nrpos = 1;
            fs.fs_cpg = 1;
            fs.fs_inodefmt = FS_44INODEFMT;
            if p.ufs2 {
                fs.fs_sblockloc = i64::from(SBLOCK_UFS2);
                fs.fs_nindir = p.bsize / 8;
                fs.fs_inopb = (p.bsize / 256) as u32;
                fs.fs_maxsymlinklen = MAXSYMLINKLEN_UFS2 as i32;
            } else {
                fs.fs_sblockloc = i64::from(SBLOCK_UFS1);
                fs.fs_nindir = p.bsize / 4;
                fs.fs_inopb = (p.bsize / 128) as u32;
                fs.fs_maxsymlinklen = MAXSYMLINKLEN_UFS1 as i32;
                fs.fs_cgoffset = 0;
                fs.fs_cgmask = -1;
                fs.fs_ffs1_size = fs.fs_size as i32;
                fs.fs_rps = 60;
                fs.fs_interleave = 1;
            }
            let div_ceil = |x: i64, y: i64| (x + y - 1) / y;
            let roundup = |x: i64, y: i64| div_ceil(x, y) * y;
            fs.fs_sblkno = roundup(
                div_ceil(fs.fs_sblockloc + SBLOCKSIZE as i64, i64::from(p.fsize)),
                i64::from(frag),
            ) as i32;
            fs.fs_cblkno = fs.fs_sblkno
                + roundup(div_ceil(SBSIZE as i64, i64::from(p.fsize)), i64::from(frag)) as i32;
            fs.fs_iblkno = fs.fs_cblkno + frag;
            let mut maxfilesize = p.bsize as u64 * NDADDR as u64 - 1;
            let mut sizepb = p.bsize as u64;
            for _ in 0..NIADDR {
                sizepb *= fs.fs_nindir as u64;
                maxfilesize += sizepb;
            }
            fs.fs_maxfilesize = maxfilesize;
            fs.fs_fpg = p.fpg;
            fs.fs_ipg = p.ipg;
            let ncg = (fs.fs_size as usize).div_ceil(p.fpg as usize) as u32;
            fs.fs_ncg = ncg;
            if !p.ufs2 {
                fs.fs_spc = p.fpg * fs.fs_nspf;
                fs.fs_nsect = fs.fs_spc;
                fs.fs_npsect = fs.fs_spc;
                fs.fs_ncyl = ncg as i32;
            }
            fs.fs_cssize = roundup((ncg as usize * 16) as i64, i64::from(p.fsize)) as i32;
            {
                let sb = incore(&fs);
                fs.fs_cgsize = fragroundup(&sb, cgsize(&sb) as i64) as i32;
                fs.fs_dblkno = fs.fs_iblkno + (p.ipg / inopf(&sb)) as i32;
                fs.fs_csaddr = cgstart(&sb, 0) + i64::from(fs.fs_dblkno);
                fs.fs_sbsize =
                    fragroundup(&sb, size_of::<Fs>() as i64).min(SBLOCKSIZE as i64) as i32;
            }
            fs.fs_minfree = MINFREE;
            fs.fs_maxbpg = if p.ufs2 { p.bsize / 8 } else { p.bsize / 4 };
            fs.fs_optim = FS_OPTTIME;
            fs.fs_clean = 1;
            fs.fs_id = [TIME as i32, 0x0eb5_d00d];

            let csfrags = (fs.fs_cssize as usize).div_ceil(p.fsize as usize) as i64;
            let dsize = fs.fs_size
                - i64::from(fs.fs_sblkno)
                - i64::from(ncg) * i64::from(fs.fs_dblkno - fs.fs_sblkno);
            fs.fs_dsize = dsize;
            fs.fs_cstotal.cs_nbfree =
                (dsize >> fs.fs_fragshift) - div_ceil(csfrags, i64::from(frag));
            let fragnum = |x: i64| x & i64::from(frag - 1);
            fs.fs_cstotal.cs_nffree = fragnum(fs.fs_size)
                + if fragnum(csfrags) > 0 {
                    i64::from(frag) - fragnum(csfrags)
                } else {
                    0
                };
            fs.fs_cstotal.cs_nifree = i64::from(ncg * p.ipg - ROOTINO);
            fs.fs_cstotal.cs_ndir = 0;
            fs.fs_dsize = dsize - csfrags;
            fs.fs_time = TIME;
            fs.fs_magic = if p.ufs2 { FS_UFS2_MAGIC } else { FS_UFS1_MAGIC };

            let mut img = Image {
                disk: vec![0u8; p.size],
                fs,
                cgs: Vec::new(),
                gen_seed: 0x1234_5678,
            };
            for cg in 0..ncg {
                img.initcg(cg, p);
            }
            img.fsinit();
            img
        }

        /// `initcg`: initialize a cylinder group.
        fn initcg(&mut self, cg: u32, p: Params) {
            let sb = incore(&self.fs);
            let ufs2 = p.ufs2;
            let frag = self.fs.fs_frag;
            let ipg = self.fs.fs_ipg;
            let cbase = cgbase(&sb, cg);
            let dmax = (cbase + i64::from(self.fs.fs_fpg)).min(self.fs.fs_size);
            let dlower = cgsblock(&sb, cg) - cbase;
            let mut dupper = cgdmin(&sb, cg) - cbase;
            if cg == 0 {
                dupper += (self.fs.fs_cssize as usize).div_ceil(self.fs.fs_fsize as usize) as i64;
            }
            let inopb = self.fs.fs_inopb;
            let cpg = self.fs.fs_cpg;
            let ncg = self.fs.fs_ncg;
            let fpg = self.fs.fs_fpg;
            let start = size_of::<Cg>() as u32;
            let mut c = Cg {
                cg_ffs2_time: TIME,
                cg_magic: CG_MAGIC,
                cg_cgx: cg,
                cg_ffs2_niblk: ipg,
                cg_initediblk: ipg.min(2 * inopb),
                cg_ndblk: (dmax - cbase) as u32,
                ..Cg::default()
            };
            if !ufs2 {
                // Hack to maintain compatibility with old fsck.
                c.cg_ncyl = if cg == ncg - 1 { 0 } else { cpg as i16 };
                c.cg_time = TIME as i32;
                c.cg_ffs2_time = 0;
                c.cg_niblk = c.cg_ffs2_niblk as i16;
                c.cg_ffs2_niblk = 0;
                c.cg_initediblk = 0;
                c.cg_btotoff = start as i32;
                c.cg_boff = c.cg_btotoff + cpg * 4;
                c.cg_iusedoff = (c.cg_boff + cpg * 2) as u32;
            } else {
                c.cg_iusedoff = start;
            }
            c.cg_freeoff = c.cg_iusedoff + (ipg as usize).div_ceil(8) as u32;
            c.cg_nextfreeoff = c.cg_freeoff + (fpg as usize).div_ceil(8) as u32;
            let contig = self.fs.fs_contigsumsize;
            if contig > 0 {
                // mkfs: the cluster summary after the fragment map (int32_t aligned), then
                // the map of free blocks.
                c.cg_clustersumoff = (c.cg_nextfreeoff - 4).next_multiple_of(4);
                c.cg_clusteroff = c.cg_clustersumoff + (contig as u32 + 1) * 4;
                c.cg_nextfreeoff =
                    c.cg_clusteroff + ((fpg / self.fs.fs_frag) as usize).div_ceil(8) as u32;
                c.cg_nclusterblks = c.cg_ndblk / self.fs.fs_frag as u32;
            }
            c.cg_cs.cs_nifree = ipg as i32;
            let mut blk = vec![0u8; self.fs.fs_cgsize as usize];
            assert!(pod_to_bytes(&c, &mut blk));
            self.cgs.push(blk);
            let mut v = self.cg(cg);
            if cg == 0 {
                for i in 0..ROOTINO as usize {
                    setbit(v.cg_inosused(), i);
                    v.add_cg_cs_nifree(-1);
                }
            }
            let blocks_free = |v: &mut CgView<'_>, d: i64| {
                ffs_setblock(&sb, v.cg_blksfree(), d / i64::from(frag));
                if contig > 0 {
                    setbit(v.cg_clustersfree(), (d / i64::from(frag)) as usize);
                }
                v.add_cg_cs_nbfree(1);
                if !ufs2 {
                    v.add_cg_blktot(0, 1);
                    v.add_cg_blks(&sb, 0, 0, 1);
                }
            };
            if cg > 0 {
                // In cg 0, space is reserved for boot and super blocks.
                let mut d = 0;
                while d < dlower {
                    blocks_free(&mut v, d);
                    d += i64::from(frag);
                }
            }
            let r = dupper % i64::from(frag);
            if r != 0 {
                v.add_cg_frsum((i64::from(frag) - r) as usize, 1);
                let end = dupper + i64::from(frag) - r;
                while dupper < end {
                    setbit(v.cg_blksfree(), dupper as usize);
                    v.add_cg_cs_nffree(1);
                    dupper += 1;
                }
            }
            let ndblk = i64::from(v.cg_ndblk());
            let mut d = dupper;
            while d + i64::from(frag) <= ndblk {
                blocks_free(&mut v, d);
                d += i64::from(frag);
            }
            if d < ndblk {
                v.add_cg_frsum((ndblk - d) as usize, 1);
                while d < ndblk {
                    setbit(v.cg_blksfree(), d as usize);
                    v.add_cg_cs_nffree(1);
                    d += 1;
                }
            }
            // *cs = acg.cg_cs
            let cs = [
                v.cg_cs_ndir(),
                v.cg_cs_nbfree(),
                v.cg_cs_nifree(),
                v.cg_cs_nffree(),
            ];
            for (i, x) in cs.iter().enumerate() {
                self.cs_add(cg, i, *x);
            }

            // Generation numbers for the inodes newfs initialises: the first two blocks of
            // each group for FFS2 (the rest lazily, ffs_nodealloccg), all of them for FFS1.
            let n = if ufs2 { ipg.min(2 * inopb) } else { ipg };
            for i in 0..n {
                let ino = cg * ipg + i;
                let g = self.next_gen();
                self.with_dinode(ino, |d| match d {
                    Din::Ufs1(d) => d.di_gen = g,
                    Din::Ufs2(d) => d.di_gen = g as i32,
                });
            }
        }

        /// A fresh nonzero generation number.
        fn next_gen(&mut self) -> u32 {
            self.gen_seed = self
                .gen_seed
                .wrapping_mul(1_103_515_245)
                .wrapping_add(12345)
                | 1;
            self.gen_seed
        }

        /// `f` on the dinode of `ino` in the image.
        pub fn with_dinode(&mut self, ino: Ufsino, f: impl FnOnce(&mut Din)) {
            let sb = incore(&self.fs);
            let blk = fsbtodb(&sb, ino_to_fsba(&sb, ino)) as usize * DEV_BSIZE;
            let idx = ino_to_fsbo(&sb, ino);
            let bsize = self.fs.fs_bsize as usize;
            let b = &mut self.disk[blk..blk + bsize];
            if self.fs.fs_magic == FS_UFS2_MAGIC {
                let mut d = Din::Ufs2(dinode2_at(b, idx));
                f(&mut d);
                if let Din::Ufs2(d) = d {
                    set_dinode2_at(b, idx, &d);
                }
            } else {
                let mut d = Din::Ufs1(dinode1_at(b, idx));
                f(&mut d);
                if let Din::Ufs1(d) = d {
                    set_dinode1_at(b, idx, &d);
                }
            }
        }

        /// `alloc(size, mode)`: a block (or its first fragments) in cylinder group 0.
        fn alloc(&mut self, size: i32, mode: Mode) -> i64 {
            let sb = incore(&self.fs);
            let frag = self.fs.fs_frag;
            let fsize = self.fs.fs_fsize;
            let bsize = self.fs.fs_bsize;
            let ufs2 = self.fs.fs_magic == FS_UFS2_MAGIC;
            let contig = self.fs.fs_contigsumsize;
            let mut v = self.cg(0);
            let ndblk = i64::from(v.cg_ndblk());
            let mut d = 0;
            while d < ndblk {
                if ffs_isblock(&sb, v.cg_blksfree(), d / i64::from(frag)) {
                    break;
                }
                d += i64::from(frag);
            }
            assert!(d < ndblk, "newfs: cg 0 is full");
            ffs_clrblock(&sb, v.cg_blksfree(), d / i64::from(frag));
            if contig > 0 {
                clrbit(v.cg_clustersfree(), (d / i64::from(frag)) as usize);
            }
            v.add_cg_cs_nbfree(-1);
            if mode & IFMT == IFDIR {
                v.add_cg_cs_ndir(1);
            }
            if !ufs2 {
                v.add_cg_blktot(0, -1);
                v.add_cg_blks(&sb, 0, 0, -1);
            }
            let used = (size as usize).div_ceil(fsize as usize) as i32;
            if size != bsize {
                v.add_cg_cs_nffree(frag - used);
                v.add_cg_frsum((frag - used) as usize, 1);
                for i in used..frag {
                    setbit(v.cg_blksfree(), (d + i64::from(i)) as usize);
                }
            }
            self.fs.fs_cstotal.cs_nbfree -= 1;
            self.cs_add(0, 1, -1);
            if mode & IFMT == IFDIR {
                self.fs.fs_cstotal.cs_ndir += 1;
                self.cs_add(0, 0, 1);
            }
            if size != bsize {
                self.fs.fs_cstotal.cs_nffree += i64::from(frag - used);
                self.cs_add(0, 3, frag - used);
            }
            d
        }

        /// `iput`: allocate inode `ino` in the map and write its dinode.
        fn iput(&mut self, ino: Ufsino, f: impl FnOnce(&mut Din)) {
            let mut v = self.cg(0);
            v.add_cg_cs_nifree(-1);
            setbit(v.cg_inosused(), ino as usize);
            self.fs.fs_cstotal.cs_nifree -= 1;
            self.cs_add(0, 2, -1);
            let g = self.next_gen();
            self.with_dinode(ino, |d| {
                match d {
                    Din::Ufs1(d) => d.di_gen = g,
                    Din::Ufs2(d) => d.di_gen = g as i32,
                }
                f(d);
            });
        }

        /// The byte offset in the image of fragment `frag`.
        pub fn frag_off(&self, frag: i64) -> usize {
            (frag << self.fs.fs_fsbtodb) as usize * DEV_BSIZE
        }

        /// `fsinit`: the root directory (`.` and `..` in one `DIRBLKSIZ` block).
        fn fsinit(&mut self) {
            let fsize = self.fs.fs_fsize;
            let mode = IFDIR | 0o755;
            let db0 = self.alloc(fsize, mode);
            let off = self.frag_off(db0);
            let mut dot = Direct::new();
            dot.d_ino = ROOTINO;
            dot.d_type = DT_DIR;
            dot.d_namlen = 1;
            dot.d_name[0] = b'.';
            dot.d_reclen = dirsiz(1) as u16;
            dot.write_to(&mut self.disk, off);
            let mut dotdot = dot;
            dotdot.d_namlen = 2;
            dotdot.d_name[1] = b'.';
            dotdot.d_reclen = (DIRBLKSIZ - dirsiz(1)) as u16;
            dotdot.write_to(&mut self.disk, off + dirsiz(1));
            let blocks = DIRBLKSIZ.next_multiple_of(fsize as usize) / DEV_BSIZE;
            self.iput(ROOTINO, |d| match d {
                Din::Ufs1(d) => {
                    d.di_mode = mode as u16;
                    d.di_nlink = 2;
                    d.di_size = DIRBLKSIZ as u64;
                    d.di_db[0] = db0 as i32;
                    d.di_blocks = blocks as i32;
                    (d.di_atime, d.di_mtime, d.di_ctime) = (TIME as i32, TIME as i32, TIME as i32);
                }
                Din::Ufs2(d) => {
                    d.di_mode = mode as u16;
                    d.di_nlink = 2;
                    d.di_size = DIRBLKSIZ as u64;
                    d.di_db[0] = db0;
                    d.di_blocks = blocks as u64;
                    (d.di_atime, d.di_mtime, d.di_ctime) = (TIME, TIME, TIME);
                }
            });
        }

        /// A regular file `name` holding `data` in the root directory (direct blocks only;
        /// the last block is fragments when it is the file's only partial one): its inode.
        pub fn add_file(&mut self, name: &[u8], data: &[u8]) -> Ufsino {
            let bsize = self.fs.fs_bsize as usize;
            let nblk = data.len().div_ceil(bsize);
            assert!(nblk <= NDADDR, "newfs: add_file is direct blocks only");
            let ipg = self.fs.fs_ipg;
            // The next free inode of cylinder group 0.
            let mut v = self.cg(0);
            let map = v.cg_inosused();
            let Some(ino) = (0..ipg).find(|&i| !isset(map, i as usize)) else {
                std::panic!("newfs: cg 0 has no free inode");
            };
            let mut db = [0i64; NDADDR];
            let mut used = 0i64;
            for (b, chunk) in data.chunks(bsize).enumerate() {
                let size = if chunk.len() == bsize {
                    bsize as i32
                } else {
                    chunk.len().next_multiple_of(self.fs.fs_fsize as usize) as i32
                };
                db[b] = self.alloc(size, IFREG);
                used += i64::from(size);
                let off = self.frag_off(db[b]);
                self.disk[off..off + chunk.len()].copy_from_slice(chunk);
            }
            let mode = IFREG | 0o644;
            let blocks = used / DEV_BSIZE as i64;
            self.iput(ino, |d| match d {
                Din::Ufs1(d) => {
                    d.di_mode = mode as u16;
                    d.di_nlink = 1;
                    d.di_size = data.len() as u64;
                    for (i, b) in db.iter().enumerate() {
                        d.di_db[i] = *b as i32;
                    }
                    d.di_blocks = blocks as i32;
                    (d.di_atime, d.di_mtime, d.di_ctime) = (TIME as i32, TIME as i32, TIME as i32);
                }
                Din::Ufs2(d) => {
                    d.di_mode = mode as u16;
                    d.di_nlink = 1;
                    d.di_size = data.len() as u64;
                    d.di_db = db;
                    d.di_blocks = blocks as u64;
                    (d.di_atime, d.di_mtime, d.di_ctime) = (TIME, TIME, TIME);
                }
            });
            self.dir_add(name, ino, DT_REG);
            ino
        }

        /// Adds an entry to the root directory's block, splitting the last entry's space.
        fn dir_add(&mut self, name: &[u8], ino: Ufsino, dtype: u8) {
            let mut root_db0 = 0;
            self.with_dinode(ROOTINO, |d| {
                root_db0 = match d {
                    Din::Ufs1(d) => i64::from(d.di_db[0]),
                    Din::Ufs2(d) => d.di_db[0],
                }
            });
            let base = self.frag_off(root_db0);
            let blk = &mut self.disk[base..base + DIRBLKSIZ];
            let mut off = 0;
            loop {
                let reclen = usize::from(d_reclen(blk, off));
                if off + reclen >= DIRBLKSIZ {
                    break;
                }
                off += reclen;
            }
            let used = dirsiz(d_namlen(blk, off));
            let reclen = usize::from(d_reclen(blk, off));
            assert!(
                reclen - used >= dirsiz(name.len() as u8),
                "newfs: root directory full"
            );
            set_d_reclen(blk, off, used as u16);
            let mut e = Direct::new();
            e.d_ino = ino;
            e.d_type = dtype;
            e.d_namlen = name.len() as u8;
            e.d_name[..name.len()].copy_from_slice(name);
            e.d_reclen = (reclen - used) as u16;
            e.write_to(blk, off + used);
        }

        /// Writes the super-block (and its copy in each group) and the cylinder groups into
        /// the image, and returns it.
        pub fn finish(mut self) -> Vec<u8> {
            let fs = &mut self.fs;
            if fs.fs_magic == FS_UFS1_MAGIC {
                fs.fs_ffs1_time = fs.fs_time as i32;
                fs.fs_ffs1_dsize = fs.fs_dsize as i32;
                fs.fs_ffs1_csaddr = fs.fs_csaddr as i32;
                fs.fs_ffs1_cstotal = Csum {
                    cs_ndir: fs.fs_cstotal.cs_ndir as i32,
                    cs_nbfree: fs.fs_cstotal.cs_nbfree as i32,
                    cs_nifree: fs.fs_cstotal.cs_nifree as i32,
                    cs_nffree: fs.fs_cstotal.cs_nffree as i32,
                };
            }
            // The cluster summaries from the final maps (mkfs counts them at initcg's end;
            // its later allocations, the root directory's, leave them as they were).
            let contig = self.fs.fs_contigsumsize;
            if contig > 0 {
                for cg in 0..self.fs.fs_ncg {
                    let mut v = self.cg(cg);
                    let n = v.cg_nclusterblks() as usize;
                    let mut run = 0;
                    for i in 0..=n {
                        if i < n && isset(v.cg_clustersfree(), i) {
                            run += 1;
                        } else if run > 0 {
                            v.add_cg_clustersum(run.min(contig as usize), 1);
                            run = 0;
                        }
                    }
                }
            }
            let sb = incore(&self.fs);
            let mut sbb = vec![0u8; SBLOCKSIZE];
            assert!(pod_to_bytes(&self.fs, &mut sbb));
            let loc = self.fs.fs_sblockloc as usize;
            self.disk[loc..loc + SBLOCKSIZE].copy_from_slice(&sbb);
            for cg in 0..self.fs.fs_ncg {
                let sboff = self.frag_off(cgsblock(&sb, cg));
                let cgoff = self.frag_off(cgtod(&sb, cg));
                self.disk[sboff..sboff + SBLOCKSIZE].copy_from_slice(&sbb);
                let blk = &self.cgs[cg as usize];
                self.disk[cgoff..cgoff + blk.len()].copy_from_slice(blk);
            }
            self.disk
        }
    }

    /// The super-block of an image (at the format's offset).
    pub fn super_block(disk: &[u8], ufs2: bool) -> Fs {
        let loc = if ufs2 { SBLOCK_UFS2 } else { SBLOCK_UFS1 } as usize;
        match pod_from_bytes(&disk[loc..]) {
            Some(fs) => fs,
            None => std::panic!("newfs: no super-block at {loc}"),
        }
    }

    /// `fsck`'s counter check: the counters of each cylinder group against its maps, the
    /// summaries `sums(cg)` (`cs_ndir`, `cs_nbfree`, `cs_nifree`, `cs_nffree`) against them,
    /// and their sum against `totals` (the same order). Panics on a mismatch.
    pub fn check_with(disk: &[u8], fs: &Fs, sums: impl Fn(u32) -> [i32; 4], totals: [i64; 4]) {
        let sb = incore(fs);
        let frag = fs.fs_frag;
        let (mut tb, mut tf, mut ti, mut td) = (0i64, 0i64, 0i64, 0i64);
        for cg in 0..fs.fs_ncg {
            let off = fsbtodb(&sb, cgtod(&sb, cg)) as usize * DEV_BSIZE;
            let mut blk = disk[off..off + fs.fs_cgsize as usize].to_vec();
            let mut v = CgView::new(&mut blk);
            assert_eq!(v.cg_magic(), CG_MAGIC, "cg {cg} magic");
            let ndblk = i64::from(v.cg_ndblk());
            let (mut nb, mut nf) = (0, 0);
            let mut d = 0;
            while d < ndblk {
                let free = v.cg_blksfree();
                if ffs_isblock(&sb, free, d / i64::from(frag)) {
                    nb += 1;
                } else {
                    nf += (0..i64::from(frag))
                        .filter(|&i| d + i < ndblk && isset(free, (d + i) as usize))
                        .count() as i32;
                }
                d += i64::from(frag);
            }
            let used = v.cg_inosused();
            let ni = (0..fs.fs_ipg).filter(|&i| !isset(used, i as usize)).count() as i32;
            let nd = v.cg_cs_ndir();
            if fs.fs_contigsumsize > 0 {
                // The cluster summary against the cluster map's runs.
                let contig = fs.fs_contigsumsize as usize;
                let n = v.cg_nclusterblks() as usize;
                let mut want = [0i32; FS_MAXCONTIG + 1];
                let mut run = 0;
                for i in 0..=n {
                    if i < n && isset(v.cg_clustersfree(), i) {
                        run += 1;
                    } else if run > 0 {
                        want[run.min(contig)] += 1;
                        run = 0;
                    }
                }
                for (k, w) in want.iter().enumerate().take(contig + 1).skip(1) {
                    assert_eq!(v.cg_clustersum(k), *w, "cg {cg} clustersum[{k}]");
                }
            }
            assert_eq!(v.cg_cs_nbfree(), nb, "cg {cg} nbfree");
            assert_eq!(v.cg_cs_nffree(), nf, "cg {cg} nffree");
            assert_eq!(v.cg_cs_nifree(), ni, "cg {cg} nifree");
            assert_eq!(sums(cg), [nd, nb, ni, nf], "cg {cg} summary");
            tb += i64::from(nb);
            tf += i64::from(nf);
            ti += i64::from(ni);
            td += i64::from(nd);
        }
        assert_eq!(totals, [td, tb, ti, tf], "totals");
    }

    /// [`check_with`] over the image's own summaries and super-block (a `newfs` image, or
    /// one an unmount wrote back).
    pub fn check(disk: &[u8], ufs2: bool) {
        let fs = super_block(disk, ufs2);
        let cs_off = (fs.fs_csaddr << fs.fs_fsbtodb) as usize * DEV_BSIZE;
        let sums = |cg: u32| {
            core::array::from_fn(|k| {
                let o = cs_off + cg as usize * 16 + k * 4;
                i32_at(disk, o)
            })
        };
        let t = fs.fs_cstotal;
        check_with(
            disk,
            &fs,
            sums,
            [t.cs_ndir, t.cs_nbfree, t.cs_nifree, t.cs_nffree],
        );
    }
}

std::thread_local! {
    /// The disk's bytes.
    static DISK: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    /// The mount's device vnode.
    static DEVVP: Cell<Option<&'static Vnode<TestGlue>>> = const { Cell::new(None) };
    /// The disk block (`b_blkno`, in `DEV_BSIZE` units) whose transfers fail ([`fail_block`]).
    static FAIL_BLKNO: Cell<Option<Daddr>> = const { Cell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    /// What the next truncate answers instead of its work ([`fail_truncate`]), or, `None`, that
    /// it finds the file system damaged ([`damage_truncate`]).
    static TRUNCATE: Cell<Option<Option<Errno>>> = const { Cell::new(None) };
}

/// The fixture's configuration entry: the kernel's ffs as `vfsconflist[]` has it (`"ffs"`,
/// type 1, `struct ufs_args`).
pub static TEST_FFS_CONF: Vfsconf<TestGlue> = Vfsconf::new(
    &Ffs::<TestGlue>::VFS,
    MOUNT_FFS,
    1,
    MNT_LOCAL | MNT_SWAPPABLE,
    UfsArgs::SIZE,
);

/// The disk's bytes as they are now (the cache's delayed writes not included: [`sync`]).
pub fn disk() -> Vec<u8> {
    DISK.with(|d| d.borrow().clone())
}

/// The disk's bytes replaced by `image` (a test that changes the image under a mount, as
/// `fsck` does before `mount -u -o reload`).
pub fn set_disk(image: Vec<u8>) {
    DISK.with(|d| *d.borrow_mut() = image);
}

/// The mount's device vnode.
pub fn devvp() -> &'static Vnode<TestGlue> {
    match DEVVP.with(Cell::get) {
        Some(vp) => vp,
        None => std::panic!("testffs: not mounted"),
    }
}

/// The device's reference a mount keeps, which `namei` takes for `mount(2)` and the unmount
/// gives back: [`attach`]'s for the first mount, taken here (`vget`: the vnode may be on the
/// free list) when an unmount has given that one back.
pub fn hold_devvp() -> &'static Vnode<TestGlue> {
    let vp = devvp();
    if vp.usecount() == 0
        && let Err(e) = vget(vp, 0)
    {
        std::panic!("testffs: the device vnode: {e:?}");
    }
    vp
}

/// Writes the delayed writes of `vps` (files whose indirect blocks are in their own
/// buffers) and of the device out to the disk.
pub fn sync(vps: &[&'static Vnode<TestGlue>]) {
    for vp in vps {
        vflushbuf(vp, true);
    }
    vflushbuf(devvp(), true);
}

/// A test thread over fresh VFS tables with page memory and a buffer cache, and `image`
/// mounted read-write by the kernel's `ffs_mountfs` (not on the mount list): the guard of
/// the kernel's memory, the thread, the mount.
pub fn setup(
    image: Vec<u8>,
) -> (
    MutexGuard<'static, ()>,
    &'static Thread<TestGlue>,
    &'static Mount<TestGlue>,
) {
    let (g, p) = attach(image);
    let mp = mount(p, 0).unwrap_or_else(|e| std::panic!("testffs: ffs_mountfs: {e:?}"));
    (g, p, mp)
}

/// A test thread over fresh VFS tables with page memory and a buffer cache, its `uiomove`
/// copying kernel iovecs, `ffs_init` run (the pools, the UFS layer), and `image` as the disk
/// of testfs's block device [`TEST_DEV`]: nothing mounted yet ([`mount`]).
pub fn attach(image: Vec<u8>) -> (MutexGuard<'static, ()>, &'static Thread<TestGlue>) {
    let (g, p) = test_thread_cached(1 << 22, 192);
    // The UFS layer reads directories into kernel buffers (`ufs_dirempty`, `ufs_readlink`):
    // the test glue's uiomove copies those bytes too.
    crate::testutil::set_copy_kernel(true);
    if let Err(e) = ffs_init(&TEST_FFS_CONF) {
        std::panic!("testffs: ffs_init: {e:?}");
    }
    DISK.with(|d| *d.borrow_mut() = image);
    fail_block(None);
    let devvp = match bdevvp::<TestGlue>(TEST_DEV) {
        Ok(Some(vp)) => vp,
        Ok(None) => std::panic!("testffs: no device vnode"),
        Err(e) => std::panic!("testffs: no device vnode: {e:?}"),
    };
    set_bdev_strategy(Some(disk_strategy));
    DEVVP.with(|c| c.set(Some(devvp)));
    (g, p)
}

/// A new mount of the disk for the configuration `conf` with the flags `flags`
/// (`MNT_RDONLY`, `MNT_FORCE`, ...), `onname` in its `f_mntonname`, as the file system's
/// `mount` makes one: `mountfs` on the device vnode, the statistics (`VFS_STATFS`), the mount
/// unbusied, not on the mount list; `Err` freed the mount. The device's reference is
/// [`hold_devvp`]'s, which a refused mount leaves for the next. The one body of the ffs, ext2fs
/// and msdosfs fixtures' mounts ([`mount`], `testext2fs::try_mount`,
/// `testmsdosfs::try_mount`).
pub fn mount_conf(
    p: &Thread<TestGlue>,
    conf: &'static Vfsconf<TestGlue>,
    onname: &[u8],
    flags: i32,
    mountfs: impl FnOnce(&'static Vnode<TestGlue>, &'static Mount<TestGlue>) -> Result<(), Errno>,
) -> Result<&'static Mount<TestGlue>, Errno> {
    let mp = vfs_mount_alloc(None, conf);
    mp.set_flag(mp.flag() | flags);
    mp.with_stat(|sp| sp.f_mntonname[..onname.len()].copy_from_slice(onname));
    let r = mountfs(hold_devvp(), mp);
    if r.is_ok() {
        let mut st = mp.stat();
        let _ = VFS_STATFS(mp, &mut st, p);
        mp.with_stat(|sp| *sp = st);
    }
    vfs_unbusy(mp);
    match r {
        Ok(()) => Ok(mp),
        Err(e) => {
            vfs_mount_free(mp);
            Err(e)
        }
    }
}

/// `f(p)` by the test's thread (the glue's `curproc`): the mount it makes; `panic` on an
/// error, naming `what` (the ext2fs and msdosfs fixtures' `mount`).
pub fn mount_by_curproc(
    what: &str,
    f: impl FnOnce(&Thread<TestGlue>) -> Result<&'static Mount<TestGlue>, Errno>,
) -> &'static Mount<TestGlue> {
    let r = TestGlue::with_curproc(|p| match p {
        Some(p) => f(p),
        None => std::panic!("{what}: no curproc"),
    });
    match r {
        Ok(mp) => mp,
        Err(e) => std::panic!("{what}: {e:?}"),
    }
}

/// `mp`, a mount of [`mount_conf`], made the root as `main` mounts it: the mount list, the
/// root vnode (`VFS_ROOT`) and the thread's current directory (testfs's root, which
/// [`attach`]'s thread started with, released). [`unmount_root`] undoes it. The one body of
/// the ffs, ext2fs and msdosfs fixtures' `mount_root`.
pub fn make_root(p: &'static Thread<TestGlue>, mp: &'static Mount<TestGlue>) {
    mountlist_insert_tail(mp);
    let vp = match VFS_ROOT(mp) {
        Ok(vp) => vp,
        Err(e) => std::panic!("testffs: no root: {e:?}"),
    };
    if let Some(old) = rootvnode::<TestGlue>() {
        vrele(old);
    }
    set_rootvnode(Some(vp));
    vref(vp);
    if let Some(old) = p.fd().replace_cdir(Some(vp)) {
        vrele(old);
    }
    let _ = vop_unlock(vp);
}

/// A new mount of the disk with the flags `flags` (`MNT_RDONLY`, `MNT_FORCE`), as
/// `ffs_mount` makes one: `ffs_mountfs` on the device vnode, the statistics (`VFS_STATFS`),
/// the mount unbusied ([`mount_conf`]).
pub fn mount(p: &'static Thread<TestGlue>, flags: i32) -> Result<&'static Mount<TestGlue>, Errno> {
    mount_conf(p, &TEST_FFS_CONF, b"/ffs", flags, |devvp, mp| {
        ffs_mountfs(devvp, mp, p)
    })
}

/// A new mount of the disk at `/`, as `main` mounts the root: [`mount`], then [`make_root`].
pub fn mount_root(p: &'static Thread<TestGlue>, flags: i32) -> &'static Mount<TestGlue> {
    let mp = mount(p, flags).unwrap_or_else(|e| std::panic!("testffs: ffs_mountfs: {e:?}"));
    make_root(p, mp);
    mp
}

/// [`mount_root`] undone: the current directory and the root vnode released, then
/// `dounmount` (`unmount(2)`'s path: `VFS_UNMOUNT`, the mount list, the mount freed).
pub fn unmount_root(p: &'static Thread<TestGlue>, mp: &'static Mount<TestGlue>) {
    if let Some(cdir) = p.fd().replace_cdir(None) {
        vrele(cdir);
    }
    if let Some(vp) = rootvnode::<TestGlue>() {
        set_rootvnode::<TestGlue>(None);
        vrele(vp);
    }
    if let Err(e) = vfs_busy(mp, VB_WRITE | VB_WAIT) {
        std::panic!("testffs: vfs_busy: {e:?}");
    }
    if let Err(e) = dounmount(mp, 0, p) {
        std::panic!("testffs: dounmount: {e:?}");
    }
}

/// The root vnode of `mp`, locked and referenced (`vput` it): `VFS_ROOT`.
pub fn root(mp: &'static Mount<TestGlue>) -> &'static Vnode<TestGlue> {
    match ffs_vget(mp, u64::from(ROOTINO)) {
        Ok(vp) => vp,
        Err(e) => std::panic!("testffs: no root: {e:?}"),
    }
}

/// The next truncate of an inode fails with `e` and does nothing, as when an indirect block cannot
/// be read.
#[cfg(test)]
pub fn fail_truncate(e: Errno) {
    TRUNCATE.set(Some(Some(e)));
}

/// The next truncate of an inode finds the file system damaged, and does nothing more.
#[cfg(test)]
pub fn damage_truncate() {
    TRUNCATE.set(Some(None));
}

/// The error of [`fail_truncate`] or [`damage_truncate`], once, for the truncate of `ip`.
#[cfg(test)]
pub(in crate::fs::ufs) fn truncate_fails<G: ProcGlue>(
    ip: &crate::fs::ufs::ufs::inode::Inode<G>,
) -> Result<(), Errno> {
    match TRUNCATE.take() {
        None => Ok(()),
        Some(Some(e)) => Err(e),
        Some(None) => Err(crate::fs::ufs::ufs::ufsmount::ufs_contradiction(
            ip,
            format_args!("a test's"),
        )),
    }
}

/// From now on every read and write of the disk block `blkno` answers `EIO` and does nothing;
/// `None`: no block's.
pub fn fail_block(blkno: Option<Daddr>) {
    FAIL_BLKNO.with(|c| c.set(blkno));
}

/// The disk's `d_strategy`: the buffer's bytes in or out of the image at `b_blkno`, or `B_ERROR`
/// and `EIO` for [`fail_block`]'s, then `biodone`.
pub fn disk_strategy(mut t: BufRef) {
    transfer(&mut t);
    biodone(t);
}

/// The disk's strategy as the label code calls it (`crate::dev::disk::Strat`): the transfer,
/// and the buffer back with its error.
#[cfg(all(test, any(feature = "cd9660", feature = "udf")))]
pub(crate) fn disk_io(mut t: BufRef) -> (BufRef, Result<(), Errno>) {
    transfer(&mut t);
    let r = if t.buf().isset(B_ERROR) {
        Err(t.buf().error().unwrap_or(Errno::EIO))
    } else {
        Ok(())
    };
    (t, r)
}

/// The buffer's bytes in or out of the image at `b_blkno`, or its error.
fn transfer(t: &mut BufRef) {
    if FAIL_BLKNO.with(Cell::get) == Some(t.buf().blkno()) {
        t.buf().set_error(Some(Errno::EIO));
        t.buf().set(B_ERROR);
        return;
    }
    // The disk's end, as `bounds_check_with_label` has it.
    let blkno = t.buf().blkno();
    let blocks = DISK.with(|d| d.borrow().len() / DEV_BSIZE) as Daddr;
    if !(0..blocks).contains(&blkno) {
        if blkno != blocks {
            t.buf().set_error(Some(Errno::EINVAL));
            t.buf().set(B_ERROR);
        }
        t.buf().set_resid(t.buf().bcount() as usize);
        return;
    }
    let left = (blocks - blkno) * DEV_BSIZE as i64;
    if t.buf().bcount() > left {
        t.buf().set_bcount(left);
    }
    {
        let at = t.buf().blkno() as usize * DEV_BSIZE;
        let n = t.buf().bcount() as usize;
        if t.buf().isset(B_READ) {
            let data = t.data();
            DISK.with(|d| data[..n].copy_from_slice(&d.borrow()[at..at + n]));
        } else {
            let b = t.bytes()[..n].to_vec();
            DISK.with(|d| d.borrow_mut()[at..at + n].copy_from_slice(&b));
        }
    }
}

/// Crafted disks (docs/OPENBSD_BUGS.md, row 1046): a file system with one number of its
/// structures changed is mounted and used through the system calls, which may all fail and
/// must not panic. The tests of ffs, ext2fs, msdosfs, cd9660, udf and the block device share it.
#[cfg(test)]
pub mod crafted {
    use core::mem::offset_of;
    use core::pin::Pin;
    use core::sync::atomic::Ordering;
    use std::string::{String, ToString};
    use std::sync::{Mutex, PoisonError};
    use std::{assert_eq, eprintln, format, println};

    use sysdefs::file::fcntl::{O_CREAT, O_RDONLY, O_RDWR};
    use sysdefs::file::stat::Stat;
    use sysdefs::fs::mount::{MNT_DOOMED, MNT_FORCE, MNT_LAZY, MNT_RDONLY, MNT_UPDATE};
    use sysdefs::vm::mman::{PROT_READ, PROT_WRITE};

    use hal::sync::sleep::INFSLP;
    use hal::user::UserPtr;

    use super::*;
    use crate::file::descrip::{sys_close, sys_pread, sys_pwrite, sys_read, sys_write};
    use crate::file::uio::Uio;
    use crate::fs::bio::{BCSTATS, bread, brelse};
    use crate::fs::lookup::{namei, ndinit};
    use crate::fs::namei::{FOLLOW, LOCKLEAF, LOOKUP, NOFOLLOW, NiDirp};
    use crate::fs::subr::{vattr_null, vfs_stall, vinvalbuf, vput};
    use crate::fs::sync::vfs_allocate_syncvnode;
    use crate::fs::syscalls::{
        sys_fsync, sys_getdents, sys_link, sys_mkdir, sys_mount, sys_open, sys_readlink,
        sys_rename, sys_rmdir, sys_stat, sys_symlink, sys_sync, sys_truncate, sys_unlink,
    };
    use crate::fs::testfs::{UBUF, UBUF_LEN, up};
    use crate::fs::ufs::ufs::ufs_lookup::DIRCHK;
    use crate::fs::vnode::{LK_EXCLUSIVE, LK_RETRY, V_SAVE, VLNK, Vattr, vn_lock};
    use crate::fs::vops::{VFS_SYNC, vop_read, vop_setattr};
    use crate::vm::vnode::tests::{gone, store};
    use crate::vm::vnode::{uvn_attach, uvn_init};
    use sysdefs::file::uio::Iovec;
    use sysdefs::time::_time::Timespec;

    /// The file system the disks are of.
    #[derive(Clone, Copy)]
    pub struct Kind {
        /// The fixture's `attach`.
        pub attach: fn(Vec<u8>) -> (MutexGuard<'static, ()>, &'static Thread<TestGlue>),
        /// The fixture's mount, with these flags.
        pub mount: fn(&'static Thread<TestGlue>, i32) -> Result<&'static Mount<TestGlue>, Errno>,
    }

    /// A change of the disk: its name, and the bytes at an offset. No bytes: the disk ends
    /// there, from before its mount and, again, from just after it.
    pub struct Edit {
        /// What it changes, to what.
        pub what: String,
        /// Where.
        pub at: usize,
        /// The bytes there.
        pub bytes: Vec<u8>,
    }

    /// The lengths of the symbolic links [`prepare`] makes: in the inode of both FFS formats,
    /// of FFS2 alone, of none.
    const LINKS: [usize; 5] = [5, 59, 61, 119, 200];

    /// The symbolic link of `n` bytes.
    fn link(n: usize) -> String {
        format!("/link{n}")
    }

    /// The clock set to 2023, under its tests' lock, which is taken before the memory's: ext2fs
    /// marks a deleted inode by the time, and the epoch is no mark.
    pub fn clock() -> MutexGuard<'static, ()> {
        let g = crate::time::tc::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        crate::testutil::install();
        crate::time::tc::tc_setrealtimeclock(&Timespec::new(1_700_000_000, 0));
        g
    }

    /// `img` with what the edits' uses look at: symbolic links, a directory with a file, a
    /// file that has an indirect block.
    pub fn prepare(kind: Kind, img: Vec<u8>) -> Vec<u8> {
        let _clock = clock();
        let (_g, p) = (kind.attach)(img);
        let mp = match (kind.mount)(p, 0) {
            Ok(mp) => mp,
            Err(e) => std::panic!("prepare: {e:?}"),
        };
        make_root(p, mp);
        for n in LINKS {
            let to = "x".repeat(n);
            sys_symlink(p, up(0, to.as_bytes()), up(1, link(n).as_bytes())).unwrap();
        }
        sys_mkdir(p, up(0, b"/dir"), 0o755).unwrap();
        write(p, b"/dir/old", 100).unwrap();
        write(p, b"/old", 60_000).unwrap();
        for at in FAR {
            write_at(p, b"/old", at, 700).unwrap();
        }
        sys_sync(p).unwrap();
        unmount_root(p, mp);
        disk()
    }

    /// At most 64 buffers of the file at `name`.
    fn read(p: &Thread<TestGlue>, name: &[u8]) -> Result<(), Errno> {
        let fd = sys_open(p, up(0, name), O_RDONLY, 0)?;
        for _ in 0..64 {
            if !sys_read(p, fd, UBUF, UBUF_LEN).is_ok_and(|n| n > 0) {
                break;
            }
        }
        sys_close(p, fd)
    }

    /// Where `/old` has a piece behind one indirect block and one behind two, whatever the
    /// size of the blocks.
    const FAR: [i64; 2] = [250_000, 90_000_000];

    /// `len` bytes written at `at` of the file at `name`.
    fn write_at(p: &Thread<TestGlue>, name: &[u8], at: i64, len: usize) -> Result<(), Errno> {
        let fd = sys_open(p, up(0, name), O_RDWR, 0)?;
        let r = sys_pwrite(p, fd, UBUF, len, at).map(|_| ());
        let _ = sys_fsync(p, fd);
        let _ = sys_close(p, fd);
        r
    }

    /// `len` bytes read at `at` of the file at `name`.
    fn read_at(p: &Thread<TestGlue>, name: &[u8], at: i64, len: usize) -> Result<(), Errno> {
        let fd = sys_open(p, up(0, name), O_RDONLY, 0)?;
        let r = sys_pread(p, fd, UBUF, len, at).map(|_| ());
        let _ = sys_close(p, fd);
        r
    }

    /// At most 64 buffers of the directory at `name`.
    fn list(p: &Thread<TestGlue>, name: &[u8]) -> Result<(), Errno> {
        let fd = sys_open(p, up(0, name), O_RDONLY, 0)?;
        for _ in 0..64 {
            if !sys_getdents(p, fd, UBUF, UBUF_LEN).is_ok_and(|n| n > 0) {
                break;
            }
        }
        sys_close(p, fd)
    }

    /// `len` bytes written at the start of the file at `name`, made if there is none.
    fn write(p: &Thread<TestGlue>, name: &[u8], len: usize) -> Result<(), Errno> {
        let fd = sys_open(p, up(0, name), O_RDWR | O_CREAT, 0o644)?;
        let mut left = len;
        let mut r = Ok(());
        while left > 0 {
            let n = left.min(UBUF_LEN);
            r = sys_write(p, fd, UBUF, n).map(|_| ());
            if r.is_err() {
                break;
            }
            left -= n;
        }
        let _ = sys_fsync(p, fd);
        let _ = sys_close(p, fd);
        r
    }

    /// Looks up, lists, reads, creates, writes, renames, cuts and frees: every result is as
    /// good as another.
    fn use_it(p: &'static Thread<TestGlue>, files: &[&[u8]]) {
        let _ = list(p, b"/");
        let _ = list(p, b"/dir");
        for f in files {
            let _ = read(p, f);
        }
        let _ = read(p, b"/dir/old");
        let _ = read(p, b"/old");
        for n in LINKS {
            let _ = sys_readlink(p, up(0, link(n).as_bytes()), UBUF, 256);
        }
        let _ = write(p, b"/new", 20_000);
        let _ = write(p, b"/dir/new", 700);
        let _ = write(p, b"/old", 3000);
        for at in FAR {
            // Some of a block that is there, and one that is not.
            let _ = write_at(p, b"/old", at + 100, 100);
            let _ = write_at(p, b"/old", at + 65_536, 100);
            let _ = read_at(p, b"/old", at, 700);
        }
        for n in LINKS {
            let _ = sys_symlink(p, up(0, "y".repeat(n).as_bytes()), up(1, b"/dir/link"));
            let _ = sys_readlink(p, up(0, b"/dir/link"), UBUF, 256);
            let _ = sys_unlink(p, up(0, b"/dir/link"));
            let _ = sys_unlink(p, up(0, link(n).as_bytes()));
        }
        let _ = sys_mkdir(p, up(0, b"/dir/sub"), 0o755);
        let _ = sys_mkdir(p, up(0, b"/top"), 0o755);
        let _ = sys_rename(p, up(0, b"/new"), up(1, b"/dir/sub/new"));
        let _ = sys_truncate(Pin::static_ref(p), up(0, b"/old"), 1500);
        let _ = sys_unlink(p, up(0, b"/dir/sub/new"));
        let _ = sys_rmdir(p, up(0, b"/dir/sub"));
        for f in files {
            let _ = sys_unlink(p, up(0, f));
        }
        let _ = sys_unlink(p, up(0, b"/old"));
        let _ = sys_sync(p);
    }

    /// What a mounted file system is used for.
    type Use<'a> = &'a (dyn Fn(&'static Thread<TestGlue>) + Sync);

    /// The disk mounted with the flags `flags`, used and unmounted by force; the mount's
    /// error. `mounted` runs once it is mounted.
    fn mount_and_use(
        kind: Kind,
        p: &'static Thread<TestGlue>,
        flags: i32,
        uses: Use<'_>,
        mounted: &dyn Fn(),
    ) -> Result<(), Errno> {
        let mp = (kind.mount)(p, flags)?;
        mounted();
        // Twice: a root of no name is freed when its first user lets go of it.
        let root = VFS_ROOT(mp).map(vput).and(VFS_ROOT(mp).map(vput));
        if root.is_ok() {
            make_root(p, mp);
            uses(p);
            if let Some(cdir) = p.fd().replace_cdir(None) {
                vrele(cdir);
            }
            if let Some(vp) = rootvnode::<TestGlue>() {
                set_rootvnode::<TestGlue>(None);
                vrele(vp);
            }
        } else {
            mountlist_insert_tail(mp);
        }
        vfs_busy(mp, VB_WRITE | VB_WAIT).unwrap();
        // What a disk that lost its end cannot take is lost with it (`MNT_DOOMED`).
        let _ = dounmount(mp, MNT_FORCE | MNT_DOOMED, p);
        root
    }

    /// `then` over `disk` mounted read-write; the disk after the unmount, which is not forced.
    pub fn with_mounted(
        kind: Kind,
        disk: Vec<u8>,
        then: &dyn Fn(&'static Thread<TestGlue>, &'static Mount<TestGlue>),
    ) -> Vec<u8> {
        let _clock = clock();
        let (_g, p) = (kind.attach)(disk);
        let mp = (kind.mount)(p, 0).unwrap();
        make_root(p, mp);
        then(p, mp);
        sys_sync(p).unwrap();
        unmount_root(p, mp);
        super::disk()
    }

    /// A `mount -urf` of `disk`, whose maps say that a block of `/old` is free, finds it: the
    /// disk after that and an unmount.
    pub fn damage_going_down(kind: Kind, disk: Vec<u8>) -> Vec<u8> {
        with_mounted(kind, disk, &|p, mp| {
            let fd = sys_open(p, up(0, b"/old"), O_RDWR, 0).unwrap();
            sys_unlink(p, up(0, b"/old")).unwrap();
            assert_eq!(update(p, mp, MNT_RDONLY), Err(Errno::EBUSY));
            assert!(!mp.is_damaged());
            assert_eq!(update(p, mp, MNT_RDONLY | MNT_FORCE), Ok(()));
            assert_eq!(update(p, mp, 0), Err(Errno::EROFS));
            sys_close(p, fd).unwrap();
        })
    }

    /// The inode, links and size of the file at `name`.
    fn stat_of(p: &Thread<TestGlue>, name: &str) -> Result<(u64, u32, i64), Errno> {
        sys_stat(p, up(0, name.as_bytes()), UserPtr::new(UBUF))?;
        let mut st = [0u8; size_of::<Stat>()];
        UserPtr::<u8>::new(UBUF).copyin_slice(&mut st).unwrap();
        let links = offset_of!(Stat, st_nlink);
        let word = |at: usize| u64::from_ne_bytes(st[at..at + 8].try_into().unwrap());
        Ok((
            word(offset_of!(Stat, st_ino)),
            u32::from_ne_bytes(st[links..links + 4].try_into().unwrap()),
            word(offset_of!(Stat, st_size)) as i64,
        ))
    }

    /// A rename of a directory into `/dir` of `disk` cuts `/dir`, whose second block `free`
    /// makes free in the maps: the rename is done, to its last step, on a file system that is
    /// read-only from the middle of it (docs/OPENBSD_BUGS.md, row 1285).
    pub fn rename_into_a_damaged_directory(kind: Kind, disk: Vec<u8>, free: &dyn Fn(&mut Vec<u8>)) {
        const NAMES: usize = 240;
        let name = |i: usize| format!("/dir/{i:060}");
        let mut disk = with_mounted(kind, disk, &|p, _| {
            for i in 0..NAMES {
                sys_link(p, up(0, b"/dir/old"), up(1, name(i).as_bytes())).unwrap();
            }
            for d in ["/from", "/from/sub"] {
                sys_mkdir(p, up(0, d.as_bytes()), 0o755).unwrap();
            }
        });
        free(&mut disk);
        let done = |p: &Thread<TestGlue>| {
            let stat = |name: &str| stat_of(p, name);
            assert_eq!(stat("/from/sub"), Err(Errno::ENOENT));
            assert_eq!(stat("/from").unwrap().1, 2);
            let (dir, links, size) = stat("/dir").unwrap();
            assert_eq!(links, 3);
            assert!(size <= 1024, "{size}");
            assert_eq!(stat("/dir/new").unwrap().1, 2);
            assert_eq!(stat("/dir/new/..").unwrap().0, dir);
            assert_eq!(stat("/dir/none"), Err(Errno::ENOENT));
            assert!(stat(&name(0)).is_ok());
            assert_eq!(stat(&name(1)), Err(Errno::ENOENT));
        };
        let left = with_mounted(kind, disk, &|p, mp| {
            for i in 1..NAMES {
                sys_unlink(p, up(0, name(i).as_bytes())).unwrap();
            }
            assert!(!mp.is_damaged());
            let r = sys_rename(p, up(0, b"/from/sub"), up(1, b"/dir/new"));
            assert!(mp.is_damaged());
            assert_eq!(r, Ok(()));
            done(p);
            assert_eq!(write(p, b"/dir/more", 0), Err(Errno::EROFS));
        });
        // And so it is on the disk.
        let _clock = clock();
        let (_g, p) = (kind.attach)(left);
        let mp = (kind.mount)(p, MNT_RDONLY).unwrap();
        make_root(p, mp);
        done(p);
        unmount_root(p, mp);
    }

    /// The first bytes of `/old`.
    fn old_has(p: &'static Thread<TestGlue>, n: usize) -> Vec<u8> {
        let fd = sys_open(p, up(0, b"/old"), O_RDONLY, 0).unwrap();
        assert_eq!(sys_pread(p, fd, UBUF, n, 0), Ok(n));
        sys_close(p, fd).unwrap();
        let mut b = vec![0; n];
        UserPtr::<u8>::new(UBUF).copyin_slice(&mut b).unwrap();
        b
    }

    /// `mount -ur` of `mp`, writable and mounted at `/`, with `/old` mapped and its descriptor
    /// closed (docs/OPENBSD_BUGS.md, row 1281). `forces`: whether `-f` closes what is open.
    pub fn update_a_mapped(
        p: &'static Thread<TestGlue>,
        mp: &'static Mount<TestGlue>,
        forces: bool,
    ) {
        crate::testutil::init_shared_once();
        let _ = uvn_init();
        let map = |prot| {
            let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::Sys(b"/old"), p);
            namei(&mut nd).unwrap();
            let vp = nd.ni_vp.unwrap();
            let obj = uvn_attach(vp, prot).expect("attached");
            vrele(vp);
            obj
        };
        let writes = || mp.flag() & MNT_RDONLY == 0;
        let update = |flags| update(p, mp, flags);
        // One that only reads, a private one's.
        let obj = map(PROT_READ);
        assert_eq!(update(MNT_RDONLY), Ok(()));
        assert!(!writes());
        assert_eq!(update(0), Ok(()));
        obj.detach();

        // One that stores: refused, but what it stored until then is in the file.
        let obj = map(PROT_READ | PROT_WRITE);
        assert_eq!(update(MNT_RDONLY), Err(Errno::EBUSY));
        assert!(writes());
        store(&obj, 0, b"one");
        assert_eq!(update(MNT_RDONLY), Err(Errno::EBUSY));
        assert_eq!(old_has(p, 3), b"one");
        store(&obj, 0, b"two");
        // The mapping gone, nothing is busy.
        obj.detach();
        assert_eq!(update(MNT_RDONLY), Ok(()));
        assert_eq!(old_has(p, 3), b"two");
        assert_eq!(update(0), Ok(()));

        // By force: written, and the mapping has no file any more.
        let obj = map(PROT_READ | PROT_WRITE);
        store(&obj, 0, b"three");
        if !forces {
            assert_eq!(update(MNT_RDONLY | MNT_FORCE), Err(Errno::EBUSY));
            obj.detach();
            return;
        }
        assert_eq!(update(MNT_RDONLY | MNT_FORCE), Ok(()));
        assert!(!writes());
        assert_eq!(obj.npages(), 0, "no page is left to be written");
        assert!(gone(&obj));
        obj.detach();
        assert_eq!(old_has(p, 5), b"three");
        assert_eq!(update(0), Ok(()));
        assert_eq!(update(MNT_RDONLY), Ok(()));
    }

    /// [`update_a_mapped`] of `disk`, which has a `/old`; the disk that leaves.
    pub fn update_mapped(kind: Kind, disk: Vec<u8>) -> Vec<u8> {
        with_mounted(kind, disk, &|p, mp| update_a_mapped(p, mp, true))
    }

    /// `disk`, whose maps say that a block of `/old` is free, and whose `/dir`, of the size at
    /// `size`, ends in the middle of the entry of `/dir/old`: found damaged before that is read,
    /// it keeps the size.
    pub fn no_size_is_mended(kind: Kind, mut disk: Vec<u8>, size: usize) {
        const SHORT: [u8; 4] = 30u32.to_ne_bytes();
        disk[size..size + 4].copy_from_slice(&SHORT);
        let left = with_mounted(kind, disk, &|p, mp| {
            let r = sys_truncate(Pin::static_ref(p), up(0, b"/old"), 0);
            assert_eq!(r, Err(Errno::EIO));
            assert!(mp.is_damaged());
            let r = sys_stat(p, up(0, b"/dir/old"), UserPtr::new(UBUF));
            assert_eq!(r, Err(Errno::EIO));
        });
        assert_eq!(left[size..size + 4], SHORT);
    }

    /// A suspend and a resume with `disk` mounted read-only.
    pub fn stall_read_only(kind: Kind, disk: Vec<u8>) {
        let _clock = clock();
        let (_g, p) = (kind.attach)(disk.clone());
        let mp = (kind.mount)(p, MNT_RDONLY).unwrap();
        make_root(p, mp);
        assert_eq!(vfs_stall(p, true), Ok(()));
        assert_eq!(vfs_stall(p, false), Ok(()));
        unmount_root(p, mp);
        assert!(super::disk() == disk, "nothing is written");
    }

    /// The syncer's sync of `mp`, whatever its flags are, and a suspend's.
    fn sync_all(p: &Thread<TestGlue>, mp: &'static Mount<TestGlue>) {
        assert_eq!(VFS_SYNC(mp, MNT_LAZY, 0, Cred::real(p.ucred()), p), Ok(()));
        assert_eq!(vfs_stall(p, true), Ok(()));
        assert_eq!(vfs_stall(p, false), Ok(()));
    }

    /// Syncs of `disk`, which has a `/dir/old`, once it was written and is read-only.
    pub fn sync_read_only(kind: Kind, disk: Vec<u8>) {
        with_mounted(kind, disk, &|p, mp| {
            for _ in 0..2 {
                assert_eq!(write(p, b"/dir/old", 200), Ok(()));
                assert_eq!(update(p, mp, MNT_RDONLY), Ok(()));
                sync_all(p, mp);
                assert_eq!(update(p, mp, 0), Ok(()));
            }
        });
    }

    /// `mount -u` of `disk`, which has a `/old`, to read-only and to read-write by a name
    /// that is not its device's, which is refused when everything else is done: it is mounted
    /// as before, and used. The disk that leaves.
    pub fn update_refused(kind: Kind, disk: Vec<u8>) -> Vec<u8> {
        with_mounted(kind, disk, &|p, mp| {
            let names: [(&[u8], _); 2] = [(b"/nowhere", Errno::ENOENT), (b"/old", Errno::ENOTBLK)];
            for (from, e) in names {
                // A new block, a new inode, and both given back.
                let writes = || {
                    write(p, b"/more", 200)?;
                    sys_unlink(p, up(0, b"/more"))
                };
                assert_eq!(writes(), Ok(()));
                assert_eq!(update_from(p, mp, MNT_RDONLY, Some(from)), Err(e));
                assert_eq!(mp.flag() & MNT_RDONLY, 0);
                assert_eq!(writes(), Ok(()));
                sync_all(p, mp);
                assert_eq!(update(p, mp, MNT_RDONLY), Ok(()));
                assert_eq!(update_from(p, mp, 0, Some(from)), Err(e));
                assert_eq!(writes(), Err(Errno::EROFS));
                sync_all(p, mp);
                assert_eq!(update(p, mp, 0), Ok(()));
            }
        })
    }

    /// `/old`, which has a block that the maps say is free, cut.
    pub fn cut_old(p: &'static Thread<TestGlue>) {
        let r = sys_truncate(Pin::static_ref(p), up(0, b"/old"), 0);
        assert_eq!(r, Err(Errno::EIO));
    }

    /// The size that a client of nfsd(8) gives a symbolic link of `disk`.
    pub fn size_a_link(kind: Kind, disk: Vec<u8>) {
        with_mounted(kind, disk, &|p, _| {
            for size in [0, 3, 1 << 20] {
                let mut nd = ndinit(LOOKUP, NOFOLLOW | LOCKLEAF, NiDirp::Sys(b"/link5"), p);
                namei(&mut nd).unwrap();
                let vp = nd.ni_vp.unwrap();
                assert_eq!(vp.vtype(), VLNK);
                let mut va = Vattr::new();
                vattr_null(&mut va);
                va.va_size = size;
                let r = vop_setattr(vp, &mut va, Cred::real(p.ucred()), p);
                assert_eq!(r, Err(Errno::EINVAL));
                vput(vp);
                assert_eq!(sys_readlink(p, up(0, b"/link5"), UBUF, 64), Ok(5));
            }
        });
    }

    /// `mount -u` with the flags `flags` of the file system mounted at `/`, through mount(2), with
    /// no device named.
    pub fn update(
        p: &Thread<TestGlue>,
        mp: &'static Mount<TestGlue>,
        flags: i32,
    ) -> Result<(), Errno> {
        update_from(p, mp, flags, None)
    }

    /// [`update`], with the device named `from`.
    pub fn update_from(
        p: &Thread<TestGlue>,
        mp: &'static Mount<TestGlue>,
        flags: i32,
        from: Option<&[u8]>,
    ) -> Result<(), Errno> {
        // `fspec`, the first member of every file system's.
        let mut args = vec![0; mp.vfc().vfc_datasize];
        let fspec = from.map_or(0, |s| up(2, s).addr());
        args[..size_of::<usize>()].copy_from_slice(&fspec.to_ne_bytes());
        UserPtr::<u8>::new(UBUF).copyout_slice(&args).unwrap();
        // As every mount that writes has, once it is mounted by mount(2).
        if mp.takes_updates() && mp.syncer().is_none() {
            vfs_allocate_syncvnode(mp).unwrap();
        }
        sys_mount(p, up(1, b"any"), up(0, b"/"), MNT_UPDATE | flags, UBUF)
    }

    /// `disk`, whose maps say that a block of `/old` is free, mounted read-write and used until
    /// `/old` is cut, which finds it (docs/OPENBSD_BUGS.md, row 1070): what that leaves, seen
    /// by the system calls, and `then` over the mount. The disk after its unmount, which is not
    /// forced.
    pub fn damage(
        kind: Kind,
        disk: Vec<u8>,
        then: &dyn Fn(&'static Thread<TestGlue>, &'static Mount<TestGlue>),
    ) -> Vec<u8> {
        const FILE: &[u8] = b"/dir/old";
        const KEPT: &[u8] = b"kept, whatever is found";
        let _clock = clock();
        let (_g, p) = (kind.attach)(disk);
        let mp = (kind.mount)(p, 0).unwrap();
        make_root(p, mp);
        // Not on the disk when the damage is found; and no new block, which could be that one.
        let fd = sys_open(p, up(0, FILE), O_RDWR, 0).unwrap();
        UserPtr::<u8>::new(UBUF).copyout_slice(KEPT).unwrap();
        sys_pwrite(p, fd, UBUF, KEPT.len(), 0).unwrap();
        assert!(!mp.is_damaged());

        let line = " it is read-only from now on, run fsck(8)\n";
        let told = || crate::testutil::printf_count_here(line);
        let n = told();
        let cut = |name| sys_truncate(Pin::static_ref(p), up(0, name), 0);
        assert_eq!(cut(b"/old"), Err(Errno::EIO));
        assert_eq!(told(), n + 1);
        assert!(mp.is_damaged() && mp.takes_updates());
        assert_ne!(mp.flag() & MNT_RDONLY, 0);

        // Nothing changes from now on, and everything is read.
        let rofs = Err(Errno::EROFS);
        assert_eq!(cut(b"/old"), rofs);
        assert_eq!(cut(FILE), rofs);
        assert_eq!(write(p, b"/more", 1), rofs);
        assert_eq!(write(p, FILE, 1), rofs);
        assert_eq!(sys_pwrite(p, fd, UBUF, 1, 0).map(|_| ()), rofs);
        assert_eq!(sys_mkdir(p, up(0, b"/more"), 0o755), rofs);
        assert_eq!(sys_unlink(p, up(0, FILE)), rofs);
        assert_eq!(sys_rmdir(p, up(0, b"/dir")), rofs);
        assert_eq!(sys_rename(p, up(0, FILE), up(1, b"/dir/new")), rofs);
        assert_eq!(list(p, b"/"), Ok(()));
        assert_eq!(read(p, FILE), Ok(()));
        assert_eq!(sys_fsync(p, fd), Ok(()));
        sys_close(p, fd).unwrap();
        then(p, mp);
        assert_eq!(told(), n + 1, "told once");
        sys_sync(p).unwrap();
        unmount_root(p, mp);
        let left = super::disk();

        // What was written before is there.
        let mp = (kind.mount)(p, MNT_RDONLY).unwrap();
        make_root(p, mp);
        let fd = sys_open(p, up(0, FILE), O_RDONLY, 0).unwrap();
        assert_eq!(sys_pread(p, fd, UBUF, KEPT.len(), 0), Ok(KEPT.len()));
        let mut got = vec![0; KEPT.len()];
        UserPtr::<u8>::new(UBUF).copyin_slice(&mut got).unwrap();
        assert_eq!(got, KEPT);
        sys_close(p, fd).unwrap();
        assert_eq!(super::disk(), left, "a read-only mount writes nothing");
        unmount_root(p, mp);
        left
    }

    /// The inode that a directory's entries `dir` name `name`, in ffs's layout or ext2fs's.
    pub fn entry_ino(dir: &[u8], name: &[u8]) -> usize {
        let mut at = 0;
        loop {
            let len = usize::from(dir[at + 6]).max(usize::from(dir[at + 7]));
            let ino = u32::from_ne_bytes(dir[at..at + 4].try_into().unwrap());
            if ino != 0 && len >= name.len() && dir[at + 8..].starts_with(name) {
                return ino as usize;
            }
            at += usize::from(u16::from_ne_bytes([dir[at + 4], dir[at + 5]]));
        }
    }

    /// [`words`] of each 32-bit word of `disk` in `of`, whose name is `what`.
    pub fn all_words(disk: &[u8], what: &str, of: core::ops::Range<usize>, edits: &mut Vec<Edit>) {
        for (i, at) in of.step_by(4).enumerate() {
            let word = u32::from_ne_bytes(disk[at..at + 4].try_into().unwrap());
            words(&format!("{what}+{}", 4 * i), at, word, edits);
        }
    }

    /// Each edit of `disk` mounted with the flags `flags` and used; how many mounts were
    /// refused. Fails with the name of every edit that panics.
    pub fn sweep(
        kind: Kind,
        flags: i32,
        files: &'static [&'static [u8]],
        disk: &[u8],
        edits: &[Edit],
    ) -> usize {
        sweep_with(kind, flags, &|p| use_it(p, files), disk, edits)
    }

    /// The names that go or change, each way that takes a link from an inode, of a file system
    /// of which nothing was opened first.
    const NAMES_GO: [fn(&'static Thread<TestGlue>); 8] = [
        |p| {
            let _ = sys_unlink(p, up(0, b"/old"));
        },
        |p| {
            let _ = sys_rename(p, up(0, b"/link5"), up(1, b"/old"));
        },
        |p| {
            let _ = sys_rename(p, up(0, b"/dir/old"), up(1, b"/old"));
        },
        |p| {
            let _ = sys_rename(p, up(0, b"/old"), up(1, b"/older"));
        },
        |p| {
            let _ = sys_unlink(p, up(0, b"/dir/old"));
            let _ = sys_rmdir(p, up(0, b"/dir"));
        },
        |p| {
            let _ = sys_mkdir(p, up(0, b"/top"), 0o755);
            let _ = sys_rename(p, up(0, b"/top"), up(1, b"/dir/top"));
        },
        |p| {
            let _ = sys_mkdir(p, up(0, b"/top"), 0o755);
            let _ = sys_rename(p, up(0, b"/dir"), up(1, b"/top"));
        },
        |p| {
            let _ = sys_mkdir(p, up(0, b"/dir/top"), 0o755);
            let _ = sys_rename(p, up(0, b"/dir/top"), up(1, b"/link5"));
            let _ = sys_rename(p, up(0, b"/dir/top"), up(1, b"/top"));
            let _ = sys_rmdir(p, up(0, b"/top"));
        },
    ];

    /// The 16-bit link counts at `counts` of `disk`, each changed to every number that a check
    /// or its absence can turn on, and then the [`NAMES_GO`].
    pub fn sweep_links(kind: Kind, disk: &[u8], counts: &[(&str, usize)]) {
        let mut edits = Vec::new();
        for &(what, at) in counts {
            for n in [0u16, 1, 2, 0x7ffe, 0x7fff, 0x8000, 0x8001, 0xfffe, 0xffff] {
                edits.push(Edit {
                    what: format!("links of {what} -> {n:#x}"),
                    at,
                    bytes: n.to_ne_bytes().to_vec(),
                });
            }
        }
        for (i, go) in NAMES_GO.iter().enumerate() {
            println!("names go, {i}");
            sweep_with(kind, 0, &go, disk, &edits);
        }
    }

    /// `/old` of `disk` has no link, by the count at `at`, to lose. A rename looks it up twice,
    /// and the second time it is a file that goes away.
    pub fn no_link_goes(kind: Kind, disk: &[u8], at: usize) {
        let mut d = disk.to_vec();
        d[at..at + 2].fill(0);
        with_mounted(kind, d.clone(), &|p, mp| {
            assert_eq!(sys_unlink(p, up(0, b"/old")), Err(Errno::EIO));
            assert!(mp.is_damaged());
        });
        for (from, to) in [
            (&b"/link5"[..], &b"/old"[..]),
            (b"/dir/old", b"/old"),
            (b"/old", b"/older"),
        ] {
            with_mounted(kind, d.clone(), &|p, _| {
                assert_eq!(sys_rename(p, up(0, from), up(1, to)), Err(Errno::ENOENT));
            });
        }
    }

    /// `/old` of each of `disks` names a block of pointers to itself, at every level: cut, it is
    /// empty after a few reads, and the rest is fsck(8)'s.
    pub fn cut_a_loop(kind: Kind, disks: Vec<(String, Vec<u8>)>) {
        for (what, d) in disks {
            with_mounted(kind, d, &|p, mp| {
                let reads = || BCSTATS.numreads.load(Ordering::Relaxed);
                let before = reads();
                let r = sys_truncate(Pin::static_ref(p), up(0, b"/old"), 0);
                assert_eq!(r, Err(Errno::EIO), "{what}");
                let n = reads() - before;
                assert!(n < 32, "{what}: {n} reads");
                assert!(mp.is_damaged(), "{what}");
                sys_stat(p, up(0, b"/old"), UserPtr::new(UBUF)).unwrap();
                let mut st = [0u8; size_of::<Stat>()];
                UserPtr::<u8>::new(UBUF).copyin_slice(&mut st).unwrap();
                for at in [offset_of!(Stat, st_size), offset_of!(Stat, st_blocks)] {
                    assert_eq!(st[at..at + 8], [0; 8], "{what}");
                }
                assert_eq!(sys_unlink(p, up(0, b"/old")), Err(Errno::EROFS));
            });
        }
    }

    /// [`sweep`], used by `uses`.
    fn sweep_with(kind: Kind, flags: i32, uses: Use<'_>, disk: &[u8], edits: &[Edit]) -> usize {
        let _clock = clock();
        let at = Mutex::new((0usize, 0usize));
        let mut bad = Vec::new();
        {
            let (_g, p) = (kind.attach)(disk.to_vec());
            assert_eq!(
                mount_and_use(kind, p, flags, uses, &|| ()),
                Ok(()),
                "as it was"
            );
        }
        while at.lock().unwrap().0 < edits.len() {
            let from = at.lock().unwrap().0;
            // A thread of its own: an edit that panics leaves this one's memory.
            let r = std::thread::scope(|s| {
                s.spawn(|| {
                    let (_g, p) = (kind.attach)(disk.to_vec());
                    for (i, e) in edits.iter().enumerate().skip(from) {
                        at.lock().unwrap().0 = i;
                        let mut img = disk.to_vec();
                        let cut = e.bytes.is_empty().then_some(e.at);
                        if cut.is_some() {
                            set_disk(disk[..e.at].to_vec());
                            let _ = mount_and_use(kind, p, flags, uses, &|| ());
                        }
                        img[e.at..e.at + e.bytes.len()].copy_from_slice(&e.bytes);
                        set_disk(img);
                        let r = mount_and_use(kind, p, flags, uses, &|| {
                            if let Some(end) = cut {
                                let mut img = super::disk();
                                img.truncate(end);
                                set_disk(img);
                            }
                        });
                        at.lock().unwrap().1 += usize::from(r.is_err());
                    }
                    at.lock().unwrap().0 = edits.len() - 1;
                })
                .join()
            });
            let mut at = at.lock().unwrap();
            if let Err(e) = r {
                let e = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or(e.downcast_ref::<&str>().map(ToString::to_string));
                let e = e.unwrap_or_default();
                eprintln!("{}: {e}", edits[at.0].what);
                bad.push(edits[at.0].what.clone());
            }
            at.0 += 1;
        }
        // A kind may turn the checks of the directories' entries on.
        let dirchk = i32::from(cfg!(feature = "diagnostic"));
        DIRCHK.store(dirchk, core::sync::atomic::Ordering::Relaxed);
        assert!(bad.is_empty(), "{} edits panic: {bad:?}", bad.len());
        let refused = at.into_inner().unwrap().1;
        println!("{} edits, {refused} mounts refused", edits.len());
        refused
    }

    /// The disk blocks at the bytes `some` of the mounted device, and nothing else of it, come
    /// to the cache one at a time, as a `read(2)` of the device leaves them.
    pub fn read_device(some: &[usize]) {
        let vp = devvp();
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
        TestGlue::with_curproc(|p| vinvalbuf(vp, V_SAVE, Cred::NOCRED, p, 0, INFSLP)).unwrap();
        let _ = vop_unlock(vp);
        for &at in some {
            let (t, r) = bread(&vp.bufs, (at / DEV_BSIZE) as Daddr, DEV_BSIZE as i32);
            assert_eq!((t.bytes().len(), r), (DEV_BSIZE, Ok(())));
            brelse(t);
        }
    }

    /// The file at `path` of the mount at `/`, whose contents are `data`, each `bsize` of them
    /// at one of the bytes `at` of the whole disk `full`, read from the disk cut at each disk
    /// block of the file: all that is before the end, and an error only when the next bytes
    /// begin past it. The mount is read-only.
    pub fn read_where_the_device_ends(
        p: &'static Thread<TestGlue>,
        path: &[u8],
        full: &[u8],
        data: &[u8],
        at: &[usize],
        bsize: usize,
    ) {
        assert_eq!(at.len(), data.len().div_ceil(bsize));
        assert!(at.is_sorted());
        let mut nd = ndinit(LOOKUP, FOLLOW | LOCKLEAF, NiDirp::Sys(path), p);
        namei(&mut nd).unwrap();
        let vp = nd.ni_vp.unwrap();
        let last = at[at.len() - 1] + (data.len() - 1) % bsize + 1;
        for end in (at[0]..=last.next_multiple_of(DEV_BSIZE)).step_by(DEV_BSIZE) {
            vinvalbuf(vp, 0, Cred::NOCRED, Some(p), 0, INFSLP).unwrap();
            read_device(&[]);
            set_disk(full[..end].to_vec());
            // Each block's bytes are what is on the disk, or an error: never what the cache's
            // memory had.
            let mut out = vec![0xa5u8; data.len()];
            let mut iov = [Iovec::new()];
            let mut uio = Uio::kernel_read(&mut iov, &mut out, None);
            let r = vop_read(vp, &mut uio, 0, Cred::NOCRED);
            let got = data.len() - uio.uio_resid;
            let (mut want, mut past) = (0, false);
            for (&a, chunk) in at.iter().zip(data.chunks(bsize)) {
                let n = end.saturating_sub(a).min(chunk.len());
                want += n;
                if n < chunk.len() {
                    past = end < a;
                    break;
                }
            }
            assert_eq!(
                (got, r.is_err()),
                (want, past),
                "cut at {end:#x} of {at:x?}: {r:?}"
            );
            assert!(out[..got] == data[..got], "cut at {end:#x} of {at:x?}");
        }
        vinvalbuf(vp, 0, Cred::NOCRED, Some(p), 0, INFSLP).unwrap();
        read_device(&[]);
        set_disk(full.to_vec());
        vput(vp);
    }

    /// `disk` mounted and used after its blocks came to the cache in the size of a disk block,
    /// as a `read(2)` of the device leaves them: some at a time, so that all of them stay. The
    /// disk is as the same uses leave it with nobody beside them, by what `seen` tells of it.
    pub fn use_beside_a_reader(
        kind: Kind,
        files: &[&[u8]],
        disk: &[u8],
        seen: &dyn Fn(Vec<u8>) -> Vec<u8>,
    ) {
        let _clock = clock();
        let (_g, p) = (kind.attach)(disk.to_vec());
        // What the uses leave with nobody beside them; some words (the generation numbers)
        // are random.
        let alone = [(); 2].map(|()| {
            set_disk(disk.to_vec());
            assert_eq!(
                mount_and_use(kind, p, MNT_FORCE, &|p| use_it(p, files), &|| ()),
                Ok(())
            );
            seen(super::disk())
        });
        let same = |d: &[u8]| {
            let (a, b) = (alone[0].chunks(4), alone[1].chunks(4));
            let bad = a
                .zip(b)
                .zip(d.chunks(4))
                .position(|((a, b), d)| a == b && a != d);
            bad.map(|i| std::format!("{:#x}", 4 * i))
        };
        for some in cuts(disk).chunks(16) {
            set_disk(disk.to_vec());
            let r = mount_and_use(kind, p, MNT_FORCE, &|p| use_it(p, files), &|| {
                read_device(some)
            });
            assert_eq!(r, Ok(()), "{some:x?}");
            assert_eq!(same(&seen(super::disk())), None, "{some:x?}");
        }
    }

    /// Where `disk` is cut: before and after each disk block that holds something.
    pub fn cuts(disk: &[u8]) -> Vec<usize> {
        let used = |at: usize| disk[at..at + DEV_BSIZE].iter().any(|&b| b != 0);
        (DEV_BSIZE..disk.len())
            .step_by(DEV_BSIZE)
            .filter(|&at| used(at - DEV_BSIZE) || used(at))
            .collect()
    }

    /// [`cuts`] as edits.
    pub fn cut_edits(disk: &[u8]) -> Vec<Edit> {
        let cut = |at| Edit {
            what: format!("cut at {at:#x}"),
            at,
            bytes: Vec::new(),
        };
        cuts(disk).into_iter().map(cut).collect()
    }

    /// `word`, a 32-bit member called `what` at `at`, changed to each number that a check or
    /// its absence can turn on.
    pub fn words(what: &str, at: usize, word: u32, edits: &mut Vec<Edit>) {
        let mut seen = vec![word];
        for v in [
            0,
            1,
            2,
            7,
            u32::MAX,
            i32::MAX as u32,
            1 << 31,
            1 << 16,
            0x0101_0101,
            word.wrapping_add(1),
            word.wrapping_sub(1),
            word.wrapping_mul(2),
            word / 2,
            word.wrapping_neg(),
        ] {
            if seen.contains(&v) {
                continue;
            }
            seen.push(v);
            edits.push(Edit {
                what: format!("{what} {word:#x} -> {v:#x}"),
                at,
                bytes: v.to_ne_bytes().to_vec(),
            });
        }
    }
}

/// A new regular file in the root directory's group: an inode of `ffs_inode_alloc` made
/// `IFREG | 0644` with one link (what `ufs_makeinode` does next), its vnode locked and
/// referenced (`vput` it).
pub fn new_file(mp: &'static Mount<TestGlue>, p: &Thread<TestGlue>) -> &'static Vnode<TestGlue> {
    let root = root(mp);
    let rip = vtoi(root);
    let vp = match super::ffs_alloc::ffs_inode_alloc(&rip, IFREG | 0o644, Cred::real(p.ucred())) {
        Ok(vp) => vp,
        Err(e) => std::panic!("testffs: ffs_inode_alloc: {e:?}"),
    };
    drop(rip);
    vput(root);
    let ip = vtoi(vp);
    ip.dip_set_mode(IFREG | 0o644);
    ip.dip_set_nlink(1);
    ip.i_effnlink.set(1);
    vp.set_vtype(VREG);
    vp
}

/// A block of `n` bytes of the pattern `seed` (each byte its index plus the seed).
pub fn pattern(n: usize, seed: u8) -> Box<[u8]> {
    (0..n).map(|i| (i as u8).wrapping_add(seed)).collect()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::newfs::*;
    use super::*;

    #[test]
    fn newfs_images_are_consistent() {
        for p in [FFS2_4M, FFS1_4M, FFS2_1G, FFS1_1G, FFS2_1G_CLUSTERS] {
            let mut img = Image::new(p);
            img.add_file(b"a", &pattern(3000, 1));
            img.add_file(b"b", &pattern(20000, 2));
            let disk = img.finish();
            check(&disk, p.ufs2);
            let fs = super_block(&disk, p.ufs2);
            std::assert_eq!(
                fs.fs_ncg,
                (p.size / (p.fpg as usize * p.fsize as usize)) as u32
            );
            std::assert_eq!(fs.fs_cstotal.cs_ndir, 1, "the root directory");
        }
    }
}
/* </TESTS> */

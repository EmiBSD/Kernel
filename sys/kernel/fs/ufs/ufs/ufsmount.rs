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
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)ufsmount.h	8.4 (Berkeley) 10/27/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<ufs/ufs/ufsmount.h>`: the UFS specific mount structure data (`struct ufsmount`), hung
//! from a UFS mount's `mnt_data`.
//!
//! Upstream: sys/ufs/ufs/ufsmount.h @ 3ce1f3f79392
//! LZ: sys/ufs/ufs/ufsmount.rs@3c62ede68802
//!
//! ## Deviations
//! - [`UfsmntHold`] has no counterpart in the C: the mounts' arrays whose sizes the disk gives
//!   take at most half of `malloc(9)`'s arena together (docs/OPENBSD_BUGS.md, row 1046).
//! - Nor have [`ufs_contradiction`] and [`ufs_undamaged`]: what a disk that contradicts itself
//!   gets, where the C's ffs, ext2fs and directory code panic (docs/OPENBSD_BUGS.md, row 1070).
//! - `ufsmount_u` (the super-block pointer of FFS or EXT2FS): FFS's is the structure's own
//!   since N5.5b1, a `Superblock` (`fs::ufs::ffs::fs`) set once by the kernel's `ffs_mountfs`
//!   ([`Ufsmount::um_fs`], [`Ufsmount::set_um_fs`]), held inline as the C holds the pointer;
//!   EXT2FS's the kernel's `Ext2Superblock` since N5.6c1 ([`Ufsmount::um_e2fs`], the other
//!   variant of [`UfsSuper`]), set by the kernel's `ext2fs_mountfs` since N5.6c3 (the glue's
//!   `UfsmountG` member, `bsd`'s ext2fs's `um_e2fs`, went with it). By the types,
//!   FFS's is 112 bytes and EXT2FS's 120 since N9.3 (an owned array says no longer whose
//!   allocator it is of; 144 each before), asserted below, so an FFS mount pays the enum's tag
//!   and 8 bytes; the block stays in `malloc`'s 512-byte bucket (asserted too), so
//!   `vmstat -m`'s `UFS mount` row should not change (the requests are the C's).
//!   `um_export` (`struct netexport`, the NFS server's) is the mount's own since N6.7b0
//!   (`Mount::export`, `kernel::fs::export`; N5.5b0 to N6.7a the glue's member): `vfs_export`
//!   and `vfs_export_lookup` read it from the mount, which all three of its readers hold. The
//!   quota members (`um_quotas`, `um_cred`, `um_btime`, `um_itime`, `um_qflags`) are the
//!   structure's own since N5.5a2.
//! - The block is the structure and the count of its handles ([`UfsmountRef`], an
//!   `hal::mem::malloc::MArc`): 16 bytes more per mount in `vmstat -m`'s `UFS mount` row than the
//!   C's (the request counts are the C's).
//! - `MNINDIR`, `blkptrtodb` and `is_sequential` are functions with the macros' names in lower
//!   case.
//!
//! ## Redesign
//! - LZ's `Cell` members under one `unsafe impl Sync` -> relaxed atomic words with LZ's
//!   `get`/`set` (`inode.rs`'s [`U64Word`], ...): `ffs_mountfs` fills them in the order the C
//!   does (some after the structure is hung from the mount), `ffs_reload` changes
//!   `um_maxsymlinklen`; `um_mountp` and `um_devvp` are `Link`s (the mount and the device
//!   vnode are never freed). The `unsafe impl Sync` goes with the members it covered, to the
//!   glue's member.
//! - N5.5b0 (D-N5.5b-1, the user's): LZ's raw `malloc(M_UFSMNT)` written with `ptr::write`
//!   into `mnt_data` (sys/ufs/ffs/ffs_vfsops.rs:894-901, sys/ufs/ext2fs/ext2fs_vfsops.rs:
//!   670-677) and cast back by `bsd`'s `vfstoufs` behind a type-name check (an `unsafe` deref
//!   giving every caller and every inode a `&'static`) -> [`Ufsmount::alloc`], a counted
//!   `malloc(M_UFSMNT)` block ([`UfsmountRef`]) that `ffs_mountfs`/`ext2fs_mountfs` erase into
//!   the mount's typed slot (`Mount::set_node`) where the C sets `mnt_data`, and that the
//!   unmount takes back after `vflush` (`Mount::take_node`) where the C frees it. [`vfstoufs`]
//!   counts a handle out of the slot (the type checked by the slot's downcast, LZ's panic
//!   kept); each inode holds one for its life (`i_ump`); the last handle frees the block. So
//!   the structure outlives every holder by its count, where LZ's `&'static` rested on the
//!   unmount's `vflush` reclaiming every inode first. The cost against the C's one load of
//!   `mnt_data`: the slot's read and a count pair per `VFSTOUFS` (the `Vfs` operations, not
//!   read, write or lookup), one count pair per inode life.
//! - N5.5b1: `ufsmount_u.fs` (`um_fs`, the C's pointer to a `malloc`ed super-block) -> a
//!   set-once `Superblock` held inline ([`Ufsmount::um_fs`]): the super-block's own `malloc`
//!   is its words' array (`ffs/fs.rs`), so the `UFS mount` row's requests stay the C's, and
//!   it is freed with the structure's last handle, as the unmount frees both.
//! - N5.6c1 (D-N5.6-3): the set-once slot holds [`UfsSuper`], the C's `ufsmount_u` as an enum
//!   of the two in-core super-blocks (`Ffs`, and `Ext2` with feature `ext2fs`): `um_fs()`
//!   checks the variant where it checked the slot (one compare more), `um_e2fs()` the other
//!   way; the variant is the check of `um_fstype` the C leaves to its callers.

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicUsize, Ordering};

use hal::ds::link::Link;
use hal::mem::malloc::{M_WAITOK, MArc, nkmempages};
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::types::Daddr;

use super::inode::{I32Word, Inode, U32Word, U64Word};
use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::fs::mount::Mount;
#[cfg(feature = "ext2fs")]
use crate::fs::ufs::ext2fs::ext2fs::{E2FS_ERRORS, Ext2Superblock};
use crate::fs::ufs::ffs::fs::{FS_UNCLEAN, Superblock};
use crate::fs::vnode::Vnode;
use crate::proc::ProcGlue;
use crate::proc::cred::CredRef;
use sysdefs::fs::quota::MAXQUOTAS;

/// `ufsmount_u`: the in-core super-block of the file system the mount holds, FFS's or EXT2FS's
/// (the C's union of the two pointers, told apart by `um_fstype`; here by the variant).
pub enum UfsSuper {
    /// `um_fs`: FFS's (`fs::ufs::ffs::fs`).
    Ffs(Superblock),
    /// `um_e2fs`: EXT2FS's (`fs::ufs::ext2fs::ext2fs`, `option EXT2FS`).
    #[cfg(feature = "ext2fs")]
    Ext2(Ext2Superblock),
}

/// `struct ufsmount`: the UFS specific mount structure data.
pub struct Ufsmount<G: ProcGlue> {
    /// `um_mountp`: filesystem vfs structure.
    pub um_mountp: Link<Mount<G>>,
    /// `um_dev`: device mounted.
    pub um_dev: I32Word,
    /// `um_devvp`: block device mounted vnode.
    pub um_devvp: Link<Vnode<G>>,
    /// `um_fstype`: type of file system (`UM_UFS1`, `UM_UFS2`, `UM_EXT2FS`).
    pub um_fstype: U64Word,
    /// `um_nindir`: indirect ptrs per block.
    pub um_nindir: U64Word,
    /// `um_bptrtodb`: indir ptr to disk block.
    pub um_bptrtodb: U64Word,
    /// `um_seqinc`: inc between seq blocks.
    pub um_seqinc: U64Word,
    /// `um_savedmaxfilesize`: XXX - limit maxfilesize.
    pub um_savedmaxfilesize: U64Word,
    /// `um_maxsymlinklen`: max size of short symlink.
    pub um_maxsymlinklen: U32Word,
    /// `um_quotas`: pointer to quota files.
    pub um_quotas: [Link<Vnode<G>>; MAXQUOTAS],
    /// `um_cred`: quota file access cred, the mount's reference while the quota file is open
    /// (`None`, the C's NULL or `NOCRED`, while it is not).
    pub um_cred: [ReadMostly<Option<CredRef>>; MAXQUOTAS],
    /// `um_btime`: block quota time limit.
    pub um_btime: [AtomicI64; MAXQUOTAS],
    /// `um_itime`: inode quota time limit.
    pub um_itime: [AtomicI64; MAXQUOTAS],
    /// `um_qflags`: quota specific flags.
    pub um_qflags: [AtomicU8; MAXQUOTAS],
    /// The file system was found damaged ([`ufs_contradiction`]) while it took writes, and its
    /// super-block was not read again since without the mark of it: whatever `mount -ur`
    /// settled, ext2fs does not make it writable again without force (ffs has `fs_clean`).
    pub um_damaged: AtomicBool,
    /// `ufsmount_u`: the in-core super-block, set once by `ffs_mountfs` or `ext2fs_mountfs`.
    fs: OnceStatic<UfsSuper>,
}

/// `struct ufsmount *` held: a counted handle to a mount's UFS structure, in a block of
/// `malloc(M_UFSMNT)` that the last handle frees. The mount's typed slot holds one while it is
/// mounted, each inode one for its life, each operation reached from the mount one
/// ([`vfstoufs`]).
pub type UfsmountRef<G> = MArc<Ufsmount<G>>;

impl<G: ProcGlue> Ufsmount<G> {
    /// `ump = malloc(sizeof(*ump), M_UFSMNT, M_WAITOK | M_ZERO)` (`ffs_mountfs`,
    /// `ext2fs_mountfs`): a zeroed structure in its counted block, one handle, which the mount
    /// hangs from its typed slot (`Mount::set_node`). `M_WAITOK` sleeps for the memory and
    /// never fails, as the C's; no `M_ZERO`: the block is written whole with [`Ufsmount::new`].
    pub fn alloc() -> UfsmountRef<G> {
        match MArc::new(M_UFSMNT, M_WAITOK, Self::new()) {
            Some(ump) => ump,
            None => kpanic(format_args!("ufsmount: malloc(M_UFSMNT) failed")),
        }
    }

    /// A zeroed structure, as `malloc(M_ZERO)` returns it.
    pub fn new() -> Self {
        Self {
            um_mountp: Link::new(),
            um_dev: I32Word::new(0),
            um_devvp: Link::new(),
            um_fstype: U64Word::new(0),
            um_nindir: U64Word::new(0),
            um_bptrtodb: U64Word::new(0),
            um_seqinc: U64Word::new(0),
            um_savedmaxfilesize: U64Word::new(0),
            um_maxsymlinklen: U32Word::new(0),
            um_quotas: [const { Link::new() }; MAXQUOTAS],
            um_cred: [const { ReadMostly::new(None) }; MAXQUOTAS],
            um_btime: [const { AtomicI64::new(0) }; MAXQUOTAS],
            um_itime: [const { AtomicI64::new(0) }; MAXQUOTAS],
            um_qflags: [const { AtomicU8::new(0) }; MAXQUOTAS],
            um_damaged: AtomicBool::new(false),
            fs: OnceStatic::new(),
        }
    }

    /// `ump->um_devvp`, which every mounted UFS has.
    pub fn devvp(&self) -> &'static Vnode<G> {
        match self.um_devvp.get() {
            Some(vp) => vp,
            None => kpanic(format_args!("ufsmount {self:p}: no um_devvp")),
        }
    }

    /// `ump->um_mountp`.
    pub fn mountp(&self) -> &'static Mount<G> {
        match self.um_mountp.get() {
            Some(mp) => mp,
            None => kpanic(format_args!("ufsmount {self:p}: no um_mountp")),
        }
    }

    /// `ump->um_fs`: the FFS super-block in core; `panic(9)` on a mount without one (EXT2FS's,
    /// whose `ufsmount_u` the C reads as `um_e2fs`).
    #[inline]
    pub fn um_fs(&self) -> &Superblock {
        match self.fs.get() {
            Some(UfsSuper::Ffs(fs)) => fs,
            _ => kpanic(format_args!("ufsmount {self:p}: no um_fs")),
        }
    }

    /// `ump->um_fs = fs`, once (`ffs_mountfs`); `panic(9)` on a second.
    pub fn set_um_fs(&self, fs: Superblock) {
        if self.fs.set(UfsSuper::Ffs(fs)).is_err() {
            kpanic(format_args!("ufsmount {self:p}: a second um_fs"));
        }
    }

    /// `ump->um_e2fs`: the EXT2FS super-block in core; `panic(9)` on a mount without one (an
    /// FFS mount's `ufsmount_u` is `um_fs`).
    #[cfg(feature = "ext2fs")]
    #[inline]
    pub fn um_e2fs(&self) -> &Ext2Superblock {
        match self.fs.get() {
            Some(UfsSuper::Ext2(fs)) => fs,
            _ => kpanic(format_args!("ufsmount {self:p}: no um_e2fs")),
        }
    }

    /// `ump->um_e2fs = fs`, once (`ext2fs_mountfs`); `panic(9)` on a second.
    #[cfg(feature = "ext2fs")]
    pub fn set_um_e2fs(&self, fs: Ext2Superblock) {
        if self.fs.set(UfsSuper::Ext2(fs)).is_err() {
            kpanic(format_args!("ufsmount {self:p}: a second ufsmount_u"));
        }
    }
}

impl<G: ProcGlue> Default for Ufsmount<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// `M_UFSMNT`: the malloc type of the UFS mount structures and the inode hash table
/// (`<sys/malloc.h>`; `vmstat -m`'s `UFS mount`).
pub use sysdefs::base::malloc::M_UFSMNT;

/// Bytes that every UFS mount's super-block, summaries and group descriptors hold together
/// ([`UfsmntHold`]).
static UFSMNT_HELD: AtomicUsize = AtomicUsize::new(0);

/// The part of `M_UFSMNT` that a mount's super-block, summaries and group descriptors take,
/// whose sizes the disk names, held for as long as they are (docs/OPENBSD_BUGS.md, row 1046).
/// `malloc(9)` lets a type hold six tenths of its arena (`kmeminit`'s `ks_limit`), and one that
/// holds more makes the type's next request sleep until something is freed, which a mount
/// never sees. So the mounts together take at most half of the arena, and what is left over is
/// for the type's other requests, whose sizes are the kernel's own.
pub struct UfsmntHold(usize);

impl UfsmntHold {
    /// Room for these pieces, each counted in whole pages; `ENOMEM` when the mounts would hold
    /// too much.
    pub fn new(pieces: &[usize]) -> Result<Self, Errno> {
        let bytes = pieces.iter().try_fold(0usize, |sum, n| {
            sum.checked_add(n.checked_next_multiple_of(PAGE_SIZE)?)
        });
        match bytes {
            Some(n) if ufsmnt_reserve(&UFSMNT_HELD, n, nkmempages()) => Ok(Self(n)),
            _ => Err(Errno::ENOMEM),
        }
    }
}

impl Drop for UfsmntHold {
    fn drop(&mut self) {
        UFSMNT_HELD.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// `held` with `bytes` more, if that is at most half of an arena of `nkmempages` pages. No
/// arena (a host test's) sets no limit.
fn ufsmnt_reserve(held: &AtomicUsize, bytes: usize, nkmempages: i32) -> bool {
    let most = match usize::try_from(nkmempages) {
        Ok(n) if n > 0 => n * PAGE_SIZE / 2,
        _ => usize::MAX,
    };
    held.try_update(Ordering::Relaxed, Ordering::Relaxed, |h| {
        h.checked_add(bytes).filter(|&h| h <= most)
    })
    .is_ok()
}

/// `UM_UFS1`: filesystem type.
pub const UM_UFS1: u64 = 1;
/// `UM_UFS2`.
pub const UM_UFS2: u64 = 2;
/// `UM_EXT2FS`.
pub const UM_EXT2FS: u64 = 3;

/// `QTF_OPENING`: Q_QUOTAON in progress.
pub const QTF_OPENING: u8 = 0x01;
/// `QTF_CLOSING`: Q_QUOTAOFF in progress.
pub const QTF_CLOSING: u8 = 0x02;

/// `VFSTOUFS(mp)`: convert mount ptr to ufsmount ptr, held: a counted handle out of the
/// mount's typed slot, which the caller may keep across the operation's sleeps. `panic(9)`
/// when the mount holds no UFS structure (LZ's check: an unmounted or a non-UFS mount).
pub fn vfstoufs<G: ProcGlue>(mp: &Mount<G>) -> UfsmountRef<G> {
    match mp.node_arc::<Ufsmount<G>>() {
        Some(ump) => ump,
        None => kpanic(format_args!("VFSTOUFS: mount {mp:p} is not a mounted UFS")),
    }
}

/// What the file system of `ip` keeps on its disk contradicts itself, `what` says how: `EIO`,
/// for the caller to give back what it has taken (docs/OPENBSD_BUGS.md, row 1070).
///
/// The console is told, by the name of the file system, which takes no more changes
/// ([`Mount::found_damage`]) and is not marked clean: neither the unmount nor `mount -u` do it,
/// so that fsck(8) runs before it is mounted read-write again.
#[cold]
pub(in crate::fs::ufs) fn ufs_contradiction<G: ProcGlue>(
    ip: &Inode<G>,
    what: fmt::Arguments<'_>,
) -> Errno {
    let mp = ip.mount();
    let ump = ip.ump();
    // By the super-block, not by the mount's flag: `mount -ur` sets that before it has written
    // what is in core.
    let rdonly = match ump.fs.get() {
        Some(UfsSuper::Ffs(fs)) => {
            let rdonly = fs.fs_ronly() != 0;
            if !rdonly {
                fs.set_fs_flags(fs.fs_flags() | FS_UNCLEAN);
            }
            rdonly
        }
        #[cfg(feature = "ext2fs")]
        Some(UfsSuper::Ext2(fs)) => {
            let rdonly = fs.e2fs_ronly.get() != 0;
            if !rdonly {
                fs.set_e2fs_state(fs.e2fs_state() | E2FS_ERRORS);
            }
            rdonly
        }
        None => kpanic(format_args!("ufsmount {ump:p}: no super-block")),
    };
    if !rdonly {
        ump.um_damaged.store(true, Ordering::Relaxed);
    }
    if mp.found_damage(!rdonly) {
        let now = if rdonly {
            ""
        } else {
            " it is read-only from now on,"
        };
        let (name, len) = mp.mntonname();
        let name = core::str::from_utf8(&name[..len]).unwrap_or("?");
        printf(format_args!(
            "{name}: damaged file system: {what};{now} run fsck(8)\n"
        ));
    }
    Errno::EIO
}

/// `EROFS` once [`ufs_contradiction`] found the file system of `ip` damaged: nothing new is
/// written or taken there, also by what had passed the mount's flags when it was found.
#[inline]
pub(in crate::fs::ufs) fn ufs_undamaged<G: ProcGlue>(ip: &Inode<G>) -> Result<(), Errno> {
    if ip.mount().is_damaged() {
        return Err(Errno::EROFS);
    }
    Ok(())
}

/// That `ip` has a link to lose, asked before one of its names, or a directory in it, goes. A
/// count of none or fewer contradicts the name that led to it, and the count of FFS, one lower
/// than its least, is another number than the one in core.
pub(in crate::fs::ufs) fn ufs_has_links<G: ProcGlue>(ip: &Inode<G>) -> Result<(), Errno> {
    let links = match ip.ump().fs.get() {
        #[cfg(feature = "ext2fs")]
        Some(UfsSuper::Ext2(_)) => i32::from(ip.i_e2din().i_e2fs_nlink()),
        _ => ip.dip_nlink(),
    };
    if links > 0 {
        return Ok(());
    }
    Err(ufs_contradiction(
        ip,
        format_args!("inode {} has a name and {links} links", ip.i_number),
    ))
}

/// `MNINDIR(ump)`: indirect pointers per block.
pub fn mnindir<G: ProcGlue>(ump: &Ufsmount<G>) -> u64 {
    ump.um_nindir.get()
}

/// `blkptrtodb(ump, b)`: a block pointer to a disk block.
pub fn blkptrtodb<G: ProcGlue>(ump: &Ufsmount<G>, b: Daddr) -> Daddr {
    b << ump.um_bptrtodb.get()
}

/// `is_sequential(ump, a, b)`: whether `b` follows `a` on the disk.
pub fn is_sequential<G: ProcGlue>(ump: &Ufsmount<G>, a: Daddr, b: Daddr) -> bool {
    b == a.wrapping_add(ump.um_seqinc.get() as Daddr)
}

// EXT2FS's in-core super-block is 8 bytes larger than FFS's, so `ufsmount_u` costs an FFS
// mount those and the enum's tag (the module's deviations).
#[cfg(feature = "ext2fs")]
const _: () = assert!(size_of::<Ext2Superblock>() <= size_of::<Superblock>() + 8);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testfs::TestGlue;

    #[test]
    fn the_mounts_together_hold_at_most_half_of_the_arena() {
        let page = PAGE_SIZE;
        let held = AtomicUsize::new(0);
        // 10 pages: two crafted disks of 40 % each cannot both be in core (row 1046).
        assert!(ufsmnt_reserve(&held, 4 * page, 10));
        assert!(!ufsmnt_reserve(&held, 4 * page, 10));
        assert_eq!(
            held.load(Ordering::Relaxed),
            4 * page,
            "a refusal holds nothing"
        );
        assert!(ufsmnt_reserve(&held, page, 10), "exactly half");
        assert!(!ufsmnt_reserve(&held, 1, 10));
        assert!(!ufsmnt_reserve(&held, usize::MAX, 10));
        assert!(!ufsmnt_reserve(&held, usize::MAX, 0));
        assert!(ufsmnt_reserve(&held, 1 << 40, 0), "no arena, no limit");
    }

    #[test]
    fn a_mounts_block_is_of_the_512_byte_bucket() {
        // With the counted handle's own words before it, at most three.
        let size = size_of::<Ufsmount<TestGlue>>();
        assert!(size > 256 && size + 24 <= 512, "{size}");
    }

    #[test]
    fn what_a_mount_held_comes_back() {
        // Under the lock of every test that mounts one: the count is the process's.
        let _g = crate::testutil::memory();
        let held = || UFSMNT_HELD.load(Ordering::Relaxed);
        let before = held();
        let h = UfsmntHold::new(&[1, PAGE_SIZE, PAGE_SIZE + 1]).unwrap();
        assert_eq!(held(), before + 4 * PAGE_SIZE, "whole pages");
        assert_eq!(UfsmntHold::new(&[usize::MAX]).err(), Some(Errno::ENOMEM));
        assert_eq!(
            UfsmntHold::new(&[usize::MAX / 2, usize::MAX / 2 + 2]).err(),
            Some(Errno::ENOMEM)
        );
        drop(h);
        assert_eq!(held(), before);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/ufs/ufs/ufsmount.h");
        for (name, value) in [
            ("UM_UFS1", UM_UFS1),
            ("UM_UFS2", UM_UFS2),
            ("UM_EXT2FS", UM_EXT2FS),
            ("QTF_OPENING", u64::from(QTF_OPENING)),
            ("QTF_CLOSING", u64::from(QTF_CLOSING)),
        ] {
            assert_eq!(
                crate::reftest::int(&defs, name),
                Some(value as i64),
                "{name}"
            );
        }
    }

    /// `VFSTOUFS` of a mount whose slot holds the structure `ffs_mountfs` hung there: a
    /// counted handle to it; the unmount's take leaves the inodes' handles valid.
    #[test]
    fn vfstoufs_counts_a_handle_out_of_the_mounts_slot() {
        let _g = crate::fs::testfs::setup();
        let mp: &'static Mount<TestGlue> =
            std::boxed::Box::leak(std::boxed::Box::new(Mount::new_unpooled(None)));
        let ump = Ufsmount::<TestGlue>::alloc();
        assert_eq!(MArc::ty(&ump), M_UFSMNT);
        ump.um_nindir.set(4096);
        mp.set_node(MArc::erase(ump.clone()));
        let held = vfstoufs(mp);
        assert!(MArc::ptr_eq(&held, &ump));
        assert_eq!(mnindir(&held), 4096);
        drop(mp.take_node());
        assert_eq!(
            held.um_nindir.get(),
            4096,
            "a holder's handle outlives the unmount"
        );
    }

    #[test]
    #[should_panic(expected = "is not a mounted UFS")]
    fn vfstoufs_of_a_mount_without_the_structure_is_a_panic() {
        let _g = crate::fs::testfs::setup();
        let mp: &'static Mount<TestGlue> =
            std::boxed::Box::leak(std::boxed::Box::new(Mount::new_unpooled(None)));
        mp.set_node(MArc::erase(MArc::new(M_UFSMNT, M_WAITOK, 5u64).unwrap()));
        let _ = vfstoufs(mp);
    }

    #[test]
    fn the_words_give_the_macros() {
        let _locked = crate::testutil::kernel_locked();
        let ump = Ufsmount::<TestGlue>::new();
        ump.um_nindir.set(2048);
        ump.um_bptrtodb.set(4);
        ump.um_seqinc.set(8);
        assert_eq!(mnindir(&ump), 2048);
        assert_eq!(blkptrtodb(&ump, 3), 48);
        assert!(is_sequential(&ump, 100, 108));
        assert!(!is_sequential(&ump, 100, 101));
        assert!(ump.um_mountp.get().is_none());
    }
}
/* </TESTS> */

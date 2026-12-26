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
 * Copyright (c) 1997 Manuel Bouyer.
 * Copyright (c) 1989, 1991, 1993, 1994
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *	notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *	notice, this list of conditions and the following disclaimer in the
 *	documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *	may be used to endorse or promote products derived from this software
 *	without specific prior written permission.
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
 *	@(#)ffs_vfsops.c	8.14 (Berkeley) 11/28/94
 * Modified for ext2fs by Manuel Bouyer.
 */
/* </LICENSES> */

/* <CODE> */
//! The second extended file system's file-system-type operations: mounting
//! (`ext2fs_mountroot`, `ext2fs_mount`, `ext2fs_mountfs` with the super block checks of
//! `e2fs_sbcheck` and the in-core set-up of `e2fs_sbfill`), reloading, unmounting,
//! `statfs`, `sync`, the inode cache's `ext2fs_vget`, file handles, the write-back of the
//! super block and the group descriptors (`ext2fs_sbupdate`, `ext2fs_cgupdate`) and
//! `ext2fs_init`.
//!
//! Upstream: sys/ufs/ext2fs/ext2fs_vfsops.c @ 3ce1f3f79392
//! LZ: sys/ufs/ext2fs/ext2fs_vfsops.rs@3c62ede68802
//!
//! ## Deviations
//! - `ext2fs_vfsops` has no `vfs_sysctl` (the C has none either: the trait's default answers
//!   `EOPNOTSUPP`, as `VFS_SYSCTL`'s NULL slot does); `vfs_quotactl` is the UFS layer's
//!   (`option QUOTA`), as in C.
//! - The group descriptors are allocated zeroed (the C's `mallocarray` leaves them
//!   uninitialised past the last group); the inode's dinode is zeroed before `e2fs_iload`
//!   fills it, so the large-inode fields of a revision 0 file system (128-byte inodes) are
//!   zero, not left over (LZ's).
//! - [`ext2fs_mount`] looks the device name up in a `Nameidata` of its own (`ndinit` around
//!   the kernel copy of the name), as `ffs_mount` does; a mount that is not an update and has
//!   no arguments is `EINVAL` (the C reads through the NULL `args`; only in-kernel callers
//!   pass none). `disk_map` is the kernel's (`dev::disk`, N7.1d; it was
//!   `bsd`'s, reached through `FileGlue::disk_map`); the export list (`um_export`) is the mount's (`Mount::export`,
//!   N6.7b0): [`ext2fs_mount`] updates it with `vfs_export`, [`ext2fs_mountfs`] empties it
//!   where the C's `malloc(M_ZERO)` of the `ufsmount` starts it empty, and `vfs_checkexp` is
//!   `ufs_check_export`'s body, `kernel::fs::export::check`, as ffs's.
//! - [`ext2fs_reload`] reads the descriptors ([`e2fs_gdload`], the end of the C's
//!   `e2fs_sbfill`) before it copies the super block, and refuses one of another shape
//!   (groups, blocks, inodes) with `EINVAL`: what fails leaves the old ones whole, where the C
//!   has loaded the new super block and lost the descriptors (row 1046).
//!   `ext2fs_reload_vnode` releases the buffer of a failed
//!   `bread`, which the C returns without (LZ's).
//! - [`ext2fs_vget`] takes its reference on the device vnode as soon as the inode points at
//!   the mount, before `ufs_ihashins`, as `ffs_vget` does (ffs_vfsops.c:1217-1218), instead of
//!   after `ext2fs_vinit` (ext2fs_vfsops.c:940): `i_devvp` is `i_ump->um_devvp` (inode.h:259),
//!   so `ext2fs_reclaim`'s `vrele(ip->i_devvp)` (ext2fs_vnops.c:1224-1225) runs for an inode
//!   whose `vget` failed half-way too (the `EEXIST` retry and a failed `bread` recycle it, a
//!   `VFIFO` without fifofs leaves it cached), and the C releases there a reference it never
//!   took (LZ's deviation, kept by the user's decision of 2026-11-05).
//! - `rootdev` and `swapdev` are the caller's ([`ext2fs_mountroot`]'s arguments: `bsd`'s
//!   `ROOTDEV` and the machine's `conf.c` until N7); `rootvp` and `swapdev_vp` are
//!   `kernel::fs::init`'s (N9.7), as ffs's.
//! - `e2fs_sbcheck` also refuses, after every check the C makes (so a super block the C
//!   refuses keeps the C's errno and line) and `EIO` with a line of its own as the C refuses
//!   a group of no block, a super block whose `e2fs_ipg` is 0 or (revision 1) whose
//!   `e2fs_inode_size` is no power of two from 128 to the block (0, or more than the block,
//!   and `e2fs_ipb` would be 0): the C
//!   mounts them and divides by zero in [`e2fs_sbfill`] (`e2fs_ipb`, `e2fs_itpg`) and in
//!   `ino_to_cg`/`ino_to_fsba` (`ext2fs.rs`), a trap on amd64 and, on arm64 (`udiv` by 0
//!   answers 0), out-of-bounds inode offsets; the kernel would panic on the division
//!   (docs/OPENBSD_BUGS.md, row 64; the main session's keep of N5.6c3 replaced by the slice
//!   of 2026-12-10, the user's "dale").
//! - A file system that was found damaged while it was mounted (docs/OPENBSD_BUGS.md, row 1070)
//!   keeps `E2FS_ERRORS` in its super block, whatever writes that later, and `mount -u` makes it
//!   read-write again only with `MNT_FORCE`, as ffs's `fs_clean` has it, after a `mount -ur`
//!   too: until a reload reads a super block that fsck(8) has mended (`um_damaged`).
//! - An update to read-only writes what is pending, which the C does not, finds the files that are
//!   mapped to be written too, and writes the inodes of those that it closes by force
//!   (`vfs_end_writes`; docs/OPENBSD_BUGS.md, row 1281).
//! - [`ext2fs_sync`] of a read-only file system panics only when its super block was changed, as
//!   ffs_sync: the C does always, and a suspend syncs every mount (docs/OPENBSD_BUGS.md, row
//!   1283). One that became read-only while a sync slept keeps what its update left in core
//!   (row 1287).
//! - `mount -u` makes the file system read-only, or writable again, only when nothing can fail
//!   any more ([`ext2fs_updated`]), as ffs_mount: the C has done it before it looks at the
//!   device's name, and leaves it so when that is refused (docs/OPENBSD_BUGS.md, row 1286).
//! - It refuses, in the same way, a super block of no group, or whose group descriptors do not
//!   fit in its first group, where they lie (docs/OPENBSD_BUGS.md, row 1046): the C allocates
//!   them by the number of groups the super block gives, so that a crafted image panics
//!   ("allocation too large") or never returns. With `meta_bg`, whose descriptors lie elsewhere,
//!   what `malloc(9)` cannot give is `ENOMEM`. So is one of more inodes in a group than bits in
//!   their map's block and, for a read-write mount and an upgrade to one, one whose
//!   `e2fs_fpg` or `e2fs_icount` leads the allocators past a map or a group.
//! - [`ext2fs_vget`] answers `EIO` for an inode of no group and for one whose size no `off_t`
//!   counts, or no `doff_t` for a directory ([`size_counts`]), and the metadata's blocks are
//!   read whole (`bread_whole`), where the C reads past its arrays (row 1046).
//! - [`ext2fs_mount`]'s upgrade of a read-only mount to read-write (`MNT_WANTRDWR`) runs
//!   `e2fs_sbcheck`'s write checks (ext4's read-only features, a file system to recover,
//!   unknown read-only compatible features: `EROFS` with the C's lines) over the super block
//!   in core, which the C skips: there `mount -u -w` makes writable a file system a
//!   read-write mount refuses, and answers 0 where this answers `EROFS`, the C's own answer
//!   for a read-write mount of the same image (row 65; fixed, the user's decision of
//!   2026-12-11, corrige todas).
//! - [`ext2fs_init`]'s pools answer `EBUSY` on a second call (a host test's), which is the
//!   C's call per `vfsconf` kept; any other error of theirs (the kernel's `ENOMEM` without a
//!   pool backend; the C's `pool_init` cannot fail) is the call's error.
//! - The `struct ext2fs_reload_args`/`struct ext2fs_sync_args` callbacks of
//!   `vfs_mount_foreach_vnode` are closures over those structures.
//!
//! ## Redesign
//! - LZ's `EXT2FS_VFSOPS` (a `bsd` `Vfsops` of function pointers over `bsd`'s mount) ->
//!   `impl Vfs<G> for Ext2fsVfs<G>` and its constant [`Ext2fsVfs::VFS`], which `bsd`'s
//!   `vfsconflist[]` names (`&Ext2fsVfs::<BsdProcGlue>::VFS`); the functions are the C's,
//!   generic over the glue, in its order, each `Vfs` method calling its function (the
//!   `Ffs<G>` shape, named `Ext2fsVfs` since the on-disk `struct ext2fs` is `Ext2fs`; no `VTBL`: the C has no `inode_vtbl` for ext2fs).
//! - The in-core super block is the UFS mount's own `UfsSuper::Ext2` ([`Ext2Superblock`],
//!   `ext2fs.rs`), set once by [`ext2fs_mountfs`] and freed with the counted `Ufsmount`'s last
//!   handle: LZ's `malloc`ed `MExt2fs` cast to a `&'static` (an `unsafe` reference whose
//!   soundness rested on `vflush` reclaiming every inode before the unmount's `free`) and its
//!   link in the glue's `BsdUfsmountG` are gone; `e2fs_sbload`, `e2fs_cgload`, `e2fs_sbsave` and
//!   `e2fs_cgsave` copy between the buffers' tokens and its words, LZ's `e2fs_gd_area` (an
//!   `unsafe` slice over the descriptors' `malloc`) gone.
//! - LZ's `EXT2FS_INODE_POOL` and `EXT2FS_DINODE_POOL` statics (the second a `bsd` `Pool` of
//!   raw items) -> the glue's `UfsTables::ext2fs_ino` and `ext2fs_dino`, typed pools, made by
//!   [`ext2fs_init`] (the C's `pool_init` on each call; a second `init` answers `EBUSY`, kept
//!   as a no-op: the C has no `done` flag).
//! - [`ext2fs_vget`] gives the new vnode the kernel's table (`UfsTables::ext2fs_vops`) and
//!   its inode the UFS mount's handle; the dinode is an `ext2dinopl` item set once into the
//!   inode's `Dinode::Ext2` (`ext2fs_dinode.rs`), dying with the inode's last handle; LZ's
//!   `ptr::write` into a raw pool item and its lent-buffer slice are gone.
//! - LZ's `strlcpy_zero` -> libkern's `strlcpy` over a zeroed array (b2's `mname_copy`).
//! - [`e2fs_sbfill`] computes in the C's widths (the shift of `1024 << e2fs_log_fsize` as
//!   the machine's 32-bit shift), but for the number of groups: `howmany` of the block count
//!   does not wrap ([`E2fsGroups::ncg`]), as the C's does in the last group below 2^32 blocks.
//! - Cost against the C: `VFSTOUFS` is a read of the mount's slot and one count pair per
//!   operation reached from the mount (`statfs`, `sync`, `vget`, `fhtovp`, `unmount`,
//!   `quotactl`), none on a read or a write; a member of the super block is one relaxed load,
//!   a descriptor four (ROADMAP N12's row); the walks of `ext2fs_sync` and `ext2fs_reload` are
//!   the C's over `vfs_mount_foreach_vnode`, `vtoi` a count pair per vnode as ffs's;
//!   `ext2fs_sync_vnode` takes the C's one `splbio` pair per vnode.

use core::marker::PhantomData;
use core::mem::offset_of;
use core::ptr;
use core::sync::atomic::Ordering;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{DEV_BSHIFT, DEV_BSIZE};
use sysdefs::base::types::{Daddr, Dev, Ino, Off, Uid, major};
use sysdefs::dev::disk::DM_OPENBLCK;
use sysdefs::file::dirent::MAXNAMLEN;
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::select::NBBY;
use sysdefs::fs::mount::{
    Fid, MNAMELEN, MNT_FORCE, MNT_LAZY, MNT_LOCAL, MNT_RDONLY, MNT_RELOAD, MNT_UPDATE, MNT_WAIT,
    MNT_WANTRDWR, Statfs, UfsArgs,
};

use hal::cpu::intr::{IPL_BIO, IPL_NONE, splraise};
use hal::mem::malloc::MArc;
use hal::mem::pool::{PR_WAITOK, PoolArc};
use hal::sync::sleep::INFSLP;
use hal::user::UserPtr;

use super::ext2fs::{
    E2FS_ERRORS, E2FS_ISCLEAN, E2FS_MAGIC, E2FS_REV0, E2FS_REV1, E2fsGroups, EXT2_GD_SIZE,
    EXT2F_INCOMPAT_EXTENTS, EXT2F_INCOMPAT_META_BG, EXT2F_INCOMPAT_RECOVER, EXT2F_INCOMPAT_SUPP,
    EXT2F_ROCOMPAT_HUGE_FILE, EXT2F_ROCOMPAT_LARGE_FILE, EXT2F_ROCOMPAT_SPARSE_SUPER,
    EXT2F_ROCOMPAT_SUPP, EXT4F_RO_INCOMPAT_SUPP, Ext2Superblock, Ext2fs, GroupDescs, INCOMPAT,
    LOG_MINBSIZE, MAXMNTLEN, RO_COMPAT, SBLOCK, SBOFF, SBSIZE, cg_has_sb, e2fs_cgload, e2fs_cgsave,
    e2fs_sbload, e2fs_sbsave, fsbtodb, ino_to_fsba, ino_to_fsbo, nindir,
};
use super::ext2fs_alloc::next_gennumber;
use super::ext2fs_dinode::{
    EXT2_FIRSTINO, EXT2_MAXSYMLINKLEN, EXT2_REV0_DINODE_SIZE, EXT2_ROOTINO, Ext2Inode, e2fs_iload,
};
use super::ext2fs_inode::ext2fs_setsize;
use super::ext2fs_subr::ext2fs_vinit;
use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::fs::bio::{bawrite, bread_whole, bread_whole_or_release, brelse, bwrite, getblk_whole};
use crate::fs::export::{ExportGrant, check, vfs_export};
use crate::fs::init::{rootvp, set_rootvp, set_swapdev_vp};
use crate::fs::lookup::{namei, ndinit};
use crate::fs::mount::{Mount, Vfsconf, mountlist_insert_tail, vfs_mount_free, vfs_unbusy};
use crate::fs::namei::{FOLLOW, LOOKUP, NiDirp};
use crate::fs::spec::devsw;
use crate::fs::subr::{
    bdevvp, copy_statfs_info, getnewvnode, vcount, vflush, vfs, vfs_end_writes,
    vfs_mount_foreach_vnode, vfs_mountedon, vfs_rootmountalloc, vget, vgonel, vinvalbuf, vput,
    vref, vrele,
};
use crate::fs::ufs::ffs::ffs_vfsops::mname_copy;
use crate::fs::ufs::ufs::dinode::{IFMT, IFREG, Ufsino};
use crate::fs::ufs::ufs::inode::{
    Dinode, IN_ACCESS, IN_CHANGE, IN_MODIFIED, IN_UPDATE, Inode, InodeInit, Ufid, size_counts, vtoi,
};
use crate::fs::ufs::ufs::quota::ufs_quotactl;
use crate::fs::ufs::ufs::ufs_ihash::{ufs_ihashget, ufs_ihashins};
use crate::fs::ufs::ufs::ufs_vfsops::{stale, ufs_init, ufs_root, ufs_start};
use crate::fs::ufs::ufs::ufsmount::{UM_EXT2FS, Ufsmount, UfsmountRef, vfstoufs};
use crate::fs::vnode::{
    FORCECLOSE, LK_EXCLUSIVE, LK_NOWAIT, LK_RETRY, V_SAVE, VBAD, VBLK, VNON, VT_EXT2FS, Vnode,
    vn_lock,
};
use crate::fs::vops::{Cred, Nd, VFS_VGET, Vfs, vop_close, vop_fsync, vop_open, vop_unlock};
use crate::net::mbuf::Mbuf;
use crate::proc::{ProcGlue, Thread};
use crate::time::inittodr;
use crate::time::tc::gettime;

/// The second extended file system of the glue `G`: `ext2fs_vfsops` ([`Ext2fsVfs::VFS`]). Its
/// vnode tables are the glue's `UfsTables::ext2fs_vops` and `ext2fs_specvops`
/// (`ext2fs_vnops.rs`); the C has no `inode_vtbl` for ext2fs.
pub struct Ext2fsVfs<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> Ext2fsVfs<G> {
    /// `ext2fs_vfsops`: the table a mount's `mnt_op` names (`vfsconflist[]`'s `"ext2fs"`).
    pub const VFS: Ext2fsVfs<G> = Ext2fsVfs(PhantomData);
}

/// `struct ext2fs_sync_args`.
struct Ext2fsSyncArgs<'a, G: ProcGlue> {
    /// `allerror`.
    allerror: Result<(), Errno>,
    /// `waitfor`.
    waitfor: i32,
    /// `nlink0`.
    nlink0: i32,
    /// `inflight`.
    inflight: i32,
    /// `p`.
    p: &'a Thread<G>,
    /// `cred`.
    cred: Cred<'a>,
}

/// `ext2fs_init` (`vfs_init`): the inode and dinode pools, then the UFS layer. A second
/// call (a host test's) keeps the pools made first: their `init` answers `EBUSY`.
pub fn ext2fs_init<G: ProcGlue>(_vfsp: &'static Vfsconf<G>) -> Result<(), Errno> {
    let t = &vfs::<G>().ufs;
    match t.ext2fs_ino.init_recorded(IPL_NONE, PR_WAITOK, "ext2inopl") {
        Ok(()) | Err(Errno::EBUSY) => {}
        Err(e) => return Err(e),
    }
    match t.ext2fs_dino.init(IPL_NONE, PR_WAITOK, "ext2dinopl") {
        Ok(()) | Err(Errno::EBUSY) => {}
        Err(e) => return Err(e),
    }

    ufs_init::<G>(vfs::<G>().initialvnodes.load(Ordering::Relaxed))
}

/// `memset(fs->e2fs_fsmnt, 0, sizeof(fs->e2fs_fsmnt)); strlcpy(fs->e2fs_fsmnt, name, ..)`.
fn e2fs_set_fsmnt(fs: &Ext2Superblock, name: &[u8]) {
    let mut m = [0u8; MAXMNTLEN];
    libkern::string::strlcpy::strlcpy(&mut m, name);
    fs.set_fsmnt(&m);
}

/// `memset(fs->e2fs.e2fs_fsmnt, 0, ..); strlcpy(fs->e2fs.e2fs_fsmnt, name, ..)`: the "last
/// mounted on" name in the super block, kept by revision 1 file systems.
fn e2fs_set_sb_fsmnt(fs: &Ext2Superblock, name: &[u8]) {
    let mut m = [0u8; 64];
    libkern::string::strlcpy::strlcpy(&mut m, name);
    fs.write_bytes(offset_of!(Ext2fs, e2fs_fsmnt), &m);
}

/// `ext2fs_mountroot`: called by `main()` when ext2fs is going to be mounted as root: the
/// vnodes of `swapdev` and `rootdev` (into `swapdev_vp` and `rootvp`), the root mount of
/// `"ext2fs"`, the mount list, and the clock set from the super block's write time.
pub fn ext2fs_mountroot<G: ProcGlue>(rootdev: Dev, swapdev: Dev) -> Result<(), Errno> {
    G::with_curproc(|p| {
        let Some(p) = p else {
            kpanic(format_args!("ext2fs_mountroot: no curproc"));
        };

        // Get vnodes for swapdev and rootdev.
        set_swapdev_vp::<G>(None);
        let made = bdevvp::<G>(swapdev).and_then(|vp| {
            set_swapdev_vp(vp);
            bdevvp::<G>(rootdev)
        });
        let Ok(Some(rvp)) = made else {
            kpanic(format_args!("ext2fs_mountroot: can't setup bdevvp's"));
        };
        set_rootvp(Some(rvp));

        let mp = match vfs_rootmountalloc::<G>(b"ext2fs", b"root_device") {
            Ok(mp) => mp,
            Err(e) => {
                vrele(rvp);
                return Err(e);
            }
        };

        if let Err(e) = ext2fs_mountfs(rvp, mp, p) {
            vfs_unbusy(mp);
            vfs_mount_free(mp);
            vrele(rvp);
            return Err(e);
        }

        mountlist_insert_tail(mp);
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        let (name, len) = mp.mntonname();
        e2fs_set_fsmnt(fs, &name[..len]);
        if fs.e2fs_rev() > E2FS_REV0 {
            e2fs_set_sb_fsmnt(fs, &name[..len]);
        }
        let mut st = mp.stat();
        let _ = ext2fs_statfs(mp, &mut st, p);
        mp.with_stat(|sp| *sp = st);
        vfs_unbusy(mp);
        inittodr(i64::from(fs.e2fs_wtime()));
        Ok(())
    })
}

/// What an update that nothing can refuse any more makes of the file system: read-only
/// (`ronly`), the group descriptors written and the super block, clean unless it has errors; or
/// writable again. Nothing, if it is that already.
fn ext2fs_updated<G: ProcGlue>(ump: &Ufsmount<G>, ronly: i8) {
    let fs = ump.um_e2fs();
    if ronly == fs.e2fs_ronly.get() {
        return;
    }
    if ronly != 0 {
        if ext2fs_cgupdate(ump, MNT_WAIT).is_ok() && fs.e2fs_state() & E2FS_ERRORS == 0 {
            fs.set_e2fs_state(E2FS_ISCLEAN);
            let _ = ext2fs_sbupdate(ump, MNT_WAIT);
        }
        fs.e2fs_ronly.set(1);
        fs.e2fs_fmod.set(0);
    } else {
        fs.e2fs_ronly.set(0);
        if fs.e2fs_state() == E2FS_ISCLEAN {
            fs.set_e2fs_state(0);
        } else {
            fs.set_e2fs_state(E2FS_ERRORS);
        }
        fs.e2fs_fmod.set(1);
    }
}

/// `ext2fs_mount` (`vfs_mount`): mount system call. `data` is the kernel copy of the user's
/// `struct ufs_args` (empty for the C's NULL).
pub fn ext2fs_mount<G: ProcGlue>(
    mp: &'static Mount<G>,
    path: &[u8],
    data: &mut [u8],
    ndp: &mut Nd<'_, G>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let args = hal::user::pod_from_bytes::<UfsArgs>(data);
    let mut ump: Option<UfsmountRef<G>> = None;
    let mut ronly = 0;
    let mut fname = [0u8; MNAMELEN];
    let mut fspec = [0u8; MNAMELEN];

    // If updating, check whether changing from read-only to read/write; if there is no
    // device name, that's all we do.
    if mp.flag() & MNT_UPDATE != 0 {
        let u: &UfsmountRef<G> = ump.insert(vfstoufs(mp));
        let fs = u.um_e2fs();
        // Not in the C (row 1070): what was found damaged is not writable again without force,
        // until fsck(8) ran and it was read again.
        let mended = || {
            let damaged = u.um_damaged.load(Ordering::Relaxed);
            if damaged && mp.flag() & (MNT_WANTRDWR | MNT_FORCE) == MNT_WANTRDWR {
                printf(format_args!(
                    "WARNING: R/W mount of {} denied.  Filesystem is not clean - run fsck\n",
                    fs.fsmnt()
                ));
                return Err(Errno::EROFS);
            }
            Ok(())
        };
        if mp.flag() & MNT_RELOAD == 0 {
            mended()?;
        }
        ronly = fs.e2fs_ronly.get();
        if ronly == 0 && mp.flag() & MNT_RDONLY != 0 {
            vfs_end_writes(mp, p, |flags| ext2fs_flushfiles(mp, flags, p))?;
            ronly = 1;
        }
        if mp.flag() & MNT_RELOAD != 0 {
            ext2fs_reload(mp, ndp.ni_cnd.cn_cred, p)?;
            mended()?;
        }
        if ronly != 0 && mp.flag() & MNT_WANTRDWR != 0 {
            // Not in the C (docs/OPENBSD_BUGS.md, row 65): the upgrade is refused for what a
            // read-write mount refuses, `e2fs_sbcheck`'s write checks over the super block in
            // core (a revision 0 one has no features to check, as there).
            if fs.e2fs_rev() != E2FS_REV0 {
                e2fs_sbcheck_features(
                    fs.e2fs_features_incompat(),
                    fs.e2fs_features_rocompat(),
                    false,
                )?;
            }
            let mut sb = [0u8; SBSIZE];
            e2fs_sbsave(fs, &mut sb);
            e2fs_sbcheck_maps(&sb)?;
            ronly = 0;
        }
        match &args {
            Some(a) if a.fspec != 0 => {}
            // No device named.
            _ => {
                if let Some(a) = &args {
                    // Process export requests.
                    vfs_export(mp, mp.export(), &a.export_info)?;
                }
                ext2fs_updated(u, ronly);
                return Ok(()); // success
            }
        }
    }

    // Not an update, or updating the name: look up the name and verify that it refers to a
    // sensible block device.
    let Some(a) = &args else {
        return Err(Errno::EINVAL);
    };
    UserPtr::<u8>::new(a.fspec).copyinstr(&mut fspec)?;

    if !crate::dev::disk::disk_map(&fspec, &mut fname, DM_OPENBLCK) {
        fname = fspec;
    }

    let flen = fname.iter().position(|&c| c == 0).unwrap_or(MNAMELEN);
    let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::Sys(&fname[..flen]), p);
    namei(&mut nd)?;
    let Some(devvp) = nd.ni_vp else {
        return Err(Errno::ENOENT);
    };

    let error: Errno = 'error_devvp: {
        if devvp.vtype() != VBLK {
            break 'error_devvp Errno::ENOTBLK;
        }
        if major(devvp.rdev()) >= devsw::<G>().nblkdev() {
            break 'error_devvp Errno::ENXIO;
        }
        if mp.flag() & MNT_UPDATE == 0 {
            if let Err(e) = ext2fs_mountfs(devvp, mp, p) {
                break 'error_devvp e;
            }
        } else {
            let Some(u) = &ump else {
                kpanic(format_args!("ext2fs_mount: update without ufsmount"));
            };
            if !ptr::eq(devvp, u.devvp()) {
                break 'error_devvp Errno::EINVAL; // XXX needs translation
            }
            vrele(devvp);
            ext2fs_updated(u, ronly);
        }
        let u = vfstoufs(mp);
        let fs = u.um_e2fs();

        e2fs_set_fsmnt(fs, path);
        if fs.e2fs_rev() > E2FS_REV0 {
            let (name, len) = mp.mntonname();
            e2fs_set_sb_fsmnt(fs, &name[..len]);
        }
        let fsmnt = fs.fsmnt();
        let mut onname = [0u8; MNAMELEN];
        let n = fsmnt.as_bytes().len().min(MNAMELEN);
        onname[..n].copy_from_slice(&fsmnt.as_bytes()[..n]);
        mp.with_stat(|sp| {
            sp.f_mntonname = onname;
            mname_copy(&mut sp.f_mntfromname, &fname);
            mname_copy(&mut sp.f_mntfromspec, &fspec);
            sp.mount_info.__align[..UfsArgs::SIZE].copy_from_slice(&data[..UfsArgs::SIZE]);
        });

        if fs.e2fs_fmod.get() != 0 {
            // XXX
            fs.e2fs_fmod.set(0);
            if fs.e2fs_state() == 0 {
                fs.set_e2fs_wtime(gettime() as u32);
            } else {
                let from = mp.stat().f_mntfromname;
                printf(format_args!(
                    "{}: file system not clean; please fsck(8)\n",
                    Str(&from)
                ));
            }
            let _ = ext2fs_cgupdate(&u, MNT_WAIT);
        }

        return Ok(());
    };

    // error_devvp: error with devvp held.
    vrele(devvp);
    Err(error)
}

/// Whether the size of an inode just read is one (`size_counts`): `ext2fs_size()`, of an inode
/// that is not in core yet. Only a regular file has the high half.
fn disk_inode_counts(din: &Ext2Inode) -> bool {
    let mode = u32::from(din.i_e2fs_mode());
    let mut size = u64::from(din.i_e2fs_size());
    if mode & IFMT == IFREG {
        size |= u64::from(din.i_e2fs_size_hi()) << 32;
    }
    size_counts(mode, size)
}

/// `ext2fs_reload_vnode`: steps 4 to 6 of [`ext2fs_reload`] for one vnode.
fn ext2fs_reload_vnode<G: ProcGlue>(
    vp: &'static Vnode<G>,
    fs: &Ext2Superblock,
    p: &Thread<G>,
    cred: Cred<'_>,
    devvp: &'static Vnode<G>,
) -> Result<(), Errno> {
    // Step 4: invalidate all inactive vnodes.
    if vp.usecount() == 0 {
        vgonel(vp, Some(p));
        return Ok(());
    }

    // Step 5: invalidate all cached file data.
    if vget(vp, LK_EXCLUSIVE).is_err() {
        return Ok(());
    }

    if vinvalbuf(vp, 0, cred, Some(p), 0, INFSLP).is_err() {
        kpanic(format_args!("ext2fs_reload: dirty2"));
    }
    // Step 6: re-read inode data for all active vnodes.
    let ip = vtoi(vp);
    let (t, error) = bread_whole(
        &devvp.bufs,
        fsbtodb(fs, Daddr::from(ino_to_fsba(fs, ip.i_number))),
        fs.e2fs_bsize.get(),
    );
    let off = ino_to_fsbo(fs, ip.i_number) as usize * fs.dinode_size();
    let error = error.and_then(|()| {
        // Looked at before it is the inode in core.
        let new = Ext2Inode::new();
        e2fs_iload(fs, &t.bytes()[off..], &new);
        if disk_inode_counts(&new) {
            Ok(())
        } else {
            Err(Errno::EIO)
        }
    });
    if let Err(e) = error {
        brelse(t);
        drop(ip);
        vput(vp);
        return Err(e);
    }
    e2fs_iload(fs, &t.bytes()[off..], ip.i_e2din());
    brelse(t);
    drop(ip);
    vput(vp);
    Ok(())
}

/// `ext2fs_maxfilesize`: the largest file the block pointers can map, and the disk addresses
/// can reach.
fn ext2fs_maxfilesize(fs: &Ext2Superblock) -> Off {
    let huge = fs.e2fs_features_rocompat() & EXT2F_ROCOMPAT_HUGE_FILE != 0;
    let bsize = Off::from(fs.e2fs_bsize.get());
    let b = bsize / 4;

    let sectors: u64 = if huge {
        (1 << 48) - 1
    } else {
        u64::from(u32::MAX)
    };
    let physically = (sectors << DEV_BSHIFT) as Off;
    let logically = (12 + b + b * b + b * b * b) * bsize;

    logically.min(physically)
}

/// The groups of the super block in `sb` (the buffer's bytes, which `e2fs_sbcheck` accepts).
fn e2fs_groups(sb: &[u8]) -> E2fsGroups {
    E2fsGroups::new(
        sb_le32(sb, offset_of!(Ext2fs, e2fs_bcount)),
        sb_le32(sb, offset_of!(Ext2fs, e2fs_first_dblock)),
        sb_le32(sb, offset_of!(Ext2fs, e2fs_bpg)),
        sb_le32(sb, offset_of!(Ext2fs, e2fs_log_bsize)),
    )
}

/// The end of the C's `e2fs_sbfill`: the group descriptors read from the disk, all of them or
/// none, before the super block they are of is the mount's (docs/OPENBSD_BUGS.md, row 1046: a
/// reload that fails half way leaves the C's old super block with no descriptors).
pub(crate) fn e2fs_gdload<G: ProcGlue>(
    devvp: &'static Vnode<G>,
    groups: &E2fsGroups,
) -> Result<GroupDescs, Errno> {
    let bsize = groups.bsize();
    let per_block = bsize / EXT2_GD_SIZE;
    let ngdb = groups.ngdb() as usize;
    let gd = GroupDescs::new(ngdb, bsize)?;

    for i in 0..ngdb {
        let dblk = i64::from(bsize <= 1024) + i as i64 + 1;
        // XXX assume hardware block size == 512
        let blkno = dblk << (groups.log_bsize + 1);
        let t = bread_whole_or_release(&devvp.bufs, blkno, bsize as i32)?;
        e2fs_cgload(t.bytes(), &gd, i * per_block, bsize);
        brelse(t);
    }

    Ok(gd)
}

/// `e2fs_sbfill`: compute the in-memory values of the super block just loaded into `fs`, whose
/// group descriptors `gd` are ([`e2fs_gdload`]).
pub(crate) fn e2fs_sbfill(fs: &Ext2Superblock, gd: GroupDescs) {
    // XXX assume hardware block size == 512
    let log_bsize = fs.e2fs_log_bsize();
    let groups = E2fsGroups::new(
        fs.e2fs_bcount(),
        fs.e2fs_first_dblock(),
        fs.e2fs_bpg(),
        log_bsize,
    );
    fs.e2fs_ncg.set(groups.ncg() as i32);
    fs.e2fs_fsbtodb.set(log_bsize as i32 + 1);
    fs.e2fs_bsize.set(1024 << log_bsize);
    fs.e2fs_bshift.set((LOG_MINBSIZE + log_bsize) as i32);
    fs.e2fs_fsize.set(1024i32.wrapping_shl(fs.e2fs_log_fsize()));

    fs.e2fs_qbmask.set(i64::from(fs.e2fs_bsize.get() - 1));
    fs.e2fs_bmask.set(!(fs.e2fs_qbmask.get() as i32));

    fs.e2fs_ipb
        .set(fs.e2fs_bsize.get() / fs.dinode_size() as i32);
    fs.e2fs_itpg
        .set((fs.e2fs_ipg() / fs.e2fs_ipb.get() as u32) as i32);

    fs.e2fs_ngdb.set(groups.ngdb() as i32);
    fs.set_gd(gd);

    if fs.e2fs_features_rocompat() & EXT2F_ROCOMPAT_LARGE_FILE == 0 || fs.e2fs_rev() == E2FS_REV0 {
        fs.e2fs_maxfilesize.set(Off::from(i32::MAX));
    } else {
        fs.e2fs_maxfilesize.set(ext2fs_maxfilesize(fs));
    }

    if fs.e2fs_features_incompat() & EXT2F_INCOMPAT_EXTENTS != 0 {
        fs.e2fs_maxfilesize.set(fs.e2fs_maxfilesize.get() * 4);
    }
}

/// Whether the super block in `sb` has the groups, the blocks and the inodes of the one in
/// core, which fsck(8) never changes; the C reloads another (docs/OPENBSD_BUGS.md, row 1046).
fn e2fs_same_shape(sb: &[u8], fs: &Ext2Superblock) -> bool {
    let groups = e2fs_groups(sb);
    let isize = if sb_le32(sb, offset_of!(Ext2fs, e2fs_rev)) > E2FS_REV0 {
        sb_le16(sb, offset_of!(Ext2fs, e2fs_inode_size)) as usize
    } else {
        EXT2_REV0_DINODE_SIZE
    };
    groups.ncg() == fs.e2fs_ncg.get() as u32
        && groups.bsize() == fs.e2fs_bsize.get() as usize
        && sb_le32(sb, offset_of!(Ext2fs, e2fs_ipg)) == fs.e2fs_ipg()
        && isize == fs.dinode_size()
}

/// `ext2fs_reload`: reload all incore data for a filesystem (used after running fsck on the
/// root filesystem and finding things to fix). The filesystem must be mounted read-only.
///
/// Things to do to update the mount:
///  1) invalidate all cached meta-data.
///  2) re-read superblock from disk.
///  3) re-read summary information from disk.
///  4) invalidate all inactive vnodes.
///  5) invalidate all cached file data.
///  6) re-read inode data for all active vnodes.
pub fn ext2fs_reload<G: ProcGlue>(
    mountp: &'static Mount<G>,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    if mountp.flag() & MNT_RDONLY == 0 {
        return Err(Errno::EINVAL);
    }
    // Step 1: invalidate all cached meta-data.
    let ump = vfstoufs(mountp);
    let devvp = ump.devvp();
    let _ = vn_lock(devvp, LK_EXCLUSIVE | LK_RETRY);
    let error = vinvalbuf(devvp, 0, cred, Some(p), 0, INFSLP);
    let _ = vop_unlock(devvp);
    if error.is_err() {
        kpanic(format_args!("ext2fs_reload: dirty1"));
    }

    // Step 2: re-read superblock from disk.
    let (t, error) = bread_whole(&devvp.bufs, SBOFF / (DEV_BSIZE as Daddr), SBSIZE as i32);
    if let Err(e) = error {
        brelse(t);
        return Err(e);
    }
    if let Err(e) = e2fs_sbcheck(t.bytes(), mountp.flag() & MNT_RDONLY != 0) {
        brelse(t);
        return Err(e);
    }

    // Load group descriptors, copy in the new superblock and compute in-memory values: the
    // old ones stay, whole, until all of it was read.
    let fs = ump.um_e2fs();
    let groups = e2fs_groups(t.bytes());
    let gd = if e2fs_same_shape(t.bytes(), fs) {
        e2fs_gdload(devvp, &groups)
    } else {
        // What the inodes and buffers in core were made with: they would not fit a new one.
        Err(Errno::EINVAL)
    };
    match gd {
        Ok(gd) => {
            e2fs_sbload(t.bytes(), fs);
            brelse(t);
            e2fs_sbfill(fs, gd);
            if fs.e2fs_state() & E2FS_ERRORS == 0 {
                ump.um_damaged.store(false, Ordering::Relaxed);
            }
        }
        Err(e) => {
            brelse(t);
            return Err(e);
        }
    }

    vfs_mount_foreach_vnode(mountp, &mut |vp| {
        ext2fs_reload_vnode(vp, fs, p, cred, devvp)
    })
}

/// `ext2fs_mountfs`: common code for mount and mountroot.
pub fn ext2fs_mountfs<G: ProcGlue>(
    devvp: &'static Vnode<G>,
    mp: &'static Mount<G>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let dev = devvp.rdev();
    let cred = Cred::real(p.ucred());
    // Disallow multiple mounts of the same device. Disallow mounting of a device that is
    // currently in use (except for root, which might share swap device for miniroot). Flush
    // out any old buffers remaining from a previous use.
    vfs_mountedon(devvp)?;
    if vcount(devvp) > 1 && !rootvp::<G>().is_some_and(|r| ptr::eq(r, devvp)) {
        return Err(Errno::EBUSY);
    }
    let _ = vn_lock(devvp, LK_EXCLUSIVE | LK_RETRY);
    let error = vinvalbuf(devvp, V_SAVE, cred, Some(p), 0, INFSLP);
    let _ = vop_unlock(devvp);
    error?;

    let ronly = mp.flag() & MNT_RDONLY != 0;
    let omode = if ronly { FREAD } else { FREAD | FWRITE };
    vop_open(devvp, omode, Cred::FSCRED, p)?;

    let mut bp = None;
    let mut ump: Option<UfsmountRef<G>> = None;

    let error: Errno = 'out: {
        // Read the superblock from disk.
        let (t, error) = bread_whole(&devvp.bufs, SBOFF / (DEV_BSIZE as Daddr), SBSIZE as i32);
        let t = bp.insert(t);
        if let Err(e) = error {
            break 'out e;
        }
        if let Err(e) = e2fs_sbcheck(t.bytes(), ronly) {
            break 'out e;
        }

        let u: &UfsmountRef<G> = ump.insert(Ufsmount::alloc());
        // The zeroed structure's export list (the mount's own).
        mp.export().clear();
        // ump->um_e2fs = malloc(sizeof(struct m_ext2fs), M_UFSMNT, M_WAITOK | M_ZERO).
        let fs = Ext2Superblock::new();

        // Load group descriptors, copy in the superblock and compute in-memory values.
        let gd = match e2fs_gdload(devvp, &e2fs_groups(t.bytes())) {
            Ok(gd) => gd,
            Err(e) => break 'out e,
        };
        e2fs_sbload(t.bytes(), &fs);
        e2fs_sbfill(&fs, gd);
        if let Some(t) = bp.take() {
            brelse(t);
        }
        fs.e2fs_ronly.set(i8::from(ronly));
        u.um_fstype.set(UM_EXT2FS);

        if !ronly {
            if fs.e2fs_state() == E2FS_ISCLEAN {
                fs.set_e2fs_state(0);
            } else {
                fs.set_e2fs_state(E2FS_ERRORS);
            }
            fs.e2fs_fmod.set(1);
        }

        u.set_um_e2fs(fs);
        let fs = u.um_e2fs();
        mp.set_node(MArc::erase(u.clone()));
        mp.with_stat(|sp| {
            sp.f_fsid.val[0] = dev;
            sp.f_fsid.val[1] = mp.vfc().vfc_typenum;
            sp.f_namemax = MAXNAMLEN as u32;
        });
        mp.set_flag(mp.flag() | MNT_LOCAL);
        u.um_mountp.set(Some(mp));
        u.um_dev.set(dev);
        u.um_devvp.set(Some(devvp));
        u.um_nindir.set(nindir(fs) as u64);
        u.um_bptrtodb.set(fs.e2fs_fsbtodb.get() as u64);
        u.um_seqinc.set(1); // no frags
        u.um_maxsymlinklen.set(EXT2_MAXSYMLINKLEN as u32);
        devvp.set_specmountpoint(Some(mp));
        return Ok(());
    };

    // out:
    if devvp.has_specinfo() {
        devvp.set_specmountpoint(None);
    }
    if let Some(t) = bp {
        brelse(t);
    }
    let _ = vn_lock(devvp, LK_EXCLUSIVE | LK_RETRY);
    let _ = vop_close(devvp, omode, cred, Some(p));
    let _ = vop_unlock(devvp);
    if ump.is_some() {
        // `free(ump->um_e2fs); free(ump); mp->mnt_data = NULL`: the last handle, `ump`, frees
        // the structure and the super block in it.
        drop(mp.take_node());
    }
    drop(ump);
    Err(error)
}

/// `ext2fs_unmount` (`vfs_unmount`): unmount system call.
pub fn ext2fs_unmount<G: ProcGlue>(
    mp: &'static Mount<G>,
    mntflags: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let mut flags = 0;
    if mntflags & MNT_FORCE != 0 {
        flags |= FORCECLOSE;
    }
    ext2fs_flushfiles(mp, flags, p)?;
    let ump = vfstoufs(mp);
    let fs = ump.um_e2fs();

    if fs.e2fs_ronly.get() == 0
        && ext2fs_cgupdate(&ump, MNT_WAIT).is_ok()
        && fs.e2fs_state() & E2FS_ERRORS == 0
    {
        fs.set_e2fs_state(E2FS_ISCLEAN);
        let _ = ext2fs_sbupdate(&ump, MNT_WAIT);
    }

    let devvp = ump.devvp();
    if devvp.vtype() != VBAD {
        devvp.set_specmountpoint(None);
    }
    let _ = vn_lock(devvp, LK_EXCLUSIVE | LK_RETRY);
    let omode = if fs.e2fs_ronly.get() != 0 {
        FREAD
    } else {
        FREAD | FWRITE
    };
    let _ = vop_close(devvp, omode, Cred::NOCRED, Some(p));
    vput(devvp);
    // free(fs->e2fs_gd); free(fs); free(ump); mp->mnt_data = NULL: the mount's handle goes;
    // the inodes' went with `vflush`, so this call's, dropped on return, is the last and frees
    // the structure with its super block and descriptors.
    drop(mp.take_node());
    mp.set_flag(mp.flag() & !MNT_LOCAL);
    Ok(())
}

/// `ext2fs_flushfiles`: flush out all the files in a filesystem.
pub fn ext2fs_flushfiles<G: ProcGlue>(
    mp: &'static Mount<G>,
    flags: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let ump = vfstoufs(mp);
    // Flush all the files.
    vflush(mp, None, flags)?;
    // Flush filesystem metadata.
    let devvp = ump.devvp();
    let _ = vn_lock(devvp, LK_EXCLUSIVE | LK_RETRY);
    let error = vop_fsync(devvp, Cred::real(p.ucred()), MNT_WAIT, p);
    let _ = vop_unlock(devvp);
    error
}

/// `ext2fs_statfs` (`vfs_statfs`): get file system statistics.
pub fn ext2fs_statfs<G: ProcGlue>(
    mp: &'static Mount<G>,
    sbp: &mut Statfs,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    let ump = vfstoufs(mp);
    let fs = ump.um_e2fs();
    if fs.e2fs_magic() != E2FS_MAGIC {
        kpanic(format_args!("ext2fs_statfs"));
    }

    // Compute the overhead (FS structures)
    let ncg = fs.e2fs_ncg.get();
    let overhead_per_group: u32 = 1 /* block bitmap */ + 1 /* inode bitmap */
        + fs.e2fs_itpg.get() as u32;
    let mut overhead = fs
        .e2fs_first_dblock()
        .wrapping_add((ncg as u32).wrapping_mul(overhead_per_group));
    let ngroups = if fs.e2fs_rev() > E2FS_REV0
        && fs.e2fs_features_rocompat() & EXT2F_ROCOMPAT_SPARSE_SUPER != 0
    {
        (0..ncg).filter(|&i| cg_has_sb(i)).count() as u32
    } else {
        ncg as u32
    };
    overhead = overhead.wrapping_add(ngroups.wrapping_mul(1 + fs.e2fs_ngdb.get() as u32));

    sbp.f_bsize = fs.e2fs_bsize.get() as u32;
    sbp.f_iosize = fs.e2fs_bsize.get() as u32;
    sbp.f_blocks = u64::from(fs.e2fs_bcount().wrapping_sub(overhead));
    sbp.f_bfree = u64::from(fs.e2fs_fbcount());
    sbp.f_bavail = sbp.f_bfree as i64 - i64::from(fs.e2fs_rbcount());
    sbp.f_files = u64::from(fs.e2fs_icount());
    sbp.f_ffree = u64::from(fs.e2fs_ficount());
    sbp.f_favail = i64::from(fs.e2fs_ficount());
    copy_statfs_info(sbp, mp);

    Ok(())
}

/// `ext2fs_sync_vnode`: write back one (modified) inode for [`ext2fs_sync`] (the C's callback
/// always answers 0).
fn ext2fs_sync_vnode<G: ProcGlue>(vp: &'static Vnode<G>, esa: &mut Ext2fsSyncArgs<'_, G>) {
    if vp.vtype() == VNON {
        return;
    }

    let ip = vtoi(vp);
    let mut nlink0 = 0;

    if ip.i_e2din().i_e2fs_nlink() == 0 {
        nlink0 = 1;
    }

    let s = splraise(IPL_BIO);
    let skip = ip.i_flag.get() & (IN_ACCESS | IN_CHANGE | IN_MODIFIED | IN_UPDATE) == 0
        && vp.bufs.dirty_is_empty();
    drop(s);
    drop(ip);

    'end: {
        if skip {
            break 'end;
        }

        if vget(vp, LK_EXCLUSIVE | LK_NOWAIT).is_err() {
            esa.inflight = (esa.inflight + 1).min(65536);
            break 'end;
        }

        if let Err(e) = vop_fsync(vp, esa.cred, esa.waitfor, esa.p) {
            esa.allerror = Err(e);
        }
        vput(vp);
    }
    // end:
    esa.nlink0 = (esa.nlink0 + nlink0).min(65536);
}

/// `ext2fs_sync` (`vfs_sync`): go through the disk queues to initiate sandbagged IO; go
/// through the inodes to write those that have been modified; initiate the writing of the
/// super block if it has been modified.
///
/// Should always be called with the mount point locked.
pub fn ext2fs_sync<G: ProcGlue>(
    mp: &'static Mount<G>,
    waitfor: i32,
    stall: i32,
    cred: Cred<'_>,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let ump = vfstoufs(mp);
    let fs = ump.um_e2fs();
    let mut allerror = Ok(());
    // As ffs's: the C's is of every read-only one, which a suspend syncs too
    // (docs/OPENBSD_BUGS.md, row 1283).
    if fs.e2fs_fmod.get() != 0 && fs.e2fs_ronly.get() != 0 {
        printf(format_args!("fs = {}\n", fs.fsmnt()));
        kpanic(format_args!("update: rofs mod"));
    }

    // Write back each (modified) inode.
    let mut esa = Ext2fsSyncArgs {
        allerror: Ok(()),
        waitfor,
        nlink0: 0,
        inflight: 0,
        p,
        cred,
    };

    let _ = vfs_mount_foreach_vnode(mp, &mut |vp| {
        ext2fs_sync_vnode(vp, &mut esa);
        Ok(())
    });
    if esa.allerror.is_err() {
        allerror = esa.allerror;
    }

    // Force stale file system control information to be flushed.
    if waitfor != MNT_LAZY {
        let devvp = ump.devvp();
        let _ = vn_lock(devvp, LK_EXCLUSIVE | LK_RETRY);
        if let Err(e) = vop_fsync(devvp, cred, waitfor, p) {
            allerror = Err(e);
        }
        let _ = vop_unlock(devvp);
    }
    // Write back modified superblock.
    let state = fs.e2fs_state();
    let fmod = fs.e2fs_fmod.get();
    if stall != 0 && fs.e2fs_ronly.get() == 0 {
        fs.e2fs_fmod.set(1);
        if allerror.is_ok() && esa.nlink0 == 0 && esa.inflight == 0 {
            if fs.e2fs_state() & E2FS_ERRORS == 0 {
                fs.set_e2fs_state(E2FS_ISCLEAN);
            }
        } else {
            fs.set_e2fs_state(0);
        }
    }
    if fs.e2fs_fmod.get() != 0 {
        fs.e2fs_fmod.set(0);
        fs.set_e2fs_wtime(gettime() as u32);
        if let Err(e) = ext2fs_cgupdate(&ump, waitfor) {
            allerror = Err(e);
        }
    }
    if fs.e2fs_ronly.get() == 0 {
        // The state as it was, but for a damage found while this slept (`ufs_contradiction`).
        let found = if mp.is_damaged() { E2FS_ERRORS } else { 0 };
        fs.set_e2fs_state(state | found);
        fs.e2fs_fmod.set(fmod);
    }
    allerror
}

/// `ext2fs_vget` (`vfs_vget`): look up an EXT2FS dinode number to find its incore vnode,
/// otherwise read it in from disk. If it is in core, wait for the lock bit to clear, then
/// return the inode locked. Detection and handling of mount points must be done by the
/// calling routine.
pub fn ext2fs_vget<G: ProcGlue>(
    mp: &'static Mount<G>,
    ino: Ino,
) -> Result<&'static Vnode<G>, Errno> {
    if ino > u64::from(Ufsino::MAX) {
        kpanic(format_args!("ext2fs_vget: alien ino_t {ino}"));
    }
    let ino = ino as Ufsino;

    let ump = vfstoufs(mp);
    // An inode of no group, from a damaged directory: the C reads past the descriptors.
    if !(1..=e2fs_inodes(ump.um_e2fs())).contains(&u64::from(ino)) {
        return Err(Errno::EIO);
    }
    let dev = ump.um_dev.get();
    let tables = &vfs::<G>().ufs;
    loop {
        // retry:
        if let Some(vp) = ufs_ihashget::<G>(dev, ino)? {
            return Ok(vp);
        }

        // Allocate a new vnode/inode.
        let vp = getnewvnode(VT_EXT2FS, Some(mp), &tables.ext2fs_vops)?;

        let fs = ump.um_e2fs();
        let Some(ip) = tables.ext2fs_ino.get_homed(PR_WAITOK, || {
            Inode::new(InodeInit {
                vnode: Some(vp),
                mount: Some(mp),
                ump: Some(ump.clone()),
                devvp: Some(ump.devvp()),
                dev,
                number: ino,
                fstype: ump.um_fstype.get(),
                nindir: ump.um_nindir.get(),
                bptrtodb: ump.um_bptrtodb.get(),
                seqinc: ump.um_seqinc.get(),
                ..InodeInit::default()
            })
        }) else {
            kpanic(format_args!("ext2fs_vget: no inode"));
        };
        // The C takes this reference after ext2fs_vinit (the module's deviations).
        vref(ump.devvp());
        vp.set_node(PoolArc::erase(ip.clone()));

        // Put it onto its hash chain and lock it so that other requests for this inode will
        // block if they arrive while we are sleeping waiting for old data structures to be
        // purged or for the contents of the disk portion of this inode to be read.
        if let Err(error) = ufs_ihashins(ip.as_pin()) {
            drop(ip);
            vrele(vp);

            if error == Errno::EEXIST {
                continue;
            }

            return Err(error);
        }

        // Read in the disk contents for the inode, copy into the inode.
        let (t, error) = bread_whole(
            &ump.devvp().bufs,
            fsbtodb(fs, Daddr::from(ino_to_fsba(fs, ino))),
            fs.e2fs_bsize.get(),
        );
        if let Err(e) = error {
            // The inode does not contain anything useful, so it would be misleading to leave
            // it on its hash chain. With mode still zero, it will be unlinked and returned to
            // the free list by vput().
            drop(ip);
            vput(vp);
            brelse(t);
            return Err(e);
        }

        let Some(din) = tables.ext2fs_dino.get(PR_WAITOK, Ext2Inode::new) else {
            kpanic(format_args!("ext2fs_vget: no dinode"));
        };
        let off = fs.dinode_size() * ino_to_fsbo(fs, ino) as usize;
        e2fs_iload(fs, &t.bytes()[off..], &din);
        if !disk_inode_counts(&din) {
            drop((din, ip));
            vput(vp);
            brelse(t);
            return Err(Errno::EIO);
        }
        ip.set_din(Dinode::Ext2(din));
        brelse(t);
        let d = ip.i_e2din();

        ip.i_effnlink.set(i32::from(d.i_e2fs_nlink()));

        // The fields for storing the UID and GID of an ext2fs inode are limited to 16 bits.
        // To overcome this limitation, Linux decided to scatter the highest bits of these
        // values into a previously reserved area on the disk inode. We deal with this
        // situation by having two 32-bit fields *out* of the disk inode to hold the complete
        // values. Now that we are reading in the inode, compute these fields.
        d.i_e2fs_uid
            .set(u32::from(d.i_e2fs_uid_low()) | (u32::from(d.i_e2fs_uid_high()) << 16));
        d.i_e2fs_gid
            .set(u32::from(d.i_e2fs_gid_low()) | (u32::from(d.i_e2fs_gid_high()) << 16));

        // If the inode was deleted, reset all fields
        if d.i_e2fs_dtime() != 0 {
            d.set_i_e2fs_mode(0);
            d.set_i_e2fs_nblock(0);
            let _ = ext2fs_setsize(&ip, 0);
        }

        // Initialize the vnode from the inode, check for aliases. Note that the underlying
        // vnode may have changed.
        let vp = match ext2fs_vinit(mp, vp) {
            Ok(vp) => vp,
            Err(e) => {
                drop(ip);
                vput(vp);
                return Err(e);
            }
        };

        // Set up a generation number for this inode if it does not already have one. This
        // should only happen on old filesystems.
        let d = ip.i_e2din();
        if d.i_e2fs_gen() == 0 {
            d.set_i_e2fs_gen(next_gennumber() as u32);
            if vp.mount().is_some_and(|m| m.flag() & MNT_RDONLY == 0) {
                ip.set_flag(IN_MODIFIED);
            }
        }

        return Ok(vp);
    }
}

/// `fs->e2fs_ncg * fs->e2fs.e2fs_ipg`: the inodes of all the groups, not modulo 2^32.
fn e2fs_inodes(fs: &Ext2Superblock) -> u64 {
    u64::from(fs.e2fs_ncg.get() as u32) * u64::from(fs.e2fs_ipg())
}

/// `ext2fs_fhtovp` (`vfs_fhtovp`): file handle to vnode.
///
/// Have to be really careful about stale file handles:
/// - check that the inode number is valid
/// - call `ext2fs_vget()` to get the locked inode
/// - check for an unallocated inode (`i_mode == 0`)
/// - check that the given client host has export rights (the file system's `checkexp`, by
///   value since N6.7b0)
pub fn ext2fs_fhtovp<G: ProcGlue>(
    mp: &'static Mount<G>,
    fhp: &Fid,
) -> Result<&'static Vnode<G>, Errno> {
    let ufhp = Ufid::from_fid(fhp);
    {
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        if (ufhp.ufid_ino < EXT2_FIRSTINO && ufhp.ufid_ino != EXT2_ROOTINO)
            || u64::from(ufhp.ufid_ino) > e2fs_inodes(fs)
        {
            return Err(Errno::ESTALE);
        }
    }

    let nvp = VFS_VGET(mp, u64::from(ufhp.ufid_ino)).map_err(stale)?;
    let ip = vtoi(nvp);
    let d = ip.i_e2din();
    if d.i_e2fs_mode() == 0 || d.i_e2fs_dtime() != 0 || d.i_e2fs_gen() != ufhp.ufid_gen {
        drop(ip);
        vput(nvp);
        return Err(Errno::ESTALE);
    }
    Ok(nvp)
}

/// `ext2fs_vptofh` (`vfs_vptofh`): vnode pointer to file handle.
pub fn ext2fs_vptofh<G: ProcGlue>(vp: &'static Vnode<G>, fhp: &mut Fid) -> Result<(), Errno> {
    let ip = vtoi(vp);
    Ufid {
        ufid_len: size_of::<Ufid>() as u16,
        ufid_pad: fhp.fid_reserved,
        ufid_ino: ip.i_number,
        ufid_gen: ip.i_e2din().i_e2fs_gen(),
    }
    .to_fid(fhp);
    Ok(())
}

/// `ext2fs_sbupdate`: write a superblock back to disk.
pub fn ext2fs_sbupdate<G: ProcGlue>(mp: &Ufsmount<G>, waitfor: i32) -> Result<(), Errno> {
    let fs = mp.um_e2fs();

    let mut t = getblk_whole(&mp.devvp().bufs, SBLOCK, SBSIZE as i32);
    e2fs_sbsave(fs, t.data());
    let error = if waitfor == MNT_WAIT {
        bwrite(t)
    } else {
        bawrite(t);
        Ok(())
    };
    fs.e2fs_fmod.set(0);
    error
}

/// `ext2fs_cgupdate`: write the superblock and the group descriptors back to disk.
pub fn ext2fs_cgupdate<G: ProcGlue>(mp: &Ufsmount<G>, waitfor: i32) -> Result<(), Errno> {
    let fs = mp.um_e2fs();
    let mut error = Ok(());

    let allerror = ext2fs_sbupdate(mp, waitfor);
    let bsize = fs.e2fs_bsize.get();
    let per_block = bsize as usize / EXT2_GD_SIZE;
    for i in 0..fs.e2fs_ngdb.get().max(0) as usize {
        let dblk = Daddr::from(i32::from(bsize <= 1024)) + i as Daddr + 1;
        let mut t = getblk_whole(&mp.devvp().bufs, fsbtodb(fs, dblk), bsize);
        e2fs_cgsave(fs, i * per_block, t.data(), bsize as usize);
        if waitfor == MNT_WAIT {
            error = bwrite(t);
        } else {
            bawrite(t);
        }
    }

    if allerror.is_ok() && error.is_err() {
        return error;
    }
    allerror
}

/// `letoh16` of the super block member at `off` of the buffer's bytes.
fn sb_le16(sb: &[u8], off: usize) -> u32 {
    u32::from(u16::from_le_bytes([sb[off], sb[off + 1]]))
}

/// `letoh32` of the super block member at `off` of the buffer's bytes.
fn sb_le32(sb: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([sb[off], sb[off + 1], sb[off + 2], sb[off + 3]])
}

/// `e2fs_sbcheck`: whether the super block in `sb` (the buffer's bytes, before the copy:
/// watch out for endianness!) can be mounted, read-only if `ronly`.
pub(crate) fn e2fs_sbcheck(sb: &[u8], ronly: bool) -> Result<(), Errno> {
    if sb.len() < SBSIZE {
        kpanic(format_args!("e2fs_sbcheck: {} bytes", sb.len()));
    }
    let tmp = sb_le16(sb, offset_of!(Ext2fs, e2fs_magic));
    if tmp != u32::from(E2FS_MAGIC) {
        printf(format_args!("ext2fs: wrong magic number 0x{tmp:x}\n"));
        return Err(Errno::EIO); // XXX needs translation
    }

    let mut tmp = sb_le32(sb, offset_of!(Ext2fs, e2fs_log_bsize));
    if tmp > 2 {
        // skewed log(block size): 1024 -> 0 | 2048 -> 1 | 4096 -> 2
        tmp = tmp.wrapping_add(10);
        printf(format_args!(
            "ext2fs: wrong log2(block size) {}\n",
            tmp as i32
        ));
        return Err(Errno::EIO); // XXX needs translation
    }

    if sb_le32(sb, offset_of!(Ext2fs, e2fs_bpg)) == 0 {
        printf(format_args!("ext2fs: zero blocks per group\n"));
        return Err(Errno::EIO);
    }

    let tmp = sb_le32(sb, offset_of!(Ext2fs, e2fs_rev));
    if tmp > E2FS_REV1 {
        printf(format_args!("ext2fs: wrong revision number 0x{tmp:x}\n"));
        return Err(Errno::EIO); // XXX needs translation
    } else if tmp == E2FS_REV0 {
        return e2fs_sbcheck_geometry(sb, E2FS_REV0, ronly);
    }

    let tmp = sb_le32(sb, offset_of!(Ext2fs, e2fs_first_ino));
    if tmp != EXT2_FIRSTINO {
        printf(format_args!("ext2fs: first inode at 0x{tmp:x}\n"));
        return Err(Errno::EINVAL); // XXX needs translation
    }

    e2fs_sbcheck_features(
        sb_le32(sb, offset_of!(Ext2fs, e2fs_features_incompat)),
        sb_le32(sb, offset_of!(Ext2fs, e2fs_features_rocompat)),
        ronly,
    )?;

    e2fs_sbcheck_geometry(sb, E2FS_REV1, ronly)
}

/// The feature checks that end the C's `e2fs_sbcheck` (a revision 1 super block's), over
/// the incompatible and the read-only compatible feature sets in the machine's byte order;
/// shared with [`ext2fs_mount`]'s upgrade to read-write, which the C lets through
/// unchecked (docs/OPENBSD_BUGS.md, row 65).
fn e2fs_sbcheck_features(incompat: u32, rocompat: u32, ronly: bool) -> Result<(), Errno> {
    let tmp = incompat;
    let mask = tmp & !(EXT2F_INCOMPAT_SUPP | EXT4F_RO_INCOMPAT_SUPP);
    if mask != 0 {
        printf(format_args!("ext2fs: unsupported incompat features: "));
        for f in INCOMPAT.iter().filter(|f| mask & f.mask != 0) {
            printf(format_args!("{} ", f.name));
        }
        printf(format_args!("\n"));
        return Err(Errno::EINVAL); // XXX needs translation
    }

    if !ronly && tmp & EXT4F_RO_INCOMPAT_SUPP != 0 {
        printf(format_args!("ext4fs: only read-only support right now\n"));
        return Err(Errno::EROFS); // XXX needs translation
    }

    if tmp & EXT2F_INCOMPAT_RECOVER != 0 {
        printf(format_args!(
            "ext2fs: your file system says it needs recovery\n"
        ));
        if !ronly {
            return Err(Errno::EROFS); // XXX needs translation
        }
    }

    let tmp = rocompat & !EXT2F_ROCOMPAT_SUPP;
    if !ronly && tmp != 0 {
        printf(format_args!("ext2fs: unsupported R/O compat features: "));
        for f in RO_COMPAT.iter().filter(|f| tmp & f.mask != 0) {
            printf(format_args!("{} ", f.name));
        }
        printf(format_args!("\n"));
        return Err(Errno::EROFS); // XXX needs translation
    }

    Ok(())
}

/// Not in the C (docs/OPENBSD_BUGS.md, rows 64 and 1046): the sizes of the geometry that
/// `e2fs_sbcheck` lets through, checked after every check the C makes, so that a super block
/// the C refuses keeps the C's errno and line. No inode per group (`e2fs_ipg` 0) divides by
/// zero in `e2fs_sbfill` (`e2fs_itpg`) and in `ino_to_cg`, and there are no more of them than
/// bits in the block of their map; from revision 1 (`rev`) the inode's size is the super
/// block's, a power of two from the 128 bytes of a revision 0 inode to a block, and with any
/// other the C divides by zero (`e2fs_ipb` 0 in `e2fs_sbfill` and `ino_to_fsba`) or reads an
/// inode past its block; a revision 0 inode is 128 bytes whatever the member says. All are
/// refused `EIO` with a line of their own, as the C refuses a group of no block. The block
/// size is a valid one here (checked by the caller). newfs_ext2fs(8) writes them so.
fn e2fs_sbcheck_geometry(sb: &[u8], rev: u32, ronly: bool) -> Result<(), Errno> {
    let bsize = 1024u32 << sb_le32(sb, offset_of!(Ext2fs, e2fs_log_bsize));
    let ipg = sb_le32(sb, offset_of!(Ext2fs, e2fs_ipg));
    if ipg == 0 {
        printf(format_args!("ext2fs: zero inodes per group\n"));
        return Err(Errno::EIO);
    }
    if ipg > bsize * NBBY as u32 {
        printf(format_args!("ext2fs: {ipg} inodes per group\n"));
        return Err(Errno::EIO);
    }
    if rev != E2FS_REV0 {
        let isize = sb_le16(sb, offset_of!(Ext2fs, e2fs_inode_size));
        if !isize.is_power_of_two() || !(EXT2_REV0_DINODE_SIZE as u32..=bsize).contains(&isize) {
            printf(format_args!("ext2fs: wrong inode size {isize}\n"));
            return Err(Errno::EIO);
        }
    }
    e2fs_sbcheck_groups(sb, rev)?;
    if ronly { Ok(()) } else { e2fs_sbcheck_maps(sb) }
}

/// Not in the C (docs/OPENBSD_BUGS.md, row 1046): what the allocators, so only a read-write
/// mount, take from the super block that `e2fs_sbcheck` accepted. A group's fragments
/// (`e2fs_fpg`, a divisor, here a block each) have their bits in the one block of the map and
/// put every block of the file system in one of its groups, and the inodes (`e2fs_icount`)
/// are not fewer than the groups', among which one is allocated. With `bigalloc`, whose
/// `e2fs_bpg` is more than a map's bits, a file system is read-only anyway.
fn e2fs_sbcheck_maps(sb: &[u8]) -> Result<(), Errno> {
    let groups = e2fs_groups(sb);
    let fpg = sb_le32(sb, offset_of!(Ext2fs, e2fs_fpg));
    if !(1..=(groups.bsize() * NBBY) as u32).contains(&fpg)
        || groups.blocks.div_ceil(fpg) > groups.ncg()
    {
        printf(format_args!("ext2fs: {fpg} fragments per group\n"));
        return Err(Errno::EIO);
    }
    let ipg = sb_le32(sb, offset_of!(Ext2fs, e2fs_ipg));
    let icount = sb_le32(sb, offset_of!(Ext2fs, e2fs_icount));
    if u64::from(icount) < u64::from(groups.ncg()) * u64::from(ipg) {
        printf(format_args!("ext2fs: wrong number of inodes {icount}\n"));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// Not in the C (docs/OPENBSD_BUGS.md, row 1046): the group descriptors, whose array
/// `e2fs_sbfill` allocates by the number of groups, lie after the super block in the first
/// group, which must hold them and still have blocks left. So there are fewer blocks of them
/// than blocks in a group, and at most 24 MB (2^32 blocks of 4 KB in groups of 5,794). With
/// `meta_bg` they lie elsewhere, and only the memory bounds them (`GroupDescs::new`).
/// `EIO`, as the checks above.
fn e2fs_sbcheck_groups(sb: &[u8], rev: u32) -> Result<(), Errno> {
    let groups = e2fs_groups(sb);
    let (ncg, ngdb) = (groups.ncg(), groups.ngdb());
    let E2fsGroups { blocks, bpg, .. } = groups;
    if ncg == 0 || i32::try_from(ncg).is_err() {
        printf(format_args!("ext2fs: wrong number of groups {ncg}\n"));
        return Err(Errno::EIO);
    }
    let incompat = sb_le32(sb, offset_of!(Ext2fs, e2fs_features_incompat));
    if (rev == E2FS_REV0 || incompat & EXT2F_INCOMPAT_META_BG == 0) && ngdb + 1 >= bpg.min(blocks) {
        printf(format_args!(
            "ext2fs: {ngdb} blocks of group descriptors in a group of {bpg}\n"
        ));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `ext2fs_vfsops`: each slot the C's function of the same name; `vfs_sysctl` is NULL
/// (the trait's default, `EOPNOTSUPP`).
impl<G: ProcGlue> Vfs<G> for Ext2fsVfs<G> {
    /// `vfs_mount`: [`ext2fs_mount`].
    fn mount(
        &self,
        mp: &'static Mount<G>,
        path: &[u8],
        data: &mut [u8],
        ndp: &mut Nd<'_, G>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ext2fs_mount(mp, path, data, ndp, p)
    }

    /// `vfs_start`: `ufs_start`.
    fn start(&self, mp: &'static Mount<G>, flags: i32, p: &Thread<G>) -> Result<(), Errno> {
        ufs_start(mp, flags, p)
    }

    /// `vfs_unmount`: [`ext2fs_unmount`].
    fn unmount(&self, mp: &'static Mount<G>, mntflags: i32, p: &Thread<G>) -> Result<(), Errno> {
        ext2fs_unmount(mp, mntflags, p)
    }

    /// `vfs_root`: `ufs_root`.
    fn root(&self, mp: &'static Mount<G>) -> Result<&'static Vnode<G>, Errno> {
        ufs_root(mp)
    }

    /// `vfs_quotactl`: `ufs_quotactl`.
    fn quotactl(
        &self,
        mp: &'static Mount<G>,
        cmds: i32,
        uid: Uid,
        arg: usize,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ufs_quotactl(mp, cmds, uid, arg, p)
    }

    /// `vfs_statfs`: [`ext2fs_statfs`].
    fn statfs(&self, mp: &'static Mount<G>, sbp: &mut Statfs, p: &Thread<G>) -> Result<(), Errno> {
        ext2fs_statfs(mp, sbp, p)
    }

    /// `vfs_sync`: [`ext2fs_sync`].
    fn sync(
        &self,
        mp: &'static Mount<G>,
        waitfor: i32,
        stall: i32,
        cred: Cred<'_>,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ext2fs_sync(mp, waitfor, stall, cred, p)
    }

    /// `vfs_vget`: [`ext2fs_vget`].
    fn vget(&self, mp: &'static Mount<G>, ino: Ino) -> Result<&'static Vnode<G>, Errno> {
        ext2fs_vget(mp, ino)
    }

    /// `vfs_fhtovp`: [`ext2fs_fhtovp`].
    fn fhtovp(&self, mp: &'static Mount<G>, fid: &Fid) -> Result<&'static Vnode<G>, Errno> {
        ext2fs_fhtovp(mp, fid)
    }

    /// `vfs_vptofh`: [`ext2fs_vptofh`].
    fn vptofh(&self, vp: &'static Vnode<G>, fid: &mut Fid) -> Result<(), Errno> {
        ext2fs_vptofh(vp, fid)
    }

    /// `vfs_init`: [`ext2fs_init`].
    fn init(&self, vfc: &'static Vfsconf<G>) -> Result<(), Errno> {
        ext2fs_init(vfc)
    }
    /// `vfs_checkexp`: `ufs_check_export` ([`check`](crate::fs::export::check)).
    fn checkexp(&self, mp: &'static Mount<G>, nam: &Mbuf) -> Result<ExportGrant, Errno> {
        check(mp, nam)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests over testext2fs's image (a block device of testfs whose strategy serves the
    // image), mounted by `ext2fs_mountfs`: the geometry `e2fs_sbfill` computes, statfs, reads
    // through the block pointers, the indirect block and the extent tree, the block maps, file
    // handles, a read-write mount that allocates and truncates and unmounts clean, the super
    // block checks name by name, the largest file, the super block and descriptors written
    // back byte for byte, the mount updates and the reload, a stalled sync, vget's
    // generation and deleted inodes, and the device vnode's count across a vget that fails
    // half-way (the user's decision of 2026-11-05). User memory: testfs's path slots and
    // buffer (`testfs::up`, USER_BASE + 0xe000..0xf000), which `ext2fs_vnops`'s tests
    // over the system calls share (both hold MEMORY: one at a time).

    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, vec};

    use sysdefs::fs::mount::MNT_RDONLY;

    use super::super::ext2fs::dtog;
    use super::super::ext2fs_dinode::{EXT4_EXTENTS, Ext2fsDinode};
    use super::super::ext2fs_inode::{ext2fs_size, ext2fs_truncate};
    use super::super::ext2fs_subr::ext2fs_bufatoff;
    use super::super::testext2fs::newfs::{
        self, B, BBITMAP, BIG_SIZE, BIG0, EXT_SIZE, GDT, HELLO, HELLO_DATA, IBITMAP, IPG, ITABLE,
        Image, NBLK, NFREE, NIFREE, pattern,
    };
    use super::super::testext2fs::{attach, new_file, try_mount};
    use super::*;
    use crate::file::uio::Uio;
    use crate::fs::testfs::TestGlue;
    use crate::fs::testfs::{UBUF, up};
    use crate::fs::ufs::ffs::testffs::{crafted, devvp, disk, fail_block, set_disk};
    use crate::fs::ufs::ufs::dinode::ROOTINO;
    use crate::fs::ufs::ufs::ufsmount::M_UFSMNT;
    use crate::fs::vnode::{VDIR, VREG, VROOT};
    use crate::fs::vops::{VFS_ROOT, vop_bmap, vop_read, vop_write};
    use crate::testutil::printf_count;
    use sysdefs::file::uio::Iovec;

    /// A `Nameidata` for `ext2fs_mount`'s `ndp` (an update reads its credential).
    fn nd(p: &Thread<TestGlue>) -> Nd<'_, TestGlue> {
        ndinit(LOOKUP, FOLLOW, NiDirp::Sys(b"/ext"), p)
    }

    /// The whole file through `VOP_READ`, `chunk` bytes at a time.
    fn read_all(p: &Thread<TestGlue>, vp: &'static Vnode<TestGlue>, chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut buf = vec![0u8; chunk];
            let mut iov = [Iovec::new()];
            let mut u = Uio::kernel_read(&mut iov, &mut buf, Some(p));
            u.uio_offset = out.len() as Off;
            vop_read(vp, &mut u, 0, Cred::real(p.ucred())).unwrap();
            let n = chunk - u.uio_resid;
            if n == 0 {
                return out;
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    /// `VOP_WRITE` of `data` at `offset`.
    fn write_at(p: &Thread<TestGlue>, vp: &'static Vnode<TestGlue>, offset: Off, data: &[u8]) {
        let mut iov = [Iovec::new()];
        let mut u = Uio::kernel_write(&mut iov, data, Some(p));
        u.uio_offset = offset;
        vop_write(vp, &mut u, 0, Cred::real(p.ucred())).unwrap();
        assert_eq!(u.uio_resid, 0);
    }

    /// `VOP_BMAP`: the disk block and run of logical block `bn`.
    fn bmap(vp: &'static Vnode<TestGlue>, bn: Daddr) -> (Daddr, i32) {
        let mut bnp = 0;
        let mut run = 0;
        vop_bmap(vp, bn, None, Some(&mut bnp), Some(&mut run)).unwrap();
        (bnp, run)
    }

    /// A little-endian `u32` of the disk image.
    fn disk_u32(off: usize) -> u32 {
        let d = disk();
        u32::from_le_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]])
    }

    /// A little-endian `u16` of the disk image.
    fn disk_u16(off: usize) -> u16 {
        let d = disk();
        u16::from_le_bytes([d[off], d[off + 1]])
    }

    /// Whether bit `bit` of the bitmap in block `blk` is set on the disk.
    fn disk_bit(blk: usize, bit: usize) -> bool {
        disk()[blk * B + bit / 8] & (1 << (bit % 8)) != 0
    }

    /// The super block's byte at member offset `off`, on the disk.
    const SB: usize = 1024;

    #[test]
    fn mount_read_map_statfs_and_unmount() {
        let (_g, p) = attach(newfs::image(true));
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        assert_eq!(ump.um_fstype.get(), UM_EXT2FS);
        assert_eq!(ump.um_nindir.get(), 256);
        assert_eq!(ump.um_bptrtodb.get(), 1);
        assert_eq!(ump.um_seqinc.get(), 1);
        assert_eq!(ump.um_maxsymlinklen.get(), 60);
        assert_eq!(fs.e2fs_ncg.get(), 1);
        assert_eq!(fs.e2fs_ngdb.get(), 1);
        assert_eq!(fs.e2fs_bsize.get(), 1024);
        assert_eq!(fs.e2fs_fsbtodb.get(), 1);
        assert_eq!(fs.e2fs_bshift.get(), 10);
        assert_eq!((fs.e2fs_qbmask.get(), fs.e2fs_bmask.get()), (1023, !1023));
        assert_eq!(fs.e2fs_ipb.get(), 8);
        assert_eq!(fs.e2fs_itpg.get(), 4);
        assert_eq!(fs.gd(0).ext2bgd_i_tables, ITABLE as u32);
        assert_eq!(fs.e2fs_ronly.get(), 1);
        assert_eq!(fs.e2fs_maxfilesize.get(), Off::from(i32::MAX) * 4);
        assert_eq!(mp.flag() & MNT_LOCAL, MNT_LOCAL);
        assert!(core::ptr::eq(devvp().specmountpoint().unwrap(), mp));

        // statfs: the overhead is the boot block, two bitmaps and four inode table blocks, and
        // one super block and one descriptor block.
        let st = mp.stat();
        assert_eq!(st.f_bsize, 1024);
        assert_eq!(st.f_iosize, 1024);
        assert_eq!(st.f_blocks, u64::from(NBLK) - 9);
        assert_eq!(st.f_bfree, u64::from(NFREE));
        assert_eq!(st.f_bavail, i64::from(NFREE) - 3);
        assert_eq!(st.f_files, u64::from(IPG));
        assert_eq!(st.f_ffree, u64::from(NIFREE));
        assert_eq!(&st.f_fstypename[..7], b"ext2fs\0");
        assert_eq!(st.f_fsid.val[1], 17);
        assert_eq!(st.f_namemax, 255);

        // The root directory.
        let root = VFS_ROOT(mp).unwrap();
        assert_eq!(root.vtype(), VDIR);
        assert_eq!(root.flag() & VROOT, VROOT);
        let rip = vtoi(root);
        assert_eq!(rip.i_number, ROOTINO);
        assert_eq!(rip.i_e2din().i_e2fs_uid.get(), 1000 | 1 << 16);
        assert_eq!(rip.i_e2din().i_e2fs_gid.get(), 20);
        assert_eq!(rip.i_effnlink.get(), 2);
        drop(rip);
        let dir = read_all(p, root, 300);
        assert_eq!(dir.len(), B);
        assert_eq!(&dir[24..28], &12u32.to_le_bytes());
        assert_eq!(&dir[32..41], b"hello.txt");

        // hello.txt
        let hello = VFS_VGET(mp, 12).unwrap();
        assert_eq!(hello.vtype(), VREG);
        assert_eq!(read_all(p, hello, 5), HELLO_DATA);
        assert_eq!(bmap(hello, 0), (2 * HELLO as Daddr, 0));
        assert_eq!(bmap(hello, 1).0, -1);

        // big: direct blocks in one run, then the two behind the indirect block.
        let big = VFS_VGET(mp, 13).unwrap();
        assert_eq!(read_all(p, big, 1000), pattern(BIG_SIZE, 13));
        assert_eq!(bmap(big, 0), (2 * BIG0 as Daddr, 11));
        assert_eq!(bmap(big, 12), (48, 1));
        assert_eq!(bmap(big, 13), (50, 0));
        assert_eq!(bmap(big, 14).0, -1);

        // ext: through the extent tree (and its cache).
        let ext = VFS_VGET(mp, 14).unwrap();
        assert_ne!(vtoi(ext).i_e2din().i_e2fs_flags() & EXT4_EXTENTS, 0);
        assert_eq!(read_all(p, ext, 700), pattern(EXT_SIZE, 14));
        assert_eq!(bmap(ext, 1).0, 2 * 28);
        assert_eq!(bmap(ext, 2).0, 2 * 30);
        let (t, off) = ext2fs_bufatoff(&vtoi(ext), 2 * B as Off + 5).unwrap();
        assert_eq!(t.bytes()[off], pattern(EXT_SIZE, 14)[2 * B + 5]);
        brelse(t);

        // File handles.
        let mut fid = Fid::default();
        ext2fs_vptofh(hello, &mut fid).unwrap();
        let u = Ufid::from_fid(&fid);
        assert_eq!((u.ufid_len, u.ufid_ino, u.ufid_gen), (12, 12, 19));
        for ino in [5, IPG + 1] {
            let bad = Ufid { ufid_ino: ino, ..u };
            bad.to_fid(&mut fid);
            assert_eq!(ext2fs_fhtovp(mp, &fid).err(), Some(Errno::ESTALE));
        }

        vput(ext);
        vput(big);
        vput(hello);
        vput(root);
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();
        assert!(!mp.has_node(), "the mount's handle went");
        assert!(devvp().specmountpoint().is_none());
        // A read-only unmount writes nothing.
        assert_eq!(disk(), newfs::image(true));
    }

    #[test]
    fn a_read_write_mount_allocates_truncates_and_unmounts_clean() {
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        assert_eq!(fs.e2fs_state(), 0);
        assert_eq!(fs.e2fs_fmod.get(), 1);
        assert_eq!(fs.e2fs_maxfilesize.get(), Off::from(i32::MAX));
        // Nothing written by the mount itself: the disk still says clean.
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);

        let root = VFS_ROOT(mp).unwrap();
        let hello = VFS_VGET(mp, 12).unwrap();
        let ip = vtoi(hello);
        let cred = Cred::real(p.ucred());

        // Grow hello.txt to three blocks: two new ones, the first 8 free ones of the group.
        let data = pattern(3000, 1);
        write_at(p, hello, 0, &data);
        assert_eq!(ext2fs_size(&ip), 3000);
        assert_eq!(fs.e2fs_fbcount(), NFREE - 2);
        assert_eq!(u32::from(fs.gd(0).ext2bgd_nbfree), NFREE - 2);
        let d = ip.i_e2din();
        assert_eq!(d.i_e2fs_nblock(), 6);
        assert_eq!(d.i_e2fs_block(1), 33);
        assert_eq!(d.i_e2fs_block(2), 34);
        assert_eq!(read_all(p, hello, 512), data);

        // Truncate it back into its first block.
        ext2fs_truncate(&ip, 12, 0, cred).unwrap();
        assert_eq!(ext2fs_size(&ip), 12);
        assert_eq!(fs.e2fs_fbcount(), NFREE);
        assert_eq!(d.i_e2fs_nblock(), 2);
        assert_eq!(d.i_e2fs_blocks()[1..], [0; 14]);
        assert_eq!(read_all(p, hello, 512), data[..12]);

        // A byte at logical block 13: an indirect block and a data block, holes before. With
        // no block to follow, both go to the first wholly free byte of the bitmap: blocks
        // 33..=40, then 41..=48.
        write_at(p, hello, 13 * B as Off, b"Z");
        assert_eq!(fs.e2fs_fbcount(), NFREE - 2);
        assert_eq!(d.i_e2fs_block(12), 33);
        assert_eq!(bmap(hello, 13).0, 2 * 41);
        let all = read_all(p, hello, 4096);
        assert_eq!(all.len(), 13 * B + 1);
        assert_eq!(all[..12], data[..12]);
        assert!(all[12..13 * B].iter().all(|&b| b == 0));
        assert_eq!(all[13 * B], b'Z');

        // Truncate to nothing: the data block under the indirect block, the indirect block and
        // the first block go back.
        ext2fs_truncate(&ip, 0, 0, cred).unwrap();
        assert_eq!(ext2fs_size(&ip), 0);
        assert_eq!(fs.e2fs_fbcount(), NFREE + 1);
        assert_eq!(d.i_e2fs_nblock(), 0);
        assert_eq!(d.i_e2fs_blocks(), [0; 15]);

        // A new inode: the first free one, 15; let go with no links, it is freed again.
        let nvp = new_file(mp, p);
        let nip = vtoi(nvp);
        assert_eq!(nip.i_number, 15);
        assert_eq!(fs.e2fs_ficount(), NIFREE - 1);
        assert_ne!(nip.i_e2din().i_e2fs_gen(), 0);
        nip.i_e2din().set_i_e2fs_nlink(0);
        nip.i_effnlink.set(0);
        drop(nip);
        vput(nvp);
        assert_eq!(fs.e2fs_ficount(), NIFREE);

        drop(ip);
        vput(hello);
        vput(root);
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();

        // On the disk: clean, the counts and bitmaps back, hello.txt empty, inode 15 free.
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);
        assert_eq!(disk_u32(SB + offset_of!(Ext2fs, e2fs_fbcount)), NFREE + 1);
        assert_eq!(disk_u32(SB + offset_of!(Ext2fs, e2fs_ficount)), NIFREE);
        assert_eq!(disk_u16(GDT * B + 12), (NFREE + 1) as u16);
        assert_eq!(disk_u16(GDT * B + 14), NIFREE as u16);
        assert!(!disk_bit(BBITMAP, HELLO - 1));
        assert!(!disk_bit(BBITMAP, 32) && !disk_bit(BBITMAP, 33) && !disk_bit(BBITMAP, 40));
        assert!(!disk_bit(IBITMAP, 14));
        let (blk, off) = Image::ioff(12);
        let at = blk * B + off;
        assert_eq!(disk_u32(at + offset_of!(Ext2fsDinode, e2di_size)), 0);
        assert_eq!(disk_u32(at + offset_of!(Ext2fsDinode, e2di_nblock)), 0);
        assert_eq!(disk_u32(at + offset_of!(Ext2fsDinode, e2di_blocks)), 0);
        assert_eq!(disk_u16(at + offset_of!(Ext2fsDinode, e2di_uid_high)), 1);
        // Inode 15 went to its block as it was let go, mode kept, no links.
        let (blk, off) = Image::ioff(15);
        let at = blk * B + off;
        assert_eq!(
            disk_u16(at + offset_of!(Ext2fsDinode, e2di_mode)),
            (IFREG | 0o644) as u16
        );
        assert_eq!(disk_u16(at + offset_of!(Ext2fsDinode, e2di_nlink)), 0);
        assert_ne!(disk_u32(at + offset_of!(Ext2fsDinode, e2di_gen)), 0);
    }

    /// The test image with `f` applied to its super block (as a copy read out and written
    /// back in the disk's byte order).
    fn with_sb(f: &dyn Fn(&mut Ext2fs)) -> Vec<u8> {
        let mut img = newfs::image(false);
        let mut s = Ext2fs::from_disk(&img[SB..SB + SBSIZE]);
        f(&mut s);
        s.to_disk(&mut img[SB..SB + SBSIZE]);
        img
    }

    #[test]
    fn ext4_needs_a_read_only_mount_and_bad_super_blocks_are_refused() {
        let (_g, p) = attach(newfs::image(true));
        let line = "ext4fs: only read-only support right now\n";
        let n = printf_count(line);
        assert_eq!(try_mount(p, 0).err(), Some(Errno::EROFS));
        assert_eq!(printf_count(line), n + 1);
        assert!(
            devvp().specmountpoint().is_none(),
            "nothing left of the mount"
        );

        assert_eq!(
            e2fs_sbcheck(&with_sb(&|_| {})[SB..SB + SBSIZE], false),
            Ok(())
        );
        // Each check, in the C's order, with its errno and its line (the first whose
        // condition holds is the one reported).
        type Edit = dyn Fn(&mut Ext2fs);
        let cases: [(&Edit, bool, Errno, &str); 27] = [
            (
                &|s| s.e2fs_magic = 0x1234,
                true,
                Errno::EIO,
                "ext2fs: wrong magic number 0x1234\n",
            ),
            (
                &|s| s.e2fs_log_bsize = 3,
                true,
                Errno::EIO,
                "ext2fs: wrong log2(block size) 13\n",
            ),
            (
                &|s| s.e2fs_bpg = 0,
                true,
                Errno::EIO,
                "ext2fs: zero blocks per group\n",
            ),
            (
                &|s| s.e2fs_rev = 2,
                true,
                Errno::EIO,
                "ext2fs: wrong revision number 0x2\n",
            ),
            (
                &|s| s.e2fs_first_ino = 12,
                true,
                Errno::EINVAL,
                "ext2fs: first inode at 0xc\n",
            ),
            (
                &|s| s.e2fs_features_incompat |= 0x0008,
                true,
                Errno::EINVAL,
                "ext2fs: unsupported incompat features: ",
            ),
            (
                &|s| s.e2fs_features_incompat |= EXT2F_INCOMPAT_EXTENTS,
                false,
                Errno::EROFS,
                "ext4fs: only read-only support right now\n",
            ),
            (
                // RECOVER is one of EXT4F_RO_INCOMPAT_SUPP's: read-write, the ext4 check
                // answers first.
                &|s| s.e2fs_features_incompat |= EXT2F_INCOMPAT_RECOVER,
                false,
                Errno::EROFS,
                "ext4fs: only read-only support right now\n",
            ),
            (
                &|s| s.e2fs_features_rocompat |= 0x0004,
                false,
                Errno::EROFS,
                "ext2fs: unsupported R/O compat features: ",
            ),
            (
                // Row 64 (not in the C), after every check of the C: the divisors of the
                // geometry.
                &|s| s.e2fs_ipg = 0,
                true,
                Errno::EIO,
                "ext2fs: zero inodes per group\n",
            ),
            (
                &|s| s.e2fs_inode_size = 0,
                true,
                Errno::EIO,
                "ext2fs: wrong inode size 0\n",
            ),
            (
                &|s| s.e2fs_inode_size = 0xffff,
                true,
                Errno::EIO,
                "ext2fs: wrong inode size 65535\n",
            ),
            (
                &|s| s.e2fs_inode_size = 64,
                true,
                Errno::EIO,
                "ext2fs: wrong inode size 64\n",
            ),
            (
                &|s| s.e2fs_inode_size = 192,
                true,
                Errno::EIO,
                "ext2fs: wrong inode size 192\n",
            ),
            (
                &|s| s.e2fs_inode_size = 2048,
                true,
                Errno::EIO,
                "ext2fs: wrong inode size 2048\n",
            ),
            (
                &|s| s.e2fs_ipg = 8193,
                true,
                Errno::EIO,
                "ext2fs: 8193 inodes per group\n",
            ),
            // What only the allocators read.
            (
                &|s| s.e2fs_fpg = 0,
                false,
                Errno::EIO,
                "ext2fs: 0 fragments per group\n",
            ),
            (
                &|s| s.e2fs_fpg = 8193,
                false,
                Errno::EIO,
                "ext2fs: 8193 fragments per group\n",
            ),
            (
                // Two groups by the fragments, one by the blocks.
                &|s| s.e2fs_fpg = s.e2fs_bcount - s.e2fs_first_dblock - 1,
                false,
                Errno::EIO,
                "ext2fs: 62 fragments per group\n",
            ),
            (
                &|s| s.e2fs_icount = IPG - 1,
                false,
                Errno::EIO,
                "ext2fs: wrong number of inodes 31\n",
            ),
            (
                // Row 1046 (not in the C): the sizes the group descriptors are allocated by.
                &|s| s.e2fs_first_dblock = s.e2fs_bcount,
                true,
                Errno::EIO,
                "ext2fs: wrong number of groups 0\n",
            ),
            (
                &|s| s.e2fs_first_dblock = u32::MAX,
                true,
                Errno::EIO,
                "ext2fs: wrong number of groups 0\n",
            ),
            (
                // The C's sum of 2^32 - 2 blocks and a group's 8,191 more wraps to no group.
                &|s| (s.e2fs_bcount, s.e2fs_bpg) = (u32::MAX, 1 << 13),
                false,
                Errno::EIO,
                "ext2fs: 16384 blocks of group descriptors in a group of 8192\n",
            ),
            (
                &|s| {
                    s.e2fs_features_incompat |= EXT2F_INCOMPAT_META_BG;
                    (s.e2fs_bcount, s.e2fs_bpg) = (u32::MAX, 1);
                },
                true,
                Errno::EIO,
                "ext2fs: wrong number of groups 4294967294\n",
            ),
            (
                &|s| (s.e2fs_bcount, s.e2fs_bpg) = (u32::MAX, 8192),
                true,
                Errno::EIO,
                "ext2fs: 16384 blocks of group descriptors in a group of 8192\n",
            ),
            (
                // Revision 0 has no features: its descriptors are all in the first group.
                &|s| {
                    s.e2fs_rev = 0;
                    s.e2fs_features_incompat |= EXT2F_INCOMPAT_META_BG;
                    (s.e2fs_bcount, s.e2fs_bpg) = (u32::MAX, 8192);
                },
                true,
                Errno::EIO,
                "ext2fs: 16384 blocks of group descriptors in a group of 8192\n",
            ),
            (
                // One group, with no room for more than its descriptors.
                &|s| s.e2fs_bcount = s.e2fs_first_dblock + 2,
                true,
                Errno::EIO,
                "ext2fs: 1 blocks of group descriptors in a group of 8192\n",
            ),
        ];
        for (f, ronly, e, line) in cases {
            let n = printf_count(line);
            assert_eq!(
                e2fs_sbcheck(&with_sb(f)[SB..SB + SBSIZE], ronly),
                Err(e),
                "{line}"
            );
            assert_eq!(printf_count(line), n + 1, "{line}");
        }
        // Read-only, what only the allocators read may be anything: ext4's bigalloc has more
        // blocks in a group than bits in its map.
        for f in [
            &(|s: &mut Ext2fs| (s.e2fs_fpg, s.e2fs_icount) = (0, 0)) as &Edit,
            &|s| (s.e2fs_bpg, s.e2fs_fpg) = (8192 * 16, 8192),
        ] {
            assert_eq!(e2fs_sbcheck(&with_sb(f)[SB..SB + SBSIZE], true), Ok(()));
        }
        // Row 64's checks come after the C's: a super block the C refuses for another
        // fault keeps the C's errno and line, and row 64's lines are not printed.
        let ipg_line = "ext2fs: zero inodes per group\n";
        let isize_line = "ext2fs: wrong inode size 0\n";
        let two_faults: [(&Edit, bool, Errno, &str); 5] = [
            (
                &|s| {
                    s.e2fs_inode_size = 0;
                    s.e2fs_first_ino = 12;
                },
                true,
                Errno::EINVAL,
                "ext2fs: first inode at 0xc\n",
            ),
            (
                &|s| {
                    s.e2fs_inode_size = 0;
                    s.e2fs_features_incompat |= 0x0008;
                },
                true,
                Errno::EINVAL,
                "ext2fs: unsupported incompat features: ",
            ),
            (
                &|s| {
                    s.e2fs_inode_size = 0;
                    s.e2fs_features_rocompat |= 0x0004;
                },
                false,
                Errno::EROFS,
                "ext2fs: unsupported R/O compat features: ",
            ),
            (
                &|s| {
                    s.e2fs_ipg = 0;
                    s.e2fs_bpg = 0;
                },
                true,
                Errno::EIO,
                "ext2fs: zero blocks per group\n",
            ),
            (
                &|s| {
                    s.e2fs_ipg = 0;
                    s.e2fs_rev = 2;
                },
                true,
                Errno::EIO,
                "ext2fs: wrong revision number 0x2\n",
            ),
        ];
        for (f, ronly, e, line) in two_faults {
            let (n, ni, ns) = (
                printf_count(line),
                printf_count(ipg_line),
                printf_count(isize_line),
            );
            assert_eq!(
                e2fs_sbcheck(&with_sb(f)[SB..SB + SBSIZE], ronly),
                Err(e),
                "{line}"
            );
            assert_eq!(printf_count(line), n + 1, "{line}");
            assert_eq!(printf_count(ipg_line), ni, "{line}");
            assert_eq!(printf_count(isize_line), ns, "{line}");
        }
        // A file system to recover mounts read-only (with its line); an unknown read-only
        // feature too, and extents.
        let recover = with_sb(&|s| s.e2fs_features_incompat |= EXT2F_INCOMPAT_RECOVER);
        let line = "ext2fs: your file system says it needs recovery\n";
        let n = printf_count(line);
        assert_eq!(e2fs_sbcheck(&recover[SB..SB + SBSIZE], true), Ok(()));
        assert_eq!(printf_count(line), n + 1, "said, and mounted read-only");
        let btree = with_sb(&|s| s.e2fs_features_rocompat |= 0x0004);
        assert_eq!(e2fs_sbcheck(&btree[SB..SB + SBSIZE], true), Ok(()));
        // Revision 0 skips the feature checks, and its inodes are 128 bytes whatever the
        // super block's size says; it still needs inodes in its groups (row 64).
        let rev0 = with_sb(&|s| {
            s.e2fs_rev = 0;
            s.e2fs_first_ino = 0;
            s.e2fs_features_incompat = 0x8000;
            s.e2fs_inode_size = 0;
        });
        assert_eq!(e2fs_sbcheck(&rev0[SB..SB + SBSIZE], false), Ok(()));
        let rev0 = with_sb(&|s| {
            s.e2fs_rev = 0;
            s.e2fs_ipg = 0;
        });
        let n = printf_count(ipg_line);
        assert_eq!(e2fs_sbcheck(&rev0[SB..SB + SBSIZE], true), Err(Errno::EIO));
        assert_eq!(printf_count(ipg_line), n + 1);
        // A bad super block on the disk: the mount fails EIO and leaves nothing.
        set_disk(with_sb(&|s| s.e2fs_magic = 0x5555));
        assert_eq!(try_mount(p, MNT_RDONLY).err(), Some(Errno::EIO));
        assert!(devvp().specmountpoint().is_none());
    }

    #[test]
    fn the_largest_file_systems_pass_and_their_descriptors_fit() {
        // docs/OPENBSD_BUGS.md, 1046: newfs_ext2fs(8)'s groups (8 blocks to a byte of the bitmap's
        // block), up to 2^32 - 1 blocks, or to the blocks whose descriptors the first group
        // holds; and the ones with the most memory. In core they are the same groups, whose
        // last block has its descriptor.
        let (_g, _p) = attach(newfs::image(false));
        for (log, first, bpg, bcount, ncg, ngdb) in [
            // 1 KB: 8,190 blocks of 32 descriptors: 2 TB. One group more is refused.
            (0, 1, 8192u32, 8190 * 32 * 8192 + 1, 8190 * 32, 8190usize),
            (1, 0, 16384, u32::MAX, 1 << 18, 4096),
            // 16 TB less a block: the C's sum wraps, to no group.
            (2, 0, 32768, u32::MAX, 1 << 17, 1024),
            // The last whole group below it.
            (2, 0, 32768, u32::MAX - 32767, (1 << 17) - 1, 1024),
            (2, 0, 5794, u32::MAX, 741_279, 5792),
        ] {
            let img = with_sb(&|s| {
                (s.e2fs_log_bsize, s.e2fs_bpg, s.e2fs_bcount) = (log, bpg, bcount);
                (s.e2fs_first_dblock, s.e2fs_fpg) = (first, bpg);
                (s.e2fs_ipg, s.e2fs_icount) = (8, 8 * ncg);
            });
            let sb = &img[SB..SB + SBSIZE];
            assert_eq!(e2fs_sbcheck(sb, false), Ok(()), "{bcount}");
            let bsize = 1024usize << log;
            assert!(ngdb * bsize < 24 << 20, "{} bytes", ngdb * bsize);

            // The descriptors that `e2fs_gdload` reads, here none of them.
            let groups = e2fs_groups(sb);
            assert_eq!((groups.ncg(), groups.ngdb() as usize), (ncg, ngdb));
            let fs = Ext2Superblock::new();
            e2fs_sbload(sb, &fs);
            e2fs_sbfill(&fs, GroupDescs::new(ngdb, bsize).unwrap());
            assert_eq!(fs.e2fs_ncg.get(), ncg as i32, "{bcount}");
            assert_eq!(fs.e2fs_ngdb.get(), ngdb as i32);
            let last = dtog(&fs, bcount - 1) as usize;
            assert_eq!(last, ncg as usize - 1);
            assert_eq!(fs.gd_nbfree(last), 0);
        }
        let more = with_sb(&|s| (s.e2fs_bpg, s.e2fs_bcount) = (8192, 8190 * 32 * 8192 + 2));
        assert_eq!(
            e2fs_sbcheck(&more[SB..SB + SBSIZE], false),
            Err(Errno::EIO),
            "one group more"
        );
    }

    /// The fixture for [`crafted`]'s disks.
    const KIND: crafted::Kind = crafted::Kind {
        attach,
        mount: |p, flags| try_mount(p, flags),
    };

    /// Every 32-bit word of the super block that has a meaning, and of the first group's
    /// descriptor, whose block is at `gdt`.
    fn edits(d: &[u8]) -> Vec<crafted::Edit> {
        let mut edits = Vec::new();
        for (what, at, len) in [("sb", SB, 0x178), ("gd", GDT * B, EXT2_GD_SIZE)] {
            for off in (0..len).step_by(4) {
                let word = u32::from_ne_bytes(d[at + off..at + off + 4].try_into().unwrap());
                crafted::words(&std::format!("{what}+{off}"), at + off, word, &mut edits);
            }
        }
        edits
    }

    #[test]
    fn a_disk_with_any_number_changed_is_refused_or_used() {
        // docs/OPENBSD_BUGS.md, 1046: the super block and the group's descriptor.
        for isz in [128, 256] {
            let d = crafted::prepare(KIND, newfs::mkfs(isz));
            let edits = edits(&d);
            for flags in [0, MNT_RDONLY] {
                let refused = crafted::sweep(KIND, flags, &[], &d, &edits);
                assert!((60..edits.len() / 2).contains(&refused), "{refused}");
            }
        }
        // With extents.
        let d = newfs::image(true);
        let files: &[&[u8]] = &[b"/hello.txt", b"/big", b"/ext"];
        crafted::sweep(KIND, MNT_RDONLY, files, &d, &edits(&d));
    }

    #[test]
    fn an_inode_with_any_number_changed_is_refused_or_used() {
        // docs/OPENBSD_BUGS.md, 1046 and 1070: the root directory's inode, and the files'.
        for isz in [128, 256] {
            let d = crafted::prepare(KIND, newfs::mkfs(isz));
            let mut edits = Vec::new();
            for ino in [2, 11, 12, 13, 14, 15, 16, 17, 18] {
                for off in (0..128).step_by(4) {
                    let at = ITABLE * B + (ino - 1) * isz + off;
                    let word = u32::from_ne_bytes(d[at..at + 4].try_into().unwrap());
                    crafted::words(&std::format!("ino{ino}+{off}"), at, word, &mut edits);
                }
            }
            crafted::sweep(KIND, 0, &[], &d, &edits);
        }
    }

    /// [`KIND`] with every check of a directory's entries (`dirchk`).
    const CHECKED: crafted::Kind = crafted::Kind {
        attach,
        mount: |p, flags| {
            crate::fs::ufs::ufs::ufs_lookup::DIRCHK.store(1, Ordering::Relaxed);
            try_mount(p, flags)
        },
    };

    /// Where the disk says that the block `lbn` of the inode `ino` is, one of the 12 it names or
    /// the indirect ones after them.
    fn block_at(d: &[u8], isz: usize, ino: usize, lbn: usize) -> usize {
        let at = ITABLE * B + (ino - 1) * isz + 40 + 4 * lbn;
        u32::from_ne_bytes(d[at..at + 4].try_into().unwrap()) as usize * B
    }

    #[test]
    fn a_name_goes_from_an_inode_of_any_link_count() {
        // docs/OPENBSD_BUGS.md, 1070.
        for isz in [128, 256] {
            let d = crafted::prepare(KIND, newfs::mkfs(isz));
            let ino = |dir, name| crafted::entry_ino(&d[block_at(&d, isz, dir, 0)..], name);
            let dir = ino(2, b"dir");
            let counts = [
                ("/", 2),
                ("/dir", dir),
                ("/old", ino(2, b"old")),
                ("/dir/old", ino(dir, b"old")),
                ("/link5", ino(2, b"link5")),
            ]
            .map(|(what, ino)| (what, ITABLE * B + (ino - 1) * isz + 26));
            crafted::no_link_goes(KIND, &d, counts[2].1);
            crafted::sweep_links(KIND, &d, &counts);
        }
    }

    #[test]
    fn a_block_of_pointers_to_itself_is_walked_once() {
        // docs/OPENBSD_BUGS.md, 1070: in the file system, and past its end on a longer device.
        let d = crafted::prepare(KIND, newfs::mkfs(128));
        let old = crafted::entry_ino(&d[block_at(&d, 128, 2, 0)..], b"old");
        let mut disks = Vec::new();
        for levels in 1..=3 {
            for block in [block_at(&d, 128, old, 12), d.len()] {
                let mut d = d.clone();
                d.resize(d.len().max(block + B), 0);
                let bn = ((block / B) as u32).to_ne_bytes();
                for at in (block..block + B).step_by(4) {
                    d[at..at + 4].copy_from_slice(&bn);
                }
                let at = ITABLE * B + (old - 1) * 128 + 40 + 4 * 12;
                d[at..at + 12].fill(0);
                let at = at + 4 * (levels - 1);
                d[at..at + 4].copy_from_slice(&bn);
                disks.push((std::format!("{levels} levels at {block:#x}"), d));
            }
        }
        crafted::cut_a_loop(KIND, disks);
    }

    #[test]
    fn a_directory_with_any_number_changed_is_used() {
        // docs/OPENBSD_BUGS.md, 1070: the entries of the root and of `/dir`.
        let d = crafted::prepare(KIND, newfs::mkfs(128));
        let root = block_at(&d, 128, 2, 0);
        let dir = block_at(&d, 128, crafted::entry_ino(&d[root..], b"dir"), 0);
        let mut edits = Vec::new();
        crafted::all_words(&d, "/", root..root + 160, &mut edits);
        crafted::all_words(&d, "/dir", dir..dir + 48, &mut edits);
        for kind in [KIND, CHECKED] {
            for flags in [0, MNT_RDONLY] {
                crafted::sweep(kind, flags, &[], &d, &edits);
            }
        }
    }

    #[test]
    fn a_suspend_syncs_a_read_only_one_too() {
        // docs/OPENBSD_BUGS.md, 1283.
        crafted::stall_read_only(KIND, crafted::prepare(KIND, newfs::mkfs(128)));
    }

    #[test]
    fn a_sync_of_one_that_was_made_read_only_is_no_panic() {
        // docs/OPENBSD_BUGS.md, 1283.
        crafted::sync_read_only(KIND, crafted::prepare(KIND, newfs::mkfs(128)));
    }

    #[test]
    fn an_update_that_is_refused_changes_nothing() {
        // docs/OPENBSD_BUGS.md, 1286.
        let at = SB + offset_of!(Ext2fs, e2fs_state);
        let left = crafted::update_refused(KIND, crafted::prepare(KIND, newfs::mkfs(128)));
        assert_eq!(left[at..at + 2], E2FS_ISCLEAN.to_le_bytes());
        // And one found damaged after that is one that writes: fsck(8) runs.
        let left = crafted::with_mounted(KIND, old_block_free(), &|p, mp| {
            let nowhere = Some(&b"/nowhere"[..]);
            let r = crafted::update_from(p, mp, MNT_RDONLY, nowhere);
            assert_eq!(r, Err(Errno::ENOENT));
            assert_eq!(disk_u16(at), 0, "not clean while it is written");
            crafted::cut_old(p);
            assert!(mp.is_damaged());
        });
        assert_ne!(left[at] & E2FS_ERRORS as u8, 0);
    }

    #[test]
    fn a_sync_leaves_what_an_update_beside_it_set() {
        // docs/OPENBSD_BUGS.md, 1287: read-only by the time the sync's super block is written.
        std::thread_local! {
            static MOUNT: core::cell::Cell<Option<&'static Mount<TestGlue>>> =
                const { core::cell::Cell::new(None) };
        }
        fn beside(t: crate::fs::buf::BufRef) {
            if t.buf().blkno() == SBLOCK
                && let Some(mp) = MOUNT.take()
            {
                let ump = vfstoufs(mp);
                let fs = ump.um_e2fs();
                fs.set_e2fs_state(E2FS_ISCLEAN);
                fs.e2fs_ronly.set(1);
                fs.e2fs_fmod.set(0);
            }
            crate::fs::ufs::ffs::testffs::disk_strategy(t);
        }
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        let cred = Cred::real(p.ucred());
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        assert_eq!((fs.e2fs_state(), fs.e2fs_fmod.get()), (0, 1));
        MOUNT.set(Some(mp));
        crate::fs::testfs::set_bdev_strategy(Some(beside));
        ext2fs_sync(mp, MNT_WAIT, 0, cred, p).unwrap();
        assert!(MOUNT.get().is_none(), "beside");
        assert_eq!((fs.e2fs_state(), fs.e2fs_fmod.get()), (E2FS_ISCLEAN, 0));
        ext2fs_sync(mp, MNT_WAIT, 1, cred, p).unwrap();
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn a_symbolic_link_takes_no_size() {
        // docs/OPENBSD_BUGS.md, 1282.
        crafted::size_a_link(KIND, crafted::prepare(KIND, newfs::mkfs(128)));
    }

    /// A disk whose map says that the block 1 of `/old` is free.
    fn old_block_free() -> Vec<u8> {
        let mut d = crafted::prepare(KIND, newfs::mkfs(128));
        free_a_block(&mut d, b"old", 1);
        d
    }

    /// `d`, of inodes of 128 bytes, with the block `lbn` of the root directory's file `name`
    /// free in the map.
    fn free_a_block(d: &mut [u8], name: &[u8], lbn: usize) {
        let ino = crafted::entry_ino(&d[block_at(d, 128, 2, 0)..], name);
        let bit = block_at(d, 128, ino, lbn) / B - 1;
        assert_ne!(d[BBITMAP * B + bit / 8] & 1 << (bit % 8), 0, "in use");
        d[BBITMAP * B + bit / 8] &= !(1 << (bit % 8));
    }

    #[test]
    fn a_rename_ends_on_a_file_system_that_it_found_damaged() {
        // docs/OPENBSD_BUGS.md, 1285.
        let d = crafted::prepare(KIND, newfs::mkfs(128));
        crafted::rename_into_a_damaged_directory(KIND, d, &|d| free_a_block(d, b"dir", 1));
    }

    #[test]
    fn no_directory_is_mended_on_a_damaged_one() {
        // docs/OPENBSD_BUGS.md, 1070.
        let d = old_block_free();
        let dir = crafted::entry_ino(&d[block_at(&d, 128, 2, 0)..], b"dir");
        crafted::no_size_is_mended(KIND, d, ITABLE * B + (dir - 1) * 128 + 4);
    }

    #[test]
    fn a_mapping_that_stores_keeps_its_file_system_writable() {
        // docs/OPENBSD_BUGS.md, 1281.
        let d = crafted::prepare(KIND, newfs::mkfs(128));
        let left = crafted::update_mapped(KIND, d);
        let at = SB + offset_of!(Ext2fs, e2fs_state);
        assert_eq!(left[at..at + 2], E2FS_ISCLEAN.to_le_bytes());
    }

    #[test]
    fn a_file_system_found_damaged_takes_no_more_changes_and_keeps_its_errors() {
        // docs/OPENBSD_BUGS.md, 1070.
        let d = old_block_free();
        let left = crafted::damage(KIND, d.clone(), &|p, mp| {
            let ump = vfstoufs(mp);
            let fs = ump.um_e2fs();
            let update = |flags| crafted::update(p, mp, flags);
            // `mount -uw` before fsck(8), also after a `mount -ur`; and by force.
            assert_eq!(update(0), Err(Errno::EROFS));
            assert_eq!(update(MNT_RDONLY), Ok(()));
            assert_eq!((fs.e2fs_ronly.get(), fs.e2fs_fmod.get()), (1, 0));
            assert_ne!(fs.e2fs_state() & E2FS_ERRORS, 0);
            assert!(!mp.is_damaged());
            assert_eq!(update(0), Err(Errno::EROFS));
            assert_ne!(mp.flag() & MNT_RDONLY, 0);
            assert_eq!(update(MNT_FORCE), Ok(()));
            assert_eq!((fs.e2fs_ronly.get(), mp.flag() & MNT_RDONLY), (0, 0));
        });
        let same = crafted::damage(KIND, d.clone(), &|_, _| ());
        let at = SB + offset_of!(Ext2fs, e2fs_state);
        // Read again, without fsck(8) and after it.
        crafted::damage(KIND, d.clone(), &|p, mp| {
            let update = |flags| crafted::update(p, mp, flags);
            assert_eq!(update(MNT_RDONLY), Ok(()));
            assert_eq!(update(MNT_RDONLY | MNT_RELOAD), Ok(()));
            assert_eq!(update(0), Err(Errno::EROFS));
            let mut d = disk();
            d[at..at + 2].copy_from_slice(&E2FS_ISCLEAN.to_le_bytes());
            set_disk(d);
            assert_eq!(update(MNT_RDONLY | MNT_RELOAD), Ok(()));
            assert_eq!(update(0), Ok(()));
        });
        let down = crafted::damage_going_down(KIND, d);
        for d in [left, same, down] {
            let state = u16::from_le_bytes([d[at], d[at + 1]]);
            assert_ne!(state & E2FS_ERRORS, 0, "fsck(8) runs");
        }
    }

    #[test]
    fn a_map_or_an_indirect_block_with_any_number_changed_is_used() {
        // docs/OPENBSD_BUGS.md, 1070: the bitmaps, and the block pointers behind `/old`'s
        // indirect blocks.
        let d = crafted::prepare(KIND, newfs::mkfs(128));
        let mut edits = Vec::new();
        for (what, block) in [("blocks", BBITMAP), ("inodes", IBITMAP)] {
            crafted::all_words(&d, what, block * B..block * B + 8, &mut edits);
        }
        let old = crafted::entry_ino(&d[block_at(&d, 128, 2, 0)..], b"old");
        for lbn in [12, 13, 14] {
            let at = block_at(&d, 128, old, lbn);
            if at != 0 {
                crafted::all_words(&d, &std::format!("indirect {lbn}"), at..at + 32, &mut edits);
            }
        }
        crafted::sweep(KIND, 0, &[], &d, &edits);
    }

    #[test]
    fn a_disk_that_lost_its_end_is_refused_or_used() {
        // docs/OPENBSD_BUGS.md, 1046: the block that the end cuts comes back short.
        for isz in [128, 256] {
            let d = crafted::prepare(KIND, newfs::mkfs(isz));
            let edits = crafted::cut_edits(&d);
            for flags in [0, MNT_RDONLY] {
                crafted::sweep(KIND, flags, &[], &d, &edits);
            }
        }
        // With extents.
        let d = newfs::image(true);
        let files: &[&[u8]] = &[b"/hello.txt", b"/big", b"/ext"];
        let edits = crafted::cut_edits(&d);
        crafted::sweep(KIND, MNT_RDONLY, files, &d, &edits);
    }

    #[test]
    fn a_disk_that_another_reads_in_smaller_blocks_is_used() {
        // docs/OPENBSD_BUGS.md, 1046: the cache's buffer of a block is shorter then.
        for isz in [128, 256] {
            let d = crafted::prepare(KIND, newfs::mkfs(isz));
            crafted::use_beside_a_reader(KIND, &[], &d, &|d| d);
        }
    }

    #[test]
    fn a_reload_of_a_disk_that_lost_its_end_is_an_error_or_done() {
        // docs/OPENBSD_BUGS.md, 1046: with an inode in core to be read again.
        let d = newfs::image(false);
        let (_g, p) = attach(d.clone());
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        let vp = VFS_VGET(mp, 12).unwrap();
        let _ = vop_unlock(vp);
        let reload = || {
            mp.set_flag(mp.flag() | MNT_UPDATE | MNT_RELOAD);
            let r = ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p);
            mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_RELOAD));
            r
        };
        // The last block it reads is the inode's.
        let end = (ITABLE + 11 * EXT2_REV0_DINODE_SIZE / B + 1) * B;
        for at in crafted::cuts(&d) {
            set_disk(d[..at].to_vec());
            assert_eq!(reload().is_ok(), at >= end, "{at:#x} of {end:#x}");
            set_disk(d.clone());
            assert_eq!(reload(), Ok(()), "whole again, {at:#x}");
        }
        vrele(vp);
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn an_inode_that_the_disk_has_free_is_looked_up_again() {
        // docs/OPENBSD_BUGS.md, 1071: the first lookup left it in core and the second, on a
        // read-write mount, waited for it to go for ever.
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        for _ in 0..3 {
            let vp = VFS_VGET(mp, 20).unwrap();
            assert_eq!(vtoi(vp).i_e2din().i_e2fs_mode(), 0);
            vput(vp);
        }
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn a_reload_changes_everything_or_nothing() {
        // docs/OPENBSD_BUGS.md, 1046.
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        let reload = || {
            mp.set_flag(mp.flag() | MNT_UPDATE | MNT_RELOAD);
            let r = ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p);
            mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_RELOAD));
            r
        };
        let whole = || {
            assert_eq!(fs.e2fs_fbcount(), NFREE);
            assert_eq!((fs.e2fs_ncg.get(), fs.e2fs_bsize.get()), (1, B as i32));
            assert_eq!(fs.gd(0).ext2bgd_i_tables, ITABLE as u32);
            vput(VFS_VGET(mp, 12).unwrap());
        };
        // Another shape: groups, blocks, inodes of a group, inodes.
        let shapes: [&dyn Fn(&mut Ext2fs); 5] = [
            &|s| s.e2fs_bpg = 32,
            &|s| (s.e2fs_log_bsize, s.e2fs_first_dblock) = (1, 0),
            &|s| s.e2fs_ipg = 16,
            &|s| s.e2fs_inode_size = 256,
            // Revision 0's are 128 bytes: another only where the member said so.
            &|s| (s.e2fs_rev, s.e2fs_ipg) = (0, 64),
        ];
        for (i, f) in shapes.into_iter().enumerate() {
            let img = with_sb(&|s| {
                f(s);
                s.e2fs_fbcount = 1;
            });
            assert_eq!(e2fs_sbcheck(&img[SB..SB + SBSIZE], true), Ok(()), "{i}");
            set_disk(img);
            assert_eq!(reload(), Err(Errno::EINVAL), "{i}");
            whole();
        }
        // The descriptors cannot be read: the old ones stay, with the old super block.
        set_disk(with_sb(&|s| s.e2fs_fbcount = 1));
        fail_block(Some((GDT * B) as Daddr / (DEV_BSIZE as Daddr)));
        assert_eq!(reload(), Err(Errno::EIO));
        fail_block(None);
        whole();
        // Now they can.
        assert_eq!(reload(), Ok(()));
        assert_eq!(fs.e2fs_fbcount(), 1);
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn an_upgrade_to_read_write_checks_what_the_allocators_read() {
        // docs/OPENBSD_BUGS.md, 1046.
        for rev in [E2FS_REV0, E2FS_REV1] {
            let (_g, p) = attach(with_sb(&|s| (s.e2fs_rev, s.e2fs_fpg) = (rev, 0)));
            assert_eq!(try_mount(p, 0).err(), Some(Errno::EIO));
            let mp = try_mount(p, MNT_RDONLY).unwrap();
            mp.set_flag(mp.flag() | MNT_UPDATE | MNT_WANTRDWR);
            assert_eq!(
                ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p),
                Err(Errno::EIO)
            );
            mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_WANTRDWR));
            assert_eq!(
                vfstoufs(mp).um_e2fs().e2fs_ronly.get(),
                1,
                "still read-only"
            );
            ext2fs_unmount(mp, 0, p).unwrap();
        }
    }

    #[test]
    fn an_inode_of_no_group_is_an_error() {
        // docs/OPENBSD_BUGS.md, 1046: a directory entry's, a file handle's.
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        for ino in [0, u64::from(IPG) + 1, u64::from(u32::MAX)] {
            assert_eq!(VFS_VGET(mp, ino).err(), Some(Errno::EIO), "{ino}");
        }
        vput(VFS_VGET(mp, u64::from(IPG)).unwrap());
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn descriptors_that_malloc_cannot_hold_are_refused() {
        // docs/OPENBSD_BUGS.md, 1046, with meta_bg: 2^31 - 1 groups, 64 GB of descriptors.
        let (_g, p) = attach(newfs::image(true));
        set_disk(with_sb(&|s| {
            s.e2fs_features_incompat |= EXT2F_INCOMPAT_META_BG;
            (s.e2fs_bcount, s.e2fs_bpg) = (i32::MAX as u32, 1);
        }));
        let out = crate::testutil::malloc_out(M_UFSMNT);
        assert_eq!(try_mount(p, MNT_RDONLY).err(), Some(Errno::ENOMEM));
        assert_eq!(crate::testutil::malloc_out(M_UFSMNT), out);
        assert!(devvp().specmountpoint().is_none());
    }

    #[test]
    fn the_largest_file_follows_the_block_size_and_huge_files() {
        let _locked = crate::testutil::kernel_locked();
        let fs = Ext2Superblock::new();
        fs.e2fs_bsize.set(1024);
        assert_eq!(
            ext2fs_maxfilesize(&fs),
            (12 + 256 + 256 * 256 + 256 * 256 * 256) * 1024
        );
        fs.e2fs_bsize.set(4096);
        // Logically 4 TiB and more; the 32-bit sector count of a disk address stops at 2 TiB.
        assert_eq!(ext2fs_maxfilesize(&fs), Off::from(u32::MAX) * 512);
        fs.set_e2fs_features_rocompat(EXT2F_ROCOMPAT_HUGE_FILE);
        assert_eq!(
            ext2fs_maxfilesize(&fs),
            (12 + 1024 + 1024 * 1024 + 1024 * 1024 * 1024) * 4096
        );
    }

    #[test]
    fn sbfill_takes_the_c_widths_and_large_files() {
        // A large-file revision 1 file system: the largest file of its block size.
        let (_g, _p) = attach(with_sb(&|s| {
            s.e2fs_features_rocompat |= EXT2F_ROCOMPAT_LARGE_FILE;
        }));
        let fs = super::super::testext2fs::superblock();
        assert_eq!(fs.e2fs_maxfilesize.get(), ext2fs_maxfilesize(&fs));
        assert_eq!(fs.gd(0).ext2bgd_b_bitmap, BBITMAP as u32);
        // A block count below the first data block is no group, so no descriptor block is
        // read (0 - 1 + 8191, divided by 8192, in the C's 32-bit arithmetic), and an
        // impossible fragment shift is the machine's 32-bit shift (33 is 1), not a panic.
        fs.set_e2fs_bcount(0);
        fs.set_e2fs_log_fsize(33);
        super::super::testext2fs::sbfill(&fs);
        assert_eq!((fs.e2fs_ncg.get(), fs.e2fs_ngdb.get()), (0, 0));
        assert_eq!(fs.e2fs_fsize.get(), 2048);
        // Revision 0 has no large files.
        fs.set_e2fs_rev(E2FS_REV0);
        super::super::testext2fs::sbfill(&fs);
        assert_eq!(fs.e2fs_maxfilesize.get(), Off::from(i32::MAX));
    }

    #[test]
    fn cgupdate_writes_the_copy_in_core_byte_for_byte() {
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        fs.set_gd_nbfree(0, 5);
        fs.set_gd_ndirs(0, 3);
        fs.set_e2fs_fbcount(77);
        fs.e2fs_fmod.set(1);
        ext2fs_cgupdate(&ump, MNT_WAIT).unwrap();
        assert_eq!(fs.e2fs_fmod.get(), 0, "sbupdate clears fmod");
        let d = disk();
        let mut sb = vec![0u8; SBSIZE];
        e2fs_sbsave(fs, &mut sb);
        assert_eq!(&d[SB..SB + SBSIZE], &sb[..], "the super block");
        let mut gd = vec![0u8; B];
        e2fs_cgsave(fs, 0, &mut gd, B);
        assert_eq!(&d[GDT * B..(GDT + 1) * B], &gd[..], "the descriptor block");
        assert_eq!(disk_u16(GDT * B + 12), 5);
        assert_eq!(disk_u16(GDT * B + 16), 3);
        assert_eq!(disk_u32(SB + offset_of!(Ext2fs, e2fs_fbcount)), 77);
        // The bytes the image had past the descriptors are the copy in core's too (zero).
        assert!(
            d[GDT * B + EXT2_GD_SIZE..(GDT + 1) * B]
                .iter()
                .all(|&b| b == 0)
        );
        fs.set_gd_nbfree(0, NFREE as u16);
        fs.set_gd_ndirs(0, 1);
        fs.set_e2fs_fbcount(NFREE);
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);
    }

    #[test]
    fn a_new_mount_needs_arguments_and_a_block_device() {
        let (_g, p) = attach(newfs::image(false));
        let mp = crate::fs::mount::vfs_mount_alloc(None, &super::super::testext2fs::TEST_EXT2_CONF);
        assert_eq!(
            ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p),
            Err(Errno::EINVAL),
            "no ufs_args"
        );
        let mut data = vec![0u8; UfsArgs::SIZE];
        let mut args = hal::user::pod_from_bytes::<UfsArgs>(&data).unwrap();
        for (fspec, want) in [
            (&b"/f"[..], Errno::ENOTBLK),
            (b"/dev/sd0c", Errno::ENOTBLK),
            (b"/nothere", Errno::ENOENT),
        ] {
            args.fspec = up(0, fspec).addr();
            assert!(hal::user::pod_to_bytes(&args, &mut data));
            assert_eq!(
                ext2fs_mount(mp, b"/ext", &mut data, &mut nd(p), p),
                Err(want)
            );
        }
        // A name without its NUL within MNAMELEN.
        UserPtr::<u8>::new(UBUF)
            .copyout_slice(&[b'x'; MNAMELEN + 1])
            .unwrap();
        args.fspec = UBUF;
        assert!(hal::user::pod_to_bytes(&args, &mut data));
        assert_eq!(
            ext2fs_mount(mp, b"/ext", &mut data, &mut nd(p), p),
            Err(Errno::ENAMETOOLONG)
        );
        vfs_unbusy(mp);
        vfs_mount_free(mp);
    }

    #[test]
    fn an_update_to_read_only_and_back_writes_the_clean_state() {
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        let fs_of = || vfstoufs(mp);
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);

        // Read-only: the files flushed, the super block and descriptors written clean.
        mp.set_flag(mp.flag() | MNT_UPDATE | MNT_RDONLY);
        ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p).unwrap();
        assert_eq!(fs_of().um_e2fs().e2fs_ronly.get(), 1);
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);

        // Back to read-write: dirty in core, to be written.
        mp.set_flag(mp.flag() | MNT_WANTRDWR);
        ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p).unwrap();
        let fs = fs_of();
        assert_eq!(fs.um_e2fs().e2fs_ronly.get(), 0);
        assert_eq!(fs.um_e2fs().e2fs_state(), 0);
        assert_eq!(fs.um_e2fs().e2fs_fmod.get(), 1);
        drop(fs);

        // A reload needs a read-only mount.
        mp.set_flag((mp.flag() & !(MNT_RDONLY | MNT_WANTRDWR)) | MNT_UPDATE | MNT_RELOAD);
        assert_eq!(
            ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p),
            Err(Errno::EINVAL)
        );
        mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_RELOAD));
        ext2fs_unmount(mp, 0, p).unwrap();
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);
    }

    #[test]
    fn an_upgrade_to_read_write_is_refused_what_a_read_write_mount_is() {
        // Row 65 (not in the C): a read-only compatible feature this code does not know
        // mounts read-only, and `mount -u -w` answers EROFS with the read-write mount's line.
        let (_g, p) = attach(with_sb(&|s| s.e2fs_features_rocompat |= 0x0004));
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        let line = "ext2fs: unsupported R/O compat features: ";
        let n = printf_count(line);
        mp.set_flag(mp.flag() | MNT_UPDATE | MNT_WANTRDWR);
        assert_eq!(
            ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p),
            Err(Errno::EROFS)
        );
        assert_eq!(printf_count(line), n + 1);
        let fs = vfstoufs(mp);
        assert_eq!(fs.um_e2fs().e2fs_ronly.get(), 1, "still read-only");
        assert_eq!(fs.um_e2fs().e2fs_fmod.get(), 0, "nothing to write");
        drop(fs);
        mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_WANTRDWR));
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn a_reload_reads_the_super_block_descriptors_and_inodes_again() {
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        // An active vnode (referenced, unlocked) and an inactive one.
        let hello = VFS_VGET(mp, 12).unwrap();
        let _ = vop_unlock(hello);
        let big = VFS_VGET(mp, 13).unwrap();
        vput(big);

        // fsck changed the disk under the read-only mount.
        let mut img = disk();
        img[SB + offset_of!(Ext2fs, e2fs_fbcount)..][..4]
            .copy_from_slice(&(NFREE - 1).to_le_bytes());
        img[GDT * B + 12..][..2].copy_from_slice(&((NFREE - 1) as u16).to_le_bytes());
        let (blk, off) = Image::ioff(12);
        img[blk * B + off + offset_of!(Ext2fsDinode, e2di_size)..][..4]
            .copy_from_slice(&5u32.to_le_bytes());
        set_disk(img);

        mp.set_flag(mp.flag() | MNT_UPDATE | MNT_RELOAD);
        ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p).unwrap();
        mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_RELOAD));
        assert_eq!(fs.e2fs_fbcount(), NFREE - 1);
        assert_eq!(u32::from(fs.gd_nbfree(0)), NFREE - 1);
        assert_eq!(fs.e2fs_ronly.get(), 1, "kept");
        assert_eq!(ext2fs_size(&vtoi(hello)), 5, "the active inode read again");

        // docs/OPENBSD_BUGS.md, 1046: a size that no off_t counts is not taken.
        let good = disk();
        let mut img = good.clone();
        img[blk * B + off + offset_of!(Ext2fsDinode, e2di_size_hi)..][..4]
            .copy_from_slice(&(1u32 << 31).to_le_bytes());
        set_disk(img);
        mp.set_flag(mp.flag() | MNT_UPDATE | MNT_RELOAD);
        assert_eq!(
            ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p),
            Err(Errno::EIO)
        );
        assert_eq!(ext2fs_size(&vtoi(hello)), 5);
        set_disk(good);
        ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p).unwrap();
        mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_RELOAD));

        // A bad super block is refused before anything changes.
        set_disk(with_sb(&|s| s.e2fs_magic = 0x4242));
        mp.set_flag(mp.flag() | MNT_UPDATE | MNT_RELOAD);
        assert_eq!(
            ext2fs_mount(mp, b"/ext", &mut [], &mut nd(p), p),
            Err(Errno::EIO)
        );
        mp.set_flag(mp.flag() & !(MNT_UPDATE | MNT_RELOAD));
        assert_eq!(fs.e2fs_fbcount(), NFREE - 1);
        vrele(hello);
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn a_stalled_sync_writes_clean_only_without_dangling_inodes() {
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        let ump = vfstoufs(mp);
        let fs = ump.um_e2fs();
        let cred = Cred::real(p.ucred());
        ext2fs_sync(mp, MNT_WAIT, 1, cred, p).unwrap();
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);
        assert_eq!(
            (fs.e2fs_state(), fs.e2fs_fmod.get()),
            (0, 1),
            "restored in core"
        );

        // A file removed while open: its inode dangles (nlink0), so the disk stays dirty.
        let vp = new_file(mp, p);
        let ip = vtoi(vp);
        ip.i_e2din().set_i_e2fs_nlink(0);
        ip.i_effnlink.set(0);
        ip.set_flag(IN_CHANGE);
        drop(ip);
        let _ = vop_unlock(vp);
        ext2fs_sync(mp, MNT_WAIT, 1, cred, p).unwrap();
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), 0);
        vrele(vp);
        // A lazy sync flushes no device and still writes the modified super block.
        let w = fs.e2fs_wtime();
        fs.e2fs_fmod.set(1);
        ext2fs_sync(mp, MNT_LAZY, 0, cred, p).unwrap();
        assert!(fs.e2fs_wtime() >= w);
        drop(ump);
        ext2fs_unmount(mp, 0, p).unwrap();
        assert_eq!(disk_u16(SB + offset_of!(Ext2fs, e2fs_state)), E2FS_ISCLEAN);
    }

    #[test]
    fn file_handles_name_inodes_and_refuse_stale_ones() {
        let (_g, p) = attach(newfs::image(false));
        let mp = try_mount(p, 0).unwrap();
        let vp = ext2fs_vget(mp, 12).unwrap();
        let mut fid = Fid::default();
        ext2fs_vptofh(vp, &mut fid).unwrap();
        vput(vp);
        let ufid = Ufid::from_fid(&fid);
        let back = ext2fs_fhtovp(mp, &fid).unwrap();
        assert!(ptr::eq(back, vp), "the hashed vnode");
        vput(back);

        let with = |f: &dyn Fn(&mut Ufid)| {
            let mut u = ufid;
            f(&mut u);
            let mut h = Fid::default();
            u.to_fid(&mut h);
            ext2fs_fhtovp(mp, &h).map(vput)
        };
        assert_eq!(
            with(&|u| {
                u.ufid_ino = EXT2_ROOTINO;
                u.ufid_gen = 7 + EXT2_ROOTINO;
            }),
            Ok(()),
            "the root is below the first inode and valid"
        );
        assert_eq!(
            with(&|u| u.ufid_ino = 1),
            Err(Errno::ESTALE),
            "a reserved inode"
        );
        assert_eq!(
            with(&|u| u.ufid_ino = 33),
            Err(Errno::ESTALE),
            "past the inodes"
        );
        assert_eq!(
            with(&|u| u.ufid_gen = u.ufid_gen.wrapping_add(1)),
            Err(Errno::ESTALE),
            "another generation"
        );
        assert_eq!(
            with(&|u| u.ufid_ino = 20),
            Err(Errno::ESTALE),
            "a free inode"
        );
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn vget_gives_an_old_inode_a_generation_and_resets_a_deleted_one() {
        let mut img = Image(newfs::image(false));
        let (blk, off) = Image::ioff(12);
        img.u32(blk, off + offset_of!(Ext2fsDinode, e2di_gen), 0);
        let (blk, off) = Image::ioff(13);
        img.u32(blk, off + offset_of!(Ext2fsDinode, e2di_dtime), 5);
        let (_g, p) = attach(img.0);
        let mp = try_mount(p, 0).unwrap();
        let vp = ext2fs_vget(mp, 12).unwrap();
        let ip = vtoi(vp);
        assert_ne!(
            ip.i_e2din().i_e2fs_gen(),
            0,
            "a generation for an old inode"
        );
        assert_ne!(
            ip.i_flag.get() & IN_MODIFIED,
            0,
            "to be written on a R/W mount"
        );
        assert!(ptr::eq(ip.itov(), vp));
        assert_eq!(ip.i_effnlink.get(), 1);
        drop(ip);
        vput(vp);
        let again = ext2fs_vget(mp, 12).unwrap();
        assert!(ptr::eq(again, vp), "from the inode hash");
        vput(again);

        // A deleted inode reads as nothing: mode, blocks and size zero.
        let vp = ext2fs_vget(mp, 13).unwrap();
        let ip = vtoi(vp);
        let d = ip.i_e2din();
        assert_eq!((d.i_e2fs_mode(), d.i_e2fs_nblock()), (0, 0));
        assert_eq!(ext2fs_size(&ip), 0);
        drop(ip);
        vput(vp);
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    /// The user's decision of 2026-11-05 (D-c3-1): a vget that fails after the inode points
    /// at the mount leaves the device vnode's count where it was once the inode is reclaimed
    /// (the C's late `vref` releases one it never took there).
    #[test]
    fn a_vget_failing_half_way_keeps_the_device_vnodes_count() {
        let mut img = Image(newfs::image(false));
        // Inode 15: a fifo, which `ext2fs_vinit` refuses without fifofs.
        img.inode(15, 0o10644, 1, 0, &[], 0);
        let (_g, p) = attach(img.0);
        let mp = try_mount(p, MNT_RDONLY).unwrap();
        let base = devvp().usecount();

        // The inode's block cannot be read: the vnode is recycled at once (no dinode).
        let (blk, _) = Image::ioff(12);
        fail_block(Some(2 * blk as Daddr));
        assert_eq!(ext2fs_vget(mp, 12).err(), Some(Errno::EIO));
        assert_eq!(devvp().usecount(), base, "after the recycle");
        fail_block(None);
        let vp = ext2fs_vget(mp, 12).unwrap();
        assert_eq!(devvp().usecount(), base + 1, "the inode's own");
        vput(vp);

        // The fifo: the inode stays hashed, its reference with it, until it is reclaimed.
        assert_eq!(ext2fs_vget(mp, 15).err(), Some(Errno::EOPNOTSUPP));
        vflush(mp, None, 0).unwrap();
        assert_eq!(devvp().usecount(), base, "every inode reclaimed");
        ext2fs_unmount(mp, 0, p).unwrap();
    }

    #[test]
    fn the_table_answers_as_the_c_and_sysctl_is_eopnotsupp() {
        let (_g, p) = attach(newfs::image(false));
        let vfs = &Ext2fsVfs::<TestGlue>::VFS;
        let mut len = 0;
        assert_eq!(
            vfs.sysctl(&[1], 0, &mut len, 0, 0, p),
            Err(Errno::EOPNOTSUPP)
        );
        let mp = try_mount(p, 0).unwrap();
        assert_eq!(vfs.start(mp, 0, p), Ok(()));
        let root = vfs.root(mp).unwrap();
        assert_eq!(vtoi(root).i_number, EXT2_ROOTINO);
        vput(root);
        let mut st = mp.stat();
        vfs.statfs(mp, &mut st, p).unwrap();
        assert_eq!(st.f_ffree, u64::from(NIFREE));
        vfs.sync(mp, MNT_WAIT, 0, Cred::real(p.ucred()), p).unwrap();
        vfs.unmount(mp, 0, p).unwrap();
    }
}
/* </TESTS> */

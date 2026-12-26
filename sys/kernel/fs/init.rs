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
 * Copyright (c) 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed
 * to Berkeley by John Heidemann of the UCLA Ficus project.
 *
 * Source: * @(#)i405_init.c 2.10 92/04/27 UCLA Ficus project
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
 *	@(#)vfs_init.c	8.3 (Berkeley) 1/4/94
 */

/*
 * Copyright (c) 1995 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1982, 1986, 1989, 1991, 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)init_main.c	8.9 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! File system initialisation: `vfsinit` (the vnode table, each type's `vfs_init`), the
//! root vnode, the root and swap devices' (`rootvp` and `swapdev_vp`, `init_main.c`'s) and the
//! lookups by type name and number over the configured types.
//!
//! Upstream: sys/kern/vfs_init.c @ 3ce1f3f79392
//! Upstream: sys/kern/init_main.c @ 3ce1f3f79392
//! LZ: sys/kern/vfs_init.rs@3c62ede68802
//! LZ: sys/kern/init_main.rs@e8249449d905
//!
//! ## Redesign
//! - `vfsconflist[]` is [`VFSCONFLIST`], a constant table over the kernel that boots (`bsd`'s
//!   until N9.4), one entry per file system that is a feature of this crate, in the C's order
//!   and with its numbers; `main` hands it to [`vfsinit`], and the lookups read it from the
//!   subsystem's tables, so that a test may boot with a table of its own.
//! - `rootvnode` is a link of the tables (LZ's `AtomicPtr` and its `unsafe` deref,
//!   vfs_init.rs:197, go). `initialvnodes` (`conf/param.c`'s) is recorded in the tables by
//!   [`vfsinit`] for the types' `vfs_init`s (`ffs_init`'s `ufs_init`, N5.5b2).
//! - N9.7: `rootvp` and `swapdev_vp` are links beside it, where they were raw pointers of
//!   `bsd`'s `init_main.rs`, read back with `unsafe` and reached by three `FileGlue` hooks.

use core::sync::atomic::Ordering;

use hal::cpu::intr::IPL_NONE;
use hal::mem::pool::PR_WAITOK;

#[cfg(any(
    test,
    feature = "ffs",
    feature = "mfs",
    feature = "ext2fs",
    feature = "cd9660",
    feature = "msdosfs",
    feature = "nfsclient",
    feature = "udf",
    feature = "fuse",
    feature = "tmpfs"
))]
use sysdefs::fs::mount as m;

use super::mount::Vfsconf;
use super::subr::{vfs, vntblinit};
use super::vnode::Vnode;
use crate::Kern;
use crate::proc::ProcGlue;

/// `vfsconflist[]`: the file system types this kernel is configured with. `ntfs`'s (`option
/// NTFS`, in amd64's GENERIC only) is with the file system in `sys/frozen/ntfs/` until N10.
pub static VFSCONFLIST: [Vfsconf<Kern>; NVFSCONF] = [
    #[cfg(feature = "ffs")]
    Vfsconf::new(
        &super::ufs::ffs::ffs_vfsops::Ffs::<Kern>::VFS,
        m::MOUNT_FFS,
        1,
        m::MNT_LOCAL | m::MNT_SWAPPABLE,
        m::UfsArgs::SIZE,
    ),
    #[cfg(feature = "mfs")]
    Vfsconf::new(
        &super::ufs::mfs::mfs_vfsops::Mfs::<Kern>::VFS,
        m::MOUNT_MFS,
        3,
        m::MNT_LOCAL,
        m::MfsArgs::SIZE,
    ),
    #[cfg(feature = "ext2fs")]
    Vfsconf::new(
        &super::ufs::ext2fs::ext2fs_vfsops::Ext2fsVfs::<Kern>::VFS,
        m::MOUNT_EXT2FS,
        17,
        m::MNT_LOCAL | m::MNT_SWAPPABLE,
        m::UfsArgs::SIZE,
    ),
    #[cfg(feature = "cd9660")]
    Vfsconf::new(
        &super::isofs::cd9660::cd9660_vfsops::Cd9660Vfs::<Kern>::VFS,
        m::MOUNT_CD9660,
        14,
        m::MNT_LOCAL,
        m::IsoArgs::SIZE,
    ),
    #[cfg(feature = "msdosfs")]
    Vfsconf::new(
        &super::msdosfs::msdosfs_vfsops::MsdosfsVfs::<Kern>::VFS,
        m::MOUNT_MSDOS,
        4,
        m::MNT_LOCAL | m::MNT_SWAPPABLE,
        m::MsdosfsArgs::SIZE,
    ),
    #[cfg(feature = "nfsclient")]
    Vfsconf::new(
        &super::nfs::nfs_vfsops::NfsVfs::<Kern>::VFS,
        m::MOUNT_NFS,
        2,
        m::MNT_SWAPPABLE,
        m::NfsArgs::SIZE,
    ),
    #[cfg(feature = "udf")]
    Vfsconf::new(
        &super::isofs::udf::udf_vfsops::UdfVfs::<Kern>::VFS,
        m::MOUNT_UDF,
        13,
        m::MNT_LOCAL,
        m::UdfArgs::SIZE,
    ),
    #[cfg(feature = "fuse")]
    Vfsconf::new(
        &super::fuse::fuse_vfsops::FusefsVfs::<Kern>::VFS,
        m::MOUNT_FUSEFS,
        18,
        0,
        m::FusefsArgs::SIZE,
    ),
    #[cfg(feature = "tmpfs")]
    Vfsconf::new(
        &super::tmpfs::tmpfs_vfsops::TmpfsVfs::<Kern>::VFS,
        m::MOUNT_TMPFS,
        19,
        m::MNT_LOCAL,
        m::TmpfsArgs::SIZE,
    ),
];

/// The number of entries of `vfsconflist[]`: one per configured file system.
const NVFSCONF: usize = cfg!(feature = "ffs") as usize
    + cfg!(feature = "mfs") as usize
    + cfg!(feature = "ext2fs") as usize
    + cfg!(feature = "cd9660") as usize
    + cfg!(feature = "msdosfs") as usize
    + cfg!(feature = "nfsclient") as usize
    + cfg!(feature = "udf") as usize
    + cfg!(feature = "fuse") as usize
    + cfg!(feature = "tmpfs") as usize;

/// `rootvnode`: the root (i.e. "/") vnode, `None` until a root file system is mounted.
pub fn rootvnode<G: ProcGlue>() -> Option<&'static Vnode<G>> {
    vfs::<G>().rootvnode.get()
}

/// `rootvnode = vp`.
pub fn set_rootvnode<G: ProcGlue>(vp: Option<&'static Vnode<G>>) {
    vfs::<G>().rootvnode.set(vp);
}

/// `rootvp`: the vnode of the root device (`rootdev`), `None` until a `mountroot` makes it. The
/// file systems let it share its device with the swap partition (a miniroot's).
pub fn rootvp<G: ProcGlue>() -> Option<&'static Vnode<G>> {
    vfs::<G>().rootvp.get()
}

/// `rootvp = vp`.
pub(crate) fn set_rootvp<G: ProcGlue>(vp: Option<&'static Vnode<G>>) {
    vfs::<G>().rootvp.set(vp);
}

/// `swapdev_vp`: the vnode of the swap device (`swapdev`), `None` until a `mountroot` makes it.
pub fn swapdev_vp<G: ProcGlue>() -> Option<&'static Vnode<G>> {
    vfs::<G>().swapdev_vp.get()
}

/// `swapdev_vp = vp`.
pub(crate) fn set_swapdev_vp<G: ProcGlue>(vp: Option<&'static Vnode<G>>) {
    vfs::<G>().swapdev_vp.set(vp);
}

/// Initialize the vnode structures and initialize each file system type of `table`
/// (`vfsconflist[]`); `initialvnodes` is `conf/param.c`'s: `namei_pool`, the vnode table,
/// the name cache, the types. `vntblinit`'s tail, `rn_init` of the export lists
/// (`NFSSERVER`), has no counterpart: each radix tree has its own key length
/// (`kernel::net::radix`, N6.7b1).
pub fn vfsinit<G: ProcGlue>(table: &'static [Vfsconf<G>], initialvnodes: i32) {
    let t = vfs::<G>();
    // A second call (a test's) keeps the first table.
    let _ = t.vfsconf.set(table);
    t.initialvnodes.store(initialvnodes, Ordering::Relaxed);

    // pool_init(&namei_pool, MAXPATHLEN, 0, IPL_NONE, PR_WAITOK, "namei", NULL); a second
    // call (a test's) keeps the first pool.
    let _ = t.namei.init(IPL_NONE, PR_WAITOK, "namei");

    // Initialize the vnode table.
    vntblinit::<G>(initialvnodes);

    // Initialize the vnode name cache.
    super::cache::nchinit::<G>(initialvnodes);

    let mut maxvfsconf = 0;
    for vfsp in vfsconf::<G>() {
        if vfsp.vfc_typenum > maxvfsconf {
            maxvfsconf = vfsp.vfc_typenum;
        }
        let _ = vfsp.vfc_vfsops.init(vfsp);
    }
    t.maxvfsconf.store(maxvfsconf, Ordering::Relaxed);
}

/// The configured types (empty before `vfsinit`).
pub fn vfsconf<G: ProcGlue>() -> &'static [Vfsconf<G>] {
    vfs::<G>().vfsconf.get().copied().unwrap_or(&[])
}

/// `vfs_byname(name)`: the configured type called `name` (bytes, NUL or slice end
/// terminated).
pub fn vfs_byname<G: ProcGlue>(name: &[u8]) -> Option<&'static Vfsconf<G>> {
    let name = name.split(|&c| c == 0).next().unwrap_or(&[]);
    vfsconf::<G>().iter().find(|vfsp| vfsp.name() == name)
}

/// `vfs_bytypenum(typenum)`: the configured type numbered `typenum`.
pub fn vfs_bytypenum<G: ProcGlue>(typenum: i32) -> Option<&'static Vfsconf<G>> {
    vfsconf::<G>()
        .iter()
        .find(|vfsp| vfsp.vfc_typenum == typenum)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_configured_types_are_vfs_init_c_s() {
        // vfs_init.c's rows without NTFS: name, number, flags.
        let (local, swap) = (m::MNT_LOCAL, m::MNT_SWAPPABLE);
        let c: [(bool, &[u8], i32, i32); 9] = [
            (cfg!(feature = "ffs"), b"ffs", 1, local | swap),
            (cfg!(feature = "mfs"), b"mfs", 3, local),
            (cfg!(feature = "ext2fs"), b"ext2fs", 17, local | swap),
            (cfg!(feature = "cd9660"), b"cd9660", 14, local),
            (cfg!(feature = "msdosfs"), b"msdos", 4, local | swap),
            (cfg!(feature = "nfsclient"), b"nfs", 2, swap),
            (cfg!(feature = "udf"), b"udf", 13, local),
            (cfg!(feature = "fuse"), b"fuse", 18, 0),
            (cfg!(feature = "tmpfs"), b"tmpfs", 19, local),
        ];
        let mut have = VFSCONFLIST.iter();
        for (_, name, num, flags) in c.iter().filter(|e| e.0) {
            let v = have.next().unwrap();
            assert_eq!(
                (v.name(), v.vfc_typenum, v.vfc_flags),
                (*name, *num, *flags)
            );
            assert_eq!(v.vfc_refcount.load(Ordering::Relaxed), 0);
        }
        assert!(have.next().is_none());
    }
}
/* </TESTS> */

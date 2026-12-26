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
 * Copyright (c) 1989, 1991, 1993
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
 *	@(#)mount.h	8.15 (Berkeley) 7/14/94
 */

/*
 * Copyright (c) 1989, 1993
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
 *	@(#)vfs_subr.c	8.13 (Berkeley) 4/18/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/mount.h>`: the mounted file system (`struct mount`) and its configuration entry
//! (`struct vfsconf`); the mount's lifetime and busy protocol (`vfs_subr.c`'s
//! `vfs_mount_alloc`, `vfs_mount_free`, `vfs_busy`, `vfs_unbusy`, `vfs_isbusy`) and the
//! mount list.
//!
//! Upstream: sys/sys/mount.h @ 3ce1f3f79392
//! Upstream: sys/kern/vfs_subr.c @ 3ce1f3f79392
//! LZ: sys/sys/mount.rs@3c62ede68802
//! LZ: sys/kern/vfs_subr.rs@3c62ede68802
//!
//! The structures userland sees (`struct statfs`, `fsid_t`, `struct fid`, `fhandle_t`) and
//! the `MNT_*`, `VB_*`, `VFS_*` constants are `sysdefs::fs::mount`'s, shared with `bsd`; the
//! operations a file system type provides (`struct vfsops`) are [`super::vops::Vfs`].
//!
//! ## Deviations
//! - `struct vfsconf`'s `vfc_refcount` is atomic (`atomic_inc_int` in C; LZ's deviation).
//! - A mount has a rename lock ([`vfs_rename_enter`]), which the C does not (OpenBSD's own is
//!   an `#if 0` of `tmpfs_vnops.c`): two renames of directories at once each pass the other's
//!   ancestor check and detach a cycle from the tree (docs/OPENBSD_BUGS.md, row 1019).
//! - A mount can be found damaged ([`Mount::found_damage`], docs/OPENBSD_BUGS.md, row 1070):
//!   where the C's ffs and ext2fs panic over a disk that contradicts itself, the operation
//!   fails and the mount is read-only (`MNT_RDONLY`, which statfs(2) shows) until it is
//!   unmounted or updated; what it had changed until then is still written
//!   ([`Mount::takes_updates`]). So it is while a `mount -ur` ends the writes, after `mount(2)`
//!   has set the flag ([`Mount::set_ending_writes`]; row 1281).
//!
//! ## Redesign
//! - A mount is never freed (D-N5.2-2, the user's): `vfs_mount_alloc` takes a mount from the
//!   free list or allocates one (`malloc(M_MOUNT, M_WAITOK | M_ZERO)`, leaked: `MBox::leak`),
//!   and the release of its last reference (`mnt_refs`, a `hal::sync::refcnt::Refcnt`: the creator's,
//!   and one per `vfs_busy` while it waits) puts it on the free list instead of freeing it.
//!   So `&'static Mount<G>` is true for every holder (the vnodes' `v_mount`, the pager's
//!   mount identities, the `bsd` file systems) and a `vfs_busy` sleeper never wakes on a reused
//!   mount (the C's reason for the count). `vmstat -m`'s `M_MOUNT` row counts the mounts ever
//!   alive at once (a high-water mark) where the C's falls after an unmount.
//! - `mnt_op` and `mnt_vfc` are one link to the configuration entry ([`Mount::vfc`]; the
//!   operations are its `vfc_vfsops`, as the C copies them from it); `mnt_flag` is a Relaxed
//!   atomic (read unlocked by the file systems on every write, as the C reads it);
//!   `mnt_stat` a mutex at `IPL_NONE` ([`Mount::stat`], [`Mount::with_stat`]) beside the four
//!   I/O counters, atomics the buffer cache bumps without it (the C's unlocked `++`), merged
//!   into every copy of the statistics, and the words the file systems read on their I/O and
//!   lookup paths (`f_flags`, `f_bsize`, `f_iosize`, `f_fsid`, `f_owner`: `ufs_bmaparray`'s
//!   run, `ufs_lookup`'s block mask, the getattrs, `ufs_pathconf`, fusefs's access checks),
//!   Relaxed copies written with the statistics and
//!   read with no lock ([`Mount::iosize`] and its siblings), as the C reads `mnt_stat`: a
//!   copy of the whole structure under the mutex for one word would be an spl pair the C
//!   does not have on those paths; `mnt_lock` a [`SplitRwlock`] (`vfs_busy` and
//!   `vfs_unbusy` are separate calls, as the C's); the WITNESS-only flags
//!   (`RWL_IS_VNODE`, `VB_DUPOK`'s `RW_DUPOK`) are not configured.
//! - `mountlist` and the free mounts are `MountLists`, under a leaf mutex at `IPL_NONE` the C
//!   does not have (it covers the list with the kernel lock, whose witness the kernel cannot
//!   take per access; D-N5.2-13): mount, unmount and the walks take it around each step, never
//!   across a sleep; a walk reads the next element as the C's `TAILQ_FOREACH` does, the
//!   current mount kept by `vfs_busy`. A mount's vnode list (`mnt_vnodelist`) is a leaf mutex
//!   of the mount's too, taken by `insmntque` and the walks of
//!   [`super::subr::vfs_mount_foreach_vnode`].
//! - N5.5b0: `mnt_data` of a kernel file system is the mount's typed node slot
//!   ([`Mount::node`]: `ReadMostly<Option<AnyArc>>`, the vnode's `v_data` slot's type): the
//!   file system hangs its counted per-mount structure there where the C sets `mnt_data`
//!   ([`Mount::set_node`], an erased `hal::mem::malloc::MArc`), takes it back where the C clears
//!   it ([`Mount::take_node`], the unmount, after `vflush`) and reaches it by naming its type
//!   ([`Mount::node_arc`]: a counted handle, held across the sleeps the operation makes, the
//!   C's `VFSTOUFS(mp)` made a count). The raw `data` word stays for the file systems still in
//!   `bsd` (docs/SCAFFOLDING.md). The NFS server's export list (`um_export`, `pm_export`,
//!   `im_export` of the C's structures) is the mount's own member, [`Mount::export`] (N6.7b0;
//!   N5.5b0 to N6.7a it was `bsd`'s, the glue's member `g`).

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use hal::cpu::intr::IPL_NONE;
use hal::ds::link::Link;
use hal::ds::list::{List, ListEntry};
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::refcnt::Refcnt;
use hal::sync::rwlock::{RW_NOSLEEP, RW_READ, RW_WRITE, SplitRwlock};
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::fs::mount::{
    Fsid, MFSNAMELEN, MNAMELEN, MNT_RDONLY, MNT_UNMOUNT, Statfs, VB_NOWAIT, VB_READ, VB_WAIT,
    VB_WRITE,
};

use super::export::Netexport;
use super::vnode::Vnode;
use super::vops::Vfs;
use crate::assert::{kassert, kpanic};
use crate::proc::ProcGlue;

/// `M_MOUNT`: the malloc type of `struct mount` (`<sys/malloc.h>`).
pub use sysdefs::base::malloc::M_MOUNT;

/// `struct vfsconf`: filesystem configuration information. One of these exists for each
/// type of filesystem supported by the kernel (`vfsconflist[]`, `bsd`'s `vfs_init.rs`).
pub struct Vfsconf<G: ProcGlue> {
    /// `vfc_vfsops`: filesystem operations vector.
    pub vfc_vfsops: &'static dyn Vfs<G>,
    /// `vfc_name`: filesystem type name.
    pub vfc_name: [u8; MFSNAMELEN],
    /// `vfc_typenum`: historic filesystem type number.
    pub vfc_typenum: i32,
    /// `vfc_refcount`: number mounted of this type.
    pub vfc_refcount: AtomicU32,
    /// `vfc_flags`: permanent flags.
    pub vfc_flags: i32,
    /// `vfc_datasize`: size of data args.
    pub vfc_datasize: usize,
}

impl<G: ProcGlue> Vfsconf<G> {
    /// A configuration entry: `{ &ops, name, typenum, 0, flags, datasize }`.
    pub const fn new(
        vfsops: &'static dyn Vfs<G>,
        name: &[u8],
        typenum: i32,
        flags: i32,
        datasize: usize,
    ) -> Self {
        let mut vfc_name = [0u8; MFSNAMELEN];
        let mut i = 0;
        while i < name.len() && i < MFSNAMELEN - 1 {
            vfc_name[i] = name[i];
            i += 1;
        }
        Self {
            vfc_vfsops: vfsops,
            vfc_name,
            vfc_typenum: typenum,
            vfc_refcount: AtomicU32::new(0),
            vfc_flags: flags,
            vfc_datasize: datasize,
        }
    }

    /// `vfc_name` without the NUL padding.
    pub fn name(&self) -> &[u8] {
        let len = self
            .vfc_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(MFSNAMELEN);
        &self.vfc_name[..len]
    }
}

/// `mnt_vnodelist`'s adapter: a mount's vnodes, through `v_mntvnodes`.
pub struct ByMntvnodes<G: ProcGlue>(core::marker::PhantomData<G>);

impl<G: ProcGlue> hal::ds::list::ListAdapter for ByMntvnodes<G> {
    type Elem = Vnode<G>;
    fn entry(e: &Vnode<G>) -> &ListEntry<Vnode<G>> {
        &e.mntvnodes
    }
}

/// `mnt_list`'s adapter: `mountlist`, or the free mounts.
pub struct ByMntList<G: ProcGlue>(core::marker::PhantomData<G>);

impl<G: ProcGlue> hal::ds::list::ListAdapter for ByMntList<G> {
    type Elem = Mount<G>;
    fn entry(e: &Mount<G>) -> &ListEntry<Mount<G>> {
        &e.list
    }
}

/// `mnt_dounmount`'s adapter: `dounmount`'s stack of the mounts to unmount after one.
pub struct ByDounmount<G: ProcGlue>(core::marker::PhantomData<G>);

impl<G: ProcGlue> hal::ds::list::ListAdapter for ByDounmount<G> {
    type Elem = Mount<G>;
    fn entry(e: &Mount<G>) -> &ListEntry<Mount<G>> {
        &e.dounmount
    }
}

/// The index of each I/O counter in [`Mount`]'s `io`.
const IO_SYNCWRITES: usize = 0;
const IO_SYNCREADS: usize = 1;
const IO_ASYNCWRITES: usize = 2;
const IO_ASYNCREADS: usize = 3;

/// `struct mount`: structure per mounted file system. Each mounted file system has an
/// array of operations and an instance record.
pub struct Mount<G: ProcGlue> {
    /// `mnt_list`: mount list (or the free mounts).
    pub(super) list: ListEntry<Mount<G>>,
    /// Whether the mount is on `mountlist` (`list` is on the free list otherwise, or none).
    pub(super) listed: AtomicBool,
    /// `mnt_dounmount`: unmount work queue.
    pub dounmount: ListEntry<Mount<G>>,
    /// `mnt_vfc` (and `mnt_op`, its `vfc_vfsops`): configuration info.
    vfc: Link<Vfsconf<G>>,
    /// `mnt_vnodecovered`: vnode we mounted on.
    vnodecovered: Link<Vnode<G>>,
    /// `mnt_syncer`: syncer vnode.
    syncer: Link<Vnode<G>>,
    /// `mnt_vnodelist`: list of vnodes this mount.
    pub(super) vnodelist: Mutexed<List<ByMntvnodes<G>>>,
    /// `mnt_lock`: mount structure lock (`vfs_busy`).
    lock: SplitRwlock,
    /// The rename lock ([`vfs_rename_enter`]): written only, held by a rename that moves a
    /// directory to another one, while the file system's tree may not change shape.
    rename: SplitRwlock,
    /// `mnt_refs`: the references that keep the mount off the free list.
    refs: Refcnt,
    /// `mnt_flag`: flags.
    flag: AtomicI32,
    /// Whether the file system contradicted itself while it was writable, so that it takes no
    /// more changes ([`Mount::found_damage`]).
    damaged: AtomicBool,
    /// Whether the console was told of its damage.
    told_damage: AtomicBool,
    /// Whether a `mount -ur` is writing what there is ([`Mount::set_ending_writes`]).
    ending_writes: AtomicBool,
    /// `mnt_stat`: cache of filesystem stats (but the four I/O counters).
    stat: Mutexed<Statfs>,
    /// `mnt_stat.f_syncwrites`, `f_syncreads`, `f_asyncwrites`, `f_asyncreads`.
    io: [AtomicU64; 4],
    /// `mnt_stat.f_flags`, `f_bsize`, `f_iosize`, `f_fsid.val[0]`, `f_fsid.val[1]`,
    /// `f_owner`, as the statistics last left them (written under their lock, read without
    /// it).
    words: [AtomicU32; 6],
    /// `mnt_data`: private data, as the C's word (the file systems still in `bsd`).
    data: AtomicPtr<c_void>,
    /// `mnt_data` of a kernel file system: its per-mount structure, counted and typed (an
    /// erased `MArc`; the module's redesign).
    node: ReadMostly<Option<AnyArc>>,
    /// The NFS server's export list of the mount (`um_export`, `pm_export`, `im_export` of
    /// the C's UFS, msdosfs and cd9660 structures, the mount's own here).
    export: Netexport,
}

impl<G: ProcGlue> Mount<G> {
    /// A zeroed mount, as `malloc(M_ZERO)` returns it.
    fn new() -> Self {
        Self {
            list: ListEntry::new(),
            listed: AtomicBool::new(false),
            dounmount: ListEntry::new(),
            vfc: Link::new(),
            vnodecovered: Link::new(),
            syncer: Link::new(),
            vnodelist: Mutexed::new(IPL_NONE, List::new()),
            lock: SplitRwlock::new("vfslock"),
            rename: SplitRwlock::new("vfsren"),
            refs: Refcnt::new(),
            flag: AtomicI32::new(0),
            damaged: AtomicBool::new(false),
            told_damage: AtomicBool::new(false),
            ending_writes: AtomicBool::new(false),
            stat: Mutexed::new(IPL_NONE, Statfs::new()),
            io: [const { AtomicU64::new(0) }; 4],
            words: [const { AtomicU32::new(0) }; 6],
            data: AtomicPtr::new(ptr::null_mut()),
            node: ReadMostly::new(None),
            export: Netexport::new(),
        }
    }

    /// A mount outside `vfs_mount_alloc`, for a test double (`bsd`'s file systems' unit tests
    /// build one by hand), of the type `vfc` when given; on no list, not busy.
    #[cfg(any(test, feature = "doubles"))]
    pub fn new_unpooled(vfc: Option<&'static Vfsconf<G>>) -> Self {
        let mp = Self::new();
        mp.vfc.set(vfc);
        mp
    }

    /// `mp->mnt_vfc`, which every mount out of `vfs_mount_alloc` has.
    #[inline]
    pub fn vfc(&self) -> &'static Vfsconf<G> {
        match self.vfc.get() {
            Some(vfc) => vfc,
            None => kpanic(format_args!("mount {self:p}: no mnt_vfc")),
        }
    }

    /// `mp->mnt_op`: the type's operations (`mnt_vfc->vfc_vfsops`).
    #[inline]
    pub fn op(&self) -> &'static dyn Vfs<G> {
        self.vfc().vfc_vfsops
    }

    /// The mount's export list (`struct netexport`, `kernel::fs::export`): what its file
    /// system's `vfs_export` updates and its `vfs_checkexp` reads.
    #[inline]
    pub fn export(&self) -> &Netexport {
        &self.export
    }

    /// `mp->mnt_flag`.
    #[inline]
    pub fn flag(&self) -> i32 {
        self.flag.load(Ordering::Relaxed)
    }

    /// `mp->mnt_flag = f`.
    #[inline]
    pub fn set_flag(&self, f: i32) {
        self.flag.store(f, Ordering::Relaxed);
    }

    /// `mp->mnt_flag |= f`.
    #[inline]
    pub fn flag_set(&self, f: i32) {
        self.flag.fetch_or(f, Ordering::Relaxed);
    }

    /// `mp->mnt_flag &= ~f`.
    #[inline]
    pub fn flag_clr(&self, f: i32) {
        self.flag.fetch_and(!f, Ordering::Relaxed);
    }

    /// What is on the disk contradicts itself (docs/OPENBSD_BUGS.md, row 1070): from now on the
    /// file system is read-only to all that would change it, and keeps what was changed until
    /// now moving to the disk ([`Mount::takes_updates`]), until it is unmounted or `mount -u`
    /// settles it ([`Mount::damage_settled`]). `writable` is whether the file system still
    /// writes, which one that a `mount -ur` is about to make read-only does. Whether the console
    /// is to be told: each time that a writable file system ends so, and once of one that was
    /// mounted read-only.
    pub fn found_damage(&self, writable: bool) -> bool {
        let told = self.told_damage.swap(true, Ordering::Relaxed);
        if !writable {
            return !told;
        }
        let first = !self.damaged.swap(true, Ordering::Relaxed);
        self.flag_set(MNT_RDONLY);
        first
    }

    /// Whether [`Mount::found_damage`] made the mount read-only.
    #[inline]
    pub fn is_damaged(&self) -> bool {
        self.damaged.load(Ordering::Relaxed)
    }

    /// Whether what is in core still goes to the disk: always but on a file system mounted
    /// read-only, on which nothing was changed. One found damaged has what it changed before.
    #[inline]
    pub fn takes_updates(&self) -> bool {
        self.flag() & MNT_RDONLY == 0 || self.is_damaged() || self.ending_writes()
    }

    /// Whether a `mount -ur` is writing what there is before the file system is read-only
    /// ([`super::subr::vfs_end_writes`]).
    fn ending_writes(&self) -> bool {
        self.ending_writes.load(Ordering::Relaxed)
    }

    /// Such a `mount -ur` begins, or is over.
    pub(super) fn set_ending_writes(&self, on: bool) {
        self.ending_writes.store(on, Ordering::Relaxed);
    }

    /// `mount -u` made the damaged file system one mounted read-only, or, by force, one mounted
    /// read-write.
    pub(super) fn damage_settled(&self) {
        self.damaged.store(false, Ordering::Relaxed);
    }

    /// `mp->mnt_flag = f`, the flags of before an update that failed: a file system found
    /// damaged stays read-only.
    pub(super) fn restore_flag(&self, f: i32) {
        self.set_flag(f);
        if self.is_damaged() {
            self.flag_set(MNT_RDONLY);
        }
    }

    /// `mp->mnt_vnodecovered`.
    pub fn vnodecovered(&self) -> Option<&'static Vnode<G>> {
        self.vnodecovered.get()
    }

    /// `mp->mnt_vnodecovered = vp`.
    pub fn set_vnodecovered(&self, vp: Option<&'static Vnode<G>>) {
        self.vnodecovered.set(vp);
    }

    /// `mp->mnt_syncer`.
    pub fn syncer(&self) -> Option<&'static Vnode<G>> {
        self.syncer.get()
    }

    /// `mp->mnt_syncer = vp`.
    pub fn set_syncer(&self, vp: Option<&'static Vnode<G>>) {
        self.syncer.set(vp);
    }

    /// `mp->mnt_data`.
    #[inline]
    pub fn data(&self) -> *mut c_void {
        self.data.load(Ordering::Relaxed)
    }

    /// `mp->mnt_data = p`.
    #[inline]
    pub fn set_data(&self, p: *mut c_void) {
        self.data.store(p, Ordering::Relaxed);
    }

    /// `mp->mnt_data = node` of a kernel file system (its `mountfs`): `panic(9)` over a node
    /// there already (the C fills `mnt_data` of a mount fresh from `vfs_mount_alloc`).
    pub fn set_node(&self, node: AnyArc) {
        if self.node.replace(Some(node)).is_some() {
            kpanic(format_args!("mount {self:p}: mnt_data over mnt_data"));
        }
    }

    /// `mp->mnt_data = NULL` of a kernel file system (its unmount, after `vflush`, and its
    /// `mountfs`'s error path): the structure's handle, which the caller drops (the last one
    /// frees the structure).
    pub fn take_node(&self) -> Option<AnyArc> {
        self.node.replace(None)
    }

    /// Whether a kernel file system's structure is in the slot.
    pub fn has_node(&self) -> bool {
        self.node.read().is_some()
    }

    /// `(T *)mp->mnt_data` held: a counted handle to the structure when it is a `T` (an
    /// `MArc<T>`'s), `None` otherwise (none, or another file system's). The handle may be
    /// held across sleeps; the slot is read once, its count raised before the read ends.
    #[inline]
    pub fn node_arc<T: Send + Sync + 'static>(&self) -> Option<MArc<T>> {
        let node = self.node.read().as_ref().cloned()?;
        node.downcast_arc::<T>()
    }

    /// A copy of `mp->mnt_stat`.
    pub fn stat(&self) -> Statfs {
        let mut sp = *self.stat.lock();
        self.merge_io(&mut sp);
        sp
    }

    /// `f(&mp->mnt_stat)` under the statistics' lock (the I/O counters as they are now, read
    /// only: the buffer cache keeps them). `f` must not sleep.
    pub fn with_stat<R>(&self, f: impl FnOnce(&mut Statfs) -> R) -> R {
        let mut g = self.stat.lock();
        self.merge_io(&mut g);
        let r = f(&mut g);
        self.copy_words(&g);
        r
    }

    /// The unlocked copies of the words of `sp` ([`Mount::iosize`] and its siblings).
    fn copy_words(&self, sp: &Statfs) {
        #[allow(clippy::cast_sign_loss, reason = "the fsid's bits, as stored")]
        let v = [
            sp.f_flags,
            sp.f_bsize,
            sp.f_iosize,
            sp.f_fsid.val[0] as u32,
            sp.f_fsid.val[1] as u32,
            sp.f_owner,
        ];
        for (w, x) in self.words.iter().zip(v) {
            w.store(x, Ordering::Relaxed);
        }
    }

    /// `mp->mnt_stat.f_flags`, read with no lock (as the C reads it).
    #[inline]
    pub fn stat_flags(&self) -> u32 {
        self.words[0].load(Ordering::Relaxed)
    }

    /// `mp->mnt_stat.f_bsize`, read with no lock (as the C reads it).
    #[inline]
    pub fn bsize(&self) -> u32 {
        self.words[1].load(Ordering::Relaxed)
    }

    /// `mp->mnt_stat.f_iosize`, read with no lock (as the C reads it: `ufs_bmaparray`'s run,
    /// `ufs_lookup`'s block mask).
    #[inline]
    pub fn iosize(&self) -> u32 {
        self.words[2].load(Ordering::Relaxed)
    }

    /// `mp->mnt_stat.f_fsid`, read with no lock (as the C reads it).
    #[inline]
    pub fn fsid(&self) -> Fsid {
        #[allow(clippy::cast_possible_wrap, reason = "the fsid's bits, as stored")]
        Fsid {
            val: [
                self.words[3].load(Ordering::Relaxed) as i32,
                self.words[4].load(Ordering::Relaxed) as i32,
            ],
        }
    }

    /// `mp->mnt_stat.f_owner`, read with no lock (as the C reads it: fusefs's access checks).
    #[inline]
    pub fn owner(&self) -> sysdefs::base::types::Uid {
        self.words[5].load(Ordering::Relaxed)
    }

    /// The four I/O counters into `sp`.
    fn merge_io(&self, sp: &mut Statfs) {
        sp.f_syncwrites = self.io[IO_SYNCWRITES].load(Ordering::Relaxed);
        sp.f_syncreads = self.io[IO_SYNCREADS].load(Ordering::Relaxed);
        sp.f_asyncwrites = self.io[IO_ASYNCWRITES].load(Ordering::Relaxed);
        sp.f_asyncreads = self.io[IO_ASYNCREADS].load(Ordering::Relaxed);
    }

    /// `mp->mnt_stat.f_{sync,async}{reads,writes}++` (the buffer cache's statistics).
    #[inline]
    pub fn count_io(&self, write: bool, async_: bool) {
        let i = match (write, async_) {
            (true, false) => IO_SYNCWRITES,
            (false, false) => IO_SYNCREADS,
            (true, true) => IO_ASYNCWRITES,
            (false, true) => IO_ASYNCREADS,
        };
        self.io[i].fetch_add(1, Ordering::Relaxed);
    }

    /// `mp->mnt_stat.f_mntonname` and its length.
    pub fn mntonname(&self) -> ([u8; MNAMELEN], usize) {
        let name = self.stat.lock().f_mntonname;
        let len = name.iter().position(|&c| c == 0).unwrap_or(MNAMELEN);
        (name, len)
    }

    /// `rw_status(&mp->mnt_lock)` (`vfs_isbusy`'s and `vfs_stall`'s questions).
    pub fn lock_status(&self) -> i32 {
        self.lock.status()
    }

    /// The mount's address as a number (messages, identities).
    pub fn addr(&self) -> usize {
        ptr::from_ref(self).addr()
    }

    /// Whether the mount is on `mountlist`.
    pub fn is_listed(&self) -> bool {
        self.listed.load(Ordering::Relaxed)
    }

    /// `TAILQ_FOREACH(vp, &mp->mnt_vnodelist, v_mntvnodes)`: the mount's vnodes, the first
    /// read under the list's lock, each next one read before a vnode is handed out (unlocked,
    /// as the C reads it), so the walker may move the vnode it has. A walker that sleeps
    /// restarts when the vnode it is at left the mount (`vp.mount() != mp`), as the C's
    /// `goto loop`s do.
    pub fn vnodes(&self) -> MntVnodes<G> {
        MntVnodes {
            next: self.vnodelist.lock().first(),
        }
    }

    /// `TAILQ_EMPTY(&mp->mnt_vnodelist)`.
    pub fn vnodelist_is_empty(&self) -> bool {
        self.vnodelist.lock().is_empty()
    }
}

/// The walk of [`Mount::vnodes`].
pub struct MntVnodes<G: ProcGlue> {
    next: Option<&'static Vnode<G>>,
}

impl<G: ProcGlue> Iterator for MntVnodes<G> {
    type Item = &'static Vnode<G>;

    fn next(&mut self) -> Option<&'static Vnode<G>> {
        let vp = self.next?;
        self.next = List::<ByMntvnodes<G>>::next(vp);
        Some(vp)
    }
}

/// `mountlist` and the free mounts (D-N5.2-2), under the subsystem's leaf mutex
/// ([`super::subr::VfsTables`]'s `mounts`).
pub struct MountLists<G: ProcGlue> {
    /// `mountlist`: mounted filesystem list.
    pub all: List<ByMntList<G>>,
    /// The mounts whose last reference went, for `vfs_mount_alloc` to reuse.
    pub(super) free: List<ByMntList<G>>,
}

impl<G: ProcGlue> MountLists<G> {
    /// Both lists empty.
    pub const fn new() -> Self {
        Self {
            all: List::new(),
            free: List::new(),
        }
    }
}

impl<G: ProcGlue> Default for MountLists<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// The mount lists of `G`'s subsystem.
fn mounts<G: ProcGlue>() -> &'static Mutexed<MountLists<G>> {
    &super::subr::vfs::<G>().mounts
}

/// Allocate a mount point. The returned mount point is marked as busy.
pub fn vfs_mount_alloc<G: ProcGlue>(
    vp: Option<&'static Vnode<G>>,
    vfsp: &'static Vfsconf<G>,
) -> &'static Mount<G> {
    let reused = mounts::<G>().lock().free.pop_head();
    let mp: &'static Mount<G> = match reused {
        Some(mp) => {
            mp.reset();
            mp
        }
        // The C's `M_ZERO`: `MBox::new` writes the zeroed mount whole, so the flag would only
        // add a memset.
        None => match MBox::new(M_MOUNT, M_WAITOK, Mount::new()) {
            Some(b) => MBox::leak(b),
            None => kpanic(format_args!("vfs_mount_alloc: out of memory")),
        },
    };
    let _ = vfs_busy(mp, VB_READ | VB_NOWAIT);

    mp.vnodecovered.set(vp);

    vfsp.vfc_refcount.fetch_add(1, Ordering::SeqCst);
    mp.vfc.set(Some(vfsp));
    mp.flag.store(vfsp.vfc_flags, Ordering::Relaxed);
    let name = vfsp.name();
    mp.with_stat(|sp| sp.f_fstypename[..name.len()].copy_from_slice(name));

    mp
}

impl<G: ProcGlue> Mount<G> {
    /// A recycled mount made as `malloc(M_ZERO)` leaves a new one (it is on no list, its
    /// last reference gone: no one else reaches it), but for the export list, which the file
    /// systems that use it clear where they start (the UFS-like mountfs's `malloc(M_ZERO)`,
    /// `Netexport::clear`), and the typed slot, which must be empty already.
    fn reset(&self) {
        self.listed.store(false, Ordering::Relaxed);
        self.vfc.set(None);
        self.vnodecovered.set(None);
        self.syncer.set(None);
        if !self.vnodelist.lock().is_empty() {
            kpanic(format_args!(
                "vfs_mount_alloc: reused mount {self:p} has vnodes"
            ));
        }
        if self.lock.status() != 0 || self.rename.status() != 0 {
            kpanic(format_args!(
                "vfs_mount_alloc: reused mount {self:p} is busy"
            ));
        }
        self.refs.init();
        self.flag.store(0, Ordering::Relaxed);
        self.damaged.store(false, Ordering::Relaxed);
        self.told_damage.store(false, Ordering::Relaxed);
        *self.stat.lock() = Statfs::new();
        for c in &self.io {
            c.store(0, Ordering::Relaxed);
        }
        for w in &self.words {
            w.store(0, Ordering::Relaxed);
        }
        self.data.store(ptr::null_mut(), Ordering::Relaxed);
        if self.has_node() {
            kpanic(format_args!(
                "vfs_mount_alloc: reused mount {self:p} has mnt_data"
            ));
        }
    }
}

/// `vfs_mount_take(mp)`: another reference to `mp`.
pub fn vfs_mount_take<G: ProcGlue>(mp: &'static Mount<G>) -> &'static Mount<G> {
    mp.refs.take();
    mp
}

/// `vfs_mount_rele(mp)`: drops a reference; the last one puts the mount on the free list
/// (the C frees it).
pub(crate) fn vfs_mount_rele<G: ProcGlue>(mp: &'static Mount<G>) {
    if mp.refs.rele() {
        mounts::<G>().lock().free.insert_tail(mp);
    }
}

/// Release a mount point. Its callers unbusy it first (`dounmount`, the mount calls' and the
/// mountroots' error paths, as the C's): a mount goes back to the free list unbusied, for
/// `vfs_mount_alloc` to hand out again (D-N5.2-2).
pub fn vfs_mount_free<G: ProcGlue>(mp: &'static Mount<G>) {
    kassert!(!vfs_isbusy(mp));
    mp.flag_set(MNT_UNMOUNT);
    mp.vfc().vfc_refcount.fetch_sub(1, Ordering::SeqCst);
    vfs_mount_rele(mp);
}

/// Mark a mount point as busy. Used to synchronize access and to delay unmounting.
///
/// Default behaviour is to attempt getting a READ lock and in case of an ongoing unmount, to
/// wait for it to finish and then return failure.
pub fn vfs_busy<G: ProcGlue>(mp: &'static Mount<G>, flags: i32) -> Result<(), Errno> {
    let mut rwflags = if flags & VB_WRITE != 0 {
        RW_WRITE
    } else {
        RW_READ
    };
    if flags & VB_WAIT == 0 {
        rwflags |= RW_NOSLEEP;
    }
    // WITNESS: VB_DUPOK -> RW_DUPOK, not configured.

    vfs_mount_take(mp);
    let error = if mp.lock.enter(rwflags).is_err() {
        Err(Errno::EBUSY)
    } else if mp.flag() & MNT_UNMOUNT != 0 {
        mp.lock.exit();
        Err(Errno::EBUSY)
    } else {
        Ok(())
    };
    vfs_mount_rele(mp);

    error
}

/// Free a busy file system.
pub fn vfs_unbusy<G: ProcGlue>(mp: &Mount<G>) {
    mp.lock.exit();
}

/// `vfs_isbusy(mp)`: whether the mount is busied.
pub fn vfs_isbusy<G: ProcGlue>(mp: &Mount<G>) -> bool {
    mp.lock.status() != 0
}

/// A mount's rename lock, held; its drop leaves the lock and gives the mount's reference
/// back.
#[must_use = "the lock is left when the guard is dropped"]
pub(crate) struct RenameGuard<G: ProcGlue> {
    mp: &'static Mount<G>,
}

impl<G: ProcGlue> Drop for RenameGuard<G> {
    fn drop(&mut self) {
        self.mp.rename.exit();
        vfs_mount_rele(self.mp);
    }
}

/// Takes `mp`'s rename lock: until the guard is dropped no other rename of the file system
/// moves a directory to another one, so what an ancestor check (`ufs_checkpath` and its
/// likes) found stays true until the entry is written.
///
/// The lock is above every vnode's: it is taken with none held, and by nothing but rename.
/// `unlock` leaves the ones the caller still holds. It runs after the mount's reference is
/// taken, since a vnode that is not locked may leave its mount (a forced unmount), and before
/// the sleep.
pub(crate) fn vfs_rename_enter<G: ProcGlue>(
    mp: &'static Mount<G>,
    unlock: impl FnOnce(),
) -> RenameGuard<G> {
    vfs_mount_take(mp);
    unlock();
    if let Err(error) = mp.rename.enter(RW_WRITE) {
        // Neither RW_NOSLEEP nor RW_INTR: rw_enter(9) sleeps until it has the lock.
        kpanic(format_args!("vfs_rename_enter: error {error:?}"));
    }
    RenameGuard { mp }
}

/// Whether a rename holds `mp`'s rename lock (the renames' tests).
#[cfg(test)]
pub(crate) fn vfs_rename_busy<G: ProcGlue>(mp: &Mount<G>) -> bool {
    mp.rename.status() != 0
}

/// `TAILQ_INSERT_TAIL(&mountlist, mp, mnt_list)`: a new mount joins the list.
pub fn mountlist_insert_tail<G: ProcGlue>(mp: &'static Mount<G>) {
    let g = mounts::<G>().lock();
    g.all.insert_tail(mp);
    mp.listed.store(true, Ordering::Relaxed);
}

/// `TAILQ_INSERT_HEAD(&mountlist, mp, mnt_list)`: the root mount, first.
pub fn mountlist_insert_head<G: ProcGlue>(mp: &'static Mount<G>) {
    let g = mounts::<G>().lock();
    g.all.insert_head(mp);
    mp.listed.store(true, Ordering::Relaxed);
}

/// `TAILQ_REMOVE(&mountlist, mp, mnt_list)`: an unmounted (or failed) mount leaves the list.
pub fn mountlist_remove<G: ProcGlue>(mp: &'static Mount<G>) {
    let g = mounts::<G>().lock();
    g.all.remove(mp);
    mp.listed.store(false, Ordering::Relaxed);
}

/// `TAILQ_EMPTY(&mountlist)`.
pub fn mountlist_is_empty<G: ProcGlue>() -> bool {
    mounts::<G>().lock().all.is_empty()
}

/// Whether some CPU holds `mountlist`'s mutex, which every step to a first mount takes: a
/// debugger, whose CPUs are stopped, would wait for it for ever.
pub fn mountlist_is_locked<G: ProcGlue>() -> bool {
    mounts::<G>().is_locked()
}

/// The first mount of `mountlist` (`TAILQ_FIRST`), the last with `rev` (`TAILQ_LAST`).
pub fn mountlist_first<G: ProcGlue>(rev: bool) -> Option<&'static Mount<G>> {
    let g = mounts::<G>().lock();
    if rev { g.all.last() } else { g.all.first() }
}

/// The mount after `mp` on `mountlist` (`TAILQ_NEXT`, `TAILQ_PREV` with `rev`): read as the
/// C reads it, unlocked, while the walker keeps `mp` on the list (`vfs_busy`); `None` when
/// `mp` left it meanwhile.
pub fn mountlist_next<G: ProcGlue>(mp: &'static Mount<G>, rev: bool) -> Option<&'static Mount<G>> {
    if !mp.is_listed() {
        return None;
    }
    if rev {
        List::<ByMntList<G>>::prev(mp)
    } else {
        List::<ByMntList<G>>::next(mp)
    }
}

/// Where a [`MountIter`] stands.
enum MountWalk<G: ProcGlue> {
    /// Nothing handed out yet.
    Start,
    /// The mount handed out last.
    At(&'static Mount<G>),
    /// The walk is over.
    Done,
}

/// A walk of `mountlist` (`TAILQ_FOREACH`, `TAILQ_FOREACH_REVERSE` with `rev`): the next mount
/// is read when it is asked for, after the walker's body, from the mount handed out last, as
/// the C reads `TAILQ_NEXT(mp)` at the end of each pass while the walker kept `mp` on the list
/// (`vfs_busy`); a mount the body removed from the list is still passed (the walk goes on from
/// the mount the walker holds). A mount that itself left the list ends the walk, where the C
/// would follow a stale link. O(1) a step, as the C's.
pub struct MountIter<G: ProcGlue> {
    at: MountWalk<G>,
    rev: bool,
}

impl<G: ProcGlue> Iterator for MountIter<G> {
    type Item = &'static Mount<G>;

    fn next(&mut self) -> Option<&'static Mount<G>> {
        let next = match self.at {
            MountWalk::Start => mountlist_first(self.rev),
            MountWalk::At(mp) => mountlist_next(mp, self.rev),
            MountWalk::Done => None,
        };
        self.at = match next {
            Some(mp) => MountWalk::At(mp),
            None => MountWalk::Done,
        };
        next
    }
}

/// `TAILQ_FOREACH(mp, &mountlist, mnt_list)` (`TAILQ_FOREACH_REVERSE` with `rev`).
pub fn mountlist<G: ProcGlue>(rev: bool) -> MountIter<G> {
    MountIter {
        at: MountWalk::Start,
        rev,
    }
}

/// A walk of `mountlist` (`TAILQ_FOREACH_SAFE`, `TAILQ_FOREACH_REVERSE_SAFE` with `rev`): the
/// successor is read before a mount is handed out, so the walker may remove the mount it holds
/// (`vfs_unmountall`'s `dounmount`). A successor that left the list by the time it is reached
/// ends the walk ([`mountlist_safe`]), or restarts it from the head past the mounts the walker
/// already handled ([`mountlist_safe_restart`]). O(1) a step, as the C's; a restart walks the
/// handled mounts again once, O(n), and happens only when an unmount races the walker.
pub struct MountIterSafe<G: ProcGlue> {
    next: Option<&'static Mount<G>>,
    rev: bool,
    /// `(mask, done)`: on a restart, a mount whose `flag() & mask == done` was handled.
    restart: Option<(i32, i32)>,
}

impl<G: ProcGlue> Iterator for MountIterSafe<G> {
    type Item = &'static Mount<G>;

    fn next(&mut self) -> Option<&'static Mount<G>> {
        let mut mp = self.next?;
        if !mp.is_listed() {
            let Some((mask, done)) = self.restart else {
                self.next = None;
                return None;
            };
            // The successor left the list while the last body slept (an unmount): start again
            // from the head, past the mounts already handled.
            let mut at = mountlist_first::<G>(self.rev);
            while let Some(m) = at
                && m.flag() & mask == done
            {
                at = mountlist_next(m, self.rev);
            }
            let Some(m) = at else {
                self.next = None;
                return None;
            };
            mp = m;
        }
        self.next = mountlist_next(mp, self.rev);
        Some(mp)
    }
}

/// `TAILQ_FOREACH_SAFE(mp, &mountlist, mnt_list, nmp)` (`TAILQ_FOREACH_REVERSE_SAFE` with
/// `rev`).
pub fn mountlist_safe<G: ProcGlue>(rev: bool) -> MountIterSafe<G> {
    MountIterSafe {
        next: mountlist_first(rev),
        rev,
        restart: None,
    }
}

/// [`mountlist_safe`] for a walker whose body may sleep while another thread unmounts the
/// successor (`vfs_stall`'s `vfs_busy` and `VFS_SYNC`): an unlisted successor restarts the walk
/// from the head, skipping the mounts whose `flag() & mask == done` (the ones the body already
/// handled and marked), so every mount still listed is handed out once. The C follows the
/// unmounted mount's stale `TAILQ_NEXT` there (vfs_subr.c:1720).
pub fn mountlist_safe_restart<G: ProcGlue>(rev: bool, mask: i32, done: i32) -> MountIterSafe<G> {
    MountIterSafe {
        next: mountlist_first(rev),
        rev,
        restart: Some((mask, done)),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::vec::Vec;

    use sysdefs::fs::mount::MNT_STALLED;

    use super::*;
    use crate::fs::testfs::TestGlue;

    /// `M_MOUNT` is the C's malloc type, so `vmstat -m` counts a `struct mount` under
    /// "mount", not under "rtable" (5 is `M_RTABLE`; the kernel's value was 5 from N5 to
    /// this fix).
    #[test]
    #[ignore = "reads reference/openbsd-src (just test-ref)"]
    fn m_mount_is_the_c_s_type() {
        let defs = crate::reftest::defines("sys/sys/malloc.h");
        let _ = crate::reftest::assert_defines!(defs; M_MOUNT);
    }

    /// `vfs_stall`'s walk (D-N5.3-7): a successor that leaves the list while the body runs
    /// (an unmount while `vfs_busy` slept) restarts the walk past the mounts the body marked,
    /// so every mount still listed is visited once, the current one leaving the list too; the
    /// plain safe walk ends at the unlisted successor.
    #[test]
    fn a_restarting_safe_walk_survives_an_unlisted_successor() {
        let _g = crate::fs::testfs::setup();
        let mk = || -> &'static Mount<TestGlue> {
            let mp: &'static Mount<TestGlue> = Box::leak(Box::new(Mount::new_unpooled(None)));
            mountlist_insert_tail(mp);
            mp
        };
        let (a, b, c, d) = (mk(), mk(), mk(), mk());
        let mut seen = Vec::new();
        for mp in mountlist_safe_restart::<TestGlue>(false, MNT_STALLED, MNT_STALLED) {
            seen.push(mp.addr());
            mp.flag_set(MNT_STALLED);
            if core::ptr::eq(mp, a) {
                // b, the successor already read, is unmounted meanwhile
                mountlist_remove(b);
            }
            if core::ptr::eq(mp, c) {
                // the current mount leaves the list
                mountlist_remove(c);
            }
        }
        assert_eq!(seen, [a.addr(), c.addr(), d.addr()]);
        // The resume pass (done = 0): the mounts it cleared are skipped on a restart.
        let e = mk();
        e.flag_set(MNT_STALLED);
        let mut seen = Vec::new();
        for mp in mountlist_safe_restart::<TestGlue>(false, MNT_STALLED, 0) {
            seen.push(mp.addr());
            mp.flag_clr(MNT_STALLED);
            if core::ptr::eq(mp, a) {
                mountlist_remove(d);
            }
        }
        assert_eq!(seen, [a.addr(), e.addr()], "d left, a was resumed already");
        // The plain safe walk ends there.
        let f = mk();
        let mut seen = Vec::new();
        for mp in mountlist_safe::<TestGlue>(false) {
            seen.push(mp.addr());
            if core::ptr::eq(mp, a) {
                mountlist_remove(e);
            }
        }
        assert_eq!(seen, [a.addr()], "f not reached");
        assert!(f.is_listed());
    }

    #[test]
    fn the_four_io_counters_land_in_every_copy_of_the_statistics() {
        let mp: Mount<crate::fs::testfs::TestGlue> = Mount::new();
        mp.count_io(false, false);
        mp.count_io(false, false);
        mp.count_io(true, false);
        mp.count_io(false, true);
        mp.count_io(true, true);
        mp.count_io(true, true);
        mp.count_io(true, true);
        let sp = mp.stat();
        assert_eq!(sp.f_syncreads, 2);
        assert_eq!(sp.f_syncwrites, 1);
        assert_eq!(sp.f_asyncreads, 1);
        assert_eq!(sp.f_asyncwrites, 3);
        let w = mp.with_stat(|sp| {
            sp.f_bsize = 512;
            sp.f_asyncwrites
        });
        assert_eq!(w, 3);
        assert_eq!(mp.stat().f_bsize, 512);
    }

    #[test]
    fn the_words_the_file_systems_read_follow_the_statistics() {
        let mp: Mount<crate::fs::testfs::TestGlue> = Mount::new();
        assert_eq!((mp.iosize(), mp.bsize(), mp.stat_flags()), (0, 0, 0));
        mp.with_stat(|sp| {
            sp.f_iosize = 16384;
            sp.f_bsize = 2048;
            sp.f_flags = 0x1001;
            sp.f_fsid.val = [-7, 42];
        });
        assert_eq!(mp.iosize(), 16384);
        assert_eq!(mp.bsize(), 2048);
        assert_eq!(mp.stat_flags(), 0x1001);
        assert_eq!(mp.fsid().val, [-7, 42]);
        mp.with_stat(|sp| sp.f_owner = 1000);
        assert_eq!(mp.owner(), 1000);
        // The copy of the whole structure agrees with the words.
        let sp = mp.stat();
        assert_eq!((sp.f_iosize, sp.f_bsize, sp.f_flags), (16384, 2048, 0x1001));
        assert_eq!(sp.f_fsid.val, mp.fsid().val);
        // A recycled mount starts from zero, as a new one.
        mp.reset();
        assert_eq!((mp.iosize(), mp.bsize(), mp.stat_flags()), (0, 0, 0));
        assert_eq!(mp.fsid().val, [0, 0]);
        assert_eq!(mp.owner(), 0);
    }

    /// Three mounts on the test system's list, in order.
    fn three_mounts() -> [&'static Mount<TestGlue>; 3] {
        core::array::from_fn(|_| {
            let mp = vfs_mount_alloc(None, &crate::fs::testfs::TEST_CONF[0]);
            vfs_unbusy(mp);
            mountlist_insert_tail(mp);
            mp
        })
    }

    fn addrs(mps: &[&'static Mount<TestGlue>]) -> std::vec::Vec<usize> {
        mps.iter().map(|mp| mp.addr()).collect()
    }

    #[test]
    fn a_walk_reads_the_next_mount_after_the_body() {
        let _g = crate::fs::testfs::setup();
        let m = three_mounts();

        // The successor removed during the body: the walk goes on from the mount it holds
        // and still reaches the one after (the C reads TAILQ_NEXT after the body).
        let mut seen = std::vec::Vec::new();
        for mp in mountlist::<TestGlue>(false) {
            seen.push(mp);
            if core::ptr::eq(mp, m[0]) {
                mountlist_remove(m[1]);
            }
        }
        assert_eq!(addrs(&seen), addrs(&[m[0], m[2]]));

        // The same backwards: m0, m2, m1 now; m2 removed while m1 is in hand.
        mountlist_insert_tail(m[1]);
        let mut seen = std::vec::Vec::new();
        for mp in mountlist::<TestGlue>(true) {
            seen.push(mp);
            if core::ptr::eq(mp, m[1]) {
                mountlist_remove(m[2]);
            }
        }
        assert_eq!(addrs(&seen), addrs(&[m[1], m[0]]));

        // A mount inserted after the one in hand is seen, as the C sees it.
        let mut seen = std::vec::Vec::new();
        for mp in mountlist::<TestGlue>(false) {
            seen.push(mp);
            if core::ptr::eq(mp, m[1]) {
                mountlist_insert_tail(m[2]);
            }
        }
        assert_eq!(addrs(&seen), addrs(&[m[0], m[1], m[2]]));

        // The mount in hand leaving the list ends the walk, where the C would follow a stale
        // link.
        let mut seen = std::vec::Vec::new();
        for mp in mountlist::<TestGlue>(false) {
            seen.push(mp);
            if core::ptr::eq(mp, m[0]) {
                mountlist_remove(m[0]);
            }
        }
        assert_eq!(addrs(&seen), addrs(&[m[0]]));
    }

    #[test]
    fn the_safe_walk_lets_the_body_remove_the_mount_it_holds() {
        let _g = crate::fs::testfs::setup();
        let m = three_mounts();

        // vfs_unmountall's shape: every mount removed as it is handed out, backwards.
        let mut seen = std::vec::Vec::new();
        for mp in mountlist_safe::<TestGlue>(true) {
            seen.push(mp);
            mountlist_remove(mp);
        }
        assert_eq!(addrs(&seen), addrs(&[m[2], m[1], m[0]]));
        assert!(mountlist_is_empty::<TestGlue>());

        // A successor read ahead that leaves the list ends the walk.
        for mp in m {
            mountlist_insert_tail(mp);
        }
        let mut seen = std::vec::Vec::new();
        for mp in mountlist_safe::<TestGlue>(false) {
            seen.push(mp);
            if core::ptr::eq(mp, m[0]) {
                mountlist_remove(m[1]);
            }
        }
        assert_eq!(addrs(&seen), addrs(&[m[0]]));
    }

    #[test]
    fn a_vfsconf_name_drops_its_padding() {
        let c: Vfsconf<crate::fs::testfs::TestGlue> =
            Vfsconf::new(&crate::fs::testfs::TEST_VFS, b"testfs", 99, 0, 0);
        assert_eq!(c.name(), b"testfs");
        assert_eq!(c.vfc_typenum, 99);
    }

    /// The rename lock: the caller's vnode locks are left before it is taken, the mount keeps
    /// a reference while it is held, and the guard's drop undoes both.
    #[test]
    fn the_rename_lock_is_taken_after_the_vnodes_are_unlocked() {
        let _g = crate::fs::testfs::setup();
        let mp = vfs_mount_alloc::<TestGlue>(None, &crate::fs::testfs::TEST_CONF[0]);
        vfs_unbusy(mp);
        let mut unlocked = false;
        let guard = vfs_rename_enter(mp, || {
            assert_eq!(mp.rename.status(), 0, "not taken yet");
            unlocked = true;
        });
        assert!(unlocked);
        assert_eq!(mp.rename.status(), RW_WRITE);
        assert!(!vfs_isbusy(mp), "it is not vfs_busy's lock");
        // Unmounted by force meanwhile: the reference keeps the mount off the free list.
        vfs_mount_free(mp);
        assert!(mounts::<TestGlue>().lock().free.is_empty());
        drop(guard);
        assert_eq!(mp.rename.status(), 0);
        assert!(!mounts::<TestGlue>().lock().free.is_empty());
        // And the next one is free to take it.
        let again = vfs_mount_alloc::<TestGlue>(None, &crate::fs::testfs::TEST_CONF[0]);
        assert!(ptr::eq(again, mp), "the mount is handed out again");
        drop(vfs_rename_enter(again, || ()));
        assert_eq!(again.rename.status(), 0);
    }

    /// A per-mount structure whose drop is counted.
    struct Ump {
        v: u32,
        drops: std::sync::Arc<AtomicU32>,
    }

    impl Drop for Ump {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The mount's typed slot (N5.5b0): `mnt_data` set by the mount, a counted handle lent by
    /// naming its type, taken back by the unmount; the structure freed by its last handle,
    /// whoever holds it.
    #[test]
    fn the_node_slot_lends_counted_handles_of_its_type() {
        let _g = crate::fs::testfs::setup();
        let mp: &'static Mount<TestGlue> = Box::leak(Box::new(Mount::new_unpooled(None)));
        assert!(!mp.has_node());
        assert!(mp.node_arc::<Ump>().is_none(), "an empty slot");
        let drops = std::sync::Arc::new(AtomicU32::new(0));
        let ump = MArc::new(
            M_MOUNT,
            M_WAITOK,
            Ump {
                v: 7,
                drops: std::sync::Arc::clone(&drops),
            },
        )
        .unwrap();
        mp.set_node(MArc::erase(ump));
        assert!(mp.has_node());
        let held = mp.node_arc::<Ump>().unwrap();
        assert_eq!(held.v, 7);
        assert!(mp.node_arc::<u32>().is_none(), "another type is refused");
        assert!(mp.has_node(), "and the slot keeps its own");
        // The unmount takes the mount's handle; a holder's keeps the structure.
        drop(mp.take_node());
        assert!(!mp.has_node() && mp.take_node().is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(held.v, 7);
        drop(held);
        assert_eq!(drops.load(Ordering::Relaxed), 1, "the last handle frees it");
    }

    /// `vfs_mount_alloc` reuses a free mount only with an empty slot: one left full (an
    /// unmount that did not take its structure back) is a panic, never a structure handed to
    /// the next file system.
    #[test]
    #[should_panic(expected = "has mnt_data")]
    fn a_reused_mount_with_a_full_slot_is_a_panic() {
        let _g = crate::fs::testfs::setup();
        let mp: &'static Mount<TestGlue> = Box::leak(Box::new(Mount::new_unpooled(None)));
        mp.set_node(MArc::erase(MArc::new(M_MOUNT, M_WAITOK, 3u64).unwrap()));
        mp.reset();
    }

    #[test]
    #[should_panic(expected = "mnt_data over mnt_data")]
    fn a_second_node_in_the_slot_is_a_panic() {
        let _g = crate::fs::testfs::setup();
        let mp: &'static Mount<TestGlue> = Box::leak(Box::new(Mount::new_unpooled(None)));
        mp.set_node(MArc::erase(MArc::new(M_MOUNT, M_WAITOK, 1u64).unwrap()));
        mp.set_node(MArc::erase(MArc::new(M_MOUNT, M_WAITOK, 2u64).unwrap()));
    }
}
/* </TESTS> */

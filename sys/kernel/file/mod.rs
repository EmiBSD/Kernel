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
 *	@(#)file.h	8.2 (Berkeley) 8/20/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/file.h>`: the open file, `struct file`, its operations vector, the `DTYPE_*` types,
//! the `FIF_*` internal flags and the reference macros `FREF`/`FRELE`.
//!
//! Upstream: sys/sys/file.h @ 3ce1f3f79392
//! LZ: sys/sys/file.rs@3c62ede68802
//!
//! A [`File`] is an item of the pool `filepl`, held by counted handles ([`FileRef`]): every
//! descriptor slot holding it, every thread using it (`fd_getfile`'s reference), every knote
//! on it and every message carrying it in flight holds one, and the handle count is the C's
//! `f_count`. The last [`FileRef::frele`] calls the file's close (`fdrop`) and frees the item.
//! What the file is (`f_ops`, `f_data`, `f_type`) is installed once, between `fnew` and the
//! file's first `fdinsert` ([`File::install`]); a file that was never installed (an open that
//! failed) is freed without a close, as the C's `if (fp->f_ops)`.
//!
//! A file points at one of four objects ([`FileData`]: a vnode, a socket, a pipe, a kqueue)
//! and holds the operations on it as `&'static dyn` [`FileOps`]: `vnops`, `socketops`,
//! `pipeops` and `kqueueops` are statics of the modules whose files they are
//! (`fs::vnops`, `net::file`, [`pipe`], [`event`]).
//!
//! ## Deviations
//! - `f_data` is the glue's value ([`FileGlue::Data`], which is [`FileData`] but in the tests)
//!   and `f_ops` a `&'static dyn FileOps`, two words where the C has one, both written once
//!   ([`File::install`]); the C writes them as plain members. `kinfo_file` prints the
//!   object's address ([`FileData::addr`]) and the operations' address as before: each table
//!   is a `static` of a size, so that no two share an address.
//! - `f_count` is the handle count ([`FileRef::count`]): the slots, the holders, the knotes
//!   and the messages in flight (parked references, [`FileRef::forget`]).
//! - `f_mtx` holds the counters it guards ([`FileStats`]); `f_offset` is an atomic beside
//!   them, written under `f_mtx` as the C writes it ([`File::set_offset`],
//!   [`File::advance_offset`]) and read without it ([`File::offset`], `foffset`): the C's
//!   reads under the vnode lock alone (`vn_read`, `vn_write`, `vn_seek`'s `SEEK_CUR`) take no
//!   `f_mtx` section, and `foffset`'s `f_mtx` (a 64-bit read that cannot tear) is the atomic
//!   load.
//!
//! ## Redesign
//! - LZ's `struct file` was a raw `file_pool` item handed out as `&'static File`, its
//!   `f_count` an `AtomicU32` that `FREF`/`FRELE` moved by hand, `fdrop` giving the item back
//!   with `pool_put` (a use after free one forgotten `FREF` away); `f_data` a
//!   `Cell<*mut c_void>` cast back by each object's accessor (`File::vnode`, `fp_socket`,
//!   `fp_kqueue`), and a pipe in a typed slot of its own beside it. Now the file is a
//!   `TypedPool` item behind [`FileRef`], a `PoolArc`: `FREF` is a clone, `FRELE` is
//!   [`FileRef::frele`] (`PoolArc::try_last`: the last one gets the item at count 0 and
//!   closes it, returning the close's error, which a `Drop` could not), and a handle dropped
//!   without one (`(void)FRELE(fp, NULL)`) closes it the same way with no thread, in
//!   `FileRef`'s own drop, before the value's: the close (the unlink from `filehead`, the
//!   object's `fo_close`) always runs on the item at count 0 and before the value is
//!   dropped, never inside it (review S2 of N4.3: a close inside `File`'s drop ran while
//!   `filehead`'s walkers could still reach the value). The item cannot be freed while a
//!   handle exists, and a handle cannot outlive the item. A holder that may be empty (a
//!   descriptor's slot, a knote's `kn_fp`, nfsd's `ns_fp`) is a [`FileSlot`], one word as the
//!   C's pointer.
//! - `f_data` is installed once with its type ([`Installed`]), so it is read by reference
//!   (no cast; the pipe needs no slot of its own) and a close sees the object by reference
//!   (`fo_close(fp, p)`), which drops with the item after `numfiles` falls.
//! - `filehead` is a `hal::ds::pinlist::PinList` under `fhdlk` ([`FileTables`]), the file's
//!   `f_list` a `PinEntry`: a file is unlinked by its close before its memory goes, checked.
//! - N9.7: `f_ops` was a reference to a type of the glue's, `bsd`'s `struct fileops` of
//!   function pointers with the glue's bodies; now a file holds the trait object itself, the
//!   four tables are the kernel's, and which table a file has is asked by its type
//!   ([`File::has_ops`]), where the C compares a function's address (pledge(2)'s
//!   `fo_ioctl == vn_ioctl`). `f_data`'s enum came here from `bsd` as [`FileData`], whose
//!   constructors pair each object with its operations.
//! - The descriptor in flight in a unix-domain message (a raw `struct file *` in an mbuf) is a
//!   parked reference ([`FileRef::forget`]/[`FileRef::adopt`]), counted by `f_count` as the
//!   C counts it, adopted once.

pub mod descrip;
pub mod event;
pub mod pipe;
pub mod select;
pub mod uio;

use core::any::Any;
use core::pin::Pin;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU32, Ordering};

use hal::ds::pinlist::{PinAdapter, PinEntry, PinList};
use hal::mem::pool::{Last, PoolArc, PoolHome, TypedPool};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Off;
use sysdefs::file::stat::Stat;

use crate::assert::kpanic;
use crate::file::descrip::Filedesc;
use crate::file::event::{Knote, KqRef};
use crate::file::pipe::PipeEnd;
use crate::file::uio::Uio;
use crate::fs::vnode::Vnode;
use crate::net::socket::SocketRef;
use crate::proc::cred::CredRef;
use crate::proc::{ProcGlue, Thread};

/// `DTYPE_VNODE`: file.
pub const DTYPE_VNODE: i32 = 1;
/// `DTYPE_SOCKET`: communications endpoint.
pub const DTYPE_SOCKET: i32 = 2;
/// `DTYPE_PIPE`: pipe.
pub const DTYPE_PIPE: i32 = 3;
/// `DTYPE_KQUEUE`: event queue.
pub const DTYPE_KQUEUE: i32 = 4;
/// `DTYPE_DMABUF`: DMA buffer (for DRM).
pub const DTYPE_DMABUF: i32 = 5;
/// `DTYPE_SYNC`: sync file (for DRM).
pub const DTYPE_SYNC: i32 = 6;
/// `DTYPE_VMM`: `vmm(4)` virtual machine.
pub const DTYPE_VMM: i32 = 7;

/// `FO_POSITION`: positioned read/write.
pub const FO_POSITION: i32 = 0x0000_0001;

/// `FIF_HASLOCK`: descriptor holds advisory lock.
pub const FIF_HASLOCK: u32 = 0x01;
/// `FIF_INSERTED`: present in `filehead`.
pub const FIF_INSERTED: u32 = 0x80;

/// `FDUP_MAX_COUNT`: the reference count past which a file is no longer duplicated (below
/// `hal`'s handle limit, so a duplication is refused before a clone could panic).
pub const FDUP_MAX_COUNT: u32 = u32::MAX - 2 * hal::cpu::MAXCPUS as u32;

/// `vfs_stalling`: whether `vfs_stall(9)` is stalling the file systems (non-zero), read by
/// every `FREF`, counted by `kernel::fs::subr::vfs_stall`; while it is, `FREF` waits on
/// `vfs_stall_lock` ([`vfs_stall_barrier`]).
pub static VFS_STALLING: AtomicU32 = AtomicU32::new(0);

/// `vfs_stall_barrier()` for a file's glue: one relaxed load, and a wait on `vfs_stall_lock`
/// while the file systems are stalled (`kernel::fs::subr::vfs_stall_barrier`, the glue's
/// processes' tables).
#[inline]
pub fn vfs_stall_barrier<G: FileGlue>() {
    crate::fs::subr::vfs_stall_barrier::<G::Proc>();
}

/// The owner of a record lock (`VOP_ADVLOCK`'s `id`): a descriptor table for the POSIX locks
/// of `fcntl(2)` and `closef`, a file for `flock(2)`'s; by address, as lockf compares them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOwner {
    /// A descriptor table (`struct filedesc *`).
    Table(usize),
    /// A file (`struct file *`).
    File(usize),
}

/// `maxusers 80` of `GENERIC`, and `NPROCESS` of it (`conf/param.c`).
const MAXUSERS: i32 = 80;
const NPROCESS: i32 = 30 + 16 * MAXUSERS;
/// `maxfiles`' value at boot (`conf/param.c`).
pub const MAXFILES_DEFAULT: i32 = 5 * (NPROCESS + MAXUSERS) + 80;
/// \[a\] `maxfiles`: the most files the system may have open (`kern.maxfiles`).
pub static MAXFILES: AtomicI32 = AtomicI32::new(MAXFILES_DEFAULT);
/// `numfiles`: actual number of open files (`kern.nfiles`).
pub static NUMFILES: AtomicI32 = AtomicI32::new(0);

/// `f_data`: the object a file is open on. Its constructors give the operations of such a file
/// with it, so that no file has another kind's.
pub enum FileData<P: ProcGlue> {
    /// `DTYPE_VNODE`: the vnode the file holds a use count on.
    Vnode(&'static Vnode<P>),
    /// `DTYPE_SOCKET`: the socket, counted (its last reference goes with the file's).
    Socket(SocketRef<P>),
    /// `DTYPE_PIPE`: the pipe this file reads (and whose peer it writes).
    Pipe(PipeEnd<P>),
    /// `DTYPE_KQUEUE`: the kqueue, a counted reference that the file drops with its last
    /// reference (`kqueue_close` terminates the queue first).
    Kqueue(KqRef<P>),
    /// A file with no object (the console file of init, `kernel::dev::consfile`).
    None,
}

/// A file with no object.
impl<P: ProcGlue> Default for FileData<P> {
    fn default() -> Self {
        Self::None
    }
}

/// `f_ops` and `f_data` of a file of `P`'s processes.
type OpsAndData<P> = (&'static dyn FileOps<<P as ProcGlue>::FileGlue>, FileData<P>);

impl<P: ProcGlue> FileData<P> {
    /// `vnops` and `vp`: the use count that the open took is the file's.
    pub fn vnode_file(vp: &'static Vnode<P>) -> OpsAndData<P> {
        (&crate::fs::vnops::VNOPS, Self::Vnode(vp))
    }

    /// `socketops` and `so`: the reference is the file's.
    pub fn socket_file(so: SocketRef<P>) -> OpsAndData<P> {
        (&crate::net::file::SOCKETOPS, Self::Socket(so))
    }

    /// `pipeops` and the pipe `end`.
    pub fn pipe_file(end: PipeEnd<P>) -> OpsAndData<P> {
        (&pipe::PIPEOPS, Self::Pipe(end))
    }

    /// `kqueueops` and `kq`.
    pub fn kqueue_file(kq: KqRef<P>) -> OpsAndData<P> {
        (&event::KQUEUEOPS, Self::Kqueue(kq))
    }

    /// `(struct vnode *)fp->f_data` of a vnode's file.
    pub fn vnode(&self) -> Option<&'static Vnode<P>> {
        match self {
            Self::Vnode(vp) => Some(vp),
            _ => None,
        }
    }

    /// `(struct socket *)fp->f_data` of a socket's file.
    pub fn socket(&self) -> Option<&SocketRef<P>> {
        match self {
            Self::Socket(so) => Some(so),
            _ => None,
        }
    }

    /// `(struct pipe *)fp->f_data` of a pipe's file.
    pub fn pipe(&self) -> Option<&PipeEnd<P>> {
        match self {
            Self::Pipe(end) => Some(end),
            _ => None,
        }
    }

    /// `(struct kqueue *)fp->f_data` of a kqueue's file.
    pub fn kqueue(&self) -> Option<&KqRef<P>> {
        match self {
            Self::Kqueue(kq) => Some(kq),
            _ => None,
        }
    }

    /// The object's address, as `kinfo_file.f_data` prints it; 0 without one.
    pub fn addr(&self) -> usize {
        match self {
            Self::Vnode(vp) => core::ptr::from_ref::<Vnode<P>>(vp).addr(),
            Self::Socket(so) => PoolArc::as_ptr(so).addr(),
            Self::Pipe(end) => end.pair().kinfo(end.dir()).addr,
            Self::Kqueue(kq) => kq.addr(),
            Self::None => 0,
        }
    }
}

/// What a file is, written once by [`File::install`]: its operations and its object.
pub struct Installed<G: FileGlue> {
    /// `f_ops`.
    pub ops: &'static dyn FileOps<G>,
    /// `f_data`.
    pub data: G::Data,
}

/// \[f\] The counters `f_mtx` guards (`f_offset`, written under it, is [`File::offset`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStats {
    /// `f_rxfer`: total number of read transfers.
    pub f_rxfer: u64,
    /// `f_wxfer`: total number of write transfers.
    pub f_wxfer: u64,
    /// `f_seek`: total independent seek operations.
    pub f_seek: u64,
    /// `f_rbytes`: total bytes read.
    pub f_rbytes: u64,
    /// `f_wbytes`: total bytes written.
    pub f_wbytes: u64,
}

/// `struct file`: an open file. Locks: \[I\] immutable after creation, \[F\] `fhdlk`, \[a\]
/// atomic operations, \[f\] `f_mtx` ([`File::stats`]), \[v\] vnode lock.
pub struct File<G: FileGlue> {
    /// \[F\] `f_list`: list of active files (`filehead`).
    pub f_list: PinEntry<File<G>>,
    home: PoolHome<File<G>>,
    /// \[a\] `f_flag`: see `fcntl.h` (`FREAD`, `FWRITE`, `FNONBLOCK`, ...).
    pub f_flag: AtomicU32,
    /// \[a\] `f_iflags`: internal flags (`FIF_*`).
    pub f_iflags: AtomicU32,
    /// \[I\] `f_type`: descriptor type (`DTYPE_*`), 0 until installed.
    f_type: AtomicI32,
    /// \[I\] `f_cred`: the opener's credentials (`fnew`'s `crhold`), dropped with the item.
    cred: CredRef,
    /// \[I\] `f_ops`, `f_data`: set once between `fnew` and the first `fdinsert`.
    installed: OnceStatic<Installed<G>>,
    /// \[f,v\] `f_offset`: written with `f_mtx` held, read without it.
    f_offset: AtomicI64,
    /// `f_mtx` and the counters it guards.
    stats: Mutexed<FileStats>,
}

hal::pool_home!(impl[G: FileGlue] File<G>, home);

impl<G: FileGlue> File<G> {
    /// `fnew`'s new file: no type yet, the given credentials.
    fn new(cred: CredRef) -> Self {
        Self {
            f_list: PinEntry::new(),
            home: PoolHome::new(),
            f_flag: AtomicU32::new(0),
            f_iflags: AtomicU32::new(0),
            f_type: AtomicI32::new(0),
            cred,
            installed: OnceStatic::new(),
            f_offset: AtomicI64::new(0),
            // We need to block interrupts as long as `f_mtx` is being taken with and without
            // the kernel lock.
            stats: Mutexed::new(hal::cpu::intr::mpfloor(), FileStats::default()),
        }
    }

    /// `fp->f_flag` as the `int` the `fcntl.h` constants are.
    pub fn flag(&self) -> i32 {
        self.f_flag.load(Ordering::Relaxed) as i32
    }

    /// `fp->f_count` read through the file itself, with no reference taken: the references
    /// alive now (a snapshot), 0 once the last is gone. For a holder that names the file
    /// without a reference and must not take one (`unp_gc`, under a lock the file's last
    /// close would take again).
    pub fn f_count(&self) -> u32 {
        PoolArc::count_of(self) as u32
    }

    /// `fp->f_type` (0 before [`File::install`]).
    pub fn f_type(&self) -> i32 {
        self.f_type.load(Ordering::Relaxed)
    }

    /// `fp->f_cred`.
    pub fn cred(&self) -> &CredRef {
        &self.cred
    }

    /// Installs what the file is: `f_type`, `f_ops` and `f_data`, once, before the file is
    /// inserted in a table. A second installation is `panic(9)`.
    pub fn install(&self, ty: i32, ops: &'static dyn FileOps<G>, data: G::Data) {
        if self.installed.set(Installed { ops, data }).is_err() {
            kpanic(format_args!("file {:#x}: installed twice", self.addr()));
        }
        self.f_type.store(ty, Ordering::Release);
    }

    /// What [`File::install`] installed, `None` before.
    pub fn installed(&self) -> Option<&Installed<G>> {
        self.installed.get()
    }

    /// `fp->f_ops`, which every installed file has.
    pub fn ops(&self) -> &'static dyn FileOps<G> {
        match self.installed.get() {
            Some(i) => i.ops,
            None => kpanic(format_args!("file {:#x}: no f_ops", self.addr())),
        }
    }

    /// Whether the file's operations are `O`'s (the C's `fp->f_ops == &xxops`, and
    /// `fp->f_ops->fo_x == xx` of a function that is in one table alone): by their type, so an
    /// address shared or copied never answers for another. `false` before [`File::install`].
    pub fn has_ops<O: FileOps<G>>(&self) -> bool {
        self.installed.get().is_some_and(|i| {
            let ops: &dyn Any = i.ops;
            ops.is::<O>()
        })
    }

    /// `fp->f_data`, `None` before [`File::install`].
    pub fn data(&self) -> Option<&G::Data> {
        self.installed.get().map(|i| &i.data)
    }

    /// `f_mtx` held, and the counters it guards.
    pub fn stats(&self) -> MutexedGuard<'_, FileStats> {
        self.stats.lock()
    }

    /// `fp->f_offset`, read without `f_mtx` (one atomic load: the C's reads under the vnode
    /// lock, and `foffset`'s).
    pub fn offset(&self) -> Off {
        self.f_offset.load(Ordering::Relaxed)
    }

    /// `fp->f_offset = off` under `f_mtx` (`vn_seek`, `vn_write`'s append, `getdents`).
    pub fn set_offset(&self, off: Off) {
        let _f_mtx = self.stats.lock();
        self.f_offset.store(off, Ordering::Relaxed);
    }

    /// `fp->f_offset += n` under `f_mtx` (`vn_read`, `vn_write`): the writers are serialised
    /// by the mutex, so the load and the store are one update.
    pub fn advance_offset(&self, n: Off) {
        let _f_mtx = self.stats.lock();
        let off = self.f_offset.load(Ordering::Relaxed);
        self.f_offset.store(off.wrapping_add(n), Ordering::Relaxed);
    }

    /// The file's address (`kinfo_file.f_fileaddr`, `flock(2)`'s lock owner).
    pub fn addr(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    /// `fdrop`'s work, on the item at count 0 ([`fdrop`] alone calls it, once per item):
    /// unlink from `filehead`, `fo_close` of an installed file, `numfiles--`. The item itself
    /// goes back after, credentials and object with it (`crfree`, the object's drop).
    fn close(&self, p: Option<&Thread<G::Proc>>) -> Result<(), Errno> {
        let t = G::tables();
        if self.f_iflags.load(Ordering::Acquire) & FIF_INSERTED != 0 {
            let mut g = t.fhdlk.lock();
            t.filehead.remove(&mut g, self);
        }
        let error = match self.installed.get() {
            Some(i) => i.ops.close(self, p),
            None => Ok(()),
        };
        t.numfiles.fetch_sub(1, Ordering::AcqRel);
        error
    }
}

/// A counted reference to an open file (`struct file *` with a reference: `f_count`). Its
/// handle is `None` only inside an empty [`FileSlot`] and between a release and the end of
/// the reference's own drop; no `FileRef` a caller holds is ever empty.
pub struct FileRef<G: FileGlue>(Option<PoolArc<File<G>>>);

impl<G: FileGlue> FileRef<G> {
    /// The handle: present in every `FileRef` but an empty slot's (see the type).
    fn arc(&self) -> &PoolArc<File<G>> {
        match &self.0 {
            Some(a) => a,
            None => kpanic(format_args!("FileRef: an empty reference read")),
        }
    }

    /// `FREF(fp)`: one more reference, after `vfs_stall_barrier()`.
    #[must_use]
    pub fn fref(&self) -> Self {
        vfs_stall_barrier::<G>();
        self.clone()
    }

    /// `FRELE(fp, p)`: gives the reference back; the last one closes the file (`fdrop`) and
    /// returns the close's error.
    pub fn frele(mut self, p: Option<&Thread<G::Proc>>) -> Result<(), Errno> {
        match self.0.take().and_then(PoolArc::try_last) {
            Some(last) => fdrop(last, p),
            None => Ok(()),
        }
    }

    /// `fp->f_count`: the references alive now (slots, holders, knotes, messages in flight).
    pub fn count(&self) -> u32 {
        PoolArc::count(self.arc()) as u32
    }

    /// The file's address (`kinfo_file.f_fileaddr`).
    pub fn addr(&self) -> usize {
        self.arc().addr()
    }

    /// Whether two references name the same file.
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        PoolArc::ptr_eq(a.arc(), b.arc())
    }

    /// The file, pinned (for `filehead`).
    pub fn as_pin(&self) -> Pin<&File<G>> {
        self.arc().as_pin()
    }

    /// Gives the reference up as a word in legacy memory (a descriptor in flight in a
    /// message, `unp_internalize`'s `FREF`): still counted, taken back by one
    /// [`FileRef::adopt`].
    pub fn forget(mut self) {
        if let Some(a) = self.0.take() {
            PoolArc::forget(a);
        }
    }

    /// The reference a [`FileRef::forget`] parked on `fp` (a message received or discarded).
    /// `None` when none is parked: a word adopted twice.
    pub fn adopt(fp: &File<G>) -> Option<Self> {
        PoolArc::adopt(fp).map(|a| Self(Some(a)))
    }

    /// One more reference to a file a list lends (`fd_iterfile`'s CAS from a non-zero
    /// count): `None` for a file whose last reference is gone, its close under way.
    pub fn try_from_ref(fp: &File<G>) -> Option<Self> {
        PoolArc::try_from_ref(fp).map(|a| Self(Some(a)))
    }
}

impl<G: FileGlue> Drop for FileRef<G> {
    /// A reference dropped without [`FileRef::frele`] (the C's `(void)FRELE(fp, NULL)`:
    /// `unp_discard`, a knote's, a table freed with its slots): the last one closes the file
    /// with no thread (`fdrop`), its error dropped as the C drops it.
    #[inline(always)]
    fn drop(&mut self) {
        // An empty reference (every empty slot of a table being dropped) is a load and a
        // compare inline, no call.
        if self.0.is_some() {
            drop_slow(self);
        }
    }
}

/// A held reference's drop, out of line: the decrement, and the close when it was the last.
#[inline(never)]
fn drop_slow<G: FileGlue>(r: &mut FileRef<G>) {
    if let Some(last) = r.0.take().and_then(PoolArc::try_last) {
        let _ = fdrop(last, None);
    }
}

impl<G: FileGlue> Clone for FileRef<G> {
    /// One more reference without `vfs_stall_barrier()` (a knote's slot read, a table's copy
    /// of a reference the caller holds).
    fn clone(&self) -> Self {
        Self(Some(self.arc().clone()))
    }
}

impl<G: FileGlue> core::ops::Deref for FileRef<G> {
    type Target = File<G>;

    fn deref(&self) -> &File<G> {
        self.arc()
    }
}

/// A holder of at most one reference to an open file, one word as the C's `struct file *`
/// (`fd_ofiles[fd]`, a knote's `kn_fp`, nfsd's `ns_fp`): empty, or a [`FileRef`] whose drop
/// closes the file when it is the last. `Option<FileRef>` is two words (the reference's
/// own handle is optional), which would grow `fdescpl`, the knotes and `nfssvc_sock`.
pub struct FileSlot<G: FileGlue>(FileRef<G>);

impl<G: FileGlue> FileSlot<G> {
    /// An empty slot (the C's NULL).
    pub const fn new() -> Self {
        Self(FileRef(None))
    }

    /// A slot holding `fp`, or empty.
    pub fn with(fp: Option<FileRef<G>>) -> Self {
        fp.map_or_else(Self::new, Self)
    }

    /// The reference held, if any.
    pub fn get(&self) -> Option<&FileRef<G>> {
        self.0.0.is_some().then_some(&self.0)
    }

    /// Whether the slot holds a file.
    pub fn is_some(&self) -> bool {
        self.0.0.is_some()
    }

    /// Whether the slot is empty.
    pub fn is_none(&self) -> bool {
        self.0.0.is_none()
    }

    /// The reference held, the slot left empty.
    pub fn take(&mut self) -> Option<FileRef<G>> {
        let fp = core::mem::replace(&mut self.0, FileRef(None));
        fp.0.is_some().then_some(fp)
    }

    /// `fp` put in a slot known to be empty (`fdinsert`, a placed or duplicated descriptor,
    /// `fdcopy`'s new table): no old reference to drop, so no close can run here (under
    /// `fd_fplock`); an occupied slot stops the kernel, the C's `KASSERT(fd_ofiles[fd] ==
    /// NULL)` made unconditional.
    pub fn fill(&mut self, fp: FileRef<G>) {
        if self.is_some() {
            kpanic(format_args!("FileSlot::fill: the slot holds a file"));
        }
        // The old value is empty, as checked: its drop is the inline compare alone.
        drop(core::mem::replace(&mut self.0, fp));
    }

    /// `fp` put in the slot; the reference it held before, if any.
    pub fn replace(&mut self, fp: FileRef<G>) -> Option<FileRef<G>> {
        let old = core::mem::replace(&mut self.0, fp);
        old.0.is_some().then_some(old)
    }

    /// `fp` (or nothing) put in the slot; the reference it held before, if any.
    pub fn set(&mut self, fp: Option<FileRef<G>>) -> Option<FileRef<G>> {
        match fp {
            Some(fp) => self.replace(fp),
            None => self.take(),
        }
    }
}

impl<G: FileGlue> Default for FileSlot<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// The open files of one glue (the C's globals of `kern_descrip.c`): `filehead` under
/// `fhdlk`, the pools and `numfiles`.
pub struct FileTables<G: FileGlue> {
    /// `fhdlk`: protects `filehead`. Interrupts are blocked as long as it is held, with and
    /// without the kernel lock (`IPL_MPFLOOR`).
    pub fhdlk: Mutexed<()>,
    /// `filehead`: head of list of open files.
    pub filehead: PinList<G::FileList>,
    /// `file_pool`, `filepl` (recorded: `fd_iterfile` and the messages count a lent file
    /// again).
    pub filepl: TypedPool<File<G>>,
    /// `fdesc_pool`, `fdescpl`.
    pub fdescpl: TypedPool<Filedesc<G>>,
    /// `numfiles` ([`NUMFILES`]; a test's tables count in their own).
    pub numfiles: &'static AtomicI32,
}

impl<G: FileGlue> FileTables<G> {
    /// Empty tables whose `fhdlk` is at `ipl` (`IPL_MPFLOOR`), counting the open files in
    /// `numfiles`; `filedesc_init` makes the pools.
    pub const fn new(ipl: i32, numfiles: &'static AtomicI32) -> Self {
        Self {
            fhdlk: Mutexed::new(ipl, ()),
            filehead: PinList::new(),
            filepl: TypedPool::new(),
            fdescpl: TypedPool::new(),
            numfiles,
        }
    }
}

/// `struct fileops`: the operations on a file of one kind. `read`, `write` and `close` may be
/// called without the kernel lock held. `Any`, so that [`File::has_ops`] can ask which kind.
pub trait FileOps<G: FileGlue>: Any + Sync {
    /// `fo_read(fp, uio, fflags)`.
    fn read(&self, fp: &File<G>, uio: &mut Uio<'_, G::Proc>, fflags: i32) -> Result<(), Errno>;
    /// `fo_write(fp, uio, fflags)`.
    fn write(&self, fp: &File<G>, uio: &mut Uio<'_, G::Proc>, fflags: i32) -> Result<(), Errno>;
    /// `fo_ioctl(fp, com, data, p)`: `data` is the kernel copy of the argument.
    fn ioctl(
        &self,
        fp: &File<G>,
        com: u64,
        data: &mut [u8],
        p: &Thread<G::Proc>,
    ) -> Result<(), Errno>;
    /// `fo_kqfilter(fp, kn)`: attaches the knote to the file's object.
    fn kqfilter(&self, fp: &File<G>, kn: &Knote<G::Proc>) -> Result<(), Errno>;
    /// `fo_stat(fp, ub, p)`.
    fn stat(&self, fp: &File<G>, st: &mut Stat, p: &Thread<G::Proc>) -> Result<(), Errno>;
    /// `fo_close(fp, p)`: `p` is `None` for a file closed with no thread (one that was in a
    /// message). It may sleep: no spin lock is held.
    fn close(&self, fp: &File<G>, p: Option<&Thread<G::Proc>>) -> Result<(), Errno>;
    /// `fo_seek(fp, offset, whence, p)`; the C's NULL is `ESPIPE`.
    fn seek(
        &self,
        _fp: &File<G>,
        _off: &mut Off,
        _whence: i32,
        _p: &Thread<G::Proc>,
    ) -> Result<(), Errno> {
        Err(Errno::ESPIPE)
    }
}

/// The `int` an `ioctl` argument holds, 0 for one shorter than an `int`.
pub(crate) fn int_arg(data: &[u8]) -> i32 {
    data.first_chunk::<4>()
        .map_or(0, |b| i32::from_ne_bytes(*b))
}

/// Stores an `int` into an `ioctl` argument.
pub(crate) fn set_int_arg(data: &mut [u8], v: i32) {
    if let Some(b) = data.first_chunk_mut::<4>() {
        *b = v.to_ne_bytes();
    }
}

/// What the descriptors need of the one instantiation of the kernel's types (decision 9): the
/// tables of the open files, the vnodes and the network, the object that a file holds with the
/// operations of each kind ([`FileData`] and its constructors but in the tests, whose doubles
/// hold more), the list links, and the calls that a test replaces. `bsd`'s instantiation
/// (`sys/kern/kern_descrip.rs`) is a bridge of `bridges.toml`.
pub trait FileGlue: Send + Sync + Sized + 'static {
    /// The threads whose tables these are.
    type Proc: ProcGlue<FileGlue = Self>;
    /// `f_data`: the object of a file (a vnode, a socket, a pipe, a kqueue).
    type Data: Send + Sync + 'static;
    /// `f_list`: `filehead`'s adapter ([`file_glue_links!`](crate::file_glue_links)).
    type FileList: PinAdapter<Elem = File<Self>>;
    /// `i_hash`: the inode hash's adapter ([`ufs_glue_links!`](crate::ufs_glue_links)).
    type InodeHash: PinAdapter<Elem = crate::fs::ufs::ufs::inode::Inode<Self::Proc>>;
    /// `dq_hash`: the dquot hash's adapter ([`ufs_glue_links!`](crate::ufs_glue_links)).
    type DqHash: hal::ds::list::ListAdapter<Elem = crate::fs::ufs::ufs::ufs_quota::Dquot<Self::Proc>>;
    /// `dq_freelist`: the dquot free list's adapter
    /// ([`ufs_glue_links!`](crate::ufs_glue_links)).
    type DqFree: hal::ds::list::ListAdapter<Elem = crate::fs::ufs::ufs::ufs_quota::Dquot<Self::Proc>>;

    /// The open files, `fhdlk` and the pools (one `static` of `bsd`'s).
    fn tables() -> &'static FileTables<Self>;
    /// [`MAXFILES`]; a hook so that a test has a limit of its own.
    fn maxfiles() -> i32 {
        MAXFILES.load(Ordering::Relaxed)
    }
    /// `tablefull(tab)`: the "table is full" message.
    fn tablefull(tab: &str);
    /// Whether a socket file's socket is a DNS one (`SS_DNS`: `ioctl(2)` refuses it).
    fn dns_socket(d: &Self::Data) -> bool;
    /// `kqueueops` and the object of a new kqueue file (`dokqueue`'s `f_ops`, `f_data`).
    fn kqueue_file(kq: KqRef<Self::Proc>) -> (&'static dyn FileOps<Self>, Self::Data);
    /// The kqueue a kqueue file's object is (`fp->f_data` of a `DTYPE_KQUEUE` file); `None`
    /// for another object.
    fn kqueue_of(d: &Self::Data) -> Option<&KqRef<Self::Proc>>;
    /// The vnode a `DTYPE_VNODE` file's object is (`(struct vnode *)fp->f_data`); `None` for
    /// another object (a socket, a pipe, a kqueue).
    fn vnode_of(d: &Self::Data) -> Option<&'static crate::fs::vnode::Vnode<Self::Proc>>;
    /// The vnode a `DTYPE_VNODE` file's object is (`(struct vnode *)fp->f_data`), as the
    /// pager and `mmap(2)` see it (`VnodeOps`); `None` for another object. The kernel's vnode
    /// ([`FileGlue::vnode_of`]); a test glue may answer with a pager double that is no vnode
    /// of the VFS (`kernel::testutil`'s `MemVnode`).
    fn vnode_ops(d: &Self::Data) -> Option<&'static dyn crate::vm::vnode::VnodeOps> {
        Self::vnode_of(d).map(|vp| vp as &'static dyn crate::vm::vnode::VnodeOps)
    }
    /// The pipe a `DTYPE_PIPE` file's object holds (`fp->f_data`, the pipe the file reads
    /// and whose peer it writes), for the pipe's filters (`kernel::file::pipe`'s `filt_pipe*`);
    /// `None` for another object.
    fn pipe_of(d: &Self::Data) -> Option<&crate::file::pipe::PipeEnd<Self::Proc>>;
    /// `vnops` and the object of a new vnode file (`doopenat`'s and `sys_fhopen`'s `f_ops`
    /// and `f_data`): the object is the vnode `vp`, whose use count the open took (`vn_open`)
    /// and the file's last close gives back (`vn_closefile`).
    fn vnode_file(
        vp: &'static crate::fs::vnode::Vnode<Self::Proc>,
    ) -> (&'static dyn FileOps<Self>, Self::Data);
    /// `pipeops` and the object of a new pipe file (`dopipe`'s `f_ops` and `f_data`): the
    /// object holds `end`, the file's pipe, which goes with the file's last reference
    /// (`pipe_close`'s `pipe_destroy`).
    fn pipe_file(
        end: crate::file::pipe::PipeEnd<Self::Proc>,
    ) -> (&'static dyn FileOps<Self>, Self::Data);
    /// `ptsignal(p, SIGPIPE, STHREAD)`.
    fn sigpipe(p: &Thread<Self::Proc>);
    /// `uiomove(buf, len, uio)` ([`uio::uiomove`]), as the kernel's objects call it: a hook only
    /// so that a test's glue can make a copy fail or wait where it chooses.
    fn uiomove(buf: &mut [u8], uio: &mut Uio<'_, Self::Proc>) -> Result<(), Errno> {
        uio::uiomove(buf, uio)
    }
    /// `uiomove(buf, len, uio)` of a read out of bytes no one writes meanwhile (a socket's
    /// receive buffer, whose clusters may be shared, so no `&mut` to them exists;
    /// [`uio::uiomove_out`]): a hook as [`FileGlue::uiomove`].
    fn uiomove_out(buf: &[u8], uio: &mut Uio<'_, Self::Proc>) -> Result<(), Errno> {
        uio::uiomove_out(buf, uio)
    }
    /// The network's tables of this glue's processes: the domains, the socket pools, the
    /// protocol timeouts (one `static` of `bsd`'s; D-N6.2-7).
    fn net() -> &'static crate::net::domain::NetTables<Self::Proc>;
    /// The socket a `DTYPE_SOCKET` file's object holds (`fp->f_data`); `None` for another
    /// object.
    fn socket_of(d: &Self::Data) -> Option<&crate::net::socket::SocketRef<Self::Proc>>;
    /// `socketops` and the object of a new socket file (`socket(2)`'s, `accept(2)`'s,
    /// `socketpair(2)`'s `f_ops` and `f_data`): the object holds `so`, the file's socket,
    /// whose last reference goes with the file's (after `soo_close`'s `soclose`).
    fn socket_file(
        so: crate::net::socket::SocketRef<Self::Proc>,
    ) -> (&'static dyn FileOps<Self>, Self::Data);
    /// The vnode and mount tables of this glue's processes (one `static` of `bsd`'s).
    fn vfs() -> &'static crate::fs::subr::VfsTables<Self::Proc>;
}

/// Declares the `filehead` adapter of the glue `$glue` (`hal::pin_adapter!` of `f_list`), in
/// the module that implements it: `kernel::file_glue_links!(BsdFileGlue);` then
/// `type FileList = FileListLink;` inside the `impl FileGlue`.
#[macro_export]
macro_rules! file_glue_links {
    ($glue:ty) => {
        hal::pin_adapter!(
            /// `f_list`: `filehead`.
            pub FileListLink: $crate::file::File<$glue>, f_list
        );
    };
}

/// Declares `InodeHashLink`, the inode hash's adapter (`i_hash`) for the inodes of the process
/// glue `$proc`, in the module that implements its file glue: `kernel::ufs_glue_links!(Procs);`
/// then `type InodeHash = InodeHashLink;`, `type DqHash = DqHashLink;` and `type DqFree =
/// DqFreeLink;` inside the `impl FileGlue`.
#[macro_export]
macro_rules! ufs_glue_links {
    ($proc:ty) => {
        hal::pin_adapter!(
            /// `i_hash`: the inode hash's chains.
            pub InodeHashLink: $crate::fs::ufs::ufs::inode::Inode<$proc>, i_hash
        );
        hal::list_adapter!(
            /// `dq_hash`: the dquot hash's chains.
            pub DqHashLink: $crate::fs::ufs::ufs::ufs_quota::Dquot<$proc>, dq_hash
        );
        hal::list_adapter!(
            /// `dq_freelist`: the dquot free list.
            pub DqFreeLink: $crate::fs::ufs::ufs::ufs_quota::Dquot<$proc>, dq_freelist
        );
    };
}

/// `fnew(p)`: a new open file with one reference and the thread's credentials, or `None` when
/// `maxfiles` is reached (`tablefull("file")`) or the pool cannot give an item.
pub fn fnew<P: ProcGlue<FileGlue = G>, G: FileGlue<Proc = P>>(p: &Thread<P>) -> Option<FileRef<G>> {
    let t = G::tables();
    let nfiles = t.numfiles.fetch_add(1, Ordering::AcqRel) + 1;
    if nfiles > G::maxfiles() {
        t.numfiles.fetch_sub(1, Ordering::AcqRel);
        G::tablefull("file");
        return None;
    }
    let cred = p.cred_ref();
    if let Some(fp) = t
        .filepl
        .get_homed(hal::mem::pool::PR_WAITOK, || File::new(cred))
    {
        Some(FileRef(Some(fp)))
    } else {
        t.numfiles.fetch_sub(1, Ordering::AcqRel);
        None
    }
}

/// `fdrop(fp, p)`: the last reference is gone: unlink the file, close it and free it, the
/// close's error returned.
pub fn fdrop<G: FileGlue>(last: Last<File<G>>, p: Option<&Thread<G::Proc>>) -> Result<(), Errno> {
    let error = last.close(p);
    drop(last);
    error
}

/// `foffset(fp)`: the file's offset (the C's read under `f_mtx`; here one atomic load).
pub fn foffset<G: FileGlue>(fp: &File<G>) -> Off {
    fp.offset()
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::format;
    use std::string::String;
    use std::vec;

    use hal::mem::pool::PoolBox;

    use super::*;
    use crate::file::descrip::{fdinit, filedesc_init};
    use crate::proc::cred::crget;
    use crate::proc::{ProcessRef, process_alloc, procinit, thread_alloc};
    use crate::testutil::{self, TestFileData, file_log};

    crate::test_file_glue!(Files, Procs);
    crate::test_proc_glue!(Procs, Files);

    /// An `ioctl` argument's `int`: what was stored reads back, in the first four bytes alone;
    /// a buffer too short for one reads 0 and keeps what it holds.
    #[test]
    fn an_ioctl_s_int_argument_reads_back() {
        let mut data = [0x5au8; 6];
        set_int_arg(&mut data, -5);
        assert_eq!(int_arg(&data), -5);
        assert_eq!(data[4..], [0x5a; 2]);
        let mut short = [1u8, 2, 3];
        assert_eq!(int_arg(&short), 0);
        set_int_arg(&mut short, -5);
        assert_eq!(short, [1, 2, 3]);
        assert_eq!(int_arg(&[]), 0);
    }

    /// The operations of the tests' files: the close is recorded, and fails for object 99.
    struct TOps;

    impl FileOps<Files> for TOps {
        fn read(&self, _: &File<Files>, _: &mut Uio<'_, Procs>, _: i32) -> Result<(), Errno> {
            Ok(())
        }
        fn write(&self, _: &File<Files>, _: &mut Uio<'_, Procs>, _: i32) -> Result<(), Errno> {
            Ok(())
        }
        fn ioctl(
            &self,
            _: &File<Files>,
            _: u64,
            _: &mut [u8],
            _: &Thread<Procs>,
        ) -> Result<(), Errno> {
            Err(Errno::ENOTTY)
        }
        fn kqfilter(
            &self,
            _: &File<Files>,
            _: &crate::file::event::Knote<Procs>,
        ) -> Result<(), Errno> {
            Err(Errno::EINVAL)
        }
        fn stat(
            &self,
            _: &File<Files>,
            _: &mut sysdefs::file::stat::Stat,
            _: &Thread<Procs>,
        ) -> Result<(), Errno> {
            Ok(())
        }
        fn close(&self, fp: &File<Files>, p: Option<&Thread<Procs>>) -> Result<(), Errno> {
            let id = fp.data().map_or(0, |d| d.id);
            testutil::file_log_push(format!("close {id} {}", p.is_some()));
            if id == 99 { Err(Errno::EIO) } else { Ok(()) }
        }
    }

    static TOPS: TOps = TOps;

    /// A thread of a new process with root's credentials and a table, its tables made.
    fn thread(pid: i32) -> (ProcessRef<Procs>, PoolBox<Thread<Procs>>) {
        testutil::install();
        procinit::<Procs>(64, 64);
        let _ = filedesc_init::<Files>();
        let pr = process_alloc::<Procs>(pid, ());
        drop(pr.set_ucred(crget()));
        pr.set_fd(fdinit());
        let t = thread_alloc::<Procs>(&pr, ());
        drop(t.set_cred(pr.ucred()));
        (pr, t)
    }

    fn numfiles() -> i32 {
        Files::tables().numfiles.load(Ordering::Relaxed)
    }

    fn install(fp: &FileRef<Files>, id: usize) {
        fp.install(
            DTYPE_PIPE,
            &TOPS,
            TestFileData {
                id,
                ..TestFileData::default()
            },
        );
    }

    #[test]
    fn the_last_release_closes_the_file_with_its_thread_and_frees_it() {
        let (_pr, p) = thread(10);
        let fp = fnew(&p).unwrap();
        assert_eq!(numfiles(), 1);
        assert_eq!(fp.count(), 1);
        assert_eq!(fp.f_type(), 0);
        install(&fp, 7);
        assert_eq!(fp.f_type(), DTYPE_PIPE);
        let two = fp.fref();
        assert_eq!(fp.count(), 2);
        assert_eq!(two.frele(Some(&p)), Ok(()));
        assert!(file_log().is_empty());
        assert_eq!(fp.frele(Some(&p)), Ok(()));
        assert_eq!(file_log(), vec![String::from("close 7 true")]);
        assert_eq!(numfiles(), 0);
        assert_eq!(Files::tables().filepl.nout(), 0);
    }

    #[test]
    fn a_close_error_comes_back_from_the_last_release_and_a_plain_drop_closes_too() {
        let (_pr, p) = thread(11);
        let fp = fnew(&p).unwrap();
        install(&fp, 99);
        assert_eq!(fp.frele(Some(&p)), Err(Errno::EIO));
        assert_eq!(file_log(), vec![String::from("close 99 true")]);

        // `(void)FRELE(fp, NULL)`: the last handle dropped closes with no thread.
        let fp = fnew(&p).unwrap();
        install(&fp, 5);
        drop(fp);
        assert_eq!(file_log(), vec![String::from("close 5 false")]);
        assert_eq!(numfiles(), 0);
    }

    /// The C's `fp->f_ops == &vnops` and its kin, by type: a file has the operations of its
    /// kind and no other's, each table at an address of its own (`kinfo_file.f_ops`), and its
    /// object answers as what it is and as nothing else.
    #[test]
    fn a_file_has_the_operations_and_the_object_of_its_kind_alone() {
        use crate::fs::vnode::VREG;
        use crate::fs::vnops::VnodeFileOps;
        use crate::net::file::SocketFileOps;
        use crate::net::unix::tests::{G, pair, setup, teardown};
        use crate::{file::event::KqueueFileOps, file::pipe::PipeFileOps, file::pipe::Pipes};
        static PIPES: Pipes<G> = Pipes::new(testutil::page_memory());

        let (_g, p) = setup();
        let _ = crate::file::event::kqueue_init::<G>();
        let _ = PIPES.init(9);
        let vp = testutil::test_vnode::<G>(VREG, 0);
        let ((so, a), (_so2, b)) = pair(p, sysdefs::net::socket::SOCK_STREAM);
        let (r, w) = PIPES.create().unwrap();
        let kq = crate::file::event::kqueue_alloc::<G>(p.process().fd_ref()).unwrap();
        let addrs = [
            core::ptr::from_ref(vp).addr(),
            PoolArc::as_ptr(&so).addr(),
            r.pair().kinfo(r.dir()).addr,
            kq.addr(),
        ];
        let kinds = [
            FileData::vnode_file(vp),
            FileData::socket_file(so.clone()),
            FileData::pipe_file(r),
            FileData::kqueue_file(kq.clone()),
        ];
        let mut tables = vec![];
        for (i, (ops, data)) in kinds.iter().enumerate() {
            let is = |k: usize| i == k;
            assert_eq!(data.vnode().is_some(), is(0), "{i}");
            assert_eq!(data.socket().is_some(), is(1), "{i}");
            assert_eq!(data.pipe().is_some(), is(2), "{i}");
            assert_eq!(data.kqueue().is_some(), is(3), "{i}");
            assert_eq!(data.addr(), addrs[i], "{i}");

            let fp = fnew(p).unwrap();
            assert!(!fp.has_ops::<VnodeFileOps>(), "not installed");
            fp.install(DTYPE_VNODE, *ops, TestFileData::default());
            assert_eq!(fp.has_ops::<VnodeFileOps>(), is(0), "{i}");
            assert_eq!(fp.has_ops::<SocketFileOps>(), is(1), "{i}");
            assert_eq!(fp.has_ops::<PipeFileOps>(), is(2), "{i}");
            assert_eq!(fp.has_ops::<KqueueFileOps>(), is(3), "{i}");
            tables.push(core::ptr::from_ref(fp.ops()).addr());
            // Never closed: it holds no object of its kind to close.
            core::mem::forget(fp);
        }
        tables.sort_unstable();
        tables.dedup();
        assert_eq!(tables.len(), 4, "an address each");
        assert_eq!(FileData::<G>::None.addr(), 0);

        drop((kinds, so, _so2, w));
        crate::file::event::kqueue_terminate(Some(p), &kq);
        for fd in [a, b] {
            crate::file::descrip::sys_close(p, fd).unwrap();
        }
        teardown();
    }

    /// `f_count` through the file (unp_gc's read): the references, never one more, and the
    /// read is never the release that closes the file.
    #[test]
    fn f_count_reads_the_references_without_taking_one() {
        let (_pr, p) = thread(15);
        let fp = fnew(&p).unwrap();
        install(&fp, 8);
        let file: &File<Files> = &fp;
        assert_eq!(file.f_count(), 1);
        let two = fp.fref();
        assert_eq!(file.f_count(), 2);
        assert_eq!(two.frele(Some(&p)), Ok(()));
        assert_eq!(fp.f_count(), 1);
        assert!(file_log().is_empty());
        assert_eq!(fp.frele(Some(&p)), Ok(()));
        assert_eq!(file_log(), vec![String::from("close 8 true")]);
    }

    /// A slot is one word, empty or holding a reference; the reference it drops closes the
    /// file when it is the last, before the value's drop (review S2: no close inside
    /// `File`'s drop).
    #[test]
    fn a_slot_is_one_word_and_its_last_reference_closes_the_file() {
        assert_eq!(size_of::<FileSlot<Files>>(), size_of::<usize>());
        assert_eq!(size_of::<FileRef<Files>>(), size_of::<usize>());
        let (_pr, p) = thread(16);
        let mut slot = FileSlot::<Files>::new();
        assert!(slot.is_none() && slot.get().is_none() && slot.take().is_none());
        let fp = fnew(&p).unwrap();
        install(&fp, 6);
        assert!(slot.replace(fp.clone()).is_none());
        assert!(slot.is_some());
        assert_eq!(fp.count(), 2);
        assert!(FileRef::ptr_eq(slot.get().unwrap(), &fp));
        let back = slot.take().unwrap();
        assert!(slot.is_none());
        assert!(slot.set(Some(back)).is_none());
        assert_eq!(fp.frele(Some(&p)), Ok(()));
        assert!(file_log().is_empty());
        assert_eq!(numfiles(), 1);
        drop(slot);
        assert_eq!(file_log(), vec![String::from("close 6 false")]);
        assert_eq!(numfiles(), 0);
    }

    /// `fill` takes a known-empty slot and never drops an old reference: an occupied slot
    /// stops the kernel instead of closing a file under the caller's lock.
    #[test]
    #[should_panic(expected = "the slot holds a file")]
    fn filling_an_occupied_slot_stops_the_kernel() {
        let (_pr, p) = thread(17);
        let fp = fnew(&p).unwrap();
        let mut slot = FileSlot::<Files>::new();
        slot.fill(fp.clone());
        assert_eq!(fp.count(), 2);
        slot.fill(fp);
    }

    #[test]
    fn a_file_never_installed_is_freed_without_a_close() {
        let (_pr, p) = thread(12);
        let fp = fnew(&p).unwrap();
        assert!(fp.data().is_none());
        assert_eq!(fp.frele(Some(&p)), Ok(()));
        assert!(file_log().is_empty());
        assert_eq!(numfiles(), 0);
    }

    #[test]
    #[should_panic(expected = "installed twice")]
    fn a_file_is_installed_once() {
        let (_pr, p) = thread(13);
        let fp = fnew(&p).unwrap();
        install(&fp, 1);
        install(&fp, 2);
    }

    #[test]
    fn past_maxfiles_no_file_is_made() {
        let (_pr, p) = thread(14);
        testutil::set_test_maxfiles(2);
        let a = fnew(&p).unwrap();
        let b = fnew(&p).unwrap();
        assert!(fnew(&p).is_none());
        assert_eq!(file_log(), vec![String::from("tablefull file")]);
        assert_eq!(numfiles(), 2);
        drop((a, b));
        assert_eq!(numfiles(), 0);
        testutil::set_test_maxfiles(1000);
    }

    #[test]
    fn a_file_in_flight_counts_as_the_c_s_f_count_and_is_adopted_once() {
        let (_pr, p) = thread(15);
        let fp = fnew(&p).unwrap();
        install(&fp, 3);
        // unp_internalize: FREF into the message.
        let word: &File<Files> = &fp;
        let addr = word.addr();
        fp.fref().forget();
        assert_eq!(fp.count(), 2);
        // The sender closes its descriptor; the message holds the file.
        let held = fp.clone();
        assert_eq!(fp.frele(Some(&p)), Ok(()));
        assert_eq!(held.count(), 2);
        // unp_externalize: the receiver adopts the message's reference.
        let received = FileRef::adopt(&held).unwrap();
        assert_eq!(received.addr(), addr);
        assert!(FileRef::adopt(&held).is_none());
        assert_eq!(held.count(), 2);
        assert_eq!(held.frele(Some(&p)), Ok(()));
        assert!(file_log().is_empty());
        assert_eq!(received.frele(Some(&p)), Ok(()));
        assert_eq!(file_log(), vec![String::from("close 3 true")]);
    }

    #[test]
    fn the_stats_are_under_f_mtx_and_the_offset_beside_them() {
        let (_pr, p) = thread(16);
        let fp = fnew(&p).unwrap();
        fp.stats().f_rxfer += 1;
        fp.set_offset(40);
        fp.advance_offset(2);
        assert_eq!(foffset(&fp), 42);
        assert_eq!(fp.offset(), 42);
        // The counters' guard does not cover the offset's read (no f_mtx in foffset).
        {
            let s = fp.stats();
            assert_eq!(foffset(&fp), 42);
            assert_eq!(s.f_rxfer, 1);
        }
        assert_eq!(fp.stats().f_rxfer, 1);
        assert!(CredRef::ptr_eq(fp.cred(), &p.cred_ref()));
    }
}
/* </TESTS> */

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
//! The kernel's test file system: a glue of the tests (`TestGlue`, `TestFiles`, each test
//! thread with its own VFS tables), a fixed tree of nodes with the lock discipline of a real
//! file system (a [`RecursiveRwlock`] per node, as ufs's inode), names looked up as
//! `ufs_lookup` does (the name cache first, then the directory), a device switch that records
//! its calls, and the set-up the VFS core's tests and benches share. Host tests and benches
//! only (`cfg(any(test, feature = "doubles"))`), never a kernel image.
//!
//! The test glue's `uiomove` copies a user iovec through the user-copy double and accounts a
//! kernel (`UIO_SYSSPACE`) one only (`testutil::test_uiomove`), unless a test turns the
//! kernel copy on (`testutil::set_copy_kernel`): `readdir` and `readlink` into user memory
//! are tested here, a symbolic link namei follows with the kernel copy on.
//!
//! N5.4 (D-N5.4-9): the tree is each test thread's own copy of the fixed one ([`setup`]
//! makes it), which the namespace operations change: `create`, `mknod`, `mkdir`, `rmdir`,
//! `remove`, `link`, `symlink` and `rename` (each releasing what `ufs`'s releases),
//! `readdir` (`struct dirent` records of `.`, `..` and the live names), `pathconf`,
//! `revoke` (counted), `setattr` and `mknod` recording what they were given
//! ([`last_setattr`], [`last_mknod`]), `getattr`'s mode and owner set by the test
//! ([`set_attr`]); two character devices with a device number (`/dev/ttyp0`, a tty of
//! [`TestDevsw`]'s major 1, and `/dev/sd0c`, a disk of major 2); the file system's `mount`
//! records its arguments and may be made to fail ([`last_mount`], [`set_mount_error`]),
//! `unmount` flushes the mount's vnodes (`vflush`, `FORCECLOSE` under `MNT_FORCE`), `statfs`
//! and `sync` are counted, and file handles name a node of a mount (`vptofh`, `fhtovp`).
//!
//! The vnode locks a thread takes, of any file system's tests, can be recorded with the ones it
//! holds at that moment ([`watch_locks`], [`lock_pairs`]), and a test can do what another
//! thread would while this one waits for a lock ([`on_lock`]): the renames' tests.

use core::cell::RefCell;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::boxed::Box;
use std::sync::MutexGuard;
use std::vec::Vec;

use hal::sync::rwlock::{RW_NOSLEEP, RW_READ, RW_RECURSEFAIL, RW_WRITE, RecursiveRwlock};
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, Dev, Ino, Mode, Uid};
use sysdefs::fs::mount::{Fid, MNT_LOCAL, Statfs};

use super::cache::{cache_enter, cache_lookup};
use super::mount::{Mount, Vfsconf, mountlist_insert_tail, vfs_mount_alloc, vfs_unbusy};
use super::namei::{
    CREATE, Componentname, HASBUF, ISDOTDOT, ISLASTCN, LOCKPARENT, LOOKUP, MAKEENTRY, PDIRUNLOCK,
    RENAME, SAVENAME, SAVESTART, pathbuf_get,
};
use super::spec::{D_CLONE, Devsw, register_devsw};
use super::subr::{getnewvnode, vfs_test_reset, vget};
use super::vnode::{
    LK_EXCLUSIVE, LK_NOWAIT, LK_RECURSEFAIL, LK_SHARED, VDIR, VREG, VROOT, VT_TMPFS, Vattr, Vnode,
    vn_lock,
};
use super::vops::vop_unlock;
use super::vops::{Cred, IoBuf, Nd, Vfs, Vnops};
use crate::dev::conf::{BlockDevice, CharDevice, DevKind};
use crate::file::event::Knote;
use crate::file::uio::Uio;
use crate::proc::Thread;

crate::test_file_glue!(TestFiles, TestGlue);
crate::test_proc_glue!(TestGlue, TestFiles, {
    /// The address space the test gave its threads ([`set_user_vmspace`]).
    fn with_user_vmspace<R>(
        _p: &Thread<Self>,
        f: impl FnOnce(Option<&crate::vm::map::Vmspace>) -> R,
    ) -> R {
        VMSPACE_HOOK.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f();
            }
        });
        f(USER_VM.with(core::cell::Cell::get))
    }
    fn log(level: i32, args: core::fmt::Arguments<'_>) {
        LOG.with(|l| l.borrow_mut().push((level, std::format!("{args}"))));
    }
    fn thread_pin(p: &Thread<Self>) -> Option<core::pin::Pin<&Thread<Self>>> {
        crate::testutil::pinned_thread(p)
    }
});

/// What a node is: a directory, a regular file or a socket.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Dir,
    /// A regular file.
    Reg,
    /// A socket (`VSOCK`: what `vn_open` refuses).
    Sock,
    /// A character device (`VCHR`: `/dev/console`).
    Chr,
    /// A symbolic link to the path (`VLNK`; its bytes reach namei while the test glue copies
    /// kernel bytes, `testutil::set_copy_kernel`).
    Lnk(&'static [u8]),
    /// A block device (`VBLK`: `mknod`'s `S_IFBLK`).
    Blk,
    /// A bad node (`VBAD`: `mknod`'s `S_IFMT`, badsect's).
    Bad,
}

/// `/`.
pub const ROOT: usize = 0;
/// `/a`.
pub const A: usize = 1;
/// `/a/b`, a file.
pub const B: usize = 2;
/// `/a/c`.
pub const C: usize = 3;
/// `/a/c/d`: a directory whose missing names cannot be created (`EACCES`).
pub const D: usize = 4;
/// `/f`, a file.
pub const F: usize = 5;
/// `/a/xxx...x` (40 bytes, longer than `NAMECACHE_MAXLEN`), a file.
pub const LONG: usize = 6;
/// `/s`, a socket.
pub const S: usize = 7;
/// `/dev`.
pub const DEV: usize = 8;
/// `/dev/console`, a character device (`TIOCCONS`'s lookup; what `acct(2)` refuses).
pub const CONSOLE: usize = 9;
/// `/a/abs -> /f`, an absolute symbolic link.
pub const ABS: usize = 10;
/// `/lnk -> a/c`, a relative symbolic link.
pub const LNK: usize = 11;
/// `/dev/ttyp0`, a character device of [`TestDevsw`]'s tty major 1 (`revoke(2)`'s).
pub const TTY: usize = 12;
/// `/dev/sd0c`, a character device of [`TestDevsw`]'s disk major 2 (not a tty).
pub const DISK: usize = 13;
/// The number of nodes of the fixed tree (a test thread's tree grows past it).
pub const N: usize = 14;

/// `/dev/ttyp0`'s device number.
pub const TTY_DEV: Dev = sysdefs::base::types::makedev(1, 0);
/// `/dev/sd0c`'s device number.
pub const DISK_DEV: Dev = sysdefs::base::types::makedev(2, 2);

/// The tree's kinds.
pub const KINDS: [Kind; N] = [
    Kind::Dir,
    Kind::Dir,
    Kind::Reg,
    Kind::Dir,
    Kind::Dir,
    Kind::Reg,
    Kind::Reg,
    Kind::Sock,
    Kind::Dir,
    Kind::Chr,
    Kind::Lnk(b"/f"),
    Kind::Lnk(b"a/c"),
    Kind::Chr,
    Kind::Chr,
];

/// The tree's device numbers (the devices only).
pub const RDEVS: [Option<Dev>; N] = {
    let mut r = [None; N];
    r[TTY] = Some(TTY_DEV);
    r[DISK] = Some(DISK_DEV);
    r
};

/// The tree's names and parents (the root is its own parent, as `..` of `/` is `/`).
pub const NAMES: [(&[u8], usize); N] = [
    (b"/", ROOT),
    (b"a", ROOT),
    (b"b", A),
    (b"c", A),
    (b"d", C),
    (b"f", ROOT),
    (b"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", A),
    (b"s", ROOT),
    (b"dev", ROOT),
    (b"console", DEV),
    (b"abs", A),
    (b"lnk", ROOT),
    (b"ttyp0", DEV),
    (b"sd0c", DEV),
];

/// A node of a test thread's tree: its name in its parent, what it is, its device number,
/// whether it is still linked.
#[derive(Clone)]
pub struct TreeNode {
    /// The name.
    pub name: Vec<u8>,
    /// The directory it is in (the root is its own).
    pub parent: usize,
    /// What it is.
    pub kind: Kind,
    /// The device number of a device.
    pub rdev: Option<Dev>,
    /// Whether the name is linked (a removed node keeps its index).
    pub live: bool,
}

/// A node's in-core state: its lock, its index and its record locks.
pub struct TestNode {
    /// `i_lock`.
    pub lock: RecursiveRwlock,
    /// The node's index.
    pub idx: usize,
    /// `i_lockf`: the node's advisory locks.
    pub lockf: super::lockf::LockfSlot,
}

/// A vnode operation that changes who can use a node, as this thread's file system saw it.
#[derive(Clone, Copy)]
pub struct NodeOp {
    /// `open`, `setattr` or `revoke`.
    pub op: &'static str,
    /// The node.
    pub idx: usize,
    /// The effective uid of the credentials it came with (`VOP_REVOKE` has none: 0).
    pub uid: Uid,
    /// `VOP_SETATTR`'s attributes.
    pub vattr: Option<Vattr>,
}

std::thread_local! {
    /// This thread's opens, attribute changes and revokes, in order ([`take_ops`]).
    static OPS: RefCell<Vec<NodeOp>> = const { RefCell::new(Vec::new()) };
    /// This thread's nodes, by vnode address (the "inode hash"), with their mounts' addresses.
    static NODES: RefCell<Vec<(usize, &'static TestNode, &'static Vnode<TestGlue>, usize)>> =
        const { RefCell::new(Vec::new()) };
    /// This thread's mount.
    static MP: RefCell<Option<&'static Mount<TestGlue>>> = const { RefCell::new(None) };
    /// The error of this thread's `vfs_root`s ([`set_root_error`]).
    static ROOT_ERROR: core::cell::Cell<Option<Errno>> = const { core::cell::Cell::new(None) };
    /// Whether this thread's `VOP_ACCESS` refuses ([`set_deny_access`]).
    static DENY_ACCESS: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// The access modes `VOP_ACCESS` refuses ([`set_deny_mode`]).
    static DENY_MODE: core::cell::Cell<i32> = const { core::cell::Cell::new(0) };
    /// The nodes' contents ([`set_contents`]); a node without an entry reads as 'x' bytes.
    static CONTENTS: RefCell<Vec<(usize, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    /// The mode, the owner and the link count of the nodes that have their own
    /// ([`set_node_attr`]); the others answer [`ATTR`]'s.
    static NODE_ATTR: RefCell<Vec<(usize, (Mode, Uid, u32))>> = const { RefCell::new(Vec::new()) };
    /// Whether this thread's file system keeps what is written ([`keep_files`]).
    static KEEP: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// The size no file of this thread's grows past, and the error of the write that would
    /// ([`set_file_end`]).
    static FILE_END: core::cell::Cell<(usize, Option<Errno>)> =
        const { core::cell::Cell::new((usize::MAX, None)) };
    /// Whether a write that fails there has taken its bytes already ([`set_write_takes`]).
    static WRITE_TAKES: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// Whether this thread's writes mind `RLIMIT_FSIZE` ([`set_write_limited`]).
    static WRITE_LIMITED: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    /// What the glue's `log` was given on this thread ([`take_log`]).
    static LOG: RefCell<Vec<(i32, std::string::String)>> = const { RefCell::new(Vec::new()) };
    /// The address space of the thread's test threads ([`set_user_vmspace`]).
    static USER_VM: core::cell::Cell<Option<&'static crate::vm::map::Vmspace>> =
        const { core::cell::Cell::new(None) };
    /// What runs each time a test thread's address space is asked for ([`set_vmspace_hook`]).
    static VMSPACE_HOOK: RefCell<Option<std::boxed::Box<dyn FnMut()>>> =
        const { RefCell::new(None) };
    /// This thread's last `VOP_WRITE`: its size and `ioflag` ([`last_write`]).
    static LAST_WRITE: core::cell::Cell<Option<(usize, i32)>> =
        const { core::cell::Cell::new(None) };
    /// This thread's last `VOP_CLOSE`: whether its credentials were `NOCRED` and whether it
    /// named a thread ([`last_close`]).
    static LAST_CLOSE: core::cell::Cell<Option<(bool, bool)>> =
        const { core::cell::Cell::new(None) };
    /// This thread's tree ([`setup`] copies the fixed one).
    static TREE: RefCell<Vec<TreeNode>> = const { RefCell::new(Vec::new()) };
    /// This thread's last `VOP_SETATTR`'s attributes ([`last_setattr`]).
    static LAST_SETATTR: core::cell::Cell<Option<Vattr>> = const { core::cell::Cell::new(None) };
    /// This thread's last `VOP_MKNOD`'s attributes ([`last_mknod`]).
    static LAST_MKNOD: core::cell::Cell<Option<Vattr>> = const { core::cell::Cell::new(None) };
    /// What this thread's `VOP_GETATTR` answers for the mode and the owner ([`set_attr`]).
    static ATTR: core::cell::Cell<(Mode, Uid)> = const { core::cell::Cell::new((0o755, 0)) };
    /// This thread's last `VFS_MOUNT`'s arguments ([`last_mount`]).
    static LAST_MOUNT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    /// What this thread's `VFS_MOUNT` answers ([`set_mount_error`]).
    static MOUNT_ERROR: core::cell::Cell<Option<Errno>> = const { core::cell::Cell::new(None) };
    /// What this thread's block devices' `d_psize` answers ([`set_psize`]).
    static PSIZE: core::cell::Cell<Daddr> = const { core::cell::Cell::new(0) };
    /// How many of this thread's next `VFS_UNMOUNT`s answer `EIO` ([`fail_unmounts`]).
    static UNMOUNT_FAILS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    /// The mounts this thread's `VFS_UNMOUNT`s were asked for, in order ([`take_unmounted`]).
    static UNMOUNTED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    /// This thread's last `VOP_CREATE`'s, `VOP_MKDIR`'s or `VOP_SYMLINK`'s attributes
    /// ([`last_create`]).
    static LAST_CREATE: core::cell::Cell<Option<Vattr>> = const { core::cell::Cell::new(None) };
    /// What this thread's next `VOP_OPEN` answers, once, and the descriptor it names in
    /// `p_dupfd` first ([`set_open_error`]).
    static OPEN_ERROR: core::cell::Cell<Option<(Errno, Option<i32>)>> =
        const { core::cell::Cell::new(None) };
    /// The effective uid of the credentials of this thread's last `VOP_ACCESS`
    /// ([`last_access_uid`]).
    static LAST_ACCESS_UID: core::cell::Cell<Option<Uid>> = const { core::cell::Cell::new(None) };
    /// The mount's flags this thread's last `VFS_SYNC` saw ([`last_sync_flags`]).
    static LAST_SYNC_FLAGS: core::cell::Cell<Option<i32>> = const { core::cell::Cell::new(None) };
    /// What this thread's next `VOP_CREATE` answers, once ([`set_create_error`]).
    static CREATE_ERROR: core::cell::Cell<Option<Errno>> = const { core::cell::Cell::new(None) };
    /// What this thread's next `VOP_SETATTR` answers, once ([`set_setattr_error`]).
    static SETATTR_ERROR: core::cell::Cell<Option<Errno>> = const { core::cell::Cell::new(None) };
    /// The error this thread's next `VOP_STRATEGY` gives its buffer, once
    /// ([`set_strategy_error`]).
    static STRATEGY_ERROR: core::cell::Cell<Option<Errno>> = const { core::cell::Cell::new(None) };
    /// The block devices' strategy of this thread (`None`: the buffer completes at once).
    static BDEV_STRATEGY: core::cell::Cell<Option<fn(super::buf::BufRef)>> = const { core::cell::Cell::new(None) };
    /// What this thread's `VOP_INACTIVE`s call first ([`set_inactive_probe`]).
    static INACTIVE_PROBE: core::cell::Cell<Option<InactiveProbe>> = const { core::cell::Cell::new(None) };
    /// What this thread's next `VOP_LOCK` runs once it has the lock ([`set_lock_probe`]).
    static LOCK_PROBE: core::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
    /// What this thread's next `VOP_UNLOCK` runs once the lock is free ([`set_unlock_probe`]).
    static UNLOCK_PROBE: core::cell::RefCell<Option<std::boxed::Box<dyn FnOnce()>>> = const { core::cell::RefCell::new(None) };
    /// The block devices' `d_ioctl` of this thread (`None`: `ENOTTY`).
    static BDEV_IOCTL: core::cell::Cell<Option<BdevIoctl>> = const { core::cell::Cell::new(None) };
}

/// A block device's `d_ioctl` double: the device, the command, the argument's bytes.
pub type BdevIoctl = fn(Dev, u64, &mut [u8]) -> Result<(), Errno>;

/// What looks at the kernel while a node's last reference goes: given `VOP_INACTIVE`'s thread.
pub type InactiveProbe = fn(Option<&Thread<TestGlue>>);

/// Makes this thread's `VOP_INACTIVE`s call `f` first, until the next [`setup`].
pub fn set_inactive_probe(f: Option<InactiveProbe>) {
    INACTIVE_PROBE.with(|c| c.set(f));
}

/// Makes this thread's next `VOP_LOCK` run `f` once it has the lock, before `vn_lock` or
/// `vclean` goes on; until the next [`setup`].
pub fn set_lock_probe(f: std::boxed::Box<dyn FnOnce()>) {
    LOCK_PROBE.with(|c| *c.borrow_mut() = Some(f));
}

/// Makes this thread's next `VOP_UNLOCK` run `f` once the lock is free; until the next
/// [`setup`].
pub fn set_unlock_probe(f: std::boxed::Box<dyn FnOnce()>) {
    UNLOCK_PROBE.with(|c| *c.borrow_mut() = Some(f));
}

/// Gives this thread's block devices the `d_ioctl` `f` (vnd(4)'s `vndbdevsize` over a disk
/// double's `DIOCGDINFO`), until the next [`setup`].
pub fn set_bdev_ioctl(f: Option<BdevIoctl>) {
    BDEV_IOCTL.with(|c| c.set(f));
}

/// Makes this thread's next `VOP_STRATEGY` complete its buffer with `e` (`B_ERROR`), as a
/// disk's failed read.
pub fn set_strategy_error(e: Errno) {
    STRATEGY_ERROR.with(|c| c.set(Some(e)));
}

/// Gives this thread's block devices the strategy `f` (a disk double that keeps its blocks,
/// `kernel::fs::ufs::ufs::testufs`), until the next [`setup`].
pub fn set_bdev_strategy(f: Option<fn(super::buf::BufRef)>) {
    BDEV_STRATEGY.with(|c| c.set(f));
}

/// Makes this thread's next `VOP_CREATE` fail with `e`.
pub fn set_create_error(e: Errno) {
    CREATE_ERROR.with(|c| c.set(Some(e)));
}

/// This thread's next `VOP_SETATTR` answers `e` and changes nothing.
pub fn set_setattr_error(e: Errno) {
    SETATTR_ERROR.with(|c| c.set(Some(e)));
}

/// This thread's last `VOP_CREATE`'s, `VOP_MKDIR`'s or `VOP_SYMLINK`'s attributes (taken).
pub fn last_create() -> Option<Vattr> {
    LAST_CREATE.with(core::cell::Cell::take)
}

/// Makes this thread's next `VOP_OPEN` fail with `e`, after setting the thread's `p_dupfd` to
/// `dupfd` when given (a `/dev/fd/N` driver's open: `ENODEV` and the descriptor to dup).
pub fn set_open_error(e: Errno, dupfd: Option<i32>) {
    OPEN_ERROR.with(|c| c.set(Some((e, dupfd))));
}

/// The effective uid of the credentials of this thread's last `VOP_ACCESS` (taken): the
/// thread's own (`p_ucred`), which `access(2)` swaps for the real ids.
pub fn last_access_uid() -> Option<Uid> {
    LAST_ACCESS_UID.with(core::cell::Cell::take)
}

/// The mount's flags this thread's last `VFS_SYNC` saw (taken).
pub fn last_sync_flags() -> Option<i32> {
    LAST_SYNC_FLAGS.with(core::cell::Cell::take)
}

/// This thread's last `VOP_SETATTR`'s attributes (taken).
pub fn last_setattr() -> Option<Vattr> {
    LAST_SETATTR.with(core::cell::Cell::take)
}

/// This thread's last `VOP_MKNOD`'s attributes (taken).
pub fn last_mknod() -> Option<Vattr> {
    LAST_MKNOD.with(core::cell::Cell::take)
}

/// Makes this thread's `VOP_GETATTR` answer `mode` and the owner `uid` (`0o755` and root
/// until set; [`setup`] restores them).
pub fn set_attr(mode: Mode, uid: Uid) {
    ATTR.with(|a| a.set((mode, uid)));
}

/// This thread's last `VFS_MOUNT`'s argument bytes (taken).
pub fn last_mount() -> Option<Vec<u8>> {
    LAST_MOUNT.with(|m| m.borrow_mut().take())
}

/// Makes this thread's `VFS_MOUNT` fail with `e` (`None`: succeed).
pub fn set_mount_error(e: Option<Errno>) {
    MOUNT_ERROR.with(|m| m.set(e));
}

/// Makes this thread's block devices' `d_psize` answer `blocks` (`dumpconf`'s size query).
pub fn set_psize(blocks: Daddr) {
    PSIZE.with(|c| c.set(blocks));
}

/// Makes this thread's next `n` `VFS_UNMOUNT`s fail with `EIO` (a file system that will not
/// unmount, forced or not).
pub fn fail_unmounts(n: u32) {
    UNMOUNT_FAILS.with(|c| c.set(n));
}

/// The addresses of the mounts this thread's `VFS_UNMOUNT`s were asked for since the last
/// call, in order.
pub fn take_unmounted() -> Vec<usize> {
    UNMOUNTED.with(|u| core::mem::take(&mut *u.borrow_mut()))
}

/// The node of this thread's tree named `name` in the directory `dir`, if it is linked.
pub fn tree_find(dir: usize, name: &[u8]) -> Option<usize> {
    TREE.with(|t| {
        t.borrow()
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, n)| n.live && n.parent == dir && n.name == name)
            .map(|(i, _)| i)
    })
}

/// A copy of node `idx` of this thread's tree.
pub fn tree_node(idx: usize) -> Option<TreeNode> {
    TREE.with(|t| t.borrow().get(idx).cloned())
}

/// Links a new node into this thread's tree: its index. A test plants a block device of its
/// own with it (`Kind::Blk` and its number: msdosfs's `mount(2)` tests).
pub fn tree_add(name: &[u8], parent: usize, kind: Kind, rdev: Option<Dev>) -> usize {
    TREE.with(|t| {
        let mut t = t.borrow_mut();
        t.push(TreeNode {
            name: name.to_vec(),
            parent,
            kind,
            rdev,
            live: true,
        });
        t.len() - 1
    })
}

/// Unlinks node `idx` of this thread's tree (the name cache may still know its name).
pub fn tree_unlink(idx: usize) {
    TREE.with(|t| {
        if let Some(n) = t.borrow_mut().get_mut(idx) {
            n.live = false;
        }
    });
}

/// The linked nodes of the directory `dir`, in order.
fn tree_children(dir: usize) -> Vec<(usize, TreeNode)> {
    TREE.with(|t| {
        t.borrow()
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, n)| n.live && n.parent == dir)
            .map(|(i, n)| (i, n.clone()))
            .collect()
    })
}

/// The kind of node `idx` (a regular file for an index this thread's tree does not have).
fn tree_kind(idx: usize) -> Kind {
    tree_node(idx).map_or(Kind::Reg, |n| n.kind)
}

/// This thread's last `VOP_CLOSE` (taken): `(cred is NOCRED, a thread given)`.
pub fn last_close() -> Option<(bool, bool)> {
    LAST_CLOSE.with(core::cell::Cell::take)
}

/// This thread's last `VOP_WRITE` (taken): the bytes it was asked to write and its `ioflag`.
pub fn last_write() -> Option<(usize, i32)> {
    LAST_WRITE.with(core::cell::Cell::take)
}

/// The error of this thread's `vfs_root`s from now on, or none (the default, which [`setup`]
/// restores).
pub fn set_root_error(e: Option<Errno>) {
    ROOT_ERROR.with(|c| c.set(e));
}

/// Makes this thread's `VOP_ACCESS` refuse every request (`EACCES`), or allow it again (the
/// default, which [`setup`] restores).
pub fn set_deny_access(on: bool) {
    DENY_ACCESS.with(|d| d.set(on));
}

/// `VOP_ACCESS` refuses (`EACCES`) every check that asks for one of `mode`'s bits, from now on
/// on this thread (0: none).
pub fn set_deny_mode(mode: i32) {
    DENY_MODE.with(|d| d.set(mode));
}

/// Node `idx` holds `bytes` from now on: what `VOP_READ` gives, as far as they go.
pub fn set_contents(idx: usize, bytes: &[u8]) {
    CONTENTS.with(|c| {
        let mut c = c.borrow_mut();
        c.retain(|(i, _)| *i != idx);
        c.push((idx, bytes.to_vec()));
    });
}

/// What node `idx` holds ([`set_contents`], or a write under [`keep_files`]).
pub fn contents(idx: usize) -> Option<Vec<u8>> {
    contents_at(idx, 0, usize::MAX)
}

/// This thread's file system keeps its files from now on, until the next [`setup`]: a new one
/// is empty and its creator's, with the mode it was created with, a write puts its bytes in
/// it, `VOP_SETATTR` cuts it to a size and `VOP_GETATTR` answers the size it has.
pub fn keep_files() {
    KEEP.with(|k| k.set(true));
}

/// Node `idx` has the mode `mode`, the owner `uid` and `nlink` names from now on.
pub fn set_node_attr(idx: usize, mode: Mode, uid: Uid, nlink: u32) {
    NODE_ATTR.with(|a| {
        let mut a = a.borrow_mut();
        a.retain(|(i, _)| *i != idx);
        a.push((idx, (mode, uid, nlink)));
    });
}

/// The mode, the owner and the link count of node `idx`.
pub fn node_attr(idx: usize) -> (Mode, Uid, u32) {
    let own = NODE_ATTR.with(|a| a.borrow().iter().find(|(i, _)| *i == idx).map(|e| e.1));
    own.unwrap_or_else(|| {
        let (mode, uid) = ATTR.with(core::cell::Cell::get);
        (mode, uid, 1)
    })
}

/// Under [`keep_files`], no file grows past `end` bytes: the write that would is `error`
/// with nothing written, or stops there without an error (`None`).
pub fn set_file_end(end: usize, error: Option<Errno>) {
    FILE_END.with(|e| e.set((end, error)));
}

/// A write that fails at [`set_file_end`]'s end has taken all of its bytes from the uio by then,
/// does not give them back, and leaves those that fit in the file: NFS's and FUSE's.
pub fn set_write_takes(on: bool) {
    WRITE_TAKES.with(|t| t.set(on));
}

/// A write minds its process's limit on the size of a file, as every file system's
/// (`vn_fsizechk`).
pub fn set_write_limited(on: bool) {
    WRITE_LIMITED.with(|l| l.set(on));
}

/// The lines the glue's `log(9)` was given on this thread since the last call, each with its
/// level.
pub fn take_log() -> Vec<(i32, std::string::String)> {
    LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
}

/// Puts `bytes` at `off` of node `idx`, zeros before them where the file ended sooner.
fn keep_bytes(idx: usize, off: usize, bytes: &[u8]) {
    let mut all = contents(idx).unwrap_or_default();
    let end = off + bytes.len();
    if all.len() < end {
        all.resize(end, 0);
    }
    all[off..end].copy_from_slice(bytes);
    set_contents(idx, &all);
}

/// At most `len` bytes of node `idx`'s contents from `off` on, none past their end; `None`
/// for a node of 'x' bytes.
fn contents_at(idx: usize, off: i64, len: usize) -> Option<Vec<u8>> {
    CONTENTS.with(|c| {
        let c = c.borrow();
        let (_, bytes) = c.iter().find(|(i, _)| *i == idx)?;
        let from = usize::try_from(off).map_or(bytes.len(), |off| off.min(bytes.len()));
        let bytes = &bytes[from..];
        Some(bytes[..len.min(bytes.len())].to_vec())
    })
}

/// The address space of this thread's test threads from now on (`exec`'s tests); [`setup`]
/// takes it off.
pub fn set_user_vmspace(vm: Option<&'static crate::vm::map::Vmspace>) {
    USER_VM.with(|c| c.set(vm));
}

/// The address space [`set_user_vmspace`] gave.
pub fn user_vmspace() -> Option<&'static crate::vm::map::Vmspace> {
    USER_VM.with(core::cell::Cell::get)
}

/// Runs `f` each time a test thread's address space is asked for (`vn_fault_in`'s tests);
/// [`setup`] takes it off.
pub fn set_vmspace_hook(f: std::boxed::Box<dyn FnMut()>) {
    VMSPACE_HOOK.with(|h| *h.borrow_mut() = Some(f));
}

/// How many times `VOP_INACTIVE` ran, on any test thread.
pub static INACTIVE: AtomicUsize = AtomicUsize::new(0);
/// How many times `VOP_RECLAIM` ran.
pub static RECLAIM: AtomicUsize = AtomicUsize::new(0);
/// How many times a node was unlocked.
pub static UNLOCKS: AtomicUsize = AtomicUsize::new(0);
/// Records `op` on `vp` for [`take_ops`].
fn note_op(op: &'static str, vp: &Vnode<TestGlue>, cred: Cred<'_>, vattr: Option<Vattr>) {
    if let Some(n) = node_of(vp) {
        let uid = cred.ucred().map_or(0, |c| c.cr_uid.get());
        OPS.with(|o| {
            o.borrow_mut().push(NodeOp {
                op,
                idx: n.idx,
                uid,
                vattr,
            });
        });
    }
}

/// This thread's opens, attribute changes and revokes since the last call, in order.
pub fn take_ops() -> Vec<NodeOp> {
    OPS.with(|o| core::mem::take(&mut *o.borrow_mut()))
}

/// How many times `VOP_SETATTR` ran (`vn_open`'s `O_TRUNC`).
pub static SETATTRS: AtomicUsize = AtomicUsize::new(0);
/// How many times `VOP_OPEN` ran.
pub static VOPENS: AtomicUsize = AtomicUsize::new(0);

/// Records this thread's vnode locks from now on, none held: call it with every vnode the test
/// knows unlocked, or name the ones that are locked in `held`.
#[cfg(test)]
pub(crate) fn watch_locks(held: &[usize]) {
    LOCKS.with(|l| {
        *l.borrow_mut() = LockWatch {
            on: true,
            held: held.to_vec(),
            ..LockWatch::default()
        }
    });
}

/// Ends [`watch_locks`]: every (held, wanted) pair of vnodes it saw, in order. A thread that
/// only ever waits for a child with its directory locked shows only such pairs.
#[cfg(test)]
pub(crate) fn lock_pairs() -> Vec<(usize, usize)> {
    LOCKS.with(|l| core::mem::take(&mut *l.borrow_mut()).pairs)
}

/// How many pairs [`lock_pairs`] would give now.
#[cfg(test)]
fn lock_pairs_seen() -> usize {
    LOCKS.with(|l| l.borrow().pairs.len())
}

/// `f` runs whenever this thread is about to wait for a vnode's lock and holds no other, from
/// [`watch_locks`] to [`lock_pairs`]: what another thread may do there. The locks `f` takes
/// itself are not recorded and do not call it again.
#[cfg(test)]
pub(crate) fn on_lock(f: impl FnMut() + 'static) {
    LOCKS.with(|l| l.borrow_mut().before = Some(Box::new(f)));
}

/// Another process has `vp`, an inode's vnode, locked until this thread waits for that lock, or
/// [`busy_over`]. It is a host thread of its own, since a lock's owner here is the host's thread,
/// and it takes the inode's lock itself, since the glue's vnode tables are the test's thread's.
#[cfg(test)]
fn busy(vp: &'static Vnode<TestGlue>) {
    let (had, locked) = std::sync::mpsc::channel();
    let (hold, over) = std::sync::mpsc::channel::<()>();
    let ip = super::ufs::ufs::inode::vtoi(vp);
    let t = std::thread::spawn(move || {
        ip.i_lock.enter(RW_WRITE).unwrap();
        had.send(()).unwrap();
        // Until `hold` is dropped.
        let _ = over.recv();
        ip.i_lock.exit();
    });
    locked.recv().unwrap();
    let end = Box::new(move || {
        drop(hold);
        t.join().unwrap();
    });
    let old = LOCKS.with(|l| l.borrow_mut().busy.replace((vp.addr(), end)));
    assert!(old.is_none(), "one vnode in use at a time");
}

/// The process of [`busy`] lets its vnode go, whoever waits for it.
#[cfg(test)]
fn busy_over() {
    if let Some((_, end)) = LOCKS.with(|l| l.borrow_mut().busy.take()) {
        end();
    }
}

/// A vnode's lock is about to be waited for (`vn_lock`, `VOP_LOCK`): not with `LK_NOWAIT`, nor
/// with `LK_DRAIN`, the lock of a vnode that is being reclaimed, which no one else can have.
#[cfg(test)]
pub(super) fn lock_wanted(vp: usize, flags: i32) {
    if flags & (super::vnode::LK_NOWAIT | super::vnode::LK_DRAIN) != 0 {
        return;
    }
    let hook = LOCKS.with(|l| {
        let l = &mut *l.borrow_mut();
        if !l.on {
            return None;
        }
        // A lock this thread has already is not waited for.
        if !l.held.contains(&vp) {
            l.pairs.extend(l.held.iter().map(|&h| (h, vp)));
        }
        let hook = l.held.is_empty().then(|| l.before.take())??;
        l.on = false;
        Some(hook)
    });
    if let Some(mut hook) = hook {
        hook();
        LOCKS.with(|l| {
            let l = &mut *l.borrow_mut();
            l.on = true;
            l.before.get_or_insert(hook);
        });
    }
    if LOCKS.with(|l| l.borrow().busy.as_ref().is_some_and(|(at, _)| *at == vp)) {
        busy_over();
    }
}

/// A vnode's lock was had.
#[cfg(test)]
pub(super) fn lock_had(vp: usize) {
    LOCKS.with(|l| {
        let l = &mut *l.borrow_mut();
        if l.on {
            l.held.push(vp);
        }
    });
}

/// A vnode's lock was left (`VOP_UNLOCK`; `VOP_INACTIVE` leaves it through that).
#[cfg(test)]
pub(super) fn lock_left(vp: usize) {
    LOCKS.with(|l| {
        let l = &mut *l.borrow_mut();
        if l.on
            && let Some(i) = l.held.iter().rposition(|&h| h == vp)
        {
            l.held.remove(i);
        }
    });
}

/// The node of a test vnode, if it has one.
pub fn node_of(vp: &Vnode<TestGlue>) -> Option<&'static TestNode> {
    NODES.with(|n| n.borrow().iter().find(|e| e.0 == vp.addr()).map(|e| e.1))
}

/// Whether any node of this thread holds its lock.
pub fn any_locked() -> bool {
    NODES.with(|n| n.borrow().iter().any(|e| e.1.lock.status() != 0))
}

/// The use count of every node's vnode in the root's mount (0 for none).
pub fn usecounts() -> [u32; N] {
    let root = super::init::rootvnode::<TestGlue>().and_then(Vnode::mount);
    core::array::from_fn(|i| {
        root.and_then(|mp| vnode_in(mp, i))
            .map_or(0, |vp| vp.usecount())
    })
}

/// The vnode of node `idx`, if it has one (in the first mount that has it).
pub fn vnode_of(idx: usize) -> Option<&'static Vnode<TestGlue>> {
    NODES.with(|n| n.borrow().iter().find(|e| e.1.idx == idx).map(|e| e.2))
}

/// The vnode of node `idx` of the mount `mp`, if it has one.
pub fn vnode_in(mp: &Mount<TestGlue>, idx: usize) -> Option<&'static Vnode<TestGlue>> {
    let m = core::ptr::from_ref(mp).addr();
    NODES.with(|n| {
        n.borrow()
            .iter()
            .find(|e| e.1.idx == idx && e.3 == m)
            .map(|e| e.2)
    })
}

/// The vnode of node `idx` of `mp`, referenced and locked (`VFS_VGET`).
pub fn vget_node(
    mp: &'static Mount<TestGlue>,
    idx: usize,
) -> Result<&'static Vnode<TestGlue>, Errno> {
    if let Some(vp) = vnode_in(mp, idx) {
        vget(vp, LK_EXCLUSIVE)?;
        return Ok(vp);
    }
    let vp = getnewvnode(VT_TMPFS, Some(mp), &TEST_VOPS)?;
    vp.set_vtype(match tree_kind(idx) {
        Kind::Dir => VDIR,
        Kind::Reg => VREG,
        Kind::Sock => super::vnode::VSOCK,
        Kind::Chr => super::vnode::VCHR,
        Kind::Lnk(_) => super::vnode::VLNK,
        Kind::Blk => super::vnode::VBLK,
        Kind::Bad => super::vnode::VBAD,
    });
    if idx == ROOT {
        vp.set_flag(VROOT);
    }
    // A device of the tree gets its specinfo (`ufs`'s `checkalias` at `ffs_vget`); no other
    // vnode of the thread has its number.
    if let Some(rdev) = tree_node(idx).and_then(|n| n.rdev) {
        let _ = super::subr::checkalias(vp, rdev, Some(mp));
    }
    let node: &'static TestNode = Box::leak(Box::new(TestNode {
        lock: RecursiveRwlock::new("testnode"),
        idx,
        lockf: super::lockf::LockfSlot::new(),
    }));
    let m = core::ptr::from_ref(mp).addr();
    NODES.with(|n| n.borrow_mut().push((vp.addr(), node, vp, m)));
    vn_lock(vp, LK_EXCLUSIVE)?;
    Ok(vp)
}

/// The vnode `ufs_lookup` gives for `name` in the directory `dvp` (locked): the name cache
/// first, then the tree; the parent stays locked only for `LOCKPARENT` on the last
/// component (`PDIRUNLOCK` otherwise). A missing name is `ENOENT` (cached negatively), or
/// `EJUSTRETURN` for the last component of a `CREATE` or `RENAME`, but in `D`, which
/// refuses it (`EACCES`).
fn test_lookup(
    dvp: &'static Vnode<TestGlue>,
    vpp: &mut Option<&'static Vnode<TestGlue>>,
    cnp: &mut Componentname<'_, TestGlue>,
) -> Result<(), Errno> {
    *vpp = None;
    if dvp.vtype() != VDIR {
        return Err(Errno::ENOTDIR);
    }
    let lockparent = cnp.cn_flags & LOCKPARENT != 0;
    let islast = cnp.cn_flags & ISLASTCN != 0;

    if let Some(vp) = cache_lookup(dvp, cnp)? {
        *vpp = Some(vp);
        return Ok(());
    }

    let (Some(mp), Some(dir)) = (dvp.mount(), node_of(dvp).map(|n| n.idx)) else {
        return Err(Errno::ENOENT);
    };
    let name = cnp.name();
    let found = if name == b"." {
        Some(dir)
    } else if cnp.cn_flags & ISDOTDOT != 0 {
        tree_node(dir).map(|n| n.parent)
    } else {
        tree_find(dir, name)
    };
    let Some(idx) = found else {
        if (cnp.cn_nameiop == CREATE || cnp.cn_nameiop == RENAME) && islast {
            if dir == D {
                return Err(Errno::EACCES);
            }
            if !lockparent {
                let _ = vop_unlock(dvp);
                cnp.cn_flags |= PDIRUNLOCK;
            }
            // The pathname buffer is saved so that the name can be obtained later
            // (ufs_lookup's).
            cnp.cn_flags |= SAVENAME;
            return Err(Errno::EJUSTRETURN);
        }
        if cnp.cn_flags & MAKEENTRY != 0 && cnp.cn_nameiop != CREATE {
            cache_enter(dvp, None, cnp.name());
        }
        return Err(Errno::ENOENT);
    };

    let vp = if idx == dir {
        super::subr::vref(dvp);
        dvp
    } else if cnp.cn_flags & ISDOTDOT != 0 {
        let _ = vop_unlock(dvp);
        cnp.cn_flags |= PDIRUNLOCK;
        let vp = vget_node(mp, idx)?;
        if lockparent && islast {
            vn_lock(dvp, LK_EXCLUSIVE)?;
            cnp.cn_flags &= !PDIRUNLOCK;
        }
        vp
    } else {
        let vp = vget_node(mp, idx)?;
        if !lockparent || !islast {
            let _ = vop_unlock(dvp);
            cnp.cn_flags |= PDIRUNLOCK;
        }
        vp
    };
    if cnp.cn_flags & MAKEENTRY != 0 {
        cache_enter(dvp, Some(vp), cnp.name());
    }
    // A rename's existing target: the name kept for the rename (ufs_lookup's).
    if cnp.cn_nameiop == RENAME && lockparent && islast {
        cnp.cn_flags |= SAVENAME;
    }
    *vpp = Some(vp);
    Ok(())
}

/// `lk` flags as the node's rrwlock takes them (`ufs_lock`'s `ap->a_flags & LK_RWFLAGS`).
fn rw_flags(flags: i32) -> i32 {
    let mut rw = 0;
    if flags & LK_EXCLUSIVE != 0 {
        rw |= RW_WRITE;
    }
    if flags & LK_SHARED != 0 {
        rw |= RW_READ;
    }
    if flags & LK_NOWAIT != 0 {
        rw |= RW_NOSLEEP;
    }
    if flags & LK_RECURSEFAIL != 0 {
        rw |= RW_RECURSEFAIL;
    }
    rw
}

/// The test file system's vnode operations (a field, so its address is its own).
pub struct TestVops {
    _id: u8,
}

/// The vnode locks of a test thread, by vnode address ([`watch_locks`]).
#[cfg(test)]
#[derive(Default)]
struct LockWatch {
    /// Whether the locks are recorded.
    on: bool,
    /// The vnodes locked now, a recursive lock once per entry.
    held: Vec<usize>,
    /// Every lock taken while another was held: the held one, the wanted one.
    pairs: Vec<(usize, usize)>,
    /// What runs before a lock is asked for with none held ([`on_lock`]).
    before: Option<Box<dyn FnMut()>>,
    /// The vnode another process has locked, and what makes it let go ([`busy`]).
    busy: Option<(usize, Box<dyn FnOnce()>)>,
}

#[cfg(test)]
std::thread_local! {
    /// This thread's.
    static LOCKS: RefCell<LockWatch> = RefCell::new(LockWatch::default());
}

/// The table.
pub static TEST_VOPS: TestVops = TestVops { _id: 1 };

impl Vnops<TestGlue> for TestVops {
    fn lock(&self, vp: &'static Vnode<TestGlue>, flags: i32) -> Result<(), Errno> {
        match node_of(vp) {
            Some(n) => n.lock.enter(rw_flags(flags))?,
            None => return Ok(()),
        }
        if let Some(f) = LOCK_PROBE.with(core::cell::RefCell::take) {
            f();
        }
        Ok(())
    }
    fn unlock(&self, vp: &'static Vnode<TestGlue>) -> Result<(), Errno> {
        if let Some(n) = node_of(vp) {
            UNLOCKS.fetch_add(1, Ordering::SeqCst);
            n.lock.exit();
        }
        if let Some(f) = UNLOCK_PROBE.with(core::cell::RefCell::take) {
            f();
        }
        Ok(())
    }
    fn islocked(&self, vp: &'static Vnode<TestGlue>) -> i32 {
        node_of(vp).map_or(0, |n| n.lock.status())
    }
    fn inactive(
        &self,
        vp: &'static Vnode<TestGlue>,
        p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        INACTIVE.fetch_add(1, Ordering::SeqCst);
        if let Some(probe) = INACTIVE_PROBE.with(core::cell::Cell::get) {
            probe(p);
        }
        self.unlock(vp)
    }
    fn reclaim(
        &self,
        vp: &'static Vnode<TestGlue>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        RECLAIM.fetch_add(1, Ordering::SeqCst);
        NODES.with(|n| n.borrow_mut().retain(|e| e.0 != vp.addr()));
        vp.set_data(core::ptr::null_mut());
        Ok(())
    }
    fn getattr(
        &self,
        vp: &'static Vnode<TestGlue>,
        vap: &mut Vattr,
        _cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        let (mode, uid, nlink) = node_attr(node_of(vp).map_or(usize::MAX, |n| n.idx));
        vap.va_type = vp.vtype();
        vap.va_size = node_of(vp)
            .filter(|_| KEEP.with(core::cell::Cell::get))
            .and_then(|n| contents(n.idx))
            .map_or(512, |b| b.len() as u64);
        vap.va_mode = mode;
        vap.va_uid = uid;
        vap.va_gen = 7;
        vap.va_nlink = nlink;
        vap.va_fsid = 99;
        vap.va_fileid = 100 + node_of(vp).map_or(0, |n| n.idx as u64);
        vap.va_blocksize = 512;
        vap.va_bytes = 1024;
        Ok(())
    }
    fn lookup(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vpp: &mut Option<&'static Vnode<TestGlue>>,
        cnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        test_lookup(dvp, vpp, cnp)
    }
    fn access(
        &self,
        _vp: &'static Vnode<TestGlue>,
        mode: i32,
        _cred: Cred<'_>,
        p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        LAST_ACCESS_UID.with(|c| c.set(Some(p.ucred().cr_uid.get())));
        if DENY_ACCESS.with(core::cell::Cell::get)
            || mode & DENY_MODE.with(core::cell::Cell::get) != 0
        {
            Err(Errno::EACCES)
        } else {
            Ok(())
        }
    }
    fn open(
        &self,
        vp: &'static Vnode<TestGlue>,
        _mode: i32,
        cred: Cred<'_>,
        p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        note_op("open", vp, cred, None);
        VOPENS.fetch_add(1, Ordering::SeqCst);
        if let Some((e, dupfd)) = OPEN_ERROR.with(core::cell::Cell::take) {
            if let Some(fd) = dupfd {
                p.p_dupfd.set(fd);
            }
            return Err(e);
        }
        Ok(())
    }
    fn setattr(
        &self,
        vp: &'static Vnode<TestGlue>,
        vap: &mut Vattr,
        cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        note_op("setattr", vp, cred, Some(*vap));
        SETATTRS.fetch_add(1, Ordering::SeqCst);
        LAST_SETATTR.with(|c| c.set(Some(*vap)));
        if let Some(e) = SETATTR_ERROR.with(core::cell::Cell::take) {
            return Err(e);
        }
        if KEEP.with(core::cell::Cell::get)
            && vap.va_size != super::vnode::VNOVAL as u64
            && let Some(n) = node_of(vp)
        {
            let mut all = contents(n.idx).unwrap_or_default();
            all.resize(vap.va_size as usize, 0);
            set_contents(n.idx, &all);
        }
        Ok(())
    }
    fn abortop(
        &self,
        _dvp: &'static Vnode<TestGlue>,
        cnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        super::default::vop_generic_abortop::<TestGlue>(cnp)
    }
    fn advlock(
        &self,
        vp: &'static Vnode<TestGlue>,
        id: crate::file::LockOwner,
        op: i32,
        fl: &mut sysdefs::file::fcntl::Flock,
        flags: i32,
    ) -> Result<(), Errno> {
        let Some(node) = node_of(vp) else {
            return Err(Errno::EOPNOTSUPP);
        };
        super::lockf::lf_advlock::<TestGlue>(&node.lockf, 512, id, op, fl, flags)
    }
    fn read(
        &self,
        vp: &'static Vnode<TestGlue>,
        uio: &mut Uio<'_, TestGlue>,
        _ioflag: i32,
        _cred: Cred<'_>,
    ) -> Result<(), Errno> {
        // as every file system
        if uio.uio_offset < 0 {
            return Err(Errno::EINVAL);
        }
        let (off, len) = (uio.uio_offset, uio.uio_resid);
        if let Some(mut bytes) = node_of(vp).and_then(|n| contents_at(n.idx, off, len)) {
            // A block at a time, as every file system: a copy may fail with some of it moved.
            for block in bytes.chunks_mut(512) {
                <TestFiles as crate::file::FileGlue>::uiomove(block, uio)?;
            }
            return Ok(());
        }
        // A file of 'x' bytes.
        let mut buf = [b'x'; 64];
        let n = uio.uio_resid.min(buf.len());
        <TestFiles as crate::file::FileGlue>::uiomove(&mut buf[..n], uio)
    }
    fn readlink(
        &self,
        vp: &'static Vnode<TestGlue>,
        uio: &mut Uio<'_, TestGlue>,
        _cred: Cred<'_>,
    ) -> Result<(), Errno> {
        let Some(Kind::Lnk(target)) = node_of(vp).map(|n| tree_kind(n.idx)) else {
            return Err(Errno::EINVAL);
        };
        let mut buf = target.to_vec();
        <TestFiles as crate::file::FileGlue>::uiomove(&mut buf, uio)
    }
    fn write(
        &self,
        vp: &'static Vnode<TestGlue>,
        uio: &mut Uio<'_, TestGlue>,
        ioflag: i32,
        _cred: Cred<'_>,
    ) -> Result<(), Errno> {
        // The bytes go nowhere but under `keep_files`; the call is recorded (`last_write`).
        let overrun = if WRITE_LIMITED.with(core::cell::Cell::get) {
            super::vnops::vn_fsizechk(vp, uio, ioflag)?
        } else {
            0
        };
        let mut n = uio.uio_resid;
        LAST_WRITE.with(|w| w.set(Some((n, ioflag))));
        let kept = node_of(vp).filter(|_| KEEP.with(core::cell::Cell::get));
        let off = uio.uio_offset as usize;
        let (end, error) = FILE_END.with(core::cell::Cell::get);
        if kept.is_some() && off + n > end {
            if let Some(e) = error {
                if let Some(node) = kept.filter(|_| WRITE_TAKES.with(core::cell::Cell::get)) {
                    let mut buf = std::vec![0u8; n];
                    <TestFiles as crate::file::FileGlue>::uiomove(&mut buf, uio)?;
                    keep_bytes(node.idx, off, &buf[..end.saturating_sub(off)]);
                }
                return Err(e);
            }
            n = end.saturating_sub(off);
        }
        let mut buf = std::vec![0u8; n];
        <TestFiles as crate::file::FileGlue>::uiomove(&mut buf, uio)?;
        if let Some(node) = kept {
            keep_bytes(node.idx, off, &buf);
        }
        uio.uio_resid += overrun;
        Ok(())
    }
    fn fsync(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _cred: Cred<'_>,
        _waitfor: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn print(&self, _vp: &'static Vnode<TestGlue>) -> Result<(), Errno> {
        Ok(())
    }
    fn close(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _fflag: i32,
        cred: Cred<'_>,
        p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        LAST_CLOSE.with(|c| c.set(Some((cred.is_nocred(), p.is_some()))));
        Ok(())
    }
    /// The I/O done at once (`biodone`), its bytes untouched; on a block device of the tree,
    /// with a device strategy set ([`set_bdev_strategy`]), that strategy's, as
    /// `spec_strategy` gives a block special file's buffers to the device's `d_strategy`.
    fn strategy(&self, vp: &'static Vnode<TestGlue>, bp: IoBuf) -> Result<(), Errno> {
        let Some(t) = bp.into_token() else {
            return Ok(());
        };
        if vp.vtype() == super::vnode::VBLK
            && let Some(f) = BDEV_STRATEGY.with(core::cell::Cell::get)
        {
            f(t);
            return Ok(());
        }
        if let Some(e) = STRATEGY_ERROR.with(core::cell::Cell::take) {
            t.buf().set(super::buf::B_ERROR);
            t.buf().set_error(Some(e));
        }
        super::bio::biodone(t);
        Ok(())
    }
    /// `ufs_create`: a regular file (or a socket, for `uipc_bind`'s `VSOCK`) named `cnp`'s
    /// name in `dvp`; the new vnode locked, `dvp` left as it came.
    fn create(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vpp: &mut Option<&'static Vnode<TestGlue>>,
        cnp: &mut Componentname<'_, TestGlue>,
        vap: &mut Vattr,
    ) -> Result<(), Errno> {
        if let Some(e) = CREATE_ERROR.with(core::cell::Cell::take) {
            return Err(e);
        }
        LAST_CREATE.with(|c| c.set(Some(*vap)));
        let kind = if vap.va_type == super::vnode::VSOCK {
            Kind::Sock
        } else {
            Kind::Reg
        };
        let vp = make_node(dvp, cnp.name(), kind, None)?;
        if KEEP.with(core::cell::Cell::get)
            && let Some(n) = node_of(vp)
        {
            let uid = cnp.cn_cred.ucred().map_or(0, |c| c.cr_uid.get());
            set_node_attr(n.idx, vap.va_mode, uid, 1);
            set_contents(n.idx, &[]);
        }
        *vpp = Some(vp);
        Ok(())
    }
    /// `ufs_mknod`: a node of `vap`'s type, the attributes recorded ([`last_mknod`]); no
    /// vnode back (the C `vgone`s it for `VFS_VGET` to reload), `dvp` left as it came.
    fn mknod(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vpp: &mut Option<&'static Vnode<TestGlue>>,
        cnp: &mut Componentname<'_, TestGlue>,
        vap: &mut Vattr,
    ) -> Result<(), Errno> {
        LAST_MKNOD.with(|c| c.set(Some(*vap)));
        let kind = match vap.va_type {
            super::vnode::VCHR => Kind::Chr,
            super::vnode::VBLK => Kind::Blk,
            _ => Kind::Bad,
        };
        let (Some(dir), Some(_)) = (node_of(dvp).map(|n| n.idx), dvp.mount()) else {
            return Err(Errno::ENOENT);
        };
        tree_add(cnp.name(), dir, kind, None);
        *vpp = None;
        Ok(())
    }
    /// `ufs_mkdir`: a directory, its vnode locked; `dvp` released (`vput`), as the C's.
    fn mkdir(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vpp: &mut Option<&'static Vnode<TestGlue>>,
        cnp: &mut Componentname<'_, TestGlue>,
        vap: &mut Vattr,
    ) -> Result<(), Errno> {
        LAST_CREATE.with(|c| c.set(Some(*vap)));
        let r = make_node(dvp, cnp.name(), Kind::Dir, None);
        super::subr::vput(dvp);
        *vpp = Some(r?);
        Ok(())
    }
    /// `ufs_rmdir`: `ENOTEMPTY` for a directory with names in it; both vnodes released.
    fn rmdir(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vp: &'static Vnode<TestGlue>,
        _cnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        let idx = node_of(vp).map(|n| n.idx);
        let error = match idx {
            Some(i) if !tree_children(i).is_empty() => Err(Errno::ENOTEMPTY),
            Some(i) => {
                tree_unlink(i);
                Ok(())
            }
            None => Err(Errno::ENOENT),
        };
        super::subr::vput(dvp);
        super::subr::vput(vp);
        error
    }
    /// `ufs_remove`: the name unlinked (`EPERM` for a directory); `vop_remove` releases.
    fn remove(
        &self,
        _dvp: &'static Vnode<TestGlue>,
        vp: &'static Vnode<TestGlue>,
        _cnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        if vp.vtype() == VDIR {
            return Err(Errno::EPERM);
        }
        match node_of(vp) {
            Some(n) => {
                tree_unlink(n.idx);
                Ok(())
            }
            None => Err(Errno::ENOENT),
        }
    }
    /// `ufs_link`: a new name in `dvp` for `vp`'s kind; `dvp` released (`vput`).
    fn link(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vp: &'static Vnode<TestGlue>,
        cnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        let kind = node_of(vp).map_or(Kind::Reg, |n| tree_kind(n.idx));
        let error = match node_of(dvp) {
            Some(d) => {
                tree_add(cnp.name(), d.idx, kind, None);
                Ok(())
            }
            None => Err(Errno::ENOENT),
        };
        super::subr::vput(dvp);
        error
    }
    /// `ufs_symlink`: a link to `target`; `dvp` and the new vnode released, as the C's.
    fn symlink(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vpp: &mut Option<&'static Vnode<TestGlue>>,
        cnp: &mut Componentname<'_, TestGlue>,
        vap: &mut Vattr,
        target: &[u8],
    ) -> Result<(), Errno> {
        LAST_CREATE.with(|c| c.set(Some(*vap)));
        let target: &'static [u8] = Box::leak(target.to_vec().into_boxed_slice());
        let r = make_node(dvp, cnp.name(), Kind::Lnk(target), None);
        super::subr::vput(dvp);
        let vp = r?;
        super::subr::vput(vp);
        *vpp = Some(vp);
        Ok(())
    }
    /// `ufs_rename`: `EXDEV` across mounts; the source's name moved to the target's (a target
    /// replaced); every vnode released, as the C's.
    fn rename(
        &self,
        fdvp: &'static Vnode<TestGlue>,
        fvp: &'static Vnode<TestGlue>,
        _fcnp: &mut Componentname<'_, TestGlue>,
        tdvp: &'static Vnode<TestGlue>,
        tvp: Option<&'static Vnode<TestGlue>>,
        tcnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        let error = if fvp.mount().map(Mount::addr) != tdvp.mount().map(Mount::addr) {
            Err(Errno::EXDEV)
        } else {
            match (node_of(fvp), node_of(tdvp)) {
                (Some(f), Some(td)) => {
                    if let Some(t) = tvp.and_then(node_of) {
                        tree_unlink(t.idx);
                    }
                    let name = tcnp.name().to_vec();
                    TREE.with(|t| {
                        if let Some(n) = t.borrow_mut().get_mut(f.idx) {
                            n.name = name;
                            n.parent = td.idx;
                        }
                    });
                    Ok(())
                }
                _ => Err(Errno::ENOENT),
            }
        };
        if let Some(t) = tvp {
            if core::ptr::eq(t, tdvp) {
                let _ = super::subr::vrele(t);
            } else {
                super::subr::vput(t);
            }
        }
        super::subr::vput(tdvp);
        let _ = super::subr::vrele(fdvp);
        let _ = super::subr::vrele(fvp);
        error
    }
    /// `ufs_readdir`: `struct dirent` records of `.`, `..` and the directory's linked names,
    /// each at its byte offset in the directory's stream, as many whole ones as the uio
    /// holds; `*eofflag` set past the last.
    fn readdir(
        &self,
        vp: &'static Vnode<TestGlue>,
        uio: &mut Uio<'_, TestGlue>,
        _cred: Cred<'_>,
        eofflag: &mut i32,
    ) -> Result<(), Errno> {
        let Some(dir) = node_of(vp).map(|n| n.idx) else {
            return Err(Errno::ENOENT);
        };
        let parent = tree_node(dir).map_or(ROOT, |n| n.parent);
        let mut entries: Vec<(u64, u8, Vec<u8>)> = std::vec![
            (
                100 + dir as u64,
                sysdefs::file::dirent::DT_DIR,
                b".".to_vec()
            ),
            (
                100 + parent as u64,
                sysdefs::file::dirent::DT_DIR,
                b"..".to_vec()
            ),
        ];
        for (i, n) in tree_children(dir) {
            let ty = match n.kind {
                Kind::Dir => sysdefs::file::dirent::DT_DIR,
                Kind::Reg => sysdefs::file::dirent::DT_REG,
                Kind::Sock => sysdefs::file::dirent::DT_SOCK,
                Kind::Chr => sysdefs::file::dirent::DT_CHR,
                Kind::Lnk(_) => sysdefs::file::dirent::DT_LNK,
                Kind::Blk => sysdefs::file::dirent::DT_BLK,
                Kind::Bad => sysdefs::file::dirent::DT_UNKNOWN,
            };
            entries.push((100 + i as u64, ty, n.name));
        }
        let mut at: i64 = 0;
        *eofflag = 0;
        for (fileno, ty, name) in entries {
            let reclen = sysdefs::file::dirent::dirent_recsize(name.len());
            let start = at;
            at += reclen as i64;
            if start < uio.uio_offset {
                continue;
            }
            if uio.uio_resid < reclen {
                return Ok(());
            }
            let mut rec = std::vec![0u8; reclen];
            rec[0..8].copy_from_slice(&fileno.to_ne_bytes());
            rec[8..16].copy_from_slice(&at.to_ne_bytes());
            rec[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
            rec[18] = ty;
            rec[19] = name.len() as u8;
            let off = sysdefs::file::dirent::Dirent::NAME_OFFSET;
            rec[off..off + name.len()].copy_from_slice(&name);
            <TestFiles as crate::file::FileGlue>::uiomove(&mut rec, uio)?;
        }
        *eofflag = 1;
        Ok(())
    }
    /// `ufs_pathconf`'s answers for a few names (`_PC_LINK_MAX` 32767, `_PC_NAME_MAX` 255),
    /// `EINVAL` for the others.
    fn pathconf(
        &self,
        _vp: &'static Vnode<TestGlue>,
        name: i32,
        retval: &mut sysdefs::base::types::Register,
    ) -> Result<(), Errno> {
        match name {
            sysdefs::proc::unistd::_PC_LINK_MAX => *retval = 32767,
            sysdefs::proc::unistd::_PC_NAME_MAX => *retval = 255,
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }
    /// `vop_generic_revoke`, counted ([`REVOKES`]): nothing to revoke here.
    fn revoke(&self, vp: &'static Vnode<TestGlue>, _flags: i32) -> Result<(), Errno> {
        note_op("revoke", vp, Cred::Null, None);
        REVOKES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A new node named `name` in the directory `dvp` (locked), of `kind`: its vnode, referenced
/// and locked (`VFS_VGET` of the new inode).
fn make_node(
    dvp: &'static Vnode<TestGlue>,
    name: &[u8],
    kind: Kind,
    rdev: Option<Dev>,
) -> Result<&'static Vnode<TestGlue>, Errno> {
    let (Some(dir), Some(mp)) = (node_of(dvp).map(|n| n.idx), dvp.mount()) else {
        return Err(Errno::ENOENT);
    };
    let idx = tree_add(name, dir, kind, rdev);
    vget_node(mp, idx)
}

/// How many times `VOP_REVOKE` ran, on any test thread.
pub static REVOKES: AtomicUsize = AtomicUsize::new(0);
/// How many times `VFS_STATFS` ran, on any test thread.
pub static STATFSES: AtomicUsize = AtomicUsize::new(0);
/// How many times `VFS_SYNC` ran, on any test thread.
pub static SYNCS: AtomicUsize = AtomicUsize::new(0);
/// How many times `VFS_UNMOUNT` ran, on any test thread.
pub static UNMOUNTS: AtomicUsize = AtomicUsize::new(0);

/// The test file system's operations: the root and the inode lookup do anything.
pub struct TestFs;

/// The table.
pub static TEST_VFS: TestFs = TestFs;

impl Vfs<TestGlue> for TestFs {
    fn mount(
        &self,
        _mp: &'static Mount<TestGlue>,
        _path: &[u8],
        data: &mut [u8],
        _ndp: &mut Nd<'_, TestGlue>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        LAST_MOUNT.with(|m| *m.borrow_mut() = Some(data.to_vec()));
        MOUNT_ERROR.with(core::cell::Cell::get).map_or(Ok(()), Err)
    }
    fn start(
        &self,
        _mp: &'static Mount<TestGlue>,
        _flags: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    /// `ufs_unmount`'s `vflush` of the mount's vnodes (`FORCECLOSE` under `MNT_FORCE`):
    /// `EBUSY` while one is in use but for a forced unmount.
    fn unmount(
        &self,
        mp: &'static Mount<TestGlue>,
        f: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        UNMOUNTS.fetch_add(1, Ordering::SeqCst);
        UNMOUNTED.with(|u| u.borrow_mut().push(mp.addr()));
        let fails = UNMOUNT_FAILS.with(core::cell::Cell::get);
        if fails > 0 {
            UNMOUNT_FAILS.with(|c| c.set(fails - 1));
            return Err(Errno::EIO);
        }
        let flags = if f & sysdefs::fs::mount::MNT_FORCE != 0 {
            super::vnode::FORCECLOSE
        } else {
            0
        };
        super::subr::vflush(mp, None, flags)
    }
    fn root(&self, mp: &'static Mount<TestGlue>) -> Result<&'static Vnode<TestGlue>, Errno> {
        if let Some(e) = ROOT_ERROR.with(core::cell::Cell::get) {
            return Err(e);
        }
        vget_node(mp, ROOT)
    }
    fn quotactl(
        &self,
        _mp: &'static Mount<TestGlue>,
        _cmds: i32,
        _uid: Uid,
        _arg: usize,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// A file system of 100 blocks, 50 of them free.
    fn statfs(
        &self,
        _mp: &'static Mount<TestGlue>,
        sbp: &mut Statfs,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        STATFSES.fetch_add(1, Ordering::SeqCst);
        sbp.f_blocks = 100;
        sbp.f_bavail = 50;
        Ok(())
    }
    fn sync(
        &self,
        mp: &'static Mount<TestGlue>,
        _waitfor: i32,
        _stall: i32,
        _cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        SYNCS.fetch_add(1, Ordering::SeqCst);
        LAST_SYNC_FLAGS.with(|c| c.set(Some(mp.flag())));
        Ok(())
    }
    fn vget(
        &self,
        mp: &'static Mount<TestGlue>,
        ino: Ino,
    ) -> Result<&'static Vnode<TestGlue>, Errno> {
        vget_node(mp, ino as usize)
    }
    /// The node a handle names (`ESTALE` for one no longer linked), referenced and locked.
    fn fhtovp(
        &self,
        mp: &'static Mount<TestGlue>,
        fid: &Fid,
    ) -> Result<&'static Vnode<TestGlue>, Errno> {
        let mut b = [0u8; 4];
        b.copy_from_slice(&fid.fid_data[..4]);
        let idx = u32::from_ne_bytes(b) as usize;
        if fid.fid_len != 4 || !tree_node(idx).is_some_and(|n| n.live || idx == ROOT) {
            return Err(Errno::ESTALE);
        }
        vget_node(mp, idx)
    }
    /// The handle of a node: its index in four bytes.
    fn vptofh(&self, vp: &'static Vnode<TestGlue>, fid: &mut Fid) -> Result<(), Errno> {
        let Some(n) = node_of(vp) else {
            return Err(Errno::ESTALE);
        };
        fid.fid_len = 4;
        fid.fid_data[..4].copy_from_slice(&(n.idx as u32).to_ne_bytes());
        Ok(())
    }
    /// No exports.
    fn checkexp(
        &self,
        _mp: &'static Mount<TestGlue>,
        _nam: &crate::net::mbuf::Mbuf,
    ) -> Result<super::export::ExportGrant, Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

/// The configured types of the tests: the test file system alone.
pub static TEST_CONF: [Vfsconf<TestGlue>; 1] = [Vfsconf::new(
    &TEST_VFS,
    b"testfs",
    99,
    MNT_LOCAL,
    TEST_DATASIZE,
)];

/// The test file system's `vfc_datasize`: the bytes `mount(2)` copies in.
pub const TEST_DATASIZE: usize = 16;

/// The device switch of the tests: majors 1 (a tty), 2 (a disk, character and block), 3 (a
/// cloning device), 7 a plain row of the old shape ([`TestLegacyCdev`]), every other major
/// a plain row (also past `nchrdev`, as before the roles: the tests name majors freely);
/// opens and closes succeed and are counted.
pub struct TestDevsw;

/// Opens the test device switch saw.
pub static OPENS: AtomicUsize = AtomicUsize::new(0);
/// Closes the test device switch saw.
pub static CLOSES: AtomicUsize = AtomicUsize::new(0);

/// A character row of the test switch: opens and closes counted, reads and writes move
/// nothing, ioctls `ENOTTY`, no `d_kqfilter` (`EOPNOTSUPP`).
pub struct TestCdev {
    kind: DevKind,
    flags: u32,
}

/// Major 1's row: a tty.
pub static TEST_TTY: TestCdev = TestCdev {
    kind: DevKind::Tty,
    flags: 0,
};
/// Major 2's character row: a disk.
pub static TEST_DISK: TestCdev = TestCdev {
    kind: DevKind::Disk,
    flags: 0,
};
/// Major 3's row: a cloning device.
pub static TEST_CLONE: TestCdev = TestCdev {
    kind: DevKind::Other,
    flags: D_CLONE,
};
/// Every other major's character row.
pub static TEST_CDEV: TestCdev = TestCdev {
    kind: DevKind::Other,
    flags: 0,
};

impl CharDevice<TestGlue> for TestCdev {
    fn open(&self, _dev: Dev, _o: i32, _t: i32, _p: &Thread<TestGlue>) -> Result<(), Errno> {
        OPENS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn close(
        &self,
        _dev: Dev,
        _f: i32,
        _t: i32,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        CLOSES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn read(&self, _dev: Dev, _uio: &mut Uio<'_, TestGlue>, _ioflag: i32) -> Result<(), Errno> {
        Ok(())
    }
    fn write(&self, _dev: Dev, _uio: &mut Uio<'_, TestGlue>, _ioflag: i32) -> Result<(), Errno> {
        Ok(())
    }
    fn ioctl(
        &self,
        _dev: Dev,
        _cmd: u64,
        _data: &mut [u8],
        _fflag: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Err(Errno::ENOTTY)
    }
    fn kind(&self) -> DevKind {
        self.kind
    }
    fn flags(&self) -> u32 {
        self.flags
    }
    fn kqfilter(&self, _dev: Dev, _kn: &Knote<TestGlue>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

/// A row of the switch's old shape (`struct cdevsw`): its entries are `fn` pointers. Only
/// the read and write entries, those [`TestLegacyCdev`] forwards.
#[derive(Clone, Copy)]
pub struct TestCdevswRow {
    /// `d_read`.
    pub d_read: fn(Dev, &mut Uio<'_, TestGlue>, i32) -> Result<(), Errno>,
    /// `d_write`.
    pub d_write: fn(Dev, &mut Uio<'_, TestGlue>, i32) -> Result<(), Errno>,
}

/// A read or a write of the old-shaped table that moves nothing (as [`TestCdev`]'s).
fn test_cdevsw_rw(_dev: Dev, _uio: &mut Uio<'_, TestGlue>, _ioflag: i32) -> Result<(), Errno> {
    Ok(())
}

/// The old-shaped table, one row per character major of the test switch.
static TEST_CDEVSW: [TestCdevswRow; 8] = [TestCdevswRow {
    d_read: test_cdevsw_rw,
    d_write: test_cdevsw_rw,
}; 8];

/// Major 7's row, legacy-shaped as `bsd`'s `LegacyCdev`: a read or a write copies the
/// major's row out of [`TEST_CDEVSW`] (bounds-checked) at each call and calls its `fn`
/// pointer, the hop every row whose driver has no role yet pays (the bench
/// `spec.cdev-read-legacy`); every other entry is [`TEST_CDEV`]'s, so the row answers as it.
pub struct TestLegacyCdev(u32);

/// Major 7's row.
pub static TEST_LEGACY: TestLegacyCdev = TestLegacyCdev(7);

impl TestLegacyCdev {
    /// `cdevsw[maj]` of the old-shaped table, `ENODEV` past it.
    fn row(&self) -> Result<TestCdevswRow, Errno> {
        TEST_CDEVSW
            .get(self.0 as usize)
            .copied()
            .ok_or(Errno::ENODEV)
    }
}

impl CharDevice<TestGlue> for TestLegacyCdev {
    fn open(&self, dev: Dev, o: i32, t: i32, p: &Thread<TestGlue>) -> Result<(), Errno> {
        TEST_CDEV.open(dev, o, t, p)
    }
    fn close(&self, dev: Dev, f: i32, t: i32, p: Option<&Thread<TestGlue>>) -> Result<(), Errno> {
        TEST_CDEV.close(dev, f, t, p)
    }
    fn read(&self, dev: Dev, uio: &mut Uio<'_, TestGlue>, ioflag: i32) -> Result<(), Errno> {
        (self.row()?.d_read)(dev, uio, ioflag)
    }
    fn write(&self, dev: Dev, uio: &mut Uio<'_, TestGlue>, ioflag: i32) -> Result<(), Errno> {
        (self.row()?.d_write)(dev, uio, ioflag)
    }
    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        TEST_CDEV.ioctl(dev, cmd, data, fflag, p)
    }
    fn kqfilter(&self, dev: Dev, kn: &Knote<TestGlue>) -> Result<(), Errno> {
        TEST_CDEV.kqfilter(dev, kn)
    }
}

/// A block row of the test switch: opens and closes counted, the thread's ioctl, strategy
/// and size doubles ([`set_bdev_ioctl`], [`set_bdev_strategy`], [`set_psize`]).
pub struct TestBdev {
    kind: DevKind,
}

/// Major 2's block row: a disk.
pub static TEST_BDISK: TestBdev = TestBdev {
    kind: DevKind::Disk,
};
/// Every other major's block row.
pub static TEST_BDEV: TestBdev = TestBdev {
    kind: DevKind::Other,
};

impl BlockDevice<TestGlue> for TestBdev {
    fn open(&self, _dev: Dev, _o: i32, _t: i32, _p: &Thread<TestGlue>) -> Result<(), Errno> {
        OPENS.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn close(
        &self,
        _dev: Dev,
        _f: i32,
        _t: i32,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        CLOSES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    /// This thread's [`set_bdev_ioctl`] double, `ENOTTY` without one.
    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        _fflag: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        match BDEV_IOCTL.with(core::cell::Cell::get) {
            Some(f) => f(dev, cmd, data),
            None => Err(Errno::ENOTTY),
        }
    }
    fn strategy(&self, bp: IoBuf) {
        if let Some(t) = bp.into_token() {
            match BDEV_STRATEGY.with(core::cell::Cell::get) {
                Some(f) => f(t),
                None => super::bio::biodone(t),
            }
        }
    }
    /// This thread's [`set_psize`] answer, 0 without one.
    fn psize(&self, _dev: Dev) -> Daddr {
        PSIZE.with(core::cell::Cell::get)
    }
    fn kind(&self) -> DevKind {
        self.kind
    }
}

/// The test switch's `/dev/null`: a character device whose row is [`TestDevsw`]'s.
pub(crate) const TEST_NULLDEV: Dev = 0x202;

impl Devsw<TestGlue> for TestDevsw {
    fn nchrdev(&self) -> u32 {
        8
    }
    fn nblkdev(&self) -> u32 {
        8
    }
    fn cdev(&self, maj: u32) -> &dyn CharDevice<TestGlue> {
        match maj {
            1 => &TEST_TTY,
            2 => &TEST_DISK,
            3 => &TEST_CLONE,
            5 => &TEST_PTS,
            6 => &TEST_PTC,
            7 => &TEST_LEGACY,
            _ => &TEST_CDEV,
        }
    }
    fn bdev(&self, maj: u32) -> &dyn BlockDevice<TestGlue> {
        if maj == 2 { &TEST_BDISK } else { &TEST_BDEV }
    }
    fn chrtoblk(&self, _dev: Dev) -> Dev {
        super::bio::NODEV
    }
    fn iskmemdev(&self, _dev: Dev) -> bool {
        false
    }
    fn iszerodev(&self, _dev: Dev) -> bool {
        false
    }
    fn getnulldev(&self) -> Dev {
        TEST_NULLDEV
    }
}

/// Major 5's row: the pseudo-terminals' slaves, the kernel's (`ptmattach` finds it by type).
pub static TEST_PTS: crate::tty::pty::PtsDev<TestGlue> = crate::tty::pty::PtsDev::NEW;
/// Major 6's row: their masters, the kernel's.
pub static TEST_PTC: crate::tty::pty::PtcDev<TestGlue> = crate::tty::pty::PtcDev::NEW;

/// The device switch.
pub static TEST_DEVSW: TestDevsw = TestDevsw;

/// `cnp`'s component `name` as `namei` hands it to an operation: in a pathname buffer of
/// `namei_pool`, which goes back with `cnp`, and `HASBUF`. Namei sets that flag after the
/// lookup when the name was to be saved (`SAVENAME`, which a file system's lookup asks for
/// when it makes or removes an entry, or `SAVESTART`); a test that makes the lookup and the
/// operation with one `cnp` has it from the start, and a plain `LOOKUP` never.
pub fn name_in_buffer(cnp: &mut Componentname<'_, TestGlue>, name: &[u8]) {
    let Some(mut buf) = pathbuf_get::<TestGlue>() else {
        std::panic!("testfs: no namei pool");
    };
    buf[..name.len()].copy_from_slice(name);
    cnp.set_pnbuf(buf);
    cnp.set_name_at(0, name.len());
    if cnp.cn_nameiop != LOOKUP || cnp.cn_flags & (SAVENAME | SAVESTART) != 0 {
        cnp.cn_flags |= HASBUF;
    }
}

/// The VFS tables of this test thread made afresh: the doubles, the kernel lock (the VOPs
/// run under it, as the system calls that reach them take it), `vfsinit` of the test file
/// system, the device switch; the old lists and the buffer cache forgotten. The guard of the
/// kernel's memory.
pub fn setup() -> MutexGuard<'static, ()> {
    setup_on(crate::testutil::pages_reset())
}

/// [`setup`] over the memory guard `g` the caller made.
fn setup_on(g: MutexGuard<'static, ()>) -> MutexGuard<'static, ()> {
    hal::sync::klock::kernel_lock();
    vfs_test_reset::<TestGlue>();
    // The buffer cache is the process's, not the thread's: a cache test's buffers (and
    // `bcstats.numbufs`, which `getnewvnode` reads to raise `maxvnodes`) must not reach the
    // file system tests that run after it.
    super::bio::bio_test_reset();
    NODES.with(|n| n.borrow_mut().clear());
    DENY_ACCESS.with(|d| d.set(false));
    DENY_MODE.with(|d| d.set(0));
    ROOT_ERROR.with(|c| c.set(None));
    CONTENTS.with(|c| c.borrow_mut().clear());
    NODE_ATTR.with(|a| a.borrow_mut().clear());
    KEEP.with(|k| k.set(false));
    FILE_END.with(|e| e.set((usize::MAX, None)));
    WRITE_TAKES.with(|t| t.set(false));
    WRITE_LIMITED.with(|l| l.set(false));
    LOG.with(|l| l.borrow_mut().clear());
    USER_VM.with(|c| c.set(None));
    VMSPACE_HOOK.with(|h| *h.borrow_mut() = None);
    TREE.with(|t| {
        *t.borrow_mut() = (0..N)
            .map(|i| TreeNode {
                name: NAMES[i].0.to_vec(),
                parent: NAMES[i].1,
                kind: KINDS[i],
                rdev: RDEVS[i],
                live: true,
            })
            .collect();
    });
    LAST_SETATTR.with(|c| c.set(None));
    LAST_MKNOD.with(|c| c.set(None));
    ATTR.with(|a| a.set((0o755, 0)));
    LAST_MOUNT.with(|m| *m.borrow_mut() = None);
    MOUNT_ERROR.with(|m| m.set(None));
    UNMOUNT_FAILS.with(|c| c.set(0));
    PSIZE.with(|c| c.set(0));
    UNMOUNTED.with(|u| u.borrow_mut().clear());
    LAST_CREATE.with(|c| c.set(None));
    OPEN_ERROR.with(|c| c.set(None));
    LAST_ACCESS_UID.with(|c| c.set(None));
    LAST_SYNC_FLAGS.with(|c| c.set(None));
    CREATE_ERROR.with(|c| c.set(None));
    SETATTR_ERROR.with(|c| c.set(None));
    STRATEGY_ERROR.with(|c| c.set(None));
    BDEV_STRATEGY.with(|c| c.set(None));
    BDEV_IOCTL.with(|c| c.set(None));
    INACTIVE_PROBE.with(|c| c.set(None));
    LOCK_PROBE.with(core::cell::RefCell::take);
    UNLOCK_PROBE.with(core::cell::RefCell::take);
    #[cfg(test)]
    drop(lock_pairs());
    super::init::vfsinit::<TestGlue>(&TEST_CONF, 64);
    super::lockf::lf_init();
    let _ = register_devsw::<TestGlue>(&TEST_DEVSW);
    g
}

/// [`setup`] plus the test file system mounted as root: on the mount list with its root
/// vnode, which is the thread's `rootvnode`, unlocked and referenced twice (the mount's
/// root and the caller's).
pub fn setup_root() -> (MutexGuard<'static, ()>, &'static Mount<TestGlue>) {
    root_on(setup())
}

/// [`setup_root`] over `bytes` of page memory and a buffer cache of `bufpages` pages
/// (`testutil::bufcache_install`'s), for the tests that read and write a file's blocks
/// through the cache: [`setup`]'s memory has no pages, so `getblk` would wait for buffer
/// space for ever.
pub fn setup_root_cached(
    bytes: usize,
    bufpages: i64,
) -> (MutexGuard<'static, ()>, &'static Mount<TestGlue>) {
    let g = setup_on(crate::testutil::pages_install(bytes));
    crate::testutil::bufcache_init(bytes, bufpages);
    root_on(g)
}

/// The test file system mounted as root over [`setup`]'s tables (`g` their guard).
fn root_on(g: MutexGuard<'static, ()>) -> (MutexGuard<'static, ()>, &'static Mount<TestGlue>) {
    let mp = vfs_mount_alloc(None, &TEST_CONF[0]);
    vfs_unbusy(mp);
    mountlist_insert_tail(mp);
    MP.with(|m| *m.borrow_mut() = Some(mp));
    let Ok(root) = super::vops::VFS_ROOT(mp) else {
        std::panic!("testfs: no root");
    };
    super::init::set_rootvnode(Some(root));
    super::subr::vref(root);
    let _ = super::vops::vop_unlock(root);
    (g, mp)
}

/// A second mount of the test file system on the directory `covered` (unlocked, referenced
/// by the caller): `mnt_vnodecovered` and `v_mountedhere`, as `sys_mount` links them; on the
/// mount list.
pub fn mount_on(covered: &'static Vnode<TestGlue>) -> &'static Mount<TestGlue> {
    let mp = vfs_mount_alloc(Some(covered), &TEST_CONF[0]);
    vfs_unbusy(mp);
    mountlist_insert_tail(mp);
    covered.set_mountedhere(Some(mp));
    mp
}

/// [`setup_root`] plus a thread of a process of its own (pid 1, credentials of root, a
/// descriptor table whose current directory is the root), `curproc` of the test thread; for
/// the tests that look names up. Leaked: the tests' threads live for the run.
pub fn test_thread() -> (MutexGuard<'static, ()>, &'static Thread<TestGlue>) {
    thread_on(setup_root().0)
}

/// [`test_thread`] over [`setup_root_cached`]'s memory and buffer cache, for the tests that
/// read and write blocks through the cache as their thread (`kernel::fs::ufs::ufs`'s double).
pub fn test_thread_cached(
    bytes: usize,
    bufpages: i64,
) -> (MutexGuard<'static, ()>, &'static Thread<TestGlue>) {
    thread_on(setup_root_cached(bytes, bufpages).0)
}

/// The test thread of [`test_thread`] over the tables of the guard `g`, `curproc`.
fn thread_on(g: MutexGuard<'static, ()>) -> (MutexGuard<'static, ()>, &'static Thread<TestGlue>) {
    std::thread_local! {
        static MADE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
    }
    if !MADE.with(|m| m.replace(true)) {
        crate::proc::procinit::<TestGlue>(64, 64);
        let _ = crate::file::descrip::filedesc_init::<TestFiles>();
    }
    crate::testutil::set_test_maxfiles(4096);
    let p = another_thread(1);
    TestGlue::set_curproc(Some(p));
    (g, p)
}

/// A thread of a new process `pid`, made as [`test_thread`]'s (which must have run) and not
/// `curproc`: another process of the same file systems.
pub fn another_thread(pid: sysdefs::base::types::Pid) -> &'static Thread<TestGlue> {
    let pr = crate::proc::process_alloc::<TestGlue>(pid);
    drop(pr.set_ucred(crate::proc::cred::CredRef::new(
        crate::proc::cred::Ucred::new(),
    )));
    let mut limits = crate::proc::resource::Plimit::new();
    for l in &mut limits.pl_rlimit {
        l.rlim_cur = crate::proc::resource::RLIM_INFINITY;
        l.rlim_max = crate::proc::resource::RLIM_INFINITY;
    }
    limits.pl_rlimit[crate::proc::resource::RLIMIT_NOFILE].rlim_cur = 512;
    limits.pl_rlimit[crate::proc::resource::RLIMIT_NOFILE].rlim_max = 512;
    drop(pr.set_limit(crate::proc::resource::PlimitRef::new(limits)));
    pr.set_fd(crate::file::descrip::fdinit());
    let t = crate::proc::thread_alloc::<TestGlue>(&pr);
    drop(t.set_cred(pr.ucred()));
    let p: &'static Thread<TestGlue> = hal::mem::pool::PoolBox::leak(t);
    core::mem::forget(pr);
    if let Some(root) = super::init::rootvnode::<TestGlue>() {
        super::subr::vref(root);
        p.fd().set_cdir(Some(root));
    }
    p
}

/// `unveil(path, permissions)` of the existing `path` (not the root) for `p`'s process, with
/// no user memory: `sys_unveil`'s lookup and `unveil_add`.
pub fn unveil(p: &Thread<TestGlue>, path: &[u8], permissions: &[u8]) {
    use super::namei::{FOLLOW, NiDirp, WANTPARENT};
    let flags = FOLLOW | WANTPARENT | SAVENAME;
    let mut nd = super::lookup::ndinit(LOOKUP, flags, NiDirp::Sys(path), p);
    nd.ni_pledge = sysdefs::proc::pledge::PLEDGE_UNVEIL;
    if super::lookup::namei(&mut nd).is_err()
        || super::unveil::unveil_add(p, &nd, permissions).is_err()
    {
        std::panic!(
            "testfs: unveil {}",
            std::string::String::from_utf8_lossy(path)
        );
    }
    for vp in [nd.ni_vp, nd.ni_dvp].into_iter().flatten() {
        super::subr::vrele(vp);
    }
}

/// The user memory of the kernel's file system tests over the system calls (ext2fs's
/// `ext2fs_vfsops` and `ext2fs_vnops`, msdosfs's), which share it: every one holds MEMORY, so
/// one runs at a time, and no other test of the binary uses the range. Four path slots of
/// 256 bytes from `USER_BASE + 0xe000` ([`up`]), then [`UBUF`] to `USER_BASE + 0xf000`
/// (inside the host copy double's documented argument range; `hal::arch::host::copy`).
pub const UPATH: usize = crate::testutil::USER_BASE + 0xe000;
/// The buffer after the path slots.
pub const UBUF: usize = crate::testutil::USER_BASE + 0xe400;
/// [`UBUF`]'s length.
pub const UBUF_LEN: usize = 0xf000 - 0xe400;

/// The NUL-terminated `s` in user memory, in path slot `i` of [`UPATH`].
pub fn up(i: usize, s: &[u8]) -> UserPtr<u8> {
    if s.len() >= 256 || i >= 4 {
        std::panic!("testfs: up: slot {i}, {} bytes", s.len());
    }
    let at = UPATH + i * 256;
    let mut b = s.to_vec();
    b.push(0);
    if let Err(e) = UserPtr::<u8>::new(at).copyout_slice(&b) {
        std::panic!("testfs: up: {e:?}");
    }
    UserPtr::new(at)
}

/// Renames against another process's system calls, on the mounted root of any file system: the
/// other calls are made at every point where the rename holds no vnode and is about to wait for
/// one, which is where another thread may do anything ([`on_lock`]); a vnode that the rename asks
/// for without waiting is in use there ([`busy`]).
///
/// After each run the tree is checked as `fsck` would (each directory has one name, its `..`
/// and its link count are right, a file's link count is the number of its names), no reference
/// is lost or kept, no lock is waited for but a child's under its directory, and everything can
/// be removed again (a rename's mark left on a directory would refuse it).
#[cfg(test)]
pub(crate) mod races {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::format;
    use std::rc::Rc;
    use std::string::{String, ToString};
    use std::vec::Vec;

    use sysdefs::base::errno::Errno;
    use sysdefs::base::types::Daddr;
    use sysdefs::file::fcntl::{O_CREAT, O_EXCL, O_WRONLY};
    use sysdefs::file::stat::{S_IFCHR, SF_APPEND, SF_IMMUTABLE};
    use sysdefs::fs::mount::{VB_WAIT, VB_WRITE};

    use super::{
        TestGlue, another_thread, busy, busy_over, lock_pairs, lock_pairs_seen, mount_on, on_lock,
        up, watch_locks,
    };
    use crate::file::descrip::sys_close;
    use crate::file::uio::{Iovec, Uio, UioRw};
    use crate::fs::cache::cache_purge;
    use crate::fs::lookup::{namei, ndinit};
    use crate::fs::mount::{Mount, vfs_busy, vfs_rename_busy};
    use crate::fs::namei::{
        Componentname, DELETE, FOLLOW, ISDOTDOT, LOCKLEAF, LOCKPARENT, LOOKUP, NOCACHE, NOFOLLOW,
        NiDirp, PDIRUNLOCK, RENAME, SAVESTART, WANTPARENT,
    };
    use crate::fs::subr::{insmntque, vput, vref, vrele};
    use crate::fs::syscalls::{
        dounmount, sys_chflags, sys_chmod, sys_link, sys_mkdir, sys_mknod, sys_open, sys_rename,
        sys_rmdir, sys_symlink, sys_unlink,
    };
    use crate::fs::ufs::ufs::inode::vtoi;
    use crate::fs::vnode::{IO_NODELOCKED, IO_SYNC, LK_EXCLUSIVE, VDIR, Vattr, Vnode, vn_lock};
    use crate::fs::vnops::{RdwrBuf, vn_rdwr};
    use crate::fs::vops::{
        Cred, vop_bmap, vop_getattr, vop_lookup, vop_readdir, vop_rename, vop_rmdir, vop_unlock,
    };
    use crate::proc::cred::{CredRef, Ucred};
    use crate::proc::{ProcGlue, Thread};

    /// The test's thread.
    pub(crate) type P = &'static Thread<TestGlue>;

    /// A system call of a script.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Call {
        /// `rename(from, to)`.
        Rename(&'static str, &'static str),
        /// `mkdir(path, 0755)`.
        Mkdir(&'static str),
        /// `rmdir(path)`.
        Rmdir(&'static str),
        /// `unlink(path)`.
        Unlink(&'static str),
        /// `open(path, O_CREAT | O_EXCL)`, and its `close`.
        Create(&'static str),
        /// `link(file, name)`.
        Link(&'static str, &'static str),
        /// `symlink(text, name)`.
        Symlink(&'static str, &'static str),
        /// `mknod(path, S_IFCHR | 0644, `[`DEV`]`)`.
        Mknod(&'static str),
        /// `chmod(path, mode)`.
        Chmod(&'static str, u32),
        /// `chflags(path, schg)`: from then on not even root writes to it.
        Immutable(&'static str),
        /// Not a call that ends: another process has the vnode of the path locked until the
        /// rename waits for it ([`busy`]).
        Busy(&'static str),
    }

    use Call::{
        Busy, Chmod, Create, Immutable, Link, Mkdir, Mknod, Rename, Rmdir, Symlink, Unlink,
    };

    /// The device of [`Mknod`]: no driver has it.
    const DEV: i32 = 0x7b05;

    impl Call {
        /// Makes the call, its paths in the user slots `slot` and `slot + 1`.
        fn run(self, p: P, slot: usize) -> Result<(), Errno> {
            let path = |i: usize, s: &str| up(slot + i, s.as_bytes());
            match self {
                Rename(from, to) => sys_rename(p, path(0, from), path(1, to)),
                Mkdir(s) => sys_mkdir(p, path(0, s), 0o755),
                Rmdir(s) => sys_rmdir(p, path(0, s)),
                Unlink(s) => sys_unlink(p, path(0, s)),
                Link(file, name) => sys_link(p, path(0, file), path(1, name)),
                Symlink(text, name) => sys_symlink(p, path(0, text), path(1, name)),
                Mknod(s) => sys_mknod(p, path(0, s), S_IFCHR | 0o644, DEV),
                Create(s) => sys_open(p, path(0, s), O_CREAT | O_EXCL | O_WRONLY, 0o644)
                    .and_then(|fd| sys_close(p, fd)),
                Chmod(s, mode) => sys_chmod(p, path(0, s), mode),
                Immutable(s) => sys_chflags(p, path(0, s), SF_IMMUTABLE),
                Busy(s) => {
                    let vp = node(p, s, NOFOLLOW).ok_or(Errno::ENOENT)?;
                    busy(vp);
                    vrele(vp);
                    Ok(())
                }
            }
        }

        /// Whether one of its paths goes through a `..`.
        fn goes_up(self) -> bool {
            let up = |s: &str| s.split('/').any(|c| c == "..");
            match self {
                Rename(a, b) | Link(a, b) => up(a) || up(b),
                Symlink(_, s)
                | Mknod(s)
                | Mkdir(s)
                | Rmdir(s)
                | Unlink(s)
                | Create(s)
                | Chmod(s, _)
                | Immutable(s)
                | Busy(s) => up(s),
            }
        }

        /// The path the call makes, if it makes one.
        fn makes(self) -> Option<&'static str> {
            match self {
                Mkdir(s) | Create(s) => Some(s),
                _ => None,
            }
        }
    }

    /// How `call` ended, as the outcomes write it. A directory in use is not removed for a
    /// reason of the file system's own (ext2fs tells one being renamed by its link count).
    fn result(call: Call, r: Result<(), Errno>) -> String {
        match (call, r) {
            (_, Ok(())) => "ok".to_string(),
            (Rmdir(_), Err(Errno::EINVAL | Errno::ENOTEMPTY)) => "refused".to_string(),
            (_, Err(e)) => format!("{e:?}"),
        }
    }

    /// The vnode of `path`, referenced and unlocked.
    fn node(p: P, path: &str, follow: u64) -> Option<&'static Vnode<TestGlue>> {
        let path: &'static [u8] =
            std::boxed::Box::leak(path.as_bytes().to_vec().into_boxed_slice());
        let mut nd = ndinit(LOOKUP, follow, NiDirp::Sys(path), p);
        namei(&mut nd).ok()?;
        nd.ni_vp
    }

    /// `vp`'s link count.
    fn nlink(p: P, vp: &'static Vnode<TestGlue>) -> u32 {
        let mut va = Vattr::default();
        vn_lock(vp, LK_EXCLUSIVE).unwrap();
        let r = vop_getattr(vp, &mut va, Cred::real(p.ucred()), p);
        let _ = vop_unlock(vp);
        r.unwrap();
        va.va_nlink
    }

    /// The names in the directory `vp`, but the dots.
    fn names(p: P, vp: &'static Vnode<TestGlue>) -> Vec<String> {
        let mut out = Vec::new();
        let (mut off, mut eof) = (0, 0);
        vn_lock(vp, LK_EXCLUSIVE).unwrap();
        while eof == 0 {
            let mut buf = [0u8; 1024];
            let mut iov = [Iovec::new()];
            let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(p));
            uio.uio_offset = off;
            vop_readdir(vp, &mut uio, Cred::real(p.ucred()), &mut eof).unwrap();
            let got = 1024 - uio.uio_resid;
            let next = uio.uio_offset;
            drop(uio);
            let mut at = 0;
            while at < got {
                let reclen = usize::from(u16::from_ne_bytes([buf[at + 16], buf[at + 17]]));
                let len = usize::from(buf[at + 19]);
                let name = std::str::from_utf8(&buf[at + 24..at + 24 + len]).unwrap();
                // An entry of no file is what a removed name leaves at the start of its block.
                let ino = u64::from_ne_bytes(buf[at..at + 8].try_into().unwrap());
                if ino != 0 && name != "." && name != ".." {
                    out.push(name.to_string());
                }
                at += reclen;
            }
            // Nothing read is the end too: msdosfs stops at a directory's first free entry.
            if got == 0 {
                break;
            }
            assert!(next > off, "readdir stands still at {off}");
            off = next;
        }
        let _ = vop_unlock(vp);
        out
    }

    /// The tree below the root as [`walk`] found it.
    #[derive(Default)]
    struct Tree {
        /// Every path, directories before what they hold, and its vnode.
        paths: Vec<(String, &'static Vnode<TestGlue>)>,
        /// The subdirectories of each directory, by address.
        subdirs: BTreeMap<usize, u32>,
        /// The names of each vnode, by address.
        names: BTreeMap<usize, u32>,
    }

    /// Reads the directory `path` (its vnode `dvp`) and everything below it into `t`, checking
    /// each directory's one name and its `..`. The names of `skip` (the image's own) are left
    /// out. The vnodes are not kept referenced: nothing recycles them meanwhile.
    fn walk(
        p: P,
        path: &str,
        dvp: &'static Vnode<TestGlue>,
        skip: &BTreeSet<String>,
        t: &mut Tree,
    ) {
        for name in names(p, dvp) {
            let at = format!("{path}/{name}");
            if skip.contains(&at) {
                continue;
            }
            let vp = node(p, &at, NOFOLLOW).unwrap_or_else(|| std::panic!("{at}: no such file"));
            t.paths.push((at.clone(), vp));
            *t.names.entry(vp.addr()).or_default() += 1;
            if vp.vtype() == VDIR {
                assert_eq!(t.names[&vp.addr()], 1, "{at}: a directory with two names");
                *t.subdirs.entry(dvp.addr()).or_default() += 1;
                let up = node(p, &format!("{at}/.."), FOLLOW).unwrap();
                assert_eq!(up.addr(), dvp.addr(), "{at}/..");
                vrele(up);
                walk(p, &at, vp, skip, t);
            }
            vrele(vp);
        }
    }

    /// The directories each vnode has a name in, by address.
    type Parents = BTreeMap<usize, BTreeSet<usize>>;

    /// Adds the names below `dvp` as they are now to `up`, with no other check: another process
    /// may be in the middle of a rename.
    fn parents(p: P, path: &str, dvp: &'static Vnode<TestGlue>, up: &mut Parents) {
        for name in names(p, dvp) {
            let at = format!("{path}/{name}");
            let Some(vp) = node(p, &at, NOFOLLOW) else {
                continue;
            };
            up.entry(vp.addr()).or_default().insert(dvp.addr());
            if vp.vtype() == VDIR {
                parents(p, &at, vp, up);
            }
            vrele(vp);
        }
    }

    /// Whether `at` is `dir` or is below it by any of its names.
    fn below(up: &Parents, at: usize, dir: usize) -> bool {
        at == dir
            || up
                .get(&at)
                .is_some_and(|dirs| dirs.iter().any(|&d| below(up, d, dir)))
    }

    /// Whether the vnode `held` is locked while `wanted` is waited for in the order of its file
    /// system, by the tree as it was at that moment, `now`: a child under its directory, or, with
    /// `both` directories locked, anything but one above what is held. A vnode that is not in the
    /// tree, as the disk's or a removed one, has no order here.
    fn in_order(now: &Parents, root: usize, (held, wanted): (usize, usize), both: bool) -> bool {
        let known = |a: usize| a == root || now.contains_key(&a);
        if !known(held) || !known(wanted) {
            return true;
        }
        if both {
            !below(now, held, wanted)
        } else {
            now.get(&wanted).is_some_and(|dirs| dirs.contains(&held))
        }
    }

    /// The vnode of the directory a call finds `path`'s last name in, by address.
    fn directory(p: P, path: &str) -> Option<usize> {
        let end = path.rfind('/').unwrap_or(0);
        let vp = node(p, if end == 0 { "/" } else { &path[..end] }, FOLLOW)?;
        vrele(vp);
        Some(vp.addr())
    }

    /// What a run left: how each call ended and the tree, each file named by the path it had
    /// before the run (`new` for one the other process made).
    struct Run {
        /// The outcome, as the tables write it.
        outcome: String,
        /// The points where the other calls could be made.
        points: usize,
    }

    /// A mounted root and its file system's own names.
    pub(crate) struct World {
        /// The thread that makes every call but, in a case of its own, the rename: root's.
        p: P,
        /// Another user's thread.
        user: P,
        /// The mount.
        mp: &'static Mount<TestGlue>,
        /// The names the image came with.
        skip: BTreeSet<String>,
        /// The root's link count but its subdirectories; `None` for a file system without link
        /// counts (msdosfs).
        base: Option<u32>,
        /// Whether a rename waits for one directory with another locked (msdosfs, tmpfs).
        both: bool,
    }

    impl World {
        /// The root file system `mp` of `p`, whose renames wait for one directory at a time.
        pub(crate) fn new(p: P, mp: &'static Mount<TestGlue>) -> Self {
            World::made(p, mp, true, false)
        }

        /// [`World::new`] of a file system whose renames wait for both directories, and which has
        /// link counts or not (msdosfs).
        #[cfg(any(feature = "msdosfs", feature = "tmpfs"))]
        pub(crate) fn across(p: P, mp: &'static Mount<TestGlue>, links: bool) -> Self {
            World::made(p, mp, links, true)
        }

        fn made(p: P, mp: &'static Mount<TestGlue>, links: bool, both: bool) -> Self {
            let root = node(p, "/", FOLLOW).unwrap();
            let mut t = Tree::default();
            walk(p, "", root, &BTreeSet::new(), &mut t);
            let own = t.subdirs.get(&root.addr()).copied().unwrap_or(0);
            let base = links.then(|| nlink(p, root) - own);
            vrele(root);
            let skip = t.paths.into_iter().map(|(path, _)| path).collect();
            let user = another_thread(2);
            let mut ids = Ucred::new();
            ids.cr_uid.set(1000);
            drop(user.set_cred(CredRef::new(ids)));
            World {
                p,
                user,
                mp,
                skip,
                base,
                both,
            }
        }

        /// The end of it, for the root to be unmounted: the user leaves the current directory.
        pub(crate) fn end(self) {
            if let Some(cdir) = self.user.fd().replace_cdir(None) {
                vrele(cdir);
            }
        }

        /// The tree now, checked.
        fn tree(&self) -> Tree {
            let root = node(self.p, "/", FOLLOW).unwrap();
            let mut t = Tree::default();
            walk(self.p, "", root, &self.skip, &mut t);
            if let Some(base) = self.base {
                let own = |vp: &Vnode<TestGlue>| t.subdirs.get(&vp.addr()).copied().unwrap_or(0);
                // The image's own subdirectories of the root are in its count, not in the walk.
                let kept = self.skip.iter().filter(|s| s.matches('/').count() == 1);
                let kept = kept
                    .filter(|s| {
                        let vp = node(self.p, s, NOFOLLOW).unwrap();
                        vrele(vp);
                        vp.vtype() == VDIR
                    })
                    .count() as u32;
                assert_eq!(nlink(self.p, root), base + kept + own(root), "/: links");
                for (path, vp) in &t.paths {
                    let want = if vp.vtype() == VDIR {
                        2 + own(vp)
                    } else {
                        t.names[&vp.addr()]
                    };
                    assert_eq!(nlink(self.p, vp), want, "{path}: links");
                }
            }
            vrele(root);
            t
        }

        /// One run: `make` builds the tree; `rename` runs, and each of `other` at the point of
        /// that rename whose number `at` gives (past the last: after it), or at the next one
        /// where no rename lock is held if it is a rename that would wait for it. `by` is the
        /// thread that renames, with the names of the tree in the name cache but for `cold`.
        fn run(
            &self,
            by: P,
            make: &[Call],
            rename: Call,
            other: &[Call],
            at: &[usize],
            cold: bool,
        ) -> Run {
            let p = self.p;
            let mut kept: Vec<(&'static str, &'static Vnode<TestGlue>)> = Vec::new();
            for c in make {
                assert_eq!(c.run(p, 0), Ok(()), "{c:?}");
                if let Some(path) = c.makes() {
                    kept.push((path, node(p, path, NOFOLLOW).unwrap()));
                }
            }
            let before = self.tree();
            let root = node(p, "/", FOLLOW).unwrap();
            vrele(root);
            let now = move || {
                let mut up = Parents::new();
                parents(p, "", root, &mut up);
                up
            };
            let states = Rc::new(RefCell::new(std::vec![(0, now())]));
            let uses: Vec<u32> = kept.iter().map(|(_, vp)| vp.usecount()).collect();

            struct Other {
                /// The tree at the start and after each call, with the number of locks the rename
                /// had waited for by then.
                states: Rc<RefCell<Vec<(usize, Parents)>>>,
                point: usize,
                todo: Vec<(usize, Call)>,
                done: Vec<String>,
            }
            impl Other {
                fn go(
                    &mut self,
                    p: P,
                    last: bool,
                    busy: impl Fn(&str, &str) -> bool,
                    now: impl Fn() -> Parents,
                ) {
                    while let Some(&(at, call)) = self.todo.first() {
                        let waits = match call {
                            Rename(from, to) => busy(from, to),
                            _ => false,
                        };
                        if !last && (at > self.point || waits) {
                            break;
                        }
                        self.todo.remove(0);
                        // Two renames that pass each other: this one starts again as well.
                        let mut r = call.run(p, 2);
                        if r == Err(Errno::ERESTART) {
                            r = call.run(p, 2);
                        }
                        self.done.push(result(call, r));
                        // The look would wait for the vnode, and changes nothing.
                        if !matches!(call, Busy(_)) {
                            // After the rename: it waits for nothing any more.
                            let seen = if last { usize::MAX } else { lock_pairs_seen() };
                            self.states.borrow_mut().push((seen, now()));
                        }
                    }
                    self.point += 1;
                }
            }
            let o = Rc::new(RefCell::new(Other {
                states: Rc::clone(&states),
                point: 0,
                todo: at.iter().copied().zip(other.iter().copied()).collect(),
                done: Vec::new(),
            }));
            // Whether a rename waits for the rename lock: another one has it, and this one moves
            // a directory to another (with `both`, any file).
            let (mp, both) = (self.mp, self.both);
            let waits = move |from: &str, to: &str| {
                vfs_rename_busy(mp)
                    && directory(p, from) != directory(p, to)
                    && (both
                        || node(p, from, NOFOLLOW).is_some_and(|vp| {
                            vrele(vp);
                            vp.vtype() == VDIR
                        }))
            };
            let o2 = Rc::clone(&o);
            let mut rounds = 0;
            if cold {
                cache_purge(root);
                for (_, vp) in &before.paths {
                    cache_purge(vp);
                }
            }
            watch_locks(&[]);
            on_lock(move || {
                TestGlue::set_curproc(Some(p));
                o2.borrow_mut().go(p, false, waits, now);
                TestGlue::set_curproc(Some(by));
            });
            TestGlue::set_curproc(Some(by));
            let r = loop {
                match rename.run(by, 0) {
                    Err(Errno::ERESTART) => {
                        rounds += 1;
                        assert!(
                            rounds <= other.len(),
                            "{rename:?} runs again with nothing changed ({other:?} at {at:?})"
                        );
                    }
                    r => break r,
                }
            };
            TestGlue::set_curproc(Some(p));
            busy_over();
            let pairs = lock_pairs();
            assert!(!vfs_rename_busy(self.mp), "the rename lock was left held");
            let mut o = o.borrow_mut();
            let points = o.point;
            o.go(p, true, |_, _| false, now);
            busy_over();

            let after = self.tree();
            let states = states.borrow();
            for (i, &(held, wanted)) in pairs.iter().enumerate() {
                let then = states.iter().rfind(|(seen, _)| *seen <= i).unwrap();
                let name = |a: usize| {
                    let all = before.paths.iter().chain(&after.paths);
                    all.clone()
                        .find(|(_, vp)| vp.addr() == a)
                        .map_or("?", |(path, _)| path.as_str())
                };
                assert!(
                    in_order(&then.1, root.addr(), (held, wanted), self.both),
                    "{rename:?} holds {} and waits for {} ({other:?} at {at:?})",
                    name(held),
                    name(wanted)
                );
            }
            for ((path, vp), n) in kept.iter().zip(&uses) {
                assert_eq!(
                    vp.usecount(),
                    *n,
                    "references of {path} ({other:?} at {at:?})"
                );
            }

            let label = |vp: &Vnode<TestGlue>| {
                let old = kept.iter().find(|(_, k)| k.addr() == vp.addr());
                old.map_or("new", |(path, _)| &path[1..])
            };
            let mut out: Vec<String> = after
                .paths
                .iter()
                .map(|(path, vp)| format!("{}={}", &path[1..], label(vp)))
                .collect();
            out.sort();
            let mut ends = std::vec![result(rename, r)];
            ends.extend(o.done.iter().cloned());
            let outcome = format!("{}: {}", ends.join(" "), out.join(" "));
            let outcome = outcome.trim_end().to_string();

            for (_, vp) in kept {
                vrele(vp);
            }
            if other.iter().any(|c| matches!(c, Immutable(_))) {
                for (path, _) in &after.paths {
                    assert_eq!(sys_chflags(p, up(0, path.as_bytes()), 0), Ok(()));
                }
            }
            for (path, vp) in after.paths.iter().rev() {
                let path = up(0, path.as_bytes());
                let r = if vp.vtype() == VDIR {
                    sys_rmdir(p, path)
                } else {
                    sys_unlink(p, path)
                };
                assert_eq!(r, Ok(()), "{outcome}: cleaning up");
            }
            Run { outcome, points }
        }

        /// Every way `rename` and the calls of `other`, made at any of its points, may end.
        fn outcomes(&self, by: P, make: &[Call], rename: Call, other: &[Call]) -> BTreeSet<String> {
            let mut all = BTreeSet::new();
            // A `..` is found by the name cache or by the file system, each with locks of its own.
            for cold in [false, true] {
                if cold && !rename.goes_up() {
                    break;
                }
                let points = self.run(by, make, rename, &[], &[], cold).points;
                let mut at = std::vec![0; other.len()];
                loop {
                    all.insert(self.run(by, make, rename, other, &at, cold).outcome);
                    // The next non-decreasing choice of points.
                    let Some(i) = at.iter().rposition(|&a| a < points) else {
                        break;
                    };
                    let next = at[i] + 1;
                    at[i..].fill(next);
                }
            }
            all
        }
    }

    /// A rename, what another process does meanwhile and every way the two may end: how the
    /// rename ended, how the others did, and the tree, each file with the name it had before.
    struct Case {
        /// What makes the tree.
        make: &'static [Call],
        /// The rename (or, for a path that ends in `..`, another call that writes).
        rename: Call,
        /// The other process's calls.
        other: &'static [Call],
        /// The outcomes, in order. One with a `?` before it is not every file system's: of one
        /// that finds the source again where another looks its path up again, or msdosfs's
        /// refusal of the root (`EROFS`).
        ends: &'static [&'static str],
    }

    /// The cases of docs/OPENBSD_BUGS.md, rows 1016, 1017 and 1019, and their neighbours. No end
    /// comes from a call made between the writing of the new name and the removal of the old one:
    /// the source's directory is locked for all of that time (row 1030).
    const CASES: &[Case] = &[
        // A directory's name is another directory's, or no one's, by the time it is looked up again.
        Case {
            make: &[Mkdir("/a")],
            rename: Rename("/a", "/b"),
            other: &[Rmdir("/a"), Mkdir("/a")],
            ends: &[
                "ENOENT ok ok: a=new",
                "ok ENOENT ok: a=new b=a",
                "ok ok ok: b=new",
                "ok refused EEXIST: b=a",
                "ok refused ok: a=new b=a",
            ],
        },
        // Two renames of one directory.
        Case {
            make: &[Mkdir("/a")],
            rename: Rename("/a", "/b"),
            other: &[Rename("/a", "/c")],
            ends: &["ENOENT ok: c=a", "ok EINVAL: b=a", "ok ENOENT: b=a"],
        },
        // The new name is made.
        Case {
            make: &[Mkdir("/a")],
            rename: Rename("/a", "/b"),
            other: &[Mkdir("/b")],
            ends: &["ok EEXIST: b=a", "ok ok: b=a"],
        },
        // The new name is made, a file's.
        Case {
            make: &[Mkdir("/a")],
            rename: Rename("/a", "/b"),
            other: &[Create("/b")],
            ends: &["ENOTDIR ok: a=a b=new", "ok EEXIST: b=a"],
        },
        // The directory to replace is removed.
        Case {
            make: &[Mkdir("/a"), Mkdir("/b")],
            rename: Rename("/a", "/b"),
            other: &[Rmdir("/b")],
            ends: &["ok ok:", "ok ok: b=a"],
        },
        // The file to replace is another one.
        Case {
            make: &[Create("/f"), Create("/g")],
            rename: Rename("/f", "/g"),
            other: &[Unlink("/g"), Create("/g")],
            ends: &["ok ok EEXIST: g=f", "ok ok ok: g=f", "ok ok ok: g=new"],
        },
        // The file is unlinked.
        Case {
            make: &[Mkdir("/d"), Create("/f")],
            rename: Rename("/f", "/d/g"),
            other: &[Unlink("/f")],
            ends: &["ENOENT ok: d=d", "ok ENOENT: d/g=f d=d", "ok ok: d/g=f d=d"],
        },
        // Each directory into the other (row 1017).
        Case {
            make: &[Mkdir("/a"), Mkdir("/b")],
            rename: Rename("/a", "/b/c"),
            other: &[Rename("/b", "/a/d")],
            ends: &["ENOENT ok: a/d=b a=a", "ok ENOENT: b/c=a b=b"],
        },
        // The same, one level down.
        Case {
            make: &[Mkdir("/a"), Mkdir("/b"), Mkdir("/b/c")],
            rename: Rename("/a", "/b/c/x"),
            other: &[Rename("/b/c", "/a/c")],
            ends: &[
                "ENOENT ok: a/c=b/c a=a b=b",
                "ok ENOENT: b/c/x=a b/c=b/c b=b",
            ],
        },
        // The directory to move into is removed.
        Case {
            make: &[Mkdir("/a"), Mkdir("/d")],
            rename: Rename("/a", "/d/x"),
            other: &[Rmdir("/d")],
            ends: &["ENOENT ok: a=a", "ok refused: d/x=a d=d"],
        },
        // The same, for a file.
        Case {
            make: &[Create("/f"), Mkdir("/d")],
            rename: Rename("/f", "/d/x"),
            other: &[Rmdir("/d")],
            ends: &["ENOENT ok: f=f", "ok refused: d/x=f d=d"],
        },
        // The directory to replace and the one it is in are removed.
        Case {
            make: &[Mkdir("/a"), Mkdir("/d"), Mkdir("/d/b")],
            rename: Rename("/a", "/d/b"),
            other: &[Rmdir("/d/b"), Rmdir("/d")],
            ends: &["ENOENT ok ok: a=a", "ok ok ok:", "ok ok refused: d/b=a d=d"],
        },
        // The directory to move out of is moved.
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/a"), Mkdir("/e")],
            rename: Rename("/d/a", "/e/a"),
            other: &[Rename("/d", "/e/d")],
            ends: &["ENOENT ok: e/d/a=d/a e/d=d e=e", "ok ok: e/a=d/a e/d=d e=e"],
        },
        // The source's name is by then of a directory above the target's.
        Case {
            make: &[Mkdir("/a"), Create("/a/x"), Mkdir("/a/y"), Mkdir("/a/y/z")],
            rename: Rename("/a/x", "/a/y/z/t"),
            other: &[Unlink("/a/x"), Rename("/a/y", "/a/x")],
            ends: &[
                "?EINVAL ok ok: a/x/z=a/y/z a/x=a/y a=a",
                "ENOENT ok ok: a/x/z=a/y/z a/x=a/y a=a",
                "ok ENOENT ok: a/x/z/t=a/x a/x/z=a/y/z a/x=a/y a=a",
                "ok ok ok: a/x/z/t=a/x a/x/z=a/y/z a/x=a/y a=a",
            ],
        },
        // Two renames of one file: both names are left, as in the C (row 1031).
        Case {
            make: &[Create("/f")],
            rename: Rename("/f", "/g"),
            other: &[Rename("/f", "/h")],
            ends: &["ENOENT ok: h=f", "ok ENOENT: g=f", "ok ok: g=f h=f"],
        },
        // Each file over the other.
        Case {
            make: &[Mkdir("/d"), Mkdir("/e"), Create("/d/f"), Create("/e/g")],
            rename: Rename("/d/f", "/e/g"),
            other: &[Rename("/e/g", "/d/f")],
            ends: &["ok ok: d/f=d/f d=d e=e", "ok ok: d=d e/g=e/g e=e"],
        },
        // The file to replace is a directory by now, with another name of the source in it.
        Case {
            make: &[Create("/x"), Create("/y")],
            rename: Rename("/x", "/y"),
            other: &[Unlink("/y"), Mkdir("/y"), Link("/x", "/y/g")],
            ends: &[
                "EISDIR ok ok ok: x=x y/g=x y=new",
                "ok ok EEXIST ENOENT: y=x",
                "ok ok ok ENOENT: y=new",
            ],
        },
        // A directory into itself.
        Case {
            make: &[Mkdir("/a"), Mkdir("/a/b")],
            rename: Rename("/a", "/a/b/c"),
            other: &[],
            ends: &["EINVAL: a/b=a/b a=a"],
        },
        // A path that ends in `..` looks up from below: the parent is waited for with nothing
        // held, and the directory below it may be gone or elsewhere by then (row 1032).
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Rename("/d/e/..", "/x"),
            other: &[Rmdir("/d/e"), Rmdir("/d")],
            ends: &["EINVAL ok ok:", "ENOENT ok ok:"],
        },
        Case {
            make: &[Mkdir("/a"), Mkdir("/d"), Mkdir("/d/e")],
            rename: Rename("/a", "/d/e/.."),
            other: &[Rmdir("/d/e"), Rmdir("/d")],
            ends: &["EINVAL ok ok: a=a", "ENOENT ok ok: a=a"],
        },
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Rmdir("/d/e/.."),
            other: &[Rename("/d/e", "/x")],
            ends: &[
                "EBUSY ok: d=d x=d/e",
                "ENOENT ok: d=d x=d/e",
                "?EROFS ok: d=d x=d/e",
                "refused ok: d=d x=d/e",
            ],
        },
        // The parent is below the directory by then: it is empty but for its `..`, and nothing
        // may be done with the slot that `..` had (row 1032).
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Rmdir("/d/e/.."),
            other: &[Rename("/d/e", "/x"), Rename("/d", "/x/d")],
            ends: &[
                "EBUSY ok ok: x/d=d x=d/e",
                "ENOENT ok ok: x/d=d x=d/e",
                "?EROFS ok ok: x/d=d x=d/e",
                "refused ok ok: x/d=d x=d/e",
            ],
        },
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Rename("/d/e/..", "/y"),
            other: &[Rename("/d/e", "/x"), Rename("/d", "/x/d")],
            ends: &[
                "EINVAL ok ok: x/d=d x=d/e",
                "ENOENT ok ok: x/d=d x=d/e",
                "?EROFS ok ok: x/d=d x=d/e",
            ],
        },
        Case {
            make: &[Mkdir("/a"), Mkdir("/d"), Mkdir("/d/e")],
            rename: Rename("/a", "/d/e/.."),
            other: &[Rename("/d/e", "/x"), Rename("/d", "/x/d")],
            ends: &[
                "EINVAL ok ok: a=a x/d=d x=d/e",
                "ENOENT ok ok: a=a x/d=d x=d/e",
                "?EROFS ok ok: a=a x/d=d x=d/e",
            ],
        },
        // The same for a name to make, whose `..` is there already (row 1059).
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Mkdir("/d/e/.."),
            other: &[Rename("/d/e", "/x"), Rename("/d", "/x/d")],
            ends: &["EEXIST ok ok: x/d=d x=d/e", "ENOENT ok ok: x/d=d x=d/e"],
        },
        // On the way to a name the parent alone is locked, and when it is not the directory's any
        // more the lookup is made again; the name cache never has the old one (row 1060).
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Create("/d/e/../f"),
            other: &[Rename("/d/e", "/x")],
            ends: &[
                "ENOENT ok: d=d x=d/e",
                "ok ok: d/f=new d=d x=d/e",
                "ok ok: d=d f=new x=d/e",
            ],
        },
        // Both gone: the parent has no name left, but its number is not free while someone (here
        // the test) has it; on msdosfs its clusters are, and no name goes there (row 1060).
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/e")],
            rename: Create("/d/e/../f"),
            other: &[Rmdir("/d/e"), Rmdir("/d")],
            ends: &["ENOENT ok ok:", "ok ok refused: d/f=new d=d"],
        },
        // The same when the directory was not removed but replaced (row 1060). What replaced it
        // may be the one whose `..` is looked up, by then of the root.
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/t"), Mkdir("/s")],
            rename: Create("/d/t/../f"),
            other: &[Rename("/s", "/d/t"), Rename("/d/t", "/x"), Rmdir("/d")],
            ends: &[
                "ENOENT ok ok ok: x=s",
                "ok ok ok ok: f=new x=s",
                "ok ok ok refused: d/f=new d=d x=s",
            ],
        },
        // The names that cannot be renamed.
        Case {
            make: &[Mkdir("/d")],
            rename: Rename("/d/.", "/x"),
            other: &[],
            ends: &["EINVAL: d=d"],
        },
    ];

    /// The source's directory may not be written to any more, or not its names taken away, at any
    /// point of a rename: it is not begun then, and there is one name (row 1030). A case with a
    /// [`Chmod`] is another user's rename.
    const REFUSED: &[Case] = &[
        // A directory, to another one: both names would be on the disk.
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/a"), Mkdir("/e")],
            rename: Rename("/d/a", "/e/a"),
            other: &[Immutable("/d")],
            ends: &["EPERM ok: d/a=d/a d=d e=e", "ok ok: d=d e/a=d/a e=e"],
        },
        // In its own.
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/a")],
            rename: Rename("/d/a", "/d/b"),
            other: &[Immutable("/d")],
            ends: &["EPERM ok: d/a=d/a d=d", "ok ok: d/b=d/a d=d"],
        },
        // Over another: it is still there.
        Case {
            make: &[Mkdir("/d"), Mkdir("/d/a"), Mkdir("/e"), Mkdir("/e/a")],
            rename: Rename("/d/a", "/e/a"),
            other: &[Immutable("/d")],
            ends: &[
                "EPERM ok: d/a=d/a d=d e/a=e/a e=e",
                "ok ok: d=d e/a=d/a e=e",
            ],
        },
        // A file.
        Case {
            make: &[Mkdir("/d"), Create("/d/f"), Mkdir("/e"), Create("/e/f")],
            rename: Rename("/d/f", "/e/f"),
            other: &[Immutable("/d")],
            ends: &[
                "EPERM ok: d/f=d/f d=d e/f=e/f e=e",
                "ok ok: d=d e/f=d/f e=e",
            ],
        },
        // The target's directory.
        Case {
            make: &[Mkdir("/d"), Create("/d/f"), Mkdir("/e")],
            rename: Rename("/d/f", "/e/f"),
            other: &[Immutable("/e")],
            ends: &["EPERM ok: d/f=d/f d=d e=e", "ok ok: d=d e/f=d/f e=e"],
        },
        // The source's directory takes no writes of another user's.
        Case {
            make: &[
                Mkdir("/d"),
                Mkdir("/d/a"),
                Mkdir("/e"),
                Chmod("/d", 0o777),
                Chmod("/d/a", 0o777),
                Chmod("/e", 0o777),
            ],
            rename: Rename("/d/a", "/e/a"),
            other: &[Chmod("/d", 0o755)],
            ends: &["EACCES ok: d/a=d/a d=d e=e", "ok ok: d=d e/a=d/a e=e"],
        },
        // It is sticky, and the file root's.
        Case {
            make: &[
                Mkdir("/d"),
                Create("/d/f"),
                Mkdir("/e"),
                Chmod("/d", 0o777),
                Chmod("/e", 0o777),
            ],
            rename: Rename("/d/f", "/e/f"),
            other: &[Chmod("/d", 0o1777)],
            ends: &["EPERM ok: d/f=d/f d=d e=e", "ok ok: d=d e/f=d/f e=e"],
        },
    ];

    /// The source's directory, or the directory to move, is in use when the rename has the target
    /// locked: it lets the target go, waits for that one alone and starts step 2 again, since the
    /// other process may want what the rename has. The end is the same, and no lock was waited
    /// for with another held ([`World::run`]'s check of the order).
    pub(crate) fn check_busy(w: &World) {
        let make = &[Mkdir("/d"), Mkdir("/d/a"), Create("/d/f"), Mkdir("/e")];
        let cases = [
            (
                Rename("/d/a", "/e/a"),
                "/d",
                "ok ok: d/f=d/f d=d e/a=d/a e=e",
            ),
            (
                Rename("/d/a", "/e/a"),
                "/d/a",
                "ok ok: d/f=d/f d=d e/a=d/a e=e",
            ),
            (
                Rename("/d/f", "/e/f"),
                "/d",
                "ok ok: d/a=d/a d=d e/f=d/f e=e",
            ),
            // The directory whose `..` is wanted, once the parent is locked.
            (
                Rmdir("/d/a/.."),
                "/d/a",
                "refused ok: d/a=d/a d/f=d/f d=d e=e",
            ),
            (
                Mkdir("/d/a/.."),
                "/d/a",
                "EEXIST ok: d/a=d/a d/f=d/f d=d e=e",
            ),
        ];
        for ((rename, held, end), cold) in cases.into_iter().flat_map(|c| [(c, false), (c, true)]) {
            let quiet = w.run(w.p, make, rename, &[], &[], cold).points;
            let mut most = quiet;
            // Every point of the rename: past the last one the paths are others.
            for at in 0..quiet {
                let r = w.run(w.p, make, rename, &[Busy(held)], &[at], cold);
                assert_eq!(r.outcome, end, "{rename:?} with {held} in use at {at}");
                most = most.max(r.points);
            }
            assert!(most > quiet, "{rename:?} never waited for {held} alone");
        }
    }

    /// Runs every case on `w`. With `every`, each outcome is seen as well: ffs's run, which
    /// has a point between any two steps; another file system may take several at once.
    pub(crate) fn check_all(w: &World, every: bool) {
        let mut wrong = Vec::new();
        // msdosfs has no links, no flags and no modes.
        let refused = if w.base.is_none() { &[] } else { REFUSED };
        for c in CASES.iter().chain(refused) {
            if w.base.is_none() && c.other.iter().any(|c| matches!(c, Link(..))) {
                continue;
            }
            let user = c.other.iter().any(|c| matches!(c, Chmod(..)));
            let by = if user { w.user } else { w.p };
            let got = w.outcomes(by, c.make, c.rename, c.other);
            // Those of `every` file system, and the others' too.
            let own = c.ends.iter().filter(|e| !(every && e.starts_with('?')));
            let ends: BTreeSet<String> = own.map(|e| e.trim_start_matches('?').into()).collect();
            if !got.is_subset(&ends) || (every && got != ends) {
                wrong.push(format!(
                    "{:?} against {:?}\n   got {got:#?}\n  want {ends:#?}",
                    c.rename, c.other
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The root of a file system mounted in the source's directory is no name of that
    /// directory's file system: `error` (row 1020), with everything given back.
    pub(crate) fn check_mount_point(w: &World, error: Errno) {
        let p = w.p;
        assert_eq!(Mkdir("/m").run(p, 0), Ok(()));
        let mp = mount_on(node(p, "/m", NOFOLLOW).unwrap());
        assert_eq!(Rename("/m", "/m/a/x").run(p, 0), Err(error));
        // One of its directory's own type: what the C asks of the target and of the source comes
        // first.
        if error == Errno::EINVAL && w.base.is_some() {
            for c in [
                Mkdir("/d"),
                Mkdir("/d/r"),
                Mkdir("/e"),
                Mkdir("/e/t"),
                Mkdir("/e/u"),
                Immutable("/e/u"),
            ] {
                assert_eq!(c.run(p, 0), Ok(()));
            }
            for (to, want) in [("/e/t", error), ("/e/u", Errno::EPERM), ("/e/new", error)] {
                assert_eq!(rename_mounted(w, mp, "/d/r", to), Err(want), "{to}");
            }
            assert_eq!(Immutable("/d/r").run(p, 0), Ok(()));
            let got = rename_mounted(w, mp, "/d/r", "/e/t");
            assert_eq!(got, Err(Errno::EPERM));
            let flags = |path: &str, f| sys_chflags(p, up(0, path.as_bytes()), f);
            for path in ["/d/r", "/e/u"] {
                assert_eq!(flags(path, 0), Ok(()));
            }
            // An append-only directory keeps its names, a mounted root's among them.
            assert_eq!(flags("/d", SF_APPEND), Ok(()));
            let got = rename_mounted(w, mp, "/d/r", "/e/t");
            assert_eq!(got, Err(Errno::EPERM));
            assert_eq!(flags("/d", 0), Ok(()));
            // Everything as it was: rmdir refuses one that is gone or whose links are not two.
            for path in ["/d/r", "/d", "/e/t", "/e/u", "/e"] {
                assert_eq!(Rmdir(path).run(p, 0), Ok(()));
            }
        }
        vfs_busy(mp, VB_WRITE | VB_WAIT).unwrap();
        dounmount(mp, 0, p).unwrap();
        assert_eq!(Rmdir("/m").run(p, 0), Ok(()));
        w.tree();
    }

    /// A directory that a path's last `..` found is not removed even when it is empty and in the
    /// parent that is given (row 1032): `ISDOTDOT` alone refuses it, whatever the lookup, which
    /// let go of the directory it was in, still knows of it.
    pub(crate) fn check_rmdir_dotdot(w: &World) {
        let p = w.p;
        assert_eq!(Mkdir("/d").run(p, 0), Ok(()));
        assert_eq!(Mkdir("/d/e").run(p, 0), Ok(()));
        let mut nd = ndinit(DELETE, LOCKPARENT | LOCKLEAF, NiDirp::Sys(b"/d/e"), p);
        namei(&mut nd).unwrap();
        nd.ni_cnd.cn_flags |= ISDOTDOT;
        let (dvp, vp) = (nd.ni_dvp.unwrap(), nd.ni_vp.unwrap());
        assert_eq!(vop_rmdir(dvp, vp, &mut nd.ni_cnd), Err(Errno::ENOTEMPTY));
        assert_eq!(Rmdir("/d/e").run(p, 0), Ok(()));
        assert_eq!(Rmdir("/d").run(p, 0), Ok(()));
        w.tree();
    }

    /// `rename(from, to)` as if `from` were the root of a file system mounted there, of the type of
    /// the directory that has its name: that directory, once the names are found, is told to be of
    /// `mp`.
    fn rename_mounted(
        w: &World,
        mp: &'static Mount<TestGlue>,
        from: &'static str,
        to: &'static str,
    ) -> Result<(), Errno> {
        let find = |op, flags, path: &'static str| {
            let path = NiDirp::Sys(path.as_bytes());
            let mut nd = ndinit(op, flags | SAVESTART, path, w.p);
            namei(&mut nd).unwrap();
            nd
        };
        let mut f = find(DELETE, WANTPARENT, from);
        let mut t = find(RENAME, LOCKPARENT | LOCKLEAF | NOCACHE, to);
        let (dir, vp) = (f.ni_dvp.unwrap(), f.ni_vp.unwrap());
        vref(dir);
        insmntque(dir, Some(mp));
        let tdvp = t.ni_dvp.unwrap();
        let r = vop_rename(dir, vp, &mut f.ni_cnd, tdvp, t.ni_vp, &mut t.ni_cnd);
        insmntque(dir, Some(w.mp));
        vrele(dir);
        for nd in [&mut f, &mut t] {
            vrele(nd.ni_startdir.unwrap());
            drop(nd.ni_cnd.take_pnbuf());
        }
        r
    }

    /// A lookup of `..` in `dvp` by the file system, not the name cache.
    fn dotdot_of(p: P, dvp: &'static Vnode<TestGlue>) -> Result<(), Errno> {
        vn_lock(dvp, LK_EXCLUSIVE)?;
        let mut cnp = Componentname::new(LOOKUP, ISDOTDOT, p, Cred::real(p.ucred()));
        cnp.set_name_lit(b"..");
        let mut up = None;
        let r = vop_lookup(dvp, &mut up, &mut cnp);
        if cnp.cn_flags & PDIRUNLOCK == 0 {
            let _ = vop_unlock(dvp);
        }
        up.into_iter().for_each(vput);
        r
    }

    /// The directory that a rename replaces cannot be emptied, by which time its name is the
    /// source's: the rename is finished all the same, with one name and its links, and ends with
    /// that error (row 1058). `broken` has the next truncate fail with `error`.
    /// With damage found then, the file system is read-only, and that is the end of the check.
    pub(crate) fn check_not_emptied(
        w: &World,
        error: Errno,
        targets: &[&'static str],
        broken: impl Fn(),
    ) {
        let p = w.p;
        for &to in targets {
            for c in ["/d", "/d/a", "/d/a/x", "/e", to].map(Mkdir) {
                assert_eq!(c.run(p, 0), Ok(()));
            }
            let [source, old] = ["/d/a", to].map(|s| node(p, s, NOFOLLOW).unwrap());
            broken();
            assert_eq!(Rename("/d/a", to).run(p, 0), Err(error), "{to}");
            assert!(node(p, "/d/a", NOFOLLOW).is_none(), "{to}: two names");
            let now = node(p, to, NOFOLLOW).unwrap();
            assert_eq!(now.addr(), source.addr(), "{to}");
            assert_eq!(
                dotdot_of(p, old),
                Err(Errno::ENOENT),
                "{to}: it has no parent"
            );
            for vp in [source, now, old] {
                vrele(vp);
            }
            w.tree();
            if w.mp.is_damaged() {
                return;
            }
            let x: &'static str = std::boxed::Box::leak(format!("{to}/x").into_boxed_str());
            for path in [x, to, "/e", "/d"] {
                assert_eq!(Rmdir(path).run(p, 0), Ok(()), "{path}");
            }
        }
    }

    /// A call whose write of a directory's block fails ends with that error, and what the block
    /// still names has as many links as names (row 1068). `fail` has the transfers of a disk
    /// block fail, or none; `more` other names of 60 bytes are in the directory (for ffs to hash
    /// it).
    pub(crate) fn check_entry_not_written(w: &World, more: usize, fail: impl Fn(Option<Daddr>)) {
        let p = w.p;
        for c in ["/d", "/e", "/d/r", "/d/s"].map(Mkdir) {
            assert_eq!(c.run(p, 0), Ok(()));
        }
        let long: Vec<&'static str> = (0..more).map(|i| &*format!("/d/{i:0>60}").leak()).collect();
        for c in ["/d/f", "/d/g", "/e/h"]
            .into_iter()
            .chain(long.iter().copied())
        {
            assert_eq!(Create(c).run(p, 0), Ok(()));
        }
        for call in [
            Rename("/e/h", "/d/f"),
            Rename("/d/g", "/d/f"),
            Rename("/d/r", "/d/s"),
            Unlink("/d/g"),
            Rmdir("/d/r"),
            // The new name is on the disk, and the old one stays there.
            Rename("/d/g", "/e/g"),
        ] {
            let d = node(p, "/d", NOFOLLOW).unwrap();
            // The block in the cache, and where it is on the disk.
            assert!(names(p, d).len() > more);
            let mut at = 0;
            vn_lock(d, LK_EXCLUSIVE).unwrap();
            vop_bmap(d, 0, None, Some(&mut at), None).unwrap();
            let _ = vop_unlock(d);
            fail(Some(at));
            assert_eq!(call.run(p, 0), Err(Errno::EIO), "{call:?}");
            fail(None);
            vrele(d);
            // Every name is there, by the file system's own lookup, and the counts are theirs.
            cache_purge(d);
            let t = w.tree();
            for path in ["/d/f", "/d/g", "/d/r", "/d/s", "/e/h"] {
                assert!(t.paths.iter().any(|(s, _)| s == path), "{call:?}: {path}");
            }
        }
        for path in ["/d/f", "/d/g", "/e/g", "/e/h"].into_iter().chain(long) {
            assert_eq!(Unlink(path).run(p, 0), Ok(()), "{path}");
        }
        for path in ["/d/r", "/d/s", "/d", "/e"] {
            assert_eq!(Rmdir(path).run(p, 0), Ok(()), "{path}");
        }
        w.tree();
    }

    /// The calls that write a name in `/d`, `/d/new`, for [`check_not_cut`].
    pub(crate) const CUTS: [Call; 10] = [
        Create("/d/new"),
        Mkdir("/d/new"),
        Mknod("/d/new"),
        Symlink("text", "/d/new"),
        Link("/e/f", "/d/new"),
        Link("/d/f", "/d/new"),
        Rename("/e/f", "/d/new"),
        Rename("/d/f", "/d/new"),
        Rename("/e/s", "/d/new"),
        Rename("/d/s", "/d/new"),
    ];

    /// A `call` of [`CUTS`] whose name is written, and whose directory is then not shortened to
    /// its last one, is done, to its last step (row 1285). `broken` has the next truncate fail,
    /// and `damage` says that it finds the file system damaged, which is read-only then.
    pub(crate) fn check_not_cut(w: &World, call: Call, broken: impl Fn(), damage: bool) {
        let p = w.p;
        for c in ["/d", "/e", "/d/s", "/e/s"].map(Mkdir) {
            assert_eq!(c.run(p, 0), Ok(()));
        }
        // More than a block of names, the first ones kept.
        let long: Vec<&'static str> = (0..80).map(|i| &*format!("/d/{i:0>60}").leak()).collect();
        for c in ["/d/f", "/e/f"].map(Create) {
            assert_eq!(c.run(p, 0), Ok(()));
        }
        for path in &long {
            assert_eq!(Link("/e/f", path).run(p, 0), Ok(()));
        }
        for path in &long[2..] {
            assert_eq!(Unlink(path).run(p, 0), Ok(()));
        }
        let d = node(p, "/d", NOFOLLOW).unwrap();
        let attr = |vp: &'static Vnode<TestGlue>| {
            let mut va = Vattr::default();
            vn_lock(vp, LK_EXCLUSIVE).unwrap();
            vop_getattr(vp, &mut va, Cred::real(p.ucred()), p).unwrap();
            let _ = vop_unlock(vp);
            va
        };
        let size = attr(d).va_size;
        assert!(size > 4096);
        let from = match call {
            Rename(from, _) | Link(from, _) => Some((from, node(p, from, NOFOLLOW).unwrap())),
            _ => None,
        };

        broken();
        let r = call.run(p, 0);
        assert_eq!(w.mp.is_damaged(), damage, "{call:?}");
        assert_eq!(r, Ok(()), "{call:?}");
        assert_eq!(attr(d).va_size, size, "{call:?}: it was not cut");
        for cold in [false, true] {
            if cold {
                cache_purge(d);
            }
            // The names, the links and each `..`.
            let t = w.tree();
            let there = |name: &str| t.paths.iter().any(|(s, _)| s == name);
            assert!(there("/d/new"), "{call:?}");
            for path in ["/d/f", "/e/f", "/d/s", "/e/s", long[0], long[1]] {
                let gone = matches!(call, Rename(from, _) if from == path);
                assert_eq!(there(path), !gone, "{call:?}: {path}");
            }
            assert!(node(p, "/d/none", NOFOLLOW).is_none());
        }
        let new = node(p, "/d/new", NOFOLLOW).unwrap();
        if let Some((_, vp)) = from {
            assert_eq!(vp.addr(), new.addr(), "{call:?}");
            vrele(vp);
        }
        if matches!(call, Mknod(_)) {
            assert_eq!(attr(new).va_rdev, DEV);
        }
        vrele(new);
        // The next name: refused, or it shortens the directory.
        let next = Create("/d/next").run(p, 0);
        if damage {
            assert_eq!(next, Err(Errno::EROFS), "{call:?}");
            vrele(d);
            return;
        }
        assert_eq!(next, Ok(()), "{call:?}");
        assert!(attr(d).va_size < size, "{call:?}");
        vrele(d);
        w.tree();
        for path in ["/d/new", "/d/next", "/d/f", "/e/f", long[0], long[1]] {
            if Unlink(path).run(p, 0).is_err() {
                let isdir = Rmdir(path).run(p, 0).is_ok();
                assert!(
                    isdir || node(p, path, NOFOLLOW).is_none(),
                    "{call:?}: {path}"
                );
            }
        }
        for path in ["/d/s", "/e/s", "/d", "/e"] {
            if node(p, path, NOFOLLOW).map(vrele).is_some() {
                assert_eq!(Rmdir(path).run(p, 0), Ok(()), "{call:?}: {path}");
            }
        }
    }

    /// A target whose `..` entries go round for ever, as a damaged disk's may, is `EINVAL`
    /// (row 1019), and the source is as it was. `dotdot(dir, parent)` writes the entry.
    pub(crate) fn check_cycle(
        w: &World,
        dotdot: impl Fn(&'static Vnode<TestGlue>, &'static Vnode<TestGlue>),
    ) {
        let p = w.p;
        for c in [Mkdir("/a"), Mkdir("/a/b"), Mkdir("/s")] {
            assert_eq!(c.run(p, 0), Ok(()));
        }
        let [root, a, b] = ["/", "/a", "/a/b"].map(|s| node(p, s, FOLLOW).unwrap());
        dotdot(a, b);
        assert_eq!(Rename("/s", "/a/b/x").run(p, 0), Err(Errno::EINVAL));
        dotdot(a, root);
        for vp in [root, a, b] {
            vrele(vp);
        }
        w.tree();
        for c in [Rmdir("/a/b"), Rmdir("/a"), Rmdir("/s")] {
            assert_eq!(c.run(p, 0), Ok(()));
        }
    }

    /// [`check_cycle`]'s `dotdot` for the 4.2BSD directory format (ffs, ext2fs): the inode of
    /// the second entry, after a first one of twelve bytes.
    pub(crate) fn ufs_dotdot(dir: &'static Vnode<TestGlue>, parent: &'static Vnode<TestGlue>) {
        let ino = vtoi(parent).i_number.to_le_bytes();
        vn_lock(dir, LK_EXCLUSIVE).unwrap();
        TestGlue::with_curproc(|p| {
            vn_rdwr(
                UioRw::UIO_WRITE,
                dir,
                RdwrBuf::KernelRead(&ino),
                12,
                IO_NODELOCKED | IO_SYNC,
                Cred::real(p.unwrap().ucred()),
                None,
                p,
            )
        })
        .unwrap();
        let _ = vop_unlock(dir);
        cache_purge(dir);
    }
}
/* </CODE> */

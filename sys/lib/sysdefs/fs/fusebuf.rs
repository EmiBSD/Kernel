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
 * Copyright (c) 2013 Sylvestre Gallon
 * Copyright (c) 2013 Martin Pieuchot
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
//! `<sys/fusebuf.h>`'s protocol: the constants and the `struct fuse_*` wire structures that
//! fuse(4) and the userland file system daemon (libfuse) exchange over `/dev/fuse0`, the Linux
//! FUSE kernel interface 7.19 that OpenBSD somewhat emulates. The kernel's request buffer,
//! `struct fusebuf`, is `kernel::fs::fuse::fusebuf_h`'s.
//!
//! Upstream: sys/sys/fusebuf.h @ 3ce1f3f79392
//! LZ: sys/sys/fusebuf.rs@3c62ede68802
//!
//! ## Deviations
//! - `FUSE_NAME_OFFSET`, `FUSE_DIRENT_ALIGN` and `FUSE_DIRENT_SIZE` are a constant and
//!   `const fn`s (LZ's).
//! - `struct fuse_dirent` is its 24-byte head with the flexible `name[]` as a zero-length
//!   `name` (LZ's); the name is the bytes past [`FUSE_NAME_OFFSET`], as the C reads them.
//!
//! ## Redesign
//! - N9.0.10a: moved from `kernel::fs::fuse::fusebuf_h` into `sysdefs` (decision 54);
//!   `c_abi!` binds every public item and `crate::check` holds it to the header's.
//! - LZ's `fuse_abi!` `unsafe impl AbiPod`s are `crate::abi_pod!`s (N5.9f1).

use core::mem::offset_of;

use crate::base::types::Ino;

crate::c_abi! {
    after "sys/types.h", "stddef.h";
    struct fuse_attr = FuseAttr;
    struct fuse_entry_out = FuseEntryOut;
    struct fuse_forget_in = FuseForgetIn;
    struct fuse_getattr_in = FuseGetattrIn;
    struct fuse_attr_out = FuseAttrOut;
    struct fuse_mknod_in = FuseMknodIn;
    struct fuse_mkdir_in = FuseMkdirIn;
    struct fuse_rename_in = FuseRenameIn;
    struct fuse_link_in = FuseLinkIn;
    struct fuse_setattr_in = FuseSetattrIn;
    struct fuse_open_in = FuseOpenIn;
    struct fuse_open_out = FuseOpenOut;
    struct fuse_release_in = FuseReleaseIn;
    struct fuse_flush_in = FuseFlushIn;
    struct fuse_read_in = FuseReadIn;
    struct fuse_write_in = FuseWriteIn;
    struct fuse_write_out = FuseWriteOut;
    struct fuse_kstatfs = FuseKstatfs;
    struct fuse_statfs_out = FuseStatfsOut;
    struct fuse_fsync_in = FuseFsyncIn;
    struct fuse_init_in = FuseInitIn;
    struct fuse_init_out = FuseInitOut;
    struct fuse_in_header = FuseInHeader;
    struct fuse_out_header = FuseOutHeader;
    struct fuse_dirent = FuseDirent { name: flex "name" };
}

/// `FUSEBUFMAXSIZE`: maximum size of the read or write buffer sent from the kernel for VFS
/// syscalls: read, readdir, readlink, write.
pub const FUSEBUFMAXSIZE: usize = 4096 * 1024;

/// `FUSE_KERNEL_VERSION`: Linux FUSE kernel interface major version we somewhat emulate.
pub const FUSE_KERNEL_VERSION: u32 = 7;

/// `FUSE_KERNEL_MINOR_VERSION`: Linux FUSE kernel interface minor version we somewhat
/// emulate.
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 19;

/// `FUSE_ROOT_ID`: the root inode is the root of the mounted FUSE file system. Also note
/// that inode 0 can't be used for normal purposes.
pub const FUSE_ROOT_ID: Ino = 1;

/// `FUSE_FATTR_MODE`: flag needed by setattr.
pub const FUSE_FATTR_MODE: u32 = 1 << 0;

/// `FUSE_FATTR_UID`.
pub const FUSE_FATTR_UID: u32 = 1 << 1;

/// `FUSE_FATTR_GID`.
pub const FUSE_FATTR_GID: u32 = 1 << 2;

/// `FUSE_FATTR_SIZE`.
pub const FUSE_FATTR_SIZE: u32 = 1 << 3;

/// `FUSE_FATTR_ATIME`.
pub const FUSE_FATTR_ATIME: u32 = 1 << 4;

/// `FUSE_FATTR_MTIME`.
pub const FUSE_FATTR_MTIME: u32 = 1 << 5;

/// `FUSE_LOOKUP`: fusebuf type.
pub const FUSE_LOOKUP: u32 = 1;

/// `FUSE_GETATTR`.
pub const FUSE_GETATTR: u32 = 3;

/// `FUSE_SETATTR`.
pub const FUSE_SETATTR: u32 = 4;

/// `FUSE_READLINK`.
pub const FUSE_READLINK: u32 = 5;

/// `FUSE_SYMLINK`.
pub const FUSE_SYMLINK: u32 = 6;

/// `FUSE_MKNOD`.
pub const FUSE_MKNOD: u32 = 8;

/// `FUSE_MKDIR`.
pub const FUSE_MKDIR: u32 = 9;

/// `FUSE_UNLINK`.
pub const FUSE_UNLINK: u32 = 10;

/// `FUSE_RMDIR`.
pub const FUSE_RMDIR: u32 = 11;

/// `FUSE_RENAME`.
pub const FUSE_RENAME: u32 = 12;

/// `FUSE_LINK`.
pub const FUSE_LINK: u32 = 13;

/// `FUSE_OPEN`.
pub const FUSE_OPEN: u32 = 14;

/// `FUSE_READ`.
pub const FUSE_READ: u32 = 15;

/// `FUSE_WRITE`.
pub const FUSE_WRITE: u32 = 16;

/// `FUSE_STATFS`.
pub const FUSE_STATFS: u32 = 17;

/// `FUSE_RELEASE`.
pub const FUSE_RELEASE: u32 = 18;

/// `FUSE_FSYNC`.
pub const FUSE_FSYNC: u32 = 20;

/// `FUSE_FLUSH`.
pub const FUSE_FLUSH: u32 = 25;

/// `FUSE_INIT`.
pub const FUSE_INIT: u32 = 26;

/// `FUSE_OPENDIR`.
pub const FUSE_OPENDIR: u32 = 27;

/// `FUSE_READDIR`.
pub const FUSE_READDIR: u32 = 28;

/// `FUSE_RELEASEDIR`.
pub const FUSE_RELEASEDIR: u32 = 29;

/// `FUSE_DESTROY`.
pub const FUSE_DESTROY: u32 = 38;

/// `FUSE_FORGET`.
pub const FUSE_FORGET: u32 = 2;

/// `struct fuse_attr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseAttr {
    /// `ino`.
    pub ino: u64,
    /// `size`.
    pub size: u64,
    /// `blocks`.
    pub blocks: u64,
    /// `atime`.
    pub atime: u64,
    /// `mtime`.
    pub mtime: u64,
    /// `ctime`.
    pub ctime: u64,
    /// `atimensec`.
    pub atimensec: u32,
    /// `mtimensec`.
    pub mtimensec: u32,
    /// `ctimensec`.
    pub ctimensec: u32,
    /// `mode`.
    pub mode: u32,
    /// `nlink`.
    pub nlink: u32,
    /// `uid`.
    pub uid: u32,
    /// `gid`.
    pub gid: u32,
    /// `rdev`.
    pub rdev: u32,
    /// `blksize`.
    pub blksize: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseAttr {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    padding: u32,
});

/// `struct fuse_entry_out`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseEntryOut {
    /// `nodeid`: inode number.
    pub nodeid: u64,
    /// `generation`: not implemented.
    pub generation: u64,
    /// `entry_valid`: not implemented.
    pub entry_valid: u64,
    /// `attr_valid`: not implemented.
    pub attr_valid: u64,
    /// `entry_valid_nsec`: not implemented.
    pub entry_valid_nsec: u32,
    /// `attr_valid_nsec`: not implemented.
    pub attr_valid_nsec: u32,
    /// `attr`.
    pub attr: FuseAttr,
}

crate::abi_pod!(FuseEntryOut {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: FuseAttr,
});

/// `struct fuse_forget_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseForgetIn {
    /// `nlookup`.
    pub nlookup: u64,
}

crate::abi_pod!(FuseForgetIn { nlookup: u64 });

/// `struct fuse_getattr_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseGetattrIn {
    /// `getattr_flags`: not implemented.
    pub getattr_flags: u32,
    /// `dummy`.
    pub dummy: u32,
    /// `fh`: not implemented.
    pub fh: u64,
}

crate::abi_pod!(FuseGetattrIn {
    getattr_flags: u32,
    dummy: u32,
    fh: u64,
});

/// `struct fuse_attr_out`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseAttrOut {
    /// `attr_valid`: not implemented.
    pub attr_valid: u64,
    /// `attr_valid_nsec`: not implemented.
    pub attr_valid_nsec: u32,
    /// `dummy`.
    pub dummy: u32,
    /// `attr`.
    pub attr: FuseAttr,
}

crate::abi_pod!(FuseAttrOut {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: FuseAttr,
});

/// `struct fuse_mknod_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseMknodIn {
    /// `mode`.
    pub mode: u32,
    /// `rdev`.
    pub rdev: u32,
    /// `umask`.
    pub umask: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseMknodIn {
    mode: u32,
    rdev: u32,
    umask: u32,
    padding: u32,
});

/// `struct fuse_mkdir_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseMkdirIn {
    /// `mode`.
    pub mode: u32,
    /// `umask`.
    pub umask: u32,
}

crate::abi_pod!(FuseMkdirIn {
    mode: u32,
    umask: u32
});

/// `struct fuse_rename_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseRenameIn {
    /// `newdir`.
    pub newdir: u64,
}

crate::abi_pod!(FuseRenameIn { newdir: u64 });

/// `struct fuse_link_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseLinkIn {
    /// `oldnodeid`.
    pub oldnodeid: u64,
}

crate::abi_pod!(FuseLinkIn { oldnodeid: u64 });

/// `struct fuse_setattr_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseSetattrIn {
    /// `valid`: the `FUSE_FATTR_*` set.
    pub valid: u32,
    /// `padding`.
    pub padding: u32,
    /// `fh`.
    pub fh: u64,
    /// `size`.
    pub size: u64,
    /// `lock_owner`.
    pub lock_owner: u64,
    /// `atime`.
    pub atime: u64,
    /// `mtime`.
    pub mtime: u64,
    /// `unused2`.
    pub unused2: u64,
    /// `atimensec`.
    pub atimensec: u32,
    /// `mtimensec`.
    pub mtimensec: u32,
    /// `unused3`.
    pub unused3: u32,
    /// `mode`.
    pub mode: u32,
    /// `unused4`.
    pub unused4: u32,
    /// `uid`.
    pub uid: u32,
    /// `gid`.
    pub gid: u32,
    /// `unused5`.
    pub unused5: u32,
}

crate::abi_pod!(FuseSetattrIn {
    valid: u32,
    padding: u32,
    fh: u64,
    size: u64,
    lock_owner: u64,
    atime: u64,
    mtime: u64,
    unused2: u64,
    atimensec: u32,
    mtimensec: u32,
    unused3: u32,
    mode: u32,
    unused4: u32,
    uid: u32,
    gid: u32,
    unused5: u32,
});

/// `struct fuse_open_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseOpenIn {
    /// `flags`.
    pub flags: u32,
    /// `unused`.
    pub unused: u32,
}

crate::abi_pod!(FuseOpenIn {
    flags: u32,
    unused: u32
});

/// `struct fuse_open_out`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseOpenOut {
    /// `fh`.
    pub fh: u64,
    /// `open_flags`.
    pub open_flags: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseOpenOut {
    fh: u64,
    open_flags: u32,
    padding: u32,
});

/// `struct fuse_release_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseReleaseIn {
    /// `fh`.
    pub fh: u64,
    /// `flags`.
    pub flags: u32,
    /// `release_flags`.
    pub release_flags: u32,
    /// `lock_owner`.
    pub lock_owner: u64,
}

crate::abi_pod!(FuseReleaseIn {
    fh: u64,
    flags: u32,
    release_flags: u32,
    lock_owner: u64,
});

/// `struct fuse_flush_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseFlushIn {
    /// `fh`.
    pub fh: u64,
    /// `unused`.
    pub unused: u32,
    /// `padding`.
    pub padding: u32,
    /// `lock_owner`.
    pub lock_owner: u64,
}

crate::abi_pod!(FuseFlushIn {
    fh: u64,
    unused: u32,
    padding: u32,
    lock_owner: u64,
});

/// `struct fuse_read_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseReadIn {
    /// `fh`.
    pub fh: u64,
    /// `offset`.
    pub offset: u64,
    /// `size`.
    pub size: u32,
    /// `read_flags`.
    pub read_flags: u32,
    /// `lock_owner`.
    pub lock_owner: u64,
    /// `flags`.
    pub flags: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseReadIn {
    fh: u64,
    offset: u64,
    size: u32,
    read_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
});

/// `struct fuse_write_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseWriteIn {
    /// `fh`.
    pub fh: u64,
    /// `offset`.
    pub offset: u64,
    /// `size`.
    pub size: u32,
    /// `write_flags`.
    pub write_flags: u32,
    /// `lock_owner`.
    pub lock_owner: u64,
    /// `flags`.
    pub flags: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseWriteIn {
    fh: u64,
    offset: u64,
    size: u32,
    write_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
});

/// `struct fuse_write_out`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseWriteOut {
    /// `size`.
    pub size: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseWriteOut {
    size: u32,
    padding: u32
});

/// `struct fuse_kstatfs`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseKstatfs {
    /// `blocks`.
    pub blocks: u64,
    /// `bfree`.
    pub bfree: u64,
    /// `bavail`.
    pub bavail: u64,
    /// `files`.
    pub files: u64,
    /// `ffree`.
    pub ffree: u64,
    /// `bsize`.
    pub bsize: u32,
    /// `namelen`.
    pub namelen: u32,
    /// `frsize`.
    pub frsize: u32,
    /// `padding`.
    pub padding: u32,
    /// `spare`.
    pub spare: [u32; 6],
}

crate::abi_pod!(FuseKstatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
    padding: u32,
    spare: [u32; 6],
});

/// `struct fuse_statfs_out`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseStatfsOut {
    /// `st`.
    pub st: FuseKstatfs,
}

crate::abi_pod!(FuseStatfsOut { st: FuseKstatfs });

/// `struct fuse_fsync_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseFsyncIn {
    /// `fh`.
    pub fh: u64,
    /// `fsync_flags` (the C marks it XXX).
    pub fsync_flags: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseFsyncIn {
    fh: u64,
    fsync_flags: u32,
    padding: u32,
});

/// `struct fuse_init_in`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseInitIn {
    /// `major`.
    pub major: u32,
    /// `minor`.
    pub minor: u32,
    /// `max_readahead`.
    pub max_readahead: u32,
    /// `flags`.
    pub flags: u32,
}

crate::abi_pod!(FuseInitIn {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
});

/// `struct fuse_init_out`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseInitOut {
    /// `major`.
    pub major: u32,
    /// `minor`.
    pub minor: u32,
    /// `max_readahead`: not implemented.
    pub max_readahead: u32,
    /// `flags`: not implemented.
    pub flags: u32,
    /// `max_background`: not implemented.
    pub max_background: u16,
    /// `congestion_threshold`: not implemented.
    pub congestion_threshold: u16,
    /// `max_write`.
    pub max_write: u32,
}

crate::abi_pod!(FuseInitOut {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
});

/// `struct fuse_in_header`: the header of every request the daemon reads.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseInHeader {
    /// `len`: the request's length, header included.
    pub len: u32,
    /// `opcode`: the `FUSE_*` operation.
    pub opcode: u32,
    /// `unique`: the request's ID, which the reply carries back.
    pub unique: u64,
    /// `nodeid`: the inode the operation is about.
    pub nodeid: u64,
    /// `uid`.
    pub uid: u32,
    /// `gid`.
    pub gid: u32,
    /// `pid`: the thread ID of the requester.
    pub pid: u32,
    /// `padding`.
    pub padding: u32,
}

crate::abi_pod!(FuseInHeader {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    padding: u32,
});

/// `struct fuse_out_header`: the header of every reply the daemon writes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseOutHeader {
    /// `len`: the reply's length, header included.
    pub len: u32,
    /// `error`: the negated errno, 0 for success.
    pub error: i32,
    /// `unique`: the ID of the request answered; 0 for a notification.
    pub unique: u64,
}

crate::abi_pod!(FuseOutHeader {
    len: u32,
    error: i32,
    unique: u64,
});

/// `struct fuse_dirent`'s head: one directory entry of a `FUSE_READDIR` reply; the
/// unterminated name (the C's flexible `name[]`) follows at [`FUSE_NAME_OFFSET`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FuseDirent {
    /// `ino`.
    pub ino: u64,
    /// `off`.
    pub off: u64,
    /// `namelen`.
    pub namelen: u32,
    /// `type`.
    pub r#type: u32,
    /// `name[]`: the flexible array member, the name's bytes past the head.
    pub name: [u8; 0],
}

crate::abi_pod!(FuseDirent {
    ino: u64,
    off: u64,
    namelen: u32,
    r#type: u32,
    name: [u8; 0],
});

/// `FUSE_NAME_OFFSET`: `offsetof(struct fuse_dirent, name)`, the head's size.
pub const FUSE_NAME_OFFSET: usize = size_of::<FuseDirent>();

/// `FUSE_DIRENT_ALIGN(x)`: `x` rounded up to a multiple of 8.
pub const fn fuse_dirent_align(x: usize) -> usize {
    (x + size_of::<u64>() - 1) & !(size_of::<u64>() - 1)
}

/// `FUSE_DIRENT_SIZE(d)`: the record length of a FUSE dirent.
pub const fn fuse_dirent_size(d: &FuseDirent) -> usize {
    fuse_dirent_align(FUSE_NAME_OFFSET + d.namelen as usize)
}

const _: () = {
    assert!(size_of::<FuseAttr>() == 88);
    assert!(size_of::<FuseEntryOut>() == 128);
    assert!(offset_of!(FuseEntryOut, attr) == 40);
    assert!(size_of::<FuseForgetIn>() == 8);
    assert!(size_of::<FuseGetattrIn>() == 16);
    assert!(size_of::<FuseAttrOut>() == 104);
    assert!(offset_of!(FuseAttrOut, attr) == 16);
    assert!(size_of::<FuseMknodIn>() == 16);
    assert!(size_of::<FuseMkdirIn>() == 8);
    assert!(size_of::<FuseRenameIn>() == 8);
    assert!(size_of::<FuseLinkIn>() == 8);
    assert!(size_of::<FuseSetattrIn>() == 88);
    assert!(offset_of!(FuseSetattrIn, atimensec) == 56);
    assert!(offset_of!(FuseSetattrIn, mode) == 68);
    assert!(offset_of!(FuseSetattrIn, uid) == 76);
    assert!(size_of::<FuseOpenIn>() == 8);
    assert!(size_of::<FuseOpenOut>() == 16);
    assert!(size_of::<FuseReleaseIn>() == 24);
    assert!(size_of::<FuseFlushIn>() == 24);
    assert!(size_of::<FuseReadIn>() == 40);
    assert!(size_of::<FuseWriteIn>() == 40);
    assert!(size_of::<FuseWriteOut>() == 8);
    assert!(size_of::<FuseKstatfs>() == 80);
    assert!(size_of::<FuseStatfsOut>() == 80);
    assert!(size_of::<FuseFsyncIn>() == 16);
    assert!(size_of::<FuseInitIn>() == 16);
    assert!(size_of::<FuseInitOut>() == 24);
    assert!(offset_of!(FuseInitOut, max_write) == 20);
    assert!(size_of::<FuseInHeader>() == 40);
    assert!(offset_of!(FuseInHeader, unique) == 8);
    assert!(offset_of!(FuseInHeader, nodeid) == 16);
    assert!(offset_of!(FuseInHeader, pid) == 32);
    assert!(size_of::<FuseOutHeader>() == 16);
    assert!(size_of::<FuseDirent>() == 24);
    assert!(FUSE_NAME_OFFSET == 24);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The protocol structures' layout (the bytes libfuse reads and writes: every member's
    // offset), the dirent helpers, and the constants against the C header (`just test-ref`).

    use core::mem::offset_of;
    use std::{assert, assert_eq};

    use super::*;

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/sys/fusebuf.h");
        for (name, value) in [
            ("FUSEBUFMAXSIZE", FUSEBUFMAXSIZE as i64),
            ("FUSE_KERNEL_VERSION", i64::from(FUSE_KERNEL_VERSION)),
            (
                "FUSE_KERNEL_MINOR_VERSION",
                i64::from(FUSE_KERNEL_MINOR_VERSION),
            ),
            ("FUSE_FATTR_MODE", i64::from(FUSE_FATTR_MODE)),
            ("FUSE_FATTR_UID", i64::from(FUSE_FATTR_UID)),
            ("FUSE_FATTR_GID", i64::from(FUSE_FATTR_GID)),
            ("FUSE_FATTR_SIZE", i64::from(FUSE_FATTR_SIZE)),
            ("FUSE_FATTR_ATIME", i64::from(FUSE_FATTR_ATIME)),
            ("FUSE_FATTR_MTIME", i64::from(FUSE_FATTR_MTIME)),
            ("FUSE_LOOKUP", i64::from(FUSE_LOOKUP)),
            ("FUSE_GETATTR", i64::from(FUSE_GETATTR)),
            ("FUSE_SETATTR", i64::from(FUSE_SETATTR)),
            ("FUSE_READLINK", i64::from(FUSE_READLINK)),
            ("FUSE_SYMLINK", i64::from(FUSE_SYMLINK)),
            ("FUSE_MKNOD", i64::from(FUSE_MKNOD)),
            ("FUSE_MKDIR", i64::from(FUSE_MKDIR)),
            ("FUSE_UNLINK", i64::from(FUSE_UNLINK)),
            ("FUSE_RMDIR", i64::from(FUSE_RMDIR)),
            ("FUSE_RENAME", i64::from(FUSE_RENAME)),
            ("FUSE_LINK", i64::from(FUSE_LINK)),
            ("FUSE_OPEN", i64::from(FUSE_OPEN)),
            ("FUSE_READ", i64::from(FUSE_READ)),
            ("FUSE_WRITE", i64::from(FUSE_WRITE)),
            ("FUSE_STATFS", i64::from(FUSE_STATFS)),
            ("FUSE_RELEASE", i64::from(FUSE_RELEASE)),
            ("FUSE_FSYNC", i64::from(FUSE_FSYNC)),
            ("FUSE_FLUSH", i64::from(FUSE_FLUSH)),
            ("FUSE_INIT", i64::from(FUSE_INIT)),
            ("FUSE_OPENDIR", i64::from(FUSE_OPENDIR)),
            ("FUSE_READDIR", i64::from(FUSE_READDIR)),
            ("FUSE_RELEASEDIR", i64::from(FUSE_RELEASEDIR)),
            ("FUSE_DESTROY", i64::from(FUSE_DESTROY)),
            ("FUSE_FORGET", i64::from(FUSE_FORGET)),
        ] {
            assert_eq!(crate::reftest::int(&defs, name), Some(value), "{name}");
        }
    }

    /// Every member's offset in the bytes the daemon reads and writes (`<sys/fusebuf.h>`'s
    /// LP64 layout, the same on both machines: fixed-width members only), beyond the
    /// compile-time checks: a reordered or resized member fails here by name.
    #[test]
    fn every_wire_member_sits_at_the_c_offset() {
        macro_rules! at {
            ($t:ty, $size:expr, $($f:ident = $off:expr),+ $(,)?) => {
                assert_eq!(size_of::<$t>(), $size, "sizeof {}", stringify!($t));
                $( assert_eq!(offset_of!($t, $f), $off, "{}.{}", stringify!($t), stringify!($f)); )+
            };
        }
        at!(
            FuseAttr,
            88,
            ino = 0,
            size = 8,
            blocks = 16,
            atime = 24,
            mtime = 32,
            ctime = 40,
            atimensec = 48,
            mtimensec = 52,
            ctimensec = 56,
            mode = 60,
            nlink = 64,
            uid = 68,
            gid = 72,
            rdev = 76,
            blksize = 80,
            padding = 84
        );
        at!(
            FuseEntryOut,
            128,
            nodeid = 0,
            generation = 8,
            entry_valid = 16,
            attr_valid = 24,
            entry_valid_nsec = 32,
            attr_valid_nsec = 36,
            attr = 40
        );
        at!(FuseForgetIn, 8, nlookup = 0);
        at!(FuseGetattrIn, 16, getattr_flags = 0, dummy = 4, fh = 8);
        at!(
            FuseAttrOut,
            104,
            attr_valid = 0,
            attr_valid_nsec = 8,
            dummy = 12,
            attr = 16
        );
        at!(FuseMknodIn, 16, mode = 0, rdev = 4, umask = 8, padding = 12);
        at!(FuseMkdirIn, 8, mode = 0, umask = 4);
        at!(FuseRenameIn, 8, newdir = 0);
        at!(FuseLinkIn, 8, oldnodeid = 0);
        at!(
            FuseSetattrIn,
            88,
            valid = 0,
            padding = 4,
            fh = 8,
            size = 16,
            lock_owner = 24,
            atime = 32,
            mtime = 40,
            unused2 = 48,
            atimensec = 56,
            mtimensec = 60,
            unused3 = 64,
            mode = 68,
            unused4 = 72,
            uid = 76,
            gid = 80,
            unused5 = 84
        );
        at!(FuseOpenIn, 8, flags = 0, unused = 4);
        at!(FuseOpenOut, 16, fh = 0, open_flags = 8, padding = 12);
        at!(
            FuseReleaseIn,
            24,
            fh = 0,
            flags = 8,
            release_flags = 12,
            lock_owner = 16
        );
        at!(
            FuseFlushIn,
            24,
            fh = 0,
            unused = 8,
            padding = 12,
            lock_owner = 16
        );
        at!(
            FuseReadIn,
            40,
            fh = 0,
            offset = 8,
            size = 16,
            read_flags = 20,
            lock_owner = 24,
            flags = 32,
            padding = 36
        );
        at!(
            FuseWriteIn,
            40,
            fh = 0,
            offset = 8,
            size = 16,
            write_flags = 20,
            lock_owner = 24,
            flags = 32,
            padding = 36
        );
        at!(FuseWriteOut, 8, size = 0, padding = 4);
        at!(
            FuseKstatfs,
            80,
            blocks = 0,
            bfree = 8,
            bavail = 16,
            files = 24,
            ffree = 32,
            bsize = 40,
            namelen = 44,
            frsize = 48,
            padding = 52,
            spare = 56
        );
        at!(FuseStatfsOut, 80, st = 0);
        at!(FuseFsyncIn, 16, fh = 0, fsync_flags = 8, padding = 12);
        at!(
            FuseInitIn,
            16,
            major = 0,
            minor = 4,
            max_readahead = 8,
            flags = 12
        );
        at!(
            FuseInitOut,
            24,
            major = 0,
            minor = 4,
            max_readahead = 8,
            flags = 12,
            max_background = 16,
            congestion_threshold = 18,
            max_write = 20
        );
        at!(
            FuseInHeader,
            40,
            len = 0,
            opcode = 4,
            unique = 8,
            nodeid = 16,
            uid = 24,
            gid = 28,
            pid = 32,
            padding = 36
        );
        at!(FuseOutHeader, 16, len = 0, error = 4, unique = 8);
        at!(FuseDirent, 24, ino = 0, off = 8, namelen = 16, r#type = 20);
        assert_eq!(FUSE_NAME_OFFSET, 24);
    }

    #[test]
    fn dirent_size_rounds_to_eight() {
        assert_eq!(fuse_dirent_align(0), 0);
        assert_eq!(fuse_dirent_align(1), 8);
        assert_eq!(fuse_dirent_align(8), 8);
        assert_eq!(fuse_dirent_align(25), 32);
        let mut d = FuseDirent {
            namelen: 1,
            ..FuseDirent::default()
        };
        assert_eq!(fuse_dirent_size(&d), 32);
        d.namelen = 8;
        assert_eq!(fuse_dirent_size(&d), 32);
        d.namelen = 9;
        assert_eq!(fuse_dirent_size(&d), 40);
    }
}
/* </TESTS> */

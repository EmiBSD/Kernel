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
//! `<sys/fusebuf.h>`: the FUSE kernel interface. The `fuse_*` structures are the binary
//! protocol between fuse(4) and the userland file system daemon (libfuse), the Linux FUSE
//! kernel interface 7.19 that OpenBSD somewhat emulates; `struct fusebuf` is the kernel's
//! request and reply buffer.
//!
//! Upstream: sys/sys/fusebuf.h @ 3ce1f3f79392
//! LZ: sys/sys/fusebuf.rs@3c62ede68802
//!
//! An operation is issued by the kernel through fuse(4) when the userland file system needs
//! to execute an action (mkdir(2), link(2), etc). The daemon reads it from `/dev/fuse0` as a
//! `struct fuse_in_header`, the operation's input structure (`op_in_len` bytes) and the data
//! (`fb_len` bytes), and answers with a `struct fuse_out_header` carrying the same ID
//! (`unique`), the operation's output structure (`op_out_len` bytes) and, for the operations
//! that expect it (`op_out_buf`), data.
//!
//! ## Deviations
//! - The `!_KERNEL` half of the header (libfuse's `struct fusebuf`, its `fb_*` macros and
//!   `fb_dat(in)`) is userland's view of the bytes `fuseread` produces and is not ported
//!   (LZ's); the device's host tests check that `fuseread` produces exactly that layout.
//! - The prototypes `fb_setup`, `fb_queue` and `fb_delete` are the functions of
//!   `fs::fuse::fusebuf`.
//!
//! ## Redesign
//! - N9.0.10a: the protocol's constants, the `struct fuse_*` wire structures and the dirent
//!   helpers are `sysdefs::fs::fusebuf`'s (decision 54); this module keeps the kernel's
//!   `struct fusebuf`.
//! - LZ's `fuse_abi!` wrote an `unsafe impl AbiPod` per protocol structure and
//!   `abi_bytes`/`abi_bytes_mut` made byte slices of them with two `unsafe` blocks: the
//!   structures are `sysdefs::abi_pod!`s now (the tiling checked at compile time; of LZ's 37 size
//!   and offset checks 36 kept beside it, `align_of::<FusebufOp>() == 8` replaced by the
//!   union's size being whole words, and every member the daemon's bytes depend on pinned by
//!   a test), their bytes `hal::user::bytes_of`/`bytes_of_mut`.
//! - `struct fusebuf` ([`Fusebuf`]) was LZ's struct of `Cell`s shared under an `unsafe impl
//!   Sync`, its data a raw `*mut u8` lent by an `unsafe fn fb_dat_slice`. Here it is an item
//!   of the `"fmsg"` pool held by counted handles: the requester's and, while it is queued,
//!   one the device's queue parks on it (`PoolArc::forget`/`adopt`, the recorded pool's
//!   [`PoolHome`]). What `fb_setup` writes before the request is published (the header, the
//!   operation's lengths) is plain; what the two owners change in turn is words (the error,
//!   the data's length) and the `op` union is sixteen relaxed words ([`FusebufOp`], the
//!   inode's word idiom, IDIOMS row 101), read and written as whole members at offset 0; the
//!   data is an `MArray<u8>` of `M_FUSEFS` in a `ReadMostly` cell, moved out by the side that
//!   copies it (no reference over a copy that can sleep). The C's two owners in turn hold the
//!   kernel lock; no lock and no interrupt level is added (D-N5.9-8 and D-f1-2 of N5.9f1).

use core::slice;
use core::sync::atomic::AtomicU64;

use hal::ds::pinlist::PinEntry;
use hal::mem::malloc::MArray;
use hal::mem::pool::PoolHome;
use hal::sync::slot::ReadMostly;
use hal::user::{bytes_of, bytes_of_mut};
use sysdefs::base::pod::AbiPod;
use sysdefs::fs::fusebuf::{
    FuseAttrOut, FuseEntryOut, FuseFlushIn, FuseForgetIn, FuseFsyncIn, FuseGetattrIn, FuseInHeader,
    FuseInitIn, FuseInitOut, FuseLinkIn, FuseMkdirIn, FuseMknodIn, FuseOpenIn, FuseOpenOut,
    FuseReadIn, FuseReleaseIn, FuseRenameIn, FuseSetattrIn, FuseStatfsOut, FuseWriteIn,
    FuseWriteOut,
};

use crate::fs::ufs::ufs::inode::{words_read_bytes, words_write_bytes};
use crate::fs::word::{I32Word, U64Word};

/// The size of `struct fusebuf`'s `op` union: its largest member (`struct fuse_entry_out`).
pub const FUSEBUF_OP_SIZE: usize = {
    let mut n = 0;
    let sizes = [
        size_of::<FuseForgetIn>(),
        size_of::<FuseGetattrIn>(),
        size_of::<FuseSetattrIn>(),
        size_of::<FuseMknodIn>(),
        size_of::<FuseMkdirIn>(),
        size_of::<FuseRenameIn>(),
        size_of::<FuseLinkIn>(),
        size_of::<FuseOpenIn>(),
        size_of::<FuseReadIn>(),
        size_of::<FuseWriteIn>(),
        size_of::<FuseReleaseIn>(),
        size_of::<FuseFsyncIn>(),
        size_of::<FuseFlushIn>(),
        size_of::<FuseInitIn>(),
        size_of::<FuseEntryOut>(),
        size_of::<FuseAttrOut>(),
        size_of::<FuseOpenOut>(),
        size_of::<FuseWriteOut>(),
        size_of::<FuseStatfsOut>(),
        size_of::<FuseInitOut>(),
    ];
    let mut i = 0;
    while i < sizes.len() {
        if sizes[i] > n {
            n = sizes[i];
        }
        i += 1;
    }
    n
};

/// `struct fusebuf`'s `op`: the union of the operations' input structures (`in`) and output
/// structures (`out`), which overlap, as the words of the largest member, shared by the
/// request's two owners in turn (each holds the kernel lock) with no lock of its own. A
/// member is read and written whole at offset 0, as the C's `fbuf->op.in.read` and
/// `fbuf->op.out.entry`; the bytes past a member written keep their value, as the C's
/// stores into one member of the union do.
pub struct FusebufOp([AtomicU64; FUSEBUF_OP_SIZE / 8]);

impl FusebufOp {
    /// A zeroed union, as `pool_get(PR_ZERO)` leaves it.
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; FUSEBUF_OP_SIZE / 8])
    }

    /// Reads the member `T` (`fbuf->op.in.read`, `fbuf->op.out.entry`, ...).
    pub fn get<T: FusebufOpMember>(&self) -> T {
        const { assert!(size_of::<T>() <= FUSEBUF_OP_SIZE) };
        let mut v = T::default();
        self.read_bytes(bytes_of_mut(slice::from_mut(&mut v)));
        v
    }

    /// Writes the member `T`; the bytes past it keep their value.
    pub fn set<T: FusebufOpMember>(&self, v: &T) {
        const { assert!(size_of::<T>() <= FUSEBUF_OP_SIZE) };
        self.write_bytes(bytes_of(slice::from_ref(v)));
    }

    /// The first `out.len()` bytes of the union into `out` (`fuseread`'s
    /// `uiomove(&fbuf->op, op_in_len, uio)`).
    pub fn read_bytes(&self, out: &mut [u8]) {
        words_read_bytes(&self.0, "fusebuf op", 0, out);
    }

    /// The first `src.len()` bytes of the union set to `src` (`fusewrite`'s
    /// `uiomove(&fbuf->op, op_out_len, uio)`).
    pub fn write_bytes(&self, src: &[u8]) {
        words_write_bytes(&self.0, "fusebuf op", 0, src);
    }
}

impl Default for FusebufOp {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct fusebuf` (`_KERNEL`): a request issued by the kernel through fuse(4) and, once the
/// daemon answered it with the same ID (`fb_uuid`), its reply; an item of the `"fmsg"` pool
/// (`fusefs_fbuf_pool`) held by counted handles (the module's `## Redesign`).
///
/// The requesting thread fills it and sleeps on it (`fb_queue`); the device moves it from
/// its input queue to its wait queue when the daemon reads it and off the wait queue when
/// the reply is written, then wakes the thread.
pub struct Fusebuf {
    /// `next` (`fb_next`): the link on a device's input queue (under its `fd_lock`) or wait
    /// queue (under the kernel lock).
    pub fb_link: PinEntry<Fusebuf>,
    /// Where the item is, so a queue's parked reference can be taken back from the `&Fusebuf`
    /// the queue lends.
    home: PoolHome<Fusebuf>,
    /// `hdr`: the request's header, written by `fb_setup` before the request is published.
    pub hdr: FuseInHeader,
    /// `error` (`fb_err`): error returned by daemon.
    pub error: I32Word,
    /// `op_in_len`: size of input.
    pub op_in_len: usize,
    /// `op_out_len`: size of output.
    pub op_out_len: usize,
    /// `op_out_buf`: whether to expect data.
    pub op_out_buf: bool,
    /// `op`: the operation's input and output structures.
    pub op: FusebufOp,
    /// `dat_len` (`fb_len`): the length of the data.
    pub dat_len: U64Word,
    /// `dat` (`fb_dat`): the data, `malloc(M_FUSEFS)`ed; `None` for the C's NULL.
    dat: ReadMostly<Option<MArray<u8>>>,
}

hal::pin_adapter!(
    /// `fb_next`: the link of a fusebuf on a device's queues (`struct fusebuf_head`).
    pub FbLink: Fusebuf, fb_link
);

hal::pool_home!(Fusebuf, home);

impl Fusebuf {
    /// A fusebuf of the header `hdr` and the operation's lengths, no error, `fb_len` bytes
    /// of data in `dat` (`None` when there are none), the union zeroed: `fb_setup`'s value.
    pub fn new(
        hdr: FuseInHeader,
        op_in_len: usize,
        op_out_len: usize,
        op_out_buf: bool,
        dat: Option<MArray<u8>>,
    ) -> Self {
        let len = dat.as_ref().map_or(0, |d| d.len());
        Self {
            fb_link: PinEntry::new(),
            home: PoolHome::new(),
            hdr,
            error: I32Word::new(0),
            op_in_len,
            op_out_len,
            op_out_buf,
            op: FusebufOp::new(),
            dat_len: U64Word::new(len as u64),
            dat: ReadMostly::new(dat),
        }
    }

    /// `fb_type` (`hdr.opcode`).
    pub fn fb_type(&self) -> u32 {
        self.hdr.opcode
    }

    /// `fb_uuid` (`hdr.unique`).
    pub fn fb_uuid(&self) -> u64 {
        self.hdr.unique
    }

    /// `fb_ino` (`hdr.nodeid`).
    pub fn fb_ino(&self) -> u64 {
        self.hdr.nodeid
    }

    /// `fb_tid` (`hdr.pid`).
    pub fn fb_tid(&self) -> u32 {
        self.hdr.pid
    }

    /// `fb_uid` (`hdr.uid`).
    pub fn fb_uid(&self) -> u32 {
        self.hdr.uid
    }

    /// `fb_gid` (`hdr.gid`).
    pub fn fb_gid(&self) -> u32 {
        self.hdr.gid
    }

    /// `fb_err` (`error`).
    pub fn fb_err(&self) -> i32 {
        self.error.get()
    }

    /// `fb_err = e`.
    pub fn set_fb_err(&self, e: i32) {
        self.error.set(e);
    }

    /// `fb_len` (`dat_len`).
    pub fn fb_len(&self) -> u64 {
        self.dat_len.get()
    }

    /// `fb_len = len`.
    pub fn set_fb_len(&self, len: u64) {
        self.dat_len.set(len);
    }

    /// `f` on the data's bytes (empty when there are none): a short read that must not
    /// sleep (the cell's rule).
    pub fn dat_with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.dat.read().as_deref().unwrap_or(&[]))
    }

    /// `f` on the data's bytes, writable (empty when there are none): the requester's fill
    /// before `fb_queue`, which must not sleep.
    pub fn dat_update<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        self.dat.update(|d| f(d.as_deref_mut().unwrap_or_default()))
    }

    /// The data moved out (`fb_dat = NULL` with the block in the caller's hands): what a
    /// copy that can sleep works on.
    pub fn take_dat(&self) -> Option<MArray<u8>> {
        self.dat.replace(None)
    }

    /// `fb_dat = dat`; the block it held, if any, is freed.
    pub fn set_dat(&self, dat: Option<MArray<u8>>) {
        drop(self.dat.replace(dat));
    }

    /// Reads the `op` union's member `T` (`fbuf->op.out.open`, ...).
    pub fn op_get<T: FusebufOpMember>(&self) -> T {
        self.op.get()
    }

    /// Writes the `op` union's member `T` (`fbuf->op.in.open = ...`).
    pub fn op_set<T: FusebufOpMember>(&self, v: &T) {
        self.op.set(v);
    }
}

/// A member of `struct fusebuf`'s `op` union (`op.in.*` or `op.out.*`).
pub trait FusebufOpMember: AbiPod + Default {}

macro_rules! fusebuf_op_members {
    ($($t:ident),+ $(,)?) => {
        $( impl FusebufOpMember for $t {} )+
    };
}

fusebuf_op_members!(
    FuseForgetIn,
    FuseGetattrIn,
    FuseSetattrIn,
    FuseMknodIn,
    FuseMkdirIn,
    FuseRenameIn,
    FuseLinkIn,
    FuseOpenIn,
    FuseReadIn,
    FuseWriteIn,
    FuseReleaseIn,
    FuseFsyncIn,
    FuseFlushIn,
    FuseInitIn,
    FuseEntryOut,
    FuseAttrOut,
    FuseOpenOut,
    FuseWriteOut,
    FuseStatfsOut,
    FuseInitOut,
);

const _: () = {
    assert!(FUSEBUF_OP_SIZE == 128);
    assert!(FUSEBUF_OP_SIZE.is_multiple_of(8));
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the request buffer: the `op` union's overlapping members and the bytes
    // of the header and dirent (the protocol's own layouts are `sysdefs::fs::fusebuf`'s).

    use std::{assert, assert_eq};

    use hal::user::pod_from_bytes;

    use super::*;
    use sysdefs::fs::fusebuf::{
        FUSE_LOOKUP, FUSE_NAME_OFFSET, FuseAttr, FuseDirent, FuseOutHeader,
    };

    #[test]
    fn header_bytes_are_the_c_layout() {
        let h = FuseInHeader {
            len: 0x0102_0304,
            opcode: FUSE_LOOKUP,
            unique: 0x1122_3344_5566_7788,
            nodeid: 9,
            uid: 1000,
            gid: 1001,
            pid: 100_005,
            padding: 0,
        };
        let b = bytes_of(slice::from_ref(&h));
        assert_eq!(b.len(), 40);
        assert_eq!(&b[0..4], &0x0102_0304u32.to_ne_bytes());
        assert_eq!(&b[4..8], &FUSE_LOOKUP.to_ne_bytes());
        assert_eq!(&b[8..16], &0x1122_3344_5566_7788u64.to_ne_bytes());
        assert_eq!(&b[16..24], &9u64.to_ne_bytes());
        assert_eq!(&b[24..28], &1000u32.to_ne_bytes());
        assert_eq!(&b[28..32], &1001u32.to_ne_bytes());
        assert_eq!(&b[32..36], &100_005u32.to_ne_bytes());

        let mut o = FuseOutHeader::default();
        bytes_of_mut(slice::from_mut(&mut o))[4..8].copy_from_slice(&(-2i32).to_ne_bytes());
        assert_eq!(o.error, -2);
    }

    #[test]
    fn op_members_overlap_like_the_c_union() {
        let _locked = crate::testutil::kernel_locked();
        let op = FusebufOp::new();
        op.set(&FuseOpenIn {
            flags: 0x0202,
            unused: 0,
        });
        // The input occupies the first bytes of the union; the reply overwrites the same bytes.
        assert_eq!(op.get::<FuseOpenIn>().flags, 0x0202);
        let mut first = [0u8; 4];
        op.read_bytes(&mut first);
        assert_eq!(first, 0x0202u32.to_ne_bytes());
        op.set(&FuseOpenOut {
            fh: 77,
            open_flags: 1,
            padding: 0,
        });
        assert_eq!(op.get::<FuseOpenOut>().fh, 77);
        assert_eq!(op.get::<FuseOpenIn>().flags, 77);

        // Writing a small member leaves the bytes past it alone.
        let op = FusebufOp::new();
        op.write_bytes(&[0; 8]);
        let mut nine = [0u8; 9];
        nine[8] = 0xaa;
        op.write_bytes(&nine);
        op.set(&FuseMkdirIn { mode: 1, umask: 2 });
        op.read_bytes(&mut nine);
        assert_eq!(nine[8], 0xaa);
        assert_eq!(op.get::<FuseMkdirIn>(), FuseMkdirIn { mode: 1, umask: 2 });

        // The whole union: the largest member, all 128 bytes.
        let e = FuseEntryOut {
            nodeid: 9,
            attr: FuseAttr {
                padding: 0xdead_beef,
                ..FuseAttr::default()
            },
            ..FuseEntryOut::default()
        };
        op.set(&e);
        assert_eq!(op.get::<FuseEntryOut>(), e);
    }

    #[test]
    fn a_dirent_head_is_read_from_the_reply_bytes() {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&7u64.to_ne_bytes());
        b[8..16].copy_from_slice(&3u64.to_ne_bytes());
        b[16..20].copy_from_slice(&5u32.to_ne_bytes());
        b[20..24].copy_from_slice(&4u32.to_ne_bytes());
        b[24..29].copy_from_slice(b"hello");
        let d: FuseDirent = pod_from_bytes(&b).unwrap();
        assert_eq!((d.ino, d.off, d.namelen, d.r#type), (7, 3, 5, 4));
        assert_eq!(&b[FUSE_NAME_OFFSET..FUSE_NAME_OFFSET + 5], b"hello");
        assert!(pod_from_bytes::<FuseDirent>(&b[..23]).is_none());
    }
}
/* </TESTS> */

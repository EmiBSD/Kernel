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
 * Copyright (c) 2006 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2008 Chris Kuethe <ckuethe@openbsd.org>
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
//! `<dev/softraidvar.h>`, the kernel's half: softraid(4)'s metadata area read and written
//! through bounded views, and the kernel's softraid types: the work units and ccbs on index
//! queues, the chunks, the discipline with its state split by who reads it, the softc, and
//! the [`SrDiscipline`] trait (N7.7f part B). The on-disk structures themselves are
//! `sysdefs::dev::softraidvar`'s (decision 54).
//!
//! Upstream: sys/dev/softraidvar.h @ 3ce1f3f79392
//! LZ: sys/dev/softraidvar.rs@e8249449d905
//!
//! The metadata area is the `SR_META_SIZE * DEV_BSIZE` bytes at `SR_META_OFFSET` of every
//! chunk: a `struct sr_metadata`, then `ssd_chunk_no` `struct sr_meta_chunk`s, then
//! `ssd_opt_no` optional metadata items, each either an old fixed-length record of
//! `SR_OLD_META_OPT_SIZE` bytes (`som_length` 0) or a variable-length item of `som_length`
//! bytes, its header included (softraid.c's `sr_meta_opt_load`, `sr_meta_save`).
//!
//! ## Deviations
//! - The C (softraid.c:825-827, :882) computes the chunk table's and every optional item's
//!   place from the on-disk `ssd_chunk_no` and `som_length` and reads there whatever they
//!   say, past the end of the area included; here every offset is a checked add against the
//!   area's length and a place past its end is [`SrMetaError::ChunkPastEnd`] or
//!   [`SrMetaError::OptPastEnd`] (`docs/OPENBSD_BUGS.md`, written with softraid's metadata
//!   in part B).
//! - The C copies a variable-length item of `som_length` bytes and then clears and writes
//!   its 16-byte checksum at offset 8, whatever `som_length` is (softraid.c:882-887): under
//!   `sizeof(struct sr_meta_opt_hdr)` that writes past the item's allocation. Here such an
//!   item is [`SrMetaError::OptTooShort`].
//! - An old item of a type the C does not know panics (softraid.c:862); here
//!   [`SrMetaOpt::loaded_length`] returns [`SrMetaError::UnknownOldType`], which softraid turns
//!   into one printed line and a refused chunk (the user's answer F2, 2026-12-17).
//!
//! ## Redesign
//! - N7.7f: LZ read the area through `&SrMetadata` and `&SrMetaChunk` cast over a slice of
//!   `Cell<u8>` (the `unsafe trait SrMetaView`, its casts and its `cells`), with offsets
//!   computed as the C does. Here the area is a byte slice (softraid's `MArray<u8>`) and
//!   [`SrMetaArea`] and [`SrMetaAreaMut`] lend the `sysdefs` structures in place through
//!   `hal::mem::pod::view` and `view_mut` (alignment 1, so only the length can refuse), every
//!   place found by checked arithmetic: a damaged or hostile chunk yields an error, never a
//!   read outside the area or a panic. The optional items are walked by an iterator that
//!   stops at the C's count, `ssd_opt_no`, and after its first error.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use hal::cpu::intr::IPL_BIO;
use hal::ds::owned::OwnedList;
use hal::mem::malloc::{MArc, MArray};
use hal::mem::pod;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::rwlock::Rwlocked;
use hal::sync::slot::ReadMostly;
use hal::user::zeroed;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, Dev};
use sysdefs::dev::biovar::{BioStatus, BiocCreateraid, BiocDiscipline};
use sysdefs::dev::softraidvar::{
    SR_META_SIZE, SR_OLD_META_OPT_SIZE, SR_OPT_BOOT, SR_OPT_CRYPTO, SR_OPT_KEYDISK, SrMetaBoot,
    SrMetaChunk, SrMetaCrypto, SrMetaKeydisk, SrMetaOptHdr, SrMetadata, SrUuid,
};

use crate::assert::kpanic;
use crate::base::task::{Task, TaskqRef};
use crate::dev::device::DevRef;
use crate::dev::disk::DiskRef;
use crate::dev::scsi::scsi_all::{ScsiGeneric, ScsiSenseData};
use crate::dev::scsi::scsiconf::{PoolRef, XsBox};
use crate::dev::sensors::{Ksensor, Ksensordev, SensorTaskRef};
use crate::dev::softraid;
use crate::fs::bio::VnodeBufs;
use crate::fs::buf::{BufRef, ByBufhead};

/// `DEV_BSIZE` (`<sys/param.h>`).
const DEV_BSIZE: usize = 512;

/// The size of a chunk's metadata area, `SR_META_SIZE * DEV_BSIZE`.
pub const SR_META_AREA: usize = SR_META_SIZE * DEV_BSIZE;

/// Why a metadata area cannot be read as the C reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SrMetaError {
    /// The area is shorter than a `struct sr_metadata`.
    Short,
    /// The chunk asked for is not in the table, or the table runs past the area's end.
    ChunkPastEnd,
    /// An optional item's header or body runs past the area's end.
    OptPastEnd,
    /// A variable-length optional item whose `som_length` (the value) is shorter than its
    /// own header.
    OptTooShort(u32),
    /// An old fixed-length optional item of a type (the value) the C does not know.
    UnknownOldType(u32),
    /// An optional item whose checksum is not its contents'.
    OptChecksum,
}

/// One optional metadata item of an area, as it lies there.
#[derive(Clone, Copy, Debug)]
pub enum SrMetaOpt<'a> {
    /// An old fixed-length item (`som_length` 0): its whole `SR_OLD_META_OPT_SIZE`-byte
    /// record, whose checksum covers the first `SR_OLD_META_OPT_MD5` bytes and lies after
    /// them, and whose body starts at `SR_OLD_META_OPT_OFFSET`.
    Old {
        /// The record's header (`som_length` 0).
        hdr: &'a SrMetaOptHdr,
        /// The record's bytes.
        record: &'a [u8],
    },
    /// A variable-length item: its `som_length` bytes, the header included.
    Var {
        /// The item's header.
        hdr: &'a SrMetaOptHdr,
        /// The item's bytes.
        item: &'a [u8],
    },
}

impl SrMetaOpt<'_> {
    /// The item's header.
    pub fn hdr(&self) -> &SrMetaOptHdr {
        match self {
            SrMetaOpt::Old { hdr, .. } | SrMetaOpt::Var { hdr, .. } => hdr,
        }
    }

    /// The length an old item of this type has once loaded (the structure of its type), or
    /// the variable item's own; [`SrMetaError::UnknownOldType`] for an old item of a type
    /// the C does not know (it panics there).
    pub fn loaded_length(&self) -> Result<usize, SrMetaError> {
        match self {
            SrMetaOpt::Var { item, .. } => Ok(item.len()),
            SrMetaOpt::Old { hdr, .. } => match hdr.som_type {
                SR_OPT_CRYPTO => Ok(size_of::<SrMetaCrypto>()),
                SR_OPT_BOOT => Ok(size_of::<SrMetaBoot>()),
                SR_OPT_KEYDISK => Ok(size_of::<SrMetaKeydisk>()),
                t => Err(SrMetaError::UnknownOldType(t)),
            },
        }
    }
}

/// The byte offset of chunk `i`'s `struct sr_meta_chunk` (`(sm + 1) + i`), checked.
fn chunk_off(i: usize) -> Option<usize> {
    i.checked_mul(size_of::<SrMetaChunk>())?
        .checked_add(size_of::<SrMetadata>())
}

/// A chunk's metadata area, read: the header, the chunk table and the optional items lent in
/// place.
#[derive(Clone, Copy)]
pub struct SrMetaArea<'a> {
    area: &'a [u8],
    hdr: &'a SrMetadata,
}

impl<'a> SrMetaArea<'a> {
    /// A view of `area`, [`SrMetaError::Short`] when it cannot hold a `struct sr_metadata`.
    pub fn new(area: &'a [u8]) -> Result<Self, SrMetaError> {
        let hdr = pod::view(area, 0).ok_or(SrMetaError::Short)?;
        Ok(SrMetaArea { area, hdr })
    }

    /// The `struct sr_metadata` at the area's start.
    pub fn header(&self) -> &'a SrMetadata {
        self.hdr
    }

    /// The number of chunks the header names (`ssd_chunk_no`).
    pub fn chunk_no(&self) -> usize {
        self.hdr.ssdi().ssd_chunk_no as usize
    }

    /// Chunk `i`'s metadata: [`SrMetaError::ChunkPastEnd`] when `i` is not under
    /// `ssd_chunk_no` or the entry does not fit in the area.
    pub fn chunk_at(&self, i: usize) -> Result<&'a SrMetaChunk, SrMetaError> {
        if i >= self.chunk_no() {
            return Err(SrMetaError::ChunkPastEnd);
        }
        chunk_off(i)
            .and_then(|off| pod::view(self.area, off))
            .ok_or(SrMetaError::ChunkPastEnd)
    }

    /// The offset of the first optional item: after `ssd_chunk_no` chunks, checked against
    /// the area's end.
    pub fn opt_start(&self) -> Result<usize, SrMetaError> {
        match chunk_off(self.chunk_no()) {
            Some(off) if off <= self.area.len() => Ok(off),
            _ => Err(SrMetaError::ChunkPastEnd),
        }
    }

    /// The `ssd_opt_no` optional items, in the area's order (the C's walk; it pushes each at
    /// its list's head, so its list holds them in reverse). With items to walk and a chunk
    /// table past the area's end, the first is that error.
    pub fn opt_iter(&self) -> SrMetaOpts<'a> {
        let (off, err) = match self.opt_start() {
            Ok(off) => (off, None),
            Err(e) => (self.area.len(), Some(e)),
        };
        SrMetaOpts {
            area: self.area,
            off,
            left: self.hdr.ssdi().ssd_opt_no,
            err,
        }
    }
}

/// The walk of an area's optional items ([`SrMetaArea::opt_iter`]): at most `ssd_opt_no`
/// items, ended by the first error, which it yields once.
pub struct SrMetaOpts<'a> {
    area: &'a [u8],
    off: usize,
    /// Items still to walk; 0 once one failed.
    left: u32,
    /// The error the first step yields (the chunk table's).
    err: Option<SrMetaError>,
}

impl<'a> SrMetaOpts<'a> {
    /// The item at `self.off` and the offset after it.
    fn step(&self) -> Result<(SrMetaOpt<'a>, usize), SrMetaError> {
        let hdr: &'a SrMetaOptHdr =
            pod::view(self.area, self.off).ok_or(SrMetaError::OptPastEnd)?;
        let som_length = hdr.som_length;
        let (len, old) = match som_length {
            0 => (SR_OLD_META_OPT_SIZE, true),
            l if (l as usize) < size_of::<SrMetaOptHdr>() => {
                return Err(SrMetaError::OptTooShort(l));
            }
            l => (l as usize, false),
        };
        let end = self.off.checked_add(len).ok_or(SrMetaError::OptPastEnd)?;
        let bytes = self
            .area
            .get(self.off..end)
            .ok_or(SrMetaError::OptPastEnd)?;
        let opt = if old {
            SrMetaOpt::Old { hdr, record: bytes }
        } else {
            SrMetaOpt::Var { hdr, item: bytes }
        };
        Ok((opt, end))
    }
}

impl<'a> Iterator for SrMetaOpts<'a> {
    type Item = Result<SrMetaOpt<'a>, SrMetaError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        let step = match self.err.take() {
            Some(e) => Err(e),
            None => self.step(),
        };
        match step {
            Ok((opt, end)) => {
                self.off = end;
                Some(Ok(opt))
            }
            Err(e) => {
                self.left = 0;
                Some(Err(e))
            }
        }
    }
}

impl core::iter::FusedIterator for SrMetaOpts<'_> {}

/// A chunk's metadata area, written (`sr_meta_save`'s buffer): the header, the chunk table
/// and the bytes after it lent mutably in place.
pub struct SrMetaAreaMut<'a> {
    area: &'a mut [u8],
}

impl<'a> SrMetaAreaMut<'a> {
    /// A view of `area`, [`SrMetaError::Short`] when it cannot hold a `struct sr_metadata`.
    pub fn new(area: &'a mut [u8]) -> Result<Self, SrMetaError> {
        if area.len() < size_of::<SrMetadata>() {
            return Err(SrMetaError::Short);
        }
        Ok(SrMetaAreaMut { area })
    }

    /// The area read (never `Short`: `new` checked the length).
    pub fn view(&self) -> Result<SrMetaArea<'_>, SrMetaError> {
        SrMetaArea::new(self.area)
    }

    /// The `struct sr_metadata` at the area's start, to change.
    pub fn header_mut(&mut self) -> Result<&mut SrMetadata, SrMetaError> {
        pod::view_mut(self.area, 0).ok_or(SrMetaError::Short)
    }

    /// Chunk `i`'s metadata, to change: as [`SrMetaArea::chunk_at`], against the header's
    /// `ssd_chunk_no` (set it first).
    pub fn chunk_at_mut(&mut self, i: usize) -> Result<&mut SrMetaChunk, SrMetaError> {
        if i >= self.view()?.chunk_no() {
            return Err(SrMetaError::ChunkPastEnd);
        }
        let off = chunk_off(i).ok_or(SrMetaError::ChunkPastEnd)?;
        pod::view_mut(self.area, off).ok_or(SrMetaError::ChunkPastEnd)
    }

    /// The bytes after the chunk table, where the optional items are written one after the
    /// other.
    pub fn opt_area_mut(&mut self) -> Result<&mut [u8], SrMetaError> {
        let off = self.view()?.opt_start()?;
        self.area.get_mut(off..).ok_or(SrMetaError::ChunkPastEnd)
    }
}

/// `SR_MAX_LD`: the targets of softraid's bus; target 0 is never a volume's (the C's "not
/// linked" mark).
pub const SR_MAX_LD: usize = 256;
/// `SR_MAX_CMDS`.
pub const SR_MAX_CMDS: usize = 16;
/// `SR_MAX_STATES`: the chunk states `sr_set_vol_state` counts (`BIOC_SDONLINE` ..
/// `BIOC_SDSCRUB`).
pub const SR_MAX_STATES: usize = 7;
/// `SR_VM_IGNORE_DIRTY`.
pub const SR_VM_IGNORE_DIRTY: i32 = 1;
/// `SR_REBUILD_IO_SIZE`: blocks a rebuild moves at once.
pub const SR_REBUILD_IO_SIZE: i64 = 128;

/// `SR_WU_FREE`.
pub const SR_WU_FREE: i32 = 0;
/// `SR_WU_INPROGRESS`.
pub const SR_WU_INPROGRESS: i32 = 1;
/// `SR_WU_OK`.
pub const SR_WU_OK: i32 = 2;
/// `SR_WU_FAILED`.
pub const SR_WU_FAILED: i32 = 3;
/// `SR_WU_PARTIALLYFAILED`.
pub const SR_WU_PARTIALLYFAILED: i32 = 4;
/// `SR_WU_DEFERRED`.
pub const SR_WU_DEFERRED: i32 = 5;
/// `SR_WU_PENDING`.
pub const SR_WU_PENDING: i32 = 6;
/// `SR_WU_RESTART`.
pub const SR_WU_RESTART: i32 = 7;
/// `SR_WU_REQUEUE`.
pub const SR_WU_REQUEUE: i32 = 8;
/// `SR_WU_CONSTRUCT`.
pub const SR_WU_CONSTRUCT: i32 = 9;

/// `SR_WUF_REBUILD`: rebuild io.
pub const SR_WUF_REBUILD: i32 = 1 << 0;
/// `SR_WUF_REBUILDIOCOMP`: rebuild io complete.
pub const SR_WUF_REBUILDIOCOMP: i32 = 1 << 1;
/// `SR_WUF_FAIL`: RAID6: failure.
pub const SR_WUF_FAIL: i32 = 1 << 2;
/// `SR_WUF_FAILIOCOMP`.
pub const SR_WUF_FAILIOCOMP: i32 = 1 << 3;
/// `SR_WUF_WAKEUP`: wakeup on I/O completion.
pub const SR_WUF_WAKEUP: i32 = 1 << 4;
/// `SR_WUF_DISCIPLINE`: discipline specific I/O.
pub const SR_WUF_DISCIPLINE: i32 = 1 << 5;
/// `SR_WUF_FAKE`: faked workunit.
pub const SR_WUF_FAKE: i32 = 1 << 6;

/// `SR_CCB_FREE`.
pub const SR_CCB_FREE: i32 = 0;
/// `SR_CCB_INPROGRESS`.
pub const SR_CCB_INPROGRESS: i32 = 1;
/// `SR_CCB_OK`.
pub const SR_CCB_OK: i32 = 2;
/// `SR_CCB_FAILED`.
pub const SR_CCB_FAILED: i32 = 3;
/// `SR_CCBF_FREEBUF`: the ccb owns its data block ([`CcbData::Owned`]), freed by its put.
pub const SR_CCBF_FREEBUF: i32 = 1 << 0;

/// `SR_RAID0_NOWU`.
pub const SR_RAID0_NOWU: u32 = 16;
/// `SR_RAID1_NOWU`.
pub const SR_RAID1_NOWU: u32 = 16;
/// `SR_RAID5_NOWU`.
pub const SR_RAID5_NOWU: u32 = 16;
/// `SR_RAID6_NOWU`.
pub const SR_RAID6_NOWU: u32 = 16;
/// `SR_CRYPTO_NOWU`.
pub const SR_CRYPTO_NOWU: u32 = 16;
/// `SR_CONCAT_NOWU`.
pub const SR_CONCAT_NOWU: u32 = 16;
/// `SR_RAID1C_NOWU`.
pub const SR_RAID1C_NOWU: u32 = 16;

/// `SR_MD_RAID0`.
pub const SR_MD_RAID0: u8 = 0;
/// `SR_MD_RAID1`.
pub const SR_MD_RAID1: u8 = 1;
/// `SR_MD_RAID5`.
pub const SR_MD_RAID5: u8 = 2;
/// `SR_MD_CACHE`.
pub const SR_MD_CACHE: u8 = 3;
/// `SR_MD_CRYPTO`.
pub const SR_MD_CRYPTO: u8 = 4;
/// `SR_MD_RAID6` (AOE was 5 and 6, `SR_MD_RAID4` 7).
pub const SR_MD_RAID6: u8 = 8;
/// `SR_MD_CONCAT`.
pub const SR_MD_CONCAT: u8 = 9;
/// `SR_MD_RAID1C`.
pub const SR_MD_RAID1C: u8 = 10;

/// `SR_CAP_SYSTEM_DISK`: attaches as a system disk.
pub const SR_CAP_SYSTEM_DISK: u32 = 0x0000_0001;
/// `SR_CAP_AUTO_ASSEMBLE`: can auto assemble.
pub const SR_CAP_AUTO_ASSEMBLE: u32 = 0x0000_0002;
/// `SR_CAP_REBUILD`: supports rebuild.
pub const SR_CAP_REBUILD: u32 = 0x0000_0004;
/// `SR_CAP_NON_COERCED`: uses non-coerced size.
pub const SR_CAP_NON_COERCED: u32 = 0x0000_0008;
/// `SR_CAP_REDUNDANT`: redundant copies of data.
pub const SR_CAP_REDUNDANT: u32 = 0x0000_0010;

/// No index: the C's `NULL` link.
const NIL: u32 = u32::MAX;

/// An element's link in one [`IdxQueue`] family (a `TAILQ_ENTRY` of an array element): the
/// neighbours' indices and whether the element is linked at all.
#[derive(Clone, Copy, Debug)]
pub struct IdxLink {
    /// `tqe_prev`, as an index ([`NIL`] for the head).
    prev: u32,
    /// `tqe_next`, as an index ([`NIL`] for the tail).
    next: u32,
    /// On a queue of this family.
    linked: bool,
}

impl IdxLink {
    /// An unlinked element's link.
    pub const fn new() -> Self {
        Self {
            prev: NIL,
            next: NIL,
            linked: false,
        }
    }

    /// Whether the element is on a queue of the link's family.
    pub fn is_linked(&self) -> bool {
        self.linked
    }
}

impl Default for IdxLink {
    fn default() -> Self {
        Self::new()
    }
}

/// An array element's link of one family: which [`IdxLink`] of the element a queue uses (the
/// `field` of `TAILQ_INSERT_TAIL(head, elm, field)`).
pub trait IdxAdapter {
    /// The array's element.
    type Elem;
    /// The element's link of this family.
    fn link(e: &Self::Elem) -> &IdxLink;
    /// The element's link of this family, to change.
    fn link_mut(e: &mut Self::Elem) -> &mut IdxLink;
}

/// `TAILQ_HEAD` of array elements linked by index (N7.7f): the queue owns no element; each
/// operation is given the array its indices name. Insert, remove, `first`, `last`, `next` and
/// `prev` are O(1), as the C's. Inserting a linked element or removing one that is not on
/// this queue is `panic(9)`: a double insert cannot corrupt a list.
pub struct IdxQueue<A> {
    /// `tqh_first`.
    head: u32,
    /// `tqh_last`, as the last element's index.
    tail: u32,
    /// The elements on the queue.
    len: u32,
    _a: PhantomData<fn() -> A>,
}

impl<A: IdxAdapter> IdxQueue<A> {
    /// `TAILQ_INIT`.
    pub const fn new() -> Self {
        Self {
            head: NIL,
            tail: NIL,
            len: 0,
            _a: PhantomData,
        }
    }

    /// `TAILQ_EMPTY`.
    pub fn is_empty(&self) -> bool {
        self.head == NIL
    }

    /// The elements on the queue.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// `TAILQ_FIRST`.
    pub fn first(&self) -> Option<usize> {
        idx(self.head)
    }

    /// `TAILQ_LAST`.
    pub fn last(&self) -> Option<usize> {
        idx(self.tail)
    }

    /// `TAILQ_NEXT(a[i])`.
    pub fn next(&self, a: &[A::Elem], i: usize) -> Option<usize> {
        idx(A::link(&a[i]).next)
    }

    /// `TAILQ_PREV(a[i])`.
    pub fn prev(&self, a: &[A::Elem], i: usize) -> Option<usize> {
        idx(A::link(&a[i]).prev)
    }

    /// `TAILQ_INSERT_TAIL(q, a[i])`.
    pub fn insert_tail(&mut self, a: &mut [A::Elem], i: usize) {
        let me = slot(a, i);
        let l = A::link_mut(&mut a[i]);
        if l.linked {
            kpanic(format_args!("IdxQueue::insert_tail: element {i} is linked"));
        }
        *l = IdxLink {
            prev: self.tail,
            next: NIL,
            linked: true,
        };
        match idx(self.tail) {
            Some(t) => A::link_mut(&mut a[t]).next = me,
            None => self.head = me,
        }
        self.tail = me;
        self.len += 1;
    }

    /// `TAILQ_INSERT_HEAD(q, a[i])`.
    pub fn insert_head(&mut self, a: &mut [A::Elem], i: usize) {
        let me = slot(a, i);
        let l = A::link_mut(&mut a[i]);
        if l.linked {
            kpanic(format_args!("IdxQueue::insert_head: element {i} is linked"));
        }
        *l = IdxLink {
            prev: NIL,
            next: self.head,
            linked: true,
        };
        match idx(self.head) {
            Some(h) => A::link_mut(&mut a[h]).prev = me,
            None => self.tail = me,
        }
        self.head = me;
        self.len += 1;
    }

    /// `TAILQ_REMOVE(q, a[i])`: `panic(9)` when the element is not on this queue (its ends
    /// do not lead to this head and tail).
    pub fn remove(&mut self, a: &mut [A::Elem], i: usize) {
        let me = slot(a, i);
        let l = *A::link(&a[i]);
        let at_head = l.prev == NIL;
        let at_tail = l.next == NIL;
        if !l.linked || (at_head && self.head != me) || (at_tail && self.tail != me) {
            kpanic(format_args!(
                "IdxQueue::remove: element {i} is not on the queue"
            ));
        }
        match idx(l.prev) {
            Some(p) => A::link_mut(&mut a[p]).next = l.next,
            None => self.head = l.next,
        }
        match idx(l.next) {
            Some(n) => A::link_mut(&mut a[n]).prev = l.prev,
            None => self.tail = l.prev,
        }
        *A::link_mut(&mut a[i]) = IdxLink::new();
        self.len -= 1;
    }

    /// `TAILQ_FIRST` and its `TAILQ_REMOVE`.
    pub fn pop_head(&mut self, a: &mut [A::Elem]) -> Option<usize> {
        let h = idx(self.head)?;
        self.remove(a, h);
        Some(h)
    }

    /// The indices from the head (`TAILQ_FOREACH`), each step O(1).
    pub fn iter<'a>(&self, a: &'a [A::Elem]) -> IdxIter<'a, A> {
        IdxIter { a, at: self.head }
    }
}

impl<A: IdxAdapter> Default for IdxQueue<A> {
    fn default() -> Self {
        Self::new()
    }
}

/// [`IdxQueue::iter`]'s walk.
pub struct IdxIter<'a, A: IdxAdapter> {
    a: &'a [A::Elem],
    at: u32,
}

impl<A: IdxAdapter> Iterator for IdxIter<'_, A> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let i = idx(self.at)?;
        self.at = A::link(&self.a[i]).next;
        Some(i)
    }
}

/// A link word as an index.
fn idx(v: u32) -> Option<usize> {
    (v != NIL).then_some(v as usize)
}

/// Element `i`'s link word, checked against the array (`panic(9)` past its end).
fn slot<T>(a: &[T], i: usize) -> u32 {
    match u32::try_from(i) {
        Ok(v) if i < a.len() && v != NIL => v,
        _ => kpanic(format_args!(
            "IdxQueue: index {i} past the array of {}",
            a.len()
        )),
    }
}

/// A work unit's index in its discipline's array (the C's `struct sr_workunit *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WuId(pub usize);

/// A ccb's index in its discipline's array (the C's `struct sr_ccb *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CcbId(pub usize);

/// The processing queue a work unit is on (`swu_link`'s list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WuQueue {
    /// None (being worked on: in `sr_scsi_cmd`, `sd_scsi_rw`).
    None,
    /// `sd_wu_freeq`.
    Free,
    /// `sd_wu_pendq`.
    Pend,
    /// `sd_wu_defq`.
    Def,
}

/// A request softraid makes itself, which no midlayer owns: `sr_rebuild`'s `xs_r` and `xs_w`
/// on its stack (U209), its data a buffer the rebuild thread owns (by address).
#[derive(Clone, Copy, Debug)]
pub struct SrXfer {
    /// `flags` (`SCSI_DATA_IN`, `SCSI_DATA_OUT`).
    pub flags: i32,
    /// `cmd`.
    pub cmd: ScsiGeneric,
    /// `cmdlen`.
    pub cmdlen: usize,
    /// `data`: the kernel address of the bytes.
    pub data: usize,
    /// `datalen`.
    pub datalen: usize,
    /// `error`.
    pub error: i32,
}

/// What a discipline reads of a unit's transfer to build its I/O: a copy of the scalars
/// (`xs->flags`, `xs->cmd`, `xs->cmdlen`, `xs->datalen`, `xs->data`).
#[derive(Clone, Copy, Debug)]
pub struct XferInfo {
    /// `xs->flags`.
    pub flags: i32,
    /// `xs->cmd`.
    pub cmd: ScsiGeneric,
    /// `xs->cmdlen`.
    pub cmdlen: usize,
    /// `xs->datalen`.
    pub datalen: usize,
    /// `xs->data` as a kernel address and length (`None`: no data).
    pub data: Option<(usize, usize)>,
}

impl XferInfo {
    /// The address of `xs->data` when it holds the whole transfer (`datalen` bytes), for a
    /// discipline that sends the bytes to its chunks by address; `None` when it does not
    /// (no data, or less than `datalen`: the chunks would move bytes past it).
    pub fn data_addr(&self) -> Option<usize> {
        self.data
            .filter(|&(_, len)| len >= self.datalen)
            .map(|(addr, _)| addr)
    }
}

/// `swu_xs`: the transfer a unit serves.
pub enum WuXs {
    /// `NULL` (a free unit, or a discipline's own I/O, `SR_WUF_DISCIPLINE`).
    None,
    /// The midlayer's transfer (`xs->io` is the unit), held from `sr_scsi_cmd` to `scsi_done`.
    Scsi(XsBox),
    /// softraid's own (`sr_rebuild`'s).
    Own(SrXfer),
}

impl WuXs {
    /// Whether there is no transfer (`swu_xs == NULL`).
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// The transfer's scalars.
    pub fn info(&self) -> Option<XferInfo> {
        match self {
            Self::None => None,
            Self::Scsi(xs) => Some(XferInfo {
                flags: xs.flags,
                cmd: xs.cmd,
                cmdlen: xs.cmdlen,
                datalen: xs.datalen,
                data: xs.data_kva(),
            }),
            Self::Own(x) => Some(XferInfo {
                flags: x.flags,
                cmd: x.cmd,
                cmdlen: x.cmdlen,
                datalen: x.datalen,
                data: Some((x.data, x.datalen)),
            }),
        }
    }

    /// `xs->error = e`.
    pub fn set_error(&mut self, e: i32) {
        match self {
            Self::None => {}
            Self::Scsi(xs) => xs.error = e,
            Self::Own(x) => x.error = e,
        }
    }

    /// `xs->error`.
    pub fn error(&self) -> Option<i32> {
        match self {
            Self::None => None,
            Self::Scsi(xs) => Some(xs.error),
            Self::Own(x) => Some(x.error),
        }
    }
}

/// `struct sr_workunit`: an element of the discipline's unit array; its links are indices,
/// its queue a state ([`WuQueue`]).
pub struct Workunit {
    /// `swu_xs`.
    pub xs: WuXs,
    /// `swu_state` (`SR_WU_*`).
    pub state: i32,
    /// `swu_flags` (`SR_WUF_*`).
    pub flags: i32,
    /// `swu_blk_start`.
    pub blk_start: Daddr,
    /// `swu_blk_end`.
    pub blk_end: Daddr,
    /// `swu_io_count`: the ios that make up the unit.
    pub io_count: u32,
    /// `swu_ios_complete`.
    pub ios_complete: u32,
    /// `swu_ios_failed`.
    pub ios_failed: u32,
    /// `swu_ios_succeeded`.
    pub ios_succeeded: u32,
    /// `swu_collider`: the unit deferred behind this one.
    pub collider: Option<WuId>,
    /// `swu_ccb`: the ccbs of the unit.
    pub ccbs: IdxQueue<CcbLink>,
    /// `swu_cb_active`: in `sr_raid_startwu`'s collection of the ccbs.
    pub cb_active: bool,
    /// The queue `link` is on.
    on: WuQueue,
    /// `swu_link`.
    link: IdxLink,
    /// The done queue's link (the C's `swu_task` pending on `sd_taskq`).
    done: IdxLink,
    /// What the C allocates past the unit (`sd_wu_size`: crypto's `struct sr_crypto_wu`),
    /// from [`SrDiscipline::wu_ext`].
    pub ext: Option<Box<dyn Any + Send>>,
}

impl Workunit {
    /// A zeroed unit (`malloc(sd_wu_size, M_ZERO)`) with its extension.
    pub fn new(ext: Option<Box<dyn Any + Send>>) -> Self {
        Self {
            xs: WuXs::None,
            state: SR_WU_FREE,
            flags: 0,
            blk_start: 0,
            blk_end: 0,
            io_count: 0,
            ios_complete: 0,
            ios_failed: 0,
            ios_succeeded: 0,
            collider: None,
            ccbs: IdxQueue::new(),
            cb_active: false,
            on: WuQueue::None,
            link: IdxLink::new(),
            done: IdxLink::new(),
            ext,
        }
    }

    /// The processing queue the unit is on.
    pub fn on(&self) -> WuQueue {
        self.on
    }

    /// Whether the unit waits on the done queue for its callback.
    pub fn is_done_queued(&self) -> bool {
        self.done.linked
    }
}

/// `swu_link`: the processing queues' family.
pub struct WuLink;

impl IdxAdapter for WuLink {
    type Elem = Workunit;
    fn link(e: &Workunit) -> &IdxLink {
        &e.link
    }
    fn link_mut(e: &mut Workunit) -> &mut IdxLink {
        &mut e.link
    }
}

/// The done queue's family (units whose callback the discipline's task runs, in order).
pub struct WuDoneLink;

impl IdxAdapter for WuDoneLink {
    type Elem = Workunit;
    fn link(e: &Workunit) -> &IdxLink {
        &e.done
    }
    fn link_mut(e: &mut Workunit) -> &mut IdxLink {
        &mut e.done
    }
}

/// `ccb_buf`'s ownership: the ccb holds its buffer's token while it is idle; the token goes
/// down the chunk's strategy and comes back through `biodone`'s callback.
pub enum CcbBuf {
    /// No buffer (before `sr_ccb_alloc`, after `sr_ccb_free`).
    None,
    /// The token, here.
    Parked(BufRef),
    /// The token is in the I/O (`VOP_STRATEGY` to `sr_ccb_done`).
    InFlight,
}

/// `ccb_buf.b_data`: what the chunk I/O moves.
pub enum CcbData {
    /// No data (a free ccb).
    None,
    /// Bytes the ccb does not own, by kernel address: the transfer's (`xs->data` + offset)
    /// or a buffer its owner keeps until the unit completes.
    Addr(usize),
    /// A block the ccb owns and frees with its put (`SR_CCBF_FREEBUF`, `sr_block_get`).
    Owned(MArray<u8>),
}

impl CcbData {
    /// The kernel address of the bytes (0 for none).
    pub fn addr(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Addr(a) => *a,
            Self::Owned(b) => b.as_ptr().addr(),
        }
    }
}

/// `ccb_opaque`: what a discipline keeps per ccb.
pub enum CcbOpaque {
    /// `NULL`.
    None,
    /// RAID 5's and RAID 6's read: where its bytes go once it is done.
    Xor(XorOpaque),
    /// A word (crypto's unit).
    Word(usize),
}

/// The buffer a parity discipline's read is folded into (the C's pointer in `ccb_opaque`),
/// named by the ccb that owns it: a ccb's index stays valid until its unit's ccbs are
/// released, which the C's pointer did not promise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XorTo {
    /// The owned block of that ccb ([`CcbData::Owned`]): a parity write's (`xorbuf`,
    /// `pbuf`, `qbuf` with `SR_CCBF_FREEBUF`).
    Data(CcbId),
    /// The accumulator that ccb holds ([`XorOpaque::acc`]): a degraded read's, where the C
    /// folds into `xs->data` itself.
    Acc(CcbId),
}

/// RAID 5's `xorbuf` and RAID 6's `struct sr_raid6_opaque` of one read ccb: once its read
/// succeeded, `p[at..] ^= data` and `q[at..] ^= gn * data` (GF(2^8)).
pub struct XorOpaque {
    /// `pbuf` (RAID 5's `xorbuf`).
    pub p: Option<XorTo>,
    /// `qbuf`.
    pub q: Option<XorTo>,
    /// `gn`: the factor of `q`.
    pub gn: u8,
    /// Where in the targets the read's bytes go (a degraded read's offset in its transfer;
    /// 0 for a parity block).
    pub at: usize,
    /// The accumulator this ccb holds when it is the first read of a degraded transfer: the
    /// transfer's bytes, zeroed when made (the C's `memset(data, 0, length)`), copied into
    /// the transfer in thread context once the unit is done (U208: the interrupt never
    /// touches the transfer's bytes).
    pub acc: Option<MArray<u8>>,
}

/// `struct sr_ccb`: an element of the discipline's ccb array.
pub struct Ccb {
    /// `ccb_buf`: a `bufpl` header the ccb owns (U206).
    pub buf: CcbBuf,
    /// `ccb_wu`.
    pub wu: Option<WuId>,
    /// `ccb_target`: the chunk (-1: none).
    pub target: i32,
    /// `ccb_state` (`SR_CCB_*`).
    pub state: i32,
    /// `ccb_flags` (`SR_CCBF_*`).
    pub flags: i32,
    /// `ccb_buf.b_data`.
    pub data: CcbData,
    /// `ccb_opaque`.
    pub opaque: CcbOpaque,
    /// `ccb_link`: the free queue or its unit's list.
    link: IdxLink,
}

impl Ccb {
    /// A zeroed ccb.
    pub fn new() -> Self {
        Self {
            buf: CcbBuf::None,
            wu: None,
            target: -1,
            state: SR_CCB_FREE,
            flags: 0,
            data: CcbData::None,
            opaque: CcbOpaque::None,
            link: IdxLink::new(),
        }
    }
}

impl Default for Ccb {
    fn default() -> Self {
        Self::new()
    }
}

/// `ccb_link`'s family.
pub struct CcbLink;

impl IdxAdapter for CcbLink {
    type Elem = Ccb;
    fn link(e: &Ccb) -> &IdxLink {
        &e.link
    }
    fn link_mut(e: &mut Ccb) -> &mut IdxLink {
        &mut e.link
    }
}

/// An array allocated with the discipline's resources (`sr_wu_alloc`, `sr_ccb_alloc`): empty
/// before them and after their free.
pub struct Slots<T>(Option<MArray<T>>);

impl<T> Slots<T> {
    /// No array.
    pub const fn none() -> Self {
        Self(None)
    }

    /// The array made.
    pub fn of(a: MArray<T>) -> Self {
        Self(Some(a))
    }

    /// Whether the array exists.
    pub fn is_some(&self) -> bool {
        self.0.is_some()
    }

    /// The array, given up.
    pub fn take(&mut self) -> Option<MArray<T>> {
        self.0.take()
    }
}

impl<T> Deref for Slots<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        self.0.as_deref().unwrap_or(&[])
    }
}

impl<T> DerefMut for Slots<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        match &mut self.0 {
            Some(a) => a,
            None => &mut [],
        }
    }
}

/// What the I/O path reads of one chunk (`sd_vol.sv_chunks[i]`'s runtime half).
pub struct IoChunk {
    /// `src_vn`: the opened block device's buffers (its vnode lives for ever).
    pub vn: Option<&'static VnodeBufs>,
    /// `src_dev_mm`.
    pub dev: Dev,
    /// `src_meta.scm_status` (`BIOC_SD*`): its home, which `sr_meta_save` writes out.
    pub status: i32,
    /// `src_meta.scmi.scm_coerced_size`.
    pub coerced_size: i64,
    /// `src_size`, in blocks (CONCAT's map of the volume).
    pub size: i64,
    /// `src_meta.scmi.scm_devname`, for the I/O path's messages.
    pub devname: [u8; 32],
}

/// What the I/O path reads of the volume's metadata, copied from it when it is set (the C
/// reads `sd->sd_meta` at `splbio`; here the metadata is behind a sleeping lock, so the path
/// that may run in an interrupt keeps its own copy inside the state's lock).
pub struct IoGeom {
    /// `ssdi.ssd_size`: the volume's blocks.
    pub size: i64,
    /// `ssd_data_blkno`.
    pub data_blkno: i64,
    /// `ssdi.ssd_strip_size`.
    pub strip_size: u32,
    /// `ssdi.ssd_secsize`.
    pub secsize: u32,
    /// `ssdi.ssd_chunk_no`.
    pub chunk_no: u32,
    /// `ssdi.ssd_level`.
    pub level: u32,
    /// `ssdi.ssd_vendor`.
    pub vendor: [u8; 8],
    /// `ssdi.ssd_product`.
    pub product: [u8; 16],
    /// `ssdi.ssd_revision`.
    pub revision: [u8; 4],
    /// `ssd_devname`.
    pub devname: [u8; 32],
    /// The chunks, by chunk id.
    pub chunks: Slots<IoChunk>,
}

impl IoGeom {
    /// Nothing known yet.
    pub const fn new() -> Self {
        Self {
            size: 0,
            data_blkno: 0,
            strip_size: 0,
            secsize: 0,
            chunk_no: 0,
            level: 0,
            vendor: [0; 8],
            product: [0; 16],
            revision: [0; 4],
            devname: [0; 32],
            chunks: Slots::none(),
        }
    }

    /// The header's words, copied from `md`.
    pub fn set_from(&mut self, md: &SrMetadata) {
        let i = md.ssdi();
        self.size = i.ssd_size;
        self.data_blkno = i64::from(md.ssd_data_blkno);
        self.strip_size = i.ssd_strip_size;
        self.secsize = i.ssd_secsize;
        self.chunk_no = i.ssd_chunk_no;
        self.level = i.ssd_level;
        self.vendor = i.ssd_vendor;
        self.product = i.ssd_product;
        self.revision = i.ssd_revision;
        self.devname = md.ssd_devname;
    }

    /// Chunk `c`'s status (`sv_chunks[c]->src_meta.scm_status`); `panic(9)` past the chunks.
    pub fn status(&self, c: usize) -> i32 {
        match self.chunks.get(c) {
            Some(ch) => ch.status,
            None => kpanic(format_args!("softraid: chunk {c} past the volume's")),
        }
    }

    /// `sv_chunks[c]->src_meta.scm_status = s`; `panic(9)` past the chunks.
    pub fn set_status(&mut self, c: usize, s: i32) {
        match self.chunks.get_mut(c) {
            Some(ch) => ch.status = s,
            None => kpanic(format_args!("softraid: chunk {c} past the volume's")),
        }
    }
}

impl Default for IoGeom {
    fn default() -> Self {
        Self::new()
    }
}

/// The tasks the C adds at `splbio` from the I/O path, asked for under the state's lock and
/// added by [`softraid::sr_kick`] once it is left (a task is added with no lock of the
/// discipline's held, as its runner takes them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kicks {
    /// The done queue's task (`task_add(sd->sd_taskq, &wu->swu_task)`, `sr_wu_done`).
    pub done: bool,
    /// `task_add(systq, &sd->sd_meta_save_task)` (`sr_set_chunk_state`).
    pub meta_save: bool,
    /// `task_add(systq, &sd->sd_hotspare_rebuild_task)` (RAID 1's `sd_set_vol_state`).
    pub hotspare_rebuild: bool,
}

impl Kicks {
    /// Whether any task is asked for.
    pub fn any(&self) -> bool {
        self.done || self.meta_save || self.hotspare_rebuild
    }
}

/// What the I/O path reads and writes (the C's `splbio` and `sd_wu_mtx`, merged, U205):
/// the units, the ccbs and their queues, the volume's state, the I/O copy of the metadata.
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the C's sd_sync, sd_must_flush, sd_ready, sd_deleted and sd_reb_active"
)]
pub struct SdState {
    /// `sd_wu`: every unit.
    pub wu: Slots<Workunit>,
    /// `sd_ccb`.
    pub ccb: Slots<Ccb>,
    /// `sd_wu_freeq`.
    pub wu_freeq: IdxQueue<WuLink>,
    /// `sd_wu_pendq`.
    pub wu_pendq: IdxQueue<WuLink>,
    /// `sd_wu_defq`.
    pub wu_defq: IdxQueue<WuLink>,
    /// The units whose `sr_wu_done_callback` the discipline's task runs, in completion order
    /// (the C's per-unit `swu_task` on `sd_taskq`).
    pub wu_doneq: IdxQueue<WuDoneLink>,
    /// `sd_ccb_freeq`.
    pub ccb_freeq: IdxQueue<CcbLink>,
    /// The I/O path's copy of the metadata, with the chunks' runtime half.
    pub io: IoGeom,
    /// `sd_vol_status` (`BIOC_SV*`).
    pub vol_status: i32,
    /// `sd_sync`.
    pub sync: bool,
    /// `sd_must_flush`.
    pub must_flush: bool,
    /// `sd_ready`: fully operational.
    pub ready: bool,
    /// `sd_deleted`.
    pub deleted: bool,
    /// `sd_reb_active`: rebuild in progress.
    pub reb_active: bool,
    /// `sd_wu_pending`: units out of the free queue.
    pub wu_pending: i32,
    /// `sd_wu_collisions`.
    pub collisions: u64,
    /// `sd_scsi_sense`.
    pub sense: ScsiSenseData,
    /// The discipline's hotplug function is registered (`sr_hotplug_register`).
    pub hotplug_registered: bool,
    /// The tasks asked for in this section of the lock.
    pub kick: Kicks,
}

impl SdState {
    /// A discipline's state before its resources (`M_ZERO`).
    pub fn new() -> Self {
        Self {
            wu: Slots::none(),
            ccb: Slots::none(),
            wu_freeq: IdxQueue::new(),
            wu_pendq: IdxQueue::new(),
            wu_defq: IdxQueue::new(),
            wu_doneq: IdxQueue::new(),
            ccb_freeq: IdxQueue::new(),
            io: IoGeom::new(),
            vol_status: 0,
            sync: false,
            must_flush: false,
            ready: false,
            deleted: false,
            reb_active: false,
            wu_pending: 0,
            collisions: 0,
            sense: ScsiSenseData::default(),
            hotplug_registered: false,
            kick: Kicks {
                done: false,
                meta_save: false,
                hotspare_rebuild: false,
            },
        }
    }

    /// The tasks asked for, taken (the caller adds them after the lock, [`softraid::sr_kick`]).
    pub fn take_kicks(&mut self) -> Kicks {
        core::mem::take(&mut self.kick)
    }

    /// Unit `w`.
    pub fn unit(&mut self, w: WuId) -> &mut Workunit {
        match self.wu.get_mut(w.0) {
            Some(u) => u,
            None => kpanic(format_args!("softraid: work unit {} past the array", w.0)),
        }
    }

    /// Ccb `c`.
    pub fn ccb_mut(&mut self, c: CcbId) -> &mut Ccb {
        match self.ccb.get_mut(c.0) {
            Some(x) => x,
            None => kpanic(format_args!("softraid: ccb {} past the array", c.0)),
        }
    }

    /// Unit `w` onto queue `q` (at its tail); `panic(9)` when it is on one.
    pub fn wu_enqueue(&mut self, w: WuId, q: WuQueue) {
        let st = self;
        if st.unit(w).on != WuQueue::None {
            kpanic(format_args!("softraid: work unit {} queued twice", w.0));
        }
        match q {
            WuQueue::None => return,
            WuQueue::Free => st.wu_freeq.insert_tail(&mut st.wu, w.0),
            WuQueue::Pend => st.wu_pendq.insert_tail(&mut st.wu, w.0),
            WuQueue::Def => st.wu_defq.insert_tail(&mut st.wu, w.0),
        }
        st.unit(w).on = q;
    }

    /// Unit `w` off the queue it is on (nothing when it is on none).
    pub fn wu_dequeue(&mut self, w: WuId) {
        let st = self;
        match st.unit(w).on {
            WuQueue::None => return,
            WuQueue::Free => st.wu_freeq.remove(&mut st.wu, w.0),
            WuQueue::Pend => st.wu_pendq.remove(&mut st.wu, w.0),
            WuQueue::Def => st.wu_defq.remove(&mut st.wu, w.0),
        }
        st.unit(w).on = WuQueue::None;
    }

    /// The transfer's scalars of unit `w`.
    pub fn xfer(&mut self, w: WuId) -> Option<XferInfo> {
        self.unit(w).xs.info()
    }
}

impl Default for SdState {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct sr_chunk`: a chunk of a volume, or a hot spare.
#[derive(Clone)]
pub struct Chunk {
    /// `src_meta`: its metadata (`scm_status` is the I/O state's while the chunk belongs to a
    /// running volume, [`IoChunk::status`]).
    pub meta: SrMetaChunk,
    /// `src_dev_mm`.
    pub dev: Dev,
    /// `src_vn`: the opened block device's buffers (`None`: not opened).
    pub vn: Option<&'static VnodeBufs>,
    /// `src_meta_ondisk`: metadata found on the chunk.
    pub meta_ondisk: bool,
    /// `src_devname`.
    pub devname: [u8; 32],
    /// `src_duid`: the chunk's disklabel UID.
    pub duid: [u8; 8],
    /// `src_size`, in blocks.
    pub size: i64,
    /// `src_secsize`.
    pub secsize: u32,
}

impl Chunk {
    /// A zeroed chunk of device `dev`.
    pub fn new(dev: Dev) -> Self {
        Self {
            meta: zeroed(),
            dev,
            vn: None,
            meta_ondisk: false,
            devname: [0; 32],
            duid: [0; 8],
            size: 0,
            secsize: 0,
        }
    }

    /// The I/O path's half of the chunk.
    pub fn io(&self) -> IoChunk {
        let i = self.meta.scmi();
        IoChunk {
            vn: self.vn,
            dev: self.dev,
            status: i32::try_from(self.meta.scm_status).unwrap_or(i32::MAX),
            coerced_size: i.scm_coerced_size,
            size: self.size,
            devname: i.scm_devname,
        }
    }
}

/// The volume's metadata (`sd_meta`, `sd_meta_opt`, `sd_meta_flags`) and its chunks
/// (`sd_vol`): read and written in thread context only, behind the discipline's rwlock.
pub struct SdMeta {
    /// `*sd_meta`: the header (the C allocates the whole area and uses its header).
    pub md: SrMetadata,
    /// `sd_meta_opt`: each optional item whole, its header first, in the C's list order.
    pub opt: Vec<MArray<u8>>,
    /// `sd_meta_flags`.
    pub meta_flags: u32,
    /// `sv_chunks`: by chunk id once attached; before, in the order of the device list.
    pub chunks: Vec<Chunk>,
    /// `sv_chunk_minsz`.
    pub chunk_minsz: i64,
    /// `sv_chunk_maxsz`.
    pub chunk_maxsz: i64,
    /// The vnodes a rebuild took from its chunk (the failed device's, still open, its
    /// I/O perhaps still pending): closed with the chunks once the volume is drained
    /// (`sr_chunks_unwind`). The C drops them (`docs/OPENBSD_BUGS.md`).
    pub retired: Vec<&'static VnodeBufs>,
}

impl SdMeta {
    /// Nothing read yet (`M_ZERO`).
    pub fn new() -> Self {
        Self {
            md: zeroed(),
            opt: Vec::new(),
            meta_flags: 0,
            chunks: Vec::new(),
            chunk_minsz: 0,
            chunk_maxsz: 0,
            retired: Vec::new(),
        }
    }
}

impl Default for SdMeta {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct sr_boot_chunk`: a chunk the boot probe found (`sr_meta_native_bootprobe`).
pub struct SrBootChunk {
    /// `*sbc_metadata`: its metadata's header, validated.
    pub md: SrMetadata,
    /// `sbc_mm`: its partition.
    pub mm: Dev,
    /// `sbc_chunk_id`: the header's chunk id, once `sr_boot_assembly` took the chunk.
    pub chunk_id: u32,
}

/// `struct sr_boot_volume`: a volume `sr_boot_assembly` gathers chunks into, from the first
/// chunk's header.
pub struct SrBootVolume {
    /// `sbv_uuid`.
    pub uuid: SrUuid,
    /// `sbv_level`.
    pub level: u32,
    /// `sbv_volid`.
    pub volid: u32,
    /// `sbv_chunk_no`: the chunks the volume has.
    pub chunk_no: u32,
    /// `sbv_flags`: the volume's `ssd_vol_flags`.
    pub flags: u32,
    /// `sbv_chunks_found`.
    pub chunks_found: u32,
    /// `sbv_chunks`: by chunk id, each after those of its id taken before it.
    pub chunks: Vec<SrBootChunk>,
}

/// What a discipline's interrupt asks to print once the state's lock is left (the C prints
/// at `splbio`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Printed {
    /// Nothing.
    Nothing,
    /// `sr_ccb_done`'s `"%s: %s: i/o error %d @ %s block %lld\n"` of a volume that is not
    /// redundant: the error and the block.
    IoError {
        /// `b_error`.
        error: i32,
        /// `b_blkno`.
        blkno: Daddr,
        /// `ssd_devname`: the volume's name.
        devname: [u8; 32],
    },
}

/// A crypto volume's key disk as `sr_ioctl_vol` and `sr_ioctl_disk` report it
/// (`mdd_crypto.key_disk`).
#[derive(Clone, Copy, Debug)]
pub struct KeyDisk {
    /// `src_meta.scm_status`.
    pub status: i32,
    /// `src_meta.scmi.scm_size`.
    pub size: i64,
    /// `src_meta.scmi.scm_devname`.
    pub devname: [u8; 32],
}

/// A discipline as its `*_discipline_init` describes it: the implementation and the words
/// it sets (`sd_name`, `sd_type`, `sd_capabilities`, `sd_max_wu`).
pub struct DisciplineKind {
    /// The discipline's functions and state (`union sd_dis_specific`).
    pub dis: Box<dyn SrDiscipline>,
    /// `sd_name`.
    pub name: &'static str,
    /// `sd_type` (`SR_MD_*`).
    pub r#type: u8,
    /// `sd_capabilities` (`SR_CAP_*`).
    pub capabilities: u32,
    /// `sd_max_wu`.
    pub max_wu: u32,
}

/// `struct sr_discipline`: one volume. Shared as a counted handle ([`SdRef`]) by the softc's
/// target table and list, the I/O in flight and the tasks; its state is split by who reads
/// it (U205): [`SdState`] under a mutex at `IPL_BIO` for the I/O path, [`SdMeta`] under an
/// rwlock for thread context. Lock order: the softc's `lock`, its `hs_lock`, `meta`,
/// `state` (the C takes `sc_hs_lock` before `sc_lock` in `sr_hotspare_rebuild` and after it
/// in `sr_hotspare`; here always after, `docs/OPENBSD_BUGS.md`).
pub struct Discipline {
    /// `sd_sc`: softraid's node.
    sc: DevRef,
    /// The discipline's functions (`sd_*`) and state.
    pub dis: Box<dyn SrDiscipline>,
    /// `sd_name`.
    name: &'static str,
    /// `sd_type`.
    r#type: u8,
    /// `sd_capabilities`.
    capabilities: u32,
    /// `sd_max_wu` (set by the constructor, changed by a discipline's create or assemble).
    max_wu: AtomicU32,
    /// `sd_max_ccb_per_wu` (set by create or assemble).
    max_ccb_per_wu: AtomicU32,
    /// `sd_target`: the scsibus target (0: not in the target table).
    target: AtomicU16,
    /// `sd_reb_abort`: abort rebuild. A word of its own, as the C's: set under the state's
    /// lock (a rebuilding chunk failing, the shutdown), read there by the rebuild, and
    /// cleared by `sr_rebuild_init` once the metadata is saved, at no lock (the C's at no
    /// `spl`).
    reb_abort: AtomicBool,
    /// `sd_taskq`: "srdis", the units' callbacks.
    taskq: TaskqRef,
    /// The I/O path's state.
    pub state: Mutexed<SdState>,
    /// The metadata and the chunks.
    pub meta: Rwlocked<SdMeta>,
    /// The ccbs' buffer headers, owned (U206): `bufpl` items.
    bufs: Mutexed<OwnedList<ByBufhead>>,
    /// `sd_vol.sv_sensor`.
    pub sensor: Ksensor,
    /// `sd_iopool`: the scsibus target's pool of units. Its source holds the volume
    /// ([`softraid::SrIo`]), so the pool is taken out by `sr_discipline_free`, which breaks
    /// that cycle (docs/IDIOMS.md, the C structure hung before it is filled: a slot the
    /// teardown takes).
    iopool: ReadMostly<Option<PoolRef>>,
    /// `sd_meta_save_task`.
    meta_save_task: Task,
    /// `sd_hotspare_rebuild_task`.
    hotspare_rebuild_task: Task,
    /// The task that runs the done queue's callbacks.
    done_task: Task,
    /// `&sd->sd_sync`'s channel: `sr_raid_sync` wakes it when it stops waiting, for
    /// `sr_discipline_shutdown`'s `"sr_down"`.
    sync_chan: u8,
}

impl Discipline {
    /// A discipline of softraid `sc` with its task queue and kind, its state zeroed
    /// (`malloc(M_ZERO)` and `sr_discipline_init`'s settings); its tasks are set by
    /// [`softraid::sr_discipline_tasks`] once it is shared.
    pub fn new(sc: DevRef, taskq: TaskqRef, kind: DisciplineKind) -> Self {
        Self {
            sc,
            dis: kind.dis,
            name: kind.name,
            r#type: kind.r#type,
            capabilities: kind.capabilities,
            max_wu: AtomicU32::new(kind.max_wu),
            max_ccb_per_wu: AtomicU32::new(0),
            target: AtomicU16::new(0),
            reb_abort: AtomicBool::new(false),
            taskq,
            state: Mutexed::new(IPL_BIO, SdState::new()),
            meta: Rwlocked::new("srmeta", SdMeta::new()),
            bufs: Mutexed::new(IPL_BIO, OwnedList::new()),
            sensor: Ksensor::new(),
            iopool: ReadMostly::new(None),
            meta_save_task: Task::unset(),
            hotspare_rebuild_task: Task::unset(),
            done_task: Task::unset(),
            sync_chan: 0,
        }
    }

    /// `sd` as a wait channel (`sr_raid_sync`'s `"sr_sync"`, woken when the last unit is put).
    pub fn chan(&self) -> *const Self {
        core::ptr::from_ref(self)
    }

    /// `&sd->sd_sync` as a wait channel (`sr_discipline_shutdown`'s `"sr_down"`).
    pub fn sync_chan(&self) -> *const u8 {
        core::ptr::from_ref(&self.sync_chan)
    }

    /// `sd_sc`: softraid's node.
    pub fn sc(&self) -> &DevRef {
        &self.sc
    }

    /// `sd_name`.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// `sd_type`.
    pub fn r#type(&self) -> u8 {
        self.r#type
    }

    /// `sd_capabilities`.
    pub fn capabilities(&self) -> u32 {
        self.capabilities
    }

    /// `sd_max_wu`.
    pub fn max_wu(&self) -> u32 {
        self.max_wu.load(Ordering::Relaxed)
    }

    /// `sd->sd_max_wu = n` (a create or an assemble).
    pub fn set_max_wu(&self, n: u32) {
        self.max_wu.store(n, Ordering::Relaxed);
    }

    /// `sd_max_ccb_per_wu`.
    pub fn max_ccb_per_wu(&self) -> u32 {
        self.max_ccb_per_wu.load(Ordering::Relaxed)
    }

    /// `sd->sd_max_ccb_per_wu = n` (a create or an assemble).
    pub fn set_max_ccb_per_wu(&self, n: u32) {
        self.max_ccb_per_wu.store(n, Ordering::Relaxed);
    }

    /// `sd_target`.
    pub fn target(&self) -> u16 {
        self.target.load(Ordering::Relaxed)
    }

    /// `sd->sd_target = t`.
    pub fn set_target(&self, t: u16) {
        self.target.store(t, Ordering::Relaxed);
    }

    /// `sd_reb_abort`.
    pub fn reb_abort(&self) -> bool {
        self.reb_abort.load(Ordering::Relaxed)
    }

    /// `sd->sd_reb_abort = on`.
    pub fn set_reb_abort(&self, on: bool) {
        self.reb_abort.store(on, Ordering::Relaxed);
    }

    /// `sd_taskq`.
    pub fn taskq(&self) -> &TaskqRef {
        &self.taskq
    }

    /// `&sd->sd_iopool`, counted (`None` before `sr_ioctl_createraid` made it, or after
    /// `sr_discipline_free` took it).
    pub fn iopool(&self) -> Option<PoolRef> {
        self.iopool.read().clone()
    }

    /// `scsi_iopool_init(&sd->sd_iopool, ..)`'s pool, set once: `false` (and `p` dropped)
    /// when the volume has one.
    pub fn set_iopool(&self, p: PoolRef) -> bool {
        let mut p = Some(p);
        let set = self.iopool.update(|slot| {
            if slot.is_some() {
                return false;
            }
            *slot = p.take();
            true
        });
        drop(p);
        set
    }

    /// The pool taken out (`sr_discipline_free`): the volume no longer holds the pool whose
    /// source holds the volume.
    pub fn take_iopool(&self) -> Option<PoolRef> {
        self.iopool.replace(None)
    }

    /// The ccbs' buffer headers.
    pub fn bufs(&self) -> &Mutexed<OwnedList<ByBufhead>> {
        &self.bufs
    }

    /// `sd_meta_save_task`.
    pub fn meta_save_task(&self) -> &Task {
        &self.meta_save_task
    }

    /// `sd_hotspare_rebuild_task`.
    pub fn hotspare_rebuild_task(&self) -> &Task {
        &self.hotspare_rebuild_task
    }

    /// The done queue's task.
    pub fn done_task(&self) -> &Task {
        &self.done_task
    }
}

impl Drop for Discipline {
    /// The last handle gone with the ccbs still made (an error path that never reached
    /// `sd_free_resources`): their buffer headers go back to `bufpl` before the list that
    /// owns them is dropped.
    fn drop(&mut self) {
        if let Some(mut ccbs) = self.state.get_mut().ccb.take() {
            softraid::sr_ccb_free_bufs(&self.sc, &self.bufs, &mut ccbs);
        }
    }
}

/// A discipline as the softc, the I/O and the tasks hold it.
pub type SdRef = MArc<Discipline>;

/// `sc_lock`'s data: the messages of the running ioctl, the volumes and the sensors'
/// refresh task.
pub struct ScState {
    /// `sc_status`.
    pub status: BioStatus,
    /// `sc_dis_list`, in creation order.
    pub dis_list: Vec<SdRef>,
    /// `sc_sensor_task`: registered with the first volume's sensor, unregistered with the
    /// last one's.
    pub sensor_task: Option<SensorTaskRef>,
}

impl ScState {
    /// No volume, no message.
    pub fn new() -> Self {
        Self {
            status: zeroed(),
            dis_list: Vec::new(),
            sensor_task: None,
        }
    }
}

impl Default for ScState {
    fn default() -> Self {
        Self::new()
    }
}

/// `sc_hs_lock`'s data: the hot spares.
pub struct HsState {
    /// `sc_hotspare_list`, in the C's order (each new hot spare at the tail).
    pub list: Vec<Chunk>,
    /// `sc_hotspare_no`.
    pub no: i32,
}

/// `struct sr_softc` but `sc_dev`: softraid0's softc.
pub struct SrSoftc {
    /// `sc_lock`: the ioctls, the volume list, the status (`rw_assert_wrlock` of
    /// `sr_info`, `sr_warn`, `sr_error` is the `&mut ScState` they take).
    pub lock: Rwlocked<ScState>,
    /// `sc_hs_lock`.
    pub hs_lock: Rwlocked<HsState>,
    /// `sc_targets`: the I/O's lookup by target, at `IPL_BIO`.
    pub targets: Mutexed<[Option<SdRef>; SR_MAX_LD]>,
    /// `sc_sensordev`.
    pub sensordev: Ksensordev,
    /// `sc_scsibus`: the bus the volumes attach to, set by the attach and taken by the
    /// detach (its adapter holds the softc).
    scsibus: ReadMostly<Option<DevRef>>,
}

impl SrSoftc {
    /// A zeroed softc.
    pub fn new() -> Self {
        Self {
            lock: Rwlocked::new("sr_lock", ScState::new()),
            hs_lock: Rwlocked::new(
                "sr_hs_lock",
                HsState {
                    list: Vec::new(),
                    no: 0,
                },
            ),
            targets: Mutexed::new(IPL_BIO, [const { None }; SR_MAX_LD]),
            sensordev: Ksensordev::new(),
            scsibus: ReadMostly::new(None),
        }
    }

    /// `sc->sc_targets[t]`, counted.
    pub fn target(&self, t: usize) -> Option<SdRef> {
        self.targets.lock().get(t).and_then(Clone::clone)
    }

    /// `sc->sc_scsibus`, counted (`None` before the attach found it, or after the detach).
    pub fn scsibus(&self) -> Option<DevRef> {
        self.scsibus.read().clone()
    }

    /// `sc->sc_scsibus = bus` (the attach's `config_found`).
    pub fn set_scsibus(&self, bus: Option<DevRef>) {
        drop(self.scsibus.replace(bus));
    }

    /// `sc->sc_scsibus = NULL` (the detach): the softc no longer holds the bus whose adapter
    /// holds the softc.
    pub fn take_scsibus(&self) -> Option<DevRef> {
        self.scsibus.replace(None)
    }
}

impl Default for SrSoftc {
    fn default() -> Self {
        Self::new()
    }
}

/// `sd_scsi_done`'s function (crypto's `sr_crypto_done`), called by the done callback with
/// no lock held: unit `w`'s transfer and extension ([`Workunit::ext`]), taken out of the unit
/// in the callback's section of the lock for a unit that is neither the discipline's own nor
/// a rebuild's (`WuXs::None` and `None` for those, which keep theirs). The function completes
/// the transfer (`sr_scsi_done`) and puts the extension back first
/// ([`softraid::sr_wu_set_ext`]), as the unit then goes back to its pool.
pub type ScsiDoneFn = fn(&SdRef, WuId, WuXs, Option<Box<dyn Any + Send>>);

/// `sr_meta_save` as a discipline's rebuild calls it (`sr_meta_save::<G>`, which the
/// discipline cannot name without the glue): the volume's metadata, the caller's write guard
/// of it, and the flags.
pub type SrMetaSaveFn = fn(&SdRef, &mut SdMeta, u32) -> Result<(), Errno>;

/// A discipline's functions (U203): the `sd_*` pointers `sr_discipline_init` sets, each
/// method's default the function the C sets there or what a `NULL` pointer gives; an
/// implementer (`*_discipline_init`) overrides what its C sets. The implementer's value is
/// `union sd_dis_specific`; its `Drop` is `sr_discipline_free`'s `explicit_bzero`.
///
/// Receivers: a method that may start I/O or sleep takes the counted handle (`&SdRef`, the
/// unit's I/O and the tasks hold one); one the interrupt path calls under the state's lock
/// takes `&Discipline` and the state (`&mut SdState`). The methods the C runs under
/// `sc_lock` with `sr_error` at hand take the softc's status (`&mut ScState`), the
/// `rw_assert_wrlock` of `sr_error` made a borrow. `scsi_wu_done` runs in the done
/// callback's section of the state's lock, whose guard it gives back or, to restart the
/// unit, up.
pub trait SrDiscipline: Send + Sync {
    /// `sd_create` (`NULL`: skipped, softraid.c:3403).
    fn create(
        &self,
        _sd: &SdRef,
        _ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        _no_chunk: usize,
        _coerced_size: i64,
    ) -> Result<(), Errno> {
        Ok(())
    }

    /// `sd_assemble` (`NULL`: skipped); `data` is the boot key on a boot assembly.
    fn assemble(
        &self,
        _sd: &SdRef,
        _ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        _no_chunk: usize,
        _data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        Ok(())
    }

    /// `sd_alloc_resources`: `sr_alloc_resources`.
    fn alloc_resources(&self, sd: &SdRef, ss: &mut ScState) -> Result<(), Errno> {
        softraid::sr_alloc_resources(sd, ss)
    }

    /// `sd_free_resources`: `sr_free_resources`.
    fn free_resources(&self, sd: &SdRef) {
        softraid::sr_free_resources(sd);
    }

    /// `sd_ioctl_handler` (`NULL`: `sr_ioctl_discipline`'s `rv = 1`, the value of `EPERM`).
    fn ioctl_handler(
        &self,
        _sd: &SdRef,
        _ss: &mut ScState,
        _bd: &mut BiocDiscipline,
    ) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }

    /// `sd_start_discipline`, called by `sr_ioctl_createraid` for a volume whose discipline
    /// lacks `SR_CAP_SYSTEM_DISK` (none of the C's does without setting the pointer; a
    /// `NULL` one is a call through `NULL`: here `panic(9)`).
    fn start_discipline(&self, sd: &SdRef) -> Result<(), Errno> {
        kpanic(format_args!(
            "{}: {}: no sd_start_discipline",
            sd.sc().xname(),
            sd.name()
        ))
    }

    /// `sd_rebuild`: `sr_rebuild`, in the rebuild thread; `save` writes the metadata
    /// (`sr_meta_save`).
    fn rebuild(&self, sd: &SdRef, save: SrMetaSaveFn) {
        softraid::sr_rebuild(sd, save);
    }

    /// `sd_set_chunk_state`: `sr_set_chunk_state`, under the state's lock.
    fn set_chunk_state(&self, sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
        softraid::sr_set_chunk_state(sd, st, c, new_state);
    }

    /// `sd_set_vol_state`: `sr_set_vol_state`, under the state's lock.
    fn set_vol_state(&self, sd: &Discipline, st: &mut SdState) {
        softraid::sr_set_vol_state(sd, st);
    }

    /// `sd_openings` (`NULL`: `sd_max_wu`, softraid.c:2440).
    fn openings(&self, _sd: &SdRef) -> Option<i32> {
        None
    }

    /// `sd_meta_opt_handler` of one optional item (its header first), the `idx`th of the
    /// volume's list (`SdMeta::opt`, where the item is once the handlers have run: the C's
    /// pointer to it): `false` when the discipline did not take it, which the core then
    /// hands `sr_meta_opt_handler` (the C's `NULL` pointer or non-zero answer).
    fn meta_opt_handler(&self, _sd: &SdRef, _idx: usize, _om: &[u8]) -> bool {
        false
    }

    /// `sd_scsi_rw`: build the unit's ccbs and schedule it (no default in the C).
    ///
    /// # Errors
    ///
    /// Anything: the core fails the transfer (`XS_DRIVER_STUFFUP`, or the sense data).
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno>;

    /// `sd_scsi_intr`: a ccb's I/O is done (its buffer's token is back in the ccb); under the
    /// state's lock, at `IPL_BIO`. `sr_raid_intr`.
    fn scsi_intr(&self, sd: &Discipline, st: &mut SdState, ccb: CcbId) -> Printed {
        softraid::sr_raid_intr(sd, st, ccb)
    }

    /// `sd_scsi_wu_done`, in the done task inside the completion's section of the state's
    /// lock (`st`), the unit's transfer error set: the guard back when the unit is finished
    /// (the core completes it in that same section), `None` when the discipline restarted
    /// it (`SR_WU_RESTART`) and gave the lock up (`NULL`: finished).
    fn scsi_wu_done<'a>(
        &self,
        _sd: &'a SdRef,
        st: MutexedGuard<'a, SdState>,
        _wu: WuId,
    ) -> Option<MutexedGuard<'a, SdState>> {
        Some(st)
    }

    /// `sd_scsi_done`, a nullable pointer as in the C (`None`: the core completes the unit,
    /// `sr_scsi_done` or `sr_scsi_wu_put`); the function then completes it itself, its
    /// transfer still in the unit. Asked in the completion's section of the state's lock,
    /// so the core takes the transfer out in that same section when it completes.
    fn scsi_done(&self) -> Option<ScsiDoneFn> {
        None
    }

    /// `sd_scsi_sync`: `sr_raid_sync`; `wu` is the transfer's unit (`None`: a fake one,
    /// `SR_WUF_FAKE`, which is not counted).
    fn scsi_sync(&self, sd: &SdRef, wu: Option<WuId>) -> Result<(), Errno> {
        softraid::sr_raid_sync(sd, wu)
    }

    /// `sd_scsi_tur`: `sr_raid_tur`.
    fn scsi_tur(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        softraid::sr_raid_tur(sd, wu)
    }

    /// `sd_scsi_start_stop`: `sr_raid_start_stop`.
    fn scsi_start_stop(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        softraid::sr_raid_start_stop(sd, wu)
    }

    /// `sd_scsi_inquiry`: `sr_raid_inquiry`.
    fn scsi_inquiry(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        softraid::sr_raid_inquiry(sd, wu)
    }

    /// `sd_scsi_read_cap`: `sr_raid_read_cap`.
    fn scsi_read_cap(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        softraid::sr_raid_read_cap(sd, wu)
    }

    /// `sd_scsi_req_sense`: `sr_raid_request_sense`.
    fn scsi_req_sense(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        softraid::sr_raid_request_sense(sd, wu)
    }

    /// `sd_wu_size`'s extension of each unit (crypto's `struct sr_crypto_wu`; `None`: a bare
    /// `struct sr_workunit`).
    fn wu_ext(&self) -> Option<Box<dyn Any + Send>> {
        None
    }

    /// The key disk `sr_ioctl_vol` and `sr_ioctl_disk` report (`#ifdef CRYPTO`,
    /// softraid.c:2600-2606, :2658-2666).
    fn key_disk(&self) -> Option<KeyDisk> {
        None
    }

    /// The function `sr_hotplug_register` registers for the discipline: a disk attached or
    /// detached (`action`); none by default.
    fn hotplug(&self, _sd: &SdRef, _dk: &DiskRef, _action: i32) {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use sysdefs::dev::softraidvar::{
        SR_MAGIC, SR_META_VERSION, SR_OLD_META_OPT_MD5, SrMetaOptHdr, SrMetadata,
    };

    use super::*;

    /// A metadata area with `chunks` chunks and the optional items `opts` (type, `som_length`
    /// as written, bytes it takes), each item's bytes after its header filled with its type.
    fn area_with(chunks: u32, opts: &[(u32, u32, usize)]) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; SR_META_AREA];
        let mut a = SrMetaAreaMut::new(&mut buf).expect("long enough");
        {
            let h = a.header_mut().expect("header");
            h.ssdi_mut().ssd_magic = SR_MAGIC;
            h.ssdi_mut().ssd_version = SR_META_VERSION;
            h.ssdi_mut().ssd_chunk_no = chunks;
            h.ssdi_mut().ssd_opt_no = u32::try_from(opts.len()).expect("few");
            h.ssd_ondisk = 42;
        }
        for i in 0..chunks as usize {
            let c = a.chunk_at_mut(i).expect("chunk fits");
            c.scmi_mut().scm_chunk_id = u32::try_from(i).expect("few");
            c.scm_status = 7;
        }
        let tail = a.opt_area_mut().expect("table fits");
        let mut off = 0;
        for &(ty, len, take) in opts {
            let hdr = SrMetaOptHdr {
                som_type: ty,
                som_length: len,
                som_checksum: [0xc5; 16],
            };
            assert!(pod::put(tail, off, &hdr));
            tail[off + size_of::<SrMetaOptHdr>()..off + take].fill(ty as u8);
            off += take;
        }
        buf
    }

    #[test]
    fn a_written_area_reads_back() {
        let crypto = size_of::<SrMetaCrypto>();
        let boot = size_of::<SrMetaBoot>();
        let keydisk = size_of::<SrMetaKeydisk>();
        let buf = area_with(
            3,
            &[
                (SR_OPT_BOOT, boot as u32, boot),
                (SR_OPT_CRYPTO, 0, SR_OLD_META_OPT_SIZE),
                (SR_OPT_KEYDISK, keydisk as u32, keydisk),
            ],
        );
        let a = SrMetaArea::new(&buf).expect("long enough");
        let h = a.header();
        assert_eq!({ h.ssdi().ssd_magic }, SR_MAGIC);
        assert_eq!({ h.ssd_ondisk }, 42);
        assert_eq!(a.chunk_no(), 3);
        for i in 0..3 {
            let c = a.chunk_at(i).expect("in the table");
            assert_eq!({ c.scmi().scm_chunk_id } as usize, i);
            assert_eq!({ c.scm_status }, 7);
        }
        assert_eq!(a.chunk_at(3).err(), Some(SrMetaError::ChunkPastEnd));
        assert_eq!(
            a.opt_start(),
            Ok(size_of::<SrMetadata>() + 3 * size_of::<SrMetaChunk>())
        );

        let opts: std::vec::Vec<_> = a.opt_iter().collect();
        assert_eq!(opts.len(), 3);
        let SrMetaOpt::Var { hdr, item } = opts[0].expect("boot") else {
            panic!("the boot item is variable-length");
        };
        assert_eq!(({ hdr.som_type }, item.len()), (SR_OPT_BOOT, boot));
        assert_eq!(item[size_of::<SrMetaOptHdr>()], SR_OPT_BOOT as u8);
        let SrMetaOpt::Old { record, .. } = opts[1].expect("crypto") else {
            panic!("the crypto item is old");
        };
        assert_eq!(record.len(), SR_OLD_META_OPT_SIZE);
        assert_eq!(record[SR_OLD_META_OPT_MD5], SR_OPT_CRYPTO as u8);
        assert_eq!(opts[1].expect("crypto").loaded_length(), Ok(crypto));
        assert_eq!(opts[2].expect("keydisk").loaded_length(), Ok(keydisk));
        assert_eq!({ opts[2].expect("keydisk").hdr().som_type }, SR_OPT_KEYDISK);
    }

    #[test]
    fn a_short_area_is_refused() {
        let buf = [0u8; 167];
        assert_eq!(SrMetaArea::new(&buf).err(), Some(SrMetaError::Short));
        let mut buf = [0u8; 167];
        assert_eq!(SrMetaAreaMut::new(&mut buf).err(), Some(SrMetaError::Short));
        let buf = [0u8; 168];
        let a = SrMetaArea::new(&buf).expect("a header and nothing else");
        assert_eq!(a.opt_iter().count(), 0);
    }

    #[test]
    fn a_chunk_table_past_the_end_is_an_error() {
        let mut buf = area_with(0, &[]);
        {
            let mut a = SrMetaAreaMut::new(&mut buf).expect("long enough");
            let h = a.header_mut().expect("header");
            h.ssdi_mut().ssd_chunk_no = u32::MAX;
            h.ssdi_mut().ssd_opt_no = 2;
        }
        let a = SrMetaArea::new(&buf).expect("long enough");
        assert!(a.chunk_at(0).is_ok());
        assert_eq!(a.chunk_at(400).err(), Some(SrMetaError::ChunkPastEnd));
        assert_eq!(a.opt_start(), Err(SrMetaError::ChunkPastEnd));
        let mut it = a.opt_iter();
        assert!(matches!(it.next(), Some(Err(SrMetaError::ChunkPastEnd))));
        assert!(it.next().is_none());
        let mut buf2 = buf.clone();
        let mut m = SrMetaAreaMut::new(&mut buf2).expect("long enough");
        assert_eq!(m.chunk_at_mut(400).err(), Some(SrMetaError::ChunkPastEnd));
        assert_eq!(m.opt_area_mut().err(), Some(SrMetaError::ChunkPastEnd));
    }

    #[test]
    fn a_damaged_optional_item_ends_the_walk() {
        // softraid.c:882-887: a `som_length` under the header's 24 bytes.
        for len in 1..size_of::<SrMetaOptHdr>() as u32 {
            let buf = area_with(
                1,
                &[(SR_OPT_BOOT, len, size_of::<SrMetaOptHdr>()), (1, 0, 24)],
            );
            let a = SrMetaArea::new(&buf).expect("long enough");
            let got: std::vec::Vec<_> = a.opt_iter().collect();
            assert_eq!(got.len(), 1, "the walk stops at the damaged item");
            assert!(matches!(got[0], Err(SrMetaError::OptTooShort(l)) if l == len));
        }
        // An item longer than what is left of the area.
        let buf = area_with(
            1,
            &[(SR_OPT_BOOT, SR_META_AREA as u32, size_of::<SrMetaOptHdr>())],
        );
        let a = SrMetaArea::new(&buf).expect("long enough");
        assert!(matches!(
            a.opt_iter().next(),
            Some(Err(SrMetaError::OptPastEnd))
        ));
        // Old records that run past the end: the area holds 13 after the header.
        let n = (SR_META_AREA - size_of::<SrMetadata>()) / SR_OLD_META_OPT_SIZE;
        assert_eq!(n, 13);
        let mut buf = area_with(0, &[]);
        {
            let mut m = SrMetaAreaMut::new(&mut buf).expect("long enough");
            m.header_mut().expect("header").ssdi_mut().ssd_opt_no = 14;
        }
        let a = SrMetaArea::new(&buf).expect("long enough");
        let got: std::vec::Vec<_> = a.opt_iter().collect();
        assert_eq!(got.len(), 14);
        assert!(got[..13].iter().all(Result::is_ok));
        assert_eq!(got[13].err(), Some(SrMetaError::OptPastEnd));
        // softraid.c:862: an old record of a type the C does not know.
        assert_eq!(
            got[0].expect("old").loaded_length(),
            Err(SrMetaError::UnknownOldType(0))
        );
    }

    /// xorshift64, the tests' source of arbitrary bytes (no `proptest` in the workspace).
    fn xorshift(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    #[test]
    fn arbitrary_areas_never_read_outside() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..2000 {
            let len = match round % 4 {
                0 => SR_META_AREA,
                _ => (xorshift(&mut seed) % (SR_META_AREA as u64 + 64)) as usize,
            };
            let mut buf: std::vec::Vec<u8> = (0..len).map(|_| xorshift(&mut seed) as u8).collect();
            if len >= size_of::<SrMetadata>() {
                // Mostly plausible counts and lengths, so walks go deep.
                let mut m = SrMetaAreaMut::new(&mut buf).expect("long enough");
                let h = m.header_mut().expect("header");
                if round % 3 != 0 {
                    h.ssdi_mut().ssd_chunk_no = (xorshift(&mut seed) % 8) as u32;
                    h.ssdi_mut().ssd_opt_no = (xorshift(&mut seed) % 20) as u32;
                }
                if round % 2 == 0 {
                    let start = m.view().expect("header").opt_start();
                    if let Ok(start) = start {
                        let mut off = start;
                        while off + 24 <= len {
                            let l = match xorshift(&mut seed) % 4 {
                                0 => 0,
                                1 => (xorshift(&mut seed) % 24) as u32,
                                _ => 24 + (xorshift(&mut seed) % 3000) as u32,
                            };
                            let tail = m.opt_area_mut().expect("table fits");
                            let rel = off - start;
                            if !pod::put(tail, rel + 4, &l) {
                                break;
                            }
                            off += if l == 0 {
                                SR_OLD_META_OPT_SIZE
                            } else {
                                l.max(24) as usize
                            };
                        }
                    }
                }
            }
            let Ok(a) = SrMetaArea::new(&buf) else {
                assert!(len < size_of::<SrMetadata>());
                continue;
            };
            let range = buf.as_ptr_range();
            let inside = |s: &[u8]| {
                let r = s.as_ptr_range();
                r.start >= range.start && r.end <= range.end
            };
            for i in 0..a.chunk_no().min(400) {
                if let Ok(c) = a.chunk_at(i) {
                    let p = core::ptr::from_ref(c).cast::<u8>();
                    assert!(
                        p >= range.start && p.wrapping_add(size_of::<SrMetaChunk>()) <= range.end
                    );
                }
            }
            let mut it = a.opt_iter();
            let items: std::vec::Vec<_> = it.by_ref().collect();
            assert!(it.next().is_none(), "the walk stays ended");
            let n = items.len();
            let mut prev_end = range.start;
            for (k, r) in items.iter().enumerate() {
                match r {
                    Ok(SrMetaOpt::Old { record: s, .. } | SrMetaOpt::Var { item: s, .. }) => {
                        assert!(inside(s));
                        assert!(s.as_ptr() >= prev_end, "items follow one another");
                        prev_end = s.as_ptr_range().end;
                    }
                    Err(_) => assert_eq!(k + 1, n, "the walk ends at its first error"),
                }
            }
            assert!(n <= { a.header().ssdi().ssd_opt_no } as usize);
        }
    }

    /// An element of a test array with one link.
    struct E {
        l: IdxLink,
    }

    /// `E`'s link family.
    struct L;

    impl IdxAdapter for L {
        type Elem = E;
        fn link(e: &E) -> &IdxLink {
            &e.l
        }
        fn link_mut(e: &mut E) -> &mut IdxLink {
            &mut e.l
        }
    }

    fn elems(n: usize) -> std::vec::Vec<E> {
        (0..n).map(|_| E { l: IdxLink::new() }).collect()
    }

    #[test]
    fn an_index_queue_keeps_the_tailq_order() {
        let mut a = elems(5);
        let mut q: IdxQueue<L> = IdxQueue::new();
        assert!(q.is_empty() && q.first().is_none() && q.last().is_none());
        q.insert_tail(&mut a, 2);
        q.insert_tail(&mut a, 4);
        q.insert_head(&mut a, 0);
        q.insert_tail(&mut a, 1);
        assert_eq!(q.iter(&a).collect::<std::vec::Vec<_>>(), [0, 2, 4, 1]);
        assert_eq!((q.first(), q.last(), q.len()), (Some(0), Some(1), 4));
        assert_eq!((q.next(&a, 2), q.prev(&a, 2)), (Some(4), Some(0)));
        // A removal in the middle, at the head and at the tail, each O(1).
        q.remove(&mut a, 4);
        assert!(!a[4].l.is_linked());
        assert_eq!(q.pop_head(&mut a), Some(0));
        q.remove(&mut a, 1);
        assert_eq!(q.iter(&a).collect::<std::vec::Vec<_>>(), [2]);
        assert_eq!((q.first(), q.last(), q.len()), (Some(2), Some(2), 1));
        assert_eq!(q.pop_head(&mut a), Some(2));
        assert!(q.is_empty() && q.pop_head(&mut a).is_none());
        // An element unlinked goes on again.
        q.insert_tail(&mut a, 4);
        assert_eq!(q.iter(&a).collect::<std::vec::Vec<_>>(), [4]);
    }

    #[test]
    #[should_panic(expected = "is linked")]
    fn a_linked_element_is_not_inserted_twice() {
        let mut a = elems(2);
        let mut q: IdxQueue<L> = IdxQueue::new();
        let mut r: IdxQueue<L> = IdxQueue::new();
        q.insert_tail(&mut a, 1);
        r.insert_tail(&mut a, 1);
    }

    #[test]
    #[should_panic(expected = "not on the queue")]
    fn an_element_of_another_queue_is_not_removed() {
        let mut a = elems(3);
        let mut q: IdxQueue<L> = IdxQueue::new();
        let mut r: IdxQueue<L> = IdxQueue::new();
        q.insert_tail(&mut a, 0);
        r.insert_tail(&mut a, 1);
        // Element 1 heads and ends r, not q.
        q.remove(&mut a, 1);
    }

    #[test]
    #[should_panic(expected = "past the array")]
    fn an_index_past_the_array_panics() {
        let mut a = elems(2);
        let mut q: IdxQueue<L> = IdxQueue::new();
        q.insert_tail(&mut a, 2);
    }

    #[test]
    fn a_unit_is_on_one_processing_queue_at_a_time() {
        crate::testutil::install();
        let mut st = SdState::new();
        st.wu = Slots::of(
            MArray::new(2, hal::mem::malloc::M_WAITOK, 3, |_| Workunit::new(None)).expect("memory"),
        );
        st.wu_enqueue(WuId(1), WuQueue::Free);
        st.wu_enqueue(WuId(0), WuQueue::Free);
        assert_eq!(
            st.wu_freeq.iter(&st.wu).collect::<std::vec::Vec<_>>(),
            [1, 0]
        );
        st.wu_dequeue(WuId(1));
        assert_eq!(st.unit(WuId(1)).on(), WuQueue::None);
        st.wu_enqueue(WuId(1), WuQueue::Def);
        st.wu_dequeue(WuId(1));
        st.wu_enqueue(WuId(1), WuQueue::Pend);
        assert_eq!(st.unit(WuId(1)).on(), WuQueue::Pend);
        assert!(st.wu_defq.is_empty() && st.wu_pendq.len() == 1 && st.wu_freeq.len() == 1);
        // Off no queue: nothing.
        st.wu_dequeue(WuId(2));
        assert_eq!(st.unit(WuId(2)).on(), WuQueue::None);
        let k = st.take_kicks();
        assert!(!k.any());
    }

    #[test]
    #[should_panic(expected = "queued twice")]
    fn a_queued_unit_is_not_queued_again() {
        crate::testutil::install();
        let mut st = SdState::new();
        st.wu = Slots::of(
            MArray::new(2, hal::mem::malloc::M_WAITOK, 1, |_| Workunit::new(None)).expect("memory"),
        );
        st.wu_enqueue(WuId(0), WuQueue::Def);
        st.wu_enqueue(WuId(0), WuQueue::Pend);
    }
}
/* </TESTS> */

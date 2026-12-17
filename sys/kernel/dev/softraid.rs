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
 * Copyright (c) 2007, 2008, 2009 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2008 Chris Kuethe <ckuethe@openbsd.org>
 * Copyright (c) 2009 Joel Sing <jsing@openbsd.org>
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
//! softraid(4)'s core: the I/O engine of a volume (work units, ccbs, their scheduling and
//! completion, the emulated SCSI commands every discipline shares) and the discipline's
//! default functions (N7.7f part B). The disciplines (`softraid_raid0`, `softraid_raid1`,
//! `softraid_concat`, ...) build each unit's ccbs; the volume's metadata, the ioctls, the
//! assembly, the hot spares and the rebuild follow in this file.
//!
//! Upstream: sys/dev/softraid.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid.rs@e8249449d905
//!
//! A SCSI command arrives as a work unit (the volume's `scsi_iopool` opening); the
//! discipline's `scsi_rw` builds its ccbs ([`sr_ccb_rw`], [`sr_wu_enqueue_ccb`]) and
//! schedules it ([`sr_schedule_wu`]) in one section of the state's lock; each ccb's buffer
//! goes down its chunk's vnode and comes back through [`sr_ccb_iodone`]
//! (`sd_scsi_intr`, [`sr_raid_intr`]), whose last one queues the unit on the done queue; the
//! discipline's task ([`sr_wu_done_task`]) runs [`sr_wu_done_callback`] for each, which
//! starts a deferred collider and completes the transfer.
//!
//! ## Deviations
//! - `SR_DEBUG` (and with it `SR_FANCY_STATS`, `sr_print_stats`, `sr_meta_print`,
//!   `sr_dump_block`, `sr_dump_mem`, `sr_checksum_print`'s callers) is not configured; the
//!   `DNPRINTF` calls are left out.
//! - Functions that return the C's 0/1 return `Result<(), Errno>`, `Err(EIO)` for the C's 1;
//!   [`sr_validate_io`] returns the block number or what it found wrong ([`Invalid`]), printed
//!   once the state's lock is left.
//! - [`sr_raid_read_cap`] of a volume whose metadata gives a sector size of 0 fails the
//!   command (the C divides by zero).
//! - [`sr_validate_io`] refuses, as out of range, a block number that is negative or whose
//!   scaling overflows `daddr_t` (a 16-byte CDB's address past 2^63): the C computes it
//!   with signed overflow and lets a negative block through its `swu_blk_end > ssd_size`
//!   test, so a `WRITE(16)` through the volume's SCSI pass-through could write the chunks'
//!   metadata area (`docs/OPENBSD_BUGS.md`).
//! - `sr_block_get` allocates with `malloc(9)` (`M_DEVBUF`, `M_NOWAIT`, zeroed) instead of
//!   `dma_alloc(9)`, whose pools are still `bsd`'s: arm64's QEMU machine has no DMA
//!   constraint, and a chunk's driver loads any kernel address through `bus_dma(9)`.
//! - A discipline without `sd_start_discipline` that is not a system disk panics with a
//!   message instead of calling through `NULL` (no discipline of the C's is such).
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` of `Cell`s and raw links: `sd_*` function
//!   pointers in cells, the units and ccbs `TAILQ`s of `NonNull`, the ccb's `struct buf`
//!   embedded and named by address (the `(struct sr_ccb *)bp` cast of `sr_raid_intr`), the
//!   state at `splbio` and `sd_wu_mtx`. Here the functions are the [`SrDiscipline`] trait
//!   with the C's defaults as its default methods (U203); the units and ccbs are arrays
//!   inside one `Mutexed<SdState>` at `IPL_BIO` (U205: `splbio` and `sd_wu_mtx` merged),
//!   their queues index queues ([`IdxQueue`], O(1) a step as the C's `TAILQ`s), which
//!   panic on a double insert or a removal from the wrong queue instead of corrupting a
//!   list. The lock is never held across a strategy call, `scsi_done`, a sleep or a print.
//! - Each ccb owns a `bufpl` header (U206: `vmstat -m` counts them under `bufpl`, the user's
//!   answer F3) as a parked token; the token goes down `VOP_STRATEGY` and comes back
//!   through `Iodone::Shared`, whose argument is a counted handle of the discipline and
//!   whose word is the ccb's index: the I/O in flight keeps the discipline alive, and
//!   `biodone` calls [`sr_ccb_iodone`] with the token, which parks it again. The callback
//!   and `v_numoutput++` are set in one section of the cache's lock when the ccb starts
//!   ([`sr_raid_startwu`]), not when it is built: a unit abandoned after its ccbs were built
//!   (a discipline's `scsi_rw` failing half way) leaves no write counted on a chunk that
//!   no `biodone` will uncount (the C's would, `docs/OPENBSD_BUGS.md`).
//! - `sr_raid_startwu` takes a unit's ccbs' tokens under the state's lock, 16 at a time
//!   ([`Starts`]), and starts them after it: a unit of more than 16 ccbs costs one section
//!   of the lock per 16 (the C walks them all at `splbio`).
//! - The per-unit `swu_task` is one task per discipline draining the done queue in
//!   completion order (the C's queue has one thread, so its callbacks run in that order
//!   too). The tasks the C adds at `splbio` (the done task, `sd_meta_save_task`,
//!   `sd_hotspare_rebuild_task`) are asked for under the state's lock ([`Kicks`]) and added
//!   by [`sr_kick`] after it.
//! - [`sr_wu_done_callback`] rebuilds a failed unit's colliders before the unit leaves the
//!   pending queue (the C removes it first, then rebuilds them at `splbio` under the kernel
//!   lock): the rebuild calls the discipline without the state's lock, and a unit arriving
//!   meanwhile must still find the failed unit pending and queue behind its colliders. The
//!   collider is then started with the unit's removal in one section. The C's
//!   `sr_raid_startwu` takes a collider off the deferred queue only when it is
//!   `SR_WU_DEFERRED`, so a collider `sr_raid_recreate_wu` made `SR_WU_REQUEUE` is put on
//!   the pending queue still linked on the deferred one through the same link; here it is
//!   taken off whatever queue it is on (`docs/OPENBSD_BUGS.md`).
//! - The midlayer's transfer is the unit's ([`WuXs::Scsi`]) from `sr_scsi_cmd` to its
//!   completion, which takes it out in the done callback's section of the lock and calls
//!   `scsi_done` after; the transfers softraid makes itself are [`WuXs::Own`] (U209).
//! - The `sr_scsi_wu_put` and `sr_scsi_done` test of `sd_sync && sd_wu_pending == 0` is
//!   made once, where the unit goes back to the free queue ([`sr_wu_put`]), in the same
//!   section as `sd_wu_pending--`.
//! - The emulated SCSI commands read the I/O state's copy of the metadata ([`IoGeom`]),
//!   the metadata itself being behind a sleeping lock.

use core::{mem, ptr, slice};

use hal::ds::owned::{OwnedList, SecondaryRef};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PR_WAITOK};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{PRIBIO, curproc_word, wakeup};
use hal::user::bytes_of;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Daddr;
use sysdefs::dev::biovar::{
    BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SVINVALID, BIOC_SVOFFLINE, BIOC_SVONLINE,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::{Str, printf};
use crate::base::task::{SYSTQ, task_add};
use crate::dev::bio::bio_error;
use crate::dev::device::DevRef;
use crate::dev::scsi::scsi_all::{
    SI_EVPD, SID_CmdQue, SID_SCSI2_ALEN, SID_SCSI2_RESPONSE, SKEY_HARDWARE_ERROR,
    SKEY_ILLEGAL_REQUEST, SKEY_NOT_READY, SSD_ERRCODE_CURRENT, SSD_ERRCODE_VALID, ScsiInquiry,
    ScsiInquiryData, ScsiReadCapData, ScsiReadCapData16, T_DIRECT,
};
use crate::dev::scsi::scsi_base::{scsi_copy_internal_data, scsi_done, scsi_io_get, scsi_io_put};
use crate::dev::scsi::scsi_disk::{READ_CAPACITY, READ_CAPACITY_16, ScsiRw, ScsiRw10, ScsiRw16};
use crate::dev::scsi::scsiconf::{
    _3btol, _4btol, _8btol, _lto4b, _lto8b, SCSI_DATA_IN, SCSI_REV_2, ScsiIo, ScsiXfer,
    XS_DRIVER_STUFFUP, XS_NOERROR, XsBox,
};
use crate::dev::softraidvar::{
    Ccb, CcbBuf, CcbData, CcbId, CcbOpaque, Discipline, IdxQueue, Kicks, Printed, SR_CAP_REDUNDANT,
    SR_CCB_FAILED, SR_CCB_FREE, SR_CCB_INPROGRESS, SR_CCB_OK, SR_MAX_STATES, SR_WU_CONSTRUCT,
    SR_WU_DEFERRED, SR_WU_FREE, SR_WU_INPROGRESS, SR_WU_REQUEUE, SR_WU_RESTART, SR_WUF_DISCIPLINE,
    SR_WUF_REBUILD, SR_WUF_REBUILDIOCOMP, SR_WUF_WAKEUP, ScState, SdRef, SdState, Slots, Workunit,
    WuDone, WuId, WuQueue, WuXs,
};
use crate::fs::bio::CACHE;
use crate::fs::buf::{
    B_CALL, B_ERROR, B_PHYS, B_READ, B_WRITE, BUFPL, Buf, BufRef, ByBufhead, Iodone,
};

/// `DEV_BSHIFT`.
const DEV_BSHIFT: u32 = 9;

/// `DEV_BSIZE`.
const DEV_BSIZE: i64 = 1 << DEV_BSHIFT;

/// `M_DEVBUF`.
const M_DEVBUF: i32 = 2;

/// The ccbs [`sr_raid_startwu`] takes out of a unit in one section of the state's lock.
const START_BATCH: usize = 16;

/// A ccb's buffer token, taken out of the ccb under the state's lock to be started after it.
struct Start {
    /// The ccb.
    c: CcbId,
    /// Its buffer's token.
    tok: BufRef,
}

/// The ccbs of a unit taken in one section of the state's lock ([`sr_raid_startwu`]), and
/// where the next section goes on when the unit has more.
pub struct Starts {
    /// The tokens taken, in the unit's order.
    at: [Option<Start>; START_BATCH],
    /// The unit and its next ccb not taken yet.
    more: Option<(WuId, usize)>,
}

impl Starts {
    /// Nothing taken.
    pub const fn new() -> Self {
        Self {
            at: [const { None }; START_BATCH],
            more: None,
        }
    }
}

impl Default for Starts {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`sr_validate_io`] found wrong with a transfer (`rv = 1`), reported once the state's
/// lock is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The volume is offline.
    Offline,
    /// `xs->datalen == 0`: `"illegal block count"`.
    BlockCount {
        /// The caller's name.
        func: &'static str,
        /// `ssd_devname`.
        devname: [u8; 32],
    },
    /// A command length that is not 6, 10 or 16: `"illegal cmdlen"`.
    Cmdlen {
        /// The caller's name.
        func: &'static str,
        /// `ssd_devname`.
        devname: [u8; 32],
    },
    /// Past the volume's end; the sense data is set.
    Range,
}

impl Invalid {
    /// Prints what the C prints for it.
    pub fn report(&self, sd: &Discipline) {
        match self {
            Self::BlockCount { func, devname } => printf(format_args!(
                "{}: {}: illegal block count for {}\n",
                sd.sc().xname(),
                func,
                Str(devname)
            )),
            Self::Cmdlen { func, devname } => printf(format_args!(
                "{}: {}: illegal cmdlen for {}\n",
                sd.sc().xname(),
                func,
                Str(devname)
            )),
            Self::Offline | Self::Range => {}
        }
    }
}

/// Element `i` of a discipline's array; `panic(9)` past its end (a unit or ccb index is
/// always one of the discipline's).
fn at<'a, T>(a: &'a mut [T], i: usize, what: &str) -> &'a mut T {
    let n = a.len();
    match a.get_mut(i) {
        Some(e) => e,
        None => kpanic(format_args!("softraid: {what} {i} past the {n} there are")),
    }
}

/// `sr_info`: an informational message into the softc's status (`sc_lock` held: the
/// status is lent by its write guard).
pub fn sr_info(ss: &mut ScState, args: core::fmt::Arguments<'_>) {
    crate::dev::bio::bio_info(&mut ss.status, false, args);
}

/// `sr_warn`: a warning into the softc's status, printed.
pub fn sr_warn(ss: &mut ScState, args: core::fmt::Arguments<'_>) {
    crate::dev::bio::bio_warn(&mut ss.status, true, args);
}

/// `sr_error`: an error into the softc's status, printed.
pub fn sr_error(ss: &mut ScState, args: core::fmt::Arguments<'_>) {
    bio_error(&mut ss.status, true, args);
}

/// `sr_ccb_alloc`: the discipline's `sd_max_wu * sd_max_ccb_per_wu` ccbs, each with the
/// buffer header it owns (U206), all on the free queue.
///
/// # Errors
///
/// `ENOMEM`: the ccbs exist already (the C's `1`), or their array cannot be had.
pub fn sr_ccb_alloc(sd: &Discipline) -> Result<(), Errno> {
    if sd.state.lock().ccb.is_some() {
        return Err(Errno::ENOMEM);
    }
    let n = (sd.max_wu() as usize).saturating_mul(sd.max_ccb_per_wu() as usize);
    let Some(mut ccbs) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| Ccb::new()) else {
        return Err(Errno::ENOMEM);
    };
    for c in ccbs.iter_mut() {
        // The ccb's `struct buf`: a bufpl item on the discipline's own list, its token
        // parked in the ccb.
        let Some(b) = BUFPL.get(PR_WAITOK, Buf::new) else {
            kpanic(format_args!("sr_ccb_alloc: pool_get"));
        };
        let r = {
            let mut own = sd.bufs().lock();
            own.push(b);
            let mut r = SecondaryRef::new();
            r.set(own.last());
            r
        };
        c.buf = CcbBuf::Parked(BufRef::acquire(&mut CACHE.lock(), r));
    }
    let mut st = sd.state.lock();
    st.ccb = Slots::of(ccbs);
    st.ccb_freeq = IdxQueue::new();
    for i in 0..n {
        sr_ccb_put(&mut st, CcbId(i));
    }
    Ok(())
}

/// `sr_ccb_free`: the ccbs and their buffer headers; `panic(9)` for a ccb whose I/O is in
/// flight (the C frees it under the I/O).
pub fn sr_ccb_free(sd: &Discipline) {
    let ccbs = {
        let mut st = sd.state.lock();
        st.ccb_freeq = IdxQueue::new();
        st.ccb.take()
    };
    if let Some(mut ccbs) = ccbs {
        sr_ccb_free_bufs(sd.sc(), sd.bufs(), &mut ccbs);
    }
}

/// The buffer headers of `ccbs` back to `bufpl` through the discipline's list `bufs`
/// ([`sr_ccb_free`], and the discipline's drop for one freed with its ccbs).
pub fn sr_ccb_free_bufs(sc: &DevRef, bufs: &Mutexed<OwnedList<ByBufhead>>, ccbs: &mut [Ccb]) {
    for (i, c) in ccbs.iter_mut().enumerate() {
        match mem::replace(&mut c.buf, CcbBuf::None) {
            CcbBuf::Parked(tok) => {
                let Some(r) = tok.into_counted(&mut CACHE.lock()) else {
                    kpanic(format_args!("sr_ccb_free: ccb {i}'s buffer is not its own"));
                };
                let b = bufs.lock().take(r);
                drop(b);
            }
            CcbBuf::InFlight => kpanic(format_args!(
                "{}: sr_ccb_free: ccb {i} in flight",
                sc.xname()
            )),
            CcbBuf::None => {}
        }
    }
}

/// `sr_ccb_get`: a free ccb, `SR_CCB_INPROGRESS` (`None`: none left).
pub fn sr_ccb_get(st: &mut SdState) -> Option<CcbId> {
    let c = st.ccb_freeq.pop_head(&mut st.ccb)?;
    at(&mut st.ccb, c, "ccb").state = SR_CCB_INPROGRESS;
    Some(CcbId(c))
}

/// `sr_ccb_put`: ccb `c` back on the free queue, its unit, target and opaque forgotten (a
/// block it owned, `SR_CCBF_FREEBUF`, freed with them).
pub fn sr_ccb_put(st: &mut SdState, c: CcbId) {
    let x = st.ccb_mut(c);
    x.wu = None;
    x.state = SR_CCB_FREE;
    x.target = -1;
    x.opaque = CcbOpaque::None;
    x.data = CcbData::None;
    st.ccb_freeq.insert_tail(&mut st.ccb, c.0);
}

/// `sr_ccb_rw`: a ccb for `len` bytes at `data` from or to block `blkno` of the volume's
/// data on chunk `chunk` (`SCSI_DATA_IN` in `xsflags`: a read), its buffer set up for the
/// strategy call (`None`: no ccb left).
#[allow(
    clippy::too_many_arguments,
    reason = "the C's sr_ccb_rw, with the state's section of the lock"
)]
pub fn sr_ccb_rw(
    sd: &Discipline,
    st: &mut SdState,
    chunk: usize,
    blkno: Daddr,
    len: i64,
    data: CcbData,
    xsflags: i32,
    ccbflags: i32,
) -> Option<CcbId> {
    let (vn, dev) = match st.io.chunks.get(chunk) {
        Some(ch) => (ch.vn, ch.dev),
        None => kpanic(format_args!(
            "{}: sr_ccb_rw: chunk {chunk} past the volume's",
            sd.sc().xname()
        )),
    };
    let c = sr_ccb_get(st)?;
    let data_blkno = st.io.data_blkno;
    let x = st.ccb_mut(c);
    x.flags = ccbflags;
    x.target = i32::try_from(chunk).unwrap_or(-1);
    let addr = data.addr();
    x.data = data;
    let CcbBuf::Parked(tok) = &x.buf else {
        kpanic(format_args!(
            "{}: sr_ccb_rw: ccb {} has no buffer",
            sd.sc().xname(),
            c.0
        ));
    };
    let bp = tok.buf();
    let rw = if xsflags & SCSI_DATA_IN != 0 {
        B_READ
    } else {
        B_WRITE
    };
    bp.set_flags(B_PHYS | B_CALL | rw);
    bp.set_blkno(blkno.wrapping_add(data_blkno));
    bp.set_bcount(len);
    bp.set_bufsize(len);
    bp.set_resid(usize::try_from(len).unwrap_or(0));
    bp.set_data_addr(addr);
    bp.set_error(None);
    bp.set_proc_addr(curproc_word());
    bp.set_dev(dev);
    bp.set_vp_unheld(vn);
    // b_iodone and the write's v_numoutput: when the ccb starts (sr_raid_startwu).
    Some(c)
}

/// `sr_ccb_done`: ccb `c`'s I/O is over (its token parked again): the unit's counts, and
/// for a failed one the chunk offlined (a redundant volume) or the error to print.
pub fn sr_ccb_done(sd: &Discipline, st: &mut SdState, c: CcbId) -> Printed {
    let x = st.ccb_mut(c);
    let (wu, target) = (x.wu, x.target);
    let Some(w) = wu else {
        kpanic(format_args!(
            "{}: sr_ccb_done: ccb {} has no unit",
            sd.sc().xname(),
            c.0
        ));
    };
    if target == -1 {
        kpanic(format_args!(
            "{}: invalid target on wu: {}",
            sd.sc().xname(),
            w.0
        ));
    }
    let CcbBuf::Parked(tok) = &x.buf else {
        kpanic(format_args!(
            "{}: sr_ccb_done: ccb {} has no buffer",
            sd.sc().xname(),
            c.0
        ));
    };
    let bp = tok.buf();
    let (failed, error, blkno) = (bp.isset(B_ERROR), bp.error(), bp.blkno());
    let mut printed = Printed::Nothing;
    if failed {
        if sd.capabilities() & SR_CAP_REDUNDANT != 0 {
            sd.dis.set_chunk_state(
                sd,
                st,
                usize::try_from(target).unwrap_or(usize::MAX),
                BIOC_SDOFFLINE,
            );
        } else {
            printed = Printed::IoError {
                error: error.map_or(0, |e| e as i32),
                blkno,
                devname: st.io.devname,
            };
        }
        st.ccb_mut(c).state = SR_CCB_FAILED;
        st.unit(w).ios_failed += 1;
    } else {
        st.ccb_mut(c).state = SR_CCB_OK;
        st.unit(w).ios_succeeded += 1;
    }
    st.unit(w).ios_complete += 1;
    printed
}

/// Prints what an interrupt asked for ([`Printed`]), the state's lock left.
pub fn sr_print(sd: &Discipline, p: Printed) {
    if let Printed::IoError {
        error,
        blkno,
        devname,
    } = p
    {
        printf(format_args!(
            "{}: {}: i/o error {} @ {} block {}\n",
            sd.sc().xname(),
            Str(&devname),
            error,
            sd.name(),
            blkno
        ));
    }
}

/// `sr_wu_alloc`: the discipline's `sd_max_wu` units (one array, the C mallocs each), all
/// on the free queue.
///
/// # Errors
///
/// `ENOMEM`: the units exist already, or their array cannot be had.
pub fn sr_wu_alloc(sd: &Discipline) -> Result<(), Errno> {
    if sd.state.lock().wu.is_some() {
        return Err(Errno::ENOMEM);
    }
    let n = sd.max_wu() as usize;
    let Some(units) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| Workunit::new(sd.dis.wu_ext())) else {
        return Err(Errno::ENOMEM);
    };
    let mut st = sd.state.lock();
    st.wu_pending = i32::try_from(n).unwrap_or(i32::MAX);
    st.wu = Slots::of(units);
    st.wu_freeq = IdxQueue::new();
    st.wu_pendq = IdxQueue::new();
    st.wu_defq = IdxQueue::new();
    st.wu_doneq = IdxQueue::new();
    for i in 0..n {
        let _ = sr_wu_put_locked(sd, &mut st, WuId(i));
    }
    Ok(())
}

/// `sr_wu_free`: the units; `panic(9)` for one that still holds the midlayer's transfer.
pub fn sr_wu_free(sd: &Discipline) {
    let units = {
        let mut st = sd.state.lock();
        st.wu_freeq = IdxQueue::new();
        st.wu_pendq = IdxQueue::new();
        st.wu_defq = IdxQueue::new();
        st.wu_doneq = IdxQueue::new();
        st.wu.take()
    };
    if let Some(units) = &units
        && let Some(i) = units.iter().position(|u| matches!(u.xs, WuXs::Scsi(_)))
    {
        kpanic(format_args!(
            "{}: sr_wu_free: unit {i} holds a transfer",
            sd.sc().xname()
        ));
    }
    drop(units);
}

/// `sr_wu_get`: a unit off the free queue, counted pending (`None`: none free). The
/// volume's `scsi_iopool` `io_get`.
pub fn sr_wu_get(sd: &Discipline) -> Option<WuId> {
    let mut st = sd.state.lock();
    let w = WuId(st.wu_freeq.first()?);
    st.wu_dequeue(w);
    st.wu_pending += 1;
    Some(w)
}

/// `sr_wu_put`: unit `w` back on the free queue, its ccbs released; the pool's `io_put`.
/// Wakes `sr_raid_sync` when it waits and this was the last unit out (`sr_scsi_done`'s and
/// `sr_scsi_wu_put`'s test, made here once).
pub fn sr_wu_put(sd: &Discipline, w: WuId) {
    let mut st = sd.state.lock();
    let wake = sr_wu_put_locked(sd, &mut st, w);
    drop(st);
    if wake {
        wakeup(sd.chan());
    }
}

/// [`sr_wu_put`] under the state's lock: whether a sync waits for the last unit.
fn sr_wu_put_locked(sd: &Discipline, st: &mut SdState, w: WuId) -> bool {
    sr_wu_release_ccbs(st, w);
    sr_wu_init(sd, st.unit(w));
    st.wu_enqueue(w, WuQueue::Free);
    st.wu_pending -= 1;
    st.sync && st.wu_pending == 0
}

/// `sr_wu_init`: a unit's transfer, state, flags, blocks and collider cleared; `panic(9)`
/// when its ccbs are being started, or when it still holds the midlayer's transfer.
pub fn sr_wu_init(sd: &Discipline, u: &mut Workunit) {
    if u.cb_active {
        kpanic(format_args!(
            "{}: sr_wu_init got active wu",
            sd.sc().xname()
        ));
    }
    if matches!(u.xs, WuXs::Scsi(_)) {
        kpanic(format_args!(
            "{}: sr_wu_init: the unit holds a transfer",
            sd.sc().xname()
        ));
    }
    u.xs = WuXs::None;
    u.state = SR_WU_FREE;
    u.flags = 0;
    u.blk_start = 0;
    u.blk_end = 0;
    u.collider = None;
}

/// `sr_wu_enqueue_ccb`: ccb `c` onto unit `w`'s list; `panic(9)` when the unit's ccbs are
/// being started.
pub fn sr_wu_enqueue_ccb(sd: &Discipline, st: &mut SdState, w: WuId, c: CcbId) {
    if st.unit(w).cb_active {
        kpanic(format_args!(
            "{}: sr_wu_enqueue_ccb got active wu",
            sd.sc().xname()
        ));
    }
    st.ccb_mut(c).wu = Some(w);
    let u = at(&mut st.wu, w.0, "work unit");
    u.io_count += 1;
    u.ccbs.insert_tail(&mut st.ccb, c.0);
}

/// `sr_wu_release_ccbs`: every ccb of unit `w` back on the free queue, its counts zeroed.
pub fn sr_wu_release_ccbs(st: &mut SdState, w: WuId) {
    loop {
        let u = at(&mut st.wu, w.0, "work unit");
        let Some(c) = u.ccbs.pop_head(&mut st.ccb) else {
            break;
        };
        sr_ccb_put(st, CcbId(c));
    }
    let u = st.unit(w);
    u.io_count = 0;
    u.ios_complete = 0;
    u.ios_failed = 0;
    u.ios_succeeded = 0;
}

/// `sr_wu_done`: when every I/O of unit `w` is complete, the unit onto the done queue and
/// its task asked for (`task_add` of a pending `swu_task` does nothing: a unit already
/// queued stays where it is).
pub fn sr_wu_done(st: &mut SdState, w: WuId) {
    let u = st.unit(w);
    if u.ios_complete < u.io_count {
        return;
    }
    if !u.is_done_queued() {
        st.wu_doneq.insert_tail(&mut st.wu, w.0);
    }
    st.kick.done = true;
}

/// The discipline's done task (the C's `swu_task`s): [`sr_wu_done_callback`] for each unit
/// of the done queue, in completion order.
fn sr_wu_done_task(owner: &AnyArc) {
    let Some(sd) = owner.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_wu_done_task: not a discipline"));
    };
    while let Some(w) = sr_wu_done_pop(&sd) {
        sr_wu_done_callback(&sd, w);
    }
}

/// The done queue's next unit, its transfer's error set from its I/O (`None`: empty).
fn sr_wu_done_pop(sd: &Discipline) -> Option<WuId> {
    let mut st = sd.state.lock();
    let s = &mut *st;
    let w = WuId(s.wu_doneq.pop_head(&mut s.wu)?);
    let u = s.unit(w);
    // The SR_WUF_DISCIPLINE or SR_WUF_REBUILD flag must be set if the work unit is not
    // associated with a scsi_xfer.
    kassert!(!u.xs.is_none() || u.flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD) != 0);
    if !u.xs.is_none() {
        let e = if u.ios_failed != 0 {
            XS_DRIVER_STUFFUP
        } else {
            XS_NOERROR
        };
        u.xs.set_error(e);
    }
    Some(w)
}

/// `sr_wu_done_callback`: unit `w`'s I/O is complete; the discipline may restart it
/// (`sd_scsi_wu_done`), else it leaves the pending queue, its collider starts (rebuilt
/// first when the unit failed) and the transfer completes.
pub fn sr_wu_done_callback(sd: &SdRef, w: WuId) {
    if sd.dis.scsi_wu_done(sd, w) == WuDone::Restart {
        return;
    }
    let done_fn = sd.dis.scsi_done();
    let mut st = sd.state.lock();
    let mut rebuilt = false;
    loop {
        if st.unit(w).on() != WuQueue::Pend {
            drop(st);
            kpanic(format_args!(
                "{}: wu {} not on pending queue",
                sd.sc().xname(),
                w.0
            ));
        }
        let u = st.unit(w);
        match u.collider {
            Some(c) if u.ios_failed != 0 && !rebuilt => {
                // XXX Should the collider be failed if this xs failed?
                drop(st);
                sr_raid_recreate_wu(sd, c);
                rebuilt = true;
                st = sd.state.lock();
            }
            _ => break,
        }
    }
    st.wu_dequeue(w);
    let mut starts = Starts::new();
    if let Some(c) = st.unit(w).collider {
        sr_raid_startwu(sd, &mut st, c, &mut starts);
    }
    let u = st.unit(w);
    if u.flags & SR_WUF_REBUILD != 0 {
        u.flags |= SR_WUF_REBUILDIOCOMP;
    }
    let flags = u.flags;
    let chan = ptr::from_ref::<Workunit>(u);
    let xs = if done_fn.is_none() && flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD) == 0 {
        mem::replace(&mut u.xs, WuXs::None)
    } else {
        WuXs::None
    };
    drop(st);
    sr_start_ccbs(sd, starts);
    if flags & SR_WUF_WAKEUP != 0 {
        wakeup(chan);
    }
    // If a discipline provides its own sd_scsi_done function, then it is responsible for
    // calling sr_scsi_done() once I/O is complete.
    match done_fn {
        Some(f) => f(sd, w),
        None if flags & SR_WUF_DISCIPLINE != 0 => sr_scsi_wu_put(sd, w),
        None if flags & SR_WUF_REBUILD == 0 => match xs {
            WuXs::Scsi(xs) => sr_scsi_done(sd, xs),
            _ => kpanic(format_args!(
                "{}: wu {} completes without a transfer",
                sd.sc().xname(),
                w.0
            )),
        },
        None => {}
    }
}

/// Unit `w` as a wait channel (`wakeup(wu)` of `SR_WUF_WAKEUP`, `sr_rebuild`'s
/// `"sr_rebuild"`): its place in the discipline's array, fixed while the units exist.
pub fn sr_wu_chan(st: &mut SdState, w: WuId) -> *const Workunit {
    ptr::from_ref::<Workunit>(st.unit(w))
}

/// The `scsi_io` of unit `w` (`xs->io`): its index plus one, never 0.
pub fn sr_wu_io(w: WuId) -> ScsiIo {
    ScsiIo(w.0 + 1)
}

/// The unit of the `scsi_io` [`sr_wu_io`] made.
pub fn sr_io_wu(io: ScsiIo) -> WuId {
    match io.0.checked_sub(1) {
        Some(i) => WuId(i),
        None => kpanic(format_args!("softraid: scsi_io 0")),
    }
}

/// `sr_scsi_wu_get`: a unit from the volume's pool (`scsi_io_get`, `flags` its
/// `SCSI_NOSLEEP`), `None` when there is none.
pub fn sr_scsi_wu_get(sd: &Discipline, flags: i32) -> Option<WuId> {
    let pool = sd.iopool()?;
    scsi_io_get(pool, flags).map(sr_io_wu)
}

/// `sr_scsi_wu_put`: unit `w` back to the volume's pool (`scsi_io_put`), which puts it
/// ([`sr_wu_put`]).
pub fn sr_scsi_wu_put(sd: &Discipline, w: WuId) {
    match sd.iopool() {
        Some(pool) => scsi_io_put(pool, sr_wu_io(w)),
        None => kpanic(format_args!(
            "{}: sr_scsi_wu_put without a pool",
            sd.sc().xname()
        )),
    }
}

/// `sr_scsi_done`: the transfer back to the midlayer (`resid` 0 when it succeeded); its
/// unit comes back through the pool's put ([`sr_wu_put`]).
pub fn sr_scsi_done(_sd: &Discipline, mut xs: XsBox) {
    if xs.error == XS_NOERROR {
        xs.resid = 0;
    }
    scsi_done(xs);
}

/// The midlayer's transfer of unit `w`; `panic(9)` for a unit without one (the C's
/// `wu->swu_xs` of an emulated command is always set).
fn unit_xs<'a>(sd: &Discipline, st: &'a mut SdState, w: WuId) -> &'a mut ScsiXfer {
    match &mut st.unit(w).xs {
        WuXs::Scsi(xs) => xs,
        _ => kpanic(format_args!(
            "{}: wu {} has no transfer",
            sd.sc().xname(),
            w.0
        )),
    }
}

/// `sr_raid_inquiry`: the volume's INQUIRY data (vendor, product and revision of its
/// metadata).
///
/// # Errors
///
/// `EINVAL` for a CDB of another length, `EOPNOTSUPP` for vital product data.
pub fn sr_raid_inquiry(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let (vendor, product, revision) = (st.io.vendor, st.io.product, st.io.revision);
    let xs = unit_xs(sd, &mut st, w);
    if xs.cmdlen != size_of::<ScsiInquiry>() {
        return Err(Errno::EINVAL);
    }
    if xs.cmd_as::<ScsiInquiry>().flags & SI_EVPD != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut inq = ScsiInquiryData::new();
    inq.device = T_DIRECT;
    inq.dev_qual2 = 0;
    inq.version = SCSI_REV_2;
    inq.response_format = SID_SCSI2_RESPONSE;
    inq.additional_length = SID_SCSI2_ALEN as u8;
    inq.flags |= SID_CmdQue;
    strlcpy(&mut inq.vendor, &vendor);
    strlcpy(&mut inq.product, &product);
    strlcpy(&mut inq.revision, &revision);
    scsi_copy_internal_data(xs, bytes_of(slice::from_ref(&inq)));
    Ok(())
}

/// `sr_raid_read_cap`: READ CAPACITY (10), clamped to `0xffffffff`, or (16).
///
/// # Errors
///
/// `EIO` for another command (the C's 1), or a sector size of 0.
pub fn sr_raid_read_cap(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let (size, secsize) = (st.io.size, st.io.secsize);
    let xs = unit_xs(sd, &mut st, w);
    let Some(blocks) = size.wrapping_mul(DEV_BSIZE).checked_div(i64::from(secsize)) else {
        return Err(Errno::EIO);
    };
    let addr = blocks.wrapping_sub(1) as u64;
    match xs.cmd.opcode {
        READ_CAPACITY => {
            let mut rcd = ScsiReadCapData::default();
            _lto4b(u32::try_from(addr).unwrap_or(0xffff_ffff), &mut rcd.addr);
            _lto4b(secsize, &mut rcd.length);
            scsi_copy_internal_data(xs, bytes_of(slice::from_ref(&rcd)));
            Ok(())
        }
        READ_CAPACITY_16 => {
            let mut rcd16 = ScsiReadCapData16::default();
            _lto8b(addr, &mut rcd16.addr);
            _lto4b(secsize, &mut rcd16.length);
            scsi_copy_internal_data(xs, bytes_of(slice::from_ref(&rcd16)));
            Ok(())
        }
        _ => Err(Errno::EIO),
    }
}

/// `sr_raid_tur`: TEST UNIT READY; an offline or invalid volume sets the sense data.
///
/// # Errors
///
/// `EIO` when the volume is not ready (the C's 1).
pub fn sr_raid_tur(sd: &SdRef, _w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let (key, asc, ascq) = match st.vol_status {
        BIOC_SVOFFLINE => (SKEY_NOT_READY, 0x04, 0x11),
        BIOC_SVINVALID => (SKEY_HARDWARE_ERROR, 0x05, 0x00),
        _ => return Ok(()),
    };
    st.sense.error_code = SSD_ERRCODE_CURRENT;
    st.sense.flags = key;
    st.sense.add_sense_code = asc;
    st.sense.add_sense_code_qual = ascq;
    st.sense.extra_len = 4;
    Err(Errno::EIO)
}

/// `sr_raid_request_sense`: the latest sense data into the transfer, then cleared.
///
/// # Errors
///
/// None; the `Result` is the discipline's function's.
pub fn sr_raid_request_sense(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let sense = mem::take(&mut st.sense);
    unit_xs(sd, &mut st, w).sense = sense;
    Ok(())
}

/// `sr_raid_start_stop`: nothing to do, a discipline always reflects the correct status
/// (the C's test of `ss != NULL` cannot fail: it is the transfer's own CDB).
///
/// # Errors
///
/// None; the `Result` is the discipline's function's.
pub fn sr_raid_start_stop(_sd: &SdRef, _w: WuId) -> Result<(), Errno> {
    Ok(())
}

/// `sr_raid_sync`: waits until no unit is out but the caller's (`wu`; `None`: a fake one,
/// `SR_WUF_FAKE`, not counted), 15 seconds at a time; `sr_discipline_shutdown` waits for
/// its end on `&sd->sd_sync`.
///
/// # Errors
///
/// `EIO` when a wait timed out (the C's 1).
pub fn sr_raid_sync(sd: &SdRef, wu: Option<WuId>) -> Result<(), Errno> {
    // when doing a fake sync don't count the wu
    let ios = i32::from(wu.is_some());
    let mut rv = Ok(());
    let mut st = sd.state.lock();
    st.sync = true;
    while st.wu_pending > ios {
        if st
            .sleep_nsec(sd.chan(), PRIBIO, "sr_sync", 15_000_000_000)
            .is_err_and(|e| e == Errno::EWOULDBLOCK)
        {
            rv = Err(Errno::EIO);
            break;
        }
    }
    st.sync = false;
    drop(st);
    wakeup(sd.sync_chan());
    rv
}

/// `sr_raid_intr`: ccb `c`'s I/O is done (`sd_scsi_intr`), under the state's lock: its
/// counts ([`sr_ccb_done`]) and its unit's completion ([`sr_wu_done`]).
pub fn sr_raid_intr(sd: &Discipline, st: &mut SdState, c: CcbId) -> Printed {
    let printed = sr_ccb_done(sd, st, c);
    if let Some(w) = st.ccb_mut(c).wu {
        sr_wu_done(st, w);
    }
    printed
}

/// `sr_schedule_wu`: unit `w`, its ccbs built under `st` (the caller's section of the
/// state's lock, given up here), is started, deferred behind a pending unit whose blocks
/// it overlaps, or left as it is (a unit being constructed or rebuilt).
pub fn sr_schedule_wu(sd: &SdRef, mut st: MutexedGuard<'_, SdState>, w: WuId) {
    kassert!(st.unit(w).io_count > 0);
    let mut starts = Starts::new();
    match st.unit(w).state {
        // Construct the work unit, do not schedule it; a deferred work unit being
        // reconstructed, do not start.
        SR_WU_CONSTRUCT | SR_WU_REQUEUE => return,
        // Current work unit failed, restart.
        SR_WU_RESTART => sr_raid_startwu(sd, &mut st, w, &mut starts),
        SR_WU_INPROGRESS => {
            if !sr_wu_collide(&mut st, w) {
                sr_raid_startwu(sd, &mut st, w, &mut starts);
            }
        }
        s => {
            drop(st);
            kpanic(format_args!(
                "sr_schedule_wu: work unit not in progress (state {s})"
            ));
        }
    }
    drop(st);
    sr_start_ccbs(sd, starts);
}

/// `sr_schedule_wu`'s walk of the pending queue backwards: whether unit `w` overlaps a
/// pending unit, which then gets it as the last collider of its chain (`w` deferred).
fn sr_wu_collide(st: &mut SdState, w: WuId) -> bool {
    let (start, end) = {
        let u = st.unit(w);
        (u.blk_start, u.blk_end)
    };
    let mut at_ = st.wu_pendq.last();
    while let Some(i) = at_ {
        let p = at(&mut st.wu, i, "work unit");
        if !(end < p.blk_start || p.blk_end < start) {
            // Defer work unit due to LBA collision.
            st.unit(w).state = SR_WU_DEFERRED;
            let mut tail = WuId(i);
            while let Some(c) = st.unit(tail).collider {
                tail = c;
            }
            st.unit(tail).collider = Some(w);
            st.wu_enqueue(w, WuQueue::Def);
            st.collisions += 1;
            return true;
        }
        at_ = st.wu_pendq.prev(&st.wu, i);
    }
    false
}

/// `sr_raid_startwu`: unit `w` off the deferred queue and onto the pending one (a restarted
/// unit is there already), then its ccbs' tokens taken into `starts` for the caller to start
/// once the lock is left ([`sr_start_ccbs`]).
pub fn sr_raid_startwu(sd: &Discipline, st: &mut SdState, w: WuId, starts: &mut Starts) {
    // The unit is taken off the queue it is on: a collider sr_raid_recreate_wu made
    // SR_WU_REQUEUE is still on the deferred queue (the C only takes off a DEFERRED one).
    if st.unit(w).on() == WuQueue::Def {
        st.wu_dequeue(w);
    }
    let u = st.unit(w);
    if u.state == SR_WU_DEFERRED {
        u.state = SR_WU_INPROGRESS;
    }
    if u.state != SR_WU_RESTART {
        st.wu_enqueue(w, WuQueue::Pend);
    }
    // Start all of the individual I/Os.
    let u = st.unit(w);
    if u.cb_active {
        kpanic(format_args!("{}: sr_startwu_callback", sd.sc().xname()));
    }
    u.cb_active = true;
    let first = u.ccbs.first();
    sr_collect(sd, st, w, first, starts);
}

/// The tokens of unit `w`'s ccbs from `from` on, at most [`START_BATCH`], into `starts`
/// (each ccb in flight); the unit's collection is over (`swu_cb_active` cleared) when no
/// ccb is left.
fn sr_collect(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    from: Option<usize>,
    starts: &mut Starts,
) {
    let mut next = from;
    for slot in &mut starts.at {
        let Some(i) = next else {
            break;
        };
        next = at(&mut st.wu, w.0, "work unit").ccbs.next(&st.ccb, i);
        let x = at(&mut st.ccb, i, "ccb");
        let CcbBuf::Parked(tok) = mem::replace(&mut x.buf, CcbBuf::InFlight) else {
            kpanic(format_args!(
                "{}: ccb {i} of wu {} is not idle",
                sd.sc().xname(),
                w.0
            ));
        };
        *slot = Some(Start { c: CcbId(i), tok });
    }
    starts.more = next.map(|i| (w, i));
    if starts.more.is_none() {
        st.unit(w).cb_active = false;
    }
}

/// Starts the ccbs [`sr_raid_startwu`] took, and the rest of a unit of more than
/// [`START_BATCH`], one section of the state's lock per batch.
pub fn sr_start_ccbs(sd: &SdRef, mut starts: Starts) {
    loop {
        for slot in &mut starts.at {
            if let Some(s) = slot.take() {
                sr_ccb_start(sd, s);
            }
        }
        let Some((w, i)) = starts.more.take() else {
            return;
        };
        let mut st = sd.state.lock();
        sr_collect(sd, &mut st, w, Some(i), &mut starts);
    }
}

/// `VOP_STRATEGY(ccb->ccb_buf.b_vp, &ccb->ccb_buf)`: the ccb's callback (and a write's
/// `v_numoutput++`) set in one section of the cache's lock, then the buffer down its
/// chunk's vnode. The strategy's answer is not looked at, as the C's: an error comes back
/// through `biodone`.
fn sr_ccb_start(sd: &SdRef, s: Start) {
    let Start { c, tok } = s;
    let Some(vn) = tok.buf().vnode_bufs() else {
        kpanic(format_args!(
            "{}: ccb {} has no vnode",
            sd.sc().xname(),
            c.0
        ));
    };
    let Ok(word) = u32::try_from(c.0) else {
        kpanic(format_args!("{}: ccb {} past u32", sd.sc().xname(), c.0));
    };
    let write = !tok.buf().isset(B_READ);
    let mut g = CACHE.lock();
    let old = tok.buf().set_iodone_locked(
        &mut g,
        Some(Iodone::Shared(sr_ccb_iodone, MArc::erase(sd.clone()), word)),
    );
    if write {
        vn.numoutput_inc_locked(&mut g);
    }
    drop(g);
    drop(old);
    let _ = vn.owner().strategy(tok);
}

/// The ccb's `b_iodone` (`sd_scsi_intr` called by `biodone`): the token parked again in
/// ccb `word`, the discipline's interrupt function run under the state's lock, then what
/// it asked to print and the tasks it asked for.
fn sr_ccb_iodone(owner: &AnyArc, t: BufRef, word: u32) {
    let Some(sd) = owner.downcast_ref::<Discipline>() else {
        kpanic(format_args!("sr_ccb_iodone: not a discipline"));
    };
    let c = CcbId(word as usize);
    let mut st = sd.state.lock();
    let x = st.ccb_mut(c);
    if !matches!(x.buf, CcbBuf::InFlight) {
        drop(st);
        kpanic(format_args!(
            "{}: ccb {} done while not in flight",
            sd.sc().xname(),
            c.0
        ));
    }
    x.buf = CcbBuf::Parked(t);
    let printed = sd.dis.scsi_intr(sd, &mut st, c);
    let kicks = st.take_kicks();
    drop(st);
    sr_print(sd, printed);
    if kicks.any() {
        match owner.clone().downcast_arc::<Discipline>() {
            Some(sd) => sr_kick(&sd, kicks),
            None => kpanic(format_args!("sr_ccb_iodone: not a discipline")),
        }
    }
}

/// Adds the tasks asked for under the state's lock ([`Kicks`]), the lock left.
pub fn sr_kick(sd: &SdRef, k: Kicks) {
    let p = sd.as_pin();
    if k.done {
        task_add(sd.taskq(), project(p, Discipline::done_task));
    }
    if k.meta_save {
        task_add(&SYSTQ, project(p, Discipline::meta_save_task));
    }
    if k.hotspare_rebuild {
        task_add(&SYSTQ, project(p, Discipline::hotspare_rebuild_task));
    }
}

/// `task_set` of the discipline's tasks, each holding a counted handle of it: a cycle
/// `sr_discipline_free` breaks after their barrier.
pub fn sr_discipline_tasks(sd: &SdRef) {
    sd.done_task()
        .set_shared(sr_wu_done_task, MArc::erase(sd.clone()));
}

/// `sr_raid_recreate_wu`: unit `w` and each collider after it rebuilt (`SR_WU_REQUEUE`:
/// its ccbs released and `sd_scsi_rw` called again, which builds them without scheduling).
pub fn sr_raid_recreate_wu(sd: &SdRef, w: WuId) {
    let mut next = Some(w);
    while let Some(u) = next {
        next = {
            let mut st = sd.state.lock();
            sr_wu_release_ccbs(&mut st, u);
            let x = st.unit(u);
            x.state = SR_WU_REQUEUE;
            x.collider
        };
        if sd.dis.scsi_rw(sd, u).is_err() {
            kpanic(format_args!("could not requeue I/O"));
        }
    }
}

/// `sr_alloc_resources`: the units and the ccbs.
///
/// # Errors
///
/// `ENOMEM`, with the error in the softc's status.
pub fn sr_alloc_resources(sd: &SdRef, ss: &mut ScState) -> Result<(), Errno> {
    if sr_wu_alloc(sd).is_err() {
        sr_error(ss, format_args!("unable to allocate work units"));
        return Err(Errno::ENOMEM);
    }
    if sr_ccb_alloc(sd).is_err() {
        sr_error(ss, format_args!("unable to allocate ccbs"));
        return Err(Errno::ENOMEM);
    }
    Ok(())
}

/// `sr_free_resources`: the units, then the ccbs.
pub fn sr_free_resources(sd: &SdRef) {
    sr_wu_free(sd);
    sr_ccb_free(sd);
}

/// `sr_set_chunk_state`: chunk `c` to `new_state` (only online to offline; anything else
/// is `panic(9)`), the volume's state recomputed, the metadata saved by its task.
pub fn sr_set_chunk_state(sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
    let old_state = st.io.status(c);
    // multiple IOs to the same chunk that fail will come through here
    if old_state == new_state {
        return;
    }
    if old_state != BIOC_SDONLINE || new_state != BIOC_SDOFFLINE {
        kpanic(format_args!(
            "{}: {}: {}: invalid chunk state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            Str(&st.io.chunks[c].devname),
            old_state,
            new_state
        ));
    }
    at(&mut st.io.chunks, c, "chunk").status = new_state;
    sd.dis.set_vol_state(sd, st);
    st.must_flush = true;
    st.kick.meta_save = true;
}

/// `sr_set_vol_state`: online when every chunk is, else offline; from a volume that is not
/// online, `panic(9)`.
pub fn sr_set_vol_state(sd: &Discipline, st: &mut SdState) {
    let nd = st.io.chunk_no as usize;
    let mut states = [0usize; SR_MAX_STATES];
    for i in 0..nd {
        let s = st.io.status(i);
        match usize::try_from(s) {
            Ok(s) if s < SR_MAX_STATES => states[s] += 1,
            _ => kpanic(format_args!(
                "{}: {}: {}: invalid chunk state",
                sd.sc().xname(),
                Str(&st.io.devname),
                Str(&st.io.chunks[i].devname)
            )),
        }
    }
    let new_state = if states[BIOC_SDONLINE as usize] == nd {
        BIOC_SVONLINE
    } else {
        BIOC_SVOFFLINE
    };
    let old_state = st.vol_status;
    if old_state != BIOC_SVONLINE {
        kpanic(format_args!(
            "{}: {}: invalid volume state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            old_state,
            new_state
        ));
    }
    st.vol_status = new_state;
}

/// `sr_block_get`: `length` zeroed bytes a ccb owns (`SR_CCBF_FREEBUF`), not waiting
/// (`None`: no memory); `sr_block_put` is their drop.
pub fn sr_block_get(length: usize) -> Option<MArray<u8>> {
    MArray::new(M_DEVBUF, M_NOWAIT, length, |_| 0u8)
}

/// `sr_validate_io`: unit `w`'s transfer checked against the volume (online, a block count,
/// a 6, 10 or 16-byte CDB, within the volume), its block range set; answers the first
/// block in `DEV_BSIZE` units.
///
/// # Errors
///
/// What is wrong ([`Invalid`], reported by the caller once the lock is left); past the
/// volume's end the sense data is set.
pub fn sr_validate_io(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    func: &'static str,
) -> Result<Daddr, Invalid> {
    if st.io.data_blkno == 0 {
        kpanic(format_args!("invalid data blkno"));
    }
    if st.vol_status == BIOC_SVOFFLINE {
        return Err(Invalid::Offline);
    }
    let Some(x) = st.xfer(w) else {
        kpanic(format_args!(
            "{}: {func}: wu {} has no transfer",
            sd.sc().xname(),
            w.0
        ));
    };
    let devname = st.io.devname;
    if x.datalen == 0 {
        return Err(Invalid::BlockCount { func, devname });
    }
    let cdb = bytes_of(slice::from_ref(&x.cmd));
    let lba = match x.cmdlen {
        10 => pod::at::<ScsiRw10>(cdb, 0).map(|c| u64::from(_4btol(&c.addr))),
        16 => pod::at::<ScsiRw16>(cdb, 0).map(|c| _8btol(&c.addr)),
        6 => pod::at::<ScsiRw>(cdb, 0).map(|c| u64::from(_3btol(&c.addr))),
        _ => None,
    };
    let Some(lba) = lba else {
        return Err(Invalid::Cmdlen { func, devname });
    };
    let per = i64::from(st.io.secsize / DEV_BSIZE as u32);
    let count = i64::try_from(x.datalen >> DEV_BSHIFT).unwrap_or(i64::MAX);
    let range = i64::try_from(lba)
        .ok()
        .and_then(|b| b.checked_mul(per))
        .and_then(|b| Some((b, b.checked_add(count)?.checked_sub(1)?)));
    let size = st.io.size;
    match range {
        Some((start, end)) if start >= 0 && end <= size => {
            let u = st.unit(w);
            u.blk_start = start;
            u.blk_end = end;
            Ok(start)
        }
        _ => {
            st.sense.error_code = SSD_ERRCODE_CURRENT | SSD_ERRCODE_VALID;
            st.sense.flags = SKEY_ILLEGAL_REQUEST;
            st.sense.add_sense_code = 0x21;
            st.sense.add_sense_code_qual = 0x00;
            st.sense.extra_len = 4;
            Err(Invalid::Range)
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the I/O engine over a discipline of a test softc: units and ccbs with
    // real bufpl headers and a chunk vnode that is never started (the tokens are taken by
    // the start and parked again by hand).

    use alloc::boxed::Box;
    use std::sync::{Once, OnceLock};

    use hal::cpu::intr::IPL_BIO;
    use sysdefs::dev::biovar::BIOC_SDONLINE;

    use super::*;
    use crate::base::task::{TaskqRef, taskq_create};
    use crate::dev::device::{ConfigRow, DriverOps};
    use crate::dev::pv::virtio::test_node;
    use crate::dev::softraidvar::{
        DisciplineKind, IoChunk, SR_MD_RAID1, SR_WUF_FAKE, SrDiscipline, SrXfer,
    };
    use crate::fs::bio::VnodeBufs;
    use crate::fs::buf::B_DONE;

    /// A `softraid*` row (its driver is never called).
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &crate::dev::scsi::scsiconf::SCSIBUS
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// A discipline whose `scsi_rw` does nothing.
    struct TestDis;

    impl SrDiscipline for TestDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// The doubles, `bufpl` and one `srdis` queue for every test.
    fn taskq() -> TaskqRef {
        static INIT: Once = Once::new();
        static TQ: OnceLock<TaskqRef> = OnceLock::new();
        INIT.call_once(|| {
            crate::testutil::install();
            let _ = BUFPL.init(IPL_BIO, 0, "bufpl");
        });
        TQ.get_or_init(|| taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue"))
            .clone()
    }

    /// A redundant volume of `chunks` online chunks (data at block 16, 100 blocks of 512
    /// bytes) with `max_wu` units of `per_wu` ccbs, its resources made.
    fn volume(max_wu: u32, per_wu: u32, chunks: usize) -> SdRef {
        let tq = taskq();
        let sc = test_node(&ROW, "softraid0");
        let kind = DisciplineKind {
            dis: Box::new(TestDis),
            name: "RAID 1",
            r#type: SR_MD_RAID1,
            capabilities: SR_CAP_REDUNDANT,
            max_wu,
        };
        let sd = MArc::new(M_DEVBUF, M_WAITOK, Discipline::new(sc, tq, kind)).expect("memory");
        sd.set_max_ccb_per_wu(per_wu);
        sr_wu_alloc(&sd).expect("units");
        sr_ccb_alloc(&sd).expect("ccbs");
        let vn: &'static VnodeBufs = Box::leak(Box::new(VnodeBufs::new()));
        let mut st = sd.state.lock();
        st.io.data_blkno = 16;
        st.io.size = 100;
        st.io.secsize = 512;
        st.io.chunk_no = u32::try_from(chunks).expect("few");
        st.io.devname[..4].copy_from_slice(b"sd9\0");
        st.io.chunks = Slots::of(
            MArray::new(M_DEVBUF, M_WAITOK, chunks, |i| IoChunk {
                vn: Some(vn),
                dev: i32::try_from(i).expect("few"),
                status: BIOC_SDONLINE,
                coerced_size: 100,
                devname: [b'c'; 32],
            })
            .expect("memory"),
        );
        st.vol_status = BIOC_SVONLINE;
        drop(st);
        sd
    }

    /// A unit taken from the free queue, serving softraid's own transfer of `datalen` bytes
    /// with CDB `cdb`.
    fn unit_with(sd: &Discipline, cdb: &[u8], datalen: usize) -> WuId {
        let w = sr_wu_get(sd).expect("a free unit");
        let mut cmd = crate::dev::scsi::scsi_all::ScsiGeneric::default();
        cmd.opcode = cdb[0];
        cmd.bytes[..cdb.len() - 1].copy_from_slice(&cdb[1..]);
        sd.state.lock().unit(w).xs = WuXs::Own(SrXfer {
            flags: SCSI_DATA_IN,
            cmd,
            cmdlen: cdb.len(),
            data: 0x1000,
            datalen,
            error: 0,
        });
        w
    }

    #[test]
    fn units_and_ccbs_go_out_and_come_back() {
        let sd = volume(2, 2, 1);
        assert_eq!(sd.state.lock().wu_pending, 0, "every unit is free");
        let a = sr_wu_get(&sd).expect("one");
        let b = sr_wu_get(&sd).expect("two");
        assert!(sr_wu_get(&sd).is_none(), "two units only");
        assert_eq!(sd.state.lock().wu_pending, 2);
        let mut st = sd.state.lock();
        let mut taken = std::vec::Vec::new();
        while let Some(c) = sr_ccb_get(&mut st) {
            assert_eq!(st.ccb_mut(c).state, SR_CCB_INPROGRESS);
            taken.push(c);
        }
        assert_eq!(taken.len(), 4, "max_wu * max_ccb_per_wu ccbs");
        for (i, c) in taken.into_iter().enumerate() {
            sr_wu_enqueue_ccb(&sd, &mut st, if i < 2 { a } else { b }, c);
        }
        assert_eq!(st.unit(a).io_count, 2);
        sr_wu_release_ccbs(&mut st, a);
        assert_eq!((st.unit(a).io_count, st.ccb_freeq.len()), (0, 2));
        drop(st);
        sr_wu_put(&sd, a);
        sr_wu_put(&sd, b);
        let st = sd.state.lock();
        assert_eq!(
            (st.wu_pending, st.wu_freeq.len(), st.ccb_freeq.len()),
            (0, 2, 4)
        );
        drop(st);
        sr_free_resources(&sd);
        assert!(!sd.state.lock().wu.is_some() && !sd.state.lock().ccb.is_some());
    }

    #[test]
    fn a_ccb_buffer_is_set_up_as_the_c_sets_it() {
        let sd = volume(1, 2, 2);
        let mut st = sd.state.lock();
        let c = sr_ccb_rw(&sd, &mut st, 1, 40, 1024, CcbData::Addr(0x8000), 0, 0).expect("a ccb");
        let x = st.ccb_mut(c);
        assert_eq!(x.target, 1);
        let CcbBuf::Parked(tok) = &x.buf else {
            panic!("parked");
        };
        let bp = tok.buf();
        assert_eq!(bp.flags(), B_PHYS | B_CALL | B_WRITE);
        assert_eq!(bp.blkno(), 56, "the data area's offset added");
        assert_eq!(
            (bp.bcount(), bp.resid(), bp.data_addr()),
            (1024, 1024, 0x8000)
        );
        assert!(bp.vnode_bufs().is_some());
        let r = sr_ccb_rw(&sd, &mut st, 0, 0, 512, CcbData::None, SCSI_DATA_IN, 0).expect("a ccb");
        let CcbBuf::Parked(tok) = &st.ccb_mut(r).buf else {
            panic!("parked");
        };
        assert!(tok.buf().isset(B_READ) && !tok.buf().isset(B_DONE));
        assert!(sr_ccb_get(&mut st).is_none(), "two ccbs only");
        sr_ccb_put(&mut st, c);
        sr_ccb_put(&mut st, r);
        drop(st);
        sr_free_resources(&sd);
    }

    #[test]
    fn a_unit_overlapping_a_pending_one_is_deferred_at_the_end_of_its_chain() {
        let sd = volume(4, 1, 1);
        let mut st = sd.state.lock();
        let units: std::vec::Vec<WuId> = (0..4).map(|i| WuId(i)).collect();
        for &w in &units {
            st.wu_dequeue(w);
        }
        let span = |st: &mut SdState, w: WuId, a: Daddr, b: Daddr| {
            let u = st.unit(w);
            u.state = SR_WU_INPROGRESS;
            u.blk_start = a;
            u.blk_end = b;
        };
        span(&mut st, units[0], 0, 9);
        st.wu_enqueue(units[0], WuQueue::Pend);
        // Disjoint: not deferred.
        span(&mut st, units[1], 10, 19);
        assert!(!sr_wu_collide(&mut st, units[1]));
        // Overlaps unit 0: its collider.
        span(&mut st, units[2], 5, 12);
        assert!(sr_wu_collide(&mut st, units[2]));
        assert_eq!(st.unit(units[0]).collider, Some(units[2]));
        // Overlaps unit 0 again: behind unit 2, the chain's end.
        span(&mut st, units[3], 9, 9);
        assert!(sr_wu_collide(&mut st, units[3]));
        assert_eq!(st.unit(units[2]).collider, Some(units[3]));
        assert_eq!(st.unit(units[3]).state, SR_WU_DEFERRED);
        assert_eq!(
            st.wu_defq.iter(&st.wu).collect::<std::vec::Vec<_>>(),
            [2, 3]
        );
        assert_eq!(st.collisions, 2);
    }

    #[test]
    fn a_requeued_collider_leaves_the_deferred_queue_when_it_starts() {
        // The C's sr_raid_startwu takes a collider off the deferred queue only when it is
        // SR_WU_DEFERRED: one sr_raid_recreate_wu made SR_WU_REQUEUE went on the pending
        // queue still linked on the deferred one.
        let sd = volume(2, 2, 1);
        let w = sr_wu_get(&sd).expect("a unit");
        let mut st = sd.state.lock();
        let c = sr_ccb_rw(
            &sd,
            &mut st,
            0,
            0,
            512,
            CcbData::Addr(0x4000),
            SCSI_DATA_IN,
            0,
        )
        .expect("a ccb");
        sr_wu_enqueue_ccb(&sd, &mut st, w, c);
        st.unit(w).state = SR_WU_REQUEUE;
        st.wu_enqueue(w, WuQueue::Def);
        let mut starts = Starts::new();
        sr_raid_startwu(&sd, &mut st, w, &mut starts);
        assert!(st.wu_defq.is_empty(), "off the deferred queue");
        assert_eq!(
            st.wu_pendq.iter(&st.wu).collect::<std::vec::Vec<_>>(),
            [w.0]
        );
        assert_eq!(st.unit(w).on(), WuQueue::Pend);
        assert!(!st.unit(w).cb_active, "the collection is over");
        assert!(matches!(st.ccb_mut(c).buf, CcbBuf::InFlight));
        let s = starts.at[0].take().expect("its ccb taken");
        assert!(s.c == c && starts.at[1].is_none() && starts.more.is_none());
        // What biodone gives back, by hand.
        st.ccb_mut(c).buf = CcbBuf::Parked(s.tok);
        st.wu_dequeue(w);
        sr_wu_release_ccbs(&mut st, w);
        drop(st);
        sr_wu_put(&sd, w);
        sr_free_resources(&sd);
    }

    #[test]
    fn a_unit_of_many_ccbs_is_taken_sixteen_at_a_time() {
        let sd = volume(1, 20, 1);
        let w = sr_wu_get(&sd).expect("a unit");
        let mut st = sd.state.lock();
        for i in 0..20 {
            let c = sr_ccb_rw(
                &sd,
                &mut st,
                0,
                i,
                512,
                CcbData::Addr(0x4000),
                SCSI_DATA_IN,
                0,
            )
            .expect("a ccb");
            sr_wu_enqueue_ccb(&sd, &mut st, w, c);
        }
        st.unit(w).state = SR_WU_INPROGRESS;
        let mut starts = Starts::new();
        sr_raid_startwu(&sd, &mut st, w, &mut starts);
        assert!(st.unit(w).cb_active, "four ccbs left");
        let (mw, next) = starts.more.expect("more");
        assert_eq!(mw, w);
        let mut back = std::vec::Vec::new();
        for s in &mut starts.at {
            back.push(s.take().expect("sixteen"));
        }
        sr_collect(&sd, &mut st, w, Some(next), &mut starts);
        assert!(!st.unit(w).cb_active && starts.more.is_none());
        back.extend(starts.at.iter_mut().filter_map(Option::take));
        assert_eq!(back.len(), 20);
        for (i, s) in back.into_iter().enumerate() {
            assert_eq!(s.c, CcbId(i), "in the unit's order");
            st.ccb_mut(s.c).buf = CcbBuf::Parked(s.tok);
        }
        st.wu_dequeue(w);
        sr_wu_release_ccbs(&mut st, w);
        drop(st);
        sr_wu_put(&sd, w);
        sr_free_resources(&sd);
    }

    #[test]
    fn a_transfer_is_validated_as_the_c_validates_it() {
        let sd = volume(1, 1, 1);
        // READ(6) of block 3, READ(10) of block 7, READ(16) of block 9: 2 blocks each.
        let cases: [(&[u8], Result<(Daddr, Daddr), Invalid>); 3] = [
            (&[0x08, 0, 0, 3, 2, 0], Ok((3, 4))),
            (&[0x28, 0, 0, 0, 0, 7, 0, 0, 2, 0], Ok((7, 8))),
            (
                &[0x88, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2, 0, 0],
                Ok((9, 10)),
            ),
        ];
        for (cdb, want) in cases {
            let w = unit_with(&sd, cdb, 1024);
            let mut st = sd.state.lock();
            let got = sr_validate_io(&sd, &mut st, w, "test").map(|b| {
                let u = st.unit(w);
                assert_eq!(b, u.blk_start);
                (u.blk_start, u.blk_end)
            });
            st.unit(w).xs = WuXs::None;
            drop(st);
            assert_eq!(got, want, "cdb {cdb:02x?}");
            sr_wu_put(&sd, w);
        }
        let devname = {
            let mut d = [0u8; 32];
            d[..3].copy_from_slice(b"sd9");
            d
        };
        let bad: [(&[u8], usize, Invalid); 5] = [
            (
                &[0x08, 0, 0, 3, 2, 0],
                0,
                Invalid::BlockCount {
                    func: "test",
                    devname,
                },
            ),
            (
                &[0xa8, 0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0],
                1024,
                Invalid::Cmdlen {
                    func: "test",
                    devname,
                },
            ),
            // Block 100 is the C's last allowed end (ssd_size); 101 is past it.
            (&[0x28, 0, 0, 0, 0, 100, 0, 0, 2, 0], 1024, Invalid::Range),
            // An LBA past 2^63 (a negative daddr_t in the C, which let it through).
            (
                &[
                    0x88, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0,
                ],
                512,
                Invalid::Range,
            ),
            (
                &[
                    0x88, 0, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0,
                ],
                1024,
                Invalid::Range,
            ),
        ];
        for (cdb, datalen, want) in bad {
            let w = unit_with(&sd, cdb, datalen);
            let mut st = sd.state.lock();
            st.sense = Default::default();
            let got = sr_validate_io(&sd, &mut st, w, "test");
            assert_eq!(got, Err(want), "cdb {cdb:02x?}");
            if want == Invalid::Range {
                assert_eq!(st.sense.flags, SKEY_ILLEGAL_REQUEST);
                assert_eq!((st.sense.add_sense_code, st.sense.extra_len), (0x21, 4));
            }
            st.unit(w).xs = WuXs::None;
            drop(st);
            sr_wu_put(&sd, w);
        }
        // The last allowed end is ssd_size itself, as the C's `>` test.
        let w = unit_with(&sd, &[0x28, 0, 0, 0, 0, 99, 0, 0, 2, 0], 1024);
        let mut st = sd.state.lock();
        assert_eq!(sr_validate_io(&sd, &mut st, w, "test"), Ok(99));
        st.vol_status = BIOC_SVOFFLINE;
        assert_eq!(
            sr_validate_io(&sd, &mut st, w, "test"),
            Err(Invalid::Offline)
        );
        st.unit(w).xs = WuXs::None;
        drop(st);
        sr_wu_put(&sd, w);
    }

    #[test]
    fn a_failed_chunk_takes_the_volume_offline_and_asks_for_a_save() {
        let sd = volume(1, 1, 2);
        let mut st = sd.state.lock();
        sr_set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
        assert_eq!(st.io.status(1), BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVOFFLINE);
        assert!(st.must_flush && st.take_kicks().meta_save);
        // Another failed I/O on the same chunk: nothing.
        st.must_flush = false;
        sr_set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
        assert!(!st.must_flush && !st.take_kicks().any());
    }

    #[test]
    #[should_panic(expected = "invalid chunk state transition 1 -> 0")]
    fn an_offline_chunk_does_not_come_back_online_here() {
        let sd = volume(1, 1, 2);
        let mut st = sd.state.lock();
        sr_set_chunk_state(&sd, &mut st, 0, BIOC_SDOFFLINE);
        st.vol_status = BIOC_SVONLINE;
        sr_set_chunk_state(&sd, &mut st, 0, BIOC_SDONLINE);
    }

    #[test]
    fn test_unit_ready_reports_an_offline_or_invalid_volume_in_the_sense() {
        let sd = volume(1, 1, 1);
        let w = WuId(0);
        assert_eq!(sr_raid_tur(&sd, w), Ok(()));
        sd.state.lock().vol_status = BIOC_SVOFFLINE;
        assert_eq!(sr_raid_tur(&sd, w), Err(Errno::EIO));
        let s = sd.state.lock().sense;
        assert_eq!(
            (s.error_code, s.flags),
            (SSD_ERRCODE_CURRENT, SKEY_NOT_READY)
        );
        assert_eq!(
            (s.add_sense_code, s.add_sense_code_qual, s.extra_len),
            (0x04, 0x11, 4)
        );
        sd.state.lock().vol_status = BIOC_SVINVALID;
        assert_eq!(sr_raid_tur(&sd, w), Err(Errno::EIO));
        let s = sd.state.lock().sense;
        assert_eq!(
            (s.flags, s.add_sense_code, s.add_sense_code_qual),
            (SKEY_HARDWARE_ERROR, 0x05, 0)
        );
    }

    #[test]
    fn a_sync_returns_at_once_when_no_other_unit_is_out() {
        let sd = volume(2, 1, 1);
        assert_eq!(sr_raid_sync(&sd, None), Ok(()), "a fake unit: none out");
        let w = sr_wu_get(&sd).expect("a unit");
        assert_eq!(sr_raid_sync(&sd, Some(w)), Ok(()), "the caller's own unit");
        assert!(!sd.state.lock().sync);
        sr_wu_put(&sd, w);
        let _ = SR_WUF_FAKE;
    }
}
/* </TESTS> */

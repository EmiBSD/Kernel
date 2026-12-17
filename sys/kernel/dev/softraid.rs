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
//! default functions, the volume's metadata and the SCSI front its scsibus calls
//! ([`SrAdapter`], each volume's pool of units [`SrIo`]) (N7.7f part B). The disciplines
//! (`softraid_raid0`, `softraid_raid1`, `softraid_concat`, ...) build each unit's ccbs; the
//! ioctls, the assembly, the hot spares and the rebuild follow in this file.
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
//! - Metadata read from a chunk (B2) is refused, not trusted: an optional item whose
//!   checksum is wrong or an old item of an unknown type prints the C's panic text as a line
//!   and fails the read (the C panics, softraid.c:844, :862, :892; the user's answer F2,
//!   2026-12-17); an item shorter than its header (the C copies its checksum past the item,
//!   :882-887), an item or a chunk table past the 32 KB area, or a chunk entry outside the
//!   table (`sr_meta_read`'s `cp`, the C reads the area past `ssd_chunk_no`) fails it with
//!   no line. A failed read is the caller's `"one of the chunks has corrupt metadata;
//!   aborting assembly"`. Optional items that do not fit the area fail [`sr_meta_save`]
//!   (the C writes past its scratch area). `docs/OPENBSD_BUGS.md` has a row each.
//! - A missing chunk (`NODEV`) keeps its place in the device list as its chunk id
//!   ([`sr_meta_probe`], LZ's deviation): the C leaves it 0, so the sort of
//!   `sr_meta_attach` moves it behind chunk 0 and `sr_meta_read` gives every later chunk the
//!   next one's metadata.
//! - Kept as the C, for the user (`docs/OPENBSD_BUGS.md`): [`sr_meta_opt_handler`] panics on
//!   an optional item of a type no discipline takes (`"unknown optional metadata type"`), and
//!   [`sr_meta_native_attach`] panics (`"src_dev_mm == NODEV"`) when a degraded volume's
//!   chunks disagree on their on-disk version.
//! - `sr_meta_getdevname` answers an empty name when the major has no block device name
//!   (the C leaves its caller's uninitialised buffer as it was).
//! - [`sr_validate_stripsize`] refuses a strip size of 0, which the C's loop looks for a
//!   set bit in for ever (LZ's deviation, kept; `docs/OPENBSD_BUGS.md`).
//! - [`sr_ccb_free`] takes the ccb array out of the volume's state, so a later
//!   [`sr_ccb_alloc`] can make it again (the C leaves `sd_ccb` pointing at the freed array,
//!   which its `sr_ccb_alloc` refuses; no path of the C allocates twice).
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
//!   too). Each unit is taken off the queue in its callback's section of the state's lock,
//!   which the discipline's `scsi_wu_done` runs in and gives back (or up, to restart the
//!   unit): one section per unit, the C's `splbio` of the callback (where the C's task
//!   queue takes its mutex per unit, this one takes it once per batch), and one more when
//!   the queue is found empty. The tasks the C adds at `splbio` (the done task, `sd_meta_save_task`,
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
//! - The metadata (B2): `sd_meta`, `sd_meta_opt` and the chunks are the discipline's
//!   [`SdMeta`] behind its rwlock, which the metadata functions take as `&mut SdMeta` (the
//!   caller's write guard; lock order `lock`, `meta`, `state`); an area on disk is a byte
//!   array read and written only through the bounded views of `softraidvar`
//!   ([`SrMetaArea`], [`SrMetaAreaMut`]), every offset checked. The chunk list
//!   (`sv_chunk_list`) and its array (`sv_chunks`) are one `Vec`, put in chunk id order by a
//!   stable sort (the C's insertion after the last smaller id). `sd_meta_type` and the
//!   foreign-metadata branches are gone: softraid has one format (`smd[]`'s one real entry),
//!   and every discipline that reaches these functions is native (`createraid` refuses
//!   `SR_META_F_INVALID`; hot spares and the boot probe set it). The reads and writes of an
//!   area go through `smd_read`/`smd_write` as a closure ([`SrMetaIo`]); `sr_meta_rw` and
//!   the native read and write take softraid's node, the only part of the discipline they
//!   use. `sr_rw` keeps physio's shape: a `bufpl` header of its own, its token sent down
//!   `VOP_STRATEGY` and taken back by `biowait`, a bounce array of at most `MAXPHYS`.
//! - A chunk's status lives in the I/O state while the volume runs ([`IoChunk::status`]):
//!   [`sr_meta_save_with`] takes it from there before it builds the area, and a chunk whose
//!   write fails is marked offline in both.
//! - [`sr_meta_opt_load`] adds nothing unless every item loads (the C pushes each before it
//!   checks it, then panics); `sr_uuid_format` returns the 37 bytes by value.
//! - The SCSI front (B3): `sr_switch` with `saa_adapter_softc` is [`SrAdapter`], the value
//!   the scsibus holds (the softc and its node, counted), and `scsi_iopool_init(&sd_iopool,
//!   sd, sr_wu_get, sr_wu_put)` is [`SrIo`], a source that holds the volume
//!   ([`sr_iopool_init`]). The volume holds its pool in a slot that `sr_discipline_free`
//!   takes ([`Discipline::take_iopool`]), which breaks that cycle; [`sr_scsi_probe`] gives
//!   the link a counted handle of it, as the C's `link->pool = &sd->sd_iopool`.
//!   [`sr_scsi_cmd`] puts the transfer in its unit (`WuXs::Scsi`) for the discipline and the
//!   emulated commands, and takes it back out to complete it: a unit never holds a
//!   transfer the midlayer already has back. A transfer without its unit (`xs->io`, which
//!   the midlayer always sets for an adapter with pools) is a `panic(9)` instead of the C's
//!   `NULL` dereference.
//! - Cost against the C, per command: a read or a write takes the state's lock once to set
//!   its unit up (the C's one `splbio` of `sr_wu_init`; the deleted test reads the flag in
//!   that same section), then what the discipline's `scsi_rw` takes. An emulated command
//!   (TEST UNIT READY, INQUIRY, READ CAPACITY, REQUEST SENSE, START STOP, SYNCHRONIZE
//!   CACHE) takes it twice more, in its function and to take the transfer and the sense
//!   back, where the C reads both at no `spl`: those are a few per open of the volume, not
//!   its I/O, so they stay so (N12's row, with the other softraid items). A unit's put
//!   ([`SrIo`]'s `io_put`) is one section where the C raises `splbio` per ccb and takes
//!   `sd_wu_mtx` once more. A unit taken by a discipline itself ([`sr_scsi_wu_get`]: RAID
//!   5 and 6's read-modify-write, the rebuilds) counts the pool's handle in and out (two
//!   atomics and the slot's two), no lock.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use core::{mem, ptr, slice};

use hal::ds::owned::{OwnedList, SecondaryRef};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PR_WAITOK};
use hal::random::arc4random_buf;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{PRIBIO, curproc_word, wakeup};
use hal::user::{AbiBytes, bytes_of, zeroed};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Daddr, Dev, major};
use sysdefs::dev::biovar::{
    BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SVINVALID, BIOC_SVOFFLINE, BIOC_SVONLINE,
};
use sysdefs::dev::disklabel::{
    Disklabel, FS_RAID, diskpart, diskunit, dl_getpsize, dl_partnum2name, dl_sectoblk,
};
use sysdefs::dev::dkio::DIOCGDINFO;
use sysdefs::dev::softraidvar::{
    MD5_DIGEST_LENGTH, SR_DATA_OFFSET, SR_MAGIC, SR_META_DIRTY, SR_META_F_INVALID,
    SR_META_F_NATIVE, SR_META_OFFSET, SR_META_V3_DATA_OFFSET, SR_META_VERSION, SR_OLD_META_OPT_MD5,
    SR_OLD_META_OPT_OFFSET, SR_OPT_BOOT, SrMetaOptHdr, SrMetadata, SrUuid,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};

use crate::assert::{kassert, kpanic};
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::base::task::{SYSTQ, task_add};
use crate::crypto::md5::Md5Ctx;
use crate::dev::bio::bio_error;
use crate::dev::device::DevRef;
use crate::dev::disk::findblkname;
use crate::dev::scsi::scsi_all::{
    INQUIRY, REQUEST_SENSE, SI_EVPD, SID_CmdQue, SID_SCSI2_ALEN, SID_SCSI2_RESPONSE,
    SKEY_HARDWARE_ERROR, SKEY_ILLEGAL_REQUEST, SKEY_NOT_READY, SSD_ERRCODE_CURRENT,
    SSD_ERRCODE_VALID, START_STOP, ScsiInquiry, ScsiInquiryData, ScsiReadCapData,
    ScsiReadCapData16, T_DIRECT, TEST_UNIT_READY,
};
use crate::dev::scsi::scsi_base::{
    scsi_copy_internal_data, scsi_done, scsi_io_get, scsi_io_put, scsi_iopool_init,
};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_16, READ_CAPACITY, READ_CAPACITY_16, READ_COMMAND, SYNCHRONIZE_CACHE, ScsiRw,
    ScsiRw10, ScsiRw16, WRITE_10, WRITE_16, WRITE_COMMAND,
};
use crate::dev::scsi::scsiconf::{
    _3btol, _4btol, _8btol, _lto4b, _lto8b, IoSource, SCSI_DATA_IN, SCSI_REV_2, ScsiAdapter,
    ScsiIo, ScsiLink, ScsiXfer, XS_DRIVER_STUFFUP, XS_NOERROR, XS_SENSE, XsBox,
};
use crate::dev::softraidvar::{
    Ccb, CcbBuf, CcbData, CcbId, CcbOpaque, Chunk, Discipline, IdxQueue, Kicks, Printed,
    SR_CAP_REDUNDANT, SR_CCB_FAILED, SR_CCB_FREE, SR_CCB_INPROGRESS, SR_CCB_OK, SR_MAX_LD,
    SR_MAX_STATES, SR_META_AREA, SR_WU_CONSTRUCT, SR_WU_DEFERRED, SR_WU_FREE, SR_WU_INPROGRESS,
    SR_WU_REQUEUE, SR_WU_RESTART, SR_WUF_DISCIPLINE, SR_WUF_REBUILD, SR_WUF_REBUILDIOCOMP,
    SR_WUF_WAKEUP, ScState, SdMeta, SdRef, SdState, Slots, SrMetaArea, SrMetaAreaMut, SrMetaError,
    SrMetaOpt, SrSoftc, Workunit, WuId, WuQueue, WuXs,
};
use crate::fs::bio::{CACHE, NODEV, biowait};
use crate::fs::buf::{
    B_CALL, B_ERROR, B_PHYS, B_READ, B_WRITE, BUFPL, Buf, BufRef, ByBufhead, Iodone, MAXPHYS,
};
use crate::fs::subr::{bdevvp, vput};
use crate::fs::vnode::Vnode;
use crate::fs::vops::{Cred, IoBuf, vop_ioctl, vop_open, vop_strategy};
use crate::proc::{ProcGlue, Thread};

/// `DEV_BSHIFT`.
pub const DEV_BSHIFT: u32 = 9;

/// `DEV_BSIZE`.
pub const DEV_BSIZE: i64 = 1 << DEV_BSHIFT;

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

/// `sr_switch` with `saa_adapter_softc`: softraid's SCSI adapter, the value its scsibus
/// holds. It reaches the volumes through the softc's target table, and names the node for
/// the messages (`DEVNAME(sc)`).
pub struct SrAdapter {
    /// `sc`.
    sc: MArc<SrSoftc>,
    /// `sc->sc_dev`.
    dev: DevRef,
}

impl SrAdapter {
    /// The adapter of softraid `dev`, whose softc is `sc` (`saa.saa_adapter_softc = sc`).
    pub fn new(dev: DevRef, sc: MArc<SrSoftc>) -> Self {
        Self { sc, dev }
    }
}

/// `sr_wu_get`/`sr_wu_put` with their cookie `sd`: a volume's io pool's source, a unit
/// being the opening. It holds the volume, which holds the pool:
/// [`Discipline::take_iopool`] at `sr_discipline_free` breaks the cycle.
pub struct SrIo(SdRef);

/// Element `i` of a discipline's array; `panic(9)` past its end (a unit or ccb index is
/// always one of the discipline's).
fn at<'a, T>(a: &'a mut [T], i: usize, what: &str) -> &'a mut T {
    let n = a.len();
    match a.get_mut(i) {
        Some(e) => e,
        None => kpanic(format_args!("softraid: {what} {i} past the {n} there are")),
    }
}

/// What reads or writes one chunk's metadata area at `SR_META_OFFSET` (the C's
/// `smd_read`/`smd_write` of its one metadata driver: [`sr_meta_native_read`],
/// [`sr_meta_native_write`]).
pub type SrMetaIo<'a> = &'a mut dyn FnMut(Dev, &mut [u8]) -> Result<(), Errno>;

/// `sr_meta_attach`: the chunks' native metadata attached ([`sr_meta_native_attach`]), then
/// the chunks put in the order of their chunk ids. The in-memory metadata is the
/// discipline's own ([`SdMeta`]), so the C's allocations of it (and their failure,
/// `"could not allocate memory for metadata"`) are gone.
///
/// # Errors
///
/// `EIO` when the chunks' metadata cannot be attached (the error is in the softc's status).
pub fn sr_meta_attach<G: ProcGlue>(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    force: bool,
) -> Result<(), Errno> {
    // attach metadata
    sr_meta_native_attach::<G>(sc, ss, m, force)?;

    // Force chunks into correct order now that metadata is attached: the C inserts each chunk
    // after the last one whose id is not greater, which is a stable sort by chunk id.
    m.chunks.sort_by_key(|c| c.meta.scmi().scm_chunk_id);
    Ok(())
}

/// `sr_meta_probe`: the `dt` devices opened as the volume's chunks, in the user's order
/// (`NODEV`: an offline chunk), and the metadata format they share, `SR_META_F_NATIVE`, or
/// `SR_META_F_INVALID`. The chunks made so far stay in `m.chunks` for the caller's unwind
/// (the C's list), each opened one with its vnode.
pub fn sr_meta_probe<G: ProcGlue>(ss: &mut ScState, m: &mut SdMeta, dt: &[Dev]) -> i32 {
    if dt.is_empty() {
        return SR_META_F_INVALID;
    }

    let mut prevf = SR_META_F_INVALID;
    for (d, &dev) in dt.iter().enumerate() {
        // keep disks in user supplied order
        let mut ch = Chunk::new(dev);
        if dev == NODEV {
            ch.meta.scm_status = BIOC_SDOFFLINE as u32;
            // A missing chunk keeps its place as its chunk id (LZ's deviation): the C leaves
            // it 0, so sr_meta_attach's sort moves it behind chunk 0 and sr_meta_read gives
            // every later chunk the next one's metadata (docs/OPENBSD_BUGS.md).
            ch.meta.scmi_mut().scm_chunk_id = d as u32;
            m.chunks.push(ch);
            continue;
        }
        m.chunks.push(ch);
        let i = m.chunks.len() - 1;

        let devname = sr_meta_getdevname(dev);
        let Ok(Some(vn)) = bdevvp::<G>(dev) else {
            sr_error(ss, format_args!("sr_meta_probe: cannot allocate vnode"));
            return SR_META_F_INVALID;
        };

        // XXX leaving dev open for now; move this to attach and figure out the open/close
        // dance for unwind.
        let found = G::with_curproc(|p| {
            // Every caller runs in a thread (an ioctl, the boot assembly's).
            let Some(p) = p else {
                vput(vn);
                return None;
            };
            if vop_open(vn, FREAD | FWRITE, Cred::NOCRED, p).is_err() {
                vput(vn);
                return None;
            }
            let ch = &mut m.chunks[i];
            strlcpy(&mut ch.devname, &devname);
            ch.vn = Some(&vn.bufs);

            // determine if this is a device we understand
            Some(sr_meta_native_probe(ch, vn, p))
        });
        let Some(found) = found else {
            return SR_META_F_INVALID;
        };
        if found == SR_META_F_INVALID {
            return SR_META_F_INVALID;
        }
        if prevf == SR_META_F_INVALID {
            prevf = found;
        }
        if prevf != found {
            return SR_META_F_INVALID;
        }
    }
    prevf
}

/// `sr_meta_getdevname`: the name of disk partition `dev` (`sd0a`), NUL-terminated; empty
/// when its major has no block device name (the C leaves the caller's buffer as it was).
pub fn sr_meta_getdevname(dev: Dev) -> [u8; 32] {
    let mut buf = [0u8; 32];
    let Some(name) = findblkname(major(dev) as i32) else {
        return buf;
    };
    let n = snprintf(&mut buf, format_args!("{}{}", Str(name), diskunit(dev)));
    // `%c` of `DL_PARTNUM2NAME(part)`: -1 (a 0xff byte) past the label's partitions.
    let part = dl_partnum2name(diskpart(dev) as usize).unwrap_or(0xff);
    if n + 1 < buf.len() {
        buf[n] = part;
    }
    buf
}

/// `sr_rw`: reads (`B_READ`) or writes (`B_WRITE`) `buf` at block `blkno` of `dev`, at most
/// `MAXPHYS` at a time through a bounce buffer, with a buffer header of its own (the C's
/// `struct buf` on the stack: a `bufpl` item, physio's shape) waited for as `biowait`.
///
/// # Errors
///
/// `EIO` when `dev` has no vnode or a transfer fails (both printed).
pub fn sr_rw<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    buf: &mut [u8],
    mut blkno: Daddr,
    flags: i64,
) -> Result<(), Errno> {
    let dma_bufsize = buf.len().min(MAXPHYS);
    let Some(mut dma_buf) = MArray::new(M_DEVBUF, M_WAITOK, dma_bufsize, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };

    let Ok(Some(vp)) = bdevvp::<G>(dev) else {
        printf(format_args!(
            "{}: sr_rw: failed to allocate vnode\n",
            sc.xname()
        ));
        return Err(Errno::EIO);
    };

    let mut own: OwnedList<ByBufhead> = OwnedList::new();
    let Some(b) = BUFPL.get(PR_WAITOK, Buf::new) else {
        kpanic(format_args!("sr_rw: pool_get"));
    };
    own.push(b);
    let mut r = SecondaryRef::new();
    r.set(own.last());
    let mut tok = BufRef::acquire(&mut CACHE.lock(), r);

    let mut rv = Ok(());
    for piece in buf.chunks_mut(MAXPHYS) {
        let bufsize = piece.len();
        if flags == B_WRITE {
            dma_buf[..bufsize].copy_from_slice(piece);
        }

        // bzero(&b): every member the transfer reads is set afresh (the previous one is
        // done: biowait).
        let bp = tok.buf();
        bp.set_flags(flags | B_PHYS);
        bp.set_proc_addr(curproc_word());
        bp.set_dev(dev);
        bp.set_error(None);
        bp.set_blkno(blkno);
        bp.set_data_addr(dma_buf.as_ptr().addr());
        bp.set_bcount(bufsize as i64);
        bp.set_bufsize(bufsize as i64);
        bp.set_resid(bufsize);
        bp.set_vp_unheld(Some(&vp.bufs));
        if !bp.isset(B_READ) {
            vp.bufs.numoutput_inc();
        }

        let Some(anchor) = tok.counted() else {
            kpanic(format_args!("sr_rw: a driver's buffer"));
        };
        let _ = vop_strategy(vp, IoBuf::Token(tok));
        let (t, _) = biowait(anchor);
        tok = t;

        let bp = tok.buf();
        if bp.isset(B_ERROR) {
            printf(format_args!(
                "{}: I/O error {} on dev {:#x} at block {}\n",
                sc.xname(),
                bp.error().map_or(0, |e| e as i32),
                dev,
                bp.blkno() as u64
            ));
            rv = Err(Errno::EIO);
            break;
        }

        if flags == B_READ {
            piece.copy_from_slice(&dma_buf[..bufsize]);
        }
        blkno += bufsize.div_ceil(DEV_BSIZE as usize) as Daddr;
    }

    // done: the header back to the pool, the vnode released.
    tok.buf().set_vp_unheld(None);
    let Some(r) = tok.into_counted(&mut CACHE.lock()) else {
        kpanic(format_args!("sr_rw: a driver's buffer"));
    };
    drop(own.take(r));
    vput(vp);
    rv
}

/// `sr_meta_rw`: reads or writes the metadata area `md` (its first `SR_META_SIZE *
/// DEV_BSIZE` bytes) at `SR_META_OFFSET` of `dev`.
///
/// # Errors
///
/// `EIO`: `md` is shorter than an area (`"invalid metadata pointer"`, the C's `NULL`), or
/// [`sr_rw`]'s error.
pub fn sr_meta_rw<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    md: &mut [u8],
    flags: i64,
) -> Result<(), Errno> {
    let Some(area) = md.get_mut(..SR_META_AREA) else {
        printf(format_args!(
            "{}: sr_meta_rw: invalid metadata pointer\n",
            sc.xname()
        ));
        return Err(Errno::EIO);
    };
    sr_rw::<G>(sc, dev, area, SR_META_OFFSET, flags)
}

/// `sr_meta_clear`: zeroes the metadata on every chunk (a chunk whose write fails keeps its
/// own), and the volume's in memory. The C's `"cannot clear foreign metadata"` cannot
/// happen: softraid has one metadata format.
///
/// # Errors
///
/// `ENOMEM` when the zeroed area cannot be had (never, `M_WAITOK`); the C answers 0.
pub fn sr_meta_clear<G: ProcGlue>(sc: &DevRef, m: &mut SdMeta) -> Result<(), Errno> {
    let Some(mut zero) = MArray::new(M_DEVBUF, M_WAITOK, SR_META_AREA, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    for ch in &mut m.chunks {
        if sr_meta_native_write::<G>(sc, ch.dev, &mut zero).is_err() {
            // XXX mark disk offline
            continue;
        }
        ch.meta = zeroed();
    }
    m.md = zeroed();
    Ok(())
}

/// `sr_meta_init`: a new volume's metadata (`level`, `no_chunk` chunks, a fresh uuid) and
/// its chunks' (in list order, all online), the chunks coerced to the smallest, the sector
/// size the largest of the chunks' and `DEV_BSIZE`.
pub fn sr_meta_init(m: &mut SdMeta, level: u32, no_chunk: u32) {
    let mut max_chunk_sz: u64 = 0;
    let mut min_chunk_sz: u64 = 0;
    let mut secsize = DEV_BSIZE as u32;

    // Initialise volume metadata.
    let vol_flags = m.meta_flags;
    let sm = &mut m.md;
    {
        let i = sm.ssdi_mut();
        i.ssd_magic = SR_MAGIC;
        i.ssd_version = SR_META_VERSION;
        i.ssd_vol_flags = vol_flags;
        i.ssd_volid = 0;
        i.ssd_chunk_no = no_chunk;
        i.ssd_level = level;
        sr_uuid_generate(&mut i.ssd_uuid);
    }
    sm.ssd_data_blkno = SR_DATA_OFFSET as u32;
    sm.ssd_ondisk = 0;
    let uuid = sm.ssdi().ssd_uuid;

    // Initialise chunk metadata and get min/max chunk sizes & secsize.
    for (cid, chunk) in m.chunks.iter_mut().enumerate() {
        let Chunk {
            meta: scm,
            devname,
            size,
            secsize: src_secsize,
            ..
        } = chunk;
        {
            let i = scm.scmi_mut();
            i.scm_size = *size;
            i.scm_chunk_id = cid as u32;
            i.scm_volid = 0;
            strlcpy(&mut i.scm_devname, devname.as_slice());
            i.scm_uuid = uuid;
        }
        scm.scm_status = BIOC_SDONLINE as u32;
        // The C checksums `sizeof(scm_checksum)` bytes from the chunk metadata's start (not
        // its invariant part): kept, it is the on-disk format.
        let sum = sr_checksum(&scm.as_bytes()[..MD5_DIGEST_LENGTH]);
        scm.scm_checksum = sum;

        let sz = scm.scmi().scm_size as u64;
        if min_chunk_sz == 0 {
            min_chunk_sz = sz;
        }
        if *src_secsize > secsize {
            secsize = *src_secsize;
        }
        min_chunk_sz = min_chunk_sz.min(sz);
        max_chunk_sz = max_chunk_sz.max(sz);
    }

    m.md.ssdi_mut().ssd_secsize = secsize;

    // Equalize chunk sizes.
    for chunk in &mut m.chunks {
        chunk.meta.scmi_mut().scm_coerced_size = min_chunk_sz as i64;
    }

    m.chunk_minsz = min_chunk_sz as i64;
    m.chunk_maxsz = max_chunk_sz as i64;
}

/// `sr_meta_init_complete`: the volume's SCSI identity: vendor `OPENBSD`, product
/// `SR <discipline>`, revision the metadata version.
pub fn sr_meta_init_complete(sd: &Discipline, m: &mut SdMeta) {
    let i = m.md.ssdi_mut();
    i.ssd_vendor = [0; 8];
    strlcpy(&mut i.ssd_vendor, b"OPENBSD");
    i.ssd_product = [0; 16];
    let _ = snprintf(&mut i.ssd_product, format_args!("SR {}", sd.name()));
    let version = i.ssd_version;
    i.ssd_revision = [0; 4];
    let _ = snprintf(&mut i.ssd_revision, format_args!("{version:03}"));
}

/// `sr_meta_opt_handler`: the optional item `om` no discipline took; only `SR_OPT_BOOT` is
/// known, anything else is `panic(9)` (kept as the C, docs/OPENBSD_BUGS.md).
pub fn sr_meta_opt_handler(om: &[u8]) {
    let som_type = pod::view::<SrMetaOptHdr>(om, 0).map(|h| h.som_type);
    if som_type != Some(SR_OPT_BOOT) {
        kpanic(format_args!("unknown optional metadata type"));
    }
}

/// `sr_meta_save_callback`: the discipline's `sd_meta_save_task` (asked for by a chunk's
/// failure, `sr_set_chunk_state`): the metadata saved dirty, the flush request cleared.
fn sr_meta_save_callback<G: ProcGlue>(owner: &AnyArc) {
    let Some(sd) = owner.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_meta_save_callback: not a discipline"));
    };
    if sr_meta_save::<G>(&sd, &mut sd.meta.write(), SR_META_DIRTY).is_err() {
        printf(format_args!("{}: save metadata failed\n", sd.sc().xname()));
    }
    sd.state.lock().must_flush = false;
}

/// `sr_meta_save`: the volume's metadata written with `flags` to every chunk that is not
/// offline ([`sr_meta_save_with`] over [`sr_meta_native_write`]). The caller holds the
/// metadata's lock (`m` is its write guard's).
///
/// # Errors
///
/// `EIO`: no scratch area (printed), or the metadata does not fit one.
pub fn sr_meta_save<G: ProcGlue>(sd: &SdRef, m: &mut SdMeta, flags: u32) -> Result<(), Errno> {
    let sc = sd.sc();
    sr_meta_save_with(sd, m, flags, &mut |dev, area| {
        sr_meta_native_write::<G>(sc, dev, area)
    })
}

/// [`sr_meta_save`] through `smd_write`: the on-disk version bumped, the area built (the
/// header, the chunk table, the optional items with their checksums made) and written to
/// each chunk that is not offline with its chunk id and checksum; a chunk whose write fails
/// is marked offline and the save restarts. Then the discipline synced (a fake unit). The
/// chunks' states are taken from the I/O state first, their home while the volume runs.
///
/// # Errors
///
/// `EIO`: no scratch area (printed), or the metadata does not fit one (the C writes past
/// its scratch area, docs/OPENBSD_BUGS.md).
pub fn sr_meta_save_with(
    sd: &SdRef,
    m: &mut SdMeta,
    flags: u32,
    smd_write: SrMetaIo<'_>,
) -> Result<(), Errno> {
    {
        let st = sd.state.lock();
        for (ch, io) in m.chunks.iter_mut().zip(st.io.chunks.iter()) {
            ch.meta.scm_status = io.status as u32;
        }
    }

    // meta scratchpad
    let Some(mut area) = MArray::new(M_DEVBUF, M_NOWAIT, SR_META_AREA, |_| 0u8) else {
        printf(format_args!(
            "{}: could not allocate metadata scratch area\n",
            sd.sc().xname()
        ));
        return Err(Errno::EIO);
    };
    let chunk_no = (m.md.ssdi().ssd_chunk_no as usize).min(m.chunks.len());

    // from here on out metadata is updated
    'restart: loop {
        m.md.ssd_ondisk = m.md.ssd_ondisk.wrapping_add(1);
        m.md.ssd_meta_flags = flags;
        sr_meta_save_area(m, &mut area).map_err(|_| Errno::EIO)?;

        for i in 0..chunk_no {
            // skip disks that are offline
            if m.chunks[i].meta.scm_status == BIOC_SDOFFLINE as u32 {
                continue;
            }

            // calculate metadata checksum for correct chunk
            sr_meta_seal(&mut area, i).map_err(|_| Errno::EIO)?;

            // translate and write to disk
            if smd_write(m.chunks[i].dev, &mut area).is_err() {
                printf(format_args!(
                    "{}: could not write metadata to {}\n",
                    sd.sc().xname(),
                    Str(&m.chunks[i].devname)
                ));
                // restart the meta write
                m.chunks[i].meta.scm_status = BIOC_SDOFFLINE as u32;
                if let Some(io) = sd.state.lock().io.chunks.get_mut(i) {
                    io.status = BIOC_SDOFFLINE;
                }
                // XXX recalculate volume status
                continue 'restart;
            }
        }
        break;
    }
    drop(area);

    // Every discipline has a sync (the core's by default): a fake unit's, not counted.
    let _ = sd.dis.scsi_sync(sd, None);
    Ok(())
}

/// The area `sr_meta_save` writes: `m`'s header, its first `ssd_chunk_no` chunks'
/// metadata (a chunk the volume does not have is left as it was), and its optional items in
/// list order, each with its checksum made (in `m` too, as the C).
pub fn sr_meta_save_area(m: &mut SdMeta, area: &mut [u8]) -> Result<(), SrMetaError> {
    let chunk_no = m.md.ssdi().ssd_chunk_no as usize;
    let mut a = SrMetaAreaMut::new(area)?;
    *a.header_mut()? = m.md;

    // Chunk metadata.
    for (i, ch) in m.chunks.iter().enumerate().take(chunk_no) {
        *a.chunk_at_mut(i)? = ch.meta;
    }

    // Optional metadata.
    let opt = a.opt_area_mut()?;
    let mut off = 0usize;
    for om in &mut m.opt {
        let len = sr_meta_opt_seal(om)?;
        let end = off.checked_add(len).ok_or(SrMetaError::OptPastEnd)?;
        let Some(dst) = opt.get_mut(off..end) else {
            return Err(SrMetaError::OptPastEnd);
        };
        dst.copy_from_slice(&om[..len]);
        off = end;
    }
    Ok(())
}

/// An optional item's checksum made over its `som_length` bytes, the checksum field zeroed
/// first; its length answered.
fn sr_meta_opt_seal(om: &mut [u8]) -> Result<usize, SrMetaError> {
    let Some(hdr) = pod::view_mut::<SrMetaOptHdr>(om, 0) else {
        return Err(SrMetaError::OptPastEnd);
    };
    let len = hdr.som_length as usize;
    hdr.som_checksum = [0; MD5_DIGEST_LENGTH];
    let Some(item) = om.get(..len) else {
        return Err(SrMetaError::OptPastEnd);
    };
    let sum = sr_checksum(item);
    if let Some(hdr) = pod::view_mut::<SrMetaOptHdr>(om, 0) {
        hdr.som_checksum = sum;
    }
    Ok(len)
}

/// The area's header made chunk `i`'s: its chunk id, then the checksum of its invariant
/// part.
fn sr_meta_seal(area: &mut [u8], i: usize) -> Result<(), SrMetaError> {
    let Some(hdr) = pod::view_mut::<SrMetadata>(area, 0) else {
        return Err(SrMetaError::Short);
    };
    hdr.ssdi_mut().ssd_chunk_id = i as u32;
    let sum = sr_checksum(hdr.ssdi().as_bytes());
    hdr.ssd_checksum = sum;
    Ok(())
}

/// `sr_meta_read`: [`sr_meta_read_with`] over [`sr_meta_native_read`].
pub fn sr_meta_read<G: ProcGlue>(sc: &DevRef, ss: &mut ScState, m: &mut SdMeta) -> i32 {
    sr_meta_read_with(sc, ss, m, &mut |dev, area| {
        sr_meta_native_read::<G>(sc, dev, area)
    })
}

/// `sr_meta_read` through `smd_read`: each chunk that is not offline read and validated; the
/// first one's header and optional items become the volume's, and each chunk takes its own
/// entry of the chunk table (by its place among the chunks: an offline or unreadable chunk
/// counts, one without softraid's magic does not, as the C). Answers the chunks with
/// metadata, or -1 for corrupt metadata on one of them: an invalid header, an optional item
/// refused, or a chunk entry outside the table.
pub fn sr_meta_read_with(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    smd_read: SrMetaIo<'_>,
) -> i32 {
    let Some(mut sm) = MArray::new(M_DEVBUF, M_WAITOK, SR_META_AREA, |_| 0u8) else {
        return 0;
    };
    let mut no_disk = 0;
    let mut got_meta = false;
    let mut cp = 0usize;

    for idx in 0..m.chunks.len() {
        let dev = m.chunks[idx].dev;
        // skip disks that are offline
        if m.chunks[idx].meta.scm_status == BIOC_SDOFFLINE as u32 {
            cp += 1; // adjust chunk pointer to match failure
            continue;
        }
        if smd_read(dev, &mut sm).is_err() {
            // read and translate
            // XXX mark chunk offline, elsewhere!!
            m.chunks[idx].meta.scm_status = BIOC_SDOFFLINE as u32;
            cp += 1; // adjust chunk pointer to match failure
            continue;
        }

        let Some(hdr) = pod::view_mut::<SrMetadata>(&mut sm, 0) else {
            return -1;
        };
        if hdr.ssdi().ssd_magic != SR_MAGIC {
            continue;
        }

        // validate metadata
        if sr_meta_validate(ss, dev, hdr).is_err() {
            return -1;
        }
        let hdr = *hdr;

        // assume first chunk contains metadata
        if !got_meta {
            if sr_meta_opt_load(sc, &sm, &mut m.opt).is_err() {
                return -1;
            }
            m.md = hdr;
            got_meta = true;
        }

        match SrMetaArea::new(&sm).and_then(|a| a.chunk_at(cp)) {
            Ok(c) => m.chunks[idx].meta = *c,
            Err(_) => return -1,
        }

        no_disk += 1;
        cp += 1;
    }

    no_disk
}

/// `sr_meta_opt_load`: the optional items of area `sm` (after its chunk table), each put at
/// the head of `som` (the C's `SLIST_INSERT_HEAD`, so `som` holds them in reverse), an old
/// fixed-length item converted to its type's item. Nothing is added unless every item loads.
///
/// # Errors
///
/// - An item whose checksum is wrong, or an old item of a type the C does not know: the C
///   panics with its text; here the text is printed and the item refused (the user's
///   answer F2, 2026-12-17).
/// - An item shorter than its header, or a table or an item past the area's end: refused
///   (the C reads or writes past its buffers, docs/OPENBSD_BUGS.md).
pub fn sr_meta_opt_load(
    sc: &DevRef,
    sm: &[u8],
    som: &mut Vec<MArray<u8>>,
) -> Result<(), SrMetaError> {
    let area = SrMetaArea::new(sm)?;
    let hl = size_of::<SrMetaOptHdr>();
    let mut loaded = Vec::new();

    // Process optional metadata.
    for opt in area.opt_iter() {
        let opt = opt?;
        let om = match opt {
            SrMetaOpt::Old { hdr, record } => {
                // Load old fixed length optional metadata. Validate checksum.
                let (body, stored) = record.split_at(SR_OLD_META_OPT_MD5);
                if sr_checksum(body) != stored {
                    printf(format_args!(
                        "{}: invalid optional metadata checksum\n",
                        sc.xname()
                    ));
                    return Err(SrMetaError::OptChecksum);
                }

                // Determine correct length.
                let len = match opt.loaded_length() {
                    Ok(len) => len,
                    Err(e) => {
                        let som_type = hdr.som_type;
                        printf(format_args!(
                            "unknown old optional metadata type {som_type}\n"
                        ));
                        return Err(e);
                    }
                };
                let Some(src) =
                    record.get(SR_OLD_META_OPT_OFFSET..SR_OLD_META_OPT_OFFSET + len - hl)
                else {
                    return Err(SrMetaError::OptPastEnd);
                };
                let Some(mut om) = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8) else {
                    return Err(SrMetaError::OptPastEnd);
                };
                om[hl..].copy_from_slice(src);
                if let Some(h) = pod::view_mut::<SrMetaOptHdr>(&mut om, 0) {
                    h.som_type = hdr.som_type;
                    h.som_length = len as u32;
                }
                om
            }
            SrMetaOpt::Var { item, .. } => {
                // Load variable length optional metadata.
                let Some(mut om) = MArray::new(M_DEVBUF, M_WAITOK, item.len(), |_| 0u8) else {
                    return Err(SrMetaError::OptPastEnd);
                };
                om.copy_from_slice(item);

                // Validate checksum.
                let checksum = pod::view::<SrMetaOptHdr>(&om, 0).map(|h| h.som_checksum);
                sr_meta_opt_seal(&mut om)?;
                let sum = pod::view::<SrMetaOptHdr>(&om, 0).map(|h| h.som_checksum);
                if checksum != sum {
                    printf(format_args!(
                        "{}: invalid optional metadata checksum\n",
                        sc.xname()
                    ));
                    return Err(SrMetaError::OptChecksum);
                }
                om
            }
        };
        loaded.push(om);
    }

    for om in loaded {
        som.insert(0, om);
    }
    Ok(())
}

/// `sr_meta_validate`: the header `sm` read from `dev` checked (softraid's magic, the
/// checksum of its invariant part) and brought from versions 3 to 5 up to the current one.
///
/// # Errors
///
/// `EIO`, with the error in the softc's status.
pub fn sr_meta_validate(ss: &mut ScState, dev: Dev, sm: &mut SrMetadata) -> Result<(), Errno> {
    let devname = sr_meta_getdevname(dev);

    // All metadata is native (softraid has one format, so the C's translation of foreign
    // metadata and its "invalid foreign metadata" cannot happen).
    if sm.ssdi().ssd_magic != SR_MAGIC {
        sr_error(ss, format_args!("not valid softraid metadata"));
        return Err(Errno::EIO);
    }

    // Verify metadata checksum.
    if sr_checksum(sm.ssdi().as_bytes()) != sm.ssd_checksum {
        sr_error(ss, format_args!("invalid metadata checksum"));
        return Err(Errno::EIO);
    }

    // Handle changes between versions.
    match sm.ssdi().ssd_version {
        3 => {
            // Version 3 - update metadata version and fix up data blkno value since this did
            // not exist in version 3.
            if sm.ssd_data_blkno == 0 {
                sm.ssd_data_blkno = SR_META_V3_DATA_OFFSET as u32;
            }
            sm.ssdi_mut().ssd_secsize = DEV_BSIZE as u32;
        }
        4 => {
            // Version 4 - original metadata format did not store data blkno so fix this up if
            // necessary.
            if sm.ssd_data_blkno == 0 {
                sm.ssd_data_blkno = SR_DATA_OFFSET as u32;
            }
            sm.ssdi_mut().ssd_secsize = DEV_BSIZE as u32;
        }
        5 => {
            // Version 5 - variable length optional metadata. Migration from earlier fixed
            // length optional metadata is handled in sr_meta_read().
            sm.ssdi_mut().ssd_secsize = DEV_BSIZE as u32;
        }
        SR_META_VERSION => {
            // Version 6 - store & report a sector size.
        }
        v => {
            sr_error(
                ss,
                format_args!(
                    "cannot read metadata version {} on {}, expected version {} or earlier",
                    v,
                    Str(&devname),
                    SR_META_VERSION
                ),
            );
            return Err(Errno::EIO);
        }
    }

    // Update version number and revision string.
    let i = sm.ssdi_mut();
    i.ssd_version = SR_META_VERSION;
    i.ssd_revision = [0; 4];
    let _ = snprintf(&mut i.ssd_revision, format_args!("{SR_META_VERSION:03}"));

    // we have meta data on disk
    Ok(())
}

/// `sr_meta_native_probe`: chunk `ch`'s partition (opened as `vn`) checked through its
/// disklabel: of type RAID, larger than the softraid header and at most `INT64_MAX` blocks
/// of data; its size, sector size and disklabel UID recorded. Answers `SR_META_F_NATIVE` or
/// `SR_META_F_INVALID`.
pub fn sr_meta_native_probe<G: ProcGlue>(
    ch: &mut Chunk,
    vn: &'static Vnode<G>,
    p: &Thread<G>,
) -> i32 {
    let part = diskpart(ch.dev) as usize;
    let Some(mut label) = MBox::new(M_DEVBUF, M_WAITOK, zeroed::<Disklabel>()) else {
        return SR_META_F_INVALID;
    };

    // get disklabel
    if vop_ioctl(vn, DIOCGDINFO, label.as_bytes_mut(), FREAD, Cred::NOCRED, p).is_err() {
        return SR_META_F_INVALID;
    }
    ch.duid = label.d_uid;

    // make sure the partition is of the right type
    let Some(pp) = label.d_partitions.get(part) else {
        return SR_META_F_INVALID;
    };
    if pp.p_fstype != FS_RAID {
        return SR_META_F_INVALID;
    }

    let size = dl_sectoblk(&label, dl_getpsize(pp));
    if size <= SR_DATA_OFFSET as u64 {
        return SR_META_F_INVALID;
    }
    // partition too large
    let Ok(size) = i64::try_from(size - SR_DATA_OFFSET as u64) else {
        return SR_META_F_INVALID;
    };
    ch.size = size;
    ch.secsize = label.d_secsize;
    SR_META_F_NATIVE
}

/// `sr_meta_native_attach`: every chunk's native metadata read (a missing chunk skipped);
/// each one with softraid's magic takes its chunk id from it, and all of them must be of
/// one volume; a mix of softraid and other chunks is refused unless `force`. When their
/// on-disk versions differ, the chunks with an older one are marked offline.
///
/// # Errors
///
/// `EIO`, with the error in the softc's status.
pub fn sr_meta_native_attach<G: ProcGlue>(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    force: bool,
) -> Result<(), Errno> {
    let Some(mut md) = MArray::new(M_DEVBUF, M_NOWAIT, SR_META_AREA, |_| 0u8) else {
        sr_error(ss, format_args!("not enough memory for metadata buffer"));
        return Err(Errno::EIO);
    };
    let mut uuid = SrUuid::default();
    let mut version: u64 = 0;
    let (mut sr, mut not_sr) = (0u32, 0u32);
    let mut first = true;
    let mut old_meta = false;

    for ch in &mut m.chunks {
        if ch.dev == NODEV {
            continue;
        }
        if sr_meta_native_read::<G>(sc, ch.dev, &mut md).is_err() {
            sr_error(ss, format_args!("could not read native metadata"));
            return Err(Errno::EIO);
        }
        let h = SrMetaArea::new(&md).map_err(|_| Errno::EIO)?.header();
        if h.ssdi().ssd_magic == SR_MAGIC {
            sr += 1;
            ch.meta.scmi_mut().scm_chunk_id = h.ssdi().ssd_chunk_id;
            if first {
                uuid = h.ssdi().ssd_uuid;
                version = h.ssd_ondisk;
                first = false;
                continue;
            } else if h.ssdi().ssd_uuid.sui_id != uuid.sui_id {
                sr_error(ss, format_args!("not part of the same volume"));
                return Err(Errno::EIO);
            }
            if h.ssd_ondisk != version {
                old_meta = true;
                version = version.max(h.ssd_ondisk);
            }
        } else {
            not_sr += 1;
        }
    }

    if sr != 0 && not_sr != 0 && !force {
        sr_error(
            ss,
            format_args!("not all chunks are of the native metadata format"),
        );
        return Err(Errno::EIO);
    }

    // mixed metadata versions; mark bad disks offline
    if old_meta {
        for ch in &mut m.chunks {
            // XXX do we want to read this again?
            if ch.dev == NODEV {
                // Kept as the C (docs/OPENBSD_BUGS.md): a degraded volume whose chunks
                // disagree on their version panics here.
                kpanic(format_args!("src_dev_mm == NODEV"));
            }
            if sr_meta_native_read::<G>(sc, ch.dev, &mut md).is_err() {
                sr_warn(ss, format_args!("could not read native metadata"));
            }
            // (after a failed read, the previous chunk's metadata, as the C)
            let ondisk = SrMetaArea::new(&md)
                .map_err(|_| Errno::EIO)?
                .header()
                .ssd_ondisk;
            if ondisk != version {
                ch.meta.scm_status = BIOC_SDOFFLINE as u32;
            }
        }
    }

    Ok(())
}

/// `sr_meta_native_read`: the metadata area of `dev` into `md`.
///
/// # Errors
///
/// [`sr_meta_rw`]'s.
pub fn sr_meta_native_read<G: ProcGlue>(sc: &DevRef, dev: Dev, md: &mut [u8]) -> Result<(), Errno> {
    sr_meta_rw::<G>(sc, dev, md, B_READ)
}

/// `sr_meta_native_write`: `md` onto the metadata area of `dev`.
///
/// # Errors
///
/// [`sr_meta_rw`]'s.
pub fn sr_meta_native_write<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    md: &mut [u8],
) -> Result<(), Errno> {
    sr_meta_rw::<G>(sc, dev, md, B_WRITE)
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

impl IoSource for SrIo {
    /// `sr_wu_get`.
    fn io_get(&self) -> Option<ScsiIo> {
        sr_wu_get(&self.0).map(sr_wu_io)
    }

    /// `sr_wu_put`.
    fn io_put(&self, io: ScsiIo) {
        sr_wu_put(&self.0, sr_io_wu(io));
    }
}

/// `scsi_iopool_init(&sd->sd_iopool, sd, sr_wu_get, sr_wu_put)`: the volume's pool of units,
/// set once (`sr_ioctl_createraid`). `panic(9)` when it cannot be had (`M_WAITOK`: the C's
/// pool is part of the discipline and cannot fail) or when the volume has one.
pub fn sr_iopool_init(sd: &SdRef) {
    let Some(pool) = scsi_iopool_init(Some(Box::new(SrIo(sd.clone()))), M_WAITOK) else {
        kpanic(format_args!(
            "{}: sr_iopool_init: malloc(M_WAITOK) failed",
            sd.sc().xname()
        ));
    };
    if !sd.set_iopool(pool) {
        kpanic(format_args!(
            "{}: sr_iopool_init: the volume has a pool",
            sd.sc().xname()
        ));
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
/// of the done queue, in completion order, each taken in its callback's section of the
/// state's lock.
fn sr_wu_done_task(owner: &AnyArc) {
    let Some(sd) = owner.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_wu_done_task: not a discipline"));
    };
    loop {
        let mut st = sd.state.lock();
        let Some(w) = sr_wu_done_pop(&mut st) else {
            return;
        };
        sr_wu_done_callback(&sd, st, w);
    }
}

/// The done queue's next unit, its transfer's error set from its I/O (`None`: empty).
fn sr_wu_done_pop(st: &mut SdState) -> Option<WuId> {
    let w = WuId(st.wu_doneq.pop_head(&mut st.wu)?);
    let u = st.unit(w);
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

/// `sr_wu_done_callback`: unit `w`'s I/O is complete, in `st`, the section of the state's
/// lock it was taken from the done queue in; the discipline may restart it
/// (`sd_scsi_wu_done`, which then gives the lock up), else it leaves the pending queue, its
/// collider starts (rebuilt first when the unit failed) and the transfer completes.
pub fn sr_wu_done_callback<'a>(sd: &'a SdRef, st: MutexedGuard<'a, SdState>, w: WuId) {
    let Some(mut st) = sd.dis.scsi_wu_done(sd, st, w) else {
        return;
    };
    let done_fn = sd.dis.scsi_done();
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
    scsi_io_get(&pool, flags).map(sr_io_wu)
}

/// `sr_scsi_wu_put`: unit `w` back to the volume's pool (`scsi_io_put`), which puts it
/// ([`sr_wu_put`]).
pub fn sr_scsi_wu_put(sd: &Discipline, w: WuId) {
    match sd.iopool() {
        Some(pool) => scsi_io_put(&pool, sr_wu_io(w)),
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

/// `sr_scsi_cmd`: a command for volume `xs->sc_link->target`, its unit the transfer's io.
/// A read or a write goes to the discipline's `sd_scsi_rw`, which completes it later; the
/// other commands the volume emulates complete here; anything else, a failed command and
/// a volume being deleted complete with the discipline's sense data, else a driver
/// stuffup. `panic(9)` for a target with no volume.
pub fn sr_scsi_cmd(sc: &SrSoftc, dev: &DevRef, mut xs: XsBox) {
    let target = usize::from(xs.link().target);
    let Some(sd) = sc.target(target) else {
        kpanic(format_args!("{}: sr_scsi_cmd NULL discipline", dev.xname()));
    };
    let Some(io) = xs.io else {
        kpanic(format_args!("{}: sr_scsi_cmd without a unit", dev.xname()));
    };
    let w = sr_io_wu(io);
    let opcode = xs.cmd.opcode;

    let mut st = sd.state.lock();
    if st.deleted {
        let devname = st.io.devname;
        drop(st);
        printf(format_args!(
            "{}: {} device is being deleted, failing io\n",
            dev.xname(),
            Str(&devname)
        ));
        sr_scsi_stuffup(&mut sd.state.lock(), &mut xs);
        sr_scsi_done(&sd, xs);
        return;
    }

    // scsi layer *can* re-send wu without calling sr_wu_put().
    sr_wu_release_ccbs(&mut st, w);
    let u = st.unit(w);
    sr_wu_init(&sd, u);
    u.state = SR_WU_INPROGRESS;
    u.xs = WuXs::Scsi(xs);
    drop(st);

    let rv = match opcode {
        READ_COMMAND | READ_10 | READ_16 | WRITE_COMMAND | WRITE_10 | WRITE_16 => {
            if sd.dis.scsi_rw(&sd, w).is_ok() {
                return;
            }
            Err(Errno::EIO)
        }
        SYNCHRONIZE_CACHE => sd.dis.scsi_sync(&sd, Some(w)),
        TEST_UNIT_READY => sd.dis.scsi_tur(&sd, w),
        START_STOP => sd.dis.scsi_start_stop(&sd, w),
        INQUIRY => sd.dis.scsi_inquiry(&sd, w),
        READ_CAPACITY | READ_CAPACITY_16 => sd.dis.scsi_read_cap(&sd, w),
        REQUEST_SENSE => sd.dis.scsi_req_sense(&sd, w),
        // XXX might need to add generic function to handle others
        _ => Err(Errno::EINVAL),
    };

    let mut st = sd.state.lock();
    let WuXs::Scsi(mut xs) = mem::replace(&mut st.unit(w).xs, WuXs::None) else {
        drop(st);
        kpanic(format_args!(
            "{}: sr_scsi_cmd: wu {} lost its transfer",
            dev.xname(),
            w.0
        ));
    };
    if rv.is_err() {
        sr_scsi_stuffup(&mut st, &mut xs);
    }
    drop(st);
    sr_scsi_done(&sd, xs);
}

/// `sr_scsi_cmd`'s `stuffup:`: the discipline's sense data into the transfer (and cleared),
/// `XS_SENSE`; without any, `XS_DRIVER_STUFFUP`.
fn sr_scsi_stuffup(st: &mut SdState, xs: &mut ScsiXfer) {
    if st.sense.error_code != 0 {
        xs.error = XS_SENSE;
        xs.sense = mem::take(&mut st.sense);
    } else {
        xs.error = XS_DRIVER_STUFFUP;
    }
}

/// `sr_scsi_probe`: a link of volume `link->target` takes the volume's pool of units and
/// its openings (the discipline's `sd_openings`, else `sd_max_wu`).
///
/// # Errors
///
/// `ENODEV`: no volume at that target.
pub fn sr_scsi_probe(sc: &SrSoftc, link: &ScsiLink) -> Result<(), Errno> {
    kassert!(usize::from(link.target) < SR_MAX_LD && link.lun == 0);

    let Some(sd) = sc.target(usize::from(link.target)) else {
        return Err(Errno::ENODEV);
    };

    // A link is probed once: its pool is set here or not at all.
    if let Some(pool) = sd.iopool() {
        let _ = link.set_pool(pool);
    }
    let openings = sd.dis.openings(&sd).unwrap_or(sd.max_wu() as i32);
    link.openings.store(openings as u16, Ordering::Relaxed);
    Ok(())
}

impl ScsiAdapter for SrAdapter {
    /// `sr_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        sr_scsi_cmd(&self.sc, &self.dev, xs);
    }

    /// `sr_scsi_probe`.
    fn dev_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        sr_scsi_probe(&self.sc, link)
    }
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
pub fn sr_discipline_tasks<G: ProcGlue>(sd: &SdRef) {
    sd.done_task()
        .set_shared(sr_wu_done_task, MArc::erase(sd.clone()));
    sd.meta_save_task()
        .set_shared(sr_meta_save_callback::<G>, MArc::erase(sd.clone()));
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

/// The number of the volume's chunks in each state (`states[BIOC_SD*]`), as
/// `sd_set_vol_state` counts them; `panic(9)` on a state past `SR_MAX_STATES`.
pub fn sr_chunk_states(sd: &Discipline, st: &SdState) -> [usize; SR_MAX_STATES] {
    let mut states = [0usize; SR_MAX_STATES];
    for i in 0..st.io.chunk_no as usize {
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
    states
}

/// `sr_set_vol_state`: online when every chunk is, else offline; from a volume that is not
/// online, `panic(9)`.
pub fn sr_set_vol_state(sd: &Discipline, st: &mut SdState) {
    let nd = st.io.chunk_no as usize;
    let states = sr_chunk_states(sd, st);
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

/// `sr_checksum_print`: a checksum as hexadecimal digits.
pub fn sr_checksum_print(md5: &[u8; MD5_DIGEST_LENGTH]) {
    for b in md5 {
        printf(format_args!("{b:02x}"));
    }
}

/// `sr_checksum`: the MD5 digest of `src`.
pub fn sr_checksum(src: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
    let mut ctx = Md5Ctx::new();
    ctx.update(src);
    ctx.finalize()
}

/// `sr_uuid_generate`: a random (version 4, RFC 4122 variant) uuid.
pub fn sr_uuid_generate(uuid: &mut SrUuid) {
    arc4random_buf(&mut uuid.sui_id);
    // UUID version 4: random
    uuid.sui_id[6] &= 0x0f;
    uuid.sui_id[6] |= 0x40;
    // RFC4122 variant
    uuid.sui_id[8] &= 0x3f;
    uuid.sui_id[8] |= 0x80;
}

/// `sr_uuid_format`: the uuid as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, NUL-terminated (the
/// C's 37-byte string, here returned by value).
pub fn sr_uuid_format(uuid: &SrUuid) -> [u8; 37] {
    let u = &uuid.sui_id;
    let mut s = [0u8; 37];
    let _ = snprintf(
        &mut s,
        format_args!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0],
            u[1],
            u[2],
            u[3],
            u[4],
            u[5],
            u[6],
            u[7],
            u[8],
            u[9],
            u[10],
            u[11],
            u[12],
            u[13],
            u[14],
            u[15]
        ),
    );
    s
}

/// `sr_uuid_print`: the uuid printed, then a newline when `cr`.
pub fn sr_uuid_print(uuid: &SrUuid, cr: bool) {
    let s = sr_uuid_format(uuid);
    printf(format_args!("{}{}", Str(&s), if cr { "\n" } else { "" }));
}

/// `sr_validate_stripsize`: the shift of strip size `b`, which must be a power of two
/// multiple of `DEV_BSIZE` (`None`: the C's -1). A zero size is refused: the C's loop looks
/// for its lowest set bit for ever.
pub fn sr_validate_stripsize(b: u32) -> Option<u32> {
    if b == 0 || !b.is_multiple_of(DEV_BSIZE as u32) {
        return None;
    }
    let s = b.trailing_zeros();
    // only multiple of twos
    if b >> s != 1 {
        return None;
    }
    Some(s)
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

/// What the disciplines' host tests share with the core's: softraid's node and its `srdis`
/// queue, volumes of a discipline over a chunk double, the softc's status and the property
/// tests' generator.
#[cfg(test)]
pub(crate) mod testsr {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use std::string::String;
    use std::sync::{Mutex, Once, OnceLock};

    use hal::cpu::intr::IPL_BIO;
    use hal::mem::malloc::{M_WAITOK, MArc, MArray};
    use hal::user::zeroed;
    use sysdefs::base::errno::Errno;
    use sysdefs::base::types::{Daddr, Dev};
    use sysdefs::dev::biovar::{BIOC_SDONLINE, BIOC_SVONLINE};

    use super::{M_DEVBUF, sr_ccb_alloc, sr_wu_alloc, sr_wu_get};
    use crate::base::prf::Str;
    use crate::base::task::{TaskqRef, taskq_create};
    use crate::dev::device::{ConfigRow, DriverOps};
    use crate::dev::pv::virtio::test_node;
    use crate::dev::scsi::scsi_all::ScsiGeneric;
    use crate::dev::scsi::scsi_disk::{READ_10, WRITE_10};
    use crate::dev::scsi::scsiconf::{SCSI_DATA_IN, SCSI_DATA_OUT};
    use crate::dev::softraidvar::{
        CcbBuf, CcbId, Chunk, Discipline, DisciplineKind, IoChunk, SR_CAP_REDUNDANT, SR_MD_RAID1,
        SR_WU_INPROGRESS, ScState, SdRef, Slots, SrDiscipline, SrXfer, WuId, WuXs,
    };
    use crate::fs::bio::{BufVnode, NODEV, VnodeBufs};
    use crate::fs::buf::{B_READ, BUFPL, BufRef};
    use crate::vm::vnode::VType;

    /// A `softraid*` row (its driver is never called).
    pub(crate) struct Row;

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

    /// The tests' row.
    pub(crate) static ROW: Row = Row;

    /// The doubles, `bufpl` and one `srdis` queue for every test.
    pub(crate) fn taskq() -> TaskqRef {
        static INIT: Once = Once::new();
        static TQ: OnceLock<TaskqRef> = OnceLock::new();
        INIT.call_once(|| {
            crate::testutil::install();
            let _ = BUFPL.init(IPL_BIO, 0, "bufpl");
        });
        TQ.get_or_init(|| taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue"))
            .clone()
    }

    /// A redundant volume of discipline `dis` over `chunks` online chunks (data at block 16,
    /// 100 blocks of 512 bytes, on a vnode never started) with `max_wu` units of `per_wu`
    /// ccbs, its resources made.
    pub(crate) fn volume_of(
        dis: Box<dyn SrDiscipline>,
        max_wu: u32,
        per_wu: u32,
        chunks: usize,
    ) -> SdRef {
        let tq = taskq();
        let sc = test_node(&ROW, "softraid0");
        let kind = DisciplineKind {
            dis,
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
                size: 100,
                devname: [b'c'; 32],
            })
            .expect("memory"),
        );
        st.vol_status = BIOC_SVONLINE;
        drop(st);
        sd
    }

    /// One buffer a chunk was given: its device, block, byte count, data address, whether
    /// it reads, and its token (kept until the test gives it back to its ccb).
    pub(crate) struct Started {
        /// `b_dev`.
        pub dev: Dev,
        /// `b_blkno`.
        pub blkno: Daddr,
        /// `b_bcount`.
        pub bcount: i64,
        /// `b_data`.
        pub addr: usize,
        /// `B_READ`.
        pub read: bool,
        /// The buffer.
        pub tok: BufRef,
    }

    impl Started {
        /// The buffer's words, without the token.
        pub(crate) fn words(&self) -> (Dev, Daddr, i64, usize, bool) {
            (self.dev, self.blkno, self.bcount, self.addr, self.read)
        }
    }

    /// The chunks' block device: `VOP_STRATEGY` records each buffer and keeps its token,
    /// never calling `biodone` (the test parks the token again, [`park`]).
    pub(crate) struct ChunkDouble {
        /// The vnode's buffers, the chunks' `src_vn`.
        pub bufs: VnodeBufs,
        /// The buffers started, in order.
        started: Mutex<Vec<Started>>,
    }

    impl ChunkDouble {
        /// A double of its own, leaked.
        pub(crate) fn new() -> &'static Self {
            let d: &'static Self = Box::leak(Box::new(Self {
                bufs: VnodeBufs::new(),
                started: Mutex::new(Vec::new()),
            }));
            d.bufs.set_owner(d);
            d
        }

        /// The buffers started since the last call.
        pub(crate) fn take(&self) -> Vec<Started> {
            core::mem::take(&mut *self.started.lock().expect("not poisoned"))
        }
    }

    impl BufVnode for ChunkDouble {
        fn vhold(&'static self) {}

        fn vdrop(&'static self) {}

        fn strategy(&'static self, bp: BufRef) -> Result<(), Errno> {
            let b = bp.buf();
            let s = Started {
                dev: b.dev(),
                blkno: b.blkno(),
                bcount: b.bcount(),
                addr: b.data_addr(),
                read: b.isset(B_READ),
                tok: bp,
            };
            self.started.lock().expect("not poisoned").push(s);
            Ok(())
        }

        fn bwrite(&'static self, bp: BufRef) -> Result<(), Errno> {
            crate::fs::bio::bwrite(bp)
        }

        fn bmap(&'static self, bn: Daddr) -> Result<(Daddr, i32), Errno> {
            Ok((bn, 0))
        }

        fn vtype(&self) -> VType {
            VType::VBLK
        }

        fn rdev(&self) -> Dev {
            NODEV
        }

        fn mnt_async(&self) -> bool {
            false
        }

        fn count_io(&self, _write: bool, _async_: bool) {}

        fn charge_io(&self, _output: bool) {}

        fn syncer_add_dirty(&'static self) {}

        fn syncer_remove(&'static self) {}

        fn as_any(&'static self) -> &'static dyn core::any::Any {
            self
        }
    }

    /// A volume of discipline `kind` over `chunks` (each chunk's status and size in blocks,
    /// device `i`, named `sd<i>a`, all on one double), its header set as `createraid` sets
    /// it (the chunk count, 512-byte sectors, data at block 16, named `sd9`); no resources
    /// yet: the discipline's create or assemble comes first, then [`ready`].
    pub(crate) fn disc(
        kind: DisciplineKind,
        chunks: &[(i32, i64)],
    ) -> (SdRef, &'static ChunkDouble) {
        let tq = taskq();
        let sc = test_node(&ROW, "softraid0");
        let sd = MArc::new(M_DEVBUF, M_WAITOK, Discipline::new(sc, tq, kind)).expect("memory");
        let dbl = ChunkDouble::new();
        let mut m = sd.meta.write();
        let i = m.md.ssdi_mut();
        i.ssd_chunk_no = u32::try_from(chunks.len()).expect("few");
        i.ssd_secsize = 512;
        m.md.ssd_data_blkno = 16;
        m.md.ssd_devname[..3].copy_from_slice(b"sd9");
        for (n, &(status, size)) in chunks.iter().enumerate() {
            let mut c = Chunk::new(i32::try_from(n).expect("few"));
            c.meta.scm_status = u32::try_from(status).expect("a state");
            let name = std::format!("sd{n}a");
            c.meta.scmi_mut().scm_coerced_size = size;
            c.meta.scmi_mut().scm_devname[..name.len()].copy_from_slice(name.as_bytes());
            c.devname[..name.len()].copy_from_slice(name.as_bytes());
            c.size = size;
            c.vn = Some(&dbl.bufs);
            m.chunks.push(c);
        }
        drop(m);
        (sd, dbl)
    }

    /// The volume made ready for I/O as `createraid` makes it once the discipline's create
    /// or assemble has run: [`prepare`], then the volume's state from its chunks' (the
    /// tasks it asks for forgotten).
    pub(crate) fn ready(sd: &Discipline) {
        prepare(sd);
        let mut st = sd.state.lock();
        sd.dis.set_vol_state(sd, &mut st);
        st.kick = crate::dev::softraidvar::Kicks::default();
    }

    /// The I/O path's copy of the metadata, the units and the ccbs; the volume online.
    pub(crate) fn prepare(sd: &Discipline) {
        let m = sd.meta.read();
        let chunks =
            MArray::new(M_DEVBUF, M_WAITOK, m.chunks.len(), |i| m.chunks[i].io()).expect("memory");
        let mut st = sd.state.lock();
        st.io.set_from(&m.md);
        st.io.chunks = Slots::of(chunks);
        drop(st);
        drop(m);
        sr_wu_alloc(sd).expect("units");
        sr_ccb_alloc(sd).expect("ccbs");
        sd.state.lock().vol_status = BIOC_SVONLINE;
    }

    /// A unit taken from the free queue as `sr_scsi_cmd` sets it up (in progress), serving
    /// softraid's own 10-byte READ (`read`) or WRITE of `datalen` bytes at block `lba` into
    /// or from kernel address `data`.
    pub(crate) fn rw_unit(
        sd: &Discipline,
        read: bool,
        lba: u32,
        data: usize,
        datalen: usize,
    ) -> WuId {
        let w = sr_wu_get(sd).expect("a free unit");
        let mut cmd = ScsiGeneric {
            opcode: if read { READ_10 } else { WRITE_10 },
            ..Default::default()
        };
        cmd.bytes[1..5].copy_from_slice(&lba.to_be_bytes());
        let mut st = sd.state.lock();
        let u = st.unit(w);
        u.xs = WuXs::Own(SrXfer {
            flags: if read { SCSI_DATA_IN } else { SCSI_DATA_OUT },
            cmd,
            cmdlen: 10,
            data,
            datalen,
            error: 0,
        });
        u.state = SR_WU_INPROGRESS;
        w
    }

    /// The tokens of unit `w`'s started ccbs given back to them, in the unit's order, as
    /// `biodone`'s callback parks them, without completing anything.
    pub(crate) fn park(sd: &Discipline, w: WuId, started: Vec<Started>) {
        let mut st = sd.state.lock();
        let s = &mut *st;
        let ccbs: Vec<usize> = s.wu[w.0].ccbs.iter(&s.ccb).collect();
        assert_eq!(ccbs.len(), started.len(), "every ccb of the unit started");
        for (c, x) in ccbs.into_iter().zip(started) {
            s.ccb_mut(CcbId(c)).buf = CcbBuf::Parked(x.tok);
        }
    }

    /// An empty softc status.
    pub(crate) fn status() -> ScState {
        ScState {
            status: zeroed(),
            dis_list: Vec::new(),
        }
    }

    /// The status's last message.
    pub(crate) fn last_msg(ss: &ScState) -> String {
        let n = ss.status.bs_msg_count as usize;
        let m = ss.status.bs_msgs[n - 1].bm_msg;
        std::format!("{}", Str(&m))
    }

    /// xorshift64: the property tests' generator.
    pub(crate) struct Rng(pub u64);

    impl Rng {
        /// The next number.
        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        /// A number below `n`.
        pub(crate) fn below(&mut self, n: u64) -> u64 {
            self.next() % n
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

    use hal::cpu::intr::IPL_BIO;

    use super::testsr::{ROW, Rng, last_msg, status, volume_of};
    use super::*;
    use crate::dev::pv::virtio::test_node;
    use crate::dev::softraidvar::{SR_WUF_FAKE, SrDiscipline, SrXfer};
    use crate::fs::buf::B_DONE;

    /// A discipline whose `scsi_rw` does nothing.
    struct TestDis;

    impl SrDiscipline for TestDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// A redundant volume of `chunks` online chunks (data at block 16, 100 blocks of 512
    /// bytes) with `max_wu` units of `per_wu` ccbs, its resources made.
    fn volume(max_wu: u32, per_wu: u32, chunks: usize) -> SdRef {
        volume_of(Box::new(TestDis), max_wu, per_wu, chunks)
    }

    /// A unit taken from the free queue, serving softraid's own transfer of `datalen` bytes
    /// with CDB `cdb`.
    fn unit_with(sd: &Discipline, cdb: &[u8], datalen: usize) -> WuId {
        let w = sr_wu_get(sd).expect("a free unit");
        let mut cmd = crate::dev::scsi::scsi_all::ScsiGeneric {
            opcode: cdb[0],
            ..Default::default()
        };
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
        let units: std::vec::Vec<WuId> = (0..4).map(WuId).collect();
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
    fn a_strip_size_is_a_power_of_two_of_blocks() {
        // The C's vectors (sizes of 512 bytes to 4 GB), and 0, which the C loops on.
        for s in 9..32 {
            assert_eq!(sr_validate_stripsize(1 << s), Some(s));
        }
        for bad in [0, 1, 256, 1000, 3 * 512, 512 + 1, 0xffff_fe00, u32::MAX] {
            assert_eq!(sr_validate_stripsize(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_transfer_is_validated_as_the_c_validates_it() {
        type Case = (&'static [u8], Result<(Daddr, Daddr), Invalid>);
        let sd = volume(1, 1, 1);
        // READ(6) of block 3, READ(10) of block 7, READ(16) of block 9: 2 blocks each.
        let cases: [Case; 3] = [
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
            st.sense = crate::dev::scsi::scsi_all::ScsiSenseData::default();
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

    // The metadata (B2): areas built and read through the tests' own `smd_read`/`smd_write`
    // over a map of devices to areas, the C's vectors and the bounded views' refusals.

    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec::Vec as StdVec;

    use sysdefs::dev::softraidvar::{
        SR_OLD_META_OPT_SIZE, SR_OPT_CRYPTO, SR_OPT_KEYDISK, SrMetaBoot, SrMetaChunk, SrMetaCrypto,
        SrMetaKeydisk,
    };

    /// The tests' disks: a metadata area per device.
    type Disks = BTreeMap<Dev, StdVec<u8>>;

    /// A chunk of device `dev`, `size` blocks of `secsize` bytes, named `sd<dev>a`.
    fn chunk(dev: Dev, size: i64, secsize: u32) -> Chunk {
        let mut c = Chunk::new(dev);
        c.size = size;
        c.secsize = secsize;
        let name = std::format!("sd{dev}a");
        c.devname[..name.len()].copy_from_slice(name.as_bytes());
        c
    }

    /// A variable-length optional item of type `t`, `len` bytes, its body from `fill`.
    fn var_item(t: u32, len: usize, fill: u8) -> MArray<u8> {
        let mut om = MArray::new(M_DEVBUF, M_WAITOK, len, |_| fill).expect("memory");
        let h = pod::view_mut::<SrMetaOptHdr>(&mut om, 0).expect("a header");
        h.som_type = t;
        h.som_length = len as u32;
        h.som_checksum = [0; MD5_DIGEST_LENGTH];
        om
    }

    /// A new volume's metadata over `chunks` (`sr_meta_init` and `sr_meta_init_complete`),
    /// with the optional items `opt` (in list order).
    fn new_meta(sd: &Discipline, chunks: StdVec<Chunk>, opt: StdVec<MArray<u8>>) -> SdMeta {
        let mut m = SdMeta::new();
        m.chunks.extend(chunks);
        let n = m.chunks.len() as u32;
        sr_meta_init(&mut m, 1, n);
        sr_meta_init_complete(sd, &mut m);
        m.md.ssdi_mut().ssd_opt_no = opt.len() as u32;
        m.opt.extend(opt);
        m
    }

    /// `m` saved onto `disks` through the tests' `smd_write`.
    fn save(sd: &SdRef, m: &mut SdMeta, disks: &mut Disks) -> Result<(), Errno> {
        sr_meta_save_with(sd, m, SR_META_DIRTY, &mut |dev, area| {
            disks.insert(dev, area.to_vec());
            Ok(())
        })
    }

    /// The volume read back from `disks` over chunks of `devs`, in that order.
    fn load(sd: &SdRef, ss: &mut ScState, devs: &[Dev], disks: &Disks) -> (i32, SdMeta) {
        let mut m = SdMeta::new();
        for &d in devs {
            m.chunks.push(Chunk::new(d));
        }
        let n = sr_meta_read_with(
            sd.sc(),
            ss,
            &mut m,
            &mut |dev, area| match disks.get(&dev) {
                Some(a) => {
                    area.copy_from_slice(a);
                    Ok(())
                }
                None => Err(Errno::EIO),
            },
        );
        (n, m)
    }

    /// An area of `chunk_no` chunks and the optional items `items` (their bytes as they lie
    /// on disk), its header sealed for chunk 0.
    fn area_with(chunk_no: u32, items: &[&[u8]]) -> StdVec<u8> {
        let mut a = std::vec![0u8; SR_META_AREA];
        let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
        h.ssdi_mut().ssd_magic = SR_MAGIC;
        h.ssdi_mut().ssd_version = SR_META_VERSION;
        h.ssdi_mut().ssd_chunk_no = chunk_no;
        h.ssdi_mut().ssd_opt_no = items.len() as u32;
        let mut off = size_of::<SrMetadata>() + chunk_no as usize * size_of::<SrMetaChunk>();
        for it in items {
            a[off..off + it.len()].copy_from_slice(it);
            off += it.len();
        }
        sr_meta_seal(&mut a, 0).expect("sealed");
        a
    }

    /// An old fixed-length record of type `t` whose body bytes are `fill`, its checksum
    /// right.
    fn old_record(t: u32, fill: u8) -> StdVec<u8> {
        let mut r = std::vec![fill; SR_OLD_META_OPT_SIZE];
        r[0..4].copy_from_slice(&t.to_ne_bytes());
        r[4..8].copy_from_slice(&0u32.to_ne_bytes());
        let sum = sr_checksum(&r[..SR_OLD_META_OPT_MD5]);
        r[SR_OLD_META_OPT_MD5..].copy_from_slice(&sum);
        r
    }

    #[test]
    fn the_checksum_is_md5() {
        // RFC 1321, appendix A.5.
        let vectors: [(&[u8], &str); 4] = [
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        ];
        for (input, hex) in vectors {
            let mut s = String::new();
            for b in sr_checksum(input) {
                let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
            }
            assert_eq!(s, hex);
        }
    }

    #[test]
    fn a_uuid_is_random_version_4_and_prints_as_the_c() {
        crate::testutil::install();
        let mut u = SrUuid::default();
        sr_uuid_generate(&mut u);
        assert_eq!(u.sui_id[6] & 0xf0, 0x40, "version 4");
        assert_eq!(u.sui_id[8] & 0xc0, 0x80, "RFC 4122 variant");
        let mut k = SrUuid::default();
        for (i, b) in k.sui_id.iter_mut().enumerate() {
            *b = (i as u8) * 0x11;
        }
        let s = sr_uuid_format(&k);
        assert_eq!(&s[..36], b"00112233-4455-6677-8899-aabbccddeeff".as_slice());
        assert_eq!(s[36], 0, "NUL-terminated");
    }

    #[test]
    fn a_new_volume_coerces_its_chunks_to_the_smallest() {
        let sd = volume(1, 1, 3);
        let m = new_meta(
            &sd,
            std::vec![
                chunk(4, 1000, 512),
                chunk(5, 800, 4096),
                chunk(6, 1200, 512)
            ],
            StdVec::new(),
        );
        let i = m.md.ssdi();
        assert_eq!((i.ssd_magic, i.ssd_version), (SR_MAGIC, SR_META_VERSION));
        assert_eq!((i.ssd_chunk_no, i.ssd_level, i.ssd_volid), (3, 1, 0));
        assert_eq!({ i.ssd_secsize }, 4096, "the largest sector");
        assert_eq!(
            (m.md.ssd_data_blkno, m.md.ssd_ondisk),
            (SR_DATA_OFFSET as u32, 0)
        );
        assert_eq!((m.chunk_minsz, m.chunk_maxsz), (800, 1200));
        let uuid = i.ssd_uuid;
        for (cid, c) in m.chunks.iter().enumerate() {
            let s = c.meta.scmi();
            assert_eq!(
                (s.scm_chunk_id, s.scm_size, s.scm_coerced_size),
                (cid as u32, c.size, 800)
            );
            assert_eq!({ c.meta.scm_status }, BIOC_SDONLINE as u32);
            assert_eq!(s.scm_uuid, uuid);
            assert_eq!(s.scm_devname, c.devname);
            // [sic] the first 16 bytes of the chunk's metadata, as the C.
            let sum = sr_checksum(&c.meta.as_bytes()[..MD5_DIGEST_LENGTH]);
            assert_eq!(c.meta.scm_checksum, sum);
        }
        assert_eq!(&i.ssd_vendor[..8], b"OPENBSD\0");
        assert_eq!(&i.ssd_product[..10], b"SR RAID 1\0");
        assert_eq!(&i.ssd_revision, b"006\0");
    }

    #[test]
    fn a_saved_volume_reads_back_as_it_was() {
        crate::testutil::install();
        let sd = volume(1, 1, 3);
        let boot = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 0x5a);
        let other = var_item(7, 40, 0xa5);
        let mut m = new_meta(
            &sd,
            std::vec![
                chunk(4, 1000, 512),
                chunk(5, 1000, 512),
                chunk(6, 1000, 512)
            ],
            std::vec![boot, other],
        );
        let mut disks = Disks::new();
        save(&sd, &mut m, &mut disks).expect("saved");
        assert_eq!({ m.md.ssd_ondisk }, 1, "the on-disk version bumped");
        assert_eq!({ m.md.ssd_meta_flags }, SR_META_DIRTY);
        for (i, dev) in [4, 5, 6].into_iter().enumerate() {
            let a = SrMetaArea::new(&disks[&dev]).expect("an area");
            assert_eq!(
                { a.header().ssdi().ssd_chunk_id },
                i as u32,
                "each chunk its id"
            );
            let mut h = *a.header();
            assert_eq!(sr_meta_validate(&mut status(), dev, &mut h), Ok(()));
        }

        let mut ss = status();
        let (n, r) = load(&sd, &mut ss, &[4, 5, 6], &disks);
        assert_eq!(n, 3, "three chunks with metadata");
        // The first chunk's header: chunk 0's id and checksum.
        let mut want = m.md;
        want.ssdi_mut().ssd_chunk_id = 0;
        want.ssd_checksum = sr_checksum(want.ssdi().as_bytes());
        assert_eq!(r.md.as_bytes(), want.as_bytes());
        for (a, b) in r.chunks.iter().zip(&m.chunks) {
            assert_eq!(
                a.meta.as_bytes(),
                b.meta.as_bytes(),
                "each chunk's own entry"
            );
        }
        // The C's list order: each item put at the head, so the saved list reads back
        // reversed.
        assert_eq!(r.opt.len(), 2);
        assert_eq!(&r.opt[0][..], &m.opt[1][..]);
        assert_eq!(&r.opt[1][..], &m.opt[0][..]);
    }

    #[test]
    fn a_chunk_that_cannot_be_written_goes_offline_and_the_save_restarts() {
        let sd = volume(1, 1, 3);
        let mut m = new_meta(
            &sd,
            std::vec![
                chunk(0, 1000, 512),
                chunk(1, 1000, 512),
                chunk(2, 1000, 512)
            ],
            StdVec::new(),
        );
        let mut writes: StdVec<Dev> = StdVec::new();
        let r = sr_meta_save_with(&sd, &mut m, 0, &mut |dev, _area| {
            writes.push(dev);
            if dev == 1 { Err(Errno::EIO) } else { Ok(()) }
        });
        assert_eq!(r, Ok(()));
        assert_eq!(writes, [0, 1, 0, 2], "restarted after chunk 1 failed");
        assert_eq!({ m.md.ssd_ondisk }, 2, "bumped once per pass");
        assert_eq!({ m.chunks[1].meta.scm_status }, BIOC_SDOFFLINE as u32);
        assert_eq!(
            sd.state.lock().io.status(1),
            BIOC_SDOFFLINE,
            "the I/O path's too"
        );
    }

    #[test]
    fn the_save_takes_the_chunk_states_from_the_io_path() {
        let sd = volume(1, 1, 2);
        let mut m = new_meta(
            &sd,
            std::vec![chunk(0, 1000, 512), chunk(1, 1000, 512)],
            StdVec::new(),
        );
        sd.state.lock().io.chunks[0].status = BIOC_SDOFFLINE;
        let mut writes: StdVec<Dev> = StdVec::new();
        save_devs(&sd, &mut m, &mut writes);
        assert_eq!(writes, [1], "an offline chunk is not written");
        assert_eq!({ m.chunks[0].meta.scm_status }, BIOC_SDOFFLINE as u32);
    }

    /// `m` saved, the devices written recorded.
    fn save_devs(sd: &SdRef, m: &mut SdMeta, writes: &mut StdVec<Dev>) {
        let r = sr_meta_save_with(sd, m, 0, &mut |dev, _| {
            writes.push(dev);
            Ok(())
        });
        assert_eq!(r, Ok(()));
    }

    #[test]
    fn old_metadata_versions_are_brought_up_to_date() {
        // (version, ssd_data_blkno, the data block and sector size after it)
        let table: [(u32, u32, u32, u32); 6] = [
            (3, 0, SR_META_V3_DATA_OFFSET as u32, 512),
            (3, 99, 99, 512),
            (4, 0, SR_DATA_OFFSET as u32, 512),
            (4, 99, 99, 512),
            (5, 0, 0, 512),
            (6, 0, 0, 4096),
        ];
        for (version, blkno, want_blkno, want_secsize) in table {
            let mut a = area_with(0, &[]);
            {
                let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
                h.ssdi_mut().ssd_version = version;
                h.ssdi_mut().ssd_secsize = 4096;
                h.ssd_data_blkno = blkno;
            }
            sr_meta_seal(&mut a, 0).expect("sealed");
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            assert_eq!(
                sr_meta_validate(&mut status(), NODEV, h),
                Ok(()),
                "{version}"
            );
            assert_eq!(
                (h.ssd_data_blkno, h.ssdi().ssd_secsize),
                (want_blkno, want_secsize)
            );
            assert_eq!({ h.ssdi().ssd_version }, SR_META_VERSION);
            assert_eq!(&h.ssdi().ssd_revision, b"006\0");
        }
    }

    #[test]
    fn invalid_metadata_is_refused_with_the_c_s_messages() {
        let mut ss = status();
        let mut a = area_with(0, &[]);
        pod::view_mut::<SrMetadata>(&mut a, 0)
            .expect("a header")
            .ssdi_mut()
            .ssd_version = 7;
        sr_meta_seal(&mut a, 0).expect("sealed");
        let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
        assert_eq!(sr_meta_validate(&mut ss, NODEV, h), Err(Errno::EIO));
        assert_eq!(
            last_msg(&ss),
            "cannot read metadata version 7 on , expected version 6 or earlier"
        );

        h.ssd_checksum[0] ^= 1;
        assert_eq!(sr_meta_validate(&mut ss, NODEV, h), Err(Errno::EIO));
        assert_eq!(last_msg(&ss), "invalid metadata checksum");

        h.ssdi_mut().ssd_magic = 0;
        assert_eq!(sr_meta_validate(&mut ss, NODEV, h), Err(Errno::EIO));
        assert_eq!(last_msg(&ss), "not valid softraid metadata");
    }

    #[test]
    fn old_fixed_length_items_are_converted_to_their_type() {
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        for (t, len) in [
            (SR_OPT_CRYPTO, size_of::<SrMetaCrypto>()),
            (SR_OPT_BOOT, size_of::<SrMetaBoot>()),
            (SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>()),
        ] {
            let rec = old_record(t, 0x3c);
            let a = area_with(2, &[&rec]);
            let mut som = alloc::vec::Vec::new();
            assert_eq!(sr_meta_opt_load(test, &a, &mut som), Ok(()));
            assert_eq!(som.len(), 1);
            let om = &som[0];
            assert_eq!(om.len(), len);
            let h = pod::view::<SrMetaOptHdr>(om, 0).expect("a header");
            assert_eq!((h.som_type, h.som_length as usize), (t, len));
            assert_eq!(
                &om[size_of::<SrMetaOptHdr>()..],
                &rec[SR_OLD_META_OPT_OFFSET..SR_OLD_META_OPT_OFFSET + len - 24]
            );
        }
    }

    #[test]
    fn a_bad_optional_item_is_refused_not_a_panic() {
        // The user's answer F2 (2026-12-17): the C panics on these (softraid.c:844, :862,
        // :892).
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        let mut bad_old = old_record(SR_OPT_BOOT, 1);
        bad_old[100] ^= 1;
        let unknown_old = old_record(9, 1);
        let mut bad_var = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 2);
        sr_meta_opt_seal(&mut bad_var).expect("sealed");
        bad_var[40] ^= 1;
        let mut good = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 2);
        sr_meta_opt_seal(&mut good).expect("sealed");
        let cases: [(&[u8], SrMetaError); 3] = [
            (&bad_old, SrMetaError::OptChecksum),
            (&unknown_old, SrMetaError::UnknownOldType(9)),
            (&bad_var, SrMetaError::OptChecksum),
        ];
        for (item, err) in cases {
            let a = area_with(1, &[&good, item]);
            let mut som = alloc::vec::Vec::new();
            assert_eq!(sr_meta_opt_load(test, &a, &mut som), Err(err));
            assert!(som.is_empty(), "nothing added unless every item loads");
        }
        let a = area_with(1, &[&good]);
        let mut som = alloc::vec::Vec::new();
        assert_eq!(sr_meta_opt_load(test, &a, &mut som), Ok(()));
        assert_eq!(&som[0][..], &good[..]);
    }

    #[test]
    fn items_and_tables_past_the_area_are_refused() {
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        // som_length 1..23: shorter than its own header (bug 1).
        for len in 1..24u32 {
            let mut it = std::vec![0u8; 24];
            it[4..8].copy_from_slice(&len.to_ne_bytes());
            let a = area_with(0, &[&it]);
            let mut som = alloc::vec::Vec::new();
            assert_eq!(
                sr_meta_opt_load(test, &a, &mut som),
                Err(SrMetaError::OptTooShort(len))
            );
        }
        // An item running past the area's end, a count past its items, a table past it
        // (bug 2).
        let mut it = std::vec![0u8; 24];
        it[4..8].copy_from_slice(&(SR_META_AREA as u32).to_ne_bytes());
        let a = area_with(0, &[&it]);
        let mut som = alloc::vec::Vec::new();
        assert_eq!(
            sr_meta_opt_load(test, &a, &mut som),
            Err(SrMetaError::OptPastEnd)
        );
        // Header-only items fill the area; the count names one more, which the area's last
        // 8 bytes cannot hold.
        let mut it = var_item(SR_OPT_BOOT, 24, 0);
        sr_meta_opt_seal(&mut it).expect("sealed");
        let fit = (SR_META_AREA - size_of::<SrMetadata>()) / 24;
        let items: StdVec<&[u8]> = (0..fit).map(|_| &it[..]).collect();
        let mut a = area_with(0, &items);
        pod::view_mut::<SrMetadata>(&mut a, 0)
            .expect("a header")
            .ssdi_mut()
            .ssd_opt_no = fit as u32 + 1;
        assert_eq!(
            sr_meta_opt_load(test, &a, &mut som),
            Err(SrMetaError::OptPastEnd)
        );
        let a = area_with(0, &items);
        assert_eq!(sr_meta_opt_load(test, &a, &mut som), Ok(()), "exactly full");
        assert_eq!(som.len(), fit);
        som.clear();
        let mut a = area_with(0, &[]);
        {
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            h.ssdi_mut().ssd_chunk_no = u32::MAX;
            h.ssdi_mut().ssd_opt_no = 1;
        }
        assert_eq!(
            sr_meta_opt_load(test, &a, &mut som),
            Err(SrMetaError::ChunkPastEnd)
        );
        assert!(som.is_empty());
    }

    #[test]
    fn optional_items_that_do_not_fit_fail_the_save() {
        crate::testutil::install();
        let sd = volume(1, 1, 2);
        // Two items, each of half the area: the chunk table leaves no room for both.
        let half = SR_META_AREA / 2;
        let mut m = new_meta(
            &sd,
            std::vec![chunk(4, 1000, 512), chunk(5, 1000, 512)],
            std::vec![var_item(7, half, 1), var_item(8, half, 2)],
        );
        let mut area = std::vec![0u8; SR_META_AREA];
        assert_eq!(
            sr_meta_save_area(&mut m, &mut area),
            Err(SrMetaError::OptPastEnd)
        );
        let mut disks = Disks::new();
        assert_eq!(save(&sd, &mut m, &mut disks), Err(Errno::EIO));
        assert!(disks.is_empty(), "nothing written");
        // One of them fits.
        m.opt.truncate(1);
        m.md.ssdi_mut().ssd_opt_no = 1;
        save(&sd, &mut m, &mut disks).expect("saved");
        assert_eq!(disks.len(), 2);
    }

    #[test]
    fn a_chunk_entry_past_the_table_is_corrupt_metadata() {
        let sd = volume(1, 1, 2);
        let mut m = new_meta(
            &sd,
            std::vec![chunk(4, 1000, 512), chunk(5, 1000, 512)],
            StdVec::new(),
        );
        let mut disks = Disks::new();
        save(&sd, &mut m, &mut disks).expect("saved");
        // A third device with a copy of the second's area: its entry (2) is past the
        // two-chunk table.
        let copy = disks[&5].clone();
        disks.insert(6, copy);
        let (n, _) = load(&sd, &mut status(), &[4, 5, 6], &disks);
        assert_eq!(n, -1);
    }

    #[test]
    fn an_offline_or_unreadable_chunk_keeps_its_place() {
        let sd = volume(1, 1, 3);
        let mut m = new_meta(
            &sd,
            std::vec![
                chunk(4, 1000, 512),
                chunk(5, 1000, 512),
                chunk(6, 1000, 512)
            ],
            StdVec::new(),
        );
        let mut disks = Disks::new();
        save(&sd, &mut m, &mut disks).expect("saved");
        disks.remove(&5);
        let (n, r) = load(&sd, &mut status(), &[4, 5, 6], &disks);
        assert_eq!(n, 2);
        assert_eq!({ r.chunks[1].meta.scm_status }, BIOC_SDOFFLINE as u32);
        assert_eq!(
            { r.chunks[2].meta.scmi().scm_chunk_id },
            2,
            "the third chunk's own entry"
        );
    }

    #[test]
    fn arbitrary_areas_never_panic() {
        // Property: whatever a chunk holds, reading it never panics and never reads outside
        // the area (a slice past it would panic).
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        let mut rng = Rng(0x5eed_50f7_4a1d_0001);
        let interesting = [0u32, 1, 23, 24, 25, 2479, 2480, 32_767, 32_768, u32::MAX];
        for _ in 0..400 {
            let mut items: StdVec<StdVec<u8>> = StdVec::new();
            for _ in 0..rng.below(4) {
                let mut it = std::vec![0u8; 24 + rng.below(64) as usize];
                let t = rng.below(5) as u32;
                let len = if rng.below(2) == 0 {
                    interesting[rng.below(interesting.len() as u64) as usize]
                } else {
                    it.len() as u32
                };
                it[0..4].copy_from_slice(&t.to_ne_bytes());
                it[4..8].copy_from_slice(&len.to_ne_bytes());
                items.push(it);
            }
            let refs: StdVec<&[u8]> = items.iter().map(StdVec::as_slice).collect();
            let chunk_no = [0u32, 1, 2, 300, 355, 356, u32::MAX][rng.below(7) as usize];
            let mut a = area_with(chunk_no.min(300), &refs);
            {
                let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
                h.ssdi_mut().ssd_chunk_no = chunk_no;
                h.ssdi_mut().ssd_opt_no = rng.below(8) as u32;
                h.ssdi_mut().ssd_version = 2 + rng.below(6) as u32;
            }
            for _ in 0..rng.below(16) {
                let i = rng.below(SR_META_AREA as u64) as usize;
                a[i] = rng.next() as u8;
            }
            let mut som = alloc::vec::Vec::new();
            let _ = sr_meta_opt_load(test, &a, &mut som);
            let view = SrMetaArea::new(&a).expect("an area");
            for i in [0, 1, 300, 355, usize::MAX] {
                let _ = view.chunk_at(i);
            }
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            let _ = sr_meta_validate(&mut status(), NODEV, h);
        }
    }

    #[test]
    fn save_then_load_is_the_identity() {
        // Property: any volume saved reads back as itself (the optional items reversed, the
        // C's list order).
        crate::testutil::install();
        let mut rng = Rng(0x0dd_ba11_cafe_f00d);
        for _ in 0..40 {
            let n = 1 + rng.below(8) as usize;
            let sd = volume(1, 1, n);
            let chunks = (0..n)
                .map(|i| chunk(10 + i as Dev, 600 + rng.below(1000) as i64, 512))
                .collect();
            let opt = (0..rng.below(4))
                .map(|_| {
                    var_item(
                        rng.below(16) as u32,
                        24 + rng.below(400) as usize,
                        rng.next() as u8,
                    )
                })
                .collect();
            let mut m = new_meta(&sd, chunks, opt);
            let mut disks = Disks::new();
            save(&sd, &mut m, &mut disks).expect("saved");
            let devs: StdVec<Dev> = (0..n).map(|i| 10 + i as Dev).collect();
            let (got, r) = load(&sd, &mut status(), &devs, &disks);
            assert_eq!(got, n as i32);
            assert_eq!(r.md.ssdi().ssd_uuid, m.md.ssdi().ssd_uuid);
            assert_eq!(
                (r.md.ssdi().ssd_size, r.md.ssd_ondisk),
                (m.md.ssdi().ssd_size, m.md.ssd_ondisk)
            );
            for (a, b) in r.chunks.iter().zip(&m.chunks) {
                assert_eq!(a.meta.as_bytes(), b.meta.as_bytes());
            }
            let back: StdVec<&[u8]> = r.opt.iter().rev().map(|o| &o[..]).collect();
            let sent: StdVec<&[u8]> = m.opt.iter().map(|o| &o[..]).collect();
            assert_eq!(back, sent);
        }
    }

    #[test]
    #[should_panic(expected = "unknown optional metadata type")]
    fn an_unknown_optional_item_no_discipline_takes_panics_as_the_c() {
        // Kept as the C (docs/OPENBSD_BUGS.md); a boot item is the core's.
        sr_meta_opt_handler(&var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 0));
        sr_meta_opt_handler(&var_item(SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>(), 0));
    }
    std::thread_local! {
        /// What the device saw: (block, bytes, a read).
        static SEEN: core::cell::RefCell<StdVec<(Daddr, i64, bool)>> =
            const { core::cell::RefCell::new(StdVec::new()) };
        /// The block whose transfer fails.
        static FAIL_AT: core::cell::Cell<Option<Daddr>> = const { core::cell::Cell::new(None) };
    }

    /// The device's strategy: each transfer recorded, failed at [`FAIL_AT`], done.
    fn rec_strategy(t: BufRef) {
        let b = t.buf();
        SEEN.with(|s| {
            s.borrow_mut()
                .push((b.blkno(), b.bcount(), b.isset(B_READ)));
        });
        if FAIL_AT.with(core::cell::Cell::get) == Some(b.blkno()) {
            b.set_error(Some(Errno::EIO));
            b.set(B_ERROR);
        }
        crate::fs::bio::biodone(t);
    }

    #[test]
    fn a_transfer_goes_to_the_device_maxphys_at_a_time() {
        use crate::fs::testfs::{DISK_DEV, TestGlue, set_bdev_strategy, setup};
        let _g = setup();
        let _ = BUFPL.init(IPL_BIO, 0, "bufpl");
        set_bdev_strategy(Some(rec_strategy));
        let sc = test_node(&ROW, "softraid0");
        let mut buf = std::vec![7u8; 2 * MAXPHYS + 1024];
        let take = || SEEN.with(|s| core::mem::take(&mut *s.borrow_mut()));

        assert_eq!(
            sr_rw::<TestGlue>(&sc, DISK_DEV, &mut buf, 16, B_WRITE),
            Ok(())
        );
        let m = MAXPHYS as i64;
        assert_eq!(
            take(),
            [
                (16, m, false),
                (16 + m / 512, m, false),
                (16 + 2 * m / 512, 1024, false)
            ]
        );

        FAIL_AT.with(|f| f.set(Some(16 + m / 512)));
        assert_eq!(
            sr_rw::<TestGlue>(&sc, DISK_DEV, &mut buf, 16, B_READ),
            Err(Errno::EIO),
            "the first failure ends it"
        );
        assert_eq!(take(), [(16, m, true), (16 + m / 512, m, true)]);
        FAIL_AT.with(|f| f.set(None));

        let mut area = std::vec![0u8; SR_META_AREA];
        assert_eq!(
            sr_meta_native_read::<TestGlue>(&sc, DISK_DEV, &mut area),
            Ok(())
        );
        assert_eq!(take(), [(SR_META_OFFSET, SR_META_AREA as i64, true)]);
        assert_eq!(
            sr_meta_native_write::<TestGlue>(&sc, DISK_DEV, &mut area[..100]),
            Err(Errno::EIO),
            "an area too short is the C's NULL"
        );
        assert_eq!(take().len(), 0);
        set_bdev_strategy(None);
    }

    // The SCSI front (B3): the commands as the midlayer sends them, through the adapter a
    // scsibus holds and the volume's pool of units.

    use core::cell::RefCell;

    use crate::dev::scsi::scsi_base::{scsi_init, scsi_init_inquiry, scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsiconf::{
        BusShared, Done, LinkRef, SCSI_NOSLEEP, SDEV_NO_ADAPTER_TARGET, XsData,
    };

    /// A discipline whose `scsi_rw` fails and which answers its own openings.
    struct FailingDis;

    impl SrDiscipline for FailingDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Err(Errno::EIO)
        }

        fn openings(&self, _sd: &SdRef) -> Option<i32> {
            Some(7)
        }
    }

    std::thread_local! {
        /// The transfer the last command completed.
        static DONE: RefCell<Option<XsBox>> = const { RefCell::new(None) };
    }

    /// The `done` of the tests' transfers: the transfer kept for the test.
    fn capture(xs: XsBox) {
        DONE.with(|d| *d.borrow_mut() = Some(xs));
    }

    /// softraid's softc with `sd` at target `t` and its pool made, and a link of that target
    /// on a bus whose adapter is softraid's, as scsibus makes it before `dev_probe`.
    fn front(sd: &SdRef, t: u16) -> (MArc<SrSoftc>, LinkRef) {
        scsi_init();
        let sc = MArc::new(M_DEVBUF, M_WAITOK, SrSoftc::new()).expect("memory");
        sc.targets.lock()[usize::from(t)] = Some(sd.clone());
        sd.set_target(t);
        sr_iopool_init(sd);
        let mut adapter_xname = [0u8; 16];
        adapter_xname[..9].copy_from_slice(b"softraid0");
        let bus = BusShared {
            adapter: Box::new(SrAdapter::new(sd.sc().clone(), sc.clone())),
            pool: None,
            adapter_xname,
            quirks: 0,
            flags: 0,
            openings: 0,
            buswidth: SR_MAX_LD as u16,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 1,
            bus_unit: 0,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        let link = LinkRef::new(ScsiLink::new(bus, t, 0), M_WAITOK).expect("link");
        (sc, link)
    }

    /// A transfer of `link` (its unit from the volume's pool), set by `f` and sent to the
    /// adapter; the transfer it completed.
    fn run(link: &LinkRef, f: impl FnOnce(&mut ScsiXfer)) -> XsBox {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a unit");
        f(&mut xs);
        xs.done = Done::Call(capture);
        link.bus.adapter.scsi_cmd(xs);
        DONE.with(|d| d.borrow_mut().take()).expect("completed")
    }

    /// The CDB `cdb` into `xs`.
    fn cdb(xs: &mut ScsiXfer, cdb: &[u8]) {
        xs.cmd.opcode = cdb[0];
        xs.cmd.bytes[..cdb.len() - 1].copy_from_slice(&cdb[1..]);
        xs.cmdlen = cdb.len();
    }

    #[test]
    fn a_volume_s_link_takes_its_pool_and_openings() {
        let sd = volume(3, 1, 1);
        let (sc, link) = front(&sd, 1);
        let adapter = SrAdapter::new(sd.sc().clone(), sc.clone());
        assert!(!link.has_pool());
        assert_eq!(adapter.dev_probe(&link), Ok(()));
        assert!(link.has_pool());
        assert!(MArc::ptr_eq(link.pool(), &sd.iopool().expect("a pool")));
        assert_eq!(link.openings.load(Ordering::Relaxed), 3, "sd_max_wu");
        // No volume at target 2.
        let other = LinkRef::new(ScsiLink::new(link.bus.clone(), 2, 0), M_WAITOK).expect("link");
        assert_eq!(adapter.dev_probe(&other), Err(Errno::ENODEV));
        assert!(!other.has_pool());
        // A discipline's own openings.
        let sd7 = volume_of(Box::new(FailingDis), 2, 1, 1);
        let (sc7, link7) = front(&sd7, 3);
        assert_eq!(sr_scsi_probe(&sc7, &link7), Ok(()));
        assert_eq!(link7.openings.load(Ordering::Relaxed), 7);
    }

    #[test]
    fn the_emulated_commands_complete_at_once() {
        let sd = volume(2, 1, 1);
        let (sc, link) = front(&sd, 1);
        sr_scsi_probe(&sc, &link).expect("probed");
        {
            let mut st = sd.state.lock();
            st.io.vendor[..7].copy_from_slice(b"OPENBSD");
            st.io.product[..7].copy_from_slice(b"SR RAID");
            st.io.revision[..3].copy_from_slice(b"006");
        }

        let xs = run(&link, |xs| cdb(xs, &[TEST_UNIT_READY, 0, 0, 0, 0, 0]));
        assert_eq!((xs.error, xs.resid), (XS_NOERROR, 0));
        assert_eq!(sd.state.lock().wu_pending, 1, "the transfer holds its unit");
        scsi_xs_put(xs);
        assert_eq!(sd.state.lock().wu_pending, 0, "the unit is back");

        let xs = run(&link, |xs| {
            let buf = MArray::new(M_DEVBUF, M_WAITOK, size_of::<ScsiInquiryData>(), |_| 0)
                .expect("memory");
            scsi_init_inquiry(xs, 0, 0, buf);
            xs.datalen = size_of::<ScsiInquiryData>();
        });
        assert_eq!(xs.error, XS_NOERROR);
        let XsData::Owned(data) = &xs.data else {
            panic!("the midlayer's buffer");
        };
        let inq: &ScsiInquiryData = pod::view(&data[..], 0).expect("an inquiry");
        assert_eq!(inq.device, T_DIRECT);
        assert_eq!(&inq.vendor[..7], b"OPENBSD");
        assert_eq!(&inq.product[..7], b"SR RAID");
        assert_eq!(&inq.revision[..3], b"006");
        scsi_xs_put(xs);

        let xs = run(&link, |xs| {
            cdb(xs, &[READ_CAPACITY, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            xs.data = XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, 8, |_| 0).expect("memory"));
            xs.datalen = 8;
        });
        assert_eq!(xs.error, XS_NOERROR);
        let XsData::Owned(data) = &xs.data else {
            panic!("the midlayer's buffer");
        };
        assert_eq!(_4btol(&data[..4]), 99, "the last block of 100");
        assert_eq!(_4btol(&data[4..8]), 512);
        scsi_xs_put(xs);

        for c in [
            &[START_STOP, 0, 0, 0, 1, 0][..],
            &[SYNCHRONIZE_CACHE, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
        ] {
            let xs = run(&link, |xs| cdb(xs, c));
            assert_eq!(xs.error, XS_NOERROR, "opcode {:#x}", c[0]);
            scsi_xs_put(xs);
        }
        let st = sd.state.lock();
        assert_eq!((st.wu_pending, st.wu_freeq.len()), (0, 2));
        assert!(!st.sync, "the sync is over");
    }

    #[test]
    fn a_failed_command_completes_with_the_sense_or_a_stuffup() {
        let sd = volume(2, 1, 1);
        let (sc, link) = front(&sd, 1);
        sr_scsi_probe(&sc, &link).expect("probed");

        // TEST UNIT READY of an offline volume: its sense data, then cleared.
        sd.state.lock().vol_status = BIOC_SVOFFLINE;
        let xs = run(&link, |xs| cdb(xs, &[TEST_UNIT_READY, 0, 0, 0, 0, 0]));
        assert_eq!(xs.error, XS_SENSE);
        assert_eq!(
            (xs.sense.error_code, xs.sense.flags, xs.sense.add_sense_code),
            (SSD_ERRCODE_CURRENT, SKEY_NOT_READY, 0x04)
        );
        assert_eq!(sd.state.lock().sense.error_code, 0, "cleared");
        scsi_xs_put(xs);

        // A command the volume does not emulate, with no sense: a stuffup.
        let xs = run(&link, |xs| cdb(xs, &[0x5a, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);

        // A read the discipline refuses.
        let sd2 = volume_of(Box::new(FailingDis), 2, 1, 1);
        let (sc2, link2) = front(&sd2, 4);
        sr_scsi_probe(&sc2, &link2).expect("probed");
        let xs = run(&link2, |xs| cdb(xs, &[READ_10, 0, 0, 0, 0, 1, 0, 0, 1, 0]));
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        assert!(
            sd2.state
                .lock()
                .unit(sr_io_wu(xs.io.expect("its unit")))
                .xs
                .is_none()
        );
        scsi_xs_put(xs);
        assert_eq!(sd2.state.lock().wu_pending, 0);
    }

    #[test]
    fn a_volume_being_deleted_fails_its_io() {
        let sd = volume(1, 1, 1);
        let (sc, link) = front(&sd, 5);
        sr_scsi_probe(&sc, &link).expect("probed");
        let line = "softraid0: sdel42 device is being deleted, failing io\n";
        let before = crate::testutil::printf_count(line);
        {
            let mut st = sd.state.lock();
            st.io.devname = [0; 32];
            st.io.devname[..6].copy_from_slice(b"sdel42");
            st.deleted = true;
        }
        let xs = run(&link, |xs| cdb(xs, &[WRITE_10, 0, 0, 0, 0, 1, 0, 0, 1, 0]));
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        assert_eq!(crate::testutil::printf_count(line), before + 1);
        let w = sr_io_wu(xs.io.expect("its unit"));
        assert_eq!(sd.state.lock().unit(w).state, SR_WU_FREE, "never started");
        scsi_xs_put(xs);
        assert_eq!(sd.state.lock().wu_pending, 0);
    }

    #[test]
    fn taking_the_pool_breaks_the_volume_s_cycle() {
        let sd = volume(1, 1, 1);
        let (sc, link) = front(&sd, 6);
        sr_scsi_probe(&sc, &link).expect("probed");
        // The softc's target table, the pool's source: two handles besides the test's.
        assert_eq!(MArc::count(&sd), 3);
        sc.targets.lock()[6] = None;
        drop(link);
        let pool = sd.take_iopool().expect("its pool");
        assert!(sd.iopool().is_none());
        assert_eq!(MArc::count(&sd), 2, "the pool's source still holds it");
        drop(pool);
        assert_eq!(MArc::count(&sd), 1, "the cycle is gone");
        assert!(sd.set_iopool(scsi_iopool_init(None, M_WAITOK).expect("a pool")));
        assert!(!sd.set_iopool(scsi_iopool_init(None, M_WAITOK).expect("a pool")));
    }
}
/* </TESTS> */

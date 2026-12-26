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
 * Copyright (c) 2014 Joel Sing <jsing@openbsd.org>
 * Copyright (c) 2009 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2009 Jordan Hargrave <jordan@openbsd.org>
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
//! RAID 5, a discipline of softraid(4): a volume of `n` chunks keeps its data in strips of
//! `ssd_strip_size` bytes (`MAXPHYS`) dealt over `n - 1` chunks per row, and one parity strip
//! per row (the XOR of the row's data strips) on a chunk that rotates left asymmetrically
//! from the last. A read of a strip on a missing chunk is rebuilt from the other chunks of
//! its row; a write reads what it needs for the new parity in a second work unit that runs
//! before it (the C's "collision"); a rebuild regenerates the missing chunk strip by strip.
//! The parity machinery (the reads folded into a block, the second unit, the copy of rebuilt
//! bytes into the transfer) is shared with RAID 6 ([`sr_parity_addio`],
//! [`sr_parity_intr`], [`sr_parity_reads`], [`sr_parity_schedule`],
//! [`sr_parity_copyout`]).
//!
//! Upstream: sys/dev/softraid_raid5.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_raid5.rs@e8249449d905
//!
//! ## Deviations
//! - The C's `return (1)` and `sr_raid5_addio`'s `-1` are `Err(Errno::EIO)`;
//!   `sr_raid5_create` and `sr_raid5_init` keep their `EINVAL`.
//! - A transfer's range for collisions starts at its first strip's row: the C sets
//!   `swu_blk_start` while it is 0, so a transfer that crosses from row 0 into row 1 was
//!   given row 1's start and did not collide with I/O to row 0 (docs/OPENBSD_BUGS.md).
//! - `sr_raid_recreate_wu` of a write's second unit (`SR_WUF_DISCIPLINE`) or of a rebuild's
//!   units no longer dereferences their NULL `swu_xs` in `sr_validate_io`: a volume gone
//!   offline still fails ("could not requeue I/O", as the C's offline test gives), the read
//!   unit is rebuilt by the write after it, the rebuild's write from its step
//!   (docs/OPENBSD_BUGS.md).
//! - A write re-run by `sr_raid_recreate_wu` keeps its place in the collision chain: its
//!   reads go to the unit before it (or to a new one put there), where the C queued the
//!   write on `sd_wu_defq` a second time and chained a new read unit behind the failed unit,
//!   which made the chain a loop (bug 4 of the brief; docs/OPENBSD_BUGS.md).
//! - The blocks the C leaks on an error path are owned: a parity block whose reads cannot be
//!   queued, a rebuild strip's block when `sr_raid5_regenerate` fails, are freed with their
//!   ccbs.
//! - `sr_raid5_xor` works on byte slices; like the C's 32-bit loop it XORs `len & !3` bytes.
//! - A transfer whose data the kernel holds only as an address it has not mapped (a crash
//!   dump's pages) is refused (`EIO`), as RAID 1's; softraid's own transfers
//!   (`sr_rebuild`'s) never reach RAID 5, whose rebuild is its own, and a write or a
//!   degraded read of one fails.
//! - `sr_raid5_scrub` is `#if 0` in the C and is not written.
//! - `DNPRINTF` calls are left out (`SR_DEBUG` is not configured).
//! - A rebuild step locks the row it rebuilds: the C's `swu_blk_start = (strip_no /
//!   chunk_count) * row_size` divides the chunk's strip, which is already the row, by the
//!   data chunks once more, so the step for row `R` locked row `R / (n - 1)` and a client
//!   write to row `R` was not deferred behind it: the rebuilt chunk got a stale strip and
//!   was then marked online (docs/OPENBSD_BUGS.md).
//! - The rebuild of a volume of fewer than two data chunks does nothing (the C divides by
//!   zero; `createraid` never makes one).
//! - A negative `ssd_rebuild` (only in foreign or crafted metadata) resumes the rebuild at
//!   strip 0: the C's loop started at the negative strip it gives, reading and writing
//!   blocks before the chunks' data area (`SR_DATA_OFFSET`, block 528): with 64 KB strips
//!   (128 blocks), restarts -1 to -3 land in the boot blocks and the boot loader (blocks
//!   80-527), -4 in the metadata (16-79) and the loader, and -5 or lower below block 16 or
//!   at a negative block number (docs/OPENBSD_BUGS.md). The "resuming rebuild" line is
//!   printed as the C's.
//! - A write's parity is planned per row, not per strip ([`ParityPlan`]): the C gives each
//!   strip its own parity write over its own range of the parity chunk, made with the other
//!   strips' old data, so two strips of one transfer in the same row, which overlap on the
//!   parity chunk when the strip is smaller than the transfer, each wrote a wrong parity
//!   there and the last one won (docs/OPENBSD_BUGS.md). Here the strips of a row whose
//!   ranges overlap share one parity block, written once; its reads are chosen per piece of
//!   its range by the C's four cases, the chunks written on the piece in the strip's place.
//!   `sr_raid5_create` never makes such a volume (its strip is `MAXPHYS`, the largest
//!   transfer); only an assembled volume's metadata can claim a smaller strip. With
//!   `MAXPHYS` strips every plan is one strip, and the I/O is the C's. A strip that does not
//!   end on a block (the last of a transfer whose length is not whole blocks, which only
//!   `SCIOCCOMMAND` can send) keeps its own plan, as the C: its data and parity writes both
//!   fail on the chunk.
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` whose `sd_*` cells
//!   `sr_raid5_discipline_init` filled, `sr5_strip_bits` a cell of its union, and the I/O
//!   reached the chunks through a `Raid5Io` trait over `Raid5Buf` pointers (an `unsafe`
//!   constructor). Here RAID 5 is [`Raid5`], an implementer of [`SrDiscipline`] holding the
//!   strip shift and the rebuild's step; the bytes are owned blocks (`CcbData::Owned`) and
//!   a read names where its bytes go by the ccb that owns the target
//!   ([`XorTo`](crate::dev::softraidvar::XorTo)), so the interrupt folds into memory the
//!   state's lock guards and never touches the transfer (U208).
//! - A degraded read (a transfer one of whose strips is on a missing chunk) reads every
//!   strip into owned blocks folded into an accumulator its first read ccb holds; once the
//!   unit is done the accumulator is copied into the transfer in thread context
//!   ([`sr_parity_copyout`]): one allocation, one copy and one more pair of the state's lock
//!   than the C, which XORs into `xs->data` at `splbio` (N12's row). A write copies the new
//!   data into its parity blocks (`memcpy(xorbuf, data)`) with the lock left, the
//!   transfer taken out of its unit meanwhile; the C copies at the same point.
//! - The I/O path builds the ccbs and decides the collision in one section of the state's
//!   lock (a write in two: the check and the build); the C raises `splbio` per ccb and once
//!   more to defer the write. `sr_raid_recreate_wu`'s predecessor of a write is found by a
//!   walk of the units, O(`sd_max_wu`), on that error path only.
//! - Costs above the C's, N12's: the blocks a read without a target (`sr_parity_addio`
//!   with no data), a degraded read's accumulator ([`fold_read`]) and a rebuild step's
//!   parity block (`raid5_build_rebuild`) are allocated and zeroed (up to a strip, 64 KB)
//!   inside the state's spin lock at `IPL_BIO`, where the C allocates with no lock; and
//!   [`parity_blocks`] copies each strip's new data before the lock is taken, so a write
//!   to a volume whose parity chunk is offline copies blocks the C skips (`goto
//!   data_write`) and drops them. Moving them out needs the plan's chunk states before
//!   the lock, which the C reads at each strip.
//! - A plan of more than one strip (a strip smaller than the transfer, never one
//!   `sr_raid5_create` makes) costs other I/O than the C's per strip: a row the transfer
//!   covers whole reads nothing in case 1 (the C reads every other chunk per strip), and a
//!   row it covers in part reads per piece of the plan's range, up to three pieces, where
//!   the C reads per strip; each strip's data is copied once more to be XORed into the
//!   block ([`plan_data`]). The strips and the plans are two vectors made before the lock
//!   ([`StripWalk::plans`]); the pieces are found by a walk of the plan's strips per piece,
//!   O(strips²) per plan with no allocation.
//! - The strip arithmetic is [`StripWalk`] (shared with RAID 6) and [`Raid5Geom`]; the state
//!   machines are pure functions the tests walk through, as RAID 1's; the volume's
//!   transition table is RAID 1's ([`raid1_vol_transition_ok`]), which the C repeats.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering};
use core::{mem, ptr};

use hal::mem::malloc::MArray;
use hal::sync::mutex::MutexedGuard;
use hal::sync::sleep::{INFSLP, PRIBIO, PWAIT, tsleep_nsec};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Daddr;
use sysdefs::dev::biovar::{
    BIOC_SDHOTSPARE, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDSCRUB, BIOC_SVDEGRADED,
    BIOC_SVOFFLINE, BIOC_SVONLINE, BIOC_SVREBUILD, BIOC_SVSCRUB, BiocCreateraid,
};
use sysdefs::dev::softraidvar::{SR_META_DIRTY, SrMetadata};

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::device::Device;
use crate::dev::scsi::scsiconf::{
    SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_NOSLEEP, XS_DRIVER_STUFFUP, XS_NOERROR,
};
use crate::dev::softraid::{
    sr_block_get, sr_ccb_done, sr_ccb_rw, sr_chunk_states, sr_error, sr_kick, sr_rebuild_percent,
    sr_schedule_wu, sr_scsi_wu_get, sr_scsi_wu_put, sr_validate_io, sr_validate_stripsize,
    sr_wu_chan, sr_wu_done, sr_wu_enqueue_ccb, sr_wu_release_ccbs,
};
use crate::dev::softraid_raid1::raid1_vol_transition_ok;
use crate::dev::softraidvar::{
    CcbData, CcbId, CcbOpaque, Discipline, DisciplineKind, Printed, SR_CAP_AUTO_ASSEMBLE,
    SR_CAP_REBUILD, SR_CAP_REDUNDANT, SR_CAP_SYSTEM_DISK, SR_CCB_OK, SR_CCBF_FREEBUF,
    SR_MAX_STATES, SR_MD_RAID5, SR_RAID5_NOWU, SR_WU_DEFERRED, SR_WU_FAILED, SR_WU_INPROGRESS,
    SR_WU_REQUEUE, SR_WU_RESTART, SR_WUF_DISCIPLINE, SR_WUF_REBUILD, SR_WUF_REBUILDIOCOMP,
    SR_WUF_WAKEUP, ScState, SdRef, SdState, SrDiscipline, SrMetaSaveFn, WuId, WuQueue, WuXs,
    XferInfo, XorOpaque, XorTo,
};
use crate::fs::buf::MAXPHYS;
use sysdefs::base::param::DEV_BSHIFT;
use sysdefs::base::param::DEV_BSIZE;

/// The state's lock, held.
pub(crate) type Guard<'a> = MutexedGuard<'a, SdState>;

/// `q ^= gn * d` over two slices (RAID 6's `sr_raid6_xorq`), the factor `gn` last.
pub(crate) type MulFold = fn(&mut [u8], &[u8], u8);

/// One strip of a transfer: the C's `strip_no`, `offset`, `length` and `data` of one turn of
/// `sr_raid5_rw`'s and `sr_raid6_rw`'s loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Strip {
    /// `strip_no`: the strip's number in the volume.
    pub(crate) no: i64,
    /// `strip_no / no_chunk`: its row.
    pub(crate) row: i64,
    /// `lba`: its block on its chunk (relative to the data area).
    pub(crate) lba: Daddr,
    /// `length`: the bytes of the transfer in it.
    pub(crate) len: usize,
    /// Where those bytes are in the transfer's data (the C's `data` cursor).
    pub(crate) off: usize,
}

/// The strips a transfer touches, in order: the C's `lbaoffs`, `datalen` and `data` with
/// their updates.
#[derive(Clone, Debug)]
pub(crate) struct StripWalk {
    /// `strip_bits`.
    strip_bits: u32,
    /// `no_chunk`: the data chunks of a row (not 0).
    no_chunk: i64,
    /// `lbaoffs`: the next byte of the volume.
    lbaoffs: i64,
    /// `datalen`: the bytes left.
    left: i64,
    /// The bytes done.
    off: usize,
}

impl StripWalk {
    /// The walk of `datalen` bytes at block `blkno` (not negative) of a volume of `no_chunk`
    /// data chunks per row and strips of `1 << strip_bits` bytes; `None` when there is no
    /// data chunk, the strip is not a whole number of blocks, or the transfer's end in bytes
    /// does not fit a `daddr_t`.
    pub(crate) fn new(
        strip_bits: u32,
        no_chunk: i64,
        blkno: Daddr,
        datalen: usize,
    ) -> Option<Self> {
        if no_chunk < 1 || !(DEV_BSHIFT..32).contains(&strip_bits) {
            return None;
        }
        let lbaoffs = blkno.checked_mul(DEV_BSIZE as i64)?;
        let left = i64::try_from(datalen).ok()?;
        lbaoffs.checked_add(left)?;
        // The rows' blocks fit a daddr_t as well.
        no_chunk.checked_mul(1 << strip_bits)?;
        Some(Self {
            strip_bits,
            no_chunk,
            lbaoffs,
            left,
            off: 0,
        })
    }

    /// `row_size`: the blocks of a row's data.
    pub(crate) fn row_size(&self) -> i64 {
        (self.no_chunk << self.strip_bits) >> DEV_BSHIFT
    }

    /// The transfer's range for collisions ("XXX big hammer.. exclude I/O from entire
    /// stripe"): from its first strip's row to the end of its last's (`None`: no strip).
    pub(crate) fn rows(&self) -> Option<(Daddr, Daddr)> {
        let row_size = self.row_size();
        let mut first = None;
        let mut last = 0;
        for s in self.clone() {
            first.get_or_insert(s.row);
            last = s.row;
        }
        let first = first?;
        Some((first * row_size, last * row_size + (row_size - 1)))
    }
}

impl Iterator for StripWalk {
    type Item = Strip;

    fn next(&mut self) -> Option<Strip> {
        if self.left <= 0 {
            return None;
        }
        let strip_size = 1i64 << self.strip_bits;
        let strip_no = self.lbaoffs >> self.strip_bits;
        let strip_offs = self.lbaoffs & (strip_size - 1);
        let row = strip_no / self.no_chunk;
        let offset = (row << self.strip_bits) + strip_offs;
        // get size remaining in this stripe
        let length = (strip_size - strip_offs).min(self.left);
        let s = Strip {
            no: strip_no,
            row,
            lba: offset >> DEV_BSHIFT,
            len: usize::try_from(length).ok()?,
            off: self.off,
        };
        // advance to next block
        self.lbaoffs += length;
        self.left -= length;
        self.off += s.len;
        Some(s)
    }
}

impl StripWalk {
    /// The transfer's strips and its parity plans, in order: a strip joins the plan before
    /// it when its range on the chunks overlaps the plan's (which puts both in one row,
    /// whose band of the chunks no other row shares); otherwise it starts a plan of its own.
    /// The strips of a row are consecutive, the first from its offset to the strip's end,
    /// the others from the strip's start: only two of them can miss each other, so the
    /// plan before is the only one a strip can overlap. A strip that does not end on a
    /// block (the last of a transfer whose length is not whole blocks: `SCIOCCOMMAND`'s,
    /// which `sr_validate_io` does not refuse) keeps a plan of its own, the C's: its data
    /// write fails on the chunk, and so does its parity write.
    pub(crate) fn plans(self) -> (Vec<Strip>, Vec<ParityPlan>) {
        let strips: Vec<Strip> = self.collect();
        let mut plans: Vec<ParityPlan> = Vec::new();
        let whole = |s: &Strip| s.len.is_multiple_of(DEV_BSIZE);
        for (k, s) in strips.iter().enumerate() {
            let (lo, hi) = byte_range(s.lba, s.len);
            if let Some(p) = plans.last_mut()
                && whole(s)
                && p.of(&strips).iter().all(whole)
            {
                let (plo, phi) = byte_range(p.lba, p.len);
                if lo < phi && plo < hi {
                    let (lo, hi) = (lo.min(plo), hi.max(phi));
                    p.lba = lo >> DEV_BSHIFT;
                    p.len = usize::try_from(hi - lo).unwrap_or(usize::MAX);
                    p.strips.end = k + 1;
                    continue;
                }
            }
            plans.push(ParityPlan {
                lba: s.lba,
                len: s.len,
                strips: k..k + 1,
            });
        }
        (strips, plans)
    }
}

/// The bytes `len` from block `lba` of a chunk cover, as offsets on the chunk.
fn byte_range(lba: Daddr, len: usize) -> (i64, i64) {
    let lo = lba << DEV_BSHIFT;
    (
        lo,
        lo.saturating_add(i64::try_from(len).unwrap_or(i64::MAX)),
    )
}

/// One parity range of a write: the strips of one row whose ranges overlap on the row's
/// parity chunk, and the range they cover there, whose parity is made once from all of
/// them (docs/OPENBSD_BUGS.md: the C plans each strip alone, and two strips of one row
/// overlap when the strip is smaller than the transfer). With `MAXPHYS` strips, every
/// volume `sr_raid5_create` makes, a plan is one strip: the C's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParityPlan {
    /// The range's first block on the chunks (relative to the data area).
    pub(crate) lba: Daddr,
    /// Its length in bytes.
    pub(crate) len: usize,
    /// Its strips, consecutive in the transfer: their indices among its strips.
    pub(crate) strips: Range<usize>,
}

impl ParityPlan {
    /// Where strip `s`, one of the plan's, starts in the plan's range (in bytes).
    pub(crate) fn at(&self, s: &Strip) -> usize {
        usize::try_from((s.lba - self.lba) << DEV_BSHIFT).unwrap_or(usize::MAX)
    }

    /// The plan's strips among the transfer's `strips`.
    pub(crate) fn of<'a>(&self, strips: &'a [Strip]) -> &'a [Strip] {
        strips.get(self.strips.clone()).unwrap_or_default()
    }

    /// The pieces of the plan's range between its strips' edges, in order, as offsets in
    /// the range: on each piece every strip of the plan is written whole or not at all. The
    /// strips of a plan of more than one end on blocks ([`StripWalk::plans`]), so a piece
    /// starts on a block of the chunks; a lone strip is one piece.
    pub(crate) fn pieces<'a>(
        &'a self,
        strips: &'a [Strip],
    ) -> impl Iterator<Item = (usize, usize)> + 'a {
        let mine = self.of(strips);
        let mut u = 0;
        core::iter::from_fn(move || {
            if u >= self.len {
                return None;
            }
            let v = mine
                .iter()
                .flat_map(|s| {
                    let a = self.at(s);
                    [a, a.saturating_add(s.len)]
                })
                .filter(|&e| e > u)
                .min()
                .unwrap_or(self.len)
                .min(self.len);
            let piece = (u, v);
            u = v;
            Some(piece)
        })
    }

    /// The plan's strips written over piece `(u, v)` of [`ParityPlan::pieces`].
    pub(crate) fn writes<'a>(
        &'a self,
        strips: &'a [Strip],
        (u, v): (usize, usize),
    ) -> impl Iterator<Item = &'a Strip> + 'a {
        self.of(strips).iter().filter(move |s| {
            let a = self.at(s);
            a <= u && v <= a.saturating_add(s.len)
        })
    }
}

/// RAID 5's geometry: the strip shift and the data chunks of a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Raid5Geom {
    /// `sr5_strip_bits`.
    pub(crate) strip_bits: u32,
    /// `no_chunk`: `ssd_chunk_no - 1`.
    pub(crate) no_chunk: i64,
}

impl Raid5Geom {
    /// The data chunk and the parity chunk of strip `strip_no`, with a left asymmetric
    /// parity assignment.
    pub(crate) fn chunks(&self, strip_no: i64) -> (usize, usize) {
        let n = self.no_chunk;
        let mut chunk = strip_no % n;
        let parity = n - (strip_no / n) % (n + 1);
        if chunk >= parity {
            chunk += 1;
        }
        (chunk as usize, parity as usize)
    }
}

/// Who gets the reads of a parity write (its second unit) and what to give back once it is
/// scheduled: [`sr_parity_reads`]'s answer, [`sr_parity_schedule`]'s input.
#[derive(Clone, Copy)]
pub(crate) struct ParityReads {
    /// The unit the reads go to (`None`: none could be had).
    pub(crate) r: Option<WuId>,
    /// The unit taken from the pool for it (`wu_r`), given back when unused.
    fresh: Option<WuId>,
    /// The write is re-run by `sr_raid_recreate_wu` (`SR_WU_REQUEUE`): it stays deferred
    /// where it is.
    requeue: bool,
}

/// RAID 5's functions and state (`mdd_raid5`).
pub struct Raid5 {
    /// `sr5_strip_bits`: the strip size's shift, set by create or assemble before the volume
    /// takes I/O.
    strip_bits: AtomicU32,
    /// The rebuild's step in flight: its chunk, block and length, for the step's write unit
    /// rebuilt by `sr_raid_recreate_wu` (written and read under the state's lock).
    step_chunk: AtomicUsize,
    /// Its block on the chunk.
    step_lba: AtomicI64,
    /// Its length in bytes.
    step_len: AtomicUsize,
}

impl Raid5 {
    /// `sr_raid5_init`: the strip shift and the ccb budget (one per chunk) from the
    /// metadata `md`.
    ///
    /// # Errors
    ///
    /// `EINVAL`: the strip size is not a power of two multiple of `DEV_BSIZE`.
    fn init(&self, sd: &Discipline, ss: &mut ScState, md: &SrMetadata) -> Result<(), Errno> {
        let i = md.ssdi();
        // Initialise runtime values.
        let Some(bits) = sr_validate_stripsize(i.ssd_strip_size) else {
            sr_error(ss, format_args!("invalid strip size"));
            return Err(Errno::EINVAL);
        };
        self.strip_bits.store(bits, Ordering::Relaxed);
        sd.set_max_ccb_per_wu(i.ssd_chunk_no);
        Ok(())
    }

    /// The geometry of a volume of `chunk_no` chunks (`None`: fewer than two data chunks).
    fn geom(&self, chunk_no: u32) -> Option<Raid5Geom> {
        let no_chunk = i64::from(chunk_no) - 1;
        (no_chunk >= 1).then(|| Raid5Geom {
            strip_bits: self.strip_bits.load(Ordering::Relaxed),
            no_chunk,
        })
    }

    /// The ccbs of a client read of `x` (its data at kernel address `data`) into unit `w`,
    /// then the unit scheduled. A strip on a working chunk is one read; one on a missing
    /// chunk is regenerated from every other chunk of its row (`sr_raid5_regenerate`), the
    /// whole transfer then going through the accumulator.
    #[allow(
        clippy::too_many_arguments,
        reason = "sr_raid5_rw's locals, with the state's section of the lock"
    )]
    fn read(
        sd: &SdRef,
        mut st: Guard<'_>,
        w: WuId,
        g: Raid5Geom,
        walk: StripWalk,
        x: XferInfo,
        data: usize,
    ) -> Result<(), Errno> {
        let n = st.io.chunk_no as usize;
        let degraded = {
            let mut v = walk.clone();
            v.any(|s| !chunk_online(st.io.status(g.chunks(s.no).0)))
        };
        let mut holder = None;
        for s in walk {
            let (chunk, _) = g.chunks(s.no);
            let done = match st.io.status(chunk) {
                // Chunk is online, issue a single read request.
                BIOC_SDONLINE | BIOC_SDSCRUB if !degraded => data
                    .checked_add(s.off)
                    .and_then(|a| {
                        sr_parity_addio(
                            sd,
                            &mut st,
                            w,
                            chunk,
                            s.lba,
                            s.len,
                            Some(CcbData::Addr(a)),
                            x.flags,
                            0,
                            no_opaque,
                        )
                    })
                    .map(drop),
                BIOC_SDONLINE | BIOC_SDSCRUB => fold_read(
                    sd,
                    &mut st,
                    w,
                    chunk,
                    &s,
                    &mut holder,
                    x.datalen,
                    true,
                    None,
                ),
                BIOC_SDOFFLINE | BIOC_SDREBUILD | BIOC_SDHOTSPARE => {
                    // sr_raid5_regenerate: xor the data and parity of every other chunk,
                    // which must be online.
                    (0..n).filter(|&i| i != chunk).try_for_each(|i| {
                        if !chunk_online(st.io.status(i)) {
                            return None;
                        }
                        fold_read(sd, &mut st, w, i, &s, &mut holder, x.datalen, true, None)
                    })
                }
                _ => {
                    drop(st);
                    printf(format_args!(
                        "{}: is offline, can't read\n",
                        sd.sc().xname()
                    ));
                    return Err(Errno::EIO);
                }
            };
            if done.is_none() {
                return Err(Errno::EIO);
            }
        }
        sr_schedule_wu(sd, st, w);
        Ok(())
    }

    /// The ccbs of a client write of `x` (its data at kernel address `data`, its transfer
    /// `xs` taken out of unit `w` by the caller, the lock left): the new data copied into a
    /// parity block per strip with the lock left (`memcpy(xorbuf, data)`), then in one
    /// section the writes into `w` and the reads that make the new parity into its second
    /// unit, and the collision decided ([`sr_parity_schedule`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "sr_raid5_rw's locals, the transfer out of its unit"
    )]
    fn write(
        sd: &SdRef,
        w: WuId,
        g: Raid5Geom,
        walk: StripWalk,
        x: XferInfo,
        data: usize,
        xs: WuXs,
        requeue: bool,
        devname: [u8; 32],
    ) -> Result<(), Errno> {
        let fresh = sr_scsi_wu_get(sd, SCSI_NOSLEEP);
        if fresh.is_none() && !requeue {
            printf(format_args!(
                "{}: {} failed to get read work unit",
                sd.sc().xname(),
                Str(&devname)
            ));
            sd.state.lock().unit(w).xs = xs;
            return Err(Errno::EIO);
        }
        let (strips, plans) = walk.plans();
        let mut bufs = parity_blocks(&xs, &strips, &plans);
        let mut st = sd.state.lock();
        st.unit(w).xs = xs;
        let rd = sr_parity_reads(&mut st, w, requeue, fresh);
        let built = raid5_build_write(sd, &mut st, w, rd.r, g, &strips, &plans, &mut bufs, x, data);
        if built.is_none() {
            drop(st);
            // wu is unwound by sr_wu_put
            if let Some(r) = fresh {
                sr_scsi_wu_put(sd, r);
            }
            return Err(Errno::EIO);
        }
        sr_parity_schedule(sd, st, w, rd);
        Ok(())
    }

    /// A unit without a transfer given to `sd_scsi_rw` again by `sr_raid_recreate_wu`: a
    /// write's reads (rebuilt by the write after it in the chain) or a rebuild's units (the
    /// write rebuilds the step). The C's `sr_validate_io` fails an offline volume before it
    /// looks at the transfer, which is all it can do here too.
    fn rw_own(&self, sd: &SdRef, mut st: Guard<'_>, w: WuId) -> Result<(), Errno> {
        if st.vol_status == BIOC_SVOFFLINE {
            return Err(Errno::EIO);
        }
        let flags = st.unit(w).flags;
        if flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD) == 0 {
            drop(st);
            kpanic(format_args!(
                "{}: sr_raid5_rw: wu {} has no transfer",
                sd.sc().xname(),
                w.0
            ));
        }
        if flags & SR_WUF_REBUILD == 0 || flags & SR_WUF_WAKEUP == 0 {
            return Ok(());
        }
        let (chunk, lba, len) = (
            self.step_chunk.load(Ordering::Relaxed),
            self.step_lba.load(Ordering::Relaxed),
            self.step_len.load(Ordering::Relaxed),
        );
        let rd = sr_parity_reads(&mut st, w, true, None);
        let Some(r) = rd.r else {
            return Err(Errno::EIO);
        };
        if raid5_build_rebuild(sd, &mut st, r, w, chunk, lba, len).is_none() {
            return Err(Errno::EIO);
        }
        sr_parity_schedule(sd, st, w, rd);
        Ok(())
    }
}

/// `sr_raid5_discipline_init`: RAID 5's functions and words (two units more than the I/O
/// needs, for the rebuild).
pub fn sr_raid5_discipline_init() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Raid5 {
            strip_bits: AtomicU32::new(0),
            step_chunk: AtomicUsize::new(0),
            step_lba: AtomicI64::new(0),
            step_len: AtomicUsize::new(0),
        }),
        name: "RAID 5",
        r#type: SR_MD_RAID5,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REBUILD | SR_CAP_REDUNDANT,
        max_wu: SR_RAID5_NOWU + 2,
    }
}

/// The size in blocks of a parity volume of `data_chunks` data chunks of `coerced_size`
/// blocks: the chunk size truncated to a whole number of strips of `strip_size` bytes,
/// times the data chunks (in the C's unsigned arithmetic).
pub(crate) fn parity_volume_size(coerced_size: i64, strip_size: u32, data_chunks: usize) -> i64 {
    let strip_blocks = u64::from(strip_size) >> DEV_BSHIFT;
    ((coerced_size as u64) & !(strip_blocks.wrapping_sub(1))).wrapping_mul(data_chunks as u64)
        as i64
}

/// Whether a chunk may go from `old_state` to `new_state` (`BIOC_SD*`); `old_state ==
/// new_state` is the caller's early exit. The nested `switch` of
/// `sr_raid5_set_chunk_state`.
fn raid5_chunk_transition_ok(old_state: i32, new_state: i32) -> bool {
    match old_state {
        BIOC_SDONLINE => matches!(new_state, BIOC_SDOFFLINE | BIOC_SDSCRUB),
        BIOC_SDOFFLINE => new_state == BIOC_SDREBUILD,
        BIOC_SDSCRUB | BIOC_SDREBUILD => matches!(new_state, BIOC_SDONLINE | BIOC_SDOFFLINE),
        _ => false,
    }
}

/// `sr_raid5_set_chunk_state`: chunk `c` to `new_state` (`BIOC_SD*`) if the state machine
/// allows it (else `panic(9)`), the volume's state recomputed and the metadata's save asked
/// for; under the state's lock ("this only happens in error path").
pub fn sr_raid5_set_chunk_state(sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
    let old_state = st.io.status(c);
    // multiple IOs to the same chunk that fail will come through here
    if old_state == new_state {
        return;
    }
    if !raid5_chunk_transition_ok(old_state, new_state) {
        kpanic(format_args!(
            "{}: {}: {}: invalid chunk state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            Str(&st.io.chunks.get(c).map_or([0; 32], |ch| ch.devname)),
            old_state,
            new_state
        ));
    }
    st.io.set_status(c, new_state);
    sd.dis.set_vol_state(sd, st);
    st.must_flush = true;
    st.kick.meta_save = true;
}

/// The volume state the chunk states `states` of an `nd`-chunk RAID 5 volume give; `None`
/// for a combination that cannot happen.
fn raid5_vol_state(states: &[usize; SR_MAX_STATES], nd: usize) -> Option<i32> {
    let online = states[BIOC_SDONLINE as usize];
    if online == nd {
        Some(BIOC_SVONLINE)
    } else if online + 1 < nd {
        Some(BIOC_SVOFFLINE)
    } else if states[BIOC_SDSCRUB as usize] != 0 {
        Some(BIOC_SVSCRUB)
    } else if states[BIOC_SDREBUILD as usize] != 0 {
        Some(BIOC_SVREBUILD)
    } else if online + 1 == nd {
        Some(BIOC_SVDEGRADED)
    } else {
        None
    }
}

/// `sr_raid5_set_vol_state`: the volume's state from its chunks' (`panic(9)` on a
/// combination or a transition the state machine forbids).
pub fn sr_raid5_set_vol_state(sd: &Discipline, st: &mut SdState) {
    let old_state = st.vol_status;
    let nd = st.io.chunk_no as usize;
    let states = sr_chunk_states(sd, st);
    let Some(new_state) = raid5_vol_state(&states, nd) else {
        kpanic(format_args!("invalid volume state"));
    };
    if !raid1_vol_transition_ok(old_state, new_state) {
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

/// `sr_raid5_chunk_online`: a chunk in state `status` is read and written.
pub(crate) fn chunk_online(status: i32) -> bool {
    matches!(status, BIOC_SDONLINE | BIOC_SDSCRUB)
}

/// `sr_raid5_chunk_rebuild`: a chunk in state `status` is being rebuilt.
fn chunk_rebuild(status: i32) -> bool {
    status == BIOC_SDREBUILD
}

/// No `ccb_opaque`.
pub(crate) fn no_opaque(_: CcbId) -> CcbOpaque {
    CcbOpaque::None
}

/// A read folded into block `p` (RAID 5's `xorbuf`).
fn xor_into(p: XorTo) -> CcbOpaque {
    CcbOpaque::Xor(XorOpaque {
        p: Some(p),
        q: None,
        gn: 0,
        at: 0,
        acc: None,
    })
}

/// `sr_raid5_addio`, `sr_raid6_addio`: a ccb of `len` bytes from or to block `blkno` of
/// `chunk` onto unit `w`, its opaque made from its index; `data` `None` is a block of its
/// own (`sr_block_get`, `SR_CCBF_FREEBUF`). `None`: no memory or no ccb (the block, if any,
/// freed).
#[allow(
    clippy::too_many_arguments,
    reason = "the C's sr_raid5_addio, with the state's section of the lock"
)]
pub(crate) fn sr_parity_addio(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    chunk: usize,
    blkno: Daddr,
    len: usize,
    data: Option<CcbData>,
    xsflags: i32,
    ccbflags: i32,
    opaque: impl FnOnce(CcbId) -> CcbOpaque,
) -> Option<CcbId> {
    // Allocate temporary buffer.
    let (data, ccbflags) = match data {
        Some(d) => (d, ccbflags),
        None => (
            CcbData::Owned(sr_block_get(len)?),
            ccbflags | SR_CCBF_FREEBUF,
        ),
    };
    let c = sr_ccb_rw(
        sd,
        st,
        chunk,
        blkno,
        i64::try_from(len).ok()?,
        data,
        xsflags,
        ccbflags,
    )?;
    st.ccb_mut(c).opaque = opaque(c);
    sr_wu_enqueue_ccb(sd, st, w, c);
    Some(c)
}

/// A read of strip `s` from `chunk` into a block of its own folded into the transfer's
/// accumulator at the strip's place: XORed (`p`) and, for RAID 6, multiplied by `q`'s
/// factor and XORed (`sr_raid6_xorq`); the first such read of unit `w` holds the
/// accumulator (`holder`), zeroed, `datalen` bytes (the C's `memset(data, 0, length)`).
#[allow(
    clippy::too_many_arguments,
    reason = "sr_raid6_addio's targets, with the state's section of the lock"
)]
pub(crate) fn fold_read(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    chunk: usize,
    s: &Strip,
    holder: &mut Option<CcbId>,
    datalen: usize,
    p: bool,
    q: Option<u8>,
) -> Option<()> {
    let acc = match holder {
        Some(_) => None,
        None => Some(sr_block_get(datalen)?),
    };
    sr_parity_addio(sd, st, w, chunk, s.lba, s.len, None, SCSI_DATA_IN, 0, |c| {
        let h = *holder.get_or_insert(c);
        CcbOpaque::Xor(XorOpaque {
            p: p.then_some(XorTo::Acc(h)),
            q: q.map(|_| XorTo::Acc(h)),
            gn: q.unwrap_or(0),
            at: s.off,
            acc,
        })
    })
    .map(drop)
}

/// The parity blocks of a write: per plan of `plans`, a block holding its strips' new data
/// (`memcpy(xorbuf, data)`), copied from transfer `xs` with no lock held; `None` for a
/// plan whose block could not be had (no memory, data the kernel cannot read), which fails
/// the write only if its parity is written.
pub(crate) fn parity_blocks(
    xs: &WuXs,
    strips: &[Strip],
    plans: &[ParityPlan],
) -> Vec<Option<MArray<u8>>> {
    plans
        .iter()
        .map(|p| plan_data(xs, strips, p, |_, _, _| ()))
        .collect()
}

/// The new data of plan `p`'s strips, read from transfer `xs` with no lock held into a
/// block of the plan's length: a plan of one strip is its bytes, read straight into the
/// block (`memcpy(xorbuf, data)`); in a plan of more, each strip's bytes are read into a
/// second block, XORed into the first at their place, and handed to `fold` with that place
/// (RAID 6 folds them into its Q). `None`: no memory, or data the kernel cannot read.
pub(crate) fn plan_data(
    xs: &WuXs,
    strips: &[Strip],
    p: &ParityPlan,
    mut fold: impl FnMut(usize, &Strip, &[u8]),
) -> Option<MArray<u8>> {
    let WuXs::Scsi(x) = xs else {
        return None;
    };
    let mut b = sr_block_get(p.len)?;
    let mine = p.of(strips);
    if let [s] = mine {
        x.data_read(s.off, &mut b).ok()?;
        return Some(b);
    }
    let mut tmp = sr_block_get(p.len)?;
    for s in mine {
        let at = p.at(s);
        let d = tmp.get_mut(..s.len)?;
        x.data_read(s.off, d).ok()?;
        sr_raid5_xor(b.get_mut(at..)?, d);
        fold(at, s, d);
    }
    Some(b)
}

/// `sr_raid5_write` for each parity plan of `plans` (`sr_raid5_rw`'s loop, a plan per strip
/// in the C): the plan's parity block `k` (from `bufs`) written with the reads that make it
/// folded in, onto the second unit `r`; then the new data of each of its strips, if its
/// chunk works. The reads are chosen piece by piece of the plan's range as the C's four
/// cases say for a strip, the chunks written on the piece taking the strip's place: with
/// every other data chunk online, the others' data (cases 1 and 3); else the old data of
/// the chunks written there and the old parity (case 4); none when the parity chunk is
/// missing (case 2). A plan of one strip is one piece: the C's reads.
#[allow(
    clippy::too_many_arguments,
    reason = "sr_raid5_rw's locals, with the state's section of the lock"
)]
fn raid5_build_write(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    r: Option<WuId>,
    g: Raid5Geom,
    strips: &[Strip],
    plans: &[ParityPlan],
    bufs: &mut [Option<MArray<u8>>],
    x: XferInfo,
    data: usize,
) -> Option<()> {
    let n = st.io.chunk_no as usize;
    for (k, p) in plans.iter().enumerate() {
        let mine = p.of(strips);
        let (_, parity) = g.chunks(mine.first()?.no);
        let ps = st.io.status(parity);
        if chunk_online(ps) || chunk_rebuild(ps) {
            let xorbuf = bufs.get_mut(k)?.take()?;
            // Write new parity (its reads fold into it before it starts).
            let pw = sr_parity_addio(
                sd,
                st,
                w,
                parity,
                p.lba,
                p.len,
                Some(CcbData::Owned(xorbuf)),
                x.flags,
                SR_CCBF_FREEBUF,
                no_opaque,
            )?;
            let r = r?;
            for (u, v) in p.pieces(strips) {
                let lba = p.lba + Daddr::try_from(u).ok()? / (DEV_BSIZE as i64);
                let read = |st: &mut SdState, i: usize| {
                    sr_parity_addio(sd, st, r, i, lba, v - u, None, SCSI_DATA_IN, 0, |_| {
                        CcbOpaque::Xor(XorOpaque {
                            p: Some(XorTo::Data(pw)),
                            q: None,
                            gn: 0,
                            at: u,
                            acc: None,
                        })
                    })
                };
                let written = |i: usize| p.writes(strips, (u, v)).any(|s| g.chunks(s.no).0 == i);
                let others = || (0..n).filter(|&i| i != parity && !written(i));
                if others().all(|i| chunk_online(st.io.status(i))) {
                    // Read in existing data from all other chunks.
                    for i in others() {
                        read(st, i)?;
                    }
                } else {
                    // XXX - If we can guarantee that this LBA has been scrubbed then we
                    // can also take this faster path.
                    // Read in existing data and existing parity.
                    for s in p.writes(strips, (u, v)) {
                        read(st, g.chunks(s.no).0)?;
                    }
                    read(st, parity)?;
                }
            }
        }
        // Write new data.
        for s in mine {
            let (chunk, _) = g.chunks(s.no);
            let cs = st.io.status(chunk);
            if chunk_online(cs) || chunk_rebuild(cs) {
                let a = data.checked_add(s.off)?;
                sr_parity_addio(
                    sd,
                    st,
                    w,
                    chunk,
                    s.lba,
                    s.len,
                    Some(CcbData::Addr(a)),
                    x.flags,
                    0,
                    no_opaque,
                )?;
            }
        }
    }
    Some(())
}

/// One step of the rebuild of `chunk`: `len` bytes at its block `lba` regenerated from
/// every other chunk (which must be online) by reads onto unit `r` folded into the block
/// written by unit `w` (`sr_raid5_regenerate`, then `sr_raid5_addio` of the write).
fn raid5_build_rebuild(
    sd: &Discipline,
    st: &mut SdState,
    r: WuId,
    w: WuId,
    chunk: usize,
    lba: Daddr,
    len: usize,
) -> Option<()> {
    let xorbuf = sr_block_get(len)?;
    let pw = sr_parity_addio(
        sd,
        st,
        w,
        chunk,
        lba,
        len,
        Some(CcbData::Owned(xorbuf)),
        SCSI_DATA_OUT,
        SR_CCBF_FREEBUF,
        no_opaque,
    )?;
    for i in (0..st.io.chunk_no as usize).filter(|&i| i != chunk) {
        if !chunk_online(st.io.status(i)) {
            return None;
        }
        sr_parity_addio(sd, st, r, i, lba, len, None, SCSI_DATA_IN, 0, |_| {
            xor_into(XorTo::Data(pw))
        })?;
    }
    Some(())
}

/// The unit whose collider is `w` (the one before it in its collision chain): a walk of
/// the units, `sr_raid_recreate_wu`'s path only.
fn collider_of(st: &SdState, w: WuId) -> Option<WuId> {
    st.wu.iter().position(|u| u.collider == Some(w)).map(WuId)
}

/// The unit a parity write `w`'s reads go to: its own (`fresh`, `wu_r`), or, for a write
/// re-run by `sr_raid_recreate_wu` (`requeue`), the read unit already before it in the
/// chain (a deferred unit without a transfer), its ccbs released. That unit must be `w`'s
/// own reads: a client write's carries `SR_WUF_DISCIPLINE`, a rebuild step's write's
/// (`SR_WUF_REBUILD | SR_WUF_WAKEUP`) the step's read unit (`SR_WUF_REBUILD` alone). A
/// rebuild step's write unit is deferred without a transfer too, but the rebuild thread
/// sleeps on it: before a client write it is never taken.
pub(crate) fn sr_parity_reads(
    st: &mut SdState,
    w: WuId,
    requeue: bool,
    fresh: Option<WuId>,
) -> ParityReads {
    let own = if st.unit(w).flags & SR_WUF_REBUILD != 0 {
        SR_WUF_REBUILD
    } else {
        SR_WUF_DISCIPLINE
    };
    if requeue
        && let Some(p) = collider_of(st, w)
        && st.unit(p).xs.is_none()
        && st.unit(p).on() == WuQueue::Def
        && st.unit(p).flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD | SR_WUF_WAKEUP) == own
    {
        sr_wu_release_ccbs(st, p);
        return ParityReads {
            r: Some(p),
            fresh,
            requeue,
        };
    }
    ParityReads {
        r: fresh,
        fresh,
        requeue,
    }
}

/// The collision of parity write `w` with its reads (`sr_raid5_rw`'s and `sr_raid6_rw`'s
/// end), in `st` (given up here): a new write waits on the deferred queue behind its reads,
/// which are scheduled; one with no reads is scheduled itself. A write re-run by
/// `sr_raid_recreate_wu` stays deferred where it is: new reads go between it and the unit
/// before it, a read unit left without reads leaves the chain. Units not used go back to
/// the pool once the lock is left.
pub(crate) fn sr_parity_schedule(sd: &SdRef, mut st: Guard<'_>, w: WuId, rd: ParityReads) {
    let ParityReads { r, fresh, requeue } = rd;
    let (blk_start, blk_end) = {
        let u = st.unit(w);
        (u.blk_start, u.blk_end)
    };
    let reads = r.filter(|&r| st.unit(r).io_count > 0);
    let mut back = [None, None];
    match (reads, requeue) {
        (Some(r), false) => {
            // collide write request with reads
            let ru = st.unit(r);
            ru.blk_start = blk_start;
            ru.blk_end = blk_end;
            ru.state = SR_WU_INPROGRESS;
            ru.flags |= SR_WUF_DISCIPLINE;
            ru.collider = Some(w);
            st.unit(w).state = SR_WU_DEFERRED;
            st.wu_enqueue(w, WuQueue::Def);
            sr_schedule_wu(sd, st, r);
        }
        (None, false) => {
            back[0] = fresh;
            sr_schedule_wu(sd, st, w);
        }
        (Some(r), true) => {
            let ru = st.unit(r);
            ru.blk_start = blk_start;
            ru.blk_end = blk_end;
            if Some(r) == fresh {
                // New reads between the write and the unit before it.
                let Some(p) = collider_of(&st, w) else {
                    drop(st);
                    kpanic(format_args!(
                        "{}: requeued wu {} on no collision chain",
                        sd.sc().xname(),
                        w.0
                    ));
                };
                let ru = st.unit(r);
                ru.state = SR_WU_DEFERRED;
                ru.flags |= SR_WUF_DISCIPLINE;
                ru.collider = Some(w);
                st.unit(p).collider = Some(r);
                st.wu_enqueue(r, WuQueue::Def);
            } else {
                back[0] = fresh;
            }
            drop(st);
        }
        (None, true) => {
            back[0] = fresh;
            if let Some(p) = r.filter(|&p| Some(p) != fresh) {
                // The read unit before the write is not needed any more.
                let Some(pp) = collider_of(&st, p) else {
                    drop(st);
                    kpanic(format_args!(
                        "{}: requeued wu {} on no collision chain",
                        sd.sc().xname(),
                        p.0
                    ));
                };
                st.unit(pp).collider = Some(w);
                st.unit(p).collider = None;
                st.wu_dequeue(p);
                back[1] = Some(p);
            }
            drop(st);
        }
    }
    for u in back.into_iter().flatten() {
        sr_scsi_wu_put(sd, u);
    }
}

/// `sr_raid5_xor`: `a ^= b` over the shorter, `len & !3` bytes as the C's 32-bit loop.
pub(crate) fn sr_raid5_xor(a: &mut [u8], b: &[u8]) {
    let len = a.len().min(b.len()) & !3;
    for (x, y) in a.iter_mut().zip(b).take(len) {
        *x ^= *y;
    }
}

/// The block a read folds into ([`XorTo`]) from byte `at` (`None`: gone, which the units'
/// order makes impossible).
fn xor_target(st: &mut SdState, t: XorTo, at: usize) -> Option<&mut [u8]> {
    let buf = match t {
        XorTo::Data(c) => match &mut st.ccb_mut(c).data {
            CcbData::Owned(b) => b,
            _ => return None,
        },
        XorTo::Acc(c) => match &mut st.ccb_mut(c).opaque {
            CcbOpaque::Xor(XorOpaque { acc: Some(b), .. }) => b,
            _ => return None,
        },
    };
    buf.get_mut(at..)
}

/// `sr_raid5_intr`, `sr_raid6_intr`: ccb `c`'s I/O is done, under the state's lock: its
/// counts, then a read that succeeded folded into its targets (`p ^= data`, `q ^= gn *
/// data` by `mulq`), its own block freed (`SR_CCBF_FREEBUF`), and its unit's completion.
pub(crate) fn sr_parity_intr(
    sd: &Discipline,
    st: &mut SdState,
    c: CcbId,
    mulq: MulFold,
) -> Printed {
    let printed = sr_ccb_done(sd, st, c);
    // XOR data to result.
    let x = st.ccb_mut(c);
    if x.state == SR_CCB_OK
        && let CcbOpaque::Xor(o) = &x.opaque
    {
        let (p, q, gn, at) = (o.p, o.q, o.gn, o.at);
        let data = mem::replace(&mut x.data, CcbData::None);
        if let CcbData::Owned(src) = &data {
            if let Some(dst) = p.and_then(|t| xor_target(st, t, at)) {
                sr_raid5_xor(dst, src);
            }
            if let Some(dst) = q.and_then(|t| xor_target(st, t, at)) {
                mulq(dst, src, gn);
            }
        }
        st.ccb_mut(c).data = data;
    }
    // Free allocated data buffer.
    let x = st.ccb_mut(c);
    if x.flags & SR_CCBF_FREEBUF != 0 {
        x.data = CcbData::None;
    }
    if let Some(w) = x.wu {
        sr_wu_done(st, w);
    }
    printed
}

/// The bytes a degraded read rebuilt (the accumulator one of unit `w`'s ccbs holds) copied
/// into its transfer, with the lock left and the transfer taken out of the unit meanwhile
/// (U208: no copy into the transfer at `IPL_BIO`); a transfer that cannot take them fails
/// (`XS_DRIVER_STUFFUP`). The lock is held again on return.
pub(crate) fn sr_parity_copyout<'a>(sd: &'a SdRef, mut st: Guard<'a>, w: WuId) -> Guard<'a> {
    let holder = {
        let s = &*st;
        s.wu.get(w.0).and_then(|u| {
            u.ccbs.iter(&s.ccb).find(|&i| {
                matches!(
                    s.ccb.get(i).map(|x| &x.opaque),
                    Some(CcbOpaque::Xor(XorOpaque { acc: Some(_), .. }))
                )
            })
        })
    };
    let acc = match holder {
        Some(h) => match &mut st.ccb_mut(CcbId(h)).opaque {
            CcbOpaque::Xor(o) => o.acc.take(),
            _ => None,
        },
        None => None,
    };
    let Some(acc) = acc else {
        return st;
    };
    let mut xs = mem::replace(&mut st.unit(w).xs, WuXs::None);
    drop(st);
    let copied = match &mut xs {
        WuXs::Scsi(x) => x.data_write(0, &acc),
        _ => Err(Errno::EFAULT),
    };
    drop(acc);
    let mut st = sd.state.lock();
    let u = st.unit(w);
    u.xs = xs;
    if copied.is_err() {
        u.state = SR_WU_FAILED;
        u.xs.set_error(XS_DRIVER_STUFFUP);
    }
    st
}

/// What `sr_raid5_wu_done` and `sr_raid6_wu_done` do when every I/O of client unit `w`
/// failed: a read is retried (`None`: restarted, the lock given up), a write is given up
/// on ("XXX - retry write if we just went from online to degraded").
pub(crate) fn sr_parity_failed<'a>(sd: &'a SdRef, mut st: Guard<'a>, w: WuId) -> Option<Guard<'a>> {
    let devname = st.io.devname;
    let u = st.unit(w);
    let (blk, read) = (
        u.blk_start,
        u.xs.info().is_some_and(|x| x.flags & SCSI_DATA_IN != 0),
    );
    if read {
        sr_wu_release_ccbs(&mut st, w);
        st.unit(w).state = SR_WU_RESTART;
        drop(st);
        printf(format_args!(
            "{}: retrying read on block {}\n",
            Str(&devname),
            blk
        ));
        if sd.dis.scsi_rw(sd, w).is_ok() {
            return None;
        }
    } else {
        drop(st);
        printf(format_args!(
            "{}: permanently fail write on block {}\n",
            Str(&devname),
            blk
        ));
    }
    let mut st = sd.state.lock();
    let u = st.unit(w);
    u.state = SR_WU_FAILED;
    u.xs.set_error(XS_DRIVER_STUFFUP);
    Some(st)
}

/// The one-byte factor fold RAID 5 never asks for (its reads have no `q`).
fn no_mulq(_: &mut [u8], _: &[u8], _: u8) {}

impl SrDiscipline for Raid5 {
    /// `sr_raid5_create`: a new volume's strip size (`MAXPHYS`) and size, then
    /// `sr_raid5_init`.
    fn create(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        no_chunk: usize,
        coerced_size: i64,
    ) -> Result<(), Errno> {
        if no_chunk < 3 {
            sr_error(
                ss,
                format_args!("{} requires three or more chunks", sd.name()),
            );
            return Err(Errno::EINVAL);
        }
        let mut m = sd.meta.write();
        let i = m.md.ssdi_mut();
        // XXX add variable strip size later even though MAXPHYS is really the clever
        // value, users like to tinker with that type of stuff.
        i.ssd_strip_size = MAXPHYS as u32;
        i.ssd_size = parity_volume_size(coerced_size, MAXPHYS as u32, no_chunk - 1);
        self.init(sd, ss, &m.md)
    }

    /// `sr_raid5_assemble`: `sr_raid5_init` of the volume read from its chunks.
    fn assemble(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        _no_chunk: usize,
        _data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        self.init(sd, ss, &sd.meta.read().md)
    }

    /// `sr_raid5_openings`: two work units per I/O, two for rebuild/scrub.
    fn openings(&self, sd: &SdRef) -> Option<i32> {
        Some((sd.max_wu().saturating_sub(2) >> 1) as i32)
    }

    /// `sr_raid5_rebuild`: the chunk being rebuilt regenerated strip by strip, each strip's
    /// reads and write a pair of units that collide, the metadata saved each percent; an
    /// abort saves it and stops; at the end the chunk is online.
    fn rebuild(&self, sd: &SdRef, save: SrMetaSaveFn) {
        let sc = sd.sc();
        // Find the rebuild chunk.
        let (rebuild_chunk, chunk_no) = {
            let st = sd.state.lock();
            let n = st.io.chunk_no;
            ((0..n as usize).find(|&i| chunk_rebuild(st.io.status(i))), n)
        };
        let Some(rebuild_chunk) = rebuild_chunk else {
            return;
        };
        let Some(g) = self.geom(chunk_no) else {
            return;
        };
        let (vol_name, strip_size, ssd_size, ssd_rebuild, percent) = {
            let m = sd.meta.read();
            (
                m.md.ssd_devname,
                i64::from(m.md.ssdi().ssd_strip_size),
                m.md.ssdi().ssd_size,
                m.md.ssd_rebuild,
                sr_rebuild_percent(&m.md),
            )
        };
        let chunk_count = g.no_chunk;
        let chunk_size = ssd_size / chunk_count;
        let Some(chunk_strips) = chunk_size
            .checked_mul(DEV_BSIZE as i64)
            .map(|b| b >> g.strip_bits)
        else {
            return;
        };
        let Some(row_size) = chunk_count
            .checked_mul(1 << g.strip_bits)
            .map(|b| b >> DEV_BSHIFT)
            .filter(|&r| r > 0)
        else {
            return;
        };
        let Ok(len) = usize::try_from(strip_size) else {
            return;
        };

        let mut restart = ssd_rebuild / row_size;
        if restart > chunk_strips {
            printf(format_args!(
                "{}: bogus rebuild restart offset, starting from 0\n",
                sc.xname()
            ));
            restart = 0;
        }
        if restart != 0 {
            printf(format_args!(
                "{}: resuming rebuild on {} at {}%\n",
                sc.xname(),
                Str(&vol_name),
                percent
            ));
        }

        let mut old_percent = -1;
        for strip_no in restart.max(0)..chunk_strips {
            let chunk_lba = (strip_size >> DEV_BSHIFT) * strip_no;
            let w_w = sr_scsi_wu_get(sd, 0);
            let w_r = sr_scsi_wu_get(sd, 0);
            let (Some(w_w), Some(w_r)) = (w_w, w_r) else {
                for u in [w_r, w_w].into_iter().flatten() {
                    sr_scsi_wu_put(sd, u);
                }
                return;
            };

            let mut st = sd.state.lock();
            if raid5_build_rebuild(sd, &mut st, w_r, w_w, rebuild_chunk, chunk_lba, len).is_none() {
                drop(st);
                sr_scsi_wu_put(sd, w_r);
                sr_scsi_wu_put(sd, w_w);
                return;
            }
            self.step_chunk.store(rebuild_chunk, Ordering::Relaxed);
            self.step_lba.store(chunk_lba, Ordering::Relaxed);
            self.step_len.store(len, Ordering::Relaxed);
            // Collide write work unit with read work unit; block I/O to this strip while we
            // rebuild it: the chunk's strip `strip_no` is the volume's row `strip_no` (the C
            // divides it by the data chunks once more and locks another row).
            let blk_start = strip_no * row_size;
            let blk_end = blk_start + row_size - 1;
            let r = st.unit(w_r);
            r.state = SR_WU_INPROGRESS;
            r.flags |= SR_WUF_REBUILD;
            r.collider = Some(w_w);
            r.blk_start = blk_start;
            r.blk_end = blk_end;
            let ww = st.unit(w_w);
            ww.state = SR_WU_DEFERRED;
            ww.flags |= SR_WUF_REBUILD | SR_WUF_WAKEUP;
            ww.blk_start = blk_start;
            ww.blk_end = blk_end;
            st.wu_enqueue(w_w, WuQueue::Def);
            sr_schedule_wu(sd, st, w_r);

            let mut slept = false;
            {
                let mut st = sd.state.lock();
                while st.unit(w_w).flags & SR_WUF_REBUILDIOCOMP == 0 {
                    let chan = sr_wu_chan(&mut st, w_w);
                    let _ = st.sleep_nsec(chan, PRIBIO, "sr_rebuild", INFSLP);
                    slept = true;
                }
            }
            if !slept {
                let _ = tsleep_nsec(ptr::from_ref::<Device>(sc), PWAIT, "sr_yield", 1_000_000);
            }

            sr_scsi_wu_put(sd, w_r);
            sr_scsi_wu_put(sd, w_w);

            let mut m = sd.meta.write();
            m.md.ssd_rebuild = chunk_lba * chunk_count;
            let percent = sr_rebuild_percent(&m.md);
            if percent != old_percent && strip_no != chunk_strips - 1 {
                if save(sd, &mut m, SR_META_DIRTY).is_err() {
                    printf(format_args!(
                        "{}: could not save metadata to {}\n",
                        sc.xname(),
                        Str(&vol_name)
                    ));
                }
                old_percent = percent;
            }
            if sd.reb_abort() {
                // abort:
                if save(sd, &mut m, SR_META_DIRTY).is_err() {
                    printf(format_args!(
                        "{}: could not save metadata to {}\n",
                        sc.xname(),
                        Str(&vol_name)
                    ));
                }
                return;
            }
        }

        // all done
        sd.meta.write().md.ssd_rebuild = 0;
        let kicks = {
            let mut st = sd.state.lock();
            let n = st.io.chunk_no as usize;
            if let Some(c) = (0..n).find(|&c| st.io.status(c) == BIOC_SDREBUILD) {
                sd.dis.set_chunk_state(sd, &mut st, c, BIOC_SDONLINE);
            }
            st.take_kicks()
        };
        sr_kick(sd, kicks);
    }

    /// `sr_raid5_set_chunk_state`.
    fn set_chunk_state(&self, sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
        sr_raid5_set_chunk_state(sd, st, c, new_state);
    }

    /// `sr_raid5_set_vol_state`.
    fn set_vol_state(&self, sd: &Discipline, st: &mut SdState) {
        sr_raid5_set_vol_state(sd, st);
    }

    /// `sr_raid5_rw`: the transfer checked, cut into strips, and each strip read (from its
    /// chunk, or regenerated) or written with its parity; then the unit (or its reads)
    /// scheduled. The unit is unwound by its put on an error.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        let mut st = sd.state.lock();
        if st.unit(wu).xs.is_none() {
            return self.rw_own(sd, st, wu);
        }
        // blkno and scsi error will be handled by sr_validate_io
        let blkno = match sr_validate_io(sd, &mut st, wu, "sr_raid5_rw") {
            Ok(b) => b,
            Err(inv) => {
                drop(st);
                inv.report(sd);
                return Err(Errno::EIO);
            }
        };
        let Some((x, data)) = st.xfer(wu).and_then(|x| Some((x, x.data_addr()?))) else {
            return Err(Errno::EIO);
        };
        let Some(g) = self.geom(st.io.chunk_no) else {
            return Err(Errno::EIO);
        };
        let Some(walk) = StripWalk::new(g.strip_bits, g.no_chunk, blkno, x.datalen) else {
            return Err(Errno::EIO);
        };
        let Some((blk_start, blk_end)) = walk.rows() else {
            return Err(Errno::EIO);
        };
        let u = st.unit(wu);
        u.blk_start = blk_start;
        u.blk_end = blk_end;
        if x.flags & SCSI_DATA_IN != 0 {
            return Self::read(sd, st, wu, g, walk, x, data);
        }
        if x.flags & SCSI_DATA_OUT == 0 {
            return Err(Errno::EIO);
        }
        let requeue = u.state == SR_WU_REQUEUE;
        let xs = mem::replace(&mut u.xs, WuXs::None);
        let devname = st.io.devname;
        drop(st);
        Self::write(sd, wu, g, walk, x, data, xs, requeue, devname)
    }

    /// `sr_raid5_intr`.
    fn scsi_intr(&self, sd: &Discipline, st: &mut SdState, ccb: CcbId) -> Printed {
        sr_parity_intr(sd, st, ccb, no_mulq)
    }

    /// `sr_raid5_wu_done`: the discipline's own units are fine ("XXX - we have no way of
    /// propagating errors..."); a client unit is when one of its I/Os succeeded ("XXX -
    /// This is insufficient for RAID 5"), a degraded read's bytes then copied into the
    /// transfer; else [`sr_parity_failed`].
    fn scsi_wu_done<'a>(&self, sd: &'a SdRef, mut st: Guard<'a>, wu: WuId) -> Option<Guard<'a>> {
        let u = st.unit(wu);
        if u.flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD) != 0 {
            return Some(st);
        }
        if u.ios_succeeded > 0 {
            u.xs.set_error(XS_NOERROR);
            return Some(sr_parity_copyout(sd, st, wu));
        }
        sr_parity_failed(sd, st, wu)
    }
}
/// The parity disciplines' test array: a volume over in-memory chunks, its transfers, and
/// the I/O run by hand to the end (RAID 5's and RAID 6's tests).
#[cfg(test)]
pub(crate) mod testpar {
    use alloc::vec::Vec;
    use core::cell::RefCell;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::vec;

    use hal::mem::malloc::{M_WAITOK, MArray};
    use hal::user::zeroed;
    use sysdefs::base::errno::Errno;
    use sysdefs::base::malloc::M_DEVBUF;

    use super::Guard;
    use crate::base::task::{SYSTQ, task_del};
    use crate::dev::scsi::scsi_all::ScsiGeneric;
    use crate::dev::scsi::scsi_base::tests::fake_link;
    use crate::dev::scsi::scsi_base::{scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsi_disk::{READ_10, WRITE_10};
    use crate::dev::scsi::scsiconf::{
        Done, LinkRef, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_NOSLEEP, XS_DRIVER_STUFFUP, XS_NOERROR,
        XsBox, XsData,
    };
    use crate::dev::softraid::testsr::{ChunkDouble, disc, ready, status};
    use crate::dev::softraid::{sr_iopool_init, sr_wu_done_callback, sr_wu_get, sr_wu_put};
    use crate::dev::softraidvar::{
        CcbBuf, CcbData, CcbId, DisciplineKind, SR_WU_INPROGRESS, SdRef, SdState, WuId, WuXs,
    };
    use crate::fs::buf::B_ERROR;

    /// The chunks' first data block (`ssd_data_blkno` of the volumes `disc` makes).
    const DATA: i64 = 16;

    std::thread_local! {
        /// The transfers completed on this thread: their error and bytes.
        static DONE: RefCell<Vec<(i32, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    }

    /// A transfer's `done`: its error and bytes recorded, the transfer put.
    fn capture(xs: XsBox) {
        let bytes = match &xs.data {
            XsData::Owned(a) => a.to_vec(),
            _ => Vec::new(),
        };
        DONE.with(|d| d.borrow_mut().push((xs.error, bytes)));
        scsi_xs_put(xs);
    }

    /// The transfers completed on this thread since the last call.
    pub(crate) fn done() -> Vec<(i32, Vec<u8>)> {
        DONE.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    /// The runs of the test volumes' systq tasks, any test's.
    static SYSTQ_RUNS: AtomicUsize = AtomicUsize::new(0);

    /// The test volumes' `sd_meta_save_task` and `sd_hotspare_rebuild_task`: the run
    /// counted, nothing saved or rebuilt (the tests answer the chunks themselves). Its work
    /// is a function and a null argument, copied by the worker: nothing of the volume.
    fn systq_noted(_: *mut c_void) {
        SYSTQ_RUNS.fetch_add(1, Ordering::Relaxed);
    }

    /// A reading of the systq tasks' runs, for [`Array::meta_save_asked`].
    pub(crate) fn systq_runs() -> usize {
        SYSTQ_RUNS.load(Ordering::Relaxed)
    }

    /// A deterministic byte stream (xorshift), for test data.
    pub(crate) fn bytes(seed: u64, n: usize) -> Vec<u8> {
        let mut r = crate::dev::softraid::testsr::Rng(seed | 1);
        (0..n).map(|_| r.next() as u8).collect()
    }

    /// A parity volume and its chunks' bytes.
    pub(crate) struct Array {
        /// The volume.
        pub(crate) sd: SdRef,
        /// Its chunks' block device.
        pub(crate) dbl: &'static ChunkDouble,
        /// Each chunk's data area.
        pub(crate) disk: Vec<Vec<u8>>,
        /// The chunks whose I/O fails (`B_ERROR`).
        pub(crate) fail: Vec<bool>,
        /// The link the transfers come from.
        link: LinkRef,
    }

    impl Array {
        /// A volume of discipline `kind` over chunks in `states`, `blocks` blocks each,
        /// created (strips of `MAXPHYS`) and ready, with its pool of units; zeroed chunks.
        pub(crate) fn new(kind: DisciplineKind, states: &[i32], blocks: i64) -> Self {
            let chunks: Vec<(i32, i64)> = states.iter().map(|&s| (s, blocks)).collect();
            let (sd, dbl) = disc(kind, &chunks);
            let mut ss = status();
            sd.dis
                .create(&sd, &mut ss, &mut zeroed(), states.len(), blocks)
                .expect("created");
            ready(&sd);
            sr_iopool_init(&sd);
            // `sr_discipline_init`'s two tasks on systq, which a rebuild's end adds (the
            // chunk's new state saved): set, as a worker that takes a task never set panics.
            for t in [sd.meta_save_task(), sd.hotspare_rebuild_task()] {
                t.set(systq_noted, core::ptr::null_mut());
            }
            let (_, link) = fake_link(b"fkraid0", 0);
            let n = states.len();
            let size = usize::try_from(blocks * 512).expect("small");
            Self {
                sd,
                dbl,
                disk: vec![vec![0; size]; n],
                fail: vec![false; n],
                link,
            }
        }

        /// The volume assembled again with strips of `bytes` (only an assembled volume's
        /// metadata can give a strip other than `MAXPHYS`: `create` always makes it).
        pub(crate) fn restripe(&self, bytes: u32) {
            self.sd.meta.write().md.ssdi_mut().ssd_strip_size = bytes;
            let mut ss = status();
            self.sd
                .dis
                .assemble(&self.sd, &mut ss, &mut zeroed(), self.disk.len(), None)
                .expect("assembled");
        }

        /// The volume's size in bytes.
        pub(crate) fn size(&self) -> usize {
            usize::try_from(self.sd.state.lock().io.size * 512).expect("small")
        }

        /// Chunk `c`'s state set by hand (no state machine), the volume's from them.
        pub(crate) fn set(&self, c: usize, state: i32) {
            let mut st = self.sd.state.lock();
            st.io.set_status(c, state);
            st.vol_status = sysdefs::dev::biovar::BIOC_SVONLINE;
            self.sd.dis.set_vol_state(&self.sd, &mut st);
            let _ = st.take_kicks();
        }

        /// A unit serving a 10-byte READ of `bytes.len()` bytes (`read`) or a WRITE of
        /// `bytes` at volume block `lba`, as `sr_scsi_cmd` gives it to the discipline.
        pub(crate) fn unit(&self, read: bool, lba: u32, bytes: &[u8]) -> WuId {
            let mut xs = scsi_xs_get(&self.link, SCSI_NOSLEEP).expect("an opening");
            xs.flags = if read { SCSI_DATA_IN } else { SCSI_DATA_OUT };
            let mut cmd = ScsiGeneric {
                opcode: if read { READ_10 } else { WRITE_10 },
                ..Default::default()
            };
            cmd.bytes[1..5].copy_from_slice(&lba.to_be_bytes());
            xs.cmd = cmd;
            xs.cmdlen = 10;
            xs.data = XsData::Owned(
                MArray::new(M_DEVBUF, M_WAITOK, bytes.len(), |i| bytes[i]).expect("memory"),
            );
            xs.datalen = bytes.len();
            xs.done = Done::Call(capture);
            let w = sr_wu_get(&self.sd).expect("a free unit");
            let mut st = self.sd.state.lock();
            let u = st.unit(w);
            u.xs = WuXs::Scsi(xs);
            u.state = SR_WU_INPROGRESS;
            w
        }

        /// A transfer that `sd_scsi_rw` refused, unwound as `sr_scsi_cmd`'s caller would.
        pub(crate) fn unwind(&self, w: WuId) {
            let xs = core::mem::replace(&mut self.sd.state.lock().unit(w).xs, WuXs::None);
            if let WuXs::Scsi(xs) = xs {
                scsi_xs_put(xs);
            }
            sr_wu_put(&self.sd, w);
        }

        /// A read (`bytes.len()` bytes) or a write of `bytes` at volume block `lba` run to
        /// its end: its error and bytes; `Err` when the discipline refused it.
        pub(crate) fn io(
            &mut self,
            read: bool,
            lba: u32,
            bytes: &[u8],
        ) -> Result<(i32, Vec<u8>), Errno> {
            let w = self.unit(read, lba, bytes);
            if let Err(e) = self.sd.dis.scsi_rw(&self.sd, w) {
                self.unwind(w);
                return Err(e);
            }
            self.run();
            sr_wu_put(&self.sd, w);
            let mut d = done();
            assert_eq!(d.len(), 1, "the transfer done once");
            Ok(d.remove(0))
        }

        /// `len` bytes read at byte `off` of the volume, which must succeed.
        pub(crate) fn read(&mut self, off: usize, len: usize) -> Vec<u8> {
            let lba = u32::try_from(off / 512).expect("small");
            let (e, b) = self.io(true, lba, &vec![0; len]).expect("read");
            assert_eq!(e, XS_NOERROR, "read at {off}");
            b
        }

        /// `data` written at byte `off` of the volume, which must succeed.
        pub(crate) fn write(&mut self, off: usize, data: &[u8]) {
            let lba = u32::try_from(off / 512).expect("small");
            let (e, _) = self.io(false, lba, data).expect("write");
            assert_eq!(e, XS_NOERROR, "write at {off}");
        }

        /// Every I/O started is done as the chunks answer (a failing chunk's with `B_ERROR`),
        /// its ccb's interrupt run, and every unit done, until no I/O is left.
        pub(crate) fn run(&mut self) {
            loop {
                let started = self.dbl.take();
                if started.is_empty() {
                    return;
                }
                for s in started {
                    let dev = usize::try_from(s.dev).expect("a chunk");
                    let off = usize::try_from((s.blkno - DATA) * 512).expect("in the data area");
                    let len = usize::try_from(s.bcount).expect("a count");
                    let mut st = self.sd.state.lock();
                    let c = st
                        .ccb
                        .iter()
                        .position(|x| {
                            matches!(x.buf, CcbBuf::InFlight)
                                && x.target == s.dev
                                && x.data.addr() == s.addr
                        })
                        .map(CcbId)
                        .expect("the ccb in flight");
                    if self.fail[dev] {
                        let b = s.tok.buf();
                        b.set_error(Some(Errno::EIO));
                        b.set(B_ERROR);
                    } else if s.read {
                        put_bytes(&mut st, c, &self.disk[dev][off..off + len]);
                    } else {
                        let b = get_bytes(&mut st, c, len);
                        self.disk[dev][off..off + len].copy_from_slice(&b);
                    }
                    st.ccb_mut(c).buf = CcbBuf::Parked(s.tok);
                    let _ = self.sd.dis.scsi_intr(&self.sd, &mut st, c);
                    let _ = st.take_kicks();
                    drain(&self.sd, st);
                }
            }
        }

        /// Whether the volume asked for its metadata's save since `runs` (a [`systq_runs`]
        /// reading taken before): its task pending on systq, or taken by systq's worker,
        /// whose run is waited for (a few seconds at most; another test's run counts too).
        pub(crate) fn meta_save_asked(&self, runs: usize) -> bool {
            for _ in 0..5000 {
                if self.sd.meta_save_task().pending() || systq_runs() > runs {
                    return true;
                }
                std::thread::sleep(core::time::Duration::from_millis(1));
            }
            false
        }
    }

    impl Drop for Array {
        /// The volume's systq tasks taken off the queue, which every test shares, before the
        /// volume can go: a task freed while pending would leave the queue a dangling link.
        /// A run a worker took holds nothing of the task or the volume ([`systq_noted`]), so
        /// no barrier is waited for (one would never pass on a systq no thread serves, as in
        /// a filtered run).
        fn drop(&mut self) {
            for t in [self.sd.meta_save_task(), self.sd.hotspare_rebuild_task()] {
                task_del(&SYSTQ, t);
                t.clear();
            }
        }
    }

    /// The bytes ccb `c` moves: its own block's, or its transfer's at its address.
    fn ccb_bytes(st: &mut SdState, c: CcbId, f: impl FnOnce(&mut [u8])) {
        let addr = st.ccb_mut(c).data.addr();
        if let CcbData::Owned(b) = &mut st.ccb_mut(c).data {
            f(b);
            return;
        }
        let w = st.ccb_mut(c).wu.expect("a unit");
        let WuXs::Scsi(x) = &mut st.unit(w).xs else {
            panic!("an address ccb of a unit without a transfer");
        };
        let (base, len) = x.data_kva().expect("data");
        let mut tmp = vec![0u8; len];
        x.data_read(0, &mut tmp).expect("readable");
        f(&mut tmp[addr - base..]);
        x.data_write(0, &tmp).expect("writable");
    }

    /// A read's bytes into ccb `c`'s buffer.
    fn put_bytes(st: &mut SdState, c: CcbId, bytes: &[u8]) {
        ccb_bytes(st, c, |b| b[..bytes.len()].copy_from_slice(bytes));
    }

    /// A write's `len` bytes from ccb `c`'s buffer.
    fn get_bytes(st: &mut SdState, c: CcbId, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        ccb_bytes(st, c, |b| out.extend_from_slice(&b[..len]));
        out
    }

    /// The done queue run as the discipline's task runs it (`sr_wu_done_pop`'s error, then
    /// the callback).
    fn drain<'a>(sd: &'a SdRef, mut st: Guard<'a>) {
        loop {
            let s: &mut SdState = &mut st;
            let Some(i) = s.wu_doneq.pop_head(&mut s.wu) else {
                return;
            };
            let w = WuId(i);
            let u = st.unit(w);
            if !u.xs.is_none() {
                let e = if u.ios_failed != 0 {
                    XS_DRIVER_STUFFUP
                } else {
                    XS_NOERROR
                };
                u.xs.set_error(e);
            }
            sr_wu_done_callback(sd, st, w);
            st = sd.state.lock();
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use hal::user::zeroed;
    use sysdefs::dev::biovar::{BIOC_SDINVALID, BIOC_SDUNUSED, BIOC_SVBUILDING};

    use super::testpar::{Array, bytes, done, systq_runs};
    use super::*;
    use crate::dev::softraid::testsr::{Rng, disc, last_msg, status};
    use crate::dev::softraid::{sr_wu_get, sr_wu_put};
    use crate::dev::softraidvar::{SR_WU_PENDING, SdMeta};
    use crate::testutil::printf_count_here;

    /// `MAXPHYS` in blocks: a strip.
    const STRIP: usize = MAXPHYS;
    /// The chunks' size in the arrays: four strips.
    const BLOCKS: i64 = 4 * (MAXPHYS as i64) / 512;

    const SD_STATES: [i32; 8] = [
        BIOC_SDONLINE,
        BIOC_SDOFFLINE,
        BIOC_SDINVALID,
        BIOC_SDREBUILD,
        BIOC_SDHOTSPARE,
        BIOC_SDUNUSED,
        BIOC_SDSCRUB,
        7,
    ];

    fn array(n: usize) -> Array {
        Array::new(sr_raid5_discipline_init(), &vec![BIOC_SDONLINE; n], BLOCKS)
    }

    /// Every row's strips (data and parity) XOR to zero over the chunks.
    fn assert_parity(a: &Array) {
        for (i, b) in a.disk[0].iter().enumerate() {
            let x = a.disk[1..].iter().fold(*b, |x, d| x ^ d[i]);
            assert_eq!(x, 0, "byte {i} of every chunk");
        }
    }

    #[test]
    fn strip_map_is_left_asymmetric() {
        // 3 chunks: the parity starts on the last chunk and moves left one chunk per row;
        // the data fills the others left to right.
        let g = Raid5Geom {
            strip_bits: 16,
            no_chunk: 2,
        };
        let map: Vec<_> = (0..7).map(|s| g.chunks(s)).collect();
        assert_eq!(
            map,
            [(0, 2), (1, 2), (0, 1), (2, 1), (1, 0), (2, 0), (0, 2)]
        );
        // Any width: each row's data chunks and its parity are the chunks, once each.
        for n in 3..9 {
            let g = Raid5Geom {
                strip_bits: 16,
                no_chunk: n as i64 - 1,
            };
            for row in 0..(3 * n as i64) {
                let mut seen = vec![false; n];
                let mut parity = None;
                for k in 0..(n as i64 - 1) {
                    let (c, p) = g.chunks(row * (n as i64 - 1) + k);
                    assert!(!seen[c], "chunk {c} twice in row {row}");
                    seen[c] = true;
                    assert_eq!(*parity.get_or_insert(p), p, "one parity per row");
                }
                let p = parity.expect("a parity");
                assert!(!seen[p], "the parity is not a data chunk");
                seen[p] = true;
                assert!(seen.iter().all(|&s| s));
            }
        }
    }

    #[test]
    fn strip_map_partial_strips() {
        // 3 data chunks, 64 KB strips; 1024 bytes before the end of strip 4 and 2048 into
        // strip 5: row 1, whose parity is on chunk 3 - 1 = 2.
        let g = Raid5Geom {
            strip_bits: 16,
            no_chunk: 3,
        };
        let blkno = (5 * STRIP as i64 - 1024) / 512;
        let walk = StripWalk::new(16, 3, blkno, 3072).expect("a walk");
        let strips: Vec<_> = walk.collect();
        assert_eq!(
            strips,
            [
                Strip {
                    no: 4,
                    row: 1,
                    lba: (STRIP as i64 + STRIP as i64 - 1024) / 512,
                    len: 1024,
                    off: 0
                },
                Strip {
                    no: 5,
                    row: 1,
                    lba: STRIP as i64 / 512,
                    len: 2048,
                    off: 1024
                },
            ]
        );
        // strip 4 % 3 = 1 is left of the parity; strip 5 % 3 = 2 is its chunk: moved right.
        assert_eq!(g.chunks(4), (1, 2));
        assert_eq!(g.chunks(5), (3, 2));
        // No data chunk, a strip under a block, an end past a daddr_t: no walk.
        assert!(StripWalk::new(16, 0, 0, 512).is_none());
        assert!(StripWalk::new(8, 2, 0, 512).is_none());
        assert!(StripWalk::new(16, 2, i64::MAX / 512, 1024).is_none());
    }

    #[test]
    fn any_walk_covers_its_transfer_strip_by_strip() {
        // A property test over random geometries and transfers (xorshift: `proptest` is not
        // in the workspace): the strips' lengths sum to the transfer, their data offsets are
        // contiguous, each lies inside its strip of its chunk, and `rows()` covers each
        // strip's row.
        let mut rng = Rng(0x5eed_5a1d_0000_0005);
        for _ in 0..4000 {
            let bits = DEV_BSHIFT + rng.below(12) as u32;
            let no_chunk = 1 + rng.below(8) as i64;
            let blkno = match rng.below(3) {
                0 => rng.below(1 << 10) as i64,
                1 => rng.below(1 << 40) as i64,
                _ => (rng.below(1 << 20) as i64) << (bits - DEV_BSHIFT),
            };
            let datalen = match rng.below(3) {
                0 => rng.below(1 << 12) as usize,
                1 => (rng.below(1 << 13) as usize) << DEV_BSHIFT,
                _ => rng.below(1 << 22) as usize,
            };
            let case = (bits, no_chunk, blkno, datalen);
            let walk = StripWalk::new(bits, no_chunk, blkno, datalen).expect("a walk");
            let strip = 1usize << bits;
            let row_size = walk.row_size();
            assert_eq!(row_size, (no_chunk << bits) / 512, "{case:?}");
            let strips: Vec<Strip> = walk.clone().collect();
            assert_eq!(
                strips.iter().map(|s| s.len).sum::<usize>(),
                datalen,
                "{case:?}"
            );
            assert_eq!(strips.is_empty(), datalen == 0, "{case:?}");
            let mut at = 0usize;
            for (i, s) in strips.iter().enumerate() {
                assert_eq!(s.off, at, "{case:?}: contiguous at strip {i}");
                assert!(s.len > 0, "{case:?}");
                // The strip holds the transfer's byte `off`.
                let byte = blkno * 512 + at as i64;
                assert_eq!(s.no, byte >> bits, "{case:?}: strip {i}");
                assert_eq!(s.row, s.no / no_chunk, "{case:?}: strip {i}");
                // Inside its strip of its chunk: the row's strip at `row << bits`.
                let in_strip = s.lba * 512 - (s.row << bits);
                assert_eq!(in_strip, byte & (strip as i64 - 1), "{case:?}: strip {i}");
                assert!(in_strip as usize + s.len <= strip, "{case:?}: strip {i}");
                if i + 1 < strips.len() {
                    assert_eq!(in_strip as usize + s.len, strip, "{case:?}: strip {i} full");
                }
                at += s.len;
            }
            match walk.rows() {
                None => assert!(strips.is_empty(), "{case:?}"),
                Some((start, end)) => {
                    let last = strips[strips.len() - 1].row;
                    assert_eq!(start, strips[0].row * row_size, "{case:?}");
                    assert_eq!(end, last * row_size + row_size - 1, "{case:?}");
                    for s in &strips {
                        assert!(start <= s.row * row_size, "{case:?}");
                        assert!(s.row * row_size + row_size - 1 <= end, "{case:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_walk_plans_one_parity_range_per_overlap() {
        // 4 KB strips over 3 data chunks: a row is 12 KB, 24 blocks.
        let plans = |blkno, len| StripWalk::new(12, 3, blkno, len).expect("a walk").plans();
        let plan = |lba, len, strips| ParityPlan { lba, len, strips };
        // From 2 KB into row 0 to 2 KB into row 1: row 0's three strips overlap on its
        // parity chunk ([2 KB, 4 KB), then [0, 4 KB) twice), one range; row 1's strip alone.
        let (strips, p) = plans(4, 3 * 4096);
        assert_eq!(p, [plan(0, 4096, 0..3), plan(8, 2048, 3..4)]);
        assert_eq!(p[0].at(&strips[0]), 2048);
        assert_eq!(p[0].at(&strips[2]), 0);
        // Its pieces: on [0, 2 KB) strips 1 and 2 are written, on [2 KB, 4 KB) all three.
        let pieces: Vec<_> = p[0].pieces(&strips).collect();
        assert_eq!(pieces, [(0, 2048), (2048, 4096)]);
        let written = |pl: &ParityPlan, strips: &[Strip], piece| -> Vec<i64> {
            pl.writes(strips, piece).map(|s| s.no).collect()
        };
        assert_eq!(written(&p[0], &strips, (0, 2048)), [1, 2]);
        assert_eq!(written(&p[0], &strips, (2048, 4096)), [0, 1, 2]);
        assert_eq!(p[1].pieces(&strips).collect::<Vec<_>>(), [(0, 2048)]);

        // Two strips of a row that miss each other on the parity chunk keep a range each.
        let (_, p) = plans(4, 4096);
        assert_eq!(p, [plan(4, 2048, 0..1), plan(0, 2048, 1..2)]);

        // A length that is not whole blocks (`SCIOCCOMMAND`): its last strip, which ends
        // inside a block, keeps a plan of its own, the C's, though it overlaps the strip
        // before it; its data write and its parity write both fail on the chunk, as the C's.
        let (strips, p) = plans(4, 4096 + 100);
        assert_eq!(p, [plan(4, 2048, 0..1), plan(0, 2148, 1..2)]);
        assert_eq!(p[1].pieces(&strips).collect::<Vec<_>>(), [(0, 2148)]);
        assert_eq!(written(&p[1], &strips, (0, 2148)), [1]);
        // Over a whole row and into the next: the row's whole strips share a plan, the
        // partial one does not join it.
        let (_, p) = plans(0, 3 * 4096 + 2048 + 100);
        assert_eq!(p, [plan(0, 4096, 0..3), plan(8, 2148, 3..4)]);
        let (_, p) = plans(4, 2 * 4096 + 100);
        assert_eq!(p, [plan(0, 4096, 0..2), plan(0, 2148, 2..3)]);

        // `MAXPHYS` strips, every volume `create` makes: a plan per strip, the C's.
        let mut rng = Rng(0x0344);
        for _ in 0..2000 {
            let no_chunk = 1 + rng.below(8) as i64;
            let blkno = rng.below(1 << 20) as i64;
            let len = 1 + rng.below(MAXPHYS as u64) as usize;
            let walk = StripWalk::new(16, no_chunk, blkno, len).expect("a walk");
            let (strips, p) = walk.plans();
            assert_eq!(p.len(), strips.len(), "{no_chunk} {blkno} {len}");
            for (k, (pl, s)) in p.iter().zip(&strips).enumerate() {
                assert_eq!(*pl, plan(s.lba, s.len, k..k + 1));
                assert_eq!(pl.pieces(&strips).collect::<Vec<_>>(), [(0, s.len)]);
            }
        }
    }

    #[test]
    fn writes_over_strips_of_one_row_keep_parity() {
        // docs/OPENBSD_BUGS.md, row 344: 4 KB strips, so a transfer's strips share rows and
        // overlap on their parity chunk. The C writes one parity per strip there, each made
        // with the other strips' old data, and the last one wins.
        let mut a = array(4);
        a.restripe(4096);
        let size = a.size();
        let mut model = vec![0u8; size];
        // Row 0 from 2 KB (three strips on one parity range), then a strip of row 1.
        let data = bytes(1, 3 * 4096);
        a.write(2048, &data);
        model[2048..2048 + data.len()].copy_from_slice(&data);
        assert_parity(&a);
        let mut rng = Rng(0x344);
        for i in 0..24 {
            let len = (1 + rng.below(32 * 1024 / 512) as usize) * 512;
            let off = rng.below(((size - len) / 512) as u64) as usize * 512;
            let data = bytes(10 + i, len);
            a.write(off, &data);
            model[off..off + len].copy_from_slice(&data);
            assert_parity(&a);
        }
        for off in (0..size).step_by(STRIP) {
            assert_eq!(a.read(off, STRIP), model[off..off + STRIP], "at {off}");
        }
    }

    #[test]
    fn degraded_writes_over_strips_of_one_row_read_back() {
        // Row 344 with a chunk missing: on a piece of a row the missing chunk writes, its
        // parity is made from the others' data (cases 1 and 3); on a piece it does not, from
        // the old parity and the old data of the chunks written there (case 4).
        for missing in 0..4 {
            let mut a = array(4);
            a.restripe(4096);
            let size = a.size();
            let mut model = vec![0u8; size];
            a.set(missing, BIOC_SDOFFLINE);
            a.disk[missing] = bytes(99, BLOCKS as usize * 512);
            a.fail[missing] = true;
            let mut rng = Rng(0x3440 + missing as u64);
            for i in 0..16 {
                let len = (1 + rng.below(32 * 1024 / 512) as usize) * 512;
                let off = rng.below(((size - len) / 512) as u64) as usize * 512;
                let data = bytes(100 + i, len);
                a.write(off, &data);
                model[off..off + len].copy_from_slice(&data);
            }
            for off in (0..size).step_by(16 * 1024) {
                assert_eq!(
                    a.read(off, 16 * 1024),
                    model[off..off + 16 * 1024],
                    "chunk {missing} gone, at {off}"
                );
            }
        }
    }

    #[test]
    fn writes_over_strips_of_one_row_with_a_chunk_in_rebuild_keep_parity() {
        // Row 344 with a chunk in rebuild: it is not online, so a piece of a row that it does
        // not write, and whose parity it does not hold, reads the old data of the chunks
        // written there and the old parity (case 4); it still takes its own writes.
        // 4 KB strips over 4 chunks, row 0: data on 0, 1, 2, parity on 3. Chunk 2 rebuilds;
        // from 1 KB into strip 0 to 2 KB into strip 1: one plan over [0, 4 KB), whose
        // pieces [0, 1 KB) (strip 1 written), [1 KB, 2 KB) (both) and [2 KB, 4 KB) (strip
        // 0) each read their written chunks, then the parity.
        let mut a = array(4);
        a.restripe(4096);
        let size = a.size();
        let mut model = bytes(31, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        a.set(2, BIOC_SDREBUILD);
        let data = bytes(32, 5 * 1024);
        let w = a.unit(false, 2, &data);
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, w), Ok(()));
        {
            let st = a.sd.state.lock();
            let s = &*st;
            let r = s
                .wu_pendq
                .iter(&s.wu)
                .next()
                .map(WuId)
                .expect("the reads pending");
            let targets: Vec<_> = s.wu[r.0]
                .ccbs
                .iter(&s.ccb)
                .map(|c| s.ccb[c].target)
                .collect();
            assert_eq!(targets, [1, 3, 0, 1, 3, 0, 3], "case 4 on every piece");
        }
        a.run();
        sr_wu_put(&a.sd, w);
        assert_eq!(done().len(), 1);
        model[1024..1024 + data.len()].copy_from_slice(&data);
        assert_parity(&a);

        // And any chunk in rebuild under random writes over several strips of a row.
        for rebuilding in 0..4 {
            a.set(2, BIOC_SDONLINE);
            a.set(rebuilding, BIOC_SDREBUILD);
            let mut rng = Rng(0x3441 + rebuilding as u64);
            for i in 0..16 {
                let len = (1 + rng.below(32 * 1024 / 512) as usize) * 512;
                let off = rng.below(((size - len) / 512) as u64) as usize * 512;
                let data = bytes(200 + i, len);
                a.write(off, &data);
                model[off..off + len].copy_from_slice(&data);
                assert_parity(&a);
            }
            a.set(rebuilding, BIOC_SDONLINE);
            for off in (0..size).step_by(16 * 1024) {
                assert_eq!(
                    a.read(off, 16 * 1024),
                    model[off..off + 16 * 1024],
                    "chunk {rebuilding} rebuilt, at {off}"
                );
            }
        }
    }

    #[test]
    fn a_transfer_across_row_0_collides_from_row_0() {
        // 2 data chunks of 64 KB strips: a row is 256 blocks. Two blocks across the end of
        // row 0 lock rows 0 and 1; the C's `swu_blk_start == 0` test gave row 1's start.
        let walk = StripWalk::new(16, 2, 255, 1024).expect("a walk");
        assert_eq!(walk.row_size(), 256);
        assert_eq!(walk.rows(), Some((0, 511)));
        let walk = StripWalk::new(16, 2, 511, 1024).expect("a walk");
        assert_eq!(walk.rows(), Some((256, 767)));
        let walk = StripWalk::new(16, 2, 3, 512).expect("a walk");
        assert_eq!(walk.rows(), Some((0, 255)));
    }

    #[test]
    fn xor_works_in_words() {
        let mut a = vec![0xffu8; 7];
        sr_raid5_xor(&mut a, &[0x0f; 7]);
        // 7 & !3 = 4 bytes: the C's one 32-bit word
        assert_eq!(a, [0xf0, 0xf0, 0xf0, 0xf0, 0xff, 0xff, 0xff]);
        let mut a = vec![1u8; 8];
        sr_raid5_xor(&mut a, &[1; 4]);
        assert_eq!(a, [0, 0, 0, 0, 1, 1, 1, 1], "the shorter");
    }

    #[test]
    fn volume_size_create_and_words() {
        // (coerced & ~(strip blocks - 1)) * (chunks - 1)
        assert_eq!(parity_volume_size(1000, MAXPHYS as u32, 2), 896 * 2);
        assert_eq!(parity_volume_size(127, MAXPHYS as u32, 4), 0);
        assert_eq!(parity_volume_size(1 << 40, MAXPHYS as u32, 3), 3 << 40);

        let (sd, _) = disc(sr_raid5_discipline_init(), &[(BIOC_SDONLINE, 1000); 3]);
        let mut ss = status();
        assert_eq!(sd.dis.create(&sd, &mut ss, &mut zeroed(), 3, 1000), Ok(()));
        {
            let m = sd.meta.read();
            assert_eq!({ m.md.ssdi().ssd_strip_size }, MAXPHYS as u32);
            assert_eq!({ m.md.ssdi().ssd_size }, 896 * 2);
        }
        assert_eq!(sd.max_ccb_per_wu(), 3);
        assert_eq!(sd.dis.openings(&sd), Some(8), "(18 - 2) / 2");
        assert_eq!(
            sd.dis.create(&sd, &mut ss, &mut zeroed(), 2, 1000),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "RAID 5 requires three or more chunks");

        // An assembled volume with a strip that is not a power of two.
        let (sd, _) = disc(sr_raid5_discipline_init(), &[(BIOC_SDONLINE, 1000); 4]);
        sd.meta.write().md.ssdi_mut().ssd_strip_size = 3 * 512;
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 4, None),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "invalid strip size");
        sd.meta.write().md.ssdi_mut().ssd_strip_size = 4096;
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 4, None),
            Ok(())
        );
        assert_eq!(sd.max_ccb_per_wu(), 4);

        assert_eq!(sd.name(), "RAID 5");
        assert_eq!(sd.r#type(), SR_MD_RAID5);
        assert_eq!(
            sd.capabilities(),
            SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REBUILD | SR_CAP_REDUNDANT
        );
        assert_eq!(sd.max_wu(), SR_RAID5_NOWU + 2);
    }

    #[test]
    fn chunk_state_table() {
        let allowed = [
            (BIOC_SDONLINE, BIOC_SDOFFLINE),
            (BIOC_SDONLINE, BIOC_SDSCRUB),
            (BIOC_SDOFFLINE, BIOC_SDREBUILD),
            (BIOC_SDSCRUB, BIOC_SDONLINE),
            (BIOC_SDSCRUB, BIOC_SDOFFLINE),
            (BIOC_SDREBUILD, BIOC_SDONLINE),
            (BIOC_SDREBUILD, BIOC_SDOFFLINE),
        ];
        for old in SD_STATES {
            for new in SD_STATES {
                assert_eq!(
                    raid5_chunk_transition_ok(old, new),
                    allowed.contains(&(old, new)),
                    "{old} -> {new}"
                );
            }
        }
    }

    #[test]
    fn volume_state_from_chunks() {
        let st = |on, off, scrub, reb| {
            let mut s = [0usize; SR_MAX_STATES];
            s[BIOC_SDONLINE as usize] = on;
            s[BIOC_SDOFFLINE as usize] = off;
            s[BIOC_SDSCRUB as usize] = scrub;
            s[BIOC_SDREBUILD as usize] = reb;
            s
        };
        assert_eq!(raid5_vol_state(&st(4, 0, 0, 0), 4), Some(BIOC_SVONLINE));
        assert_eq!(raid5_vol_state(&st(3, 1, 0, 0), 4), Some(BIOC_SVDEGRADED));
        assert_eq!(raid5_vol_state(&st(3, 0, 0, 1), 4), Some(BIOC_SVREBUILD));
        assert_eq!(raid5_vol_state(&st(3, 0, 1, 0), 4), Some(BIOC_SVSCRUB));
        assert_eq!(raid5_vol_state(&st(2, 2, 0, 0), 4), Some(BIOC_SVOFFLINE));
        assert_eq!(raid5_vol_state(&st(2, 1, 0, 1), 4), Some(BIOC_SVOFFLINE));
        assert_eq!(raid5_vol_state(&st(0, 3, 0, 0), 3), Some(BIOC_SVOFFLINE));
        // One chunk down in a state the C counts nowhere (a hot spare): degraded.
        let mut s = st(3, 0, 0, 0);
        s[BIOC_SDHOTSPARE as usize] = 1;
        assert_eq!(raid5_vol_state(&s, 4), Some(BIOC_SVDEGRADED));
        // The transitions are RAID 1's table, which the C repeats.
        assert!(raid1_vol_transition_ok(BIOC_SVONLINE, BIOC_SVDEGRADED));
        assert!(raid1_vol_transition_ok(BIOC_SVBUILDING, BIOC_SVONLINE));
        assert!(!raid1_vol_transition_ok(BIOC_SVOFFLINE, BIOC_SVOFFLINE));
    }

    #[test]
    fn set_chunk_state_runs_the_machine_without_a_hot_spare() {
        let a = array(3);
        let sd = &a.sd;
        let mut st = sd.state.lock();
        sd.dis.set_chunk_state(sd, &mut st, 0, BIOC_SDONLINE);
        assert!(!st.must_flush);
        assert!(!st.take_kicks().any());

        sd.dis.set_chunk_state(sd, &mut st, 1, BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVDEGRADED);
        assert!(st.must_flush);
        let k = st.take_kicks();
        assert!(
            k.meta_save && !k.hotspare_rebuild,
            "RAID 5 looks for no hot spare"
        );

        // offline -> rebuild -> offline: the C's RAID 5 does not abort the rebuild
        sd.dis.set_chunk_state(sd, &mut st, 1, BIOC_SDREBUILD);
        assert_eq!(st.vol_status, BIOC_SVREBUILD);
        sd.dis.set_chunk_state(sd, &mut st, 1, BIOC_SDOFFLINE);
        assert!(!sd.reb_abort());
        assert_eq!(st.vol_status, BIOC_SVDEGRADED);
        // A second chunk down: offline.
        sd.dis.set_chunk_state(sd, &mut st, 2, BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVOFFLINE);
    }

    #[test]
    fn writes_keep_parity_and_read_back() {
        let mut a = array(4);
        let size = a.size();
        assert_eq!(size, 3 * 4 * STRIP);
        let mut model = vec![0u8; size];
        let mut rng = Rng(0x5eed);
        for i in 0..24 {
            // A transfer is at most MAXPHYS, a strip (smaller strips:
            // `writes_over_strips_of_one_row_keep_parity`).
            let blocks = 1 + rng.below(STRIP as u64 / 512) as usize;
            let len = blocks * 512;
            let off = rng.below(((size - len) / 512) as u64) as usize * 512;
            let data = bytes(i, len);
            a.write(off, &data);
            model[off..off + len].copy_from_slice(&data);
            assert_parity(&a);
        }
        for off in (0..size).step_by(STRIP) {
            assert_eq!(
                a.read(off, STRIP),
                model[off..off + STRIP],
                "strip at {off}"
            );
        }
        // A read across strips and rows.
        let off = STRIP * 5 - 1536;
        assert_eq!(a.read(off, 4096), model[off..off + 4096]);
    }

    #[test]
    fn any_one_missing_chunk_is_regenerated() {
        let mut a = array(4);
        let size = a.size();
        let model = bytes(7, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        let line = "is offline, can't read";
        let before = printf_count_here(line);
        let mut rng = Rng(0xdead);
        for missing in 0..4 {
            a.set(missing, BIOC_SDOFFLINE);
            assert_eq!(a.sd.state.lock().vol_status, BIOC_SVDEGRADED);
            // Its bytes are never read: they are garbage, and its I/O fails.
            let good = core::mem::replace(&mut a.disk[missing], bytes(99, BLOCKS as usize * 512));
            a.fail[missing] = true;
            for _ in 0..16 {
                let len = (1 + rng.below(2 * STRIP as u64 / 512) as usize) * 512;
                let off = rng.below(((size - len) / 512) as u64) as usize * 512;
                assert_eq!(
                    a.read(off, len),
                    model[off..off + len],
                    "chunk {missing} gone, {off}+{len}"
                );
            }
            a.fail[missing] = false;
            a.disk[missing] = good;
            a.set(missing, BIOC_SDONLINE);
        }
        assert_eq!(printf_count_here(line), before);
    }

    #[test]
    fn degraded_writes_cover_the_four_cases() {
        // Chunk 1 gone: per row it is the data chunk written (case 3), the parity (case 2)
        // or another data chunk (case 4); with every chunk up, case 1.
        let mut a = array(3);
        let size = a.size();
        let mut model = bytes(3, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        a.set(1, BIOC_SDOFFLINE);
        a.disk[1] = bytes(5, BLOCKS as usize * 512);
        a.fail[1] = true;
        let mut rng = Rng(77);
        for i in 0..20 {
            let len = (1 + rng.below(STRIP as u64 / 512) as usize) * 512;
            let off = rng.below(((size - len) / 512) as u64) as usize * 512;
            let data = bytes(100 + i, len);
            a.write(off, &data);
            model[off..off + len].copy_from_slice(&data);
        }
        for off in (0..size).step_by(STRIP) {
            assert_eq!(
                a.read(off, STRIP),
                model[off..off + STRIP],
                "degraded, {off}"
            );
        }
    }

    #[test]
    fn writes_onto_a_rebuilding_chunk_reach_it() {
        let mut a = array(3);
        a.set(2, BIOC_SDREBUILD);
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVREBUILD);
        let size = a.size();
        let model = bytes(11, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        // Written with its parity on the rebuilding chunk: consistent once it is online.
        assert_parity(&a);
        a.set(2, BIOC_SDONLINE);
        for off in (0..size).step_by(STRIP) {
            assert_eq!(a.read(off, STRIP), model[off..off + STRIP]);
        }
    }

    /// The saves a rebuild asked for, counted.
    static SAVES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn count_save(_: &SdRef, _: &mut SdMeta, _: u32) -> Result<(), Errno> {
        SAVES.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// A rebuild of `a`'s chunk in rebuild, run on a thread of its own while this one
    /// answers the chunks.
    fn rebuild(a: &mut Array) {
        let sd = a.sd.clone();
        let t = std::thread::spawn(move || sd.dis.rebuild(&sd, count_save));
        while !t.is_finished() {
            a.run();
            std::thread::yield_now();
        }
        a.run();
        t.join().expect("the rebuild");
    }

    #[test]
    fn a_rebuild_regenerates_the_chunk_and_brings_it_online() {
        let mut a = array(4);
        let size = a.size();
        let model = bytes(21, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        let good = a.disk[2].clone();
        a.disk[2] = bytes(42, BLOCKS as usize * 512);
        a.set(2, BIOC_SDREBUILD);
        let runs = systq_runs();
        rebuild(&mut a);
        assert_eq!(a.disk[2], good, "the chunk regenerated");
        assert_eq!(a.sd.state.lock().io.status(2), BIOC_SDONLINE);
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVONLINE);
        assert!(
            a.meta_save_asked(runs),
            "the new state saved by systq's task"
        );
        assert_eq!({ a.sd.meta.read().md.ssd_rebuild }, 0);
        assert!(done().is_empty(), "no client transfer");

        // An abort is seen after the strip it was asked during: the chunk stays in rebuild,
        // its progress saved.
        a.disk[2] = bytes(43, BLOCKS as usize * 512);
        a.set(2, BIOC_SDREBUILD);
        a.sd.set_reb_abort(true);
        let saves = SAVES.load(Ordering::Relaxed);
        rebuild(&mut a);
        a.sd.set_reb_abort(false);
        assert_eq!(a.sd.state.lock().io.status(2), BIOC_SDREBUILD);
        assert!(SAVES.load(Ordering::Relaxed) > saves);
        let strip = STRIP;
        assert_eq!(a.disk[2][..strip], good[..strip], "the first strip only");
        assert_ne!(a.disk[2][strip..2 * strip], good[strip..2 * strip]);
    }

    #[test]
    fn a_write_into_the_row_being_rebuilt_waits_for_the_step() {
        // 4 chunks, chunk 3 rebuilt from row 2: the step locks row 2 (the C's row 0), and a
        // client write into row 2 is deferred behind it.
        let mut a = array(4);
        let size = a.size();
        let mut model = bytes(51, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        let row_size = 3 * STRIP as i64 / 512;
        a.set(3, BIOC_SDREBUILD);
        a.sd.meta.write().md.ssd_rebuild = 2 * row_size;
        let sd = a.sd.clone();
        let t = std::thread::spawn(move || sd.dis.rebuild(&sd, count_save));
        // The step of row 2, its reads pending.
        let step = loop {
            {
                let st = a.sd.state.lock();
                let s = &*st;
                let found = s
                    .wu_pendq
                    .iter(&s.wu)
                    .find(|&i| s.wu[i].flags & SR_WUF_REBUILD != 0)
                    .map(|i| (s.wu[i].blk_start, s.wu[i].blk_end));
                if let Some(f) = found {
                    break f;
                }
            }
            assert!(!t.is_finished(), "the rebuild stopped before its step");
            std::thread::yield_now();
        };
        assert_eq!(step, (2 * row_size, 3 * row_size - 1), "row 2 locked");
        let off = 2 * row_size as usize * 512 + 4096;
        let data = bytes(52, 8192);
        let w = a.unit(false, (off / 512) as u32, &data);
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, w), Ok(()));
        {
            let mut st = a.sd.state.lock();
            let r = collider_of(&st, w).expect("the write's reads");
            assert_eq!(
                st.unit(r).state,
                SR_WU_DEFERRED,
                "behind the rebuild's step"
            );
        }
        while !t.is_finished() {
            a.run();
            std::thread::yield_now();
        }
        a.run();
        t.join().expect("the rebuild");
        sr_wu_put(&a.sd, w);
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, XS_NOERROR);
        model[off..off + data.len()].copy_from_slice(&data);
        assert_eq!(a.sd.state.lock().io.status(3), BIOC_SDONLINE);
        assert_parity(&a);
        for off in (0..size).step_by(STRIP) {
            assert_eq!(
                a.read(off, STRIP),
                model[off..off + STRIP],
                "strip at {off}"
            );
        }
    }

    #[test]
    fn a_resumed_rebuild_starts_where_it_stopped() {
        let mut a = array(3);
        let size = a.size();
        let model = bytes(31, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        let good = a.disk[0].clone();
        a.disk[0] = vec![0xa5; BLOCKS as usize * 512];
        a.set(0, BIOC_SDREBUILD);
        // Two strips (rows) done: ssd_rebuild is chunk_lba * chunk_count of the third.
        a.sd.meta.write().md.ssd_rebuild = 2 * 128 * 2;
        let line = "softraid0: resuming rebuild on sd9 at ";
        let before = printf_count_here(line);
        rebuild(&mut a);
        assert!(printf_count_here(line) > before || crate::testutil::printf_count(line) > 0);
        assert_eq!(
            a.disk[0][..2 * STRIP],
            vec![0xa5; 2 * STRIP][..],
            "not redone"
        );
        assert_eq!(a.disk[0][2 * STRIP..], good[2 * STRIP..]);
        assert_eq!(a.sd.state.lock().io.status(0), BIOC_SDONLINE);

        // A restart past the chunk: from 0.
        a.disk[0] = vec![0x5a; BLOCKS as usize * 512];
        a.set(0, BIOC_SDREBUILD);
        a.sd.meta.write().md.ssd_rebuild = 1 << 40;
        rebuild(&mut a);
        assert_eq!(a.disk[0], good);

        // A negative restart (crafted metadata): from 0, never before the data area.
        a.disk[0] = vec![0x3c; BLOCKS as usize * 512];
        a.set(0, BIOC_SDREBUILD);
        a.sd.meta.write().md.ssd_rebuild = -2 * 128 * 2;
        rebuild(&mut a);
        assert_eq!(a.disk[0], good);
        assert_eq!(a.sd.state.lock().io.status(0), BIOC_SDONLINE);
    }

    #[test]
    fn a_failed_read_is_retried_degraded() {
        let mut a = array(3);
        let size = a.size();
        let model = bytes(41, size);
        for off in (0..size).step_by(STRIP) {
            a.write(off, &model[off..off + STRIP]);
        }
        // Strip 0 is on chunk 0: its read fails, the chunk goes offline, the read is
        // retried and regenerated from chunks 1 and 2.
        a.fail[0] = true;
        let line = "sd9: retrying read on block 0\n";
        let before = printf_count_here(line);
        assert_eq!(a.read(0, 4096), model[..4096]);
        assert_eq!(printf_count_here(line), before + 1);
        assert_eq!(a.sd.state.lock().io.status(0), BIOC_SDOFFLINE);
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVDEGRADED);
    }

    #[test]
    fn a_write_whose_ios_all_fail_is_given_up() {
        let mut a = array(3);
        // Strip 0: data on chunk 0, parity on chunk 2; chunk 1 is read for the parity.
        a.fail = vec![true, false, true];
        let line = "sd9: permanently fail write on block 0\n";
        let before = printf_count_here(line);
        let (e, _) = a.io(false, 0, &[1; 512]).expect("queued");
        assert_eq!(e, XS_DRIVER_STUFFUP);
        assert_eq!(printf_count_here(line), before + 1);
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVOFFLINE);
    }

    #[test]
    fn a_write_waits_behind_its_reads() {
        let mut a = array(3);
        let w = a.unit(false, 8, &[3; 1024]);
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, w), Ok(()));
        {
            let mut st = a.sd.state.lock();
            let u = st.unit(w);
            assert_eq!(
                (u.state, u.on(), u.io_count),
                (SR_WU_DEFERRED, WuQueue::Def, 2)
            );
            let (bs, be) = (u.blk_start, u.blk_end);
            assert_eq!((bs, be), (0, 255), "the whole row");
            let s = &*st;
            let r = s
                .wu_pendq
                .iter(&s.wu)
                .next()
                .map(WuId)
                .expect("the reads pending");
            // The new parity of strip 0 (data on chunk 0, parity on chunk 2) needs the
            // row's other data chunk: one read, of chunk 1.
            let targets: Vec<_> = s.wu[r.0]
                .ccbs
                .iter(&s.ccb)
                .map(|c| s.ccb[c].target)
                .collect();
            assert_eq!(targets, [1]);
            let ru = st.unit(r);
            assert_eq!(ru.collider, Some(w));
            assert_eq!(ru.flags & SR_WUF_DISCIPLINE, SR_WUF_DISCIPLINE);
            assert_eq!((ru.blk_start, ru.blk_end), (bs, be));
            assert!(ru.xs.is_none());
        }
        a.run();
        sr_wu_put(&a.sd, w);
        assert_eq!(done().len(), 1);
        assert_parity(&a);
        let st = a.sd.state.lock();
        assert!(st.wu_pendq.is_empty() && st.wu_defq.is_empty());
        assert_eq!(
            st.wu_freeq.len(),
            st.wu.len(),
            "every unit back, the reads' too"
        );
    }

    #[test]
    fn a_requeued_write_keeps_its_place_behind_reused_reads() {
        // Two writes into row 0 of a 3-chunk volume: the first's reads (r1) pending, the
        // first deferred behind them, the second's reads (r2) and the second behind the
        // first. Chunk 0 fails under the first's data write: the first succeeds on its
        // parity, its collider chain is recreated (r2 had no transfer for the C's
        // sr_validate_io), and the second, its data chunk gone, writes the parity alone.
        let mut a = array(3);
        let w1 = a.unit(false, 0, &[1; 512]);
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, w1), Ok(()));
        let w2 = a.unit(false, 8, &[2; 512]);
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, w2), Ok(()));
        {
            let mut st = a.sd.state.lock();
            let r2 = collider_of(&st, w2).expect("the second's reads");
            assert_eq!(st.unit(w1).collider, Some(r2), "behind the first");
            assert_eq!(st.unit(r2).on(), WuQueue::Def);
        }
        a.fail[0] = true;
        a.run();
        let d = done();
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|(e, _)| *e == XS_NOERROR), "{d:?}");
        sr_wu_put(&a.sd, w1);
        sr_wu_put(&a.sd, w2);
        {
            let st = a.sd.state.lock();
            assert_eq!(st.io.status(0), BIOC_SDOFFLINE);
            assert!(st.wu_pendq.is_empty() && st.wu_defq.is_empty());
            assert_eq!(
                st.wu_freeq.len(),
                st.wu.len(),
                "r2 reused, then given back once"
            );
        }
        a.fail[0] = false;
        let mut want = vec![0u8; 8192];
        want[..512].fill(1);
        want[4096..4608].fill(2);
        assert_eq!(a.read(0, 8192), want, "both writes in the parity");
    }

    #[test]
    fn a_requeued_write_moves_the_reads_chain_by_hand() {
        // sr_parity_reads and sr_parity_schedule on hand-made chains: new reads go between
        // a write and the unit before it; a read unit no longer needed leaves the chain.
        let a = array(3);
        let sd = &a.sd;
        let unit = || sr_wu_get(sd).expect("a unit");
        let (f, w, fresh) = (unit(), unit(), unit());
        let mut st = sd.state.lock();
        st.unit(f).collider = Some(w);
        st.unit(w).state = SR_WU_REQUEUE;
        st.wu_enqueue(w, WuQueue::Def);
        let rd = sr_parity_reads(&mut st, w, true, Some(fresh));
        assert_eq!(rd.r, Some(fresh), "no read unit before it: its own");
        sr_parity_addio(
            sd,
            &mut st,
            fresh,
            1,
            0,
            512,
            None,
            SCSI_DATA_IN,
            0,
            no_opaque,
        )
        .expect("a ccb");
        sr_parity_schedule(sd, st, w, rd);
        let mut st = sd.state.lock();
        assert_eq!(st.unit(f).collider, Some(fresh));
        let r = st.unit(fresh);
        assert_eq!(
            (r.collider, r.state, r.on()),
            (Some(w), SR_WU_DEFERRED, WuQueue::Def)
        );
        assert_eq!(r.flags & SR_WUF_DISCIPLINE, SR_WUF_DISCIPLINE);
        assert_eq!(st.unit(w).on(), WuQueue::Def, "queued once");

        // Re-run again, the reads not needed any more: the reads unit goes back.
        let fresh2 = {
            drop(st);
            unit()
        };
        let mut st = sd.state.lock();
        let rd = sr_parity_reads(&mut st, w, true, Some(fresh2));
        assert_eq!(rd.r, Some(fresh), "the reads before it, reused");
        assert_eq!(st.unit(fresh).io_count, 0, "its ccbs released");
        let free = st.wu_freeq.len();
        sr_parity_schedule(sd, st, w, rd);
        let mut st = sd.state.lock();
        assert_eq!(st.unit(f).collider, Some(w));
        assert_eq!(st.wu_freeq.len(), free + 2, "the reads and the spare back");
        assert_eq!(st.unit(w).on(), WuQueue::Def);
        st.wu_dequeue(w);
        st.unit(w).state = SR_WU_PENDING;
        drop(st);
        sr_wu_put(sd, w);
        sr_wu_put(sd, f);
    }

    #[test]
    fn a_requeued_write_behind_a_rebuild_step_keeps_the_step() {
        // A write re-run while it waits behind a rebuild step's write unit (deferred, no
        // transfer, the rebuild thread's): its reads are its own, put between the step and
        // the write; the step is never taken as the write's reads unit.
        let a = array(3);
        let sd = &a.sd;
        let unit = || sr_wu_get(sd).expect("a unit");
        let (step, w, fresh) = (unit(), unit(), unit());
        let mut st = sd.state.lock();
        let u = st.unit(step);
        u.state = SR_WU_DEFERRED;
        u.flags = SR_WUF_REBUILD | SR_WUF_WAKEUP;
        u.collider = Some(w);
        st.wu_enqueue(step, WuQueue::Def);
        st.unit(w).state = SR_WU_REQUEUE;
        st.wu_enqueue(w, WuQueue::Def);
        let rd = sr_parity_reads(&mut st, w, true, Some(fresh));
        assert_eq!(rd.r, Some(fresh), "not the rebuild's unit");
        sr_parity_addio(
            sd,
            &mut st,
            fresh,
            1,
            0,
            512,
            None,
            SCSI_DATA_IN,
            0,
            no_opaque,
        )
        .expect("a ccb");
        sr_parity_schedule(sd, st, w, rd);
        let mut st = sd.state.lock();
        let s = st.unit(step);
        assert_eq!(
            (s.collider, s.state, s.on()),
            (Some(fresh), SR_WU_DEFERRED, WuQueue::Def),
            "the step stays deferred, the new reads behind it"
        );
        assert_eq!(s.flags, SR_WUF_REBUILD | SR_WUF_WAKEUP);
        assert_eq!(st.unit(fresh).collider, Some(w));

        // Re-run again with the reads not needed: the reads unit leaves, the step stays.
        let fresh2 = {
            drop(st);
            unit()
        };
        let mut st = sd.state.lock();
        let rd = sr_parity_reads(&mut st, w, true, Some(fresh2));
        assert_eq!(rd.r, Some(fresh), "the write's own reads, reused");
        sr_parity_schedule(sd, st, w, rd);
        let mut st = sd.state.lock();
        let s = st.unit(step);
        assert_eq!((s.collider, s.on()), (Some(w), WuQueue::Def));
        for u in [w, step] {
            st.wu_dequeue(u);
            let x = st.unit(u);
            x.state = SR_WU_PENDING;
            x.collider = None;
            x.flags = 0;
        }
        drop(st);
        sr_wu_put(sd, w);
        sr_wu_put(sd, step);
    }

    #[test]
    fn a_requeued_rebuild_step_reuses_its_own_reads() {
        // The rebuild step's write unit re-run (rw_own): its read unit before it
        // (SR_WUF_REBUILD alone, deferred, no transfer) is its reads, reused; a client
        // write's reads unit is not.
        let a = array(3);
        let sd = &a.sd;
        let unit = || sr_wu_get(sd).expect("a unit");
        let (r, w) = (unit(), unit());
        let mut st = sd.state.lock();
        let u = st.unit(r);
        u.state = SR_WU_DEFERRED;
        u.flags = SR_WUF_REBUILD;
        u.collider = Some(w);
        st.wu_enqueue(r, WuQueue::Def);
        let u = st.unit(w);
        u.state = SR_WU_DEFERRED;
        u.flags = SR_WUF_REBUILD | SR_WUF_WAKEUP;
        st.wu_enqueue(w, WuQueue::Def);
        assert_eq!(
            sr_parity_reads(&mut st, w, true, None).r,
            Some(r),
            "the step's reads"
        );
        st.unit(r).flags = SR_WUF_DISCIPLINE;
        assert_eq!(
            sr_parity_reads(&mut st, w, true, None).r,
            None,
            "not a write's reads"
        );
        for u in [r, w] {
            st.wu_dequeue(u);
            let x = st.unit(u);
            x.state = SR_WU_PENDING;
            x.collider = None;
            x.flags = 0;
        }
        drop(st);
        sr_wu_put(sd, w);
        sr_wu_put(sd, r);
    }

    #[test]
    fn a_reads_unit_recreated_alone_waits_for_its_write() {
        // sr_raid_recreate_wu of a write's reads unit, which has no transfer: nothing to do
        // until the write after it; on an offline volume it fails as the C's would.
        let a = array(3);
        let r = sr_wu_get(&a.sd).expect("a unit");
        {
            let mut st = a.sd.state.lock();
            let u = st.unit(r);
            u.flags = SR_WUF_DISCIPLINE;
            u.state = SR_WU_REQUEUE;
        }
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, r), Ok(()));
        assert_eq!(a.sd.state.lock().unit(r).io_count, 0);
        a.sd.state.lock().vol_status = BIOC_SVOFFLINE;
        assert_eq!(a.sd.dis.scsi_rw(&a.sd, r), Err(Errno::EIO));
        sr_wu_put(&a.sd, r);
    }

    #[test]
    fn a_write_without_ccbs_fails_and_frees_its_blocks() {
        let mut a = array(3);
        // Leave one ccb free: the write's parity block is queued, its read is not.
        let taken: Vec<CcbId> = {
            let mut st = a.sd.state.lock();
            let n = st.ccb_freeq.len();
            (0..n - 1)
                .map(|_| crate::dev::softraid::sr_ccb_get(&mut st).expect("free"))
                .collect()
        };
        assert_eq!(a.io(false, 0, &[9; 512]), Err(Errno::EIO));
        let mut st = a.sd.state.lock();
        assert_eq!(st.ccb_freeq.len(), 1, "the parity write's ccb back");
        assert_eq!(st.wu_freeq.len(), st.wu.len(), "the reads unit back");
        for c in taken {
            crate::dev::softraid::sr_ccb_put(&mut st, c);
        }
        drop(st);
        assert!(done().is_empty());
        a.write(0, &[9; 512]);
    }

    #[test]
    fn transfers_the_volume_cannot_serve_fail() {
        let mut a = array(3);
        // Two chunks gone: offline (sr_validate_io).
        a.set(0, BIOC_SDOFFLINE);
        a.set(1, BIOC_SDOFFLINE);
        assert_eq!(a.sd.state.lock().vol_status, BIOC_SVOFFLINE);
        assert_eq!(a.io(true, 0, &[0; 512]), Err(Errno::EIO));
        assert_eq!(a.io(false, 0, &[0; 512]), Err(Errno::EIO));

        // A chunk in a state no volume has: the read cannot be served.
        let mut a = array(3);
        {
            let mut st = a.sd.state.lock();
            st.io.set_status(0, BIOC_SDINVALID);
        }
        let line = "softraid0: is offline, can't read\n";
        let before = printf_count_here(line);
        assert_eq!(a.io(true, 0, &[0; 512]), Err(Errno::EIO));
        assert_eq!(printf_count_here(line), before + 1);

        // A degraded strip whose other chunk is not online: no regeneration.
        let mut a = array(3);
        {
            let mut st = a.sd.state.lock();
            st.io.set_status(0, BIOC_SDOFFLINE);
            st.io.set_status(1, BIOC_SDREBUILD);
            st.vol_status = BIOC_SVREBUILD;
        }
        assert_eq!(a.io(true, 0, &[0; 512]), Err(Errno::EIO));
    }
}
/* </TESTS> */

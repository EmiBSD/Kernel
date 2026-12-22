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
 * Copyright (c) 2007 Marco Peereboom <marco@peereboom.us>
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
//! RAID 1 (mirroring), a discipline of softraid(4): writes go to every working chunk, reads
//! are interleaved over the chunks that are online (or scrubbing), a work unit succeeds
//! when at least one of its I/Os did, and the chunk and volume state machines
//! ([`sr_raid1_set_chunk_state`], [`sr_raid1_set_vol_state`]) decide when the volume is
//! degraded, rebuilding or offline. RAID 1C reuses [`sr_raid1_init`],
//! [`sr_raid1_assemble`], the two state functions and [`sr_raid1_wu_done`].
//!
//! Upstream: sys/dev/softraid_raid1.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_raid1.rs@e8249449d905
//!
//! ## Deviations
//! - The C's `return (1)` is `Err(Errno::EIO)`; `sr_raid1_create`'s `EINVAL` is kept.
//! - `DNPRINTF` calls and the `SR_DEBUG` chunk status dump are left out (`SR_DEBUG` is not
//!   configured).
//! - `sr1_counter` is an atomic `u32` that wraps (the C's unsigned increment, made without
//!   a lock).
//! - What cannot happen fails the unit instead of the C's undefined behaviour: a transfer
//!   whose data does not hold its `datalen` bytes (the midlayer never sends one), a chunk
//!   past the volume's I/O copy (read as a state no volume has; the C reads past
//!   `sv_chunks`), a read of a volume of no chunk (the C divides by zero; `createraid`
//!   never assembles one).
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` whose `sd_*` cells
//!   `sr_raid1_discipline_init` filled, `mdd_raid1.sr1_counter` a cell of its union. Here
//!   RAID 1 is [`Raid1`], an implementer of [`SrDiscipline`] that holds its read counter
//!   and overrides what the C sets (`sd_create`, `sd_assemble`, `sd_scsi_rw`,
//!   `sd_scsi_wu_done`, `sd_set_chunk_state`, `sd_set_vol_state`);
//!   [`sr_raid1_discipline_init`] returns it with the discipline's words. The functions
//!   RAID 1C shares stay free functions over the discipline, calling the discipline's own
//!   methods where the C calls through its pointers (`sd_set_vol_state`, `sd_scsi_rw`).
//! - The state machines are LZ's pure functions of the states
//!   ([`raid1_chunk_transition_ok`], [`raid1_vol_state`], [`raid1_vol_transition_ok`]),
//!   which the tests walk through; the functions around them run under the state's lock
//!   (the C's `splbio`), the chunk states in the I/O path's copy, and ask for the metadata
//!   save and the hot spare's rebuild ([`Kicks`](crate::dev::softraidvar::Kicks)), which the
//!   caller adds once the lock is left. Likewise the choice of the chunk to read
//!   ([`raid1_read_chunk`]) and what a write does to a chunk ([`raid1_write_action`]).
//! - The I/O path checks the chunks, builds the ccbs and schedules the unit in one section
//!   of the state's lock (the C raises `splbio` per ccb and once more to schedule).
//!   [`sr_raid1_wu_done`] decides in the done callback's section; a failed read is
//!   restarted with the lock given up, its message printed outside it.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::sync::mutex::MutexedGuard;
use sysdefs::base::errno::Errno;
use sysdefs::dev::biovar::{
    BIOC_SDHOTSPARE, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDSCRUB, BIOC_SVBUILDING,
    BIOC_SVDEGRADED, BIOC_SVOFFLINE, BIOC_SVONLINE, BIOC_SVREBUILD, BIOC_SVSCRUB, BiocCreateraid,
};
use sysdefs::dev::softraidvar::SrMetadata;

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::scsi::scsiconf::{SCSI_DATA_IN, XS_DRIVER_STUFFUP, XS_NOERROR};
use crate::dev::softraid::{
    sr_ccb_rw, sr_chunk_states, sr_error, sr_schedule_wu, sr_validate_io, sr_wu_enqueue_ccb,
    sr_wu_release_ccbs,
};
use crate::dev::softraidvar::{
    CcbData, Discipline, DisciplineKind, SR_CAP_AUTO_ASSEMBLE, SR_CAP_REBUILD, SR_CAP_REDUNDANT,
    SR_CAP_SYSTEM_DISK, SR_MAX_STATES, SR_MD_RAID1, SR_RAID1_NOWU, SR_WU_FAILED, SR_WU_RESTART,
    ScState, SdRef, SdState, SrDiscipline, WuId,
};

/// What a write does to a chunk in a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Raid1Write {
    /// The chunk is working: write to it.
    Write,
    /// The chunk is out: skip it (`continue`).
    Skip,
    /// A state no volume should be in: fail the work unit.
    Bad,
}

/// RAID 1's functions and state (`mdd_raid1`).
pub struct Raid1 {
    /// `sr1_counter`: the next read's chunk, interleaving the reads over the chunks.
    counter: AtomicU32,
}

/// `sr_raid1_discipline_init`: RAID 1's functions and words.
pub fn sr_raid1_discipline_init() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Raid1 {
            counter: AtomicU32::new(0),
        }),
        name: "RAID 1",
        r#type: SR_MD_RAID1,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REBUILD | SR_CAP_REDUNDANT,
        max_wu: SR_RAID1_NOWU,
    }
}

/// `sr_raid1_assemble`: `sr_raid1_init` of the volume read from its chunks.
pub(crate) fn sr_raid1_assemble(sd: &Discipline) -> Result<(), Errno> {
    sr_raid1_init(sd, &sd.meta.read().md)
}

/// `sr_raid1_init`: the ccb budget, one per chunk, from the metadata `md`.
pub(crate) fn sr_raid1_init(sd: &Discipline, md: &SrMetadata) -> Result<(), Errno> {
    sd.set_max_ccb_per_wu(md.ssdi().ssd_chunk_no);
    Ok(())
}

/// Whether a chunk may go from `old_state` to `new_state` (`BIOC_SD*`); `old_state ==
/// new_state` is the caller's early exit. The nested `switch` of `sr_raid1_set_chunk_state`.
fn raid1_chunk_transition_ok(old_state: i32, new_state: i32) -> bool {
    match old_state {
        BIOC_SDONLINE => matches!(new_state, BIOC_SDOFFLINE | BIOC_SDSCRUB),
        BIOC_SDOFFLINE => matches!(new_state, BIOC_SDREBUILD | BIOC_SDHOTSPARE),
        BIOC_SDSCRUB => new_state == BIOC_SDONLINE,
        BIOC_SDREBUILD => matches!(new_state, BIOC_SDONLINE | BIOC_SDOFFLINE),
        BIOC_SDHOTSPARE => matches!(new_state, BIOC_SDOFFLINE | BIOC_SDREBUILD),
        _ => false,
    }
}

/// `sr_raid1_set_chunk_state`: chunk `c` to `new_state` (`BIOC_SD*`) if the state machine
/// allows it (else `panic(9)`), the volume's state recomputed and the metadata's save asked
/// for; under the state's lock (the C's `splbio`: "this only happens in error path").
pub(crate) fn sr_raid1_set_chunk_state(
    sd: &Discipline,
    st: &mut SdState,
    c: usize,
    new_state: i32,
) {
    let old_state = st.io.status(c);
    // multiple IOs to the same chunk that fail will come through here
    if old_state == new_state {
        return;
    }
    if !raid1_chunk_transition_ok(old_state, new_state) {
        kpanic(format_args!(
            "{}: {}: {}: invalid chunk state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            Str(&st.io.chunks[c].devname),
            old_state,
            new_state
        ));
    }
    if old_state == BIOC_SDREBUILD && new_state == BIOC_SDOFFLINE {
        // Abort rebuild since the rebuild chunk disappeared.
        sd.set_reb_abort(true);
    }
    st.io.set_status(c, new_state);
    sd.dis.set_vol_state(sd, st);
    st.must_flush = true;
    st.kick.meta_save = true;
}

/// The volume state the chunk states `states` (the number of chunks in each `BIOC_SD*`
/// state) of an `nd`-chunk volume give; `None` for a combination that cannot happen.
fn raid1_vol_state(states: &[usize; SR_MAX_STATES], nd: usize) -> Option<i32> {
    if states[BIOC_SDONLINE as usize] == nd {
        Some(BIOC_SVONLINE)
    } else if states[BIOC_SDONLINE as usize] == 0 {
        Some(BIOC_SVOFFLINE)
    } else if states[BIOC_SDSCRUB as usize] != 0 {
        Some(BIOC_SVSCRUB)
    } else if states[BIOC_SDREBUILD as usize] != 0 {
        Some(BIOC_SVREBUILD)
    } else if states[BIOC_SDOFFLINE as usize] != 0 {
        Some(BIOC_SVDEGRADED)
    } else {
        None
    }
}

/// Whether the volume may go from `old_state` to `new_state` (`BIOC_SV*`; staying where it
/// is is allowed from every state but offline, which no state may leave, nor stay in). The
/// nested `switch` of `sr_raid1_set_vol_state`.
pub(crate) fn raid1_vol_transition_ok(old_state: i32, new_state: i32) -> bool {
    match old_state {
        // can go to same state; REBUILD happens on boot
        BIOC_SVONLINE => matches!(
            new_state,
            BIOC_SVONLINE | BIOC_SVOFFLINE | BIOC_SVDEGRADED | BIOC_SVREBUILD
        ),
        BIOC_SVDEGRADED => matches!(new_state, BIOC_SVOFFLINE | BIOC_SVREBUILD | BIOC_SVDEGRADED),
        BIOC_SVBUILDING => matches!(new_state, BIOC_SVONLINE | BIOC_SVOFFLINE | BIOC_SVBUILDING),
        BIOC_SVSCRUB => matches!(
            new_state,
            BIOC_SVONLINE | BIOC_SVOFFLINE | BIOC_SVDEGRADED | BIOC_SVSCRUB
        ),
        BIOC_SVREBUILD => matches!(
            new_state,
            BIOC_SVONLINE | BIOC_SVOFFLINE | BIOC_SVDEGRADED | BIOC_SVREBUILD
        ),
        // BIOC_SVOFFLINE goes nowhere: "XXX this might be a little too much"
        _ => false,
    }
}

/// `sr_raid1_set_vol_state`: the volume's state from its chunks' (`panic(9)` on a
/// combination or a transition the state machine forbids); a volume that has just become
/// degraded has a hot spare looked for.
pub(crate) fn sr_raid1_set_vol_state(sd: &Discipline, st: &mut SdState) {
    let old_state = st.vol_status;
    let nd = st.io.chunk_no as usize;
    let states = sr_chunk_states(sd, st);
    let Some(new_state) = raid1_vol_state(&states, nd) else {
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
    // If we have just become degraded, look for a hotspare.
    if new_state == BIOC_SVDEGRADED {
        st.kick.hotspare_rebuild = true;
    }
}

/// The chunk the next read goes to: `counter` interleaves the reads over the `no_chunk`
/// chunks; one online or scrubbing is taken, an offline, rebuilding or hot spare one is
/// skipped (`no_chunk` times at most); `None` when there is none (the volume is offline)
/// or a chunk is in a state that cannot be read. `status` gives a chunk's `BIOC_SD*` state.
fn raid1_read_chunk(
    counter: &AtomicU32,
    no_chunk: u32,
    status: impl Fn(usize) -> i32,
) -> Option<usize> {
    let mut rt = 0;
    loop {
        // interleave reads
        let chunk = counter
            .fetch_add(1, Ordering::Relaxed)
            .checked_rem(no_chunk)? as usize;
        match status(chunk) {
            BIOC_SDONLINE | BIOC_SDSCRUB => return Some(chunk),
            BIOC_SDOFFLINE | BIOC_SDREBUILD | BIOC_SDHOTSPARE if rt < no_chunk => rt += 1,
            // volume offline
            _ => return None,
        }
    }
}

/// What a write does to a chunk in state `status` (`BIOC_SD*`): writes go on all working
/// disks.
fn raid1_write_action(status: i32) -> Raid1Write {
    match status {
        BIOC_SDONLINE | BIOC_SDSCRUB | BIOC_SDREBUILD => Raid1Write::Write,
        // BIOC_SDHOTSPARE should never happen
        BIOC_SDHOTSPARE | BIOC_SDOFFLINE => Raid1Write::Skip,
        _ => Raid1Write::Bad,
    }
}

/// `sr_raid1_wu_done`: every I/O of unit `wu` is done (in the done callback's section `st`):
/// it is fine when one succeeded; a read whose I/Os all failed is retried on the next chunk
/// (`None`: restarted, the lock given up), a write is given up on.
pub(crate) fn sr_raid1_wu_done<'a>(
    sd: &'a SdRef,
    mut st: MutexedGuard<'a, SdState>,
    wu: WuId,
) -> Option<MutexedGuard<'a, SdState>> {
    let u = st.unit(wu);
    // If at least one I/O succeeded, we are okay.
    if u.ios_succeeded > 0 {
        u.xs.set_error(XS_NOERROR);
        return Some(st);
    }
    let (blk, cb_active) = (u.blk_start, u.cb_active);
    let Some(x) = u.xs.info() else {
        drop(st);
        kpanic(format_args!(
            "{}: sr_raid1_wu_done: wu {} has no transfer",
            sd.sc().xname(),
            wu.0
        ));
    };
    let devname = st.io.devname;
    // If all I/O failed, retry reads and give up on writes.
    if x.flags & SCSI_DATA_IN != 0 {
        if cb_active {
            drop(st);
            printf(format_args!(
                "{}: retrying read on block {}\n",
                Str(&devname),
                blk
            ));
            kpanic(format_args!("{}: sr_raid1_intr_cb", sd.sc().xname()));
        }
        sr_wu_release_ccbs(&mut st, wu);
        st.unit(wu).state = SR_WU_RESTART;
        drop(st);
        printf(format_args!(
            "{}: retrying read on block {}\n",
            Str(&devname),
            blk
        ));
        if sd.dis.scsi_rw(sd, wu).is_ok() {
            return None;
        }
    } else {
        drop(st);
        printf(format_args!(
            "{}: permanently failing write on block {}\n",
            Str(&devname),
            blk
        ));
    }
    let mut st = sd.state.lock();
    let u = st.unit(wu);
    u.state = SR_WU_FAILED;
    u.xs.set_error(XS_DRIVER_STUFFUP);
    Some(st)
}

impl SrDiscipline for Raid1 {
    /// `sr_raid1_create`: a new volume's size (the chunks' coerced size), then
    /// `sr_raid1_init`.
    fn create(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        no_chunk: usize,
        coerced_size: i64,
    ) -> Result<(), Errno> {
        if no_chunk < 2 {
            sr_error(
                ss,
                format_args!("{} requires two or more chunks", sd.name()),
            );
            return Err(Errno::EINVAL);
        }
        let mut m = sd.meta.write();
        m.md.ssdi_mut().ssd_size = coerced_size;
        sr_raid1_init(sd, &m.md)
    }

    /// `sr_raid1_assemble`.
    fn assemble(
        &self,
        sd: &SdRef,
        _ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        _no_chunk: usize,
        _data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        sr_raid1_assemble(sd)
    }

    /// `sr_raid1_set_chunk_state`.
    fn set_chunk_state(&self, sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
        sr_raid1_set_chunk_state(sd, st, c, new_state);
    }

    /// `sr_raid1_set_vol_state`.
    fn set_vol_state(&self, sd: &Discipline, st: &mut SdState) {
        sr_raid1_set_vol_state(sd, st);
    }

    /// `sr_raid1_rw`: a read is one ccb on the next readable chunk, a write one ccb on each
    /// working chunk; then the unit is scheduled. The unit is unwound by its put on an
    /// error.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        let mut st = sd.state.lock();
        // blkno and scsi error will be handled by sr_validate_io
        let blkno = match sr_validate_io(sd, &mut st, wu, "sr_raid1_rw") {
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
        let no_chunk = st.io.chunk_no;
        let read = x.flags & SCSI_DATA_IN != 0;
        let ios = if read { 1 } else { no_chunk };
        for i in 0..ios {
            let chunk = if read {
                let status = |c: usize| st.io.chunks.get(c).map_or(-1, |ch| ch.status);
                let Some(chunk) = raid1_read_chunk(&self.counter, no_chunk, status) else {
                    // volume offline
                    drop(st);
                    printf(format_args!(
                        "{}: is offline, cannot read\n",
                        sd.sc().xname()
                    ));
                    return Err(Errno::EIO);
                };
                chunk
            } else {
                // writes go on all working disks
                let chunk = i as usize;
                match raid1_write_action(st.io.chunks.get(chunk).map_or(-1, |c| c.status)) {
                    Raid1Write::Write => chunk,
                    Raid1Write::Skip => continue,
                    Raid1Write::Bad => return Err(Errno::EIO),
                }
            };
            let ccb = sr_ccb_rw(
                sd,
                &mut st,
                chunk,
                blkno,
                x.datalen as i64,
                CcbData::Addr(data),
                x.flags,
                0,
            );
            let Some(ccb) = ccb else {
                // should never happen but handle more gracefully
                let devname = st.io.devname;
                drop(st);
                printf(format_args!(
                    "{}: {}: too many ccbs queued\n",
                    sd.sc().xname(),
                    Str(&devname)
                ));
                return Err(Errno::EIO);
            };
            sr_wu_enqueue_ccb(sd, &mut st, wu, ccb);
        }
        sr_schedule_wu(sd, st, wu);
        Ok(())
    }

    /// `sr_raid1_wu_done`.
    fn scsi_wu_done<'a>(
        &self,
        sd: &'a SdRef,
        st: MutexedGuard<'a, SdState>,
        wu: WuId,
    ) -> Option<MutexedGuard<'a, SdState>> {
        sr_raid1_wu_done(sd, st, wu)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::user::zeroed;
    use sysdefs::dev::biovar::{BIOC_SDINVALID, BIOC_SDUNUSED};

    use super::*;
    use crate::dev::softraid::testsr::{
        ChunkDouble, Started, disc, last_msg, park, prepare, ready, rw_unit, status,
    };
    use crate::dev::softraidvar::{SR_WU_INPROGRESS, WuQueue};
    use crate::testutil::printf_count;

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

    /// A RAID 1 volume of chunks in `states`, 1000 blocks each, created and ready (its state
    /// from its chunks').
    fn mirror(states: &[i32]) -> (SdRef, &'static ChunkDouble) {
        let chunks: Vec<(i32, i64)> = states.iter().map(|&s| (s, 1000)).collect();
        let (sd, dbl) = disc(sr_raid1_discipline_init(), &chunks);
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), states.len(), 1000)
            .expect("created");
        ready(&sd);
        (sd, dbl)
    }

    fn chunk_states(sd: &Discipline) -> Vec<i32> {
        let st = sd.state.lock();
        st.io.chunks.iter().map(|c| c.status).collect()
    }

    #[test]
    fn chunk_transition_table() {
        // what each state may go to, as the C's nested switch lists it
        let allowed = |old: i32| -> Vec<i32> {
            match old {
                BIOC_SDONLINE => std::vec![BIOC_SDOFFLINE, BIOC_SDSCRUB],
                BIOC_SDOFFLINE => std::vec![BIOC_SDREBUILD, BIOC_SDHOTSPARE],
                BIOC_SDSCRUB => std::vec![BIOC_SDONLINE],
                BIOC_SDREBUILD => std::vec![BIOC_SDONLINE, BIOC_SDOFFLINE],
                BIOC_SDHOTSPARE => std::vec![BIOC_SDOFFLINE, BIOC_SDREBUILD],
                _ => Vec::new(),
            }
        };
        for &old in &SD_STATES {
            for &new in &SD_STATES {
                assert_eq!(
                    raid1_chunk_transition_ok(old, new),
                    allowed(old).contains(&new),
                    "{old} -> {new}"
                );
            }
        }
    }

    #[test]
    fn volume_state_from_chunks() {
        let of = |chunks: &[i32]| {
            let mut states = [0usize; SR_MAX_STATES];
            for &c in chunks {
                states[c as usize] += 1;
            }
            raid1_vol_state(&states, chunks.len())
        };
        assert_eq!(of(&[BIOC_SDONLINE, BIOC_SDONLINE]), Some(BIOC_SVONLINE));
        assert_eq!(of(&[BIOC_SDOFFLINE, BIOC_SDOFFLINE]), Some(BIOC_SVOFFLINE));
        assert_eq!(of(&[BIOC_SDOFFLINE, BIOC_SDHOTSPARE]), Some(BIOC_SVOFFLINE));
        assert_eq!(of(&[BIOC_SDONLINE, BIOC_SDOFFLINE]), Some(BIOC_SVDEGRADED));
        assert_eq!(of(&[BIOC_SDONLINE, BIOC_SDREBUILD]), Some(BIOC_SVREBUILD));
        assert_eq!(of(&[BIOC_SDSCRUB, BIOC_SDONLINE]), Some(BIOC_SVSCRUB));
        // scrub wins over rebuild, rebuild over offline
        assert_eq!(
            of(&[BIOC_SDSCRUB, BIOC_SDREBUILD, BIOC_SDONLINE]),
            Some(BIOC_SVSCRUB)
        );
        assert_eq!(
            of(&[BIOC_SDREBUILD, BIOC_SDOFFLINE, BIOC_SDONLINE]),
            Some(BIOC_SVREBUILD)
        );
        // online chunks and only unusual ones
        assert_eq!(of(&[BIOC_SDONLINE, BIOC_SDHOTSPARE]), None);
        assert_eq!(of(&[BIOC_SDONLINE, BIOC_SDUNUSED]), None);
    }

    #[test]
    fn volume_transition_table() {
        let allowed = |old: i32| -> Vec<i32> {
            match old {
                BIOC_SVONLINE | BIOC_SVREBUILD => std::vec![
                    BIOC_SVONLINE,
                    BIOC_SVOFFLINE,
                    BIOC_SVDEGRADED,
                    BIOC_SVREBUILD
                ],
                BIOC_SVDEGRADED => std::vec![BIOC_SVOFFLINE, BIOC_SVREBUILD, BIOC_SVDEGRADED],
                BIOC_SVBUILDING => std::vec![BIOC_SVONLINE, BIOC_SVOFFLINE, BIOC_SVBUILDING],
                BIOC_SVSCRUB => {
                    std::vec![BIOC_SVONLINE, BIOC_SVOFFLINE, BIOC_SVDEGRADED, BIOC_SVSCRUB]
                }
                _ => Vec::new(),
            }
        };
        for old in 0..8 {
            for new in 0..8 {
                assert_eq!(
                    raid1_vol_transition_ok(old, new),
                    allowed(old).contains(&new),
                    "{old} -> {new}"
                );
            }
        }
    }

    #[test]
    fn set_vol_state_follows_the_chunks() {
        let (sd, _) = mirror(&[BIOC_SDONLINE; 3]);
        let mut st = sd.state.lock();
        assert_eq!(st.vol_status, BIOC_SVONLINE);
        st.io.set_status(1, BIOC_SDOFFLINE);
        sr_raid1_set_vol_state(&sd, &mut st);
        assert_eq!(st.vol_status, BIOC_SVDEGRADED);
        assert!(st.take_kicks().hotspare_rebuild, "a hot spare looked for");
        st.io.set_status(1, BIOC_SDREBUILD);
        sr_raid1_set_vol_state(&sd, &mut st);
        assert_eq!(st.vol_status, BIOC_SVREBUILD);
        assert!(!st.take_kicks().hotspare_rebuild);
        for i in 0..3 {
            st.io.set_status(i, BIOC_SDOFFLINE);
        }
        sr_raid1_set_vol_state(&sd, &mut st);
        assert_eq!(st.vol_status, BIOC_SVOFFLINE);
    }

    #[test]
    fn a_degraded_volume_assembles_degraded() {
        let (sd, _) = disc(
            sr_raid1_discipline_init(),
            &[(BIOC_SDONLINE, 1000), (BIOC_SDOFFLINE, 1000)],
        );
        let mut ss = status();
        sd.dis
            .assemble(&sd, &mut ss, &mut zeroed(), 2, None)
            .expect("assembled");
        ready(&sd);
        assert_eq!(sd.state.lock().vol_status, BIOC_SVDEGRADED);
    }

    #[test]
    fn set_chunk_state_runs_the_machine() {
        let (sd, _) = mirror(&[BIOC_SDONLINE; 2]);
        let mut st = sd.state.lock();
        // same state: nothing happens
        sd.dis.set_chunk_state(&sd, &mut st, 0, BIOC_SDONLINE);
        assert!(!st.must_flush);
        assert!(!st.take_kicks().any());

        sd.dis.set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVDEGRADED);
        assert!(st.must_flush);
        let k = st.take_kicks();
        assert!(k.meta_save && k.hotspare_rebuild);

        // offline -> rebuild -> offline aborts the rebuild
        sd.dis.set_chunk_state(&sd, &mut st, 1, BIOC_SDREBUILD);
        assert_eq!(st.vol_status, BIOC_SVREBUILD);
        assert!(!sd.reb_abort());
        sd.dis.set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
        assert!(sd.reb_abort());
        assert_eq!(st.vol_status, BIOC_SVDEGRADED);
        drop(st);
        assert_eq!(chunk_states(&sd), [BIOC_SDONLINE, BIOC_SDOFFLINE]);
    }

    #[test]
    fn reads_interleave_and_skip_dead_chunks() {
        let counter = AtomicU32::new(0);
        let all_online = |_: usize| BIOC_SDONLINE;
        let picks: Vec<_> = (0..7)
            .map(|_| raid1_read_chunk(&counter, 3, all_online).expect("a chunk"))
            .collect();
        assert_eq!(picks, [0, 1, 2, 0, 1, 2, 0]);

        // chunk 1 is rebuilding, 2 scrubbing: reads alternate 0 and 2
        let status = |c: usize| [BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDSCRUB][c];
        counter.store(0, Ordering::Relaxed);
        let picks: Vec<_> = (0..4)
            .map(|_| raid1_read_chunk(&counter, 3, status).expect("a chunk"))
            .collect();
        assert_eq!(picks, [0, 2, 0, 2]);

        // every chunk dead (or hotspare): none, after `no_chunk + 1` looks
        let dead = |c: usize| [BIOC_SDOFFLINE, BIOC_SDHOTSPARE, BIOC_SDREBUILD][c];
        counter.store(0, Ordering::Relaxed);
        assert_eq!(raid1_read_chunk(&counter, 3, dead), None);
        assert_eq!(counter.load(Ordering::Relaxed), 4);

        // a state a volume cannot have: no retry
        counter.store(0, Ordering::Relaxed);
        assert_eq!(raid1_read_chunk(&counter, 2, |_| BIOC_SDUNUSED), None);
        assert_eq!(counter.load(Ordering::Relaxed), 1);

        // the counter wraps; no chunk at all is no read (the C divides by zero)
        counter.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(raid1_read_chunk(&counter, 4, all_online), Some(3));
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        assert_eq!(raid1_read_chunk(&counter, 0, all_online), None);
    }

    #[test]
    fn writes_go_to_working_chunks() {
        assert_eq!(raid1_write_action(BIOC_SDONLINE), Raid1Write::Write);
        assert_eq!(raid1_write_action(BIOC_SDSCRUB), Raid1Write::Write);
        assert_eq!(raid1_write_action(BIOC_SDREBUILD), Raid1Write::Write);
        assert_eq!(raid1_write_action(BIOC_SDOFFLINE), Raid1Write::Skip);
        assert_eq!(raid1_write_action(BIOC_SDHOTSPARE), Raid1Write::Skip);
        assert_eq!(raid1_write_action(BIOC_SDUNUSED), Raid1Write::Bad);
        assert_eq!(raid1_write_action(BIOC_SDINVALID), Raid1Write::Bad);
    }

    #[test]
    fn init_create_and_words() {
        let (sd, _) = disc(sr_raid1_discipline_init(), &[(BIOC_SDONLINE, 777); 3]);
        let mut ss = status();
        assert_eq!(sd.dis.create(&sd, &mut ss, &mut zeroed(), 3, 777), Ok(()));
        assert_eq!({ sd.meta.read().md.ssdi().ssd_size }, 777);
        assert_eq!(sd.max_ccb_per_wu(), 3);

        let (sd, _) = disc(sr_raid1_discipline_init(), &[(BIOC_SDONLINE, 1); 2]);
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 2, None),
            Ok(())
        );
        assert_eq!(sd.max_ccb_per_wu(), 2);
        assert_eq!(
            sd.dis.create(&sd, &mut ss, &mut zeroed(), 1, 1),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "RAID 1 requires two or more chunks");

        assert_eq!(sd.name(), "RAID 1");
        assert_eq!(sd.r#type(), SR_MD_RAID1);
        assert_eq!(
            sd.capabilities(),
            SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REBUILD | SR_CAP_REDUNDANT
        );
        assert_eq!(sd.max_wu(), SR_RAID1_NOWU);
    }

    #[test]
    fn a_write_goes_to_every_working_chunk_and_a_read_to_one() {
        let (sd, dbl) = mirror(&[BIOC_SDONLINE, BIOC_SDOFFLINE, BIOC_SDONLINE]);
        assert_eq!(sd.state.lock().vol_status, BIOC_SVDEGRADED);
        let w = rw_unit(&sd, false, 40, 0x8000, 1024);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Ok(()));
        let started = dbl.take();
        let words: Vec<_> = started.iter().map(Started::words).collect();
        assert_eq!(
            words,
            [(0, 56, 1024, 0x8000, false), (2, 56, 1024, 0x8000, false)],
            "the offline chunk is skipped"
        );
        park(&sd, w, started);

        // Reads take turns over the chunks that can be read (blocks apart: a unit that
        // overlaps a pending one would wait behind it).
        let mut chunks = Vec::new();
        for lba in 100..104 {
            let w = rw_unit(&sd, true, lba, 0x9000, 512);
            assert_eq!(sd.dis.scsi_rw(&sd, w), Ok(()));
            let started = dbl.take();
            assert_eq!(started.len(), 1);
            let (dev, blkno, bcount, addr, read) = started[0].words();
            assert_eq!(
                (blkno, bcount, addr, read),
                (i64::from(lba) + 16, 512, 0x9000, true)
            );
            chunks.push(dev);
            park(&sd, w, started);
        }
        assert_eq!(chunks, [0, 2, 0, 2]);
    }

    #[test]
    fn rw_fails_on_an_offline_volume_or_a_dead_mirror() {
        let (sd, dbl) = mirror(&[BIOC_SDOFFLINE, BIOC_SDOFFLINE]);
        // sr_validate_io refuses an offline volume
        assert_eq!(sd.state.lock().vol_status, BIOC_SVOFFLINE);
        let w = rw_unit(&sd, true, 16, 0x4000, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));

        // a volume online by hand whose mirrors are all gone cannot be read
        sd.state.lock().vol_status = BIOC_SVONLINE;
        let line = "softraid0: is offline, cannot read\n";
        let before = printf_count(line);
        let w = rw_unit(&sd, true, 16, 0x4000, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));
        assert_eq!(sd.state.lock().unit(w).io_count, 0);
        assert!(printf_count(line) > before);

        assert!(dbl.take().is_empty());

        // a write to a chunk in a state no volume has fails; no ccb was queued
        let (sd, dbl) = disc(
            sr_raid1_discipline_init(),
            &[(BIOC_SDUNUSED, 1000), (BIOC_SDONLINE, 1000)],
        );
        let mut ss = status();
        sd.dis
            .assemble(&sd, &mut ss, &mut zeroed(), 2, None)
            .expect("ok");
        prepare(&sd);
        let w = rw_unit(&sd, false, 16, 0x4000, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));
        assert_eq!(sd.state.lock().unit(w).io_count, 0);
        assert!(dbl.take().is_empty());
    }

    #[test]
    fn wu_done_succeeds_when_one_io_did() {
        let (sd, _) = mirror(&[BIOC_SDONLINE; 2]);
        let w = rw_unit(&sd, false, 3, 0x4000, 512);
        let mut st = sd.state.lock();
        let u = st.unit(w);
        u.ios_succeeded = 1;
        u.ios_failed = 1;
        u.xs.set_error(XS_DRIVER_STUFFUP);
        let mut st = sd
            .dis
            .scsi_wu_done(&sd, st, w)
            .expect("finished, the lock kept");
        assert_eq!(st.unit(w).xs.error(), Some(XS_NOERROR));
        assert_eq!(st.unit(w).state, SR_WU_INPROGRESS);
    }

    #[test]
    fn wu_done_gives_up_on_a_failed_write() {
        let (sd, _) = mirror(&[BIOC_SDONLINE; 2]);
        let w = rw_unit(&sd, false, 4171, 0x4000, 512);
        let mut st = sd.state.lock();
        st.unit(w).blk_start = 4171;
        st.unit(w).ios_failed = 2;
        let line = "sd9: permanently failing write on block 4171\n";
        let before = printf_count(line);
        let mut st = sd.dis.scsi_wu_done(&sd, st, w).expect("finished");
        assert_eq!(st.unit(w).state, SR_WU_FAILED);
        assert_eq!(st.unit(w).xs.error(), Some(XS_DRIVER_STUFFUP));
        drop(st);
        assert_eq!(printf_count(line), before + 1);
    }

    #[test]
    fn wu_done_restarts_a_failed_read_on_the_next_chunk() {
        let (sd, dbl) = mirror(&[BIOC_SDONLINE; 2]);
        let w = rw_unit(&sd, true, 500, 0x6000, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Ok(()));
        let first = dbl.take();
        let first_chunk = first[0].dev;
        park(&sd, w, first);
        // Its one I/O failed (sr_ccb_done's counts).
        let mut st = sd.state.lock();
        let u = st.unit(w);
        u.ios_complete = 1;
        u.ios_failed = 1;
        let line = "sd9: retrying read on block 500\n";
        let before = printf_count(line);
        assert!(sd.dis.scsi_wu_done(&sd, st, w).is_none(), "restarted");
        assert_eq!(printf_count(line), before + 1);
        let again = dbl.take();
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].dev, first_chunk, "the other mirror");
        assert_eq!(again[0].blkno, 516);
        let mut st = sd.state.lock();
        let u = st.unit(w);
        assert_eq!((u.state, u.io_count, u.ios_failed), (SR_WU_RESTART, 1, 0));
        assert_eq!(u.on(), WuQueue::Pend, "still pending");
        drop(st);
        park(&sd, w, again);

        // The other mirror gone meanwhile: the retry cannot read, the unit fails.
        let mut st = sd.state.lock();
        st.io.set_status(0, BIOC_SDOFFLINE);
        st.io.set_status(1, BIOC_SDOFFLINE);
        let u = st.unit(w);
        u.ios_complete = 1;
        u.ios_failed = 1;
        let mut st = sd.dis.scsi_wu_done(&sd, st, w).expect("failed for good");
        assert_eq!(st.unit(w).state, SR_WU_FAILED);
        assert_eq!(st.unit(w).xs.error(), Some(XS_DRIVER_STUFFUP));
        drop(st);
        assert!(dbl.take().is_empty());
    }
}
/* </TESTS> */

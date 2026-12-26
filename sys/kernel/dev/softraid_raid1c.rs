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
 * Copyright (c) 2008 Hans-Joerg Hoexer <hshoexer@openbsd.org>
 * Copyright (c) 2008 Damien Miller <djm@mindrot.org>
 * Copyright (c) 2009 Joel Sing <jsing@openbsd.org>
 * Copyright (c) 2020 Stefan Sperling <stsp@openbsd.org>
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
//! `softraid_raid1c.c`: the RAID 1C discipline of softraid(4), RAID 1 with the CRYPTO
//! discipline's encryption: every chunk holds the same AES-XTS encrypted data. Writes are
//! encrypted once into the work unit's buffer, which is written to every working chunk;
//! reads are interleaved over the chunks and decrypted when done. The chunk and volume
//! state machines and the completion of work units are RAID 1's
//! (`softraid_raid1.rs`); the keys, metadata and ioctls are CRYPTO's (`softraid_crypto.rs`),
//! on the `sr1c_crypto` half of the discipline.
//!
//! Upstream: sys/dev/softraid_raid1c.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_raid1c.rs@e8249449d905
//!
//! A rebuild (`SR_WUF_REBUILD`) copies the encrypted sectors from a working chunk to the
//! one being rebuilt: its writes are not encrypted again and its reads not decrypted.
//!
//! The discipline is an implementer of [`crate::dev::softraidvar::SrDiscipline`]
//! ([`Raid1c`], `mdd_raid1c`), which `sr_discipline_init` (`softraid.rs`) makes for level
//! `0x1C`.
//!
//! ## Deviations
//! - The work units' extensions are `softraid_crypto.rs`'s (`struct sr_crypto_wu`, see that
//!   file), made by `sr_crypto_alloc_resources_internal`.
//! - `sr_raid1c_rw`: a failed encryption fails the transfer by the error return alone, once,
//!   and writes nothing (the C completes it, writes anyway, and returns the error: see
//!   `softraid_crypto.rs`).
//! - The choice of the chunk a read goes to and what a write does to a chunk are pure
//!   functions ([`raid1c_read_chunk`], [`raid1c_write_action`]) that the host tests walk
//!   through; RAID 1's helpers are private to its module, and RAID 1C's write rule differs
//!   anyway (a rebuild skips the chunks that are online).
//! - `sr_raid1c_add_offline_chunks` with no chunk present (`no_chunk == 0`), where the C
//!   reads `chunks[-1]` (`docs/OPENBSD_BUGS.md` row 398), is `EINVAL`. It grows the
//!   volume's chunk list in place (the C copies the array into a larger one and frees the
//!   old).
//! - A read of a volume with no chunk in its I/O view (`ssd_chunk_no` 0, which no
//!   assembled volume has) finds the volume offline, where the C divides by zero
//!   (`sr1_counter++ % no_chunk`, `docs/OPENBSD_BUGS.md` row 399).
//! - Hooks return `Result<(), Errno>`, the C's 1 being `Err(EIO)` (the discipline ioctl's
//!   `EPERM` is CRYPTO's, `sr_crypto_ioctl_internal`); `DNPRINTF` calls are comments.
//!
//! ## Redesign
//! - LZ's RAID 1C was free functions over `bsd`'s `&'static SrDiscipline`, its
//!   `mdd_raid1c` (RAID 1's read counter in a `Cell` and CRYPTO's `struct sr_crypto`) in
//!   the discipline's union. N7.7f part D makes it [`Raid1c`], an implementer of the
//!   kernel's `SrDiscipline`: its read counter an `AtomicU32`, its crypto half CRYPTO's
//!   [`crate::dev::softraid_crypto::SrCrypto`]; `sr_raid1c_ioctl`,
//!   `sr_raid1c_alloc_resources`, `sr_raid1c_free_resources` and
//!   `sr_raid1c_meta_opt_handler` are its trait methods over CRYPTO's `*_internal`, and
//!   `sr_raid1c_done` is CRYPTO's `sr_crypto_done`, its `scsi_done`.
//! - RAID 1's chunk and volume state machines and its work unit completion are the
//!   kernel's (`softraid_raid1`), reached through the trait's defaults and the kernel's
//!   functions; the read's chunk and the write's action per chunk are pure functions over
//!   the states ([`raid1c_read_chunk`], [`raid1c_write_action`]). LZ's 7 `unsafe` are gone
//!   and the module is `forbid`.
//! - N8.3: the module is the kernel's, made by `sr_discipline_init` by name (the factory
//!   `bsd` registered, with its bridge, is gone), and generic over the
//!   process glue ([`Raid1c`]`<G>`), which its `create`, `assemble` and ioctl hand to
//!   CRYPTO's functions.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::sync::mutex::MutexedGuard;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::NODEV;
use sysdefs::base::types::Daddr;
use sysdefs::dev::biovar::{
    BIOC_SDHOTSPARE, BIOC_SDOFFLINE, BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDSCRUB, BiocCreateraid,
    BiocDiscipline,
};

use crate::base::prf::{Str, printf};
use crate::dev::disk::DiskRef;
use crate::dev::scsi::scsiconf::{SCSI_DATA_IN, SCSI_DATA_OUT};
use crate::dev::softraid::{
    sr_ccb_rw, sr_error, sr_schedule_wu, sr_validate_io, sr_wu_enqueue_ccb,
};
use crate::dev::softraid_crypto::{
    SrCrypto, sr_crypto_alloc_resources_internal, sr_crypto_done,
    sr_crypto_free_resources_internal, sr_crypto_hotplug, sr_crypto_ioctl_internal,
    sr_crypto_meta_create, sr_crypto_meta_opt_handler_internal, sr_crypto_read_prepare,
    sr_crypto_set_key, sr_crypto_write_prepare,
};
use crate::dev::softraid_raid1::{
    sr_raid1_assemble, sr_raid1_init, sr_raid1_set_chunk_state, sr_raid1_set_vol_state,
    sr_raid1_wu_done,
};
use crate::dev::softraidvar::{
    CcbData, CcbOpaque, Chunk, Discipline, DisciplineKind, KeyDisk, SR_CAP_AUTO_ASSEMBLE,
    SR_CAP_REBUILD, SR_CAP_REDUNDANT, SR_CAP_SYSTEM_DISK, SR_MD_RAID1C, SR_RAID1C_NOWU,
    SR_WUF_REBUILD, ScState, ScsiDoneFn, SdMeta, SdRef, SdState, SrDiscipline, WuId, XferInfo,
};
use crate::proc::ProcGlue;

/// What a RAID 1C write does to a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Raid1cWrite {
    /// Write to it.
    Write,
    /// Skip it (`continue`).
    Skip,
    /// A state no volume should be in: fail the work unit.
    Bad,
}

/// The RAID 1C discipline (`mdd_raid1c`), over the process glue `G` as CRYPTO's.
pub(crate) struct Raid1c<G: ProcGlue> {
    /// `sr1c_raid1.sr1_counter`: the next read's chunk, interleaving the reads.
    counter: AtomicU32,
    /// `sr1c_crypto`.
    crypto: SrCrypto,
    /// `G`.
    glue: PhantomData<fn() -> G>,
}

/// `sr_raid1c_discipline_init`: RAID 1C's functions and words.
pub(crate) fn sr_raid1c_discipline_init<G: ProcGlue>() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Raid1c::<G> {
            counter: AtomicU32::new(0),
            crypto: SrCrypto::new(),
            glue: PhantomData,
        }),
        name: "RAID 1C",
        r#type: SR_MD_RAID1C,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REBUILD | SR_CAP_REDUNDANT,
        max_wu: SR_RAID1C_NOWU,
    }
}

/// `sr_raid1c_create`: a new RAID 1C volume of `no_chunk` (two or more) chunks of
/// `coerced_size` blocks, with CRYPTO's metadata and keys.
pub(crate) fn sr_raid1c_create<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bc: &mut BiocCreateraid,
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

    {
        let mut m = sd.meta.write();
        m.md.ssdi_mut().ssd_size = coerced_size;
        sr_raid1_init(sd, &m.md);
    }

    sr_crypto_meta_create::<G>(sd, ss, crypto, bc)
}

/// `sr_raid1c_add_offline_chunks`: grows the chunks of the volume's metadata `m` from the
/// `no_chunk` found to its `ssd_chunk_no`, the missing ones offline place-holders (`NODEV`)
/// after the last chunk found.
pub(crate) fn sr_raid1c_add_offline_chunks(m: &mut SdMeta, no_chunk: usize) -> Result<(), Errno> {
    let chunk_no = m.md.ssdi().ssd_chunk_no as usize;
    if no_chunk == 0 || no_chunk > chunk_no {
        return Err(Errno::EINVAL);
    }

    let have = m.chunks.len();
    m.chunks
        .try_reserve_exact(chunk_no.saturating_sub(have))
        .map_err(|_| Errno::ENOMEM)?;
    for _ in have..chunk_no {
        let mut ch_entry = Chunk::new(NODEV);
        ch_entry.meta.scm_status = BIOC_SDOFFLINE as u32;
        m.chunks.push(ch_entry);
    }

    Ok(())
}

/// `sr_raid1c_assemble`: brings up an existing volume, with place-holders for the chunks
/// that are missing, once its mask key is known.
pub(crate) fn sr_raid1c_assemble<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    crypto: &SrCrypto,
    bc: &mut BiocCreateraid,
    no_chunk: usize,
    data: Option<&[u8]>,
) -> Result<(), Errno> {
    // Create NODEV place-holders for missing chunks.
    {
        let mut m = sd.meta.write();
        if no_chunk < m.md.ssdi().ssd_chunk_no as usize {
            sr_raid1c_add_offline_chunks(&mut m, no_chunk)?;
        }
    }

    sr_raid1_assemble(sd);

    sr_crypto_set_key::<G>(sd, ss, crypto, bc, data)
}

/// The chunk a read goes to: the next of the interleave (`sr1_counter`, which wraps) that is
/// online or scrubbing, trying past offline, rebuilding and hotspare chunks at most
/// `no_chunk` times; `None` when the volume is offline.
fn raid1c_read_chunk(
    counter: &AtomicU32,
    no_chunk: u32,
    status: impl Fn(usize) -> i32,
) -> Option<usize> {
    let mut rt = 0;
    loop {
        // interleave reads
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let chunk = n.checked_rem(no_chunk)? as usize;
        match status(chunk) {
            BIOC_SDONLINE | BIOC_SDSCRUB => return Some(chunk),
            BIOC_SDOFFLINE | BIOC_SDREBUILD | BIOC_SDHOTSPARE => {
                let again = rt < no_chunk;
                rt += 1;
                if again {
                    continue;
                }
                // FALLTHROUGH: volume offline
                return None;
            }
            // volume offline
            _ => return None,
        }
    }
}

/// What a write does to a chunk in state `status` (`BIOC_SD*`): writes go on all working
/// disks; a rebuild's writes only on the chunks not online (the one being rebuilt).
fn raid1c_write_action(status: i32, rebuild: bool) -> Raid1cWrite {
    match status {
        BIOC_SDONLINE if rebuild => Raid1cWrite::Skip,
        BIOC_SDONLINE | BIOC_SDSCRUB | BIOC_SDREBUILD => Raid1cWrite::Write,
        // BIOC_SDHOTSPARE should never happen
        BIOC_SDHOTSPARE | BIOC_SDOFFLINE => Raid1cWrite::Skip,
        _ => Raid1cWrite::Bad,
    }
}

/// `sr_raid1c_dev_rw`: in the caller's section of the state's lock (`st`), a read is one
/// ccb on the next readable chunk, a write one ccb on every working chunk, all moving the
/// bytes at `data` (a read's transfer; a write's encrypted buffer, or the data a rebuild
/// read, as it is); unit `w` is then scheduled.
pub(crate) fn sr_raid1c_dev_rw(
    sd: &SdRef,
    mut st: MutexedGuard<'_, SdState>,
    counter: &AtomicU32,
    w: WuId,
    x: &XferInfo,
    blkno: Daddr,
    data: usize,
) -> Result<(), Errno> {
    let no_chunk = st.io.chunk_no;
    let read = x.flags & SCSI_DATA_IN != 0;
    let rebuild = st.unit(w).flags & SR_WUF_REBUILD != 0;

    let ios = if read { 1 } else { no_chunk };

    for i in 0..ios {
        let chunk = if read {
            let status = |c: usize| st.io.chunks.get(c).map_or(-1, |ch| ch.status);
            let Some(chunk) = raid1c_read_chunk(counter, no_chunk, status) else {
                // volume offline
                drop(st);
                printf(format_args!(
                    "{}: is offline, cannot read\n",
                    sd.sc().xname()
                ));
                return Err(Errno::EINVAL);
            };
            chunk
        } else {
            // writes go on all working disks
            let chunk = i as usize;
            let status = st.io.chunks.get(chunk).map_or(-1, |c| c.status);
            match raid1c_write_action(status, rebuild) {
                Raid1cWrite::Write => chunk,
                Raid1cWrite::Skip => continue,
                Raid1cWrite::Bad => return Err(Errno::EINVAL),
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
            return Err(Errno::EINVAL);
        };
        if !read && !rebuild {
            // The write's buffer is the unit's (`ccb_opaque = crwu`).
            st.ccb_mut(ccb).opaque = CcbOpaque::Word(w.0);
        }
        sr_wu_enqueue_ccb(sd, &mut st, w, ccb);
    }

    sr_schedule_wu(sd, st, w);

    Ok(())
}

/// `sr_raid1c_rw`: a write (other than a rebuild's) is encrypted into the work unit's buffer
/// first; see [`sr_raid1c_dev_rw`].
pub(crate) fn sr_raid1c_rw(sd: &SdRef, counter: &AtomicU32, w: WuId) -> Result<(), Errno> {
    // DNPRINTF(SR_D_DIS, "%s: sr_raid1c_rw wu %p\n")

    let mut st = sd.state.lock();
    let blkno = match sr_validate_io(sd, &mut st, w, "sr_raid1c_rw") {
        Ok(b) => b,
        Err(inv) => {
            drop(st);
            inv.report(sd);
            return Err(Errno::EIO);
        }
    };
    let Some(x) = st.xfer(w) else {
        return Err(Errno::EIO);
    };
    let rebuild = st.unit(w).flags & SR_WUF_REBUILD != 0;

    if x.flags & SCSI_DATA_OUT != 0 && !rebuild {
        let (st, rv) = sr_crypto_write_prepare(sd, st, w, blkno);

        // DNPRINTF(SR_D_INTR, "%s: sr_raid1c_rw: wu %p xs: %p\n")

        let Ok(data) = rv else {
            // fail io (once: see the deviations; OPENBSD_BUGS 813)
            return Err(Errno::EIO);
        };
        sr_raid1c_dev_rw(sd, st, counter, w, &x, blkno, data)
    } else {
        if x.flags & SCSI_DATA_IN != 0 {
            sr_crypto_read_prepare(&mut st, w, blkno);
        }
        let Some(data) = x.data_addr() else {
            return Err(Errno::EIO);
        };
        sr_raid1c_dev_rw(sd, st, counter, w, &x, blkno, data)
    }
}

impl<G: ProcGlue> SrDiscipline for Raid1c<G> {
    /// `sr_raid1c_create`.
    fn create(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        bc: &mut BiocCreateraid,
        no_chunk: usize,
        coerced_size: i64,
    ) -> Result<(), Errno> {
        sr_raid1c_create::<G>(sd, ss, &self.crypto, bc, no_chunk, coerced_size)
    }

    /// `sr_raid1c_assemble`.
    fn assemble(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        bc: &mut BiocCreateraid,
        no_chunk: usize,
        data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        sr_raid1c_assemble::<G>(sd, ss, &self.crypto, bc, no_chunk, data)
    }

    /// `sr_raid1c_alloc_resources`.
    fn alloc_resources(&self, sd: &SdRef, ss: &mut ScState) -> Result<(), Errno> {
        sr_crypto_alloc_resources_internal(sd, ss, &self.crypto)
    }

    /// `sr_raid1c_free_resources`.
    fn free_resources(&self, sd: &SdRef) {
        sr_crypto_free_resources_internal(sd, &self.crypto);
    }

    /// `sr_raid1c_ioctl`.
    fn ioctl_handler(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        bd: &mut BiocDiscipline,
    ) -> Result<(), Errno> {
        sr_crypto_ioctl_internal::<G>(sd, ss, &self.crypto, bd)
    }

    /// `sr_raid1_set_chunk_state`.
    fn set_chunk_state(&self, sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
        sr_raid1_set_chunk_state(sd, st, c, new_state);
    }

    /// `sr_raid1_set_vol_state`.
    fn set_vol_state(&self, sd: &Discipline, st: &mut SdState) {
        sr_raid1_set_vol_state(sd, st);
    }

    /// `sr_raid1c_meta_opt_handler`.
    fn meta_opt_handler(&self, _sd: &SdRef, om: &[u8]) -> bool {
        sr_crypto_meta_opt_handler_internal(om)
    }

    /// `sr_raid1c_rw`.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        sr_raid1c_rw(sd, &self.counter, wu)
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

    /// `sr_raid1c_done`: CRYPTO's.
    fn scsi_done(&self) -> Option<ScsiDoneFn> {
        Some(sr_crypto_done)
    }

    /// `mdd_raid1c.sr1c_crypto.key_disk`.
    fn key_disk(&self) -> Option<KeyDisk> {
        self.crypto.key_disk()
    }

    /// `sr_crypto_hotplug`, which `sr_crypto_alloc_resources_internal` registers.
    fn hotplug(&self, sd: &SdRef, dk: &DiskRef, action: i32) {
        sr_crypto_hotplug(sd, dk, action);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Tests of RAID 1C: the read interleave and the write rule over every chunk state, the
    // place-holders for missing chunks, and the functions the discipline is made of.

    use super::*;

    extern crate std;
    use std::vec::Vec;

    use sysdefs::dev::biovar::{BIOC_SDINVALID, BIOC_SDUNUSED};

    use crate::crypto::crypto::crypto_freesession;
    use crate::dev::scsi::scsiconf::XS_NOERROR;
    use crate::dev::softraid::testsr::{Rng, run_done, rw_unit};
    use crate::dev::softraid::{sr_wu_get, sr_wu_put};
    use crate::dev::softraid_crypto::testcrypto::{Volume, done, with_crypto, xts};
    use crate::dev::softraidvar::CcbBuf;
    use crate::fs::testfs::{TestGlue, setup};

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

    #[test]
    fn reads_interleave_over_readable_chunks() {
        let counter = AtomicU32::new(0);
        let all_online = |_| BIOC_SDONLINE;
        let picks: Vec<_> = (0..5)
            .map(|_| raid1c_read_chunk(&counter, 3, all_online))
            .collect();
        assert_eq!(picks, [Some(0), Some(1), Some(2), Some(0), Some(1)]);

        // offline, rebuilding and hotspare chunks are passed over
        for skipped in [BIOC_SDOFFLINE, BIOC_SDREBUILD, BIOC_SDHOTSPARE] {
            let counter = AtomicU32::new(0);
            let st = |c: usize| if c == 0 { skipped } else { BIOC_SDSCRUB };
            assert_eq!(raid1c_read_chunk(&counter, 2, st), Some(1));
            assert_eq!(raid1c_read_chunk(&counter, 2, st), Some(1));
            assert_eq!(counter.load(Ordering::Relaxed), 4);
        }

        // with none readable, the volume is offline after no_chunk retries
        let counter = AtomicU32::new(0);
        assert_eq!(raid1c_read_chunk(&counter, 3, |_| BIOC_SDOFFLINE), None);
        assert_eq!(counter.load(Ordering::Relaxed), 4);
        // an unknown state stops at once
        let counter = AtomicU32::new(0);
        assert_eq!(raid1c_read_chunk(&counter, 3, |_| BIOC_SDINVALID), None);
        assert_eq!(counter.load(Ordering::Relaxed), 1);

        // the counter wraps
        let counter = AtomicU32::new(u32::MAX);
        assert_eq!(raid1c_read_chunk(&counter, 2, all_online), Some(1));
        assert_eq!(counter.load(Ordering::Relaxed), 0);

        // no chunk: no read (the C divides by zero)
        assert_eq!(raid1c_read_chunk(&counter, 0, all_online), None);
    }

    #[test]
    fn write_rule_over_every_state() {
        for &st in &SD_STATES {
            let want = match st {
                BIOC_SDONLINE | BIOC_SDSCRUB | BIOC_SDREBUILD => Raid1cWrite::Write,
                BIOC_SDHOTSPARE | BIOC_SDOFFLINE => Raid1cWrite::Skip,
                _ => Raid1cWrite::Bad,
            };
            assert_eq!(raid1c_write_action(st, false), want, "state {st}");
            // a rebuild writes only to the chunks that are not online
            let want_rebuild = if st == BIOC_SDONLINE {
                Raid1cWrite::Skip
            } else {
                want
            };
            assert_eq!(raid1c_write_action(st, true), want_rebuild, "state {st}");
        }
    }

    /// The metadata of a volume of `chunk_no` chunks, the first `present` of them found and
    /// online.
    fn volume(chunk_no: u32, present: usize) -> SdMeta {
        let mut m = SdMeta::new();
        m.md.ssdi_mut().ssd_chunk_no = chunk_no;
        for i in 0..present {
            let mut c = Chunk::new(0x0400 + i as i32);
            c.meta.scm_status = BIOC_SDONLINE as u32;
            m.chunks.push(c);
        }
        m
    }

    #[test]
    fn missing_chunks_become_offline_place_holders() {
        let _g = setup();
        let mut m = volume(3, 1);
        sr_raid1c_add_offline_chunks(&mut m, 1).unwrap();

        assert_eq!(m.chunks.len(), 3);
        assert_eq!(m.chunks[0].dev, 0x0400, "the chunk found stays first");
        for ch in &m.chunks[1..] {
            assert_eq!({ ch.meta.scm_status }, BIOC_SDOFFLINE as u32);
            assert_eq!(ch.dev, NODEV);
            assert!(ch.vn.is_none());
            // the I/O path's copy is offline too
            assert_eq!(ch.io().status, BIOC_SDOFFLINE);
        }

        // nothing found, or more than the volume has, is refused
        let mut m = volume(2, 0);
        assert_eq!(sr_raid1c_add_offline_chunks(&mut m, 0), Err(Errno::EINVAL));
        let mut m = volume(2, 2);
        assert_eq!(sr_raid1c_add_offline_chunks(&mut m, 3), Err(Errno::EINVAL));
        assert_eq!(m.chunks.len(), 2);
    }

    #[test]
    fn discipline_init_combines_raid1_and_crypto() {
        let k = sr_raid1c_discipline_init::<TestGlue>();
        assert_eq!(k.r#type, SR_MD_RAID1C);
        assert_eq!(k.name, "RAID 1C");
        assert_eq!(
            k.capabilities,
            SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_REBUILD | SR_CAP_REDUNDANT
        );
        assert_eq!(k.max_wu, SR_RAID1C_NOWU);
        // CRYPTO's completion
        assert!(k.dis.scsi_done().is_some());
        assert!(k.dis.key_disk().is_none());
    }

    /// A volume of three chunks in `states`, 64 blocks each, and its first data key.
    fn volume_up(states: [i32; 3]) -> (Volume, Vec<u8>) {
        let kind = sr_raid1c_discipline_init::<TestGlue>();
        let v = Volume::new(kind, &[BIOC_SDONLINE; 3], 64);
        for (c, &s) in states.iter().enumerate() {
            v.sd.state.lock().io.set_status(c, s);
        }
        let keys = v.data_keys();
        (v, keys)
    }

    /// A write is encrypted once and the same cipher text goes to every chunk that takes
    /// writes; a read from any readable chunk gives the plain text back, also when the chunk
    /// it was sent to fails and another has to serve it.
    #[test]
    fn every_working_chunk_gets_the_same_cipher_text() {
        let _g = setup();
        with_crypto(|| {
            let mut r = Rng(0x1c1c);
            for states in [
                [BIOC_SDONLINE, BIOC_SDONLINE, BIOC_SDONLINE],
                [BIOC_SDONLINE, BIOC_SDOFFLINE, BIOC_SDSCRUB],
                [BIOC_SDHOTSPARE, BIOC_SDONLINE, BIOC_SDREBUILD],
            ] {
                let (mut v, keys) = volume_up(states);
                let data: Vec<u8> = (0..5 * 512).map(|_| r.next() as u8).collect();
                let w = v.send(false, 9, &data).unwrap();
                let started = v.dbl.take();
                let takes = |s: i32| [BIOC_SDONLINE, BIOC_SDSCRUB, BIOC_SDREBUILD].contains(&s);
                let want: Vec<i32> = (0..3).filter(|&c| takes(states[c as usize])).collect();
                let devs: Vec<i32> = started.iter().map(|s| s.dev).collect();
                assert_eq!(devs, want, "{states:?}");
                assert!(
                    started.iter().all(|s| s.addr == started[0].addr),
                    "one buffer"
                );
                for s in started {
                    v.answer(s);
                }
                sr_wu_put(&v.sd, w);
                let d = crate::dev::softraid_crypto::testcrypto::done();
                assert_eq!((d.len(), d[0].0), (1, XS_NOERROR), "done once");

                let mut cipher = data.clone();
                xts(&keys, 9, &mut cipher, true);
                let at = 9 * 512..14 * 512;
                for (c, disk) in v.disk.iter().enumerate() {
                    if takes(states[c]) {
                        assert_eq!(disk[at.clone()], cipher[..], "chunk {c}");
                    } else {
                        assert!(disk.iter().all(|&b| b == 0), "chunk {c}");
                    }
                }
                // four reads: every readable chunk of the interleave serves some
                for _ in 0..4 {
                    assert_eq!(v.read(9, data.len()), data, "{states:?}");
                }
            }

            // a chunk that fails: the read goes to another, decrypted all the same
            let (mut v, _) = volume_up([BIOC_SDONLINE; 3]);
            let data: Vec<u8> = (0..512).map(|_| r.next() as u8).collect();
            v.write(0, &data);
            v.fail[0] = true;
            for _ in 0..3 {
                assert_eq!(v.read(0, 512), data);
            }
            assert_eq!(v.sd.state.lock().io.chunks[0].status, BIOC_SDOFFLINE);
        });
    }

    /// A rebuild copies the cipher text as it is: its write goes only to the chunk being
    /// rebuilt, with the bytes its read brought, neither encrypted nor through the unit's
    /// buffer; the unit keeps its extension.
    #[test]
    fn a_rebuild_writes_the_cipher_text_as_it_is() {
        let _g = setup();
        with_crypto(|| {
            let (v, _) = volume_up([BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDONLINE]);
            let bytes: Vec<u8> = (0..1024).map(|i| (i * 7) as u8).collect();
            let addr = bytes.as_ptr().addr();
            for read in [true, false] {
                let w = rw_unit(&v.sd, read, 5, addr, bytes.len());
                v.sd.state.lock().unit(w).flags |= SR_WUF_REBUILD;
                v.sd.dis.scsi_rw(&v.sd, w).unwrap();
                let started = v.dbl.take();
                assert_eq!(started.len(), 1);
                assert_eq!((started[0].addr, started[0].read), (addr, read));
                if !read {
                    assert_eq!(started[0].dev, 1, "the chunk being rebuilt");
                }
                for s in started {
                    let mut st = v.sd.state.lock();
                    let c = st
                        .unit(w)
                        .ccbs
                        .first()
                        .map(crate::dev::softraidvar::CcbId)
                        .unwrap();
                    st.ccb_mut(c).buf = CcbBuf::Parked(s.tok);
                    let _ = v.sd.dis.scsi_intr(&v.sd, &mut st, c);
                    let _ = st.take_kicks();
                }
                run_done(&v.sd);
                assert!(v.sd.state.lock().unit(w).ext.is_some());
                sr_wu_put(&v.sd, w);
            }
            assert_eq!(bytes, (0..1024).map(|i| (i * 7) as u8).collect::<Vec<_>>());
            // the units are all back
            let w = sr_wu_get(&v.sd).unwrap();
            sr_wu_put(&v.sd, w);
            assert_eq!(v.sd.state.lock().wu_pending, 0);
        });
    }

    /// A write that cannot be encrypted (its session is gone from the driver) is refused by
    /// its return alone, on every chunk: nothing is written and the transfer is not completed
    /// here to be completed again (OPENBSD_BUGS 813; `softraid_crypto`'s test for 812).
    #[test]
    fn a_write_that_cannot_be_encrypted_reaches_no_chunk() {
        let _g = setup();
        with_crypto(|| {
            let (v, _) = volume_up([BIOC_SDONLINE; 3]);
            let sid = v.sid(WuId(0));
            crypto_freesession(sid).unwrap();
            assert_eq!(v.send(false, 0, &[9; 512]).err(), Some(Errno::EIO));
            assert!(v.dbl.take().is_empty(), "nothing written");
            assert!(done().is_empty(), "not completed here");
            {
                let st = v.sd.state.lock();
                assert_eq!((st.wu_pending, st.wu_freeq.len()), (0, st.wu.len()));
            }
            assert!(v.disk.iter().flatten().all(|&b| b == 0));
        });
    }
}
/* </TESTS> */

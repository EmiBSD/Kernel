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
 * Copyright (c) 2008 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2011 Joel Sing <jsing@openbsd.org>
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
//! CONCAT, a discipline of softraid(4): the volume is its chunks one after the other, each
//! at its own size (`SR_CAP_NON_COERCED`); a transfer is split at the chunk boundaries (and
//! at `MAXPHYS`) into one ccb per piece, every one on an online chunk (CONCAT has no
//! redundancy).
//!
//! Upstream: sys/dev/softraid_concat.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_concat.rs@e8249449d905
//!
//! ## Deviations
//! - The C's `return (1)` is `Err(Errno::EIO)`; `sr_concat_create`'s `EINVAL` is kept.
//! - `DNPRINTF` calls are left out (`SR_DEBUG` is not configured).
//! - A transfer that reaches past the last chunk fails its unit. The C walks past the last
//!   chunk when the transfer starts exactly at the volume's end (`sr_validate_io` lets the
//!   block after the last one through: its `swu_blk_end > ssd_size`) and reads
//!   `sv_chunks[no_chunk]` (LZ's deviation, kept; `docs/OPENBSD_BUGS.md`).
//! - A transfer whose byte offset does not fit a `daddr_t` (`blkno << DEV_BSHIFT` on a
//!   volume whose on-disk size is past 2^54 blocks) fails its unit: the C shifts with signed
//!   overflow, finds the first chunk for the negative offset it gets and writes below that
//!   chunk's data area, into its metadata (`docs/OPENBSD_BUGS.md`).
//! - What cannot happen fails the unit instead of the C's undefined behaviour: a transfer
//!   whose data does not hold its `datalen` bytes (the midlayer never sends one), a chunk
//!   past the volume's I/O copy (the C reads past `sv_chunks`).
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` whose `sd_*` cells
//!   `sr_concat_discipline_init` filled. Here CONCAT is [`Concat`], an implementer of
//!   [`SrDiscipline`] with no state of its own, overriding what the C sets (`sd_create`,
//!   `sd_assemble`, `sd_scsi_rw`); [`sr_concat_discipline_init`] returns it with the
//!   discipline's words.
//! - The C searches the chunk holding each piece from the first chunk (O(chunks) a piece);
//!   here [`concat_locate`] resumes from the previous piece's chunk, which the offsets only
//!   move forward from: the same chunk, found once per transfer and then followed (O(1) a
//!   piece, O(chunks) a transfer at most). The chunks' sizes are the I/O path's copy
//!   (`IoChunk::size`).
//! - The I/O path checks the chunks, builds the ccbs and schedules the unit in one section
//!   of the state's lock (the C raises `splbio` per ccb and once more to schedule).

use alloc::boxed::Box;

use sysdefs::base::errno::Errno;
use sysdefs::dev::biovar::{BIOC_SDONLINE, BiocCreateraid};
use sysdefs::dev::softraidvar::SrMetadata;

use crate::base::prf::{Str, printf};
use crate::dev::softraid::{
    sr_ccb_rw, sr_error, sr_schedule_wu, sr_validate_io, sr_wu_enqueue_ccb,
};
use crate::dev::softraidvar::{
    CcbData, Discipline, DisciplineKind, SR_CAP_AUTO_ASSEMBLE, SR_CAP_NON_COERCED,
    SR_CAP_SYSTEM_DISK, SR_CONCAT_NOWU, SR_MD_CONCAT, ScState, SdRef, SrDiscipline, WuId,
};
use crate::fs::buf::MAXPHYS;
use sysdefs::base::param::DEV_BSHIFT;
use sysdefs::base::param::DEV_BSIZE;

/// A chunk's place in a CONCAT volume: chunk `chunk` holds the volume's bytes `start` to
/// `end` (`chunkend`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConcatSpan {
    /// The chunk.
    chunk: usize,
    /// Its first byte in the volume.
    start: i64,
    /// `chunkend`: the byte past its last.
    end: i64,
}

/// CONCAT's functions (no state of its own).
pub struct Concat;

/// `sr_concat_discipline_init`: CONCAT's functions and words.
pub fn sr_concat_discipline_init() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Concat),
        name: "CONCAT",
        r#type: SR_MD_CONCAT,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_NON_COERCED,
        max_wu: SR_CONCAT_NOWU,
    }
}

/// `sr_concat_init`: the ccb budget from the metadata `md`.
fn sr_concat_init(sd: &Discipline, md: &SrMetadata) {
    sd.set_max_ccb_per_wu(SR_CONCAT_NOWU.wrapping_mul(md.ssdi().ssd_chunk_no));
}

/// The chunk holding byte `lbaoffs` of a CONCAT volume of `no_chunk` chunks, searched from
/// `from` on (`None`: from the first chunk); `size(c)` is chunk `c`'s size in blocks.
/// `None` when no chunk holds it (at or past the volume's end, or a size that does not fit
/// a `daddr_t` in bytes).
fn concat_locate(
    size: impl Fn(usize) -> i64,
    no_chunk: usize,
    from: Option<ConcatSpan>,
    lbaoffs: i64,
) -> Option<ConcatSpan> {
    let bytes = |c: usize| size(c).checked_mul(DEV_BSIZE as i64);
    let mut span = match from {
        Some(s) => s,
        None if no_chunk > 0 => ConcatSpan {
            chunk: 0,
            start: 0,
            end: bytes(0)?,
        },
        None => return None,
    };
    while lbaoffs >= span.end {
        let chunk = span.chunk + 1;
        if chunk >= no_chunk {
            return None;
        }
        span = ConcatSpan {
            chunk,
            start: span.end,
            end: span.end.checked_add(bytes(chunk)?)?,
        };
    }
    Some(span)
}

impl SrDiscipline for Concat {
    /// `sr_concat_create`: a new volume's size, the sum of its chunks', then
    /// `sr_concat_init`.
    fn create(
        &self,
        sd: &SdRef,
        ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        no_chunk: usize,
        _coerced_size: i64,
    ) -> Result<(), Errno> {
        if no_chunk < 1 {
            sr_error(
                ss,
                format_args!("{} requires one or more chunks", sd.name()),
            );
            return Err(Errno::EINVAL);
        }
        let mut m = sd.meta.write();
        let size = m
            .chunks
            .iter()
            .take(no_chunk)
            .fold(0i64, |sum, c| sum.wrapping_add(c.size));
        m.md.ssdi_mut().ssd_size = size;
        sr_concat_init(sd, &m.md);
        Ok(())
    }

    /// `sr_concat_assemble`: `sr_concat_init` of the volume read from its chunks.
    fn assemble(
        &self,
        sd: &SdRef,
        _ss: &mut ScState,
        _bc: &mut BiocCreateraid,
        _no_chunk: usize,
        _data: Option<&[u8]>,
    ) -> Result<(), Errno> {
        sr_concat_init(sd, &sd.meta.read().md);
        Ok(())
    }

    /// `sr_concat_rw`: the transfer split at the chunk boundaries and at `MAXPHYS`, one ccb
    /// per piece, each on its chunk, which must be online; then the unit is scheduled. The
    /// unit is unwound by its put on an error.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        let mut st = sd.state.lock();
        // blkno and scsi error will be handled by sr_validate_io
        let blkno = match sr_validate_io(sd, &mut st, wu, "sr_concat_rw") {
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
        let no_chunk = st.io.chunk_no as usize;
        let mut leftover = x.datalen as i64;
        // All offsets are in bytes; every one stays below the transfer's end.
        let Some(mut lbaoffs) = blkno
            .checked_mul(DEV_BSIZE as i64)
            .filter(|o| o.checked_add(leftover).is_some())
        else {
            return Err(Errno::EIO);
        };
        let mut span = None;
        let mut done = 0;
        loop {
            let size = |c: usize| st.io.chunks.get(c).map_or(0, |ch| ch.size);
            let Some(s) = concat_locate(size, no_chunk, span, lbaoffs) else {
                return Err(Errno::EIO);
            };
            span = Some(s);
            let length = leftover.min(s.end - lbaoffs).min(MAXPHYS as i64);
            // make sure chunk is online
            if st.io.chunks.get(s.chunk).map(|c| c.status) != Some(BIOC_SDONLINE) {
                return Err(Errno::EIO);
            }
            let ccb = sr_ccb_rw(
                sd,
                &mut st,
                s.chunk,
                (lbaoffs - s.start) >> DEV_BSHIFT,
                length,
                CcbData::Addr(data + done),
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
            leftover -= length;
            if leftover == 0 {
                break;
            }
            done += length as usize;
            lbaoffs += length;
        }
        sr_schedule_wu(sd, st, wu);
        Ok(())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use hal::user::zeroed;
    use sysdefs::dev::biovar::BIOC_SDOFFLINE;

    use super::*;
    use crate::dev::softraid::testsr::{
        Rng, Started, disc, last_msg, park, ready, rw_unit, status,
    };

    /// The C's search, from the first chunk for every piece: `(chunk, chunkend, offset on
    /// the chunk)` of byte `lbaoffs`, `None` past the last chunk.
    fn c_locate(sizes: &[i64], lbaoffs: i64) -> Option<(usize, i64, i64)> {
        let mut chunkend = 0;
        let mut offset = lbaoffs;
        for (chunk, &size) in sizes.iter().enumerate() {
            let chunksize = size << DEV_BSHIFT;
            chunkend += chunksize;
            if lbaoffs < chunkend {
                return Some((chunk, chunkend, offset));
            }
            offset -= chunksize;
        }
        None
    }

    /// The pieces of `datalen` bytes at byte `lbaoffs` over chunks of `sizes` blocks, as the
    /// I/O path cuts them: `(chunk, byte offset on the chunk, length)`.
    fn pieces(sizes: &[i64], mut lbaoffs: i64, datalen: i64) -> Option<Vec<(usize, i64, i64)>> {
        let mut v = Vec::new();
        let mut span = None;
        let mut leftover = datalen;
        while leftover > 0 {
            let s = concat_locate(|c| sizes[c], sizes.len(), span, lbaoffs)?;
            span = Some(s);
            let length = leftover.min(s.end - lbaoffs).min(MAXPHYS as i64);
            v.push((s.chunk, lbaoffs - s.start, length));
            leftover -= length;
            lbaoffs += length;
        }
        Some(v)
    }

    #[test]
    fn locate_walks_the_chunks() {
        let sizes = [10i64, 20, 5];
        let at = |lba: i64| {
            concat_locate(|c| sizes[c], 3, None, lba).map(|s| (s.chunk, s.end, lba - s.start))
        };
        // chunk ends in bytes: 5120, 15360, 17920
        assert_eq!(at(0), Some((0, 5120, 0)));
        assert_eq!(at(5119), Some((0, 5120, 5119)));
        // the first byte of the second chunk is its offset 0
        assert_eq!(at(5120), Some((1, 15360, 0)));
        assert_eq!(at(15359), Some((1, 15360, 10239)));
        assert_eq!(at(15360), Some((2, 17920, 0)));
        assert_eq!(at(17919), Some((2, 17920, 2559)));
        // at the end of the volume, and beyond it, there is no chunk
        assert_eq!(at(17920), None);
        assert_eq!(at(1 << 40), None);
        assert_eq!(concat_locate(|_| 1, 0, None, 0), None);
        // a size whose bytes do not fit
        assert_eq!(concat_locate(|_| i64::MAX, 2, None, 0), None);
    }

    #[test]
    fn the_resumed_search_finds_the_c_s_chunk() {
        // Property test: over chunks of random sizes (empty ones too), the pieces of any
        // transfer are the C's search from the first chunk, never cross a chunk or
        // MAXPHYS, and add up.
        let mut rng = Rng(0xc0c4_7000_0000_0001);
        for _ in 0..300 {
            let n = 1 + rng.below(6) as usize;
            let sizes: Vec<i64> = (0..n).map(|_| rng.below(400) as i64).collect();
            let total: i64 = sizes.iter().sum::<i64>() * 512;
            if total == 0 {
                continue;
            }
            let start = 512 * rng.below(total as u64 / 512) as i64;
            let datalen = 512 * (1 + rng.below(((total - start) / 512) as u64)) as i64;
            let p = pieces(&sizes, start, datalen).expect("inside the volume");
            let mut pos = start;
            for (chunk, off, length) in &p {
                let (cchunk, cend, coff) = c_locate(&sizes, pos).expect("the C finds it");
                assert_eq!((*chunk, *off), (cchunk, coff));
                assert!(*length > 0 && *length <= MAXPHYS as i64);
                assert!(pos + length <= cend, "a piece never crosses a chunk");
                pos += length;
            }
            assert_eq!(pos, start + datalen);
            // past the end: no chunk, as LZ (the C reads past its array)
            assert_eq!(pieces(&sizes, total, 512), None);
        }
    }

    #[test]
    fn create_sums_the_chunks() {
        let (sd, _) = disc(
            sr_concat_discipline_init(),
            &[
                (BIOC_SDONLINE, 1000),
                (BIOC_SDONLINE, 2500),
                (BIOC_SDONLINE, 7),
            ],
        );
        let mut ss = status();
        assert_eq!(sd.dis.create(&sd, &mut ss, &mut zeroed(), 3, 7), Ok(()));
        assert_eq!({ sd.meta.read().md.ssdi().ssd_size }, 3507);
        assert_eq!(sd.max_ccb_per_wu(), SR_CONCAT_NOWU * 3);

        // assembly only sets the runtime values
        let (sd, _) = disc(sr_concat_discipline_init(), &[(BIOC_SDONLINE, 1); 2]);
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 2, None),
            Ok(())
        );
        assert_eq!(sd.max_ccb_per_wu(), SR_CONCAT_NOWU * 2);
        assert_eq!({ sd.meta.read().md.ssdi().ssd_size }, 0);
        assert_eq!(
            sd.dis.create(&sd, &mut ss, &mut zeroed(), 0, 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "CONCAT requires one or more chunks");
    }

    #[test]
    fn discipline_init_sets_the_words() {
        let k = sr_concat_discipline_init();
        assert_eq!(k.name, "CONCAT");
        assert_eq!(k.r#type, SR_MD_CONCAT);
        assert_eq!(
            k.capabilities,
            SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE | SR_CAP_NON_COERCED
        );
        assert_eq!(k.max_wu, SR_CONCAT_NOWU);
    }

    #[test]
    fn a_transfer_is_cut_at_the_chunks_and_at_maxphys() {
        let (sd, dbl) = disc(
            sr_concat_discipline_init(),
            &[
                (BIOC_SDONLINE, 10),
                (BIOC_SDONLINE, 300),
                (BIOC_SDONLINE, 5),
            ],
        );
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), 3, 0)
            .expect("created");
        ready(&sd);
        // The last two blocks of chunk 0, then chunk 1 at MAXPHYS a piece (128 blocks), its
        // last 44 blocks, and 1 block of chunk 2.
        let data = 0x20_0000;
        let len = (2 + 300 + 1) * 512;
        let w = rw_unit(&sd, false, 8, data, len);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Ok(()));
        let started = dbl.take();
        let words: Vec<_> = started.iter().map(Started::words).collect();
        let m = MAXPHYS as i64;
        assert_eq!(
            words,
            [
                (0, 16 + 8, 1024, data, false),
                (1, 16, m, data + 1024, false),
                (1, 16 + 128, m, data + 1024 + MAXPHYS, false),
                (1, 16 + 256, 44 * 512, data + 1024 + 2 * MAXPHYS, false),
                (2, 16, 512, data + 1024 + 300 * 512, false),
            ]
        );
        park(&sd, w, started);
    }

    #[test]
    fn a_transfer_onto_an_offline_chunk_or_past_the_end_fails() {
        let (sd, dbl) = disc(
            sr_concat_discipline_init(),
            &[(BIOC_SDONLINE, 10), (BIOC_SDOFFLINE, 10)],
        );
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), 2, 0)
            .expect("created");
        crate::dev::softraid::testsr::prepare(&sd);
        let w = rw_unit(&sd, true, 9, 0x4000, 1024);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));
        assert_eq!(sd.state.lock().unit(w).io_count, 1, "chunk 0's piece");
        // The block after the last (sr_validate_io lets it through, as the C).
        let w = rw_unit(&sd, true, 20, 0x4000, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));
        assert_eq!(sd.state.lock().unit(w).io_count, 0);
        assert!(dbl.take().is_empty());
    }
}
/* </TESTS> */

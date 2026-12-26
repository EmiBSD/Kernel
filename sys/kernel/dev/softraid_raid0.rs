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
//! RAID 0 (striping), a discipline of softraid(4): the volume's blocks are laid out in
//! strips of `ssd_strip_size` bytes (`MAXPHYS`) dealt round-robin over the chunks; a read or
//! write becomes one ccb per strip it touches, every one on an online chunk (RAID 0 has no
//! redundancy).
//!
//! Upstream: sys/dev/softraid_raid0.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid_raid0.rs@e8249449d905
//!
//! ## Deviations
//! - The C's `return (1)` is `Err(Errno::EIO)`; `sr_raid0_create`'s and `sr_raid0_init`'s
//!   `EINVAL` are kept.
//! - `DNPRINTF` calls are left out (`SR_DEBUG` is not configured).
//! - A transfer whose byte offset does not fit a `daddr_t` (`blkno << DEV_BSHIFT` on a
//!   volume whose on-disk size claims more than 2^54 blocks) fails its unit: the C shifts
//!   with signed overflow and indexes the chunk array with the negative chunk it gets
//!   (`docs/OPENBSD_BUGS.md`).
//! - What cannot happen fails the unit instead of the C's undefined behaviour: a transfer
//!   whose data does not hold its `datalen` bytes (the midlayer never sends one), a volume
//!   of no chunk (the C divides by zero; `createraid` never assembles one), a chunk past the
//!   volume's I/O copy (the C reads past `sv_chunks`; the copy holds `ssd_chunk_no`
//!   chunks).
//! - A strip size of 0 read from a chunk's metadata is invalid (`sr_validate_stripsize`
//!   loops for ever in the C).
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` whose `sd_*` cells
//!   `sr_raid0_discipline_init` filled, `mdd_raid0.sr0_strip_bits` a cell of its union, each
//!   function taking the `&'static` discipline. Here RAID 0 is [`Raid0`], an implementer of
//!   [`SrDiscipline`] that holds its strip shift (its member of `union sd_dis_specific`) and
//!   overrides what the C sets (`sd_create`, `sd_assemble`, `sd_scsi_rw`);
//!   [`sr_raid0_discipline_init`] returns it with the discipline's words
//!   ([`DisciplineKind`]).
//! - The strip walk is [`Raid0Walk`], LZ's plain value the tests drive: the same steps in
//!   the same order as the C's `for (;;)`, its asymmetric offset update included (`offset
//!   -= stripoffs` only after the first ccb), its first offset computed with checked
//!   arithmetic.
//! - Create and init write and read the metadata under the discipline's rwlock; the I/O path
//!   reads the state's copy ([`IoGeom`](crate::dev::softraidvar::IoGeom)) and checks the
//!   chunks, builds the ccbs and schedules the unit in one section of the state's lock, where
//!   the C raises `splbio` per ccb (`sr_ccb_get`, `sr_wu_enqueue_ccb`) and once more to
//!   schedule. The transfer's bytes are never touched: each ccb carries an address into
//!   them.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::base::types::Daddr;
use sysdefs::dev::biovar::{BIOC_SDONLINE, BiocCreateraid};
use sysdefs::dev::softraidvar::SrMetadata;

use crate::base::prf::{Str, printf};
use crate::dev::softraid::{
    sr_ccb_rw, sr_error, sr_schedule_wu, sr_validate_io, sr_validate_stripsize, sr_wu_enqueue_ccb,
};
use crate::dev::softraidvar::{
    CcbData, Discipline, DisciplineKind, SR_CAP_AUTO_ASSEMBLE, SR_CAP_SYSTEM_DISK, SR_MD_RAID0,
    SR_RAID0_NOWU, ScState, SdRef, SrDiscipline, WuId,
};
use crate::fs::buf::MAXPHYS;
use sysdefs::base::param::DEV_BSHIFT;
use sysdefs::base::param::DEV_BSIZE;

/// The strips a transfer touches, one [`Raid0Walk::length`] bytes at a time: the C's
/// `chunk`, `offset`, `length` and `leftover` of `sr_raid0_rw`, with their updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Raid0Walk {
    /// `strip_size`.
    strip_size: i64,
    /// `no_chunk` (not 0).
    no_chunk: usize,
    /// `stripoffs`: the offset of the transfer in its first strip.
    stripoffs: i64,
    /// `chunk`: the chunk of the current piece.
    chunk: usize,
    /// `offset`: its byte offset on that chunk (relative to the data area).
    offset: i64,
    /// `length`: its length in bytes.
    length: i64,
    /// `leftover`: the bytes of the transfer still to do, this piece included.
    leftover: i64,
}

impl Raid0Walk {
    /// The walk of `datalen` bytes at block `blkno` (not negative) of a volume of `no_chunk`
    /// chunks and strips of `strip_size` bytes (`1 << strip_bits`); `None` when the
    /// transfer's end in bytes does not fit a `daddr_t` or there is no chunk.
    fn new(
        blkno: Daddr,
        datalen: i64,
        strip_size: i64,
        strip_bits: u32,
        no_chunk: usize,
    ) -> Option<Self> {
        // all offs are in bytes
        let lbaoffs = blkno.checked_mul(DEV_BSIZE as i64)?;
        // Every offset of the walk stays below the transfer's end.
        lbaoffs.checked_add(datalen)?;
        let n = i64::try_from(no_chunk).ok().filter(|&n| n > 0)?;
        let strip_no = lbaoffs >> strip_bits;
        let chunk = usize::try_from(strip_no % n).ok()?;
        let stripoffs = lbaoffs & (strip_size - 1);
        let chunkoffs = (strip_no / n) << strip_bits;
        Some(Self {
            strip_size,
            no_chunk,
            stripoffs,
            chunk,
            offset: chunkoffs + stripoffs,
            length: datalen.min(strip_size - stripoffs),
            leftover: datalen,
        })
    }

    /// The block of the current piece on its chunk (relative to the data area).
    fn blkno(&self) -> Daddr {
        self.offset >> DEV_BSHIFT
    }

    /// Finishes the current piece and moves to the next; `false` when it was the last.
    /// `first` is the C's `wu->swu_io_count == 1`: the piece was the transfer's first ccb.
    fn advance(&mut self, first: bool) -> bool {
        self.leftover -= self.length;
        if self.leftover == 0 {
            return false;
        }
        self.chunk += 1;
        if self.chunk >= self.no_chunk {
            self.chunk = 0;
            self.offset += self.length;
        } else if first {
            self.offset -= self.stripoffs;
        }
        self.length = self.leftover.min(self.strip_size);
        true
    }
}

/// RAID 0's functions and state (`mdd_raid0`).
pub struct Raid0 {
    /// `sr0_strip_bits`: the strip size's shift, set by create or assemble before the volume
    /// takes I/O (its attach publishes it to the I/O path).
    strip_bits: AtomicU32,
}

impl Raid0 {
    /// `sr_raid0_init`: the strip shift and the ccb budget from the metadata `md`.
    ///
    /// # Errors
    ///
    /// `EINVAL`: the strip size is not a power of two multiple of `DEV_BSIZE`.
    fn init(&self, sd: &Discipline, ss: &mut ScState, md: &SrMetadata) -> Result<(), Errno> {
        let i = md.ssdi();
        let (strip_size, chunk_no) = (i.ssd_strip_size, i.ssd_chunk_no);
        // Initialise runtime values.
        let Some(bits) = sr_validate_stripsize(strip_size) else {
            sr_error(ss, format_args!("{}: invalid strip size", sd.name()));
            return Err(Errno::EINVAL);
        };
        self.strip_bits.store(bits, Ordering::Relaxed);
        sd.set_max_ccb_per_wu(
            (MAXPHYS as u32 / strip_size + 1)
                .wrapping_mul(SR_RAID0_NOWU)
                .wrapping_mul(chunk_no),
        );
        Ok(())
    }
}

/// `sr_raid0_discipline_init`: RAID 0's functions and words.
pub fn sr_raid0_discipline_init() -> DisciplineKind {
    DisciplineKind {
        dis: Box::new(Raid0 {
            strip_bits: AtomicU32::new(0),
        }),
        name: "RAID 0",
        r#type: SR_MD_RAID0,
        capabilities: SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE,
        max_wu: SR_RAID0_NOWU,
    }
}

/// The size in blocks of a RAID 0 volume of `no_chunk` chunks of `coerced_size` blocks: the
/// chunk size truncated to a whole number of strips of `strip_size` bytes, times the chunks
/// (in the C's unsigned arithmetic).
fn raid0_volume_size(coerced_size: i64, strip_size: u32, no_chunk: usize) -> i64 {
    let strip_blocks = u64::from(strip_size) >> DEV_BSHIFT;
    ((coerced_size as u64) & !(strip_blocks - 1)).wrapping_mul(no_chunk as u64) as i64
}

impl SrDiscipline for Raid0 {
    /// `sr_raid0_create`: a new volume's strip size (`MAXPHYS`) and size, then
    /// `sr_raid0_init`.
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
        let i = m.md.ssdi_mut();
        // XXX add variable strip size later even though MAXPHYS is really the clever
        // value, users like to tinker with that type of stuff.
        i.ssd_strip_size = MAXPHYS as u32;
        i.ssd_size = raid0_volume_size(coerced_size, MAXPHYS as u32, no_chunk);
        self.init(sd, ss, &m.md)
    }

    /// `sr_raid0_assemble`: `sr_raid0_init` of the volume read from its chunks.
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

    /// `sr_raid0_rw`: one ccb per strip the transfer touches, each on its chunk, which must
    /// be online; then the unit is scheduled. The unit is unwound by its put on an error.
    fn scsi_rw(&self, sd: &SdRef, wu: WuId) -> Result<(), Errno> {
        let mut st = sd.state.lock();
        // blkno and scsi error will be handled by sr_validate_io
        let blkno = match sr_validate_io(sd, &mut st, wu, "sr_raid0_rw") {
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
        let strip_size = i64::from(st.io.strip_size);
        let strip_bits = self.strip_bits.load(Ordering::Relaxed);
        let no_chunk = st.io.chunk_no as usize;
        let Some(mut walk) =
            Raid0Walk::new(blkno, x.datalen as i64, strip_size, strip_bits, no_chunk)
        else {
            return Err(Errno::EIO);
        };
        let mut done = 0;
        loop {
            // make sure chunk is online
            if st.io.chunks.get(walk.chunk).map(|c| c.status) != Some(BIOC_SDONLINE) {
                return Err(Errno::EIO);
            }
            let ccb = sr_ccb_rw(
                sd,
                &mut st,
                walk.chunk,
                walk.blkno(),
                walk.length,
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
            let length = walk.length as usize;
            if !walk.advance(st.unit(wu).io_count == 1) {
                break;
            }
            done += length;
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
    use crate::dev::softraidvar::WuQueue;

    const STRIP: i64 = MAXPHYS as i64;
    const STRIP_BITS: u32 = 16;

    /// `(chunk, byte offset on the chunk)` of byte `pos` of a RAID 0 volume of `n` chunks and
    /// strips of `strip` bytes, the textbook way: strip `pos / strip` goes to chunk
    /// `strip % n`, as that chunk's strip `strip / n`.
    fn model(pos: i64, n: i64, strip: i64) -> (i64, i64) {
        let s = pos / strip;
        (s % n, (s / n) * strip + pos % strip)
    }

    /// Every piece of the walk of `datalen` bytes at block `blkno` over `n` chunks of
    /// strips of `1 << bits` bytes, as `(chunk, blkno on the chunk, length)`.
    fn pieces_of(blkno: Daddr, datalen: i64, n: usize, bits: u32) -> Vec<(usize, Daddr, i64)> {
        let mut walk = Raid0Walk::new(blkno, datalen, 1 << bits, bits, n).expect("a walk");
        let mut v = Vec::new();
        loop {
            v.push((walk.chunk, walk.blkno(), walk.length));
            if !walk.advance(v.len() == 1) {
                break;
            }
        }
        v
    }

    /// [`pieces_of`] with `MAXPHYS` strips.
    fn pieces(blkno: Daddr, datalen: i64, n: usize) -> Vec<(usize, Daddr, i64)> {
        pieces_of(blkno, datalen, n, STRIP_BITS)
    }

    #[test]
    fn volume_size_is_whole_strips_times_chunks() {
        // 64 KiB strip = 128 blocks
        assert_eq!(raid0_volume_size(1000, MAXPHYS as u32, 2), 896 * 2);
        assert_eq!(raid0_volume_size(1024, MAXPHYS as u32, 3), 1024 * 3);
        assert_eq!(raid0_volume_size(127, MAXPHYS as u32, 4), 0);
        assert_eq!(raid0_volume_size(1 << 40, MAXPHYS as u32, 2), 2 << 40);
    }

    #[test]
    fn walk_within_one_strip() {
        // block 3 of the first strip: chunk 0
        assert_eq!(pieces(3, 512, 2), [(0, 3, 512)]);
        // the whole first strip of the volume
        assert_eq!(pieces(0, STRIP, 3), [(0, 0, STRIP)]);
        // the second strip lives on chunk 1, at its start
        assert_eq!(pieces(128, 4096, 3), [(1, 0, 4096)]);
        // strip 3 of 3 chunks wraps to chunk 0, second row
        assert_eq!(pieces(3 * 128, 512, 3), [(0, 128, 512)]);
    }

    #[test]
    fn walk_crossing_strips() {
        // starts 1 block before the end of strip 0, runs into strips 1 and 2 (2 chunks): the
        // third piece wraps to chunk 0's second row
        let p = pieces(127, 512 + STRIP + 1024, 2);
        assert_eq!(p, [(0, 127, 512), (1, 0, STRIP), (0, 128, 1024)]);
        // an exactly aligned transfer over every chunk and into the next row
        let p = pieces(0, 5 * STRIP, 2);
        assert_eq!(
            p,
            [
                (0, 0, STRIP),
                (1, 0, STRIP),
                (0, 128, STRIP),
                (1, 128, STRIP),
                (0, 256, STRIP)
            ]
        );
        // a mid-strip start that wraps after its first piece (the `first` branch does not
        // apply)
        let p = pieces(128 + 64, STRIP, 2);
        assert_eq!(p, [(1, 64, STRIP - 64 * 512), (0, 128, 64 * 512)]);
    }

    #[test]
    fn walk_matches_the_textbook_layout() {
        for n in 2..=5usize {
            for &blkno in &[0, 1, 63, 127, 128, 129, 500, 128 * 7 + 5] {
                for &datalen in &[512, 1024, 65536, 65536 + 512, 3 * 65536, 7 * 65536 + 1536] {
                    let mut pos = blkno * 512;
                    let mut total = 0;
                    for (chunk, cblk, length) in pieces(blkno, datalen, n) {
                        let (mchunk, moff) = model(pos, n as i64, STRIP);
                        assert_eq!(
                            (chunk as i64, cblk * 512),
                            (mchunk, moff),
                            "n {n} blk {blkno} len {datalen}"
                        );
                        assert!(length > 0 && length <= STRIP);
                        // a piece never crosses a strip
                        assert_eq!(model(pos + length - 1, n as i64, STRIP).0, mchunk);
                        pos += length;
                        total += length;
                    }
                    assert_eq!(total, datalen);
                }
            }
        }
    }

    #[test]
    fn the_map_stays_in_its_row_and_is_a_bijection_over_a_stripe() {
        // Property test: for strips of 512 bytes to 64 KB over 2 to 8 chunks, every block of
        // a stripe (one strip per chunk) lands in that stripe's row of its chunk, and no two
        // blocks land on the same chunk block; transfers of any length starting anywhere
        // add up and never cross a strip.
        let mut rng = Rng(0x0005_7121_9e00_0001);
        for _ in 0..200 {
            let bits = 9 + rng.below(8) as u32;
            let n = 2 + rng.below(7) as usize;
            let strip_blocks = 1i64 << (bits - 9);
            let row = rng.below(1000) as i64;
            let first = row * strip_blocks * n as i64;
            let mut seen = std::collections::BTreeSet::new();
            for b in first..first + strip_blocks * n as i64 {
                let p = pieces_of(b, 512, n, bits);
                assert_eq!(p.len(), 1);
                let (chunk, cblk, _) = p[0];
                assert!(chunk < n);
                assert!((row * strip_blocks..(row + 1) * strip_blocks).contains(&cblk));
                assert!(
                    seen.insert((chunk, cblk)),
                    "two blocks on chunk {chunk} {cblk}"
                );
            }
            assert_eq!(seen.len() as i64, strip_blocks * n as i64);

            let blkno = rng.below(1 << 30) as i64;
            let datalen = 512 * (1 + rng.below(4 * (strip_blocks as u64) * n as u64)) as i64;
            let mut pos = blkno * 512;
            let mut total = 0;
            for (chunk, cblk, length) in pieces_of(blkno, datalen, n, bits) {
                let (mchunk, moff) = model(pos, n as i64, 1 << bits);
                assert_eq!((chunk as i64, cblk * 512), (mchunk, moff));
                assert!(length > 0 && length <= 1 << bits);
                pos += length;
                total += length;
            }
            assert_eq!(total, datalen);
        }
    }

    #[test]
    fn an_offset_past_daddr_or_no_chunk_has_no_walk() {
        assert!(Raid0Walk::new(i64::MAX / 512 + 1, 512, STRIP, STRIP_BITS, 2).is_none());
        assert!(Raid0Walk::new(i64::MAX / 512, 1024, STRIP, STRIP_BITS, 2).is_none());
        assert!(Raid0Walk::new(0, 512, STRIP, STRIP_BITS, 0).is_none());
        assert!(Raid0Walk::new(i64::MAX / 512 - 1, 512, STRIP, STRIP_BITS, 2).is_some());
    }

    #[test]
    fn discipline_init_sets_the_words() {
        let k = sr_raid0_discipline_init();
        assert_eq!(k.name, "RAID 0");
        assert_eq!(k.r#type, SR_MD_RAID0);
        assert_eq!(k.capabilities, SR_CAP_SYSTEM_DISK | SR_CAP_AUTO_ASSEMBLE);
        assert_eq!(k.max_wu, SR_RAID0_NOWU);
    }

    #[test]
    fn create_sets_the_strip_size_and_the_ccb_budget() {
        let (sd, _) = disc(sr_raid0_discipline_init(), &[(BIOC_SDONLINE, 1000); 3]);
        let mut ss = status();
        assert_eq!(sd.dis.create(&sd, &mut ss, &mut zeroed(), 3, 1000), Ok(()));
        let m = sd.meta.read();
        let i = m.md.ssdi();
        assert_eq!({ i.ssd_strip_size }, MAXPHYS as u32);
        assert_eq!({ i.ssd_size }, 896 * 3);
        drop(m);
        // (MAXPHYS / strip + 1) * SR_RAID0_NOWU * chunks
        assert_eq!(sd.max_ccb_per_wu(), 2 * SR_RAID0_NOWU * 3);
        assert_eq!(ss.status.bs_msg_count, 0);
    }

    #[test]
    fn create_refuses_fewer_than_two_chunks() {
        let (sd, _) = disc(sr_raid0_discipline_init(), &[(BIOC_SDONLINE, 1000)]);
        let mut ss = status();
        assert_eq!(
            sd.dis.create(&sd, &mut ss, &mut zeroed(), 1, 1000),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "RAID 0 requires two or more chunks");
        assert_eq!({ sd.meta.read().md.ssdi().ssd_size }, 0, "nothing set");
    }

    #[test]
    fn assembly_takes_the_strip_size_from_the_metadata() {
        let (sd, _) = disc(sr_raid0_discipline_init(), &[(BIOC_SDONLINE, 1000); 2]);
        let mut ss = status();
        sd.meta.write().md.ssdi_mut().ssd_strip_size = 32 * 1024;
        assert_eq!(
            sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 2, None),
            Ok(())
        );
        assert_eq!(sd.max_ccb_per_wu(), 3 * SR_RAID0_NOWU * 2);
        // 0 (the C's endless loop), not a multiple of 512, not a power of two
        for bad in [0, 1000, 3 * 512, 512 + 1] {
            sd.meta.write().md.ssdi_mut().ssd_strip_size = bad;
            assert_eq!(
                sd.dis.assemble(&sd, &mut ss, &mut zeroed(), 2, None),
                Err(Errno::EINVAL),
                "strip size {bad}"
            );
            assert_eq!(last_msg(&ss), "RAID 0: invalid strip size");
        }
    }

    #[test]
    fn a_transfer_becomes_one_ccb_per_strip() {
        let (sd, dbl) = disc(sr_raid0_discipline_init(), &[(BIOC_SDONLINE, 1000); 3]);
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), 3, 1000)
            .expect("created");
        ready(&sd);
        // The last block of strip 0 (chunk 0), strips 1 and 2 (chunks 1 and 2), then 1 KB of
        // strip 3 (chunk 0's second row); the chunks' blocks are past the 16 of metadata.
        let data = 0x10_0000;
        let len = 512 + 2 * MAXPHYS + 1024;
        let w = rw_unit(&sd, false, 127, data, len);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Ok(()));
        let started = dbl.take();
        let words: Vec<_> = started.iter().map(Started::words).collect();
        assert_eq!(
            words,
            [
                (0, 16 + 127, 512, data, false),
                (1, 16, STRIP, data + 512, false),
                (2, 16, STRIP, data + 512 + MAXPHYS, false),
                (0, 16 + 128, 1024, data + 512 + 2 * MAXPHYS, false),
            ]
        );
        let mut st = sd.state.lock();
        assert_eq!(st.unit(w).on(), WuQueue::Pend, "started");
        assert_eq!((st.unit(w).blk_start, st.unit(w).blk_end), (127, 127 + 258));
        drop(st);
        park(&sd, w, started);

        // A read of one block of strip 4: chunk 1's second row.
        let w = rw_unit(&sd, true, 4 * 128 + 5, data, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Ok(()));
        let started = dbl.take();
        assert_eq!(started[0].words(), (1, 16 + 128 + 5, 512, data, true));
        park(&sd, w, started);
    }

    #[test]
    fn a_transfer_onto_an_offline_chunk_fails() {
        let (sd, dbl) = disc(
            sr_raid0_discipline_init(),
            &[(BIOC_SDONLINE, 1000), (BIOC_SDOFFLINE, 1000)],
        );
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), 2, 1000)
            .expect("created");
        ready(&sd);
        // The volume is offline: sr_validate_io refuses it.
        let w = rw_unit(&sd, true, 0, 0x4000, 512);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));
        // Online by hand, the transfer's second strip is on the offline chunk: the first
        // ccb stays on the unit for its put to release, nothing starts.
        sd.state.lock().vol_status = sysdefs::dev::biovar::BIOC_SVONLINE;
        let w = rw_unit(&sd, true, 127, 0x4000, 1024);
        assert_eq!(sd.dis.scsi_rw(&sd, w), Err(Errno::EIO));
        let mut st = sd.state.lock();
        assert_eq!(st.unit(w).io_count, 1);
        assert_eq!(st.unit(w).on(), WuQueue::None);
        drop(st);
        assert!(dbl.take().is_empty());
    }
}
/* </TESTS> */

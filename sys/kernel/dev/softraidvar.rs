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
//! through bounded views. The on-disk structures themselves are `sysdefs::dev::softraidvar`'s
//! (decision 54); the work units, ccbs, chunks, disciplines and softc follow with softraid
//! (N7.7f part B).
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

use hal::mem::pod;
use sysdefs::dev::softraidvar::{
    SR_META_SIZE, SR_OLD_META_OPT_SIZE, SR_OPT_BOOT, SR_OPT_CRYPTO, SR_OPT_KEYDISK, SrMetaBoot,
    SrMetaChunk, SrMetaCrypto, SrMetaKeydisk, SrMetaOptHdr, SrMetadata,
};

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
}
/* </TESTS> */

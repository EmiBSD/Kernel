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
 * Copyright (c) 2003-2004 Opsycon AB  (www.opsycon.se / www.opsycon.com)
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */
/*-
 * Copyright (c) 1996, 1997, 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1996, 1997, 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * The following is included because _bus_dma_uiomove is derived from
 * uiomove() in kern_subr.c.
 */

/*
 * Copyright (c) 1982, 1986, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
 *
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This software was developed by the Computer Systems Engineering group
 * at Lawrence Berkeley Laboratory under DARPA contract BG 91-66 and
 * contributed to Berkeley.
 *
 * All advertising materials mentioning features or use of this software
 * must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Lawrence Berkeley Laboratory.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 * 4. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! What every machine's `bus_dma(9)` map has in common: kernel memory, an mbuf chain or runs of
//! physical memory turned into the segments a device is told ([`LoadMap`]). The tag, what a
//! sync does, a bus's translation and what stands above the limit are the machine's
//! (`kernel::dev::arm64::bus_dma`, `kernel::dev::amd64::bus_dma`).
//!
//! Upstream: sys/arch/arm64/arm64/bus_dma.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/bus_dma.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/bus_dma.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/bus_dma.rs@e8249449d905
//!
//! A load goes one chunk of at most a page at a time, and joins a chunk to the segment before it
//! when they follow each other in physical memory, together are within `maxsegsz` and are in the
//! same `boundary` window. Where a sync walks the processor's addresses (a tag that is not
//! coherent, arm64's), they have to follow each other there too.
//!
//! ## Deviations
//! - Memory above the map's limit is refused ([`Refused::High`]), before any of it is in a segment,
//!   and each machine says which of its steps brings the bounce pages: arm64's "bus_dma: bounce",
//!   amd64's N10.6.3.
//! - `_dmamap_load_uio` is not here: the kernel has no user of it (`kernel::dev::bus_dma`'s doc).
//! - A load of nothing answers no segment (row 182), and an empty raw run adds nothing (row 470).
//! - A raw load records no address of the processor's: `kernel::dev::arm64::bus_dma` says what
//!   follows from it.
//!
//! ## Redesign
//! - The two machines' files have the same loads, a line apart; here they are one, written for
//!   arm64's (N7.11c) and moved when amd64's came (N10.4.10). What differs is data of the map: the
//!   limit, and whether a segment's chunks have to follow each other for the processor.
//! - The C's in and out pointers of `_dmamap_load_buffer` are one [`Cursor`] the loads carry across
//!   buffers; its bounce half (`usedp`, `lastbouncep`) comes with the bounce pages.
//! - `_dmamap_load_raw` and `_dmamap_load_buffer` share the cut ([`LoadMap::chunk`]) and the
//!   coalescing ([`LoadMap::add_chunk`]).

use hal::dev::dma::DmaSeg;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArray};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{PAGE_MASK, PAGE_SIZE};
use sysdefs::base::types::Vaddr;

use crate::assert::kpanic;
use crate::dev::bus_dma::MapReq;
use crate::dev::device::M_DEVBUF;
use crate::net::mbuf::Mbuf;
use crate::vm::km;

/// Why a load was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Some of the memory is above the map's limit: it would have to bounce.
    High,
    /// The error `bus_dma(9)` documents.
    Error(Errno),
}

impl From<Errno> for Refused {
    fn from(e: Errno) -> Refused {
        Refused::Error(e)
    }
}

/// `bus_dma_segment_t`'s members only a sync reads: `_ds_vaddr` and the segment's length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncSeg {
    /// `_ds_vaddr`: the CPU's address of the segment's first byte.
    pub va: usize,
    /// `ds_len`.
    pub len: usize,
}

/// The part of `struct bus_dmamap` every machine has: the map's limits, what is loaded, and the
/// processor's side of each segment.
pub struct LoadMap {
    /// `_dm_size`: the largest load.
    size: usize,
    /// `_dm_segcnt`.
    nsegments: usize,
    /// `_dm_maxsegsz`.
    maxsegsz: usize,
    /// `_dm_boundary` (0: none).
    boundary: usize,
    /// The highest physical address the device is given.
    high: u64,
    /// The tag's `BUS_DMA_COHERENT`: buffers coalesce where their frames follow, whatever their
    /// CPU addresses.
    coherent: bool,
    /// The CPU's side of each segment (`dm_segs[i]._ds_vaddr`, `ds_len`), `nsegments` long,
    /// written at every buffer load; a raw load writes none.
    sync: MArray<SyncSeg>,
    /// `dm_nsegs`.
    nsegs: usize,
    /// `dm_mapsize`.
    mapsize: usize,
    /// The map holds a raw load ([`crate::dev::bus_dma::DmaMap::load_raw`]: no CPU address).
    raw: bool,
}

/// A load's position across its buffers: `_dmamap_load_buffer`'s `*segp`, `*lastaddrp` and
/// `first`.
struct Cursor {
    /// The segment being filled.
    seg: usize,
    /// The physical address after the last chunk.
    lastaddr: u64,
    /// No chunk loaded yet.
    first: bool,
}

impl Cursor {
    /// A load's start.
    const fn new() -> Cursor {
        Cursor {
            seg: 0,
            lastaddr: 0,
            first: true,
        }
    }

    /// The segments loaded: none when no chunk was (row 182), else up to the one being
    /// filled.
    fn count(&self) -> usize {
        if self.first { 0 } else { self.seg + 1 }
    }
}

impl LoadMap {
    /// `_dmamap_create`'s record, the C's one `malloc(mapsize, M_DEVBUF, ..)` of the map and its
    /// `dm_segs` (every map charges `devbuf` one block, whatever the tag and whoever loads it),
    /// for a device that is given no address above `high`; `ENOMEM` without memory under `nowait`.
    pub fn new(req: &MapReq, high: u64, coherent: bool) -> Result<LoadMap, Errno> {
        let flags = if req.nowait { M_NOWAIT } else { M_WAITOK };
        let sync = MArray::new(M_DEVBUF, flags, req.nsegments, |_| SyncSeg::default())
            .ok_or(Errno::ENOMEM)?;
        Ok(LoadMap {
            size: req.size,
            nsegments: req.nsegments,
            maxsegsz: req.maxsegsz,
            boundary: req.boundary,
            high,
            coherent,
            sync,
            nsegs: 0,
            mapsize: 0,
            raw: false,
        })
    }

    /// The tag's `BUS_DMA_COHERENT`.
    pub fn is_coherent(&self) -> bool {
        self.coherent
    }

    /// The map holds a raw load.
    pub fn is_raw(&self) -> bool {
        self.raw
    }

    /// The CPU's side of the segments loaded, for a sync; stale after a raw load.
    pub fn sync_segs(&self) -> &[SyncSeg] {
        &self.sync[..self.nsegs]
    }

    /// "Make sure that on error condition we return no valid mappings": the map emptied at
    /// the start of every load, and by `_dmamap_unload`.
    pub fn empty(&mut self) {
        self.nsegs = 0;
        self.mapsize = 0;
        self.raw = false;
    }

    /// The chunk that starts `pgoff` bytes into a page at frame address `pa`: to the end of
    /// the page and at most `left`, then clipped at the map's boundary ("make sure we don't
    /// cross any boundaries").
    fn chunk(&self, pgoff: usize, pa: u64, left: usize) -> usize {
        let sgsize = (PAGE_SIZE - pgoff).min(left);
        let boundary = self.boundary as u64;
        if boundary == 0 {
            return sgsize;
        }
        let room = (pa.wrapping_add(boundary) & !(boundary - 1)).wrapping_sub(pa);
        if (sgsize as u64) > room {
            room as usize
        } else {
            sgsize
        }
    }

    /// `dmamap_add_chunk` (LZ's helper of both loads): `sgsize` bytes at frame `pa` into the
    /// segments from `c`'s position, coalesced with the segment being filled when they follow
    /// it in memory, fit in `maxsegsz` and its boundary window, and `contiguous` (the CPU's
    /// side follows too, or the tag is coherent); else a new segment, with `va` recorded for
    /// the sync when there is one. `false` when a new segment was needed and none is left.
    fn add_chunk(
        &mut self,
        segs: &mut [DmaSeg],
        c: &mut Cursor,
        pa: u64,
        sgsize: usize,
        va: Option<usize>,
        contiguous: bool,
    ) -> bool {
        let n = c.seg;
        let bmask = !(self.boundary as u64).wrapping_sub(1);
        let coalesce = !c.first
            && contiguous
            && pa == c.lastaddr
            && segs[n].len + sgsize <= self.maxsegsz
            && (self.boundary == 0 || segs[n].addr & bmask == pa & bmask);
        if coalesce {
            segs[n].len += sgsize;
            if va.is_some() {
                self.sync[n].len += sgsize;
            }
        } else {
            let next = if c.first { n } else { n + 1 };
            if next >= self.nsegments.min(segs.len()) {
                return false;
            }
            segs[next] = DmaSeg {
                addr: pa,
                len: sgsize,
            };
            if let Some(va) = va {
                self.sync[next] = SyncSeg { va, len: sgsize };
            }
            c.seg = next;
            c.first = false;
        }
        c.lastaddr = pa.wrapping_add(sgsize as u64);
        true
    }

    /// `_dmamap_load_buffer`: `len` bytes of kernel memory at `va` added to the segments
    /// `segs` from `c`'s position; `EFBIG` when they do not fit in the map's segments.
    fn load_buffer(
        &mut self,
        va: usize,
        len: usize,
        c: &mut Cursor,
        segs: &mut [DmaSeg],
    ) -> Result<(), Refused> {
        let mut vaddr = va;
        let mut left = len;
        while left > 0 {
            // Get the physical address for this chunk.
            let Some(pa) = frame(vaddr) else {
                kpanic(format_args!(
                    "_dmapmap_load_buffer: pmap_extract(pmap_kernel, {vaddr:#x}) failed!"
                ));
            };
            if pa > self.high {
                return Err(Refused::High);
            }
            let sgsize = self.chunk(vaddr & PAGE_MASK, pa, left);
            // On a tag that is not coherent the sync walks the CPU's addresses: a chunk joins
            // a segment only where they follow too (`_ds_vaddr + ds_len == vaddr`).
            let contiguous =
                c.first || self.coherent || self.sync[c.seg].va + self.sync[c.seg].len == vaddr;
            if !self.add_chunk(segs, c, pa, sgsize, Some(vaddr), contiguous) {
                break;
            }
            vaddr += sgsize;
            left -= sgsize;
        }
        // Did we fit?
        if left != 0 {
            return Err(Errno::EFBIG.into());
        }
        Ok(())
    }

    /// The end of a load that fitted: `dm_nsegs` and `dm_mapsize` set. The count is the answer.
    fn finish(&mut self, n: usize, mapsize: usize) -> usize {
        self.nsegs = n;
        self.mapsize = if n == 0 { 0 } else { mapsize };
        n
    }

    /// `_dmamap_load_mbuf`'s body: the chain's non-empty buffers, in order.
    pub fn load_chain(&mut self, m: &Mbuf, segs: &mut [DmaSeg]) -> Result<usize, Refused> {
        self.empty();
        let len = usize::try_from(m.m_pkthdr().len.get()).unwrap_or(usize::MAX);
        if len > self.size {
            return Err(Errno::EINVAL.into());
        }
        let mut c = Cursor::new();
        let mut cur = Some(m);
        while let Some(b) = cur {
            let data = b.data();
            if !data.is_empty() {
                self.load_buffer(data.as_ptr().addr(), data.len(), &mut c, segs)?;
            }
            cur = b.m_next().get();
        }
        Ok(self.finish(c.count(), len))
    }

    /// `_dmamap_load`'s body: `len` bytes of kernel memory at `addr`.
    pub fn load_kva(
        &mut self,
        addr: usize,
        len: usize,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Refused> {
        self.empty();
        if len > self.size {
            return Err(Errno::EINVAL.into());
        }
        let mut c = Cursor::new();
        self.load_buffer(addr, len, &mut c, segs)?;
        Ok(self.finish(c.count(), len))
    }

    /// `_dmamap_load_raw` without `_ds_vaddr` (the trait's contract): the first `size` bytes
    /// of the physical runs `raw`, cut at pages and the boundary; `EINVAL` for more runs than
    /// segments, more bytes than the map, or out of segments.
    pub fn load_runs(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Refused> {
        self.empty();
        if raw.len() > self.nsegments || size > self.size {
            return Err(Errno::EINVAL.into());
        }
        let coherent = self.coherent;
        let mut left = size;
        let mut c = Cursor::new();
        for run in raw {
            if left == 0 {
                break;
            }
            let mut paddr = run.addr;
            let mut plen = run.len.min(left);
            // An empty run adds nothing (row 470).
            if plen == 0 {
                continue;
            }
            // A run that wraps ends above every limit.
            let end = paddr.checked_add(plen as u64 - 1);
            if end.is_none_or(|end| end > self.high) {
                return Err(Refused::High);
            }
            // The C's `_ds_vaddr` of a run is the caller's (0 here), so a segment started in
            // this run is the only one its chunks are virtually contiguous with.
            let mut in_run = false;
            while plen > 0 {
                let sgsize = self.chunk(paddr as usize & PAGE_MASK, paddr, plen);
                if !self.add_chunk(segs, &mut c, paddr, sgsize, None, coherent || in_run) {
                    return Err(Errno::EINVAL.into());
                }
                in_run = true;
                paddr = paddr.wrapping_add(sgsize as u64);
                plen -= sgsize;
                left -= sgsize;
            }
        }
        let n = self.finish(c.count(), size);
        self.raw = true;
        Ok(n)
    }
}

/// `pmap_extract(pmap_kernel(), va)`: the frame a load's chunk starts in.
fn frame(va: usize) -> Option<u64> {
    #[cfg(test)]
    if let Some(f) = FRAME.with(core::cell::Cell::get) {
        return f(va);
    }
    km::kernel_frame(Vaddr::new(va)).map(|pa| pa.as_usize() as u64)
}

#[cfg(test)]
std::thread_local! {
    /// A test's `pmap_extract` (none: the kernel pmap's): non-contiguous frames on the host,
    /// whose direct map answers every address as its own frame.
    pub(crate) static FRAME: core::cell::Cell<Option<fn(usize) -> Option<u64>>> =
        const { core::cell::Cell::new(None) };
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The arithmetic of a load, which every machine's map has: `_dmamap_load_buffer`'s rules over
    // frames a test chooses (`FRAME`), the chain, the raw load's cuts, and what is refused: memory
    // above the limit, a run that wraps.

    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::net::mbuf::tests::setup;
    use crate::net::mbuf::{MChainBuilder, m_clget_hdr, m_get};
    use crate::testutil;
    use sysdefs::net::mbuf::{M_DONTWAIT, MCLBYTES, MT_DATA};

    /// The virtual pages the tests load (never dereferenced: a load reads addresses only).
    const VA: usize = 0x10_0000;
    const P: usize = PAGE_SIZE;

    /// The test's `pmap_extract`: pages 0 and 1 contiguous at 0x8000_0000, page 2 and 3 at
    /// 0x9000_0000, page 8 right after page 1's frame (contiguous in memory, not in address).
    fn frames(va: usize) -> Option<u64> {
        let off = (va & PAGE_MASK) as u64;
        let page = match (va.wrapping_sub(VA)) / P {
            0 => 0x8000_0000,
            1 => 0x8000_1000,
            2 => 0x9000_0000,
            3 => 0x9000_1000,
            8 => 0x8000_2000,
            _ => return None,
        };
        Some(page + off)
    }

    fn req(size: usize, nsegments: usize, maxsegsz: usize, boundary: usize) -> MapReq {
        MapReq {
            size,
            nsegments,
            maxsegsz,
            boundary,
            nowait: true,
            ..MapReq::default()
        }
    }

    /// A map of a tag (coherent or not) whose device is given every address.
    fn map(coherent: bool, r: &MapReq) -> LoadMap {
        testutil::install();
        LoadMap::new(r, u64::MAX, coherent).unwrap_or_else(|e| std::panic!("create: {e:?}"))
    }

    fn seg(addr: u64, len: usize) -> DmaSeg {
        DmaSeg { addr, len }
    }

    /// A chain given back to its pools, mbuf by mbuf.
    fn free(m: crate::net::mbuf::MbufBox) {
        let mut next = Some(m);
        while let Some(m) = next {
            next = crate::net::mbuf::m_freem(m);
        }
    }

    #[test]
    fn a_buffer_load_follows_the_cs_rules() {
        FRAME.with(|f| f.set(Some(frames)));
        let big = 1 << 20;
        // (offset, length, maxsegsz, boundary, nsegments) -> segments or the error.
        type Want = Result<Vec<DmaSeg>, Refused>;
        let cases: [(usize, usize, usize, usize, usize, Want); 10] = [
            // One page.
            (0, P, big, 0, 4, Ok(std::vec![seg(0x8000_0000, P)])),
            // Two contiguous pages coalesce.
            (0, 2 * P, big, 0, 4, Ok(std::vec![seg(0x8000_0000, 2 * P)])),
            // ... but not past maxsegsz.
            (
                0,
                2 * P,
                P,
                0,
                4,
                Ok(std::vec![seg(0x8000_0000, P), seg(0x8000_1000, P)]),
            ),
            // ... nor across a boundary.
            (
                0,
                2 * P,
                big,
                P,
                4,
                Ok(std::vec![seg(0x8000_0000, P), seg(0x8000_1000, P)]),
            ),
            // A chunk is clipped at the boundary inside a page.
            (
                0x800,
                P,
                big,
                0x1000,
                4,
                Ok(std::vec![seg(0x8000_0800, 0x800), seg(0x8000_1000, 0x800)]),
            ),
            // A boundary smaller than a page clips inside it, and the chunks on either side
            // of each boundary line never coalesce (the C's `bmask` test).
            (
                0x200,
                0x800,
                big,
                0x400,
                4,
                Ok(std::vec![
                    seg(0x8000_0200, 0x200),
                    seg(0x8000_0400, 0x400),
                    seg(0x8000_0800, 0x200)
                ]),
            ),
            // From offset 100: pages 0 and 1 in one segment, page 2's frame in another.
            (
                100,
                2 * P,
                big,
                0,
                4,
                Ok(std::vec![
                    seg(0x8000_0064, 2 * P - 100),
                    seg(0x9000_0000, 100)
                ]),
            ),
            // Out of segments: EFBIG.
            (100, 2 * P, P, 0, 2, Err(Refused::Error(Errno::EFBIG))),
            // Past the map's size: EINVAL.
            (0, 4 * P + 1, big, 0, 8, Err(Refused::Error(Errno::EINVAL))),
            // Nothing: no segment (row 182).
            (0, 0, big, 0, 4, Ok(Vec::new())),
        ];
        for coherent in [false, true] {
            for (i, (off, len, maxsegsz, boundary, nsegs, want)) in cases.iter().enumerate() {
                let mut m = map(coherent, &req(4 * P, *nsegs, *maxsegsz, *boundary));
                let mut segs = [DmaSeg::default(); 8];
                let got = m
                    .load_kva(VA + off, *len, &mut segs)
                    .map(|n| segs[..n].to_vec());
                assert_eq!(&got, want, "case {i}, coherent {coherent}");
                match want {
                    Ok(v) => {
                        assert_eq!(m.nsegs, v.len(), "case {i}");
                        assert_eq!(m.mapsize, if v.is_empty() { 0 } else { *len });
                    }
                    Err(_) => assert_eq!((m.nsegs, m.mapsize), (0, 0), "case {i}: emptied"),
                }
            }
        }
    }

    #[test]
    fn buffers_contiguous_in_memory_only_coalesce_on_a_coherent_tag() {
        // Page 1 then page 8: one run of frames, two runs of addresses. A sync walks the
        // CPU's addresses, so a tag that is not coherent keeps them apart (`_ds_vaddr`).
        FRAME.with(|f| f.set(Some(frames)));
        for (coherent, want) in [(true, 1), (false, 2)] {
            let mut m = map(coherent, &req(4 * P, 4, 1 << 20, 0));
            let mut segs = [DmaSeg::default(); 4];
            let mut c = Cursor::new();
            assert_eq!(m.load_buffer(VA + P, P, &mut c, &mut segs), Ok(()));
            assert_eq!(m.load_buffer(VA + 8 * P, P, &mut c, &mut segs), Ok(()));
            assert_eq!(c.count(), want, "coherent {coherent}");
            assert_eq!(segs[0].addr, 0x8000_1000);
        }
    }

    #[test]
    fn a_chain_loads_its_non_empty_buffers() {
        // The host's frames are its addresses: a cluster's bytes are one run.
        let _g = setup();
        FRAME.with(|f| f.set(None));
        let m = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).unwrap_or_else(|| std::panic!("mbuf"));
        m.m_len().set(1000);
        m.m_pkthdr().len.set(1010);
        let empty = m_get(M_DONTWAIT, MT_DATA).unwrap_or_else(|| std::panic!("mbuf"));
        empty.m_len().set(0);
        let tail = m_get(M_DONTWAIT, MT_DATA).unwrap_or_else(|| std::panic!("mbuf"));
        tail.m_len().set(10);
        let (head_at, tail_at) = (m.data().as_ptr().addr(), tail.data().as_ptr().addr());
        let mut chain = MChainBuilder::new();
        chain.push(m);
        chain.push(empty);
        chain.push(tail);
        let m = chain.into_head().unwrap_or_else(|| std::panic!("no chain"));
        let mut map = map(false, &req(MCLBYTES, 4, MCLBYTES, 0));
        let mut segs = [DmaSeg::default(); 4];
        let n = map
            .load_chain(&m, &mut segs)
            .unwrap_or_else(|e| std::panic!("load: {e:?}"));
        let total: usize = segs[..n].iter().map(|s| s.len).sum();
        assert_eq!(total, 1010);
        assert_eq!(segs[0].addr, head_at as u64);
        assert_eq!(
            segs[n - 1].addr + segs[n - 1].len as u64,
            (tail_at + 10) as u64
        );
        assert_eq!(map.mapsize, 1010);
        // Longer than the map: EINVAL, the map empty.
        let mut small = self::map(false, &req(1000, 4, MCLBYTES, 0));
        assert_eq!(
            small.load_chain(&m, &mut segs),
            Err(Refused::Error(Errno::EINVAL))
        );
        assert_eq!(small.nsegs, 0);
        free(m);
    }

    #[test]
    fn the_raw_load_refuses_and_cuts_as_the_c() {
        testutil::install();
        let r = req(8 * P, 2, 1 << 20, 0);
        let mut segs = [DmaSeg::default(); 4];
        // More runs than segments, more bytes than the map: EINVAL.
        let mut m = map(false, &r);
        let three = [seg(0x1000, 1), seg(0x3000, 1), seg(0x5000, 1)];
        assert_eq!(
            m.load_runs(&three, 3, &mut segs),
            Err(Refused::Error(Errno::EINVAL))
        );
        assert_eq!(
            m.load_runs(&[seg(0x1000, 9 * P)], 9 * P, &mut segs),
            Err(Refused::Error(Errno::EINVAL))
        );
        // Out of segments: EINVAL (the C's), the map empty and not raw.
        let split = [seg(0x1000, 3 * P)];
        let mut m1 = map(false, &req(8 * P, 1, P, 0));
        assert_eq!(
            m1.load_runs(&split, 3 * P, &mut segs),
            Err(Refused::Error(Errno::EINVAL))
        );
        assert_eq!((m1.nsegs, m1.raw), (0, false));
        // An empty run at address 0 adds nothing (row 470); `size` bounds the last run.
        let n = m
            .load_runs(&[seg(0, 0), seg(0x4000_0800, 2 * P)], P, &mut segs)
            .unwrap_or_else(|e| std::panic!("raw: {e:?}"));
        assert_eq!(&segs[..n], &[seg(0x4000_0800, P)]);
        assert!(m.raw);
        // Two contiguous runs: one segment on a coherent tag, two on the other.
        let runs = [seg(0x4000_0000, P), seg(0x4000_1000, P)];
        let mut c = map(true, &r);
        assert_eq!(c.load_runs(&runs, 2 * P, &mut segs), Ok(1));
        assert_eq!(segs[0], seg(0x4000_0000, 2 * P));
        assert_eq!(m.load_runs(&runs, 2 * P, &mut segs), Ok(2));
        // An unload ends the raw load.
        m.empty();
        assert_eq!((m.nsegs, m.mapsize, m.raw), (0, 0, false));
    }

    #[test]
    fn no_segment_crosses_four_gigabytes_when_the_boundary_is_there() {
        // A device whose registers are the low 32 bits of an address beside one word for the
        // high ones: its maps say so with a boundary.
        testutil::install();
        const G4: usize = 1 << 32;
        let mut segs = [DmaSeg::default(); 4];
        let mut m = map(true, &req(8 * P, 4, 8 * P, G4));
        let run = [seg(G4 as u64 - 2 * P as u64, 4 * P)];
        assert_eq!(m.load_runs(&run, 4 * P, &mut segs), Ok(2));
        assert_eq!(
            &segs[..2],
            &[seg(G4 as u64 - 2 * P as u64, 2 * P), seg(G4 as u64, 2 * P)]
        );
        // The same two halves as two buffers.
        FRAME.with(|f| {
            f.set(Some(|va| {
                Some((1u64 << 32) - PAGE_SIZE as u64 + (va - VA) as u64)
            }))
        });
        assert_eq!(m.load_kva(VA + 100, 2 * P - 100, &mut segs), Ok(2));
        assert_eq!(
            &segs[..2],
            &[seg(G4 as u64 - P as u64 + 100, P - 100), seg(G4 as u64, P)]
        );
        FRAME.with(|f| f.set(None));
    }

    #[test]
    fn memory_above_the_limit_is_in_no_segment() {
        testutil::install();
        FRAME.with(|f| f.set(Some(frames)));
        let mut segs = [DmaSeg::default(); 4];
        let limited = |high| {
            LoadMap::new(&req(4 * P, 4, 1 << 20, 0), high, true)
                .unwrap_or_else(|e| std::panic!("create: {e:?}"))
        };
        let mut m = limited(0x8000_0fff);
        assert_eq!(m.load_kva(VA, P, &mut segs), Ok(1));
        assert_eq!(m.load_kva(VA, 2 * P, &mut segs), Err(Refused::High));
        assert_eq!((m.nsegs, m.mapsize), (0, 0), "emptied");
        // A run whose first page is below the limit and its last above: refused whole.
        segs = [DmaSeg::default(); 4];
        let run = [seg(0x8000_0800, P)];
        assert_eq!(m.load_runs(&run, P, &mut segs), Err(Refused::High));
        assert_eq!(segs, [DmaSeg::default(); 4]);
        // To the last byte below it, whole.
        assert_eq!(m.load_runs(&[seg(0x8000_0000, P)], P, &mut segs), Ok(1));
        // A run that wraps ends above every limit, that of a device that reaches everything too.
        let wraps = [seg(u64::MAX - 0xfff, 2 * P)];
        assert_eq!(m.load_runs(&wraps, 2 * P, &mut segs), Err(Refused::High));
        let mut all = limited(u64::MAX);
        assert_eq!(all.load_runs(&wraps, 2 * P, &mut segs), Err(Refused::High));
        FRAME.with(|f| f.set(None));
    }
}
/* </TESTS> */

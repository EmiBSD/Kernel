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
/* </LICENSES> */

/* <CODE> */
//! arm64's `bus_dma(9)` map half in the kernel: the tag every device-tree node's `fa_dmat`
//! starts from (`mainbus_dma_tag`, and simplebus's copy of it for a bus with `dma-ranges`),
//! its maps (`_dmamap_create` .. `_dmamap_sync`, `_dmamap_load_buffer`) and
//! `bus_dma_init`.
//!
//! Upstream: sys/arch/arm64/arm64/bus_dma.c @ 3ce1f3f79392
//! LZ: sys/arch/arm64/arm64/bus_dma.rs@e8249449d905
//!
//! A map turns kernel memory (a linear range, an mbuf chain) or runs of physical memory into
//! the segments a device is told, one chunk of at most a page at a time, coalescing a chunk
//! with the segment before it when they are physically contiguous, within `maxsegsz` and the
//! same `boundary` window, and, on a tag that is not coherent, virtually contiguous as well
//! (its sync walks the CPU's addresses). arm64's caches are not coherent with DMA unless the
//! tag says so (`BUS_DMA_COHERENT`, a `dma-coherent` node), so a sync of such a tag's map
//! cleans and invalidates the data cache over the loaded range; a coherent tag's sync is a
//! barrier alone. The memory half (`_dmamem_*`) is `kernel::vm::km`'s `bus_dma_memory`.
//!
//! ## Deviations
//! - The bounce pages are not ported (F2 of N7.11c, the user's decision of 2026-12-19): no
//!   machine this kernel boots has memory above `dma_constraint` (arm64's device-tree value
//!   is not read yet), so a load that meets such a page answers `unported!("bus_dma:
//!   bounce")` (`ENOSYS`) where the C tests for one (`bus_dma.c:441`, `:831`), and
//!   `bus_dma_init` reports the gap once if the machine has such pages. Due with
//!   `openbsd,dma-constraint`, at N10 at the latest (amd64's bounce is live).
//! - The `NKSTAT` statistics (the `mainbus0` "dma" kstat) need `kstat(4)` (not ported):
//!   reported once by `bus_dma_init`, as LZ's.
//! - `_dmamap_load_uio` and `_dmamem_mmap` are not here: the kernel has no user of either
//!   yet (they come with their first users, as `kernel::dev::bus_dma`'s doc says).
//! - A load of nothing (zero bytes, a chain of empty mbufs, empty runs) answers no segment,
//!   where the C answers one with a stale address and length (row 182); an empty raw run is
//!   skipped (row 470: LZ's `paddr + plen - 1` overflowed on one at address 0).
//! - A raw load records no CPU address (the C keeps the caller's `_ds_vaddr`, 0 unless
//!   `_dmamem_map` set it, and a sync then runs cache operations at 0 plus the offset, row
//!   465): a raw map's sync is the barrier alone (`kernel::dev::bus_dma`'s trait contract).
//! - On a tag that is not coherent, a raw load's chunks coalesce within one run and never
//!   across runs, where the C joins two runs when `_dmamem_map` had set the segments'
//!   `_ds_vaddr` and the second run's mapping follows the first's (`bus_dma.c:725` sets it,
//!   `:492` tests it): a raw run carries no CPU address here, so the map may hold more
//!   segments than the C's for the same runs (a gap of the raw path, not a bug; no caller
//!   loads such runs today).
//! - `POSTREAD` (with or without `POSTWRITE`) writes back and invalidates (`dc civac`) where
//!   the C invalidates (`dc ivac`): the C's own premise is that the lines are clean, where the
//!   two are the same; on a line the range shares with a neighbour that a CPU store dirtied,
//!   the C's discards that store (row 463, F1 of N7.11c).
//! - On a bus with `dma-ranges`, every segment is translated through the whole chain of
//!   buses, each from its first entry (row 464: simplebus's `rlen` is carried from one
//!   segment to the next, so after a segment that matched entry k later ones search fewer),
//!   once, after the load: the coalescing and boundary tests compare CPU addresses with CPU
//!   addresses (row 466: the C compares a translated `ds_addr` with an untranslated one from
//!   the second buffer on).
//! - On a bus with `dma-ranges`, a memory request's `range` bounds the physical frames, while
//!   `hal::dev::dma::DmaBuf::alloc` checks it against the translated address (as LZ's path
//!   did; no machine this kernel boots has such a bus).
//! - A `dma-coherent` copy of a tag is made once per tag (statics for mainbus's), where the C
//!   `malloc`s one per node offered and never frees it (row 467).
//!
//! ## Redesign
//! - LZ's tag was the C's `struct machine_bus_dma_tag`, a table of 15 functions each bus
//!   copied and patched (simplebus replaced `_dmamap_load_buffer` and `_dmamap_load_raw`,
//!   reaching itself through `_cookie`), behind `bsd`'s legacy `unsafe fn`s and the
//!   `DmaTag`/`DmaMap`/`DmaMemory` bridges (`dev/bus_dma_native.rs`). Here one type,
//!   [`BusDmaTag`], serves mainbus and every simplebus: the bus's translation is data (the
//!   `FdtBus` it holds) the generic load applies to each segment after the load, rather than
//!   a table per bus level whose entries call each other.
//! - The map's private per-segment members the device never sees (`_ds_vaddr`, the length
//!   the sync walks) are an array the map owns ([`SyncSeg`], `M_DEVBUF`), made at every
//!   create, whatever the tag: it is the C's one `malloc(mapsize, M_DEVBUF, ..)` of the map
//!   (F4: `vmstat -m` counts one `devbuf` allocation per map, as the C, whoever loads it). A
//!   coherent tag's sync never reads it. The segments the device is told are written straight into the
//!   caller's array ([`crate::dev::bus_dma::MbufMap`]'s, [`crate::dev::bus_dma::XsMap`]'s), so
//!   LZ's copy out of the tag's map is gone.
//! - The C's in/out pointers of `_dmamap_load_buffer` (`segp`, `lastaddrp`, `first`, and the
//!   bounce's `usedp`, `lastbouncep`) are one [`Cursor`] the loads carry across buffers.
//!   LZ's `dmamap_add_chunk`, the coalescing both loads share, is [`BusDmaMap::add_chunk`],
//!   beside the page and boundary cut [`BusDmaMap::chunk`] it also shared.
//! - `POSTREAD`'s barrier runs once before the walk rather than once per segment: the walk
//!   makes no access the barrier orders, so one orders the same.

use alloc::boxed::Box;

use hal::dev::dma::{DmaBlock, DmaMemory, DmaReq, DmaSeg, DmaSync};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArray, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::{PAGE_MASK, PAGE_SIZE};
use sysdefs::base::types::{Paddr, Vaddr};

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::dev::arm64::fdt::FdtBusRef;
use crate::dev::bus_dma::{Dir, DmaMap, DmaRef, DmaTag, MapReq, Owner};
use crate::dev::device::M_DEVBUF;
use crate::net::mbuf::Mbuf;
use crate::vm::km;
use crate::vm::types::UvmConstraintRange;

/// `struct machine_bus_dma_tag`'s values for a device-tree node: mainbus's tag, or the copy a
/// simplebus with `dma-ranges` makes (`simplebus.c:110-113`'s `sc_dma`), with or without
/// `BUS_DMA_COHERENT`. Made once and never freed, as every `DmaRef`.
pub struct BusDmaTag {
    /// `_flags & BUS_DMA_COHERENT`: the devices snoop the CPU's caches.
    coherent: bool,
    /// simplebus's `_cookie`: the bus whose `dma-ranges` (with its enclosing buses') a segment
    /// is translated through; `None` for mainbus's, which translates nothing.
    bus: Option<FdtBusRef>,
    /// The `BUS_DMA_COHERENT` copy of a translating tag, made once ([`DmaTag::coherent`]).
    twin: OnceStatic<&'static BusDmaTag>,
}

impl BusDmaTag {
    /// A tag of mainbus's (no translation).
    const fn root(coherent: bool) -> BusDmaTag {
        BusDmaTag {
            coherent,
            bus: None,
            twin: OnceStatic::new(),
        }
    }

    /// simplebus's `sc_dma` for `bus`, a bus whose chain has `dma-ranges`: the tag its
    /// children load through, made once by the bus and leaked (`M_DEVBUF`).
    pub fn translating(bus: FdtBusRef, coherent: bool) -> &'static BusDmaTag {
        let tag = BusDmaTag {
            coherent,
            bus: Some(bus),
            twin: OnceStatic::new(),
        };
        match MBox::new(M_DEVBUF, M_WAITOK, tag) {
            Some(b) => MBox::leak(b),
            None => kpanic(format_args!("bus_dma: out of memory for a tag")),
        }
    }

    /// mainbus's tag (`mainbus_dma_tag`), or its `BUS_DMA_COHERENT` copy.
    pub fn mainbus(coherent: bool) -> &'static BusDmaTag {
        if coherent {
            &MAINBUS_DMA_TAG_COHERENT
        } else {
            &MAINBUS_DMA_TAG
        }
    }

    /// `_flags & BUS_DMA_COHERENT` (the tests' view of the tag).
    #[cfg(test)]
    fn is_coherent(&self) -> bool {
        self.coherent
    }

    /// `_dmamap_create` without the bounce pages (F2): the map with its per-segment record,
    /// the C's one `malloc(mapsize, M_DEVBUF, ..)` of the map and its `dm_segs` (F4: every
    /// map charges `devbuf` one block, whatever the tag and whoever loads it); `ENOMEM`
    /// without memory under `nowait`.
    fn new_map(&self, req: &MapReq) -> Result<BusDmaMap, Errno> {
        let flags = if req.nowait { M_NOWAIT } else { M_WAITOK };
        let sync = MArray::new(M_DEVBUF, flags, req.nsegments, |_| SyncSeg::default())
            .ok_or(Errno::ENOMEM)?;
        // `map->_dm_flags &= ~BUS_DMA_64BIT; /* XXX */`: arm64 never reads `req.dma64`.
        Ok(BusDmaMap {
            size: req.size,
            nsegments: req.nsegments,
            maxsegsz: req.maxsegsz,
            boundary: req.boundary,
            bus: self.bus.clone(),
            high: crate::vm::init::machine()
                .dma_constraint
                .ucr_high
                .as_usize() as u64,
            coherent: self.coherent,
            sync,
            nsegs: 0,
            mapsize: 0,
            raw: false,
        })
    }
}

/// `bus_dma_segment_t`'s members only a sync reads: `_ds_vaddr` and the segment's length.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SyncSeg {
    /// `_ds_vaddr`: the CPU's address of the segment's first byte.
    va: usize,
    /// `ds_len`.
    len: usize,
}

/// `struct bus_dmamap` of a [`BusDmaTag`]: the map's limits, what is loaded, and the CPU's
/// side of each segment, which a sync on a tag that is not coherent walks. Its drop is
/// `_dmamap_destroy`.
struct BusDmaMap {
    /// `_dm_size`: the largest load.
    size: usize,
    /// `_dm_segcnt`.
    nsegments: usize,
    /// `_dm_maxsegsz`.
    maxsegsz: usize,
    /// `_dm_boundary` (0: none).
    boundary: usize,
    /// The tag's translation (`_cookie`'s bus), `None` for mainbus's.
    bus: Option<FdtBusRef>,
    /// `dma_constraint.ucr_high` at the create: a frame above it would bounce.
    high: u64,
    /// The tag's `BUS_DMA_COHERENT`: a sync is the barrier alone, and buffers coalesce where
    /// their frames follow, whatever their CPU addresses.
    coherent: bool,
    /// The CPU's side of each segment (`dm_segs[i]._ds_vaddr`, `ds_len`), `nsegments` long,
    /// written at every buffer load as the C's; a raw load writes none (`_ds_vaddr` is the
    /// caller's, 0 here).
    sync: MArray<SyncSeg>,
    /// `dm_nsegs`.
    nsegs: usize,
    /// `dm_mapsize`.
    mapsize: usize,
    /// The map holds a raw load ([`DmaMap::load_raw`]: no CPU address).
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

/// `bus_dmamap_sync`'s cache operation for one set of operations (`_dmamap_sync_segment`'s
/// switch, decided once per sync).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheOp {
    /// `PREREAD`, `PREREAD | PREWRITE`: `cpu_dcache_wbinv_range`.
    WbInv,
    /// `PREWRITE`: `cpu_dcache_wb_range`.
    Wb,
    /// `POSTREAD`, `POSTREAD | POSTWRITE`: `membar_sync` then (row 463)
    /// `cpu_dcache_wbinv_range`.
    PostRead,
}

impl CacheOp {
    /// The operation for `ops`, `None` for every other combination (`POSTWRITE` alone, ..),
    /// which the C's switch does nothing for.
    fn of(ops: DmaSync) -> Option<CacheOp> {
        if ops == DmaSync::PREREAD || ops == DmaSync::PREREAD | DmaSync::PREWRITE {
            Some(CacheOp::WbInv)
        } else if ops == DmaSync::PREWRITE {
            Some(CacheOp::Wb)
        } else if ops == DmaSync::POSTREAD || ops == DmaSync::POSTREAD | DmaSync::POSTWRITE {
            Some(CacheOp::PostRead)
        } else {
            None
        }
    }
}

impl BusDmaMap {
    /// "Make sure that on error condition we return no valid mappings": the map emptied at
    /// the start of every load, and by `_dmamap_unload`.
    fn empty(&mut self) {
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
    ) -> Result<(), Errno> {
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
                return Err(unported!("bus_dma: bounce"));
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
            return Err(Errno::EFBIG);
        }
        Ok(())
    }

    /// The end of a load that fitted: `dm_nsegs` and `dm_mapsize` set, then each segment's
    /// CPU address made the device's through the bus's `dma-ranges` (rows 464, 466). The
    /// count is the answer.
    fn finish(&mut self, n: usize, mapsize: usize, segs: &mut [DmaSeg]) -> usize {
        if let Some(bus) = &self.bus {
            for s in &mut segs[..n] {
                s.addr = bus.dma_addr(s.addr, s.len as u64);
            }
        }
        self.nsegs = n;
        self.mapsize = if n == 0 { 0 } else { mapsize };
        n
    }

    /// `_dmamap_load_mbuf`'s body: the chain's non-empty buffers, in order.
    fn load_chain(&mut self, m: &Mbuf, segs: &mut [DmaSeg]) -> Result<usize, Errno> {
        self.empty();
        let len = usize::try_from(m.m_pkthdr().len.get()).unwrap_or(usize::MAX);
        if len > self.size {
            return Err(Errno::EINVAL);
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
        Ok(self.finish(c.count(), len, segs))
    }

    /// `_dmamap_load`'s body: `len` bytes of kernel memory at `addr`.
    fn load_kva(&mut self, addr: usize, len: usize, segs: &mut [DmaSeg]) -> Result<usize, Errno> {
        self.empty();
        if len > self.size {
            return Err(Errno::EINVAL);
        }
        let mut c = Cursor::new();
        self.load_buffer(addr, len, &mut c, segs)?;
        Ok(self.finish(c.count(), len, segs))
    }

    /// `_dmamap_load_raw` without `_ds_vaddr` (the trait's contract): the first `size` bytes
    /// of the physical runs `raw`, cut at pages and the boundary; `EINVAL` for more runs than
    /// segments, more bytes than the map, or out of segments.
    fn load_runs(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        self.empty();
        if raw.len() > self.nsegments || size > self.size {
            return Err(Errno::EINVAL);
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
            if paddr.wrapping_add(plen as u64 - 1) > self.high {
                return Err(unported!("bus_dma: bounce"));
            }
            // The C's `_ds_vaddr` of a run is the caller's (0 here), so a segment started in
            // this run is the only one its chunks are virtually contiguous with.
            let mut in_run = false;
            while plen > 0 {
                let sgsize = self.chunk(paddr as usize & PAGE_MASK, paddr, plen);
                if !self.add_chunk(segs, &mut c, paddr, sgsize, None, coherent || in_run) {
                    return Err(Errno::EINVAL);
                }
                in_run = true;
                paddr = paddr.wrapping_add(sgsize as u64);
                plen -= sgsize;
                left -= sgsize;
            }
        }
        let n = self.finish(c.count(), size, segs);
        self.raw = true;
        Ok(n)
    }
}

/// `mainbus_dma_tag` (`mainbus.c:67`): physical addresses as they are, not coherent.
pub static MAINBUS_DMA_TAG: BusDmaTag = BusDmaTag::root(false);

/// Its `BUS_DMA_COHERENT` copy (`mainbus.c:266-271`, a `dma-coherent` node), one for all.
static MAINBUS_DMA_TAG_COHERENT: BusDmaTag = BusDmaTag::root(true);

/// `bus_dma_init`: the pages above `dma_constraint` counted (`bus_dma_high_pages`, which
/// makes every map bounce); not 0 is the bounce's gap, reported once (F2). Then the kstat's
/// gap, as LZ's.
pub fn bus_dma_init() {
    let dma = crate::vm::init::machine().dma_constraint;
    let mut high = UvmConstraintRange {
        ucr_low: dma.ucr_high,
        ucr_high: km::NO_CONSTRAINT.ucr_high,
    };
    if high.ucr_low != high.ucr_high {
        high.ucr_low = Paddr::new(high.ucr_low.as_usize() + 1);
    }
    if crate::vm::page::uvm_pagecount(&high) > 0 {
        let _ = unported!("bus_dma_init: bounce pages for memory above dma_constraint");
    }
    // NKSTAT > 0: kstat_create("mainbus0", 0, "dma", ..) with bus_dma_kstat_copy.
    let _ = unported!("bus_dma_init: the mainbus0 dma kstat (subr_kstat.c)");
}

/// `pmap_extract(pmap_kernel(), va)`: the frame a load's chunk starts in.
fn frame(va: usize) -> Option<u64> {
    #[cfg(test)]
    if let Some(f) = FRAME.with(core::cell::Cell::get) {
        return f(va);
    }
    km::kernel_frame(Vaddr::new(va)).map(|pa| pa.as_usize() as u64)
}

/// `membar_sync()`: the barrier of a coherent sync and of a `POSTREAD`.
fn membar_sync() {
    hal::dev::dma::membar_sync();
    #[cfg(test)]
    BARRIERS.with(|b| b.set(b.get() + 1));
}

impl DmaTag for BusDmaTag {
    /// `_dmamap_create` ([`BusDmaTag::new_map`]), the map boxed (`_dmamap_destroy` its drop).
    fn map_create(&self, req: &MapReq) -> Result<Box<dyn DmaMap>, Errno> {
        Ok(Box::new(self.new_map(req)?))
    }

    /// mainbus's memory is `km`'s, whose segment is the physical address; a translating
    /// tag's is the same memory with the segment translated ([`DmaMemory`] below).
    fn memory(&'static self) -> &'static dyn DmaMemory {
        if self.bus.is_some() {
            self
        } else {
            km::bus_dma_memory(self.coherent)
        }
    }

    /// Itself when coherent; mainbus's coherent static; or the translating tag's twin, made
    /// at the first ask and stored: a racing second maker returns the stored twin and leaks
    /// its own (an `M_DEVBUF` block never freed, as the C never frees a tag).
    fn coherent(&'static self) -> DmaRef {
        if self.coherent {
            return self;
        }
        let Some(bus) = &self.bus else {
            return &MAINBUS_DMA_TAG_COHERENT;
        };
        if let Some(twin) = self.twin.get() {
            return *twin;
        }
        let twin = BusDmaTag::translating(bus.clone(), true);
        match self.twin.set(twin) {
            Ok(()) => twin,
            Err(mine) => self.twin.get().copied().unwrap_or(mine),
        }
    }
}

// The provider's contract (`hal::dev::dma::DmaMemory`): `km`'s block, whose `va` and frames are
// `km`'s promise, with only `seg.addr` rewritten to the device's address on the bus; the frame
// is kept in `cookie` and put back before `km` frees it, so `km` sees its own block.
impl DmaMemory for BusDmaTag {
    /// `_dmamem_alloc_range` .. `_dmamem_map`, then the segment translated as a load of it
    /// would be (`simplebus_dmamap_load_raw`).
    fn alloc(&self, req: &DmaReq) -> Result<DmaBlock, Errno> {
        let mut block = km::bus_dma_memory(self.coherent).alloc(req)?;
        if let Some(bus) = &self.bus {
            block.cookie = block.seg.addr as usize;
            block.seg.addr = bus.dma_addr(block.seg.addr, block.seg.len as u64);
        }
        Ok(block)
    }

    /// `_dmamem_unmap`, `_dmamem_free` of the block's own frames.
    fn free(&self, mut block: DmaBlock) {
        if self.bus.is_some() {
            block.seg.addr = block.cookie as u64;
            block.cookie = 0;
        }
        km::bus_dma_memory(self.coherent).free(block);
    }
}

impl DmaMap for BusDmaMap {
    fn load_mbuf(
        &mut self,
        _by: &Owner,
        m: &Mbuf,
        _dir: Dir,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        self.load_chain(m, segs)
    }

    fn load_raw(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        self.load_runs(raw, size, segs)
    }

    fn load(
        &mut self,
        _by: &Owner,
        addr: usize,
        len: usize,
        _dir: Dir,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        self.load_kva(addr, len, segs)
    }

    /// `_dmamap_unload`: no resources to free, the map marked empty.
    fn unload(&mut self) {
        self.empty();
    }

    /// `_dmamap_sync`: a coherent tag's map, or a raw load, the barrier alone; else the walk
    /// of the segments over `[off, off + len)` with the operation's cache maintenance, and
    /// `panic(9)` when the range runs past the loaded segments.
    fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        if self.coherent || self.raw {
            membar_sync();
            return;
        }
        let op = CacheOp::of(ops);
        let mut fenced = false;
        let mut addr = off;
        let mut size = len;
        for s in &self.sync[..self.nsegs] {
            if size == 0 {
                break;
            }
            let mut ssize = s.len;
            let mut va = s.va;
            if addr != 0 {
                if addr >= ssize {
                    addr -= ssize;
                    ssize = 0;
                } else {
                    va += addr;
                    ssize -= addr;
                    addr = 0;
                }
            }
            let ssize = ssize.min(size);
            if ssize == 0 {
                continue;
            }
            match op {
                Some(CacheOp::WbInv) => km::dcache_wbinv_range(va, ssize),
                Some(CacheOp::Wb) => km::dcache_wb_range(va, ssize),
                Some(CacheOp::PostRead) => {
                    if !fenced {
                        membar_sync();
                        fenced = true;
                    }
                    km::dcache_wbinv_range(va, ssize);
                }
                None => {}
            }
            size -= ssize;
        }
        if size != 0 {
            kpanic(format_args!("_dmamap_sync: ran off map!"));
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// A test's `pmap_extract` (none: the kernel pmap's): non-contiguous frames on the host,
    /// whose direct map answers every address as its own frame.
    static FRAME: core::cell::Cell<Option<fn(usize) -> Option<u64>>> =
        const { core::cell::Cell::new(None) };
    /// The barriers this thread's syncs ran.
    static BARRIERS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the kernel's tag: `_dmamap_load_buffer`'s rules over frames a test chooses
    // (`FRAME`), the chain and the raw load, the sync's operations read from `km`'s records and
    // the barrier count, the ran-off-map panic, the bounce stub, the translating tag over a tree
    // with `dma-ranges` (row 464), its coherent twin and its memory's translate and restore.

    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::arm64::fdt::FdtBus;
    use crate::dev::bus_dma::MbufMap;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, TreeGuard, install};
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

    /// `FRAME` set to [`frames`] for the test's thread, and the records emptied.
    fn scrambled() {
        FRAME.with(|f| f.set(Some(frames)));
        records();
    }

    /// The barriers, write-backs and write-back-invalidates since the last call.
    fn records() -> (usize, Vec<(usize, usize)>, Vec<(usize, usize)>) {
        (
            BARRIERS.with(|b| b.replace(0)),
            km::dcache_wb_take(),
            km::dcache_wbinv_take(),
        )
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

    /// A map of mainbus's tag (coherent or not).
    fn map(coherent: bool, r: &MapReq) -> BusDmaMap {
        testutil::install();
        BusDmaTag::mainbus(coherent)
            .new_map(r)
            .unwrap_or_else(|e| std::panic!("create: {e:?}"))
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
        scrambled();
        let big = 1 << 20;
        // (offset, length, maxsegsz, boundary, nsegments) -> segments or the error.
        type Want = Result<Vec<DmaSeg>, Errno>;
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
            (100, 2 * P, P, 0, 2, Err(Errno::EFBIG)),
            // Past the map's size: EINVAL.
            (0, 4 * P + 1, big, 0, 8, Err(Errno::EINVAL)),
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
        scrambled();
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
        assert_eq!(small.load_chain(&m, &mut segs), Err(Errno::EINVAL));
        assert_eq!(small.nsegs, 0);
        free(m);
    }

    #[test]
    fn every_map_charges_devbuf_one_block_as_the_c() {
        // F4: the C's `_dmamap_create` is one `malloc(mapsize, M_DEVBUF, ..)` whatever the
        // tag (`bus_dma.c:177`); a raw-only map whose caller keeps its segments on the stack
        // (pciecam's MSI doorbell) charges it too, and an `MbufMap`'s own copy of the
        // segments is `temp`, not a second `devbuf` block.
        testutil::install();
        for coherent in [true, false] {
            let tag = BusDmaTag::mainbus(coherent);
            let (out, (reqs, _)) = (
                testutil::malloc_out(M_DEVBUF),
                testutil::malloc_requests(M_DEVBUF),
            );
            let raw = tag
                .map_create(&req(4, 1, 4, 0))
                .unwrap_or_else(|e| std::panic!("create: {e:?}"));
            assert_eq!(
                testutil::malloc_requests(M_DEVBUF).0 - reqs,
                1,
                "a raw map, coherent {coherent}"
            );
            let mm = MbufMap::create(tag, &req(MCLBYTES, 2, MCLBYTES, 0))
                .unwrap_or_else(|e| std::panic!("create: {e:?}"));
            assert_eq!(
                testutil::malloc_requests(M_DEVBUF).0 - reqs,
                2,
                "an MbufMap, coherent {coherent}"
            );
            drop((raw, mm));
            assert_eq!(testutil::malloc_out(M_DEVBUF), out, "given back");
        }
    }

    #[test]
    fn an_mbuf_map_over_mainbus_syncs_its_packet() {
        let _g = setup();
        FRAME.with(|f| f.set(None));
        records();
        let mut mm = MbufMap::create(&MAINBUS_DMA_TAG, &req(MCLBYTES, 2, MCLBYTES, 0))
            .unwrap_or_else(|e| std::panic!("create: {e:?}"));
        let m = m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).unwrap_or_else(|| std::panic!("mbuf"));
        m.m_len().set(1500);
        m.m_pkthdr().len.set(1500);
        let at = m.data().as_ptr().addr();
        assert!(mm.load(m, Dir::ToDevice, true).is_ok());
        assert_eq!(mm.segs(), [seg(at as u64, 1500)]);
        mm.sync(DmaSync::PREWRITE);
        assert_eq!(records(), (0, std::vec![(at, 1500)], Vec::new()));
        mm.sync(DmaSync::POSTWRITE);
        assert_eq!(records(), (0, Vec::new(), Vec::new()));
        let back = mm.unload().unwrap_or_else(|| std::panic!("nothing back"));
        free(back);
    }

    #[test]
    fn the_raw_load_refuses_and_cuts_as_the_c() {
        testutil::install();
        let r = req(8 * P, 2, 1 << 20, 0);
        let mut segs = [DmaSeg::default(); 4];
        // More runs than segments, more bytes than the map: EINVAL.
        let mut m = map(false, &r);
        let three = [seg(0x1000, 1), seg(0x3000, 1), seg(0x5000, 1)];
        assert_eq!(m.load_runs(&three, 3, &mut segs), Err(Errno::EINVAL));
        assert_eq!(
            m.load_runs(&[seg(0x1000, 9 * P)], 9 * P, &mut segs),
            Err(Errno::EINVAL)
        );
        // Out of segments: EINVAL (the C's), the map empty and not raw.
        let split = [seg(0x1000, 3 * P)];
        let mut m1 = map(false, &req(8 * P, 1, P, 0));
        assert_eq!(m1.load_runs(&split, 3 * P, &mut segs), Err(Errno::EINVAL));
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
        // A raw map's sync is the barrier alone: it has no CPU address.
        records();
        m.sync(0, 2 * P, DmaSync::PREREAD | DmaSync::PREWRITE);
        assert_eq!(records(), (1, Vec::new(), Vec::new()));
        // An unload ends the raw load.
        m.unload();
        assert_eq!((m.nsegs, m.mapsize, m.raw), (0, 0, false));
    }

    #[test]
    fn a_sync_walks_the_segments_with_the_operation_of_the_c() {
        scrambled();
        let mut m = map(false, &req(4 * P, 4, 1 << 20, 0));
        let mut segs = [DmaSeg::default(); 4];
        assert_eq!(m.load_kva(VA + 100, 2 * P, &mut segs), Ok(2));
        let (a, b) = ((VA + 100, 2 * P - 100), (VA + 2 * P, 100));
        m.sync(0, 2 * P, DmaSync::PREREAD);
        assert_eq!(records(), (0, Vec::new(), std::vec![a, b]));
        m.sync(0, 2 * P, DmaSync::PREREAD | DmaSync::PREWRITE);
        assert_eq!(records(), (0, Vec::new(), std::vec![a, b]));
        m.sync(0, 2 * P, DmaSync::PREWRITE);
        assert_eq!(records(), (0, std::vec![a, b], Vec::new()));
        // POSTREAD: one barrier, then write-back-invalidate (row 463).
        m.sync(0, 2 * P, DmaSync::POSTREAD);
        assert_eq!(records(), (1, Vec::new(), std::vec![a, b]));
        m.sync(0, 2 * P, DmaSync::POSTREAD | DmaSync::POSTWRITE);
        assert_eq!(records(), (1, Vec::new(), std::vec![a, b]));
        m.sync(0, 2 * P, DmaSync::POSTWRITE);
        assert_eq!(records(), (0, Vec::new(), Vec::new()));
        // A window across the two segments.
        m.sync(2 * P - 150, 120, DmaSync::PREWRITE);
        assert_eq!(
            records(),
            (
                0,
                std::vec![(VA + 2 * P - 50, 50), (VA + 2 * P, 70)],
                Vec::new()
            )
        );
        // A coherent tag's map: the barrier alone.
        let mut c = map(true, &req(4 * P, 4, 1 << 20, 0));
        assert_eq!(c.load_kva(VA + 100, 2 * P, &mut segs), Ok(2));
        c.sync(0, 2 * P, DmaSync::PREREAD);
        assert_eq!(records(), (1, Vec::new(), Vec::new()));
        // Past the map: panic(9).
        let off = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            m.sync(P, 2 * P, DmaSync::PREWRITE);
        }));
        let msg = match off {
            Ok(()) => std::panic!("a sync past the map did not panic"),
            Err(e) => e
                .downcast_ref::<std::string::String>()
                .cloned()
                .unwrap_or_default(),
        };
        assert!(msg.contains("_dmamap_sync: ran off map!"), "{msg}");
        records();
    }

    #[test]
    fn memory_above_the_constraint_is_the_bounce_s_visible_gap() {
        scrambled();
        let mut m = map(false, &req(4 * P, 4, 1 << 20, 0));
        m.high = 0x8000_0fff;
        let mut segs = [DmaSeg::default(); 4];
        assert_eq!(m.load_kva(VA, P, &mut segs), Ok(1));
        assert_eq!(m.load_kva(VA, 2 * P, &mut segs), Err(Errno::ENOSYS));
        assert_eq!(m.nsegs, 0);
        assert_eq!(
            m.load_runs(&[seg(0x8000_0800, P)], P, &mut segs),
            Err(Errno::ENOSYS)
        );
    }

    /// A tree whose `bus@0` (one cell each side, the root's two) has two `dma-ranges`
    /// entries: child 0x8000_0000 from parent 0x4000_0000, child 0 from 0x6000_0000 (1 MiB
    /// each); and `sub@0` below it, coherent.
    fn translating_tree() -> (TreeGuard, FdtBusRef) {
        testutil::install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"bus@0");
        b.prop_cells(b"#address-cells", &[1]);
        b.prop_cells(b"#size-cells", &[1]);
        b.prop_cells(
            b"dma-ranges",
            &[
                0x8000_0000,
                0,
                0x4000_0000,
                0x10_0000,
                0,
                0,
                0x6000_0000,
                0x10_0000,
            ],
        );
        b.end();
        b.end();
        let g = install(b.finish());
        let root = FdtBus::root();
        let bus = FdtBus::child(&root, OF_finddevice(b"/bus@0"), 2, 2);
        (g, bus)
    }

    #[test]
    fn a_translating_tag_translates_each_segment_from_the_first_entry() {
        // Row 464: the first segment needs the second entry, the next the first, the third
        // the second again. The C's `rlen`, carried from segment to segment while its walk
        // restarts at the first entry, searches one entry fewer after the first segment: the
        // second still finds the first entry, the third finds none and stays untranslated.
        let (_g, bus) = translating_tree();
        let tag = BusDmaTag::translating(bus, false);
        let mut m = tag
            .new_map(&req(4 * P, 4, 1 << 20, 0))
            .unwrap_or_else(|e| std::panic!("create: {e:?}"));
        let mut segs = [DmaSeg::default(); 4];
        let runs = [
            seg(0x6000_1000, P),
            seg(0x4000_1000, P),
            seg(0x6000_2000, P),
        ];
        assert_eq!(m.load_runs(&runs, 3 * P, &mut segs), Ok(3));
        assert_eq!(
            &segs[..3],
            &[seg(0x1000, P), seg(0x8000_1000, P), seg(0x2000, P)]
        );
    }

    #[test]
    fn a_translating_tag_makes_its_coherent_twin_once() {
        let (_g, bus) = translating_tree();
        let tag: &'static BusDmaTag = BusDmaTag::translating(bus, false);
        let one = tag.coherent();
        let two = tag.coherent();
        assert!(core::ptr::addr_eq(one, two));
        assert!(!core::ptr::addr_eq(one, tag));
        let tag_ref: DmaRef = tag;
        assert!(
            core::ptr::addr_eq(one.coherent(), one),
            "a coherent tag is its own"
        );
        assert!(!core::ptr::addr_eq(tag_ref, one));
        // mainbus's: the static, both ways.
        assert!(core::ptr::addr_eq(
            MAINBUS_DMA_TAG.coherent(),
            &MAINBUS_DMA_TAG_COHERENT
        ));
        assert!(BusDmaTag::mainbus(true).is_coherent());
        assert!(!BusDmaTag::mainbus(false).is_coherent());
    }

    #[test]
    fn a_translating_tag_s_memory_is_translated_and_given_back_whole() {
        // Memory first, then the tree (the order of the two locks elsewhere). One entry over
        // the host's whole address space: child 1 << 48 from parent 0.
        let _m = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let mut b = FdtBuilder::new();
        b.begin(b"");
        b.prop_cells(b"#address-cells", &[2]);
        b.prop_cells(b"#size-cells", &[2]);
        b.begin(b"bus@0");
        b.prop_cells(b"dma-ranges", &[0x1_0000, 0, 0, 0, 0x1_0000, 0]);
        b.end();
        b.end();
        let _t = install(b.finish());
        let root = FdtBus::root();
        let bus = FdtBus::child(&root, OF_finddevice(b"/bus@0"), 2, 2);
        let tag: &'static BusDmaTag = BusDmaTag::translating(bus, false);
        let mem = tag.memory();
        let r = DmaReq {
            size: P,
            ..DmaReq::default()
        };
        let block = mem
            .alloc(&r)
            .unwrap_or_else(|e| std::panic!("alloc: {e:?}"));
        // The frame is kept in the cookie; the device is told it plus 1 << 48.
        let frame = km::kernel_frame(Vaddr::new(block.va.as_ptr().addr()))
            .unwrap_or_else(|| std::panic!("no frame"));
        assert_eq!(block.cookie as u64, frame.as_usize() as u64);
        assert_eq!(block.seg.addr, block.cookie as u64 + (1 << 48));
        // Freed as km's own block (its frames), then the same through a DmaBuf.
        mem.free(block);
        let buf = hal::dev::dma::DmaBuf::alloc(mem, &r).unwrap_or_else(|e| std::panic!("{e:?}"));
        assert!(buf.seg().addr >= 1 << 48);
        drop(buf);
        // mainbus's tag lends km's memory itself.
        assert!(core::ptr::addr_eq(
            MAINBUS_DMA_TAG.memory(),
            km::bus_dma_memory(false)
        ));
    }
}
/* </TESTS> */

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
//!   the sync walks) are an array the map owns ([`crate::dev::bus_dma_load::SyncSeg`],
//!   `M_DEVBUF`), made at every
//!   create, whatever the tag: it is the C's one `malloc(mapsize, M_DEVBUF, ..)` of the map
//!   (F4: `vmstat -m` counts one `devbuf` allocation per map, as the C, whoever loads it). A
//!   coherent tag's sync never reads it. The segments the device is told are written straight into the
//!   caller's array ([`crate::dev::bus_dma::MbufMap`]'s, [`crate::dev::bus_dma::XsMap`]'s), so
//!   LZ's copy out of the tag's map is gone.
//! - N10.4.10: the loads (`_dmamap_load_buffer`, the chain, the raw runs, the cut and the
//!   coalescing) are `kernel::dev::bus_dma_load`'s, which amd64's tag uses too; what is
//!   arm64's stays here: the tags, the translation and the sync.
//! - `POSTREAD`'s barrier runs once before the walk rather than once per segment: the walk
//!   makes no access the barrier orders, so one orders the same.

use alloc::boxed::Box;

use hal::dev::dma::{DmaBlock, DmaMemory, DmaReq, DmaSeg, DmaSync};
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Paddr;

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::dev::arm64::fdt::FdtBusRef;
use crate::dev::bus_dma::{Dir, DmaMap, DmaRef, DmaTag, MapReq, Owner};
use crate::dev::bus_dma_load::{LoadMap, Refused};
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

    /// `_dmamap_create` without the bounce pages (F2): [`LoadMap`]'s one `devbuf` block (F4),
    /// and the tag's translation; `ENOMEM` without memory under `nowait`.
    fn new_map(&self, req: &MapReq) -> Result<BusDmaMap, Errno> {
        // `map->_dm_flags &= ~BUS_DMA_64BIT; /* XXX */`: arm64 never reads `req.dma64`.
        let high = crate::vm::init::machine().dma_constraint.ucr_high;
        Ok(BusDmaMap {
            loaded: LoadMap::new(req, high.as_usize() as u64, self.coherent)?,
            bus: self.bus.clone(),
        })
    }
}

/// `struct bus_dmamap` of a [`BusDmaTag`]: what every machine's map has, whose per-segment
/// record of the CPU's side a sync on a tag that is not coherent walks, and the bus its
/// segments are translated for. Its drop is `_dmamap_destroy`.
struct BusDmaMap {
    /// The limits and what is loaded.
    loaded: LoadMap,
    /// The tag's translation (`_cookie`'s bus), `None` for mainbus's.
    bus: Option<FdtBusRef>,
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
    /// What a load answers: each of its `n` segments' CPU address made the device's through the
    /// bus's `dma-ranges` (rows 464, 466), after the whole load; the bounce's visible gap for
    /// memory above the limit.
    fn answer(&self, n: Result<usize, Refused>, segs: &mut [DmaSeg]) -> Result<usize, Errno> {
        let n = match n {
            Ok(n) => n,
            Err(Refused::High) => return Err(unported!("bus_dma: bounce")),
            Err(Refused::Error(e)) => return Err(e),
        };
        if let Some(bus) = &self.bus {
            for s in &mut segs[..n] {
                s.addr = bus.dma_addr(s.addr, s.len as u64);
            }
        }
        Ok(n)
    }

    /// `_dmamap_load_mbuf` ([`LoadMap::load_chain`]).
    fn load_chain(&mut self, m: &Mbuf, segs: &mut [DmaSeg]) -> Result<usize, Errno> {
        let n = self.loaded.load_chain(m, segs);
        self.answer(n, segs)
    }

    /// `_dmamap_load` ([`LoadMap::load_kva`]).
    fn load_kva(&mut self, addr: usize, len: usize, segs: &mut [DmaSeg]) -> Result<usize, Errno> {
        let n = self.loaded.load_kva(addr, len, segs);
        self.answer(n, segs)
    }

    /// `_dmamap_load_raw` ([`LoadMap::load_runs`]).
    fn load_runs(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        let n = self.loaded.load_runs(raw, size, segs);
        self.answer(n, segs)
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
        self.loaded.empty();
    }

    /// `_dmamap_sync`: a coherent tag's map, or a raw load, the barrier alone; else the walk
    /// of the segments over `[off, off + len)` with the operation's cache maintenance, and
    /// `panic(9)` when the range runs past the loaded segments.
    fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        if self.loaded.is_coherent() || self.loaded.is_raw() {
            membar_sync();
            return;
        }
        let op = CacheOp::of(ops);
        let mut fenced = false;
        let mut addr = off;
        let mut size = len;
        for s in self.loaded.sync_segs() {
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
    /// The barriers this thread's syncs ran.
    static BARRIERS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the kernel's tag (the loads' arithmetic is `bus_dma_load`'s): the sync's operations read from `km`'s records and
    // the barrier count, the ran-off-map panic, the bounce stub, the translating tag over a tree
    // with `dma-ranges` (row 464), its coherent twin and its memory's translate and restore.

    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::arm64::fdt::FdtBus;
    use crate::dev::bus_dma::MbufMap;
    use crate::dev::bus_dma_load::FRAME;
    use crate::dev::ofw::fdt::OF_finddevice;
    use crate::dev::ofw::fdt::testfdt::{FdtBuilder, TreeGuard, install};
    use crate::net::mbuf::m_clget_hdr;
    use crate::net::mbuf::tests::setup;
    use crate::testutil;
    use sysdefs::base::param::{PAGE_MASK, PAGE_SIZE};
    use sysdefs::base::types::Vaddr;
    use sysdefs::net::mbuf::{M_DONTWAIT, MCLBYTES};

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
    fn a_raw_map_s_sync_is_the_barrier_alone() {
        // It has no CPU address.
        testutil::install();
        let mut m = map(false, &req(8 * P, 2, 1 << 20, 0));
        let mut segs = [DmaSeg::default(); 4];
        assert_eq!(
            m.load_runs(&[seg(0x4000_0000, 2 * P)], 2 * P, &mut segs),
            Ok(1)
        );
        records();
        m.sync(0, 2 * P, DmaSync::PREREAD | DmaSync::PREWRITE);
        assert_eq!(records(), (1, Vec::new(), Vec::new()));
        // An unload ends the raw load.
        m.unload();
        assert!(!m.loaded.is_raw() && m.loaded.sync_segs().is_empty());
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
        m.loaded = LoadMap::new(&req(4 * P, 4, 1 << 20, 0), 0x8000_0fff, false)
            .unwrap_or_else(|e| std::panic!("create: {e:?}"));
        let mut segs = [DmaSeg::default(); 4];
        assert_eq!(m.load_kva(VA, P, &mut segs), Ok(1));
        assert_eq!(m.load_kva(VA, 2 * P, &mut segs), Err(Errno::ENOSYS));
        assert!(m.loaded.sync_segs().is_empty());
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

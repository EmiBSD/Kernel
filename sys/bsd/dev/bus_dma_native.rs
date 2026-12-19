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
/* </LICENSES> */

/* <CODE> */
//! The legacy DMA edge of the kernel: a legacy `bus_dma_tag_t` as the kernel's `DmaMemory`
//! and `DmaTag` ([`LegacyDmaMemory`], each map a `LegacyMap`). Not an OpenBSD file;
//! scaffolding (docs/SCAFFOLDING.md), gone when the kernel has a DMA tag of its own (N7.11).
//! Written at N7.3a as the legacy edge of the kernel's virtio core, whose transport half (a
//! kernel child under `bsd`'s transports: the adapter, the shadow queues, the per-vector
//! records, the attach of the child and the presenter) went with those transports at N7.3d;
//! what is left is the tag's view every native driver over a legacy tag is handed: the
//! kernel's virtio transports (a PCI function's, an FDT node's), the PCI fronts
//! (`dev/pci/pci_native.rs`, N7.5d) and the kernel's pciecam's MSI doorbell (N7.5b).
//!
//! [`LegacyDmaMemory`] is a tag's memory half (`bus_dmamem_alloc_range`, `bus_dmamem_map`,
//! `bus_dmamap_create` and `bus_dmamap_load` of one segment per block) and, since N7.3b,
//! its `DmaTag` (`bus_dmamap_create`, each map a `LegacyMap`: one call of the tag's entry a
//! method, the loaded segments copied out; `load`, a SCSI transfer's data, since N7.4c).
//!
//! A block is coherent when the tag is ([`bus_dma_tag_coherent`], U18): the C's sync is a
//! barrier only for a coherent tag whose map does not bounce (`arch/arm64/arm64/bus_dma.c:
//! 578-591`), and a block's one map bounces only for pages above `dma_constraint` (without
//! `BUS_DMA_64BIT`), which on arm64 is every address while the device tree's value is
//! `unported!` (`arch/arm64/arm64/machdep.rs`, `initarm`): exact today; the day that value
//! is read, a block whose map bounced must answer not coherent here.
//!
//! `DmaTag::coherent` (N7.11a, the kernel's acpi(4) for a device whose `_CCA` says so) is the
//! view itself when its tag is coherent already, else the view of the machine's coherent copy
//! of the tag (`bus_dma_tag_coherent_copy`), made once per view and cached with the
//! offered tags' views (`dev/pci/pci_native.rs`, `coherent_dma_ref`), where
//! `pci_legacy_dmat` finds it as it finds the others.
//!
//! ## Deviations
//! - A map loaded with `DmaMap::load_raw` (the kernel's pciecam's MSI doorbell, N7.5b) is
//!   synced with a fence alone, never `bus_dmamap_sync`: its segments are device addresses
//!   with no CPU mapping (`_ds_vaddr` 0), which the tag's cache maintenance and bounce copy
//!   would read. The C never syncs the doorbell's map, so nothing it does is lost.
//! - A `LegacyMap` load that fails (`load`, `load_mbuf` or `load_raw`, the tag's error or
//!   one of the adapter's own steps before it) unloads the map before answering, so it is
//!   empty on every error path (the kernel trait's contract): arm64's `_dmamap_load_*` already empty
//!   `dm_nsegs` on entry; the unload also releases the previous load's bounce pages
//!   (`_dm_nused`, written only by a successful load), which the C's failed load leaves
//!   counted until its caller's unload. Nothing visible depends on it.

use core::ptr::{self, NonNull};
use core::sync::atomic::{Ordering, fence};

use alloc::boxed::Box;
use alloc::vec::Vec;
use hal::cpu::intr::IPL_VM;
use hal::dev::dma::{DmaBlock, DmaMemory, DmaReq, DmaSeg, DmaSync};
use hal::sync::mutex::Mutexed;
use kernel::dev::bus_dma::{Dir, DmaMap, DmaRef, DmaTag, MapReq, Owner};

use crate::dev::pci::pci_native::coherent_dma_ref;
use crate::kern::subr_prf::panic;
use crate::machine::bus::{
    BUS_DMA_64BIT, BUS_DMA_ALLOCNOW, BUS_DMA_COHERENT, BUS_DMA_NOCACHE, BUS_DMA_NOWAIT,
    BUS_DMA_READ, BUS_DMA_WAITOK, BUS_DMA_WRITE, BUS_DMA_ZERO, BUS_DMASYNC_POSTREAD,
    BUS_DMASYNC_POSTWRITE, BUS_DMASYNC_PREREAD, BUS_DMASYNC_PREWRITE, BusDmaSegment, BusDmaTag,
    BusDmamap, bus_dma_tag_coherent, bus_dmamap_create, bus_dmamap_destroy, bus_dmamap_load,
    bus_dmamap_load_mbuf, bus_dmamap_load_raw, bus_dmamap_sync, bus_dmamap_unload,
    bus_dmamem_alloc, bus_dmamem_alloc_range, bus_dmamem_free, bus_dmamem_map, bus_dmamem_unmap,
};
use crate::sys::errno::Errno;
use crate::sys::mbuf::Mbuf;

/// `sc_dmat` as the kernel's `DmaMemory`: `bus_dmamem_alloc_range` (or `bus_dmamem_alloc`
/// for the tag's own range), `bus_dmamem_map`, `bus_dmamap_create` and `bus_dmamap_load` of
/// one segment, the device's address the loaded map's segment; `free` the four in reverse.
pub struct LegacyDmaMemory {
    /// The legacy tag.
    tag: BusDmaTag,
    /// \[`IPL_VM`\] the blocks handed out and not given back, each with what `free` needs: found
    /// again by the block's address, on the cold path (an attach that fails, a queue freed).
    blocks: Mutexed<Vec<DmaRecord>>,
}

/// What `free` needs back of a block: its mapping's address (the key), its map's and the
/// segment `bus_dmamem_alloc` gave, which a translating tag's loaded map does not show.
#[derive(Clone, Copy)]
struct DmaRecord {
    /// The mapping's first byte (`DmaBlock::va`), its address.
    va: usize,
    /// The loaded map (`bus_dmamap_create`'s), its address exposed.
    map: usize,
    /// `bus_dmamem_alloc`'s segment.
    seg: BusDmaSegment,
}

impl LegacyDmaMemory {
    /// The kernel's view of the legacy tag `tag`, no block handed out yet: a PCI function's
    /// (`pci_native.rs`, N7.5d) or an FDT node's (`BsdFdtOffer::dma_tag`, N7.3d).
    pub fn new(tag: BusDmaTag) -> Self {
        LegacyDmaMemory {
            tag,
            blocks: Mutexed::new(IPL_VM, Vec::new()),
        }
    }

    /// The legacy tag this view wraps: what a PCI host's probe hook starts from behind a
    /// bridge (`pci_native.rs`, `pci_legacy_dmat`).
    pub fn tag(&self) -> BusDmaTag {
        self.tag
    }

    /// What [`DmaMemory::alloc`] made, given back in reverse: the map (at its exposed address
    /// `map.0`) unloaded when `map.1` says it is loaded, and destroyed, then
    /// `bus_dmamem_unmap`, then `bus_dmamem_free`. For `free` and for `alloc`'s failures.
    fn release(
        &self,
        seg: BusDmaSegment,
        va: Option<(NonNull<u8>, usize)>,
        map: Option<(usize, bool)>,
    ) {
        if let Some((addr, loaded)) = map {
            let Some(map) = NonNull::new(ptr::with_exposed_provenance_mut::<BusDmamap>(addr))
            else {
                panic(format_args!("LegacyDmaMemory: a map at address 0"));
            };
            // SAFETY: `addr` is the address `alloc` exposed of the map `bus_dmamap_create` of
            // this tag returned for this block (a `&'static BusDmamap`), held since only by
            // `alloc`'s locals or this memory's private table, from which `free` took it out
            // once (the block's `DmaBuf` never names the map). So the map is live, and nothing
            // else uses it: it is unloaded when `alloc` loaded it, and destroyed, its last use.
            unsafe {
                if loaded {
                    bus_dmamap_unload(self.tag, map.as_ref());
                }
                bus_dmamap_destroy(self.tag, map);
            }
        }
        if let Some((kva, len)) = va {
            // SAFETY: `kva` is `bus_dmamem_map`'s mapping of `len` bytes of this tag's `seg`,
            // which nothing reaches any more (its map is gone or never loaded it, and the
            // `DmaBuf` that read it is dropped).
            unsafe { bus_dmamem_unmap(self.tag, kva, len) };
        }
        // SAFETY: `seg` is `bus_dmamem_alloc`'s segment of this tag, unmapped above (or never
        // mapped), given back once.
        unsafe { bus_dmamem_free(self.tag, &[seg]) };
    }
}

// The provider's contract (`hal::dev::dma::DmaMemory`): a block is `bus_dmamem_map`'s fresh
// mapping of `bus_dmamem_alloc`'s segment, read and write, holding no Rust object, the
// caller's alone until `free`; its `seg` is the loaded map's, what the device is told.
impl DmaMemory for LegacyDmaMemory {
    fn alloc(&self, req: &DmaReq) -> Result<DmaBlock, Errno> {
        let wait = if req.nowait {
            BUS_DMA_NOWAIT
        } else {
            BUS_DMA_WAITOK
        };
        let mut flags = wait;
        if req.zero {
            flags |= BUS_DMA_ZERO;
        }
        if req.coherent {
            flags |= BUS_DMA_COHERENT;
        }
        if req.nocache {
            flags |= BUS_DMA_NOCACHE;
        }
        let mut segs = [BusDmaSegment::default(); 1];
        match req.range {
            Some((low, high)) => bus_dmamem_alloc_range(
                self.tag,
                req.size,
                req.align,
                req.boundary,
                &mut segs,
                flags,
                low as usize,
                high as usize,
            )?,
            None => bus_dmamem_alloc(
                self.tag,
                req.size,
                req.align,
                req.boundary,
                &mut segs,
                flags,
            )?,
        };
        let seg = segs[0];
        let kva = match bus_dmamem_map(self.tag, &mut segs, req.size, flags) {
            Ok(kva) => kva,
            Err(e) => {
                self.release(seg, None, None);
                return Err(e);
            }
        };
        let mapped = Some((kva, req.size));
        let map_flags = if req.dma64 {
            wait | BUS_DMA_64BIT
        } else {
            wait
        };
        let map = match bus_dmamap_create(self.tag, req.size, 1, req.size, req.boundary, map_flags)
        {
            Ok(map) => map,
            Err(e) => {
                self.release(seg, mapped, None);
                return Err(e);
            }
        };
        let map_addr = ptr::from_ref(map).expose_provenance();
        // SAFETY: `kva` maps `req.size` bytes of this tag's memory, which stay mapped until
        // `free` unloads the map before unmapping them.
        let load =
            unsafe { bus_dmamap_load(self.tag, map, kva.as_ptr(), req.size, None, BUS_DMA_NOWAIT) };
        if let Err(e) = load {
            self.release(seg, mapped, Some((map_addr, false)));
            return Err(e);
        }
        let loaded = map
            .dm_segs()
            .first()
            .map(core::cell::Cell::get)
            .unwrap_or_default();
        let record = DmaRecord {
            va: kva.as_ptr().addr(),
            map: map_addr,
            seg,
        };
        // M_NOWAIT growth (the Rust allocator over malloc(9) never sleeps), so under the lock.
        let kept = {
            let mut blocks = self.blocks.lock();
            let room = blocks.try_reserve(1).is_ok();
            if room {
                blocks.push(record);
            }
            room
        };
        if !kept {
            self.release(seg, mapped, Some((map_addr, true)));
            return Err(Errno::ENOMEM);
        }
        Ok(DmaBlock {
            va: kva,
            len: seg.ds_len,
            seg: DmaSeg {
                addr: loaded.ds_addr as u64,
                len: loaded.ds_len,
            },
            coherent: bus_dma_tag_coherent(self.tag),
            cookie: 0,
        })
    }

    /// The block's record taken out of the table by its address, then the four steps in
    /// reverse. The block is one `alloc` gave, handed back unchanged, once: `DmaMemory`'s
    /// contract, the trust boundary of `sys/hal/mem/trust.rs` (lines 161-174); a block this
    /// memory has no record of is `panic(9)`.
    fn free(&self, block: DmaBlock) {
        let va = block.va.as_ptr().addr();
        let record = {
            let mut blocks = self.blocks.lock();
            blocks
                .iter()
                .position(|r| r.va == va)
                .map(|i| blocks.swap_remove(i))
        };
        let Some(record) = record else {
            panic(format_args!(
                "LegacyDmaMemory: free of {va:#x}, a block it did not give"
            ));
        };
        self.release(
            record.seg,
            Some((block.va, block.len.min(record.seg.ds_len))),
            Some((record.map, true)),
        );
    }
}
/// The tag's map half (N7.3b): `bus_dmamap_create` of the legacy tag, the map a
/// [`LegacyMap`]; its memory half (N7.10a.h) the same record's `DmaMemory`.
impl DmaTag for LegacyDmaMemory {
    fn memory(&'static self) -> &'static dyn DmaMemory {
        self
    }

    /// Itself when the tag is coherent already; else the view of the tag's coherent copy,
    /// made at the first call (`coherent_dma_ref`).
    fn coherent(&'static self) -> DmaRef {
        if bus_dma_tag_coherent(self.tag) {
            return self;
        }
        coherent_dma_ref(self)
    }

    fn map_create(&self, req: &MapReq) -> Result<Box<dyn DmaMap>, Errno> {
        let mut flags = if req.nowait {
            BUS_DMA_NOWAIT
        } else {
            BUS_DMA_WAITOK
        };
        if req.allocnow {
            flags |= BUS_DMA_ALLOCNOW;
        }
        if req.dma64 {
            flags |= BUS_DMA_64BIT;
        }
        let nsegments = i32::try_from(req.nsegments).map_err(|_| Errno::EINVAL)?;
        let map = bus_dmamap_create(
            self.tag,
            req.size,
            nsegments,
            req.maxsegsz,
            req.boundary,
            flags,
        )?;
        Ok(Box::new(LegacyMap {
            tag: self.tag,
            map,
            raw: false,
        }))
    }
}

/// A legacy tag's map as the kernel's [`DmaMap`]: each method one call of the tag's entry,
/// the loaded segments copied out; its drop `bus_dmamap_destroy`.
struct LegacyMap {
    /// The tag that made it.
    tag: BusDmaTag,
    /// `bus_dmamap_create`'s map, which only this value holds.
    map: &'static BusDmamap,
    /// It holds a raw load (device addresses, no CPU mapping): set by a `load_raw` that
    /// succeeded, cleared by `unload` and by every other load. A sync then only fences.
    raw: bool,
}

impl LegacyMap {
    /// A load's end: on success `dm_segs[0 .. dm_nsegs]` copied to `segs`, as many as fit,
    /// and `dm_nsegs` the answer; on an error the map unloaded, so that it is empty whatever
    /// the tag's load left in it or whichever step failed (the trait's "empty after an
    /// error").
    fn loaded(&mut self, r: Result<(), Errno>, segs: &mut [DmaSeg]) -> Result<usize, Errno> {
        if let Err(e) = r {
            self.unload();
            return Err(e);
        }
        Ok(self.segs_out(segs))
    }

    /// `dm_segs[0 .. dm_nsegs]` copied to `segs`, as many as fit; `dm_nsegs`.
    fn segs_out(&self, segs: &mut [DmaSeg]) -> usize {
        let n = usize::try_from(self.map.dm_nsegs.get()).unwrap_or(0);
        for (to, from) in segs.iter_mut().zip(self.map.dm_segs().iter().take(n)) {
            let s = from.get();
            *to = DmaSeg {
                addr: s.ds_addr as u64,
                len: s.ds_len,
            };
        }
        n
    }
}

// SAFETY: a `LegacyMap` is the one holder of its map: `map_create` moves the reference
// `bus_dmamap_create` returned into it and keeps no copy, and the kernel's `MbufMap` or
// `XsMap` owns the box, every access through it (`&mut self` for the load and the unload,
// `&self` for the sync) made by whoever holds that map, a driver that keeps it in its
// queue's or its device's `Mutexed`. So moving the value to another thread moves the only way to the map's cells:
// they are never reached from two threads at once, which is all `BusDmamap`'s missing `Sync`
// guards against. The tag is `Sync` (its table is read-only).
unsafe impl Send for LegacyMap {}

impl DmaMap for LegacyMap {
    /// `bus_dmamap_load_mbuf(t, map, m, BUS_DMA_WRITE | BUS_DMA_READ | BUS_DMA_NOWAIT ..)`,
    /// then `dm_segs[0 .. dm_nsegs]` copied to `segs`.
    fn load_mbuf(
        &mut self,
        _by: &Owner,
        m: &Mbuf,
        dir: Dir,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        let mut flags = if nowait {
            BUS_DMA_NOWAIT
        } else {
            BUS_DMA_WAITOK
        };
        flags |= match dir {
            Dir::ToDevice => BUS_DMA_WRITE,
            Dir::FromDevice => BUS_DMA_READ,
        };
        self.raw = false;
        // SAFETY: `bus_dmamap_load_mbuf`'s contract is that the chain stays allocated until
        // `bus_dmamap_unload`. The `Owner` this call needs exists only inside the kernel's
        // `MbufMap::load`, which gives `m` to the same `MbufMap` right after the load and
        // hands it back only from its `unload`, which calls this map's `unload` first (or
        // forgets it with the map when the `MbufMap` is dropped loaded): the chain outlives
        // the loaded state.
        let loaded = unsafe { bus_dmamap_load_mbuf(self.tag, self.map, m, flags) };
        self.loaded(loaded, segs)
    }

    /// `bus_dmamap_load_raw(t, map, raw, nraw, size, flags)` of device addresses (the
    /// kernel's pciecam's MSI doorbell, N7.5b: `pciecam.c`'s four-byte load), then
    /// `dm_segs[0 .. dm_nsegs]` copied to `segs`; the map then holds a raw load, whose sync
    /// only fences (the kernel trait's contract).
    fn load_raw(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        self.raw = false;
        let flags = if nowait {
            BUS_DMA_NOWAIT
        } else {
            BUS_DMA_WAITOK
        };
        let loaded = legacy_segs(raw).and_then(|lsegs| {
            // SAFETY: `bus_dmamap_load_raw`'s contract is that the segments stay allocated
            // (not `bus_dmamem_free`d) until `bus_dmamap_unload`. These are not memory of
            // the tag's `bus_dmamem_alloc` but device addresses the caller names (a
            // controller's doorbell register), which no `bus_dmamem_free` can release; the
            // load only records their bus addresses (and, above the tag's constraint, a
            // bounce page of the map's own) and reads no CPU address. What would read one is
            // `_dmamap_sync`'s cache maintenance and bounce copy through `_ds_vaddr`, which
            // these segments leave 0. So the map may hold these segments only while `raw` is
            // set, and while it is set `sync` calls no `bus_dmamap_sync` (a fence only):
            // `raw` is set below, once `loaded` answered this load's success; on any error, this
            // call's or an earlier step's, `loaded` unloads the map (`dm_nsegs` 0, whatever
            // the tag's load left) before it returns, and `unload` and `load_mbuf` clear
            // `raw` only with the map emptied or loaded again. No path of this map ever
            // dereferences that 0. The map is this value's alone (the `Send` argument), so
            // nothing else loads or syncs it in between.
            unsafe { bus_dmamap_load_raw(self.tag, self.map, &lsegs, size, flags) }
        });
        let n = self.loaded(loaded, segs)?;
        self.raw = true;
        Ok(n)
    }

    /// `bus_dmamap_load(t, map, addr, len, NULL, flags)` of a SCSI transfer's data (the
    /// kernel's vioblk and vioscsi, N7.4c), `flags` being `BUS_DMA_WRITE` toward the device
    /// or `BUS_DMA_READ` from it, with `BUS_DMA_NOWAIT` or `BUS_DMA_WAITOK`; then
    /// `dm_segs[0 .. dm_nsegs]` copied to `segs`.
    fn load(
        &mut self,
        _by: &Owner,
        addr: usize,
        len: usize,
        dir: Dir,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        let mut flags = if nowait {
            BUS_DMA_NOWAIT
        } else {
            BUS_DMA_WAITOK
        };
        flags |= match dir {
            Dir::ToDevice => BUS_DMA_WRITE,
            Dir::FromDevice => BUS_DMA_READ,
        };
        self.raw = false;
        // SAFETY: `bus_dmamap_load`'s contract is that `[addr, addr + len)` is mapped kernel
        // memory that stays allocated until `bus_dmamap_unload` (no process: `p` is `None`).
        // The `Owner` this call needs exists only inside the kernel's `XsMap::load`, which
        // passes the range `XsBox::data_kva` answers for the transfer it is given, `len` no
        // longer than that range, and keeps the transfer (the range's owner: its own buffer,
        // or the buffer `B_BUSY` until the transfer completes, or a dump's range its issuer
        // keeps until then) until its `unload`, which calls this map's `unload` first, or
        // forgets transfer and map together when it is dropped loaded: the range outlives
        // the loaded state. The address is turned back into a pointer with the provenance
        // exposed by the mapping that made it (the kernel's map of that memory).
        let loaded = unsafe {
            bus_dmamap_load(
                self.tag,
                self.map,
                ptr::with_exposed_provenance_mut(addr),
                len,
                None,
                flags,
            )
        };
        self.loaded(loaded, segs)
    }

    fn unload(&mut self) {
        self.raw = false;
        bus_dmamap_unload(self.tag, self.map);
    }

    /// `bus_dmamap_sync`; for a raw load, the barrier alone (`membar_sync()`, the coherent
    /// tag's sync).
    fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        if self.raw {
            fence(Ordering::SeqCst);
            return;
        }
        let has = |o: DmaSync| (ops | o) == ops;
        let mut bits = 0;
        for (o, b) in [
            (DmaSync::PREREAD, BUS_DMASYNC_PREREAD),
            (DmaSync::PREWRITE, BUS_DMASYNC_PREWRITE),
            (DmaSync::POSTREAD, BUS_DMASYNC_POSTREAD),
            (DmaSync::POSTWRITE, BUS_DMASYNC_POSTWRITE),
        ] {
            if has(o) {
                bits |= b;
            }
        }
        bus_dmamap_sync(self.tag, self.map, off, len, bits);
    }
}

impl Drop for LegacyMap {
    /// `bus_dmamap_destroy`.
    fn drop(&mut self) {
        // SAFETY: the map came from `bus_dmamap_create` on this tag and this value is its
        // only holder (see the `Send` argument); dropping the value is its last use.
        unsafe { bus_dmamap_destroy(self.tag, NonNull::from(self.map)) };
    }
}

/// The runs of a raw load as the legacy tag's segments: the bus address and length of each,
/// no CPU address (`_ds_vaddr` 0). `ENOMEM` when the array cannot be had, `EINVAL` for an
/// address past `bus_addr_t`.
#[allow(clippy::needless_update)] // the host double's segment has no other members
fn legacy_segs(raw: &[DmaSeg]) -> Result<Vec<BusDmaSegment>, Errno> {
    let mut lsegs: Vec<BusDmaSegment> = Vec::new();
    lsegs
        .try_reserve_exact(raw.len())
        .map_err(|_| Errno::ENOMEM)?;
    for r in raw {
        lsegs.push(BusDmaSegment {
            ds_addr: usize::try_from(r.addr).map_err(|_| Errno::EINVAL)?,
            ds_len: r.len,
            ..BusDmaSegment::default()
        });
    }
    Ok(lsegs)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the edge (its maps are driven by the kernel drivers' tests over the
    // host's tag).

    use std::assert;

    use super::*;

    #[test]
    fn the_host_tag_answers_not_coherent() {
        // U18: the host's tag maps nothing and keeps the answer it gave before the query.
        assert!(!bus_dma_tag_coherent(BusDmaTag::default()));
    }

    #[test]
    fn a_coherent_view_is_made_once_per_view() {
        // DmaTag::coherent of a tag that is not coherent: the copy's view, the same at every
        // call (cached, no second copy), distinct from the view it was asked of. The key is
        // a leaked word's address, which no other test's offer uses. The views are malloc'd.
        let _g = crate::kern::subr_pool::tests::setup_real_memory();
        let key = ptr::from_ref(Box::leak(Box::new(0u64))).addr();
        let view = crate::dev::pci::pci_native::dma_ref(BusDmaTag::default(), key);
        let copy = view.coherent();
        assert!(!ptr::addr_eq(copy, view));
        assert!(ptr::addr_eq(view.coherent(), copy));
    }
}
/* </TESTS> */

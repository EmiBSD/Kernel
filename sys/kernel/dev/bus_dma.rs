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
 * Copyright (c) 2003-2004 Opsycon AB Sweden.  All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `bus_dma(9)`'s map half in the kernel: a map a driver loads with its own memory for the
//! device ([`DmaMap`], the streaming entries of `struct machine_bus_dma_tag`: `_dmamap_create`,
//! `_dmamap_load`, `_dmamap_load_mbuf`, `_dmamap_load_raw`, `_dmamap_unload`,
//! `_dmamap_sync`, `_dmamap_destroy`), the tag that makes one ([`DmaTag`]), [`MbufMap`], a
//! map that owns the packet it loaded, and [`XsMap`], a map that owns the SCSI transfer
//! whose data it loaded.
//!
//! Upstream: sys/arch/arm64/include/bus.h @ 3ce1f3f79392
//! LZ: sys/arch/arm64/include/bus.rs@e8249449d905
//!
//! The memory half of the tag (`_dmamem_alloc_range` .. `_dmamem_free`) is
//! `hal::dev::dma::DmaMemory`, whose block holds no Rust object. A packet's cluster is one
//! (`kernel::net::mbuf`'s `ClusterBox`), so a loaded packet is never a `DmaBuf`: the map owns
//! the chain instead. A [`Dir::FromDevice`] load hands nothing back until it is unloaded and
//! refuses a chain with a read-only (shared) buffer, so no other mbuf reaches the bytes the
//! device writes and the cluster cannot go back to its pool while the map holds it; a
//! [`Dir::ToDevice`] load lends the packet ([`MbufMap::lent`]: the device only reads, and a
//! write needs `&mut`). [`MbufMap::unload`] itself is safe to call while the device still
//! holds the buffer's descriptor: that the device is done (its slot dequeued, or the device
//! reset) is the driver's order, which the type does not prove. What the device is told (the
//! segments) is protocol; nothing here proves what a device does.
//!
//! A transfer's data ([`XsMap`], N7.4c) is a kernel range, not a Rust object the map can
//! hold: the map holds the transfer instead (`XsBox`), lends nothing of it while loaded, and
//! gives it back only at the unload, so the transfer cannot be completed (`scsi_done`) or
//! freed while the device may reach its data. That the range itself stays valid is the
//! transfer's issuer's: the midlayer's own buffer (`XsData::Owned`) is held with the box; a
//! buffer's pages (`XsData::Buf`, `B_BUSY` until `biodone`) and a dump's range
//! (`XsData::Range`) are valid by their issuers' protocol, which typed pages will make a
//! type.
//!
//! The entries come with their first users: `load_mbuf` with vio(4) (N7.3b); `_dmamap_load`
//! ([`DmaMap::load`]) with vioblk's and vioscsi's `xs->data` (N7.4c), `load_raw` with
//! pciecam's MSI doorbell (N7.5a: the entry, its user at N7.5b), `load_uio` and
//! `_dmamem_mmap` with theirs. Every tag is the kernel's since N7.11c: arm64's
//! (`kernel::dev::arm64::bus_dma::BusDmaTag`, mainbus's and simplebus's) and the IOMMU's that
//! wraps one (`SmmuTag`); until then they were `bsd`'s, behind the `DmaTag`, `DmaMap` and
//! `DmaMemory` bridges. The chain allocated until the unload is [`DmaMap`]'s documented
//! contract (the trust boundary of decision 30's kind), which only [`MbufMap`] can call
//! ([`Owner`]) and which it keeps by owning the chain.
//!
//! ## Deviations
//! - A map's segments live in the caller's array (`dm_segs`, `dm_nsegs`, `dm_mapsize` as
//!   [`MbufMap`]'s own members), which the tag's load writes; the C's live in the tag's map.
//!   `vmstat -m`: the C's map is one `devbuf` block (`bus_dma.c:177`, the map with its
//!   `dm_segs`); here the tag's map charges that block (arm64's tag, its per-segment record,
//!   F4 of N7.11c), the caller's copy of the segments one `temp` block, and the `Box<dyn
//!   DmaMap>` the tag answers one `temp` block (the global allocator's type): `temp`'s
//!   `InUse` and `Requests` count two blocks per [`MbufMap`] or [`XsMap`] and one per map a
//!   caller keeps alone (pciecam's and acpipci's MSI doorbell), which the C does not have.
//! - Stricter than the C: a tag whose load answers more segments than the map has, a segment
//!   longer than `maxsegsz`, or lengths that do not sum to the packet's is `panic(9)` (the
//!   kernel would tell the device memory it does not own), as `DmaBuf::alloc` checks its
//!   provider; a second load of a loaded map is `panic(9)` (the C overwrites the map); a
//!   loaded map dropped is a driver bug: it is not unloaded, the packet and the map are
//!   forgotten (memory a device may still write is never reused) and the first such drop
//!   says so; a receive's chain with a read-only (shared) buffer is refused with `EINVAL`
//!   (the C loads it, and the other holder then reads what the device writes): a walk of the
//!   chain before the tag's own, one buffer for a receive cluster.
//! - An [`XsMap`] load of zero bytes loads nothing and keeps the transfer, its segments
//!   empty (arm64's `_dmamap_load` of `buflen` 0 answers one segment with a stale address
//!   and length, `arch/arm64/arm64/bus_dma.c:272-300`, which a driver then hands the
//!   device); a length past the transfer's data, or a transfer without data, is `EINVAL`
//!   with the transfer back (the C trusts `datalen`); a second load or park of a map that
//!   holds a transfer is `panic(9)`; a loaded [`XsMap`] dropped forgets its transfer and
//!   map and says so once, as [`MbufMap`]'s rule.
//! - A raw load ([`DmaMap::load_raw`]) takes bus addresses alone, no CPU address (the C's
//!   `_ds_vaddr`): its users are a device's register (the MSI doorbell) and memory no CPU
//!   code copies through the map. So an implementer records that its map holds a raw load
//!   and its `sync` of such a map only fences: no cache operation and no bounce copy, which
//!   would go through a CPU address the map does not have (the trait's contract).
//!
//! ## Redesign
//! - LZ's `struct bus_dmamap` was the tag's own record, a `&'static` the driver kept beside
//!   the mbuf it loaded (two parallel arrays in the driver, `viq_rxdmamaps` and
//!   `viq_rxmbufs`), loaded and destroyed by `unsafe fn`s whose contract was the driver's to
//!   keep; here a map is a `Box<dyn DmaMap>` its tag made, inside an [`MbufMap`] that holds
//!   the loaded chain (the C's `viq_*mbufs[i]`) and hands it back at the unload, the map's
//!   drop being `_dmamap_destroy`.
//! - N7.10a.h: the C's one `bus_dma_tag_t` holds both halves (`bus_dmamem_alloc` and
//!   `bus_dmamap_create` take the same tag), so [`DmaTag::memory`] answers the tag's memory
//!   half: a PCI front takes `pa.dmat` and asks it for the memory its controller's rings and
//!   transfer buffers come from (USB's, N7.10a), rather than a second member of `PciArgs`
//!   that would have to agree with the first.
//! - N7.11a: a bus that knows its devices snoop the CPU's caches copies its tag with
//!   `BUS_DMA_COHERENT` set (arm64's acpi(4) for a device whose `_CCA` says so,
//!   `acpi_machdep.c:64-70`; mainbus and simplebus for a `dma-coherent` node), a copy LZ made
//!   by hand in each bus over the machine's `struct machine_bus_dma_tag`. Here the tag makes
//!   its own coherent copy, [`DmaTag::coherent`], so the bus never reads the tag's members.
//! - LZ's vioblk and vioscsi loaded `xs->data` (a raw pointer) into a map beside a request
//!   that kept `vr_xs` as another raw pointer; here an [`XsMap`] owns the transfer from the
//!   load (or [`XsMap::park`], for a command without data) to the unload.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::dev::dma::{DmaMemory, DmaSeg, DmaSync};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArray};
use sysdefs::base::errno::Errno;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::scsi::scsiconf::XsBox;
use crate::net::mbuf::{Mbuf, MbufBox};

/// `bus_dmamap_create`'s arguments, the flags named (`DmaReq`'s rule).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the C's BUS_DMA_* bits, one field each, as bus_dmamap_create takes them"
)]
pub struct MapReq {
    /// `size`: the largest transfer the map loads.
    pub size: usize,
    /// `nsegments`: the most segments a load may use.
    pub nsegments: usize,
    /// `maxsegsz`: the longest segment.
    pub maxsegsz: usize,
    /// `boundary`: a power of two no segment crosses (0: none).
    pub boundary: usize,
    /// `BUS_DMA_NOWAIT`: fail rather than sleep for memory.
    pub nowait: bool,
    /// `BUS_DMA_ALLOCNOW`: what a bounce needs taken now.
    pub allocnow: bool,
    /// `BUS_DMA_64BIT`: the device reaches every address (no bounce for high memory).
    pub dma64: bool,
}

/// A load's direction, the flag `bus_dmamap_load_mbuf` takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// `BUS_DMA_WRITE`: the device reads the memory (a transmit).
    ToDevice,
    /// `BUS_DMA_READ`: the device writes the memory (a receive).
    FromDevice,
}

/// The proof that the caller of [`DmaMap::load_mbuf`] is an [`MbufMap`], which keeps the
/// chain allocated and unchanged until it unloads, and that the caller of [`DmaMap::load`]
/// is an [`XsMap`], which keeps the transfer owning the range until it unloads; no other
/// module can make one.
pub struct Owner(());

/// `bus_dmamap_t`: a map a tag made (the C's `struct bus_dmamap` with its tag's functions).
/// Its drop is `_dmamap_destroy`.
pub trait DmaMap: Send {
    /// `_dmamap_load_mbuf(t, map, m, flags)`: the packet `m` loaded for a transfer `dir`
    /// (`BUS_DMA_NOWAIT` with `nowait`); its segments written to `segs` (at least the map's
    /// `nsegments` long), their count the answer (`dm_nsegs`). `EINVAL` when the packet is
    /// longer than the map, `EFBIG` when it needs more segments, the map empty after an
    /// error. The contract: the chain stays allocated and its data unchanged until
    /// [`DmaMap::unload`] (`by` shows the caller keeps it).
    fn load_mbuf(
        &mut self,
        by: &Owner,
        m: &Mbuf,
        dir: Dir,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno>;

    /// `_dmamap_load_raw(t, map, raw, nsegs, size, flags)`: the first `size` bytes of the
    /// runs `raw` (addresses as the CPU sees them: the frames of memory the caller owns, or
    /// a device's register such as an MSI controller's doorbell; never a lent
    /// `DmaBlock::seg`, which is already the device's address, an IOVA behind an IOMMU)
    /// loaded for the device
    /// (`BUS_DMA_NOWAIT` with `nowait`); their bus addresses (an IOMMU's translation, or the
    /// same) written to `segs` (at least the map's `nsegments` long), their count the answer.
    /// `EINVAL` when `raw` has more runs than the map has segments, `size` is larger than
    /// the map, or the load needs more segments (`bus_dma.c:496-497`; an IOMMU's tag may
    /// answer its own errors); the map empty after an error.
    /// The contract: the memory stays the device's until [`DmaMap::unload`] (the runs are
    /// not Rust objects: what the device then reaches is protocol, the module's doc).
    ///
    /// The implementer's side: the runs carry no CPU address (the C's `_ds_vaddr`), so the
    /// map records that it holds a raw load (set here on success only; cleared by
    /// [`DmaMap::unload`] and on entry to every load, raw or not, with the map emptied on
    /// every error path of that load, so a refused load never leaves the previous raw
    /// load's segments behind unmarked), and a [`DmaMap::sync`] of a raw load only fences
    /// (a barrier): no cache maintenance and no bounce copy, which would reach memory
    /// through an address the map does not have.
    fn load_raw(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno>;

    /// `_dmamap_load(t, map, buf, buflen, NULL, flags)`: `len` bytes of kernel memory at
    /// `addr` loaded for a transfer `dir` (`BUS_DMA_NOWAIT` with `nowait`); its segments
    /// written to `segs` (at least the map's `nsegments` long), their count the answer.
    /// `EINVAL` when `len` is larger than the map, `EFBIG` when it needs more segments; the
    /// map empty after an error, and no longer a raw load (as [`DmaMap::load_mbuf`]). The
    /// contract: the range is mapped kernel memory that stays allocated until
    /// [`DmaMap::unload`] (`by` shows the caller is an [`XsMap`], which holds the transfer
    /// that owns the range until it unloads).
    fn load(
        &mut self,
        by: &Owner,
        addr: usize,
        len: usize,
        dir: Dir,
        nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno>;

    /// `_dmamap_unload`: the map no longer describes a transfer.
    fn unload(&mut self);

    /// `_dmamap_sync(t, map, off, len, ops)`: `[off, off + len)` of the loaded memory made
    /// consistent for `ops` (the cache operations and the bounce copies: the tag's whole
    /// function).
    fn sync(&self, off: usize, len: usize, ops: DmaSync);
}

/// A device's DMA tag (`bus_dma_tag_t`): made once by its bus (a PCI host bridge, the IOMMU in
/// front of it, an FDT node's offer) and leaked, as the C's, which nobody frees. Moved here
/// from `kernel::dev::pci::pcivar` at N7.3d, when an FDT node's driver (virtio_mmio) took one.
pub type DmaRef = &'static dyn DmaTag;

/// `bus_dma_tag_t`: what makes a [`DmaMap`], and the same tag's memory half.
pub trait DmaTag: Sync + 'static {
    /// `_dmamap_create(t, size, nsegments, maxsegsz, boundary, flags, &map)`.
    fn map_create(&self, req: &MapReq) -> Result<Box<dyn DmaMap>, Errno>;

    /// The tag's `_dmamem_alloc_range` .. `_dmamem_free`: what `hal::dev::dma::DmaBuf::alloc`
    /// takes for memory this tag's device reaches (`bus_dmamem_alloc(pa->pa_dmat, ..)`).
    /// Tags are leaked (`DmaRef`), so the answer lives as long.
    fn memory(&'static self) -> &'static dyn DmaMemory;

    /// The tag's copy with `BUS_DMA_COHERENT` set, for the devices of a bus that snoops the
    /// CPU's caches (arm64's `*sc->sc_cc_dmat = *faa->fa_dmat; sc->sc_cc_dmat->_flags |=
    /// BUS_DMA_COHERENT`, `acpi_machdep.c:64-70`): the same tag, whose syncs of memory that
    /// does not bounce are a barrier alone. Leaked, as the C's `malloc`'d copy, which nobody
    /// frees; a tag that is coherent already may answer itself (setting the flag again
    /// changes nothing).
    fn coherent(&'static self) -> DmaRef;

    /// For an IOMMU's tag, the tag it translates over (the entries the C's copy of a tag
    /// keeps from the tag it copied); `None` for a tag that translates nothing. An IOMMU
    /// handed one of its own kind's tags wraps that tag's parent instead, so a buffer is
    /// translated once.
    fn iommu_parent(&self) -> Option<DmaRef> {
        None
    }
}

/// What an [`MbufMap`] holds.
enum Held {
    /// Nothing loaded (`viq_*mbufs[i] == NULL`).
    Empty,
    /// A receive: the device may write the chain; nothing is lent until the unload.
    FromDevice(MbufBox),
    /// A transmit: the device reads the chain, which is lent ([`MbufMap::lent`]).
    ToDevice(MbufBox),
}

/// A map and the packet loaded in it: the C's `bus_dmamap_t` beside its `struct mbuf *` (the
/// parallel arrays of a driver's ring), the packet owned by the map while it is loaded.
pub struct MbufMap {
    /// The tag's map (`_dmamap_destroy` at its drop).
    map: Box<dyn DmaMap>,
    /// `dm_segs`, `nsegments` long.
    segs: MArray<DmaSeg>,
    /// `dm_nsegs`.
    nsegs: usize,
    /// `dm_mapsize`.
    mapsize: usize,
    /// `maxsegsz`, to check the tag's answer.
    maxsegsz: usize,
    /// The loaded packet.
    held: Held,
}

/// `M_TEMP` (`sys/malloc.h`): the caller's copy of the segments ([`MbufMap`], [`XsMap`]).
const M_TEMP: i32 = 127;

/// The first drop of a loaded map has said so (once for the kernel's life).
static DROPPED_LOADED: AtomicBool = AtomicBool::new(false);

impl MbufMap {
    /// `bus_dmamap_create(tag, ..)`: an empty map for packets of up to `req.size` bytes in up
    /// to `req.nsegments` segments; the tag's error, or `ENOMEM` for the segment array.
    pub fn create(tag: &dyn DmaTag, req: &MapReq) -> Result<MbufMap, Errno> {
        let flags = if req.nowait { M_NOWAIT } else { M_WAITOK };
        let segs = MArray::new(M_TEMP, flags, req.nsegments, |_| DmaSeg::default())
            .ok_or(Errno::ENOMEM)?;
        let map = tag.map_create(req)?;
        Ok(MbufMap {
            map,
            segs,
            nsegs: 0,
            mapsize: 0,
            maxsegsz: req.maxsegsz,
            held: Held::Empty,
        })
    }

    /// `bus_dmamap_load_mbuf(t, map, m, (dir) | (nowait ? BUS_DMA_NOWAIT : 0))`: the packet
    /// `m` loaded and kept until [`MbufMap::unload`]; the tag's error with the packet back
    /// (`EFBIG`: the caller may defragment it and load again), and `EINVAL` for a
    /// [`Dir::FromDevice`] chain with a read-only buffer (one another mbuf shares: it would
    /// read what the device writes). `panic(9)` when the map is loaded already or the tag's
    /// answer is not the packet's (the module's deviations).
    #[allow(
        clippy::result_large_err,
        reason = "a packet the tag refused goes back to the caller whole, as the C's stays the caller's"
    )]
    pub fn load(&mut self, m: MbufBox, dir: Dir, nowait: bool) -> Result<(), (MbufBox, Errno)> {
        if !matches!(self.held, Held::Empty) {
            kpanic(format_args!("bus_dmamap_load_mbuf: the map is loaded"));
        }
        if dir == Dir::FromDevice {
            let mut cur = Some(&*m);
            while let Some(b) = cur {
                if b.is_readonly() {
                    return Err((m, Errno::EINVAL));
                }
                cur = b.m_next.get();
            }
        }
        let n = match self
            .map
            .load_mbuf(&Owner(()), &m, dir, nowait, &mut self.segs)
        {
            Ok(n) => n,
            Err(e) => return Err((m, e)),
        };
        let len = usize::try_from(m.m_pkthdr().len.get()).unwrap_or(usize::MAX);
        let segs = self.segs.get(..n).unwrap_or_default();
        let sum: usize = segs.iter().map(|s| s.len).sum();
        if n == 0 || segs.len() != n || segs.iter().any(|s| s.len > self.maxsegsz) || sum != len {
            kpanic(format_args!(
                "bus_dmamap_load_mbuf: the tag gave {n} segments of {sum} bytes for {len}"
            ));
        }
        self.nsegs = n;
        self.mapsize = len;
        self.held = match dir {
            Dir::ToDevice => Held::ToDevice(m),
            Dir::FromDevice => Held::FromDevice(m),
        };
        Ok(())
    }

    /// The map holds a packet (`viq_*mbufs[i] != NULL`).
    pub fn is_loaded(&self) -> bool {
        !matches!(self.held, Held::Empty)
    }

    /// `dm_segs[0 .. dm_nsegs]`: what the device is told.
    pub fn segs(&self) -> &[DmaSeg] {
        self.segs.get(..self.nsegs).unwrap_or_default()
    }

    /// `dm_mapsize`.
    pub fn mapsize(&self) -> usize {
        self.mapsize
    }

    /// The packet of a [`Dir::ToDevice`] load (the device only reads it): `bpf_mtap`'s after
    /// the commit. `None` for a receive or an empty map.
    pub fn lent(&self) -> Option<&Mbuf> {
        match &self.held {
            Held::ToDevice(m) => Some(m),
            Held::FromDevice(_) | Held::Empty => None,
        }
    }

    /// `bus_dmamap_sync(t, map, 0, map->dm_mapsize, ops)`.
    pub fn sync(&self, ops: DmaSync) {
        self.map.sync(0, self.mapsize, ops);
    }

    /// `bus_dmamap_unload`, and the packet back (`None`: nothing was loaded).
    pub fn unload(&mut self) -> Option<MbufBox> {
        let held = core::mem::replace(&mut self.held, Held::Empty);
        let m = match held {
            Held::Empty => return None,
            Held::FromDevice(m) | Held::ToDevice(m) => m,
        };
        self.map.unload();
        self.nsegs = 0;
        self.mapsize = 0;
        Some(m)
    }
}

impl Drop for MbufMap {
    /// `_dmamap_destroy` of an empty map; a loaded one is forgotten with its packet (the
    /// module's deviations).
    fn drop(&mut self) {
        let held = core::mem::replace(&mut self.held, Held::Empty);
        if let Held::FromDevice(m) | Held::ToDevice(m) = held {
            forget_loaded(m);
            core::mem::forget(core::mem::replace(&mut self.map, Box::new(Forgotten)));
            if !DROPPED_LOADED.swap(true, Ordering::Relaxed) {
                printf(format_args!(
                    "bus_dma: a loaded map dropped; its packet and map are kept\n"
                ));
            }
        }
    }
}

/// The packet of a loaded map dropped: never freed (memory a device may still write is never
/// reused).
#[cfg(not(test))]
fn forget_loaded(m: MbufBox) {
    core::mem::forget(m);
}

/// Host tests: the packet of a loaded map dropped is kept aside instead of forgotten, so the
/// test that drops one takes it back ([`forgotten_take`]) and frees it: the mbuf pools' counts
/// outlive every test (testing.md) and `net::mbuf`'s tests require them at 0.
#[cfg(test)]
fn forget_loaded(m: MbufBox) {
    FORGOTTEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(m);
}

/// Host tests: the packets [`forget_loaded`] kept aside.
#[cfg(test)]
static FORGOTTEN: std::sync::Mutex<std::vec::Vec<MbufBox>> =
    std::sync::Mutex::new(std::vec::Vec::new());

/// Host tests: the packets of the loaded maps dropped so far, taken back.
#[cfg(test)]
fn forgotten_take() -> std::vec::Vec<MbufBox> {
    core::mem::take(
        &mut *FORGOTTEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// A map and the SCSI transfer whose data it loaded: the C's `vr_payload` (or `vr_data`)
/// beside `vr_xs`, the transfer owned by the map from the load to the unload. Nothing of the
/// transfer is lent while it is held, so it cannot be completed or freed while the device
/// may reach its data; [`XsMap::unload`] is the only way back. A transfer without data is
/// held too ([`XsMap::park`]: SYNCHRONIZE CACHE, TEST UNIT READY), so a driver's slot keeps
/// every transfer it sent in one place.
pub struct XsMap {
    /// The tag's map (`_dmamap_destroy` at its drop).
    map: Box<dyn DmaMap>,
    /// `dm_segs`, `nsegments` long.
    segs: MArray<DmaSeg>,
    /// `dm_nsegs`.
    nsegs: usize,
    /// `dm_mapsize`.
    mapsize: usize,
    /// `maxsegsz`, to check the tag's answer.
    maxsegsz: usize,
    /// The transfer held, loaded or parked.
    held: Option<XsBox>,
    /// The tag's map holds `held`'s data (a load of at least one byte succeeded).
    loaded: bool,
}

/// The first drop of a loaded [`XsMap`] has said so (once for the kernel's life).
static DROPPED_LOADED_XS: AtomicBool = AtomicBool::new(false);

impl XsMap {
    /// `bus_dmamap_create(tag, ..)`: an empty map for transfers of up to `req.size` bytes in
    /// up to `req.nsegments` segments; the tag's error, or `ENOMEM` for the segment array.
    pub fn create(tag: &dyn DmaTag, req: &MapReq) -> Result<XsMap, Errno> {
        let flags = if req.nowait { M_NOWAIT } else { M_WAITOK };
        let segs = MArray::new(M_TEMP, flags, req.nsegments, |_| DmaSeg::default())
            .ok_or(Errno::ENOMEM)?;
        let map = tag.map_create(req)?;
        Ok(XsMap {
            map,
            segs,
            nsegs: 0,
            mapsize: 0,
            maxsegsz: req.maxsegsz,
            held: None,
            loaded: false,
        })
    }

    /// `bus_dmamap_load(t, map, xs->data, len, NULL, (dir) | BUS_DMA_NOWAIT)`, never sleeping:
    /// vioblk(4) and vioscsi(4) load so in the C; mpi(4), nvme(4) and ahci(4) sleep in the C
    /// unless the transfer says not to (`SCSI_NOSLEEP`, `ATA_F_NOWAIT`) and load here under
    /// their `IPL_BIO` locks, a deviation of each: the first `len` bytes of `xs`'s data loaded and `xs` kept
    /// until [`XsMap::unload`]. `len` 0 keeps `xs` with nothing loaded (the module's
    /// deviations). `EINVAL` with the transfer back when it has no data or `len` is past it
    /// (stricter than the C, which trusts `datalen`); the tag's error with the transfer
    /// back. `panic(9)` when the map holds a transfer already or the tag's answer is not the
    /// range's (the module's deviations).
    #[allow(
        clippy::result_large_err,
        reason = "a transfer the tag refused goes back to the caller whole, as the C's stays the driver's"
    )]
    pub fn load(&mut self, xs: XsBox, len: usize, dir: Dir) -> Result<(), (XsBox, Errno)> {
        if self.held.is_some() {
            kpanic(format_args!("bus_dmamap_load: the map holds a transfer"));
        }
        let Some((addr, avail)) = xs.data_kva() else {
            return Err((xs, Errno::EINVAL));
        };
        if len > avail {
            return Err((xs, Errno::EINVAL));
        }
        if len == 0 {
            self.held = Some(xs);
            return Ok(());
        }
        let n = match self
            .map
            .load(&Owner(()), addr, len, dir, true, &mut self.segs)
        {
            Ok(n) => n,
            Err(e) => return Err((xs, e)),
        };
        let segs = self.segs.get(..n).unwrap_or_default();
        let sum: usize = segs.iter().map(|s| s.len).sum();
        if n == 0 || segs.len() != n || segs.iter().any(|s| s.len > self.maxsegsz) || sum != len {
            kpanic(format_args!(
                "bus_dmamap_load: the tag gave {n} segments of {sum} bytes for {len}"
            ));
        }
        self.nsegs = n;
        self.mapsize = len;
        self.loaded = true;
        self.held = Some(xs);
        Ok(())
    }

    /// Keeps a transfer that has no data for the device (nothing loaded): the slot's
    /// `vr_xs`. `panic(9)` when the map holds a transfer already.
    pub fn park(&mut self, xs: XsBox) {
        if self.held.is_some() {
            kpanic(format_args!("XsMap::park: the map holds a transfer"));
        }
        self.held = Some(xs);
    }

    /// The map holds a transfer, loaded or parked.
    pub fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// `dm_segs[0 .. dm_nsegs]`: what the device is told (empty for a parked transfer).
    pub fn segs(&self) -> &[DmaSeg] {
        self.segs.get(..self.nsegs).unwrap_or_default()
    }

    /// `dm_mapsize`.
    pub fn mapsize(&self) -> usize {
        self.mapsize
    }

    /// `bus_dmamap_sync(t, map, 0, map->dm_mapsize, ops)`; nothing when no data is loaded.
    pub fn sync(&self, ops: DmaSync) {
        if self.loaded {
            self.map.sync(0, self.mapsize, ops);
        }
    }

    /// `bus_dmamap_unload` when data is loaded, and the transfer back (`None`: the map held
    /// none). The device must be done with the range: its slot dequeued, or the device
    /// reset (the driver's order, as [`MbufMap::unload`]'s).
    pub fn unload(&mut self) -> Option<XsBox> {
        let xs = self.held.take()?;
        if self.loaded {
            self.map.unload();
            self.loaded = false;
        }
        self.nsegs = 0;
        self.mapsize = 0;
        Some(xs)
    }
}

impl Drop for XsMap {
    /// `_dmamap_destroy` of an empty map; a loaded one is forgotten with its transfer (the
    /// module's deviations), a parked transfer dropped (no device memory is involved).
    fn drop(&mut self) {
        let held = self.held.take();
        if self.loaded {
            core::mem::forget(held);
            core::mem::forget(core::mem::replace(&mut self.map, Box::new(Forgotten)));
            if !DROPPED_LOADED_XS.swap(true, Ordering::Relaxed) {
                printf(format_args!(
                    "bus_dma: a loaded map dropped; its transfer and map are kept\n"
                ));
            }
        }
    }
}

/// What a loaded [`MbufMap`]'s or [`XsMap`]'s drop leaves in place of the map it forgets (a
/// box of a zero-sized type allocates nothing); never called.
struct Forgotten;

impl DmaMap for Forgotten {
    fn load_mbuf(
        &mut self,
        _by: &Owner,
        _m: &Mbuf,
        _dir: Dir,
        _nowait: bool,
        _segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn load_raw(
        &mut self,
        _raw: &[DmaSeg],
        _size: usize,
        _nowait: bool,
        _segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn load(
        &mut self,
        _by: &Owner,
        _addr: usize,
        _len: usize,
        _dir: Dir,
        _nowait: bool,
        _segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn unload(&mut self) {}
    fn sync(&self, _off: usize, _len: usize, _ops: DmaSync) {}
}

/// The boot's check of `bus_dma(9)` over the machine's own tag (arm64's `mainbus_dma_tag`,
/// called by `cpu_configure` once it exists; `bsd`'s `selftest::bus_dma_check` stays amd64's
/// until N10): four pages of DMA memory aligned to their size, loaded raw by maps of
/// different shapes (coalesced into one segment, split at `maxsegsz` and at a boundary,
/// refused when the map has too few segments); two pages of kernel memory from an odd
/// offset through `_dmamap_load`, synced; an mbuf chain through an [`MbufMap`], synced; the
/// coherent copy's map synced; the tag's memory and its coherent copy's, written and read
/// back through each sync. Prints `selftest: bus_dma ok (..)` or the first failure.
#[cfg(any(test, feature = "qemu"))]
pub fn bus_dma_selftest(tag: DmaRef) {
    use alloc::vec::Vec;
    use hal::dev::dma::{DmaBuf, DmaReq};
    use sysdefs::base::param::PAGE_SIZE;

    use crate::net::mbuf::{M_DONTWAIT, MT_DATA, m_copyback, m_freem, m_gethdr};

    /// A raw load's shape: `(maxsegsz, boundary, nsegments)` and its expected segments.
    type Shape<'a> = (usize, usize, usize, &'a [(u64, usize)]);
    const P: usize = PAGE_SIZE;
    let size = 4 * P;
    let mut failed: Option<&str> = None;
    let mut fail = |what: &'static str| {
        if failed.is_none() {
            failed = Some(what);
        }
    };
    let req = |maxsegsz: usize, boundary: usize, nsegments: usize| MapReq {
        size,
        nsegments,
        maxsegsz,
        boundary,
        nowait: true,
        ..MapReq::default()
    };

    let mem = DmaReq {
        size,
        align: size,
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    let Ok(buf) = DmaBuf::alloc(tag.memory(), &mem) else {
        printf(format_args!(
            "selftest: bus_dma FAILED (bus_dmamem_alloc)\n"
        ));
        return;
    };
    let seg = buf.seg();
    if seg.len != size || seg.addr % size as u64 != 0 {
        fail("bus_dmamem_alloc segments");
    }

    // Each shape: (maxsegsz, boundary, nsegments) and the segments the raw load must give,
    // as (offset into the memory, length).
    let shapes: [Shape<'_>; 3] = [
        (size, 0, 4, &[(0, size)]),
        (
            P,
            0,
            4,
            &[(0, P), (P as u64, P), (2 * P as u64, P), (3 * P as u64, P)],
        ),
        (size, 2 * P, 4, &[(0, 2 * P), (2 * P as u64, 2 * P)]),
    ];
    let mut segs = [DmaSeg::default(); 4];
    let mut maps: Vec<Box<dyn DmaMap>> = Vec::new();
    for (maxsegsz, boundary, nsegments, want) in shapes {
        let Ok(mut map) = tag.map_create(&req(maxsegsz, boundary, nsegments)) else {
            fail("bus_dmamap_create");
            continue;
        };
        match map.load_raw(&[seg], size, true, &mut segs) {
            Ok(n) => {
                let got = segs[..n].iter().map(|s| (s.addr - seg.addr, s.len));
                if !got.eq(want.iter().copied()) {
                    fail("bus_dmamap_load_raw segments");
                }
            }
            Err(_) => fail("bus_dmamap_load_raw"),
        }
        map.unload();
        maps.push(map);
    }

    // A map with one segment of a page cannot take four pages.
    match tag.map_create(&req(P, 0, 1)) {
        Ok(mut small) => {
            if small.load_raw(&[seg], size, true, &mut segs).is_ok() {
                fail("bus_dmamap_load_raw overflow");
            }
            maps.push(small);
        }
        Err(_) => fail("bus_dmamap_create (small)"),
    }

    // Two pages of kernel memory from offset 100: one segment at most a page each through the
    // paged map, the length whole; synced as a read and back; then through the coherent copy.
    let by = Owner(());
    match MArray::new(crate::dev::device::M_DEVBUF, M_NOWAIT, 2 * P + 100, |_| 0u8) {
        Some(lin) => {
            let addr = lin.as_ptr().addr() + 100;
            let check = |r: Result<usize, Errno>, segs: &[DmaSeg], most: usize| {
                r.is_ok_and(|n| {
                    segs[..n].iter().all(|s| s.len <= most)
                        && segs[..n].iter().map(|s| s.len).sum::<usize>() == 2 * P
                })
            };
            if let Some(paged) = maps.get_mut(1) {
                let r = paged.load(&by, addr, 2 * P, Dir::FromDevice, true, &mut segs);
                if !check(r, &segs, P) {
                    fail("bus_dmamap_load (maxsegsz)");
                }
                paged.sync(0, 2 * P, DmaSync::PREREAD | DmaSync::PREWRITE);
                paged.sync(0, 2 * P, DmaSync::POSTREAD);
                paged.unload();
            }
            match tag.coherent().map_create(&req(size, 0, 4)) {
                Ok(mut c) => {
                    let r = c.load(&by, addr, 2 * P, Dir::ToDevice, true, &mut segs);
                    if !check(r, &segs, size) {
                        fail("bus_dmamap_load (coherent)");
                    }
                    c.sync(0, 2 * P, DmaSync::PREWRITE);
                    c.sync(0, 2 * P, DmaSync::POSTWRITE);
                    c.unload();
                }
                Err(_) => fail("bus_dmamap_create (coherent)"),
            }
        }
        None => fail("malloc"),
    }

    // An mbuf chain.
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    match (
        m_gethdr(M_DONTWAIT, MT_DATA),
        MbufMap::create(tag, &req(size, 0, 8)),
    ) {
        (Some(mut m), Ok(mut mm)) => {
            if m_copyback(&mut m, 0, &data, M_DONTWAIT).is_err() {
                fail("m_copyback");
            }
            let m = match mm.load(m, Dir::ToDevice, true) {
                Ok(()) => {
                    let total: usize = mm.segs().iter().map(|s| s.len).sum();
                    if mm.mapsize() != 3000 || total != 3000 {
                        fail("bus_dmamap_load_mbuf");
                    }
                    mm.sync(DmaSync::PREWRITE);
                    mm.sync(DmaSync::POSTWRITE);
                    mm.unload()
                }
                Err((m, _)) => {
                    fail("bus_dmamap_load_mbuf");
                    Some(m)
                }
            };
            let mut next = m;
            while let Some(m) = next {
                next = m_freem(m);
            }
        }
        _ => fail("m_gethdr"),
    }

    let nmaps = maps.len();
    drop(maps);
    drop(buf);

    // The tag's memory and its coherent copy's: two pages, zeroed, the first and last words
    // and a copy across the page boundary written and read back through each sync.
    let two = DmaReq {
        size: 2 * P,
        align: P,
        nowait: true,
        zero: true,
        ..DmaReq::default()
    };
    for (mem, what, unzeroed) in [
        (tag.memory(), "DmaBuf", "DmaBuf not zeroed"),
        (
            tag.coherent().memory(),
            "DmaBuf (coherent)",
            "DmaBuf (coherent) not zeroed",
        ),
    ] {
        let Ok(mut b) = DmaBuf::alloc(mem, &two) else {
            fail(what);
            continue;
        };
        let last = b.len() - size_of::<u64>();
        let zeroed = b.read::<u64>(8) == 0;
        b.write::<u64>(0, 0x0123_4567_89ab_cdef);
        b.write::<u64>(last, !0x0123_4567_89ab_cdef);
        let pattern: [u8; 64] = core::array::from_fn(|i| i as u8 ^ 0xa5);
        b.copy_in(P - 32, &pattern);
        for ops in [
            DmaSync::PREREAD | DmaSync::PREWRITE,
            DmaSync::POSTREAD,
            DmaSync::PREWRITE,
            DmaSync::POSTWRITE,
        ] {
            b.sync(0, b.len(), ops);
        }
        let mut back = [0u8; 64];
        b.copy_out(P - 32, &mut back);
        if !zeroed {
            fail(unzeroed);
        }
        if b.read::<u64>(0) != 0x0123_4567_89ab_cdef
            || b.read::<u64>(last) != !0x0123_4567_89ab_cdef
            || back != pattern
        {
            fail(what);
        }
    }

    match failed {
        None => printf(format_args!(
            "selftest: bus_dma ok ({} maps, {} pages at {:#x})\n",
            nmaps,
            size / P,
            seg.addr
        )),
        Some(what) => printf(format_args!("selftest: bus_dma FAILED ({what})\n")),
    }
}

/// Host tests and benches: a tag whose maps load a chain as one segment per page of each
/// mbuf's data (the data's own addresses as the bus's), counting what is asked; after `skip`
/// more creates that succeed, `fail` refuses that many with `ENOMEM`; `lie` makes the next
/// load answer one byte more than the packet. A raw load answers each run's pages with
/// `iova` added to their addresses (an IOMMU's translation; 0: none). A range's load
/// answers its pages as the bus's addresses; `refuse_load` makes the next one fail.
#[cfg(any(test, feature = "doubles"))]
pub struct FakeDmaTag {
    /// Maps made.
    pub creates: core::sync::atomic::AtomicUsize,
    /// Maps dropped.
    pub destroys: core::sync::atomic::AtomicUsize,
    /// Loads that succeeded.
    pub loads: core::sync::atomic::AtomicUsize,
    /// Unloads.
    pub unloads: core::sync::atomic::AtomicUsize,
    /// Syncs, with their operations' `|`.
    pub syncs: core::sync::atomic::AtomicUsize,
    /// Syncs of a raw load: only a fence (the trait's contract for `load_raw`).
    pub fences: core::sync::atomic::AtomicUsize,
    /// Creates still to refuse.
    pub fail: core::sync::atomic::AtomicUsize,
    /// Creates still to grant before `fail` applies.
    pub skip: core::sync::atomic::AtomicUsize,
    /// The next load answers a byte too many.
    pub lie: AtomicBool,
    /// What a raw load adds to an address (an IOMMU's window).
    pub iova: core::sync::atomic::AtomicU64,
    /// The next raw load refused (`EFBIG`), as a tag out of segments or IOMMU space.
    pub refuse_raw: AtomicBool,
    /// The tag's memory half ([`DmaTag::memory`]): leaked host pages.
    pub mem: FakeDma,
    /// The next range's load refused (`ENOMEM`), as a tag out of bounce pages.
    pub refuse_load: AtomicBool,
    /// It is a coherent copy ([`DmaTag::coherent`]); the copy of a tag that is not, made
    /// once, its first call's.
    pub coherent: AtomicBool,
    /// The coherent copy [`DmaTag::coherent`] made of it.
    copy: hal::sync::once::OnceStatic<DmaRef>,
}

#[cfg(any(test, feature = "doubles"))]
impl FakeDmaTag {
    /// A tag, leaked (maps hold it for good).
    pub fn make() -> &'static FakeDmaTag {
        use core::sync::atomic::AtomicUsize;
        Box::leak(Box::new(FakeDmaTag {
            creates: AtomicUsize::new(0),
            destroys: AtomicUsize::new(0),
            loads: AtomicUsize::new(0),
            unloads: AtomicUsize::new(0),
            syncs: AtomicUsize::new(0),
            fences: AtomicUsize::new(0),
            fail: AtomicUsize::new(0),
            skip: AtomicUsize::new(0),
            lie: AtomicBool::new(false),
            iova: core::sync::atomic::AtomicU64::new(0),
            refuse_raw: AtomicBool::new(false),
            mem: FakeDma::new(),
            refuse_load: AtomicBool::new(false),
            coherent: AtomicBool::new(false),
            copy: hal::sync::once::OnceStatic::new(),
        }))
    }
}

#[cfg(any(test, feature = "doubles"))]
impl DmaTag for &'static FakeDmaTag {
    fn map_create(&self, req: &MapReq) -> Result<Box<dyn DmaMap>, Errno> {
        let dec = |n: usize| n.checked_sub(1);
        if self
            .skip
            .try_update(Ordering::Relaxed, Ordering::Relaxed, dec)
            .is_err()
            && self
                .fail
                .try_update(Ordering::Relaxed, Ordering::Relaxed, dec)
                .is_ok()
        {
            return Err(Errno::ENOMEM);
        }
        self.creates.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(FakeMap {
            tag: self,
            req: *req,
            raw: false,
        }))
    }

    fn memory(&'static self) -> &'static dyn DmaMemory {
        let tag: &'static FakeDmaTag = self;
        &tag.mem
    }

    /// Itself when it is a coherent copy; otherwise its copy, a fresh tag marked coherent,
    /// made at the first call (the counters are the copy's own).
    fn coherent(&'static self) -> DmaRef {
        let tag: &'static FakeDmaTag = self;
        if tag.coherent.load(Ordering::Relaxed) {
            return self;
        }
        if let Some(&copy) = tag.copy.get() {
            return copy;
        }
        let c = FakeDmaTag::make();
        c.coherent.store(true, Ordering::Relaxed);
        let copy: DmaRef = Box::leak(Box::new(c));
        // A test's tag is asked from one thread: no other call set the slot meanwhile.
        match tag.copy.set(copy) {
            Ok(()) => copy,
            Err(_) => tag.copy.get().copied().unwrap_or(copy),
        }
    }
}

/// Host tests and benches: DMA memory of leaked host pages (never reused, so no test sees
/// another's), at bus addresses of its own below the rings' limit, counting what it hands out
/// and takes back; after `skip` more that succeed, the next `fail` allocations answer
/// `ENOMEM`.
#[cfg(any(test, feature = "doubles"))]
pub struct FakeDma {
    /// The next bus address handed out.
    next: core::sync::atomic::AtomicU64,
    /// Blocks handed out.
    pub allocs: core::sync::atomic::AtomicUsize,
    /// Blocks taken back.
    pub frees: core::sync::atomic::AtomicUsize,
    /// Allocations still to refuse.
    pub fail: core::sync::atomic::AtomicUsize,
    /// Allocations still to grant before `fail` applies.
    pub skip: core::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "doubles"))]
impl FakeDma {
    /// A provider whose first block is at bus address 1 MiB.
    pub const fn new() -> Self {
        Self {
            next: core::sync::atomic::AtomicU64::new(0x10_0000),
            allocs: core::sync::atomic::AtomicUsize::new(0),
            frees: core::sync::atomic::AtomicUsize::new(0),
            fail: core::sync::atomic::AtomicUsize::new(0),
            skip: core::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[cfg(any(test, feature = "doubles"))]
impl Default for FakeDma {
    fn default() -> Self {
        Self::new()
    }
}

// The provider's contract: each block is fresh, leaked, page-aligned host memory of whole
// pages that only this block names (never handed out again), holding no Rust object but the
// bytes.
#[cfg(any(test, feature = "doubles"))]
impl DmaMemory for FakeDma {
    fn alloc(&self, req: &hal::dev::dma::DmaReq) -> Result<hal::dev::dma::DmaBlock, Errno> {
        use sysdefs::base::param::PAGE_SIZE;

        /// A page of host memory.
        #[derive(Clone, Copy)]
        #[repr(C, align(4096))]
        struct Page([u8; 4096]);

        let dec = |n: usize| n.checked_sub(1);
        if self
            .skip
            .try_update(Ordering::Relaxed, Ordering::Relaxed, dec)
            .is_err()
            && self
                .fail
                .try_update(Ordering::Relaxed, Ordering::Relaxed, dec)
                .is_ok()
        {
            return Err(Errno::ENOMEM);
        }
        let pages = req.size.div_ceil(PAGE_SIZE);
        let align = req.align.max(PAGE_SIZE) as u64;
        let mem: &'static mut [Page] =
            std::vec::Vec::from_iter(core::iter::repeat_n(Page([0; 4096]), pages)).leak();
        let va = core::ptr::NonNull::from(mem).cast::<u8>();
        let len = pages * PAGE_SIZE;
        let step = (len as u64).next_multiple_of(align) + align;
        let addr = self
            .next
            .fetch_add(step, Ordering::Relaxed)
            .next_multiple_of(align);
        self.allocs.fetch_add(1, Ordering::Relaxed);
        Ok(hal::dev::dma::DmaBlock {
            va,
            len,
            seg: DmaSeg { addr, len },
            coherent: false,
            cookie: 0,
        })
    }

    fn free(&self, _block: hal::dev::dma::DmaBlock) {
        self.frees.fetch_add(1, Ordering::Relaxed);
    }
}

/// A [`FakeDmaTag`]'s map.
#[cfg(any(test, feature = "doubles"))]
struct FakeMap {
    /// Its tag, for the counts.
    tag: &'static FakeDmaTag,
    /// What it was made for.
    req: MapReq,
    /// It holds a raw load: a sync only fences. Cleared on entry to every load, before
    /// any check can refuse it (the C's `_dmamap_load_*` empty the map first: `dm_nsegs`
    /// 0), so the map is empty after an error, and by the unload; set only by a raw load
    /// that succeeded. The fake holds nothing else a refused load could leave behind.
    raw: bool,
}

#[cfg(any(test, feature = "doubles"))]
impl DmaMap for FakeMap {
    fn load_mbuf(
        &mut self,
        _by: &Owner,
        m: &Mbuf,
        _dir: Dir,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        use sysdefs::base::param::PAGE_SIZE;

        self.raw = false;
        let len = usize::try_from(m.m_pkthdr().len.get()).unwrap_or(usize::MAX);
        if len > self.req.size {
            return Err(Errno::EINVAL);
        }
        let mut n = 0;
        let mut cur = Some(m);
        while let Some(b) = cur {
            let data = b.data();
            let mut addr = data.as_ptr().addr();
            let mut left = data.len();
            while left > 0 {
                let piece = left
                    .min(PAGE_SIZE - addr % PAGE_SIZE)
                    .min(self.req.maxsegsz);
                let Some(seg) = segs.get_mut(n) else {
                    return Err(Errno::EFBIG);
                };
                *seg = DmaSeg {
                    addr: addr as u64,
                    len: piece,
                };
                n += 1;
                addr += piece;
                left -= piece;
            }
            cur = b.m_next().get();
        }
        if n > self.req.nsegments {
            return Err(Errno::EFBIG);
        }
        if self.tag.lie.swap(false, Ordering::Relaxed)
            && let Some(seg) = segs.first_mut()
        {
            seg.len += 1;
        }
        self.tag.loads.fetch_add(1, Ordering::Relaxed);
        Ok(n)
    }

    /// The C's `_dmamap_load_raw` without the bounce and the coalescing: each run cut at
    /// its pages, `maxsegsz` and `boundary`, `iova` added; the map then holds a raw load.
    fn load_raw(
        &mut self,
        raw: &[DmaSeg],
        size: usize,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        use sysdefs::base::param::PAGE_SIZE;

        self.raw = false;
        if raw.len() > self.req.nsegments || size > self.req.size {
            return Err(Errno::EINVAL);
        }
        if self.tag.refuse_raw.swap(false, Ordering::Relaxed) {
            return Err(Errno::EFBIG);
        }
        let iova = self.tag.iova.load(Ordering::Relaxed);
        let mut left = size;
        let mut n = 0;
        for run in raw {
            if left == 0 {
                break;
            }
            let mut addr = run.addr;
            let mut plen = run.len.min(left);
            while plen > 0 {
                let page_left = PAGE_SIZE - usize::try_from(addr).unwrap_or(0) % PAGE_SIZE;
                let mut piece = plen.min(page_left).min(self.req.maxsegsz);
                if self.req.boundary > 0 {
                    let b = self.req.boundary as u64;
                    let to_boundary = usize::try_from(b - addr % b).unwrap_or(usize::MAX);
                    piece = piece.min(to_boundary);
                }
                if n >= self.req.nsegments {
                    return Err(Errno::EFBIG);
                }
                let Some(seg) = segs.get_mut(n) else {
                    return Err(Errno::EFBIG);
                };
                *seg = DmaSeg {
                    addr: addr + iova,
                    len: piece,
                };
                n += 1;
                addr += piece as u64;
                plen -= piece;
                left -= piece;
            }
        }
        self.raw = true;
        self.tag.loads.fetch_add(1, Ordering::Relaxed);
        Ok(n)
    }

    /// The C's `_dmamap_load` without the bounce and the coalescing: the range cut at its
    /// pages, `maxsegsz` and `boundary`, the CPU's addresses as the bus's.
    fn load(
        &mut self,
        _by: &Owner,
        addr: usize,
        len: usize,
        _dir: Dir,
        _nowait: bool,
        segs: &mut [DmaSeg],
    ) -> Result<usize, Errno> {
        use sysdefs::base::param::PAGE_SIZE;

        self.raw = false;
        if len > self.req.size {
            return Err(Errno::EINVAL);
        }
        if self.tag.refuse_load.swap(false, Ordering::Relaxed) {
            return Err(Errno::ENOMEM);
        }
        let mut addr = addr;
        let mut left = len;
        let mut n = 0;
        while left > 0 {
            let mut piece = left
                .min(PAGE_SIZE - addr % PAGE_SIZE)
                .min(self.req.maxsegsz);
            if self.req.boundary > 0 {
                piece = piece.min(self.req.boundary - addr % self.req.boundary);
            }
            if n >= self.req.nsegments {
                return Err(Errno::EFBIG);
            }
            let Some(seg) = segs.get_mut(n) else {
                return Err(Errno::EFBIG);
            };
            *seg = DmaSeg {
                addr: addr as u64,
                len: piece,
            };
            n += 1;
            addr += piece;
            left -= piece;
        }
        if self.tag.lie.swap(false, Ordering::Relaxed)
            && let Some(seg) = segs.first_mut()
        {
            seg.len += 1;
        }
        self.tag.loads.fetch_add(1, Ordering::Relaxed);
        Ok(n)
    }

    fn unload(&mut self) {
        self.raw = false;
        self.tag.unloads.fetch_add(1, Ordering::Relaxed);
    }

    fn sync(&self, _off: usize, _len: usize, _ops: DmaSync) {
        if self.raw {
            self.tag.fences.fetch_add(1, Ordering::Relaxed);
        } else {
            self.tag.syncs.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(any(test, feature = "doubles"))]
impl Drop for FakeMap {
    fn drop(&mut self) {
        self.tag.destroys.fetch_add(1, Ordering::Relaxed);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the map that owns its packet, over FakeDmaTag: a receive lends nothing
    // and its unload gives the same packet back; a transmit lends it; EFBIG and EINVAL give
    // the packet back; a second load panics; a lying tag panics; a loaded map dropped is
    // forgotten with its packet (the tag never sees the destroy) and says so once.

    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsi_base::{scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsiconf::{SCSI_NOSLEEP, ScsiAdapter, XsData};
    use crate::net::mbuf::tests::setup;
    use crate::net::mbuf::{M_DONTWAIT, MCLBYTES, MChainBuilder, MT_DATA, m_clget_hdr, m_get};
    use crate::testutil;

    /// A map of `nsegs` segments of up to a page, for packets of up to `size` bytes.
    fn map(tag: &'static FakeDmaTag, size: usize, nsegs: usize) -> MbufMap {
        let req = MapReq {
            size,
            nsegments: nsegs,
            maxsegsz: 4096,
            nowait: true,
            dma64: true,
            ..MapReq::default()
        };
        MbufMap::create(&tag, &req).unwrap_or_else(|e| std::panic!("create: {e:?}"))
    }

    /// A cluster packet of `len` bytes.
    fn packet(len: u32) -> MbufBox {
        let m =
            m_clget_hdr(M_DONTWAIT, MCLBYTES as u32).unwrap_or_else(|| std::panic!("no cluster"));
        m.m_len().set(len);
        m.m_pkthdr().len.set(len as i32);
        m
    }

    #[test]
    fn a_receive_lends_nothing_and_unload_gives_the_packet_back() {
        let _g = setup();
        let tag = FakeDmaTag::make();
        let mut map = map(tag, MCLBYTES, 2);
        let m = packet(MCLBYTES as u32);
        let addr = m.data().as_ptr().addr();
        assert!(map.load(m, Dir::FromDevice, true).is_ok());
        assert!(map.is_loaded());
        assert!(map.lent().is_none());
        assert_eq!(map.mapsize(), MCLBYTES);
        assert_eq!(map.segs().iter().map(|s| s.len).sum::<usize>(), MCLBYTES);
        assert_eq!(map.segs()[0].addr, addr as u64);
        map.sync(DmaSync::PREREAD);
        assert_eq!(tag.syncs.load(Ordering::Relaxed), 1);
        let back = map.unload().unwrap_or_else(|| std::panic!("nothing back"));
        assert_eq!(back.data().as_ptr().addr(), addr);
        assert!(!map.is_loaded());
        assert_eq!(map.segs(), []);
        assert!(map.unload().is_none());
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 1);
        drop(map);
        assert_eq!(tag.destroys.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_transmit_lends_its_packet() {
        let _g = setup();
        let tag = FakeDmaTag::make();
        let mut map = map(tag, MCLBYTES, 4);
        assert!(map.load(packet(60), Dir::ToDevice, true).is_ok());
        assert_eq!(map.lent().map(|m| m.data().len()), Some(60));
        assert_eq!(map.segs().len(), 1);
        assert!(map.unload().is_some());
        assert!(map.lent().is_none());
    }

    #[test]
    fn a_receive_refuses_a_shared_cluster() {
        // The copy shares the cluster: both are read-only, and a receive into either would let
        // the other read what the device writes. A transmit of it is fine.
        let _g = setup();
        let tag = FakeDmaTag::make();
        let mut map = map(tag, MCLBYTES, 2);
        let mut m = packet(200);
        let copy = crate::net::mbuf::m_copym(&mut m, 0, 200, M_DONTWAIT)
            .unwrap_or_else(|| std::panic!("no copy"));
        assert!(copy.is_readonly());
        let (copy, e) = match map.load(copy, Dir::FromDevice, true) {
            Ok(()) => std::panic!("a shared cluster loaded for the device to write"),
            Err(r) => r,
        };
        assert_eq!(e, Errno::EINVAL);
        assert!(!map.is_loaded());
        assert_eq!(tag.loads.load(Ordering::Relaxed), 0);
        assert!(map.load(copy, Dir::ToDevice, true).is_ok());
        assert!(map.unload().is_some());
    }

    #[test]
    fn efbig_and_einval_give_the_packet_back() {
        let _g = setup();
        let tag = FakeDmaTag::make();
        // A two-mbuf chain on one segment.
        let mut one = map(tag, MCLBYTES * 2, 1);
        let m = packet(100);
        m.m_pkthdr().len.set(110);
        let n = m_get(M_DONTWAIT, MT_DATA).unwrap_or_else(|| std::panic!("no mbuf"));
        n.m_len().set(10);
        let mut chain = MChainBuilder::new();
        chain.push(m);
        chain.push(n);
        let m = chain.into_head().unwrap_or_else(|| std::panic!("no chain"));
        let m = match one.load(m, Dir::ToDevice, true) {
            Err((m, Errno::EFBIG)) => m,
            other => std::panic!("not EFBIG: {:?}", other.err().map(|e| e.1)),
        };
        assert!(!one.is_loaded());
        // Longer than the map.
        let mut small = map(tag, 64, 4);
        match small.load(m, Dir::ToDevice, true) {
            Err((m, Errno::EINVAL)) => assert_eq!(m.m_pkthdr().len.get(), 110),
            other => std::panic!("not EINVAL: {:?}", other.err().map(|e| e.1)),
        }
        assert_eq!(tag.loads.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_second_load_panics() {
        let _g = setup();
        let tag = FakeDmaTag::make();
        let mut map = map(tag, MCLBYTES, 2);
        assert!(map.load(packet(60), Dir::ToDevice, true).is_ok());
        let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = map.load(packet(60), Dir::ToDevice, true);
        }));
        let msg = match second {
            Ok(()) => std::panic!("a second load of a loaded map did not panic"),
            Err(e) => e
                .downcast_ref::<std::string::String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).into()))
                .unwrap_or_default(),
        };
        assert!(msg.contains("the map is loaded"), "{msg}");
        // The first packet is still the map's: given back, the pools' counts as found.
        assert!(map.unload().is_some());
    }

    #[test]
    #[should_panic(expected = "the tag gave 1 segments of 61 bytes for 60")]
    fn a_tag_that_lies_panics() {
        let _g = setup();
        let tag = FakeDmaTag::make();
        let mut map = map(tag, MCLBYTES, 2);
        tag.lie.store(true, Ordering::Relaxed);
        let _ = map.load(packet(60), Dir::ToDevice, true);
    }

    #[test]
    fn a_loaded_map_dropped_is_forgotten_and_says_so() {
        let _g = setup();
        let tag = FakeDmaTag::make();
        let mut map = map(tag, MCLBYTES, 2);
        assert!(map.load(packet(60), Dir::FromDevice, true).is_ok());
        drop(map);
        assert_eq!(tag.destroys.load(Ordering::Relaxed), 0);
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 0);
        assert!(testutil::printf_count("bus_dma: a loaded map dropped") >= 1);
        // Not freed: kept aside (the tests' form of the forget), taken back here.
        let kept = forgotten_take();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].m_len().get(), 60);
        drop(kept);
    }

    /// A raw map of `nsegs` segments of up to `maxsegsz` bytes, for up to `size` bytes.
    fn raw_map(
        tag: &'static FakeDmaTag,
        size: usize,
        nsegs: usize,
        maxsegsz: usize,
    ) -> Box<dyn DmaMap> {
        let req = MapReq {
            size,
            nsegments: nsegs,
            maxsegsz,
            ..MapReq::default()
        };
        tag.map_create(&req)
            .unwrap_or_else(|e| std::panic!("create: {e:?}"))
    }

    #[test]
    fn a_raw_load_answers_the_translated_runs() {
        // pciecam's doorbell (N7.5b): one 4-byte run, translated by the tag's window.
        testutil::install();
        let tag = FakeDmaTag::make();
        tag.iova.store(0x1_0000_0000, Ordering::Relaxed);
        let mut map = raw_map(tag, 4, 1, 4);
        let mut out = [DmaSeg::default(); 1];
        let doorbell = DmaSeg {
            addr: 0x0802_0040,
            len: 4,
        };
        assert_eq!(map.load_raw(&[doorbell], 4, false, &mut out), Ok(1));
        assert_eq!(
            out[0],
            DmaSeg {
                addr: 0x1_0802_0040,
                len: 4
            }
        );
        assert_eq!(tag.loads.load(Ordering::Relaxed), 1);
        // A sync of a raw load only fences (the trait's contract: no CPU address to
        // maintain or bounce through).
        map.sync(0, 4, DmaSync::PREWRITE);
        assert_eq!(tag.fences.load(Ordering::Relaxed), 1);
        assert_eq!(tag.syncs.load(Ordering::Relaxed), 0);
        map.unload();
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 1);
        // Unloaded, the map forgets it held a raw load.
        map.sync(0, 4, DmaSync::PREWRITE);
        assert_eq!(tag.fences.load(Ordering::Relaxed), 1);
        assert_eq!(tag.syncs.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_raw_load_cuts_at_pages_and_size_and_refuses_as_the_c() {
        testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = raw_map(tag, 3 * 4096, 4, 4096);
        let mut out = [DmaSeg::default(); 4];
        // One run across a page boundary, cut there; `size` shorter than the run.
        let run = DmaSeg {
            addr: 0x4000_0f00,
            len: 0x2000,
        };
        assert_eq!(map.load_raw(&[run], 0x1100, true, &mut out), Ok(2));
        assert_eq!(
            out[0],
            DmaSeg {
                addr: 0x4000_0f00,
                len: 0x100
            }
        );
        assert_eq!(
            out[1],
            DmaSeg {
                addr: 0x4000_1000,
                len: 0x1000
            }
        );
        // More runs than segments, or more bytes than the map: EINVAL.
        let five = [run; 5];
        assert_eq!(map.load_raw(&five, 16, true, &mut out), Err(Errno::EINVAL));
        assert_eq!(
            map.load_raw(&[run], 3 * 4096 + 1, true, &mut out),
            Err(Errno::EINVAL)
        );
        // The refused reload left the map empty, no raw load in it (the trait's "empty
        // after an error"): its sync is the tag's, not a fence.
        map.sync(0, 16, DmaSync::PREWRITE);
        assert_eq!(
            (
                tag.fences.load(Ordering::Relaxed),
                tag.syncs.load(Ordering::Relaxed)
            ),
            (0, 1)
        );
        // Pieces past the map's segments: EFBIG.
        let mut one = raw_map(tag, 3 * 4096, 1, 4096);
        assert_eq!(
            one.load_raw(&[run], 0x1100, true, &mut out),
            Err(Errno::EFBIG)
        );
    }

    #[test]
    fn a_create_the_tag_refuses_is_its_error() {
        testutil::install();
        let tag = FakeDmaTag::make();
        tag.fail.store(1, Ordering::Relaxed);
        let req = MapReq {
            size: 64,
            nsegments: 1,
            maxsegsz: 64,
            ..MapReq::default()
        };
        assert_eq!(MbufMap::create(&tag, &req).err(), Some(Errno::ENOMEM));
        assert!(MbufMap::create(&tag, &req).is_ok());
    }

    // The tag's memory half: what `bus_dmamem_alloc(pa->pa_dmat, ..)` reaches, asked of the
    // same tag a front holds as a `DmaRef`.
    #[test]
    fn a_tag_names_its_memory() {
        use hal::dev::dma::{DmaBuf, DmaReq};

        let fake = FakeDmaTag::make();
        let tag: &'static dyn DmaTag = std::boxed::Box::leak(std::boxed::Box::new(fake));
        let req = DmaReq {
            size: 64,
            nowait: true,
            ..DmaReq::default()
        };
        let mut b = DmaBuf::alloc(tag.memory(), &req).unwrap_or_else(|e| std::panic!("{e:?}"));
        b.write::<u32>(0, 7);
        assert_eq!(b.read::<u32>(0), 7);
        assert_eq!(
            fake.mem.allocs.load(Ordering::Relaxed),
            1,
            "the tag's own memory"
        );
        drop(b);
        assert_eq!(fake.mem.frees.load(Ordering::Relaxed), 1);
    }

    // The map that owns a SCSI transfer (`XsMap`): the transfer's data loaded (the
    // midlayer's own buffer, a buffer's pages, a range) and the same transfer back at the
    // unload; no data, or a length past it, gives it back at once; a transfer without data
    // is parked; a loaded drop forgets the transfer and the map and says so once; for any
    // range of up to MAXPHYS the segments cover it exactly within the map's count.

    /// `MAXPHYS`, the largest transfer the drivers load (`sys/param.h`).
    const MAXPHYS: usize = 64 * 1024;

    /// An adapter that is never called: the transfers here go to no device.
    struct NoAdapter;

    impl ScsiAdapter for NoAdapter {
        fn scsi_cmd(&self, _xs: XsBox) {
            std::panic!("no command is sent in these tests");
        }
    }

    /// A transfer of a link of its own, with `data` and `datalen`.
    fn xfer(data: XsData, datalen: usize) -> XsBox {
        let link = link_with(4, None, Box::new(NoAdapter), b"xsm0", 0);
        let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("a transfer");
        xs.data = data;
        xs.datalen = datalen;
        xs
    }

    /// The midlayer's own buffer of `len` bytes.
    fn owned(len: usize) -> XsData {
        XsData::Owned(
            MArray::new(crate::dev::device::M_DEVBUF, M_WAITOK, len, |_| 0u8).expect("a buffer"),
        )
    }

    /// A transfer map of `nsegs` segments of up to a page, for up to `size` bytes.
    fn xs_map(tag: &'static FakeDmaTag, size: usize, nsegs: usize) -> XsMap {
        let req = MapReq {
            size,
            nsegments: nsegs,
            maxsegsz: 4096,
            nowait: true,
            allocnow: true,
            dma64: true,
            ..MapReq::default()
        };
        XsMap::create(&tag, &req).expect("create")
    }

    /// The segments cover `[addr, addr + len)` in order, none longer than a page.
    fn covers(segs: &[DmaSeg], addr: usize, len: usize) -> bool {
        let mut next = addr as u64;
        for s in segs {
            if s.addr != next || s.len == 0 || s.len > 4096 {
                return false;
            }
            next += s.len as u64;
        }
        next == (addr + len) as u64
    }

    #[test]
    fn an_owned_transfer_is_loaded_kept_and_given_back() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);
        let xs = xfer(owned(8192), 8192);
        let (addr, _) = xs.data_kva().expect("data");
        assert!(map.load(xs, 8192, Dir::FromDevice).is_ok());
        assert!(map.is_held());
        assert_eq!(map.mapsize(), 8192);
        assert!(covers(map.segs(), addr, 8192));
        map.sync(DmaSync::PREREAD);
        assert_eq!(tag.syncs.load(Ordering::Relaxed), 1);
        let back = map.unload().expect("the transfer");
        assert_eq!(back.data_kva().map(|d| d.0), Some(addr));
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 1);
        assert!(!map.is_held());
        assert!(map.segs().is_empty());
        assert!(map.unload().is_none());
        // Empty again: the next transfer loads.
        assert!(map.load(back, 512, Dir::ToDevice).is_ok());
        assert_eq!(map.segs().len(), 1);
        scsi_xs_put(map.unload().expect("the transfer"));
        drop(map);
        assert_eq!(tag.destroys.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_buffer_and_a_range_are_loaded_at_their_addresses() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);

        let bp: &'static crate::fs::buf::Buf = Box::leak(Box::new(crate::fs::buf::Buf::new()));
        bp.set_data_addr(0x4000_0200);
        let mut xs = xfer(XsData::Buf, 6000);
        xs.bp = Some(crate::fs::buf::BufRef::foreign(bp));
        assert!(map.load(xs, 6000, Dir::ToDevice).is_ok());
        assert!(covers(map.segs(), 0x4000_0200, 6000));
        assert_eq!(map.segs().len(), 2);
        scsi_xs_put(map.unload().expect("the transfer"));

        let xs = xfer(
            XsData::Range {
                addr: 0x8000_0000,
                len: MAXPHYS,
            },
            MAXPHYS,
        );
        assert!(map.load(xs, MAXPHYS, Dir::FromDevice).is_ok());
        assert!(covers(map.segs(), 0x8000_0000, MAXPHYS));
        assert_eq!(map.segs().len(), 16);
        scsi_xs_put(map.unload().expect("the transfer"));
    }

    #[test]
    fn no_data_a_length_past_it_or_a_refused_load_gives_the_transfer_back() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);

        let Err((xs, e)) = map.load(xfer(XsData::None, 512), 512, Dir::FromDevice) else {
            std::panic!("a transfer without data was loaded");
        };
        assert_eq!(e, Errno::EINVAL);
        scsi_xs_put(xs);

        // The data is 512 bytes, whatever `datalen` says.
        let Err((xs, e)) = map.load(xfer(owned(512), 1024), 1024, Dir::FromDevice) else {
            std::panic!("a length past the data was loaded");
        };
        assert_eq!(e, Errno::EINVAL);
        scsi_xs_put(xs);

        // Past the map.
        let range = XsData::Range {
            addr: 0x1000,
            len: 2 * MAXPHYS,
        };
        let Err((xs, e)) = map.load(xfer(range, 2 * MAXPHYS), 2 * MAXPHYS, Dir::ToDevice) else {
            std::panic!("a transfer longer than the map was loaded");
        };
        assert_eq!(e, Errno::EINVAL);
        scsi_xs_put(xs);

        tag.refuse_load.store(true, Ordering::Relaxed);
        let Err((xs, e)) = map.load(xfer(owned(512), 512), 512, Dir::ToDevice) else {
            std::panic!("a refused load was kept");
        };
        assert_eq!(e, Errno::ENOMEM);
        scsi_xs_put(xs);

        assert!(!map.is_held());
        assert_eq!(tag.loads.load(Ordering::Relaxed), 0);
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_transfer_without_data_is_parked() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);
        map.park(xfer(XsData::None, 0));
        assert!(map.is_held());
        assert!(map.segs().is_empty());
        map.sync(DmaSync::PREWRITE);
        scsi_xs_put(map.unload().expect("the transfer"));

        // A load of no bytes keeps the transfer and loads nothing.
        assert!(map.load(xfer(owned(512), 512), 0, Dir::FromDevice).is_ok());
        assert!(map.is_held());
        assert!(map.segs().is_empty());
        map.sync(DmaSync::POSTREAD);
        scsi_xs_put(map.unload().expect("the transfer"));

        assert_eq!(tag.loads.load(Ordering::Relaxed), 0);
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 0);
        assert_eq!(tag.syncs.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[should_panic(expected = "the map holds a transfer")]
    fn a_second_transfer_in_a_held_map_panics() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);
        map.park(xfer(XsData::None, 0));
        let _ = map.load(xfer(owned(512), 512), 512, Dir::ToDevice);
    }

    #[test]
    #[should_panic(expected = "the tag gave 1 segments of 513 bytes for 512")]
    fn a_tag_that_lies_about_a_range_panics() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);
        tag.lie.store(true, Ordering::Relaxed);
        let range = XsData::Range {
            addr: 0x10_0000,
            len: 512,
        };
        let _ = map.load(xfer(range, 512), 512, Dir::ToDevice);
    }

    #[test]
    fn a_loaded_xs_map_dropped_is_forgotten_and_says_so() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        let mut map = xs_map(tag, MAXPHYS, 17);
        assert!(
            map.load(xfer(owned(4096), 4096), 4096, Dir::FromDevice)
                .is_ok()
        );
        drop(map);
        assert_eq!(tag.destroys.load(Ordering::Relaxed), 0);
        assert_eq!(tag.unloads.load(Ordering::Relaxed), 0);
        assert!(testutil::printf_count("bus_dma: a loaded map dropped; its transfer") >= 1);

        // A parked transfer has no device memory: the map is destroyed as an empty one.
        let mut map = xs_map(tag, MAXPHYS, 17);
        map.park(xfer(XsData::None, 0));
        drop(map);
        assert_eq!(tag.destroys.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn any_range_up_to_maxphys_is_covered_within_the_map() {
        crate::testutil::install();
        let tag = FakeDmaTag::make();
        // The drivers' map: MAXPHYS in `MAXPHYS / PAGE_SIZE + 1` segments (`SEG_MAX`).
        let mut map = xs_map(tag, MAXPHYS, MAXPHYS / 4096 + 1);
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let link = link_with(4, None, Box::new(NoAdapter), b"xsm1", 0);
        for _ in 0..2000 {
            let addr = 0x4000_0000 + (next() % 0x100_0000) as usize;
            let len = 1 + (next() % MAXPHYS as u64) as usize;
            let mut xs = scsi_xs_get(&link, SCSI_NOSLEEP).expect("a transfer");
            xs.data = XsData::Range { addr, len };
            xs.datalen = len;
            assert!(
                map.load(xs, len, Dir::FromDevice).is_ok(),
                "{addr:#x} {len}"
            );
            assert!(map.segs().len() <= MAXPHYS / 4096 + 1);
            assert!(covers(map.segs(), addr, len), "{addr:#x} {len}");
            assert_eq!(map.mapsize(), len);
            scsi_xs_put(map.unload().expect("the transfer"));
        }
    }

    // `DmaTag::coherent`: a tag that is not coherent answers one copy, the same at every
    // call, which is coherent and answers itself; the original is untouched.
    #[test]
    fn a_coherent_copy_is_made_once_and_answers_itself() {
        let tag = FakeDmaTag::make();
        let r: DmaRef = Box::leak(Box::new(tag));
        let c = r.coherent();
        assert!(!core::ptr::addr_eq(c, r));
        assert!(core::ptr::addr_eq(r.coherent(), c));
        assert!(core::ptr::addr_eq(c.coherent(), c));
        assert!(!tag.coherent.load(Ordering::Relaxed));
        let copy = tag.copy.get().copied().expect("the copy");
        assert!(core::ptr::addr_eq(copy, c));
    }

    #[test]
    fn the_boot_self_test_passes_over_mainbus_s_tag() {
        // The host's frames are its addresses and its cache operations are records: the
        // shapes, the loads and the memory round trips the boot checks, over the kernel's tag.
        let _g = setup();
        let ok = "selftest: bus_dma ok (4 maps, 4 pages at ";
        let before = testutil::printf_count_here(ok);
        bus_dma_selftest(&crate::dev::arm64::bus_dma::MAINBUS_DMA_TAG);
        // The host double models no page contents (`hal`'s host `zero_page`), so the one
        // check it cannot pass is the memory's zeroing, which the boot's run makes.
        let failed = testutil::printf_count_here("selftest: bus_dma FAILED");
        let unzeroed = testutil::printf_count_here(" not zeroed)\n");
        assert_eq!(failed, unzeroed, "a failure other than the zeroing");
        assert_eq!(testutil::printf_count_here(ok) + failed, before + 1);
    }
}
/* </TESTS> */

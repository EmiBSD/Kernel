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
//! The legacy edge of the kernel's virtio core (N7.3a): a kernel virtio child
//! (`kernel::dev::pv`) under `bsd`'s transports, `virtio_mmio` and `virtio_pci`. Not an
//! OpenBSD file; scaffolding (docs/SCAFFOLDING.md, "virtio's legacy edge"), gone when the
//! transports are the kernel's (N7.3d, with the DMA half: no tag of the kernel's exists yet).
//!
//! A transport offers its child a kernel [`VirtioArgs`] ([`virtio_config_found`], the one
//! line each transport's attach changed): its `transport` makes a [`LegacyTransport`] for a
//! kernel child, its `legacy` is the transport's own arguments, which [`present`] lends a
//! legacy child as the `void *aux` it always read. [`LegacyTransport`] is the kernel's
//! `VirtioTransport` over the transport's `struct virtio_ops` and softc members, no logic of
//! its own: each method one call of the table's entry or one member written. Its
//! `attach_finish` gives the transport what a legacy child gives it: `sc_vqs`/`sc_nvqs` (an
//! array of shadow queues, the index, size and offsets of each child queue and no ring, which
//! `virtio_pci` reads for its notify offsets and MSI-X vectors), `sc_config_change`, and
//! `sc_native`, the child's handle, to which `virtio_check_vq` hands each queue's interrupt.
//! [`LegacyDmaMemory`] is the transport's `sc_dmat` as the kernel's `DmaMemory` and, since
//! N7.3b, its `DmaTag` (`bus_dmamap_create`, each map a `LegacyMap`: one call of the tag's
//! entry a method, the loaded segments copied out; `load`, a SCSI transfer's data, since
//! N7.4c). `LegacyTransport::intr_establish` gives a
//! kernel child its own vectors (vio's MSI-X): `virtio_intr_establish` with the legacy
//! handler [`native_vec_intr`] and a leaked record of the work, whose child `attach_finish`
//! fills; the shadow queues carry the vectors the child chose (`vq_intr_vec`).
//!
//! A block is coherent when the tag is ([`bus_dma_tag_coherent`], U18): the C's sync is a
//! barrier only for a coherent tag whose map does not bounce (`arch/arm64/arm64/bus_dma.c:
//! 578-591`), and a block's one map bounces only for pages above `dma_constraint` (without
//! `BUS_DMA_64BIT`), which on arm64 is every address while the device tree's value is
//! `unported!` (`arch/arm64/arm64/machdep.rs`, `initarm`): exact today; the day that value
//! is read, a block whose map bounced must answer not coherent here.
//!
//! ## Deviations
//! - A shadow queue exists from `attach_finish` on: a queue freed before it (an attach's
//!   error path) is not told to the device (`setup_queue` of address 0, which the C writes to
//!   the registers of a queue the device never had). No kernel child frees a queue in N7.3a.
//! - A kernel child's queues are its transport's 0 to n - 1, in order, as the C's
//!   transports assume (`virtio_pci_kick` reads `sc_vqs[idx]`): another order is `panic(9)`.
//! - The shadow array is one `mallocarray(9)` of `M_DEVBUF` at `attach_finish` (the C's
//!   child lends its own `struct virtqueue`s); its failure is `ENOMEM`, the child's attach
//!   failing as for the transport's.
//! - A kernel child whose `attach_finish` fails keeps its state alive (the transport's
//!   `sc_native` holds it, and nothing detaches a virtio child): its buffers are not freed
//!   where the C frees viornd's (`dma_free`).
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

use core::any::Any;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{self, NonNull};
use core::sync::atomic::{Ordering, fence};

use alloc::boxed::Box;
use alloc::vec::Vec;
use hal::cpu::intr::IPL_VM;
use hal::dev::dma::{DmaBlock, DmaMemory, DmaReq, DmaSeg, DmaSync};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use kernel::dev::bus_dma::{Dir, DmaMap, DmaTag, MapReq, Owner};
use kernel::dev::device::DevRef;
use kernel::dev::pv::virtio::{
    ChildRef, Features, QueueSetup, VecWork, VirtioArgs, VirtioFeatureName as NativeFeatureName,
    VirtioTransport,
};

use crate::dev::fdt::virtio_mmio::{VIRTIO_MMIO_CA, VIRTIO_MMIO_FDT_CA};
use crate::dev::pci::virtio_pci::VIRTIO_PCI_CA;
use crate::dev::pv::virtiovar::{
    VIRTIO_CHILD_ERROR, VirtioAttachArgs, VirtioFeatureName, VirtioSoftc, virtio_get_status,
    virtio_intr_barrier, virtio_intr_establish, virtio_negotiate_features, virtio_poll_intr,
    virtio_read_device_config_1, virtio_read_device_config_2, virtio_read_device_config_4,
    virtio_read_device_config_8, virtio_read_queue_size, virtio_set_status, virtio_setup_queue,
    virtio_write_device_config_1, virtio_write_device_config_2, virtio_write_device_config_4,
    virtio_write_device_config_8,
};
use crate::kern::kern_malloc::mallocarray;
use crate::kern::kern_sched::cpu_info_by_number;
use crate::kern::subr_autoconf::{config_found_typed, legacy_device};
use crate::kern::subr_prf::panic;
use crate::machine::bus::{
    BUS_DMA_64BIT, BUS_DMA_ALLOCNOW, BUS_DMA_COHERENT, BUS_DMA_NOCACHE, BUS_DMA_NOWAIT,
    BUS_DMA_READ, BUS_DMA_WAITOK, BUS_DMA_WRITE, BUS_DMA_ZERO, BUS_DMASYNC_POSTREAD,
    BUS_DMASYNC_POSTWRITE, BUS_DMASYNC_PREREAD, BUS_DMASYNC_PREWRITE, BusDmaSegment, BusDmaTag,
    BusDmamap, bus_dma_tag_coherent, bus_dmamap_create, bus_dmamap_destroy, bus_dmamap_load,
    bus_dmamap_load_mbuf, bus_dmamap_load_raw, bus_dmamap_sync, bus_dmamap_unload,
    bus_dmamem_alloc, bus_dmamem_alloc_range, bus_dmamem_free, bus_dmamem_map, bus_dmamem_unmap,
};
use crate::sys::device::Device;
use crate::sys::errno::Errno;
use crate::sys::malloc::{M_DEVBUF, M_NOWAIT, M_ZERO};
use crate::sys::mbuf::Mbuf;

/// The kernel's `VirtioTransport` over a legacy transport: its node, which holds its softc
/// (the transport never detaches while it has a child, fact 6 of N7.3a's brief), its
/// DMA memory and the vectors its child established.
pub struct LegacyTransport {
    /// The transport's node (`virtio28`).
    dev: DevRef,
    /// `sc_dmat`'s memory and map halves, made once for this child.
    dma: &'static LegacyDmaMemory,
    /// \[`IPL_VM`\] the records of the vectors the child established, whose child
    /// `attach_finish` names.
    vectors: Mutexed<Vec<&'static VecRecord>>,
}

/// A vector a kernel child established on a legacy transport: the legacy handler's argument
/// ([`native_vec_intr`]), leaked (an established interrupt is never taken back: no virtio
/// child detaches).
struct VecRecord {
    /// The child, from `attach_finish` (no interrupt comes before the device is told
    /// `DRIVER_OK`, after it).
    child: OnceStatic<ChildRef>,
    /// What the vector does.
    work: VecWork,
}

impl LegacyTransport {
    /// The transport's `struct virtio_softc`. `panic(9)` for a node that is not a virtio
    /// transport's.
    fn sc(&self) -> &VirtioSoftc {
        softc_of(&self.dev)
    }
}

/// `sc_dmat` as the kernel's `DmaMemory`: `bus_dmamem_alloc_range` (or `bus_dmamem_alloc`
/// for the tag's own range), `bus_dmamem_map`, `bus_dmamap_create` and `bus_dmamap_load` of
/// one segment, the device's address the loaded map's segment; `free` the four in reverse.
pub struct LegacyDmaMemory {
    /// The transport's tag.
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

/// `(struct virtio_softc *)dev` of a virtio transport's node; `panic(9)` for any other.
fn softc_of(dev: &DevRef) -> &VirtioSoftc {
    let d = legacy_device(dev);
    let ca = d.cfdata().cf_attach;
    if !(ptr::eq(ca, &VIRTIO_MMIO_CA)
        || ptr::eq(ca, &VIRTIO_MMIO_FDT_CA)
        || ptr::eq(ca, &VIRTIO_PCI_CA))
    {
        panic(format_args!(
            "virtio: {} is not a virtio transport",
            dev.xname()
        ));
    }
    // SAFETY: `d` is the legacy header of a node whose row attaches `virtio_mmio` or
    // `virtio_pci` (checked above), so `config_make_softc` made it as that attachment's
    // softc, `ca_devsize` bytes of a `VirtioMmioSoftc` or a `VirtioPciSoftc`, each
    // `#[repr(C)]` with its `struct virtio_softc` first, which `softc` checks against the
    // block's size besides. The header lives as long as the node (its `LegacySoftc` holds a
    // `dv_ref`), and `dev` holds the node for the reference's lifetime.
    unsafe { d.softc::<VirtioSoftc>() }
}

/// [`VirtioArgs::transport`] of a legacy transport: the kernel child's `VirtioTransport`
/// over `parent`, the transport's node (`(struct virtio_softc *)parent`), with its DMA
/// memory (leaked: one per child, as the C never frees a tag).
pub fn legacy_transport(parent: &DevRef) -> Box<dyn VirtioTransport> {
    let tag = softc_of(parent).dmat();
    let dma: &'static LegacyDmaMemory = Box::leak(Box::new(LegacyDmaMemory::new(tag)));
    Box::new(LegacyTransport {
        dev: parent.clone(),
        dma,
        vectors: Mutexed::new(IPL_VM, Vec::new()),
    })
}

/// The legacy handler of a vector a kernel child established: its record's work, run
/// against the child (0 before `attach_finish` names it).
fn native_vec_intr(arg: *mut c_void) -> i32 {
    // SAFETY: `intr_establish` is the only code that names this handler, and it always
    // passes the address of a `VecRecord` that `Box::leak` then keeps for good (the record
    // is boxed before the call, so its address does not move, and leaked once the call
    // succeeds; a failed call establishes nothing). The legacy transport hands the handler
    // exactly that argument, so `arg` points to a live record, which is only ever read
    // through shared references (its child is a set-once cell).
    let rec = unsafe { &*arg.cast_const().cast::<VecRecord>() };
    rec.child.get().map_or(0, |c| c.run(rec.work))
}

/// The transport's `config_found(self, &vma, NULL)`: its child found with a kernel
/// [`VirtioArgs`] (`va`'s id and vectors, the legacy transport's constructor and its own
/// arguments `aux`, which a legacy child gets through [`present`]).
pub fn virtio_config_found(
    parent: &Device,
    va: VirtioAttachArgs,
    aux: *mut c_void,
) -> Option<NonNull<Device>> {
    let args = VirtioArgs {
        devid: va.va_devid,
        nintr: va.va_nintr,
        transport: legacy_transport,
        legacy: aux.expose_provenance(),
    };
    config_found_typed(parent, &args, None)
}

/// The virtio presenter of the shim's door (`subr_autoconf.rs`'s `present_aux`): a kernel
/// [`VirtioArgs`] of a legacy transport lent to a legacy child as the `void *` its
/// transport passed before (`VirtioArgs::legacy`); `false`, nothing lent, for any other
/// argument, and for a kernel transport's (whose `legacy` is 0).
pub fn present(aux: &(dyn Any + Send + Sync), f: &mut dyn FnMut(*mut c_void)) -> bool {
    match aux.downcast_ref::<VirtioArgs>() {
        Some(va) if va.legacy != 0 => {
            f(ptr::with_exposed_provenance_mut(va.legacy));
            true
        }
        _ => false,
    }
}

/// `sc_config_change` of a kernel child: its handler.
fn native_config_change(vsc: &VirtioSoftc) -> i32 {
    vsc.sc_native
        .get()
        .and_then(ChildRef::config_change)
        .unwrap_or(0)
}

impl VirtioTransport for LegacyTransport {
    fn kick(&self, index: u16) {
        let sc = self.sc();
        (sc.ops().kick)(sc, index);
    }
    fn read_config_1(&self, off: usize) -> u8 {
        virtio_read_device_config_1(self.sc(), off as i32)
    }
    fn read_config_2(&self, off: usize) -> u16 {
        virtio_read_device_config_2(self.sc(), off as i32)
    }
    fn read_config_4(&self, off: usize) -> u32 {
        virtio_read_device_config_4(self.sc(), off as i32)
    }
    fn read_config_8(&self, off: usize) -> u64 {
        virtio_read_device_config_8(self.sc(), off as i32)
    }
    fn write_config_1(&self, off: usize, v: u8) {
        virtio_write_device_config_1(self.sc(), off as i32, v);
    }
    fn write_config_2(&self, off: usize, v: u16) {
        virtio_write_device_config_2(self.sc(), off as i32, v);
    }
    fn write_config_4(&self, off: usize, v: u32) {
        virtio_write_device_config_4(self.sc(), off as i32, v);
    }
    fn write_config_8(&self, off: usize, v: u64) {
        virtio_write_device_config_8(self.sc(), off as i32, v);
    }
    fn read_queue_size(&self, index: u16) -> u16 {
        virtio_read_queue_size(self.sc(), index)
    }
    /// The shadow at `q.index` given the queue's members, then the transport's entry; no
    /// shadow yet (before `attach_finish`): nothing (the module's deviations).
    fn setup_queue(&self, q: &QueueSetup) {
        let sc = self.sc();
        if let Some(vq) = sc.vqs().get(usize::from(q.index)) {
            shadow_fill(vq, q);
            virtio_setup_queue(sc, vq, q.addr);
        }
    }
    fn setup_intrs(&self) {
        let sc = self.sc();
        (sc.ops().setup_intrs)(sc);
    }
    fn get_status(&self) -> i32 {
        virtio_get_status(self.sc())
    }
    fn set_status(&self, status: i32) {
        virtio_set_status(self.sc(), status);
    }
    /// `sc_driver_features = driver`, `neg_features` (the names as an empty table when
    /// given: `VIRTIO_DEBUG` is 0, so the transports read only whether there is one), then the
    /// three members the transport set.
    fn negotiate_features(
        &self,
        driver: u64,
        names: Option<&[NativeFeatureName]>,
    ) -> Result<Features, Errno> {
        let sc = self.sc();
        let none: [VirtioFeatureName; 0] = [];
        sc.sc_driver_features.set(driver);
        virtio_negotiate_features(sc, names.map(|_| &none[..]))?;
        Ok(Features {
            active: sc.sc_active_features.get(),
            indirect: sc.sc_indirect.get() != 0,
            version_1: sc.sc_version_1.get() != 0,
        })
    }
    /// What a legacy child sets before `virtio_attach_finish`: the shadow queues
    /// (`sc_vqs`, `sc_nvqs`), `sc_config_change` when the child has a handler, `sc_native`;
    /// then the transport's entry with its own arguments.
    fn attach_finish(
        &self,
        va: &VirtioArgs,
        child: ChildRef,
        queues: &[QueueSetup],
    ) -> Result<(), Errno> {
        let sc = self.sc();
        for (i, q) in queues.iter().enumerate() {
            if usize::from(q.index) != i {
                panic(format_args!(
                    "{}: virtqueue {} of a native child at {i}",
                    self.dev.xname(),
                    q.index
                ));
            }
        }
        if !queues.is_empty() {
            let Some(vqs) = mallocarray(
                queues.len(),
                size_of::<crate::dev::pv::virtiovar::Virtqueue>(),
                M_DEVBUF,
                M_NOWAIT | M_ZERO,
            ) else {
                return Err(Errno::ENOMEM);
            };
            sc.sc_vqs.set(vqs.as_ptr().cast());
            sc.sc_nvqs.set(queues.len() as i32);
            for (vq, q) in sc.vqs().iter().zip(queues) {
                vq.vq_owner.set(ptr::from_ref(sc));
                shadow_fill(vq, q);
            }
        }
        if child.has_config_change() {
            sc.sc_config_change.set(Some(native_config_change));
        }
        for rec in self.vectors.lock().iter() {
            let _ = rec.child.set(child.clone());
        }
        if sc.sc_native.set(child).is_err() {
            panic(format_args!("{}: a second native child", self.dev.xname()));
        }
        (sc.ops().attach_finish)(sc, ptr::with_exposed_provenance_mut(va.legacy))
    }
    fn poll_intr(&self) -> i32 {
        virtio_poll_intr(self.sc())
    }
    fn intr_barrier(&self) {
        virtio_intr_barrier(self.sc());
    }
    fn dma(&self) -> &'static dyn DmaMemory {
        self.dma
    }
    fn dma_maps(&self) -> &'static dyn DmaTag {
        self.dma
    }
    /// `virtio_intr_establish(sc, va, vec, ci, native_vec_intr, record)`: the transport's
    /// entry (`virtio_pci`'s MSI-X vector of the child's name; `virtio_mmio`'s `ENXIO`), on
    /// the CPU of that number, with a record of the work, kept for `attach_finish`.
    fn intr_establish(
        &self,
        va: &VirtioArgs,
        vec: u16,
        cpu: Option<usize>,
        work: VecWork,
    ) -> Result<(), Errno> {
        // Room for the record first: once established, the vector must reach its child.
        if self.vectors.lock().try_reserve(1).is_err() {
            return Err(Errno::ENOMEM);
        }
        let rec = Box::new(VecRecord {
            child: OnceStatic::new(),
            work,
        });
        virtio_intr_establish(
            self.sc(),
            ptr::with_exposed_provenance_mut(va.legacy),
            i32::from(vec),
            cpu.and_then(cpu_info_by_number),
            native_vec_intr,
            ptr::from_ref(&*rec).cast_mut().cast(),
        )?;
        let rec: &'static VecRecord = Box::leak(rec);
        self.vectors.lock().push(rec);
        Ok(())
    }
    /// `sc_child = self` (the child's legacy header: a kernel node's shadow, whose
    /// `dv_cfdata` the transport's negotiation reads for the child's flags), `sc_ipl`.
    fn claim(&self, child: &DevRef, ipl: i32) -> bool {
        let sc = self.sc();
        if !sc.sc_child.get().is_null() {
            return false;
        }
        sc.sc_child.set(ptr::from_ref(legacy_device(child)));
        sc.sc_ipl.set(ipl);
        true
    }
    fn child_failed(&self) {
        self.sc().sc_child.set(VIRTIO_CHILD_ERROR);
    }
    fn xname(&self) -> &str {
        self.dev.xname()
    }
}

/// A shadow queue given a kernel queue's index, size, ring offsets (no ring: the kernel
/// queue's) and, when the child established it, its vector (`vq_intr_vec`, which
/// `virtio_pci_setup_intrs` writes to the device; otherwise the transport's own).
fn shadow_fill(vq: &crate::dev::pv::virtiovar::Virtqueue, q: &QueueSetup) {
    vq.vq_index.set(i32::from(q.index));
    vq.vq_num.set(u32::from(q.num));
    vq.vq_mask.set(u32::from(q.num).saturating_sub(1));
    vq.vq_availoffset.set(q.avail_off as i32);
    vq.vq_usedoffset.set(q.used_off as i32);
    if let Some(v) = q.vector {
        vq.vq_intr_vec.set(i32::from(v));
    }
}

impl LegacyDmaMemory {
    /// The kernel's view of the legacy tag `tag`, no block handed out yet: a virtio
    /// transport's (`legacy_transport`) and, since N7.5d, a PCI function's (`pci_native.rs`).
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
/// `sc_dmat`'s map half (N7.3b): `bus_dmamap_create` of the transport's tag, the map a
/// [`LegacyMap`]; its memory half (N7.10a.h) the same record's `DmaMemory`.
impl DmaTag for LegacyDmaMemory {
    fn memory(&'static self) -> &'static dyn DmaMemory {
        self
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
    // Host tests of the presenter (the adapter's members are the shim's tests,
    // `kern/subr_autoconf.rs`, which have the test machine's tables).

    use std::{assert, assert_eq};

    use super::*;

    #[test]
    fn the_presenter_lends_the_legacy_arguments_unchanged() {
        let mut vma = 0u64;
        let addr = ptr::from_mut(&mut vma).expose_provenance();
        let args = VirtioArgs {
            devid: 4,
            nintr: 1,
            transport: kernel::dev::pv::virtio::fake_transport,
            legacy: addr,
        };
        let mut lent = None;
        assert!(present(&args, &mut |a| lent = Some(a.addr())));
        assert_eq!(lent, Some(addr));

        // A kernel transport's arguments, and another bus's, lend nothing.
        let mut lent = None;
        let native = VirtioArgs { legacy: 0, ..args };
        assert!(!present(&native, &mut |a| lent = Some(a.addr())));
        assert!(!present(&5u32, &mut |a| lent = Some(a.addr())));
        assert_eq!(lent, None);
    }

    #[test]
    fn the_host_tag_answers_not_coherent() {
        // U18: the host's tag maps nothing and keeps the answer it gave before the query.
        assert!(!bus_dma_tag_coherent(BusDmaTag::default()));
    }
}
/* </TESTS> */

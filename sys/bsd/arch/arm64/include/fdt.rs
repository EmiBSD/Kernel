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
 * Copyright (c) 2016 Patrick Wildt <patrick@blueri.se>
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
//! arm64 `<machine/fdt.h>`: the `fdt_intr_*` names and the legacy DMA tags of the kernel's
//! FDT buses.
//!
//! Upstream: sys/arch/arm64/include/fdt.h @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M4 ported `struct fdt_attach_args` and the `fdt_intr_*` aliases
//! of the `arm_intr_*_fdt` functions that exist; `stdout_node`, `stdout_speed`,
//! `fdt_cons_bs_tag` and `fdt_find_cons` are `arm64/machdep.rs` (and the `machine::fdt`
//! contract). M12 adds the `imap`/`msi` aliases, with PCI.
//!
//! Since N7.2b1b the root bus and the `simplebus*` row are the kernel's
//! (`kernel::dev::arm64::{mainbus, simplebus}`), which hand their children a typed
//! `kernel::dev::arm64::fdt::FdtArgs`. What is left here of their legacy edge is the DMA
//! half of a native bus's legacy tags, which a kernel driver still loads through
//! (`FdtArgs::dmat`, the kernel's `FdtOffer` bridge, [`BSD_FDT_OFFER`]): the root's
//! [`MAINBUS_DMA_TAG`] (moved here from LZ's `mainbus.rs`), a native simplebus's (its node's
//! own tag, its parent's or the `dma-coherent` copy of it, copied with the two entries
//! `simplebus_attach` replaces, calling the kernel's translation), and a node's
//! `dma-coherent` copy (the kernel view's `DmaTag::coherent`). Scaffolding
//! (docs/SCAFFOLDING.md, "The FDT root's legacy edge"), gone with the kernel's own DMA tag
//! (F1 of N7.11). N7.11b part G deleted, with the last legacy FDT child (N7.11a part D):
//! `struct fdt_attach_args` and the machine's presenter that lent it, the bus-space half
//! of the legacy tags (`_space_map`, `_space_mmap`) and the per-offer look.
//!
//! ## Deviations
//! - A node's legacy DMA tag is its bus's (or the `dma-coherent` copy), never an IOMMU's:
//!   the IOMMU registry is the kernel's (N7.11b), whose tags are the kernel's `DmaTag`s.
//! - The `dma-coherent` copy of a node's tag is made once per bus tag and shared by every
//!   coherent node below it (the view's cached copy, `pci_native`'s `coherent_dma_ref`),
//!   where the C's buses `malloc` one per offer: the same table, one block instead of one
//!   per offer and pass.

pub use crate::arch::arm64::arm64::intr::{
    arm_intr_disable as fdt_intr_disable, arm_intr_disestablish_fdt as fdt_intr_disestablish,
    arm_intr_enable as fdt_intr_enable, arm_intr_establish_fdt as fdt_intr_establish,
    arm_intr_establish_fdt_cpu as fdt_intr_establish_cpu,
    arm_intr_establish_fdt_idx as fdt_intr_establish_idx,
    arm_intr_establish_fdt_idx_cpu as fdt_intr_establish_idx_cpu,
    arm_intr_establish_fdt_imap as fdt_intr_establish_imap,
    arm_intr_establish_fdt_imap_cpu as fdt_intr_establish_imap_cpu,
    arm_intr_establish_fdt_msi as fdt_intr_establish_msi,
    arm_intr_establish_fdt_msi_cpu as fdt_intr_establish_msi_cpu,
    arm_intr_get_parent as fdt_intr_get_parent,
};
use core::ffi::c_void;
use core::ops::Range;
use core::ptr;

use alloc::boxed::Box;
use alloc::vec::Vec;
use hal::cpu::intr::IPL_NONE;
use hal::mem::malloc::MArc;
use hal::sync::mutex::Mutexed;
use kernel::dev::arm64::fdt::{FdtArgs, FdtBus, FdtBusRef, FdtOffer, install_fdt_offer};
use kernel::dev::bus_dma::DmaRef;

use crate::arch::arm64::arm64::bus_dma::{
    _dmamap_create, _dmamap_destroy, _dmamap_load, _dmamap_load_buffer, _dmamap_load_mbuf,
    _dmamap_load_raw, _dmamap_load_uio, _dmamap_sync, _dmamap_unload, _dmamem_alloc,
    _dmamem_alloc_range, _dmamem_free, _dmamem_map, _dmamem_mmap, _dmamem_unmap,
};
use crate::arch::arm64::include::bus::{self, BUS_DMA_COHERENT, BusDmamap};
use crate::dev::ofw::openfirm::OF_getproplen;
use crate::dev::pci::pci_native::dma_ref;
use crate::machine::bus::BusAddr;

/// `mainbus_dma_tag`: the generic `bus_dma` functions, not cache-coherent; the root's DMA tag
/// (a node's `fa_dmat` on the root bus, through [`BSD_FDT_OFFER`]), and the self-test's.
/// Moved from LZ's `mainbus.rs` with the root bus (N7.2b1b); a Rust `static` without interior
/// mutability is read-only, as the C puts it in `.rodata` by hand. Scaffolding until the
/// kernel's own DMA tag (docs/SCAFFOLDING.md, F1 of N7.11).
pub static MAINBUS_DMA_TAG: bus::BusDmaTag = bus::BusDmaTag {
    _cookie: ptr::null_mut(),
    _flags: 0,
    _dmamap_create,
    _dmamap_destroy,
    _dmamap_load,
    _dmamap_load_mbuf,
    _dmamap_load_uio,
    _dmamap_load_raw,
    _dmamap_load_buffer,
    _dmamap_unload,
    _dmamap_sync,
    _dmamem_alloc,
    _dmamem_alloc_range,
    _dmamem_free,
    _dmamem_map,
    _dmamem_unmap,
    _dmamem_mmap,
    _dma_mask: 0,
};

/// What a native simplebus's legacy DMA tag reaches through `_cookie`: the kernel's
/// translation of the bus (one handle, leaked with the tag, so the bus lives for ever as the
/// C's softc) and the parent bus's tag the entries call after it (the C's `sc_dmat`).
struct TagCookie {
    /// The bus's translation.
    bus: FdtBusRef,
    /// The parent's tag (its own `dma-coherent` copy when the bus node has the property).
    parent: &'static bus::BusDmaTag,
}

/// The legacy DMA tags of the native simplebuses made so far, by bus: the C's `sc_dmat` of
/// each softc, made at the first look and kept for ever. Searched by the bus's identity,
/// O(buses) where the C reads a member: a cold path (a native driver's attach, an offer of
/// a node an IOMMU names); a mutex at `IPL_NONE`, autoconf's alone.
static BUS_TAGS: Mutexed<Vec<(FdtBusRef, &'static bus::BusDmaTag)>> =
    Mutexed::new(IPL_NONE, Vec::new());

/// The cookie the tables of [`legacy_bus_dmat`] point at, their `_cookie`.
fn tag_cookie(p: *mut c_void) -> &'static TagCookie {
    // SAFETY: only `legacy_bus_dmat` writes the entries that call this (`_dmamap_load_buffer`
    // and `_dmamap_load_raw` of the tables it leaks), and it writes their `_cookie` in the
    // same initialiser, pointing at a `TagCookie` it leaked: so the address is a live
    // `TagCookie` for the rest of the kernel's life, and only shared references to it are
    // made (it holds a counted handle and a `&'static` table, both read-only). Every copier
    // of an FDT tag in this tree, checked: a child bus's copy (this file's own) replaces
    // both entries and the cookie with its own; the `dma-coherent` copies (this file's
    // bus-node copy, and arm64's `BusDma::bus_dma_tag_coherent_copy`, `arch/arm64/mod.rs`,
    // which `pci_native`'s `coherent_dma_ref` makes for a node's coherent view) change
    // `_flags` alone and keep this cookie with these entries; the generic entries of
    // `bus_dma.rs` (`_dmamap_load`, `_mbuf`, `_uio`) call `_dmamap_load_buffer` through the
    // same tag they were called with; no IOMMU's tag is made from these tables (the kernel's
    // smmu(4) wraps the kernel's view, `SmmuTag`, and copies no table); and no driver calls
    // `_dmamap_load_buffer` itself. The same premise LZ's `simplebus.rs` rests on (its
    // `private_softc`).
    unsafe { &*p.cast_const().cast::<TagCookie>() }
}

/// The legacy DMA tag of `bus`: the root's is `&mainbus_dma_tag`; a native simplebus's is
/// its parent's copied with the two entries `simplebus_attach` replaces
/// (`_dmamap_load_buffer`, `_dmamap_load_raw`), each calling the parent's entry and then the
/// kernel's translation of one level ([`FdtBus::dma_step`]), made at the first look and kept
/// in [`BUS_TAGS`] (leaked: the children keep them for ever, as the C's `sc_dmat`).
fn legacy_bus_dmat(bus: &FdtBusRef) -> &'static bus::BusDmaTag {
    let Some(parent) = bus.parent() else {
        return &MAINBUS_DMA_TAG;
    };
    if let Some(&(_, t)) = BUS_TAGS.lock().iter().find(|(b, _)| MArc::ptr_eq(b, bus)) {
        return t;
    }
    // The bus node's own tag, the C's `sc_dmat` (`simplebus.c:82`): its parent's, or the
    // `dma-coherent` copy of it (`mainbus.c:266-271`, `simplebus.c:251-256`), which every
    // child's copy then inherits.
    let mut own = legacy_bus_dmat(parent);
    if OF_getproplen(bus.node(), b"dma-coherent") >= 0 {
        own = Box::leak(Box::new(bus::BusDmaTag {
            _flags: own._flags | BUS_DMA_COHERENT,
            ..*own
        }));
    }
    let cookie: &'static TagCookie = Box::leak(Box::new(TagCookie {
        bus: bus.clone(),
        parent: own,
    }));
    let private = ptr::from_ref(cookie).cast_mut().cast::<c_void>();
    let dmat: &'static bus::BusDmaTag = Box::leak(Box::new(bus::BusDmaTag {
        _cookie: private,
        _dmamap_load_buffer: |t,
                              map,
                              buf,
                              buflen,
                              p,
                              flags,
                              lastaddrp,
                              segp,
                              usedp,
                              lastbouncep,
                              first| {
            let c = tag_cookie(t._cookie);
            let lastaddr = *lastaddrp;
            let mut firstseg = *segp as usize;
            let lastlen = map.seg(firstseg).get().ds_len;
            let up = c.parent;
            // SAFETY: this entry's caller made the parent's `_dmamap_load_buffer` promise (the
            // field's `unsafe fn` type), forwarded as it is, the C's
            // `sc->sc_dmat->_dmamap_load_buffer(sc->sc_dmat, ..)`.
            unsafe {
                (up._dmamap_load_buffer)(
                    up,
                    map,
                    buf,
                    buflen,
                    p,
                    flags,
                    lastaddrp,
                    segp,
                    usedp,
                    lastbouncep,
                    first,
                )
            }?;
            let Some(mut rlen) = c.bus.dma_cells() else {
                return Ok(());
            };
            // If we already translated the first segment, don't do it again!
            if !first && lastaddr == map.seg(firstseg).get()._ds_paddr + lastlen {
                firstseg += 1;
            }
            dma_translate(&c.bus, map, firstseg..*segp as usize + 1, &mut rlen);
            Ok(())
        },
        _dmamap_load_raw: |t, map, segs, size, flags| {
            let c = tag_cookie(t._cookie);
            let up = c.parent;
            // SAFETY: as for `_dmamap_load_buffer`: the caller's promise, forwarded.
            unsafe { (up._dmamap_load_raw)(up, map, segs, size, flags) }?;
            let Some(mut rlen) = c.bus.dma_cells() else {
                return Ok(());
            };
            dma_translate(&c.bus, map, 0..map.dm_nsegs.get() as usize, &mut rlen);
            Ok(())
        },
        ..*own
    }));
    let mut g = BUS_TAGS.lock();
    // The lock was not held while the tag was made (the parent's look takes it): should
    // another look have made this bus's meanwhile, the first one kept wins and this one
    // stays leaked, unused (autoconfiguration is serial, so none does today).
    if let Some(&(_, t)) = g.iter().find(|(b, _)| MArc::ptr_eq(b, bus)) {
        return t;
    }
    g.push((bus.clone(), dmat));
    dmat
}

/// The segments `segs` of `map` translated through the bus's `dma-ranges`, one `rlen` for
/// them all (the C's, not reset between segments).
fn dma_translate(bus: &FdtBus, map: &BusDmamap, segs: Range<usize>, rlen: &mut usize) {
    // For each segment.
    for seg in segs {
        let mut s = map.seg(seg).get();
        s.ds_addr = bus.dma_step(s.ds_addr as u64, s.ds_len as u64, rlen) as BusAddr;
        map.seg(seg).set(s);
    }
}

/// `bsd`'s view of the offered nodes' DMA tags (the kernel's `FdtOffer` bridge,
/// `bridges.toml`). Scaffolding until the kernel's own DMA tag (F1 of N7.11).
struct BsdFdtOffer;

impl FdtOffer for BsdFdtOffer {
    /// The node's legacy DMA tag seen by the kernel (`pci_native`'s `dma_ref`, keyed by the
    /// tag's address): its bus's, or the `dma-coherent` copy of it for a node with the
    /// property (`mainbus.c:266-272`, `simplebus.c:251-257`; the pseudo-children `efi` and
    /// `apm`, node 0, get their bus's as it is).
    fn dma_tag(&self, fa: &FdtArgs) -> Option<DmaRef> {
        let dmat = legacy_bus_dmat(&fa.bus);
        let view = dma_ref(dmat, ptr::from_ref(dmat).addr());
        Some(if fa.node_coherent() {
            view.coherent()
        } else {
            view
        })
    }
}

/// The implementation [`register_fdt_offer`] registers.
static BSD_FDT_OFFER: BsdFdtOffer = BsdFdtOffer;

/// Registers [`BSD_FDT_OFFER`] with the kernel, once, before `config_rootfound("mainbus")`
/// (arm64's `cpu_configure`).
pub fn register_fdt_offer() {
    let _ = install_fdt_offer(&BSD_FDT_OFFER);
}
/* </CODE> */

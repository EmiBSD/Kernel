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
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1994 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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

/*
 * Copyright (c) 1995, 1996 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1994 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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

/*-
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum; by William R. Studenmund; by Jason R. Thorpe.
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
//! The legacy edge of the kernel's PCI (N7.5d): pci(4), ppb(4) and pciecam are the kernel's
//! (`kernel::dev::pci`, `kernel::dev::fdt::pciecam`), and the PCI drivers not moved yet (the
//! "fronts": ahci, ehci, em, re, vmx, mpi, nvme, ohci, sdhc (N7.7d), uhci, virtio, xhci) and
//! the ACPI files keep LZ's names and types through this module, re-exported as
//! `dev::pci::pci`, `dev::pci::pci_map` and, on arm64 and the host, `machine::pci_machdep`.
//!
//! Upstream: sys/dev/pci/pcivar.h @ 3ce1f3f79392
//! Upstream: sys/dev/pci/pci.c @ 3ce1f3f79392
//! Upstream: sys/dev/pci/pci_map.c @ 3ce1f3f79392
//! LZ: sys/dev/pci/pcivar.rs@e8249449d905
//! LZ: sys/dev/pci/pci.rs@e8249449d905
//! LZ: sys/dev/pci/pci_map.rs@e8249449d905
//!
//! Scaffolding (docs/SCAFFOLDING.md, "PCI's legacy edge"): each name goes with the last
//! front that uses it (N7.3d virtio_pci, N7.4c ahci/mpi/nvme, N7.7f the USB host
//! controllers, N7.8 em/re/vmx, N7.7d sdhc; azalia left at N7.12c) and the file with the last of
//! them.
//!
//! What it holds:
//! - The legacy types: `pci_chipset_tag_t` is the kernel's [`PciChipsetRef`], `pcitag_t` a
//!   bare `u64` (the kernel's [`Pcitag`]'s value: a front keeps it in a `Cell` and builds it
//!   from integers), `pci_intr_handle_t` the kernel's [`PciIntr`].
//! - The functions a front calls, each a conversion and one call of the kernel's: the
//!   configuration space through the chipset, the capability walk, the power states, the BAR
//!   decoding (`pci_mapreg_assign`, then the host's translation and `bus_space_map` of the
//!   legacy tag), the interrupt mapping and establishment.
//! - The presenter ([`present`], the shim's door `subr_autoconf.rs`'s `present_aux`): the
//!   kernel's [`PciArgs`] lent to a legacy driver as LZ's `struct pci_attach_args`, on the
//!   stack for the call, with the function's legacy tags.
//! - The legacy tags a host's probe hook sets on each function ([`pci_legacy_offer`]: the
//!   bus spaces a BAR is mapped through and the DMA tag, with the kernel's view of that tag,
//!   a `LegacyDmaMemory`, cached per tag).
//! - The interrupt cookie: an `M_DEVBUF` record whose first member is the machine's native
//!   handle (so `intr_barrier` reads it as any native cookie) and which owns the kernel's
//!   [`PciEstablished`] until `pci_intr_disestablish`.
//!
//! ## Deviations
//! - A BAR is mapped through the host's translation ([`PciChipset::translate`]) and a tag
//!   that maps CPU addresses (the root's, or the ACPI parent's): the C maps the bus address
//!   through the host's own bus space, whose `_space_map` translates. The result is the
//!   same region; no front maps a bus address through `pa_iot`/`pa_memt` itself, and none
//!   calls `bus_space_mmap` on them.
//! - The extents of `struct pci_attach_args` are the kernel's counted handles, lent as
//!   `&'static` from one leaked handle per extent: an extent a bridge would destroy at its
//!   detach outlives it, empty (scaffolding, docs/SCAFFOLDING.md).
//! - `pci_intr_establish*` allocate the cookie before the establish (`M_WAITOK`), where the
//!   C's chipset allocates it after; a refused establish frees it.
//!
//! ## Redesign
//! - LZ's `pci.rs` and `pci_map.rs` (the bus, its enumeration, the capability walk, the
//!   power states, the BAR decoding) are the kernel's since N7.5a; what is left of them here
//!   is the edge: thin calls with LZ's signatures, `Result`, `Option` and slices as before.
//! - `pba_bridgetag` and `pba_bridgeih` of a function's arguments are the kernel's
//!   [`PciBridge`] by value (`pa_bridge`); the DMA tag is lent twice, as the legacy
//!   `pa_dmat` and as the kernel's `DmaRef` (`pa_dmaref`) the kernel's interrupt code maps
//!   the MSI doorbell with.
//! - `pci_find_device` asks the kernel's walk with a closure over the legacy match function
//!   (the kernel's takes `&dyn Fn`), the found arguments lent back as legacy ones.

use core::any::Any;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{self, NonNull};

use alloc::vec::Vec;
use hal::cpu::intr::IPL_VM;
use hal::mem::malloc::{MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use kernel::base::extent::ExtentHandle;
use kernel::dev::intr::IntrHandler;
pub use kernel::dev::pci::pci::PCI_DOPM;
use kernel::dev::pci::pci::{
    pci_find_device as native_find_device, pci_get_capability as native_get_capability,
    pci_get_powerstate as native_get_powerstate, pci_intr_msix_count as native_msix_count,
    pci_matchbyid as native_matchbyid, pci_min_powerstate as native_min_powerstate,
    pci_set_powerstate as native_set_powerstate,
};
use kernel::dev::pci::pci_map::{
    pci_mapreg_assign, pci_mapreg_probe as native_mapreg_probe,
    pci_mapreg_type as native_mapreg_type,
};
pub use kernel::dev::pci::pcivar::PciIntrStr;
use kernel::dev::pci::pcivar::{
    DmaRef, PciArgs, PciBusArgs, PciChipsetRef, PciEstablished, PciIntr, PciSpace,
    Pcitag as NativeTag,
};

use crate::dev::bus_dma_native::LegacyDmaMemory;
use crate::dev::pci::pcireg::{PCI_MAPREG_TYPE, PCI_MAPREG_TYPE_IO};
use crate::dev::pci::pcivar::{
    PCI_FLAGS_IO_ENABLED, PCI_FLAGS_MEM_ENABLED, PciAttachArgs, PciMatchid, Pcireg,
};
use crate::kern::kern_malloc::{free, malloc};
use crate::kern::kern_sched::cpu_number_of;
use crate::kern::subr_prf::panic;
use crate::machine::bus::{
    BusAddr, BusDmaTag, BusSize, BusSpaceHandle, BusSpaceTag, bus_dma_tag_coherent_copy,
    bus_space_map,
};
use crate::machine::cpu::CpuInfo;
use crate::machine::intr::NativeIntrHandle;
use crate::sys::errno::Errno;
use crate::sys::malloc::{M_DEVBUF, M_WAITOK};

pub use crate::machine::{pci_lookup_segment, pci_mcfg_init};

/// `printf` under `DEBUG`.
macro_rules! debug_printf {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug")]
        crate::kern::subr_prf::printf(format_args!($($arg)*));
    };
}

/// `pci_chipset_tag_t`: the kernel's host bridge.
pub type PciChipsetTag = PciChipsetRef;
/// `pcitag_t`: the kernel's [`NativeTag`]'s value.
pub type Pcitag = u64;
/// `pci_intr_handle_t`: the kernel's.
pub type PciIntrHandle = PciIntr;
/// The interrupt handler `pci_intr_establish` takes: `int (*)(void *)`.
pub type PciIntrFn = fn(*mut c_void) -> i32;

/// The C's `#if defined(__i386__) || defined(__amd64__)` in `virtio_pci`: arm64 decides MSI
/// per bus, not per host bridge.
pub const PCI_MSI_PER_BRIDGE: bool = false;

/// The legacy tags of one function, set by its host's probe hook ([`pci_legacy_offer`]) in
/// the kernel's [`PciArgs::legacy`] slot: what a front gets as `pa_iot`, `pa_memt` and
/// `pa_dmat`. The two bus spaces map CPU addresses (the edge translates a BAR first).
pub struct PciLegacyTags {
    /// `pa_iot`.
    pub iot: BusSpaceTag,
    /// `pa_memt`.
    pub memt: BusSpaceTag,
    /// `pa_dmat`.
    pub dmat: BusDmaTag,
}

/// An interrupt cookie a front holds: the machine's native handle first (what
/// `intr_barrier` reads), then the kernel's established interrupt, owned until
/// `pci_intr_disestablish`. An `M_DEVBUF` block of this size.
#[repr(C)]
struct PciCookie {
    /// The handle `intr_barrier` and the machine's handle functions read.
    nih: NativeIntrHandle,
    /// What `PciChipset::intr_disestablish` takes back.
    est: PciEstablished,
}

/// \[`IPL_VM`\] the kernel's view of each legacy DMA tag a host offered, by the caller's key
/// (the tag's address): one wrapper per tag, so a rescan leaks nothing new.
static DMA_REFS: Mutexed<Vec<(usize, &'static LegacyDmaMemory)>> = Mutexed::new(IPL_VM, Vec::new());

/// \[`IPL_VM`\] one leaked handle per extent lent to a front (`pa_ioex`, ...).
static EXTENTS: Mutexed<Vec<&'static ExtentHandle>> = Mutexed::new(IPL_VM, Vec::new());

/// The kernel's view of the legacy DMA tag `tag` (known by `key`, its address): the cached
/// wrapper, or a new one, leaked (a function's tag lives as long as the C's). Also the FDT
/// offer's `fa_dmat` (`FdtOffer::dma_tag`, N7.3d's virtio_mmio).
pub(crate) fn dma_ref(tag: BusDmaTag, key: usize) -> DmaRef {
    if let Some(&(_, m)) = DMA_REFS.lock().iter().find(|(k, _)| *k == key) {
        return m;
    }
    let Some(m) = MBox::new(M_DEVBUF, M_WAITOK, LegacyDmaMemory::new(tag)) else {
        panic(format_args!("pci: out of memory for a DMA tag"));
    };
    let mut g = DMA_REFS.lock();
    // Autoconfiguration is serial: no other offer made one for this key meanwhile.
    if let Some(&(_, old)) = g.iter().find(|(k, _)| *k == key) {
        return old;
    }
    let m: &'static LegacyDmaMemory = MBox::leak(m);
    g.push((key, m));
    m
}

/// The kernel's view of `of`'s coherent copy (`DmaTag::coherent` of a legacy tag that is not
/// coherent, N7.11a): the machine's copy of `of`'s tag with `BUS_DMA_COHERENT`
/// ([`bus_dma_tag_coherent_copy`]), made at the first call and cached under `of`'s address
/// with its low bit set (a view's address is aligned, so no offered tag's key is the same):
/// a second call makes no second copy, and `pci_legacy_dmat` finds the copy's view as it
/// finds every offered tag's.
pub(crate) fn coherent_dma_ref(of: &'static LegacyDmaMemory) -> DmaRef {
    let key = ptr::from_ref(of).addr() | 1;
    if let Some(&(_, m)) = DMA_REFS.lock().iter().find(|(k, _)| *k == key) {
        return m;
    }
    dma_ref(bus_dma_tag_coherent_copy(of.tag()), key)
}

/// The `&'static` lent to a front for the extent `h`: one leaked handle per extent.
fn extent_ref(h: &ExtentHandle) -> &'static ExtentHandle {
    if let Some(&r) = EXTENTS.lock().iter().find(|r| MArc::ptr_eq(r, h)) {
        return r;
    }
    let Some(b) = MBox::new(M_DEVBUF, M_WAITOK, h.clone()) else {
        panic(format_args!("pci: out of memory for an extent handle"));
    };
    let mut g = EXTENTS.lock();
    if let Some(&r) = g.iter().find(|r| MArc::ptr_eq(r, h)) {
        return r;
    }
    let r: &'static ExtentHandle = MBox::leak(b);
    g.push(r);
    r
}

/// A host's probe hook's legacy half for one function: the legacy tags stored in its
/// [`PciArgs::legacy`] slot and its kernel DMA tag (`pa.dmat`) the cached wrapper over
/// `tags.dmat`, whose address `dmat_key` is. Set once per function, as the C's
/// `pa->pa_dmat = ...` of `pci_probe_device_hook`.
pub fn pci_legacy_offer(pa: &mut PciArgs, tags: PciLegacyTags, dmat_key: usize) {
    pa.dmat = Some(dma_ref(tags.dmat, dmat_key));
    let Some(a) = MArc::new(M_DEVBUF, M_WAITOK, tags) else {
        panic(format_args!("pci: out of memory for legacy tags"));
    };
    let _ = pa.legacy().set(MArc::erase(a));
}

/// The C's incoming `pa->pa_dmat` of a host's probe hook: the legacy tag whose kernel view
/// is `pa.dmat` (a bridge's function's tag, which the kernel's ppb(4) passes to its bus),
/// found by the view's identity among the offered ones; `None` for a view no offer made
/// (the host's own bus), where the hook starts from the host's tag.
pub fn pci_legacy_dmat(pa: &PciArgs) -> Option<BusDmaTag> {
    let d = pa.dmat?;
    DMA_REFS
        .lock()
        .iter()
        .find(|&&(_, m)| ptr::addr_eq(ptr::from_ref(m), ptr::from_ref(d)))
        .map(|&(_, m)| m.tag())
}

/// The legacy tags a host's probe hook set on `pa`; `panic(9)` for a function no hook
/// offered (a host without a legacy half cannot have legacy children).
fn legacy_tags(pa: &PciArgs) -> &PciLegacyTags {
    match pa
        .legacy()
        .get()
        .and_then(|t: &AnyArc| t.downcast_ref::<PciLegacyTags>())
    {
        Some(t) => t,
        None => panic(format_args!(
            "pci: {}:{}:{} has no legacy tags",
            pa.bus, pa.device, pa.function
        )),
    }
}

/// The legacy `struct pci_attach_args` of the kernel's `pa`.
fn legacy_args(pa: &PciArgs) -> PciAttachArgs {
    let tags = legacy_tags(pa);
    PciAttachArgs {
        pa_iot: tags.iot,
        pa_memt: tags.memt,
        pa_dmat: tags.dmat,
        pa_dmaref: pa.dmat,
        pa_pc: pa.pc,
        pa_flags: pa.flags,
        pa_ioex: pa.ioex.as_ref().map(extent_ref),
        pa_memex: pa.memex.as_ref().map(extent_ref),
        pa_pmemex: pa.pmemex.as_ref().map(extent_ref),
        pa_busex: pa.busex.as_ref().map(extent_ref),
        pa_domain: pa.domain,
        pa_bus: pa.bus,
        pa_device: pa.device,
        pa_function: pa.function,
        pa_tag: pa.tag.0,
        pa_id: pa.id,
        pa_class: pa.class,
        pa_bridge: pa.bridge,
        pa_intrswiz: pa.intrswiz,
        pa_intrtag: pa.intrtag.0,
        pa_intrpin: pa.intrpin,
        pa_intrline: pa.intrline,
        pa_rawintrpin: pa.rawintrpin,
    }
}

/// The kernel's `PciArgs` of a legacy `pa` (a front's, which may have changed `pa_flags`):
/// what the kernel's functions read of it. Its legacy slot is empty: nothing of the kernel
/// reads it.
fn native_args(pa: &PciAttachArgs) -> PciArgs {
    let bus = PciBusArgs {
        busname: b"pci",
        dmat: pa.pa_dmaref,
        pc: pa.pa_pc,
        flags: pa.pa_flags,
        ioex: pa.pa_ioex.cloned(),
        memex: pa.pa_memex.cloned(),
        pmemex: pa.pa_pmemex.cloned(),
        busex: pa.pa_busex.cloned(),
        domain: pa.pa_domain,
        bus: pa.pa_bus,
        bridge: pa.pa_bridge,
        intrswiz: pa.pa_intrswiz,
        intrtag: NativeTag(pa.pa_intrtag),
    };
    let mut n = PciArgs::new(&bus, pa.pa_device, pa.pa_function, NativeTag(pa.pa_tag));
    n.id = pa.pa_id;
    n.class = pa.pa_class;
    n.intrtag = NativeTag(pa.pa_intrtag);
    n.intrpin = pa.pa_intrpin;
    n.intrline = pa.pa_intrline;
    n.rawintrpin = pa.pa_rawintrpin;
    n
}

/// pci(4)'s presenter (the shim's door, `subr_autoconf.rs`'s `present_aux`): the kernel's
/// [`PciArgs`] lent to a legacy driver as `struct pci_attach_args`, on the stack for the
/// call; `false`, nothing lent, for an argument of another type.
pub fn present(aux: &(dyn Any + Send + Sync), f: &mut dyn FnMut(*mut c_void)) -> bool {
    let Some(pa) = aux.downcast_ref::<PciArgs>() else {
        return false;
    };
    let mut lpa = legacy_args(pa);
    f(ptr::from_mut(&mut lpa).cast());
    true
}

/// `pci_make_tag(pc, bus, device, function)`.
pub fn pci_make_tag(pc: PciChipsetTag, bus: i32, device: i32, function: i32) -> Pcitag {
    pc.make_tag(bus as u32, device as u32, function as u32).0
}

/// `pci_decompose_tag(pc, tag, &bus, &device, &function)`.
pub fn pci_decompose_tag(pc: PciChipsetTag, tag: Pcitag) -> (i32, i32, i32) {
    let (b, d, f) = pc.decompose_tag(NativeTag(tag));
    (b as i32, d as i32, f as i32)
}

/// `PCITAG_NODE(tag)`: the device-tree node of the function, 0 when it has none.
pub fn pcitag_node(tag: Pcitag) -> i32 {
    NativeTag(tag).node()
}

/// `pci_conf_read(pc, tag, reg)`.
pub fn pci_conf_read(pc: PciChipsetTag, tag: Pcitag, reg: i32) -> Pcireg {
    pc.conf_read(NativeTag(tag), reg)
}

/// `pci_conf_write(pc, tag, reg, data)`.
pub fn pci_conf_write(pc: PciChipsetTag, tag: Pcitag, reg: i32, data: Pcireg) {
    pc.conf_write(NativeTag(tag), reg, data)
}

/// `pci_get_capability`: the offset and first register of capability `capid`.
pub fn pci_get_capability(pc: PciChipsetTag, tag: Pcitag, capid: i32) -> Option<(i32, Pcireg)> {
    native_get_capability(pc, NativeTag(tag), capid)
}

/// `pci_find_device`: the first function `match_` answers for on any pci(4) bus, its
/// arguments written to `pa`; nonzero when one did.
pub fn pci_find_device(pa: &mut PciAttachArgs, match_: fn(&PciAttachArgs) -> i32) -> i32 {
    let m = |n: &PciArgs| match_(&legacy_args(n));
    match native_find_device(&m) {
        Some(found) => {
            *pa = legacy_args(&found);
            1
        }
        None => 0,
    }
}

/// `pci_get_powerstate`.
pub fn pci_get_powerstate(pc: PciChipsetTag, tag: Pcitag) -> i32 {
    native_get_powerstate(pc, NativeTag(tag))
}

/// `pci_min_powerstate(pc, tag)`: arm64's lowest state.
pub fn pci_min_powerstate(pc: PciChipsetTag, tag: Pcitag) -> Pcireg {
    native_min_powerstate(pc, NativeTag(tag))
}

/// `pci_set_powerstate`: moves the function to `state`, returning the state it was in.
pub fn pci_set_powerstate(pc: PciChipsetTag, tag: Pcitag, state: i32) -> i32 {
    native_set_powerstate(pc, NativeTag(tag), state)
}

/// `pci_matchbyid`: 1 when the function's vendor and product are in `ids`.
pub fn pci_matchbyid(pa: &PciAttachArgs, ids: &[PciMatchid]) -> i32 {
    native_matchbyid(&native_args(pa), ids)
}

/// `pci_intr_msix_count`: the function's MSI-X vectors (0 without MSI).
pub fn pci_intr_msix_count(pa: &PciAttachArgs) -> i32 {
    native_msix_count(&native_args(pa))
}

/// `pci_mapreg_type`: the type bits of the BAR at `reg`.
pub fn pci_mapreg_type(pc: PciChipsetTag, tag: Pcitag, reg: i32) -> Pcireg {
    native_mapreg_type(pc, NativeTag(tag), reg)
}

/// `pci_mapreg_probe`: the type bits of the BAR at `reg`, `None` when the register is not
/// implemented.
pub fn pci_mapreg_probe(pc: PciChipsetTag, tag: Pcitag, reg: i32) -> Option<Pcireg> {
    native_mapreg_probe(pc, NativeTag(tag), reg)
}

/// `pci_mapreg_map`: the BAR at `reg` assigned (the kernel's `pci_mapreg_assign`), limited
/// to `maxsize` (if not 0), translated by the host and mapped through `pa_iot` or `pa_memt`:
/// `(tag, handle, bus address, size)`.
pub fn pci_mapreg_map(
    pa: &PciAttachArgs,
    reg: i32,
    type_: Pcireg,
    flags: u32,
    maxsize: BusSize,
) -> Result<(BusSpaceTag, BusSpaceHandle, BusAddr, BusSize), Errno> {
    let (base, size) = pci_mapreg_assign(&native_args(pa), reg, type_)?;
    let mut size = size as BusSize;

    let (tag, space) = if PCI_MAPREG_TYPE(type_) == PCI_MAPREG_TYPE_IO {
        if pa.pa_flags & PCI_FLAGS_IO_ENABLED == 0 {
            return Err(Errno::EINVAL);
        }
        (pa.pa_iot, PciSpace::Io)
    } else {
        if pa.pa_flags & PCI_FLAGS_MEM_ENABLED == 0 {
            return Err(Errno::EINVAL);
        }
        (pa.pa_memt, PciSpace::Mem)
    };

    // The caller can request limitation of the mapping's size.
    if maxsize != 0 && size > maxsize {
        debug_printf!(
            "pci_mapreg_map: limited PCI mapping from {:x} to {:x}\n",
            size,
            maxsize
        );
        size = maxsize;
    }

    // The step of the host's `_space_map` override: the CPU's address of the region.
    let cpu = pa.pa_pc.translate(space, base, size as u64)?;
    // SAFETY: the region is the one the device's own BAR decodes, which the firmware or
    // `pci_mapreg_assign` placed, at the CPU address its host translates it to; this driver
    // owns the device it was attached to, and `tag` maps CPU addresses
    // (`PciLegacyTags`).
    let handle = unsafe { bus_space_map(tag, cpu.as_usize(), size, flags) }?;

    Ok((tag, handle, base as BusAddr, size))
}

/// `pci_intr_map(pa, &ih)`: the function's INTx, `None` for the C's nonzero.
pub fn pci_intr_map(pa: &PciAttachArgs) -> Option<PciIntrHandle> {
    pa.pa_pc.intr_map(&native_args(pa))
}

/// `pci_intr_map_msi(pa, &ih)`.
pub fn pci_intr_map_msi(pa: &PciAttachArgs) -> Option<PciIntrHandle> {
    pa.pa_pc.intr_map_msi(&native_args(pa))
}

/// `pci_intr_map_msix(pa, vec, &ih)`.
pub fn pci_intr_map_msix(pa: &PciAttachArgs, vec: i32) -> Option<PciIntrHandle> {
    pa.pa_pc.intr_map_msix(&native_args(pa), vec as u32)
}

/// `pci_intr_string(pc, ih)`.
pub fn pci_intr_string(pc: PciChipsetTag, ih: PciIntrHandle) -> PciIntrStr {
    pc.intr_string(ih)
}

/// `pci_intr_establish(pc, ih, level, func, arg, what)`: as `pci_intr_establish_cpu` on
/// the primary CPU.
pub fn pci_intr_establish(
    pc: PciChipsetTag,
    ih: PciIntrHandle,
    level: i32,
    func: PciIntrFn,
    arg: *mut c_void,
    what: &'static str,
) -> Option<NonNull<c_void>> {
    pci_intr_establish_cpu(pc, ih, level, None, func, arg, what)
}

/// `pci_intr_establish_cpu(pc, ih, level, ci, func, arg, what)`: `func(arg)` established by
/// the host, the cookie a [`PciCookie`] that owns it; `None` when the host refuses.
#[allow(clippy::too_many_arguments)] // the C's signature
pub fn pci_intr_establish_cpu(
    pc: PciChipsetTag,
    ih: PciIntrHandle,
    level: i32,
    ci: Option<&'static CpuInfo>,
    func: PciIntrFn,
    arg: *mut c_void,
    what: &'static str,
) -> Option<NonNull<c_void>> {
    let p = malloc(size_of::<PciCookie>(), M_DEVBUF, M_WAITOK)?.cast::<PciCookie>();
    let h = IntrHandler::Raw(func, arg.expose_provenance());
    let Some(est) = pc.intr_establish(ih, level, ci.map(cpu_number_of), h, what) else {
        free(p.cast(), M_DEVBUF, size_of::<PciCookie>());
        return None;
    };
    let rec = PciCookie {
        nih: NativeIntrHandle::new(est.handle()),
        est,
    };
    // SAFETY: `p` is a fresh `malloc(9)` block of `size_of::<PciCookie>()` bytes, aligned
    // for it (the blocks are aligned to their power-of-two size, at least 16, and the record
    // needs 8), not shared with anyone yet: written once before the cookie leaves.
    unsafe { p.write(rec) };
    Some(p.cast())
}

/// `pci_intr_disestablish(pc, cookie)`: the record taken back, the interrupt disestablished
/// by its host, the block freed.
///
/// # Safety
///
/// `cookie` came from `pci_intr_establish*` on `pc` and is not used afterwards.
pub unsafe fn pci_intr_disestablish(pc: PciChipsetTag, cookie: NonNull<c_void>) {
    // SAFETY: the caller's promise: `cookie` is the block `pci_intr_establish_cpu` wrote a
    // `PciCookie` into and nobody reads it again; the read moves the record out once, and the
    // block is freed below without being read.
    let rec = unsafe { cookie.cast::<PciCookie>().read() };
    pc.intr_disestablish(rec.est);
    free(cookie.cast(), M_DEVBUF, size_of::<PciCookie>());
}

/// Host tests: the extents and DMA wrappers lent so far forgotten (never freed: a front may
/// still hold them); called by the tests that offer tags.
#[cfg(test)]
pub(crate) fn pci_native_test_reset() {
    core::mem::forget(core::mem::take(&mut *DMA_REFS.lock()));
    core::mem::forget(core::mem::take(&mut *EXTENTS.lock()));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests of the edge over a one-bus host built here: the tag and configuration
    // wrappers, the presenter (the legacy arguments a front gets, its flags carried back to
    // the kernel's), the BAR mapped through the host's translation, the DMA wrapper and the
    // extent handles cached, a refused establish. [`attach_args`] is shared with `if_em_hw`'s
    // tests (as `pci_map::tests::attach_args`).

    use std::boxed::Box;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::{assert, assert_eq};

    use hal::sync::once::OnceStatic;
    use kernel::base::extent::Extent;
    use kernel::dev::device::DevRef;
    use kernel::dev::pci::pcivar::{PciBridge, PciChipset, PciIntrKind};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::pci::pcireg::{PCI_COMMAND_STATUS_REG, PCI_MAPREG_TYPE_MEM};
    use crate::kern::subr_pool::tests::setup_real_memory;
    use crate::machine::bus::bus_space_vaddr;

    /// Where the test host's memory window starts on the bus, and where the CPU sees it.
    const MEM_BUS: u64 = 0x1000_0000;
    const MEM_CPU: u64 = 0x4_1000_0000;
    const MEM_SIZE: u64 = 0x1000_0000;

    /// A host bridge of one bus: each function's 64 registers by (device, function), BAR 0's
    /// size by function (a write keeps the bits the size leaves writable), one memory window
    /// translated to [`MEM_CPU`], INTx mapped, MSI never, every establish refused.
    pub(crate) struct TestChipset {
        regs: Mutex<BTreeMap<(u32, u32), [u32; 64]>>,
        bar0: BTreeMap<(u32, u32), u64>,
        legacy: OnceStatic<AnyArc>,
    }

    impl TestChipset {
        /// A host with function `(dev, func)` of `id`, BAR 0 a 32-bit memory BAR of
        /// `size` bytes at `base`.
        fn with(dev: u32, func: u32, id: u32, size: u64, base: u32) -> &'static TestChipset {
            let mut r = [0u32; 64];
            r[0] = id;
            r[4] = base;
            let mut regs = BTreeMap::new();
            regs.insert((dev, func), r);
            let mut bar0 = BTreeMap::new();
            bar0.insert((dev, func), size);
            Box::leak(Box::new(TestChipset {
                regs: Mutex::new(regs),
                bar0,
                legacy: OnceStatic::new(),
            }))
        }

        fn reg(&self, dev: u32, func: u32, reg: usize) -> u32 {
            self.regs.lock().unwrap()[&(dev, func)][reg]
        }
    }

    impl PciChipset for TestChipset {
        fn attach_hook(&self, _p: Option<&DevRef>, _b: &DevRef, _pba: &PciBusArgs) {}
        fn bus_maxdevs(&self, _bus: u32) -> u32 {
            32
        }
        fn make_tag(&self, bus: u32, dev: u32, func: u32) -> NativeTag {
            NativeTag(u64::from(bus) << 20 | u64::from(dev) << 15 | u64::from(func) << 12)
        }
        fn decompose_tag(&self, tag: NativeTag) -> (u32, u32, u32) {
            let t = tag.0 as u32;
            ((t >> 20) & 0xff, (t >> 15) & 0x1f, (t >> 12) & 0x7)
        }
        fn conf_size(&self, _tag: NativeTag) -> i32 {
            0x100
        }
        fn conf_read(&self, tag: NativeTag, reg: i32) -> Pcireg {
            let (_, d, f) = self.decompose_tag(tag);
            self.regs
                .lock()
                .unwrap()
                .get(&(d, f))
                .map_or(0xffff_ffff, |r| r[(reg / 4) as usize])
        }
        fn conf_write(&self, tag: NativeTag, reg: i32, v: Pcireg) {
            let (_, d, f) = self.decompose_tag(tag);
            let mut regs = self.regs.lock().unwrap();
            let Some(r) = regs.get_mut(&(d, f)) else {
                return;
            };
            r[(reg / 4) as usize] = if reg == 0x10 {
                let size = self.bar0[&(d, f)];
                v & !(size as u32 - 1) & !0xf
            } else {
                v
            };
        }
        fn probe_device_hook(&self, _pa: &mut PciArgs) -> bool {
            false
        }
        fn intr_map(&self, pa: &PciArgs) -> Option<PciIntr> {
            (pa.intrpin != 0).then_some(PciIntr {
                tag: pa.intrtag,
                pin: u32::from(pa.intrpin),
                line: 0,
                kind: PciIntrKind::Intx,
                dmat: pa.dmat,
            })
        }
        fn intr_map_msi(&self, _pa: &PciArgs) -> Option<PciIntr> {
            None
        }
        fn intr_map_msivec(&self, _pa: &PciArgs, _vec: u32) -> Option<PciIntr> {
            None
        }
        fn intr_map_msix(&self, _pa: &PciArgs, _vec: u32) -> Option<PciIntr> {
            None
        }
        fn intr_string(&self, ih: PciIntr) -> PciIntrStr {
            PciIntrStr::new(format_args!("irq {}", ih.pin))
        }
        #[cfg(target_arch = "aarch64")]
        fn intr_establish(
            &self,
            _ih: PciIntr,
            _level: i32,
            _cpu: Option<usize>,
            _h: IntrHandler,
            _name: &'static str,
        ) -> Option<PciEstablished> {
            None
        }
        #[cfg(target_arch = "aarch64")]
        fn intr_disestablish(&self, _e: PciEstablished) {}
        fn translate(&self, space: PciSpace, addr: u64, size: u64) -> Result<Paddr, Errno> {
            match space {
                PciSpace::Mem if addr >= MEM_BUS && addr + size <= MEM_BUS + MEM_SIZE => {
                    Ok(Paddr::new((addr - MEM_BUS + MEM_CPU) as usize))
                }
                _ => Err(Errno::ENXIO),
            }
        }
        fn legacy(&self) -> &OnceStatic<AnyArc> {
            &self.legacy
        }
    }

    /// The bus arguments of the host `pc`'s bus 0.
    fn bus_args(pc: PciChipsetRef) -> PciBusArgs {
        PciBusArgs {
            busname: b"pci",
            dmat: None,
            pc,
            flags: PCI_FLAGS_IO_ENABLED | PCI_FLAGS_MEM_ENABLED,
            ioex: None,
            memex: None,
            pmemex: None,
            busex: None,
            domain: 0,
            bus: 0,
            bridge: None,
            intrswiz: 0,
            intrtag: NativeTag(0),
        }
    }

    /// Attach arguments for function `(bus, dev, func)` of an empty host (every register
    /// reads all ones), I/O and memory enabled: a softc's filler.
    pub(crate) fn attach_args(bus: i32, dev: i32, func: i32) -> PciAttachArgs {
        let pc: PciChipsetRef = Box::leak(Box::new(TestChipset {
            regs: Mutex::new(BTreeMap::new()),
            bar0: BTreeMap::new(),
            legacy: OnceStatic::new(),
        }));
        let tag = pci_make_tag(pc, bus, dev, func);
        PciAttachArgs {
            pa_iot: Default::default(),
            pa_memt: Default::default(),
            pa_dmat: Default::default(),
            pa_dmaref: None,
            pa_pc: pc,
            pa_flags: PCI_FLAGS_IO_ENABLED | PCI_FLAGS_MEM_ENABLED,
            pa_ioex: None,
            pa_memex: None,
            pa_pmemex: None,
            pa_busex: None,
            pa_domain: 0,
            pa_bus: bus as u32,
            pa_device: dev as u32,
            pa_function: func as u32,
            pa_tag: tag,
            pa_id: 0,
            pa_class: 0,
            pa_bridge: None,
            pa_intrswiz: 0,
            pa_intrtag: tag,
            pa_intrpin: 0,
            pa_intrline: 0,
            pa_rawintrpin: 0,
        }
    }

    /// The kernel's arguments of function `(3, 0)` of `pc`, offered with the host's tags.
    fn offered(pc: PciChipsetRef) -> PciArgs {
        let bus = bus_args(pc);
        let mut pa = PciArgs::new(&bus, 3, 0, pc.make_tag(0, 3, 0));
        pa.id = pc.conf_read(pa.tag, 0);
        pa.intrpin = 1;
        pa.rawintrpin = 1;
        pci_legacy_offer(
            &mut pa,
            PciLegacyTags {
                iot: Default::default(),
                memt: Default::default(),
                dmat: Default::default(),
            },
            1,
        );
        pa
    }

    /// The legacy arguments the presenter lends for `pa`.
    fn presented(pa: &PciArgs) -> PciAttachArgs {
        let mut out = None;
        let lent = present(pa, &mut |p| {
            // SAFETY: the presenter lends a `PciAttachArgs` on its stack for the call.
            out = Some(unsafe { *p.cast::<PciAttachArgs>() });
        });
        assert!(lent);
        out.unwrap()
    }

    #[test]
    fn tags_and_registers_go_through_the_host() {
        let pc = TestChipset::with(3, 1, 0x1234_1af4, 0x1000, 0x1000_0000);
        let tag = pci_make_tag(pc, 0, 3, 1);
        assert_eq!(tag, 3 << 15 | 1 << 12);
        assert_eq!(pci_decompose_tag(pc, tag), (0, 3, 1));
        assert_eq!(pci_conf_read(pc, tag, 0), 0x1234_1af4);
        pci_conf_write(pc, tag, 0x3c, 0x0102);
        assert_eq!(pc.reg(3, 1, 0x3c / 4), 0x0102);
        // An absent function reads all ones.
        assert_eq!(pci_conf_read(pc, pci_make_tag(pc, 0, 4, 0), 0), 0xffff_ffff);
        // No capability list.
        assert_eq!(pci_get_capability(pc, tag, 0x05), None);
        assert_eq!(pcitag_node(tag), 0);
    }

    #[test]
    fn the_presenter_lends_the_kernels_arguments() {
        let _g = setup_real_memory();
        pci_native_test_reset();
        let pc = TestChipset::with(3, 0, 0x1000_1af4, 0x1000, 0x1000_0000);
        let mut pa = offered(pc);
        pa.class = 0x0200_0000;
        pa.bridge = Some(PciBridge {
            tag: NativeTag(0x8000),
            ih: [None; 4],
        });
        let ex = Extent::create_shared(b"test pcimem", 0, u64::MAX, M_DEVBUF, 0).unwrap();
        pa.memex = Some(ex.clone());

        let lpa = presented(&pa);
        assert_eq!(lpa.pa_tag, pa.tag.0);
        assert_eq!(lpa.pa_id, 0x1000_1af4);
        assert_eq!(lpa.pa_class, 0x0200_0000);
        assert_eq!((lpa.pa_bus, lpa.pa_device, lpa.pa_function), (0, 3, 0));
        assert_eq!(lpa.pa_intrpin, 1);
        assert_eq!(lpa.pa_bridge.map(|b| b.tag.0), Some(0x8000));
        assert!(lpa.pa_dmaref.is_some());
        assert!(ptr::addr_eq(lpa.pa_pc, pc as &dyn PciChipset));
        assert!(MArc::ptr_eq(lpa.pa_memex.unwrap(), &ex));
        assert!(lpa.pa_ioex.is_none());

        // The same extent and the same DMA tag are lent through the same leaked handle and
        // wrapper, a second presentation leaking nothing new.
        let again = presented(&pa);
        assert!(ptr::eq(again.pa_memex.unwrap(), lpa.pa_memex.unwrap()));
        assert!(ptr::addr_eq(
            again.pa_dmaref.unwrap(),
            lpa.pa_dmaref.unwrap()
        ));
        assert_eq!(EXTENTS.lock().len(), 1);
        assert_eq!(DMA_REFS.lock().len(), 1);

        // Another type is not the presenter's.
        assert!(!present(&5u32, &mut |_| {}));
        pci_native_test_reset();
    }

    #[test]
    fn a_hook_behind_a_bridge_starts_from_the_bridges_tag() {
        let _g = setup_real_memory();
        pci_native_test_reset();
        let pc = TestChipset::with(3, 0, 0x1000_1af4, 0x1000, 0x1000_0000);
        // On the host's own bus the incoming view is none: the hook starts from the host's.
        let bus = bus_args(pc);
        let root = PciArgs::new(&bus, 3, 0, pc.make_tag(0, 3, 0));
        assert!(pci_legacy_dmat(&root).is_none());

        // A bridge's function offered its tag; ppb(4) passes its view to the bus behind it,
        // whose functions' hooks find the bridge's legacy tag again.
        let bridge = offered(pc);
        let mut behind = bus_args(pc);
        behind.bus = 1;
        behind.dmat = bridge.dmat;
        let pa = PciArgs::new(&behind, 0, 0, pc.make_tag(1, 0, 0));
        assert_eq!(pci_legacy_dmat(&pa), Some(Default::default()));

        // A view no offer made (a kernel tag) is not the edge's: the host's again.
        let other: DmaRef = Box::leak(Box::new(LegacyDmaMemory::new(Default::default())));
        behind.dmat = Some(other);
        let pa = PciArgs::new(&behind, 0, 0, pc.make_tag(1, 0, 0));
        assert!(pci_legacy_dmat(&pa).is_none());
        pci_native_test_reset();
    }

    #[test]
    fn a_fronts_flags_reach_the_kernel() {
        let _g = setup_real_memory();
        pci_native_test_reset();
        let pc = TestChipset::with(3, 0, 0x1000_1af4, 0x1000, 0x1000_0000);
        let mut lpa = presented(&offered(pc));
        let ih = pci_intr_map(&lpa).unwrap();
        assert_eq!(ih.pin, 1);
        assert_eq!(pci_intr_string(pc, ih).as_bytes(), b"irq 1");
        assert!(pci_intr_map_msi(&lpa).is_none());
        // A front that turns memory decoding off is refused the BAR, as the C.
        lpa.pa_flags &= !PCI_FLAGS_MEM_ENABLED;
        assert_eq!(
            pci_mapreg_map(&lpa, 0x10, PCI_MAPREG_TYPE_MEM, 0, 0).map(|m| m.2),
            Err(Errno::EINVAL)
        );
        assert_eq!(native_args(&lpa).flags & PCI_FLAGS_MEM_ENABLED, 0);
        pci_native_test_reset();
    }

    #[test]
    fn a_bar_is_mapped_at_the_hosts_translation() {
        let _g = setup_real_memory();
        pci_native_test_reset();
        let pc = TestChipset::with(3, 0, 0x1000_1af4, 0x4000, 0x1000_8000);
        let lpa = presented(&offered(pc));

        let (t, h, base, size) = pci_mapreg_map(&lpa, 0x10, PCI_MAPREG_TYPE_MEM, 0, 0).unwrap();
        assert_eq!((base, size), (0x1000_8000, 0x4000));
        assert_eq!(bus_space_vaddr(t, h) as u64, MEM_CPU + 0x8000);
        // Decoding and bus mastering on.
        assert_eq!(pc.reg(3, 0, PCI_COMMAND_STATUS_REG as usize / 4) & 0x6, 0x6);

        // A size limit.
        let (_, _, _, size) = pci_mapreg_map(&lpa, 0x10, PCI_MAPREG_TYPE_MEM, 0, 0x1000).unwrap();
        assert_eq!(size, 0x1000);

        // A BAR outside every window is the host's ENXIO.
        let pc = TestChipset::with(3, 0, 0x1000_1af4, 0x1000, 0x3000_0000);
        let lpa = presented(&offered(pc));
        assert_eq!(
            pci_mapreg_map(&lpa, 0x10, PCI_MAPREG_TYPE_MEM, 0, 0).map(|m| m.2),
            Err(Errno::ENXIO)
        );
        pci_native_test_reset();
    }

    #[test]
    fn a_refused_establish_gives_no_cookie() {
        let _g = setup_real_memory();
        pci_native_test_reset();
        let pc = TestChipset::with(3, 0, 0x1000_1af4, 0x1000, 0x1000_0000);
        let lpa = presented(&offered(pc));
        let ih = pci_intr_map(&lpa).unwrap();
        fn handler(_: *mut c_void) -> i32 {
            1
        }
        assert!(pci_intr_establish(pc, ih, 0, handler, ptr::null_mut(), "test").is_none());
        pci_native_test_reset();
    }

    #[test]
    fn the_matchbyid_table_is_the_kernels() {
        let mut lpa = attach_args(0, 3, 0);
        lpa.pa_id = 0x1000_1af4;
        let ids = [PciMatchid {
            pm_vid: 0x1af4,
            pm_pid: 0x1000,
        }];
        assert_eq!(pci_matchbyid(&lpa, &ids), 1);
        lpa.pa_id = 0x1001_1af4;
        assert_eq!(pci_matchbyid(&lpa, &ids), 0);
    }
}
/* </TESTS> */

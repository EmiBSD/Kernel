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
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net) at
 * Carlstedt Research & Technology.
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
//! The OHCI driver's structures: `<dev/usb/ohcivar.h>`, the controller's core the bus
//! front-ends (`ohci_pci`) make, and the software descriptors that wrap the controller's
//! endpoint descriptors, general and isochronous transfer descriptors.
//!
//! Upstream: sys/dev/usb/ohcivar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/ohcivar.rs@e8249449d905
//!
//! A software descriptor (`struct ohci_soft_ed`, `ohci_soft_td`, `ohci_soft_itd`) is a record
//! of the controller's state that owns its hardware descriptor, one chunk of a block of DMA
//! memory the driver carves (`ohci_alloc_sed` & co.), and keeps the driver's links and
//! bookkeeping beside it. The records are never given back (as the C never frees a chunk):
//! a freed one goes on its free list and is found again by its index.
//!
//! The hard interrupt (`ohci_intr`, established at `IPL_USB` without `IPL_MPSAFE`) reads and
//! writes the HCCA, the done lists, the descriptor hash and the enabled interrupts, which the
//! soft interrupt and the pipes' methods share with it at `splusb()` and `splhardusb()` in
//! the C: here all of it is one [`OhciState`] in a mutex at `IPL_USB`.
//!
//! ## Deviations
//! - `OHCI_SED_SIZE`, `OHCI_STD_SIZE` and `OHCI_SITD_SIZE` are the hardware descriptors'
//!   sizes (16, 16 and 32 bytes): the software part lives outside the DMA memory, so a chunk
//!   of `OHCI_*_CHUNK` descriptors is smaller than a C kernel's; each descriptor still starts
//!   on an `OHCI_*_ALIGN` boundary of one physically contiguous block.
//! - `struct ohci_soft_itd`'s `isdone` exists under feature `diagnostic`, as under
//!   `DIAGNOSTIC`.
//! - `OREAD4(sc, r)` and `OWRITE4(sc, r, x)` (with their `OBARR(sc)` barrier), which
//!   `ohci.c` defines, are [`Ohci::oread4`] and [`Ohci::owrite4`]; `OBARR` is arm64's `dsb
//!   sy`, as its `bus_space_barrier` over the whole window. The 1- and 2-byte variants are
//!   unused by the C and absent.
//! - The interrupt is established without `IPL_MPSAFE`, as the C's; the state the hard
//!   interrupt shares is under [`Ohci::st`] all the same, so nothing relies on the kernel
//!   lock.
//!
//! ## Redesign
//! - N7.10a.o: LZ's file moved into the kernel (`bsd`'s copy deleted with ohci's flip).
//! - LZ's `OhciSoftc` of `Cell`s headed by the `usbd_bus`, with `&'static` software
//!   descriptors in the DMA chunks, intrusive hash lists (`queue_adapter!`) and `Softc` and
//!   `UsbdHcXfer` impls with `unsafe` -> [`Ohci`]: the registers (`Mmio<OhciRegs>`, read and
//!   written through two private functions, so N10's I/O-port BARs change one place), the
//!   identity, the DMA tag, the bus once made, the RHSC timeout and [`OhciState`] under one
//!   `Mutexed` at `IPL_USB`. The software descriptors are records in three arenas indexed by
//!   typed ids ([`EdId`], [`TdId`], [`ItdId`]) where the C has pointers; each owns its
//!   hardware descriptor as a `DmaFrag`, read and written by value at the member's offset
//!   (`ohcireg.rs`), so no reference into DMA memory exists. The hashes are arrays of chain
//!   heads with the links in the records (O(1) insert and removal, as `LIST_*`).
//! - `struct ohci_pipe`'s per-pipe state (the tail descriptor, the interrupt slots, the
//!   isochronous schedule) is [`OhciPipeSt`], kept in the pipe's ED record so the soft
//!   interrupt reaches it under the same lock; `xfer->hcpriv` (the transfer's first
//!   descriptor) is an [`InFlight`] entry of that state, since the core's transfer has no
//!   controller field.
//! - `struct ohci_xfer` (the generic xfer and nothing else) is the core's `UsbdXfer`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::dev::dma::DmaFrag;
use hal::dev::mmio::{Mmio, RegBlock};
use hal::mem::malloc::{M_NOWAIT, MBox};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;

use crate::dev::bus_dma::DmaTag;
use crate::dev::device::M_DEVBUF;
use crate::dev::usb::ohcireg::{
    OHCI_ED_ALIGN, OHCI_ITD_ALIGN, OHCI_NO_INTRS, OHCI_TD_ALIGN, OhciEd, OhciItd, OhciTd,
};
use crate::dev::usb::usb_mem::UsbDma;
use crate::dev::usb::usbdi::IPL_USB;
use crate::dev::usb::usbdivar::{BusRef, XferRef};
use crate::time::clock::Timeval;
use crate::time::timeout::Timeout;

/// The OHCI register window: the operational registers, all 32 bits wide, the root hub's
/// port registers last (`OHCI_RH_PORT_STATUS(15)` at most).
pub struct OhciRegs;

impl RegBlock for OhciRegs {
    const SIZE: usize = 0x100;
}

/// An endpoint descriptor record (`struct ohci_soft_ed *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdId(pub u32);

/// A general transfer descriptor record (`struct ohci_soft_td *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdId(pub u32);

/// An isochronous transfer descriptor record (`struct ohci_soft_itd *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItdId(pub u32);

/// `ed_flags`' offset in [`OhciEd`].
pub const ED_FLAGS: usize = core::mem::offset_of!(OhciEd, ed_flags);
/// `ed_tailp`'s offset.
pub const ED_TAILP: usize = core::mem::offset_of!(OhciEd, ed_tailp);
/// `ed_headp`'s offset.
pub const ED_HEADP: usize = core::mem::offset_of!(OhciEd, ed_headp);
/// `ed_nexted`'s offset.
pub const ED_NEXTED: usize = core::mem::offset_of!(OhciEd, ed_nexted);
/// `td_flags`' offset in [`OhciTd`].
pub const TD_FLAGS: usize = core::mem::offset_of!(OhciTd, td_flags);
/// `td_cbp`'s offset.
pub const TD_CBP: usize = core::mem::offset_of!(OhciTd, td_cbp);
/// `td_nexttd`'s offset.
pub const TD_NEXTTD: usize = core::mem::offset_of!(OhciTd, td_nexttd);
/// `td_be`'s offset.
pub const TD_BE: usize = core::mem::offset_of!(OhciTd, td_be);
/// `itd_flags`' offset in [`OhciItd`].
pub const ITD_FLAGS: usize = core::mem::offset_of!(OhciItd, itd_flags);
/// `itd_bp0`'s offset.
pub const ITD_BP0: usize = core::mem::offset_of!(OhciItd, itd_bp0);
/// `itd_nextitd`'s offset.
pub const ITD_NEXTITD: usize = core::mem::offset_of!(OhciItd, itd_nextitd);
/// `itd_be`'s offset.
pub const ITD_BE: usize = core::mem::offset_of!(OhciItd, itd_be);
/// `itd_offset[0]`'s offset (also `itd_pswn[0]`).
pub const ITD_OFFSET: usize = core::mem::offset_of!(OhciItd, itd_offset);

/// A descriptor's 32-bit member at byte `off`, `letoh32`.
fn dget(dma: &DmaFrag, off: usize) -> u32 {
    u32::from_le(dma.read::<u32>(off))
}

/// A descriptor's 32-bit member at byte `off` set to `v`, `htole32`.
fn dset(dma: &mut DmaFrag, off: usize, v: u32) {
    dma.write::<u32>(off, v.to_le());
}

/// `struct ohci_soft_ed`: an endpoint descriptor and the driver's link; the pipe's state
/// while a pipe owns it.
pub struct OhciSoftEd {
    /// `ed`: the hardware descriptor, a chunk of DMA memory of its own.
    pub dma: DmaFrag,
    /// `next`: the next ED of its list (also the free list's link).
    pub next: Option<EdId>,
    /// `physaddr`: the bus address of `ed`.
    pub physaddr: u32,
    /// The state of the pipe whose ED this is (`struct ohci_pipe`), `None` for the lists'
    /// heads, the interrupt tree's EDs and a free ED.
    pub pipe: Option<OhciPipeSt>,
}

impl OhciSoftEd {
    /// `letoh32(sed->ed.<member>)`, the member at `off` ([`ED_FLAGS`], ...).
    pub fn get(&self, off: usize) -> u32 {
        dget(&self.dma, off)
    }

    /// `sed->ed.<member> = htole32(v)`.
    pub fn set(&mut self, off: usize, v: u32) {
        dset(&mut self.dma, off, v);
    }
}

/// `OHCI_SED_SIZE`: an ED's bytes of DMA memory.
pub const OHCI_SED_SIZE: usize = size_of::<OhciEd>();
/// `OHCI_SED_CHUNK`.
pub const OHCI_SED_CHUNK: usize = 128;

/// `struct ohci_soft_td`: a general transfer descriptor and the driver's links.
pub struct OhciSoftTd {
    /// `td`: the hardware descriptor, a chunk of DMA memory of its own.
    pub dma: DmaFrag,
    /// `nexttd`: mirrors `td_nexttd` (also the free list's link).
    pub nexttd: Option<TdId>,
    /// `dnext`: next in done list.
    pub dnext: Option<TdId>,
    /// `physaddr`: the bus address of `td`.
    pub physaddr: u32,
    /// `hnext`'s back link on `sc_hash_tds` (`le_prev`).
    pub hprev: Option<TdId>,
    /// `hnext`: on `sc_hash_tds`.
    pub hnext: Option<TdId>,
    /// Whether the TD is on `sc_hash_tds` (between `ohci_alloc_std` and `ohci_free_std`).
    pub hashed: bool,
    /// `xfer`.
    pub xfer: Option<XferRef>,
    /// The ED of the transfer's pipe (`((struct ohci_pipe *)xfer->pipe)->sed`), set with
    /// `xfer`.
    pub sed: Option<EdId>,
    /// `len`.
    pub len: u16,
    /// `flags`: [`OHCI_CALL_DONE`], [`OHCI_ADD_LEN`].
    pub flags: u16,
}

impl OhciSoftTd {
    /// `letoh32(std->td.<member>)`, the member at `off` ([`TD_FLAGS`], ...).
    pub fn get(&self, off: usize) -> u32 {
        dget(&self.dma, off)
    }

    /// `std->td.<member> = htole32(v)`.
    pub fn set(&mut self, off: usize, v: u32) {
        dset(&mut self.dma, off, v);
    }
}

/// `OHCI_CALL_DONE`.
pub const OHCI_CALL_DONE: u16 = 0x0001;
/// `OHCI_ADD_LEN`.
pub const OHCI_ADD_LEN: u16 = 0x0002;

/// `OHCI_STD_SIZE`: a TD's bytes of DMA memory.
pub const OHCI_STD_SIZE: usize = size_of::<OhciTd>();
/// `OHCI_STD_CHUNK`.
pub const OHCI_STD_CHUNK: usize = 128;

/// `struct ohci_soft_itd`: an isochronous transfer descriptor and the driver's links.
pub struct OhciSoftItd {
    /// `itd`: the hardware descriptor, a chunk of DMA memory of its own.
    pub dma: DmaFrag,
    /// `nextitd`: mirrors `itd_nextitd` (also the free list's link).
    pub nextitd: Option<ItdId>,
    /// `dnext`: next in done list.
    pub dnext: Option<ItdId>,
    /// `physaddr`: the bus address of `itd`.
    pub physaddr: u32,
    /// `hnext`'s back link on `sc_hash_itds`.
    pub hprev: Option<ItdId>,
    /// `hnext`: on `sc_hash_itds`.
    pub hnext: Option<ItdId>,
    /// Whether the ITD is on `sc_hash_itds`.
    pub hashed: bool,
    /// `xfer`.
    pub xfer: Option<XferRef>,
    /// The ED of the transfer's pipe, set with `xfer`.
    pub sed: Option<EdId>,
    /// `flags`: [`OHCI_CALL_DONE`].
    pub flags: u16,
    /// `isdone` (`DIAGNOSTIC`).
    #[cfg(feature = "diagnostic")]
    pub isdone: bool,
}

impl OhciSoftItd {
    /// `letoh32(sitd->itd.<member>)`, the member at `off` ([`ITD_FLAGS`], ...).
    pub fn get(&self, off: usize) -> u32 {
        dget(&self.dma, off)
    }

    /// `sitd->itd.<member> = htole32(v)`.
    pub fn set(&mut self, off: usize, v: u32) {
        dset(&mut self.dma, off, v);
    }

    /// `letoh16(sitd->itd.itd_offset[i])` (`itd_pswn[i]`).
    pub fn offset(&self, i: usize) -> u16 {
        u16::from_le(self.dma.read::<u16>(ITD_OFFSET + 2 * i))
    }

    /// `sitd->itd.itd_offset[i] = htole16(v)`.
    pub fn set_offset(&mut self, i: usize, v: u16) {
        self.dma.write::<u16>(ITD_OFFSET + 2 * i, v.to_le());
    }
}

/// `OHCI_SITD_SIZE`: an ITD's bytes of DMA memory.
pub const OHCI_SITD_SIZE: usize = size_of::<OhciItd>();
/// `OHCI_SITD_CHUNK`.
pub const OHCI_SITD_CHUNK: usize = 64;

/// `OHCI_NO_EDS`.
pub const OHCI_NO_EDS: usize = 2 * OHCI_NO_INTRS - 1;

/// `OHCI_HASH_SIZE`.
pub const OHCI_HASH_SIZE: usize = 128;

/// A transfer's first descriptor (`xfer->hcpriv`), or a pipe's tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Desc {
    /// A TD, on a control, bulk or interrupt pipe.
    Td(TdId),
    /// An ITD, on an isochronous pipe.
    Itd(ItdId),
}

/// A transfer the controller holds descriptors of, and its first descriptor still the
/// transfer's (`xfer->hcpriv`).
pub struct InFlight {
    /// The transfer.
    pub xfer: XferRef,
    /// `hcpriv`.
    pub first: Desc,
}

/// `struct ohci_pipe`'s state beside the ED it names: the tail (`tail.td`, `tail.itd`), the
/// interrupt pipe's slots (`u.intr`), the isochronous pipe's schedule (`u.iso`) and the
/// transfers in flight (their `hcpriv`).
pub struct OhciPipeSt {
    /// `tail`: the sentinel descriptor the ED's `ed_tailp` names.
    pub tail: Desc,
    /// `u.intr.nslots`.
    pub nslots: usize,
    /// `u.intr.pos`.
    pub pos: usize,
    /// `u.iso.next`: the next frame to schedule, -1 before the first transfer.
    pub iso_next: i32,
    /// `u.iso.inuse`: frames scheduled and not done.
    pub iso_inuse: i32,
    /// `UE_GET_DIR(edesc->bEndpointAddress) == UE_DIR_IN`.
    pub dir_in: bool,
    /// The transfers in flight and their first descriptor (`xfer->hcpriv`).
    pub inflight: Vec<InFlight>,
}

impl OhciPipeSt {
    /// The pipe's state with the tail `tail`, nothing scheduled.
    pub fn new(tail: Desc, dir_in: bool) -> Self {
        Self {
            tail,
            nslots: 0,
            pos: 0,
            iso_next: -1,
            iso_inuse: 0,
            dir_in,
            inflight: Vec::new(),
        }
    }

    /// The tail TD (`opipe->tail.td`); `None` on an isochronous pipe.
    pub fn tail_td(&self) -> Option<TdId> {
        match self.tail {
            Desc::Td(t) => Some(t),
            Desc::Itd(_) => None,
        }
    }

    /// The tail ITD (`opipe->tail.itd`); `None` on another pipe.
    pub fn tail_itd(&self) -> Option<ItdId> {
        match self.tail {
            Desc::Itd(t) => Some(t),
            Desc::Td(_) => None,
        }
    }

    /// The entry of `xfer` among the transfers in flight.
    pub fn inflight_of(&self, xfer: &XferRef) -> Option<usize> {
        self.inflight
            .iter()
            .position(|f| XferRef::ptr_eq(&f.xfer, xfer))
    }
}

/// What the hard interrupt, the soft interrupt and the pipes share (`struct ohci_softc`'s
/// schedule and bookkeeping), under [`Ohci::st`] at `IPL_USB`.
pub struct OhciState {
    /// `sc_hccadma` (and `sc_hcca`, its mapping): `None` until `ohci_init` allocated it.
    pub hcca: Option<UsbDma>,
    /// The ED records (every chunk `ohci_alloc_sed` carved).
    pub eds: Vec<OhciSoftEd>,
    /// The TD records.
    pub tds: Vec<OhciSoftTd>,
    /// The ITD records.
    pub itds: Vec<OhciSoftItd>,
    /// `sc_eds`: the dummy EDs of the interrupt tree.
    pub tree: [Option<EdId>; OHCI_NO_EDS],
    /// `sc_bws`: the interrupt EDs hung in each of the 32 slots.
    pub bws: [u32; OHCI_NO_INTRS],
    /// `sc_eintrs`: the enabled interrupts.
    pub eintrs: u32,
    /// `sc_isoc_head`: the dummy ED that heads the isochronous list.
    pub isoc_head: Option<EdId>,
    /// `sc_ctrl_head`: the dummy ED that heads the control list.
    pub ctrl_head: Option<EdId>,
    /// `sc_bulk_head`: the dummy ED that heads the bulk list.
    pub bulk_head: Option<EdId>,
    /// `sc_hash_tds`: the TDs by bus address, a chain head per bucket.
    pub hash_tds: [Option<TdId>; OHCI_HASH_SIZE],
    /// `sc_hash_itds`: the isochronous TDs by bus address.
    pub hash_itds: [Option<ItdId>; OHCI_HASH_SIZE],
    /// `sc_conf`: device configuration.
    pub conf: u8,
    /// `sc_softwake`: an abort waits for the soft interrupt.
    pub softwake: bool,
    /// `sc_freeeds`.
    pub freeeds: Option<EdId>,
    /// `sc_freetds`.
    pub freetds: Option<TdId>,
    /// `sc_freeitds`.
    pub freeitds: Option<ItdId>,
    /// The EDs on `sc_freeeds`.
    pub nfreeeds: usize,
    /// The TDs on `sc_freetds`.
    pub nfreetds: usize,
    /// The ITDs on `sc_freeitds`.
    pub nfreeitds: usize,
    /// `sc_intrxfer`: the root hub's interrupt xfer.
    pub intrxfer: Option<XferRef>,
    /// `sc_sidone`: isochronous TDs the controller retired, for the soft interrupt (the
    /// list's head and last).
    pub sidone: Option<(ItdId, ItdId)>,
    /// `sc_sdone`: TDs the controller retired, for the soft interrupt (head and last).
    pub sdone: Option<(TdId, TdId)>,
    /// A root hub status change the hard interrupt saw, for the soft interrupt's `ohci_rhsc`.
    pub rhsc: bool,
    /// `sc_control`: preserved during suspend/standby.
    pub control: u32,
    /// `sc_intre`.
    pub intre: u32,
    /// `sc_ival`.
    pub ival: u32,
    /// `sc_overrun_cnt`.
    pub overrun_cnt: u32,
    /// `sc_overrun_ntc`.
    pub overrun_ntc: Timeval,
}

impl OhciState {
    /// The state before `ohci_init`: no memory, nothing scheduled.
    pub const fn new() -> Self {
        Self {
            hcca: None,
            eds: Vec::new(),
            tds: Vec::new(),
            itds: Vec::new(),
            tree: [None; OHCI_NO_EDS],
            bws: [0; OHCI_NO_INTRS],
            eintrs: 0,
            isoc_head: None,
            ctrl_head: None,
            bulk_head: None,
            hash_tds: [None; OHCI_HASH_SIZE],
            hash_itds: [None; OHCI_HASH_SIZE],
            conf: 0,
            softwake: false,
            freeeds: None,
            freetds: None,
            freeitds: None,
            nfreeeds: 0,
            nfreetds: 0,
            nfreeitds: 0,
            intrxfer: None,
            sidone: None,
            sdone: None,
            rhsc: false,
            control: 0,
            intre: 0,
            ival: 0,
            overrun_cnt: 0,
            overrun_ntc: Timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
        }
    }

    /// The ED record `id`.
    pub fn ed(&self, id: EdId) -> &OhciSoftEd {
        &self.eds[id.0 as usize]
    }

    /// The ED record `id`, to change.
    pub fn ed_mut(&mut self, id: EdId) -> &mut OhciSoftEd {
        &mut self.eds[id.0 as usize]
    }

    /// The TD record `id`.
    pub fn td(&self, id: TdId) -> &OhciSoftTd {
        &self.tds[id.0 as usize]
    }

    /// The TD record `id`, to change.
    pub fn td_mut(&mut self, id: TdId) -> &mut OhciSoftTd {
        &mut self.tds[id.0 as usize]
    }

    /// The ITD record `id`.
    pub fn itd(&self, id: ItdId) -> &OhciSoftItd {
        &self.itds[id.0 as usize]
    }

    /// The ITD record `id`, to change.
    pub fn itd_mut(&mut self, id: ItdId) -> &mut OhciSoftItd {
        &mut self.itds[id.0 as usize]
    }

    /// The pipe state in the ED `sed`, if a pipe owns it.
    pub fn pipe_mut(&mut self, sed: EdId) -> Option<&mut OhciPipeSt> {
        self.ed_mut(sed).pipe.as_mut()
    }
}

impl Default for OhciState {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct ohci_softc`: one OHCI controller, made by its bus front-end once the registers
/// are mapped, and never freed (the C's "free data structures XXX").
pub struct Ohci {
    /// `iot`, `ioh`: the registers, through [`Ohci::rd`] and [`Ohci::wr`] only.
    regs: Mmio<OhciRegs>,
    /// `sc_size`.
    pub size: usize,
    /// The device's name (`sc_bus.bdev.dv_xname`), NUL-padded.
    xname: [u8; 16],
    /// `sc_vendor`: vendor string for root hub, NUL-terminated.
    pub vendor: [u8; 16],
    /// `sc_id_vendor`: vendor ID for root hub.
    pub id_vendor: i32,
    /// `sc_bus.dmatag`.
    pub dmat: &'static dyn DmaTag,
    /// `sc_noport`: set by `ohci_init`.
    pub noport: AtomicI32,
    /// `sc_bus`: made by `ohci_checkrev`, which knows its USB revision.
    pub bus: OnceStatic<BusRef>,
    /// The schedule and the bookkeeping the interrupts share.
    pub st: Mutexed<OhciState>,
    /// `sc_tmo_rhsc`: the root hub status change interrupt held off for a second.
    pub tmo_rhsc: MBox<Timeout>,
    /// `&sc->sc_softwake`, the wait channel of an abort.
    softwake_chan: u8,
}

impl Ohci {
    /// A controller over the registers `regs` (`size` bytes mapped) named `xname`, with the
    /// root hub's vendor string and ID and the DMA tag; `None` when `malloc` has no memory
    /// for the timeout.
    pub fn new(
        regs: Mmio<OhciRegs>,
        size: usize,
        xname: &[u8; 16],
        vendor: &[u8; 16],
        id_vendor: i32,
        dmat: &'static dyn DmaTag,
    ) -> Option<Self> {
        let tmo_rhsc = MBox::new(M_DEVBUF, M_NOWAIT, Timeout::unset())?;
        Some(Self {
            regs,
            size,
            xname: *xname,
            vendor: *vendor,
            id_vendor,
            dmat,
            noport: AtomicI32::new(0),
            bus: OnceStatic::new(),
            st: Mutexed::new(IPL_USB, OhciState::new()),
            tmo_rhsc,
            softwake_chan: 0,
        })
    }

    /// `DEVNAME(sc)`.
    pub fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("ohci")
    }

    /// The bus (`&sc->sc_bus`); `None` before `ohci_checkrev` made it.
    pub fn bus(&self) -> Option<&BusRef> {
        self.bus.get()
    }

    /// `sc->sc_noport`.
    pub fn noport(&self) -> i32 {
        self.noport.load(Ordering::Relaxed)
    }

    /// The wait channel of an abort waiting for the soft interrupt (`&sc->sc_softwake`).
    pub fn softwake_wchan(&self) -> *const u8 {
        &raw const self.softwake_chan
    }

    /// The register access everything below goes through: a read.
    fn rd(&self, off: usize) -> u32 {
        self.regs.read_at::<u32>(off)
    }

    /// The register access everything below goes through: a write.
    fn wr(&self, off: usize, v: u32) {
        self.regs.write_at::<u32>(off, v);
    }

    /// `OBARR(sc)`: a read and write barrier over the whole register window.
    fn obarr(&self) {
        hal::cpu::start::barrier();
    }

    /// `OREAD4(sc, r)`.
    pub fn oread4(&self, r: usize) -> u32 {
        self.obarr();
        self.rd(r)
    }

    /// `OWRITE4(sc, r, x)`.
    pub fn owrite4(&self, r: usize, x: u32) {
        self.obarr();
        self.wr(r, x);
    }
}

const _: () = {
    // Every chunk slot is aligned for the controller, and the C's chunk counts are kept.
    assert!(OHCI_SED_SIZE.is_multiple_of(OHCI_ED_ALIGN));
    assert!(OHCI_STD_SIZE.is_multiple_of(OHCI_TD_ALIGN));
    assert!(OHCI_SITD_SIZE.is_multiple_of(OHCI_ITD_ALIGN));
    assert!(OHCI_NO_EDS == 63);
};
/* </CODE> */

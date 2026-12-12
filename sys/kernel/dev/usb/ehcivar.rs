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
 * Copyright (c) 2001 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net).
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
//! The EHCI driver's structures: `<dev/usb/ehcivar.h>`, the controller's core (what the bus
//! front ends, `ehci_pci`, make), its software descriptors and its transfers in flight.
//!
//! Upstream: sys/dev/usb/ehcivar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/ehcivar.rs@e8249449d905
//!
//! A software descriptor ([`EhciSoftQtd`], [`EhciSoftQh`], [`EhciSoftItd`]) owns one chunk of
//! DMA memory (a `DmaFrag` of a block `usb_allocmem_chunks` carved, as the C carves a page of
//! `usb_allocmem` memory into `EHCI_*_CHUNK` of them) that holds the controller's descriptor,
//! and keeps the driver's links beside it as typed ids into the core's arenas. The chunks
//! are never given back (as in C): a freed descriptor goes on its free list with its chunk.
//!
//! ## Deviations
//! - `EHCI_SQTD_SIZE`, `EHCI_SQH_SIZE` and `EHCI_ITD_SIZE` are the chunks' sizes, a power of
//!   two at least the controller's descriptor and its alignment (64, 128, 128 bytes), not the
//!   C's `sizeof` of the software descriptor, which no longer shares the chunk; so the chunk
//!   counts differ from a C kernel's. Every descriptor still starts on an `EHCI_*_ALIGN`
//!   boundary inside one page.
//! - `EREAD1(sc, a)`, `EOWRITE4(sc, a, x)` and the other accessor macros are methods of
//!   [`Ehci`] of the same names in lower case; every register access goes through its two
//!   private functions (`rd`, `wr`), the one place N10's port I/O would change. `EREAD1` and
//!   `EOWRITE2` are real byte and half-word accesses, as `bus_space_read_1` and
//!   `bus_space_write_2`.
//! - `ehci_soft_itd`'s `t` (a free time nothing reads) is not kept.
//! - `ehci_init`, `ehci_intr`, `ehci_detach`, `ehci_activate` and `ehci_reset`, declared here,
//!   are defined in `ehci.rs` with the file they come from.
//!
//! ## Redesign
//! - N7.10a.e, written into the kernel from LZ's file and the C:
//!   - LZ's `EhciSoftc` (the bus embedded first, members in `Cell`s and atomics under the
//!     kernel lock at `splusb()`) -> [`Ehci`], the core a front end makes once and leaks
//!     (`&'static`, as xhci's `Xhci`): what the `IPL_MPSAFE` hard interrupt reads or writes
//!     (`sc_offs`, `sc_flags`, `sc_eintrs`, the register space) is immutable or atomic, and
//!     everything the schedules and the transfers change lives in one [`EhciState`] behind a
//!     `Mutexed` at `IPL_SOFTUSB` (the C's `splusb()`), never held across a completion, a
//!     callback, a pipe method or a sleep (except the abort's sleeps, which leave it as
//!     `msleep` does).
//!   - LZ's software descriptors in DMA memory, linked by `&'static` references in `Cell`s
//!     (the C's raw pointers), with the controller's descriptor of `Cell<u32>`s at their head
//!     -> records of three arenas ([`EhciState::qhs`], `qtds`, `itds`) that each own their
//!     chunk ([`DmaFrag`]) and its bus address, linked by typed ids ([`QhId`], [`QtdId`],
//!     [`ItdId`]); the controller's descriptor is copied in and out of the chunk by value
//!     (`ehcireg`'s `AbiPod` types) and never referenced. The free lists stay the C's
//!     intrusive ones, through the records' own links (`nextqtd`, `next`, the iTD's
//!     `u.free_list`); `docs/IDIOMS.md`, "a controller's descriptors in DMA chunks".
//!   - LZ's `EhciXfer` (the transfer's tail behind `UsbdHcXfer`, on `sc_intrhead` by an
//!     intrusive `TailqEntry`) -> [`EhciXfer`], a record of the [`EhciState::exs`] arena that
//!     holds the transfer's counted handle while it is in flight; `sc_intrhead` is an
//!     index-linked list of them ([`EhciState::intr_insert`], `intr_remove`, O(1) as the
//!     TAILQ), and each pipe lists its own ([`EhciPipeSt::xfers`]). The C's `DIAGNOSTIC`
//!     `isdone` becomes the record's existence: a transfer has one from its start to its
//!     pipe's `done`, so it can neither complete twice nor be freed in flight.
//!   - LZ's `EhciPipe` (the core's pipe with the controller's members after it) ->
//!     [`EhciPipeSt`], a record of [`EhciState::pipes`] the pipe's methods name by id.
//!   - `sc_islots[i].sqh` -> [`EhciState::islots`], the interrupt tree's QH ids; `sc_flist`
//!     -> the frame list's own [`UsbDma`], read and written by word ([`EhciState::flist`]);
//!     `sc_softitds` -> an `MArray` of ids.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use hal::dev::dma::{DmaFrag, DmaSync};
use hal::dev::mmio::{Mmio, MmioWord, RegBlock};
use hal::mem::malloc::MArray;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::RawRwlock;

use crate::dev::bus_dma::DmaTag;
use crate::dev::usb::ehcireg::{
    EHCI_CAPLENGTH, EHCI_ITD_ALIGN, EHCI_PAGE_SIZE, EHCI_QH_ALIGN, EHCI_QTD_ALIGN, EhciItd,
    EhciLinkT, EhciQh, EhciQtd,
};
use crate::dev::usb::usb_mem::UsbDma;
use crate::dev::usb::usbdi::IPL_SOFTUSB;
use crate::dev::usb::usbdivar::{BusRef, XferRef};
use crate::time::timeout::Timeout;

/// `EHCI_SQTD_SIZE`: a qTD's chunk (the 52-byte descriptor, aligned to 32).
pub const EHCI_SQTD_SIZE: usize = 64;
/// `EHCI_SQTD_CHUNK`: the qTDs of one page.
pub const EHCI_SQTD_CHUNK: usize = EHCI_PAGE_SIZE as usize / EHCI_SQTD_SIZE;
/// `EHCI_SQH_SIZE`: a QH's chunk (the 68-byte descriptor, aligned to 32).
pub const EHCI_SQH_SIZE: usize = 128;
/// `EHCI_SQH_CHUNK`: the QHs of one page.
pub const EHCI_SQH_CHUNK: usize = EHCI_PAGE_SIZE as usize / EHCI_SQH_SIZE;
/// `EHCI_ITD_SIZE`: an iTD's or siTD's chunk (the 92-byte iTD, aligned to 32).
pub const EHCI_ITD_SIZE: usize = 128;
/// `EHCI_ITD_CHUNK`: the iTDs of one page.
pub const EHCI_ITD_CHUNK: usize = EHCI_PAGE_SIZE as usize / EHCI_ITD_SIZE;

/// `EHCI_XFER_ABORTING`: xfer is aborting.
pub const EHCI_XFER_ABORTING: u32 = 0x0001;
/// `EHCI_XFER_ABORTWAIT`: abort completion is being awaited.
pub const EHCI_XFER_ABORTWAIT: u32 = 0x0002;

/// `EHCI_FRAMELIST_MAXCOUNT`.
pub const EHCI_FRAMELIST_MAXCOUNT: u32 = 1024;
/// `EHCI_IPOLLRATES`: Poll rates (1ms, 2, 4, 8 .. 128).
pub const EHCI_IPOLLRATES: u32 = 8;
/// `EHCI_INTRQHS`.
pub const EHCI_INTRQHS: usize = (1 << EHCI_IPOLLRATES) - 1;

/// `EHCI_IQHIDX(lev, pos)`: the index of the interrupt QH at level `lev`, position `pos`.
pub const fn ehci_iqhidx(lev: u32, pos: u32) -> usize {
    (((pos & ((1 << lev) - 1)) | (1 << lev)) - 1) as usize
}

/// `EHCI_ILEV_IVAL(lev)`.
pub const fn ehci_ilev_ival(lev: u32) -> i32 {
    1 << lev
}

/// `EHCI_HASH_SIZE`.
pub const EHCI_HASH_SIZE: u32 = 128;
/// `EHCI_COMPANION_MAX`.
pub const EHCI_COMPANION_MAX: u32 = 8;

/// `EHCI_FREE_LIST_INTERVAL`.
pub const EHCI_FREE_LIST_INTERVAL: u32 = 100;

/// `EHCIF_DROPPED_INTR_WORKAROUND`.
pub const EHCIF_DROPPED_INTR_WORKAROUND: i32 = 0x01;
/// `EHCIF_PCB_INTR`.
pub const EHCIF_PCB_INTR: i32 = 0x02;
/// `EHCIF_USBMODE`.
pub const EHCIF_USBMODE: i32 = 0x04;

/// The controller's register space, mapped whole from its BAR: the capability registers at
/// its start, the operational ones at `EHCI_CAPLENGTH`'s offset.
pub struct EhciRegs;

impl RegBlock for EhciRegs {
    const SIZE: usize = 0x10;
}

/// A queue head's id in [`EhciState::qhs`] (`struct ehci_soft_qh *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QhId(pub u32);

/// A qTD's id in [`EhciState::qtds`] (`struct ehci_soft_qtd *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QtdId(pub u32);

/// An iTD's or siTD's id in [`EhciState::itds`] (`struct ehci_soft_itd *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItdId(pub u32);

/// A transfer in flight's id in [`EhciState::exs`] (`struct ehci_xfer *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExId(pub u32);

/// An open pipe's id in [`EhciState::pipes`] (`struct ehci_pipe *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipeId(pub u32);

/// `struct ehci_soft_qtd`: a qTD's chunk and the driver's links.
pub struct EhciSoftQtd {
    /// `qtd`, `dma`, `offs`: the chunk holding the controller's descriptor.
    pub mem: DmaFrag,
    /// `physaddr`: the bus address of the descriptor.
    pub physaddr: u32,
    /// `nextqtd`: mirrors nextqtd in TD; the free list's link while free.
    pub nextqtd: Option<QtdId>,
    /// `len`.
    pub len: u16,
}

impl EhciSoftQtd {
    /// The controller's descriptor, copied out.
    pub fn qtd(&self) -> EhciQtd {
        self.mem.read(0)
    }

    /// The controller's descriptor, copied in.
    pub fn set_qtd(&mut self, q: EhciQtd) {
        self.mem.write(0, q);
    }

    /// The word at byte `off` of the descriptor (`letoh32(sqtd->qtd.member)`).
    pub fn word(&self, off: usize) -> u32 {
        u32::from_le(self.mem.read(off))
    }

    /// `sqtd->qtd.member = htole32(v)` at byte `off`.
    pub fn set_word(&mut self, off: usize, v: u32) {
        self.mem.write(off, v.to_le());
    }

    /// `usb_syncmem(&sqtd->dma, sqtd->offs + off, len, ops)`.
    pub fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        self.mem.sync(off, len, ops);
    }
}

/// `struct ehci_soft_qh`: a queue head's chunk and the driver's links.
pub struct EhciSoftQh {
    /// `qh`, `dma`, `offs`: the chunk holding the controller's descriptor.
    pub mem: DmaFrag,
    /// `physaddr`: the bus address of the descriptor.
    pub physaddr: u32,
    /// `next`; the free list's link while free.
    pub next: Option<QhId>,
    /// `prev`.
    pub prev: Option<QhId>,
    /// `sqtd`.
    pub sqtd: Option<QtdId>,
    /// `islot`.
    pub islot: i32,
}

impl EhciSoftQh {
    /// The controller's descriptor, copied out.
    pub fn qh(&self) -> EhciQh {
        self.mem.read(0)
    }

    /// The controller's descriptor, copied in.
    pub fn set_qh(&mut self, q: EhciQh) {
        self.mem.write(0, q);
    }

    /// The word at byte `off` of the descriptor (`letoh32(sqh->qh.member)`).
    pub fn word(&self, off: usize) -> u32 {
        u32::from_le(self.mem.read(off))
    }

    /// `sqh->qh.member = htole32(v)` at byte `off`.
    pub fn set_word(&mut self, off: usize, v: u32) {
        self.mem.write(off, v.to_le());
    }

    /// `usb_syncmem(&sqh->dma, sqh->offs + off, len, ops)`.
    pub fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        self.mem.sync(off, len, ops);
    }
}

/// `struct ehci_soft_itd`: an iTD's or siTD's chunk (the C's union of the two descriptors,
/// which share their first word, `itd_next`/`sitd_next`) and the driver's links.
pub struct EhciSoftItd {
    /// `itd`/`sitd`, `dma`, `offs`: the chunk holding the controller's descriptor.
    pub mem: DmaFrag,
    /// `physaddr`: the bus address of the descriptor.
    pub physaddr: u32,
    /// `u.frame_list.next` while scheduled, `u.free_list`'s next while free.
    pub next: Option<ItdId>,
    /// `u.frame_list.prev` while scheduled, `u.free_list`'s previous while free.
    pub prev: Option<ItdId>,
    /// `xfer_next`: Next soft_itd in xfer.
    pub xfer_next: Option<ItdId>,
    /// `slot`: the frame list slot.
    pub slot: usize,
}

impl EhciSoftItd {
    /// The iTD, copied out.
    pub fn itd(&self) -> EhciItd {
        self.mem.read(0)
    }

    /// The iTD, copied in.
    pub fn set_itd(&mut self, d: EhciItd) {
        self.mem.write(0, d);
    }

    /// The word at byte `off` of the descriptor (`letoh32(itd->itd.member)`).
    pub fn word(&self, off: usize) -> u32 {
        u32::from_le(self.mem.read(off))
    }

    /// `itd->itd.member = htole32(v)` at byte `off`.
    pub fn set_word(&mut self, off: usize, v: u32) {
        self.mem.write(off, v.to_le());
    }

    /// `usb_syncmem(&itd->dma, itd->offs + off, len, ops)`.
    pub fn sync(&self, off: usize, len: usize, ops: DmaSync) {
        self.mem.sync(off, len, ops);
    }
}

/// A transfer's descriptors (`ehci_xfer._TD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Td {
    /// `_TD.sqtd`: Ctrl/Bulk/Interrupt TD, `sqtdstart` and `sqtdend`.
    Qtd(QtdId, QtdId),
    /// `_TD.itd`: Isochronous TD, `itdstart` and `itdend`.
    Itd(ItdId, ItdId),
    /// None yet, or none (a root hub's transfer).
    None,
}

/// `struct ehci_xfer`'s members past the core's transfer: a transfer of this controller in
/// flight, from its start to its pipe's `done`.
pub struct EhciXfer {
    /// The transfer (`&ex->xfer`), counted while in flight.
    pub xfer: XferRef,
    /// Its pipe's record.
    pub pipe: PipeId,
    /// `_TD`.
    pub td: Td,
    /// `ehci_xfer_flags`: `EHCI_XFER_*`.
    pub flags: u32,
    /// On `sc_intrhead`.
    pub linked: bool,
    /// `inext`'s previous.
    pub iprev: Option<ExId>,
    /// `inext`'s next.
    pub inext: Option<ExId>,
    /// Its insertion number on `sc_intrhead` ([`EhciState::intr_insert`]): a cursor of the
    /// list names the record by id and number, so an id freed and given to another record
    /// while the walker let the lock go is not taken for the same place.
    pub iseq: u64,
}

/// Which of the C's six method tables a pipe has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeKind {
    /// `ehci_root_ctrl_methods`.
    RootCtrl,
    /// `ehci_root_intr_methods`.
    RootIntr,
    /// `ehci_device_ctrl_methods`.
    Ctrl,
    /// `ehci_device_bulk_methods`.
    Bulk,
    /// `ehci_device_intr_methods`.
    Intr,
    /// `ehci_device_isoc_methods`.
    Isoc,
}

/// `struct ehci_pipe`'s members past the core's pipe, for a pipe of a device (the root
/// hub's two have none).
pub struct EhciPipeSt {
    /// The method table.
    pub kind: PipeKind,
    /// `sqh`: none for an isochronous pipe.
    pub sqh: Option<QhId>,
    /// `u.ctl.reqdma`: a control pipe's request buffer.
    pub reqdma: Option<UsbDma>,
    /// `u.isoc.next_frame`.
    pub next_frame: usize,
    /// `u.isoc.cur_xfers`.
    pub cur_xfers: u32,
    /// The pipe's transfers in flight (one, but an isochronous pipe's several).
    pub xfers: Vec<ExId>,
}

/// A slab of records with stable ids: a freed id is reused by a later insert.
pub struct Arena<T> {
    /// The slots, `None` when free.
    slots: Vec<Option<T>>,
    /// The free slots' ids, the last freed on top; its capacity covers every slot.
    free: Vec<u32>,
}

impl<T> Arena<T> {
    /// An empty arena.
    pub const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
        }
    }

    /// `v` stored under a free id, O(1) amortized; `Err(v)` when `malloc` has no memory to
    /// grow the slab.
    pub fn insert(&mut self, v: T) -> Result<u32, T> {
        if let Some(id) = self.free.pop()
            && let Some(slot) = self.slots.get_mut(id as usize)
        {
            *slot = Some(v);
            return Ok(id);
        }
        let want = self.slots.len() + 1;
        if self.slots.try_reserve(1).is_err()
            || self
                .free
                .try_reserve(want.saturating_sub(self.free.len()))
                .is_err()
        {
            return Err(v);
        }
        let Ok(id) = u32::try_from(self.slots.len()) else {
            return Err(v);
        };
        self.slots.push(Some(v));
        Ok(id)
    }

    /// The record of `id`, taken out and its id freed (the free list never reallocates:
    /// `insert` reserved room for every slot).
    pub fn remove(&mut self, id: u32) -> Option<T> {
        let v = self.slots.get_mut(id as usize)?.take()?;
        self.free.push(id);
        Some(v)
    }

    /// The record of `id`.
    pub fn get(&self, id: u32) -> Option<&T> {
        self.slots.get(id as usize)?.as_ref()
    }

    /// The record of `id`, to change.
    pub fn get_mut(&mut self, id: u32) -> Option<&mut T> {
        self.slots.get_mut(id as usize)?.as_mut()
    }

    /// The records and their ids.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|v| (i as u32, v)))
    }
}

impl<T> Default for Arena<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// What the schedules and the transfers change, at `IPL_SOFTUSB` (the C's `splusb()`).
#[derive(Default)]
pub struct EhciState {
    /// The queue heads; `sc_freeqhs` links the free ones through `next`.
    pub qhs: Vec<EhciSoftQh>,
    /// `sc_freeqhs`.
    pub freeqhs: Option<QhId>,
    /// The free queue heads.
    pub nfreeqhs: usize,
    /// The qTDs; `sc_freeqtds` links the free ones through `nextqtd`.
    pub qtds: Vec<EhciSoftQtd>,
    /// `sc_freeqtds`.
    pub freeqtds: Option<QtdId>,
    /// The free qTDs.
    pub nfreeqtds: usize,
    /// The iTDs and siTDs; `sc_freeitds` links the free ones through `next` and `prev`.
    pub itds: Vec<EhciSoftItd>,
    /// `sc_freeitds`' first (`LIST_FIRST`).
    pub freeitds: Option<ItdId>,
    /// The transfers in flight.
    pub exs: Arena<EhciXfer>,
    /// `sc_intrhead`'s first.
    pub intr_first: Option<ExId>,
    /// `sc_intrhead`'s last.
    pub intr_last: Option<ExId>,
    /// The last insertion number given on `sc_intrhead`.
    pub intr_seq: u64,
    /// The open pipes of devices.
    pub pipes: Arena<EhciPipeSt>,
    /// `sc_fldma`, `sc_flist`: the periodic frame list.
    pub fl: Option<UsbDma>,
    /// `sc_flsize`.
    pub flsize: usize,
    /// `sc_islots[i].sqh`: the interrupt tree's queue heads.
    pub islots: Vec<QhId>,
    /// `sc_softitds`: the iTDs scheduled in each frame, the first of each.
    pub softitds: Option<MArray<Option<ItdId>>>,
    /// `sc_async_head`.
    pub async_head: Option<QhId>,
    /// `sc_conf`: device configuration.
    pub conf: u8,
    /// `sc_intrxfer`.
    pub intrxfer: Option<XferRef>,
    /// `sc_isreset`.
    pub isreset: bool,
    /// `sc_softwake`.
    pub softwake: bool,
}

impl EhciState {
    /// The queue head of `id`; `panic(9)` on an id no allocation gave.
    pub fn qh(&self, id: QhId) -> &EhciSoftQh {
        match self.qhs.get(id.0 as usize) {
            Some(q) => q,
            None => crate::assert::kpanic(format_args!("ehci: no queue head {}", id.0)),
        }
    }

    /// The queue head of `id`, to change.
    pub fn qh_mut(&mut self, id: QhId) -> &mut EhciSoftQh {
        match self.qhs.get_mut(id.0 as usize) {
            Some(q) => q,
            None => crate::assert::kpanic(format_args!("ehci: no queue head {}", id.0)),
        }
    }

    /// The qTD of `id`; `panic(9)` on an id no allocation gave.
    pub fn qtd(&self, id: QtdId) -> &EhciSoftQtd {
        match self.qtds.get(id.0 as usize) {
            Some(q) => q,
            None => crate::assert::kpanic(format_args!("ehci: no qTD {}", id.0)),
        }
    }

    /// The qTD of `id`, to change.
    pub fn qtd_mut(&mut self, id: QtdId) -> &mut EhciSoftQtd {
        match self.qtds.get_mut(id.0 as usize) {
            Some(q) => q,
            None => crate::assert::kpanic(format_args!("ehci: no qTD {}", id.0)),
        }
    }

    /// The iTD of `id`; `panic(9)` on an id no allocation gave.
    pub fn itd(&self, id: ItdId) -> &EhciSoftItd {
        match self.itds.get(id.0 as usize) {
            Some(q) => q,
            None => crate::assert::kpanic(format_args!("ehci: no iTD {}", id.0)),
        }
    }

    /// The iTD of `id`, to change.
    pub fn itd_mut(&mut self, id: ItdId) -> &mut EhciSoftItd {
        match self.itds.get_mut(id.0 as usize) {
            Some(q) => q,
            None => crate::assert::kpanic(format_args!("ehci: no iTD {}", id.0)),
        }
    }

    /// `letoh32(sc_flist[i])`.
    pub fn flist(&self, i: usize) -> EhciLinkT {
        self.fl
            .as_ref()
            .map_or(0, |f| u32::from_le(f.read::<u32>(i * 4)))
    }

    /// `sc_flist[i] = htole32(v)`.
    pub fn set_flist(&mut self, i: usize, v: EhciLinkT) {
        if let Some(f) = self.fl.as_mut() {
            f.write(i * 4, v.to_le());
        }
    }

    /// `sc_softitds[i]`.
    pub fn softitd(&self, i: usize) -> Option<ItdId> {
        self.softitds
            .as_ref()
            .and_then(|s| s.get(i).copied().flatten())
    }

    /// `sc_softitds[i] = itd`.
    pub fn set_softitd(&mut self, i: usize, itd: Option<ItdId>) {
        if let Some(s) = self.softitds.as_mut().and_then(|s| s.get_mut(i)) {
            *s = itd;
        }
    }

    /// `TAILQ_INSERT_TAIL(&sc->sc_intrhead, ex, inext)`, O(1).
    pub fn intr_insert(&mut self, ex: ExId) {
        let last = self.intr_last;
        self.intr_seq += 1;
        let seq = self.intr_seq;
        if let Some(r) = self.exs.get_mut(ex.0) {
            r.linked = true;
            r.iprev = last;
            r.inext = None;
            r.iseq = seq;
        }
        match last.and_then(|l| self.exs.get_mut(l.0)) {
            Some(l) => l.inext = Some(ex),
            None => self.intr_first = Some(ex),
        }
        self.intr_last = Some(ex);
    }

    /// A cursor of `sc_intrhead` taken before the lock went: the record `ex` with its
    /// insertion number, if it is still on the list.
    pub fn intr_cursor(&self, ex: ExId) -> Option<(ExId, u64)> {
        self.exs
            .get(ex.0)
            .filter(|r| r.linked)
            .map(|r| (ex, r.iseq))
    }

    /// Whether the cursor `(ex, seq)` still names a record on the list, the same one: the
    /// walk may go on from it, O(1).
    pub fn intr_cursor_valid(&self, (ex, seq): (ExId, u64)) -> bool {
        self.exs
            .get(ex.0)
            .is_some_and(|r| r.linked && r.iseq == seq)
    }

    /// `TAILQ_REMOVE(&sc->sc_intrhead, ex, inext)`, O(1); nothing for a record not on the
    /// list.
    pub fn intr_remove(&mut self, ex: ExId) {
        let Some(r) = self.exs.get_mut(ex.0) else {
            return;
        };
        if !r.linked {
            return;
        }
        r.linked = false;
        let (prev, next) = (r.iprev.take(), r.inext.take());
        match prev.and_then(|p| self.exs.get_mut(p.0)) {
            Some(p) => p.inext = next,
            None => self.intr_first = next,
        }
        match next.and_then(|n| self.exs.get_mut(n.0)) {
            Some(n) => n.iprev = prev,
            None => self.intr_last = prev,
        }
    }

    /// The record of `xfer` on the pipe `pid`, if it is in flight there: a search of the
    /// pipe's own list, O(transfers in flight on the pipe) where the C casts the transfer,
    /// O(1); one transfer but on an isochronous pipe, whose few (`usbd_transfer`'s queue
    /// depth) bound it.
    pub fn ex_of(&self, pid: PipeId, xfer: &XferRef) -> Option<ExId> {
        let ps = self.pipes.get(pid.0)?;
        ps.xfers.iter().copied().find(|e| {
            self.exs
                .get(e.0)
                .is_some_and(|r| XferRef::ptr_eq(&r.xfer, xfer))
        })
    }
}

/// `struct ehci_softc`: the controller's core, made once by its front end and never freed.
pub struct Ehci {
    /// `iot`, `ioh`: the register space.
    regs: Mmio<EhciRegs>,
    /// `sc_size`.
    pub size: usize,
    /// The bus front end's `dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `sc_offs`: offset to operational regs.
    pub offs: usize,
    /// `sc_flags`: `EHCIF_*`, set by the hard interrupt (`EHCIF_PCB_INTR`).
    pub flags: AtomicI32,
    /// `sc_vendor`: vendor string for root hub, NUL-padded.
    pub vendor: [u8; 16],
    /// `sc_id_vendor`: vendor ID for root hub.
    pub id_vendor: i32,
    /// `sc_bus.dmatag`.
    pub dmat: &'static dyn DmaTag,
    /// `sc_bus`: set by `ehci_init`.
    pub bus: OnceStatic<BusRef>,
    /// `sc_noport`, set by `ehci_init`.
    pub noport: AtomicI32,
    /// `sc_eintrs`, read and narrowed by the hard interrupt.
    pub eintrs: AtomicU32,
    /// `sc_doorbell_lock`.
    pub doorbell_lock: RawRwlock,
    /// `sc_tmo_intrlist`.
    pub tmo_intrlist: Timeout,
    /// The schedules, the descriptors and the transfers, at `IPL_SOFTUSB`.
    pub st: Mutexed<EhciState>,
    /// The wait channel of the doorbell (`&sc->sc_async_head`).
    async_wchan: u8,
    /// The wait channel of the abort's soft interrupt (`&sc->sc_softwake`).
    softwake_wchan: u8,
}

impl Ehci {
    /// A core over `regs`, its operational registers' offset read (`sc_offs =
    /// EREAD1(sc, EHCI_CAPLENGTH)`, the front end's first access); nothing else touches the
    /// controller.
    #[allow(
        clippy::too_many_arguments,
        reason = "the members the C's front end fills before ehci_init, one each"
    )]
    pub fn new(
        regs: Mmio<EhciRegs>,
        size: usize,
        xname: &[u8; 16],
        flags: i32,
        vendor: &[u8; 16],
        id_vendor: i32,
        dmat: &'static dyn DmaTag,
    ) -> Self {
        let mut sc = Self {
            regs,
            size,
            xname: *xname,
            offs: 0,
            flags: AtomicI32::new(flags),
            vendor: *vendor,
            id_vendor,
            dmat,
            bus: OnceStatic::new(),
            noport: AtomicI32::new(0),
            eintrs: AtomicU32::new(0),
            doorbell_lock: RawRwlock::new("ehcidb"),
            tmo_intrlist: Timeout::unset(),
            st: Mutexed::new(IPL_SOFTUSB, EhciState::default()),
            async_wchan: 0,
            softwake_wchan: 0,
        };
        sc.offs = usize::from(sc.eread1(EHCI_CAPLENGTH));
        sc
    }

    /// `DEVNAME(sc)`.
    pub fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(self.xname.get(..len).unwrap_or(&[])).unwrap_or("ehci")
    }

    /// The bus (`&sc->sc_bus`); `None` before `ehci_init` made it.
    pub fn bus(&self) -> Option<&BusRef> {
        self.bus.get()
    }

    /// `sc->sc_flags & f`.
    pub fn has_flag(&self, f: i32) -> bool {
        self.flags.load(Ordering::Relaxed) & f != 0
    }

    /// The doorbell's wait channel (`&sc->sc_async_head`).
    pub fn async_wchan(&self) -> *const u8 {
        &raw const self.async_wchan
    }

    /// The abort's wait channel for the soft interrupt (`&sc->sc_softwake`).
    pub fn softwake_wchan(&self) -> *const u8 {
        &raw const self.softwake_wchan
    }

    /// The register access everything below goes through: a read.
    fn rd<T: MmioWord>(&self, off: usize) -> T {
        self.regs.read_at(off)
    }

    /// The register access everything below goes through: a write.
    fn wr<T: MmioWord>(&self, off: usize, v: T) {
        self.regs.write_at(off, v);
    }

    /// `EREAD1`.
    pub fn eread1(&self, a: usize) -> u8 {
        self.rd(a)
    }

    /// `EREAD2`.
    pub fn eread2(&self, a: usize) -> u16 {
        self.rd(a)
    }

    /// `EREAD4`.
    pub fn eread4(&self, a: usize) -> u32 {
        self.rd(a)
    }

    /// `EWRITE1`.
    pub fn ewrite1(&self, a: usize, x: u8) {
        self.wr(a, x);
    }

    /// `EWRITE2`.
    pub fn ewrite2(&self, a: usize, x: u16) {
        self.wr(a, x);
    }

    /// `EWRITE4`.
    pub fn ewrite4(&self, a: usize, x: u32) {
        self.wr(a, x);
    }

    /// `EOREAD1`.
    pub fn eoread1(&self, a: usize) -> u8 {
        self.rd(self.offs + a)
    }

    /// `EOREAD2`.
    pub fn eoread2(&self, a: usize) -> u16 {
        self.rd(self.offs + a)
    }

    /// `EOREAD4`.
    pub fn eoread4(&self, a: usize) -> u32 {
        self.rd(self.offs + a)
    }

    /// `EOWRITE1`.
    pub fn eowrite1(&self, a: usize, x: u8) {
        self.wr(self.offs + a, x);
    }

    /// `EOWRITE2`.
    pub fn eowrite2(&self, a: usize, x: u16) {
        self.wr(self.offs + a, x);
    }

    /// `EOWRITE4`.
    pub fn eowrite4(&self, a: usize, x: u32) {
        self.wr(self.offs + a, x);
    }
}

const _: () = {
    // Every chunk holds its descriptor, aligned for the controller, and divides a page.
    assert!(
        EHCI_SQTD_SIZE >= size_of::<EhciQtd>() && EHCI_SQTD_SIZE.is_multiple_of(EHCI_QTD_ALIGN)
    );
    assert!(EHCI_SQH_SIZE >= size_of::<EhciQh>() && EHCI_SQH_SIZE.is_multiple_of(EHCI_QH_ALIGN));
    assert!(EHCI_ITD_SIZE >= size_of::<EhciItd>() && EHCI_ITD_SIZE.is_multiple_of(EHCI_ITD_ALIGN));
    assert!((EHCI_PAGE_SIZE as usize).is_multiple_of(EHCI_SQTD_SIZE));
    assert!((EHCI_PAGE_SIZE as usize).is_multiple_of(EHCI_SQH_SIZE));
    assert!((EHCI_PAGE_SIZE as usize).is_multiple_of(EHCI_ITD_SIZE));
    assert!(EHCI_INTRQHS == 255);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupt_tree_indexes() {
        // Level 0 is the single 1ms QH at index 0; level 7 (128ms) spans 127..254.
        assert_eq!(ehci_iqhidx(0, 0), 0);
        assert_eq!(ehci_iqhidx(0, 12345), 0);
        assert_eq!(ehci_iqhidx(1, 0), 1);
        assert_eq!(ehci_iqhidx(1, 1), 2);
        assert_eq!(ehci_iqhidx(3, 5), 12);
        assert_eq!(ehci_iqhidx(7, 0), 127);
        assert_eq!(ehci_iqhidx(7, 127), 254);
        assert_eq!(ehci_iqhidx(7, 128), 127);
        assert_eq!(ehci_ilev_ival(0), 1);
        assert_eq!(ehci_ilev_ival(7), 128);
        // Every node's parent ((i + 1) / 2 - 1, as ehci_init links them) is one level up.
        for lev in 1..EHCI_IPOLLRATES {
            for pos in 0..(1u32 << lev) {
                let i = ehci_iqhidx(lev, pos);
                let parent = i.div_ceil(2) - 1;
                assert_eq!(parent, ehci_iqhidx(lev - 1, pos >> 1));
            }
        }
    }

    #[test]
    fn chunk_sizes() {
        for (size, align, hw) in [
            (EHCI_SQTD_SIZE, EHCI_QTD_ALIGN, size_of::<EhciQtd>()),
            (EHCI_SQH_SIZE, EHCI_QH_ALIGN, size_of::<EhciQh>()),
            (EHCI_ITD_SIZE, EHCI_ITD_ALIGN, size_of::<EhciItd>()),
        ] {
            assert_eq!(size % align, 0);
            assert!(size >= hw);
            assert!(size.is_power_of_two());
        }
        assert_eq!(
            (EHCI_SQTD_CHUNK, EHCI_SQH_CHUNK, EHCI_ITD_CHUNK),
            (64, 32, 32)
        );
    }

    #[test]
    fn the_arena_reuses_freed_ids() {
        let mut a: Arena<u32> = Arena::new();
        let x = a.insert(10).unwrap();
        let y = a.insert(20).unwrap();
        assert_eq!((x, y), (0, 1));
        assert_eq!(a.remove(x), Some(10));
        assert_eq!(a.remove(x), None);
        assert_eq!(a.get(x), None);
        let z = a.insert(30).unwrap();
        assert_eq!(z, x);
        *a.get_mut(y).unwrap() += 1;
        let all: Vec<(u32, u32)> = a.iter().map(|(i, v)| (i, *v)).collect();
        assert_eq!(all, [(0, 30), (1, 21)]);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/usb/ehcivar.h");
        let mut ours = crate::reftest::assert_defines!(defs;
            EHCI_XFER_ABORTING, EHCI_XFER_ABORTWAIT, EHCI_FRAMELIST_MAXCOUNT, EHCI_IPOLLRATES,
            EHCI_HASH_SIZE, EHCI_COMPANION_MAX, EHCI_FREE_LIST_INTERVAL,
            EHCIF_DROPPED_INTR_WORKAROUND, EHCIF_PCB_INTR, EHCIF_USBMODE,
        );
        // `(1 << EHCI_IPOLLRATES) - 1`: the parser has no `-` after a parenthesis.
        assert_eq!(EHCI_INTRQHS, (1 << EHCI_IPOLLRATES) - 1);
        // The chunks' sizes, ours (see the deviations).
        ours.extend([
            "EHCI_INTRQHS",
            "EHCI_SQTD_SIZE",
            "EHCI_SQTD_CHUNK",
            "EHCI_SQH_SIZE",
            "EHCI_SQH_CHUNK",
            "EHCI_ITD_SIZE",
            "EHCI_ITD_CHUNK",
        ]);
        crate::reftest::assert_complete(&defs, "EHCI", &ours);
    }
}
/* </TESTS> */

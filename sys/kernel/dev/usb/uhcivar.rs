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
//! The UHCI driver's structures: `<dev/usb/uhcivar.h>`, the controller's core the bus front
//! end (`kernel::dev::pci::uhci_pci`) makes, and the software descriptors that wrap the
//! controller's TDs and QHs.
//!
//! Upstream: sys/dev/usb/uhcivar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/uhcivar.rs@e8249449d905
//!
//! To avoid having 1024 TDs for each isochronous transfer the driver keeps a virtual frame
//! list. Every `UHCI_VFRAMELIST_COUNT` entries in the real frame list point to the same
//! non-active TD; these TDs start the virtual frame list. This also simplifies linking TDs
//! and QHs in and out of the schedule. Each of those inactive TDs points at an inactive QH
//! that starts the interrupt traffic of its slot; every one of these QHs points at the QH
//! that starts the low speed control traffic, which leads to the full speed control QH, then
//! to the bulk QH and the last QH. `UHCI_VFRAMELIST_COUNT` is a power of 2 and at most
//! `UHCI_FRAMELIST_COUNT`.
//!
//! ## Deviations
//! - `uhci_soft_td_qh_t`, the union of a QH and a TD pointer that a soft TD's `link`
//!   holds, is [`UhciSoftTdQh`], an enum that remembers which arm was written (`None` is the
//!   C's NULL). Reading the `std` arm of a link that holds a QH ([`UhciSoftTd::link_std`])
//!   gives `None`: the walks that read it stop there, where the C would reinterpret the QH as
//!   a TD (only in `uhci_device_isoc_close`'s "not found" path, which prints and gives up
//!   anyway).
//! - `sc_suspend` holds the `DVACT_*` value the C stores in a `char`, as an `i32`;
//!   `sc_softwake` and `sc_isreset` are `bool`s (the C's `char` flags); `iso.next`'s -1 (no
//!   transfer yet) is `None`.
//!
//! ## Redesign
//! - LZ's software descriptors (`UhciSoftTd`, `UhciSoftQh`) started with the hardware
//!   descriptor in the same DMA chunk, were reached as `&'static` and linked by
//!   `Cell<Option<&'static ..>>`; the softc was `#[repr(C)]` with the bus first, its members
//!   `Cell`s changed under the kernel lock, its frame list written through a raw pointer
//!   (`set_pframe`, 1 `unsafe`; `unsafe impl Softc`, 1). Here a software descriptor is a
//!   record of the controller's state ([`Descs`]): it owns its chunk of DMA memory
//!   (`hal::dev::dma::DmaFrag`, `UHCI_STD_SIZE` bytes, the hardware descriptor at its
//!   start) and names the others by index ([`TdId`], [`QhId`]), the C's pointers; the free
//!   lists are threaded through the same links as in C (O(1) both ways), and counted, so a
//!   caller can make sure of enough descriptors before it takes the lock. The chunks are
//!   carved from one block of `UHCI_STD_CHUNK` (`UHCI_SQH_CHUNK`) each, as in C, and never
//!   given back.
//! - `struct uhci_softc` is [`Uhci`], the core the front end makes once its registers are
//!   mapped and leaks (as xhci's): the registers (`BusRegs<UhciRegs>`, behind an I/O BAR:
//!   ports on amd64, memory on arm64; read and written only by `Uhci::rd` and `Uhci::wr`),
//!   what the hard interrupt reads (`sc_suspend`, an atomic; `dying` and
//!   `use_polling` are the bus's atomics), and the rest in one `Mutexed` at `IPL_SOFTUSB`
//!   ([`UhciState`], the C's `splusb()` sections). The hard interrupt (`uhci_intr1`) reads
//!   and writes only registers and atomics, so no state sits at `IPL_USB`.
//! - `struct uhci_pipe` (the toggle and the per-type union) is [`UhciPipeSt`], a slot of the
//!   state's pipe table; the pipe methods (`kernel::dev::usb::uhci::UhciPipe`) hold its
//!   index. `struct uhci_xfer`'s tail (`stdstart`, `stdend`, `curframe`, the interrupt
//!   list's link) is the in-flight record of the pipe ([`UhciXferSt`]): a pipe has one
//!   transfer started at a time (the core starts its queue's head only), and an
//!   isochronous pipe keeps the frame of each transfer it entered beside it
//!   ([`UhciIso::entered`]). The interrupt list (`sc_intrhead`) holds the pipes with a
//!   transfer started, each knowing its place (O(1) insert and removal, as
//!   `LIST_INSERT_HEAD` and `LIST_REMOVE`).
//! - `uhci_init`, `uhci_run`, `uhci_intr`, `uhci_detach` and `uhci_activate`, declared here,
//!   are defined in `uhci.rs` with the file they come from.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::AtomicI32;

use hal::dev::dma::DmaFrag;
use hal::dev::mmio::RegBlock;
use hal::dev::regs::{BusRegs, PortWord};
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;

use crate::assert::kpanic;
use crate::dev::bus_dma::DmaTag;
use crate::dev::usb::uhcireg::{UHCI_CMD, UHCI_FRAMELIST_COUNT, UHCI_QH_ALIGN, UHCI_TD_ALIGN};
use crate::dev::usb::usb_mem::UsbDma;
use crate::dev::usb::usbdi::IPL_SOFTUSB;
use crate::dev::usb::usbdivar::{BusRef, XferRef};
use crate::time::timeout::Timeout;

/// `UHCI_VFRAMELIST_COUNT`.
pub const UHCI_VFRAMELIST_COUNT: usize = 128;

/// `UHCI_STD_SIZE`: a software TD's share of DMA memory, the C's `sizeof(struct
/// uhci_soft_td)` on an LP64 kernel rounded to `UHCI_TD_ALIGN` (the hardware TD at its start).
pub const UHCI_STD_SIZE: usize = 32;
/// `UHCI_STD_CHUNK`: the TDs carved from one allocation.
pub const UHCI_STD_CHUNK: usize = 128;

/// `UHCI_SQH_SIZE`: a software QH's share of DMA memory, as `UHCI_STD_SIZE`.
pub const UHCI_SQH_SIZE: usize = 32;
/// `UHCI_SQH_CHUNK`: the QHs carved from one allocation.
pub const UHCI_SQH_CHUNK: usize = 128;

/// The controller's I/O registers (PCI BAR 4, `PCI_CBIO`), 32 bytes.
pub struct UhciRegs;

impl RegBlock for UhciRegs {
    const SIZE: usize = 0x20;
}

/// A software TD of the controller's table (the C's `struct uhci_soft_td *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdId(pub u32);

/// A software QH of the controller's table (the C's `struct uhci_soft_qh *`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QhId(pub u32);

/// `uhci_soft_td_qh_t`: what a soft TD's link points at (see the module's deviations).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UhciSoftTdQh {
    /// `std`.
    Std(TdId),
    /// `sqh`.
    Sqh(QhId),
}

/// `link.std` of a link: the next TD, `None` when the link is NULL or names a QH.
pub fn link_std(link: Option<UhciSoftTdQh>) -> Option<TdId> {
    match link {
        Some(UhciSoftTdQh::Std(t)) => Some(t),
        _ => None,
    }
}

/// `struct uhci_soft_td`: extra information that we need for a TD.
pub struct UhciSoftTd {
    /// `td`: the hardware TD, at the start of the chunk.
    pub dma: DmaFrag,
    /// `link`: soft version of the `td_link` field.
    pub link: Option<UhciSoftTdQh>,
    /// `physaddr`: TD's physical address.
    pub physaddr: u32,
}

impl UhciSoftTd {
    /// `link.std`: the next TD, `None` when the link is NULL or names a QH.
    pub fn link_std(&self) -> Option<TdId> {
        link_std(self.link)
    }

    /// `letoh32(td.<member>)` of the member at `off` (`UHCI_TD_*`).
    pub fn get(&self, off: usize) -> u32 {
        u32::from_le(self.dma.read::<u32>(off))
    }

    /// `td.<member> = htole32(v)` of the member at `off`.
    pub fn set(&mut self, off: usize, v: u32) {
        self.dma.write::<u32>(off, v.to_le());
    }
}

/// `struct uhci_soft_qh`: extra information that we need for a QH.
pub struct UhciSoftQh {
    /// `qh`: the hardware QH, at the start of the chunk.
    pub dma: DmaFrag,
    /// `hlink`: soft version of `qh_hlink`.
    pub hlink: Option<QhId>,
    /// `elink`: soft version of `qh_elink`.
    pub elink: Option<TdId>,
    /// `physaddr`: QH's physical address.
    pub physaddr: u32,
    /// `pos`: timeslot position.
    pub pos: usize,
}

impl UhciSoftQh {
    /// `letoh32(qh.<member>)` of the member at `off` (`UHCI_QH_*`).
    pub fn get(&self, off: usize) -> u32 {
        u32::from_le(self.dma.read::<u32>(off))
    }

    /// `qh.<member> = htole32(v)` of the member at `off`.
    pub fn set(&mut self, off: usize, v: u32) {
        self.dma.write::<u32>(off, v.to_le());
    }
}

/// The software descriptors: every TD and QH ever carved, and the two free lists
/// (`sc_freetds`, `sc_freeqhs`).
pub struct Descs {
    /// The TDs, by [`TdId`].
    pub tds: Vec<UhciSoftTd>,
    /// The QHs, by [`QhId`].
    pub qhs: Vec<UhciSoftQh>,
    /// `sc_freetds`: TD free list, through `link`.
    pub freetds: Option<TdId>,
    /// `sc_freeqhs`: QH free list, through `hlink`.
    pub freeqhs: Option<QhId>,
    /// The TDs on `freetds`.
    pub nfreetds: usize,
    /// The QHs on `freeqhs`.
    pub nfreeqhs: usize,
}

impl Descs {
    /// No descriptor yet.
    pub const fn new() -> Self {
        Self {
            tds: Vec::new(),
            qhs: Vec::new(),
            freetds: None,
            freeqhs: None,
            nfreetds: 0,
            nfreeqhs: 0,
        }
    }

    /// The TD `id`.
    pub fn td(&mut self, id: TdId) -> &mut UhciSoftTd {
        &mut self.tds[id.0 as usize]
    }

    /// The QH `id`.
    pub fn qh(&mut self, id: QhId) -> &mut UhciSoftQh {
        &mut self.qhs[id.0 as usize]
    }

    /// The TD `id`, to read.
    pub fn td_ref(&self, id: TdId) -> &UhciSoftTd {
        &self.tds[id.0 as usize]
    }

    /// The QH `id`, to read.
    pub fn qh_ref(&self, id: QhId) -> &UhciSoftQh {
        &self.qhs[id.0 as usize]
    }
}

impl Default for Descs {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct uhci_vframe`: information about an entry in the virtual frame list.
#[derive(Clone, Copy)]
pub struct UhciVframe {
    /// `htd`: pointer to dummy TD.
    pub htd: TdId,
    /// `etd`: pointer to last TD.
    pub etd: TdId,
    /// `hqh`: pointer to dummy QH.
    pub hqh: QhId,
    /// `eqh`: pointer to last QH.
    pub eqh: QhId,
    /// `bandwidth`: max bandwidth used by this frame.
    pub bandwidth: u32,
}

/// The schedule `uhci_init` builds: the frame list and the dummy QHs that start and end each
/// kind of traffic.
pub struct UhciSched {
    /// `sc_dma`, `sc_pframes`: the real frame list, `UHCI_FRAMELIST_COUNT` links.
    pub frames: UsbDma,
    /// `sc_vframes`.
    pub vframes: Vec<UhciVframe>,
    /// `sc_lctl_start`: dummy QH for low speed control.
    pub lctl_start: QhId,
    /// `sc_lctl_end`: last control QH.
    pub lctl_end: QhId,
    /// `sc_hctl_start`: dummy QH for high speed control.
    pub hctl_start: QhId,
    /// `sc_hctl_end`: last control QH.
    pub hctl_end: QhId,
    /// `sc_bulk_start`: dummy QH for bulk.
    pub bulk_start: QhId,
    /// `sc_bulk_end`: last bulk transfer.
    pub bulk_end: QhId,
    /// `sc_last_qh`: dummy QH at the end.
    pub last_qh: QhId,
}

/// `struct uhci_xfer`'s tail: the transfer a pipe has started, while it is in flight.
#[derive(Default)]
pub struct UhciXferSt {
    /// The transfer (`(struct uhci_xfer *)xfer`), while it is on the interrupt list.
    pub xfer: Option<XferRef>,
    /// `stdstart`.
    pub stdstart: Option<TdId>,
    /// `stdend`.
    pub stdend: Option<TdId>,
    /// `curframe`: the started isochronous transfer's first frame.
    pub curframe: usize,
    /// `inext`: the pipe's place on `sc_intrhead`, `None` off it.
    pub inext: Option<usize>,
}

/// `struct iso`: an isochronous pipe's TDs, one per virtual frame.
pub struct UhciIso {
    /// `stds`.
    pub stds: Vec<TdId>,
    /// `next`: the next frame to fill, `None` (the C's -1) before the first transfer.
    pub next: Option<usize>,
    /// `inuse`.
    pub inuse: i32,
    /// `curframe` of every transfer entered and not yet done, in the order entered (the
    /// pipe's queue order): the started transfer is the front, and its done pops it (O(1), as
    /// the C reads `ux->curframe`); only an abort of a queued transfer searches.
    pub entered: VecDeque<(XferRef, usize)>,
}

/// The per-type union of `struct uhci_pipe`.
pub enum UhciPipeU {
    /// The root hub's pipes keep nothing.
    Root,
    /// `ctl`.
    Ctl {
        /// `sqh`.
        sqh: QhId,
        /// `reqdma`: the request's 8 bytes.
        reqdma: UsbDma,
        /// `setup`.
        setup: TdId,
        /// `stat`.
        stat: TdId,
        /// `length`.
        length: u32,
    },
    /// `intr`.
    Intr {
        /// `isread`.
        isread: bool,
        /// `qhs[0..npoll]`.
        qhs: Vec<QhId>,
    },
    /// `bulk`.
    Bulk {
        /// `sqh`.
        sqh: QhId,
    },
    /// `iso`.
    Iso(UhciIso),
}

/// `struct uhci_pipe`: the controller's state of one open pipe.
pub struct UhciPipeSt {
    /// `nexttoggle`.
    pub nexttoggle: u32,
    /// `u`.
    pub u: UhciPipeU,
    /// The transfer the pipe has started.
    pub ux: UhciXferSt,
}

/// What `splusb()` guards in `struct uhci_softc`.
pub struct UhciState {
    /// The software TDs and QHs and their free lists.
    pub d: Descs,
    /// The schedule, made by `uhci_init`.
    pub s: Option<UhciSched>,
    /// The open pipes' state, by the index their methods hold; `None` when free.
    pub pipes: Vec<Option<UhciPipeSt>>,
    /// The free slots of `pipes`.
    pub pipe_free: Vec<u32>,
    /// `sc_intrhead`: the pipes whose started transfer the soft interrupt examines. Its
    /// capacity is kept at `pipes.len()`, so an insertion never allocates.
    pub intrhead: Vec<u32>,
    /// `sc_loops`: number of QHs that wants looping.
    pub loops: u32,
    /// `sc_conf`: device configuration.
    pub conf: u8,
    /// `sc_saved_sof`.
    pub saved_sof: u8,
    /// `sc_saved_frnum`.
    pub saved_frnum: u16,
    /// `sc_softwake`.
    pub softwake: bool,
    /// `sc_isreset`.
    pub isreset: bool,
    /// `sc_intrxfer`: info for the root hub interrupt "pipe".
    pub intrxfer: Option<XferRef>,
}

impl UhciState {
    /// The state before `uhci_init`.
    pub const fn new() -> Self {
        Self {
            d: Descs::new(),
            s: None,
            pipes: Vec::new(),
            pipe_free: Vec::new(),
            intrhead: Vec::new(),
            loops: 0,
            conf: 0,
            saved_sof: 0,
            saved_frnum: 0,
            softwake: false,
            isreset: false,
            intrxfer: None,
        }
    }

    /// The pipe `id`'s state; `panic(9)` on a closed one.
    pub fn pipe(&mut self, id: u32) -> &mut UhciPipeSt {
        match self.pipes.get_mut(id as usize).and_then(Option::as_mut) {
            Some(p) => p,
            None => kpanic(format_args!("uhci: pipe {id} not open")),
        }
    }
}

impl Default for UhciState {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct uhci_softc`: the controller's core, made once by its front end and never freed.
pub struct Uhci {
    /// `iot`, `ioh`, `sc_size`: the register space.
    regs: BusRegs<UhciRegs>,
    /// The bus front end's `dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `sc_vendor`: vendor string for root hub, NUL-padded.
    pub vendor: [u8; 32],
    /// `sc_id_vendor`: vendor ID for root hub.
    pub id_vendor: i32,
    /// `sc_bus.dmatag`.
    pub dmat: &'static dyn DmaTag,
    /// `sc_bus`: set by `uhci_init`.
    pub bus: OnceStatic<BusRef>,
    /// `sc_suspend`: `DVACT_RESUME` while operating; read by the hard interrupt.
    pub suspend: AtomicI32,
    /// What `splusb()` guards.
    pub st: Mutexed<UhciState>,
    /// `sc_root_intr`: the root hub's status poll (its argument a counted handle of the
    /// core, set by `uhci_init`).
    pub root_intr: Timeout,
    /// The wait channel of an abort (`&sc->sc_softwake`).
    softwake_chan: u8,
}

impl Uhci {
    /// A core over `regs`, before `uhci_init`.
    pub fn new(
        regs: BusRegs<UhciRegs>,
        xname: &[u8; 16],
        vendor: &[u8; 32],
        id_vendor: i32,
        dmat: &'static dyn DmaTag,
    ) -> Self {
        Self {
            regs,
            xname: *xname,
            vendor: *vendor,
            id_vendor,
            dmat,
            bus: OnceStatic::new(),
            suspend: AtomicI32::new(0),
            st: Mutexed::new(IPL_SOFTUSB, UhciState::new()),
            root_intr: Timeout::unset(),
            softwake_chan: 0,
        }
    }

    /// `sc->sc_bus.bdev.dv_xname`.
    pub fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("uhci")
    }

    /// The bus (`&sc->sc_bus`); `None` before `uhci_init` made it.
    pub fn bus(&self) -> Option<&BusRef> {
        self.bus.get()
    }

    /// The wait channel of an abort (`&sc->sc_softwake`).
    pub fn softwake_chan(&self) -> *const u8 {
        &raw const self.softwake_chan
    }

    /// The register access everything below goes through: a read (the C's
    /// `bus_space_read_*` after `UBARR`).
    fn rd<T: PortWord>(&self, off: usize) -> T {
        self.regs.read_at(off)
    }

    /// The register access everything below goes through: a write.
    fn wr<T: PortWord>(&self, off: usize, v: T) {
        self.regs.write_at(off, v);
    }

    /// `UREAD1`.
    pub fn uread1(&self, r: usize) -> u8 {
        self.rd(r)
    }

    /// `UREAD2`.
    pub fn uread2(&self, r: usize) -> u16 {
        self.rd(r)
    }

    /// `UWRITE1`.
    pub fn uwrite1(&self, r: usize, x: u8) {
        self.wr(r, x);
    }

    /// `UWRITE2`.
    pub fn uwrite2(&self, r: usize, x: u16) {
        self.wr(r, x);
    }

    /// `UWRITE4`.
    pub fn uwrite4(&self, r: usize, x: u32) {
        self.wr(r, x);
    }

    /// `UHCICMD(sc, cmd)`.
    pub fn uhcicmd(&self, cmd: u16) {
        self.uwrite2(UHCI_CMD, cmd);
    }
}

const _: () = {
    // Every chunk slot is aligned for the controller and holds its descriptor.
    assert!(UHCI_STD_SIZE.is_multiple_of(UHCI_TD_ALIGN));
    assert!(UHCI_SQH_SIZE.is_multiple_of(UHCI_QH_ALIGN));
    assert!(UHCI_STD_SIZE >= size_of::<crate::dev::usb::uhcireg::UhciTd>());
    assert!(UHCI_SQH_SIZE >= size_of::<crate::dev::usb::uhcireg::UhciQh>());
    assert!(UHCI_STD_CHUNK <= hal::dev::dma::DMA_CHUNKS_MAX);
    assert!(UHCI_SQH_CHUNK <= hal::dev::dma::DMA_CHUNKS_MAX);
    assert!(UHCI_VFRAMELIST_COUNT.is_power_of_two());
    assert!(UHCI_VFRAMELIST_COUNT <= UHCI_FRAMELIST_COUNT);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_descriptor_sizes() {
        // 128 descriptors of 32 bytes: one page each, as the C's LP64 chunks.
        assert_eq!(UHCI_STD_SIZE * UHCI_STD_CHUNK, 4096);
        assert_eq!(UHCI_SQH_SIZE * UHCI_SQH_CHUNK, 4096);
        assert_eq!(UHCI_STD_SIZE % 16, 0);
        assert_eq!(UHCI_SQH_SIZE % 16, 0);
    }

    #[test]
    fn td_link_union() {
        assert_eq!(link_std(Some(UhciSoftTdQh::Std(TdId(3)))), Some(TdId(3)));
        // The QH arm read as a TD: none, where the C would reinterpret it.
        assert_eq!(link_std(Some(UhciSoftTdQh::Sqh(QhId(3)))), None);
        assert_eq!(link_std(None), None);
    }

    #[test]
    fn a_new_state_has_nothing() {
        let st = UhciState::new();
        assert!(st.s.is_none() && st.intrhead.is_empty() && st.d.freetds.is_none());
        assert!(st.pipes.is_empty() && st.intrxfer.is_none() && !st.softwake);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/usb/uhcivar.h");
        let ours = crate::reftest::assert_defines!(defs;
            UHCI_VFRAMELIST_COUNT, UHCI_STD_CHUNK, UHCI_SQH_CHUNK,
        );
        // The sizes are `sizeof`s (see `UHCI_STD_SIZE`).
        let ours = [ours.as_slice(), &["UHCI_STD_SIZE", "UHCI_SQH_SIZE"]].concat();
        crate::reftest::assert_complete(&defs, "UHCI_", &ours);
    }
}
/* </TESTS> */

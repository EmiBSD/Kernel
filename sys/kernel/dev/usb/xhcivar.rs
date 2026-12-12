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
 * Copyright (c) 2014 Martin Pieuchot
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
//! The xHCI driver's structures: `<dev/usb/xhcivar.h>`, the controller's core (what the bus
//! front ends, `xhci_pci`, make), its rings, its device slots and its pipes.
//!
//! Upstream: sys/dev/usb/xhcivar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/xhcivar.rs@e8249449d905
//!
//! The rings, the device context base address array, the event ring segment table, the
//! scratchpad and the contexts are DMA memory the controller reads and writes: each is a
//! [`DmaBuf`] owned here and reached by byte offset, the structures copied in and out by value
//! (`xhcireg`'s `AbiPod` types), never through a reference into the device's memory.
//!
//! ## Deviations
//! - `XREAD1(sc, a)`, `XOWRITE4(sc, a, x)` and the other accessor macros are methods of
//!   [`Xhci`] of the same names in lower case; every register access goes through its two
//!   private functions (`rd`, `wr`), the one place N10's port I/O would change.
//! - `xhci_init`, `xhci_config`, `xhci_reinit`, `xhci_intr`, `xhci_detach` and
//!   `xhci_activate`, declared here, are defined in `xhci.rs` with the file they come from.
//!
//! ## Redesign
//! - N7.10a.x, written into the kernel beside `bsd`'s copy (which stays until the flip):
//!   - LZ's `xhci_softc` (the bus embedded first, members in `Cell`s and atomics under the
//!     kernel lock at `splusb()`) -> [`Xhci`], the core a front end makes once and leaks
//!     (`&'static`, as vio(4)'s `VioCore`): what the hard interrupt reads (`sc_dead`, the
//!     register offsets, the parameters) is immutable or atomic, and everything the rings,
//!     the slots and the commands change lives in one [`XhciState`] behind a `Mutexed` at
//!     `IPL_SOFTUSB` (the C's `splusb()`: the hard interrupt touches none of it), never held
//!     across a completion, a callback, a pipe method or a sleep (except the command and
//!     abort sleeps, which leave it as `msleep` does).
//!   - LZ's `usbd_dma_info` (tag, map, segment, raw `vaddr`) -> `hal`'s [`DmaBuf`], allocated
//!     and mapped in one call and freed by its drop; `struct xhci_devctx`'s and `struct
//!     xhci_erst`'s raw `segs` -> offsets into their buffers.
//!   - LZ's `xhci_xfer` (the transfer's tail: `index`, `ntrb`, `zerotd`, behind
//!     `UsbdHcXfer`) -> the pipe's per-TRB table ([`TrbSlot`]): the TD's last TRB holds the
//!     transfer's counted handle with `ntrb` and `zerotd`, every other TRB of the TD the
//!     index of that last one, and [`TdQueue`] lists the TDs in flight in ring order, so the
//!     transfer needs no controller tail and any TRB an event names leads to its transfer in
//!     O(1).
//!   - LZ's `xhci_pipe` (the core's pipe with the controller's members after it,
//!     `pipe_size`) -> [`XhciPipeSt`], boxed in its slot's table (`pipes[dci - 1]`, an
//!     [`XhciPipeBox`]), the pipe's methods holding only the slot and the DCI that name it.
//!   - LZ's `XhciTrbRef` and the contexts' `*_update` volatile read-modify-writes -> reads
//!     and writes of whole `AbiPod` values at their offsets ([`XhciRing::trb`],
//!     [`XhciRing::set_flags`]).

use core::sync::atomic::{AtomicBool, AtomicI32};

use hal::dev::dma::{DmaBuf, DmaSync};
use hal::dev::mmio::{Mmio, MmioWord, RegBlock};
use hal::mem::malloc::MArray;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::RawRwlock;

use crate::dev::bus_dma::DmaTag;
use crate::dev::usb::usbdi::UsbdStatus;
use crate::dev::usb::usbdivar::{BusRef, PipeRef, XferRef};
use crate::dev::usb::xhcireg::{
    XHCI_CAPLENGTH, XHCI_DBOFF, XHCI_HCCPARAMS, XHCI_HCIVERSION, XHCI_HCSPARAMS1, XHCI_RTSOFF,
    XhciTrb, xhci_hcc_ac64, xhci_hcc_csz, xhci_hcs1_devslot_max, xhci_hcs1_n_ports,
};

/// `XHCI_CMD_TIMEOUT`: the default command execution time, `MSEC_TO_NSEC(500)`.
pub const XHCI_CMD_TIMEOUT: u64 = 500 * 1_000_000;
/// `XHCI_MAX_CMDS`.
pub const XHCI_MAX_CMDS: usize = 16;
/// `XHCI_MAX_EVTS`.
pub const XHCI_MAX_EVTS: usize = 16 * 13;
/// `XHCI_MAX_XFER`.
pub const XHCI_MAX_XFER: usize = 16 * 16;
/// `XHCI_NOCSS`: the controller is never told to save its state (`sc_flags`).
pub const XHCI_NOCSS: i32 = 0x01;

/// The size of a TRB on every ring.
pub const TRB_SIZE: usize = size_of::<XhciTrb>();
/// A [`TrbSlot::last`] that names no TD: the TRB is free, or a zero-length TD's.
pub const NO_TD: u16 = u16::MAX;

/// The controller's register space, mapped whole from its BAR: the capability registers at
/// its start (`XHCI_CAPLENGTH` .. `XHCI_RTSOFF`), the others at offsets they give.
pub struct XhciRegs;

impl RegBlock for XhciRegs {
    const SIZE: usize = 0x20;
}

/// `struct xhci_ring`: a ring of TRBs in one DMA buffer, the producer's or consumer's
/// position and cycle bit.
pub struct XhciRing {
    /// `dma` and `trbs`: the TRBs.
    pub dma: DmaBuf,
    /// `ntrb`.
    pub ntrb: usize,
    /// `index`: the next TRB to produce or consume.
    pub index: usize,
    /// `toggle`: the producer/consumer cycle bit.
    pub toggle: u32,
}

impl XhciRing {
    /// `ring->dma.paddr`.
    pub fn paddr(&self) -> u64 {
        self.dma.seg().addr
    }

    /// `TRBOFF(ring, &ring->trbs[i])`: the byte offset of TRB `i`.
    pub const fn trboff(i: usize) -> usize {
        i * TRB_SIZE
    }

    /// `DEQPTR(ring)`: the bus address of the next TRB.
    pub fn deqptr(&self) -> u64 {
        self.paddr() + (Self::trboff(self.index) as u64)
    }

    /// `ring->trbs[i]`, read whole.
    pub fn trb(&self, i: usize) -> XhciTrb {
        self.dma.read(Self::trboff(i))
    }

    /// `ring->trbs[i] = t`.
    pub fn set_trb(&mut self, i: usize, t: XhciTrb) {
        self.dma.write(Self::trboff(i), t);
    }

    /// `letoh32(ring->trbs[i].trb_flags)`.
    pub fn flags(&self, i: usize) -> u32 {
        self.dma.read(Self::trboff(i) + 12)
    }

    /// `ring->trbs[i].trb_flags = htole32(f)`.
    pub fn set_flags(&mut self, i: usize, f: u32) {
        self.dma.write(Self::trboff(i) + 12, f);
    }

    /// `letoh32(ring->trbs[i].trb_status)`.
    pub fn status(&self, i: usize) -> u32 {
        self.dma.read(Self::trboff(i) + 8)
    }

    /// `bus_dmamap_sync` of TRB `i`.
    pub fn sync(&self, i: usize, ops: DmaSync) {
        self.dma.sync(Self::trboff(i), TRB_SIZE, ops);
    }

    /// The index of the TRB a bus address names, `None` outside the ring (the C's `trb_idx`
    /// and its range check).
    pub fn index_of(&self, paddr: u64) -> Option<usize> {
        let off = paddr.wrapping_sub(self.paddr()) / TRB_SIZE as u64;
        (paddr >= self.paddr() && off < self.ntrb as u64).then_some(off as usize)
    }
}

/// What a transfer ring's TRB is part of: `pending_xfers[i]`, `trb_processed[i]` and the
/// transfer's tail (`xhci_xfer`'s `index`, `ntrb`, `zerotd`) at its TD's last TRB.
pub struct TrbSlot {
    /// At a TD's last TRB: the transfer, counted (`pending_xfers[index]`); `None` elsewhere.
    pub xfer: Option<XferRef>,
    /// The index of the last TRB of the TD this TRB belongs to; [`NO_TD`] for none.
    pub last: u16,
    /// At a TD's last TRB: `xx->ntrb`, the TRBs of the TD (the zero-length TD's apart).
    pub ntrb: u16,
    /// At a TD's last TRB: `xx->zerotd`, a zero-length TD follows it.
    pub zerotd: u8,
    /// `trb_processed[i]`: `TRB_PROCESSED_*`.
    pub processed: u8,
}

impl TrbSlot {
    /// A free TRB.
    pub const fn new() -> Self {
        Self {
            xfer: None,
            last: NO_TD,
            ntrb: 0,
            zerotd: 0,
            processed: 0,
        }
    }
}

impl Default for TrbSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// The TDs in flight on a transfer ring, oldest first, by the index of their last TRB.
pub struct TdQueue {
    last: [u8; XHCI_MAX_XFER],
    head: usize,
    len: usize,
}

impl TdQueue {
    /// None in flight.
    pub const fn new() -> Self {
        Self {
            last: [0; XHCI_MAX_XFER],
            head: 0,
            len: 0,
        }
    }

    /// How many are in flight.
    pub fn len(&self) -> usize {
        self.len
    }

    /// None in flight.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `n`th oldest, `None` past the newest.
    pub fn get(&self, n: usize) -> Option<usize> {
        (n < self.len).then(|| usize::from(self.last[(self.head + n) % XHCI_MAX_XFER]))
    }

    /// A TD ending at `last` put in flight; `panic(9)` when the queue is full, which a ring
    /// of `XHCI_MAX_XFER` TRBs cannot reach (every TD takes one TRB at least).
    pub fn push(&mut self, last: usize) {
        if self.len == XHCI_MAX_XFER {
            crate::assert::kpanic(format_args!("xhci: TD queue full"));
        }
        let at = (self.head + self.len) % XHCI_MAX_XFER;
        self.last[at] = u8::try_from(last).unwrap_or(u8::MAX);
        self.len += 1;
    }

    /// The `n`th oldest taken out of the queue, the newer ones moved up.
    pub fn remove(&mut self, n: usize) {
        if n >= self.len {
            return;
        }
        if n == 0 {
            self.pop_front();
            return;
        }
        for k in n..self.len - 1 {
            self.last[(self.head + k) % XHCI_MAX_XFER] =
                self.last[(self.head + k + 1) % XHCI_MAX_XFER];
        }
        self.len -= 1;
    }

    /// The oldest taken out (the common case: TDs complete in ring order), O(1).
    pub fn pop_front(&mut self) {
        if self.len > 0 {
            self.head = (self.head + 1) % XHCI_MAX_XFER;
            self.len -= 1;
        }
    }

    /// Every TD forgotten.
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

impl Default for TdQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct xhci_pipe`'s controller members: an open endpoint of a device slot.
pub struct XhciPipeSt {
    /// The core's pipe (`xp->pipe`): its queue and endpoint.
    pub pipe: PipeRef,
    /// `UE_GET_XFERTYPE(pipe->endpoint->edesc->bmAttributes)`.
    pub xfertype: u8,
    /// `slot`.
    pub slot: u8,
    /// `dci`.
    pub dci: u8,
    /// `ring`.
    pub ring: XhciRing,
    /// `pending_xfers[]`, `trb_processed[]` and the transfers' tails, one per TRB.
    pub trbs: MArray<TrbSlot>,
    /// The TDs in flight.
    pub tds: TdQueue,
    /// `aborted_xfer`.
    pub aborted_xfer: Option<XferRef>,
    /// `halted`: the status an aborted or halted endpoint's transfer ends with;
    /// `USBD_NORMAL_COMPLETION` (0) when the endpoint runs.
    pub halted: UsbdStatus,
    /// `free_trbs`.
    pub free_trbs: usize,
    /// `skip`.
    pub skip: bool,
}

/// An [`XhciPipeSt`] in a `malloc(9)` block of its own, lent `&mut` under the state's lock.
///
/// A one-element [`MArray`], not an [`MBox`](hal::mem::malloc::MBox): the state holds counted handles of the core's
/// pipe and transfers, which are not `Unpin` (their blocks are pinned, a queue's entries
/// inside), and an `MBox` lends `&mut` only to an `Unpin` value, which the kernel cannot
/// declare (`hal-check` rule 6); an array's elements are never pinned. The element is an
/// `Option` so the state leaves the block whole when it is freed ([`XhciPipeBox::into_inner`]);
/// it is `Some` from [`XhciPipeBox::new`] to then.
pub struct XhciPipeBox(MArray<Option<XhciPipeSt>>);

impl XhciPipeBox {
    /// `malloc(M_USBHC, M_NOWAIT)` holding `st`; `None` when the block cannot be had.
    pub fn new(st: XhciPipeSt) -> Option<Self> {
        let mut v = Some(st);
        MArray::new(
            crate::dev::usb::usbdivar::M_USBHC,
            hal::mem::malloc::M_NOWAIT,
            1,
            |_| v.take(),
        )
        .map(Self)
    }

    /// The state.
    pub fn get(&self) -> Option<&XhciPipeSt> {
        self.0.first()?.as_ref()
    }

    /// The state, to change.
    pub fn get_mut(&mut self) -> Option<&mut XhciPipeSt> {
        self.0.first_mut()?.as_mut()
    }

    /// The state, out of its block, which is freed.
    pub fn into_inner(mut self) -> Option<XhciPipeSt> {
        self.0.first_mut()?.take()
    }
}

/// `struct xhci_soft_dev`: a device slot's contexts and pipes.
pub struct XhciSoftDev {
    /// `ictx_dma`, `input_ctx`, `slot_ctx` and `ep_ctx[]`: the input context, the slot
    /// context at `ctxsize` and endpoint `i`'s at `(i + 2) * ctxsize`; `None` while the slot
    /// is free.
    pub ictx: Option<DmaBuf>,
    /// `octx_dma`: the output context.
    pub octx: Option<DmaBuf>,
    /// `pipes[]`, by `dci - 1`.
    pub pipes: [Option<XhciPipeBox>; 31],
}

impl XhciSoftDev {
    /// A free slot (`memset(sdev, 0, ..)`).
    pub const fn new() -> Self {
        Self {
            ictx: None,
            octx: None,
            pipes: [const { None }; 31],
        }
    }
}

impl Default for XhciSoftDev {
    fn default() -> Self {
        Self::new()
    }
}

/// `struct xhci_scratchpad`.
pub struct XhciScratchpad {
    /// `table_dma`: the table of the pages' addresses.
    pub table: DmaBuf,
    /// `pages_dma`.
    pub pages: DmaBuf,
    /// `npage`.
    pub npage: usize,
}

/// The DMA memory `xhci_init` allocates and `xhci_detach` frees.
pub struct XhciHw {
    /// `sc_dcbaa`: the device context base address array, one `u64` per slot and the
    /// scratchpad's at 0.
    pub dcbaa: DmaBuf,
    /// `sc_cmd_ring`.
    pub cmd: XhciRing,
    /// `sc_evt_ring`.
    pub evt: XhciRing,
    /// `sc_erst`: the event ring segment table, one entry.
    pub erst: DmaBuf,
    /// `sc_spad`, when the controller asks for scratchpad pages.
    pub spad: Option<XhciScratchpad>,
}

/// What the controller's rings, slots and commands change, under [`Xhci::st`].
pub struct XhciState {
    /// The DMA memory; `None` before `xhci_init` and after `xhci_detach`.
    pub hw: Option<XhciHw>,
    /// `sc_sdevs`, indexed by slot id: `USB_MAX_DEVICES + 1` entries (row 131: the C has
    /// `USB_MAX_DEVICES` and lets slot `USB_MAX_DEVICES` index past it).
    pub sdevs: MArray<XhciSoftDev>,
    /// `sc_cmd_trb`: the index of the synchronous command waited for.
    pub cmd_trb: Option<usize>,
    /// `sc_result_trb`: the last command completion event.
    pub result_trb: XhciTrb,
    /// `sc_intrxfer`: the root hub's interrupt transfer.
    pub intrxfer: Option<XferRef>,
    /// `sc_conf`: the root hub's configuration.
    pub conf: u8,
}

/// `struct xhci_softc`: the controller's core, made once by its front end and never freed.
pub struct Xhci {
    /// `iot`, `ioh`: the register space.
    regs: Mmio<XhciRegs>,
    /// `sc_size`.
    pub size: usize,
    /// The bus front end's `dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `sc_oper_off`: the operational registers.
    pub oper_off: usize,
    /// `sc_runt_off`: the runtime registers.
    pub runt_off: usize,
    /// `sc_door_off`: the doorbells.
    pub door_off: usize,
    /// `sc_version`.
    pub version: u16,
    /// `sc_pagesize`.
    pub pagesize: u32,
    /// `sc_ctxsize`: 32 or 64 bytes.
    pub ctxsize: u32,
    /// `sc_noport`.
    pub noport: i32,
    /// `sc_noslot`: the controller's before `xhci_config`, at most `USB_MAX_DEVICES` after.
    pub noslot: AtomicI32,
    /// `XHCI_HCC_AC64`: the controller reaches 64-bit addresses (`BUS_DMA_64BIT`).
    pub ac64: bool,
    /// `sc_dead`.
    pub dead: AtomicBool,
    /// `sc_saved_state`.
    pub saved_state: AtomicBool,
    /// `sc_flags`: `XHCI_NOCSS`.
    pub flags: i32,
    /// `sc_vendor`: the root hub's vendor string, NUL-padded.
    pub vendor: [u8; 16],
    /// `sc_id_vendor`.
    pub id_vendor: i32,
    /// `sc_bus.dmatag`.
    pub dmat: &'static dyn DmaTag,
    /// `sc_bus`: set by `xhci_init`.
    pub bus: OnceStatic<BusRef>,
    /// `sc_cmd_lock`: serialises the synchronous commands.
    pub cmd_lock: RawRwlock,
    /// The rings, the slots and the commands, at `IPL_SOFTUSB` (the C's `splusb()`).
    pub st: Mutexed<XhciState>,
    /// The wait channel of a synchronous command (`&sc->sc_cmd_trb`).
    cmd_wchan: u8,
}

impl Xhci {
    /// A core over `regs`, its parameters read from the capability registers (the first
    /// half of `xhci_init`: the register offsets, the version, the context size, `AC64`, the
    /// ports and the slots; the page size the C fixes at 4 KB). `None` when `malloc` has no
    /// memory for the slots.
    #[allow(
        clippy::too_many_arguments,
        reason = "the members the C's front end fills before xhci_init, one each"
    )]
    pub fn new(
        regs: Mmio<XhciRegs>,
        size: usize,
        xname: &[u8; 16],
        flags: i32,
        vendor: &[u8; 16],
        id_vendor: i32,
        dmat: &'static dyn DmaTag,
        sdevs_flags: i32,
    ) -> Option<Self> {
        let sdevs = MArray::new(
            crate::dev::usb::usbdivar::M_USBHC,
            sdevs_flags,
            // Row 131: slot ids run from 1 to `USB_MAX_DEVICES`, the C's
            // `sc_sdevs[USB_MAX_DEVICES]` one short.
            sysdefs::dev::usb::usb::USB_MAX_DEVICES + 1,
            |_| XhciSoftDev::new(),
        )?;
        let mut sc = Self {
            regs,
            size,
            xname: *xname,
            oper_off: 0,
            runt_off: 0,
            door_off: 0,
            version: 0,
            pagesize: 4096,
            ctxsize: 32,
            noport: 0,
            noslot: AtomicI32::new(0),
            ac64: false,
            dead: AtomicBool::new(false),
            saved_state: AtomicBool::new(false),
            flags,
            vendor: *vendor,
            id_vendor,
            dmat,
            bus: OnceStatic::new(),
            cmd_lock: RawRwlock::new("xhcicmd"),
            st: Mutexed::new(
                crate::dev::usb::usbdi::IPL_SOFTUSB,
                XhciState {
                    hw: None,
                    sdevs,
                    cmd_trb: None,
                    result_trb: XhciTrb::default(),
                    intrxfer: None,
                    conf: 0,
                },
            ),
            cmd_wchan: 0,
        };
        sc.oper_off = usize::from(sc.xread1(XHCI_CAPLENGTH));
        sc.door_off = sc.xread4(XHCI_DBOFF) as usize;
        sc.runt_off = sc.xread4(XHCI_RTSOFF) as usize;
        sc.version = sc.xread2(XHCI_HCIVERSION);
        let hcc = sc.xread4(XHCI_HCCPARAMS);
        sc.ctxsize = if xhci_hcc_csz(hcc) != 0 { 64 } else { 32 };
        sc.ac64 = xhci_hcc_ac64(hcc) != 0;
        let hcs1 = sc.xread4(XHCI_HCSPARAMS1);
        sc.noport = xhci_hcs1_n_ports(hcs1) as i32;
        *sc.noslot.get_mut() = xhci_hcs1_devslot_max(hcs1) as i32;
        Some(sc)
    }

    /// `DEVNAME(sc)`.
    pub fn xname(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("xhci")
    }

    /// The bus (`&sc->sc_bus`); `None` before `xhci_init` made it.
    pub fn bus(&self) -> Option<&BusRef> {
        self.bus.get()
    }

    /// The wait channel of the synchronous command (`&sc->sc_cmd_trb`).
    pub fn cmd_wchan(&self) -> *const u8 {
        &raw const self.cmd_wchan
    }

    /// The register access everything below goes through: a read.
    fn rd<T: MmioWord>(&self, off: usize) -> T {
        self.regs.read_at(off)
    }

    /// The register access everything below goes through: a write.
    fn wr<T: MmioWord>(&self, off: usize, v: T) {
        self.regs.write_at(off, v);
    }

    /// `xhci_read_1`: a byte of the 32-bit register that holds it.
    pub fn xread1(&self, off: usize) -> u8 {
        let reg: u32 = self.rd(off & !3);
        ((reg >> ((off & 3) * 8)) & 0xff) as u8
    }

    /// `xhci_read_2`: a half-word of the 32-bit register that holds it.
    pub fn xread2(&self, off: usize) -> u16 {
        let reg: u32 = self.rd(off & !2);
        ((reg >> ((off & 2) * 8)) & 0xffff) as u16
    }

    /// `XREAD4`.
    pub fn xread4(&self, off: usize) -> u32 {
        self.rd(off)
    }

    /// `XWRITE1`.
    pub fn xwrite1(&self, off: usize, v: u8) {
        self.wr(off, v);
    }

    /// `XWRITE2`.
    pub fn xwrite2(&self, off: usize, v: u16) {
        self.wr(off, v);
    }

    /// `XWRITE4`.
    pub fn xwrite4(&self, off: usize, v: u32) {
        self.wr(off, v);
    }

    /// `XOREAD4`.
    pub fn xoread4(&self, off: usize) -> u32 {
        self.rd(self.oper_off + off)
    }

    /// `XOWRITE4`.
    pub fn xowrite4(&self, off: usize, v: u32) {
        self.wr(self.oper_off + off, v);
    }

    /// `XRREAD4`.
    pub fn xrread4(&self, off: usize) -> u32 {
        self.rd(self.runt_off + off)
    }

    /// `XRWRITE4`.
    pub fn xrwrite4(&self, off: usize, v: u32) {
        self.wr(self.runt_off + off, v);
    }

    /// `XDREAD4`.
    pub fn xdread4(&self, off: usize) -> u32 {
        self.rd(self.door_off + off)
    }

    /// `XDWRITE4`.
    pub fn xdwrite4(&self, off: usize, v: u32) {
        self.wr(self.door_off + off, v);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_td_queue_keeps_ring_order_and_removes_anywhere() {
        let mut q = TdQueue::new();
        assert!(q.is_empty());
        for last in [3, 7, 9, 12] {
            q.push(last);
        }
        assert_eq!(q.len(), 4);
        assert_eq!(q.get(0), Some(3));
        q.remove(0);
        assert_eq!(q.get(0), Some(7));
        q.remove(1);
        assert_eq!((q.get(0), q.get(1), q.get(2)), (Some(7), Some(12), None));
        // Wrapping around the queue's own array.
        let mut w = TdQueue::new();
        for i in 0..XHCI_MAX_XFER {
            w.push(i);
        }
        for _ in 0..XHCI_MAX_XFER - 2 {
            w.pop_front();
        }
        w.push(1);
        w.push(2);
        assert_eq!(w.len(), 4);
        assert_eq!(
            (w.get(0), w.get(1), w.get(2), w.get(3)),
            (Some(254), Some(255), Some(1), Some(2))
        );
        w.remove(1);
        assert_eq!((w.get(1), w.get(2), w.len()), (Some(1), Some(2), 3));
        w.clear();
        assert!(w.is_empty());
    }

    #[test]
    fn a_free_trb_names_no_td() {
        let t = TrbSlot::new();
        assert!(t.xfer.is_none());
        assert_eq!(t.last, NO_TD);
        assert_eq!(XhciRing::trboff(3), 48);
    }
}
/* </TESTS> */

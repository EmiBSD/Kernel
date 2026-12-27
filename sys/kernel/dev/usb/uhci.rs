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
//! uhci(4): the Universal Host Controller Interface (USB 1.x) driver, machine independent
//! (`dev/usb/uhci.c`). The bus front end (`kernel::dev::pci::uhci_pci`) maps the I/O
//! registers, establishes the interrupt, calls [`uhci_init`] and attaches usb(4).
//!
//! Upstream: sys/dev/usb/uhci.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/uhci.rs@e8249449d905
//!
//! The controller walks a frame list of 1024 links in DMA memory, one per 1 ms frame. The
//! driver points every entry at one of `UHCI_VFRAMELIST_COUNT` (128) inactive TDs, the
//! virtual frame list (`uhcivar.rs`): an isochronous pipe hangs one TD per virtual frame after
//! it, an interrupt pipe hangs a QH in every `ival`-th slot's interrupt list, and every slot
//! then leads to the shared control queues (low speed, then full speed), the bulk queue and a
//! last QH with an inactive TD after it. A transfer is a chain of TDs hung on its pipe's QH
//! (`qh_elink`). While a bulk QH is queued the last QH loops back to the full speed control
//! QH ("bandwidth reclamation", `uhci_add_loop`). The interrupt only says that something
//! finished: the soft interrupt scans every started transfer (`sc_intrhead`). The root hub is
//! emulated ([`uhci_root_ctrl_start`]) and its port changes are polled every 255 ms
//! ([`uhci_poll_hub`]), since UHCI has no port change interrupt.
//!
//! Everything runs under the kernel lock, the hard interrupt (`uhci_intr`, established at
//! `IPL_USB` without `IPL_MPSAFE`) included, as in C.
//!
//! ## Deviations
//! - `UHCI_DEBUG` is not in GENERIC: the `DPRINTF`s, the `uhci_dump_*` functions,
//!   `uhcinoloop` and `thesc` are absent, as in a kernel built without it. `UHCI_CTL_LOOP`
//!   is not defined in C either: control QHs do not loop.
//! - `DIAGNOSTIC`: `ux->isdone` and its "not done" and "is done!" lines are gone: the core
//!   refuses a second completion of a transfer itself (`busy_free`, "not on queue"). The
//!   `TD_IS_FREE` check of `uhci_free_std`, the start and done functions' request checks,
//!   `uhci_check_intr`'s and `uhci_device_isoc_start`'s checks and the resume without
//!   suspend line are under feature `diagnostic`. `uhci_find_prev_qh`'s end check prints its
//!   line and panics there (the C returns NULL to callers that dereference it); without
//!   `diagnostic` the walk panics at the end of the list, where the C follows a NULL `hlink`.
//! - `struct pool *uhcixfer`, `malloc`ed by the first `uhci_init`, is the static
//!   [`UHCIXFER`]; its "unable to allocate pool descriptor" path cannot happen.
//! - `uhci_alloc_std` and `uhci_alloc_sqh` allocate a new chunk of `UHCI_STD_CHUNK`
//!   (`UHCI_SQH_CHUNK`) descriptors when their free list is empty, at `splusb()`; here a
//!   caller makes sure of the descriptors it needs before it takes the state's lock
//!   ([`uhci_reserve`]), so the chunk's DMA memory is allocated with no lock held, as
//!   `usb_mem` does, and with `DmaBuf::alloc` straight from the bus's DMA memory, not through
//!   `usb_allocmem`'s list of blocks (the chunks are never given back in either).
//! - A chain for a transfer without a buffer (`length` 0) points its TD at bus address 0,
//!   where the C computes `DMAADDR` of the empty `usb_dma`.
//! - `uhci_device_intr_done` requeues with `uhci_alloc_std_chain`, which "cannot fail since
//!   we freed the chain above"; should it fail anyway the kernel panics, where the C would
//!   use the uninitialised `data` (LZ's).
//! - `UBARR`, the bus space barrier before a register read, is absent. Registers in
//!   device memory are read and written in program order by the CPU (xhci's). Behind I/O ports
//!   the C's barrier is an `mfence`, which an `in` or an `out` does not need: the CPU runs them in
//!   program order and only once the stores before them are done, and `hal`'s keep the compiler
//!   from moving such a store past them (`hal::arch::amd64::pio`).
//! - The interrupt list is a vector of pipes (see the Redesign); the soft interrupt examines
//!   them in the vector's order, not newest first, so two transfers that end in the same
//!   frame on two pipes may complete in the other order.
//! - The root hub's string descriptors are built in a local `usb_string_descriptor_t` and
//!   copied, as in `xhci.rs`.
//! - `uhci_device_isoc_enter` that finds no memory to remember a transfer's first frame
//!   prints "uhci_device_isoc_enter: no memory" and leaves it out of the schedule (the
//!   transfer ends by its timeout or its abort); the C keeps the frame in the transfer.
//! - `uhci_abort_xfer` and `uhci_device_intr_done` act on a transfer's TDs only when it is
//!   the one its pipe has started (OPENBSD_BUGS row 174): the C walks the
//!   `stdstart` a transfer kept from its previous use (a queued transfer aborted before its
//!   start), which may be TDs another transfer owns now, and `uhci_device_intr_done` frees
//!   them a second time.
//! - `uhci_device_ctrl_close` gives the pipe's QH, its setup and status TDs and its request
//!   buffer back (row 175); the C's close is empty and leaks them at every close of a
//!   control pipe.
//! - A chain for a transfer with data but no DMA buffer is refused (`USBD_INVAL`) instead of
//!   pointing the controller at bus address 0; the C cannot meet the case (`usbd_transfer`
//!   gives every transfer with data its buffer) and would dereference a NULL block there.
//! - U120 (`OPENBSD_BUGS` row 125, xhci's `done` keeping its in-flight record after
//!   the core's polled timeout) does not arise here: uhci keeps no record of a transfer
//!   outside its pipe's interrupt-list entry, and every `done` of the C's uhci already takes
//!   the started transfer off that list (the interrupt pipe's puts a repeating one back),
//!   the polled timeout's call included; this driver's do the same.
//!
//! ## Redesign
//! - LZ's driver was a port of the C over raw descriptors: soft TDs and QHs reached as
//!   `&'static` from a chunk's raw memory, the softc `#[repr(C)]` with the bus first and cast
//!   from it, its members `Cell`s, the transfers' tail reached by a cast of the core's
//!   transfer, the frame list written through a raw pointer, the method tables statics of
//!   function pointers (`unsafe` in `uhcivar`'s accessors and the softc's `Softc` impl). Here
//!   the driver is the controller's core [`Uhci`] (`uhcivar`) with its state in one
//!   `Mutexed` at `IPL_SOFTUSB` (the C's `splusb()` sections): the descriptors as records
//!   named by index, each owning its chunk of DMA memory, the schedule, the open pipes'
//!   state and the interrupt list. The bus's methods are [`UhciBus`] (`UsbBus`), a pipe's
//!   methods [`UhciPipe`] (`UsbPipe`) holding its table ([`PipeKind`]) and its slot in the
//!   state's pipe table.
//! - `struct uhci_xfer`'s tail is the pipe's in-flight record (`uhcivar::UhciXferSt`): the
//!   core starts one transfer of a pipe at a time, so the record holds the started transfer
//!   and its chain; an isochronous pipe remembers the first frame of every transfer it entered
//!   (`UhciIso::entered`). The interrupt list (`sc_intrhead`, a `LIST` through the
//!   transfers) is a vector of the pipes with a transfer started, each pipe knowing its
//!   index: O(1) insertion and removal as the C's, its capacity reserved when a pipe opens.
//! - The soft interrupt (`uhci_softintr`) gathers up to [`BATCH`] finished transfers under
//!   the lock, computing each one's status and length there (`uhci_idone`), and completes
//!   them with the lock let go (the completion calls the pipe's `done`, which takes it
//!   again); a full batch restarts the walk, as the C restarts no walk but needs none, its
//!   `done` running inside it. Nothing above `IPL_SOFTUSB` completes a transfer: the hard
//!   interrupt reads and writes registers and the bus's atomics only.
//! - The root hub poll's timeout holds a counted handle of the core, set once by
//!   `uhci_init`; a transfer's timeout and abort task hold the transfer, as xhci's.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::any::Any;
use core::pin::Pin;
use core::sync::atomic::Ordering;

use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc};
use hal::mem::pool::{AnyArc, PoolArc, TypedPool};
use hal::sync::sleep::wakeup;
use sysdefs::base::param::PZERO;
use sysdefs::dev::usb::usb::{
    UC_BUS_POWERED, UC_SELF_POWERED, UDCLASS_HUB, UDESC_CONFIG, UDESC_DEVICE, UDESC_ENDPOINT,
    UDESC_HUB, UDESC_INTERFACE, UDESC_STRING, UDPROTO_FSHUB, UDS_SELF_POWERED, UDSUBCLASS_HUB,
    UE_BULK, UE_CONTROL, UE_DIR_IN, UE_INTERRUPT, UE_ISOCHRONOUS, UHD_OC_INDIVIDUAL,
    UHD_PWR_NO_SWITCH, UHF_C_PORT_CONNECTION, UHF_C_PORT_ENABLE, UHF_C_PORT_OVER_CURRENT,
    UHF_C_PORT_RESET, UHF_PORT_DISOWN_TO_1_1, UHF_PORT_ENABLE, UHF_PORT_POWER, UHF_PORT_RESET,
    UHF_PORT_SUSPEND, UICLASS_HUB, UIPROTO_FSHUB, UISUBCLASS_HUB, UPS_C_CONNECT_STATUS,
    UPS_C_OVERCURRENT_INDICATOR, UPS_C_PORT_ENABLED, UPS_C_PORT_RESET, UPS_CURRENT_CONNECT_STATUS,
    UPS_LOW_SPEED, UPS_OVERCURRENT_INDICATOR, UPS_PORT_ENABLED, UPS_PORT_POWER, UPS_SUSPEND,
    UR_CLEAR_FEATURE, UR_GET_BUS_STATE, UR_GET_CONFIG, UR_GET_DESCRIPTOR, UR_GET_INTERFACE,
    UR_GET_STATUS, UR_SET_ADDRESS, UR_SET_CONFIG, UR_SET_DESCRIPTOR, UR_SET_FEATURE,
    UR_SET_INTERFACE, UR_SYNCH_FRAME, USB_BUS_RESET_DELAY, USB_CONFIG_DESCRIPTOR_SIZE,
    USB_CONTROL_ENDPOINT, USB_DEVICE_DESCRIPTOR_SIZE, USB_ENDPOINT_DESCRIPTOR_SIZE,
    USB_HUB_DESCRIPTOR_SIZE, USB_INTERFACE_DESCRIPTOR_SIZE, USB_MAX_DEVICES, USB_PORT_RESET_DELAY,
    USB_PORT_ROOT_RESET_DELAY, USB_RESUME_DELAY, USB_RESUME_RECOVERY, USB_RESUME_WAIT,
    USB_SPEED_LOW, USBD_SHORT_XFER_OK, UT_READ_CLASS_DEVICE, UT_READ_CLASS_OTHER, UT_READ_DEVICE,
    UT_READ_ENDPOINT, UT_READ_INTERFACE, UT_WRITE_CLASS_DEVICE, UT_WRITE_CLASS_OTHER,
    UT_WRITE_DEVICE, UT_WRITE_ENDPOINT, UT_WRITE_INTERFACE, UsbStringDescriptor, ue_get_xfertype,
    ugetw,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_detach_children};
use crate::dev::device::{DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, DevRef};
use crate::dev::usb::uhcireg::{
    UHCI_CMD, UHCI_CMD_EGSM, UHCI_CMD_FGR, UHCI_CMD_GRESET, UHCI_CMD_HCRESET, UHCI_CMD_MAXP,
    UHCI_CMD_RS, UHCI_FLBASEADDR, UHCI_FRAMELIST_ALIGN, UHCI_FRAMELIST_COUNT, UHCI_FRNUM,
    UHCI_INTR, UHCI_INTR_IOCE, UHCI_INTR_RIE, UHCI_INTR_SPIE, UHCI_INTR_TOCRCIE, UHCI_PORTSC_CCS,
    UHCI_PORTSC_CSC, UHCI_PORTSC_LS, UHCI_PORTSC_LS_SHIFT, UHCI_PORTSC_LSDA, UHCI_PORTSC_OCI,
    UHCI_PORTSC_OCIC, UHCI_PORTSC_PE, UHCI_PORTSC_POEDC, UHCI_PORTSC_PR, UHCI_PORTSC_SUSP,
    UHCI_PORTSC1, UHCI_PORTSC2, UHCI_PTR_QH, UHCI_PTR_T, UHCI_PTR_TD, UHCI_PTR_VF, UHCI_QH_ALIGN,
    UHCI_QH_ELINK, UHCI_QH_HLINK, UHCI_QH_REMOVE_DELAY, UHCI_SOF, UHCI_STS, UHCI_STS_ALLINTRS,
    UHCI_STS_HCH, UHCI_STS_HCPE, UHCI_STS_HSE, UHCI_STS_RD, UHCI_STS_USBEI, UHCI_STS_USBINT,
    UHCI_TD_ACTIVE, UHCI_TD_ALIGN, UHCI_TD_BUFFER, UHCI_TD_CRCTO, UHCI_TD_ERROR, UHCI_TD_IOC,
    UHCI_TD_IOS, UHCI_TD_LINK, UHCI_TD_LS, UHCI_TD_MAXLEN_MASK, UHCI_TD_NAK, UHCI_TD_PID_SETUP,
    UHCI_TD_SPD, UHCI_TD_STALLED, UHCI_TD_STATUS, UHCI_TD_TOKEN, uhci_td_get_actlen,
    uhci_td_get_dt, uhci_td_get_maxlen, uhci_td_get_pid, uhci_td_in, uhci_td_out,
    uhci_td_set_errcnt, uhci_td_set_maxlen, uhci_td_setup, uhci_td_zero_actlen, urwmask,
};
use crate::dev::usb::uhcivar::{
    Descs, QhId, TdId, UHCI_SQH_CHUNK, UHCI_SQH_SIZE, UHCI_STD_CHUNK, UHCI_STD_SIZE,
    UHCI_VFRAMELIST_COUNT, Uhci, UhciIso, UhciPipeSt, UhciPipeU, UhciSched, UhciSoftQh, UhciSoftTd,
    UhciSoftTdQh, UhciState, UhciVframe, UhciXferSt,
};
use crate::dev::usb::usb::{usb_add_task, usb_rem_task, usb_schedsoftintr};
use crate::dev::usb::usb_mem::{UsbDma, usb_allocmem, usb_syncmem};
use crate::dev::usb::usb_subr::{usb_delay_ms, usbd_set_address};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USB_TASK_TYPE_ABORT, USBD_CANCELLED, USBD_FORCE_SHORT_XFER, USBD_IN_PROGRESS,
    USBD_INVAL, USBD_IOERROR, USBD_NOMEM, USBD_NORMAL_COMPLETION, USBD_NOT_STARTED, USBD_STALLED,
    USBD_TIMEOUT, UsbdStatus, splhardusb, splusb, usb_init_task, usb_insert_transfer,
    usb_transfer_complete, usbd_pipe_first, usbd_str,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, M_USBHC, PipeRef, USB_DMA_COHERENT, UsbBus, UsbPipe, UsbdBus, UsbdXfer, XferRef,
    usbd_xfer_isread, usbd_xfer_pool_get,
};
use crate::time::clock::delay;
use crate::time::timeout::KCLOCK_NONE;

/// `UHCI_RESET_TIMEOUT`: the milliseconds a reset may take.
const UHCI_RESET_TIMEOUT: u32 = 100;

/// `UHCI_INTR_ENDPT`: the root hub's interrupt endpoint.
const UHCI_INTR_ENDPT: u8 = 1;

/// `TD_IS_FREE`: the token `DIAGNOSTIC` writes into a free TD.
#[cfg(feature = "diagnostic")]
const TD_IS_FREE: u32 = 0x1234_5678;

/// The slot of a root hub pipe, which keeps no state.
const NO_SLOT: u32 = u32::MAX;

/// The completions the soft interrupt gathers under its lock before it lets the lock go to
/// run them.
pub const BATCH: usize = 8;

/// `MOD(i)`: a virtual frame index.
const fn vframe_mod(i: usize) -> usize {
    i & (UHCI_VFRAMELIST_COUNT - 1)
}

/// Which of the C's six method tables a pipe has (`uhci_root_ctrl_methods`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeKind {
    /// `uhci_root_ctrl_methods`.
    RootCtrl,
    /// `uhci_root_intr_methods`.
    RootIntr,
    /// `uhci_device_ctrl_methods`.
    Ctrl,
    /// `uhci_device_intr_methods`.
    Intr,
    /// `uhci_device_bulk_methods`.
    Bulk,
    /// `uhci_device_isoc_methods`.
    Isoc,
}

/// `struct uhci_pipe`'s identity and methods: the controller, the table and the pipe's slot
/// in the state's pipe table (`uhcivar::UhciPipeSt` holds the rest).
pub struct UhciPipe {
    /// The controller.
    sc: &'static Uhci,
    /// The method table.
    pub kind: PipeKind,
    /// The slot of the pipe's state ([`NO_SLOT`] for the root hub's pipes).
    pub id: u32,
}

/// `uhci_bus_methods`: the bus's methods, holding the controller.
pub struct UhciBus(pub &'static Uhci);

/// The root hub poll's argument (`sc`).
struct UhciRootArg(&'static Uhci);

/// What a transfer's chain of TDs is made of, worked out before the state's lock is taken
/// (`uhci_alloc_std_chain`'s first half).
struct Chain {
    /// `ntd`: the TDs.
    ntd: usize,
    /// `len`.
    len: u32,
    /// `mps`: the endpoint's maximum packet size.
    mps: u32,
    /// `flags`, with `USBD_FORCE_SHORT_XFER` for a zero length.
    flags: u16,
    /// `rd`.
    rd: bool,
    /// `addr`: the device's address.
    addr: u32,
    /// `endpt`: the endpoint's address.
    endpt: u32,
    /// The device is low speed (`UHCI_TD_LS`).
    ls: bool,
    /// `DMAADDR(dma, 0)`: the buffer's bus address, 0 without one.
    base: u32,
}

/// `uhcixfer`: every UHCI controller's transfers (`pool_init(.., "uhcixfer", ..)`).
pub static UHCIXFER: TypedPool<UsbdXfer> = TypedPool::new();

/// The pipe methods of `p` when they are this driver's (`(struct uhci_pipe *)pipe`).
fn uhci_pipe_of(p: &PipeRef) -> Option<&UhciPipe> {
    let ops: &dyn Any = p.ops();
    ops.downcast_ref::<UhciPipe>()
}

/// The schedule `uhci_init` made; `panic(9)` before it (no pipe opens before it).
fn sched(s: &mut Option<UhciSched>) -> &mut UhciSched {
    match s.as_mut() {
        Some(s) => s,
        None => kpanic(format_args!("uhci: no schedule")),
    }
}

/// The open pipe `id`'s state and the descriptors, borrowed together.
fn pipe_and_descs(st: &mut UhciState, id: u32) -> (&mut UhciPipeSt, &mut Descs) {
    let UhciState { d, pipes, .. } = st;
    match pipes.get_mut(id as usize).and_then(Option::as_mut) {
        Some(ps) => (ps, d),
        None => kpanic(format_args!("uhci: pipe {id} not open")),
    }
}

/// `uhci_find_prev_qh(pqh, sqh)`: the QH whose `hlink` is `sqh`, walking from `pqh`.
fn uhci_find_prev_qh(d: &Descs, mut pqh: QhId, sqh: QhId) -> QhId {
    loop {
        let q = d.qh_ref(pqh);
        if q.hlink == Some(sqh) {
            return pqh;
        }
        #[cfg(feature = "diagnostic")]
        if q.get(UHCI_QH_HLINK) & UHCI_PTR_T != 0 {
            printf(format_args!("uhci_find_prev_qh: QH not found\n"));
            kpanic(format_args!("uhci_find_prev_qh: QH not found"));
        }
        match q.hlink {
            Some(n) => pqh = n,
            None => kpanic(format_args!("uhci_find_prev_qh: end of the QH list")),
        }
    }
}

/// `usb_delay_ms(&sc->sc_bus, ms)`; before the bus exists the busy wait the bus would take
/// while cold.
fn uhci_delay_ms(sc: &Uhci, ms: u32) {
    match sc.bus() {
        Some(bus) => usb_delay_ms(bus, ms),
        None => delay(ms.saturating_add(1).saturating_mul(1000)),
    }
}

/// `uhci_globalreset(sc)`.
pub fn uhci_globalreset(sc: &Uhci) {
    sc.uhcicmd(UHCI_CMD_GRESET); // global reset
    uhci_delay_ms(sc, USB_BUS_RESET_DELAY); // wait a little
    sc.uhcicmd(0); // do nothing
}

/// `uhci_init(sc)`: the bus made (with the front end's `usbrev`), the controller reset, the
/// frame list and the schedule's dummy descriptors built, interrupts on and the controller
/// started; the C's errors.
pub fn uhci_init(sc: &'static Uhci, usbrev: i32) -> UsbdStatus {
    let Some(bus) = UsbdBus::alloc(Box::new(UhciBus(sc)), sc.dmat, false, usbrev) else {
        return USBD_NOMEM;
    };
    if sc.bus.set(bus).is_err() {
        return USBD_INVAL;
    }
    let Some(bus) = sc.bus() else {
        return USBD_INVAL;
    };

    // Save SOF over HC reset.
    let sof = sc.uread1(UHCI_SOF);
    sc.st.lock().saved_sof = sof;

    sc.uwrite2(UHCI_INTR, 0); // disable interrupts
    uhci_globalreset(sc); // reset the controller
    uhci_reset(sc);

    // The first controller makes the pool; a later one finds it made.
    let _ = UHCIXFER.init_recorded(IPL_SOFTUSB, 0, "uhcixfer");

    // Restore saved SOF.
    sc.uwrite1(UHCI_SOF, sof);

    // Allocate and initialize real frame array.
    let mut frames = match usb_allocmem(
        bus,
        UHCI_FRAMELIST_COUNT * size_of::<u32>(),
        UHCI_FRAMELIST_ALIGN,
        USB_DMA_COHERENT,
    ) {
        Ok(f) => f,
        Err(e) => return e,
    };
    sc.uwrite2(UHCI_FRNUM, 0); // set frame number to 0
    sc.uwrite4(UHCI_FLBASEADDR, frames.dmaaddr(0) as u32); // set frame list

    // The TD hanging from the last QH and one per virtual frame; the four dummy QHs and one
    // per virtual frame.
    if uhci_reserve(sc, 1 + UHCI_VFRAMELIST_COUNT, 4 + UHCI_VFRAMELIST_COUNT).is_err() {
        return USBD_NOMEM;
    }
    let mut vframes = Vec::new();
    if vframes.try_reserve(UHCI_VFRAMELIST_COUNT).is_err() {
        return USBD_NOMEM;
    }

    {
        let mut st = sc.st.lock();
        let d = &mut st.d;

        // Allocate a TD, inactive, that hangs from the last QH. This is to avoid a bug in
        // the PIIX that makes it run berserk otherwise.
        let Some(std) = uhci_alloc_std(d) else {
            return USBD_NOMEM;
        };
        {
            let t = d.td(std);
            t.link = None;
            t.set(UHCI_TD_LINK, UHCI_PTR_T);
            t.set(UHCI_TD_STATUS, 0); // inactive
            t.set(UHCI_TD_TOKEN, 0);
            t.set(UHCI_TD_BUFFER, 0);
        }
        let std_phys = d.td_ref(std).physaddr;

        // Allocate the dummy QH marking the end and used for looping the QHs.
        let Some(lsqh) = uhci_alloc_sqh(d) else {
            return USBD_NOMEM;
        };
        {
            let q = d.qh(lsqh);
            q.hlink = None;
            q.set(UHCI_QH_HLINK, UHCI_PTR_T); // end of QH chain
            q.elink = Some(std);
            q.set(UHCI_QH_ELINK, std_phys | UHCI_PTR_TD);
        }

        // The dummy QHs where bulk, high speed control and control traffic are queued, each
        // leading to the one before.
        let mut next = lsqh;
        let mut dummies = [lsqh; 3];
        for slot in &mut dummies {
            let Some(sqh) = uhci_alloc_sqh(d) else {
                return USBD_NOMEM;
            };
            let next_phys = d.qh_ref(next).physaddr;
            let q = d.qh(sqh);
            q.hlink = Some(next);
            q.set(UHCI_QH_HLINK, next_phys | UHCI_PTR_QH);
            q.elink = None;
            q.set(UHCI_QH_ELINK, UHCI_PTR_T);
            *slot = sqh;
            next = sqh;
        }
        let [bsqh, chsqh, clsqh] = dummies;
        let clsqh_phys = d.qh_ref(clsqh).physaddr;

        // Make all (virtual) frame list pointers point to the interrupt queue heads and the
        // interrupt queue heads at the control queue head and point the physical frame list
        // to the virtual.
        for i in 0..UHCI_VFRAMELIST_COUNT {
            let (Some(std), Some(sqh)) = (uhci_alloc_std(d), uhci_alloc_sqh(d)) else {
                return USBD_NOMEM;
            };
            let sqh_phys = d.qh_ref(sqh).physaddr;
            {
                let t = d.td(std);
                t.link = Some(UhciSoftTdQh::Sqh(sqh));
                t.set(UHCI_TD_LINK, sqh_phys | UHCI_PTR_QH);
                t.set(UHCI_TD_STATUS, UHCI_TD_IOS); // iso, inactive
                t.set(UHCI_TD_TOKEN, 0);
                t.set(UHCI_TD_BUFFER, 0);
            }
            {
                let q = d.qh(sqh);
                q.hlink = Some(clsqh);
                q.set(UHCI_QH_HLINK, clsqh_phys | UHCI_PTR_QH);
                q.elink = None;
                q.set(UHCI_QH_ELINK, UHCI_PTR_T);
            }
            vframes.push(UhciVframe {
                htd: std,
                etd: std,
                hqh: sqh,
                eqh: sqh,
                bandwidth: 0,
            });
            let std_phys = d.td_ref(std).physaddr;
            for j in (i..UHCI_FRAMELIST_COUNT).step_by(UHCI_VFRAMELIST_COUNT) {
                frames.write::<u32>(j * size_of::<u32>(), std_phys.to_le());
            }
        }
        usb_syncmem(
            &frames,
            0,
            UHCI_FRAMELIST_COUNT * size_of::<u32>(),
            DmaSync::PREWRITE,
        );

        st.s = Some(UhciSched {
            frames,
            vframes,
            lctl_start: clsqh,
            lctl_end: clsqh,
            hctl_start: chsqh,
            hctl_end: chsqh,
            bulk_start: bsqh,
            bulk_end: bsqh,
            last_qh: lsqh,
        });
        st.intrhead.clear();
    }

    let Some(arg) = MArc::new(M_USBHC, M_WAITOK, UhciRootArg(sc)) else {
        return USBD_NOMEM;
    };
    sc.root_intr
        .set_shared(uhci_poll_hub, MArc::erase(arg), KCLOCK_NONE, 0);

    sc.suspend.store(DVACT_RESUME, Ordering::Relaxed);

    sc.uhcicmd(UHCI_CMD_MAXP); // Assume 64 byte packets at frame end

    sc.uwrite2(
        UHCI_INTR,
        UHCI_INTR_TOCRCIE | UHCI_INTR_RIE | UHCI_INTR_IOCE | UHCI_INTR_SPIE,
    ); // enable interrupts

    uhci_run(sc, true) // and here we go...
}

/// `uhci_activate(self, act)`.
pub fn uhci_activate(sc: &Uhci, dev: &DevRef, act: i32) -> Result<(), sysdefs::base::errno::Errno> {
    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);
            polling(sc, 1);
            let _ = uhci_run(sc, false); // stop the controller

            // save some state if BIOS doesn't
            let frnum = sc.uread2(UHCI_FRNUM);
            sc.st.lock().saved_frnum = frnum;

            sc.uwrite2(UHCI_INTR, 0); // disable intrs

            let cmd = sc.uread2(UHCI_CMD);
            sc.uhcicmd(cmd | UHCI_CMD_EGSM); // enter global suspend
            uhci_delay_ms(sc, USB_RESUME_WAIT);
            sc.suspend.store(act, Ordering::Relaxed);
            polling(sc, -1);
            rv
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            let _ = uhci_run(sc, false); // stop the controller
            rv
        }
        DVACT_RESUME => {
            #[cfg(feature = "diagnostic")]
            if sc.suspend.load(Ordering::Relaxed) == DVACT_RESUME {
                printf(format_args!(
                    "uhci_powerhook: weird, resume without suspend.\n"
                ));
            }
            polling(sc, 1);
            sc.suspend.store(act, Ordering::Relaxed);
            let cmd = sc.uread2(UHCI_CMD);
            if cmd & UHCI_CMD_RS != 0 {
                let _ = uhci_run(sc, false); // in case BIOS has started it
            }

            // restore saved state
            let (flbase, frnum, sof) = {
                let mut st = sc.st.lock();
                let fl = st.s.as_mut().map_or(0, |s| s.frames.dmaaddr(0));
                (fl, st.saved_frnum, st.saved_sof)
            };
            sc.uwrite4(UHCI_FLBASEADDR, flbase as u32);
            sc.uwrite2(UHCI_FRNUM, frnum);
            sc.uwrite1(UHCI_SOF, sof);

            sc.uhcicmd(cmd | UHCI_CMD_FGR); // force global resume
            uhci_delay_ms(sc, USB_RESUME_DELAY);
            sc.uhcicmd(cmd & !UHCI_CMD_EGSM); // back to normal
            sc.uhcicmd(UHCI_CMD_MAXP);
            sc.uwrite2(
                UHCI_INTR,
                UHCI_INTR_TOCRCIE | UHCI_INTR_RIE | UHCI_INTR_IOCE | UHCI_INTR_SPIE,
            ); // re-enable intrs
            let _ = uhci_run(sc, true); // and start traffic again
            uhci_delay_ms(sc, USB_RESUME_RECOVERY);
            polling(sc, -1);
            config_activate_children(dev, act)
        }
        _ => config_activate_children(dev, act),
    }
}

/// `sc->sc_bus.use_polling += d`.
fn polling(sc: &Uhci, d: i32) {
    if let Some(bus) = sc.bus() {
        bus.use_polling.set(bus.use_polling.get() + d);
    }
}

/// `uhci_detach(self, flags)`: the children detached. Each of their pipes was closed and its
/// transfers aborted (`uhci_abort_xfer` takes a transfer's abort task off its queue), so
/// nothing of the controller is left to wait for, and no root interrupt transfer.
pub fn uhci_detach(sc: &Uhci, dev: &DevRef, flags: i32) -> Result<(), sysdefs::base::errno::Errno> {
    config_detach_children(dev, flags)?;

    kassert!(sc.st.lock().intrxfer.is_none());

    // XXX free other data structures XXX
    Ok(())
}

/// `uhci_poll_hub(addr)`: the root ports' change bits read into the root hub's interrupt
/// transfer, which completes when one is set; otherwise the poll comes again in 255 ms.
fn uhci_poll_hub(arg: &AnyArc) {
    let Some(UhciRootArg(sc)) = arg.downcast_ref::<UhciRootArg>() else {
        return;
    };
    let sc: &'static Uhci = sc;
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }

    let Some(xfer) = sc.st.lock().intrxfer.clone() else {
        return;
    };

    let mut p = 0u8;
    if sc.uread2(UHCI_PORTSC1) & (UHCI_PORTSC_CSC | UHCI_PORTSC_OCIC) != 0 {
        p |= 1 << 1;
    }
    if sc.uread2(UHCI_PORTSC2) & (UHCI_PORTSC_CSC | UHCI_PORTSC_OCIC) != 0 {
        p |= 1 << 2;
    }
    {
        let mut og = xfer.owned.lock();
        if let Some(d) = og.dmabuf.as_mut() {
            d.copy_in(0, &[p]);
        }
    }
    if p == 0 {
        // No change, try again in a while
        Pin::static_ref(&sc.root_intr).add_msec(255);
        return;
    }

    xfer.actlen.set(xfer.length.get());
    xfer.status.set(USBD_NORMAL_COMPLETION);

    let s = splusb();
    bus.intr_context.set(bus.intr_context.get() + 1);
    usb_transfer_complete(&xfer);
    bus.intr_context.set(bus.intr_context.get() - 1);
    drop(s);
}

/// `uhci_add_loop(sc)`: let the last QH loop back to the high speed control transfer QH.
/// This is what intel calls "bandwidth reclamation" and improves USB performance a lot for
/// some devices. If we are already looping, just count it.
fn uhci_add_loop(st: &mut UhciState) {
    st.loops += 1;
    if st.loops == 1 {
        let UhciState { d, s, .. } = st;
        let s = sched(s);
        // Note, we don't loop back the soft pointer.
        let phys = d.qh_ref(s.hctl_start).physaddr;
        d.qh(s.last_qh).set(UHCI_QH_HLINK, phys | UHCI_PTR_QH);
    }
}

/// `uhci_rem_loop(sc)`.
fn uhci_rem_loop(st: &mut UhciState) {
    st.loops -= 1;
    if st.loops == 0 {
        let UhciState { d, s, .. } = st;
        let s = sched(s);
        d.qh(s.last_qh).set(UHCI_QH_HLINK, UHCI_PTR_T);
    }
}

/// `sqh` linked after `eqh`, in software and for the controller.
fn qh_link_after(d: &mut Descs, eqh: QhId, sqh: QhId) {
    let (ehlink, ehw) = {
        let e = d.qh_ref(eqh);
        (e.hlink, e.get(UHCI_QH_HLINK))
    };
    let sphys = {
        let q = d.qh(sqh);
        q.hlink = ehlink;
        q.set(UHCI_QH_HLINK, ehw);
        q.physaddr
    };
    let e = d.qh(eqh);
    e.hlink = Some(sqh);
    e.set(UHCI_QH_HLINK, sphys | UHCI_PTR_QH);
}

/// `sqh` unlinked from the list that starts at `start`: its element link terminated first
/// (it may still point at the last TD of a short transfer) and the controller given time to
/// stop looking at it; the QH before it, which now links past it.
fn qh_unlink(d: &mut Descs, start: QhId, sqh: QhId) -> QhId {
    // The T bit should be set in the elink of the QH so that the HC doesn't follow the
    // pointer. This condition may fail if the the transferred packet was short so that the
    // QH still points at the last used TD. In this case we set the T bit and wait a little
    // for the HC to stop looking at the TD.
    if d.qh_ref(sqh).get(UHCI_QH_ELINK) & UHCI_PTR_T == 0 {
        d.qh(sqh).set(UHCI_QH_ELINK, UHCI_PTR_T);
        delay(UHCI_QH_REMOVE_DELAY);
    }

    let pqh = uhci_find_prev_qh(d, start, sqh);
    let (hlink, hw) = {
        let q = d.qh_ref(sqh);
        (q.hlink, q.get(UHCI_QH_HLINK))
    };
    let p = d.qh(pqh);
    p.hlink = hlink;
    p.set(UHCI_QH_HLINK, hw);
    delay(UHCI_QH_REMOVE_DELAY);
    pqh
}

/// `uhci_add_hs_ctrl(sc, sqh)`: add high speed control QH, called at `splusb()`.
fn uhci_add_hs_ctrl(st: &mut UhciState, sqh: QhId) {
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    qh_link_after(d, s.hctl_end, sqh);
    s.hctl_end = sqh;
}

/// `uhci_remove_hs_ctrl(sc, sqh)`: remove high speed control QH, called at `splusb()`.
fn uhci_remove_hs_ctrl(st: &mut UhciState, sqh: QhId) {
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    let pqh = qh_unlink(d, s.hctl_start, sqh);
    if s.hctl_end == sqh {
        s.hctl_end = pqh;
    }
}

/// `uhci_add_ls_ctrl(sc, sqh)`: add low speed control QH, called at `splusb()`.
fn uhci_add_ls_ctrl(st: &mut UhciState, sqh: QhId) {
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    qh_link_after(d, s.lctl_end, sqh);
    s.lctl_end = sqh;
}

/// `uhci_remove_ls_ctrl(sc, sqh)`: remove low speed control QH, called at `splusb()`.
fn uhci_remove_ls_ctrl(st: &mut UhciState, sqh: QhId) {
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    let pqh = qh_unlink(d, s.lctl_start, sqh);
    if s.lctl_end == sqh {
        s.lctl_end = pqh;
    }
}

/// `uhci_add_bulk(sc, sqh)`: add bulk QH, called at `splusb()`.
fn uhci_add_bulk(st: &mut UhciState, sqh: QhId) {
    {
        let UhciState { d, s, .. } = &mut *st;
        let s = sched(s);
        qh_link_after(d, s.bulk_end, sqh);
        s.bulk_end = sqh;
    }
    uhci_add_loop(st);
}

/// `uhci_remove_bulk(sc, sqh)`: remove bulk QH, called at `splusb()`.
fn uhci_remove_bulk(st: &mut UhciState, sqh: QhId) {
    uhci_rem_loop(st);
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    let pqh = qh_unlink(d, s.bulk_start, sqh);
    if s.bulk_end == sqh {
        s.bulk_end = pqh;
    }
}

/// `uhci_intr(arg)`: the controller's interrupt, at `IPL_USB`; nothing while the bus is
/// dying or polled.
pub fn uhci_intr(sc: &Uhci) -> i32 {
    let Some(bus) = sc.bus() else {
        return 0;
    };
    if bus.dying.get() != 0 {
        return 0;
    }
    if bus.use_polling.get() != 0 {
        return 0;
    }
    uhci_intr1(sc)
}

/// `uhci_intr1(sc)`: the status read and acknowledged, the soft interrupt scheduled.
pub fn uhci_intr1(sc: &Uhci) -> i32 {
    let Some(bus) = sc.bus() else {
        return 0;
    };
    let status = sc.uread2(UHCI_STS);
    if status == 0xffff {
        bus.dying.set(1);
        return 0;
    }
    let status = status & UHCI_STS_ALLINTRS;
    if status == 0 {
        // The interrupt was not for us.
        return 0;
    }

    if sc.suspend.load(Ordering::Relaxed) != DVACT_RESUME {
        printf(format_args!(
            "{}: interrupt while not operating ignored\n",
            sc.xname()
        ));
        return 0;
    }

    let mut ack = 0;
    if status & UHCI_STS_USBINT != 0 {
        ack |= UHCI_STS_USBINT;
    }
    if status & UHCI_STS_USBEI != 0 {
        ack |= UHCI_STS_USBEI;
    }
    if status & UHCI_STS_RD != 0 {
        ack |= UHCI_STS_RD;
    }
    if status & UHCI_STS_HSE != 0 {
        ack |= UHCI_STS_HSE;
        printf(format_args!("{}: host system error\n", sc.xname()));
    }
    if status & UHCI_STS_HCPE != 0 {
        ack |= UHCI_STS_HCPE;
        printf(format_args!(
            "{}: host controller process error\n",
            sc.xname()
        ));
    }
    if status & UHCI_STS_HCH != 0 {
        // no acknowledge needed
        if bus.dying.get() == 0 {
            printf(format_args!("{}: host controller halted\n", sc.xname()));
        }
        bus.dying.set(1);
    }

    if ack == 0 {
        return 0; // nothing to acknowledge
    }
    sc.uwrite2(UHCI_STS, ack); // acknowledge the ints

    bus.no_intrs.set(bus.no_intrs.get().wrapping_add(1));
    usb_schedsoftintr(bus);

    1
}

/// `uhci_softintr(v)`: every started transfer examined (`uhci_check_intr`) and the
/// finished ones completed, then a waiting abort woken.
///
/// Interrupts on UHCI really suck. When the host controller interrupts because a transfer
/// is completed there is no way of knowing which transfer it was. You can scan down the TDs
/// and QHs of the previous frame to limit the search, but that assumes that the interrupt
/// was not delayed by more than 1 ms, which may not always be true (e.g. after debug output
/// on a slow console). We scan all interrupt descriptors to see if any have completed.
fn uhci_softintr(sc: &'static Uhci) {
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }

    bus.intr_context.set(bus.intr_context.get() + 1);

    let mut batch: [Option<XferRef>; BATCH] = [const { None }; BATCH];
    loop {
        let mut n = 0;
        let mut wake = false;
        {
            let mut st = sc.st.lock();
            let mut i = 0;
            while i < st.intrhead.len() && n < BATCH {
                let id = st.intrhead[i];
                if let Some(x) = uhci_check_intr(&mut st, id) {
                    batch[n] = Some(x);
                    n += 1;
                }
                i += 1;
            }
            if n < BATCH && st.softwake {
                st.softwake = false;
                wake = true;
            }
        }
        for x in batch.iter_mut().take(n) {
            if let Some(x) = x.take() {
                uhci_xfer_finish(&x);
            }
        }
        if wake {
            wakeup(sc.softwake_chan());
        }
        if n < BATCH {
            break;
        }
    }

    bus.intr_context.set(bus.intr_context.get() - 1);
}

/// Whether a chain whose last TD is still active is done all the same: walking from its
/// first TD (`td(i)` the status and token of each, `None` past the chain's end) up to the
/// last, an active TD means not done; a stalled one, or a short packet the transfer accepts
/// (`SPD` and less than its maximum), means done.
fn uhci_chain_done(mut td: impl FnMut() -> Option<(u32, u32)>) -> bool {
    while let Some((status, token)) = td() {
        // If there's an active TD the xfer isn't done.
        if status & UHCI_TD_ACTIVE != 0 {
            return false;
        }
        // Any kind of error makes the xfer done.
        if status & UHCI_TD_STALLED != 0 {
            return true;
        }
        // We want short packets, and it is short: it's done
        if status & UHCI_TD_SPD != 0 && uhci_td_get_actlen(status) < uhci_td_get_maxlen(token) {
            return true;
        }
    }
    false
}

/// `uhci_check_intr(sc, xfer)`: whether pipe `id`'s started transfer is done; when it is,
/// its status and length computed (`uhci_idone`) and the transfer returned for completion.
fn uhci_check_intr(st: &mut UhciState, id: u32) -> Option<XferRef> {
    let UhciState { d, pipes, .. } = st;
    let ps = pipes.get_mut(id as usize)?.as_mut()?;
    let xfer = ps.ux.xfer.as_ref()?;
    let status = xfer.status.get();
    if status == USBD_CANCELLED || status == USBD_TIMEOUT {
        return None;
    }

    let start = ps.ux.stdstart?;
    let Some(lstd) = ps.ux.stdend else {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("uhci_check_intr: std==0\n"));
        return None;
    };
    // If the last TD is still active we need to check whether there is an error somewhere
    // in the middle, or whether there was a short packet (SPD and not ACTIVE).
    if d.td_ref(lstd).get(UHCI_TD_STATUS) & UHCI_TD_ACTIVE != 0 {
        let mut std = Some(start);
        let done = uhci_chain_done(|| {
            let s = std.filter(|&s| s != lstd)?;
            let t = d.td_ref(s);
            std = t.link_std();
            Some((t.get(UHCI_TD_STATUS), t.get(UHCI_TD_TOKEN)))
        });
        if !done {
            return None;
        }
    }

    let xfer = xfer.clone();
    uhci_idone(d, ps, &xfer);
    Some(xfer)
}

/// What a non-isochronous chain's TDs say, walked from the first (`td(i)` the status and
/// token of each, `None` past the chain's end) until an active one: the actual length (the
/// SETUP stage's bytes left out), the status (`USBD_NORMAL_COMPLETION`, `USBD_STALLED` or
/// `USBD_IOERROR`), and the token of the first TD left over (the next toggle's source).
fn uhci_td_outcome(mut td: impl FnMut() -> Option<(u32, u32)>) -> (u32, UsbdStatus, Option<u32>) {
    let mut actlen = 0;
    let mut status = 0;
    let mut left = None;
    while let Some((nstatus, token)) = td() {
        if nstatus & UHCI_TD_ACTIVE != 0 {
            left = Some(token);
            break;
        }
        status = nstatus;
        if uhci_td_get_pid(token) != UHCI_TD_PID_SETUP {
            actlen += uhci_td_get_actlen(status);
        } else if status & (UHCI_TD_STALLED | UHCI_TD_NAK) != 0 {
            // UHCI will report CRCTO in addition to a STALL or NAK for a SETUP transaction.
            // See section 3.2.2, "TD CONTROL AND STATUS".
            status &= !UHCI_TD_CRCTO;
        }
    }
    let status = status & UHCI_TD_ERROR;
    let st = if status == 0 {
        USBD_NORMAL_COMPLETION
    } else if status == UHCI_TD_STALLED {
        USBD_STALLED
    } else {
        USBD_IOERROR // more info XXX
    };
    (actlen, st, left)
}

/// `usb_syncmem(&xfer->dmabuf, 0, len, ..)`: `post` after the controller's access, before
/// it otherwise, for the transfer's direction.
fn uhci_xfer_syncmem(xfer: &UsbdXfer, len: usize, post: bool) {
    let ops = match (usbd_xfer_isread(xfer), post) {
        (true, true) => DmaSync::POSTREAD,
        (false, true) => DmaSync::POSTWRITE,
        (true, false) => DmaSync::PREREAD,
        (false, false) => DmaSync::PREWRITE,
    };
    let og = xfer.owned.lock();
    if let Some(d) = og.dmabuf.as_ref() {
        usb_syncmem(d, 0, len, ops);
    }
}

/// `uhci_idone(xfer)`, called at `splusb()` with the state's lock: the finished transfer's
/// actual length and status from its TDs (each frame's length for an isochronous one), the
/// next toggle from a TD left over; the completion is the caller's, with the lock let go.
fn uhci_idone(d: &mut Descs, ps: &mut UhciPipeSt, xfer: &UsbdXfer) {
    let nframes = xfer.nframes.get() as usize;
    if nframes != 0 {
        // Isoc transfer, do things differently.
        let UhciPipeU::Iso(iso) = &mut ps.u else {
            kpanic(format_args!("uhci_idone: frames on a pipe not isochronous"));
        };
        let mut actlen = 0;
        let mut n = ps.ux.curframe;
        {
            let mut og = xfer.owned.lock();
            for i in 0..nframes {
                let std = iso.stds[n];
                n = vframe_mod(n + 1);
                let len = uhci_td_get_actlen(d.td_ref(std).get(UHCI_TD_STATUS));
                if let Some(fr) = og.frlengths.as_mut()
                    && let Some(f) = fr.get_mut(i)
                {
                    *f = len as u16;
                }
                actlen += len;
            }
        }
        iso.inuse -= nframes as i32;
        uhci_xfer_syncmem(xfer, xfer.length.get() as usize, true);
        xfer.actlen.set(actlen);
        xfer.status.set(USBD_NORMAL_COMPLETION);
        return;
    }

    // The transfer is done, compute actual length and status.
    let mut std = ps.ux.stdstart;
    let (actlen, status, left) = uhci_td_outcome(|| {
        let t = d.td_ref(std?);
        std = t.link_std();
        Some((t.get(UHCI_TD_STATUS), t.get(UHCI_TD_TOKEN)))
    });
    // If there are left over TDs we need to update the toggle.
    if let Some(token) = left {
        ps.nexttoggle = uhci_td_get_dt(token);
    }

    xfer.actlen.set(actlen);
    if status == USBD_NORMAL_COMPLETION && actlen != 0 {
        uhci_xfer_syncmem(xfer, actlen as usize, true);
    }
    xfer.status.set(status);
}

/// The rest of `uhci_check_intr` once the lock is let go: the timeout and the abort task
/// taken off, the transfer completed.
fn uhci_xfer_finish(xfer: &XferRef) {
    xfer.timeout_handle.del();
    usb_rem_task(&xfer.abort_task);
    usb_transfer_complete(xfer);
}

/// `uhci_timeout(addr)`: a transfer's timeout, from the softclock; its abort runs as an
/// abort task (directly when the bus is dying).
fn uhci_timeout(arg: &AnyArc) {
    let Some(xfer) = arg.downcast_ref::<UsbdXfer>() else {
        return;
    };
    if xfer.device().bus().dying.get() != 0 {
        uhci_timeout_task(Some(arg));
        return;
    }
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    usb_init_task(
        &xfer.abort_task,
        uhci_timeout_task,
        Some(arg.clone()),
        USB_TASK_TYPE_ABORT,
    );
    usb_add_task(xfer.device(), project(xr.as_pin(), |x| &x.abort_task));
}

/// `uhci_timeout_task(addr)`: the transfer aborted with `USBD_TIMEOUT`.
fn uhci_timeout_task(arg: Option<&AnyArc>) {
    let Some(xfer) = arg.and_then(|a| a.downcast_ref::<UsbdXfer>()) else {
        return;
    };
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    let Some(p) = xr.pipe() else {
        return;
    };
    let Some(pm) = uhci_pipe_of(&p) else {
        return;
    };
    let _s = splusb();
    uhci_abort_xfer(pm.sc, pm, &xr, USBD_TIMEOUT);
}

/// `uhci_poll(bus)`.
fn uhci_poll(sc: &Uhci) {
    if sc.uread2(UHCI_STS) & UHCI_STS_ALLINTRS != 0 {
        uhci_intr1(sc);
    }
}

/// `uhci_reset(sc)`: the controller reset, waiting for the bit to go low.
pub fn uhci_reset(sc: &Uhci) {
    sc.uhcicmd(UHCI_CMD_HCRESET);
    // The reset bit goes low when the controller is done.
    let mut n = 0;
    while n < UHCI_RESET_TIMEOUT && sc.uread2(UHCI_CMD) & UHCI_CMD_HCRESET != 0 {
        uhci_delay_ms(sc, 1);
        n += 1;
    }
    if n >= UHCI_RESET_TIMEOUT {
        printf(format_args!("{}: controller did not reset\n", sc.xname()));
    }
}

/// `uhci_run(sc, run)`: the controller started or stopped, waiting up to 10 ms for its
/// halted bit to say so.
pub fn uhci_run(sc: &Uhci, run: bool) -> UsbdStatus {
    let s = splhardusb();
    let mut cmd = sc.uread2(UHCI_CMD);
    if run {
        cmd |= UHCI_CMD_RS;
    } else {
        cmd &= !UHCI_CMD_RS;
    }
    sc.uhcicmd(cmd);
    for _ in 0..10 {
        let running = sc.uread2(UHCI_STS) & UHCI_STS_HCH == 0;
        // return when we've entered the state we want
        if run == running {
            drop(s);
            return USBD_NORMAL_COMPLETION;
        }
        uhci_delay_ms(sc, 1);
    }
    drop(s);
    printf(format_args!(
        "{}: cannot {}\n",
        sc.xname(),
        if run { "start" } else { "stop" }
    ));
    USBD_IOERROR
}

// Memory management routines. `uhci_alloc_std` allocates TDs, `uhci_alloc_sqh` QHs. These
// do their own free list management, partly for speed, partly because allocating DMAable
// memory has page size granularity so much memory would be wasted if only one TD/QH (32
// bytes) was placed in each allocated chunk.

/// A new chunk of `UHCI_STD_CHUNK` TDs (`tds`) or `UHCI_SQH_CHUNK` QHs put on its free list:
/// one block of DMA memory, carved into a fragment per descriptor, allocated with no lock
/// held (`uhci_alloc_std`'s "allocating chunk").
fn uhci_grow(sc: &Uhci, tds: bool) -> Result<(), UsbdStatus> {
    let (size, n, align) = if tds {
        (UHCI_STD_SIZE, UHCI_STD_CHUNK, UHCI_TD_ALIGN)
    } else {
        (UHCI_SQH_SIZE, UHCI_SQH_CHUNK, UHCI_QH_ALIGN)
    };
    let req = DmaReq {
        size: size * n,
        align,
        boundary: 0,
        range: None,
        nowait: true,
        zero: true,
        coherent: true,
        nocache: false,
        dma64: false,
    };
    let buf = DmaBuf::alloc(sc.dmat.memory(), &req).map_err(|_| USBD_NOMEM)?;
    let chunks = buf.split(size, M_USBHC, M_NOWAIT).map_err(|_| USBD_NOMEM)?;
    let mut frags = Vec::new();
    frags.try_reserve(n).map_err(|_| USBD_NOMEM)?;
    while let Some(f) = chunks.take() {
        frags.push(f);
    }

    let mut st = sc.st.lock();
    let d = &mut st.d;
    if tds {
        d.tds.try_reserve(frags.len()).map_err(|_| USBD_NOMEM)?;
        for dma in frags {
            let id = TdId(d.tds.len() as u32);
            let physaddr = dma.seg().addr as u32;
            d.tds.push(UhciSoftTd {
                dma,
                link: d.freetds.map(UhciSoftTdQh::Std),
                physaddr,
            });
            d.freetds = Some(id);
            d.nfreetds += 1;
        }
    } else {
        d.qhs.try_reserve(frags.len()).map_err(|_| USBD_NOMEM)?;
        for dma in frags {
            let id = QhId(d.qhs.len() as u32);
            let physaddr = dma.seg().addr as u32;
            d.qhs.push(UhciSoftQh {
                dma,
                hlink: d.freeqhs,
                elink: None,
                physaddr,
                pos: 0,
            });
            d.freeqhs = Some(id);
            d.nfreeqhs += 1;
        }
    }
    Ok(())
}

/// At least `ntd` TDs and `nqh` QHs on the free lists, new chunks allocated as needed, before
/// a caller takes the lock to use them.
fn uhci_reserve(sc: &Uhci, ntd: usize, nqh: usize) -> Result<(), UsbdStatus> {
    loop {
        let (td, qh) = {
            let st = sc.st.lock();
            (st.d.nfreetds < ntd, st.d.nfreeqhs < nqh)
        };
        if td {
            uhci_grow(sc, true)?;
        } else if qh {
            uhci_grow(sc, false)?;
        } else {
            return Ok(());
        }
    }
}

/// `uhci_alloc_std(sc)`: a TD off the free list, its hardware words zeroed; `None` when the
/// list is empty (see [`uhci_reserve`]).
fn uhci_alloc_std(d: &mut Descs) -> Option<TdId> {
    let std = d.freetds?;
    let t = d.td(std);
    let next = t.link_std();
    t.link = None;
    for off in [UHCI_TD_LINK, UHCI_TD_STATUS, UHCI_TD_TOKEN, UHCI_TD_BUFFER] {
        t.set(off, 0);
    }
    d.freetds = next;
    d.nfreetds -= 1;
    Some(std)
}

/// `uhci_free_std(sc, std)`.
fn uhci_free_std(d: &mut Descs, std: TdId) {
    let free = d.freetds;
    let t = d.td(std);
    #[cfg(feature = "diagnostic")]
    {
        if t.get(UHCI_TD_TOKEN) == TD_IS_FREE {
            printf(format_args!(
                "uhci_free_std: freeing free TD {:#x}\n",
                t.physaddr
            ));
            return;
        }
        t.set(UHCI_TD_TOKEN, TD_IS_FREE);
    }
    t.link = free.map(UhciSoftTdQh::Std);
    d.freetds = Some(std);
    d.nfreetds += 1;
}

/// `uhci_alloc_sqh(sc)`: a QH off the free list, its hardware words zeroed.
fn uhci_alloc_sqh(d: &mut Descs) -> Option<QhId> {
    let sqh = d.freeqhs?;
    let q = d.qh(sqh);
    let next = q.hlink;
    q.hlink = None;
    q.elink = None;
    q.set(UHCI_QH_HLINK, 0);
    q.set(UHCI_QH_ELINK, 0);
    d.freeqhs = next;
    d.nfreeqhs -= 1;
    Some(sqh)
}

/// `uhci_free_sqh(sc, sqh)`.
fn uhci_free_sqh(d: &mut Descs, sqh: QhId) {
    let free = d.freeqhs;
    d.qh(sqh).hlink = free;
    d.freeqhs = Some(sqh);
    d.nfreeqhs += 1;
}

/// `uhci_free_std_chain(sc, std, stdend)`: the TDs from `std` up to `stdend` (excluded)
/// freed; the walk stops at a chain's end.
fn uhci_free_std_chain(d: &mut Descs, mut std: Option<TdId>, stdend: Option<TdId>) {
    while let Some(s) = std {
        if Some(s) == stdend {
            break;
        }
        std = d.td_ref(s).link_std();
        uhci_free_std(d, s);
    }
}

/// The TDs of a transfer of `len` bytes on an endpoint of `mps` bytes with `flags`
/// (`USBD_FORCE_SHORT_XFER` added for a zero length), and the length of the last one.
fn uhci_chain_shape(len: u32, mps: u32, flags: u16) -> (usize, u32, u16) {
    let mut flags = flags;
    let mut ntd = len.div_ceil(mps) as usize;
    if len == 0 {
        flags |= USBD_FORCE_SHORT_XFER;
    }
    if flags & USBD_FORCE_SHORT_XFER != 0 && len.is_multiple_of(mps) {
        ntd += 1;
    }
    let mut last = len % mps;
    if last == 0 && flags & USBD_FORCE_SHORT_XFER == 0 {
        last = mps;
    }
    (ntd, last, flags)
}

/// The data toggle of a chain of `ntd` TDs' last TD, and the pipe's next toggle after it,
/// from the pipe's `nexttoggle`: the chain is built from its end, flipping once per TD, so
/// that its first TD carries the pipe's toggle.
fn uhci_chain_toggles(nexttoggle: u32, ntd: usize) -> (u32, u32) {
    let mut tog = nexttoggle;
    if ntd.is_multiple_of(2) {
        tog ^= 1;
    }
    (tog, tog ^ 1)
}

/// `uhci_alloc_std_chain`'s first half, with no lock held: the buffer synced for the
/// controller, the chain's shape and the transfer's addresses; `USBD_INVAL` for an endpoint
/// of `wMaxPacketSize` 0, or for data with no DMA buffer behind it.
fn uhci_chain_plan(xfer: &UsbdXfer, len: u32) -> Result<Chain, UsbdStatus> {
    let rd = usbd_xfer_isread(xfer);
    uhci_xfer_syncmem(xfer, xfer.length.get() as usize, false);

    let Some(pipe) = xfer.pipe() else {
        return Err(USBD_INVAL);
    };
    let ed = pipe.endpoint().edesc();
    let mps = u32::from(ugetw(ed.wMaxPacketSize));
    if mps == 0 {
        printf(format_args!("uhci_alloc_std_chain: mps=0\n"));
        return Err(USBD_INVAL);
    }
    let (ntd, _, flags) = uhci_chain_shape(len, mps, xfer.flags.get());
    let dev = xfer.device();
    // A transfer with data always has its buffer (`usbd_transfer` allocates it, or the
    // caller lent one); without it the chain would point the controller at bus address 0.
    let base = match xfer.owned.lock().dmabuf.as_ref() {
        Some(d) => d.dmaaddr(0) as u32,
        None if len == 0 => 0,
        None => return Err(USBD_INVAL),
    };
    Ok(Chain {
        ntd,
        len,
        mps,
        flags,
        rd,
        addr: u32::from(dev.address.get()),
        endpt: u32::from(ed.bEndpointAddress),
        ls: dev.speed.get() == USB_SPEED_LOW,
        base,
    })
}

/// `uhci_alloc_std_chain(sc, len, xfer, sp, ep)`'s second half, with the lock: the chain's
/// TDs taken from the free list and filled, from the last to the first; its first and last
/// TD, or `USBD_NOMEM` with nothing kept.
fn uhci_alloc_std_chain(
    d: &mut Descs,
    nexttoggle: &mut u32,
    c: &Chain,
) -> Result<(TdId, TdId), UsbdStatus> {
    let (mut tog, next) = uhci_chain_toggles(*nexttoggle, c.ntd);
    *nexttoggle = next;
    let (_, lastlen, _) = uhci_chain_shape(c.len, c.mps, c.flags);
    let mut lastp: Option<TdId> = None;
    let mut lastlink = UHCI_PTR_T;
    let mut ep = None;
    let last = c.ntd - 1;
    let mut status = uhci_td_zero_actlen(uhci_td_set_errcnt(3) | UHCI_TD_ACTIVE);
    if c.ls {
        status |= UHCI_TD_LS;
    }
    if c.flags & USBD_SHORT_XFER_OK != 0 {
        status |= UHCI_TD_SPD;
    }
    for i in (0..=last).rev() {
        let Some(p) = uhci_alloc_std(d) else {
            uhci_free_std_chain(d, lastp, None);
            return Err(USBD_NOMEM);
        };
        let t = d.td(p);
        t.link = lastp.map(UhciSoftTdQh::Std);
        t.set(UHCI_TD_LINK, lastlink | UHCI_PTR_VF | UHCI_PTR_TD);
        lastp = Some(p);
        lastlink = t.physaddr;
        t.set(UHCI_TD_STATUS, status);
        let l = if i == last {
            // last TD
            ep = Some(p);
            lastlen
        } else {
            c.mps
        };
        let token = if c.rd {
            uhci_td_in(l, c.endpt, c.addr, tog)
        } else {
            uhci_td_out(l, c.endpt, c.addr, tog)
        };
        t.set(UHCI_TD_TOKEN, token);
        let buf = if c.base == 0 {
            0
        } else {
            c.base.wrapping_add((i as u32).wrapping_mul(c.mps))
        };
        t.set(UHCI_TD_BUFFER, buf);
        tog ^= 1;
    }
    match (lastp, ep) {
        (Some(sp), Some(ep)) => Ok((sp, ep)),
        _ => Err(USBD_NOMEM),
    }
}

/// Whether pipe state `ps` has `x` started (`uhci_active_intr_list(ux)`).
fn uhci_active(ps: &UhciPipeSt, x: &UsbdXfer) -> bool {
    ps.ux.inext.is_some()
        && ps
            .ux
            .xfer
            .as_ref()
            .is_some_and(|y| core::ptr::eq(core::ptr::from_ref::<UsbdXfer>(y), x))
}

/// `uhci_add_intr_list(sc, ux)`: pipe `id`'s started transfer `x` on the list the soft
/// interrupt examines (whose capacity its open reserved).
fn uhci_add_intr_list(st: &mut UhciState, id: u32, x: &XferRef) {
    let UhciState {
        pipes, intrhead, ..
    } = st;
    let Some(ps) = pipes.get_mut(id as usize).and_then(Option::as_mut) else {
        return;
    };
    if ps.ux.inext.is_none() {
        ps.ux.inext = Some(intrhead.len());
        intrhead.push(id);
    }
    ps.ux.xfer = Some(x.clone());
}

/// `uhci_del_intr_list(sc, ux)`: pipe `id` off the list, in O(1) (the last entry takes its
/// place); its started transfer forgotten.
fn uhci_del_intr_list(st: &mut UhciState, id: u32) {
    let UhciState {
        pipes, intrhead, ..
    } = st;
    let Some(i) = pipes
        .get_mut(id as usize)
        .and_then(Option::as_mut)
        .and_then(|ps| {
            ps.ux.xfer = None;
            ps.ux.inext.take()
        })
    else {
        return;
    };
    intrhead.swap_remove(i);
    if let Some(&moved) = intrhead.get(i)
        && let Some(ps) = pipes.get_mut(moved as usize).and_then(Option::as_mut)
    {
        ps.ux.inext = Some(i);
    }
}

/// A transfer's timeout armed (`timeout_del`, `timeout_set`, `timeout_add_msec`), unless it
/// has none or the bus is polled.
fn uhci_arm_timeout(xfer: &XferRef) {
    let t = xfer.timeout.get();
    if t != 0 && xfer.device().bus().use_polling.get() == 0 {
        xfer.timeout_handle.del();
        xfer.timeout_handle
            .set_shared(uhci_timeout, PoolArc::erase(xfer.clone()), KCLOCK_NONE, 0);
        project(xfer.as_pin(), |x| &x.timeout_handle).add_msec(u64::from(t));
    }
}

/// `uhci_device_clear_toggle(pipe)`.
fn uhci_device_clear_toggle(sc: &Uhci, pm: &UhciPipe) {
    let mut st = sc.st.lock();
    if let Some(ps) = st.pipes.get_mut(pm.id as usize).and_then(Option::as_mut) {
        ps.nexttoggle = 0;
    }
}

/// `uhci_device_bulk_start(xfer)`: the chain hung on the pipe's QH, the QH on the bulk
/// queue, the transfer on the interrupt list, its timeout armed.
fn uhci_device_bulk_start(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST != 0 {
        kpanic(format_args!("uhci_device_bulk_start: a request"));
    }

    let c = match uhci_chain_plan(xfer, xfer.length.get()) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if uhci_reserve(sc, c.ntd, 0).is_err() {
        return USBD_NOMEM;
    }

    let mut st = sc.st.lock();
    let sqh = {
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        let (data, dataend) = match uhci_alloc_std_chain(d, &mut ps.nexttoggle, &c) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let t = d.td(dataend);
        let s = t.get(UHCI_TD_STATUS);
        t.set(UHCI_TD_STATUS, s | UHCI_TD_IOC);

        // Set up interrupt info.
        ps.ux.stdstart = Some(data);
        ps.ux.stdend = Some(dataend);

        let UhciPipeU::Bulk { sqh } = ps.u else {
            kpanic(format_args!("uhci_device_bulk_start: not a bulk pipe"));
        };
        let phys = d.td_ref(data).physaddr;
        let q = d.qh(sqh);
        q.elink = Some(data);
        q.set(UHCI_QH_ELINK, phys | UHCI_PTR_TD);
        sqh
    };

    uhci_add_bulk(&mut st, sqh);
    uhci_add_intr_list(&mut st, pm.id, xfer);
    uhci_arm_timeout(xfer);
    xfer.status.set(USBD_IN_PROGRESS);
    USBD_IN_PROGRESS
}

/// `uhci_abort_xfer(xfer, status)`: abort a device request. It guarantees that the request
/// will be removed from the hardware scheduling and that the callback for it will be called
/// with `status`. It's impossible to guarantee that the requested transfer will not have
/// happened since the hardware runs concurrently. If the transaction has already happened
/// we rely on the ordinary interrupt processing to process it.
fn uhci_abort_xfer(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef, status: UsbdStatus) {
    let bus = xfer.device().bus();

    if bus.dying.get() != 0 {
        // If we're dying, just do the software part.
        let _s = splusb();
        xfer.status.set(status); // make software ignore it
        xfer.timeout_handle.del();
        usb_rem_task(&xfer.abort_task);
        usb_transfer_complete(xfer);
        return;
    }

    if bus.intr_context.get() != 0 || !crate::sched::curproc_is_set() {
        kpanic(format_args!("uhci_abort_xfer: not in process context"));
    }

    // Step 1: Make interrupt routine and hardware ignore xfer.
    {
        let _s = splusb();
        xfer.status.set(status); // make software ignore it
        xfer.timeout_handle.del();
        usb_rem_task(&xfer.abort_task);
        let mut st = sc.st.lock();
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        // Row 160: only the chain this transfer started.
        if uhci_active(ps, xfer) {
            let mut std = ps.ux.stdstart;
            while let Some(s) = std {
                let t = d.td(s);
                let v = t.get(UHCI_TD_STATUS);
                t.set(UHCI_TD_STATUS, v & !(UHCI_TD_ACTIVE | UHCI_TD_IOC));
                std = t.link_std();
            }
        }
    }

    // Step 2: Wait until we know hardware has finished any possible use of the xfer. Also
    // make sure the soft interrupt routine has run.
    usb_delay_ms(bus, 2); // Hardware finishes in 1ms
    {
        let _s = splusb();
        sc.st.lock().softwake = true;
        usb_schedsoftintr(bus);
        let mut st = sc.st.lock();
        while st.softwake {
            let _ = st.sleep(sc.softwake_chan(), PZERO, "uhciab");
        }
    }

    // Step 3: Execute callback.
    let _s = splusb();
    usb_transfer_complete(xfer);
}

/// `uhci_device_bulk_close(pipe)`: the QH freed, the toggle saved in the endpoint.
fn uhci_device_bulk_close(sc: &Uhci, pm: &UhciPipe, p: &PipeRef) {
    let mut st = sc.st.lock();
    let Some(ps) = uhci_pipe_take(&mut st, pm.id) else {
        return;
    };
    if let UhciPipeU::Bulk { sqh } = ps.u {
        uhci_free_sqh(&mut st.d, sqh);
    }
    p.endpoint().savedtoggle.set(ps.nexttoggle as i32);
}

/// `uhci_device_ctrl_start(xfer)`.
fn uhci_device_ctrl_start(sc: &Uhci, pm: &UhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0 {
        kpanic(format_args!("uhci_device_ctrl_transfer: not a request"));
    }

    let err = uhci_device_request(sc, pm, p, xfer);
    if err != USBD_NORMAL_COMPLETION {
        return err;
    }
    USBD_IN_PROGRESS
}

/// `uhci_device_intr_start(xfer)`: the chain hung on every QH of the pipe, the transfer on
/// the interrupt list.
fn uhci_device_intr_start(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST != 0 {
        kpanic(format_args!("uhci_device_intr_start: a request"));
    }

    let isread = usbd_xfer_isread(xfer);
    let c = match uhci_chain_plan(xfer, xfer.length.get()) {
        Ok(c) => c,
        Err(e) => return e,
    };
    if uhci_reserve(sc, c.ntd, 0).is_err() {
        return USBD_NOMEM;
    }

    let mut st = sc.st.lock();
    {
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        if let UhciPipeU::Intr { isread: r, .. } = &mut ps.u {
            *r = isread;
        }
        let (data, dataend) = match uhci_alloc_std_chain(d, &mut ps.nexttoggle, &c) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let t = d.td(dataend);
        let s = t.get(UHCI_TD_STATUS);
        t.set(UHCI_TD_STATUS, s | UHCI_TD_IOC);

        // Set up interrupt info.
        ps.ux.stdstart = Some(data);
        ps.ux.stdend = Some(dataend);
        uhci_intr_hang(d, &ps.u, Some(data));
    }
    uhci_add_intr_list(&mut st, pm.id, xfer);
    xfer.status.set(USBD_IN_PROGRESS);
    USBD_IN_PROGRESS
}

/// Every QH of an interrupt pipe pointed at `data` (`None`: at nothing).
fn uhci_intr_hang(d: &mut Descs, u: &UhciPipeU, data: Option<TdId>) {
    let UhciPipeU::Intr { qhs, .. } = u else {
        return;
    };
    let link = data.map_or(UHCI_PTR_T, |t| d.td_ref(t).physaddr | UHCI_PTR_TD);
    for &sqh in qhs {
        let q = d.qh(sqh);
        q.elink = data;
        q.set(UHCI_QH_ELINK, link);
    }
}

/// `uhci_device_ctrl_close(pipe)`: the pipe's QH, its setup and status TDs and its request
/// buffer given back (row 175: the C's close is empty).
fn uhci_device_ctrl_close(sc: &Uhci, pm: &UhciPipe) {
    let reqdma = {
        let mut st = sc.st.lock();
        let Some(ps) = uhci_pipe_take(&mut st, pm.id) else {
            return;
        };
        let UhciPipeU::Ctl {
            sqh,
            reqdma,
            setup,
            stat,
            ..
        } = ps.u
        else {
            return;
        };
        uhci_free_sqh(&mut st.d, sqh);
        uhci_free_std(&mut st.d, setup);
        uhci_free_std(&mut st.d, stat);
        reqdma
    };
    drop(reqdma);
}

/// `uhci_device_intr_close(pipe)`: the QHs out of the schedule, a wait for the controller to
/// stop looking at them, then freed.
fn uhci_device_intr_close(sc: &Uhci, pm: &UhciPipe) {
    // Unlink descriptors from controller data structures.
    let qhs = {
        let mut st = sc.st.lock();
        let Some(ps) = uhci_pipe_take(&mut st, pm.id) else {
            return;
        };
        let UhciPipeU::Intr { qhs, .. } = ps.u else {
            return;
        };
        for &sqh in &qhs {
            uhci_remove_intr(&mut st, sqh);
        }
        qhs
    };

    // We now have to wait for any activity on the physical descriptors to stop.
    uhci_delay_ms(sc, 2);

    let mut st = sc.st.lock();
    for sqh in qhs {
        uhci_free_sqh(&mut st.d, sqh);
    }
    // XXX free other resources
}

/// `uhci_device_request(xfer)`: the setup TD, the data chain and the status TD hung on the
/// pipe's QH, the QH on its speed's control queue, the transfer on the interrupt list, its
/// timeout armed.
fn uhci_device_request(sc: &Uhci, pm: &UhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    let req = xfer.request();
    let dev = xfer.device();
    let addr = u32::from(dev.address.get());
    let endpt = u32::from(p.endpoint().edesc().bEndpointAddress);
    let low = dev.speed.get() == USB_SPEED_LOW;
    let ls = if low { UHCI_TD_LS } else { 0 };
    let len = u32::from(ugetw(req.wLength));
    let rd = usbd_xfer_isread(xfer);

    // Set up data transaction
    let c = if len != 0 {
        match uhci_chain_plan(xfer, len) {
            Ok(c) => Some(c),
            Err(e) => return e,
        }
    } else {
        None
    };
    if uhci_reserve(sc, c.as_ref().map_or(0, |c| c.ntd), 0).is_err() {
        return USBD_NOMEM;
    }
    let reqb = [
        req.bmRequestType,
        req.bRequest,
        req.wValue[0],
        req.wValue[1],
        req.wIndex[0],
        req.wIndex[1],
        req.wLength[0],
        req.wLength[1],
    ];

    let mut st = sc.st.lock();
    let sqh = {
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        let UhciPipeSt { nexttoggle, u, ux } = ps;
        let UhciPipeU::Ctl {
            sqh,
            reqdma,
            setup,
            stat,
            length,
        } = u
        else {
            kpanic(format_args!("uhci_device_request: not a control pipe"));
        };
        let (setup, stat, sqh) = (*setup, *stat, *sqh);
        let stat_phys = d.td_ref(stat).physaddr;
        let next = if let Some(c) = c.as_ref() {
            *nexttoggle = 1;
            let (data, dataend) = match uhci_alloc_std_chain(d, nexttoggle, c) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let t = d.td(dataend);
            t.link = Some(UhciSoftTdQh::Std(stat));
            t.set(UHCI_TD_LINK, stat_phys | UHCI_PTR_VF | UHCI_PTR_TD);
            data
        } else {
            stat
        };
        *length = len;

        reqdma.copy_in(0, &reqb);
        let reqaddr = reqdma.dmaaddr(0) as u32;

        let next_phys = d.td_ref(next).physaddr;
        let t = d.td(setup);
        t.link = Some(UhciSoftTdQh::Std(next));
        t.set(UHCI_TD_LINK, next_phys | UHCI_PTR_VF | UHCI_PTR_TD);
        t.set(UHCI_TD_STATUS, uhci_td_set_errcnt(3) | ls | UHCI_TD_ACTIVE);
        t.set(UHCI_TD_TOKEN, uhci_td_setup(reqb.len() as u32, endpt, addr));
        t.set(UHCI_TD_BUFFER, reqaddr);

        let t = d.td(stat);
        t.link = None;
        t.set(UHCI_TD_LINK, UHCI_PTR_T);
        t.set(
            UHCI_TD_STATUS,
            uhci_td_set_errcnt(3) | ls | UHCI_TD_ACTIVE | UHCI_TD_IOC,
        );
        t.set(
            UHCI_TD_TOKEN,
            if rd {
                uhci_td_out(0, endpt, addr, 1)
            } else {
                uhci_td_in(0, endpt, addr, 1)
            },
        );
        t.set(UHCI_TD_BUFFER, 0);

        // Set up interrupt info.
        ux.stdstart = Some(setup);
        ux.stdend = Some(stat);

        let setup_phys = d.td_ref(setup).physaddr;
        let q = d.qh(sqh);
        q.elink = Some(setup);
        q.set(UHCI_QH_ELINK, setup_phys | UHCI_PTR_TD);
        sqh
    };

    if low {
        uhci_add_ls_ctrl(&mut st, sqh);
    } else {
        uhci_add_hs_ctrl(&mut st, sqh);
    }
    uhci_add_intr_list(&mut st, pm.id, xfer);
    uhci_arm_timeout(xfer);
    xfer.status.set(USBD_IN_PROGRESS);

    USBD_NORMAL_COMPLETION
}

/// `uhci_device_isoc_transfer(xfer)`: the transfer queued and entered into the schedule at
/// once, started if the pipe was idle.
fn uhci_device_isoc_transfer(sc: &Uhci, pm: &UhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    // Put it on our queue,
    let err = usb_insert_transfer(xfer);

    // bail out on error,
    if err != USBD_NORMAL_COMPLETION && err != USBD_IN_PROGRESS {
        return err;
    }

    // XXX should check inuse here

    // insert into schedule,
    uhci_device_isoc_enter(sc, pm, xfer);

    // and start if the pipe wasn't running
    if err == USBD_NORMAL_COMPLETION
        && let Some(first) = usbd_pipe_first(p)
    {
        let _ = uhci_device_isoc_start(sc, pm, &first);
    }

    err
}

/// `uhci_device_isoc_enter(xfer)`: the transfer's frames written into the pipe's TDs from
/// the next free frame on (a few frames ahead of the controller for the first transfer).
fn uhci_device_isoc_enter(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) {
    if xfer.device().bus().dying.get() != 0 {
        return;
    }

    if xfer.status.get() == USBD_IN_PROGRESS {
        // This request has already been entered into the frame list
        printf(format_args!(
            "uhci_device_isoc_enter: xfer={:p} in frame list\n",
            xfer.chan()
        ));
        // XXX
    }

    uhci_xfer_syncmem(xfer, xfer.length.get() as usize, false);
    let frnum = usize::from(sc.uread2(UHCI_FRNUM));
    let mut buf = xfer
        .owned
        .lock()
        .dmabuf
        .as_ref()
        .map_or(0, |d| d.dmaaddr(0) as u32);
    let nframes = xfer.nframes.get() as usize;

    let mut st = sc.st.lock();
    let (ps, d) = pipe_and_descs(&mut st, pm.id);
    let UhciPipeU::Iso(iso) = &mut ps.u else {
        return;
    };

    #[cfg(feature = "diagnostic")]
    if iso.inuse >= UHCI_VFRAMELIST_COUNT as i32 {
        printf(format_args!("uhci_device_isoc_enter: overflow!\n"));
    }

    // Not in use yet, schedule it a few frames ahead.
    let mut next = iso.next.unwrap_or((frnum + 3) % UHCI_VFRAMELIST_COUNT);

    if iso.entered.try_reserve(1).is_err() {
        printf(format_args!("uhci_device_isoc_enter: no memory\n"));
        return;
    }
    xfer.status.set(USBD_IN_PROGRESS);
    iso.entered.push_back((xfer.clone(), next));

    let mut status = uhci_td_zero_actlen(uhci_td_set_errcnt(0) | UHCI_TD_ACTIVE | UHCI_TD_IOS);
    let og = xfer.owned.lock();
    for i in 0..nframes {
        let std = iso.stds[next];
        next = vframe_mod(next + 1);
        let len = og
            .frlengths
            .as_ref()
            .and_then(|f| f.get(i).copied())
            .map_or(0, u32::from);
        let t = d.td(std);
        t.set(UHCI_TD_BUFFER, buf);
        if i == nframes - 1 {
            status |= UHCI_TD_IOC;
        }
        t.set(UHCI_TD_STATUS, status);
        let tok = t.get(UHCI_TD_TOKEN) & !UHCI_TD_MAXLEN_MASK;
        t.set(UHCI_TD_TOKEN, tok | uhci_td_set_maxlen(len));
        buf = buf.wrapping_add(len);
    }
    drop(og);
    iso.next = Some(next);
    iso.inuse += nframes as i32;
}

/// `uhci_device_isoc_start(xfer)`: the transfer's last TD (its frames entered already) is
/// the one the soft interrupt watches.
fn uhci_device_isoc_start(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.status.get() != USBD_IN_PROGRESS {
        printf(format_args!(
            "uhci_device_isoc_start: not in progress {:p}\n",
            xfer.chan()
        ));
    }

    let nframes = xfer.nframes.get() as usize;
    let mut st = sc.st.lock();
    {
        let (ps, _) = pipe_and_descs(&mut st, pm.id);
        let UhciPipeU::Iso(iso) = &ps.u else {
            return USBD_INVAL;
        };
        let Some(curframe) = uhci_isoc_curframe(iso, xfer) else {
            return USBD_INVAL;
        };

        // Find the last TD
        let i = (curframe + nframes + UHCI_VFRAMELIST_COUNT - 1) % UHCI_VFRAMELIST_COUNT;
        let Some(&end) = iso.stds.get(i) else {
            #[cfg(feature = "diagnostic")]
            printf(format_args!("uhci_device_isoc_start: end == NULL\n"));
            return USBD_INVAL;
        };

        // Set up interrupt info.
        ps.ux.stdstart = Some(end);
        ps.ux.stdend = Some(end);
        ps.ux.curframe = curframe;
    }
    uhci_add_intr_list(&mut st, pm.id, xfer);

    USBD_IN_PROGRESS
}

/// The first frame of `xfer`, entered into `iso` (`ux->curframe`): the front's for the
/// started transfer (O(1)); a queued transfer's (an abort) is searched for.
fn uhci_isoc_curframe(iso: &UhciIso, xfer: &UsbdXfer) -> Option<usize> {
    let is = |x: &XferRef| core::ptr::eq(core::ptr::from_ref::<UsbdXfer>(x), xfer);
    match iso.entered.front() {
        Some((x, f)) if is(x) => Some(*f),
        _ => iso.entered.iter().find(|(x, _)| is(x)).map(|&(_, f)| f),
    }
}

/// `uhci_device_isoc_abort(xfer)`: the transfer's TDs made inactive, a wait as long as the
/// largest of its frames, and the transfer completed cancelled.
fn uhci_device_isoc_abort(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) {
    let _s = splusb();

    // Transfer is already done.
    let status = xfer.status.get();
    if status != USBD_NOT_STARTED && status != USBD_IN_PROGRESS {
        return;
    }

    // Give xfer the requested abort code.
    xfer.status.set(USBD_CANCELLED);

    // make hardware ignore it,
    let nframes = xfer.nframes.get() as usize;
    let mut maxlen = 0;
    {
        let mut st = sc.st.lock();
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        if let UhciPipeU::Iso(iso) = &ps.u
            && let Some(mut n) = uhci_isoc_curframe(iso, xfer)
        {
            for _ in 0..nframes {
                let t = d.td(iso.stds[n]);
                let v = t.get(UHCI_TD_STATUS);
                t.set(UHCI_TD_STATUS, v & !(UHCI_TD_ACTIVE | UHCI_TD_IOC));
                maxlen = maxlen.max(uhci_td_get_maxlen(t.get(UHCI_TD_TOKEN)));
                n = vframe_mod(n + 1);
            }
        }
    }

    // and wait until we are sure the hardware has finished.
    delay(maxlen);

    // Run callback and remove from interrupt list.
    usb_transfer_complete(xfer);
}

/// `uhci_device_isoc_close(pipe)`: every TD made inactive, a wait for completion, then each
/// unlinked from its virtual frame and freed.
fn uhci_device_isoc_close(sc: &Uhci, pm: &UhciPipe) {
    // Make sure all TDs are marked as inactive. Wait for completion. Unschedule.
    // Deallocate.
    {
        let mut st = sc.st.lock();
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        if let UhciPipeU::Iso(iso) = &ps.u {
            for &std in &iso.stds {
                let t = d.td(std);
                let v = t.get(UHCI_TD_STATUS);
                t.set(UHCI_TD_STATUS, v & !UHCI_TD_ACTIVE);
            }
        }
    }
    uhci_delay_ms(sc, 2); // wait for completion

    let mut st = sc.st.lock();
    let Some(ps) = uhci_pipe_take(&mut st, pm.id) else {
        return;
    };
    let UhciPipeU::Iso(iso) = ps.u else {
        return;
    };
    let UhciState { d, s, .. } = &mut *st;
    let s = sched(s);
    for (i, &std) in iso.stds.iter().enumerate() {
        let mut vstd = Some(s.vframes[i].htd);
        while let Some(v) = vstd {
            if d.td_ref(v).link_std() == Some(std) {
                break;
            }
            vstd = d.td_ref(v).link_std();
        }
        let Some(vstd) = vstd else {
            // panic
            printf(format_args!(
                "uhci_device_isoc_close: {:#x} not found\n",
                d.td_ref(std).physaddr
            ));
            return;
        };
        let (link, hw) = {
            let t = d.td_ref(std);
            (t.link, t.get(UHCI_TD_LINK))
        };
        let v = d.td(vstd);
        v.link = link;
        v.set(UHCI_TD_LINK, hw);
        uhci_free_std(d, std);
    }
}

/// `uhci_setup_isoc(pipe)`: a TD per virtual frame, inactive, inserted after the frame's
/// dummy TD.
fn uhci_setup_isoc(sc: &Uhci, p: &PipeRef) -> Result<UhciPipeU, UsbdStatus> {
    let addr = u32::from(p.device().address.get());
    let endpt = p.endpoint().edesc().bEndpointAddress;
    let rd = endpt & UE_DIR_IN != 0;
    let endpt = u32::from(endpt);

    let mut stds = Vec::new();
    stds.try_reserve(UHCI_VFRAMELIST_COUNT)
        .map_err(|_| USBD_NOMEM)?;
    let mut entered = VecDeque::new();
    entered
        .try_reserve(UHCI_VFRAMELIST_COUNT)
        .map_err(|_| USBD_NOMEM)?;

    let token = if rd {
        uhci_td_in(0, endpt, addr, 0)
    } else {
        uhci_td_out(0, endpt, addr, 0)
    };

    uhci_reserve(sc, UHCI_VFRAMELIST_COUNT, 0)?;
    let mut st = sc.st.lock();
    let UhciState { d, s, .. } = &mut *st;

    // Allocate the TDs and mark as inactive;
    for _ in 0..UHCI_VFRAMELIST_COUNT {
        let Some(std) = uhci_alloc_std(d) else {
            for &s in &stds {
                uhci_free_std(d, s);
            }
            return Err(USBD_NOMEM);
        };
        let t = d.td(std);
        t.set(UHCI_TD_STATUS, UHCI_TD_IOS); // iso, inactive
        t.set(UHCI_TD_TOKEN, token);
        stds.push(std);
    }

    // Insert TDs into schedule.
    let s = sched(s);
    for (i, &std) in stds.iter().enumerate() {
        let vstd = s.vframes[i].htd;
        let (link, hw) = {
            let v = d.td_ref(vstd);
            (v.link, v.get(UHCI_TD_LINK))
        };
        let t = d.td(std);
        t.link = link;
        t.set(UHCI_TD_LINK, hw);
        let phys = t.physaddr;
        let v = d.td(vstd);
        v.link = Some(UhciSoftTdQh::Std(std));
        v.set(UHCI_TD_LINK, phys | UHCI_PTR_TD);
    }

    Ok(UhciPipeU::Iso(UhciIso {
        stds,
        next: None,
        inuse: 0,
        entered,
    }))
}

/// `uhci_device_isoc_done(xfer)`: the transfer's first frame forgotten; if it was the started
/// one, its last TD's interrupt turned off and the pipe off the interrupt list.
fn uhci_device_isoc_done(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) {
    let mut st = sc.st.lock();
    {
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        if let UhciPipeU::Iso(iso) = &mut ps.u {
            // The started transfer is the front (O(1)); an aborted queued one is searched for.
            let old = if iso
                .entered
                .front()
                .is_some_and(|(x, _)| XferRef::ptr_eq(x, xfer))
            {
                iso.entered.pop_front()
            } else {
                iso.entered
                    .iter()
                    .position(|(x, _)| XferRef::ptr_eq(x, xfer))
                    .and_then(|i| iso.entered.remove(i))
            };
            drop(old);
        }

        if !uhci_active(ps, xfer) {
            return;
        }

        let Some(stdend) = ps.ux.stdend else {
            #[cfg(feature = "diagnostic")]
            printf(format_args!(
                "uhci_device_isoc_done: xfer={:p} stdend==NULL\n",
                xfer.chan()
            ));
            return;
        };

        // Turn off the interrupt since it is active even if the TD is not.
        let t = d.td(stdend);
        let v = t.get(UHCI_TD_STATUS);
        t.set(UHCI_TD_STATUS, v & !UHCI_TD_IOC);
    }

    uhci_del_intr_list(&mut st, pm.id); // remove from active list
}

/// `uhci_device_intr_done(xfer)`: the chain taken off the pipe's QHs and freed; a repeating
/// pipe gets a new chain at once and stays on the interrupt list, another leaves it.
fn uhci_device_intr_done(sc: &Uhci, pm: &UhciPipe, p: &PipeRef, xfer: &XferRef) {
    let repeat = p.repeat();
    let c = if repeat {
        uhci_chain_plan(xfer, xfer.length.get()).ok()
    } else {
        None
    };

    let mut st = sc.st.lock();
    let still = {
        let (ps, d) = pipe_and_descs(&mut st, pm.id);
        // Row 160: only the chain this transfer started.
        if !uhci_active(ps, xfer) {
            return;
        }
        uhci_intr_hang(d, &ps.u, None);
        uhci_free_std_chain(d, ps.ux.stdstart, None);

        // XXX Wasteful.
        if repeat {
            // This alloc cannot fail since we freed the chain above.
            let chain = c
                .as_ref()
                .ok_or(USBD_INVAL)
                .and_then(|c| uhci_alloc_std_chain(d, &mut ps.nexttoggle, c));
            let Ok((data, dataend)) = chain else {
                kpanic(format_args!("uhci_device_intr_done: no chain to requeue"));
            };
            let t = d.td(dataend);
            let s = t.get(UHCI_TD_STATUS);
            t.set(UHCI_TD_STATUS, s | UHCI_TD_IOC);

            ps.ux.stdstart = Some(data);
            ps.ux.stdend = Some(dataend);
            uhci_intr_hang(d, &ps.u, Some(data));
            xfer.status.set(USBD_IN_PROGRESS);
            // The ux is already on the examined list, just leave it.
            true
        } else {
            false
        }
    };
    if !still {
        uhci_del_intr_list(&mut st, pm.id);
    }
}

/// `uhci_device_ctrl_done(xfer)`: deallocate request data structures: the pipe off the
/// interrupt list, its QH off its control queue, the data chain freed.
fn uhci_device_ctrl_done(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) {
    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0 {
        kpanic(format_args!("uhci_device_ctrl_done: not a request"));
    }

    let low = xfer.device().speed.get() == USB_SPEED_LOW;
    let mut st = sc.st.lock();
    let (sqh, length, stdstart, stdend) = {
        let (ps, _) = pipe_and_descs(&mut st, pm.id);
        if !uhci_active(ps, xfer) {
            return;
        }
        let UhciPipeU::Ctl { sqh, length, .. } = ps.u else {
            return;
        };
        (sqh, length, ps.ux.stdstart, ps.ux.stdend)
    };

    uhci_del_intr_list(&mut st, pm.id); // remove from active list

    if low {
        uhci_remove_ls_ctrl(&mut st, sqh);
    } else {
        uhci_remove_hs_ctrl(&mut st, sqh);
    }

    if length != 0
        && let Some(setup) = stdstart
    {
        let first = st.d.td_ref(setup).link_std();
        uhci_free_std_chain(&mut st.d, first, stdend);
    }
}

/// `uhci_device_bulk_done(xfer)`: deallocate request data structures: the pipe off the
/// interrupt list, its QH off the bulk queue, the chain freed.
fn uhci_device_bulk_done(sc: &Uhci, pm: &UhciPipe, xfer: &XferRef) {
    let mut st = sc.st.lock();
    let (sqh, stdstart) = {
        let (ps, _) = pipe_and_descs(&mut st, pm.id);
        if !uhci_active(ps, xfer) {
            return;
        }
        let UhciPipeU::Bulk { sqh } = ps.u else {
            return;
        };
        (sqh, ps.ux.stdstart)
    };

    uhci_del_intr_list(&mut st, pm.id); // remove from active list

    uhci_remove_bulk(&mut st, sqh);

    uhci_free_std_chain(&mut st.d, stdstart, None);
}

/// `uhci_add_intr(sc, sqh)`: add interrupt QH to its virtual frame's interrupt list.
fn uhci_add_intr(st: &mut UhciState, sqh: QhId) {
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    let vf = &mut s.vframes[d.qh_ref(sqh).pos];
    qh_link_after(d, vf.eqh, sqh);
    vf.eqh = sqh;
    vf.bandwidth += 1;
}

/// `uhci_remove_intr(sc, sqh)`: remove interrupt QH.
fn uhci_remove_intr(st: &mut UhciState, sqh: QhId) {
    let UhciState { d, s, .. } = st;
    let s = sched(s);
    let vf = &mut s.vframes[d.qh_ref(sqh).pos];
    let pqh = qh_unlink(d, vf.hqh, sqh);
    if vf.eqh == sqh {
        vf.eqh = pqh;
    }
    vf.bandwidth -= 1;
}

/// The offset in the schedule (below `ival`) whose `npoll` virtual frames have the most
/// bandwidth left over, given each frame's bandwidth: `uhci_device_setintr`'s search.
pub fn uhci_best_offset(bandwidth: impl Fn(usize) -> u32, ival: usize, npoll: usize) -> usize {
    let mut bestoffs = 0;
    let mut bestbw = !0u32;
    for offs in 0..ival {
        let mut bw: u32 = 0;
        for i in 0..npoll {
            bw = bw.wrapping_add(bandwidth(vframe_mod(i * ival + offs)));
        }
        if bw < bestbw {
            bestbw = bw;
            bestoffs = offs;
        }
    }
    bestoffs
}

/// `uhci_device_setintr(sc, upipe, ival)`: one QH per `ival` virtual frames, at the offset
/// with the most bandwidth left over, entered into the schedule.
fn uhci_device_setintr(sc: &Uhci, ival: i32) -> Result<UhciPipeU, UsbdStatus> {
    if ival == 0 {
        printf(format_args!("uhci_device_setintr: 0 interval\n"));
        return Err(USBD_INVAL);
    }

    let ival = usize::try_from(ival)
        .unwrap_or(UHCI_VFRAMELIST_COUNT)
        .min(UHCI_VFRAMELIST_COUNT);
    let npoll = UHCI_VFRAMELIST_COUNT.div_ceil(ival);

    let mut qhs = Vec::new();
    qhs.try_reserve(npoll).map_err(|_| USBD_NOMEM)?;
    uhci_reserve(sc, 0, npoll)?;

    let mut st = sc.st.lock();
    {
        let UhciState { d, s, .. } = &mut *st;
        let s = sched(s);

        // Figure out which offset in the schedule that has most bandwidth left over.
        let bestoffs = uhci_best_offset(|f| s.vframes[f].bandwidth, ival, npoll);

        for i in 0..npoll {
            let Some(sqh) = uhci_alloc_sqh(d) else {
                for &q in &qhs {
                    uhci_free_sqh(d, q);
                }
                return Err(USBD_NOMEM);
            };
            let q = d.qh(sqh);
            q.elink = None;
            q.set(UHCI_QH_ELINK, UHCI_PTR_T);
            q.pos = vframe_mod(i * ival + bestoffs);
            qhs.push(sqh);
        }
    }

    // Enter QHs into the controller data structures.
    for &sqh in &qhs {
        uhci_add_intr(&mut st, sqh);
    }

    Ok(UhciPipeU::Intr { isread: false, qhs })
}

/// A free slot of the pipe table for a new pipe's state, the free slots' and the interrupt
/// list's capacities kept at the table's size (so neither grows under the lock later);
/// `None` when there is no memory.
fn uhci_pipe_slot(st: &mut UhciState) -> Option<u32> {
    if let Some(id) = st.pipe_free.pop() {
        return Some(id);
    }
    let n = st.pipes.len() + 1;
    if st.pipes.try_reserve(1).is_err()
        || st
            .intrhead
            .try_reserve(n.saturating_sub(st.intrhead.len()))
            .is_err()
        || st
            .pipe_free
            .try_reserve(n.saturating_sub(st.pipe_free.len()))
            .is_err()
    {
        return None;
    }
    st.pipes.push(None);
    Some((n - 1) as u32)
}

/// Pipe `id`'s state taken out of its slot (off the interrupt list first), the slot free.
fn uhci_pipe_take(st: &mut UhciState, id: u32) -> Option<UhciPipeSt> {
    uhci_del_intr_list(st, id);
    let ps = st.pipes.get_mut(id as usize)?.take()?;
    st.pipe_free.push(id);
    Some(ps)
}

/// The descriptors of a pipe state that never got a slot given back.
fn uhci_pipe_free_descs(sc: &Uhci, u: UhciPipeU) {
    let mut st = sc.st.lock();
    match u {
        UhciPipeU::Root => {}
        UhciPipeU::Ctl {
            sqh, setup, stat, ..
        } => {
            uhci_free_sqh(&mut st.d, sqh);
            uhci_free_std(&mut st.d, setup);
            uhci_free_std(&mut st.d, stat);
        }
        UhciPipeU::Intr { qhs, .. } => {
            for &sqh in &qhs {
                uhci_remove_intr(&mut st, sqh);
            }
            drop(st);
            uhci_delay_ms(sc, 2);
            let mut st = sc.st.lock();
            for sqh in qhs {
                uhci_free_sqh(&mut st.d, sqh);
            }
        }
        UhciPipeU::Bulk { sqh } => uhci_free_sqh(&mut st.d, sqh),
        UhciPipeU::Iso(iso) => {
            // Taken out of the frames again, as the close does.
            let UhciState { d, s, .. } = &mut *st;
            let s = sched(s);
            for (i, &std) in iso.stds.iter().enumerate() {
                let vstd = s.vframes[i].htd;
                let (link, hw) = {
                    let t = d.td_ref(std);
                    (t.link, t.get(UHCI_TD_LINK))
                };
                let v = d.td(vstd);
                v.link = link;
                v.set(UHCI_TD_LINK, hw);
                uhci_free_std(d, std);
            }
        }
    }
}

/// `uhci_open(pipe)`: open a new pipe: the root hub's two, or a device's with its
/// descriptors (a control pipe's QH, setup and status TDs and request buffer; an interrupt
/// pipe's QHs in the schedule; an isochronous pipe's TDs in the frames; a bulk pipe's QH).
fn uhci_open(sc: &'static Uhci, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
    let ed = pipe.endpoint().edesc();
    let nexttoggle = pipe.endpoint().savedtoggle.get() as u32;

    // Root Hub
    if pipe.device().depth.get() == 0 {
        let kind = match ed.bEndpointAddress {
            USB_CONTROL_ENDPOINT => PipeKind::RootCtrl,
            a if a == UE_DIR_IN | UHCI_INTR_ENDPT => PipeKind::RootIntr,
            _ => return Err(USBD_INVAL),
        };
        return Ok(Box::new(UhciPipe {
            sc,
            kind,
            id: NO_SLOT,
        }));
    }

    let (kind, u) = match ue_get_xfertype(ed.bmAttributes) {
        UE_CONTROL => {
            let Some(bus) = sc.bus() else {
                return Err(USBD_NOMEM);
            };
            let reqdma: UsbDma = usb_allocmem(bus, 8, 0, USB_DMA_COHERENT)?;
            uhci_reserve(sc, 2, 1)?;
            let mut st = sc.st.lock();
            let d = &mut st.d;
            let (Some(sqh), Some(setup), Some(stat)) =
                (uhci_alloc_sqh(d), uhci_alloc_std(d), uhci_alloc_std(d))
            else {
                return Err(USBD_NOMEM);
            };
            (
                PipeKind::Ctrl,
                UhciPipeU::Ctl {
                    sqh,
                    reqdma,
                    setup,
                    stat,
                    length: 0,
                },
            )
        }
        UE_INTERRUPT => {
            let mut ival = pipe.interval;
            if ival == crate::dev::usb::usbdi::USBD_DEFAULT_INTERVAL {
                ival = i32::from(ed.bInterval);
            }
            (PipeKind::Intr, uhci_device_setintr(sc, ival)?)
        }
        UE_ISOCHRONOUS => (PipeKind::Isoc, uhci_setup_isoc(sc, pipe)?),
        UE_BULK => {
            uhci_reserve(sc, 0, 1)?;
            let Some(sqh) = uhci_alloc_sqh(&mut sc.st.lock().d) else {
                return Err(USBD_NOMEM);
            };
            (PipeKind::Bulk, UhciPipeU::Bulk { sqh })
        }
        // The transfer type is two bits: every value is above.
        _ => return Err(USBD_INVAL),
    };

    let ps = UhciPipeSt {
        nexttoggle,
        u,
        ux: UhciXferSt::default(),
    };
    let installed = {
        let mut st = sc.st.lock();
        let id = uhci_pipe_slot(&mut st);
        if let Some(id) = id {
            st.pipes[id as usize] = Some(ps);
            Ok(id)
        } else {
            Err(ps)
        }
    };
    match installed {
        Ok(id) => Ok(Box::new(UhciPipe { sc, kind, id })),
        Err(ps) => {
            uhci_pipe_free_descs(sc, ps.u);
            Err(USBD_NOMEM)
        }
    }
}

// Data structures and routines to emulate the root hub.

/// `uhci_devd`: the root hub's device descriptor (`idVendor` patched in).
const UHCI_DEVD: [u8; USB_DEVICE_DESCRIPTOR_SIZE] = [
    USB_DEVICE_DESCRIPTOR_SIZE as u8,
    UDESC_DEVICE, // type
    0x00,
    0x01,           // USB version
    UDCLASS_HUB,    // class
    UDSUBCLASS_HUB, // subclass
    UDPROTO_FSHUB,  // protocol
    64,             // max packet
    0,
    0, // vendor
    0,
    0, // product
    0x00,
    0x01, // device id
    1,
    2,
    0, // string indices
    1, // # of configurations
];

/// `uhci_confd`.
const UHCI_CONFD: [u8; USB_CONFIG_DESCRIPTOR_SIZE] = [
    USB_CONFIG_DESCRIPTOR_SIZE as u8,
    UDESC_CONFIG,
    (USB_CONFIG_DESCRIPTOR_SIZE + USB_INTERFACE_DESCRIPTOR_SIZE + USB_ENDPOINT_DESCRIPTOR_SIZE)
        as u8,
    0,
    1,
    1,
    0,
    UC_BUS_POWERED | UC_SELF_POWERED,
    0, // max power
];

/// `uhci_ifcd`.
const UHCI_IFCD: [u8; USB_INTERFACE_DESCRIPTOR_SIZE] = [
    USB_INTERFACE_DESCRIPTOR_SIZE as u8,
    UDESC_INTERFACE,
    0,
    0,
    1,
    UICLASS_HUB,
    UISUBCLASS_HUB,
    UIPROTO_FSHUB,
    0,
];

/// `uhci_endpd`.
const UHCI_ENDPD: [u8; USB_ENDPOINT_DESCRIPTOR_SIZE] = [
    USB_ENDPOINT_DESCRIPTOR_SIZE as u8,
    UDESC_ENDPOINT,
    UE_DIR_IN | UHCI_INTR_ENDPT,
    UE_INTERRUPT,
    8,
    0,
    255,
];

/// `uhci_hubd_piix`: the root hub's descriptor, the bytes `USB_HUB_DESCRIPTOR_SIZE` covers
/// (both ports are removable).
const UHCI_HUBD_PIIX: [u8; USB_HUB_DESCRIPTOR_SIZE] = [
    USB_HUB_DESCRIPTOR_SIZE as u8,
    UDESC_HUB,
    2,
    (UHD_PWR_NO_SWITCH | UHD_OC_INDIVIDUAL) as u8,
    0,
    50, // power on to power good
    0,
    0x00, // both ports are removable
];

/// `C(x, y)`: a request and its type, the root hub's switch key.
const fn rq(req: u8, ty: u8) -> u16 {
    (req as u16) | ((ty as u16) << 8)
}

/// The port status register of root port `index` (1 or 2).
fn uhci_port(index: u16) -> Option<usize> {
    match index {
        1 => Some(UHCI_PORTSC1),
        2 => Some(UHCI_PORTSC2),
        _ => None,
    }
}

/// `uhci_portreset(sc, index)`: the port reset, then enabled once its change bits are
/// cleared; `USBD_TIMEOUT` when it never enables.
///
/// The USB hub protocol requires that `SET_FEATURE(PORT_RESET)` also enables the port, and
/// also states that `SET_FEATURE(PORT_ENABLE)` should not be used by the USB subsystem. As we
/// cannot issue a `SET_FEATURE(PORT_ENABLE)` externally, we must ensure that the port will be
/// enabled as part of the reset. On the VT83C572, the port cannot be successfully enabled
/// until the outstanding "port enable change" and "connection status change" events have
/// been reset.
fn uhci_portreset(sc: &Uhci, index: u16) -> UsbdStatus {
    let Some(port) = uhci_port(index) else {
        return USBD_IOERROR;
    };

    let x = urwmask(sc.uread2(port));
    sc.uwrite2(port, x | UHCI_PORTSC_PR);

    uhci_delay_ms(sc, USB_PORT_ROOT_RESET_DELAY);

    let x = urwmask(sc.uread2(port));
    sc.uwrite2(port, x & !UHCI_PORTSC_PR);

    delay(100);

    let x = urwmask(sc.uread2(port));
    sc.uwrite2(port, x | UHCI_PORTSC_PE);

    let mut lim = 10;
    loop {
        lim -= 1;
        if lim <= 0 {
            break;
        }
        uhci_delay_ms(sc, USB_PORT_RESET_DELAY);

        let x = sc.uread2(port);

        if x & UHCI_PORTSC_CCS == 0 {
            // No device is connected (or was disconnected during reset). Consider the port
            // reset. The delay must be long enough to ensure on the initial iteration that
            // the device connection will have been registered. 50ms appears to be
            // sufficient, but 20ms is not.
            break;
        }

        if x & (UHCI_PORTSC_POEDC | UHCI_PORTSC_CSC) != 0 {
            // Port enabled changed and/or connection status changed were set. Reset either
            // or both raised flags (by writing a 1 to that bit), and wait again for state
            // to settle.
            sc.uwrite2(
                port,
                urwmask(x) | (x & (UHCI_PORTSC_POEDC | UHCI_PORTSC_CSC)),
            );
            continue;
        }

        if x & UHCI_PORTSC_PE != 0 {
            // Port is enabled
            break;
        }

        sc.uwrite2(port, urwmask(x) | UHCI_PORTSC_PE);
    }

    if lim <= 0 {
        return USBD_TIMEOUT;
    }

    sc.st.lock().isreset = true;
    USBD_NORMAL_COMPLETION
}

/// The hub port status and change words of a port status register value (`UR_GET_STATUS`
/// of a root port); `isreset` is `sc_isreset`.
pub fn uhci_port_status(x: u16, isreset: bool) -> (u16, u16) {
    let mut status = 0;
    let mut change = 0;
    if x & UHCI_PORTSC_CCS != 0 {
        status |= UPS_CURRENT_CONNECT_STATUS;
    }
    if x & UHCI_PORTSC_CSC != 0 {
        change |= UPS_C_CONNECT_STATUS;
    }
    if x & UHCI_PORTSC_PE != 0 {
        status |= UPS_PORT_ENABLED;
    }
    if x & UHCI_PORTSC_POEDC != 0 {
        change |= UPS_C_PORT_ENABLED;
    }
    if x & UHCI_PORTSC_OCI != 0 {
        status |= UPS_OVERCURRENT_INDICATOR;
    }
    if x & UHCI_PORTSC_OCIC != 0 {
        change |= UPS_C_OVERCURRENT_INDICATOR;
    }
    if x & UHCI_PORTSC_SUSP != 0 {
        status |= UPS_SUSPEND;
    }
    if x & UHCI_PORTSC_LSDA != 0 {
        status |= UPS_LOW_SPEED;
    }
    status |= UPS_PORT_POWER;
    if isreset {
        change |= UPS_C_PORT_RESET;
    }
    (status, change)
}

/// The bytes of a NUL-terminated name, without the NUL.
fn cstr(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

/// A string descriptor's first `n` bytes into `buf` (its length, type, then the UTF-16LE
/// characters).
fn string_bytes(sd: &UsbStringDescriptor, n: usize, buf: &mut [u8]) {
    let bytes = [sd.bLength, sd.bDescriptorType]
        .into_iter()
        .chain(sd.bString.iter().flatten().copied());
    for (d, b) in buf.iter_mut().zip(bytes).take(n) {
        *d = b;
    }
}

/// The root hub's answer to one request (`bRequest`, `bmRequestType`, `wValue`, `wIndex`):
/// the reply's bytes and their count in `buf`, `None` for the C's normal completions that
/// leave `actlen` as it is, or the C's `USBD_IOERROR`. `len` is `wLength`.
#[allow(
    clippy::too_many_lines,
    reason = "the C's one switch over the root hub's requests, kept whole"
)]
fn uhci_root_ctrl_reply(
    sc: &Uhci,
    req: (u8, u8, u16, u16),
    len: usize,
    buf: &mut [u8; 256],
) -> Result<Option<usize>, UsbdStatus> {
    let (b_request, bm_request_type, value, index) = req;
    let mut totlen = 0usize;

    match rq(b_request, bm_request_type) {
        k if k == rq(UR_CLEAR_FEATURE, UT_WRITE_DEVICE)
            || k == rq(UR_CLEAR_FEATURE, UT_WRITE_INTERFACE)
            || k == rq(UR_CLEAR_FEATURE, UT_WRITE_ENDPOINT) =>
        {
            // DEVICE_REMOTE_WAKEUP and ENDPOINT_HALT are no-ops for the integrated root
            // hub.
        }
        k if k == rq(UR_GET_CONFIG, UT_READ_DEVICE) => {
            if len > 0 {
                buf[0] = sc.st.lock().conf;
                totlen = 1;
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_DEVICE) => match (value >> 8) as u8 {
            UDESC_DEVICE => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut devd = UHCI_DEVD;
                devd[8..10].copy_from_slice(&(sc.id_vendor as u16).to_le_bytes());
                let l = len.min(USB_DEVICE_DESCRIPTOR_SIZE);
                buf[..l].copy_from_slice(&devd[..l]);
                totlen = l;
            }
            UDESC_CONFIG => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut at = 0;
                let mut left = len;
                for d in [&UHCI_CONFD[..], &UHCI_IFCD[..], &UHCI_ENDPD[..]] {
                    let l = left.min(d.len());
                    buf[at..at + l].copy_from_slice(&d[..l]);
                    at += l;
                    left -= l;
                }
                totlen = at;
            }
            UDESC_STRING => {
                if len == 0 {
                    return Ok(Some(0));
                }
                buf[0] = 0;
                totlen = 1;
                let s: Option<&[u8]> = match value & 0xff {
                    0 => Some(b"\x01"), // Language table
                    1 => Some(cstr(&sc.vendor)),
                    2 => Some(b"UHCI root hub"),
                    _ => None,
                };
                if let Some(s) = s {
                    let mut sd = UsbStringDescriptor {
                        bLength: 0,
                        bDescriptorType: 0,
                        bString: [[0; 2]; 126],
                    };
                    let l = usbd_str(&mut sd, len as i32, s);
                    totlen = usize::try_from(l).unwrap_or(0);
                    string_bytes(&sd, totlen, buf);
                }
            }
            _ => return Err(USBD_IOERROR),
        },
        k if k == rq(UR_GET_INTERFACE, UT_READ_INTERFACE) => {
            if len > 0 {
                buf[0] = 0;
                totlen = 1;
            }
        }
        k if k == rq(UR_GET_STATUS, UT_READ_DEVICE) => {
            if len > 1 {
                buf[..2].copy_from_slice(&UDS_SELF_POWERED.to_le_bytes());
                totlen = 2;
            }
        }
        k if k == rq(UR_GET_STATUS, UT_READ_INTERFACE)
            || k == rq(UR_GET_STATUS, UT_READ_ENDPOINT) =>
        {
            if len > 1 {
                buf[..2].copy_from_slice(&[0, 0]);
                totlen = 2;
            }
        }
        k if k == rq(UR_SET_ADDRESS, UT_WRITE_DEVICE) => {
            if usize::from(value) >= USB_MAX_DEVICES {
                return Err(USBD_IOERROR);
            }
        }
        k if k == rq(UR_SET_CONFIG, UT_WRITE_DEVICE) => {
            if value != 0 && value != 1 {
                return Err(USBD_IOERROR);
            }
            sc.st.lock().conf = value as u8;
        }
        k if k == rq(UR_SET_DESCRIPTOR, UT_WRITE_DEVICE) => {}
        k if k == rq(UR_SET_FEATURE, UT_WRITE_DEVICE)
            || k == rq(UR_SET_FEATURE, UT_WRITE_INTERFACE)
            || k == rq(UR_SET_FEATURE, UT_WRITE_ENDPOINT) =>
        {
            return Err(USBD_IOERROR);
        }
        k if k == rq(UR_SET_INTERFACE, UT_WRITE_INTERFACE) => {}
        k if k == rq(UR_SYNCH_FRAME, UT_WRITE_ENDPOINT) => {}
        // Hub requests
        k if k == rq(UR_CLEAR_FEATURE, UT_WRITE_CLASS_DEVICE) => {}
        k if k == rq(UR_CLEAR_FEATURE, UT_WRITE_CLASS_OTHER) => {
            let port = uhci_port(index).ok_or(USBD_IOERROR)?;
            let x = urwmask(sc.uread2(port));
            match i32::from(value) {
                UHF_PORT_ENABLE => sc.uwrite2(port, x & !UHCI_PORTSC_PE),
                UHF_PORT_SUSPEND => sc.uwrite2(port, x & !UHCI_PORTSC_SUSP),
                UHF_PORT_RESET => sc.uwrite2(port, x & !UHCI_PORTSC_PR),
                UHF_C_PORT_CONNECTION => sc.uwrite2(port, x | UHCI_PORTSC_CSC),
                UHF_C_PORT_ENABLE => sc.uwrite2(port, x | UHCI_PORTSC_POEDC),
                UHF_C_PORT_OVER_CURRENT => sc.uwrite2(port, x | UHCI_PORTSC_OCIC),
                UHF_C_PORT_RESET => {
                    sc.st.lock().isreset = false;
                    return Ok(None);
                }
                // UHF_PORT_CONNECTION, UHF_PORT_OVER_CURRENT, UHF_PORT_POWER,
                // UHF_PORT_LOW_SPEED, UHF_C_PORT_SUSPEND and the rest.
                _ => return Err(USBD_IOERROR),
            }
        }
        k if k == rq(UR_GET_BUS_STATE, UT_READ_CLASS_OTHER) => {
            let port = uhci_port(index).ok_or(USBD_IOERROR)?;
            if len > 0 {
                buf[0] = ((sc.uread2(port) & UHCI_PORTSC_LS) >> UHCI_PORTSC_LS_SHIFT) as u8;
                totlen = 1;
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_CLASS_DEVICE) => {
            if value & 0xff != 0 {
                return Err(USBD_IOERROR);
            }
            let l = len.min(USB_HUB_DESCRIPTOR_SIZE);
            buf[..l].copy_from_slice(&UHCI_HUBD_PIIX[..l]);
            totlen = l;
        }
        k if k == rq(UR_GET_STATUS, UT_READ_CLASS_DEVICE) => {
            if len != 4 {
                return Err(USBD_IOERROR);
            }
            buf[..len].fill(0);
            totlen = len;
        }
        k if k == rq(UR_GET_STATUS, UT_READ_CLASS_OTHER) => {
            let port = uhci_port(index).ok_or(USBD_IOERROR)?;
            if len != 4 {
                return Err(USBD_IOERROR);
            }
            let x = sc.uread2(port);
            let isreset = sc.st.lock().isreset;
            let (status, change) = uhci_port_status(x, isreset);
            buf[..2].copy_from_slice(&status.to_le_bytes());
            buf[2..4].copy_from_slice(&change.to_le_bytes());
            totlen = 4;
        }
        k if k == rq(UR_SET_DESCRIPTOR, UT_WRITE_CLASS_DEVICE) => {
            return Err(USBD_IOERROR);
        }
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_DEVICE) => {}
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_OTHER) => {
            let port = uhci_port(index).ok_or(USBD_IOERROR)?;
            match i32::from(value) {
                UHF_PORT_ENABLE => {
                    let x = urwmask(sc.uread2(port));
                    sc.uwrite2(port, x | UHCI_PORTSC_PE);
                }
                UHF_PORT_SUSPEND => {
                    let x = urwmask(sc.uread2(port));
                    sc.uwrite2(port, x | UHCI_PORTSC_SUSP);
                }
                UHF_PORT_RESET => {
                    let err = uhci_portreset(sc, index);
                    return if err == USBD_NORMAL_COMPLETION {
                        Ok(None)
                    } else {
                        Err(err)
                    };
                }
                // Pretend we turned on power (UHF_PORT_POWER); accept, but do nothing
                // (UHF_PORT_DISOWN_TO_1_1).
                UHF_PORT_POWER | UHF_PORT_DISOWN_TO_1_1 => return Ok(None),
                // UHF_C_PORT_CONNECTION, UHF_C_PORT_ENABLE, UHF_C_PORT_OVER_CURRENT,
                // UHF_PORT_CONNECTION, UHF_PORT_OVER_CURRENT, UHF_PORT_LOW_SPEED,
                // UHF_C_PORT_SUSPEND, UHF_C_PORT_RESET and the rest.
                _ => return Err(USBD_IOERROR),
            }
        }
        _ => return Err(USBD_IOERROR),
    }
    Ok(Some(totlen))
}

/// `uhci_root_ctrl_start(xfer)`: simulate a hardware hub by handling all the necessary
/// requests: the reply copied into the transfer's buffer (at most `wLength` and the
/// buffer), the transfer completed at once.
fn uhci_root_ctrl_start(sc: &Uhci, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0 {
        kpanic(format_args!("uhci_root_ctrl_start: not a request"));
    }

    let req = xfer.request();
    let len = usize::from(ugetw(req.wLength));
    let key = (
        req.bRequest,
        req.bmRequestType,
        ugetw(req.wValue),
        ugetw(req.wIndex),
    );

    let mut buf = [0u8; 256];
    let err = match uhci_root_ctrl_reply(sc, key, len, &mut buf) {
        Ok(Some(totlen)) => {
            if totlen > 0 {
                let mut og = xfer.owned.lock();
                if let Some(d) = og.dmabuf.as_mut() {
                    let n = totlen.min(len).min(d.len());
                    d.copy_in(0, &buf[..n]);
                }
            }
            xfer.actlen.set(totlen as u32);
            USBD_NORMAL_COMPLETION
        }
        Ok(None) => USBD_NORMAL_COMPLETION,
        Err(e) => e,
    };
    xfer.status.set(err);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
    err
}

/// `uhci_root_intr_abort(xfer)`: the poll stopped, the kept transfer forgotten and
/// cancelled.
fn uhci_root_intr_abort(sc: &Uhci, xfer: &XferRef) {
    sc.root_intr.del();
    let old = sc.st.lock().intrxfer.take();
    drop(old);

    xfer.status.set(USBD_CANCELLED);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
}

/// `uhci_root_intr_start(xfer)`: the transfer kept for the next port change, the poll
/// armed.
fn uhci_root_intr_start(sc: &'static Uhci, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    sc.st.lock().intrxfer = Some(xfer.clone());
    Pin::static_ref(&sc.root_intr).add_msec(255);

    USBD_IN_PROGRESS
}

/// `uhci_root_intr_done(xfer)`: the poll armed again for a repeating pipe.
fn uhci_root_intr_done(sc: &'static Uhci, p: &PipeRef) {
    if p.repeat() {
        Pin::static_ref(&sc.root_intr).add_msec(255);
    }
}

impl UsbBus for UhciBus {
    fn open_pipe(&self, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
        uhci_open(self.0, pipe)
    }

    fn dev_setaddr(&self, dev: &DeviceRef, addr: i32) -> i32 {
        usbd_set_address(dev, addr)
    }

    fn soft_intr(&self) {
        uhci_softintr(self.0);
    }

    fn do_poll(&self) {
        uhci_poll(self.0);
    }

    fn allocx(&self) -> Option<XferRef> {
        usbd_xfer_pool_get(&UHCIXFER)
    }

    fn freex(&self, x: XferRef) {
        drop(x);
    }
}

impl UsbPipe for UhciPipe {
    fn transfer(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        if self.kind == PipeKind::Isoc {
            return uhci_device_isoc_transfer(self.sc, self, p, x);
        }
        // Insert last in queue.
        let err = usb_insert_transfer(x);
        if err != USBD_NORMAL_COMPLETION {
            return err;
        }
        // Pipe isn't running (otherwise err would be USBD_INPROG), so start it first.
        match usbd_pipe_first(p) {
            Some(first) => self.start(p, &first),
            None => kpanic(format_args!("uhci: a pipe's queue empty after an insert")),
        }
    }

    fn start(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        match self.kind {
            PipeKind::RootCtrl => uhci_root_ctrl_start(self.sc, x),
            PipeKind::RootIntr => uhci_root_intr_start(self.sc, x),
            PipeKind::Ctrl => uhci_device_ctrl_start(self.sc, self, p, x),
            PipeKind::Intr => uhci_device_intr_start(self.sc, self, x),
            PipeKind::Bulk => uhci_device_bulk_start(self.sc, self, x),
            PipeKind::Isoc => uhci_device_isoc_start(self.sc, self, x),
        }
    }

    fn abort(&self, p: &PipeRef, x: &XferRef) {
        match self.kind {
            // Nothing to do, all transfers are synchronous.
            PipeKind::RootCtrl => {}
            PipeKind::RootIntr => uhci_root_intr_abort(self.sc, x),
            PipeKind::Intr => {
                kassert!(
                    !p.repeat()
                        || p.lock()
                            .intrxfer
                            .as_ref()
                            .is_some_and(|i| XferRef::ptr_eq(i, x))
                );
                uhci_abort_xfer(self.sc, self, x, USBD_CANCELLED);
            }
            PipeKind::Ctrl | PipeKind::Bulk => uhci_abort_xfer(self.sc, self, x, USBD_CANCELLED),
            PipeKind::Isoc => uhci_device_isoc_abort(self.sc, self, x),
        }
    }

    fn close(&self, p: &PipeRef) {
        match self.kind {
            PipeKind::RootCtrl | PipeKind::RootIntr => {}
            PipeKind::Ctrl => uhci_device_ctrl_close(self.sc, self),
            PipeKind::Intr => uhci_device_intr_close(self.sc, self),
            PipeKind::Bulk => uhci_device_bulk_close(self.sc, self, p),
            PipeKind::Isoc => uhci_device_isoc_close(self.sc, self),
        }
    }

    fn cleartoggle(&self, _p: &PipeRef) {
        if matches!(self.kind, PipeKind::Intr | PipeKind::Bulk) {
            uhci_device_clear_toggle(self.sc, self);
        }
    }

    fn done(&self, p: &PipeRef, x: &XferRef) {
        match self.kind {
            PipeKind::RootCtrl => {}
            PipeKind::RootIntr => uhci_root_intr_done(self.sc, p),
            PipeKind::Ctrl => uhci_device_ctrl_done(self.sc, self, x),
            PipeKind::Intr => uhci_device_intr_done(self.sc, self, p, x),
            PipeKind::Bulk => uhci_device_bulk_done(self.sc, self, x),
            PipeKind::Isoc => uhci_device_isoc_done(self.sc, self, x),
        }
    }
}

const _: () = {
    // A chunk is a whole number of descriptors, which `DmaBuf::split` can carve.
    assert!(UHCI_STD_CHUNK <= hal::dev::dma::DMA_CHUNKS_MAX);
    assert!(UHCI_SQH_CHUNK <= hal::dev::dma::DMA_CHUNKS_MAX);
    // The frame list's links are 32-bit.
    assert!(UHCI_FRAMELIST_COUNT * size_of::<u32>() == UHCI_FRAMELIST_ALIGN);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::dev::usb::uhcireg::{UHCI_TD_PID_IN, UHCI_TD_PID_OUT};

    #[test]
    fn root_hub_descriptors() {
        assert_eq!(UHCI_DEVD.len(), USB_DEVICE_DESCRIPTOR_SIZE);
        assert_eq!(&UHCI_DEVD[..4], &[18, UDESC_DEVICE, 0x00, 0x01]);
        assert_eq!(&UHCI_CONFD[2..4], &[9 + 9 + 7, 0]);
        assert_eq!(UHCI_ENDPD[2], 0x81);
        assert_eq!(UHCI_ENDPD[6], 255);
        // Two ports, no power switching, individual over-current, 50 * 2 ms to power good.
        assert_eq!(
            &UHCI_HUBD_PIIX[..6],
            &[USB_HUB_DESCRIPTOR_SIZE as u8, UDESC_HUB, 2, 0x0a, 0, 50]
        );
    }

    #[test]
    fn port_status_words() {
        // QEMU's port with a full speed device after the reset: connected, enabled, with the
        // connect change still set.
        let (st, ch) = uhci_port_status(UHCI_PORTSC_CCS | UHCI_PORTSC_CSC | UHCI_PORTSC_PE, true);
        assert_eq!(
            st,
            UPS_CURRENT_CONNECT_STATUS | UPS_PORT_ENABLED | UPS_PORT_POWER
        );
        assert_eq!(ch, UPS_C_CONNECT_STATUS | UPS_C_PORT_RESET);
        // A low speed device, over-current, suspended; power is always reported.
        let (st, ch) = uhci_port_status(
            UHCI_PORTSC_LSDA | UHCI_PORTSC_OCI | UHCI_PORTSC_OCIC | UHCI_PORTSC_SUSP,
            false,
        );
        assert_eq!(
            st,
            UPS_LOW_SPEED | UPS_OVERCURRENT_INDICATOR | UPS_SUSPEND | UPS_PORT_POWER
        );
        assert_eq!(ch, UPS_C_OVERCURRENT_INDICATOR);
        assert_eq!(uhci_port_status(0, false), (UPS_PORT_POWER, 0));
    }

    #[test]
    fn interrupt_schedule_offset() {
        // An empty schedule: offset 0.
        assert_eq!(uhci_best_offset(|_| 0, 8, 16), 0);
        // Frames 0, 8, 16, ... busy: the next offset wins.
        assert_eq!(uhci_best_offset(|f| u32::from(f % 8 == 0), 8, 16), 1);
        // Every offset of a 4 ms pipe but 3 has a pipe: offset 3.
        assert_eq!(uhci_best_offset(|f| u32::from(f % 4 != 3), 4, 32), 3);
        // ival 128: one QH, the first frame with the least bandwidth.
        assert_eq!(uhci_best_offset(|f| if f == 5 { 0 } else { 2 }, 128, 1), 5);
        assert_eq!(vframe_mod(130), 2);
    }

    #[test]
    fn chain_shapes_follow_the_packet_size() {
        // (len, mps, flags, ntd, last TD's length): uhci_alloc_std_chain's arithmetic.
        let short = USBD_FORCE_SHORT_XFER;
        for (len, mps, flags, ntd, last) in [
            (0, 64, 0, 1, 0),       // a zero length forces one empty packet
            (1, 64, 0, 1, 1),       //
            (64, 64, 0, 1, 64),     // exactly one packet
            (64, 64, short, 2, 0),  // and a forced short one after it
            (100, 64, 0, 2, 36),    //
            (128, 8, 0, 16, 8),     // a low speed endpoint
            (129, 8, short, 17, 1), // a remainder needs no extra packet
            (1023, 1023, 0, 1, 1023),
        ] {
            let (n, l, f) = uhci_chain_shape(len, mps, flags);
            assert_eq!((n, l), (ntd, last), "{len} {mps} {flags}");
            assert_eq!(f & short != 0, len == 0 || flags & short != 0);
        }
    }

    #[test]
    fn chain_toggles_alternate_from_the_pipes_toggle() {
        // The first TD carries the pipe's toggle, the last one flip per TD after it, and
        // the pipe's next toggle is the last TD's flipped.
        for (next, ntd, last, after) in [
            (0, 1, 0, 1),
            (1, 1, 1, 0),
            (0, 2, 1, 0),
            (1, 2, 0, 1),
            (0, 3, 0, 1),
            (1, 4, 0, 1),
        ] {
            assert_eq!(uhci_chain_toggles(next, ntd), (last, after), "{next} {ntd}");
            // Building from the end, flipping once per TD, reaches the pipe's toggle.
            let mut tog = last;
            for _ in 1..ntd {
                tog ^= 1;
            }
            assert_eq!(tog, next, "{next} {ntd}");
        }
    }

    /// A TD's status and token as the controller leaves them.
    fn td(status: u32, pid: u32, maxlen: u32, dt: u32) -> (u32, u32) {
        let tok = match pid {
            UHCI_TD_PID_SETUP => uhci_td_setup(maxlen, 0, 1),
            UHCI_TD_PID_IN => uhci_td_in(maxlen, 0x81, 1, dt),
            _ => uhci_td_out(maxlen, 0x01, 1, dt),
        };
        (status, tok)
    }

    /// `actlen` as the controller writes it (n - 1, 0x7ff for none).
    fn done(n: u32) -> u32 {
        n.wrapping_sub(1) & 0x7ff
    }

    fn walk(tds: &[(u32, u32)]) -> impl FnMut() -> Option<(u32, u32)> + '_ {
        let mut it = tds.iter().copied();
        move || it.next()
    }

    #[test]
    fn a_chain_says_its_length_status_and_toggle() {
        let a = UHCI_TD_ACTIVE;
        // (TDs, actlen, status, the left over TD's toggle).
        let table: [(Vec<(u32, u32)>, u32, UsbdStatus, Option<u32>); 7] = [
            // Two full packets and a short one.
            (
                vec![
                    td(done(64), UHCI_TD_PID_IN, 64, 0),
                    td(done(64), UHCI_TD_PID_IN, 64, 1),
                    td(done(10), UHCI_TD_PID_IN, 64, 0),
                ],
                138,
                USBD_NORMAL_COMPLETION,
                None,
            ),
            // A short packet stops the chain: the next TD is still active, its toggle
            // is the pipe's next.
            (
                vec![
                    td(done(5) | UHCI_TD_SPD, UHCI_TD_PID_IN, 64, 0),
                    td(a, UHCI_TD_PID_IN, 64, 1),
                ],
                5,
                USBD_NORMAL_COMPLETION,
                Some(1),
            ),
            // A stall is a stall, its bytes counted.
            (
                vec![
                    td(done(64), UHCI_TD_PID_OUT, 64, 0),
                    td(done(0) | UHCI_TD_STALLED, UHCI_TD_PID_OUT, 64, 1),
                ],
                64,
                USBD_STALLED,
                None,
            ),
            // A stall with babble is an I/O error.
            (
                vec![td(
                    done(0) | UHCI_TD_STALLED | crate::dev::usb::uhcireg::UHCI_TD_BABBLE,
                    UHCI_TD_PID_IN,
                    8,
                    0,
                )],
                0,
                USBD_IOERROR,
                None,
            ),
            // The SETUP stage's bytes are not counted; its CRC/timeout beside a stall or a
            // NAK is not an error of its own (UHCI 3.2.2).
            (
                vec![
                    td(done(8), UHCI_TD_PID_SETUP, 8, 0),
                    td(done(18), UHCI_TD_PID_IN, 64, 1),
                    td(done(0), UHCI_TD_PID_OUT, 0, 1),
                ],
                18,
                USBD_NORMAL_COMPLETION,
                None,
            ),
            (
                vec![td(
                    done(0) | UHCI_TD_STALLED | UHCI_TD_CRCTO,
                    UHCI_TD_PID_SETUP,
                    8,
                    0,
                )],
                0,
                USBD_STALLED,
                None,
            ),
            // A CRC/timeout on a data stage stays an error.
            (
                vec![td(done(0) | UHCI_TD_CRCTO, UHCI_TD_PID_IN, 64, 0)],
                0,
                USBD_IOERROR,
                None,
            ),
        ];
        for (i, (tds, actlen, status, left)) in table.iter().enumerate() {
            let (l, s, t) = uhci_td_outcome(walk(tds));
            assert_eq!(
                (l, s, t.map(uhci_td_get_dt)),
                (*actlen, *status, *left),
                "row {i}"
            );
        }
    }

    #[test]
    fn a_chain_with_its_last_td_active_is_done_only_on_a_stall_or_a_short_packet() {
        let a = UHCI_TD_ACTIVE;
        // The TDs before the last one.
        for (tds, want) in [
            (vec![td(a, UHCI_TD_PID_IN, 64, 0)], false),
            (vec![td(done(64), UHCI_TD_PID_IN, 64, 0)], false),
            (
                vec![
                    td(done(64), UHCI_TD_PID_IN, 64, 0),
                    td(a, UHCI_TD_PID_IN, 64, 1),
                ],
                false,
            ),
            (
                vec![td(done(0) | UHCI_TD_STALLED, UHCI_TD_PID_IN, 64, 0)],
                true,
            ),
            // Short, and the transfer accepts it.
            (
                vec![td(done(10) | UHCI_TD_SPD, UHCI_TD_PID_IN, 64, 0)],
                true,
            ),
            // Short without SPD: the controller goes on.
            (vec![td(done(10), UHCI_TD_PID_IN, 64, 0)], false),
            // A full packet with SPD is not short.
            (
                vec![td(done(64) | UHCI_TD_SPD, UHCI_TD_PID_IN, 64, 0)],
                false,
            ),
            (vec![], false),
        ] {
            assert_eq!(uhci_chain_done(walk(&tds)), want, "{tds:x?}");
        }
    }

    #[test]
    fn root_requests_name_their_key_as_the_c() {
        assert_eq!(rq(UR_GET_STATUS, UT_READ_CLASS_OTHER), 0xa300);
        assert_eq!(uhci_port(1), Some(UHCI_PORTSC1));
        assert_eq!(uhci_port(2), Some(UHCI_PORTSC2));
        assert_eq!(uhci_port(0), None);
        assert_eq!(uhci_port(3), None);
        assert_eq!(cstr(b"Intel\0\0"), b"Intel");
    }

    // The controller below is a page of host memory mapped with `km::map_device` (xhci's
    // tests): a register reads back what was last written, so the reset's bit never clears
    // (`uhci_reset` says so and goes on) and the halted bit never sets (`uhci_run` finds the
    // controller running at once). The device and its pipes are usbdi's fake controller's
    // (`fake_hc`), the descriptors `FakeDmaTag`'s host pages; the thread is cold, so the
    // delays spin.

    const PAGE: usize = 4096;

    fn device_frame() -> sysdefs::base::types::Paddr {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE]);
        let p = std::boxed::Box::into_raw(std::boxed::Box::new(DevPage([0; PAGE])));
        sysdefs::base::types::Paddr::new(p.expose_provenance())
    }

    /// An initialised controller, a full speed device at address 5 on usbdi's fake bus,
    /// and the test's locks.
    struct Fx {
        sc: &'static Uhci,
        a: crate::dev::usb::usbdi::fake_hc::Attached,
        _m: std::sync::MutexGuard<'static, ()>,
        _g: std::sync::MutexGuard<'static, ()>,
    }

    fn fixture() -> Fx {
        fixture_over(|| {
            hal::dev::regs::BusRegs::Mem(
                crate::vm::km::map_device(device_frame(), PAGE, hal::dev::mmio::DevCache::Device)
                    .unwrap(),
            )
        })
    }

    /// [`fixture`] of a controller whose registers are what `regs` gives.
    fn fixture_over(
        regs: impl FnOnce() -> hal::dev::regs::BusRegs<crate::dev::usb::uhcivar::UhciRegs>,
    ) -> Fx {
        use crate::dev::usb::usbdi::fake_hc::{self, FakeHc};
        let g = fake_hc::serialize();
        let m = crate::testutil::pages_install(4 << 20);
        crate::testutil::kernel_maps_install();
        crate::testutil::set_cold(true);
        crate::dev::usb::usb_mem::usb_mem_test_reset();
        let regs = regs();
        let a = fake_hc::attach(FakeHc::make());
        a.dev.depth.set(1);
        a.dev.address.set(5);
        a.dev.speed.set(sysdefs::dev::usb::usb::USB_SPEED_FULL);
        let tag: &'static dyn crate::dev::bus_dma::DmaTag = Box::leak(Box::new(a.tag));
        let mut xname = [0u8; 16];
        xname[..5].copy_from_slice(b"uhci0");
        let mut vendor = [0u8; 32];
        vendor[..5].copy_from_slice(b"Intel");
        let sc: &'static Uhci = Box::leak(Box::new(Uhci::new(regs, &xname, &vendor, 0x8086, tag)));
        assert_eq!(
            uhci_init(sc, crate::dev::usb::usbdivar::USBREV_1_0),
            USBD_NORMAL_COMPLETION
        );
        Fx {
            sc,
            a,
            _m: m,
            _g: g,
        }
    }

    /// The controller behind I/O ports (amd64's I/O BAR) is initialised as the one in memory is:
    /// the SOF timing it had is put back after the reset, the frame list's address is written as
    /// one 32-bit port, and the interrupts are on.
    #[test]
    fn a_controller_behind_ports_starts() {
        use crate::dev::usb::uhcireg::{UHCI_FLBASEADDR, UHCI_INTR, UHCI_SOF};
        use hal::dev::pio::{peek, poke, port_test_reset, written};

        const BASE: u16 = 0xc040;
        let fx = fixture_over(|| {
            port_test_reset();
            // Nothing halted, nothing running, a SOF timing of the firmware's.
            (0..0x20).for_each(|p| poke(BASE + p, 0));
            poke(BASE + UHCI_SOF as u16, 0x40);
            hal::dev::regs::BusRegs::Port(crate::dev::pio::map(BASE.into(), 0x20).unwrap())
        });
        assert_eq!(fx.sc.uread1(UHCI_SOF), 0x40);
        assert_eq!(peek(BASE + UHCI_SOF as u16), 0x40);
        let list = BASE + UHCI_FLBASEADDR as u16;
        let lists: std::vec::Vec<u32> = written()
            .into_iter()
            .filter(|&(port, _)| port == list)
            .map(|(_, v)| v)
            .collect();
        assert!(matches!(lists[..], [at] if at != 0 && at.is_multiple_of(PAGE as u32)));
        assert_ne!(fx.sc.uread2(UHCI_INTR), 0);
    }

    /// Pipe `addr` of the fake device opened on the controller, and its method table.
    fn open(fx: &Fx, addr: u8, kind: PipeKind) -> (PipeRef, UhciPipe) {
        let p = crate::dev::usb::usbdi::usbd_open_pipe(&fx.a.iface, addr, 0).unwrap();
        let _m = uhci_open(fx.sc, &p).unwrap();
        let id = (fx.sc.st.lock().pipes.len() - 1) as u32;
        (
            p,
            UhciPipe {
                sc: fx.sc,
                kind,
                id,
            },
        )
    }

    /// A transfer of `len` bytes on `p`, with the buffer `usbd_transfer` would give it.
    fn xfer(fx: &Fx, p: &PipeRef, len: u32, flags: u16) -> XferRef {
        let x = crate::dev::usb::usbdi::usbd_alloc_xfer(&fx.a.dev).unwrap();
        crate::dev::usb::usbdi::usbd_setup_xfer(&x, p, None, len, flags, 0, None);
        if len != 0 {
            crate::dev::usb::usbdi::usbd_alloc_buffer(&x, len).unwrap();
        }
        x
    }

    /// The device's default pipe opened on the controller, and its method table.
    fn open_ctrl(fx: &Fx) -> (PipeRef, UhciPipe) {
        let p = fx.a.dev.default_pipe().unwrap();
        let _m = uhci_open(fx.sc, &p).unwrap();
        let id = (fx.sc.st.lock().pipes.len() - 1) as u32;
        let kind = PipeKind::Ctrl;
        (
            p,
            UhciPipe {
                sc: fx.sc,
                kind,
                id,
            },
        )
    }

    /// An isochronous IN endpoint (0x84, 192-byte packets) of the device, its pipe opened on
    /// the controller, and its method table.
    fn open_isoc(fx: &Fx) -> (PipeRef, UhciPipe) {
        use sysdefs::dev::usb::usb::{UDESC_ENDPOINT, UE_ISOCHRONOUS, UsbEndpointDescriptor};
        let ed = UsbEndpointDescriptor {
            bLength: 7,
            bDescriptorType: UDESC_ENDPOINT,
            bEndpointAddress: 0x84,
            bmAttributes: UE_ISOCHRONOUS,
            wMaxPacketSize: [0xc0, 0],
            bInterval: 1,
        };
        let ep = crate::dev::usb::usbdivar::UsbdEndpoint::alloc(&ed, None).unwrap();
        let p = crate::dev::usb::usb_subr::usbd_setup_pipe(&fx.a.dev, None, &ep, 0).unwrap();
        let _m = uhci_open(fx.sc, &p).unwrap();
        let id = (fx.sc.st.lock().pipes.len() - 1) as u32;
        let kind = PipeKind::Isoc;
        (
            p,
            UhciPipe {
                sc: fx.sc,
                kind,
                id,
            },
        )
    }

    /// An isochronous transfer of the frames `lens` on `p`, with its buffer.
    fn isoc_xfer(fx: &Fx, p: &PipeRef, lens: &[u16]) -> XferRef {
        use crate::dev::usb::usbdi::{usbd_alloc_buffer, usbd_alloc_xfer, usbd_setup_isoc_xfer};
        let x = usbd_alloc_xfer(&fx.a.dev).unwrap();
        let fr = hal::mem::malloc::MArray::new(
            crate::dev::usb::usbdivar::M_USB,
            hal::mem::malloc::M_NOWAIT,
            lens.len(),
            |i| lens[i],
        )
        .unwrap();
        usbd_setup_isoc_xfer(&x, p, None, fr, 0, None);
        let total: u32 = lens.iter().map(|&l| u32::from(l)).sum();
        usbd_alloc_buffer(&x, total).unwrap();
        x
    }

    /// The chain from TD `std`: each TD's status and token.
    fn chain(d: &Descs, mut std: Option<TdId>) -> Vec<(u32, u32)> {
        let mut v = Vec::new();
        while let Some(s) = std {
            let t = d.td_ref(s);
            v.push((t.get(UHCI_TD_STATUS), t.get(UHCI_TD_TOKEN)));
            std = t.link_std();
        }
        v
    }

    #[test]
    fn init_builds_the_frame_list_and_the_dummy_queues() {
        let fx = fixture();
        assert_eq!(fx.sc.uread2(UHCI_CMD), UHCI_CMD_MAXP | UHCI_CMD_RS);
        assert_eq!(
            fx.sc.uread2(UHCI_INTR),
            UHCI_INTR_TOCRCIE | UHCI_INTR_RIE | UHCI_INTR_IOCE | UHCI_INTR_SPIE
        );
        assert_eq!(fx.sc.suspend.load(Ordering::Relaxed), DVACT_RESUME);

        let st = fx.sc.st.lock();
        let d = &st.d;
        let s = st.s.as_ref().unwrap();
        let qh = |q: QhId| d.qh_ref(q).physaddr | UHCI_PTR_QH;
        // Every frame points at its virtual frame's dummy TD, which leads to its QH, which
        // leads to the control queue.
        for j in 0..UHCI_FRAMELIST_COUNT {
            let vf = &s.vframes[j % UHCI_VFRAMELIST_COUNT];
            let entry = u32::from_le(s.frames.read::<u32>(j * size_of::<u32>()));
            assert_eq!(entry, d.td_ref(vf.htd).physaddr, "frame {j}");
        }
        for vf in &s.vframes {
            let t = d.td_ref(vf.htd);
            assert_eq!(t.get(UHCI_TD_LINK), qh(vf.hqh));
            assert_eq!(t.get(UHCI_TD_STATUS), UHCI_TD_IOS);
            assert_eq!((vf.etd, vf.eqh, vf.bandwidth), (vf.htd, vf.hqh, 0));
            let q = d.qh_ref(vf.hqh);
            assert_eq!(q.hlink, Some(s.lctl_start));
            assert_eq!(q.get(UHCI_QH_HLINK), qh(s.lctl_start));
            assert_eq!(q.get(UHCI_QH_ELINK), UHCI_PTR_T);
        }
        // Low speed control, then high speed control, then bulk, then the last QH, whose
        // element is the inactive TD and which ends the list until a bulk transfer loops it.
        for (a, b) in [
            (s.lctl_start, s.hctl_start),
            (s.hctl_start, s.bulk_start),
            (s.bulk_start, s.last_qh),
        ] {
            assert_eq!(d.qh_ref(a).hlink, Some(b));
            assert_eq!(d.qh_ref(a).get(UHCI_QH_HLINK), qh(b));
        }
        let last = d.qh_ref(s.last_qh);
        assert_eq!((last.hlink, last.get(UHCI_QH_HLINK)), (None, UHCI_PTR_T));
        let ltd = last.elink.unwrap();
        assert_eq!(
            last.get(UHCI_QH_ELINK),
            d.td_ref(ltd).physaddr | UHCI_PTR_TD
        );
        assert_eq!(d.td_ref(ltd).get(UHCI_TD_STATUS), 0);
        // 129 TDs and 132 QHs out of two chunks of each.
        assert_eq!(d.nfreetds, 2 * UHCI_STD_CHUNK - 1 - UHCI_VFRAMELIST_COUNT);
        assert_eq!(d.nfreeqhs, 2 * UHCI_SQH_CHUNK - 4 - UHCI_VFRAMELIST_COUNT);
    }

    #[test]
    fn a_bulk_transfer_hangs_its_chain_and_is_done_by_its_tds() {
        let fx = fixture();
        let (p, pm) = open(&fx, 0x81, PipeKind::Bulk);
        let nfree = fx.sc.st.lock().d.nfreetds;
        // 1100 bytes in packets of 512: three TDs, the last of 76.
        let x = xfer(&fx, &p, 1100, 0);
        assert_eq!(uhci_device_bulk_start(fx.sc, &pm, &x), USBD_IN_PROGRESS);

        let mut st = fx.sc.st.lock();
        let (sqh, start, end) = {
            let ps = st.pipes[pm.id as usize].as_ref().unwrap();
            let UhciPipeU::Bulk { sqh } = ps.u else {
                panic!("not bulk")
            };
            assert_eq!(ps.nexttoggle, 1);
            (sqh, ps.ux.stdstart, ps.ux.stdend)
        };
        assert_eq!(st.intrhead, vec![pm.id]);
        assert_eq!(st.loops, 1);
        {
            let d = &st.d;
            let s = st.s.as_ref().unwrap();
            // The pipe's QH after the bulk dummy, before the last QH, which loops back to
            // high speed control.
            assert_eq!(s.bulk_end, sqh);
            assert_eq!(d.qh_ref(s.bulk_start).hlink, Some(sqh));
            assert_eq!(d.qh_ref(sqh).hlink, Some(s.last_qh));
            assert_eq!(
                d.qh_ref(s.last_qh).get(UHCI_QH_HLINK),
                d.qh_ref(s.hctl_start).physaddr | UHCI_PTR_QH
            );
            assert_eq!(d.qh_ref(sqh).elink, start);
            assert_eq!(
                d.qh_ref(sqh).get(UHCI_QH_ELINK),
                d.td_ref(start.unwrap()).physaddr | UHCI_PTR_TD
            );
            let tds = chain(d, start);
            let active = uhci_td_zero_actlen(uhci_td_set_errcnt(3) | UHCI_TD_ACTIVE);
            assert_eq!(
                tds,
                vec![
                    (active, uhci_td_in(512, 0x81, 5, 0)),
                    (active, uhci_td_in(512, 0x81, 5, 1)),
                    (active | UHCI_TD_IOC, uhci_td_in(76, 0x81, 5, 0)),
                ]
            );
            assert_eq!(d.nfreetds, nfree - 3);
        }
        // Nothing is done while the TDs are active.
        assert!(uhci_check_intr(&mut st, pm.id).is_none());

        // The controller ran the three packets.
        let mut std = start;
        for n in [512, 512, 76] {
            let t = st.d.td(std.unwrap());
            t.set(UHCI_TD_STATUS, done(n) | UHCI_TD_IOC);
            std = t.link_std();
        }
        assert_eq!(std, None);
        assert_eq!(st.d.td_ref(end.unwrap()).link, None);
        let y = uhci_check_intr(&mut st, pm.id).unwrap();
        assert!(XferRef::ptr_eq(&x, &y));
        assert_eq!(
            (x.actlen.get(), x.status.get()),
            (1100, USBD_NORMAL_COMPLETION)
        );
        drop(st);

        // Its done takes the QH out of the bulk queue and gives the TDs back.
        uhci_device_bulk_done(fx.sc, &pm, &x);
        let st = fx.sc.st.lock();
        let s = st.s.as_ref().unwrap();
        assert!(st.intrhead.is_empty());
        assert_eq!(st.loops, 0);
        assert_eq!(s.bulk_end, s.bulk_start);
        assert_eq!(st.d.qh_ref(s.bulk_start).hlink, Some(s.last_qh));
        assert_eq!(st.d.qh_ref(s.last_qh).get(UHCI_QH_HLINK), UHCI_PTR_T);
        assert_eq!(st.d.nfreetds, nfree);
    }

    #[test]
    fn a_stall_in_the_middle_ends_the_transfer_and_keeps_the_toggle() {
        let fx = fixture();
        let (p, pm) = open(&fx, 0x02, PipeKind::Bulk);
        let x = xfer(&fx, &p, 1024, 0);
        assert_eq!(uhci_device_bulk_start(fx.sc, &pm, &x), USBD_IN_PROGRESS);

        let mut st = fx.sc.st.lock();
        let start = st.pipes[pm.id as usize].as_ref().unwrap().ux.stdstart;
        assert_eq!(
            chain(&st.d, start)
                .iter()
                .map(|&(_, tok)| tok)
                .collect::<Vec<_>>(),
            vec![uhci_td_out(512, 0x02, 5, 0), uhci_td_out(512, 0x02, 5, 1)]
        );
        // The first packet stalled; the second is still active.
        st.d.td(start.unwrap())
            .set(UHCI_TD_STATUS, done(0) | UHCI_TD_STALLED);
        let y = uhci_check_intr(&mut st, pm.id).unwrap();
        assert!(XferRef::ptr_eq(&x, &y));
        assert_eq!((x.actlen.get(), x.status.get()), (0, USBD_STALLED));
        // The next transfer starts with the toggle of the packet that was not sent.
        assert_eq!(st.pipes[pm.id as usize].as_ref().unwrap().nexttoggle, 1);
        drop(st);
        uhci_device_bulk_done(fx.sc, &pm, &x);
    }

    #[test]
    fn an_interrupt_pipe_polls_every_ival_frames_and_its_close_gives_the_qhs_back() {
        let fx = fixture();
        let nfree = fx.sc.st.lock().d.nfreeqhs;
        // Endpoint 0x83 polls every 10 ms: 13 QHs over the 128 virtual frames.
        let (_p, pm) = open(&fx, 0x83, PipeKind::Intr);
        {
            let st = fx.sc.st.lock();
            let UhciPipeU::Intr { ref qhs, .. } = st.pipes[pm.id as usize].as_ref().unwrap().u
            else {
                panic!("not intr")
            };
            assert_eq!(qhs.len(), 13);
            let s = st.s.as_ref().unwrap();
            for (i, &q) in qhs.iter().enumerate() {
                let pos = st.d.qh_ref(q).pos;
                assert_eq!(pos, i * 10);
                let vf = &s.vframes[pos];
                assert_eq!((vf.eqh, vf.bandwidth), (q, 1));
                assert_eq!(st.d.qh_ref(vf.hqh).hlink, Some(q));
                assert_eq!(st.d.qh_ref(q).hlink, Some(s.lctl_start));
            }
            assert_eq!(st.d.nfreeqhs, nfree - 13);
        }
        uhci_device_intr_close(fx.sc, &pm);
        let st = fx.sc.st.lock();
        let s = st.s.as_ref().unwrap();
        for vf in &s.vframes {
            assert_eq!((vf.eqh, vf.bandwidth), (vf.hqh, 0));
            assert_eq!(st.d.qh_ref(vf.hqh).hlink, Some(s.lctl_start));
        }
        assert_eq!(st.d.nfreeqhs, nfree);
        assert_eq!(st.pipe_free, vec![pm.id]);
    }

    #[test]
    fn the_root_hub_answers_from_the_controllers_registers() {
        let fx = fixture();
        let mut buf = [0u8; 256];
        let dev = (
            UR_GET_DESCRIPTOR,
            UT_READ_DEVICE,
            u16::from(UDESC_DEVICE) << 8,
            0,
        );
        assert_eq!(uhci_root_ctrl_reply(fx.sc, dev, 18, &mut buf), Ok(Some(18)));
        assert_eq!(&buf[8..10], &[0x86, 0x80]);
        // The vendor string, as UTF-16.
        let s1 = (
            UR_GET_DESCRIPTOR,
            UT_READ_DEVICE,
            (u16::from(UDESC_STRING) << 8) | 1,
            0,
        );
        assert_eq!(uhci_root_ctrl_reply(fx.sc, s1, 255, &mut buf), Ok(Some(12)));
        assert_eq!(&buf[..12], b"\x0c\x03I\0n\0t\0e\0l\0");
        // Port 1's status from its register: a full speed device connected and enabled.
        fx.sc.uwrite2(
            UHCI_PORTSC1,
            UHCI_PORTSC_CCS | UHCI_PORTSC_CSC | UHCI_PORTSC_PE,
        );
        let gs = (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 1);
        assert_eq!(uhci_root_ctrl_reply(fx.sc, gs, 4, &mut buf), Ok(Some(4)));
        let status = u16::from_le_bytes([buf[0], buf[1]]);
        let change = u16::from_le_bytes([buf[2], buf[3]]);
        assert_eq!(
            status,
            UPS_CURRENT_CONNECT_STATUS | UPS_PORT_ENABLED | UPS_PORT_POWER
        );
        assert_eq!(change, UPS_C_CONNECT_STATUS);
        // There is no port 3.
        let gs3 = (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 3);
        assert_eq!(
            uhci_root_ctrl_reply(fx.sc, gs3, 4, &mut buf),
            Err(USBD_IOERROR)
        );
    }

    /// Row 161: a control pipe's open takes a QH and two TDs (setup and status), and its close
    /// gives them back with the pipe's slot (the C's close is empty and leaks them).
    #[test]
    fn a_control_pipes_close_gives_its_descriptors_back() {
        let fx = fixture();
        let start = {
            let st = fx.sc.st.lock();
            (st.d.nfreetds, st.d.nfreeqhs)
        };
        let (_p, pm) = open_ctrl(&fx);
        {
            let st = fx.sc.st.lock();
            assert_eq!((st.d.nfreetds, st.d.nfreeqhs), (start.0 - 2, start.1 - 1));
        }
        uhci_device_ctrl_close(fx.sc, &pm);
        let st = fx.sc.st.lock();
        assert_eq!((st.d.nfreetds, st.d.nfreeqhs), start);
        assert_eq!(st.pipe_free, vec![pm.id]);
    }

    /// A control request: the setup TD (8 bytes, DATA0), the data TDs from DATA1 on,
    /// alternating, and the status TD the other way with DATA1 and the interrupt; the QH on
    /// the full speed control queue. Its done takes the QH off and frees the data TDs only
    /// (the setup and status TDs are the pipe's).
    #[test]
    fn a_control_request_says_setup_data_and_status_with_their_toggles() {
        use crate::dev::usb::usbdi::{usbd_alloc_buffer, usbd_alloc_xfer, usbd_setup_default_xfer};
        use sysdefs::dev::usb::usb::{
            UDESC_CONFIG, UR_GET_DESCRIPTOR, UT_READ_DEVICE, UsbDeviceRequest,
        };
        let fx = fixture();
        let (p, pm) = open_ctrl(&fx);
        let tds = fx.sc.st.lock().d.nfreetds;
        // GET_DESCRIPTOR(CONFIG) of 100 bytes in packets of 64: two data TDs.
        let req = UsbDeviceRequest {
            bmRequestType: UT_READ_DEVICE,
            bRequest: UR_GET_DESCRIPTOR,
            wValue: [0, UDESC_CONFIG],
            wIndex: [0, 0],
            wLength: [100, 0],
        };
        let x = usbd_alloc_xfer(&fx.a.dev).unwrap();
        usbd_setup_default_xfer(&x, &fx.a.dev, None, 0, &req, 100, 0, None);
        usbd_alloc_buffer(&x, 100).unwrap();
        assert_eq!(
            uhci_device_request(fx.sc, &pm, &p, &x),
            USBD_NORMAL_COMPLETION
        );
        assert_eq!(x.status.get(), USBD_IN_PROGRESS);

        let mut st = fx.sc.st.lock();
        let (start, sqh) = {
            let ps = st.pipes[pm.id as usize].as_ref().unwrap();
            let UhciPipeU::Ctl { sqh, .. } = ps.u else {
                panic!("not ctl")
            };
            (ps.ux.stdstart, sqh)
        };
        let active = uhci_td_set_errcnt(3) | UHCI_TD_ACTIVE;
        assert_eq!(
            chain(&st.d, start),
            vec![
                (active, uhci_td_setup(8, 0, 5)),
                (uhci_td_zero_actlen(active), uhci_td_in(64, 0, 5, 1)),
                (uhci_td_zero_actlen(active), uhci_td_in(36, 0, 5, 0)),
                (active | UHCI_TD_IOC, uhci_td_out(0, 0, 5, 1)),
            ]
        );
        assert_eq!(st.d.nfreetds, tds - 2);
        assert_eq!(st.intrhead, vec![pm.id]);
        {
            let s = st.s.as_ref().unwrap();
            assert_eq!(s.hctl_end, sqh);
            assert_eq!(st.d.qh_ref(s.hctl_start).hlink, Some(sqh));
            assert_eq!(st.d.qh_ref(sqh).hlink, Some(s.bulk_start));
            assert_eq!(st.d.qh_ref(sqh).elink, start);
        }

        // The controller ran the four stages.
        let mut std = start;
        for n in [8, 64, 36, 0] {
            let t = st.d.td(std.unwrap());
            t.set(UHCI_TD_STATUS, done(n));
            std = t.link_std();
        }
        let y = uhci_check_intr(&mut st, pm.id).unwrap();
        assert!(XferRef::ptr_eq(&x, &y));
        assert_eq!(
            (x.actlen.get(), x.status.get()),
            (100, USBD_NORMAL_COMPLETION)
        );
        drop(st);

        uhci_device_ctrl_done(fx.sc, &pm, &x);
        let st = fx.sc.st.lock();
        let s = st.s.as_ref().unwrap();
        assert!(st.intrhead.is_empty());
        assert_eq!(s.hctl_end, s.hctl_start);
        assert_eq!(st.d.qh_ref(s.hctl_start).hlink, Some(s.bulk_start));
        assert_eq!(st.d.nfreetds, tds);
    }

    /// Row 160: a transfer done once and queued again behind the one its pipe has started
    /// keeps nothing of its old chain, whose TD the started one reuses; its done (as after an
    /// abort of the queued transfer) frees nothing and leaves the started chain as it is,
    /// where the C's would free that TD a second time.
    #[test]
    fn a_reused_interrupt_transfers_done_leaves_the_started_chain_alone() {
        let fx = fixture();
        let (p, pm) = open(&fx, 0x83, PipeKind::Intr);
        let b = xfer(&fx, &p, 8, 0);
        assert_eq!(uhci_device_intr_start(fx.sc, &pm, &b), USBD_IN_PROGRESS);
        let b_start = {
            let mut st = fx.sc.st.lock();
            let s = st.pipes[pm.id as usize].as_ref().unwrap().ux.stdstart;
            st.d.td(s.unwrap()).set(UHCI_TD_STATUS, done(8));
            let y = uhci_check_intr(&mut st, pm.id).unwrap();
            assert!(XferRef::ptr_eq(&b, &y));
            s
        };
        uhci_device_intr_done(fx.sc, &pm, &p, &b);
        assert!(fx.sc.st.lock().intrhead.is_empty());

        let a = xfer(&fx, &p, 8, 0);
        assert_eq!(uhci_device_intr_start(fx.sc, &pm, &a), USBD_IN_PROGRESS);
        let (a_start, nfree, status) = {
            let st = fx.sc.st.lock();
            let s = st.pipes[pm.id as usize].as_ref().unwrap().ux.stdstart;
            (
                s,
                st.d.nfreetds,
                st.d.td_ref(s.unwrap()).get(UHCI_TD_STATUS),
            )
        };
        // The free list hands the same TD out again: the C's `b->stdstart` now names a's.
        assert_eq!(a_start, b_start);
        assert_ne!(status & UHCI_TD_ACTIVE, 0);

        uhci_device_intr_done(fx.sc, &pm, &p, &b);
        let st = fx.sc.st.lock();
        let ps = st.pipes[pm.id as usize].as_ref().unwrap();
        assert!(uhci_active(ps, &a));
        assert_eq!(ps.ux.stdstart, a_start);
        assert_eq!(st.d.nfreetds, nfree);
        assert_eq!(st.d.td_ref(a_start.unwrap()).get(UHCI_TD_STATUS), status);
        assert_eq!(st.intrhead, vec![pm.id]);
        let UhciPipeU::Intr { ref qhs, .. } = ps.u else {
            panic!("not intr")
        };
        assert!(qhs.iter().all(|&q| st.d.qh_ref(q).elink == a_start));
    }

    /// An isochronous pipe: each transfer entered from the next free frame (three ahead of
    /// `FRNUM` for the first), its frames' TDs active with their lengths and the interrupt on
    /// the last; the started one watched through its last TD; its completion reads each
    /// frame's length back; its done forgets its first frame (the front) and turns the
    /// interrupt off; the next transfer's first frame is then the front.
    #[test]
    fn an_isochronous_transfer_is_entered_started_completed_and_done() {
        let fx = fixture();
        let (p, pm) = open_isoc(&fx);
        fx.sc.uwrite2(UHCI_FRNUM, 10);
        let x1 = isoc_xfer(&fx, &p, &[100, 50, 0]);
        let x2 = isoc_xfer(&fx, &p, &[192, 192]);
        uhci_device_isoc_enter(fx.sc, &pm, &x1);
        uhci_device_isoc_enter(fx.sc, &pm, &x2);
        let base = x1.owned.lock().dmabuf.as_ref().unwrap().dmaaddr(0) as u32;
        {
            let st = fx.sc.st.lock();
            let ps = st.pipes[pm.id as usize].as_ref().unwrap();
            let UhciPipeU::Iso(ref iso) = ps.u else {
                panic!("not iso")
            };
            let firsts: Vec<usize> = iso.entered.iter().map(|&(_, f)| f).collect();
            assert_eq!(firsts, vec![13, 16]);
            assert_eq!((iso.next, iso.inuse), (Some(18), 5));
            let st0 = uhci_td_zero_actlen(uhci_td_set_errcnt(0) | UHCI_TD_ACTIVE | UHCI_TD_IOS);
            for (i, (len, ioc)) in [(100, 0), (50, 0), (0, UHCI_TD_IOC)]
                .into_iter()
                .enumerate()
            {
                let t = st.d.td_ref(iso.stds[13 + i]);
                assert_eq!(t.get(UHCI_TD_STATUS), st0 | ioc, "frame {i}");
                assert_eq!(uhci_td_get_maxlen(t.get(UHCI_TD_TOKEN)), len, "frame {i}");
            }
            assert_eq!(st.d.td_ref(iso.stds[13]).get(UHCI_TD_BUFFER), base);
            assert_eq!(st.d.td_ref(iso.stds[14]).get(UHCI_TD_BUFFER), base + 100);
        }

        assert_eq!(uhci_device_isoc_start(fx.sc, &pm, &x1), USBD_IN_PROGRESS);
        let mut st = fx.sc.st.lock();
        let last = {
            let UhciState { d, pipes, .. } = &mut *st;
            let ps = pipes[pm.id as usize].as_ref().unwrap();
            let UhciPipeU::Iso(ref iso) = ps.u else {
                panic!("not iso")
            };
            let last = iso.stds[15];
            assert_eq!((ps.ux.stdstart, ps.ux.stdend), (Some(last), Some(last)));
            assert_eq!(ps.ux.curframe, 13);
            for (f, n) in [(13, 100), (14, 40), (15, 0)] {
                d.td(iso.stds[f]).set(UHCI_TD_STATUS, done(n) | UHCI_TD_IOS);
            }
            last
        };
        assert_eq!(st.intrhead, vec![pm.id]);
        // The last TD done: every frame's length is read back.
        let y = uhci_check_intr(&mut st, pm.id).unwrap();
        assert!(XferRef::ptr_eq(&x1, &y));
        assert_eq!(
            (x1.actlen.get(), x1.status.get()),
            (140, USBD_NORMAL_COMPLETION)
        );
        let lens: Vec<u16> = x1
            .owned
            .lock()
            .frlengths
            .as_ref()
            .unwrap()
            .iter()
            .copied()
            .collect();
        assert_eq!(lens, vec![100, 40, 0]);
        // The interrupt is still asked on the last TD until the done.
        st.d.td(last)
            .set(UHCI_TD_STATUS, done(0) | UHCI_TD_IOS | UHCI_TD_IOC);
        drop(st);

        uhci_device_isoc_done(fx.sc, &pm, &x1);
        let st = fx.sc.st.lock();
        assert!(st.intrhead.is_empty());
        assert_eq!(st.d.td_ref(last).get(UHCI_TD_STATUS) & UHCI_TD_IOC, 0);
        let ps = st.pipes[pm.id as usize].as_ref().unwrap();
        let UhciPipeU::Iso(ref iso) = ps.u else {
            panic!("not iso")
        };
        assert_eq!(iso.inuse, 2);
        assert_eq!(iso.entered.len(), 1);
        assert_eq!(uhci_isoc_curframe(iso, &x2), Some(16));
    }

    /// `uhci_del_intr_list`: the pipe taken off from the head of three, the last takes its
    /// place and learns its new index, the others keep theirs.
    #[test]
    fn a_pipe_off_the_interrupt_list_leaves_the_others_their_places() {
        let fx = fixture();
        let (pa, a) = open(&fx, 0x81, PipeKind::Bulk);
        let (pb, b) = open(&fx, 0x02, PipeKind::Bulk);
        let (pc, c) = open(&fx, 0x83, PipeKind::Intr);
        let xa = xfer(&fx, &pa, 512, 0);
        let xb = xfer(&fx, &pb, 512, 0);
        let xc = xfer(&fx, &pc, 8, 0);
        assert_eq!(uhci_device_bulk_start(fx.sc, &a, &xa), USBD_IN_PROGRESS);
        assert_eq!(uhci_device_bulk_start(fx.sc, &b, &xb), USBD_IN_PROGRESS);
        assert_eq!(uhci_device_intr_start(fx.sc, &c, &xc), USBD_IN_PROGRESS);
        let places = |st: &UhciState| {
            [a.id, b.id, c.id].map(|id| st.pipes[id as usize].as_ref().unwrap().ux.inext)
        };
        {
            let st = fx.sc.st.lock();
            assert_eq!(st.intrhead, vec![a.id, b.id, c.id]);
            assert_eq!(places(&st), [Some(0), Some(1), Some(2)]);
        }
        uhci_device_bulk_done(fx.sc, &a, &xa);
        {
            let st = fx.sc.st.lock();
            assert_eq!(st.intrhead, vec![c.id, b.id]);
            assert_eq!(places(&st), [None, Some(1), Some(0)]);
            // The started transfers are still theirs at the new places.
            assert!(uhci_active(st.pipes[c.id as usize].as_ref().unwrap(), &xc));
            assert!(uhci_active(st.pipes[b.id as usize].as_ref().unwrap(), &xb));
        }
        uhci_device_bulk_done(fx.sc, &b, &xb);
        {
            let st = fx.sc.st.lock();
            assert_eq!(st.intrhead, vec![c.id]);
            assert_eq!(places(&st), [None, None, Some(0)]);
        }
        uhci_device_intr_done(fx.sc, &c, &pc, &xc);
        assert!(fx.sc.st.lock().intrhead.is_empty());
    }

    /// A transfer with data and no DMA buffer is refused before any TD is taken.
    #[test]
    fn data_without_a_buffer_is_refused() {
        let fx = fixture();
        let (p, pm) = open(&fx, 0x02, PipeKind::Bulk);
        let x = crate::dev::usb::usbdi::usbd_alloc_xfer(&fx.a.dev).unwrap();
        crate::dev::usb::usbdi::usbd_setup_xfer(&x, &p, None, 64, 0, 0, None);
        let nfree = fx.sc.st.lock().d.nfreetds;
        assert_eq!(uhci_device_bulk_start(fx.sc, &pm, &x), USBD_INVAL);
        let st = fx.sc.st.lock();
        assert_eq!(st.d.nfreetds, nfree);
        assert!(st.intrhead.is_empty());
    }

    /// `uhci_reserve` past the free TDs grows whole chunks until there are enough.
    #[test]
    fn a_reserve_past_the_free_tds_grows_whole_chunks() {
        let fx = fixture();
        let (free, held) = {
            let st = fx.sc.st.lock();
            (st.d.nfreetds, st.d.tds.len())
        };
        assert_eq!(uhci_reserve(fx.sc, free + UHCI_STD_CHUNK + 1, 0), Ok(()));
        let st = fx.sc.st.lock();
        assert_eq!(st.d.nfreetds, free + 2 * UHCI_STD_CHUNK);
        assert_eq!(st.d.tds.len(), held + 2 * UHCI_STD_CHUNK);
    }
}
/* </TESTS> */

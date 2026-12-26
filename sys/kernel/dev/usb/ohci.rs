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
//! ohci(4): the Open Host Controller Interface (USB 1.1) driver, machine independent
//! (`dev/usb/ohci.c`). A bus front end (`kernel::dev::pci::ohci_pci`) maps the registers,
//! establishes the interrupt, calls [`ohci_checkrev`], [`ohci_handover`] and [`ohci_init`]
//! and attaches usb(4) to the bus.
//!
//! Upstream: sys/dev/usb/ohci.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ohci.rs@e8249449d905
//!
//! The controller walks lists of endpoint descriptors (EDs) in DMA memory: a control list
//! and a bulk list, each headed by a skipped dummy ED, and a periodic tree of 63 dummy EDs
//! whose 32 leaves the HCCA's interrupt table points at (spread by `revbits`), ending in the
//! isochronous list's head. Every pipe has an ED; a transfer is a chain of TDs (general) or
//! ITDs (isochronous) queued between the ED's head and its tail, an unused sentinel
//! descriptor. The controller retires finished descriptors onto the done queue, whose head
//! it writes into the HCCA: the hard interrupt reverses that list, finding each descriptor
//! by bus address in a hash (`ohci_add_done`), and the soft interrupt completes the
//! transfers (`ohci_softintr`). The root hub is emulated (`ohci_root_ctrl_start`).
//!
//! ## Deviations
//! - `OHCI_DEBUG` is not in GENERIC: the `DPRINTF`s, `ohci_cc_strs` and the `ohci_dump*`
//!   functions are absent, as in a kernel built without it. The `DIAGNOSTIC` blocks are
//!   under feature `diagnostic`; `ohci_free_std_chain` is under `#if 0` and absent.
//! - A root hub status change completes the root hub's interrupt transfer from the soft
//!   interrupt, not from the hard one (`ohci_intr1` marks it, `ohci_softintr` runs
//!   `ohci_rhsc` first): `usb_transfer_complete` is not called above `IPL_SOFTUSB`. The
//!   change interrupt is still disabled and the one-second timeout armed by the hard
//!   interrupt, as the C's; `ohci_rhsc_enable` runs at `splusb()`, not `splhardusb()`, for
//!   the same reason.
//! - `ohci_abort_xfer`'s `!curproc` test is not made (the bus's `intr_context` is); its
//!   "hcpriv is NULL" return is taken in every build (without `DIAGNOSTIC` the C goes on
//!   with a NULL pointer): the transfer was completed by the soft interrupt meanwhile.
//!   `ohci_device_isoc_abort`'s "hcpriv==0" return likewise.
//! - `ohci_setaddr` returns `EINVAL` where the C returns it and 1 where the C returns 1; a
//!   device without a default pipe is `EINVAL` too (the C dereferences NULL).
//! - The `DIAGNOSTIC` messages that print a descriptor's or a transfer's kernel address
//!   print the descriptor's bus address instead (no kernel pointer is kept).
//! - The descriptor blocks (`OHCI_*_CHUNK` descriptors each) are `bus_dma` memory of the
//!   bus's tag carved by `DmaBuf::split`, not `usb_allocmem` fragments; the HCCA and the
//!   control pipes' request buffers are `usb_allocmem`'s, as the C's.
//! - Where the C would go on with a pointer it never set or that is NULL, the driver stops
//!   with the C's error code instead (`docs/OPENBSD_BUGS.md` rows 163 to 170, 172): a bulk IN
//!   transfer of length 0 and a TD of no length (a `wMaxPacketSize` of 0, which the C divides
//!   by) are `USBD_INVAL`; a chain, an isochronous schedule or a pipe that cannot get all its
//!   descriptors gives every one back; the request buffer of a control pipe is freed at its
//!   close; the TDs of an aborted transfer are given back (the C's not-accessed test never
//!   matches a TD made with `OHCI_TD_NOCC`, so it leaks them all), those the controller
//!   retired once the soft interrupt has seen them, and so are an aborted isochronous
//!   transfer's ITDs (the C frees none), an ITD the soft interrupt passed over (not its
//!   transfer's last) being seen too; an abort after part of a transfer
//!   completed starts from its first TD still queued (the C's `hcpriv` is a freed TD); a
//!   retired TD that arrives after its transfer was aborted names no transfer; the HCCA is
//!   gone, not dangling, after a failed `ohci_init`.
//! - The hub descriptor's `DeviceRemovable` loop keeps the C's double increment (row 171):
//!   `bDescLength` is what OpenBSD reports.
//! - An abort asleep in "ohciab" is woken on a dying bus (row 173): the soft interrupt's
//!   dying return and the detach wake it, and an abort that finds the bus dying does not
//!   sleep (the C's sleeps for ever). The detach also waits for the abort tasks of the
//!   transfers its descriptors still name (the C waits 300 ms only).
//! - U120 (`UsbPipe::done`'s contract; the C's `done`s leave `hcpriv` and the descriptors
//!   naming a transfer its caller then frees, the use after free of row 169): a transfer
//!   the core completes without the controller (a polled synchronous transfer that timed
//!   out, `usbdi.c:337-356`) is forgotten, its in-flight entry taken and its descriptors
//!   naming no transfer, those the soft interrupt has seen freed. The forget neither skips
//!   nor stops the ED (the C does nothing either): the transfer's TDs stay linked on it, so
//!   the controller can still read or write the completed transfer's buffer through them,
//!   and a later transfer on the pipe queues behind them; they are freed when they retire.
//!   Kept, to be closed with an abort of the ED in polled mode (HANDOFF's N12 list).
//!
//! ## Redesign
//! - N7.10a.o: LZ's module moved into the kernel (`bsd`'s copy deleted with ohci's flip).
//! - LZ's `OhciSoftc` cast from the bus, `&'static` software descriptors in DMA chunks,
//!   `Cell` links, `xfer->hcpriv` and `UsbdHcXfer`/`UsbdHcPipe` impls with `unsafe` -> the
//!   core [`Ohci`] (`ohcivar`), leaked once by the front end like xhci's, its state under one
//!   lock at `IPL_USB` (the C's `splusb()`/`splhardusb()` sections), the descriptors in three
//!   arenas of records indexed by typed ids. The bus's methods are [`OhciBus`]
//!   (`UsbBus`); every pipe is an [`OhciPipe`] (`UsbPipe`), whose [`PipeKind`] is the C's
//!   method table. A transfer's first descriptor (`xfer->hcpriv`) is an entry of its pipe's
//!   in-flight list, in the ED's record: whoever takes the entry (the soft interrupt's
//!   completion, the abort, the core's own completion through `done`) owns the transfer's
//!   end, so two of them never complete it twice.
//! - The lock is never held across a completion, a sleep, a delay or a DMA allocation: a
//!   descriptor block is allocated with the lock let go and the allocation tried again
//!   ([`ohci_reserve`], which also makes every chain all-or-nothing), the soft interrupt
//!   gathers its completions [`BATCH`] at a time and runs them with the lock let go
//!   (xhci's shape), the hard interrupt prints after it. The descriptor arenas and a
//!   pipe's in-flight list are the lock's data and grow under it, by `try_reserve` (a
//!   `M_NOWAIT` allocation, as xhci's): growing them outside would mean copying them, and a
//!   failure is `USBD_NOMEM` before any descriptor is taken ([`ohci_reserve_xfer`]).
//! - A TD keeps its ED's id, so the soft interrupt finds the pipe's state without the
//!   transfer's pipe; a descriptor keeps a counted handle of its transfer, dropped when the
//!   descriptor is freed or its transfer forgotten (`done`, abort), so no descriptor names a
//!   transfer that has ended.
//! - The pool `ohcixfer` is the static [`OHCIXFER`] (`TypedPool`), made by the first
//!   [`ohci_init`]; the RHSC timeout holds a counted handle of the core ([`OhciHandle`]).

use alloc::boxed::Box;
use core::any::Any;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, MArc};
use hal::mem::pool::{AnyArc, PoolArc, TypedPool};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{INFSLP, wakeup};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::dev::usb::usb::{
    UC_BUS_POWERED, UC_SELF_POWERED, UDCLASS_HUB, UDESC_CONFIG, UDESC_DEVICE, UDESC_ENDPOINT,
    UDESC_HUB, UDESC_INTERFACE, UDESC_STRING, UDPROTO_FSHUB, UDS_SELF_POWERED, UDSUBCLASS_HUB,
    UE_BULK, UE_CONTROL, UE_DIR_IN, UE_INTERRUPT, UE_ISOCHRONOUS, UHD_PWR_GANGED,
    UHD_PWR_INDIVIDUAL, UHD_PWR_NO_SWITCH, UHD_PWRON_FACTOR, UHF_C_PORT_CONNECTION,
    UHF_C_PORT_ENABLE, UHF_C_PORT_OVER_CURRENT, UHF_C_PORT_RESET, UHF_C_PORT_SUSPEND,
    UHF_PORT_DISOWN_TO_1_1, UHF_PORT_ENABLE, UHF_PORT_POWER, UHF_PORT_RESET, UHF_PORT_SUSPEND,
    UICLASS_HUB, UIPROTO_FSHUB, UISUBCLASS_HUB, UPS_C_CONNECT_STATUS, UPS_C_OVERCURRENT_INDICATOR,
    UPS_C_PORT_ENABLED, UPS_C_PORT_RESET, UPS_C_SUSPEND, UPS_CURRENT_CONNECT_STATUS, UPS_LOW_SPEED,
    UPS_OVERCURRENT_INDICATOR, UPS_PORT_ENABLED, UPS_PORT_POWER, UPS_RESET, UPS_SUSPEND,
    UR_CLEAR_FEATURE, UR_GET_CONFIG, UR_GET_DESCRIPTOR, UR_GET_INTERFACE, UR_GET_STATUS,
    UR_SET_ADDRESS, UR_SET_CONFIG, UR_SET_DESCRIPTOR, UR_SET_FEATURE, UR_SET_INTERFACE,
    UR_SYNCH_FRAME, USB_BUS_RESET_DELAY, USB_CONFIG_DESCRIPTOR_SIZE, USB_CONTROL_ENDPOINT,
    USB_DEVICE_DESCRIPTOR_SIZE, USB_ENDPOINT_DESCRIPTOR_SIZE, USB_HUB_DESCRIPTOR_SIZE,
    USB_INTERFACE_DESCRIPTOR_SIZE, USB_MAX_DEVICES, USB_PORT_ROOT_RESET_DELAY, USB_RESUME_DELAY,
    USB_RESUME_RECOVERY, USB_RESUME_WAIT, USB_SPEED_LOW, USBD_SHORT_XFER_OK, UT_READ_CLASS_DEVICE,
    UT_READ_CLASS_OTHER, UT_READ_DEVICE, UT_READ_ENDPOINT, UT_READ_INTERFACE,
    UT_WRITE_CLASS_DEVICE, UT_WRITE_CLASS_OTHER, UT_WRITE_DEVICE, UT_WRITE_ENDPOINT,
    UT_WRITE_INTERFACE, UsbDeviceRequest, ue_get_addr, ue_get_dir, ue_get_xfertype, ugetw,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_detach_children};
use crate::dev::device::{DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, DevRef, M_DEVBUF};
use crate::dev::usb::ohcireg::{
    OHCI_ALL_INTRS, OHCI_BLE, OHCI_BLF, OHCI_BULK_HEAD_ED, OHCI_CBSR_MASK, OHCI_CC_DATA_UNDERRUN,
    OHCI_CC_NO_ERROR, OHCI_CC_NOT_ACCESSED, OHCI_CC_NOT_ACCESSED_MASK, OHCI_CC_STALL, OHCI_CLE,
    OHCI_CLF, OHCI_COMMAND_STATUS, OHCI_CONTROL, OHCI_CONTROL_HEAD_ED, OHCI_DONE_INTRS,
    OHCI_ED_ADDRMASK, OHCI_ED_ALIGN, OHCI_ED_DIR_IN, OHCI_ED_DIR_OUT, OHCI_ED_DIR_TD,
    OHCI_ED_FORMAT_GEN, OHCI_ED_FORMAT_ISO, OHCI_ED_SKIP, OHCI_ED_SPEED, OHCI_ENABLE_POWER_DELAY,
    OHCI_FIT, OHCI_FM_INTERVAL, OHCI_FM_REMAINING, OHCI_HCCA, OHCI_HCCA_ALIGN, OHCI_HCCA_SIZE,
    OHCI_HCFS_MASK, OHCI_HCFS_OPERATIONAL, OHCI_HCFS_RESET, OHCI_HCFS_RESUME, OHCI_HCFS_SUSPEND,
    OHCI_HCR, OHCI_HEADMASK, OHCI_IE, OHCI_INTERRUPT_DISABLE, OHCI_INTERRUPT_ENABLE,
    OHCI_INTERRUPT_STATUS, OHCI_IR, OHCI_ITD_ALIGN, OHCI_ITD_NOCC, OHCI_ITD_NOFFSET, OHCI_LES,
    OHCI_LPSC, OHCI_MIE, OHCI_NO_INTRS, OHCI_NOCP, OHCI_NORMAL_INTRS, OHCI_NPS, OHCI_OC, OHCI_OCR,
    OHCI_PAGE_SIZE, OHCI_PERIODIC_START, OHCI_PLE, OHCI_PSM, OHCI_RATIO_1_4, OHCI_RD,
    OHCI_READ_DESC_DELAY, OHCI_REVISION, OHCI_RH_DESCRIPTOR_A, OHCI_RH_DESCRIPTOR_B,
    OHCI_RH_STATUS, OHCI_RHSC, OHCI_RWC, OHCI_SO, OHCI_TD_ALIGN, OHCI_TD_IN, OHCI_TD_INTR_MASK,
    OHCI_TD_NOCC, OHCI_TD_NOINTR, OHCI_TD_OUT, OHCI_TD_R, OHCI_TD_SETUP, OHCI_TD_TOGGLE_0,
    OHCI_TD_TOGGLE_1, OHCI_TD_TOGGLE_CARRY, OHCI_TD_TOGGLE_MASK, OHCI_TOGGLECARRY, OHCI_UE,
    OHCI_WDH, OhciHcca, ohci_ed_set_en, ohci_ed_set_fa, ohci_ed_set_maxp, ohci_fsmps,
    ohci_get_ival, ohci_get_ndp, ohci_get_potpgt, ohci_itd_get_cc, ohci_itd_get_fc,
    ohci_itd_mk_offs, ohci_itd_psw_get_cc, ohci_itd_psw_length, ohci_itd_set_di, ohci_itd_set_fc,
    ohci_itd_set_sf, ohci_page, ohci_page_offset, ohci_periodic, ohci_rev_hi, ohci_rev_legacy,
    ohci_rev_lo, ohci_rh_port_status, ohci_td_get_cc, ohci_td_set_di,
};
use crate::dev::usb::ohcivar::{
    Desc, ED_FLAGS, ED_HEADP, ED_NEXTED, ED_TAILP, EdId, ITD_BE, ITD_BP0, ITD_FLAGS, ITD_NEXTITD,
    InFlight, ItdId, OHCI_ADD_LEN, OHCI_CALL_DONE, OHCI_HASH_SIZE, OHCI_NO_EDS, OHCI_SED_CHUNK,
    OHCI_SED_SIZE, OHCI_SITD_CHUNK, OHCI_SITD_SIZE, OHCI_STD_CHUNK, OHCI_STD_SIZE, Ohci,
    OhciPipeSt, OhciSoftEd, OhciSoftItd, OhciSoftTd, OhciState, TD_BE, TD_CBP, TD_FLAGS, TD_NEXTTD,
    TdId,
};
use crate::dev::usb::usb::{usb_add_task, usb_rem_task, usb_rem_wait_task, usb_schedsoftintr};
use crate::dev::usb::usb_mem::{usb_allocmem, usb_freemem, usb_syncmem};
use crate::dev::usb::usb_subr::{usb_delay_ms, usbd_set_address};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USB_TASK_TYPE_ABORT, USBD_CANCELLED, USBD_DEFAULT_INTERVAL, USBD_FORCE_SHORT_XFER,
    USBD_IN_PROGRESS, USBD_INVAL, USBD_IOERROR, USBD_NOMEM, USBD_NORMAL_COMPLETION,
    USBD_NOT_STARTED, USBD_STALLED, USBD_TIMEOUT, UsbdStatus, splusb, usb_init_task,
    usb_insert_transfer, usb_transfer_complete, usbd_pipe_first, usbd_ratecheck, usbd_str,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, M_USBHC, PipeRef, USB_DMA_COHERENT, USBREV_1_0, UsbBus, UsbPipe, UsbdBus, UsbdXfer,
    XferRef, usbd_xfer_isread, usbd_xfer_pool_get,
};
use crate::time::clock::delay;
use crate::time::timeout::KCLOCK_NONE;

/// `OHCI_INTR_ENDPT`: the root hub's interrupt endpoint.
const OHCI_INTR_ENDPT: u8 = 1;

/// The completions the soft interrupt gathers under its lock before it lets the lock go to
/// run them (the C runs each at once).
pub const BATCH: usize = 8;

/// A descriptor's software flag (beside `OHCI_CALL_DONE` and `OHCI_ADD_LEN`): its transfer
/// was aborted or forgotten after the controller retired it, or while it still could; it
/// is freed when the done queue brings it.
const OHCI_DESC_DEAD: u16 = 0x0100;

/// A descriptor's software flag: the soft interrupt saw it on the done queue and left it to
/// the abort (its transfer was cancelled or timed out), which may free it at once.
const OHCI_DESC_SEEN: u16 = 0x0200;

/// No ED (`OhciPipe::sed` of a root hub pipe, or of a pipe closed or not opened yet).
const NO_ED: u32 = u32::MAX;

/// `revbits`: the HCCA's interrupt table slots of the 32 tree leaves, bit-reversed so the
/// interrupts spread over the frames.
pub const REVBITS: [u8; OHCI_NO_INTRS] = [
    0x00, 0x10, 0x08, 0x18, 0x04, 0x14, 0x0c, 0x1c, 0x02, 0x12, 0x0a, 0x1a, 0x06, 0x16, 0x0e, 0x1e,
    0x01, 0x11, 0x09, 0x19, 0x05, 0x15, 0x0d, 0x1d, 0x03, 0x13, 0x0b, 0x1b, 0x07, 0x17, 0x0f, 0x1f,
];

/// The offset of `hcca_frame_number` in the HCCA.
const HCCA_FRAME_NUMBER: usize = core::mem::offset_of!(OhciHcca, hcca_frame_number);

/// The offset of `hcca_done_head` in the HCCA.
const HCCA_DONE_HEAD: usize = core::mem::offset_of!(OhciHcca, hcca_done_head);

/// Which of the C's six method tables a pipe has (`ohci_root_ctrl_methods`, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeKind {
    /// `ohci_root_ctrl_methods`.
    RootCtrl,
    /// `ohci_root_intr_methods`.
    RootIntr,
    /// `ohci_device_ctrl_methods`.
    Ctrl,
    /// `ohci_device_bulk_methods`.
    Bulk,
    /// `ohci_device_intr_methods`.
    Intr,
    /// `ohci_device_isoc_methods`.
    Isoc,
}

/// `struct ohci_pipe`'s identity and methods: the controller, the table, the ED (its record
/// holds the rest, `OhciPipeSt`) and a control pipe's request buffer.
pub struct OhciPipe {
    /// The controller.
    sc: &'static Ohci,
    /// The method table.
    pub kind: PipeKind,
    /// `sed`: the pipe's ED, [`NO_ED`] for the root hub's pipes; a reopen (`ohci_setaddr`)
    /// replaces it.
    sed: AtomicU32,
    /// `u.ctl.reqdma`: a control pipe's buffer for the 8 bytes of the setup stage.
    reqdma: Mutexed<Option<crate::dev::usb::usb_mem::UsbDma>>,
}

impl OhciPipe {
    /// A pipe of `sc` with the table `kind` and no ED yet.
    fn new(sc: &'static Ohci, kind: PipeKind) -> Self {
        Self {
            sc,
            kind,
            sed: AtomicU32::new(NO_ED),
            reqdma: Mutexed::new(IPL_SOFTUSB, None),
        }
    }

    /// The pipe's ED, if it has one.
    fn sed(&self) -> Option<EdId> {
        match self.sed.load(Ordering::Acquire) {
            NO_ED => None,
            id => Some(EdId(id)),
        }
    }
}

/// `ohci_bus_methods`: the bus's methods, holding the controller.
pub struct OhciBus(pub &'static Ohci);

/// The RHSC timeout's argument: the controller, for a counted handle the timeout can hold.
pub struct OhciHandle(pub &'static Ohci);

/// What the soft interrupt does with the lock let go, in done-queue order.
enum Act {
    /// The C's `timeout_del` and `usb_rem_task` for a TD of a transfer that goes on.
    Untime(XferRef),
    /// The transfer's end: the same, the data synced (`len` bytes, 0: none), the status set
    /// and `usb_transfer_complete`.
    Done(XferRef, UsbdStatus, u32),
}

/// `ohcixfer`: every OHCI controller's transfers (`pool_init(.., "ohcixfer", ..)`).
pub static OHCIXFER: TypedPool<UsbdXfer> = TypedPool::new();

/// The pipe methods of `p` when they are this driver's (`(struct ohci_pipe *)pipe`).
fn ohci_pipe_of(p: &PipeRef) -> Option<&OhciPipe> {
    let ops: &dyn Any = p.ops();
    ops.downcast_ref::<OhciPipe>()
}

/// `OHCI_HASH`: the bucket of a descriptor's bus address.
pub const fn ohci_hash(a: u32) -> usize {
    ((a >> 4) as usize) % OHCI_HASH_SIZE
}

/// `usb_delay_ms(&sc->sc_bus, ms)`, or the busy wait the bus would take while cold before
/// the bus exists.
fn ohci_delay_ms(sc: &Ohci, ms: u32) {
    match sc.bus() {
        Some(bus) => usb_delay_ms(bus, ms),
        None => delay(ms.saturating_add(1).saturating_mul(1000)),
    }
}

/// One block of `n` coherent descriptors of `size` bytes aligned to `align`, carved into
/// its descriptors (`usb_allocmem(.., size * n, align, USB_DMA_COHERENT, ..)` and the
/// C's loop over its offsets); `None` without memory.
fn ohci_desc_block(
    sc: &Ohci,
    size: usize,
    n: usize,
    align: usize,
) -> Option<hal::dev::dma::DmaChunks> {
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
    let buf = DmaBuf::alloc(sc.dmat.memory(), &req).ok()?;
    buf.split(size, M_USBHC, M_NOWAIT).ok()
}

/// A chunk of `OHCI_SED_CHUNK` EDs on the free list (`ohci_alloc_sed`'s refill), allocated
/// with the lock let go.
fn ohci_grow_eds(sc: &Ohci) -> Result<(), UsbdStatus> {
    let chunks =
        ohci_desc_block(sc, OHCI_SED_SIZE, OHCI_SED_CHUNK, OHCI_ED_ALIGN).ok_or(USBD_NOMEM)?;
    let mut st = sc.st.lock();
    st.eds.try_reserve(OHCI_SED_CHUNK).map_err(|_| USBD_NOMEM)?;
    while let Some(dma) = chunks.take() {
        let physaddr = u32::try_from(dma.seg().addr).map_err(|_| USBD_NOMEM)?;
        let id = EdId(st.eds.len() as u32);
        let free = st.freeeds;
        st.eds.push(OhciSoftEd {
            dma,
            next: free,
            physaddr,
            pipe: None,
        });
        st.freeeds = Some(id);
        st.nfreeeds += 1;
    }
    Ok(())
}

/// A chunk of `OHCI_STD_CHUNK` TDs on the free list (`ohci_alloc_std`'s refill).
fn ohci_grow_tds(sc: &Ohci) -> Result<(), UsbdStatus> {
    let chunks =
        ohci_desc_block(sc, OHCI_STD_SIZE, OHCI_STD_CHUNK, OHCI_TD_ALIGN).ok_or(USBD_NOMEM)?;
    let mut st = sc.st.lock();
    st.tds.try_reserve(OHCI_STD_CHUNK).map_err(|_| USBD_NOMEM)?;
    while let Some(dma) = chunks.take() {
        let physaddr = u32::try_from(dma.seg().addr).map_err(|_| USBD_NOMEM)?;
        let id = TdId(st.tds.len() as u32);
        let free = st.freetds;
        st.tds.push(OhciSoftTd {
            dma,
            nexttd: free,
            dnext: None,
            physaddr,
            hprev: None,
            hnext: None,
            hashed: false,
            xfer: None,
            sed: None,
            len: 0,
            flags: 0,
        });
        st.freetds = Some(id);
        st.nfreetds += 1;
    }
    Ok(())
}

/// A chunk of `OHCI_SITD_CHUNK` ITDs on the free list (`ohci_alloc_sitd`'s refill).
fn ohci_grow_itds(sc: &Ohci) -> Result<(), UsbdStatus> {
    let chunks =
        ohci_desc_block(sc, OHCI_SITD_SIZE, OHCI_SITD_CHUNK, OHCI_ITD_ALIGN).ok_or(USBD_NOMEM)?;
    let mut st = sc.st.lock();
    st.itds
        .try_reserve(OHCI_SITD_CHUNK)
        .map_err(|_| USBD_NOMEM)?;
    while let Some(dma) = chunks.take() {
        let physaddr = u32::try_from(dma.seg().addr).map_err(|_| USBD_NOMEM)?;
        let id = ItdId(st.itds.len() as u32);
        let free = st.freeitds;
        st.itds.push(OhciSoftItd {
            dma,
            nextitd: free,
            dnext: None,
            physaddr,
            hprev: None,
            hnext: None,
            hashed: false,
            xfer: None,
            sed: None,
            flags: 0,
            #[cfg(feature = "diagnostic")]
            isdone: false,
        });
        st.freeitds = Some(id);
        st.nfreeitds += 1;
    }
    Ok(())
}

/// The state's lock with at least `eds` EDs, `tds` TDs and `itds` ITDs on the free lists,
/// so what the caller builds next cannot fail half way; a list short of descriptors is
/// refilled with the lock let go, a chunk at a time (the C allocates one descriptor at a
/// time and refills inside `ohci_alloc_*`). `USBD_NOMEM` when the memory is not there.
fn ohci_reserve(
    sc: &Ohci,
    eds: usize,
    tds: usize,
    itds: usize,
) -> Result<MutexedGuard<'_, OhciState>, UsbdStatus> {
    loop {
        let st = sc.st.lock();
        let short = (st.nfreeeds < eds, st.nfreetds < tds, st.nfreeitds < itds);
        if short == (false, false, false) {
            return Ok(st);
        }
        drop(st);
        if short.0 {
            ohci_grow_eds(sc)?;
        }
        if short.1 {
            ohci_grow_tds(sc)?;
        }
        if short.2 {
            ohci_grow_itds(sc)?;
        }
    }
}

/// [`ohci_reserve`] for a transfer on `sed`'s pipe: `tds` TDs, `itds` ITDs and room for
/// its in-flight entry, so the start that follows cannot fail half way.
fn ohci_reserve_xfer(
    sc: &Ohci,
    sed: EdId,
    tds: usize,
    itds: usize,
) -> Result<MutexedGuard<'_, OhciState>, UsbdStatus> {
    let mut st = ohci_reserve(sc, 0, tds, itds)?;
    if let Some(ps) = st.pipe_mut(sed)
        && ps.inflight.try_reserve(1).is_err()
    {
        return Err(USBD_NOMEM);
    }
    Ok(st)
}

/// `ohci_alloc_sed(sc)` from a reserved free list: its hardware descriptor zeroed.
fn ohci_alloc_sed(st: &mut OhciState) -> EdId {
    let Some(id) = st.freeeds else {
        kpanic(format_args!("ohci_alloc_sed: no ED reserved"));
    };
    let sed = st.ed_mut(id);
    let next = sed.next;
    sed.dma.zero(0, OHCI_SED_SIZE);
    sed.next = None;
    sed.pipe = None;
    st.freeeds = next;
    st.nfreeeds -= 1;
    id
}

/// `ohci_free_sed(sc, sed)`: the ED back on the free list, with its pipe's state.
fn ohci_free_sed(st: &mut OhciState, id: EdId) {
    let free = st.freeeds;
    let sed = st.ed_mut(id);
    sed.pipe = None;
    sed.next = free;
    st.freeeds = Some(id);
    st.nfreeeds += 1;
}

/// `ohci_hash_add_td(sc, std)`.
fn ohci_hash_add_td(st: &mut OhciState, id: TdId) {
    let h = ohci_hash(st.td(id).physaddr);
    let head = st.hash_tds[h];
    if let Some(n) = head {
        st.td_mut(n).hprev = Some(id);
    }
    let td = st.td_mut(id);
    td.hprev = None;
    td.hnext = head;
    td.hashed = true;
    st.hash_tds[h] = Some(id);
}

/// `ohci_hash_rem_td(sc, std)`.
fn ohci_hash_rem_td(st: &mut OhciState, id: TdId) {
    let (prev, next, h) = {
        let td = st.td(id);
        if !td.hashed {
            return;
        }
        (td.hprev, td.hnext, ohci_hash(td.physaddr))
    };
    match prev {
        Some(p) => st.td_mut(p).hnext = next,
        None => st.hash_tds[h] = next,
    }
    if let Some(n) = next {
        st.td_mut(n).hprev = prev;
    }
    let td = st.td_mut(id);
    td.hprev = None;
    td.hnext = None;
    td.hashed = false;
}

/// `ohci_hash_find_td(sc, a)`.
fn ohci_hash_find_td(st: &OhciState, a: u32) -> Option<TdId> {
    let mut p = st.hash_tds[ohci_hash(a)];
    while let Some(id) = p {
        let td = st.td(id);
        if td.physaddr == a {
            return Some(id);
        }
        p = td.hnext;
    }
    None
}

/// `ohci_hash_add_itd(sc, sitd)`.
fn ohci_hash_add_itd(st: &mut OhciState, id: ItdId) {
    let h = ohci_hash(st.itd(id).physaddr);
    let head = st.hash_itds[h];
    if let Some(n) = head {
        st.itd_mut(n).hprev = Some(id);
    }
    let itd = st.itd_mut(id);
    itd.hprev = None;
    itd.hnext = head;
    itd.hashed = true;
    st.hash_itds[h] = Some(id);
}

/// `ohci_hash_rem_itd(sc, sitd)`.
fn ohci_hash_rem_itd(st: &mut OhciState, id: ItdId) {
    let (prev, next, h) = {
        let itd = st.itd(id);
        if !itd.hashed {
            return;
        }
        (itd.hprev, itd.hnext, ohci_hash(itd.physaddr))
    };
    match prev {
        Some(p) => st.itd_mut(p).hnext = next,
        None => st.hash_itds[h] = next,
    }
    if let Some(n) = next {
        st.itd_mut(n).hprev = prev;
    }
    let itd = st.itd_mut(id);
    itd.hprev = None;
    itd.hnext = None;
    itd.hashed = false;
}

/// `ohci_hash_find_itd(sc, a)`.
fn ohci_hash_find_itd(st: &OhciState, a: u32) -> Option<ItdId> {
    let mut p = st.hash_itds[ohci_hash(a)];
    while let Some(id) = p {
        let itd = st.itd(id);
        if itd.physaddr == a {
            return Some(id);
        }
        p = itd.hnext;
    }
    None
}

/// `ohci_alloc_std(sc)` from a reserved free list: zeroed, no transfer, hashed.
fn ohci_alloc_std(st: &mut OhciState) -> TdId {
    let Some(id) = st.freetds else {
        kpanic(format_args!("ohci_alloc_std: no TD reserved"));
    };
    let td = st.td_mut(id);
    let next = td.nexttd;
    td.dma.zero(0, OHCI_STD_SIZE);
    td.nexttd = None;
    td.dnext = None;
    td.xfer = None;
    td.sed = None;
    td.len = 0;
    td.flags = 0;
    st.freetds = next;
    st.nfreetds -= 1;
    ohci_hash_add_td(st, id);
    id
}

/// `ohci_free_std(sc, std)`: unhashed and back on the free list; its transfer's handle is
/// given back (never the last: the pipe's queue or the caller holds one).
fn ohci_free_std(st: &mut OhciState, id: TdId) {
    ohci_hash_rem_td(st, id);
    let free = st.freetds;
    let td = st.td_mut(id);
    td.xfer = None;
    td.sed = None;
    td.flags = 0;
    td.dnext = None;
    td.nexttd = free;
    st.freetds = Some(id);
    st.nfreetds += 1;
}

/// `ohci_alloc_sitd(sc)` from a reserved free list: zeroed, no transfer, hashed.
fn ohci_alloc_sitd(st: &mut OhciState) -> ItdId {
    let Some(id) = st.freeitds else {
        kpanic(format_args!("ohci_alloc_sitd: no ITD reserved"));
    };
    let itd = st.itd_mut(id);
    let next = itd.nextitd;
    itd.dma.zero(0, OHCI_SITD_SIZE);
    itd.nextitd = None;
    itd.dnext = None;
    itd.xfer = None;
    itd.sed = None;
    itd.flags = 0;
    #[cfg(feature = "diagnostic")]
    {
        itd.isdone = false;
    }
    st.freeitds = next;
    st.nfreeitds -= 1;
    ohci_hash_add_itd(st, id);
    id
}

/// `ohci_free_sitd(sc, sitd)`.
fn ohci_free_sitd(st: &mut OhciState, id: ItdId) {
    #[cfg(feature = "diagnostic")]
    {
        let itd = st.itd_mut(id);
        if !itd.isdone {
            kpanic(format_args!(
                "ohci_free_sitd: sitd=0x{:08x} not done",
                itd.physaddr
            ));
        }
        // Warn double free.
        itd.isdone = false;
    }
    ohci_hash_rem_itd(st, id);
    let free = st.freeitds;
    let itd = st.itd_mut(id);
    itd.xfer = None;
    itd.sed = None;
    itd.flags = 0;
    itd.dnext = None;
    itd.nextitd = free;
    st.freeitds = Some(id);
    st.nfreeitds += 1;
}

/// `ohci_activate(self, act)`.
pub fn ohci_activate(sc: &Ohci, dev: &DevRef, act: i32) -> Result<(), Errno> {
    let bus = sc.bus();
    let polling = |d: i32| {
        if let Some(b) = bus {
            b.use_polling.set(b.use_polling.get() + d);
        }
    };
    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);
            polling(1);
            let mut reg = sc.oread4(OHCI_CONTROL) & !OHCI_HCFS_MASK;
            {
                let mut st = sc.st.lock();
                if st.control == 0 {
                    // Preserve register values, in case that APM BIOS does not recover
                    // them.
                    st.control = reg;
                    st.intre = sc.oread4(OHCI_INTERRUPT_ENABLE);
                    st.ival = ohci_get_ival(sc.oread4(OHCI_FM_INTERVAL));
                }
            }
            reg |= OHCI_HCFS_SUSPEND;
            sc.owrite4(OHCI_CONTROL, reg);
            ohci_delay_ms(sc, USB_RESUME_WAIT);
            polling(-1);
            rv
        }
        DVACT_RESUME => {
            polling(1);

            // Some broken BIOSes do not recover these values.
            let (hcca, ctrl, bulk, control, intre, ival) = {
                let st = sc.st.lock();
                (
                    st.hcca.as_ref().map_or(0, |h| h.dmaaddr(0) as u32),
                    st.ctrl_head.map_or(0, |e| st.ed(e).physaddr),
                    st.bulk_head.map_or(0, |e| st.ed(e).physaddr),
                    st.control,
                    st.intre,
                    st.ival,
                )
            };
            sc.owrite4(OHCI_HCCA, hcca);
            sc.owrite4(OHCI_CONTROL_HEAD_ED, ctrl);
            sc.owrite4(OHCI_BULK_HEAD_ED, bulk);
            if intre != 0 {
                sc.owrite4(OHCI_INTERRUPT_ENABLE, intre & (OHCI_ALL_INTRS | OHCI_MIE));
            }
            let mut reg = if control != 0 {
                control
            } else {
                sc.oread4(OHCI_CONTROL)
            };
            reg |= OHCI_HCFS_RESUME;
            sc.owrite4(OHCI_CONTROL, reg);
            ohci_delay_ms(sc, USB_RESUME_DELAY);
            reg = (reg & !OHCI_HCFS_MASK) | OHCI_HCFS_OPERATIONAL;
            sc.owrite4(OHCI_CONTROL, reg);

            let mut reg = (sc.oread4(OHCI_FM_REMAINING) & OHCI_FIT) ^ OHCI_FIT;
            reg |= ohci_fsmps(ival) | ival;
            sc.owrite4(OHCI_FM_INTERVAL, reg);
            sc.owrite4(OHCI_PERIODIC_START, ohci_periodic(ival));

            // Fiddle the No OverCurrent Protection to avoid a chip bug.
            let reg = sc.oread4(OHCI_RH_DESCRIPTOR_A);
            sc.owrite4(OHCI_RH_DESCRIPTOR_A, reg | OHCI_NOCP);
            sc.owrite4(OHCI_RH_STATUS, OHCI_LPSC); // Enable port power
            ohci_delay_ms(sc, OHCI_ENABLE_POWER_DELAY);
            sc.owrite4(OHCI_RH_DESCRIPTOR_A, reg);

            ohci_delay_ms(sc, USB_RESUME_RECOVERY);
            {
                let mut st = sc.st.lock();
                st.control = 0;
                st.intre = 0;
                st.ival = 0;
            }
            polling(-1);
            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            sc.owrite4(OHCI_CONTROL, OHCI_HCFS_RESET);
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

/// `ohci_detach(self, flags)`: the children detached, the RHSC timeout stopped, the stray
/// tasks given time; the transfers' abort tasks are waited for (the C's 300 ms is kept
/// too), so none runs on a transfer of a detached controller.
pub fn ohci_detach(sc: &Ohci, dev: &DevRef, flags: i32) -> Result<(), Errno> {
    config_detach_children(dev, flags)?;

    sc.tmo_rhsc.del();

    // usb(4) has disestablished the soft interrupt: an abort asleep for its run is woken
    // here, so its task ends.
    ohci_softwake(sc);
    ohci_wait_abort_tasks(sc);

    if let Some(bus) = sc.bus() {
        usb_delay_ms(bus, 300); // XXX let stray task complete
    }

    // free data structures XXX

    Ok(())
}

/// The abort tasks of every transfer a descriptor still names, waited for (with the lock
/// let go: `usb_rem_wait_task` sleeps).
fn ohci_wait_abort_tasks(sc: &Ohci) {
    let mut held: alloc::vec::Vec<XferRef> = alloc::vec::Vec::new();
    {
        let st = sc.st.lock();
        held.extend(st.tds.iter().filter_map(|t| t.xfer.clone()));
        held.extend(st.itds.iter().filter_map(|t| t.xfer.clone()));
    }
    for x in &held {
        usb_rem_wait_task(&x.abort_task);
    }
}

/// `ohci_checkrev(sc)`: the revision printed and checked (1.0 only); on success the bus is
/// made (`USBREV_1_0`), the C's `sc_bus.usbrev`.
pub fn ohci_checkrev(sc: &'static Ohci) -> Result<(), UsbdStatus> {
    let rev = sc.oread4(OHCI_REVISION);
    printf(format_args!(
        "version {}.{}{}\n",
        ohci_rev_hi(rev),
        ohci_rev_lo(rev),
        if ohci_rev_legacy(rev) != 0 {
            ", legacy support"
        } else {
            ""
        }
    ));

    if ohci_rev_hi(rev) != 1 || ohci_rev_lo(rev) != 0 {
        printf(format_args!("{}: unsupported OHCI revision\n", sc.xname()));
        return Err(USBD_INVAL);
    }
    if sc.bus().is_none() {
        let bus =
            UsbdBus::alloc(Box::new(OhciBus(sc)), sc.dmat, false, USBREV_1_0).ok_or(USBD_NOMEM)?;
        let _ = sc.bus.set(bus);
    }
    Ok(())
}

/// `ohci_handover(sc)`: the controller taken from the SMM (BIOS) if it owns it.
pub fn ohci_handover(sc: &Ohci) -> Result<(), UsbdStatus> {
    let mut ctl = sc.oread4(OHCI_CONTROL);
    if ctl & OHCI_IR != 0 {
        // SMM active, request change
        let intre = sc.st.lock().intre;
        if intre & (OHCI_OC | OHCI_MIE) == (OHCI_OC | OHCI_MIE) {
            sc.owrite4(OHCI_INTERRUPT_ENABLE, OHCI_MIE);
        }
        let s = sc.oread4(OHCI_COMMAND_STATUS);
        sc.owrite4(OHCI_COMMAND_STATUS, s | OHCI_OCR);
        let mut i = 0;
        while i < 100 && ctl & OHCI_IR != 0 {
            ohci_delay_ms(sc, 1);
            ctl = sc.oread4(OHCI_CONTROL);
            i += 1;
        }
        sc.owrite4(OHCI_INTERRUPT_DISABLE, OHCI_MIE);
        if ctl & OHCI_IR != 0 {
            printf(format_args!(
                "{}: SMM does not respond, will reset\n",
                sc.xname()
            ));
        }
    }
    Ok(())
}

/// `ohci_init(sc)`: the transfer pool, the HCCA, the list heads and the interrupt tree,
/// the controller reset and started, the root hub's ports counted and the interrupts
/// enabled. [`ohci_checkrev`] made the bus.
pub fn ohci_init(sc: &'static Ohci) -> Result<(), UsbdStatus> {
    let Some(bus) = sc.bus() else {
        return Err(USBD_INVAL);
    };

    // The first controller makes the pool; a later one finds it made.
    let _ = OHCIXFER.init_recorded(IPL_SOFTUSB, 0, "ohcixfer");

    // timeout_set(&sc->sc_tmo_rhsc, ohci_rhsc_enable, sc), before anything to undo.
    let me = MArc::new(M_DEVBUF, M_NOWAIT, OhciHandle(sc)).ok_or(USBD_NOMEM)?;
    sc.tmo_rhsc
        .set_shared(ohci_rhsc_enable, MArc::erase(me), KCLOCK_NONE, 0);

    // XXX determine alignment by R/W
    // Allocate the HCCA area.
    let mut hcca = usb_allocmem(bus, OHCI_HCCA_SIZE, OHCI_HCCA_ALIGN, USB_DMA_COHERENT)?;
    hcca.zero(0, OHCI_HCCA_SIZE);
    let hccaphys = hcca.dmaaddr(0) as u32;

    // The dummy EDs that start the control, bulk and isochronous lists, and all the dummy
    // EDs that make up the interrupt tree.
    let mut st = match ohci_reserve(sc, 3 + OHCI_NO_EDS, 0, 0) {
        Ok(st) => st,
        Err(e) => {
            usb_freemem(bus, hcca);
            return Err(e);
        }
    };
    st.eintrs = OHCI_NORMAL_INTRS;
    let mut heads = [EdId(0); 3];
    for h in &mut heads {
        let sed = ohci_alloc_sed(&mut st);
        let ed = st.ed_mut(sed);
        let f = ed.get(ED_FLAGS);
        ed.set(ED_FLAGS, f | OHCI_ED_SKIP);
        *h = sed;
    }
    let [ctrl, bulk, isoc] = heads;
    st.ctrl_head = Some(ctrl);
    st.bulk_head = Some(bulk);
    st.isoc_head = Some(isoc);
    for i in 0..OHCI_NO_EDS {
        let sed = ohci_alloc_sed(&mut st);
        // All ED fields are set to 0.
        st.tree[i] = Some(sed);
        let psed = if i != 0 {
            st.tree[(i - 1) / 2].unwrap_or(isoc)
        } else {
            isoc
        };
        let pphys = st.ed(psed).physaddr;
        let ed = st.ed_mut(sed);
        let f = ed.get(ED_FLAGS);
        ed.set(ED_FLAGS, f | OHCI_ED_SKIP);
        ed.next = Some(psed);
        ed.set(ED_NEXTED, pphys);
    }
    // Fill HCCA interrupt table. The bit reversal is to get the tree set up properly to
    // spread the interrupts.
    for (i, &r) in REVBITS.iter().enumerate() {
        let leaf = st.tree[OHCI_NO_EDS - OHCI_NO_INTRS + i].map_or(0, |e| st.ed(e).physaddr);
        hcca.write::<u32>(usize::from(r) * 4, leaf.to_le());
    }
    let (ctrlphys, bulkphys) = (st.ed(ctrl).physaddr, st.ed(bulk).physaddr);
    st.hcca = Some(hcca);
    drop(st);

    // Preserve values programmed by SMM/BIOS but lost over reset.
    let ctl = sc.oread4(OHCI_CONTROL);
    let rwc = ctl & OHCI_RWC;
    let fm = sc.oread4(OHCI_FM_INTERVAL);
    let desca = sc.oread4(OHCI_RH_DESCRIPTOR_A);
    let descb = sc.oread4(OHCI_RH_DESCRIPTOR_B);

    // Determine in what context we are running.
    if ctl & OHCI_IR != 0 {
        sc.owrite4(OHCI_CONTROL, OHCI_HCFS_RESET | rwc);
    }
    // Controller was cold started (or taken from the SMM).
    usb_delay_ms(bus, USB_BUS_RESET_DELAY);

    // This reset should not be necessary according to the OHCI spec, but without it some
    // controllers do not start.
    sc.owrite4(OHCI_CONTROL, OHCI_HCFS_RESET | rwc);
    usb_delay_ms(bus, USB_BUS_RESET_DELAY);

    // We now own the host controller and the bus has been reset.

    sc.owrite4(OHCI_COMMAND_STATUS, OHCI_HCR); // Reset HC
    // Nominal time for a reset is 10 us.
    let mut hcr = 0;
    for _ in 0..10 {
        delay(10);
        hcr = sc.oread4(OHCI_COMMAND_STATUS) & OHCI_HCR;
        if hcr == 0 {
            break;
        }
    }
    if hcr != 0 {
        printf(format_args!("{}: reset timeout\n", sc.xname()));
        let mut st = sc.st.lock();
        for i in 0..OHCI_NO_EDS {
            if let Some(e) = st.tree[i].take() {
                ohci_free_sed(&mut st, e);
            }
        }
        for h in [
            st.isoc_head.take(),
            st.bulk_head.take(),
            st.ctrl_head.take(),
        ]
        .into_iter()
        .flatten()
        {
            ohci_free_sed(&mut st, h);
        }
        let hcca = st.hcca.take();
        drop(st);
        if let Some(h) = hcca {
            usb_freemem(bus, h);
        }
        return Err(USBD_IOERROR);
    }

    // The controller is now in SUSPEND state, we have 2ms to finish.

    // Set up HC registers.
    sc.owrite4(OHCI_HCCA, hccaphys);
    sc.owrite4(OHCI_CONTROL_HEAD_ED, ctrlphys);
    sc.owrite4(OHCI_BULK_HEAD_ED, bulkphys);
    // disable all interrupts and then switch on all desired interrupts
    sc.owrite4(OHCI_INTERRUPT_DISABLE, OHCI_ALL_INTRS);
    // switch on desired functional features
    let mut ctl = sc.oread4(OHCI_CONTROL);
    ctl &= !(OHCI_CBSR_MASK | OHCI_LES | OHCI_HCFS_MASK | OHCI_IR);
    ctl |= OHCI_PLE | OHCI_IE | OHCI_CLE | OHCI_BLE | OHCI_RATIO_1_4 | OHCI_HCFS_OPERATIONAL | rwc;
    // And finally start it!
    sc.owrite4(OHCI_CONTROL, ctl);

    // The controller is now OPERATIONAL. Set a some final registers that should be set
    // earlier, but that the controller ignores when in the SUSPEND state.
    let ival = ohci_get_ival(fm);
    let mut fm = (sc.oread4(OHCI_FM_REMAINING) & OHCI_FIT) ^ OHCI_FIT;
    fm |= ohci_fsmps(ival) | ival;
    sc.owrite4(OHCI_FM_INTERVAL, fm);
    let per = ohci_periodic(ival); // 90% periodic
    sc.owrite4(OHCI_PERIODIC_START, per);

    // Fiddle the No OverCurrent Protection bit to avoid chip bug.
    sc.owrite4(OHCI_RH_DESCRIPTOR_A, desca | OHCI_NOCP);
    sc.owrite4(OHCI_RH_STATUS, OHCI_LPSC); // Enable port power
    usb_delay_ms(bus, OHCI_ENABLE_POWER_DELAY);
    sc.owrite4(OHCI_RH_DESCRIPTOR_A, desca);
    sc.owrite4(OHCI_RH_DESCRIPTOR_B, descb);
    usb_delay_ms(bus, ohci_get_potpgt(desca) * UHD_PWRON_FACTOR as u32);

    // The AMD756 requires a delay before re-reading the register, otherwise it will
    // occasionally report 0 ports.
    sc.noport.store(0, Ordering::Relaxed);
    let mut i = 0;
    while i < 10 && sc.noport() == 0 {
        usb_delay_ms(bus, OHCI_READ_DESC_DELAY);
        let n = ohci_get_ndp(sc.oread4(OHCI_RH_DESCRIPTOR_A));
        sc.noport.store(n as i32, Ordering::Relaxed);
        i += 1;
    }

    let eintrs = {
        let mut st = sc.st.lock();
        st.control = 0;
        st.intre = 0;
        st.eintrs
    };

    // Finally, turn on interrupts.
    sc.owrite4(OHCI_INTERRUPT_ENABLE, eintrs | OHCI_MIE);

    Ok(())
}

/// `ohci_intr(p)`: the hard interrupt, ignored while the bus is dying or polled.
pub fn ohci_intr(sc: &Ohci) -> i32 {
    let Some(bus) = sc.bus() else {
        return 0;
    };
    if bus.dying.get() != 0 {
        return 0;
    }

    // If we get an interrupt while polling, then just ignore it.
    if bus.use_polling.get() != 0 {
        return 0;
    }

    ohci_intr1(sc)
}

/// What `ohci_intr1` prints, once its lock is let go, in the C's order.
#[derive(Default)]
struct IntrNotes {
    /// `"%u scheduling overruns"`.
    overruns: Option<u32>,
    /// `"resume detect"`.
    resume: bool,
    /// `"unrecoverable error, controller halted"`.
    halted: bool,
    /// `"blocking intrs 0x%x"`.
    blocked: u32,
}

/// `ohci_intr1(sc)`: the interrupt status read (from the HCCA's done head first), the done
/// list taken, the root hub's change marked for the soft interrupt, the errors reported,
/// what is left unprocessed blocked.
pub fn ohci_intr1(sc: &Ohci) -> i32 {
    let Some(bus) = sc.bus() else {
        return 0;
    };
    let mut notes = IntrNotes::default();
    let mut sched = false;
    let mut rhsc = false;
    {
        let mut st = sc.st.lock();
        // In case the interrupt occurs before initialization has completed.
        let Some(hcca) = st.hcca.as_mut() else {
            drop(st);
            #[cfg(feature = "diagnostic")]
            printf(format_args!("ohci_intr: sc->sc_hcca == NULL\n"));
            return 0;
        };

        let mut intrs = 0;
        let mut done = u32::from_le(hcca.read::<u32>(HCCA_DONE_HEAD));
        if done != 0 {
            if done & !OHCI_DONE_INTRS != 0 {
                intrs = OHCI_WDH;
            }
            if done & OHCI_DONE_INTRS != 0 {
                intrs |= sc.oread4(OHCI_INTERRUPT_STATUS);
            }
            hcca.write::<u32>(HCCA_DONE_HEAD, 0);
        } else {
            intrs = sc.oread4(OHCI_INTERRUPT_STATUS);
            // If we've flushed out a WDH then reread
            if intrs & OHCI_WDH != 0 {
                done = u32::from_le(hcca.read::<u32>(HCCA_DONE_HEAD));
                hcca.write::<u32>(HCCA_DONE_HEAD, 0);
            }
        }

        if intrs == 0xffff_ffff {
            bus.dying.set(1);
            return 0;
        }

        if intrs == 0 {
            return 0;
        }

        intrs &= !OHCI_MIE;
        sc.owrite4(OHCI_INTERRUPT_STATUS, intrs); // Acknowledge
        let mut eintrs = intrs & st.eintrs;
        if eintrs == 0 {
            return 0;
        }

        bus.intr_context.set(bus.intr_context.get() + 1);
        bus.no_intrs.set(bus.no_intrs.get().wrapping_add(1));

        if eintrs & OHCI_SO != 0 {
            st.overrun_cnt = st.overrun_cnt.wrapping_add(1);
            if usbd_ratecheck(&mut st.overrun_ntc) {
                notes.overruns = Some(st.overrun_cnt);
                st.overrun_cnt = 0;
            }
            // XXX do what
            eintrs &= !OHCI_SO;
        }
        if eintrs & OHCI_WDH != 0 {
            ohci_add_done(&mut st, done & !OHCI_DONE_INTRS);
            sched = true;
            eintrs &= !OHCI_WDH;
        }
        if eintrs & OHCI_RD != 0 {
            notes.resume = true;
            // XXX process resume detect
        }
        if eintrs & OHCI_UE != 0 {
            notes.halted = true;
            sc.owrite4(OHCI_CONTROL, OHCI_HCFS_RESET);
            // XXX what else
        }
        if eintrs & OHCI_RHSC != 0 {
            // `ohci_rhsc(sc, sc->sc_intrxfer)`, from the soft interrupt.
            st.rhsc = true;
            sched = true;
            // Disable RHSC interrupt for now, because it will be on until the port has
            // been reset.
            ohci_rhsc_able(sc, &mut st, false);

            // Do not allow RHSC interrupts > 1 per second
            rhsc = true;
            eintrs &= !OHCI_RHSC;
        }

        bus.intr_context.set(bus.intr_context.get() - 1);

        if eintrs != 0 {
            // Block unprocessed interrupts. XXX
            sc.owrite4(OHCI_INTERRUPT_DISABLE, eintrs);
            st.eintrs &= !eintrs;
            notes.blocked = eintrs;
        }
    }

    if let Some(n) = notes.overruns {
        printf(format_args!("{}: {} scheduling overruns\n", sc.xname(), n));
    }
    if notes.resume {
        printf(format_args!("{}: resume detect\n", sc.xname()));
    }
    if notes.halted {
        printf(format_args!(
            "{}: unrecoverable error, controller halted\n",
            sc.xname()
        ));
    }
    if rhsc {
        sc.tmo_rhsc.as_pin().add_sec(1);
    }
    if sched {
        usb_schedsoftintr(bus);
    }
    if notes.blocked != 0 {
        printf(format_args!(
            "{}: blocking intrs 0x{:x}\n",
            sc.xname(),
            notes.blocked
        ));
    }

    1
}

/// `ohci_rhsc_able(sc, on)`: the root hub status change interrupt enabled or disabled.
fn ohci_rhsc_able(sc: &Ohci, st: &mut OhciState, on: bool) {
    if on {
        st.eintrs |= OHCI_RHSC;
        sc.owrite4(OHCI_INTERRUPT_ENABLE, OHCI_RHSC);
    } else {
        st.eintrs &= !OHCI_RHSC;
        sc.owrite4(OHCI_INTERRUPT_DISABLE, OHCI_RHSC);
    }
}

/// `ohci_rhsc_enable(v_sc)`: the RHSC timeout, a second after a change: the ports looked
/// at again and the change interrupt enabled.
fn ohci_rhsc_enable(arg: &AnyArc) {
    let Some(h) = arg.downcast_ref::<OhciHandle>() else {
        return;
    };
    let sc = h.0;
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }

    let _s = splusb();
    let ix = sc.st.lock().intrxfer.clone();
    ohci_rhsc(sc, ix.as_ref());

    let mut st = sc.st.lock();
    ohci_rhsc_able(sc, &mut st, true);
}

/// `ohci_rhsc(sc, xfer)`: the root hub's interrupt transfer completed with a bit per port
/// whose change bits are set.
fn ohci_rhsc(sc: &Ohci, xfer: Option<&XferRef>) {
    let _hstatus = sc.oread4(OHCI_RH_STATUS);

    let Some(xfer) = xfer else {
        // Just ignore the change.
        return;
    };

    let length = xfer.length.get() as usize;
    let m = i64::from(sc.noport()).min(length as i64 * 8 - 1);
    {
        let mut og = xfer.owned.lock();
        if let Some(d) = og.dmabuf.as_mut() {
            let n = length.min(d.len());
            d.zero(0, n);
            for i in 1..=m.max(0) as usize {
                // Pick out CHANGE bits from the status reg.
                if sc.oread4(ohci_rh_port_status(i)) >> 16 != 0 && i / 8 < n {
                    let b = d.read::<u8>(i / 8);
                    d.write::<u8>(i / 8, b | (1 << (i % 8)));
                }
            }
        }
    }
    xfer.actlen.set(xfer.length.get());
    xfer.status.set(USBD_NORMAL_COMPLETION);

    usb_transfer_complete(xfer);
}

/// `ohci_add_done(sc, done)`: the controller's done list (bus addresses linked through the
/// descriptors' next fields, newest first) reversed and appended to the TDs' and ITDs'
/// lists the soft interrupt takes.
fn ohci_add_done(st: &mut OhciState, mut done: u32) {
    // Reverse the done list.
    let (mut sdone, mut slast): (Option<TdId>, Option<TdId>) = (None, None);
    let (mut sidone, mut silast): (Option<ItdId>, Option<ItdId>) = (None, None);
    while done != 0 {
        if let Some(std) = ohci_hash_find_td(st, done) {
            let td = st.td_mut(std);
            td.dnext = sdone;
            done = td.get(TD_NEXTTD);
            sdone = Some(std);
            slast.get_or_insert(std);
            continue;
        }
        if let Some(sitd) = ohci_hash_find_itd(st, done) {
            let itd = st.itd_mut(sitd);
            itd.dnext = sidone;
            done = itd.get(ITD_NEXTITD);
            sidone = Some(sitd);
            silast.get_or_insert(sitd);
            continue;
        }
        kpanic(format_args!("ohci_add_done: addr 0x{done:08x} not found"));
    }

    // sdone & sidone now hold the done lists. Put them on the already processed lists.
    if let (Some(h), Some(l)) = (sdone, slast) {
        st.sdone = Some(match st.sdone {
            Some((oh, ol)) => {
                st.td_mut(ol).dnext = Some(h);
                (oh, l)
            }
            None => (h, l),
        });
    }
    if let (Some(h), Some(l)) = (sidone, silast) {
        st.sidone = Some(match st.sidone {
            Some((oh, ol)) => {
                st.itd_mut(ol).dnext = Some(h);
                (oh, l)
            }
            None => (h, l),
        });
    }
}

/// The C's `usb_syncmem(&xfer->dmabuf, 0, len, ..)` for the transfer's direction, before
/// (`post` false) or after the controller's access.
fn ohci_xfer_syncmem(xfer: &UsbdXfer, len: usize, post: bool) {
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

/// The completions a soft interrupt run gathered, run in order with no lock held.
fn ohci_apply(acts: &mut [Option<Act>]) {
    for act in acts.iter_mut().filter_map(Option::take) {
        match act {
            Act::Untime(x) => {
                x.timeout_handle.del();
                usb_rem_task(&x.abort_task);
            }
            Act::Done(x, status, sync) => {
                x.timeout_handle.del();
                usb_rem_task(&x.abort_task);
                if sync != 0 {
                    ohci_xfer_syncmem(&x, sync as usize, true);
                }
                x.status.set(status);
                let s = splusb();
                usb_transfer_complete(&x);
                drop(s);
            }
        }
    }
}

/// The status of a transfer whose TD halted its endpoint with condition code `cc`: a stall
/// is `USBD_STALLED`, a short read (`OHCI_CC_DATA_UNDERRUN`) a normal completion, any other
/// code `USBD_IOERROR`.
fn ohci_halt_status(cc: u32) -> UsbdStatus {
    match cc {
        OHCI_CC_STALL => USBD_STALLED,
        OHCI_CC_DATA_UNDERRUN => USBD_NORMAL_COMPLETION,
        _ => USBD_IOERROR,
    }
}

/// Whether `x` is the transfer `r` names.
fn same_xfer(r: Option<&XferRef>, x: &XferRef) -> bool {
    r.is_some_and(|r| XferRef::ptr_eq(r, x))
}

/// Whether the soft interrupt leaves a descriptor of `x` to its abort (`USBD_CANCELLED`,
/// `USBD_TIMEOUT`).
fn ohci_aborting(x: &UsbdXfer) -> bool {
    matches!(x.status.get(), USBD_CANCELLED | USBD_TIMEOUT)
}

/// `ohci_softintr(v)`: the root hub's change reported, the retired TDs and ITDs handled in
/// done order, an abort waiting for this run woken.
fn ohci_softintr(sc: &Ohci) {
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        // An abort asleep in "ohciab" is woken all the same, or the detach that waits
        // for its task never returns.
        ohci_softwake(sc);
        return;
    }

    bus.intr_context.set(bus.intr_context.get() + 1);

    // The hard interrupt's `ohci_rhsc(sc, sc->sc_intrxfer)`.
    let rhsc = {
        let mut st = sc.st.lock();
        core::mem::take(&mut st.rhsc).then(|| st.intrxfer.clone())
    };
    if let Some(ix) = rhsc {
        ohci_rhsc(sc, ix.as_ref());
    }

    let (sdone, sidone) = {
        let mut st = sc.st.lock();
        (st.sdone.take(), st.sidone.take())
    };
    ohci_softintr_tds(sc, sdone.map(|d| d.0));
    ohci_softintr_itds(sc, sidone.map(|d| d.0));

    ohci_softwake(sc);

    bus.intr_context.set(bus.intr_context.get() - 1);
}

/// The abort waiting for a soft interrupt's run (`sc_softwake`) woken, if one waits.
fn ohci_softwake(sc: &Ohci) {
    let wake = core::mem::take(&mut sc.st.lock().softwake);
    if wake {
        wakeup(sc.softwake_wchan());
    }
}

/// The soft interrupt's walk of the retired TDs, from `sdone`.
fn ohci_softintr_tds(sc: &Ohci, sdone: Option<TdId>) {
    let mut acts: [Option<Act>; BATCH] = [const { None }; BATCH];
    let mut n = 0;
    let mut st = sc.st.lock();
    let mut next = sdone;
    while let Some(std) = next {
        next = st.td(std).dnext;
        let Some(xfer) = st.td(std).xfer.clone() else {
            // There seems to be no xfer associated with this TD. It is tailp that happened
            // to end up on the done queue, or a TD of a transfer that is gone.
            if st.td(std).flags & OHCI_DESC_DEAD != 0 {
                ohci_free_std(&mut st, std);
            }
            continue;
        };
        if ohci_aborting(&xfer) {
            // Handled by abort routine.
            st.td_mut(std).flags |= OHCI_DESC_SEEN;
            continue;
        }

        let (flags, len, cbp, be, tdflags, sed) = {
            let td = st.td(std);
            (
                td.flags,
                u32::from(td.len),
                td.get(TD_CBP),
                td.get(TD_BE),
                td.get(TD_FLAGS),
                td.sed,
            )
        };
        let mut len = len;
        if cbp != 0 {
            len = len.wrapping_sub(be.wrapping_sub(cbp).wrapping_add(1));
        }
        if flags & OHCI_ADD_LEN != 0 {
            xfer.actlen.set(xfer.actlen.get().wrapping_add(len));
        }

        let cc = ohci_td_get_cc(tdflags);
        let act = if cc == OHCI_CC_NO_ERROR {
            let nexttd = st.td(std).nexttd;
            let entry = sed.and_then(|e| st.pipe_mut(e)).and_then(|ps| {
                let i = ps.inflight_of(&xfer)?;
                if ps.inflight[i].first == Desc::Td(std)
                    && let Some(nx) = nexttd
                {
                    ps.inflight[i].first = Desc::Td(nx);
                }
                Some(i)
            });
            ohci_free_std(&mut st, std);
            if flags & OHCI_CALL_DONE == 0 {
                Act::Untime(xfer)
            } else {
                // The transfer's end is the one that takes its entry.
                let Some(i) = entry else {
                    continue;
                };
                if let Some(ps) = sed.and_then(|e| st.pipe_mut(e)) {
                    ps.inflight.swap_remove(i);
                }
                let actlen = xfer.actlen.get();
                Act::Done(xfer, USBD_NORMAL_COMPLETION, actlen)
            }
        } else {
            // Endpoint is halted. First unlink all the TDs belonging to the failed
            // transfer, and then restart the endpoint.

            // The controller retired none of the TDs after the one that halted the endpoint,
            // so none of them is further on the done list.
            // Remove all TDs belonging to this xfer.
            let first = sed
                .and_then(|e| st.pipe_mut(e))
                .and_then(|ps| {
                    let i = ps.inflight_of(&xfer)?;
                    Some(ps.inflight.swap_remove(i).first)
                })
                .and_then(|d| match d {
                    Desc::Td(t) => Some(t),
                    Desc::Itd(_) => None,
                });
            let mut p = Some(first.unwrap_or(std));
            while let Some(t) = p
                && same_xfer(st.td(t).xfer.as_ref(), &xfer)
            {
                p = st.td(t).nexttd;
                ohci_free_std(&mut st, t);
            }

            // clear halt
            if let (Some(e), Some(t)) = (sed, p) {
                let phys = st.td(t).physaddr;
                st.ed_mut(e).set(ED_HEADP, phys);
            }
            sc.owrite4(OHCI_COMMAND_STATUS, OHCI_CLF);

            if first.is_none() {
                // The transfer's end is someone else's.
                continue;
            }
            let status = ohci_halt_status(cc);
            let sync = if status == USBD_NORMAL_COMPLETION {
                xfer.actlen.get()
            } else {
                0
            };
            Act::Done(xfer, status, sync)
        };
        acts[n] = Some(act);
        n += 1;
        if n == BATCH {
            drop(st);
            ohci_apply(&mut acts[..n]);
            n = 0;
            st = sc.st.lock();
        }
    }
    drop(st);
    ohci_apply(&mut acts[..n]);
}

/// The soft interrupt's walk of the retired ITDs, from `sidone`: an isochronous transfer
/// ends with its last ITD, whose walk from the first gives the frames' lengths.
fn ohci_softintr_itds(sc: &Ohci, sidone: Option<ItdId>) {
    let mut acts: [Option<Act>; BATCH] = [const { None }; BATCH];
    let mut n = 0;
    let mut st = sc.st.lock();
    let mut next = sidone;
    while let Some(sitd) = next {
        next = st.itd(sitd).dnext;
        let Some(xfer) = st.itd(sitd).xfer.clone() else {
            if st.itd(sitd).flags & OHCI_DESC_DEAD != 0 {
                #[cfg(feature = "diagnostic")]
                {
                    st.itd_mut(sitd).isdone = true;
                }
                ohci_free_sitd(&mut st, sitd);
            }
            continue;
        };
        if ohci_aborting(&xfer) {
            // Handled by abort routine.
            st.itd_mut(sitd).flags |= OHCI_DESC_SEEN;
            continue;
        }
        #[cfg(feature = "diagnostic")]
        {
            let itd = st.itd_mut(sitd);
            if itd.isdone {
                printf(format_args!(
                    "ohci_softintr: sitd=0x{:08x} is done\n",
                    itd.physaddr
                ));
            }
            itd.isdone = true;
        }
        // The transfer's end is the one that takes its entry. An ITD passed over (not the
        // last, or a transfer whose entry is gone) is marked seen: the final walk, an abort
        // or a forget frees it, as no done queue brings it again.
        let entry = (st.itd(sitd).flags & OHCI_CALL_DONE != 0)
            .then_some(st.itd(sitd).sed)
            .flatten()
            .and_then(|sed| {
                let ps = st.pipe_mut(sed)?;
                let i = ps.inflight_of(&xfer)?;
                Some((sed, i))
            });
        let Some((sed, i)) = entry else {
            st.itd_mut(sitd).flags |= OHCI_DESC_SEEN;
            continue;
        };
        let Some(ps) = st.pipe_mut(sed) else {
            continue;
        };
        let first = ps.inflight.swap_remove(i).first;
        ps.iso_inuse -= xfer.nframes.get() as i32;
        let dir_in = ps.dir_in;

        let mut status = USBD_NORMAL_COMPLETION;
        let mut actlen = 0u32;
        let mut frame = 0usize;
        let mut og = xfer.owned.lock();
        let mut p = match first {
            Desc::Itd(f) => Some(f),
            Desc::Td(_) => None,
        };
        while let Some(s) = p
            && same_xfer(st.itd(s).xfer.as_ref(), &xfer)
        {
            let (fl, nx, itdflags) = {
                let itd = st.itd(s);
                (itd.flags, itd.nextitd, itd.get(ITD_FLAGS))
            };
            if ohci_itd_get_cc(itdflags) != OHCI_CC_NO_ERROR {
                status = USBD_IOERROR;
            }
            // For input, update frlengths with actual
            // XXX anything necessary for output?
            if dir_in && status == USBD_NORMAL_COMPLETION {
                let iframes = ohci_itd_get_fc(itdflags) as usize;
                for j in 0..iframes {
                    let psw = st.itd(s).offset(j);
                    let len = if ohci_itd_psw_get_cc(psw) & OHCI_CC_NOT_ACCESSED_MASK as u16
                        == OHCI_CC_NOT_ACCESSED as u16
                    {
                        0
                    } else {
                        ohci_itd_psw_length(psw)
                    };
                    if let Some(f) = og.frlengths.as_mut().and_then(|f| f.get_mut(frame)) {
                        *f = len;
                    }
                    actlen += u32::from(len);
                    frame += 1;
                }
            }
            if fl & OHCI_CALL_DONE != 0 || s == sitd {
                break;
            }
            ohci_free_sitd(&mut st, s);
            p = nx;
        }
        drop(og);
        ohci_free_sitd(&mut st, sitd);
        if dir_in && status == USBD_NORMAL_COMPLETION {
            xfer.actlen.set(actlen);
        }
        let sync = if status == USBD_NORMAL_COMPLETION {
            xfer.length.get()
        } else {
            0
        };
        acts[n] = Some(Act::Done(xfer, status, sync));
        n += 1;
        if n == BATCH {
            drop(st);
            ohci_apply(&mut acts[..n]);
            n = 0;
            st = sc.st.lock();
        }
    }
    drop(st);
    ohci_apply(&mut acts[..n]);
}

/// `ohci_poll(bus)`.
fn ohci_poll(sc: &Ohci) {
    let eintrs = sc.st.lock().eintrs;
    if sc.oread4(OHCI_INTERRUPT_STATUS) & eintrs != 0 {
        ohci_intr1(sc);
    }
}

/// One TD of `ohci_alloc_std_chain`'s chain: its buffer pointer and end, its length and
/// its software flags (`OHCI_ADD_LEN`, or none for the forced zero-length packet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StdSeg {
    /// `td_cbp` (0: the zero-length packet).
    pub cbp: u32,
    /// `td_be`.
    pub be: u32,
    /// `len`.
    pub len: u16,
    /// `flags`.
    pub flags: u16,
}

/// The TDs `ohci_alloc_std_chain(sc, alen, xfer, ..)` lays a buffer at `dataphys` out in,
/// handed to `f` in order: as much as one page crossing allows per TD, a multiple of the
/// endpoint's `mps` when the buffer goes on, and a zero-length TD after a write that ends on
/// a packet boundary when the transfer asks for one (or is empty). `USBD_INVAL` where the C
/// would build a TD of no length (a `wMaxPacketSize` of 0 or larger than the TD: the C
/// panics under `DIAGNOSTIC` and loops without it); `x % 0` is `x`, as arm64's `udiv`
/// gives it.
pub fn ohci_std_segments(
    dataphys: u32,
    alen: u32,
    mps: u32,
    rd: bool,
    xflags: u16,
    mut f: impl FnMut(StdSeg),
) -> Result<(), UsbdStatus> {
    let mut len = alen;
    let mut dataphys = dataphys;
    let dataphysend = ohci_page(dataphys.wrapping_add(len).wrapping_sub(1));
    while len > 0 {
        // The OHCI hardware can handle at most one page crossing.
        let curlen = if ohci_page(dataphys) == dataphysend
            || ohci_page(dataphys).wrapping_add(OHCI_PAGE_SIZE) == dataphysend
        {
            // we can handle it in this TD
            len
        } else {
            // must use multiple TDs, fill as much as possible.
            let c = 2 * OHCI_PAGE_SIZE - (dataphys & (OHCI_PAGE_SIZE - 1));
            // the length must be a multiple of the max size
            let c = c - c.checked_rem(mps).unwrap_or(c);
            if c == 0 {
                return Err(USBD_INVAL);
            }
            c
        };
        len -= curlen.min(len);
        f(StdSeg {
            cbp: dataphys,
            be: dataphys.wrapping_add(curlen).wrapping_sub(1),
            len: curlen as u16,
            flags: OHCI_ADD_LEN,
        });
        dataphys = dataphys.wrapping_add(curlen);
    }
    if !rd
        && (xflags & USBD_FORCE_SHORT_XFER != 0 || alen == 0)
        && alen.checked_rem(mps).unwrap_or(alen) == 0
    {
        // Force a 0 length transfer at the end.
        f(StdSeg {
            cbp: 0, // indicate 0 length packet
            be: !0,
            len: 0,
            flags: 0,
        });
    }
    Ok(())
}

/// The chain of `segs` written from the TD `sp` on (`ohci_alloc_std_chain`'s loop), every
/// TD of `xfer` on `sed`, a reserved TD allocated after each: the last TD written (none for
/// an empty chain) and the free TD after it.
fn ohci_fill_std_chain(
    st: &mut OhciState,
    sp: TdId,
    segs: &[StdSeg],
    tdflags: u32,
    xfer: &XferRef,
    sed: EdId,
) -> (Option<TdId>, TdId) {
    let mut cur = sp;
    let mut end = None;
    for s in segs {
        let next = ohci_alloc_std(st);
        let nphys = st.td(next).physaddr;
        let td = st.td_mut(cur);
        td.set(TD_FLAGS, tdflags);
        td.set(TD_CBP, s.cbp);
        td.nexttd = Some(next);
        td.set(TD_NEXTTD, nphys);
        td.set(TD_BE, s.be);
        td.len = s.len;
        td.flags = s.flags;
        td.xfer = Some(xfer.clone());
        td.sed = Some(sed);
        end = Some(cur);
        cur = next;
    }
    (end, cur)
}

/// The segments of `xfer`'s buffer, counted and checked before anything is allocated: the
/// TD flags, the segments (at most a page crossing each, so a few per transfer) and the
/// buffer's sync done (`ohci_alloc_std_chain`'s first step).
fn ohci_std_plan(
    xfer: &XferRef,
    p: &PipeRef,
    alen: u32,
) -> Result<(u32, alloc::vec::Vec<StdSeg>), UsbdStatus> {
    let rd = usbd_xfer_isread(xfer);
    let flags = xfer.flags.get();
    ohci_xfer_syncmem(xfer, xfer.length.get() as usize, false);
    let dataphys = xfer
        .owned
        .lock()
        .dmabuf
        .as_ref()
        .map_or(0, |d| d.dmaaddr(0) as u32);
    let tdflags = (if rd { OHCI_TD_IN } else { OHCI_TD_OUT })
        | (if flags & USBD_SHORT_XFER_OK != 0 {
            OHCI_TD_R
        } else {
            0
        })
        | OHCI_TD_NOCC
        | OHCI_TD_TOGGLE_CARRY
        | OHCI_TD_NOINTR;
    let mps = u32::from(ugetw(p.endpoint().edesc().wMaxPacketSize));
    let mut segs = alloc::vec::Vec::new();
    let mut nomem = false;
    ohci_std_segments(dataphys, alen, mps, rd, flags, |s| {
        if segs.try_reserve(1).is_ok() {
            segs.push(s);
        } else {
            nomem = true;
        }
    })?;
    if nomem {
        return Err(USBD_NOMEM);
    }
    Ok((tdflags, segs))
}

/// The end of every start: the timeout armed under the lock (`timeout` 0, or the bus
/// polled: none), so a completion on another CPU cannot come before it.
fn ohci_arm_timeout(xfer: &XferRef) {
    let timeout = xfer.timeout.get();
    if timeout != 0 && xfer.device().bus().use_polling.get() == 0 {
        xfer.timeout_handle.del();
        xfer.timeout_handle
            .set_shared(ohci_timeout, PoolArc::erase(xfer.clone()), KCLOCK_NONE, 0);
        project(xfer.as_pin(), |x| &x.timeout_handle).add_msec(u64::from(timeout));
    }
}

/// `ohci_device_request(xfer)`: the setup, data and status stages queued on a control
/// pipe's ED.
fn ohci_device_request(sc: &Ohci, op: &OhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    let req = xfer.request();
    let len = u32::from(ugetw(req.wLength));
    let isread = usbd_xfer_isread(xfer);
    let Some(sed) = op.sed() else {
        return USBD_IOERROR;
    };

    let (tdflags, segs) = if len != 0 {
        match ohci_std_plan(xfer, p, len) {
            Ok(plan) => plan,
            Err(e) => return e,
        }
    } else {
        (0, alloc::vec::Vec::new())
    };

    let reqphys = {
        let mut rq = op.reqdma.lock();
        let Some(d) = rq.as_mut() else {
            return USBD_NOMEM;
        };
        d.write::<UsbDeviceRequest>(0, req);
        d.dmaaddr(0) as u32
    };

    let mut st = match ohci_reserve_xfer(sc, sed, 2 + segs.len(), 0) {
        Ok(st) => st,
        Err(e) => return e,
    };
    let Some(setup) = st.pipe_mut(sed).and_then(|ps| ps.tail_td()) else {
        return USBD_IOERROR;
    };
    let stat0 = ohci_alloc_std(&mut st);
    let tail = ohci_alloc_std(&mut st);

    let next = stat0;
    let mut stat = stat0;

    // Set up data transaction
    if len != 0 {
        let (_end, after) = ohci_fill_std_chain(&mut st, stat0, &segs, tdflags, xfer, sed);
        stat = after; // point at free TD
        // Start toggle at 1 and then use the carried toggle.
        let td = st.td_mut(stat0);
        let f = td.get(TD_FLAGS);
        td.set(TD_FLAGS, (f & !OHCI_TD_TOGGLE_MASK) | OHCI_TD_TOGGLE_1);
    }

    let nphys = st.td(next).physaddr;
    let s = st.td_mut(setup);
    s.set(
        TD_FLAGS,
        OHCI_TD_SETUP | OHCI_TD_NOCC | OHCI_TD_TOGGLE_0 | OHCI_TD_NOINTR,
    );
    s.set(TD_CBP, reqphys);
    s.nexttd = Some(next);
    s.set(TD_NEXTTD, nphys);
    s.set(
        TD_BE,
        reqphys.wrapping_add(size_of::<UsbDeviceRequest>() as u32 - 1),
    );
    s.len = 0;
    s.xfer = Some(xfer.clone());
    s.sed = Some(sed);
    s.flags = 0;

    let tphys = st.td(tail).physaddr;
    let t = st.td_mut(stat);
    t.set(
        TD_FLAGS,
        (if isread { OHCI_TD_OUT } else { OHCI_TD_IN })
            | OHCI_TD_NOCC
            | OHCI_TD_TOGGLE_1
            | ohci_td_set_di(1),
    );
    t.set(TD_CBP, 0);
    t.nexttd = Some(tail);
    t.set(TD_NEXTTD, tphys);
    t.set(TD_BE, 0);
    t.flags = OHCI_CALL_DONE;
    t.len = 0;
    t.xfer = Some(xfer.clone());
    t.sed = Some(sed);

    // Insert ED in schedule
    st.ed_mut(sed).set(ED_TAILP, tphys);
    if let Some(ps) = st.pipe_mut(sed) {
        ps.tail = Desc::Td(tail);
        ps.inflight.push(InFlight {
            xfer: xfer.clone(),
            first: Desc::Td(setup),
        });
    }
    sc.owrite4(OHCI_COMMAND_STATUS, OHCI_CLF);
    ohci_arm_timeout(xfer);
    drop(st);

    USBD_NORMAL_COMPLETION
}

/// `ohci_add_ed(sed, head)`: `sed` linked after `head`.
fn ohci_add_ed(st: &mut OhciState, sed: EdId, head: EdId) {
    let (hnext, hnexted) = {
        let h = st.ed(head);
        (h.next, h.get(ED_NEXTED))
    };
    let sphys = st.ed(sed).physaddr;
    let s = st.ed_mut(sed);
    s.next = hnext;
    s.set(ED_NEXTED, hnexted);
    let h = st.ed_mut(head);
    h.next = Some(sed);
    h.set(ED_NEXTED, sphys);
}

/// `ohci_rem_ed(sed, head)`: `sed` unlinked from the list `head` starts.
fn ohci_rem_ed(st: &mut OhciState, sed: EdId, head: EdId) {
    // XXX
    let mut p = head;
    while st.ed(p).next != Some(sed) {
        let Some(n) = st.ed(p).next else {
            kpanic(format_args!("ohci_rem_ed: ED not found"));
        };
        p = n;
    }
    let (snext, snexted) = {
        let s = st.ed(sed);
        (s.next, s.get(ED_NEXTED))
    };
    let pe = st.ed_mut(p);
    pe.next = snext;
    pe.set(ED_NEXTED, snexted);
}

/// `ohci_timeout(addr)`: a transfer's timeout, from the softclock; its abort runs as an
/// abort task (directly when the bus is dying).
fn ohci_timeout(arg: &AnyArc) {
    let Some(xfer) = arg.downcast_ref::<UsbdXfer>() else {
        return;
    };
    if xfer.device().bus().dying.get() != 0 {
        ohci_timeout_task(Some(arg));
        return;
    }
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    usb_init_task(
        &xfer.abort_task,
        ohci_timeout_task,
        Some(arg.clone()),
        USB_TASK_TYPE_ABORT,
    );
    usb_add_task(xfer.device(), project(xr.as_pin(), |x| &x.abort_task));
}

/// `ohci_timeout_task(addr)`: the transfer aborted with `USBD_TIMEOUT`.
fn ohci_timeout_task(arg: Option<&AnyArc>) {
    let Some(xfer) = arg.and_then(|a| a.downcast_ref::<UsbdXfer>()) else {
        return;
    };
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    let Some(p) = xr.pipe() else {
        return;
    };
    let Some(op) = ohci_pipe_of(&p) else {
        return;
    };
    let _s = splusb();
    ohci_abort_xfer(op.sc, op, &xr, USBD_TIMEOUT);
}

/// `ohci_open(pipe)`: the pipe's methods, and for a device's pipe its ED and tail
/// descriptor ([`ohci_open_ed`]).
fn ohci_open(sc: &'static Ohci, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
    let ed = pipe.endpoint().edesc();
    let xfertype = ue_get_xfertype(ed.bmAttributes);

    if pipe.device().bus().dying.get() != 0 {
        return Err(USBD_IOERROR);
    }

    // Root Hub
    if pipe.device().depth.get() == 0 {
        let kind = match ed.bEndpointAddress {
            USB_CONTROL_ENDPOINT => PipeKind::RootCtrl,
            a if a == UE_DIR_IN | OHCI_INTR_ENDPT => PipeKind::RootIntr,
            _ => return Err(USBD_INVAL),
        };
        return Ok(Box::new(OhciPipe::new(sc, kind)));
    }

    let kind = match xfertype {
        UE_CONTROL => PipeKind::Ctrl,
        UE_INTERRUPT => PipeKind::Intr,
        UE_ISOCHRONOUS => PipeKind::Isoc,
        UE_BULK => PipeKind::Bulk,
        _ => return Err(USBD_INVAL),
    };
    let op = OhciPipe::new(sc, kind);
    ohci_open_ed(sc, pipe, &op)?;
    Ok(Box::new(op))
}

/// The device half of `ohci_open`: the ED and its tail descriptor, a control pipe's
/// request buffer, the ED linked into its list (or the interrupt tree, `ohci_setintr`).
/// Everything is allocated before anything is linked, and given back on an error (the C
/// leaks the ED and the TD when `ohci_setintr` refuses a zero interval).
fn ohci_open_ed(sc: &Ohci, pipe: &PipeRef, op: &OhciPipe) -> Result<(), UsbdStatus> {
    let ed = pipe.endpoint().edesc();
    let dev = pipe.device();
    let bus = dev.bus();
    let isoc = op.kind == PipeKind::Isoc;

    let ival = match op.kind {
        PipeKind::Intr => {
            let ival = if pipe.interval == USBD_DEFAULT_INTERVAL {
                i32::from(ed.bInterval)
            } else {
                pipe.interval
            };
            if ival == 0 {
                printf(format_args!("ohci_setintr: 0 interval\n"));
                return Err(USBD_INVAL);
            }
            ival
        }
        _ => 0,
    };
    let reqdma = if op.kind == PipeKind::Ctrl {
        Some(
            usb_allocmem(bus, size_of::<UsbDeviceRequest>(), 0, USB_DMA_COHERENT)
                .map_err(|_| USBD_NOMEM)?,
        )
    } else {
        None
    };

    let mut st = match ohci_reserve(sc, 1, usize::from(!isoc), usize::from(isoc)) {
        Ok(st) => st,
        Err(e) => {
            if let Some(d) = reqdma {
                usb_freemem(bus, d);
            }
            return Err(e);
        }
    };
    let sed = ohci_alloc_sed(&mut st);
    let dir_in = ue_get_dir(ed.bEndpointAddress) == UE_DIR_IN;
    let (tail, tdphys, fmt) = if isoc {
        let sitd = ohci_alloc_sitd(&mut st);
        st.itd_mut(sitd).sed = Some(sed);
        let fmt = OHCI_ED_FORMAT_ISO
            | if dir_in {
                OHCI_ED_DIR_IN
            } else {
                OHCI_ED_DIR_OUT
            };
        (Desc::Itd(sitd), st.itd(sitd).physaddr, fmt)
    } else {
        let std = ohci_alloc_std(&mut st);
        st.td_mut(std).sed = Some(sed);
        (
            Desc::Td(std),
            st.td(std).physaddr,
            OHCI_ED_FORMAT_GEN | OHCI_ED_DIR_TD,
        )
    };
    let savedtoggle = pipe.endpoint().savedtoggle.get() != 0;
    {
        let e = st.ed_mut(sed);
        e.set(
            ED_FLAGS,
            ohci_ed_set_fa(u32::from(dev.address.get()))
                | ohci_ed_set_en(u32::from(ue_get_addr(ed.bEndpointAddress)))
                | if dev.speed.get() == USB_SPEED_LOW {
                    OHCI_ED_SPEED
                } else {
                    0
                }
                | fmt
                | ohci_ed_set_maxp(u32::from(ugetw(ed.wMaxPacketSize))),
        );
        e.set(
            ED_HEADP,
            tdphys | if savedtoggle { OHCI_TOGGLECARRY } else { 0 },
        );
        e.set(ED_TAILP, tdphys);
        e.pipe = Some(OhciPipeSt::new(tail, dir_in));
    }

    match op.kind {
        PipeKind::Ctrl => {
            if let Some(h) = st.ctrl_head {
                ohci_add_ed(&mut st, sed, h);
            }
        }
        PipeKind::Intr => ohci_device_setintr(&mut st, sed, ival),
        PipeKind::Isoc => {
            // `ohci_setup_isoc`: `next` -1 and `inuse` 0 are the new state's.
            if let Some(h) = st.isoc_head {
                ohci_add_ed(&mut st, sed, h);
            }
        }
        _ => {
            if let Some(h) = st.bulk_head {
                ohci_add_ed(&mut st, sed, h);
            }
        }
    }
    drop(st);

    op.sed.store(sed.0, Ordering::Release);
    let old = core::mem::replace(&mut *op.reqdma.lock(), reqdma);
    if let Some(d) = old {
        usb_freemem(bus, d);
    }
    Ok(())
}

/// `ohci_setaddr(dev, addr)`: the default pipe opened again with the new maximum packet
/// size, the address set, and opened again with the new address (a single ED per endpoint
/// is set up at the open, before either is known).
fn ohci_setaddr(sc: &Ohci, dev: &DeviceRef, addr: i32) -> i32 {
    // Root Hub
    if dev.depth.get() == 0 {
        return 0;
    }
    let Some(p) = dev.default_pipe() else {
        return Errno::EINVAL as i32;
    };
    let Some(op) = ohci_pipe_of(&p) else {
        return Errno::EINVAL as i32;
    };

    // Re-establish the default pipe with the new max packet size.
    ohci_device_ctrl_close(sc, op, &p);
    if ohci_open_ed(sc, &p, op).is_err() {
        return Errno::EINVAL as i32;
    }

    if usbd_set_address(dev, addr) != 0 {
        return 1;
    }

    dev.address.set(addr as u8);

    // Re-establish the default pipe with the new address.
    ohci_device_ctrl_close(sc, op, &p);
    if ohci_open_ed(sc, &p, op).is_err() {
        return Errno::EINVAL as i32;
    }

    0
}

/// `ohci_close_pipe(pipe, head)`: the ED unlinked from its list, the controller given a
/// frame to let go of it, the data toggle saved, the ED freed; its state (with its tail
/// descriptor, which the caller frees) is returned. No transfer is pending (the core
/// aborted them).
fn ohci_close_pipe(
    sc: &Ohci,
    op: &OhciPipe,
    p: &PipeRef,
    head: fn(&OhciState) -> Option<EdId>,
) -> Option<OhciPipeSt> {
    let sed = op.sed()?;
    let bus = p.device().bus();
    let s = splusb();
    {
        let mut st = sc.st.lock();
        #[cfg(feature = "diagnostic")]
        {
            let e = st.ed_mut(sed);
            let f = e.get(ED_FLAGS);
            e.set(ED_FLAGS, f | OHCI_ED_SKIP);
            let (tl, hd) = (e.get(ED_TAILP), e.get(ED_HEADP));
            if tl & OHCI_HEADMASK != hd & OHCI_HEADMASK {
                let std = ohci_hash_find_td(&st, hd).map_or(0, |t| st.td(t).physaddr);
                let sphys = st.ed(sed).physaddr;
                drop(st);
                printf(format_args!(
                    "ohci_close_pipe: pipe not empty sed=0x{sphys:08x} hd=0x{hd:x} tl=0x{tl:x} std=0x{std:08x}\n"
                ));
                usb_delay_ms(bus, 2);
                st = sc.st.lock();
                let e = st.ed(sed);
                if e.get(ED_TAILP) & OHCI_HEADMASK != e.get(ED_HEADP) & OHCI_HEADMASK {
                    printf(format_args!("ohci_close_pipe: pipe still not empty\n"));
                }
            }
        }
        if let Some(h) = head(&st) {
            ohci_rem_ed(&mut st, sed, h);
        }
    }
    // Make sure the host controller is not touching this ED
    usb_delay_ms(bus, 1);
    drop(s);
    let mut st = sc.st.lock();
    let headp = st.ed(sed).get(ED_HEADP);
    p.endpoint()
        .savedtoggle
        .set(i32::from(headp & OHCI_TOGGLECARRY != 0));
    let ps = st.ed_mut(sed).pipe.take();
    ohci_free_sed(&mut st, sed);
    op.sed.store(NO_ED, Ordering::Release);
    ps
}

/// The tail TD of a closed pipe's state freed.
fn ohci_free_tail(sc: &Ohci, ps: Option<OhciPipeSt>) {
    let Some(ps) = ps else {
        return;
    };
    let mut st = sc.st.lock();
    match ps.tail {
        Desc::Td(t) => ohci_free_std(&mut st, t),
        Desc::Itd(t) => {
            #[cfg(feature = "diagnostic")]
            {
                st.itd_mut(t).isdone = true;
            }
            ohci_free_sitd(&mut st, t);
        }
    }
    drop(st);
    drop(ps);
}

/// `ohci_abort_xfer(xfer, status)`: the ED skipped, the controller and the soft interrupt
/// given time to finish with the transfer, its TDs taken off the ED, the ED resumed and
/// the transfer completed with `status`.
fn ohci_abort_xfer(sc: &Ohci, op: &OhciPipe, xfer: &XferRef, status: UsbdStatus) {
    let bus = xfer.device().bus();

    if bus.dying.get() != 0 {
        // If we're dying, just do the software part.
        let s = splusb();
        xfer.status.set(status); // make software ignore it
        xfer.timeout_handle.del();
        usb_rem_task(&xfer.abort_task);
        usb_transfer_complete(xfer);
        drop(s);
        return;
    }

    if bus.intr_context.get() != 0 {
        kpanic(format_args!("ohci_abort_xfer: not in process context"));
    }

    let Some(sed) = op.sed() else {
        return;
    };

    // Step 1: Make interrupt routine and hardware ignore xfer.
    {
        let s = splusb();
        let mut st = sc.st.lock();
        xfer.status.set(status); // make software ignore it
        let e = st.ed_mut(sed);
        let f = e.get(ED_FLAGS);
        e.set(ED_FLAGS, f | OHCI_ED_SKIP); // force hardware skip
        drop(st);
        xfer.timeout_handle.del();
        usb_rem_task(&xfer.abort_task);
        drop(s);
    }

    // Step 2: Wait until we know hardware has finished any possible use of the xfer. Also
    // make sure the soft interrupt routine has run.
    usb_delay_ms(bus, 20); // Hardware finishes in 1ms
    {
        let s = splusb();
        sc.st.lock().softwake = true;
        usb_schedsoftintr(bus);
        let mut st = sc.st.lock();
        // A dying bus's soft interrupt may never run again: its detach wakes us, or we do
        // not sleep (`dying` is set before the detach, which takes `softwake` under this lock).
        if st.softwake && bus.dying.get() == 0 {
            let _ = st.sleep_nsec(sc.softwake_wchan(), PZERO, "ohciab", INFSLP);
        }
        drop(st);
        drop(s);
    }

    // Step 3: Remove any vestiges of the xfer from the hardware. The complication here is
    // that the hardware may have executed beyond the xfer we're trying to abort. So as
    // we're scanning the TDs of this xfer we check if the hardware points to any of them.
    let s = splusb(); // XXX why?
    let mut st = sc.st.lock();
    let first = st.pipe_mut(sed).and_then(|ps| {
        let i = ps.inflight_of(xfer)?;
        Some(ps.inflight.swap_remove(i).first)
    });
    let Some(Desc::Td(first)) = first else {
        // The soft interrupt completed it meanwhile.
        drop(st);
        drop(s);
        #[cfg(feature = "diagnostic")]
        printf(format_args!("ohci_abort_xfer: hcpriv is NULL\n"));
        return;
    };
    ohci_abort_tds(&mut st, sed, first, xfer);

    // Step 4: Turn on hardware again.
    let e = st.ed_mut(sed);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, f & !OHCI_ED_SKIP); // remove hardware skip
    drop(st);

    // Step 5: Execute callback.
    usb_transfer_complete(xfer);
    drop(s);
}

/// `ohci_abort_xfer`'s step 3 under the lock: the TDs of `xfer` from `first` given back
/// (those from the one the controller points at, the never accessed and the seen at once,
/// the others marked dead for the done queue) and the ED's head moved past them when the
/// controller pointed inside the transfer.
fn ohci_abort_tds(st: &mut OhciState, sed: EdId, first: TdId, xfer: &XferRef) {
    let headp = st.ed(sed).get(ED_HEADP) & OHCI_HEADMASK;
    let mut hit = false;
    let mut p = Some(first);
    while let Some(t) = p
        && same_xfer(st.td(t).xfer.as_ref(), xfer)
    {
        hit |= headp == st.td(t).physaddr;
        p = st.td(t).nexttd;
    }
    // Give the TDs back: those from the one the controller points at on (when it points
    // inside the xfer) were never accessed and are cut off below; of the others, the
    // retired ones the soft interrupt has seen are freed now, the rest when the done queue
    // brings them.
    let mut past = false;
    let mut q = Some(first);
    while let Some(t) = q
        && same_xfer(st.td(t).xfer.as_ref(), xfer)
    {
        q = st.td(t).nexttd;
        past |= hit && headp == st.td(t).physaddr;
        let td = st.td(t);
        if past
            || ohci_td_get_cc(td.get(TD_FLAGS)) == OHCI_CC_NOT_ACCESSED
            || td.flags & OHCI_DESC_SEEN != 0
        {
            ohci_free_std(st, t);
        } else {
            let td = st.td_mut(t);
            td.xfer = None;
            td.flags |= OHCI_DESC_DEAD;
        }
    }
    // Zap headp register if hardware pointed inside the xfer.
    if hit && let Some(t) = p {
        let phys = st.td(t).physaddr;
        st.ed_mut(sed).set(ED_HEADP, phys); // unlink TDs
    }
}

/// `ohci_device_ctrl_start(xfer)`.
fn ohci_device_ctrl_start(sc: &Ohci, op: &OhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0 {
        // XXX panic
        printf(format_args!("ohci_device_ctrl_transfer: not a request\n"));
        return USBD_INVAL;
    }

    let err = ohci_device_request(sc, op, p, xfer);
    if err != USBD_NORMAL_COMPLETION {
        return err;
    }

    USBD_IN_PROGRESS
}

/// `ohci_device_ctrl_close(pipe)`: the ED and its tail TD freed, and the request buffer
/// (the C leaks it).
fn ohci_device_ctrl_close(sc: &Ohci, op: &OhciPipe, p: &PipeRef) {
    let ps = ohci_close_pipe(sc, op, p, |st| st.ctrl_head);
    ohci_free_tail(sc, ps);
    let old = op.reqdma.lock().take();
    if let Some(d) = old {
        usb_freemem(p.device().bus(), d);
    }
}

/// `ohci_device_clear_toggle(pipe)`.
fn ohci_device_clear_toggle(sc: &Ohci, op: &OhciPipe) {
    let Some(sed) = op.sed() else {
        return;
    };
    let mut st = sc.st.lock();
    let e = st.ed_mut(sed);
    let h = e.get(ED_HEADP);
    e.set(ED_HEADP, h & !OHCI_TOGGLECARRY);
}

/// `ohci_device_bulk_start(xfer)`: the transfer's TD chain queued, the last TD
/// interrupting, the bulk list filled.
fn ohci_device_bulk_start(sc: &Ohci, op: &OhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST != 0 {
        // XXX panic
        printf(format_args!("ohci_device_bulk_start: a request\n"));
        return USBD_INVAL;
    }

    let len = xfer.length.get();
    let Some(sed) = op.sed() else {
        return USBD_IOERROR;
    };

    // Allocate a chain of new TDs (including a new tail).
    let (tdflags, segs) = match ohci_std_plan(xfer, p, len) {
        Ok(plan) => plan,
        Err(e) => return e,
    };
    if segs.is_empty() {
        // A read of no length: the C goes on with the chain's NULL end.
        return USBD_INVAL;
    }
    let mut st = match ohci_reserve_xfer(sc, sed, segs.len(), 0) {
        Ok(st) => st,
        Err(e) => return e,
    };

    // Update device address
    let addr = u32::from(xfer.device().address.get());
    let e = st.ed_mut(sed);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, (f & !OHCI_ED_ADDRMASK) | ohci_ed_set_fa(addr));

    let Some(data) = st.pipe_mut(sed).and_then(|ps| ps.tail_td()) else {
        return USBD_IOERROR;
    };
    let (end, tail) = ohci_fill_std_chain(&mut st, data, &segs, tdflags, xfer, sed);
    // We want interrupt at the end of the transfer.
    if let Some(end) = end {
        let td = st.td_mut(end);
        let f = td.get(TD_FLAGS);
        td.set(TD_FLAGS, (f & !OHCI_TD_INTR_MASK) | ohci_td_set_di(1));
        td.flags |= OHCI_CALL_DONE;
    }

    // Insert ED in schedule
    let tphys = st.td(tail).physaddr;
    let e = st.ed_mut(sed);
    e.set(ED_TAILP, tphys);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, f & !OHCI_ED_SKIP);
    if let Some(ps) = st.pipe_mut(sed) {
        ps.tail = Desc::Td(tail);
        ps.inflight.push(InFlight {
            xfer: xfer.clone(),
            first: Desc::Td(data),
        });
    }
    sc.owrite4(OHCI_COMMAND_STATUS, OHCI_BLF);
    ohci_arm_timeout(xfer);
    drop(st);

    USBD_IN_PROGRESS
}

/// `ohci_device_bulk_close(pipe)`.
fn ohci_device_bulk_close(sc: &Ohci, op: &OhciPipe, p: &PipeRef) {
    let ps = ohci_close_pipe(sc, op, p, |st| st.bulk_head);
    ohci_free_tail(sc, ps);
}

/// The interrupt TD of `xfer` written into the pipe's tail and a new tail queued after it
/// (`ohci_device_intr_start` and the repeat of `ohci_device_intr_done`): `in_only` is the
/// repeat's fixed IN direction. `USBD_NOMEM` without a TD.
fn ohci_intr_queue(sc: &Ohci, sed: EdId, xfer: &XferRef, dir_in: bool, unskip: bool) -> UsbdStatus {
    let len = xfer.length.get();
    let flags = xfer.flags.get();
    let cbp = xfer
        .owned
        .lock()
        .dmabuf
        .as_ref()
        .map_or(0, |d| d.dmaaddr(0) as u32);

    let mut st = match ohci_reserve_xfer(sc, sed, 1, 0) {
        Ok(st) => st,
        Err(e) => return e,
    };
    let Some(data) = st.pipe_mut(sed).and_then(|ps| ps.tail_td()) else {
        return USBD_IOERROR;
    };
    let tail = ohci_alloc_std(&mut st);
    let tphys = st.td(tail).physaddr;

    let td = st.td_mut(data);
    td.set(
        TD_FLAGS,
        (if dir_in { OHCI_TD_IN } else { OHCI_TD_OUT })
            | OHCI_TD_NOCC
            | ohci_td_set_di(1)
            | OHCI_TD_TOGGLE_CARRY
            | if flags & USBD_SHORT_XFER_OK != 0 {
                OHCI_TD_R
            } else {
                0
            },
    );
    td.set(TD_CBP, cbp);
    td.nexttd = Some(tail);
    td.set(TD_NEXTTD, tphys);
    td.set(TD_BE, cbp.wrapping_add(len).wrapping_sub(1));
    td.len = len as u16;
    td.xfer = Some(xfer.clone());
    td.sed = Some(sed);
    td.flags = OHCI_CALL_DONE | OHCI_ADD_LEN;

    // Insert ED in schedule
    let e = st.ed_mut(sed);
    e.set(ED_TAILP, tphys);
    if unskip {
        let f = e.get(ED_FLAGS);
        e.set(ED_FLAGS, f & !OHCI_ED_SKIP);
    }
    if let Some(ps) = st.pipe_mut(sed) {
        ps.tail = Desc::Td(tail);
        ps.inflight.push(InFlight {
            xfer: xfer.clone(),
            first: Desc::Td(data),
        });
    }
    drop(st);

    USBD_IN_PROGRESS
}

/// `ohci_device_intr_start(xfer)`.
fn ohci_device_intr_start(sc: &Ohci, op: &OhciPipe, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST != 0 {
        kpanic(format_args!("ohci_device_intr_transfer: a request"));
    }

    ohci_xfer_syncmem(xfer, xfer.length.get() as usize, false);

    let Some(sed) = op.sed() else {
        return USBD_IOERROR;
    };
    ohci_intr_queue(sc, sed, xfer, usbd_xfer_isread(xfer), true)
}

/// `ohci_device_intr_close(pipe)`: the ED unlinked from the interrupt tree, its slots'
/// bandwidth given back, the ED and its tail TD freed.
fn ohci_device_intr_close(sc: &Ohci, op: &OhciPipe, p: &PipeRef) {
    let Some(sed) = op.sed() else {
        return;
    };
    let s = splusb();
    let mut st = sc.st.lock();
    let e = st.ed_mut(sed);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, f | OHCI_ED_SKIP);
    if e.get(ED_TAILP) & OHCI_HEADMASK != e.get(ED_HEADP) & OHCI_HEADMASK {
        drop(st);
        usb_delay_ms(p.device().bus(), 2);
        st = sc.st.lock();
    }

    let (nslots, pos) = st
        .ed(sed)
        .pipe
        .as_ref()
        .map_or((0, 0), |ps| (ps.nslots, ps.pos));
    let mut q = st.tree[pos];
    while let Some(e) = q
        && st.ed(e).next != Some(sed)
    {
        q = st.ed(e).next;
    }
    let Some(pe) = q else {
        #[cfg(feature = "diagnostic")]
        kpanic(format_args!("ohci_device_intr_close: ED not found"));
        #[cfg(not(feature = "diagnostic"))]
        return;
    };
    let (snext, snexted) = {
        let s = st.ed(sed);
        (s.next, s.get(ED_NEXTED))
    };
    let pe = st.ed_mut(pe);
    pe.next = snext;
    pe.set(ED_NEXTED, snexted);

    for j in 0..nslots {
        let k = (pos * nslots + j) % OHCI_NO_INTRS;
        st.bws[k] = st.bws[k].wrapping_sub(1);
    }

    let ps = st.ed_mut(sed).pipe.take();
    ohci_free_sed(&mut st, sed);
    op.sed.store(NO_ED, Ordering::Release);
    drop(st);
    drop(s);
    ohci_free_tail(sc, ps);
}

/// The slot of the interrupt tree an ED polled every `ival` ms goes into, and how many of
/// the 32 frames it takes (`ohci_device_setintr`'s choice): the level whose period is the
/// largest power of two at most `ival`, and in it the slot with the most bandwidth left.
pub fn ohci_setintr_slot(bws: &[u32; OHCI_NO_INTRS], ival: i32) -> (usize, usize) {
    let mut npoll = OHCI_NO_INTRS as u32;
    while npoll > ival as u32 {
        npoll /= 2;
    }
    // We now know which level in the tree the ED must go into. Figure out which slot has
    // most bandwidth left over. Slots to examine:
    // npoll
    // 1	0
    // 2	1 2
    // 4	3 4 5 6
    // 8	7 8 9 10 11 12 13 14
    // N    (N-1) .. (N-1+N-1)
    let npoll = npoll.max(1) as usize;
    let slow = npoll - 1;
    let shigh = slow + npoll;
    let nslots = OHCI_NO_INTRS / npoll;
    let mut best = slow;
    let mut bestbw = u32::MAX;
    for i in slow..shigh {
        let bw: u32 = (0..nslots)
            .map(|j| bws[(i * nslots + j) % OHCI_NO_INTRS])
            .fold(0, u32::wrapping_add);
        if bw < bestbw {
            best = i;
            bestbw = bw;
        }
    }
    (best, nslots)
}

/// `ohci_device_setintr(sc, opipe, ival)`: the ED linked after the tree's ED of its slot,
/// the slot's frames charged. `ival` is not 0 (the open checked it).
fn ohci_device_setintr(st: &mut OhciState, sed: EdId, ival: i32) {
    let (best, nslots) = ohci_setintr_slot(&st.bws, ival);

    if let Some(hsed) = st.tree[best] {
        let (hnext, hnexted) = {
            let h = st.ed(hsed);
            (h.next, h.get(ED_NEXTED))
        };
        let sphys = st.ed(sed).physaddr;
        let s = st.ed_mut(sed);
        s.next = hnext;
        s.set(ED_NEXTED, hnexted);
        let h = st.ed_mut(hsed);
        h.next = Some(sed);
        h.set(ED_NEXTED, sphys);
    }

    for j in 0..nslots {
        let k = (best * nslots + j) % OHCI_NO_INTRS;
        st.bws[k] = st.bws[k].wrapping_add(1);
    }
    if let Some(ps) = st.pipe_mut(sed) {
        ps.nslots = nslots;
        ps.pos = best;
    }
}

/// The ITDs `ohci_device_isoc_enter` builds for frames of `frlengths` bytes from a buffer
/// at `buf`, the tail after them included: a new ITD after 8 frames or a second page
/// crossing.
pub fn ohci_isoc_count(buf: u32, frlengths: &[u16]) -> usize {
    let mut bp0 = ohci_page(buf);
    let mut offs = ohci_page_offset(buf);
    let mut ncur = 0;
    let mut n = 1; // the new tail
    for &fl in frlengths {
        let noffs = offs.wrapping_add(u32::from(fl));
        if ncur == OHCI_ITD_NOFFSET
            || ohci_page(buf.wrapping_add(noffs)) > bp0.wrapping_add(OHCI_PAGE_SIZE)
        {
            n += 1;
            bp0 = ohci_page(buf.wrapping_add(offs));
            ncur = 0;
        }
        offs = noffs;
        ncur += 1;
    }
    n
}

/// `ohci_device_isoc_enter(xfer)`: the transfer's frames scheduled as ITDs after the
/// pipe's last, from a few frames ahead on an idle pipe. Without the ITDs it needs, the
/// C's message and nothing scheduled (the C leaves the ITDs it got linked to nothing).
fn ohci_device_isoc_enter(sc: &Ohci, op: &OhciPipe, xfer: &XferRef) {
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }
    let Some(sed) = op.sed() else {
        return;
    };

    ohci_xfer_syncmem(xfer, xfer.length.get() as usize, false);

    let nframes = xfer.nframes.get() as usize;
    let (buf, nitd) = {
        let og = xfer.owned.lock();
        let buf = og.dmabuf.as_ref().map_or(0, |d| d.dmaaddr(0) as u32);
        let fr = og.frlengths.as_deref().unwrap_or(&[]);
        (buf, ohci_isoc_count(buf, &fr[..nframes.min(fr.len())]))
    };

    let Ok(mut st) = ohci_reserve_xfer(sc, sed, 0, nitd) else {
        // XXX what now?
        printf(format_args!("{}: isoc TD alloc failed\n", sc.xname()));
        return;
    };
    let frame_number = st
        .hcca
        .as_ref()
        .map_or(0, |h| u32::from_le(h.read::<u32>(HCCA_FRAME_NUMBER)));
    let Some(ps) = st.pipe_mut(sed) else {
        return;
    };
    if ps.iso_next == -1 {
        // Not in use yet, schedule it a few frames ahead.
        ps.iso_next = frame_number.wrapping_add(5) as i32;
    }
    let Some(first) = ps.tail_itd() else {
        return;
    };
    let mut next = ps.iso_next;

    let og = xfer.owned.lock();
    let fr = og.frlengths.as_deref().unwrap_or(&[]);
    let mut sitd = first;
    let mut bp0 = ohci_page(buf);
    let mut offs = ohci_page_offset(buf);
    let mut ncur = 0usize;
    let fill = |st: &mut OhciState, s: ItdId, n: ItdId, flags: u32, bp0: u32, offs: u32, sw| {
        let nphys = st.itd(n).physaddr;
        let itd = st.itd_mut(s);
        itd.set(ITD_FLAGS, flags);
        itd.set(ITD_BP0, bp0);
        itd.nextitd = Some(n);
        itd.set(ITD_NEXTITD, nphys);
        itd.set(ITD_BE, bp0.wrapping_add(offs).wrapping_sub(1));
        itd.xfer = Some(xfer.clone());
        itd.sed = Some(sed);
        itd.flags = sw;
    };
    for &fl in &fr[..nframes.min(fr.len())] {
        let noffs = offs.wrapping_add(u32::from(fl));
        if ncur == OHCI_ITD_NOFFSET // all offsets used
            || ohci_page(buf.wrapping_add(noffs)) > bp0.wrapping_add(OHCI_PAGE_SIZE)
        // too many page crossings
        {
            // Allocate next ITD
            let nsitd = ohci_alloc_sitd(&mut st);

            // Fill current ITD
            let flags = OHCI_ITD_NOCC
                | ohci_itd_set_sf(next as u32)
                | ohci_itd_set_di(6) // delay intr a little
                | ohci_itd_set_fc(ncur as u32);
            fill(&mut st, sitd, nsitd, flags, bp0, offs, 0);

            sitd = nsitd;
            next = next.wrapping_add(ncur as i32);
            bp0 = ohci_page(buf.wrapping_add(offs));
            ncur = 0;
        }
        st.itd_mut(sitd).set_offset(ncur, ohci_itd_mk_offs(offs));
        offs = noffs;
        ncur += 1;
    }
    let nsitd = ohci_alloc_sitd(&mut st);
    // Fixup last used ITD
    let flags = OHCI_ITD_NOCC
        | ohci_itd_set_sf(next as u32)
        | ohci_itd_set_di(0)
        | ohci_itd_set_fc(ncur as u32);
    fill(&mut st, sitd, nsitd, flags, bp0, offs, OHCI_CALL_DONE);
    drop(og);

    next = next.wrapping_add(ncur as i32);
    xfer.actlen.set(offs); // XXX pretend we did it all
    xfer.status.set(USBD_IN_PROGRESS);

    let tphys = st.itd(nsitd).physaddr;
    if let Some(ps) = st.pipe_mut(sed) {
        ps.iso_next = next;
        ps.iso_inuse += nframes as i32;
        ps.tail = Desc::Itd(nsitd);
        ps.inflight.push(InFlight {
            xfer: xfer.clone(),
            first: Desc::Itd(first),
        });
    }
    let e = st.ed_mut(sed);
    e.set(ED_TAILP, tphys);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, f & !OHCI_ED_SKIP);
    drop(st);
}

/// `ohci_device_isoc_start(xfer)`: the transfer entered at its `transfer` already.
fn ohci_device_isoc_start(xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.status.get() != USBD_IN_PROGRESS {
        printf(format_args!(
            "ohci_device_isoc_start: not in progress {:p}\n",
            xfer.chan()
        ));
    }

    USBD_IN_PROGRESS
}

/// `ohci_device_isoc_abort(xfer)`: the ED skipped, the controller given the ITDs' frames,
/// the transfer completed and its ITDs taken off the ED.
fn ohci_device_isoc_abort(sc: &Ohci, op: &OhciPipe, xfer: &XferRef) {
    let Some(sed) = op.sed() else {
        return;
    };
    let s = splusb();
    let mut st = sc.st.lock();

    // Transfer is already done.
    let status = xfer.status.get();
    if status != USBD_NOT_STARTED && status != USBD_IN_PROGRESS {
        drop(st);
        drop(s);
        printf(format_args!("ohci_device_isoc_abort: early return\n"));
        return;
    }

    // Give xfer the requested abort code.
    xfer.status.set(USBD_CANCELLED);

    let e = st.ed_mut(sed);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, f | OHCI_ED_SKIP); // force hardware skip

    let first = st.pipe_mut(sed).and_then(|ps| {
        let i = ps.inflight_of(xfer)?;
        Some(ps.inflight[i].first)
    });
    let Some(Desc::Itd(first)) = first else {
        drop(st);
        drop(s);
        #[cfg(feature = "diagnostic")]
        printf(format_args!("ohci_device_isoc_abort: hcpriv==0\n"));
        return;
    };
    #[cfg(feature = "diagnostic")]
    {
        let mut q = Some(first);
        while let Some(t) = q
            && same_xfer(st.itd(t).xfer.as_ref(), xfer)
        {
            st.itd_mut(t).isdone = true;
            q = st.itd(t).nextitd;
        }
    }
    drop(st);
    drop(s);

    usb_delay_ms(xfer.device().bus(), OHCI_ITD_NOFFSET as u32);

    let s = splusb();
    let mut st = sc.st.lock();
    if let Some(ps) = st.pipe_mut(sed)
        && let Some(i) = ps.inflight_of(xfer)
    {
        ps.inflight.swap_remove(i);
    }
    let p = ohci_abort_itds(&mut st, first, xfer);
    if let Some(t) = p {
        let phys = st.itd(t).physaddr;
        st.ed_mut(sed).set(ED_HEADP, phys); // unlink TDs
    }
    let e = st.ed_mut(sed);
    let f = e.get(ED_FLAGS);
    e.set(ED_FLAGS, f & !OHCI_ED_SKIP); // remove hardware skip
    drop(st);

    // Run callback.
    usb_transfer_complete(xfer);
    drop(s);
}

/// `ohci_device_isoc_abort`'s walk under the lock: the ITDs of `xfer` from `first` given
/// back (the never accessed and the seen at once, the others marked dead for the done
/// queue); the descriptor after them, the ED's new head.
fn ohci_abort_itds(st: &mut OhciState, first: ItdId, xfer: &XferRef) -> Option<ItdId> {
    let mut p = Some(first);
    while let Some(t) = p
        && same_xfer(st.itd(t).xfer.as_ref(), xfer)
    {
        p = st.itd(t).nextitd;
        let itd = st.itd(t);
        let cc = ohci_itd_get_cc(itd.get(ITD_FLAGS));
        if cc & OHCI_CC_NOT_ACCESSED_MASK == OHCI_CC_NOT_ACCESSED || itd.flags & OHCI_DESC_SEEN != 0
        {
            #[cfg(feature = "diagnostic")]
            {
                st.itd_mut(t).isdone = true;
            }
            ohci_free_sitd(st, t);
        } else {
            let itd = st.itd_mut(t);
            itd.xfer = None;
            itd.flags |= OHCI_DESC_DEAD;
        }
    }
    p
}

/// `ohci_device_isoc_close(pipe)`.
fn ohci_device_isoc_close(sc: &Ohci, op: &OhciPipe, p: &PipeRef) {
    let ps = ohci_close_pipe(sc, op, p, |st| st.isoc_head);
    ohci_free_tail(sc, ps);
}

/// The transfer forgotten by its pipe when the core completed it itself (U120: a polled
/// synchronous transfer that timed out): its in-flight entry taken, its descriptors no
/// longer naming it; those the soft interrupt has seen (retired, and passed over) are freed
/// now, the others when the controller retires them. Nothing when the driver completed it
/// (the entry is gone already).
fn ohci_forget_xfer(sc: &Ohci, sed: EdId, xfer: &XferRef) {
    let mut st = sc.st.lock();
    let Some(first) = st.pipe_mut(sed).and_then(|ps| {
        let i = ps.inflight_of(xfer)?;
        Some(ps.inflight.swap_remove(i).first)
    }) else {
        return;
    };
    match first {
        Desc::Td(f) => {
            let mut p = Some(f);
            while let Some(t) = p
                && same_xfer(st.td(t).xfer.as_ref(), xfer)
            {
                p = st.td(t).nexttd;
                if st.td(t).flags & OHCI_DESC_SEEN != 0 {
                    ohci_free_std(&mut st, t);
                } else {
                    let td = st.td_mut(t);
                    td.xfer = None;
                    td.flags |= OHCI_DESC_DEAD;
                }
            }
        }
        Desc::Itd(f) => {
            let mut p = Some(f);
            while let Some(t) = p
                && same_xfer(st.itd(t).xfer.as_ref(), xfer)
            {
                p = st.itd(t).nextitd;
                if st.itd(t).flags & OHCI_DESC_SEEN != 0 {
                    #[cfg(feature = "diagnostic")]
                    {
                        st.itd_mut(t).isdone = true;
                    }
                    ohci_free_sitd(&mut st, t);
                } else {
                    let itd = st.itd_mut(t);
                    itd.xfer = None;
                    itd.flags |= OHCI_DESC_DEAD;
                }
            }
        }
    }
}

/// `ohci_devd`: the root hub's device descriptor (`idVendor` patched in).
const OHCI_DEVD: [u8; USB_DEVICE_DESCRIPTOR_SIZE] = [
    USB_DEVICE_DESCRIPTOR_SIZE as u8,
    UDESC_DEVICE, // type
    0x00,
    0x01, // USB version
    UDCLASS_HUB,
    UDSUBCLASS_HUB,
    UDPROTO_FSHUB,
    64, // max packet
    0,
    0, // vendor
    0,
    0, // product
    0x00,
    0x01, // device id
    1,
    2,
    0, // string indexes
    1, // # of configurations
];

/// `ohci_confd`.
const OHCI_CONFD: [u8; USB_CONFIG_DESCRIPTOR_SIZE] = [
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

/// `ohci_ifcd`.
const OHCI_IFCD: [u8; USB_INTERFACE_DESCRIPTOR_SIZE] = [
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

/// `ohci_endpd`.
const OHCI_ENDPD: [u8; USB_ENDPOINT_DESCRIPTOR_SIZE] = [
    USB_ENDPOINT_DESCRIPTOR_SIZE as u8,
    UDESC_ENDPOINT,
    UE_DIR_IN | OHCI_INTR_ENDPT,
    UE_INTERRUPT,
    8,
    0, // max packet
    255,
];

/// The size of `usb_hub_descriptor_t` (`DeviceRemovable` of 32 bytes).
const OHCI_HUBD_BYTES: usize = USB_HUB_DESCRIPTOR_SIZE - 1 + 32;

/// `C(x, y)`: a request and its type, the root hub's switch key.
const fn rq(req: u8, ty: u8) -> u16 {
    (req as u16) | ((ty as u16) << 8)
}

/// The bytes of a NUL-terminated name, without the NUL.
fn cstr(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

/// The root hub's descriptor (`ohci_hubd` with the ports, the power switching, the power
/// delay and the removable bits from the root hub's descriptor registers) as the bytes of
/// `usb_hub_descriptor_t`; `bDescLength` as the C computes it (its loop counts two bytes of
/// `DeviceRemovable` per eight ports, row 171).
pub fn ohci_hubd(noport: u32, desca: u32, descb: u32) -> [u8; OHCI_HUBD_BYTES] {
    let mut d = [0u8; OHCI_HUBD_BYTES];
    d[0] = USB_HUB_DESCRIPTOR_SIZE as u8;
    d[1] = UDESC_HUB;
    d[2] = noport as u8;
    let ch = if desca & OHCI_NPS != 0 {
        UHD_PWR_NO_SWITCH
    } else if desca & OHCI_PSM != 0 {
        UHD_PWR_GANGED
    } else {
        UHD_PWR_INDIVIDUAL
    }; // XXX overcurrent
    d[3..5].copy_from_slice(&ch.to_le_bytes());
    d[5] = ohci_get_potpgt(desca) as u8;
    let mut v = descb;
    let mut i = 0usize;
    let mut l = noport as i32;
    while l > 0 {
        if let Some(b) = d.get_mut(USB_HUB_DESCRIPTOR_SIZE - 1 + i) {
            *b = v as u8;
        }
        i += 2;
        l -= 8;
        v >>= 8;
    }
    d[0] = (USB_HUB_DESCRIPTOR_SIZE + i) as u8;
    d
}

/// A string descriptor's bytes (`bLength`, `bDescriptorType`, then `bString`'s words) into
/// `buf`, at most `n`.
fn ohci_str_bytes(sd: &sysdefs::dev::usb::usb::UsbStringDescriptor, buf: &mut [u8], n: usize) {
    let n = n.min(buf.len());
    for (k, b) in buf.iter_mut().take(n).enumerate() {
        *b = match k {
            0 => sd.bLength,
            1 => sd.bDescriptorType,
            _ => sd.bString[(k - 2) / 2][(k - 2) % 2],
        };
    }
}

/// The root hub's reply to `req` (`bRequest`, `bmRequestType`, `wValue`, `wIndex`) of
/// `len` bytes, into `buf`: its length, or the C's error. The port registers are read and
/// written as the request asks; `conf` is `sc_conf`.
fn ohci_root_ctrl_reply(
    sc: &Ohci,
    conf: &mut u8,
    req: (u8, u8, u16, u16),
    len: usize,
    buf: &mut [u8; 256],
) -> Result<usize, UsbdStatus> {
    let (b_request, bm_request_type, value, index) = req;
    let mut totlen = 0usize;
    let index = i32::from(index);
    let noport = sc.noport();
    let len = len.min(buf.len());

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
                buf[0] = *conf;
                totlen = 1;
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_DEVICE) => match (value >> 8) as u8 {
            UDESC_DEVICE => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut devd = OHCI_DEVD;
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
                for d in [&OHCI_CONFD[..], &OHCI_IFCD[..], &OHCI_ENDPD[..]] {
                    let l = left.min(d.len());
                    buf[at..at + l].copy_from_slice(&d[..l]);
                    at += l;
                    left -= l;
                }
                totlen = at;
            }
            UDESC_STRING => {
                if len == 0 {
                    return Ok(0);
                }
                buf[0] = 0;
                totlen = 1;
                let s: Option<&[u8]> = match value & 0xff {
                    0 => Some(b"\x01"),          // Language table
                    1 => Some(cstr(&sc.vendor)), // Vendor
                    2 => Some(b"OHCI root hub"), // Product
                    _ => None,
                };
                if let Some(s) = s {
                    let mut sd = sysdefs::dev::usb::usb::UsbStringDescriptor {
                        bLength: 0,
                        bDescriptorType: 0,
                        bString: [[0; 2]; 126],
                    };
                    let l = usbd_str(&mut sd, len as i32, s);
                    totlen = usize::try_from(l).unwrap_or(0);
                    ohci_str_bytes(&sd, &mut buf[..], totlen);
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
                buf[..2].fill(0);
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
            *conf = value as u8;
        }
        k if k == rq(UR_SET_DESCRIPTOR, UT_WRITE_DEVICE)
            || k == rq(UR_SET_INTERFACE, UT_WRITE_INTERFACE)
            || k == rq(UR_SYNCH_FRAME, UT_WRITE_ENDPOINT)
            || k == rq(UR_CLEAR_FEATURE, UT_WRITE_CLASS_DEVICE)
            || k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_DEVICE) => {}
        k if k == rq(UR_SET_FEATURE, UT_WRITE_DEVICE)
            || k == rq(UR_SET_FEATURE, UT_WRITE_INTERFACE)
            || k == rq(UR_SET_FEATURE, UT_WRITE_ENDPOINT)
            || k == rq(UR_SET_DESCRIPTOR, UT_WRITE_CLASS_DEVICE) =>
        {
            return Err(USBD_IOERROR);
        }
        // Hub requests
        k if k == rq(UR_CLEAR_FEATURE, UT_WRITE_CLASS_OTHER) => {
            if index < 1 || index > noport {
                return Err(USBD_IOERROR);
            }
            let port = ohci_rh_port_status(index as usize);
            let value = i32::from(value);
            match value {
                UHF_PORT_ENABLE => sc.owrite4(port, u32::from(UPS_CURRENT_CONNECT_STATUS)),
                UHF_PORT_SUSPEND => sc.owrite4(port, u32::from(UPS_OVERCURRENT_INDICATOR)),
                // Yes, writing to the LOW_SPEED bit clears power.
                UHF_PORT_POWER => sc.owrite4(port, u32::from(UPS_LOW_SPEED)),
                UHF_C_PORT_CONNECTION => {
                    sc.owrite4(port, u32::from(UPS_C_CONNECT_STATUS) << 16);
                }
                UHF_C_PORT_ENABLE => sc.owrite4(port, u32::from(UPS_C_PORT_ENABLED) << 16),
                UHF_C_PORT_SUSPEND => sc.owrite4(port, u32::from(UPS_C_SUSPEND) << 16),
                UHF_C_PORT_OVER_CURRENT => {
                    sc.owrite4(port, u32::from(UPS_C_OVERCURRENT_INDICATOR) << 16);
                }
                UHF_C_PORT_RESET => sc.owrite4(port, u32::from(UPS_C_PORT_RESET) << 16),
                _ => return Err(USBD_IOERROR),
            }
            if matches!(
                value,
                UHF_C_PORT_CONNECTION
                    | UHF_C_PORT_ENABLE
                    | UHF_C_PORT_SUSPEND
                    | UHF_C_PORT_OVER_CURRENT
                    | UHF_C_PORT_RESET
            ) {
                // Enable RHSC interrupt if condition is cleared.
                if sc.oread4(port) >> 16 == 0 {
                    let mut st = sc.st.lock();
                    ohci_rhsc_able(sc, &mut st, true);
                }
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_CLASS_DEVICE) => {
            if value & 0xff != 0 {
                return Err(USBD_IOERROR);
            }
            let desca = sc.oread4(OHCI_RH_DESCRIPTOR_A);
            let descb = sc.oread4(OHCI_RH_DESCRIPTOR_B);
            let hubd = ohci_hubd(noport as u32, desca, descb);
            let l = len.min(usize::from(hubd[0])).min(hubd.len());
            buf[..l].copy_from_slice(&hubd[..l]);
            totlen = l;
        }
        k if k == rq(UR_GET_STATUS, UT_READ_CLASS_DEVICE) => {
            if len != 4 {
                return Err(USBD_IOERROR);
            }
            buf[..len].fill(0); // ? XXX
            totlen = len;
        }
        k if k == rq(UR_GET_STATUS, UT_READ_CLASS_OTHER) => {
            if index < 1 || index > noport {
                return Err(USBD_IOERROR);
            }
            if len != 4 {
                return Err(USBD_IOERROR);
            }
            let v = sc.oread4(ohci_rh_port_status(index as usize));
            buf[..2].copy_from_slice(&(v as u16).to_le_bytes());
            buf[2..4].copy_from_slice(&((v >> 16) as u16).to_le_bytes());
            totlen = 4;
        }
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_OTHER) => {
            if index < 1 || index > noport {
                return Err(USBD_IOERROR);
            }
            let port = ohci_rh_port_status(index as usize);
            match i32::from(value) {
                UHF_PORT_ENABLE => sc.owrite4(port, u32::from(UPS_PORT_ENABLED)),
                UHF_PORT_SUSPEND => sc.owrite4(port, u32::from(UPS_SUSPEND)),
                UHF_PORT_RESET => {
                    sc.owrite4(port, u32::from(UPS_RESET));
                    for _ in 0..5 {
                        ohci_delay_ms(sc, USB_PORT_ROOT_RESET_DELAY);
                        if sc.bus().is_some_and(|b| b.dying.get() != 0) {
                            return Err(USBD_IOERROR);
                        }
                        if sc.oread4(port) & u32::from(UPS_RESET) == 0 {
                            break;
                        }
                    }
                }
                UHF_PORT_POWER => sc.owrite4(port, u32::from(UPS_PORT_POWER)),
                UHF_PORT_DISOWN_TO_1_1 => {
                    // accept, but do nothing
                }
                _ => return Err(USBD_IOERROR),
            }
        }
        _ => return Err(USBD_IOERROR),
    }
    Ok(totlen)
}

/// `ohci_root_ctrl_start(xfer)`: the request answered from the port registers and the
/// tables, the reply copied into the transfer's buffer, the transfer completed at once.
fn ohci_root_ctrl_start(sc: &Ohci, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }

    #[cfg(feature = "diagnostic")]
    if xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0 {
        // XXX panic
        return USBD_INVAL;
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
    let mut conf = sc.st.lock().conf;
    let reply = ohci_root_ctrl_reply(sc, &mut conf, key, len, &mut buf);
    sc.st.lock().conf = conf;

    let err = match reply {
        Ok(totlen) => {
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
        Err(e) => e,
    };
    xfer.status.set(err);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
    err
}

/// `ohci_root_intr_start(xfer)`: the transfer kept for the next port change.
fn ohci_root_intr_start(sc: &Ohci, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }
    let old = sc.st.lock().intrxfer.replace(xfer.clone());
    drop(old);
    USBD_IN_PROGRESS
}

/// `ohci_root_intr_abort(xfer)`: the kept transfer forgotten and cancelled.
fn ohci_root_intr_abort(sc: &Ohci, xfer: &XferRef) {
    let old = sc.st.lock().intrxfer.take();
    drop(old);
    xfer.status.set(USBD_CANCELLED);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
}

impl UsbBus for OhciBus {
    fn open_pipe(&self, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
        ohci_open(self.0, pipe)
    }

    fn dev_setaddr(&self, dev: &DeviceRef, addr: i32) -> i32 {
        ohci_setaddr(self.0, dev, addr)
    }

    fn soft_intr(&self) {
        ohci_softintr(self.0);
    }

    fn do_poll(&self) {
        ohci_poll(self.0);
    }

    fn allocx(&self) -> Option<XferRef> {
        usbd_xfer_pool_get(&OHCIXFER)
    }

    fn freex(&self, x: XferRef) {
        drop(x);
    }
}

impl UsbPipe for OhciPipe {
    fn transfer(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        let err = usb_insert_transfer(x);
        if self.kind == PipeKind::Isoc {
            // bail out on error,
            if err != USBD_NORMAL_COMPLETION && err != USBD_IN_PROGRESS {
                return err;
            }
            // XXX should check inuse here

            // insert into schedule,
            ohci_device_isoc_enter(self.sc, self, x);

            // and start if the pipe wasn't running
            if err == USBD_NORMAL_COMPLETION
                && let Some(first) = usbd_pipe_first(p)
            {
                let _ = ohci_device_isoc_start(&first);
            }
            return err;
        }
        if err != USBD_NORMAL_COMPLETION {
            return err;
        }
        // Pipe isn't running, start first
        match usbd_pipe_first(p) {
            Some(first) => self.start(p, &first),
            None => kpanic(format_args!("ohci: a pipe's queue empty after an insert")),
        }
    }

    fn start(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        match self.kind {
            PipeKind::RootCtrl => ohci_root_ctrl_start(self.sc, x),
            PipeKind::RootIntr => ohci_root_intr_start(self.sc, x),
            PipeKind::Ctrl => ohci_device_ctrl_start(self.sc, self, p, x),
            PipeKind::Bulk => ohci_device_bulk_start(self.sc, self, p, x),
            PipeKind::Intr => ohci_device_intr_start(self.sc, self, x),
            PipeKind::Isoc => ohci_device_isoc_start(x),
        }
    }

    fn abort(&self, p: &PipeRef, x: &XferRef) {
        match self.kind {
            // Nothing to do, all transfers are synchronous.
            PipeKind::RootCtrl => {}
            PipeKind::RootIntr => ohci_root_intr_abort(self.sc, x),
            PipeKind::Intr => {
                kassert!(
                    !p.repeat()
                        || p.lock()
                            .intrxfer
                            .as_ref()
                            .is_some_and(|i| XferRef::ptr_eq(i, x))
                );
                ohci_abort_xfer(self.sc, self, x, USBD_CANCELLED);
            }
            PipeKind::Ctrl | PipeKind::Bulk => ohci_abort_xfer(self.sc, self, x, USBD_CANCELLED),
            PipeKind::Isoc => ohci_device_isoc_abort(self.sc, self, x),
        }
    }

    fn close(&self, p: &PipeRef) {
        match self.kind {
            PipeKind::RootCtrl | PipeKind::RootIntr => {}
            PipeKind::Ctrl => ohci_device_ctrl_close(self.sc, self, p),
            PipeKind::Bulk => ohci_device_bulk_close(self.sc, self, p),
            PipeKind::Intr => ohci_device_intr_close(self.sc, self, p),
            PipeKind::Isoc => ohci_device_isoc_close(self.sc, self, p),
        }
    }

    fn cleartoggle(&self, _p: &PipeRef) {
        if matches!(self.kind, PipeKind::Bulk | PipeKind::Intr) {
            ohci_device_clear_toggle(self.sc, self);
        }
    }

    fn done(&self, p: &PipeRef, x: &XferRef) {
        if matches!(self.kind, PipeKind::RootCtrl | PipeKind::RootIntr) {
            return;
        }
        #[cfg(feature = "diagnostic")]
        if self.kind == PipeKind::Ctrl
            && x.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0
        {
            kpanic(format_args!("ohci_device_ctrl_done: not a request"));
        }
        let Some(sed) = self.sed() else {
            return;
        };
        // U120: a completion the driver did not make leaves the transfer in flight.
        ohci_forget_xfer(self.sc, sed, x);

        // `ohci_device_intr_done`: the repeat queued again.
        if self.kind == PipeKind::Intr && p.repeat() {
            if ohci_intr_queue(self.sc, sed, x, true, false) == USBD_NOMEM {
                x.status.set(USBD_NOMEM);
                return;
            }
            x.actlen.set(0);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use hal::dev::mmio::{DevCache, Mmio};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::DmaTag;
    use crate::dev::usb::ohcivar::OhciRegs;
    use crate::dev::usb::usbdi::fake_hc::{self, Attached, FakeHc};
    use crate::testutil;

    #[test]
    fn revbits_reverses_five_bits() {
        for (i, &r) in REVBITS.iter().enumerate() {
            let mut want = 0u8;
            for b in 0..5 {
                if i & (1 << b) != 0 {
                    want |= 1 << (4 - b);
                }
            }
            assert_eq!(r, want, "revbits[{i}]");
        }
    }

    #[test]
    fn setintr_picks_the_least_loaded_slot() {
        let mut bws = [0u32; OHCI_NO_INTRS];
        // A 10 ms interval polls every 8 ms: level 8 (EDs 7..14), 4 slots each.
        assert_eq!(ohci_setintr_slot(&bws, 10), (7, 4));
        // 1 ms: the root ED, all 32 slots; 255 ms: a leaf, one slot.
        assert_eq!(ohci_setintr_slot(&bws, 1), (0, 32));
        assert_eq!(ohci_setintr_slot(&bws, 255), (31, 1));
        // Load ED 7's slots (28..31): ED 8 is chosen.
        for j in 0..4 {
            bws[(7 * 4 + j) % OHCI_NO_INTRS] = 1;
        }
        assert_eq!(ohci_setintr_slot(&bws, 10), (8, 4));
        // A negative interval compares as the C's unsigned (`npoll > ival`): a leaf.
        assert_eq!(ohci_setintr_slot(&[0; OHCI_NO_INTRS], -1), (31, 1));
    }

    #[test]
    fn hash_buckets() {
        assert_eq!(ohci_hash(0x0010), 1);
        assert_eq!(ohci_hash(0x0800), 0);
        assert_eq!(ohci_hash(0x1234_5670), (0x0123_4567 % 128) as usize);
    }

    #[test]
    fn root_hub_descriptors() {
        assert_eq!(OHCI_DEVD.len(), USB_DEVICE_DESCRIPTOR_SIZE);
        assert_eq!(OHCI_DEVD[2..4], [0x00, 0x01]);
        assert_eq!(OHCI_DEVD[6], UDPROTO_FSHUB);
        assert_eq!(
            usize::from(OHCI_CONFD[2]),
            USB_CONFIG_DESCRIPTOR_SIZE
                + USB_INTERFACE_DESCRIPTOR_SIZE
                + USB_ENDPOINT_DESCRIPTOR_SIZE
        );
        assert_eq!(OHCI_ENDPD[2], 0x81);
        assert_eq!(OHCI_ENDPD[6], 255);
        assert_eq!(ohci_hubd(2, 0, 0)[1], UDESC_HUB);
    }

    #[test]
    fn a_halt_maps_its_condition_code() {
        // ohci_softintr's error branch: a stall, a short read and every other code.
        for (cc, status) in [
            (OHCI_CC_STALL, USBD_STALLED),
            (OHCI_CC_DATA_UNDERRUN, USBD_NORMAL_COMPLETION),
            (1, USBD_IOERROR),  // CRC
            (2, USBD_IOERROR),  // bit stuffing
            (3, USBD_IOERROR),  // data toggle mismatch
            (5, USBD_IOERROR),  // device not responding
            (8, USBD_IOERROR),  // data overrun
            (12, USBD_IOERROR), // buffer overrun
            (13, USBD_IOERROR), // buffer underrun
            (15, USBD_IOERROR), // not accessed
        ] {
            assert_eq!(ohci_halt_status(cc), status, "cc {cc}");
        }
    }

    type Seg = (u32, u32, u16, u16);

    fn segs(
        dataphys: u32,
        alen: u32,
        mps: u32,
        rd: bool,
        xflags: u16,
    ) -> Result<Vec<Seg>, UsbdStatus> {
        let mut v = Vec::new();
        ohci_std_segments(dataphys, alen, mps, rd, xflags, |s| {
            v.push((s.cbp, s.be, s.len, s.flags));
        })?;
        Ok(v)
    }

    #[test]
    fn a_chain_crosses_one_page_per_td() {
        let a = OHCI_ADD_LEN;
        let z: Seg = (0, !0, 0, 0); // the forced zero-length packet
        let f = USBD_FORCE_SHORT_XFER;
        let table: [(u32, u32, u32, bool, u16, Vec<Seg>); 11] = [
            // In one page, and over one crossing: one TD.
            (0x1000, 100, 64, true, 0, vec![(0x1000, 0x1063, 100, a)]),
            (0x1f00, 0x200, 64, true, 0, vec![(0x1f00, 0x20ff, 0x200, a)]),
            // Two crossings: the first TD ends at the second page's end ...
            (
                0x1f00,
                0x2000,
                64,
                true,
                0,
                vec![(0x1f00, 0x2fff, 0x1100, a), (0x3000, 0x3eff, 0xf00, a)],
            ),
            // ... cut down to a multiple of the packet size.
            (
                0x1f00,
                0x2000,
                96,
                true,
                0,
                vec![(0x1f00, 0x2fdf, 0x10e0, a), (0x2fe0, 0x3eff, 0xf20, a)],
            ),
            // A write that asks for it, or is empty, ends with a zero-length packet when it
            // ends on a packet boundary; a read never does.
            (0x1000, 128, 64, false, f, vec![(0x1000, 0x107f, 128, a), z]),
            (0x1000, 100, 64, false, f, vec![(0x1000, 0x1063, 100, a)]),
            (0x1000, 128, 64, false, 0, vec![(0x1000, 0x107f, 128, a)]),
            (0x1000, 0, 64, false, 0, vec![z]),
            (0x1000, 0, 64, true, f, vec![]),
            // Row 151: x % 0 is x (arm64's udiv); a write of 0 bytes still gets its packet.
            (0x1000, 0, 0, false, 0, vec![z]),
            (0x1000, 100, 0, true, 0, vec![(0x1000, 0x1063, 100, a)]),
        ];
        for (dataphys, alen, mps, rd, xflags, want) in table {
            assert_eq!(
                segs(dataphys, alen, mps, rd, xflags),
                Ok(want),
                "{dataphys:#x} {alen:#x} {mps}"
            );
        }
        // Row 151: a TD of no length (no packet size, or one larger than the TD) is refused.
        assert_eq!(segs(0x1f00, 0x2000, 0, true, 0), Err(USBD_INVAL));
        assert_eq!(segs(0x1f00, 0x2000, 0x2000, true, 0), Err(USBD_INVAL));
    }

    #[test]
    fn isochronous_frames_fill_eight_offsets_and_two_pages() {
        for (buf, frames, want) in [
            (0x1000, vec![], 1),
            (0x1000, vec![100; 8], 1),
            (0x1000, vec![100; 9], 2),
            (0x1000, vec![100; 17], 3),
            (0x1000, vec![0x1000, 0x1000, 0x10], 2),
            // The C tests the page of the byte past a frame: a buffer ending on a page
            // boundary takes one ITD more.
            (0x1800, vec![0x800, 0x800], 2),
            (0x1800, vec![0x800, 0x7ff], 1),
        ] {
            assert_eq!(ohci_isoc_count(buf, &frames), want, "{buf:#x} {frames:?}");
        }
    }

    #[test]
    fn the_hub_descriptor_keeps_the_double_increment() {
        // Row 158: two bytes counted per eight ports, the second byte one index late.
        let d = ohci_hubd(3, OHCI_PSM | (50 << 24), 0x0000_0006);
        assert_eq!(d[0], 10);
        assert_eq!(d[2], 3);
        assert_eq!(u16::from_le_bytes([d[3], d[4]]), UHD_PWR_GANGED);
        assert_eq!(d[5], 50);
        assert_eq!((d[7], d[8]), (0x06, 0));
        let d = ohci_hubd(15, OHCI_NPS, 0x1234);
        assert_eq!(d[0], 12);
        assert_eq!(u16::from_le_bytes([d[3], d[4]]), UHD_PWR_NO_SWITCH);
        assert_eq!((d[7], d[8], d[9]), (0x34, 0, 0x12));
        let d = ohci_hubd(2, 0, 0);
        assert_eq!(u16::from_le_bytes([d[3], d[4]]), UHD_PWR_INDIVIDUAL);
    }

    // The controller is a page of host memory mapped with `km::map_device` (xhci's tests):
    // a register reads back what was last written. The descriptors are `FakeDmaTag`'s host
    // pages.

    const PAGE: usize = 4096;

    fn device_frame() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE]);
        let p = std::boxed::Box::into_raw(std::boxed::Box::new(DevPage([0; PAGE])));
        Paddr::new(p.expose_provenance())
    }

    fn name(s: &str) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    struct Fx {
        sc: &'static Ohci,
        a: Attached,
        _m: MutexGuard<'static, ()>,
        _g: MutexGuard<'static, ()>,
    }

    fn fixture(ports: i32) -> Fx {
        let g = fake_hc::serialize();
        let m = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let regs: Mmio<OhciRegs> =
            crate::vm::km::map_device(device_frame(), PAGE, DevCache::Device).unwrap();
        let a = fake_hc::attach(FakeHc::make());
        let tag: &'static dyn DmaTag = std::boxed::Box::leak(std::boxed::Box::new(a.tag));
        let sc = Ohci::new(regs, PAGE, &name("ohci0"), &name("Fake"), 0x106b, tag).unwrap();
        let sc: &'static Ohci = std::boxed::Box::leak(std::boxed::Box::new(sc));
        sc.noport.store(ports, Ordering::Relaxed);
        Fx {
            sc,
            a,
            _m: m,
            _g: g,
        }
    }

    fn reply(sc: &Ohci, req: (u8, u8, u16, u16), len: usize) -> Result<Vec<u8>, UsbdStatus> {
        let mut conf = 0;
        let mut buf = [0u8; 256];
        let n = ohci_root_ctrl_reply(sc, &mut conf, req, len, &mut buf)?;
        Ok(buf[..n].to_vec())
    }

    #[test]
    fn the_root_hub_answers_from_its_registers() {
        let fx = fixture(2);
        let sc = fx.sc;
        let desc = |t: u8, i: u16| (u16::from(t) << 8) | i;
        // The device descriptor carries the vendor id; the configuration is cut to wLength.
        let d = reply(
            sc,
            (UR_GET_DESCRIPTOR, UT_READ_DEVICE, desc(UDESC_DEVICE, 0), 0),
            18,
        );
        let d = d.unwrap();
        assert_eq!(d.len(), 18);
        assert_eq!(d[8..10], 0x106bu16.to_le_bytes());
        let c = reply(
            sc,
            (UR_GET_DESCRIPTOR, UT_READ_DEVICE, desc(UDESC_CONFIG, 0), 0),
            9,
        );
        assert_eq!(c.unwrap(), OHCI_CONFD);
        let p = reply(
            sc,
            (UR_GET_DESCRIPTOR, UT_READ_DEVICE, desc(UDESC_STRING, 2), 0),
            255,
        );
        let p = p.unwrap();
        assert_eq!((p[1], p[2], p[4]), (UDESC_STRING, b'O', b'H'));
        // A port's status is its register, the change bits in the second word.
        sc.owrite4(ohci_rh_port_status(1), 0x0003_0103);
        let s = reply(sc, (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 1), 4).unwrap();
        assert_eq!(s, [0x03, 0x01, 0x03, 0x00]);
        // A port out of range, or a status of the wrong length, is an error.
        let r = reply(sc, (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 3), 4);
        assert_eq!(r, Err(USBD_IOERROR));
        let r = reply(sc, (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 1), 3);
        assert_eq!(r, Err(USBD_IOERROR));
        // Clearing a port's power writes its LOW_SPEED bit; enabling it, PORT_ENABLED.
        let power = UHF_PORT_POWER as u16;
        reply(sc, (UR_CLEAR_FEATURE, UT_WRITE_CLASS_OTHER, power, 2), 0).unwrap();
        assert_eq!(sc.oread4(ohci_rh_port_status(2)), u32::from(UPS_LOW_SPEED));
        let enable = UHF_PORT_ENABLE as u16;
        reply(sc, (UR_SET_FEATURE, UT_WRITE_CLASS_OTHER, enable, 2), 0).unwrap();
        assert_eq!(
            sc.oread4(ohci_rh_port_status(2)),
            u32::from(UPS_PORT_ENABLED)
        );
        // The hub descriptor from the descriptor registers.
        sc.owrite4(OHCI_RH_DESCRIPTOR_A, OHCI_NPS | (10 << 24));
        sc.owrite4(OHCI_RH_DESCRIPTOR_B, 0x02);
        let h = reply(sc, (UR_GET_DESCRIPTOR, UT_READ_CLASS_DEVICE, 0, 0), 255).unwrap();
        assert_eq!(h, ohci_hubd(2, OHCI_NPS | (10 << 24), 0x02)[..10]);
        // A request the root hub does not know.
        let r = reply(sc, (UR_SET_FEATURE, UT_WRITE_DEVICE, 0, 0), 0);
        assert_eq!(r, Err(USBD_IOERROR));
    }

    #[test]
    fn eds_go_on_after_the_head_and_come_off_anywhere() {
        let fx = fixture(2);
        let mut st = ohci_reserve(fx.sc, 3, 0, 0).unwrap();
        let head = ohci_alloc_sed(&mut st);
        let a = ohci_alloc_sed(&mut st);
        let b = ohci_alloc_sed(&mut st);
        let pa = st.ed(a).physaddr;
        let pb = st.ed(b).physaddr;
        ohci_add_ed(&mut st, a, head);
        ohci_add_ed(&mut st, b, head);
        // head -> b -> a, in the records and in the hardware's links.
        let links = (st.ed(head).next, st.ed(b).next, st.ed(a).next);
        assert_eq!(links, (Some(b), Some(a), None));
        let hw = (st.ed(head).get(ED_NEXTED), st.ed(b).get(ED_NEXTED));
        assert_eq!(hw, (pb, pa));
        ohci_rem_ed(&mut st, a, head);
        assert_eq!((st.ed(b).next, st.ed(b).get(ED_NEXTED)), (None, 0));
        ohci_rem_ed(&mut st, b, head);
        assert_eq!((st.ed(head).next, st.ed(head).get(ED_NEXTED)), (None, 0));
        let free = st.nfreeeds;
        ohci_free_sed(&mut st, a);
        assert_eq!(st.nfreeeds, free + 1);
    }

    /// A transfer of the fixture's device, on no pipe: its completion prints "not on queue"
    /// and leaves the status the driver set.
    fn xfer(fx: &Fx) -> XferRef {
        crate::dev::usb::usbdi::usbd_alloc_xfer(&fx.a.dev).unwrap()
    }

    /// A pipe's ED with `n` TDs of `x` queued from its head and a TD tail, the last of `x`'s
    /// TDs ending it (`OHCI_CALL_DONE`), `x` in flight from the first.
    fn td_chain(sc: &Ohci, x: &XferRef, n: usize) -> (EdId, Vec<TdId>, TdId) {
        let mut st = ohci_reserve(sc, 1, n + 1, 0).unwrap();
        let sed = ohci_alloc_sed(&mut st);
        let tds: Vec<TdId> = (0..n).map(|_| ohci_alloc_std(&mut st)).collect();
        let tail = ohci_alloc_std(&mut st);
        for (k, &t) in tds.iter().enumerate() {
            let next = tds.get(k + 1).copied().unwrap_or(tail);
            let nphys = st.td(next).physaddr;
            let td = st.td_mut(t);
            td.nexttd = Some(next);
            td.set(TD_NEXTTD, nphys);
            td.set(TD_FLAGS, OHCI_TD_NOCC);
            td.xfer = Some(x.clone());
            td.sed = Some(sed);
        }
        st.td_mut(tds[n - 1]).flags = OHCI_CALL_DONE;
        let hphys = st.td(tds[0]).physaddr;
        st.ed_mut(sed).set(ED_HEADP, hphys);
        let mut ps = OhciPipeSt::new(Desc::Td(tail), true);
        ps.inflight.push(InFlight {
            xfer: x.clone(),
            first: Desc::Td(tds[0]),
        });
        st.ed_mut(sed).pipe = Some(ps);
        (sed, tds, tail)
    }

    /// As [`td_chain`], with ITDs.
    fn itd_chain(sc: &Ohci, x: &XferRef, n: usize) -> (EdId, Vec<ItdId>, ItdId) {
        let mut st = ohci_reserve(sc, 1, 0, n + 1).unwrap();
        let sed = ohci_alloc_sed(&mut st);
        let itds: Vec<ItdId> = (0..n).map(|_| ohci_alloc_sitd(&mut st)).collect();
        let tail = ohci_alloc_sitd(&mut st);
        for (k, &t) in itds.iter().enumerate() {
            let next = itds.get(k + 1).copied().unwrap_or(tail);
            let nphys = st.itd(next).physaddr;
            let itd = st.itd_mut(t);
            itd.nextitd = Some(next);
            itd.set(ITD_NEXTITD, nphys);
            itd.set(ITD_FLAGS, OHCI_ITD_NOCC);
            itd.xfer = Some(x.clone());
            itd.sed = Some(sed);
        }
        st.itd_mut(itds[n - 1]).flags = OHCI_CALL_DONE;
        let mut ps = OhciPipeSt::new(Desc::Itd(tail), false);
        ps.inflight.push(InFlight {
            xfer: x.clone(),
            first: Desc::Itd(itds[0]),
        });
        st.ed_mut(sed).pipe = Some(ps);
        (sed, itds, tail)
    }

    /// The controller's retirement of TD `t` with condition code `cc`.
    fn retire_td(st: &mut OhciState, t: TdId, cc: u32) {
        st.td_mut(t).set(TD_FLAGS, cc << 28);
    }

    /// The controller's retirement of ITD `t` with condition code `cc`.
    fn retire_itd(st: &mut OhciState, t: ItdId, cc: u32) {
        st.itd_mut(t).set(ITD_FLAGS, cc << 28);
    }

    #[test]
    fn the_done_list_is_reversed_and_appended() {
        let fx = fixture(2);
        let x = xfer(&fx);
        let (_, tds, _) = td_chain(fx.sc, &x, 4);
        let (a, b, c, d) = (tds[0], tds[1], tds[2], tds[3]);
        let mut st = fx.sc.st.lock();
        // The controller's list is newest first: c -> b -> a.
        let (pa, pb, pc, pd) = (
            st.td(a).physaddr,
            st.td(b).physaddr,
            st.td(c).physaddr,
            st.td(d).physaddr,
        );
        st.td_mut(c).set(TD_NEXTTD, pb);
        st.td_mut(b).set(TD_NEXTTD, pa);
        st.td_mut(a).set(TD_NEXTTD, 0);
        ohci_add_done(&mut st, pc);
        assert_eq!(st.sdone, Some((a, c)));
        let links = (st.td(a).dnext, st.td(b).dnext, st.td(c).dnext);
        assert_eq!(links, (Some(b), Some(c), None));
        // A second list before the soft interrupt ran goes after the first.
        st.td_mut(d).set(TD_NEXTTD, 0);
        ohci_add_done(&mut st, pd);
        assert_eq!(st.sdone, Some((a, d)));
        assert_eq!((st.td(c).dnext, st.td(d).dnext), (Some(d), None));
        assert_eq!(st.sidone, None);
    }

    #[test]
    fn the_soft_interrupt_advances_the_first_td_and_unlinks_on_a_halt() {
        let fx = fixture(2);
        let sc = fx.sc;
        let x = xfer(&fx);
        let (sed, tds, tail) = td_chain(sc, &x, 3);
        let free = sc.st.lock().nfreetds;
        // The first TD completes: freed, and the transfer's first TD is now the second
        // (row 168: an abort walks from there, not from a freed TD).
        retire_td(&mut sc.st.lock(), tds[0], OHCI_CC_NO_ERROR);
        ohci_softintr_tds(sc, Some(tds[0]));
        {
            let mut st = sc.st.lock();
            assert_eq!(st.nfreetds, free + 1);
            let ps = st.pipe_mut(sed).unwrap();
            assert_eq!(ps.inflight.len(), 1);
            assert_eq!(ps.inflight[0].first, Desc::Td(tds[1]));
        }
        // The second stalls: the entry taken, the transfer's TDs freed from its first, the
        // ED's head at the tail and the halt cleared, the transfer completed STALLED.
        retire_td(&mut sc.st.lock(), tds[1], OHCI_CC_STALL);
        ohci_softintr_tds(sc, Some(tds[1]));
        let mut st = sc.st.lock();
        assert_eq!(st.nfreetds, free + 3);
        assert!(st.pipe_mut(sed).unwrap().inflight.is_empty());
        assert_eq!(st.ed(sed).get(ED_HEADP), st.td(tail).physaddr);
        drop(st);
        assert_eq!(sc.oread4(OHCI_COMMAND_STATUS), OHCI_CLF);
        assert_eq!(x.status.get(), USBD_STALLED);
    }

    #[test]
    fn an_abort_frees_what_the_controller_is_done_with() {
        let fx = fixture(2);
        let sc = fx.sc;
        let x = xfer(&fx);
        x.status.set(USBD_CANCELLED);
        // The controller retired t0 and t1 and points at t2: t0 was seen by the soft
        // interrupt, t1 still comes on the done queue, t2 and t3 were never accessed.
        let (sed, tds, tail) = td_chain(sc, &x, 4);
        let mut st = sc.st.lock();
        retire_td(&mut st, tds[0], OHCI_CC_NO_ERROR);
        retire_td(&mut st, tds[1], OHCI_CC_NO_ERROR);
        st.td_mut(tds[0]).flags |= OHCI_DESC_SEEN;
        let h = st.td(tds[2]).physaddr;
        st.ed_mut(sed).set(ED_HEADP, h);
        let free = st.nfreetds;
        ohci_abort_tds(&mut st, sed, tds[0], &x);
        assert_eq!(st.nfreetds, free + 3);
        let t1 = st.td(tds[1]);
        assert!(t1.xfer.is_none() && t1.flags & OHCI_DESC_DEAD != 0);
        assert_eq!(st.ed(sed).get(ED_HEADP), st.td(tail).physaddr);
        // The dead TD is freed when the done queue brings it.
        drop(st);
        ohci_softintr_tds(sc, Some(tds[1]));
        assert_eq!(sc.st.lock().nfreetds, free + 4);

        // The controller past the transfer: only a not-accessed TD goes at once (row 167:
        // `OHCI_TD_NOCC`, 15, is not `OHCI_CC_NOT_ACCESSED`, 14), the head is left alone.
        let y = xfer(&fx);
        y.status.set(USBD_TIMEOUT);
        let (sed, tds, tail) = td_chain(sc, &y, 3);
        let mut st = sc.st.lock();
        retire_td(&mut st, tds[0], OHCI_CC_NOT_ACCESSED);
        retire_td(&mut st, tds[1], OHCI_CC_NO_ERROR);
        let t = st.td(tail).physaddr;
        st.ed_mut(sed).set(ED_HEADP, t);
        let free = st.nfreetds;
        ohci_abort_tds(&mut st, sed, tds[0], &y);
        assert_eq!(st.nfreetds, free + 1);
        assert!(st.td(tds[1]).flags & OHCI_DESC_DEAD != 0);
        assert!(st.td(tds[2]).flags & OHCI_DESC_DEAD != 0);
        assert_eq!(st.ed(sed).get(ED_HEADP), t);
    }

    #[test]
    fn an_isochronous_abort_frees_the_itds_passed_over() {
        let fx = fixture(2);
        let sc = fx.sc;
        let x = xfer(&fx);
        let (sed, itds, tail) = itd_chain(sc, &x, 3);
        let free = sc.st.lock().nfreeitds;
        // The first ITD retires: not the last, the soft interrupt passes over it and marks
        // it seen (row 172).
        retire_itd(&mut sc.st.lock(), itds[0], OHCI_CC_NO_ERROR);
        ohci_softintr_itds(sc, Some(itds[0]));
        {
            let st = sc.st.lock();
            assert_eq!(st.nfreeitds, free);
            assert!(st.itd(itds[0]).flags & OHCI_DESC_SEEN != 0);
        }
        // The abort: the seen ITD and the never accessed one freed, the retired one left
        // dead for the done queue; the ED's head after the transfer.
        x.status.set(USBD_CANCELLED);
        retire_itd(&mut sc.st.lock(), itds[1], OHCI_CC_NO_ERROR);
        let mut st = sc.st.lock();
        st.pipe_mut(sed).unwrap().inflight.clear();
        assert_eq!(ohci_abort_itds(&mut st, itds[0], &x), Some(tail));
        assert_eq!(st.nfreeitds, free + 2);
        assert!(st.itd(itds[1]).xfer.is_none());
        drop(st);
        ohci_softintr_itds(sc, Some(itds[1]));
        assert_eq!(sc.st.lock().nfreeitds, free + 3);
    }

    #[test]
    fn a_forgotten_transfer_names_nothing_and_its_seen_descriptors_go() {
        // U120: a polled transfer that timed out, completed by the core.
        let fx = fixture(2);
        let sc = fx.sc;
        let x = xfer(&fx);
        let (sed, tds, _) = td_chain(sc, &x, 3);
        x.status.set(USBD_TIMEOUT);
        retire_td(&mut sc.st.lock(), tds[0], OHCI_CC_NO_ERROR);
        ohci_softintr_tds(sc, Some(tds[0]));
        let free = sc.st.lock().nfreetds;
        ohci_forget_xfer(sc, sed, &x);
        {
            let mut st = sc.st.lock();
            assert_eq!(st.nfreetds, free + 1);
            assert!(st.pipe_mut(sed).unwrap().inflight.is_empty());
            // The rest stay linked on the ED, dead, for the controller to retire.
            assert_eq!(st.td(tds[1]).nexttd, Some(tds[2]));
            for &t in &tds[1..] {
                assert!(st.td(t).xfer.is_none() && st.td(t).flags & OHCI_DESC_DEAD != 0);
            }
        }
        // A second forget, or one of a transfer the driver completed, does nothing.
        ohci_forget_xfer(sc, sed, &x);
        assert_eq!(sc.st.lock().nfreetds, free + 1);

        // An isochronous transfer's ITD the soft interrupt passed over goes too.
        let y = xfer(&fx);
        let (sed, itds, _) = itd_chain(sc, &y, 2);
        retire_itd(&mut sc.st.lock(), itds[0], OHCI_CC_NO_ERROR);
        ohci_softintr_itds(sc, Some(itds[0]));
        let free = sc.st.lock().nfreeitds;
        ohci_forget_xfer(sc, sed, &y);
        let st = sc.st.lock();
        assert_eq!(st.nfreeitds, free + 1);
        assert!(st.itd(itds[1]).flags & OHCI_DESC_DEAD != 0);
    }

    #[test]
    fn a_reservation_is_all_or_nothing() {
        let fx = fixture(2);
        let sc = fx.sc;
        let mem = &fx.a.tag.mem;
        // One chunk granted, the second refused: no guard, the first chunk kept free.
        let base = sc.st.lock().nfreetds;
        mem.skip.store(1, Ordering::Relaxed);
        mem.fail.store(1, Ordering::Relaxed);
        let r = ohci_reserve(sc, 0, base + OHCI_STD_CHUNK + 1, 0);
        assert_eq!(r.err(), Some(USBD_NOMEM));
        assert_eq!(sc.st.lock().nfreetds, base + OHCI_STD_CHUNK);
        // Memory back: the reservation holds, and every TD it promised can be taken.
        let n = base + OHCI_STD_CHUNK + 1;
        let mut st = ohci_reserve(sc, 0, n, 0).unwrap();
        assert!(st.nfreetds >= n);
        for _ in 0..n {
            ohci_alloc_std(&mut st);
        }
    }
}
/* </TESTS> */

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
 * Copyright (c) 2014-2015 Martin Pieuchot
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
 * Copyright (c) 2004-2008 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net), Charles M. Hannum and
 * Jeremy Morse (jeremy.morse@gmail.com).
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
//! ehci(4): the Enhanced Host Controller Interface (USB 2.0) driver, machine independent
//! (`dev/usb/ehci.c`). Bus front ends (`kernel::dev::pci::ehci_pci`) map the registers, make
//! the core ([`Ehci`]), establish the interrupt, call [`ehci_init`] and attach usb(4).
//!
//! Upstream: sys/dev/usb/ehci.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ehci.rs@e8249449d905
//!
//! The controller runs two schedules from DMA memory. The asynchronous one is a circular
//! list of queue heads (one per control or bulk pipe, headed by a dummy QH) the controller
//! walks round robin; the periodic one is the frame list, one link per 1 ms frame, pointing
//! at a tree of `EHCI_INTRQHS` dummy interrupt QHs (poll intervals 1 to 128 ms) that the
//! interrupt pipes' QHs hang from, preceded in each frame by the isochronous descriptors
//! (iTDs for high speed devices, siTDs for full speed ones behind a transaction translator).
//! A transfer is a chain of qTDs hung on its pipe's QH ([`ehci_set_qh_qtd`]). The interrupt
//! only says that something finished: the soft interrupt scans every active transfer
//! (`sc_intrhead`). A QH leaves the async list only after the "interrupt on async advance"
//! doorbell says the controller no longer holds it ([`ehci_sync_hc`]). The root hub is
//! emulated ([`ehci_root_ctrl_reply`]); a port change completes its interrupt transfer. Low
//! and full speed devices on a root port are handed to the companion controller
//! ([`ehci_disown`], `EHCI_PS_PO`).
//!
//! ## Deviations
//! - `EHCI_DEBUG` is not in GENERIC: the `DPRINTF`s and the `ehci_dump_*` functions are
//!   absent, as in a kernel built without it. Of the `DIAGNOSTIC` blocks, `ehci_activate`'s
//!   check of a non-empty interrupt list is under feature `diagnostic`; `isdone` is the
//!   transfer's record ([`EhciXfer`], always kept), and the messages of `ehci_freex`,
//!   `ehci_device_clear_toggle`, `ehci_sync_hc` and the start functions are not printed.
//! - `ehci_init` and `ehci_reset` return `Result<(), UsbdStatus>`; where the C returns the
//!   errno `ENOMEM` through `ehci_init`'s status (no `sc_softitds`) it returns `USBD_NOMEM`.
//!   The front end only prints the value.
//! - `ehci_setaddr` returns the C's `EINVAL` and its literal 1 (`EPERM`'s value); the caller
//!   only tests for nonzero.
//! - The root hub's `UDESC_DEVICE_QUALIFIER` copies the 10 bytes of `ehci_odevd` and zeroes
//!   the rest of the `min(len, USB_DEVICE_DESCRIPTOR_SIZE)` it reports, where the C copies
//!   whatever follows the structure in memory (LZ's port already).
//! - `ehci_alloc_sqtd_chain` with a `wMaxPacketSize` of 0 and a transfer over five pages
//!   answers `USBD_NOMEM` at once: the C's arm64 division gives each further qTD 0 bytes and
//!   allocates qTDs until the memory runs out. The other divisions by `wMaxPacketSize` follow
//!   arm64's `udiv` (`x / 0` is 0, `x % 0` is `x`), as the C compiled there.
//! - An siTD chain for a full speed device without a high speed hub answers `USBD_INVAL`
//!   (`ehci_device_isoc_start`'s answer to a chain it cannot build), where the C dereferences
//!   the missing `myhsport`.
//! - The iTD's buffer pointers stop at the end of the transfer's buffer where the C stops at
//!   the end of its DMA block: the pages past the buffer are never addressed by a
//!   transaction (the native core's buffer does not name its block).
//! - `ehci_alloc_itd` reads `EHCI_FRINDEX` once per chain of descriptors, not once per
//!   descriptor, and a descriptor carved from a new chunk is never held back by the frame
//!   check (the C's new ones carry slot 0, which the check compares as a frame).
//! - Fixes of the C (docs/OPENBSD_BUGS.md, rows 154 to 162, numbered by this slice):
//!   - row 154: `ehci_sync_hc` rings the doorbell and only then `tsleep`s, with no lock the
//!     `IPL_MPSAFE` interrupt on another processor waits for: its `wakeup` can come first,
//!     and the thread sleeps the 500 ms timeout (and rings again, up to ten times). Here the
//!     thread goes on the channel's sleep queue first (`sleep_setup`) and rings after;
//!   - row 155 (U120): the core's own completion of a polled transfer that timed out calls
//!     the pipe's `done` with the transfer still on `sc_intrhead` and its qTDs active, which
//!     the C frees. Here `done` takes it off the list, halts its qTDs and the QH's overlay
//!     and rings the doorbell, polling `USBCMD.IAAD` (the caller may not sleep), before it
//!     frees them; a controller not seen to let go (the doorbell held by a sleeping ringer,
//!     or no advance within 100 ms) leaves the halted chain allocated, a leak;
//!   - row 156: a control pipe's `reqdma` is never freed by the C (not at close, and
//!     `ehci_setaddr`'s two reopens allocate two more). Here it is freed at close and kept
//!     across `ehci_setaddr`;
//!   - row 157: `ehci_alloc_sqtd_chain`'s "XXX free chain": a chain that runs out of qTDs is
//!     leaked. Here every qTD of a transfer is reserved before the chain is built;
//!   - row 158: `ehci_abort_xfer` and `ehci_abort_isoc_xfer` sleep on `sc_softwake` after
//!     `usb_schedsoftintr`, which with the bus polling runs the soft interrupt at once (it
//!     clears `sc_softwake` before the sleep): the abort sleeps for ever once the system is
//!     no longer cold (a cold `tsleep` returns at once), as for umass(4)'s `SCSI_POLL`
//!     commands. Here they sleep only while `sc_softwake` is set;
//!   - row 159, kept as the C: the root hub descriptor's loop increments its index twice per
//!     eight ports, so `bDescLength` is `USB_HUB_DESCRIPTOR_SIZE` plus two per eight ports;
//!   - row 160: `ehci_alloc_itd` compares the descriptors' slots with `FRINDEX`'s frame
//!     unmasked (up to 2047 on a list of 1024 or fewer) and takes `sc_flsize` for the frame
//!     before frame 0: a descriptor the controller may still read can be handed out. Here
//!     both are frames of the list;
//!   - row 161: `ehci_init` and `ehci_activate` clear `EHCI_CTRLDSSEGMENT` through
//!     `EWRITE4`, the capability registers (offset 0x10 is the read-only port route
//!     description), where the register is an operational one (`EOWRITE4`, as the C's own
//!     debug dump reads it);
//!   - row 162: `ehci_device_isoc_done` decrements `cur_xfers` for every completion, also of
//!     a transfer it never started (an abort of one still `USBD_NOT_STARTED`), wrapping the
//!     count; here a transfer counts from its start to its completion.
//!
//! ## Redesign
//! - N7.10a.e, written into the kernel from LZ's file and the C (`docs/IDIOMS.md`, "a
//!   controller's descriptors in DMA chunks"):
//!   - LZ's softc of `Cell`s under the kernel lock at `splusb()` -> [`Ehci`], immutable or
//!     atomic for the hard interrupt, with the schedules, the descriptors, the transfers in
//!     flight and the pipes' records in one `Mutexed` [`EhciState`] at `IPL_SOFTUSB`. The
//!     lock is never held across a completion, a callback, a pipe method, a register wait or
//!     a sleep, except the abort's sleeps, which leave it as `msleep` does.
//!   - The software descriptors carved in place from `usb_allocmem` chunks and linked by
//!     references -> records owning their chunk, linked by typed ids (`ehcivar`). A record is
//!     allocated in one lock hold with all the others its operation needs (`ehci_reserve`,
//!     `ehci_reserve_itds`): when the free lists are short the lock is let go, a block of
//!     chunks is allocated (`usb_allocmem_chunks`, never under the lock) and carved, and the
//!     count is checked again. A qTD chain is counted first ([`ehci_sqtd_walk`], the C's loop
//!     without the descriptors) and then built in one hold, where the C takes `splusb()` once
//!     per qTD (`ehci_alloc_sqtd`); so a chain is never half built (row 157).
//!   - `struct ehci_xfer`, the pool item behind every transfer -> [`EhciXfer`], a record that
//!     exists from a start to the pipe's `done` and holds the transfer's handle; the pool's
//!     items are the core's transfers ([`EHCIXFER`]). The record is found from the transfer
//!     through its pipe's list ([`EhciState::ex_of`]): one entry but on an isochronous pipe.
//!   - The pipe methods' six tables -> [`EhciPipe`] (`UsbPipe`), the table's kind and the
//!     pipe record's id; `ehci_setaddr` rebuilds the default pipe's QH in the same record
//!     (the core sets a pipe's methods once).
//!   - `ehci_softintr`'s walk of `sc_intrhead` calls `usb_transfer_complete` with the state's
//!     lock let go: it gathers up to [`BATCH`] finished transfers, taken off the list under
//!     the lock, completes them with nothing held, and goes on from the record after the
//!     batch, named by id and insertion number ([`EhciState::intr_cursor`]): one walk, O(n),
//!     as the C's. Only when that record left the list while the lock was let go (an abort
//!     or a `done` of it) does the walk start again from the head. A batch also ends at an
//!     isochronous completion: the pipe's next transfer is found done only at the head of
//!     the core's queue, which the completion moves on (the C completes inline).
//!   - The root hub's replies are built in a 256-byte buffer by [`ehci_root_ctrl_reply`] (the
//!     C writes into the transfer's buffer), then copied into it (xhci's shape).
//!   - The timeouts' and the abort task's argument is the transfer's counted handle
//!     (`Timeout::set_shared`), the interrupt list's timeout's the bus's.
//!   - `ehci_detach` gathers the transfers the controller holds before it detaches usb(4)
//!     (whose pipe closes take them off), sleeps the C's 300 ms for a stray task after the
//!     reset, then waits for each gathered transfer's abort task (`usb_rem_wait_task`), so
//!     none still runs when the frame list is freed; `ehci_intr` leaves completions to the
//!     soft interrupt, at `IPL_SOFTUSB` (nothing above it calls `usb_transfer_complete`).
//! - Untested on the host: `ehci_abort_xfer` (with the second aborter's wait),
//!   `ehci_abort_isoc_xfer` and row 158's sleep while polling. They wait on the soft
//!   interrupt (`ehci_softwake`), which needs a fixture of its own: a bus allocated with
//!   ehci's own methods (`EhciBus`) and a device on it. usbdi's fake bus, under the tests
//!   here, has an empty `soft_intr` and no soft handle.

use alloc::boxed::Box;
use core::any::Any;
use core::mem::offset_of;
use core::pin::Pin;
use core::sync::atomic::Ordering;

use hal::dev::dma::{DMA_CHUNKS_MAX, DmaChunks, DmaSync};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PoolArc, TypedPool};
use hal::random::arc4random;
use hal::sync::mutex::MutexedGuard;
use hal::sync::sleep::{INFSLP, cold, sleep_finish, sleep_setup, tsleep_nsec, wakeup};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::dev::usb::usb::{
    UC_BUS_POWERED, UC_SELF_POWERED, UDCLASS_HUB, UDESC_CONFIG, UDESC_DEVICE,
    UDESC_DEVICE_QUALIFIER, UDESC_ENDPOINT, UDESC_HUB, UDESC_INTERFACE,
    UDESC_OTHER_SPEED_CONFIGURATION, UDESC_STRING, UDPROTO_FSHUB, UDPROTO_HSHUBSTT,
    UDS_SELF_POWERED, UDSUBCLASS_HUB, UE_BULK, UE_CONTROL, UE_DIR_IN, UE_INTERRUPT, UE_ISOCHRONOUS,
    UHD_PORT_IND, UHD_PWR_INDIVIDUAL, UHD_PWR_NO_SWITCH, UHF_C_PORT_CONNECTION, UHF_C_PORT_ENABLE,
    UHF_C_PORT_OVER_CURRENT, UHF_C_PORT_RESET, UHF_C_PORT_SUSPEND, UHF_PORT_DISOWN_TO_1_1,
    UHF_PORT_ENABLE, UHF_PORT_INDICATOR, UHF_PORT_POWER, UHF_PORT_RESET, UHF_PORT_SUSPEND,
    UHF_PORT_TEST, UICLASS_HUB, UIPROTO_HSHUBSTT, UISUBCLASS_HUB, UPS_C_CONNECT_STATUS,
    UPS_C_OVERCURRENT_INDICATOR, UPS_C_PORT_ENABLED, UPS_C_PORT_RESET, UPS_CURRENT_CONNECT_STATUS,
    UPS_HIGH_SPEED, UPS_OVERCURRENT_INDICATOR, UPS_PORT_ENABLED, UPS_PORT_POWER, UPS_RESET,
    UPS_SUSPEND, UR_CLEAR_FEATURE, UR_CLEAR_TT_BUFFER, UR_GET_CONFIG, UR_GET_DESCRIPTOR,
    UR_GET_INTERFACE, UR_GET_STATUS, UR_GET_TT_STATE, UR_RESET_TT, UR_SET_ADDRESS, UR_SET_CONFIG,
    UR_SET_DESCRIPTOR, UR_SET_FEATURE, UR_SET_INTERFACE, UR_STOP_TT, UR_SYNCH_FRAME,
    USB_CONFIG_DESCRIPTOR_SIZE, USB_CONTROL_ENDPOINT, USB_DEVICE_DESCRIPTOR_SIZE,
    USB_ENDPOINT_DESCRIPTOR_SIZE, USB_HUB_DESCRIPTOR_SIZE, USB_INTERFACE_DESCRIPTOR_SIZE,
    USB_MAX_DEVICES, USB_PORT_ROOT_RESET_DELAY, USB_RESUME_WAIT, USB_SPEED_FULL, USB_SPEED_HIGH,
    USB_SPEED_LOW, UT_READ_CLASS_DEVICE, UT_READ_CLASS_OTHER, UT_READ_DEVICE, UT_READ_ENDPOINT,
    UT_READ_INTERFACE, UT_WRITE_CLASS_DEVICE, UT_WRITE_CLASS_OTHER, UT_WRITE_DEVICE,
    UT_WRITE_ENDPOINT, UT_WRITE_INTERFACE, UsbDeviceRequest, UsbHubDescriptor, UsbStringDescriptor,
    ue_get_addr, ue_get_size, ue_get_trans, ue_get_xfertype, ugetw,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_detach_children};
use crate::dev::device::{DVACT_POWERDOWN, DVACT_RESUME, DVACT_SUSPEND, DevRef};
use crate::dev::usb::ehcireg::{
    EHCI_ASYNCLISTADDR, EHCI_CMD_ASE, EHCI_CMD_FLS_M, EHCI_CMD_HCRESET, EHCI_CMD_IAAD,
    EHCI_CMD_ITC_2, EHCI_CMD_PSE, EHCI_CMD_RS, EHCI_CONF_CF, EHCI_CONFIGFLAG, EHCI_CTRLDSSEGMENT,
    EHCI_FLALIGN_ALIGN, EHCI_FRINDEX, EHCI_HCCPARAMS, EHCI_HCSPARAMS, EHCI_ITD_ACTIVE,
    EHCI_ITD_IOC, EHCI_ITD_NBUFFERS, EHCI_LINK_ITD, EHCI_LINK_QH, EHCI_LINK_SITD,
    EHCI_LINK_TERMINATE, EHCI_NORMAL_INTRS, EHCI_PAGE_SIZE, EHCI_PERIODICLISTBASE,
    EHCI_PORT_RESET_COMPLETE, EHCI_PS_CLEAR, EHCI_PS_CS, EHCI_PS_CSC, EHCI_PS_FPR, EHCI_PS_OCA,
    EHCI_PS_OCC, EHCI_PS_PE, EHCI_PS_PEC, EHCI_PS_PIC, EHCI_PS_PO, EHCI_PS_PP, EHCI_PS_PR,
    EHCI_PS_SUSP, EHCI_QH_CTL, EHCI_QH_DTC, EHCI_QH_HRECL, EHCI_QH_SPEED_FULL, EHCI_QH_SPEED_HIGH,
    EHCI_QH_SPEED_LOW, EHCI_QTD_ACTIVE, EHCI_QTD_BABBLE, EHCI_QTD_HALTED, EHCI_QTD_IOC,
    EHCI_QTD_NBUFFERS, EHCI_QTD_PID_IN, EHCI_QTD_PID_OUT, EHCI_QTD_PID_SETUP, EHCI_QTD_PINGSTATE,
    EHCI_QTD_TOGGLE_MASK, EHCI_SITD_ACTIVE, EHCI_SITD_IOC, EHCI_SITD_TP_ALL, EHCI_SITD_TP_BEGIN,
    EHCI_STS_ASS, EHCI_STS_ERRINT, EHCI_STS_HCH, EHCI_STS_HSE, EHCI_STS_IAA, EHCI_STS_INT,
    EHCI_STS_PCD, EHCI_STS_PSS, EHCI_USBCMD, EHCI_USBINTR, EHCI_USBMODE, EHCI_USBSTS, EhciItd,
    EhciQh, EhciQtd, EhciSitd, ITD_CTL, ITD_NEXT, QH_CURQTD, QH_ENDP, QH_ENDPHUB, QH_LINK, QH_QTD,
    QH_QTD_STATUS, QTD_ALTNEXT, QTD_NEXT, QTD_STATUS, SITD_TRANS, ehci_cmd_fls, ehci_hcc_64bit,
    ehci_hcs_n_ports, ehci_hcs_p_indicator, ehci_hcs_ppc, ehci_itd_get_len, ehci_itd_get_status,
    ehci_itd_set_daddr, ehci_itd_set_dir, ehci_itd_set_endpt, ehci_itd_set_len,
    ehci_itd_set_maxpkt, ehci_itd_set_multi, ehci_itd_set_offs, ehci_itd_set_pg, ehci_page,
    ehci_page_offset, ehci_portsc, ehci_ps_is_lowspeed, ehci_qh_set_addr, ehci_qh_set_cmask,
    ehci_qh_set_endpt, ehci_qh_set_eps, ehci_qh_set_huba, ehci_qh_set_mpl, ehci_qh_set_mult,
    ehci_qh_set_nrl, ehci_qh_set_port, ehci_qh_set_smask, ehci_qtd_get_bytes, ehci_qtd_get_cerr,
    ehci_qtd_get_pid, ehci_qtd_get_toggle, ehci_qtd_set_bytes, ehci_qtd_set_cerr, ehci_qtd_set_pid,
    ehci_qtd_set_status, ehci_qtd_set_toggle, ehci_sitd_get_len, ehci_sitd_set_addr,
    ehci_sitd_set_cmask, ehci_sitd_set_dir, ehci_sitd_set_endpt, ehci_sitd_set_huba,
    ehci_sitd_set_len, ehci_sitd_set_port, ehci_sitd_set_smask, ehci_sitd_set_tcount,
    ehci_sitd_set_tp, ehci_sts_intrs,
};
use crate::dev::usb::ehcivar::{
    EHCI_INTRQHS, EHCI_IPOLLRATES, EHCI_ITD_SIZE, EHCI_SQH_SIZE, EHCI_SQTD_SIZE,
    EHCI_XFER_ABORTING, EHCI_XFER_ABORTWAIT, EHCIF_DROPPED_INTR_WORKAROUND, EHCIF_PCB_INTR,
    EHCIF_USBMODE, Ehci, EhciPipeSt, EhciSoftItd, EhciSoftQh, EhciSoftQtd, EhciState, EhciXfer,
    ExId, ItdId, PipeId, PipeKind, QhId, QtdId, Td, ehci_ilev_ival, ehci_iqhidx,
};
use crate::dev::usb::usb::{usb_add_task, usb_rem_task, usb_rem_wait_task, usb_schedsoftintr};
use crate::dev::usb::usb_mem::{
    UsbDma, usb_allocmem, usb_allocmem_chunks, usb_freemem, usb_syncmem,
};
use crate::dev::usb::usb_subr::{usb_delay_ms, usbd_set_address};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USB_TASK_TYPE_ABORT, USBD_CANCELLED, USBD_DEFAULT_INTERVAL, USBD_FORCE_SHORT_XFER,
    USBD_IN_PROGRESS, USBD_INVAL, USBD_IOERROR, USBD_NOMEM, USBD_NORMAL_COMPLETION,
    USBD_NOT_STARTED, USBD_STALLED, USBD_TIMEOUT, UsbdStatus, splusb, usb_init_task,
    usb_insert_transfer, usb_transfer_complete, usbd_pipe_first, usbd_str,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, M_USBHC, PipeRef, URQ_REQUEST, USB_DMA_COHERENT, USBREV_2_0, UsbBus, UsbPipe,
    UsbdBus, UsbdXfer, XferRef, usbd_xfer_isread, usbd_xfer_pool_get,
};
use crate::time::clock::delay;
use crate::time::timeout::KCLOCK_NONE;

/// `EHCI_INTR_ENDPT`: the root hub's interrupt endpoint.
const EHCI_INTR_ENDPT: u8 = 1;

/// The finished transfers the soft interrupt gathers under its lock before it lets the lock
/// go to complete them (the C completes each at once, with nothing held).
pub const BATCH: usize = 8;

/// `msec_to_nsec(500)`: `ehci_sync_hc`'s wait for the doorbell.
const SYNC_HC_NSEC: u64 = 500_000_000;

/// [`ehci_sync_hc_polled`]'s bound, in microseconds: an async advance takes the controller
/// one pass of the async list, a few microframes.
const SYNC_HC_POLL_US: u32 = 100_000;

/// `qtd_buffer[0]`'s offset in a qTD.
const QTD_BUFFER: usize = offset_of!(EhciQtd, qtd_buffer);
/// `qtd_buffer_hi[0]`'s offset in a qTD.
const QTD_BUFFER_HI: usize = offset_of!(EhciQtd, qtd_buffer_hi);
/// The overlay's `qtd_next`.
const QH_QTD_NEXT: usize = QH_QTD + QTD_NEXT;
/// The overlay's `qtd_altnext`.
const QH_QTD_ALTNEXT: usize = QH_QTD + QTD_ALTNEXT;
/// The overlay's `qtd_buffer[0]`.
const QH_QTD_BUFFER: usize = QH_QTD + QTD_BUFFER;
/// `itd_bufr[0]`'s offset in an iTD.
const ITD_BUFR: usize = offset_of!(EhciItd, itd_bufr);
/// `itd_bufr_hi[0]`'s offset in an iTD.
const ITD_BUFR_HI: usize = offset_of!(EhciItd, itd_bufr_hi);
/// `sitd_endp`'s offset in an siTD.
const SITD_ENDP: usize = offset_of!(EhciSitd, sitd_endp);
/// `sitd_sched`'s offset in an siTD.
const SITD_SCHED: usize = offset_of!(EhciSitd, sitd_sched);
/// `sitd_bufr[0]`'s offset in an siTD.
const SITD_BUFR: usize = offset_of!(EhciSitd, sitd_bufr);
/// `sitd_back`'s offset in an siTD.
const SITD_BACK: usize = offset_of!(EhciSitd, sitd_back);
/// The size of `itd_ctl[]`.
const ITD_CTL_SIZE: usize = size_of::<[u32; 8]>();

/// `BUS_DMASYNC_PREWRITE | BUS_DMASYNC_PREREAD`.
fn pre() -> DmaSync {
    DmaSync::PREWRITE | DmaSync::PREREAD
}

/// `BUS_DMASYNC_POSTWRITE | BUS_DMASYNC_POSTREAD`.
fn post() -> DmaSync {
    DmaSync::POSTWRITE | DmaSync::POSTREAD
}

/// `x / y` as arm64's `udiv` computes it: 0 for `y` 0 (the C divides by a device's
/// `wMaxPacketSize`, which may be 0).
const fn udiv(x: u32, y: u32) -> u32 {
    match x.checked_div(y) {
        Some(q) => q,
        None => 0,
    }
}

/// `x % y` as arm64 computes it (`x - (x / y) * y`): `x` for `y` 0.
const fn umod(x: u32, y: u32) -> u32 {
    match x.checked_rem(y) {
        Some(r) => r,
        None => x,
    }
}

/// `ehci_bus_methods`: the bus's methods, holding the controller.
pub struct EhciBus(pub &'static Ehci);

/// `struct ehci_pipe`'s identity and methods: the controller, the table and the pipe's
/// record (`ehcivar`'s [`EhciPipeSt`], in the controller's state; none for the root hub's).
pub struct EhciPipe {
    /// The controller.
    sc: &'static Ehci,
    /// The method table.
    pub kind: PipeKind,
    /// The pipe's record.
    pub id: Option<PipeId>,
}

/// A finished transfer the soft interrupt completes with the lock let go.
struct Fin {
    /// The transfer.
    x: XferRef,
    /// The bytes of its buffer to sync for the CPU.
    sync: Option<usize>,
    /// Whether to complete it (not when an abort or the core's timeout owns it).
    complete: bool,
}

/// `ehcixfer`: every EHCI controller's transfers (`pool_init(.., "ehcixfer", ..)`).
pub static EHCIXFER: TypedPool<UsbdXfer> = TypedPool::new();

/// The pipe methods of `p` when they are this driver's (`(struct ehci_pipe *)pipe`).
fn ehci_pipe_of(p: &PipeRef) -> Option<&EhciPipe> {
    let ops: &dyn Any = p.ops();
    ops.downcast_ref::<EhciPipe>()
}

/// `usb_delay_ms(&sc->sc_bus, ms)`; before the bus exists the busy wait the bus would take
/// while cold.
fn ehci_delay_ms(sc: &Ehci, ms: u32) {
    match sc.bus() {
        Some(bus) => usb_delay_ms(bus, ms),
        None => delay(ms * 1000),
    }
}

/// Whether the bus is dying (`sc->sc_bus.dying`); a core without a bus is not.
fn ehci_dying(sc: &Ehci) -> bool {
    sc.bus().is_some_and(|b| b.dying.get() != 0)
}

/// `ehci_reverse_bits`: reverse a number with `nbits` bits. Used to evenly distribute
/// lower-level interrupt heads in the periodic schedule. Suitable for use with
/// `EHCI_IPOLLRATES <= 9`.
pub fn ehci_reverse_bits(c: u8, nbits: u32) -> u8 {
    let c = ((c >> 1) & 0x55) | ((c << 1) & 0xaa);
    let c = ((c >> 2) & 0x33) | ((c << 2) & 0xcc);
    let c = ((c >> 4) & 0x0f) | ((c << 4) & 0xf0);

    c >> (8 - nbits)
}

/// Which free list a block of chunks is carved for.
#[derive(Clone, Copy)]
enum Carve {
    /// Queue heads.
    Qh,
    /// qTDs.
    Qtd,
    /// iTDs and siTDs.
    Itd,
}

/// The chunks of a block taken into the free list of `kind` (the C's carving loop of
/// `ehci_alloc_sqh`, `ehci_alloc_sqtd` and `ehci_alloc_itd`); `USBD_NOMEM` when the arena
/// cannot grow (the chunks go back with the block).
fn ehci_carve(st: &mut EhciState, kind: Carve, chunks: &DmaChunks) -> Result<(), UsbdStatus> {
    let grown = match kind {
        Carve::Qh => st.qhs.try_reserve(DMA_CHUNKS_MAX),
        Carve::Qtd => st.qtds.try_reserve(DMA_CHUNKS_MAX),
        Carve::Itd => st.itds.try_reserve(DMA_CHUNKS_MAX),
    };
    if grown.is_err() {
        return Err(USBD_NOMEM);
    }
    while let Some(mem) = chunks.take() {
        // The bus is 32 bits wide (`dma64` off): every address is below 4 GB.
        let physaddr = mem.seg().addr as u32;
        match kind {
            Carve::Qh => {
                let id = QhId(st.qhs.len() as u32);
                st.qhs.push(EhciSoftQh {
                    mem,
                    physaddr,
                    next: st.freeqhs,
                    prev: None,
                    sqtd: None,
                    islot: 0,
                });
                st.freeqhs = Some(id);
                st.nfreeqhs += 1;
            }
            Carve::Qtd => {
                let id = QtdId(st.qtds.len() as u32);
                st.qtds.push(EhciSoftQtd {
                    mem,
                    physaddr,
                    nextqtd: st.freeqtds,
                    len: 0,
                });
                st.freeqtds = Some(id);
                st.nfreeqtds += 1;
            }
            Carve::Itd => {
                let id = ItdId(st.itds.len() as u32);
                st.itds.push(EhciSoftItd {
                    mem,
                    physaddr,
                    next: None,
                    prev: None,
                    xfer_next: None,
                    slot: usize::MAX,
                });
                ehci_free_itd(st, id);
            }
        }
    }
    Ok(())
}

/// A block of chunks of `size` bytes for a free list, allocated with no lock held.
fn ehci_chunks(sc: &Ehci, size: usize) -> Result<DmaChunks, UsbdStatus> {
    let bus = sc.bus().ok_or(USBD_NOMEM)?;
    usb_allocmem_chunks(bus, size, EHCI_PAGE_SIZE as usize, USB_DMA_COHERENT)
}

/// The state locked with at least `qhs` free queue heads and `qtds` free qTDs: the lock
/// taken once when the free lists hold them, as the C's `splusb()` (`ehci_alloc_sqh`,
/// `ehci_alloc_sqtd`, which carve a new chunk when their list is empty).
fn ehci_reserve(
    sc: &Ehci,
    qhs: usize,
    qtds: usize,
) -> Result<MutexedGuard<'_, EhciState>, UsbdStatus> {
    let mut st = sc.st.lock();
    loop {
        let (kind, size) = if st.nfreeqhs < qhs {
            (Carve::Qh, EHCI_SQH_SIZE)
        } else if st.nfreeqtds < qtds {
            (Carve::Qtd, EHCI_SQTD_SIZE)
        } else {
            return Ok(st);
        };
        drop(st);
        let chunks = ehci_chunks(sc, size)?;
        st = sc.st.lock();
        ehci_carve(&mut st, kind, &chunks)?;
    }
}

/// The frames an iTD freed in may not be reused in: the current one and the one before
/// (`ehci_alloc_itd`'s `frindex` and `previndex`), both frames of the list (row 160).
fn ehci_itd_frames(sc: &Ehci, flsize: usize) -> (usize, usize) {
    let fr = (sc.eoread4(EHCI_FRINDEX).wrapping_add(1) >> 3) as usize;
    let mask = flsize.max(1) - 1;
    let frindex = fr & mask;
    (frindex, frindex.wrapping_add(mask) & mask)
}

/// The free iTDs not held back by `frames`.
fn ehci_itds_free(st: &EhciState, frames: (usize, usize)) -> usize {
    let mut n = 0;
    let mut cur = st.freeitds;
    while let Some(id) = cur {
        let t = st.itd(id);
        if t.slot != frames.0 && t.slot != frames.1 {
            n += 1;
        }
        cur = t.next;
    }
    n
}

/// The state locked with at least `n` iTDs free and not held back by the frames returned
/// (`ehci_alloc_itd`'s search, one `FRINDEX` read per chain).
fn ehci_reserve_itds(
    sc: &Ehci,
    n: usize,
) -> Result<(MutexedGuard<'_, EhciState>, (usize, usize)), UsbdStatus> {
    let mut st = sc.st.lock();
    loop {
        let frames = ehci_itd_frames(sc, st.flsize);
        if ehci_itds_free(&st, frames) >= n {
            return Ok((st, frames));
        }
        drop(st);
        let chunks = ehci_chunks(sc, EHCI_ITD_SIZE)?;
        st = sc.st.lock();
        ehci_carve(&mut st, Carve::Itd, &chunks)?;
    }
}

/// `ehci_alloc_sqh` (the reserved part): a cleared QH from the free list.
fn ehci_alloc_sqh(st: &mut EhciState) -> QhId {
    let Some(id) = st.freeqhs else {
        kpanic(format_args!("ehci: no queue head reserved"));
    };
    st.nfreeqhs -= 1;
    let q = st.qh_mut(id);
    let next = q.next;
    q.set_qh(EhciQh::default());
    q.next = None;
    q.prev = None;
    q.sqtd = None;
    st.freeqhs = next;
    id
}

/// `ehci_free_sqh`.
fn ehci_free_sqh(st: &mut EhciState, id: QhId) {
    let head = st.freeqhs;
    st.qh_mut(id).next = head;
    st.freeqhs = Some(id);
    st.nfreeqhs += 1;
}

/// `ehci_alloc_sqtd` (the reserved part): a cleared qTD from the free list.
fn ehci_alloc_sqtd(st: &mut EhciState) -> QtdId {
    let Some(id) = st.freeqtds else {
        kpanic(format_args!("ehci: no qTD reserved"));
    };
    st.nfreeqtds -= 1;
    let q = st.qtd_mut(id);
    let next = q.nextqtd;
    q.set_qtd(EhciQtd::default());
    q.nextqtd = None;
    st.freeqtds = next;
    id
}

/// `ehci_free_sqtd`.
fn ehci_free_sqtd(st: &mut EhciState, id: QtdId) {
    let head = st.freeqtds;
    st.qtd_mut(id).nextqtd = head;
    st.freeqtds = Some(id);
    st.nfreeqtds += 1;
}

/// `ehci_alloc_itd` (the reserved part): the first free iTD not held back by `frames`, off
/// the free list and cleared.
fn ehci_alloc_itd(st: &mut EhciState, frames: (usize, usize)) -> ItdId {
    let mut cur = st.freeitds;
    while let Some(id) = cur {
        let t = st.itd(id);
        if t.slot != frames.0 && t.slot != frames.1 {
            break;
        }
        cur = t.next;
    }
    let Some(id) = cur else {
        kpanic(format_args!("ehci: no iTD reserved"));
    };
    // LIST_REMOVE.
    let (prev, next) = {
        let t = st.itd(id);
        (t.prev, t.next)
    };
    match prev {
        Some(p) => st.itd_mut(p).next = next,
        None => st.freeitds = next,
    }
    if let Some(n) = next {
        st.itd_mut(n).prev = prev;
    }
    let t = st.itd_mut(id);
    t.set_itd(EhciItd::default());
    t.sync(ITD_NEXT, size_of::<u32>(), pre());
    t.next = None;
    t.prev = None;
    t.xfer_next = None;
    t.slot = 0;
    id
}

/// `ehci_free_itd`: `LIST_INSERT_HEAD(&sc->sc_freeitds, itd, free_list)`.
fn ehci_free_itd(st: &mut EhciState, id: ItdId) {
    let head = st.freeitds;
    if let Some(h) = head {
        st.itd_mut(h).prev = Some(id);
    }
    let t = st.itd_mut(id);
    t.next = head;
    t.prev = None;
    st.freeitds = Some(id);
}

/// `ehci_init(sc)`: reads the capabilities, makes the bus, resets the controller, builds the
/// periodic frame list with its interrupt QH tree and the async list, and starts the
/// controller. The front end attaches usb(4) to [`Ehci::bus`] next.
pub fn ehci_init(sc: &'static Ehci) -> Result<(), UsbdStatus> {
    let sparams = sc.eread4(EHCI_HCSPARAMS);
    sc.noport
        .store(ehci_hcs_n_ports(sparams) as i32, Ordering::Relaxed);
    let cparams = sc.eread4(EHCI_HCCPARAMS);

    // MUST clear segment register if 64 bit capable (an operational register, row 161).
    if ehci_hcc_64bit(cparams) != 0 {
        sc.eowrite4(EHCI_CTRLDSSEGMENT, 0);
    }

    // `sc_bus.usbrev = USBREV_2_0`: the core's, whatever the front end stored before.
    let bus =
        UsbdBus::alloc(Box::new(EhciBus(sc)), sc.dmat, false, USBREV_2_0).ok_or(USBD_NOMEM)?;
    if sc.bus.set(bus).is_err() {
        return Err(USBD_INVAL);
    }

    ehci_reset(sc)?;

    // The first controller makes the pool; a later one finds it made.
    let _ = EHCIXFER.init_recorded(IPL_SOFTUSB, 0, "ehcixfer");

    // frame list size at default, read back what we got and use that
    let flsize = match ehci_cmd_fls(sc.eoread4(EHCI_USBCMD)) {
        0 => 1024,
        1 => 512,
        2 => 256,
        _ => return Err(USBD_IOERROR),
    };

    sc.eintrs.store(EHCI_NORMAL_INTRS, Ordering::Relaxed);

    ehci_init_schedules(sc, flsize)?;

    if let Some(bus) = sc.bus() {
        sc.tmo_intrlist.set_shared(
            ehci_intrlist_timeout,
            MArc::erase(bus.clone()),
            KCLOCK_NONE,
            0,
        );
    }

    // Turn on controller
    sc.eowrite4(
        EHCI_USBCMD,
        EHCI_CMD_ITC_2 // 2 microframes interrupt delay
            | (sc.eoread4(EHCI_USBCMD) & EHCI_CMD_FLS_M)
            | EHCI_CMD_ASE
            | EHCI_CMD_PSE
            | EHCI_CMD_RS,
    );

    // Take over port ownership
    sc.eowrite4(EHCI_CONFIGFLAG, EHCI_CONF_CF);

    let mut hcr = 0;
    for _ in 0..100 {
        ehci_delay_ms(sc, 1);
        hcr = sc.eoread4(EHCI_USBSTS) & EHCI_STS_HCH;
        if hcr == 0 {
            break;
        }
    }
    if hcr != 0 {
        printf(format_args!("{}: run timeout\n", sc.xname()));
        return Err(USBD_IOERROR);
    }

    // Enable interrupts
    sc.eowrite4(EHCI_USBINTR, sc.eintrs.load(Ordering::Relaxed));

    Ok(())
}

/// The schedules of `ehci_init`: the frame list of `flsize` frames, `sc_softitds`, the
/// interrupt QH tree the frame list points at and the async list's head, their addresses
/// written to the controller.
pub fn ehci_init_schedules(sc: &Ehci, flsize: usize) -> Result<(), UsbdStatus> {
    let bus = sc.bus().ok_or(USBD_NOMEM)?;
    let flbytes = flsize * size_of::<u32>();
    let mut fl = usb_allocmem(bus, flbytes, EHCI_FLALIGN_ALIGN, USB_DMA_COHERENT)?;
    for i in 0..flsize {
        fl.write(i * size_of::<u32>(), EHCI_LINK_TERMINATE.to_le());
    }
    sc.eowrite4(EHCI_PERIODICLISTBASE, fl.dmaaddr(0) as u32);

    let Some(softitds) = MArray::new(M_USBHC, M_NOWAIT, flsize, |_| None) else {
        usb_freemem(bus, fl);
        return Err(USBD_NOMEM);
    };
    {
        let mut st = sc.st.lock();
        st.fl = Some(fl);
        st.flsize = flsize;
        st.softitds = Some(softitds);
    }

    // bad1: the frame list and `sc_softitds` given back.
    let bad1 = |err: UsbdStatus| -> UsbdStatus {
        let (fl, softitds) = {
            let mut st = sc.st.lock();
            (st.fl.take(), st.softitds.take())
        };
        drop(softitds);
        if let Some(fl) = fl {
            usb_freemem(bus, fl);
        }
        err
    };

    // Allocate the interrupt dummy QHs, and the async list's head. These are arranged to
    // give poll intervals that are powers of 2 times 1ms.
    let mut st = match ehci_reserve(sc, EHCI_INTRQHS + 1, 0) {
        Ok(st) => st,
        Err(e) => return Err(bad1(e)),
    };
    if st.islots.try_reserve(EHCI_INTRQHS).is_err() {
        drop(st);
        return Err(bad1(USBD_NOMEM));
    }
    for _ in 0..EHCI_INTRQHS {
        let id = ehci_alloc_sqh(&mut st);
        st.islots.push(id);
    }
    for i in 0..EHCI_INTRQHS {
        let id = st.islots[i];
        let (link, next) = if i == 0 {
            // The last (1ms) QH terminates.
            (EHCI_LINK_TERMINATE, None)
        } else {
            // Otherwise the next QH has half the poll interval
            let next = st.islots[i.div_ceil(2) - 1];
            (st.qh(next).physaddr | EHCI_LINK_QH, Some(next))
        };
        let q = st.qh_mut(id);
        q.next = next;
        q.set_word(QH_LINK, link);
        q.set_word(QH_ENDP, ehci_qh_set_eps(EHCI_QH_SPEED_HIGH));
        q.set_word(QH_ENDPHUB, ehci_qh_set_mult(1));
        q.set_word(QH_CURQTD, EHCI_LINK_TERMINATE);
        q.set_word(QH_QTD_NEXT, EHCI_LINK_TERMINATE);
        q.set_word(QH_QTD_ALTNEXT, EHCI_LINK_TERMINATE);
        q.set_word(QH_QTD_STATUS, EHCI_QTD_HALTED);
        q.sqtd = None;
        q.sync(0, size_of::<EhciQh>(), pre());
    }
    // Point the frame list at the last level (128ms).
    let last = EHCI_IPOLLRATES - 1;
    for i in 0..(1usize << last) {
        let slot = ehci_iqhidx(last, u32::from(ehci_reverse_bits(i as u8, last)));
        let link = EHCI_LINK_QH | st.qh(st.islots[slot]).physaddr;
        let mut j = i;
        while j < flsize {
            st.set_flist(j, link);
            j += 1 << last;
        }
    }
    if let Some(fl) = st.fl.as_ref() {
        usb_syncmem(fl, 0, flbytes, DmaSync::PREWRITE);
    }

    // Allocate dummy QH that starts the async list.
    let id = ehci_alloc_sqh(&mut st);
    let q = st.qh_mut(id);
    // Fill the QH
    q.set_word(QH_ENDP, ehci_qh_set_eps(EHCI_QH_SPEED_HIGH) | EHCI_QH_HRECL);
    let phys = q.physaddr;
    q.set_word(QH_LINK, phys | EHCI_LINK_QH);
    q.set_word(QH_CURQTD, EHCI_LINK_TERMINATE);
    q.prev = Some(id); // It's a circular list..
    q.next = Some(id);
    // Fill the overlay qTD
    q.set_word(QH_QTD_NEXT, EHCI_LINK_TERMINATE);
    q.set_word(QH_QTD_ALTNEXT, EHCI_LINK_TERMINATE);
    q.set_word(QH_QTD_STATUS, EHCI_QTD_HALTED);
    q.sqtd = None;
    q.sync(0, size_of::<EhciQh>(), pre());

    // Point to async list
    st.async_head = Some(id);
    drop(st);
    sc.eowrite4(EHCI_ASYNCLISTADDR, phys | EHCI_LINK_QH);
    Ok(())
}

/// `ehci_intr(v)`: the hard interrupt, established `IPL_MPSAFE` at `IPL_USB`: it reads and
/// acknowledges the status register, wakes the doorbell's sleeper and schedules the soft
/// interrupt, touching only registers and atomics; 1 when it was the controller's.
pub fn ehci_intr(sc: &Ehci) -> i32 {
    if let Some(bus) = sc.bus() {
        if bus.dying.get() != 0 {
            return 0;
        }

        // If we get an interrupt while polling, then just ignore it.
        if bus.use_polling.get() != 0 {
            let intrs = ehci_sts_intrs(sc.eoread4(EHCI_USBSTS));
            if intrs != 0 {
                sc.eowrite4(EHCI_USBSTS, intrs); // Acknowledge
            }
            return 0;
        }
    }

    ehci_intr1(sc)
}

/// `ehci_intr1(sc)`: the controller's interrupts acknowledged and dispatched.
pub fn ehci_intr1(sc: &Ehci) -> i32 {
    let intrs = sc.eoread4(EHCI_USBSTS);
    if intrs == 0xffff_ffff {
        if let Some(bus) = sc.bus() {
            bus.dying.set(1);
        }
        return 0;
    }
    let intrs = ehci_sts_intrs(intrs);
    if intrs == 0 {
        return 0;
    }

    let mut eintrs = intrs & sc.eintrs.load(Ordering::Relaxed);
    if eintrs == 0 {
        return 0;
    }

    sc.eowrite4(EHCI_USBSTS, intrs); // Acknowledge
    let Some(bus) = sc.bus() else {
        // `sc_eintrs` is set by `ehci_init`, after the bus is made.
        return 1;
    };
    bus.no_intrs.set(bus.no_intrs.get().wrapping_add(1));

    if eintrs & EHCI_STS_HSE != 0 {
        printf(format_args!(
            "{}: unrecoverable error, controller halted\n",
            sc.xname()
        ));
        bus.dying.set(1);
        return 1;
    }
    if eintrs & EHCI_STS_IAA != 0 {
        wakeup(sc.async_wchan());
        eintrs &= !EHCI_STS_IAA;
    }
    if eintrs & (EHCI_STS_INT | EHCI_STS_ERRINT) != 0 {
        usb_schedsoftintr(bus);
        eintrs &= !(EHCI_STS_INT | EHCI_STS_ERRINT);
    }
    if eintrs & EHCI_STS_PCD != 0 {
        sc.flags.fetch_or(EHCIF_PCB_INTR, Ordering::Relaxed);
        usb_schedsoftintr(bus);
        eintrs &= !EHCI_STS_PCD;
    }

    if eintrs != 0 {
        // Block unprocessed interrupts.
        let left = sc.eintrs.fetch_and(!eintrs, Ordering::Relaxed) & !eintrs;
        sc.eowrite4(EHCI_USBINTR, left);
        printf(format_args!(
            "{}: blocking intrs 0x{:x}\n",
            sc.xname(),
            eintrs
        ));
    }

    1
}

/// `ehci_pcd(sc, xfer)`: the root hub's interrupt transfer completed with the ports whose
/// status changed (none: the change is ignored).
fn ehci_pcd(sc: &Ehci, xfer: Option<XferRef>) {
    let Some(xfer) = xfer else {
        // Just ignore the change.
        return;
    };

    let length = xfer.length.get() as usize;
    let mut p = [0u8; 32];
    let m = i64::from(sc.noport.load(Ordering::Relaxed)).min(length as i64 * 8 - 1);
    let mut i = 1;
    while i <= m {
        // Pick out CHANGE bits from the status reg.
        if sc.eoread4(ehci_portsc(i as usize)) & EHCI_PS_CLEAR != 0
            && let Some(b) = p.get_mut(i as usize / 8)
        {
            *b |= 1 << (i % 8);
        }
        i += 1;
    }
    {
        let mut og = xfer.owned.lock();
        if let Some(d) = og.dmabuf.as_mut() {
            let n = length.min(d.len());
            d.zero(0, n);
            d.copy_in(0, &p[..n.min(p.len())]);
        }
    }
    xfer.actlen.set(xfer.length.get());
    xfer.status.set(USBD_NORMAL_COMPLETION);

    usb_transfer_complete(&xfer);
}

/// `ehci_setaddr(dev, addr)`: the bus's `dev_setaddr`; 0, or the C's `EINVAL` or 1.
///
/// Because a single QH is setup per endpoint in `ehci_open()`, and the control pipe is
/// configured before we could have set the address of the device or read the
/// `wMaxPacketSize` of the endpoint, we have to re-open the pipe twice here.
fn ehci_setaddr(sc: &'static Ehci, dev: &DeviceRef, addr: i32) -> i32 {
    // Root Hub
    if dev.depth.get() == 0 {
        return 0;
    }

    let Some(pipe) = dev.default_pipe() else {
        return Errno::EINVAL as i32;
    };
    let Some(pid) = ehci_pipe_of(&pipe).and_then(|pm| pm.id) else {
        return Errno::EINVAL as i32;
    };

    // Re-establish the default pipe with the new max packet size.
    ehci_close_qh(sc, &pipe, pid);
    if ehci_open_qh(sc, &pipe, pid).is_err() {
        return Errno::EINVAL as i32;
    }

    if usbd_set_address(dev, addr) != 0 {
        return 1;
    }

    dev.address.set(addr as u8);

    // Re-establish the default pipe with the new address.
    ehci_close_qh(sc, &pipe, pid);
    if ehci_open_qh(sc, &pipe, pid).is_err() {
        return Errno::EINVAL as i32;
    }

    0
}

/// `ehci_softintr(v)`: the soft interrupt, at `IPL_SOFTUSB`: the root hub's port change, then
/// every finished transfer of `sc_intrhead` completed, [`BATCH`] at a time with the lock let
/// go, the dropped interrupts' timeout and the aborts' wakeup.
fn ehci_softintr(sc: &'static Ehci) {
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }

    bus.intr_context.set(bus.intr_context.get() + 1);

    if sc.flags.load(Ordering::Relaxed) & EHCIF_PCB_INTR != 0 {
        sc.flags.fetch_and(!EHCIF_PCB_INTR, Ordering::Relaxed);
        let xfer = sc.st.lock().intrxfer.clone();
        ehci_pcd(sc, xfer);
    }

    // The only explanation I can think of for why EHCI is as brain dead as UHCI
    // interrupt-wise is that Intel was involved in both. An interrupt just tells us that
    // something is done, we have no clue what, so we need to scan through all active
    // transfers. :-(
    let mut fins: [Option<Fin>; BATCH] = [const { None }; BATCH];
    let mut st = sc.st.lock();
    let mut start = st.intr_first;
    loop {
        let mut n = 0;
        let mut cur = start;
        while let Some(ex) = cur {
            if n == BATCH {
                break;
            }
            let (next, isoc) = st
                .exs
                .get(ex.0)
                .map_or((None, false), |r| (r.inext, matches!(r.td, Td::Itd(..))));
            let fin = ehci_check_intr(&mut st, ex);
            cur = next;
            if let Some(f) = fin {
                fins[n] = Some(f);
                n += 1;
                // An isochronous transfer is checked only at the head of its pipe's queue,
                // which its completion moves on: the batch ends here, so the pipe's next
                // transfer is checked once this one is complete, as the C completes each
                // inline (`ehci_check_itd_intr`'s `ehci_isoc_idone`) before it walks on.
                if isoc {
                    break;
                }
            }
        }
        if n == 0 {
            break;
        }
        // Where the walk goes on: the record after the batch, unchecked, by id and number.
        let resume = cur.and_then(|ex| st.intr_cursor(ex));
        drop(st);
        ehci_finish(&mut fins[..n]);
        st = sc.st.lock();
        let Some(c) = resume else {
            break;
        };
        // A record that left the list while the lock was let go (an abort, a done) restarts
        // the walk from the head, as a walk that cannot trust its successor must.
        start = if st.intr_cursor_valid(c) {
            Some(c.0)
        } else {
            st.intr_first
        };
    }

    // Schedule a callout to catch any dropped transactions.
    let pending = st.intr_first.is_some();
    let softwake = core::mem::replace(&mut st.softwake, false);
    drop(st);
    if sc.has_flag(EHCIF_DROPPED_INTR_WORKAROUND) && pending {
        Pin::static_ref(&sc.tmo_intrlist).add_sec(1);
    }

    if softwake {
        wakeup(sc.softwake_wchan());
    }

    bus.intr_context.set(bus.intr_context.get() - 1);
}

/// The finished transfers completed in order, with nothing held (the rest of
/// `ehci_check_qh_intr` and `ehci_check_itd_intr` after their `TAILQ_REMOVE`).
fn ehci_finish(fins: &mut [Option<Fin>]) {
    for f in fins.iter_mut().filter_map(Option::take) {
        f.x.timeout_handle.del();
        usb_rem_task(&f.x.abort_task);
        if !f.complete {
            continue;
        }
        if let Some(n) = f.sync {
            let ops = if usbd_xfer_isread(&f.x) {
                DmaSync::POSTREAD
            } else {
                DmaSync::POSTWRITE
            };
            if let Some(d) = f.x.owned.lock().dmabuf.as_ref() {
                usb_syncmem(d, 0, n, ops);
            }
        }
        usb_transfer_complete(&f.x);
    }
}

/// `ehci_check_intr(sc, xfer)`: whether an active transfer is done, its completion when it
/// is (taken off `sc_intrhead`).
fn ehci_check_intr(st: &mut EhciState, ex: ExId) -> Option<Fin> {
    match st.exs.get(ex.0)?.td {
        Td::Itd(..) => ehci_check_itd_intr(st, ex),
        Td::Qtd(..) => ehci_check_qh_intr(st, ex),
        Td::None => None,
    }
}

/// `ehci_check_qh_intr`: a control, bulk or interrupt transfer is done when its last qTD is
/// inactive, or an earlier one halted or came back short.
fn ehci_check_qh_intr(st: &mut EhciState, ex: ExId) -> Option<Fin> {
    let Td::Qtd(start, end) = st.exs.get(ex.0)?.td else {
        return None;
    };
    let w = size_of::<u32>();
    let lsqtd = st.qtd(end);
    lsqtd.sync(QTD_STATUS, w, post());

    // If the last TD is still active we need to check whether there is a an error somewhere
    // in the middle, or whether there was a short packet (SPD and not ACTIVE).
    if lsqtd.word(QTD_STATUS) & EHCI_QTD_ACTIVE != 0 {
        let mut done = false;
        let mut cur = Some(start);
        while let Some(id) = cur
            && id != end
        {
            let q = st.qtd(id);
            q.sync(QTD_STATUS, w, post());
            let status = q.word(QTD_STATUS);
            q.sync(QTD_STATUS, w, DmaSync::PREREAD);
            // If there's an active QTD the xfer isn't done.
            if status & EHCI_QTD_ACTIVE != 0 {
                break;
            }
            // Any kind of error makes the xfer done.
            if status & EHCI_QTD_HALTED != 0 {
                done = true;
                break;
            }
            // We want short packets, and it is short: it's done
            if ehci_qtd_get_bytes(status) != 0 {
                done = true;
                break;
            }
            cur = q.nextqtd;
        }
        if !done {
            st.qtd(end).sync(QTD_STATUS, w, DmaSync::PREREAD);
            return None;
        }
    }
    // done:
    st.intr_remove(ex);
    ehci_idone(st, ex)
}

/// `ehci_check_itd_intr`: an isochronous transfer at the head of its pipe is done when its
/// last descriptor is inactive.
///
/// The head is the core's queue's (`SIMPLEQ_FIRST(&xfer->pipe->queue)`), not the oldest of
/// ehci's own records: a transfer the pipe refused to start (`USBD_NOT_STARTED`) can stay
/// at the queue's head with no record, and a later transfer's completion would then take it
/// off the queue in its place. One acquisition of the pipe's queue lock per check, where the
/// C reads the head at `splusb()`.
fn ehci_check_itd_intr(st: &mut EhciState, ex: ExId) -> Option<Fin> {
    let r = st.exs.get(ex.0)?;
    let Td::Itd(_, end) = r.td else {
        return None;
    };
    let head = r.xfer.pipe().and_then(|p| usbd_pipe_first(&p));
    if !head.is_some_and(|h| XferRef::ptr_eq(&h, &r.xfer)) {
        return None;
    }

    // Check no active transfers in last itd, meaning we're finished
    let itd = st.itd(end);
    if r.xfer.device().speed.get() == USB_SPEED_HIGH {
        itd.sync(ITD_CTL, ITD_CTL_SIZE, post());
        for i in 0..8 {
            if itd.word(ITD_CTL + 4 * i) & EHCI_ITD_ACTIVE != 0 {
                return None;
            }
        }
    } else {
        itd.sync(SITD_TRANS, size_of::<u32>(), post());
        if itd.word(SITD_TRANS) & EHCI_SITD_ACTIVE != 0 {
            return None;
        }
    }

    // All descriptor(s) inactive, it's done
    st.intr_remove(ex);
    ehci_isoc_idone(st, ex)
}

/// `ehci_isoc_idone`: the frame lengths of a finished isochronous transfer collected, its
/// completion returned (none when an abort or a timeout owns it).
fn ehci_isoc_idone(st: &mut EhciState, ex: ExId) -> Option<Fin> {
    let r = st.exs.get(ex.0)?;
    let xfer = r.xfer.clone();
    let Td::Itd(start, _) = r.td else {
        return None;
    };
    if xfer.status.get() == USBD_CANCELLED || xfer.status.get() == USBD_TIMEOUT {
        return Some(Fin {
            x: xfer,
            sync: None,
            complete: false,
        });
    }

    let nfr = xfer.nframes.get();
    let mut nframes: u32 = 0;
    let mut actlen: u32 = 0;
    let binterval = xfer.pipe().map_or(0, |p| p.endpoint().edesc().bInterval);
    let mut og = xfer.owned.lock();
    let fr: &mut [u16] = og.frlengths.as_deref_mut().unwrap_or(&mut []);

    if xfer.device().speed.get() == USB_SPEED_HIGH {
        let uframes = match binterval {
            0 => kpanic(format_args!("isoc xfer suddenly has 0 bInterval, invalid")),
            1 => 1,
            2 => 2,
            3 => 4,
            _ => 8,
        };

        let mut cur = Some(start);
        while let Some(id) = cur {
            let t = st.itd(id);
            t.sync(ITD_CTL, ITD_CTL_SIZE, post());

            let mut i = 0;
            while i < 8 {
                // XXX - driver didn't fill in the frame full of uframes. This leads to
                // scheduling inefficiencies, but working around this doubles complexity of
                // tracking an xfer.
                if nframes >= nfr {
                    break;
                }

                let status = t.word(ITD_CTL + 4 * i);
                let mut len = ehci_itd_get_len(status);
                if ehci_itd_get_status(status) != 0 {
                    len = 0; // No valid data on error
                }

                if let Some(f) = fr.get_mut(nframes as usize) {
                    *f = len as u16;
                }
                nframes += 1;
                actlen = actlen.wrapping_add(len);
                i += uframes;
            }
            cur = t.xfer_next;
        }
    } else {
        let mut cur = Some(start);
        while let Some(id) = cur {
            let t = st.itd(id);
            t.sync(SITD_TRANS, size_of::<u32>(), post());

            let status = t.word(SITD_TRANS);
            let left = ehci_sitd_get_len(status);
            let mut len = 0;
            if let Some(f) = fr.get_mut(nframes as usize) {
                len = ehci_sitd_frlen(*f, left);
                *f = len as u16;
            }
            nframes += 1;
            actlen = actlen.wrapping_add(len);
            cur = t.xfer_next;
        }
    }
    drop(og);

    xfer.actlen.set(actlen);
    xfer.status.set(USBD_NORMAL_COMPLETION);
    let length = xfer.length.get() as usize;
    Some(Fin {
        x: xfer,
        sync: Some(length),
        complete: true,
    })
}

/// A full speed frame's length: what was asked less what the siTD says is left, at least 0
/// (a controller that reports more left than was asked moved nothing).
fn ehci_sitd_frlen(asked: u16, left: u32) -> u32 {
    u32::from(asked).saturating_sub(left)
}

/// `ehci_idone`: the lengths of a finished control, bulk or interrupt transfer's qTDs summed
/// and its status derived; its completion returned (none when an abort or a timeout owns
/// it).
fn ehci_idone(st: &mut EhciState, ex: ExId) -> Option<Fin> {
    let r = st.exs.get(ex.0)?;
    let xfer = r.xfer.clone();
    let Td::Qtd(start, _) = r.td else {
        return None;
    };
    if xfer.status.get() == USBD_CANCELLED || xfer.status.get() == USBD_TIMEOUT {
        return Some(Fin {
            x: xfer,
            sync: None,
            complete: false,
        });
    }

    let mut status: u32 = 0;
    let mut actlen: u32 = 0;
    let mut cur = Some(start);
    while let Some(id) = cur {
        let q = st.qtd(id);
        q.sync(0, size_of::<EhciQtd>(), post());
        let nstatus = q.word(QTD_STATUS);
        if nstatus & EHCI_QTD_ACTIVE != 0 {
            break;
        }

        status = nstatus;
        // halt is ok if descriptor is last, and complete
        if q.word(QTD_NEXT) == EHCI_LINK_TERMINATE && ehci_qtd_get_bytes(status) == 0 {
            status &= !EHCI_QTD_HALTED;
        }
        if ehci_qtd_get_pid(status) != EHCI_QTD_PID_SETUP {
            actlen = actlen
                .wrapping_add(u32::from(q.len))
                .wrapping_sub(ehci_qtd_get_bytes(status));
        }
        cur = q.nextqtd;
    }

    let cerr = ehci_qtd_get_cerr(status);
    xfer.actlen.set(actlen);
    if status & EHCI_QTD_HALTED != 0 {
        if status & EHCI_QTD_BABBLE == 0 && cerr > 0 {
            xfer.status.set(USBD_STALLED);
        } else {
            xfer.status.set(USBD_IOERROR); // more info XXX
        }
    } else {
        xfer.status.set(USBD_NORMAL_COMPLETION);
    }

    Some(Fin {
        x: xfer,
        sync: (actlen != 0).then_some(actlen as usize),
        complete: true,
    })
}

/// `ehci_poll(bus)`: the bus's `do_poll`.
fn ehci_poll(sc: &Ehci) {
    if sc.eoread4(EHCI_USBSTS) & sc.eintrs.load(Ordering::Relaxed) != 0 {
        ehci_intr1(sc);
    }
}

/// The transfers the controller holds, gathered under the lock before `ehci_detach` detaches
/// usb(4): the children's pipe closes abort them and empty `exs`, but an abort task a
/// timeout queued may still be running then. `ehci_detach` waits for each one's task once
/// the controller is reset, so none runs on the controller after its frame list is freed.
fn ehci_held_xfers(sc: &Ehci) -> alloc::vec::Vec<XferRef> {
    let st = sc.st.lock();
    let mut v = alloc::vec::Vec::new();
    for (_, r) in st.exs.iter() {
        if v.try_reserve(1).is_ok() {
            v.push(r.xfer.clone());
        }
    }
    v
}

/// `ehci_detach(self, flags)`: usb(4) detached, the controller reset, the frame list freed.
pub fn ehci_detach(sc: &Ehci, dev: &DevRef, flags: i32) -> Result<(), Errno> {
    let held = ehci_held_xfers(sc);

    config_detach_children(dev, flags)?;

    sc.tmo_intrlist.del();

    let _ = ehci_reset(sc);

    if let Some(bus) = sc.bus() {
        usb_delay_ms(bus, 300); // XXX let stray task complete
    }
    for x in &held {
        usb_rem_wait_task(&x.abort_task);
    }
    drop(held);

    let (fl, softitds) = {
        let mut st = sc.st.lock();
        (st.fl.take(), st.softitds.take())
    };
    drop(softitds);
    if let (Some(fl), Some(bus)) = (fl, sc.bus()) {
        usb_freemem(bus, fl);
    }
    // XXX free other data structures XXX

    Ok(())
}

/// `ehci_activate(self, act)`: suspend stops the schedules and resets the controller; resume
/// brings the lists and the ports back; power-down resets the controller after the children.
pub fn ehci_activate(sc: &Ehci, dev: &DevRef, act: i32) -> Result<(), Errno> {
    let noport = sc.noport.load(Ordering::Relaxed).max(0) as usize;
    let Some(bus) = sc.bus() else {
        return config_activate_children(dev, act);
    };

    match act {
        DVACT_SUSPEND => {
            let rv = config_activate_children(dev, act);

            #[cfg(feature = "diagnostic")]
            if sc.st.lock().intr_first.is_some() {
                printf(format_args!("{}: interrupt list not empty\n", sc.xname()));
                return Err(Errno::ERESTART);
            }

            bus.use_polling.set(bus.use_polling.get() + 1);

            for i in 1..=noport {
                let cmd = sc.eoread4(ehci_portsc(i));
                if cmd & (EHCI_PS_PO | EHCI_PS_PE) == EHCI_PS_PE {
                    sc.eowrite4(ehci_portsc(i), cmd | EHCI_PS_SUSP);
                }
            }

            // First tell the host to stop processing Asynchronous and Periodic schedules.
            let cmd = sc.eoread4(EHCI_USBCMD) & !(EHCI_CMD_ASE | EHCI_CMD_PSE);
            sc.eowrite4(EHCI_USBCMD, cmd);
            let mut hcr = 0;
            for _ in 0..100 {
                usb_delay_ms(bus, 1);
                hcr = sc.eoread4(EHCI_USBSTS) & (EHCI_STS_ASS | EHCI_STS_PSS);
                if hcr == 0 {
                    break;
                }
            }
            if hcr != 0 {
                printf(format_args!("{}: disable schedules timeout\n", sc.xname()));
            }

            // Then reset the host as if it was a shutdown.
            //
            // All USB devices are disconnected/reconnected during a suspend/resume cycle so
            // keep it simple.
            let _ = ehci_reset(sc);

            bus.use_polling.set(bus.use_polling.get() - 1);
            rv
        }
        DVACT_RESUME => {
            bus.use_polling.set(bus.use_polling.get() + 1);

            let _ = ehci_reset(sc);

            let cparams = sc.eread4(EHCI_HCCPARAMS);
            // MUST clear segment register if 64 bit capable (row 161).
            if ehci_hcc_64bit(cparams) != 0 {
                sc.eowrite4(EHCI_CTRLDSSEGMENT, 0);
            }

            let (flbase, async_phys) = {
                let st = sc.st.lock();
                (
                    st.fl.as_ref().map_or(0, |f| f.dmaaddr(0) as u32),
                    st.async_head.map_or(0, |a| st.qh(a).physaddr),
                )
            };
            sc.eowrite4(EHCI_PERIODICLISTBASE, flbase);
            sc.eowrite4(EHCI_ASYNCLISTADDR, async_phys | EHCI_LINK_QH);

            let mut hcr = 0;
            for i in 1..=noport {
                let cmd = sc.eoread4(ehci_portsc(i));
                if cmd & (EHCI_PS_PO | EHCI_PS_SUSP) == EHCI_PS_SUSP {
                    sc.eowrite4(ehci_portsc(i), cmd | EHCI_PS_FPR);
                    hcr = 1;
                }
            }

            if hcr != 0 {
                usb_delay_ms(bus, USB_RESUME_WAIT);
                for i in 1..=noport {
                    let cmd = sc.eoread4(ehci_portsc(i));
                    if cmd & (EHCI_PS_PO | EHCI_PS_SUSP) == EHCI_PS_SUSP {
                        sc.eowrite4(ehci_portsc(i), cmd & !EHCI_PS_FPR);
                    }
                }
            }

            // Turn on controller
            sc.eowrite4(
                EHCI_USBCMD,
                EHCI_CMD_ITC_2 // 2 microframes interrupt delay
                    | (sc.eoread4(EHCI_USBCMD) & EHCI_CMD_FLS_M)
                    | EHCI_CMD_ASE
                    | EHCI_CMD_PSE
                    | EHCI_CMD_RS,
            );

            // Take over port ownership
            sc.eowrite4(EHCI_CONFIGFLAG, EHCI_CONF_CF);
            for _ in 0..100 {
                usb_delay_ms(bus, 1);
                hcr = sc.eoread4(EHCI_USBSTS) & EHCI_STS_HCH;
                if hcr == 0 {
                    break;
                }
            }

            if hcr != 0 {
                printf(format_args!("{}: run timeout\n", sc.xname()));
                // XXX should we bail here?
            }

            sc.eowrite4(EHCI_USBINTR, sc.eintrs.load(Ordering::Relaxed));

            usb_delay_ms(bus, USB_RESUME_WAIT);

            bus.use_polling.set(bus.use_polling.get() - 1);
            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            let _ = ehci_reset(sc);
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

/// `ehci_reset(sc)`: the controller halted and reset, keeping `EHCI_USBMODE` on the
/// controllers that need it; `USBD_IOERROR` when the reset does not end.
pub fn ehci_reset(sc: &Ehci) -> Result<(), UsbdStatus> {
    sc.eowrite4(EHCI_USBCMD, 0); // Halt controller
    let mut hcr = 0;
    for _ in 0..100 {
        ehci_delay_ms(sc, 1);
        hcr = sc.eoread4(EHCI_USBSTS) & EHCI_STS_HCH;
        if hcr != 0 {
            break;
        }
    }

    if hcr == 0 {
        printf(format_args!("{}: halt timeout\n", sc.xname()));
    }

    let usbmode = if sc.has_flag(EHCIF_USBMODE) {
        sc.eoread4(EHCI_USBMODE)
    } else {
        0
    };

    sc.eowrite4(EHCI_USBCMD, EHCI_CMD_HCRESET);
    for _ in 0..100 {
        ehci_delay_ms(sc, 1);
        hcr = sc.eoread4(EHCI_USBCMD) & EHCI_CMD_HCRESET;
        if hcr == 0 {
            break;
        }
    }

    if hcr != 0 {
        printf(format_args!("{}: reset timeout\n", sc.xname()));
        return Err(USBD_IOERROR);
    }

    if sc.has_flag(EHCIF_USBMODE) {
        sc.eowrite4(EHCI_USBMODE, usbmode);
    }

    Ok(())
}

/// `ehci_device_clear_toggle(pipe)`: the overlay's data toggle cleared (a bulk or interrupt
/// pipe's `cleartoggle`).
fn ehci_device_clear_toggle(sc: &Ehci, pid: PipeId) {
    let mut st = sc.st.lock();
    let Some(q) = st.pipes.get(pid.0).and_then(|p| p.sqh) else {
        return;
    };
    let q = st.qh_mut(q);
    let status = q.word(QH_QTD_STATUS);
    q.set_word(QH_QTD_STATUS, status & !EHCI_QTD_TOGGLE_MASK);
}

/// The record of a pipe of a device, its QH linked unless it is isochronous: the bus's
/// `open_pipe` (`ehci_open`). The root hub's pipes have no record.
fn ehci_open(sc: &'static Ehci, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
    let dev = pipe.device();
    let ed = pipe.endpoint().edesc();
    let xfertype = ue_get_xfertype(ed.bmAttributes);

    if ehci_dying(sc) {
        return Err(USBD_IOERROR);
    }

    // Root Hub
    if dev.depth.get() == 0 {
        let kind = match ed.bEndpointAddress {
            USB_CONTROL_ENDPOINT => PipeKind::RootCtrl,
            a if a == UE_DIR_IN | EHCI_INTR_ENDPT => PipeKind::RootIntr,
            _ => return Err(USBD_INVAL),
        };
        return Ok(Box::new(EhciPipe { sc, kind, id: None }));
    }

    // XXX All this stuff is only valid for async.
    let speed = ehci_qh_speed(dev.speed.get());

    let kind = match xfertype {
        UE_CONTROL => PipeKind::Ctrl,
        UE_BULK => PipeKind::Bulk,
        UE_INTERRUPT => PipeKind::Intr,
        UE_ISOCHRONOUS => {
            if speed == EHCI_QH_SPEED_LOW {
                return Err(USBD_INVAL);
            }
            // Spec page 271 says intervals > 16 are invalid
            if ed.bInterval == 0 || ed.bInterval > 16 {
                printf(format_args!("ehci: opening pipe with invalid bInterval\n"));
                return Err(USBD_INVAL);
            }
            if ugetw(ed.wMaxPacketSize) == 0 {
                printf(format_args!("ehci: zero length endpoint open request\n"));
                return Err(USBD_INVAL);
            }
            PipeKind::Isoc
        }
        _ => return Err(USBD_INVAL),
    };

    let bus = sc.bus().ok_or(USBD_IOERROR)?;
    let reqdma = if kind == PipeKind::Ctrl {
        Some(usb_allocmem(
            bus,
            size_of::<UsbDeviceRequest>(),
            0,
            USB_DMA_COHERENT,
        )?)
    } else {
        None
    };

    let ps = EhciPipeSt {
        kind,
        sqh: None,
        reqdma,
        next_frame: 0,
        cur_xfers: 0,
        xfers: alloc::vec::Vec::new(),
    };
    let inserted = sc.st.lock().pipes.insert(ps);
    let pid = match inserted {
        Ok(id) => PipeId(id),
        Err(ps) => {
            if let Some(d) = ps.reqdma {
                usb_freemem(bus, d);
            }
            return Err(USBD_NOMEM);
        }
    };

    if kind != PipeKind::Isoc
        && let Err(e) = ehci_open_qh(sc, pipe, pid)
    {
        let gone = sc.st.lock().pipes.remove(pid.0);
        if let Some(d) = gone.and_then(|ps| ps.reqdma) {
            usb_freemem(bus, d);
        }
        return Err(e);
    }

    Ok(Box::new(EhciPipe {
        sc,
        kind,
        id: Some(pid),
    }))
}

/// The QH speed of a device's speed; the C panics on any other.
fn ehci_qh_speed(speed: u8) -> u32 {
    match speed {
        USB_SPEED_LOW => EHCI_QH_SPEED_LOW,
        USB_SPEED_FULL => EHCI_QH_SPEED_FULL,
        USB_SPEED_HIGH => EHCI_QH_SPEED_HIGH,
        s => kpanic(format_args!("ehci_open: bad device speed {s}")),
    }
}

/// The QH of a control, bulk or interrupt pipe filled from the endpoint, the device's
/// address and speed and its transaction translator, and linked into the async list or the
/// interrupt tree (`ehci_open`'s QH half; `ehci_setaddr` calls it again).
fn ehci_open_qh(sc: &Ehci, pipe: &PipeRef, pid: PipeId) -> Result<(), UsbdStatus> {
    let dev = pipe.device();
    let ed = pipe.endpoint().edesc();
    let xfertype = ue_get_xfertype(ed.bmAttributes);
    let addr = u32::from(dev.address.get());

    let (hshubaddr, hshubport) = match dev.myhsport.read().clone() {
        Some(port) => {
            let Some(parent) = port.parent.read().clone() else {
                kpanic(format_args!("ehci_open: high speed port without a hub"));
            };
            (u32::from(parent.address.get()), u32::from(port.portno))
        }
        None => (0, 0),
    };
    let speed = ehci_qh_speed(dev.speed.get());

    // NAK reload count: must be zero with using periodic transfer. Linux 4.20's driver
    // (ehci-q.c) sets 4, we use same value.
    let naks = if xfertype == UE_CONTROL || xfertype == UE_BULK {
        4
    } else {
        0
    };

    let endp = ehci_qh_set_addr(addr)
        | ehci_qh_set_endpt(u32::from(ue_get_addr(ed.bEndpointAddress)))
        | ehci_qh_set_eps(speed)
        | if xfertype == UE_CONTROL {
            EHCI_QH_DTC
        } else {
            0
        }
        | ehci_qh_set_mpl(u32::from(ugetw(ed.wMaxPacketSize)))
        | if speed != EHCI_QH_SPEED_HIGH && xfertype == UE_CONTROL {
            EHCI_QH_CTL
        } else {
            0
        }
        | ehci_qh_set_nrl(naks);
    // To reduce conflict with split isochronous transfer, schedule (split) interrupt
    // transfer at latter half of 1ms frame:
    //
    //         |<-------------- H-Frame -------------->|
    //         .H0  :H1   H2   H3   H4   H5   H6   H7  .H0" :H1"
    //         .    :                                  .    :
    // [HS]    .    :          SS        CS   CS'  CS" .    :
    // [FS/LS] .    :               |<== >>>> >>>|     .    :
    //         .    :                                  .    :
    //         .B7' :B0   B1   B2   B3   B4   B5   B6  .B7  :B0"
    //              |<-------------- B-Frame -------------->|
    let mut endphub =
        ehci_qh_set_mult(1) | ehci_qh_set_smask(if xfertype == UE_INTERRUPT { 0x08 } else { 0 });
    if speed != EHCI_QH_SPEED_HIGH {
        endphub |=
            ehci_qh_set_huba(hshubaddr) | ehci_qh_set_port(hshubport) | ehci_qh_set_cmask(0xe0);
    }
    let toggle = ehci_qtd_set_toggle(pipe.endpoint().savedtoggle.get() as u32);
    let ival = if pipe.interval == USBD_DEFAULT_INTERVAL {
        i32::from(ed.bInterval)
    } else {
        pipe.interval
    };

    let mut st = ehci_reserve(sc, 1, 0)?;
    let id = ehci_alloc_sqh(&mut st);
    let q = st.qh_mut(id);
    // qh_link filled when the QH is added
    q.set_word(QH_ENDP, endp);
    q.set_word(QH_ENDPHUB, endphub);
    q.set_word(QH_CURQTD, EHCI_LINK_TERMINATE);
    // Fill the overlay qTD
    q.set_word(QH_QTD_NEXT, EHCI_LINK_TERMINATE);
    q.set_word(QH_QTD_ALTNEXT, EHCI_LINK_TERMINATE);
    q.set_word(QH_QTD_STATUS, toggle);
    q.sync(0, size_of::<EhciQh>(), pre());

    if xfertype == UE_INTERRUPT {
        ehci_device_setintr(&mut st, id, ival);
    } else {
        let Some(head) = st.async_head else {
            ehci_free_sqh(&mut st, id);
            return Err(USBD_IOERROR);
        };
        ehci_add_qh(&mut st, id, head);
    }
    if let Some(ps) = st.pipes.get_mut(pid.0) {
        ps.sqh = Some(id);
    }
    Ok(())
}

/// `ehci_add_qh(sqh, head)`: the QH linked after `head`, under the state's lock (the C's
/// `splusb()`). If in the async schedule, it will always have a next. If in the intr
/// schedule it may not.
fn ehci_add_qh(st: &mut EhciState, id: QhId, head: QhId) {
    let l = size_of::<u32>();
    let h = st.qh(head);
    h.sync(QH_LINK, l, DmaSync::POSTWRITE);
    let (hnext, hlink) = (h.next, h.word(QH_LINK));
    let q = st.qh_mut(id);
    q.next = hnext;
    q.prev = Some(head);
    q.set_word(QH_LINK, hlink);
    q.sync(QH_LINK, l, DmaSync::PREWRITE);
    let phys = q.physaddr;
    if let Some(n) = hnext {
        st.qh_mut(n).prev = Some(id);
    }
    let h = st.qh_mut(head);
    h.next = Some(id);
    h.set_word(QH_LINK, phys | EHCI_LINK_QH);
    h.sync(QH_LINK, l, DmaSync::PREWRITE);
}

/// `ehci_rem_qh(sc, sqh)`'s unlink: the QH taken out of the schedule; the caller lets the
/// lock go and waits for the controller to let go of it ([`ehci_sync_hc`]). Will always have
/// a 'next' if it's in the async list as it's circular.
fn ehci_rem_qh(st: &mut EhciState, id: QhId) {
    let l = size_of::<u32>();
    // XXX
    let q = st.qh(id);
    q.sync(QH_LINK, l, DmaSync::POSTWRITE);
    let (prev, next, link) = (q.prev, q.next, q.word(QH_LINK));
    let Some(prev) = prev else {
        kpanic(format_args!(
            "ehci_rem_qh: a queue head without a predecessor"
        ));
    };
    let p = st.qh_mut(prev);
    p.set_word(QH_LINK, link);
    p.next = next;
    if let Some(n) = next {
        st.qh_mut(n).prev = Some(prev);
    }
    st.qh(prev).sync(QH_LINK, l, DmaSync::PREWRITE);
}

/// `ehci_set_qh_qtd(sqh, sqtd)`: a qTD chain hung on a QH, the toggle and the ping state
/// kept.
fn ehci_set_qh_qtd(st: &mut EhciState, id: QhId, first: QtdId) {
    let w = size_of::<u32>();
    let all = size_of::<EhciQh>();
    let phys = st.qtd(first).physaddr;
    let q = st.qh_mut(id);

    // Save toggle bit and ping status.
    q.sync(0, all, post());
    let status =
        q.word(QH_QTD_STATUS) & (EHCI_QTD_TOGGLE_MASK | ehci_qtd_set_status(EHCI_QTD_PINGSTATE));
    // Set HALTED to make hw leave it alone.
    q.set_word(QH_QTD_STATUS, ehci_qtd_set_status(EHCI_QTD_HALTED));
    q.sync(QH_QTD_STATUS, w, pre());
    q.set_word(QH_CURQTD, 0);
    q.set_word(QH_QTD_NEXT, phys);
    q.set_word(QH_QTD_ALTNEXT, EHCI_LINK_TERMINATE);
    for i in 0..EHCI_QTD_NBUFFERS {
        q.set_word(QH_QTD_BUFFER + i * w, 0);
    }
    q.sqtd = Some(first);
    q.sync(0, all, pre());
    // Set !HALTED && !ACTIVE to start execution, preserve some fields
    q.set_word(QH_QTD_STATUS, status);
    q.sync(QH_QTD_STATUS, w, pre());
}

/// `ehci_sync_hc(sc)`: waits until the controller has let go of every QH taken out of the
/// async list, by ringing the "interrupt on async advance" doorbell and sleeping until the
/// interrupt (`ehci_intr1` wakes the channel). The doorbell is the controller's alone: the
/// write lock keeps one ringer. Called with no lock held.
///
/// The sleeper is queued on the channel before the bell rings (`sleep_setup`), so the
/// interrupt's `wakeup` on another processor cannot come between them (row 154); while cold
/// (no sleep queue) the C's order with `tsleep_nsec`, which then waits for the interrupt by
/// polling.
fn ehci_sync_hc(sc: &Ehci) {
    if ehci_dying(sc) {
        return;
    }

    // get doorbell
    let _doorbell = sc.doorbell_lock.write();
    let mut error;
    let mut tries = 0;
    loop {
        if cold() {
            sc.eowrite4(EHCI_USBCMD, sc.eoread4(EHCI_USBCMD) | EHCI_CMD_IAAD);
            error = tsleep_nsec(sc.async_wchan(), PZERO, "ehcidi", SYNC_HC_NSEC);
        } else {
            sleep_setup(sc.async_wchan(), PZERO, "ehcidi");
            sc.eowrite4(EHCI_USBCMD, sc.eoread4(EHCI_USBCMD) | EHCI_CMD_IAAD);
            error = sleep_finish(SYNC_HC_NSEC, true);
        }
        tries += 1;
        if error.is_ok() || tries >= 10 {
            break;
        }
    }
    // release doorbell
    #[cfg(feature = "diagnostic")]
    if let Err(e) = error {
        printf(format_args!("ehci_sync_hc: tsleep() = {}\n", e as i32));
    }
    #[cfg(not(feature = "diagnostic"))]
    let _ = error;
}

/// [`ehci_sync_hc`] for a context that may not sleep (the core's completion of a polled
/// transfer, row 155): the doorbell rung and its bit polled. The controller clears
/// `USBCMD.IAAD` once it has set `USBSTS.IAA` (EHCI 1.0, 2.3.1), so an interrupt handler that
/// acknowledges `IAA` first (`ehci_intr`'s acknowledgement while polling) does not hide the
/// end. `false` when the controller was not seen to let go: the doorbell is held by a
/// sleeping ringer, or `IAAD` did not clear within [`SYNC_HC_POLL_US`].
fn ehci_sync_hc_polled(sc: &Ehci) -> bool {
    if ehci_dying(sc) {
        return true;
    }
    let Some(_doorbell) = sc.doorbell_lock.try_write() else {
        return false;
    };
    // EHCI 1.0, 2.3.1 forbids ringing IAAD with the async schedule disabled; `ASE` is on
    // from `ehci_init`, and `ehci_sync_hc` (the C's too) rings under the same assumption.
    sc.eowrite4(EHCI_USBCMD, sc.eoread4(EHCI_USBCMD) | EHCI_CMD_IAAD);
    let mut us = 0;
    while sc.eoread4(EHCI_USBCMD) & EHCI_CMD_IAAD != 0 {
        if us >= SYNC_HC_POLL_US {
            return false;
        }
        delay(10);
        us += 10;
    }
    sc.eowrite4(EHCI_USBSTS, EHCI_STS_IAA);
    true
}

/// `ehci_rem_itd_chain(sc, ex)`: a transfer's iTDs or siTDs unlinked from the frame list.
fn ehci_rem_itd_chain(st: &mut EhciState, start: ItdId) {
    let w = size_of::<u32>();
    let mut cur = Some(start);
    while let Some(id) = cur {
        let t = st.itd(id);
        let (prev, next, link, slot, xnext) =
            (t.prev, t.next, t.word(ITD_NEXT), t.slot, t.xfer_next);
        // Unlink itd from hardware chain, or frame array
        match prev {
            None => {
                // We're at the table head
                st.set_softitd(slot, next);
                st.set_flist(slot, link);
                if let Some(fl) = st.fl.as_ref() {
                    usb_syncmem(fl, w * slot, w, pre());
                }
                if let Some(n) = next {
                    st.itd_mut(n).prev = None;
                }
            }
            Some(p) => {
                // XXX this part is untested...
                let pt = st.itd_mut(p);
                pt.set_word(ITD_NEXT, link);
                pt.sync(ITD_NEXT, w, DmaSync::PREWRITE);
                pt.next = next;
                if let Some(n) = next {
                    st.itd_mut(n).prev = Some(p);
                }
            }
        }
        cur = xnext;
    }
}

/// `ehci_free_itd_chain(sc, ex)`: a transfer's iTDs or siTDs given back to the free list.
fn ehci_free_itd_chain(st: &mut EhciState, start: ItdId) {
    let mut cur = Some(start);
    while let Some(id) = cur {
        cur = st.itd(id).xfer_next;
        ehci_free_itd(st, id);
    }
}

/// `ehci_devd`: the root hub's device descriptor (`idVendor` patched in).
const EHCI_DEVD: [u8; USB_DEVICE_DESCRIPTOR_SIZE] = [
    USB_DEVICE_DESCRIPTOR_SIZE as u8,
    UDESC_DEVICE,
    0x00,
    0x02, // USB version
    UDCLASS_HUB,
    UDSUBCLASS_HUB,
    UDPROTO_HSHUBSTT,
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

/// `ehci_odevd`: the device qualifier (`bLength` is the C's, `USB_DEVICE_DESCRIPTOR_SIZE`).
const EHCI_ODEVD: [u8; 10] = [
    USB_DEVICE_DESCRIPTOR_SIZE as u8,
    UDESC_DEVICE_QUALIFIER,
    0x00,
    0x02, // USB version
    UDCLASS_HUB,
    UDSUBCLASS_HUB,
    UDPROTO_FSHUB,
    64, // max packet
    1,  // # of configurations
    0,
];

/// `ehci_confd`: the configuration descriptor (`bDescriptorType` patched to the request's).
const EHCI_CONFD: [u8; USB_CONFIG_DESCRIPTOR_SIZE] = [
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

/// `ehci_ifcd`.
const EHCI_IFCD: [u8; USB_INTERFACE_DESCRIPTOR_SIZE] = [
    USB_INTERFACE_DESCRIPTOR_SIZE as u8,
    UDESC_INTERFACE,
    0,
    0,
    1,
    UICLASS_HUB,
    UISUBCLASS_HUB,
    UIPROTO_HSHUBSTT,
    0,
];

/// `ehci_endpd`.
const EHCI_ENDPD: [u8; USB_ENDPOINT_DESCRIPTOR_SIZE] = [
    USB_ENDPOINT_DESCRIPTOR_SIZE as u8,
    UDESC_ENDPOINT,
    UE_DIR_IN | EHCI_INTR_ENDPT,
    UE_INTERRUPT,
    8,
    0, // max packet
    12,
];

/// `C(x, y)`: a request and its type, the root hub's switch key.
const fn rq(req: u8, ty: u8) -> u16 {
    (req as u16) | ((ty as u16) << 8)
}

/// The bytes of a NUL-terminated name, without the NUL.
fn cstr(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

/// The root hub's state its requests read and change (`sc_conf`, `sc_isreset`), copied out of
/// the controller's state for one request: a port reset sleeps.
#[derive(Clone, Copy, Default)]
struct RootSt {
    /// `sc_conf`.
    conf: u8,
    /// `sc_isreset`.
    isreset: bool,
}

/// The root hub's descriptor (`ehci_hubd` with the ports, the characteristics and the power
/// delay); `bDescLength` as the C computes it (row 159).
fn ehci_hubd(sc: &Ehci) -> UsbHubDescriptor {
    let noport = sc.noport.load(Ordering::Relaxed);
    let v = sc.eread4(EHCI_HCSPARAMS);
    let ch = (if ehci_hcs_ppc(v) != 0 {
        UHD_PWR_INDIVIDUAL
    } else {
        UHD_PWR_NO_SWITCH
    }) | (if ehci_hcs_p_indicator(v) != 0 {
        UHD_PORT_IND
    } else {
        0
    });
    let mut hubd = UsbHubDescriptor {
        bDescLength: USB_HUB_DESCRIPTOR_SIZE as u8,
        bDescriptorType: UDESC_HUB,
        bNbrPorts: noport as u8,
        wHubCharacteristics: ch.to_le_bytes(),
        bPwrOn2PwrGood: 200, // XXX can't find out?
        bHubContrCurrent: 0,
        DeviceRemovable: [0; 32],
    };
    // The C's loop advances `i` twice per eight ports (its body has an `i++` of its own).
    let mut i = 0usize;
    let mut l = noport;
    while l > 0 {
        if let Some(b) = hubd.DeviceRemovable.get_mut(i) {
            *b = 0; // XXX can't find out?
        }
        i += 2;
        l -= 8;
    }
    hubd.bDescLength = (USB_HUB_DESCRIPTOR_SIZE + i) as u8;
    hubd
}

/// The port status of root hub port `index` (`usb_port_status_t`'s two words).
fn ehci_port_status(sc: &Ehci, index: usize, isreset: bool) -> [u8; 4] {
    let v = sc.eoread4(ehci_portsc(index));
    let mut i = UPS_HIGH_SPEED;
    if v & EHCI_PS_CS != 0 {
        i |= UPS_CURRENT_CONNECT_STATUS;
    }
    if v & EHCI_PS_PE != 0 {
        i |= UPS_PORT_ENABLED;
    }
    if v & EHCI_PS_SUSP != 0 {
        i |= UPS_SUSPEND;
    }
    if v & EHCI_PS_OCA != 0 {
        i |= UPS_OVERCURRENT_INDICATOR;
    }
    if v & EHCI_PS_PR != 0 {
        i |= UPS_RESET;
    }
    if v & EHCI_PS_PP != 0 {
        i |= UPS_PORT_POWER;
    }
    let mut c = 0u16;
    if v & EHCI_PS_CSC != 0 {
        c |= UPS_C_CONNECT_STATUS;
    }
    if v & EHCI_PS_PEC != 0 {
        c |= UPS_C_PORT_ENABLED;
    }
    if v & EHCI_PS_OCC != 0 {
        c |= UPS_C_OVERCURRENT_INDICATOR;
    }
    if isreset {
        c |= UPS_C_PORT_RESET;
    }
    let [a, b] = i.to_le_bytes();
    let [d, e] = c.to_le_bytes();
    [a, b, d, e]
}

/// The root hub's answer to one request (`ehci_root_ctrl_start`'s switch): the reply's bytes
/// and their count in `buf`, or the C's `USBD_IOERROR`. `len` is `wLength`.
#[allow(
    clippy::too_many_lines,
    reason = "the C's one switch over the root hub's requests, kept whole"
)]
fn ehci_root_ctrl_reply(
    sc: &Ehci,
    rs: &mut RootSt,
    req: (u8, u8, u16, u16),
    len: usize,
    buf: &mut [u8; 256],
) -> Result<usize, UsbdStatus> {
    let (b_request, bm_request_type, value, index) = req;
    let len = len.min(buf.len());
    let mut totlen = 0usize;
    let noport = sc.noport.load(Ordering::Relaxed);
    let port_ok = index >= 1 && i32::from(index) <= noport;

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
                buf[0] = rs.conf;
                totlen = 1;
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_DEVICE) => match (value >> 8) as u8 {
            UDESC_DEVICE => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut devd = EHCI_DEVD;
                devd[8..10].copy_from_slice(&(sc.id_vendor as u16).to_le_bytes());
                let l = len.min(USB_DEVICE_DESCRIPTOR_SIZE);
                buf[..l].copy_from_slice(&devd[..l]);
                totlen = l;
            }
            UDESC_DEVICE_QUALIFIER => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let l = len.min(USB_DEVICE_DESCRIPTOR_SIZE);
                let n = l.min(EHCI_ODEVD.len());
                buf[..n].copy_from_slice(&EHCI_ODEVD[..n]);
                buf[n..l].fill(0);
                totlen = l;
            }
            // We can't really operate at another speed, but the spec says we need this
            // descriptor.
            UDESC_OTHER_SPEED_CONFIGURATION | UDESC_CONFIG => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut confd = EHCI_CONFD;
                confd[1] = (value >> 8) as u8;
                let mut at = 0;
                let mut left = len;
                for d in [&confd[..], &EHCI_IFCD[..], &EHCI_ENDPD[..]] {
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
                    2 => Some(b"EHCI root hub"), // Product
                    _ => None,
                };
                if let Some(s) = s {
                    let mut sd = UsbStringDescriptor {
                        bLength: 0,
                        bDescriptorType: 0,
                        bString: [[0; 2]; 126],
                    };
                    let l = usbd_str(&mut sd, len as i32, s);
                    totlen = usize::try_from(l).unwrap_or(0).min(len);
                    let mut bytes = [0u8; size_of::<UsbStringDescriptor>()];
                    pod::put(&mut bytes, 0, &sd);
                    let n = totlen.min(bytes.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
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
            rs.conf = value as u8;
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
            if !port_ok {
                return Err(USBD_IOERROR);
            }
            let port = ehci_portsc(usize::from(index));
            let v = sc.eoread4(port) & !EHCI_PS_CLEAR;
            match i32::from(value) {
                UHF_PORT_ENABLE => sc.eowrite4(port, v & !EHCI_PS_PE),
                UHF_PORT_SUSPEND => sc.eowrite4(port, v & !EHCI_PS_SUSP),
                UHF_PORT_POWER => sc.eowrite4(port, v & !EHCI_PS_PP),
                UHF_PORT_INDICATOR => sc.eowrite4(port, v & !EHCI_PS_PIC),
                UHF_C_PORT_CONNECTION => sc.eowrite4(port, v | EHCI_PS_CSC),
                UHF_C_PORT_ENABLE => sc.eowrite4(port, v | EHCI_PS_PEC),
                // UHF_C_PORT_SUSPEND: how?
                UHF_PORT_TEST | UHF_C_PORT_SUSPEND => {}
                UHF_C_PORT_OVER_CURRENT => sc.eowrite4(port, v | EHCI_PS_OCC),
                UHF_C_PORT_RESET => rs.isreset = false,
                _ => return Err(USBD_IOERROR),
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_CLASS_DEVICE) => {
            if value & 0xff != 0 {
                return Err(USBD_IOERROR);
            }
            let hubd = ehci_hubd(sc);
            let mut bytes = [0u8; size_of::<UsbHubDescriptor>()];
            pod::put(&mut bytes, 0, &hubd);
            let l = len.min(usize::from(hubd.bDescLength)).min(bytes.len());
            buf[..l].copy_from_slice(&bytes[..l]);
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
            if !port_ok {
                return Err(USBD_IOERROR);
            }
            if len != 4 {
                return Err(USBD_IOERROR);
            }
            let ps = ehci_port_status(sc, usize::from(index), rs.isreset);
            buf[..4].copy_from_slice(&ps);
            totlen = 4;
        }
        k if k == rq(UR_SET_DESCRIPTOR, UT_WRITE_CLASS_DEVICE) => {
            return Err(USBD_IOERROR);
        }
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_DEVICE) => {}
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_OTHER) => {
            if !port_ok {
                return Err(USBD_IOERROR);
            }
            let port = ehci_portsc(usize::from(index));
            let mut v = sc.eoread4(port) & !EHCI_PS_CLEAR;
            match i32::from(value) {
                UHF_PORT_ENABLE => sc.eowrite4(port, v | EHCI_PS_PE),
                UHF_PORT_SUSPEND => sc.eowrite4(port, v | EHCI_PS_SUSP),
                UHF_PORT_DISOWN_TO_1_1 => {
                    // enter to Port Reset State
                    v &= !EHCI_PS_PE;
                    sc.eowrite4(port, v | EHCI_PS_PR);
                    ehci_disown(sc, usize::from(index), false);
                }
                UHF_PORT_RESET => {
                    if ehci_ps_is_lowspeed(v) {
                        // Low speed device, give up ownership.
                        ehci_disown(sc, usize::from(index), true);
                    } else {
                        // Start reset sequence.
                        v &= !(EHCI_PS_PE | EHCI_PS_PR);
                        sc.eowrite4(port, v | EHCI_PS_PR);
                        // Wait for reset to complete.
                        ehci_delay_ms(sc, USB_PORT_ROOT_RESET_DELAY);
                        if ehci_dying(sc) {
                            return Err(USBD_IOERROR);
                        }
                        // Terminate reset sequence.
                        let v = sc.eoread4(port);
                        sc.eowrite4(port, v & !EHCI_PS_PR);
                        // Wait for HC to complete reset.
                        ehci_delay_ms(sc, EHCI_PORT_RESET_COMPLETE);
                        if ehci_dying(sc) {
                            return Err(USBD_IOERROR);
                        }
                        let v = sc.eoread4(port);
                        if v & EHCI_PS_PR != 0 {
                            printf(format_args!("{}: port reset timeout\n", sc.xname()));
                            return Err(USBD_IOERROR);
                        }
                        if v & EHCI_PS_PE == 0 {
                            // Not a high speed device, give up ownership.
                            ehci_disown(sc, usize::from(index), false);
                        } else {
                            rs.isreset = true;
                        }
                    }
                }
                UHF_PORT_POWER => sc.eowrite4(port, v | EHCI_PS_PP),
                UHF_PORT_TEST => {}
                UHF_PORT_INDICATOR => sc.eowrite4(port, v | EHCI_PS_PIC),
                _ => return Err(USBD_IOERROR),
            }
        }
        k if k == rq(UR_CLEAR_TT_BUFFER, UT_WRITE_CLASS_OTHER)
            || k == rq(UR_RESET_TT, UT_WRITE_CLASS_OTHER)
            || k == rq(UR_GET_TT_STATE, UT_READ_CLASS_OTHER)
            || k == rq(UR_STOP_TT, UT_WRITE_CLASS_OTHER) => {}
        _ => return Err(USBD_IOERROR),
    }
    Ok(totlen)
}

/// `ehci_root_ctrl_start(xfer)`: the request answered from the port registers and the
/// tables, the reply copied into the transfer's buffer (at most `wLength` and the buffer),
/// the transfer completed at once.
fn ehci_root_ctrl_start(sc: &Ehci, xfer: &XferRef) -> UsbdStatus {
    if ehci_dying(sc) {
        return USBD_IOERROR;
    }

    kassert!(xfer.rqflags.get() & URQ_REQUEST != 0);

    let req = xfer.request();
    let len = usize::from(ugetw(req.wLength));
    let key = (
        req.bRequest,
        req.bmRequestType,
        ugetw(req.wValue),
        ugetw(req.wIndex),
    );

    let mut buf = [0u8; 256];
    let mut rs = {
        let st = sc.st.lock();
        RootSt {
            conf: st.conf,
            isreset: st.isreset,
        }
    };
    let reply = ehci_root_ctrl_reply(sc, &mut rs, key, len, &mut buf);
    {
        let mut st = sc.st.lock();
        st.conf = rs.conf;
        st.isreset = rs.isreset;
    }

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
    // ret:
    xfer.status.set(err);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
    err
}

/// `ehci_disown(sc, index, lowspeed)`: a root port given to the companion controller.
pub fn ehci_disown(sc: &Ehci, index: usize, _lowspeed: bool) {
    let port = ehci_portsc(index);
    let v = sc.eoread4(port) & !EHCI_PS_CLEAR;
    sc.eowrite4(port, v | EHCI_PS_PO);
}

/// `ehci_root_intr_start(xfer)`: the transfer kept for the next port change.
fn ehci_root_intr_start(sc: &Ehci, xfer: &XferRef) -> UsbdStatus {
    if ehci_dying(sc) {
        return USBD_IOERROR;
    }
    sc.st.lock().intrxfer = Some(xfer.clone());
    USBD_IN_PROGRESS
}

/// `ehci_root_intr_abort(xfer)`: the kept transfer forgotten and cancelled.
fn ehci_root_intr_abort(sc: &Ehci, xfer: &XferRef) {
    let old = sc.st.lock().intrxfer.take();
    drop(old);
    xfer.status.set(USBD_CANCELLED);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
}

/// One qTD of a chain: where its data starts, how long it is, and whether another follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqtdStep {
    /// The bus address of its data.
    pub dataphys: u32,
    /// `curlen`: its length.
    pub curlen: u32,
    /// Whether another qTD follows (more data, or the short packet `forceshort` adds).
    pub more: bool,
}

/// `ehci_alloc_sqtd_chain`'s arithmetic without the descriptors: the qTDs a transfer of
/// `len` bytes at `dataphys` splits into, at most five pages each, a multiple of the
/// endpoint's packet size but the last, with a zero-length one added when the transfer must
/// end short. Walked once to count the qTDs to reserve and once to fill them.
#[derive(Clone, Copy, Debug)]
pub struct SqtdWalk {
    /// The next qTD's data.
    dataphys: u32,
    /// The bytes left.
    len: u32,
    /// `dataphyslastpage`.
    lastpage: u32,
    /// `UGETW(ed->wMaxPacketSize)`.
    mps: u32,
    /// `forceshort`.
    forceshort: bool,
    /// The last qTD was given.
    done: bool,
}

impl SqtdWalk {
    /// The walk of a transfer of `len` bytes at `dataphys` on an endpoint of packet size
    /// `mps`; `force` is `USBD_FORCE_SHORT_XFER`.
    pub fn new(dataphys: u32, len: u32, mps: u32, force: bool) -> Self {
        SqtdWalk {
            dataphys,
            len,
            lastpage: ehci_page(dataphys.wrapping_add(len).wrapping_sub(1)),
            mps,
            forceshort: (force || len == 0) && umod(len, mps) == 0,
            done: false,
        }
    }

    /// The next qTD, none after the last; `USBD_NOMEM` when a qTD would carry nothing while
    /// bytes are left (a packet size of 0 or above a qTD's span: the C allocates qTDs until
    /// the memory runs out).
    pub fn step(&mut self) -> Result<Option<SqtdStep>, UsbdStatus> {
        if self.done {
            return Ok(None);
        }
        let page = EHCI_PAGE_SIZE;
        let nbuf = EHCI_QTD_NBUFFERS as u32;
        let dataphyspage = ehci_page(self.dataphys);
        // The EHCI hardware can handle at most 5 pages.
        let curlen = if self.lastpage.wrapping_sub(dataphyspage) < nbuf * page {
            // we can handle it in this QTD
            self.len
        } else {
            // must use multiple TDs, fill as much as possible.
            let c = (nbuf * page - ehci_page_offset(self.dataphys)).min(self.len);
            // the length must be a multiple of the max size
            c - umod(c, self.mps)
        };
        if curlen == 0 && self.len != 0 {
            return Err(USBD_NOMEM);
        }

        self.len -= curlen;

        // Another transfer if there's more data left, or if force last short transfer flag
        // is set and we're allocating a multiple of the max packet size.
        let more = self.len != 0 || self.forceshort;
        if self.len == 0 {
            if self.forceshort {
                self.forceshort = false;
            } else {
                self.done = true;
            }
        }
        let at = self.dataphys;
        self.dataphys = self.dataphys.wrapping_add(curlen);
        Ok(Some(SqtdStep {
            dataphys: at,
            curlen,
            more,
        }))
    }

    /// The number of qTDs of the walk.
    pub fn count(mut self) -> Result<usize, UsbdStatus> {
        let mut n = 0;
        while self.step()?.is_some() {
            n += 1;
        }
        Ok(n)
    }
}

/// `ehci_alloc_sqtd_chain(sc, alen, xfer, ..)`: the data qTDs of a walk, from the free list
/// (counted and reserved by the caller), linked and synced, the last with `IOC`; its first
/// and last.
fn ehci_alloc_sqtd_chain(
    st: &mut EhciState,
    mut walk: SqtdWalk,
    isread: bool,
    iscontrol: bool,
) -> (QtdId, QtdId) {
    let page = EHCI_PAGE_SIZE;
    let w = size_of::<u32>();
    let mps = walk.mps;
    let mut qtdstatus = EHCI_QTD_ACTIVE
        | ehci_qtd_set_pid(if isread {
            EHCI_QTD_PID_IN
        } else {
            EHCI_QTD_PID_OUT
        })
        | ehci_qtd_set_cerr(3); // IOC and BYTES set below
    // The control transfer data stage always starts with a toggle of 1. For other transfers
    // we let the hardware track the toggle state.
    if iscontrol {
        qtdstatus |= ehci_qtd_set_toggle(1);
    }

    let start = ehci_alloc_sqtd(st);
    let mut cur = start;
    // Counted by the caller: the walk gives the same qTDs again.
    while let Ok(Some(s)) = walk.step() {
        let next = s.more.then(|| ehci_alloc_sqtd(st));
        let nextphys = next.map_or(EHCI_LINK_TERMINATE, |n| st.qtd(n).physaddr);
        let q = st.qtd_mut(cur);
        // `curlen + EHCI_PAGE_OFFSET(dataphys)` is at most five pages, so `i` stays below
        // EHCI_QTD_NBUFFERS (the C checks it under DIAGNOSTIC).
        let span = s.curlen + ehci_page_offset(s.dataphys);
        let mut i = 0;
        while i < EHCI_QTD_NBUFFERS && (i as u32) * page < span {
            let mut a = s.dataphys.wrapping_add(i as u32 * page);
            if i != 0 {
                // use offset only in first buffer
                a = ehci_page(a);
            }
            q.set_word(QTD_BUFFER + i * w, a);
            q.set_word(QTD_BUFFER_HI + i * w, 0);
            i += 1;
        }
        q.nextqtd = next;
        q.set_word(QTD_NEXT, nextphys);
        q.set_word(QTD_ALTNEXT, nextphys);
        q.set_word(QTD_STATUS, qtdstatus | ehci_qtd_set_bytes(s.curlen));
        q.len = s.curlen as u16;
        // adjust the toggle based on the number of packets in this qtd
        if iscontrol
            && (udiv(s.curlen.wrapping_add(mps).wrapping_sub(1), mps) & 1 != 0 || s.curlen == 0)
        {
            qtdstatus ^= EHCI_QTD_TOGGLE_MASK;
        }
        let Some(n) = next else {
            break;
        };
        q.sync(0, size_of::<EhciQtd>(), pre());
        cur = n;
    }
    let q = st.qtd_mut(cur);
    let status = q.word(QTD_STATUS);
    q.set_word(QTD_STATUS, status | EHCI_QTD_IOC);
    q.sync(0, size_of::<EhciQtd>(), pre());

    (start, cur)
}

/// `ehci_free_sqtd_chain(sc, ex)`: a transfer's qTDs given back and unhooked from its pipe's
/// QH.
fn ehci_free_sqtd_chain(st: &mut EhciState, ex: ExId) {
    let Some(r) = st.exs.get_mut(ex.0) else {
        return;
    };
    let (td, pid) = (core::mem::replace(&mut r.td, Td::None), r.pipe);
    if let Td::Qtd(start, _) = td {
        let mut cur = Some(start);
        while let Some(id) = cur {
            cur = st.qtd(id).nextqtd;
            ehci_free_sqtd(st, id);
        }
    }
    if let Some(q) = st.pipes.get(pid.0).and_then(|p| p.sqh) {
        st.qh_mut(q).sqtd = None;
    }
}

/// A transfer's record made and put on its pipe's list (`ehci_xfer` is the transfer's own
/// pool item in the C).
fn ehci_ex_add(st: &mut EhciState, pid: PipeId, xfer: &XferRef) -> Result<ExId, UsbdStatus> {
    let ps = st.pipes.get_mut(pid.0).ok_or(USBD_INVAL)?;
    ps.xfers.try_reserve(1).map_err(|_| USBD_NOMEM)?;
    let id = st
        .exs
        .insert(EhciXfer {
            xfer: xfer.clone(),
            pipe: pid,
            td: Td::None,
            flags: 0,
            linked: false,
            iprev: None,
            inext: None,
            iseq: 0,
        })
        .map_err(|_| USBD_NOMEM)?;
    if let Some(ps) = st.pipes.get_mut(pid.0) {
        ps.xfers.push(ExId(id));
    }
    Ok(ExId(id))
}

/// A transfer's record taken off `sc_intrhead` and its pipe's list and returned, to be
/// dropped with the lock let go (it holds a handle of the transfer).
fn ehci_ex_remove(st: &mut EhciState, ex: ExId) -> Option<EhciXfer> {
    st.intr_remove(ex);
    let r = st.exs.remove(ex.0)?;
    if let Some(ps) = st.pipes.get_mut(r.pipe.0)
        && let Some(i) = ps.xfers.iter().position(|e| *e == ex)
    {
        ps.xfers.remove(i);
    }
    Some(r)
}

/// `ehci_abort_xfer`'s step 2: the overlay and every qTD of the transfer halted, so the QH
/// does not go active again.
fn ehci_halt_qtds(st: &mut EhciState, sqh: Option<QhId>, td: Td) {
    let w = size_of::<u32>();
    if let Some(q) = sqh {
        let q = st.qh_mut(q);
        q.sync(QH_QTD_STATUS, w, post());
        q.set_word(QH_QTD_STATUS, EHCI_QTD_HALTED);
        q.sync(QH_QTD_STATUS, w, pre());
    }
    if let Td::Qtd(start, _) = td {
        let mut cur = Some(start);
        while let Some(id) = cur {
            let q = st.qtd_mut(id);
            q.sync(QTD_STATUS, w, post());
            q.set_word(QTD_STATUS, EHCI_QTD_HALTED);
            q.sync(QTD_STATUS, w, pre());
            cur = q.nextqtd;
        }
    }
}

/// The isochronous descriptors of a transfer made inactive (`ehci_abort_isoc_xfer`).
fn ehci_itds_deactivate(st: &mut EhciState, td: Td, high: bool) {
    let Td::Itd(start, _) = td else {
        return;
    };
    let mut cur = Some(start);
    while let Some(id) = cur {
        let t = st.itd_mut(id);
        if high {
            t.sync(ITD_CTL, ITD_CTL_SIZE, post());
            for i in 0..8 {
                let c = t.word(ITD_CTL + 4 * i);
                t.set_word(ITD_CTL + 4 * i, c & !EHCI_ITD_ACTIVE);
            }
            t.sync(ITD_CTL, ITD_CTL_SIZE, pre());
        } else {
            let w = size_of::<u32>();
            t.sync(SITD_TRANS, w, post());
            let tr = t.word(SITD_TRANS);
            t.set_word(SITD_TRANS, tr & !EHCI_SITD_ACTIVE);
            t.sync(SITD_TRANS, w, pre());
        }
        cur = t.xfer_next;
    }
}

/// The transfer completed by the abort as it stands, with its record (if any) off the
/// interrupt list: `ehci_abort_xfer`'s path for a dying bus or a transfer never started.
fn ehci_abort_now(sc: &Ehci, pid: PipeId, xfer: &XferRef, status: UsbdStatus) {
    if xfer.status.get() != USBD_NOT_STARTED {
        let mut st = sc.st.lock();
        if let Some(ex) = st.ex_of(pid, xfer) {
            st.intr_remove(ex);
        }
    }
    xfer.status.set(status); // make software ignore it
    xfer.timeout_handle.del();
    usb_rem_task(&xfer.abort_task);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
}

/// `ehci_abort_xfer(xfer, status)`: abort a device request.
///
/// It guarantees that the request will be removed from the hardware scheduling and that
/// the callback for it will be called with `status`. It's impossible to guarantee that the
/// requested transfer will not have happened since the hardware runs concurrently. If the
/// transaction has already happened we rely on the ordinary interrupt processing to
/// process it.
///
/// A second abort of the same transfer while the first one sleeps waits for it to finish
/// (`EHCI_XFER_ABORTWAIT`), except from a timeout.
fn ehci_abort_xfer(sc: &Ehci, pm: &EhciPipe, xfer: &XferRef, status: UsbdStatus) {
    let Some(pid) = pm.id else {
        return;
    };
    let bus = xfer.device().bus();
    if bus.dying.get() != 0 || xfer.status.get() == USBD_NOT_STARTED {
        ehci_abort_now(sc, pid, xfer, status);
        return;
    }

    if bus.intr_context.get() != 0 {
        kpanic(format_args!("ehci_abort_xfer: not in process context"));
    }

    let abortchan = core::ptr::from_ref(&xfer.status);
    let mut st = sc.st.lock();
    let Some(ex) = st.ex_of(pid, xfer) else {
        // Not in flight on the controller.
        drop(st);
        ehci_abort_now(sc, pid, xfer, status);
        return;
    };

    // If an abort is already in progress then just wait for it to complete and return.
    if let Some(r) = st.exs.get_mut(ex.0)
        && r.flags & EHCI_XFER_ABORTING != 0
    {
        // No need to wait if we're aborting from a timeout.
        if status == USBD_TIMEOUT {
            return;
        }
        // Override the status which might be USBD_TIMEOUT.
        xfer.status.set(status);
        r.flags |= EHCI_XFER_ABORTWAIT;
        while st
            .exs
            .get(ex.0)
            .is_some_and(|r| XferRef::ptr_eq(&r.xfer, xfer) && r.flags & EHCI_XFER_ABORTING != 0)
        {
            let _ = st.sleep_nsec(abortchan, PZERO, "ehciaw", INFSLP);
        }
        return;
    }

    // Step 1: Make interrupt routine and timeouts ignore xfer.
    let td = match st.exs.get_mut(ex.0) {
        Some(r) => {
            r.flags |= EHCI_XFER_ABORTING;
            r.td
        }
        None => Td::None,
    };
    xfer.status.set(status); // make software ignore it
    st.intr_remove(ex);

    // Step 2: Deactivate all of the qTDs that we will be removing, otherwise the queue head
    // may go active again.
    let sqh = st.pipes.get(pid.0).and_then(|p| p.sqh);
    ehci_halt_qtds(&mut st, sqh, td);
    drop(st);
    xfer.timeout_handle.del();
    usb_rem_task(&xfer.abort_task);
    ehci_sync_hc(sc);

    // Step 3: Make sure the soft interrupt routine has run. This should remove any completed
    // items off the queue. The hardware has no reference to completed items (TDs). It's
    // safe to remove them at any time.
    ehci_softwake(sc, bus);

    // Do the wakeup first to avoid touching the xfer after the callback.
    let wake = {
        let mut st = sc.st.lock();
        match st.exs.get_mut(ex.0) {
            Some(r) if XferRef::ptr_eq(&r.xfer, xfer) => {
                let w = r.flags & EHCI_XFER_ABORTWAIT != 0;
                r.flags &= !(EHCI_XFER_ABORTING | EHCI_XFER_ABORTWAIT);
                w
            }
            _ => false,
        }
    };
    if wake {
        wakeup(abortchan);
    }
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
}

/// `sc_softwake` set, the soft interrupt scheduled, and a sleep until it has run (it clears
/// the flag under the state's lock and wakes the channel): the aborts' step 3. With the bus
/// polling the soft interrupt runs within `usb_schedsoftintr` and nothing sleeps (row 158).
fn ehci_softwake(sc: &Ehci, bus: &UsbdBus) {
    sc.st.lock().softwake = true;
    usb_schedsoftintr(bus);
    let mut st = sc.st.lock();
    while st.softwake {
        let _ = st.sleep_nsec(sc.softwake_wchan(), PZERO, "ehciab", INFSLP);
    }
}

/// `ehci_abort_isoc_xfer(xfer, status)`: an isochronous transfer's descriptors made inactive
/// and the transfer completed with `status`. Called at `splusb()`.
fn ehci_abort_isoc_xfer(sc: &Ehci, pm: &EhciPipe, xfer: &XferRef, status: UsbdStatus) {
    let Some(pid) = pm.id else {
        return;
    };
    let bus = xfer.device().bus();
    if bus.dying.get() != 0 || xfer.status.get() == USBD_NOT_STARTED {
        ehci_abort_now(sc, pid, xfer, status);
        return;
    }

    // Transfer is already done.
    if xfer.status.get() != USBD_IN_PROGRESS {
        return;
    }

    let mut st = sc.st.lock();
    let Some(ex) = st.ex_of(pid, xfer) else {
        drop(st);
        ehci_abort_now(sc, pid, xfer, status);
        return;
    };
    xfer.status.set(status);
    st.intr_remove(ex);
    let td = st.exs.get(ex.0).map_or(Td::None, |r| r.td);
    ehci_itds_deactivate(&mut st, td, xfer.device().speed.get() == USB_SPEED_HIGH);
    drop(st);
    xfer.timeout_handle.del();
    usb_rem_task(&xfer.abort_task);

    ehci_softwake(sc, bus);

    usb_transfer_complete(xfer);
}

/// `ehci_timeout(addr)`: a transfer's timeout, from the softclock; its abort runs as an
/// abort task (directly when the bus is dying).
fn ehci_timeout(arg: &AnyArc) {
    let Some(xfer) = arg.downcast_ref::<UsbdXfer>() else {
        return;
    };
    if xfer.device().bus().dying.get() != 0 {
        ehci_timeout_task(Some(arg));
        return;
    }
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    usb_init_task(
        &xfer.abort_task,
        ehci_timeout_task,
        Some(arg.clone()),
        USB_TASK_TYPE_ABORT,
    );
    usb_add_task(xfer.device(), project(xr.as_pin(), |x| &x.abort_task));
}

/// `ehci_timeout_task(addr)`: the transfer aborted with `USBD_TIMEOUT`.
fn ehci_timeout_task(arg: Option<&AnyArc>) {
    let Some(xfer) = arg.and_then(|a| a.downcast_ref::<UsbdXfer>()) else {
        return;
    };
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    let Some(p) = xr.pipe() else {
        return;
    };
    let Some(pm) = ehci_pipe_of(&p) else {
        return;
    };
    let s = splusb();
    ehci_abort_xfer(pm.sc, pm, &xr, USBD_TIMEOUT);
    drop(s);
}

/// `ehci_intrlist_timeout(arg)`: some EHCI chips from VIA / ATI seem to trigger interrupts
/// before writing back the qTD status, or miss signalling occasionally under heavy load. If
/// the host machine is too fast, we can miss transaction completion - when we scan the
/// active list the transaction still seems to be active. This generally exhibits itself as
/// a umass stall that never recovers.
///
/// We work around this behaviour by setting up this callback after any softintr that
/// completes with transactions still pending, giving us another chance to check for
/// completion after the writeback has taken place. Its argument is the bus.
fn ehci_intrlist_timeout(arg: &AnyArc) {
    let Some(bus) = arg.downcast_ref::<UsbdBus>() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }

    let s = splusb();
    usb_schedsoftintr(bus);
    drop(s);
}

/// The transfer's timeout armed (`timeout_del`, `timeout_set`, `timeout_add_msec`), as the
/// start functions do under the state's lock.
fn ehci_arm_timeout(xfer: &XferRef) {
    xfer.timeout_handle.del();
    xfer.timeout_handle
        .set_shared(ehci_timeout, PoolArc::erase(xfer.clone()), KCLOCK_NONE, 0);
    project(xfer.as_pin(), |x| &x.timeout_handle).add_msec(u64::from(xfer.timeout.get()));
}

/// A start's failure: the transfer completed with `err` at `splusb()` (the C's `bad1`).
fn ehci_start_fail(xfer: &XferRef, err: UsbdStatus) -> UsbdStatus {
    xfer.status.set(err);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
    err
}

/// The bus address of the transfer's buffer (`DMAADDR(&xfer->dmabuf, 0)`), 0 without one.
fn ehci_dataphys(xfer: &XferRef) -> u32 {
    xfer.owned
        .lock()
        .dmabuf
        .as_ref()
        .map_or(0, |d| d.dmaaddr(0) as u32)
}

/// The transfer's buffer synced for the controller (`usb_syncmem(.., PREREAD or
/// PREWRITE)`), `len` bytes.
fn ehci_sync_pre(xfer: &XferRef, len: usize, isread: bool) {
    let ops = if isread {
        DmaSync::PREREAD
    } else {
        DmaSync::PREWRITE
    };
    if let Some(d) = xfer.owned.lock().dmabuf.as_ref() {
        usb_syncmem(d, 0, len, ops);
    }
}

/// The transfer's chain hung on its pipe's QH, its timeout armed and its record put on
/// `sc_intrhead`: the common tail of the start functions, under the lock.
fn ehci_queue(sc: &Ehci, st: &mut EhciState, ex: ExId, xfer: &XferRef, first: QtdId) {
    if let Some(q) = st
        .exs
        .get(ex.0)
        .and_then(|r| st.pipes.get(r.pipe.0))
        .and_then(|p| p.sqh)
    {
        ehci_set_qh_qtd(st, q, first);
    }
    if xfer.timeout.get() != 0 && sc.bus().is_some_and(|b| b.use_polling.get() == 0) {
        ehci_arm_timeout(xfer);
    }
    st.intr_insert(ex);
    xfer.status.set(USBD_IN_PROGRESS);
}

/// `ehci_device_ctrl_start(xfer)`: a control transfer as a SETUP qTD, the data qTDs and a
/// STATUS qTD hung on the pipe's QH, all reserved in one hold of the lock.
fn ehci_device_ctrl_start(sc: &Ehci, pid: PipeId, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    kassert!(xfer.rqflags.get() & URQ_REQUEST != 0);

    if ehci_dying(sc) {
        return USBD_IOERROR;
    }

    let req = xfer.request();
    let len = u32::from(ugetw(req.wLength));
    let isread = usbd_xfer_isread(xfer);
    let mps = u32::from(ugetw(p.endpoint().edesc().wMaxPacketSize));
    let walk = SqtdWalk::new(
        ehci_dataphys(xfer),
        len,
        mps,
        xfer.flags.get() & USBD_FORCE_SHORT_XFER != 0,
    );
    let ndata = if len != 0 {
        match walk.count() {
            Ok(n) => n,
            Err(e) => return ehci_start_fail(xfer, e),
        }
    } else {
        0
    };
    if len != 0 {
        ehci_sync_pre(xfer, len as usize, isread);
    }

    let mut st = match ehci_reserve(sc, 0, ndata + 2) {
        Ok(st) => st,
        Err(e) => return ehci_start_fail(xfer, e),
    };
    let ex = match ehci_ex_add(&mut st, pid, xfer) {
        Ok(ex) => ex,
        Err(e) => {
            drop(st);
            return ehci_start_fail(xfer, e);
        }
    };
    let all = size_of::<EhciQtd>();

    let setup = ehci_alloc_sqtd(&mut st);
    let stat = ehci_alloc_sqtd(&mut st);
    let statphys = st.qtd(stat).physaddr;

    // Set up data transaction
    let next = if len != 0 {
        let (next, end) = ehci_alloc_sqtd_chain(&mut st, walk, isread, true);
        let e = st.qtd_mut(end);
        let status = e.word(QTD_STATUS);
        e.set_word(QTD_STATUS, status & !EHCI_QTD_IOC);
        e.nextqtd = Some(stat);
        e.set_word(QTD_NEXT, statphys);
        e.set_word(QTD_ALTNEXT, statphys);
        e.sync(0, all, pre());
        next
    } else {
        stat
    };
    let nextphys = st.qtd(next).physaddr;

    let reqlen = size_of::<UsbDeviceRequest>();
    let mut rb = [0u8; size_of::<UsbDeviceRequest>()];
    pod::put(&mut rb, 0, &req);
    let reqphys = match st.pipes.get_mut(pid.0).and_then(|ps| ps.reqdma.as_mut()) {
        Some(d) => {
            d.copy_in(0, &rb);
            usb_syncmem(d, 0, reqlen, DmaSync::PREWRITE);
            d.dmaaddr(0) as u32
        }
        None => 0,
    };

    let q = st.qtd_mut(setup);
    // Clear toggle
    q.set_word(
        QTD_STATUS,
        EHCI_QTD_ACTIVE
            | ehci_qtd_set_pid(EHCI_QTD_PID_SETUP)
            | ehci_qtd_set_cerr(3)
            | ehci_qtd_set_toggle(0)
            | ehci_qtd_set_bytes(reqlen as u32),
    );
    q.set_word(QTD_BUFFER, reqphys);
    q.set_word(QTD_BUFFER_HI, 0);
    q.nextqtd = Some(next);
    q.set_word(QTD_NEXT, nextphys);
    q.set_word(QTD_ALTNEXT, nextphys);
    q.len = reqlen as u16;
    q.sync(0, all, pre());

    let q = st.qtd_mut(stat);
    q.set_word(
        QTD_STATUS,
        EHCI_QTD_ACTIVE
            | ehci_qtd_set_pid(if isread {
                EHCI_QTD_PID_OUT
            } else {
                EHCI_QTD_PID_IN
            })
            | ehci_qtd_set_cerr(3)
            | ehci_qtd_set_toggle(1)
            | EHCI_QTD_IOC,
    );
    q.set_word(QTD_BUFFER, 0); // XXX not needed?
    q.set_word(QTD_BUFFER_HI, 0); // XXX not needed?
    q.nextqtd = None;
    q.set_word(QTD_NEXT, EHCI_LINK_TERMINATE);
    q.set_word(QTD_ALTNEXT, EHCI_LINK_TERMINATE);
    q.len = 0;
    q.sync(0, all, pre());

    if let Some(r) = st.exs.get_mut(ex.0) {
        r.td = Td::Qtd(setup, stat);
    }

    // Insert qTD in QH list.
    ehci_queue(sc, &mut st, ex, xfer, setup);

    USBD_IN_PROGRESS
}

/// A bulk or interrupt transfer's qTDs built and hung on its pipe's QH (its record made
/// unless it has one, an interrupt pipe's repeat): the common part of
/// `ehci_device_bulk_start`, `ehci_device_intr_start` and `ehci_device_intr_done`.
fn ehci_device_data_queue(
    sc: &Ehci,
    pid: PipeId,
    p: &PipeRef,
    xfer: &XferRef,
) -> Result<(), UsbdStatus> {
    let len = xfer.length.get();
    let isread = usbd_xfer_isread(xfer);
    let mps = u32::from(ugetw(p.endpoint().edesc().wMaxPacketSize));
    let walk = SqtdWalk::new(
        ehci_dataphys(xfer),
        len,
        mps,
        xfer.flags.get() & USBD_FORCE_SHORT_XFER != 0,
    );
    let n = walk.count()?;
    ehci_sync_pre(xfer, len as usize, isread);

    let mut st = ehci_reserve(sc, 0, n)?;
    let ex = match st.ex_of(pid, xfer) {
        Some(ex) => ex,
        None => ehci_ex_add(&mut st, pid, xfer)?,
    };
    let (data, dataend) = ehci_alloc_sqtd_chain(&mut st, walk, isread, false);

    // Set up interrupt info.
    if let Some(r) = st.exs.get_mut(ex.0) {
        r.td = Td::Qtd(data, dataend);
    }
    ehci_queue(sc, &mut st, ex, xfer, data);
    Ok(())
}

/// `ehci_device_bulk_start(xfer)` and `ehci_device_intr_start(xfer)`.
fn ehci_device_data_start(sc: &Ehci, pid: PipeId, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    kassert!(xfer.rqflags.get() & URQ_REQUEST == 0);

    if ehci_dying(sc) {
        return USBD_IOERROR;
    }

    match ehci_device_data_queue(sc, pid, p, xfer) {
        Ok(()) => USBD_IN_PROGRESS,
        Err(e) => ehci_start_fail(xfer, e),
    }
}

/// `ehci_device_ctrl_done`, `ehci_device_bulk_done` and `ehci_device_intr_done`: the chain
/// freed and the record dropped; a repeating interrupt transfer started again at once.
///
/// A completion the controller did not make (the core's, of a polled transfer that timed
/// out) finds the record still on `sc_intrhead`: it is taken off, its qTDs and the QH's
/// overlay halted and the controller made to let go of them (the abort's doorbell, polled:
/// the caller may not sleep) before they are freed (row 155, U120). When the controller is
/// not seen to let go, the halted chain is left allocated rather than freed under it.
fn ehci_device_done(sc: &Ehci, pm: &EhciPipe, pid: PipeId, p: &PipeRef, xfer: &XferRef) {
    let mut st = sc.st.lock();
    let Some(ex) = st.ex_of(pid, xfer) else {
        return;
    };
    let mut held = false;
    if let Some(r) = st.exs.get(ex.0)
        && r.linked
    {
        let td = r.td;
        st.intr_remove(ex);
        let sqh = st.pipes.get(pid.0).and_then(|p| p.sqh);
        ehci_halt_qtds(&mut st, sqh, td);
        // The lock goes while the doorbell is polled. The record is off the list but still
        // on its pipe's, where `ehci_abort_xfer` finds it (`ex_of`): once the lock is back,
        // it is used only if it is still this transfer's, as the abort checks after its own
        // wait.
        drop(st);
        held = !ehci_sync_hc_polled(sc);
        st = sc.st.lock();
        if !st
            .exs
            .get(ex.0)
            .is_some_and(|r| XferRef::ptr_eq(&r.xfer, xfer))
        {
            return;
        }
    }
    if held {
        // The controller may still write the overlay back through these qTDs: they are
        // never freed (a leak, against a descriptor reused while the controller holds it).
        #[cfg(feature = "diagnostic")]
        printf(format_args!(
            "{}: polled abort: controller did not let go\n",
            sc.xname()
        ));
        if let Some(r) = st.exs.get_mut(ex.0) {
            r.td = Td::None;
        }
        if let Some(q) = st.pipes.get(pid.0).and_then(|p| p.sqh) {
            st.qh_mut(q).sqtd = None;
        }
    } else {
        ehci_free_sqtd_chain(&mut st, ex);
    }

    if pm.kind == PipeKind::Intr && p.repeat() {
        drop(st);
        if let Err(e) = ehci_device_data_queue(sc, pid, p, xfer) {
            xfer.status.set(e);
            let gone = {
                let mut st = sc.st.lock();
                st.ex_of(pid, xfer)
                    .and_then(|ex| ehci_ex_remove(&mut st, ex))
            };
            drop(gone);
        }
        return;
    }
    let gone = ehci_ex_remove(&mut st, ex);
    drop(st);
    drop(gone);
}

/// `ehci_device_setintr(sc, sqh, ival)`: an interrupt pipe's QH hung in the interrupt tree at
/// the level of its poll interval.
fn ehci_device_setintr(st: &mut EhciState, id: QhId, ival: i32) {
    // Find a poll rate that is large enough.
    let mut lev = EHCI_IPOLLRATES - 1;
    while lev > 0 {
        if ehci_ilev_ival(lev) <= ival {
            break;
        }
        lev -= 1;
    }

    // Pick an interrupt slot at the right level.
    // XXX could do better than picking at random
    let islot = ehci_iqhidx(lev, arc4random());

    st.qh_mut(id).islot = islot as i32;
    let Some(&head) = st.islots.get(islot) else {
        kpanic(format_args!(
            "ehci_device_setintr: no interrupt slot {islot}"
        ));
    };
    ehci_add_qh(st, id, head);
}

/// `ehci_device_isoc_start(xfer)`: the transfer's iTDs (high speed) or siTDs (full speed)
/// built and linked into the frame list from a few frames ahead of the controller (or after
/// the pipe's previous transfer).
fn ehci_device_isoc_start(sc: &Ehci, pid: PipeId, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    let ed = p.endpoint().edesc();
    let ival = u32::from(ed.bInterval);

    kassert!(xfer.rqflags.get() & URQ_REQUEST == 0);
    kassert!(ival > 0 && ival <= 16);

    // To allow continuous transfers, above we start all transfers immediately. However,
    // we're still going to get usbd_start_next call this when another xfer completes. So,
    // check if this is already in progress or not
    if sc.st.lock().ex_of(pid, xfer).is_some() {
        return USBD_IN_PROGRESS;
    }

    let Some(bus) = sc.bus() else {
        return USBD_IOERROR;
    };
    if bus.dying.get() != 0 {
        return USBD_IOERROR;
    }

    // Why would you do that anyway?
    if bus.use_polling.get() != 0 {
        return USBD_INVAL;
    }

    // To avoid complication, don't allow a request right now that'll span the entire frame
    // table. To within 4 frames, to allow some leeway on either side of where the hc
    // currently is.
    let flsize = sc.st.lock().flsize;
    let nfr = xfer.nframes.get();
    if (1i64 << (ival - 1)) * i64::from(nfr) >= (flsize as i64 - 4) * 8 {
        return USBD_INVAL;
    }

    let dev = xfer.device();
    let high = dev.speed.get() == USB_SPEED_HIGH;
    let isread = usbd_xfer_isread(xfer);

    // Step 1: Allocate and initialize itds.
    let (n, link, hub) = if high {
        // How many itds do we need? One per transfer if interval >= 8 microframes, fewer if
        // we use multiple microframes per frame.
        let ufrperframe = match ed.bInterval {
            1 => 8,
            2 => 4,
            3 => 2,
            _ => 1,
        };
        (nfr.div_ceil(ufrperframe), EHCI_LINK_ITD, (0, 0))
    } else {
        // A full speed device sits behind a high speed hub's transaction translator.
        let Some(hsport) = dev.myhsport.read().clone() else {
            return USBD_INVAL;
        };
        let Some(hshub) = hsport.parent.read().clone() else {
            return USBD_INVAL;
        };
        (
            nfr,
            EHCI_LINK_SITD,
            (u32::from(hsport.portno), u32::from(hshub.address.get())),
        )
    };
    if n == 0 {
        return USBD_INVAL;
    }

    ehci_sync_pre(xfer, xfer.length.get() as usize, isread);
    let Ok((mut st, frames)) = ehci_reserve_itds(sc, n as usize) else {
        return USBD_INVAL;
    };
    let Ok(ex) = ehci_ex_add(&mut st, pid, xfer) else {
        return USBD_INVAL;
    };
    let (start, end) = {
        let og = xfer.owned.lock();
        let c = IsocChain {
            frlengths: og.frlengths.as_deref().unwrap_or(&[]),
            dma: og.dmabuf.as_ref(),
            nframes: nfr,
            endpt: u32::from(ue_get_addr(ed.bEndpointAddress)),
            daddr: u32::from(dev.address.get()),
            isread,
        };
        if high {
            ehci_alloc_itd_chain(
                &mut st,
                frames,
                &c,
                n,
                ed.bInterval,
                ugetw(ed.wMaxPacketSize),
            )
        } else {
            ehci_alloc_sitd_chain(&mut st, frames, &c, hub)
        }
    };
    if let Some(r) = st.exs.get_mut(ex.0) {
        r.td = Td::Itd(start, end);
    }

    // Part 2: Transfer descriptors have now been set up, now they must be scheduled into
    // the period frame list. Erk. Not wanting to complicate matters, transfer is denied if
    // the transfer spans more than the period frame list.
    let (cur_xfers, next_frame) = st
        .pipes
        .get(pid.0)
        .map_or((0, 0), |ps| (ps.cur_xfers, ps.next_frame));
    // Start inserting frames
    let mut frindex = if cur_xfers > 0 {
        next_frame
    } else {
        // Erase microframe index
        ((sc.eoread4(EHCI_FRINDEX) >> 3) + 2) as usize
    };
    if frindex >= st.flsize {
        frindex &= st.flsize - 1;
    }

    // What's the frame interval?
    let mut fival = 1usize << (ival - 1);
    if fival / 8 == 0 {
        fival = 1;
    } else {
        fival /= 8;
    }

    let frindex = ehci_link_itd_chain(&mut st, start, link, frindex, fival);

    if let Some(ps) = st.pipes.get_mut(pid.0) {
        ps.cur_xfers += 1;
        ps.next_frame = frindex;
    }

    st.intr_insert(ex);
    xfer.status.set(USBD_IN_PROGRESS);
    xfer.set_done(false);

    USBD_IN_PROGRESS
}

/// The chain of iTDs or siTDs from `start` linked at the head of the frame list, one every
/// `fival` frames from `frindex`, wrapping at the end of the list (`ehci_device_isoc_start`'s
/// part 2); the frame after the last.
fn ehci_link_itd_chain(
    st: &mut EhciState,
    start: ItdId,
    link: u32,
    mut frindex: usize,
    fival: usize,
) -> usize {
    let flsize = st.flsize;
    // Abuse the fact that itd_next == sitd_next.
    let w = size_of::<u32>();
    let mut cur = Some(start);
    while let Some(id) = cur {
        let slot = frindex;
        let mut nx = st.flist(slot);
        if nx == 0 {
            nx = EHCI_LINK_TERMINATE;
        }
        let head = st.softitd(slot);
        let t = st.itd_mut(id);
        t.set_word(ITD_NEXT, nx);
        t.sync(ITD_NEXT, w, DmaSync::PREWRITE);
        t.next = head;
        t.prev = None;
        t.slot = slot;
        let (phys, xnext) = (t.physaddr, t.xfer_next);
        st.set_flist(slot, link | phys);
        if let Some(fl) = st.fl.as_ref() {
            usb_syncmem(fl, w * slot, w, DmaSync::PREWRITE);
        }
        st.set_softitd(slot, Some(id));
        if let Some(h) = head {
            st.itd_mut(h).prev = Some(id);
        }

        frindex += fival;
        if frindex >= flsize {
            frindex -= flsize;
        }
        cur = xnext;
    }
    frindex
}

/// What an isochronous chain is built from: the transfer's frame lengths and buffer, the
/// endpoint and the device.
struct IsocChain<'a> {
    /// `xfer->frlengths`.
    frlengths: &'a [u16],
    /// `xfer->dmabuf`.
    dma: Option<&'a UsbDma>,
    /// `xfer->nframes`.
    nframes: u32,
    /// The endpoint's number.
    endpt: u32,
    /// The device's address.
    daddr: u32,
    /// An IN transfer.
    isread: bool,
}

impl IsocChain<'_> {
    /// `xfer->frlengths[i]`.
    fn frlength(&self, i: u32) -> u32 {
        self.frlengths.get(i as usize).map_or(0, |&l| u32::from(l))
    }

    /// `DMAADDR(&xfer->dmabuf, o)`.
    fn dmaaddr(&self, o: usize) -> u64 {
        self.dma.map_or(0, |d| d.dmaaddr(o))
    }

    /// The buffer's length.
    fn buflen(&self) -> usize {
        self.dma.map_or(0, UsbDma::len)
    }
}

/// `ehci_alloc_itd_chain(sc, xfer)`: the `n` iTDs of a high speed isochronous transfer, one
/// per frame (or per several transactions when the interval is below 8 microframes), from
/// the reserved free list; its first and last.
fn ehci_alloc_itd_chain(
    st: &mut EhciState,
    frames: (usize, usize),
    c: &IsocChain<'_>,
    n: u32,
    binterval: u8,
    mps: u16,
) -> (ItdId, ItdId) {
    let w = size_of::<u32>();
    let uframes = match binterval {
        1 => 1,
        2 => 2,
        3 => 4,
        _ => 8,
    };
    let mut offs: u32 = 0;
    let mut trans_count: u32 = 0;
    let mut start = None;
    let mut prev: Option<ItdId> = None;

    for _ in 0..n {
        let froffs = offs;

        let id = ehci_alloc_itd(st, frames);
        match prev {
            Some(p) => st.itd_mut(p).xfer_next = Some(id),
            None => start = Some(id),
        }
        let t = st.itd_mut(id);

        // Step 1.5, initialize uframes
        let mut j = 0;
        while j < 8 {
            // Calculate which page in the list this starts in
            let addr = c.dmaaddr(froffs as usize) as u32;
            let addr = ehci_page_offset(addr).wrapping_add(offs.wrapping_sub(froffs));
            let addr = ehci_page(addr) / EHCI_PAGE_SIZE;

            // This gets the initial offset into the first page, looks how far further along
            // the current uframe offset is. Works out how many pages that is.
            let fl = c.frlength(trans_count);
            let mut ctl = EHCI_ITD_ACTIVE
                | ehci_itd_set_len(fl)
                | ehci_itd_set_pg(addr)
                | ehci_itd_set_offs(c.dmaaddr(offs as usize) as u32);

            offs = offs.wrapping_add(fl);
            trans_count += 1;

            let last = trans_count >= c.nframes;
            if last {
                // Set IOC
                ctl |= EHCI_ITD_IOC;
            }
            t.set_word(ITD_CTL + w * j, ctl);
            if last {
                break;
            }
            j += uframes;
        }

        // Step 1.75, set buffer pointers. To simplify matters, all pointers are filled out
        // for the next 7 hardware pages in the buffer, so no need to worry what pages to
        // cover and what to not.
        let mut bufr = [0u32; EHCI_ITD_NBUFFERS];
        for (j, b) in bufr.iter_mut().enumerate() {
            // Don't try to lookup a page that's past the end of buffer
            let page_offs = ehci_page(froffs.wrapping_add(EHCI_PAGE_SIZE * j as u32)) as usize;
            if page_offs >= c.buflen() {
                break;
            }
            let page = c.dmaaddr(page_offs) & !0xfff;
            *b = page as u32;
            t.set_word(ITD_BUFR_HI + w * j, (page >> 32) as u32);
        }

        // Other special values
        bufr[0] |= ehci_itd_set_endpt(c.endpt) | ehci_itd_set_daddr(c.daddr);
        bufr[1] |= if c.isread { ehci_itd_set_dir(1) } else { 0 }
            | ehci_itd_set_maxpkt(u32::from(ue_get_size(mps)));
        // FIXME: handle invalid trans
        bufr[2] |= ehci_itd_set_multi(u32::from(ue_get_trans(mps)) + 1);
        for (j, b) in bufr.iter().enumerate() {
            t.set_word(ITD_BUFR + w * j, *b);
        }
        t.sync(0, size_of::<EhciItd>(), DmaSync::PREWRITE);

        prev = Some(id);
    }

    match (start, prev) {
        (Some(s), Some(e)) => (s, e),
        _ => kpanic(format_args!("ehci_alloc_itd_chain: an empty chain")),
    }
}

/// `ehci_alloc_sitd_chain(sc, xfer)`: the siTDs of a full speed isochronous transfer behind
/// the transaction translator of hub `(port, address)`, one per frame, from the reserved free
/// list; its first and last.
fn ehci_alloc_sitd_chain(
    st: &mut EhciState,
    frames: (usize, usize),
    c: &IsocChain<'_>,
    hub: (u32, u32),
) -> (ItdId, ItdId) {
    let mut offs: usize = 0;
    let mut start = None;
    let mut prev: Option<ItdId> = None;

    let mut endp = ehci_sitd_set_endpt(c.endpt)
        | ehci_sitd_set_addr(c.daddr)
        | ehci_sitd_set_port(hub.0)
        | ehci_sitd_set_huba(hub.1);
    if c.isread {
        endp |= ehci_sitd_set_dir(1);
    }

    for i in 0..c.nframes {
        let fl = c.frlength(i);
        let addr = c.dmaaddr(offs) as u32;
        let mut page = ehci_page(addr.wrapping_add(fl).wrapping_sub(1));

        let id = ehci_alloc_itd(st, frames);
        match prev {
            Some(p) => st.itd_mut(p).xfer_next = Some(id),
            None => start = Some(id),
        }
        let t = st.itd_mut(id);

        t.set_word(SITD_ENDP, endp);
        t.set_word(SITD_BACK, EHCI_LINK_TERMINATE);
        t.set_word(
            SITD_TRANS,
            EHCI_SITD_ACTIVE
                | ehci_sitd_set_len(fl)
                | if i == c.nframes - 1 { EHCI_SITD_IOC } else { 0 },
        );

        let uf = 1u32.max(fl.div_ceil(188));

        // Since we do not yet budget and schedule micro-frames we assume there is no other
        // transfer using the same TT.
        let (smask, cmask) = if c.isread {
            (
                0x01,
                (1u32.wrapping_shl(uf + 2).wrapping_sub(1) << 2) & 0xff,
            )
        } else {
            // Is the payload is greater than 188 bytes?
            let tp = if uf == 1 {
                EHCI_SITD_TP_ALL
            } else {
                EHCI_SITD_TP_BEGIN
            };

            page |= ehci_sitd_set_tcount(uf) | ehci_sitd_set_tp(tp);
            (1u32.wrapping_shl(uf).wrapping_sub(1) & 0xff, 0x00)
        };

        t.set_word(
            SITD_SCHED,
            ehci_sitd_set_smask(smask) | ehci_sitd_set_cmask(cmask),
        );
        t.set_word(SITD_BUFR, addr);
        t.set_word(SITD_BUFR + size_of::<u32>(), page);
        t.sync(0, size_of::<EhciSitd>(), DmaSync::PREWRITE);

        offs += fl as usize;
        prev = Some(id);
    }

    match (start, prev) {
        (Some(s), Some(e)) => (s, e),
        _ => kpanic(format_args!("ehci_alloc_sitd_chain: an empty chain")),
    }
}

/// `ehci_device_isoc_done(xfer)`: the transfer's isochronous descriptors unlinked from the
/// frame list and freed, the pipe's count of transfers in flight lowered (only for one it
/// started, row 162). A completion the controller did not make finds the record still on
/// `sc_intrhead`: it is taken off and its descriptors made inactive first (U120).
fn ehci_device_isoc_done(sc: &Ehci, pid: PipeId, xfer: &XferRef) {
    let mut st = sc.st.lock();
    let Some(ex) = st.ex_of(pid, xfer) else {
        return;
    };
    let Some((td, linked)) = st.exs.get(ex.0).map(|r| (r.td, r.linked)) else {
        return;
    };
    if linked {
        st.intr_remove(ex);
        ehci_itds_deactivate(&mut st, td, xfer.device().speed.get() == USB_SPEED_HIGH);
    }
    if let Some(ps) = st.pipes.get_mut(pid.0) {
        ps.cur_xfers = ps.cur_xfers.saturating_sub(1);
    }
    if let Td::Itd(start, _) = td {
        ehci_rem_itd_chain(&mut st, start);
        ehci_free_itd_chain(&mut st, start);
    }
    let gone = ehci_ex_remove(&mut st, ex);
    drop(st);
    drop(gone);
}

/// `ehci_close_pipe(pipe)`'s QH half: the QH taken out of the schedule, the controller let go
/// of it, the toggle saved in the endpoint and the QH freed.
fn ehci_close_qh(sc: &Ehci, pipe: &PipeRef, pid: PipeId) {
    let id = {
        let mut st = sc.st.lock();
        let Some(id) = st.pipes.get_mut(pid.0).and_then(|p| p.sqh.take()) else {
            return;
        };
        ehci_rem_qh(&mut st, id);
        id
    };
    ehci_sync_hc(sc);
    let mut st = sc.st.lock();
    let q = st.qh(id);
    q.sync(QH_QTD_STATUS, size_of::<u32>(), post());
    pipe.endpoint()
        .savedtoggle
        .set(ehci_qtd_get_toggle(q.word(QH_QTD_STATUS)) as i32);
    ehci_free_sqh(&mut st, id);
}

/// `ehci_device_*_close(pipe)`: a device pipe's QH closed and its record dropped, a control
/// pipe's request buffer freed (the C keeps it, row 156).
fn ehci_close_pipe(sc: &Ehci, pm: &EhciPipe, p: &PipeRef) {
    let Some(pid) = pm.id else {
        return;
    };
    if pm.kind != PipeKind::Isoc {
        ehci_close_qh(sc, p, pid);
    }
    let gone = sc.st.lock().pipes.remove(pid.0);
    if let (Some(d), Some(bus)) = (gone.and_then(|ps| ps.reqdma), sc.bus()) {
        usb_freemem(bus, d);
    }
}

impl UsbBus for EhciBus {
    fn open_pipe(&self, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
        ehci_open(self.0, pipe)
    }

    fn dev_setaddr(&self, dev: &DeviceRef, addr: i32) -> i32 {
        ehci_setaddr(self.0, dev, addr)
    }

    fn soft_intr(&self) {
        ehci_softintr(self.0);
    }

    fn do_poll(&self) {
        ehci_poll(self.0);
    }

    fn allocx(&self) -> Option<XferRef> {
        usbd_xfer_pool_get(&EHCIXFER)
    }

    fn freex(&self, x: XferRef) {
        drop(x);
    }
}

impl UsbPipe for EhciPipe {
    fn transfer(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        let err = usb_insert_transfer(x);
        if self.kind == PipeKind::Isoc {
            // Every isochronous transfer starts at once (they are scheduled into future
            // frames), even while another is in progress.
            if err != USBD_NORMAL_COMPLETION && err != USBD_IN_PROGRESS {
                return err;
            }
            return self.start(p, x);
        }
        if err != USBD_NORMAL_COMPLETION {
            return err;
        }
        // Pipe isn't running, start first
        match usbd_pipe_first(p) {
            Some(first) => self.start(p, &first),
            None => kpanic(format_args!("ehci: a pipe's queue empty after an insert")),
        }
    }

    fn start(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        let pid = self.id;
        match (self.kind, pid) {
            (PipeKind::RootCtrl, _) => ehci_root_ctrl_start(self.sc, x),
            (PipeKind::RootIntr, _) => ehci_root_intr_start(self.sc, x),
            (PipeKind::Ctrl, Some(pid)) => ehci_device_ctrl_start(self.sc, pid, p, x),
            (PipeKind::Bulk | PipeKind::Intr, Some(pid)) => {
                ehci_device_data_start(self.sc, pid, p, x)
            }
            (PipeKind::Isoc, Some(pid)) => ehci_device_isoc_start(self.sc, pid, p, x),
            (_, None) => USBD_INVAL,
        }
    }

    fn abort(&self, p: &PipeRef, x: &XferRef) {
        match self.kind {
            // Nothing to do, all transfers are synchronous.
            PipeKind::RootCtrl => {}
            PipeKind::RootIntr => ehci_root_intr_abort(self.sc, x),
            PipeKind::Intr => {
                kassert!(
                    !p.repeat()
                        || p.lock()
                            .intrxfer
                            .as_ref()
                            .is_some_and(|i| XferRef::ptr_eq(i, x))
                );
                // XXX - abort_xfer uses ehci_sync_hc, which syncs via the advance async
                //       doorbell. That's dependant on the async list, whereas intr xfers are
                //       periodic, should not use this?
                ehci_abort_xfer(self.sc, self, x, USBD_CANCELLED);
            }
            PipeKind::Ctrl | PipeKind::Bulk => ehci_abort_xfer(self.sc, self, x, USBD_CANCELLED),
            PipeKind::Isoc => {
                let s = splusb();
                ehci_abort_isoc_xfer(self.sc, self, x, USBD_CANCELLED);
                drop(s);
            }
        }
    }

    fn close(&self, p: &PipeRef) {
        ehci_close_pipe(self.sc, self, p);
    }

    fn cleartoggle(&self, _p: &PipeRef) {
        if let (PipeKind::Bulk | PipeKind::Intr, Some(pid)) = (self.kind, self.id) {
            ehci_device_clear_toggle(self.sc, pid);
        }
    }

    fn done(&self, p: &PipeRef, x: &XferRef) {
        let Some(pid) = self.id else {
            return;
        };
        match self.kind {
            PipeKind::RootCtrl | PipeKind::RootIntr => {}
            PipeKind::Ctrl => {
                kassert!(x.rqflags.get() & URQ_REQUEST != 0);
                ehci_device_done(self.sc, self, pid, p, x);
            }
            PipeKind::Bulk | PipeKind::Intr => ehci_device_done(self.sc, self, pid, p, x),
            PipeKind::Isoc => ehci_device_isoc_done(self.sc, pid, x),
        }
    }
}

const _: () = {
    // The chunks carved for the free lists hold their descriptors.
    assert!(size_of::<EhciQh>() <= EHCI_SQH_SIZE);
    assert!(size_of::<EhciQtd>() <= EHCI_SQTD_SIZE);
    assert!(size_of::<EhciItd>() <= EHCI_ITD_SIZE);
    assert!(size_of::<EhciSitd>() <= EHCI_ITD_SIZE);
    // `itd_next == sitd_next`.
    assert!(ITD_NEXT == offset_of!(EhciSitd, sitd_next));
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The controller is a page of host memory mapped with `km::map_device` (xhci's tests): a
    // register reads back what was last written, so a test writes the "hardware's" values
    // itself (`CAPLENGTH`, `HCSPARAMS`, `PORTSC`, `FRINDEX`). The descriptors are carved from
    // usbdi's fake bus's DMA tag (`FakeDmaTag`'s host pages), its device and pipes the core's.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec::Vec;

    use hal::dev::mmio::{DevCache, Mmio};
    use sysdefs::base::types::Paddr;

    use super::*;
    use crate::dev::bus_dma::DmaTag;
    use crate::dev::usb::ehcireg::{EHCI_CAPLENGTH, EHCI_PS_LS};
    use crate::dev::usb::ehcivar::EhciRegs;
    use crate::dev::usb::ehcivar::{EHCI_SQH_CHUNK, EHCI_SQTD_CHUNK};
    use crate::dev::usb::usbdi::fake_hc::{self, Attached, FakeHc};
    use crate::dev::usb::usbdi::{usbd_alloc_xfer, usbd_open_pipe, usbd_setup_xfer};
    use crate::testutil;

    const PAGE: usize = 4096;
    /// The operational registers' offset the fixture's `CAPLENGTH` says.
    const OFFS: usize = 0x20;

    fn device_frame() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPage([u8; PAGE]);
        let p = Box::into_raw(Box::new(DevPage([0; PAGE])));
        Paddr::new(p.expose_provenance())
    }

    fn name(s: &str) -> [u8; 16] {
        let mut n = [0u8; 16];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    /// A controller of `ports` root ports on usbdi's fake bus (whose DMA tag carves the
    /// descriptors), a high speed device, and the test's locks.
    struct Fx {
        sc: &'static Ehci,
        a: Attached,
        _m: MutexGuard<'static, ()>,
        _g: MutexGuard<'static, ()>,
    }

    fn fixture(ports: u32) -> Fx {
        let g = fake_hc::serialize();
        let m = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let regs: Mmio<EhciRegs> =
            crate::vm::km::map_device(device_frame(), PAGE, DevCache::Device).unwrap();
        regs.write_at::<u8>(EHCI_CAPLENGTH, OFFS as u8);
        regs.write_at::<u32>(EHCI_HCSPARAMS, ports);
        let a = fake_hc::attach(FakeHc::make());
        let tag: &'static dyn DmaTag = Box::leak(Box::new(a.tag));
        let sc = Ehci::new(regs, PAGE, &name("ehci0"), 0, &name("Fake"), 0x8086, tag);
        let sc: &'static Ehci = Box::leak(Box::new(sc));
        assert_eq!(sc.offs, OFFS);
        sc.noport.store(ports as i32, Ordering::Relaxed);
        assert!(sc.bus.set(a.bus.clone()).is_ok());
        a.dev.speed.set(USB_SPEED_HIGH);
        // A device behind the root hub: `ehci_open` takes depth 0 for the root hub's own.
        a.dev.depth.set(1);
        Fx {
            sc,
            a,
            _m: m,
            _g: g,
        }
    }

    /// The fixture with its schedules built over a frame list of `flsize` frames.
    fn scheduled(ports: u32, flsize: usize) -> Fx {
        let fx = fixture(ports);
        ehci_init_schedules(fx.sc, flsize).unwrap();
        fx
    }

    #[test]
    fn reverse_bits() {
        assert_eq!(ehci_reverse_bits(0, 7), 0);
        assert_eq!(ehci_reverse_bits(1, 7), 64);
        assert_eq!(ehci_reverse_bits(2, 7), 32);
        assert_eq!(ehci_reverse_bits(3, 7), 96);
        assert_eq!(ehci_reverse_bits(127, 7), 127);
        assert_eq!(ehci_reverse_bits(0x01, 8), 0x80);
        assert_eq!(ehci_reverse_bits(0x0f, 8), 0xf0);
        // A permutation of 0..128.
        let mut seen = [false; 128];
        for i in 0..128u8 {
            let r = ehci_reverse_bits(i, 7) as usize;
            assert!(!seen[r]);
            seen[r] = true;
        }
    }

    #[test]
    fn frame_list_spreads_the_128ms_slots() {
        // Frame j of a 1024-entry list points at the 128ms QH of position reverse(j % 128):
        // consecutive frames hit QHs whose 1ms..64ms ancestors alternate.
        let last = EHCI_IPOLLRATES - 1;
        let slots: [usize; 4] = core::array::from_fn(|i| {
            ehci_iqhidx(last, u32::from(ehci_reverse_bits(i as u8, last)))
        });
        assert_eq!(slots, [127, 191, 159, 223]);
        // Their parents at the 2ms level differ for frames 0 and 1.
        assert_ne!(slots[0].div_ceil(2) - 1, slots[1].div_ceil(2) - 1);
    }

    #[test]
    fn descriptor_offsets() {
        assert_eq!(QH_LINK, 0);
        assert_eq!(QH_QTD_STATUS, 24);
        assert_eq!(QTD_STATUS, 8);
        assert_eq!(ITD_NEXT, 0);
        assert_eq!(ITD_CTL, 4);
        assert_eq!(SITD_TRANS, 12);
        // The words this file adds (`ehcireg.h`'s structures).
        assert_eq!((QTD_BUFFER, QTD_BUFFER_HI), (12, 32));
        assert_eq!((QH_QTD_NEXT, QH_QTD_ALTNEXT, QH_QTD_BUFFER), (16, 20, 28));
        assert_eq!((ITD_BUFR, ITD_BUFR_HI), (36, 64));
        assert_eq!(
            (SITD_ENDP, SITD_SCHED, SITD_BUFR, SITD_BACK),
            (4, 8, 16, 24)
        );
    }

    #[test]
    fn root_hub_descriptors() {
        assert_eq!(EHCI_DEVD.len(), USB_DEVICE_DESCRIPTOR_SIZE);
        assert_eq!(EHCI_DEVD[2..4], [0x00, 0x02]);
        assert_eq!(usize::from(EHCI_ODEVD[0]), USB_DEVICE_DESCRIPTOR_SIZE);
        assert_eq!(EHCI_ODEVD[1], UDESC_DEVICE_QUALIFIER);
        assert_eq!(
            usize::from(EHCI_CONFD[2]),
            USB_CONFIG_DESCRIPTOR_SIZE
                + USB_INTERFACE_DESCRIPTOR_SIZE
                + USB_ENDPOINT_DESCRIPTOR_SIZE
        );
        assert_eq!(EHCI_ENDPD[2], 0x81);
        assert_eq!(EHCI_ENDPD[6], 12);
    }

    fn steps(w: SqtdWalk) -> Result<Vec<(u32, u32, bool)>, UsbdStatus> {
        let mut w = w;
        let mut v = Vec::new();
        while let Some(s) = w.step()? {
            v.push((s.dataphys, s.curlen, s.more));
        }
        Ok(v)
    }

    #[test]
    fn a_transfer_splits_into_qtds_as_the_c_counts_them() {
        // (dataphys, len, mps, USBD_FORCE_SHORT_XFER) -> the qTDs (data, length, another).
        type Case = (
            (u32, u32, u32, bool),
            Result<&'static [(u32, u32, bool)], UsbdStatus>,
        );
        let cases: [Case; 8] = [
            // One page, one qTD.
            ((0x1000, 512, 512, false), Ok(&[(0x1000, 512, false)])),
            // A zero-length transfer ends with a short packet: two qTDs.
            (
                (0x1000, 0, 512, false),
                Ok(&[(0x1000, 0, true), (0x1000, 0, false)]),
            ),
            // Forced short after a multiple of the packet size.
            (
                (0x1000, 1024, 512, true),
                Ok(&[(0x1000, 1024, true), (0x1400, 0, false)]),
            ),
            // Forced short is moot when the last packet is short anyway.
            ((0x1000, 1000, 512, true), Ok(&[(0x1000, 1000, false)])),
            // Six aligned pages: five in the first qTD.
            (
                (0x10000, 0x6000, 512, false),
                Ok(&[(0x10000, 0x5000, true), (0x15000, 0x1000, false)]),
            ),
            // Unaligned: the first qTD stops at a multiple of the packet size.
            (
                (0x10100, 0x5000, 512, false),
                Ok(&[(0x10100, 0x4e00, true), (0x14f00, 0x200, false)]),
            ),
            // A packet size of 0 fits a transfer of under five pages (arm64's `x % 0`).
            ((0x1000, 100, 0, false), Ok(&[(0x1000, 100, false)])),
            // Past five pages it makes no progress: the C allocates until memory runs out.
            ((0x10000, 0x6000, 0, false), Err(USBD_NOMEM)),
        ];
        for ((phys, len, mps, force), want) in cases {
            let got = steps(SqtdWalk::new(phys, len, mps, force));
            assert_eq!(
                got,
                want.map(<[_]>::to_vec),
                "{phys:#x} {len:#x} {mps} {force}"
            );
            let n = SqtdWalk::new(phys, len, mps, force).count();
            assert_eq!(n, want.map(<[_]>::len));
        }
    }

    #[test]
    fn arm64_division_by_a_zero_packet_size() {
        assert_eq!((udiv(7, 0), umod(7, 0)), (0, 7));
        assert_eq!((udiv(7, 2), umod(7, 2)), (3, 1));
    }

    #[test]
    fn a_control_data_stage_flips_the_toggle_on_odd_packets() {
        let fx = fixture(2);
        // 0x4fc0 bytes (319 packets of 64) in the first qTD, 64 in the second.
        let walk = SqtdWalk::new(0x10040, 0x5000, 64, false);
        let n = walk.count().unwrap();
        assert_eq!(n, 2);
        let mut st = ehci_reserve(fx.sc, 0, n).unwrap();
        let free = st.nfreeqtds;
        let (first, last) = ehci_alloc_sqtd_chain(&mut st, walk, true, true);
        assert_eq!(st.nfreeqtds, free - 2);
        let (a, b) = (st.qtd(first), st.qtd(last));
        assert_eq!(a.nextqtd, Some(last));
        assert_eq!(a.word(QTD_NEXT), b.physaddr);
        assert_eq!(a.word(QTD_ALTNEXT), b.physaddr);
        assert_eq!(b.word(QTD_NEXT), EHCI_LINK_TERMINATE);
        let (sa, sb) = (a.word(QTD_STATUS), b.word(QTD_STATUS));
        assert_eq!((ehci_qtd_get_toggle(sa), ehci_qtd_get_toggle(sb)), (1, 0));
        assert_eq!((sa & EHCI_QTD_IOC, sb & EHCI_QTD_IOC), (0, EHCI_QTD_IOC));
        assert_eq!(ehci_qtd_get_pid(sa), EHCI_QTD_PID_IN);
        assert_eq!(
            (ehci_qtd_get_bytes(sa), ehci_qtd_get_bytes(sb)),
            (0x4fc0, 0x40)
        );
        assert_eq!((a.len, b.len), (0x4fc0, 0x40));
        // The first buffer keeps its offset, the others are pages.
        let bufs: Vec<u32> = (0..5).map(|i| a.word(QTD_BUFFER + 4 * i)).collect();
        assert_eq!(bufs, [0x10040, 0x11000, 0x12000, 0x13000, 0x14000]);
        assert_eq!(b.word(QTD_BUFFER), 0x15000);
        assert_eq!(b.word(QTD_BUFFER + 4), 0);
    }

    #[test]
    fn a_bulk_chain_leaves_the_toggle_to_the_controller() {
        let fx = fixture(2);
        let walk = SqtdWalk::new(0x10040, 0x5000, 64, false);
        let mut st = ehci_reserve(fx.sc, 0, 2).unwrap();
        let (first, last) = ehci_alloc_sqtd_chain(&mut st, walk, false, false);
        let (sa, sb) = (
            st.qtd(first).word(QTD_STATUS),
            st.qtd(last).word(QTD_STATUS),
        );
        assert_eq!((ehci_qtd_get_toggle(sa), ehci_qtd_get_toggle(sb)), (0, 0));
        assert_eq!(ehci_qtd_get_pid(sb), EHCI_QTD_PID_OUT);
        assert_eq!(ehci_qtd_get_cerr(sa), 3);
    }

    #[test]
    fn a_chain_hung_on_a_qh_keeps_the_toggle_and_the_ping_state() {
        let fx = fixture(2);
        let mut st = ehci_reserve(fx.sc, 1, 1).unwrap();
        let q = ehci_alloc_sqh(&mut st);
        let t = ehci_alloc_sqtd(&mut st);
        let keep = ehci_qtd_set_toggle(1) | ehci_qtd_set_status(EHCI_QTD_PINGSTATE);
        st.qh_mut(q).set_word(
            QH_QTD_STATUS,
            keep | EHCI_QTD_ACTIVE | ehci_qtd_set_bytes(77),
        );
        st.qh_mut(q).set_word(QH_QTD_BUFFER, 0xdead_0000);
        ehci_set_qh_qtd(&mut st, q, t);
        let h = st.qh(q);
        assert_eq!(h.word(QH_QTD_STATUS), keep);
        assert_eq!(h.word(QH_QTD_NEXT), st.qtd(t).physaddr);
        assert_eq!(h.word(QH_QTD_ALTNEXT), EHCI_LINK_TERMINATE);
        assert_eq!(h.word(QH_CURQTD), 0);
        assert_eq!(h.word(QH_QTD_BUFFER), 0);
        assert_eq!(h.sqtd, Some(t));
    }

    #[test]
    fn the_schedules_are_a_tree_under_the_frame_list_and_a_circle() {
        let fx = scheduled(2, 1024);
        let sc = fx.sc;
        let st = sc.st.lock();
        assert_eq!(st.islots.len(), EHCI_INTRQHS);
        let phys = |i: usize| st.qh(st.islots[i]).physaddr;
        // The 1ms QH ends the tree; every other one links to its parent.
        assert_eq!(st.qh(st.islots[0]).word(QH_LINK), EHCI_LINK_TERMINATE);
        for i in 1..EHCI_INTRQHS {
            let p = i.div_ceil(2) - 1;
            let q = st.qh(st.islots[i]);
            assert_eq!(q.word(QH_LINK), phys(p) | EHCI_LINK_QH, "islot {i}");
            assert_eq!(q.next, Some(st.islots[p]));
            assert_eq!(q.word(QH_QTD_STATUS), EHCI_QTD_HALTED);
        }
        // The frame list points at the 128ms level, bit-reversed, every 128 frames again.
        for (j, slot) in [
            (0, 127),
            (1, 191),
            (2, 159),
            (3, 223),
            (128, 127),
            (1023, 254),
        ] {
            assert_eq!(st.flist(j), phys(slot) | EHCI_LINK_QH, "frame {j}");
        }
        let fl = st.fl.as_ref().unwrap().dmaaddr(0) as u32;
        // The async list's head links to itself.
        let head = st.async_head.unwrap();
        let h = st.qh(head);
        assert_eq!(h.word(QH_LINK), h.physaddr | EHCI_LINK_QH);
        assert_eq!((h.next, h.prev), (Some(head), Some(head)));
        assert_ne!(h.word(QH_ENDP) & EHCI_QH_HRECL, 0);
        let hphys = h.physaddr;
        drop(st);
        assert_eq!(sc.eoread4(EHCI_PERIODICLISTBASE), fl);
        assert_eq!(sc.eoread4(EHCI_ASYNCLISTADDR), hphys | EHCI_LINK_QH);
    }

    #[test]
    fn a_qh_enters_and_leaves_the_async_circle() {
        let fx = scheduled(2, 256);
        let mut st = ehci_reserve(fx.sc, 1, 0).unwrap();
        let head = st.async_head.unwrap();
        let q = ehci_alloc_sqh(&mut st);
        ehci_add_qh(&mut st, q, head);
        let (hp, qp) = (st.qh(head).physaddr, st.qh(q).physaddr);
        assert_eq!(st.qh(head).word(QH_LINK), qp | EHCI_LINK_QH);
        assert_eq!(st.qh(q).word(QH_LINK), hp | EHCI_LINK_QH);
        assert_eq!((st.qh(head).next, st.qh(head).prev), (Some(q), Some(q)));
        assert_eq!((st.qh(q).next, st.qh(q).prev), (Some(head), Some(head)));
        ehci_rem_qh(&mut st, q);
        assert_eq!(st.qh(head).word(QH_LINK), hp | EHCI_LINK_QH);
        assert_eq!(
            (st.qh(head).next, st.qh(head).prev),
            (Some(head), Some(head))
        );
    }

    #[test]
    fn an_interrupt_qh_hangs_at_the_level_of_its_interval() {
        let fx = scheduled(2, 256);
        let mut st = ehci_reserve(fx.sc, 1, 0).unwrap();
        let q = ehci_alloc_sqh(&mut st);
        // 10 ms: the 8ms level (3), indexes 7..15.
        ehci_device_setintr(&mut st, q, 10);
        let islot = st.qh(q).islot as usize;
        assert!((7..15).contains(&islot), "{islot}");
        let head = st.islots[islot];
        assert_eq!(st.qh(head).word(QH_LINK), st.qh(q).physaddr | EHCI_LINK_QH);
        let parent = st.islots[islot.div_ceil(2) - 1];
        assert_eq!(
            st.qh(q).word(QH_LINK),
            st.qh(parent).physaddr | EHCI_LINK_QH
        );
    }

    #[test]
    fn the_frames_an_itd_may_not_reuse_are_frames_of_the_list() {
        // Row 146: FRINDEX counts microframes past the list; previndex wraps to the end.
        let fx = fixture(2);
        for (frindex, flsize, want) in [
            (7u32, 256usize, (1usize, 0usize)),
            (0x3fff, 256, (0, 255)),
            (0x3fff, 1024, (0, 1023)),
            (8 * 300 - 1, 256, (44, 43)),
        ] {
            fx.sc.eowrite4(EHCI_FRINDEX, frindex);
            assert_eq!(
                ehci_itd_frames(fx.sc, flsize),
                want,
                "{frindex:#x} {flsize}"
            );
        }
    }

    #[test]
    fn an_itd_carries_eight_transactions_and_its_pages() {
        let fx = scheduled(2, 256);
        let d = usb_allocmem(&fx.a.bus, PAGE, PAGE, 0).unwrap();
        let frl = [100u16; 8];
        let base = d.dmaaddr(0);
        let c = IsocChain {
            frlengths: &frl,
            dma: Some(&d),
            nframes: 8,
            endpt: 3,
            daddr: 5,
            isread: true,
        };
        let (mut st, frames) = ehci_reserve_itds(fx.sc, 1).unwrap();
        // bInterval 1: every microframe, one iTD.
        let (s, e) = ehci_alloc_itd_chain(&mut st, frames, &c, 1, 1, 0x0800 | 512);
        assert_eq!(s, e);
        let t = st.itd(s);
        for j in 0..8 {
            let ctl = t.word(ITD_CTL + 4 * j);
            assert_ne!(ctl & EHCI_ITD_ACTIVE, 0);
            assert_eq!(ehci_itd_get_len(ctl), 100);
            assert_eq!(
                ctl & 0xfff,
                ((base + 100 * j as u64) & 0xfff) as u32,
                "offs {j}"
            );
            assert_eq!(ctl & EHCI_ITD_IOC != 0, j == 7);
        }
        // One page of buffer: the first pointer only, with the endpoint, the address, the
        // direction, the packet size and the transactions per microframe.
        let b0 = t.word(ITD_BUFR);
        assert_eq!(u64::from(b0 & !0xfff), base & 0xffff_f000);
        assert_eq!(b0 & 0xfff, ehci_itd_set_endpt(3) | ehci_itd_set_daddr(5));
        assert_eq!(
            t.word(ITD_BUFR + 4),
            ehci_itd_set_dir(1) | ehci_itd_set_maxpkt(512)
        );
        assert_eq!(t.word(ITD_BUFR + 8), ehci_itd_set_multi(2));
        assert_eq!(t.word(ITD_BUFR + 12), 0);
        drop(st);
        usb_freemem(&fx.a.bus, d);
    }

    #[test]
    fn an_sitd_splits_its_payload_into_188_byte_microframes() {
        let fx = scheduled(2, 256);
        for isread in [false, true] {
            let d = usb_allocmem(&fx.a.bus, PAGE, PAGE, 0).unwrap();
            let frl = [188u16, 200, 10];
            let c = IsocChain {
                frlengths: &frl,
                dma: Some(&d),
                nframes: 3,
                endpt: 1,
                daddr: 7,
                isread,
            };
            let (mut st, frames) = ehci_reserve_itds(fx.sc, 3).unwrap();
            let (s, e) = ehci_alloc_sitd_chain(&mut st, frames, &c, (2, 9));
            let ids: Vec<ItdId> = {
                let mut v = Vec::new();
                let mut cur = Some(s);
                while let Some(id) = cur {
                    v.push(id);
                    cur = st.itd(id).xfer_next;
                }
                v
            };
            assert_eq!((ids.len(), ids[2]), (3, e));
            let endp = ehci_sitd_set_endpt(1)
                | ehci_sitd_set_addr(7)
                | ehci_sitd_set_port(2)
                | ehci_sitd_set_huba(9)
                | if isread { ehci_sitd_set_dir(1) } else { 0 };
            let sched: Vec<u32> = ids.iter().map(|&i| st.itd(i).word(SITD_SCHED)).collect();
            let want: [u32; 3] = if isread {
                [
                    ehci_sitd_set_smask(1) | ehci_sitd_set_cmask(0x1c),
                    ehci_sitd_set_smask(1) | ehci_sitd_set_cmask(0x3c),
                    ehci_sitd_set_smask(1) | ehci_sitd_set_cmask(0x1c),
                ]
            } else {
                [
                    ehci_sitd_set_smask(1),
                    ehci_sitd_set_smask(3),
                    ehci_sitd_set_smask(1),
                ]
            };
            assert_eq!(sched, want);
            for (k, &id) in ids.iter().enumerate() {
                let t = st.itd(id);
                assert_eq!(t.word(SITD_ENDP), endp);
                assert_eq!(t.word(SITD_BACK), EHCI_LINK_TERMINATE);
                let tr = t.word(SITD_TRANS);
                assert_eq!(ehci_sitd_get_len(tr), u32::from(frl[k]));
                assert_eq!(tr & EHCI_SITD_IOC != 0, k == 2);
            }
            // The OUT payload over 188 bytes begins a split of two.
            let p1 = st.itd(ids[1]).word(SITD_BUFR + 4);
            if isread {
                assert_eq!(p1 & 0xfff, 0);
            } else {
                assert_eq!(
                    p1 & 0xfff,
                    ehci_sitd_set_tcount(2) | ehci_sitd_set_tp(EHCI_SITD_TP_BEGIN)
                );
            }
            ehci_free_itd_chain(&mut st, s);
            drop(st);
            usb_freemem(&fx.a.bus, d);
        }
    }

    #[test]
    fn isochronous_descriptors_enter_and_leave_the_frame_list() {
        let fx = scheduled(2, 256);
        let (mut st, frames) = ehci_reserve_itds(fx.sc, 2).unwrap();
        let a = ehci_alloc_itd(&mut st, frames);
        let b = ehci_alloc_itd(&mut st, frames);
        st.itd_mut(a).xfer_next = Some(b);
        // At the end of the list: frames 255 and 0.
        let (q255, q0) = (st.flist(255), st.flist(0));
        assert_eq!(ehci_link_itd_chain(&mut st, a, EHCI_LINK_ITD, 255, 1), 1);
        let (pa, pb) = (st.itd(a).physaddr, st.itd(b).physaddr);
        assert_eq!(st.flist(255), pa | EHCI_LINK_ITD);
        assert_eq!(st.flist(0), pb | EHCI_LINK_ITD);
        assert_eq!(st.itd(a).word(ITD_NEXT), q255);
        assert_eq!(st.itd(b).word(ITD_NEXT), q0);
        assert_eq!((st.softitd(255), st.softitd(0)), (Some(a), Some(b)));
        assert_eq!((st.itd(a).slot, st.itd(b).slot), (255, 0));
        // A second chain in frame 0 goes before the first one's descriptor.
        let (mut st, frames) = {
            drop(st);
            ehci_reserve_itds(fx.sc, 1).unwrap()
        };
        let c = ehci_alloc_itd(&mut st, frames);
        assert_eq!(ehci_link_itd_chain(&mut st, c, EHCI_LINK_ITD, 0, 4), 4);
        assert_eq!(st.flist(0), st.itd(c).physaddr | EHCI_LINK_ITD);
        assert_eq!(st.itd(c).word(ITD_NEXT), pb | EHCI_LINK_ITD);
        assert_eq!((st.itd(c).next, st.itd(b).prev), (Some(b), Some(c)));

        ehci_rem_itd_chain(&mut st, a);
        assert_eq!(st.flist(255), q255);
        assert_eq!(st.softitd(255), None);
        // `b` was behind `c`: unlinked from it.
        assert_eq!(st.itd(c).word(ITD_NEXT), q0);
        assert_eq!(st.itd(c).next, None);
        ehci_rem_itd_chain(&mut st, c);
        assert_eq!((st.flist(0), st.softitd(0)), (q0, None));
        ehci_free_itd_chain(&mut st, a);
        // Freed in frames 255 and 0: held back while the controller is at frame 0 (or 255),
        // handed out again elsewhere.
        let at0 = ehci_itds_free(&st, (0, 255));
        let at50 = ehci_itds_free(&st, (51, 50));
        assert_eq!(at50 - at0, 2);
    }

    #[test]
    fn the_root_hub_answers_from_its_tables_and_ports() {
        let fx = fixture(4);
        let sc = fx.sc;
        let reply = |req: (u8, u8, u16, u16), len: usize, rs: &mut RootSt| {
            let mut buf = [0u8; 256];
            ehci_root_ctrl_reply(sc, rs, req, len, &mut buf).map(|n| buf[..n].to_vec())
        };
        let mut rs = RootSt::default();
        let gd = |ty: u8, i: u8| {
            (
                UR_GET_DESCRIPTOR,
                UT_READ_DEVICE,
                (u16::from(ty) << 8) | u16::from(i),
                0,
            )
        };

        let d = reply(gd(UDESC_DEVICE, 0), 64, &mut rs).unwrap();
        assert_eq!(d.len(), USB_DEVICE_DESCRIPTOR_SIZE);
        assert_eq!(d[8..10], 0x8086u16.to_le_bytes());
        assert_eq!(reply(gd(UDESC_DEVICE, 0), 8, &mut rs).unwrap().len(), 8);
        // The qualifier: its 10 bytes, zeroes after.
        let q = reply(gd(UDESC_DEVICE_QUALIFIER, 0), 64, &mut rs).unwrap();
        assert_eq!(q.len(), USB_DEVICE_DESCRIPTOR_SIZE);
        assert_eq!(q[..10], EHCI_ODEVD);
        assert!(q[10..].iter().all(|&b| b == 0));
        // The configuration with its interface and endpoint, typed as asked.
        let c = reply(gd(UDESC_OTHER_SPEED_CONFIGURATION, 0), 64, &mut rs).unwrap();
        assert_eq!(c.len(), 25);
        assert_eq!(c[1], UDESC_OTHER_SPEED_CONFIGURATION);
        assert_eq!(c[18..], EHCI_ENDPD);
        let s = reply(gd(UDESC_STRING, 2), 255, &mut rs).unwrap();
        assert_eq!((s.len(), s[0], s[1]), (28, 28, UDESC_STRING));
        assert_eq!((s[2], s[3], s[4]), (b'E', 0, b'H'));
        assert_eq!(reply(gd(UDESC_STRING, 9), 255, &mut rs).unwrap(), [0]);
        assert_eq!(reply(gd(UDESC_DEVICE, 1), 64, &mut rs), Err(USBD_IOERROR));

        // SET_CONFIG then GET_CONFIG.
        assert!(reply((UR_SET_CONFIG, UT_WRITE_DEVICE, 1, 0), 0, &mut rs).is_ok());
        assert_eq!(
            reply((UR_GET_CONFIG, UT_READ_DEVICE, 0, 0), 1, &mut rs).unwrap(),
            [1]
        );
        assert_eq!(
            reply((UR_SET_CONFIG, UT_WRITE_DEVICE, 2, 0), 0, &mut rs),
            Err(USBD_IOERROR)
        );

        // The hub descriptor: 4 ports, no power switching, row 159's length (two bytes of
        // `DeviceRemovable` per eight ports, not one).
        let h = reply((UR_GET_DESCRIPTOR, UT_READ_CLASS_DEVICE, 0, 0), 64, &mut rs).unwrap();
        let ch = UHD_PWR_NO_SWITCH.to_le_bytes();
        assert_eq!(h, [10, UDESC_HUB, 4, ch[0], ch[1], 200, 0, 0, 0, 0]);
        sc.noport.store(9, Ordering::Relaxed);
        assert_eq!(ehci_hubd(sc).bDescLength, 12);
        sc.noport.store(4, Ordering::Relaxed);

        // A port's status and its change bits; a port out of range.
        sc.eowrite4(
            ehci_portsc(2),
            EHCI_PS_CS | EHCI_PS_PE | EHCI_PS_CSC | EHCI_PS_PP,
        );
        rs.isreset = true;
        let p = reply((UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 2), 4, &mut rs).unwrap();
        let st = UPS_HIGH_SPEED | UPS_CURRENT_CONNECT_STATUS | UPS_PORT_ENABLED | UPS_PORT_POWER;
        let chg = UPS_C_CONNECT_STATUS | UPS_C_PORT_RESET;
        assert_eq!(p[..2], st.to_le_bytes());
        assert_eq!(p[2..], chg.to_le_bytes());
        assert_eq!(
            reply((UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 5), 4, &mut rs),
            Err(USBD_IOERROR)
        );
        let c_reset = (
            UR_CLEAR_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_C_PORT_RESET as u16,
            2,
        );
        assert!(reply(c_reset, 0, &mut rs).is_ok());
        assert!(!rs.isreset);
        // Clearing a change bit writes it back; the other change bits are not written.
        let c_conn = (
            UR_CLEAR_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_C_PORT_CONNECTION as u16,
            2,
        );
        sc.eowrite4(ehci_portsc(2), EHCI_PS_PE | EHCI_PS_CSC | EHCI_PS_PEC);
        assert!(reply(c_conn, 0, &mut rs).is_ok());
        assert_eq!(sc.eoread4(ehci_portsc(2)), EHCI_PS_PE | EHCI_PS_CSC);
    }

    #[test]
    fn a_low_or_full_speed_device_goes_to_the_companion() {
        let fx = fixture(2);
        let sc = fx.sc;
        let mut rs = RootSt::default();
        let mut buf = [0u8; 256];
        // A low speed device: the reset gives the port away at once.
        sc.eowrite4(ehci_portsc(1), EHCI_PS_CS | 0x400);
        let reset = (
            UR_SET_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_PORT_RESET as u16,
            1,
        );
        assert_eq!(ehci_root_ctrl_reply(sc, &mut rs, reset, 0, &mut buf), Ok(0));
        let v = sc.eoread4(ehci_portsc(1));
        assert_ne!(v & EHCI_PS_PO, 0);
        assert_eq!(v & EHCI_PS_PR, 0);
        assert_eq!(v & EHCI_PS_LS, 0x400);
        // DISOWN_TO_1_1: reset state, owned by the companion, disabled.
        sc.eowrite4(ehci_portsc(2), EHCI_PS_CS | EHCI_PS_PE | EHCI_PS_CSC);
        let disown = (
            UR_SET_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_PORT_DISOWN_TO_1_1 as u16,
            2,
        );
        assert_eq!(
            ehci_root_ctrl_reply(sc, &mut rs, disown, 0, &mut buf),
            Ok(0)
        );
        let v = sc.eoread4(ehci_portsc(2));
        assert_eq!(
            v & (EHCI_PS_PO | EHCI_PS_PR | EHCI_PS_PE),
            EHCI_PS_PO | EHCI_PS_PR
        );
        // The change bit read is never written back as a 1.
        assert_eq!(v & EHCI_PS_CSC, 0);
        assert!(!rs.isreset);
    }

    /// The bulk IN pipe of the fake device with its record and QH on the async list.
    fn bulk(fx: &Fx) -> (PipeRef, EhciPipe) {
        let p = usbd_open_pipe(&fx.a.iface, 0x81, 0).unwrap();
        let pm = ehci_open(fx.sc, &p).unwrap();
        let pm: &dyn Any = &*pm;
        let pm = pm.downcast_ref::<EhciPipe>().unwrap();
        (
            p,
            EhciPipe {
                sc: fx.sc,
                kind: pm.kind,
                id: pm.id,
            },
        )
    }

    fn xfer(fx: &Fx, p: &PipeRef, len: u32) -> XferRef {
        let x = usbd_alloc_xfer(&fx.a.dev).unwrap();
        usbd_setup_xfer(&x, p, None, len, 0, 0, None);
        x
    }

    #[test]
    fn a_bulk_transfer_is_found_done_when_its_last_qtd_is_inactive() {
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        assert_eq!(pm.kind, PipeKind::Bulk);
        let pid = pm.id.unwrap();
        let a = xfer(&fx, &p, 100);
        assert_eq!(ehci_device_data_start(fx.sc, pid, &p, &a), USBD_IN_PROGRESS);
        assert_eq!(a.status.get(), USBD_IN_PROGRESS);

        let mut st = fx.sc.st.lock();
        let ex = st.ex_of(pid, &a).unwrap();
        assert_eq!(st.intr_first, Some(ex));
        // Still active: not done.
        assert!(ehci_check_intr(&mut st, ex).is_none());
        // The controller moved 60 of the 100 bytes and stopped short.
        let Td::Qtd(first, last) = st.exs.get(ex.0).unwrap().td else {
            panic!("no qTDs");
        };
        assert_eq!(first, last);
        let s = st.qtd(first).word(QTD_STATUS);
        let s = (s & !(EHCI_QTD_ACTIVE | ehci_qtd_set_bytes(0x7fff))) | ehci_qtd_set_bytes(40);
        st.qtd_mut(first).set_word(QTD_STATUS, s);
        let f = ehci_check_intr(&mut st, ex).unwrap();
        assert!(f.complete);
        assert_eq!(f.sync, Some(60));
        assert_eq!(
            (a.actlen.get(), a.status.get()),
            (60, USBD_NORMAL_COMPLETION)
        );
        assert_eq!(st.intr_first, None);
        drop(st);
        drop(f);

        // done frees the chain and the record.
        let free = fx.sc.st.lock().nfreeqtds;
        pm.done(&p, &a);
        let st = fx.sc.st.lock();
        assert!(st.ex_of(pid, &a).is_none());
        assert_eq!(st.nfreeqtds, free + 1);
    }

    #[test]
    fn done_takes_a_transfer_the_controller_still_holds_off_the_list() {
        // Row 141 (U120): the core's completion of a polled transfer that timed out calls
        // `done` with the transfer on `sc_intrhead`; its qTDs are halted before they are
        // freed.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let a = xfer(&fx, &p, 0);
        assert_eq!(ehci_device_data_start(fx.sc, pid, &p, &a), USBD_IN_PROGRESS);
        // The free list is filled a chunk at a time, on the first allocation: count from the
        // transfer's start. A zero-length bulk transfer holds two qTDs.
        let free = fx.sc.st.lock().nfreeqtds;
        // The controller answers the doorbell: it sets `IAA` and clears `IAAD`.
        let hc = doorbell_answerer(fx.sc);
        pm.done(&p, &a);
        assert!(hc.join().unwrap());
        // (The poller's acknowledgement of `IAA` is a write-one-to-clear the fixture's page
        // stores as written, so it is not read back.)
        assert_eq!(fx.sc.eoread4(EHCI_USBCMD) & EHCI_CMD_IAAD, 0);
        let st = fx.sc.st.lock();
        assert_eq!(st.intr_first, None);
        assert!(st.ex_of(pid, &a).is_none());
        assert_eq!(st.nfreeqtds, free + 2);
        let q = st.pipes.get(pid.0).unwrap().sqh.unwrap();
        assert_eq!(st.qh(q).word(QH_QTD_STATUS), EHCI_QTD_HALTED);
        assert_eq!(st.qh(q).sqtd, None);
    }

    /// A thread playing the controller's half of the doorbell: once `IAAD` is rung it sets
    /// `IAA` and clears `IAAD` (EHCI 1.0, 2.3.1); `false` if it never saw the ring.
    fn doorbell_answerer(sc: &'static Ehci) -> std::thread::JoinHandle<bool> {
        std::thread::spawn(move || {
            let t = std::time::Instant::now();
            while t.elapsed() < std::time::Duration::from_secs(10) {
                let c = sc.eoread4(EHCI_USBCMD);
                if c & EHCI_CMD_IAAD != 0 {
                    sc.eowrite4(EHCI_USBSTS, sc.eoread4(EHCI_USBSTS) | EHCI_STS_IAA);
                    sc.eowrite4(EHCI_USBCMD, c & !EHCI_CMD_IAAD);
                    return true;
                }
                core::hint::spin_loop();
            }
            false
        })
    }

    #[test]
    fn done_leaves_a_record_taken_while_the_doorbell_rang() {
        // While `done` polls the doorbell with the lock let go, another path (an abort finds
        // the record through its pipe's list) takes the record: `done` then leaves it alone.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let a = xfer(&fx, &p, 0);
        assert_eq!(ehci_device_data_start(fx.sc, pid, &p, &a), USBD_IN_PROGRESS);
        let free = fx.sc.st.lock().nfreeqtds;
        let sc = fx.sc;
        let hc = std::thread::spawn(move || {
            let t = std::time::Instant::now();
            while t.elapsed() < std::time::Duration::from_secs(10) {
                let c = sc.eoread4(EHCI_USBCMD);
                if c & EHCI_CMD_IAAD != 0 {
                    let gone = {
                        let mut st = sc.st.lock();
                        let ex = st.pipes.get(pid.0).unwrap().xfers[0];
                        ehci_ex_remove(&mut st, ex)
                    };
                    assert!(gone.is_some());
                    drop(gone);
                    sc.eowrite4(EHCI_USBCMD, c & !EHCI_CMD_IAAD);
                    return true;
                }
                core::hint::spin_loop();
            }
            false
        });
        pm.done(&p, &a);
        assert!(hc.join().unwrap());
        let st = fx.sc.st.lock();
        assert!(st.ex_of(pid, &a).is_none());
        // The chain was not `done`'s to free any more.
        assert_eq!(st.nfreeqtds, free);
    }

    #[test]
    fn done_leaks_the_chain_the_controller_is_not_seen_to_let_go() {
        // Row 141: no answer to the doorbell (the fixture's register page keeps `IAAD`): the
        // halted chain stays allocated, the record goes.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let a = xfer(&fx, &p, 0);
        assert_eq!(ehci_device_data_start(fx.sc, pid, &p, &a), USBD_IN_PROGRESS);
        let free = fx.sc.st.lock().nfreeqtds;
        pm.done(&p, &a);
        let st = fx.sc.st.lock();
        assert_eq!(st.intr_first, None);
        assert!(st.ex_of(pid, &a).is_none());
        assert_eq!(st.nfreeqtds, free);
        let q = st.pipes.get(pid.0).unwrap().sqh.unwrap();
        assert_eq!(st.qh(q).word(QH_QTD_STATUS), EHCI_QTD_HALTED);
        assert_eq!(st.qh(q).sqtd, None);
        drop(st);
        // The doorbell is not held after a failed poll.
        assert!(fx.sc.doorbell_lock.try_write().is_some());
    }

    /// Every qTD of `ex`'s chain made inactive: the controller finished it.
    fn finish_qtds(st: &mut EhciState, ex: ExId) {
        let Td::Qtd(first, _) = st.exs.get(ex.0).unwrap().td else {
            panic!("no qTDs");
        };
        let mut cur = Some(first);
        while let Some(q) = cur {
            let s = st.qtd(q).word(QTD_STATUS) & !EHCI_QTD_ACTIVE;
            st.qtd_mut(q).set_word(QTD_STATUS, s);
            cur = st.qtd(q).nextqtd;
        }
    }

    #[test]
    fn the_soft_interrupt_finishes_more_than_a_batch_in_one_walk() {
        // More finished transfers than a batch, with an unfinished one between: all of the
        // finished ones are found in the one call (the cursor carries the walk across the
        // batches), the unfinished one stays on the list. Started directly, not through the
        // core's queue, so the core's completion only prints its "not on queue" line.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let xs: Vec<XferRef> = (0..2 * BATCH + 3)
            .map(|_| {
                let a = xfer(&fx, &p, 0);
                assert_eq!(ehci_device_data_start(fx.sc, pid, &p, &a), USBD_IN_PROGRESS);
                a
            })
            .collect();
        let open = BATCH + 1;
        {
            let mut st = fx.sc.st.lock();
            for (i, a) in xs.iter().enumerate() {
                if i != open {
                    let ex = st.ex_of(pid, a).unwrap();
                    finish_qtds(&mut st, ex);
                }
            }
        }
        ehci_softintr(fx.sc);
        for (i, a) in xs.iter().enumerate() {
            let want = if i == open {
                USBD_IN_PROGRESS
            } else {
                USBD_NORMAL_COMPLETION
            };
            assert_eq!(a.status.get(), want, "{i}");
        }
        let st = fx.sc.st.lock();
        let ex = st.ex_of(pid, &xs[open]).unwrap();
        assert_eq!((st.intr_first, st.intr_last), (Some(ex), Some(ex)));
    }

    #[test]
    fn two_finished_isochronous_transfers_of_a_pipe_finish_in_one_walk() {
        // A and B on one pipe's queue, both with an inactive iTD: A is the head, so B is found
        // done only once A is complete. The batch ends at A's completion and the walk goes on
        // at B, as the C completes A inline before it checks B. (The pipe's methods are the
        // bulk pipe's: the core starts B through them once A is complete, which adds a second,
        // active record for B that this test leaves alone.)
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let (a, b) = (xfer(&fx, &p, 0), xfer(&fx, &p, 0));
        // Full speed: siTDs, whose completion needs no interval (the bulk endpoint has none).
        fx.a.dev.speed.set(USB_SPEED_FULL);
        for x in [&a, &b] {
            assert!(matches!(
                usb_insert_transfer(x),
                USBD_NORMAL_COMPLETION | USBD_IN_PROGRESS
            ));
            x.status.set(USBD_IN_PROGRESS);
            let ex = ehci_ex_add(&mut fx.sc.st.lock(), pid, x).unwrap();
            let (mut st, frames) = ehci_reserve_itds(fx.sc, 1).unwrap();
            let i = ehci_alloc_itd(&mut st, frames);
            st.exs.get_mut(ex.0).unwrap().td = Td::Itd(i, i);
            st.intr_insert(ex);
        }
        {
            let _s = splusb();
            ehci_softintr(fx.sc);
        }
        assert_eq!(a.status.get(), USBD_NORMAL_COMPLETION);
        assert_eq!(b.status.get(), USBD_NORMAL_COMPLETION);
        assert!(usbd_pipe_first(&p).is_none());
    }

    #[test]
    fn an_intr_cursor_names_one_record_on_the_list() {
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let (a, b) = (xfer(&fx, &p, 0), xfer(&fx, &p, 0));
        let mut st = fx.sc.st.lock();
        let ea = ehci_ex_add(&mut st, pid, &a).unwrap();
        assert_eq!(st.intr_cursor(ea), None);
        st.intr_insert(ea);
        let c = st.intr_cursor(ea).unwrap();
        assert!(st.intr_cursor_valid(c));
        // Off the list and back: another insertion, another cursor.
        st.intr_remove(ea);
        assert!(!st.intr_cursor_valid(c));
        st.intr_insert(ea);
        assert!(!st.intr_cursor_valid(c));
        // The id freed and given to another record: not the same place either.
        st.intr_remove(ea);
        let gone = ehci_ex_remove(&mut st, ea);
        let eb = ehci_ex_add(&mut st, pid, &b).unwrap();
        st.intr_insert(eb);
        if eb == ea {
            assert!(!st.intr_cursor_valid(c));
        }
        drop(st);
        drop(gone);
    }

    #[test]
    fn the_reserve_grows_the_free_lists_back_from_empty() {
        let fx = scheduled(2, 256);
        // Every free qTD and queue head taken: the lists are empty.
        let mut st = ehci_reserve(fx.sc, 0, 0).unwrap();
        while st.nfreeqtds > 0 {
            ehci_alloc_sqtd(&mut st);
        }
        while st.nfreeqhs > 0 {
            ehci_alloc_sqh(&mut st);
        }
        assert_eq!((st.freeqtds, st.freeqhs), (None, None));
        drop(st);
        // More than one chunk of each is carved back, under one hold at the end.
        let n = EHCI_SQTD_CHUNK + 1;
        let st = ehci_reserve(fx.sc, EHCI_SQH_CHUNK + 1, n).unwrap();
        assert!(st.nfreeqtds >= n);
        assert!(st.nfreeqhs > EHCI_SQH_CHUNK);
        assert!(st.freeqtds.is_some() && st.freeqhs.is_some());
        drop(st);
        // What is free is enough: nothing more is carved.
        let before = fx.sc.st.lock().nfreeqtds;
        assert_eq!(ehci_reserve(fx.sc, 0, 1).unwrap().nfreeqtds, before);
    }

    #[test]
    fn isoc_done_lowers_the_count_only_for_a_transfer_in_flight() {
        // Row 148: a transfer the pipe never started (no record) leaves `cur_xfers` alone.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let (a, b) = (xfer(&fx, &p, 0), xfer(&fx, &p, 0));
        let ex = ehci_ex_add(&mut fx.sc.st.lock(), pid, &a).unwrap();
        let (mut st, frames) = ehci_reserve_itds(fx.sc, 1).unwrap();
        let i = ehci_alloc_itd(&mut st, frames);
        st.exs.get_mut(ex.0).unwrap().td = Td::Itd(i, i);
        st.pipes.get_mut(pid.0).unwrap().cur_xfers = 1;
        drop(st);
        ehci_device_isoc_done(fx.sc, pid, &b);
        assert_eq!(fx.sc.st.lock().pipes.get(pid.0).unwrap().cur_xfers, 1);
        ehci_device_isoc_done(fx.sc, pid, &a);
        let st = fx.sc.st.lock();
        assert_eq!(st.pipes.get(pid.0).unwrap().cur_xfers, 0);
        assert!(st.ex_of(pid, &a).is_none());
    }

    #[test]
    fn a_control_pipe_frees_its_request_buffer_at_close() {
        // Row 142: the request buffer lives in the pipe's record and goes with it.
        let fx = scheduled(2, 256);
        let p0 = fx.a.dev.default_pipe().unwrap();
        let pm = ehci_open(fx.sc, &p0).unwrap();
        let id = {
            let pm: &dyn Any = &*pm;
            let pm = pm.downcast_ref::<EhciPipe>().unwrap();
            assert_eq!(pm.kind, PipeKind::Ctrl);
            pm.id.unwrap()
        };
        assert!(fx.sc.st.lock().pipes.get(id.0).unwrap().reqdma.is_some());
        // A dying bus: the close does not wait on the doorbell of a fixture that never
        // answers it.
        fx.a.bus.dying.set(1);
        pm.close(&p0);
        assert!(fx.sc.st.lock().pipes.get(id.0).is_none());
    }

    #[test]
    fn a_full_speed_frame_length_floors_at_zero() {
        for (asked, left, want) in [(100, 0, 100), (100, 40, 60), (100, 100, 0), (10, 40, 0)] {
            assert_eq!(ehci_sitd_frlen(asked, left), want, "{asked} {left}");
        }
    }

    #[test]
    fn an_isochronous_transfer_is_checked_at_the_core_queues_head() {
        // At the head of ehci's records but not of the core's queue (a transfer refused
        // `USBD_NOT_STARTED` can sit there): not done, even with its iTD inactive.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let a = xfer(&fx, &p, 0);
        let ex = ehci_ex_add(&mut fx.sc.st.lock(), pid, &a).unwrap();
        let (mut st, frames) = ehci_reserve_itds(fx.sc, 1).unwrap();
        let i = ehci_alloc_itd(&mut st, frames);
        st.exs.get_mut(ex.0).unwrap().td = Td::Itd(i, i);
        assert_eq!(st.pipes.get(pid.0).unwrap().xfers.first(), Some(&ex));
        assert!(usbd_pipe_first(&p).is_none());
        assert!(ehci_check_itd_intr(&mut st, ex).is_none());
    }

    #[test]
    fn the_detach_gathers_the_transfers_the_controller_holds() {
        // Gathered before usb(4) detaches: the pipe closes then take them off `exs`.
        let fx = scheduled(2, 256);
        let (p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        assert!(ehci_held_xfers(fx.sc).is_empty());
        let a = xfer(&fx, &p, 100);
        assert_eq!(ehci_device_data_start(fx.sc, pid, &p, &a), USBD_IN_PROGRESS);
        let held = ehci_held_xfers(fx.sc);
        assert_eq!(held.len(), 1);
        assert!(XferRef::ptr_eq(&held[0], &a));
        pm.done(&p, &a);
        // A handle gathered outlives the transfer's record.
        assert!(ehci_held_xfers(fx.sc).is_empty());
        assert!(XferRef::ptr_eq(&held[0], &a));
    }

    #[test]
    fn clear_toggle_clears_the_overlay_toggle_only() {
        let fx = scheduled(2, 256);
        let (_p, pm) = bulk(&fx);
        let pid = pm.id.unwrap();
        let q = fx.sc.st.lock().pipes.get(pid.0).unwrap().sqh.unwrap();
        let s = ehci_qtd_set_toggle(1) | EHCI_QTD_HALTED;
        fx.sc.st.lock().qh_mut(q).set_word(QH_QTD_STATUS, s);
        ehci_device_clear_toggle(fx.sc, pid);
        assert_eq!(fx.sc.st.lock().qh(q).word(QH_QTD_STATUS), EHCI_QTD_HALTED);
    }
}
/* </TESTS> */

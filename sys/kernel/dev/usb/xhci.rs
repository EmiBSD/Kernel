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
/* </LICENSES> */

/* <CODE> */
//! xhci(4): the eXtensible Host Controller Interface driver, machine independent
//! (`dev/usb/xhci.c`). A bus front end (`dev/pci/xhci_pci.rs`) maps the registers, makes the
//! controller's core ([`Xhci`]) and leaks it, establishes the interrupt, calls [`xhci_init`],
//! attaches usb(4) to the bus [`xhci_init`] made and then calls [`xhci_config`].
//!
//! Upstream: sys/dev/usb/xhci.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/xhci.rs@e8249449d905
//!
//! The controller works from rings of TRBs in DMA memory: one command ring the driver
//! produces (`xhci_command_submit`, answered by command completion events), one event ring
//! the controller produces (`xhci_event_dequeue`, run by the soft interrupt), and one
//! transfer ring per open endpoint. A device gets a slot (`XHCI_CMD_ENABLE_SLOT`) when its
//! default pipe opens; its input context describes the slot and the endpoints, its output
//! context (pointed to by the DCBAA) is the controller's copy. The root hub is emulated:
//! `xhci_root_ctrl_start` answers the standard and hub requests from the port registers, and
//! a port status change event completes the root hub's interrupt transfer.
//!
//! Every entry runs under the kernel lock, as the C's: the soft interrupt is established
//! without `IPL_MPSAFE` and the pipe methods are called from process context or from it. The
//! hard interrupt ([`xhci_intr`], established `IPL_MPSAFE` by the front end) reads and writes
//! only registers and atomics and schedules the soft interrupt.
//!
//! ## Deviations
//! - `xhci_detach` gathers the transfers the controller holds before
//!   `config_detach_children` (whose pipe closes abort them and forget their TDs) and waits
//!   for their abort tasks (`usb_rem_wait_task`) after it, before it aborts the command ring
//!   and frees the rings: the C goes straight to `xhci_command_abort`, and its closes only
//!   `usb_rem_task`, so a timeout's `xhci_timeout_task` queued or running then can reach the
//!   freed rings (`docs/OPENBSD_BUGS.md` row 153, fixed).
//! - `XHCI_DEBUG` is not in GENERIC: the `DPRINTF`s, `xhci_dump_trb`, `xhci_cmd_noop` and the
//!   debug blocks of `xhci_init`, `xhci_config` and `xhci_setaddr` are absent, as in a kernel
//!   built without it.
//! - `struct pool *xhcixfer`, `malloc`ed by the first `xhci_init`, is the static
//!   [`XHCIXFER`] (`TypedPool<UsbdXfer>`, `pool_init`'s name and level kept, as `vmstat -m`
//!   shows it); the C's "unable to allocate pool descriptor" path cannot happen. Its items
//!   are the core's `UsbdXfer`: the C's `struct xhci_xfer` tail lives in the pipe (below).
//! - `xhci_pipe.halted` holds a `UsbdStatus`: `USBD_NORMAL_COMPLETION` for the C's 0 (not
//!   halted) and `USBD_IN_PROGRESS` for the C's literal 1 (as LZ's port).
//! - `xhci_context_setup` returns `EINVAL` for an unknown speed where the C returns
//!   `USBD_INVAL` through its `int`; the callers only test for nonzero. `xhci_command_abort`
//!   returns `false` where the C returns 1 (timeout). `xhci_ring_produce` cannot fail, so
//!   `xhci_command_submit`'s `EAGAIN` for a NULL TRB is gone; with the rings not set up (a
//!   detached controller) a command answers `EIO`.
//! - `usbd_dma_contig_alloc` asks `hal` for the whole buffer in one call with `nowait`
//!   false: the C maps its memory with `BUS_DMA_NOWAIT`, which fails whenever another CPU
//!   holds `kernel_map`'s lock at that instant (the reaper freeing a u-area without the
//!   kernel lock), so a pipe's open failed with `USBD_IOERROR` and an `open(2)` of
//!   `/dev/wsmouseN` returned `EIO` about once in 300 boots (`docs/OPENBSD_BUGS.md` row 9,
//!   fixed in LZ's port and carried here). Every caller runs in process context (the attach,
//!   a pipe's open), where `malloc(M_WAITOK)` already sleeps; `hal`'s one `nowait` flag
//!   covers the allocation and the mapping, so the allocation may wait for memory too.
//! - `xhci_root_ctrl_start` copies at most the transfer's buffer (`min(wLength, length)`)
//!   and at most the descriptor's own size: past 30 ports the C's `hubd.bDescLength`
//!   (`USB_HUB_DESCRIPTOR_SIZE` plus the ports plus one) passes `sizeof(hubd)` and its
//!   `memcpy` reads past the local, and the configuration descriptor's type is written at
//!   byte 1 of the reply for a `wLength` of 0 (through NULL) or 1 (`docs/OPENBSD_BUGS.md`
//!   row 149; LZ's port fixed the first). The reply is built in a local buffer and copied;
//!   string descriptors in a local `usb_string_descriptor_t`.
//! - A zero-length bulk or interrupt transfer (`docs/OPENBSD_BUGS.md` row 150, fixed): the
//!   C queues a chain TRB of no data before its zero-length TD but counts neither in its
//!   free TRB check's `ntrb`, overrunning a ring with one TRB left, and leaves `xx->index`
//!   at -2, which its `xhci_xfer_done` writes as `pending_xfers[-2]`. Here both TRBs are
//!   counted and the transfer is held by its chain TRB, where the C's `pending_xfers[]`
//!   holds it; the zero-length TD's event still names no transfer, so the transfer ends by
//!   its timeout as in OpenBSD.
//! - `fls(ival)` (libkern) is `32 - ival.leading_zeros()`.
//! - A transfer ring's free TRB count (`docs/OPENBSD_BUGS.md` row 152, fixed): the C starts
//!   it at `ring.ntrb`, counting the link TRB, which `xhci_ring_produce` skips, so a pipe
//!   could hold 256 TRBs in flight on a lap of 255, and the last would overwrite the oldest
//!   (TRB and `pending_xfers[]` slot) before the controller consumed it; reachable by
//!   isochronous starts, which queue without waiting. Here the count is one lap,
//!   [`XFER_RING_TRBS`].
//! - A full-speed isochronous endpoint's interval (`docs/OPENBSD_BUGS.md` row 151, fixed):
//!   `bInterval` 14 to 16 (2^13 to 2^15 frames) converts to 16 to 18, which the C's
//!   `KASSERT(ival <= 15)` refuses only in a DIAGNOSTIC kernel and GENERIC writes into the
//!   endpoint context. Here it is clamped to 15 (2^15 * 125us, about 4 s), the field's
//!   largest value.
//! - U120, fixed (`docs/OPENBSD_BUGS.md` row 125): the C's control and isochronous pipes'
//!   `done` is `xhci_noop`, so a transfer the core completes without the controller (a
//!   polled synchronous transfer that timed out, `usbdi.c:337-356`; a bus found dying) kept
//!   its ring slots (`pending_xfers[]`) pointing at a transfer its caller then freed, and a
//!   late event of those TRBs completed freed memory. `xhci_abort_xfer`'s path for a stop
//!   command that fails left the same slots. Here every pipe's `done` forgets the
//!   transfer's TD when it is still in flight ([`UsbPipe::done`]'s contract); the slots
//!   hold a counted handle, so even before that no slot can name freed memory.
//!   The forget does not stop the endpoint (the C's `xhci_abort_xfer` does, outside polled
//!   mode): a polled transfer that timed out leaves its TRBs on the ring, and a late event
//!   of them names no transfer and is dropped, as one naming a slot of no TD. Their count
//!   is given back, so a lap of new TDs could reach them before the controller passed
//!   them, where the C kept them counted (and named the freed transfer); kept, to be
//!   closed with a stop of the endpoint in polled mode (HANDOFF's N12 list).
//! - The failure paths of `xhci_pipe_open` and `xhci_pipe_init` (`docs/OPENBSD_BUGS.md` row
//!   146, fixed): the C leaves `sdev->pipes[dci - 1]` pointing at the pipe the core then
//!   frees (an event of that endpoint is a use after free), keeps the transfer ring when
//!   `xhci_context_setup` fails, and, for a default pipe whose address command fails,
//!   disables the slot without freeing its contexts (a leak, and the DCBAA entry left set).
//!   Here the failed pipe's state and ring go, and a slot this open enabled is disabled
//!   with its contexts freed. Disabling the device's slot when one of its other endpoints
//!   fails to open is the C's, kept.
//! - Indexes the controller hands back (`docs/OPENBSD_BUGS.md` row 147, fixed): the C's
//!   `sc_sdevs[USB_MAX_DEVICES]` is indexed by a slot up to `sc_noslot`, which
//!   `xhci_config` clamps to `USB_MAX_DEVICES` (one past the array), and an event naming
//!   DCI 0 reads `pipes[-1]`. The table here has `USB_MAX_DEVICES + 1` entries and an event
//!   naming DCI 0 or above 31 is ignored, as one naming an unknown slot. A port change
//!   event naming a port whose bit lies past the root hub's status buffer sets nothing
//!   (row 148, fixed; the C writes past the transfer's buffer).
//! - A pipe opened on a device whose default pipe is not one of this controller's (the C
//!   reads its slot through a NULL pointer) is refused with `USBD_INVAL`.
//! - The registers stay mapped after a failed attach or a detach (`bus_space_unmap`): the
//!   core holds them for ever, as the leaked core of vio(4); the device window is not
//!   reused.
//!
//! ## Redesign
//! - N7.10a.x, written into the kernel beside `bsd`'s copy, which the image uses until the
//!   flip (the lane's flip X): over the kernel's USB core (`UsbBus`, `UsbPipe`, counted
//!   transfers), `hal`'s whole DMA buffers and `Mmio` registers, no `unsafe`.
//! - LZ's `xhci_softc` with the bus embedded first and the casts `(struct xhci_softc *)bus`
//!   -> [`Xhci`], leaked once by the front end; the bus is a counted `UsbdBus` whose methods
//!   ([`XhciBus`]) hold the `&'static` core, so neither needs the other's address.
//! - A device pipe's TRB table and its state's block are taken at the start of its open,
//!   `M_NOWAIT`, and their failure answers `USBD_NOMEM` with no slot enabled, as the C's
//!   `usbd_setup_pipe` allocates the whole `struct xhci_pipe` before the method's open.
//! - The C's six `usbd_pipe_methods` tables -> one [`XhciPipe`] per pipe, holding the core,
//!   which table it is ([`PipeKind`]), the slot and the DCI; the C's `struct xhci_pipe` tail
//!   (the ring, `pending_xfers[]`, `aborted_xfer`, `halted`, `free_trbs`, `skip`,
//!   `trb_processed[]`) is `xhcivar`'s `XhciPipeSt`, owned by its slot's table in the
//!   core's state (in a `malloc(9)` block of its own, `XhciPipeBox`: a one-element
//!   `MArray`, since the state's counted handles are not `Unpin` and an `MBox` lends no
//!   `&mut` to such a value) and found by slot and DCI as the C finds it from an event. Another
//!   device's slot (the default pipe's in `xhci_setaddr` and for a new endpoint, a high
//!   speed hub's for the TT) is read from that pipe's methods by `downcast_ref`
//!   (`UsbPipe: Any`, `docs/IDIOMS.md`'s row of a driver's object held by generic code as
//!   a trait object).
//! - LZ's `xhci_xfer` tail (`index`, `ntrb`, `zerotd`) -> the pipe's per-TRB table: the
//!   transfer's last TRB holds its counted handle, `ntrb` and `zerotd`, every other TRB of
//!   it the index of that last one, so an event's TRB leads to its transfer in at most one
//!   hop, O(1) as the C's `pending_xfers[idx]`. Forgetting a transfer whose last TRB is not
//!   known (its pipe's `done` after a completion the controller did not make, an isochronous
//!   start already in flight) scans the pipe's TDs in flight (`TdQueue`, at most
//!   `XHCI_MAX_XFER`, a handful in practice); the C reads `xx->index` from the transfer.
//!   `done` takes the lock and scans for the transfer's TD on every completion, the
//!   controller's (whose TD the event path forgot already: the scan finds nothing) and the
//!   others (U120): one lock pair per completion the C's `splusb` does not pay, kept for
//!   one path with no state to go stale (a marker of the transfer being completed would
//!   outlive a `usb_transfer_complete` that returns without calling `done`, and the pool
//!   reuses addresses).
//! - `splusb()` and the kernel lock -> one `Mutexed<XhciState>` at `IPL_SOFTUSB`. A
//!   command's sleep and the abort's are `msleep`s on it. The soft interrupt holds it for a
//!   run of events and lets it go to complete transfers, in batches of [`BATCH`] in event
//!   order (`IDIOMS` row 162: no guard across a callback), and at once after a skip (whose
//!   walk of the pipe's queue completes transfers); a transfer's start takes it once.
//! - `timeout_set(&xfer->timeout_handle, xhci_timeout, xfer)` -> `Timeout::set_shared` with
//!   the transfer's counted handle; `usb_init_task(&xfer->abort_task, ..., xfer)` the same.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::Ordering;

use hal::dev::dma::{DmaBuf, DmaReq, DmaSync};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::mem::pool::{AnyArc, PoolArc, TypedPool};
use hal::sync::sleep::wakeup;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::dev::usb::usb::{
    UC_BUS_POWERED, UC_SELF_POWERED, UDCLASS_HUB, UDESC_CONFIG, UDESC_DEVICE, UDESC_ENDPOINT,
    UDESC_INTERFACE, UDESC_OTHER_SPEED_CONFIGURATION, UDESC_SS_HUB, UDESC_STRING, UDPROTO_HSHUBMTT,
    UDPROTO_HSHUBSTT, UDS_SELF_POWERED, UDSUBCLASS_HUB, UE_BULK, UE_CONTROL, UE_DIR_IN,
    UE_INTERRUPT, UE_ISOCHRONOUS, UHD_PORT_IND, UHD_PWR_GANGED, UHD_PWR_INDIVIDUAL,
    UHF_C_BH_PORT_RESET, UHF_C_PORT_CONNECTION, UHF_C_PORT_ENABLE, UHF_C_PORT_LINK_STATE,
    UHF_C_PORT_OVER_CURRENT, UHF_C_PORT_RESET, UHF_C_PORT_SUSPEND, UHF_PORT_ENABLE,
    UHF_PORT_INDICATOR, UHF_PORT_POWER, UHF_PORT_RESET, UHF_PORT_SUSPEND, UICLASS_HUB,
    UIPROTO_HSHUBSTT, UISUBCLASS_HUB, UPS_C_BH_PORT_RESET, UPS_C_CONNECT_STATUS,
    UPS_C_OVERCURRENT_INDICATOR, UPS_C_PORT_CONFIG_ERROR, UPS_C_PORT_ENABLED,
    UPS_C_PORT_LINK_STATE, UPS_C_PORT_RESET, UPS_CURRENT_CONNECT_STATUS, UPS_FULL_SPEED,
    UPS_HIGH_SPEED, UPS_LOW_SPEED, UPS_OVERCURRENT_INDICATOR, UPS_PORT_ENABLED, UPS_PORT_POWER,
    UPS_PORT_POWER_SS, UPS_RESET, UR_CLEAR_FEATURE, UR_CLEAR_TT_BUFFER, UR_GET_CONFIG,
    UR_GET_DESCRIPTOR, UR_GET_INTERFACE, UR_GET_STATUS, UR_GET_TT_STATE, UR_RESET_TT,
    UR_SET_ADDRESS, UR_SET_CONFIG, UR_SET_DESCRIPTOR, UR_SET_FEATURE, UR_SET_INTERFACE, UR_STOP_TT,
    UR_SYNCH_FRAME, USB_CONFIG_DESCRIPTOR_SIZE, USB_CONTROL_ENDPOINT, USB_DEVICE_DESCRIPTOR_SIZE,
    USB_ENDPOINT_DESCRIPTOR_SIZE, USB_HUB_DESCRIPTOR_SIZE, USB_INTERFACE_DESCRIPTOR_SIZE,
    USB_MAX_DEVICES, USB_RESUME_WAIT, USB_SPEED_FULL, USB_SPEED_HIGH, USB_SPEED_LOW,
    USB_SPEED_SUPER, UT_READ_CLASS_DEVICE, UT_READ_CLASS_OTHER, UT_READ_DEVICE, UT_READ_ENDPOINT,
    UT_READ_INTERFACE, UT_WRITE_CLASS_DEVICE, UT_WRITE_CLASS_OTHER, UT_WRITE_DEVICE,
    UT_WRITE_ENDPOINT, UT_WRITE_INTERFACE, UsbEndpointDescriptor, UsbEndpointSsCompDescriptor,
    UsbHubDescriptor, UsbStringDescriptor, ue_get_addr, ue_get_dir, ue_get_size, ue_get_trans,
    ue_get_xfertype, ugetw, ups_port_ls_set,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::autoconf::{config_activate_children, config_detach_children};
use crate::dev::device::{DVACT_POWERDOWN, DVACT_RESUME, DevRef};
use crate::dev::usb::usb::{usb_add_task, usb_rem_task, usb_rem_wait_task, usb_schedsoftintr};
use crate::dev::usb::usb_mem::usb_syncmem;
use crate::dev::usb::usb_subr::usb_delay_ms;
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USB_TASK_TYPE_ABORT, USBD_CANCELLED, USBD_FORCE_SHORT_XFER, USBD_IN_PROGRESS,
    USBD_INVAL, USBD_IOERROR, USBD_NOMEM, USBD_NORMAL_COMPLETION, USBD_NOT_STARTED, USBD_STALLED,
    USBD_TIMEOUT, UsbdStatus, splusb, usb_init_task, usb_transfer_complete, usbd_pipe_first,
    usbd_str,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, M_USBHC, PipeRef, USBREV_3_0, UsbBus, UsbPipe, UsbdBus, UsbdDevice, UsbdXfer,
    XferRef, usbd_xfer_isread, usbd_xfer_pool_get,
};
use crate::dev::usb::xhcireg::{
    XHCI_CMD_ADDRESS_DEVICE, XHCI_CMD_CONFIG_EP, XHCI_CMD_CRS, XHCI_CMD_CSS, XHCI_CMD_DISABLE_SLOT,
    XHCI_CMD_ENABLE_SLOT, XHCI_CMD_EVAL_CTX, XHCI_CMD_HCRST, XHCI_CMD_INTE, XHCI_CMD_NOOP,
    XHCI_CMD_RESET_EP, XHCI_CMD_RS, XHCI_CMD_SET_TR_DEQ, XHCI_CMD_STOP_EP, XHCI_CMDS_RING_ALIGN,
    XHCI_CODE_BABBLE, XHCI_CODE_MISSED_SRV, XHCI_CODE_RING_OVERRUN, XHCI_CODE_RING_UNDERRUN,
    XHCI_CODE_SHORT_XFER, XHCI_CODE_SPLITERR, XHCI_CODE_STALL, XHCI_CODE_SUCCESS, XHCI_CODE_TXERR,
    XHCI_CODE_XFER_STOPINV, XHCI_CODE_XFER_STOPPED, XHCI_CONFIG, XHCI_CONFIG_SLOTS_MASK,
    XHCI_CRCR_HI, XHCI_CRCR_LO, XHCI_CRCR_LO_CA, XHCI_CRCR_LO_CRR, XHCI_CRCR_LO_RCS,
    XHCI_DCBAA_ALIGN, XHCI_DCBAAP_HI, XHCI_DCBAAP_LO, XHCI_ERDP_LO_BUSY, XHCI_ERST_ALIGN,
    XHCI_ERST_BOUNDARY, XHCI_EVT_CMD_COMPLETE, XHCI_EVT_PORT_CHANGE, XHCI_EVT_XFER,
    XHCI_EVTS_RING_ALIGN, XHCI_HCCPARAMS, XHCI_HCSPARAMS2, XHCI_ICTX_ALIGN, XHCI_IMAN_INTR_ENA,
    XHCI_IMAN_INTR_PEND, XHCI_IMOD_DEFAULT, XHCI_OCTX_ALIGN, XHCI_PS_CCS, XHCI_PS_CEC,
    XHCI_PS_CLEAR, XHCI_PS_CSC, XHCI_PS_DR, XHCI_PS_LWS, XHCI_PS_OCA, XHCI_PS_OCC, XHCI_PS_PEC,
    XHCI_PS_PED, XHCI_PS_PLC, XHCI_PS_PP, XHCI_PS_PR, XHCI_PS_PRC, XHCI_PS_WRC, XHCI_RING_BOUNDARY,
    XHCI_SPAD_TABLE_ALIGN, XHCI_SPEED_FULL, XHCI_SPEED_HIGH, XHCI_SPEED_LOW, XHCI_SPEED_SUPER,
    XHCI_STS_CNR, XHCI_STS_EINT, XHCI_STS_HCH, XHCI_STS_HSE, XHCI_STS_RSS, XHCI_STS_SSS,
    XHCI_TRB_BSR, XHCI_TRB_CHAIN, XHCI_TRB_CYCLE, XHCI_TRB_DIR_IN, XHCI_TRB_IDT, XHCI_TRB_IOC,
    XHCI_TRB_ISP, XHCI_TRB_LINKSEG, XHCI_TRB_MAXSIZE, XHCI_TRB_SIA, XHCI_TRB_TRT_IN,
    XHCI_TRB_TRT_OUT, XHCI_TRB_TYPE_DATA, XHCI_TRB_TYPE_ISOCH, XHCI_TRB_TYPE_LINK,
    XHCI_TRB_TYPE_MASK, XHCI_TRB_TYPE_NORMAL, XHCI_TRB_TYPE_SETUP, XHCI_TRB_TYPE_STATUS,
    XHCI_USBCMD, XHCI_USBSTS, XHCI_XFER_RING_ALIGN, XhciEpctx, XhciErseg, XhciInctx, XhciSctx,
    XhciTrb, xhci_doorbell, xhci_epctx_avg_trb_len, xhci_epctx_max_esit_payload,
    xhci_epctx_set_cerr, xhci_epctx_set_eptype, xhci_epctx_set_ival, xhci_epctx_set_maxb,
    xhci_epctx_set_mps, xhci_erdp_hi, xhci_erdp_lo, xhci_erstba_hi, xhci_erstba_lo, xhci_ersts_set,
    xhci_erstsz, xhci_hcc_pind, xhci_hcc_ppc, xhci_hcs2_spb_max, xhci_iman, xhci_imod,
    xhci_inctx_mask_dci, xhci_portsc, xhci_ps_get_pls, xhci_ps_set_pic, xhci_ps_set_pls,
    xhci_ps_speed, xhci_sctx_dci, xhci_sctx_hub, xhci_sctx_mtt, xhci_sctx_nports, xhci_sctx_rhport,
    xhci_sctx_route, xhci_sctx_speed, xhci_sctx_tt_hub_sid, xhci_sctx_tt_port_num,
    xhci_sctx_tt_think_time, xhci_trb_get_code, xhci_trb_get_ep, xhci_trb_get_slot, xhci_trb_intr,
    xhci_trb_isoc_tbc, xhci_trb_isoc_tlbpc, xhci_trb_len, xhci_trb_portid, xhci_trb_remain,
    xhci_trb_set_ep, xhci_trb_set_slot, xhci_trb_tdrem,
};
use crate::dev::usb::xhcivar::{
    NO_TD, TRB_SIZE, TdQueue, TrbSlot, XHCI_CMD_TIMEOUT, XHCI_MAX_CMDS, XHCI_MAX_EVTS,
    XHCI_MAX_XFER, XHCI_NOCSS, Xhci, XhciHw, XhciPipeBox, XhciPipeSt, XhciRing, XhciScratchpad,
    XhciSoftDev, XhciState,
};
use crate::time::clock::delay;
use crate::time::timeout::KCLOCK_NONE;

/// `TRB_PROCESSED_NO`: an isochronous TRB the controller has not reported.
const TRB_PROCESSED_NO: u8 = 0;
/// `TRB_PROCESSED_YES`.
const TRB_PROCESSED_YES: u8 = 1;
/// `TRB_PROCESSED_SHORT`.
const TRB_PROCESSED_SHORT: u8 = 2;

/// `XHCI_INTR_ENDPT`: the root hub's interrupt endpoint.
const XHCI_INTR_ENDPT: u8 = 1;

/// The completions the soft interrupt gathers under its lock before it lets the lock go to
/// run them (the C runs each at once, with nothing held).
pub const BATCH: usize = 8;

/// Which of the C's six method tables a pipe has (`xhci_root_ctrl_methods`, ...; bulk and
/// interrupt share one shape).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeKind {
    /// `xhci_root_ctrl_methods`.
    RootCtrl,
    /// `xhci_root_intr_methods`.
    RootIntr,
    /// `xhci_device_ctrl_methods`.
    Ctrl,
    /// `xhci_device_bulk_methods` and `xhci_device_intr_methods`.
    Generic,
    /// `xhci_device_isoc_methods`.
    Isoc,
}

/// `struct xhci_pipe`'s identity and methods: the controller, the table, the slot and the
/// DCI (`xhcivar`'s `XhciPipeSt` holds the rest, in the controller's state).
pub struct XhciPipe {
    /// The controller.
    sc: &'static Xhci,
    /// The method table.
    pub kind: PipeKind,
    /// `slot`: the device slot (0 for the root hub's pipes).
    pub slot: u8,
    /// `dci`: the device context index (0 for the root hub's pipes).
    pub dci: u8,
}

impl XhciPipe {
    /// A pipe of `sc` with the table `kind`, on `slot` and `dci`.
    fn new(sc: &'static Xhci, kind: PipeKind, slot: u8, dci: u8) -> Self {
        Self {
            sc,
            kind,
            slot,
            dci,
        }
    }
}

/// `xhci_bus_methods`: the bus's methods, holding the controller.
pub struct XhciBus(pub &'static Xhci);

/// What the soft interrupt does with the lock let go, in event order.
enum Act {
    /// `xhci_xfer_done(x)`: its TD is forgotten already.
    Done(XferRef),
    /// The aborted transfer's `xhci_xfer_done` and `wakeup(xp)` (`XHCI_CMD_SET_TR_DEQ`).
    DoneWake(XferRef, *const XhciPipeSt),
    /// `xhci_skip_all`: the pipe's queue completed up to its last transfer.
    SkipAll(PipeRef, u8, u8),
    /// An isochronous transfer's end with `skip` set: the queue before it completed, then it.
    IsocSkip(PipeRef, XferRef, u8, u8),
    /// A port change: the root hub's interrupt transfer completed.
    Port(XferRef),
}

/// `xhcixfer`: every xHCI controller's transfers (`pool_init(.., "xhcixfer", ..)`).
pub static XHCIXFER: TypedPool<UsbdXfer> = TypedPool::new();

/// The pipe methods of `p` when they are this driver's (`(struct xhci_pipe *)pipe`).
fn xhci_pipe_of(p: &PipeRef) -> Option<&XhciPipe> {
    let ops: &dyn Any = p.ops();
    ops.downcast_ref::<XhciPipe>()
}

/// The slot of `dev`, read from its default pipe (`((struct xhci_pipe *)dev->default_pipe)
/// ->slot`); `None` when it has none of this driver's.
fn xhci_dev_slot(dev: &UsbdDevice) -> Option<u8> {
    let p = dev.default_pipe()?;
    xhci_pipe_of(&p).map(|xp| xp.slot)
}

/// `usbd_dma_contig_alloc(bus, dma, kvap, size, alignment, boundary)`: one zeroed coherent
/// buffer of `size` bytes, synced for the controller (row 9: allowed to wait).
fn usbd_dma_contig_alloc(
    sc: &Xhci,
    size: usize,
    align: usize,
    boundary: usize,
) -> Result<DmaBuf, Errno> {
    let req = DmaReq {
        size,
        align,
        boundary,
        range: None,
        nowait: false,
        zero: true,
        coherent: true,
        nocache: false,
        dma64: sc.ac64,
    };
    let buf = DmaBuf::alloc(sc.dmat.memory(), &req)?;
    buf.sync(0, size, DmaSync::PREREAD | DmaSync::PREWRITE);
    Ok(buf)
}

/// `usbd_dma_contig_free(bus, dma)`: synced back, then freed by the drop.
fn usbd_dma_contig_free(buf: DmaBuf) {
    buf.sync(0, buf.len(), DmaSync::POSTREAD | DmaSync::POSTWRITE);
    drop(buf);
}

/// `xhci_init(sc)`: the controller reset, the transfer pool, the DCBAA, the command and
/// event rings, the segment table and the scratchpad, and the bus made; the C's errors.
/// The front end attaches usb(4) to [`Xhci::bus`] next, then calls [`xhci_config`].
pub fn xhci_init(sc: &'static Xhci) -> Result<(), Errno> {
    printf(format_args!(
        ", xHCI {:x}.{:x}\n",
        sc.version >> 8,
        sc.version & 0xff
    ));

    let bus =
        UsbdBus::alloc(Box::new(XhciBus(sc)), sc.dmat, sc.ac64, USBREV_3_0).ok_or(Errno::ENOMEM)?;
    if sc.bus.set(bus).is_err() {
        return Err(Errno::EBUSY);
    }

    xhci_reset(sc)?;

    // The first controller makes the pool; a later one finds it made.
    let _ = XHCIXFER.init_recorded(IPL_SOFTUSB, 0, "xhcixfer");

    let noslot = sc.noslot.load(Ordering::Relaxed) as usize;

    // Setup Device Context Base Address Array.
    let dcbaa = usbd_dma_contig_alloc(
        sc,
        (noslot + 1) * size_of::<u64>(),
        XHCI_DCBAA_ALIGN,
        sc.pagesize as usize,
    )
    .map_err(|_| Errno::ENOMEM)?;

    // Setup command ring.
    let cmd = match xhci_ring_alloc(sc, XHCI_MAX_CMDS, XHCI_CMDS_RING_ALIGN, true) {
        Ok(r) => r,
        Err(e) => {
            printf(format_args!(
                "{}: could not allocate command ring.\n",
                sc.xname()
            ));
            usbd_dma_contig_free(dcbaa);
            return Err(e);
        }
    };

    // Setup one event ring and its segment table (ERST).
    let evt = match xhci_ring_alloc(sc, XHCI_MAX_EVTS, XHCI_EVTS_RING_ALIGN, false) {
        Ok(r) => r,
        Err(e) => {
            printf(format_args!(
                "{}: could not allocate event ring.\n",
                sc.xname()
            ));
            xhci_ring_free(cmd);
            usbd_dma_contig_free(dcbaa);
            return Err(e);
        }
    };

    // Allocate the required entry for the segment table.
    let Ok(mut erst) = usbd_dma_contig_alloc(
        sc,
        size_of::<XhciErseg>(),
        XHCI_ERST_ALIGN,
        XHCI_ERST_BOUNDARY,
    ) else {
        printf(format_args!(
            "{}: could not allocate segment table.\n",
            sc.xname()
        ));
        xhci_ring_free(evt);
        xhci_ring_free(cmd);
        usbd_dma_contig_free(dcbaa);
        return Err(Errno::ENOMEM);
    };

    // Set our ring address and size in its corresponding segment.
    erst.write(
        0,
        XhciErseg {
            er_addr: evt.paddr(),
            er_size: XHCI_MAX_EVTS as u32,
            er_rsvd: 0,
        },
    );
    erst.sync(
        0,
        size_of::<XhciErseg>(),
        DmaSync::PREREAD | DmaSync::PREWRITE,
    );

    let mut hw = XhciHw {
        dcbaa,
        cmd,
        evt,
        erst,
        spad: None,
    };

    // Get the number of scratch pages and configure them if necessary.
    let npage = xhci_hcs2_spb_max(sc.xread4(XHCI_HCSPARAMS2)) as usize;
    if npage > 0 && xhci_scratchpad_alloc(sc, &mut hw, npage).is_err() {
        printf(format_args!(
            "{}: could not allocate scratchpad.\n",
            sc.xname()
        ));
        usbd_dma_contig_free(hw.erst);
        xhci_ring_free(hw.evt);
        xhci_ring_free(hw.cmd);
        usbd_dma_contig_free(hw.dcbaa);
        return Err(Errno::ENOMEM);
    }

    sc.st.lock().hw = Some(hw);
    Ok(())
}

/// `xhci_config(sc)`: the slots, the DCBAA, the command ring, the event ring's segment table
/// and dequeue pointer programmed, the saved state restored, interrupts on and the
/// controller started.
pub fn xhci_config(sc: &Xhci) {
    // Make sure to program a number of device slots we can handle.
    let noslot = sc
        .noslot
        .load(Ordering::Relaxed)
        .min(USB_MAX_DEVICES as i32);
    sc.noslot.store(noslot, Ordering::Relaxed);
    let hcr = sc.xoread4(XHCI_CONFIG) & !XHCI_CONFIG_SLOTS_MASK;
    sc.xowrite4(XHCI_CONFIG, hcr | noslot as u32);

    let (dcbaa, cmd, erst, evt) = {
        let st = sc.st.lock();
        let Some(hw) = st.hw.as_ref() else {
            return;
        };
        (
            hw.dcbaa.seg().addr,
            hw.cmd.paddr(),
            hw.erst.seg().addr,
            hw.evt.paddr(),
        )
    };

    // Set the device context base array address.
    sc.xowrite4(XHCI_DCBAAP_LO, dcbaa as u32);
    sc.xowrite4(XHCI_DCBAAP_HI, (dcbaa >> 32) as u32);

    // Set the command ring address.
    sc.xowrite4(XHCI_CRCR_LO, (cmd as u32) | XHCI_CRCR_LO_RCS);
    sc.xowrite4(XHCI_CRCR_HI, (cmd >> 32) as u32);

    // Set the ERST count number to 1, since we use only one event ring.
    sc.xrwrite4(xhci_erstsz(0), xhci_ersts_set(1));

    // Set the segment table address.
    sc.xrwrite4(xhci_erstba_lo(0), erst as u32);
    sc.xrwrite4(xhci_erstba_hi(0), (erst >> 32) as u32);

    // Set the ring dequeue address.
    sc.xrwrite4(xhci_erdp_lo(0), evt as u32);
    sc.xrwrite4(xhci_erdp_hi(0), (evt >> 32) as u32);

    // If we successfully saved the state during suspend, restore it here. Otherwise some
    // Intel controllers don't function correctly after resume.
    if sc.saved_state.load(Ordering::Relaxed) {
        sc.xowrite4(XHCI_USBCMD, XHCI_CMD_CRS); // Restore state
        let mut hcr = sc.xoread4(XHCI_USBSTS);
        for _ in 0..100 {
            xhci_delay_ms(sc, 1);
            hcr = sc.xoread4(XHCI_USBSTS) & XHCI_STS_RSS;
            if hcr == 0 {
                break;
            }
        }
        if hcr != 0 {
            printf(format_args!("{}: restore state timeout\n", sc.xname()));
        }
        sc.saved_state.store(false, Ordering::Relaxed);
    }

    // Enable interrupts.
    let hcr = sc.xrread4(xhci_iman(0));
    sc.xrwrite4(xhci_iman(0), hcr | XHCI_IMAN_INTR_ENA);

    // Set default interrupt moderation.
    sc.xrwrite4(xhci_imod(0), XHCI_IMOD_DEFAULT);

    // Allow event interrupt and start the controller.
    sc.xowrite4(XHCI_USBCMD, XHCI_CMD_INTE | XHCI_CMD_RS);
}

/// `xhci_detach(self, flags)`: the children detached, the controller stopped and its
/// registers cleared, its DMA memory freed.
pub fn xhci_detach(sc: &Xhci, dev: &DevRef, flags: i32) -> Result<(), Errno> {
    // Gathered before the children go: their pipes' closes abort what is in flight and
    // forget its TDs, but only take a queued abort task off its queue, never wait for one
    // already running (row 153).
    let held = xhci_abort_tasks(sc);
    if let Err(rv) = config_detach_children(dev, flags) {
        printf(format_args!(
            "{}: error while detaching {}\n",
            sc.xname(),
            rv as i32
        ));
        return Err(rv);
    }

    xhci_wait_abort_tasks(held);

    // Since the hardware might already be gone, ignore the errors.
    xhci_command_abort(sc);

    let _ = xhci_reset(sc);

    xhci_clear_rings(sc);

    let hw = sc.st.lock().hw.take();
    if let Some(hw) = hw {
        if let Some(spad) = hw.spad {
            xhci_scratchpad_free(spad);
        }
        usbd_dma_contig_free(hw.erst);
        xhci_ring_free(hw.evt);
        xhci_ring_free(hw.cmd);
        usbd_dma_contig_free(hw.dcbaa);
    }
    Ok(())
}

/// The transfers the controller holds (one per TD in flight on a pipe's ring, and the one an
/// abort command stops), whose abort tasks `xhci_detach` waits for: their counted handles,
/// gathered under the state's lock before the children's pipes close (which empties the
/// TDs' queues), so each task can still be named once the rings' TDs are gone. Each
/// transfer once: the TDs' queue names each TD by its last TRB, which alone holds the
/// transfer, and the aborted transfer is left out of it when it is one of them.
fn xhci_abort_tasks(sc: &Xhci) -> Vec<XferRef> {
    let mut held: Vec<XferRef> = Vec::new();
    {
        let mut st = sc.st.lock();
        for sdev in st.sdevs.iter_mut() {
            for xp in sdev
                .pipes
                .iter_mut()
                .flatten()
                .filter_map(XhciPipeBox::get_mut)
            {
                let aborted = xp.aborted_xfer.clone();
                for n in 0..xp.tds.len() {
                    let Some(x) = xp
                        .tds
                        .get(n)
                        .and_then(|last| xp.trbs.get(last))
                        .and_then(|t| t.xfer.clone())
                    else {
                        continue;
                    };
                    if !aborted.as_ref().is_some_and(|a| XferRef::ptr_eq(a, &x)) {
                        held.push(x);
                    }
                }
                held.extend(aborted);
            }
        }
    }
    held
}

/// The abort tasks of `held` ([`xhci_abort_tasks`]) taken off their queue and waited for,
/// after the children detached and before the command ring is aborted and the rings freed,
/// so no `xhci_timeout_task` runs on the controller once they are gone; the C waits for none
/// (`docs/OPENBSD_BUGS.md` row 153). No lock is held: a running task may need the state's.
fn xhci_wait_abort_tasks(held: Vec<XferRef>) {
    // Each handle dropped after its wait: the last one may free the transfer.
    for x in held {
        usb_rem_wait_task(&x.abort_task);
    }
}

/// The registers `xhci_detach` and `xhci_suspend` clear: interrupts off, the event ring's
/// dequeue pointer and segment table, the command ring and the DCBAA.
fn xhci_clear_rings(sc: &Xhci) {
    // Disable interrupts.
    sc.xrwrite4(xhci_imod(0), 0);
    sc.xrwrite4(xhci_iman(0), 0);

    // Clear the event ring address.
    sc.xrwrite4(xhci_erdp_lo(0), 0);
    sc.xrwrite4(xhci_erdp_hi(0), 0);

    sc.xrwrite4(xhci_erstba_lo(0), 0);
    sc.xrwrite4(xhci_erstba_hi(0), 0);

    sc.xrwrite4(xhci_erstsz(0), 0);

    // Clear the command ring address.
    sc.xowrite4(XHCI_CRCR_LO, 0);
    sc.xowrite4(XHCI_CRCR_HI, 0);

    sc.xowrite4(XHCI_DCBAAP_LO, 0);
    sc.xowrite4(XHCI_DCBAAP_HI, 0);
}

/// `xhci_activate(self, act)`.
pub fn xhci_activate(sc: &Xhci, dev: &DevRef, act: i32) -> Result<(), Errno> {
    match act {
        DVACT_RESUME => {
            if let Some(bus) = sc.bus() {
                bus.use_polling.set(bus.use_polling.get() + 1);
            }
            xhci_reinit(sc);
            if let Some(bus) = sc.bus() {
                bus.use_polling.set(bus.use_polling.get() - 1);
            }
            config_activate_children(dev, act)
        }
        DVACT_POWERDOWN => {
            let rv = config_activate_children(dev, act);
            xhci_suspend(sc);
            rv
        }
        _ => config_activate_children(dev, act),
    }
}

/// `usb_delay_ms(&sc->sc_bus, ms)`; before the bus exists (the reset in [`xhci_init`]) the
/// busy wait the bus would take while cold.
fn xhci_delay_ms(sc: &Xhci, ms: u32) {
    match sc.bus() {
        Some(bus) => usb_delay_ms(bus, ms),
        None => delay(ms * 1000),
    }
}

/// `xhci_reset(sc)`: the controller halted, then reset; `EIO` when the reset does not end.
pub fn xhci_reset(sc: &Xhci) -> Result<(), Errno> {
    sc.xowrite4(XHCI_USBCMD, 0); // Halt controller
    let mut hcr = 0;
    for _ in 0..100 {
        xhci_delay_ms(sc, 1);
        hcr = sc.xoread4(XHCI_USBSTS) & XHCI_STS_HCH;
        if hcr != 0 {
            break;
        }
    }
    if hcr == 0 {
        printf(format_args!("{}: halt timeout\n", sc.xname()));
    }

    sc.xowrite4(XHCI_USBCMD, XHCI_CMD_HCRST);
    for _ in 0..100 {
        xhci_delay_ms(sc, 1);
        hcr = (sc.xoread4(XHCI_USBCMD) & XHCI_CMD_HCRST) | (sc.xoread4(XHCI_USBSTS) & XHCI_STS_CNR);
        if hcr == 0 {
            break;
        }
    }
    if hcr != 0 {
        printf(format_args!("{}: reset timeout\n", sc.xname()));
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `xhci_suspend(sc)`: the controller halted, its state saved (unless `XHCI_NOCSS`),
/// interrupts off and the rings' registers cleared.
pub fn xhci_suspend(sc: &Xhci) {
    sc.xowrite4(XHCI_USBCMD, 0); // Halt controller
    let mut hcr = 0;
    for _ in 0..100 {
        xhci_delay_ms(sc, 1);
        hcr = sc.xoread4(XHCI_USBSTS) & XHCI_STS_HCH;
        if hcr != 0 {
            break;
        }
    }
    if hcr == 0 {
        printf(format_args!("{}: halt timeout\n", sc.xname()));
        let _ = xhci_reset(sc);
        return;
    }

    // Some Intel controllers will not power down completely unless they have seen a save
    // state command. This in turn will prevent the SoC from reaching its lowest idle
    // state. So save the state here.
    if sc.flags & XHCI_NOCSS == 0 {
        sc.xowrite4(XHCI_USBCMD, XHCI_CMD_CSS); // Save state
        let mut hcr = sc.xoread4(XHCI_USBSTS);
        for _ in 0..100 {
            xhci_delay_ms(sc, 1);
            hcr = sc.xoread4(XHCI_USBSTS) & XHCI_STS_SSS;
            if hcr == 0 {
                break;
            }
        }
        if hcr != 0 {
            printf(format_args!("{}: save state timeout\n", sc.xname()));
            let _ = xhci_reset(sc);
            return;
        }
        sc.saved_state.store(true, Ordering::Relaxed);
    }

    xhci_clear_rings(sc);
}

/// `xhci_reinit(sc)`: reset, the command and event rings emptied, the resume wait, and
/// [`xhci_config`] again.
pub fn xhci_reinit(sc: &Xhci) {
    let _ = xhci_reset(sc);
    {
        let mut st = sc.st.lock();
        if let Some(hw) = st.hw.as_mut() {
            xhci_ring_reset(&mut hw.cmd, true);
            xhci_ring_reset(&mut hw.evt, false);
        }
    }

    // Renesas controllers, at least, need more time to resume.
    xhci_delay_ms(sc, USB_RESUME_WAIT);

    xhci_config(sc);
}

/// `xhci_intr(v)`: the hard interrupt; 1 when it was the controller's.
pub fn xhci_intr(sc: &Xhci) -> i32 {
    if sc.dead.load(Ordering::Relaxed) {
        return 0;
    }

    // If we get an interrupt while polling, then just ignore it.
    if sc.bus().is_some_and(|b| b.use_polling.get() != 0) {
        return 0;
    }

    xhci_intr1(sc)
}

/// `xhci_intr1(sc)`: the status read and acknowledged, the soft interrupt scheduled.
pub fn xhci_intr1(sc: &Xhci) -> i32 {
    let intrs = sc.xoread4(XHCI_USBSTS);
    if intrs == 0xffff_ffff {
        if let Some(bus) = sc.bus() {
            bus.dying.set(1);
        }
        sc.dead.store(true, Ordering::Relaxed);
        return 0;
    }

    if intrs & XHCI_STS_EINT == 0 {
        return 0;
    }

    let Some(bus) = sc.bus() else {
        // Not attached yet: the C's bus is the softc's own, here it is made by `xhci_init`.
        sc.xowrite4(XHCI_USBSTS, intrs);
        return 1;
    };
    bus.no_intrs.set(bus.no_intrs.get().wrapping_add(1));

    if intrs & XHCI_STS_HSE != 0 {
        printf(format_args!("{}: host system error\n", sc.xname()));
        bus.dying.set(1);
        sc.xowrite4(XHCI_USBSTS, intrs);
        return 1;
    }

    // Acknowledge interrupts
    sc.xowrite4(XHCI_USBSTS, intrs);
    let intrs = sc.xrread4(xhci_iman(0));
    sc.xrwrite4(xhci_iman(0), intrs | XHCI_IMAN_INTR_PEND);

    usb_schedsoftintr(bus);

    1
}

/// `xhci_poll(bus)`.
fn xhci_poll(sc: &Xhci) {
    if sc.xoread4(XHCI_USBSTS) != 0 {
        xhci_intr1(sc);
    }
}

/// `xhci_softintr(v)`: the event ring drained, unless the bus is dying.
fn xhci_softintr(sc: &'static Xhci) {
    let Some(bus) = sc.bus() else {
        return;
    };
    if bus.dying.get() != 0 {
        return;
    }

    bus.intr_context.set(bus.intr_context.get() + 1);
    xhci_event_dequeue(sc);
    bus.intr_context.set(bus.intr_context.get() - 1);
}

/// `xhci_event_dequeue(sc)`: every event the controller produced handled, in order, then the
/// ring's dequeue pointer written back. The state's lock is let go to complete transfers,
/// [`BATCH`] at a time and at once after a skip.
fn xhci_event_dequeue(sc: &'static Xhci) {
    let mut acts: [Option<Act>; BATCH] = [const { None }; BATCH];
    let mut n = 0;
    let mut st = sc.st.lock();
    while let Some(hw) = st.hw.as_mut()
        && let Some(i) = xhci_ring_consume(&mut hw.evt)
    {
        let trb = hw.evt.trb(i);
        let paddr = trb.trb_paddr;
        let status = trb.trb_status;
        let flags = trb.trb_flags;

        let act = match flags & XHCI_TRB_TYPE_MASK {
            XHCI_EVT_XFER => xhci_event_xfer(sc, &mut st, paddr, status, flags),
            XHCI_EVT_CMD_COMPLETE => {
                st.result_trb = trb;
                xhci_event_command(sc, &mut st, paddr)
            }
            XHCI_EVT_PORT_CHANGE => xhci_event_port_change(&mut st, paddr, status),
            // XHCI_EVT_HOST_CTRL: nothing yet, as the C ("TODO"); the others are ignored.
            _ => None,
        };
        let Some(act) = act else {
            continue;
        };
        let flush = matches!(act, Act::SkipAll(..) | Act::IsocSkip(..));
        acts[n] = Some(act);
        n += 1;
        if flush || n == BATCH {
            drop(st);
            xhci_apply(sc, &mut acts[..n]);
            n = 0;
            st = sc.st.lock();
        }
    }
    let paddr = st.hw.as_ref().map(|hw| hw.evt.deqptr());
    drop(st);
    xhci_apply(sc, &mut acts[..n]);

    if let Some(paddr) = paddr {
        sc.xrwrite4(xhci_erdp_lo(0), (paddr as u32) | XHCI_ERDP_LO_BUSY);
        sc.xrwrite4(xhci_erdp_hi(0), (paddr >> 32) as u32);
    }
}

/// The completions an event run gathered, run in order with no lock held.
fn xhci_apply(sc: &'static Xhci, acts: &mut [Option<Act>]) {
    for act in acts.iter_mut().filter_map(Option::take) {
        match act {
            Act::Done(x) => xhci_xfer_finish(&x),
            Act::DoneWake(x, xp) => {
                xhci_xfer_finish(&x);
                wakeup(xp);
            }
            Act::SkipAll(p, slot, dci) => {
                xhci_skip_all(sc, &p);
                xhci_set_skip(sc, slot, dci, false);
            }
            Act::IsocSkip(p, x, slot, dci) => {
                while let Some(skipxfer) = usbd_pipe_first(&p)
                    && !XferRef::ptr_eq(&skipxfer, &x)
                {
                    skipxfer.status.set(USBD_NORMAL_COMPLETION);
                    xhci_xfer_done(sc, &skipxfer);
                }
                xhci_set_skip(sc, slot, dci, false);
                xhci_xfer_syncmem(&x, x.length.get() as usize, true);
                x.status.set(USBD_NORMAL_COMPLETION);
                xhci_xfer_done(sc, &x);
            }
            Act::Port(x) => usb_transfer_complete(&x),
        }
    }
}

/// `xp->skip = v` for the pipe on `slot` and `dci`, if it is still open.
fn xhci_set_skip(sc: &Xhci, slot: u8, dci: u8, v: bool) {
    let mut st = sc.st.lock();
    if let Some(xp) = xhci_pipe_st(&mut st, usize::from(slot), usize::from(dci)) {
        xp.skip = v;
    }
}

/// `sc->sc_sdevs[slot].pipes[dci - 1]`, `None` for an index past the tables (row 147).
fn xhci_pipe_st(st: &mut XhciState, slot: usize, dci: usize) -> Option<&mut XhciPipeSt> {
    if dci == 0 || dci > 31 {
        return None;
    }
    st.sdevs.get_mut(slot)?.pipes[dci - 1].as_mut()?.get_mut()
}

/// `xhci_skip_all(xp)`: every transfer on the pipe's queue, up to the last one queued now,
/// completed with `USBD_NORMAL_COMPLETION` (those `xhci_xfer_done` starts are not skipped).
fn xhci_skip_all(sc: &Xhci, p: &PipeRef) {
    // Find the last transfer to skip, this is necessary as xhci_xfer_done() posts new
    // transfers which we don't want to skip.
    let last = {
        let q = p.lock();
        p.queue.last(&q).and_then(PoolArc::from_ref)
    };
    let Some(last) = last else {
        return;
    };
    loop {
        let Some(xfer) = usbd_pipe_first(p) else {
            return;
        };
        xfer.status.set(USBD_NORMAL_COMPLETION);
        xhci_xfer_done(sc, &xfer);
        if XferRef::ptr_eq(&xfer, &last) {
            return;
        }
    }
}

/// `xhci_event_xfer(sc, paddr, status, flags)`: a transfer event, under the state's lock;
/// what to complete once it is let go.
fn xhci_event_xfer(
    sc: &Xhci,
    st: &mut XhciState,
    paddr: u64,
    status: u32,
    flags: u32,
) -> Option<Act> {
    let slot = xhci_trb_get_slot(flags) as usize;
    let dci = xhci_trb_get_ep(flags) as usize;
    if slot > sc.noslot.load(Ordering::Relaxed) as usize {
        return None;
    }
    let xp = xhci_pipe_st(st, slot, dci)?;

    let code = xhci_trb_get_code(status);
    let mut remain = xhci_trb_remain(status);

    match code {
        XHCI_CODE_RING_UNDERRUN | XHCI_CODE_RING_OVERRUN => {
            return xp
                .skip
                .then(|| Act::SkipAll(xp.pipe.clone(), xp.slot, xp.dci));
        }
        XHCI_CODE_MISSED_SRV => {
            xp.skip = true;
            return None;
        }
        _ => {}
    }

    let trb_idx = xhci_trb_index(sc, &xp.ring, paddr)?;

    // The transfer: held by its last TRB, which every other TRB of it names.
    let last = match &xp.trbs[trb_idx] {
        s if s.xfer.is_some() => trb_idx,
        s if s.last != NO_TD => usize::from(s.last),
        _ => return None,
    };
    let xfer = xp.trbs[last].xfer.clone()?;

    if remain > xfer.length.get() {
        remain = xfer.length.get();
    }

    let xfertype = xp.xfertype;
    match xfertype {
        UE_BULK | UE_INTERRUPT | UE_CONTROL => {
            if xhci_event_xfer_generic(sc, st, &xfer, remain, trb_idx, last, code, slot, dci)? {
                return None;
            }
        }
        UE_ISOCHRONOUS => {
            let xp = xhci_pipe_st(st, slot, dci)?;
            match xhci_event_xfer_isoc(&xfer, xp, remain, trb_idx, last, code) {
                Isoc::Wait => return None,
                Isoc::Done => {}
                Isoc::Skip => {
                    return Some(Act::IsocSkip(xp.pipe.clone(), xfer, xp.slot, xp.dci));
                }
            }
        }
        t => kpanic(format_args!("xhci_event_xfer: unknown xfer type {t}")),
    }
    let xp = xhci_pipe_st(st, slot, dci)?;
    xhci_td_forget(xp, last);
    Some(Act::Done(xfer))
}

/// The index of the TRB at `paddr` on `ring`; `None`, with the C's line, when it is not one
/// of the ring's.
fn xhci_trb_index(sc: &Xhci, ring: &XhciRing, paddr: u64) -> Option<usize> {
    // The C's `int trb_idx = (paddr - ring->dma.paddr) / sizeof(struct xhci_trb)`.
    let idx = ((paddr.wrapping_sub(ring.paddr())) / TRB_SIZE as u64) as u32 as i32;
    match usize::try_from(idx) {
        Ok(i) if i < ring.ntrb => Some(i),
        _ => {
            printf(format_args!(
                "{}: wrong trb index ({}) max is {}\n",
                sc.xname(),
                idx as u32,
                ring.ntrb - 1
            ));
            None
        }
    }
}

/// `xhci_xfer_length_generic(xx, xp, trb_idx)`: the bytes the TD's normal and data TRBs
/// asked for, from its first TRB to `trb_idx`.
fn xhci_xfer_length_generic(xp: &XhciPipeSt, last: usize, trb_idx: usize) -> u32 {
    let ntrb = xp.ring.ntrb;
    let mut trb0 = (last + ntrb - usize::from(xp.trbs[last].ntrb)) % (ntrb - 1);
    let mut len = 0u32;
    loop {
        let ty = xp.ring.flags(trb0) & XHCI_TRB_TYPE_MASK;
        if ty == XHCI_TRB_TYPE_NORMAL || ty == XHCI_TRB_TYPE_DATA {
            len = len.wrapping_add(xhci_trb_len(xp.ring.status(trb0)));
        }
        if trb0 == trb_idx {
            break;
        }
        trb0 += 1;
        if trb0 == ntrb {
            trb0 = 0;
        }
    }
    len
}

/// `usb_syncmem(&xfer->dmabuf, 0, len, usbd_xfer_isread(xfer) ? POST/PRE...)`: `post`
/// after the controller's access, before it otherwise.
fn xhci_xfer_syncmem(xfer: &UsbdXfer, len: usize, post: bool) {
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

/// `xhci_event_xfer_generic(..)`: a control, bulk or interrupt transfer's event. `Some(true)`
/// is the C's 1 (wait for another event), `Some(false)` its 0 (the transfer is done), `None`
/// a pipe that went away.
#[allow(
    clippy::too_many_arguments,
    reason = "the C's arguments, one each, with the TD's last TRB the C reads from the xfer"
)]
fn xhci_event_xfer_generic(
    sc: &Xhci,
    st: &mut XhciState,
    xfer: &XferRef,
    remain: u32,
    trb_idx: usize,
    last: usize,
    code: u32,
    slot: usize,
    dci: usize,
) -> Option<bool> {
    match code {
        XHCI_CODE_SUCCESS => {
            let xp = xhci_pipe_st(st, slot, dci)?;
            if xfer.actlen.get() == 0 {
                if remain != 0 {
                    xfer.actlen
                        .set(xhci_xfer_length_generic(xp, last, trb_idx).wrapping_sub(remain));
                } else {
                    xfer.actlen.set(xfer.length.get());
                }
            }
            if xfer.actlen.get() != 0 {
                xhci_xfer_syncmem(xfer, xfer.actlen.get() as usize, true);
            }
            xfer.status.set(USBD_NORMAL_COMPLETION);
        }
        XHCI_CODE_SHORT_XFER => {
            let xp = xhci_pipe_st(st, slot, dci)?;
            // Use values from the transfer TRB instead of the status TRB.
            if xfer.actlen.get() == 0 {
                xfer.actlen
                    .set(xhci_xfer_length_generic(xp, last, trb_idx).wrapping_sub(remain));
            }
            // If this is not the last TRB of a transfer, we should theoretically clear the
            // IOC at the end of the chain but the HC might have already processed it before
            // we had a chance to schedule the softinterrupt.
            if last != trb_idx {
                return Some(true);
            }
            if xfer.actlen.get() != 0 {
                xhci_xfer_syncmem(xfer, xfer.actlen.get() as usize, true);
            }
            xfer.status.set(USBD_NORMAL_COMPLETION);
        }
        XHCI_CODE_TXERR | XHCI_CODE_SPLITERR => {
            xfer.status.set(USBD_IOERROR);
        }
        XHCI_CODE_STALL | XHCI_CODE_BABBLE => {
            // Prevent any timeout to kick in.
            xfer.timeout_handle.del();
            usb_rem_task(&xfer.abort_task);

            // We need to report this condition for umass(4).
            let xp = xhci_pipe_st(st, slot, dci)?;
            xp.halted = if code == XHCI_CODE_STALL {
                USBD_STALLED
            } else {
                USBD_IOERROR
            };
            // Since the stack might try to start a new transfer as soon as a pending one
            // finishes, make sure the endpoint is fully reset before calling
            // usb_transfer_complete().
            xp.aborted_xfer = Some(xfer.clone());
            xhci_cmd_reset_ep_async(sc, st, slot as u8, dci as u8);
            return Some(true);
        }
        XHCI_CODE_XFER_STOPPED | XHCI_CODE_XFER_STOPINV
            if xhci_pipe_st(st, slot, dci)?
                .aborted_xfer
                .as_ref()
                .is_some_and(|a| XferRef::ptr_eq(a, xfer)) =>
        {
            // Endpoint stopped while processing a TD.
            return Some(true);
        }
        _ => {
            xfer.status.set(USBD_IOERROR);
            xhci_pipe_st(st, slot, dci)?.halted = USBD_IN_PROGRESS;
        }
    }
    Some(false)
}

/// What an isochronous event leaves to do.
enum Isoc {
    /// The C's 1: more TRBs of the transfer to come.
    Wait,
    /// The C's 0: the transfer is done.
    Done,
    /// Done, with the pipe's `skip` set: the transfers queued before it are completed first.
    Skip,
}

/// `xhci_event_xfer_isoc(xfer, xp, remain, trb_idx, code)`: the frame's length accounted.
fn xhci_event_xfer_isoc(
    xfer: &XferRef,
    xp: &mut XhciPipeSt,
    remain: u32,
    trb_idx: usize,
    last: usize,
    code: u32,
) -> Isoc {
    let ntrb = xp.ring.ntrb;
    xp.trbs[trb_idx].processed = if code == XHCI_CODE_SHORT_XFER {
        TRB_PROCESSED_SHORT
    } else {
        TRB_PROCESSED_YES
    };

    let mut trb0 = (last + ntrb - usize::from(xp.trbs[last].ntrb)) % (ntrb - 1);

    // Find the according frame index for this TRB.
    let mut frame_idx: usize = 0;
    while trb0 != trb_idx {
        if xp.ring.flags(trb0) & XHCI_TRB_TYPE_MASK == XHCI_TRB_TYPE_ISOCH {
            frame_idx += 1;
        }
        let was = trb0;
        trb0 += 1;
        if was == ntrb - 1 {
            trb0 = 0;
        }
    }

    let mut og = xfer.owned.lock();
    let mut skip_trb = false;

    // If we queued two TRBs for a frame and this is the second TRB, check if the first TRB
    // needs accounting since it might not have raised an interrupt in case of full data
    // received.
    if xp.ring.flags(trb_idx) & XHCI_TRB_TYPE_MASK == XHCI_TRB_TYPE_NORMAL {
        frame_idx = frame_idx.wrapping_sub(1);
        let prev = if trb_idx == 0 { ntrb - 2 } else { trb_idx - 1 };
        match xp.trbs[prev].processed {
            TRB_PROCESSED_NO => {
                let len = xhci_trb_len(xp.ring.status(prev)) as u16;
                if let Some(f) = og.frlengths.as_mut().and_then(|f| f.get_mut(frame_idx)) {
                    *f = len;
                }
            }
            TRB_PROCESSED_SHORT => skip_trb = true,
            _ => {}
        }
    }

    if !skip_trb {
        let add = xhci_trb_len(xp.ring.status(trb_idx)).wrapping_sub(remain) as u16;
        if let Some(f) = og.frlengths.as_mut().and_then(|f| f.get_mut(frame_idx)) {
            *f = f.wrapping_add(add);
            xfer.actlen
                .set(xfer.actlen.get().wrapping_add(u32::from(*f)));
        }
    }
    drop(og);

    if last != trb_idx {
        return Isoc::Wait;
    }

    if xp.skip {
        return Isoc::Skip;
    }

    xhci_xfer_syncmem(xfer, xfer.length.get() as usize, true);
    xfer.status.set(USBD_NORMAL_COMPLETION);
    Isoc::Done
}

/// `xhci_event_command(sc, paddr)`: a command's completion; the synchronous one woken, an
/// asynchronous one continued.
fn xhci_event_command(sc: &Xhci, st: &mut XhciState, paddr: u64) -> Option<Act> {
    let XhciState {
        hw, sdevs, cmd_trb, ..
    } = st;
    let hw = hw.as_mut()?;
    let trb_idx = xhci_trb_index(sc, &hw.cmd, paddr)?;

    hw.cmd.sync(trb_idx, DmaSync::POSTREAD | DmaSync::POSTWRITE);

    let flags = hw.cmd.flags(trb_idx);
    let slot = xhci_trb_get_slot(flags) as usize;
    let dci = xhci_trb_get_ep(flags) as usize;

    match flags & XHCI_TRB_TYPE_MASK {
        XHCI_CMD_RESET_EP => {
            let xp = sdev_pipe(sdevs, slot, dci)?;
            // Update the dequeue pointer past the last TRB.
            let deq = xp.ring.deqptr() | u64::from(xp.ring.toggle);
            xhci_command_async(sc, hw, xhci_cmd_set_tr_deq_trb(xp.slot, xp.dci, deq));
            None
        }
        XHCI_CMD_SET_TR_DEQ => {
            let xp = sdev_pipe(sdevs, slot, dci)?;
            let status = xp.halted;
            xp.halted = USBD_NORMAL_COMPLETION;
            let aborted = xp.aborted_xfer.clone()?;
            aborted.status.set(status);
            xhci_td_forget_xfer(xp, &aborted);
            let chan: *const XhciPipeSt = xp;
            Some(Act::DoneWake(aborted, chan))
        }
        XHCI_CMD_CONFIG_EP
        | XHCI_CMD_STOP_EP
        | XHCI_CMD_DISABLE_SLOT
        | XHCI_CMD_ENABLE_SLOT
        | XHCI_CMD_ADDRESS_DEVICE
        | XHCI_CMD_EVAL_CTX
        | XHCI_CMD_NOOP => {
            // All these commands are synchronous. If TRBs differ, this could be a delayed
            // result after we gave up waiting for the expected TRB due to timeout.
            if *cmd_trb == Some(trb_idx) {
                *cmd_trb = None;
                wakeup(sc.cmd_wchan());
            }
            None
        }
        _ => None,
    }
}

/// [`xhci_pipe_st`] over the slots' table alone (the rings borrowed apart).
fn sdev_pipe(sdevs: &mut MArray<XhciSoftDev>, slot: usize, dci: usize) -> Option<&mut XhciPipeSt> {
    if dci == 0 || dci > 31 {
        return None;
    }
    sdevs.get_mut(slot)?.pipes[dci - 1].as_mut()?.get_mut()
}

/// `xhci_event_port_change(sc, paddr, status)`: the root hub's interrupt transfer given the
/// port's change bit.
fn xhci_event_port_change(st: &mut XhciState, paddr: u64, status: u32) -> Option<Act> {
    if xhci_trb_get_code(status) != XHCI_CODE_SUCCESS {
        return None;
    }
    let xfer = st.intrxfer.clone()?;
    let port = xhci_trb_portid(paddr) as usize;
    let len = xfer.length.get() as usize;
    {
        let mut og = xfer.owned.lock();
        if let Some(d) = og.dmabuf.as_mut() {
            d.zero(0, len);
            // Row 132: a bit past the buffer is not set.
            if port / 8 < len {
                let b: u8 = d.read(port / 8);
                d.write(port / 8, b | (1 << (port % 8)));
            }
        }
    }
    xfer.actlen.set(xfer.length.get());
    xfer.status.set(USBD_NORMAL_COMPLETION);
    Some(Act::Port(xfer))
}

/// The TD whose last TRB is `last` forgotten: its TRBs freed, the queue of TDs in flight
/// without it, `aborted_xfer` cleared if it was this transfer (the table half of
/// `xhci_xfer_done`).
fn xhci_td_forget(xp: &mut XhciPipeSt, last: usize) {
    let ntrb_ring = xp.ring.ntrb;
    let slot = &mut xp.trbs[last];
    let Some(xfer) = slot.xfer.take() else {
        return;
    };
    let n = usize::from(slot.ntrb);
    let zerotd = usize::from(slot.zerotd);
    slot.ntrb = 0;
    slot.zerotd = 0;
    slot.last = NO_TD;

    if xp
        .aborted_xfer
        .as_ref()
        .is_some_and(|a| XferRef::ptr_eq(a, &xfer))
    {
        xp.aborted_xfer = None;
    }

    let mut i = last;
    for _ in 0..n {
        xp.trbs[i].last = NO_TD;
        if i == 0 {
            i = ntrb_ring - 1;
        }
        i -= 1;
    }
    xp.free_trbs += n + zerotd;

    if let Some(k) = (0..xp.tds.len()).find(|&k| xp.tds.get(k) == Some(last)) {
        xp.tds.remove(k);
    }
}

/// The TD of `xfer` forgotten if it is still in flight on the pipe (U120: a completion the
/// controller did not make); `true` when it was.
fn xhci_td_forget_xfer(xp: &mut XhciPipeSt, xfer: &XferRef) -> bool {
    let found = (0..xp.tds.len()).find_map(|k| {
        let last = xp.tds.get(k)?;
        xp.trbs[last]
            .xfer
            .as_ref()
            .is_some_and(|x| XferRef::ptr_eq(x, xfer))
            .then_some(last)
    });
    if xp
        .aborted_xfer
        .as_ref()
        .is_some_and(|a| XferRef::ptr_eq(a, xfer))
    {
        xp.aborted_xfer = None;
    }
    match found {
        Some(last) => {
            xhci_td_forget(xp, last);
            true
        }
        None => false,
    }
}

/// `xhci_xfer_done(xfer)` for a transfer whose TD is not forgotten yet (a skip): the TD
/// forgotten under the lock, then the completion.
fn xhci_xfer_done(sc: &Xhci, xfer: &XferRef) {
    if let Some(p) = xfer.pipe()
        && let Some(xpm) = xhci_pipe_of(&p)
    {
        let mut st = sc.st.lock();
        if let Some(xp) = xhci_pipe_st(&mut st, usize::from(xpm.slot), usize::from(xpm.dci)) {
            xhci_td_forget_xfer(xp, xfer);
        }
    }
    xhci_xfer_finish(xfer);
}

/// The rest of `xhci_xfer_done`: the timeout and the abort task taken off, the transfer
/// completed.
fn xhci_xfer_finish(xfer: &XferRef) {
    xfer.timeout_handle.del();
    usb_rem_task(&xfer.abort_task);
    usb_transfer_complete(xfer);
}

/// `xhci_ed2dci(ed)`: the Device Context Index of an endpoint (xHCI r1.1, 4.5.1).
pub fn xhci_ed2dci(ed: &UsbEndpointDescriptor) -> u8 {
    if ue_get_xfertype(ed.bmAttributes) == UE_CONTROL {
        return ue_get_addr(ed.bEndpointAddress) * 2 + 1;
    }
    let dir = u8::from(ue_get_dir(ed.bEndpointAddress) == UE_DIR_IN);
    ue_get_addr(ed.bEndpointAddress) * 2 + dir
}

/// `xhci_pipe_open(pipe)`: the root hub's two pipes get their tables; a device's default
/// pipe gets a new slot and its contexts; every device pipe its ring and endpoint context.
fn xhci_pipe_open(sc: &'static Xhci, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
    let ed = pipe.endpoint().edesc();
    let xfertype = ue_get_xfertype(ed.bmAttributes);
    let dev = pipe.device();

    if dev.bus().dying.get() != 0 {
        return Err(USBD_IOERROR);
    }

    // Root Hub
    if dev.depth.get() == 0 {
        let kind = match ed.bEndpointAddress {
            USB_CONTROL_ENDPOINT => PipeKind::RootCtrl,
            a if a == UE_DIR_IN | XHCI_INTR_ENDPT => PipeKind::RootIntr,
            _ => return Err(USBD_INVAL),
        };
        return Ok(Box::new(XhciPipe::new(sc, kind, 0, 0)));
    }

    // The C's `usbd_setup_pipe` allocates the whole `struct xhci_pipe` (its
    // `pending_xfers[]` and `trb_processed[]` inside) before this open, `M_NOWAIT`, and
    // answers `USBD_NOMEM`: the TRB table and the state's block, here, before a slot.
    let trbs =
        MArray::new(M_USBHC, M_NOWAIT, XHCI_MAX_XFER, |_| TrbSlot::new()).ok_or(USBD_NOMEM)?;
    let bx = XhciPipeBox::empty().ok_or(USBD_NOMEM)?;

    let mut slot = 0u8;
    let kind = match xfertype {
        UE_CONTROL => {
            // Get a slot and init the device's contexts. Since the control endpoint,
            // represented as the default pipe, is always opened first we are dealing with a
            // new device. Put a new slot in the ENABLED state.
            let noslot = sc.noslot.load(Ordering::Relaxed);
            if xhci_cmd_slot_control(sc, &mut slot, true).is_err()
                || slot == 0
                || i32::from(slot) > noslot
            {
                return Err(USBD_INVAL);
            }
            if xhci_softdev_alloc(sc, slot).is_err() {
                let _ = xhci_cmd_slot_control(sc, &mut slot, false);
                return Err(USBD_NOMEM);
            }
            PipeKind::Ctrl
        }
        UE_ISOCHRONOUS => PipeKind::Isoc,
        UE_BULK | UE_INTERRUPT => PipeKind::Generic,
        _ => return Err(USBD_INVAL),
    };
    let enabled = slot != 0;

    // Our USBD Bus Interface is pipe-oriented but for most of the operations we need to
    // access a device context, so keep track of the slot ID in every pipe.
    if slot == 0 {
        slot = xhci_dev_slot(dev).ok_or(USBD_INVAL)?;
    }
    let dci = xhci_ed2dci(&ed);

    if xhci_pipe_init(sc, pipe, slot, dci, xfertype, trbs, bx).is_err() {
        // Row 130: the C's slot disabling kept; the contexts of a slot this open enabled
        // freed with it.
        let _ = xhci_cmd_slot_control(sc, &mut slot, false);
        if enabled {
            xhci_softdev_free(sc, slot);
        }
        return Err(USBD_IOERROR);
    }

    Ok(Box::new(XhciPipe::new(sc, kind, slot, dci)))
}

/// `xhci_get_txinfo(sc, pipe)`: the maximum ESIT payload and the average TRB length.
pub fn xhci_get_txinfo(
    ed: &UsbEndpointDescriptor,
    esscd: Option<&UsbEndpointSsCompDescriptor>,
    speed: u8,
) -> u32 {
    let mps = ugetw(ed.wMaxPacketSize);
    let (mep, atl) = match ue_get_xfertype(ed.bmAttributes) {
        UE_CONTROL => (0, 8),
        UE_INTERRUPT | UE_ISOCHRONOUS => match esscd {
            Some(c) if speed >= USB_SPEED_SUPER => {
                let mep = u32::from(ugetw(c.wBytesPerInterval));
                (mep, mep)
            }
            _ => {
                let mep = (u32::from(ue_get_trans(mps)) + 1) * u32::from(ue_get_size(mps));
                (mep, mep)
            }
        },
        _ => (0, 0),
    };
    xhci_epctx_max_esit_payload(mep) | xhci_epctx_avg_trb_len(atl)
}

/// `fls(x)`: the index, from 1, of the highest bit set; 0 for 0.
const fn fls(x: u32) -> u32 {
    32 - x.leading_zeros()
}

/// `xhci_linear_interval(ed)`.
fn xhci_linear_interval(ed: UsbEndpointDescriptor) -> u32 {
    let ival = u32::from(ed.bInterval).clamp(1, 255);
    fls(ival) - 1
}

/// `xhci_exponential_interval(ed)`.
fn xhci_exponential_interval(ed: UsbEndpointDescriptor) -> u32 {
    let ival = u32::from(ed.bInterval).clamp(1, 16);
    ival - 1
}

/// `xhci_pipe_interval(pipe)`: the endpoint's interval as `2^ival * 125us` (xHCI r1.1,
/// 6.2.3.6), in the endpoint context's field.
pub fn xhci_pipe_interval(ed: &UsbEndpointDescriptor, speed: u8) -> u32 {
    let xfertype = ue_get_xfertype(ed.bmAttributes);
    let ival = if xfertype == UE_CONTROL || xfertype == UE_BULK {
        // Control and Bulk endpoints never NAKs.
        0
    } else {
        match speed {
            // Convert 1-2^(15)ms into 3-18
            USB_SPEED_FULL if xfertype == UE_ISOCHRONOUS => xhci_exponential_interval(*ed) + 3,
            // Convert 1-255ms into 3-10
            USB_SPEED_FULL | USB_SPEED_LOW => xhci_linear_interval(*ed) + 3,
            // Convert 1-2^(15) * 125us into 0-15
            _ => xhci_exponential_interval(*ed),
        }
    };
    // Row 135: a full-speed isochronous `bInterval` of 14 to 16 gives 16 to 18, past the
    // field's 15; the C's KASSERT stops only a DIAGNOSTIC kernel.
    xhci_epctx_set_ival(ival.min(15))
}

/// `xhci_pipe_maxburst(pipe)`.
pub fn xhci_pipe_maxburst(
    ed: &UsbEndpointDescriptor,
    esscd: Option<&UsbEndpointSsCompDescriptor>,
    speed: u8,
) -> u32 {
    let mps = ugetw(ed.wMaxPacketSize);
    let xfertype = ue_get_xfertype(ed.bmAttributes);
    let periodic = xfertype == UE_ISOCHRONOUS || xfertype == UE_INTERRUPT;
    match speed {
        USB_SPEED_HIGH if periodic => u32::from(ue_get_trans(mps)),
        USB_SPEED_SUPER if periodic => esscd.map_or(0, |c| u32::from(c.bMaxBurst)),
        _ => 0,
    }
}

/// `xhci_last_valid_dci(pipes, ignore)`: the slot context's field for the last endpoint
/// context in use, `ignore`'s DCI left out.
fn xhci_last_valid_dci(sdev: &XhciSoftDev, ignore: u8) -> u32 {
    // Find the last valid Endpoint Context.
    sdev.pipes
        .iter()
        .rev()
        .flatten()
        .filter_map(XhciPipeBox::get)
        .find(|p| p.dci != ignore)
        .map_or(0, |p| xhci_sctx_dci(u32::from(p.dci)))
}

/// What `xhci_context_setup` computes from the pipe and its device, before the state's
/// lock: the endpoint context's words and the slot context's.
struct CtxSetup {
    /// `ep_ctx->info_lo`.
    ep_info_lo: u32,
    /// `ep_ctx->info_hi`.
    ep_info_hi: u32,
    /// `ep_ctx->txinfo`.
    ep_txinfo: u32,
    /// `slot_ctx->info_lo`, the last valid DCI apart.
    sl_info_lo: u32,
    /// `slot_ctx->info_hi`.
    sl_info_hi: u32,
    /// `slot_ctx->tt`.
    sl_tt: u32,
}

/// `UHUB_IS_MTT(dev)`.
fn uhub_is_mtt(dev: &UsbdDevice) -> bool {
    dev.ddesc().bDeviceProtocol == UDPROTO_HSHUBMTT
}

/// The first half of `xhci_context_setup(sc, pipe)`: the route string, the root hub port,
/// the speed, the endpoint's words and the hub and TT bits; `EINVAL` for an unknown speed.
fn xhci_context_compute(pipe: &PipeRef) -> Result<CtxSetup, Errno> {
    let dev = pipe.device();
    let ep = pipe.endpoint();
    let ed = ep.edesc();
    let esscd = ep.esscd();
    let mps = ugetw(ed.wMaxPacketSize);
    let mut xfertype = ue_get_xfertype(ed.bmAttributes);

    // Calculate the Route String. Assume that there is no hub with more than 15 ports and
    // that they all have a depth < 6. See section 8.9 of USB 3.1 Specification for more
    // details.
    let mut route = 0u32;
    let mut hub: DeviceRef = dev.clone();
    loop {
        let Some(myhub) = hub.myhub.read().clone() else {
            break;
        };
        let depth = u32::from(myhub.depth.get());
        if depth == 0 {
            break;
        }
        let port = hub
            .powersrc
            .read()
            .as_ref()
            .map_or(0, |p| u32::from(p.portno));
        route |= port << (4 * (depth - 1));
        hub = myhub;
    }

    // Get Root Hub port
    let rhport = hub
        .powersrc
        .read()
        .as_ref()
        .map_or(0, |p| u32::from(p.portno));

    let speed = match dev.speed.get() {
        USB_SPEED_LOW => XHCI_SPEED_LOW,
        USB_SPEED_FULL => XHCI_SPEED_FULL,
        USB_SPEED_HIGH => XHCI_SPEED_HIGH,
        USB_SPEED_SUPER => XHCI_SPEED_SUPER,
        _ => return Err(Errno::EINVAL),
    };

    // Setup the endpoint context
    let cerr = if xfertype == UE_ISOCHRONOUS { 0 } else { 3 };
    let interval = xhci_pipe_interval(&ed, dev.speed.get());
    let maxb = xhci_pipe_maxburst(&ed, esscd.as_ref(), dev.speed.get());
    let txinfo = xhci_get_txinfo(&ed, esscd.as_ref(), dev.speed.get());
    if ed.bEndpointAddress & UE_DIR_IN != 0 || xfertype == UE_CONTROL {
        xfertype |= 0x4;
    }

    let mut s = CtxSetup {
        ep_info_lo: interval,
        ep_info_hi: xhci_epctx_set_mps(u32::from(ue_get_size(mps)))
            | xhci_epctx_set_maxb(maxb)
            | xhci_epctx_set_eptype(u32::from(xfertype))
            | xhci_epctx_set_cerr(cerr),
        ep_txinfo: txinfo,
        sl_info_lo: xhci_sctx_speed(speed) | xhci_sctx_route(route),
        sl_info_hi: xhci_sctx_rhport(rhport),
        sl_tt: 0,
    };

    // If we are opening the interrupt pipe of a hub, update its context before putting it
    // in the CONFIGURED state.
    if let Some(h) = dev.hub.read().as_ref() {
        let nports = h.ports.len() as u32;
        s.sl_info_lo |= xhci_sctx_hub(1);
        s.sl_info_hi |= xhci_sctx_nports(nports);
        if uhub_is_mtt(dev) {
            s.sl_info_lo |= xhci_sctx_mtt(1);
        }
        s.sl_tt |= xhci_sctx_tt_think_time(u32::from(h.ttthink.get()));
    }

    // If this is a Low or Full Speed device below an external High Speed hub, it needs
    // some TT love.
    if speed < XHCI_SPEED_HIGH
        && let Some(hsport) = dev.myhsport.read().clone()
        && let Some(hshub) = hsport.parent.read().clone()
    {
        let slot = xhci_dev_slot(&hshub).unwrap_or(0);
        if uhub_is_mtt(&hshub) {
            s.sl_info_lo |= xhci_sctx_mtt(1);
        }
        s.sl_tt |=
            xhci_sctx_tt_hub_sid(u32::from(slot)) | xhci_sctx_tt_port_num(u32::from(hsport.portno));
    }
    Ok(s)
}

/// The second half of `xhci_context_setup`, under the state's lock: the endpoint context,
/// the input control context and the slot context written into the device's input context.
fn xhci_context_write(sc: &Xhci, st: &mut XhciState, slot: u8, dci: u8, s: &CtxSetup) {
    let Some(sdev) = st.sdevs.get_mut(usize::from(slot)) else {
        return;
    };
    let Some(xp) = sdev.pipes[usize::from(dci) - 1]
        .as_ref()
        .and_then(XhciPipeBox::get)
    else {
        return;
    };
    let deqp = xp.ring.deqptr() | u64::from(xp.ring.toggle);
    let last = xhci_last_valid_dci(sdev, 0);
    let Some(ictx) = sdev.ictx.as_mut() else {
        return;
    };
    let cs = sc.ctxsize as usize;

    ictx.write(
        (usize::from(dci) + 1) * cs,
        XhciEpctx {
            info_lo: s.ep_info_lo,
            info_hi: s.ep_info_hi,
            deqp,
            txinfo: s.ep_txinfo,
            rsvd: [0; 3],
        },
    );

    // Unmask the new endpoint and the slot context.
    ictx.write(
        0,
        XhciInctx {
            drop_flags: 0,
            add_flags: xhci_inctx_mask_dci(u32::from(dci)) | xhci_inctx_mask_dci(0),
            rsvd: [0; 6],
        },
    );

    // Setup the slot context
    ictx.write(
        cs,
        XhciSctx {
            info_lo: last | s.sl_info_lo,
            info_hi: s.sl_info_hi,
            tt: s.sl_tt,
            state: 0,
            rsvd: [0; 4],
        },
    );

    ictx.sync(
        0,
        sc.pagesize as usize,
        DmaSync::PREREAD | DmaSync::PREWRITE,
    );
}

/// The TRBs a transfer ring of `XHCI_MAX_XFER` holds in flight: one lap, the link TRB apart
/// (`xhci_ring_produce` skips it). The C's `xp->free_trbs = xp->ring.ntrb` counts the link
/// (`docs/OPENBSD_BUGS.md` row 152), so a 256th TRB in flight would overwrite the oldest.
pub const XFER_RING_TRBS: usize = XHCI_MAX_XFER - 1;

/// `xhci_pipe_init(sc, pipe)`: the pipe's ring and state installed in its slot's table, its
/// contexts written and the controller told (Address Device with BSR for the default pipe,
/// Configure Endpoint for the others). On a failure the state and the ring go (row 146).
/// `trbs` and `bx` are the pipe's TRB table and its state's block, taken by the open.
fn xhci_pipe_init(
    sc: &Xhci,
    pipe: &PipeRef,
    slot: u8,
    dci: u8,
    xfertype: u8,
    trbs: MArray<TrbSlot>,
    bx: XhciPipeBox,
) -> Result<(), Errno> {
    let ring = xhci_ring_alloc(sc, XHCI_MAX_XFER, XHCI_XFER_RING_ALIGN, true)
        .map_err(|_| Errno::ENOMEM)?;
    let xp = bx.fill(XhciPipeSt {
        pipe: pipe.clone(),
        xfertype,
        slot,
        dci,
        ring,
        trbs,
        tds: TdQueue::new(),
        aborted_xfer: None,
        halted: USBD_NORMAL_COMPLETION,
        free_trbs: XFER_RING_TRBS,
        skip: false,
    });

    let setup = xhci_context_compute(pipe);
    let ictx = {
        let mut st = sc.st.lock();
        let Some(sdev) = st.sdevs.get_mut(usize::from(slot)) else {
            drop(st);
            xhci_pipe_st_free(xp);
            return Err(Errno::EINVAL);
        };
        let old = sdev.pipes[usize::from(dci) - 1].replace(xp);
        let ictx = sdev.ictx.as_ref().map(|b| b.seg().addr);
        if let Ok(s) = &setup {
            xhci_context_write(sc, &mut st, slot, dci, s);
        } else {
            let failed = xhci_pipe_st_take(&mut st, slot, dci);
            drop(st);
            if let Some(o) = old {
                xhci_pipe_st_free(o);
            }
            if let Some(xp) = failed {
                xhci_pipe_st_free(xp);
            }
            return Err(Errno::EINVAL);
        }
        drop(st);
        if let Some(o) = old {
            xhci_pipe_st_free(o);
        }
        ictx
    };

    let error = match ictx {
        None => Err(Errno::EIO),
        // If we are opening the default pipe, the Slot should be in the ENABLED state.
        // Issue an "Address Device" with BSR=1 to put the device in the DEFAULT state. We
        // cannot jump directly to the ADDRESSED state with BSR=0 because some Low/Full speed
        // devices won't accept a SET_ADDRESS command before we've read their device
        // descriptor.
        Some(ictx) if dci == 1 => xhci_cmd_set_address(sc, slot, ictx, XHCI_TRB_BSR),
        Some(ictx) => xhci_cmd_configure_ep(sc, slot, ictx),
    };

    if error.is_err() {
        let failed = xhci_pipe_st_take(&mut sc.st.lock(), slot, dci);
        if let Some(xp) = failed {
            xhci_pipe_st_free(xp);
        }
        return Err(Errno::EIO);
    }
    Ok(())
}

/// The pipe state on `slot` and `dci` taken out of its table (to be freed with no lock).
fn xhci_pipe_st_take(st: &mut XhciState, slot: u8, dci: u8) -> Option<XhciPipeBox> {
    st.sdevs
        .get_mut(usize::from(slot))?
        .pipes
        .get_mut(usize::from(dci).checked_sub(1)?)?
        .take()
}

/// A pipe state freed: its ring synced back and freed (`xhci_ring_free`), the rest dropped.
fn xhci_pipe_st_free(xp: XhciPipeBox) {
    if let Some(XhciPipeSt { ring, .. }) = xp.into_inner() {
        xhci_ring_free(ring);
    }
}

/// `xhci_pipe_close(pipe)`: the endpoint dropped from the device's context and the
/// controller told, its ring freed; the default pipe's close disables the slot and frees
/// its contexts.
fn xhci_pipe_close(sc: &Xhci, xpm: &XhciPipe) {
    // Root Hub
    if matches!(xpm.kind, PipeKind::RootCtrl | PipeKind::RootIntr) {
        return;
    }
    let (slot, dci) = (xpm.slot, xpm.dci);

    let ictx = {
        let mut st = sc.st.lock();
        let Some(sdev) = st.sdevs.get_mut(usize::from(slot)) else {
            return;
        };
        let last = xhci_last_valid_dci(sdev, dci);
        sdev.ictx.as_mut().map(|ictx| {
            let cs = sc.ctxsize as usize;
            // Mask the endpoint
            ictx.write(
                0,
                XhciInctx {
                    drop_flags: xhci_inctx_mask_dci(u32::from(dci)),
                    add_flags: 0,
                    rsvd: [0; 6],
                },
            );
            // Update last valid Endpoint Context
            let mut sctx: XhciSctx = ictx.read(cs);
            sctx.info_lo &= !xhci_sctx_dci(31);
            sctx.info_lo |= last;
            ictx.write(cs, sctx);
            // Clear the Endpoint Context
            ictx.write((usize::from(dci) + 1) * cs, XhciEpctx::default());
            ictx.sync(
                0,
                sc.pagesize as usize,
                DmaSync::PREREAD | DmaSync::PREWRITE,
            );
            ictx.seg().addr
        })
    };

    if let Some(ictx) = ictx {
        // An error clearing the endpoint is the C's DPRINTF.
        let _ = xhci_cmd_configure_ep(sc, slot, ictx);
    }

    let xp = xhci_pipe_st_take(&mut sc.st.lock(), slot, dci);
    if let Some(xp) = xp {
        xhci_pipe_st_free(xp);
    }

    // If we are closing the default pipe, the device is probably gone, so put its slot in
    // the DISABLED state.
    if dci == 1 {
        let mut s = slot;
        let _ = xhci_cmd_slot_control(sc, &mut s, false);
        xhci_softdev_free(sc, slot);
    }
}

/// `xhci_setaddr(dev, addr)`: the device moved from the DEFAULT to the ADDRESSED slot state
/// (needed for Low/Full speed devices; USB 3.1, 4.5.3); 0 or the C's error.
fn xhci_setaddr(sc: &Xhci, dev: &DeviceRef, _addr: i32) -> i32 {
    // Root Hub
    if dev.depth.get() == 0 {
        return 0;
    }
    let Some(p) = dev.default_pipe() else {
        return Errno::EINVAL as i32;
    };
    let Some(slot) = xhci_pipe_of(&p).map(|xp| xp.slot) else {
        return Errno::EINVAL as i32;
    };

    let s = match xhci_context_compute(&p) {
        Ok(s) => s,
        Err(e) => return e as i32,
    };
    let ictx = {
        let mut st = sc.st.lock();
        xhci_context_write(sc, &mut st, slot, 1, &s);
        st.sdevs
            .get(usize::from(slot))
            .and_then(|d| d.ictx.as_ref())
            .map(|b| b.seg().addr)
    };
    let Some(ictx) = ictx else {
        return Errno::EIO as i32;
    };
    match xhci_cmd_set_address(sc, slot, ictx, 0) {
        Ok(()) => 0,
        Err(e) => e as i32,
    }
}

/// `xhci_scratchpad_alloc(sc, npage)`: the scratchpad's table and pages, the table entered
/// in the DCBAA's first entry.
fn xhci_scratchpad_alloc(sc: &Xhci, hw: &mut XhciHw, npage: usize) -> Result<(), Errno> {
    let ps = sc.pagesize as usize;

    // Allocate the required entry for the table.
    let mut table = usbd_dma_contig_alloc(sc, npage * size_of::<u64>(), XHCI_SPAD_TABLE_ALIGN, ps)
        .map_err(|_| Errno::ENOMEM)?;

    // Allocate pages. XXX does not need to be contiguous.
    let Ok(pages) = usbd_dma_contig_alloc(sc, npage * ps, ps, 0) else {
        usbd_dma_contig_free(table);
        return Err(Errno::ENOMEM);
    };

    for i in 0..npage {
        table.write(i * size_of::<u64>(), pages.seg().addr + (i * ps) as u64);
    }
    table.sync(
        0,
        npage * size_of::<u64>(),
        DmaSync::PREREAD | DmaSync::PREWRITE,
    );

    // Entry 0 points to the table of scratchpad pointers.
    hw.dcbaa.write(0, table.seg().addr);
    hw.dcbaa
        .sync(0, size_of::<u64>(), DmaSync::PREREAD | DmaSync::PREWRITE);

    hw.spad = Some(XhciScratchpad {
        table,
        pages,
        npage,
    });
    Ok(())
}

/// `xhci_scratchpad_free(sc)`: the pages and the table freed (the DCBAA is freed with it by
/// the caller, `xhci_detach`, which cleared its register first).
fn xhci_scratchpad_free(spad: XhciScratchpad) {
    usbd_dma_contig_free(spad.pages);
    usbd_dma_contig_free(spad.table);
}

/// `xhci_ring_alloc(sc, ring, ntrb, alignment)`: a ring of `ntrb` TRBs, reset; `link` for
/// every ring but the event ring (`xhci_ring_reset`'s test).
fn xhci_ring_alloc(sc: &Xhci, ntrb: usize, align: usize, link: bool) -> Result<XhciRing, Errno> {
    let dma = usbd_dma_contig_alloc(sc, ntrb * TRB_SIZE, align, XHCI_RING_BOUNDARY)?;
    let mut ring = XhciRing {
        dma,
        ntrb,
        index: 0,
        toggle: XHCI_TRB_CYCLE,
    };
    xhci_ring_reset(&mut ring, link);
    Ok(ring)
}

/// `xhci_ring_free(sc, ring)`.
fn xhci_ring_free(ring: XhciRing) {
    usbd_dma_contig_free(ring.dma);
}

/// `xhci_ring_reset(sc, ring)`: emptied, the producer at its head with the cycle bit set;
/// with `link`, its last TRB a link back to its head.
pub fn xhci_ring_reset(ring: &mut XhciRing, link: bool) {
    let size = ring.ntrb * TRB_SIZE;
    ring.dma.zero(0, size);
    ring.index = 0;
    ring.toggle = XHCI_TRB_CYCLE;

    // Since all our rings use only one segment, at least for the moment, link their tail to
    // their head.
    if link {
        let head = ring.paddr();
        let last = ring.ntrb - 1;
        ring.set_trb(
            last,
            XhciTrb {
                trb_paddr: head,
                trb_status: 0,
                trb_flags: XHCI_TRB_TYPE_LINK | XHCI_TRB_LINKSEG | XHCI_TRB_CYCLE,
            },
        );
        ring.dma.sync(0, size, DmaSync::PREWRITE);
    } else {
        ring.dma.sync(0, size, DmaSync::PREREAD | DmaSync::PREWRITE);
    }
}

/// `xhci_ring_consume(sc, ring)`: the index of the next TRB the controller handed over,
/// `None` (the C's NULL) when its cycle bit says it has not.
pub fn xhci_ring_consume(ring: &mut XhciRing) -> Option<usize> {
    let i = ring.index;
    kassert!(i < ring.ntrb);

    ring.sync(i, DmaSync::POSTREAD);

    // Make sure this TRB can be consumed.
    if ring.toggle != ring.flags(i) & XHCI_TRB_CYCLE {
        return None;
    }

    ring.index += 1;
    if ring.index == ring.ntrb {
        ring.index = 0;
        ring.toggle ^= 1;
    }
    Some(i)
}

/// `xhci_ring_produce(sc, ring)`: the index of the next TRB to fill; the link TRB's chain
/// bit follows the TRB before it and its cycle bit flips when the producer wraps.
pub fn xhci_ring_produce(ring: &mut XhciRing) -> usize {
    kassert!(ring.index < ring.ntrb);
    let n = ring.ntrb;

    // Setup the link TRB after the previous TRB is done.
    if ring.index == 0 {
        let lnk = n - 1;
        let prev = n - 2;
        ring.sync(lnk, DmaSync::POSTREAD | DmaSync::POSTWRITE);
        let mut f = ring.flags(lnk) & !XHCI_TRB_CHAIN;
        if ring.flags(prev) & XHCI_TRB_CHAIN != 0 {
            f |= XHCI_TRB_CHAIN;
        }
        ring.set_flags(lnk, f);
        ring.sync(lnk, DmaSync::PREWRITE);
        ring.set_flags(lnk, f ^ XHCI_TRB_CYCLE);
        ring.sync(lnk, DmaSync::PREWRITE);
    }

    let i = ring.index;
    ring.index += 1;
    ring.sync(i, DmaSync::POSTREAD | DmaSync::POSTWRITE);

    // Toggle cycle state of the link TRB and skip it.
    if ring.index == n - 1 {
        ring.index = 0;
        ring.toggle ^= 1;
    }
    i
}

/// The TD a transfer's start is building: the C's `xx->index`, `xx->ntrb` and
/// `xx->zerotd`.
struct TdBuild {
    /// `xx->index`: the TRB that ends the transfer (the last `last == 1` TRB).
    last: Option<usize>,
    /// The last TRB of the chain, `pending_xfers[]`'s last entry for the transfer when no
    /// TRB ends it (a zero-length transfer, row 150: the C's `xx->index` stays -2).
    chain: Option<usize>,
    /// `xx->ntrb`.
    ntrb: u16,
    /// `xx->zerotd`.
    zerotd: u8,
}

impl TdBuild {
    /// None yet.
    const fn new() -> Self {
        Self {
            last: None,
            chain: None,
            ntrb: 0,
            zerotd: 0,
        }
    }
}

/// `xhci_xfer_get_trb(sc, xfer, &toggle, last)`: the index of the next TRB of the pipe's
/// ring for this transfer and the ring's cycle bit; `last` -1 a zero-length TD's TRB, 0 one
/// in a chain, 1 the end of one.
fn xhci_xfer_get_trb(xp: &mut XhciPipeSt, td: &mut TdBuild, last: i32) -> (usize, u32) {
    kassert!(xp.free_trbs >= 1);
    xp.free_trbs -= 1;
    let toggle = xp.ring.toggle;
    let index = xp.ring.index;

    match last {
        // This will be a zero-length TD.
        -1 => td.zerotd += 1,
        // This will be in a chain.
        0 => {
            td.chain = Some(index);
            td.ntrb += 1;
        }
        // This will terminate a chain.
        _ => {
            td.last = Some(index);
            td.ntrb += 1;
        }
    }
    let s = &mut xp.trbs[index];
    s.xfer = None;
    s.last = NO_TD;
    s.processed = TRB_PROCESSED_NO;

    (xhci_ring_produce(&mut xp.ring), toggle)
}

/// The TD built by a start recorded: its last TRB holds the transfer, every other TRB of it
/// the last's index, and it joins the pipe's TDs in flight.
///
/// A TD with no TRB that ends it (a zero-length transfer's chain TRB before its zero-length
/// TD, row 150) is held by its last chain TRB, as the C's `pending_xfers[]` holds it there:
/// an event naming that TRB finds the transfer, the zero-length TD's event finds none (the
/// C's "NULL xfer pointer"), and forgetting it gives back its TRBs and its zero-length TD's.
fn xhci_td_commit(xp: &mut XhciPipeSt, td: &TdBuild, xfer: &XferRef) {
    let Some(last) = td.last.or(td.chain) else {
        return;
    };
    let n = xp.ring.ntrb;
    let s = &mut xp.trbs[last];
    s.xfer = Some(xfer.clone());
    s.ntrb = td.ntrb;
    s.zerotd = td.zerotd;
    let mut i = last;
    for _ in 1..td.ntrb {
        if i == 0 {
            i = n - 1;
        }
        i -= 1;
        xp.trbs[i].last = last as u16;
    }
    xp.tds.push(last);
}

/// The last TRB of `xfer`'s TD in flight on the pipe (the C's `xx->index` when `xx->ntrb`
/// is not 0).
fn xhci_td_find(xp: &XhciPipeSt, xfer: &XferRef) -> Option<usize> {
    (0..xp.tds.len()).find_map(|k| {
        let last = xp.tds.get(k)?;
        xp.trbs[last]
            .xfer
            .as_ref()
            .is_some_and(|x| XferRef::ptr_eq(x, xfer))
            .then_some(last)
    })
}

/// A TRB of `xhci_command_submit`'s, in the C's three words.
const fn xhci_trb(paddr: u64, status: u32, flags: u32) -> XhciTrb {
    XhciTrb {
        trb_paddr: paddr,
        trb_status: status,
        trb_flags: flags,
    }
}

/// The produce half of `xhci_command_submit`: `trb0` copied onto the command ring with the
/// ring's cycle bit, its address and status first, its flags (the hand-over) last; the
/// index of the TRB.
fn xhci_command_produce(hw: &mut XhciHw, trb0: XhciTrb) -> usize {
    let flags = trb0.trb_flags | hw.cmd.toggle;
    let i = xhci_ring_produce(&mut hw.cmd);
    let off = XhciRing::trboff(i);
    hw.cmd.dma.write(off, trb0.trb_paddr);
    hw.cmd.dma.write(off + 8, trb0.trb_status);
    hw.cmd.sync(i, DmaSync::PREWRITE);
    hw.cmd.set_flags(i, flags);
    hw.cmd.sync(i, DmaSync::PREWRITE);
    i
}

/// `xhci_command_submit(sc, trb0, 0)`: an asynchronous command, under the state's lock,
/// answered by its completion event.
fn xhci_command_async(sc: &Xhci, hw: &mut XhciHw, trb0: XhciTrb) {
    xhci_command_produce(hw, trb0);
    sc.xdwrite4(xhci_doorbell(0), 0);
}

/// `xhci_command_submit(sc, trb0, timeout)` with a timeout: the command produced, the
/// doorbell rung and the completion waited for (`"xhcicmd"`); its result TRB, or the
/// sleep's error after the command ring is aborted, or `EIO` for an error code. The caller
/// holds `sc_cmd_lock` for writing.
fn xhci_command_submit(sc: &Xhci, trb0: XhciTrb, timeout: u64) -> Result<XhciTrb, Errno> {
    let mut st = sc.st.lock();
    kassert!(st.cmd_trb.is_none());
    let Some(hw) = st.hw.as_mut() else {
        return Err(Errno::EIO);
    };
    let i = xhci_command_produce(hw, trb0);

    st.cmd_trb = Some(i);
    sc.xdwrite4(xhci_doorbell(0), 0);
    if let Err(error) = st.sleep_nsec(sc.cmd_wchan(), PZERO, "xhcicmd", timeout) {
        // Just because the timeout expired this does not mean that the TRB isn't active
        // anymore! We could get an interrupt from this TRB later on and then wonder what to
        // do with it. We'd rather abort it.
        xhci_command_abort(sc);
        st.cmd_trb = None;
        return Err(error);
    }
    let result = st.result_trb;
    drop(st);

    if xhci_trb_get_code(result.trb_status) == XHCI_CODE_SUCCESS {
        return Ok(result);
    }
    Err(Errno::EIO)
}

/// `xhci_command_abort(sc)`: a running command ring stopped; `false` when it does not stop
/// in 250 ms (the C's 1).
fn xhci_command_abort(sc: &Xhci) -> bool {
    let reg = sc.xoread4(XHCI_CRCR_LO);
    if reg & XHCI_CRCR_LO_CRR == 0 {
        return true;
    }

    sc.xowrite4(XHCI_CRCR_LO, reg | XHCI_CRCR_LO_CA);
    sc.xowrite4(XHCI_CRCR_HI, 0);

    let mut reg = reg;
    for _ in 0..2500 {
        delay(100);
        reg = sc.xoread4(XHCI_CRCR_LO) & XHCI_CRCR_LO_CRR;
        if reg == 0 {
            break;
        }
    }

    if reg != 0 {
        printf(format_args!("{}: command ring abort timeout\n", sc.xname()));
        return false;
    }
    true
}

/// A synchronous command under `sc_cmd_lock`.
fn xhci_command_locked(sc: &Xhci, trb: XhciTrb) -> Result<XhciTrb, Errno> {
    let _w = sc.cmd_lock.write();
    xhci_command_submit(sc, trb, XHCI_CMD_TIMEOUT)
}

/// `xhci_cmd_configure_ep(sc, slot, addr)`.
fn xhci_cmd_configure_ep(sc: &Xhci, slot: u8, addr: u64) -> Result<(), Errno> {
    let trb = xhci_trb(
        addr,
        0,
        xhci_trb_set_slot(u32::from(slot)) | XHCI_CMD_CONFIG_EP,
    );
    xhci_command_locked(sc, trb).map(|_| ())
}

/// `xhci_cmd_stop_ep(sc, slot, dci)`.
fn xhci_cmd_stop_ep(sc: &Xhci, slot: u8, dci: u8) -> Result<(), Errno> {
    let trb = xhci_trb(
        0,
        0,
        xhci_trb_set_slot(u32::from(slot)) | xhci_trb_set_ep(u32::from(dci)) | XHCI_CMD_STOP_EP,
    );
    xhci_command_locked(sc, trb).map(|_| ())
}

/// `xhci_cmd_reset_ep_async(sc, slot, dci)`, under the state's lock.
fn xhci_cmd_reset_ep_async(sc: &Xhci, st: &mut XhciState, slot: u8, dci: u8) {
    let trb = xhci_trb(
        0,
        0,
        xhci_trb_set_slot(u32::from(slot)) | xhci_trb_set_ep(u32::from(dci)) | XHCI_CMD_RESET_EP,
    );
    if let Some(hw) = st.hw.as_mut() {
        xhci_command_async(sc, hw, trb);
    }
}

/// The TRB of `xhci_cmd_set_tr_deq_async(sc, slot, dci, addr)`.
const fn xhci_cmd_set_tr_deq_trb(slot: u8, dci: u8, addr: u64) -> XhciTrb {
    xhci_trb(
        addr,
        0,
        xhci_trb_set_slot(slot as u32) | xhci_trb_set_ep(dci as u32) | XHCI_CMD_SET_TR_DEQ,
    )
}

/// `xhci_cmd_slot_control(sc, slotp, enable)`: a slot enabled (its number in `slot`) or
/// `slot` disabled; `EIO` on any error.
fn xhci_cmd_slot_control(sc: &Xhci, slot: &mut u8, enable: bool) -> Result<(), Errno> {
    let flags = if enable {
        XHCI_CMD_ENABLE_SLOT
    } else {
        xhci_trb_set_slot(u32::from(*slot)) | XHCI_CMD_DISABLE_SLOT
    };
    let result = xhci_command_locked(sc, xhci_trb(0, 0, flags)).map_err(|_| Errno::EIO)?;
    if enable {
        *slot = xhci_trb_get_slot(result.trb_flags) as u8;
    }
    Ok(())
}

/// `xhci_cmd_set_address(sc, slot, addr, bsr)`.
fn xhci_cmd_set_address(sc: &Xhci, slot: u8, addr: u64, bsr: u32) -> Result<(), Errno> {
    let trb = xhci_trb(
        addr,
        0,
        xhci_trb_set_slot(u32::from(slot)) | XHCI_CMD_ADDRESS_DEVICE | bsr,
    );
    xhci_command_locked(sc, trb).map(|_| ())
}

/// `xhci_softdev_alloc(sc, slot)`: the device's input and output contexts (one page each),
/// the output context entered in the DCBAA.
fn xhci_softdev_alloc(sc: &Xhci, slot: u8) -> Result<(), Errno> {
    let ps = sc.pagesize as usize;

    // Setup input context. Even with 64 byte context size, it fits into the smallest
    // supported page size, so use that.
    let ictx = usbd_dma_contig_alloc(sc, ps, XHCI_ICTX_ALIGN, ps).map_err(|_| Errno::ENOMEM)?;

    // Setup output context
    let Ok(octx) = usbd_dma_contig_alloc(sc, ps, XHCI_OCTX_ALIGN, ps) else {
        usbd_dma_contig_free(ictx);
        return Err(Errno::ENOMEM);
    };
    let oaddr = octx.seg().addr;

    let mut st = sc.st.lock();
    let XhciState { hw, sdevs, .. } = &mut *st;
    let (Some(hw), Some(sdev)) = (hw.as_mut(), sdevs.get_mut(usize::from(slot))) else {
        drop(st);
        usbd_dma_contig_free(octx);
        usbd_dma_contig_free(ictx);
        return Err(Errno::EINVAL);
    };
    let old = core::mem::take(sdev);
    sdev.ictx = Some(ictx);
    sdev.octx = Some(octx);

    let off = usize::from(slot) * size_of::<u64>();
    hw.dcbaa.write(off, oaddr);
    hw.dcbaa
        .sync(off, size_of::<u64>(), DmaSync::PREREAD | DmaSync::PREWRITE);
    drop(st);
    xhci_softdev_drop(old);
    Ok(())
}

/// `xhci_softdev_free(sc, slot)`: the DCBAA entry cleared, the contexts freed and the slot's
/// state emptied.
fn xhci_softdev_free(sc: &Xhci, slot: u8) {
    let mut st = sc.st.lock();
    let XhciState { hw, sdevs, .. } = &mut *st;
    if let Some(hw) = hw.as_mut() {
        let off = usize::from(slot) * size_of::<u64>();
        if off < hw.dcbaa.len() {
            hw.dcbaa.write(off, 0u64);
            hw.dcbaa
                .sync(off, size_of::<u64>(), DmaSync::PREREAD | DmaSync::PREWRITE);
        }
    }
    let old = sdevs.get_mut(usize::from(slot)).map(core::mem::take);
    drop(st);
    if let Some(old) = old {
        xhci_softdev_drop(old);
    }
}

/// A slot's old state freed with no lock held: its pipes' rings and its contexts.
fn xhci_softdev_drop(sdev: XhciSoftDev) {
    let XhciSoftDev { ictx, octx, pipes } = sdev;
    for xp in pipes.into_iter().flatten() {
        xhci_pipe_st_free(xp);
    }
    if let Some(o) = octx {
        usbd_dma_contig_free(o);
    }
    if let Some(i) = ictx {
        usbd_dma_contig_free(i);
    }
}

/// `xhci_abort_xfer(xfer, status)`: the endpoint stopped and its dequeue pointer moved past
/// the transfer, which the `XHCI_CMD_SET_TR_DEQ` completion completes with `status`
/// (`"xhciab"`).
fn xhci_abort_xfer(sc: &Xhci, xpm: &XhciPipe, xfer: &XferRef, status: UsbdStatus) {
    let bus = xfer.device().bus();

    // XXX The stack should not call abort() in this case.
    if bus.dying.get() != 0 || xfer.status.get() == USBD_NOT_STARTED {
        xfer.status.set(status);
        xfer.timeout_handle.del();
        usb_rem_task(&xfer.abort_task);
        usb_transfer_complete(xfer);
        return;
    }

    // Transfer is already done.
    if xfer.status.get() != USBD_IN_PROGRESS {
        return;
    }

    // Prevent any timeout to kick in.
    xfer.timeout_handle.del();
    usb_rem_task(&xfer.abort_task);

    let (slot, dci) = (xpm.slot, xpm.dci);

    // Indicate that we are aborting this transfer.
    {
        let mut st = sc.st.lock();
        let Some(xp) = xhci_pipe_st(&mut st, usize::from(slot), usize::from(dci)) else {
            return;
        };
        xp.halted = status;
        xp.aborted_xfer = Some(xfer.clone());
    }

    // Stop the endpoint and wait until the hardware says so.
    if xhci_cmd_stop_ep(sc, slot, dci).is_err() {
        // Assume the device is gone.
        {
            let mut st = sc.st.lock();
            if let Some(xp) = xhci_pipe_st(&mut st, usize::from(slot), usize::from(dci)) {
                xp.halted = USBD_NORMAL_COMPLETION;
                xp.aborted_xfer = None;
            }
        }
        xfer.status.set(status);
        // The pipe's `done` forgets the TD (row 125; the C leaves it).
        usb_transfer_complete(xfer);
        return;
    }

    let mut st = sc.st.lock();
    let XhciState { hw, sdevs, .. } = &mut *st;
    let Some(xp) = sdev_pipe(sdevs, usize::from(slot), usize::from(dci)) else {
        return;
    };

    // The transfer was already completed when we stopped the endpoint, no need to move the
    // dequeue pointer past its TRBs.
    if xp.aborted_xfer.is_none() {
        xp.halted = USBD_NORMAL_COMPLETION;
        return;
    }

    // At this stage the endpoint has been stopped, so update its dequeue pointer past the
    // last TRB of the transfer. Note: This assumes that only one transfer per endpoint has
    // pending TRBs on the ring.
    let deq = xp.ring.deqptr() | u64::from(xp.ring.toggle);
    let chan: *const XhciPipeSt = xp;
    if let Some(hw) = hw.as_mut() {
        xhci_command_async(sc, hw, xhci_cmd_set_tr_deq_trb(slot, dci, deq));
    }
    if st
        .sleep_nsec(chan, PZERO, "xhciab", XHCI_CMD_TIMEOUT)
        .is_err()
    {
        drop(st);
        printf(format_args!("{}: timeout aborting transfer\n", sc.xname()));
    }
}

/// `xhci_timeout(addr)`: a transfer's timeout, from the softclock; its abort runs as an
/// abort task (directly when the bus is dying).
fn xhci_timeout(arg: &AnyArc) {
    let Some(xfer) = arg.downcast_ref::<UsbdXfer>() else {
        return;
    };
    if xfer.device().bus().dying.get() != 0 {
        xhci_timeout_task(Some(arg));
        return;
    }
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    usb_init_task(
        &xfer.abort_task,
        xhci_timeout_task,
        Some(arg.clone()),
        USB_TASK_TYPE_ABORT,
    );
    usb_add_task(xfer.device(), project(xr.as_pin(), |x| &x.abort_task));
}

/// `xhci_timeout_task(addr)`: the transfer aborted with `USBD_TIMEOUT`.
fn xhci_timeout_task(arg: Option<&AnyArc>) {
    let Some(xfer) = arg.and_then(|a| a.downcast_ref::<UsbdXfer>()) else {
        return;
    };
    let Some(xr) = PoolArc::from_ref(xfer) else {
        return;
    };
    let Some(p) = xr.pipe() else {
        return;
    };
    let Some(xpm) = xhci_pipe_of(&p) else {
        return;
    };
    let _s = splusb();
    xhci_abort_xfer(xpm.sc, xpm, &xr, USBD_TIMEOUT);
}

/// `xhci_devd`: the root hub's device descriptor (`idVendor` patched in).
const XHCI_DEVD: [u8; USB_DEVICE_DESCRIPTOR_SIZE] = [
    USB_DEVICE_DESCRIPTOR_SIZE as u8,
    UDESC_DEVICE,
    0x00,
    0x03, // USB version
    UDCLASS_HUB,
    UDSUBCLASS_HUB,
    UDPROTO_HSHUBSTT,
    9, // max packet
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

/// `xhci_confd`: the configuration descriptor (`bDescriptorType` patched to the request's).
const XHCI_CONFD: [u8; USB_CONFIG_DESCRIPTOR_SIZE] = [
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

/// `xhci_ifcd`.
const XHCI_IFCD: [u8; USB_INTERFACE_DESCRIPTOR_SIZE] = [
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

/// `xhci_endpd`.
const XHCI_ENDPD: [u8; USB_ENDPOINT_DESCRIPTOR_SIZE] = [
    USB_ENDPOINT_DESCRIPTOR_SIZE as u8,
    UDESC_ENDPOINT,
    UE_DIR_IN | XHCI_INTR_ENDPT,
    UE_INTERRUPT,
    2,
    0, // max 15 ports
    255,
];

/// `C(x, y)`: a request and its type, the root hub's switch key.
const fn rq(req: u8, ty: u8) -> u16 {
    (req as u16) | ((ty as u16) << 8)
}

/// The root hub's descriptor (`xhci_hubd` with the ports, the characteristics, the power
/// delay and the removable bits) for `noport` ports; `bDescLength` as the C computes it.
fn xhci_hubd(sc: &Xhci) -> UsbHubDescriptor {
    let v = sc.xread4(XHCI_HCCPARAMS);
    let mut hubd = UsbHubDescriptor {
        bDescLength: USB_HUB_DESCRIPTOR_SIZE as u8,
        bDescriptorType: UDESC_SS_HUB,
        bNbrPorts: sc.noport as u8,
        wHubCharacteristics: [0; 2],
        bPwrOn2PwrGood: 10, // xHCI section 5.4.9
        bHubContrCurrent: 0,
        DeviceRemovable: [0; 32],
    };
    let ch = (if xhci_hcc_ppc(v) != 0 {
        UHD_PWR_INDIVIDUAL
    } else {
        UHD_PWR_GANGED
    }) | (if xhci_hcc_pind(v) != 0 {
        UHD_PORT_IND
    } else {
        0
    });
    hubd.wHubCharacteristics = ch.to_le_bytes();
    let mut i = 1;
    while i <= sc.noport {
        let v = sc.xoread4(xhci_portsc(i as usize));
        if v & XHCI_PS_DR != 0
            && let Some(b) = hubd.DeviceRemovable.get_mut(i as usize / 8)
        {
            *b |= 1 << (i % 8);
        }
        i += 1;
    }
    hubd.bDescLength = (USB_HUB_DESCRIPTOR_SIZE as i32 + i) as u8;
    hubd
}

/// The port status of root hub port `index` (`usb_port_status_t`'s two words).
fn xhci_port_status(sc: &Xhci, index: usize) -> [u8; 4] {
    let v = sc.xoread4(xhci_portsc(index));
    let mut i = ups_port_ls_set(xhci_ps_get_pls(v) as u16);
    match xhci_ps_speed(v) {
        XHCI_SPEED_FULL => i |= UPS_FULL_SPEED,
        XHCI_SPEED_LOW => i |= UPS_LOW_SPEED,
        XHCI_SPEED_HIGH => i |= UPS_HIGH_SPEED,
        _ => {}
    }
    if v & XHCI_PS_CCS != 0 {
        i |= UPS_CURRENT_CONNECT_STATUS;
    }
    if v & XHCI_PS_PED != 0 {
        i |= UPS_PORT_ENABLED;
    }
    if v & XHCI_PS_OCA != 0 {
        i |= UPS_OVERCURRENT_INDICATOR;
    }
    if v & XHCI_PS_PR != 0 {
        i |= UPS_RESET;
    }
    if v & XHCI_PS_PP != 0 {
        if (XHCI_SPEED_FULL..=XHCI_SPEED_HIGH).contains(&xhci_ps_speed(v)) {
            i |= UPS_PORT_POWER;
        } else {
            i |= UPS_PORT_POWER_SS;
        }
    }
    let mut c = 0u16;
    if v & XHCI_PS_CSC != 0 {
        c |= UPS_C_CONNECT_STATUS;
    }
    if v & XHCI_PS_PEC != 0 {
        c |= UPS_C_PORT_ENABLED;
    }
    if v & XHCI_PS_OCC != 0 {
        c |= UPS_C_OVERCURRENT_INDICATOR;
    }
    if v & XHCI_PS_PRC != 0 {
        c |= UPS_C_PORT_RESET;
    }
    if v & XHCI_PS_WRC != 0 {
        c |= UPS_C_BH_PORT_RESET;
    }
    if v & XHCI_PS_PLC != 0 {
        c |= UPS_C_PORT_LINK_STATE;
    }
    if v & XHCI_PS_CEC != 0 {
        c |= UPS_C_PORT_CONFIG_ERROR;
    }
    let [a, b] = i.to_le_bytes();
    let [d, e] = c.to_le_bytes();
    [a, b, d, e]
}

/// The root hub's answer to one request: the reply's bytes and their count in `buf`, or the
/// C's `USBD_IOERROR`. `len` is `wLength`.
#[allow(
    clippy::too_many_lines,
    reason = "the C's one switch over the root hub's requests, kept whole"
)]
fn xhci_root_ctrl_reply(
    sc: &Xhci,
    st_conf: &mut u8,
    req: (u8, u8, u16, u16),
    len: usize,
    buf: &mut [u8; 256],
) -> Result<usize, UsbdStatus> {
    let (b_request, bm_request_type, value, index) = req;
    let mut totlen = 0usize;
    let mut index = i32::from(index);
    let noport = sc.noport;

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
                buf[0] = *st_conf;
                totlen = 1;
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_DEVICE) => match (value >> 8) as u8 {
            UDESC_DEVICE => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut devd = XHCI_DEVD;
                devd[8..10].copy_from_slice(&(sc.id_vendor as u16).to_le_bytes());
                let l = len.min(USB_DEVICE_DESCRIPTOR_SIZE);
                buf[..l].copy_from_slice(&devd[..l]);
                totlen = l;
            }
            // We can't really operate at another speed, but the spec says we need this
            // descriptor.
            UDESC_OTHER_SPEED_CONFIGURATION | UDESC_CONFIG => {
                if value & 0xff != 0 {
                    return Err(USBD_IOERROR);
                }
                let mut confd = XHCI_CONFD;
                confd[1] = (value >> 8) as u8;
                let mut at = 0;
                let mut left = len;
                for d in [&confd[..], &XHCI_IFCD[..], &XHCI_ENDPD[..]] {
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
                    0 => Some(b"\x01"), // Language table
                    1 => Some(cstr(&sc.vendor)),
                    2 => Some(b"xHCI root hub"),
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
                    let bytes = hal::user::bytes_of(core::slice::from_ref(&sd));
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
            *st_conf = value as u8;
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
            if index < 1 || index > noport {
                return Err(USBD_IOERROR);
            }
            let port = xhci_portsc(index as usize);
            let v = sc.xoread4(port) & !XHCI_PS_CLEAR;
            match i32::from(value) {
                UHF_PORT_ENABLE => sc.xowrite4(port, v | XHCI_PS_PED),
                UHF_PORT_SUSPEND => {} // TODO, as the C
                UHF_PORT_POWER => sc.xowrite4(port, v & !XHCI_PS_PP),
                UHF_PORT_INDICATOR => sc.xowrite4(port, v & !xhci_ps_set_pic(3)),
                UHF_C_PORT_CONNECTION => sc.xowrite4(port, v | XHCI_PS_CSC),
                UHF_C_PORT_ENABLE => sc.xowrite4(port, v | XHCI_PS_PEC),
                UHF_C_PORT_SUSPEND | UHF_C_PORT_LINK_STATE => {
                    sc.xowrite4(port, v | XHCI_PS_PLC);
                }
                UHF_C_PORT_OVER_CURRENT => sc.xowrite4(port, v | XHCI_PS_OCC),
                UHF_C_PORT_RESET => sc.xowrite4(port, v | XHCI_PS_PRC),
                UHF_C_BH_PORT_RESET => sc.xowrite4(port, v | XHCI_PS_WRC),
                _ => return Err(USBD_IOERROR),
            }
        }
        k if k == rq(UR_GET_DESCRIPTOR, UT_READ_CLASS_DEVICE) => {
            if len == 0 {
                return Ok(0);
            }
            if value & 0xff != 0 {
                return Err(USBD_IOERROR);
            }
            let hubd = xhci_hubd(sc);
            let bytes = hal::user::bytes_of(core::slice::from_ref(&hubd));
            // Row 133: never more than the descriptor itself.
            let l = len.min(usize::from(hubd.bDescLength)).min(bytes.len());
            buf[..l].copy_from_slice(&bytes[..l]);
            totlen = l;
        }
        k if k == rq(UR_GET_STATUS, UT_READ_CLASS_DEVICE) => {
            if len != 16 {
                return Err(USBD_IOERROR);
            }
            buf[..len].fill(0);
            totlen = len;
        }
        k if k == rq(UR_GET_STATUS, UT_READ_CLASS_OTHER) => {
            if index < 1 || index > noport {
                return Err(USBD_IOERROR);
            }
            if len != 4 {
                return Err(USBD_IOERROR);
            }
            let ps = xhci_port_status(sc, index as usize);
            let l = len.min(ps.len());
            buf[..l].copy_from_slice(&ps[..l]);
            totlen = l;
        }
        k if k == rq(UR_SET_DESCRIPTOR, UT_WRITE_CLASS_DEVICE) => {
            return Err(USBD_IOERROR);
        }
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_DEVICE) => {}
        k if k == rq(UR_SET_FEATURE, UT_WRITE_CLASS_OTHER) => {
            let lpm = index >> 8;
            index &= 0x00ff;
            if index < 1 || index > noport {
                return Err(USBD_IOERROR);
            }
            let port = xhci_portsc(index as usize);
            let mut v = sc.xoread4(port) & !XHCI_PS_CLEAR;
            match i32::from(value) {
                UHF_PORT_ENABLE => sc.xowrite4(port, v | XHCI_PS_PED),
                UHF_PORT_SUSPEND => {
                    if xhci_ps_speed(v) == XHCI_SPEED_SUPER {
                        return Err(USBD_IOERROR);
                    }
                    let pls = if lpm != 0 {
                        2 /* LPM */
                    } else {
                        3
                    };
                    sc.xowrite4(port, v | xhci_ps_set_pls(pls) | XHCI_PS_LWS);
                }
                UHF_PORT_RESET => sc.xowrite4(port, v | XHCI_PS_PR),
                UHF_PORT_POWER => sc.xowrite4(port, v | XHCI_PS_PP),
                UHF_PORT_INDICATOR => {
                    v &= !xhci_ps_set_pic(3);
                    v |= xhci_ps_set_pic(1);
                    sc.xowrite4(port, v);
                }
                UHF_C_PORT_RESET => sc.xowrite4(port, v | XHCI_PS_PRC),
                UHF_C_BH_PORT_RESET => sc.xowrite4(port, v | XHCI_PS_WRC),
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

/// The bytes of a NUL-terminated name, without the NUL.
fn cstr(b: &[u8]) -> &[u8] {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    &b[..n]
}

/// `xhci_root_ctrl_start(xfer)`: the request answered from the port registers and the
/// tables, the reply copied into the transfer's buffer (at most `wLength` and the buffer),
/// the transfer completed at once.
fn xhci_root_ctrl_start(sc: &Xhci, xfer: &XferRef) -> UsbdStatus {
    kassert!(xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST != 0);

    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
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
    let reply = xhci_root_ctrl_reply(sc, &mut conf, key, len, &mut buf);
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

/// `xhci_root_intr_start(xfer)`: the transfer kept for the next port change.
fn xhci_root_intr_start(sc: &Xhci, xfer: &XferRef) -> UsbdStatus {
    if xfer.device().bus().dying.get() != 0 {
        return USBD_IOERROR;
    }
    sc.st.lock().intrxfer = Some(xfer.clone());
    USBD_IN_PROGRESS
}

/// `xhci_root_intr_abort(xfer)`: the kept transfer forgotten and cancelled.
fn xhci_root_intr_abort(sc: &Xhci, xfer: &XferRef) {
    let old = sc.st.lock().intrxfer.take();
    drop(old);
    xfer.status.set(USBD_CANCELLED);
    let s = splusb();
    usb_transfer_complete(xfer);
    drop(s);
}

/// `howmany(x, y)` as arm64's `udiv` computes it: 0 for `y` 0 (a device's
/// `wMaxPacketSize` of 0; the C divides by it).
const fn howmany(x: u32, y: u32) -> u32 {
    match x.wrapping_add(y).wrapping_sub(1).checked_div(y) {
        Some(q) => q,
        None => 0,
    }
}

/// `xhci_xfer_tdsize(xfer, remain, len)`: the packets left in the TD after this TRB (xHCI
/// r1.1, 4.11.2.4), in the TRB's field.
pub fn xhci_xfer_tdsize(mps: u16, remain: u32, len: u32) -> u32 {
    if len == 0 {
        return xhci_trb_tdrem(0);
    }
    let npkt = howmany(remain.wrapping_sub(len), u32::from(ue_get_size(mps))).min(31);
    xhci_trb_tdrem(npkt)
}

/// `xhci_xfer_tbc(xfer, len, &tlbpc)`: the Transfer Burst Count and the Transfer Last Burst
/// Packet Count (xHCI r1.1, 4.11.2.3) of a frame of `len` bytes.
pub fn xhci_xfer_tbc(mps: u16, maxb: u32, speed: u8, len: u32) -> (u32, u32) {
    // Transfer Descriptor Packet Count, section 4.14.1.
    let tdpc = howmany(len, u32::from(ue_get_size(mps))).max(1);

    // Transfer Burst Count
    let tbc = howmany(tdpc, maxb + 1).wrapping_sub(1);

    // Transfer Last Burst Packet Count
    let tlbpc = if speed == USB_SPEED_SUPER {
        match tdpc % (maxb + 1) {
            0 => maxb,
            residue => residue - 1,
        }
    } else {
        tdpc - 1
    };
    (tbc, tlbpc)
}

/// The end of every start: the TD recorded, its first TRB handed to the controller, the
/// doorbell rung, the transfer in progress and its timeout armed (`timeout` 0: none). Under
/// the state's lock.
fn xhci_start_commit(
    sc: &Xhci,
    xp: &mut XhciPipeSt,
    td: &TdBuild,
    trb0: usize,
    xfer: &XferRef,
    arm: bool,
) {
    xhci_td_commit(xp, td, xfer);

    // The first TRB.
    let f = xp.ring.flags(trb0) ^ XHCI_TRB_CYCLE;
    xp.ring.set_flags(trb0, f);
    xp.ring.sync(trb0, DmaSync::PREWRITE);

    sc.xdwrite4(xhci_doorbell(usize::from(xp.slot)), u32::from(xp.dci));

    xfer.status.set(USBD_IN_PROGRESS);
    let timeout = xfer.timeout.get();
    if timeout != 0 && arm {
        xfer.timeout_handle.del();
        xfer.timeout_handle
            .set_shared(xhci_timeout, PoolArc::erase(xfer.clone()), KCLOCK_NONE, 0);
        project(xfer.as_pin(), |x| &x.timeout_handle).add_msec(u64::from(timeout));
    }
}

/// `xhci_device_ctrl_start(xfer)`: the setup, data and status stages queued.
fn xhci_device_ctrl_start(sc: &Xhci, xpm: &XhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    kassert!(xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST != 0);
    let req = xfer.request();
    let len = u32::from(ugetw(req.wLength));
    let isread = usbd_xfer_isread(xfer);
    let mps = ugetw(p.endpoint().edesc().wMaxPacketSize);
    let bus = xfer.device().bus();

    let mut st = sc.st.lock();
    let Some(xp) = xhci_pipe_st(&mut st, usize::from(xpm.slot), usize::from(xpm.dci)) else {
        return USBD_IOERROR;
    };

    if bus.dying.get() != 0 || xp.halted != USBD_NORMAL_COMPLETION {
        return USBD_IOERROR;
    }

    if xp.free_trbs < 3 {
        return USBD_NOMEM;
    }

    let paddr = {
        let og = xfer.owned.lock();
        let d = og.dmabuf.as_ref();
        if len != 0
            && let Some(d) = d
        {
            let ops = if isread {
                DmaSync::PREREAD
            } else {
                DmaSync::PREWRITE
            };
            usb_syncmem(d, 0, len as usize, ops);
        }
        d.map_or(0, |d| d.dmaaddr(0))
    };

    let mut td = TdBuild::new();

    // We'll toggle the setup TRB once we're finished with the stages.
    let (trb0, toggle) = xhci_xfer_get_trb(xp, &mut td, 0);

    let mut flags = XHCI_TRB_TYPE_SETUP | XHCI_TRB_IDT | (toggle ^ 1);
    if len != 0 {
        flags |= if isread {
            XHCI_TRB_TRT_IN
        } else {
            XHCI_TRB_TRT_OUT
        };
    }
    let mut rb = [0u8; 8];
    rb.copy_from_slice(hal::user::bytes_of(core::slice::from_ref(&req)));
    xp.ring.set_trb(
        trb0,
        XhciTrb {
            trb_paddr: u64::from_ne_bytes(rb),
            trb_status: xhci_trb_intr(0) | xhci_trb_len(8),
            trb_flags: flags,
        },
    );
    xp.ring.sync(trb0, DmaSync::PREWRITE);

    // Data TRB
    if len != 0 {
        let (trb, toggle) = xhci_xfer_get_trb(xp, &mut td, 0);
        let mut flags = XHCI_TRB_TYPE_DATA | toggle;
        if isread {
            flags |= XHCI_TRB_DIR_IN | XHCI_TRB_ISP;
        }
        xp.ring.set_trb(
            trb,
            XhciTrb {
                trb_paddr: paddr,
                trb_status: xhci_trb_intr(0) | xhci_trb_len(len) | xhci_xfer_tdsize(mps, len, len),
                trb_flags: flags,
            },
        );
        xp.ring.sync(trb, DmaSync::PREWRITE);
    }

    // Status TRB
    let (trb, toggle) = xhci_xfer_get_trb(xp, &mut td, 1);
    let mut flags = XHCI_TRB_TYPE_STATUS | XHCI_TRB_IOC | toggle;
    if len == 0 || !isread {
        flags |= XHCI_TRB_DIR_IN;
    }
    xp.ring.set_trb(
        trb,
        XhciTrb {
            trb_paddr: 0,
            trb_status: xhci_trb_intr(0),
            trb_flags: flags,
        },
    );
    xp.ring.sync(trb, DmaSync::PREWRITE);

    xhci_start_commit(sc, xp, &td, trb0, xfer, bus.use_polling.get() == 0);
    USBD_IN_PROGRESS
}

/// `xhci_device_generic_start(xfer)`: a bulk or interrupt transfer queued as a chain of
/// normal TRBs (one more for a 64 KB boundary, one zero-length TD when asked).
fn xhci_device_generic_start(sc: &Xhci, xpm: &XhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    kassert!(xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0);
    let mps = ugetw(p.endpoint().edesc().wMaxPacketSize);
    let isread = usbd_xfer_isread(xfer);
    let bus = xfer.device().bus();
    let length = xfer.length.get();

    let mut st = sc.st.lock();
    let Some(xp) = xhci_pipe_st(&mut st, usize::from(xpm.slot), usize::from(xpm.dci)) else {
        return USBD_IOERROR;
    };

    if bus.dying.get() != 0 || xp.halted != USBD_NORMAL_COMPLETION {
        return USBD_IOERROR;
    }

    let og = xfer.owned.lock();
    let mut paddr = og.dmabuf.as_ref().map_or(0, |d| d.dmaaddr(0));

    // How many TRBs do we need for this transfer?
    let mut ntrb = howmany(length, XHCI_TRB_MAXSIZE);

    // If the buffer crosses a 64k boundary, we need one more.
    let mut len = XHCI_TRB_MAXSIZE - (paddr as u32 & (XHCI_TRB_MAXSIZE - 1));
    if len < length {
        ntrb = howmany(length - len, XHCI_TRB_MAXSIZE) + 1;
    } else {
        len = length;
    }

    // If we need to append a zero length packet, we need one more.
    let size = u32::from(ue_get_size(mps));
    let zerotd = (xfer.flags.get() & USBD_FORCE_SHORT_XFER != 0 || length == 0)
        && length.checked_rem(size).unwrap_or(length) == 0;

    // Row 134: a zero-length transfer still takes its first TRB (the C counts 0 for it and
    // overruns the ring by one when a single TRB is left).
    if xp.free_trbs < ntrb.max(1) as usize + usize::from(zerotd) {
        return USBD_NOMEM;
    }

    if let Some(d) = og.dmabuf.as_ref() {
        let ops = if isread {
            DmaSync::PREREAD
        } else {
            DmaSync::PREWRITE
        };
        usb_syncmem(d, 0, length as usize, ops);
    }
    drop(og);

    let mut td = TdBuild::new();

    // We'll toggle the first TRB once we're finished with the chain.
    let (trb0, toggle) = xhci_xfer_get_trb(xp, &mut td, i32::from(ntrb == 1));
    let mut flags = XHCI_TRB_TYPE_NORMAL | (toggle ^ 1);
    if isread {
        flags |= XHCI_TRB_ISP;
    }
    flags |= if ntrb == 1 {
        XHCI_TRB_IOC
    } else {
        XHCI_TRB_CHAIN
    };
    xp.ring.set_trb(
        trb0,
        XhciTrb {
            trb_paddr: paddr,
            trb_status: xhci_trb_intr(0) | xhci_trb_len(len) | xhci_xfer_tdsize(mps, length, len),
            trb_flags: flags,
        },
    );
    xp.ring.sync(trb0, DmaSync::PREWRITE);

    let mut remain = length - len;
    paddr += u64::from(len);

    // Chain more TRBs if needed.
    for i in (1..ntrb).rev() {
        let len = remain.min(XHCI_TRB_MAXSIZE);

        // Next (or Last) TRB.
        let (trb, toggle) = xhci_xfer_get_trb(xp, &mut td, i32::from(i == 1));
        let mut flags = XHCI_TRB_TYPE_NORMAL | toggle;
        if isread {
            flags |= XHCI_TRB_ISP;
        }
        flags |= if i == 1 { XHCI_TRB_IOC } else { XHCI_TRB_CHAIN };
        xp.ring.set_trb(
            trb,
            XhciTrb {
                trb_paddr: paddr,
                trb_status: xhci_trb_intr(0)
                    | xhci_trb_len(len)
                    | xhci_xfer_tdsize(mps, remain, len),
                trb_flags: flags,
            },
        );
        xp.ring.sync(trb, DmaSync::PREWRITE);

        remain -= len;
        paddr += u64::from(len);
    }

    // Do we need to issue a zero length transfer?
    if zerotd {
        let (trb, toggle) = xhci_xfer_get_trb(xp, &mut td, -1);
        xp.ring.set_trb(
            trb,
            XhciTrb {
                trb_paddr: 0,
                trb_status: 0,
                trb_flags: XHCI_TRB_TYPE_NORMAL | XHCI_TRB_IOC | toggle,
            },
        );
        xp.ring.sync(trb, DmaSync::PREWRITE);
    }

    xhci_start_commit(sc, xp, &td, trb0, xfer, bus.use_polling.get() == 0);
    USBD_IN_PROGRESS
}

/// `xhci_device_isoc_start(xfer)`: one TD per frame (two TRBs when a frame crosses a 64 KB
/// boundary), all started at once; a transfer already in flight answers
/// `USBD_IN_PROGRESS` (the core's `usbd_start_next` calls this again).
fn xhci_device_isoc_start(sc: &Xhci, xpm: &XhciPipe, p: &PipeRef, xfer: &XferRef) -> UsbdStatus {
    kassert!(xfer.rqflags.get() & crate::dev::usb::usbdivar::URQ_REQUEST == 0);
    let ed = p.endpoint().edesc();
    let esscd = p.endpoint().esscd();
    let mps = ugetw(ed.wMaxPacketSize);
    let speed = xfer.device().speed.get();
    let maxb = xhci_pipe_maxburst(&ed, esscd.as_ref(), speed);
    let isread = usbd_xfer_isread(xfer);
    let bus = xfer.device().bus();
    let nframes = xfer.nframes.get() as usize;

    let mut st = sc.st.lock();
    let Some(xp) = xhci_pipe_st(&mut st, usize::from(xpm.slot), usize::from(xpm.dci)) else {
        return USBD_IOERROR;
    };

    // To allow continuous transfers, above we start all transfers immediately. However,
    // we're still going to get usbd_start_next call this when another xfer completes. So,
    // check if this is already in progress or not.
    if xhci_td_find(xp, xfer).is_some() {
        return USBD_IN_PROGRESS;
    }

    if bus.dying.get() != 0 || xp.halted != USBD_NORMAL_COMPLETION {
        return USBD_IOERROR;
    }

    // Why would you do that anyway?
    if bus.use_polling.get() != 0 {
        return USBD_INVAL;
    }

    let mut og = xfer.owned.lock();
    let base = og.dmabuf.as_ref().map_or(0, |d| d.dmaaddr(0));
    let fr = |og: &crate::dev::usb::usbdivar::XferOwned, i: usize| -> u32 {
        og.frlengths
            .as_ref()
            .and_then(|f| f.get(i))
            .map_or(0, |&l| u32::from(l))
    };

    // How many TRBs do for all Transfers?
    let mut paddr = base;
    let mut ntrb = 0u32;
    for i in 0..nframes {
        let l = fr(&og, i);
        // How many TRBs do we need for this transfer?
        ntrb += howmany(l, XHCI_TRB_MAXSIZE);
        // If the buffer crosses a 64k boundary, we need one more.
        let len = XHCI_TRB_MAXSIZE - (paddr as u32 & (XHCI_TRB_MAXSIZE - 1));
        if len < l {
            ntrb += 1;
        }
        paddr += u64::from(l);
    }

    if xp.free_trbs < ntrb as usize {
        return USBD_NOMEM;
    }

    if let Some(d) = og.dmabuf.as_ref() {
        let ops = if isread {
            DmaSync::PREREAD
        } else {
            DmaSync::PREWRITE
        };
        usb_syncmem(d, 0, xfer.length.get() as usize, ops);
    }

    let mut td = TdBuild::new();
    let mut paddr = base;
    let mut trb0 = None;
    for i in 0..nframes {
        let l = fr(&og, i);
        // How many TRBs do we need for this transfer?
        let mut ntrb = howmany(l, XHCI_TRB_MAXSIZE);

        // If the buffer crosses a 64k boundary, we need one more.
        let mut len = XHCI_TRB_MAXSIZE - (paddr as u32 & (XHCI_TRB_MAXSIZE - 1));
        if len < l {
            ntrb += 1;
        } else {
            len = l;
        }

        kassert!(ntrb < 3);

        // We'll commit the first TRB once we're finished with the chain.
        let (trb, mut toggle) = xhci_xfer_get_trb(xp, &mut td, i32::from(ntrb == 1));

        // Record the first TRB so we can toggle later.
        if trb0.is_none() {
            trb0 = Some(trb);
            toggle ^= 1;
        }

        let mut flags = XHCI_TRB_TYPE_ISOCH | XHCI_TRB_SIA | toggle;
        if isread {
            flags |= XHCI_TRB_ISP;
        }
        flags |= if ntrb == 1 {
            XHCI_TRB_IOC
        } else {
            XHCI_TRB_CHAIN
        };

        let (tbc, tlbpc) = xhci_xfer_tbc(mps, maxb, speed, l);
        flags |= xhci_trb_isoc_tbc(tbc) | xhci_trb_isoc_tlbpc(tlbpc);

        xp.ring.set_trb(
            trb,
            XhciTrb {
                trb_paddr: paddr,
                trb_status: xhci_trb_intr(0) | xhci_trb_len(len) | xhci_xfer_tdsize(mps, l, len),
                trb_flags: flags,
            },
        );
        xp.ring.sync(trb, DmaSync::PREWRITE);

        let mut remain = l.wrapping_sub(len);
        paddr += u64::from(len);

        // Chain more TRBs if needed.
        for j in (1..ntrb).rev() {
            let len = remain.min(XHCI_TRB_MAXSIZE);

            // Next (or Last) TRB.
            let (trb, toggle) = xhci_xfer_get_trb(xp, &mut td, i32::from(j == 1));
            let mut flags = XHCI_TRB_TYPE_NORMAL | toggle;
            if isread {
                flags |= XHCI_TRB_ISP;
            }
            flags |= if j == 1 { XHCI_TRB_IOC } else { XHCI_TRB_CHAIN };
            xp.ring.set_trb(
                trb,
                XhciTrb {
                    trb_paddr: paddr,
                    trb_status: xhci_trb_intr(0)
                        | xhci_trb_len(len)
                        | xhci_xfer_tdsize(mps, remain, len),
                    trb_flags: flags,
                },
            );
            xp.ring.sync(trb, DmaSync::PREWRITE);

            remain -= len;
            paddr += u64::from(len);
        }

        if let Some(f) = og.frlengths.as_mut().and_then(|f| f.get_mut(i)) {
            *f = 0;
        }
    }
    drop(og);

    let Some(trb0) = trb0 else {
        // No frame: nothing was queued (the C toggles through a NULL TRB).
        return USBD_IN_PROGRESS;
    };
    xhci_start_commit(sc, xp, &td, trb0, xfer, true);
    USBD_IN_PROGRESS
}

impl UsbBus for XhciBus {
    fn open_pipe(&self, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
        xhci_pipe_open(self.0, pipe)
    }

    fn dev_setaddr(&self, dev: &DeviceRef, addr: i32) -> i32 {
        xhci_setaddr(self.0, dev, addr)
    }

    fn soft_intr(&self) {
        xhci_softintr(self.0);
    }

    fn do_poll(&self) {
        xhci_poll(self.0);
    }

    fn allocx(&self) -> Option<XferRef> {
        usbd_xfer_pool_get(&XHCIXFER)
    }

    fn freex(&self, x: XferRef) {
        drop(x);
    }
}

impl UsbPipe for XhciPipe {
    fn transfer(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        let err = crate::dev::usb::usbdi::usb_insert_transfer(x);
        if self.kind == PipeKind::Isoc {
            if err != USBD_NORMAL_COMPLETION && err != USBD_IN_PROGRESS {
                return err;
            }
            return self.start(p, x);
        }
        if err != USBD_NORMAL_COMPLETION {
            return err;
        }
        match usbd_pipe_first(p) {
            Some(first) => self.start(p, &first),
            None => kpanic(format_args!("xhci: a pipe's queue empty after an insert")),
        }
    }

    fn start(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
        match self.kind {
            PipeKind::RootCtrl => xhci_root_ctrl_start(self.sc, x),
            PipeKind::RootIntr => xhci_root_intr_start(self.sc, x),
            PipeKind::Ctrl => xhci_device_ctrl_start(self.sc, self, p, x),
            PipeKind::Generic => xhci_device_generic_start(self.sc, self, p, x),
            PipeKind::Isoc => xhci_device_isoc_start(self.sc, self, p, x),
        }
    }

    fn abort(&self, p: &PipeRef, x: &XferRef) {
        match self.kind {
            PipeKind::RootCtrl => {}
            PipeKind::RootIntr => xhci_root_intr_abort(self.sc, x),
            PipeKind::Generic => {
                kassert!(
                    !p.repeat()
                        || p.lock()
                            .intrxfer
                            .as_ref()
                            .is_some_and(|i| XferRef::ptr_eq(i, x))
                );
                xhci_abort_xfer(self.sc, self, x, USBD_CANCELLED);
            }
            PipeKind::Ctrl | PipeKind::Isoc => xhci_abort_xfer(self.sc, self, x, USBD_CANCELLED),
        }
    }

    fn close(&self, _p: &PipeRef) {
        xhci_pipe_close(self.sc, self);
    }

    fn done(&self, p: &PipeRef, x: &XferRef) {
        if matches!(self.kind, PipeKind::RootCtrl | PipeKind::RootIntr) {
            return;
        }
        // U120: a completion the controller did not make leaves the TD in flight; after
        // the controller's own the scan finds nothing.
        {
            let mut st = self.sc.st.lock();
            if let Some(xp) = xhci_pipe_st(&mut st, usize::from(self.slot), usize::from(self.dci)) {
                xhci_td_forget_xfer(xp, x);
            }
        }
        // Only happens with interrupt transfers.
        if self.kind == PipeKind::Generic && p.repeat() {
            x.actlen.set(0);
            let _ = xhci_device_generic_start(self.sc, self, p, x);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The controller is a page of host memory mapped with `km::map_device` (pluart's tests):
    // a register reads back what was last written, so a test writes the "hardware's" values
    // itself (`HCSPARAMS1`, `PORTSC`). The pipes and transfers are the core's over usbdi's
    // fake controller (`fake_hc`), the rings and contexts `FakeDmaTag`'s host pages.

    use std::boxed::Box;
    use std::sync::MutexGuard;
    use std::vec;
    use std::vec::Vec;

    use hal::dev::mmio::{DevCache, Mmio};
    use sysdefs::base::types::Paddr;
    use sysdefs::dev::usb::usb::UDESC_ENDPOINT_SS_COMP;

    use super::*;
    use crate::dev::bus_dma::DmaTag;
    use crate::dev::usb::usbdi::fake_hc::{self, Attached, FakeHc};
    use crate::dev::usb::usbdi::{
        USB_TASK_STATE_ONQ, usbd_alloc_xfer, usbd_open_pipe, usbd_setup_xfer,
    };
    use crate::dev::usb::xhcireg::XHCI_HCSPARAMS1;
    use crate::dev::usb::xhcivar::XhciRegs;
    use crate::testutil;

    const PAGE: usize = 4096;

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

    /// A controller of `ports` root ports and 4 slots, a device on usbdi's fake bus, and
    /// the test's locks.
    struct Fx {
        sc: &'static Xhci,
        a: Attached,
        _m: MutexGuard<'static, ()>,
        _g: MutexGuard<'static, ()>,
    }

    fn fixture(ports: u32) -> Fx {
        let g = fake_hc::serialize();
        let m = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let regs: Mmio<XhciRegs> =
            crate::vm::km::map_device(device_frame(), PAGE, DevCache::Device).unwrap();
        regs.write_at::<u32>(XHCI_HCSPARAMS1, (ports << 24) | 4);
        let a = fake_hc::attach(FakeHc::make());
        let tag: &'static dyn DmaTag = Box::leak(Box::new(a.tag));
        let sc = Xhci::new(
            regs,
            PAGE,
            &name("xhci0"),
            0,
            &name("Fake"),
            0x1033,
            tag,
            M_NOWAIT,
        )
        .unwrap();
        let sc: &'static Xhci = Box::leak(Box::new(sc));
        sc.noslot.store(4, Ordering::Relaxed);
        Fx {
            sc,
            a,
            _m: m,
            _g: g,
        }
    }

    fn ed(addr: u8, attr: u8, mps: u16, ival: u8) -> UsbEndpointDescriptor {
        UsbEndpointDescriptor {
            bLength: 7,
            bDescriptorType: UDESC_ENDPOINT,
            bEndpointAddress: addr,
            bmAttributes: attr,
            wMaxPacketSize: mps.to_le_bytes(),
            bInterval: ival,
        }
    }

    fn ss(burst: u8, bpi: u16) -> UsbEndpointSsCompDescriptor {
        UsbEndpointSsCompDescriptor {
            bLength: 6,
            bDescriptorType: UDESC_ENDPOINT_SS_COMP,
            bMaxBurst: burst,
            bmAttributes: 0,
            wBytesPerInterval: bpi.to_le_bytes(),
        }
    }

    #[test]
    fn device_context_indexes() {
        // (address, type, DCI): control endpoints are bidirectional, OUT is even, IN odd.
        for (addr, ty, dci) in [
            (0x00, UE_CONTROL, 1),
            (0x01, UE_BULK, 2),
            (0x81, UE_BULK, 3),
            (0x82, UE_INTERRUPT, 5),
            (0x0f, UE_ISOCHRONOUS, 30),
            (0x8f, UE_ISOCHRONOUS, 31),
        ] {
            assert_eq!(xhci_ed2dci(&ed(addr, ty, 64, 0)), dci, "{addr:#x}");
        }
    }

    #[test]
    fn intervals_follow_the_speed_and_the_type() {
        // (type, speed, bInterval, ival): xHCI r1.1 6.2.3.6 as xhci_pipe_interval.
        for (ty, speed, b, ival) in [
            (UE_CONTROL, USB_SPEED_HIGH, 5, 0),
            (UE_BULK, USB_SPEED_SUPER, 9, 0),
            (UE_INTERRUPT, USB_SPEED_FULL, 0, 3),
            (UE_INTERRUPT, USB_SPEED_FULL, 1, 3),
            (UE_INTERRUPT, USB_SPEED_FULL, 8, 6),
            (UE_INTERRUPT, USB_SPEED_FULL, 255, 10),
            (UE_INTERRUPT, USB_SPEED_LOW, 10, 6),
            (UE_ISOCHRONOUS, USB_SPEED_FULL, 1, 3),
            (UE_ISOCHRONOUS, USB_SPEED_FULL, 4, 6),
            (UE_ISOCHRONOUS, USB_SPEED_FULL, 13, 15),
            // Row 135: 16 to 18 in the C, clamped to the field's 15.
            (UE_ISOCHRONOUS, USB_SPEED_FULL, 14, 15),
            (UE_ISOCHRONOUS, USB_SPEED_FULL, 16, 15),
            (UE_ISOCHRONOUS, USB_SPEED_FULL, 255, 15),
            (UE_INTERRUPT, USB_SPEED_HIGH, 4, 3),
            (UE_INTERRUPT, USB_SPEED_HIGH, 0, 0),
            (UE_ISOCHRONOUS, USB_SPEED_SUPER, 16, 15),
            (UE_ISOCHRONOUS, USB_SPEED_SUPER, 200, 15),
        ] {
            assert_eq!(
                xhci_pipe_interval(&ed(0x81, ty, 64, b), speed),
                xhci_epctx_set_ival(ival),
                "{ty} {speed} {b}"
            );
        }
    }

    #[test]
    fn bursts_and_payloads_follow_the_companion_descriptor() {
        let hi = 0x400 | (2 << 11); // 1024 bytes, 2 more transactions
        let c = ss(3, 3072);
        // Max burst: high speed from wMaxPacketSize, super speed from the companion.
        for (ty, mps, comp, speed, maxb) in [
            (UE_ISOCHRONOUS, hi, None, USB_SPEED_HIGH, 2),
            (UE_BULK, hi, None, USB_SPEED_HIGH, 0),
            (UE_INTERRUPT, 64, Some(&c), USB_SPEED_SUPER, 3),
            (UE_INTERRUPT, 64, None, USB_SPEED_SUPER, 0),
            (UE_BULK, 1024, Some(&c), USB_SPEED_SUPER, 0),
            (UE_ISOCHRONOUS, hi, None, USB_SPEED_FULL, 0),
        ] {
            assert_eq!(xhci_pipe_maxburst(&ed(0x81, ty, mps, 1), comp, speed), maxb);
        }

        // Transfer info: control 8 bytes on average, periodic (transactions + 1) * size or
        // the companion's bytes per interval at super speed, bulk nothing.
        let txinfo =
            |mep: u32, atl: u32| xhci_epctx_max_esit_payload(mep) | xhci_epctx_avg_trb_len(atl);
        for (ty, mps, comp, speed, want) in [
            (UE_CONTROL, 64, None, USB_SPEED_HIGH, txinfo(0, 8)),
            (UE_BULK, 512, Some(&c), USB_SPEED_SUPER, 0),
            (UE_ISOCHRONOUS, hi, None, USB_SPEED_HIGH, txinfo(3072, 3072)),
            (
                UE_INTERRUPT,
                64,
                Some(&c),
                USB_SPEED_SUPER,
                txinfo(3072, 3072),
            ),
            // A companion below super speed is ignored.
            (UE_INTERRUPT, 8, Some(&c), USB_SPEED_FULL, txinfo(8, 8)),
        ] {
            assert_eq!(xhci_get_txinfo(&ed(0x81, ty, mps, 1), comp, speed), want);
        }
    }

    #[test]
    fn td_size_and_burst_counts() {
        // xhci_xfer_tdsize: packets left after this TRB, at most 31.
        for (mps, remain, len, npkt) in [
            (512, 1024, 512, 1),
            (512, 1024, 1024, 0),
            (512, 1000, 0, 0),
            (8, 10_000, 8, 31),
            (64, 100, 64, 1),
            // wMaxPacketSize 0: arm64's division by zero, 0.
            (0, 100, 50, 0),
        ] {
            assert_eq!(xhci_xfer_tdsize(mps, remain, len), xhci_trb_tdrem(npkt));
        }

        // xhci_xfer_tbc: (TBC, TLBPC), xHCI r1.1 4.11.2.3.
        for (mps, maxb, speed, len, want) in [
            (1024, 2, USB_SPEED_SUPER, 6144, (1, 2)),
            (1024, 2, USB_SPEED_SUPER, 4096, (1, 0)),
            (1024, 2, USB_SPEED_SUPER, 0, (0, 0)),
            (1024, 0, USB_SPEED_SUPER, 1024, (0, 0)),
            (0x400 | (2 << 11), 2, USB_SPEED_HIGH, 3000, (0, 2)),
            (0x400 | (2 << 11), 2, USB_SPEED_HIGH, 0, (0, 0)),
            (188, 0, USB_SPEED_FULL, 188, (0, 0)),
        ] {
            assert_eq!(
                xhci_xfer_tbc(mps, maxb, speed, len),
                want,
                "{mps} {maxb} {len}"
            );
        }
    }

    #[test]
    fn a_transfer_ring_links_its_tail_and_toggles_at_the_wrap() {
        let fx = fixture(2);
        let mut r = xhci_ring_alloc(fx.sc, 4, XHCI_XFER_RING_ALIGN, true).unwrap();
        assert_eq!((r.index, r.toggle), (0, XHCI_TRB_CYCLE));
        let link = r.trb(3);
        assert_eq!(link.trb_paddr, r.paddr());
        assert_eq!(link.trb_flags & XHCI_TRB_TYPE_MASK, XHCI_TRB_TYPE_LINK);
        assert_eq!(link.trb_flags & XHCI_TRB_CYCLE, XHCI_TRB_CYCLE);

        // Each round begins by handing over the link the round before it ended at: the
        // first one flips it out of the controller's cycle.
        assert_eq!(xhci_ring_produce(&mut r), 0);
        assert_eq!(r.flags(3) & XHCI_TRB_CYCLE, 0);
        assert_eq!(xhci_ring_produce(&mut r), 1);
        r.set_flags(2, XHCI_TRB_CHAIN);
        assert_eq!(xhci_ring_produce(&mut r), 2);
        // The link is skipped; the producer wraps and flips its cycle.
        assert_eq!((r.index, r.toggle), (0, 0));
        // The second round: the link follows the chain bit of the TRB before it and takes
        // the first round's cycle, so the controller follows it to the head.
        assert_eq!(xhci_ring_produce(&mut r), 0);
        assert_eq!(r.flags(3) & XHCI_TRB_CHAIN, XHCI_TRB_CHAIN);
        assert_eq!(r.flags(3) & XHCI_TRB_CYCLE, XHCI_TRB_CYCLE);
        xhci_ring_free(r);
    }

    #[test]
    fn an_event_ring_consumes_only_the_current_cycle() {
        let fx = fixture(2);
        let mut r = xhci_ring_alloc(fx.sc, 4, XHCI_EVTS_RING_ALIGN, false).unwrap();
        // No link on an event ring.
        assert_eq!(r.flags(3), 0);
        assert_eq!(xhci_ring_consume(&mut r), None);
        r.set_flags(0, XHCI_TRB_CYCLE);
        assert_eq!(xhci_ring_consume(&mut r), Some(0));
        assert_eq!(xhci_ring_consume(&mut r), None);
        for i in 1..4 {
            r.set_flags(i, XHCI_TRB_CYCLE);
        }
        assert_eq!(
            [
                xhci_ring_consume(&mut r),
                xhci_ring_consume(&mut r),
                xhci_ring_consume(&mut r)
            ],
            [Some(1), Some(2), Some(3)]
        );
        // Wrapped: the old cycle's TRBs are stale until the controller writes them again.
        assert_eq!((r.index, r.toggle), (0, 0));
        assert_eq!(xhci_ring_consume(&mut r), None);
        r.set_flags(0, 0);
        assert_eq!(xhci_ring_consume(&mut r), Some(0));
        xhci_ring_free(r);
    }

    /// The bulk IN pipe of `fx`'s device installed as slot 1's DCI 3, and its methods.
    fn bulk(fx: &Fx) -> (PipeRef, XhciPipe) {
        let p = usbd_open_pipe(&fx.a.iface, 0x81, 0).unwrap();
        let ring = xhci_ring_alloc(fx.sc, XHCI_MAX_XFER, XHCI_XFER_RING_ALIGN, true).unwrap();
        let trbs = MArray::new(M_USBHC, M_NOWAIT, XHCI_MAX_XFER, |_| TrbSlot::new()).unwrap();
        let xp = XhciPipeBox::empty().unwrap().fill(XhciPipeSt {
            pipe: p.clone(),
            xfertype: UE_BULK,
            slot: 1,
            dci: 3,
            ring,
            trbs,
            tds: TdQueue::new(),
            aborted_xfer: None,
            halted: USBD_NORMAL_COMPLETION,
            free_trbs: XFER_RING_TRBS,
            skip: false,
        });
        fx.sc.st.lock().sdevs[1].pipes[2] = Some(xp);
        (p, XhciPipe::new(fx.sc, PipeKind::Generic, 1, 3))
    }

    fn xfer(fx: &Fx, p: &PipeRef, len: u32) -> XferRef {
        let x = usbd_alloc_xfer(&fx.a.dev).unwrap();
        usbd_setup_xfer(&x, p, None, len, 0, 0, None);
        x
    }

    /// What `f` sees of slot 1's DCI 3.
    fn with_xp<T>(fx: &Fx, f: impl FnOnce(&mut XhciPipeSt) -> T) -> T {
        let mut st = fx.sc.st.lock();
        f(xhci_pipe_st(&mut st, 1, 3).unwrap())
    }

    /// A transfer event on TRB `trb` of slot 1's DCI 3, naming `slot` and `dci`.
    fn event(fx: &Fx, trb: usize, code: u32, remain: u32, slot: u32, dci: u32) -> Option<Act> {
        let mut st = fx.sc.st.lock();
        let base = xhci_pipe_st(&mut st, 1, 3).unwrap().ring.paddr();
        xhci_event_xfer(
            fx.sc,
            &mut st,
            base + (trb * TRB_SIZE) as u64,
            (code << 24) | remain,
            xhci_trb_set_slot(slot) | xhci_trb_set_ep(dci),
        )
    }

    fn done_with(a: Option<Act>, x: &XferRef) -> bool {
        matches!(a, Some(Act::Done(d)) if XferRef::ptr_eq(&d, x))
    }

    #[test]
    fn any_trb_of_a_td_leads_to_its_transfer() {
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        // 70000 bytes from address 0: a TRB to the 64 KB boundary and one after it.
        let a = xfer(&fx, &p, 70_000);
        let b = xfer(&fx, &p, 100);
        assert_eq!(
            xhci_device_generic_start(fx.sc, &pm, &p, &a),
            USBD_IN_PROGRESS
        );
        assert_eq!(
            xhci_device_generic_start(fx.sc, &pm, &p, &b),
            USBD_IN_PROGRESS
        );
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (2, XFER_RING_TRBS - 3));
            assert!(
                xp.trbs[1]
                    .xfer
                    .as_ref()
                    .is_some_and(|x| XferRef::ptr_eq(x, &a))
            );
            assert_eq!((xp.trbs[0].last, xp.trbs[1].ntrb), (1, 2));
            assert!(
                xp.trbs[2]
                    .xfer
                    .as_ref()
                    .is_some_and(|x| XferRef::ptr_eq(x, &b))
            );
            // The chain, its end, and every first TRB handed over in the ring's cycle.
            let t0 = xp.ring.trb(0);
            assert_eq!(
                t0.trb_flags & (XHCI_TRB_CHAIN | XHCI_TRB_CYCLE),
                XHCI_TRB_CHAIN | XHCI_TRB_CYCLE
            );
            assert_eq!(xhci_trb_len(t0.trb_status), 65_536);
            let t1 = xp.ring.trb(1);
            assert_eq!(
                t1.trb_flags & (XHCI_TRB_IOC | XHCI_TRB_CYCLE),
                XHCI_TRB_IOC | XHCI_TRB_CYCLE
            );
            assert_eq!(xhci_trb_len(t1.trb_status), 70_000 - 65_536);
            assert_eq!(xp.ring.flags(2) & XHCI_TRB_CYCLE, XHCI_TRB_CYCLE);
        });

        // A short packet on the first TRB of `a`: its length, the TD still in flight.
        assert!(event(&fx, 0, XHCI_CODE_SHORT_XFER, 100, 1, 3).is_none());
        assert_eq!(a.actlen.get(), 65_536 - 100);
        // The completion on its last TRB completes it, and forgets its TD.
        assert!(done_with(event(&fx, 1, XHCI_CODE_SUCCESS, 0, 1, 3), &a));
        assert_eq!(a.actlen.get(), 65_536 - 100);
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (1, XFER_RING_TRBS - 1));
            assert_eq!((xp.trbs[0].last, xp.trbs[1].xfer.is_none()), (NO_TD, true));
        });
        assert!(done_with(event(&fx, 2, XHCI_CODE_SUCCESS, 0, 1, 3), &b));
        assert_eq!(b.actlen.get(), 100);
        // A TRB of no TD, DCI 0, a slot past the controller's (row 147): nothing.
        assert!(event(&fx, 3, XHCI_CODE_SUCCESS, 0, 1, 3).is_none());
        assert!(event(&fx, 2, XHCI_CODE_SUCCESS, 0, 1, 0).is_none());
        assert!(event(&fx, 2, XHCI_CODE_SUCCESS, 0, 200, 3).is_none());
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (0, XFER_RING_TRBS));
        });
    }

    #[test]
    fn a_full_ring_refuses_a_transfer_whole() {
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        let a = xfer(&fx, &p, 70_000);
        with_xp(&fx, |xp| xp.free_trbs = 1);
        assert_eq!(xhci_device_generic_start(fx.sc, &pm, &p, &a), USBD_NOMEM);
        with_xp(&fx, |xp| {
            assert_eq!((xp.ring.index, xp.tds.len(), xp.free_trbs), (0, 0, 1));
        });
    }

    #[test]
    fn a_lap_of_the_ring_holds_its_trbs_and_refuses_one_more() {
        // Row 136: the link TRB is no slot. 255 one-TRB transfers fill the lap and bring
        // the producer back to TRB 0, still in flight; the 256th is refused, where the C's
        // count of 256 let it overwrite TRB 0 and its `pending_xfers[0]`.
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        let a = xfer(&fx, &p, 100);
        for _ in 0..XFER_RING_TRBS {
            assert_eq!(
                xhci_device_generic_start(fx.sc, &pm, &p, &a),
                USBD_IN_PROGRESS
            );
        }
        with_xp(&fx, |xp| {
            assert_eq!((xp.ring.index, xp.tds.len(), xp.free_trbs), (0, 255, 0));
        });
        assert_eq!(xhci_device_generic_start(fx.sc, &pm, &p, &a), USBD_NOMEM);
        with_xp(&fx, |xp| {
            assert_eq!(xp.ring.index, 0);
            assert!(xp.trbs[0].xfer.is_some());
        });
    }

    #[test]
    fn a_zero_length_transfer_takes_two_trbs_and_gives_them_back() {
        // Row 134: a chain TRB of no data, then the zero-length TD; the C counts one.
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        let z = xfer(&fx, &p, 0);
        with_xp(&fx, |xp| xp.free_trbs = 1);
        assert_eq!(xhci_device_generic_start(fx.sc, &pm, &p, &z), USBD_NOMEM);
        with_xp(&fx, |xp| xp.free_trbs = XFER_RING_TRBS);
        assert_eq!(
            xhci_device_generic_start(fx.sc, &pm, &p, &z),
            USBD_IN_PROGRESS
        );
        with_xp(&fx, |xp| {
            assert_eq!((xp.ring.index, xp.free_trbs), (2, XFER_RING_TRBS - 2));
            assert_eq!(xp.ring.flags(0) & XHCI_TRB_CHAIN, XHCI_TRB_CHAIN);
            assert_eq!(xp.ring.flags(1) & XHCI_TRB_IOC, XHCI_TRB_IOC);
            // Held by its chain TRB, as the C's `pending_xfers[]`.
            let s = &xp.trbs[0];
            assert_eq!((s.ntrb, s.zerotd, s.xfer.is_some()), (1, 1, true));
        });
        // The zero-length TD's event names no transfer (the C's "NULL xfer pointer"); one
        // naming the chain TRB completes it and gives both TRBs back.
        assert!(event(&fx, 1, XHCI_CODE_SUCCESS, 0, 1, 3).is_none());
        assert!(done_with(event(&fx, 0, XHCI_CODE_SUCCESS, 0, 1, 3), &z));
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (0, XFER_RING_TRBS));
        });
    }

    #[test]
    fn done_forgets_a_td_the_controller_did_not_complete() {
        // U120 (docs/OPENBSD_BUGS.md row 125): the core's own completion (a polled timeout)
        // calls `done` with the TD still in flight; the C's `xhci_noop` kept it.
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        let a = xfer(&fx, &p, 100);
        assert_eq!(
            xhci_device_generic_start(fx.sc, &pm, &p, &a),
            USBD_IN_PROGRESS
        );
        pm.done(&p, &a);
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (0, XFER_RING_TRBS));
            assert!(xp.trbs[0].xfer.is_none());
        });
    }

    #[test]
    fn done_after_the_controllers_completion_still_forgets_a_new_td() {
        // The review of N7.10a.x: no marker of the controller's completion survives it. The
        // controller completes `a` (the event path forgets its TD), `done` finds nothing;
        // the same transfer (the same address, as the pool would hand it again) started
        // anew and completed by the core alone: `done` forgets the new TD.
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        let a = xfer(&fx, &p, 100);
        assert_eq!(
            xhci_device_generic_start(fx.sc, &pm, &p, &a),
            USBD_IN_PROGRESS
        );
        assert!(done_with(event(&fx, 0, XHCI_CODE_SUCCESS, 0, 1, 3), &a));
        with_xp(&fx, |xp| assert_eq!(xp.tds.len(), 0));
        pm.done(&p, &a);
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (0, XFER_RING_TRBS));
        });
        assert_eq!(
            xhci_device_generic_start(fx.sc, &pm, &p, &a),
            USBD_IN_PROGRESS
        );
        with_xp(&fx, |xp| assert_eq!(xp.tds.len(), 1));
        pm.done(&p, &a);
        with_xp(&fx, |xp| {
            assert_eq!((xp.tds.len(), xp.free_trbs), (0, XFER_RING_TRBS));
            assert!(xp.trbs[1].xfer.is_none());
        });
    }

    #[test]
    fn detach_waits_for_the_abort_tasks_of_what_was_in_flight() {
        // Row 137, and the order of `xhci_detach`: the transfers in flight are gathered
        // before the children's pipe closes forget their TDs, each once (the aborted one
        // is also a TD here), and their abort tasks are taken off the queue after.
        let fx = fixture(2);
        let (p, pm) = bulk(&fx);
        let a = xfer(&fx, &p, 100);
        let b = xfer(&fx, &p, 100);
        for x in [&a, &b] {
            assert_eq!(
                xhci_device_generic_start(fx.sc, &pm, &p, x),
                USBD_IN_PROGRESS
            );
        }
        with_xp(&fx, |xp| xp.aborted_xfer = Some(a.clone()));
        // `b` timed out: its abort task is queued.
        xhci_timeout(&PoolArc::erase(b.clone()));
        assert_ne!(b.abort_task.state.get() & USB_TASK_STATE_ONQ, 0);

        let held = xhci_abort_tasks(fx.sc);
        assert_eq!(held.len(), 2);
        assert!(XferRef::ptr_eq(&held[0], &b) && XferRef::ptr_eq(&held[1], &a));

        // The children's closes: the TDs forgotten, the abort over. Gathered now, nothing
        // would be left to wait for.
        pm.done(&p, &a);
        pm.done(&p, &b);
        with_xp(&fx, |xp| drop(xp.aborted_xfer.take()));
        assert!(xhci_abort_tasks(fx.sc).is_empty());

        xhci_wait_abort_tasks(held);
        assert_eq!(b.abort_task.state.get() & USB_TASK_STATE_ONQ, 0);
        b.abort_task.clear();
    }

    fn reply(fx: &Fx, req: (u8, u8, u16, u16), len: usize) -> Result<Vec<u8>, UsbdStatus> {
        let mut conf = fx.sc.st.lock().conf;
        let mut buf = [0u8; 256];
        let r = xhci_root_ctrl_reply(fx.sc, &mut conf, req, len, &mut buf);
        fx.sc.st.lock().conf = conf;
        r.map(|n| buf[..n].to_vec())
    }

    fn gd(ty: u8, i: u8) -> (u8, u8, u16, u16) {
        (
            UR_GET_DESCRIPTOR,
            UT_READ_DEVICE,
            (u16::from(ty) << 8) | u16::from(i),
            0,
        )
    }

    #[test]
    fn the_root_hub_answers_its_standard_requests() {
        let fx = fixture(2);
        let d = reply(&fx, gd(UDESC_DEVICE, 0), 18).unwrap();
        assert_eq!(
            (d.len(), d[0], d[1], d[4]),
            (18, 18, UDESC_DEVICE, UDCLASS_HUB)
        );
        assert_eq!(&d[8..10], &0x1033u16.to_le_bytes());
        assert_eq!(reply(&fx, gd(UDESC_DEVICE, 0), 8).unwrap().len(), 8);
        assert_eq!(reply(&fx, gd(UDESC_DEVICE, 1), 18), Err(USBD_IOERROR));

        // The configuration, its interface and endpoint, cut at wLength; the type is the
        // request's (other speed included).
        let c = reply(&fx, gd(UDESC_CONFIG, 0), 255).unwrap();
        assert_eq!(
            (c.len(), c[1], c[2], c[10], c[20]),
            (25, UDESC_CONFIG, 25, UDESC_INTERFACE, 0x81)
        );
        let o = reply(&fx, gd(UDESC_OTHER_SPEED_CONFIGURATION, 0), 9).unwrap();
        assert_eq!((o.len(), o[1]), (9, UDESC_OTHER_SPEED_CONFIGURATION));
        // Row 133: wLength 0 and 1 write nothing past it (the C writes the type at byte 1).
        assert_eq!(reply(&fx, gd(UDESC_CONFIG, 0), 0), Ok(vec![]));
        assert_eq!(reply(&fx, gd(UDESC_CONFIG, 0), 1), Ok(vec![9]));

        // Strings: the language table, the vendor, the product; another index one byte.
        let s = reply(&fx, gd(UDESC_STRING, 2), 255).unwrap();
        assert_eq!(
            (s.len(), s[0], s[1], s[2], s[3]),
            (28, 28, UDESC_STRING, b'x', 0)
        );
        let v = reply(&fx, gd(UDESC_STRING, 1), 255).unwrap();
        assert_eq!((v.len(), v[2], v[8]), (10, b'F', b'e'));
        assert_eq!(
            reply(&fx, gd(UDESC_STRING, 0), 255),
            Ok(vec![4, UDESC_STRING, 1, 0])
        );
        assert_eq!(reply(&fx, gd(UDESC_STRING, 7), 255), Ok(vec![0]));
        assert_eq!(reply(&fx, gd(UDESC_STRING, 2), 0), Ok(vec![]));

        // Configuration 0 or 1, read back.
        assert_eq!(
            reply(&fx, (UR_SET_CONFIG, UT_WRITE_DEVICE, 1, 0), 0),
            Ok(vec![])
        );
        assert_eq!(
            reply(&fx, (UR_GET_CONFIG, UT_READ_DEVICE, 0, 0), 1),
            Ok(vec![1])
        );
        assert_eq!(
            reply(&fx, (UR_SET_CONFIG, UT_WRITE_DEVICE, 2, 0), 0),
            Err(USBD_IOERROR)
        );
        assert_eq!(
            reply(&fx, (UR_GET_STATUS, UT_READ_DEVICE, 0, 0), 2),
            Ok(vec![1, 0])
        );
        assert_eq!(
            reply(&fx, (UR_SET_FEATURE, UT_WRITE_DEVICE, 1, 0), 0),
            Err(USBD_IOERROR)
        );
        assert_eq!(
            reply(&fx, (0xff, UT_READ_DEVICE, 0, 0), 0),
            Err(USBD_IOERROR)
        );
    }

    #[test]
    fn the_root_hub_descriptor_and_its_ports() {
        let fx = fixture(2);
        fx.sc.xowrite4(xhci_portsc(2), XHCI_PS_DR);
        let hd = (
            UR_GET_DESCRIPTOR,
            UT_READ_CLASS_DEVICE,
            u16::from(UDESC_SS_HUB) << 8,
            0,
        );
        let h = reply(&fx, hd, 255).unwrap();
        // bDescLength: 8 + the ports + 1, as the C counts it.
        assert_eq!(
            (h.len(), h[0], h[1], h[2], h[5]),
            (11, 11, UDESC_SS_HUB, 2, 10)
        );
        assert_eq!(h[7], 1 << 2);

        // A port's status and its changes.
        let ps = XHCI_PS_CCS | XHCI_PS_PED | XHCI_PS_PP | (XHCI_SPEED_HIGH << 10) | XHCI_PS_CSC;
        fx.sc.xowrite4(xhci_portsc(1), ps);
        let st = reply(&fx, (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, 1), 4).unwrap();
        let status =
            UPS_CURRENT_CONNECT_STATUS | UPS_PORT_ENABLED | UPS_HIGH_SPEED | UPS_PORT_POWER;
        assert_eq!(st[..2], status.to_le_bytes());
        assert_eq!(st[2..], UPS_C_CONNECT_STATUS.to_le_bytes());
        for (port, len) in [(3, 4), (0, 4), (1, 2)] {
            assert_eq!(
                reply(&fx, (UR_GET_STATUS, UT_READ_CLASS_OTHER, 0, port), len),
                Err(USBD_IOERROR)
            );
        }

        // Clearing the connect change writes it back alone, the command bits masked.
        let cf = (
            UR_CLEAR_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_C_PORT_CONNECTION as u16,
            1,
        );
        assert_eq!(reply(&fx, cf, 0), Ok(vec![]));
        assert_eq!(
            fx.sc.xoread4(xhci_portsc(1)),
            XHCI_PS_PP | (XHCI_SPEED_HIGH << 10) | XHCI_PS_CSC
        );
        // Setting a reset on port 2 keeps the port's other bits.
        let sf = (
            UR_SET_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_PORT_RESET as u16,
            2,
        );
        assert_eq!(reply(&fx, sf, 0), Ok(vec![]));
        assert_eq!(fx.sc.xoread4(xhci_portsc(2)), XHCI_PS_DR | XHCI_PS_PR);
        let bad = (
            UR_SET_FEATURE,
            UT_WRITE_CLASS_OTHER,
            UHF_PORT_RESET as u16,
            3,
        );
        assert_eq!(reply(&fx, bad, 0), Err(USBD_IOERROR));
    }

    #[test]
    fn a_hub_descriptor_of_many_ports_stays_inside_the_descriptor() {
        // Row 133: 40 ports make the C's bDescLength 49, past the 39 bytes of the
        // structure it copies from.
        let fx = fixture(40);
        let hd = (
            UR_GET_DESCRIPTOR,
            UT_READ_CLASS_DEVICE,
            u16::from(UDESC_SS_HUB) << 8,
            0,
        );
        let h = reply(&fx, hd, 255).unwrap();
        assert_eq!(
            (h.len(), h[0], h[2]),
            (USB_HUB_DESCRIPTOR_SIZE + 31, 49, 40)
        );
    }
}
/* </TESTS> */

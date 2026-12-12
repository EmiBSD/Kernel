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
//! The USB driver interface (`usbdi.c`, `usbdi.h`): pipes, transfers and their queue, the
//! completion path, the synchronous requests, and what drivers match and attach with.
//!
//! Upstream: sys/dev/usb/usbdi.h @ 3ce1f3f79392, sys/dev/usb/usbdi.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usbdi.rs@e8249449d905
//!
//! ## Deviations
//! - The transfer owns its DMA buffer: the C's `buffer` argument of `usbd_setup_xfer`,
//!   `usbd_setup_default_xfer` and `usbd_open_pipe_intr`, and the copies `usbd_transfer` and
//!   `usb_transfer_complete` make between it and the DMA memory, become the caller's
//!   [`usbd_xfer_copy_in`] before the transfer and [`usbd_xfer_copy_out`] after it (in the
//!   callback, or after a synchronous transfer returns); [`usbd_do_request_flags`] makes both
//!   copies around its transfer, as the C's pair did. So the automatic buffer
//!   (`URQ_AUTO_DMABUF`) is kept on the transfer until [`usbd_free_buffer`], a larger request or
//!   [`usbd_free_xfer`], where the C gives it back at each completion and on a refused
//!   submission: the data a caller copied in is the buffer's, and a retry sends it again
//!   (`usb_mem` never frees memory either, so only the moment it returns to the free lists
//!   moves). `usbd_alloc_buffer` answers a status instead of the buffer's address, and
//!   `usbd_get_xfer_status` no buffer.
//! - `usbd_do_request_flags` refuses with `USBD_INVAL` (and a line) a data slice shorter than
//!   `wLength`, which the C would read or write past (a driver's bug).
//! - U120 (`docs/OPENBSD_BUGS.md` row 109): a polled synchronous transfer that times out is
//!   completed by the core with `USBD_TIMEOUT` while the controller still has it in flight
//!   (usbdi.c:337-356); xhci's control `done` is a no-op, so its slot of `pending_xfers[]`
//!   keeps the transfer that `usbd_do_request_flags` then frees (usbdi.c:962), and a late
//!   event uses it (xhci.c:880-887). Here the core calls the pipe's `done` on that completion
//!   as on every other ([`UsbPipe::done`]'s contract: the controller forgets the transfer), the
//!   transfer is a counted handle a late event cannot outlive, and the `DIAGNOSTIC` checks of
//!   `busy_free` are always on: a completion of a transfer no longer queued is refused with the
//!   C's line.
//! - `usb_transfer_complete` sets the short-transfer status before `done`, so a synchronous
//!   waiter woken early (a signal) never reads the status before it is final; the C sets it
//!   after, which no one can see at `splusb` under the kernel lock.
//! - `usbd_setup_pipe`'s failure gives the endpoint's count back (row 112, `usb_subr.rs`).
//!
//! ## Redesign
//! - N7.10a.c1, written beside `bsd`'s copy.
//! - Handles (U111): the functions take the counted handles of `usbdivar.rs`; the ones that
//!   free in the C take their handle by value (`usbd_close_pipe`, `usbd_free_xfer`,
//!   `usbd_request_async`, the bus's `freex`), and a transfer goes back to its controller's
//!   pool when its last handle does. The queue holds a reference of each queued transfer
//!   (`PoolArc::forget` at the insert, `PoolArc::adopt` at the removal, under the queue's
//!   lock); the head is handed to the controller as a handle (`usbd_pipe_first`), never as a
//!   reference the queue could outlive.
//! - Locks against the C's `splusb()` sections: the pipe's `q` lock replaces them for the queue
//!   and its flags, the transfer's `owned` lock covers `done` for the synchronous waiter (its
//!   `msleep`), and no lock is held across a call of the controller's methods or of a
//!   callback. `usbd_transfer`'s synchronous wait and `usbd_abort_pipe` still raise
//!   `splusb()` around their loops, as the C. `usb_transfer_complete` (called at `splusb()`)
//!   takes the queue's lock twice and the transfer's once: nested at the level the caller
//!   holds, so no spl transition the C does not make; it clones the callback's argument (one
//!   count pair the C has not) so no lock is held across the callback.
//! - Methods (decision 46): `pipe->methods->x(xfer)` is `pipe.ops().x(&pipe, &xfer)`; the
//!   C's NULL `cleartoggle` is the trait's empty default, and every controller's identical
//!   `transfer` prologue is the trait's default ([`UsbPipe::transfer`]).
//! - The descriptor iterator walks the configuration's atomic bytes by offset
//!   ([`UsbdDescIter`]) and answers offsets; the caller reads the structure it expects there
//!   (`cdesc_at`), where the C casts the pointer.

use core::sync::atomic::AtomicU8;

use hal::cpu::intr::{IPL_BIO, IPL_SOFTNET, SplGuard, splraise};
use hal::ds::pinlist::PinEntry;
use hal::mem::malloc::MArray;
use hal::mem::pool::{AnyArc, PoolArc};
use hal::sync::sleep::{INFSLP, PCATCH, PRIBIO, PWAIT, tsleep_nsec, wakeup};
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UDESC_INTERFACE, UDESC_STRING, UES_HALT, UF_ENDPOINT_HALT, UR_CLEAR_FEATURE, UR_GET_STATUS,
    UR_SET_INTERFACE, USBD_SHORT_XFER_OK, UT_READ, UT_READ_ENDPOINT, UT_WRITE_ENDPOINT,
    UT_WRITE_INTERFACE, UsbConfigDescriptor, UsbDescriptor, UsbDeviceDescriptor, UsbDeviceRequest,
    UsbEndpointDescriptor, UsbInterfaceDescriptor, UsbStatus, UsbStringDescriptor, ue_get_xfertype,
    ugetw, usetw, usetw2,
};

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::usb::usb::usb_tap;
use crate::dev::usb::usb_mem::{usb_allocmem, usb_freemem};
use crate::dev::usb::usb_quirks::UsbdQuirks;
use crate::dev::usb::usb_subr::{usb_delay_ms, usbd_fill_iface, usbd_setup_pipe};
use crate::dev::usb::usbdivar::{
    ConfigRef, DeviceRef, IfaceRef, PipeRef, URQ_AUTO_DMABUF, URQ_DEV_DMABUF, URQ_REQUEST,
    USBTAP_DIR_IN, USBTAP_DIR_OUT, UsbdDevice, UsbdInterface, UsbdXfer, XFER_FREE, XFER_ONQU,
    XferRef, cdesc_at,
};
use crate::time::clock::{Timeval, sec_to_nsec};
use crate::time::ratecheck;

/// `usbd_status`.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(non_camel_case_types, reason = "OpenBSD's names, as usbdi.h has them")]
pub enum UsbdStatus {
    /// `USBD_NORMAL_COMPLETION`: must be 0.
    USBD_NORMAL_COMPLETION = 0,
    /// `USBD_IN_PROGRESS`.
    USBD_IN_PROGRESS,
    /// `USBD_PENDING_REQUESTS`.
    USBD_PENDING_REQUESTS,
    /// `USBD_NOT_STARTED`.
    USBD_NOT_STARTED,
    /// `USBD_INVAL`.
    USBD_INVAL,
    /// `USBD_NOMEM`.
    USBD_NOMEM,
    /// `USBD_CANCELLED`.
    USBD_CANCELLED,
    /// `USBD_BAD_ADDRESS`.
    USBD_BAD_ADDRESS,
    /// `USBD_IN_USE`.
    USBD_IN_USE,
    /// `USBD_NO_ADDR`.
    USBD_NO_ADDR,
    /// `USBD_SET_ADDR_FAILED`.
    USBD_SET_ADDR_FAILED,
    /// `USBD_NO_POWER`.
    USBD_NO_POWER,
    /// `USBD_TOO_DEEP`.
    USBD_TOO_DEEP,
    /// `USBD_IOERROR`.
    USBD_IOERROR,
    /// `USBD_NOT_CONFIGURED`.
    USBD_NOT_CONFIGURED,
    /// `USBD_TIMEOUT`.
    USBD_TIMEOUT,
    /// `USBD_SHORT_XFER`.
    USBD_SHORT_XFER,
    /// `USBD_STALLED`.
    USBD_STALLED,
    /// `USBD_INTERRUPTED`.
    USBD_INTERRUPTED,
    /// `USBD_ERROR_MAX`: must be last.
    USBD_ERROR_MAX,
}

pub use UsbdStatus::*;

/// Every status, by its value.
const STATUSES: [UsbdStatus; 20] = [
    USBD_NORMAL_COMPLETION,
    USBD_IN_PROGRESS,
    USBD_PENDING_REQUESTS,
    USBD_NOT_STARTED,
    USBD_INVAL,
    USBD_NOMEM,
    USBD_CANCELLED,
    USBD_BAD_ADDRESS,
    USBD_IN_USE,
    USBD_NO_ADDR,
    USBD_SET_ADDR_FAILED,
    USBD_NO_POWER,
    USBD_TOO_DEEP,
    USBD_IOERROR,
    USBD_NOT_CONFIGURED,
    USBD_TIMEOUT,
    USBD_SHORT_XFER,
    USBD_STALLED,
    USBD_INTERRUPTED,
    USBD_ERROR_MAX,
];

impl UsbdStatus {
    /// The C's `if (err)`: anything but `USBD_NORMAL_COMPLETION` (`USBD_IN_PROGRESS`
    /// included).
    pub fn is_err(self) -> bool {
        self != USBD_NORMAL_COMPLETION
    }

    /// The status of value `v` (`USBD_ERROR_MAX` for a value past it).
    pub fn from_i32(v: i32) -> Self {
        usize::try_from(v)
            .ok()
            .and_then(|i| STATUSES.get(i).copied())
            .unwrap_or(USBD_ERROR_MAX)
    }
}

/// `usbd_callback`: a transfer's completion function, given the transfer, its `priv` and its
/// status. It may free the transfer (`usbd_request_async_cb` does): the core's own handle
/// keeps the item until the completion returns.
pub type UsbdCallback = fn(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus);

/* Open flags */
/// `USBD_EXCLUSIVE_USE`.
pub const USBD_EXCLUSIVE_USE: u8 = 0x01;

/// `USBD_DEFAULT_INTERVAL`: use default (specified by ep. desc.) interval on interrupt pipe.
pub const USBD_DEFAULT_INTERVAL: i32 = -1;

/* Request flags */
/// `USBD_NO_COPY`: do not copy data to DMA buffer.
pub const USBD_NO_COPY: u16 = 0x01;
/// `USBD_SYNCHRONOUS`: wait for completion.
pub const USBD_SYNCHRONOUS: u16 = 0x02;
// in usb.h: USBD_SHORT_XFER_OK 0x04, allow short reads.
/// `USBD_FORCE_SHORT_XFER`: force last short packet on write.
pub const USBD_FORCE_SHORT_XFER: u16 = 0x08;
/// `USBD_CATCH`: catch signals while sleeping.
pub const USBD_CATCH: u16 = 0x10;

/// `USBD_NO_TIMEOUT`.
pub const USBD_NO_TIMEOUT: u32 = 0;
/// `USBD_DEFAULT_TIMEOUT`: ms = 5 s.
pub const USBD_DEFAULT_TIMEOUT: u32 = 5000;

/// `DEVINFOSIZE`.
pub const DEVINFOSIZE: usize = 1024;

/// `IPL_USB`: the host controllers' interrupt level.
pub const IPL_USB: i32 = IPL_BIO;
/// `IPL_SOFTUSB`: the USB soft interrupt's level.
pub const IPL_SOFTUSB: i32 = IPL_SOFTNET;

/// `struct usbd_desc_iter`: an iterator over a configuration descriptor's descriptors, by
/// offset.
pub struct UsbdDescIter<'a> {
    /// The configuration's bytes.
    buf: &'a [AtomicU8],
    /// `cur`, an offset into `buf`.
    cur: usize,
    /// `end`, an offset into `buf`.
    end: usize,
}

impl<'a> UsbdDescIter<'a> {
    /// An iterator over the descriptors of `buf`, to its end or its `wTotalLength` if shorter.
    pub fn new(buf: &'a [AtomicU8]) -> Self {
        let total = cdesc_at::<UsbConfigDescriptor>(buf, 0)
            .map_or(buf.len(), |cd| usize::from(ugetw(cd.wTotalLength)));
        Self {
            buf,
            cur: 0,
            end: total.min(buf.len()),
        }
    }

    /// The `T` at offset `off` (a descriptor [`usbd_desc_iter_next`] answered), `None` when it
    /// does not fit.
    pub fn at<T: sysdefs::base::pod::AbiPod>(&self, off: usize) -> Option<T> {
        cdesc_at(&self.buf[..self.end], off)
    }
}

/// `usb_task`'s function: runs with the argument `usb_init_task` gave.
pub type UsbTaskFn = fn(arg: Option<&AnyArc>);

/// `struct usb_task`: the work `usb.c`'s task threads run in process context (device
/// discovery, and the drivers' short tasks). The argument is a counted handle; a task whose
/// argument holds the task's owner (a transfer's abort task) is a cycle its owner breaks
/// with [`UsbTask::clear`] once the task can no longer run.
pub struct UsbTask {
    /// `next`: on one of `usb.c`'s queues.
    pub next: PinEntry<UsbTask>,
    /// `dev`: set by `usb_add_task`.
    pub dev: ReadMostly<Option<DeviceRef>>,
    /// `fun` and `arg`.
    run: ReadMostly<Option<(UsbTaskFn, Option<AnyArc>)>>,
    /// `type`: `USB_TASK_TYPE_*`.
    pub ty: crate::net::if_var::AtomicCell<u8>,
    /// `state`: `USB_TASK_STATE_*`.
    pub state: crate::net::if_var::AtomicCell<u32>,
}

/// `USB_TASK_TYPE_GENERIC`.
pub const USB_TASK_TYPE_GENERIC: u8 = 0;
/// `USB_TASK_TYPE_EXPLORE`.
pub const USB_TASK_TYPE_EXPLORE: u8 = 1;
/// `USB_TASK_TYPE_ABORT`.
pub const USB_TASK_TYPE_ABORT: u8 = 2;

/// `USB_TASK_STATE_NONE`.
pub const USB_TASK_STATE_NONE: u32 = 0x0;
/// `USB_TASK_STATE_ONQ`.
pub const USB_TASK_STATE_ONQ: u32 = 0x1;
/// `USB_TASK_STATE_RUN`.
pub const USB_TASK_STATE_RUN: u32 = 0x2;

impl UsbTask {
    /// An idle task with no function (a task in a zeroed softc).
    pub const fn new() -> Self {
        Self {
            next: PinEntry::new(),
            dev: ReadMostly::new(None),
            run: ReadMostly::new(None),
            ty: crate::net::if_var::AtomicCell::new(),
            state: crate::net::if_var::AtomicCell::new(),
        }
    }

    /// The function and a handle of its argument, to call with no lock held.
    pub fn work(&self) -> Option<(UsbTaskFn, Option<AnyArc>)> {
        self.run.read().as_ref().map(|(f, a)| (*f, a.clone()))
    }

    /// The function and its argument forgotten (the argument dropped by the caller's thread,
    /// outside the slot).
    pub fn clear(&self) {
        let old = self.run.replace(None);
        drop(old);
    }
}

impl Default for UsbTask {
    fn default() -> Self {
        Self::new()
    }
}

hal::pin_adapter!(
    /// `TAILQ_ENTRY(usb_task) next`: `usb.c`'s task queues.
    pub UsbTaskList: UsbTask, next
);

/// `struct usb_devno`: a vendor/product pair in a driver's match table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbDevno {
    /// `ud_vendor`.
    pub ud_vendor: u16,
    /// `ud_product`: `USB_PRODUCT_ANY` matches all.
    pub ud_product: u16,
}

impl AsRef<UsbDevno> for UsbDevno {
    fn as_ref(&self) -> &UsbDevno {
        self
    }
}

/// `USB_PRODUCT_ANY`.
pub const USB_PRODUCT_ANY: u16 = 0xffff;

/// `struct usb_attach_arg`: what a USB device or interface driver's match and attach get as
/// `aux`, from `usbd_probe_and_attach`, for the `config_found` that hands it over.
pub struct UsbAttachArg<'a> {
    /// `port`.
    pub port: i32,
    /// `configno`.
    pub configno: i32,
    /// `ifaceno`.
    pub ifaceno: i32,
    /// `vendor`.
    pub vendor: i32,
    /// `product`.
    pub product: i32,
    /// `release`.
    pub release: i32,
    /// `device`: current device.
    pub device: DeviceRef,
    /// `iface`: current interface.
    pub iface: Option<IfaceRef>,
    /// `usegeneric`.
    pub usegeneric: i32,
    /// `ifaces[0..nifaces]`: all interfaces, empty when matching the whole device.
    pub ifaces: &'a [IfaceRef],
    /// `cookie`: correlates the drivers attached from one device (audio and wskbd); the C's
    /// `++cookie` of a static pointer, a counter never dereferenced.
    pub cookie: usize,
}

/* Match codes. */
/* First five codes is for a whole device. */
/// `UMATCH_VENDOR_PRODUCT_REV`.
pub const UMATCH_VENDOR_PRODUCT_REV: i32 = 14;
/// `UMATCH_VENDOR_PRODUCT`.
pub const UMATCH_VENDOR_PRODUCT: i32 = 13;
/// `UMATCH_VENDOR_DEVCLASS_DEVPROTO`.
pub const UMATCH_VENDOR_DEVCLASS_DEVPROTO: i32 = 12;
/// `UMATCH_DEVCLASS_DEVSUBCLASS_DEVPROTO`.
pub const UMATCH_DEVCLASS_DEVSUBCLASS_DEVPROTO: i32 = 11;
/// `UMATCH_DEVCLASS_DEVSUBCLASS`.
pub const UMATCH_DEVCLASS_DEVSUBCLASS: i32 = 10;
/* Next six codes are for interfaces. */
/// `UMATCH_VENDOR_PRODUCT_REV_CONF_IFACE`.
pub const UMATCH_VENDOR_PRODUCT_REV_CONF_IFACE: i32 = 9;
/// `UMATCH_VENDOR_PRODUCT_CONF_IFACE`.
pub const UMATCH_VENDOR_PRODUCT_CONF_IFACE: i32 = 8;
/// `UMATCH_VENDOR_IFACESUBCLASS_IFACEPROTO`.
pub const UMATCH_VENDOR_IFACESUBCLASS_IFACEPROTO: i32 = 7;
/// `UMATCH_VENDOR_IFACESUBCLASS`.
pub const UMATCH_VENDOR_IFACESUBCLASS: i32 = 6;
/// `UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO`.
pub const UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO: i32 = 5;
/// `UMATCH_IFACECLASS_IFACESUBCLASS`.
pub const UMATCH_IFACECLASS_IFACESUBCLASS: i32 = 4;
/// `UMATCH_IFACECLASS`.
pub const UMATCH_IFACECLASS: i32 = 3;
/// `UMATCH_IFACECLASS_GENERIC`.
pub const UMATCH_IFACECLASS_GENERIC: i32 = 2;
/* Generic driver */
/// `UMATCH_GENERIC`.
pub const UMATCH_GENERIC: i32 = 1;
/* No match */
/// `UMATCH_NONE`.
pub const UMATCH_NONE: i32 = 0;

/// `splusb()`: the USB soft interrupt blocked until the guard drops.
pub fn splusb() -> SplGuard {
    splraise(IPL_SOFTUSB)
}

/// `splhardusb()`: the controllers' interrupts blocked until the guard drops.
pub fn splhardusb() -> SplGuard {
    splraise(IPL_USB)
}

/// `usb_init_task(t, f, a, y)`.
pub fn usb_init_task(t: &UsbTask, f: UsbTaskFn, a: Option<AnyArc>, y: u8) {
    let old = t.run.replace(Some((f, a)));
    t.ty.set(y);
    t.state.set(USB_TASK_STATE_NONE);
    drop(old);
}

/// `usbd_is_dying`.
pub fn usbd_is_dying(dev: &UsbdDevice) -> bool {
    dev.dying.get() != 0 || dev.bus().dying.get() != 0
}

/// `usbd_deactivate`.
pub fn usbd_deactivate(dev: &UsbdDevice) {
    dev.dying.set(1);
}

/// `usbd_ref_incr`.
pub fn usbd_ref_incr(dev: &UsbdDevice) {
    dev.ref_cnt.set(dev.ref_cnt.get().wrapping_add(1));
}

/// `usbd_ref_decr`: the last one wakes `usbd_ref_wait`.
pub fn usbd_ref_decr(dev: &UsbdDevice) {
    let n = dev.ref_cnt.get().wrapping_sub(1);
    dev.ref_cnt.set(n);
    if n == 0 {
        wakeup(core::ptr::from_ref(&dev.ref_cnt));
    }
}

/// `usbd_ref_wait`: sleeps until no process uses the device (rechecked each minute).
pub fn usbd_ref_wait(dev: &UsbdDevice) {
    while dev.ref_cnt.get() > 0 {
        let _ = tsleep_nsec(
            core::ptr::from_ref(&dev.ref_cnt),
            PWAIT,
            "usbref",
            sec_to_nsec(60),
        );
    }
}

/// `usbd_get_devcnt`.
pub fn usbd_get_devcnt(dev: &UsbdDevice) -> i32 {
    dev.ndevs.get()
}

/// `usbd_claim_iface`.
pub fn usbd_claim_iface(dev: &UsbdDevice, ifaceno: usize) {
    if let Some(i) = dev.iface(ifaceno) {
        i.claimed.set(1);
    }
}

/// `usbd_iface_claimed`.
pub fn usbd_iface_claimed(dev: &UsbdDevice, ifaceno: usize) -> bool {
    dev.iface(ifaceno).is_some_and(|i| i.claimed.get() != 0)
}

/// `usbd_open_pipe`: a pipe on the endpoint of address `address` of `iface`, its default
/// interval.
pub fn usbd_open_pipe(iface: &IfaceRef, address: u8, flags: u8) -> Result<PipeRef, UsbdStatus> {
    usbd_open_pipe_ival(iface, address, flags, USBD_DEFAULT_INTERVAL)
}

/// `usbd_open_pipe_ival`: `USBD_BAD_ADDRESS` when the setting has no such endpoint,
/// `USBD_IN_USE` for `USBD_EXCLUSIVE_USE` of an endpoint with a pipe open.
pub fn usbd_open_pipe_ival(
    iface: &IfaceRef,
    address: u8,
    flags: u8,
    ival: i32,
) -> Result<PipeRef, UsbdStatus> {
    let Some(alt) = iface.alt() else {
        return Err(USBD_BAD_ADDRESS);
    };
    let Some(ep) = alt
        .endpoints()
        .iter()
        .find(|ep| ep.edesc().bEndpointAddress == address)
    else {
        return Err(USBD_BAD_ADDRESS);
    };
    if flags & USBD_EXCLUSIVE_USE != 0 && ep.refcnt.get() != 0 {
        return Err(USBD_IN_USE);
    }
    let p = usbd_setup_pipe(iface.device(), Some(iface), ep, ival)?;
    iface.npipes.set(iface.npipes.get() + 1);
    Ok(p)
}

/// `usbd_open_pipe_intr`: an exclusive pipe on an interrupt endpoint with its repeating
/// transfer of `len` bytes queued, `cb` called with `priv` on each completion (the data read
/// by [`usbd_xfer_copy_out`] there).
pub fn usbd_open_pipe_intr(
    iface: &IfaceRef,
    address: u8,
    flags: u16,
    priv_: Option<AnyArc>,
    len: u32,
    cb: UsbdCallback,
    ival: i32,
) -> Result<PipeRef, UsbdStatus> {
    let ipipe = usbd_open_pipe_ival(iface, address, USBD_EXCLUSIVE_USE, ival)?;
    let Some(xfer) = usbd_alloc_xfer(iface.device()) else {
        usbd_close_pipe(ipipe);
        return Err(USBD_NOMEM);
    };
    usbd_setup_xfer(&xfer, &ipipe, priv_, len, flags, USBD_NO_TIMEOUT, Some(cb));
    {
        let mut q = ipipe.lock();
        q.intrxfer = Some(xfer.clone());
        q.repeat = true;
    }
    let err = usbd_transfer(&xfer);
    if err != USBD_IN_PROGRESS {
        let old = {
            let mut q = ipipe.lock();
            q.repeat = false;
            q.intrxfer.take()
        };
        drop(old);
        usbd_free_xfer(xfer);
        usbd_close_pipe(ipipe);
        return Err(err);
    }
    Ok(ipipe)
}

/// `usbd_close_pipe`: aborts what is queued, closes the controller's side and frees the
/// repeating transfer; the pipe goes with its last handle.
pub fn usbd_close_pipe(pipe: PipeRef) -> UsbdStatus {
    if !pipe.queue.is_empty(&pipe.lock()) {
        usbd_abort_pipe(&pipe);
    }
    // Default pipes are never counted.
    if let Some(iface) = pipe.iface() {
        iface.npipes.set(iface.npipes.get().saturating_sub(1));
    }
    let ep = pipe.endpoint();
    ep.refcnt.set(ep.refcnt.get() - 1);
    pipe.ops().close(&pipe);
    let intrxfer = pipe.lock().intrxfer.take();
    if let Some(x) = intrxfer {
        usbd_free_xfer(x);
    }
    USBD_NORMAL_COMPLETION
}

/// `usbd_transfer`: submits `xfer` (its buffer made when it has none); a synchronous transfer
/// waits for its completion, polling the controller when the bus polls, and answers its
/// status.
pub fn usbd_transfer(xfer: &XferRef) -> UsbdStatus {
    let Some(pipe) = xfer.pipe() else {
        kpanic(format_args!("usbd_transfer: xfer without a pipe"));
    };
    let dev = pipe.device();
    let bus = dev.bus();
    let polling = bus.use_polling.get() != 0;

    if usbd_is_dying(dev) {
        return USBD_IOERROR;
    }
    xfer.set_done(false);
    xfer.status.set(USBD_NOT_STARTED);

    if pipe.aborting() {
        return USBD_CANCELLED;
    }

    // If there is no buffer, allocate one.
    if xfer.rqflags.get() & URQ_DEV_DMABUF == 0 {
        if let Err(e) = xfer_buffer(xfer, xfer.length.get() as usize) {
            return e;
        }
    }

    usb_tap(bus, xfer, USBTAP_DIR_OUT);

    let err = pipe.ops().transfer(&pipe, xfer);

    if xfer.flags.get() & USBD_SYNCHRONOUS == 0 {
        return err;
    }

    // Sync transfer, wait for completion.
    if err != USBD_IN_PROGRESS {
        return err;
    }

    let _s = splusb();
    if polling {
        // The C's `int timo = xfer->timeout`.
        let mut timo = xfer.timeout.get() as i32;
        while timo >= 0 {
            usb_delay_ms(bus, 1);
            if bus.dying.get() != 0 {
                xfer.status.set(USBD_IOERROR);
                usb_transfer_complete(xfer);
                break;
            }
            usbd_dopoll(dev);
            if xfer.done() {
                break;
            }
            timo -= 1;
        }
        if timo < 0 {
            // The controller's `done` forgets the transfer (U120).
            xfer.status.set(USBD_TIMEOUT);
            usb_transfer_complete(xfer);
        }
    } else {
        let prio = PRIBIO
            | if xfer.flags.get() & USBD_CATCH != 0 {
                PCATCH
            } else {
                0
            };
        let mut og = xfer.owned.lock();
        while !xfer.done() {
            let r = og.sleep_nsec(xfer.chan(), prio, "usbsyn", INFSLP);
            if let Err(e) = r
                && !xfer.done()
            {
                drop(og);
                usbd_abort_pipe(&pipe);
                xfer.status.set(if e == Errno::EINTR {
                    USBD_INTERRUPTED
                } else {
                    USBD_TIMEOUT
                });
                og = xfer.owned.lock();
            }
        }
    }
    xfer.status.get()
}

/// The transfer given a buffer of `size` bytes at least: the one it holds (device or automatic)
/// when large enough, else a new automatic one (`URQ_AUTO_DMABUF`), the old given back.
fn xfer_buffer(xfer: &UsbdXfer, size: usize) -> Result<(), UsbdStatus> {
    if xfer
        .owned
        .lock()
        .dmabuf
        .as_ref()
        .is_some_and(|b| b.len() >= size)
    {
        return Ok(());
    }
    let bus = xfer.device().bus();
    let new = usb_allocmem(bus, size, 0, 0)?;
    let old = xfer.owned.lock().dmabuf.replace(new);
    xfer.rqflags
        .set((xfer.rqflags.get() & !URQ_DEV_DMABUF) | URQ_AUTO_DMABUF);
    if let Some(old) = old {
        usb_freemem(bus, old);
    }
    Ok(())
}

/// The bytes `src` written into the transfer's buffer from byte `off` (the C's `buffer` before
/// `usbd_transfer`'s copy): a buffer of the transfer's length, or more, is made first when it
/// has none or a shorter one; `USBD_NOMEM` when there is no memory.
pub fn usbd_xfer_copy_in(xfer: &UsbdXfer, off: usize, src: &[u8]) -> Result<(), UsbdStatus> {
    let end = off.checked_add(src.len()).ok_or(USBD_INVAL)?;
    xfer_buffer(xfer, end.max(xfer.length.get() as usize))?;
    if let Some(b) = xfer.owned.lock().dmabuf.as_mut() {
        b.copy_in(off, src);
    }
    Ok(())
}

/// The transfer's buffer from byte `off` into `dst` (the C's copy into `buffer` at the
/// completion; `actlen` says how many bytes are valid); how many bytes were copied (0 with no
/// buffer).
pub fn usbd_xfer_copy_out(xfer: &UsbdXfer, off: usize, dst: &mut [u8]) -> usize {
    let og = xfer.owned.lock();
    let Some(b) = og.dmabuf.as_ref() else {
        return 0;
    };
    let n = b.len().saturating_sub(off).min(dst.len());
    b.copy_out(off, &mut dst[..n]);
    n
}

/// `usbd_alloc_buffer(xfer, size)`: a device buffer of `size` bytes for the transfer
/// (`URQ_DEV_DMABUF`), which keeps it until [`usbd_free_buffer`]; `USBD_NOMEM` when there is
/// no memory.
pub fn usbd_alloc_buffer(xfer: &UsbdXfer, size: u32) -> Result<(), UsbdStatus> {
    let bus = xfer.device().bus();
    if xfer.rqflags.get() & (URQ_DEV_DMABUF | URQ_AUTO_DMABUF) != 0 {
        printf(format_args!(
            "usbd_alloc_buffer: xfer already has a buffer\n"
        ));
    }
    let new = usb_allocmem(bus, size as usize, 0, 0)?;
    let old = xfer.owned.lock().dmabuf.replace(new);
    xfer.rqflags
        .set((xfer.rqflags.get() & !URQ_AUTO_DMABUF) | URQ_DEV_DMABUF);
    if let Some(old) = old {
        usb_freemem(bus, old);
    }
    Ok(())
}

/// `usbd_free_buffer`: the transfer's buffer given back.
pub fn usbd_free_buffer(xfer: &UsbdXfer) {
    if xfer.rqflags.get() & (URQ_DEV_DMABUF | URQ_AUTO_DMABUF) == 0 {
        printf(format_args!("usbd_free_buffer: no buffer\n"));
        return;
    }
    xfer.rqflags
        .set(xfer.rqflags.get() & !(URQ_DEV_DMABUF | URQ_AUTO_DMABUF));
    let old = xfer.owned.lock().dmabuf.take();
    if let Some(old) = old {
        usb_freemem(xfer.device().bus(), old);
    }
}

/// `usbd_alloc_xfer`: a transfer of the device's controller, free, its timeout unset.
pub fn usbd_alloc_xfer(dev: &DeviceRef) -> Option<XferRef> {
    let xfer = dev.bus().ops().allocx()?;
    xfer.busy_free.set(XFER_FREE);
    xfer.set_device(dev);
    xfer.timeout_handle.clear();
    Some(xfer)
}

/// `usbd_free_xfer`: the buffer given back and the transfer to its controller. A transfer
/// still queued is refused with the C's line (and its handle dropped: the queue keeps its
/// own). What the transfer holds (its pipe, argument, callback, frame lengths, the timeout's
/// and the abort task's arguments) is forgotten first, so no cycle through it outlives it.
pub fn usbd_free_xfer(xfer: XferRef) {
    if xfer.rqflags.get() & (URQ_DEV_DMABUF | URQ_AUTO_DMABUF) != 0 {
        usbd_free_buffer(&xfer);
    }
    if xfer.busy_free.get() != XFER_FREE {
        printf(format_args!(
            "usbd_free_xfer: xfer={:p} not free\n",
            xfer.chan()
        ));
        return;
    }
    let old = core::mem::take(&mut *xfer.owned.lock());
    drop(old);
    xfer.timeout_handle.clear();
    xfer.abort_task.clear();
    let bus = xfer.device().bus().clone();
    bus.ops().freex(xfer);
}

/// The transfer's owned members replaced; the old ones back, to drop with no lock held.
fn set_owned(
    xfer: &UsbdXfer,
    pipe: Option<PipeRef>,
    priv_: Option<AnyArc>,
    callback: Option<UsbdCallback>,
) -> (Option<PipeRef>, Option<AnyArc>) {
    let mut og = xfer.owned.lock();
    og.callback = callback;
    (
        core::mem::replace(&mut og.pipe, pipe),
        core::mem::replace(&mut og.priv_, priv_),
    )
}

/// `usbd_setup_xfer`: `xfer` set up for `pipe` (its data through [`usbd_xfer_copy_in`]).
pub fn usbd_setup_xfer(
    xfer: &UsbdXfer,
    pipe: &PipeRef,
    priv_: Option<AnyArc>,
    length: u32,
    flags: u16,
    timeout: u32,
    callback: Option<UsbdCallback>,
) {
    let old = set_owned(xfer, Some(pipe.clone()), priv_, callback);
    xfer.length.set(length);
    xfer.actlen.set(0);
    xfer.flags.set(flags);
    xfer.timeout.set(timeout);
    xfer.status.set(USBD_NOT_STARTED);
    xfer.rqflags.set(xfer.rqflags.get() & !URQ_REQUEST);
    xfer.nframes.set(0);
    drop(old);
}

/// `usbd_setup_default_xfer`: `xfer` set up for the request `req` on the device's default
/// pipe.
#[allow(clippy::too_many_arguments, reason = "the C's eight parameters")]
pub fn usbd_setup_default_xfer(
    xfer: &UsbdXfer,
    dev: &UsbdDevice,
    priv_: Option<AnyArc>,
    timeout: u32,
    req: &UsbDeviceRequest,
    length: u32,
    flags: u16,
    callback: Option<UsbdCallback>,
) {
    let old = set_owned(xfer, dev.default_pipe(), priv_, callback);
    xfer.length.set(length);
    xfer.actlen.set(0);
    xfer.flags.set(flags);
    xfer.timeout.set(timeout);
    xfer.status.set(USBD_NOT_STARTED);
    xfer.set_request(req);
    xfer.rqflags.set(xfer.rqflags.get() | URQ_REQUEST);
    xfer.nframes.set(0);
    drop(old);
}

/// `usbd_setup_isoc_xfer`: `xfer` set up for the frames of `frlengths` (their sum the
/// length), which the transfer holds and the controller rewrites with the actual lengths.
pub fn usbd_setup_isoc_xfer(
    xfer: &UsbdXfer,
    pipe: &PipeRef,
    priv_: Option<AnyArc>,
    frlengths: MArray<u16>,
    flags: u16,
    callback: Option<UsbdCallback>,
) {
    let length = frlengths
        .iter()
        .fold(0u32, |a, &l| a.wrapping_add(u32::from(l)));
    let nframes = frlengths.len() as u32;
    let old = set_owned(xfer, Some(pipe.clone()), priv_, callback);
    let old_fr = xfer.owned.lock().frlengths.replace(frlengths);
    xfer.length.set(length);
    xfer.actlen.set(0);
    xfer.flags.set(flags);
    xfer.timeout.set(USBD_NO_TIMEOUT);
    xfer.status.set(USBD_NOT_STARTED);
    xfer.rqflags.set(xfer.rqflags.get() & !URQ_REQUEST);
    xfer.nframes.set(nframes);
    drop(old);
    drop(old_fr);
}

/// `usbd_get_xfer_status`: the transfer's `priv`, `actlen` and status.
pub fn usbd_get_xfer_status(xfer: &UsbdXfer) -> (Option<AnyArc>, u32, UsbdStatus) {
    let priv_ = xfer.owned.lock().priv_.clone();
    (priv_, xfer.actlen.get(), xfer.status.get())
}

/// `usbd_get_config_descriptor`: the device's configuration, `None` unconfigured.
pub fn usbd_get_config_descriptor(dev: &UsbdDevice) -> Option<ConfigRef> {
    dev.cfg()
}

/// `usbd_get_interface_descriptor`.
pub fn usbd_get_interface_descriptor(iface: &UsbdInterface) -> Option<UsbInterfaceDescriptor> {
    iface.idesc()
}

/// `usbd_get_device_descriptor`.
pub fn usbd_get_device_descriptor(dev: &UsbdDevice) -> UsbDeviceDescriptor {
    dev.ddesc()
}

/// `usbd_interface2endpoint_descriptor`: endpoint `index` of the current setting.
pub fn usbd_interface2endpoint_descriptor(
    iface: &UsbdInterface,
    index: u8,
) -> Option<UsbEndpointDescriptor> {
    let idesc = iface.idesc()?;
    if index >= idesc.bNumEndpoints {
        return None;
    }
    iface.endpoint(usize::from(index)).map(|ep| ep.edesc())
}

/// `usbd_abort_pipe`: the repeat stopped and every queued transfer aborted by the controller,
/// head first, until the queue is empty.
pub fn usbd_abort_pipe(pipe: &PipeRef) {
    let _s = splusb();
    {
        let mut q = pipe.lock();
        q.repeat = false;
        q.aborting = true;
    }
    while let Some(xfer) = usbd_pipe_first(pipe) {
        // Make the HC abort it (and invoke the callback).
        pipe.ops().abort(pipe, &xfer);
    }
    pipe.lock().aborting = false;
}

/// `usbd_clear_endpoint_stall`: the controller's toggle reset and `CLEAR_FEATURE(HALT)` sent.
pub fn usbd_clear_endpoint_stall(pipe: &PipeRef) -> UsbdStatus {
    // Clearing an endpoint stall resets the endpoint toggle, so do the same to the HC toggle.
    usbd_clear_endpoint_toggle(pipe);
    let req = clear_halt_request(pipe);
    usbd_do_request(pipe.device(), &req, &mut [])
}

/// The `CLEAR_FEATURE(ENDPOINT_HALT)` request of `pipe`'s endpoint.
fn clear_halt_request(pipe: &PipeRef) -> UsbDeviceRequest {
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_ENDPOINT,
        bRequest: UR_CLEAR_FEATURE,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, UF_ENDPOINT_HALT);
    usetw(
        &mut req.wIndex,
        u16::from(pipe.endpoint().edesc().bEndpointAddress),
    );
    usetw(&mut req.wLength, 0);
    req
}

/// `usbd_clear_endpoint_stall_async`.
pub fn usbd_clear_endpoint_stall_async(pipe: &PipeRef) -> UsbdStatus {
    usbd_clear_endpoint_toggle(pipe);
    let req = clear_halt_request(pipe);
    let Some(xfer) = usbd_alloc_xfer(pipe.device()) else {
        return USBD_NOMEM;
    };
    usbd_request_async(xfer, &req, None, None)
}

/// `usbd_clear_endpoint_toggle`.
pub fn usbd_clear_endpoint_toggle(pipe: &PipeRef) {
    pipe.ops().cleartoggle(pipe);
}

/// `usbd_device2interface_handle`: interface `ifaceno`, by index, else the interface whose
/// `bInterfaceNumber` it is (some devices number them with gaps).
pub fn usbd_device2interface_handle(dev: &UsbdDevice, ifaceno: u8) -> Result<IfaceRef, UsbdStatus> {
    let Some(cfg) = dev.cfg() else {
        return Err(USBD_NOT_CONFIGURED);
    };
    let ifaces = cfg.ifaces();
    if let Some(i) = ifaces.get(usize::from(ifaceno)) {
        return Ok(i.clone());
    }
    ifaces
        .iter()
        .find(|i| i.idesc().is_some_and(|d| d.bInterfaceNumber == ifaceno))
        .cloned()
        .ok_or(USBD_INVAL)
}

/// `usbd_set_interface`: alternate setting `altno`, refused while a pipe is open; the old
/// setting stays when the new one cannot be parsed.
pub fn usbd_set_interface(iface: &IfaceRef, altno: i32) -> UsbdStatus {
    if iface.npipes.get() != 0 {
        return USBD_IN_USE;
    }
    let dev = iface.device();
    let Some(cfg) = dev.cfg() else {
        return USBD_INVAL;
    };
    if let Err(e) = usbd_fill_iface(dev, cfg.bytes(), iface, altno) {
        return e;
    }
    let Some(idesc) = iface.idesc() else {
        printf(format_args!("usbd_set_interface: NULL pointer\n"));
        return USBD_INVAL;
    };
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_INTERFACE,
        bRequest: UR_SET_INTERFACE,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, u16::from(idesc.bAlternateSetting));
    usetw(&mut req.wIndex, u16::from(idesc.bInterfaceNumber));
    usetw(&mut req.wLength, 0);
    usbd_do_request(dev, &req, &mut [])
}

/// `usbd_get_no_alts`: how many alternate settings interface `ifaceno` has in `cdesc`. A
/// descriptor of length 0 ends the walk (the C would loop for ever, row 111).
pub fn usbd_get_no_alts(cdesc: &[AtomicU8], ifaceno: i32) -> i32 {
    let end = cdesc_at::<UsbConfigDescriptor>(cdesc, 0)
        .map_or(0, |cd| usize::from(ugetw(cd.wTotalLength)))
        .min(cdesc.len());
    let byte = |i: usize| -> u8 {
        cdesc
            .get(i)
            .map_or(0, |b| b.load(core::sync::atomic::Ordering::Relaxed))
    };
    let mut n = 0;
    let mut p = 0;
    while p < end {
        let blen = usize::from(byte(p));
        if blen == 0 {
            break;
        }
        if p + blen <= end && byte(p + 1) == UDESC_INTERFACE && i32::from(byte(p + 2)) == ifaceno {
            n += 1;
        }
        p += blen;
    }
    n
}

/// `usbd_get_interface_altindex`.
pub fn usbd_get_interface_altindex(iface: &UsbdInterface) -> i32 {
    iface.altindex()
}

/// `SIMPLEQ_FIRST(&pipe->queue)`, counted: what the controller starts or aborts.
pub fn usbd_pipe_first(pipe: &PipeRef) -> Option<XferRef> {
    let q = pipe.lock();
    pipe.queue.first(&q).and_then(PoolArc::from_ref)
}

/// `usb_transfer_complete`: called at `splusb()` by the controller (or by the core, for a
/// polled synchronous transfer) once `xfer`'s status and `actlen` are final. Takes it off its
/// pipe's queue unless the pipe repeats, counts it, marks it done, taps it, calls the
/// controller's `done` and the callback (for a repeating pipe the callback first), wakes a
/// synchronous waiter and starts the queue's next transfer. A transfer not on its queue is
/// refused with the C's line.
pub fn usb_transfer_complete(xfer: &XferRef) {
    let Some(pipe) = xfer.pipe() else {
        printf(format_args!(
            "usb_transfer_complete: xfer={:p} not on queue\n",
            xfer.chan()
        ));
        return;
    };
    let bus = pipe.device().bus();
    let polling = bus.use_polling.get() != 0;

    let repeat;
    let queued;
    {
        let mut q = pipe.lock();
        if xfer.busy_free.get() != XFER_ONQU {
            drop(q);
            printf(format_args!(
                "usb_transfer_complete: xfer={:p} not on queue\n",
                xfer.chan()
            ));
            return;
        }
        // XXXX
        if polling {
            q.running = false;
        }
        if xfer.actlen.get() > xfer.length.get() {
            printf(format_args!(
                "usb_transfer_complete: actlen > len {} > {}\n",
                xfer.actlen.get(),
                xfer.length.get()
            ));
            xfer.actlen.set(xfer.length.get());
        }
        repeat = q.repeat;
        if repeat {
            queued = None;
        } else {
            // Remove request from queue.
            kassert!(
                pipe.queue
                    .first(&q)
                    .is_some_and(|f| core::ptr::eq(f, &**xfer))
            );
            pipe.queue.remove_first(&mut q);
            xfer.busy_free.set(XFER_FREE);
            queued = PoolArc::adopt(&**xfer);
        }
    }

    // Count completed transfers.
    bus.count_request(usize::from(ue_get_xfertype(
        pipe.endpoint().edesc().bmAttributes,
    )));

    if xfer.status.get() == USBD_NORMAL_COMPLETION
        && xfer.actlen.get() < xfer.length.get()
        && xfer.flags.get() & USBD_SHORT_XFER_OK == 0
    {
        xfer.status.set(USBD_SHORT_XFER);
    }
    let (callback, priv_) = {
        let og = xfer.owned.lock();
        xfer.set_done(true);
        (og.callback, og.priv_.clone())
    };

    usb_tap(bus, xfer, USBTAP_DIR_IN);

    let status = xfer.status.get();
    let flags = xfer.flags.get();

    if repeat {
        if let Some(cb) = callback {
            cb(xfer, priv_.as_ref(), xfer.status.get());
        }
        pipe.ops().done(&pipe, xfer);
    } else {
        pipe.ops().done(&pipe, xfer);
        if let Some(cb) = callback {
            cb(xfer, priv_.as_ref(), xfer.status.get());
        }
    }
    drop(priv_);

    if flags & USBD_SYNCHRONOUS != 0 && !polling {
        wakeup(xfer.chan());
    }
    drop(queued);

    let mut q = pipe.lock();
    if !q.repeat {
        // XXX should we stop the queue on all errors?
        if matches!(status, USBD_CANCELLED | USBD_IOERROR | USBD_TIMEOUT) && pipe.iface().is_some()
        {
            // not control pipe
            q.running = false;
        } else {
            drop(q);
            usbd_start_next(&pipe);
        }
    }
}

/// `usb_insert_transfer`: `xfer` queued on its pipe (a reference parked for the queue);
/// `USBD_NORMAL_COMPLETION` when the pipe was idle (the caller starts it), `USBD_IN_PROGRESS`
/// when it runs, `USBD_INVAL` (with the C's line) for a transfer already queued.
pub fn usb_insert_transfer(xfer: &XferRef) -> UsbdStatus {
    let Some(pipe) = xfer.pipe() else {
        kpanic(format_args!("usb_insert_transfer: xfer without a pipe"));
    };
    let mut q = pipe.lock();
    if xfer.busy_free.get() != XFER_FREE {
        drop(q);
        printf(format_args!(
            "usb_insert_transfer: xfer={:p} not free\n",
            xfer.chan()
        ));
        return USBD_INVAL;
    }
    xfer.busy_free.set(XFER_ONQU);
    // The queue's reference, adopted back by the removal.
    PoolArc::forget(xfer.clone());
    pipe.queue.insert_tail(&mut q, xfer.as_pin());
    if q.running {
        USBD_IN_PROGRESS
    } else {
        q.running = true;
        USBD_NORMAL_COMPLETION
    }
}

/// `usbd_start_next`: called at `splusb()`; starts the queue's head, or marks the pipe idle.
pub fn usbd_start_next(pipe: &PipeRef) {
    hal::cpu::intr::splassert(IPL_SOFTUSB, "usbd_start_next");
    let Some(xfer) = usbd_pipe_first(pipe) else {
        pipe.lock().running = false;
        return;
    };
    let err = pipe.ops().start(pipe, &xfer);
    if err != USBD_IN_PROGRESS {
        printf(format_args!("usbd_start_next: error={}\n", err as i32));
        pipe.lock().running = false;
        // XXX do what?
    }
}

/// `usbd_do_request`: the request `req` sent on the default pipe and waited for, its data
/// stage `data` (written to the device, or read into it).
pub fn usbd_do_request(dev: &DeviceRef, req: &UsbDeviceRequest, data: &mut [u8]) -> UsbdStatus {
    usbd_do_request_flags(dev, req, data, 0, None, USBD_DEFAULT_TIMEOUT)
}

/// `usbd_do_request_flags`: as [`usbd_do_request`] with request flags, the transfer's actual
/// length back in `actlen`, and a timeout; a control endpoint that stalls has its halt
/// cleared (`GET_STATUS`, then `CLEAR_FEATURE(HALT)` when it says halted), and the stall is
/// answered.
pub fn usbd_do_request_flags(
    dev: &DeviceRef,
    req: &UsbDeviceRequest,
    data: &mut [u8],
    flags: u16,
    actlen: Option<&mut i32>,
    timeout: u32,
) -> UsbdStatus {
    if dev.bus().intr_context.get() != 0 {
        printf(format_args!("usbd_do_request: not in process context\n"));
        return USBD_INVAL;
    }

    // If the bus is gone, don't go any further.
    if usbd_is_dying(dev) {
        return USBD_IOERROR;
    }

    let len = usize::from(ugetw(req.wLength));
    if data.len() < len {
        printf(format_args!(
            "usbd_do_request: {} bytes of data for a request of {}\n",
            data.len(),
            len
        ));
        return USBD_INVAL;
    }
    let Some(xfer) = usbd_alloc_xfer(dev) else {
        return USBD_NOMEM;
    };
    let read = req.bmRequestType & UT_READ != 0;
    let copy = flags & USBD_NO_COPY == 0;
    usbd_setup_default_xfer(
        &xfer,
        dev,
        None,
        timeout,
        req,
        len as u32,
        flags | USBD_SYNCHRONOUS,
        None,
    );
    if !read
        && copy
        && let Err(e) = usbd_xfer_copy_in(&xfer, 0, &data[..len])
    {
        usbd_free_xfer(xfer);
        return e;
    }
    let err = usbd_transfer(&xfer);
    let got = (xfer.actlen.get() as usize).min(len);
    if read && copy && got != 0 {
        usbd_xfer_copy_out(&xfer, 0, &mut data[..got]);
    }
    if let Some(a) = actlen {
        *a = xfer.actlen.get() as i32;
    }
    if err == USBD_STALLED {
        // The control endpoint has stalled. Control endpoints should not halt, but some may
        // do so anyway so clear any halt condition.
        clear_control_halt(&xfer, dev);
    }
    usbd_free_xfer(xfer);
    err
}

/// The stalled control endpoint's halt cleared through `xfer`, when `GET_STATUS` says it is
/// halted.
fn clear_control_halt(xfer: &XferRef, dev: &UsbdDevice) {
    let mut treq = UsbDeviceRequest {
        bmRequestType: UT_READ_ENDPOINT,
        bRequest: UR_GET_STATUS,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut treq.wValue, 0);
    usetw(&mut treq.wIndex, 0);
    usetw(&mut treq.wLength, size_of::<UsbStatus>() as u16);
    usbd_setup_default_xfer(
        xfer,
        dev,
        None,
        USBD_DEFAULT_TIMEOUT,
        &treq,
        size_of::<UsbStatus>() as u32,
        USBD_SYNCHRONOUS,
        None,
    );
    if usbd_transfer(xfer).is_err() {
        return;
    }
    let mut st = [0u8; size_of::<UsbStatus>()];
    usbd_xfer_copy_out(xfer, 0, &mut st);
    let s = ugetw([st[0], st[1]]);
    if s & UES_HALT == 0 {
        return;
    }
    treq.bmRequestType = UT_WRITE_ENDPOINT;
    treq.bRequest = UR_CLEAR_FEATURE;
    usetw(&mut treq.wValue, UF_ENDPOINT_HALT);
    usetw(&mut treq.wIndex, 0);
    usetw(&mut treq.wLength, 0);
    usbd_setup_default_xfer(
        xfer,
        dev,
        None,
        USBD_DEFAULT_TIMEOUT,
        &treq,
        0,
        USBD_SYNCHRONOUS,
        None,
    );
    let _ = usbd_transfer(xfer);
}

/// `usbd_request_async_cb`: frees the transfer.
pub fn usbd_request_async_cb(xfer: &XferRef, _priv: Option<&AnyArc>, _status: UsbdStatus) {
    usbd_free_xfer(xfer.clone());
}

/// `usbd_request_async`: the request sent without waiting (usable from interrupt context);
/// the transfer is the callback's (`usbd_request_async_cb`, which frees it, when `None`), or
/// freed here when it cannot be submitted. Its data, if any, is in the transfer's device
/// buffer already (`usbd_alloc_buffer`, [`usbd_xfer_copy_in`]).
pub fn usbd_request_async(
    xfer: XferRef,
    req: &UsbDeviceRequest,
    priv_: Option<AnyArc>,
    callback: Option<UsbdCallback>,
) -> UsbdStatus {
    let callback = callback.unwrap_or(usbd_request_async_cb);
    let dev = xfer.device().clone();
    usbd_setup_default_xfer(
        &xfer,
        &dev,
        priv_,
        USBD_DEFAULT_TIMEOUT,
        req,
        u32::from(ugetw(req.wLength)),
        USBD_NO_COPY,
        Some(callback),
    );
    let err = usbd_transfer(&xfer);
    if err != USBD_IN_PROGRESS {
        usbd_free_xfer(xfer);
        return err;
    }
    USBD_NORMAL_COMPLETION
}

/// `usbd_get_quirks`.
pub fn usbd_get_quirks(dev: &UsbdDevice) -> &'static UsbdQuirks {
    dev.quirks()
}

/// `usbd_dopoll`: polls the device's controller (the keyboard driver in polling mode).
pub fn usbd_dopoll(udev: &UsbdDevice) {
    udev.bus().ops().do_poll();
}

/// `usbd_set_polling`: counts a polling user in or out; while any polls, the soft interrupt's
/// pending work is run.
pub fn usbd_set_polling(dev: &UsbdDevice, on: bool) {
    let bus = dev.bus();
    let n = bus.use_polling.get();
    bus.use_polling.set(if on { n + 1 } else { n - 1 });
    // When polling we need to make sure there is nothing pending to do.
    if bus.use_polling.get() != 0 {
        bus.ops().soft_intr();
    }
}

/// `usbd_get_endpoint_descriptor`: the current setting's endpoint of address `address`.
pub fn usbd_get_endpoint_descriptor(
    iface: &UsbdInterface,
    address: u8,
) -> Option<UsbEndpointDescriptor> {
    let alt = iface.alt()?;
    alt.endpoints()
        .iter()
        .map(|ep| ep.edesc())
        .find(|ed| ed.bEndpointAddress == address)
}

/// `usbd_ratecheck()` can limit the number of error messages that occurs. When a device is
/// unplugged it may take up to 0.25s for the hub driver to notice it. If the driver
/// continuously tries to do I/O operations this can generate a large number of messages.
pub fn usbd_ratecheck(last: &mut Timeval) -> bool {
    // 0.25 s
    let errinterval = Timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    ratecheck(last, &errinterval)
}

/// `usbd_match_device`: search for a vendor/product pair in an array whose entries are, or
/// begin with, a [`UsbDevno`].
pub fn usbd_match_device<T: AsRef<UsbDevno>>(tbl: &[T], vendor: u16, product: u16) -> Option<&T> {
    tbl.iter().find(|e| {
        let d = e.as_ref();
        d.ud_vendor == vendor && (d.ud_product == product || d.ud_product == USB_PRODUCT_ANY)
    })
}

/// `usb_lookup(tbl, vendor, product)`.
pub fn usb_lookup<T: AsRef<UsbDevno>>(tbl: &[T], vendor: u16, product: u16) -> Option<&T> {
    usbd_match_device(tbl, vendor, product)
}

/// `usbd_desc_iter_init`: an iterator over the configuration's descriptors.
pub fn usbd_desc_iter_init(cfg: &ConfigRef) -> UsbdDescIter<'_> {
    UsbdDescIter::new(cfg.bytes())
}

/// `usbd_desc_iter_next`: the offset of the next descriptor (its header there), `None` at the
/// end or on a bad descriptor (with the C's line).
pub fn usbd_desc_iter_next(iter: &mut UsbdDescIter<'_>) -> Option<usize> {
    if iter.cur + size_of::<UsbDescriptor>() >= iter.end {
        if iter.cur != iter.end {
            printf(format_args!("usbd_desc_iter_next: bad descriptor\n"));
        }
        return None;
    }
    let desc: UsbDescriptor = iter.at(iter.cur)?;
    if desc.bLength == 0 {
        printf(format_args!("usbd_desc_iter_next: descriptor length = 0\n"));
        return None;
    }
    let at = iter.cur;
    iter.cur += usize::from(desc.bLength);
    if iter.cur > iter.end {
        printf(format_args!(
            "usbd_desc_iter_next: descriptor length too large\n"
        ));
        return None;
    }
    Some(at)
}

/// `usbd_str`: builds a string descriptor of `l` bytes from the string `s` (to its first
/// NUL); returns its length.
pub fn usbd_str(p: &mut UsbStringDescriptor, l: i32, s: &[u8]) -> i32 {
    if l == 0 {
        return 0;
    }
    let slen = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    p.bLength = (2 * slen + 2) as u8;
    if l == 1 {
        return 1;
    }
    p.bDescriptorType = UDESC_STRING;
    let mut l = l - 2;
    let mut i = 0;
    while i < slen && l > 1 {
        let Some(w) = p.bString.get_mut(i) else {
            break;
        };
        usetw2(w, 0, s[i]);
        i += 1;
        l -= 2;
    }
    (2 * i + 2) as i32
}
/* </CODE> */

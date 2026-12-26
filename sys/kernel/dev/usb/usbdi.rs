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
//! - `busy_free`'s checks (the C's `DIAGNOSTIC`, on in GENERIC) are always on: a completion
//!   of a transfer no longer queued is refused with the C's line. A polled synchronous
//!   transfer that times out is completed by the core with `USBD_TIMEOUT` (usbdi.c:337-356),
//!   which calls the pipe's `done` as the C does; the C's xhci `done` is a no-op that keeps
//!   the transfer in its ring slot (U120, `docs/OPENBSD_BUGS.md` row 125, fixed in the
//!   kernel's xhci.rs at N7.10a.x, which forgets the slot there, [`UsbPipe::done`]'s
//!   contract).
//! - `usbd_request_async` frees the transfer when `usbd_transfer` answers other than
//!   `USBD_IN_PROGRESS`, as the C, also when a root hub's `start` completed it and its
//!   callback freed it already: the C's
//!   double free (`docs/OPENBSD_BUGS.md` row 132) is two counted handles given back here.
//! - `usb_transfer_complete` sets the short-transfer status before `done`, so a synchronous
//!   waiter woken early (a signal) never reads the status before it is final; the C sets it
//!   after, which no one can see at `splusb` under the kernel lock.
//! - `usbd_setup_pipe`'s failure gives the endpoint's count back (row 128, `usb_subr.rs`).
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
//! - An isochronous transfer's frame lengths are an owned array that moves into the transfer
//!   at set-up and back to the driver after the completion (`owned.frlengths.take()`), where
//!   the C shares a `u_int16_t *` between them. [`usbd_setup_isoc_xfer_n`] keeps the C's
//!   `nframes` (the first entries of a longer array: uaudio(4) reuses one array of its largest
//!   transfer, so no transfer allocates); [`usbd_setup_isoc_xfer`] is the call with the
//!   array's length (N7.10d).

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
use sysdefs::time::time_::Timeval;

use crate::assert::{kassert, kpanic};
use crate::base::prf::printf;
use crate::dev::device::Bus;
use crate::dev::usb::usb::usb_tap;
use crate::dev::usb::usb_mem::{usb_allocmem, usb_freemem};
use crate::dev::usb::usb_quirks::UsbdQuirks;
use crate::dev::usb::usb_subr::{usb_delay_ms, usbd_fill_iface, usbd_setup_pipe};
use crate::dev::usb::usbdivar::{
    ConfigRef, DeviceRef, IfaceRef, PipeRef, URQ_AUTO_DMABUF, URQ_DEV_DMABUF, URQ_REQUEST,
    USBTAP_DIR_IN, USBTAP_DIR_OUT, UsbdDevice, UsbdInterface, UsbdXfer, XFER_FREE, XFER_ONQU,
    XferRef, cdesc_at,
};
use crate::time::clock::sec_to_nsec;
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
/// `aux`, from `usbd_probe_and_attach`, for the `config_found` that hands it over. It owns its
/// handles (`'static`), so it can be a child's `Aux::Typed`.
pub struct UsbAttachArg {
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
    /// The configuration whose interfaces are `ifaces[0..nifaces]` ([`UsbAttachArg::ifaces`]),
    /// `None` when matching the whole device (the C's `NULL`): the C's array is a copy of
    /// `&dev->ifaces[i]` that nothing writes, so the configuration's own list serves.
    pub config: Option<ConfigRef>,
    /// `cookie`: correlates the drivers attached from one device (audio and wskbd); the C's
    /// `++cookie` of a static pointer, a counter never dereferenced.
    pub cookie: usize,
}

impl UsbAttachArg {
    /// `uaa->ifaces[0..uaa->nifaces]`: all interfaces, empty when matching the whole device.
    pub fn ifaces(&self) -> &[IfaceRef] {
        self.config.as_ref().map_or(&[], |c| c.ifaces())
    }
}

/// config(8)'s `usb` interface attribute (`attach uhub at usb`, and every driver `at uhub`):
/// the devices and interfaces a hub found, offered by usb(4) for the root hub and by
/// uhub(4) for its ports ([`UsbAttachArg`]).
pub struct Usb;

impl Bus for Usb {
    type Args = UsbAttachArg;
    const MISS: &'static str = "usb_attach_arg expected";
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
    // The caller's handle (the C's free of the pipe; the last handle frees it).
    drop(pipe);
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
    if xfer.rqflags.get() & URQ_DEV_DMABUF == 0
        && let Err(e) = xfer_buffer(xfer, xfer.length.get() as usize)
    {
        return e;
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
            // The pipe's `done`, called by the completion, is where the controller forgets
            // the transfer (`UsbPipe::done`'s contract; U120).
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
    let nframes = frlengths.len() as u32;
    usbd_setup_isoc_xfer_n(xfer, pipe, priv_, frlengths, nframes, flags, callback);
}

/// `usbd_setup_isoc_xfer` with the C's `nframes`: `xfer` set up for the first `nframes`
/// entries of `frlengths` (their sum the length), an array that may be longer (a driver's
/// array of its largest transfer, reused for every one: uaudio(4)). The transfer holds the
/// array until the driver takes it back (`owned.frlengths`), and the controller rewrites the
/// first `nframes` entries with the actual lengths. `nframes` past the array panics.
#[allow(clippy::too_many_arguments, reason = "the C's seven parameters")]
pub fn usbd_setup_isoc_xfer_n(
    xfer: &UsbdXfer,
    pipe: &PipeRef,
    priv_: Option<AnyArc>,
    frlengths: MArray<u16>,
    nframes: u32,
    flags: u16,
    callback: Option<UsbdCallback>,
) {
    kassert!(nframes as usize <= frlengths.len());
    let length = frlengths[..nframes as usize]
        .iter()
        .fold(0u32, |a, &l| a.wrapping_add(u32::from(l)));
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
/// descriptor of length 0 ends the walk (the C would loop for ever, row 127).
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
///
/// IPL contract: called at `IPL_SOFTUSB` (`splusb()`), never above it unless the bus polls.
/// The pipe's queue, the transfer's `owned` and `usb_mem`'s lists are `Mutexed` at
/// `IPL_SOFTUSB`, so a call from a hard interrupt handler (ohci's root hub interrupt transfer,
/// ohci.c:1096-1097 and :1492-1520, which the C's `#if 0 splsoftassert` excuses) could spin
/// on a lock its own CPU holds below it: such a call is reported as `splassert` reports
/// (`splassert: usb_transfer_complete: want <IPL_SOFTUSB> have <level>`, `splassert_ctl`'s
/// policy). A polling bus (ddb, the console) completes at its caller's level, as in the C.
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
    let cpl = hal::cpu::curcpu().cpl();
    if !polling && cpl > IPL_SOFTUSB {
        hal::prf::splassert_fail(IPL_SOFTUSB, cpl, "usb_transfer_complete");
    }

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
                    .is_some_and(|f| f.chan() == xfer.chan())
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

/// Host tests: a host controller that completes transfers when told (`FakeHc`),
/// and a device on its bus with one configuration: interface 0, alternate settings 0 (bulk
/// IN 0x81, bulk OUT 0x02, interrupt IN 0x83) and 1 (bulk IN 0x81).
#[cfg(test)]
pub(crate) mod fake_hc {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use hal::mem::malloc::{M_NOWAIT, MArray};
    use hal::mem::pool::TypedPool;
    use sysdefs::dev::usb::usb::{
        UDESC_CONFIG, UDESC_ENDPOINT, UDESC_INTERFACE, UE_BULK, UE_CONTROL, UE_INTERRUPT,
        UsbDeviceRequest, UsbEndpointDescriptor,
    };

    use super::{
        IPL_USB, USBD_CANCELLED, USBD_IN_PROGRESS, USBD_IOERROR, USBD_NORMAL_COMPLETION,
        UsbdStatus, splusb, usb_transfer_complete,
    };
    use crate::dev::bus_dma::{DmaTag, FakeDmaTag};
    use crate::dev::usb::usb_subr::{usbd_fill_iface_data, usbd_set_address, usbd_setup_pipe};
    use crate::dev::usb::usbdivar::{
        BusRef, DeviceRef, IfaceRef, M_USB, PipeRef, URQ_REQUEST, USBREV_2_0, UsbBus, UsbPipe,
        UsbdBus, UsbdConfig, UsbdDevice, UsbdEndpoint, UsbdInterface, UsbdXfer, XferRef,
        usbd_xfer_isread, usbd_xfer_pool_get,
    };

    /// What the controller does with a transfer it is asked to start.
    pub const HOLD: u8 = 0;
    /// Completes it at once, inside `start` (a root hub's transfers).
    pub const COMPLETE: u8 = 1;
    /// Refuses it in `transfer`, before queueing (a controller going away): `USBD_IOERROR`.
    pub const REFUSE: u8 = 2;
    /// Holds it until `do_poll` (a polled controller).
    pub const POLL: u8 = 3;
    /// Completes it inside `start` and returns the completion's status
    /// (`USBD_NORMAL_COMPLETION`), as a root hub's `start` does (`xhci_root_ctrl_start`'s
    /// `ret:`).
    pub const ROOT: u8 = 4;
    /// Queues it and refuses to start it (`USBD_IOERROR`), as `xhci_device_generic_start`
    /// does on a halted pipe: the transfer stays on the pipe's queue until an abort
    /// completes it (N7.10b, uhidev's row 402).
    pub const HALTED: u8 = 5;

    /// A model of the devices behind the controller: the answer to a control request sent to
    /// the device of an address (usb_subr's `fake_dev`), the data a read returns or the
    /// status of a failure.
    pub type Answer =
        Box<dyn Fn(u8, &UsbDeviceRequest) -> Result<Vec<u8>, UsbdStatus> + Send + Sync>;

    /// What happened, in order (the transfer named by its address).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Event {
        /// `open_pipe` of the endpoint address.
        Open(u8),
        /// `start`.
        Start(usize),
        /// `abort`.
        Abort(usize),
        /// `done`.
        Done(usize),
        /// A test's callback, with the status it saw.
        Callback(usize, UsbdStatus),
        /// `close`.
        Close(u8),
        /// `do_poll`.
        Poll,
    }

    /// Every event of the controllers, for the test holding [`serialize`].
    static LOG: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    /// The tests that use the log one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());
    /// The controllers' transfer pool (`usbd_xfer_pool_get`).
    static XFER_POOL: TypedPool<UsbdXfer> = TypedPool::new();
    /// Set: every controller's `allocx` answers none (a pool with no memory).
    pub static XFER_POOL_EMPTY: AtomicBool = AtomicBool::new(false);

    /// `e` logged.
    pub fn record(e: Event) {
        LOG.lock().unwrap_or_else(PoisonError::into_inner).push(e);
    }

    /// The log so far, emptied.
    pub fn take_log() -> Vec<Event> {
        core::mem::take(&mut *LOG.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The test's turn: the doubles installed, the transfer pool made, the log emptied.
    pub fn serialize() -> MutexGuard<'static, ()> {
        let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        crate::testutil::install();
        let _ = XFER_POOL.init_recorded(IPL_USB, 0, "xferpl");
        take_log();
        g
    }

    /// A transfer's name in the log.
    pub fn id(x: &UsbdXfer) -> usize {
        x.chan().addr()
    }

    /// The controller's state, leaked (its bus and pipes hold it).
    pub struct FakeHc {
        /// `HOLD`, `COMPLETE`, `REFUSE`, `POLL`, `ROOT` or `HALTED`.
        pub mode: AtomicU8,
        /// The next `open_pipe` refused (`USBD_NOMEM`).
        pub refuse_open: AtomicBool,
        /// How many bytes short of their length the next completions are.
        pub short_by: AtomicU32,
        /// The byte a completed read fills its data with.
        pub fill: AtomicU8,
        /// Transfers given back (`freex`).
        pub frees: AtomicUsize,
        /// The transfers started and not completed, oldest first (the C's in-flight slots).
        inflight: Mutex<Vec<XferRef>>,
        /// The requests of the control transfers started, oldest first.
        requests: Mutex<Vec<UsbDeviceRequest>>,
        /// The device model that answers control requests at once, whatever the mode.
        answer: Mutex<Option<Answer>>,
        /// The data of the outgoing control transfers the model answered, oldest first.
        written: Mutex<Vec<Vec<u8>>>,
        /// The data the next reads a polled controller completes return, oldest first.
        reads: Mutex<Vec<Vec<u8>>>,
    }

    impl FakeHc {
        /// A controller in `HOLD` mode.
        pub fn make() -> &'static FakeHc {
            Box::leak(Box::new(FakeHc {
                mode: AtomicU8::new(HOLD),
                refuse_open: AtomicBool::new(false),
                short_by: AtomicU32::new(0),
                fill: AtomicU8::new(0xa5),
                frees: AtomicUsize::new(0),
                inflight: Mutex::new(Vec::new()),
                requests: Mutex::new(Vec::new()),
                answer: Mutex::new(None),
                written: Mutex::new(Vec::new()),
                reads: Mutex::new(Vec::new()),
            }))
        }

        /// `data` returned by the next read `do_poll` completes, after those queued before.
        pub fn push_read(&self, data: &[u8]) {
            self.reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(data.to_vec());
        }

        /// Control requests answered by `a` from now on.
        pub fn set_answer(&self, a: Answer) {
            *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = Some(a);
        }

        /// `x`, a control transfer, answered by the model when there is one: its read data
        /// (cut to its length) or its failure, and `true`; `false` without a model.
        fn answered(&self, x: &XferRef) -> bool {
            let r = {
                let a = self.answer.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(f) = a.as_ref() else {
                    return false;
                };
                f(x.device().address.get(), &x.request())
            };
            match r {
                Ok(data) => {
                    let n = if usbd_xfer_isread(x) {
                        let n = data.len().min(x.length.get() as usize);
                        let mut og = x.owned.lock();
                        if let Some(b) = og.dmabuf.as_mut() {
                            b.copy_in(0, &data[..n.min(b.len())]);
                        }
                        n as u32
                    } else {
                        let len = x.length.get() as usize;
                        let mut out = alloc::vec![0u8; len];
                        if let Some(b) = x.owned.lock().dmabuf.as_ref() {
                            let m = len.min(b.len());
                            b.copy_out(0, &mut out[..m]);
                        }
                        self.written
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(out);
                        x.length.get()
                    };
                    x.actlen.set(n);
                    x.status.set(USBD_NORMAL_COMPLETION);
                }
                Err(st) => {
                    x.actlen.set(0);
                    x.status.set(st);
                }
            }
            let _s = splusb();
            usb_transfer_complete(x);
            true
        }

        /// The transfers in flight.
        fn slots(&self) -> MutexGuard<'_, Vec<XferRef>> {
            self.inflight.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// The requests started so far, emptied.
        pub fn take_requests(&self) -> Vec<UsbDeviceRequest> {
            core::mem::take(&mut *self.requests.lock().unwrap_or_else(PoisonError::into_inner))
        }

        /// The data of the outgoing control transfers the model answered so far, emptied.
        pub fn take_written(&self) -> Vec<Vec<u8>> {
            core::mem::take(&mut *self.written.lock().unwrap_or_else(PoisonError::into_inner))
        }

        /// How many transfers are in flight.
        pub fn inflight(&self) -> usize {
            self.slots().len()
        }

        /// The oldest transfer in flight completed with `status` and `actlen` (the controller's
        /// interrupt); `false` with none in flight.
        pub fn complete_head(&self, status: UsbdStatus, actlen: u32) -> bool {
            let x = {
                let mut s = self.slots();
                if s.is_empty() {
                    return false;
                }
                s.remove(0)
            };
            Self::finish(&x, status, actlen, self.fill.load(Ordering::Relaxed));
            true
        }

        /// The oldest transfer in flight completed with `status`, a read with `data` (its
        /// length the transfer's `actlen`, cut to its buffer); `false` with none in flight.
        pub fn complete_head_with(&self, status: UsbdStatus, data: &[u8]) -> bool {
            let x = {
                let mut s = self.slots();
                if s.is_empty() {
                    return false;
                }
                s.remove(0)
            };
            let mut n = data.len();
            if usbd_xfer_isread(&x) {
                let mut og = x.owned.lock();
                if let Some(b) = og.dmabuf.as_mut() {
                    n = n.min(b.len());
                    b.copy_in(0, &data[..n]);
                }
            }
            x.actlen.set(n as u32);
            x.status.set(status);
            let _s = splusb();
            usb_transfer_complete(&x);
            true
        }

        /// The bytes the oldest transfer in flight sends (its length), `None` with none in
        /// flight or for a read.
        pub fn head_out(&self) -> Option<Vec<u8>> {
            let x = self.slots().first().cloned()?;
            if usbd_xfer_isread(&x) {
                return None;
            }
            let len = x.length.get() as usize;
            let mut out = alloc::vec![0u8; len];
            let og = x.owned.lock();
            let b = og.dmabuf.as_ref()?;
            let m = len.min(b.len());
            b.copy_out(0, &mut out[..m]);
            Some(out)
        }

        /// The endpoint address of the oldest transfer in flight.
        pub fn head_endpoint(&self) -> Option<u8> {
            let x = self.slots().first().cloned()?;
            Some(x.pipe()?.endpoint().edesc().bEndpointAddress)
        }

        /// `x` given its status and `actlen` (a read's data filled) and completed at `splusb()`.
        fn finish(x: &XferRef, status: UsbdStatus, actlen: u32, fill: u8) {
            if usbd_xfer_isread(x) {
                let mut og = x.owned.lock();
                if let Some(b) = og.dmabuf.as_mut() {
                    let n = (actlen as usize).min(b.len());
                    let bytes: Vec<u8> = (0..n).map(|i| fill.wrapping_add(i as u8)).collect();
                    b.copy_in(0, &bytes);
                }
            }
            x.actlen.set(actlen);
            x.status.set(status);
            let _s = splusb();
            usb_transfer_complete(x);
        }

        /// What a completion of `x` moves: its length less `short_by`.
        fn actlen(&self, x: &UsbdXfer) -> u32 {
            x.length
                .get()
                .saturating_sub(self.short_by.load(Ordering::Relaxed))
        }
    }

    /// The bus methods.
    struct FakeBus(&'static FakeHc);

    impl UsbBus for FakeBus {
        fn open_pipe(&self, pipe: &PipeRef) -> Result<Box<dyn UsbPipe>, UsbdStatus> {
            let addr = pipe.endpoint().edesc().bEndpointAddress;
            record(Event::Open(addr));
            if self.0.refuse_open.swap(false, Ordering::Relaxed) {
                return Err(super::USBD_NOMEM);
            }
            Ok(Box::new(FakePipe(self.0)))
        }

        fn dev_setaddr(&self, dev: &DeviceRef, addr: i32) -> i32 {
            // uhci's: the standard request.
            usbd_set_address(dev, addr)
        }

        fn soft_intr(&self) {}

        fn do_poll(&self) {
            record(Event::Poll);
            if self.0.mode.load(Ordering::Relaxed) == POLL {
                let x = self.0.slots().first().cloned();
                let scripted = match &x {
                    Some(x) if usbd_xfer_isread(x) => {
                        let mut r = self.0.reads.lock().unwrap_or_else(PoisonError::into_inner);
                        (!r.is_empty()).then(|| r.remove(0))
                    }
                    _ => None,
                };
                if let Some(data) = scripted {
                    self.0.complete_head_with(USBD_NORMAL_COMPLETION, &data);
                } else if let Some(x) = x {
                    let n = self.0.actlen(&x);
                    self.0.complete_head(USBD_NORMAL_COMPLETION, n);
                }
            }
        }

        fn allocx(&self) -> Option<XferRef> {
            if XFER_POOL_EMPTY.load(Ordering::Relaxed) {
                return None;
            }
            usbd_xfer_pool_get(&XFER_POOL)
        }

        fn freex(&self, x: XferRef) {
            self.0.frees.fetch_add(1, Ordering::Relaxed);
            drop(x);
        }
    }

    /// The pipe methods.
    struct FakePipe(&'static FakeHc);

    impl UsbPipe for FakePipe {
        fn transfer(&self, p: &PipeRef, x: &XferRef) -> UsbdStatus {
            if self.0.mode.load(Ordering::Relaxed) == REFUSE {
                return USBD_IOERROR;
            }
            let err = super::usb_insert_transfer(x);
            if err != USBD_NORMAL_COMPLETION {
                return err;
            }
            match super::usbd_pipe_first(p) {
                Some(first) => self.start(p, &first),
                None => USBD_IOERROR,
            }
        }

        fn start(&self, _p: &PipeRef, x: &XferRef) -> UsbdStatus {
            record(Event::Start(id(x)));
            if x.rqflags.get() & URQ_REQUEST != 0 {
                self.0
                    .requests
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(x.request());
                if self.0.answered(x) {
                    return USBD_IN_PROGRESS;
                }
            }
            match self.0.mode.load(Ordering::Relaxed) {
                HALTED => return USBD_IOERROR,
                COMPLETE => {
                    let n = self.0.actlen(x);
                    FakeHc::finish(
                        x,
                        USBD_NORMAL_COMPLETION,
                        n,
                        self.0.fill.load(Ordering::Relaxed),
                    );
                }
                ROOT => {
                    let n = self.0.actlen(x);
                    FakeHc::finish(
                        x,
                        USBD_NORMAL_COMPLETION,
                        n,
                        self.0.fill.load(Ordering::Relaxed),
                    );
                    return USBD_NORMAL_COMPLETION;
                }
                _ => self.0.slots().push(x.clone()),
            }
            USBD_IN_PROGRESS
        }

        fn abort(&self, _p: &PipeRef, x: &XferRef) {
            record(Event::Abort(id(x)));
            self.0.slots().retain(|y| !XferRef::ptr_eq(x, y));
            FakeHc::finish(x, USBD_CANCELLED, 0, 0);
        }

        fn close(&self, p: &PipeRef) {
            record(Event::Close(p.endpoint().edesc().bEndpointAddress));
        }

        fn done(&self, _p: &PipeRef, x: &XferRef) {
            record(Event::Done(id(x)));
            // The slot forgotten, as `UsbPipe::done`'s contract asks (U120).
            self.0.slots().retain(|y| !XferRef::ptr_eq(x, y));
        }
    }

    /// The configuration descriptor of [`attach`]'s device: one interface, two settings.
    #[rustfmt::skip]
    pub const CDESC: [u8; 55] = [
        // configuration: wTotalLength 55, one interface
        9, UDESC_CONFIG, 55, 0, 1, 1, 0, 0x80, 50,
        // interface 0 setting 0, three endpoints
        9, UDESC_INTERFACE, 0, 0, 3, 0xff, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 0x00, 0x02, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 0x00, 0x02, 0,
        7, UDESC_ENDPOINT, 0x83, UE_INTERRUPT, 0x08, 0x00, 10,
        // interface 0 setting 1, one endpoint
        9, UDESC_INTERFACE, 0, 1, 1, 0xff, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 0x40, 0x00, 0,
    ];

    /// A device on a bus of `hc`, configured with [`CDESC`] (interface 0 in setting 0), and its
    /// default pipe open.
    pub struct Attached {
        /// The bus.
        pub bus: BusRef,
        /// The device.
        pub dev: DeviceRef,
        /// Interface 0.
        pub iface: IfaceRef,
        /// The bus's DMA tag.
        pub tag: &'static FakeDmaTag,
    }

    /// [`Attached`] on a new bus of `hc`.
    pub fn attach(hc: &'static FakeHc) -> Attached {
        attach_cdesc(hc, &CDESC)
    }

    /// [`Attached`] on a new bus of `hc`, configured with `cdesc` (one interface, in setting
    /// 0).
    pub fn attach_cdesc(hc: &'static FakeHc, cdesc: &[u8]) -> Attached {
        let ftag = FakeDmaTag::make();
        let tag: &'static dyn DmaTag = Box::leak(Box::new(ftag));
        let bus = UsbdBus::alloc(Box::new(FakeBus(hc)), tag, false, USBREV_2_0)
            .unwrap_or_else(|| panic!("bus"));
        let ed0 = UsbEndpointDescriptor {
            bLength: 7,
            bDescriptorType: UDESC_ENDPOINT,
            bEndpointAddress: 0,
            bmAttributes: UE_CONTROL,
            wMaxPacketSize: [64, 0],
            bInterval: 0,
        };
        let ep0 = UsbdEndpoint::alloc(&ed0, None).unwrap_or_else(|| panic!("ep0"));
        let dev = UsbdDevice::alloc(&bus, ep0).unwrap_or_else(|| panic!("device"));
        let p0 = usbd_setup_pipe(&dev, None, dev.def_ep(), 0).unwrap_or_else(|e| panic!("{e:?}"));
        dev.default_pipe.replace(Some(p0));
        let iface = UsbdInterface::alloc(&dev, 0).unwrap_or_else(|| panic!("iface"));
        let ifaces = MArray::new(M_USB, M_NOWAIT, 1, |_| iface.clone());
        let bytes = UsbdConfig::bytes_alloc(cdesc).unwrap_or_else(|| panic!("cdesc"));
        let cfg = UsbdConfig::alloc(bytes, ifaces).unwrap_or_else(|| panic!("config"));
        dev.set_cfg(Some(cfg));
        assert_eq!(usbd_fill_iface_data(&dev, 0, 0), USBD_NORMAL_COMPLETION);
        take_log();
        Attached {
            bus,
            dev,
            iface,
            tag: ftag,
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use hal::mem::malloc::{M_NOWAIT, MArc, MArray};
    use sysdefs::dev::usb::usb::{
        UDESC_CONFIG, UDESC_DEVICE, UDESC_ENDPOINT, UE_BULK, UR_GET_DESCRIPTOR, UR_SET_FEATURE,
        UT_READ_DEVICE, UT_WRITE_DEVICE,
    };

    use super::fake_hc::{
        self, Attached, COMPLETE, Event, FakeHc, HOLD, POLL, REFUSE, ROOT, XFER_POOL_EMPTY, attach,
        id, serialize, take_log,
    };
    use super::*;
    use crate::dev::device::Aux;
    use crate::dev::usb::usb_mem::{usb_mem_counts, usb_mem_test_reset};
    use crate::dev::usb::usbdivar::{M_USB, UsbdConfig};
    use crate::testutil::{printf_count, printf_count_here};

    /// A test's callback: logs the transfer and its status.
    fn cb(x: &XferRef, _p: Option<&AnyArc>, st: UsbdStatus) {
        fake_hc::record(Event::Callback(id(x), st));
    }

    /// A transfer of `len` bytes on `pipe`, with [`cb`] and `flags`.
    fn xfer_on(a: &Attached, pipe: &PipeRef, len: u32, flags: u16) -> XferRef {
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        usbd_setup_xfer(&x, pipe, None, len, flags, USBD_NO_TIMEOUT, Some(cb));
        x
    }

    /// The bulk IN pipe of setting 0.
    fn bulk_in(a: &Attached) -> PipeRef {
        usbd_open_pipe(&a.iface, 0x81, 0).expect("pipe")
    }

    /// The queue's length.
    fn queued(p: &PipeRef) -> usize {
        let q = p.lock();
        let mut n = 0;
        let mut cur = p.queue.first(&q);
        while let Some(x) = cur {
            n += 1;
            cur = p.queue.next(&q, x);
        }
        n
    }

    #[test]
    fn status_values_round_trip() {
        for (i, s) in STATUSES.iter().enumerate() {
            assert_eq!(*s as i32, i as i32);
            assert_eq!(UsbdStatus::from_i32(i as i32), *s);
        }
        assert_eq!(UsbdStatus::from_i32(-1), USBD_ERROR_MAX);
        assert_eq!(UsbdStatus::from_i32(99), USBD_ERROR_MAX);
        assert!(!USBD_NORMAL_COMPLETION.is_err());
        assert!(USBD_IN_PROGRESS.is_err());
    }

    #[test]
    fn a_completion_calls_done_then_the_callback_and_frees_the_slot() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x = xfer_on(&a, &p, 512, 0);
        assert_eq!(usbd_transfer(&x), USBD_IN_PROGRESS);
        assert_eq!(x.busy_free.get(), XFER_ONQU);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 512));
        let i = id(&x);
        assert_eq!(
            take_log(),
            vec![
                Event::Open(0x81),
                Event::Start(i),
                Event::Done(i),
                Event::Callback(i, USBD_NORMAL_COMPLETION)
            ]
        );
        assert_eq!(x.busy_free.get(), XFER_FREE);
        assert!(x.done());
        assert_eq!(queued(&p), 0);
        assert!(!p.running());
        // The read's data, from the transfer's buffer.
        let mut d = [0u8; 4];
        assert_eq!(usbd_xfer_copy_out(&x, 0, &mut d), 4);
        assert_eq!(d, [0xa5, 0xa6, 0xa7, 0xa8]);
        // Counted as a bulk transfer.
        assert_eq!(a.bus.stats().uds_requests[usize::from(UE_BULK)], 1);
        usbd_free_xfer(x);
        assert_eq!(hc.frees.load(Ordering::Relaxed), 1);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
    }

    #[test]
    fn the_queue_starts_its_next_transfer_at_a_completion() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x1 = xfer_on(&a, &p, 64, 0);
        let x2 = xfer_on(&a, &p, 64, 0);
        assert_eq!(usbd_transfer(&x1), USBD_IN_PROGRESS);
        // Queued behind the first: not started.
        assert_eq!(usbd_transfer(&x2), USBD_IN_PROGRESS);
        assert_eq!(queued(&p), 2);
        assert_eq!(hc.inflight(), 1);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 64));
        let (i1, i2) = (id(&x1), id(&x2));
        assert_eq!(
            take_log(),
            vec![
                Event::Open(0x81),
                Event::Start(i1),
                Event::Done(i1),
                Event::Callback(i1, USBD_NORMAL_COMPLETION),
                Event::Start(i2)
            ]
        );
        assert!(p.running());
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 64));
        assert!(!p.running());
        usbd_free_xfer(x1);
        usbd_free_xfer(x2);
        usbd_close_pipe(p);
    }

    #[test]
    fn an_error_stops_a_data_pipe_but_not_the_control_pipe() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x1 = xfer_on(&a, &p, 64, 0);
        let x2 = xfer_on(&a, &p, 64, 0);
        usbd_transfer(&x1);
        usbd_transfer(&x2);
        assert!(hc.complete_head(USBD_IOERROR, 0));
        // The C stops the queue on a data pipe: the second waits, the pipe not running.
        assert!(!p.running());
        assert_eq!(queued(&p), 1);
        assert_eq!(hc.inflight(), 0);
        usbd_abort_pipe(&p);
        usbd_free_xfer(x1);
        usbd_free_xfer(x2);
        usbd_close_pipe(p);

        // The default pipe goes on to its next request.
        let p0 = a.dev.default_pipe().expect("pipe 0");
        let y1 = xfer_on(&a, &p0, 8, 0);
        let y2 = xfer_on(&a, &p0, 8, 0);
        usbd_transfer(&y1);
        usbd_transfer(&y2);
        take_log();
        assert!(hc.complete_head(USBD_IOERROR, 0));
        assert!(take_log().contains(&Event::Start(id(&y2))));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 8));
        usbd_free_xfer(y1);
        usbd_free_xfer(y2);
    }

    #[test]
    fn a_repeating_pipe_calls_back_before_done_and_keeps_its_transfer() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = usbd_open_pipe_intr(&a.iface, 0x83, USBD_SHORT_XFER_OK, None, 8, cb, 10)
            .expect("intr pipe");
        let x = p.lock().intrxfer.clone().expect("intrxfer");
        let i = id(&x);
        assert!(p.repeat());
        // A short read is fine: the pipe was opened with USBD_SHORT_XFER_OK.
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 4));
        // Still queued: the controller restarts it itself.
        assert_eq!(x.busy_free.get(), XFER_ONQU);
        assert_eq!(
            take_log(),
            vec![
                Event::Open(0x83),
                Event::Start(i),
                Event::Callback(i, USBD_NORMAL_COMPLETION),
                Event::Done(i)
            ]
        );
        assert_eq!(queued(&p), 1);
        // The close aborts it (no longer repeating: done, then the callback) and frees it.
        drop(x);
        let frees = hc.frees.load(Ordering::Relaxed);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
        assert_eq!(
            take_log(),
            vec![
                Event::Abort(i),
                Event::Done(i),
                Event::Callback(i, USBD_CANCELLED),
                Event::Close(0x83)
            ]
        );
        assert_eq!(hc.frees.load(Ordering::Relaxed), frees + 1);
    }

    /// `usbd_open_pipe_intr`'s undo (usbdi.c's `bad2` and `bad1`): a first transfer that
    /// does not start leaves no pipe, no repeating transfer and no count behind, and the
    /// callback is never called.
    #[test]
    fn an_interrupt_pipe_whose_transfer_cannot_start_is_undone() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let ep = a.iface.endpoint(2).expect("ep 0x83");
        assert_eq!(ep.edesc().bEndpointAddress, 0x83);
        take_log();
        usbd_deactivate(&a.dev);
        let frees = hc.frees.load(Ordering::Relaxed);
        assert_eq!(
            usbd_open_pipe_intr(&a.iface, 0x83, 0, None, 8, cb, 10).err(),
            Some(USBD_IOERROR)
        );
        // The pipe opened and closed again; nothing started, no callback.
        assert_eq!(take_log(), vec![Event::Open(0x83), Event::Close(0x83)]);
        // The transfer freed once, the endpoint's and the interface's counts given back.
        assert_eq!(hc.frees.load(Ordering::Relaxed), frees + 1);
        assert_eq!(ep.refcnt.get(), 0);
        assert_eq!(a.iface.npipes.get(), 0);
        // The endpoint is free for an exclusive open again.
        a.dev.dying.set(0);
        let p = usbd_open_pipe_intr(&a.iface, 0x83, 0, None, 8, cb, 10).expect("reopen");
        assert_eq!(ep.refcnt.get(), 1);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
        assert_eq!(ep.refcnt.get(), 0);
        assert_eq!(hc.frees.load(Ordering::Relaxed), frees + 2);
        take_log();
    }

    #[test]
    fn abort_pipe_cancels_every_queued_transfer_head_first() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let xs: Vec<XferRef> = (0..3).map(|_| xfer_on(&a, &p, 64, 0)).collect();
        for x in &xs {
            assert_eq!(usbd_transfer(x), USBD_IN_PROGRESS);
        }
        take_log();
        usbd_abort_pipe(&p);
        let mut want = Vec::new();
        for x in &xs {
            want.push(Event::Abort(id(x)));
            want.push(Event::Done(id(x)));
            want.push(Event::Callback(id(x), USBD_CANCELLED));
        }
        assert_eq!(take_log(), want);
        assert_eq!(queued(&p), 0);
        assert!(!p.aborting());
        assert!(!p.running());
        for x in xs {
            assert_eq!(x.busy_free.get(), XFER_FREE);
            usbd_free_xfer(x);
        }
        usbd_close_pipe(p);
    }

    #[test]
    fn an_aborting_pipe_refuses_a_transfer() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x = xfer_on(&a, &p, 64, 0);
        p.lock().aborting = true;
        assert_eq!(usbd_transfer(&x), USBD_CANCELLED);
        p.lock().aborting = false;
        assert_eq!(x.busy_free.get(), XFER_FREE);
        usbd_free_xfer(x);
        usbd_close_pipe(p);
    }

    #[test]
    fn a_refused_submission_hands_the_transfer_back() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x = xfer_on(&a, &p, 64, 0);
        hc.mode.store(REFUSE, Ordering::Relaxed);
        assert_eq!(usbd_transfer(&x), USBD_IOERROR);
        assert_eq!(x.busy_free.get(), XFER_FREE);
        assert_eq!(queued(&p), 0);
        // The caller's again: submitted once the controller takes it.
        hc.mode.store(HOLD, Ordering::Relaxed);
        assert_eq!(usbd_transfer(&x), USBD_IN_PROGRESS);
        // Queued twice: refused with the C's line, the queue unchanged.
        let before = printf_count("usb_insert_transfer: xfer=");
        assert_eq!(usb_insert_transfer(&x), USBD_INVAL);
        assert_eq!(printf_count("usb_insert_transfer: xfer="), before + 1);
        assert_eq!(queued(&p), 1);
        // Freed while queued: refused, the queue keeps its count.
        let before = printf_count("usbd_free_xfer: xfer=");
        usbd_free_xfer(x.clone());
        assert_eq!(printf_count("usbd_free_xfer: xfer="), before + 1);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 64));
        assert_eq!(x.status.get(), USBD_NORMAL_COMPLETION);
        usbd_close_pipe(p);
    }

    #[test]
    fn a_short_transfer_is_an_error_unless_allowed() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x = xfer_on(&a, &p, 100, 0);
        usbd_transfer(&x);
        hc.complete_head(USBD_NORMAL_COMPLETION, 60);
        assert_eq!(usbd_get_xfer_status(&x).1, 60);
        assert_eq!(x.status.get(), USBD_SHORT_XFER);
        usbd_setup_xfer(
            &x,
            &p,
            None,
            100,
            USBD_SHORT_XFER_OK,
            USBD_NO_TIMEOUT,
            Some(cb),
        );
        usbd_transfer(&x);
        hc.complete_head(USBD_NORMAL_COMPLETION, 60);
        assert_eq!(x.status.get(), USBD_NORMAL_COMPLETION);
        // An error is kept as it is.
        usbd_setup_xfer(&x, &p, None, 100, 0, USBD_NO_TIMEOUT, Some(cb));
        usbd_transfer(&x);
        hc.complete_head(USBD_STALLED, 0);
        assert_eq!(x.status.get(), USBD_STALLED);
        // An actlen past the length is cut to it, with the C's line.
        usbd_setup_xfer(&x, &p, None, 100, 0, USBD_NO_TIMEOUT, Some(cb));
        usbd_transfer(&x);
        let before = printf_count("usb_transfer_complete: actlen > len 101 > 100");
        hc.complete_head(USBD_NORMAL_COMPLETION, 101);
        assert_eq!(
            printf_count("usb_transfer_complete: actlen > len 101 > 100"),
            before + 1
        );
        assert_eq!(x.actlen.get(), 100);
        assert_eq!(x.status.get(), USBD_NORMAL_COMPLETION);
        usbd_free_xfer(x);
        usbd_close_pipe(p);
    }

    /// A GET_DESCRIPTOR(DEVICE) of 18 bytes.
    fn get_dd() -> UsbDeviceRequest {
        let mut req = UsbDeviceRequest {
            bmRequestType: UT_READ_DEVICE,
            bRequest: UR_GET_DESCRIPTOR,
            ..UsbDeviceRequest::default()
        };
        usetw(&mut req.wValue, u16::from(UDESC_DEVICE) << 8);
        usetw(&mut req.wLength, 18);
        req
    }

    #[test]
    fn a_synchronous_request_sleeps_until_the_completion() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.fill.store(0x10, Ordering::Relaxed);
        let waker = std::thread::spawn(move || {
            while hc.inflight() == 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 18));
        });
        let mut d = [0u8; 18];
        let mut actlen = 0;
        let st = usbd_do_request_flags(&a.dev, &get_dd(), &mut d, 0, Some(&mut actlen), 1000);
        waker.join().expect("waker");
        assert_eq!(st, USBD_NORMAL_COMPLETION);
        assert_eq!(actlen, 18);
        assert_eq!(d[0], 0x10);
        assert_eq!(d[17], 0x21);
        // The request's transfer was freed.
        assert_eq!(hc.frees.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_request_completed_inside_start_does_not_sleep() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(COMPLETE, Ordering::Relaxed);
        crate::testutil::forbid_sleep(true);
        let mut d = [0u8; 18];
        let st = usbd_do_request(&a.dev, &get_dd(), &mut d);
        crate::testutil::forbid_sleep(false);
        assert_eq!(st, USBD_NORMAL_COMPLETION);
        assert_eq!(d[0], 0xa5);
    }

    #[test]
    fn a_request_with_too_little_data_is_refused() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let mut d = [0u8; 17];
        let before = printf_count("usbd_do_request: 17 bytes of data for a request of 18");
        assert_eq!(usbd_do_request(&a.dev, &get_dd(), &mut d), USBD_INVAL);
        assert_eq!(
            printf_count("usbd_do_request: 17 bytes of data for a request of 18"),
            before + 1
        );
        assert_eq!(take_log(), Vec::<Event>::new());
    }

    #[test]
    fn a_polled_request_completes_by_polling() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(POLL, Ordering::Relaxed);
        usbd_set_polling(&a.dev, true);
        let mut d = [0u8; 18];
        assert_eq!(
            usbd_do_request_flags(&a.dev, &get_dd(), &mut d, 0, None, 100),
            USBD_NORMAL_COMPLETION
        );
        usbd_set_polling(&a.dev, false);
        let log = take_log();
        assert_eq!(log.iter().filter(|e| **e == Event::Poll).count(), 1);
        assert_eq!(d[0], 0xa5);
    }

    #[test]
    fn a_polled_timeout_calls_the_pipes_done_and_refuses_a_second_completion() {
        // The contract U120's fix in xhci.rs relies on (docs/OPENBSD_BUGS.md row 125): the
        // core's own completion reaches `UsbPipe::done`, and `busy_free` refuses another.
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        usbd_set_polling(&a.dev, true);
        let p0 = a.dev.default_pipe().expect("pipe 0");
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        usbd_setup_default_xfer(&x, &a.dev, None, 3, &get_dd(), 18, USBD_SYNCHRONOUS, None);
        take_log();
        assert_eq!(usbd_transfer(&x), USBD_TIMEOUT);
        let i = id(&x);
        let log = take_log();
        // Four polls (timeout 3 .. 0), then the core's completion, which calls `done`.
        assert_eq!(log.iter().filter(|e| **e == Event::Poll).count(), 4);
        assert_eq!(log.last(), Some(&Event::Done(i)));
        assert_eq!(hc.inflight(), 0);
        assert_eq!(x.busy_free.get(), XFER_FREE);
        assert_eq!(queued(&p0), 0);
        // A second completion of the transfer: refused by `busy_free`.
        let before = printf_count("usb_transfer_complete: xfer=");
        {
            let _s = splusb();
            usb_transfer_complete(&x);
        }
        assert_eq!(printf_count("usb_transfer_complete: xfer="), before + 1);
        assert_eq!(x.status.get(), USBD_TIMEOUT);
        assert_eq!(take_log(), Vec::<Event>::new());
        usbd_set_polling(&a.dev, false);
        usbd_free_xfer(x);
    }

    #[test]
    fn a_device_going_away_fails_its_transfers() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        usbd_deactivate(&a.dev);
        assert!(usbd_is_dying(&a.dev));
        let mut d = [0u8; 18];
        assert_eq!(usbd_do_request(&a.dev, &get_dd(), &mut d), USBD_IOERROR);
    }

    #[test]
    fn an_exclusive_pipe_and_a_refused_open() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = usbd_open_pipe(&a.iface, 0x81, USBD_EXCLUSIVE_USE).expect("pipe");
        assert_eq!(
            usbd_open_pipe(&a.iface, 0x81, USBD_EXCLUSIVE_USE).err(),
            Some(USBD_IN_USE)
        );
        assert_eq!(
            usbd_open_pipe(&a.iface, 0x84, 0).err(),
            Some(USBD_BAD_ADDRESS)
        );
        assert_eq!(a.iface.npipes.get(), 1);
        // A pipe open: no new setting.
        assert_eq!(usbd_set_interface(&a.iface, 1), USBD_IN_USE);
        usbd_close_pipe(p);
        assert_eq!(a.iface.npipes.get(), 0);
        // The controller refuses: the endpoint's count given back (row 128).
        hc.refuse_open.store(true, Ordering::Relaxed);
        assert_eq!(usbd_open_pipe(&a.iface, 0x02, 0).err(), Some(USBD_NOMEM));
        let ep = a.iface.endpoint(1).expect("ep");
        assert_eq!(ep.refcnt.get(), 0);
        assert!(
            usbd_open_pipe(&a.iface, 0x02, USBD_EXCLUSIVE_USE).is_ok_and(|p| {
                usbd_close_pipe(p);
                true
            })
        );
    }

    #[test]
    fn set_interface_switches_whole_or_not_at_all() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(COMPLETE, Ordering::Relaxed);
        assert_eq!(a.iface.nendpt(), 3);
        assert_eq!(usbd_set_interface(&a.iface, 1), USBD_NORMAL_COMPLETION);
        assert_eq!(a.iface.altindex(), 1);
        assert_eq!(a.iface.nendpt(), 1);
        assert_eq!(usbd_get_interface_altindex(&a.iface), 1);
        // No setting 2: the interface keeps setting 1 (row 126).
        assert_eq!(usbd_set_interface(&a.iface, 2), USBD_INVAL);
        assert_eq!(a.iface.altindex(), 1);
        assert_eq!(a.iface.nendpt(), 1);
        assert!(a.iface.endpoint(0).is_some());
        assert_eq!(usbd_set_interface(&a.iface, 0), USBD_NORMAL_COMPLETION);
        assert_eq!(a.iface.nendpt(), 3);
    }

    #[test]
    fn interface_and_endpoint_lookups() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let ifc = usbd_device2interface_handle(&a.dev, 0).expect("iface 0");
        assert!(MArc::ptr_eq(&ifc, &a.iface));
        assert_eq!(
            usbd_device2interface_handle(&a.dev, 1).err(),
            Some(USBD_INVAL)
        );
        let ed = usbd_interface2endpoint_descriptor(&a.iface, 2).expect("ed");
        assert_eq!(ed.bEndpointAddress, 0x83);
        assert!(usbd_interface2endpoint_descriptor(&a.iface, 3).is_none());
        let ed = usbd_get_endpoint_descriptor(&a.iface, 0x02).expect("ed");
        assert_eq!(ed.bmAttributes, UE_BULK);
        assert!(usbd_get_endpoint_descriptor(&a.iface, 0x82).is_none());
        let cfg = a.dev.cfg().expect("cfg");
        assert_eq!(usbd_get_no_alts(cfg.bytes(), 0), 2);
        assert_eq!(usbd_get_no_alts(cfg.bytes(), 1), 0);
    }

    /// `bytes` as a configuration's atomic bytes.
    fn atomic(bytes: &[u8]) -> Vec<AtomicU8> {
        bytes.iter().map(|&b| AtomicU8::new(b)).collect()
    }

    #[test]
    fn get_no_alts_stops_at_a_zero_length() {
        // Row 111: the C loops for ever on the zero.
        let mut cd = fake_hc::CDESC.to_vec();
        cd[18] = 0; // the first endpoint's bLength
        assert_eq!(usbd_get_no_alts(&atomic(&cd), 0), 1);
        // A descriptor past wTotalLength is not counted.
        let mut cd = fake_hc::CDESC.to_vec();
        cd[2] = 45; // ends inside the second interface descriptor
        assert_eq!(usbd_get_no_alts(&atomic(&cd), 0), 1);
        cd[2] = 48; // the second interface descriptor fits whole
        assert_eq!(usbd_get_no_alts(&atomic(&cd), 0), 2);
        // A buffer shorter than wTotalLength ends at its end.
        assert_eq!(usbd_get_no_alts(&atomic(&fake_hc::CDESC[..40]), 0), 1);
        assert_eq!(usbd_get_no_alts(&[], 0), 0);
    }

    /// The offsets `usbd_desc_iter_next` answers for `bytes`.
    fn walk(bytes: &[u8]) -> Vec<usize> {
        let a = atomic(bytes);
        let mut it = UsbdDescIter::new(&a);
        let mut v = Vec::new();
        while let Some(at) = usbd_desc_iter_next(&mut it) {
            v.push(at);
        }
        v
    }

    #[test]
    fn the_descriptor_iterator_stops_on_bad_lengths() {
        assert_eq!(walk(&fake_hc::CDESC), [0, 9, 18, 25, 32, 39, 48]);
        // A zero length: the walk ends there, with the C's line.
        let mut cd = fake_hc::CDESC.to_vec();
        cd[25] = 0;
        let before = printf_count_here("usbd_desc_iter_next: descriptor length = 0");
        assert_eq!(walk(&cd), [0, 9, 18]);
        assert_eq!(
            printf_count_here("usbd_desc_iter_next: descriptor length = 0"),
            before + 1
        );
        // A length past the end.
        let mut cd = fake_hc::CDESC.to_vec();
        cd[48] = 8;
        let before = printf_count_here("usbd_desc_iter_next: descriptor length too large");
        assert_eq!(walk(&cd), [0, 9, 18, 25, 32, 39]);
        assert_eq!(
            printf_count_here("usbd_desc_iter_next: descriptor length too large"),
            before + 1
        );
        // Ending one byte into a descriptor header: a bad descriptor.
        let mut cd = fake_hc::CDESC.to_vec();
        cd.truncate(49);
        cd[2] = 49;
        let before = printf_count_here("usbd_desc_iter_next: bad descriptor");
        assert_eq!(walk(&cd), [0, 9, 18, 25, 32, 39]);
        assert_eq!(
            printf_count_here("usbd_desc_iter_next: bad descriptor"),
            before + 1
        );
        // The configuration's own bytes, through the handle.
        let bytes = UsbdConfig::bytes_alloc(&fake_hc::CDESC).expect("bytes");
        let cfg = UsbdConfig::alloc(bytes, None).expect("cfg");
        let mut it = usbd_desc_iter_init(&cfg);
        let at = usbd_desc_iter_next(&mut it).expect("first");
        let d: UsbDescriptor = it.at(at).expect("header");
        assert_eq!(d.bDescriptorType, UDESC_CONFIG);
        let _ = usbd_desc_iter_next(&mut it);
        let at = usbd_desc_iter_next(&mut it).expect("endpoint");
        let ed: UsbEndpointDescriptor = it.at(at).expect("ed");
        assert_eq!(
            (ed.bDescriptorType, ed.bEndpointAddress),
            (UDESC_ENDPOINT, 0x81)
        );
    }

    /// A small deterministic generator (xorshift64*) for the property tests.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn byte(&mut self) -> u8 {
            self.next() as u8
        }
    }

    #[test]
    fn walks_over_random_descriptors_stay_inside_them() {
        let mut r = Rng(0x5eed_0001);
        for _ in 0..2000 {
            let len = (r.next() % 80) as usize;
            let mut cd: Vec<u8> = (0..len).map(|_| r.byte() % 12).collect();
            // Mostly plausible headers: types among the ones the walks look for.
            for b in cd.iter_mut().skip(1).step_by(3) {
                *b = [UDESC_INTERFACE, UDESC_ENDPOINT, UDESC_CONFIG][usize::from(*b) % 3];
            }
            if len >= 4 {
                cd[2] = r.byte() % 96;
                cd[3] = 0;
            }
            let a = atomic(&cd);
            let end = a.len();
            for at in walk(&cd) {
                assert!(at + 2 <= end);
            }
            let n = usbd_get_no_alts(&a, i32::from(r.byte() % 3));
            assert!(n >= 0 && (n as usize) <= end);
        }
    }

    #[test]
    fn usbd_str_builds_string_descriptors() {
        let blank = || UsbStringDescriptor {
            bLength: 0,
            bDescriptorType: 0,
            bString: [[0; 2]; 126],
        };
        let mut p = blank();
        // (l, s, answer, bLength)
        let cases: [(i32, &[u8], i32, u8); 6] = [
            (0, b"abc", 0, 0),
            (1, b"abc", 1, 8),
            (2, b"abc", 2, 8),
            (4, b"abc", 4, 8),
            (64, b"abc\0zz", 8, 8),
            (64, b"", 2, 2),
        ];
        for (l, s, want, blen) in cases {
            p = blank();
            assert_eq!(usbd_str(&mut p, l, s), want, "l={l} s={s:?}");
            assert_eq!(p.bLength, blen, "l={l} s={s:?}");
        }
        usbd_str(&mut p, 64, b"Hi");
        assert_eq!(p.bDescriptorType, UDESC_STRING);
        assert_eq!(p.bString[0], [b'H', 0]);
        assert_eq!(p.bString[1], [b'i', 0]);
    }

    #[test]
    fn device_tables_match_vendor_and_product() {
        struct Row(UsbDevno, u8);
        impl AsRef<UsbDevno> for Row {
            fn as_ref(&self) -> &UsbDevno {
                &self.0
            }
        }
        let tbl = [
            Row(
                UsbDevno {
                    ud_vendor: 1,
                    ud_product: 2,
                },
                0,
            ),
            Row(
                UsbDevno {
                    ud_vendor: 1,
                    ud_product: USB_PRODUCT_ANY,
                },
                1,
            ),
            Row(
                UsbDevno {
                    ud_vendor: 3,
                    ud_product: 4,
                },
                2,
            ),
        ];
        assert_eq!(usb_lookup(&tbl, 1, 2).map(|r| r.1), Some(0));
        assert_eq!(usb_lookup(&tbl, 1, 9).map(|r| r.1), Some(1));
        assert_eq!(usb_lookup(&tbl, 3, 4).map(|r| r.1), Some(2));
        assert!(usb_lookup(&tbl, 3, 5).is_none());
    }
    #[test]
    fn a_completion_above_ipl_softusb_is_reported_unless_polling() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let line = "splassert: usb_transfer_complete: want";
        let before = printf_count(line);
        // ohci's root hub interrupt transfer, completed from the hard handler.
        let x = xfer_on(&a, &p, 8, 0);
        assert_eq!(usbd_transfer(&x), USBD_IN_PROGRESS);
        {
            let _h = splhardusb();
            assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 8));
        }
        assert_eq!(printf_count(line), before + 1);
        // Completed all the same, as the C.
        assert!(x.done());
        assert_eq!(x.busy_free.get(), XFER_FREE);
        // At splusb(): nothing reported.
        assert_eq!(usbd_transfer(&x), USBD_IN_PROGRESS);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 8));
        assert_eq!(printf_count(line), before + 1);
        // A polling bus completes at its caller's level.
        usbd_set_polling(&a.dev, true);
        assert_eq!(usbd_transfer(&x), USBD_IN_PROGRESS);
        {
            let _h = splhardusb();
            assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 8));
        }
        assert_eq!(printf_count(line), before + 1);
        usbd_set_polling(&a.dev, false);
        usbd_free_xfer(x);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
    }

    /// A control write request of no data (`SET_FEATURE` of the device, value 1).
    fn set_feature() -> UsbDeviceRequest {
        let mut req = UsbDeviceRequest {
            bmRequestType: UT_WRITE_DEVICE,
            bRequest: UR_SET_FEATURE,
            ..UsbDeviceRequest::default()
        };
        usetw(&mut req.wValue, 1);
        req
    }

    #[test]
    fn an_async_request_is_freed_by_its_default_callback() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        // Held: the request is in flight, its transfer the callback's.
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        let i = id(&x);
        assert_eq!(
            usbd_request_async(x, &set_feature(), None, None),
            USBD_NORMAL_COMPLETION
        );
        assert_eq!(hc.inflight(), 1);
        assert_eq!(hc.frees.load(Ordering::Relaxed), 0);
        // The completion frees it inside the callback, while usb_transfer_complete still
        // holds its handles (the queue's and the controller's): the item outlives them.
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        assert_eq!(hc.frees.load(Ordering::Relaxed), 1);
        assert_eq!(take_log(), vec![Event::Start(i), Event::Done(i)]);
        let p0 = a.dev.default_pipe().expect("pipe 0");
        assert_eq!(queued(&p0), 0);
        assert!(!p0.running());
        // Completed inside `start`: the callback frees it before usbd_request_async returns.
        hc.mode.store(COMPLETE, Ordering::Relaxed);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        assert_eq!(
            usbd_request_async(x, &set_feature(), None, None),
            USBD_NORMAL_COMPLETION
        );
        assert_eq!(hc.frees.load(Ordering::Relaxed), 2);
        // Refused before queueing: no callback, freed by usbd_request_async.
        hc.mode.store(REFUSE, Ordering::Relaxed);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        assert_eq!(
            usbd_request_async(x, &set_feature(), None, None),
            USBD_IOERROR
        );
        assert_eq!(hc.frees.load(Ordering::Relaxed), 3);
        let req = hc.take_requests();
        assert_eq!(req.len(), 2);
        assert_eq!(req[0].bRequest, UR_SET_FEATURE);
    }

    #[test]
    fn an_async_request_a_root_hub_completes_inside_start_is_freed_twice_safely() {
        // docs/OPENBSD_BUGS.md row 132: the callback frees the transfer, then
        // usbd_request_async frees it again for the status `start` returned.
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(ROOT, Ordering::Relaxed);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        let i = id(&x);
        let not_free = printf_count("usbd_free_xfer: xfer=");
        assert_eq!(
            usbd_request_async(x, &set_feature(), None, None),
            USBD_NORMAL_COMPLETION
        );
        // Two handles given back, the item freed with the last; nothing refused.
        assert_eq!(hc.frees.load(Ordering::Relaxed), 2);
        assert_eq!(printf_count("usbd_free_xfer: xfer="), not_free);
        assert_eq!(take_log(), vec![Event::Start(i), Event::Done(i)]);
        let p0 = a.dev.default_pipe().expect("pipe 0");
        assert_eq!(queued(&p0), 0);
    }

    #[test]
    fn clearing_a_stall_asynchronously_sends_clear_feature_halt() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        take_log();
        assert_eq!(usbd_clear_endpoint_stall_async(&p), USBD_NORMAL_COMPLETION);
        let req = hc.take_requests();
        assert_eq!(req.len(), 1);
        assert_eq!(req[0].bmRequestType, UT_WRITE_ENDPOINT);
        assert_eq!(req[0].bRequest, UR_CLEAR_FEATURE);
        assert_eq!(ugetw(req[0].wValue), UF_ENDPOINT_HALT);
        assert_eq!(ugetw(req[0].wIndex), 0x81);
        assert_eq!(ugetw(req[0].wLength), 0);
        assert_eq!(hc.inflight(), 1);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 0));
        assert_eq!(hc.frees.load(Ordering::Relaxed), 1);
        // No transfer to be had: USBD_NOMEM, nothing sent.
        XFER_POOL_EMPTY.store(true, Ordering::Relaxed);
        let r = usbd_clear_endpoint_stall_async(&p);
        XFER_POOL_EMPTY.store(false, Ordering::Relaxed);
        assert_eq!(r, USBD_NOMEM);
        assert_eq!(hc.take_requests(), Vec::<UsbDeviceRequest>::new());
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
    }

    #[test]
    fn a_device_buffer_is_kept_until_freed() {
        let _g = serialize();
        usb_mem_test_reset();
        let hc = FakeHc::make();
        let a = attach(hc);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        assert_eq!(usbd_alloc_buffer(&x, 100), Ok(()));
        assert_eq!(
            x.rqflags.get() & (URQ_DEV_DMABUF | URQ_AUTO_DMABUF),
            URQ_DEV_DMABUF
        );
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 1);
        // The transfer uses it: no automatic buffer.
        let p = usbd_open_pipe(&a.iface, 0x02, 0).expect("bulk out");
        usbd_setup_xfer(&x, &p, None, 100, 0, USBD_NO_TIMEOUT, Some(cb));
        assert_eq!(usbd_xfer_copy_in(&x, 0, &[7; 100]), Ok(()));
        assert_eq!(usbd_transfer(&x), USBD_IN_PROGRESS);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 100));
        assert_eq!(a.tag.mem.allocs.load(Ordering::Relaxed), 1);
        assert_eq!(x.rqflags.get() & URQ_AUTO_DMABUF, 0);
        let mut d = [0u8; 4];
        assert_eq!(usbd_xfer_copy_out(&x, 96, &mut d), 4);
        assert_eq!(d, [7; 4]);
        // A second buffer replaces the first (with the C's line), which goes back to the list.
        let line = "usbd_alloc_buffer: xfer already has a buffer";
        let before = printf_count(line);
        assert_eq!(usbd_alloc_buffer(&x, 5000), Ok(()));
        assert_eq!(printf_count(line), before + 1);
        assert_eq!(usb_mem_counts().1, 1);
        // Freed: the flags cleared, the block back on the list; a second free is refused.
        usbd_free_buffer(&x);
        assert_eq!(x.rqflags.get() & (URQ_DEV_DMABUF | URQ_AUTO_DMABUF), 0);
        assert_eq!(usb_mem_counts().1, 2);
        assert_eq!(usbd_xfer_copy_out(&x, 0, &mut d), 0);
        let none = printf_count("usbd_free_buffer: no buffer");
        usbd_free_buffer(&x);
        assert_eq!(printf_count("usbd_free_buffer: no buffer"), none + 1);
        assert_eq!(a.tag.mem.frees.load(Ordering::Relaxed), 0);
        usbd_free_xfer(x);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
    }

    #[test]
    fn an_isochronous_transfer_takes_its_frames() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        x.rqflags.set(x.rqflags.get() | URQ_REQUEST);
        let fr = MArray::new(M_USB, M_NOWAIT, 3, |i| [100u16, 200, 50][i]).expect("frames");
        usbd_setup_isoc_xfer(&x, &p, None, fr, USBD_SHORT_XFER_OK, Some(cb));
        assert_eq!(x.length.get(), 350);
        assert_eq!(x.nframes.get(), 3);
        assert_eq!(x.actlen.get(), 0);
        assert_eq!(x.flags.get(), USBD_SHORT_XFER_OK);
        assert_eq!(x.timeout.get(), USBD_NO_TIMEOUT);
        assert_eq!(x.status.get(), USBD_NOT_STARTED);
        assert_eq!(x.rqflags.get() & URQ_REQUEST, 0);
        assert!(x.pipe().is_some_and(|q| MArc::ptr_eq(&q, &p)));
        assert_eq!(
            x.owned.lock().frlengths.as_deref(),
            Some(&[100u16, 200, 50][..])
        );
        // Set up again: the new frames replace the old ones.
        let fr = MArray::new(M_USB, M_NOWAIT, 1, |_| 8u16).expect("frames");
        usbd_setup_isoc_xfer(&x, &p, None, fr, 0, None);
        assert_eq!(x.length.get(), 8);
        assert_eq!(x.nframes.get(), 1);
        assert_eq!(x.owned.lock().frlengths.as_deref(), Some(&[8u16][..]));
        usbd_free_xfer(x);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
    }

    #[test]
    fn an_isochronous_transfer_takes_the_first_nframes_of_its_array() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        let p = bulk_in(&a);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        // A driver's array of its largest transfer: 4 entries, 2 of them this transfer's.
        let fr = MArray::new(M_USB, M_NOWAIT, 4, |i| [100u16, 200, 7, 9][i]).expect("frames");
        usbd_setup_isoc_xfer_n(&x, &p, None, fr, 2, USBD_SHORT_XFER_OK, Some(cb));
        assert_eq!(x.length.get(), 300);
        assert_eq!(x.nframes.get(), 2);
        assert_eq!(x.flags.get(), USBD_SHORT_XFER_OK);
        // The whole array is the transfer's until the driver takes it back, unchanged.
        let back = x.owned.lock().frlengths.take().expect("array");
        assert_eq!(&back[..], &[100u16, 200, 7, 9][..]);
        // The same array again, all of it, no allocation: the existing call's length.
        usbd_setup_isoc_xfer_n(&x, &p, None, back, 4, 0, None);
        assert_eq!(x.length.get(), 316);
        assert_eq!(x.nframes.get(), 4);
        usbd_free_xfer(x);
        assert_eq!(usbd_close_pipe(p), USBD_NORMAL_COMPLETION);
    }

    #[test]
    fn an_attach_argument_is_a_typed_aux() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        let uaa = UsbAttachArg {
            port: 1,
            configno: 1,
            ifaceno: 0,
            vendor: 0x1234,
            product: 0x5678,
            release: 0x0100,
            device: a.dev.clone(),
            iface: Some(a.iface.clone()),
            usegeneric: 0,
            config: a.dev.cfg(),
            cookie: 1,
        };
        let aux = Aux::Typed(&uaa);
        let back = aux.downcast_ref::<UsbAttachArg>().expect("typed");
        assert_eq!(back.ifaces().len(), 1);
        assert!(MArc::ptr_eq(&back.ifaces()[0], &a.iface));
        let whole = UsbAttachArg {
            config: None,
            iface: None,
            ..uaa
        };
        assert!(whole.ifaces().is_empty());
    }
}
/* </TESTS> */

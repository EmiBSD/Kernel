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
 * Copyright (c) 1998, 2002 The NetBSD Foundation, Inc.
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
//! The USB stack's wire definitions and its bus driver: `<dev/usb/usb.h>` (requests,
//! descriptors, class codes, the `usb(4)` ioctls) and `dev/usb/usb.c` (`usb* at xhci?`, the
//! exploration and task threads, the `/dev/usb*` control device, `usb_tap`).
//!
//! Upstream: sys/dev/usb/usb.h @ 3ce1f3f79392, sys/dev/usb/usb.c @ 3ce1f3f79392
//!
//! The header's data (everything described in this paragraph and the next, the class codes
//! and the ioctl structures and numbers) is `sysdefs::dev::usb::usb`'s since N7.10a.d, re-exported
//! here under the old path; the byte views [`UsbWire`] and [`usb_wire_at`] stay.
//!
//! The descriptors and requests are `__packed` structures of bytes and little-endian byte
//! pairs (`uWord`, `uDWord`); here they are `#[repr(C)]` structures of `u8` and `[u8; N]`
//! marked [`UsbWire`] (alignment 1, any bytes a valid value), read and written with
//! [`ugetw`]/[`usetw`] as the C's `UGETW`/`USETW`. A descriptor inside a buffer is reached with
//! [`usb_wire_at`], the bounds-checked form of the C's cast.
//!
//! A host controller embeds a [`UsbdBus`](crate::dev::usb::usbdivar::UsbdBus) first in its
//! softc and attaches `usb(4)` with `config_found(self, &sc_bus, usbctlprint)`; `usb_attach`
//! makes the root hub device (`usbd_new_device`), which `uhub(4)` attaches to, and schedules
//! the first exploration. Exploration and the drivers' `usb_task`s run in the `usbtask`
//! thread, transfer aborts in `usbatsk`.
//!
//! ## Deviations
//! - The header and `usb.c` share this module (as `zutil.h`/`zutil.c` share theirs).
//! - The function-like macros are lowercase `const fn`s (`docs/C_TO_RUST.md`): `ugetw`,
//!   `usetw`, `usetw2`, `ugetdw`, `usetdw`, `ue_get_dir`, `ue_set_dir`, `ue_get_addr`,
//!   `ue_get_xfertype`, `ue_get_iso_type`, `ue_get_trans`, `ue_get_size`,
//!   `uce_bulk_max_streams`, `uce_isoc_mult`, `uce_isoc_ssp_iso`, `uhd_not_remov`,
//!   `ups_port_ls_get`, `ups_port_ls_set`. `USETW`/`USETDW` write the bytes one by one as
//!   the strict-alignment form of the C does; the result is the same on both machines.
//! - The ioctl argument structures carry their implicit padding as explicit `_pad` members
//!   (so they can be `AbiPod`); their sizes and offsets are pinned by `const` asserts to
//!   the C's (LP64). User addresses (`ucr_data`, `ufd_data`, `udf_data`) are `usize`.
//! - `struct usb_device_request`'s and the descriptors' `typedef`s (`usb_device_request_t`,
//!   ...) are the structures themselves.
//! - `usb.c`: `USB_DEBUG` is not in GENERIC, so `usbdebug`, `usb_noexplore`, the
//!   `USB_SETDEBUG` ioctl and the `DPRINTF`s are absent, as in a kernel built without it. The
//!   `#include "ohci.h"`/`"uhci.h"`/`"ehci.h"` counts only feed those debug paths.
//! - `usb_softc` is reached from `usbd_bus.usbctl` (a [`Device`]) through
//!   [`Device::softc`], the C's `(struct usb_softc *)dev->bus->usbctl`; only `usb(4)`
//!   attaches below a host controller (`usbctlprint`).
//! - The `usb_task` queues are protected by `splusb()` and the kernel lock, as in C (every
//!   USB path but a host controller's hard interrupt runs under the kernel lock: xhci's
//!   interrupt is `IPL_MPSAFE` and only schedules the soft interrupt, which is not; the task
//!   threads are kernel threads).
//! - `usbioctl`'s `USB_DEVICE_GET_CDESC`/`USB_DEVICE_GET_FDESC` lend a task on the caller's
//!   stack to the task thread and wait for it (`usb_wait_task`), as the C does
//!   (`docs/C_TO_RUST.md`, an object on the caller's stack kept while the caller sleeps).

use core::cell::Cell;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr::{self, NonNull};
use core::slice;
use core::sync::atomic::{AtomicI32, AtomicPtr, Ordering};

use crate::dev::usb::usb_mem::kernaddr;
use crate::dev::usb::usb_subr::{
    usb_delay_ms, usbd_detach, usbd_fill_deviceinfo, usbd_get_cdesc, usbd_new_device,
};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USB_TASK_STATE_NONE, USB_TASK_STATE_ONQ, USB_TASK_STATE_RUN, USB_TASK_TYPE_ABORT,
    USB_TASK_TYPE_EXPLORE, USB_TASK_TYPE_GENERIC, USBD_DEFAULT_TIMEOUT, UsbTask, UsbTaskList,
    splusb, usb_init_task, usbd_do_request_flags, usbd_get_device_descriptor, usbd_is_dying,
};
use crate::dev::usb::usbdivar::{
    URQ_REQUEST, USB_BUS_CONFIG_PENDING, USB_BUS_DISCONNECTING, USBREV_1_0, USBREV_1_1, USBREV_2_0,
    USBREV_3_0, USBREV_STR, USBTAP_DIR_IN, USBTAP_DIR_OUT, UsbdBus, UsbdDevice, UsbdPort, UsbdXfer,
    usbd_xfer_isread,
};
use crate::dev::usb::usbpcap::{
    _USBPCAP_MAX_ISOFRAMES, USBPCAP_CONTROL_STAGE_DATA, USBPCAP_CONTROL_STAGE_SETUP,
    USBPCAP_CONTROL_STAGE_STATUS, USBPCAP_INFO_DIRECTION_IN, USBPCAP_TRANSFER_BULK,
    USBPCAP_TRANSFER_CONTROL, USBPCAP_TRANSFER_INTERRUPT, USBPCAP_TRANSFER_ISOCHRONOUS,
    UsbpcapCtlHdr, UsbpcapIsoHdr, UsbpcapIsoHdrFull, UsbpcapIsoPkt, UsbpcapPktHdr,
};
use crate::kern::kern_kthread::{kthread_create, kthread_create_deferred, kthread_exit};
use crate::kern::kern_malloc::{free, malloc};
use crate::kern::kern_rwlock::rw_init;
use crate::kern::kern_softintr::{softintr_disestablish, softintr_establish, softintr_schedule};
use crate::kern::kern_subr::uiomove;
use crate::kern::kern_synch::{tsleep_nsec, wakeup};
use crate::kern::kern_tc::getmicrouptime;
use crate::kern::subr_autoconf::{
    config_activate_children, config_pending_decr, config_pending_incr,
};
use crate::kern::subr_prf::{Str, panic, printf};
use crate::machine::intr::splx;
use crate::net::bpf::{
    BPF_DIRECTION_IN, BPF_DIRECTION_OUT, DLT_USBPCAP, NBPFILTER, bpf_tap_hdr, bpfsattach,
    bpfsdetach,
};
use crate::sys::device::{
    CfMatch, Cfattach, Cfdriver, DV_DULL, DVACT_QUIESCE, DVACT_RESUME, DVACT_WAKEUP, Device, Softc,
    UNCONF,
};
use crate::sys::endian::{htole16, htole32};
use crate::sys::errno::Errno;
use crate::sys::fcntl::FWRITE;
use crate::sys::ioctl::{ioctl_arg, ioctl_ret};
use crate::sys::malloc::{M_NOWAIT, M_TEMP};
use crate::sys::param::PWAIT;
use crate::sys::proc::Proc;
use crate::sys::queue::TailqHead;
use crate::sys::rwlock::Rwlock;
use crate::sys::systm::{COLD, INFSLP};
use crate::sys::time::{Timeval, timersub};
use crate::sys::types::{Dev, minor};
use crate::sys::uio::{Iovec, Uio, UioRw, UioSeg};

// The header's data (requests, descriptors, class codes, the ioctl structures and numbers) is
// `sysdefs`'s (N7.10a.d); this module keeps the old path.
pub use sysdefs::dev::usb::usb::*;

/// A USB wire structure: a request or a descriptor, `__packed` in C.
///
/// # Safety
///
/// Implement only for `#[repr(C)]` types made of `u8`s and arrays and structures of them:
/// the alignment is 1, there is no padding, and every bit pattern is a valid value.
pub unsafe trait UsbWire: Copy + 'static {
    /// A value of all-zero bytes (`memset(&x, 0, sizeof(x))`).
    fn zeroed() -> Self {
        // SAFETY: every bit pattern, all zeros included, is a valid value (the trait's
        // contract).
        unsafe { core::mem::zeroed() }
    }

    /// The structure's bytes (`(u_char *)&x`).
    fn as_bytes(&self) -> &[u8] {
        // SAFETY: no padding, so all `size_of::<Self>()` bytes are initialised; the slice
        // borrows `self`.
        unsafe { slice::from_raw_parts(core::ptr::from_ref(self).cast::<u8>(), size_of::<Self>()) }
    }

    /// The structure's bytes, writable.
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as for `as_bytes`, and any bytes written make a valid value.
        unsafe {
            slice::from_raw_parts_mut(core::ptr::from_mut(self).cast::<u8>(), size_of::<Self>())
        }
    }

    /// A copy of the structure at the front of `bytes`; missing trailing bytes read as 0.
    fn read_from(bytes: &[u8]) -> Self {
        let mut v = Self::zeroed();
        let n = bytes.len().min(size_of::<Self>());
        v.as_bytes_mut()[..n].copy_from_slice(&bytes[..n]);
        v
    }
}

/// `(T *)(bytes + off)`: the wire structure at `off` in `bytes`, `None` when it does not fit.
pub fn usb_wire_at<T: UsbWire>(bytes: &[u8], off: usize) -> Option<&T> {
    let end = off.checked_add(size_of::<T>())?;
    let b = bytes.get(off..end)?;
    // SAFETY: `T: UsbWire` has alignment 1 and accepts any bytes; the slice covers the whole
    // `T` and the reference borrows it.
    Some(unsafe { &*b.as_ptr().cast::<T>() })
}

// SAFETY: `UsbPacked` is implemented only by `sysdefs::usb_wire!`, which proves the structure
// `AbiPod` (its fields tile it: no padding, every byte initialised, any pattern valid) and
// of alignment 1: exactly this trait's contract.
unsafe impl<T: sysdefs::dev::usb::usb::UsbPacked> UsbWire for T {}

/// `NUSB`: the count `config(8)` writes into `usb.h` for `usb*` (nonzero in GENERIC; only
/// whether it is zero matters, to `cdev_usb_init`).
pub const NUSB: i32 = 1;

/// `struct usb_softc`: `usb(4)`, one per host controller.
#[repr(C)]
pub struct UsbSoftc {
    /// `sc_dev`: base device.
    pub sc_dev: Device,
    /// `sc_bus`: USB controller.
    pub sc_bus: Cell<Option<&'static UsbdBus>>,
    /// `sc_port`: dummy port for root hub.
    pub sc_port: UsbdPort,
    /// `sc_speed`.
    pub sc_speed: Cell<i32>,

    /// `sc_explore_task`.
    pub sc_explore_task: UsbTask,

    /// `sc_ptime`: when the bus attached (`usb_explore` waits for power to stabilize).
    pub sc_ptime: Cell<Timeval>,
}

impl UsbSoftc {
    /// `sc->sc_bus`. Panics before `usb_attach` set it.
    pub fn bus(&self) -> &'static UsbdBus {
        match self.sc_bus.get() {
            Some(b) => b,
            None => panic(format_args!("{}: no bus", self.sc_dev.xname())),
        }
    }
}

// SAFETY: `#[repr(C)]` with the device first; the other members are `Cell`s of options of
// references, integers and a `timeval`, a port and a task: all valid as zero bits.
unsafe impl Softc for UsbSoftc {}

/// The `usb(4)` softc behind `dev`, for as long as the device is attached.
fn usb_softc(dev: &Device) -> &'static UsbSoftc {
    // SAFETY: `dev` is a `usb` device (made by `config_make_softc` for `USB_CA`, whose
    // `ca_devsize` is a `UsbSoftc`); the softc stays allocated until `config_detach` frees
    // it, after `usb_detach` has stopped the explore task and the bus has no devices, so the
    // `'static` the tasks and the bus's port need is never outlived.
    unsafe { &*ptr::from_ref(dev.softc::<UsbSoftc>()) }
}

/// `usbpalock`: serialises `usbd_probe_and_attach`.
pub static USBPALOCK: Rwlock = Rwlock::new("usbpalock");

/// `TAILQ_HEAD(, usb_task)`, made `Sync`.
struct UsbTaskq(TailqHead<UsbTaskList>);
// SAFETY: changed at `splusb()` under the kernel lock (every USB path holds it).
unsafe impl Sync for UsbTaskq {}

/// `usb_abort_tasks`.
static USB_ABORT_TASKS: UsbTaskq = UsbTaskq(TailqHead::new());
/// `usb_explore_tasks`.
static USB_EXPLORE_TASKS: UsbTaskq = UsbTaskq(TailqHead::new());
/// `usb_generic_tasks`.
static USB_GENERIC_TASKS: UsbTaskq = UsbTaskq(TailqHead::new());

/// `usb_nbuses`.
static USB_NBUSES: AtomicI32 = AtomicI32::new(0);
/// `usb_run_tasks`: also the task thread's wait channel.
static USB_RUN_TASKS: AtomicI32 = AtomicI32::new(0);
/// `usb_run_abort_tasks`: also the abort thread's wait channel.
static USB_RUN_ABORT_TASKS: AtomicI32 = AtomicI32::new(0);
/// `explore_pending`.
pub static EXPLORE_PENDING: AtomicI32 = AtomicI32::new(0);

/// `usb_task_thread_proc`.
static USB_TASK_THREAD_PROC: AtomicPtr<Proc> = AtomicPtr::new(ptr::null_mut());
/// `usb_abort_task_thread_proc`.
static USB_ABORT_TASK_THREAD_PROC: AtomicPtr<Proc> = AtomicPtr::new(ptr::null_mut());

/// `usb_cd`.
pub static USB_CD: Cfdriver = Cfdriver::new(b"usb", DV_DULL, 0);

/// `usb_ca`.
pub static USB_CA: Cfattach = Cfattach {
    ca_devsize: size_of::<UsbSoftc>(),
    ca_match: Some(usb_match),
    ca_attach: usb_attach,
    ca_detach: Some(usb_detach),
    ca_activate: Some(usb_activate),
};

/// `usb_match`: `usb(4)` attaches to every host controller.
pub fn usb_match(_parent: Option<&Device>, _match: &CfMatch, _aux: *mut c_void) -> i32 {
    1
}

/// `usb_attach`: `aux` is the host controller's `usbd_bus`.
pub fn usb_attach(_parent: Option<&Device>, self_: &Device, aux: *mut c_void) {
    let sc = usb_softc(self_);

    if USB_NBUSES.load(Ordering::Relaxed) == 0 {
        rw_init(&USBPALOCK, "usbpalock");
        USB_ABORT_TASKS.0.init();
        USB_EXPLORE_TASKS.0.init();
        USB_GENERIC_TASKS.0.init();
        USB_RUN_TASKS.store(1, Ordering::Relaxed);
        USB_RUN_ABORT_TASKS.store(1, Ordering::Relaxed);
        kthread_create_deferred(usb_create_task_threads, ptr::null_mut());
    }
    USB_NBUSES.fetch_add(1, Ordering::Relaxed);

    // SAFETY: a host controller attaches `usb` with its own `usbd_bus` as `aux`
    // (`usbctlprint`'s contract), embedded in its softc, which outlives this child.
    let bus: &'static UsbdBus = unsafe { &*aux.cast::<UsbdBus>() };
    sc.sc_bus.set(Some(bus));
    bus.usbctl.set(Some(NonNull::from(self_)));
    sc.sc_port.power.set(USB_MAX_POWER);

    let usbrev = bus.usbrev.get();
    printf(format_args!(
        ": USB revision {}",
        USBREV_STR.get(usbrev as usize).copied().unwrap_or("?")
    ));
    match usbrev {
        USBREV_1_0 | USBREV_1_1 => sc.sc_speed.set(i32::from(USB_SPEED_FULL)),
        USBREV_2_0 => sc.sc_speed.set(i32::from(USB_SPEED_HIGH)),
        USBREV_3_0 => sc.sc_speed.set(i32::from(USB_SPEED_SUPER)),
        _ => {
            printf(format_args!(", not supported\n"));
            bus.dying.set(1);
            return;
        }
    }
    printf(format_args!("\n"));

    if NBPFILTER > 0 {
        let bpfif = bpfsattach(
            &bus.bpf,
            self_.xname().as_bytes(),
            DLT_USBPCAP,
            size_of::<UsbpcapPktHdr>() as u32,
        );
        drop(bus.bpfif.replace(Some(bpfif)));
    }

    let cold = COLD.load(Ordering::Relaxed);

    // Make sure not to use tsleep() if we are cold booting.
    if cold {
        bus.use_polling.set(bus.use_polling.get() + 1);
    }

    // Don't let hub interrupts cause explore until ready.
    bus.flags.set(bus.flags.get() | USB_BUS_CONFIG_PENDING);

    // explore task
    usb_init_task(
        &sc.sc_explore_task,
        usb_explore,
        ptr::from_ref(sc).cast_mut().cast(),
        USB_TASK_TYPE_EXPLORE,
    );

    let soft = softintr_establish(
        IPL_SOFTUSB,
        bus.methods().soft_intr,
        ptr::from_ref(bus).cast_mut().cast(),
    );
    bus.soft.set(soft);
    if soft.is_none() {
        printf(format_args!("{}: can't register softintr\n", self_.xname()));
        bus.dying.set(1);
        return;
    }

    if usb_attach_roothub(sc) {
        // Turning this code off will delay attachment of USB devices until the USB task
        // thread is running, which means that the keyboard will not work until after cold
        // boot.
        if cold
            && self_.cfdata().cf_flags & 1 != 0
            && let Some(dev) = bus.root_hub.get()
            && let Some(hub) = dev.hub.get()
        {
            hub.explore(dev);
        }
    }

    if cold {
        bus.use_polling.set(bus.use_polling.get() - 1);
    }

    if bus.dying.get() == 0 {
        sc.sc_ptime.set(getmicrouptime());
        if bus.usbrev.get() == USBREV_2_0 {
            EXPLORE_PENDING.fetch_add(1, Ordering::Relaxed);
        }
        config_pending_incr();
        if let Some(rh) = bus.root_hub.get() {
            usb_needs_explore(rh, true);
        }
    }
}

/// `usb_attach_roothub`: makes the root hub's device; `true` for the C's 0 (success).
fn usb_attach_roothub(sc: &'static UsbSoftc) -> bool {
    let bus = sc.bus();

    if usbd_new_device(&sc.sc_dev, bus, 0, sc.sc_speed.get(), 0, &sc.sc_port).is_err() {
        printf(format_args!("{}: root hub problem\n", sc.sc_dev.xname()));
        bus.dying.set(1);
        return false;
    }

    let Some(dev) = sc.sc_port.device.get() else {
        printf(format_args!("{}: root hub problem\n", sc.sc_dev.xname()));
        bus.dying.set(1);
        return false;
    };
    if dev.hub.get().is_none() {
        printf(format_args!(
            "{}: root device is not a hub\n",
            sc.sc_dev.xname()
        ));
        bus.dying.set(1);
        return false;
    }
    bus.root_hub.set(Some(dev));

    true
}

/// `usb_detach_roothub`.
fn usb_detach_roothub(sc: &'static UsbSoftc) {
    let bus = sc.bus();
    let Some(rh) = bus.root_hub.get() else {
        return;
    };

    // To avoid races with the usb task thread, mark the root hub as disconnecting and
    // schedule an exploration task to detach it.
    bus.flags.set(bus.flags.get() | USB_BUS_DISCONNECTING);
    // Reset the dying flag in case it has been set by the interrupt handler when unplugging
    // an HC card otherwise the task won't be scheduled. This is safe since a dead HC should
    // not trigger new interrupt.
    bus.dying.set(0);
    usb_needs_explore(rh, false);

    usb_wait_task(rh, &sc.sc_explore_task);

    bus.root_hub.set(None);
}

/// `usb_create_task_threads`.
pub fn usb_create_task_threads(_arg: *mut c_void) {
    match kthread_create(usb_abort_task_thread, ptr::null_mut(), b"usbatsk") {
        Ok(p) => USB_ABORT_TASK_THREAD_PROC.store(ptr::from_ref(p).cast_mut(), Ordering::Relaxed),
        Err(_) => panic(format_args!("unable to create usb abort task thread")),
    }

    match kthread_create(usb_task_thread, ptr::null_mut(), b"usbtask") {
        Ok(p) => USB_TASK_THREAD_PROC.store(ptr::from_ref(p).cast_mut(), Ordering::Relaxed),
        Err(_) => panic(format_args!("unable to create usb task thread")),
    }
}

/// The queue of a task's type.
fn usb_task_queue(t: i8) -> Option<&'static UsbTaskq> {
    match t {
        USB_TASK_TYPE_ABORT => Some(&USB_ABORT_TASKS),
        USB_TASK_TYPE_EXPLORE => Some(&USB_EXPLORE_TASKS),
        USB_TASK_TYPE_GENERIC => Some(&USB_GENERIC_TASKS),
        _ => None,
    }
}

/// `usb_add_task`: add a task to be performed by the task thread. This function can be
/// called from any context and the task will be executed in a process context ASAP.
pub fn usb_add_task(dev: &'static UsbdDevice, task: &'static UsbTask) {
    // If the thread detaching ``dev'' is sleeping, waiting for all submitted transfers to
    // finish, we must be able to enqueue abort tasks. Otherwise timeouts can't give back
    // submitted transfers to the stack.
    if usbd_is_dying(dev) && task.r#type.get() != USB_TASK_TYPE_ABORT {
        return;
    }

    let s = splusb();
    if task.state.get() & USB_TASK_STATE_ONQ == 0 {
        if let Some(q) = usb_task_queue(task.r#type.get()) {
            // SAFETY: not ONQ, so on no queue; `'static`; at splusb() under the kernel lock.
            unsafe { q.0.insert_tail(task) };
        }
        task.state.set(task.state.get() | USB_TASK_STATE_ONQ);
        task.dev.set(Some(dev));
    }
    if task.r#type.get() == USB_TASK_TYPE_ABORT {
        wakeup(ptr::from_ref(&USB_RUN_ABORT_TASKS));
    } else {
        wakeup(ptr::from_ref(&USB_RUN_TASKS));
    }
    splx(s);
}

/// `usb_rem_task`: takes a queued task off its queue.
pub fn usb_rem_task(_dev: &UsbdDevice, task: &UsbTask) {
    if task.state.get() & USB_TASK_STATE_ONQ == 0 {
        return;
    }

    let s = splusb();

    if let Some(q) = usb_task_queue(task.r#type.get()) {
        // SAFETY: ONQ: on its type's queue; at splusb() under the kernel lock.
        unsafe { q.0.remove(task) };
    }
    task.state.set(task.state.get() & !USB_TASK_STATE_ONQ);
    if task.state.get() == USB_TASK_STATE_NONE {
        wakeup(ptr::from_ref(task));
    }

    splx(s);
}

/// `usb_wait_task`: sleeps until the task is neither queued nor running.
pub fn usb_wait_task(_dev: &UsbdDevice, task: &UsbTask) {
    if task.state.get() == USB_TASK_STATE_NONE {
        return;
    }

    let s = splusb();
    while task.state.get() != USB_TASK_STATE_NONE {
        let _ = tsleep_nsec(ptr::from_ref(task), PWAIT, "endtask", INFSLP);
    }
    splx(s);
}

/// `usb_rem_wait_task`.
pub fn usb_rem_wait_task(dev: &UsbdDevice, task: &UsbTask) {
    usb_rem_task(dev, task);
    usb_wait_task(dev, task);
}

/// Runs `task` the way both task threads do: the run bit set before the queued bit is
/// cleared (this avoids state == none between dequeue and execution, which could cause
/// `usb_wait_task()` to do the wrong thing), the function called at `spl0`-ish (the caller's
/// `splx`), the waiters woken when it is done.
fn usb_run_task(task: &UsbTask, s: &mut i32, skip_if_dying: bool) {
    task.state.set(task.state.get() | USB_TASK_STATE_RUN);
    task.state.set(task.state.get() & !USB_TASK_STATE_ONQ);
    // Don't actually execute the task if dying.
    let dying = skip_if_dying && task.dev.get().is_some_and(usbd_is_dying);
    if !dying {
        splx(*s);
        if let Some(f) = task.fun.get() {
            f(task.arg.get());
        }
        *s = splusb();
    }
    task.state.set(task.state.get() & !USB_TASK_STATE_RUN);
    if task.state.get() == USB_TASK_STATE_NONE {
        wakeup(ptr::from_ref(task));
    }
}

/// `usb_task_thread`: runs the explore tasks first, then the generic ones.
pub fn usb_task_thread(_arg: *mut c_void) {
    let mut s = splusb();
    while USB_RUN_TASKS.load(Ordering::Relaxed) != 0 {
        let task = if let Some(t) = USB_EXPLORE_TASKS.0.first() {
            // SAFETY: the head of the queue; at splusb() under the kernel lock.
            unsafe { USB_EXPLORE_TASKS.0.remove(t) };
            t
        } else if let Some(t) = USB_GENERIC_TASKS.0.first() {
            // SAFETY: as above.
            unsafe { USB_GENERIC_TASKS.0.remove(t) };
            t
        } else {
            let _ = tsleep_nsec(ptr::from_ref(&USB_RUN_TASKS), PWAIT, "usbtsk", INFSLP);
            continue;
        };
        usb_run_task(task, &mut s, true);
    }
    splx(s);

    kthread_exit(0);
}

/// `usb_abort_task_thread`: this thread is ONLY for the HCI drivers to be able to abort
/// xfers. Synchronous xfers sleep the task thread, so the aborts need to happen in a
/// different thread.
pub fn usb_abort_task_thread(_arg: *mut c_void) {
    let mut s = splusb();
    while USB_RUN_ABORT_TASKS.load(Ordering::Relaxed) != 0 {
        let Some(task) = USB_ABORT_TASKS.0.first() else {
            let _ = tsleep_nsec(
                ptr::from_ref(&USB_RUN_ABORT_TASKS),
                PWAIT,
                "usbatsk",
                INFSLP,
            );
            continue;
        };
        // SAFETY: the head of the queue; at splusb() under the kernel lock.
        unsafe { USB_ABORT_TASKS.0.remove(task) };
        usb_run_task(task, &mut s, false);
    }
    splx(s);

    kthread_exit(0);
}

/// `usbctlprint`: the `cfprint_t` host controllers pass when they attach `usb`.
pub fn usbctlprint(_aux: *mut c_void, pnp: Option<&[u8]>) -> i32 {
    // only "usb"es can attach to host controllers
    if let Some(pnp) = pnp {
        printf(format_args!("usb at {}", Str(pnp)));
    }

    UNCONF
}

/// The `usb(4)` softc of a minor number, `None` if no such unit is attached.
fn usb_unit(unit: u32) -> Option<&'static UsbSoftc> {
    let dv = USB_CD.cd_dev(unit as i32)?;
    // SAFETY: a `usb` unit in `usb_cd.cd_devs`, attached (not freed while listed).
    Some(usb_softc(unsafe { dv.as_ref() }))
}

/// `usbopen`.
pub fn usbopen(dev: Dev, _flag: i32, _mode: i32, _p: &Proc) -> Result<(), Errno> {
    let Some(sc) = usb_unit(minor(dev)) else {
        return Err(Errno::ENXIO);
    };

    if sc.bus().dying.get() != 0 {
        return Err(Errno::EIO);
    }

    Ok(())
}

/// `usbclose`.
pub fn usbclose(_dev: Dev, _flag: i32, _mode: i32, _p: Option<&Proc>) -> Result<(), Errno> {
    Ok(())
}

/// `usb_fill_udc_task`: `USB_DEVICE_GET_CDESC`'s work, in the task thread.
pub fn usb_fill_udc_task(arg: *mut c_void) {
    // SAFETY: `usbioctl` passes its `UsbDeviceCdesc` and waits for this task to finish.
    let udc = unsafe { &mut *arg.cast::<UsbDeviceCdesc>() };
    let addr = usize::from(udc.udc_addr);

    // check that the bus and device are still present
    let Some(sc) = usb_unit(u32::from(udc.udc_bus)) else {
        return;
    };
    let Some(dev) = sc.bus().device(addr) else {
        return;
    };

    let mut cdesc_len = 0u32;
    let Some(cdesc) = usbd_get_cdesc(dev, udc.udc_config_index, Some(&mut cdesc_len)) else {
        return;
    };
    // SAFETY: `usbd_get_cdesc` returns `cdesc_len` bytes, at least a configuration
    // descriptor's when it succeeds.
    let bytes = unsafe { core::slice::from_raw_parts(cdesc.as_ptr(), cdesc_len as usize) };
    udc.udc_desc = UsbConfigDescriptor::read_from(bytes);
    free(cdesc, M_TEMP, (cdesc_len as usize).max(1));
}

/// `usb_fill_udf_task`: `USB_DEVICE_GET_FDESC`'s work, in the task thread.
pub fn usb_fill_udf_task(arg: *mut c_void) {
    // SAFETY: `usbioctl` passes its `UsbDeviceFdesc` and waits for this task to finish.
    let udf = unsafe { &mut *arg.cast::<UsbDeviceFdesc>() };
    let addr = usize::from(udf.udf_addr);

    // check that the bus and device are still present
    let Some(sc) = usb_unit(u32::from(udf.udf_bus)) else {
        return;
    };
    let Some(dev) = sc.bus().device(addr) else {
        return;
    };

    let cdesc = usbd_get_cdesc(dev, udf.udf_config_index, Some(&mut udf.udf_size));
    udf.udf_data = cdesc.map_or(0, |p| p.as_ptr() as usize);
}

/// Runs `fun(arg)` in the task thread and waits for it (`usb_init_task` on a stack task,
/// `usb_add_task`, `usb_wait_task`).
fn usb_run_in_task_thread(root_hub: &'static UsbdDevice, fun: fn(*mut c_void), arg: *mut c_void) {
    let task = UsbTask::new();
    usb_init_task(&task, fun, arg, USB_TASK_TYPE_GENERIC);
    // SAFETY: the task lives on this stack frame until `usb_wait_task` below has seen it
    // neither queued nor running, after which the task thread no longer touches it
    // (`docs/C_TO_RUST.md`, an object on the caller's stack kept while the caller sleeps).
    let t: &'static UsbTask = unsafe { &*ptr::from_ref(&task) };
    usb_add_task(root_hub, t);
    usb_wait_task(root_hub, t);
    // A dying root hub refuses the task (usb_add_task): it never ran; nothing is queued.
}

/// `usbioctl`: the `/dev/usb*` requests.
pub fn usbioctl(devt: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    let unit = minor(devt);
    let Some(sc) = usb_unit(unit) else {
        return Err(Errno::ENXIO);
    };
    let bus = sc.bus();

    if bus.dying.get() != 0 {
        return Err(Errno::EIO);
    }

    match cmd {
        // USB_SETDEBUG: USB_DEBUG only.
        USB_REQUEST => {
            let mut ur: UsbCtlRequest = ioctl_arg(data);
            let len = usize::from(ugetw(ur.ucr_request.wLength));
            let addr = ur.ucr_addr;

            if flag & FWRITE == 0 {
                return Err(Errno::EBADF);
            }

            // Avoid requests that would damage the bus integrity.
            let rq = ur.ucr_request;
            if (rq.bmRequestType == UT_WRITE_DEVICE && rq.bRequest == UR_SET_ADDRESS)
                || (rq.bmRequestType == UT_WRITE_DEVICE && rq.bRequest == UR_SET_CONFIG)
                || (rq.bmRequestType == UT_WRITE_INTERFACE && rq.bRequest == UR_SET_INTERFACE)
            {
                return Err(Errno::EINVAL);
            }

            if len > 32767 {
                return Err(Errno::EINVAL);
            }
            if !(0..USB_MAX_DEVICES as i32).contains(&addr) {
                return Err(Errno::EINVAL);
            }
            let Some(dev) = bus.device(addr as usize) else {
                return Err(Errno::ENXIO);
            };
            let rw = if rq.bmRequestType & UT_READ != 0 {
                UioRw::UIO_READ
            } else {
                UioRw::UIO_WRITE
            };
            let mut iov = [Iovec {
                iov_base: ur.ucr_data as *mut c_void,
                iov_len: len,
            }];
            let mut uio = Uio {
                uio_iov: &mut iov,
                uio_offset: 0,
                uio_resid: len,
                uio_segflg: UioSeg::UIO_USERSPACE,
                uio_rw: rw,
                uio_procp: Some(p),
            };
            let mut ptr_mem: Option<NonNull<u8>> = None;
            let r = 'ret: {
                if len != 0 {
                    let Some(m) = malloc(len, M_TEMP, M_NOWAIT) else {
                        break 'ret Err(Errno::ENOMEM);
                    };
                    ptr_mem = Some(m);
                    if rw == UioRw::UIO_WRITE {
                        // SAFETY: a fresh allocation of `len` bytes, ours until the free.
                        let buf = unsafe { core::slice::from_raw_parts_mut(m.as_ptr(), len) };
                        if let Err(e) = uiomove(buf, &mut uio) {
                            break 'ret Err(e);
                        }
                    }
                }
                let buf: &mut [u8] = match ptr_mem {
                    // SAFETY: as above.
                    Some(m) => unsafe { core::slice::from_raw_parts_mut(m.as_ptr(), len) },
                    None => &mut [],
                };
                let err = usbd_do_request_flags(
                    dev,
                    &ur.ucr_request,
                    buf,
                    ur.ucr_flags as u16,
                    Some(&mut ur.ucr_actlen),
                    USBD_DEFAULT_TIMEOUT,
                );
                if err.is_err() {
                    break 'ret Err(Errno::EIO);
                }
                // Only if USBD_SHORT_XFER_OK is set.
                let mlen = len.min(ur.ucr_actlen.max(0) as usize);
                if mlen != 0
                    && rw == UioRw::UIO_READ
                    && let Err(e) = uiomove(&mut buf[..mlen], &mut uio)
                {
                    break 'ret Err(e);
                }
                Ok(())
            };
            // ret:
            if let Some(m) = ptr_mem {
                free(m, M_TEMP, len);
            }
            ioctl_ret(data, &ur);
            r
        }

        USB_DEVICEINFO => {
            let mut di: UsbDeviceInfo = ioctl_arg(data);
            let addr = usize::from(di.udi_addr);

            if !(1..USB_MAX_DEVICES).contains(&addr) {
                return Err(Errno::EINVAL);
            }

            let Some(dev) = bus.device(addr) else {
                return Err(Errno::ENXIO);
            };

            usbd_fill_deviceinfo(dev, &mut di);
            ioctl_ret(data, &di);
            Ok(())
        }

        USB_DEVICESTATS => {
            ioctl_ret(data, &bus.stats.get());
            Ok(())
        }

        USB_DEVICE_GET_DDESC => {
            let mut udd: UsbDeviceDdesc = ioctl_arg(data);
            let addr = usize::from(udd.udd_addr);

            if !(1..USB_MAX_DEVICES).contains(&addr) {
                return Err(Errno::EINVAL);
            }

            let Some(dev) = bus.device(addr) else {
                return Err(Errno::ENXIO);
            };

            udd.udd_bus = unit as u8;

            udd.udd_desc = usbd_get_device_descriptor(dev);
            ioctl_ret(data, &udd);
            Ok(())
        }

        USB_DEVICE_GET_CDESC => {
            let mut udc: UsbDeviceCdesc = ioctl_arg(data);
            let addr = usize::from(udc.udc_addr);

            if !(1..USB_MAX_DEVICES).contains(&addr) {
                return Err(Errno::EINVAL);
            }
            if bus.device(addr).is_none() {
                return Err(Errno::ENXIO);
            }
            let Some(rh) = bus.root_hub.get() else {
                return Err(Errno::EIO);
            };

            udc.udc_bus = unit as u8;

            udc.udc_desc.bLength = 0;
            usb_run_in_task_thread(rh, usb_fill_udc_task, ptr::from_mut(&mut udc).cast());
            if udc.udc_desc.bLength == 0 {
                return Err(Errno::EINVAL);
            }
            ioctl_ret(data, &udc);
            Ok(())
        }

        USB_DEVICE_GET_FDESC => {
            let mut udf: UsbDeviceFdesc = ioctl_arg(data);
            let addr = usize::from(udf.udf_addr);

            if !(1..USB_MAX_DEVICES).contains(&addr) {
                return Err(Errno::EINVAL);
            }
            if bus.device(addr).is_none() {
                return Err(Errno::ENXIO);
            }
            let Some(rh) = bus.root_hub.get() else {
                return Err(Errno::EIO);
            };

            udf.udf_bus = unit as u8;

            let save_udf = udf;
            udf.udf_data = 0;
            usb_run_in_task_thread(rh, usb_fill_udf_task, ptr::from_mut(&mut udf).cast());
            let cdesc_len = udf.udf_size as usize;
            let mut len = cdesc_len;
            let cdesc = NonNull::new(udf.udf_data as *mut u8);
            udf = save_udf;
            ioctl_ret(data, &udf);
            let Some(cdesc) = cdesc else {
                return Err(Errno::EINVAL);
            };
            if len > udf.udf_size as usize {
                len = udf.udf_size as usize;
            }
            let mut iov = [Iovec {
                iov_base: udf.udf_data as *mut c_void,
                iov_len: len,
            }];
            let mut uio = Uio {
                uio_iov: &mut iov,
                uio_offset: 0,
                uio_resid: len,
                uio_segflg: UioSeg::UIO_USERSPACE,
                uio_rw: UioRw::UIO_READ,
                uio_procp: Some(p),
            };
            // SAFETY: `usbd_get_cdesc` allocated `cdesc_len` >= `len` bytes; ours until freed.
            let buf = unsafe { core::slice::from_raw_parts_mut(cdesc.as_ptr(), len) };
            let error = uiomove(buf, &mut uio);
            free(cdesc, M_TEMP, cdesc_len.max(1));
            error
        }

        _ => Err(Errno::EINVAL),
    }
}

/// `usb_explore`: explore device tree from the root. We need mutual exclusion to this hub
/// while traversing the device tree, but this is guaranteed since this function is only
/// called from the task thread, with one exception: `usb_attach()` calls this function, but
/// there shouldn't be anything else trying to explore this hub at that time.
pub fn usb_explore(v: *mut c_void) {
    // SAFETY: the explore task's argument is its `usb` softc (`usb_attach`), alive while the
    // task can run (`usb_detach_roothub` waits for it).
    let sc: &'static UsbSoftc = unsafe { &*v.cast::<UsbSoftc>() };
    let bus = sc.bus();

    if bus.dying.get() != 0 {
        return;
    }

    if bus.flags.get() & USB_BUS_CONFIG_PENDING != 0 {
        // If this is a low/full speed hub and there is a high speed hub that hasn't explored
        // yet, reschedule this task, allowing the high speed explore task to run.
        if bus.usbrev.get() < USBREV_2_0 && EXPLORE_PENDING.load(Ordering::Relaxed) > 0 {
            if let Some(rh) = bus.root_hub.get() {
                usb_add_task(rh, &sc.sc_explore_task);
            }
            return;
        }

        // Wait for power to stabilize.
        let now = getmicrouptime();
        let waited = timersub(&now, &sc.sc_ptime.get());
        let waited_ms = waited.tv_sec * 1000 + waited.tv_usec as i64 / 1000;

        let pwrdly = bus
            .root_hub
            .get()
            .and_then(|rh| rh.hub.get())
            .map_or(0, |h| i64::from(h.powerdelay.get()))
            + i64::from(USB_EXTRA_POWER_UP_TIME);
        if pwrdly > waited_ms {
            usb_delay_ms(bus, (pwrdly - waited_ms) as u32);
        }
    }

    if bus.flags.get() & USB_BUS_DISCONNECTING != 0 {
        // Prevent new tasks from being scheduled.
        bus.dying.set(1);

        // Make all devices disconnect.
        if let Some(dev) = sc.sc_port.device.get() {
            let _ = usbd_detach(dev, &sc.sc_dev);
            sc.sc_port.device.set(None);
        }

        bus.flags.set(bus.flags.get() & !USB_BUS_DISCONNECTING);
    } else if let Some(rh) = bus.root_hub.get()
        && let Some(hub) = rh.hub.get()
    {
        hub.explore(rh);
    }

    if bus.flags.get() & USB_BUS_CONFIG_PENDING != 0 {
        if bus.usbrev.get() == USBREV_2_0 && EXPLORE_PENDING.load(Ordering::Relaxed) != 0 {
            EXPLORE_PENDING.fetch_sub(1, Ordering::Relaxed);
        }
        config_pending_decr();
        bus.flags.set(bus.flags.get() & !USB_BUS_CONFIG_PENDING);
    }
}

/// `usb_needs_explore`: schedules an exploration of `dev`'s bus.
pub fn usb_needs_explore(dev: &'static UsbdDevice, first_explore: bool) {
    let bus = dev.bus();
    let Some(usbctl) = bus.usbctl.get() else {
        return;
    };
    // SAFETY: `usbctl` is the bus's attached `usb(4)` device (only `usb` attaches below a
    // host controller), alive while the bus is.
    let usbctl = usb_softc(unsafe { usbctl.as_ref() });

    if !first_explore && bus.flags.get() & USB_BUS_CONFIG_PENDING != 0 {
        return;
    }

    usb_add_task(dev, &usbctl.sc_explore_task);
}

/// `usb_needs_reattach`.
pub fn usb_needs_reattach(dev: &'static UsbdDevice) {
    if let Some(p) = dev.powersrc.get() {
        p.reattach.set(1);
    }
    usb_needs_explore(dev, false);
}

/// `usb_schedsoftintr`: runs the bus's soft interrupt (at once when polling).
pub fn usb_schedsoftintr(bus: &UsbdBus) {
    // In case usb(4) is disabled
    let Some(soft) = bus.soft.get() else {
        return;
    };

    if bus.use_polling.get() != 0 {
        (bus.methods().soft_intr)(ptr::from_ref(bus).cast_mut().cast());
    } else {
        softintr_schedule(soft);
    }
}

/// `usb_activate`.
pub fn usb_activate(self_: &Device, act: i32) -> Result<(), Errno> {
    let sc = usb_softc(self_);
    let bus = sc.bus();

    match act {
        DVACT_QUIESCE => {
            if bus.root_hub.get().is_some() {
                usb_detach_roothub(sc);
            }
            Ok(())
        }
        DVACT_RESUME => {
            bus.dying.set(0);
            Ok(())
        }
        DVACT_WAKEUP => {
            bus.use_polling.set(bus.use_polling.get() + 1);
            if usb_attach_roothub(sc)
                && let Some(rh) = bus.root_hub.get()
            {
                usb_needs_explore(rh, false);
            }
            bus.use_polling.set(bus.use_polling.get() - 1);
            Ok(())
        }
        _ => config_activate_children(self_, act),
    }
}

/// `usb_detach`.
pub fn usb_detach(self_: &Device, _flags: i32) -> Result<(), Errno> {
    let sc = usb_softc(self_);
    let bus = sc.bus();

    if bus.root_hub.get().is_some() {
        usb_detach_roothub(sc);

        if USB_NBUSES.fetch_sub(1, Ordering::Relaxed) - 1 == 0 {
            USB_RUN_TASKS.store(0, Ordering::Relaxed);
            USB_RUN_ABORT_TASKS.store(0, Ordering::Relaxed);
            wakeup(ptr::from_ref(&USB_RUN_ABORT_TASKS));
            wakeup(ptr::from_ref(&USB_RUN_TASKS));
        }
    }

    if let Some(soft) = bus.soft.get() {
        // Established by `usb_attach` and not used after this (the field is cleared).
        softintr_disestablish(soft);
        bus.soft.set(None);
    }

    if NBPFILTER > 0
        && let Some(bpfif) = bus.bpfif.take()
    {
        bpfsdetach(&bpfif);
    }
    Ok(())
}

// Byte offsets of `usb_tap`'s header members (the C's union of `struct usbpcap_ctl_hdr` and
// `struct usbpcap_iso_hdr_full`).
/// `usb_tap`'s header: `hlen`.
const TAP_HLEN: usize = offset_of!(UsbpcapPktHdr, uph_hlen);
/// `usb_tap`'s header: `id`.
const TAP_ID: usize = offset_of!(UsbpcapPktHdr, uph_id);
/// `usb_tap`'s header: `status`.
const TAP_STATUS: usize = offset_of!(UsbpcapPktHdr, uph_status);
/// `usb_tap`'s header: `function`.
const TAP_FUNCTION: usize = offset_of!(UsbpcapPktHdr, uph_function);
/// `usb_tap`'s header: `info`.
const TAP_INFO: usize = offset_of!(UsbpcapPktHdr, uph_info);
/// `usb_tap`'s header: `bus`.
const TAP_BUS: usize = offset_of!(UsbpcapPktHdr, uph_bus);
/// `usb_tap`'s header: `devaddr`.
const TAP_DEVADDR: usize = offset_of!(UsbpcapPktHdr, uph_devaddr);
/// `usb_tap`'s header: `epaddr`.
const TAP_EPADDR: usize = offset_of!(UsbpcapPktHdr, uph_epaddr);
/// `usb_tap`'s header: `xfertype`.
const TAP_XFERTYPE: usize = offset_of!(UsbpcapPktHdr, uph_xfertype);
/// `usb_tap`'s header: `dlen`.
const TAP_DLEN: usize = offset_of!(UsbpcapPktHdr, uph_dlen);
/// `usb_tap`'s header: `stage`.
const TAP_STAGE: usize = offset_of!(UsbpcapCtlHdr, uch_stage);
/// `usb_tap`'s header: `startframe`.
const TAP_STARTFRAME: usize = offset_of!(UsbpcapIsoHdrFull, uih_startframe);
/// `usb_tap`'s header: `nframes`.
const TAP_NFRAMES: usize = offset_of!(UsbpcapIsoHdrFull, uih_nframes);
/// `usb_tap`'s header: `errors`.
const TAP_ERRORS: usize = offset_of!(UsbpcapIsoHdrFull, uih_errors);
/// `usb_tap`'s header: `frames`.
const TAP_FRAMES: usize = offset_of!(UsbpcapIsoHdrFull, uih_frames);
/// `usb_tap`'s header: `pkt`.
const TAP_PKT: usize = size_of::<UsbpcapIsoPkt>();
/// `usb_tap`'s header: `pkt_offset`.
const TAP_PKT_OFFSET: usize = offset_of!(UsbpcapIsoPkt, uip_offset);
/// `usb_tap`'s header: `pkt_length`.
const TAP_PKT_LENGTH: usize = offset_of!(UsbpcapIsoPkt, uip_length);
/// `usb_tap`'s header: `pkt_status`.
const TAP_PKT_STATUS: usize = offset_of!(UsbpcapIsoPkt, uip_status);
/// `usb_tap`'s header: `size`.
const TAP_SIZE: usize = size_of::<UsbpcapIsoHdrFull>();

/// The bytes of `usb_tap`'s header union, written member by member in machine order (the
/// C's stores; `htole*` where the C has them is the identity on both machines).
struct TapHdr([u8; TAP_SIZE]);

impl TapHdr {
    fn put(&mut self, off: usize, bytes: &[u8]) {
        self.0[off..off + bytes.len()].copy_from_slice(bytes);
    }
    fn get_u16(&self, off: usize) -> u16 {
        u16::from_ne_bytes([self.0[off], self.0[off + 1]])
    }
    fn get_u32(&self, off: usize) -> u32 {
        u32::from_ne_bytes([
            self.0[off],
            self.0[off + 1],
            self.0[off + 2],
            self.0[off + 3],
        ])
    }
}

/// `usb_tap`: hands the transfer to the bus's bpf listeners as `DLT_USBPCAP` records.
pub fn usb_tap(bus: &UsbdBus, xfer: &UsbdXfer, dir: u8) {
    if NBPFILTER == 0 {
        return;
    }
    let bpf = &bus.bpf;
    if !bpf.is_set() {
        return;
    }
    let Some(usbctl) = bus.usbctl.get() else {
        return;
    };
    // SAFETY: the bus's attached `usb(4)` device, alive while the bus is.
    let sc = usb_softc(unsafe { usbctl.as_ref() });
    let ed = xfer.pipe().endpoint().edesc();
    let mut h = TapHdr([0; TAP_SIZE]);

    match ue_get_xfertype(ed.bmAttributes) {
        UE_CONTROL => {
            // Control transfer headers include an extra byte
            h.put(
                TAP_HLEN,
                &htole16(size_of::<UsbpcapCtlHdr>() as u16).to_ne_bytes(),
            );
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_CONTROL]);
        }
        UE_ISOCHRONOUS => {
            let mut nframes = xfer.nframes.get().max(0) as usize;
            // All our drivers use a fixed size (psize) for ISOCHRONOUS packets. Calculate
            // it to determine the correct offset below.
            let psize = (xfer.length.get() as usize)
                .checked_div(nframes)
                .unwrap_or(0);
            if nframes > _USBPCAP_MAX_ISOFRAMES {
                #[cfg(feature = "diagnostic")]
                printf(format_args!(
                    "usb_tap: too many frames: {} > {}\n",
                    nframes, _USBPCAP_MAX_ISOFRAMES
                ));
                // Without DIAGNOSTIC the C would overrun its header; clamp as DIAGNOSTIC does.
                nframes = _USBPCAP_MAX_ISOFRAMES;
            }
            // Isochronous transfer headers include space for one frame
            let flen = nframes.saturating_sub(1) * size_of::<UsbpcapIsoPkt>();
            h.put(
                TAP_HLEN,
                &htole16((size_of::<UsbpcapIsoHdr>() + flen) as u16).to_ne_bytes(),
            );
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_ISOCHRONOUS]);
            h.put(TAP_STARTFRAME, &0u32.to_ne_bytes()); // not yet used
            h.put(TAP_NFRAMES, &(nframes as u32).to_ne_bytes());
            h.put(TAP_ERRORS, &0u32.to_ne_bytes()); // we don't have per-frame error
            let frlengths = xfer.frlengths.get();
            for i in 0..nframes {
                let at = TAP_FRAMES + i * TAP_PKT;
                // We can't use length, because IN frame may have shorter length of packet
                // whan expected.
                h.put(at + TAP_PKT_OFFSET, &((i * psize) as u32).to_ne_bytes());
                let l = if frlengths.is_null() {
                    0
                } else {
                    // SAFETY: `usbd_setup_isoc_xfer`'s contract: `nframes` lengths at
                    // `frlengths` while the transfer is in flight.
                    u32::from(unsafe { *frlengths.add(i) })
                };
                h.put(at + TAP_PKT_LENGTH, &l.to_ne_bytes());
                // See above, we don't have per-frame error
                h.put(at + TAP_PKT_STATUS, &0u32.to_ne_bytes());
            }
        }
        UE_BULK => {
            h.put(
                TAP_HLEN,
                &htole16(size_of::<UsbpcapPktHdr>() as u16).to_ne_bytes(),
            );
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_BULK]);
        }
        UE_INTERRUPT => {
            h.put(
                TAP_HLEN,
                &htole16(size_of::<UsbpcapPktHdr>() as u16).to_ne_bytes(),
            );
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_INTERRUPT]);
        }
        _ => return,
    }

    h.put(TAP_ID, &0u64.to_ne_bytes()); // not yet used
    h.put(TAP_STATUS, &htole32(xfer.status.get() as u32).to_ne_bytes());
    h.put(TAP_FUNCTION, &0u16.to_ne_bytes()); // not yet used
    // htole32(dv_unit) stored into the 16-bit member: its low half on these little-endian
    // machines.
    h.put(TAP_BUS, &(sc.sc_dev.dv_unit.get() as u16).to_ne_bytes());
    h.put(
        TAP_DEVADDR,
        &htole16(u16::from(xfer.device().address.get())).to_ne_bytes(),
    );
    h.put(TAP_EPADDR, &[ed.bEndpointAddress]);
    h.put(TAP_INFO, &[0]);

    let hlen = usize::from(h.get_u16(TAP_HLEN)).min(TAP_SIZE);
    let request = xfer.request.get();
    let is_request = xfer.rqflags.get() & URQ_REQUEST != 0;

    // Outgoing control requests start with a STAGE dump.
    if is_request && dir == USBTAP_DIR_OUT {
        h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_SETUP]);
        h.put(
            TAP_DLEN,
            &(size_of::<UsbDeviceRequest>() as u32).to_ne_bytes(),
        );
        let _ = bpf_tap_hdr(
            bpf,
            Some(&h.0[..hlen]),
            Some(request.as_bytes()),
            BPF_DIRECTION_OUT,
        );
    }

    let len = xfer.length.get() as usize;
    let bpfdir;
    let mut data: Option<&[u8]> = None;
    if dir == USBTAP_DIR_OUT {
        bpfdir = BPF_DIRECTION_OUT;
        if !usbd_xfer_isread(xfer) {
            if len != 0 {
                // SAFETY: the DMA buffer holds the `length` bytes `usbd_transfer` just
                // copied in (or the driver wrote); it lives until the transfer completes.
                data = Some(unsafe {
                    core::slice::from_raw_parts(kernaddr(&xfer.dmabuf, 0).cast_const(), len)
                });
            }
            h.put(TAP_DLEN, &(len as u32).to_ne_bytes());
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_DATA]);
            }
        } else {
            h.put(TAP_DLEN, &0u32.to_ne_bytes());
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
            }
        }
    } else {
        // USBTAP_DIR_IN
        bpfdir = BPF_DIRECTION_IN;
        h.put(TAP_INFO, &[USBPCAP_INFO_DIRECTION_IN]);
        if usbd_xfer_isread(xfer) {
            h.put(TAP_DLEN, &xfer.actlen.get().to_ne_bytes());
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_DATA]);
            }
        } else {
            h.put(TAP_DLEN, &0u32.to_ne_bytes());
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
            }
        }
    }

    // ISOCHRONOUS IN from device may have gaps, use full buffer
    if bpfdir == BPF_DIRECTION_IN
        && h.get_u32(TAP_DLEN) > 0
        && h.0[TAP_XFERTYPE] == USBPCAP_TRANSFER_ISOCHRONOUS
    {
        h.put(TAP_DLEN, &(len as u32).to_ne_bytes());
    }

    if bpfdir == BPF_DIRECTION_IN && usbd_xfer_isread(xfer) {
        let dlen = (h.get_u32(TAP_DLEN) as usize).min(len);
        if dlen != 0 {
            // SAFETY: the DMA buffer holds the `length` >= `dlen` bytes the device wrote.
            // `usb_transfer_complete` may already have given the piece back (as in C), but
            // DMA blocks are never unmapped, so the bytes are still mapped memory.
            data = Some(unsafe {
                core::slice::from_raw_parts(kernaddr(&xfer.dmabuf, 0).cast_const(), dlen)
            });
        }
    }

    // Dump bulk/intr/iso data, ctrl DATA or STATUS stage.
    let _ = bpf_tap_hdr(bpf, Some(&h.0[..hlen]), data, bpfdir);

    // Incoming control requests with DATA need a STATUS stage.
    if is_request && dir == USBTAP_DIR_IN && h.0[TAP_STAGE] == USBPCAP_CONTROL_STAGE_DATA {
        h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
        h.put(TAP_DLEN, &0u32.to_ne_bytes());
        let _ = bpf_tap_hdr(bpf, Some(&h.0[..hlen]), None, BPF_DIRECTION_IN);
    }
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_views_are_bounds_checked() {
        let bytes = [9u8, UDESC_CONFIG, 0x20, 0x00, 1, 1, 0, 0x80, 50, 0xff];
        let cd = usb_wire_at::<UsbConfigDescriptor>(&bytes, 0).unwrap();
        assert_eq!(ugetw(cd.wTotalLength), 32);
        assert_eq!(cd.bMaxPower, 50);
        assert!(usb_wire_at::<UsbConfigDescriptor>(&bytes, 2).is_none());
        assert!(usb_wire_at::<UsbDescriptor>(&bytes, usize::MAX).is_none());
        let d = UsbDeviceDescriptor::read_from(&bytes[..3]);
        assert_eq!(d.bLength, 9);
        assert_eq!(d.idVendor, [0, 0]);
        let mut hd = UsbHubDescriptor::zeroed();
        hd.DeviceRemovable[1] = 0x04;
        assert_eq!(uhd_not_remov(&hd, 10), 1);
        assert_eq!(uhd_not_remov(&hd, 9), 0);
    }
}
/* </TESTS> */

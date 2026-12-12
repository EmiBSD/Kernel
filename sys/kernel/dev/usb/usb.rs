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
//! The USB controller pseudo-device (`usb.c`): usb(4), the bus a host controller offers
//! (its attach, the root hub, the explore, the activation and the detach), the two task
//! threads (`usbtask`, `usbatsk`) and their queues, the soft interrupt's scheduling,
//! `/dev/usb*`'s open and close, and `usb_tap`, the transfers' capture for bpf(4).
//!
//! Upstream: sys/dev/usb/usb.h @ 3ce1f3f79392, sys/dev/usb/usb.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb.rs@e8249449d905
//!
//! ## Deviations
//! - `usb_tap` copies the data it captures out of the transfer's DMA memory into a buffer of
//!   the heap (the C hands bpf the memory's kernel address); with no memory for that copy the
//!   record is not captured (bpf's listeners miss it, nothing else changes).
//! - The C clamps an isochronous transfer's frames to `_USBPCAP_MAX_ISOFRAMES` only under
//!   `DIAGNOSTIC` (and overruns its header without it); here always, as LZ.
//! - `USB_DEBUG` (`usb_noexplore`, `usbdebug`, the `DPRINTF`s) is not configured, as in
//!   GENERIC.
//! - A bus revision outside `usbrev_str` (the controllers set one of its values) prints as
//!   its first entry, where the C reads past the table.
//! - Row 122 of `docs/OPENBSD_BUGS.md`: `usb_attach` returns from a failed
//!   `softintr_establish` with the polling count it took while cold; here it is given back.
//! - Row 123: `usb_detach` hands `bpfsdetach` the bus's `bpfif` even when `usb_attach` stopped
//!   before `bpfsattach` (a revision it does not support), a NULL the C dereferences; here no
//!   tap is no detach.
//! - Row 124: `usb_detach` gives `usb_nbuses` back only when a root hub is attached, so a bus
//!   whose root hub failed (or was quiesced) keeps the task threads running after the last
//!   bus is gone; here every attach's count is given back once.
//!
//! ## Redesign
//! - The header union is written into its bytes member by member at the structures' offsets
//!   (as LZ), in machine order where the C stores without `htole*`, little-endian where it
//!   converts; the bus's unit is the usb(4)'s own (`UsbdBus::usbctl_unit`), where the C reads
//!   it through `bus->usbctl`'s softc.
//! - The records are built by `tap_records`, which hands each to a sink: `usb_tap` passes
//!   them to bpf(4) when the bus has listeners, the tests collect them (the header's bytes
//!   reach userland through bpf).
//! - usb(4) is a native driver (`Driver` for `UsbDriver`, the bus `Usbus` whose argument is
//!   the controller's counted `BusRef`); its softc owns the dummy port (counted, as the hubs'
//!   ports) and the explore task, whose argument is the softc's own handle: a cycle that
//!   `usb_detach` breaks (the task cleared, `bus.usbctl` emptied).
//! - The three queues are `hal` `PinList`s of pinned tasks under one `Mutexed` at
//!   `IPL_SOFTUSB` (the C's `splusb()`), which also holds `usb_run_tasks`,
//!   `usb_run_abort_tasks`, `usb_nbuses` and `explore_pending`. A thread copies the task's
//!   function and a handle of its argument under the lock and never touches the task after
//!   it lets the lock go (its owner may free it once `usb_wait_task` returns): the C's
//!   `USB_TASK_STATE_RUN` is the task's address in `TaskRun::running`, so the thread clears
//!   it without the task and wakes the task's channel by its address. `task->dev` is taken
//!   off the task with it (the C leaves it there, where nothing reads it again), which also
//!   breaks the cycle a root hub's explore task would make.
//! - The bus's bpf tap word is made once per bus and left for ever (`bpfsattach` keeps the
//!   driver's word as a `&'static`, and the bus is a counted block): `UsbdBus::bpf` names it.
//! - The soft interrupt's argument is the bus's counted handle (`establish_shared`); the
//!   detach releases it through the scheduler's barrier that `sched_init` publishes, a
//!   detach having no glue (docs/SCAFFOLDING.md).
//! - The task threads are `kernel::proc::thread` starts (`Start::UsbCreate`, deferred,
//!   `Start::UsbTask`, `Start::UsbAbortTask`).

use alloc::vec::Vec;
use core::mem::offset_of;
use core::pin::Pin;
use core::ptr;

use hal::cpu::softintr::{SoftHandle, establish_shared};
use hal::ds::pin::project;
use hal::ds::pinlist::PinList;
use hal::mem::malloc::{M_NOWAIT, MArc, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::RawRwlock;
use hal::sync::sleep::{PWAIT, cold, wakeup};
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::usb::usb::{
    UE_BULK, UE_CONTROL, UE_INTERRUPT, UE_ISOCHRONOUS, USB_EXTRA_POWER_UP_TIME, USB_MAX_POWER,
    USB_SPEED_FULL, USB_SPEED_HIGH, USB_SPEED_SUPER, UsbDeviceRequest, ue_get_xfertype,
};
use sysdefs::net::bpf::{BPF_DIRECTION_IN, BPF_DIRECTION_OUT, DLT_USBPCAP};

use crate::assert::kpanic;
use crate::base::prf::{Str, printf};
use crate::dev::autoconf::{config_activate_children, config_pending_decr, config_pending_incr};
use crate::dev::device::{
    Aux, Bus, DV_DULL, DVACT_QUIESCE, DVACT_RESUME, DVACT_WAKEUP, DevRef, Devclass, Driver, Ident,
    Match, Typed, UNCONF, UnitTable,
};
use crate::dev::usb::usb_subr::{usb_delay_ms, usbd_detach, usbd_new_device};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, USB_TASK_STATE_ONQ, USB_TASK_TYPE_ABORT, USB_TASK_TYPE_EXPLORE,
    USB_TASK_TYPE_GENERIC, USBD_NORMAL_COMPLETION, UsbTask, UsbTaskFn, UsbTaskList, usb_init_task,
    usbd_is_dying,
};
use crate::dev::usb::usbdivar::{
    BusRef, DeviceRef, M_USB, PortRef, URQ_REQUEST, USB_BUS_CONFIG_PENDING, USB_BUS_DISCONNECTING,
    USBREV_1_0, USBREV_1_1, USBREV_2_0, USBREV_3_0, USBREV_STR, USBTAP_DIR_OUT, UsbdBus, UsbdPort,
    UsbdXfer, usbd_xfer_isread,
};
use crate::dev::usb::usbpcap::{
    _USBPCAP_MAX_ISOFRAMES, USBPCAP_CONTROL_STAGE_DATA, USBPCAP_CONTROL_STAGE_SETUP,
    USBPCAP_CONTROL_STAGE_STATUS, USBPCAP_INFO_DIRECTION_IN, USBPCAP_TRANSFER_BULK,
    USBPCAP_TRANSFER_CONTROL, USBPCAP_TRANSFER_INTERRUPT, USBPCAP_TRANSFER_ISOCHRONOUS,
    UsbpcapCtlHdr, UsbpcapIsoHdr, UsbpcapIsoHdrFull, UsbpcapIsoPkt, UsbpcapPktHdr,
};
use crate::net::bpf::{BpfIfRef, BpfTap, bpf_tap_hdr, bpfsattach, bpfsdetach};
use crate::net::if_var::AtomicCell;
use crate::proc::thread::{self, Start};
use crate::sched::SCHED_BARRIER;
use crate::time::clock::Timeval;
use crate::time::tc::getmicrouptime;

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
/// A frame's record.
const TAP_PKT: usize = size_of::<UsbpcapIsoPkt>();
/// A frame's `offset`.
const TAP_PKT_OFFSET: usize = offset_of!(UsbpcapIsoPkt, uip_offset);
/// A frame's `length`.
const TAP_PKT_LENGTH: usize = offset_of!(UsbpcapIsoPkt, uip_length);
/// A frame's `status`.
const TAP_PKT_STATUS: usize = offset_of!(UsbpcapIsoPkt, uip_status);
/// The header union's size.
const TAP_SIZE: usize = size_of::<UsbpcapIsoHdrFull>();

/// The bytes of `usb_tap`'s header union.
struct TapHdr([u8; TAP_SIZE]);

impl TapHdr {
    /// `bytes` stored at `off`.
    fn put(&mut self, off: usize, bytes: &[u8]) {
        self.0[off..off + bytes.len()].copy_from_slice(bytes);
    }

    /// The `u16` at `off`, little-endian (`uph_hlen` as stored).
    fn hlen(&self) -> usize {
        usize::from(u16::from_le_bytes([self.0[TAP_HLEN], self.0[TAP_HLEN + 1]]))
    }
}

/// config(8)'s `usbus` interface attribute (`usb* at usbus?`): the bus a host controller
/// offers usb(4), its own `struct usbd_bus` (the C's `aux`).
pub struct Usbus;

impl Bus for Usbus {
    type Args = BusRef;
    const MISS: &'static str = "usbd_bus expected";
}

/// `struct usb_softc`: usb(4), the controller's bus seen from the device tree.
pub struct UsbSoftc {
    /// `sc_bus`: the controller's bus, set first thing by `usb_attach`.
    bus: OnceStatic<BusRef>,
    /// `sc_port`: the dummy port the root hub hangs from.
    port: PortRef,
    /// `sc_speed`: the root hub's speed (`USB_SPEED_*`).
    speed: AtomicCell<u8>,
    /// `sc_explore_task`: the bus's exploration, on `usb_explore_tasks`; its argument is the
    /// softc's own handle, a cycle `usb_detach` breaks.
    explore_task: UsbTask,
    /// `sc_ptime`: when the attach finished (`getmicrouptime`), seconds and microseconds:
    /// the first explore waits for the ports' power from then.
    ptime: [AtomicCell<i64>; 2],
    /// `sc_bus->bpfif`: the bus's `DLT_USBPCAP` tap (`bpfsattach`), detached by `usb_detach`.
    bpfif: ReadMostly<Option<BpfIfRef>>,
    /// Whether `usb_attach` counted the bus in `usb_nbuses` (every attach does; the C
    /// gives the count back only when a root hub is attached, OPENBSD_BUGS row 124).
    counted: AtomicCell<u8>,
}

/// usb(4)'s `cfattach` and `cfdriver` (`usb_ca`, `usb_cd`).
pub struct UsbDriver;

/// `usb.c`'s task state, under `splusb()` in the C: the flags that keep the two threads
/// running, the bus count that starts and stops them, `explore_pending`, and the task each
/// thread runs now (by address, 0 for none): the C's `USB_TASK_STATE_RUN`, which the thread
/// cannot clear on the task itself once it let the lock go (the task's owner may free it as
/// soon as `usb_wait_task` returns).
struct TaskRun {
    /// `usb_run_tasks`.
    run_tasks: bool,
    /// `usb_run_abort_tasks`.
    run_abort_tasks: bool,
    /// `usb_nbuses`.
    nbuses: i32,
    /// `explore_pending`: high speed buses whose first explore has not run.
    explore_pending: i32,
    /// The task `usbtask` (0) and `usbatsk` (1) run, by address.
    running: [usize; 2],
}

/// A task taken off its queue by a task thread: its address (its `USB_TASK_STATE_RUN`), its
/// device (`task->dev`) and its work, to run with no lock held.
struct Taken {
    /// The task's address.
    addr: usize,
    /// `task->dev`.
    dev: Option<DeviceRef>,
    /// `task->fun` and `task->arg`.
    fun: UsbTaskFn,
    /// `task->arg`, counted for the run.
    arg: Option<AnyArc>,
}

/// `usbpalock`: serialises the probe and attach of USB devices (`usbd_probe_and_attach`)
/// with the drivers that look their siblings up while attaching.
pub static USBPALOCK: RawRwlock = RawRwlock::new("usbpalock");

/// `usb_cd.cd_devs`: usb(4)'s units.
static USB_UNITS: UnitTable = UnitTable::new();

/// The driver the `usb* at usbus?` row names.
pub static USB: Typed<UsbDriver> = Typed::NEW;

/// `usb.c`'s task state (`usb_run_tasks`, `usb_nbuses`, ...), the lock of the three queues.
static USB_TASKQ: Mutexed<TaskRun> = Mutexed::new(
    IPL_SOFTUSB,
    TaskRun {
        run_tasks: false,
        run_abort_tasks: false,
        nbuses: 0,
        explore_pending: 0,
        running: [0; 2],
    },
);

/// `usb_abort_tasks`, under [`USB_TASKQ`].
static USB_ABORT_TASKS: PinList<UsbTaskList> = PinList::new();
/// `usb_explore_tasks`, under [`USB_TASKQ`].
static USB_EXPLORE_TASKS: PinList<UsbTaskList> = PinList::new();
/// `usb_generic_tasks`, under [`USB_TASKQ`].
static USB_GENERIC_TASKS: PinList<UsbTaskList> = PinList::new();

/// The softc of `dev`, a usb(4) node (`(struct usb_softc *)self`), counted.
fn usb_softc(dev: &DevRef) -> Option<MArc<UsbSoftc>> {
    dev.softc().clone().downcast_arc::<UsbSoftc>()
}

/// `usb_explore_tasks`, `usb_generic_tasks` or `usb_abort_tasks`, by the task's type; `None`
/// for a type the C's `switch` names no queue for (the task is marked queued all the same).
fn usb_task_queue(ty: u8) -> Option<&'static PinList<UsbTaskList>> {
    match ty {
        USB_TASK_TYPE_ABORT => Some(&USB_ABORT_TASKS),
        USB_TASK_TYPE_EXPLORE => Some(&USB_EXPLORE_TASKS),
        USB_TASK_TYPE_GENERIC => Some(&USB_GENERIC_TASKS),
        _ => None,
    }
}

impl Driver for UsbDriver {
    const NAME: &'static [u8] = b"usb";
    const CLASS: Devclass = DV_DULL;
    type Bus = Usbus;
    type Softc = UsbSoftc;
    fn units() -> &'static UnitTable {
        &USB_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UsbSoftc {
        let Some(port) = UsbdPort::alloc(0) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        UsbSoftc {
            bus: OnceStatic::new(),
            port,
            speed: AtomicCell::new(),
            explore_task: UsbTask::new(),
            ptime: [AtomicCell::new(), AtomicCell::new()],
            bpfif: ReadMostly::new(None),
            counted: AtomicCell::new(),
        }
    }
    /// `usb_match`: every bus a controller offers.
    fn probe(_parent: Option<&DevRef>, _m: &Match, _bus: &BusRef) -> i32 {
        1
    }
    fn attach(parent: Option<&DevRef>, dev: &DevRef, sc: &UsbSoftc, bus: &BusRef) {
        usb_attach(parent, dev, sc, bus);
    }
    fn detach(dev: &DevRef, sc: &UsbSoftc, flags: i32) -> Result<(), Errno> {
        usb_detach(dev, sc, flags)
    }
    fn activate(dev: &DevRef, sc: &UsbSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(usb_activate(dev, sc, act))
    }
}

/// `usb_attach`: the bus's usb(4): the task threads with the first bus, the bus's speed, its
/// bpf tap and soft interrupt, the root hub, and the first explore asked for.
pub fn usb_attach(parent: Option<&DevRef>, dev: &DevRef, sc: &UsbSoftc, bus: &BusRef) {
    let first = {
        let mut g = USB_TASKQ.lock();
        let first = g.nbuses == 0;
        if first {
            g.run_tasks = true;
            g.run_abort_tasks = true;
        }
        g.nbuses += 1;
        first
    };
    sc.counted.set(1);
    if first {
        thread::create_deferred(Start::UsbCreate);
    }

    let _ = sc.bus.set(bus.clone());
    drop(bus.usbctl.replace(Some(dev.clone())));
    bus.usbctl_unit.set(dev.unit());
    if let Some(p) = parent {
        bus.bdev_name.set(*p.xname_bytes());
    }
    sc.port.power.set(USB_MAX_POWER);

    let usbrev = bus.usbrev;
    // The controllers' revisions are the table's; another prints as the first entry.
    let rev = usize::try_from(usbrev)
        .ok()
        .and_then(|r| USBREV_STR.get(r))
        .unwrap_or(&USBREV_STR[0]);
    printf(format_args!(": USB revision {rev}"));
    let speed = match usbrev {
        USBREV_1_0 | USBREV_1_1 => USB_SPEED_FULL,
        USBREV_2_0 => USB_SPEED_HIGH,
        USBREV_3_0 => USB_SPEED_SUPER,
        _ => {
            printf(format_args!(", not supported\n"));
            bus.dying.set(1);
            return;
        }
    };
    sc.speed.set(speed);
    printf(format_args!("\n"));

    // NBPFILTER > 0. The tap's word lives for ever (bpfsattach keeps a `&'static`), one per
    // bus: the bus is a counted block, the word is not part of it.
    let tap = usb_bus_tap(bus);
    drop(sc.bpfif.replace(Some(bpfsattach(
        tap,
        dev.xname().as_bytes(),
        DLT_USBPCAP,
        size_of::<UsbpcapPktHdr>() as u32,
    ))));

    // Make sure not to use tsleep() if we are cold booting.
    let polled = cold();
    if polled {
        bus.use_polling.set(bus.use_polling.get() + 1);
    }

    // Don't let hub interrupts cause explore until ready.
    bus.st.lock().flags |= USB_BUS_CONFIG_PENDING;

    // explore task
    usb_init_task(
        &sc.explore_task,
        usb_explore,
        Some(dev.softc().clone()),
        USB_TASK_TYPE_EXPLORE,
    );

    let Some(soft) = establish_shared(IPL_SOFTUSB, usb_soft_intr, MArc::erase(bus.clone())) else {
        printf(format_args!("{}: can't register softintr\n", dev.xname()));
        bus.dying.set(1);
        // OPENBSD_BUGS row 122: the C returns with the polling count it took.
        if polled {
            bus.use_polling.set(bus.use_polling.get() - 1);
        }
        return;
    };
    let _ = bus.soft.replace(Some(soft));

    if usb_attach_roothub(dev, sc, bus).is_ok() {
        // Turning this code off will delay attachment of USB devices until the USB task
        // thread is running, which means that the keyboard will not work until after cold
        // boot.
        let root = bus.st.lock().root_hub.clone();
        if let Some(root) = root
            && cold()
            && dev.row().flags() & 1 != 0
            && let Some(hub) = root.hub.read().clone()
        {
            (hub.explore)(&root);
        }
    }

    if polled {
        bus.use_polling.set(bus.use_polling.get() - 1);
    }

    if bus.dying.get() == 0 {
        let now = getmicrouptime();
        sc.ptime[0].set(now.tv_sec);
        sc.ptime[1].set(now.tv_usec);
        if bus.usbrev == USBREV_2_0 {
            USB_TASKQ.lock().explore_pending += 1;
        }
        config_pending_incr();
        let root = bus.st.lock().root_hub.clone();
        if let Some(root) = root {
            usb_needs_explore(&root, true);
        }
    }
}

/// The bus's tap word for bpf(4): made and left for ever by the bus's first usb(4) attach
/// (`bpfsattach` names its driver's word as a `&'static`), the same word after that.
fn usb_bus_tap(bus: &UsbdBus) -> &'static BpfTap {
    if let Some(&w) = bus.bpf.get() {
        return w;
    }
    let Some(w) = MBox::new(M_USB, M_NOWAIT, BpfTap::new()) else {
        kpanic(format_args!("bpfsattach"));
    };
    let w: &'static BpfTap = MBox::leak(w);
    // A second attach of the bus finds the word set; none races the first (autoconf runs
    // one attach at a time under the kernel lock).
    let _ = bus.bpf.set(w);
    w
}

/// The soft interrupt's function (`bus->methods->soft_intr`, its argument the bus).
fn usb_soft_intr(arg: &AnyArc) {
    if let Some(bus) = arg.downcast_ref::<UsbdBus>() {
        bus.ops().soft_intr();
    }
}

/// `usb_attach_roothub`: the root hub enumerated on the dummy port and made the bus's;
/// `Err` (the bus dying, its line printed) when it is no hub or cannot be had.
fn usb_attach_roothub(dev: &DevRef, sc: &UsbSoftc, bus: &BusRef) -> Result<(), ()> {
    let speed = i32::from(sc.speed.get());
    if usbd_new_device(dev, bus, 0, speed, 0, &sc.port) != USBD_NORMAL_COMPLETION {
        printf(format_args!("{}: root hub problem\n", dev.xname()));
        bus.dying.set(1);
        return Err(());
    }

    let root = sc.port.device.read().clone();
    let Some(root) = root.filter(|d| d.hub.read().is_some()) else {
        printf(format_args!("{}: root device is not a hub\n", dev.xname()));
        bus.dying.set(1);
        return Err(());
    };
    let old = bus.st.lock().root_hub.replace(root);
    drop(old);

    Ok(())
}

/// `usb_detach_roothub`: the root hub marked disconnecting and detached by an explore of its
/// own (which avoids racing the task thread), waited for, then forgotten by the bus.
fn usb_detach_roothub(sc: &UsbSoftc, bus: &UsbdBus) {
    // To avoid races with the usb task thread, mark the root hub as disconnecting and
    // schedule an exploration task to detach it.
    bus.st.lock().flags |= USB_BUS_DISCONNECTING;
    // Reset the dying flag in case it has been set by the interrupt handler when unplugging
    // an HC card otherwise the task won't be scheduled. This is safe since a dead HC should
    // not trigger new interrupt.
    bus.dying.set(0);
    let root = bus.st.lock().root_hub.clone();
    if let Some(root) = &root {
        usb_needs_explore(root, false);
    }

    usb_wait_task(&sc.explore_task);

    let old = bus.st.lock().root_hub.take();
    drop(old);
    drop(root);
}

/// `usb_create_task_threads` (deferred by the first `usb_attach`): `usbatsk` and `usbtask`.
pub(crate) fn usb_create_task_threads() {
    if thread::create(b"usbatsk", Start::UsbAbortTask).is_err() {
        kpanic(format_args!("unable to create usb abort task thread"));
    }

    if thread::create(b"usbtask", Start::UsbTask).is_err() {
        kpanic(format_args!("unable to create usb task thread"));
    }
}

/// `usb_add_task`: `task` queued for its thread, from any context, to run in process context
/// as soon as possible; a task already queued stays where it is. A dying device queues
/// nothing but abort tasks: the thread detaching it may be waiting for its transfers, which
/// only the abort tasks give back.
pub fn usb_add_task(dev: &DeviceRef, task: Pin<&UsbTask>) {
    // If the thread detaching ``dev'' is sleeping, waiting for all submitted transfers to
    // finish, we must be able to enqueue abort tasks. Otherwise timeouts can't give back
    // submitted transfers to the stack.
    let ty = task.ty.get();
    if usbd_is_dying(dev) && ty != USB_TASK_TYPE_ABORT {
        return;
    }

    let mut old = None;
    let mut g = USB_TASKQ.lock();
    if task.state.get() & USB_TASK_STATE_ONQ == 0 {
        if let Some(q) = usb_task_queue(ty) {
            q.insert_tail(&mut g, task);
        }
        task.state.set(task.state.get() | USB_TASK_STATE_ONQ);
        old = task.dev.replace(Some(dev.clone()));
    }
    if ty == USB_TASK_TYPE_ABORT {
        wakeup(ptr::from_ref(&g.run_abort_tasks));
    } else {
        wakeup(ptr::from_ref(&g.run_tasks));
    }
    drop(g);
    drop(old);
}

/// `usb_rem_task`: `task` taken off its queue if it is on one (a run in progress goes on);
/// whoever waits for it is woken when it is then idle.
pub fn usb_rem_task(task: &UsbTask) {
    if task.state.get() & USB_TASK_STATE_ONQ == 0 {
        return;
    }

    let mut g = USB_TASKQ.lock();
    // Taken off by its thread since the test above: nothing left to remove.
    if task.state.get() & USB_TASK_STATE_ONQ == 0 {
        return;
    }
    if let Some(q) = usb_task_queue(task.ty.get()) {
        q.remove(&mut g, task);
    }
    task.state.set(task.state.get() & !USB_TASK_STATE_ONQ);
    let addr = ptr::from_ref(task).addr();
    if !g.running.contains(&addr) {
        wakeup(ptr::from_ref(task));
    }
    let old = task.dev.replace(None);
    drop(g);
    drop(old);
}

/// `usb_wait_task`: returns once `task` is neither queued nor running.
pub fn usb_wait_task(task: &UsbTask) {
    let addr = ptr::from_ref(task).addr();
    let mut g = USB_TASKQ.lock();
    while task.state.get() & USB_TASK_STATE_ONQ != 0 || g.running.contains(&addr) {
        let _ = g.sleep(ptr::from_ref(task), PWAIT, "endtask");
    }
}

/// `usb_rem_wait_task`: [`usb_rem_task`], then [`usb_wait_task`].
pub fn usb_rem_wait_task(task: &UsbTask) {
    usb_rem_task(task);
    usb_wait_task(task);
}

/// The next task of a thread's queues taken off (`TAILQ_FIRST`, `TAILQ_REMOVE`) and marked
/// running by `slot` (0 the task thread, which serves the explore queue first, then the
/// generic one; 1 the abort thread); `None` when they are empty. "Set the state run bit
/// before clearing the onq bit": the address is in `running` before `ONQ` goes, so
/// `usb_wait_task` never sees the task idle between the two.
fn usb_take_task(g: &mut MutexedGuard<'_, TaskRun>, slot: usize) -> Option<Taken> {
    let queues: [&'static PinList<UsbTaskList>; 2] = if slot == 0 {
        [&USB_EXPLORE_TASKS, &USB_GENERIC_TASKS]
    } else {
        [&USB_ABORT_TASKS, &USB_ABORT_TASKS]
    };
    let q = *queues.iter().find(|q| !q.is_empty(&*g))?;
    let taken = {
        let task = q.first(&*g)?;
        let Some((fun, arg)) = task.work() else {
            kpanic(format_args!("usb_task_thread: a task without a function"));
        };
        task.state.set(task.state.get() & !USB_TASK_STATE_ONQ);
        Taken {
            addr: ptr::from_ref(task).addr(),
            dev: task.dev.replace(None),
            fun,
            arg,
        }
    };
    g.running[slot] = taken.addr;
    q.remove_first(g);
    Some(taken)
}

/// The end of a task's run by the thread of `slot`: no longer running, and whoever waits for
/// it woken (the C wakes them when the task is idle; a waiter whose task was queued again
/// meanwhile sleeps again).
fn usb_task_done(slot: usize, addr: usize) {
    let mut g = USB_TASKQ.lock();
    g.running[slot] = 0;
    wakeup(ptr::without_provenance::<UsbTask>(addr));
    drop(g);
}

/// What a task thread does with the next task: taken under the lock (sleeping while the
/// queues are empty), then run ([`usb_task_run`]). `false` once the thread is to stop.
fn usb_task_step(slot: usize) -> bool {
    let mut g = USB_TASKQ.lock();
    let taken = loop {
        let run = if slot == 0 {
            g.run_tasks
        } else {
            g.run_abort_tasks
        };
        if !run {
            return false;
        }
        if let Some(t) = usb_take_task(&mut g, slot) {
            break t;
        }
        let (chan, wmesg) = if slot == 0 {
            (ptr::from_ref(&g.run_tasks), "usbtsk")
        } else {
            (ptr::from_ref(&g.run_abort_tasks), "usbatsk")
        };
        let _ = g.sleep(chan, PWAIT, wmesg);
    };
    drop(g);

    usb_task_run(slot, taken);
    true
}

/// A task taken by the thread of `slot` run with no lock held, unless its device is dying
/// (the task thread only: an abort runs whatever its device's state), then marked done.
fn usb_task_run(slot: usize, taken: Taken) {
    // Don't actually execute the task if dying.
    let dying = slot == 0 && taken.dev.as_ref().is_some_and(|d| usbd_is_dying(d));
    if !dying {
        (taken.fun)(taken.arg.as_ref());
    }
    let Taken { addr, dev, arg, .. } = taken;
    drop(arg);
    drop(dev);
    usb_task_done(slot, addr);
}

/// `usb_task_thread`: `usbtask`, which runs the explore and generic tasks until the last bus
/// goes.
pub(crate) fn usb_task_thread() -> ! {
    while usb_task_step(0) {}
    thread::exit(0)
}

/// `usb_abort_task_thread`: `usbatsk`, ONLY for the host controller drivers to be able to
/// abort transfers: synchronous transfers sleep the task thread, so the aborts need to
/// happen in a different thread.
pub(crate) fn usb_abort_task_thread() -> ! {
    while usb_task_step(1) {}
    thread::exit(0)
}

/// `usbctlprint`: only "usb"es can attach to host controllers.
pub fn usbctlprint(_aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("usb at {}", Str(pnp)));
    }

    UNCONF
}

/// The usb(4) of unit `unit` (`usb_cd.cd_devs[unit]`) with its softc.
fn usb_unit(unit: u32) -> Option<MArc<UsbSoftc>> {
    let unit = i32::try_from(unit).ok()?;
    usb_softc(&USB_UNITS.get(unit)?)
}

/// `usbopen`: `/dev/usb*` of a bus that is there (`ENXIO`) and alive (`EIO`).
pub fn usbopen(dev: Dev, _flag: i32, _mode: i32) -> Result<(), Errno> {
    let sc = usb_unit(minor(dev)).ok_or(Errno::ENXIO)?;
    let bus = sc.bus.get().ok_or(Errno::ENXIO)?;

    if bus.dying.get() != 0 {
        return Err(Errno::EIO);
    }

    Ok(())
}

/// `usbclose`.
pub fn usbclose(_dev: Dev, _flag: i32, _mode: i32) -> Result<(), Errno> {
    Ok(())
}

/// `usb_explore`: the bus's exploration (the explore task's function, its argument the
/// softc): before the first one, the ports' power waited for (and a full speed bus's put
/// after the high speed buses' first explores); then the root hub's explore, or its detach
/// when the bus is disconnecting.
fn usb_explore(arg: Option<&AnyArc>) {
    let Some(sc) = arg.and_then(|a| a.clone().downcast_arc::<UsbSoftc>()) else {
        return;
    };
    let Some(bus) = sc.bus.get() else {
        return;
    };

    if bus.dying.get() != 0 {
        return;
    }

    let root = bus.st.lock().root_hub.clone();
    if bus.st.lock().flags & USB_BUS_CONFIG_PENDING != 0 {
        // If this is a low/full speed hub and there is a high speed hub that hasn't explored
        // yet, reschedule this task, allowing the high speed explore task to run.
        if bus.usbrev < USBREV_2_0 && USB_TASKQ.lock().explore_pending > 0 {
            if let Some(root) = &root {
                usb_add_task(root, project(sc.as_pin(), |s| &s.explore_task));
            }
            return;
        }

        // Wait for power to stabilize.
        let now = getmicrouptime();
        let waited = now.sub(Timeval::new(sc.ptime[0].get(), sc.ptime[1].get()));
        let waited_ms = waited.tv_sec * 1000 + waited.tv_usec / 1000;

        let powerdelay = root
            .as_ref()
            .and_then(|r| r.hub.read().as_ref().map(|h| h.powerdelay.get()))
            .unwrap_or(0);
        let pwrdly = i64::from(powerdelay) + i64::from(USB_EXTRA_POWER_UP_TIME);
        if pwrdly > waited_ms {
            usb_delay_ms(bus, u32::try_from(pwrdly - waited_ms).unwrap_or(u32::MAX));
        }
    }

    if bus.st.lock().flags & USB_BUS_DISCONNECTING != 0 {
        // Prevent new tasks from being scheduled.
        bus.dying.set(1);

        // Make all devices disconnect.
        let rdev = sc.port.device.read().clone();
        let me = bus.usbctl.read().clone();
        if let (Some(d), Some(me)) = (rdev, me) {
            let _ = usbd_detach(&d, &me);
            drop(sc.port.device.replace(None));
        }

        bus.st.lock().flags &= !USB_BUS_DISCONNECTING;
    } else if let Some(root) = &root
        && let Some(hub) = root.hub.read().clone()
    {
        (hub.explore)(root);
    }

    let first = {
        let mut g = bus.st.lock();
        let first = g.flags & USB_BUS_CONFIG_PENDING != 0;
        g.flags &= !USB_BUS_CONFIG_PENDING;
        first
    };
    if first {
        {
            let mut t = USB_TASKQ.lock();
            if bus.usbrev == USBREV_2_0 && t.explore_pending > 0 {
                t.explore_pending -= 1;
            }
        }
        config_pending_decr();
    }
}

/// `usb_needs_explore`: the bus of `dev` explored by its task thread; before the bus's first
/// explore only that one (`first_explore`) is queued.
pub fn usb_needs_explore(dev: &DeviceRef, first_explore: bool) {
    let bus = dev.bus();

    if !first_explore && bus.st.lock().flags & USB_BUS_CONFIG_PENDING != 0 {
        return;
    }

    let ctl = bus.usbctl.read().clone();
    let Some(sc) = ctl.as_ref().and_then(usb_softc) else {
        return;
    };
    usb_add_task(dev, project(sc.as_pin(), |s| &s.explore_task));
}

/// `usb_needs_reattach`: the port `dev` hangs from marked for a reattach, and the bus
/// explored.
pub fn usb_needs_reattach(dev: &DeviceRef) {
    if let Some(port) = dev.powersrc.read().as_ref() {
        port.reattach.set(1);
    }
    usb_needs_explore(dev, false);
}

/// `usb_schedsoftintr`: the bus's soft interrupt scheduled, or its work run at once while
/// the bus is polled; nothing for a bus usb(4) is not attached to.
pub fn usb_schedsoftintr(bus: &UsbdBus) {
    // In case usb(4) is disabled
    let Some(soft) = *bus.soft.read() else {
        return;
    };

    if bus.use_polling.get() != 0 {
        bus.ops().soft_intr();
    } else {
        soft.schedule();
    }
}

/// `usb_activate`: the root hub detached at a quiesce and attached again at the wakeup; the
/// other actions go to the children.
fn usb_activate(dev: &DevRef, sc: &UsbSoftc, act: i32) -> Result<(), Errno> {
    let Some(bus) = sc.bus.get() else {
        return config_activate_children(dev, act);
    };
    match act {
        DVACT_QUIESCE => {
            if bus.st.lock().root_hub.is_some() {
                usb_detach_roothub(sc, bus);
            }
        }
        DVACT_RESUME => bus.dying.set(0),
        DVACT_WAKEUP => {
            bus.use_polling.set(bus.use_polling.get() + 1);
            if usb_attach_roothub(dev, sc, bus).is_ok() {
                let root = bus.st.lock().root_hub.clone();
                if let Some(root) = root {
                    usb_needs_explore(&root, false);
                }
            }
            bus.use_polling.set(bus.use_polling.get() - 1);
        }
        _ => return config_activate_children(dev, act),
    }
    Ok(())
}

/// `usb_detach`: the root hub detached, the task threads stopped with the last bus, the soft
/// interrupt and the bpf tap gone; the cycles through the softc broken.
fn usb_detach(_dev: &DevRef, sc: &UsbSoftc, _flags: i32) -> Result<(), Errno> {
    let Some(bus) = sc.bus.get() else {
        return Ok(());
    };

    if bus.st.lock().root_hub.is_some() {
        usb_detach_roothub(sc, bus);
    }
    // OPENBSD_BUGS row 124: the count every attach took, given back whether or not a root hub
    // was attached.
    if sc.counted.get() != 0 {
        sc.counted.set(0);
        let mut g = USB_TASKQ.lock();
        g.nbuses -= 1;
        if g.nbuses == 0 {
            g.run_tasks = false;
            g.run_abort_tasks = false;
            wakeup(ptr::from_ref(&g.run_abort_tasks));
            wakeup(ptr::from_ref(&g.run_tasks));
        }
    }

    if let Some(soft) = bus.soft.replace(None) {
        softintr_disestablish(soft);
    }

    // NBPFILTER > 0. OPENBSD_BUGS row 123: no tap when the attach stopped before it.
    if let Some(bp) = sc.bpfif.replace(None) {
        bpfsdetach(&bp);
    }

    // The explore task's argument is this softc, the bus's usbctl this node.
    usb_rem_wait_task(&sc.explore_task);
    sc.explore_task.clear();
    drop(bus.usbctl.replace(None));
    Ok(())
}

/// `softintr_disestablish(sih)`: the handler dying, waited for on the CPU that runs it (the
/// scheduler's barrier `sched_init` published, `kernel::sched::SCHED_BARRIER`, as a detach
/// has no glue), then released.
fn softintr_disestablish(soft: SoftHandle) {
    if let Some(cpu) = soft.disestablish() {
        match SCHED_BARRIER.get() {
            Some(barrier) => barrier(Some(cpu)),
            None => kpanic(format_args!("softintr_disestablish: no scheduler")),
        }
    }
    soft.release();
}

/// `usb_tap`: the transfer handed to the bus's bpf listeners as `DLT_USBPCAP` records: the
/// setup stage of an outgoing control request, the data (or status) stage, and the status
/// stage after an incoming control request's data.
pub fn usb_tap(bus: &UsbdBus, xfer: &UsbdXfer, dir: u8) {
    let Some(&bpf) = bus.bpf.get() else {
        return;
    };
    if !bpf.is_set() {
        return;
    }
    tap_records(bus, xfer, dir, |hdr, data, bpfdir| {
        let _ = bpf_tap_hdr(bpf, Some(hdr), data, bpfdir);
    });
}

/// `usb_tap`'s records, each handed to `emit` (header, data, bpf direction) in the order the C
/// taps them; `usb_tap` passes them to bpf(4) when it has listeners.
fn tap_records(
    bus: &UsbdBus,
    xfer: &UsbdXfer,
    dir: u8,
    mut emit: impl FnMut(&[u8], Option<&[u8]>, u32),
) {
    let Some(pipe) = xfer.pipe() else {
        return;
    };
    let ed = pipe.endpoint().edesc();
    let mut h = TapHdr([0; TAP_SIZE]);
    let length = xfer.length.get();

    match ue_get_xfertype(ed.bmAttributes) {
        UE_CONTROL => {
            // Control transfer headers include an extra byte
            h.put(TAP_HLEN, &(size_of::<UsbpcapCtlHdr>() as u16).to_le_bytes());
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_CONTROL]);
        }
        UE_ISOCHRONOUS => {
            let mut nframes = xfer.nframes.get() as usize;
            // All our drivers use a fixed size (psize) for ISOCHRONOUS packets. Calculate it
            // to determine the correct offset below.
            let psize = (length as usize).checked_div(nframes).unwrap_or(0);
            if nframes > _USBPCAP_MAX_ISOFRAMES {
                printf(format_args!(
                    "usb_tap: too many frames: {nframes} > {_USBPCAP_MAX_ISOFRAMES}\n"
                ));
                nframes = _USBPCAP_MAX_ISOFRAMES;
            }
            // Isochronous transfer headers include space for one frame
            let flen = nframes.saturating_sub(1) * size_of::<UsbpcapIsoPkt>();
            h.put(
                TAP_HLEN,
                &((size_of::<UsbpcapIsoHdr>() + flen) as u16).to_le_bytes(),
            );
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_ISOCHRONOUS]);
            h.put(TAP_STARTFRAME, &0u32.to_ne_bytes()); // not yet used
            h.put(TAP_NFRAMES, &(nframes as u32).to_ne_bytes());
            h.put(TAP_ERRORS, &0u32.to_ne_bytes()); // we don't have per-frame error
            let og = xfer.owned.lock();
            let frlengths = og.frlengths.as_deref().unwrap_or(&[]);
            for i in 0..nframes {
                let at = TAP_FRAMES + i * TAP_PKT;
                // We can't use length, because IN frame may have shorter length of packet
                // whan expected.
                h.put(at + TAP_PKT_OFFSET, &((i * psize) as u32).to_ne_bytes());
                let l = frlengths.get(i).map_or(0, |&l| u32::from(l));
                h.put(at + TAP_PKT_LENGTH, &l.to_ne_bytes());
                // See above, we don't have per-frame error
                h.put(at + TAP_PKT_STATUS, &0u32.to_ne_bytes());
            }
        }
        UE_BULK => {
            h.put(TAP_HLEN, &(size_of::<UsbpcapPktHdr>() as u16).to_le_bytes());
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_BULK]);
        }
        UE_INTERRUPT => {
            h.put(TAP_HLEN, &(size_of::<UsbpcapPktHdr>() as u16).to_le_bytes());
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_INTERRUPT]);
        }
        _ => return,
    }

    h.put(TAP_ID, &0u64.to_ne_bytes()); // not yet used
    h.put(TAP_STATUS, &(xfer.status.get() as u32).to_le_bytes());
    h.put(TAP_FUNCTION, &0u16.to_ne_bytes()); // not yet used
    // htole32(dv_unit) stored into the 16-bit member: its low half on these little-endian
    // machines.
    h.put(
        TAP_BUS,
        &((bus.usbctl_unit.get() as u32).to_le() as u16).to_ne_bytes(),
    );
    h.put(
        TAP_DEVADDR,
        &u16::from(xfer.device().address.get()).to_le_bytes(),
    );
    h.put(TAP_EPADDR, &[ed.bEndpointAddress]);
    h.put(TAP_INFO, &[0]);

    let hlen = h.hlen().min(TAP_SIZE);
    let is_request = xfer.rqflags.get() & URQ_REQUEST != 0;

    // Outgoing control requests start with a STAGE dump.
    if is_request && dir == USBTAP_DIR_OUT {
        h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_SETUP]);
        let rq = size_of::<UsbDeviceRequest>();
        h.put(TAP_DLEN, &(rq as u32).to_ne_bytes());
        let mut req = [0u8; size_of::<UsbDeviceRequest>()];
        let _ = hal::mem::pod::put(&mut req, 0, &xfer.request());
        emit(&h.0[..hlen], Some(&req), BPF_DIRECTION_OUT);
    }

    let bpfdir;
    let mut dlen: u32;
    let mut has_data = false;
    let read = usbd_xfer_isread(xfer);
    if dir == USBTAP_DIR_OUT {
        bpfdir = BPF_DIRECTION_OUT;
        if read {
            dlen = 0;
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
            }
        } else {
            has_data = true;
            dlen = length;
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_DATA]);
            }
        }
    } else {
        // USBTAP_DIR_IN
        bpfdir = BPF_DIRECTION_IN;
        h.put(TAP_INFO, &[USBPCAP_INFO_DIRECTION_IN]);
        if read {
            has_data = true;
            dlen = xfer.actlen.get();
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_DATA]);
            }
        } else {
            dlen = 0;
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
            }
        }
    }

    // ISOCHRONOUS IN from device may have gaps, use full buffer
    if bpfdir == BPF_DIRECTION_IN && dlen > 0 && h.0[TAP_XFERTYPE] == USBPCAP_TRANSFER_ISOCHRONOUS {
        dlen = length;
    }
    h.put(TAP_DLEN, &dlen.to_ne_bytes());

    // Dump bulk/intr/iso data, ctrl DATA or STATUS stage.
    let mut data: Vec<u8> = Vec::new();
    if has_data && dlen > 0 {
        let og = xfer.owned.lock();
        let Some(buf) = og.dmabuf.as_ref() else {
            return;
        };
        let n = (dlen as usize).min(buf.len());
        if data.try_reserve_exact(n).is_err() {
            return;
        }
        data.resize(n, 0);
        buf.copy_out(0, &mut data);
    }
    emit(&h.0[..hlen], has_data.then_some(&data[..]), bpfdir);

    // Incoming control requests with DATA need a STATUS stage.
    if is_request && dir != USBTAP_DIR_OUT && h.0[TAP_STAGE] == USBPCAP_CONTROL_STAGE_DATA {
        h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
        h.put(TAP_DLEN, &0u32.to_ne_bytes());
        emit(&h.0[..hlen], None, BPF_DIRECTION_IN);
    }
}

/// Host tests: the explore of usb(4) node `dev`'s bus waited for, queued or running
/// (the drivers' tests above a bus: uhub(4)).
#[cfg(test)]
pub(crate) fn usb_test_wait_explore(dev: &DevRef) {
    if let Some(sc) = usb_softc(dev) {
        usb_wait_task(&sc.explore_task);
    }
}

/// Host tests: no bus counted and no explore pending, as an earlier test that stopped half
/// way may have left them (the next bus's attach then starts the task threads).
#[cfg(test)]
pub(crate) fn usb_test_taskq_reset() {
    let mut g = USB_TASKQ.lock();
    g.nbuses = 0;
    g.explore_pending = 0;
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use hal::mem::malloc::{M_NOWAIT, MArray};
    use sysdefs::dev::usb::usb::{
        UDESC_DEVICE, UDESC_ENDPOINT, UE_DIR_IN, UR_GET_DESCRIPTOR, UT_READ_DEVICE,
        UsbEndpointDescriptor, usetw,
    };

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::autoconf::{config_detach, config_found};
    use crate::dev::device::{DETACH_FORCE, FSTATE_STAR};
    use crate::dev::usb::usb_subr::fake_dev;
    use crate::dev::usb::usb_subr::usbd_setup_pipe;
    use crate::dev::usb::usbdi::fake_hc::{FakeHc, attach, serialize};
    use crate::dev::usb::usbdi::{
        USBD_NO_TIMEOUT, USBD_NORMAL_COMPLETION, USBD_NOT_STARTED, USBD_STALLED, usbd_alloc_xfer,
        usbd_open_pipe, usbd_setup_default_xfer, usbd_setup_isoc_xfer, usbd_setup_xfer,
        usbd_xfer_copy_in,
    };
    use crate::dev::usb::usbdivar::{M_USB, USBTAP_DIR_IN, UsbdEndpoint};

    /// One record: the header, the data, bpf's direction.
    type Record = (Vec<u8>, Option<Vec<u8>>, u32);

    /// The records `usb_tap` hands bpf for `xfer` in direction `dir`.
    fn records(bus: &UsbdBus, xfer: &UsbdXfer, dir: u8) -> Vec<Record> {
        let mut out = Vec::new();
        tap_records(bus, xfer, dir, |h, d, bpfdir| {
            out.push((h.to_vec(), d.map(<[u8]>::to_vec), bpfdir));
        });
        out
    }

    /// The `usbpcap_pkt_hdr` bytes (and a control header's stage), as the C's packed
    /// structure lays them out.
    #[allow(clippy::too_many_arguments, reason = "the header's members, in order")]
    fn hdr(
        hlen: u16,
        status: u32,
        info: u8,
        bus: u16,
        devaddr: u16,
        epaddr: u8,
        xfertype: u8,
        dlen: u32,
        stage: Option<u8>,
    ) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&hlen.to_le_bytes());
        h.extend_from_slice(&[0; 8]); // id
        h.extend_from_slice(&status.to_le_bytes());
        h.extend_from_slice(&[0; 2]); // function
        h.push(info);
        h.extend_from_slice(&bus.to_le_bytes());
        h.extend_from_slice(&devaddr.to_le_bytes());
        h.push(epaddr);
        h.push(xfertype);
        h.extend_from_slice(&dlen.to_le_bytes());
        h.extend(stage);
        h
    }

    #[test]
    fn the_header_is_the_c_packed_layout() {
        assert_eq!(size_of::<UsbpcapPktHdr>(), 27);
        assert_eq!(size_of::<UsbpcapCtlHdr>(), 28);
        assert_eq!(size_of::<UsbpcapIsoPkt>(), 12);
        assert_eq!(size_of::<UsbpcapIsoHdr>(), 51);
        assert_eq!(
            (TAP_HLEN, TAP_ID, TAP_STATUS, TAP_FUNCTION, TAP_INFO),
            (0, 2, 10, 14, 16)
        );
        assert_eq!(
            (
                TAP_BUS,
                TAP_DEVADDR,
                TAP_EPADDR,
                TAP_XFERTYPE,
                TAP_DLEN,
                TAP_STAGE
            ),
            (17, 19, 21, 22, 23, 27)
        );
    }

    #[test]
    fn a_control_read_is_tapped_as_setup_status_then_data_status() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        a.dev.address.set(5);
        a.bus.usbctl_unit.set(3);
        let mut req = UsbDeviceRequest {
            bmRequestType: UT_READ_DEVICE,
            bRequest: UR_GET_DESCRIPTOR,
            ..UsbDeviceRequest::default()
        };
        usetw(&mut req.wValue, u16::from(UDESC_DEVICE) << 8);
        usetw(&mut req.wLength, 18);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        usbd_setup_default_xfer(&x, &a.dev, None, 0, &req, 18, 0, None);
        let ctl = USBPCAP_TRANSFER_CONTROL;
        // Tapped on its way out: the status usbd_setup_default_xfer gave it.
        let ns = USBD_NOT_STARTED as u32;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_OUT),
            vec![
                (
                    hdr(
                        28,
                        ns,
                        0,
                        3,
                        5,
                        0,
                        ctl,
                        8,
                        Some(USBPCAP_CONTROL_STAGE_SETUP)
                    ),
                    Some(vec![0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0]),
                    BPF_DIRECTION_OUT
                ),
                (
                    hdr(
                        28,
                        ns,
                        0,
                        3,
                        5,
                        0,
                        ctl,
                        0,
                        Some(USBPCAP_CONTROL_STAGE_STATUS)
                    ),
                    None,
                    BPF_DIRECTION_OUT
                ),
            ]
        );
        let data: Vec<u8> = (0..18).collect();
        usbd_xfer_copy_in(&x, 0, &data).expect("buffer");
        x.actlen.set(18);
        x.status.set(USBD_NORMAL_COMPLETION);
        let inb = USBPCAP_INFO_DIRECTION_IN;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_IN),
            vec![
                (
                    hdr(
                        28,
                        0,
                        inb,
                        3,
                        5,
                        0,
                        ctl,
                        18,
                        Some(USBPCAP_CONTROL_STAGE_DATA)
                    ),
                    Some(data),
                    BPF_DIRECTION_IN
                ),
                (
                    hdr(
                        28,
                        0,
                        inb,
                        3,
                        5,
                        0,
                        ctl,
                        0,
                        Some(USBPCAP_CONTROL_STAGE_STATUS)
                    ),
                    None,
                    BPF_DIRECTION_IN
                ),
            ]
        );
    }

    #[test]
    fn a_bulk_write_is_tapped_with_its_data_then_its_status() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        a.dev.address.set(2);
        a.bus.usbctl_unit.set(0);
        let p = usbd_open_pipe(&a.iface, 0x02, 0).expect("bulk out");
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        usbd_setup_xfer(&x, &p, None, 4, 0, USBD_NO_TIMEOUT, None);
        usbd_xfer_copy_in(&x, 0, &[1, 2, 3, 4]).expect("buffer");
        let bulk = USBPCAP_TRANSFER_BULK;
        let ns = USBD_NOT_STARTED as u32;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_OUT),
            vec![(
                hdr(27, ns, 0, 0, 2, 0x02, bulk, 4, None),
                Some(vec![1, 2, 3, 4]),
                BPF_DIRECTION_OUT
            )]
        );
        x.status.set(USBD_STALLED);
        let st = USBD_STALLED as u32;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_IN),
            vec![(
                hdr(27, st, USBPCAP_INFO_DIRECTION_IN, 0, 2, 0x02, bulk, 0, None),
                None,
                BPF_DIRECTION_IN
            )]
        );
    }

    #[test]
    fn an_isochronous_read_is_tapped_with_its_frames_and_whole_buffer() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        let ed = UsbEndpointDescriptor {
            bLength: 7,
            bDescriptorType: UDESC_ENDPOINT,
            bEndpointAddress: 0x04 | UE_DIR_IN,
            bmAttributes: UE_ISOCHRONOUS,
            wMaxPacketSize: [100, 0],
            bInterval: 1,
        };
        let ep = UsbdEndpoint::alloc(&ed, None).expect("endpoint");
        let p = usbd_setup_pipe(&a.dev, None, &ep, 0).expect("isoc pipe");
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        let fr = MArray::new(M_USB, M_NOWAIT, 3, |_| 100u16).expect("frames");
        usbd_setup_isoc_xfer(&x, &p, None, fr, 0, None);
        let data: Vec<u8> = (0..300).map(|i| i as u8).collect();
        usbd_xfer_copy_in(&x, 0, &data).expect("buffer");
        // A short read: the capture still carries the whole buffer (frames may have gaps).
        x.actlen.set(250);
        x.status.set(USBD_NORMAL_COMPLETION);
        let r = records(&a.bus, &x, USBTAP_DIR_IN);
        assert_eq!(r.len(), 1);
        let (h, d, dir) = &r[0];
        let hlen = size_of::<UsbpcapIsoHdr>() + 2 * TAP_PKT;
        assert_eq!(h.len(), hlen);
        assert_eq!(usize::from(u16::from_le_bytes([h[0], h[1]])), hlen);
        assert_eq!(h[TAP_XFERTYPE], USBPCAP_TRANSFER_ISOCHRONOUS);
        assert_eq!(h[TAP_EPADDR], 0x84);
        assert_eq!(h[TAP_INFO], USBPCAP_INFO_DIRECTION_IN);
        let word = |at: usize| u32::from_ne_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
        assert_eq!(word(TAP_DLEN), 300);
        assert_eq!(word(TAP_NFRAMES), 3);
        for i in 0..3 {
            let at = TAP_FRAMES + i * TAP_PKT;
            assert_eq!(word(at + TAP_PKT_OFFSET), (i * 100) as u32);
            assert_eq!(word(at + TAP_PKT_LENGTH), 100);
            assert_eq!(word(at + TAP_PKT_STATUS), 0);
        }
        assert_eq!(d.as_deref(), Some(&data[..]));
        assert_eq!(*dir, BPF_DIRECTION_IN);
    }

    #[test]
    fn nothing_is_tapped_without_listeners() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        assert!(!a.bus.bpf.is_set());
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        // No pipe, no listener: usb_tap returns at once.
        usb_tap(&a.bus, &x, USBTAP_DIR_OUT);
        assert_eq!(records(&a.bus, &x, USBTAP_DIR_OUT), Vec::<Record>::new());
    }

    /// The tasks the test functions below ran, in order.
    static RAN: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

    fn ran() -> Vec<&'static str> {
        core::mem::take(
            &mut *RAN
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn note(s: &'static str) {
        RAN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(s);
    }

    fn run_explore(_: Option<&AnyArc>) {
        note("explore");
    }

    fn run_generic(_: Option<&AnyArc>) {
        note("generic");
    }

    fn run_abort(_: Option<&AnyArc>) {
        note("abort");
    }

    /// The task queues to this test alone: the page system's lock (which every test that
    /// attaches usb(4), and so makes its threads, holds), the threads told to stop, the
    /// queues empty, nothing running.
    fn tasks() -> std::sync::MutexGuard<'static, ()> {
        let m = crate::testutil::MEMORY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut g = USB_TASKQ.lock();
        g.run_tasks = false;
        g.run_abort_tasks = false;
        g.nbuses = 0;
        g.explore_pending = 0;
        g.running = [0; 2];
        for q in [&USB_ABORT_TASKS, &USB_EXPLORE_TASKS, &USB_GENERIC_TASKS] {
            assert!(q.is_empty(&g), "a task left queued by an earlier test");
        }
        drop(g);
        let _ = ran();
        m
    }

    /// The next task of `slot`'s queues run as its thread runs it; `false` when there is none.
    fn step(slot: usize) -> bool {
        let taken = usb_take_task(&mut USB_TASKQ.lock(), slot);
        match taken {
            Some(t) => {
                usb_task_run(slot, t);
                true
            }
            None => false,
        }
    }

    fn state(t: &UsbTask) -> u32 {
        t.state.get()
    }

    /// `usb_add_task` queues by type, once; the task thread serves the explore queue before
    /// the generic one, the abort thread its own; a task run is idle again (`ONQ` cleared
    /// when it is taken, not running once done) and has its device taken off.
    #[test]
    fn tasks_run_in_queue_order_once() {
        let _s = serialize();
        let _m = tasks();
        let a = attach(FakeHc::make());
        let e = core::pin::pin!(UsbTask::new());
        let e = e.into_ref();
        let g = core::pin::pin!(UsbTask::new());
        let g = g.into_ref();
        let x = core::pin::pin!(UsbTask::new());
        let x = x.into_ref();
        usb_init_task(&e, run_explore, None, USB_TASK_TYPE_EXPLORE);
        usb_init_task(&g, run_generic, None, USB_TASK_TYPE_GENERIC);
        usb_init_task(&x, run_abort, None, USB_TASK_TYPE_ABORT);

        usb_add_task(&a.dev, g);
        usb_add_task(&a.dev, e);
        usb_add_task(&a.dev, e);
        usb_add_task(&a.dev, x);
        assert_eq!(state(&e), USB_TASK_STATE_ONQ);
        assert!(e.dev.read().is_some());

        let taken = usb_take_task(&mut USB_TASKQ.lock(), 0).unwrap_or_else(|| panic!("a task"));
        assert_eq!(taken.addr, ptr::from_ref(&*e).addr());
        assert_eq!(state(&e), 0, "ONQ cleared at the take");
        assert!(e.dev.read().is_none(), "the device goes with the task");
        assert_eq!(
            USB_TASKQ.lock().running,
            [taken.addr, 0],
            "running until done"
        );
        usb_task_run(0, taken);
        assert_eq!(USB_TASKQ.lock().running, [0, 0]);

        assert!(step(0));
        assert!(!step(0), "the explore task ran once");
        assert!(step(1));
        assert!(!step(1));
        assert_eq!(ran(), ["explore", "generic", "abort"]);
        for t in [&e, &g, &x] {
            assert_eq!(state(t), 0);
        }
    }

    /// `usb_rem_task` takes a queued task off unrun; a dying device queues abort tasks only,
    /// and the task thread drops a task whose device died while it was queued, where the
    /// abort thread runs it.
    #[test]
    fn tasks_removed_and_dying_devices() {
        let _s = serialize();
        let _m = tasks();
        let a = attach(FakeHc::make());
        let g = core::pin::pin!(UsbTask::new());
        let g = g.into_ref();
        let x = core::pin::pin!(UsbTask::new());
        let x = x.into_ref();
        usb_init_task(&g, run_generic, None, USB_TASK_TYPE_GENERIC);
        usb_init_task(&x, run_abort, None, USB_TASK_TYPE_ABORT);

        usb_add_task(&a.dev, g);
        usb_rem_task(&g);
        assert_eq!(state(&g), 0);
        assert!(g.dev.read().is_none());
        usb_rem_task(&g);
        usb_wait_task(&g);
        assert!(!step(0));

        usb_add_task(&a.dev, g);
        a.dev.dying.set(1);
        assert!(step(0), "taken");
        assert_eq!(ran(), Vec::<&str>::new(), "not run: its device is dying");

        usb_add_task(&a.dev, g);
        assert_eq!(state(&g), 0, "a dying device queues no generic task");
        usb_add_task(&a.dev, x);
        assert_eq!(state(&x), USB_TASK_STATE_ONQ);
        assert!(step(1));
        assert_eq!(ran(), ["abort"]);
        usb_rem_wait_task(&x);
    }

    /// `usbctlprint`: the controller's line, `UNCONF`.
    #[test]
    fn usbctlprint_names_the_parent() {
        crate::testutil::install();
        let before = crate::testutil::printf_count("usb at ehci7");
        assert_eq!(usbctlprint(&Aux::Typed(&()), Some(b"ehci7")), UNCONF);
        assert_eq!(usbctlprint(&Aux::Typed(&()), None), UNCONF);
        assert_eq!(crate::testutil::printf_count("usb at ehci7"), before + 1);
    }

    /// usb(4) attached over a controller whose root hub does not answer: the revision line,
    /// the root hub's failure, the bus dying (open answers `EIO`); its detach gives back what
    /// the attach took (the bus count, the soft interrupt, the bpf tap, the softc's cycle),
    /// and no unit is `ENXIO`.
    #[test]
    fn attach_without_a_root_hub_and_detach() {
        let _s = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        // No device at address 0: every request of the enumeration times out.
        fake_dev::install(hc, &fake_dev::World::make(Vec::new(), None));
        let (_m, root) = fake_dev::root();
        {
            let mut g = USB_TASKQ.lock();
            g.nbuses = 0;
            g.explore_pending = 0;
        }
        add_row(row_loc(&USB, &[0], &[], 0, FSTATE_STAR, 0));
        let rev = crate::testutil::printf_count("usb0 at usbtst0: USB revision 2.0\n");
        let problem = crate::testutil::printf_count("usb0: root hub problem\n");

        hal::sync::klock::kernel_lock();
        let usb = config_found(&root, &Aux::Typed(&a.bus.clone()), Some(&usbctlprint))
            .unwrap_or_else(|| panic!("usb0"));
        hal::sync::klock::kernel_unlock();

        assert_eq!(
            crate::testutil::printf_count("usb0 at usbtst0: USB revision 2.0\n"),
            rev + 1
        );
        assert_eq!(
            crate::testutil::printf_count("usb0: root hub problem\n"),
            problem + 1
        );
        assert_eq!(a.bus.dying.get(), 1);
        assert!(a.bus.st.lock().root_hub.is_none());
        assert_eq!(USB_TASKQ.lock().nbuses, 1);
        assert!(a.bus.soft.read().is_some());
        assert!(a.bus.bpf.get().is_some());
        assert!(a.bus.usbctl.read().is_some());
        assert_eq!(a.bus.usbctl_unit.get(), 0);
        assert_eq!(a.bus.use_polling.get(), 0);
        assert_eq!(usbopen(0, 0, 0), Err(Errno::EIO));
        assert_eq!(usbopen(7, 0, 0), Err(Errno::ENXIO));
        assert_eq!(usbclose(0, 0, 0), Ok(()));

        hal::sync::klock::kernel_lock();
        assert_eq!(config_detach(usb, DETACH_FORCE), Ok(()));
        hal::sync::klock::kernel_unlock();

        let g = USB_TASKQ.lock();
        assert_eq!(g.nbuses, 0, "given back without a root hub (row 124)");
        assert!(!g.run_tasks && !g.run_abort_tasks);
        drop(g);
        assert!(a.bus.soft.read().is_none());
        assert!(a.bus.usbctl.read().is_none());
        assert_eq!(usbopen(0, 0, 0), Err(Errno::ENXIO));
    }
}
/* </TESTS> */

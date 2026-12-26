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
//! ugen(4): the generic USB driver: `/dev/ugen*` gives a program the endpoints of a device no
//! other driver claimed, and `/dev/ugenN.00` the device's control pipe with the descriptor
//! and request ioctls.
//!
//! Upstream: sys/dev/usb/ugen.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ugen.rs@e8249449d905
//!
//! `ugen_match` takes a device only when the generic fallback is on (`usegeneric`:
//! `usbd_probe_and_attach` offers the device last, once no driver took it or its interfaces).
//! `ugen_attach` selects configuration index 0 of a device nobody else uses, and
//! `ugen_set_config` records the endpoint descriptors of every unclaimed interface in
//! `sc_endpoints[number][direction]`. The minor number is `unit << 4 | endpoint`:
//! `ugenopen` opens the pipes the open flags ask for (interrupt-in endpoints feed a clist
//! through `ugenintr`; isochronous-in ones keep `UGEN_NISOREQS` transfers in flight that fill
//! a ring, `ugen_isoc_rintr`; bulk ones transfer synchronously in `ugen_do_read` and
//! `ugen_do_write`).
//!
//! ## Deviations
//! - `UGEN_DEBUG` is not in GENERIC: the `DPRINTF`s and `USB_SETDEBUG` are absent.
//! - The isochronous ring keeps `fill` and `cur` as offsets (the C's pointers; `limit` is the
//!   ring's length). When the ring is full, `ugen_isoc_rintr` drops the oldest data; the C
//!   wraps `cur` with `ibuf + (limit - cur)`, which points before the buffer (it means
//!   `cur - limit`): here it is `cur - limit` (docs/OPENBSD_BUGS.md row 10).
//! - A frame length the controller reports above the endpoint's packet size is cut to it
//!   (the C would copy the next frame's bytes, or past the request's buffer; row 224).
//! - `ugen_set_config` and `ugen_set_interface` skip an endpoint or interface descriptor
//!   that is missing (the C dereferences NULL), and `ugen_attach` stops without a line on a
//!   device with no configuration descriptor after the set (row 221, F2).
//! - The interrupt `ugen_do_write` clamps the chunk to the 1024-byte buffer (`wMaxPacketSize`
//!   with its high-bandwidth bits can be larger, the C overruns `buf`; row 222).
//! - A failed open backs out what it opened (the C's "XXX Should back out properly": an
//!   isochronous open that ran out of transfers or buffers left its pipe and ring behind,
//!   and the failure of a second direction left the first one's pipe open with the
//!   endpoint marked closed, so every later open of it failed; row 220).
//! - `ugenread`, `ugenwrite`, `ugenioctl` and `ugenkqfilter` answer `ENXIO`, and `ugenclose`
//!   `EIO`, for a unit that is not attached (the C dereferences `cd_devs[unit]`; row 223, F2).
//! - `ugenkqfilter` answers `EINVAL` on an endpoint with no descriptor (the C dereferences
//!   NULL; row 221).
//! - `USB_DO_REQUEST` passes the caller's `ucr_flags` to `usbd_do_request_flags` as the C
//!   does, `USBD_NO_COPY` included. A read request with it copies out the request's buffer,
//!   which usbdi did not fill: the C's is an uninitialised `M_TEMP` block (kernel heap
//!   disclosed to the program), ours a zeroed `Vec`, so the program reads zeros. A write
//!   request with it sends the transfer's DMA fragment as it was, recycled from the bus's
//!   pool and not zeroed, as in the C (kept; masking the flag is the user's decision; row
//!   811).
//!
//! ## Redesign
//! - N8.8b: [`UgenDev`] is its row of the device switch, its entries the functions
//!   below.
//! - N7.10e: ugen(4) is the kernel's, generic over the process glue (`UgenDriver<G>`: the
//!   select records and the sleeps are `<G>`); `bsd` keeps the driver's static and the device
//!   switch's six entry points over its glue until the switch moves (N8). LZ's softc was a
//!   `#[repr(C)]` struct whose first member was the device, with every endpoint's fields in
//!   `Cell`s and raw pointers into the softc for the callbacks and the knotes.
//! - The softc is counted (`Ugen<G>`), its endpoints in one `MArray` of the softc
//!   (`eps[number][OUT or IN]`), built in place one endpoint pair at a time: inline, the
//!   softc was 11.5 KB, built on the attaching thread's stack before `make_softc` moved it
//!   into its `MArc`, which overran the boot stack (the C's softc is `config_attach`'s
//!   zeroed `malloc`, never on a stack). The address of an endpoint is the readers' wait
//!   channel, as the C's `sce`. What the open,
//!   the close, the configuration and the callbacks share (the descriptor, the interface, the
//!   pipe, the isochronous ring and its transfers) is `EpState`, under the endpoint's mutex
//!   (`IPL_SOFTUSB`, the C's `splusb()`); the flags (`UGEN_ASLP`, `UGEN_SHORT_OK`) and the
//!   timeout are atomics read without it; the interrupt queue is a `Clist`, which locks
//!   itself. The lock is never held across a USB call that can sleep, `uiomove`, `wakeup`
//!   or `selwakeup`; the isochronous callback copies the frames into the ring under it, the
//!   transfer's own lock nested inside (`EpState` before `xfer.owned`, the only order).
//! - The callbacks' argument and the knotes' hook is a counted `UgenCb<G>` (the softc and the
//!   endpoint number), the C's `sce` and `struct isoreq` pointers: a pipe or a transfer holds
//!   the softc until the close frees it. `struct isoreq` is gone: the transfers are owned by
//!   `EpState::isoreqs`, their buffers and frame lengths by the transfers (`usbd_alloc_buffer`,
//!   the frame lengths handed back and forth by `usbd_setup_isoc_xfer` without an allocation
//!   per completion).
//! - The isochronous read copies one chunk (at most `UGEN_BBSIZE` bytes) out of the ring
//!   under the lock and moves it with the lock dropped, then advances `cur` if the callback
//!   did not move it meanwhile (the C holds `splusb()` across `uiomove`); the bytes the ring
//!   holds are mirrored in an atomic (`avail`) for the sleep's test and the filter, which run
//!   where the mutex may not be taken.
//! - The ioctls read and write their argument through `pod_from_bytes`/`pod_to_bytes`; the
//!   configuration descriptor of the descriptor ioctls is the `Vec` of `usbd_get_cdesc` (the
//!   C's `free` with `wTotalLength` on the error paths, row 219, cannot happen), turned into
//!   a configuration's atomic bytes for `usbd_find_idesc` and `usbd_get_no_alts` (one copy
//!   more than the C, an N12 item); the user data of `USB_GET_FULL_DESC` and
//!   `USB_DO_REQUEST` moves with `UserPtr`, as `usbioctl`'s.
//! - Bulk and interrupt transfers move their data with `usbd_xfer_copy_in`/`copy_out` and a
//!   stack chunk of `UGEN_BBSIZE` (the C's `buf`); the interrupt callback copies the
//!   transfer's buffer into the clist in `UGEN_CHUNK`-byte pieces (the C's `ibuf`, of the
//!   packet size, is the pipe's own buffer).
//! - The interface and endpoint descriptor ioctls cut the alternate index to a byte on both
//!   branches, as the C's `u_int8_t alt` (LZ kept a caller's index whole on the second).

use alloc::vec::Vec;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::sleep::PCATCH;
use hal::user::{UserPtr, pod_from_bytes, pod_to_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::base::malloc::M_TEMP;
use sysdefs::base::param::PZERO;
use sysdefs::base::types::{Dev, minor};
use sysdefs::dev::usb::usb::{
    UE_BULK, UE_CONTROL, UE_DIR_IN, UE_INTERRUPT, UE_ISOCHRONOUS, UF_ENDPOINT_HALT, UR_SET_ADDRESS,
    UR_SET_CONFIG, UR_SET_INTERFACE, USB_CONTROL_ENDPOINT, USB_CURRENT_ALT_INDEX,
    USB_CURRENT_CONFIG_INDEX, USB_DO_REQUEST, USB_GET_ALTINTERFACE, USB_GET_CONFIG,
    USB_GET_CONFIG_DESC, USB_GET_DEVICE_DESC, USB_GET_DEVICEINFO, USB_GET_ENDPOINT_DESC,
    USB_GET_FULL_DESC, USB_GET_INTERFACE_DESC, USB_GET_NO_ALT, USB_MAX_ENDPOINTS,
    USB_SET_ALTINTERFACE, USB_SET_CONFIG, USB_SET_SHORT_XFER, USB_SET_TIMEOUT, USBD_SHORT_XFER_OK,
    UT_READ, UT_WRITE_DEVICE, UT_WRITE_INTERFACE, UsbAltInterface, UsbConfigDesc,
    UsbConfigDescriptor, UsbCtlRequest, UsbDeviceInfo, UsbEndpointDesc, UsbEndpointDescriptor,
    UsbFullDesc, UsbInterfaceDesc, UsbInterfaceDescriptor, ue_get_addr, ue_get_dir,
    ue_get_xfertype, ugetw,
};
use sysdefs::file::event::{EVFILT_READ, EVFILT_WRITE};
use sysdefs::file::fcntl::{FREAD, FWRITE};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::conf::CharDevice;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::usb::usb_subr::{
    usbd_fill_deviceinfo, usbd_find_edesc, usbd_find_idesc, usbd_get_cdesc, usbd_set_config_index,
    usbd_set_config_no,
};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, IPL_USB, UMATCH_GENERIC, UMATCH_NONE, USBD_CANCELLED, USBD_CATCH,
    USBD_DEFAULT_INTERVAL, USBD_DEFAULT_TIMEOUT, USBD_IN_USE, USBD_INTERRUPTED, USBD_INVAL,
    USBD_NO_COPY, USBD_NO_TIMEOUT, USBD_NORMAL_COMPLETION, USBD_STALLED, USBD_SYNCHRONOUS,
    USBD_TIMEOUT, Usb, UsbAttachArg, UsbdStatus, usbd_abort_pipe, usbd_alloc_buffer,
    usbd_alloc_xfer, usbd_clear_endpoint_stall, usbd_clear_endpoint_stall_async,
    usbd_clear_endpoint_toggle, usbd_close_pipe, usbd_deactivate, usbd_device2interface_handle,
    usbd_do_request_flags, usbd_free_xfer, usbd_get_config_descriptor, usbd_get_devcnt,
    usbd_get_device_descriptor, usbd_get_interface_altindex, usbd_get_interface_descriptor,
    usbd_get_no_alts, usbd_iface_claimed, usbd_interface2endpoint_descriptor, usbd_is_dying,
    usbd_open_pipe, usbd_open_pipe_intr, usbd_set_interface, usbd_setup_isoc_xfer, usbd_setup_xfer,
    usbd_transfer, usbd_xfer_copy_in, usbd_xfer_copy_out,
};
use crate::dev::usb::usbdi_util::{
    usb_detach_wait, usb_detach_wakeup, usbd_clear_endpoint_feature, usbd_get_config,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, IfaceRef, M_USBDEV, PipeRef, UsbdInterface, XferRef, cdesc_at,
};
use crate::file::event::{FILTEROP_ISFD, Filter, Filterops, Knote, seltrue_kqfilter};
use crate::file::select::{Selinfo, selwakeup};
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::{IO_NDELAY, VCHR};
use crate::proc::{ProcGlue, Thread};
use crate::sched::{sleep_finish, sleep_setup, wakeup_all};
use crate::tty::clist::Clist;

/// `UGEN_CHUNK`: chunk size for read.
pub const UGEN_CHUNK: usize = 128;
/// `UGEN_IBSIZE`: buffer size.
pub const UGEN_IBSIZE: i32 = 1020;
/// `UGEN_BBSIZE`.
pub const UGEN_BBSIZE: usize = 1024;

/// `UGEN_NISOFRAMES`: 0.5 seconds worth.
pub const UGEN_NISOFRAMES: usize = 500;
/// `UGEN_NISOREQS`: number of outstanding xfer requests.
pub const UGEN_NISOREQS: usize = 6;
/// `UGEN_NISORFRMS`: number of frames (milliseconds) per req.
pub const UGEN_NISORFRMS: usize = 4;

/// `UGEN_ASLP`: waiting for data (`state`).
pub const UGEN_ASLP: u8 = 0x02;
/// `UGEN_SHORT_OK`: short xfers are OK (`state`).
pub const UGEN_SHORT_OK: u8 = 0x04;

/// `OUT`: the index of an endpoint's output direction in `sc_endpoints`.
pub const OUT: usize = 0;
/// `IN`: the index of an endpoint's input direction in `sc_endpoints`.
pub const IN: usize = 1;

/// `NUGEN`: `ugen* at uhub?` is configured (`needs-count`; GENERIC has it).
pub const NUGEN: i32 = 1;

/// What the open, the close, the configuration and the callbacks of one endpoint direction
/// share (`struct ugen_endpoint`'s pointers and buffers), under [`UgenEndpoint::st`].
#[derive(Default)]
struct EpState {
    /// `edesc`: the endpoint descriptor, `None` where the device has no such endpoint.
    edesc: Option<UsbEndpointDescriptor>,
    /// `iface`.
    iface: Option<IfaceRef>,
    /// `pipeh`, while open.
    pipe: Option<PipeRef>,
    /// `ibuf`, `ibuflen`, `limit`: the isochronous ring, while open.
    ring: Option<MArray<u8>>,
    /// `fill`: location for input (isoc), an offset into the ring.
    fill: usize,
    /// `cur`: current read location (isoc), an offset into the ring.
    cur: usize,
    /// `isoreqs[].xfer`: the isochronous transfers, while open.
    isoreqs: [Option<XferRef>; UGEN_NISOREQS],
}

/// `struct ugen_endpoint`: one direction of an endpoint.
pub struct UgenEndpoint<G: ProcGlue> {
    /// The descriptor, the interface, the pipe and the isochronous ring (the module's
    /// Redesign).
    st: Mutexed<EpState>,
    /// `q`: the input of an interrupt endpoint.
    q: Clist,
    /// `rsel`.
    rsel: Selinfo<G>,
    /// `state`: `UGEN_ASLP`, `UGEN_SHORT_OK`.
    state: AtomicU8,
    /// `timeout`, in milliseconds.
    timeout: AtomicU32,
    /// The bytes the isochronous ring holds (`fill - cur` around the ring), kept with `st`.
    avail: AtomicUsize,
}

impl<G: ProcGlue> UgenEndpoint<G> {
    /// A zeroed endpoint.
    fn new() -> Self {
        Self {
            st: Mutexed::new(IPL_SOFTUSB, EpState::default()),
            q: Clist::new_at(IPL_USB),
            rsel: Selinfo::new(),
            state: AtomicU8::new(0),
            timeout: AtomicU32::new(0),
            avail: AtomicUsize::new(0),
        }
    }

    /// `sce`: the readers' wait channel.
    fn chan(&self) -> usize {
        ptr::from_ref(self).addr()
    }

    /// `edesc`.
    fn edesc(&self) -> Option<UsbEndpointDescriptor> {
        self.st.lock().edesc
    }

    /// `pipeh`, counted.
    fn pipe(&self) -> Option<PipeRef> {
        self.st.lock().pipe.clone()
    }

    /// `UGEN_ASLP` cleared; the readers woken if it was set.
    fn wake(&self) {
        if self.state.fetch_and(!UGEN_ASLP, Ordering::AcqRel) & UGEN_ASLP != 0 {
            wakeup_all::<G>(self.chan());
        }
    }

    /// `&ugenread_intr_filtops`.
    const INTR_FILTOPS: Filterops<G> = Filterops::of::<UgenReadIntr>();
    /// `&ugenread_isoc_filtops`.
    const ISOC_FILTOPS: Filterops<G> = Filterops::of::<UgenReadIsoc>();
}

/// `struct ugen_softc`.
pub struct Ugen<G: ProcGlue> {
    /// `sc_udev`, once attached.
    udev: OnceStatic<DeviceRef>,
    /// `sc_is_open`.
    is_open: [AtomicBool; USB_MAX_ENDPOINTS],
    /// `sc_endpoints`: `[number][OUT or IN]`, `USB_MAX_ENDPOINTS` pairs allocated with the
    /// softc and built in place (a pair is 720 bytes; the whole array would not fit a
    /// kernel stack).
    eps: MArray<[UgenEndpoint<G>; 2]>,
    /// `sc_refcnt`.
    refcnt: AtomicI32,
    /// `sc_secondary`.
    secondary: AtomicBool,
}

impl<G: ProcGlue> Ugen<G> {
    /// The softc before the attach (zeroed, in the C).
    fn new() -> Self {
        Self {
            udev: OnceStatic::new(),
            is_open: core::array::from_fn(|_| AtomicBool::new(false)),
            eps: match MArray::new(M_DEVBUF, M_NOWAIT, USB_MAX_ENDPOINTS, |_| {
                [UgenEndpoint::new(), UgenEndpoint::new()]
            }) {
                Some(eps) => eps,
                // config_make_softc's own failure: the C allocates the endpoints with the
                // softc.
                None => kpanic(format_args!(
                    "config_make_softc: allocation for device softc failed"
                )),
            },
            refcnt: AtomicI32::new(0),
            secondary: AtomicBool::new(false),
        }
    }

    /// `sc_udev`, once attached.
    pub fn udev(&self) -> Option<&DeviceRef> {
        self.udev.get()
    }

    /// `usbd_is_dying(sc->sc_udev)`; a softc with no device counts as dying.
    fn dying(&self) -> bool {
        self.udev().is_none_or(|d| usbd_is_dying(d))
    }

    /// Endpoint `endpt` is open (`sc_is_open[endpt]`).
    fn is_open(&self, endpt: usize) -> bool {
        self.is_open[endpt].load(Ordering::Acquire)
    }
}

/// The argument of an endpoint's callbacks and the hook of its knotes (the C's `sce` and
/// `struct isoreq` pointers): the softc, counted, and the endpoint's number.
struct UgenCb<G: ProcGlue> {
    /// The softc.
    sc: MArc<Ugen<G>>,
    /// The endpoint's number (its `IN` direction: the callbacks and the filters read).
    endpt: usize,
}

impl<G: ProcGlue> UgenCb<G> {
    /// A counted argument for endpoint `endpt` of `sc`.
    fn make(sc: &MArc<Ugen<G>>, endpt: usize) -> Option<AnyArc> {
        let cb = MArc::new(
            M_USBDEV,
            M_WAITOK,
            UgenCb {
                sc: sc.clone(),
                endpt,
            },
        )?;
        Some(MArc::erase(cb))
    }

    /// The endpoint's input direction.
    fn ep(&self) -> &UgenEndpoint<G> {
        &self.sc.eps[self.endpt][IN]
    }
}

/// ugen(4)'s row of the device switch, `cdev_usbdev_init(NUGEN,ugen)`.
pub struct UgenDev<G>(PhantomData<fn() -> G>);

impl<G> UgenDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `ugen_cd`, `ugen_ca`.
pub struct UgenDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `ugen_cd.cd_devs`.
pub static UGEN_UNITS: UnitTable = UnitTable::new();

impl<G: ProcGlue> Driver for UgenDriver<G> {
    const NAME: &'static [u8] = b"ugen";
    const CLASS: Devclass = DV_DULL;
    type Bus = Usb;
    type Softc = Ugen<G>;
    fn units() -> &'static UnitTable {
        &UGEN_UNITS
    }
    fn softc(_id: &Ident<'_>) -> Ugen<G> {
        Ugen::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uaa: &UsbAttachArg) -> i32 {
        ugen_match(uaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &Ugen<G>, uaa: &UsbAttachArg) {
        ugen_attach::<G>(dev, sc, uaa);
    }
    fn detach(dev: &DevRef, sc: &Ugen<G>, flags: i32) -> Result<(), Errno> {
        ugen_detach::<G>(dev, sc, flags)
    }
}

/// `UGENUNIT(n)`.
pub const fn ugenunit(n: Dev) -> u32 {
    (minor(n) >> 4) & 0xf
}

/// `UGENENDPOINT(n)`.
pub const fn ugenendpoint(n: Dev) -> usize {
    (minor(n) & 0xf) as usize
}

/// `ugen_cd.cd_devs[UGENUNIT(dev)]`: the node and the softc of the device number `dev`.
pub fn ugen_lookup<G: ProcGlue>(dev: Dev) -> Result<(DevRef, MArc<Ugen<G>>), Errno> {
    let unit = i32::try_from(ugenunit(dev)).map_err(|_| Errno::ENXIO)?;
    let dv = UGEN_UNITS.get(unit).ok_or(Errno::ENXIO)?;
    let sc = dv
        .softc()
        .clone()
        .downcast_arc::<Ugen<G>>()
        .ok_or(Errno::ENXIO)?;
    Ok((dv, sc))
}

/// `ugen_match`.
pub fn ugen_match(uaa: &UsbAttachArg) -> i32 {
    if uaa.usegeneric != 0 {
        UMATCH_GENERIC
    } else {
        UMATCH_NONE
    }
}

/// `ugen_attach`: configuration index 0 selected (unless another driver uses the device),
/// then its endpoints recorded.
pub fn ugen_attach<G: ProcGlue>(dev: &DevRef, sc: &Ugen<G>, uaa: &UsbAttachArg) {
    let udev = uaa.device.clone();
    let _ = sc.udev.set(udev.clone());

    if usbd_get_devcnt(&udev) > 0 {
        sc.secondary.store(true, Ordering::Release);
    }

    if !sc.secondary.load(Ordering::Acquire) {
        // First set configuration index 0, the default one for ugen.
        let err = usbd_set_config_index(&udev, 0, false);
        if err.is_err() {
            printf(format_args!(
                "{}: setting configuration index 0 failed\n",
                dev.xname()
            ));
            usbd_deactivate(&udev);
            return;
        }
    }
    let Some(conf) = config_header(&udev).map(|c| c.bConfigurationValue) else {
        // The C dereferences NULL (the module's Deviations).
        usbd_deactivate(&udev);
        return;
    };

    // Set up all the local state for this configuration.
    let err = ugen_set_config(sc, i32::from(conf));
    if err.is_err() {
        printf(format_args!(
            "{}: setting configuration {} failed\n",
            dev.xname(),
            conf
        ));
        usbd_deactivate(&udev);
    }
}

/// The header of the device's configuration descriptor (`usbd_get_config_descriptor`).
fn config_header(udev: &DeviceRef) -> Option<UsbConfigDescriptor> {
    let cfg = usbd_get_config_descriptor(udev)?;
    cdesc_at::<UsbConfigDescriptor>(cfg.bytes(), 0)
}

/// The direction index of endpoint address `endpt`.
const fn dir_of(endpt: u8) -> usize {
    if ue_get_dir(endpt) == UE_DIR_IN {
        IN
    } else {
        OUT
    }
}

/// `ugen_set_config`: select configuration `configno` and record its unclaimed endpoints.
pub fn ugen_set_config<G: ProcGlue>(sc: &Ugen<G>, configno: i32) -> UsbdStatus {
    let Some(dev) = sc.udev() else {
        return USBD_INVAL;
    };

    // We start at 1, not 0, because we don't care whether the control endpoint is open or
    // not. It is always present.
    if (1..USB_MAX_ENDPOINTS).any(|e| sc.is_open(e)) {
        return USBD_IN_USE;
    }

    // Avoid setting the current value.
    let mut cdesc = config_header(dev);
    if cdesc.is_none_or(|c| i32::from(c.bConfigurationValue) != configno) {
        if sc.secondary.load(Ordering::Acquire) {
            printf(format_args!(
                "ugen_set_config: secondary, not changing config to {configno}\n"
            ));
            return USBD_IN_USE;
        }
        let err = usbd_set_config_no(dev, configno, true);
        if err.is_err() {
            return err;
        }
        cdesc = config_header(dev);
        if cdesc.is_none_or(|c| i32::from(c.bConfigurationValue) != configno) {
            return USBD_INVAL;
        }
    }
    let Some(cdesc) = cdesc else {
        return USBD_INVAL;
    };

    // memset(sc->sc_endpoints, 0, sizeof sc->sc_endpoints). No endpoint is open, but one
    // that revoke(2) closed (VOP_CLOSE with FNONBLOCK, vfs_subr.c:1098: neither direction's
    // flag, so sc_is_open cleared and the pipes left open, as in the C) still holds its
    // pipe, ring and transfers: the C's memset forgets them; here the state is taken out
    // under the endpoint's lock and dropped after it (the pipe's handle only: the pipe
    // stays open, as the C leaves it).
    for ends in sc.eps.iter() {
        for sce in ends {
            let old = core::mem::take(&mut *sce.st.lock());
            drop(old);
            sce.state.store(0, Ordering::Release);
            sce.timeout.store(0, Ordering::Release);
            sce.avail.store(0, Ordering::Release);
        }
    }
    for ifaceno in 0..cdesc.bNumInterfaces {
        if usbd_iface_claimed(dev, usize::from(ifaceno)) {
            continue;
        }
        let iface = match usbd_device2interface_handle(dev, ifaceno) {
            Ok(i) => i,
            Err(err) => return err,
        };
        record_endpoints(sc, &iface, true);
    }
    USBD_NORMAL_COMPLETION
}

/// The endpoints of `iface`'s current setting recorded (`set`) or forgotten in `sc`.
fn record_endpoints<G: ProcGlue>(sc: &Ugen<G>, iface: &IfaceRef, set: bool) {
    let Some(id) = usbd_get_interface_descriptor(iface) else {
        return;
    };
    for endptno in 0..id.bNumEndpoints {
        let Some(ed) = usbd_interface2endpoint_descriptor(iface, endptno) else {
            continue;
        };
        let endpt = ed.bEndpointAddress;
        let sce = &sc.eps[usize::from(ue_get_addr(endpt))][dir_of(endpt)];
        let mut st = sce.st.lock();
        if set {
            st.edesc = Some(ed);
            st.iface = Some(iface.clone());
        } else {
            st.edesc = None;
            st.iface = None;
        }
    }
}

/// The open flag that asks for direction `dir`.
const fn dir_flag(dir: usize) -> i32 {
    if dir == OUT { FWRITE } else { FREAD }
}

/// `ugenopen`.
pub fn ugenopen<G: ProcGlue>(dev: Dev, flag: i32, _mode: i32, _p: &Thread<G>) -> Result<(), Errno> {
    let endpt = ugenendpoint(dev);
    let (_dv, sc) = ugen_lookup::<G>(dev)?;

    if sc.dying() {
        return Err(Errno::ENXIO);
    }

    if sc.is_open(endpt) {
        return Err(Errno::EBUSY);
    }

    if endpt == usize::from(USB_CONTROL_ENDPOINT) {
        sc.is_open[endpt].store(true, Ordering::Release);
        return Ok(());
    }

    // Make sure there are pipes for all directions.
    for dir in OUT..=IN {
        if flag & dir_flag(dir) != 0 && sc.eps[endpt][dir].edesc().is_none() {
            return Err(Errno::ENXIO);
        }
    }

    // Actually open the pipes; what this open opened is closed again if a later step fails
    // (the module's Deviations).
    for dir in OUT..=IN {
        if flag & dir_flag(dir) == 0 {
            continue;
        }
        if let Err(e) = ugen_open_dir(&sc, endpt, dir) {
            for back in OUT..dir {
                if flag & dir_flag(back) != 0 {
                    ugen_close_dir(&sc, endpt, back);
                }
            }
            return Err(e);
        }
    }
    sc.is_open[endpt].store(true, Ordering::Release);
    Ok(())
}

/// One direction of `ugenopen`: its pipe, and for an interrupt endpoint its queue, for an
/// isochronous one its ring and transfers. On failure nothing of the direction stays open.
fn ugen_open_dir<G: ProcGlue>(sc: &MArc<Ugen<G>>, endpt: usize, dir: usize) -> Result<(), Errno> {
    let sce = &sc.eps[endpt][dir];
    sce.state.store(0, Ordering::Release);
    sce.timeout.store(USBD_NO_TIMEOUT, Ordering::Release);
    let (edesc, iface) = {
        let st = sce.st.lock();
        (st.edesc, st.iface.clone())
    };
    let (Some(edesc), Some(iface)) = (edesc, iface) else {
        return Err(Errno::ENXIO);
    };
    let Some(udev) = sc.udev() else {
        return Err(Errno::ENXIO);
    };
    // Clear device endpoint toggle.
    ugen_clear_iface_eps(sc, &iface);
    let addr = edesc.bEndpointAddress;
    let isize = usize::from(ugetw(edesc.wMaxPacketSize));
    match ue_get_xfertype(edesc.bmAttributes) {
        UE_INTERRUPT if dir == OUT => {
            let pipe = usbd_open_pipe(&iface, addr, 0).map_err(|_| Errno::EIO)?;
            sce.st.lock().pipe = Some(pipe);
        }
        UE_INTERRUPT => {
            if isize == 0 {
                // shouldn't happen
                return Err(Errno::EINVAL);
            }
            let cb = UgenCb::make(sc, endpt).ok_or(Errno::ENOMEM)?;
            sce.q.clalloc(UGEN_IBSIZE, false);
            let Ok(pipe) = usbd_open_pipe_intr(
                &iface,
                addr,
                USBD_SHORT_XFER_OK,
                Some(cb),
                isize as u32,
                ugenintr::<G>,
                USBD_DEFAULT_INTERVAL,
            ) else {
                sce.q.clfree();
                return Err(Errno::EIO);
            };
            // Clear HC endpoint toggle.
            usbd_clear_endpoint_toggle(&pipe);
            sce.st.lock().pipe = Some(pipe);
        }
        UE_BULK => {
            let pipe = usbd_open_pipe(&iface, addr, 0).map_err(|_| Errno::EIO)?;
            // Clear HC endpoint toggle.
            usbd_clear_endpoint_toggle(&pipe);
            sce.st.lock().pipe = Some(pipe);
        }
        UE_ISOCHRONOUS => {
            if dir == OUT {
                return Err(Errno::EINVAL);
            }
            if isize == 0 {
                // shouldn't happen
                return Err(Errno::EINVAL);
            }
            let ring = MArray::new(M_USBDEV, M_WAITOK, isize * UGEN_NISOFRAMES, |_| 0u8)
                .ok_or(Errno::ENOMEM)?;
            let pipe = usbd_open_pipe(&iface, addr, 0).map_err(|_| Errno::EIO)?;
            let Some(reqs) = isoc_reqs::<G>(sc, endpt, udev, &pipe, isize) else {
                // The C leaks the pipe and the ring here (row 220).
                usbd_close_pipe(pipe);
                return Err(Errno::ENOMEM);
            };
            {
                let mut st = sce.st.lock();
                st.ring = Some(ring);
                st.cur = 0;
                st.fill = 0;
                st.pipe = Some(pipe);
                st.isoreqs.clone_from(&reqs);
            }
            sce.avail.store(0, Ordering::Release);
            for x in reqs.iter().flatten() {
                let _ = usbd_transfer(x);
            }
        }
        UE_CONTROL => {
            sce.timeout.store(USBD_DEFAULT_TIMEOUT, Ordering::Release);
            return Err(Errno::EINVAL);
        }
        _ => {}
    }
    Ok(())
}

/// The `UGEN_NISOREQS` transfers of an isochronous open, each with its buffer of
/// `UGEN_NISORFRMS` packets and set up on `pipe`; `None` (the ones made freed) when the
/// memory runs out.
fn isoc_reqs<G: ProcGlue>(
    sc: &MArc<Ugen<G>>,
    endpt: usize,
    udev: &DeviceRef,
    pipe: &PipeRef,
    isize: usize,
) -> Option<[Option<XferRef>; UGEN_NISOREQS]> {
    let mut reqs: [Option<XferRef>; UGEN_NISOREQS] = Default::default();
    let made = (|| {
        let cb = UgenCb::make(sc, endpt)?;
        for slot in &mut reqs {
            let xfer = usbd_alloc_xfer(udev)?;
            *slot = Some(xfer.clone());
            usbd_alloc_buffer(&xfer, (isize * UGEN_NISORFRMS) as u32).ok()?;
            let sizes = MArray::new(M_USBDEV, M_WAITOK, UGEN_NISORFRMS, |_| isize as u16)?;
            usbd_setup_isoc_xfer(
                &xfer,
                pipe,
                Some(cb.clone()),
                sizes,
                USBD_NO_COPY | USBD_SHORT_XFER_OK,
                Some(ugen_isoc_rintr::<G>),
            );
        }
        Some(())
    })();
    if made.is_none() {
        // bad: implicit buffer free
        for x in reqs.iter_mut().filter_map(Option::take) {
            usbd_free_xfer(x);
        }
        return None;
    }
    Some(reqs)
}

/// `ugenclose`.
pub fn ugenclose<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    _mode: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let endpt = ugenendpoint(dev);
    // The C dereferences `cd_devs[unit]` (the module's Deviations).
    let (dv, sc) = ugen_lookup::<G>(dev).map_err(|_| Errno::EIO)?;

    if sc.dying() {
        return Err(Errno::EIO);
    }

    with_ref(&dv, &sc, || ugen_do_close(&sc, endpt, flag))
}

/// `ugen_do_close`.
pub fn ugen_do_close<G: ProcGlue>(sc: &Ugen<G>, endpt: usize, flag: i32) -> Result<(), Errno> {
    #[cfg(feature = "diagnostic")]
    if !sc.is_open(endpt) {
        printf(format_args!("ugenclose: not open\n"));
        return Err(Errno::EINVAL);
    }

    if endpt == usize::from(USB_CONTROL_ENDPOINT) {
        sc.is_open[endpt].store(false, Ordering::Release);
        return Ok(());
    }

    for dir in OUT..=IN {
        if flag & dir_flag(dir) != 0 {
            ugen_close_dir(sc, endpt, dir);
        }
    }
    sc.is_open[endpt].store(false, Ordering::Release);

    Ok(())
}

/// One direction of `ugen_do_close`: the pipe closed, then the queue or the transfers and
/// the ring given back.
fn ugen_close_dir<G: ProcGlue>(sc: &Ugen<G>, endpt: usize, dir: usize) {
    let sce = &sc.eps[endpt][dir];
    let (pipe, edesc, ring, reqs) = {
        let mut st = sce.st.lock();
        let Some(pipe) = st.pipe.take() else {
            return;
        };
        let reqs = core::mem::take(&mut st.isoreqs);
        (pipe, st.edesc, st.ring.take(), reqs)
    };

    usbd_close_pipe(pipe);

    match edesc.map(|e| ue_get_xfertype(e.bmAttributes)) {
        Some(UE_INTERRUPT) => {
            sce.q.ndflush(sce.q.c_cc.get());
            sce.q.clfree();
        }
        Some(UE_ISOCHRONOUS) => {
            for x in reqs.into_iter().flatten() {
                usbd_free_xfer(x);
            }
        }
        _ => {}
    }
    sce.avail.store(0, Ordering::Release);
    drop(ring);
}

/// The errno of a failed synchronous transfer, after clearing the endpoint's stall.
fn xfer_errno(pipe: &PipeRef, err: UsbdStatus) -> Errno {
    let _ = usbd_clear_endpoint_stall(pipe);
    if err == USBD_INTERRUPTED {
        Errno::EINTR
    } else if err == USBD_TIMEOUT {
        Errno::ETIMEDOUT
    } else {
        Errno::EIO
    }
}

/// `MSEC_TO_NSEC(sce->timeout)`.
fn timeout_nsec<G: ProcGlue>(sce: &UgenEndpoint<G>) -> u64 {
    u64::from(sce.timeout.load(Ordering::Acquire)) * 1_000_000
}

/// Block until `empty` is false (`IO_NDELAY`: `EWOULDBLOCK`), sleeping on the endpoint
/// with `wmesg` for its timeout; a timeout ends the wait with no error, a dying device with
/// `EIO`.
fn ugen_wait<G: ProcGlue>(
    sc: &Ugen<G>,
    sce: &UgenEndpoint<G>,
    flag: i32,
    wmesg: &'static str,
    empty: impl Fn() -> bool,
) -> Result<(), Errno> {
    let mut error = Ok(());
    while empty() {
        if flag & IO_NDELAY != 0 {
            return Err(Errno::EWOULDBLOCK);
        }
        sce.state.fetch_or(UGEN_ASLP, Ordering::AcqRel);
        // On the sleep queue before the data is looked at again: the C holds `splusb()`
        // across the test and the sleep.
        sleep_setup::<G>(sce.chan(), PZERO | PCATCH, wmesg);
        error = sleep_finish::<G>(timeout_nsec(sce), empty());
        sce.state.fetch_and(!UGEN_ASLP, Ordering::AcqRel);
        if sc.dying() {
            error = Err(Errno::EIO);
        }
        if error == Err(Errno::EWOULDBLOCK) {
            // timeout, return 0
            error = Ok(());
            break;
        }
        if error.is_err() {
            break;
        }
    }
    error
}

/// `ugen_do_read`.
pub fn ugen_do_read<G: ProcGlue>(
    sc: &Ugen<G>,
    endpt: usize,
    uio: &mut dyn UioMove,
    flag: i32,
) -> Result<(), Errno> {
    let sce = &sc.eps[endpt][IN];

    if sc.dying() {
        return Err(Errno::EIO);
    }

    if endpt == usize::from(USB_CONTROL_ENDPOINT) {
        return Err(Errno::ENODEV);
    }

    let (edesc, pipe) = {
        let st = sce.st.lock();
        (st.edesc, st.pipe.clone())
    };
    let Some(edesc) = edesc else {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("ugenread: no edesc\n"));
        return Err(Errno::EIO);
    };
    let Some(pipe) = pipe else {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("ugenread: no pipe\n"));
        return Err(Errno::EIO);
    };

    match ue_get_xfertype(edesc.bmAttributes) {
        UE_INTERRUPT => {
            // Block until activity occurred.
            let mut error = ugen_wait(sc, sce, flag, "ugenrintr", || sce.q.c_cc.get() == 0);

            // Transfer as many chunks as possible.
            let mut buffer = [0u8; UGEN_CHUNK];
            while sce.q.c_cc.get() > 0 && uio.resid() > 0 && error.is_ok() {
                let cc = usize::try_from(sce.q.c_cc.get()).unwrap_or(0);
                let n = cc.min(uio.resid()).min(buffer.len());

                // Remove a small chunk from the input queue.
                let n = sce.q.q_to_b(&mut buffer[..n]);

                // Copy the data to the user process.
                error = uio.uiomove(&mut buffer[..n]);
            }
            error
        }
        UE_BULK => {
            let Some(udev) = sc.udev() else {
                return Err(Errno::EIO);
            };
            let Some(xfer) = usbd_alloc_xfer(udev) else {
                return Err(Errno::ENOMEM);
            };
            let mut flags = USBD_SYNCHRONOUS;
            if sce.state.load(Ordering::Acquire) & UGEN_SHORT_OK != 0 {
                flags |= USBD_SHORT_XFER_OK;
            }
            let timeout = sce.timeout.load(Ordering::Acquire);
            if timeout == 0 {
                flags |= USBD_CATCH;
            }
            let mut buf = [0u8; UGEN_BBSIZE];
            let mut error = Ok(());
            loop {
                let n = UGEN_BBSIZE.min(uio.resid());
                if n == 0 {
                    break;
                }
                usbd_setup_xfer(&xfer, &pipe, None, n as u32, flags, timeout, None);
                let err = usbd_transfer(&xfer);
                if err.is_err() {
                    error = Err(xfer_errno(&pipe, err));
                    break;
                }
                let tn = (xfer.actlen.get() as usize).min(n);
                let tn = usbd_xfer_copy_out(&xfer, 0, &mut buf[..tn]);
                error = uio.uiomove(&mut buf[..tn]);
                if error.is_err() || tn < n {
                    break;
                }
            }
            usbd_free_xfer(xfer);
            error
        }
        UE_ISOCHRONOUS => {
            let mut error = ugen_wait(sc, sce, flag, "ugenriso", || {
                sce.avail.load(Ordering::Acquire) == 0
            });

            let mut buf = [0u8; UGEN_BBSIZE];
            while error.is_ok() && uio.resid() > 0 {
                // One chunk out of the ring (the module's Redesign).
                let (cur, n) = {
                    let st = sce.st.lock();
                    let Some(ring) = st.ring.as_ref() else {
                        break;
                    };
                    let (cur, fill, limit) = (st.cur, st.fill, ring.len());
                    if cur == fill {
                        break;
                    }
                    let n = if fill > cur { fill - cur } else { limit - cur };
                    let n = n.min(uio.resid()).min(buf.len());
                    buf[..n].copy_from_slice(&ring[cur..cur + n]);
                    (cur, n)
                };

                // Copy the data to the user process.
                error = uio.uiomove(&mut buf[..n]);
                if error.is_err() {
                    break;
                }
                let mut st = sce.st.lock();
                let limit = st.ring.as_ref().map_or(0, |r| r.len());
                // Unless the callback dropped the oldest data meanwhile.
                if st.cur == cur && limit != 0 {
                    let next = cur + n;
                    st.cur = if next >= limit { 0 } else { next };
                    sce.avail
                        .store(ring_avail(st.cur, st.fill, limit), Ordering::Release);
                }
            }
            error
        }
        _ => Err(Errno::ENXIO),
    }
}

/// The bytes a ring of `limit` holds from `cur` to `fill`.
const fn ring_avail(cur: usize, fill: usize, limit: usize) -> usize {
    if cur <= fill {
        fill - cur
    } else {
        (limit - cur) + fill
    }
}

/// The reference the entry points hold (`sc_refcnt++`), given back with the detach's wakeup
/// when it is the last (`--sc_refcnt < 0`).
fn with_ref<G: ProcGlue, R>(dv: &DevRef, sc: &Ugen<G>, f: impl FnOnce() -> R) -> R {
    sc.refcnt.fetch_add(1, Ordering::AcqRel);
    let r = f();
    if sc.refcnt.fetch_sub(1, Ordering::AcqRel) - 1 < 0 {
        usb_detach_wakeup(dv);
    }
    r
}

/// `ugenread`.
pub fn ugenread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let endpt = ugenendpoint(dev);
    let (dv, sc) = ugen_lookup::<G>(dev)?;
    with_ref(&dv, &sc, || ugen_do_read(&sc, endpt, uio, flag))
}

/// `ugen_do_write`.
pub fn ugen_do_write<G: ProcGlue>(
    sc: &Ugen<G>,
    endpt: usize,
    uio: &mut dyn UioMove,
    _flag: i32,
) -> Result<(), Errno> {
    let sce = &sc.eps[endpt][OUT];

    if sc.dying() {
        return Err(Errno::EIO);
    }

    if endpt == usize::from(USB_CONTROL_ENDPOINT) {
        return Err(Errno::ENODEV);
    }

    let (edesc, pipe) = {
        let st = sce.st.lock();
        (st.edesc, st.pipe.clone())
    };
    let Some(edesc) = edesc else {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("ugenwrite: no edesc\n"));
        return Err(Errno::EIO);
    };
    let Some(pipe) = pipe else {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("ugenwrite: no pipe\n"));
        return Err(Errno::EIO);
    };
    let mut flags = USBD_SYNCHRONOUS;
    let timeout = sce.timeout.load(Ordering::Acquire);
    if timeout == 0 {
        flags |= USBD_CATCH;
    }

    let chunk = match ue_get_xfertype(edesc.bmAttributes) {
        UE_BULK => UGEN_BBSIZE,
        // Cut to the buffer (the module's Deviations).
        UE_INTERRUPT => usize::from(ugetw(edesc.wMaxPacketSize)).min(UGEN_BBSIZE),
        _ => return Err(Errno::ENXIO),
    };
    let Some(xfer) = sc.udev().and_then(usbd_alloc_xfer) else {
        return Err(Errno::EIO);
    };
    let mut buf = [0u8; UGEN_BBSIZE];
    let mut error = Ok(());
    loop {
        let n = chunk.min(uio.resid());
        if n == 0 {
            break;
        }
        error = uio.uiomove(&mut buf[..n]);
        if error.is_err() {
            break;
        }
        usbd_setup_xfer(&xfer, &pipe, None, n as u32, flags, timeout, None);
        if usbd_xfer_copy_in(&xfer, 0, &buf[..n]).is_err() {
            error = Err(Errno::EIO);
            break;
        }
        let err = usbd_transfer(&xfer);
        if err.is_err() {
            error = Err(xfer_errno(&pipe, err));
            break;
        }
    }
    usbd_free_xfer(xfer);
    error
}

/// `ugenwrite`.
pub fn ugenwrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let endpt = ugenendpoint(dev);
    let (dv, sc) = ugen_lookup::<G>(dev)?;
    with_ref(&dv, &sc, || ugen_do_write(&sc, endpt, uio, flag))
}

/// `ugen_detach`: every pipe aborted, the readers woken and waited for, the vnodes of the
/// open instances gone, the endpoints still open closed, the knotes invalidated.
pub fn ugen_detach<G: ProcGlue>(dev: &DevRef, sc: &Ugen<G>, _flags: i32) -> Result<(), Errno> {
    // Abort all pipes. Causes processes waiting for transfer to wake.
    for sce in sc.eps.iter().flatten() {
        if let Some(p) = sce.pipe() {
            usbd_abort_pipe(&p);
        }
    }

    if sc.refcnt.fetch_sub(1, Ordering::AcqRel) > 0 {
        // Wake everyone
        for ends in sc.eps.iter() {
            wakeup_all::<G>(ends[IN].chan());
        }
        // Wait for processes to go away.
        usb_detach_wait(dev);
    }

    // locate the major number
    let maj = try_devsw::<G>().map_or(0, |sw| {
        chr_major_of::<G, UgenDev<G>>().unwrap_or_else(|| sw.nchrdev())
    });

    // Nuke the vnodes for any open instances (calls close).
    let mn = u32::try_from(dev.unit()).unwrap_or(0) * USB_MAX_ENDPOINTS as u32;
    vdevgone::<G>(maj, mn, mn + USB_MAX_ENDPOINTS as u32 - 1, VCHR);

    for endptno in 0..USB_MAX_ENDPOINTS {
        if sc.is_open(endptno) {
            let _ = ugen_do_close(sc, endptno, FREAD | FWRITE);
        }

        // ugenkqfilter() always uses IN.
        sc.eps[endptno][IN].rsel.si_note.invalidate();
    }
    Ok(())
}

/// The endpoint of a callback's argument.
fn cb_of<G: ProcGlue>(priv_: Option<&AnyArc>) -> Option<&UgenCb<G>> {
    priv_.and_then(|a| a.downcast_ref::<UgenCb<G>>())
}

/// `ugenintr`: an interrupt-in transfer completed: queue its data and wake the readers.
pub fn ugenintr<G: ProcGlue>(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    if status == USBD_CANCELLED {
        return;
    }
    let Some(cb) = cb_of::<G>(priv_) else {
        return;
    };
    let sce = cb.ep();

    if status != USBD_NORMAL_COMPLETION {
        if status == USBD_STALLED
            && let Some(p) = sce.pipe()
        {
            let _ = usbd_clear_endpoint_stall_async(&p);
        }
        return;
    }

    // The transfer's buffer into the queue, a chunk at a time (the module's Redesign).
    let count = xfer.actlen.get() as usize;
    let mut chunk = [0u8; UGEN_CHUNK];
    let mut off = 0;
    while off < count {
        let want = (count - off).min(chunk.len());
        let n = usbd_xfer_copy_out(xfer, off, &mut chunk[..want]);
        if n == 0 {
            break;
        }
        let _ = sce.q.b_to_q(&chunk[..n]);
        off += n;
    }

    sce.wake();
    selwakeup(&sce.rsel);
}

/// The ring part of `ugen_isoc_rintr`: drop the oldest data if `count` bytes do not fit,
/// then append the frames (`sizes[i]` bytes each, cut to `isize`, read by `src` from offset
/// `isize * i` of the transfer's buffer) at `fill`. Returns the new `(cur, fill)`.
pub fn isoc_ring_put(
    ring: &mut [u8],
    mut cur: usize,
    mut fill: usize,
    count: usize,
    isize: usize,
    sizes: &[u16],
    mut src: impl FnMut(usize, &mut [u8]),
) -> (usize, usize) {
    let limit = ring.len();
    if limit == 0 {
        return (cur, fill);
    }

    // throw away oldest input if the buffer is full
    if fill < cur && cur <= fill + count {
        cur += count;
        if cur >= limit {
            // The C has `ibuf + (limit - cur)`, which points before the buffer.
            cur -= limit;
        }
    }

    for (i, &size) in sizes.iter().enumerate() {
        let mut actlen = usize::from(size).min(isize);
        let mut at = isize * i;

        // copy data to buffer
        while actlen > 0 {
            let n = actlen.min(limit - fill);
            src(at, &mut ring[fill..fill + n]);

            at += n;
            actlen -= n;
            fill += n;
            if fill == limit {
                fill = 0;
            }
        }
    }
    (cur, fill)
}

/// `ugen_isoc_rintr`: an isochronous transfer completed: copy its frames into the ring and
/// start the transfer again.
pub fn ugen_isoc_rintr<G: ProcGlue>(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    // Return if we are aborting.
    if status == USBD_CANCELLED {
        return;
    }
    let Some(cb) = cb_of::<G>(priv_) else {
        return;
    };
    let sce = cb.ep();

    let count = xfer.actlen.get() as usize;
    // The frame lengths the controller wrote, reused for the next transfer.
    let Some(mut sizes) = xfer.owned.lock().frlengths.take() else {
        return;
    };

    let (pipe, isize) = {
        let mut guard = sce.st.lock();
        let st = &mut *guard;
        let (Some(edesc), Some(pipe), Some(ring)) = (st.edesc, st.pipe.clone(), st.ring.as_mut())
        else {
            return;
        };
        let isize = usize::from(ugetw(edesc.wMaxPacketSize));
        let (cur, fill) = isoc_ring_put(ring, st.cur, st.fill, count, isize, &sizes, |at, dst| {
            usbd_xfer_copy_out(xfer, at, dst);
        });
        st.cur = cur;
        st.fill = fill;
        sce.avail
            .store(ring_avail(cur, fill, ring.len()), Ordering::Release);
        (pipe, isize)
    };

    // setup size for next transfer
    sizes.fill(isize as u16);
    usbd_setup_isoc_xfer(
        xfer,
        &pipe,
        priv_.cloned(),
        sizes,
        USBD_NO_COPY | USBD_SHORT_XFER_OK,
        Some(ugen_isoc_rintr::<G>),
    );
    let _ = usbd_transfer(xfer);

    sce.wake();
    selwakeup(&sce.rsel);
}

/// `ugen_set_interface`: select alternate setting `altno` of interface `ifaceno` and
/// record its endpoints.
pub fn ugen_set_interface<G: ProcGlue>(sc: &Ugen<G>, ifaceno: i32, altno: i32) -> UsbdStatus {
    let Some(dev) = sc.udev() else {
        return USBD_INVAL;
    };
    let Some(cdesc) = config_header(dev) else {
        return USBD_INVAL;
    };
    let Ok(index) = u8::try_from(ifaceno) else {
        return USBD_INVAL;
    };
    if index >= cdesc.bNumInterfaces || usbd_iface_claimed(dev, usize::from(index)) {
        return USBD_INVAL;
    }

    let iface = match usbd_device2interface_handle(dev, index) {
        Ok(i) => i,
        Err(err) => return err,
    };
    record_endpoints(sc, &iface, false);

    // Try to change setting, if this fails put back the descriptors.
    let err = usbd_set_interface(&iface, altno);

    record_endpoints(sc, &iface, true);
    err
}

/// `ugen_get_alt_index`: -1 when there is no such interface.
pub fn ugen_get_alt_index<G: ProcGlue>(sc: &Ugen<G>, ifaceno: i32) -> i32 {
    match sc
        .udev()
        .map(|d| usbd_device2interface_handle(d, ifaceno as u8))
    {
        Some(Ok(iface)) => usbd_get_interface_altindex(&iface),
        _ => -1,
    }
}

/// `usbd_get_cdesc(dev, index)` as a configuration's bytes (`M_TEMP`), for the walks of
/// `usbd_find_idesc` and `usbd_get_no_alts`.
fn cdesc_bytes(dev: &DeviceRef, index: i32) -> Option<MArray<AtomicU8>> {
    let cd = usbd_get_cdesc(dev, index)?;
    MArray::new(M_TEMP, M_WAITOK, cd.len(), |i| AtomicU8::new(cd[i]))
}

/// The argument of an ioctl, `EINVAL` when the buffer is too short for it.
fn arg<T: sysdefs::base::pod::AbiPod>(addr: &[u8]) -> Result<T, Errno> {
    pod_from_bytes::<T>(addr).ok_or(Errno::EINVAL)
}

/// The answer of an ioctl written back into its argument.
fn ret<T: sysdefs::base::pod::AbiPod>(addr: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod_to_bytes(v, addr) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `ugen_do_ioctl`.
pub fn ugen_do_ioctl<G: ProcGlue>(
    sc: &Ugen<G>,
    endpt: usize,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
) -> Result<(), Errno> {
    if sc.dying() {
        return Err(Errno::EIO);
    }
    let Some(dev) = sc.udev() else {
        return Err(Errno::EIO);
    };

    match cmd {
        USB_SET_SHORT_XFER => {
            if endpt == usize::from(USB_CONTROL_ENDPOINT) {
                return Err(Errno::EINVAL);
            }
            // This flag only affects read
            let sce = &sc.eps[endpt][IN];
            if sce.pipe().is_none() {
                return Err(Errno::EINVAL);
            }
            if arg::<i32>(addr)? != 0 {
                sce.state.fetch_or(UGEN_SHORT_OK, Ordering::AcqRel);
            } else {
                sce.state.fetch_and(!UGEN_SHORT_OK, Ordering::AcqRel);
            }
            return Ok(());
        }
        USB_SET_TIMEOUT => {
            let t = arg::<i32>(addr)? as u32;
            sc.eps[endpt][IN].timeout.store(t, Ordering::Release);
            sc.eps[endpt][OUT].timeout.store(t, Ordering::Release);
            return Ok(());
        }
        _ => {}
    }

    if endpt != usize::from(USB_CONTROL_ENDPOINT) {
        return Err(Errno::EINVAL);
    }

    match cmd {
        // USB_SETDEBUG: UGEN_DEBUG only.
        USB_GET_CONFIG => {
            let mut conf: u8 = 0;
            if usbd_get_config(dev, &mut conf).is_err() {
                return Err(Errno::EIO);
            }
            ret(addr, &i32::from(conf))
        }
        USB_SET_CONFIG => {
            if flag & FWRITE == 0 {
                return Err(Errno::EPERM);
            }
            let err = ugen_set_config(sc, arg::<i32>(addr)?);
            if err == USBD_NORMAL_COMPLETION {
                Ok(())
            } else if err == USBD_IN_USE {
                Err(Errno::EBUSY)
            } else {
                Err(Errno::EIO)
            }
        }
        USB_GET_ALTINTERFACE => {
            let mut ai: UsbAltInterface = arg(addr)?;
            let Ok(iface) = usbd_device2interface_handle(dev, ai.uai_interface_index as u8) else {
                return Err(Errno::EINVAL);
            };
            let Some(idesc) = usbd_get_interface_descriptor(&iface) else {
                return Err(Errno::EIO);
            };
            ai.uai_alt_no = i32::from(idesc.bAlternateSetting);
            ret(addr, &ai)
        }
        USB_SET_ALTINTERFACE => {
            if flag & FWRITE == 0 {
                return Err(Errno::EPERM);
            }
            let ai: UsbAltInterface = arg(addr)?;
            if usbd_device2interface_handle(dev, ai.uai_interface_index as u8).is_err() {
                return Err(Errno::EINVAL);
            }
            if ugen_set_interface(sc, ai.uai_interface_index, ai.uai_alt_no).is_err() {
                return Err(Errno::EINVAL);
            }
            Ok(())
        }
        USB_GET_NO_ALT => {
            let mut ai: UsbAltInterface = arg(addr)?;
            let Some(cd) = cdesc_bytes(dev, ai.uai_config_index) else {
                return Err(Errno::EINVAL);
            };
            let Some(idesc) = usbd_find_idesc(&cd, ai.uai_interface_index, 0)
                .and_then(|at| cdesc_at::<UsbInterfaceDescriptor>(&cd, at))
            else {
                return Err(Errno::EINVAL);
            };
            ai.uai_alt_no = usbd_get_no_alts(&cd, i32::from(idesc.bInterfaceNumber));
            ret(addr, &ai)
        }
        USB_GET_DEVICE_DESC => ret(addr, &usbd_get_device_descriptor(dev)),
        USB_GET_CONFIG_DESC => {
            let mut cd: UsbConfigDesc = arg(addr)?;
            let Some(cdesc) = usbd_get_cdesc(dev, cd.ucd_config_index) else {
                return Err(Errno::EINVAL);
            };
            let Some(desc) = hal::mem::pod::at::<UsbConfigDescriptor>(&cdesc, 0) else {
                return Err(Errno::EINVAL);
            };
            cd.ucd_desc = desc;
            ret(addr, &cd)
        }
        USB_GET_INTERFACE_DESC => {
            let mut id: UsbInterfaceDesc = arg(addr)?;
            let Some(cd) = cdesc_bytes(dev, id.uid_config_index) else {
                return Err(Errno::EINVAL);
            };
            let alt = alt_index(
                sc,
                id.uid_config_index,
                id.uid_alt_index,
                id.uid_interface_index,
            );
            let Some(idesc) = usbd_find_idesc(&cd, id.uid_interface_index, alt)
                .and_then(|at| cdesc_at::<UsbInterfaceDescriptor>(&cd, at))
            else {
                return Err(Errno::EINVAL);
            };
            id.uid_desc = idesc;
            ret(addr, &id)
        }
        USB_GET_ENDPOINT_DESC => {
            let mut ed: UsbEndpointDesc = arg(addr)?;
            let Some(cd) = cdesc_bytes(dev, ed.ued_config_index) else {
                return Err(Errno::EINVAL);
            };
            let alt = alt_index(
                sc,
                ed.ued_config_index,
                ed.ued_alt_index,
                ed.ued_interface_index,
            );
            let Some(edesc) =
                usbd_find_edesc(&cd, ed.ued_interface_index, alt, ed.ued_endpoint_index)
                    .and_then(|at| cdesc_at::<UsbEndpointDescriptor>(&cd, at))
            else {
                return Err(Errno::EINVAL);
            };
            ed.ued_desc = edesc;
            ret(addr, &ed)
        }
        USB_GET_FULL_DESC => {
            let fd: UsbFullDesc = arg(addr)?;
            let Some(cdesc) = usbd_get_cdesc(dev, fd.ufd_config_index) else {
                return Err(Errno::EINVAL);
            };
            let len = cdesc.len().min(fd.ufd_size as usize);
            UserPtr::<u8>::new(fd.ufd_data).copyout_slice(&cdesc[..len])
        }
        USB_DO_REQUEST => {
            let mut ur: UsbCtlRequest = arg(addr)?;
            let r = ugen_do_request(sc, endpt, dev, &mut ur, flag);
            ret(addr, &ur)?;
            r
        }
        USB_GET_DEVICEINFO => {
            let mut di: UsbDeviceInfo = arg(addr)?;
            usbd_fill_deviceinfo(dev, &mut di);
            ret(addr, &di)
        }
        _ => Err(Errno::EINVAL),
    }
}

/// The alternate index the descriptor ioctls look in: the interface's current one when both
/// indexes say "current", cut to a byte as the C's `u_int8_t alt`.
fn alt_index<G: ProcGlue>(sc: &Ugen<G>, config: i32, alt: i32, iface: i32) -> i32 {
    let alt = if config == USB_CURRENT_CONFIG_INDEX && alt == USB_CURRENT_ALT_INDEX {
        ugen_get_alt_index(sc, iface)
    } else {
        alt
    };
    i32::from(alt as u8)
}

/// `USB_DO_REQUEST`: the control request `ur` sent to the device, its data copied in from
/// `ucr_data` first (an OUT request) or out to it after (an IN one, as many bytes as moved),
/// with the timeout of the endpoint's input direction.
fn ugen_do_request<G: ProcGlue>(
    sc: &Ugen<G>,
    endpt: usize,
    dev: &DeviceRef,
    ur: &mut UsbCtlRequest,
    flag: i32,
) -> Result<(), Errno> {
    let len = usize::from(ugetw(ur.ucr_request.wLength));

    if flag & FWRITE == 0 {
        return Err(Errno::EPERM);
    }
    // Avoid requests that would damage the bus integrity.
    let rq = ur.ucr_request;
    if (rq.bmRequestType == UT_WRITE_DEVICE
        && (rq.bRequest == UR_SET_ADDRESS || rq.bRequest == UR_SET_CONFIG))
        || (rq.bmRequestType == UT_WRITE_INTERFACE && rq.bRequest == UR_SET_INTERFACE)
    {
        return Err(Errno::EINVAL);
    }

    if len > 32767 {
        return Err(Errno::EINVAL);
    }
    let read = rq.bmRequestType & UT_READ != 0;
    let udata = UserPtr::<u8>::new(ur.ucr_data);
    let mut buf: Vec<u8> = Vec::new();
    if len != 0 {
        // The C's malloc(M_NOWAIT).
        if buf.try_reserve_exact(len).is_err() {
            return Err(Errno::ENOMEM);
        }
        // Zeroed: a read with USBD_NO_COPY (the caller's ucr_flags) leaves it unfilled, and
        // the C copies its uninitialised M_TEMP block out then; here zeros (row 230).
        buf.resize(len, 0);
        if !read {
            udata.copyin_slice(&mut buf)?;
        }
    }
    let timeout = sc.eps[endpt][IN].timeout.load(Ordering::Acquire);
    let err = usbd_do_request_flags(
        dev,
        &rq,
        &mut buf,
        ur.ucr_flags as u16,
        Some(&mut ur.ucr_actlen),
        timeout,
    );
    if err.is_err() {
        return Err(Errno::EIO);
    }
    // Only if USBD_SHORT_XFER_OK is set.
    let mlen = len.min(usize::try_from(ur.ucr_actlen).unwrap_or(0));
    if mlen != 0 && read {
        udata.copyout_slice(&buf[..mlen])?;
    }
    Ok(())
}

/// `ugenioctl`.
pub fn ugenioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    let endpt = ugenendpoint(dev);
    let (dv, sc) = ugen_lookup::<G>(dev)?;
    with_ref(&dv, &sc, || ugen_do_ioctl(&sc, endpt, cmd, addr, flag))
}

/// The read filter of an interrupt endpoint's knote (`ugenread_intr_filtops`).
struct UgenReadIntr;

/// The read filter of an isochronous endpoint's knote (`ugenread_isoc_filtops`).
struct UgenReadIsoc;

/// `kn->kn_hook` of a ugen knote: its endpoint.
fn kn_ugen<G: ProcGlue>(kn: &Knote<G>) -> &UgenEndpoint<G> {
    match kn.hook_shared::<UgenCb<G>>() {
        Some(cb) => cb.ep(),
        None => kpanic(format_args!("knote {kn:p}: no ugen")),
    }
}

/// `filt_ugenrdetach`.
fn filt_ugenrdetach<G: ProcGlue>(kn: &Knote<G>) {
    kn_ugen(kn).rsel.si_note.remove(kn);
}

impl<G: ProcGlue> Filter<G> for UgenReadIntr {
    const FLAGS: i32 = FILTEROP_ISFD;

    fn detach(kn: &Knote<G>) {
        filt_ugenrdetach(kn);
    }

    /// `filt_ugenread_intr`: readable when the clist holds data; its size is the data.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let sce = kn_ugen(kn);

        kn.kn_data().set(i64::from(sce.q.c_cc.get()));
        kn.kn_data().get() > 0
    }
}

impl<G: ProcGlue> Filter<G> for UgenReadIsoc {
    const FLAGS: i32 = FILTEROP_ISFD;

    fn detach(kn: &Knote<G>) {
        filt_ugenrdetach(kn);
    }

    /// `filt_ugenread_isoc`: readable when the ring holds data; its size is the data.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let avail = kn_ugen(kn).avail.load(Ordering::Acquire);

        if avail == 0 {
            return false;
        }
        kn.kn_data().set(avail as i64);
        true
    }
}

/// `ugenkqfilter`.
pub fn ugenkqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let endpt = ugenendpoint(dev);
    let (_dv, sc) = ugen_lookup::<G>(dev)?;

    if sc.dying() {
        return Err(Errno::ENXIO);
    }

    // XXX always IN
    let sce = &sc.eps[endpt][IN];
    let Some(edesc) = sce.edesc() else {
        // The C dereferences NULL (the module's Deviations).
        return Err(Errno::EINVAL);
    };

    let xfertype = ue_get_xfertype(edesc.bmAttributes);
    match kn.kn_filter().get() {
        EVFILT_READ => match xfertype {
            UE_INTERRUPT => kn.kn_fop.set(Some(&UgenEndpoint::<G>::INTR_FILTOPS)),
            UE_ISOCHRONOUS => kn.kn_fop.set(Some(&UgenEndpoint::<G>::ISOC_FILTOPS)),
            // We have no easy way of determining if a read will yield any data or a write
            // will happen.
            UE_BULK => return seltrue_kqfilter::<G>(kn),
            _ => return Err(Errno::EINVAL),
        },
        EVFILT_WRITE => match xfertype {
            // We have no easy way of determining if a read will yield any data or a write
            // will happen.
            UE_BULK => return seltrue_kqfilter::<G>(kn),
            // XXX poll doesn't support this (UE_INTERRUPT, UE_ISOCHRONOUS); nor any other
            // type.
            _ => return Err(Errno::EINVAL),
        },
        _ => return Err(Errno::EINVAL),
    }

    // kn->kn_hook = sce
    let Some(cb) = UgenCb::make(&sc, endpt) else {
        return Err(Errno::ENOMEM);
    };
    if kn.set_hook_shared(cb).is_err() {
        kpanic(format_args!("ugenkqfilter: knote {kn:p} has a hook"));
    }
    sce.rsel.si_note.insert(kn);

    Ok(())
}

/// `ugen_clear_iface_eps`: clear the halt feature of the bulk and interrupt endpoints of
/// `iface`, when no endpoint is open.
pub fn ugen_clear_iface_eps<G: ProcGlue>(sc: &Ugen<G>, iface: &UsbdInterface) {
    // Only clear interface endpoints when none are in use.
    if (0..USB_MAX_ENDPOINTS).any(|i| i != usize::from(USB_CONTROL_ENDPOINT) && sc.is_open(i)) {
        return;
    }
    let Some(dev) = sc.udev() else {
        return;
    };

    let bad = || {
        printf(format_args!(
            "ugen_clear_iface_eps: clear endpoints failed!\n"
        ));
    };
    let Some(id) = usbd_get_interface_descriptor(iface) else {
        bad();
        return;
    };

    for i in 0..id.bNumEndpoints {
        let Some(ed) = usbd_interface2endpoint_descriptor(iface, i) else {
            bad();
            return;
        };

        let xfertype = ue_get_xfertype(ed.bmAttributes);
        if (xfertype == UE_BULK || xfertype == UE_INTERRUPT)
            && usbd_clear_endpoint_feature(
                dev,
                i32::from(ed.bEndpointAddress),
                i32::from(UF_ENDPOINT_HALT),
            )
            .is_err()
        {
            bad();
            return;
        }
    }
}

impl<G: ProcGlue> CharDevice<G> for UgenDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        ugenopen::<G>(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        ugenclose::<G>(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ugenread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ugenwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ugenioctl::<G>(dev, cmd, data, fflag, p)
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        ugenkqfilter::<G>(dev, kn)
    }
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // ugen(4) over the USB test double: the minor number's fields, the isochronous ring, the
    // attach (configuration index 0 set, the endpoints recorded), the open and close table,
    // the interrupt queue and its filter, the bulk transfers, the isochronous ring fed by its
    // transfers, the back-out of a failed open, the ioctls and the detach.

    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use std::sync::MutexGuard;

    use sysdefs::base::types::makedev;
    use sysdefs::dev::usb::usb::{
        UDESC_CONFIG, UDESC_ENDPOINT, UDESC_INTERFACE, UR_GET_CONFIG, UR_GET_DESCRIPTOR,
        UT_READ_DEVICE, UT_WRITE_VENDOR_DEVICE, UsbDeviceDescriptor, UsbDeviceRequest, usetw,
    };

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::autoconf::{config_detach, config_found_sm};
    use crate::dev::device::{Aux, DETACH_FORCE, FSTATE_STAR, Typed};
    use crate::dev::usb::usbdi::fake_hc::{
        self, Answer, Attached, COMPLETE, Event, FakeHc, HOLD, XFER_POOL_EMPTY, attach, serialize,
    };
    use crate::file::event::tests::{Kg, new_kqueue, setup};
    use crate::file::event::{test_knote, test_knote_drop};
    use crate::testutil::{USER_BASE, user_bytes};
    use sysdefs::file::event::EVFILT_TIMER;

    /// The rows' ugen.
    static UGEN: Typed<UgenDriver<Kg>> = Typed::NEW;

    /// The test device's configuration (value 1, bus powered, no power asked): interface 0
    /// in setting 0 with interrupt-in 1, bulk 2 both ways, bulk-out 3 beside isochronous-in
    /// 3, and interrupt-out 4; setting 1 with bulk-in 1 alone.
    #[rustfmt::skip]
    const CDESC: [u8; 76] = [
        9, UDESC_CONFIG, 76, 0, 1, 1, 0, 0x80, 0,
        9, UDESC_INTERFACE, 0, 0, 6, 0xff, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_INTERRUPT, 8, 0, 10,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x82, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x03, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x83, UE_ISOCHRONOUS, 8, 0, 1,
        7, UDESC_ENDPOINT, 0x04, UE_INTERRUPT, 8, 0, 10,
        9, UDESC_INTERFACE, 0, 1, 1, 0xff, 0, 0, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 64, 0, 0,
    ];

    /// Where the requests' data goes in the user double (`hal`'s host copy).
    const UDATA: usize = USER_BASE + 0xf000;

    /// The device model: configuration 0 is [`CDESC`], `GET_CONFIG` says 1, any other read
    /// answers 0x5a bytes, any write is taken.
    fn answer() -> Answer {
        Box::new(|_addr, req| {
            let value = ugetw(req.wValue);
            if req.bmRequestType == UT_READ_DEVICE && req.bRequest == UR_GET_DESCRIPTOR {
                if (value >> 8) as u8 == UDESC_CONFIG {
                    return if value & 0xff == 0 {
                        Ok(CDESC.to_vec())
                    } else {
                        Err(USBD_STALLED)
                    };
                }
            }
            if req.bmRequestType == UT_READ_DEVICE && req.bRequest == UR_GET_CONFIG {
                return Ok(vec![1]);
            }
            if req.bmRequestType & UT_READ != 0 {
                Ok(vec![0x5a; usize::from(ugetw(req.wLength))])
            } else {
                Ok(Vec::new())
            }
        })
    }

    /// A device on a bus of the test double, ugen(4) attached to it.
    struct TestUgen {
        hc: &'static FakeHc,
        a: Attached,
        dev: Option<DevRef>,
        _m: MutexGuard<'static, ()>,
        _s: MutexGuard<'static, ()>,
    }

    impl TestUgen {
        /// The device, its configuration set by ugen's attach; `secondary`: another driver
        /// already uses it.
        fn make() -> Self {
            let s = serialize();
            let hc = FakeHc::make();
            let a = attach(hc);
            hc.set_answer(answer());
            let (m, top) = crate::dev::usb::usb_subr::tests::root();
            add_row(row_loc(&UGEN, &[0], &[], 0, FSTATE_STAR, 0));
            XFER_POOL_EMPTY.store(false, Ordering::Relaxed);
            let uaa = UsbAttachArg {
                port: 1,
                configno: -1,
                ifaceno: -1,
                vendor: 0x1234,
                product: 0x5678,
                release: 0,
                device: a.dev.clone(),
                iface: None,
                usegeneric: 1,
                config: None,
                cookie: 0,
            };
            assert_eq!(ugen_match(&uaa), UMATCH_GENERIC);
            assert_eq!(
                ugen_match(&UsbAttachArg {
                    usegeneric: 0,
                    device: a.dev.clone(),
                    iface: None,
                    config: None,
                    ..uaa
                }),
                UMATCH_NONE
            );
            hal::sync::klock::kernel_lock();
            let dev = config_found_sm(&top, &Aux::Typed(&uaa), None, None);
            hal::sync::klock::kernel_unlock();
            assert!(dev.is_some(), "ugen attached");
            fake_hc::take_log();
            Self {
                hc,
                a,
                dev,
                _m: m,
                _s: s,
            }
        }

        /// The device number of endpoint `endpt` of the unit.
        fn devno(&self, endpt: u32) -> Dev {
            let unit = self.dev.as_ref().expect("dev").unit() as u32;
            makedev(63, (unit << 4) | endpt)
        }

        /// The softc.
        fn sc(&self) -> MArc<Ugen<Kg>> {
            ugen_lookup::<Kg>(self.devno(0)).expect("ugen").1
        }

        /// ugen detached.
        fn detach(&mut self) {
            let dev = self.dev.take().expect("dev");
            hal::sync::klock::kernel_lock();
            assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
            hal::sync::klock::kernel_unlock();
        }
    }

    /// A uio moving at most `room` bytes: a read's destination or a write's `src`.
    struct Io {
        room: usize,
        src: Vec<u8>,
        got: Vec<u8>,
        write: bool,
    }

    impl Io {
        fn read(room: usize) -> Self {
            Self {
                room,
                src: Vec::new(),
                got: Vec::new(),
                write: false,
            }
        }

        fn write(src: &[u8]) -> Self {
            Self {
                room: src.len(),
                src: src.to_vec(),
                got: Vec::new(),
                write: true,
            }
        }
    }

    impl UioMove for Io {
        fn resid(&self) -> usize {
            self.room
        }

        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.room);
            if self.write {
                let done = self.src.len() - self.room;
                buf[..n].copy_from_slice(&self.src[done..done + n]);
            } else {
                self.got.extend_from_slice(&buf[..n]);
            }
            self.room -= n;
            Ok(())
        }

        fn nonblock(&self) -> bool {
            false
        }

        fn is_write(&self) -> bool {
            self.write
        }

        fn set_resid(&mut self, resid: usize) {
            self.room = resid;
        }
    }

    /// The bytes of an ioctl argument.
    fn bytes<T: sysdefs::base::pod::AbiPod>(v: &T) -> Vec<u8> {
        let mut b = vec![0u8; size_of::<T>()];
        assert!(pod_to_bytes(v, &mut b));
        b
    }

    /// An ioctl argument read back.
    fn back<T: sysdefs::base::pod::AbiPod>(b: &[u8]) -> T {
        pod_from_bytes(b).expect("short")
    }

    /// The `Start` events of the log, emptied.
    fn starts() -> usize {
        fake_hc::take_log()
            .iter()
            .filter(|e| matches!(e, Event::Start(_)))
            .count()
    }

    #[test]
    fn minor_is_unit_and_endpoint() {
        let dev = makedev(63, (3 << 4) | 5);
        assert_eq!(ugenunit(dev), 3);
        assert_eq!(ugenendpoint(dev), 5);
        assert_eq!(ugenunit(makedev(63, 0x1f0)), 0xf, "the unit is 4 bits");
        assert_eq!(
            ugenendpoint(makedev(63, 0)),
            0,
            "/dev/ugen0.00 is the control pipe"
        );
    }

    /// `src` over a transfer buffer `dma`.
    fn from(dma: &[u8]) -> impl FnMut(usize, &mut [u8]) + '_ {
        |at, dst| dst.copy_from_slice(&dma[at..at + dst.len()])
    }

    #[test]
    fn the_ring_appends_frames() {
        let mut ring = vec![0u8; 8];
        // two frames of 3 and 2 bytes out of 4-byte slots
        let dma = [1, 2, 3, 0, 4, 5, 0, 0];
        let (cur, fill) = isoc_ring_put(&mut ring, 0, 0, 5, 4, &[3, 2, 0, 0], from(&dma));
        assert_eq!((cur, fill), (0, 5));
        assert_eq!(&ring[..5], &[1, 2, 3, 4, 5]);
        assert_eq!(ring_avail(cur, fill, ring.len()), 5);
    }

    #[test]
    fn the_ring_wraps() {
        let mut ring = vec![0u8; 8];
        let dma = [1, 2, 3, 4, 5, 6, 7, 8];
        let (cur, fill) = isoc_ring_put(&mut ring, 0, 6, 8, 2, &[2, 2, 2, 2], from(&dma));
        assert_eq!(fill, 6, "8 bytes from 6 around an 8-byte ring end at 6");
        assert_eq!(cur, 0);
        assert_eq!(ring, [3, 4, 5, 6, 7, 8, 1, 2]);
        assert_eq!(ring_avail(7, 3, 8), 4, "the readable bytes around the end");
    }

    #[test]
    fn a_full_ring_drops_the_oldest_data() {
        let mut ring = vec![0u8; 8];
        let dma = [9; 8];
        // fill (2) < cur (4) <= fill + count (2 + 4): the reader is passed
        let (cur, fill) = isoc_ring_put(&mut ring, 4, 2, 4, 1, &[1, 1, 1, 1], from(&dma));
        assert_eq!(fill, 6);
        assert_eq!(
            cur, 0,
            "cur + count reaches the limit and wraps to the start (row 10)"
        );
        // not passed: cur (6) > fill + count (2 + 3)
        let (cur, fill) = isoc_ring_put(&mut ring, 6, 2, 3, 1, &[1, 1, 1, 0], from(&dma));
        assert_eq!((cur, fill), (6, 5));
    }

    #[test]
    fn a_frame_is_cut_to_the_packet_size() {
        let mut ring = vec![0u8; 16];
        let dma = [1, 2, 3, 4, 5, 6, 7, 8];
        // A controller reporting 9 bytes in a 4-byte slot: the slot alone is copied.
        let (cur, fill) = isoc_ring_put(&mut ring, 0, 0, 13, 4, &[9, 4], from(&dma));
        assert_eq!((cur, fill), (0, 8));
        assert_eq!(&ring[..8], &dma);
    }

    #[test]
    fn ugen_attaches_opens_reads_and_closes_its_endpoints() {
        let mut d = TestUgen::make();
        let sc = d.sc();
        // The attach set configuration index 0 and recorded setting 0's endpoints.
        assert_eq!(d.a.dev.config.get(), 1);
        let ty = |e: usize, dir: usize| {
            sc.eps[e][dir]
                .edesc()
                .map(|ed| (ed.bEndpointAddress, ue_get_xfertype(ed.bmAttributes)))
        };
        assert_eq!(ty(1, IN), Some((0x81, UE_INTERRUPT)));
        assert_eq!(ty(1, OUT), None);
        assert_eq!(ty(2, OUT), Some((0x02, UE_BULK)));
        assert_eq!(ty(2, IN), Some((0x82, UE_BULK)));
        assert_eq!(ty(3, IN), Some((0x83, UE_ISOCHRONOUS)));
        assert_eq!(ty(4, OUT), Some((0x04, UE_INTERRUPT)));

        let p = setup(8621);
        let rd = FREAD;
        let rw = FREAD | FWRITE;
        // The refusals, in the C's order.
        assert_eq!(
            ugenopen::<Kg>(makedev(63, 7 << 4), rd, 0, p),
            Err(Errno::ENXIO),
            "no such unit"
        );
        assert_eq!(ugenopen::<Kg>(d.devno(5), rd, 0, p), Err(Errno::ENXIO));
        assert_eq!(ugenopen::<Kg>(d.devno(1), rw, 0, p), Err(Errno::ENXIO));
        // The control endpoint: only marked open.
        assert_eq!(ugenopen::<Kg>(d.devno(0), rw, 0, p), Ok(()));
        assert_eq!(ugenopen::<Kg>(d.devno(0), rw, 0, p), Err(Errno::EBUSY));
        assert_eq!(
            ugenread::<Kg>(d.devno(0), &mut Io::read(4), 0),
            Err(Errno::ENODEV)
        );
        assert_eq!(
            ugenwrite::<Kg>(d.devno(0), &mut Io::write(&[1]), 0),
            Err(Errno::ENODEV)
        );
        assert_eq!(ugenclose::<Kg>(d.devno(0), rw, 0, Some(p)), Ok(()));
        assert!(!sc.is_open(0));

        // The interrupt-in endpoint: its pipe's transfer in flight, the queue empty.
        d.hc.mode.store(HOLD, Ordering::Relaxed);
        assert_eq!(ugenopen::<Kg>(d.devno(1), rd, 0, p), Ok(()));
        assert_eq!(ugenopen::<Kg>(d.devno(1), rd, 0, p), Err(Errno::EBUSY));
        assert_eq!(d.hc.inflight(), 1);
        assert_eq!(
            ugenread::<Kg>(d.devno(1), &mut Io::read(8), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );
        // A report of 6 bytes queued; a sleeper's flag cleared by its wakeup.
        let sce = &sc.eps[1][IN];
        sce.state.store(UGEN_ASLP, Ordering::Relaxed);
        d.hc.fill.store(0x10, Ordering::Relaxed);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 6));
        assert_eq!(sce.state.load(Ordering::Relaxed), 0);
        assert_eq!(sce.q.c_cc.get(), 6);

        // The read filter: readable, its data the bytes queued; no write filter.
        let (_kfd, kq) = new_kqueue(p);
        let h = test_knote(&kq, 1);
        let kn = h.kn();
        kn.kn_kevent.filter.set(EVFILT_WRITE);
        assert_eq!(ugenkqfilter::<Kg>(d.devno(1), kn), Err(Errno::EINVAL));
        kn.kn_kevent.filter.set(EVFILT_TIMER);
        assert_eq!(ugenkqfilter::<Kg>(d.devno(1), kn), Err(Errno::EINVAL));
        assert_eq!(
            ugenkqfilter::<Kg>(d.devno(5), kn),
            Err(Errno::EINVAL),
            "no descriptor (row 221)"
        );
        kn.kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(ugenkqfilter::<Kg>(d.devno(1), kn), Ok(()));
        assert!(!sce.rsel.si_note.is_empty());
        let event_fn = kn.fop().f_event.expect("f_event");
        assert!(event_fn(kn, 0));
        assert_eq!(kn.kn_data().get(), 6);

        // Read in two pieces, then nothing left.
        let mut r = Io::read(4);
        assert_eq!(ugenread::<Kg>(d.devno(1), &mut r, IO_NDELAY), Ok(()));
        assert_eq!(r.got, vec![0x10, 0x11, 0x12, 0x13]);
        let mut r = Io::read(8);
        assert_eq!(ugenread::<Kg>(d.devno(1), &mut r, IO_NDELAY), Ok(()));
        assert_eq!(r.got, vec![0x14, 0x15]);
        assert!(!event_fn(kn, 0));
        (kn.fop().f_detach.expect("f_detach"))(kn);
        assert!(sce.rsel.si_note.is_empty());
        test_knote_drop(&kq, h);

        // Closed: the pipe and its transfer gone, the queue freed.
        assert_eq!(ugenclose::<Kg>(d.devno(1), rd, 0, Some(p)), Ok(()));
        assert_eq!(d.hc.inflight(), 0);
        assert!(sce.pipe().is_none());
        assert!(!sc.is_open(1));
        assert_eq!(sc.refcnt.load(Ordering::Relaxed), 0);

        // Bulk both ways, completed at once by the controller.
        d.hc.mode.store(COMPLETE, Ordering::Relaxed);
        assert_eq!(ugenopen::<Kg>(d.devno(2), rw, 0, p), Ok(()));
        fake_hc::take_log();
        assert_eq!(
            ugenwrite::<Kg>(d.devno(2), &mut Io::write(&[7; 1500]), 0),
            Ok(())
        );
        assert_eq!(starts(), 2, "1500 bytes in chunks of UGEN_BBSIZE");
        d.hc.fill.store(0x40, Ordering::Relaxed);
        let mut r = Io::read(10);
        assert_eq!(ugenread::<Kg>(d.devno(2), &mut r, 0), Ok(()));
        assert_eq!(r.got, (0x40..0x4a).collect::<Vec<u8>>());
        // A short transfer: an error (the stall cleared) unless short transfers are asked.
        d.hc.short_by.store(4, Ordering::Relaxed);
        assert_eq!(
            ugenread::<Kg>(d.devno(2), &mut Io::read(10), 0),
            Err(Errno::EIO)
        );
        let mut one = 1i32.to_ne_bytes();
        assert_eq!(
            ugenioctl::<Kg>(d.devno(2), USB_SET_SHORT_XFER, &mut one, rw, p),
            Ok(())
        );
        let mut r = Io::read(10);
        assert_eq!(ugenread::<Kg>(d.devno(2), &mut r, 0), Ok(()));
        assert_eq!(r.got.len(), 6, "the short transfer ends the read");
        d.hc.short_by.store(0, Ordering::Relaxed);
        assert_eq!(ugenclose::<Kg>(d.devno(2), rw, 0, Some(p)), Ok(()));
        assert_eq!(sc.eps[2][IN].state.load(Ordering::Relaxed), UGEN_SHORT_OK);
        assert_eq!(ugenopen::<Kg>(d.devno(2), rd, 0, p), Ok(()));
        assert_eq!(
            sc.eps[2][IN].state.load(Ordering::Relaxed),
            0,
            "the open resets it"
        );
        assert_eq!(ugenclose::<Kg>(d.devno(2), rd, 0, Some(p)), Ok(()));

        // The interrupt-out endpoint: chunks of its packet size.
        assert_eq!(ugenopen::<Kg>(d.devno(4), FWRITE, 0, p), Ok(()));
        fake_hc::take_log();
        assert_eq!(
            ugenwrite::<Kg>(d.devno(4), &mut Io::write(&[1; 20]), 0),
            Ok(())
        );
        assert_eq!(starts(), 3, "20 bytes in packets of 8");
        assert_eq!(
            ugenread::<Kg>(d.devno(4), &mut Io::read(4), 0),
            Err(Errno::EIO),
            "no input direction"
        );
        assert_eq!(ugenclose::<Kg>(d.devno(4), FWRITE, 0, Some(p)), Ok(()));

        // An interrupt endpoint left open is closed by the detach.
        d.hc.mode.store(HOLD, Ordering::Relaxed);
        assert_eq!(ugenopen::<Kg>(d.devno(1), rd, 0, p), Ok(()));
        assert_eq!(d.hc.inflight(), 1);
        drop(sc);
        d.detach();
        assert_eq!(d.hc.inflight(), 0);
        assert_eq!(
            ugenread::<Kg>(makedev(63, 1), &mut Io::read(4), 0),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            ugenclose::<Kg>(makedev(63, 1), rd, 0, Some(p)),
            Err(Errno::EIO)
        );
    }

    #[test]
    fn ugen_isochronous_ring_and_back_out() {
        let mut d = TestUgen::make();
        let sc = d.sc();
        let p = setup(8622);
        let rd = FREAD;
        let rw = FREAD | FWRITE;
        d.hc.mode.store(HOLD, Ordering::Relaxed);

        // Isochronous output is refused; so is a failed open's other direction (row 220).
        XFER_POOL_EMPTY.store(true, Ordering::Relaxed);
        fake_hc::take_log();
        assert_eq!(ugenopen::<Kg>(d.devno(3), rw, 0, p), Err(Errno::ENOMEM));
        XFER_POOL_EMPTY.store(false, Ordering::Relaxed);
        let log = fake_hc::take_log();
        assert!(
            log.contains(&Event::Close(0x03)),
            "the bulk-out pipe closed: {log:?}"
        );
        assert!(
            log.contains(&Event::Close(0x83)),
            "the isochronous pipe closed: {log:?}"
        );
        assert!(!sc.is_open(3));
        assert!(sc.eps[3][OUT].pipe().is_none());
        assert!(sc.eps[3][IN].pipe().is_none());
        assert!(sc.eps[3][IN].st.lock().ring.is_none());

        // Opened: its transfers queued, the first in flight.
        assert_eq!(ugenopen::<Kg>(d.devno(3), rd, 0, p), Ok(()));
        let sce = &sc.eps[3][IN];
        assert_eq!(
            sce.st.lock().ring.as_ref().map(|r| r.len()),
            Some(8 * UGEN_NISOFRAMES)
        );
        assert_eq!(
            sce.st.lock().isoreqs.iter().flatten().count(),
            UGEN_NISOREQS
        );
        assert!(d.hc.inflight() >= 1);
        assert_eq!(
            ugenread::<Kg>(d.devno(3), &mut Io::read(4), IO_NDELAY),
            Err(Errno::EWOULDBLOCK)
        );

        // A completion of four 8-byte frames: into the ring, the transfer queued again.
        d.hc.fill.store(0x20, Ordering::Relaxed);
        let before = d.hc.frees.load(Ordering::Relaxed);
        assert!(d.hc.complete_head(USBD_NORMAL_COMPLETION, 32));
        assert_eq!(sce.avail.load(Ordering::Relaxed), 32);
        assert!(d.hc.inflight() >= 1, "the next transfer runs");

        // The read filter sees the ring's bytes.
        let (_kfd, kq) = new_kqueue(p);
        let h = test_knote(&kq, 1);
        let kn = h.kn();
        kn.kn_kevent.filter.set(EVFILT_WRITE);
        assert_eq!(ugenkqfilter::<Kg>(d.devno(3), kn), Err(Errno::EINVAL));
        kn.kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(ugenkqfilter::<Kg>(d.devno(3), kn), Ok(()));
        let event_fn = kn.fop().f_event.expect("f_event");
        assert!(event_fn(kn, 0));
        assert_eq!(kn.kn_data().get(), 32);

        // Read 10, then the rest.
        let mut r = Io::read(10);
        assert_eq!(ugenread::<Kg>(d.devno(3), &mut r, IO_NDELAY), Ok(()));
        assert_eq!(r.got, (0x20..0x2a).collect::<Vec<u8>>());
        assert!(event_fn(kn, 0));
        assert_eq!(kn.kn_data().get(), 22);
        let mut r = Io::read(100);
        assert_eq!(ugenread::<Kg>(d.devno(3), &mut r, IO_NDELAY), Ok(()));
        assert_eq!(r.got, (0x2a..0x40).collect::<Vec<u8>>());
        assert!(!event_fn(kn, 0));
        (kn.fop().f_detach.expect("f_detach"))(kn);
        test_knote_drop(&kq, h);

        // Closed: the transfers given back, the ring gone.
        assert_eq!(ugenclose::<Kg>(d.devno(3), rd, 0, Some(p)), Ok(()));
        assert_eq!(d.hc.frees.load(Ordering::Relaxed), before + UGEN_NISOREQS);
        assert_eq!(d.hc.inflight(), 0);
        assert!(sce.st.lock().ring.is_none());
        drop(sc);
        d.detach();
    }

    #[test]
    fn ugen_ioctls_answer_and_refuse() {
        let mut d = TestUgen::make();
        let sc = d.sc();
        let p = setup(8623);
        let rd = FREAD;
        let rw = FREAD | FWRITE;
        let c = d.devno(0);
        let io = |cmd: u64, b: &mut Vec<u8>, flag: i32| ugenioctl::<Kg>(c, cmd, b, flag, p);

        // The endpoint ioctls.
        let mut one = 1i32.to_ne_bytes();
        assert_eq!(
            ugenioctl::<Kg>(c, USB_SET_SHORT_XFER, &mut one, rw, p),
            Err(Errno::EINVAL),
            "not on the control endpoint"
        );
        assert_eq!(
            ugenioctl::<Kg>(d.devno(2), USB_SET_SHORT_XFER, &mut one, rw, p),
            Err(Errno::EINVAL),
            "no pipe"
        );
        let mut t = 250i32.to_ne_bytes();
        assert_eq!(
            ugenioctl::<Kg>(d.devno(2), USB_SET_TIMEOUT, &mut t, rw, p),
            Ok(())
        );
        assert_eq!(sc.eps[2][IN].timeout.load(Ordering::Relaxed), 250);
        assert_eq!(sc.eps[2][OUT].timeout.load(Ordering::Relaxed), 250);
        let mut conf = vec![0u8; 4];
        assert_eq!(
            ugenioctl::<Kg>(d.devno(2), USB_GET_CONFIG, &mut conf, rw, p),
            Err(Errno::EINVAL),
            "the device ioctls are the control endpoint's"
        );

        // The configuration.
        assert_eq!(io(USB_GET_CONFIG, &mut conf, rd), Ok(()));
        assert_eq!(back::<i32>(&conf), 1);
        let mut set = bytes(&1i32);
        assert_eq!(io(USB_SET_CONFIG, &mut set, rd), Err(Errno::EPERM));
        d.hc.mode.store(HOLD, Ordering::Relaxed);
        assert_eq!(ugenopen::<Kg>(d.devno(1), rd, 0, p), Ok(()));
        assert_eq!(io(USB_SET_CONFIG, &mut set, rw), Err(Errno::EBUSY));
        assert_eq!(ugenclose::<Kg>(d.devno(1), rd, 0, Some(p)), Ok(()));
        assert_eq!(io(USB_SET_CONFIG, &mut set, rw), Ok(()), "the current one");
        let mut two = bytes(&2i32);
        assert_eq!(
            io(USB_SET_CONFIG, &mut two, rw),
            Err(Errno::EIO),
            "no such one"
        );

        // The interfaces' settings.
        let mut ai = bytes(&UsbAltInterface::default());
        assert_eq!(io(USB_GET_ALTINTERFACE, &mut ai, rd), Ok(()));
        assert_eq!(back::<UsbAltInterface>(&ai).uai_alt_no, 0);
        let mut bad = bytes(&UsbAltInterface {
            uai_interface_index: 9,
            ..UsbAltInterface::default()
        });
        assert_eq!(io(USB_GET_ALTINTERFACE, &mut bad, rd), Err(Errno::EINVAL));
        assert_eq!(io(USB_GET_NO_ALT, &mut ai, rd), Ok(()));
        assert_eq!(back::<UsbAltInterface>(&ai).uai_alt_no, 2);
        let mut no = bytes(&UsbAltInterface {
            uai_config_index: 3,
            ..UsbAltInterface::default()
        });
        assert_eq!(io(USB_GET_NO_ALT, &mut no, rd), Err(Errno::EINVAL));

        // The descriptors.
        let mut dd = bytes(&UsbDeviceDescriptor::default());
        assert_eq!(io(USB_GET_DEVICE_DESC, &mut dd, rd), Ok(()));
        let mut cd = bytes(&UsbConfigDesc::default());
        assert_eq!(io(USB_GET_CONFIG_DESC, &mut cd, rd), Ok(()));
        assert_eq!(ugetw(back::<UsbConfigDesc>(&cd).ucd_desc.wTotalLength), 76);
        let cur = UsbInterfaceDesc {
            uid_config_index: USB_CURRENT_CONFIG_INDEX,
            uid_alt_index: USB_CURRENT_ALT_INDEX,
            ..UsbInterfaceDesc::default()
        };
        let mut id = bytes(&cur);
        assert_eq!(io(USB_GET_INTERFACE_DESC, &mut id, rd), Ok(()));
        assert_eq!(back::<UsbInterfaceDesc>(&id).uid_desc.bNumEndpoints, 6);
        let mut id = bytes(&UsbInterfaceDesc {
            uid_alt_index: 257,
            ..cur
        });
        assert_eq!(io(USB_GET_INTERFACE_DESC, &mut id, rd), Ok(()));
        assert_eq!(
            back::<UsbInterfaceDesc>(&id).uid_desc.bAlternateSetting,
            1,
            "the index cut to a byte, as the C's u_int8_t alt"
        );
        let mut ed = bytes(&UsbEndpointDesc {
            ued_config_index: USB_CURRENT_CONFIG_INDEX,
            ued_alt_index: USB_CURRENT_ALT_INDEX,
            ued_endpoint_index: 4,
            ..UsbEndpointDesc::default()
        });
        assert_eq!(io(USB_GET_ENDPOINT_DESC, &mut ed, rd), Ok(()));
        assert_eq!(back::<UsbEndpointDesc>(&ed).ued_desc.bEndpointAddress, 0x83);
        let mut ed = bytes(&UsbEndpointDesc {
            ued_endpoint_index: 6,
            ..UsbEndpointDesc::default()
        });
        assert_eq!(io(USB_GET_ENDPOINT_DESC, &mut ed, rd), Err(Errno::EINVAL));

        // The whole descriptor, cut to the caller's size.
        for size in [4u32, 1000] {
            UserPtr::<u8>::new(UDATA)
                .copyout_slice(&[0xee; 96])
                .expect("user");
            let mut fd = bytes(&UsbFullDesc {
                ufd_config_index: 0,
                ufd_size: size,
                ufd_data: UDATA,
            });
            assert_eq!(io(USB_GET_FULL_DESC, &mut fd, rd), Ok(()));
            let n = CDESC.len().min(size as usize);
            assert_eq!(user_bytes(UDATA, n), Some(CDESC[..n].to_vec()));
            assert_eq!(user_bytes(UDATA + n, 1), Some(vec![0xee]));
        }

        // A control request: its refusals, then one read into user memory.
        let mut req = UsbDeviceRequest {
            bmRequestType: UT_READ_DEVICE,
            bRequest: UR_GET_DESCRIPTOR,
            ..UsbDeviceRequest::default()
        };
        usetw(&mut req.wValue, 0x0100);
        usetw(&mut req.wLength, 12);
        let ur = UsbCtlRequest {
            ucr_request: req,
            ucr_data: UDATA,
            ..UsbCtlRequest::default()
        };
        let mut b = bytes(&ur);
        assert_eq!(io(USB_DO_REQUEST, &mut b, rd), Err(Errno::EPERM));
        let mut damaging = ur;
        damaging.ucr_request.bmRequestType = UT_WRITE_DEVICE;
        damaging.ucr_request.bRequest = UR_SET_ADDRESS;
        let mut b = bytes(&damaging);
        assert_eq!(io(USB_DO_REQUEST, &mut b, rw), Err(Errno::EINVAL));
        let mut long = ur;
        usetw(&mut long.ucr_request.wLength, 32768);
        let mut b = bytes(&long);
        assert_eq!(io(USB_DO_REQUEST, &mut b, rw), Err(Errno::EINVAL));
        let mut b = bytes(&ur);
        assert_eq!(io(USB_DO_REQUEST, &mut b, rw), Ok(()));
        assert_eq!(back::<UsbCtlRequest>(&b).ucr_actlen, 12);
        assert_eq!(user_bytes(UDATA, 12), Some(vec![0x5a; 12]));

        // The same read with USBD_NO_COPY in ucr_flags: usbdi leaves the request's buffer
        // unfilled, and the program reads zeros where the C copies out its uninitialised
        // M_TEMP block (row 230).
        UserPtr::<u8>::new(UDATA)
            .copyout_slice(&[0xee; 16])
            .expect("user");
        let nocopy = UsbCtlRequest {
            ucr_flags: i32::from(USBD_NO_COPY),
            ..ur
        };
        let mut b = bytes(&nocopy);
        assert_eq!(io(USB_DO_REQUEST, &mut b, rw), Ok(()));
        assert_eq!(back::<UsbCtlRequest>(&b).ucr_actlen, 12);
        assert_eq!(user_bytes(UDATA, 12), Some(vec![0; 12]));
        assert_eq!(user_bytes(UDATA + 12, 4), Some(vec![0xee; 4]));

        // A write request: exactly wLength bytes copied in from the program and sent,
        // nothing copied out.
        let sent: Vec<u8> = (1..=8).collect();
        UserPtr::<u8>::new(UDATA)
            .copyout_slice(&sent)
            .expect("user");
        UserPtr::<u8>::new(UDATA + 8)
            .copyout_slice(&[0xee; 8])
            .expect("user");
        let mut wreq = UsbDeviceRequest {
            bmRequestType: UT_WRITE_VENDOR_DEVICE,
            bRequest: 0x01,
            ..UsbDeviceRequest::default()
        };
        usetw(&mut wreq.wLength, 8);
        let w = UsbCtlRequest {
            ucr_request: wreq,
            ucr_data: UDATA,
            ..UsbCtlRequest::default()
        };
        let _ = d.hc.take_written();
        let mut b = bytes(&w);
        assert_eq!(io(USB_DO_REQUEST, &mut b, rw), Ok(()));
        assert_eq!(d.hc.take_written(), vec![sent.clone()]);
        assert_eq!(user_bytes(UDATA, 8), Some(sent));
        assert_eq!(user_bytes(UDATA + 8, 8), Some(vec![0xee; 8]));

        // The device's information, a short argument, an unknown command.
        let mut di = bytes(&hal::user::zeroed::<UsbDeviceInfo>());
        assert_eq!(io(USB_GET_DEVICEINFO, &mut di, rd), Ok(()));
        let mut short = vec![0u8; 4];
        assert_eq!(io(USB_GET_DEVICEINFO, &mut short, rd), Err(Errno::EINVAL));
        assert_eq!(io(0x1234, &mut short, rd), Err(Errno::EINVAL));

        // Setting 1 of interface 0: its endpoints replace setting 0's.
        let mut alt1 = bytes(&UsbAltInterface {
            uai_alt_no: 1,
            ..UsbAltInterface::default()
        });
        assert_eq!(io(USB_SET_ALTINTERFACE, &mut alt1, rd), Err(Errno::EPERM));
        assert_eq!(io(USB_SET_ALTINTERFACE, &mut alt1, rw), Ok(()));
        let ty = |e: usize, dir: usize| {
            sc.eps[e][dir]
                .edesc()
                .map(|ed| (ed.bEndpointAddress, ue_get_xfertype(ed.bmAttributes)))
        };
        assert_eq!(ty(1, IN), Some((0x81, UE_BULK)));
        assert_eq!(ty(2, IN), None);
        assert_eq!(ty(3, IN), None);
        assert_eq!(io(USB_GET_ALTINTERFACE, &mut alt1, rd), Ok(()));
        assert_eq!(back::<UsbAltInterface>(&alt1).uai_alt_no, 1);

        // A unit that is not attached (row 223).
        assert_eq!(
            ugenioctl::<Kg>(makedev(63, 9 << 4), USB_GET_CONFIG, &mut conf, rd, p),
            Err(Errno::ENXIO)
        );
        drop(sc);
        d.detach();
    }
}
/* </TESTS> */

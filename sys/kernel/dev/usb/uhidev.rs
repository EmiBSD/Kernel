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
 * Copyright (c) 2001 The NetBSD Foundation, Inc.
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
//! uhidev(4): the USB HID root device. It owns the interrupt pipes of one HID interface and
//! hands each input report to the child (`ukbd(4)`, `ums(4)`, `uhid(4)`, ...) that owns its
//! report ID.
//!
//! Upstream: sys/dev/usb/uhidev.c @ 3ce1f3f79392, sys/dev/usb/uhidev.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/uhidev.rs@e8249449d905
//!
//! `uhidev_match` takes any interface of class HID (and the Xbox 360 and Xbox One gamepads,
//! which are vendor class and have no report descriptor). `uhidev_attach` reads the
//! interface's endpoints and its report descriptor (or one of `uhid_rdesc.rs`'s replacements),
//! counts the report IDs, offers the interface to a driver that claims several of them at
//! once, then looks for one child per report ID with something in it (`config_found_sm` with
//! a [`UhidevAttachArg`] on the bus [`Uhidbus`]). The children open the pipes through
//! [`uhidev_open`] (reference counted: the first opens the input pipe, and the output pipe
//! when the interface has one) and [`uhidev_close`]; `uhidev_intr` splits the report ID off a
//! report and calls the child's [`UhidevChild::intr`]. The reports a child sends or reads are
//! [`uhidev_set_report`], [`uhidev_get_report`] and their `_async` forms, [`uhidev_write`]
//! and [`uhidev_ioctl`].
//!
//! ## Deviations
//! - `UHIDEV_DEBUG` is not in GENERIC: the `DPRINTF`s and the report dump of `uhidev_intr`
//!   are absent. `SMALL_KERNEL` is not defined: the replacement report descriptors and the
//!   Xbox controllers are compiled in.
//! - Row 197 of `docs/OPENBSD_BUGS.md` (B1): a report of zero bytes on an interface with
//!   report IDs makes the C's `cc--` wrap and hands the child a length near 4 G; here the
//!   transfer is dropped (no report ID to dispatch on).
//! - Row 198 (B2, the user's decision F3 of 2026-12-17): a HID descriptor whose report
//!   descriptor length is 0 is refused with "no report descriptor" (the C would `malloc(0)`
//!   and attach over nothing).
//! - Row 199 (B7): when `usbd_transfer` refuses the asynchronous output-pipe report of
//!   `uhidev_set_report_async`, its transfer is freed (the C leaks it).
//! - Row 200 (B8): `uhidev_set_report_async` takes `USBD_IN_PROGRESS` (the asynchronous
//!   transfer's normal answer) as success; the C's `if (usbd_transfer(xfer))` took it as a
//!   failure, cleared the endpoint's stall (a toggle reset) and returned -1 for every
//!   report sent on an output pipe.
//! - Row 201 (B9, the user's decision F2 of 2026-12-17): `USB_GET_REPORT` and
//!   `USB_SET_REPORT` of a report larger than `ucr_data` (1,024 bytes) answer `EINVAL`; the
//!   C reads or writes past the ioctl's buffer.
//! - Row 202: when `uhidev_open` cannot allocate `sc_ixfer` the C goes to `out1` ("xxxx"),
//!   which forgets the open input pipe without closing it; here it is closed (`out2`).
//! - A device buffer the transfer cannot get (the kernel's copy into it, `usbd_xfer_copy_in`)
//!   fails the report as a failed transfer does (`EIO`, -1 in the C).
//! - `uhidev_get_report_async`, `uhidev_get_report`, `uhidev_write` and
//!   `uhidev_set_report_dev` have no caller in the tree yet (their users, fido(4), ujoy(4),
//!   umt(4), are not ported: F4): host tests only, no smoke.
//! - `uhidev_set_report_dev` of a header no slot names (a child that is not attached: none
//!   can have the device open) answers `ENODEV`; the C would store it.
//! - The Wacom battery collection (`#ifdef notyet` in the C) is not carried.
//! - `KASSERTMSG(nclaimed > 0, ...)` is `kassert!(nclaimed > 0)` (no message).
//!
//! ## Redesign
//! - N7.10b: uhidev(4) is the kernel's (`UhidevDriver`, `UHIDEV`, on the bus `Usb`); it was
//!   `bsd`'s `Cfattach` over a `#[repr(C)]` softc of `Cell`s, raw pointers and `&'static`
//!   USB objects, its children found by casting the first member of their softc.
//! - config(8)'s attribute `uhidbus` is the bus [`Uhidbus`]; `struct uhidev_attach_arg` is
//!   [`UhidevAttachArg`], owned (`Aux::Typed` wants a `'static` type), one per offer: the
//!   interface's `usb_attach_arg` (its handles cloned), the parent's counted core, the
//!   report ID, and in the first pass the `claimed` flags as atomics the winner's probe sets.
//! - The C's `sc_intr` (a function the child writes in the header the parent casts) is the
//!   one-method trait [`UhidevChild`]: the child's attach registers its header ([`Uhidev`])
//!   and its handler through the attach argument ([`UhidevAttachArg::register`]), and
//!   `uhidev_attach` makes the slot's [`Child`] (the node `config_found` returned and what
//!   was registered) after `config_found` returns, as the C writes `sc_subdevs[repid]` then.
//!   Slots that alias (a child claiming several IDs) hold the same counted [`ChildRef`];
//!   detach compares them with `MArc::ptr_eq` as the C compares pointers.
//! - `struct uhidev_softc` is a counted core ([`UhidevCore`]) built before the children are
//!   offered: its constants (the device, the interface, the endpoints, the sizes, the flags),
//!   the report descriptor in an `Rwlocked` (ums(4)'s Elecom patch writes it:
//!   [`uhidev_patch_report_desc`]), the child table as `ReadMostly` slots written at
//!   `splusb()` (the interrupt reads them), the input buffer in a `LoanSlot` and the pipes,
//!   transfers and open count in a `Mutexed` at `IPL_SOFTUSB`, whose lock is never held
//!   across a transfer (pipes are opened, closed and used outside it; the kernel lock
//!   serialises the open and close paths as in the C).
//! - The interrupt pipe's argument is the core's handle (a cycle the pipe's close breaks);
//!   the transfer's bytes are copied into `sc_ibuf` (`usbd_xfer_copy_out`), lent for the
//!   child's call (no lock held while the child runs: it takes its own and the kernel's).
//! - Report buffers are slices; the asynchronous report is written straight into its
//!   transfer (`usbd_alloc_buffer`, `usbd_xfer_copy_in`). The functions return
//!   `Result<usize, Errno>` (the C's length, or `EIO` for its -1), `uhidev_ioctl`
//!   `Result<bool, Errno>` (`Ok(false)` is the C's -1).
//! - `uhidev_get_report_desc` is [`uhidev_report_desc`] (a read guard of the descriptor),
//!   `uhidev_get_report_async`'s `(callback, priv, data)` one function and its argument with
//!   the destination owned by the request ([`UhidevGetReportCb`]).
//! - Cost against the C: an input report takes the slot's `ReadMostly` read (two atomics),
//!   the child's handle clone and drop (two), the input buffer's loan and return (two) and
//!   one copy out of the transfer; open and close take the state lock around their checks.
//!   `uhidev_set_report_dev` finds the calling child's slot by a walk of the table (at most
//!   256 slots, O(n) where the C stores its pointer in O(1)): the child does not hold its own
//!   counted handle (that would be a cycle nothing breaks); it has no caller yet.

use alloc::boxed::Box;
use core::mem::offset_of;
use core::sync::atomic::{AtomicU8, Ordering};

use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{ReadGuard, Rwlocked};
use hal::sync::slot::{LoanSlot, ReadMostly};
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UE_DIR_IN, UE_DIR_OUT, UE_INTERRUPT, UICLASS_HID, UICLASS_VENDOR, USB_GET_REPORT,
    USB_GET_REPORT_DESC, USB_GET_REPORT_ID, USB_SET_REPORT, USBD_SHORT_XFER_OK,
    UT_READ_CLASS_INTERFACE, UT_WRITE_CLASS_INTERFACE, UsbCtlReport, UsbCtlReportDesc,
    UsbDeviceRequest, UsbInterfaceDescriptor, ue_get_dir, ue_get_xfertype, ugetw, usetw, usetw2,
};
use sysdefs::dev::usb::usbhid::{
    UHID_FEATURE_REPORT, UHID_INPUT_REPORT, UHID_OUTPUT_REPORT, UR_GET_REPORT, UR_SET_REPORT,
};

use crate::assert::kassert;
use crate::base::prf::{Str, printf};
use crate::dev::autoconf::{config_deactivate, config_detach, config_found_sm};
use crate::dev::device::{
    Aux, Bus, DV_DULL, DVACT_DEACTIVATE, DevRef, Devclass, Driver, Ident, Match, Typed, UNCONF,
    UnitTable,
};
use crate::dev::hid::hid::{
    HCOLL_PHYSICAL, HUD_STYLUS, HUD_TABLET_FKEYS, HUP_DIGITIZERS, HUP_WACOM, HidItem, HidKind,
    hid_all, hid_end_parse, hid_feature, hid_get_id_of_collection, hid_get_item, hid_input,
    hid_output, hid_report_size, hid_start_parse, hid_usage2,
};
use crate::dev::usb::uhid_rdesc::{
    UHID_GRAPHIRE_REPORT_DESCR, UHID_GRAPHIRE3_4X5_REPORT_DESCR, UHID_XB360GP_REPORT_DESCR,
    UHID_XBONEGP_REPORT_DESCR,
};
use crate::dev::usb::usb_quirks::UQ_BAD_HID;
use crate::dev::usb::usbdevs::{
    USB_PRODUCT_WACOM_GRAPHIRE, USB_PRODUCT_WACOM_GRAPHIRE3_4X5, USB_PRODUCT_WACOM_GRAPHIRE4_4X5,
    USB_VENDOR_WACOM,
};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, UMATCH_IFACECLASS_GENERIC, UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO,
    UMATCH_NONE, USBD_CANCELLED, USBD_CATCH, USBD_DEFAULT_INTERVAL, USBD_DEFAULT_TIMEOUT,
    USBD_IN_PROGRESS, USBD_INVAL, USBD_IOERROR, USBD_NO_COPY, USBD_NO_TIMEOUT,
    USBD_NORMAL_COMPLETION, USBD_SHORT_XFER, USBD_STALLED, USBD_SYNCHRONOUS, Usb, UsbAttachArg,
    UsbdStatus, splusb, usbd_alloc_buffer, usbd_alloc_xfer, usbd_clear_endpoint_stall,
    usbd_clear_endpoint_stall_async, usbd_close_pipe, usbd_deactivate, usbd_do_request,
    usbd_do_request_flags, usbd_free_xfer, usbd_get_interface_descriptor, usbd_get_quirks,
    usbd_interface2endpoint_descriptor, usbd_is_dying, usbd_open_pipe, usbd_open_pipe_intr,
    usbd_request_async, usbd_setup_xfer, usbd_transfer, usbd_xfer_copy_in, usbd_xfer_copy_out,
};
use crate::dev::usb::usbdi_util::{usbd_get_hid_descriptor, usbd_get_report_descriptor};
use crate::dev::usb::usbdivar::{DeviceRef, IfaceRef, M_USBDEV, PipeRef, XFER_FREE, XferRef};

/// `M_TEMP`.
const M_TEMP: i32 = 127;

/// `UISUBCLASS_XBOX360_CONTROLLER`.
const UISUBCLASS_XBOX360_CONTROLLER: u8 = 0x5d;
/// `UIPROTO_XBOX360_GAMEPAD`.
const UIPROTO_XBOX360_GAMEPAD: u8 = 0x01;
/// `UISUBCLASS_XBOXONE_CONTROLLER`.
const UISUBCLASS_XBOXONE_CONTROLLER: u8 = 0x47;
/// `UIPROTO_XBOXONE_GAMEPAD`.
const UIPROTO_XBOXONE_GAMEPAD: u8 = 0xd0;

/// `UHIDEV_F_XB1`: Xbox One controller.
pub const UHIDEV_F_XB1: u32 = 0x0001;

/// `UHIDEV_OPEN`: device is open (`uhidev.sc_state`).
pub const UHIDEV_OPEN: u8 = 0x01;

/// The size of `ucr_data` and `ucrd_data`.
const UCR_DATA_SIZE: usize = 1024;

/// config(8)'s interface attribute `uhidbus` (`attach ukbd at uhidbus`, ...): the report IDs
/// of a HID interface, offered by uhidev(4) ([`UhidevAttachArg`]).
pub struct Uhidbus;

impl Bus for Uhidbus {
    type Args = UhidevAttachArg;
    const MISS: &'static str = "uhidev_attach_arg expected";
}

/// What a child registers in its attach: its header and its report handler.
pub struct Registered {
    /// The child's `struct uhidev`.
    pub hdev: MArc<Uhidev>,
    /// The child's `sc_intr`.
    pub ops: Box<dyn UhidevChild>,
}

/// `struct uhidev_attach_arg`: what a child of `uhidev` gets as `aux`, made for one offer.
pub struct UhidevAttachArg {
    /// `uaa`: the interface's attach argument (its handles cloned).
    pub uaa: UsbAttachArg,
    /// `parent`.
    pub parent: MArc<UhidevCore>,
    /// `reportid`: the report ID the child is offered.
    pub reportid: u8,
    /// `nreports`: how many report IDs the interface has.
    pub nreports: u32,
    /// `claimed`: `nreports` flags a driver claiming several report IDs sets; `None` when
    /// the child is offered one report ID.
    claimed: Option<MArray<AtomicU8>>,
    /// What the winner's attach registered ([`UhidevAttachArg::register`]).
    registered: LoanSlot<Option<Registered>>,
}

impl UhidevAttachArg {
    /// An offer of `reportid` of `parent`'s interface (`claimed`: the first pass's flags).
    fn new(
        uaa: &UsbAttachArg,
        parent: &MArc<UhidevCore>,
        reportid: u8,
        nreports: u32,
        claimed: Option<MArray<AtomicU8>>,
    ) -> Self {
        Self {
            uaa: UsbAttachArg {
                port: uaa.port,
                configno: uaa.configno,
                ifaceno: uaa.ifaceno,
                vendor: uaa.vendor,
                product: uaa.product,
                release: uaa.release,
                device: uaa.device.clone(),
                iface: uaa.iface.clone(),
                usegeneric: uaa.usegeneric,
                config: uaa.config.clone(),
                cookie: uaa.cookie,
            },
            parent: parent.clone(),
            reportid,
            nreports,
            claimed,
            registered: LoanSlot::new(None),
        }
    }

    /// `UHIDEV_CLAIM_MULTIPLE_REPORTID(uha)`: the child is offered all the report IDs.
    pub fn claim_multiple_reportid(&self) -> bool {
        self.claimed.is_some()
    }

    /// `uha->claimed[id] = 1`: a driver offered all the report IDs takes `id`.
    pub fn claim(&self, id: usize) {
        if let Some(c) = self.claimed.as_ref().and_then(|c| c.get(id)) {
            c.store(1, Ordering::Relaxed);
        }
    }

    /// The child's `sc_intr = ...`: its header and its handler, which the parent's slot(s)
    /// name once `config_found` returns. Registered once; a second registration is dropped.
    pub fn register(&self, hdev: MArc<Uhidev>, ops: Box<dyn UhidevChild>) {
        let old = self.registered.update(|r| {
            if r.is_none() {
                *r = Some(Registered { hdev, ops });
                None
            } else {
                Some(ops)
            }
        });
        drop(old);
    }

    /// The flag of report ID `id` (the first pass).
    fn claimed(&self, id: usize) -> bool {
        self.claimed
            .as_ref()
            .and_then(|c| c.get(id))
            .is_some_and(|c| c.load(Ordering::Relaxed) != 0)
    }
}

/// The C's `sc_intr`: what a child of uhidev does with an input report of its report ID.
pub trait UhidevChild: Send + Sync {
    /// `(*scd->sc_intr)(scd, p, cc)`: `report` is the report without its ID byte, in the
    /// parent's input buffer, which the child may rewrite (`hidkbd`'s `sc_munge` does).
    fn intr(&self, report: &mut [u8]);
}

/// `struct uhidev`: a child's view of the interface (the C's head of the child's softc, less
/// `sc_dev` and `sc_intr`).
pub struct Uhidev {
    /// `sc_parent`.
    pub parent: MArc<UhidevCore>,
    /// `sc_report_id`.
    pub report_id: u8,
    /// `sc_state`: `UHIDEV_OPEN`.
    state: AtomicU8,
    /// `sc_isize`: input report size, in bytes.
    pub isize: i32,
    /// `sc_osize`: output report size.
    pub osize: i32,
    /// `sc_fsize`: feature report size.
    pub fsize: i32,
}

impl Uhidev {
    /// The header of report ID `report_id` of `parent`, its three sizes read from the
    /// descriptor (what every child's attach writes: `ukbd.c:231-242`, `ums.c:144-169`).
    pub fn new(parent: &MArc<UhidevCore>, report_id: u8) -> Self {
        let (isize, osize, fsize) = {
            let desc = uhidev_report_desc(parent);
            (
                hid_report_size(&desc, hid_input, report_id),
                hid_report_size(&desc, hid_output, report_id),
                hid_report_size(&desc, hid_feature, report_id),
            )
        };
        Self {
            parent: parent.clone(),
            report_id,
            state: AtomicU8::new(0),
            isize,
            osize,
            fsize,
        }
    }

    /// `sc_udev`: the parent's device.
    pub fn udev(&self) -> &DeviceRef {
        &self.parent.udev
    }

    /// `scd->sc_state & UHIDEV_OPEN`.
    pub fn is_open(&self) -> bool {
        self.state.load(Ordering::Relaxed) & UHIDEV_OPEN != 0
    }
}

/// One slot of `sc_subdevs`: the child's node and what its attach registered (none when the
/// attach registered nothing: the C's header with a `NULL` `sc_intr`).
pub struct Child {
    /// The child's node (`config_detach`, `config_deactivate`).
    dev: DevRef,
    /// Its header and its handler.
    reg: Option<Registered>,
}

/// A counted [`Child`]: slots that alias hold the same one.
pub type ChildRef = MArc<Child>;

/// The pipes, the transfers and the open count of the interface (`IPL_SOFTUSB`).
#[derive(Default)]
struct UhidevState {
    /// `sc_refcnt`: how many children have the pipes open.
    refcnt: i32,
    /// `sc_ipipe`: input interrupt pipe.
    ipipe: Option<PipeRef>,
    /// `sc_ixfer`: read request.
    ixfer: Option<XferRef>,
    /// `sc_opipe`: output interrupt pipe.
    opipe: Option<PipeRef>,
    /// `sc_oxfer`: write request.
    oxfer: Option<XferRef>,
    /// `sc_owxfer`: internal write request.
    owxfer: Option<XferRef>,
}

/// `struct uhidev_softc` less `sc_dev`: the HID interface, counted (the pipe's argument and
/// every child's `sc_parent`).
pub struct UhidevCore {
    /// `sc_udev`.
    pub udev: DeviceRef,
    /// `sc_iface`: interface.
    iface: IfaceRef,
    /// `sc_ifaceno`: interface number.
    pub ifaceno: i32,
    /// `sc_iep_addr`, -1 for none.
    iep_addr: i32,
    /// `sc_oep_addr`, -1 for none.
    oep_addr: i32,
    /// `sc_isize`: the largest input report, with its ID byte.
    isize: u32,
    /// `sc_nrepid`: report IDs, one more than the largest.
    nrepid: u32,
    /// `sc_flags`: `UHIDEV_F_*`.
    pub flags: u32,
    /// `sc_repdesc`, `sc_repdesc_size`.
    repdesc: Rwlocked<MArray<u8>>,
    /// `sc_subdevs`: `sc_nrepid` children, by report ID; written at `splusb()`.
    subdevs: MArray<ReadMostly<Option<ChildRef>>>,
    /// `sc_ibuf`: the input report, `sc_isize` bytes while the pipes are open.
    ibuf: LoanSlot<Option<MArray<u8>>>,
    /// The pipes and transfers.
    st: Mutexed<UhidevState>,
}

impl UhidevCore {
    /// The child of report ID `rep`.
    fn child(&self, rep: usize) -> Option<ChildRef> {
        self.subdevs.get(rep).and_then(|s| s.read().clone())
    }

    /// Slot `rep` given `c` at `splusb()` (the interrupt reads the slots); the old handle
    /// dropped after the level is back.
    fn set_child(&self, rep: usize, c: Option<ChildRef>) {
        let Some(slot) = self.subdevs.get(rep) else {
            return;
        };
        let old = {
            let _s = splusb();
            slot.replace(c)
        };
        drop(old);
    }

    /// `sc_nrepid`.
    pub fn nrepid(&self) -> u32 {
        self.nrepid
    }

    /// The output pipe and the internal write transfer, when the pipes are open.
    fn out(&self) -> Option<(PipeRef, Option<XferRef>)> {
        let st = self.st.lock();
        st.opipe.clone().map(|p| (p, st.owxfer.clone()))
    }
}

/// `struct uhidev_softc` as the node holds it: the core, once the attach made it.
pub struct UhidevSoftc {
    /// The interface's core.
    core: OnceStatic<MArc<UhidevCore>>,
}

impl UhidevSoftc {
    /// The softc before the attach.
    fn new() -> Self {
        Self {
            core: OnceStatic::new(),
        }
    }

    /// The core, once the attach made it.
    pub fn core(&self) -> Option<&MArc<UhidevCore>> {
        self.core.get()
    }
}

/// `uhidev_cd`, `uhidev_ca`.
pub struct UhidevDriver;

/// `uhidev_cd.cd_devs`.
pub static UHIDEV_UNITS: UnitTable = UnitTable::new();

/// uhidev(4): `cfdata[]`'s rows name it.
pub static UHIDEV: Typed<UhidevDriver> = Typed::NEW;

impl Driver for UhidevDriver {
    const NAME: &'static [u8] = b"uhidev";
    const CLASS: Devclass = DV_DULL;
    type Bus = Usb;
    type Softc = UhidevSoftc;
    fn units() -> &'static UnitTable {
        &UHIDEV_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UhidevSoftc {
        UhidevSoftc::new()
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uaa: &UsbAttachArg) -> i32 {
        uhidev_match(uaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UhidevSoftc, uaa: &UsbAttachArg) {
        uhidev_attach(dev, sc, uaa);
    }
    fn detach(_dev: &DevRef, sc: &UhidevSoftc, flags: i32) -> Result<(), Errno> {
        uhidev_detach(sc, flags)
    }
    fn activate(_dev: &DevRef, sc: &UhidevSoftc, act: i32) -> Option<Result<(), Errno>> {
        Some(uhidev_activate(sc, act))
    }
}

/// `uhidev_match`: an interface of class HID, or an Xbox 360 or Xbox One gamepad.
pub fn uhidev_match(uaa: &UsbAttachArg) -> i32 {
    let Some(iface) = uaa.iface.as_ref() else {
        return UMATCH_NONE;
    };
    let Some(id) = usbd_get_interface_descriptor(iface) else {
        return UMATCH_NONE;
    };
    if is_xbox360(&id) || is_xboxone(&id) {
        return UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO;
    }
    if id.bInterfaceClass != UICLASS_HID {
        return UMATCH_NONE;
    }
    if usbd_get_quirks(&uaa.device).uq_flags & UQ_BAD_HID != 0 {
        return UMATCH_NONE;
    }

    UMATCH_IFACECLASS_GENERIC
}

/// The Xbox 360 gamepad's interface.
fn is_xbox360(id: &UsbInterfaceDescriptor) -> bool {
    id.bInterfaceClass == UICLASS_VENDOR
        && id.bInterfaceSubClass == UISUBCLASS_XBOX360_CONTROLLER
        && id.bInterfaceProtocol == UIPROTO_XBOX360_GAMEPAD
}

/// The Xbox One gamepad's interface.
fn is_xboxone(id: &UsbInterfaceDescriptor) -> bool {
    id.bInterfaceClass == UICLASS_VENDOR
        && id.bInterfaceSubClass == UISUBCLASS_XBOXONE_CONTROLLER
        && id.bInterfaceProtocol == UIPROTO_XBOXONE_GAMEPAD
}

/// `uhidev_attach_repid`: offer report ID `repid` to the drivers; `false` when it was
/// assigned already (by `uhidev_set_report_dev`).
fn uhidev_attach_repid(
    dev: &DevRef,
    core: &MArc<UhidevCore>,
    uaa: &UsbAttachArg,
    repid: usize,
) -> bool {
    // Could already be assigned by uhidev_set_report_dev().
    if core.child(repid).is_some() {
        return false;
    }

    let uha = UhidevAttachArg::new(uaa, core, repid as u8, core.nrepid, None);
    let found = config_found_sm(dev, &Aux::Typed(&uha), Some(&uhidevprint), None);
    if let Some(cdev) = found {
        let c = child_of(cdev, &uha);
        core.set_child(repid, c);
    }
    true
}

/// The slot's child: the node `config_found` returned and what its attach registered.
fn child_of(dev: DevRef, uha: &UhidevAttachArg) -> Option<ChildRef> {
    let reg = uha.registered.take();
    MArc::new(M_USBDEV, M_WAITOK, Child { dev, reg })
}

/// The report descriptor of an interface: a replacement, or the device's own; `None` (the
/// line printed) when there is none.
fn uhidev_read_desc(
    xname: &str,
    uaa: &UsbAttachArg,
    iface: &IfaceRef,
    id: &UsbInterfaceDescriptor,
    flags: &mut u32,
) -> Option<MArray<u8>> {
    match uhidev_use_rdesc(&uaa.device, uaa.ifaceno, id, uaa.vendor, uaa.product, flags) {
        Err(_) => None,
        Ok(Some(d)) => Some(d),
        Ok(None) => {
            let Some(hid) = usbd_get_hid_descriptor(&uaa.device, iface) else {
                printf(format_args!("{xname}: no HID descriptor\n"));
                return None;
            };
            let size = usize::from(ugetw(hid.descrs[0].wDescriptorLength));
            if size == 0 {
                // Row 198 (F3): the C would malloc(0) and attach over nothing.
                printf(format_args!("{xname}: no report descriptor\n"));
                return None;
            }
            let Some(mut desc) = MArray::new(M_USBDEV, M_NOWAIT, size, |_| 0u8) else {
                printf(format_args!("{xname}: no memory\n"));
                return None;
            };
            if usbd_get_report_descriptor(&uaa.device, uaa.ifaceno, &mut desc, size as i32).is_err()
            {
                printf(format_args!("{xname}: no report descriptor\n"));
                return None;
            }
            Some(desc)
        }
    }
}

/// `uhidev_attach`.
pub fn uhidev_attach(dev: &DevRef, sc: &UhidevSoftc, uaa: &UsbAttachArg) {
    let xname = dev.xname();

    let Some(iface) = uaa.iface.clone() else {
        return;
    };
    let Some(id) = usbd_get_interface_descriptor(&iface) else {
        return;
    };

    let mut iep_addr = -1;
    let mut oep_addr = -1;
    for i in 0..id.bNumEndpoints {
        let Some(ed) = usbd_interface2endpoint_descriptor(&iface, i) else {
            printf(format_args!(
                "{xname}: could not read endpoint descriptor\n"
            ));
            return;
        };

        if ue_get_dir(ed.bEndpointAddress) == UE_DIR_IN
            && ue_get_xfertype(ed.bmAttributes) == UE_INTERRUPT
        {
            iep_addr = i32::from(ed.bEndpointAddress);
        } else if ue_get_dir(ed.bEndpointAddress) == UE_DIR_OUT
            && ue_get_xfertype(ed.bmAttributes) == UE_INTERRUPT
        {
            oep_addr = i32::from(ed.bEndpointAddress);
        } else {
            printf(format_args!("{xname}: unexpected endpoint\n"));
            return;
        }
    }

    let mut flags = 0;
    let Some(desc) = uhidev_read_desc(xname, uaa, &iface, &id, &mut flags) else {
        return;
    };

    let nrepid = uhidev_maxrepid(&desc);
    if nrepid < 0 {
        return;
    }
    printf(format_args!(
        "{xname}: iclass {}/{}",
        id.bInterfaceClass, id.bInterfaceSubClass
    ));
    if nrepid > 0 {
        printf(format_args!(
            ", {} report id{}",
            nrepid,
            if nrepid > 1 { "s" } else { "" }
        ));
    }
    printf(format_args!("\n"));
    let nrepid = nrepid as usize + 1;
    let Some(subdevs) = MArray::new(M_USBDEV, M_NOWAIT, nrepid, |_| ReadMostly::new(None)) else {
        printf(format_args!("{xname}: no memory\n"));
        return;
    };

    let mut isize: u32 = 0;
    for repid in 0..nrepid {
        let repsz = hid_report_size(&desc, hid_input, repid as u8);
        if repsz > isize as i32 {
            isize = repsz as u32;
        }
    }
    // one byte for the report ID
    isize += u32::from(nrepid != 1);

    let core = MArc::new(
        M_USBDEV,
        M_NOWAIT,
        UhidevCore {
            udev: uaa.device.clone(),
            iface,
            ifaceno: uaa.ifaceno,
            iep_addr,
            oep_addr,
            isize,
            nrepid: nrepid as u32,
            flags,
            repdesc: Rwlocked::new("uhidevdesc", desc),
            subdevs,
            ibuf: LoanSlot::new(None),
            st: Mutexed::new(IPL_SOFTUSB, UhidevState::default()),
        },
    );
    let Some(core) = core else {
        printf(format_args!("{xname}: no memory\n"));
        return;
    };
    if sc.core.set(core.clone()).is_err() {
        return;
    }

    let Some(claimed) = MArray::new(M_TEMP, M_WAITOK, nrepid, |_| AtomicU8::new(0)) else {
        printf(format_args!("{xname}: no memory\n"));
        return;
    };
    let uha = UhidevAttachArg::new(uaa, &core, 0, nrepid as u32, Some(claimed));

    // Look for a driver claiming multiple report IDs first.
    if let Some(cdev) = config_found_sm(dev, &Aux::Typed(&uha), None, None) {
        let c = child_of(cdev, &uha);
        let mut nclaimed = 0;

        for repid in 0..nrepid {
            if !uha.claimed(repid) {
                continue;
            }

            nclaimed += 1;
            // Could already be assigned by uhidev_set_report_dev().
            if core.child(repid).is_none() {
                core.set_child(repid, c.clone());
            }
        }
        kassert!(nclaimed > 0);
        let _ = nclaimed;
    }
    drop(uha);

    // Special case for Wacom tablets
    if uaa.vendor == i32::from(USB_VENDOR_WACOM) {
        let mut ndigitizers = 0;
        // Get all the needed collections (only 3 seem to be of interest currently).
        let (stylus, fkeys) = {
            let desc = uhidev_report_desc(&core);
            (
                hid_get_id_of_collection(
                    &desc,
                    hid_usage2(HUP_WACOM | HUP_DIGITIZERS, HUD_STYLUS),
                    HCOLL_PHYSICAL,
                ),
                hid_get_id_of_collection(
                    &desc,
                    hid_usage2(HUP_WACOM | HUP_DIGITIZERS, HUD_TABLET_FKEYS),
                    HCOLL_PHYSICAL,
                ),
            )
        };
        for repid in [stylus, fkeys].into_iter().flatten() {
            if (repid as usize) < nrepid {
                ndigitizers += u32::from(uhidev_attach_repid(dev, &core, uaa, repid as usize));
            }
        }
        // The Wacom battery collection is `#ifdef notyet` in the C ("not handled in
        // hidms_wacom_setup() yet"): not carried.

        if ndigitizers != 0 {
            return;
        }
    }

    for repid in 0..nrepid {
        let r = repid as u8;
        let empty = {
            let desc = uhidev_report_desc(&core);
            hid_report_size(&desc, hid_input, r) == 0
                && hid_report_size(&desc, hid_output, r) == 0
                && hid_report_size(&desc, hid_feature, r) == 0
        };
        if empty {
            continue;
        }

        uhidev_attach_repid(dev, &core, uaa, repid);
    }
}

/// `uhidev_use_rdesc`: the replacement report descriptor of a device that ships a broken one
/// or none (Wacom Graphire, Xbox 360 and Xbox One gamepads), `Ok(None)` for every other
/// device; `flags` gets `UHIDEV_F_XB1` for the Xbox One.
fn uhidev_use_rdesc(
    udev: &DeviceRef,
    ifaceno: i32,
    id: &UsbInterfaceDescriptor,
    vendor: i32,
    product: i32,
    flags: &mut u32,
) -> Result<Option<MArray<u8>>, Errno> {
    let mut reportbuf: [u8; 2] = [2, 2];
    let mut descptr: Option<&'static [u8]> = None;

    if vendor == i32::from(USB_VENDOR_WACOM) {
        // The report descriptor for the Wacom Graphire is broken.
        if product == i32::from(USB_PRODUCT_WACOM_GRAPHIRE) {
            descptr = Some(&UHID_GRAPHIRE_REPORT_DESCR);
        } else if product == i32::from(USB_PRODUCT_WACOM_GRAPHIRE3_4X5)
            || product == i32::from(USB_PRODUCT_WACOM_GRAPHIRE4_4X5)
        {
            // The interface has no core yet and so no output pipe: the control request.
            let _ = set_report_raw(
                udev,
                ifaceno,
                None,
                i32::from(UHID_FEATURE_REPORT),
                2,
                &mut reportbuf,
            );
            descptr = Some(&UHID_GRAPHIRE3_4X5_REPORT_DESCR);
        }
    } else if is_xbox360(id) {
        // The Xbox 360 gamepad has no report descriptor.
        descptr = Some(&UHID_XB360GP_REPORT_DESCR);
    } else if is_xboxone(id) {
        *flags |= UHIDEV_F_XB1;
        // The Xbox One gamepad has no report descriptor.
        descptr = Some(&UHID_XBONEGP_REPORT_DESCR);
    }

    let Some(descptr) = descptr else {
        return Ok(None);
    };
    match MArray::new(M_USBDEV, M_NOWAIT, descptr.len(), |i| descptr[i]) {
        Some(d) => Ok(Some(d)),
        None => Err(Errno::ENOMEM),
    }
}

/// `uhidev_maxrepid`: the largest report ID in the descriptor, `-1` when it has no items.
pub fn uhidev_maxrepid(buf: &[u8]) -> i32 {
    let mut maxid: i32 = -1;
    let mut h = HidItem::default();
    let mut d = hid_start_parse(buf, hid_all);
    while hid_get_item(&mut d, &mut h) {
        if h.report_ID as i32 > maxid {
            maxid = h.report_ID as i32;
        }
    }
    hid_end_parse(d);
    maxid
}

/// `uhidevprint`: the `config_found` print function of the children.
pub fn uhidevprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(pnp) = pnp {
        printf(format_args!("uhid at {}", Str(pnp)));
    }
    if let Some(uha) = aux.downcast_ref::<UhidevAttachArg>()
        && uha.reportid != 0
    {
        printf(format_args!(" reportid {}", uha.reportid));
    }
    UNCONF
}

/// `uhidev_activate`: the device is going away: tell each child (once, a driver claiming
/// several report IDs is in several slots) and mark the USB device dying.
pub fn uhidev_activate(sc: &UhidevSoftc, act: i32) -> Result<(), Errno> {
    let mut rv = Ok(());
    let Some(core) = sc.core() else {
        return rv;
    };

    if act == DVACT_DEACTIVATE {
        let n = core.subdevs.len();
        for i in 0..n {
            let Some(c) = core.child(i) else {
                continue;
            };

            // Only notify devices attached to multiple report ids once.
            if (0..i).any(|j| core.child(j).is_some_and(|o| MArc::ptr_eq(&o, &c))) {
                continue;
            }

            if let Err(e) = config_deactivate(&c.dev)
                && e != Errno::EOPNOTSUPP
            {
                rv = Err(e);
            }
        }
        usbd_deactivate(&core.udev);
    }
    rv
}

/// `uhidev_detach`: close the pipes and detach the children; the descriptor and the table go
/// with the core's last handle.
pub fn uhidev_detach(sc: &UhidevSoftc, flags: i32) -> Result<(), Errno> {
    let mut rv = Ok(());
    let Some(core) = sc.core() else {
        return rv;
    };

    let (opipe, ipipe) = {
        let mut st = core.st.lock();
        (st.opipe.take(), st.ipipe.take())
    };
    if let Some(p) = opipe {
        usbd_close_pipe(p);
    }
    if let Some(p) = ipipe {
        usbd_close_pipe(p);
    }

    let n = core.subdevs.len();
    for i in 0..n {
        let Some(c) = core.child(i) else {
            continue;
        };

        let r = config_detach(c.dev.clone(), flags);
        if rv.is_ok() {
            rv = r;
        }

        // Nullify without detaching any other instances of this device found on other
        // report ids.
        for j in i + 1..n {
            if core.child(j).is_some_and(|o| MArc::ptr_eq(&o, &c)) {
                core.set_child(j, None);
            }
        }

        core.set_child(i, None);
    }

    rv
}

/// Where the report is in the bytes a transfer brought in: the report ID and the offset of
/// the report after it. With one report ID (`nrepid == 1`) the device sends no ID byte and the
/// ID is 0; otherwise the first byte is the ID, and `None` is a transfer too short to have it
/// (row 197: the C's `cc--` would wrap).
fn uhidev_split_report(nrepid: usize, buf: &[u8]) -> Option<(usize, usize)> {
    if nrepid == 1 {
        Some((0, 0))
    } else {
        buf.first().map(|&rep| (usize::from(rep), 1))
    }
}

/// `uhidev_intr`: the input pipe's callback: split the report ID off the report and hand it
/// to the child that owns it (if it has the device open).
pub fn uhidev_intr(xfer: &XferRef, priv_: Option<&AnyArc>, status: UsbdStatus) {
    let Some(sc) = priv_.and_then(|a| a.downcast_ref::<UhidevCore>()) else {
        return;
    };

    if usbd_is_dying(&sc.udev) {
        return;
    }

    if status == USBD_CANCELLED || status == USBD_IOERROR {
        return;
    }

    if status != USBD_NORMAL_COMPLETION {
        let ipipe = sc.st.lock().ipipe.clone();
        if let Some(p) = ipipe {
            let _ = usbd_clear_endpoint_stall_async(&p);
        }
        return;
    }

    let mut ibuf = sc.ibuf.lend();
    let Some(buf) = ibuf.as_mut() else {
        return;
    };
    let cc = (xfer.actlen.get() as usize).min(buf.len());
    let cc = usbd_xfer_copy_out(xfer, 0, &mut buf[..cc]);
    let buf = &mut buf[..cc];
    let Some((rep, off)) = uhidev_split_report(sc.nrepid as usize, buf) else {
        return;
    };
    if rep >= sc.nrepid as usize {
        printf(format_args!("uhidev_intr: bad repid {rep}\n"));
        return;
    }
    let Some(scd) = sc.child(rep) else {
        return;
    };
    let Some(reg) = scd.reg.as_ref() else {
        return;
    };
    if !reg.hdev.is_open() {
        return;
    }

    reg.ops.intr(&mut buf[off..]);
}

/// `uhidev_get_report_desc`: the report descriptor of the interface, read-locked while the
/// guard lives.
pub fn uhidev_report_desc(sc: &UhidevCore) -> ReadGuard<'_, MArray<u8>> {
    sc.repdesc.read()
}

/// `ums_fix_elecom_descriptor`'s write: `f` on the report descriptor, write-locked.
pub fn uhidev_patch_report_desc(sc: &UhidevCore, f: impl FnOnce(&mut [u8])) {
    let mut d = sc.repdesc.write();
    f(&mut d);
}

/// `uhidev_open`: a child opens the device: the first one opens the pipes. `EBUSY` if this
/// child has it open already.
pub fn uhidev_open(scd: &Uhidev) -> Result<(), Errno> {
    let sc = &*scd.parent;

    if scd.is_open() {
        return Err(Errno::EBUSY);
    }
    scd.state.fetch_or(UHIDEV_OPEN, Ordering::Relaxed);
    {
        let mut st = sc.st.lock();
        st.refcnt += 1;
        if st.refcnt != 1 {
            return Ok(());
        }
    }

    let error = match uhidev_open_pipes(sc, &scd.parent) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };

    // out1: failed in some way
    drop(sc.ibuf.replace(None));
    scd.state.fetch_and(!UHIDEV_OPEN, Ordering::Relaxed);
    let xfers = {
        let mut st = sc.st.lock();
        st.refcnt = 0;
        st.ipipe = None;
        st.opipe = None;
        [st.oxfer.take(), st.owxfer.take(), st.ixfer.take()]
    };
    for x in xfers.into_iter().flatten() {
        usbd_free_xfer(x);
    }
    Err(error)
}

/// `uhidev_open`'s pipes and transfers, for the first opener; on a failure the pipes it
/// opened are closed (`out3`, `out2`) and the caller undoes the rest (`out1`).
fn uhidev_open_pipes(sc: &UhidevCore, me: &MArc<UhidevCore>) -> Result<(), Errno> {
    // Set up input interrupt pipe.
    if sc.isize != 0 {
        let Some(ibuf) = MArray::new(M_USBDEV, M_WAITOK, sc.isize as usize, |_| 0u8) else {
            return Err(Errno::ENOMEM);
        };
        drop(sc.ibuf.replace(Some(ibuf)));

        let Ok(ipipe) = usbd_open_pipe_intr(
            &sc.iface,
            sc.iep_addr as u8,
            USBD_SHORT_XFER_OK,
            Some(MArc::erase(me.clone())),
            sc.isize,
            uhidev_intr,
            USBD_DEFAULT_INTERVAL,
        ) else {
            return Err(Errno::EIO);
        };
        sc.st.lock().ipipe = Some(ipipe);

        let Some(ixfer) = usbd_alloc_xfer(&sc.udev) else {
            // Row 202: the C goes to out1 here and leaves the input pipe open.
            close_ipipe(sc);
            return Err(Errno::ENOMEM);
        };
        sc.st.lock().ixfer = Some(ixfer);
    }

    // Set up output interrupt pipe if an output interrupt endpoint exists.
    if sc.oep_addr != -1 {
        let Ok(opipe) = usbd_open_pipe(&sc.iface, sc.oep_addr as u8, 0) else {
            close_ipipe(sc);
            return Err(Errno::EIO);
        };
        sc.st.lock().opipe = Some(opipe.clone());

        let r = uhidev_open_out(sc, &opipe);
        if r.is_err() {
            // out3: Abort output pipe
            drop(sc.st.lock().opipe.take());
            usbd_close_pipe(opipe);
            // out2: Abort input pipe
            close_ipipe(sc);
        }
        return r;
    }

    Ok(())
}

/// `uhidev_open`'s output transfers and the Xbox One's initialization.
fn uhidev_open_out(sc: &UhidevCore, opipe: &PipeRef) -> Result<(), Errno> {
    let Some(oxfer) = usbd_alloc_xfer(&sc.udev) else {
        return Err(Errno::ENOMEM);
    };
    sc.st.lock().oxfer = Some(oxfer.clone());

    let Some(owxfer) = usbd_alloc_xfer(&sc.udev) else {
        return Err(Errno::ENOMEM);
    };
    sc.st.lock().owxfer = Some(owxfer);

    // XBox One controller initialization
    if sc.flags & UHIDEV_F_XB1 != 0 {
        let init_data: [u8; 5] = [0x05, 0x20, 0x00, 0x01, 0x00];
        usbd_setup_xfer(
            &oxfer,
            opipe,
            None,
            init_data.len() as u32,
            USBD_SYNCHRONOUS | USBD_CATCH,
            USBD_NO_TIMEOUT,
            None,
        );
        if usbd_xfer_copy_in(&oxfer, 0, &init_data).is_err() || usbd_transfer(&oxfer).is_err() {
            return Err(Errno::EIO);
        }
    }
    Ok(())
}

/// `out2`'s input pipe closed and forgotten.
fn close_ipipe(sc: &UhidevCore) {
    let p = sc.st.lock().ipipe.take();
    if let Some(p) = p {
        usbd_close_pipe(p);
    }
}

/// `uhidev_close`: a child closes the device: the last one closes the pipes.
pub fn uhidev_close(scd: &Uhidev) {
    let sc = &*scd.parent;

    if !scd.is_open() {
        return;
    }
    scd.state.fetch_and(!UHIDEV_OPEN, Ordering::Relaxed);
    let (opipe, ipipe, xfers) = {
        let mut st = sc.st.lock();
        st.refcnt -= 1;
        if st.refcnt != 0 {
            return;
        }
        (
            st.opipe.take(),
            st.ipipe.take(),
            [st.oxfer.take(), st.owxfer.take(), st.ixfer.take()],
        )
    };

    // Disable interrupts.
    if let Some(p) = opipe {
        usbd_close_pipe(p);
    }
    if let Some(p) = ipipe {
        usbd_close_pipe(p);
    }

    for x in xfers.into_iter().flatten() {
        usbd_free_xfer(x);
    }

    drop(sc.ibuf.replace(None));
}

/// `uhidev_report_type_conv`: the `UHID_*_REPORT` number of a parse's item kind, `None` for
/// a kind that is not a report type.
pub fn uhidev_report_type_conv(hid_type_id: HidKind) -> Option<u8> {
    match hid_type_id {
        hid_input => Some(UHID_INPUT_REPORT),
        hid_output => Some(UHID_OUTPUT_REPORT),
        hid_feature => Some(UHID_FEATURE_REPORT),
        _ => None,
    }
}

/// A class request on interface `ifaceno` for report `id` of type `type_`: `wValue` is the
/// type and the ID, `wIndex` the interface, `wLength` `len`.
fn report_request(
    ifaceno: i32,
    bm: u8,
    b: u8,
    type_: i32,
    id: i32,
    len: usize,
) -> UsbDeviceRequest {
    let mut req = UsbDeviceRequest {
        bmRequestType: bm,
        bRequest: b,
        ..UsbDeviceRequest::default()
    };
    usetw2(&mut req.wValue, type_ as u8, id as u8);
    usetw(&mut req.wIndex, ifaceno as u16);
    usetw(&mut req.wLength, len as u16);
    req
}

/// `id` (when not 0) then `data` written into `xfer`'s buffer from byte 0.
fn copy_report_in(xfer: &XferRef, id: i32, data: &[u8]) -> Result<(), UsbdStatus> {
    let off = if id > 0 {
        usbd_xfer_copy_in(xfer, 0, &[id as u8])?;
        1
    } else {
        0
    };
    usbd_xfer_copy_in(xfer, off, data)
}

/// `uhidev_set_report`'s work, for an interface with or without a core: the report on the
/// output pipe (`out`: the pipe and the internal write transfer), or a SET_REPORT request.
fn set_report_raw(
    udev: &DeviceRef,
    ifaceno: i32,
    out: Option<(PipeRef, Option<XferRef>)>,
    type_: i32,
    id: i32,
    data: &mut [u8],
) -> Result<usize, Errno> {
    let actlen = data.len();
    let len = data.len() + usize::from(id > 0);

    let failed = if let Some((opipe, owxfer)) = out {
        let Some(owxfer) = owxfer else {
            return Err(Errno::EIO);
        };
        usbd_setup_xfer(
            &owxfer,
            &opipe,
            None,
            len as u32,
            USBD_SYNCHRONOUS | USBD_CATCH,
            0,
            None,
        );
        if copy_report_in(&owxfer, id, data).is_err() || usbd_transfer(&owxfer).is_err() {
            let _ = usbd_clear_endpoint_stall(&opipe);
            true
        } else {
            false
        }
    } else {
        let req = report_request(
            ifaceno,
            UT_WRITE_CLASS_INTERFACE,
            UR_SET_REPORT,
            type_,
            id,
            len,
        );
        if id > 0 {
            // Prepend the reportID.
            let Some(mut buf) = MArray::new(M_TEMP, M_WAITOK, len, |i| {
                if i == 0 { id as u8 } else { data[i - 1] }
            }) else {
                return Err(Errno::ENOMEM);
            };
            usbd_do_request(udev, &req, &mut buf).is_err()
        } else {
            usbd_do_request(udev, &req, data).is_err()
        }
    };

    if failed { Err(Errno::EIO) } else { Ok(actlen) }
}

/// `uhidev_set_report`: send a report of type `type_` and ID `id` (prepended to the data
/// when not 0) on the output pipe, or as a SET_REPORT request when there is none. The
/// number of bytes of `data` sent.
pub fn uhidev_set_report(
    sc: &UhidevCore,
    type_: i32,
    id: i32,
    data: &mut [u8],
) -> Result<usize, Errno> {
    set_report_raw(&sc.udev, sc.ifaceno, sc.out(), type_, id, data)
}

/// `uhidev_set_report_async_cb`: the end of an asynchronous report on the output pipe.
pub fn uhidev_set_report_async_cb(xfer: &XferRef, priv_: Option<&AnyArc>, err: UsbdStatus) {
    if err == USBD_STALLED
        && let Some(sc) = priv_.and_then(|a| a.downcast_ref::<UhidevCore>())
    {
        let opipe = sc.st.lock().opipe.clone();
        if let Some(p) = opipe {
            let _ = usbd_clear_endpoint_stall_async(&p);
        }
    }
    usbd_free_xfer(xfer.clone());
}

/// `uhidev_set_report_async`: as [`uhidev_set_report`], without waiting; the data is copied
/// into the transfer.
pub fn uhidev_set_report_async(
    sc: &MArc<UhidevCore>,
    type_: i32,
    id: i32,
    data: &[u8],
) -> Result<usize, Errno> {
    let actlen = data.len();
    let len = data.len() + usize::from(id > 0);

    let Some(xfer) = usbd_alloc_xfer(&sc.udev) else {
        return Err(Errno::EIO);
    };

    if usbd_alloc_buffer(&xfer, len as u32).is_err() {
        usbd_free_xfer(xfer);
        return Err(Errno::EIO);
    }

    // Prepend the reportID.
    let opipe = sc.st.lock().opipe.clone();
    let failed = if let Some(opipe) = opipe {
        usbd_setup_xfer(
            &xfer,
            &opipe,
            Some(MArc::erase(sc.clone())),
            len as u32,
            USBD_NO_COPY,
            USBD_DEFAULT_TIMEOUT,
            Some(uhidev_set_report_async_cb),
        );
        if copy_report_in(&xfer, id, data).is_err() {
            usbd_free_xfer(xfer);
            true
        } else {
            // `done` is the callback's mark: cleared here, since `usbd_transfer` refuses a
            // dying device before it clears it itself and a pooled transfer keeps the last.
            xfer.set_done(false);
            let err = usbd_transfer(&xfer);
            // Row 200: an asynchronous transfer answers USBD_IN_PROGRESS (the C's `if
            // (usbd_transfer(xfer))` took it for a failure); a root hub's may complete at
            // once, its callback having freed it.
            if err != USBD_IN_PROGRESS && err != USBD_NORMAL_COMPLETION {
                let _ = usbd_clear_endpoint_stall_async(&opipe);
                // Row 199: a transfer refused before the pipe queued it is freed here (its
                // callback will not run); one the pipe queued and could not start
                // (`xhci_device_generic_start` on a halted pipe) is the queue's, freed by
                // its callback when the pipe is aborted; one completed at once (a root
                // hub's `start`) was freed by its callback already.
                if xfer.busy_free.get() == XFER_FREE && !xfer.done() {
                    usbd_free_xfer(xfer);
                }
                true
            } else {
                false
            }
        }
    } else if copy_report_in(&xfer, id, data).is_err() {
        usbd_free_xfer(xfer);
        true
    } else {
        let req = report_request(
            sc.ifaceno,
            UT_WRITE_CLASS_INTERFACE,
            UR_SET_REPORT,
            type_,
            id,
            len,
        );
        // usbd_request_async frees the transfer when it fails.
        usbd_request_async(xfer, &req, None, None).is_err()
    };

    if failed { Err(Errno::EIO) } else { Ok(actlen) }
}

/// `uhidev_get_report`: read a report of type `type_` and ID `id` with a GET_REPORT request
/// into `data`. The number of bytes the device returned (including the report ID when
/// `id` is not 0, as the C's `actlen`).
pub fn uhidev_get_report(
    sc: &UhidevCore,
    type_: i32,
    id: i32,
    data: &mut [u8],
) -> Result<usize, Errno> {
    let mut actlen: i32 = 0;
    let len = data.len() + usize::from(id > 0);

    let req = report_request(
        sc.ifaceno,
        UT_READ_CLASS_INTERFACE,
        UR_GET_REPORT,
        type_,
        id,
        len,
    );

    let err = if id > 0 {
        let Some(mut buf) = MArray::new(M_TEMP, M_WAITOK, len, |_| 0u8) else {
            return Err(Errno::ENOMEM);
        };
        let err = usbd_do_request_flags(
            &sc.udev,
            &req,
            &mut buf,
            0,
            Some(&mut actlen),
            USBD_DEFAULT_TIMEOUT,
        );
        // Skip the reportID.
        data.copy_from_slice(&buf[1..]);
        err
    } else {
        usbd_do_request_flags(
            &sc.udev,
            &req,
            data,
            0,
            Some(&mut actlen),
            USBD_DEFAULT_TIMEOUT,
        )
    };

    if err != USBD_NORMAL_COMPLETION && err != USBD_SHORT_XFER {
        Err(Errno::EIO)
    } else {
        Ok(actlen.max(0) as usize)
    }
}

/// `uhidev_get_report_async`'s callback: `(arg, id, report)`, the report without its ID, or
/// `None` when the request failed (the C's `len == -1`).
pub type UhidevGetReportCb = fn(arg: &AnyArc, id: i32, report: Option<&[u8]>);

/// `struct uhidev_async_info`: what `uhidev_get_report_async_cb` needs to deliver the report;
/// the destination (the C's caller's `data`) is the request's own.
struct UhidevAsyncInfo {
    /// `callback`.
    callback: UhidevGetReportCb,
    /// `priv`.
    arg: AnyArc,
    /// `data`: `len` bytes.
    data: LoanSlot<Option<MArray<u8>>>,
    /// `id`.
    id: i32,
}

/// `uhidev_get_report_async_cb`: the end of `uhidev_get_report_async`: the report copied
/// (without its ID) and handed to the caller's function.
pub fn uhidev_get_report_async_cb(xfer: &XferRef, priv_: Option<&AnyArc>, err: UsbdStatus) {
    let dying = xfer.pipe().is_none_or(|p| usbd_is_dying(p.device()));
    if let Some(info) = priv_.and_then(|a| a.downcast_ref::<UhidevAsyncInfo>())
        && !dying
    {
        let mut data = info.data.lend();
        let mut report = None;
        if (err == USBD_NORMAL_COMPLETION || err == USBD_SHORT_XFER)
            && let Some(d) = data.as_mut()
        {
            let off = usize::from(info.id > 0);
            let n = (xfer.actlen.get() as usize)
                .saturating_sub(off)
                .min(d.len());
            let n = usbd_xfer_copy_out(xfer, off, &mut d[..n]);
            report = Some(&d[..n]);
        }
        (info.callback)(&info.arg, info.id, report);
    }
    usbd_free_xfer(xfer.clone());
}

/// `uhidev_get_report_async`: as [`uhidev_get_report`], without waiting: `callback(arg, id,
/// report)` is called with the report (`len` bytes at most) when it arrives. The length
/// asked for.
pub fn uhidev_get_report_async(
    sc: &UhidevCore,
    type_: i32,
    id: i32,
    len: usize,
    arg: AnyArc,
    callback: UhidevGetReportCb,
) -> Result<usize, Errno> {
    let actlen = len;
    let xlen = len + usize::from(id > 0);

    let Some(xfer) = usbd_alloc_xfer(&sc.udev) else {
        return Err(Errno::EIO);
    };

    if usbd_alloc_buffer(&xfer, xlen as u32).is_err() {
        usbd_free_xfer(xfer);
        return Err(Errno::EIO);
    }

    let info = MArray::new(M_TEMP, M_NOWAIT, len, |_| 0u8).and_then(|data| {
        MArc::new(
            M_TEMP,
            M_NOWAIT,
            UhidevAsyncInfo {
                callback,
                arg,
                data: LoanSlot::new(Some(data)),
                id,
            },
        )
    });
    let Some(info) = info else {
        usbd_free_xfer(xfer);
        return Err(Errno::EIO);
    };

    let req = report_request(
        sc.ifaceno,
        UT_READ_CLASS_INTERFACE,
        UR_GET_REPORT,
        type_,
        id,
        xlen,
    );

    // usbd_request_async frees the transfer (and the info with it) when it fails.
    if usbd_request_async(
        xfer,
        &req,
        Some(MArc::erase(info)),
        Some(uhidev_get_report_async_cb),
    )
    .is_err()
    {
        return Err(Errno::EIO);
    }

    Ok(actlen)
}

/// `uhidev_write`: write `data` on the output pipe, synchronously.
pub fn uhidev_write(sc: &UhidevCore, data: &[u8]) -> UsbdStatus {
    let Some((opipe, Some(owxfer))) = sc.out() else {
        return USBD_INVAL;
    };

    usbd_setup_xfer(
        &owxfer,
        &opipe,
        None,
        data.len() as u32,
        USBD_SYNCHRONOUS | USBD_CATCH,
        0,
        None,
    );
    let error = match usbd_xfer_copy_in(&owxfer, 0, data) {
        Ok(()) => usbd_transfer(&owxfer),
        Err(e) => e,
    };
    if error.is_err() {
        let _ = usbd_clear_endpoint_stall(&opipe);
    }

    error
}

/// The size of the report of type `ucr_report` for `uhidev_ioctl`'s `USB_GET_REPORT` and
/// `USB_SET_REPORT`; row 201 (F2): `EINVAL` past `ucr_data`.
fn report_size(sc: &Uhidev, ucr_report: i32) -> Result<usize, Errno> {
    let size = if ucr_report == i32::from(UHID_INPUT_REPORT) {
        sc.isize
    } else if ucr_report == i32::from(UHID_OUTPUT_REPORT) {
        sc.osize
    } else if ucr_report == i32::from(UHID_FEATURE_REPORT) {
        sc.fsize
    } else {
        return Err(Errno::EINVAL);
    };
    let size = usize::try_from(size).unwrap_or(0);
    if size > UCR_DATA_SIZE {
        return Err(Errno::EINVAL);
    }
    Ok(size)
}

/// The `i32` at byte `off` of an ioctl's argument.
fn arg_i32(data: &[u8], off: usize) -> Result<i32, Errno> {
    data.get(off..off + 4)
        .and_then(|b| b.try_into().ok())
        .map(i32::from_ne_bytes)
        .ok_or(Errno::EINVAL)
}

/// `v` written as the `i32` at byte `off` of an ioctl's argument.
fn set_arg_i32(data: &mut [u8], off: usize, v: i32) -> Result<(), Errno> {
    let b = data.get_mut(off..off + 4).ok_or(Errno::EINVAL)?;
    b.copy_from_slice(&v.to_ne_bytes());
    Ok(())
}

/// `uhidev_ioctl`: the generic HID ioctls (`USB_GET_REPORT_DESC`, `USB_GET_REPORT`,
/// `USB_SET_REPORT`, `USB_GET_REPORT_ID`) for a child, on the ioctl's argument in place.
/// `Ok(false)` where the C returns `-1`: not one of them.
pub fn uhidev_ioctl(sc: &Uhidev, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
    match cmd {
        USB_GET_REPORT_DESC => {
            let doff = offset_of!(UsbCtlReportDesc, ucrd_data);
            let desc = uhidev_report_desc(&sc.parent);
            let size = desc.len().min(UCR_DATA_SIZE);
            let dst = data.get_mut(doff..doff + size).ok_or(Errno::EINVAL)?;
            dst.copy_from_slice(&desc[..size]);
            set_arg_i32(data, offset_of!(UsbCtlReportDesc, ucrd_size), size as i32)?;
        }
        USB_GET_REPORT => {
            let ucr_report = arg_i32(data, offset_of!(UsbCtlReport, ucr_report))?;
            let size = report_size(sc, ucr_report)?;
            let doff = offset_of!(UsbCtlReport, ucr_data);
            let buf = data.get_mut(doff..doff + size).ok_or(Errno::EINVAL)?;
            let r = uhidev_get_report(&sc.parent, ucr_report, i32::from(sc.report_id), buf);
            if r != Ok(size) {
                return Err(Errno::EIO);
            }
        }
        USB_SET_REPORT => {
            let ucr_report = arg_i32(data, offset_of!(UsbCtlReport, ucr_report))?;
            let size = report_size(sc, ucr_report)?;
            let doff = offset_of!(UsbCtlReport, ucr_data);
            let buf = data.get_mut(doff..doff + size).ok_or(Errno::EINVAL)?;
            let r = uhidev_set_report(&sc.parent, ucr_report, i32::from(sc.report_id), buf);
            if r != Ok(size) {
                return Err(Errno::EIO);
            }
        }
        USB_GET_REPORT_ID => {
            set_arg_i32(data, 0, i32::from(sc.report_id))?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// `uhidev_set_report_dev`: give report ID `repid` to the child whose header is `dev` (which
/// has the device open), as a driver that claimed several report IDs does for those it did
/// not. The child's slot is found by a walk of the table (the module's Redesign).
pub fn uhidev_set_report_dev(sc: &UhidevCore, dev: &Uhidev, repid: usize) -> Result<(), Errno> {
    if !dev.is_open() {
        return Err(Errno::ENODEV);
    }
    if repid >= sc.nrepid as usize {
        return Err(Errno::EINVAL);
    }

    let me = (0..sc.subdevs.len()).find_map(|i| {
        sc.child(i).filter(|c| {
            c.reg
                .as_ref()
                .is_some_and(|r| core::ptr::eq(&raw const *r.hdev, dev))
        })
    });
    let Some(me) = me else {
        return Err(Errno::ENODEV);
    };
    sc.set_child(repid, Some(me));
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for uhidev(4) over the kernel's USB test double: the report's split (row
    // 400), the descriptor's maximum ID and its replacements, the attach's offers (one child
    // per report ID, a claiming child in several slots detached once), a zero-length report
    // descriptor refused (row 198), the interrupt's dispatch, the open count, the
    // asynchronous report on the output pipe (rows 199 and 200), the report ioctls and their
    // bound (row 201), and `uhidev_set_report_dev`.

    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use sysdefs::dev::usb::usb::{
        UDESC_CONFIG, UDESC_ENDPOINT, UDESC_INTERFACE, UR_CLEAR_FEATURE, UR_GET_DESCRIPTOR,
        UT_READ, ugetw,
    };
    use sysdefs::dev::usb::usbhid::{UDESC_HID, UDESC_REPORT};

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{DETACH_FORCE, FSTATE_STAR};
    use crate::dev::usb::usb_subr::usbd_fill_iface_data;
    use crate::dev::usb::usbdi::fake_hc::{
        self, Answer, Attached, Event, FakeHc, HALTED, HOLD, REFUSE, attach, serialize,
    };
    use crate::dev::usb::usbdivar::{M_USB, UsbdConfig};
    use crate::testutil::printf_count;

    /// A keyboard-like descriptor with no report ID: input 4 bytes, output 1.
    pub(crate) const ONE_ID: [u8; 22] = [
        0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x75, 0x08, 0x95, 0x04, 0x15, 0x00, 0x26, 0xff, 0x00,
        0x81, 0x02, 0x95, 0x01, 0x91, 0x02, 0xc0,
    ];

    /// Three report IDs: 1 (input 2 bytes), 2 (input 3 bytes), 3 (output 1 byte).
    pub(crate) const THREE_IDS: [u8; 32] = [
        0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, 0x85, 0x01,
        0x95, 0x02, 0x81, 0x02, 0x85, 0x02, 0x95, 0x03, 0x81, 0x02, 0x85, 0x03, 0x95, 0x01, 0x91,
        0x02, 0xc0,
    ];

    /// A configuration of one HID interface: its HID descriptor (report descriptor of `rlen`
    /// bytes), an interrupt IN endpoint 0x81 and, with `out`, an interrupt OUT 0x02.
    fn hid_cdesc(rlen: u16, out: bool) -> Vec<u8> {
        let nep: u8 = 1 + u8::from(out);
        let total = 9 + 9 + 9 + 7 * usize::from(nep);
        let mut v = vec![9, UDESC_CONFIG, total as u8, 0, 1, 1, 0, 0x80, 50];
        v.extend_from_slice(&[9, UDESC_INTERFACE, 0, 0, nep, UICLASS_HID, 1, 1, 0]);
        let [lo, hi] = rlen.to_le_bytes();
        v.extend_from_slice(&[9, UDESC_HID, 0x11, 0x01, 0, 1, UDESC_REPORT, lo, hi]);
        v.extend_from_slice(&[7, UDESC_ENDPOINT, 0x81, UE_INTERRUPT, 8, 0, 10]);
        if out {
            v.extend_from_slice(&[7, UDESC_ENDPOINT, 0x02, UE_INTERRUPT, 8, 0, 10]);
        }
        v
    }

    /// The device's model: the report descriptor, a read's bytes 0x5a, a write answered.
    fn answer(rdesc: &'static [u8]) -> Answer {
        Box::new(move |_addr, req| {
            if req.bRequest == UR_GET_DESCRIPTOR && (ugetw(req.wValue) >> 8) as u8 == UDESC_REPORT {
                Ok(rdesc.to_vec())
            } else if req.bmRequestType & UT_READ != 0 {
                Ok(vec![0x5a; usize::from(ugetw(req.wLength))])
            } else {
                Ok(Vec::new())
            }
        })
    }

    /// What the test child does in the claiming pass: nothing, or claim every report ID.
    static CLAIM_ALL: AtomicUsize = AtomicUsize::new(0);
    /// The test children detached.
    static DETACHED: AtomicUsize = AtomicUsize::new(0);
    /// The reports the test children got: (their report ID, the report).
    static GOT: Mutex<Vec<(u8, Vec<u8>)>> = Mutex::new(Vec::new());

    /// The reports so far, emptied.
    fn got() -> Vec<(u8, Vec<u8>)> {
        core::mem::take(&mut *GOT.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The test child, `thid`: takes any offer (all the IDs when `CLAIM_ALL`).
    struct Thid;
    /// Its units.
    static THID_UNITS: UnitTable = UnitTable::new();
    /// Its row's driver.
    static THID: Typed<Thid> = Typed::NEW;

    /// The test child's softc: its header.
    struct ThidSc {
        hdev: OnceStatic<MArc<Uhidev>>,
    }

    /// The test child's handler: records the report.
    struct Rec(u8);

    impl UhidevChild for Rec {
        fn intr(&self, report: &mut [u8]) {
            GOT.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((self.0, report.to_vec()));
        }
    }

    impl Driver for Thid {
        const NAME: &'static [u8] = b"thid";
        const CLASS: Devclass = DV_DULL;
        type Bus = Uhidbus;
        type Softc = ThidSc;
        fn units() -> &'static UnitTable {
            &THID_UNITS
        }
        fn softc(_id: &Ident<'_>) -> ThidSc {
            ThidSc {
                hdev: OnceStatic::new(),
            }
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, uha: &UhidevAttachArg) -> i32 {
            if uha.claim_multiple_reportid() {
                if CLAIM_ALL.load(Ordering::Relaxed) == 0 {
                    return 0;
                }
                for i in 1..uha.nreports as usize {
                    uha.claim(i);
                }
            }
            1
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, sc: &ThidSc, uha: &UhidevAttachArg) {
            let hdev = MArc::new(M_USBDEV, M_WAITOK, Uhidev::new(&uha.parent, uha.reportid))
                .expect("hdev");
            uha.register(hdev.clone(), Box::new(Rec(uha.reportid)));
            let _ = sc.hdev.set(hdev);
        }
        fn detach(_dev: &DevRef, _sc: &ThidSc, _flags: i32) -> Result<(), Errno> {
            DETACHED.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// A HID device on a bus of the test double, its tree's root, and the locks.
    pub(crate) struct HidDev {
        pub(crate) hc: &'static FakeHc,
        pub(crate) a: Attached,
        top: DevRef,
        _m: MutexGuard<'static, ()>,
        _s: MutexGuard<'static, ()>,
    }

    impl HidDev {
        /// A device of `rdesc` (its HID descriptor saying `rlen` bytes), with an output
        /// endpoint when `out`; rows `uhidev at usbtst` and `child at uhidev`.
        pub(crate) fn make(
            rdesc: &'static [u8],
            rlen: u16,
            out: bool,
            child: &'static dyn crate::dev::device::DriverOps,
        ) -> Self {
            let s = serialize();
            let hc = FakeHc::make();
            let a = attach(hc);
            let cd = hid_cdesc(rlen, out);
            let ifaces = MArray::new(M_USB, M_NOWAIT, 1, |_| a.iface.clone());
            let bytes = UsbdConfig::bytes_alloc(&cd).expect("bytes");
            a.dev
                .set_cfg(Some(UsbdConfig::alloc(bytes, ifaces).expect("cfg")));
            assert_eq!(usbd_fill_iface_data(&a.dev, 0, 0), USBD_NORMAL_COMPLETION);
            hc.set_answer(answer(rdesc));
            let (m, top) = crate::dev::usb::usb_subr::tests::root();
            add_row(row_loc(&UHIDEV, &[0], &[], 0, FSTATE_STAR, 0));
            add_row(row_loc(child, &[1], &[], 0, FSTATE_STAR, 0));
            CLAIM_ALL.store(0, Ordering::Relaxed);
            DETACHED.store(0, Ordering::Relaxed);
            got();
            fake_hc::take_log();
            Self {
                hc,
                a,
                top,
                _m: m,
                _s: s,
            }
        }

        /// The interface's attach argument.
        pub(crate) fn uaa(&self, vendor: i32, product: i32) -> UsbAttachArg {
            UsbAttachArg {
                port: 1,
                configno: 1,
                ifaceno: 0,
                vendor,
                product,
                release: 0,
                device: self.a.dev.clone(),
                iface: Some(self.a.iface.clone()),
                usegeneric: 0,
                config: None,
                cookie: 0,
            }
        }

        /// uhidev(4) attached to the interface.
        pub(crate) fn attach(&self) -> DevRef {
            self.attach_as(0, 0)
        }

        /// uhidev(4) attached to the interface of the device `vendor`, `product`.
        pub(crate) fn attach_as(&self, vendor: i32, product: i32) -> DevRef {
            let uaa = self.uaa(vendor, product);
            hal::sync::klock::kernel_lock();
            let d = config_found_sm(&self.top, &Aux::Typed(&uaa), None, None);
            hal::sync::klock::kernel_unlock();
            d.expect("uhidev")
        }

        /// The interface's core.
        pub(crate) fn core(dev: &DevRef) -> MArc<UhidevCore> {
            let sc = dev
                .softc()
                .downcast_ref::<UhidevSoftc>()
                .expect("uhidev softc");
            sc.core().expect("core").clone()
        }

        /// uhidev(4) detached.
        pub(crate) fn detach(&self, dev: DevRef) {
            hal::sync::klock::kernel_lock();
            assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
            hal::sync::klock::kernel_unlock();
        }
    }

    /// An input report of `actlen` bytes `fill`, `fill + 1`, ... on the interface's input
    /// pipe, which the controller then restarts (the double leaves that to the test).
    pub(crate) fn deliver(hc: &FakeHc, core: &UhidevCore, fill: u8, actlen: u32) {
        hc.fill.store(fill, Ordering::Relaxed);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, actlen));
        let p = core.st.lock().ipipe.clone().expect("ipipe");
        let x = p.lock().intrxfer.clone().expect("intrxfer");
        let _ = p.ops().start(&p, &x);
    }

    /// The node of report ID `rep`'s child.
    pub(crate) fn child_dev(core: &UhidevCore, rep: usize) -> DevRef {
        core.child(rep).expect("child").dev.clone()
    }

    /// The node of report ID `rep`'s child, if a driver attached there.
    pub(crate) fn try_child_dev(core: &UhidevCore, rep: usize) -> Option<DevRef> {
        core.child(rep).map(|c| c.dev.clone())
    }

    /// The header of report ID `rep`'s child.
    pub(crate) fn hdev_of(core: &UhidevCore, rep: usize) -> MArc<Uhidev> {
        let c = core.child(rep).expect("child");
        c.reg.as_ref().expect("registered").hdev.clone()
    }

    #[test]
    fn the_report_id_is_the_first_byte_unless_there_is_only_one() {
        // (nrepid, bytes, split)
        let cases: [(usize, &[u8], Option<(usize, usize)>); 5] = [
            (1, &[1, 2, 3], Some((0, 0))),
            (1, &[], Some((0, 0))),
            (3, &[2, 0xaa, 0xbb], Some((2, 1))),
            (3, &[0, 0xaa], Some((0, 1))),
            // Row 197: no byte, no report ID (the C's cc-- would wrap).
            (3, &[], None),
        ];
        for (n, b, want) in cases {
            assert_eq!(uhidev_split_report(n, b), want, "{n} {b:?}");
        }
    }

    #[test]
    fn maxrepid_of_a_descriptor() {
        assert_eq!(uhidev_maxrepid(&ONE_ID), 0);
        assert_eq!(uhidev_maxrepid(&THREE_IDS), 3);
        assert_eq!(uhidev_maxrepid(&[]), -1);
    }

    #[test]
    fn report_types_map_to_the_uhid_numbers() {
        assert_eq!(uhidev_report_type_conv(hid_input), Some(UHID_INPUT_REPORT));
        assert_eq!(
            uhidev_report_type_conv(hid_output),
            Some(UHID_OUTPUT_REPORT)
        );
        assert_eq!(
            uhidev_report_type_conv(hid_feature),
            Some(UHID_FEATURE_REPORT)
        );
        assert_eq!(uhidev_report_type_conv(hid_all), None);
    }

    /// An interface descriptor of `class`/`sub`/`proto`.
    fn idesc(class: u8, sub: u8, proto: u8) -> UsbInterfaceDescriptor {
        UsbInterfaceDescriptor {
            bLength: 9,
            bDescriptorType: UDESC_INTERFACE,
            bInterfaceNumber: 0,
            bAlternateSetting: 0,
            bNumEndpoints: 1,
            bInterfaceClass: class,
            bInterfaceSubClass: sub,
            bInterfaceProtocol: proto,
            iInterface: 0,
        }
    }

    #[test]
    fn broken_or_missing_descriptors_are_replaced() {
        let d = HidDev::make(&ONE_ID, ONE_ID.len() as u16, false, &THID);
        let hid = idesc(UICLASS_HID, 0, 0);
        let rd = |id: &UsbInterfaceDescriptor, v: u16, p: u16, f: &mut u32| {
            uhidev_use_rdesc(&d.a.dev, 0, id, i32::from(v), i32::from(p), f)
                .expect("memory")
                .map(|m| m.to_vec())
        };
        let mut f = 0;
        let wacom = USB_VENDOR_WACOM;
        assert_eq!(
            rd(&hid, wacom, USB_PRODUCT_WACOM_GRAPHIRE, &mut f).as_deref(),
            Some(&UHID_GRAPHIRE_REPORT_DESCR[..])
        );
        d.hc.take_written();
        assert_eq!(
            rd(&hid, wacom, USB_PRODUCT_WACOM_GRAPHIRE4_4X5, &mut f).as_deref(),
            Some(&UHID_GRAPHIRE3_4X5_REPORT_DESCR[..])
        );
        // The Graphire 3 and 4 are put in their mode first: feature report 2, [2, 2].
        assert_eq!(d.hc.take_written(), vec![vec![2, 2, 2]]);
        assert_eq!(rd(&hid, 0x0627, 1, &mut f), None);
        let xb360 = idesc(
            UICLASS_VENDOR,
            UISUBCLASS_XBOX360_CONTROLLER,
            UIPROTO_XBOX360_GAMEPAD,
        );
        assert_eq!(
            rd(&xb360, 0x045e, 0x028e, &mut f).as_deref(),
            Some(&UHID_XB360GP_REPORT_DESCR[..])
        );
        assert_eq!(f, 0);
        let xb1 = idesc(
            UICLASS_VENDOR,
            UISUBCLASS_XBOXONE_CONTROLLER,
            UIPROTO_XBOXONE_GAMEPAD,
        );
        assert_eq!(
            rd(&xb1, 0x045e, 0x02ea, &mut f).as_deref(),
            Some(&UHID_XBONEGP_REPORT_DESCR[..])
        );
        assert_eq!(f, UHIDEV_F_XB1);
    }

    /// Each report ID with something in it gets a child (ID 0, empty, does not); an input
    /// report goes to its ID's child while open, without its ID byte; a bad ID is printed; a
    /// report of no byte is dropped (row 197); the detach detaches each child once.
    #[test]
    fn a_child_per_report_id_gets_its_reports() {
        let d = HidDev::make(&THREE_IDS, THREE_IDS.len() as u16, false, &THID);
        let iclass = printf_count("iclass 3/1, 3 report ids");
        let dev = d.attach();
        assert_eq!(printf_count("iclass 3/1, 3 report ids"), iclass + 1);
        let core = HidDev::core(&dev);
        assert_eq!(core.nrepid(), 4);
        assert_eq!(core.isize, 4);
        assert!(core.child(0).is_none());
        for rep in 1..=3 {
            assert_eq!(hdev_of(&core, rep).report_id, rep as u8);
        }
        let h2 = hdev_of(&core, 2);
        assert_eq!((h2.isize, h2.osize, h2.fsize), (3, 0, 0));
        let h3 = hdev_of(&core, 3);
        assert_eq!((h3.isize, h3.osize, h3.fsize), (0, 1, 0));

        // Not open: nothing is opened, nothing delivered.
        assert_eq!(d.hc.inflight(), 0);
        assert_eq!(uhidev_open(&h2), Ok(()));
        assert_eq!(uhidev_open(&h2), Err(Errno::EBUSY));
        assert_eq!(d.hc.inflight(), 1);

        deliver(d.hc, &core, 2, 4);
        assert_eq!(got(), vec![(2, vec![3, 4, 5])]);
        // ID 1's child is not open.
        deliver(d.hc, &core, 1, 3);
        assert_eq!(got(), vec![]);
        // A bad report ID.
        let bad = printf_count("uhidev_intr: bad repid 9\n");
        deliver(d.hc, &core, 9, 2);
        assert_eq!(printf_count("uhidev_intr: bad repid 9\n"), bad + 1);
        // Row 197: a report of no byte.
        deliver(d.hc, &core, 0, 0);
        assert_eq!(got(), vec![]);
        assert_eq!(d.hc.inflight(), 1, "the pipe goes on");

        uhidev_close(&h2);
        assert_eq!(d.hc.inflight(), 0);
        drop((h2, h3, core));
        d.detach(dev);
        assert_eq!(DETACHED.load(Ordering::Relaxed), 3);
    }

    /// A child claiming every report ID sits in every slot; the detach detaches it once.
    #[test]
    fn a_claiming_child_is_detached_once() {
        let d = HidDev::make(&THREE_IDS, THREE_IDS.len() as u16, false, &THID);
        CLAIM_ALL.store(1, Ordering::Relaxed);
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let c1 = core.child(1).expect("slot 1");
        for rep in 2..=3 {
            assert!(MArc::ptr_eq(&c1, &core.child(rep).expect("slot")));
        }
        assert!(core.child(0).is_none());
        let h = hdev_of(&core, 1);
        assert_eq!(h.report_id, 0);
        uhidev_open(&h).expect("open");
        deliver(d.hc, &core, 3, 2);
        assert_eq!(got(), vec![(0, vec![4])]);
        uhidev_close(&h);
        drop((h, c1, core));
        d.detach(dev);
        assert_eq!(DETACHED.load(Ordering::Relaxed), 1);
    }

    /// Row 198: a HID descriptor that says its report descriptor has no byte: refused.
    #[test]
    fn a_zero_length_report_descriptor_is_refused() {
        let d = HidDev::make(&THREE_IDS, 0, false, &THID);
        let n = printf_count(": no report descriptor\n");
        let dev = d.attach();
        assert_eq!(printf_count(": no report descriptor\n"), n + 1);
        let sc = dev.softc().downcast_ref::<UhidevSoftc>().expect("softc");
        assert!(sc.core().is_none());
        d.detach(dev);
        assert_eq!(DETACHED.load(Ordering::Relaxed), 0);
    }

    /// The pipes are opened by the first opener and closed by the last.
    #[test]
    fn the_pipes_follow_the_open_count() {
        let d = HidDev::make(&THREE_IDS, THREE_IDS.len() as u16, true, &THID);
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let (h1, h2) = (hdev_of(&core, 1), hdev_of(&core, 2));
        fake_hc::take_log();
        uhidev_open(&h1).expect("open 1");
        let opens = fake_hc::take_log()
            .into_iter()
            .filter(|e| matches!(e, Event::Open(_)))
            .collect::<Vec<_>>();
        assert_eq!(opens, vec![Event::Open(0x81), Event::Open(0x02)]);
        uhidev_open(&h2).expect("open 2");
        assert!(
            !fake_hc::take_log()
                .iter()
                .any(|e| matches!(e, Event::Open(_)))
        );
        assert_eq!(core.st.lock().refcnt, 2);
        uhidev_close(&h1);
        assert!(core.out().is_some());
        uhidev_close(&h2);
        assert!(core.out().is_none());
        assert!(core.st.lock().ipipe.is_none());
        let closes = fake_hc::take_log()
            .into_iter()
            .filter(|e| matches!(e, Event::Close(_)))
            .count();
        assert_eq!(closes, 2);
        uhidev_close(&h2);
        assert_eq!(core.st.lock().refcnt, 0, "a second close is nothing");
        drop((h1, h2, core));
        d.detach(dev);
    }

    /// Row 200: an asynchronous report on the output pipe in progress is a success, with no
    /// stall cleared; row 199: one the controller refuses is freed, and fails.
    #[test]
    fn an_async_report_on_the_output_pipe() {
        let d = HidDev::make(&THREE_IDS, THREE_IDS.len() as u16, true, &THID);
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let h3 = hdev_of(&core, 3);
        uhidev_open(&h3).expect("open");
        d.hc.take_requests();
        let inflight = d.hc.inflight();
        assert_eq!(
            uhidev_set_report_async(&core, i32::from(UHID_OUTPUT_REPORT), 3, &[7]),
            Ok(1)
        );
        assert_eq!(d.hc.inflight(), inflight + 1);
        assert!(
            !d.hc
                .take_requests()
                .iter()
                .any(|r| r.bRequest == UR_CLEAR_FEATURE)
        );

        d.hc.mode.store(REFUSE, Ordering::Relaxed);
        let frees = d.hc.frees.load(Ordering::Relaxed);
        assert_eq!(
            uhidev_set_report_async(&core, i32::from(UHID_OUTPUT_REPORT), 3, &[7]),
            Err(Errno::EIO)
        );
        // Ours and the stall's clearing request (refused too).
        assert_eq!(d.hc.frees.load(Ordering::Relaxed), frees + 2);
        d.hc.mode.store(HOLD, Ordering::Relaxed);

        uhidev_close(&h3);
        drop((h3, core));
        d.detach(dev);
    }

    /// Row 199: a report the output pipe queued but could not start (a halted pipe) is the
    /// queue's: not freed at the refusal, freed once by its callback when the close aborts
    /// the pipe.
    #[test]
    fn an_async_report_queued_on_a_halted_pipe_is_freed_once() {
        let d = HidDev::make(&THREE_IDS, THREE_IDS.len() as u16, true, &THID);
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let h3 = hdev_of(&core, 3);
        uhidev_open(&h3).expect("open");
        d.hc.mode.store(HALTED, Ordering::Relaxed);
        let frees = d.hc.frees.load(Ordering::Relaxed);
        let not_free = printf_count("not free");
        assert_eq!(
            uhidev_set_report_async(&core, i32::from(UHID_OUTPUT_REPORT), 3, &[7]),
            Err(Errno::EIO)
        );
        // Only the stall's clearing request, which the device model answers, is freed.
        assert_eq!(d.hc.frees.load(Ordering::Relaxed), frees + 1);
        d.hc.mode.store(HOLD, Ordering::Relaxed);

        uhidev_close(&h3);
        assert!(d.hc.frees.load(Ordering::Relaxed) > frees + 1);
        assert_eq!(printf_count("not free"), not_free);
        drop((h3, core));
        d.detach(dev);
    }

    /// The report ioctls on the argument's bytes: the ID, the descriptor, a report read and
    /// written by control requests; row 201: a report larger than `ucr_data` is `EINVAL`.
    #[test]
    fn the_generic_hid_ioctls() {
        let d = HidDev::make(&ONE_ID, ONE_ID.len() as u16, false, &THID);
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let h = hdev_of(&core, 0);

        let mut id = [0xffu8; 4];
        assert_eq!(uhidev_ioctl(&h, USB_GET_REPORT_ID, &mut id, 0), Ok(true));
        assert_eq!(i32::from_ne_bytes(id), 0);

        let mut rd = vec![0u8; size_of::<UsbCtlReportDesc>()];
        assert_eq!(uhidev_ioctl(&h, USB_GET_REPORT_DESC, &mut rd, 0), Ok(true));
        assert_eq!(arg_i32(&rd, 0), Ok(ONE_ID.len() as i32));
        assert_eq!(&rd[4..4 + ONE_ID.len()], &ONE_ID[..]);

        let mut re = vec![0u8; size_of::<UsbCtlReport>()];
        re[..4].copy_from_slice(&i32::from(UHID_INPUT_REPORT).to_ne_bytes());
        assert_eq!(uhidev_ioctl(&h, USB_GET_REPORT, &mut re, 0), Ok(true));
        assert_eq!(&re[4..9], &[0x5a, 0x5a, 0x5a, 0x5a, 0]);

        re[..4].copy_from_slice(&i32::from(UHID_OUTPUT_REPORT).to_ne_bytes());
        re[4] = 0x21;
        d.hc.take_written();
        assert_eq!(uhidev_ioctl(&h, USB_SET_REPORT, &mut re, 0), Ok(true));
        assert_eq!(d.hc.take_written(), vec![vec![0x21]]);

        re[..4].copy_from_slice(&9i32.to_ne_bytes());
        assert_eq!(
            uhidev_ioctl(&h, USB_GET_REPORT, &mut re, 0),
            Err(Errno::EINVAL)
        );

        // Row 201: a report of 1,100 bytes does not fit `ucr_data`.
        let big = Uhidev {
            parent: core.clone(),
            report_id: 0,
            state: AtomicU8::new(0),
            isize: 1100,
            osize: 1025,
            fsize: 1024,
        };
        for (ty, want) in [
            (UHID_INPUT_REPORT, Err(Errno::EINVAL)),
            (UHID_OUTPUT_REPORT, Err(Errno::EINVAL)),
        ] {
            re[..4].copy_from_slice(&i32::from(ty).to_ne_bytes());
            assert_eq!(uhidev_ioctl(&big, USB_GET_REPORT, &mut re, 0), want);
            assert_eq!(uhidev_ioctl(&big, USB_SET_REPORT, &mut re, 0), want);
        }
        assert_eq!(report_size(&big, i32::from(UHID_FEATURE_REPORT)), Ok(1024));

        assert_eq!(uhidev_ioctl(&h, 0x1234, &mut [], 0), Ok(false));
        drop((h, big, core));
        d.detach(dev);
    }

    /// `uhidev_set_report_dev`: refused while the child is closed or for an ID past the
    /// table; otherwise the ID's reports go to that child (here ID 0, which had none), and
    /// the detach detaches it once.
    #[test]
    fn a_child_gets_a_report_id_only_while_open() {
        let d = HidDev::make(&THREE_IDS, THREE_IDS.len() as u16, false, &THID);
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let h1 = hdev_of(&core, 1);
        assert_eq!(uhidev_set_report_dev(&core, &h1, 0), Err(Errno::ENODEV));
        uhidev_open(&h1).expect("open");
        assert_eq!(uhidev_set_report_dev(&core, &h1, 4), Err(Errno::EINVAL));
        assert_eq!(uhidev_set_report_dev(&core, &h1, 0), Ok(()));
        deliver(d.hc, &core, 0, 2);
        assert_eq!(got(), vec![(1, vec![1])]);
        uhidev_close(&h1);
        drop((h1, core));
        d.detach(dev);
        assert_eq!(DETACHED.load(Ordering::Relaxed), 3);
    }
}
/* </TESTS> */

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
 * Copyright (c) 2016 Frank Groeneveld <frank@frankgroeneveld.nl>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* </LICENSES> */

/* <CODE> */
//! uwacom(4): the USB Wacom tablet driver, a child of `uhidev(4)`: it decodes the reports of
//! the Intuos Draw, One S/M and Intuos S tablets and feeds `wsmouse(4)` (as a touch panel).
//!
//! Upstream: sys/dev/usb/uwacom.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/uwacom.rs@e8249449d905
//!
//! `uwacom_match` takes only the four Wacom products of `uwacom_devs` (and then a Wacom
//! digitizer collection or a pointer usage in the report). The Intuos Draw sends big-endian
//! absolute coordinates in a fixed layout and uses the tip pressure for the first button
//! (`uwacom_intr_legacy`); the One S and Intuos S take a feature report that switches them to
//! the descriptor-described mode, which `hidms_setup` (`HIDMS_WACOM_SETUP`) parses and
//! `uwacom_intr` reports as relative motion plus buttons.
//!
//! ## Deviations
//! - `uwacom_enable` undoes `hidms_enable` when `uhidev_open` fails (a slip of the C, fixed
//!   since 2026-12-10, docs/OPENBSD_BUGS.md row 5, as `ums_enable`'s row 3): the failed open
//!   returns its error unchanged and leaves the tablet disabled, where the C answered `EBUSY`
//!   to every later open. The success path and `uwacom_disable` are the C's.
//! - `uwacom_enable` and `uwacom_ioctl` answer `Result`s (`Ok(false)` where the C's ioctl
//!   returns -1); the handlers get the report as a slice (see `uhidev.rs`) and report to the
//!   `wsmouse` child only when one attached (the C would pass NULL; a tablet is enabled only
//!   through its child, so the C never does).
//! - `be16toh` of the C's `int` coordinate is `u16::from_be` of its low 16 bits; the deltas
//!   wrap where the C's `int` overflows.
//!
//! ## Redesign
//! - The kernel's driver model, as ums(4): `UwacomDriver<G>` over uhidev(4)'s `Uhidbus`,
//!   whose softc holds the counted core (the `uhidev` header, the mouse set up through
//!   `&mut` before it is shared, the tip pressure location and the flags); the report
//!   handler registered with uhidev and the `wsmouse` child's access operations
//!   ([`WsMouse`]) hold handles to it. LZ's `#[repr(C)]` softc casts go.
//! - The C's two handlers (`sc_intr` set to `uwacom_intr_legacy`, then replaced by
//!   `uwacom_intr` for the One S and Intuos S) are one registered handler over the layout
//!   the attach chose, a field of the core.
//! - The last position (`sc_x`, `sc_y`, `sc_z`, `sc_w`, `sc_moved`), which only the report
//!   handler reads and writes, is atomics: the reports come one at a time, under uhidev(4)'s
//!   input buffer lock, so no lock is taken where the C takes none.
//! - Each report is one `wsmouse` frame: the legacy layout's position and buttons through
//!   [`wsmouse_frame`], the HID layout's motion and buttons through
//!   [`wsmouse_input_frame`] (the C's three calls, each a lock of the input).

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc};
use hal::sync::once::OnceStatic;
use hal::user::pod_to_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usbhid::UHID_FEATURE_REPORT;
use sysdefs::dev::wscons::io::{WSMOUSE_TYPE_TPANEL, WSMOUSEIO_GTYPE};

use crate::base::prf::printf;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::hid::hid::{
    HUD_DIGITIZER, HUG_POINTER, HUP_DIGITIZERS, HUP_WACOM, HidLocation, hid_get_data, hid_input,
    hid_is_collection, hid_locate, hid_usage2,
};
use crate::dev::hid::hidms::{
    HIDMS_ABSX, HIDMS_ABSY, HIDMS_WACOM_SETUP, Hidms, MAX_BUTTONS, hidms_attach, hidms_detach,
    hidms_disable, hidms_enable, hidms_ioctl, hidms_setup,
};
use crate::dev::usb::uhidev::{
    Uhidbus, Uhidev, UhidevAttachArg, UhidevChild, uhidev_close, uhidev_ioctl, uhidev_open,
    uhidev_report_desc, uhidev_set_report,
};
use crate::dev::usb::usbdevs::{
    USB_PRODUCT_WACOM_INTUOS_DRAW, USB_PRODUCT_WACOM_INTUOS_S, USB_PRODUCT_WACOM_ONE_M,
    USB_PRODUCT_WACOM_ONE_S, USB_VENDOR_WACOM,
};
use crate::dev::usb::usbdi::{UMATCH_IFACECLASS, UMATCH_NONE, UsbDevno, usb_lookup, usbd_is_dying};
use crate::dev::usb::usbdi_util::usbd_set_idle;
use crate::dev::wscons::wsmouse::{WsMouse, wsmouse_frame, wsmouse_input_frame};
use crate::proc::ProcGlue;

/// `UWACOM_USE_PRESSURE`: button 0 is flaky, use tip pressure.
pub const UWACOM_USE_PRESSURE: i32 = 0x0001;
/// `UWACOM_BIG_ENDIAN`: XY reporting byte order.
pub const UWACOM_BIG_ENDIAN: i32 = 0x0002;

/// The report layout, the C's choice of `sc_intr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UwacomLayout {
    /// `uwacom_intr_legacy`: the Intuos Draw's fixed layout (and any tablet not switched).
    Legacy,
    /// `uwacom_intr`: the layout the descriptor describes, after the feature report.
    Hid,
}

/// `struct uwacom_softc` less `sc_hdev.sc_dev`: what the attach makes, counted.
pub struct UwacomCore {
    /// `sc_hdev`: the `uhidev` header.
    pub hdev: MArc<Uhidev>,
    /// `sc_ms`: the bus-independent mouse.
    pub ms: Hidms,
    /// `sc_hdev.sc_intr`: which handler the reports go to.
    pub layout: UwacomLayout,
    /// `sc_loc_tip_press`.
    pub loc_tip_press: HidLocation,
    /// `sc_flags`: `UWACOM_*`.
    pub flags: i32,
    /// `sc_x`: the last X.
    x: AtomicI32,
    /// `sc_y`: the last Y.
    y: AtomicI32,
    /// `sc_z`: the last pressure.
    z: AtomicI32,
    /// `sc_w`: the last distance.
    w: AtomicI32,
    /// `sc_moved`: the first report has been seen.
    moved: AtomicBool,
}

/// `struct uwacom_softc`: the core, once the attach made it.
pub struct UwacomSoftc {
    core: OnceStatic<MArc<UwacomCore>>,
}

impl UwacomSoftc {
    /// The core, once attached.
    pub fn core(&self) -> Option<&MArc<UwacomCore>> {
        self.core.get()
    }
}

/// `uwacom_cd`, `uwacom_ca`.
pub struct UwacomDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// The handler uwacom registers with uhidev(4) (`sc_intr`).
struct UwacomIntr<G: ProcGlue>(MArc<UwacomCore>, PhantomData<fn() -> G>);

/// `uwacom_accessops`: the `wsmouse` child's access operations on the tablet's core.
struct UwacomOps(Option<MArc<UwacomCore>>);

/// `uwacom_cd.cd_devs`.
pub static UWACOM_UNITS: UnitTable = UnitTable::new();

/// `uwacom_devs`.
pub static UWACOM_DEVS: [UsbDevno; 4] = [
    UsbDevno {
        ud_vendor: USB_VENDOR_WACOM,
        ud_product: USB_PRODUCT_WACOM_INTUOS_DRAW,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_WACOM,
        ud_product: USB_PRODUCT_WACOM_ONE_S,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_WACOM,
        ud_product: USB_PRODUCT_WACOM_ONE_M,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_WACOM,
        ud_product: USB_PRODUCT_WACOM_INTUOS_S,
    },
];

impl<G: ProcGlue> Driver for UwacomDriver<G> {
    const NAME: &'static [u8] = b"uwacom";
    const CLASS: Devclass = DV_DULL;
    type Bus = Uhidbus;
    type Softc = UwacomSoftc;
    fn units() -> &'static UnitTable {
        &UWACOM_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UwacomSoftc {
        UwacomSoftc {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uha: &UhidevAttachArg) -> i32 {
        uwacom_match(uha)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UwacomSoftc, uha: &UhidevAttachArg) {
        uwacom_attach::<G>(dev, sc, uha);
    }
    fn detach(_dev: &DevRef, sc: &UwacomSoftc, flags: i32) -> Result<(), Errno> {
        uwacom_detach(sc, flags)
    }
}

/// The core of the `uwacom` node `dev` (`wsmouse`'s parent).
fn core_of(dev: &DevRef) -> Option<MArc<UwacomCore>> {
    dev.softc()
        .downcast_ref::<UwacomSoftc>()
        .and_then(UwacomSoftc::core)
        .cloned()
}

/// `uwacom_match`: one of the four Wacom tablets, with a digitizer collection or a pointer.
pub fn uwacom_match(uha: &UhidevAttachArg) -> i32 {
    if uha.claim_multiple_reportid() {
        return UMATCH_NONE;
    }

    if usb_lookup(&UWACOM_DEVS, uha.uaa.vendor as u16, uha.uaa.product as u16).is_none() {
        return UMATCH_NONE;
    }

    let desc = uhidev_report_desc(&uha.parent);

    if hid_is_collection(
        &desc,
        uha.reportid,
        hid_usage2(HUP_WACOM | HUP_DIGITIZERS, HUD_DIGITIZER) as i32,
    ) {
        return UMATCH_IFACECLASS;
    }
    if !hid_locate(
        &desc,
        hid_usage2(HUP_WACOM, HUG_POINTER),
        uha.reportid,
        hid_input,
        None,
        None,
    ) {
        return UMATCH_NONE;
    }

    UMATCH_IFACECLASS
}

/// `uwacom_attach`.
pub fn uwacom_attach<G: ProcGlue>(dev: &DevRef, sc: &UwacomSoftc, uha: &UhidevAttachArg) {
    let uaa = &uha.uaa;
    let repid = uha.reportid;
    let mut wacom_report_buf: [u8; 2] = [0x02, 0x02];
    let mut layout = UwacomLayout::Legacy;
    let mut flags = 0;
    let mut loc_tip_press = HidLocation::default();

    let _ = usbd_set_idle(&uha.parent.udev, uha.parent.ifaceno, 0, 0);

    // sc_isize, sc_osize, sc_fsize
    let Some(hdev) = MArc::new(M_DEVBUF, M_WAITOK, Uhidev::new(&uha.parent, repid)) else {
        printf(format_args!(": no memory\n"));
        return;
    };

    let mut ms = Hidms::new();
    ms.calib_mut().rawmode = 1;
    ms.flags = HIDMS_ABSX | HIDMS_ABSY;
    ms.num_buttons = 3;

    ms.loc_x.pos = 8;
    ms.loc_x.size = 16;
    ms.loc_y.pos = 24;
    ms.loc_y.size = 16;

    ms.calib_mut().tsscale.minx = 0;
    ms.calib_mut().tsscale.miny = 0;

    for (i, loc) in ms.loc_btn[..3].iter_mut().enumerate() {
        loc.pos = i as u32;
        loc.size = 1;
    }

    let product = uaa.product;
    if product == i32::from(USB_PRODUCT_WACOM_ONE_S)
        || product == i32::from(USB_PRODUCT_WACOM_INTUOS_S)
    {
        let _ = uhidev_set_report(
            &uha.parent,
            i32::from(UHID_FEATURE_REPORT),
            i32::from(hdev.report_id),
            &mut wacom_report_buf,
        );
        layout = UwacomLayout::Hid;
        let desc = uhidev_report_desc(&uha.parent);
        let _ = hidms_setup(
            dev.xname(),
            &mut ms,
            HIDMS_WACOM_SETUP,
            i32::from(repid),
            &desc,
        );
    } else if product == i32::from(USB_PRODUCT_WACOM_INTUOS_DRAW) {
        flags = UWACOM_USE_PRESSURE | UWACOM_BIG_ENDIAN;
        loc_tip_press.pos = 43;
        loc_tip_press.size = 8;
        let t = &mut ms.calib_mut().tsscale;
        t.maxx = 7600;
        t.maxy = 4750;
    }

    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        UwacomCore {
            hdev: hdev.clone(),
            ms,
            layout,
            loc_tip_press,
            flags,
            x: AtomicI32::new(0),
            y: AtomicI32::new(0),
            z: AtomicI32::new(0),
            w: AtomicI32::new(0),
            moved: AtomicBool::new(false),
        },
    ) else {
        return;
    };
    uha.register(hdev, Box::new(UwacomIntr::<G>(core.clone(), PhantomData)));
    let _ = sc.core.set(core.clone());

    hidms_attach(dev, &core.ms, uwacom_wsmouse_ops);
}

/// `uwacom_detach`.
pub fn uwacom_detach(sc: &UwacomSoftc, flags: i32) -> Result<(), Errno> {
    let Some(core) = sc.core() else {
        return Ok(());
    };

    hidms_detach(&core.ms, flags)
}

/// `be16toh` of a coordinate the HID code read as a signed 16-bit field.
fn be16toh(v: i32) -> i32 {
    i32::from(u16::from_be(v as u16))
}

/// `uwacom_intr_legacy`: a report of the Intuos Draw (and any other tablet that is not
/// switched to the HID layout).
pub fn uwacom_intr_legacy<G: ProcGlue>(sc: &UwacomCore, data: &[u8]) {
    let ms = &sc.ms;
    let mut buttons: u32 = 0;

    if !ms.enabled() {
        return;
    }

    // ignore proximity, it will cause invalid button 2 events
    if data.first().is_some_and(|b| b & 0xf0 == 0xc0) {
        return;
    }

    let mut x = hid_get_data(data, &ms.loc_x);
    let mut y = hid_get_data(data, &ms.loc_y);

    if sc.flags & UWACOM_BIG_ENDIAN != 0 {
        x = be16toh(x);
        y = be16toh(y);
    }

    let nbuttons = usize::try_from(ms.num_buttons).unwrap_or(0);
    for (i, loc) in ms.loc_btn.iter().take(nbuttons).enumerate() {
        if hid_get_data(data, loc) != 0 {
            buttons |= 1 << i;
        }
    }

    if sc.flags & UWACOM_USE_PRESSURE != 0 {
        let pressure = hid_get_data(data, &sc.loc_tip_press);
        if pressure > 10 {
            buttons |= 1;
        } else {
            buttons &= !1;
        }
    }

    // `sc_buttons` is hidms's, which uwacom reads and never writes, as the C
    if x != 0 || y != 0 || buttons != ms.buttons() {
        let Some(wsm) = ms.wsmousedev() else {
            return;
        };
        wsmouse_frame::<G>(&wsm, |input| {
            input.position(x, y);
            input.buttons(buttons);
        });
    }
}

/// `uwacom_intr`: a report of a tablet in the HID layout: pen movement as relative deltas.
pub fn uwacom_intr<G: ProcGlue>(sc: &UwacomCore, data: &[u8]) {
    let ms = &sc.ms;
    let mut buttons: u32 = 0;

    if !ms.enabled() {
        return;
    }

    let mut x = hid_get_data(data, &ms.loc_x);
    let mut y = hid_get_data(data, &ms.loc_y);
    let pressure = hid_get_data(data, &ms.loc_z);
    let distance = hid_get_data(data, &ms.loc_w);

    if !sc.moved.load(Ordering::Relaxed) {
        sc.x.store(x, Ordering::Relaxed);
        sc.y.store(y, Ordering::Relaxed);
        sc.z.store(pressure, Ordering::Relaxed);
        sc.w.store(distance, Ordering::Relaxed);
        sc.moved.store(true, Ordering::Relaxed);
    }

    let dx = sc.x.swap(x, Ordering::Relaxed).wrapping_sub(x);
    let dy = sc.y.swap(y, Ordering::Relaxed).wrapping_sub(y);
    // Clamp sensitivity to +/-127
    let dz = (sc.z.swap(pressure, Ordering::Relaxed) / 32).wrapping_sub(pressure / 32);
    let dw =
        sc.w.swap(distance, Ordering::Relaxed)
            .wrapping_sub(distance);

    if sc.flags & UWACOM_BIG_ENDIAN != 0 {
        x = be16toh(x);
        y = be16toh(y);
    }

    let nstylus = usize::try_from(ms.num_stylus_buttons)
        .unwrap_or(0)
        .min(MAX_BUTTONS);
    let nbuttons = usize::try_from(ms.num_buttons)
        .unwrap_or(0)
        .min(MAX_BUTTONS);
    let mut i = 0;
    while i < nstylus {
        if hid_get_data(data, &ms.loc_btn[i]) != 0 {
            buttons |= 1 << i;
        }
        i += 1;
    }

    let mut j = 0;
    while i < nbuttons {
        if hid_get_data(data, &ms.loc_btn[i]) != 0 {
            buttons |= 1 << j;
        }
        i += 1;
        j += 1;
    }

    if x != 0 || y != 0 || pressure != 0 || distance != 0 || buttons != ms.buttons() {
        let Some(wsm) = ms.wsmousedev() else {
            return;
        };
        wsmouse_input_frame::<G>(&wsm, buttons, dx.wrapping_neg(), dy, dz, dw);
    }
}

impl<G: ProcGlue> UhidevChild for UwacomIntr<G> {
    /// `(*sc_intr)(...)`: the handler of the layout the attach chose.
    fn intr(&self, data: &mut [u8]) {
        match self.0.layout {
            UwacomLayout::Legacy => uwacom_intr_legacy::<G>(&self.0, data),
            UwacomLayout::Hid => uwacom_intr::<G>(&self.0, data),
        }
    }
}

/// `uwacom_enable`: the `wsmouse` access operation: open the interrupt pipe.
pub fn uwacom_enable(sc: &UwacomCore) -> Result<(), Errno> {
    let ms = &sc.ms;

    if usbd_is_dying(sc.hdev.udev()) {
        return Err(Errno::EIO);
    }

    hidms_enable(ms)?;

    uhidev_open(&sc.hdev).inspect_err(|_| {
        // The pipe did not open: the tablet is not in use (row 5).
        hidms_disable(ms);
    })
}

/// `uwacom_disable`: the `wsmouse` access operation: close the interrupt pipe.
pub fn uwacom_disable(sc: &UwacomCore) {
    hidms_disable(&sc.ms);
    uhidev_close(&sc.hdev);
}

/// `uwacom_ioctl`: the `wsmouse` access operation for the ioctls: the type, then `uhidev`'s
/// and `hidms`'s. `Ok(false)` where the C returns -1.
pub fn uwacom_ioctl(sc: &UwacomCore, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
    if cmd == WSMOUSEIO_GTYPE {
        if !pod_to_bytes(&WSMOUSE_TYPE_TPANEL, data) {
            return Err(Errno::EINVAL);
        }
        return Ok(true);
    }

    if uhidev_ioctl(&sc.hdev, cmd, data, flag)? {
        return Ok(true);
    }

    hidms_ioctl(&sc.ms, cmd, data, flag)
}

/// The `wsmouse` child's access operations, made by its attach from its parent, the
/// `uwacom` node (`hidms_attach`'s `accessops` and `accesscookie`).
fn uwacom_wsmouse_ops(parent: &DevRef) -> Box<dyn WsMouse> {
    Box::new(UwacomOps(core_of(parent)))
}

impl WsMouse for UwacomOps {
    fn enable(&self) -> Result<(), Errno> {
        self.0
            .as_ref()
            .map_or(Err(Errno::EIO), |c| uwacom_enable(c))
    }

    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
        self.0
            .as_ref()
            .map_or(Ok(false), |c| uwacom_ioctl(c, cmd, data, flag))
    }

    fn disable(&self) {
        if let Some(c) = self.0.as_ref() {
            uwacom_disable(c);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of uwacom(4) over the USB controller double and uhidev(4)'s fixture: the
    // match of the four products, the Intuos Draw's legacy layout and the One S's HID layout
    // (its feature report sent at attach), their reports reaching an attached `wsmouse`,
    // and the enable after a failed open (row 5).

    use core::sync::atomic::Ordering;

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{FSTATE_STAR, Typed};
    use crate::dev::hid::hidms::tests::{QEMU_MOUSE, WACOM_STYLUS};
    use crate::dev::hid::hidms::{HIDMS_BARREL, HIDMS_TIP};
    use crate::dev::usb::uhidev::tests::{HidDev, deliver, try_child_dev};
    use crate::dev::wscons::wsmouse::{WsmouseDriver, wsmouse_softc, wsmousedoopen};
    use crate::file::event::tests::Kg;

    static UWACOM: Typed<UwacomDriver<Kg>> = Typed::NEW;
    static WSMOUSE: WsmouseDriver<Kg> = WsmouseDriver::THIS;

    /// A pointer usage on the Wacom page, as the Intuos Draw's descriptor has: one 8-byte
    /// input report of report ID 0 whose fields carry the pointer usage (`hid_locate` finds
    /// an input item's usage, not the collection's).
    const WACOM_POINTER: &[u8] = &[
        0x06, 0x00, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x01, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75,
        0x08, 0x95, 0x08, 0x81, 0x02, 0xc0,
    ];

    /// The tablet of `desc` as `product` with uwacom attached under uhidev, with a `wsmouse`
    /// child when `wsmouse`: the fixture, uhidev's node and uwacom's core; `None` when
    /// uwacom did not match.
    fn tablet(
        desc: &'static [u8],
        product: u16,
        wsmouse: bool,
    ) -> (HidDev, DevRef, Option<MArc<UwacomCore>>) {
        let d = HidDev::make(desc, desc.len() as u16, false, &UWACOM);
        if wsmouse {
            // `wsmouse* at uwacom? mux -1`: row 2 is uwacom's (usbtst, uhidev, uwacom)
            add_row(row_loc(&WSMOUSE, &[2], &[-1], 0, FSTATE_STAR, 0));
        }
        let dev = d.attach_as(i32::from(USB_VENDOR_WACOM), i32::from(product));
        let core = HidDev::core(&dev);
        let t = try_child_dev(&core, 0).and_then(|c| core_of(&c));
        (d, dev, t)
    }

    #[test]
    fn only_the_four_tablets_match() {
        // a Wacom product uwacom does not know
        let (d, dev, t) = tablet(WACOM_POINTER, 0x0001, false);
        assert!(t.is_none());
        d.detach(dev);
        // the fixture's locks go with it before the next device is made
        drop(d);
        // a known product without the Wacom usages
        let (d, dev, t) = tablet(QEMU_MOUSE, USB_PRODUCT_WACOM_INTUOS_DRAW, false);
        assert!(t.is_none());
        d.detach(dev);
    }

    #[test]
    fn the_intuos_draw_reports_big_endian_positions() {
        let (d, dev, t) = tablet(WACOM_POINTER, USB_PRODUCT_WACOM_INTUOS_DRAW, true);
        let t = t.expect("uwacom");
        assert_eq!(t.layout, UwacomLayout::Legacy);
        assert_eq!(t.flags, UWACOM_USE_PRESSURE | UWACOM_BIG_ENDIAN);
        assert_eq!(t.ms.calib().tsscale.maxx, 7600);
        assert!(crate::testutil::printf_count(": 3 buttons\n") > 0);
        let mut ty = [0u8; 4];
        assert_eq!(uwacom_ioctl(&t, WSMOUSEIO_GTYPE, &mut ty, 0), Ok(true));
        assert_eq!(u32::from_ne_bytes(ty), WSMOUSE_TYPE_TPANEL);

        let wsm = t.ms.wsmousedev().expect("wsmouse0");
        let sc = wsmouse_softc::<Kg>(&wsm).expect("wsmouse softc");
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().expect("wsevent");
        wsmousedoopen(sc, evar).expect("open");
        assert!(t.ms.enabled() && t.hdev.is_open());
        // bytes 1, 2, ..., 8: X 0x0302 and Y 0x0504 big-endian, the pressure byte (bit 43
        // on: byte 5's) 6 is not over 10, button bits 1 (byte 0: 0b001)
        deliver(d.hc, &HidDev::core(&dev), 1, 8);
        let got = evar.lock().len();
        assert!(got >= 3, "a position and a sync: {got} events");
        drop((t, wsm));
        d.detach(dev);
    }

    #[test]
    fn the_one_s_is_switched_to_its_hid_layout() {
        let (d, dev, t) = tablet(WACOM_STYLUS, USB_PRODUCT_WACOM_ONE_S, false);
        let t = t.expect("uwacom");
        assert_eq!(t.layout, UwacomLayout::Hid);
        // the feature report 2, 2 (report ID 0: not prepended), as a SET_REPORT
        assert!(d.hc.take_written().iter().any(|w| w[..] == [0x02, 0x02]));
        assert_eq!(
            t.ms.flags,
            HIDMS_TIP | HIDMS_BARREL | HIDMS_ABSX | HIDMS_ABSY
        );
        assert_eq!(t.ms.num_buttons, 2);
        // the first report only records the position; nothing moved
        assert_eq!(uwacom_enable(&t), Ok(()));
        uwacom_intr::<Kg>(&t, &[0x01, 0x10, 0x00, 0x20, 0x00]);
        assert!(t.moved.load(Ordering::Relaxed));
        assert_eq!(t.x.load(Ordering::Relaxed), 0x10);
        uwacom_intr::<Kg>(&t, &[0x00, 0x18, 0x00, 0x20, 0x00]);
        assert_eq!(t.x.load(Ordering::Relaxed), 0x18);
        uwacom_disable(&t);
        drop(t);
        d.detach(dev);
    }

    #[test]
    fn a_failed_open_leaves_the_tablet_disabled() {
        let (d, dev, t) = tablet(WACOM_POINTER, USB_PRODUCT_WACOM_INTUOS_DRAW, false);
        let t = t.expect("uwacom");
        // row 5: the open fails, the tablet stays disabled
        d.hc.refuse_open.store(true, Ordering::Relaxed);
        assert!(uwacom_enable(&t).is_err());
        assert!(!t.ms.enabled() && !t.hdev.is_open());
        // so the next enable is the C's (not EBUSY)
        assert_eq!(uwacom_enable(&t), Ok(()));
        assert_eq!(uwacom_enable(&t), Err(Errno::EBUSY));
        uwacom_disable(&t);
        assert!(!t.ms.enabled() && !t.hdev.is_open());
        drop(t);
        d.detach(dev);
    }

    #[test]
    fn be16toh_swaps_the_low_half() {
        let cases = [
            (0x0102, 0x0201),
            (0x7f00, 0x007f),
            (-1, 0xffff),
            (0x1_0203, 0x0302),
        ];
        for (v, want) in cases {
            assert_eq!(be16toh(v), want, "be16toh({v:#x})");
        }
    }
}
/* </TESTS> */

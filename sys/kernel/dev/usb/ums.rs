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
//! ums(4): the USB mouse, tablet and touch screen driver, a child of `uhidev(4)`: the glue
//! between a pointer's interrupt pipe (`uhidev.rs`) and the bus-independent HID mouse code
//! (`hid/hidms.rs`) that decodes the reports and feeds `wsmouse(4)`.
//!
//! Upstream: sys/dev/usb/ums.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/ums.rs@e8249449d905
//!
//! `ums_match` takes a report ID whose collection is a pointer, a mouse, a touch screen or a
//! pen (and, for Apple's virtual digitizer, all the report IDs). `ums_attach` sizes the
//! reports, applies the device's quirks (the Elecom button count fix, Microsoft's mice with
//! a bad class), lets `hidms` parse the descriptor and offers a `wsmouse` child. The
//! interrupt pipe is opened by `ums_enable` (the `wsmouse` child's `enable`) through
//! `uhidev_open`; a device with `UQ_ALWAYS_OPEN` keeps it open from the attach.
//!
//! ## Deviations
//! - `ums_enable` undoes `hidms_enable` when `uhidev_open` fails (a slip of the C, fixed
//!   since 2026-12-10, docs/OPENBSD_BUGS.md row 3): `ums.c`'s `ums_enable` marks the mouse
//!   in use before it opens the interrupt pipe and returns the open's error without
//!   clearing it, so after one failed open every later direct `open(2)` of its
//!   `/dev/wsmouseN` got `EBUSY`, until a close of the `wsmux` it sits on cleared the flag
//!   or the device detached. Now the failed open returns its error unchanged and leaves the
//!   mouse disabled. The success path, the `UQ_ALWAYS_OPEN` path and `ums_disable` are the
//!   C's. The same slip is in `ims_enable`, `umt_enable` and `utpms_enable` (rows 6-8),
//!   which LZ never ported.
//! - `ums_enable` and `ums_ioctl` answer `Result`s (`Ok(false)` where the C's ioctl returns
//!   -1); `ums_intr` gets the report as a slice (see `uhidev.rs`).
//!
//! ## Redesign
//! - The kernel's driver model: `UmsDriver<G>` over uhidev(4)'s `Uhidbus`, whose softc holds
//!   the core the attach makes, counted: the `uhidev` header, the mouse (`Hidms`, set up
//!   through `&mut` before it is shared) and the quirks. LZ's `#[repr(C)]` softc cast from
//!   the `struct uhidev` head (`ums_intr`), the cookie cast of the access operations and the
//!   `Softc` impl go: the report handler registered with uhidev (the C's `sc_intr`) and the
//!   `wsmouse` child's access operations ([`WsMouse`], made by the child's attach from this
//!   node) each hold a handle to the core.
//! - The Apple digitizer's report ID 1 is the header's (the C writes it into `uha` too,
//!   which uhidev(4) reads for nothing once the child is attached).
//! - `ums_fix_elecom_descriptor` patches the descriptor uhidev(4) owns through
//!   `uhidev_patch_report_desc`, under its write lock (LZ: a slice made from `sc_repdesc`);
//!   the check and the patch stay the pure function `elecom_fix_descriptor`.

use alloc::boxed::Box;
use core::marker::PhantomData;

use hal::mem::malloc::{M_WAITOK, MArc};
use hal::sync::once::OnceStatic;
use hal::user::pod_to_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{WSMOUSE_TYPE_USB, WSMOUSEIO_GTYPE};

use crate::base::prf::printf;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::hid::hid::{
    HUD_PEN, HUD_TOUCHSCREEN, HUG_MOUSE, HUG_POINTER, HUP_DIGITIZERS, HUP_GENERIC_DESKTOP,
    hid_is_collection, hid_usage2,
};
use crate::dev::hid::hidms::{
    HIDMS_LEADINGBYTE, HIDMS_MS_BAD_CLASS, HIDMS_REVZ, HIDMS_SPUR_BUT_UP, HIDMS_VENDOR_BUTTONS,
    HIDMS_Z, Hidms, hidms_attach, hidms_detach, hidms_disable, hidms_enable, hidms_input,
    hidms_ioctl, hidms_setup,
};
use crate::dev::usb::uhidev::{
    Uhidbus, Uhidev, UhidevAttachArg, UhidevChild, UhidevCore, uhidev_close, uhidev_ioctl,
    uhidev_open, uhidev_patch_report_desc, uhidev_report_desc,
};
use crate::dev::usb::usb_quirks::{
    UQ_ALWAYS_OPEN, UQ_MS_BAD_CLASS, UQ_MS_LEADING_BYTE, UQ_MS_REVZ, UQ_MS_VENDOR_BUTTONS,
    UQ_SPUR_BUT_UP,
};
use crate::dev::usb::usbdevs::{
    USB_PRODUCT_APPLE_VIRTUAL_DIGITIZER, USB_PRODUCT_ELECOM_MDT1DRBK, USB_PRODUCT_ELECOM_MDT1URBK,
    USB_PRODUCT_ELECOM_MHT1DRBK, USB_PRODUCT_ELECOM_MHT1URBK, USB_PRODUCT_ELECOM_MXT3DRBK,
    USB_PRODUCT_ELECOM_MXT3URBK, USB_PRODUCT_ELECOM_MXT4DRBK, USB_PRODUCT_MICROSOFT_WLNOTEBOOK3,
    USB_VENDOR_APPLE, USB_VENDOR_ELECOM, USB_VENDOR_MICROSOFT,
};
use crate::dev::usb::usbdi::{
    UMATCH_IFACECLASS, UMATCH_NONE, UMATCH_VENDOR_PRODUCT, usbd_get_quirks, usbd_is_dying,
};
use crate::dev::usb::usbdi_util::usbd_set_idle;
use crate::dev::wscons::wsmouse::WsMouse;
use crate::proc::ProcGlue;

/// `struct ums_softc` less `sc_hdev.sc_dev`: what the attach makes, counted.
pub struct UmsCore {
    /// `sc_hdev`: the `uhidev` header.
    pub hdev: MArc<Uhidev>,
    /// `sc_ms`: the bus-independent mouse.
    pub ms: Hidms,
    /// `sc_quirks`.
    pub quirks: u32,
}

/// `struct ums_softc`: the core, once the attach made it (none when it failed).
pub struct UmsSoftc {
    core: OnceStatic<MArc<UmsCore>>,
}

impl UmsSoftc {
    /// The core, once attached.
    pub fn core(&self) -> Option<&MArc<UmsCore>> {
        self.core.get()
    }
}

/// `ums_cd`, `ums_ca`.
pub struct UmsDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// The handler ums registers with uhidev(4) (`sc_intr = ums_intr`).
struct UmsIntr<G: ProcGlue>(MArc<UmsCore>, PhantomData<fn() -> G>);

/// `ums_accessops`: the `wsmouse` child's access operations on the mouse's core.
struct UmsOps(Option<MArc<UmsCore>>);

/// `ums_cd.cd_devs`.
pub static UMS_UNITS: UnitTable = UnitTable::new();

impl<G: ProcGlue> Driver for UmsDriver<G> {
    const NAME: &'static [u8] = b"ums";
    const CLASS: Devclass = DV_DULL;
    type Bus = Uhidbus;
    type Softc = UmsSoftc;
    fn units() -> &'static UnitTable {
        &UMS_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UmsSoftc {
        UmsSoftc {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uha: &UhidevAttachArg) -> i32 {
        ums_match(uha)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UmsSoftc, uha: &UhidevAttachArg) {
        ums_attach::<G>(dev, sc, uha);
    }
    fn detach(_dev: &DevRef, sc: &UmsSoftc, flags: i32) -> Result<(), Errno> {
        ums_detach(sc, flags)
    }
}

/// The core of the `ums` node `dev` (`wsmouse`'s parent).
fn core_of(dev: &DevRef) -> Option<MArc<UmsCore>> {
    dev.softc()
        .downcast_ref::<UmsSoftc>()
        .and_then(UmsSoftc::core)
        .cloned()
}

/// Apple's Virtual USB Digitizer, the one device ums claims every report ID of.
fn apple_digitizer(vendor: i32, product: i32) -> bool {
    vendor == i32::from(USB_VENDOR_APPLE)
        && product == i32::from(USB_PRODUCT_APPLE_VIRTUAL_DIGITIZER)
}

/// `ums_match`: a report ID that is a pointer, mouse, touch screen or pen collection.
pub fn ums_match(uha: &UhidevAttachArg) -> i32 {
    if uha.claim_multiple_reportid() {
        // The virtual USB digitizer exposed under Apple Virtualization uses several report
        // IDs, but only the pointer report is relevant here. We still claim them all to
        // prevent other drivers from binding.
        if apple_digitizer(uha.uaa.vendor, uha.uaa.product) {
            for i in 0..uha.nreports as usize {
                uha.claim(i);
            }

            return UMATCH_VENDOR_PRODUCT;
        }
        return UMATCH_NONE;
    }

    let desc = uhidev_report_desc(&uha.parent);

    let pointer = [
        hid_usage2(HUP_GENERIC_DESKTOP, HUG_POINTER),
        hid_usage2(HUP_GENERIC_DESKTOP, HUG_MOUSE),
        hid_usage2(HUP_DIGITIZERS, HUD_TOUCHSCREEN),
        hid_usage2(HUP_DIGITIZERS, HUD_PEN),
    ];
    if pointer
        .iter()
        .any(|&usage| hid_is_collection(&desc, uha.reportid, usage as i32))
    {
        return UMATCH_IFACECLASS;
    }

    UMATCH_NONE
}

/// `ums_attach`.
pub fn ums_attach<G: ProcGlue>(dev: &DevRef, sc: &UmsSoftc, uha: &UhidevAttachArg) {
    let uaa = &uha.uaa;
    let mut qflags: u32 = 0;

    // Use only the pointer report ID for the Apple Virtual USB Digitizer. The remaining
    // report IDs are claimed but ignored.
    let repid = if apple_digitizer(uaa.vendor, uaa.product) {
        1
    } else {
        uha.reportid
    };

    let _ = usbd_set_idle(&uha.parent.udev, uha.parent.ifaceno, 0, 0);

    let quirks = usbd_get_quirks(&uaa.device).uq_flags;

    if uaa.vendor == i32::from(USB_VENDOR_ELECOM) {
        ums_fix_elecom_descriptor(dev.xname(), &uha.parent, uaa.product);
    }

    // sc_isize, sc_osize, sc_fsize of the (patched) descriptor
    let Some(hdev) = MArc::new(M_DEVBUF, M_WAITOK, Uhidev::new(&uha.parent, repid)) else {
        printf(format_args!(": no memory\n"));
        return;
    };

    if quirks & UQ_MS_REVZ != 0 {
        qflags |= HIDMS_REVZ;
    }
    if quirks & UQ_SPUR_BUT_UP != 0 {
        qflags |= HIDMS_SPUR_BUT_UP;
    }
    if quirks & UQ_MS_BAD_CLASS != 0 {
        qflags |= HIDMS_MS_BAD_CLASS;
    }
    if quirks & UQ_MS_LEADING_BYTE != 0 {
        qflags |= HIDMS_LEADINGBYTE;
    }
    if quirks & UQ_MS_VENDOR_BUTTONS != 0 {
        qflags |= HIDMS_VENDOR_BUTTONS;
    }

    let mut ms = Hidms::new();
    {
        let desc = uhidev_report_desc(&uha.parent);
        if hidms_setup(dev.xname(), &mut ms, qflags, i32::from(repid), &desc).is_err() {
            return;
        }
    }

    // The Microsoft Wireless Notebook Optical Mouse 3000 Model 1049 has five Report IDs:
    // 19, 23, 24, 17, 18 (in the order they appear in report descriptor), it seems that
    // report 17 contains the necessary mouse information (3-buttons, X, Y, wheel) so we
    // specify it manually.
    if uaa.vendor == i32::from(USB_VENDOR_MICROSOFT)
        && uaa.product == i32::from(USB_PRODUCT_MICROSOFT_WLNOTEBOOK3)
    {
        ms.flags = HIDMS_Z;
        ms.num_buttons = 3;
        // XXX change sc_hdev isize to 5?
        ms.loc_x.pos = 8;
        ms.loc_y.pos = 16;
        ms.loc_z.pos = 24;
        ms.loc_btn[0].pos = 0;
        ms.loc_btn[1].pos = 1;
        ms.loc_btn[2].pos = 2;
    }

    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        UmsCore {
            hdev: hdev.clone(),
            ms,
            quirks,
        },
    ) else {
        return;
    };
    uha.register(hdev, Box::new(UmsIntr::<G>(core.clone(), PhantomData)));
    let _ = sc.core.set(core.clone());

    if quirks & UQ_ALWAYS_OPEN != 0 {
        // open uhidev and keep it open
        let _ = ums_enable(&core);
        // but mark the hidms not in use
        ums_disable(&core);
    }

    hidms_attach(dev, &core.ms, ums_wsmouse_ops);
}

/// `ums_detach`.
pub fn ums_detach(sc: &UmsSoftc, flags: i32) -> Result<(), Errno> {
    let Some(core) = sc.core() else {
        return Ok(());
    };

    hidms_detach(&core.ms, flags)
}

impl<G: ProcGlue> UhidevChild for UmsIntr<G> {
    /// `ums_intr`: a report from the pointer's interrupt pipe (without its report ID).
    fn intr(&self, ibuf: &mut [u8]) {
        let ms = &self.0.ms;

        if ms.enabled() {
            hidms_input::<G>(ms, ibuf);
        }
    }
}

/// `ums_enable`: the `wsmouse` access operation: open the interrupt pipe.
pub fn ums_enable(sc: &UmsCore) -> Result<(), Errno> {
    let ms = &sc.ms;

    if usbd_is_dying(sc.hdev.udev()) {
        return Err(Errno::EIO);
    }

    hidms_enable(ms)?;

    if sc.quirks & UQ_ALWAYS_OPEN != 0 && sc.hdev.is_open() {
        Ok(())
    } else {
        uhidev_open(&sc.hdev).inspect_err(|_| {
            // The pipe did not open: the mouse is not in use (row 3).
            hidms_disable(ms);
        })
    }
}

/// `ums_disable`: the `wsmouse` access operation: close the interrupt pipe.
pub fn ums_disable(sc: &UmsCore) {
    hidms_disable(&sc.ms);

    if sc.quirks & UQ_ALWAYS_OPEN != 0 {
        return;
    }

    uhidev_close(&sc.hdev);
}

/// `ums_ioctl`: the `wsmouse` access operation for the ioctls: `uhidev`'s, `hidms`'s, then
/// the mouse type. `Ok(false)` where the C returns -1.
pub fn ums_ioctl(sc: &UmsCore, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
    if uhidev_ioctl(&sc.hdev, cmd, data, flag)? {
        return Ok(true);
    }
    if hidms_ioctl(&sc.ms, cmd, data, flag)? {
        return Ok(true);
    }

    match cmd {
        WSMOUSEIO_GTYPE => {
            if !pod_to_bytes(&WSMOUSE_TYPE_USB, data) {
                return Err(Errno::EINVAL);
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// The `wsmouse` child's access operations, made by its attach from its parent, the `ums`
/// node (`hidms_attach`'s `accessops` and `accesscookie`).
fn ums_wsmouse_ops(parent: &DevRef) -> Box<dyn WsMouse> {
    Box::new(UmsOps(core_of(parent)))
}

impl WsMouse for UmsOps {
    fn enable(&self) -> Result<(), Errno> {
        self.0.as_ref().map_or(Err(Errno::EIO), |c| ums_enable(c))
    }

    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
        self.0
            .as_ref()
            .map_or(Ok(false), |c| ums_ioctl(c, cmd, data, flag))
    }

    fn disable(&self) {
        if let Some(c) = self.0.as_ref() {
            ums_disable(c);
        }
    }
}

/// The part of `ums_fix_elecom_descriptor` that looks at the descriptor `udesc` of the
/// Elecom product `product`: the number of buttons it patches in, or `None` when the
/// product or the descriptor is not one it fixes.
pub fn elecom_fix_descriptor(udesc: &mut [u8], product: i32) -> Option<u8> {
    // a descriptor fragment, offset: 12
    const MATCH: [u8; 10] = [
        0x95, 0x05, 0x75, 0x01, // Report Count (5), Report Size (1)
        0x05, 0x09, 0x19, 0x01, // Usage Page (Button), Usage Minimum (1)
        0x29, 0x05, //             Usage Maximum (5)
    ];
    let is = |ids: &[u16]| ids.iter().any(|&p| i32::from(p) == product);

    let nbuttons: u8 = if is(&[
        USB_PRODUCT_ELECOM_MXT3URBK, // EX-G Trackballs
        USB_PRODUCT_ELECOM_MXT3DRBK,
        USB_PRODUCT_ELECOM_MXT4DRBK,
    ]) {
        6
    } else if is(&[
        USB_PRODUCT_ELECOM_MDT1URBK, // DEFT Trackballs
        USB_PRODUCT_ELECOM_MDT1DRBK,
        USB_PRODUCT_ELECOM_MHT1URBK, // HUGE Trackballs
        USB_PRODUCT_ELECOM_MHT1DRBK,
    ]) {
        8
    } else {
        return None;
    };

    if udesc.len() < 32 || udesc[12..22] != MATCH || udesc[30] != 0x75 || udesc[31] != 3 {
        return None;
    }

    udesc[13] = nbuttons;
    udesc[21] = nbuttons;
    udesc[31] = 8 - nbuttons;
    Some(nbuttons)
}

/// `ums_fix_elecom_descriptor`: Elecom's trackballs describe five buttons in a report that
/// has more: patch the button count of the descriptor uhidev(4) holds for the device
/// `xname`.
pub fn ums_fix_elecom_descriptor(xname: &str, parent: &UhidevCore, product: i32) {
    let mut fixed = None;
    uhidev_patch_report_desc(parent, |udesc| {
        fixed = elecom_fix_descriptor(udesc, product);
    });

    if let Some(nbuttons) = fixed {
        printf(format_args!(
            "{xname}: fixing Elecom report descriptor (buttons: {nbuttons})\n"
        ));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of ums(4) over the USB controller double and uhidev(4)'s fixture: QEMU's
    // `usb-mouse` attached under uhidev, the enable and its failed open (row 3), reports
    // reaching an attached `wsmouse`, the Elecom patch seen by a later read of the
    // descriptor, and the match of the pointer collections.

    use core::sync::atomic::Ordering;
    use std::vec::Vec;

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{FSTATE_STAR, Typed};
    use crate::dev::hid::hid::HUG_KEYBOARD;
    use crate::dev::hid::hidkbd::tests::QEMU_KBD;
    use crate::dev::hid::hidms::tests::{QEMU_MOUSE, QEMU_TABLET};
    use crate::dev::usb::uhidev::tests::{HidDev, child_dev, deliver};
    use crate::dev::wscons::wsmouse::{WsmouseDriver, wsmouse_softc, wsmousedoopen};
    use crate::file::event::tests::Kg;
    use sysdefs::dev::wscons::io::WSMOUSE_TYPE_TPANEL;

    static UMS: Typed<UmsDriver<Kg>> = Typed::NEW;
    static WSMOUSE: WsmouseDriver<Kg> = WsmouseDriver::THIS;

    /// A descriptor of Elecom's shape (`ums_fix_elecom_descriptor`'s fragment at 12, the
    /// padding's report size 3 at 30): five buttons, three bits of padding, X and Y.
    const ELECOM: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x15, 0x00, // 0
        0x95, 0x05, 0x75, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05, // 12: the fragment
        0x25, 0x01, 0x81, 0x02, 0x95, 0x01, 0x15, 0x00, // 22
        0x75, 0x03, 0x81, 0x01, // 30: Report Size (3), Input (Const)
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x02, 0x81,
        0x06, 0xc0, 0xc0,
    ];

    /// The mouse's device of `desc` with ums attached under uhidev (as `vendor`, `product`),
    /// with a `wsmouse` child when `wsmouse`: the fixture, uhidev's node and ums's core.
    fn mouse(
        desc: &'static [u8],
        vendor: u16,
        product: u16,
        wsmouse: bool,
    ) -> (HidDev, DevRef, MArc<UmsCore>) {
        let d = HidDev::make(desc, desc.len() as u16, false, &UMS);
        if wsmouse {
            // `wsmouse* at ums? mux -1`: row 2 is ums's (usbtst, uhidev, ums)
            add_row(row_loc(&WSMOUSE, &[2], &[-1], 0, FSTATE_STAR, 0));
        }
        let dev = d.attach_as(i32::from(vendor), i32::from(product));
        let core = HidDev::core(&dev);
        let mdev = child_dev(&core, 0);
        let m = core_of(&mdev).expect("ums core");
        (d, dev, m)
    }

    #[test]
    fn a_mouse_attaches_with_its_buttons_and_wheel() {
        let (d, dev, m) = mouse(QEMU_MOUSE, 0, 0, false);
        assert_eq!((m.ms.num_buttons, m.hdev.isize), (3, 4));
        assert!(crate::testutil::printf_count(": 3 buttons, Z dir\n") > 0);
        let mut t = [0u8; 4];
        assert_eq!(ums_ioctl(&m, WSMOUSEIO_GTYPE, &mut t, 0), Ok(true));
        assert_eq!(u32::from_ne_bytes(t), WSMOUSE_TYPE_USB);
        assert_eq!(ums_ioctl(&m, 0x1234, &mut t, 0), Ok(false));
        drop(m);
        d.detach(dev);
    }

    #[test]
    fn a_tablet_is_a_touch_panel() {
        let (d, dev, m) = mouse(QEMU_TABLET, 0, 0, false);
        let mut t = [0u8; 4];
        assert_eq!(ums_ioctl(&m, WSMOUSEIO_GTYPE, &mut t, 0), Ok(true));
        assert_eq!(
            u32::from_ne_bytes(t),
            WSMOUSE_TYPE_TPANEL,
            "hidms answers first"
        );
        drop(m);
        d.detach(dev);
    }

    #[test]
    fn an_enable_opens_the_pipe_and_a_failed_open_leaves_it_disabled() {
        let (d, dev, m) = mouse(QEMU_MOUSE, 0, 0, false);
        // row 3: the open fails, the mouse stays disabled
        d.hc.refuse_open.store(true, Ordering::Relaxed);
        assert!(ums_enable(&m).is_err());
        assert!(!m.ms.enabled() && !m.hdev.is_open());
        // so the next enable is the C's (not EBUSY)
        assert_eq!(ums_enable(&m), Ok(()));
        assert!(m.ms.enabled() && m.hdev.is_open());
        assert_eq!(ums_enable(&m), Err(Errno::EBUSY));
        ums_disable(&m);
        assert!(!m.ms.enabled() && !m.hdev.is_open());
        assert_eq!(ums_enable(&m), Ok(()));
        ums_disable(&m);
        drop(m);
        d.detach(dev);
    }

    #[test]
    fn reports_reach_the_wsmouse_child() {
        let (d, dev, m) = mouse(QEMU_MOUSE, 0, 0, true);
        let wsm = m.ms.wsmousedev().expect("wsmouse0");
        let sc = wsmouse_softc::<Kg>(&wsm).expect("wsmouse softc");
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().expect("wsevent");
        // the open enables the mouse through ums's access operations
        wsmousedoopen(sc, evar).expect("open");
        assert!(m.ms.enabled() && m.hdev.is_open());
        // a report of bytes 1, 2, 3, 4: button 1 down, X 2, Y 3, wheel 4
        deliver(d.hc, &HidDev::core(&dev), 1, 4);
        assert_eq!(m.ms.buttons(), 1);
        // a button, X, Y and the wheel, then the sync
        assert_eq!(evar.lock().len(), 5);
        drop((m, wsm));
        d.detach(dev);
    }

    #[test]
    fn the_elecom_patch_is_the_descriptor_s() {
        let (d, dev, m) = mouse(
            ELECOM,
            USB_VENDOR_ELECOM,
            USB_PRODUCT_ELECOM_MXT3URBK,
            false,
        );
        assert!(
            crate::testutil::printf_count("fixing Elecom report descriptor (buttons: 6)\n") > 0
        );
        assert_eq!(
            m.ms.num_buttons, 6,
            "six buttons, from the patched descriptor"
        );
        {
            let desc = uhidev_report_desc(&m.hdev.parent);
            assert_eq!((desc[13], desc[21], desc[31]), (6, 6, 2));
        }
        drop(m);
        d.detach(dev);
    }

    #[test]
    fn the_elecom_check_and_patch() {
        let mut d: Vec<u8> = std::vec![0u8; 40];
        d[12..22].copy_from_slice(&[0x95, 0x05, 0x75, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05]);
        d[30] = 0x75;
        d[31] = 3;
        let orig = d.clone();

        // not an Elecom product we fix
        assert_eq!(elecom_fix_descriptor(&mut d, 0x1234), None);
        assert_eq!(d, orig);

        // a DEFT trackball: eight buttons, no padding
        assert_eq!(
            elecom_fix_descriptor(&mut d, i32::from(USB_PRODUCT_ELECOM_MDT1URBK)),
            Some(8)
        );
        assert_eq!((d[13], d[21], d[31]), (8, 8, 0));

        // an EX-G trackball: six buttons, two bits of padding
        let mut e = orig.clone();
        assert_eq!(
            elecom_fix_descriptor(&mut e, i32::from(USB_PRODUCT_ELECOM_MXT3DRBK)),
            Some(6)
        );
        assert_eq!((e[13], e[21], e[31]), (6, 6, 2));

        // a descriptor of another shape, or too short, is left alone
        let mut f = orig.clone();
        f[30] = 0x95;
        assert_eq!(
            elecom_fix_descriptor(&mut f, i32::from(USB_PRODUCT_ELECOM_MXT3DRBK)),
            None
        );
        assert_eq!(f[13], 5);
        assert_eq!(
            elecom_fix_descriptor(&mut [0u8; 16], i32::from(USB_PRODUCT_ELECOM_MXT3DRBK)),
            None
        );
    }

    /// QEMU's `usb-mouse` and `usb-tablet` are `HUG_MOUSE` collections, a keyboard is not.
    #[test]
    fn pointer_collections_match() {
        let mouse = hid_usage2(HUP_GENERIC_DESKTOP, HUG_MOUSE) as i32;
        assert!(hid_is_collection(QEMU_MOUSE, 0, mouse));
        assert!(hid_is_collection(QEMU_TABLET, 0, mouse));
        assert!(!hid_is_collection(QEMU_KBD, 0, mouse));
        let kbd = hid_usage2(HUP_GENERIC_DESKTOP, HUG_KEYBOARD) as i32;
        assert!(!hid_is_collection(QEMU_MOUSE, 0, kbd));
    }
}
/* </TESTS> */

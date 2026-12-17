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
//! hidms: the bus-independent HID mouse, tablet and touch panel code `ums(4)` and
//! `uwacom(4)` wrap: it reads a report descriptor into the locations of the axes and buttons
//! (`hidms_setup`), offers a `wsmouse(4)` child (`hidms_attach`) and turns the reports the
//! bus driver hands it into `wsmouse` input (`hidms_input`), relative or absolute. With
//! `<dev/hid/hidmsvar.h>`: the state of one mouse and its quirk flags.
//!
//! Upstream: sys/dev/hid/hidms.c @ 3ce1f3f79392
//! Upstream: sys/dev/hid/hidmsvar.h @ 3ce1f3f79392
//! LZ: sys/dev/hid/hidms.rs@e8249449d905
//! LZ: sys/dev/hid/hidmsvar.rs@e8249449d905
//!
//! `hidms_setup` finds X, Y, the wheel (WHEEL, TWHEEL, Z, in that order), the W axis (a
//! second Z or AC Pan), up to 31 buttons, the digitiser switches (tip, eraser, barrel), the
//! quirk-driven layouts of the broken Microsoft mice and the bounds of absolute axes;
//! `HIDMS_WACOM_SETUP` makes it parse a Wacom tablet's stylus and pad collections instead.
//! `hidms_input` reports absolute X and Y with `wsmouse_set` and the rest as the C's
//! `WSMOUSE_INPUT`.
//!
//! ## Deviations
//! - `HIDMS_DEBUG` is not in GENERIC: the `DPRINTF`s and the descriptor dump of
//!   `hidms_attach` are absent. The `notyet` Wacom battery collection is not carried.
//! - The arrays of locations `hidms_wacom_setup` fills (`loc_pad_btn`, `loc_stylus_btn`)
//!   start zeroed, where the C leaves them uninitialised. The C copies the pad buttons with
//!   the index of the combined button list into `loc_pad_btn` (so the pad buttons read the
//!   wrong entries); that is kept as it is, since fixing it changes the button events a
//!   tablet's pad sends (docs/OPENBSD_BUGS.md row 413).
//! - `hidms_setup` and `hidms_wacom_setup` return `Result<(), Errno>` (`ENXIO` for the C's
//!   `ENXIO`), `hidms_enable` `Err(EBUSY)`; `hidms_ioctl` returns `Ok(false)` where the C
//!   returns -1 and `EINVAL` for an argument shorter than `struct wsmouse_calibcoords` (the
//!   `wsmouse` layer always hands the whole structure).
//! - `hidms_input` gets the report as a slice (see `uhidev.rs`); the leading byte of a
//!   `HIDMS_LEADINGBYTE` report is cut off the slice, so its last field is not read one byte
//!   past the report, and an empty report with that quirk is dropped (the C reads a byte
//!   past it: row 411).
//! - The arithmetic of the axes wraps where the C overflows `int`, the touch panel scale
//!   included (`(d - min) * res / (max - min)`, with the C's test of a zero range; row 412).
//!
//! ## Redesign
//! - `hidmsvar.h`'s types and flags are this file's (LZ's `hidmsvar.rs` merged).
//! - The mouse is shared by its bus driver's counted core, its report handler and its
//!   `wsmouse` child's access operations; what the parse finds (`sc_flags`, the button
//!   counts, the locations) is plain fields written by `hidms_setup` and the bus driver's
//!   attach through `&mut` before the mouse is shared, constant after. LZ's `Cell` per
//!   member, the location setters and `sc_device` go: `hidms_setup` takes the device's name
//!   for its messages, `hidms_attach` the bus driver's node.
//! - What changes while the mouse runs: `sc_enabled` and `sc_buttons` are atomics (the
//!   reports come one at a time: uhidev(4) lends its input buffer to one child call at a
//!   time through a `LoanSlot`, with no lock held while the child runs, and the enable is
//!   the kernel lock's); the touch panel calibration (`sc_tsscale`, `sc_rawmode`), which an ioctl
//!   writes and every report reads, is a [`ReadMostly`] cell written at `IPL_TTY`; the
//!   `wsmouse` child is a counted handle in another, written at `IPL_TTY` too (the reports
//!   read both from the USB soft interrupt). So a report takes no lock of the mouse's.
//! - `hidms_input` is the decode (`hidms_decode`, testable without a child) and the
//!   delivery: the two `wsmouse_set` calls and `WSMOUSE_INPUT` are one
//!   [`wsmouse_frame`] (the input's lock, at `IPL_TTY`, stands for the C's `spltty()`): one
//!   level pair a report, as the C's.
//! - The access operations are the bus driver's [`WsMouse`] implementation, made by the
//!   `wsmouse` child's attach from its parent node (the C's `accessops` with its cookie).
//! - The functions that reach `wsmouse` (`hidms_input`) are generic over the process glue
//!   `G`; the mouse itself is not.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hal::cpu::intr::{IPL_TTY, splraise};
use hal::sync::slot::ReadMostly;
use hal::user::{pod_from_bytes, pod_to_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{
    WSMOUSE_TYPE_TPANEL, WSMOUSEIO_GCALIBCOORDS, WSMOUSEIO_GTYPE, WSMOUSEIO_SCALIBCOORDS,
    WsmouseCalibcoords,
};

use crate::base::prf::printf;
use crate::dev::autoconf::{config_detach, config_found_sm};
use crate::dev::device::{Aux, DevRef};
use crate::dev::hid::hid::{
    HCOLL_APPLICATION, HCOLL_PHYSICAL, HIO_CONST, HIO_RELATIVE, HUC_AC_PAN, HUD_BARREL_SWITCH,
    HUD_DIGITIZER, HUD_ERASER, HUD_IN_RANGE, HUD_QUALITY, HUD_SECONDARY_BARREL_SWITCH, HUD_STYLUS,
    HUD_TABLET_FKEYS, HUD_TIP_PRESSURE, HUD_TIP_SWITCH, HUD_WACOM_DISTANCE,
    HUD_WACOM_PAD_BUTTONS00, HUD_WACOM_X, HUD_WACOM_Y, HUG_TWHEEL, HUG_WHEEL, HUG_X, HUG_Y, HUG_Z,
    HUP_BUTTON, HUP_CONSUMER, HUP_DIGITIZERS, HUP_GENERIC_DESKTOP, HUP_MICROSOFT, HUP_WACOM,
    HidData, HidItem, HidLocation, hid_end_parse, hid_endcollection, hid_get_collection_data,
    hid_get_data, hid_get_item, hid_get_usage, hid_get_usage_page, hid_input, hid_locate,
    hid_start_parse, hid_usage2,
};
use crate::dev::wscons::wsmouse::{
    WSMOUSE_ABS_X, WSMOUSE_ABS_Y, WsMouse, WsMouseArgs, wsmouse_frame, wsmousedevprint,
};
use crate::proc::ProcGlue;

/// `MAX_BUTTONS`: must not exceed size of `sc_buttons`.
pub const MAX_BUTTONS: usize = 31;

/// `HIDMS_SPUR_BUT_UP`: spurious button up events.
pub const HIDMS_SPUR_BUT_UP: u32 = 0x0001;
/// `HIDMS_Z`: Z direction available.
pub const HIDMS_Z: u32 = 0x0002;
/// `HIDMS_REVZ`: Z-axis is reversed.
pub const HIDMS_REVZ: u32 = 0x0004;
/// `HIDMS_W`: W direction available.
pub const HIDMS_W: u32 = 0x0008;
/// `HIDMS_REVW`: W-axis is reversed.
pub const HIDMS_REVW: u32 = 0x0010;
/// `HIDMS_LEADINGBYTE`: Unknown leading byte.
pub const HIDMS_LEADINGBYTE: u32 = 0x0020;
/// `HIDMS_ABSX`: X-axis is absolute.
pub const HIDMS_ABSX: u32 = 0x0040;
/// `HIDMS_ABSY`: Y-axis is absolute.
pub const HIDMS_ABSY: u32 = 0x0080;
/// `HIDMS_TIP`: Tip switch on a digitiser pen.
pub const HIDMS_TIP: u32 = 0x0100;
/// `HIDMS_BARREL`: Barrel switch on a digitiser pen.
pub const HIDMS_BARREL: u32 = 0x0200;
/// `HIDMS_ERASER`: Eraser switch on a digitiser pen.
pub const HIDMS_ERASER: u32 = 0x0400;
/// `HIDMS_MS_BAD_CLASS`: Mouse doesn't identify properly.
pub const HIDMS_MS_BAD_CLASS: u32 = 0x0800;
/// `HIDMS_VENDOR_BUTTONS`: extra buttons in vendor page.
pub const HIDMS_VENDOR_BUTTONS: u32 = 0x1000;
/// `HIDMS_SEC_BARREL`: Secondary Barrel switch on a digitiser pen.
pub const HIDMS_SEC_BARREL: u32 = 0x2000;
/// `HIDMS_WACOM_SETUP`: Requires Wacom-style setup.
pub const HIDMS_WACOM_SETUP: u32 = 0x4000;

/// `MOUSE_FLAGS_MASK`.
const MOUSE_FLAGS_MASK: u32 = HIO_CONST | HIO_RELATIVE;

/// `struct tsscale`: the touch panel calibration (`WSMOUSEIO_SCALIBCOORDS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tsscale {
    /// `minx`.
    pub minx: i32,
    /// `maxx`.
    pub maxx: i32,
    /// `miny`.
    pub miny: i32,
    /// `maxy`.
    pub maxy: i32,
    /// `minz`.
    pub minz: i32,
    /// `maxz`.
    pub maxz: i32,
    /// `minw`.
    pub minw: i32,
    /// `maxw`.
    pub maxw: i32,
    /// `swapxy`.
    pub swapxy: i32,
    /// `resx`.
    pub resx: i32,
    /// `resy`.
    pub resy: i32,
}

impl Tsscale {
    /// All zero.
    pub const fn new() -> Self {
        Self {
            minx: 0,
            maxx: 0,
            miny: 0,
            maxy: 0,
            minz: 0,
            maxz: 0,
            minw: 0,
            maxw: 0,
            swapxy: 0,
            resx: 0,
            resy: 0,
        }
    }
}

/// The calibration a report reads and `WSMOUSEIO_SCALIBCOORDS` writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Calib {
    /// `sc_tsscale`.
    pub tsscale: Tsscale,
    /// `sc_rawmode`: the coordinates are not scaled.
    pub rawmode: i32,
}

/// One report decoded: what `hidms_input` hands `wsmouse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsReport {
    /// The buttons down (`wsmouse`'s numbering).
    pub buttons: u32,
    /// X: a delta, or the position of an absolute axis.
    pub dx: i32,
    /// Y: likewise.
    pub dy: i32,
    /// Z.
    pub dz: i32,
    /// W.
    pub dw: i32,
    /// The last button went up with this report.
    pub released: bool,
}

/// `struct hidms`: the state of one HID mouse, a member of its bus driver's counted core.
pub struct Hidms {
    /// `sc_flags`: device configuration (`HIDMS_*`).
    pub flags: u32,
    /// `sc_num_buttons`.
    pub num_buttons: i32,
    /// `sc_num_pad_buttons`: Wacom-specific field.
    pub num_pad_buttons: i32,
    /// `sc_num_stylus_buttons`: Wacom-specific field.
    pub num_stylus_buttons: i32,
    /// `sc_loc_x`: locator of X.
    pub loc_x: HidLocation,
    /// `sc_loc_y`: locator of Y.
    pub loc_y: HidLocation,
    /// `sc_loc_z`: locator of Z.
    pub loc_z: HidLocation,
    /// `sc_loc_w`: locator of W.
    pub loc_w: HidLocation,
    /// `sc_loc_btn`: locators of the buttons.
    pub loc_btn: [HidLocation; MAX_BUTTONS],
    /// `sc_enabled`.
    enabled: AtomicBool,
    /// `sc_buttons`: mouse button status.
    buttons: AtomicU32,
    /// `sc_tsscale` and `sc_rawmode`, written at `IPL_TTY` (every report reads them).
    cal: ReadMostly<Calib>,
    /// `sc_wsmousedev`: the `wsmouse` child, if one attached; written at `IPL_TTY`.
    wsmousedev: ReadMostly<Option<DevRef>>,
}

impl Hidms {
    /// A mouse in the zeroed state of the C's softc.
    pub const fn new() -> Self {
        let loc = HidLocation {
            size: 0,
            count: 0,
            pos: 0,
        };
        Self {
            flags: 0,
            num_buttons: 0,
            num_pad_buttons: 0,
            num_stylus_buttons: 0,
            loc_x: loc,
            loc_y: loc,
            loc_z: loc,
            loc_w: loc,
            loc_btn: [loc; MAX_BUTTONS],
            enabled: AtomicBool::new(false),
            buttons: AtomicU32::new(0),
            cal: ReadMostly::new(Calib {
                tsscale: Tsscale::new(),
                rawmode: 0,
            }),
            wsmousedev: ReadMostly::new(None),
        }
    }

    /// The calibration, by the bus driver's attach before the mouse is shared.
    pub fn calib_mut(&mut self) -> &mut Calib {
        self.cal.get_mut()
    }

    /// The calibration in force.
    pub fn calib(&self) -> Calib {
        *self.cal.read()
    }

    /// `sc_enabled`.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// `sc_buttons`: the buttons the last report held down.
    pub fn buttons(&self) -> u32 {
        self.buttons.load(Ordering::Relaxed)
    }

    /// `sc_wsmousedev`: the `wsmouse` child, if one attached.
    pub fn wsmousedev(&self) -> Option<DevRef> {
        self.wsmousedev.read().clone()
    }

    /// `sc_wsmousedev` replaced at `IPL_TTY` (the reports read it from the USB soft
    /// interrupt); the old handle dropped after the level is back.
    fn set_wsmousedev(&self, d: Option<DevRef>) {
        let old = {
            let _s = splraise(IPL_TTY);
            self.wsmousedev.replace(d)
        };
        drop(old);
    }
}

impl Default for Hidms {
    fn default() -> Self {
        Self::new()
    }
}

/// `HIDMS_BUT(i)`: the wsmouse button of HID button `i` (the middle and right ones swap).
const fn hidms_but(i: u32) -> u32 {
    if i == 1 || i == 2 { 3 - i } else { i }
}

/// `NOTMOUSE(f)`: the flags of an input that is not relative data.
const fn notmouse(f: u32) -> bool {
    (f & MOUSE_FLAGS_MASK) != HIO_RELATIVE
}

/// `hidms_stylus_hid_parse`: the usages of a Wacom stylus collection: its switches become
/// buttons (`loc_stylus_btn`), its axes X, Y, Z (pressure) and W (distance).
pub fn hidms_stylus_hid_parse(
    ms: &mut Hidms,
    d: &mut HidData<'_>,
    loc_stylus_btn: &mut [HidLocation; MAX_BUTTONS],
) {
    let mut h = HidItem::default();
    let page = HUP_WACOM | HUP_DIGITIZERS;

    while hid_get_item(d, &mut h) {
        if h.kind == hid_endcollection {
            break;
        }
        if h.kind != hid_input || (h.flags & HIO_CONST) != 0 {
            continue;
        }
        // All the possible stylus reported usages go here
        let button = match h.usage {
            // Buttons
            u if u == hid_usage2(page, HUD_TIP_SWITCH) => Some(HIDMS_TIP),
            u if u == hid_usage2(page, HUD_BARREL_SWITCH) => Some(HIDMS_BARREL),
            u if u == hid_usage2(page, HUD_SECONDARY_BARREL_SWITCH) => Some(HIDMS_SEC_BARREL),
            u if u == hid_usage2(page, HUD_IN_RANGE) => Some(0),
            u if u == hid_usage2(page, HUD_QUALITY) => Some(0),
            // Axes
            u if u == hid_usage2(page, HUD_WACOM_X) => {
                ms.loc_x = h.loc;
                let t = &mut ms.calib_mut().tsscale;
                (t.minx, t.maxx) = (h.logical_minimum, h.logical_maximum);
                ms.flags |= HIDMS_ABSX;
                None
            }
            u if u == hid_usage2(page, HUD_WACOM_Y) => {
                ms.loc_y = h.loc;
                let t = &mut ms.calib_mut().tsscale;
                (t.miny, t.maxy) = (h.logical_minimum, h.logical_maximum);
                ms.flags |= HIDMS_ABSY;
                None
            }
            u if u == hid_usage2(page, HUD_TIP_PRESSURE) => {
                ms.loc_z = h.loc;
                let t = &mut ms.calib_mut().tsscale;
                (t.minz, t.maxz) = (h.logical_minimum, h.logical_maximum);
                ms.flags |= HIDMS_Z;
                None
            }
            u if u == hid_usage2(page, HUD_WACOM_DISTANCE) => {
                ms.loc_w = h.loc;
                let t = &mut ms.calib_mut().tsscale;
                (t.minw, t.maxw) = (h.logical_minimum, h.logical_maximum);
                ms.flags |= HIDMS_W;
                None
            }
            _ => None,
        };
        if let Some(flag) = button {
            let n = ms.num_stylus_buttons;
            let Some(slot) = usize::try_from(n)
                .ok()
                .and_then(|n| loc_stylus_btn.get_mut(n))
            else {
                continue;
            };
            *slot = h.loc;
            ms.num_stylus_buttons = n + 1;
            ms.flags |= flag;
        }
    }
}

/// `hidms_pad_buttons_hid_parse`: the pad buttons of a Wacom tablet's function keys
/// collection (constant inputs whose usages count up from `HUD_WACOM_PAD_BUTTONS00`).
pub fn hidms_pad_buttons_hid_parse(
    ms: &mut Hidms,
    d: &mut HidData<'_>,
    loc_pad_btn: &mut [HidLocation; MAX_BUTTONS],
) {
    let mut h = HidItem::default();

    while hid_get_item(d, &mut h) {
        if h.kind == hid_endcollection {
            break;
        }
        let n = ms.num_pad_buttons;
        if h.kind == hid_input
            && (h.flags & HIO_CONST) != 0
            && h.usage
                == hid_usage2(
                    HUP_WACOM | HUP_DIGITIZERS,
                    HUD_WACOM_PAD_BUTTONS00 | n as u32,
                )
        {
            let Some(slot) = usize::try_from(n).ok().and_then(|n| loc_pad_btn.get_mut(n)) else {
                break;
            };
            *slot = h.loc;
            ms.num_pad_buttons = n + 1;
        }
    }
}

/// `hidms_wacom_setup`: the setup of a Wacom tablet: its stylus and tablet keys collections.
pub fn hidms_wacom_setup(ms: &mut Hidms, desc: &[u8]) -> Result<(), Errno> {
    let mut loc_pad_btn = [HidLocation::default(); MAX_BUTTONS];
    let mut loc_stylus_btn = [HidLocation::default(); MAX_BUTTONS];

    ms.flags = 0;

    // Set x,y,z and w to zero by default
    ms.loc_x.size = 0;
    ms.loc_y.size = 0;
    ms.loc_z.size = 0;
    ms.loc_w.size = 0;

    let page = HUP_WACOM | HUP_DIGITIZERS;
    if let Some(hd) = hid_get_collection_data(
        desc,
        hid_usage2(page, HUD_DIGITIZER) as i32,
        HCOLL_APPLICATION,
    ) {
        hid_end_parse(hd);
        if let Some(mut hd) =
            hid_get_collection_data(desc, hid_usage2(page, HUD_STYLUS) as i32, HCOLL_PHYSICAL)
        {
            hidms_stylus_hid_parse(ms, &mut hd, &mut loc_stylus_btn);
            hid_end_parse(hd);
        }
        if let Some(mut hd) = hid_get_collection_data(
            desc,
            hid_usage2(page, HUD_TABLET_FKEYS) as i32,
            HCOLL_PHYSICAL,
        ) {
            hidms_pad_buttons_hid_parse(ms, &mut hd, &mut loc_pad_btn);
            hid_end_parse(hd);
        }
        // Ignore the device config, it's not really needed;
        // Ignore the usage 0x10AC which is the debug collection, and
        // ignore firmware collection and other collections for now.
    }

    // Map the pad and stylus buttons to mouse buttons
    let nstylus = ms.num_stylus_buttons.clamp(0, MAX_BUTTONS as i32);
    let mut i = 0;
    while i < nstylus {
        ms.loc_btn[i as usize] = loc_stylus_btn[i as usize];
        i += 1;
    }
    if ms.num_pad_buttons + nstylus >= MAX_BUTTONS as i32 {
        ms.num_pad_buttons = MAX_BUTTONS as i32 - nstylus;
    }
    // The C indexes `loc_pad_btn` by the combined count (row 413, kept).
    while i < ms.num_pad_buttons + nstylus {
        ms.loc_btn[i as usize] = loc_pad_btn[i as usize];
        i += 1;
    }
    ms.num_buttons = i;
    Ok(())
}

/// `hidms_setup`: read the report descriptor `desc` for report ID `id` into the locations of
/// `ms` (the device `xname`'s); `quirks` are the `HIDMS_*` flags the bus driver derives from
/// the device's quirks.
pub fn hidms_setup(
    xname: &str,
    ms: &mut Hidms,
    quirks: u32,
    id: i32,
    desc: &[u8],
) -> Result<(), Errno> {
    let id = id as u8;
    let mut flags: u32 = 0;
    let gd = |u| hid_usage2(HUP_GENERIC_DESKTOP, u);

    ms.calib_mut().rawmode = 1;

    ms.flags = quirks;

    // We are setting up a Wacom tablet, not a regular mouse
    if quirks & HIDMS_WACOM_SETUP != 0 {
        return hidms_wacom_setup(ms, desc);
    }

    // A missed location comes back with its size 0 (`hid_locate`), as the C sets it.
    hid_locate(
        desc,
        gd(HUG_X),
        id,
        hid_input,
        Some(&mut ms.loc_x),
        Some(&mut flags),
    );
    match flags & MOUSE_FLAGS_MASK {
        0 => ms.flags |= HIDMS_ABSX,
        HIO_RELATIVE => {}
        _ => {
            printf(format_args!(
                "\n{xname}: X report {flags:#06x} not supported\n"
            ));
            return Err(Errno::ENXIO);
        }
    }

    hid_locate(
        desc,
        gd(HUG_Y),
        id,
        hid_input,
        Some(&mut ms.loc_y),
        Some(&mut flags),
    );
    match flags & MOUSE_FLAGS_MASK {
        0 => ms.flags |= HIDMS_ABSY,
        HIO_RELATIVE => {}
        _ => {
            printf(format_args!(
                "\n{xname}: Y report {flags:#06x} not supported\n"
            ));
            return Err(Errno::ENXIO);
        }
    }

    // Try to guess the Z activator: check WHEEL, TWHEEL, and Z, in that order.
    let wheel = hid_locate(
        desc,
        gd(HUG_WHEEL),
        id,
        hid_input,
        Some(&mut ms.loc_z),
        Some(&mut flags),
    );
    let twheel = !wheel
        && hid_locate(
            desc,
            gd(HUG_TWHEEL),
            id,
            hid_input,
            Some(&mut ms.loc_z),
            Some(&mut flags),
        );

    if wheel || twheel {
        if notmouse(flags) {
            ms.loc_z.size = 0; // Bad Z coord, ignore it
        } else {
            ms.flags |= HIDMS_Z;
            // Wheels need the Z axis reversed.
            ms.flags ^= HIDMS_REVZ;
        }
        // We might have both a wheel and Z direction; in this case, report the Z direction
        // on the W axis.
        //
        // Otherwise, check for a W direction as an AC Pan input used on some newer mice.
        if hid_locate(
            desc,
            gd(HUG_Z),
            id,
            hid_input,
            Some(&mut ms.loc_w),
            Some(&mut flags),
        ) {
            if notmouse(flags) {
                // Bad Z coord, ignore it
                ms.loc_w.size = 0;
            } else {
                ms.flags |= HIDMS_W;
            }
        } else if hid_locate(
            desc,
            hid_usage2(HUP_CONSUMER, HUC_AC_PAN),
            id,
            hid_input,
            Some(&mut ms.loc_w),
            Some(&mut flags),
        ) {
            ms.flags |= HIDMS_W;
        }
    } else if hid_locate(
        desc,
        gd(HUG_Z),
        id,
        hid_input,
        Some(&mut ms.loc_z),
        Some(&mut flags),
    ) {
        if notmouse(flags) {
            ms.loc_z.size = 0; // Bad Z coord, ignore it
        } else {
            ms.flags |= HIDMS_Z;
        }
    }

    // The Microsoft Wireless Intellimouse 2.0 reports its wheel using 0x0048 (I've called it
    // HUG_TWHEEL) and seems to expect us to know that the byte after the wheel is the tilt
    // axis. There are no other HID axis descriptors other than X, Y and TWHEEL, so we
    // report TWHEEL on the W axis.
    if twheel {
        ms.loc_w = ms.loc_z;
        ms.loc_w.pos = ms.loc_w.pos.wrapping_add(8);
        ms.flags |= HIDMS_W | HIDMS_LEADINGBYTE;
        // Wheels need their axis reversed.
        ms.flags ^= HIDMS_REVW;
    }

    // figure out the number of buttons
    let mut n = 0;
    while n < MAX_BUTTONS {
        if !hid_locate(
            desc,
            hid_usage2(HUP_BUTTON, n as u32 + 1),
            id,
            hid_input,
            Some(&mut ms.loc_btn[n]),
            None,
        ) {
            break;
        }
        n += 1;
    }

    // The Kensington Slimblade reports some of its buttons as binary inputs in the first
    // vendor usage page (0xff00). Add such inputs as buttons if the device has this quirk.
    if ms.flags & HIDMS_VENDOR_BUTTONS != 0 {
        let mut i = 1;
        while n < MAX_BUTTONS {
            if !hid_locate(
                desc,
                hid_usage2(HUP_MICROSOFT, i),
                id,
                hid_input,
                Some(&mut ms.loc_btn[n]),
                None,
            ) {
                break;
            }
            n += 1;
            i += 1;
        }
    }

    for (usage, flag) in [
        (HUD_TIP_SWITCH, HIDMS_TIP),
        (HUD_ERASER, HIDMS_ERASER),
        (HUD_BARREL_SWITCH, HIDMS_BARREL),
    ] {
        if n < MAX_BUTTONS
            && hid_locate(
                desc,
                hid_usage2(HUP_DIGITIZERS, usage),
                id,
                hid_input,
                Some(&mut ms.loc_btn[n]),
                None,
            )
        {
            ms.flags |= flag;
            n += 1;
        }
    }
    ms.num_buttons = n as i32;

    // The Microsoft Wireless Notebook Optical Mouse seems to be in worse shape than the
    // Wireless Intellimouse 2.0, as its X, Y, wheel, and all of its other button positions
    // are all off. It also reports that it has two additional buttons and a tilt wheel.
    if ms.flags & HIDMS_MS_BAD_CLASS != 0 {
        // HIDMS_LEADINGBYTE cleared on purpose
        ms.flags = HIDMS_Z | HIDMS_SPUR_BUT_UP;
        ms.num_buttons = 3;
        // XXX change sc_hdev isize to 5?
        // 1st byte of descriptor report contains garbage
        ms.loc_x.pos = 16;
        ms.loc_y.pos = 24;
        ms.loc_z.pos = 32;
        ms.loc_btn[0].pos = 8;
        ms.loc_btn[1].pos = 9;
        ms.loc_btn[2].pos = 10;
    }

    // Parse descriptors to get touch panel bounds
    let (absx, absy) = (ms.flags & HIDMS_ABSX != 0, ms.flags & HIDMS_ABSY != 0);
    let t = &mut ms.calib_mut().tsscale;
    let mut h = HidItem::default();
    let mut d = hid_start_parse(desc, hid_input);
    while hid_get_item(&mut d, &mut h) {
        if h.kind != hid_input || hid_get_usage_page(h.usage) != HUP_GENERIC_DESKTOP {
            continue;
        }
        match hid_get_usage(h.usage) {
            HUG_X if absx => (t.minx, t.maxx) = (h.logical_minimum, h.logical_maximum),
            HUG_Y if absy => (t.miny, t.maxy) = (h.logical_minimum, h.logical_maximum),
            _ => {}
        }
    }
    hid_end_parse(d);
    Ok(())
}

/// `hidms_attach`: print the mouse's capabilities and offer a `wsmouse` child of the bus
/// driver's node `dev`, with the bus driver's access operations `ops`.
pub fn hidms_attach(dev: &DevRef, ms: &Hidms, ops: fn(&DevRef) -> Box<dyn WsMouse>) {
    let nb = ms.num_buttons;
    let flags = ms.flags;

    printf(format_args!(
        ": {nb} button{}",
        if nb == 1 { "" } else { "s" }
    ));
    match flags & (HIDMS_Z | HIDMS_W) {
        HIDMS_Z => printf(format_args!(", Z dir")),
        HIDMS_W => printf(format_args!(", W dir")),
        f if f == HIDMS_Z | HIDMS_W => printf(format_args!(", Z and W dir")),
        _ => {}
    }

    if flags & HIDMS_TIP != 0 {
        printf(format_args!(", tip"));
    }
    if flags & HIDMS_BARREL != 0 {
        printf(format_args!(", barrel"));
    }
    if flags & HIDMS_ERASER != 0 {
        printf(format_args!(", eraser"));
    }

    printf(format_args!("\n"));

    let a = WsMouseArgs { ops };
    let child = config_found_sm(dev, &Aux::Typed(&a), Some(&wsmousedevprint), None);
    ms.set_wsmousedev(child);
}

/// `hidms_detach`: detach the `wsmouse` child.
pub fn hidms_detach(ms: &Hidms, flags: i32) -> Result<(), Errno> {
    let mut rv = Ok(());

    // No need to do reference counting of hidms, wsmouse has all the goo
    let child = ms.wsmousedev.read().clone();
    if let Some(wsm) = child {
        rv = config_detach(wsm, flags);
        if rv.is_ok() {
            ms.set_wsmousedev(None);
        }
    }

    rv
}

/// `(d - min) * res / (max - min)`: a coordinate scaled down to the screen resolution,
/// wrapping where the C's `int` overflows (row 412); the caller has checked the range is not
/// empty.
fn scale(d: i32, min: i32, max: i32, res: i32) -> i32 {
    d.wrapping_sub(min)
        .wrapping_mul(res)
        .wrapping_div(max.wrapping_sub(min))
}

/// `hidms_input`'s decode of the report `data` (without its report ID): `sc_buttons`
/// updated, and the report to hand `wsmouse` when anything moved or a button changed.
pub fn hidms_decode(ms: &Hidms, data: &[u8]) -> Option<MsReport> {
    let mut buttons: u32 = 0;
    let mut data = data;
    let flags = ms.flags;

    // The Microsoft Wireless Intellimouse 2.0 sends one extra leading byte of data compared
    // to most USB mice. This byte frequently switches from 0x01 (usual state) to 0x02. It
    // may be used to report non-standard events (such as battery life). However, at the
    // same time, it generates a left click event on the button byte, where there shouldn't
    // be any. We simply discard the packet in this case.
    //
    // This problem affects the MS Wireless Notebook Optical Mouse, too. However, the leading
    // byte for this mouse is normally 0x11, and the phantom mouse click occurs when it's
    // 0x14.
    if flags & HIDMS_LEADINGBYTE != 0 {
        // The report is shortened by its leading byte (row 411).
        let (&first, rest) = data.split_first()?;
        data = rest;
        if first == 0x02 {
            return None;
        }
    } else if flags & HIDMS_SPUR_BUT_UP != 0 && matches!(data.first(), Some(0x14 | 0x15)) {
        return None;
    }

    let mut dx = hid_get_data(data, &ms.loc_x);
    let mut dy = hid_get_data(data, &ms.loc_y).wrapping_neg();
    let mut dz = hid_get_data(data, &ms.loc_z);
    let mut dw = hid_get_data(data, &ms.loc_w);

    if flags & HIDMS_ABSY != 0 {
        dy = dy.wrapping_neg();
    }
    if flags & HIDMS_REVZ != 0 {
        dz = dz.wrapping_neg();
    }
    if flags & HIDMS_REVW != 0 {
        dw = dw.wrapping_neg();
    }

    let Calib {
        tsscale: ts,
        rawmode,
    } = ms.calib();
    let raw = rawmode != 0;
    if ts.swapxy != 0 && !raw {
        core::mem::swap(&mut dx, &mut dy);
    }

    if !raw && ts.maxx.wrapping_sub(ts.minx) != 0 && ts.maxy.wrapping_sub(ts.miny) != 0 {
        // Scale down to the screen resolution.
        dx = scale(dx, ts.minx, ts.maxx, ts.resx);
        dy = scale(dy, ts.miny, ts.maxy, ts.resy);
    }

    let nbuttons = usize::try_from(ms.num_buttons)
        .unwrap_or(0)
        .min(MAX_BUTTONS);
    for (i, loc) in ms.loc_btn[..nbuttons].iter().enumerate() {
        if hid_get_data(data, loc) != 0 {
            buttons |= 1 << hidms_but(i as u32);
        }
    }

    let old = ms.buttons();
    if dx == 0 && dy == 0 && dz == 0 && dw == 0 && buttons == old {
        return None;
    }
    ms.buttons.store(buttons, Ordering::Relaxed);
    Some(MsReport {
        buttons,
        dx,
        dy,
        dz,
        dw,
        released: old != 0 && buttons == 0,
    })
}

/// `hidms_input`: a report from the device (without its report ID): decode the axes and
/// buttons and hand them to `wsmouse` as one frame.
pub fn hidms_input<G: ProcGlue>(ms: &Hidms, data: &[u8]) {
    let Some(r) = hidms_decode(ms, data) else {
        return;
    };
    let Some(wsm) = ms.wsmousedev() else {
        return;
    };
    let flags = ms.flags;
    wsmouse_frame::<G>(&wsm, |input| {
        let (mut dx, mut dy) = (r.dx, r.dy);
        // A polled touchscreen reports finger-up as a zeroed packet; emitting its (0,0) as an
        // absolute position would snap the pointer to the corner. On a button release edge,
        // hold the last position instead.
        if flags & HIDMS_ABSX != 0 {
            if !r.released {
                input.set(WSMOUSE_ABS_X, dx, 0);
            }
            dx = 0;
        }
        if flags & HIDMS_ABSY != 0 {
            if !r.released {
                input.set(WSMOUSE_ABS_Y, dy, 0);
            }
            dy = 0;
        }
        // WSMOUSE_INPUT's buttons and motion; the frame's end is its sync.
        input.buttons(r.buttons);
        input.motion(dx, dy, r.dz, r.dw);
    });
}

/// `hidms_enable`: `EBUSY` if it is enabled already; the buttons cleared.
pub fn hidms_enable(ms: &Hidms) -> Result<(), Errno> {
    if ms
        .enabled
        .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return Err(Errno::EBUSY);
    }

    ms.buttons.store(0, Ordering::Relaxed);
    Ok(())
}

/// `hidms_ioctl`: the touch panel calibration and the type of a touch panel; `Ok(false)` is
/// the C's -1.
pub fn hidms_ioctl(ms: &Hidms, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
    match cmd {
        WSMOUSEIO_SCALIBCOORDS => {
            let wsmc: WsmouseCalibcoords = pod_from_bytes(data).ok_or(Errno::EINVAL)?;
            let coord = |v: i32| (-32768..32768).contains(&v);
            let res = |v: i32| (0..32768).contains(&v);
            if !(coord(wsmc.minx)
                && coord(wsmc.maxx)
                && coord(wsmc.miny)
                && coord(wsmc.maxy)
                && res(wsmc.resx)
                && res(wsmc.resy)
                && (wsmc.maxx - wsmc.minx) != 0
                && (wsmc.maxy - wsmc.miny) != 0
                && (0..=1).contains(&wsmc.swapxy)
                && (0..=1).contains(&wsmc.samplelen))
            {
                return Err(Errno::EINVAL);
            }

            let _s = splraise(IPL_TTY);
            ms.cal.update(|c| {
                let t = &mut c.tsscale;
                t.minx = wsmc.minx;
                t.maxx = wsmc.maxx;
                t.miny = wsmc.miny;
                t.maxy = wsmc.maxy;
                t.swapxy = wsmc.swapxy;
                t.resx = wsmc.resx;
                t.resy = wsmc.resy;
                c.rawmode = wsmc.samplelen;
            });
            Ok(true)
        }
        WSMOUSEIO_GCALIBCOORDS => {
            let mut wsmc: WsmouseCalibcoords = pod_from_bytes(data).ok_or(Errno::EINVAL)?;
            let c = ms.calib();
            let t = c.tsscale;
            wsmc.minx = t.minx;
            wsmc.maxx = t.maxx;
            wsmc.miny = t.miny;
            wsmc.maxy = t.maxy;
            wsmc.swapxy = t.swapxy;
            wsmc.resx = t.resx;
            wsmc.resy = t.resy;
            wsmc.samplelen = c.rawmode;
            if !pod_to_bytes(&wsmc, data) {
                return Err(Errno::EINVAL);
            }
            Ok(true)
        }
        WSMOUSEIO_GTYPE if ms.flags & HIDMS_ABSX != 0 && ms.flags & HIDMS_ABSY != 0 => {
            if !pod_to_bytes(&WSMOUSE_TYPE_TPANEL, data) {
                return Err(Errno::EINVAL);
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// `hidms_disable`.
pub fn hidms_disable(ms: &Hidms) {
    ms.enabled.store(false, Ordering::Relaxed);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for `hidms`: the setup over the report descriptors of QEMU's `usb-mouse` and
    // `usb-tablet` and over a Wacom stylus collection, the decode of reports (`hidms_decode`:
    // the buttons, the leading byte of row 411, the scale of row 412), the quirk layouts and
    // the calibration ioctls. The delivery to a `wsmouse` child is ums(4)'s test.

    use super::*;

    /// QEMU's `usb-mouse` report descriptor (`hw/usb/dev-hid.c`): three buttons, relative X,
    /// Y and wheel, one byte each.
    pub(crate) const QEMU_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75,
        0x08, 0x95, 0x03, 0x81, 0x06, 0xc0, 0xc0,
    ];

    /// QEMU's `usb-tablet` report descriptor: three buttons, absolute X and Y of 15 bits in
    /// 16-bit fields, a relative wheel.
    pub(crate) const QEMU_TABLET: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x35, 0x00,
        0x46, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0x05, 0x01, 0x09, 0x38, 0x15, 0x81,
        0x25, 0x7f, 0x35, 0x00, 0x45, 0x00, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0, 0xc0,
    ];

    /// A Wacom stylus collection: tip and barrel switches, 6 bits of padding, X and Y of
    /// 16 bits (usages 0x0130 and 0x0131 on the Wacom digitizer page).
    pub(crate) const WACOM_STYLUS: &[u8] = &[
        0x06, 0x0d, 0xff, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0xa1, 0x00, 0x09, 0x42, 0x15, 0x00,
        0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x09, 0x44, 0x81, 0x02, 0x75, 0x06, 0x81,
        0x03, 0x75, 0x10, 0x26, 0xff, 0x7f, 0x0a, 0x30, 0x01, 0x81, 0x02, 0x0a, 0x31, 0x01, 0x81,
        0x02, 0xc0, 0xc0,
    ];

    fn setup(desc: &[u8], quirks: u32) -> Hidms {
        let mut ms = Hidms::new();
        assert_eq!(hidms_setup("ums0", &mut ms, quirks, 0, desc), Ok(()));
        ms
    }

    fn calib_bytes(c: &WsmouseCalibcoords) -> [u8; size_of::<WsmouseCalibcoords>()] {
        let mut b = [0u8; size_of::<WsmouseCalibcoords>()];
        assert!(pod_to_bytes(c, &mut b));
        b
    }

    #[test]
    fn button_numbering_swaps_the_middle_and_right_buttons() {
        assert_eq!(
            [0, 1, 2, 3, 4].map(hidms_but),
            [0, 2, 1, 3, 4],
            "HIDMS_BUT(1) = 2 and HIDMS_BUT(2) = 1"
        );
    }

    #[test]
    fn setup_qemu_usb_mouse() {
        let ms = setup(QEMU_MOUSE, 0);
        assert_eq!(ms.num_buttons, 3);
        assert_eq!(ms.flags, HIDMS_Z | HIDMS_REVZ);
        let loc = |pos| HidLocation {
            size: 8,
            count: 1,
            pos,
        };
        assert_eq!(ms.loc_x, loc(8));
        assert_eq!(ms.loc_y, loc(16));
        assert_eq!(ms.loc_z, loc(24));
        assert_eq!(ms.loc_w.size, 0, "no W axis");
        for i in 0..3 {
            assert_eq!(
                ms.loc_btn[i],
                HidLocation {
                    size: 1,
                    count: 1,
                    pos: i as u32
                }
            );
        }
        assert_eq!(ms.calib().rawmode, 1, "the setup starts in raw mode");
    }

    #[test]
    fn setup_qemu_usb_tablet_is_absolute() {
        let ms = setup(QEMU_TABLET, 0);
        assert_eq!(ms.num_buttons, 3);
        assert_eq!(ms.flags, HIDMS_ABSX | HIDMS_ABSY | HIDMS_Z | HIDMS_REVZ);
        let t = ms.calib().tsscale;
        assert_eq!((t.minx, t.maxx, t.miny, t.maxy), (0, 0x7fff, 0, 0x7fff));
        assert_eq!(ms.loc_x.size, 16);
        assert_eq!(ms.loc_x.pos, 8);
        assert_eq!(ms.loc_y.pos, 24);
        assert_eq!(ms.loc_z.pos, 40);

        let mut gtype = [0u8; 4];
        assert_eq!(hidms_ioctl(&ms, WSMOUSEIO_GTYPE, &mut gtype, 0), Ok(true));
        assert_eq!(u32::from_ne_bytes(gtype), WSMOUSE_TYPE_TPANEL);
    }

    #[test]
    fn a_relative_mouse_has_no_type_of_its_own() {
        let ms = setup(QEMU_MOUSE, 0);
        let mut gtype = [0u8; 4];
        assert_eq!(hidms_ioctl(&ms, WSMOUSEIO_GTYPE, &mut gtype, 0), Ok(false));
        assert_eq!(hidms_ioctl(&ms, 0x1234, &mut gtype, 0), Ok(false));
    }

    #[test]
    fn a_constant_x_is_no_location() {
        // X as a constant input: `hid_locate` passes constants by, so X is missed (its size
        // 0) and its flags 0 read as absolute, as the C's
        let mut desc = QEMU_MOUSE.to_vec();
        // the X/Y/wheel Input item's flags 0x06 (data, var, rel) become 0x07 (constant)
        let at = desc.len() - 3;
        assert_eq!(desc[at], 0x06);
        desc[at] = 0x07;
        let ms = setup(&desc, 0);
        assert_eq!((ms.loc_x.size, ms.loc_y.size, ms.loc_z.size), (0, 0, 0));
        assert_eq!(ms.flags, HIDMS_ABSX | HIDMS_ABSY);
    }

    #[test]
    fn decode_tracks_the_buttons_and_motion() {
        let ms = setup(QEMU_MOUSE, 0);
        let r = hidms_decode(&ms, &[0x01, 5, 3, 0]).expect("report");
        assert_eq!((r.buttons, r.dx, r.dy, r.dz, r.dw), (1 << 0, 5, -3, 0, 0));
        assert_eq!(ms.buttons(), 1);
        assert_eq!(
            hidms_decode(&ms, &[0x01, 0, 0, 0]),
            None,
            "nothing changed: nothing to report"
        );
        let r = hidms_decode(&ms, &[0x02, 0, 0, 1]).expect("report");
        assert_eq!(r.buttons, 1 << 2, "button 2 is wsmouse's right button");
        assert_eq!(r.dz, -1, "the wheel is reversed");
        assert!(!r.released);
        let r = hidms_decode(&ms, &[0x04, 0, 0, 0]).expect("report");
        assert_eq!(r.buttons, 1 << 1, "button 3 is wsmouse's middle button");
        let r = hidms_decode(&ms, &[0x00, 0, 0, 0]).expect("report");
        assert_eq!(r.buttons, 0);
        assert!(r.released, "the last button went up");
        assert_eq!(ms.buttons(), 0);
    }

    #[test]
    fn enable_is_exclusive_and_clears_the_buttons() {
        let ms = setup(QEMU_MOUSE, 0);
        let _ = hidms_decode(&ms, &[0x07, 0, 0, 0]);
        assert_eq!(ms.buttons(), 7);
        assert_eq!(hidms_enable(&ms), Ok(()));
        assert!(ms.enabled());
        assert_eq!(ms.buttons(), 0);
        assert_eq!(hidms_enable(&ms), Err(Errno::EBUSY));
        hidms_disable(&ms);
        assert!(!ms.enabled());
        assert_eq!(hidms_enable(&ms), Ok(()));
    }

    #[test]
    fn spurious_button_up_reports_are_dropped() {
        let ms = setup(QEMU_MOUSE, HIDMS_SPUR_BUT_UP);
        assert_eq!(hidms_decode(&ms, &[0x14, 0, 0, 0]), None);
        assert_eq!(hidms_decode(&ms, &[0x15, 9, 0, 0]), None);
        assert_eq!(ms.buttons(), 0, "0x14 is dropped, its button bit not seen");
        let r = hidms_decode(&ms, &[0x05, 0, 0, 0]).expect("report");
        assert_eq!(
            r.buttons, 0b11,
            "buttons 1 and 3 are wsmouse's left and middle"
        );
    }

    #[test]
    fn leading_byte_reports_are_shortened() {
        // row 411: the report after its leading byte is one byte shorter; its last field
        // (the wheel, at byte 3 of the rest) is past it and reads 0, where the C reads the
        // byte after the report
        let mut ms = setup(QEMU_MOUSE, 0);
        ms.flags |= HIDMS_LEADINGBYTE;
        let buf = [0x01, 0x01, 2, 3, 0x7f];
        assert_eq!(
            hidms_decode(&ms, &[0x02, 0x01, 0, 0, 0]),
            None,
            "a leading 0x02 drops the report"
        );
        let r = hidms_decode(&ms, &buf[..4]).expect("report");
        assert_eq!((r.buttons, r.dx, r.dy, r.dz), (1, 2, -3, 0));
        assert_eq!(hidms_decode(&ms, &[]), None, "an empty report is dropped");
        assert_eq!(ms.buttons(), 1);
        // the whole report, leading byte and all, still reads its wheel
        let r = hidms_decode(&ms, &buf).expect("report");
        assert_eq!(r.dz, -0x7f);
    }

    #[test]
    fn a_tilt_wheel_takes_the_leading_byte_and_w() {
        // the Intellimouse 2.0's descriptor names its wheel 0x48 (TWHEEL): W follows Z by a
        // byte, both reversed, and the report has a leading byte
        let mut desc = QEMU_MOUSE.to_vec();
        let at = desc.len() - 14;
        assert_eq!(desc[at..at + 2], [0x09, 0x38]);
        desc[at + 1] = 0x48;
        let ms = setup(&desc, 0);
        assert_eq!(
            ms.flags,
            HIDMS_Z | HIDMS_REVZ | HIDMS_W | HIDMS_LEADINGBYTE | HIDMS_REVW
        );
        assert_eq!(ms.loc_w.pos, ms.loc_z.pos + 8);
    }

    #[test]
    fn the_touch_panel_scale_wraps() {
        // row 412: (d - min) * res / (max - min) in the C's int arithmetic, without its
        // overflow: an empty range is not scaled; max = min - 1 divides by -1, INT_MIN too
        let mut ms = setup(QEMU_TABLET, 0);
        let set = |ms: &mut Hidms, minx, maxx, resx| {
            let c = ms.calib_mut();
            c.rawmode = 0;
            c.tsscale.minx = minx;
            c.tsscale.maxx = maxx;
            c.tsscale.resx = resx;
            c.tsscale.miny = 0;
            c.tsscale.maxy = 0x7fff;
            c.tsscale.resy = 0x8000;
        };
        // the middle of the range lands in the middle of the screen
        set(&mut ms, 0, 0x7fff, 1024);
        let r = hidms_decode(&ms, &[0, 0xff, 0x3f, 0xff, 0x3f, 0]).expect("report");
        assert_eq!((r.dx, r.dy), (511, 0x3fff));
        // the cases, as (d, min, max, res) -> scaled
        let cases: [(i32, i32, i32, i32, i32); 5] = [
            (0x3fff, 0, 0x7fff, 1024, 511),
            (5, 0, -1, 1, -5),
            (i32::MIN, 0, -1, 1, i32::MIN),
            (i32::MAX, -1, 0, 2, i32::MAX.wrapping_add(1).wrapping_mul(2)),
            (7, 3, 3, 9, 7),
        ];
        for (d, min, max, res, want) in cases {
            let got = if max.wrapping_sub(min) != 0 {
                scale(d, min, max, res)
            } else {
                d
            };
            assert_eq!(got, want, "scale({d}, {min}, {max}, {res})");
        }
        // an empty X range: the report is not scaled at all
        set(&mut ms, 3, 3, 9);
        let r = hidms_decode(&ms, &[0, 0x07, 0, 0x09, 0, 0]).expect("report");
        assert_eq!((r.dx, r.dy), (7, 9));
    }

    #[test]
    fn microsoft_bad_class_layout() {
        let ms = setup(QEMU_MOUSE, HIDMS_MS_BAD_CLASS);
        assert_eq!(ms.flags, HIDMS_Z | HIDMS_SPUR_BUT_UP);
        assert_eq!(ms.num_buttons, 3);
        assert_eq!(ms.loc_x.pos, 16);
        assert_eq!(ms.loc_y.pos, 24);
        assert_eq!(ms.loc_z.pos, 32);
        assert_eq!(ms.loc_btn[0].pos, 8);
        assert_eq!(ms.loc_btn[1].pos, 9);
        assert_eq!(ms.loc_btn[2].pos, 10);
    }

    #[test]
    fn wacom_setup_collects_the_stylus_switches_and_axes() {
        let ms = setup(WACOM_STYLUS, HIDMS_WACOM_SETUP);
        assert_eq!(ms.flags, HIDMS_TIP | HIDMS_BARREL | HIDMS_ABSX | HIDMS_ABSY);
        assert_eq!(ms.num_stylus_buttons, 2);
        assert_eq!(ms.num_buttons, 2);
        assert_eq!(ms.loc_btn[0].pos, 0);
        assert_eq!(ms.loc_btn[1].pos, 1);
        assert_eq!(ms.loc_x.pos, 8);
        assert_eq!(ms.loc_y.pos, 24);
        let t = ms.calib().tsscale;
        assert_eq!((t.maxx, t.maxy), (0x7fff, 0x7fff));
    }

    #[test]
    fn calibration_ioctls() {
        let ms = setup(QEMU_TABLET, 0);
        let mut c = WsmouseCalibcoords {
            minx: 0,
            miny: 0,
            maxx: 0x7fff,
            maxy: 0x7fff,
            swapxy: 0,
            resx: 1024,
            resy: 768,
            samplelen: 0,
            ..Default::default()
        };
        let mut buf = calib_bytes(&c);
        assert_eq!(
            hidms_ioctl(&ms, WSMOUSEIO_SCALIBCOORDS, &mut buf, 0),
            Ok(true)
        );
        assert_eq!(ms.calib().rawmode, 0);
        assert_eq!(ms.calib().tsscale.resx, 1024);

        let mut out = calib_bytes(&WsmouseCalibcoords::default());
        assert_eq!(
            hidms_ioctl(&ms, WSMOUSEIO_GCALIBCOORDS, &mut out, 0),
            Ok(true)
        );
        let got: WsmouseCalibcoords = pod_from_bytes(&out).expect("calibcoords");
        assert_eq!((got.maxx, got.resy, got.samplelen), (0x7fff, 768, 0));

        // the C's bounds: an empty range, a negative resolution, a coordinate out of range,
        // swapxy and samplelen of 2
        let bad: [fn(&mut WsmouseCalibcoords); 5] = [
            |c| c.maxx = c.minx,
            |c| c.resx = -1,
            |c| c.miny = -32769,
            |c| c.swapxy = 2,
            |c| c.samplelen = 2,
        ];
        for f in bad {
            let mut b = c;
            f(&mut b);
            let mut buf = calib_bytes(&b);
            assert_eq!(
                hidms_ioctl(&ms, WSMOUSEIO_SCALIBCOORDS, &mut buf, 0),
                Err(Errno::EINVAL)
            );
        }
        // a short argument
        assert_eq!(
            hidms_ioctl(&ms, WSMOUSEIO_SCALIBCOORDS, &mut [0u8; 8], 0),
            Err(Errno::EINVAL)
        );
        // swapped axes in calibrated mode
        c.swapxy = 1;
        let mut buf = calib_bytes(&c);
        assert_eq!(
            hidms_ioctl(&ms, WSMOUSEIO_SCALIBCOORDS, &mut buf, 0),
            Ok(true)
        );
        let r = hidms_decode(&ms, &[0, 0xff, 0x7f, 0, 0, 0]).expect("report");
        assert_eq!((r.dx, r.dy), (0, 768), "X's full range is Y's resolution");
    }
}
/* </TESTS> */

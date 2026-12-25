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
 * Copyright (c) 2010 Miodrag Vallat.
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
/*-
 * Copyright (c) 1999 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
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
//! ukbd(4): the USB keyboard driver, a child of `uhidev(4)`: the glue between a keyboard's
//! interrupt pipe (`uhidev.rs`) and the bus-independent HID keyboard code (`hid/hidkbd.rs`)
//! that decodes the reports and feeds `wskbd(4)`.
//!
//! Upstream: sys/dev/usb/ukbd.c @ 3ce1f3f79392, sys/dev/usb/ukbdvar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/ukbd.rs@e8249449d905
//!
//! `ukbd_match` takes a report ID whose collection is a keyboard (but not Yubikeys, and not
//! when a driver claims several report IDs). `ukbd_attach` lets `hidkbd` parse the
//! descriptor, picks the Apple key munging, the layout (from the keyboard's HID country code)
//! and the console role, blinks the LEDs and offers a `wskbd` child. The interrupt pipe is
//! opened by `ukbd_enable` (the `wskbd` child's `enable`, or the attach of the console
//! keyboard) through `uhidev_open`.
//!
//! ## Deviations
//! - The keyboard layouts (`ukbdmap.c`) are `ukbdmap.rs`'s, handed to `wskbd` by `hidkbd`.
//!   With a serial console nothing calls `ukbd_cnattach` (`hidkbd_is_console` stays 0), so
//!   no USB keyboard is the console keyboard, as in OpenBSD; `wskbd* at ukbd? mux 1` joins it
//!   to the mux of `wsdisplay0`.
//! - `UKBD_DEBUG` is not in GENERIC: the `DPRINTF`s are absent. `UKBD_LAYOUT` is not set:
//!   the default layout is `KB_US | KB_DEFAULT`.
//! - `__loongson__`'s `ukbd_gdium_munge` and its Fn translation table are not carried (the
//!   port has no loongson).
//! - `option DDB` is in both GENERICs: the `sc_ddb` timeout and `ukbd_debugger` are always
//!   there. `ukbd_db_enter`'s `db_enter()` is `kernel::ddb::trap::console_break()`, the
//!   debugger entered when `ddb.console` allows it (`wskbd` tested the same a tick earlier).
//! - Row 409 of `docs/OPENBSD_BUGS.md` (B5): the C dereferences the HID descriptor
//!   `usbd_get_hid_descriptor` returns, NULL when the interface has none; here a missing one
//!   leaves the layout at the default.
//! - Row 410 (B12): the console routines read the console keyboard from a slot that is
//!   empty until a console keyboard attaches and after it detaches; the C's cookie is then
//!   NULL (or a freed softc) and is dereferenced. With the slot empty `pollc` and `bell` do
//!   nothing and `getc` returns no key (an event of type 0), which `wskbd_cngetc`'s loop
//!   translates to nothing and asks again, as it waits for a key.
//! - Row 408 (B10): `ukbd_detach` stops the `sc_ddb` timeout (`timeout_del_barrier`); the
//!   C never deletes it, and a debugger key pressed less than a tick before the detach ran
//!   on a freed softc (harmless there, `ukbd_db_enter` reads nothing, but not kept).
//! - Row 4 (kept from LZ, 2026-12-10): `ukbd_enable` sets the keyboard's `sc_enabled` back
//!   to 0 when `uhidev_open` fails. `ukbd.c`'s `ukbd_enable` lets `hidkbd_enable` record the
//!   keyboard enabled before it opens the interrupt pipe and returns the open's error
//!   without undoing it, so after one failed enable (`EIO` from a pipe that could not be set
//!   up, `ENOMEM`) every later direct `open(2)` of its `/dev/wskbdN` got `EBUSY`, until a
//!   close of the `wsmux` it sits on cleared the flag through `ukbd_enable(0)` or the device
//!   detached. Now the failed enable returns the open's error unchanged and leaves the
//!   keyboard disabled. The same slip is in `ims_enable` (`sys/dev/i2c/ims.c`), `umt_enable`
//!   (`umt.c`) and `utpms_enable` (`utpms.c`), which LZ never ported.
//! - `ukbd_ioctl`'s 0, `-1` and errno are `Ok(true)`, `Ok(false)` and `Err`;
//!   `ukbd_cnattach` returns nothing (the C's 0, which no caller reads).
//!
//! ## Redesign
//! - N7.10b: the driver is the kernel's. LZ's `struct ukbd_softc` was `#[repr(C)]` with the
//!   `uhidev` header first (the C's cast of a `struct uhidev *` back to the softc in
//!   `ukbd_intr`) and the `wskbd` cookie the device's address (`ukbd_cookie`, a `&'static`
//!   made from it). Here [`UkbdCore`] is a counted object: the `uhidev` header
//!   ([`Uhidev`]), the keyboard ([`Hidkbd`]), the `ddb` timeout and `ukbd_cnpollc`'s level.
//!   The softc holds it once the attach made it; the handler `uhidev` calls
//!   ([`UhidevChild`], the C's `sc_intr`), the `wskbd` access operations ([`WsKbd`], made
//!   by `wskbd`'s attach from the `ukbd` node) and the console slot each hold a handle.
//! - The console routines (`ukbd_consops`) are [`UKBD_CONS`], a `static` of
//!   [`WsKbdCons`] over the console slot `CONS_KBD`, filled by the console keyboard's
//!   attach before `wskbd_cnattach` and emptied by its detach (rows 410). `ukbd_cnpollc`
//!   keeps the C's level across its two calls as the C does, `splraise_raw` and `splx` over
//!   the core's `spl` word.
//! - `ukbd_cnattach` finds an attached keyboard through the unit table instead of
//!   `ukbd_cd.cd_devs`.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::cpu::intr::{IPL_HIGH, splraise, splraise_raw, splx};
use hal::mem::malloc::{M_WAITOK, MArc, MBox};
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use hal::user::pod_to_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usbhid::UHID_OUTPUT_REPORT;
use sysdefs::dev::wscons::io::{
    WSKBD_LED_CAPS, WSKBD_LED_COMPOSE, WSKBD_LED_NUM, WSKBD_LED_SCROLL, WSKBD_TYPE_USB,
    WSKBDIO_GTYPE, WSKBDIO_SETLEDS,
};
use sysdefs::dev::wscons::ksym::{
    KB_BE, KB_CF, KB_DE, KB_DEFAULT, KB_DK, KB_ES, KB_FR, KB_HU, KB_IT, KB_JP, KB_LA, KB_NO, KB_PL,
    KB_PT, KB_RU, KB_SF, KB_SG, KB_SV, KB_TR, KB_UK, KB_US, KbdT,
};

use crate::base::prf::printf;
use crate::base::reboot::COLD;
use crate::ddb::trap::console_break;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, M_DEVBUF, Match, UnitTable};
use crate::dev::hid::hid::{
    HCC_MAX, HIO_VARIABLE, HUG_FN_KEY, HUG_KEYBOARD, HUP_APPLE, HUP_GENERIC_DESKTOP, HidLocation,
    hid_input, hid_is_collection, hid_locate, hid_usage2,
};
use crate::dev::hid::hidkbd::{
    HIDKBD_IS_CONSOLE, HIDKBD_SPUR_BUT_UP, Hidkbd, hidkbd_abandon, hidkbd_apple_iso_mba_munge,
    hidkbd_apple_iso_munge, hidkbd_apple_mba_munge, hidkbd_apple_munge, hidkbd_attach,
    hidkbd_attach_wskbd, hidkbd_bell, hidkbd_cngetc, hidkbd_detach, hidkbd_enable, hidkbd_input,
    hidkbd_ioctl, hidkbd_set_leds,
};
use crate::dev::usb::uhidev::{
    Uhidbus, Uhidev, UhidevAttachArg, UhidevChild, uhidev_close, uhidev_ioctl, uhidev_open,
    uhidev_report_desc, uhidev_set_report_async,
};
use crate::dev::usb::ukbdmap::UKBD_KEYDESCTAB;
use crate::dev::usb::usb::usb_needs_reattach;
use crate::dev::usb::usb_quirks::UQ_SPUR_BUT_UP;
use crate::dev::usb::usb_subr::usbd_delay_ms;
use crate::dev::usb::usbdevs::{
    USB_PRODUCT_APPLE_BLUETOOTH_HCI, USB_PRODUCT_APPLE_FOUNTAIN_ISO, USB_PRODUCT_APPLE_GEYSER_ISO,
    USB_PRODUCT_APPLE_GEYSER3_ISO, USB_PRODUCT_APPLE_WELLSPRING_ANSI,
    USB_PRODUCT_APPLE_WELLSPRING_ISO, USB_PRODUCT_APPLE_WELLSPRING_JIS,
    USB_PRODUCT_APPLE_WELLSPRING4_ANSI, USB_PRODUCT_APPLE_WELLSPRING4_ISO,
    USB_PRODUCT_APPLE_WELLSPRING4_JIS, USB_PRODUCT_APPLE_WELLSPRING4A_ANSI,
    USB_PRODUCT_APPLE_WELLSPRING4A_ISO, USB_PRODUCT_APPLE_WELLSPRING4A_JIS,
    USB_PRODUCT_APPLE_WELLSPRING6_ISO, USB_PRODUCT_APPLE_WELLSPRING8_ISO,
    USB_PRODUCT_MICRODIA_TEMPER, USB_PRODUCT_MICRODIA_TEMPERHUM, USB_PRODUCT_PCSENSORS_TEMPER,
    USB_PRODUCT_RDING_TEMPER, USB_PRODUCT_TOPRE_HHKB, USB_PRODUCT_WCH2_TEMPER, USB_VENDOR_APPLE,
    USB_VENDOR_MICRODIA, USB_VENDOR_PCSENSORS, USB_VENDOR_RDING, USB_VENDOR_TOPRE, USB_VENDOR_WCH2,
    USB_VENDOR_YUBICO,
};
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, UMATCH_IFACECLASS, UMATCH_NONE, UsbDevno, usb_lookup, usbd_dopoll,
    usbd_get_quirks, usbd_is_dying, usbd_set_polling,
};
use crate::dev::usb::usbdi_util::{usbd_get_hid_descriptor, usbd_set_idle};
use crate::dev::wscons::wskbd::{WsKbd, WsKbdCons, wskbd_cnattach};
use crate::dev::wscons::wskbdutil::Mapdata;
use crate::proc::ProcGlue;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `(kbd_t)-1`: no layout of this country code.
const KB_NONE: KbdT = KbdT::MAX;

/// `ukbd_countrylayout[1 + HCC_MAX]`: the layout of each HID country code.
pub static UKBD_COUNTRYLAYOUT: [KbdT; 1 + HCC_MAX as usize] = [
    KB_NONE, KB_NONE, // arabic
    KB_BE,   // belgian
    KB_NONE, // canadian bilingual
    KB_CF,   // canadian french
    KB_NONE, // czech
    KB_DK,   // danish
    KB_NONE, // finnish
    KB_FR,   // french
    KB_DE,   // german
    KB_NONE, // greek
    KB_NONE, // hebrew
    KB_HU,   // hungary
    KB_NONE, // international (iso)
    KB_IT,   // italian
    KB_JP,   // japanese (katakana)
    KB_NONE, // korean
    KB_LA,   // latin american
    KB_NONE, // netherlands/dutch
    KB_NO,   // norwegian
    KB_NONE, // persian (farsi)
    KB_PL,   // polish
    KB_PT,   // portuguese
    KB_RU,   // russian
    KB_NONE, // slovakia
    KB_ES,   // spanish
    KB_SV,   // swedish
    KB_SF,   // swiss french
    KB_SG,   // swiss german
    KB_NONE, // switzerland
    KB_NONE, // taiwan
    KB_TR,   // turkish Q
    KB_UK,   // uk
    KB_US,   // us
    KB_NONE, // yugoslavia
    KB_NONE, // turkish F
];

/// `struct ukbd_softc` less `sc_hdev.sc_dev`: what the attach makes, counted.
pub struct UkbdCore {
    /// `sc_hdev`: the `uhidev` header; `sc_ledsize` is its `osize`.
    pub hdev: MArc<Uhidev>,
    /// `sc_kbd`: the bus-independent keyboard.
    pub kbd: MArc<Hidkbd>,
    /// `sc_spl`: the level `ukbd_cnpollc` raised from.
    spl: AtomicI32,
    /// `sc_ddb`: for entering DDB, boxed so it stays where its wheel links it.
    ddb: MBox<Timeout>,
}

impl UkbdCore {
    /// `sc_ledsize`: the output report size.
    fn ledsize(&self) -> i32 {
        self.hdev.osize
    }
}

/// `struct ukbd_softc`: the core, once the attach made it (none when it failed).
pub struct UkbdSoftc {
    core: OnceStatic<MArc<UkbdCore>>,
}

impl UkbdSoftc {
    /// The core, once attached.
    pub fn core(&self) -> Option<&MArc<UkbdCore>> {
        self.core.get()
    }
}

/// `ukbd_cd`, `ukbd_ca`.
pub struct UkbdDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// The handler ukbd registers with uhidev(4) (`sc_intr = ukbd_intr`).
struct UkbdIntr<G: ProcGlue>(MArc<UkbdCore>, PhantomData<fn() -> G>);

/// `ukbd_accessops`: the `wskbd` child's access operations on the keyboard's core.
struct UkbdOps(Option<MArc<UkbdCore>>);

/// `ukbd_consops`: the console keyboard's routines, on [`CONS_KBD`].
pub struct UkbdCons;

/// `ukbd_cd.cd_devs`.
pub static UKBD_UNITS: UnitTable = UnitTable::new();

/// `ukbd_never_console`: devices that must not claim the console.
static UKBD_NEVER_CONSOLE: [UsbDevno; 6] = [
    // Apple HID-proxy is always detected before any real USB keyboard
    UsbDevno {
        ud_vendor: USB_VENDOR_APPLE,
        ud_product: USB_PRODUCT_APPLE_BLUETOOTH_HCI,
    },
    // ugold(4) devices, which also present themselves as ukbd
    UsbDevno {
        ud_vendor: USB_VENDOR_MICRODIA,
        ud_product: USB_PRODUCT_MICRODIA_TEMPER,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MICRODIA,
        ud_product: USB_PRODUCT_MICRODIA_TEMPERHUM,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PCSENSORS,
        ud_product: USB_PRODUCT_PCSENSORS_TEMPER,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_RDING,
        ud_product: USB_PRODUCT_RDING_TEMPER,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_WCH2,
        ud_product: USB_PRODUCT_WCH2_TEMPER,
    },
];

/// The console keyboard: the C's console cookie, empty until a console keyboard attaches
/// and after it detaches (row 410). Written at `IPL_HIGH`: the console routines read it from
/// any level.
static CONS_KBD: ReadMostly<Option<MArc<UkbdCore>>> = ReadMostly::new(None);

/// `ukbd_consops`.
pub static UKBD_CONS: UkbdCons = UkbdCons;

impl<G: ProcGlue> Driver for UkbdDriver<G> {
    const NAME: &'static [u8] = b"ukbd";
    const CLASS: Devclass = DV_DULL;
    type Bus = Uhidbus;
    type Softc = UkbdSoftc;
    fn units() -> &'static UnitTable {
        &UKBD_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UkbdSoftc {
        UkbdSoftc {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uha: &UhidevAttachArg) -> i32 {
        ukbd_match(uha)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UkbdSoftc, uha: &UhidevAttachArg) {
        ukbd_attach::<G>(dev, sc, uha);
    }
    fn detach(dev: &DevRef, sc: &UkbdSoftc, flags: i32) -> Result<(), Errno> {
        ukbd_detach(dev, sc, flags)
    }
}

/// The core of the `ukbd` node `dev` (`wskbd`'s parent).
fn core_of(dev: &DevRef) -> Option<MArc<UkbdCore>> {
    dev.softc()
        .downcast_ref::<UkbdSoftc>()
        .and_then(UkbdSoftc::core)
        .cloned()
}

/// `ukbd_match`: a report ID that is a keyboard collection.
pub fn ukbd_match(uha: &UhidevAttachArg) -> i32 {
    // Most Yubikey have OTP enabled by default, and the feature is difficult to disable.
    // Policy decision: Don't attach as a keyboard.
    if uha.uaa.vendor == i32::from(USB_VENDOR_YUBICO) {
        return UMATCH_NONE;
    }

    if uha.claim_multiple_reportid() {
        return UMATCH_NONE;
    }

    let desc = uhidev_report_desc(&uha.parent);
    if !hid_is_collection(
        &desc,
        uha.reportid,
        hid_usage2(HUP_GENERIC_DESKTOP, HUG_KEYBOARD) as i32,
    ) {
        return UMATCH_NONE;
    }

    UMATCH_IFACECLASS
}

/// The Apple munge of the product `product` (`ukbd_attach`'s switch).
fn apple_munge(product: i32) -> fn(&Hidkbd, &mut [u8]) {
    let is = |ids: &[u16]| ids.iter().any(|&p| i32::from(p) == product);
    if is(&[
        USB_PRODUCT_APPLE_FOUNTAIN_ISO,
        USB_PRODUCT_APPLE_GEYSER_ISO,
        USB_PRODUCT_APPLE_GEYSER3_ISO,
        USB_PRODUCT_APPLE_WELLSPRING6_ISO,
        USB_PRODUCT_APPLE_WELLSPRING8_ISO,
    ]) {
        hidkbd_apple_iso_munge
    } else if is(&[
        USB_PRODUCT_APPLE_WELLSPRING_ISO,
        USB_PRODUCT_APPLE_WELLSPRING4_ISO,
        USB_PRODUCT_APPLE_WELLSPRING4A_ISO,
    ]) {
        hidkbd_apple_iso_mba_munge
    } else if is(&[
        USB_PRODUCT_APPLE_WELLSPRING_ANSI,
        USB_PRODUCT_APPLE_WELLSPRING_JIS,
        USB_PRODUCT_APPLE_WELLSPRING4_ANSI,
        USB_PRODUCT_APPLE_WELLSPRING4_JIS,
        USB_PRODUCT_APPLE_WELLSPRING4A_ANSI,
        USB_PRODUCT_APPLE_WELLSPRING4A_JIS,
    ]) {
        hidkbd_apple_mba_munge
    } else {
        hidkbd_apple_munge
    }
}

/// `ukbd_attach`.
pub fn ukbd_attach<G: ProcGlue>(dev: &DevRef, sc: &UkbdSoftc, uha: &UhidevAttachArg) {
    let uaa = &uha.uaa;
    let mut qflags: u32 = 0;
    let mut console = true;
    let mut layout: KbdT = KB_NONE;

    let _ = usbd_set_idle(&uha.parent.udev, uha.parent.ifaceno, 0, 0);

    let Some(hdev) = MArc::new(M_DEVBUF, M_WAITOK, Uhidev::new(&uha.parent, uha.reportid)) else {
        printf(format_args!(": no memory\n"));
        return;
    };

    // Do not allow unwanted devices to claim the console.
    if usb_lookup(&UKBD_NEVER_CONSOLE, uaa.vendor as u16, uaa.product as u16).is_some() {
        console = false;
    }

    let quirks = usbd_get_quirks(&uaa.device).uq_flags;
    if quirks & UQ_SPUR_BUT_UP != 0 {
        qflags |= HIDKBD_SPUR_BUT_UP;
    }

    let kbd = {
        let desc = uhidev_report_desc(&uha.parent);
        let Ok(kbd) =
            hidkbd_attach::<G>(dev.xname(), console, qflags, i32::from(uha.reportid), &desc)
        else {
            return;
        };

        if uaa.vendor == i32::from(USB_VENDOR_APPLE) {
            let mut loc = HidLocation::default();
            let mut flags: u32 = 0;
            let found = hid_locate(
                &desc,
                hid_usage2(HUP_APPLE, HUG_FN_KEY),
                uha.reportid,
                hid_input,
                Some(&mut loc),
                Some(&mut flags),
            );
            kbd.set_fn(loc);
            if found && flags & HIO_VARIABLE != 0 {
                kbd.set_munge(apple_munge(uaa.product));
            }
        }
        kbd
    };

    if uaa.vendor == i32::from(USB_VENDOR_TOPRE) && uaa.product == i32::from(USB_PRODUCT_TOPRE_HHKB)
    {
        // ignore country code on purpose
    } else if let Some(hid) = uaa
        .iface
        .as_ref()
        .and_then(|iface| usbd_get_hid_descriptor(&uaa.device, iface))
    {
        if u32::from(hid.bCountryCode) <= HCC_MAX {
            layout = UKBD_COUNTRYLAYOUT[usize::from(hid.bCountryCode)];
        }
        #[cfg(feature = "diagnostic")]
        if hid.bCountryCode != 0 {
            printf(format_args!(", country code {}", hid.bCountryCode));
        }
    }
    if layout == KB_NONE {
        layout = KB_US | KB_DEFAULT;
    }

    printf(format_args!("\n"));

    let Some(ddb) = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset()) else {
        hidkbd_abandon(&kbd);
        return;
    };
    ddb.set(Some(ukbd_db_enter), ptr::null_mut(), KCLOCK_NONE, 0);
    let Some(core) = MArc::new(
        M_DEVBUF,
        M_WAITOK,
        UkbdCore {
            hdev: hdev.clone(),
            kbd: kbd.clone(),
            spl: AtomicI32::new(0),
            ddb,
        },
    ) else {
        hidkbd_abandon(&kbd);
        return;
    };
    uha.register(hdev, Box::new(UkbdIntr::<G>(core.clone(), PhantomData)));
    let _ = sc.core.set(core.clone());

    if kbd.console_keyboard() {
        set_cons_kbd(Some(core.clone()));
        wskbd_cnattach::<G>(
            &UKBD_CONS,
            Mapdata {
                keydesc: &UKBD_KEYDESCTAB,
                layout,
            },
        );
        let _ = ukbd_enable(&core, true);
    }

    // Flash the leds; no real purpose, just shows we're alive.
    ukbd_set_leds(
        &core,
        WSKBD_LED_SCROLL | WSKBD_LED_NUM | WSKBD_LED_CAPS | WSKBD_LED_COMPOSE,
    );
    usbd_delay_ms(core.hdev.udev(), 400);
    ukbd_set_leds(&core, 0);

    hidkbd_attach_wskbd(dev, &kbd, layout, ukbd_wskbd_ops);
}

/// The console slot replaced at `IPL_HIGH`, the old handle dropped after the level is back.
fn set_cons_kbd(core: Option<MArc<UkbdCore>>) {
    let s = splraise(IPL_HIGH);
    let old = CONS_KBD.replace(core);
    drop(s);
    drop(old);
}

/// `ukbd_detach`: the keyboard's `wskbd` child detached, its `ddb` timeout stopped (row
/// 408), the console slot emptied if it was this keyboard (row 410), the pipe closed.
pub fn ukbd_detach(dev: &DevRef, sc: &UkbdSoftc, flags: i32) -> Result<(), Errno> {
    let Some(core) = sc.core() else {
        return Ok(());
    };

    let rv = hidkbd_detach(dev.xname(), &core.kbd, flags);

    let _ = core.ddb.del_barrier();
    let ours = CONS_KBD
        .read()
        .as_ref()
        .is_some_and(|c| MArc::ptr_eq(c, core));
    if ours {
        set_cons_kbd(None);
    }

    // The console keyboard does not get a disable call, so check pipe.
    if core.hdev.is_open() {
        uhidev_close(&core.hdev);
    }

    rv
}

impl<G: ProcGlue> UhidevChild for UkbdIntr<G> {
    /// `ukbd_intr`: a report from the keyboard's interrupt pipe (without its report ID).
    fn intr(&self, ibuf: &mut [u8]) {
        let kbd = &self.0.kbd;

        if kbd.enabled() {
            hidkbd_input::<G>(kbd, ibuf);
        }
    }
}

/// `ukbd_enable`: open the interrupt pipe (or close it).
pub fn ukbd_enable(sc: &UkbdCore, on: bool) -> Result<(), Errno> {
    let kbd = &sc.kbd;

    if on && usbd_is_dying(sc.hdev.udev()) {
        return Err(Errno::EIO);
    }

    hidkbd_enable(kbd, on)?;

    if on {
        uhidev_open(&sc.hdev).inspect_err(|_| {
            // The pipe did not open: the keyboard is not enabled (row 4).
            kbd.set_disabled();
        })
    } else {
        uhidev_close(&sc.hdev);
        Ok(())
    }
}

/// `ukbd_set_leds`: light the LEDs `leds`.
pub fn ukbd_set_leds(sc: &MArc<UkbdCore>, leds: i32) {
    let kbd = &sc.kbd;
    let mut res: u8 = 0;

    if usbd_is_dying(sc.hdev.udev()) {
        return;
    }

    if sc.ledsize() != 0 && hidkbd_set_leds(kbd, leds, &mut res) {
        let _ = uhidev_set_report_async(
            &sc.hdev.parent,
            i32::from(UHID_OUTPUT_REPORT),
            i32::from(sc.hdev.report_id),
            &[res],
        );
    }
}

/// The `i32` at the start of an ioctl's argument.
fn arg_i32(data: &[u8]) -> Result<i32, Errno> {
    data.get(..4)
        .and_then(|b| b.try_into().ok())
        .map(i32::from_ne_bytes)
        .ok_or(Errno::EINVAL)
}

/// `ukbd_ioctl`: the keyboard type and LEDs, then `uhidev`'s and `hidkbd`'s ioctls.
/// `Ok(false)` where the C returns `-1`.
pub fn ukbd_ioctl(
    sc: &MArc<UkbdCore>,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
) -> Result<bool, Errno> {
    match cmd {
        WSKBDIO_GTYPE => {
            if !pod_to_bytes(&(WSKBD_TYPE_USB as i32), data) {
                return Err(Errno::EINVAL);
            }
            Ok(true)
        }
        WSKBDIO_SETLEDS => {
            ukbd_set_leds(sc, arg_i32(data)?);
            Ok(true)
        }
        _ => {
            if uhidev_ioctl(&sc.hdev, cmd, data, flag)? {
                Ok(true)
            } else {
                hidkbd_ioctl(&sc.kbd, cmd, data, flag)
            }
        }
    }
}

/// The `wskbd` child's access operations, made by its attach from its parent, the `ukbd`
/// node (`hidkbd_attach_wskbd`'s `accessops` and `accesscookie`).
fn ukbd_wskbd_ops(parent: &DevRef) -> Box<dyn WsKbd> {
    Box::new(UkbdOps(core_of(parent)))
}

impl WsKbd for UkbdOps {
    fn enable(&self, on: bool) -> Result<(), Errno> {
        self.0
            .as_ref()
            .map_or(Err(Errno::EIO), |c| ukbd_enable(c, on))
    }

    fn set_leds(&self, leds: i32) {
        if let Some(c) = self.0.as_ref() {
            ukbd_set_leds(c, leds);
        }
    }

    fn ioctl(&self, cmd: u64, data: &mut [u8], flag: i32) -> Result<bool, Errno> {
        self.0
            .as_ref()
            .map_or(Ok(false), |c| ukbd_ioctl(c, cmd, data, flag))
    }
}

/// `ukbd_cngetc`: the console keyboard's next event, polling the bus until one is decoded;
/// no key (type 0) without a console keyboard (row 410).
pub fn ukbd_cngetc() -> (u32, i32) {
    let Some(sc) = CONS_KBD.read().clone() else {
        return (0, 0);
    };
    let kbd = &sc.kbd;

    kbd.set_polling(true);
    while kbd.npollchar() <= 0 {
        usbd_dopoll(sc.hdev.udev());
    }
    kbd.set_polling(false);
    hidkbd_cngetc(kbd)
}

/// `ukbd_cnpollc`: switch the console keyboard's polling on or off (nothing without a
/// console keyboard, row 410).
pub fn ukbd_cnpollc(on: bool) {
    let Some(sc) = CONS_KBD.read().clone() else {
        return;
    };

    if on {
        sc.spl.store(splraise_raw(IPL_SOFTUSB), Ordering::Relaxed);
    } else {
        splx(sc.spl.load(Ordering::Relaxed));
    }
    usbd_set_polling(sc.hdev.udev(), on);
}

/// `ukbd_cnbell`: the console bell.
pub fn ukbd_cnbell(pitch: u32, period: u32, volume: u32) {
    hidkbd_bell(pitch, period, volume, 1);
}

/// `ukbd_debugger`: CTL-ALT-ESC on the console keyboard.
pub fn ukbd_debugger() {
    let Some(sc) = CONS_KBD.read().clone() else {
        return;
    };

    // For the console keyboard we can't deliver CTL-ALT-ESC from the interrupt routine.
    // Doing so would start polling from inside the interrupt routine and that loses
    // bigtime.
    let _ = sc.ddb.as_pin().add(1);
}

/// `ukbd_db_enter`: the `sc_ddb` timeout: enter the debugger.
pub fn ukbd_db_enter(_xsc: *mut c_void) {
    console_break();
}

impl WsKbdCons for UkbdCons {
    fn getc(&self) -> (u32, i32) {
        ukbd_cngetc()
    }

    fn pollc(&self, on: bool) {
        ukbd_cnpollc(on);
    }

    fn has_bell(&self) -> bool {
        true
    }

    fn bell(&self, pitch: u32, period: u32, volume: u32) {
        ukbd_cnbell(pitch, period, volume);
    }

    fn debugger(&self) {
        ukbd_debugger();
    }
}

/// `ukbd_cnattach`: the console framework picked a USB keyboard: the next one to attach is
/// the console keyboard; after boot, make the attached ones attach again.
pub fn ukbd_cnattach() {
    // XXX USB requires too many parts of the kernel to be running in order to work, so we
    // can't do much for the console keyboard until autoconfiguration has run its course.
    HIDKBD_IS_CONSOLE.store(true, Ordering::Relaxed);

    if !COLD.load(Ordering::Relaxed) {
        // When switching console dynamically force all USB keyboards to re-attach and
        // possibly became the 'console' keyboard.
        let attached = (0..UKBD_UNITS.len())
            .filter_map(|i| UKBD_UNITS.get(i32::try_from(i).ok()?))
            .find_map(|dev| core_of(&dev));
        if let Some(core) = attached {
            usb_needs_reattach(core.hdev.udev());
        }
    }
}

/// Test hook: the console slot and `hidkbd`'s console flag and bell forgotten, not
/// dropped (they may hold an earlier test's memory).
#[cfg(any(test, feature = "doubles"))]
pub fn ukbd_test_reset() {
    core::mem::forget(CONS_KBD.replace(None));
    crate::dev::hid::hidkbd::hidkbd_test_reset();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of ukbd(4) over the USB controller double and uhidev(4)'s fixture: QEMU's
    // `usb-kbd` attached under uhidev, its LEDs blinked, reports reaching an attached `wskbd`,
    // the enable and its failed open (row 4), the console keyboard polled through
    // `UKBD_CONS`, the `ddb` timeout stopped at detach (row 408), and the console routines
    // with no console keyboard (row 410).

    use core::sync::atomic::Ordering;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec;

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{FSTATE_STAR, Typed};
    use crate::dev::hid::hidkbd::tests::{QEMU_KBD, globals};
    use crate::dev::usb::uhidev::tests::{HidDev, child_dev, deliver};
    use crate::dev::usb::usbdi::fake_hc::{HOLD, POLL};
    use crate::dev::wscons::wskbd::{WskbdDriver, wskbd_do_open, wskbd_softc};
    use crate::file::event::tests::Kg;
    use sysdefs::dev::wscons::io::{WSCONS_EVENT_KEY_DOWN, WSKBDIO_GETLEDS};
    use sysdefs::dev::wscons::ksym::KB_SV;

    static UKBD: Typed<UkbdDriver<Kg>> = Typed::NEW;
    static WSKBD: Typed<WskbdDriver<Kg>> = Typed::NEW;

    /// The keyboard's device with ukbd attached under uhidev, the console keyboard when
    /// `console` (`ukbd_cnattach` before it), with a `wskbd` child when `wskbd`: `hidkbd`'s
    /// globals' guard (the attach takes the console flag), the fixture, uhidev's node and
    /// ukbd's core.
    fn keyboard(
        wskbd: bool,
        console: bool,
    ) -> (MutexGuard<'static, ()>, HidDev, DevRef, MArc<UkbdCore>) {
        let g = globals();
        let d = HidDev::make(QEMU_KBD, QEMU_KBD.len() as u16, false, &UKBD);
        if wskbd {
            // wskbd's detach waits for the system task queue's barrier: its threads running
            crate::base::task::taskq_init_once();
            // `wskbd* at ukbd?`: row 2 is ukbd's (usbtst, uhidev, ukbd)
            add_row(row_loc(&WSKBD, &[2], &[-1, -1], 0, FSTATE_STAR, 0));
        }
        ukbd_test_reset();
        if console {
            ukbd_cnattach();
            assert!(HIDKBD_IS_CONSOLE.load(Ordering::Relaxed));
        }
        let dev = d.attach();
        let core = HidDev::core(&dev);
        let kdev = child_dev(&core, 0);
        let k = core_of(&kdev).expect("ukbd core");
        (g, d, dev, k)
    }

    #[test]
    fn the_country_codes_name_their_layouts() {
        let cases = [
            (0, KB_NONE),
            (9, KB_DE),
            (26, KB_SV),
            (33, KB_US),
            (35, KB_NONE),
        ];
        for (code, layout) in cases {
            assert_eq!(UKBD_COUNTRYLAYOUT[code], layout, "country code {code}");
        }
        assert_eq!(UKBD_COUNTRYLAYOUT.len(), HCC_MAX as usize + 1);
    }

    #[test]
    fn a_keyboard_attaches_and_blinks_its_leds() {
        let (_g, d, dev, k) = keyboard(false, false);
        assert_eq!(k.kbd.vars().len(), 8);
        assert_eq!(k.ledsize(), 1);
        assert!(!k.kbd.console_keyboard());
        // all four LEDs on, then off, as output reports on the control pipe
        let w = d.hc.take_written();
        assert_eq!(w[w.len() - 2..], [vec![0x0f], vec![0x00]]);
        // a repeat of the LEDs sends nothing; WSKBDIO_SETLEDS lights them
        ukbd_set_leds(&k, 0);
        assert!(d.hc.take_written().is_empty());
        let mut data = WSKBD_LED_CAPS.to_ne_bytes();
        assert_eq!(ukbd_ioctl(&k, WSKBDIO_SETLEDS, &mut data, 0), Ok(true));
        assert_eq!(d.hc.take_written(), [vec![0x02]]);
        let mut data = [0u8; 4];
        assert_eq!(ukbd_ioctl(&k, WSKBDIO_GTYPE, &mut data, 0), Ok(true));
        assert_eq!(i32::from_ne_bytes(data), WSKBD_TYPE_USB as i32);
        assert_eq!(ukbd_ioctl(&k, WSKBDIO_GETLEDS, &mut data, 0), Ok(true));
        assert_eq!(i32::from_ne_bytes(data), WSKBD_LED_CAPS);
        assert_eq!(
            ukbd_ioctl(&k, WSKBDIO_SETLEDS, &mut [0u8; 2], 0),
            Err(Errno::EINVAL)
        );
        drop(k);
        d.detach(dev);
    }

    #[test]
    fn an_enable_opens_the_pipe_and_a_failed_open_leaves_it_disabled() {
        let (_g, d, dev, k) = keyboard(false, false);
        // row 4: the open fails, the keyboard stays disabled
        d.hc.refuse_open.store(true, Ordering::Relaxed);
        assert!(ukbd_enable(&k, true).is_err());
        assert!(!k.kbd.enabled() && !k.hdev.is_open());
        // so the next enable is the C's
        assert_eq!(ukbd_enable(&k, true), Ok(()));
        assert!(k.kbd.enabled() && k.hdev.is_open());
        assert_eq!(ukbd_enable(&k, true), Err(Errno::EBUSY));
        assert_eq!(ukbd_enable(&k, false), Ok(()));
        assert!(!k.kbd.enabled() && !k.hdev.is_open());
        assert_eq!(ukbd_enable(&k, false), Err(Errno::EBUSY));
        drop(k);
        d.detach(dev);
    }

    #[test]
    fn reports_reach_the_wskbd_child() {
        let (_g, d, dev, k) = keyboard(true, false);
        let wsk = k.kbd.wskbddev().expect("wskbd0");
        let sc = wskbd_softc::<Kg>(&wsk).expect("wskbd softc");
        let evar = sc.sc_base.me_evar();
        evar.wsevent_init().expect("wsevent");
        // the open enables the keyboard through ukbd's access operations
        wskbd_do_open(sc, evar).expect("open");
        assert!(k.kbd.enabled() && k.hdev.is_open());
        // a report of bytes 0, 1, ..., 7: no modifier, keys 2 to 7 down
        deliver(d.hc, &HidDev::core(&dev), 0, 8);
        assert_eq!(evar.lock().len(), 6);
        drop((k, wsk));
        d.detach(dev);
    }

    #[test]
    fn the_console_keyboard_is_polled_and_handed_back_at_detach() {
        // locks in the order: the timeout wheel, wskbd's console, hidkbd's globals, the
        // controller double and the memory, which every test takes after the wheel
        let _t = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _c = crate::dev::wscons::wskbd::tests::console();
        let (_g, d, dev, k) = keyboard(false, true);
        crate::time::timeout::startup(100, 10_000, 10_000_000);
        assert!(k.kbd.console_keyboard());
        assert!(!HIDKBD_IS_CONSOLE.load(Ordering::Relaxed));
        assert!(
            CONS_KBD
                .read()
                .as_ref()
                .is_some_and(|c| MArc::ptr_eq(c, &k))
        );
        // the console keyboard is enabled by its attach
        assert!(k.kbd.enabled() && k.hdev.is_open());

        // polled: the controller completes the interrupt transfer when asked, with the
        // report 0, 1, ..., 7 (no modifier, keys 2 to 7 down)
        d.hc.fill.store(0, Ordering::Relaxed);
        d.hc.mode.store(POLL, Ordering::Relaxed);
        UKBD_CONS.pollc(true);
        assert_eq!(UKBD_CONS.getc(), (WSCONS_EVENT_KEY_DOWN, 2));
        assert_eq!(UKBD_CONS.getc(), (WSCONS_EVENT_KEY_DOWN, 3));
        UKBD_CONS.pollc(false);
        d.hc.mode.store(HOLD, Ordering::Relaxed);
        assert!(UKBD_CONS.has_bell());
        UKBD_CONS.bell(1, 2, 3);

        // CTL-ALT-ESC arms the ddb timeout; row 408: the detach stops it
        UKBD_CONS.debugger();
        assert!(k.ddb.pending());
        d.detach(dev);
        assert!(!k.ddb.pending());
        assert!(crate::testutil::printf_count("ukbd0: was console keyboard\n") > 0);
        assert!(HIDKBD_IS_CONSOLE.load(Ordering::Relaxed));

        // row 410: no console keyboard: no key, and nothing polled
        assert!(CONS_KBD.read().is_none());
        assert_eq!(UKBD_CONS.getc(), (0, 0));
        UKBD_CONS.pollc(true);
        UKBD_CONS.pollc(false);
        UKBD_CONS.debugger();
        drop(k);
        ukbd_test_reset();
    }
}
/* </TESTS> */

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
//! `hidkbd`: the keyboard logic `ukbd(4)` and `ikbd(4)` wrap: parsing a keyboard's report
//! descriptor, decoding its input reports into key presses and releases, and handing them to
//! `wskbd(4)`; with `hidkbdsc.h` (the keyboard state) and `hidkbdvar.h` (the bell hook).
//!
//! Upstream: sys/dev/hid/hidkbd.c @ 3ce1f3f79392, sys/dev/hid/hidkbdsc.h @ 3ce1f3f79392,
//! sys/dev/hid/hidkbdvar.h @ 3ce1f3f79392
//! LZ: sys/dev/hid/hidkbd.rs@e8249449d905
//!
//! A bus driver makes its keyboard with [`hidkbd_attach`] from the report descriptor of its
//! keyboard interface. The parse finds the modifier keys (variable one-bit fields on the
//! keyboard usage page, `sc_var`), the array of key codes (`sc_keycodeloc`, `sc_nkeycode`)
//! and the LED outputs. [`hidkbd_attach_wskbd`] then offers a `wskbd` child. Every input
//! report goes to [`hidkbd_input`], which extracts the modifiers and the key codes and
//! decodes them against the previous report: a key code that left the array is a release,
//! one that entered it a press, a modifier bit that changed a press or a release of that
//! modifier's key. Keyboards with the "spurious button up" quirk (`HIDKBD_SPUR_BUT_UP`) hold
//! decoding for 20 ms, so that a key up followed by a key down for the same key vanishes.
//! Apple keyboards come with a `sc_munge` function (`hidkbd_apple_munge` and friends) that
//! rewrites key codes in the report first, for the Fn key layers and the ISO layout.
//!
//! ## Deviations
//! - `WSDISPLAY_COMPAT_RAWKBD` (in the GENERIC of both architectures) is the kernel's
//!   `wsdisplay_compat_rawkbd` feature, on in every build: `hidkbd_trtab`, the raw mode
//!   (`sc_rawkbd`, `WSKBDIO_SETMODE`) and the raw path of the decode. The translation of that
//!   path into XT scancodes is [`hidkbd_raw_translate`], a function of its own (the C does it
//!   inline), so that it is host-tested.
//! - `apple_fn_trans` is the table of the `#else` branch of `#ifdef __macppc__` (the one
//!   every architecture but macppc uses); the macppc branch is not carried, nor are the
//!   `#ifdef notyet` entries of the Apple tables, which the C never compiles.
//! - `ukbd_keymapdata` is not a global: [`hidkbd_attach_wskbd`] hands `wskbd` a `Mapdata`
//!   of `ukbdmap`'s [`UKBD_KEYDESCTAB`] and the layout (the C's global only carried the
//!   layout from one attach to the `wskbd` that copies it).
//! - Row 203 of `docs/OPENBSD_BUGS.md` (B3): `hidkbd_parse_desc` allocates `sc_var` zeroed
//!   (the C does not: an entry a descriptor's invalid variable never fills held garbage), and
//!   when that `M_NOWAIT` allocation fails the keyboard has no variables (the C returns
//!   success with `sc_var == NULL` and `sc_nvar > 0`, and `hidkbd_input` dereferences NULL).
//! - Row 204 (B6): the Apple key code rewriting stays inside the report (the C walks
//!   `sc_nkeycode` bytes from the array's offset whatever the report's length).
//! - Row 205 (B10): `hidkbd_detach` stops the debounce timeout (`timeout_del_barrier`)
//!   before the keyboard can go; the C never deletes it, and a report decoded less than
//!   20 ms before the detach runs on a freed softc.
//! - `hidkbd_cngetc` called with no event waiting leaves `sc_npollchar` at 0 (the C makes it
//!   negative and its `memmove` then moves a huge count); its callers wait for an event
//!   first, as in the C.
//! - Functions take byte slices where the C takes a pointer and a length (`hidkbd_input`'s
//!   report is `&mut [u8]` because `sc_munge` rewrites it in place).
//! - `hidkbd_attach`'s `ENXIO` is `Err(Errno::ENXIO)`; `hidkbd_ioctl`'s 0, `-1` and errno are
//!   `Ok(true)`, `Ok(false)` and `Err`. `hidkbd_parse_desc`'s `const char *` error is
//!   `Err(&'static str)`.
//! - The `HIDKBD_DEBUG` tracing and `DPRINTF`s are not carried; `DIAGNOSTIC`'s attach message
//!   is behind the `diagnostic` feature.
//!
//! ## Redesign
//! - N7.10b: the keyboard is the kernel's. LZ's `struct hidkbd` was a member of the bus
//!   driver's `#[repr(C)]` softc, every field a `Cell` changed under the kernel lock, with
//!   `sc_var` a raw `malloc`ed array, `sc_device` and `sc_wskbddev` raw device pointers, the
//!   debounce timeout's argument the keyboard's address and the bell hook in a
//!   `StaticCell`. Here [`Hidkbd`] is a counted object the bus driver's core holds: what the
//!   parse leaves (the variables, an owned zeroed array; the locations) is constant after
//!   [`hidkbd_attach`], the bus driver's two additions (`sc_fn`, `sc_munge`) are set once;
//!   the decode's state (`sc_ndata`, `sc_odata`, `sc_data`, the poll buffer) is in a mutex
//!   taken only at `IPL_TTY` ([`Hidkbd::state`]); the flags read on every report (`sc_enabled`,
//!   `sc_polling`, `sc_rawkbd`, `sc_leds`) are atomics; the `wskbd` child is a counted
//!   handle in a `ReadMostly` slot; the debounce timeout holds a handle to the keyboard,
//!   cleared by [`hidkbd_detach`]; the bell hook is one function and a counted argument.
//! - The decode copies its events out of the state lock and delivers them after dropping
//!   it, under the C's `spltty()` (N7.10b review): no lock of the keyboard's is held across
//!   `wskbd_input` and what it reaches (the tty's echo, the display's drawing, a signal), so
//!   no lock order with them exists to keep. The mutex is at `IPL_NONE` and every path
//!   takes it inside an `splraise(IPL_TTY)` it already holds ([`Hidkbd::state`], or the
//!   report's own raise in [`hidkbd_input`] and the delayed decode), so a report costs one
//!   level pair whether or not it has events: the C's pair, around the delivery, with the
//!   decode inside it too (the C raises only when there are events; the native also on
//!   a report that changes nothing, one pair, the price of the lock the C lacks).
//! - `hidkbd_set_leds` lights no LED whose bit position is 8 or more, as the C's `1 << pos`
//!   truncated to the report's byte does (0 for 8 to 31); LZ's `wrapping_shl` lit bit
//!   `pos % 8` instead (host test `leds_build_the_output_report`).
//! - The functions that reach `wskbd` (`hidkbd_input`, the delayed decode, the attach that
//!   sets the timeout) are generic over the process glue `G`; the keyboard itself is not.

use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::cpu::intr::{IPL_HIGH, IPL_NONE, IPL_TTY, SplGuard, splraise};
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::slot::ReadMostly;
use hal::user::pod_from_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::dev::wscons::io::{
    WSCONS_EVENT_KEY_DOWN, WSCONS_EVENT_KEY_UP, WSKBD_LED_CAPS, WSKBD_LED_COMPOSE, WSKBD_LED_NUM,
    WSKBD_LED_SCROLL, WSKBDIO_COMPLEXBELL, WSKBDIO_GETLEDS, WskbdBellData,
};
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use sysdefs::dev::wscons::io::{WSKBD_RAW, WSKBDIO_SETMODE};
use sysdefs::dev::wscons::ksym::KbdT;

use crate::base::prf::printf;
use crate::dev::autoconf::{config_detach, config_found_sm};
use crate::dev::device::{Aux, DevRef, M_DEVBUF};
use crate::dev::hid::hid::{
    HIO_CONST, HIO_VARIABLE, HUL_CAPS_LOCK, HUL_COMPOSE, HUL_NUM_LOCK, HUL_SCROLL_LOCK,
    HUP_KEYBOARD, HUP_LED, HidItem, HidLocation, hid_end_parse, hid_get_data, hid_get_item,
    hid_get_usage, hid_get_usage_page, hid_input, hid_locate, hid_output, hid_start_parse,
    hid_usage2,
};
use crate::dev::usb::ukbdmap::UKBD_KEYDESCTAB;
#[cfg(feature = "wsdisplay_compat_rawkbd")]
use crate::dev::wscons::wskbd::wskbd_rawinput;
use crate::dev::wscons::wskbd::{WsKbd, WsKbdArgs, wskbd_input, wskbddevprint};
use crate::dev::wscons::wskbdutil::Mapdata;
use crate::proc::ProcGlue;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `MAXKEYCODE`: the most key codes of the array one report carries.
pub const MAXKEYCODE: usize = 6;
/// `MAXVARS`: the most variable keys (modifiers) one keyboard has.
pub const MAXVARS: usize = 128;
/// `MAXKEYS`: the most events one report can decode to (`MAXVARS+2*MAXKEYCODE`).
pub const MAXKEYS: usize = MAXVARS + 2 * MAXKEYCODE;

/// `HIDKBD_SPUR_BUT_UP`: quirk: spurious button up events.
pub const HIDKBD_SPUR_BUT_UP: u32 = 0x001;

/// `PRESS`: an event word for a key press (the key code in the low byte).
const PRESS: u16 = 0x000;
/// `RELEASE`: an event word for a key release.
const RELEASE: u16 = 0x100;
/// `CODEMASK`: the key code of an event word.
const CODEMASK: u16 = 0x0ff;

#[cfg(feature = "wsdisplay_compat_rawkbd")]
/// `NN`: no translation (an entry of `hidkbd_trtab`).
const NN: u8 = 0;

/// `hidkbd_trtab`: translate USB key codes to US keyboard XT scancodes. Scancodes >= 0x80
/// represent EXTENDED keycodes (see <http://www.microsoft.com/whdc/archive/Scancode.mspx>).
/// Used by the raw mode, `WSDISPLAY_COMPAT_RAWKBD`.
#[rustfmt::skip]
#[cfg(feature = "wsdisplay_compat_rawkbd")]
pub static HIDKBD_TRTAB: [u8; 256] = [
    NN, NN, NN, NN, 0x1e, 0x30, 0x2e, 0x20, // 00
    0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, // 08
    0x32, 0x31, 0x18, 0x19, 0x10, 0x13, 0x1f, 0x14, // 10
    0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c, 0x02, 0x03, // 18
    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, // 20
    0x1c, 0x01, 0x0e, 0x0f, 0x39, 0x0c, 0x0d, 0x1a, // 28
    0x1b, 0x2b, 0x2b, 0x27, 0x28, 0x29, 0x33, 0x34, // 30
    0x35, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, // 38
    0x41, 0x42, 0x43, 0x44, 0x57, 0x58, 0xb7, 0x46, // 40
    0x7f, 0xd2, 0xc7, 0xc9, 0xd3, 0xcf, 0xd1, 0xcd, // 48
    0xcb, 0xd0, 0xc8, 0x45, 0xb5, 0x37, 0x4a, 0x4e, // 50
    0x9c, 0x4f, 0x50, 0x51, 0x4b, 0x4c, 0x4d, 0x47, // 58
    0x48, 0x49, 0x52, 0x53, 0x56, 0xdd, 0xde, 0x59, // 60
    0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, // 68
    0x6c, 0x6d, 0x6e, 0x76, 0x97, NN, 0x93, 0x95, // 70
    0x91, 0x92, 0x94, 0x9a, 0x96, 0x98, 0x99, 0xa0, // 78
    0xb0, 0xae, NN, NN, NN, 0x7e, NN, 0x73, // 80
    0x70, 0x7d, 0x79, 0x7b, 0x5c, NN, NN, NN, // 88
    NN, NN, 0x78, 0x77, 0x76, NN, NN, NN, // 90
    NN, NN, NN, NN, NN, NN, NN, NN, // 98
    NN, NN, NN, NN, NN, NN, NN, NN, // a0
    NN, NN, NN, NN, NN, NN, NN, NN, // a8
    NN, NN, NN, NN, NN, NN, NN, NN, // b0
    NN, NN, NN, NN, NN, NN, NN, NN, // b8
    NN, NN, NN, NN, NN, NN, NN, NN, // c0
    NN, NN, NN, NN, NN, NN, NN, NN, // c8
    NN, NN, NN, NN, NN, NN, NN, NN, // d0
    NN, NN, NN, NN, NN, NN, NN, NN, // d8
    0x1d, 0x2a, 0x38, 0xdb, 0x9d, 0x36, 0xb8, 0xdc, // e0
    NN, NN, NN, NN, NN, NN, NN, NN, // e8
    NN, NN, NN, NN, NN, NN, NN, NN, // f0
    NN, NN, NN, NN, NN, NN, NN, NN, // f8
];

/// `struct hidkbd_translation`: a key code and what it is rewritten to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidkbdTranslation {
    /// `original`: the key code in the report.
    pub original: u8,
    /// `translation`: the key code it becomes.
    pub translation: u8,
}

/// A table entry: `{ original, translation }`.
const fn tr(original: u8, translation: u8) -> HidkbdTranslation {
    HidkbdTranslation {
        original,
        translation,
    }
}

/// `apple_tb_trans`: the number row to the function keys (with Fn pressed on a Tb keyboard).
static APPLE_TB_TRANS: [HidkbdTranslation; 12] = [
    tr(30, 58), // 1 -> F1
    tr(31, 59), // 2 -> F2
    tr(32, 60), // 3 -> F3
    tr(33, 61), // 4 -> F4
    tr(34, 62), // 5 -> F5
    tr(35, 63), // 6 -> F6
    tr(36, 64), // 7 -> F7
    tr(37, 65), // 8 -> F8
    tr(38, 66), // 9 -> F9
    tr(39, 67), // 0 -> F10
    tr(45, 68), // - -> F11
    tr(46, 69), // = -> F12
];

/// `apple_fn_trans`: the Fn layer of an Apple keyboard (the non-macppc branch).
static APPLE_FN_TRANS: [HidkbdTranslation; 12] = [
    tr(40, 73),  // return -> insert
    tr(42, 76),  // backspace -> delete
    tr(58, 233), // F1 -> screen brightness down
    tr(59, 232), // F2 -> screen brightness up
    tr(63, 102), // F6 -> sleep
    tr(67, 127), // F10 -> audio mute
    tr(68, 129), // F11 -> audio lower
    tr(69, 128), // F12 -> audio raise
    tr(79, 77),  // right -> end
    tr(80, 74),  // left -> home
    tr(81, 78),  // down -> page down
    tr(82, 75),  // up -> page up
];

/// `apple_mba_trans`: the Fn layer of a MacBook Air keyboard.
static APPLE_MBA_TRANS: [HidkbdTranslation; 9] = [
    tr(40, 73),  // return -> insert
    tr(42, 76),  // backspace -> delete
    tr(66, 127), // F9 -> audio mute
    tr(67, 129), // F10 -> audio lower
    tr(68, 128), // F11 -> audio raise
    tr(79, 77),  // right -> end
    tr(80, 74),  // left -> home
    tr(81, 78),  // down -> page down
    tr(82, 75),  // up -> page up
];

/// `apple_iso_trans`: the ISO layout swaps `less` and `grave`.
static APPLE_ISO_TRANS: [HidkbdTranslation; 2] = [
    tr(53, 100), // less -> grave
    tr(100, 53),
];

/// `KEY_ERROR`: a report whose first key code says the keyboard has too many keys down.
const KEY_ERROR: u8 = 0x01;

/// `struct hidkbd_variable`: one modifier: where its bit is, the bit's mask in `var[]` and
/// the key code it stands for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidkbdVariable {
    /// `loc`: where in the report.
    pub loc: HidLocation,
    /// `mask`: the bit of its `var` byte (`1 << (index % 8)`).
    pub mask: u8,
    /// `key`: the key code (the usage on the keyboard page).
    pub key: u8,
}

/// `struct hidkbd_data`: the keys down in one report: the key code array and the modifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidkbdData {
    /// `keycode`: the array of key codes.
    pub keycode: [u8; MAXKEYCODE],
    /// `var`: the modifier values.
    pub var: [u8; MAXVARS],
}

impl HidkbdData {
    /// No key down.
    pub const fn new() -> Self {
        Self {
            keycode: [0; MAXKEYCODE],
            var: [0; MAXVARS],
        }
    }
}

impl Default for HidkbdData {
    fn default() -> Self {
        Self::new()
    }
}

/// The type of `sc_munge`: rewrites an input report before it is decoded.
pub type HidkbdMungeFn = fn(&Hidkbd, &mut [u8]);

/// The decode's state, taken at `IPL_TTY` only ([`Hidkbd::state`]).
struct KbdState {
    /// `sc_ndata`: the report being decoded.
    ndata: HidkbdData,
    /// `sc_odata`: the previous report.
    odata: HidkbdData,
    /// `sc_data`: the report the debounce holds back.
    data: HidkbdData,
    /// `sc_npollchar`: the number of events waiting in `pollchars`.
    npollchar: i32,
    /// `sc_pollchars`: the events a poll decoded, for [`hidkbd_cngetc`].
    pollchars: [u16; MAXKEYS],
}

/// `struct hidkbd`: the state of one HID keyboard, counted: its bus driver's core and its
/// debounce timeout hold it.
pub struct Hidkbd {
    /// `sc_var`, `sc_nvar`: the input variables, zeroed; none when the allocation failed.
    vars: Option<MArray<HidkbdVariable>>,
    /// `sc_keycodeloc`: where the key code array is.
    keycodeloc: HidLocation,
    /// `sc_nkeycode`: the number of key codes in it.
    nkeycode: u32,
    /// `sc_numloc`: the Num Lock LED output.
    numloc: HidLocation,
    /// `sc_capsloc`: the Caps Lock LED output.
    capsloc: HidLocation,
    /// `sc_scroloc`: the Scroll Lock LED output.
    scroloc: HidLocation,
    /// `sc_compose`: the Compose LED output.
    compose: HidLocation,
    /// `sc_fn`: optional extra input source used by `sc_munge`, set once by the bus driver.
    fn_loc: OnceStatic<HidLocation>,
    /// `sc_munge`: rewrites a report before decoding, set once by the bus driver.
    munge: OnceStatic<HidkbdMungeFn>,
    /// `sc_debounce`: for quirk handling.
    debounce: bool,
    /// `sc_console_keyboard`: we are the console keyboard.
    console_keyboard: AtomicBool,
    /// `sc_enabled`.
    enabled: AtomicBool,
    /// `sc_polling`: console polling is on.
    polling: AtomicBool,
    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    /// `sc_rawkbd`: raw mode (`WSDISPLAY_COMPAT_RAWKBD`): events are XT scancodes.
    rawkbd: AtomicBool,
    /// `sc_leds`: the LEDs lit (`WSKBD_LED_*`).
    leds: AtomicI32,
    /// `sc_wskbddev`: the `wskbd` child, if one attached; written at `IPL_TTY` (the decode
    /// reads it from the USB soft interrupt and the debounce timeout).
    wskbddev: ReadMostly<Option<DevRef>>,
    /// `sc_delay`: the debounce timeout, boxed so it stays where its wheel links it.
    delay: MBox<Timeout>,
    /// The decode's state: a mutex at `IPL_NONE` taken only with the level at `IPL_TTY`
    /// already (the report's raise, or [`Hidkbd::state`]'s), so the USB soft interrupt and
    /// the debounce timeout cannot interrupt a holder on its own CPU.
    st: Mutexed<KbdState>,
}

/// The decode's state locked inside its own `splraise(IPL_TTY)` ([`Hidkbd::state`]): the
/// lock is dropped before the level comes back (fields drop in declaration order).
struct StateGuard<'a> {
    /// The state.
    st: MutexedGuard<'a, KbdState>,
    /// The level raised to `IPL_TTY` before the lock was taken.
    _spl: SplGuard,
}

impl core::ops::Deref for StateGuard<'_> {
    type Target = KbdState;
    fn deref(&self) -> &KbdState {
        &self.st
    }
}

impl core::ops::DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut KbdState {
        &mut self.st
    }
}

impl Hidkbd {
    /// A keyboard with nothing parsed (the C's zeroed softc); `None` without memory for its
    /// timeout.
    pub fn new() -> Option<Self> {
        Some(Self {
            vars: None,
            keycodeloc: HidLocation::default(),
            nkeycode: 0,
            numloc: HidLocation::default(),
            capsloc: HidLocation::default(),
            scroloc: HidLocation::default(),
            compose: HidLocation::default(),
            fn_loc: OnceStatic::new(),
            munge: OnceStatic::new(),
            debounce: false,
            console_keyboard: AtomicBool::new(false),
            enabled: AtomicBool::new(false),
            polling: AtomicBool::new(false),
            #[cfg(feature = "wsdisplay_compat_rawkbd")]
            rawkbd: AtomicBool::new(false),
            leds: AtomicI32::new(0),
            wskbddev: ReadMostly::new(None),
            delay: MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset())?,
            st: Mutexed::new(
                IPL_NONE,
                KbdState {
                    ndata: HidkbdData::new(),
                    odata: HidkbdData::new(),
                    data: HidkbdData::new(),
                    npollchar: 0,
                    pollchars: [0; MAXKEYS],
                },
            ),
        })
    }

    /// The input variables the parse found: `sc_var[0..sc_nvar]`.
    pub fn vars(&self) -> &[HidkbdVariable] {
        self.vars.as_deref().unwrap_or(&[])
    }

    /// `sc_keycodeloc` and `sc_nkeycode`.
    pub fn keycodes(&self) -> (HidLocation, u32) {
        (self.keycodeloc, self.nkeycode)
    }

    /// `sc_fn` (zero until the bus driver sets it).
    pub fn fn_loc(&self) -> HidLocation {
        self.fn_loc.get().copied().unwrap_or_default()
    }

    /// `kbd->sc_fn = loc`, by the bus driver's attach (once; a second is ignored).
    pub fn set_fn(&self, loc: HidLocation) {
        let _ = self.fn_loc.set(loc);
    }

    /// `kbd->sc_munge = f`, by the bus driver's attach (once; a second is ignored).
    pub fn set_munge(&self, f: HidkbdMungeFn) {
        let _ = self.munge.set(f);
    }

    /// `sc_console_keyboard`.
    pub fn console_keyboard(&self) -> bool {
        self.console_keyboard.load(Ordering::Relaxed)
    }

    /// `sc_enabled`.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// `sc_enabled = 0`: a bus driver's undo of an enable whose pipe did not open.
    pub fn set_disabled(&self) {
        self.enabled.store(false, Ordering::Relaxed);
    }

    /// `sc_polling = on`: the console keyboard polls (`ukbd_cngetc`).
    pub fn set_polling(&self, on: bool) {
        self.polling.store(on, Ordering::Relaxed);
    }

    /// `sc_npollchar`: the events a poll decoded and the console has not read.
    pub fn npollchar(&self) -> i32 {
        self.state().npollchar
    }

    /// The decode's state, for a path that does not hold `IPL_TTY` yet: the level raised,
    /// then the lock taken.
    fn state(&self) -> StateGuard<'_> {
        let spl = splraise(IPL_TTY);
        StateGuard {
            st: self.st.lock(),
            _spl: spl,
        }
    }

    /// `sc_wskbddev`, for the bus drivers' tests.
    #[cfg(test)]
    pub(crate) fn wskbddev(&self) -> Option<DevRef> {
        self.wskbddev.read().clone()
    }

    /// `sc_wskbddev` replaced at `IPL_TTY` (the decode reads it from interrupts); the old
    /// handle dropped after the level is back.
    fn set_wskbddev(&self, d: Option<DevRef>) {
        let old = {
            let _s = splraise(IPL_TTY);
            self.wskbddev.replace(d)
        };
        drop(old);
    }
}

/// `hidkbd_bell_fn`'s type: `(arg, pitch, period, volume, poll)`.
pub type HidkbdBellFn = fn(&AnyArc, u32, u32, u32, i32);

/// `hidkbd_bell_fn` and `hidkbd_bell_fn_arg`: the bell a sound driver hooked up (one function
/// and its argument).
struct BellHook {
    /// `hidkbd_bell_fn`.
    func: HidkbdBellFn,
    /// `hidkbd_bell_fn_arg`.
    arg: AnyArc,
}

/// The events of one decode, filled under the state lock and delivered after it.
struct Events {
    /// `ibuf`: the event words.
    ibuf: [u16; MAXKEYS],
    /// `nkeys`.
    n: usize,
}

impl Events {
    /// None yet.
    const fn new() -> Self {
        Self {
            ibuf: [0; MAXKEYS],
            n: 0,
        }
    }

    /// `ADDKEY(c)`.
    fn add(&mut self, c: u16) {
        if let Some(slot) = self.ibuf.get_mut(self.n) {
            *slot = c;
            self.n += 1;
        }
    }

    /// The events added.
    fn keys(&self) -> &[u16] {
        &self.ibuf[..self.n]
    }
}

/// `hidkbd_is_console`: whether the next keyboard to attach is the console keyboard.
pub static HIDKBD_IS_CONSOLE: AtomicBool = AtomicBool::new(false);

/// The bell hook, written once by `hidkbd_hookup_bell` at `IPL_HIGH` (read by the console's
/// bell at any level).
static HIDKBD_BELL: ReadMostly<Option<BellHook>> = ReadMostly::new(None);

/// `hidkbd_attach`: parse the report descriptor `desc` of report `id` and make the keyboard
/// of the device `xname`; `Err(ENXIO)` when the descriptor has no usable keys (after printing
/// why). The debounce timeout decodes through the glue `G`.
pub fn hidkbd_attach<G: ProcGlue>(
    xname: &str,
    console: bool,
    qflags: u32,
    id: i32,
    desc: &[u8],
) -> Result<MArc<Hidkbd>, Errno> {
    let _ = xname;
    let Some(mut kbd) = Hidkbd::new() else {
        printf(format_args!(": no memory\n"));
        return Err(Errno::ENOMEM);
    };

    if let Err(parserr) = hidkbd_parse_desc(&mut kbd, id, desc) {
        printf(format_args!(": {parserr}\n"));
        return Err(Errno::ENXIO);
    }

    #[cfg(feature = "diagnostic")]
    printf(format_args!(
        ": {} variable keys, {} key codes",
        kbd.vars().len(),
        kbd.nkeycode
    ));

    kbd.debounce = qflags & HIDKBD_SPUR_BUT_UP != 0;

    // Remember if we're the console keyboard.
    //
    // XXX This always picks the first (USB) keyboard to attach, but what else can we really
    // do?
    if console {
        // Don't let any other keyboard have it.
        kbd.console_keyboard.store(
            HIDKBD_IS_CONSOLE.swap(false, Ordering::Relaxed),
            Ordering::Relaxed,
        );
    }

    let Some(kbd) = MArc::new(M_DEVBUF, M_WAITOK, kbd) else {
        printf(format_args!(": no memory\n"));
        return Err(Errno::ENOMEM);
    };
    kbd.delay.set_shared(
        hidkbd_delayed_decode::<G>,
        MArc::erase(kbd.clone()),
        KCLOCK_NONE,
        0,
    );

    Ok(kbd)
}

/// `hidkbd_attach_wskbd`: offer the device `dev` a `wskbd` child with layout `layout` and
/// the bus driver's access operations (`ops`, made for the `wskbd` from its parent's node).
pub fn hidkbd_attach_wskbd(
    dev: &DevRef,
    kbd: &Hidkbd,
    layout: KbdT,
    ops: fn(&DevRef) -> alloc::boxed::Box<dyn WsKbd>,
) {
    let a = WsKbdArgs {
        console: kbd.console_keyboard(),
        keymap: Mapdata {
            keydesc: &UKBD_KEYDESCTAB,
            layout,
        },
        ops,
        audiocookie: 0,
    };
    let child = config_found_sm(dev, &Aux::Typed(&a), Some(&wskbddevprint), None);
    kbd.set_wskbddev(child);
}

/// `hidkbd_detach`: detach the keyboard of the device `xname`: give the console back,
/// detach the `wskbd` child and stop the debounce timeout (row 205), whose handle to the
/// keyboard goes with it.
pub fn hidkbd_detach(xname: &str, kbd: &Hidkbd, flags: i32) -> Result<(), Errno> {
    let mut rv = Ok(());

    if kbd.console_keyboard() {
        // Disconnect our consops and set hidkbd_is_console back to 1 so that the next USB
        // keyboard attached to the system will get it.
        // XXX Should notify some other keyboard that it can be console, if there are any
        // other keyboards.
        printf(format_args!("{xname}: was console keyboard\n"));
        HIDKBD_IS_CONSOLE.store(true, Ordering::Relaxed);
    }
    // No need to do reference counting of hidkbd, wskbd has all the goo
    let child = kbd.wskbddev.read().clone();
    if let Some(wsk) = child {
        rv = config_detach(wsk, flags);
        if rv.is_ok() {
            kbd.set_wskbddev(None);
        }
    }

    let _ = kbd.delay.del_barrier();
    kbd.delay.clear();

    rv
}

/// The keyboard of a bus driver's attach that failed after [`hidkbd_attach`] (no memory for
/// its own state): the console claim given back and the debounce timeout's handle to the
/// keyboard dropped, so the keyboard goes with its last handle. The C's `ukbd_attach` has
/// no failure after `hidkbd_attach`; here the cycle through the timeout would leak it.
pub fn hidkbd_abandon(kbd: &Hidkbd) {
    if kbd.console_keyboard() {
        HIDKBD_IS_CONSOLE.store(true, Ordering::Relaxed);
    }
    kbd.delay.clear();
}

/// `hidkbd_translate`: what `table` rewrites `keycode` to; 0 if it does not.
pub fn hidkbd_translate(table: &[HidkbdTranslation], keycode: u8) -> u8 {
    table
        .iter()
        .find(|t| t.original == keycode)
        .map_or(0, |t| t.translation)
}

/// `hidkbd_apple_translate`: rewrite the key code array of the report `ibuf` through `trans`;
/// the part of the array past the report's end is not there to rewrite (row 204).
pub fn hidkbd_apple_translate(kbd: &Hidkbd, ibuf: &mut [u8], trans: &[HidkbdTranslation]) {
    let spos = (kbd.keycodeloc.pos / 8) as usize;
    let epos = spos.saturating_add(kbd.nkeycode as usize).min(ibuf.len());

    let Some(codes) = ibuf.get_mut(spos..epos) else {
        return;
    };
    for pos in codes {
        let xlat = hidkbd_translate(trans, *pos);
        if xlat != 0 {
            *pos = xlat;
        }
    }
}

/// `hidkbd_apple_munge`: the Fn layer of an Apple keyboard.
pub fn hidkbd_apple_munge(kbd: &Hidkbd, ibuf: &mut [u8]) {
    if hid_get_data(ibuf, &kbd.fn_loc()) == 0 {
        return;
    }

    hidkbd_apple_translate(kbd, ibuf, &APPLE_FN_TRANS);
}

/// `hidkbd_apple_tb_munge`: the Fn layer of an Apple keyboard with the number row as function
/// keys.
pub fn hidkbd_apple_tb_munge(kbd: &Hidkbd, ibuf: &mut [u8]) {
    if hid_get_data(ibuf, &kbd.fn_loc()) == 0 {
        return;
    }

    hidkbd_apple_munge(kbd, ibuf);

    hidkbd_apple_translate(kbd, ibuf, &APPLE_TB_TRANS);
}

/// `hidkbd_apple_iso_munge`: an Apple keyboard with the ISO layout.
pub fn hidkbd_apple_iso_munge(kbd: &Hidkbd, ibuf: &mut [u8]) {
    hidkbd_apple_translate(kbd, ibuf, &APPLE_ISO_TRANS);
    hidkbd_apple_munge(kbd, ibuf);
}

/// `hidkbd_apple_mba_munge`: the Fn layer of a MacBook Air keyboard.
pub fn hidkbd_apple_mba_munge(kbd: &Hidkbd, ibuf: &mut [u8]) {
    if hid_get_data(ibuf, &kbd.fn_loc()) == 0 {
        return;
    }

    hidkbd_apple_translate(kbd, ibuf, &APPLE_MBA_TRANS);
}

/// `hidkbd_apple_iso_mba_munge`: a MacBook Air keyboard with the ISO layout.
pub fn hidkbd_apple_iso_mba_munge(kbd: &Hidkbd, ibuf: &mut [u8]) {
    hidkbd_apple_translate(kbd, ibuf, &APPLE_ISO_TRANS);
    hidkbd_apple_mba_munge(kbd, ibuf);
}

/// `hidkbd_input`: an input report arrived: let `sc_munge` rewrite it, extract the modifiers
/// and the key codes, and decode them (at once, or after 20 ms for the spurious-up quirk).
/// One `splraise(IPL_TTY)` per report, the C's `spltty()` around the delivery: the state
/// lock is taken inside it and dropped before the events go to `wskbd`.
pub fn hidkbd_input<G: ProcGlue>(kbd: &Hidkbd, data: &mut [u8]) {
    if let Some(munge) = kbd.munge.get() {
        munge(kbd, data);
    }

    let spl = splraise(IPL_TTY);
    let mut st = kbd.st.lock();
    let mut ud = st.ndata;

    // extract variable keys
    for (i, var) in kbd.vars().iter().enumerate() {
        ud.var[i] = hid_get_data(data, &var.loc) as u8;
    }

    // extract keycodes
    let nkeycode = (kbd.nkeycode as usize).min(MAXKEYCODE);
    let pos = (kbd.keycodeloc.pos / 8) as usize;
    match data.get(pos..pos + nkeycode) {
        Some(codes) => ud.keycode[..nkeycode].copy_from_slice(codes),
        None => ud.keycode[..nkeycode].fill(0),
    }
    st.ndata = ud;

    if kbd.debounce && !kbd.polling.load(Ordering::Relaxed) {
        // Some keyboards have a peculiar quirk. They sometimes generate a key up followed
        // by a key down for the same key after about 10 ms. We avoid this bug by holding
        // off decoding for 20 ms.
        st.data = ud;
        drop(st);
        drop(spl);
        let _ = kbd.delay.as_pin().add_msec(20);
    } else {
        let ev = hidkbd_decode(kbd, &mut st, &ud);
        drop(st);
        if let Some(ev) = ev {
            hidkbd_deliver::<G>(kbd, &ev);
        }
        drop(spl);
    }
}

/// `hidkbd_delayed_decode`: the debounce timeout: decode the report held back.
fn hidkbd_delayed_decode<G: ProcGlue>(arg: &AnyArc) {
    let Some(kbd) = arg.downcast_ref::<Hidkbd>() else {
        return;
    };

    let spl = splraise(IPL_TTY);
    let mut st = kbd.st.lock();
    let ud = st.data;
    let ev = hidkbd_decode(kbd, &mut st, &ud);
    drop(st);
    if let Some(ev) = ev {
        hidkbd_deliver::<G>(kbd, &ev);
    }
    drop(spl);
}

/// The `RELEASE` or `PRESS` of an event word as the wscons event type.
fn key_event(key: u16) -> u32 {
    if key & RELEASE != 0 {
        WSCONS_EVENT_KEY_UP
    } else {
        WSCONS_EVENT_KEY_DOWN
    }
}

#[cfg(feature = "wsdisplay_compat_rawkbd")]
/// `hidkbd_raw_translate`: the XT scancodes of the events `ibuf` (`WSDISPLAY_COMPAT_RAWKBD`),
/// into `cbuf` (at most two bytes per event); returns how many bytes were written. Keys
/// without a scancode (`NN`) are skipped, extended ones (>= 0x80 in `hidkbd_trtab`) are
/// prefixed with 0xe0, and a release sets the top bit.
pub fn hidkbd_raw_translate(ibuf: &[u16], cbuf: &mut [u8]) -> usize {
    let mut j = 0;
    for &key in ibuf {
        let c = HIDKBD_TRTAB[usize::from(key & CODEMASK)];
        if c == NN {
            continue;
        }
        if c & 0x80 != 0 {
            cbuf[j] = 0xe0;
            j += 1;
        }
        cbuf[j] = c & 0x7f;
        if key & RELEASE != 0 {
            cbuf[j] |= 0x80;
        }
        j += 1;
    }
    j
}

/// `hidkbd_decode`, under the state lock: the differences between the report `ud` and the
/// previous one as key events, `ud` made the previous one; while polling the events go to
/// the poll buffer, otherwise they are returned for [`hidkbd_deliver`], which the caller
/// runs after dropping the lock.
fn hidkbd_decode(kbd: &Hidkbd, st: &mut KbdState, ud: &HidkbdData) -> Option<Events> {
    if ud.keycode[0] == KEY_ERROR {
        return None; // ignore
    }
    let mut ev = Events::new();

    for (i, var) in kbd.vars().iter().enumerate() {
        if (st.odata.var[i] & var.mask) != (ud.var[i] & var.mask) {
            ev.add(
                u16::from(var.key)
                    | if ud.var[i] & var.mask != 0 {
                        PRESS
                    } else {
                        RELEASE
                    },
            );
        }
    }

    let nkeycode = (kbd.nkeycode as usize).min(MAXKEYCODE);
    let (ocodes, ncodes) = (&st.odata.keycode[..nkeycode], &ud.keycode[..nkeycode]);
    if ncodes != ocodes {
        // Check for released keys.
        for &key in ocodes {
            if key == 0 || ncodes.contains(&key) {
                continue;
            }
            ev.add(u16::from(key) | RELEASE);
        }

        // Check for pressed keys.
        for &key in ncodes {
            if key == 0 || ocodes.contains(&key) {
                continue;
            }
            ev.add(u16::from(key) | PRESS);
        }
    }
    st.odata = *ud;

    if ev.n == 0 {
        return None;
    }

    if kbd.polling.load(Ordering::Relaxed) {
        st.pollchars[..ev.n].copy_from_slice(ev.keys());
        st.npollchar = ev.n as i32;
        return None;
    }

    Some(ev)
}

/// `hidkbd_decode`'s delivery, at `IPL_TTY` (the C's `spltty()`) with no lock of the
/// keyboard's held: the events to the `wskbd` child: XT scancodes in raw mode (with the audio, brightness and sleep
/// keys as events too), key events otherwise.
fn hidkbd_deliver<G: ProcGlue>(kbd: &Hidkbd, ev: &Events) {
    let Some(wskbddev) = kbd.wskbddev.read().clone() else {
        return;
    };

    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    if kbd.rawkbd.load(Ordering::Relaxed) {
        let mut cbuf = [0u8; MAXKEYS * 2];
        let j = hidkbd_raw_translate(ev.keys(), &mut cbuf);
        wskbd_rawinput::<G>(&wskbddev, &cbuf[..j]);

        // Pass audio, brightness and sleep keys to wskbd_input anyway.
        for &key in ev.keys() {
            match key & CODEMASK {
                102 | 127 | 128 | 129 | 232 | 233 | 234 | 235 | 236 => {
                    wskbd_input::<G>(&wskbddev, key_event(key), i32::from(key & CODEMASK));
                }
                _ => {}
            }
        }
        return;
    }

    for &key in ev.keys() {
        wskbd_input::<G>(&wskbddev, key_event(key), i32::from(key & CODEMASK));
    }
}

/// `hidkbd_enable`: switch the keyboard on or off; `EBUSY` if it is in that state already.
pub fn hidkbd_enable(kbd: &Hidkbd, on: bool) -> Result<(), Errno> {
    kbd.enabled
        .compare_exchange(!on, on, Ordering::AcqRel, Ordering::Relaxed)
        .map(|_| ())
        .map_err(|_| Errno::EBUSY)
}

/// `1 << pos` truncated to the report's byte, as the C's `*report |= 1 << pos` stores it.
fn led_bit(loc: &HidLocation) -> u8 {
    if loc.pos < 8 { 1 << loc.pos } else { 0 }
}

/// `hidkbd_set_leds`: record the LEDs `leds` and build the output report that lights them
/// into `report`. `false` where the C returns 0 (nothing changed, no report to send), `true`
/// where it returns 1.
pub fn hidkbd_set_leds(kbd: &Hidkbd, leds: i32, report: &mut u8) -> bool {
    if kbd.leds.swap(leds, Ordering::AcqRel) == leds {
        return false;
    }

    // This is not totally correct, since we did not check the report size from the
    // descriptor but for keyboards it should just be a single byte with the relevant bits
    // set.
    *report = 0;
    for (bit, loc) in [
        (WSKBD_LED_SCROLL, &kbd.scroloc),
        (WSKBD_LED_NUM, &kbd.numloc),
        (WSKBD_LED_CAPS, &kbd.capsloc),
        (WSKBD_LED_COMPOSE, &kbd.compose),
    ] {
        if leds & bit != 0 && loc.size == 1 {
            *report |= led_bit(loc);
        }
    }

    true
}

/// The `i32` at the start of an ioctl's argument (`WSKBDIO_SETMODE`'s).
#[cfg(any(test, feature = "wsdisplay_compat_rawkbd"))]
fn arg_i32(data: &[u8]) -> Result<i32, Errno> {
    data.get(..4)
        .and_then(|b| b.try_into().ok())
        .map(i32::from_ne_bytes)
        .ok_or(Errno::EINVAL)
}

/// `hidkbd_ioctl`: the ioctls `hidkbd` answers itself: `WSKBDIO_GETLEDS`,
/// `WSKBDIO_COMPLEXBELL` and `WSKBDIO_SETMODE`, on the argument's bytes. `Ok(false)` where
/// the C returns `-1`: not one of them.
pub fn hidkbd_ioctl(kbd: &Hidkbd, cmd: u64, data: &mut [u8], _flag: i32) -> Result<bool, Errno> {
    match cmd {
        WSKBDIO_GETLEDS => {
            let b = data.get_mut(..4).ok_or(Errno::EINVAL)?;
            b.copy_from_slice(&kbd.leds.load(Ordering::Relaxed).to_ne_bytes());
            Ok(true)
        }
        WSKBDIO_COMPLEXBELL => {
            let d: WskbdBellData = pod_from_bytes(data).ok_or(Errno::EINVAL)?;
            hidkbd_bell(d.pitch, d.period, d.volume, 0);
            Ok(true)
        }
        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        WSKBDIO_SETMODE => {
            kbd.rawkbd
                .store(arg_i32(data)? == WSKBD_RAW, Ordering::Relaxed);
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// `hidkbd_cngetc`: the next event decoded while polling: its type (`WSCONS_EVENT_KEY_UP` or
/// `_DOWN`) and key code. Only meaningful when an event is waiting, as in C.
pub fn hidkbd_cngetc(kbd: &Hidkbd) -> (u32, i32) {
    let mut st = kbd.state();
    let c = st.pollchars[0];
    let n = (st.npollchar - 1).max(0);
    st.npollchar = n;
    st.pollchars
        .copy_within(1..=(n as usize).min(MAXKEYS - 1), 0);
    (key_event(c), i32::from(c & CODEMASK))
}

/// `hidkbd_bell`: ring the bell through the hook a sound driver registered, if any.
pub fn hidkbd_bell(pitch: u32, period: u32, volume: u32, poll: i32) {
    if let Some(hook) = HIDKBD_BELL.read().as_ref() {
        (hook.func)(&hook.arg, pitch, period, volume, poll);
    }
}

/// `hidkbd_hookup_bell`: register the bell (the first driver to do so keeps it).
pub fn hidkbd_hookup_bell(func: HidkbdBellFn, arg: AnyArc) {
    let s = splraise(IPL_HIGH);
    let refused = HIDKBD_BELL.update(|h| {
        if h.is_none() {
            *h = Some(BellHook { func, arg });
            None
        } else {
            Some(arg)
        }
    });
    drop(s);
    drop(refused);
}

/// `hidkbd_parse_desc`: find the keys of report `id` in the descriptor `desc`: the modifier
/// variables, the key code array and the LEDs. `Err` has the reason there is no keyboard.
pub fn hidkbd_parse_desc(kbd: &mut Hidkbd, id: i32, desc: &[u8]) -> Result<(), &'static str> {
    let mut h = HidItem::default();
    let is_key = |h: &HidItem| {
        h.kind == hid_input
            && h.flags & HIO_CONST == 0
            && hid_get_usage_page(h.usage) == HUP_KEYBOARD
            && h.report_ID == id as u32
    };

    kbd.nkeycode = 0;

    let mut ivar: usize = 0;
    let mut d = hid_start_parse(desc, hid_input);
    while hid_get_item(&mut d, &mut h) {
        if is_key(&h) && h.flags & HIO_VARIABLE != 0 {
            ivar += 1;
        }
    }
    hid_end_parse(d);

    if ivar > MAXVARS {
        // too many variable keys
        ivar = MAXVARS;
    }

    // Row 203: zeroed, and none when there is no memory.
    kbd.vars = MArray::new(M_DEVBUF, M_NOWAIT, ivar, |_| HidkbdVariable::default());
    let Some(vars) = kbd.vars.as_mut() else {
        return Ok(());
    };

    let mut i: usize = 0;
    let mut d = hid_start_parse(desc, hid_input);
    while hid_get_item(&mut d, &mut h) {
        if !is_key(&h) {
            continue;
        }

        if h.flags & HIO_VARIABLE != 0 {
            // variable reports should be one bit each
            if h.loc.size != 1 {
                // bad variable size
                continue;
            }

            // variable report
            if let Some(v) = vars.get_mut(i) {
                *v = HidkbdVariable {
                    loc: h.loc,
                    mask: 1 << (i % 8),
                    key: hid_get_usage(h.usage) as u8,
                };
                i += 1;
            }
        } else {
            // keys array should be in bytes, on a byte boundary
            if h.loc.size != 8 {
                // key code size != 8
                continue;
            }
            if h.loc.pos % 8 != 0 {
                // array not on byte boundary
                continue;
            }
            if kbd.nkeycode != 0 {
                // ignoring multiple arrays
                continue;
            }
            kbd.keycodeloc = h.loc;
            kbd.nkeycode = h.loc.count.min(MAXKEYCODE as u32);
        }
    }
    hid_end_parse(d);

    // don't attach if no keys...
    if kbd.nkeycode == 0 && ivar == 0 {
        return Err("no usable key codes array");
    }

    let desc_id = id as u8;
    for (led, loc) in [
        (HUL_NUM_LOCK, &mut kbd.numloc),
        (HUL_CAPS_LOCK, &mut kbd.capsloc),
        (HUL_SCROLL_LOCK, &mut kbd.scroloc),
        (HUL_COMPOSE, &mut kbd.compose),
    ] {
        let _ = hid_locate(
            desc,
            hid_usage2(HUP_LED, led),
            desc_id,
            hid_output,
            Some(loc),
            None,
        );
    }

    Ok(())
}

/// Test hook: the console flag and the bell hook forgotten (the hook's argument may be an
/// earlier test's memory: forgotten, not dropped).
#[cfg(any(test, feature = "doubles"))]
pub fn hidkbd_test_reset() {
    HIDKBD_IS_CONSOLE.store(false, Ordering::Relaxed);
    core::mem::forget(HIDKBD_BELL.replace(None));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for `hidkbd`: descriptor parsing over QEMU's `usb-kbd`, the decoding of
    // reports into key events (read back through the polling path, which is what the console
    // keyboard uses), the LED report, the Apple key code rewriting, the raw scancodes, the
    // ioctls and the bell, and the debounce quirk with its timeout stopped at detach (row
    // 408). The events reaching an attached `wskbd` are `ukbd`'s tests.

    use std::sync::atomic::{AtomicU32, AtomicUsize};
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::file::event::tests::Kg;
    use crate::testutil;
    use sysdefs::base::ioccom::_io;

    /// QEMU's `usb-kbd` report descriptor (`hw/usb/dev-hid.c`): 8 modifier bits, a constant
    /// byte, five LEDs plus padding out, and an array of 6 key codes.
    pub(crate) const QEMU_KBD: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x75, 0x01, 0x95, 0x08, 0x05, 0x07, 0x19, 0xe0, 0x29,
        0xe7, 0x15, 0x00, 0x25, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05,
        0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91,
        0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0xff, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff,
        0x81, 0x00, 0xc0,
    ];

    /// A boot protocol mouse: no keys.
    const BOOT_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95,
        0x02, 0x81, 0x06, 0xc0, 0xc0,
    ];

    /// Serialises the tests that read or write `HIDKBD_IS_CONSOLE` and the bell hook (with
    /// ukbd's, whose attaches take the console flag).
    static GLOBALS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(crate) fn globals() -> std::sync::MutexGuard<'static, ()> {
        GLOBALS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A keyboard with nothing parsed.
    fn blank() -> Hidkbd {
        testutil::install();
        Hidkbd::new().expect("keyboard")
    }

    /// A keyboard of `desc`, report ID 0.
    fn kbd_for(desc: &[u8]) -> Hidkbd {
        let mut kbd = blank();
        assert_eq!(hidkbd_parse_desc(&mut kbd, 0, desc), Ok(()));
        kbd
    }

    /// Decodes `report` while polling and returns the events as (type, key code).
    fn poll(kbd: &Hidkbd, report: &[u8]) -> Vec<(u32, i32)> {
        kbd.set_polling(true);
        kbd.state().npollchar = 0;
        hidkbd_input::<Kg>(kbd, &mut report.to_vec());
        let mut v = Vec::new();
        while kbd.npollchar() > 0 {
            v.push(hidkbd_cngetc(kbd));
        }
        v
    }

    const UP: u32 = WSCONS_EVENT_KEY_UP;
    const DOWN: u32 = WSCONS_EVENT_KEY_DOWN;

    const fn loc(size: u32, count: u32, pos: u32) -> HidLocation {
        HidLocation { size, count, pos }
    }

    #[test]
    fn parse_qemu_usb_kbd() {
        let kbd = kbd_for(QEMU_KBD);
        assert_eq!(kbd.vars().len(), 8);
        assert_eq!(kbd.keycodes(), (loc(8, 6, 16), 6));
        for (i, v) in kbd.vars().iter().enumerate() {
            assert_eq!(v.key, 0xe0 + i as u8, "the modifiers are usages 0xe0..0xe7");
            assert_eq!(v.mask, 1 << i);
            assert_eq!(v.loc, loc(1, 1, i as u32));
        }
        // the LEDs are the bits of the output report, in the order of the usages 1 to 5
        assert_eq!(kbd.numloc, loc(1, 1, 0));
        assert_eq!(kbd.capsloc, loc(1, 1, 1));
        assert_eq!(kbd.scroloc, loc(1, 1, 2));
        assert_eq!(kbd.compose, loc(1, 1, 3));
        assert_eq!(hidkbd_detach("ukbd0", &kbd, 0), Ok(()));
    }

    #[test]
    fn a_mouse_is_not_a_keyboard() {
        let mut kbd = blank();
        assert_eq!(
            hidkbd_parse_desc(&mut kbd, 0, BOOT_MOUSE),
            Err("no usable key codes array")
        );
        assert_eq!(kbd.keycodes().1, 0);
        // another report ID than the keyboard's finds nothing either
        assert_eq!(
            hidkbd_parse_desc(&mut kbd, 1, QEMU_KBD),
            Err("no usable key codes array")
        );
    }

    #[test]
    fn attach_failure_is_enxio_and_the_first_console_keyboard_takes_the_console() {
        let _g = globals();
        testutil::install();
        assert_eq!(
            hidkbd_attach::<Kg>("ukbd0", false, 0, 0, BOOT_MOUSE).err(),
            Some(Errno::ENXIO)
        );
        assert!(testutil::printf_count(": no usable key codes array\n") > 0);

        HIDKBD_IS_CONSOLE.store(true, Ordering::Relaxed);
        let first = hidkbd_attach::<Kg>("ukbd0", true, 0, 0, QEMU_KBD).expect("first");
        let second = hidkbd_attach::<Kg>("ukbd1", true, 0, 0, QEMU_KBD).expect("second");
        assert!(first.console_keyboard() && !first.debounce);
        assert!(!second.console_keyboard());
        assert!(!HIDKBD_IS_CONSOLE.load(Ordering::Relaxed));
        // detaching the console keyboard hands the console back
        assert_eq!(hidkbd_detach("ukbd0", &first, 0), Ok(()));
        assert!(testutil::printf_count("ukbd0: was console keyboard\n") > 0);
        assert!(HIDKBD_IS_CONSOLE.load(Ordering::Relaxed));
        assert_eq!(hidkbd_detach("ukbd1", &second, 0), Ok(()));
        hidkbd_test_reset();
    }

    #[test]
    fn an_abandoned_keyboard_gives_the_console_and_its_timeout_handle_back() {
        let _g = globals();
        testutil::install();
        HIDKBD_IS_CONSOLE.store(true, Ordering::Relaxed);
        let kbd = hidkbd_attach::<Kg>("ukbd0", true, 0, 0, QEMU_KBD).expect("attach");
        assert!(kbd.console_keyboard());
        // the debounce timeout holds the second handle
        assert_eq!(MArc::count(&kbd), 2);
        hidkbd_abandon(&kbd);
        assert_eq!(MArc::count(&kbd), 1);
        assert!(HIDKBD_IS_CONSOLE.load(Ordering::Relaxed));
        hidkbd_test_reset();
    }

    #[test]
    fn reports_decode_to_presses_and_releases() {
        let kbd = kbd_for(QEMU_KBD);
        // 'a' goes down
        assert_eq!(poll(&kbd, &[0, 0, 4, 0, 0, 0, 0, 0]), [(DOWN, 4)]);
        // the same report again: nothing
        assert_eq!(poll(&kbd, &[0, 0, 4, 0, 0, 0, 0, 0]), []);
        // left shift (modifier bit 1, key 0xe1) and 'b' go down: the modifiers come first
        assert_eq!(
            poll(&kbd, &[0x02, 0, 4, 5, 0, 0, 0, 0]),
            [(DOWN, 0xe1), (DOWN, 5)]
        );
        // 'a' goes up while 'b' stays, even though the array shifted
        assert_eq!(poll(&kbd, &[0x02, 0, 5, 0, 0, 0, 0, 0]), [(UP, 4)]);
        // two modifiers at once, then everything up: releases, modifiers first
        assert_eq!(poll(&kbd, &[0x03, 0, 5, 0, 0, 0, 0, 0]), [(DOWN, 0xe0)]);
        assert_eq!(
            poll(&kbd, &[0, 0, 0, 0, 0, 0, 0, 0]),
            [(UP, 0xe0), (UP, 0xe1), (UP, 5)]
        );
    }

    #[test]
    fn the_error_report_is_ignored_and_does_not_replace_the_state() {
        let kbd = kbd_for(QEMU_KBD);
        assert_eq!(poll(&kbd, &[0, 0, 4, 0, 0, 0, 0, 0]), [(DOWN, 4)]);
        // rollover error: all six slots 0x01
        assert_eq!(poll(&kbd, &[0, 0, 1, 1, 1, 1, 1, 1]), []);
        // so the next real report compares against 'a' still down
        assert_eq!(poll(&kbd, &[0, 0, 0, 0, 0, 0, 0, 0]), [(UP, 4)]);
    }

    #[test]
    fn a_short_report_reads_as_no_keys() {
        let kbd = kbd_for(QEMU_KBD);
        assert_eq!(poll(&kbd, &[0, 0, 4, 0, 0, 0, 0, 0]), [(DOWN, 4)]);
        // 5 bytes cannot hold the array: its codes read as zero, the key is released
        assert_eq!(poll(&kbd, &[0, 0, 4, 0, 0]), [(UP, 4)]);
        // an empty report: no modifier, no key
        assert_eq!(poll(&kbd, &[]), []);
    }

    #[test]
    fn polling_events_are_consumed_in_order() {
        let kbd = kbd_for(QEMU_KBD);
        kbd.set_polling(true);
        hidkbd_input::<Kg>(&kbd, &mut [0x02, 0, 4, 5, 0, 0, 0, 0]);
        assert_eq!(kbd.npollchar(), 3);
        assert_eq!(hidkbd_cngetc(&kbd), (DOWN, 0xe1));
        assert_eq!(kbd.npollchar(), 2);
        assert_eq!(hidkbd_cngetc(&kbd), (DOWN, 4));
        assert_eq!(hidkbd_cngetc(&kbd), (DOWN, 5));
        assert_eq!(kbd.npollchar(), 0);
        // nothing waiting: the count stays at zero
        let _ = hidkbd_cngetc(&kbd);
        assert_eq!(kbd.npollchar(), 0);
    }

    #[test]
    fn the_decode_hands_its_events_out_of_the_lock() {
        let kbd = kbd_for(QEMU_KBD);
        let ud = {
            let mut ud = HidkbdData::new();
            ud.keycode[0] = 4;
            ud
        };
        // the events leave the decode for a delivery after the lock is dropped
        let ev = hidkbd_decode(&kbd, &mut kbd.state(), &ud);
        assert!(!kbd.st.is_locked());
        assert_eq!(ev.as_ref().map(Events::keys), Some(&[4 | PRESS][..]));
        // the same report again: nothing changed, nothing to deliver
        assert!(hidkbd_decode(&kbd, &mut kbd.state(), &ud).is_none());
        // while polling the events stay in the poll buffer, under the lock
        kbd.set_polling(true);
        assert!(hidkbd_decode(&kbd, &mut kbd.state(), &HidkbdData::new()).is_none());
        assert_eq!(kbd.npollchar(), 1);
        // a report delivered at once leaves the lock free
        kbd.set_polling(false);
        hidkbd_input::<Kg>(&kbd, &mut [0, 0, 5, 0, 0, 0, 0, 0]);
        assert!(!kbd.st.is_locked());
    }

    #[test]
    fn without_a_child_the_events_are_decoded_then_dropped() {
        let kbd = kbd_for(QEMU_KBD);
        hidkbd_input::<Kg>(&kbd, &mut [0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(kbd.state().odata.keycode[0], 4);
        assert_eq!(kbd.npollchar(), 0);
    }

    #[cfg(feature = "wsdisplay_compat_rawkbd")]
    #[test]
    fn raw_scancodes_are_xt() {
        let mut cbuf = [0u8; 8];
        // a (usb 0x04) is XT 0x1e; released, with the top bit
        let n = hidkbd_raw_translate(&[0x04 | PRESS, 0x04 | RELEASE], &mut cbuf);
        assert_eq!(&cbuf[..n], [0x1e, 0x9e]);
        // insert (usb 0x49) is the extended XT e0 52
        let n = hidkbd_raw_translate(&[0x49 | PRESS, 0x49 | RELEASE], &mut cbuf);
        assert_eq!(&cbuf[..n], [0xe0, 0x52, 0xe0, 0xd2]);
        // keys without a scancode are skipped
        let n = hidkbd_raw_translate(&[PRESS, 0xa0 | PRESS, 0x05 | PRESS], &mut cbuf);
        assert_eq!(&cbuf[..n], [0x30]);
        // the modifiers: left control, left shift, right alt (extended)
        let n = hidkbd_raw_translate(&[0xe0 | PRESS, 0xe1 | PRESS, 0xe6 | PRESS], &mut cbuf);
        assert_eq!(&cbuf[..n], [0x1d, 0x2a, 0xe0, 0x38]);
        assert_eq!(HIDKBD_TRTAB.len(), 256);
        assert_eq!(HIDKBD_TRTAB[0x29], 0x01, "escape");
        assert_eq!(HIDKBD_TRTAB[0x2c], 0x39, "space");
    }

    #[test]
    fn leds_build_the_output_report() {
        let mut kbd = kbd_for(QEMU_KBD);
        let mut report = 0xff;
        assert!(
            !hidkbd_set_leds(&kbd, 0, &mut report),
            "unchanged: nothing to send"
        );
        assert_eq!(report, 0xff);
        assert!(hidkbd_set_leds(
            &kbd,
            WSKBD_LED_CAPS | WSKBD_LED_SCROLL,
            &mut report
        ));
        assert_eq!(
            report, 0b0000_0110,
            "caps is the second LED, scroll the third"
        );
        assert_eq!(
            kbd.leds.load(Ordering::Relaxed),
            WSKBD_LED_CAPS | WSKBD_LED_SCROLL
        );
        assert!(!hidkbd_set_leds(
            &kbd,
            WSKBD_LED_CAPS | WSKBD_LED_SCROLL,
            &mut report
        ));
        assert!(hidkbd_set_leds(
            &kbd,
            WSKBD_LED_NUM | WSKBD_LED_COMPOSE,
            &mut report
        ));
        assert_eq!(report, 0b0000_1001);
        assert!(hidkbd_set_leds(&kbd, 0, &mut report));
        assert_eq!(report, 0);
        // an LED the descriptor lacks stays dark
        kbd.capsloc = HidLocation::default();
        assert!(hidkbd_set_leds(&kbd, WSKBD_LED_CAPS, &mut report));
        assert_eq!(report, 0);
        // an LED at bit 8 or more is outside the report's byte: dark, as the C's truncated
        // shift leaves it (LZ lit bit `pos % 8`)
        for pos in [8, 9, 15, 31] {
            kbd.numloc = loc(1, 1, pos);
            let _ = hidkbd_set_leds(&kbd, 0, &mut report);
            assert!(hidkbd_set_leds(&kbd, WSKBD_LED_NUM, &mut report));
            assert_eq!(report, 0, "bit {pos}");
        }
    }

    #[test]
    fn enable_toggles_and_refuses_a_repeat() {
        let kbd = blank();
        assert_eq!(hidkbd_enable(&kbd, true), Ok(()));
        assert!(kbd.enabled());
        assert_eq!(hidkbd_enable(&kbd, true), Err(Errno::EBUSY));
        assert_eq!(hidkbd_enable(&kbd, false), Ok(()));
        assert_eq!(hidkbd_enable(&kbd, false), Err(Errno::EBUSY));
        kbd.set_disabled();
        assert!(!kbd.enabled());
    }

    static BELLS: AtomicU32 = AtomicU32::new(0);
    static BELL_ARG: AtomicUsize = AtomicUsize::new(0);

    fn test_bell(arg: &AnyArc, pitch: u32, period: u32, volume: u32, poll: i32) {
        BELL_ARG.store(
            *arg.downcast_ref::<usize>().expect("usize"),
            Ordering::Relaxed,
        );
        assert_eq!((pitch, period, volume, poll), (1500, 100, 50, 0));
        BELLS.fetch_add(1, Ordering::Relaxed);
    }

    fn other_bell(_: &AnyArc, _: u32, _: u32, _: u32, _: i32) {
        panic!("the first hook keeps the bell");
    }

    /// `v` as an ioctl argument's bytes.
    fn arg<T: sysdefs::base::pod::AbiPod>(data: &mut [u8], v: &T) {
        assert!(hal::user::pod_to_bytes(v, data));
    }

    #[test]
    fn ioctls_leds_mode_and_bell() {
        let _g = globals();
        hidkbd_test_reset();
        let kbd = blank();
        let mut data = [0u8; 16];

        kbd.leds.store(WSKBD_LED_NUM, Ordering::Relaxed);
        assert_eq!(hidkbd_ioctl(&kbd, WSKBDIO_GETLEDS, &mut data, 0), Ok(true));
        assert_eq!(arg_i32(&data), Ok(WSKBD_LED_NUM));
        assert_eq!(
            hidkbd_ioctl(&kbd, WSKBDIO_GETLEDS, &mut [0u8; 3], 0),
            Err(Errno::EINVAL)
        );

        #[cfg(feature = "wsdisplay_compat_rawkbd")]
        {
            arg(&mut data, &WSKBD_RAW);
            assert_eq!(hidkbd_ioctl(&kbd, WSKBDIO_SETMODE, &mut data, 0), Ok(true));
            assert!(kbd.rawkbd.load(Ordering::Relaxed));
            arg(&mut data, &0i32);
            assert_eq!(hidkbd_ioctl(&kbd, WSKBDIO_SETMODE, &mut data, 0), Ok(true));
            assert!(!kbd.rawkbd.load(Ordering::Relaxed));
        }

        // the bell: nothing hooked up yet is not an error
        arg(
            &mut data,
            &WskbdBellData {
                which: 7,
                pitch: 1500,
                period: 100,
                volume: 50,
            },
        );
        assert_eq!(
            hidkbd_ioctl(&kbd, WSKBDIO_COMPLEXBELL, &mut data, 0),
            Ok(true)
        );
        let before = BELLS.load(Ordering::Relaxed);
        let a = MArc::new(M_DEVBUF, M_WAITOK, 0x1234usize).expect("arg");
        hidkbd_hookup_bell(test_bell, MArc::erase(a));
        let b = MArc::new(M_DEVBUF, M_WAITOK, 0usize).expect("arg");
        hidkbd_hookup_bell(other_bell, MArc::erase(b));
        assert_eq!(
            hidkbd_ioctl(&kbd, WSKBDIO_COMPLEXBELL, &mut data, 0),
            Ok(true)
        );
        assert_eq!(BELLS.load(Ordering::Relaxed), before + 1);
        assert_eq!(BELL_ARG.load(Ordering::Relaxed), 0x1234);

        // not ours: wskbd goes on
        assert_eq!(hidkbd_ioctl(&kbd, _io(b'W', 99), &mut data, 0), Ok(false));
        hidkbd_test_reset();
    }

    #[test]
    fn translation_tables() {
        assert_eq!(hidkbd_translate(&APPLE_FN_TRANS, 82), 75, "up -> page up");
        assert_eq!(hidkbd_translate(&APPLE_FN_TRANS, 4), 0, "not in the table");
        assert_eq!(hidkbd_translate(&APPLE_ISO_TRANS, 53), 100);
        assert_eq!(hidkbd_translate(&APPLE_ISO_TRANS, 100), 53);
        assert_eq!(hidkbd_translate(&[], 53), 0);
        assert_eq!(APPLE_FN_TRANS.len(), 12);
        assert_eq!(APPLE_TB_TRANS[0], tr(30, 58));
    }

    /// A keyboard that has the key code array at byte 2 of 8 and the Fn key as bit 1 of
    /// byte 1.
    fn apple_kbd() -> Hidkbd {
        let mut kbd = blank();
        kbd.keycodeloc = loc(8, 6, 16);
        kbd.nkeycode = 6;
        kbd.set_fn(loc(1, 1, 9));
        kbd
    }

    #[test]
    fn apple_munging_rewrites_the_key_codes_with_fn_down() {
        let kbd = apple_kbd();

        // Fn up: nothing changes
        let mut r = [0, 0x00, 82, 40, 4, 0, 0, 0];
        hidkbd_apple_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x00, 82, 40, 4, 0, 0, 0]);

        // Fn down: up -> page up, return -> insert, 'a' stays
        let mut r = [0, 0x02, 82, 40, 4, 0, 0, 0];
        hidkbd_apple_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x02, 75, 73, 4, 0, 0, 0]);

        // the number row is the function keys on a Tb keyboard, after the Fn layer
        let mut r = [0, 0x02, 30, 31, 58, 0, 0, 0];
        hidkbd_apple_tb_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x02, 58, 59, 233, 0, 0, 0]);
        let mut r = [0, 0x00, 30, 0, 0, 0, 0, 0];
        hidkbd_apple_tb_munge(&kbd, &mut r);
        assert_eq!(r[2], 30, "Fn up");

        // MacBook Air: F9 is mute with Fn
        let mut r = [0, 0x02, 66, 0, 0, 0, 0, 0];
        hidkbd_apple_mba_munge(&kbd, &mut r);
        assert_eq!(r[2], 127);

        // the ISO layout swaps less and grave whatever Fn says
        let mut r = [0, 0x00, 53, 100, 0, 0, 0, 0];
        hidkbd_apple_iso_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x00, 100, 53, 0, 0, 0, 0]);
        let mut r = [0, 0x02, 53, 82, 0, 0, 0, 0];
        hidkbd_apple_iso_mba_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x02, 100, 75, 0, 0, 0, 0]);
    }

    #[test]
    fn apple_munging_stays_inside_a_short_report() {
        // row 204: the C walks six bytes from byte 2 whatever the report's length
        let kbd = apple_kbd();
        let mut r = [0u8, 0x02, 82, 82];
        hidkbd_apple_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x02, 75, 75]);
        let mut r = [0u8, 0x02];
        hidkbd_apple_munge(&kbd, &mut r);
        assert_eq!(r, [0, 0x02]);
        hidkbd_apple_translate(&kbd, &mut [], &APPLE_FN_TRANS);
    }

    fn rewrite_up_to_down(kbd: &Hidkbd, r: &mut [u8]) {
        hidkbd_apple_translate(kbd, r, &[tr(82, 81)]);
    }

    #[test]
    fn munge_runs_before_decoding() {
        let kbd = kbd_for(QEMU_KBD);
        kbd.set_munge(rewrite_up_to_down);
        assert_eq!(poll(&kbd, &[0, 0, 82, 0, 0, 0, 0, 0]), [(DOWN, 81)]);
    }

    #[test]
    fn the_debounce_quirk_holds_decoding_back_until_the_detach_stops_it() {
        // the debounce arms a timeout: the wheel is global, under its test lock, which goes
        // first (ukbd's console test takes the two as well)
        let _t = crate::time::timeout::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _g = globals();
        testutil::install();
        crate::time::timeout::startup(100, 10_000, 10_000_000);
        let kbd =
            hidkbd_attach::<Kg>("ukbd0", false, HIDKBD_SPUR_BUT_UP, 0, QEMU_KBD).expect("keyboard");
        assert!(kbd.debounce);
        // not polling: the report waits in sc_data, nothing is decoded yet
        hidkbd_input::<Kg>(&kbd, &mut [0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(kbd.state().data.keycode[0], 4);
        assert_eq!(kbd.state().odata.keycode[0], 0);
        assert!(kbd.delay.pending());
        // the timeout decodes it (run by hand, the wheel is not ticking)
        assert!(kbd.delay.del());
        hidkbd_delayed_decode::<Kg>(&MArc::erase(kbd.clone()));
        assert_eq!(kbd.state().odata.keycode[0], 4);
        // while polling there is no holding back
        kbd.set_polling(true);
        hidkbd_input::<Kg>(&kbd, &mut [0, 0, 5, 0, 0, 0, 0, 0]);
        assert_eq!(kbd.npollchar(), 2);
        assert!(!kbd.delay.pending());
        // row 205: a report held back when the keyboard detaches is never decoded
        kbd.set_polling(false);
        hidkbd_input::<Kg>(&kbd, &mut [0, 0, 6, 0, 0, 0, 0, 0]);
        assert!(kbd.delay.pending());
        assert_eq!(hidkbd_detach("ukbd0", &kbd, 0), Ok(()));
        assert!(!kbd.delay.pending());
        // and the timeout's handle to the keyboard is gone with it
        assert_eq!(MArc::count(&kbd), 1);
    }

    #[test]
    fn odd_descriptors_are_parsed_like_the_c_does() {
        // 200 one-bit variable keys: capped at MAXVARS
        let d: &[u8] = &[
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0xc7, 0x75, 0x01,
            0x95, 0xc8, 0x81, 0x02, 0xc0,
        ];
        let kbd = kbd_for(d);
        assert_eq!(kbd.vars().len(), MAXVARS);
        assert_eq!(kbd.keycodes().1, 0);
        assert_eq!(kbd.vars()[127].mask, 1 << 7);
        assert_eq!(kbd.vars()[9].key, 9);

        // row 203: a variable key that is not one bit wide is skipped but still counted: its
        // slot stays zero (mask 0), which never produces an event
        let d: &[u8] = &[
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe0, 0x75, 0x01,
            0x95, 0x01, 0x81, 0x02, 0x19, 0xe1, 0x29, 0xe1, 0x75, 0x02, 0x81, 0x02, 0xc0,
        ];
        let kbd = kbd_for(d);
        assert_eq!(kbd.vars().len(), 2);
        assert_eq!(kbd.vars()[0].key, 0xe0);
        assert_eq!(kbd.vars()[1], HidkbdVariable::default());
        assert_eq!(poll(&kbd, &[0xff]), [(DOWN, 0xe0)]);

        // an array that is not 8 bits wide, one off a byte boundary, a second array and more
        // than MAXKEYCODE codes: only the first byte-aligned 8-bit array counts, capped at 6
        let d: &[u8] = &[
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff, 0x75, 0x04,
            0x95, 0x02, 0x81, 0x00, // 4-bit array: skipped
            0x75, 0x01, 0x95, 0x01, 0x81,
            0x01, // constant bit: shifts the next array off the byte
            0x75, 0x08, 0x95, 0x02, 0x81, 0x00, // array at bit 9: skipped
            0x95, 0x08, 0x81, 0x00, // 8 key codes at bit 25: also off a byte
            0xc0,
        ];
        let mut kbd = blank();
        assert_eq!(
            hidkbd_parse_desc(&mut kbd, 0, d),
            Err("no usable key codes array")
        );
        let d: &[u8] = &[
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff, 0x75, 0x08,
            0x95, 0x08, 0x81, 0x00, 0x95, 0x02, 0x81, 0x00, 0xc0,
        ];
        let kbd = kbd_for(d);
        assert_eq!(kbd.keycodes(), (loc(8, 8, 0), 6));
    }

    #[test]
    fn the_keymap_offered_is_the_usb_layouts() {
        use sysdefs::dev::wscons::ksym::KB_US;
        assert_eq!(UKBD_KEYDESCTAB[0].name, KB_US);
    }
}
/* </TESTS> */

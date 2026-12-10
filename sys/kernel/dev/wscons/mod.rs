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
/* </LICENSES> */

/* <CODE> */
//! The workstation console in the kernel: OpenBSD's `sys/dev/wscons/`, as it moves (N7.9b):
//! the event queue of the keyboard, mouse and mux drivers (`wsevent`, N7.9b1) and the terminal
//! emulators, uncalled until the image flips to them at N7.9b5 (`wsemul`, `wsemul_dumb`,
//! `wsemul_vt100` and its commands, character sets and keys, N7.9b2), the mux of the event
//! sources (`wsmux`, N7.9b3), the display and its screens (`wsdisplay`, N7.9b3), the USL
//! screen-switching compat (`wsdisplay_compat_usl`, N7.9b3) and the mouse with its input
//! processing and touchpad support (`wsmouse`, `wsmouseinput`, `wstpad`, N7.9b4b).

pub mod wsdisplay;
#[cfg(feature = "wsdisplay_compat_usl")]
pub mod wsdisplay_compat_usl;
pub mod wsemul;
pub mod wsemul_dumb;
pub mod wsemul_vt100;
pub mod wsemul_vt100_chars;
pub mod wsemul_vt100_keys;
pub mod wsemul_vt100_subr;
pub mod wsevent;
pub mod wskbd;
pub mod wskbdraw;
pub mod wskbdutil;
pub mod wsmouse;
pub mod wsmouseinput;
pub mod wsmux;
pub mod wstpad;

#[cfg(test)]
mod testutil;
/* </CODE> */

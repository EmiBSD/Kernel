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
//! The USB stack: OpenBSD `sys/dev/usb/`.
//!
//! The stack is the kernel's (`kernel::dev::usb`: usb(4), uhub(4), the host controllers and
//! every class driver, N7.10); the device switch's rows are the drivers' own roles
//! (`sys::specdev`) and `cfdata[]`'s names are in `dev::cfdrivers` (N8.8b). What is left here
//! are the old paths of the kernel's header modules.

pub use kernel::dev::usb::usb_quirks; // moved into the kernel (N7.10a.d)
pub use kernel::dev::usb::usbdevs;
pub use kernel::dev::usb::usbpcap;
pub use sysdefs::dev::usb::usbcdc; // moved into the kernel (N7.10a.d)
pub use sysdefs::dev::usb::usbhid; // moved into the kernel (N7.10a.d)
/* </CODE> */

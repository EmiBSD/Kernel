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
//! The machine-independent core is the kernel's since N7.10a (`kernel::dev::usb`: usb(4),
//! uhub(4), the driver interface, enumeration, DMA memory, and xhci(4)); the class drivers
//! still here (`umass`, `ugen`, `ucom`, `uftdi`, `cdce`, `uaudio`) reach it through the
//! legacy edge `usb_native`, re-exported under LZ's module names (`usbdi`, `usbdivar`,
//! `usbdi_util`, `usb_subr`, `usb_mem`); `usb` keeps the wire definitions' byte views and
//! `/dev/usb*`'s device switch entries. uhidev(4) and its children (`uhid`, `ukbd`, `ums`,
//! `uwacom`) are the kernel's since N7.10b; their modules here hold only what the device
//! switch and `cfdata[]` name.
//! ucom(4) and uftdi(4) are the kernel's since N7.10e (`kernel::dev::usb::{ucom, uftdi}`, with
//! `ucomvar` and `uftdireg`); `ucom` and `uftdi` here are the same kind of shim.
//!
//! The host controllers are the kernel's: xhci(4) since the flip, ehci(4), ohci(4) and
//! uhci(4) since N7.10a.e/o/u (`kernel::dev::usb::{ehci, ohci, uhci}`).

pub mod if_cdce;
pub mod if_cdcereg;
pub mod uaudio;
#[forbid(unsafe_code)]
pub mod ucom;
#[forbid(unsafe_code)]
pub mod uftdi;
pub mod ugen;
#[forbid(unsafe_code)]
pub mod uhid;
#[forbid(unsafe_code)]
pub mod ukbd;
pub mod umass;
#[forbid(unsafe_code)]
pub mod umass_quirks;
pub mod umass_scsi;
pub mod umassvar;
#[forbid(unsafe_code)]
pub mod ums;
#[allow(clippy::module_inception)] // OpenBSD's layout: sys/dev/usb/usb.c
pub mod usb;
pub use kernel::dev::usb::usb_quirks; // moved into the kernel (N7.10a.d)
pub mod usb_native;
pub use kernel::dev::usb::usbdevs;
pub use kernel::dev::usb::usbpcap;
pub use sysdefs::dev::usb::usbcdc; // moved into the kernel (N7.10a.d)
pub use sysdefs::dev::usb::usbhid; // moved into the kernel (N7.10a.d)
// The legacy edge under LZ's names of the core it stands for (N7.10a flip; scaffolding,
// docs/SCAFFOLDING.md, until the last class driver moves).
pub use usb_native as usb_mem;
pub use usb_native as usb_subr;
pub use usb_native as usbdi;
pub use usb_native as usbdi_util;
pub use usb_native as usbdivar;
#[forbid(unsafe_code)]
pub mod uwacom;
/* </CODE> */

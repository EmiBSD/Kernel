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
//! The USB stack in the kernel: OpenBSD's `sys/dev/usb/` (N7.10a). The data first (N7.10a.d):
//! `usb_quirks` (the quirk table), `usbdevs` (the vendor and product ids) and `usbpcap` (the
//! capture header), moved as LZ has them; `bsd`'s `dev::usb` re-exports them under their old
//! paths. The wire structures and the ioctls are `sysdefs::dev::usb`'s. Then the core
//! (N7.10a.c1): `usbdivar` (the bus, device, interface, pipe and transfer, and the two method
//! tables), `usbdi` (pipes, transfers, the completion path, requests), `usbdi_util` (the
//! drivers' standard and class requests), `usb_mem` (the DMA memory of transfers), and the
//! parts of `usb_subr` and `usb` they need. Then (N7.10a.c2) the rest of `usb_subr`, usb(4)'s
//! bus device and task threads (`usb`), and the hub driver, uhub(4) (`uhub`). Then xhci(4)
//! (N7.10a.x): `xhcireg` (the registers and the structures in DMA memory), `xhcivar` (the core,
//! its rings and slots) and `xhci`. Then ehci(4) (N7.10a.e): `ehcireg`, `ehcivar` (the core,
//! its descriptors' arenas) and `ehci`. Then ohci(4) (N7.10a.o): `ohcireg`, `ohcivar` (the
//! core, its descriptor records and schedule) and `ohci`. Then uhci(4) (N7.10a.u): `uhcireg`
//! (the registers and the descriptors in DMA memory), `uhcivar` (the core, its descriptors
//! and schedule) and `uhci`. Then the HID drivers (N7.10b): uhidev(4) (`uhidev`) and its
//! children over `dev::hid`: uhid(4) (`uhid`, with the report descriptors of `uhid_rdesc`),
//! ukbd(4) (`ukbd`, with its keymaps, `ukbdmap`), ums(4) (`ums`) and uwacom(4) (`uwacom`).
//! Then umass(4) (N7.10c): `umassvar` (the softc and the wire structures), `umass_quirks`,
//! `umass` (the driver and its two wire protocols) and `umass_scsi` (its SCSI adapter).
//! Then the serial ports (N7.10e): ucom(4) (`ucom`, with what its parents hand it, `ucomvar`)
//! and its parent uftdi(4) (`uftdi`, with the chip's requests, `uftdireg`).
//! Then (N7.10e) the generic driver, ugen(4) (`ugen`), and cdce(4), the CDC Ethernet
//! adapters (`if_cdce`, `if_cdcereg`).
//! Then the audio class driver, uaudio(4) (`uaudio`, N7.10d), over `dev::audio`.

pub mod ehci;
pub mod ehcireg;
pub mod ehcivar;
pub mod if_cdce;
pub mod if_cdcereg;
pub mod ohci;
pub mod ohcireg;
pub mod ohcivar;
pub mod uaudio;
pub mod ucom;
pub mod ucomvar;
pub mod uftdi;
pub mod uftdireg;
pub mod ugen;
pub mod uhci;
pub mod uhcireg;
pub mod uhcivar;
pub mod uhid;
pub mod uhid_rdesc;
pub mod uhidev;
pub mod uhub;
pub mod ukbd;
#[rustfmt::skip] // generated from the C, licence block verbatim (a trailing blank included)
pub mod ukbdmap;
pub mod umass;
pub mod umass_quirks;
pub mod umass_scsi;
pub mod umassvar;
pub mod ums;
#[allow(clippy::module_inception)] // OpenBSD's sys/dev/usb/usb.c
pub mod usb;
pub mod usb_mem;
pub mod usb_quirks;
pub mod usb_subr;
pub mod usbdevs;
#[rustfmt::skip] // its licence zone keeps a C notice's trailing space
pub mod usbdevs_data;
pub mod usbdi;
pub mod usbdi_util;
pub mod usbdivar;
pub mod usbpcap;
pub mod uwacom;
pub mod xhci;
pub mod xhcireg;
pub mod xhcivar;
/* </CODE> */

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
//! USB device support (`usb_subr.c`): the delays, the descriptor search and parse that give
//! an interface its setting, the pipes' set-up and the address request (N7.10a.c1); the
//! strings and the line a device attaches with, the port reset, the configuration, the
//! enumeration of a new device and the attachment of its drivers, what `USB_DEVICEINFO`
//! answers, and the device's release (N7.10a.c2).
//!
//! Upstream: sys/dev/usb/usb_subr.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb_subr.rs@e8249449d905
//!
//! ## Deviations
//! - Row 110 of `docs/OPENBSD_BUGS.md`: the C's `usbd_fill_iface_data` overwrites the
//!   interface's `idesc`, `altindex` and `endpoints` before it parses the new setting, so a
//!   failed `usbd_set_interface` leaves the interface on the new descriptor with no endpoints
//!   (and the old array leaked); a later `usbd_open_pipe` then indexes the NULL array. Here
//!   the setting is made whole aside and swapped in on success only ([`usbd_fill_iface`]).
//! - Row 112: `usbd_setup_pipe` counts the endpoint's pipe before the controller's
//!   `open_pipe` and keeps the count when it fails, so an exclusive open of that endpoint
//!   answers `USBD_IN_USE` for ever; here the count is given back.
//! - Row 113: `usbd_parse_idesc` reads a descriptor's type, an endpoint descriptor and its
//!   companion at the walk's position without checking that their bytes lie before the
//!   configuration's end (a final descriptor shorter than its structure is read, and an
//!   endpoint's packet size written, past it). Here a byte past the end reads as 0 and an
//!   endpoint or companion that does not fit fails the parse or is not taken.
//! - Row 117: `usbd_get_string` stops at the buffer's length and writes the NUL after it, one
//!   byte past the buffer when the string fills it; here the string is cut one byte shorter.
//!   `usbd_cache_devinfo`'s buffers (127 bytes, at most 126 characters) never reach it.
//! - Row 118: `usbd_set_config_no` answers the normal completion, configuring nothing, when
//!   a descriptor the device sends is not a configuration descriptor; here `USBD_INVAL`.
//! - Row 119: `usbd_set_config_index` reads the header of the full configuration descriptor
//!   (type, attributes, power, interfaces) from an allocation of `wTotalLength` bytes, past
//!   it when that is shorter than the header; here a byte past the end reads as 0 (under two
//!   bytes the descriptor is refused, a longer one asks no power and has no interface).
//! - Row 120: `usbd_probe_and_attach` frees the array `uaa.ifaces` points at before the
//!   generic attach, which is handed the dangling pointer; here the attach arguments hold the
//!   configuration the device is in, counted.
//! - Row 121: `usbd_new_device` answers `usbd_cache_devinfo`'s errno (`ENOMEM`, 12) as a
//!   `usbd_status` (12 is `USBD_TOO_DEEP`); here `USBD_NOMEM`.
//! - `USB_DEBUG` is not in GENERIC: the `DPRINTF`s and its power-source check of
//!   `usbd_set_config_index` are absent, and `usbd_probe_and_attach` prints its non-debug
//!   message, as without the option.
//! - `usbd_errstr` answers the number only for `USBD_ERROR_MAX`, the one value past the
//!   names (`"19"`), without the C's `static char buffer[5]`, as LZ.
//! - Where the C dereferences a NULL that cannot occur on a working bus (the missing parent
//!   hub of a root hub in `usbd_new_device`'s retry resets, a device without a power source
//!   in the power check), the step is skipped or the budget is 0 mA, as LZ.
//! - `usbd_detach` answers the first `config_detach` error (the C ORs the errnos); the device
//!   is freed only when every driver detached, as in C.
//!
//! ## Redesign
//! - N7.10a.c1 writes these functions beside `bsd`'s copy, for `usbdi.rs`; c2 writes the rest
//!   of the file here.
//! - The descriptor walks run over the configuration's atomic bytes by offset (`cdesc_at`),
//!   and answer offsets: `usbd_find_idesc` and `usbd_find_edesc` return where the descriptor
//!   lies, `usbd_parse_idesc` the endpoints it made (each its own counted record with a copy of
//!   its descriptors, `usbdivar.rs`), so the caller swaps them in whole.
//! - `usbd_setup_pipe` returns the pipe (`Result`), the controller's methods set on it once
//!   `open_pipe` made them.
//! - A configuration is made whole aside and installed at once (`UsbdConfig`, its bytes and
//!   its interfaces); the old one is dropped first, as the C frees it, and a failure filling
//!   an interface leaves the new one installed, as in C. `usbd_free_iface_data` is gone: an
//!   interface's endpoints go with its setting.
//! - The device's strings are its own counted arrays (`DeviceStrings`); the C's `char *` and
//!   `size_t` pairs are byte slices holding a C string, written by one `snprintf` chain
//!   (`CBuf`), so `usbd_devinfo`, `usbd_printBCD` and the strings never write past them.
//! - `usbd_get_string_desc` answers the length or the status (`Result`), `usbd_get_string`
//!   `bool` (the C's `buf` or NULL), `usbd_getnewaddr` `Option` (the C's -1),
//!   `usbd_get_routestring` and `usbd_get_location` `Option`, `usbd_get_cdesc` an owned copy
//!   (the C's `M_TEMP` buffer and `*lenp`), `usbd_cache_devinfo` and `usbd_reset_port`
//!   `Result` (`ENOMEM`; `EIO`, `ETIMEDOUT`).
//! - `usbd_probe_and_attach` hands `config_found` typed arguments ([`UsbAttachArg`]) that own
//!   what they name (the device and the configuration, counted); `dev->subdevs` holds the
//!   drivers' nodes, counted, and the static `cookie` is a counter.
//! - `usb_free_device` lets go what the device holds (its default pipe closed, its
//!   configuration, its drivers, its strings, its links up the tree) and frees its address;
//!   the device goes with its last handle. It is where the cycles through a device (its
//!   pipe, its interfaces) are broken.
//! - `usbd_new_device`'s `goto fail` steps are one function (`usbd_new_device_enum`) whose
//!   error the caller answers after freeing the device.

use core::fmt;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use alloc::vec::Vec;
use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::sync::sleep::{PRIBIO, cold, tsleep_nsec};
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UC_BUS_POWERED, UC_SELF_POWERED, UDESC_CONFIG, UDESC_DEVICE, UDESC_ENDPOINT,
    UDESC_ENDPOINT_SS_COMP, UDESC_INTERFACE, UDESC_STRING, UDS_SELF_POWERED, UE_BULK, UE_CONTROL,
    UHD_PWR_INDIVIDUAL, UHF_C_PORT_RESET, UHF_PORT_DISOWN_TO_1_1, UHF_PORT_RESET, UPS_C_PORT_RESET,
    UPS_CURRENT_CONNECT_STATUS, UR_GET_DESCRIPTOR, UR_SET_ADDRESS, UR_SET_CONFIG,
    USB_2_MAX_BULK_PACKET, USB_2_MAX_CTRL_PACKET, USB_CONFIG_DESCRIPTOR_SIZE, USB_CONTROL_ENDPOINT,
    USB_CURRENT_CONFIG_INDEX, USB_DEVICE_DESCRIPTOR_SIZE, USB_ENDPOINT_DESCRIPTOR_SIZE,
    USB_HUB_DESCRIPTOR_SIZE, USB_LANGUAGE_TABLE, USB_MAX_DEVICES, USB_MAX_IPACKET,
    USB_MAX_STRING_LEN, USB_MIN_POWER, USB_PORT_RESET_DELAY, USB_PORT_RESET_RECOVERY,
    USB_SET_ADDRESS_SETTLE, USB_SPEED_FULL, USB_SPEED_HIGH, USB_SPEED_LOW, USB_SPEED_SUPER,
    USB_START_ADDR, USB_UNCONFIG_INDEX, USB_UNCONFIG_NO, USBD_SHORT_XFER_OK, UT_READ_CLASS_DEVICE,
    UT_READ_DEVICE, UT_WRITE_DEVICE, UsbConfigDescriptor, UsbDeviceDescriptor, UsbDeviceInfo,
    UsbDeviceRequest, UsbEndpointDescriptor, UsbEndpointSsCompDescriptor, UsbHubDescriptor,
    UsbInterfaceDescriptor, UsbPortStatus, UsbStatus, UsbStringDescriptor, ue_get_xfertype, ugetw,
    usetw, usetw2,
};

use crate::assert::kpanic;
use crate::base::log::snprintf;
use crate::base::prf::{Str, printf};
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::device::{Aux, DETACH_FORCE, DevRef, QUIET, UNCONF};
use crate::dev::usb::usb::USBPALOCK;
use crate::dev::usb::usb_quirks::{
    UQ_BUS_POWERED, UQ_EHCI_NEEDTO_DISOWN, UQ_NO_STRINGS, UQ_POWER_CLAIM, UQ_SWAP_UNICODE,
    usbd_find_quirk,
};
use crate::dev::usb::usbdevs_data::{usb_known_product, usb_known_vendor};
use crate::dev::usb::usbdi::{
    DEVINFOSIZE, USBD_DEFAULT_INTERVAL, USBD_DEFAULT_TIMEOUT, USBD_ERROR_MAX, USBD_INVAL,
    USBD_NO_ADDR, USBD_NO_POWER, USBD_NOMEM, USBD_NORMAL_COMPLETION, USBD_SET_ADDR_FAILED,
    USBD_SHORT_XFER, USBD_TIMEOUT, UsbAttachArg, UsbdStatus, usbd_claim_iface, usbd_close_pipe,
    usbd_deactivate, usbd_do_request, usbd_do_request_flags, usbd_get_config_descriptor,
    usbd_iface_claimed, usbd_is_dying,
};
use crate::dev::usb::usbdi_util::{
    usbd_clear_port_feature, usbd_get_desc, usbd_get_device_status, usbd_get_port_status,
    usbd_set_port_feature,
};
use crate::dev::usb::usbdivar::{
    BusRef, DeviceRef, EndpointRef, IfaceAlt, IfaceRef, M_USB, PipeRef, PortRef,
    UHUB_UNK_CONFIGURATION, UHUB_UNK_INTERFACE, USBD_NOLANG, USBREV_2_0, UsbdBus, UsbdConfig,
    UsbdDevice, UsbdEndpoint, UsbdInterface, UsbdPipe, cdesc_at, cdesc_copy, cdesc_put,
};
use crate::time::clock::delay;

/// `usbd_error_strs`: the statuses' names, by value.
const USBD_ERROR_STRS: [&str; 20] = [
    "NORMAL_COMPLETION",
    "IN_PROGRESS",
    "PENDING_REQUESTS",
    "NOT_STARTED",
    "INVAL",
    "NOMEM",
    "CANCELLED",
    "BAD_ADDRESS",
    "IN_USE",
    "NO_ADDR",
    "SET_ADDR_FAILED",
    "NO_POWER",
    "TOO_DEEP",
    "IOERROR",
    "NOT_CONFIGURED",
    "TIMEOUT",
    "SHORT_XFER",
    "STALLED",
    "INTERRUPTED",
    "XXX",
];

/// `usbd_errstr`: the name of `err`; `USBD_ERROR_MAX`, the one value past the names the C
/// prints, is its number.
pub fn usbd_errstr(err: UsbdStatus) -> &'static str {
    if (err as usize) < (USBD_ERROR_MAX as usize) {
        USBD_ERROR_STRS[err as usize]
    } else {
        "19"
    }
}

/// The bytes of the C string in `b`: up to its first NUL, all of `b` without one.
pub fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

/// A chain of C `snprintf`s into one buffer (`cp += strlen(cp)` between them): each piece
/// written after the last, cut to what fits with its NUL; the buffer always holds a string.
struct CBuf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> CBuf<'a> {
    /// The empty string in `buf`.
    fn new(buf: &'a mut [u8]) -> Self {
        if let Some(b) = buf.first_mut() {
            *b = 0;
        }
        CBuf { buf, len: 0 }
    }

    /// `snprintf(cp, base + len - cp, ...)`, then `cp += strlen(cp)`.
    fn put(&mut self, args: fmt::Arguments<'_>) {
        let rest = &mut self.buf[self.len..];
        let Some(room) = rest.len().checked_sub(1) else {
            return;
        };
        let w = snprintf(rest, args).min(room);
        rest[w] = 0;
        self.len += w;
    }
}

/// The size of a string descriptor, `sizeof(usb_string_descriptor_t)`.
const STRING_DESC_SIZE: usize = core::mem::size_of::<UsbStringDescriptor>();

/// `usbd_get_string_desc`: string descriptor `sindex` in language `langid` into `sdesc` (its
/// length and type first, then the whole of it); the length the device sent, or the request's
/// status (`USBD_SHORT_XFER` when the first answer holds no length and type).
pub fn usbd_get_string_desc(
    dev: &DeviceRef,
    sindex: i32,
    langid: i32,
    sdesc: &mut UsbStringDescriptor,
) -> Result<usize, UsbdStatus> {
    let mut buf = [0u8; STRING_DESC_SIZE];
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_READ_DEVICE,
        bRequest: UR_GET_DESCRIPTOR,
        ..UsbDeviceRequest::default()
    };
    usetw2(&mut req.wValue, UDESC_STRING, sindex as u8);
    usetw(&mut req.wIndex, langid as u16);
    // size and descriptor type first
    usetw(&mut req.wLength, 2);
    let mut actlen = 0i32;
    let err = usbd_do_request_flags(
        dev,
        &req,
        &mut buf,
        USBD_SHORT_XFER_OK,
        Some(&mut actlen),
        USBD_DEFAULT_TIMEOUT,
    );
    if err.is_err() {
        return Err(err);
    }
    if actlen < 2 {
        return Err(USBD_SHORT_XFER);
    }

    // the whole string
    let len = usize::from(buf[0]).min(STRING_DESC_SIZE);
    usetw(&mut req.wLength, len as u16);
    let err = usbd_do_request_flags(
        dev,
        &req,
        &mut buf,
        USBD_SHORT_XFER_OK,
        Some(&mut actlen),
        USBD_DEFAULT_TIMEOUT,
    );
    if err.is_err() {
        return Err(err);
    }
    if let Some(d) = hal::mem::pod::at::<UsbStringDescriptor>(&buf, 0) {
        *sdesc = d;
    }
    Ok(usize::try_from(actlen).unwrap_or(0))
}

/// `usbd_get_string`: string `si` of the device in its language (the first of its language
/// table, asked once, English when it has none) into `buf` as a C string, each UTF-16 unit
/// outside Latin-1 a `?` (a unit of the high byte alone that byte, for a device with
/// `UQ_SWAP_UNICODE`); `false` (the C's NULL) for string 0, a device without strings, or a
/// failed request. The string is cut to `buf`'s length less its NUL (row 117).
pub fn usbd_get_string(dev: &DeviceRef, si: i32, buf: &mut [u8]) -> bool {
    let swap = dev.quirks().uq_flags & UQ_SWAP_UNICODE != 0;
    if si == 0 || dev.quirks().uq_flags & UQ_NO_STRINGS != 0 {
        return false;
    }
    let mut us = UsbStringDescriptor {
        bLength: 0,
        bDescriptorType: 0,
        bString: [[0; 2]; 126],
    };
    if dev.langid.get() == USBD_NOLANG {
        // Set up default language
        match usbd_get_string_desc(dev, USB_LANGUAGE_TABLE, 0, &mut us) {
            // Pick the first language as the default.
            Ok(size) if size >= 4 => dev.langid.set(i32::from(ugetw(us.bString[0]))),
            // Well, just pick English then
            _ => dev.langid.set(0),
        }
    }
    let Ok(size) = usbd_get_string_desc(dev, si, dev.langid.get(), &mut us) else {
        return false;
    };
    let n = (size / 2).saturating_sub(1).min(us.bString.len());
    let room = buf.len().saturating_sub(1);
    let mut s = 0;
    for w in us.bString[..n].iter().take(room) {
        let c = ugetw(*w);
        // Convert from Unicode, handle buggy strings.
        buf[s] = if c & 0xff00 == 0 {
            c as u8
        } else if c.trailing_zeros() >= 8 && swap {
            (c >> 8) as u8
        } else {
            b'?'
        };
        s += 1;
    }
    if let Some(b) = buf.get_mut(s) {
        *b = 0;
    }
    true
}

/// `usbd_trim_spaces`: the C string in `p` without its leading spaces and its trailing spaces
/// and newlines.
fn usbd_trim_spaces(p: &mut [u8]) {
    let len = cstr(p).len();
    // skip leading spaces
    let start = p[..len].iter().position(|&c| c != b' ').unwrap_or(len);
    p.copy_within(start..len, 0);
    let n = len - start;
    // remember last non-space
    let e = p[..n]
        .iter()
        .rposition(|&c| c != b' ' && c != b'\n')
        .map_or(0, |i| i + 1);
    // kill trailing spaces
    if let Some(b) = p.get_mut(e) {
        *b = 0;
    }
}

/// A string of `USB_MAX_STRING_LEN` bytes, empty (`malloc(USB_MAX_STRING_LEN, M_USB,
/// M_NOWAIT)`).
fn usb_string_alloc() -> Option<MArray<u8>> {
    MArray::new(M_USB, M_NOWAIT, USB_MAX_STRING_LEN, |_| 0)
}

/// `usbd_cache_devinfo`: the device's serial number, vendor and product strings read and
/// kept; a vendor or product the device does not name is the one `option USBVERBOSE`'s
/// tables give its ids ([`usb_known_vendor`], [`usb_known_product`]: `usbdevs_data.h`, the
/// first entry, cut to the buffer), else its number (`vendor 0x%04x`, `product 0x%04x`).
/// `ENOMEM` when a string cannot be had; those made before stay with the device, as the C's.
pub fn usbd_cache_devinfo(dev: &DeviceRef) -> Result<(), Errno> {
    let udd = dev.ddesc();

    let mut serial = usb_string_alloc().ok_or(Errno::ENOMEM)?;
    if usbd_get_string(dev, i32::from(udd.iSerialNumber), &mut serial) {
        usbd_trim_spaces(&mut serial);
        dev.strings.lock().serial = Some(serial);
    }

    let mut vendor = usb_string_alloc().ok_or(Errno::ENOMEM)?;
    if usbd_get_string(dev, i32::from(udd.iManufacturer), &mut vendor) {
        usbd_trim_spaces(&mut vendor);
    } else {
        vendor[0] = 0;
    }
    if cstr(&vendor).is_empty() {
        match usb_known_vendor(ugetw(udd.idVendor)) {
            Some(name) => {
                let _ = strlcpy(&mut vendor, name.as_bytes());
            }
            None => {
                CBuf::new(&mut vendor).put(format_args!("vendor 0x{:04x}", ugetw(udd.idVendor)));
            }
        }
    }
    dev.strings.lock().vendor = Some(vendor);

    let mut product = usb_string_alloc().ok_or(Errno::ENOMEM)?;
    if usbd_get_string(dev, i32::from(udd.iProduct), &mut product) {
        usbd_trim_spaces(&mut product);
    } else {
        product[0] = 0;
    }
    if cstr(&product).is_empty() {
        match usb_known_product(ugetw(udd.idVendor), ugetw(udd.idProduct)) {
            Some(name) => {
                let _ = strlcpy(&mut product, name.as_bytes());
            }
            None => {
                CBuf::new(&mut product).put(format_args!("product 0x{:04x}", ugetw(udd.idProduct)));
            }
        }
    }
    dev.strings.lock().product = Some(product);

    Ok(())
}

/// `usbd_printBCD`: `bcd` as `major.minor` (`%x.%02x`) into `cp`; the length written (what
/// fits before the NUL).
#[allow(non_snake_case)] // the C's name, which LZ kept
pub fn usbd_printBCD(cp: &mut [u8], bcd: i32) -> usize {
    let mut b = CBuf::new(cp);
    b.put(format_args!("{:x}.{:02x}", bcd >> 8, bcd & 0xff));
    b.len
}

/// `usbd_devinfo`: the line a device attaches with, `"vendor product", class c/s rev
/// usb/dev addr n` (the class only with `showclass`), into `base` as a C string.
pub fn usbd_devinfo(dev: &UsbdDevice, showclass: bool, base: &mut [u8]) {
    let udd = dev.ddesc();
    let mut cp = CBuf::new(base);
    {
        let st = dev.strings.lock();
        cp.put(format_args!(
            "\"{} {}\"",
            Str(st.vendor.as_deref().unwrap_or(&[])),
            Str(st.product.as_deref().unwrap_or(&[]))
        ));
    }
    if showclass {
        cp.put(format_args!(
            ", class {}/{}",
            udd.bDeviceClass, udd.bDeviceSubClass
        ));
    }
    let bcd_usb = i32::from(ugetw(udd.bcdUSB));
    let bcd_device = i32::from(ugetw(udd.bcdDevice));
    cp.put(format_args!(" rev "));
    let l = cp.len;
    cp.len += usbd_printBCD(&mut cp.buf[l..], bcd_usb);
    cp.put(format_args!("/"));
    let l = cp.len;
    cp.len += usbd_printBCD(&mut cp.buf[l..], bcd_device);
    cp.put(format_args!(" addr {}", dev.address.get()));
}

/// The wait channel of `usb_delay_ms`'s sleep (`static int usb_delay_wchan`).
static USB_DELAY_WCHAN: u8 = 0;

/// `usb_delay_ms`: a busy wait of `ms + 1` ms while the bus polls or the system is cold, a
/// sleep of `ms` ms otherwise.
pub fn usb_delay_ms(bus: &UsbdBus, ms: u32) {
    if bus.use_polling.get() != 0 || cold() {
        delay(ms.saturating_add(1).saturating_mul(1000));
    } else {
        let _ = tsleep_nsec(
            core::ptr::from_ref(&USB_DELAY_WCHAN),
            PRIBIO,
            "usbdly",
            u64::from(ms) * 1_000_000,
        );
    }
}

/// `usbd_delay_ms`: [`usb_delay_ms`] on the device's bus, nothing for a device going away.
pub fn usbd_delay_ms(dev: &UsbdDevice, ms: u32) {
    if usbd_is_dying(dev) {
        return;
    }
    usb_delay_ms(dev.bus(), ms);
}

/// `usbd_port_disown_to_1_1`: port `port` of hub `dev` handed to the companion controller
/// (`UHF_PORT_DISOWN_TO_1_1`), then its reset awaited (ten times the reset delay at most);
/// `USBD_TIMEOUT` when it does not end, the normal completion when the device went away.
pub fn usbd_port_disown_to_1_1(dev: &DeviceRef, port: i32) -> UsbdStatus {
    let err = usbd_set_port_feature(dev, port, UHF_PORT_DISOWN_TO_1_1);
    if err.is_err() {
        return err;
    }
    let mut ps = UsbPortStatus::default();
    let mut n = 10;
    loop {
        // Wait for device to recover from reset.
        usbd_delay_ms(dev, USB_PORT_RESET_DELAY);
        let err = usbd_get_port_status(dev, port, &mut ps);
        if err.is_err() {
            return err;
        }
        // If the device disappeared, just give up.
        if ugetw(ps.wPortStatus) & UPS_CURRENT_CONNECT_STATUS == 0 {
            return USBD_NORMAL_COMPLETION;
        }
        // The C's `while (!(change & UPS_C_PORT_RESET) && --n > 0)`: the change ends the
        // wait before the count is taken, so a change seen on the tenth read is a success.
        if ugetw(ps.wPortChange) & UPS_C_PORT_RESET != 0 {
            break;
        }
        n -= 1;
        if n == 0 {
            break;
        }
    }
    if n == 0 {
        return USBD_TIMEOUT;
    }
    USBD_NORMAL_COMPLETION
}

/// `usbd_reset_port`: port `port` of hub `dev` reset (`UHF_PORT_RESET`), the end of the reset
/// awaited (ten times the reset delay at most) and its change cleared, then the recovery time;
/// `EIO` when a request fails, `ETIMEDOUT` when the reset did not end. A device gone from the
/// port ends the wait with success, as the C's.
pub fn usbd_reset_port(dev: &DeviceRef, port: i32) -> Result<(), Errno> {
    if usbd_set_port_feature(dev, port, UHF_PORT_RESET).is_err() {
        return Err(Errno::EIO);
    }
    let mut ps = UsbPortStatus::default();
    let mut n = 10;
    loop {
        // Wait for device to recover from reset.
        usbd_delay_ms(dev, USB_PORT_RESET_DELAY);
        if usbd_get_port_status(dev, port, &mut ps).is_err() {
            return Err(Errno::EIO);
        }
        // If the device disappeared, just give up.
        if ugetw(ps.wPortStatus) & UPS_CURRENT_CONNECT_STATUS == 0 {
            return Ok(());
        }
        // As in `usbd_port_disown_to_1_1`: the change first, then the count.
        if ugetw(ps.wPortChange) & UPS_C_PORT_RESET != 0 {
            break;
        }
        n -= 1;
        if n == 0 {
            break;
        }
    }

    // Clear port reset even if a timeout occurred.
    if usbd_clear_port_feature(dev, port, UHF_C_PORT_RESET).is_err() {
        return Err(Errno::EIO);
    }

    if n == 0 {
        return Err(Errno::ETIMEDOUT);
    }

    // Wait for the device to recover from reset.
    usbd_delay_ms(dev, USB_PORT_RESET_RECOVERY);
    Ok(())
}

/// The descriptors' end in `cd`: its `wTotalLength`, or the bytes held if fewer.
fn cdesc_end(cd: &[AtomicU8]) -> usize {
    cdesc_at::<UsbConfigDescriptor>(cd, 0)
        .map_or(0, |c| usize::from(ugetw(c.wTotalLength)))
        .min(cd.len())
}

/// Byte `i` of `cd`, 0 past its end.
fn byte(cd: &[AtomicU8], i: usize) -> u8 {
    cd.get(i).map_or(0, |b| b.load(Ordering::Relaxed))
}

/// `usbd_find_idesc`: where the descriptor of alternate setting `altno` of the `ifaceno`th
/// interface lies in `cd` (interfaces counted in order of their first descriptor), `None`
/// when there is none or a descriptor of length 0 comes first.
pub fn usbd_find_idesc(cd: &[AtomicU8], ifaceno: i32, altno: i32) -> Option<usize> {
    let end = cdesc_end(cd);
    let mut p = 0;
    let (mut curidx, mut lastidx, mut curaidx) = (-1i32, -1i32, 0i32);
    while p < end {
        let blen = usize::from(byte(cd, p));
        if blen == 0 {
            // bad descriptor
            break;
        }
        let at = p;
        p += blen;
        if p <= end && byte(cd, at + 1) == UDESC_INTERFACE {
            let num = i32::from(byte(cd, at + 2));
            if num == lastidx {
                curaidx += 1;
            } else {
                lastidx = num;
                curidx += 1;
                curaidx = 0;
            }
            if ifaceno == curidx && altno == curaidx {
                return Some(at);
            }
        }
    }
    None
}

/// `usbd_find_edesc`: where endpoint `endptidx` of that setting lies, `None` past its
/// `bNumEndpoints`, at the next interface or at a descriptor of length 0.
pub fn usbd_find_edesc(cd: &[AtomicU8], ifaceno: i32, altno: i32, endptidx: i32) -> Option<usize> {
    let end = cdesc_end(cd);
    let at = usbd_find_idesc(cd, ifaceno, altno)?;
    let d: UsbInterfaceDescriptor = cdesc_at(&cd[..end], at)?;
    if endptidx >= i32::from(d.bNumEndpoints) {
        // quick exit
        return None;
    }
    let mut curidx = -1;
    let mut p = at + usize::from(d.bLength);
    while p < end {
        let blen = usize::from(byte(cd, p));
        if blen == 0 {
            // bad descriptor
            break;
        }
        let e = p;
        p += blen;
        let ty = byte(cd, e + 1);
        if p <= end && ty == UDESC_INTERFACE {
            return None;
        }
        if p <= end && ty == UDESC_ENDPOINT {
            curidx += 1;
            if curidx == endptidx {
                return Some(e);
            }
        }
    }
    None
}

/// `usbd_fill_iface_data(dev, ifaceno, altno)`: interface `ifaceno` of the device's
/// configuration given alternate setting `altno`.
pub fn usbd_fill_iface_data(dev: &DeviceRef, ifaceno: usize, altno: i32) -> UsbdStatus {
    let (Some(cfg), Some(ifc)) = (dev.cfg(), dev.iface(ifaceno)) else {
        return USBD_INVAL;
    };
    match usbd_fill_iface(dev, cfg.bytes(), &ifc, altno) {
        Ok(()) => USBD_NORMAL_COMPLETION,
        Err(e) => e,
    }
}

/// `usbd_fill_iface_data`'s work on the configuration bytes `cd` (the configuration being
/// made, or the current one): `ifc` given alternate setting `altno` of its interface, with its
/// endpoints parsed, its `priv` cleared; on failure (`USBD_INVAL` with no such setting or a
/// bad descriptor, `USBD_NOMEM`) the interface keeps its setting (row 110).
pub fn usbd_fill_iface(
    dev: &UsbdDevice,
    cd: &[AtomicU8],
    ifc: &IfaceRef,
    altno: i32,
) -> Result<(), UsbdStatus> {
    let Some(at) = usbd_find_idesc(cd, ifc.index, altno) else {
        return Err(USBD_INVAL);
    };
    let Some(idesc) = cdesc_at::<UsbInterfaceDescriptor>(&cd[..cdesc_end(cd)], at) else {
        return Err(USBD_INVAL);
    };
    let endpoints = usbd_parse_idesc(dev, cd, at, &idesc)?;
    let alt = hal::mem::malloc::MArc::new(
        M_USB,
        M_NOWAIT,
        IfaceAlt {
            idesc,
            idesc_off: at,
            altindex: altno,
            endpoints,
        },
    )
    .ok_or(USBD_NOMEM)?;
    let old = ifc.set_alt(alt);
    let old_priv = ifc.priv_.replace(None);
    drop(old);
    drop(old_priv);
    Ok(())
}

/// `usbd_parse_idesc`: the endpoints of the setting whose descriptor `idesc` lies at `at` in
/// `cd`, each with its companion descriptor when one follows it; a high speed device's
/// control and bulk endpoints get the packet size the specification fixes, written back into
/// `cd` (`USB_DEVICE_GET_CDESC` reads it). `USBD_INVAL` for a bad descriptor or a missing
/// endpoint, `USBD_NOMEM` when there is no memory.
pub fn usbd_parse_idesc(
    dev: &UsbdDevice,
    cd: &[AtomicU8],
    at: usize,
    idesc: &UsbInterfaceDescriptor,
) -> Result<Option<MArray<EndpointRef>>, UsbdStatus> {
    let end = cdesc_end(cd);
    let nendpt = usize::from(idesc.bNumEndpoints);
    let mut eps: Vec<EndpointRef> = Vec::new();
    eps.try_reserve(nendpt).map_err(|_| USBD_NOMEM)?;
    let mut p = at + usize::from(idesc.bLength);
    for _ in 0..nendpt {
        while p < end {
            let blen = usize::from(byte(cd, p));
            let ty = byte(cd, p + 1);
            if p + blen <= end && blen != 0 && ty == UDESC_ENDPOINT {
                break;
            }
            if blen == 0 || ty == UDESC_INTERFACE {
                return Err(USBD_INVAL);
            }
            p += blen;
        }
        if p >= end {
            return Err(USBD_INVAL);
        }
        let Some(mut ed) = cdesc_at::<UsbEndpointDescriptor>(&cd[..end], p) else {
            return Err(USBD_INVAL);
        };
        let blen = usize::from(ed.bLength);

        let pp = p + blen;
        let esscd = if pp >= end || byte(cd, pp) == 0 || byte(cd, pp + 1) != UDESC_ENDPOINT_SS_COMP
        {
            None
        } else {
            cdesc_at::<UsbEndpointSsCompDescriptor>(&cd[..end], pp)
        };

        if dev.speed.get() == USB_SPEED_HIGH {
            // Control and bulk endpoints have max packet limits.
            let mps = match ue_get_xfertype(ed.bmAttributes) {
                UE_CONTROL => Some(USB_2_MAX_CTRL_PACKET),
                UE_BULK => Some(USB_2_MAX_BULK_PACKET),
                _ => None,
            };
            if let Some(mps) = mps
                && ugetw(ed.wMaxPacketSize) != mps
            {
                usetw(&mut ed.wMaxPacketSize, mps);
                // Written back in place, as the C's `USETW(ed->wMaxPacketSize, ..)` into the
                // configuration descriptor: the structure fits before `end` (read above), so
                // the write cannot fail.
                cdesc_put(&cd[..end], p, &ed);
            }
        }

        eps.push(UsbdEndpoint::alloc(&ed, esscd).ok_or(USBD_NOMEM)?);
        p += blen;
    }
    if eps.is_empty() {
        return Ok(None);
    }
    MArray::new(M_USB, M_NOWAIT, eps.len(), |i| eps[i].clone())
        .map(Some)
        .ok_or(USBD_NOMEM)
}

/// `usbd_set_config`: `SET_CONFIG(conf)`.
pub fn usbd_set_config(dev: &DeviceRef, conf: i32) -> UsbdStatus {
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_DEVICE,
        bRequest: UR_SET_CONFIG,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, conf as u16);
    usetw(&mut req.wIndex, 0);
    usetw(&mut req.wLength, 0);
    usbd_do_request(dev, &req, &mut [])
}

/// The header of configuration descriptor `index` (`USB_CONFIG_DESCRIPTOR_SIZE` bytes):
/// the request's status on failure.
fn usbd_get_config_header(dev: &DeviceRef, index: i32) -> Result<UsbConfigDescriptor, UsbdStatus> {
    let mut buf = [0u8; USB_CONFIG_DESCRIPTOR_SIZE];
    let err = usbd_get_desc(
        dev,
        i32::from(UDESC_CONFIG),
        index,
        USB_CONFIG_DESCRIPTOR_SIZE as i32,
        &mut buf,
    );
    if err.is_err() {
        return Err(err);
    }
    hal::mem::pod::at::<UsbConfigDescriptor>(&buf, 0).ok_or(USBD_INVAL)
}

/// `usbd_set_config_no`: the configuration whose `bConfigurationValue` is `no` set
/// ([`usbd_set_config_index`]); `USBD_INVAL` when the device has none, or when a descriptor
/// it answers is not a configuration descriptor (row 118: the C answers success there and
/// configures nothing).
pub fn usbd_set_config_no(dev: &DeviceRef, no: i32, msg: bool) -> UsbdStatus {
    // Figure out what config index to use.
    for index in 0..i32::from(dev.ddesc().bNumConfigurations) {
        let cd = match usbd_get_config_header(dev, index) {
            Ok(cd) => cd,
            Err(err) => return err,
        };
        if cd.bDescriptorType != UDESC_CONFIG {
            return USBD_INVAL;
        }
        if i32::from(cd.bConfigurationValue) == no {
            return usbd_set_config_index(dev, index, msg);
        }
    }
    USBD_INVAL
}

/// `usbd_set_config_index`: the device's configuration of index `index` set (the old one
/// dropped first; `USB_UNCONFIG_INDEX` unconfigures it): its descriptor fetched (three tries),
/// the power it asks checked against its port's budget (`msg`: the refusal printed),
/// `SET_CONFIG` sent, then the configuration installed with every interface in its setting
/// 0. As the C's, a failure filling an interface leaves the configuration installed.
pub fn usbd_set_config_index(dev: &DeviceRef, index: i32, msg: bool) -> UsbdStatus {
    // XXX check that all interfaces are idle
    if i32::from(dev.config.get()) != USB_UNCONFIG_NO {
        // Free all configuration data structures.
        drop(dev.set_cfg(None));
        dev.config.set(USB_UNCONFIG_NO as u8);
    }

    if index == USB_UNCONFIG_INDEX {
        // We are unconfiguring the device, so leave unallocated.
        return usbd_set_config(dev, USB_UNCONFIG_NO);
    }

    // Get the short descriptor.
    let cd = match usbd_get_config_header(dev, index) {
        Ok(cd) => cd,
        Err(err) => return err,
    };
    if cd.bDescriptorType != UDESC_CONFIG {
        return USBD_INVAL;
    }
    let cdplen = usize::from(ugetw(cd.wTotalLength));
    let mut cdp: Vec<u8> = Vec::new();
    if cdp.try_reserve_exact(cdplen).is_err() {
        return USBD_NOMEM;
    }
    cdp.resize(cdplen, 0);
    // Get the full descriptor.
    let mut err = USBD_NORMAL_COMPLETION;
    for _ in 0..3 {
        err = usbd_get_desc(dev, i32::from(UDESC_CONFIG), index, cdplen as i32, &mut cdp);
        if !err.is_err() {
            break;
        }
        usbd_delay_ms(dev, 200);
    }
    if err.is_err() {
        return err;
    }

    // The header as the full descriptor has it; a byte past a short one reads as 0 (row 119).
    let mut head = [0u8; USB_CONFIG_DESCRIPTOR_SIZE];
    let n = cdplen.min(head.len());
    head[..n].copy_from_slice(&cdp[..n]);
    let Some(cdh) = hal::mem::pod::at::<UsbConfigDescriptor>(&head, 0) else {
        return USBD_INVAL;
    };
    if cdh.bDescriptorType != UDESC_CONFIG {
        return USBD_INVAL;
    }

    // Figure out if the device is self or bus powered.
    let quirks = dev.quirks().uq_flags;
    let mut selfpowered = false;
    if quirks & UQ_BUS_POWERED == 0 && cdh.bmAttributes & UC_SELF_POWERED != 0 {
        // May be self powered.
        if cdh.bmAttributes & UC_BUS_POWERED != 0 {
            // Must ask device.
            if quirks & UQ_POWER_CLAIM != 0 {
                // Hub claims to be self powered, but isn't. It seems that the power status
                // can be determined by the hub characteristics.
                let mut req = UsbDeviceRequest {
                    bmRequestType: UT_READ_CLASS_DEVICE,
                    bRequest: UR_GET_DESCRIPTOR,
                    ..UsbDeviceRequest::default()
                };
                usetw(&mut req.wValue, 0);
                usetw(&mut req.wIndex, 0);
                usetw(&mut req.wLength, USB_HUB_DESCRIPTOR_SIZE as u16);
                let mut hd = [0u8; core::mem::size_of::<UsbHubDescriptor>()];
                if !usbd_do_request(dev, &req, &mut hd).is_err()
                    && hal::mem::pod::at::<UsbHubDescriptor>(&hd, 0)
                        .is_some_and(|h| ugetw(h.wHubCharacteristics) & UHD_PWR_INDIVIDUAL != 0)
                {
                    selfpowered = true;
                }
            } else {
                let mut ds = UsbStatus::default();
                if !usbd_get_device_status(dev, &mut ds).is_err()
                    && ugetw(ds.wStatus) & UDS_SELF_POWERED != 0
                {
                    selfpowered = true;
                }
            }
        } else {
            selfpowered = true;
        }
    }

    // Check if we have enough power.
    let power = u16::from(cdh.bMaxPower) * 2;
    let budget = dev.powersrc.read().as_ref().map_or(0, |p| p.power.get());
    if power > budget {
        // XXX print nicer message.
        if msg {
            printf(format_args!(
                "{}: device addr {} (config {}) exceeds power budget, {} mA > {} mA\n",
                Str(&dev.bus().bdev_name.get()),
                dev.address.get(),
                cdh.bConfigurationValue,
                power,
                budget
            ));
        }
        return USBD_NO_POWER;
    }
    dev.power.set(power);
    dev.self_powered.set(u8::from(selfpowered));

    // Set the actual configuration value.
    let err = usbd_set_config(dev, i32::from(cdh.bConfigurationValue));
    if err.is_err() {
        return err;
    }

    // Allocate and fill interface data.
    let nifc = usize::from(cdh.bNumInterfaces);
    let mut made: Vec<IfaceRef> = Vec::new();
    if made.try_reserve_exact(nifc).is_err() {
        return USBD_NOMEM;
    }
    for i in 0..nifc {
        match UsbdInterface::alloc(dev, i as i32) {
            Some(ifc) => made.push(ifc),
            None => return USBD_NOMEM,
        }
    }
    let ifaces = if nifc == 0 {
        None
    } else {
        match MArray::new(M_USB, M_NOWAIT, nifc, |i| made[i].clone()) {
            Some(a) => Some(a),
            None => return USBD_NOMEM,
        }
    };
    let Some(bytes) = UsbdConfig::bytes_alloc(&cdp) else {
        return USBD_NOMEM;
    };
    let Some(cfg) = UsbdConfig::alloc(bytes, ifaces) else {
        return USBD_NOMEM;
    };
    drop(dev.set_cfg(Some(cfg)));
    dev.config.set(cdh.bConfigurationValue);
    for ifcidx in 0..nifc {
        let err = usbd_fill_iface_data(dev, ifcidx, 0);
        if err.is_err() {
            return err;
        }
    }

    USBD_NORMAL_COMPLETION
}

/// `usbd_setup_pipe`: a pipe on `ep` of `dev` (and `iface`) with the controller's methods
/// (`open_pipe`); the endpoint counts it. On the controller's refusal its status, and the
/// endpoint's count given back (row 112).
pub fn usbd_setup_pipe(
    dev: &DeviceRef,
    iface: Option<&IfaceRef>,
    ep: &EndpointRef,
    ival: i32,
) -> Result<PipeRef, UsbdStatus> {
    let p = UsbdPipe::alloc(dev, iface, ep, ival).ok_or(USBD_NOMEM)?;
    ep.refcnt.set(ep.refcnt.get() + 1);
    match dev.bus().ops().open_pipe(&p) {
        Ok(m) => {
            p.set_ops(m);
            Ok(p)
        }
        Err(e) => {
            ep.refcnt.set(ep.refcnt.get() - 1);
            Err(e)
        }
    }
}

/// `usbd_set_address`: `SET_ADDRESS(addr)` sent, then the settle time; 0 on success, 1 when
/// the request failed.
pub fn usbd_set_address(dev: &DeviceRef, addr: i32) -> i32 {
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_DEVICE,
        bRequest: UR_SET_ADDRESS,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, addr as u16);
    usetw(&mut req.wIndex, 0);
    usetw(&mut req.wLength, 0);
    if usbd_do_request(dev, &req, &mut []).is_err() {
        return 1;
    }
    // Allow device time to set new address
    usbd_delay_ms(dev, USB_SET_ADDRESS_SETTLE);
    0
}

/// `usbd_getnewaddr`: the lowest free address of the bus (from 1), `None` when all are
/// taken (the C's -1).
pub fn usbd_getnewaddr(bus: &UsbdBus) -> Option<usize> {
    let st = bus.st.lock();
    (1..USB_MAX_DEVICES).find(|&a| st.devices[a].is_none())
}

/// `usbd_probe_and_attach`'s `static char *cookie`: the C hands out `++cookie`, a pointer
/// never dereferenced; here the counter itself.
static PROBE_COOKIE: AtomicUsize = AtomicUsize::new(0);

/// `dev->subdevs`: a NUL-terminated array of `n` slots, empty; `None` when there is no memory.
fn subdevs_alloc(n: usize) -> Option<MArray<Option<DevRef>>> {
    MArray::new(M_USB, M_NOWAIT, n, |_| None)
}

/// `dev->subdevs[dev->ndevs++] = dv`.
fn subdevs_push(dev: &UsbdDevice, dv: DevRef) {
    let mut sd = dev.subdevs.lock();
    let i = dev.ndevs.get() as usize;
    if let Some(slot) = sd.as_mut().and_then(|a| a.get_mut(i)) {
        *slot = Some(dv);
        dev.ndevs.set(dev.ndevs.get() + 1);
    }
}

/// `usbd_probe_and_attach`, under `usbpalock`: a driver for the whole device first; then, for
/// each configuration in turn, drivers for its unclaimed interfaces (a configuration where
/// one attached is kept, the generic driver taking the device too when an interface stayed
/// unclaimed); then the generic driver, back on configuration 0 if none of them attached. A
/// device no driver wants stays as it is.
pub fn usbd_probe_and_attach(parent: &DevRef, dev: &DeviceRef, port: i32, addr: i32) -> UsbdStatus {
    let _w = USBPALOCK.write();
    let dd = dev.ddesc();
    let mut uaa = UsbAttachArg {
        port,
        configno: UHUB_UNK_CONFIGURATION,
        ifaceno: UHUB_UNK_INTERFACE,
        vendor: i32::from(ugetw(dd.idVendor)),
        product: i32::from(ugetw(dd.idProduct)),
        release: i32::from(ugetw(dd.bcdDevice)),
        device: dev.clone(),
        iface: None,
        usegeneric: 0,
        config: None,
        cookie: PROBE_COOKIE.fetch_add(1, Ordering::Relaxed).wrapping_add(1),
    };

    // First try with device specific drivers.
    if let Some(dv) = config_found(parent, &Aux::Typed(&uaa), Some(&usbd_print)) {
        let Some(sd) = subdevs_alloc(2) else {
            return USBD_NOMEM;
        };
        *dev.subdevs.lock() = Some(sd);
        subdevs_push(dev, dv);
        return USBD_NORMAL_COMPLETION;
    }

    // Next try with interface drivers.
    let nconf = i32::from(dd.bNumConfigurations);
    let mut generic = false;
    for confi in 0..nconf {
        let err = usbd_set_config_index(dev, confi, true);
        if err.is_err() {
            printf(format_args!(
                "{}: port {}, set config {} at addr {} failed\n",
                parent.xname(),
                port,
                confi,
                addr
            ));
            return err;
        }
        let Some(cfg) = dev.cfg() else {
            return USBD_INVAL;
        };
        let nifaces = cfg.ifaces().len();
        uaa.configno = i32::from(dev.config.get());
        uaa.config = Some(cfg.clone());

        // add 1 for possible ugen and 1 for NULL terminator
        let Some(sd) = subdevs_alloc(nifaces + 2) else {
            return USBD_NOMEM;
        };
        *dev.subdevs.lock() = Some(sd);

        for (i, ifc) in cfg.ifaces().iter().enumerate() {
            if usbd_iface_claimed(dev, i) {
                continue;
            }
            uaa.iface = Some(ifc.clone());
            uaa.ifaceno = ifc.idesc().map_or(0, |d| i32::from(d.bInterfaceNumber));
            if let Some(dv) = config_found(parent, &Aux::Typed(&uaa), Some(&usbd_print)) {
                subdevs_push(dev, dv);
                usbd_claim_iface(dev, i);
            }
        }

        if dev.ndevs.get() > 0 {
            if (0..nifaces).all(|i| usbd_iface_claimed(dev, i)) {
                return USBD_NORMAL_COMPLETION;
            }
            generic = true;
            break;
        }

        *dev.subdevs.lock() = None;
    }

    if !generic {
        // No interfaces were attached in any of the configurations.
        if nconf > 1 {
            // don't change if only 1 config
            let _ = usbd_set_config_index(dev, 0, false);
        }
    }

    // Finally try the generic driver.
    uaa.iface = None;
    uaa.usegeneric = 1;
    uaa.configno = if dev.ndevs.get() == 0 {
        UHUB_UNK_CONFIGURATION
    } else {
        i32::from(dev.config.get())
    };
    uaa.ifaceno = UHUB_UNK_INTERFACE;
    // The interfaces of the configuration the device is in (row 120).
    uaa.config = dev.cfg();
    if let Some(dv) = config_found(parent, &Aux::Typed(&uaa), Some(&usbd_print)) {
        if dev.ndevs.get() == 0 {
            let Some(sd) = subdevs_alloc(2) else {
                return USBD_NOMEM;
            };
            *dev.subdevs.lock() = Some(sd);
        }
        subdevs_push(dev, dv);
        return USBD_NORMAL_COMPLETION;
    }

    // The generic attach failed, but leave the device as it is. We just did not find any
    // drivers, that's all. The device is fully operational and not harming anyone.
    USBD_NORMAL_COMPLETION
}

/// `usbd_new_device`: the device just powered on port `port` (`up`) of a hub, at `depth`
/// and `speed`, enumerated: an address taken, its default pipe opened on the packet size
/// its speed fixes, the first 8 bytes of its device descriptor read (with the out of spec
/// retries: the full 18 bytes after a port reset, then 8 again after a longer wait), its
/// packet size checked and set, `SET_ADDRESS` sent, its descriptor and strings read, then
/// its drivers attached below `parent`. On failure the device is freed and the port emptied.
pub fn usbd_new_device(
    parent: &DevRef,
    bus: &BusRef,
    depth: i32,
    speed: i32,
    port: i32,
    up: &PortRef,
) -> UsbdStatus {
    // Fixed size for ep0 max packet, FULL device variable size is handled below.
    let mps0: u16 = match u8::try_from(speed).unwrap_or(0) {
        USB_SPEED_LOW => 8,
        USB_SPEED_HIGH | USB_SPEED_FULL => 64,
        USB_SPEED_SUPER => 512,
        _ => return USBD_INVAL,
    };

    let Some(addr) = usbd_getnewaddr(bus) else {
        printf(format_args!(
            "{}: No free USB addresses, new device ignored.\n",
            Str(&bus.bdev_name.get())
        ));
        return USBD_NO_ADDR;
    };

    // Set up default endpoint descriptor.
    let mut ed0 = UsbEndpointDescriptor {
        bLength: USB_ENDPOINT_DESCRIPTOR_SIZE as u8,
        bDescriptorType: UDESC_ENDPOINT,
        bEndpointAddress: USB_CONTROL_ENDPOINT,
        bmAttributes: UE_CONTROL,
        wMaxPacketSize: [0; 2],
        bInterval: 0,
    };
    usetw(&mut ed0.wMaxPacketSize, mps0);
    let Some(ep0) = UsbdEndpoint::alloc(&ed0, None) else {
        return USBD_NOMEM;
    };
    let Some(dev) = UsbdDevice::alloc(bus, ep0) else {
        return USBD_NOMEM;
    };

    dev.address.set(USB_START_ADDR);
    dev.depth.set(depth as u8);
    dev.powersrc.replace(Some(up.clone()));
    let upparent = up.parent.read().clone();
    dev.myhub.replace(upparent.clone());
    dev.speed.set(speed as u8);
    dev.langid.set(USBD_NOLANG);

    up.device.replace(Some(dev.clone()));

    // Locate port on upstream high speed hub
    let mut adev = dev.clone();
    let mut hub = upparent.clone();
    while let Some(h) = hub.clone() {
        if h.speed.get() == USB_SPEED_HIGH {
            break;
        }
        hub.clone_from(&h.myhub.read());
        adev = h;
    }
    if let Some(h) = hub {
        let hs = h.hub.read().as_ref().and_then(|hh| {
            hh.ports
                .iter()
                .find(|p| {
                    p.device
                        .read()
                        .as_ref()
                        .is_some_and(|d| DeviceRef::ptr_eq(d, &adev))
                })
                .cloned()
        });
        match hs {
            Some(p) => {
                dev.myhsport.replace(Some(p));
            }
            None => kpanic(format_args!("usbd_new_device: cannot find HS port")),
        }
    }
    drop(adev);

    let err = usbd_new_device_enum(parent, bus, &dev, upparent.as_ref(), port, addr, mps0);
    if err.is_err() {
        usb_free_device(&dev);
        up.device.replace(None);
    }
    err
}

/// `usbd_new_device` from the default pipe on: the `goto fail` steps, whose error the caller
/// answers after freeing the device.
fn usbd_new_device_enum(
    parent: &DevRef,
    bus: &BusRef,
    dev: &DeviceRef,
    upparent: Option<&DeviceRef>,
    port: i32,
    addr: usize,
    mps0: u16,
) -> UsbdStatus {
    // Establish the default pipe.
    match usbd_setup_pipe(dev, None, dev.def_ep(), USBD_DEFAULT_INTERVAL) {
        Ok(p) => {
            dev.default_pipe.replace(Some(p));
        }
        Err(err) => return err,
    }

    let set_mps = |mps: u16| {
        let mut ed = dev.def_ep().edesc();
        usetw(&mut ed.wMaxPacketSize, mps);
        dev.def_ep().set_edesc(&ed);
    };
    let get_dd = |dd: &mut [u8; USB_DEVICE_DESCRIPTOR_SIZE], len: usize| {
        usbd_get_desc(dev, i32::from(UDESC_DEVICE), 0, len as i32, dd)
    };

    // Try to get device descriptor: some device will need small size query at first (XXX:
    // out of spec); we will get full size descriptor later, just determine the maximum packet
    // size of the control pipe at this moment.
    let mut dd = [0u8; USB_DEVICE_DESCRIPTOR_SIZE];
    let mut err = USBD_NORMAL_COMPLETION;
    for i in 0..3u32 {
        // Get the first 8 bytes of the device descriptor (8 byte is magic size, some device
        // only return 8 byte for 1st query (XXX: out of spec)).
        err = get_dd(&mut dd, USB_MAX_IPACKET);
        if !err.is_err() {
            break;
        }
        if err == USBD_TIMEOUT {
            return err;
        }
        usbd_delay_ms(dev, 100 + 50 * i);
    }

    // some device need actual size request for the query. try again
    if err.is_err() {
        set_mps(USB_DEVICE_DESCRIPTOR_SIZE as u16);
        if let Some(h) = upparent {
            let _ = usbd_reset_port(h, port);
        }
        for i in 0..3u32 {
            err = get_dd(&mut dd, USB_DEVICE_DESCRIPTOR_SIZE);
            if !err.is_err() {
                break;
            }
            if err == USBD_TIMEOUT {
                return err;
            }
            usbd_delay_ms(dev, 100 + 50 * i);
        }
    }

    // XXX some devices need more time to wake up
    if err.is_err() {
        set_mps(USB_MAX_IPACKET as u16);
        if let Some(h) = upparent {
            let _ = usbd_reset_port(h, port);
        }
        usbd_delay_ms(dev, 500);
        err = get_dd(&mut dd, USB_MAX_IPACKET);
    }

    if err.is_err() {
        return err;
    }

    let Some(d) = hal::mem::pod::at::<UsbDeviceDescriptor>(&dd, 0) else {
        return USBD_INVAL;
    };
    dev.set_ddesc(&d);
    if d.bDescriptorType != UDESC_DEVICE || usize::from(d.bLength) < USB_DEVICE_DESCRIPTOR_SIZE {
        return USBD_INVAL;
    }

    let mut mps = u32::from(d.bMaxPacketSize);
    if dev.speed.get() == USB_SPEED_SUPER {
        if mps == 0xff {
            mps = 9;
        }
        // xHCI Section 4.8.2.1
        mps = 1u32.checked_shl(mps).unwrap_or(0);
    }

    if mps != u32::from(mps0) {
        if dev.speed.get() == USB_SPEED_LOW || !matches!(mps, 8 | 16 | 32 | 64) {
            return USBD_INVAL;
        }
        set_mps(mps as u16);
    }

    // Set the address if the HC didn't do it already.
    if bus.ops().dev_setaddr(dev, addr as i32) != 0 {
        return USBD_SET_ADDR_FAILED;
    }

    // Wait for device to settle before reloading the descriptor.
    usbd_delay_ms(dev, 10);

    // If this device is attached to an xHCI controller, this address does not correspond to
    // the hardware one.
    dev.address.set(addr as u8);

    let err = usbd_reload_device_desc(dev);
    if err.is_err() {
        return err;
    }

    // send disown request to handover 2.0 to 1.1.
    if dev.quirks().uq_flags & UQ_EHCI_NEEDTO_DISOWN != 0 {
        // only effective when the target device is on ehci
        if bus.usbrev == USBREV_2_0 {
            let myhub = dev.myhub.read().clone();
            if let Some(h) = myhub {
                let _ = usbd_port_disown_to_1_1(&h, port);
                // reset_port required to finish disown request
                let _ = usbd_reset_port(&h, port);
            }
            return USBD_NORMAL_COMPLETION;
        }
    }

    // Assume 100mA bus powered for now. Changed when configured.
    dev.power.set(USB_MIN_POWER);
    dev.self_powered.set(0);

    // Get device info and cache it (row 121: the C answers the errno as a status).
    if usbd_cache_devinfo(dev).is_err() {
        return USBD_NOMEM;
    }

    bus.st.lock().devices[addr] = Some(dev.clone());

    usbd_probe_and_attach(parent, dev, port, addr as i32)
}

/// `usbd_reload_device_desc`: the full device descriptor read again, and the device's quirks
/// looked up from it.
pub fn usbd_reload_device_desc(dev: &DeviceRef) -> UsbdStatus {
    // Get the full device descriptor.
    let mut dd = [0u8; USB_DEVICE_DESCRIPTOR_SIZE];
    let err = usbd_get_desc(
        dev,
        i32::from(UDESC_DEVICE),
        0,
        USB_DEVICE_DESCRIPTOR_SIZE as i32,
        &mut dd,
    );
    if err.is_err() {
        return err;
    }
    let Some(d) = hal::mem::pod::at::<UsbDeviceDescriptor>(&dd, 0) else {
        return USBD_INVAL;
    };
    dev.set_ddesc(&d);

    // Figure out what's wrong with this device.
    dev.set_quirks(usbd_find_quirk(&d));

    USBD_NORMAL_COMPLETION
}

/// `usbd_print`: `config_found`'s print of a USB device or interface: with `pnp` (no driver
/// took it) the device's line and `at <hub>`, for the generic attach only (`QUIET`
/// otherwise); then the port, configuration and interface it was offered at, and without
/// `pnp` the device's line.
pub fn usbd_print(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    let Some(uaa) = aux.downcast_ref::<UsbAttachArg>() else {
        return QUIET;
    };
    let mut devinfop: Vec<u8> = Vec::new();
    if devinfop.try_reserve_exact(DEVINFOSIZE).is_ok() {
        devinfop.resize(DEVINFOSIZE, 0);
    }
    usbd_devinfo(&uaa.device, false, &mut devinfop);

    if let Some(pnp) = pnp {
        if uaa.usegeneric == 0 {
            return QUIET;
        }
        printf(format_args!("{} at {}", Str(&devinfop), Str(pnp)));
    }
    if uaa.port != 0 {
        printf(format_args!(" port {}", uaa.port));
    }
    if uaa.configno != UHUB_UNK_CONFIGURATION {
        printf(format_args!(" configuration {}", uaa.configno));
    }
    if uaa.ifaceno != UHUB_UNK_INTERFACE {
        printf(format_args!(" interface {}", uaa.ifaceno));
    }

    if pnp.is_none() {
        printf(format_args!(" {}\n", Str(&devinfop)));
    }
    UNCONF
}

/// `usbd_fill_deviceinfo`: what `USB_DEVICEINFO` answers about the device.
pub fn usbd_fill_deviceinfo(dev: &UsbdDevice, di: &mut UsbDeviceInfo) {
    *di = hal::user::zeroed::<UsbDeviceInfo>();
    let dd = dev.ddesc();
    di.udi_bus = dev.bus().usbctl_unit.get() as u8;
    di.udi_addr = dev.address.get();
    {
        let st = dev.strings.lock();
        let _ = strlcpy(&mut di.udi_vendor, st.vendor.as_deref().unwrap_or(&[]));
        let _ = strlcpy(&mut di.udi_product, st.product.as_deref().unwrap_or(&[]));
        if let Some(s) = st.serial.as_deref() {
            let _ = strlcpy(&mut di.udi_serial, s);
        }
    }
    usbd_printBCD(&mut di.udi_release, i32::from(ugetw(dd.bcdDevice)));
    di.udi_vendorNo = ugetw(dd.idVendor);
    di.udi_productNo = ugetw(dd.idProduct);
    di.udi_releaseNo = ugetw(dd.bcdDevice);
    di.udi_class = dd.bDeviceClass;
    di.udi_subclass = dd.bDeviceSubClass;
    di.udi_protocol = dd.bDeviceProtocol;
    di.udi_config = dev.config.get();
    di.udi_power = if dev.self_powered.get() != 0 {
        0
    } else {
        i32::from(dev.power.get())
    };
    di.udi_speed = dev.speed.get();
    di.udi_port = dev.powersrc.read().as_ref().map_or(0, |p| p.portno);

    if let Some(sd) = dev.subdevs.lock().as_deref() {
        for (name, d) in di
            .udi_devnames
            .iter_mut()
            .zip(sd.iter().map_while(Option::as_ref))
        {
            let _ = strlcpy(name, d.xname_bytes());
        }
    }

    if let Some(h) = dev.hub.read().as_ref() {
        for (slot, p) in di.udi_ports.iter_mut().zip(h.ports.iter()) {
            let st = p.status();
            *slot = u32::from(ugetw(st.wPortChange)) << 16 | u32::from(ugetw(st.wPortStatus));
        }
        di.udi_nports = h.ports.len() as i32;
    }
}

/// `usbd_get_routestring`: the device's route string (USB 3.1, section 8.9: four bits per
/// hub tier below the root, then the root port in the low byte); `None` (the C's -1) past a
/// hub port above 15.
pub fn usbd_get_routestring(dev: &UsbdDevice) -> Option<u32> {
    // Calculate the Route String. Assume that there is no hub with more than 15 ports and
    // that they all have a depth < 6.
    let portno = |d: &UsbdDevice| d.powersrc.read().as_ref().map_or(0, |p| p.portno);
    let mut r = u32::from(portno(dev));
    let mut hub = dev.myhub.read().clone();
    while let Some(h) = hub.clone() {
        if h.depth.get() <= 1 {
            break;
        }
        let port = portno(&h);
        if port > 15 {
            return None;
        }
        r = r << 4 | u32::from(port);
        hub.clone_from(&h.myhub.read());
    }

    // Add in the host root port, of which there may be 255.
    let port = hub.as_deref().map_or(0, portno);
    Some(r << 8 | u32::from(port))
}

/// `usbd_get_location`: where interface `iface` of the device is (the usb(4) unit, the
/// route string, 0 when it has none, and the interface's index); `None` for a device going
/// away or not configured, or not below a hub port, and for an interface not its own.
pub fn usbd_get_location(dev: &UsbdDevice, iface: &IfaceRef) -> Option<(u8, u32, u8)> {
    if usbd_is_dying(dev)
        || dev.myhub.read().is_none()
        || dev.powersrc.read().is_none()
        || dev.bus().usbctl.read().is_none()
    {
        return None;
    }
    let cfg = dev.cfg()?;
    let i = cfg
        .ifaces()
        .iter()
        .position(|x| IfaceRef::ptr_eq(x, iface))?;
    Some((
        dev.bus().usbctl_unit.get() as u8,
        usbd_get_routestring(dev).unwrap_or(0),
        i as u8,
    ))
}

/// `usbd_get_cdesc`: a copy of configuration descriptor `index` whole (the current one for
/// `USB_CURRENT_CONFIG_INDEX`); `None` when the device has none or a request fails.
pub fn usbd_get_cdesc(dev: &DeviceRef, index: i32) -> Option<Vec<u8>> {
    let mut cdesc: Vec<u8> = Vec::new();
    if index == USB_CURRENT_CONFIG_INDEX {
        let tdesc = usbd_get_config_descriptor(dev)?;
        let len = tdesc.len();
        cdesc.try_reserve_exact(len).ok()?;
        cdesc.resize(len, 0);
        cdesc_copy(tdesc.bytes(), 0, &mut cdesc);
    } else {
        let cdescr = usbd_get_config_header(dev, index).ok()?;
        if cdescr.bDescriptorType != UDESC_CONFIG {
            return None;
        }
        let len = usize::from(ugetw(cdescr.wTotalLength));
        cdesc.try_reserve_exact(len).ok()?;
        cdesc.resize(len, 0);
        let err = usbd_get_desc(dev, i32::from(UDESC_CONFIG), index, len as i32, &mut cdesc);
        if err.is_err() {
            return None;
        }
    }
    Some(cdesc)
}

/// `usb_free_device`: what the device holds let go (its default pipe closed, its
/// configuration, its drivers' list, its strings, the hub links), and its address freed on
/// the bus; the device goes with its last handle. The cycles through the device (its pipe,
/// its interfaces, a driver's softc) are broken here, where the C frees.
pub fn usb_free_device(dev: &DeviceRef) {
    // The legacy edge's shadow first: it holds the device, its configuration and its default
    // pipe (scaffolding, docs/SCAFFOLDING.md).
    drop(dev.legacy.replace(None));
    if let Some(p) = dev.default_pipe.replace(None) {
        let _ = usbd_close_pipe(p);
    }
    drop(dev.set_cfg(None));
    drop(dev.subdevs.lock().take());
    {
        let addr = usize::from(dev.address.get());
        let mut st = dev.bus().st.lock();
        if let Some(slot) = st.devices.get_mut(addr)
            && slot.as_ref().is_some_and(|d| DeviceRef::ptr_eq(d, dev))
        {
            drop(slot.take());
        }
    }
    drop(core::mem::take(&mut *dev.strings.lock()));
    drop(dev.hub.replace(None));
    drop(dev.myhsport.replace(None));
    drop(dev.myhub.replace(None));
    drop(dev.powersrc.replace(None));
}

/// `usbd_detach`: the device deactivated, each of its drivers detached (`DETACH_FORCE`), and
/// the device freed when all went; the first error otherwise (the C ORs the errnos).
/// Called by the explore thread only, to avoid connect and disconnect races.
pub fn usbd_detach(dev: &DeviceRef, _parent: &DevRef) -> Result<(), Errno> {
    usbd_deactivate(dev);

    let mut rv = Ok(());
    if dev.ndevs.get() > 0 {
        let subs: Vec<DevRef> = dev
            .subdevs
            .lock()
            .as_deref()
            .map(|s| s.iter().map_while(Clone::clone).collect())
            .unwrap_or_default();
        for d in subs {
            let r = config_detach(d, DETACH_FORCE);
            if rv.is_ok() {
                rv = r;
            }
        }
    }

    if rv.is_ok() {
        usb_free_device(dev);
    }
    rv
}

/// Host tests: a model of USB devices and hubs behind a [`FakeHc`](crate::dev::usb::usbdi::fake_hc::FakeHc)
/// (the devices' descriptors and strings, their addresses and configurations, a hub's ports
/// with a reset), and a root device the core's `config_found` attaches below.
#[cfg(test)]
pub(crate) mod fake_dev {
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use sysdefs::dev::usb::usb::{
        UDCLASS_HUB, UDESC_CONFIG, UDESC_DEVICE, UDESC_ENDPOINT, UDESC_HUB, UDESC_INTERFACE,
        UDESC_STRING, UDPROTO_HSHUBSTT, UE_DIR_IN, UE_INTERRUPT, UHF_C_PORT_CONNECTION,
        UHF_C_PORT_RESET, UHF_PORT_DISOWN_TO_1_1, UHF_PORT_ENABLE, UHF_PORT_POWER, UHF_PORT_RESET,
        UICLASS_HUB, UPS_C_PORT_RESET, UPS_CURRENT_CONNECT_STATUS, UPS_PORT_ENABLED,
        UPS_PORT_POWER, UR_CLEAR_FEATURE, UR_GET_DESCRIPTOR, UR_GET_STATUS, UR_SET_ADDRESS,
        UR_SET_CONFIG, UR_SET_FEATURE, UT_READ_CLASS_DEVICE, UT_READ_CLASS_OTHER, UT_READ_DEVICE,
        UT_WRITE_CLASS_OTHER, UT_WRITE_DEVICE, UsbDeviceRequest, ugetw,
    };

    use crate::dev::usb::usbdi::fake_hc::FakeHc;
    use crate::dev::usb::usbdi::{USBD_STALLED, USBD_TIMEOUT, UsbdStatus};

    /// A hub's port.
    #[derive(Default)]
    pub struct Port {
        /// `wPortStatus`.
        pub status: u16,
        /// `wPortChange`.
        pub change: u16,
        /// The device plugged in, an index of [`World::devs`].
        pub dev: Option<usize>,
        /// A reset that never ends (`UPS_C_PORT_RESET` never set).
        pub stuck: bool,
        /// A reset (or a disown) whose change appears at this `GET_STATUS` read after the
        /// request (0: at once on a reset, never on a disown).
        pub late: u8,
        /// The reads left before a late change appears.
        pub countdown: u8,
    }

    /// A device.
    pub struct Dev {
        /// Its device descriptor.
        pub ddesc: [u8; 18],
        /// Its configuration descriptor (configuration index 0, the only one).
        pub cdesc: Vec<u8>,
        /// Its string descriptors by index (0: the language table).
        pub strings: Vec<Vec<u8>>,
        /// Its address (0 until `SET_ADDRESS`).
        pub addr: u8,
        /// Its configuration value (`SET_CONFIG`).
        pub config: u8,
        /// A hub's descriptor, and its ports.
        pub hub: Option<(Vec<u8>, Vec<Port>)>,
    }

    /// The devices; `default` answers at address 0 (a root hub before its address, a device
    /// after its port's reset).
    pub struct World {
        /// The devices.
        pub devs: Vec<Dev>,
        /// The device at the default address.
        pub default: Option<usize>,
    }

    /// The model shared with the controller's answer.
    pub type WorldRef = Arc<Mutex<World>>;

    /// The model, locked.
    pub fn lock(w: &WorldRef) -> MutexGuard<'_, World> {
        w.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A string descriptor of the UTF-16 units `units`.
    pub fn string_units(units: &[u16]) -> Vec<u8> {
        let mut v = vec![(2 + 2 * units.len()) as u8, UDESC_STRING];
        for u in units {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }

    /// A string descriptor of the ASCII `s`.
    pub fn string(s: &str) -> Vec<u8> {
        let units: Vec<u16> = s.bytes().map(u16::from).collect();
        string_units(&units)
    }

    /// A device of class `class` and protocol `proto`, `vendor`:`product`, USB 2.0 and release
    /// 1.00, packet size `mps`, strings 1 (vendor) and 2 (product), one configuration.
    pub fn ddesc(class: u8, proto: u8, vendor: u16, product: u16, mps: u8) -> [u8; 18] {
        let v = vendor.to_le_bytes();
        let p = product.to_le_bytes();
        [
            18,
            UDESC_DEVICE,
            0x00,
            0x02,
            class,
            0,
            proto,
            mps,
            v[0],
            v[1],
            p[0],
            p[1],
            0x00,
            0x01,
            1,
            2,
            0,
            1,
        ]
    }

    /// A configuration (value 1, self and bus powered, `max_power` units of 2 mA) of one
    /// interface of class `iclass` with an interrupt IN endpoint 1.
    pub fn cdesc(iclass: u8, max_power: u8) -> Vec<u8> {
        vec![
            9,
            UDESC_CONFIG,
            25,
            0,
            1,
            1,
            0,
            0xc0,
            max_power, //
            9,
            UDESC_INTERFACE,
            0,
            0,
            1,
            iclass,
            0,
            0,
            0, //
            7,
            UDESC_ENDPOINT,
            UE_DIR_IN | 1,
            UE_INTERRUPT,
            1,
            0,
            255,
        ]
    }

    /// A high speed hub of `nports` ports, `vendor`:`product`, named by its strings.
    pub fn hub(nports: u8, vendor: u16, product: u16) -> Dev {
        Dev {
            ddesc: ddesc(UDCLASS_HUB, UDPROTO_HSHUBSTT, vendor, product, 64),
            cdesc: cdesc(UICLASS_HUB, 0),
            strings: vec![
                string_units(&[0x0409]),
                string("Hub Maker"),
                string("Test Hub"),
            ],
            addr: 0,
            config: 0,
            hub: Some((
                vec![9, UDESC_HUB, nports, 0x01, 0x00, 1, 0, 0x00, 0xff],
                (0..nports).map(|_| Port::default()).collect(),
            )),
        }
    }

    /// A device of class `class`, `vendor`:`product`, packet size `mps`, asking `max_power`.
    pub fn device(class: u8, vendor: u16, product: u16, mps: u8, max_power: u8) -> Dev {
        Dev {
            ddesc: ddesc(class, 0, vendor, product, mps),
            cdesc: cdesc(0xff, max_power),
            strings: vec![
                string_units(&[0x0409]),
                string("  Acme "),
                string("Widget\n"),
            ],
            addr: 0,
            config: 0,
            hub: None,
        }
    }

    impl World {
        /// The model of `devs`, `default` at address 0.
        pub fn make(devs: Vec<Dev>, default: Option<usize>) -> WorldRef {
            Arc::new(Mutex::new(World { devs, default }))
        }

        /// Device `d` plugged into port `port` (from 1) of hub `h`: connected, its change set.
        pub fn plug(&mut self, h: usize, port: usize, d: usize, speed_bits: u16) {
            if let Some((_, ports)) = self.devs[h].hub.as_mut() {
                let p = &mut ports[port - 1];
                p.status |= UPS_CURRENT_CONNECT_STATUS | speed_bits;
                p.change |= UHF_C_PORT_CONNECTION_BIT;
                p.dev = Some(d);
            }
        }

        /// Port `port` of hub `h` emptied: disconnected, its change set.
        pub fn unplug(&mut self, h: usize, port: usize) {
            if let Some((_, ports)) = self.devs[h].hub.as_mut() {
                let p = &mut ports[port - 1];
                p.status &= !(UPS_CURRENT_CONNECT_STATUS | UPS_PORT_ENABLED);
                p.change |= UHF_C_PORT_CONNECTION_BIT;
                p.dev = None;
            }
        }

        /// The answer of the device at `addr` to `req`.
        pub fn answer(&mut self, addr: u8, req: &UsbDeviceRequest) -> Result<Vec<u8>, UsbdStatus> {
            let i = if addr == 0 {
                self.default
            } else {
                self.devs.iter().position(|d| d.addr == addr)
            };
            let Some(i) = i else {
                return Err(USBD_TIMEOUT);
            };
            let value = ugetw(req.wValue);
            let index = usize::from(ugetw(req.wIndex));
            let d = &mut self.devs[i];
            match (req.bmRequestType, req.bRequest) {
                (UT_READ_DEVICE, UR_GET_DESCRIPTOR) => {
                    let (ty, idx) = ((value >> 8) as u8, usize::from(value & 0xff));
                    match ty {
                        UDESC_DEVICE => Ok(d.ddesc.to_vec()),
                        UDESC_CONFIG if idx == 0 => Ok(d.cdesc.clone()),
                        UDESC_STRING => d.strings.get(idx).cloned().ok_or(USBD_STALLED),
                        _ => Err(USBD_STALLED),
                    }
                }
                (UT_READ_CLASS_DEVICE, UR_GET_DESCRIPTOR) => {
                    d.hub.as_ref().map(|(h, _)| h.clone()).ok_or(USBD_STALLED)
                }
                (UT_WRITE_DEVICE, UR_SET_ADDRESS) => {
                    d.addr = value as u8;
                    if self.default == Some(i) {
                        self.default = None;
                    }
                    Ok(Vec::new())
                }
                (UT_WRITE_DEVICE, UR_SET_CONFIG) => {
                    d.config = value as u8;
                    Ok(Vec::new())
                }
                (UT_READ_DEVICE, UR_GET_STATUS) => Ok(vec![0, 0]),
                (UT_READ_CLASS_DEVICE, UR_GET_STATUS) => Ok(vec![0; 4]),
                (UT_READ_CLASS_OTHER, UR_GET_STATUS) => {
                    let p = port(d, index)?;
                    let mut done = None;
                    if p.countdown > 0 {
                        p.countdown -= 1;
                        if p.countdown == 0 {
                            p.status |= UPS_PORT_ENABLED;
                            p.change |= UPS_C_PORT_RESET;
                            done = Some(p.dev);
                        }
                    }
                    let mut v = p.status.to_le_bytes().to_vec();
                    v.extend_from_slice(&p.change.to_le_bytes());
                    if let Some(plugged) = done {
                        self.default = plugged;
                    }
                    Ok(v)
                }
                (UT_WRITE_CLASS_OTHER, UR_SET_FEATURE) => {
                    let p = port(d, index)?;
                    match i32::from(value) {
                        UHF_PORT_RESET | UHF_PORT_DISOWN_TO_1_1 if p.late > 0 => {
                            p.countdown = p.late;
                        }
                        UHF_PORT_RESET if !p.stuck => {
                            p.status |= UPS_PORT_ENABLED;
                            p.change |= UPS_C_PORT_RESET;
                            let plugged = p.dev;
                            self.default = plugged;
                        }
                        UHF_PORT_POWER => p.status |= UPS_PORT_POWER,
                        _ => {}
                    }
                    Ok(Vec::new())
                }
                (UT_WRITE_CLASS_OTHER, UR_CLEAR_FEATURE) => {
                    let p = port(d, index)?;
                    match i32::from(value) {
                        UHF_PORT_ENABLE => p.status &= !UPS_PORT_ENABLED,
                        f @ UHF_C_PORT_CONNECTION..=UHF_C_PORT_RESET => {
                            p.change &= !(1 << (f - UHF_C_PORT_CONNECTION));
                        }
                        _ => {}
                    }
                    Ok(Vec::new())
                }
                _ => Ok(Vec::new()),
            }
        }
    }

    /// `UPS_C_CONNECT_STATUS`, the change bit of `UHF_C_PORT_CONNECTION`.
    const UHF_C_PORT_CONNECTION_BIT: u16 = 1;

    /// Port `index` (from 1) of hub `d`.
    fn port(d: &mut Dev, index: usize) -> Result<&mut Port, UsbdStatus> {
        d.hub
            .as_mut()
            .and_then(|(_, p)| p.get_mut(index.wrapping_sub(1)))
            .ok_or(USBD_STALLED)
    }

    /// `hc`'s control requests answered by `w`.
    pub fn install(hc: &FakeHc, w: &WorldRef) {
        let w = w.clone();
        hc.set_answer(alloc::boxed::Box::new(move |addr, req| {
            lock(&w).answer(addr, req)
        }));
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use std::sync::MutexGuard;

    use sysdefs::dev::usb::usb::{UDESC_CONFIG, UE_INTERRUPT};

    use super::*;
    use crate::dev::autoconf::config_rootfound;
    use crate::dev::device::{
        Aux, Bus, DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable,
    };
    use crate::dev::usb::usbdi::fake_hc::{CDESC, FakeHc, attach, serialize};

    /// The test root's bus: no arguments.
    pub struct RootBus;

    impl Bus for RootBus {
        type Args = ();
        const MISS: &'static str = "not the USB tests' root";
    }

    /// The root the tests attach USB devices below (`usbtst0`).
    pub struct RootDriver;

    static ROOT_UNITS: UnitTable = UnitTable::new();
    /// Its `cfattach`.
    pub static ROOT: Typed<RootDriver> = Typed::NEW;

    impl Driver for RootDriver {
        const NAME: &'static [u8] = b"usbtst";
        const CLASS: Devclass = DV_DULL;
        type Bus = RootBus;
        type Softc = ();
        fn units() -> &'static UnitTable {
            &ROOT_UNITS
        }
        fn softc(_id: &Ident<'_>) {}
        fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
            1
        }
        fn attach(_parent: Option<&DevRef>, _dev: &DevRef, _sc: &(), _args: &()) {}
    }

    /// The device tree reset with `usbtst0` its root (row 0), for the USB tests of usb_subr, usb and uhub: the memory lock and the root.
    pub fn root() -> (MutexGuard<'static, ()>, DevRef) {
        let g = crate::dev::autoconf::tests::setup_root(&ROOT);
        let Some(r) = config_rootfound(b"usbtst", &Aux::Typed(&())) else {
            panic!("usbtst0");
        };
        (g, r)
    }

    /// `bytes` as a configuration's atomic bytes.
    fn atomic(bytes: &[u8]) -> Vec<AtomicU8> {
        bytes.iter().map(|&b| AtomicU8::new(b)).collect()
    }

    /// The interface descriptor at `at` of `cd`.
    fn idesc(cd: &[AtomicU8], at: usize) -> UsbInterfaceDescriptor {
        cdesc_at(cd, at).expect("idesc")
    }

    #[test]
    fn interface_and_endpoint_descriptors_are_found_in_order() {
        let cd = atomic(&CDESC);
        // (ifaceno, altno, offset)
        let cases = [
            (0, 0, Some(9)),
            (0, 1, Some(39)),
            (0, 2, None),
            (1, 0, None),
        ];
        for (i, a, want) in cases {
            assert_eq!(usbd_find_idesc(&cd, i, a), want, "iface {i} alt {a}");
        }
        // (ifaceno, altno, endpoint index, offset)
        let cases = [
            (0, 0, 0, Some(18)),
            (0, 0, 1, Some(25)),
            (0, 0, 2, Some(32)),
            (0, 0, 3, None),
            (0, 1, 0, Some(48)),
            (0, 1, 1, None),
            (1, 0, 0, None),
        ];
        for (i, a, e, want) in cases {
            assert_eq!(
                usbd_find_edesc(&cd, i, a, e),
                want,
                "iface {i} alt {a} ep {e}"
            );
        }
        // A zero length ends the search; past wTotalLength nothing is found.
        let mut z = CDESC.to_vec();
        z[25] = 0;
        let z = atomic(&z);
        assert_eq!(usbd_find_edesc(&z, 0, 0, 1), None);
        assert_eq!(usbd_find_idesc(&z, 0, 1), None);
        let mut t = CDESC.to_vec();
        t[2] = 47;
        assert_eq!(usbd_find_idesc(&atomic(&t), 0, 1), None);
        assert_eq!(usbd_find_idesc(&atomic(&CDESC[..47]), 0, 1), None);
    }

    /// A configuration of one interface whose descriptors after it are `tail`, with
    /// `nendpt` endpoints announced, `extra` bytes of 0xee past `wTotalLength`.
    fn one_iface(nendpt: u8, tail: &[u8], extra: usize) -> Vec<u8> {
        let total = 18 + tail.len();
        let mut v = vec![9, UDESC_CONFIG, total as u8, 0, 1, 1, 0, 0x80, 50];
        v.extend_from_slice(&[9, UDESC_INTERFACE, 0, 0, nendpt, 0xff, 0, 0, 0]);
        v.extend_from_slice(tail);
        v.extend(core::iter::repeat_n(0xee, extra));
        v
    }

    /// A parse case: its name, the endpoints announced, the descriptors after the interface,
    /// and the endpoints parsed or the error.
    type Case = (&'static str, u8, Vec<u8>, Result<usize, UsbdStatus>);

    #[test]
    fn endpoint_parsing_refuses_bad_descriptors() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        let ep = |addr: u8, ty: u8, mps: u8| [7, UDESC_ENDPOINT, addr, ty, mps, 0, 0];
        // (case, nendpt, tail, Ok(endpoints) or the error)
        let ss = [6, UDESC_ENDPOINT_SS_COMP, 3, 0, 0, 4];
        let mut with_ss = ep(0x81, UE_BULK, 64).to_vec();
        with_ss.extend_from_slice(&ss);
        let mut skipped = vec![5, 0x24, 1, 2, 3];
        skipped.extend_from_slice(&ep(0x81, UE_INTERRUPT, 8));
        let mut iface_first = vec![9, UDESC_INTERFACE, 1, 0, 0, 0, 0, 0, 0];
        iface_first.extend_from_slice(&ep(0x81, UE_BULK, 64));
        let cases: [Case; 9] = [
            ("none", 0, vec![], Ok(0)),
            ("one", 1, ep(0x81, UE_BULK, 64).to_vec(), Ok(1)),
            ("companion", 1, with_ss, Ok(1)),
            ("class descriptor skipped", 1, skipped, Ok(1)),
            (
                "missing",
                2,
                ep(0x81, UE_BULK, 64).to_vec(),
                Err(USBD_INVAL),
            ),
            (
                "zero length",
                1,
                vec![0, UDESC_ENDPOINT, 0x81, 2, 64, 0, 0],
                Err(USBD_INVAL),
            ),
            ("next interface first", 1, iface_first, Err(USBD_INVAL)),
            // Row 113: shorter than the structure, at the end.
            (
                "short",
                1,
                vec![4, UDESC_ENDPOINT, 0x81, UE_BULK],
                Err(USBD_INVAL),
            ),
            // Longer than what is left.
            (
                "overrun",
                1,
                vec![9, UDESC_ENDPOINT, 0x81, UE_BULK, 64, 0, 0],
                Err(USBD_INVAL),
            ),
        ];
        for (name, n, tail, want) in cases {
            let bytes = one_iface(n, &tail, 8);
            let cd = atomic(&bytes);
            let got = usbd_parse_idesc(&a.dev, &cd, 9, &idesc(&cd, 9))
                .map(|e| e.as_deref().map_or(0, <[EndpointRef]>::len));
            assert_eq!(got, want, "{name}");
        }
        // The companion descriptor is the endpoint's.
        let mut tail = ep(0x81, UE_BULK, 64).to_vec();
        tail.extend_from_slice(&ss);
        let cd = atomic(&one_iface(1, &tail, 0));
        let eps = usbd_parse_idesc(&a.dev, &cd, 9, &idesc(&cd, 9))
            .expect("parse")
            .expect("one");
        assert_eq!(eps[0].esscd().map(|e| e.bMaxBurst), Some(3));
        assert_eq!(eps[0].edesc().bEndpointAddress, 0x81);
    }

    #[test]
    fn a_high_speed_device_gets_the_fixed_packet_sizes_written_back() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        a.dev.speed.set(USB_SPEED_HIGH);
        let ep = |addr: u8, ty: u8, mps: u8| [7, UDESC_ENDPOINT, addr, ty, mps, 0, 0];
        let mut tail = Vec::new();
        tail.extend_from_slice(&ep(0x81, UE_BULK, 64));
        tail.extend_from_slice(&ep(0x02, UE_CONTROL, 8));
        tail.extend_from_slice(&ep(0x83, UE_INTERRUPT, 8));
        let bytes = one_iface(3, &tail, 4);
        let cd = atomic(&bytes);
        let eps = usbd_parse_idesc(&a.dev, &cd, 9, &idesc(&cd, 9))
            .expect("parse")
            .expect("three");
        let mps: Vec<u16> = eps
            .iter()
            .map(|e| ugetw(e.edesc().wMaxPacketSize))
            .collect();
        assert_eq!(mps, [USB_2_MAX_BULK_PACKET, USB_2_MAX_CTRL_PACKET, 8]);
        // Written into the configuration's bytes, nothing past wTotalLength touched.
        let after: Vec<u8> = cd.iter().map(|b| b.load(Ordering::Relaxed)).collect();
        assert_eq!(ugetw([after[22], after[23]]), USB_2_MAX_BULK_PACKET);
        assert_eq!(ugetw([after[29], after[30]]), USB_2_MAX_CTRL_PACKET);
        assert_eq!(&after[39..], &[0xee; 4]);
        // A short endpoint at the end of a high speed device's descriptor: refused, nothing
        // written past the end (row 113).
        let bytes = one_iface(1, &[5, UDESC_ENDPOINT, 0x81, UE_BULK, 64], 4);
        let cd = atomic(&bytes);
        assert!(usbd_parse_idesc(&a.dev, &cd, 9, &idesc(&cd, 9)).is_err());
        let after: Vec<u8> = cd.iter().map(|b| b.load(Ordering::Relaxed)).collect();
        assert_eq!(after, bytes);
    }

    #[test]
    fn fill_iface_data_needs_a_configuration_and_the_setting() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        assert_eq!(usbd_fill_iface_data(&a.dev, 0, 1), USBD_NORMAL_COMPLETION);
        assert_eq!(a.iface.nendpt(), 1);
        assert_eq!(a.iface.altindex(), 1);
        assert_eq!(usbd_fill_iface_data(&a.dev, 0, 5), USBD_INVAL);
        assert_eq!(a.iface.altindex(), 1);
        assert_eq!(usbd_fill_iface_data(&a.dev, 1, 0), USBD_INVAL);
        a.dev.set_cfg(None);
        assert_eq!(usbd_fill_iface_data(&a.dev, 0, 0), USBD_INVAL);
    }

    /// A small deterministic generator (xorshift64*) for the property tests.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
    }

    #[test]
    fn parsing_random_descriptors_stays_inside_them() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        a.dev.speed.set(USB_SPEED_HIGH);
        let mut r = Rng(0x5eed_0002);
        let types = [
            UDESC_ENDPOINT,
            UDESC_ENDPOINT_SS_COMP,
            UDESC_INTERFACE,
            0x24,
        ];
        for _ in 0..3000 {
            let n = (r.next() % 5) as u8;
            let mut tail = Vec::new();
            for _ in 0..(r.next() % 6) {
                let len = (r.next() % 10) as usize;
                let mut d: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
                if len > 1 {
                    d[0] = len as u8;
                    d[1] = types[(r.next() % 4) as usize];
                }
                if len > 3 {
                    d[3] &= 3;
                }
                tail.extend_from_slice(&d);
            }
            let extra = (r.next() % 4) as usize;
            let bytes = one_iface(n, &tail, extra);
            let cd = atomic(&bytes);
            let end = bytes.len() - extra;
            if let Ok(eps) = usbd_parse_idesc(&a.dev, &cd, 9, &idesc(&cd, 9)) {
                assert_eq!(
                    eps.as_deref().map_or(0, <[EndpointRef]>::len),
                    usize::from(n)
                );
            }
            let after: Vec<u8> = cd.iter().map(|b| b.load(Ordering::Relaxed)).collect();
            assert_eq!(&after[end..], &bytes[end..]);
            for e in 0..4 {
                if let Some(at) = usbd_find_edesc(&cd, 0, 0, e) {
                    assert!(at < end);
                }
            }
        }
    }

    // N7.10a.c2: strings, device lines, the configuration walk and the enumeration of a
    // device over the device model (`fake_dev`).

    use alloc::boxed::Box;
    use alloc::string::String;

    use sysdefs::dev::usb::usb::{
        UPS_C_CONNECT_STATUS, UR_CLEAR_FEATURE, UR_GET_STATUS, UR_SET_FEATURE, USB_MAX_POWER,
        UT_READ_CLASS_OTHER, UT_WRITE_CLASS_OTHER,
    };

    use super::fake_dev::{self, World, WorldRef, string, string_units};
    use crate::dev::usb::usb_quirks::UsbdQuirks;
    use crate::dev::usb::usbdi::fake_hc::{Attached, take_log};
    use crate::dev::usb::usbdi::{USBD_INTERRUPTED, USBD_TOO_DEEP};
    use crate::dev::usb::usbdivar::UsbdPort;
    use crate::testutil::printf_count;

    /// The C string in `b`, as text.
    fn text(b: &[u8]) -> String {
        cstr(b).iter().map(|&c| char::from(c)).collect()
    }

    /// A controller whose requests `w` answers, its device of [`attach`] at address 0.
    fn modelled(w: &WorldRef) -> (&'static FakeHc, Attached) {
        let hc = FakeHc::make();
        let a = attach(hc);
        fake_dev::install(hc, w);
        let _ = hc.take_requests();
        (hc, a)
    }

    /// A device of the model answering at address 0 with `strings`.
    fn strings_world(strings: Vec<Vec<u8>>) -> WorldRef {
        let mut d = fake_dev::device(0xff, 0x1234, 0x5678, 64, 50);
        d.strings = strings;
        World::make(vec![d], Some(0))
    }

    #[test]
    fn errstr_names_every_status() {
        let cases = [
            (USBD_NORMAL_COMPLETION, "NORMAL_COMPLETION"),
            (USBD_INVAL, "INVAL"),
            (USBD_TOO_DEEP, "TOO_DEEP"),
            (USBD_INTERRUPTED, "INTERRUPTED"),
            (USBD_ERROR_MAX, "19"),
        ];
        for (st, name) in cases {
            assert_eq!(usbd_errstr(st), name);
        }
    }

    #[test]
    fn trim_spaces_cuts_both_ends() {
        let cases: [(&[u8], &str); 5] = [
            (b"  ab c \n \0junk", "ab c"),
            (b"abc", "abc"),
            (b"   \0", ""),
            (b"\n x\0", "\n x"),
            (b"x\n\n\0", "x"),
        ];
        for (input, want) in cases {
            let mut b = [0u8; 16];
            b[..input.len()].copy_from_slice(input);
            usbd_trim_spaces(&mut b);
            assert_eq!(text(&b), want, "{input:?}");
        }
    }

    #[test]
    fn print_bcd_formats_and_cuts() {
        let cases: [(i32, usize, &str, usize); 4] = [
            (0x0200, 8, "2.00", 4),
            (0x1234, 8, "12.34", 5),
            (0x0110, 3, "1.", 2),
            (0x0200, 0, "", 0),
        ];
        for (bcd, len, want, n) in cases {
            let mut b = [0xffu8; 8];
            assert_eq!(usbd_printBCD(&mut b[..len], bcd), n, "{bcd:#x}");
            if len > 0 {
                assert_eq!(text(&b[..len]), want);
            }
        }
    }

    /// `usbd_get_string`'s conversion of UTF-16LE, the C's table: a Latin-1 unit is its byte,
    /// a unit of the high byte alone is that byte with `UQ_SWAP_UNICODE` and `?` without, any
    /// other `?`; the string cut to the buffer less its NUL (row 117).
    #[test]
    fn get_string_converts_utf16() {
        let _g = serialize();
        let units = [0x0041, 0x4200, 0x00e9, 0x1234, 0x0000];
        let cases: [(u32, usize, &[u8]); 4] = [
            (0, 16, b"A?\xe9?\0"),
            (UQ_SWAP_UNICODE, 16, b"AB\xe9?\0"),
            (0, 3, b"A?\0"),
            (0, 1, b"\0"),
        ];
        for (quirk, buflen, want) in cases {
            let w = strings_world(vec![string_units(&[0x0409]), string_units(&units)]);
            let (hc, a) = modelled(&w);
            a.dev.langid.set(USBD_NOLANG);
            let q: &'static UsbdQuirks = Box::leak(Box::new(UsbdQuirks { uq_flags: quirk }));
            a.dev.set_quirks(q);
            let mut buf = vec![0xffu8; buflen];
            assert!(usbd_get_string(&a.dev, 1, &mut buf));
            assert_eq!(
                &buf[..want.len().min(buflen)],
                &want[..want.len().min(buflen)]
            );
            assert_eq!(a.dev.langid.get(), 0x0409);
            // The language table (length, then whole), then string 1 in English (twice).
            let reqs = hc.take_requests();
            let got: Vec<(u16, u16, u16)> = reqs
                .iter()
                .map(|r| (ugetw(r.wValue), ugetw(r.wIndex), ugetw(r.wLength)))
                .collect();
            assert_eq!(
                got,
                [
                    (0x0300, 0, 2),
                    (0x0300, 0, 4),
                    (0x0301, 0x0409, 2),
                    (0x0301, 0x0409, 12),
                ]
            );
        }
    }

    #[test]
    fn get_string_refusals() {
        let _g = serialize();
        // String 0, a device without strings, a failed request: no string, buffer untouched.
        let w = strings_world(vec![string_units(&[]), string("x")]);
        let (hc, a) = modelled(&w);
        let mut buf = [0xffu8; 4];
        assert!(!usbd_get_string(&a.dev, 0, &mut buf));
        assert!(hc.take_requests().is_empty());
        let q: &'static UsbdQuirks = Box::leak(Box::new(UsbdQuirks {
            uq_flags: UQ_NO_STRINGS,
        }));
        a.dev.set_quirks(q);
        assert!(!usbd_get_string(&a.dev, 1, &mut buf));
        assert!(hc.take_requests().is_empty());
        a.dev
            .set_quirks(&crate::dev::usb::usb_quirks::USBD_NO_QUIRK);
        // A language table too short: English.
        a.dev.langid.set(USBD_NOLANG);
        assert!(usbd_get_string(&a.dev, 1, &mut buf));
        assert_eq!(a.dev.langid.get(), 0);
        assert_eq!(text(&buf), "x");
        // A string the device does not have: stalled.
        assert!(!usbd_get_string(&a.dev, 7, &mut buf));
        assert_eq!(buf[0], b'x');
    }

    #[test]
    fn cache_devinfo_names_by_the_usbverbose_tables() {
        let _g = serialize();
        let w = strings_world(vec![string_units(&[0x0409])]);
        let (_hc, a) = modelled(&w);
        a.dev.langid.set(USBD_NOLANG);
        let mut dd = a.dev.ddesc();
        // No manufacturer, product or serial string: the tables name them.
        dd.iManufacturer = 0;
        dd.iProduct = 0;
        dd.iSerialNumber = 0;
        usetw(&mut dd.idVendor, 0x03f0);
        usetw(&mut dd.idProduct, 0x0004);
        a.dev.set_ddesc(&dd);
        assert_eq!(usbd_cache_devinfo(&a.dev), Ok(()));
        {
            let st = a.dev.strings.lock();
            assert_eq!(text(st.vendor.as_deref().unwrap_or(&[])), "Hewlett Packard");
            assert_eq!(text(st.product.as_deref().unwrap_or(&[])), "DeskJet 895C");
        }
        // A known vendor with an unknown product keeps the product's number.
        usetw(&mut dd.idProduct, 0xfffe);
        a.dev.set_ddesc(&dd);
        assert_eq!(usbd_cache_devinfo(&a.dev), Ok(()));
        let st = a.dev.strings.lock();
        assert_eq!(text(st.vendor.as_deref().unwrap_or(&[])), "Hewlett Packard");
        assert_eq!(text(st.product.as_deref().unwrap_or(&[])), "product 0xfffe");
    }

    #[test]
    fn cache_devinfo_trims_and_names_by_number() {
        let _g = serialize();
        let w = strings_world(vec![string_units(&[0x0409]), string("  Acme "), string("")]);
        let (_hc, a) = modelled(&w);
        a.dev.langid.set(USBD_NOLANG);
        let mut dd = a.dev.ddesc();
        dd.iManufacturer = 1;
        dd.iProduct = 2;
        dd.iSerialNumber = 0;
        usetw(&mut dd.idVendor, 0x1234);
        usetw(&mut dd.idProduct, 0x00ab);
        usetw(&mut dd.bcdUSB, 0x0200);
        usetw(&mut dd.bcdDevice, 0x0110);
        dd.bDeviceClass = 9;
        a.dev.set_ddesc(&dd);
        assert_eq!(usbd_cache_devinfo(&a.dev), Ok(()));
        {
            let st = a.dev.strings.lock();
            assert!(st.serial.is_none());
            assert_eq!(text(st.vendor.as_deref().unwrap_or(&[])), "Acme");
            assert_eq!(text(st.product.as_deref().unwrap_or(&[])), "product 0x00ab");
        }
        let mut line = [0u8; DEVINFOSIZE];
        usbd_devinfo(&a.dev, false, &mut line);
        assert_eq!(text(&line), "\"Acme product 0x00ab\" rev 2.00/1.10 addr 0");
        usbd_devinfo(&a.dev, true, &mut line);
        assert_eq!(
            text(&line),
            "\"Acme product 0x00ab\", class 9/0 rev 2.00/1.10 addr 0"
        );
        let mut short = [0u8; 12];
        usbd_devinfo(&a.dev, false, &mut short);
        assert_eq!(text(&short), "\"Acme produ");
    }

    /// A root port for a device on the bus of `a`: portno 0, the root's budget.
    fn root_port(a: &Attached) -> PortRef {
        a.bus.bdev_name.set(*b"fakehc0\0\0\0\0\0\0\0\0\0");
        a.bus.use_polling.set(1);
        let up = UsbdPort::alloc(0).unwrap_or_else(|| panic!("port"));
        up.power.set(USB_MAX_POWER);
        up
    }

    /// `usbd_new_device` of a high speed device on a root port: its address (the lowest free,
    /// 1), its configuration walk (header, whole, status, `SET_CONFIG`), its strings and its
    /// interface parsed; no driver wants it, so it stays configured with the generic line
    /// printed.
    #[test]
    fn new_device_addresses_and_configures() {
        let _s = serialize();
        let w = World::make(
            vec![fake_dev::device(0xff, 0x1234, 0x5678, 64, 50)],
            Some(0),
        );
        let (hc, a) = modelled(&w);
        let (_m, root) = root();
        let up = root_port(&a);
        let _ = take_log();
        let line = "\"Acme Widget\" rev 2.00/1.00 addr 1 at usbtst0 not configured";
        let before = printf_count(line);

        let err = usbd_new_device(&root, &a.bus, 0, i32::from(USB_SPEED_HIGH), 0, &up);
        assert_eq!(err, USBD_NORMAL_COMPLETION);

        let dev = a.bus.device(1).unwrap_or_else(|| panic!("device 1"));
        assert!(
            up.device
                .read()
                .as_ref()
                .is_some_and(|d| DeviceRef::ptr_eq(d, &dev))
        );
        assert_eq!(dev.address.get(), 1);
        assert_eq!(dev.config.get(), 1);
        assert_eq!(dev.power.get(), 100);
        assert_eq!(dev.self_powered.get(), 0);
        assert_eq!(dev.langid.get(), 0x0409);
        assert_eq!(dev.def_ep().edesc().wMaxPacketSize, [64, 0]);
        let cfg = dev.cfg().unwrap_or_else(|| panic!("configured"));
        assert_eq!(cfg.ifaces().len(), 1);
        assert_eq!(cfg.ifaces()[0].nendpt(), 1);
        assert!(dev.subdevs.lock().is_none());
        assert_eq!(fake_dev::lock(&w).devs[0].addr, 1);
        assert_eq!(fake_dev::lock(&w).devs[0].config, 1);
        assert_eq!(printf_count(line), before + 1);

        let got: Vec<(u8, u8, u16, u16)> = hc
            .take_requests()
            .iter()
            .map(|r| {
                (
                    r.bmRequestType,
                    r.bRequest,
                    ugetw(r.wValue),
                    ugetw(r.wLength),
                )
            })
            .collect();
        let gd = UR_GET_DESCRIPTOR;
        assert_eq!(
            got,
            [
                (UT_READ_DEVICE, gd, 0x0100, 8),
                (UT_WRITE_DEVICE, UR_SET_ADDRESS, 1, 0),
                (UT_READ_DEVICE, gd, 0x0100, 18),
                (UT_READ_DEVICE, gd, 0x0300, 2),
                (UT_READ_DEVICE, gd, 0x0300, 4),
                (UT_READ_DEVICE, gd, 0x0301, 2),
                (UT_READ_DEVICE, gd, 0x0301, 16),
                (UT_READ_DEVICE, gd, 0x0302, 2),
                (UT_READ_DEVICE, gd, 0x0302, 16),
                (UT_READ_DEVICE, gd, 0x0200, 9),
                (UT_READ_DEVICE, gd, 0x0200, 25),
                (UT_READ_DEVICE, UR_GET_STATUS, 0, 2),
                (UT_WRITE_DEVICE, UR_SET_CONFIG, 1, 0),
            ]
        );

        let mut di = hal::user::zeroed::<UsbDeviceInfo>();
        usbd_fill_deviceinfo(&dev, &mut di);
        assert_eq!(di.udi_addr, 1);
        assert_eq!(text(&di.udi_vendor), "Acme");
        assert_eq!(text(&di.udi_product), "Widget");
        assert_eq!(text(&di.udi_release), "1.00");
        assert_eq!((di.udi_vendorNo, di.udi_productNo), (0x1234, 0x5678));
        assert_eq!(
            (di.udi_config, di.udi_power, di.udi_speed),
            (1, 100, USB_SPEED_HIGH)
        );
        assert_eq!(usbd_get_routestring(&dev), Some(0));

        // The current configuration, copied whole; index 0 fetched again.
        let cur = usbd_get_cdesc(&dev, USB_CURRENT_CONFIG_INDEX).unwrap_or_default();
        assert_eq!(cur, fake_dev::lock(&w).devs[0].cdesc);
        assert_eq!(usbd_get_cdesc(&dev, 0), Some(cur));
        assert_eq!(usbd_get_cdesc(&dev, 3), None);

        // Detached: the address free again, the device unconfigured.
        assert_eq!(usbd_detach(&dev, &root), Ok(()));
        assert!(a.bus.device(1).is_none());
        assert!(dev.cfg().is_none());
        assert!(dev.default_pipe().is_none());
        assert_eq!(usbd_getnewaddr(&a.bus), Some(1));
        let _ = take_log();
    }

    /// `usbd_reset_port`'s sequence on a hub's port, table-driven: `SET_FEATURE(PORT_RESET)`,
    /// then `GET_STATUS` until the reset change (ten at most), `CLEAR_FEATURE(C_PORT_RESET)`
    /// even after a timeout; an empty port ends at its first status; a refused request is
    /// `EIO`. `usbd_port_disown_to_1_1` waits the same way and clears nothing.
    #[test]
    fn reset_port_sequence() {
        let _g = serialize();
        let sf = (UT_WRITE_CLASS_OTHER, UR_SET_FEATURE);
        let gs = (UT_READ_CLASS_OTHER, UR_GET_STATUS);
        let cf = (UT_WRITE_CLASS_OTHER, UR_CLEAR_FEATURE);
        let cases: [(&str, i32, Result<(), Errno>, usize, usize); 7] = [
            // name, port, result, GET_STATUS count, CLEAR_FEATURE count
            ("plugged", 1, Ok(()), 1, 1),
            ("empty", 2, Ok(()), 1, 0),
            ("stuck", 3, Err(Errno::ETIMEDOUT), 10, 1),
            ("no such port", 9, Err(Errno::EIO), 0, 0),
            // The C's `--n` is not taken once the change is seen: the tenth read ends well.
            ("change on the tenth read", 4, Ok(()), 10, 1),
            ("change on the fifth read", 5, Ok(()), 5, 1),
            (
                "change on the eleventh read",
                6,
                Err(Errno::ETIMEDOUT),
                10,
                1,
            ),
        ];
        for (name, port, want, ngs, ncf) in cases {
            let mut hub = fake_dev::hub(6, 1, 2);
            if let Some((_, ports)) = hub.hub.as_mut() {
                ports[2].stuck = true;
                ports[3].late = 10;
                ports[4].late = 5;
                ports[5].late = 11;
            }
            // The hub at address 5, so the device a reset puts at address 0 is not it.
            hub.addr = 5;
            let w = World::make(vec![hub, fake_dev::device(0xff, 1, 2, 64, 50)], None);
            {
                let mut wl = fake_dev::lock(&w);
                wl.plug(0, 1, 1, 0);
                wl.plug(0, 3, 1, 0);
                wl.plug(0, 4, 1, 0);
                wl.plug(0, 5, 1, 0);
                wl.plug(0, 6, 1, 0);
            }
            let (hc, a) = modelled(&w);
            a.dev.address.set(5);
            a.bus.use_polling.set(1);
            assert_eq!(usbd_reset_port(&a.dev, port), want, "{name}");
            let reqs = hc.take_requests();
            let count = |k: (u8, u8)| {
                reqs.iter()
                    .filter(|r| (r.bmRequestType, r.bRequest) == k)
                    .count()
            };
            assert_eq!(count(sf), 1, "{name}");
            assert_eq!(count(gs), ngs, "{name}");
            assert_eq!(count(cf), ncf, "{name}");
            if ncf == 1 {
                assert_eq!(
                    reqs.last().map(|r| ugetw(r.wValue)),
                    Some(UHF_C_PORT_RESET as u16)
                );
            }
            if name == "plugged" {
                let wl = fake_dev::lock(&w);
                let p = &wl.devs[0].hub.as_ref().map(|h| &h.1[0]);
                assert_eq!(p.map(|p| p.change), Some(UPS_C_CONNECT_STATUS));
                assert_eq!(wl.default, Some(1));
            }
        }

        // The disown request: the same wait, `USBD_TIMEOUT` for a reset that never ends.
        let mut hub = fake_dev::hub(1, 1, 2);
        if let Some((_, ports)) = hub.hub.as_mut() {
            ports[0].stuck = true;
        }
        hub.addr = 5;
        let w = World::make(vec![hub, fake_dev::device(0xff, 1, 2, 64, 50)], None);
        fake_dev::lock(&w).plug(0, 1, 1, 0);
        let (hc, a) = modelled(&w);
        a.dev.address.set(5);
        a.bus.use_polling.set(1);
        assert_eq!(usbd_port_disown_to_1_1(&a.dev, 1), USBD_TIMEOUT);
        assert_eq!(hc.take_requests().len(), 11);
        fake_dev::lock(&w).unplug(0, 1);
        assert_eq!(usbd_port_disown_to_1_1(&a.dev, 1), USBD_NORMAL_COMPLETION);
        assert_eq!(hc.take_requests().len(), 2);

        // A disown whose reset change comes on the tenth read ends well (the C's `--n` is
        // not taken once the change is seen); on the eleventh it is too late.
        for (late, want, nreq) in [
            (10u8, USBD_NORMAL_COMPLETION, 11),
            (3, USBD_NORMAL_COMPLETION, 4),
            (11, USBD_TIMEOUT, 11),
        ] {
            let mut hub = fake_dev::hub(1, 1, 2);
            if let Some((_, ports)) = hub.hub.as_mut() {
                ports[0].late = late;
            }
            hub.addr = 5;
            let w = World::make(vec![hub, fake_dev::device(0xff, 1, 2, 64, 50)], None);
            fake_dev::lock(&w).plug(0, 1, 1, 0);
            let (hc, a) = modelled(&w);
            a.dev.address.set(5);
            a.bus.use_polling.set(1);
            assert_eq!(usbd_port_disown_to_1_1(&a.dev, 1), want, "late {late}");
            assert_eq!(hc.take_requests().len(), nreq, "late {late}");
        }
        let _ = take_log();
    }

    /// A full speed device's packet size is the one its descriptor names; a device that asks
    /// more power than its port has is refused with the C's message, and freed.
    #[test]
    fn new_device_packet_size_and_power_budget() {
        let _s = serialize();
        let w = World::make(
            vec![fake_dev::device(0xff, 0x1234, 0x5678, 8, 250)],
            Some(0),
        );
        let (_hc, a) = modelled(&w);
        let (_m, root) = root();
        let up = root_port(&a);
        let msg = "fakehc0: device addr 1 (config 1) exceeds power budget, 500 mA > 500 mA";
        let fail = "usbtst0: port 0, set config 0 at addr 1 failed";
        let (m0, f0) = (printf_count(msg), printf_count(fail));

        // 500 mA on a 500 mA port is within budget.
        let err = usbd_new_device(&root, &a.bus, 0, i32::from(USB_SPEED_FULL), 0, &up);
        assert_eq!(err, USBD_NORMAL_COMPLETION);
        let dev = a.bus.device(1).unwrap_or_else(|| panic!("device 1"));
        assert_eq!(dev.def_ep().edesc().wMaxPacketSize, [8, 0]);
        assert_eq!(usbd_detach(&dev, &root), Ok(()));
        up.device.replace(None);

        // 500 mA on a 100 mA port is not: the device goes.
        up.power.set(100);
        {
            let mut wl = fake_dev::lock(&w);
            wl.devs[0].addr = 0;
            wl.default = Some(0);
        }
        let msg = "fakehc0: device addr 1 (config 1) exceeds power budget, 500 mA > 100 mA";
        let m1 = printf_count(msg);
        let err = usbd_new_device(&root, &a.bus, 0, i32::from(USB_SPEED_FULL), 0, &up);
        assert_eq!(err, USBD_NO_POWER);
        assert_eq!(printf_count(msg), m1 + 1);
        assert_eq!(printf_count(fail), f0 + 1);
        assert!(a.bus.device(1).is_none());
        assert!(up.device.read().is_none());
        let _ = (m0, take_log());
    }

    /// A bad answer fails the enumeration: no speed, a descriptor of another type, a packet
    /// size no low speed device may have.
    #[test]
    fn new_device_refusals() {
        let _s = serialize();
        let mut bad = fake_dev::device(0xff, 1, 2, 64, 50);
        bad.ddesc[1] = UDESC_CONFIG;
        let w = World::make(vec![bad, fake_dev::device(0xff, 1, 2, 16, 50)], Some(0));
        let (_hc, a) = modelled(&w);
        let (_m, root) = root();
        let up = root_port(&a);

        assert_eq!(usbd_new_device(&root, &a.bus, 0, 9, 0, &up), USBD_INVAL);
        let hs = i32::from(USB_SPEED_HIGH);
        assert_eq!(usbd_new_device(&root, &a.bus, 0, hs, 0, &up), USBD_INVAL);
        assert!(up.device.read().is_none());
        assert!(a.bus.device(1).is_none());

        fake_dev::lock(&w).default = Some(1);
        let ls = i32::from(USB_SPEED_LOW);
        assert_eq!(usbd_new_device(&root, &a.bus, 0, ls, 0, &up), USBD_INVAL);
        assert!(up.device.read().is_none());
        let _ = take_log();
    }
}
/* </TESTS> */

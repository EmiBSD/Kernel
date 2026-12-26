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
//! Helpers for USB drivers: `<dev/usb/usbdi_util.h>` and `dev/usb/usbdi_util.c`, the
//! standard and hub/HID class requests as synchronous control transfers.
//!
//! Upstream: sys/dev/usb/usbdi_util.h @ 3ce1f3f79392, sys/dev/usb/usbdi_util.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usbdi_util.rs@e8249449d905
//!
//! ## Deviations
//! - The header also declares `usbd_get_string_desc`, `usbd_delay_ms`, `usbd_set_config_no`
//!   and `usbd_set_config_index`, which `usb_subr.c` defines: they are `usb_subr.rs`'s.
//! - `usbd_get_hid_descriptor` stops at a descriptor of length 0, where the C loops for ever,
//!   and answers only a HID descriptor whose structure fits before the configuration's end,
//!   where the C hands out one that may run past it (`docs/OPENBSD_BUGS.md` row 130).
//! - `usbd_get_hub_descriptor` and `usbd_get_hub_ss_descriptor` for 255 ports ask one byte
//!   more than the descriptor holds (`(nports + 1) / 8` is 32 then, the structure's 32
//!   `DeviceRemovable` bytes start one byte later than `USB_HUB_DESCRIPTOR_SIZE` counts), which
//!   the C reads past the caller's structure; here the core refuses the request with
//!   `USBD_INVAL` and its line (`docs/OPENBSD_BUGS.md` row 131). Up to 254 ports, as the C.
//! - `USB_DEBUG` is not in GENERIC: the `DPRINTF`s are absent.
//!
//! ## Redesign
//! - N7.10a.c1, written beside `bsd`'s copy (the class drivers keep LZ's until their slices).
//! - The `void *` buffers are byte slices, at least the request's `wLength` long (the core
//!   refuses a shorter one). The typed requests take the structure they fill by `&mut`, read
//!   into its bytes on the stack and written back whole (a short answer leaves the rest of the
//!   structure as it was, as the C's read into it does): LZ's `as_bytes_mut` views (the
//!   `unsafe` trait `UsbWire`) are not needed.
//! - The device is a counted handle ([`DeviceRef`]), as `usbd_do_request` takes it.
//! - `usbd_get_hid_descriptor` takes the interface whose current setting the C's `id` is (its
//!   two callers pass `usbd_get_interface_descriptor(iface)`) and answers a copy of the HID
//!   descriptor: the configuration's bytes are atomic, so the C's pointer into them is an
//!   offset and a read.

use sysdefs::base::param::PZERO;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::usb::usb::{
    UDESC_HUB, UDESC_INTERFACE, UDESC_SS_HUB, UR_CLEAR_FEATURE, UR_GET_CONFIG, UR_GET_DESCRIPTOR,
    UR_GET_STATUS, UR_SET_DEPTH, UR_SET_FEATURE, USB_HUB_DESCRIPTOR_SIZE,
    USB_HUB_SS_DESCRIPTOR_SIZE, UT_READ_CLASS_DEVICE, UT_READ_CLASS_OTHER, UT_READ_DEVICE,
    UT_READ_INTERFACE, UT_WRITE_CLASS_DEVICE, UT_WRITE_CLASS_INTERFACE, UT_WRITE_CLASS_OTHER,
    UT_WRITE_ENDPOINT, UsbDeviceRequest, UsbHubDescriptor, UsbHubSsDescriptor, UsbPortStatus,
    UsbStatus, usetw, usetw2,
};
use sysdefs::dev::usb::usbhid::{UDESC_HID, UDESC_REPORT, UR_SET_IDLE, UsbHidDescriptor};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::device::Device;
use crate::dev::usb::usbdi::{UsbdStatus, usbd_do_request};
use crate::dev::usb::usbdivar::{DeviceRef, UsbdDevice, UsbdInterface, cdesc_at};
use crate::time::clock::sec_to_nsec;

/// The largest structure a typed request reads (`usb_hub_descriptor_t`'s 40 bytes, and room).
const TYPED_MAX: usize = 64;

/// A request with `bmRequestType`, `bRequest`, `wValue`, `wIndex` and `wLength` filled.
fn request(rtype: u8, req: u8, value: u16, index: u16, len: u16) -> UsbDeviceRequest {
    let mut r = UsbDeviceRequest {
        bmRequestType: rtype,
        bRequest: req,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut r.wValue, value);
    usetw(&mut r.wIndex, index);
    usetw(&mut r.wLength, len);
    r
}

/// `usbd_do_request(dev, req, out)` for a structure: its bytes on the stack, the answer read
/// into them, the structure written back whole.
fn request_into<T: AbiPod>(dev: &DeviceRef, req: UsbDeviceRequest, out: &mut T) -> UsbdStatus {
    let n = size_of::<T>();
    if n > TYPED_MAX {
        kpanic(format_args!("usbdi_util: a typed request of {n} bytes"));
    }
    let mut buf = [0u8; TYPED_MAX];
    let buf = &mut buf[..n];
    if !hal::mem::pod::put(buf, 0, out) {
        kpanic(format_args!("usbdi_util: a typed request's buffer"));
    }
    let err = usbd_do_request(dev, &req, buf);
    if let Some(v) = hal::mem::pod::at::<T>(buf, 0) {
        *out = v;
    }
    err
}

/// `usbd_get_desc`: `GET_DESCRIPTOR(type, index)` of `len` bytes into `desc`.
pub fn usbd_get_desc(
    dev: &DeviceRef,
    type_: i32,
    index: i32,
    len: i32,
    desc: &mut [u8],
) -> UsbdStatus {
    let mut req = request(UT_READ_DEVICE, UR_GET_DESCRIPTOR, 0, 0, len as u16);
    usetw2(&mut req.wValue, type_ as u8, index as u8);
    usbd_do_request(dev, &req, desc)
}

/// `usbd_get_device_status`.
pub fn usbd_get_device_status(dev: &DeviceRef, st: &mut UsbStatus) -> UsbdStatus {
    let req = request(
        UT_READ_DEVICE,
        UR_GET_STATUS,
        0,
        0,
        size_of::<UsbStatus>() as u16,
    );
    request_into(dev, req, st)
}

/// `usbd_get_hub_descriptor`: the hub descriptor for a hub of `nports` ports.
pub fn usbd_get_hub_descriptor(
    dev: &DeviceRef,
    hd: &mut UsbHubDescriptor,
    nports: u8,
) -> UsbdStatus {
    let len = (USB_HUB_DESCRIPTOR_SIZE + (usize::from(nports) + 1) / 8) as u16;
    let mut req = request(UT_READ_CLASS_DEVICE, UR_GET_DESCRIPTOR, 0, 0, len);
    usetw2(&mut req.wValue, UDESC_HUB, 0);
    request_into(dev, req, hd)
}

/// `usbd_get_hub_ss_descriptor`: the super speed hub descriptor for `nports` ports.
pub fn usbd_get_hub_ss_descriptor(
    dev: &DeviceRef,
    hd: &mut UsbHubSsDescriptor,
    nports: u8,
) -> UsbdStatus {
    let len = (USB_HUB_SS_DESCRIPTOR_SIZE + (usize::from(nports) + 1) / 8) as u16;
    let mut req = request(UT_READ_CLASS_DEVICE, UR_GET_DESCRIPTOR, 0, 0, len);
    usetw2(&mut req.wValue, UDESC_SS_HUB, 0);
    request_into(dev, req, hd)
}

/// `usbd_get_port_status`.
pub fn usbd_get_port_status(dev: &DeviceRef, port: i32, ps: &mut UsbPortStatus) -> UsbdStatus {
    let req = request(
        UT_READ_CLASS_OTHER,
        UR_GET_STATUS,
        0,
        port as u16,
        size_of::<UsbPortStatus>() as u16,
    );
    request_into(dev, req, ps)
}

/// `usbd_set_hub_depth`.
pub fn usbd_set_hub_depth(dev: &DeviceRef, depth: i32) -> UsbdStatus {
    let req = request(UT_WRITE_CLASS_DEVICE, UR_SET_DEPTH, depth as u16, 0, 0);
    usbd_do_request(dev, &req, &mut [])
}

/// `usbd_clear_port_feature`.
pub fn usbd_clear_port_feature(dev: &DeviceRef, port: i32, sel: i32) -> UsbdStatus {
    let req = request(
        UT_WRITE_CLASS_OTHER,
        UR_CLEAR_FEATURE,
        sel as u16,
        port as u16,
        0,
    );
    usbd_do_request(dev, &req, &mut [])
}

/// `usbd_clear_endpoint_feature`.
pub fn usbd_clear_endpoint_feature(dev: &DeviceRef, epaddr: i32, sel: i32) -> UsbdStatus {
    let req = request(
        UT_WRITE_ENDPOINT,
        UR_CLEAR_FEATURE,
        sel as u16,
        epaddr as u16,
        0,
    );
    usbd_do_request(dev, &req, &mut [])
}

/// `usbd_set_port_feature`.
pub fn usbd_set_port_feature(dev: &DeviceRef, port: i32, sel: i32) -> UsbdStatus {
    let req = request(
        UT_WRITE_CLASS_OTHER,
        UR_SET_FEATURE,
        sel as u16,
        port as u16,
        0,
    );
    usbd_do_request(dev, &req, &mut [])
}

/// `usbd_set_idle`.
pub fn usbd_set_idle(dev: &DeviceRef, ifaceno: i32, duration: i32, id: i32) -> UsbdStatus {
    let mut req = request(UT_WRITE_CLASS_INTERFACE, UR_SET_IDLE, 0, ifaceno as u16, 0);
    usetw2(&mut req.wValue, duration as u8, id as u8);
    usbd_do_request(dev, &req, &mut [])
}

/// `usbd_get_report_descriptor`: `len` bytes of the HID report descriptor into `data`.
pub fn usbd_get_report_descriptor(
    dev: &DeviceRef,
    ifaceno: i32,
    data: &mut [u8],
    len: i32,
) -> UsbdStatus {
    let mut req = request(
        UT_READ_INTERFACE,
        UR_GET_DESCRIPTOR,
        0,
        ifaceno as u16,
        len as u16,
    );
    usetw2(&mut req.wValue, UDESC_REPORT, 0); // report id should be 0
    usbd_do_request(dev, &req, data)
}

/// `usbd_get_hid_descriptor`: the HID descriptor that follows the descriptor of `iface`'s
/// current setting in `dev`'s configuration, before the next interface; `None` when there is
/// none, at a descriptor of length 0 (row 130) or when it does not fit before the end.
pub fn usbd_get_hid_descriptor(
    dev: &UsbdDevice,
    iface: &UsbdInterface,
) -> Option<UsbHidDescriptor> {
    let cfg = dev.cfg()?;
    let alt = iface.alt()?;
    let cd = cfg.bytes();
    let end = cdesc_at::<sysdefs::dev::usb::usb::UsbConfigDescriptor>(cd, 0)
        .map_or(0, |c| {
            usize::from(sysdefs::dev::usb::usb::ugetw(c.wTotalLength))
        })
        .min(cd.len());
    let byte = |i: usize| {
        cd.get(i)
            .map_or(0, |b| b.load(core::sync::atomic::Ordering::Relaxed))
    };
    let mut p = alt.idesc_off + usize::from(alt.idesc.bLength);
    while p < end {
        let blen = usize::from(byte(p));
        let btype = if p + 1 < end { byte(p + 1) } else { 0 };
        if p + blen <= end && btype == UDESC_HID {
            return cdesc_at(&cd[..end], p);
        }
        if btype == UDESC_INTERFACE || blen == 0 {
            break;
        }
        p += blen;
    }
    None
}

/// `usbd_get_config`: the device's current configuration value.
pub fn usbd_get_config(dev: &DeviceRef, conf: &mut u8) -> UsbdStatus {
    let req = request(UT_READ_DEVICE, UR_GET_CONFIG, 0, 0, 1);
    usbd_do_request(dev, &req, core::slice::from_mut(conf))
}

/// `usb_detach_wait`: waits (up to a minute) for `usb_detach_wakeup` on `dv`.
pub fn usb_detach_wait(dv: &Device) {
    if hal::sync::sleep::tsleep_nsec(core::ptr::from_ref(dv), PZERO, "usbdet", sec_to_nsec(60))
        .is_err()
    {
        printf(format_args!(
            "usb_detach_wait: {} didn't detach\n",
            dv.xname()
        ));
    }
}

/// `usb_detach_wakeup`.
pub fn usb_detach_wakeup(dv: &Device) {
    hal::sync::sleep::wakeup(core::ptr::from_ref(dv));
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use hal::mem::malloc::{M_NOWAIT, MArray};
    use sysdefs::dev::usb::usb::{UDESC_CONFIG, UDESC_ENDPOINT, UE_INTERRUPT, ugetw};

    use super::*;
    use crate::dev::usb::usb_subr::usbd_fill_iface_data;
    use crate::dev::usb::usbdi::fake_hc::{Attached, COMPLETE, FakeHc, attach, serialize};
    use crate::dev::usb::usbdi::{USBD_INVAL, USBD_NORMAL_COMPLETION, USBD_SHORT_XFER};
    use crate::dev::usb::usbdivar::{M_USB, UsbdConfig};

    /// A request's five fields.
    fn fields(r: UsbDeviceRequest) -> (u8, u8, u16, u16, u16) {
        (
            r.bmRequestType,
            r.bRequest,
            ugetw(r.wValue),
            ugetw(r.wIndex),
            ugetw(r.wLength),
        )
    }

    #[test]
    fn each_helper_sends_the_c_request() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(COMPLETE, Ordering::Relaxed);
        let d = &a.dev;
        let mut buf = [0u8; 64];
        let mut st = UsbStatus { wStatus: [0; 2] };
        let mut ps = UsbPortStatus {
            wPortStatus: [0; 2],
            wPortChange: [0; 2],
        };
        let mut conf = 0u8;
        // The USB specification's values for each request (chapter 9 and 11, the HID class).
        let want: [(u8, u8, u16, u16, u16); 14] = [
            (0x80, 0x06, 0x0201, 0, 9),
            (0x80, 0x00, 0, 0, 2),
            (0xa3, 0x00, 0, 3, 4),
            (0x20, 0x0c, 2, 0, 0),
            (0x23, 0x01, 16, 3, 0),
            (0x02, 0x01, 0, 0x81, 0),
            (0x23, 0x03, 4, 1, 0),
            (0x21, 0x0a, 0, 0, 0),
            (0x21, 0x0a, 0x0502, 1, 0),
            (0x81, 0x06, 0x2200, 0, 50),
            (0x80, 0x08, 0, 0, 1),
            (0xa0, 0x06, 0x2900, 0, 8),
            (0xa0, 0x06, 0x2900, 0, 9),
            (0xa0, 0x06, 0x2a00, 0, 13),
        ];
        let got = [
            usbd_get_desc(d, i32::from(UDESC_CONFIG), 1, 9, &mut buf),
            usbd_get_device_status(d, &mut st),
            usbd_get_port_status(d, 3, &mut ps),
            usbd_set_hub_depth(d, 2),
            usbd_clear_port_feature(d, 3, 16),
            usbd_clear_endpoint_feature(d, 0x81, 0),
            usbd_set_port_feature(d, 1, 4),
            usbd_set_idle(d, 0, 0, 0),
            usbd_set_idle(d, 1, 5, 2),
            usbd_get_report_descriptor(d, 0, &mut buf, 50),
            usbd_get_config(d, &mut conf),
        ];
        assert!(got.iter().all(|s| *s == USBD_NORMAL_COMPLETION));
        let mut hd = UsbHubDescriptor {
            bDescLength: 0,
            bDescriptorType: 0,
            bNbrPorts: 0,
            wHubCharacteristics: [0; 2],
            bPwrOn2PwrGood: 0,
            bHubContrCurrent: 0,
            DeviceRemovable: [0; 32],
        };
        // (nports + 1) / 8 bytes of DeviceRemovable after the 8 fixed ones, as the C asks.
        assert_eq!(
            usbd_get_hub_descriptor(d, &mut hd, 4),
            USBD_NORMAL_COMPLETION
        );
        assert_eq!(
            usbd_get_hub_descriptor(d, &mut hd, 7),
            USBD_NORMAL_COMPLETION
        );
        let mut ss = UsbHubSsDescriptor {
            bDescLength: 0,
            bDescriptorType: 0,
            bNbrPorts: 0,
            wHubCharacteristics: [0; 2],
            bPwrOn2PwrGood: 0,
            bHubContrCurrent: 0,
            bHubHdrDecLat: 0,
            wHubDelay: [0; 2],
            DeviceRemovable: [0; 32],
        };
        assert_eq!(
            usbd_get_hub_ss_descriptor(d, &mut ss, 15),
            USBD_NORMAL_COMPLETION
        );
        let sent: Vec<_> = hc.take_requests().into_iter().map(fields).collect();
        assert_eq!(sent, want);
        // The answers landed in the structures.
        assert_eq!(st.wStatus, [0xa5, 0xa6]);
        assert_eq!(
            (ps.wPortStatus, ps.wPortChange),
            ([0xa5, 0xa6], [0xa7, 0xa8])
        );
        assert_eq!(conf, 0xa5);
        assert_eq!(hd.bDescLength, 0xa5);
        assert_eq!(hd.DeviceRemovable[..3], [0xac, 0xad, 0]);
        // 13 bytes: DeviceRemovable starts at byte 10.
        assert_eq!(ss.DeviceRemovable[..4], [0xaf, 0xb0, 0xb1, 0]);
    }

    #[test]
    fn a_short_answer_leaves_the_rest_of_the_structure() {
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(COMPLETE, Ordering::Relaxed);
        hc.short_by.store(2, Ordering::Relaxed);
        let mut ps = UsbPortStatus {
            wPortStatus: [1, 2],
            wPortChange: [3, 4],
        };
        assert_eq!(usbd_get_port_status(&a.dev, 1, &mut ps), USBD_SHORT_XFER);
        assert_eq!((ps.wPortStatus, ps.wPortChange), ([0xa5, 0xa6], [3, 4]));
    }

    /// `a`'s device given the configuration `cd` (one interface, setting 0 filled).
    fn configure(a: &Attached, cd: &[u8]) {
        let ifaces = MArray::new(M_USB, M_NOWAIT, 1, |_| a.iface.clone());
        let bytes = UsbdConfig::bytes_alloc(cd).expect("bytes");
        a.dev
            .set_cfg(Some(UsbdConfig::alloc(bytes, ifaces).expect("cfg")));
        assert_eq!(usbd_fill_iface_data(&a.dev, 0, 0), USBD_NORMAL_COMPLETION);
    }

    /// A configuration: the interface, its endpoint, then `tail` (the search runs from the
    /// interface descriptor to the next interface, over the endpoints, as the C's).
    fn hid_config(tail: &[u8]) -> Vec<u8> {
        let total = 9 + 9 + 7 + tail.len();
        let mut v = vec![9, UDESC_CONFIG, total as u8, 0, 1, 1, 0, 0x80, 50];
        v.extend_from_slice(&[9, UDESC_INTERFACE, 0, 0, 1, 3, 1, 1, 0]);
        v.extend_from_slice(&[7, UDESC_ENDPOINT, 0x81, UE_INTERRUPT, 8, 0, 10]);
        v.extend_from_slice(tail);
        v
    }

    #[test]
    fn the_hid_descriptor_is_found_before_the_next_interface() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        let hid = [9, UDESC_HID, 0x11, 0x01, 0, 1, UDESC_REPORT, 63, 0];
        let class = [4, 0x24, 0, 0];
        let next_iface = [9, UDESC_INTERFACE, 1, 0, 0, 3, 0, 0, 0];
        let zero = [0, 0x24];
        // (case, the descriptors between the interface and its endpoint, found)
        let mut after_class = class.to_vec();
        after_class.extend_from_slice(&hid);
        let mut after_iface = next_iface.to_vec();
        after_iface.extend_from_slice(&hid);
        let mut after_zero = zero.to_vec();
        after_zero.extend_from_slice(&hid);
        let cases: [(&str, Vec<u8>, bool); 5] = [
            ("first", hid.to_vec(), true),
            ("after a class descriptor", after_class, true),
            ("after the next interface", after_iface, false),
            // Row 114: the C loops for ever.
            ("after a zero length", after_zero, false),
            ("none", class.to_vec(), false),
        ];
        for (name, tail, found) in cases {
            configure(&a, &hid_config(&tail));
            let got = usbd_get_hid_descriptor(&a.dev, &a.iface);
            assert_eq!(got.is_some(), found, "{name}");
            if let Some(h) = got {
                assert_eq!(h.bcdHID, [0x11, 0x01], "{name}");
                assert_eq!(h.descrs[0].bDescriptorType, UDESC_REPORT, "{name}");
                assert_eq!(ugetw(h.descrs[0].wDescriptorLength), 63, "{name}");
            }
        }
        // A HID descriptor shorter than its structure at the configuration's end: refused
        // (the C hands out a structure that runs past wTotalLength).
        let mut cd = vec![9, UDESC_CONFIG, 24, 0, 1, 1, 0, 0x80, 50];
        cd.extend_from_slice(&[9, UDESC_INTERFACE, 0, 0, 0, 3, 1, 1, 0]);
        cd.extend_from_slice(&[6, UDESC_HID, 0x11, 0x01, 0, 1]);
        configure(&a, &cd);
        assert!(usbd_get_hid_descriptor(&a.dev, &a.iface).is_none());
    }
    #[test]
    fn a_hub_descriptor_for_255_ports_is_refused_not_overrun() {
        // docs/OPENBSD_BUGS.md row 131.
        let _g = serialize();
        let hc = FakeHc::make();
        let a = attach(hc);
        hc.mode.store(COMPLETE, Ordering::Relaxed);
        let d = &a.dev;
        let mut hd = UsbHubDescriptor {
            bDescLength: 0,
            bDescriptorType: 0,
            bNbrPorts: 0,
            wHubCharacteristics: [0; 2],
            bPwrOn2PwrGood: 0,
            bHubContrCurrent: 0,
            DeviceRemovable: [0; 32],
        };
        let mut ss = UsbHubSsDescriptor {
            bDescLength: 0,
            bDescriptorType: 0,
            bNbrPorts: 0,
            wHubCharacteristics: [0; 2],
            bPwrOn2PwrGood: 0,
            bHubContrCurrent: 0,
            bHubHdrDecLat: 0,
            wHubDelay: [0; 2],
            DeviceRemovable: [0; 32],
        };
        // 254 ports: the whole structure, asked and read.
        assert_eq!(
            usbd_get_hub_descriptor(d, &mut hd, 254),
            USBD_NORMAL_COMPLETION
        );
        assert_eq!(
            usbd_get_hub_ss_descriptor(d, &mut ss, 254),
            USBD_NORMAL_COMPLETION
        );
        let lens: Vec<u16> = hc
            .take_requests()
            .iter()
            .map(|r| ugetw(r.wLength))
            .collect();
        assert_eq!(
            lens,
            vec![
                size_of::<UsbHubDescriptor>() as u16,
                size_of::<UsbHubSsDescriptor>() as u16
            ]
        );
        // 255: one byte past it, refused before anything is sent.
        let line = "bytes of data for a request of";
        let before = crate::testutil::printf_count(line);
        assert_eq!(usbd_get_hub_descriptor(d, &mut hd, 255), USBD_INVAL);
        assert_eq!(usbd_get_hub_ss_descriptor(d, &mut ss, 255), USBD_INVAL);
        assert_eq!(crate::testutil::printf_count(line), before + 2);
        assert_eq!(hc.take_requests(), Vec::<UsbDeviceRequest>::new());
    }

    /// `<dev/usb/usb.h>`'s structures read through `hal::mem::pod`'s checked views: a short or
    /// overflowing range is no structure, and the fields are the bytes'.
    #[test]
    fn the_headers_structures_read_through_the_checked_views() {
        use hal::mem::pod::{view, view_mut};
        use sysdefs::dev::usb::usb::{
            UsbConfigDescriptor, UsbDescriptor, UsbHubDescriptor, uhd_not_remov,
        };
        let bytes = [9u8, UDESC_CONFIG, 0x20, 0x00, 1, 1, 0, 0x80, 50, 0xff];
        let cd = view::<UsbConfigDescriptor>(&bytes, 0).unwrap();
        assert_eq!(ugetw(cd.wTotalLength), 32);
        assert_eq!(cd.bMaxPower, 50);
        assert!(view::<UsbConfigDescriptor>(&bytes, 2).is_none());
        assert!(view::<UsbDescriptor>(&bytes, usize::MAX).is_none());
        let mut raw = [0u8; core::mem::size_of::<UsbHubDescriptor>()];
        let hd = view_mut::<UsbHubDescriptor>(&mut raw, 0).unwrap();
        hd.DeviceRemovable[1] = 0x04;
        assert_eq!(uhd_not_remov(hd, 10), 1);
        assert_eq!(uhd_not_remov(hd, 9), 0);
    }
}
/* </TESTS> */

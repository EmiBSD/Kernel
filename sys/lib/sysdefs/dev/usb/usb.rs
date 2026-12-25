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
 * Copyright (c) 1998, 2002 The NetBSD Foundation, Inc.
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
//! `<dev/usb/usb.h>`: the USB requests, descriptors, class codes and the `usb(4)` ioctls
//! (`/dev/usb*`, `ugen(4)`), as data.
//!
//! Upstream: sys/dev/usb/usb.h @ 3ce1f3f79392, sys/dev/usb/usb.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb.rs@e8249449d905
//!
//! The descriptors and requests are `__packed` structures of bytes and little-endian byte
//! pairs (`uWord`, `uDWord`); here they are `#[repr(C)]` structures of `u8` and `[u8; N]`,
//! declared by [`usb_wire!`](crate::usb_wire) (which makes them [`AbiPod`] and checks their
//! alignment of 1: no padding, any bytes a valid value), read and written with
//! [`ugetw`]/[`usetw`] as the C's `UGETW`/`USETW`.
//!
//! ## Deviations
//! - The function-like macros are lowercase `const fn`s (`docs/C_TO_RUST.md`): `ugetw`,
//!   `usetw`, `usetw2`, `ugetdw`, `usetdw`, `ue_get_dir`, `ue_set_dir`, `ue_get_addr`,
//!   `ue_get_xfertype`, `ue_get_iso_type`, `ue_get_trans`, `ue_get_size`,
//!   `uce_bulk_max_streams`, `uce_isoc_mult`, `uce_isoc_ssp_iso`, `uhd_not_remov`,
//!   `ups_port_ls_get`, `ups_port_ls_set`. `USETW`/`USETDW` write the bytes one by one as
//!   the strict-alignment form of the C does; the result is the same on both machines.
//! - The ioctl argument structures carry their implicit padding as explicit `_pad` members
//!   (so they can be [`AbiPod`]); their sizes and offsets are pinned by `const` asserts to
//!   the C's (LP64). User addresses (`ucr_data`, `ufd_data`, `udf_data`) are `usize`.
//! - `struct usb_device_request`'s and the descriptors' `typedef`s (`usb_device_request_t`,
//!   ...) are the structures themselves.
//!
//! ## Redesign
//! - N7.10a.d: the header's half of `bsd`'s `usb.rs` (LZ's `usb.rs` shares the header and
//!   `usb.c`), moved here unchanged so the kernel's USB core and `bsd`'s class drivers name
//!   one set of wire types. LZ's `unsafe trait UsbWire` and `usb_wire_at` (the byte views)
//!   stayed in `bsd`; here the structures were marked by a safe `UsbPacked`, which
//!   [`usb_wire!`](crate::usb_wire) gave only to a structure it proved to have alignment 1
//!   and no padding. LZ's 16 `unsafe impl UsbWire` and 14 `unsafe impl AbiPod` of this
//!   header's types are now `abi_pod!`'s checked impls (0 `unsafe`).
//! - N7.10e part Z: `bsd`'s byte views went with USB's legacy edge, their last user, and
//!   `UsbPacked` with them (no reader left): the kernel reads these structures as
//!   [`AbiPod`] through `hal::mem::pod`'s checked views, and `usb_wire!` keeps its
//!   compile-time check of the alignment.
//!
//! The members keep the C's names.
//!
//! [`AbiPod`]: crate::base::pod::AbiPod
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.
#![allow(non_snake_case)] // the USB specification's member names, as in C

use core::mem::{align_of, offset_of, size_of};

use crate::abi_pod;
use crate::base::ioccom::{_ior, _iow, _iowr};

crate::c_abi! {
    after "sys/types.h", "sys/ioccom.h";
    typedef uByte = UByte;
    typedef uWord = UWord;
    typedef uDWord = UDWord;
    struct usb_device_request = UsbDeviceRequest;
    struct usb_descriptor = UsbDescriptor;
    struct usb_device_descriptor = UsbDeviceDescriptor;
    struct usb_config_descriptor = UsbConfigDescriptor;
    struct usb_interface_descriptor = UsbInterfaceDescriptor;
    struct usb_interface_assoc_descriptor = UsbInterfaceAssocDescriptor;
    struct usb_endpoint_descriptor = UsbEndpointDescriptor;
    struct usb_endpoint_ss_comp_descriptor = UsbEndpointSsCompDescriptor;
    struct usb_string_descriptor = UsbStringDescriptor;
    struct usb_hub_descriptor = UsbHubDescriptor;
    struct usb_hub_ss_descriptor = UsbHubSsDescriptor;
    struct usb_device_qualifier = UsbDeviceQualifier;
    struct usb_otg_descriptor = UsbOtgDescriptor;
    struct usb_status = UsbStatus;
    struct usb_hub_status = UsbHubStatus;
    struct usb_port_status = UsbPortStatus;
    struct usb_ctl_request = UsbCtlRequest;
    struct usb_alt_interface = UsbAltInterface;
    struct usb_config_desc = UsbConfigDesc;
    struct usb_device_cdesc = UsbDeviceCdesc;
    struct usb_interface_desc = UsbInterfaceDesc;
    struct usb_endpoint_desc = UsbEndpointDesc;
    struct usb_full_desc = UsbFullDesc;
    struct usb_device_fdesc = UsbDeviceFdesc;
    struct usb_device_ddesc = UsbDeviceDdesc;
    struct usb_string_desc = UsbStringDesc;
    struct usb_ctl_report_desc = UsbCtlReportDesc;
    struct usb_device_info = UsbDeviceInfo;
    struct usb_ctl_report = UsbCtlReport;
    struct usb_device_stats = UsbDeviceStats;
}

/*
 * USB_STACK_VERSION and the bus limits.
 */

/// `USB_STACK_VERSION`.
pub const USB_STACK_VERSION: i32 = 2;

/// `USB_MAX_DEVICES`: addresses per bus (`usbd_bus.devices[]`).
pub const USB_MAX_DEVICES: usize = 128;
/// `USB_START_ADDR`: the address of a device before `SET_ADDRESS`.
pub const USB_START_ADDR: u8 = 0;

/// `USB_CONTROL_ENDPOINT`.
pub const USB_CONTROL_ENDPOINT: u8 = 0;
/// `USB_MAX_ENDPOINTS`.
pub const USB_MAX_ENDPOINTS: usize = 16;

/// `USB_FRAMES_PER_SECOND`.
pub const USB_FRAMES_PER_SECOND: u32 = 1000;

/// `uByte`.
pub type UByte = u8;
/// `uWord`: an unaligned little-endian 16-bit value.
pub type UWord = [u8; 2];
/// `uDWord`: an unaligned little-endian 32-bit value.
pub type UDWord = [u8; 4];

/// `USETW2(w, h, l)`: stores the high byte `h` and the low byte `l`.
#[inline]
pub const fn usetw2(w: &mut UWord, h: u8, l: u8) {
    w[0] = l;
    w[1] = h;
}

/// `UGETW(w)`: the 16-bit value of `w`.
#[inline]
pub const fn ugetw(w: UWord) -> u16 {
    u16::from_le_bytes(w)
}

/// `USETW(w, v)`: stores the 16-bit value `v` (the C truncates an `int`; callers convert).
#[inline]
pub const fn usetw(w: &mut UWord, v: u16) {
    *w = v.to_le_bytes();
}

/// `UGETDW(w)`: the 32-bit value of `w`.
#[inline]
pub const fn ugetdw(w: UDWord) -> u32 {
    u32::from_le_bytes(w)
}

/// `USETDW(w, v)`: stores the 32-bit value `v`.
#[inline]
pub const fn usetdw(w: &mut UDWord, v: u32) {
    *w = v.to_le_bytes();
}

/// Declares the listed USB wire structures (a request or a descriptor, `__packed` in C)
/// [`AbiPod`] (the fields tile each with no padding) and checks at compile time that each has
/// alignment 1.
///
/// [`AbiPod`]: crate::base::pod::AbiPod
#[macro_export]
macro_rules! usb_wire {
    ($($ty:ident { $($field:ident : $fty:ty),+ $(,)? }),+ $(,)?) => {
        $(
            $crate::abi_pod!($ty { $($field: $fty),+ });
            const _: () = assert!(
                ::core::mem::align_of::<$ty>() == 1,
                "usb_wire!: a wire structure has alignment 1"
            );
        )+
    };
}

/// `struct usb_device_request` (`usb_device_request_t`): a control transfer's SETUP packet.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbDeviceRequest {
    /// `bmRequestType`: `UT_*`.
    pub bmRequestType: UByte,
    /// `bRequest`: `UR_*`.
    pub bRequest: UByte,
    /// `wValue`.
    pub wValue: UWord,
    /// `wIndex`.
    pub wIndex: UWord,
    /// `wLength`: the length of the data stage.
    pub wLength: UWord,
}

/// `UT_WRITE`.
pub const UT_WRITE: u8 = 0x00;
/// `UT_READ`.
pub const UT_READ: u8 = 0x80;
/// `UT_STANDARD`.
pub const UT_STANDARD: u8 = 0x00;
/// `UT_CLASS`.
pub const UT_CLASS: u8 = 0x20;
/// `UT_VENDOR`.
pub const UT_VENDOR: u8 = 0x40;
/// `UT_DEVICE`.
pub const UT_DEVICE: u8 = 0x00;
/// `UT_INTERFACE`.
pub const UT_INTERFACE: u8 = 0x01;
/// `UT_ENDPOINT`.
pub const UT_ENDPOINT: u8 = 0x02;
/// `UT_OTHER`.
pub const UT_OTHER: u8 = 0x03;

/// `UT_READ_DEVICE`.
pub const UT_READ_DEVICE: u8 = UT_READ | UT_STANDARD | UT_DEVICE;
/// `UT_READ_INTERFACE`.
pub const UT_READ_INTERFACE: u8 = UT_READ | UT_STANDARD | UT_INTERFACE;
/// `UT_READ_ENDPOINT`.
pub const UT_READ_ENDPOINT: u8 = UT_READ | UT_STANDARD | UT_ENDPOINT;
/// `UT_WRITE_DEVICE`.
pub const UT_WRITE_DEVICE: u8 = UT_WRITE | UT_STANDARD | UT_DEVICE;
/// `UT_WRITE_INTERFACE`.
pub const UT_WRITE_INTERFACE: u8 = UT_WRITE | UT_STANDARD | UT_INTERFACE;
/// `UT_WRITE_ENDPOINT`.
pub const UT_WRITE_ENDPOINT: u8 = UT_WRITE | UT_STANDARD | UT_ENDPOINT;
/// `UT_READ_CLASS_DEVICE`.
pub const UT_READ_CLASS_DEVICE: u8 = UT_READ | UT_CLASS | UT_DEVICE;
/// `UT_READ_CLASS_INTERFACE`.
pub const UT_READ_CLASS_INTERFACE: u8 = UT_READ | UT_CLASS | UT_INTERFACE;
/// `UT_READ_CLASS_OTHER`.
pub const UT_READ_CLASS_OTHER: u8 = UT_READ | UT_CLASS | UT_OTHER;
/// `UT_READ_CLASS_ENDPOINT`.
pub const UT_READ_CLASS_ENDPOINT: u8 = UT_READ | UT_CLASS | UT_ENDPOINT;
/// `UT_WRITE_CLASS_DEVICE`.
pub const UT_WRITE_CLASS_DEVICE: u8 = UT_WRITE | UT_CLASS | UT_DEVICE;
/// `UT_WRITE_CLASS_INTERFACE`.
pub const UT_WRITE_CLASS_INTERFACE: u8 = UT_WRITE | UT_CLASS | UT_INTERFACE;
/// `UT_WRITE_CLASS_OTHER`.
pub const UT_WRITE_CLASS_OTHER: u8 = UT_WRITE | UT_CLASS | UT_OTHER;
/// `UT_WRITE_CLASS_ENDPOINT`.
pub const UT_WRITE_CLASS_ENDPOINT: u8 = UT_WRITE | UT_CLASS | UT_ENDPOINT;
/// `UT_READ_VENDOR_DEVICE`.
pub const UT_READ_VENDOR_DEVICE: u8 = UT_READ | UT_VENDOR | UT_DEVICE;
/// `UT_READ_VENDOR_INTERFACE`.
pub const UT_READ_VENDOR_INTERFACE: u8 = UT_READ | UT_VENDOR | UT_INTERFACE;
/// `UT_READ_VENDOR_OTHER`.
pub const UT_READ_VENDOR_OTHER: u8 = UT_READ | UT_VENDOR | UT_OTHER;
/// `UT_READ_VENDOR_ENDPOINT`.
pub const UT_READ_VENDOR_ENDPOINT: u8 = UT_READ | UT_VENDOR | UT_ENDPOINT;
/// `UT_WRITE_VENDOR_DEVICE`.
pub const UT_WRITE_VENDOR_DEVICE: u8 = UT_WRITE | UT_VENDOR | UT_DEVICE;
/// `UT_WRITE_VENDOR_INTERFACE`.
pub const UT_WRITE_VENDOR_INTERFACE: u8 = UT_WRITE | UT_VENDOR | UT_INTERFACE;
/// `UT_WRITE_VENDOR_OTHER`.
pub const UT_WRITE_VENDOR_OTHER: u8 = UT_WRITE | UT_VENDOR | UT_OTHER;
/// `UT_WRITE_VENDOR_ENDPOINT`.
pub const UT_WRITE_VENDOR_ENDPOINT: u8 = UT_WRITE | UT_VENDOR | UT_ENDPOINT;

/* Requests */
/// `UR_GET_STATUS`.
pub const UR_GET_STATUS: u8 = 0x00;
/// `UR_CLEAR_FEATURE`.
pub const UR_CLEAR_FEATURE: u8 = 0x01;
/// `UR_SET_FEATURE`.
pub const UR_SET_FEATURE: u8 = 0x03;
/// `UR_SET_ADDRESS`.
pub const UR_SET_ADDRESS: u8 = 0x05;
/// `UR_GET_DESCRIPTOR`.
pub const UR_GET_DESCRIPTOR: u8 = 0x06;
/// `UDESC_DEVICE`.
pub const UDESC_DEVICE: u8 = 0x01;
/// `UDESC_CONFIG`.
pub const UDESC_CONFIG: u8 = 0x02;
/// `UDESC_STRING`.
pub const UDESC_STRING: u8 = 0x03;
/// `UDESC_INTERFACE`.
pub const UDESC_INTERFACE: u8 = 0x04;
/// `UDESC_ENDPOINT`.
pub const UDESC_ENDPOINT: u8 = 0x05;
/// `UDESC_DEVICE_QUALIFIER`.
pub const UDESC_DEVICE_QUALIFIER: u8 = 0x06;
/// `UDESC_OTHER_SPEED_CONFIGURATION`.
pub const UDESC_OTHER_SPEED_CONFIGURATION: u8 = 0x07;
/// `UDESC_INTERFACE_POWER`.
pub const UDESC_INTERFACE_POWER: u8 = 0x08;
/// `UDESC_OTG`.
pub const UDESC_OTG: u8 = 0x09;
/// `UDESC_DEBUG`.
pub const UDESC_DEBUG: u8 = 0x0A;
/// `UDESC_IFACE_ASSOC`: interface association.
pub const UDESC_IFACE_ASSOC: u8 = 0x0B;
/// `UDESC_BOS`: binary object store.
pub const UDESC_BOS: u8 = 0x0F;
/// `UDESC_DEVICE_CAPABILITY`.
pub const UDESC_DEVICE_CAPABILITY: u8 = 0x10;
/// `UDESC_CS_DEVICE`: class specific.
pub const UDESC_CS_DEVICE: u8 = 0x21;
/// `UDESC_CS_CONFIG`.
pub const UDESC_CS_CONFIG: u8 = 0x22;
/// `UDESC_CS_STRING`.
pub const UDESC_CS_STRING: u8 = 0x23;
/// `UDESC_CS_INTERFACE`.
pub const UDESC_CS_INTERFACE: u8 = 0x24;
/// `UDESC_CS_ENDPOINT`.
pub const UDESC_CS_ENDPOINT: u8 = 0x25;
/// `UDESC_HUB`.
pub const UDESC_HUB: u8 = 0x29;
/// `UDESC_SS_HUB`: super speed.
pub const UDESC_SS_HUB: u8 = 0x2A;
/// `UDESC_ENDPOINT_SS_COMP`: super speed.
pub const UDESC_ENDPOINT_SS_COMP: u8 = 0x30;
/// `UR_SET_DESCRIPTOR`.
pub const UR_SET_DESCRIPTOR: u8 = 0x07;
/// `UR_GET_CONFIG`.
pub const UR_GET_CONFIG: u8 = 0x08;
/// `UR_SET_CONFIG`.
pub const UR_SET_CONFIG: u8 = 0x09;
/// `UR_GET_INTERFACE`.
pub const UR_GET_INTERFACE: u8 = 0x0a;
/// `UR_SET_INTERFACE`.
pub const UR_SET_INTERFACE: u8 = 0x0b;
/// `UR_SYNCH_FRAME`.
pub const UR_SYNCH_FRAME: u8 = 0x0c;

/* Feature numbers */
/// `UF_ENDPOINT_HALT`.
pub const UF_ENDPOINT_HALT: u16 = 0;
/// `UF_DEVICE_REMOTE_WAKEUP`.
pub const UF_DEVICE_REMOTE_WAKEUP: u16 = 1;
/// `UF_TEST_MODE`.
pub const UF_TEST_MODE: u16 = 2;

/// `USB_MAX_IPACKET`: maximum size of the initial packet.
pub const USB_MAX_IPACKET: usize = 8;

/// `USB_2_MAX_CTRL_PACKET`.
pub const USB_2_MAX_CTRL_PACKET: u16 = 64;
/// `USB_2_MAX_BULK_PACKET`.
pub const USB_2_MAX_BULK_PACKET: u16 = 512;

/// `struct usb_descriptor` (`usb_descriptor_t`): the head every descriptor shares.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bDescriptorSubtype`.
    pub bDescriptorSubtype: UByte,
}

/// `struct usb_device_descriptor` (`usb_device_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbDeviceDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bcdUSB`.
    pub bcdUSB: UWord,
    /// `bDeviceClass`.
    pub bDeviceClass: UByte,
    /// `bDeviceSubClass`.
    pub bDeviceSubClass: UByte,
    /// `bDeviceProtocol`.
    pub bDeviceProtocol: UByte,
    /// `bMaxPacketSize`.
    pub bMaxPacketSize: UByte,
    // The fields below are not part of the initial descriptor.
    /// `idVendor`.
    pub idVendor: UWord,
    /// `idProduct`.
    pub idProduct: UWord,
    /// `bcdDevice`.
    pub bcdDevice: UWord,
    /// `iManufacturer`.
    pub iManufacturer: UByte,
    /// `iProduct`.
    pub iProduct: UByte,
    /// `iSerialNumber`.
    pub iSerialNumber: UByte,
    /// `bNumConfigurations`.
    pub bNumConfigurations: UByte,
}
/// `USB_DEVICE_DESCRIPTOR_SIZE`.
pub const USB_DEVICE_DESCRIPTOR_SIZE: usize = 18;

/// `struct usb_config_descriptor` (`usb_config_descriptor_t`): the head of a configuration's
/// descriptors, `wTotalLength` bytes in all.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbConfigDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `wTotalLength`.
    pub wTotalLength: UWord,
    /// `bNumInterfaces`.
    pub bNumInterfaces: UByte,
    /// `bConfigurationValue`.
    pub bConfigurationValue: UByte,
    /// `iConfiguration`.
    pub iConfiguration: UByte,
    /// `bmAttributes`: `UC_*`.
    pub bmAttributes: UByte,
    /// `bMaxPower`: max current in 2 mA units.
    pub bMaxPower: UByte,
}
/// `UC_BUS_POWERED`.
pub const UC_BUS_POWERED: u8 = 0x80;
/// `UC_SELF_POWERED`.
pub const UC_SELF_POWERED: u8 = 0x40;
/// `UC_REMOTE_WAKEUP`.
pub const UC_REMOTE_WAKEUP: u8 = 0x20;
/// `UC_POWER_FACTOR`: `bMaxPower` units, in mA.
pub const UC_POWER_FACTOR: i32 = 2;
/// `USB_CONFIG_DESCRIPTOR_SIZE`.
pub const USB_CONFIG_DESCRIPTOR_SIZE: usize = 9;

/// `struct usb_interface_descriptor` (`usb_interface_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbInterfaceDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bInterfaceNumber`.
    pub bInterfaceNumber: UByte,
    /// `bAlternateSetting`.
    pub bAlternateSetting: UByte,
    /// `bNumEndpoints`.
    pub bNumEndpoints: UByte,
    /// `bInterfaceClass`.
    pub bInterfaceClass: UByte,
    /// `bInterfaceSubClass`.
    pub bInterfaceSubClass: UByte,
    /// `bInterfaceProtocol`.
    pub bInterfaceProtocol: UByte,
    /// `iInterface`.
    pub iInterface: UByte,
}
/// `USB_INTERFACE_DESCRIPTOR_SIZE`.
pub const USB_INTERFACE_DESCRIPTOR_SIZE: usize = 9;

/// `struct usb_interface_assoc_descriptor` (`usb_interface_assoc_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbInterfaceAssocDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bFirstInterface`.
    pub bFirstInterface: UByte,
    /// `bInterfaceCount`.
    pub bInterfaceCount: UByte,
    /// `bFunctionClass`.
    pub bFunctionClass: UByte,
    /// `bFunctionSubClass`.
    pub bFunctionSubClass: UByte,
    /// `bFunctionProtocol`.
    pub bFunctionProtocol: UByte,
    /// `iFunction`.
    pub iFunction: UByte,
}
/// `USB_INTERFACE_ASSOC_DESCRIPTOR_SIZE`.
pub const USB_INTERFACE_ASSOC_DESCRIPTOR_SIZE: usize = 8;

/// `struct usb_endpoint_descriptor` (`usb_endpoint_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbEndpointDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bEndpointAddress`: `UE_DIR_*` and the address.
    pub bEndpointAddress: UByte,
    /// `bmAttributes`: `UE_XFERTYPE` and `UE_ISO_TYPE`.
    pub bmAttributes: UByte,
    /// `wMaxPacketSize`.
    pub wMaxPacketSize: UWord,
    /// `bInterval`.
    pub bInterval: UByte,
}

/// `UE_GET_DIR(a)`.
#[inline]
pub const fn ue_get_dir(a: u8) -> u8 {
    a & 0x80
}
/// `UE_SET_DIR(a, d)`.
#[inline]
pub const fn ue_set_dir(a: u8, d: u8) -> u8 {
    a | ((d & 1) << 7)
}
/// `UE_DIR_IN`.
pub const UE_DIR_IN: u8 = 0x80;
/// `UE_DIR_OUT`.
pub const UE_DIR_OUT: u8 = 0x00;
/// `UE_ADDR`.
pub const UE_ADDR: u8 = 0x0f;
/// `UE_GET_ADDR(a)`.
#[inline]
pub const fn ue_get_addr(a: u8) -> u8 {
    a & UE_ADDR
}
/// `UE_XFERTYPE`.
pub const UE_XFERTYPE: u8 = 0x03;
/// `UE_CONTROL`.
pub const UE_CONTROL: u8 = 0x00;
/// `UE_ISOCHRONOUS`.
pub const UE_ISOCHRONOUS: u8 = 0x01;
/// `UE_BULK`.
pub const UE_BULK: u8 = 0x02;
/// `UE_INTERRUPT`.
pub const UE_INTERRUPT: u8 = 0x03;
/// `UE_GET_XFERTYPE(a)`.
#[inline]
pub const fn ue_get_xfertype(a: u8) -> u8 {
    a & UE_XFERTYPE
}
/// `UE_ISO_TYPE`.
pub const UE_ISO_TYPE: u8 = 0x0c;
/// `UE_ISO_ASYNC`.
pub const UE_ISO_ASYNC: u8 = 0x04;
/// `UE_ISO_ADAPT`.
pub const UE_ISO_ADAPT: u8 = 0x08;
/// `UE_ISO_SYNC`.
pub const UE_ISO_SYNC: u8 = 0x0c;
/// `UE_GET_ISO_TYPE(a)`.
#[inline]
pub const fn ue_get_iso_type(a: u8) -> u8 {
    a & UE_ISO_TYPE
}
/// `UE_GET_TRANS(a)`: the additional transactions per microframe of `wMaxPacketSize`.
#[inline]
pub const fn ue_get_trans(a: u16) -> u16 {
    (a >> 11) & 0x3
}
/// `UE_GET_SIZE(a)`: the packet size of `wMaxPacketSize`.
#[inline]
pub const fn ue_get_size(a: u16) -> u16 {
    a & 0x7ff
}
/// `USB_ENDPOINT_DESCRIPTOR_SIZE`.
pub const USB_ENDPOINT_DESCRIPTOR_SIZE: usize = 7;

/// `struct usb_endpoint_ss_comp_descriptor` (`usb_endpoint_ss_comp_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbEndpointSsCompDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bMaxBurst`.
    pub bMaxBurst: UByte,
    /// `bmAttributes`.
    pub bmAttributes: UByte,
    /// `wBytesPerInterval`.
    pub wBytesPerInterval: UWord,
}
/// `UCE_BULK_MAX_STREAMS(a)`.
#[inline]
pub const fn uce_bulk_max_streams(a: u8) -> u8 {
    a
}
/// `UCE_ISOC_MULT(a)`.
#[inline]
pub const fn uce_isoc_mult(a: u8) -> u8 {
    a & 0x0c
}
/// `UCE_ISOC_SSP_ISO(a)`.
#[inline]
pub const fn uce_isoc_ssp_iso(a: u8) -> u8 {
    a & 0x80
}
/// `USB_ENDPOINT_SS_COMP_DESCRIPTOR_SIZE`.
pub const USB_ENDPOINT_SS_COMP_DESCRIPTOR_SIZE: usize = 6;

/// `struct usb_string_descriptor` (`usb_string_descriptor_t`).
///
/// Note: The length of the USB string descriptor is stored in a one byte value and can
/// therefore be no longer than 255 bytes. Two bytes are used for the length itself and the
/// descriptor type, a theoretical maximum of 253 bytes is left for the actual string data.
/// Since the strings are encoded as 2-byte unicode characters, only 252 bytes or 126 two-byte
/// characters can be used. `USB_MAX_STRING_LEN` is defined as 127, leaving space for the
/// terminal '\0' character in C strings.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbStringDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bString`: UTF-16LE characters.
    pub bString: [UWord; 126],
}
/// `USB_MAX_STRING_LEN`.
pub const USB_MAX_STRING_LEN: usize = 127;
/// `USB_LANGUAGE_TABLE`: # of the string language id table.
pub const USB_LANGUAGE_TABLE: i32 = 0;

/* Hub specific request */
/// `UR_GET_BUS_STATE`.
pub const UR_GET_BUS_STATE: u8 = 0x02;
/// `UR_CLEAR_TT_BUFFER`.
pub const UR_CLEAR_TT_BUFFER: u8 = 0x08;
/// `UR_RESET_TT`.
pub const UR_RESET_TT: u8 = 0x09;
/// `UR_GET_TT_STATE`.
pub const UR_GET_TT_STATE: u8 = 0x0a;
/// `UR_STOP_TT`.
pub const UR_STOP_TT: u8 = 0x0b;
/// `UR_SET_DEPTH`.
pub const UR_SET_DEPTH: u8 = 0x0c;

/* Hub features */
/// `UHF_C_HUB_LOCAL_POWER`.
pub const UHF_C_HUB_LOCAL_POWER: i32 = 0;
/// `UHF_C_HUB_OVER_CURRENT`.
pub const UHF_C_HUB_OVER_CURRENT: i32 = 1;

/* Port feature */
/// `UHF_PORT_CONNECTION`.
pub const UHF_PORT_CONNECTION: i32 = 0;
/// `UHF_PORT_ENABLE`.
pub const UHF_PORT_ENABLE: i32 = 1;
/// `UHF_PORT_SUSPEND`.
pub const UHF_PORT_SUSPEND: i32 = 2;
/// `UHF_PORT_OVER_CURRENT`.
pub const UHF_PORT_OVER_CURRENT: i32 = 3;
/// `UHF_PORT_RESET`.
pub const UHF_PORT_RESET: i32 = 4;
/// `UHF_PORT_POWER`.
pub const UHF_PORT_POWER: i32 = 8;
/// `UHF_PORT_LOW_SPEED`.
pub const UHF_PORT_LOW_SPEED: i32 = 9;
/// `UHF_C_PORT_CONNECTION`.
pub const UHF_C_PORT_CONNECTION: i32 = 16;
/// `UHF_C_PORT_ENABLE`.
pub const UHF_C_PORT_ENABLE: i32 = 17;
/// `UHF_C_PORT_SUSPEND`.
pub const UHF_C_PORT_SUSPEND: i32 = 18;
/// `UHF_C_PORT_OVER_CURRENT`.
pub const UHF_C_PORT_OVER_CURRENT: i32 = 19;
/// `UHF_C_PORT_RESET`.
pub const UHF_C_PORT_RESET: i32 = 20;
/// `UHF_PORT_TEST`.
pub const UHF_PORT_TEST: i32 = 21;
/// `UHF_PORT_INDICATOR`.
pub const UHF_PORT_INDICATOR: i32 = 22;
/// `UHF_C_PORT_L1`.
pub const UHF_C_PORT_L1: i32 = 23;
/// `UHF_PORT_DISOWN_TO_1_1`.
pub const UHF_PORT_DISOWN_TO_1_1: i32 = 30;

/* Super-Speed Port feature */
/// `UHF_PORT_U1_TIMEOUT`.
pub const UHF_PORT_U1_TIMEOUT: i32 = 23;
/// `UHF_PORT_U2_TIMEOUT`.
pub const UHF_PORT_U2_TIMEOUT: i32 = 24;
/// `UHF_C_PORT_LINK_STATE`.
pub const UHF_C_PORT_LINK_STATE: i32 = 25;
/// `UHF_C_PORT_CONFIG_ERROR`.
pub const UHF_C_PORT_CONFIG_ERROR: i32 = 26;
/// `UHF_PORT_REMOTE_WAKE_MASK`.
pub const UHF_PORT_REMOTE_WAKE_MASK: i32 = 27;
/// `UHF_BH_PORT_RESET`.
pub const UHF_BH_PORT_RESET: i32 = 28;
/// `UHF_C_BH_PORT_RESET`.
pub const UHF_C_BH_PORT_RESET: i32 = 29;
/// `UHF_FORCE_LINKPM_ACCEPT`.
pub const UHF_FORCE_LINKPM_ACCEPT: i32 = 30;

/// `struct usb_hub_descriptor` (`usb_hub_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbHubDescriptor {
    /// `bDescLength`.
    pub bDescLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bNbrPorts`.
    pub bNbrPorts: UByte,
    /// `wHubCharacteristics`: `UHD_*`.
    pub wHubCharacteristics: UWord,
    /// `bPwrOn2PwrGood`: delay in 2 ms units.
    pub bPwrOn2PwrGood: UByte,
    /// `bHubContrCurrent`.
    pub bHubContrCurrent: UByte,
    /// `DeviceRemovable`: max 255 ports.
    pub DeviceRemovable: [UByte; 32],
}
/// `UHD_PWR`.
pub const UHD_PWR: u16 = 0x0003;
/// `UHD_PWR_GANGED`.
pub const UHD_PWR_GANGED: u16 = 0x0000;
/// `UHD_PWR_INDIVIDUAL`.
pub const UHD_PWR_INDIVIDUAL: u16 = 0x0001;
/// `UHD_PWR_NO_SWITCH`.
pub const UHD_PWR_NO_SWITCH: u16 = 0x0002;
/// `UHD_COMPOUND`.
pub const UHD_COMPOUND: u16 = 0x0004;
/// `UHD_OC`.
pub const UHD_OC: u16 = 0x0018;
/// `UHD_OC_GLOBAL`.
pub const UHD_OC_GLOBAL: u16 = 0x0000;
/// `UHD_OC_INDIVIDUAL`.
pub const UHD_OC_INDIVIDUAL: u16 = 0x0008;
/// `UHD_OC_NONE`.
pub const UHD_OC_NONE: u16 = 0x0010;
/// `UHD_TT_THINK`.
pub const UHD_TT_THINK: u16 = 0x0060;
/// `UHD_TT_THINK_8`.
pub const UHD_TT_THINK_8: u16 = 0x0000;
/// `UHD_TT_THINK_16`.
pub const UHD_TT_THINK_16: u16 = 0x0020;
/// `UHD_TT_THINK_24`.
pub const UHD_TT_THINK_24: u16 = 0x0040;
/// `UHD_TT_THINK_32`.
pub const UHD_TT_THINK_32: u16 = 0x0060;
/// `UHD_PORT_IND`.
pub const UHD_PORT_IND: u16 = 0x0080;
/// `UHD_PWRON_FACTOR`: `bPwrOn2PwrGood` units, in ms.
pub const UHD_PWRON_FACTOR: i32 = 2;
/// `UHD_NOT_REMOV(desc, i)`: whether the device on port `i` is not removable.
#[inline]
pub const fn uhd_not_remov(desc: &UsbHubDescriptor, i: usize) -> u8 {
    (desc.DeviceRemovable[i / 8] >> (i % 8)) & 1
}
/// `USB_HUB_DESCRIPTOR_SIZE`.
pub const USB_HUB_DESCRIPTOR_SIZE: usize = 8;

/// `struct usb_hub_ss_descriptor` (`usb_hub_ss_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbHubSsDescriptor {
    /// `bDescLength`.
    pub bDescLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bNbrPorts`.
    pub bNbrPorts: UByte,
    /// `wHubCharacteristics`.
    pub wHubCharacteristics: UWord,
    /// `bPwrOn2PwrGood`: delay in 2 ms units.
    pub bPwrOn2PwrGood: UByte,
    /// `bHubContrCurrent`.
    pub bHubContrCurrent: UByte,
    /// `bHubHdrDecLat`.
    pub bHubHdrDecLat: UByte,
    /// `wHubDelay`.
    pub wHubDelay: UWord,
    /// `DeviceRemovable`: max 255 ports.
    pub DeviceRemovable: [UByte; 32],
}
/// `USB_HUB_SS_DESCRIPTOR_SIZE`.
pub const USB_HUB_SS_DESCRIPTOR_SIZE: usize = 11;

/// `struct usb_device_qualifier` (`usb_device_qualifier_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbDeviceQualifier {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bcdUSB`.
    pub bcdUSB: UWord,
    /// `bDeviceClass`.
    pub bDeviceClass: UByte,
    /// `bDeviceSubClass`.
    pub bDeviceSubClass: UByte,
    /// `bDeviceProtocol`.
    pub bDeviceProtocol: UByte,
    /// `bMaxPacketSize0`.
    pub bMaxPacketSize0: UByte,
    /// `bNumConfigurations`.
    pub bNumConfigurations: UByte,
    /// `bReserved`.
    pub bReserved: UByte,
}
/// `USB_DEVICE_QUALIFIER_SIZE`.
pub const USB_DEVICE_QUALIFIER_SIZE: usize = 10;

/// `struct usb_otg_descriptor` (`usb_otg_descriptor_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbOtgDescriptor {
    /// `bLength`.
    pub bLength: UByte,
    /// `bDescriptorType`.
    pub bDescriptorType: UByte,
    /// `bmAttributes`: `UOTG_SRP`, `UOTG_HNP`.
    pub bmAttributes: UByte,
}
/// `UOTG_SRP`.
pub const UOTG_SRP: u8 = 0x01;
/// `UOTG_HNP`.
pub const UOTG_HNP: u8 = 0x02;

/* OTG feature selectors */
/// `UOTG_B_HNP_ENABLE`.
pub const UOTG_B_HNP_ENABLE: u16 = 3;
/// `UOTG_A_HNP_SUPPORT`.
pub const UOTG_A_HNP_SUPPORT: u16 = 4;
/// `UOTG_A_ALT_HNP_SUPPORT`.
pub const UOTG_A_ALT_HNP_SUPPORT: u16 = 5;

/// `struct usb_status` (`usb_status_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbStatus {
    /// `wStatus`: `UDS_*` or `UES_*`.
    pub wStatus: UWord,
}
/* Device status flags */
/// `UDS_SELF_POWERED`.
pub const UDS_SELF_POWERED: u16 = 0x0001;
/// `UDS_REMOTE_WAKEUP`.
pub const UDS_REMOTE_WAKEUP: u16 = 0x0002;
/* Endpoint status flags */
/// `UES_HALT`.
pub const UES_HALT: u16 = 0x0001;

/// `struct usb_hub_status` (`usb_hub_status_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbHubStatus {
    /// `wHubStatus`: `UHS_*`.
    pub wHubStatus: UWord,
    /// `wHubChange`.
    pub wHubChange: UWord,
}
/// `UHS_LOCAL_POWER`.
pub const UHS_LOCAL_POWER: u16 = 0x0001;
/// `UHS_OVER_CURRENT`.
pub const UHS_OVER_CURRENT: u16 = 0x0002;

/// `struct usb_port_status` (`usb_port_status_t`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the USB specification's member names, as in C
pub struct UsbPortStatus {
    /// `wPortStatus`: `UPS_*`.
    pub wPortStatus: UWord,
    /// `wPortChange`: `UPS_C_*`.
    pub wPortChange: UWord,
}
/// `UPS_CURRENT_CONNECT_STATUS`.
pub const UPS_CURRENT_CONNECT_STATUS: u16 = 0x0001;
/// `UPS_PORT_ENABLED`.
pub const UPS_PORT_ENABLED: u16 = 0x0002;
/// `UPS_SUSPEND`.
pub const UPS_SUSPEND: u16 = 0x0004;
/// `UPS_OVERCURRENT_INDICATOR`.
pub const UPS_OVERCURRENT_INDICATOR: u16 = 0x0008;
/// `UPS_RESET`.
pub const UPS_RESET: u16 = 0x0010;
/// `UPS_PORT_L1`: USB 2.0 only.
pub const UPS_PORT_L1: u16 = 0x0020;

/* Super-Speed port link state values. */
/// `UPS_PORT_LS_U0`.
pub const UPS_PORT_LS_U0: u16 = 0x00;
/// `UPS_PORT_LS_U1`.
pub const UPS_PORT_LS_U1: u16 = 0x01;
/// `UPS_PORT_LS_U2`.
pub const UPS_PORT_LS_U2: u16 = 0x02;
/// `UPS_PORT_LS_U3`.
pub const UPS_PORT_LS_U3: u16 = 0x03;
/// `UPS_PORT_LS_SS_DISABLED`.
pub const UPS_PORT_LS_SS_DISABLED: u16 = 0x04;
/// `UPS_PORT_LS_RX_DETECT`.
pub const UPS_PORT_LS_RX_DETECT: u16 = 0x05;
/// `UPS_PORT_LS_SS_INACTIVE`.
pub const UPS_PORT_LS_SS_INACTIVE: u16 = 0x06;
/// `UPS_PORT_LS_POLLING`.
pub const UPS_PORT_LS_POLLING: u16 = 0x07;
/// `UPS_PORT_LS_RECOVERY`.
pub const UPS_PORT_LS_RECOVERY: u16 = 0x08;
/// `UPS_PORT_LS_HOT_RESET`.
pub const UPS_PORT_LS_HOT_RESET: u16 = 0x09;
/// `UPS_PORT_LS_COMP_MOD`.
pub const UPS_PORT_LS_COMP_MOD: u16 = 0x0a;
/// `UPS_PORT_LS_LOOPBACK`.
pub const UPS_PORT_LS_LOOPBACK: u16 = 0x0b;
/// `UPS_PORT_LS_RESUME`.
pub const UPS_PORT_LS_RESUME: u16 = 0x0f;
/// `UPS_PORT_LS_GET(x)`.
#[inline]
pub const fn ups_port_ls_get(x: u16) -> u16 {
    (x >> 5) & 0xf
}
/// `UPS_PORT_LS_SET(x)`.
#[inline]
pub const fn ups_port_ls_set(x: u16) -> u16 {
    (x & 0xf) << 5
}

/// `UPS_PORT_POWER`.
pub const UPS_PORT_POWER: u16 = 0x0100;
/// `UPS_PORT_POWER_SS`: USB 3.0 only.
pub const UPS_PORT_POWER_SS: u16 = 0x0200;
/// `UPS_FULL_SPEED`.
pub const UPS_FULL_SPEED: u16 = 0x0000;
/// `UPS_LOW_SPEED`.
pub const UPS_LOW_SPEED: u16 = 0x0200;
/// `UPS_HIGH_SPEED`.
pub const UPS_HIGH_SPEED: u16 = 0x0400;
/// `UPS_PORT_TEST`.
pub const UPS_PORT_TEST: u16 = 0x0800;
/// `UPS_PORT_INDICATOR`.
pub const UPS_PORT_INDICATOR: u16 = 0x1000;

/// `UPS_C_CONNECT_STATUS`.
pub const UPS_C_CONNECT_STATUS: u16 = 0x0001;
/// `UPS_C_PORT_ENABLED`.
pub const UPS_C_PORT_ENABLED: u16 = 0x0002;
/// `UPS_C_SUSPEND`.
pub const UPS_C_SUSPEND: u16 = 0x0004;
/// `UPS_C_OVERCURRENT_INDICATOR`.
pub const UPS_C_OVERCURRENT_INDICATOR: u16 = 0x0008;
/// `UPS_C_PORT_RESET`.
pub const UPS_C_PORT_RESET: u16 = 0x0010;
/// `UPS_C_PORT_L1`: USB 2.0 only.
pub const UPS_C_PORT_L1: u16 = 0x0020;
/// `UPS_C_BH_PORT_RESET`: USB 3.0 only.
pub const UPS_C_BH_PORT_RESET: u16 = 0x0020;
/// `UPS_C_PORT_LINK_STATE`.
pub const UPS_C_PORT_LINK_STATE: u16 = 0x0040;
/// `UPS_C_PORT_CONFIG_ERROR`.
pub const UPS_C_PORT_CONFIG_ERROR: u16 = 0x0080;

/* Device class codes */
/// `UDCLASS_IN_INTERFACE`.
pub const UDCLASS_IN_INTERFACE: u8 = 0x00;
/// `UDCLASS_COMM`.
pub const UDCLASS_COMM: u8 = 0x02;
/// `UDCLASS_HUB`.
pub const UDCLASS_HUB: u8 = 0x09;
/// `UDSUBCLASS_HUB`.
pub const UDSUBCLASS_HUB: u8 = 0x00;
/// `UDPROTO_FSHUB`.
pub const UDPROTO_FSHUB: u8 = 0x00;
/// `UDPROTO_HSHUBSTT`.
pub const UDPROTO_HSHUBSTT: u8 = 0x01;
/// `UDPROTO_HSHUBMTT`.
pub const UDPROTO_HSHUBMTT: u8 = 0x02;
/// `UDPROTO_SSHUB`.
pub const UDPROTO_SSHUB: u8 = 0x03;
/// `UDCLASS_DIAGNOSTIC`.
pub const UDCLASS_DIAGNOSTIC: u8 = 0xdc;
/// `UDCLASS_WIRELESS`.
pub const UDCLASS_WIRELESS: u8 = 0xe0;
/// `UDCLASS_VIDEO`.
pub const UDCLASS_VIDEO: u8 = 0xef;
/// `UDSUBCLASS_RF`.
pub const UDSUBCLASS_RF: u8 = 0x01;
/// `UDPROTO_BLUETOOTH`.
pub const UDPROTO_BLUETOOTH: u8 = 0x01;
/// `UDCLASS_VENDOR`.
pub const UDCLASS_VENDOR: u8 = 0xff;

/* Interface class codes */
/// `UICLASS_UNSPEC`.
pub const UICLASS_UNSPEC: u8 = 0x00;

/// `UICLASS_AUDIO`.
pub const UICLASS_AUDIO: u8 = 0x01;
/// `UISUBCLASS_AUDIOCONTROL`.
pub const UISUBCLASS_AUDIOCONTROL: u8 = 1;
/// `UISUBCLASS_AUDIOSTREAM`.
pub const UISUBCLASS_AUDIOSTREAM: u8 = 2;
/// `UISUBCLASS_MIDISTREAM`.
pub const UISUBCLASS_MIDISTREAM: u8 = 3;

/// `UICLASS_CDC`: communication.
pub const UICLASS_CDC: u8 = 0x02;
/// `UISUBCLASS_DIRECT_LINE_CONTROL_MODEL`.
pub const UISUBCLASS_DIRECT_LINE_CONTROL_MODEL: u8 = 1;
/// `UISUBCLASS_ABSTRACT_CONTROL_MODEL`.
pub const UISUBCLASS_ABSTRACT_CONTROL_MODEL: u8 = 2;
/// `UISUBCLASS_TELEPHONE_CONTROL_MODEL`.
pub const UISUBCLASS_TELEPHONE_CONTROL_MODEL: u8 = 3;
/// `UISUBCLASS_MULTICHANNEL_CONTROL_MODEL`.
pub const UISUBCLASS_MULTICHANNEL_CONTROL_MODEL: u8 = 4;
/// `UISUBCLASS_CAPI_CONTROLMODEL`.
pub const UISUBCLASS_CAPI_CONTROLMODEL: u8 = 5;
/// `UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL`.
pub const UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL: u8 = 6;
/// `UISUBCLASS_ATM_NETWORKING_CONTROL_MODEL`.
pub const UISUBCLASS_ATM_NETWORKING_CONTROL_MODEL: u8 = 7;
/// `UISUBCLASS_MOBILE_DIRECT_LINE_MODEL`.
pub const UISUBCLASS_MOBILE_DIRECT_LINE_MODEL: u8 = 10;
/// `UISUBCLASS_NETWORK_CONTROL_MODEL`.
pub const UISUBCLASS_NETWORK_CONTROL_MODEL: u8 = 13;
/// `UISUBCLASS_MOBILE_BROADBAND_INTERFACE_MODEL`.
pub const UISUBCLASS_MOBILE_BROADBAND_INTERFACE_MODEL: u8 = 14;
/// `UIPROTO_CDC_NOCLASS`.
pub const UIPROTO_CDC_NOCLASS: u8 = 0;
/// `UIPROTO_CDC_AT`.
pub const UIPROTO_CDC_AT: u8 = 1;

/// `UICLASS_HID`.
pub const UICLASS_HID: u8 = 0x03;
/// `UISUBCLASS_BOOT`.
pub const UISUBCLASS_BOOT: u8 = 1;
/// `UIPROTO_BOOT_KEYBOARD`.
pub const UIPROTO_BOOT_KEYBOARD: u8 = 1;
/// `UIPROTO_BOOT_MOUSE`.
pub const UIPROTO_BOOT_MOUSE: u8 = 2;

/// `UICLASS_PHYSICAL`.
pub const UICLASS_PHYSICAL: u8 = 0x05;

/// `UICLASS_IMAGE`.
pub const UICLASS_IMAGE: u8 = 0x06;

/// `UICLASS_PRINTER`.
pub const UICLASS_PRINTER: u8 = 0x07;
/// `UISUBCLASS_PRINTER`.
pub const UISUBCLASS_PRINTER: u8 = 1;
/// `UIPROTO_PRINTER_UNI`.
pub const UIPROTO_PRINTER_UNI: u8 = 1;
/// `UIPROTO_PRINTER_BI`.
pub const UIPROTO_PRINTER_BI: u8 = 2;
/// `UIPROTO_PRINTER_1284`.
pub const UIPROTO_PRINTER_1284: u8 = 3;

/// `UICLASS_MASS`.
pub const UICLASS_MASS: u8 = 0x08;
/// `UISUBCLASS_RBC`.
pub const UISUBCLASS_RBC: u8 = 1;
/// `UISUBCLASS_SFF8020I`.
pub const UISUBCLASS_SFF8020I: u8 = 2;
/// `UISUBCLASS_QIC157`.
pub const UISUBCLASS_QIC157: u8 = 3;
/// `UISUBCLASS_UFI`.
pub const UISUBCLASS_UFI: u8 = 4;
/// `UISUBCLASS_SFF8070I`.
pub const UISUBCLASS_SFF8070I: u8 = 5;
/// `UISUBCLASS_SCSI`.
pub const UISUBCLASS_SCSI: u8 = 6;
/// `UIPROTO_MASS_CBI_I`.
pub const UIPROTO_MASS_CBI_I: u8 = 0;
/// `UIPROTO_MASS_CBI`.
pub const UIPROTO_MASS_CBI: u8 = 1;
/// `UIPROTO_MASS_BBB_OLD`: not in the spec anymore.
pub const UIPROTO_MASS_BBB_OLD: u8 = 2;
/// `UIPROTO_MASS_BBB`: 'P' for the Iomega Zip drive.
pub const UIPROTO_MASS_BBB: u8 = 80;

/// `UICLASS_HUB`.
pub const UICLASS_HUB: u8 = 0x09;
/// `UISUBCLASS_HUB`.
pub const UISUBCLASS_HUB: u8 = 0;
/// `UIPROTO_FSHUB`.
pub const UIPROTO_FSHUB: u8 = 0;
/// `UIPROTO_HSHUBSTT`: yes, same as previous.
pub const UIPROTO_HSHUBSTT: u8 = 0;
/// `UIPROTO_HSHUBMTT`.
pub const UIPROTO_HSHUBMTT: u8 = 1;

/// `UICLASS_CDC_DATA`.
pub const UICLASS_CDC_DATA: u8 = 0x0a;
/// `UISUBCLASS_DATA`.
pub const UISUBCLASS_DATA: u8 = 0;
/// `UIPROTO_DATA_MBIM`: MBIM.
pub const UIPROTO_DATA_MBIM: u8 = 0x02;
/// `UIPROTO_DATA_ISDNBRI`: physical iface.
pub const UIPROTO_DATA_ISDNBRI: u8 = 0x30;
/// `UIPROTO_DATA_HDLC`: HDLC.
pub const UIPROTO_DATA_HDLC: u8 = 0x31;
/// `UIPROTO_DATA_TRANSPARENT`: transparent.
pub const UIPROTO_DATA_TRANSPARENT: u8 = 0x32;
/// `UIPROTO_DATA_Q921M`: management for Q921.
pub const UIPROTO_DATA_Q921M: u8 = 0x50;
/// `UIPROTO_DATA_Q921`: data for Q921.
pub const UIPROTO_DATA_Q921: u8 = 0x51;
/// `UIPROTO_DATA_Q921TM`: TEI multiplexer for Q921.
pub const UIPROTO_DATA_Q921TM: u8 = 0x52;
/// `UIPROTO_DATA_V42BIS`: data compression.
pub const UIPROTO_DATA_V42BIS: u8 = 0x90;
/// `UIPROTO_DATA_Q931`: Euro-ISDN.
pub const UIPROTO_DATA_Q931: u8 = 0x91;
/// `UIPROTO_DATA_V120`: V.24 rate adaption.
pub const UIPROTO_DATA_V120: u8 = 0x92;
/// `UIPROTO_DATA_CAPI`: CAPI 2.0 commands.
pub const UIPROTO_DATA_CAPI: u8 = 0x93;
/// `UIPROTO_DATA_HOST_BASED`: host based driver.
pub const UIPROTO_DATA_HOST_BASED: u8 = 0xfd;
/// `UIPROTO_DATA_PUF`: see Prot. Unit Func. Desc.
pub const UIPROTO_DATA_PUF: u8 = 0xfe;
/// `UIPROTO_DATA_VENDOR`: vendor specific.
pub const UIPROTO_DATA_VENDOR: u8 = 0xff;

/// `UICLASS_SMARTCARD`.
pub const UICLASS_SMARTCARD: u8 = 0x0b;

/// `UICLASS_SECURITY`.
pub const UICLASS_SECURITY: u8 = 0x0d;

/// `UICLASS_VIDEO`.
pub const UICLASS_VIDEO: u8 = 0x0e;
/// `UISUBCLASS_VIDEOCONTROL`.
pub const UISUBCLASS_VIDEOCONTROL: u8 = 1;
/// `UISUBCLASS_VIDEOSTREAM`.
pub const UISUBCLASS_VIDEOSTREAM: u8 = 2;
/// `UISUBCLASS_VIDEO_IF_COLLECTION`.
pub const UISUBCLASS_VIDEO_IF_COLLECTION: u8 = 3;

/// `UICLASS_DIAGNOSTIC`.
pub const UICLASS_DIAGNOSTIC: u8 = 0xdc;

/// `UICLASS_WIRELESS`.
pub const UICLASS_WIRELESS: u8 = 0xe0;
/// `UISUBCLASS_RF`.
pub const UISUBCLASS_RF: u8 = 0x01;
/// `UIPROTO_BLUETOOTH`.
pub const UIPROTO_BLUETOOTH: u8 = 0x01;
/// `UIPROTO_RNDIS`.
pub const UIPROTO_RNDIS: u8 = 0x03;

/// `UICLASS_MISC`.
pub const UICLASS_MISC: u8 = 0xef;
/// `UISUBCLASS_SYNC`.
pub const UISUBCLASS_SYNC: u8 = 0x01;
/// `UIPROTO_ACTIVESYNC`.
pub const UIPROTO_ACTIVESYNC: u8 = 0x01;

/// `UICLASS_APPL_SPEC`.
pub const UICLASS_APPL_SPEC: u8 = 0xfe;
/// `UISUBCLASS_FIRMWARE_DOWNLOAD`.
pub const UISUBCLASS_FIRMWARE_DOWNLOAD: u8 = 1;
/// `UISUBCLASS_IRDA`.
pub const UISUBCLASS_IRDA: u8 = 2;
/// `UIPROTO_IRDA`.
pub const UIPROTO_IRDA: u8 = 0;

/// `UICLASS_VENDOR`.
pub const UICLASS_VENDOR: u8 = 0xff;

/// `USB_HUB_MAX_DEPTH`.
pub const USB_HUB_MAX_DEPTH: u8 = 5;

// Minimum time a device needs to be powered down to go through a power cycle. XXX Are these
// time in the spec?
/// `USB_POWER_DOWN_TIME`, in ms.
pub const USB_POWER_DOWN_TIME: u32 = 200;
/// `USB_PORT_POWER_DOWN_TIME`, in ms.
pub const USB_PORT_POWER_DOWN_TIME: u32 = 100;

// The C keeps the values from the spec under `#if 0` and uses these, which allow for marginal
// (i.e. non-conforming) devices.
/// `USB_PORT_RESET_DELAY`, in ms.
pub const USB_PORT_RESET_DELAY: u32 = 50;
/// `USB_PORT_ROOT_RESET_DELAY`, in ms.
pub const USB_PORT_ROOT_RESET_DELAY: u32 = 100;
/// `USB_PORT_RESET_RECOVERY`, in ms.
pub const USB_PORT_RESET_RECOVERY: u32 = 250;
/// `USB_PORT_POWERUP_DELAY`, in ms.
pub const USB_PORT_POWERUP_DELAY: u32 = 300;
/// `USB_SET_ADDRESS_SETTLE`, in ms.
pub const USB_SET_ADDRESS_SETTLE: u32 = 10;
/// `USB_RESUME_DELAY`, in ms.
pub const USB_RESUME_DELAY: u32 = 50 * 5;
/// `USB_RESUME_WAIT`, in ms.
pub const USB_RESUME_WAIT: u32 = 50;
/// `USB_RESUME_RECOVERY`, in ms.
pub const USB_RESUME_RECOVERY: u32 = 50;
/// `USB_EXTRA_POWER_UP_TIME`, in ms.
pub const USB_EXTRA_POWER_UP_TIME: u32 = 20;

/// `USB_MIN_POWER`, in mA.
pub const USB_MIN_POWER: u16 = 100;
/// `USB_MAX_POWER`, in mA.
pub const USB_MAX_POWER: u16 = 500;

/// `USB_BUS_RESET_DELAY`, in ms (XXX?).
pub const USB_BUS_RESET_DELAY: u32 = 100;

/// `USB_UNCONFIG_NO`.
pub const USB_UNCONFIG_NO: i32 = 0;
/// `USB_UNCONFIG_INDEX`.
pub const USB_UNCONFIG_INDEX: i32 = -1;

/*** ioctl() related stuff ***/

/// `struct usb_ctl_request`: `USB_REQUEST`, `USB_DO_REQUEST`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbCtlRequest {
    /// `ucr_addr`.
    pub ucr_addr: i32,
    /// `ucr_request`.
    pub ucr_request: UsbDeviceRequest,
    /// The C's padding before `ucr_data`.
    pub _pad: [u8; 4],
    /// `ucr_data`: a user address.
    pub ucr_data: usize,
    /// `ucr_flags`: `USBD_SHORT_XFER_OK`.
    pub ucr_flags: i32,
    /// `ucr_actlen`: actual length transferred.
    pub ucr_actlen: i32,
}
/// `USBD_SHORT_XFER_OK`: allow short reads.
pub const USBD_SHORT_XFER_OK: u16 = 0x04;

/// `struct usb_alt_interface`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbAltInterface {
    /// `uai_config_index`.
    pub uai_config_index: i32,
    /// `uai_interface_index`.
    pub uai_interface_index: i32,
    /// `uai_alt_no`.
    pub uai_alt_no: i32,
}

/// `USB_CURRENT_CONFIG_INDEX`.
pub const USB_CURRENT_CONFIG_INDEX: i32 = -1;
/// `USB_CURRENT_ALT_INDEX`.
pub const USB_CURRENT_ALT_INDEX: i32 = -1;

/// `struct usb_config_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbConfigDesc {
    /// `ucd_config_index`.
    pub ucd_config_index: i32,
    /// `ucd_desc`.
    pub ucd_desc: UsbConfigDescriptor,
    /// The C's tail padding.
    pub _pad: [u8; 3],
}

/// `struct usb_device_cdesc`: `USB_DEVICE_GET_CDESC`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbDeviceCdesc {
    /// `udc_bus`.
    pub udc_bus: u8,
    /// `udc_addr`: device address.
    pub udc_addr: u8,
    /// The C's padding before `udc_config_index`.
    pub _pad0: [u8; 2],
    /// `udc_config_index`.
    pub udc_config_index: i32,
    /// `udc_desc`.
    pub udc_desc: UsbConfigDescriptor,
    /// The C's tail padding.
    pub _pad1: [u8; 3],
}

/// `struct usb_interface_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbInterfaceDesc {
    /// `uid_config_index`.
    pub uid_config_index: i32,
    /// `uid_interface_index`.
    pub uid_interface_index: i32,
    /// `uid_alt_index`.
    pub uid_alt_index: i32,
    /// `uid_desc`.
    pub uid_desc: UsbInterfaceDescriptor,
    /// The C's tail padding.
    pub _pad: [u8; 3],
}

/// `struct usb_endpoint_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbEndpointDesc {
    /// `ued_config_index`.
    pub ued_config_index: i32,
    /// `ued_interface_index`.
    pub ued_interface_index: i32,
    /// `ued_alt_index`.
    pub ued_alt_index: i32,
    /// `ued_endpoint_index`.
    pub ued_endpoint_index: i32,
    /// `ued_desc`.
    pub ued_desc: UsbEndpointDescriptor,
    /// The C's tail padding.
    pub _pad: [u8; 1],
}

/// `struct usb_full_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbFullDesc {
    /// `ufd_config_index`.
    pub ufd_config_index: i32,
    /// `ufd_size`.
    pub ufd_size: u32,
    /// `ufd_data`: a user address.
    pub ufd_data: usize,
}

/// `struct usb_device_fdesc`: `USB_DEVICE_GET_FDESC`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbDeviceFdesc {
    /// `udf_bus`.
    pub udf_bus: u8,
    /// `udf_addr`: device address.
    pub udf_addr: u8,
    /// The C's padding before `udf_config_index`.
    pub _pad0: [u8; 2],
    /// `udf_config_index`.
    pub udf_config_index: i32,
    /// `udf_size`.
    pub udf_size: u32,
    /// The C's padding before `udf_data`.
    pub _pad1: [u8; 4],
    /// `udf_data`: a user address (the kernel's descriptor copy while the task fills it).
    pub udf_data: usize,
}

/// `struct usb_device_ddesc`: `USB_DEVICE_GET_DDESC`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbDeviceDdesc {
    /// `udd_bus`.
    pub udd_bus: u8,
    /// `udd_addr`: device address.
    pub udd_addr: u8,
    /// `udd_desc`.
    pub udd_desc: UsbDeviceDescriptor,
}

/// `struct usb_string_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UsbStringDesc {
    /// `usd_string_index`.
    pub usd_string_index: i32,
    /// `usd_language_id`.
    pub usd_language_id: i32,
    /// `usd_desc`.
    pub usd_desc: UsbStringDescriptor,
    /// The C's tail padding.
    pub _pad: [u8; 2],
}

/// `struct usb_ctl_report_desc`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UsbCtlReportDesc {
    /// `ucrd_size`.
    pub ucrd_size: i32,
    /// `ucrd_data`: filled data size will vary.
    pub ucrd_data: [u8; 1024],
}

/// `USB_MAX_DEVNAMES`.
pub const USB_MAX_DEVNAMES: usize = 4;
/// `USB_MAX_DEVNAMELEN`.
pub const USB_MAX_DEVNAMELEN: usize = 16;

/// `struct usb_device_info`: `USB_DEVICEINFO`, `USB_GET_DEVICEINFO`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
#[allow(non_snake_case)] // `udi_productNo` & co., as in C
pub struct UsbDeviceInfo {
    /// `udi_bus`.
    pub udi_bus: u8,
    /// `udi_addr`: device address.
    pub udi_addr: u8,
    /// `udi_product`.
    pub udi_product: [u8; USB_MAX_STRING_LEN],
    /// `udi_vendor`.
    pub udi_vendor: [u8; USB_MAX_STRING_LEN],
    /// `udi_release`.
    pub udi_release: [u8; 8],
    /// `udi_productNo`.
    pub udi_productNo: u16,
    /// `udi_vendorNo`.
    pub udi_vendorNo: u16,
    /// `udi_releaseNo`.
    pub udi_releaseNo: u16,
    /// `udi_class`.
    pub udi_class: u8,
    /// `udi_subclass`.
    pub udi_subclass: u8,
    /// `udi_protocol`.
    pub udi_protocol: u8,
    /// `udi_config`.
    pub udi_config: u8,
    /// `udi_speed`: `USB_SPEED_*`.
    pub udi_speed: u8,
    /// `udi_port`.
    pub udi_port: u8,
    /// `udi_power`: power consumption in mA, 0 if selfpowered.
    pub udi_power: i32,
    /// `udi_nports`.
    pub udi_nports: i32,
    /// `udi_devnames`.
    pub udi_devnames: [[u8; USB_MAX_DEVNAMELEN]; USB_MAX_DEVNAMES],
    /// `udi_ports`: hub only: ports status/change.
    pub udi_ports: [u32; 16],
    /// `udi_serial`.
    pub udi_serial: [u8; USB_MAX_STRING_LEN],
    /// The C's tail padding.
    pub _pad: [u8; 1],
}
/// `USB_SPEED_LOW`.
pub const USB_SPEED_LOW: u8 = 1;
/// `USB_SPEED_FULL`.
pub const USB_SPEED_FULL: u8 = 2;
/// `USB_SPEED_HIGH`.
pub const USB_SPEED_HIGH: u8 = 3;
/// `USB_SPEED_SUPER`.
pub const USB_SPEED_SUPER: u8 = 4;

/// `struct usb_ctl_report`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UsbCtlReport {
    /// `ucr_report`.
    pub ucr_report: i32,
    /// `ucr_data`: filled data size will vary.
    pub ucr_data: [u8; 1024],
}

/// `struct usb_device_stats`: `USB_DEVICESTATS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsbDeviceStats {
    /// `uds_requests`: indexed by transfer type `UE_*`.
    pub uds_requests: [u64; 4],
}

/* USB controller */
/// `USB_REQUEST`.
pub const USB_REQUEST: u64 = _iowr::<UsbCtlRequest>(b'U', 1);
/// `USB_SETDEBUG`.
pub const USB_SETDEBUG: u64 = _iow::<u32>(b'U', 2);
/// `USB_DEVICEINFO`.
pub const USB_DEVICEINFO: u64 = _iowr::<UsbDeviceInfo>(b'U', 4);
/// `USB_DEVICESTATS`.
pub const USB_DEVICESTATS: u64 = _ior::<UsbDeviceStats>(b'U', 5);
/// `USB_DEVICE_GET_CDESC`.
pub const USB_DEVICE_GET_CDESC: u64 = _iowr::<UsbDeviceCdesc>(b'U', 6);
/// `USB_DEVICE_GET_FDESC`.
pub const USB_DEVICE_GET_FDESC: u64 = _iowr::<UsbDeviceFdesc>(b'U', 7);
/// `USB_DEVICE_GET_DDESC`.
pub const USB_DEVICE_GET_DDESC: u64 = _iowr::<UsbDeviceDdesc>(b'U', 8);

/* Generic HID device */
/// `USB_GET_REPORT_DESC`.
pub const USB_GET_REPORT_DESC: u64 = _ior::<UsbCtlReportDesc>(b'U', 21);
/// `USB_GET_REPORT`.
pub const USB_GET_REPORT: u64 = _iowr::<UsbCtlReport>(b'U', 23);
/// `USB_SET_REPORT`.
pub const USB_SET_REPORT: u64 = _iow::<UsbCtlReport>(b'U', 24);
/// `USB_GET_REPORT_ID`.
pub const USB_GET_REPORT_ID: u64 = _ior::<i32>(b'U', 25);

/* Generic USB device */
/// `USB_GET_CONFIG`.
pub const USB_GET_CONFIG: u64 = _ior::<i32>(b'U', 100);
/// `USB_SET_CONFIG`.
pub const USB_SET_CONFIG: u64 = _iow::<i32>(b'U', 101);
/// `USB_GET_ALTINTERFACE`.
pub const USB_GET_ALTINTERFACE: u64 = _iowr::<UsbAltInterface>(b'U', 102);
/// `USB_SET_ALTINTERFACE`.
pub const USB_SET_ALTINTERFACE: u64 = _iowr::<UsbAltInterface>(b'U', 103);
/// `USB_GET_NO_ALT`.
pub const USB_GET_NO_ALT: u64 = _iowr::<UsbAltInterface>(b'U', 104);
/// `USB_GET_DEVICE_DESC`.
pub const USB_GET_DEVICE_DESC: u64 = _ior::<UsbDeviceDescriptor>(b'U', 105);
/// `USB_GET_CONFIG_DESC`.
pub const USB_GET_CONFIG_DESC: u64 = _iowr::<UsbConfigDesc>(b'U', 106);
/// `USB_GET_INTERFACE_DESC`.
pub const USB_GET_INTERFACE_DESC: u64 = _iowr::<UsbInterfaceDesc>(b'U', 107);
/// `USB_GET_ENDPOINT_DESC`.
pub const USB_GET_ENDPOINT_DESC: u64 = _iowr::<UsbEndpointDesc>(b'U', 108);
/// `USB_GET_FULL_DESC`.
pub const USB_GET_FULL_DESC: u64 = _iowr::<UsbFullDesc>(b'U', 109);
/// `USB_DO_REQUEST`.
pub const USB_DO_REQUEST: u64 = _iowr::<UsbCtlRequest>(b'U', 111);
/// `USB_GET_DEVICEINFO`.
pub const USB_GET_DEVICEINFO: u64 = _ior::<UsbDeviceInfo>(b'U', 112);
/// `USB_SET_SHORT_XFER`.
pub const USB_SET_SHORT_XFER: u64 = _iow::<i32>(b'U', 113);
/// `USB_SET_TIMEOUT`.
pub const USB_SET_TIMEOUT: u64 = _iow::<i32>(b'U', 114);

crate::usb_wire! {
    UsbDeviceRequest { bmRequestType: UByte, bRequest: UByte, wValue: UWord, wIndex: UWord, wLength: UWord },
    UsbDescriptor { bLength: UByte, bDescriptorType: UByte, bDescriptorSubtype: UByte },
    UsbDeviceDescriptor { bLength: UByte, bDescriptorType: UByte, bcdUSB: UWord, bDeviceClass: UByte, bDeviceSubClass: UByte, bDeviceProtocol: UByte, bMaxPacketSize: UByte, idVendor: UWord, idProduct: UWord, bcdDevice: UWord, iManufacturer: UByte, iProduct: UByte, iSerialNumber: UByte, bNumConfigurations: UByte },
    UsbConfigDescriptor { bLength: UByte, bDescriptorType: UByte, wTotalLength: UWord, bNumInterfaces: UByte, bConfigurationValue: UByte, iConfiguration: UByte, bmAttributes: UByte, bMaxPower: UByte },
    UsbInterfaceDescriptor { bLength: UByte, bDescriptorType: UByte, bInterfaceNumber: UByte, bAlternateSetting: UByte, bNumEndpoints: UByte, bInterfaceClass: UByte, bInterfaceSubClass: UByte, bInterfaceProtocol: UByte, iInterface: UByte },
    UsbInterfaceAssocDescriptor { bLength: UByte, bDescriptorType: UByte, bFirstInterface: UByte, bInterfaceCount: UByte, bFunctionClass: UByte, bFunctionSubClass: UByte, bFunctionProtocol: UByte, iFunction: UByte },
    UsbEndpointDescriptor { bLength: UByte, bDescriptorType: UByte, bEndpointAddress: UByte, bmAttributes: UByte, wMaxPacketSize: UWord, bInterval: UByte },
    UsbEndpointSsCompDescriptor { bLength: UByte, bDescriptorType: UByte, bMaxBurst: UByte, bmAttributes: UByte, wBytesPerInterval: UWord },
    UsbStringDescriptor { bLength: UByte, bDescriptorType: UByte, bString: [UWord; 126] },
    UsbHubDescriptor { bDescLength: UByte, bDescriptorType: UByte, bNbrPorts: UByte, wHubCharacteristics: UWord, bPwrOn2PwrGood: UByte, bHubContrCurrent: UByte, DeviceRemovable: [UByte; 32] },
    UsbHubSsDescriptor { bDescLength: UByte, bDescriptorType: UByte, bNbrPorts: UByte, wHubCharacteristics: UWord, bPwrOn2PwrGood: UByte, bHubContrCurrent: UByte, bHubHdrDecLat: UByte, wHubDelay: UWord, DeviceRemovable: [UByte; 32] },
    UsbDeviceQualifier { bLength: UByte, bDescriptorType: UByte, bcdUSB: UWord, bDeviceClass: UByte, bDeviceSubClass: UByte, bDeviceProtocol: UByte, bMaxPacketSize0: UByte, bNumConfigurations: UByte, bReserved: UByte },
    UsbOtgDescriptor { bLength: UByte, bDescriptorType: UByte, bmAttributes: UByte },
    UsbStatus { wStatus: UWord },
    UsbHubStatus { wHubStatus: UWord, wHubChange: UWord },
    UsbPortStatus { wPortStatus: UWord, wPortChange: UWord },
}

abi_pod!(UsbCtlRequest {
    ucr_addr: i32,
    ucr_request: UsbDeviceRequest,
    _pad: [u8; 4],
    ucr_data: usize,
    ucr_flags: i32,
    ucr_actlen: i32
});
abi_pod!(UsbAltInterface {
    uai_config_index: i32,
    uai_interface_index: i32,
    uai_alt_no: i32
});
abi_pod!(UsbConfigDesc {
    ucd_config_index: i32,
    ucd_desc: UsbConfigDescriptor,
    _pad: [u8; 3]
});
abi_pod!(UsbDeviceCdesc {
    udc_bus: u8,
    udc_addr: u8,
    _pad0: [u8; 2],
    udc_config_index: i32,
    udc_desc: UsbConfigDescriptor,
    _pad1: [u8; 3]
});
abi_pod!(UsbInterfaceDesc {
    uid_config_index: i32,
    uid_interface_index: i32,
    uid_alt_index: i32,
    uid_desc: UsbInterfaceDescriptor,
    _pad: [u8; 3]
});
abi_pod!(UsbEndpointDesc {
    ued_config_index: i32,
    ued_interface_index: i32,
    ued_alt_index: i32,
    ued_endpoint_index: i32,
    ued_desc: UsbEndpointDescriptor,
    _pad: [u8; 1]
});
abi_pod!(UsbFullDesc {
    ufd_config_index: i32,
    ufd_size: u32,
    ufd_data: usize
});
abi_pod!(UsbDeviceFdesc {
    udf_bus: u8,
    udf_addr: u8,
    _pad0: [u8; 2],
    udf_config_index: i32,
    udf_size: u32,
    _pad1: [u8; 4],
    udf_data: usize
});
abi_pod!(UsbDeviceDdesc {
    udd_bus: u8,
    udd_addr: u8,
    udd_desc: UsbDeviceDescriptor
});
abi_pod!(UsbStringDesc {
    usd_string_index: i32,
    usd_language_id: i32,
    usd_desc: UsbStringDescriptor,
    _pad: [u8; 2]
});
abi_pod!(UsbCtlReportDesc {
    ucrd_size: i32,
    ucrd_data: [u8; 1024]
});
abi_pod!(UsbDeviceInfo {
    udi_bus: u8,
    udi_addr: u8,
    udi_product: [u8; USB_MAX_STRING_LEN],
    udi_vendor: [u8; USB_MAX_STRING_LEN],
    udi_release: [u8; 8],
    udi_productNo: u16,
    udi_vendorNo: u16,
    udi_releaseNo: u16,
    udi_class: u8,
    udi_subclass: u8,
    udi_protocol: u8,
    udi_config: u8,
    udi_speed: u8,
    udi_port: u8,
    udi_power: i32,
    udi_nports: i32,
    udi_devnames: [[u8; USB_MAX_DEVNAMELEN]; USB_MAX_DEVNAMES],
    udi_ports: [u32; 16],
    udi_serial: [u8; USB_MAX_STRING_LEN],
    _pad: [u8; 1]
});
abi_pod!(UsbCtlReport {
    ucr_report: i32,
    ucr_data: [u8; 1024]
});
abi_pod!(UsbDeviceStats {
    uds_requests: [u64; 4]
});

const _: () = {
    // The wire structures: the C's `__packed` sizes.
    assert!(size_of::<UsbDeviceRequest>() == 8);
    assert!(size_of::<UsbDescriptor>() == 3);
    assert!(size_of::<UsbDeviceDescriptor>() == USB_DEVICE_DESCRIPTOR_SIZE);
    assert!(size_of::<UsbConfigDescriptor>() == USB_CONFIG_DESCRIPTOR_SIZE);
    assert!(size_of::<UsbInterfaceDescriptor>() == USB_INTERFACE_DESCRIPTOR_SIZE);
    assert!(size_of::<UsbInterfaceAssocDescriptor>() == USB_INTERFACE_ASSOC_DESCRIPTOR_SIZE);
    assert!(size_of::<UsbEndpointDescriptor>() == USB_ENDPOINT_DESCRIPTOR_SIZE);
    assert!(size_of::<UsbEndpointSsCompDescriptor>() == USB_ENDPOINT_SS_COMP_DESCRIPTOR_SIZE);
    assert!(size_of::<UsbStringDescriptor>() == 254);
    assert!(size_of::<UsbHubDescriptor>() == 39);
    assert!(size_of::<UsbHubSsDescriptor>() == 42);
    assert!(size_of::<UsbDeviceQualifier>() == USB_DEVICE_QUALIFIER_SIZE);
    assert!(size_of::<UsbOtgDescriptor>() == 3);
    assert!(size_of::<UsbStatus>() == 2);
    assert!(size_of::<UsbHubStatus>() == 4);
    assert!(size_of::<UsbPortStatus>() == 4);
    assert!(align_of::<UsbStringDescriptor>() == 1);
    assert!(align_of::<UsbHubSsDescriptor>() == 1);

    // The ioctl structures: the C's LP64 layouts (clang on the C header).
    assert!(size_of::<UsbCtlRequest>() == 32);
    assert!(offset_of!(UsbCtlRequest, ucr_data) == 16);
    assert!(offset_of!(UsbCtlRequest, ucr_flags) == 24);
    assert!(offset_of!(UsbCtlRequest, ucr_actlen) == 28);
    assert!(size_of::<UsbAltInterface>() == 12);
    assert!(size_of::<UsbConfigDesc>() == 16);
    assert!(size_of::<UsbDeviceCdesc>() == 20);
    assert!(offset_of!(UsbDeviceCdesc, udc_config_index) == 4);
    assert!(offset_of!(UsbDeviceCdesc, udc_desc) == 8);
    assert!(size_of::<UsbInterfaceDesc>() == 24);
    assert!(offset_of!(UsbInterfaceDesc, uid_desc) == 12);
    assert!(size_of::<UsbEndpointDesc>() == 24);
    assert!(offset_of!(UsbEndpointDesc, ued_desc) == 16);
    assert!(size_of::<UsbFullDesc>() == 16);
    assert!(offset_of!(UsbFullDesc, ufd_size) == 4);
    assert!(offset_of!(UsbFullDesc, ufd_data) == 8);
    assert!(size_of::<UsbDeviceFdesc>() == 24);
    assert!(offset_of!(UsbDeviceFdesc, udf_config_index) == 4);
    assert!(offset_of!(UsbDeviceFdesc, udf_size) == 8);
    assert!(offset_of!(UsbDeviceFdesc, udf_data) == 16);
    assert!(size_of::<UsbDeviceDdesc>() == 20);
    assert!(offset_of!(UsbDeviceDdesc, udd_desc) == 2);
    assert!(size_of::<UsbStringDesc>() == 264);
    assert!(offset_of!(UsbStringDesc, usd_desc) == 8);
    assert!(size_of::<UsbCtlReportDesc>() == 1028);
    assert!(size_of::<UsbCtlReport>() == 1028);
    assert!(size_of::<UsbDeviceInfo>() == 540);
    assert!(offset_of!(UsbDeviceInfo, udi_productNo) == 264);
    assert!(offset_of!(UsbDeviceInfo, udi_power) == 276);
    assert!(offset_of!(UsbDeviceInfo, udi_nports) == 280);
    assert!(offset_of!(UsbDeviceInfo, udi_devnames) == 284);
    assert!(offset_of!(UsbDeviceInfo, udi_ports) == 348);
    assert!(offset_of!(UsbDeviceInfo, udi_serial) == 412);
    assert!(size_of::<UsbDeviceStats>() == 32);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uword_accessors_are_little_endian() {
        let mut w: UWord = [0; 2];
        usetw(&mut w, 0x1234);
        assert_eq!(w, [0x34, 0x12]);
        assert_eq!(ugetw(w), 0x1234);
        usetw2(&mut w, 0xab, 0xcd);
        assert_eq!(w, [0xcd, 0xab]);
        assert_eq!(ugetw(w), 0xabcd);

        let mut d: UDWord = [0; 4];
        usetdw(&mut d, 0x1122_3344);
        assert_eq!(d, [0x44, 0x33, 0x22, 0x11]);
        assert_eq!(ugetdw(d), 0x1122_3344);
    }

    #[test]
    fn endpoint_macros() {
        assert_eq!(ue_get_dir(0x81), UE_DIR_IN);
        assert_eq!(ue_get_dir(0x02), UE_DIR_OUT);
        assert_eq!(ue_set_dir(0x02, 1), 0x82);
        assert_eq!(ue_get_addr(0x83), 3);
        assert_eq!(ue_get_xfertype(0x02), UE_BULK);
        assert_eq!(ue_get_iso_type(0x0d), UE_ISO_SYNC);
        // wMaxPacketSize 0x1400: 2 additional transactions of 1024 bytes.
        assert_eq!(ue_get_trans(0x1400), 2);
        assert_eq!(ue_get_size(0x1400), 0x400);
        assert_eq!(ups_port_ls_get(ups_port_ls_set(UPS_PORT_LS_RX_DETECT)), 5);
    }

    /// The values clang computes for the C header on LP64 (`_IOWR('U', 1, struct
    /// usb_ctl_request)` and the others).
    #[test]
    fn ioctl_commands_have_openbsd_values() {
        for (ours, c) in [
            (USB_REQUEST, 0xc020_5501u64),
            (USB_SETDEBUG, 0x8004_5502),
            (USB_DEVICEINFO, 0xc21c_5504),
            (USB_DEVICESTATS, 0x4020_5505),
            (USB_DEVICE_GET_CDESC, 0xc014_5506),
            (USB_DEVICE_GET_FDESC, 0xc018_5507),
            (USB_DEVICE_GET_DDESC, 0xc014_5508),
            (USB_GET_REPORT_DESC, 0x4404_5515),
            (USB_GET_REPORT, 0xc404_5517),
            (USB_SET_REPORT, 0x8404_5518),
            (USB_GET_REPORT_ID, 0x4004_5519),
            (USB_GET_CONFIG, 0x4004_5564),
            (USB_SET_CONFIG, 0x8004_5565),
            (USB_GET_ALTINTERFACE, 0xc00c_5566),
            (USB_SET_ALTINTERFACE, 0xc00c_5567),
            (USB_GET_NO_ALT, 0xc00c_5568),
            (USB_GET_DEVICE_DESC, 0x4012_5569),
            (USB_GET_CONFIG_DESC, 0xc010_556a),
            (USB_GET_INTERFACE_DESC, 0xc018_556b),
            (USB_GET_ENDPOINT_DESC, 0xc018_556c),
            (USB_GET_FULL_DESC, 0xc010_556d),
            (USB_DO_REQUEST, 0xc020_556f),
            (USB_GET_DEVICEINFO, 0x421c_5570),
            (USB_SET_SHORT_XFER, 0x8004_5571),
            (USB_SET_TIMEOUT, 0x8004_5572),
        ] {
            assert_eq!(ours, c, "{ours:#x}");
        }
    }

    /// The C's LP64 sizes and offsets (clang on the header), as a table.
    #[test]
    fn layouts_are_the_c_ones() {
        for (name, size, c) in [
            ("usb_device_request", size_of::<UsbDeviceRequest>(), 8usize),
            ("usb_descriptor", size_of::<UsbDescriptor>(), 3),
            (
                "usb_device_descriptor",
                size_of::<UsbDeviceDescriptor>(),
                18,
            ),
            ("usb_config_descriptor", size_of::<UsbConfigDescriptor>(), 9),
            (
                "usb_interface_descriptor",
                size_of::<UsbInterfaceDescriptor>(),
                9,
            ),
            (
                "usb_interface_assoc_descriptor",
                size_of::<UsbInterfaceAssocDescriptor>(),
                8,
            ),
            (
                "usb_endpoint_descriptor",
                size_of::<UsbEndpointDescriptor>(),
                7,
            ),
            (
                "usb_endpoint_ss_comp_descriptor",
                size_of::<UsbEndpointSsCompDescriptor>(),
                6,
            ),
            (
                "usb_string_descriptor",
                size_of::<UsbStringDescriptor>(),
                254,
            ),
            ("usb_hub_descriptor", size_of::<UsbHubDescriptor>(), 39),
            ("usb_hub_ss_descriptor", size_of::<UsbHubSsDescriptor>(), 42),
            ("usb_device_qualifier", size_of::<UsbDeviceQualifier>(), 10),
            ("usb_otg_descriptor", size_of::<UsbOtgDescriptor>(), 3),
            ("usb_status", size_of::<UsbStatus>(), 2),
            ("usb_hub_status", size_of::<UsbHubStatus>(), 4),
            ("usb_port_status", size_of::<UsbPortStatus>(), 4),
            ("usb_ctl_request", size_of::<UsbCtlRequest>(), 32),
            ("usb_alt_interface", size_of::<UsbAltInterface>(), 12),
            ("usb_config_desc", size_of::<UsbConfigDesc>(), 16),
            ("usb_device_cdesc", size_of::<UsbDeviceCdesc>(), 20),
            ("usb_interface_desc", size_of::<UsbInterfaceDesc>(), 24),
            ("usb_endpoint_desc", size_of::<UsbEndpointDesc>(), 24),
            ("usb_full_desc", size_of::<UsbFullDesc>(), 16),
            ("usb_device_fdesc", size_of::<UsbDeviceFdesc>(), 24),
            ("usb_device_ddesc", size_of::<UsbDeviceDdesc>(), 20),
            ("usb_string_desc", size_of::<UsbStringDesc>(), 264),
            ("usb_ctl_report_desc", size_of::<UsbCtlReportDesc>(), 1028),
            ("usb_ctl_report", size_of::<UsbCtlReport>(), 1028),
            ("usb_device_info", size_of::<UsbDeviceInfo>(), 540),
            ("usb_device_stats", size_of::<UsbDeviceStats>(), 32),
        ] {
            assert_eq!(size, c, "sizeof(struct {name})");
        }
        for (name, off, c) in [
            ("ucr_data", offset_of!(UsbCtlRequest, ucr_data), 16usize),
            ("ucr_flags", offset_of!(UsbCtlRequest, ucr_flags), 24),
            ("ucr_actlen", offset_of!(UsbCtlRequest, ucr_actlen), 28),
            (
                "udc_config_index",
                offset_of!(UsbDeviceCdesc, udc_config_index),
                4,
            ),
            ("udc_desc", offset_of!(UsbDeviceCdesc, udc_desc), 8),
            ("uid_desc", offset_of!(UsbInterfaceDesc, uid_desc), 12),
            ("ued_desc", offset_of!(UsbEndpointDesc, ued_desc), 16),
            ("ufd_size", offset_of!(UsbFullDesc, ufd_size), 4),
            ("ufd_data", offset_of!(UsbFullDesc, ufd_data), 8),
            (
                "udf_config_index",
                offset_of!(UsbDeviceFdesc, udf_config_index),
                4,
            ),
            ("udf_size", offset_of!(UsbDeviceFdesc, udf_size), 8),
            ("udf_data", offset_of!(UsbDeviceFdesc, udf_data), 16),
            ("udd_desc", offset_of!(UsbDeviceDdesc, udd_desc), 2),
            ("usd_desc", offset_of!(UsbStringDesc, usd_desc), 8),
            (
                "udi_productNo",
                offset_of!(UsbDeviceInfo, udi_productNo),
                264,
            ),
            ("udi_power", offset_of!(UsbDeviceInfo, udi_power), 276),
            ("udi_nports", offset_of!(UsbDeviceInfo, udi_nports), 280),
            ("udi_devnames", offset_of!(UsbDeviceInfo, udi_devnames), 284),
            ("udi_ports", offset_of!(UsbDeviceInfo, udi_ports), 348),
            ("udi_serial", offset_of!(UsbDeviceInfo, udi_serial), 412),
        ] {
            assert_eq!(off, c, "offsetof({name})");
        }
        assert_eq!(align_of::<UsbDeviceRequest>(), 1);
        assert_eq!(align_of::<UsbStringDescriptor>(), 1);
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_header() {
        let defs = crate::base::reftest::defines("sys/dev/usb/usb.h");
        let mut ours = crate::base::reftest::assert_defines!(defs;
            USB_STACK_VERSION, USB_MAX_DEVICES, USB_START_ADDR, USB_CONTROL_ENDPOINT,
            USB_MAX_ENDPOINTS, USB_FRAMES_PER_SECOND,
            UT_WRITE, UT_READ, UT_STANDARD, UT_CLASS, UT_VENDOR, UT_DEVICE, UT_INTERFACE,
            UT_ENDPOINT, UT_OTHER, UT_READ_DEVICE, UT_READ_INTERFACE, UT_READ_ENDPOINT,
            UT_WRITE_DEVICE, UT_WRITE_INTERFACE, UT_WRITE_ENDPOINT, UT_READ_CLASS_DEVICE,
            UT_READ_CLASS_INTERFACE, UT_READ_CLASS_OTHER, UT_READ_CLASS_ENDPOINT,
            UT_WRITE_CLASS_DEVICE, UT_WRITE_CLASS_INTERFACE, UT_WRITE_CLASS_OTHER,
            UT_WRITE_CLASS_ENDPOINT, UT_READ_VENDOR_DEVICE, UT_READ_VENDOR_INTERFACE,
            UT_READ_VENDOR_OTHER, UT_READ_VENDOR_ENDPOINT, UT_WRITE_VENDOR_DEVICE,
            UT_WRITE_VENDOR_INTERFACE, UT_WRITE_VENDOR_OTHER, UT_WRITE_VENDOR_ENDPOINT,
            UR_GET_STATUS, UR_CLEAR_FEATURE, UR_SET_FEATURE, UR_SET_ADDRESS, UR_GET_DESCRIPTOR,
            UDESC_DEVICE, UDESC_CONFIG, UDESC_STRING, UDESC_INTERFACE, UDESC_ENDPOINT,
            UDESC_DEVICE_QUALIFIER, UDESC_OTHER_SPEED_CONFIGURATION, UDESC_INTERFACE_POWER,
            UDESC_OTG, UDESC_DEBUG, UDESC_IFACE_ASSOC, UDESC_BOS, UDESC_DEVICE_CAPABILITY,
            UDESC_CS_DEVICE, UDESC_CS_CONFIG, UDESC_CS_STRING, UDESC_CS_INTERFACE,
            UDESC_CS_ENDPOINT, UDESC_HUB, UDESC_SS_HUB, UDESC_ENDPOINT_SS_COMP,
            UR_SET_DESCRIPTOR, UR_GET_CONFIG, UR_SET_CONFIG, UR_GET_INTERFACE, UR_SET_INTERFACE,
            UR_SYNCH_FRAME, UF_ENDPOINT_HALT, UF_DEVICE_REMOTE_WAKEUP, UF_TEST_MODE,
            USB_MAX_IPACKET, USB_2_MAX_CTRL_PACKET, USB_2_MAX_BULK_PACKET,
            USB_DEVICE_DESCRIPTOR_SIZE, UC_BUS_POWERED, UC_SELF_POWERED, UC_REMOTE_WAKEUP,
            UC_POWER_FACTOR, USB_CONFIG_DESCRIPTOR_SIZE, USB_INTERFACE_DESCRIPTOR_SIZE,
            USB_INTERFACE_ASSOC_DESCRIPTOR_SIZE, UE_DIR_IN, UE_DIR_OUT, UE_ADDR, UE_XFERTYPE,
            UE_CONTROL, UE_ISOCHRONOUS, UE_BULK, UE_INTERRUPT, UE_ISO_TYPE, UE_ISO_ASYNC,
            UE_ISO_ADAPT, UE_ISO_SYNC, USB_ENDPOINT_DESCRIPTOR_SIZE,
            USB_ENDPOINT_SS_COMP_DESCRIPTOR_SIZE, USB_MAX_STRING_LEN, USB_LANGUAGE_TABLE,
            UR_GET_BUS_STATE, UR_CLEAR_TT_BUFFER, UR_RESET_TT, UR_GET_TT_STATE, UR_STOP_TT,
            UR_SET_DEPTH, UHF_C_HUB_LOCAL_POWER, UHF_C_HUB_OVER_CURRENT, UHF_PORT_CONNECTION,
            UHF_PORT_ENABLE, UHF_PORT_SUSPEND, UHF_PORT_OVER_CURRENT, UHF_PORT_RESET,
            UHF_PORT_POWER, UHF_PORT_LOW_SPEED, UHF_C_PORT_CONNECTION, UHF_C_PORT_ENABLE,
            UHF_C_PORT_SUSPEND, UHF_C_PORT_OVER_CURRENT, UHF_C_PORT_RESET, UHF_PORT_TEST,
            UHF_PORT_INDICATOR, UHF_C_PORT_L1, UHF_PORT_DISOWN_TO_1_1, UHF_PORT_U1_TIMEOUT,
            UHF_PORT_U2_TIMEOUT, UHF_C_PORT_LINK_STATE, UHF_C_PORT_CONFIG_ERROR,
            UHF_PORT_REMOTE_WAKE_MASK, UHF_BH_PORT_RESET, UHF_C_BH_PORT_RESET,
            UHF_FORCE_LINKPM_ACCEPT, UHD_PWR, UHD_PWR_GANGED, UHD_PWR_INDIVIDUAL,
            UHD_PWR_NO_SWITCH, UHD_COMPOUND, UHD_OC, UHD_OC_GLOBAL, UHD_OC_INDIVIDUAL,
            UHD_OC_NONE, UHD_TT_THINK, UHD_TT_THINK_8, UHD_TT_THINK_16, UHD_TT_THINK_24,
            UHD_TT_THINK_32, UHD_PORT_IND, UHD_PWRON_FACTOR, USB_HUB_DESCRIPTOR_SIZE,
            USB_HUB_SS_DESCRIPTOR_SIZE, USB_DEVICE_QUALIFIER_SIZE, UOTG_SRP, UOTG_HNP,
            UOTG_B_HNP_ENABLE, UOTG_A_HNP_SUPPORT, UOTG_A_ALT_HNP_SUPPORT, UDS_SELF_POWERED,
            UDS_REMOTE_WAKEUP, UES_HALT, UHS_LOCAL_POWER, UHS_OVER_CURRENT,
            UPS_CURRENT_CONNECT_STATUS, UPS_PORT_ENABLED, UPS_SUSPEND, UPS_OVERCURRENT_INDICATOR,
            UPS_RESET, UPS_PORT_L1, UPS_PORT_LS_U0, UPS_PORT_LS_U1, UPS_PORT_LS_U2,
            UPS_PORT_LS_U3, UPS_PORT_LS_SS_DISABLED, UPS_PORT_LS_RX_DETECT,
            UPS_PORT_LS_SS_INACTIVE, UPS_PORT_LS_POLLING, UPS_PORT_LS_RECOVERY,
            UPS_PORT_LS_HOT_RESET, UPS_PORT_LS_COMP_MOD, UPS_PORT_LS_LOOPBACK,
            UPS_PORT_LS_RESUME, UPS_PORT_POWER, UPS_PORT_POWER_SS, UPS_FULL_SPEED,
            UPS_LOW_SPEED, UPS_HIGH_SPEED, UPS_PORT_TEST, UPS_PORT_INDICATOR,
            UPS_C_CONNECT_STATUS, UPS_C_PORT_ENABLED, UPS_C_SUSPEND, UPS_C_OVERCURRENT_INDICATOR,
            UPS_C_PORT_RESET, UPS_C_PORT_L1, UPS_C_BH_PORT_RESET, UPS_C_PORT_LINK_STATE,
            UPS_C_PORT_CONFIG_ERROR, UDCLASS_IN_INTERFACE, UDCLASS_COMM, UDCLASS_HUB,
            UDSUBCLASS_HUB, UDPROTO_FSHUB, UDPROTO_HSHUBSTT, UDPROTO_HSHUBMTT, UDPROTO_SSHUB,
            UDCLASS_DIAGNOSTIC, UDCLASS_WIRELESS, UDCLASS_VIDEO, UDSUBCLASS_RF,
            UDPROTO_BLUETOOTH, UDCLASS_VENDOR, UICLASS_UNSPEC, UICLASS_AUDIO,
            UISUBCLASS_AUDIOCONTROL, UISUBCLASS_AUDIOSTREAM, UISUBCLASS_MIDISTREAM, UICLASS_CDC,
            UISUBCLASS_DIRECT_LINE_CONTROL_MODEL, UISUBCLASS_ABSTRACT_CONTROL_MODEL,
            UISUBCLASS_TELEPHONE_CONTROL_MODEL, UISUBCLASS_MULTICHANNEL_CONTROL_MODEL,
            UISUBCLASS_CAPI_CONTROLMODEL, UISUBCLASS_ETHERNET_NETWORKING_CONTROL_MODEL,
            UISUBCLASS_ATM_NETWORKING_CONTROL_MODEL, UISUBCLASS_MOBILE_DIRECT_LINE_MODEL,
            UISUBCLASS_NETWORK_CONTROL_MODEL, UISUBCLASS_MOBILE_BROADBAND_INTERFACE_MODEL,
            UIPROTO_CDC_NOCLASS, UIPROTO_CDC_AT, UICLASS_HID, UISUBCLASS_BOOT,
            UIPROTO_BOOT_KEYBOARD, UIPROTO_BOOT_MOUSE, UICLASS_PHYSICAL, UICLASS_IMAGE,
            UICLASS_PRINTER, UISUBCLASS_PRINTER, UIPROTO_PRINTER_UNI, UIPROTO_PRINTER_BI,
            UIPROTO_PRINTER_1284, UICLASS_MASS, UISUBCLASS_RBC, UISUBCLASS_SFF8020I,
            UISUBCLASS_QIC157, UISUBCLASS_UFI, UISUBCLASS_SFF8070I, UISUBCLASS_SCSI,
            UIPROTO_MASS_CBI_I, UIPROTO_MASS_CBI, UIPROTO_MASS_BBB_OLD, UIPROTO_MASS_BBB,
            UICLASS_HUB, UISUBCLASS_HUB, UIPROTO_FSHUB, UIPROTO_HSHUBSTT, UIPROTO_HSHUBMTT,
            UICLASS_CDC_DATA, UISUBCLASS_DATA, UIPROTO_DATA_MBIM, UIPROTO_DATA_ISDNBRI,
            UIPROTO_DATA_HDLC, UIPROTO_DATA_TRANSPARENT, UIPROTO_DATA_Q921M, UIPROTO_DATA_Q921,
            UIPROTO_DATA_Q921TM, UIPROTO_DATA_V42BIS, UIPROTO_DATA_Q931, UIPROTO_DATA_V120,
            UIPROTO_DATA_CAPI, UIPROTO_DATA_HOST_BASED, UIPROTO_DATA_PUF, UIPROTO_DATA_VENDOR,
            UICLASS_SMARTCARD, UICLASS_SECURITY, UICLASS_VIDEO, UISUBCLASS_VIDEOCONTROL,
            UISUBCLASS_VIDEOSTREAM, UISUBCLASS_VIDEO_IF_COLLECTION, UICLASS_DIAGNOSTIC,
            UICLASS_WIRELESS, UISUBCLASS_RF, UIPROTO_BLUETOOTH, UIPROTO_RNDIS, UICLASS_MISC,
            UISUBCLASS_SYNC, UIPROTO_ACTIVESYNC, UICLASS_APPL_SPEC, UISUBCLASS_FIRMWARE_DOWNLOAD,
            UISUBCLASS_IRDA, UIPROTO_IRDA, UICLASS_VENDOR, USB_HUB_MAX_DEPTH,
            USB_POWER_DOWN_TIME, USB_PORT_POWER_DOWN_TIME, USB_PORT_RESET_DELAY,
            USB_PORT_ROOT_RESET_DELAY, USB_PORT_RESET_RECOVERY, USB_PORT_POWERUP_DELAY,
            USB_SET_ADDRESS_SETTLE, USB_RESUME_DELAY, USB_RESUME_WAIT, USB_RESUME_RECOVERY,
            USB_EXTRA_POWER_UP_TIME, USB_MIN_POWER, USB_MAX_POWER, USB_BUS_RESET_DELAY,
            USB_UNCONFIG_NO, USB_UNCONFIG_INDEX, USBD_SHORT_XFER_OK, USB_CURRENT_CONFIG_INDEX,
            USB_CURRENT_ALT_INDEX, USB_MAX_DEVNAMES, USB_MAX_DEVNAMELEN, USB_SPEED_LOW,
            USB_SPEED_FULL, USB_SPEED_HIGH, USB_SPEED_SUPER,
        );
        // The ioctl commands are `_IO*` expressions the parser does not evaluate; their values
        // are checked by `ioctl_commands_have_openbsd_values`.
        ours.extend([
            "USB_REQUEST",
            "USB_SETDEBUG",
            "USB_DEVICEINFO",
            "USB_DEVICESTATS",
            "USB_DEVICE_GET_CDESC",
            "USB_DEVICE_GET_FDESC",
            "USB_DEVICE_GET_DDESC",
            "USB_GET_REPORT_DESC",
            "USB_GET_REPORT",
            "USB_SET_REPORT",
            "USB_GET_REPORT_ID",
            "USB_GET_CONFIG",
            "USB_SET_CONFIG",
            "USB_GET_ALTINTERFACE",
            "USB_SET_ALTINTERFACE",
            "USB_GET_NO_ALT",
            "USB_GET_DEVICE_DESC",
            "USB_GET_CONFIG_DESC",
            "USB_GET_INTERFACE_DESC",
            "USB_GET_ENDPOINT_DESC",
            "USB_GET_FULL_DESC",
            "USB_DO_REQUEST",
            "USB_GET_DEVICEINFO",
            "USB_SET_SHORT_XFER",
            "USB_SET_TIMEOUT",
        ]);
        for prefix in [
            "UT_",
            "UR_",
            "UDESC_",
            "UF_",
            "UC_",
            "UE_",
            "UHF_",
            "UHD_",
            "UOTG_",
            "UDS_",
            "UES_",
            "UHS_",
            "UPS_",
            "UDCLASS_",
            "UDSUBCLASS_",
            "UDPROTO_",
            "UICLASS_",
            "UISUBCLASS_",
            "UIPROTO_",
            "USB_",
        ] {
            crate::base::reftest::assert_complete(&defs, prefix, &ours);
        }
    }
}
/* </TESTS> */

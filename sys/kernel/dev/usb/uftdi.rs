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
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Lennart Augustsson (lennart@augustsson.net).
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
//! uftdi(4): FTDI FT8U100AX serial adapters (and the FT232, FT2232 families that speak the
//! same protocol), a `ucom(4)` driver.
//!
//! Upstream: sys/dev/usb/uftdi.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/uftdi.rs@e8249449d905
//!
//! This driver will not support multiple serial ports: the ucom layer needs to be extended
//! first. `uftdi_match` takes a device of the table `uftdi_devs[]` in configuration 1 (not
//! JTAG interface 0 of the OpenRD). `uftdi_attach` reads the bulk endpoints (and, from the
//! `bcdDevice`, the chip: SIO, 8U232AM, 2232H or 232R, which decide the baud rate divisors
//! and whether the bulk-out packets carry a length tag), and attaches a `ucom` child with its
//! methods. The bulk-in packets begin with two status bytes (the modem and line status),
//! which `uftdi_read` strips and reports to `ucom_status_change`; `uftdi_open` resets the
//! port, sets 9600 baud, 2 stop bits, 8 data bits and no parity (`uftdi_param`) and RTS/CTS
//! flow control; `uftdi_param` programs the baud rate, the data format and the flow control
//! from a termios.
//!
//! ## Deviations
//! - `UFTDI_DEBUG` is not in GENERIC: the `DPRINTF`s are absent.
//! - `uftdi_8u232am_getrate` and `uftdi_2232h_getrate` answer `Option<i32>` (`None` for the
//!   C's -1; the rate is the return value, not an out parameter). Kept from LZ (F2): the
//!   2232H one answers `None` for a speed of 0 or less, where the C divides by zero
//!   (`uftdi.c:1223`), and when the divisor it checks is 0, so `uftdi_param` answers `EINVAL`
//!   (the register's row 218).
//! - `uftdi_attach` deactivates the device when the interface has no descriptor (LZ's; the C
//!   dereferences the `NULL`, F2).
//! - Fixed (C and LZ): `uftdi_read` reads the two status bytes of a packet shorter than two
//!   bytes and `*count -= 2` wraps (`uftdi.c:927-949`); LZ read them as 0 and reported that
//!   as a status change. Here a packet under two bytes carries no data and no status
//!   (row 217).
//! - Fixed (C): `uftdi_open` hands `uftdi_param` a `struct termios` whose `c_iflag` and
//!   `c_cc` nothing set (`uftdi.c:884-902`), which chooses the flow control
//!   (`uftdi.c:1097-1103`); here it is zeroed, as ucom's own (the register's row 215).
//!
//! ## Redesign
//! - N7.10e: uftdi(4) is the kernel's, generic over the process glue (`UftdiDriver<G>`,
//!   because its child's methods are: ucom(4) is); `bsd` keeps the driver's static and
//!   `uftdi_cd` for `cfdata[]` (N9). LZ's softc was a `#[repr(C)]` struct with the base
//!   device first, `Cell`s for the state and a raw pointer to the ucom child, and its
//!   `uftdi_methods` a table of function pointers that got the softc back as a `*mut c_void`.
//! - What the ports need is [`UftdiCore`] (the device, the chip, the header length, and the
//!   modem, line and data-format registers as atomics, which the read callback and the
//!   process context share as the C's bare fields did); it is ucom's methods
//!   ([`UcomMethods`], `ucomvar`), handed to the child boxed in its attach arguments and
//!   owned by it. `uftdi_read` gets the calling port, so its `ucom_status_change(sc_subdev)`
//!   needs no pointer back to the child; the softc ([`UftdiSoftc`]) holds only the child's
//!   node, for the detach (`config_detach`, then the slot emptied, the C's
//!   `sc_subdev = NULL`).
//! - The vendor requests are one helper ([`uftdi_request`]); a failed request is `EIO` where
//!   the C answers it and is ignored where the C ignores it (`uftdi_set`, `uftdi_break`,
//!   `uftdi_open`'s `uftdi_param`).
//! - Cost against the C: a packet read is the two status bytes compared and the data range
//!   answered, as the C's pointer moves; the box of the methods is one allocation per attach
//!   that the C's static table and `void *` did not need.

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ops::Range;
use core::sync::atomic::{AtomicU8, AtomicU16, Ordering};

use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UE_BULK, UE_DIR_IN, UE_DIR_OUT, UT_WRITE_VENDOR_DEVICE, UsbDeviceRequest, ue_get_dir,
    ue_get_xfertype, ugetw, usetw,
};

use crate::base::prf::printf;
use crate::dev::autoconf::{config_detach, config_found_sm};
use crate::dev::device::{Aux, DV_DULL, DevRef, Devclass, Driver, Ident, Match, UnitTable};
use crate::dev::usb::ucom::{UcomSoftc, ucom_status_change, ucomprint, ucomsubmatch};
use crate::dev::usb::ucomvar::{
    UCOM_SET_BREAK, UCOM_SET_DTR, UCOM_SET_RTS, UcomAttachArgs, UcomMethods,
};
use crate::dev::usb::uftdireg::{
    FTDI_8U232AM_FREQ, FTDI_8U232AM_MAX_DIV, FTDI_8U232AM_MIN_DIV, FTDI_2232H_FREQ, FTDI_GET_LSR,
    FTDI_GET_MSR, FTDI_LSR_MASK, FTDI_OUT_TAG, FTDI_PIT_SIOA, FTDI_SIO_DISABLE_FLOW_CTRL,
    FTDI_SIO_MODEM_CTRL, FTDI_SIO_RESET, FTDI_SIO_RESET_SIO, FTDI_SIO_RTS_CTS_HS,
    FTDI_SIO_SET_BAUD_RATE, FTDI_SIO_SET_BREAK, FTDI_SIO_SET_DATA, FTDI_SIO_SET_DATA_BITS,
    FTDI_SIO_SET_DATA_PARITY_EVEN, FTDI_SIO_SET_DATA_PARITY_NONE, FTDI_SIO_SET_DATA_PARITY_ODD,
    FTDI_SIO_SET_DATA_STOP_BITS_1, FTDI_SIO_SET_DATA_STOP_BITS_2, FTDI_SIO_SET_DTR_HIGH,
    FTDI_SIO_SET_DTR_LOW, FTDI_SIO_SET_FLOW_CTRL, FTDI_SIO_SET_RTS_HIGH, FTDI_SIO_SET_RTS_LOW,
    FTDI_SIO_XON_XOFF_HS, UftdiType, ftdi_sio_b300, ftdi_sio_b600, ftdi_sio_b1200, ftdi_sio_b2400,
    ftdi_sio_b4800, ftdi_sio_b9600, ftdi_sio_b19200, ftdi_sio_b38400, ftdi_sio_b57600,
    ftdi_sio_b115200,
};
#[allow(
    clippy::wildcard_imports,
    reason = "uftdi_devs[] names 665 of usbdevs' constants"
)]
use crate::dev::usb::usbdevs::*;
use crate::dev::usb::usbdi::{
    UMATCH_NONE, UMATCH_VENDOR_PRODUCT_CONF_IFACE, Usb, UsbAttachArg, UsbDevno, usb_lookup,
    usbd_deactivate, usbd_do_request, usbd_get_interface_descriptor,
    usbd_interface2endpoint_descriptor, usbd_is_dying,
};
use crate::dev::usb::usbdivar::DeviceRef;
use crate::proc::ProcGlue;
use sysdefs::dev::termios::{
    CRTSCTS, CS5, CS6, CS7, CS8, CSIZE, CSTOPB, IXOFF, IXON, PARENB, PARODD, Termios, VSTART, VSTOP,
};

/// `UFTDIIBUFSIZE`: the maximum number of bytes transferred per frame. The output buffer
/// size cannot be increased due to the size encoding.
pub const UFTDIIBUFSIZE: u32 = 64;
/// `UFTDIOBUFSIZE`.
pub const UFTDIOBUFSIZE: u32 = 64;

/// What a port of the adapter needs (`struct uftdi_softc` but its device and child): ucom's
/// methods, owned by the `ucom` child.
pub struct UftdiCore {
    /// `sc_udev`: device.
    udev: DeviceRef,
    /// `sc_type`.
    type_: UftdiType,
    /// `sc_hdrlen`: the bulk-out packet's header (the SIO chip's length tag).
    hdrlen: u32,
    /// `sc_msr`.
    msr: AtomicU8,
    /// `sc_lsr`.
    lsr: AtomicU8,
    /// `last_lcr`: the data format last sent, which `uftdi_break` sends again.
    last_lcr: AtomicU16,
}

impl UftdiCore {
    /// The core of an adapter of chip `type_` on `udev`, before its first packet.
    fn new(udev: DeviceRef, type_: UftdiType, hdrlen: u32) -> Self {
        Self {
            udev,
            type_,
            hdrlen,
            msr: AtomicU8::new(0),
            lsr: AtomicU8::new(0),
            last_lcr: AtomicU16::new(0),
        }
    }
}

/// `struct uftdi_softc`: the `ucom` child's node (`sc_subdev`); the rest is the child's
/// [`UftdiCore`].
pub struct UftdiSoftc {
    /// `sc_subdev`: the ucom child.
    subdev: ReadMostly<Option<DevRef>>,
}

/// `uftdi_cd`, `uftdi_ca`.
pub struct UftdiDriver<G: ProcGlue>(PhantomData<fn() -> G>);

/// `uftdi_cd.cd_devs`.
pub static UFTDI_UNITS: UnitTable = UnitTable::new();

/// `uftdi_devs[]`.
static UFTDI_DEVS: [UsbDevno; 628] = [
    UsbDevno {
        ud_vendor: USB_VENDOR_ALTI2,
        ud_product: USB_PRODUCT_ALTI2_NEPTUNE3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ANALOGDEVICES,
        ud_product: USB_PRODUCT_ANALOGDEVICES_GNICE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ANALOGDEVICES,
        ud_product: USB_PRODUCT_ANALOGDEVICES_GNICEPLUS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ATMEL,
        ud_product: USB_PRODUCT_ATMEL_STK541,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BAYER,
        ud_product: USB_PRODUCT_BAYER_CONTOUR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_232USB9M,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_485USB9F2W,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_485USB9F4W,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_485USBTB_2W,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_485USBTB_4W,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_TTL3USB9M,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_TTL5USB9M,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USO9ML2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USO9ML2DR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USO9ML2DR2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USOPTL4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USOPTL4DR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USOPTL4DR2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USOTL4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USPTL4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_USTL4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BBELECTR,
        ud_product: USB_PRODUCT_BBELECTR_ZZ_PROG1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US101,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US159,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US235,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US257,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US279_12,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US279_34,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US279_56,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US279_78,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US313,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US320,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US324,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US346_12,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US346_34,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US701_12,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US701_34,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US842_12,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US842_34,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US842_56,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_BRAINBOXES,
        ud_product: USB_PRODUCT_BRAINBOXES_US842_78,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_DRESDENELEC,
        ud_product: USB_PRODUCT_DRESDENELEC_STB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_DRESDENELEC,
        ud_product: USB_PRODUCT_DRESDENELEC_WHT,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ELEKTOR,
        ud_product: USB_PRODUCT_ELEKTOR_FT323R,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_EVOLUTION,
        ud_product: USB_PRODUCT_EVOLUTION_ER1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_EVOLUTION,
        ud_product: USB_PRODUCT_EVOLUTION_RCM4_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_EVOLUTION,
        ud_product: USB_PRODUCT_EVOLUTION_RCM4_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FALCOM,
        ud_product: USB_PRODUCT_FALCOM_SAMBA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FALCOM,
        ud_product: USB_PRODUCT_FALCOM_TWIST,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ACCESSO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ACG_HFDUAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ACTROBOTS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ACTZWAVE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_AMC232,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ARTEMIS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ASK_RDR4X7_8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ATK16,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ATK16C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ATK16HR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ATK16HRC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ATK16IC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_BCS_SE923,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CANDAPTER,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CANUSB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CCS_ICDU20,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CCS_ICDU40,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CCS_ICDU64,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CCS_LOAD_N_GO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CCS_MACHX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CCS_PRIME8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_CHAMELEON,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_COASTAL_TNCX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_DGQG,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_DMX4ALL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_DUSB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ECLO_1WIRE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ECO_PRO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_EISCOU,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_ALC8500,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_CLI7000,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_CSI8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_EM1000DL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_EM1010PC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_FEM,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_FHZ1000PC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_FHZ1300PC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_FM3RX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_FS20SIG,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_HS485,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_KL100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_MSM1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_PCD200,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_PCK100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_PPS7330,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_RFP500,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_T1100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_TFD128,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_TFM100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_TWS550,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UAD7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UAD8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UDF77,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UIO88,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_ULA200,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UM100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UMS100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UO100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UR100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_USI2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_USR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_UTP8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_WS300PC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_WS444PC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_WS500,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_WS550,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_WS777,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_ELV_WS888,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FISCO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT232RL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT232_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT232_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT232_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT232_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT232_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FT4232H,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_FTX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GAMMASCOUT,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_GUDE_B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_HO820,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_HO870,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_APP70,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_PCMCIA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_PEDO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_PICPRO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_PK1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_RS232MON,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IBS_US485,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IPLUS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_IPLUS2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_JTAGCABLEII,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_547,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_631,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_632,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_633,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_634,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_635,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_640,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_CFA_642,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_LK202_24,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_LK204_24,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_MTXO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LCD_MX200,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LINX_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LINX_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LINX_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LINX_MASTER2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LM3S_DEVEL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LM3S_EVAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_LOCOBUFFER,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MATRIX_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MATRIX_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_DB9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_IC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_KW,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_RS232,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_Y6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_Y8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_Y9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MHAM_YS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MJS_SIRIUS_PC_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_MJS_SIRIUS_PC_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_NXTCAM,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OCEANIC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OOCDLINK,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENDCC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENDCC_GATEWAY,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENDCC_SNIFFER,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENDCC_THROTTLE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENPORT_13M,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENPORT_13S,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENPORT_13U,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_OPENRD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PCDJ_DAC2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PIEGROUP_IR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PROTEGO_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PROTEGO_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PROTEGO_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PROTEGO_R200,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_PYRAMID,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_R2000KU_RNG,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_RELAIS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_REU_TINY,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SCS_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SEMC_DSS20,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SERIAL_2232C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SERIAL_2232L,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SERIAL_232BM,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SERIAL_8U100AX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SERIAL_8U232AM,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SERIAL_8U232AM4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SPROG_II,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_SUUNTO,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_TERATRONIK_D2XX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_TERATRONIK_VCP,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_THORLABS,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_TIRA1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_TNCX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_TURTELIZER_JTAG,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_UNICOM,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_UOPTBR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_USBSERIAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_USBUIRT,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_USBX_707,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_VNHC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_WESTREX_777,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_WESTREX_8900F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_XSENS_8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_FTDI,
        ud_product: USB_PRODUCT_FTDI_YEI_SC31,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_GNOTOMETRICS,
        ud_product: USB_PRODUCT_GNOTOMETRICS_AURICAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_ID1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2000VR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2000VT,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2C1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2C2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2VR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP2VT,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP4000VR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_ICOM,
        ud_product: USB_PRODUCT_ICOM_RP4000VT,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_IDTECH,
        ud_product: USB_PRODUCT_IDTECH_SERIAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_INTERBIO,
        ud_product: USB_PRODUCT_INTERBIO_IOBOARD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_INTERBIO,
        ud_product: USB_PRODUCT_INTERBIO_MINIIOBOARD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_INTERBIO,
        ud_product: USB_PRODUCT_INTERBIO_MINIIOBOARD2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_INTREPIDCS,
        ud_product: USB_PRODUCT_INTREPIDCS_NEOVI,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_INTREPIDCS,
        ud_product: USB_PRODUCT_INTREPIDCS_VALUECAN,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_IODATA,
        ud_product: USB_PRODUCT_IODATA_FT232R,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_JETI,
        ud_product: USB_PRODUCT_JETI_SPC1201,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_KOBIL,
        ud_product: USB_PRODUCT_KOBIL_B1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_KOBIL,
        ud_product: USB_PRODUCT_KOBIL_KAAN,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_LARSENBRUSGAARD,
        ud_product: USB_PRODUCT_LARSENBRUSGAARD_ALTITRACK,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MARVELL,
        ud_product: USB_PRODUCT_MARVELL_SHEEVAPLUG,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0100,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0101,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0102,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0103,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0104,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0105,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0106,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0107,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0108,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0109,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_010A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_010B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_010C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_010D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_010E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_010F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0110,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0111,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0112,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0113,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0114,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0115,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0116,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0117,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0118,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0119,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_011A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_011B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_011C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_011D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_011E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_011F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0120,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0121,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0122,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0123,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0124,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0125,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0126,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0127,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0128,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0129,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_012A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_012B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_012C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_012D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_012E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_012F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0130,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0131,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0132,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0133,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0134,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0135,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0136,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0137,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0138,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0139,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_013A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_013B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_013C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_013D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_013E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_013F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0140,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0141,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0142,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0143,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0144,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0145,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0146,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0147,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0148,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0149,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_014A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_014B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_014C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_014D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_014E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_014F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0150,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0151,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0152,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0153,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0154,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0155,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0156,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0157,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0158,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0159,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_015A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_015B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_015C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_015D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_015E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_015F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0160,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0161,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0162,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0163,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0164,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0165,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0166,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0167,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0168,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0169,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_016A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_016B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_016C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_016D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_016E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_016F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0170,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0171,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0172,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0173,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0174,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0175,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0176,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0177,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0178,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0179,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_017A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_017B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_017C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_017D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_017E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_017F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0180,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0181,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0182,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0183,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0184,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0185,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0186,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0187,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0188,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0189,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_018A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_018B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_018C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_018D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_018E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_018F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0190,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0191,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0192,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0193,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0194,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0195,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0196,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0197,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0198,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_0199,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_019A,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_019B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_019C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_019D,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_019E,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_019F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01A9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01AA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01AB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01AC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01AD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01AE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01AF,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01B9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01BA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01BB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01BC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01BD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01BE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01BF,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01C9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01CA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01CB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01CC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01CD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01CE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01CF,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01D9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01DA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01DB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01DC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01DD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01DE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01DF,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01E9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01EA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01EB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01EC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01ED,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01EE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01EF,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F0,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01F9,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01FA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01FB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01FC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01FD,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01FE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MATRIXORB,
        ud_product: USB_PRODUCT_MATRIXORB_LCD_01FF,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MECANIQUE,
        ud_product: USB_PRODUCT_MECANIQUE_TELLSTICK,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MELCO,
        ud_product: USB_PRODUCT_MELCO_PCOPRS1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_MOBILITY,
        ud_product: USB_PRODUCT_MOBILITY_ED200H,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_OCT,
        ud_product: USB_PRODUCT_OCT_US2308,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_AD4USB,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_AP485_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_AP485_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_DRAK5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_DRAK6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_GOLIATH_MSR,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_GOLIATH_MUX,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_IRAMP,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_LEC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_MUC,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO101,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO216,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO22,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO303,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO332,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO44,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO603,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_QUIDO88,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB232,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB422_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB422_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB485C,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB485S,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB485_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SB485_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SERIAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_SIMUKEY,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_STAVOVY,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_PAPOUCH,
        ud_product: USB_PRODUCT_PAPOUCH_TMU,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_POSIFLEX,
        ud_product: USB_PRODUCT_POSIFLEX_PP7000_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_POSIFLEX,
        ud_product: USB_PRODUCT_POSIFLEX_PP7000_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_RATOC,
        ud_product: USB_PRODUCT_RATOC_REXUSB60F,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_RTSYSTEMS,
        ud_product: USB_PRODUCT_RTSYSTEMS_CT57B,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SACOM,
        ud_product: USB_PRODUCT_SACOM_USB485BL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2101,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2102,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2103,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2104,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2106,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2201_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2201_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2202_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2202_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2203_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2203_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2401_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2401_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2401_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2401_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2402_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2402_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2402_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2402_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2403_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2403_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2403_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2403_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2801_8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2802_8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_3,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_4,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_5,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_6,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_7,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_SEALEVEL,
        ud_product: USB_PRODUCT_SEALEVEL_2803_8,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_STOLLMANN,
        ud_product: USB_PRODUCT_STOLLMANN_ISDN_TA_USBA,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_174,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_175,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_330,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_435,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_556,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_580,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_845,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_SERIAL_1,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_SERIAL_2,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TESTO,
        ud_product: USB_PRODUCT_TESTO_SERVICE,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_THURLBY,
        ud_product: USB_PRODUCT_THURLBY_QL355P,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_TML,
        ud_product: USB_PRODUCT_TML_SERIAL,
    },
    UsbDevno {
        ud_vendor: USB_VENDOR_UNKNOWN5,
        ud_product: USB_PRODUCT_UNKNOWN5_NF_RIC,
    },
];

impl<G: ProcGlue> Driver for UftdiDriver<G> {
    const NAME: &'static [u8] = b"uftdi";
    const CLASS: Devclass = DV_DULL;
    type Bus = Usb;
    type Softc = UftdiSoftc;
    fn units() -> &'static UnitTable {
        &UFTDI_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UftdiSoftc {
        UftdiSoftc {
            subdev: ReadMostly::new(None),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uaa: &UsbAttachArg) -> i32 {
        uftdi_match(uaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UftdiSoftc, uaa: &UsbAttachArg) {
        uftdi_attach::<G>(dev, sc, uaa);
    }
    fn detach(_dev: &DevRef, sc: &UftdiSoftc, flags: i32) -> Result<(), Errno> {
        uftdi_detach(sc, flags)
    }
}

/// `uftdi_methods`: what ucom(4) calls for the port; `ucom_ioctl` and `ucom_close` are the
/// C's `NULL` (the defaults).
impl<G: ProcGlue> UcomMethods<G> for UftdiCore {
    fn get_status(&self, portno: i32) -> Option<(u8, u8)> {
        Some(uftdi_get_status(self, portno))
    }
    fn set(&self, portno: i32, reg: i32, onoff: bool) {
        uftdi_set(self, portno, reg, onoff);
    }
    fn param(&self, portno: i32, t: &Termios) -> Result<(), Errno> {
        uftdi_param(self, portno, t)
    }
    fn open(&self, portno: i32) -> Result<(), Errno> {
        uftdi_open(self, portno)
    }
    fn read(&self, port: &UcomSoftc<G>, portno: i32, buf: &[u8]) -> Range<usize> {
        let (data, changed) = uftdi_read(self, portno, buf);
        if changed {
            ucom_status_change(port);
        }
        data
    }
    fn write(&self, portno: i32, to: &mut [u8], from: &[u8]) -> usize {
        uftdi_write(self, portno, to, from)
    }
}

/// `uftdi_match`: an interface of a device of [`UFTDI_DEVS`] in configuration 1, but the
/// OpenRD's JTAG interface 0.
pub fn uftdi_match(uaa: &UsbAttachArg) -> i32 {
    if uaa.iface.is_none() || uaa.configno != 1 {
        return UMATCH_NONE;
    }

    if usb_lookup(&UFTDI_DEVS, uaa.vendor as u16, uaa.product as u16).is_none() {
        return UMATCH_NONE;
    }

    // JTAG on USB interface 0
    if uaa.vendor == i32::from(USB_VENDOR_FTDI)
        && uaa.product == i32::from(USB_PRODUCT_FTDI_OPENRD)
        && uaa.ifaceno == 0
    {
        return UMATCH_NONE;
    }

    UMATCH_VENDOR_PRODUCT_CONF_IFACE
}

/// The chip a `bcdDevice` names, and its bulk-out header length.
fn uftdi_chip(release: i32) -> (UftdiType, u32) {
    match release {
        r if r < 0x0200 => (UftdiType::UFTDI_TYPE_SIO, 1),
        0x0600 => (UftdiType::UFTDI_TYPE_232R, 0),
        0x0700 | 0x0800 => (UftdiType::UFTDI_TYPE_2232H, 0),
        _ => (UftdiType::UFTDI_TYPE_8U232AM, 0),
    }
}

/// `uftdi_attach`: the chip from the release, the two bulk endpoints, then the `ucom` child
/// on port `FTDI_PIT_SIOA` plus the interface number. A missing or unexpected endpoint
/// deactivates the device.
pub fn uftdi_attach<G: ProcGlue>(dev: &DevRef, sc: &UftdiSoftc, uaa: &UsbAttachArg) {
    let devname = dev.xname();
    // uftdi_match took only an interface.
    let Some(iface) = uaa.iface.as_ref() else {
        return;
    };
    let (type_, hdrlen) = uftdi_chip(uaa.release);

    let Some(id) = usbd_get_interface_descriptor(iface) else {
        usbd_deactivate(&uaa.device);
        return;
    };
    let mut bulkin = -1;
    let mut bulkout = -1;
    let mut ibufsize = 0;
    let mut obufsize = 0;
    for i in 0..id.bNumEndpoints {
        let Some(ed) = usbd_interface2endpoint_descriptor(iface, i) else {
            printf(format_args!(
                "{devname}: could not read endpoint descriptor\n"
            ));
            usbd_deactivate(&uaa.device);
            return;
        };

        let addr = i32::from(ed.bEndpointAddress);
        let dir = ue_get_dir(ed.bEndpointAddress);
        let attr = ue_get_xfertype(ed.bmAttributes);
        let mps = u32::from(ugetw(ed.wMaxPacketSize));
        if dir == UE_DIR_IN && attr == UE_BULK {
            bulkin = addr;
            ibufsize = if mps > 0 { mps } else { UFTDIIBUFSIZE };
        } else if dir == UE_DIR_OUT && attr == UE_BULK {
            bulkout = addr;
            obufsize = if mps > 0 { mps } else { UFTDIOBUFSIZE };
            obufsize = obufsize.wrapping_sub(hdrlen);
        } else {
            printf(format_args!("{devname}: unexpected endpoint\n"));
            usbd_deactivate(&uaa.device);
            return;
        }
    }
    if bulkin == -1 {
        printf(format_args!("{devname}: Could not find data bulk in\n"));
        usbd_deactivate(&uaa.device);
        return;
    }
    if bulkout == -1 {
        printf(format_args!("{devname}: Could not find data bulk out\n"));
        usbd_deactivate(&uaa.device);
        return;
    }

    let portno = FTDI_PIT_SIOA + i32::from(id.bInterfaceNumber);
    let uca = UcomAttachArgs::<G>::new(
        portno,
        bulkin,
        bulkout,
        ibufsize,
        ibufsize,
        obufsize,
        hdrlen,
        None,
        uaa.device.clone(),
        Some(iface.clone()),
        Box::new(UftdiCore::new(uaa.device.clone(), type_, hdrlen)),
    );
    let child = config_found_sm(
        dev,
        &Aux::Typed(&uca),
        Some(&ucomprint::<G>),
        Some(&ucomsubmatch::<G>),
    );
    drop(sc.subdev.replace(child));
}

/// `uftdi_detach`: the `ucom` child detached, then forgotten.
pub fn uftdi_detach(sc: &UftdiSoftc, flags: i32) -> Result<(), Errno> {
    if let Some(subdev) = sc.subdev.replace(None) {
        let _ = config_detach(subdev, flags);
    }
    Ok(())
}

/// A vendor request to the device with `wValue` `value` and `wIndex` `index`, no data;
/// `EIO` when it fails.
pub fn uftdi_request(udev: &DeviceRef, request: u8, value: u16, index: u16) -> Result<(), Errno> {
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_VENDOR_DEVICE,
        bRequest: request,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, value);
    usetw(&mut req.wIndex, index);
    usetw(&mut req.wLength, 0);
    if usbd_do_request(udev, &req, &mut []).is_err() {
        return Err(Errno::EIO);
    }
    Ok(())
}

/// `USETW2(w, h, l)` as a word: `h` the high byte, `l` the low one.
fn word2(h: u8, l: u8) -> u16 {
    (u16::from(h) << 8) | u16::from(l)
}

/// `uftdi_open`: the port reset, then 9600 baud 8N2 with RTS/CTS flow control.
pub fn uftdi_open(sc: &UftdiCore, portno: i32) -> Result<(), Errno> {
    if usbd_is_dying(&sc.udev) {
        return Err(Errno::EIO);
    }

    // Perform a full reset on the device
    uftdi_request(&sc.udev, FTDI_SIO_RESET, FTDI_SIO_RESET_SIO, portno as u16)?;

    // Set 9600 baud, 2 stop bits, no parity, 8 bits
    let mut t = Termios::zeroed();
    t.c_ospeed = 9600;
    t.c_cflag = CSTOPB | CS8;
    let _ = uftdi_param(sc, portno, &t);

    // Turn on RTS/CTS flow control
    uftdi_request(
        &sc.udev,
        FTDI_SIO_SET_FLOW_CTRL,
        0,
        word2(FTDI_SIO_RTS_CTS_HS, portno as u8),
    )
}

/// `uftdi_read`: the packet starts with the modem and line status. Answers the range of the
/// data after them, and whether the status changed (the caller then calls
/// `ucom_status_change`); a packet under two bytes has neither.
pub fn uftdi_read(sc: &UftdiCore, _portno: i32, buf: &[u8]) -> (Range<usize>, bool) {
    if buf.len() < 2 {
        return (0..0, false);
    }
    let msr = FTDI_GET_MSR(buf);
    let lsr = FTDI_GET_LSR(buf);

    let changed = sc.msr.load(Ordering::Relaxed) != msr
        || (sc.lsr.load(Ordering::Relaxed) & FTDI_LSR_MASK) != (lsr & FTDI_LSR_MASK);
    if changed {
        sc.msr.store(msr, Ordering::Relaxed);
        sc.lsr.store(lsr, Ordering::Relaxed);
    }

    // Pick up status and adjust data part.
    (2..buf.len(), changed)
}

/// `uftdi_write`: the packet for the `from` bytes in `to` (after the SIO chip's length tag);
/// answers its length.
pub fn uftdi_write(sc: &UftdiCore, portno: i32, to: &mut [u8], from: &[u8]) -> usize {
    let hdrlen = sc.hdrlen as usize;
    // ucom hands at most obufsize bytes and a buffer of obufsize + hdrlen.
    let count = from.len().min(to.len().saturating_sub(hdrlen));

    // Make length tag and copy data
    if hdrlen > 0 {
        to[0] = FTDI_OUT_TAG(count as u32, portno);
    }
    to[hdrlen..hdrlen + count].copy_from_slice(&from[..count]);
    count + hdrlen
}

/// `uftdi_set`: DTR, RTS or the break, on or off.
pub fn uftdi_set(sc: &UftdiCore, portno: i32, reg: i32, onoff: bool) {
    let ctl = match reg {
        UCOM_SET_DTR => {
            if onoff {
                FTDI_SIO_SET_DTR_HIGH
            } else {
                FTDI_SIO_SET_DTR_LOW
            }
        }
        UCOM_SET_RTS => {
            if onoff {
                FTDI_SIO_SET_RTS_HIGH
            } else {
                FTDI_SIO_SET_RTS_LOW
            }
        }
        UCOM_SET_BREAK => {
            uftdi_break(sc, portno, onoff);
            return;
        }
        _ => return,
    };
    let _ = uftdi_request(&sc.udev, FTDI_SIO_MODEM_CTRL, ctl, portno as u16);
}

/// `uftdi_param`: the baud rate (the SIO chip's index or the divisor), the data format and
/// the flow control of `t` sent to the port.
pub fn uftdi_param(sc: &UftdiCore, portno: i32, t: &Termios) -> Result<(), Errno> {
    if usbd_is_dying(&sc.udev) {
        return Err(Errno::EIO);
    }

    let rate = match sc.type_ {
        UftdiType::UFTDI_TYPE_SIO => match t.c_ospeed {
            300 => ftdi_sio_b300,
            600 => ftdi_sio_b600,
            1200 => ftdi_sio_b1200,
            2400 => ftdi_sio_b2400,
            4800 => ftdi_sio_b4800,
            9600 => ftdi_sio_b9600,
            19200 => ftdi_sio_b19200,
            38400 => ftdi_sio_b38400,
            57600 => ftdi_sio_b57600,
            115200 => ftdi_sio_b115200,
            _ => return Err(Errno::EINVAL),
        },
        UftdiType::UFTDI_TYPE_232R | UftdiType::UFTDI_TYPE_8U232AM => {
            uftdi_8u232am_getrate(sc, t.c_ospeed).ok_or(Errno::EINVAL)?
        }
        UftdiType::UFTDI_TYPE_2232H => uftdi_2232h_getrate(t.c_ospeed).ok_or(Errno::EINVAL)?,
    };
    uftdi_request(
        &sc.udev,
        FTDI_SIO_SET_BAUD_RATE,
        rate as u16,
        (((rate >> 8) & 0xFF00) | portno) as u16,
    )?;

    let mut data = if t.c_cflag & CSTOPB != 0 {
        FTDI_SIO_SET_DATA_STOP_BITS_2
    } else {
        FTDI_SIO_SET_DATA_STOP_BITS_1
    };
    if t.c_cflag & PARENB != 0 {
        if t.c_cflag & PARODD != 0 {
            data |= FTDI_SIO_SET_DATA_PARITY_ODD;
        } else {
            data |= FTDI_SIO_SET_DATA_PARITY_EVEN;
        }
    } else {
        data |= FTDI_SIO_SET_DATA_PARITY_NONE;
    }
    match t.c_cflag & CSIZE {
        CS5 => data |= FTDI_SIO_SET_DATA_BITS(5),
        CS6 => data |= FTDI_SIO_SET_DATA_BITS(6),
        CS7 => data |= FTDI_SIO_SET_DATA_BITS(7),
        CS8 => data |= FTDI_SIO_SET_DATA_BITS(8),
        _ => {}
    }
    sc.last_lcr.store(data, Ordering::Relaxed);

    uftdi_request(&sc.udev, FTDI_SIO_SET_DATA, data, portno as u16)?;

    let (flow, value) = if t.c_cflag & CRTSCTS != 0 {
        (FTDI_SIO_RTS_CTS_HS, 0)
    } else if t.c_iflag & (IXON | IXOFF) != 0 {
        (
            FTDI_SIO_XON_XOFF_HS,
            word2(t.c_cc[VSTOP as usize], t.c_cc[VSTART as usize]),
        )
    } else {
        (FTDI_SIO_DISABLE_FLOW_CTRL, 0)
    };
    uftdi_request(
        &sc.udev,
        FTDI_SIO_SET_FLOW_CTRL,
        value,
        word2(flow, portno as u8),
    )
}

/// `uftdi_get_status`: the line and modem status of the last packet, `(lsr, msr)`.
pub fn uftdi_get_status(sc: &UftdiCore, _portno: i32) -> (u8, u8) {
    (
        sc.lsr.load(Ordering::Relaxed),
        sc.msr.load(Ordering::Relaxed),
    )
}

/// `uftdi_break`: the last data format sent again, with the break bit when `onoff`.
pub fn uftdi_break(sc: &UftdiCore, portno: i32, onoff: bool) {
    let lcr = sc.last_lcr.load(Ordering::Relaxed);
    let data = if onoff { lcr | FTDI_SIO_SET_BREAK } else { lcr };

    let _ = uftdi_request(&sc.udev, FTDI_SIO_SET_DATA, data, portno as u16);
}

/// `uftdi_8u232am_getrate`: the divisor for `speed` as the 8U232AM and 232R chips take it, or
/// `None` where the speed is more than 3% off.
pub fn uftdi_8u232am_getrate(sc: &UftdiCore, speed: i32) -> Option<i32> {
    uftdi_8u232am_divisor(sc.type_, speed)
}

/// `uftdi_8u232am_getrate`'s arithmetic for the chip `type_`.
fn uftdi_8u232am_divisor(type_: UftdiType, speed: i32) -> Option<i32> {
    // Table of the nearest even powers-of-2 for values 0..15.
    const ROUNDOFF: [u32; 16] = [0, 2, 2, 4, 4, 4, 8, 8, 8, 8, 8, 8, 16, 16, 16, 16];

    if speed <= 0 {
        return None;
    }
    let speed = speed as u32;

    // Special cases for 2M and 3M.
    if (3_000_000 * 100 / 103..=3_000_000 * 100 / 97).contains(&speed) {
        return Some(0);
    }
    if (2_000_000 * 100 / 103..=2_000_000 * 100 / 97).contains(&speed) {
        return Some(1);
    }

    let mut d = (FTDI_8U232AM_FREQ << 4) / speed;
    d = (d & !15) + ROUNDOFF[(d & 15) as usize];
    d = d.clamp(FTDI_8U232AM_MIN_DIV, FTDI_8U232AM_MAX_DIV);

    // Calculate the frequency needed for d to exactly divide down to our target speed, and
    // check that the actual frequency is within 3% of this.
    let freq = speed.wrapping_mul(d);
    if i64::from(freq) < i64::from(FTDI_8U232AM_FREQ << 4) * 100 / 103
        || i64::from(freq) > i64::from(FTDI_8U232AM_FREQ << 4) * 100 / 97
    {
        return None;
    }

    // Pack the divisor into the resultant value.  The lower 14-bits hold the integral part,
    // while the upper 2 bits encode the fractional component: either 0, 0.5, 0.25, or 0.125.
    let mut result = d >> 4;
    if type_ == UftdiType::UFTDI_TYPE_8U232AM {
        if d & 8 != 0 {
            result |= 0x4000;
        } else if d & 4 != 0 {
            result |= 0x8000;
        }
    }
    if d & 2 != 0 {
        result |= 0xc000;
    }

    Some(result as i32)
}

/// `uftdi_2232h_getrate`: the divisor for `speed` as the 2232H chips take it, or `None` where
/// the speed is more than 3% off, is 0 (where the C divides by zero) or is negative (which
/// `ttioctl` never passes).
pub fn uftdi_2232h_getrate(speed: i32) -> Option<i32> {
    const SUB: [i32; 8] = [0, 3, 2, 4, 1, 5, 6, 7];

    if speed <= 0 {
        return None;
    }
    let n = ((FTDI_2232H_FREQ << 3) / speed as u32) as i32;
    let s = n & 7;
    let mut result = (n >> 3) | (SUB[s as usize] << 14);

    // Special cases
    if result == 1 {
        result = 0;
    } else if result == 0x4001 {
        result = 1;
    }

    // Check if resulting baud rate is within 3%.
    if result != 0 {
        let div = ((result & 0x0000_3FFF) << 3) | s;
        if div == 0 {
            return None;
        }
        let resultspeed = ((FTDI_2232H_FREQ << 3) / div as u32) as i32;
        let accuracy = (i64::from(speed - resultspeed).abs() * 100) / i64::from(speed);
        if accuracy > 3 {
            return None;
        }
    }

    Some(result | 0x0002_0000) // Set this bit to turn off a divide by 2.5
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use std::sync::MutexGuard;

    use hal::mem::malloc::{M_NOWAIT, MArray};
    use sysdefs::dev::usb::usb::{UDESC_CONFIG, UDESC_ENDPOINT, UDESC_INTERFACE};

    use super::*;
    use crate::dev::autoconf::tests::{add_row, row_loc};
    use crate::dev::device::{DETACH_FORCE, FSTATE_STAR, Typed};
    use crate::dev::usb::ucom::{UCOM_UNITS, UcomDriver, ucom_test_reset};
    use crate::dev::usb::usb_subr::usbd_fill_iface_data;
    use crate::dev::usb::usbdi::USBD_NORMAL_COMPLETION;
    use crate::dev::usb::usbdi::fake_hc::{self, Attached, COMPLETE, FakeHc};
    use crate::dev::usb::usbdivar::{M_USB, UsbdConfig};
    use crate::file::event::tests::Kg;
    use crate::testutil::printf_count;

    /// The rows' uftdi and ucom.
    static UFTDI: Typed<UftdiDriver<Kg>> = Typed::NEW;
    static UCOM: Typed<UcomDriver<Kg>> = Typed::NEW;

    /// A configuration of one interface with a bulk-in (0x81) and a bulk-out (0x02) endpoint
    /// of 64 bytes, as an FT232's.
    #[rustfmt::skip]
    const FTDI_CDESC: [u8; 32] = [
        9, UDESC_CONFIG, 32, 0, 1, 1, 0, 0x80, 50,
        9, UDESC_INTERFACE, 0, 0, 2, 0xff, 0xff, 0xff, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 64, 0, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 64, 0, 0,
    ];

    /// A device of the test double, its controller completing every transfer at once.
    struct Adapter {
        hc: &'static FakeHc,
        a: Attached,
        top: DevRef,
        _m: MutexGuard<'static, ()>,
        _s: MutexGuard<'static, ()>,
    }

    impl Adapter {
        /// The double's device, with an FT232's configuration when `ftdi` (the double's own,
        /// which has an interrupt endpoint, otherwise); rows `uftdi at usbtst` and
        /// `ucom at uftdi`.
        fn make(ftdi: bool) -> Self {
            let s = fake_hc::serialize();
            let hc = FakeHc::make();
            hc.mode.store(COMPLETE, Ordering::Relaxed);
            let a = fake_hc::attach(hc);
            if ftdi {
                let ifaces = MArray::new(M_USB, M_NOWAIT, 1, |_| a.iface.clone());
                let bytes = UsbdConfig::bytes_alloc(&FTDI_CDESC).expect("bytes");
                a.dev
                    .set_cfg(Some(UsbdConfig::alloc(bytes, ifaces).expect("cfg")));
                assert_eq!(usbd_fill_iface_data(&a.dev, 0, 0), USBD_NORMAL_COMPLETION);
            }
            let (m, top) = crate::dev::usb::usb_subr::tests::root();
            add_row(row_loc(&UFTDI, &[0], &[], 0, FSTATE_STAR, 0));
            add_row(row_loc(&UCOM, &[1], &[-1], 0, FSTATE_STAR, 0));
            ucom_test_reset();
            fake_hc::take_log();
            Self {
                hc,
                a,
                top,
                _m: m,
                _s: s,
            }
        }

        /// The interface's attach argument for the device `vendor`, `product`, `release`.
        fn uaa(&self, vendor: u16, product: u16, release: i32) -> UsbAttachArg {
            UsbAttachArg {
                port: 1,
                configno: 1,
                ifaceno: 0,
                vendor: i32::from(vendor),
                product: i32::from(product),
                release,
                device: self.a.dev.clone(),
                iface: Some(self.a.iface.clone()),
                usegeneric: 0,
                config: None,
                cookie: 0,
            }
        }

        /// A core of chip `type_` on the device.
        fn core(&self, type_: UftdiType) -> UftdiCore {
            let (_, hdrlen) = uftdi_chip(if type_ == UftdiType::UFTDI_TYPE_SIO {
                0x0100
            } else {
                0x0400
            });
            UftdiCore::new(self.a.dev.clone(), type_, hdrlen)
        }

        /// The vendor requests sent so far, as (bRequest, wValue, wIndex), emptied.
        fn requests(&self) -> Vec<(u8, u16, u16)> {
            self.hc
                .take_requests()
                .iter()
                .map(|r| {
                    assert_eq!(r.bmRequestType, UT_WRITE_VENDOR_DEVICE);
                    assert_eq!(ugetw(r.wLength), 0);
                    (r.bRequest, ugetw(r.wValue), ugetw(r.wIndex))
                })
                .collect()
        }
    }

    /// A termios of speed `speed` and control flags `cflag`.
    fn termios(speed: i32, cflag: u32) -> Termios {
        let mut t = Termios::zeroed();
        t.c_ospeed = speed;
        t.c_cflag = cflag;
        t
    }

    #[test]
    fn eight_u232am_divisors_are_the_c_s() {
        use UftdiType::{UFTDI_TYPE_8U232AM as AM, UFTDI_TYPE_232R as R};
        // (speed, 8U232AM, 232R), computed with the C's arithmetic
        let cases = [
            (300, Some(0x2710), Some(0x2710)),
            (1200, Some(0x09c4), Some(0x09c4)),
            (9600, Some(0x4138), Some(0x0138)),
            (19200, Some(0x809c), Some(0x009c)),
            (38400, Some(0xc04e), Some(0xc04e)),
            (115_200, Some(0x001a), Some(0x001a)),
            (460_800, Some(0x4006), Some(0x0006)),
            (921_600, Some(0x8003), Some(0x0003)),
            (183, Some(0x7fff), Some(0x3fff)),
            // the 2M and 3M special cases
            (2_000_000, Some(1), Some(1)),
            (3_000_000, Some(0), Some(0)),
            // more than 3% off, and nonsense
            (12_000_000, None, None),
            (50, None, None),
            (0, None, None),
            (-5, None, None),
        ];
        for (speed, am, r) in cases {
            assert_eq!(uftdi_8u232am_divisor(AM, speed), am, "8U232AM {speed}");
            assert_eq!(uftdi_8u232am_divisor(R, speed), r, "232R {speed}");
        }
    }

    #[test]
    fn two_two_three_two_h_divisors_are_the_c_s() {
        // (speed, rate), computed with the C's arithmetic
        let cases = [
            (1200, Some(0x0002_2710)),
            (9600, Some(1250 | 0x0002_0000)),
            (19200, Some(0x0002_0271)),
            (38400, Some(0x0002_4138)),
            (57600, Some(0x0002_80d0)),
            (115_200, Some(0x0002_c068)),
            (921_600, Some(0x0002_000d)),
            (3_000_000, Some(0x0002_0004)),
            (12_000_000, Some(0x0002_0000)),
            (300, None),
            // the C divides by zero (row 218)
            (0, None),
            // not the C's arithmetic: the C gives 0x20000 for a negative speed, which never
            // reaches it (`ttioctl` refuses one, `kern/tty.c:878`); here it is refused too
            (-1, None),
        ];
        for (speed, rate) in cases {
            assert_eq!(uftdi_2232h_getrate(speed), rate, "{speed}");
        }
    }

    #[test]
    fn the_chip_follows_the_release() {
        // (bcdDevice, chip, header)
        let cases = [
            (0x0100, UftdiType::UFTDI_TYPE_SIO, 1),
            (0x01ff, UftdiType::UFTDI_TYPE_SIO, 1),
            (0x0200, UftdiType::UFTDI_TYPE_8U232AM, 0),
            (0x0400, UftdiType::UFTDI_TYPE_8U232AM, 0),
            (0x0600, UftdiType::UFTDI_TYPE_232R, 0),
            (0x0700, UftdiType::UFTDI_TYPE_2232H, 0),
            (0x0800, UftdiType::UFTDI_TYPE_2232H, 0),
            (0x0900, UftdiType::UFTDI_TYPE_8U232AM, 0),
        ];
        for (release, chip, hdr) in cases {
            assert_eq!(uftdi_chip(release), (chip, hdr), "{release:#x}");
        }
    }

    #[test]
    fn the_table_has_the_c_entries_and_match_takes_them() {
        assert_eq!(UFTDI_DEVS.len(), 628);
        assert_eq!(UFTDI_DEVS[0].ud_vendor, USB_VENDOR_ALTI2);
        let d = Adapter::make(false);
        let m = |v, p, f: &dyn Fn(&mut UsbAttachArg)| {
            let mut uaa = d.uaa(v, p, 0x0600);
            f(&mut uaa);
            uftdi_match(&uaa)
        };
        let ft232 = (USB_VENDOR_FTDI, USB_PRODUCT_FTDI_FT232RL);
        assert_eq!(
            m(ft232.0, ft232.1, &|_| {}),
            UMATCH_VENDOR_PRODUCT_CONF_IFACE
        );
        // not in the table
        assert_eq!(m(USB_VENDOR_FTDI, 0x0001, &|_| {}), UMATCH_NONE);
        // configuration 2, or the whole device
        assert_eq!(m(ft232.0, ft232.1, &|u| u.configno = 2), UMATCH_NONE);
        assert_eq!(m(ft232.0, ft232.1, &|u| u.iface = None), UMATCH_NONE);
        // the OpenRD's JTAG interface 0, but not its serial interface 1
        let openrd = (USB_VENDOR_FTDI, USB_PRODUCT_FTDI_OPENRD);
        assert_eq!(m(openrd.0, openrd.1, &|_| {}), UMATCH_NONE);
        assert_eq!(
            m(openrd.0, openrd.1, &|u| u.ifaceno = 1),
            UMATCH_VENDOR_PRODUCT_CONF_IFACE
        );
    }

    #[test]
    fn a_read_strips_the_status_and_reports_a_change() {
        let d = Adapter::make(false);
        let sc = d.core(UftdiType::UFTDI_TYPE_8U232AM);
        // packets under two bytes carry nothing (row 217)
        assert_eq!(uftdi_read(&sc, 1, &[]), (0..0, false));
        assert_eq!(uftdi_read(&sc, 1, &[0xf1]), (0..0, false));
        assert_eq!(uftdi_get_status(&sc, 1), (0, 0));
        // the status alone: CTS and DSR up, TXRDY
        assert_eq!(uftdi_read(&sc, 1, &[0x31, 0x60]), (2..2, true));
        assert_eq!(uftdi_get_status(&sc, 1), (0x60, 0x30));
        // the same status again, with data; a change of the masked line bits alone is none
        let mut p = [0u8; 64];
        p[..2].copy_from_slice(&[0x30, 0x40]);
        assert_eq!(uftdi_read(&sc, 1, &p), (2..64, false));
        assert_eq!(uftdi_get_status(&sc, 1), (0x60, 0x30));
        // a break (LSR bit 4) is
        p[1] = 0x70;
        assert_eq!(uftdi_read(&sc, 1, &p), (2..64, true));
        assert_eq!(uftdi_get_status(&sc, 1), (0x70, 0x30));
    }

    #[test]
    fn a_write_tags_the_packet_on_the_sio_chip_only() {
        let d = Adapter::make(false);
        let sio = d.core(UftdiType::UFTDI_TYPE_SIO);
        let mut to = [0u8; 64];
        assert_eq!(uftdi_write(&sio, 1, &mut to, b"abc"), 4);
        assert_eq!(&to[..4], &[(3 << 2) | 1, b'a', b'b', b'c']);
        let full = [0x55u8; 63];
        assert_eq!(uftdi_write(&sio, 1, &mut to, &full), 64);
        assert_eq!(to[0], (63 << 2) | 1);
        let am = d.core(UftdiType::UFTDI_TYPE_8U232AM);
        let mut to = [0u8; 64];
        assert_eq!(uftdi_write(&am, 1, &mut to, b"abc"), 3);
        assert_eq!(&to[..3], b"abc");
    }

    #[test]
    fn param_sends_the_rate_the_format_and_the_flow_control() {
        let d = Adapter::make(false);
        let am = d.core(UftdiType::UFTDI_TYPE_8U232AM);
        // 9600 8N2, no flow control
        assert_eq!(uftdi_param(&am, 1, &termios(9600, CS8 | CSTOPB)), Ok(()));
        assert_eq!(
            d.requests(),
            [
                (FTDI_SIO_SET_BAUD_RATE, 0x4138, 0x0001),
                (FTDI_SIO_SET_DATA, 0x1008, 0x0001),
                (FTDI_SIO_SET_FLOW_CTRL, 0, 0x0001),
            ]
        );
        // 7O1 with RTS/CTS
        let t = termios(115_200, CS7 | PARENB | PARODD | CRTSCTS);
        assert_eq!(uftdi_param(&am, 1, &t), Ok(()));
        assert_eq!(
            d.requests(),
            [
                (FTDI_SIO_SET_BAUD_RATE, 0x001a, 0x0001),
                (FTDI_SIO_SET_DATA, 0x0107, 0x0001),
                (FTDI_SIO_SET_FLOW_CTRL, 0, 0x0101),
            ]
        );
        // 5E1 with XON/XOFF: XOFF in the high byte, XON in the low one
        let mut t = termios(1200, CS5 | PARENB);
        t.c_iflag = IXON;
        t.c_cc[VSTOP as usize] = 0x13;
        t.c_cc[VSTART as usize] = 0x11;
        assert_eq!(uftdi_param(&am, 1, &t), Ok(()));
        assert_eq!(
            d.requests(),
            [
                (FTDI_SIO_SET_BAUD_RATE, 0x09c4, 0x0001),
                (FTDI_SIO_SET_DATA, 0x0205, 0x0001),
                (FTDI_SIO_SET_FLOW_CTRL, 0x1311, 0x0401),
            ]
        );
        // the 2232H's divisor puts its bit 16 in wIndex's high byte
        let h = d.core(UftdiType::UFTDI_TYPE_2232H);
        assert_eq!(uftdi_param(&h, 1, &termios(9600, CS6)), Ok(()));
        assert_eq!(d.requests()[0], (FTDI_SIO_SET_BAUD_RATE, 0x04e2, 0x0201));
        // the SIO chip's rate index; a speed it does not have sends nothing
        let sio = d.core(UftdiType::UFTDI_TYPE_SIO);
        assert_eq!(uftdi_param(&sio, 1, &termios(9600, CS8)), Ok(()));
        assert_eq!(d.requests()[0], (FTDI_SIO_SET_BAUD_RATE, 5, 0x0001));
        assert_eq!(
            uftdi_param(&sio, 1, &termios(14400, CS8)),
            Err(Errno::EINVAL)
        );
        assert_eq!(uftdi_param(&h, 1, &termios(0, CS8)), Err(Errno::EINVAL));
        assert_eq!(d.requests(), []);
        // a device going away
        usbd_deactivate(&d.a.dev);
        assert_eq!(uftdi_param(&am, 1, &termios(9600, CS8)), Err(Errno::EIO));
        assert_eq!(uftdi_open(&am, 1), Err(Errno::EIO));
        assert_eq!(d.requests(), []);
    }

    #[test]
    fn open_resets_and_the_modem_lines_and_break_follow() {
        let d = Adapter::make(false);
        let am = d.core(UftdiType::UFTDI_TYPE_8U232AM);
        assert_eq!(uftdi_open(&am, 2), Ok(()));
        assert_eq!(
            d.requests(),
            [
                (FTDI_SIO_RESET, FTDI_SIO_RESET_SIO, 0x0002),
                (FTDI_SIO_SET_BAUD_RATE, 0x4138, 0x0002),
                (FTDI_SIO_SET_DATA, 0x1008, 0x0002),
                // the zeroed termios: no flow control (row 215)
                (FTDI_SIO_SET_FLOW_CTRL, 0, 0x0002),
                (FTDI_SIO_SET_FLOW_CTRL, 0, 0x0102),
            ]
        );
        uftdi_set(&am, 2, UCOM_SET_DTR, true);
        uftdi_set(&am, 2, UCOM_SET_RTS, false);
        uftdi_set(&am, 2, UCOM_SET_BREAK, true);
        uftdi_set(&am, 2, UCOM_SET_BREAK, false);
        uftdi_set(&am, 2, 99, true);
        assert_eq!(
            d.requests(),
            [
                (FTDI_SIO_MODEM_CTRL, 0x0101, 0x0002),
                (FTDI_SIO_MODEM_CTRL, 0x0200, 0x0002),
                (FTDI_SIO_SET_DATA, 0x5008, 0x0002),
                (FTDI_SIO_SET_DATA, 0x1008, 0x0002),
            ]
        );
    }

    #[test]
    fn attach_hands_ucom_the_port_and_detach_takes_it_back() {
        let d = Adapter::make(true);
        let uaa = d.uaa(USB_VENDOR_FTDI, USB_PRODUCT_FTDI_FT232RL, 0x0100);
        hal::sync::klock::kernel_lock();
        let dev = config_found_sm(&d.top, &Aux::Typed(&uaa), None, None).expect("uftdi");
        hal::sync::klock::kernel_unlock();
        let sc = dev.softc().downcast_ref::<UftdiSoftc>().expect("softc");
        let child = sc.subdev.read().clone().expect("ucom");
        assert!(child.xname().starts_with("ucom"));
        let unit = child.unit();
        assert!(UCOM_UNITS.get(unit).is_some());
        assert!(!usbd_is_dying(&d.a.dev));

        hal::sync::klock::kernel_lock();
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        hal::sync::klock::kernel_unlock();
        assert!(UCOM_UNITS.get(unit).is_none());
    }

    #[test]
    fn an_unexpected_endpoint_deactivates_the_device() {
        // The double's interface has an interrupt endpoint beside its two bulk ones.
        let d = Adapter::make(false);
        let uaa = d.uaa(USB_VENDOR_FTDI, USB_PRODUCT_FTDI_FT232RL, 0x0600);
        let n = printf_count(": unexpected endpoint\n");
        hal::sync::klock::kernel_lock();
        let dev = config_found_sm(&d.top, &Aux::Typed(&uaa), None, None).expect("uftdi");
        hal::sync::klock::kernel_unlock();
        assert_eq!(printf_count(": unexpected endpoint\n"), n + 1);
        assert!(usbd_is_dying(&d.a.dev));
        let sc = dev.softc().downcast_ref::<UftdiSoftc>().expect("softc");
        assert!(sc.subdev.read().is_none());
        hal::sync::klock::kernel_lock();
        assert_eq!(config_detach(dev, DETACH_FORCE), Ok(()));
        hal::sync::klock::kernel_unlock();
    }
}
/* </TESTS> */

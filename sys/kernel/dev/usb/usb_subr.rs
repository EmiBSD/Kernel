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
//! an interface its setting, the pipes' set-up and the address request. The rest of the file
//! (device enumeration, configuration, strings, attachment) is N7.10a.c2's.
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

use core::sync::atomic::{AtomicU8, Ordering};

use alloc::vec::Vec;
use hal::mem::malloc::{M_NOWAIT, MArray};
use hal::sync::sleep::{PRIBIO, cold, tsleep_nsec};
use sysdefs::dev::usb::usb::{
    UDESC_ENDPOINT, UDESC_ENDPOINT_SS_COMP, UDESC_INTERFACE, UE_BULK, UE_CONTROL, UR_SET_ADDRESS,
    USB_2_MAX_BULK_PACKET, USB_2_MAX_CTRL_PACKET, USB_SET_ADDRESS_SETTLE, USB_SPEED_HIGH,
    UT_WRITE_DEVICE, UsbConfigDescriptor, UsbDeviceRequest, UsbEndpointDescriptor,
    UsbEndpointSsCompDescriptor, UsbInterfaceDescriptor, ue_get_xfertype, ugetw, usetw,
};

use crate::dev::usb::usbdi::{
    USBD_INVAL, USBD_NOMEM, USBD_NORMAL_COMPLETION, UsbdStatus, usbd_do_request, usbd_is_dying,
};
use crate::dev::usb::usbdivar::{
    DeviceRef, EndpointRef, IfaceAlt, IfaceRef, M_USB, PipeRef, UsbdBus, UsbdDevice, UsbdEndpoint,
    UsbdPipe, cdesc_at,
};
use crate::time::clock::delay;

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
            if num != lastidx {
                lastidx = num;
                curidx += 1;
                curaidx = 0;
            } else {
                curaidx += 1;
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
                // `wMaxPacketSize`'s two bytes, inside `end` (the structure fit).
                let off = p + core::mem::offset_of!(UsbEndpointDescriptor, wMaxPacketSize);
                for (i, b) in ed.wMaxPacketSize.iter().enumerate() {
                    if let Some(c) = cd.get(off + i) {
                        c.store(*b, Ordering::Relaxed);
                    }
                }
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
/* </CODE> */

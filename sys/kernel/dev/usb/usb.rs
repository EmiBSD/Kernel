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
//! The USB controller pseudo-device (`usb.c`): N7.10a.c1 writes `usb_tap`, the transfers'
//! capture for bpf(4) that `usbdi.rs` calls; the rest of the file (the attach, the task
//! threads, the explore, the `/dev/usb*` ioctls) is N7.10a.c2's.
//!
//! Upstream: sys/dev/usb/usb.h @ 3ce1f3f79392, sys/dev/usb/usb.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/usb.rs@e8249449d905
//!
//! ## Deviations
//! - `usb_tap` copies the data it captures out of the transfer's DMA memory into a buffer of
//!   the heap (the C hands bpf the memory's kernel address); with no memory for that copy the
//!   record is not captured (bpf's listeners miss it, nothing else changes).
//! - The C clamps an isochronous transfer's frames to `_USBPCAP_MAX_ISOFRAMES` only under
//!   `DIAGNOSTIC` (and overruns its header without it); here always, as LZ.
//!
//! ## Redesign
//! - The header union is written into its bytes member by member at the structures' offsets
//!   (as LZ), in machine order where the C stores without `htole*`, little-endian where it
//!   converts; the bus's unit is the usb(4)'s own (`UsbdBus::usbctl_unit`), where the C reads
//!   it through `bus->usbctl`'s softc.
//! - The records are built by `tap_records`, which hands each to a sink: `usb_tap` passes
//!   them to bpf(4) when the bus has listeners, the tests collect them (the header's bytes
//!   reach userland through bpf).

use alloc::vec::Vec;
use core::mem::offset_of;

use hal::sync::rwlock::RawRwlock;
use sysdefs::dev::usb::usb::{
    UE_BULK, UE_CONTROL, UE_INTERRUPT, UE_ISOCHRONOUS, UsbDeviceRequest, ue_get_xfertype,
};
use sysdefs::net::bpf::{BPF_DIRECTION_IN, BPF_DIRECTION_OUT};

use crate::base::prf::printf;
use crate::dev::usb::usbdivar::{URQ_REQUEST, USBTAP_DIR_OUT, UsbdBus, UsbdXfer, usbd_xfer_isread};
use crate::dev::usb::usbpcap::{
    _USBPCAP_MAX_ISOFRAMES, USBPCAP_CONTROL_STAGE_DATA, USBPCAP_CONTROL_STAGE_SETUP,
    USBPCAP_CONTROL_STAGE_STATUS, USBPCAP_INFO_DIRECTION_IN, USBPCAP_TRANSFER_BULK,
    USBPCAP_TRANSFER_CONTROL, USBPCAP_TRANSFER_INTERRUPT, USBPCAP_TRANSFER_ISOCHRONOUS,
    UsbpcapCtlHdr, UsbpcapIsoHdr, UsbpcapIsoHdrFull, UsbpcapIsoPkt, UsbpcapPktHdr,
};
use crate::net::bpf::bpf_tap_hdr;

/// `usbpalock`: serialises the probe and attach of USB devices (`usbd_probe_and_attach`)
/// with the drivers that look their siblings up while attaching.
pub static USBPALOCK: RawRwlock = RawRwlock::new("usbpalock");

/// `usb_tap`'s header: `hlen`.
const TAP_HLEN: usize = offset_of!(UsbpcapPktHdr, uph_hlen);
/// `usb_tap`'s header: `id`.
const TAP_ID: usize = offset_of!(UsbpcapPktHdr, uph_id);
/// `usb_tap`'s header: `status`.
const TAP_STATUS: usize = offset_of!(UsbpcapPktHdr, uph_status);
/// `usb_tap`'s header: `function`.
const TAP_FUNCTION: usize = offset_of!(UsbpcapPktHdr, uph_function);
/// `usb_tap`'s header: `info`.
const TAP_INFO: usize = offset_of!(UsbpcapPktHdr, uph_info);
/// `usb_tap`'s header: `bus`.
const TAP_BUS: usize = offset_of!(UsbpcapPktHdr, uph_bus);
/// `usb_tap`'s header: `devaddr`.
const TAP_DEVADDR: usize = offset_of!(UsbpcapPktHdr, uph_devaddr);
/// `usb_tap`'s header: `epaddr`.
const TAP_EPADDR: usize = offset_of!(UsbpcapPktHdr, uph_epaddr);
/// `usb_tap`'s header: `xfertype`.
const TAP_XFERTYPE: usize = offset_of!(UsbpcapPktHdr, uph_xfertype);
/// `usb_tap`'s header: `dlen`.
const TAP_DLEN: usize = offset_of!(UsbpcapPktHdr, uph_dlen);
/// `usb_tap`'s header: `stage`.
const TAP_STAGE: usize = offset_of!(UsbpcapCtlHdr, uch_stage);
/// `usb_tap`'s header: `startframe`.
const TAP_STARTFRAME: usize = offset_of!(UsbpcapIsoHdrFull, uih_startframe);
/// `usb_tap`'s header: `nframes`.
const TAP_NFRAMES: usize = offset_of!(UsbpcapIsoHdrFull, uih_nframes);
/// `usb_tap`'s header: `errors`.
const TAP_ERRORS: usize = offset_of!(UsbpcapIsoHdrFull, uih_errors);
/// `usb_tap`'s header: `frames`.
const TAP_FRAMES: usize = offset_of!(UsbpcapIsoHdrFull, uih_frames);
/// A frame's record.
const TAP_PKT: usize = size_of::<UsbpcapIsoPkt>();
/// A frame's `offset`.
const TAP_PKT_OFFSET: usize = offset_of!(UsbpcapIsoPkt, uip_offset);
/// A frame's `length`.
const TAP_PKT_LENGTH: usize = offset_of!(UsbpcapIsoPkt, uip_length);
/// A frame's `status`.
const TAP_PKT_STATUS: usize = offset_of!(UsbpcapIsoPkt, uip_status);
/// The header union's size.
const TAP_SIZE: usize = size_of::<UsbpcapIsoHdrFull>();

/// The bytes of `usb_tap`'s header union.
struct TapHdr([u8; TAP_SIZE]);

impl TapHdr {
    /// `bytes` stored at `off`.
    fn put(&mut self, off: usize, bytes: &[u8]) {
        self.0[off..off + bytes.len()].copy_from_slice(bytes);
    }

    /// The `u16` at `off`, little-endian (`uph_hlen` as stored).
    fn hlen(&self) -> usize {
        usize::from(u16::from_le_bytes([self.0[TAP_HLEN], self.0[TAP_HLEN + 1]]))
    }
}

/// `usb_tap`: the transfer handed to the bus's bpf listeners as `DLT_USBPCAP` records: the
/// setup stage of an outgoing control request, the data (or status) stage, and the status
/// stage after an incoming control request's data.
pub fn usb_tap(bus: &UsbdBus, xfer: &UsbdXfer, dir: u8) {
    let bpf = &bus.bpf;
    if !bpf.is_set() {
        return;
    }
    tap_records(bus, xfer, dir, |hdr, data, bpfdir| {
        let _ = bpf_tap_hdr(bpf, Some(hdr), data, bpfdir);
    });
}

/// `usb_tap`'s records, each handed to `emit` (header, data, bpf direction) in the order the C
/// taps them; `usb_tap` passes them to bpf(4) when it has listeners.
fn tap_records(
    bus: &UsbdBus,
    xfer: &UsbdXfer,
    dir: u8,
    mut emit: impl FnMut(&[u8], Option<&[u8]>, u32),
) {
    let Some(pipe) = xfer.pipe() else {
        return;
    };
    let ed = pipe.endpoint().edesc();
    let mut h = TapHdr([0; TAP_SIZE]);
    let length = xfer.length.get();

    match ue_get_xfertype(ed.bmAttributes) {
        UE_CONTROL => {
            // Control transfer headers include an extra byte
            h.put(TAP_HLEN, &(size_of::<UsbpcapCtlHdr>() as u16).to_le_bytes());
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_CONTROL]);
        }
        UE_ISOCHRONOUS => {
            let mut nframes = xfer.nframes.get() as usize;
            // All our drivers use a fixed size (psize) for ISOCHRONOUS packets. Calculate it
            // to determine the correct offset below.
            let psize = (length as usize).checked_div(nframes).unwrap_or(0);
            if nframes > _USBPCAP_MAX_ISOFRAMES {
                printf(format_args!(
                    "usb_tap: too many frames: {nframes} > {_USBPCAP_MAX_ISOFRAMES}\n"
                ));
                nframes = _USBPCAP_MAX_ISOFRAMES;
            }
            // Isochronous transfer headers include space for one frame
            let flen = nframes.saturating_sub(1) * size_of::<UsbpcapIsoPkt>();
            h.put(
                TAP_HLEN,
                &((size_of::<UsbpcapIsoHdr>() + flen) as u16).to_le_bytes(),
            );
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_ISOCHRONOUS]);
            h.put(TAP_STARTFRAME, &0u32.to_ne_bytes()); // not yet used
            h.put(TAP_NFRAMES, &(nframes as u32).to_ne_bytes());
            h.put(TAP_ERRORS, &0u32.to_ne_bytes()); // we don't have per-frame error
            let og = xfer.owned.lock();
            let frlengths = og.frlengths.as_deref().unwrap_or(&[]);
            for i in 0..nframes {
                let at = TAP_FRAMES + i * TAP_PKT;
                // We can't use length, because IN frame may have shorter length of packet
                // whan expected.
                h.put(at + TAP_PKT_OFFSET, &((i * psize) as u32).to_ne_bytes());
                let l = frlengths.get(i).map_or(0, |&l| u32::from(l));
                h.put(at + TAP_PKT_LENGTH, &l.to_ne_bytes());
                // See above, we don't have per-frame error
                h.put(at + TAP_PKT_STATUS, &0u32.to_ne_bytes());
            }
        }
        UE_BULK => {
            h.put(TAP_HLEN, &(size_of::<UsbpcapPktHdr>() as u16).to_le_bytes());
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_BULK]);
        }
        UE_INTERRUPT => {
            h.put(TAP_HLEN, &(size_of::<UsbpcapPktHdr>() as u16).to_le_bytes());
            h.put(TAP_XFERTYPE, &[USBPCAP_TRANSFER_INTERRUPT]);
        }
        _ => return,
    }

    h.put(TAP_ID, &0u64.to_ne_bytes()); // not yet used
    h.put(TAP_STATUS, &(xfer.status.get() as u32).to_le_bytes());
    h.put(TAP_FUNCTION, &0u16.to_ne_bytes()); // not yet used
    // htole32(dv_unit) stored into the 16-bit member: its low half on these little-endian
    // machines.
    h.put(
        TAP_BUS,
        &((bus.usbctl_unit.get() as u32).to_le() as u16).to_ne_bytes(),
    );
    h.put(
        TAP_DEVADDR,
        &u16::from(xfer.device().address.get()).to_le_bytes(),
    );
    h.put(TAP_EPADDR, &[ed.bEndpointAddress]);
    h.put(TAP_INFO, &[0]);

    let hlen = h.hlen().min(TAP_SIZE);
    let is_request = xfer.rqflags.get() & URQ_REQUEST != 0;

    // Outgoing control requests start with a STAGE dump.
    if is_request && dir == USBTAP_DIR_OUT {
        h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_SETUP]);
        let rq = size_of::<UsbDeviceRequest>();
        h.put(TAP_DLEN, &(rq as u32).to_ne_bytes());
        let mut req = [0u8; size_of::<UsbDeviceRequest>()];
        let _ = hal::mem::pod::put(&mut req, 0, &xfer.request());
        emit(&h.0[..hlen], Some(&req), BPF_DIRECTION_OUT);
    }

    let bpfdir;
    let mut dlen: u32;
    let mut has_data = false;
    let read = usbd_xfer_isread(xfer);
    if dir == USBTAP_DIR_OUT {
        bpfdir = BPF_DIRECTION_OUT;
        if read {
            dlen = 0;
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
            }
        } else {
            has_data = true;
            dlen = length;
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_DATA]);
            }
        }
    } else {
        // USBTAP_DIR_IN
        bpfdir = BPF_DIRECTION_IN;
        h.put(TAP_INFO, &[USBPCAP_INFO_DIRECTION_IN]);
        if read {
            has_data = true;
            dlen = xfer.actlen.get();
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_DATA]);
            }
        } else {
            dlen = 0;
            if is_request {
                h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
            }
        }
    }

    // ISOCHRONOUS IN from device may have gaps, use full buffer
    if bpfdir == BPF_DIRECTION_IN && dlen > 0 && h.0[TAP_XFERTYPE] == USBPCAP_TRANSFER_ISOCHRONOUS {
        dlen = length;
    }
    h.put(TAP_DLEN, &dlen.to_ne_bytes());

    // Dump bulk/intr/iso data, ctrl DATA or STATUS stage.
    let mut data: Vec<u8> = Vec::new();
    if has_data && dlen > 0 {
        let og = xfer.owned.lock();
        let Some(buf) = og.dmabuf.as_ref() else {
            return;
        };
        let n = (dlen as usize).min(buf.len());
        if data.try_reserve_exact(n).is_err() {
            return;
        }
        data.resize(n, 0);
        buf.copy_out(0, &mut data);
    }
    emit(&h.0[..hlen], has_data.then_some(&data[..]), bpfdir);

    // Incoming control requests with DATA need a STATUS stage.
    if is_request && dir != USBTAP_DIR_OUT && h.0[TAP_STAGE] == USBPCAP_CONTROL_STAGE_DATA {
        h.put(TAP_STAGE, &[USBPCAP_CONTROL_STAGE_STATUS]);
        h.put(TAP_DLEN, &0u32.to_ne_bytes());
        emit(&h.0[..hlen], None, BPF_DIRECTION_IN);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use hal::mem::malloc::{M_NOWAIT, MArray};
    use sysdefs::dev::usb::usb::{
        UDESC_DEVICE, UDESC_ENDPOINT, UE_DIR_IN, UR_GET_DESCRIPTOR, UT_READ_DEVICE,
        UsbEndpointDescriptor, usetw,
    };

    use super::*;
    use crate::dev::usb::usb_subr::usbd_setup_pipe;
    use crate::dev::usb::usbdi::fake_hc::{FakeHc, attach, serialize};
    use crate::dev::usb::usbdi::{
        USBD_NO_TIMEOUT, USBD_NORMAL_COMPLETION, USBD_NOT_STARTED, USBD_STALLED, usbd_alloc_xfer,
        usbd_open_pipe, usbd_setup_default_xfer, usbd_setup_isoc_xfer, usbd_setup_xfer,
        usbd_xfer_copy_in,
    };
    use crate::dev::usb::usbdivar::{M_USB, USBTAP_DIR_IN, UsbdEndpoint};

    /// One record: the header, the data, bpf's direction.
    type Record = (Vec<u8>, Option<Vec<u8>>, u32);

    /// The records `usb_tap` hands bpf for `xfer` in direction `dir`.
    fn records(bus: &UsbdBus, xfer: &UsbdXfer, dir: u8) -> Vec<Record> {
        let mut out = Vec::new();
        tap_records(bus, xfer, dir, |h, d, bpfdir| {
            out.push((h.to_vec(), d.map(<[u8]>::to_vec), bpfdir));
        });
        out
    }

    /// The `usbpcap_pkt_hdr` bytes (and a control header's stage), as the C's packed
    /// structure lays them out.
    #[allow(clippy::too_many_arguments, reason = "the header's members, in order")]
    fn hdr(
        hlen: u16,
        status: u32,
        info: u8,
        bus: u16,
        devaddr: u16,
        epaddr: u8,
        xfertype: u8,
        dlen: u32,
        stage: Option<u8>,
    ) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&hlen.to_le_bytes());
        h.extend_from_slice(&[0; 8]); // id
        h.extend_from_slice(&status.to_le_bytes());
        h.extend_from_slice(&[0; 2]); // function
        h.push(info);
        h.extend_from_slice(&bus.to_le_bytes());
        h.extend_from_slice(&devaddr.to_le_bytes());
        h.push(epaddr);
        h.push(xfertype);
        h.extend_from_slice(&dlen.to_le_bytes());
        h.extend(stage);
        h
    }

    #[test]
    fn the_header_is_the_c_packed_layout() {
        assert_eq!(size_of::<UsbpcapPktHdr>(), 27);
        assert_eq!(size_of::<UsbpcapCtlHdr>(), 28);
        assert_eq!(size_of::<UsbpcapIsoPkt>(), 12);
        assert_eq!(size_of::<UsbpcapIsoHdr>(), 51);
        assert_eq!(
            (TAP_HLEN, TAP_ID, TAP_STATUS, TAP_FUNCTION, TAP_INFO),
            (0, 2, 10, 14, 16)
        );
        assert_eq!(
            (
                TAP_BUS,
                TAP_DEVADDR,
                TAP_EPADDR,
                TAP_XFERTYPE,
                TAP_DLEN,
                TAP_STAGE
            ),
            (17, 19, 21, 22, 23, 27)
        );
    }

    #[test]
    fn a_control_read_is_tapped_as_setup_status_then_data_status() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        a.dev.address.set(5);
        a.bus.usbctl_unit.set(3);
        let mut req = UsbDeviceRequest {
            bmRequestType: UT_READ_DEVICE,
            bRequest: UR_GET_DESCRIPTOR,
            ..UsbDeviceRequest::default()
        };
        usetw(&mut req.wValue, u16::from(UDESC_DEVICE) << 8);
        usetw(&mut req.wLength, 18);
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        usbd_setup_default_xfer(&x, &a.dev, None, 0, &req, 18, 0, None);
        let ctl = USBPCAP_TRANSFER_CONTROL;
        // Tapped on its way out: the status usbd_setup_default_xfer gave it.
        let ns = USBD_NOT_STARTED as u32;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_OUT),
            vec![
                (
                    hdr(
                        28,
                        ns,
                        0,
                        3,
                        5,
                        0,
                        ctl,
                        8,
                        Some(USBPCAP_CONTROL_STAGE_SETUP)
                    ),
                    Some(vec![0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0]),
                    BPF_DIRECTION_OUT
                ),
                (
                    hdr(
                        28,
                        ns,
                        0,
                        3,
                        5,
                        0,
                        ctl,
                        0,
                        Some(USBPCAP_CONTROL_STAGE_STATUS)
                    ),
                    None,
                    BPF_DIRECTION_OUT
                ),
            ]
        );
        let data: Vec<u8> = (0..18).collect();
        usbd_xfer_copy_in(&x, 0, &data).expect("buffer");
        x.actlen.set(18);
        x.status.set(USBD_NORMAL_COMPLETION);
        let inb = USBPCAP_INFO_DIRECTION_IN;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_IN),
            vec![
                (
                    hdr(
                        28,
                        0,
                        inb,
                        3,
                        5,
                        0,
                        ctl,
                        18,
                        Some(USBPCAP_CONTROL_STAGE_DATA)
                    ),
                    Some(data),
                    BPF_DIRECTION_IN
                ),
                (
                    hdr(
                        28,
                        0,
                        inb,
                        3,
                        5,
                        0,
                        ctl,
                        0,
                        Some(USBPCAP_CONTROL_STAGE_STATUS)
                    ),
                    None,
                    BPF_DIRECTION_IN
                ),
            ]
        );
    }

    #[test]
    fn a_bulk_write_is_tapped_with_its_data_then_its_status() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        a.dev.address.set(2);
        a.bus.usbctl_unit.set(0);
        let p = usbd_open_pipe(&a.iface, 0x02, 0).expect("bulk out");
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        usbd_setup_xfer(&x, &p, None, 4, 0, USBD_NO_TIMEOUT, None);
        usbd_xfer_copy_in(&x, 0, &[1, 2, 3, 4]).expect("buffer");
        let bulk = USBPCAP_TRANSFER_BULK;
        let ns = USBD_NOT_STARTED as u32;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_OUT),
            vec![(
                hdr(27, ns, 0, 0, 2, 0x02, bulk, 4, None),
                Some(vec![1, 2, 3, 4]),
                BPF_DIRECTION_OUT
            )]
        );
        x.status.set(USBD_STALLED);
        let st = USBD_STALLED as u32;
        assert_eq!(
            records(&a.bus, &x, USBTAP_DIR_IN),
            vec![(
                hdr(27, st, USBPCAP_INFO_DIRECTION_IN, 0, 2, 0x02, bulk, 0, None),
                None,
                BPF_DIRECTION_IN
            )]
        );
    }

    #[test]
    fn an_isochronous_read_is_tapped_with_its_frames_and_whole_buffer() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        let ed = UsbEndpointDescriptor {
            bLength: 7,
            bDescriptorType: UDESC_ENDPOINT,
            bEndpointAddress: 0x04 | UE_DIR_IN,
            bmAttributes: UE_ISOCHRONOUS,
            wMaxPacketSize: [100, 0],
            bInterval: 1,
        };
        let ep = UsbdEndpoint::alloc(&ed, None).expect("endpoint");
        let p = usbd_setup_pipe(&a.dev, None, &ep, 0).expect("isoc pipe");
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        let fr = MArray::new(M_USB, M_NOWAIT, 3, |_| 100u16).expect("frames");
        usbd_setup_isoc_xfer(&x, &p, None, fr, 0, None);
        let data: Vec<u8> = (0..300).map(|i| i as u8).collect();
        usbd_xfer_copy_in(&x, 0, &data).expect("buffer");
        // A short read: the capture still carries the whole buffer (frames may have gaps).
        x.actlen.set(250);
        x.status.set(USBD_NORMAL_COMPLETION);
        let r = records(&a.bus, &x, USBTAP_DIR_IN);
        assert_eq!(r.len(), 1);
        let (h, d, dir) = &r[0];
        let hlen = size_of::<UsbpcapIsoHdr>() + 2 * TAP_PKT;
        assert_eq!(h.len(), hlen);
        assert_eq!(usize::from(u16::from_le_bytes([h[0], h[1]])), hlen);
        assert_eq!(h[TAP_XFERTYPE], USBPCAP_TRANSFER_ISOCHRONOUS);
        assert_eq!(h[TAP_EPADDR], 0x84);
        assert_eq!(h[TAP_INFO], USBPCAP_INFO_DIRECTION_IN);
        let word = |at: usize| u32::from_ne_bytes([h[at], h[at + 1], h[at + 2], h[at + 3]]);
        assert_eq!(word(TAP_DLEN), 300);
        assert_eq!(word(TAP_NFRAMES), 3);
        for i in 0..3 {
            let at = TAP_FRAMES + i * TAP_PKT;
            assert_eq!(word(at + TAP_PKT_OFFSET), (i * 100) as u32);
            assert_eq!(word(at + TAP_PKT_LENGTH), 100);
            assert_eq!(word(at + TAP_PKT_STATUS), 0);
        }
        assert_eq!(d.as_deref(), Some(&data[..]));
        assert_eq!(*dir, BPF_DIRECTION_IN);
    }

    #[test]
    fn nothing_is_tapped_without_listeners() {
        let _g = serialize();
        let a = attach(FakeHc::make());
        assert!(!a.bus.bpf.is_set());
        let x = usbd_alloc_xfer(&a.dev).expect("xfer");
        // No pipe, no listener: usb_tap returns at once.
        usb_tap(&a.bus, &x, USBTAP_DIR_OUT);
        assert_eq!(records(&a.bus, &x, USBTAP_DIR_OUT), Vec::<Record>::new());
    }
}
/* </TESTS> */

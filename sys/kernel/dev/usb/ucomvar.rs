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
 * Copyright (c) 1999 The NetBSD Foundation, Inc.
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
//! `<dev/usb/ucomvar.h>`: what a USB serial driver (`uftdi(4)`, ...) hands `ucom(4)`: the
//! attach arguments, the methods and the modem and line status bits.
//!
//! Upstream: sys/dev/usb/ucomvar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/ucomvar.rs@e8249449d905
//!
//! ## Deviations
//! - The prototypes at the end of the C header (`ucomsubmatch`, `sysctl_ucominit`,
//!   `ucomprint`, `ucom_status_change`) are the functions of `ucom.rs`.
//! - `struct ucom_attach_args`' `uhidev` (the HID device a HID-based port borrows its pipes
//!   from, uslhcom(4) and ucycom(4)) is gone with ucom's HID branch (U169): no such driver is
//!   in the tree.
//!
//! ## Redesign
//! - N7.10e: the header is the kernel's. LZ's `struct ucom_methods` was a table of
//!   `Option`al function pointers that got the parent's softc back as a `*mut c_void`
//!   (`ucom_attach_args.arg`); here it is the trait [`UcomMethods`], whose `self` is the
//!   parent (U161): a method the C leaves `NULL` is the trait's default, which does what
//!   ucom(4) does for a `NULL` entry (`ucom_ioctl`'s `ENOTTY`, `ucom_write`'s plain copy,
//!   `ucom_get_status`'s zeroed status). The parent hands ucom its methods boxed, over its
//!   own core, through the attach arguments ([`UcomAttachArgs::take_methods`]):
//!   ucom owns them until its softc goes.
//! - `ucom_read` answers the range of the packet that holds the data (the C moves a pointer
//!   and a count) and gets the calling port, so the parent's `ucom_status_change(sc_subdev)`
//!   needs no pointer back to its child; `ucom_write` answers the packet's length (the C's
//!   `*count`).
//! - config(8)'s `ucombus` attribute is the bus [`Ucombus`], whose children's probe and
//!   attach get the [`UcomAttachArgs`] alone (`define ucombus {[ portno = -1 ]}`).

use alloc::boxed::Box;
use core::marker::PhantomData;
use core::ops::Range;

use hal::sync::slot::LoanSlot;
use sysdefs::base::errno::Errno;

use crate::dev::device::Bus;
use crate::dev::usb::ucom::UcomSoftc;
use crate::dev::usb::usbdivar::{DeviceRef, IfaceRef};
use crate::proc::{ProcGlue, Thread};
use sysdefs::dev::termios::Termios;

/// `UCOMBUSCF_PORTNO`: the index of the `portno` locator.
pub const UCOMBUSCF_PORTNO: usize = 0;
/// `UCOMBUSCF_PORTNO_DEFAULT`.
pub const UCOMBUSCF_PORTNO_DEFAULT: i32 = -1;

/// `UCOM_UNK_PORTNO`.
pub const UCOM_UNK_PORTNO: i32 = UCOMBUSCF_PORTNO_DEFAULT;

/// `UCOM_SET_DTR`: `ucom_set`'s register for the DTR line.
pub const UCOM_SET_DTR: i32 = 1;
/// `UCOM_SET_RTS`.
pub const UCOM_SET_RTS: i32 = 2;
/// `UCOM_SET_BREAK`.
pub const UCOM_SET_BREAK: i32 = 3;

/* modem control register */
/// `UMCR_RTS`: Request To Send.
pub const UMCR_RTS: u8 = 0x02;
/// `UMCR_DTR`: Data Terminal Ready.
pub const UMCR_DTR: u8 = 0x01;

/* line status register */
/// `ULSR_RCV_FIFO`.
pub const ULSR_RCV_FIFO: u8 = 0x80;
/// `ULSR_TSRE`: Transmitter empty: byte sent.
pub const ULSR_TSRE: u8 = 0x40;
/// `ULSR_TXRDY`: Transmitter buffer empty.
pub const ULSR_TXRDY: u8 = 0x20;
/// `ULSR_BI`: Break detected.
pub const ULSR_BI: u8 = 0x10;
/// `ULSR_FE`: Framing error: bad stop bit.
pub const ULSR_FE: u8 = 0x08;
/// `ULSR_PE`: Parity error.
pub const ULSR_PE: u8 = 0x04;
/// `ULSR_OE`: Overrun, lost incoming byte.
pub const ULSR_OE: u8 = 0x02;
/// `ULSR_RXRDY`: Byte ready in Receive Buffer.
pub const ULSR_RXRDY: u8 = 0x01;
/// `ULSR_RCV_MASK`: Mask for incoming data or error.
pub const ULSR_RCV_MASK: u8 = 0x1f;

/* modem status register */
/* All deltas are from the last read of the MSR. */
/// `UMSR_DCD`: Current Data Carrier Detect.
pub const UMSR_DCD: u8 = 0x80;
/// `UMSR_RI`: Current Ring Indicator.
pub const UMSR_RI: u8 = 0x40;
/// `UMSR_DSR`: Current Data Set Ready.
pub const UMSR_DSR: u8 = 0x20;
/// `UMSR_CTS`: Current Clear to Send.
pub const UMSR_CTS: u8 = 0x10;
/// `UMSR_DDCD`: DCD has changed state.
pub const UMSR_DDCD: u8 = 0x08;
/// `UMSR_TERI`: RI has toggled low to high.
pub const UMSR_TERI: u8 = 0x04;
/// `UMSR_DDSR`: DSR has changed state.
pub const UMSR_DDSR: u8 = 0x02;
/// `UMSR_DCTS`: CTS has changed state.
pub const UMSR_DCTS: u8 = 0x01;

/// `struct ucom_attach_args`: what a USB serial driver hands its `ucom` child, owned (the
/// handles counted), so it can be the child's `Aux::Typed`.
pub struct UcomAttachArgs<G: ProcGlue> {
    /// `portno`.
    pub portno: i32,
    /// `bulkin`: the bulk-in endpoint's address, -1 for none.
    pub bulkin: i32,
    /// `bulkout`: the bulk-out endpoint's address, -1 for none.
    pub bulkout: i32,
    /// `ibufsize`.
    pub ibufsize: u32,
    /// `ibufsizepad`.
    pub ibufsizepad: u32,
    /// `obufsize`.
    pub obufsize: u32,
    /// `opkthdrlen`.
    pub opkthdrlen: u32,
    /// `info`: attach message.
    pub info: Option<&'static str>,
    /// `device`.
    pub device: DeviceRef,
    /// `iface`.
    pub iface: Option<IfaceRef>,
    /// `methods` with `arg`: the parent's methods, until the child's attach takes them.
    methods: LoanSlot<Option<Box<dyn UcomMethods<G>>>>,
}

impl<G: ProcGlue> UcomAttachArgs<G> {
    /// The arguments of a port whose parent's methods are `methods`.
    #[allow(clippy::too_many_arguments, reason = "the C structure's members")]
    pub fn new(
        portno: i32,
        bulkin: i32,
        bulkout: i32,
        ibufsize: u32,
        ibufsizepad: u32,
        obufsize: u32,
        opkthdrlen: u32,
        info: Option<&'static str>,
        device: DeviceRef,
        iface: Option<IfaceRef>,
        methods: Box<dyn UcomMethods<G>>,
    ) -> Self {
        Self {
            portno,
            bulkin,
            bulkout,
            ibufsize,
            ibufsizepad,
            obufsize,
            opkthdrlen,
            info,
            device,
            iface,
            methods: LoanSlot::new(Some(methods)),
        }
    }

    /// The parent's methods, taken by the child's attach (`sc_methods`, `sc_parent`); `None`
    /// once taken.
    pub fn take_methods(&self) -> Option<Box<dyn UcomMethods<G>>> {
        self.methods.take()
    }
}

/// config(8)'s `ucombus` interface attribute (`define ucombus {[ portno = -1 ]}`): the
/// ports a USB serial driver offers its `ucom` children ([`UcomAttachArgs`]).
pub struct Ucombus<G: ProcGlue>(PhantomData<fn() -> G>);

impl<G: ProcGlue> Bus for Ucombus<G> {
    type Args = UcomAttachArgs<G>;
    const MISS: &'static str = "ucom_attach_args expected";
}

/// `struct ucom_methods`: what a USB serial driver does for its ports; `self` is the C's
/// `void *sc` (the parent). Each default is what ucom(4) does for the C's `NULL` entry.
pub trait UcomMethods<G: ProcGlue>: Send + Sync {
    /// `ucom_get_status`: the line and modem status registers (`lsr`, `msr`) of port
    /// `portno`; `None` (the C's `NULL`) has ucom zero both.
    fn get_status(&self, _portno: i32) -> Option<(u8, u8)> {
        None
    }

    /// `ucom_set`: register `reg` (`UCOM_SET_DTR`, `UCOM_SET_RTS`, `UCOM_SET_BREAK`) of
    /// port `portno` turned on or off.
    fn set(&self, _portno: i32, _reg: i32, _onoff: bool) {}

    /// `ucom_param`: the port's line set to `t`.
    fn param(&self, _portno: i32, _t: &Termios) -> Result<(), Errno> {
        Ok(())
    }

    /// `ucom_ioctl`: the driver's own ioctls; `ENOTTY` for one it does not handle (and for
    /// the C's `NULL`).
    fn ioctl(
        &self,
        _portno: i32,
        _cmd: u64,
        _data: &mut [u8],
        _flag: i32,
        _p: &Thread<G>,
    ) -> Result<(), Errno> {
        Err(Errno::ENOTTY)
    }

    /// `ucom_open`: the port's first open.
    fn open(&self, _portno: i32) -> Result<(), Errno> {
        Ok(())
    }

    /// `ucom_close`: the port's last close.
    fn close(&self, _portno: i32) {}

    /// `ucom_read`: the bytes of `buf`, a packet received on port `portno` of `port`, that
    /// are the line's data (the C moves `*ptr` past the packet's header and shortens
    /// `*count`); the whole packet for the C's `NULL`.
    fn read(&self, _port: &UcomSoftc<G>, _portno: i32, buf: &[u8]) -> Range<usize> {
        0..buf.len()
    }

    /// `ucom_write`: the packet that sends `from` (the tty's bytes) made in `to`; its length
    /// (the C's `*count`). For the C's `NULL`, `from` copied as it is.
    ///
    /// It runs under the output queue's spin lock (`ucomstart`'s `peek_with`, `from` being
    /// the queue's own bytes): it must not sleep, take a lock or call back into the tty.
    fn write(&self, _portno: i32, to: &mut [u8], from: &[u8]) -> usize {
        let n = from.len().min(to.len());
        to[..n].copy_from_slice(&from[..n]);
        n
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::event::tests::Kg;

    /// A parent with no methods of its own: the C's `NULL` entries.
    struct Bare;

    impl UcomMethods<Kg> for Bare {}

    #[test]
    fn modem_bits_do_not_overlap_the_line_bits() {
        assert_eq!(UMCR_DTR | UMCR_RTS, 0x03);
        assert_eq!(
            ULSR_RCV_MASK,
            ULSR_BI | ULSR_FE | ULSR_PE | ULSR_OE | ULSR_RXRDY
        );
        assert_eq!(UMSR_DCD | UMSR_RI | UMSR_DSR | UMSR_CTS, 0xf0);
        assert_eq!(UCOM_UNK_PORTNO, -1);
    }

    #[test]
    fn the_defaults_are_what_ucom_does_for_a_null_entry() {
        let m = Bare;
        assert_eq!(UcomMethods::<Kg>::get_status(&m, 0), None);
        assert_eq!(UcomMethods::<Kg>::param(&m, 0, &Termios::zeroed()), Ok(()));
        assert_eq!(UcomMethods::<Kg>::open(&m, 0), Ok(()));
        // ucom_write's NULL: a plain copy, cut to the packet's room.
        let mut to = [0u8; 4];
        assert_eq!(UcomMethods::<Kg>::write(&m, 0, &mut to, b"abcdef"), 4);
        assert_eq!(&to, b"abcd");
        let mut to = [0u8; 8];
        assert_eq!(UcomMethods::<Kg>::write(&m, 0, &mut to, b"xy"), 2);
        assert_eq!(&to[..2], b"xy");
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/usb/ucomvar.h");
        let ours = crate::reftest::assert_defines!(defs;
            UCOMBUSCF_PORTNO_DEFAULT, UCOM_SET_DTR, UCOM_SET_RTS, UCOM_SET_BREAK,
            UMCR_RTS, UMCR_DTR, ULSR_RCV_FIFO, ULSR_TSRE, ULSR_TXRDY, ULSR_BI, ULSR_FE,
            ULSR_PE, ULSR_OE, ULSR_RXRDY, ULSR_RCV_MASK, UMSR_DCD, UMSR_RI, UMSR_DSR,
            UMSR_CTS, UMSR_DDCD, UMSR_TERI, UMSR_DDSR, UMSR_DCTS,
        );
        crate::reftest::assert_complete(&defs, "UMCR_", &ours);
        crate::reftest::assert_complete(&defs, "ULSR_", &ours);
        crate::reftest::assert_complete(&defs, "UMSR_", &ours);
    }
}
/* </TESTS> */

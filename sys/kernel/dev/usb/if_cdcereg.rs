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
 * Copyright (c) 1997, 1998, 1999, 2000-2003 Bill Paul <wpaul@windriver.com>
 * Copyright (c) 2003 Craig Boston
 * Copyright (c) 2004 Daniel Hartmeier
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This product includes software developed by Bill Paul.
 * 4. Neither the name of the author nor the names of any co-contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY Bill Paul AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL Bill Paul, THE VOICES IN HIS HEAD OR
 * THE CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS;
 * OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF
 * ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! `<dev/usb/if_cdcereg.h>`: cdce(4)'s constants, the device table's entry, and the driver's
//! records: the softc ([`Cdce`]), the interface record the stack holds ([`CdceIf`]) and the
//! core its entry points and callbacks share ([`CdceCore`], [`CdceState`]).
//!
//! Upstream: sys/dev/usb/if_cdcereg.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/if_cdcereg.rs@e8249449d905
//!
//! ## Deviations
//! - The receive and transmit lists of one entry each (`CDCE_RX_LIST_CNT`,
//!   `CDCE_TX_LIST_CNT`) are `Option`s of [`CdceState`]; `cdce_accum`, `cdce_idx`,
//!   `cdce_tx_prod`, `cdce_tx_cons` and `cdce_rx_prod`, which the C never reads, are gone, and
//!   so is `cdce_tx_cnt`, which `cdce_encap` counts and nothing reads.
//!
//! ## Redesign
//! - N7.10e: the records are the kernel's. LZ's softc was a `#[repr(C)]` struct whose first
//!   member was the device, every member a `Cell` (the USB handles `Cell<Option<&'static
//!   T>>`, the transfer buffers raw pointers, each chain a raw pointer back to the softc),
//!   handed to the stack as `if_softc` and to the callbacks as `priv`.
//! - The softc ([`Cdce`]) holds the interface record once attached. The interface record
//!   ([`CdceIf`]) is the `Arpcom` with the stack's driver handle: `Ifnet` is `'static` and its
//!   driver slot is set once, so the record is leaked per attach (docs/SCAFFOLDING.md, N9),
//!   and its core slot is emptied at detach, after `if_detach`, so only the record outlives
//!   the device. The core ([`CdceCore`]) is counted: the slot holds it, and so does every
//!   transfer set up with it as its argument (the C's chain and softc pointers), until the
//!   stop frees the transfers and closes the pipes.
//! - What the entry points and the callbacks exchange (the pipes, the two transfers and the
//!   two mbufs) is [`CdceState`], in a [`LoanSlot`]: each user takes or puts back its
//!   handles in one claim (a compare-and-swap, no `spl` change, so the receive and transmit
//!   paths keep the C's count of `spl` transitions) and makes no USB call, `if_input` or
//!   `m_freem` inside it. The C's `splnet()`/`splusb()` stay where the C has them: they keep
//!   the soft USB interrupt, whose callbacks claim the slot, off a CPU while a process-context
//!   path holds it.
//! - The transfer buffers are the transfers' own (`usbd_alloc_buffer`); the mbufs are owned
//!   (`MbufBox`): the one in flight on the transmit side is freed when its transfer completes,
//!   failed or not (the C leaks it on an error: docs/OPENBSD_BUGS.md row 808).

use core::sync::atomic::{AtomicBool, AtomicU32};

use hal::mem::malloc::MArc;
use hal::sync::once::OnceStatic;
use hal::sync::slot::{LoanSlot, ReadMostly};

use crate::dev::usb::usbdi::UsbDevno;
use crate::dev::usb::usbdivar::{DeviceRef, IfaceRef, PipeRef, XferRef};
use crate::net::if_ethersubr::Arpcom;
use crate::net::if_var::Ifnet;
use crate::net::mbuf::MbufBox;

/// `CDCE_RX_LIST_CNT`.
pub const CDCE_RX_LIST_CNT: usize = 1;
/// `CDCE_TX_LIST_CNT`.
pub const CDCE_TX_LIST_CNT: usize = 1;
/// `CDCE_BUFSZ`.
pub const CDCE_BUFSZ: usize = 1542;

/// `CDCE_CRC32`: the device wants a 32-bit CRC appended to every frame.
pub const CDCE_CRC32: u16 = 1;
/// `CDCE_SWAPUNION`: the union descriptor's master and slave are swapped.
pub const CDCE_SWAPUNION: u16 = 2;

/// `struct cdce_type`: a device `cdce_devs[]` knows, with its quirks.
#[derive(Clone, Copy, Debug)]
pub struct CdceType {
    /// `cdce_dev`.
    pub cdce_dev: UsbDevno,
    /// `cdce_flags`: `CDCE_*`.
    pub cdce_flags: u16,
}

impl AsRef<UsbDevno> for CdceType {
    fn as_ref(&self) -> &UsbDevno {
        &self.cdce_dev
    }
}

/// `struct cdce_cdata` and the softc's pipes: what the entry points and the callbacks hand
/// each other, in [`CdceCore::st`]. Each list has one entry (`CDCE_RX_LIST_CNT`,
/// `CDCE_TX_LIST_CNT`), so each chain is its transfer and its mbuf.
#[derive(Default)]
pub struct CdceState {
    /// `cdce_bulkin_pipe`.
    pub bulkin: Option<PipeRef>,
    /// `cdce_bulkout_pipe`.
    pub bulkout: Option<PipeRef>,
    /// `cdce_intr_pipe`.
    pub intr: Option<PipeRef>,
    /// `cdce_rx_chain[0].cdce_xfer`, its buffer of `CDCE_BUFSZ` bytes its own.
    pub rx: Option<XferRef>,
    /// `cdce_rx_chain[0].cdce_mbuf`: the cluster the next frame is copied into.
    pub rx_mbuf: Option<MbufBox>,
    /// `cdce_tx_chain[0].cdce_xfer`, its buffer of `CDCE_BUFSZ` bytes its own.
    pub tx: Option<XferRef>,
    /// `cdce_tx_chain[0].cdce_mbuf`: the frame in flight.
    pub tx_mbuf: Option<MbufBox>,
}

/// `struct cdce_softc` past the attach: what the device found and what the running interface
/// uses; counted, the argument of every transfer cdce sets up.
pub struct CdceCore {
    /// The interface record (`GET_IFP(sc)` is `&ifc.ac.ac_if`).
    pub(crate) ifc: &'static CdceIf,
    /// `cdce_dev.dv_xname`.
    pub(crate) xname: [u8; 16],
    /// `cdce_udev`.
    pub(crate) udev: DeviceRef,
    /// `cdce_ctl_iface`.
    pub(crate) ctl_iface: IfaceRef,
    /// `cdce_data_iface`.
    pub(crate) data_iface: IfaceRef,
    /// `cdce_intr_no`: the interrupt endpoint's address, -1 for none.
    pub(crate) intr_no: i32,
    /// `cdce_intr_size`: `sizeof(cdce_intr_buf)`, a notification.
    pub(crate) intr_size: u32,
    /// `cdce_bulkin_no`: the bulk-in endpoint's address.
    pub(crate) bulkin_no: i32,
    /// `cdce_bulkout_no`: the bulk-out endpoint's address.
    pub(crate) bulkout_no: i32,
    /// `cdce_flags`: `CDCE_*`.
    pub(crate) flags: u16,
    /// `cdce_rxeof_errors`.
    pub(crate) rxeof_errors: AtomicU32,
    /// The pipes, the transfers and their mbufs.
    pub(crate) st: LoanSlot<CdceState>,
}

impl CdceCore {
    /// `GET_IFP(sc)`.
    pub fn ifp(&self) -> &'static Ifnet {
        &self.ifc.ac.ac_if
    }

    /// `sc->cdce_dev.dv_xname`.
    pub fn name(&self) -> &str {
        let len = self.xname.iter().position(|&b| b == 0).unwrap_or(16);
        core::str::from_utf8(&self.xname[..len]).unwrap_or("?")
    }
}

/// `sc->cdce_arpcom` with the stack's handle on the driver: the interface's `NetDriver`,
/// leaked per attach ([`CdceCore`]'s docs).
pub struct CdceIf {
    /// `cdce_arpcom`: the Ethernet interface.
    pub(crate) ac: Arpcom,
    /// The core while the device is attached; emptied by the detach.
    pub(crate) core: ReadMostly<Option<MArc<CdceCore>>>,
}

impl CdceIf {
    /// The core, counted, while the device is attached.
    pub fn core(&self) -> Option<MArc<CdceCore>> {
        (*self.core.read()).clone()
    }
}

/// `struct cdce_softc` as autoconf holds it: the interface record once the attach made it,
/// and `cdce_attached`.
pub struct Cdce {
    /// The interface record, set by a successful attach.
    pub(crate) ifc: OnceStatic<&'static CdceIf>,
    /// `cdce_attached`.
    pub(crate) attached: AtomicBool,
}

impl Cdce {
    /// The softc before the attach (the C's zeroed one).
    pub const fn new() -> Self {
        Self {
            ifc: OnceStatic::new(),
            attached: AtomicBool::new(false),
        }
    }

    /// The interface record, once attached.
    pub fn ifc(&self) -> Option<&'static CdceIf> {
        self.ifc.get().copied()
    }
}

impl Default for Cdce {
    fn default() -> Self {
        Self::new()
    }
}

// The lists of one entry each are the `Option`s of `CdceState`.
const _: () = assert!(CDCE_RX_LIST_CNT == 1 && CDCE_TX_LIST_CNT == 1);
/* </CODE> */

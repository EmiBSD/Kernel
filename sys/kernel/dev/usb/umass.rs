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
 * Copyright (c) 2003 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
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

/*-
 * Copyright (c) 1999 MAEKAWA Masahide <bishop@rr.iij4u.or.jp>,
 *		      Nick Hibma <n_hibma@freebsd.org>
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
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *     $FreeBSD: src/sys/dev/usb/umass.c,v 1.13 2000/03/26 01:39:12 n_hibma Exp $
 */
/* </LICENSES> */

/* <CODE> */
//! umass(4): USB Mass Storage, over the SCSI midlayer.
//!
//! Upstream: sys/dev/usb/umass.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/umass.rs@e8249449d905
//!
//! Universal Serial Bus Mass Storage Class specs:
//! <https://www.usb.org/sites/default/files/Mass_Storage_Specification_Overview_v1.4_2-19-2010.pdf>,
//! <https://www.usb.org/sites/default/files/usbmassbulk_10.pdf>,
//! <https://www.usb.org/sites/default/files/usb_msc_cbi_1.1.pdf>,
//! <https://www.usb.org/sites/default/files/usbmass-ufi10.pdf>.
//! Ported to NetBSD by Lennart Augustsson; parts of the code written by Jason R. Thorpe.
//!
//! The driver handles three wire protocols: Command/Bulk/Interrupt (CBI), CBI with Command
//! Completion Interrupt (CBI_I), and Bulk-Only (BBB: Bulk/Bulk/Bulk for the command, data
//! and status phases). Over them it carries SCSI, 8070i (ATAPI, the commands padded to 12
//! bytes) and UFI (USB floppies); `umass_adjust_transfer` does the little the command
//! protocols need here, and `umass_scsi` attaches the SCSI bus.
//!
//! Each protocol is a state machine (`umass_bbb_state`, `umass_cbi_state`), the callback of
//! every transfer: each state first handles the error of the previous transfer, then starts
//! the next one and returns. A command starts in `umass_*_transfer`, a reset recovery in
//! `umass_*_reset`; both end in the command's callback. This avoids sleeping in interrupt
//! context after a failed transfer. When the bus polls (the SCSI probe's `SCSI_POLL`
//! commands, a dump), `umass_polled_transfer` turns the callbacks' recursion into
//! iteration: a transfer started from a callback is kept and run when the current one is
//! over.
//!
//! ## Deviations
//! - `UMASS_DEBUG` is not in GENERIC: `umassdebug`, `states[]`, the `DPRINTF`/`DIF` calls
//!   and `umass_bbb_dump_cbw`, `umass_bbb_dump_csw`, `umass_dump_buffer` are absent, as in a
//!   kernel built without it. The `#if 0` `umass_reset` and residue check are not ported.
//! - The command is a slice of at most `CBWCDBLENGTH` bytes, where the C's `memcpy` into
//!   `CBWCDB` trusts `cmdlen`.
//! - Bug B1 (docs/OPENBSD_BUGS.md row 269): a Bulk-Only residue larger than the transfer makes the
//!   C's `transfer_actlen` negative and its `memcpy` length huge; here the residue is bounded
//!   by the transfer's length, for the copy and for the residue the command reports.
//! - Bug B2 (row 270): the C copies `datalen - residue` bytes of the DMA buffer after a successful
//!   Bulk-Only command, more than the data phase moved when the device under-reports its
//!   residue (stale bytes of an earlier command); here the copy is at most what the data
//!   phase moved (`transfer_actlen`), and the residue the command reports is what was not
//!   copied, so `xs.resid` and the copy agree.
//! - Bug B3 (row 271): a CBI status block of the wrong length, or not a command completion one, left
//!   the C's command waiting for ever; here it ends with `STATUS_WIRE_FAILED`.
//! - Bug B4 (row 272, the user's F2): the device's max LUN is clamped to 15, the most `bCBWLUN`
//!   names; the C probes LUNs the wire cannot address and wraps 255 to no LUN at all.
//! - Bug B7 (row 273, the user's F3): when polling, each state stores its transfer's status in
//!   `polled_xfer_status` before it acts, so the command's end reads the status of the
//!   chain; the C reads the `USBD_INVAL` `umass_scsi_cmd` set (the chain runs inside
//!   `wire_xfer`, before it stores the status), and so failed every successful polled
//!   command with `XS_DRIVER_STUFFUP`.
//! - Bug B8 (row 274): `wire_xfer` on a dying device gives the command back, which its caller ends
//!   with `XS_DRIVER_STUFFUP`; the C returned and lost it (the REQUEST SENSE of
//!   `umass_scsi_cb`, whose transfer then never completed).
//! - A command's data the kernel has only as an address (raw-device I/O) goes through a
//!   bounce buffer of the softc: two copies each way where the C has one (docs/ROADMAP.md,
//!   N12). A copy into such data that faults (an IN command's end) ends the command with
//!   `STATUS_WIRE_FAILED` (`XS_RESET`); a copy out of it that faults (an OUT command's
//!   start) gives the command back, which ends `XS_DRIVER_STUFFUP`; the C's `memcpy` would
//!   take the fault.
//! - A command started while one is running is a panic: with one opening it cannot happen,
//!   and the C would overwrite the running one's callback.
//!
//! ## Redesign
//! - The softc is [`UmassSoftc`], built whole by the attach once the pipes are open and the
//!   transfers made, published in the device's [`UmassUnit`] and shared as an `MArc` with
//!   the SCSI adapter, its io pool and every transfer's `priv` (the C's `(void *)sc`); the
//!   cycles through the transfers are cut by `usbd_free_xfer` in `umass_disco`. What a
//!   command changes is one `Mutexed` [`UmassState`] at `IPL_SOFTUSB` (the C's `splusb()`).
//! - Each step of a state machine is: lock the state, read the phase, write the next phase
//!   and decide what to submit ([`Step`]), unlock, act. The lock is never held across a
//!   submit, a copy or a command's end, so a polled chain (completions inline, inside
//!   `usbd_transfer`) and a callback that starts the REQUEST SENSE re-enter freely. The
//!   phase is advanced before the submit, as the C sets `transfer_state` first.
//! - The command (`transfer_priv`, `transfer_cb`, `transfer_data`) is an owned
//!   [`Cmd`], parked in the state while it runs and taken once to end it
//!   ([`umass_transfer_cb`]); the detach ends a parked one exactly once by taking it.
//! - `struct umass_wire_methods` is the trait [`UmassWire`] with the unit types
//!   [`UmassBbb`] and [`UmassCbi`] (`UMASS_BBB_METHODS`, `UMASS_CBI_METHODS`); each
//!   protocol's reset is its own function, passed to the step runner, not a table entry.
//! - The data: an OUT command's bytes are copied into the data transfer's buffer by
//!   `wire_xfer`, before the command is parked (the C copies them when the command phase
//!   ends: the same bytes, earlier); an IN command's bytes are copied out when the command
//!   ends, `transfer_actlen`-bounded (`umass_copy_len`). Both go through
//!   `usbd_xfer_copy_in`/`_out` and the transfer's data by kind
//!   (`ScsiXfer::data_slice`, `data_read`, `data_write`): one copy for every buffer the
//!   kernel maps, as the C's.
//! - The CBW, the CSW, the CBI command block and status block are copied into and out of
//!   their transfers' buffers; `cbw` alone stays in the state, which the status phase
//!   checks.
//! - Cost against the C, per Bulk-Only IN command not polled (design counts, not measured;
//!   the brief's 7.2): the opening's get and put one lock pair each (the C's `splusb` pair
//!   each); the start one state lock pair (park, phase, CBW) where the C takes none under
//!   the kernel lock; each of the three phase callbacks one pair where the C runs at
//!   `IPL_SOFTUSB` already (the last takes the command). So four lock pairs above the C's,
//!   kept for the data inside its lock (U144, U145) and recorded for N12 (docs/ROADMAP.md);
//!   a polled command adds one for its status. Each submit clones the softc's handle for
//!   the transfer's `priv` (an atomic increment). Slice data is copied once, as the C;
//!   address-only data twice (the bounce). No list or tree is walked, nothing is allocated
//!   per command; `umass_lookup` scans the 54 rows once at attach, as the C.

use core::sync::atomic::{AtomicU32, Ordering};

use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use hal::user::{bytes_of, bytes_of_mut, pod_from_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::{
    UE_BULK, UE_DIR_IN, UE_DIR_OUT, UE_INTERRUPT, UF_ENDPOINT_HALT, UICLASS_MASS, UIPROTO_MASS_BBB,
    UIPROTO_MASS_BBB_OLD, UIPROTO_MASS_CBI, UIPROTO_MASS_CBI_I, UISUBCLASS_QIC157, UISUBCLASS_RBC,
    UISUBCLASS_SCSI, UISUBCLASS_SFF8020I, UISUBCLASS_SFF8070I, UISUBCLASS_UFI, UR_CLEAR_FEATURE,
    USBD_SHORT_XFER_OK, UT_READ_CLASS_INTERFACE, UT_WRITE_CLASS_INTERFACE, UT_WRITE_ENDPOINT,
    UsbDeviceRequest, ue_get_dir, ue_get_xfertype, ugetdw, usetdw, usetw,
};

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::device::{DV_DULL, DevRef, Devclass, Driver, Ident, Match, Typed, UnitTable};
use crate::dev::scsi::scsi_all::{
    INQUIRY, MODE_SENSE_BIG, REQUEST_SENSE, SID_SCSI2_ALEN, SID_SCSI2_HDRLEN,
};
use crate::dev::scsi::scsiconf::ScsiXfer;
use crate::dev::usb::umass_quirks::{UmassProto, umass_lookup};
use crate::dev::usb::umass_scsi::{
    umass_scsi_attach, umass_scsi_cb, umass_scsi_detach, umass_scsi_sense_cb,
};
#[allow(
    clippy::wildcard_imports,
    reason = "the two state machines name about 90 of the header's constants"
)]
use crate::dev::usb::umassvar::*;
use crate::dev::usb::usb_subr::usbd_errstr;
use crate::dev::usb::usbdi::{
    IPL_SOFTUSB, UMATCH_IFACECLASS, UMATCH_IFACECLASS_IFACESUBCLASS,
    UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO, UMATCH_NONE, USBD_DEFAULT_TIMEOUT,
    USBD_EXCLUSIVE_USE, USBD_IN_PROGRESS, USBD_IOERROR, USBD_NORMAL_COMPLETION, USBD_STALLED, Usb,
    UsbAttachArg, UsbdStatus, usbd_abort_pipe, usbd_alloc_buffer, usbd_alloc_xfer,
    usbd_clear_endpoint_toggle, usbd_close_pipe, usbd_do_request_flags, usbd_free_xfer,
    usbd_get_interface_descriptor, usbd_interface2endpoint_descriptor, usbd_is_dying,
    usbd_open_pipe, usbd_setup_default_xfer, usbd_setup_xfer, usbd_transfer, usbd_xfer_copy_in,
    usbd_xfer_copy_out,
};
use crate::dev::usb::usbdi_util::usb_detach_wait;
use crate::dev::usb::usbdivar::{DeviceRef, M_USBDEV, PipeRef, XferRef};

/// `SEND_DIAGNOSTIC_CMDLEN` of `umass_cbi_reset`.
const SEND_DIAGNOSTIC_CMDLEN: usize = 12;

/// The most LUNs `bCBWLUN` names (four bits): the max LUN a device reports is clamped to it
/// (bug B4, the user's F2).
pub const UMASS_MAXLUN: u8 = 15;

/// umass(4)'s `cfattach` and `cfdriver` (`umass_ca`, `umass_cd`).
pub struct UmassDriver;

/// The device's softc: the core the attach built (none when the attach stopped before it).
pub struct UmassUnit {
    /// The softc, set once by the attach.
    core: OnceStatic<MArc<UmassSoftc>>,
}

impl UmassUnit {
    /// The softc the attach built.
    pub fn core(&self) -> Option<&MArc<UmassSoftc>> {
        self.core.get()
    }
}

/// `umass_bbb_methods`: Bulk-Only.
pub struct UmassBbb;

/// `umass_cbi_methods`: CBI and CBI with CCI.
pub struct UmassCbi;

/// A transfer to start once the state's lock is dropped: the C's arguments of
/// `umass_setup_transfer` and `umass_setup_ctrl_transfer`, with the bytes an OUT transfer
/// sends (the CBW, the command block).
pub struct Submit {
    /// Which of `transfer_xfer[]`.
    xfer: usize,
    /// The endpoint (`UMASS_BULKIN`, ...), `None` for a control request on the default pipe.
    ep: Option<usize>,
    /// The control request.
    req: UsbDeviceRequest,
    /// `buflen`.
    len: u32,
    /// `flags | sc->sc_xfer_flags`.
    flags: u16,
    /// The bulk transfers' timeout (`sc->timeout`).
    timeout: u32,
    /// `umass_clear_endpoint_stall`'s toggle cleared first, of this endpoint.
    toggle: Option<usize>,
    /// The bytes sent, `out_len` of them.
    out: [u8; UMASS_BBB_CBW_SIZE as usize],
    /// How many of `out`.
    out_len: usize,
}

impl Submit {
    /// A bulk transfer of `len` bytes on endpoint `ep` with `xfer`, under the state `st`.
    fn bulk(st: &UmassState, ep: usize, xfer: usize, len: u32, flags: u16) -> Self {
        Submit {
            xfer,
            ep: Some(ep),
            req: UsbDeviceRequest::default(),
            len,
            flags: flags | st.xfer_flags,
            timeout: st.timeout,
            toggle: None,
            out: [0; UMASS_BBB_CBW_SIZE as usize],
            out_len: 0,
        }
    }

    /// The control request `req` with `xfer`, under the state `st`, sending `out`.
    fn ctrl(st: &UmassState, req: UsbDeviceRequest, xfer: usize, out: &[u8]) -> Self {
        let mut s = Submit {
            xfer,
            ep: None,
            req,
            len: out.len() as u32,
            flags: st.xfer_flags,
            timeout: USBD_DEFAULT_TIMEOUT,
            toggle: None,
            out: [0; UMASS_BBB_CBW_SIZE as usize],
            out_len: 0,
        };
        s.set_out(out);
        s
    }

    /// The bytes the transfer sends.
    fn set_out(&mut self, out: &[u8]) {
        let n = out.len().min(self.out.len());
        self.out[..n].copy_from_slice(&out[..n]);
        self.out_len = n;
    }
}

/// What a step of a state machine leaves to do once the state's lock is dropped.
pub enum Step {
    /// Nothing: the command waits for a transfer, or the state machine stops.
    Idle,
    /// Start a transfer; its failure starts the protocol's reset (`STATUS_WIRE_FAILED`).
    Start(Submit),
    /// Start a transfer whose failure is ignored (a reset's and a stall clear's, as the C's).
    Quiet(Submit),
    /// End the command: `transfer_cb(sc, priv, residue, status)`, after copying the
    /// `copy` bytes an IN command received.
    Done {
        /// The command, taken from the state.
        c: Cmd,
        /// Bytes not transferred.
        residue: u32,
        /// `STATUS_*`.
        status: i32,
        /// How many bytes of the data transfer's buffer go to the command.
        copy: u32,
    },
}

/// A protocol's reset: the state set to its first step with `status`, the request to send.
type ResetFn = fn(&UmassSoftc, &mut UmassState, i32) -> Step;

/// `umass_ca.cd_devs`.
static UMASS_UNITS: UnitTable = UnitTable::new();

/// The driver the `umass* at uhub?` row names.
pub static UMASS: Typed<UmassDriver> = Typed::NEW;

/// `umass_bbb_methods`.
pub static UMASS_BBB_METHODS: UmassBbb = UmassBbb;

/// `umass_cbi_methods`.
pub static UMASS_CBI_METHODS: UmassCbi = UmassCbi;

/// `dCBWtag` of `umass_bbb_transfer`: unique for CBW of transfer.
pub static DCBWTAG: AtomicU32 = AtomicU32::new(42);

impl Driver for UmassDriver {
    const NAME: &'static [u8] = b"umass";
    const CLASS: Devclass = DV_DULL;
    type Bus = Usb;
    type Softc = UmassUnit;
    fn units() -> &'static UnitTable {
        &UMASS_UNITS
    }
    fn softc(_id: &Ident<'_>) -> UmassUnit {
        UmassUnit {
            core: OnceStatic::new(),
        }
    }
    fn probe(_parent: Option<&DevRef>, _m: &Match, uaa: &UsbAttachArg) -> i32 {
        umass_match(uaa)
    }
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, sc: &UmassUnit, uaa: &UsbAttachArg) {
        umass_attach(dev, sc, uaa);
    }
    fn detach(dev: &DevRef, sc: &UmassUnit, flags: i32) -> Result<(), Errno> {
        umass_detach(dev, sc, flags)
    }
}

/// `sc->transfer_cb(sc, sc->transfer_priv, residue, status)`: the command ends through the
/// routine it carries.
pub fn umass_transfer_cb(sc: &MArc<UmassSoftc>, c: Cmd, residue: u32, status: i32) {
    match c.cb {
        Cb::Cmd => umass_scsi_cb(sc, c.xs, residue, status),
        Cb::Sense => umass_scsi_sense_cb(sc, c.xs, residue, status),
    }
}

/// The data transfer: `XFER_BBB_DATA` or `XFER_CBI_DATA`, the same index.
fn umass_data_xfer(sc: &UmassSoftc) -> &XferRef {
    const _: () = assert!(XFER_BBB_DATA == XFER_CBI_DATA);
    sc.xfer(XFER_BBB_DATA)
}

/// The bytes an IN command's end copies to it (bugs B1 and B2): what the device says it sent
/// (`datalen - residue`, the residue bounded by `datalen`), and no more than the data phase
/// moved (`actlen`). The command then reports `datalen` less these bytes as its residue.
pub fn umass_copy_len(datalen: u32, residue: u32, actlen: u32) -> u32 {
    (datalen - residue.min(datalen)).min(actlen)
}

/// `memcpy(sc->data_buffer, sc->transfer_data, len)`: an OUT command's first `len` bytes into
/// the data transfer's buffer. `false` when the command's data cannot be read.
fn umass_copy_to_dma(sc: &UmassSoftc, xs: &ScsiXfer, len: usize) -> bool {
    let x = umass_data_xfer(sc);
    if let Some(s) = xs.data_slice() {
        return s
            .get(..len)
            .is_some_and(|d| usbd_xfer_copy_in(x, 0, d).is_ok());
    }
    let mut b = sc.bounce.lock();
    let Some(d) = b.get_mut(..len) else {
        return false;
    };
    xs.data_read(0, d).is_ok() && usbd_xfer_copy_in(x, 0, d).is_ok()
}

/// `memcpy(sc->transfer_data, sc->data_buffer, len)`: the first `len` bytes the data transfer
/// received into the command: its data, or its sense buffer for a REQUEST SENSE. `false`
/// when the command's data cannot be written.
fn umass_copy_from_dma(sc: &UmassSoftc, c: &mut Cmd, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let x = umass_data_xfer(sc);
    if c.cb == Cb::Sense {
        let sense = bytes_of_mut(core::slice::from_mut(&mut c.xs.sense));
        return sense
            .get_mut(..len)
            .is_some_and(|d| usbd_xfer_copy_out(x, 0, d) == len);
    }
    if let Some(s) = c.xs.data_slice_mut() {
        return s
            .get_mut(..len)
            .is_some_and(|d| usbd_xfer_copy_out(x, 0, d) == len);
    }
    let mut b = sc.bounce.lock();
    let Some(d) = b.get_mut(..len) else {
        return false;
    };
    usbd_xfer_copy_out(x, 0, d) == len && c.xs.data_write(0, d).is_ok()
}

/// A command's end: the IN bytes copied (a copy that fails ends it `STATUS_WIRE_FAILED`),
/// then its routine.
fn umass_end(sc: &MArc<UmassSoftc>, mut c: Cmd, residue: u32, status: i32, copy: u32) {
    if umass_copy_from_dma(sc, &mut c, copy as usize) {
        umass_transfer_cb(sc, c, residue, status);
    } else {
        let datalen = sc.st.lock().datalen;
        umass_transfer_cb(sc, c, datalen, STATUS_WIRE_FAILED);
    }
}

/// What a step decided, done with no lock held: a transfer started (its failure resets the
/// protocol through `reset`), or the command ended.
fn umass_run(sc: &MArc<UmassSoftc>, step: Step, reset: ResetFn) {
    match step {
        Step::Idle => {}
        Step::Start(s) => {
            if umass_submit(sc, &s).is_err() {
                let r = reset(sc, &mut sc.st.lock(), STATUS_WIRE_FAILED);
                umass_run(sc, r, reset);
            }
        }
        Step::Quiet(s) => {
            let _ = umass_submit(sc, &s);
        }
        Step::Done {
            c,
            residue,
            status,
            copy,
        } => umass_end(sc, c, residue, status, copy),
    }
}

/// The transfer of `s` started: `umass_setup_transfer` or `umass_setup_ctrl_transfer`, after
/// `umass_clear_endpoint_stall`'s toggle when it asks for one.
fn umass_submit(sc: &MArc<UmassSoftc>, s: &Submit) -> UsbdStatus {
    if let Some(ep) = s.toggle {
        if usbd_is_dying(&sc.udev) {
            return USBD_IOERROR;
        }
        usbd_clear_endpoint_toggle(sc.pipe(ep));
    }
    match s.ep {
        Some(ep) => umass_setup_transfer(sc, sc.pipe(ep), s),
        None => umass_setup_ctrl_transfer(sc, s),
    }
}

/// The transfer of a softc: its state machine called with the softc it carries.
fn umass_xfer_cb(xfer: &XferRef, priv_: Option<&AnyArc>, err: UsbdStatus) {
    let Some(sc) = priv_.and_then(|p| p.clone().downcast_arc::<UmassSoftc>()) else {
        kpanic(format_args!("umass: xfer without its softc"));
    };
    sc.methods.state(&sc, xfer, err);
}

/// Whether a state stores its transfer's status for a polled command's end (bug B7, the
/// user's F3); the tests turn it off to replay the C's order.
#[cfg(not(test))]
fn umass_f3() -> bool {
    true
}

/// Whether a state stores its transfer's status for a polled command's end (bug B7, the
/// user's F3); the tests turn it off to replay the C's order.
#[cfg(test)]
fn umass_f3() -> bool {
    !fake::C_ORDER.with(core::cell::Cell::get)
}

/*
 * USB device probe/attach/detach
 */

/// `umass_match`.
pub fn umass_match(uaa: &UsbAttachArg) -> i32 {
    let Some(iface) = uaa.iface.as_ref() else {
        return UMATCH_NONE;
    };

    if let Some(quirk) = umass_lookup(uaa.vendor as u16, uaa.product as u16) {
        return quirk.uq_match;
    }

    let Some(id) = usbd_get_interface_descriptor(iface) else {
        return UMATCH_NONE;
    };
    if id.bInterfaceClass != UICLASS_MASS {
        return UMATCH_NONE;
    }

    match id.bInterfaceSubClass {
        UISUBCLASS_RBC | UISUBCLASS_SFF8020I | UISUBCLASS_QIC157 | UISUBCLASS_UFI
        | UISUBCLASS_SFF8070I | UISUBCLASS_SCSI => {}
        _ => return UMATCH_IFACECLASS,
    }

    match id.bInterfaceProtocol {
        UIPROTO_MASS_CBI_I | UIPROTO_MASS_CBI | UIPROTO_MASS_BBB_OLD | UIPROTO_MASS_BBB => {}
        _ => return UMATCH_IFACECLASS_IFACESUBCLASS,
    }

    UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO
}

/// `umass_attach`: the softc built (`umass_attach_wire`) and published, then the SCSI bus
/// attached over it.
pub fn umass_attach(dev: &DevRef, sc: &UmassUnit, uaa: &UsbAttachArg) {
    let Some(core) = umass_attach_wire(dev.xname_bytes(), uaa) else {
        return;
    };

    match core.cmd {
        UMASS_CPROTO_RBC | UMASS_CPROTO_SCSI | UMASS_CPROTO_UFI | UMASS_CPROTO_ATAPI => {
            // The bus probe's commands run inside the attach: the softc is the device's first.
            let _ = sc.core.set(core.clone());
            umass_scsi_attach(dev, &core);
        }
        UMASS_CPROTO_ISD_ATA => {
            let _ = sc.core.set(core.clone());
            printf(format_args!("{}: isdata not configured\n", core.xname()));
        }
        cmd => {
            printf(format_args!(
                "{}: command protocol=0x{:x} not supported\n",
                core.xname(),
                cmd
            ));
            umass_disco(&core.udev, &core.pipes, &core.xfers);
        }
    }
}

/// `umass_attach` up to the bus attach: the protocols (the quirk's, the fixup's, the
/// interface's), the C's line, the quirk's init, the endpoints, the max LUN, the pipes, the
/// transfers and the data transfer's buffer; the softc, or `None` where the C returns (with
/// `umass_disco` where it calls it).
pub fn umass_attach_wire(xname: &[u8; 16], uaa: &UsbAttachArg) -> Option<MArc<UmassSoftc>> {
    let iface = uaa.iface.clone()?;
    let udev = uaa.device.clone();
    let ifaceno = uaa.ifaceno as u8;
    let name = {
        let n = xname.iter().position(|&b| b == 0).unwrap_or(xname.len());
        core::str::from_utf8(&xname[..n]).unwrap_or("umass")
    };

    let quirk = umass_lookup(uaa.vendor as u16, uaa.product as u16);
    let mut proto = UmassProto {
        wire: UMASS_WPROTO_UNSPEC,
        cmd: UMASS_CPROTO_UNSPEC,
    };
    let (mut quirks, mut busquirks) = (0, 0);
    if let Some(quirk) = quirk {
        proto = UmassProto {
            wire: quirk.uq_wire,
            cmd: quirk.uq_cmd,
        };
        quirks = quirk.uq_flags;
        busquirks = quirk.uq_busquirks;

        if let Some(fixup) = quirk.uq_fixup {
            fixup(&udev, &iface, &mut proto);
        }
    }

    let id = usbd_get_interface_descriptor(&iface)?;

    if proto.wire == UMASS_WPROTO_UNSPEC {
        proto.wire = match id.bInterfaceProtocol {
            UIPROTO_MASS_CBI => UMASS_WPROTO_CBI,
            UIPROTO_MASS_CBI_I => UMASS_WPROTO_CBI_I,
            UIPROTO_MASS_BBB | UIPROTO_MASS_BBB_OLD => UMASS_WPROTO_BBB,
            // Unsupported wire protocol.
            _ => return None,
        };
    }

    if proto.cmd == UMASS_CPROTO_UNSPEC {
        proto.cmd = match id.bInterfaceSubClass {
            UISUBCLASS_SCSI => UMASS_CPROTO_SCSI,
            UISUBCLASS_UFI => UMASS_CPROTO_UFI,
            UISUBCLASS_SFF8020I | UISUBCLASS_SFF8070I | UISUBCLASS_QIC157 => UMASS_CPROTO_ATAPI,
            UISUBCLASS_RBC => UMASS_CPROTO_RBC,
            // Unsupported command protocol.
            _ => return None,
        };
    }

    let s_wire = match proto.wire {
        UMASS_WPROTO_CBI => "CBI",
        UMASS_WPROTO_CBI_I => "CBI with CCI",
        UMASS_WPROTO_BBB => "Bulk-Only",
        _ => "unknown",
    };

    let s_command = match proto.cmd {
        UMASS_CPROTO_RBC => "RBC",
        UMASS_CPROTO_SCSI => "SCSI",
        UMASS_CPROTO_UFI => "UFI",
        UMASS_CPROTO_ATAPI => "ATAPI",
        UMASS_CPROTO_ISD_ATA => "ISD-ATA",
        _ => "unknown",
    };

    printf(format_args!("{name}: using {s_command} over {s_wire}\n"));

    if let Some(init) = quirk.and_then(|q| q.uq_init)
        && init(&udev, &iface, ifaceno).is_err()
    {
        umass_disco(&udev, &[], &[]);
        return None;
    }

    // In addition to the Control endpoint the following endpoints are required:
    // a) bulk-in endpoint.
    // b) bulk-out endpoint.
    // and for Control/Bulk/Interrupt with CCI (CBI_I)
    // c) intr-in
    //
    // The endpoint addresses are not fixed, so we have to read them from the device
    // descriptors of the current interface.
    let mut epaddr = [0u8; UMASS_NEP];
    for i in 0..id.bNumEndpoints {
        let Some(ed) = usbd_interface2endpoint_descriptor(&iface, i) else {
            printf(format_args!("{name}: could not read endpoint descriptor\n"));
            return None;
        };
        let dir = ue_get_dir(ed.bEndpointAddress);
        let xfertype = ue_get_xfertype(ed.bmAttributes);
        if dir == UE_DIR_IN && xfertype == UE_BULK {
            epaddr[UMASS_BULKIN] = ed.bEndpointAddress;
        } else if dir == UE_DIR_OUT && xfertype == UE_BULK {
            epaddr[UMASS_BULKOUT] = ed.bEndpointAddress;
        } else if proto.wire == UMASS_WPROTO_CBI_I && dir == UE_DIR_IN && xfertype == UE_INTERRUPT {
            epaddr[UMASS_INTRIN] = ed.bEndpointAddress;
        }
    }

    // check whether we found all the endpoints we need
    if epaddr[UMASS_BULKIN] == 0
        || epaddr[UMASS_BULKOUT] == 0
        || (proto.wire == UMASS_WPROTO_CBI_I && epaddr[UMASS_INTRIN] == 0)
    {
        return None;
    }

    // Get the maximum LUN supported by the device.
    let maxlun = if proto.wire == UMASS_WPROTO_BBB {
        umass_bbb_get_max_lun(&udev, ifaceno)
    } else {
        0
    };

    // Open the bulk-in and -out pipe, and the intr-in pipe if the protocol is CBI with CCI.
    // Note: early versions of the Zip drive do have an interrupt pipe, but this pipe is
    // unused.
    //
    // We do not open the interrupt pipe as an interrupt pipe, but as a normal bulk endpoint.
    // We send an IN transfer down the wire at the appropriate time, because we know exactly
    // when to expect data on that endpoint. This saves bandwidth, but more important, makes
    // the code for handling the data on that endpoint simpler. No data arriving
    // concurrently.
    let mut pipes: [Option<PipeRef>; UMASS_NEP] = [None, None, None];
    let mut order = [UMASS_BULKOUT, UMASS_BULKIN, UMASS_INTRIN].as_slice();
    if proto.wire != UMASS_WPROTO_CBI_I {
        order = &order[..2];
    }
    for &ep in order {
        let Ok(p) = usbd_open_pipe(&iface, epaddr[ep], USBD_EXCLUSIVE_USE) else {
            umass_disco(&udev, &pipes, &[]);
            return None;
        };
        pipes[ep] = Some(p);
    }

    // request a sufficient number of xfer handles
    let mut xfers: [Option<XferRef>; XFER_NR] = Default::default();
    for slot in &mut xfers {
        *slot = usbd_alloc_xfer(&udev);
        if slot.is_none() {
            umass_disco(&udev, &pipes, &xfers);
            return None;
        }
    }

    // Allocate buffer for data transfer (it's huge), and the bounce of the data the kernel
    // has only as an address.
    let methods: &'static dyn UmassWire = match proto.wire {
        UMASS_WPROTO_BBB => &UMASS_BBB_METHODS,
        _ => &UMASS_CBI_METHODS,
    };
    let data = xfers[XFER_BBB_DATA].as_ref();
    let bounce = MArray::new(M_USBDEV, M_WAITOK, UMASS_MAX_TRANSFER_SIZE, |_| 0u8);
    let (Some(data), Some(bounce)) = (data, bounce) else {
        umass_disco(&udev, &pipes, &xfers);
        return None;
    };
    if usbd_alloc_buffer(data, UMASS_MAX_TRANSFER_SIZE as u32).is_err() {
        umass_disco(&udev, &pipes, &xfers);
        return None;
    }

    let core = UmassSoftc {
        xname: *xname,
        udev: udev.clone(),
        iface,
        ifaceno,
        epaddr,
        pipes: pipes.clone(),
        xfers: xfers.clone(),
        methods,
        wire: proto.wire,
        cmd: proto.cmd,
        busquirks,
        maxlun,
        bounce: Mutexed::new(IPL_SOFTUSB, bounce),
        st: Mutexed::new(IPL_SOFTUSB, UmassState::new(quirks)),
    };
    let core = MArc::new(M_USBDEV, M_WAITOK, core);
    if core.is_none() {
        umass_disco(&udev, &pipes, &xfers);
    }
    core
}

/// `umass_detach`: the pipes aborted, the attach waited for, a parked command ended
/// `STATUS_WIRE_FAILED` (once: it is taken), the SCSI bus detached, the pipes and transfers
/// given back.
pub fn umass_detach(dev: &DevRef, sc: &UmassUnit, flags: i32) -> Result<(), Errno> {
    let Some(core) = sc.core.get() else {
        // The attach stopped before the softc: what it made is given back already.
        return Ok(());
    };

    // Abort the pipes to wake up any waiting processes.
    for p in core.pipes.iter().flatten() {
        usbd_abort_pipe(p);
    }

    // Do we really need reference counting?  Perhaps in ioctl()
    let wait = {
        let mut g = core.st.lock();
        g.refcnt -= 1;
        g.refcnt >= 0
    };
    if wait {
        #[cfg(feature = "diagnostic")]
        printf(format_args!("{}: waiting for refcnt\n", core.xname()));
        // Wait for processes to go away: the attach's `config_found` wakes us, both under
        // the kernel lock, which the sleep alone releases.
        usb_detach_wait(dev);
    }

    umass_detach_cmd(core);

    umass_scsi_detach(core, flags)?;

    umass_disco(&core.udev, &core.pipes, &core.xfers);

    Ok(())
}

/// The detach's "free the buffers via callback": a command still running ends
/// `STATUS_WIRE_FAILED` with all its data as residue, exactly once (it is taken).
pub fn umass_detach_cmd(sc: &MArc<UmassSoftc>) {
    let ended = {
        let mut g = sc.st.lock();
        if g.tstate != TSTATE_IDLE && g.parked.is_some() {
            g.tstate = TSTATE_IDLE;
            g.parked.take().map(|c| (c, g.datalen, g.copy_len))
        } else {
            None
        }
    };
    if let Some((c, datalen, copy)) = ended {
        umass_end(sc, c, datalen, STATUS_WIRE_FAILED, copy);
    }
}

/// `umass_disco`: closes the pipes and frees the transfers given (those the attach made so
/// far, or the softc's).
pub fn umass_disco(udev: &DeviceRef, pipes: &[Option<PipeRef>], xfers: &[Option<XferRef>]) {
    // Remove all the pipes.
    for p in pipes.iter().flatten() {
        let _ = usbd_close_pipe(p.clone());
    }

    // Make sure there is no stuck control transfer left.
    if let Some(p) = udev.default_pipe() {
        usbd_abort_pipe(&p);
    }

    // Free the xfers (their `priv`, the softc, forgotten with them).
    for x in xfers.iter().flatten() {
        usbd_free_xfer(x.clone());
    }
}

/*
 * Generic functions to handle transfers
 */

/// `umass_polled_transfer`: runs `xfer` while the bus polls; a transfer started from a
/// callback meanwhile is kept and run after the current one completes. This converts the
/// recursive calls into the `umass_*_state` callbacks into iteration, preventing us from
/// running out of stack under error conditions.
pub fn umass_polled_transfer(sc: &UmassSoftc, xfer: &XferRef) -> UsbdStatus {
    if usbd_is_dying(&sc.udev) {
        return USBD_IOERROR;
    }

    {
        let mut g = sc.st.lock();
        // If a polled transfer is already in progress, preserve the new transfer and run it
        // after the running one completes.
        if g.polling_depth != 0 {
            if g.next_polled.is_some() {
                drop(g);
                kpanic(format_args!(
                    "{}: got polled xfer {:p}, but another already pending",
                    sc.xname(),
                    xfer.chan()
                ));
            }
            g.next_polled = Some(xfer.clone());
            return USBD_IN_PROGRESS;
        }
        g.polling_depth += 1;
    }

    let mut xfer = xfer.clone();
    loop {
        // start_next_xfer:
        let err = usbd_transfer(&xfer);
        let mut g = sc.st.lock();
        if let Some(next) = g.next_polled.take() {
            xfer = next;
            continue;
        }
        g.polling_depth -= 1;
        if err.is_err() && err != USBD_IN_PROGRESS {
            return err;
        }
        return USBD_NORMAL_COMPLETION;
    }
}

/// `umass_setup_transfer`: sets up the transfer of `s` on `pipe` with the state machine as
/// callback, writes the bytes it sends and starts it.
pub fn umass_setup_transfer(sc: &MArc<UmassSoftc>, pipe: &PipeRef, s: &Submit) -> UsbdStatus {
    if usbd_is_dying(&sc.udev) {
        return USBD_IOERROR;
    }

    // Initialise a USB transfer and then schedule it
    let xfer = sc.xfer(s.xfer);
    let priv_ = Some(MArc::erase(sc.clone()));
    usbd_setup_xfer(
        xfer,
        pipe,
        priv_,
        s.len,
        s.flags,
        s.timeout,
        Some(umass_xfer_cb),
    );
    umass_start_xfer(sc, xfer, s)
}

/// `umass_setup_ctrl_transfer`: sets up the transfer of `s` as its control request on the
/// default pipe with the state machine as callback, writes the bytes it sends and starts
/// it.
pub fn umass_setup_ctrl_transfer(sc: &MArc<UmassSoftc>, s: &Submit) -> UsbdStatus {
    if usbd_is_dying(&sc.udev) {
        return USBD_IOERROR;
    }

    // Initialise a USB control transfer and then schedule it
    let xfer = sc.xfer(s.xfer);
    let priv_ = Some(MArc::erase(sc.clone()));
    usbd_setup_default_xfer(
        xfer,
        &sc.udev,
        priv_,
        USBD_DEFAULT_TIMEOUT,
        &s.req,
        s.len,
        s.flags,
        Some(umass_xfer_cb),
    );
    // do not reset on failure, as this would make us loop
    umass_start_xfer(sc, xfer, s)
}

/// The end shared by the two setups: the bytes sent written, the transfer started (polled
/// when the bus polls); `USBD_IN_PROGRESS` is success.
fn umass_start_xfer(sc: &UmassSoftc, xfer: &XferRef, s: &Submit) -> UsbdStatus {
    if s.out_len > 0
        && let Err(e) = usbd_xfer_copy_in(xfer, 0, &s.out[..s.out_len])
    {
        return e;
    }
    let err = if sc.udev.bus().use_polling.get() != 0 {
        umass_polled_transfer(sc, xfer)
    } else {
        usbd_transfer(xfer)
    };
    if err.is_err() && err != USBD_IN_PROGRESS {
        return err;
    }

    USBD_NORMAL_COMPLETION
}

/// `umass_adjust_transfer`: the command protocols' changes to the command block (12-byte
/// commands; UFI's shorter INQUIRY, MODE SENSE and REQUEST SENSE data), on the state of a
/// softc of command protocol `cmd`.
pub fn umass_adjust_transfer(cmd: u8, st: &mut UmassState) {
    const INQUIRY_MAX: u32 = (SID_SCSI2_HDRLEN + SID_SCSI2_ALEN) as u32;
    match cmd {
        UMASS_CPROTO_UFI => {
            st.cbw.bCDBLength = UFI_COMMAND_LENGTH;
            // Adjust the length field in certain scsi commands.
            match st.cbw.CBWCDB[0] {
                INQUIRY if st.datalen > INQUIRY_MAX => {
                    st.datalen = INQUIRY_MAX;
                    st.cbw.CBWCDB[4] = INQUIRY_MAX as u8;
                }
                MODE_SENSE_BIG if st.datalen > 8 => {
                    st.datalen = 8;
                    st.cbw.CBWCDB[7] = 0;
                    st.cbw.CBWCDB[8] = 8;
                }
                REQUEST_SENSE if st.datalen > 18 => {
                    st.datalen = 18;
                    st.cbw.CBWCDB[4] = 18;
                }
                _ => {}
            }
        }
        UMASS_CPROTO_ATAPI => st.cbw.bCDBLength = UFI_COMMAND_LENGTH,
        _ => {}
    }
}

/// `umass_clear_endpoint_stall`: the request that clears the halt of endpoint `endpt`
/// (`UMASS_BULKIN`, ...) with transfer `xfer`, its toggle cleared first; its failure is
/// ignored.
pub fn umass_clear_endpoint_stall(
    sc: &UmassSoftc,
    st: &UmassState,
    endpt: usize,
    xfer: usize,
) -> Step {
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_ENDPOINT,
        bRequest: UR_CLEAR_FEATURE,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, UF_ENDPOINT_HALT);
    usetw(&mut req.wIndex, u16::from(sc.epaddr[endpt]));
    usetw(&mut req.wLength, 0);
    let mut s = Submit::ctrl(st, req, xfer, &[]);
    s.toggle = Some(endpt);
    Step::Quiet(s)
}

/// The data phase of a command (`TSTATE_*_DATA`) on transfer `xfer`: IN on the bulk-in
/// endpoint (short transfers allowed), OUT on the bulk-out one (a fixed length; its bytes
/// copied by `wire_xfer`).
fn umass_start_data(st: &UmassState, xfer: usize) -> Step {
    if st.dir == DIR_IN {
        Step::Start(Submit::bulk(
            st,
            UMASS_BULKIN,
            xfer,
            st.datalen,
            USBD_SHORT_XFER_OK,
        ))
    } else {
        Step::Start(Submit::bulk(st, UMASS_BULKOUT, xfer, st.datalen, 0))
    }
}

/// The start shared by the two protocols' `wire_xfer`: the command parked with its state
/// (`transfer_dir`, `transfer_datalen`, `transfer_status`, `timeout`), an OUT command's data
/// copied first. The command back when the device is dying (the C's `polled_xfer_status =
/// USBD_IOERROR` kept) or its data cannot be read.
fn umass_xfer_start(sc: &UmassSoftc, datalen: u32, dir: i32, c: &Cmd) -> Result<(), ()> {
    if usbd_is_dying(&sc.udev) {
        sc.st.lock().polled = USBD_IOERROR;
        return Err(());
    }
    if dir == DIR_OUT && datalen > 0 && !umass_copy_to_dma(sc, &c.xs, datalen as usize) {
        return Err(());
    }
    Ok(())
}

/// The state set for a new command and the command parked (a running one is a panic: one
/// opening).
fn umass_park(sc: &UmassSoftc, st: &mut UmassState, datalen: u32, dir: i32, timeout: u32, c: Cmd) {
    if st.parked.is_some() {
        kpanic(format_args!("{}: a command is already running", sc.xname()));
    }
    // Be a little generous.
    st.timeout = timeout.wrapping_add(USBD_DEFAULT_TIMEOUT);
    // store the details for the data transfer phase
    st.dir = dir;
    st.datalen = datalen;
    st.actlen = 0;
    st.copy_len = 0;
    st.status = STATUS_CMD_OK;
    st.parked = Some(c);
}

/*
 * Bulk protocol specific functions
 */

/// `umass_bbb_reset`: Bulk-Only reset recovery, ending with `status`.
pub fn umass_bbb_reset(sc: &UmassSoftc, st: &mut UmassState, status: i32) -> Step {
    if usbd_is_dying(&sc.udev) {
        return Step::Idle;
    }

    // Reset recovery (5.3.4 in Universal Serial Bus Mass Storage Class)
    //
    // For Reset Recovery the host shall issue in the following order:
    // a) a Bulk-Only Mass Storage Reset
    // b) a Clear Feature HALT to the Bulk-In endpoint
    // c) a Clear Feature HALT to the Bulk-Out endpoint
    //
    // This is done in 3 steps, states:
    // TSTATE_BBB_RESET1
    // TSTATE_BBB_RESET2
    // TSTATE_BBB_RESET3
    //
    // If the reset doesn't succeed, the device should be port reset.

    st.tstate = TSTATE_BBB_RESET1;
    st.status = status;

    // reset is a class specific interface write
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_CLASS_INTERFACE,
        bRequest: UR_BBB_RESET,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, 0);
    usetw(&mut req.wIndex, u16::from(sc.ifaceno));
    usetw(&mut req.wLength, 0);
    Step::Quiet(Submit::ctrl(st, req, XFER_BBB_RESET1, &[]))
}

/// `umass_bbb_transfer`: a Bulk-Only command.
///
/// Do a Bulk-Only transfer with `cmd`, possibly a data phase of `datalen` bytes from/to the
/// device and finally a csw read phase. If the data direction was inbound a maximum of
/// `datalen` bytes is stored in the command's buffer. It initialises the transfer and lets
/// the state machine in `umass_bbb_state` handle the completion, through the states
/// `TSTATE_BBB_COMMAND` -> `TSTATE_BBB_DATA` -> `TSTATE_BBB_STATUS1` (->
/// `TSTATE_BBB_STATUS2`) -> `TSTATE_IDLE`; an error in any of them invokes
/// `umass_bbb_reset`.
#[allow(clippy::too_many_arguments, reason = "the C's wire_xfer")]
pub fn umass_bbb_transfer(
    sc: &MArc<UmassSoftc>,
    lun: u8,
    cmd: &[u8],
    datalen: u32,
    dir: i32,
    timeout: u32,
    c: Cmd,
) -> Result<(), Cmd> {
    if umass_xfer_start(sc, datalen, dir, &c).is_err() {
        return Err(c);
    }

    // dCBWDataTransferLength (datalen): the number of bytes of data that the host intends
    // to transfer on the IN or OUT Bulk endpoint (as indicated by the Direction bit) during
    // the execution of this command; 0: no data, whatever the Direction bit says.
    // dCBWFlags (dir): bit 7 Direction (ignored if dCBWDataTransferLength is zero): 0 =
    // data Out from host to device, 1 = data In from device to host.
    let step = {
        let mut g = sc.st.lock();
        let st = &mut *g;
        // Fill in the Command Block Wrapper
        let cmdlen = cmd.len().min(CBWCDBLENGTH);
        let mut cbw = UmassBbbCbw::default();
        usetdw(&mut cbw.dCBWSignature, CBWSIGNATURE);
        usetdw(&mut cbw.dCBWTag, DCBWTAG.fetch_add(1, Ordering::Relaxed));
        usetdw(&mut cbw.dCBWDataTransferLength, datalen);
        // DIR_NONE is treated as DIR_OUT (0x00)
        cbw.bCBWFlags = if dir == DIR_IN {
            CBWFLAGS_IN
        } else {
            CBWFLAGS_OUT
        };
        cbw.bCBWLUN = lun;
        cbw.bCDBLength = cmdlen as u8;
        cbw.CBWCDB[..cmdlen].copy_from_slice(&cmd[..cmdlen]);
        st.cbw = cbw;

        umass_park(sc, st, datalen, dir, timeout, c);

        // move from idle to the command state
        st.tstate = TSTATE_BBB_COMMAND;

        // Send the CBW from host to device via bulk-out endpoint.
        umass_adjust_transfer(sc.cmd, st);
        let mut s = Submit::bulk(st, UMASS_BULKOUT, XFER_BBB_CBW, UMASS_BBB_CBW_SIZE, 0);
        s.set_out(bytes_of(core::slice::from_ref(&st.cbw)));
        s
    };
    let err = umass_submit(sc, &step);
    if err.is_err() {
        let r = umass_bbb_reset(sc, &mut sc.st.lock(), STATUS_WIRE_FAILED);
        umass_run(sc, r, umass_bbb_reset);
    }

    if sc.udev.bus().use_polling.get() != 0 {
        sc.st.lock().polled = err;
    }
    Ok(())
}

/// `umass_bbb_state`: the Bulk-Only state machine, every Bulk-Only transfer's callback.
///
/// It steps through the states given in Annex A of the Bulk-Only specification. Each state
/// first does the error handling of the previous transfer and then prepares the next
/// transfer; each transfer is done asynchronously, so after it is submitted the state
/// returns.
pub fn umass_bbb_state(sc: &MArc<UmassSoftc>, xfer: &XferRef, err: UsbdStatus) {
    if usbd_is_dying(&sc.udev) {
        return;
    }

    let step = {
        let mut g = sc.st.lock();
        let st = &mut *g;
        if umass_f3() {
            st.polled = err;
        }
        umass_bbb_step(sc, st, xfer, err)
    };
    umass_run(sc, step, umass_bbb_reset);
}

/// One step of `umass_bbb_state`, under the state's lock: the C's `switch` on
/// `transfer_state`, whose cases fall through.
fn umass_bbb_step(sc: &UmassSoftc, st: &mut UmassState, xfer: &XferRef, err: UsbdStatus) -> Step {
    let mut case = st.tstate;
    loop {
        match case {
            /* Bulk Transfer */
            TSTATE_BBB_COMMAND => {
                // Command transport phase, error handling
                if err.is_err() {
                    // If the device detects that the CBW is invalid, then the device may
                    // STALL both bulk endpoints and require a Bulk-Reset
                    return umass_bbb_reset(sc, st, STATUS_WIRE_FAILED);
                }

                // Data transport phase, setup transfer
                st.tstate = TSTATE_BBB_DATA;
                if st.dir == DIR_IN || st.dir == DIR_OUT {
                    return umass_start_data(st, XFER_BBB_DATA);
                }
                // no data phase: FALLTHROUGH, err == 0
                case = TSTATE_BBB_DATA;
            }
            TSTATE_BBB_DATA => {
                // Command transport phase error handling (ignored if no data phase
                // (fallthrough from previous state))
                if st.dir != DIR_NONE {
                    // retrieve the length of the transfer that was done
                    st.actlen = xfer.actlen.get();

                    if err.is_err() {
                        if err == USBD_STALLED {
                            st.tstate = TSTATE_BBB_DCLEAR;
                            let endpt = if st.dir == DIR_IN {
                                UMASS_BULKIN
                            } else {
                                UMASS_BULKOUT
                            };
                            return umass_clear_endpoint_stall(sc, st, endpt, XFER_BBB_DCLEAR);
                        }
                        // Unless the error is a pipe stall the error is fatal.
                        return umass_bbb_reset(sc, st, STATUS_WIRE_FAILED);
                    }
                }

                // FALLTHROUGH, err == 0 (no data phase or successful)
                case = TSTATE_BBB_DCLEAR;
            }
            TSTATE_BBB_DCLEAR => {
                // stall clear after data phase: FALLTHROUGH
                case = TSTATE_BBB_SCLEAR;
            }
            TSTATE_BBB_SCLEAR => {
                // stall clear after status phase

                // Reading of CSW after bulk stall condition in data phase (TSTATE_BBB_DATA2)
                // or bulk-in stall condition after reading CSW (TSTATE_BBB_SCLEAR). In the
                // case of no data phase or successful data phase, err == 0 and the
                // following if block is passed.
                if err.is_err() {
                    // should not occur
                    return umass_bbb_reset(sc, st, STATUS_WIRE_FAILED);
                }

                // Status transport phase, setup transfer
                let next = if st.tstate == TSTATE_BBB_COMMAND
                    || st.tstate == TSTATE_BBB_DATA
                    || st.tstate == TSTATE_BBB_DCLEAR
                {
                    // After no data phase, successful data phase and after clearing
                    // bulk-in/-out stall condition
                    st.tstate = TSTATE_BBB_STATUS1;
                    XFER_BBB_CSW1
                } else {
                    // After first attempt of fetching CSW
                    st.tstate = TSTATE_BBB_STATUS2;
                    XFER_BBB_CSW2
                };

                // Read the Command Status Wrapper via bulk-in endpoint.
                return Step::Start(Submit::bulk(st, UMASS_BULKIN, next, UMASS_BBB_CSW_SIZE, 0));
            }
            TSTATE_BBB_STATUS1 | TSTATE_BBB_STATUS2 => {
                // first attempt, second attempt
                return umass_bbb_status(sc, st, xfer, err);
            }

            /* Bulk Reset */
            TSTATE_BBB_RESET1 => {
                // (UMASS_DEBUG: "BBB reset failed" on err)
                st.tstate = TSTATE_BBB_RESET2;
                return umass_clear_endpoint_stall(sc, st, UMASS_BULKIN, XFER_BBB_RESET2);
            }
            TSTATE_BBB_RESET2 => {
                // (UMASS_DEBUG: "BBB bulk-in clear stall failed" on err, should not occur)
                // no error recovery, otherwise we end up in a loop
                st.tstate = TSTATE_BBB_RESET3;
                return umass_clear_endpoint_stall(sc, st, UMASS_BULKOUT, XFER_BBB_RESET3);
            }
            TSTATE_BBB_RESET3 => {
                // (UMASS_DEBUG: "BBB bulk-out clear stall failed" on err, should not occur)
                // no error recovery, otherwise we end up in a loop
                st.tstate = TSTATE_IDLE;
                return umass_done(st, st.datalen, st.status);
            }

            /* Default */
            state => kpanic(format_args!("{}: Unknown state {}", sc.xname(), state)),
        }
    }
}

/// The command taken to end it with `residue` and `status` (and the bytes its protocol
/// decided to copy); nothing when none is parked (a reset of no command).
fn umass_done(st: &mut UmassState, residue: u32, status: i32) -> Step {
    match st.parked.take() {
        Some(c) => Step::Done {
            c,
            residue,
            status,
            copy: st.copy_len,
        },
        None => Step::Idle,
    }
}

/// The `TSTATE_BBB_STATUS1`/`TSTATE_BBB_STATUS2` case of `umass_bbb_state`: checks the CSW
/// and ends the command.
fn umass_bbb_status(sc: &UmassSoftc, st: &mut UmassState, xfer: &XferRef, err: UsbdStatus) -> Step {
    // Status transfer, error handling
    if err.is_err() {
        // If this was the first attempt at fetching the CSW retry it, otherwise fail.
        if st.tstate == TSTATE_BBB_STATUS1 {
            st.tstate = TSTATE_BBB_SCLEAR;
            return umass_clear_endpoint_stall(sc, st, UMASS_BULKIN, XFER_BBB_SCLEAR);
        }
        return umass_bbb_reset(sc, st, STATUS_WIRE_FAILED);
    }

    let mut raw = [0u8; UMASS_BBB_CSW_SIZE as usize];
    usbd_xfer_copy_out(xfer, 0, &mut raw);
    let Some(mut csw) = pod_from_bytes::<UmassBbbCsw>(&raw) else {
        return umass_bbb_reset(sc, st, STATUS_WIRE_FAILED);
    };
    let cbw = st.cbw;

    // Translate weird command-status signatures.
    if st.quirks & UMASS_QUIRK_WRONG_CSWSIG != 0
        && ugetdw(csw.dCSWSignature) == CSWSIGNATURE_OLYMPUS_C1
    {
        usetdw(&mut csw.dCSWSignature, CSWSIGNATURE);
    }

    // Translate invalid command-status tags
    if st.quirks & UMASS_QUIRK_WRONG_CSWTAG != 0 {
        csw.dCSWTag = cbw.dCBWTag;
    }

    // Check CSW and handle any error
    let residue = ugetdw(csw.dCSWDataResidue);
    if ugetdw(csw.dCSWSignature) != CSWSIGNATURE {
        // Invalid CSW: Wrong signature or wrong tag might indicate that the device is
        // confused -> reset it.
        printf(format_args!(
            "{}: Invalid CSW: sig 0x{:08x} should be 0x{:08x}\n",
            sc.xname(),
            ugetdw(csw.dCSWSignature),
            CSWSIGNATURE
        ));
        umass_bbb_reset(sc, st, STATUS_WIRE_FAILED)
    } else if ugetdw(csw.dCSWTag) != ugetdw(cbw.dCBWTag) {
        printf(format_args!(
            "{}: Invalid CSW: tag {} should be {}\n",
            sc.xname(),
            ugetdw(csw.dCSWTag) as i32,
            ugetdw(cbw.dCBWTag) as i32
        ));
        umass_bbb_reset(sc, st, STATUS_WIRE_FAILED)
    // CSW is valid here
    } else if csw.bCSWStatus > CSWSTATUS_PHASE {
        printf(format_args!(
            "{}: Invalid CSW: status {} > {}\n",
            sc.xname(),
            csw.bCSWStatus,
            CSWSTATUS_PHASE
        ));
        umass_bbb_reset(sc, st, STATUS_WIRE_FAILED)
    } else if csw.bCSWStatus == CSWSTATUS_PHASE {
        printf(format_args!(
            "{}: Phase Error, residue = {}\n",
            sc.xname(),
            residue as i32
        ));
        umass_bbb_reset(sc, st, STATUS_WIRE_FAILED)
    } else if st.actlen > st.datalen {
        // Buffer overrun! Don't let this go by unnoticed
        kpanic(format_args!(
            "{}: transferred {} bytes instead of {} bytes",
            sc.xname(),
            st.actlen,
            st.datalen
        ));
    } else if csw.bCSWStatus == CSWSTATUS_FAILED {
        // SCSI command failed but transfer was successful
        st.tstate = TSTATE_IDLE;
        umass_done(st, residue.min(st.datalen), STATUS_CMD_FAILED)
    } else {
        // success
        st.tstate = TSTATE_IDLE;
        let mut residue = residue;
        if st.dir == DIR_IN {
            if residue == st.datalen {
                if cbw.CBWCDB[0] == INQUIRY {
                    st.quirks |= UMASS_QUIRK_IGNORE_RESIDUE;
                }
                if st.quirks & UMASS_QUIRK_IGNORE_RESIDUE != 0 {
                    residue = 0;
                }
            }
            st.copy_len = umass_copy_len(st.datalen, residue, st.actlen);
            // Bug B2: the residue reported is what was not copied, so the command's bytes
            // past the copy never pass for the device's.
            residue = st.datalen - st.copy_len;
        }
        umass_done(st, residue.min(st.datalen), STATUS_CMD_OK)
    }
}

impl UmassWire for UmassBbb {
    fn xfer(
        &self,
        sc: &MArc<UmassSoftc>,
        lun: u8,
        cdb: &[u8],
        datalen: u32,
        dir: i32,
        timeout: u32,
        c: Cmd,
    ) -> Result<(), Cmd> {
        umass_bbb_transfer(sc, lun, cdb, datalen, dir, timeout, c)
    }

    fn state(&self, sc: &MArc<UmassSoftc>, xfer: &XferRef, err: UsbdStatus) {
        umass_bbb_state(sc, xfer, err);
    }
}

/*
 * Command/Bulk/Interrupt (CBI) specific functions
 */

/// `umass_cbi_adsc`: the Accept Device-Specific Command request carrying `cmd`, on transfer
/// `xfer`.
pub fn umass_cbi_adsc(sc: &UmassSoftc, st: &UmassState, cmd: &[u8], xfer: usize) -> Submit {
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_WRITE_CLASS_INTERFACE,
        bRequest: UR_CBI_ADSC,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, 0);
    usetw(&mut req.wIndex, u16::from(sc.ifaceno));
    usetw(&mut req.wLength, cmd.len() as u16);
    Submit::ctrl(st, req, xfer, cmd)
}

/// `umass_cbi_reset`: the Command Block Reset Protocol, ending with `status`.
pub fn umass_cbi_reset(sc: &UmassSoftc, st: &mut UmassState, status: i32) -> Step {
    if usbd_is_dying(&sc.udev) {
        return Step::Idle;
    }

    // Command Block Reset Protocol
    //
    // First send a reset request to the device. Then clear any possibly stalled bulk
    // endpoints.
    //
    // This is done in 3 steps, states:
    // TSTATE_CBI_RESET1
    // TSTATE_CBI_RESET2
    // TSTATE_CBI_RESET3
    //
    // If the reset doesn't succeed, the device should be port reset.

    st.tstate = TSTATE_CBI_RESET1;
    st.status = status;

    // The 0x1d code is the SEND DIAGNOSTIC command. To distinguish between the two the last
    // 10 bytes of the cbl is filled with 0xff (section 2.2 of the CBI spec).
    let mut cbl: UmassCbiCbl = [0; 16];
    cbl[0] = 0x1d; // Command Block Reset
    cbl[1] = 0x04;
    cbl[2..SEND_DIAGNOSTIC_CMDLEN].fill(0xff);

    // XXX if the command fails we should reset the port on the bub
    Step::Quiet(umass_cbi_adsc(
        sc,
        st,
        &cbl[..SEND_DIAGNOSTIC_CMDLEN],
        XFER_CBI_RESET1,
    ))
}

/// `umass_cbi_transfer`: a CBI command: its command block sent on the control pipe, then
/// `umass_cbi_state` from `TSTATE_CBI_COMMAND`; an error in any state invokes
/// `umass_cbi_reset`.
#[allow(clippy::too_many_arguments, reason = "the C's wire_xfer")]
pub fn umass_cbi_transfer(
    sc: &MArc<UmassSoftc>,
    _lun: u8,
    cmd: &[u8],
    datalen: u32,
    dir: i32,
    timeout: u32,
    c: Cmd,
) -> Result<(), Cmd> {
    if umass_xfer_start(sc, datalen, dir, &c).is_err() {
        return Err(c);
    }

    let step = {
        let mut g = sc.st.lock();
        let st = &mut *g;
        umass_park(sc, st, datalen, dir, timeout, c);

        // move from idle to the command state
        st.tstate = TSTATE_CBI_COMMAND;

        // Send the Command Block from host to device via control endpoint.
        let cmdlen = cmd.len().min(CBWCDBLENGTH);
        st.cbw.bCDBLength = cmdlen as u8;
        st.cbw.CBWCDB = [0; CBWCDBLENGTH];
        st.cbw.CBWCDB[..cmdlen].copy_from_slice(&cmd[..cmdlen]);
        umass_adjust_transfer(sc.cmd, st);
        let cdb = st.cbw.CBWCDB;
        let n = usize::from(st.cbw.bCDBLength).min(CBWCDBLENGTH);
        umass_cbi_adsc(sc, st, &cdb[..n], XFER_CBI_CB)
    };
    let err = umass_submit(sc, &step);
    if err.is_err() {
        let r = umass_cbi_reset(sc, &mut sc.st.lock(), STATUS_WIRE_FAILED);
        umass_run(sc, r, umass_cbi_reset);
    }

    if sc.udev.bus().use_polling.get() != 0 {
        sc.st.lock().polled = err;
    }
    Ok(())
}

/// `umass_cbi_state`: the CBI state machine, every CBI transfer's callback.
pub fn umass_cbi_state(sc: &MArc<UmassSoftc>, xfer: &XferRef, err: UsbdStatus) {
    if usbd_is_dying(&sc.udev) {
        return;
    }

    let step = {
        let mut g = sc.st.lock();
        let st = &mut *g;
        if umass_f3() {
            st.polled = err;
        }
        umass_cbi_step(sc, st, xfer, err)
    };
    umass_run(sc, step, umass_cbi_reset);
}

/// One step of `umass_cbi_state`, under the state's lock.
fn umass_cbi_step(sc: &UmassSoftc, st: &mut UmassState, xfer: &XferRef, err: UsbdStatus) -> Step {
    let mut case = st.tstate;
    loop {
        match case {
            /* CBI Transfer */
            TSTATE_CBI_COMMAND => {
                if err == USBD_STALLED {
                    // Status transport by control pipe (section 2.3.2.1). The command
                    // contained in the command block failed.
                    //
                    // The control pipe has already been unstalled by the USB stack.
                    // Section 2.4.3.1.1 states that the bulk in endpoints should not
                    // stalled at this point.
                    st.tstate = TSTATE_IDLE;
                    return umass_done(st, st.datalen, STATUS_CMD_FAILED);
                } else if err.is_err() {
                    return umass_cbi_reset(sc, st, STATUS_WIRE_FAILED);
                }

                // Data transport phase, setup transfer
                st.tstate = TSTATE_CBI_DATA;
                if st.dir == DIR_IN || st.dir == DIR_OUT {
                    return umass_start_data(st, XFER_CBI_DATA);
                }
                // no data phase: FALLTHROUGH, err == 0
                case = TSTATE_CBI_DATA;
            }
            TSTATE_CBI_DATA => {
                // Command transport phase error handling (ignored if no data phase
                // (fallthrough from previous state))
                if st.dir != DIR_NONE {
                    // retrieve the length of the transfer that was done
                    st.actlen = xfer.actlen.get();

                    if err.is_err() {
                        if err == USBD_STALLED {
                            st.tstate = TSTATE_CBI_DCLEAR;
                            let endpt = if st.dir == DIR_IN {
                                UMASS_BULKIN
                            } else {
                                UMASS_BULKOUT
                            };
                            return umass_clear_endpoint_stall(sc, st, endpt, XFER_CBI_DCLEAR);
                        }
                        // Unless the error is a pipe stall the error is fatal.
                        return umass_cbi_reset(sc, st, STATUS_WIRE_FAILED);
                    }
                }

                // The C copies an IN command's data here: what the data phase moved.
                if st.dir == DIR_IN {
                    st.copy_len = st.actlen.min(st.datalen);
                }

                // Status phase
                if sc.wire == UMASS_WPROTO_CBI_I {
                    st.tstate = TSTATE_CBI_STATUS;
                    // fixed length transfer
                    return Step::Start(Submit::bulk(
                        st,
                        UMASS_INTRIN,
                        XFER_CBI_STATUS,
                        size_of::<UmassCbiSbl>() as u32,
                        0,
                    ));
                }
                // No command completion interrupt. Request sense to get status of command.
                st.tstate = TSTATE_IDLE;
                let residue = st.datalen - st.actlen.min(st.datalen);
                return umass_done(st, residue, STATUS_CMD_UNKNOWN);
            }
            TSTATE_CBI_STATUS => {
                return umass_cbi_status(sc, st, xfer, err);
            }
            TSTATE_CBI_DCLEAR => {
                if err.is_err() {
                    // should not occur
                    printf(format_args!(
                        "{}: CBI bulk-in/out stall clear failed, {}\n",
                        sc.xname(),
                        usbd_errstr(err)
                    ));
                    return umass_cbi_reset(sc, st, STATUS_WIRE_FAILED);
                }
                st.tstate = TSTATE_IDLE;
                return umass_done(st, st.datalen, STATUS_CMD_FAILED);
            }
            TSTATE_CBI_SCLEAR => {
                if err.is_err() {
                    // should not occur
                    printf(format_args!(
                        "{}: CBI intr-in stall clear failed, {}\n",
                        sc.xname(),
                        usbd_errstr(err)
                    ));
                    return umass_cbi_reset(sc, st, STATUS_WIRE_FAILED);
                }
                st.tstate = TSTATE_IDLE;
                return umass_done(st, st.datalen, STATUS_CMD_FAILED);
            }

            /* CBI Reset */
            TSTATE_CBI_RESET1 => {
                if err.is_err() {
                    printf(format_args!(
                        "{}: CBI reset failed, {}\n",
                        sc.xname(),
                        usbd_errstr(err)
                    ));
                }

                st.tstate = TSTATE_CBI_RESET2;
                return umass_clear_endpoint_stall(sc, st, UMASS_BULKIN, XFER_CBI_RESET2);
            }
            TSTATE_CBI_RESET2 => {
                if err.is_err() {
                    // should not occur
                    printf(format_args!(
                        "{}: CBI bulk-in stall clear failed, {}\n",
                        sc.xname(),
                        usbd_errstr(err)
                    ));
                }
                // no error recovery, otherwise we end up in a loop

                st.tstate = TSTATE_CBI_RESET3;
                return umass_clear_endpoint_stall(sc, st, UMASS_BULKOUT, XFER_CBI_RESET3);
            }
            TSTATE_CBI_RESET3 => {
                if err.is_err() {
                    // should not occur
                    printf(format_args!(
                        "{}: CBI bulk-out stall clear failed, {}\n",
                        sc.xname(),
                        usbd_errstr(err)
                    ));
                }
                // no error recovery, otherwise we end up in a loop

                st.tstate = TSTATE_IDLE;
                return umass_done(st, st.datalen, st.status);
            }

            /* Default */
            state => kpanic(format_args!("{}: Unknown state {}", sc.xname(), state)),
        }
    }
}

/// The `TSTATE_CBI_STATUS` case of `umass_cbi_state`: dissects the interrupt status block
/// and ends the command.
fn umass_cbi_status(sc: &UmassSoftc, st: &mut UmassState, xfer: &XferRef, err: UsbdStatus) -> Step {
    if err.is_err() {
        // Status transport by interrupt pipe (section 2.3.2.2).
        if err == USBD_STALLED {
            st.tstate = TSTATE_CBI_SCLEAR;
            return umass_clear_endpoint_stall(sc, st, UMASS_INTRIN, XFER_CBI_SCLEAR);
        }
        return umass_cbi_reset(sc, st, STATUS_WIRE_FAILED);
    }

    // Dissect the information in the buffer
    let residue = st.datalen - st.actlen.min(st.datalen);
    let actlen = xfer.actlen.get();
    let mut raw = [0u8; 2];
    let sbl = if actlen == 2 && usbd_xfer_copy_out(xfer, 0, &mut raw) == 2 {
        UmassCbiSbl { bytes: raw }
    } else {
        // Bug B3: the C returns here and the command never ends.
        st.tstate = TSTATE_IDLE;
        return umass_done(st, residue, STATUS_WIRE_FAILED);
    };

    if sc.cmd == UMASS_CPROTO_UFI {
        // Section 3.4.3.1.3 specifies that the UFI command protocol returns an ASC and ASCQ
        // in the interrupt data block.
        let status = if (sbl.ufi_asc() == 0 && sbl.ufi_ascq() == 0) || st.sense {
            STATUS_CMD_OK
        } else {
            STATUS_CMD_FAILED
        };

        // No autosense, command successful
        st.tstate = TSTATE_IDLE;
        return umass_done(st, residue, status);
    }

    // Command Interrupt Data Block
    if sbl.common_type() != IDB_TYPE_CCI {
        // Bug B3: the C returns here and the command never ends.
        st.tstate = TSTATE_IDLE;
        return umass_done(st, residue, STATUS_WIRE_FAILED);
    }
    let status = match sbl.common_value() & IDB_VALUE_STATUS_MASK {
        IDB_VALUE_PASS => STATUS_CMD_OK,
        IDB_VALUE_FAIL | IDB_VALUE_PERSISTENT => STATUS_CMD_FAILED,
        // IDB_VALUE_PHASE and anything else
        _ => STATUS_WIRE_FAILED,
    };

    st.tstate = TSTATE_IDLE;
    umass_done(st, residue, status)
}

impl UmassWire for UmassCbi {
    fn xfer(
        &self,
        sc: &MArc<UmassSoftc>,
        lun: u8,
        cdb: &[u8],
        datalen: u32,
        dir: i32,
        timeout: u32,
        c: Cmd,
    ) -> Result<(), Cmd> {
        umass_cbi_transfer(sc, lun, cdb, datalen, dir, timeout, c)
    }

    fn state(&self, sc: &MArc<UmassSoftc>, xfer: &XferRef, err: UsbdStatus) {
        umass_cbi_state(sc, xfer, err);
    }
}

/// `umass_bbb_get_max_lun`: the Get Max LUN request; 0 when the device does not support
/// it, at most [`UMASS_MAXLUN`] (bug B4).
pub fn umass_bbb_get_max_lun(udev: &DeviceRef, ifaceno: u8) -> u8 {
    let mut buf = [0u8; 1];

    // The Get Max Lun command is a class-specific request.
    let mut req = UsbDeviceRequest {
        bmRequestType: UT_READ_CLASS_INTERFACE,
        bRequest: UR_BBB_GET_MAX_LUN,
        ..UsbDeviceRequest::default()
    };
    usetw(&mut req.wValue, 0);
    usetw(&mut req.wIndex, u16::from(ifaceno));
    usetw(&mut req.wLength, 1);

    let err = usbd_do_request_flags(
        udev,
        &req,
        &mut buf,
        USBD_SHORT_XFER_OK,
        None,
        USBD_DEFAULT_TIMEOUT,
    );

    match err {
        USBD_NORMAL_COMPLETION => buf[0].min(UMASS_MAXLUN),
        // XXX Should we port_reset the device?
        _ => 0,
    }
}
/// A umass softc over the fake controller, for the tests of `umass` and `umass_scsi`.
#[cfg(test)]
pub(crate) mod fake {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::cell::{Cell, RefCell};
    use std::sync::MutexGuard;

    use hal::mem::malloc::{M_WAITOK, MArc, MArray};
    use sysdefs::dev::usb::usb::{
        UDESC_CONFIG, UDESC_ENDPOINT, UDESC_INTERFACE, UE_BULK, UE_INTERRUPT, UICLASS_MASS,
        UIPROTO_MASS_BBB, UIPROTO_MASS_CBI_I, UISUBCLASS_SCSI, UISUBCLASS_UFI,
        UT_READ_CLASS_INTERFACE,
    };

    use super::umass_attach_wire;
    use crate::dev::device::M_DEVBUF;
    use crate::dev::scsi::scsi_all::ScsiGeneric;
    use crate::dev::scsi::scsi_base::scsi_xs_get;
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::scsi::scsiconf::{Done, LinkRef, SCSI_NOSLEEP, XsBox, XsData};
    use crate::dev::usb::umass_scsi::{UmassAdapter, UmassIo};
    use crate::dev::usb::umassvar::{UR_BBB_GET_MAX_LUN, UmassSoftc};
    use crate::dev::usb::usbdi::UsbAttachArg;
    use crate::dev::usb::usbdi::fake_hc::{Attached, FakeHc, attach_cdesc, serialize};

    std::thread_local! {
        /// Set: the C's order, where the states leave a polled command's status alone (bug
        /// B7) and a command `wire_xfer` gives back is lost (bug B8).
        pub(crate) static C_ORDER: Cell<bool> = const { Cell::new(false) };
        /// The transfers `scsi_done` handed back, in order.
        static DONE: RefCell<Vec<XsBox>> = const { RefCell::new(Vec::new()) };
        /// The transfers the C's order lost (bug B8), kept to be put back.
        static LOST: RefCell<Vec<XsBox>> = const { RefCell::new(Vec::new()) };
    }

    /// A Bulk-Only SCSI interface: bulk-in 0x81, bulk-out 0x02 (QEMU's usb-storage).
    #[rustfmt::skip]
    pub(crate) const BBB: [u8; 32] = [
        9, UDESC_CONFIG, 32, 0, 1, 1, 0, 0x80, 50,
        9, UDESC_INTERFACE, 0, 0, 2, UICLASS_MASS, UISUBCLASS_SCSI, UIPROTO_MASS_BBB, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 0x00, 0x02, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 0x00, 0x02, 0,
    ];

    /// A CBI with command completion interrupt UFI interface (a floppy drive): bulk-in 0x81,
    /// bulk-out 0x02, interrupt-in 0x83.
    #[rustfmt::skip]
    pub(crate) const CBI_I_UFI: [u8; 39] = [
        9, UDESC_CONFIG, 39, 0, 1, 1, 0, 0x80, 50,
        9, UDESC_INTERFACE, 0, 0, 3, UICLASS_MASS, UISUBCLASS_UFI, UIPROTO_MASS_CBI_I, 0,
        7, UDESC_ENDPOINT, 0x81, UE_BULK, 0x00, 0x02, 0,
        7, UDESC_ENDPOINT, 0x02, UE_BULK, 0x00, 0x02, 0,
        7, UDESC_ENDPOINT, 0x83, UE_INTERRUPT, 0x02, 0x00, 10,
    ];

    /// A softc attached over a device of a configuration descriptor, and a LUN 0 link on its
    /// adapter; the USB tests' turn.
    pub(crate) struct Fx {
        /// The USB tests' turn.
        pub _g: MutexGuard<'static, ()>,
        /// The controller.
        pub hc: &'static FakeHc,
        /// The device.
        pub a: Attached,
        /// The softc.
        pub sc: MArc<UmassSoftc>,
        /// LUN 0 on the adapter.
        pub link: LinkRef,
    }

    /// The attach argument of `a`'s interface 0 (QEMU's stick's ids).
    pub(crate) fn uaa(a: &Attached) -> UsbAttachArg {
        UsbAttachArg {
            port: 1,
            configno: 1,
            ifaceno: 0,
            vendor: 0x46f4,
            product: 0x0001,
            release: 0x0100,
            device: a.dev.clone(),
            iface: Some(a.iface.clone()),
            usegeneric: 0,
            config: None,
            cookie: 0,
        }
    }

    /// [`Fx`] over `cdesc`, its bus having `quirks`: control requests answered at once (Get
    /// Max LUN with `maxlun`, the others with no data), the bulk transfers held.
    pub(crate) fn fixture(cdesc: &[u8], maxlun: u8, quirks: u16) -> Fx {
        let g = serialize();
        let hc = FakeHc::make();
        hc.set_answer(Box::new(move |_, r| {
            if r.bmRequestType == UT_READ_CLASS_INTERFACE && r.bRequest == UR_BBB_GET_MAX_LUN {
                Ok(alloc::vec![maxlun])
            } else {
                Ok(Vec::new())
            }
        }));
        let a = attach_cdesc(hc, cdesc);
        let sc = umass_attach_wire(b"umass0\0\0\0\0\0\0\0\0\0\0", &uaa(&a)).expect("attached");
        let link = link_with(
            1,
            Some(Box::new(UmassIo(sc.clone()))),
            Box::new(UmassAdapter(sc.clone())),
            b"umass0",
            quirks,
        );
        Fx {
            _g: g,
            hc,
            a,
            sc,
            link,
        }
    }

    /// The transfers' `done`: kept for the test.
    fn record(xs: XsBox) {
        DONE.with(|d| d.borrow_mut().push(xs));
    }

    /// The transfers done so far, taken.
    pub(crate) fn done() -> Vec<XsBox> {
        DONE.with(|d| core::mem::take(&mut *d.borrow_mut()))
    }

    /// `xs` lost as the C loses it: never done (bug B8's replay).
    pub(crate) fn lose(xs: XsBox) {
        LOST.with(|l| l.borrow_mut().push(xs));
    }

    /// The transfers lost so far, taken.
    pub(crate) fn lost() -> Vec<XsBox> {
        LOST.with(|l| core::mem::take(&mut *l.borrow_mut()))
    }

    /// A transfer of `link` for `cdb` with `flags` and `datalen` bytes of the midlayer's own
    /// buffer.
    pub(crate) fn xfer(link: &LinkRef, cdb: &[u8], flags: i32, datalen: usize) -> XsBox {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a transfer");
        let mut g = ScsiGeneric {
            opcode: cdb[0],
            ..ScsiGeneric::default()
        };
        g.bytes[..cdb.len() - 1].copy_from_slice(&cdb[1..]);
        xs.cmd = g;
        xs.cmdlen = cdb.len();
        xs.flags |= flags;
        if datalen > 0 {
            xs.data =
                XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, datalen, |_| 0u8).expect("data"));
        }
        xs.datalen = datalen;
        xs.timeout = 10_000;
        xs.done = Done::Call(record);
        xs
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of umass(4) over the fake controller: the match and the attach (the max LUN
    // and its clamp, bug B4), a Bulk-Only command through CBW, data and CSW, a failed one
    // through its REQUEST SENSE, the polled path (bug B7 replayed in the C's order), CBI with
    // command completion interrupt (bug B3), a detach with a command in flight, the command
    // adjustments and the copy length (bugs B1, B2), data the kernel has only as an address
    // (the bounce, and its faults), the stall recoveries (DCLEAR, SCLEAR and the second CSW,
    // CBI's data stall), the residue quirk learnt from an INQUIRY, and a device that dies
    // before a REQUEST SENSE (bug B8, replayed in the C's order).

    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::slice;
    use std::{assert, assert_eq};

    use sysdefs::dev::usb::usb::ugetw;

    use super::fake::{BBB, C_ORDER, CBI_I_UFI, done, fixture, lost, uaa, xfer};
    use super::*;
    use crate::dev::scsi::scsi_all::TEST_UNIT_READY;
    use crate::dev::scsi::scsi_base::scsi_xs_put;
    use crate::dev::scsi::scsi_disk::{READ_10, WRITE_10};
    use crate::dev::scsi::scsiconf::{
        LinkRef, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_POLL, XS_DRIVER_STUFFUP, XS_NOERROR, XS_RESET,
        XS_SENSE, XsBox, XsData,
    };
    use crate::dev::usb::umass_scsi::umass_scsi_cmd;
    use crate::dev::usb::usbdi::fake_hc::{
        CDESC, Event, FakeHc, POLL, attach, attach_cdesc, serialize, take_log,
    };
    use crate::dev::usb::usbdi::{UMATCH_NONE, usbd_deactivate};

    /// A CSW for `tag` with `residue` and `status`.
    fn csw(tag: u32, residue: u32, status: u8) -> [u8; 13] {
        let mut b = [0u8; 13];
        b[0..4].copy_from_slice(&CSWSIGNATURE.to_le_bytes());
        b[4..8].copy_from_slice(&tag.to_le_bytes());
        b[8..12].copy_from_slice(&residue.to_le_bytes());
        b[12] = status;
        b
    }

    /// A transfer of `link` for `cdb` with `flags` whose `len` bytes of data the kernel has
    /// only as an address: `addr`, or a fresh zeroed range of its own when `None`.
    fn range_xfer(
        link: &LinkRef,
        cdb: &[u8],
        flags: i32,
        len: usize,
        addr: Option<usize>,
    ) -> XsBox {
        let mut xs = xfer(link, cdb, flags, 0);
        let addr = addr.unwrap_or_else(|| {
            Box::leak(alloc::vec![0u8; len].into_boxed_slice())
                .as_mut_ptr()
                .expose_provenance()
        });
        xs.data = XsData::Range { addr, len };
        xs.datalen = len;
        xs
    }

    /// Puts back the transfers `d`.
    fn put(d: Vec<XsBox>) {
        for xs in d {
            scsi_xs_put(xs);
        }
    }

    /// The CBW the controller holds: its tag, data length, flags, LUN and command block.
    fn cbw(hc: &FakeHc) -> (u32, u32, u8, u8, Vec<u8>) {
        let b = hc.head_out().expect("a CBW in flight");
        assert_eq!(b.len(), UMASS_BBB_CBW_SIZE as usize);
        assert_eq!(&b[0..4], &CBWSIGNATURE.to_le_bytes());
        let dw = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let n = usize::from(b[14]);
        (dw(4), dw(8), b[12], b[13], b[15..15 + n].to_vec())
    }

    #[test]
    fn the_copy_length_is_bounded_by_the_residue_and_the_bytes_moved() {
        // (datalen, residue, actlen) -> bytes copied, residue reported
        let table = [
            (512, 0, 512, 512, 0),
            (512, 12, 512, 500, 12),
            // Bug B1: a residue past the length copies nothing, it does not wrap.
            (512, 600, 512, 0, 512),
            // Bug B2: never more than the data phase moved, and the residue reported says
            // so (412 bytes the device never sent are not data).
            (512, 0, 100, 100, 412),
            (512, 12, 100, 100, 412),
            (512, 450, 100, 62, 450),
            (0, 5, 0, 0, 0),
        ];
        for (datalen, residue, actlen, n, resid) in table {
            let copy = umass_copy_len(datalen, residue, actlen);
            assert_eq!(
                (copy, datalen - copy),
                (n, resid),
                "{datalen} {residue} {actlen}"
            );
        }
    }

    #[test]
    fn the_command_protocols_adjust_the_command_block() {
        let mut st = UmassState::new(0);
        let set = |st: &mut UmassState, op: u8, datalen: u32| {
            st.cbw = UmassBbbCbw::default();
            st.cbw.bCDBLength = 6;
            st.cbw.CBWCDB[0] = op;
            st.datalen = datalen;
        };
        set(&mut st, INQUIRY, 255);
        umass_adjust_transfer(UMASS_CPROTO_UFI, &mut st);
        assert_eq!(
            (st.cbw.bCDBLength, st.datalen, st.cbw.CBWCDB[4]),
            (12, 36, 36)
        );
        set(&mut st, MODE_SENSE_BIG, 100);
        umass_adjust_transfer(UMASS_CPROTO_UFI, &mut st);
        assert_eq!((st.datalen, st.cbw.CBWCDB[7], st.cbw.CBWCDB[8]), (8, 0, 8));
        set(&mut st, REQUEST_SENSE, 252);
        umass_adjust_transfer(UMASS_CPROTO_UFI, &mut st);
        assert_eq!((st.datalen, st.cbw.CBWCDB[4]), (18, 18));
        // Short enough already: kept.
        set(&mut st, INQUIRY, 20);
        umass_adjust_transfer(UMASS_CPROTO_UFI, &mut st);
        assert_eq!((st.cbw.bCDBLength, st.datalen), (12, 20));
        // ATAPI pads the block only; SCSI and RBC leave it.
        set(&mut st, INQUIRY, 255);
        umass_adjust_transfer(UMASS_CPROTO_ATAPI, &mut st);
        assert_eq!((st.cbw.bCDBLength, st.datalen), (12, 255));
        for cmd in [UMASS_CPROTO_SCSI, UMASS_CPROTO_RBC] {
            set(&mut st, INQUIRY, 255);
            umass_adjust_transfer(cmd, &mut st);
            assert_eq!((st.cbw.bCDBLength, st.datalen), (6, 255));
        }
    }

    #[test]
    fn match_takes_mass_storage_interfaces() {
        let _g = serialize();
        let a = attach_cdesc(FakeHc::make(), &BBB);
        assert_eq!(
            umass_match(&uaa(&a)),
            UMATCH_IFACECLASS_IFACESUBCLASS_IFACEPROTO
        );
        let mut u = uaa(&a);
        u.iface = None;
        assert_eq!(umass_match(&u), UMATCH_NONE, "a whole device");
        let a = attach(FakeHc::make());
        assert_eq!(
            umass_match(&uaa(&a)),
            UMATCH_NONE,
            "a vendor class: {}",
            CDESC.len()
        );
    }

    #[test]
    fn attach_finds_the_endpoints_and_the_max_lun() {
        let fx = fixture(&BBB, 1, 0);
        assert_eq!(
            (fx.sc.wire, fx.sc.cmd),
            (UMASS_WPROTO_BBB, UMASS_CPROTO_SCSI)
        );
        assert_eq!(fx.sc.epaddr, [0x81, 0x02, 0]);
        assert_eq!(fx.sc.maxlun, 1);
        assert!(fx.sc.pipes[UMASS_INTRIN].is_none());
        let r = fx.hc.take_requests();
        let lun = r
            .iter()
            .find(|r| r.bRequest == UR_BBB_GET_MAX_LUN)
            .expect("Get Max LUN");
        assert_eq!(lun.bmRequestType, UT_READ_CLASS_INTERFACE);
        assert_eq!((ugetw(lun.wIndex), ugetw(lun.wLength)), (0, 1));
        drop(fx);

        // Bug B4: a max LUN past 15 is clamped, so the bus never gets more than 16 LUNs.
        let fx = fixture(&BBB, 0x40, 0);
        assert_eq!(fx.sc.maxlun, UMASS_MAXLUN);
        drop(fx);

        // CBI with CCI: three pipes, no Get Max LUN.
        let fx = fixture(&CBI_I_UFI, 7, 0);
        assert_eq!(
            (fx.sc.wire, fx.sc.cmd),
            (UMASS_WPROTO_CBI_I, UMASS_CPROTO_UFI)
        );
        assert_eq!(fx.sc.epaddr, [0x81, 0x02, 0x83]);
        assert_eq!(fx.sc.maxlun, 0);
        assert!(fx.sc.pipes.iter().all(Option::is_some));
        assert!(
            fx.hc
                .take_requests()
                .iter()
                .all(|r| r.bRequest != UR_BBB_GET_MAX_LUN)
        );
    }

    #[test]
    fn a_bulk_only_read_goes_cbw_data_csw() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        let mut read = [0u8; 10];
        read[0] = READ_10;
        read[8] = 1;
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &read, SCSI_DATA_IN, 512));

        assert_eq!(hc.head_endpoint(), Some(0x02));
        let (tag, datalen, flags, lun, cdb) = cbw(hc);
        assert_eq!((datalen, flags, lun), (512, CBWFLAGS_IN, 0));
        assert_eq!(cdb, read);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));

        // The data phase on bulk-in, then the CSW.
        assert_eq!(hc.head_endpoint(), Some(0x81));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 512));
        assert_eq!(hc.head_endpoint(), Some(0x81));
        assert!(done().is_empty(), "not before the CSW");
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));

        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 0));
        let data = d[0].data_slice().expect("owned");
        assert_eq!(&data[..4], &[0xa5, 0xa6, 0xa7, 0xa8]);
        assert_eq!(hc.inflight(), 0);
        for xs in d {
            scsi_xs_put(xs);
        }

        // The next command has the next tag.
        umass_scsi_cmd(
            &fx.sc,
            xfer(&fx.link, &[TEST_UNIT_READY, 0, 0, 0, 0, 0], 0, 0),
        );
        let (tag2, datalen, flags, ..) = cbw(hc);
        assert_eq!(
            (tag2, datalen, flags),
            (tag.wrapping_add(1), 0, CBWFLAGS_OUT)
        );
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        // No data phase: the CSW at once.
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag2, 0, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!(d[0].error, XS_NOERROR);
        for xs in d {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_failed_command_fetches_its_sense() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        umass_scsi_cmd(
            &fx.sc,
            xfer(&fx.link, &[TEST_UNIT_READY, 0, 0, 0, 0, 0], 0, 0),
        );
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_FAILED)));
        assert!(done().is_empty(), "the sense first");

        // REQUEST SENSE of the sense buffer's 18 bytes, the LUN in byte 1.
        let (tag, datalen, flags, lun, cdb) = cbw(hc);
        assert_eq!((datalen, flags, lun), (18, CBWFLAGS_IN, 0));
        assert_eq!(cdb, [REQUEST_SENSE, 0, 0, 0, 18, 0]);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        let mut sense = [0u8; 18];
        sense[0] = 0x70;
        sense[2] = 0x05;
        sense[12] = 0x24;
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &sense));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));

        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].error, XS_SENSE);
        assert_eq!(bytes_of(slice::from_ref(&d[0].sense)), &sense);
        assert!(!fx.sc.st.lock().sense);
        for xs in d {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_bad_csw_resets_the_device_and_ends_the_command() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        umass_scsi_cmd(
            &fx.sc,
            xfer(&fx.link, &[TEST_UNIT_READY, 0, 0, 0, 0, 0], 0, 0),
        );
        let (tag, ..) = cbw(hc);
        hc.take_requests();
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        // The wrong tag: Bulk-Only reset, the two halts cleared (answered at once), the
        // command ended with the wire's failure.
        assert!(hc.complete_head_with(
            USBD_NORMAL_COMPLETION,
            &csw(tag.wrapping_add(7), 0, CSWSTATUS_GOOD)
        ));
        let r = hc.take_requests();
        let reqs: Vec<(u8, u8, u16)> = r
            .iter()
            .map(|r| (r.bmRequestType, r.bRequest, ugetw(r.wIndex)))
            .collect();
        assert_eq!(
            reqs,
            [
                (UT_WRITE_CLASS_INTERFACE, UR_BBB_RESET, 0),
                (UT_WRITE_ENDPOINT, UR_CLEAR_FEATURE, 0x81),
                (UT_WRITE_ENDPOINT, UR_CLEAR_FEATURE, 0x02),
            ]
        );
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].error, XS_RESET);
        assert_eq!(fx.sc.st.lock().tstate, TSTATE_IDLE);
        for xs in d {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_polled_command_ends_with_its_transfers_status() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        hc.mode.store(POLL, core::sync::atomic::Ordering::Relaxed);

        // Bug B7 (the user's F3): the chain runs inside the command's call, and each state
        // stores its transfer's status, so a success is a success.
        let tag = DCBWTAG.load(Ordering::Relaxed);
        hc.push_read(&csw(tag, 0, CSWSTATUS_GOOD));
        let tur = [TEST_UNIT_READY, 0, 0, 0, 0, 0];
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, SCSI_POLL, 0));
        let d = done();
        assert_eq!(d.len(), 1, "done inside the call");
        assert_eq!(d[0].error, XS_NOERROR);
        for xs in d {
            scsi_xs_put(xs);
        }
        assert_eq!(fx.a.bus.use_polling.get(), 0, "polling off again");
        assert!(take_log().contains(&Event::Poll));

        // The C's order: the status read is the USBD_INVAL umass_scsi_cmd set, as the
        // transfer that would set it has not returned yet: a driver failure.
        C_ORDER.with(|c| c.set(true));
        hc.push_read(&csw(tag.wrapping_add(1), 0, CSWSTATUS_GOOD));
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, SCSI_POLL, 0));
        C_ORDER.with(|c| c.set(false));
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].error, XS_DRIVER_STUFFUP);
        for xs in d {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn cbi_sends_the_command_block_and_reads_the_status_block() {
        let fx = fixture(&CBI_I_UFI, 0, 0);
        let hc = fx.hc;
        hc.take_written();
        let tur = [TEST_UNIT_READY, 0, 0, 0, 0, 0];

        // UFI's 12-byte block on the default pipe, then the status on interrupt-in.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, 0, 0));
        assert_eq!(hc.take_written(), [alloc::vec![0u8; 12]]);
        assert_eq!(hc.head_endpoint(), Some(0x83));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &[0, 0]));
        let d = done();
        assert_eq!(d[0].error, XS_NOERROR);
        for xs in d {
            scsi_xs_put(xs);
        }

        // Bug B3: a status block shorter than two bytes ends the command, which the C left
        // hanging.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, 0, 0));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &[0]));
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].error, XS_RESET);
        for xs in d {
            scsi_xs_put(xs);
        }

        // An ASC: the sense fetched by REQUEST SENSE, whose own status block counts as
        // success while the sense is fetched.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, 0, 0));
        hc.take_written();
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &[0x3a, 0]));
        let w = hc.take_written();
        assert_eq!(w.len(), 1);
        assert_eq!(&w[0][..6], &[REQUEST_SENSE, 0, 0, 0, 18, 0]);
        assert_eq!(hc.head_endpoint(), Some(0x81));
        let mut sense = [0u8; 18];
        sense[0] = 0x70;
        sense[12] = 0x3a;
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &sense));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &[0x3a, 0]));
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].error, XS_SENSE);
        assert_eq!(bytes_of(slice::from_ref(&d[0].sense))[12], 0x3a);
        for xs in d {
            scsi_xs_put(xs);
        }
    }

    #[test]
    fn a_detach_ends_the_command_in_flight_once_and_frees_the_transfers() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        let mut read = [0u8; 10];
        read[0] = READ_10;
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &read, SCSI_DATA_IN, 512));
        assert_eq!(hc.inflight(), 1);

        // usb_disconnect's deactivation, then the detach's abort: the states return.
        usbd_deactivate(&fx.a.dev);
        for p in fx.sc.pipes.iter().flatten() {
            usbd_abort_pipe(p);
        }
        assert!(done().is_empty());
        umass_detach_cmd(&fx.sc);
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].error, d[0].resid), (XS_RESET, 512));
        umass_detach_cmd(&fx.sc);
        assert!(done().is_empty(), "once");
        for xs in d {
            scsi_xs_put(xs);
        }

        take_log();
        let frees = hc.frees.load(Ordering::Relaxed);
        umass_disco(&fx.sc.udev, &fx.sc.pipes, &fx.sc.xfers);
        assert_eq!(hc.frees.load(Ordering::Relaxed), frees + XFER_NR);
        let log = take_log();
        assert!(log.contains(&Event::Close(0x02)) && log.contains(&Event::Close(0x81)));
    }

    #[test]
    fn a_command_whose_device_dies_before_its_sense_still_ends() {
        let fx = fixture(&BBB, 0, 0);
        let tur = [TEST_UNIT_READY, 0, 0, 0, 0, 0];
        usbd_deactivate(&fx.a.dev);

        // A command of a dying device ends at umass_scsi_cmd's own check, as in the C.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, 0, 0));
        let d = done();
        assert_eq!(d[0].error, XS_DRIVER_STUFFUP);
        assert_eq!(fx.hc.inflight(), 0);
        put(d);

        // Bug B8: a command that failed while its device lived, whose REQUEST SENSE finds
        // it dying: wire_xfer gives the sense back, and the command ends.
        umass_scsi_cb(&fx.sc, xfer(&fx.link, &tur, 0, 0), 0, STATUS_CMD_FAILED);
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].error, XS_DRIVER_STUFFUP);
        assert!(!fx.sc.st.lock().sense, "no sense pending");
        assert_eq!(fx.hc.inflight(), 0);
        put(d);

        // The C's order: wire_xfer returns without a word, and the command never ends.
        C_ORDER.with(|c| c.set(true));
        umass_scsi_cb(&fx.sc, xfer(&fx.link, &tur, 0, 0), 0, STATUS_CMD_FAILED);
        C_ORDER.with(|c| c.set(false));
        assert!(done().is_empty(), "lost");
        let l = lost();
        assert_eq!(l.len(), 1);
        fx.sc.st.lock().sense = false;
        put(l);
    }

    #[test]
    fn address_only_data_goes_through_the_bounce() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        let mut read = [0u8; 10];
        read[0] = READ_10;
        read[8] = 1;
        let pattern: Vec<u8> = (0..512).map(|i| (i as u8) ^ 0x5a).collect();

        // IN: the device's bytes reach the range through the softc's bounce.
        umass_scsi_cmd(&fx.sc, range_xfer(&fx.link, &read, SCSI_DATA_IN, 512, None));
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &pattern));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 0));
        let mut got = [0u8; 512];
        d[0].data_read(0, &mut got).unwrap();
        assert_eq!(got[..], pattern[..]);
        put(d);

        // Bug B2: a data phase of 100 bytes under a CSW that reports no residue. The DMA
        // buffer still holds the last command's bytes past 100; none is copied, and the
        // residue says so.
        umass_scsi_cmd(&fx.sc, range_xfer(&fx.link, &read, SCSI_DATA_IN, 512, None));
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &[0xee; 100]));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 412));
        d[0].data_read(0, &mut got).unwrap();
        assert!(got[..100].iter().all(|&b| b == 0xee));
        assert!(got[100..].iter().all(|&b| b == 0), "no stale bytes");
        put(d);

        // OUT: the range's bytes reach the data transfer through the bounce.
        let mut write = read;
        write[0] = WRITE_10;
        let mut xs = range_xfer(&fx.link, &write, SCSI_DATA_OUT, 64, None);
        xs.data_write(0, &pattern[..64]).unwrap();
        umass_scsi_cmd(&fx.sc, xs);
        let (tag, datalen, flags, ..) = cbw(hc);
        assert_eq!((datalen, flags), (64, CBWFLAGS_OUT));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert_eq!(hc.head_endpoint(), Some(0x02));
        assert_eq!(hc.head_out().as_deref(), Some(&pattern[..64]));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 64));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 0));
        put(d);

        // A range the kernel cannot reach: an IN command's copy faults at its end, which
        // ends it as the wire's failure, with all its data as residue.
        let xs = range_xfer(&fx.link, &read, SCSI_DATA_IN, 16, Some(0x1000));
        umass_scsi_cmd(&fx.sc, xs);
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 16));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_RESET, 16));
        put(d);

        // An OUT command's copy faults before anything is sent: the command is given back.
        let xs = range_xfer(&fx.link, &write, SCSI_DATA_OUT, 16, Some(0x1000));
        umass_scsi_cmd(&fx.sc, xs);
        let d = done();
        assert_eq!(d[0].error, XS_DRIVER_STUFFUP);
        assert_eq!(hc.inflight(), 0);
        assert!(fx.sc.st.lock().parked.is_none());
        put(d);
    }

    #[test]
    fn a_stalled_bulk_only_phase_is_cleared_and_the_csw_read() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        let mut read = [0u8; 10];
        read[0] = READ_10;
        let clear_in = (UT_WRITE_ENDPOINT, UR_CLEAR_FEATURE, 0x81);
        let reqs = |hc: &FakeHc| -> Vec<(u8, u8, u16)> {
            hc.take_requests()
                .iter()
                .map(|r| (r.bmRequestType, r.bRequest, ugetw(r.wIndex)))
                .collect()
        };
        hc.take_requests();

        // DCLEAR: the data phase stalls, bulk-in's halt is cleared, the CSW is read.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &read, SCSI_DATA_IN, 512));
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head(USBD_STALLED, 0));
        assert_eq!(reqs(hc), [clear_in]);
        assert_eq!(fx.sc.st.lock().tstate, TSTATE_BBB_STATUS1);
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 512, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 512));
        put(d);

        // SCLEAR: the first CSW stalls, bulk-in's halt is cleared, the CSW read again.
        let tur = [TEST_UNIT_READY, 0, 0, 0, 0, 0];
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, 0, 0));
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head(USBD_STALLED, 0));
        assert_eq!(reqs(hc), [clear_in]);
        assert_eq!(fx.sc.st.lock().tstate, TSTATE_BBB_STATUS2);
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 0, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!(d[0].error, XS_NOERROR);
        put(d);

        // The second CSW stalls too: reset recovery, and the wire's failure.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &tur, 0, 0));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head(USBD_STALLED, 0));
        assert!(hc.complete_head(USBD_STALLED, 0));
        let r = reqs(hc);
        assert_eq!(r[0], clear_in);
        assert_eq!(r[1].1, UR_BBB_RESET);
        let d = done();
        assert_eq!(d[0].error, XS_RESET);
        assert_eq!(fx.sc.st.lock().tstate, TSTATE_IDLE);
        put(d);
    }

    #[test]
    fn an_inquiry_teaches_the_residue_quirk() {
        let fx = fixture(&BBB, 0, 0);
        let hc = fx.hc;
        let inq = [INQUIRY, 0, 0, 0, 36, 0];

        // A device that sends the INQUIRY data but reports all of it as residue.
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &inq, SCSI_DATA_IN, 36));
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 36));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 36, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 0));
        assert_eq!(d[0].data_slice().expect("owned")[0], 0xa5);
        put(d);
        assert_ne!(fx.sc.st.lock().quirks & UMASS_QUIRK_IGNORE_RESIDUE, 0);

        // From then on a whole residue is ignored for every command.
        let mut read = [0u8; 10];
        read[0] = READ_10;
        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &read, SCSI_DATA_IN, 512));
        let (tag, ..) = cbw(hc);
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 31));
        assert!(hc.complete_head(USBD_NORMAL_COMPLETION, 512));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &csw(tag, 512, CSWSTATUS_GOOD)));
        let d = done();
        assert_eq!((d[0].error, d[0].resid), (XS_NOERROR, 0));
        put(d);
    }

    #[test]
    fn a_cbi_data_stall_fails_the_command_and_fetches_its_sense() {
        let fx = fixture(&CBI_I_UFI, 0, 0);
        let hc = fx.hc;
        hc.take_written();
        hc.take_requests();
        let mut read = [0u8; 10];
        read[0] = READ_10;

        umass_scsi_cmd(&fx.sc, xfer(&fx.link, &read, SCSI_DATA_IN, 512));
        assert_eq!(hc.take_written().len(), 1, "the command block");
        assert_eq!(hc.head_endpoint(), Some(0x81));
        // The data phase stalls: bulk-in's halt cleared, the command failed, its sense
        // fetched (a second command block, then its data and its status block).
        assert!(hc.complete_head(USBD_STALLED, 0));
        let r = hc.take_requests();
        assert!(
            r.iter()
                .any(|r| r.bRequest == UR_CLEAR_FEATURE && ugetw(r.wIndex) == 0x81)
        );
        // The clear's request carries no data; the sense's command block is the last.
        let w = hc.take_written();
        let block = w.last().expect("the sense's command block");
        assert_eq!(&block[..6], &[REQUEST_SENSE, 0, 0, 0, 18, 0]);
        let mut sense = [0u8; 18];
        sense[0] = 0x70;
        sense[12] = 0x3a;
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &sense));
        assert!(hc.complete_head_with(USBD_NORMAL_COMPLETION, &[0, 0]));
        let d = done();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].error, d[0].resid), (XS_SENSE, 512));
        assert_eq!(bytes_of(slice::from_ref(&d[0].sense))[12], 0x3a);
        put(d);
    }
}
/* </TESTS> */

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
//! `<dev/usb/umassvar.h>`: the umass(4) softc, the Bulk-Only and CBI wire structures, and
//! the transfer states.
//!
//! Upstream: sys/dev/usb/umassvar.h @ 3ce1f3f79392
//! LZ: sys/dev/usb/umassvar.rs@e8249449d905
//!
//! ## Deviations
//! - `UMASS_DEBUG` is not in GENERIC: `DIF`, `DPRINTF`, the `UDMASS_*` masks, `umassdebug`
//!   and the softc's `tv` are absent, as in a kernel built without it.
//! - `umass_cbi_sbl_t`, a union of two two-byte structures, is [`UmassCbiSbl`]: the two
//!   bytes with accessors for each view (`common.type`/`common.value`, `ufi.asc`/
//!   `ufi.ascq`).
//!
//! ## Redesign
//! - `struct umass_softc` and `umass_scsi.c`'s `struct umass_scsi_softc` are one
//!   [`UmassSoftc`], built whole by the attach and shared as an `MArc` by the device's softc
//!   ([`UmassUnit`](crate::dev::usb::umass::UmassUnit)), the SCSI adapter, its io pool and
//!   every transfer's `priv`. What the attach decides (the device, the interface, the
//!   endpoints, the pipes, the transfers, the protocols, the bus quirks, the max LUN) is
//!   plain and immutable; what a command changes is [`UmassState`], inside one `Mutexed` at
//!   `IPL_SOFTUSB` (the C's `splusb()`), which is never held across a submit, a copy or
//!   `scsi_done`.
//! - `transfer_cb`, `transfer_priv`, `transfer_data` and the caller's buffer are one owned
//!   [`Cmd`] (the SCSI transfer and which of `umass_scsi.c`'s two callbacks ends it, [`Cb`]),
//!   parked in the state while the command runs and taken once to complete it: the command
//!   is in exactly one place, and the detach completes a parked one exactly once.
//! - `struct umass_wire_methods` (`wire_xfer`, `wire_reset`, `wire_state`) is the trait
//!   [`UmassWire`] (`xfer` and `state`; each protocol's reset is its own function, which no
//!   caller reaches through the table): decision 46, a C table of functions is a trait.
//! - The wire structures are `sysdefs::usb_wire!`s (a compile-time proof of their layout),
//!   not `unsafe impl UsbWire`; `cbw`, `csw`, `cbl` and `sbl` are copied into and out of the
//!   transfers' buffers, so only the CBW, which the status phase checks, stays in the state.
//! - The data transfer's DMA buffer is the transfer's own (`usbd_alloc_buffer`), reached
//!   through `usbd_xfer_copy_in`/`_out`; `data_buffer` and its raw pointer are gone.

use hal::mem::malloc::{MArc, MArray};
use hal::sync::mutex::Mutexed;
use sysdefs::base::param::MAXBSIZE;
use sysdefs::dev::usb::usb::{UByte, UDWord};

use crate::assert::kpanic;
use crate::dev::device::DevRef;
use crate::dev::scsi::scsiconf::XsBox;
use crate::dev::usb::usbdi::UsbdStatus;
use crate::dev::usb::usbdivar::{DeviceRef, IfaceRef, PipeRef, XferRef};

/* Generic definitions */

/// `UFI_COMMAND_LENGTH`.
pub const UFI_COMMAND_LENGTH: u8 = 12;

/* Direction for umass_*_transfer */
/// `DIR_NONE`.
pub const DIR_NONE: i32 = 0;
/// `DIR_IN`.
pub const DIR_IN: i32 = 1;
/// `DIR_OUT`.
pub const DIR_OUT: i32 = 2;

/* Endpoints for umass */
/// `UMASS_BULKIN`.
pub const UMASS_BULKIN: usize = 0;
/// `UMASS_BULKOUT`.
pub const UMASS_BULKOUT: usize = 1;
/// `UMASS_INTRIN`.
pub const UMASS_INTRIN: usize = 2;
/// `UMASS_NEP`.
pub const UMASS_NEP: usize = 3;

/* Bulk-Only features */

/// `UR_BBB_RESET`: Bulk-Only reset.
pub const UR_BBB_RESET: u8 = 0xff;
/// `UR_BBB_GET_MAX_LUN`.
pub const UR_BBB_GET_MAX_LUN: u8 = 0xfe;

/// `CBWSIGNATURE`.
pub const CBWSIGNATURE: u32 = 0x4342_5355;
/// `CBWFLAGS_OUT`.
pub const CBWFLAGS_OUT: u8 = 0x00;
/// `CBWFLAGS_IN`.
pub const CBWFLAGS_IN: u8 = 0x80;
/// `CBWCDBLENGTH`.
pub const CBWCDBLENGTH: usize = 16;

/// `struct umass_bbb_cbw`: Command Block Wrapper.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the specification's member names, as in C
pub struct UmassBbbCbw {
    /// `dCBWSignature`: `CBWSIGNATURE`.
    pub dCBWSignature: UDWord,
    /// `dCBWTag`.
    pub dCBWTag: UDWord,
    /// `dCBWDataTransferLength`.
    pub dCBWDataTransferLength: UDWord,
    /// `bCBWFlags`: `CBWFLAGS_*`.
    pub bCBWFlags: UByte,
    /// `bCBWLUN`.
    pub bCBWLUN: UByte,
    /// `bCDBLength`.
    pub bCDBLength: UByte,
    /// `CBWCDB`.
    pub CBWCDB: [UByte; CBWCDBLENGTH],
}

sysdefs::usb_wire!(UmassBbbCbw {
    dCBWSignature: UDWord,
    dCBWTag: UDWord,
    dCBWDataTransferLength: UDWord,
    bCBWFlags: UByte,
    bCBWLUN: UByte,
    bCDBLength: UByte,
    CBWCDB: [UByte; CBWCDBLENGTH]
});

/// `UMASS_BBB_CBW_SIZE`.
pub const UMASS_BBB_CBW_SIZE: u32 = 31;

/// `CSWSIGNATURE`.
pub const CSWSIGNATURE: u32 = 0x5342_5355;
/// `CSWSIGNATURE_OLYMPUS_C1`.
pub const CSWSIGNATURE_OLYMPUS_C1: u32 = 0x5542_5355;
/// `CSWSTATUS_GOOD`.
pub const CSWSTATUS_GOOD: u8 = 0x0;
/// `CSWSTATUS_FAILED`.
pub const CSWSTATUS_FAILED: u8 = 0x1;
/// `CSWSTATUS_PHASE`.
pub const CSWSTATUS_PHASE: u8 = 0x2;

/// `struct umass_bbb_csw`: Command Status Wrapper.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)] // the specification's member names, as in C
pub struct UmassBbbCsw {
    /// `dCSWSignature`: `CSWSIGNATURE`.
    pub dCSWSignature: UDWord,
    /// `dCSWTag`.
    pub dCSWTag: UDWord,
    /// `dCSWDataResidue`.
    pub dCSWDataResidue: UDWord,
    /// `bCSWStatus`: `CSWSTATUS_*`.
    pub bCSWStatus: UByte,
}

sysdefs::usb_wire!(UmassBbbCsw {
    dCSWSignature: UDWord,
    dCSWTag: UDWord,
    dCSWDataResidue: UDWord,
    bCSWStatus: UByte
});

/// `UMASS_BBB_CSW_SIZE`.
pub const UMASS_BBB_CSW_SIZE: u32 = 13;

/* CBI features */

/// `UR_CBI_ADSC`.
pub const UR_CBI_ADSC: u8 = 0x00;

/// `umass_cbi_cbl_t`: command block.
pub type UmassCbiCbl = [u8; 16];

/// `IDB_TYPE_CCI` (`common.type`).
pub const IDB_TYPE_CCI: u8 = 0x00;
/// `IDB_VALUE_PASS` (`common.value`).
pub const IDB_VALUE_PASS: u8 = 0x00;
/// `IDB_VALUE_FAIL`.
pub const IDB_VALUE_FAIL: u8 = 0x01;
/// `IDB_VALUE_PHASE`.
pub const IDB_VALUE_PHASE: u8 = 0x02;
/// `IDB_VALUE_PERSISTENT`.
pub const IDB_VALUE_PERSISTENT: u8 = 0x03;
/// `IDB_VALUE_STATUS_MASK`.
pub const IDB_VALUE_STATUS_MASK: u8 = 0x03;

/// `umass_cbi_sbl_t`: the status block of the interrupt endpoint, read either as
/// `common` (`type`, `value`) or as `ufi` (`asc`, `ascq`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UmassCbiSbl {
    /// The two bytes of the union.
    pub bytes: [UByte; 2],
}

impl UmassCbiSbl {
    /// `sbl.common.type`.
    pub fn common_type(&self) -> u8 {
        self.bytes[0]
    }

    /// `sbl.common.value`.
    pub fn common_value(&self) -> u8 {
        self.bytes[1]
    }

    /// `sbl.ufi.asc`.
    pub fn ufi_asc(&self) -> u8 {
        self.bytes[0]
    }

    /// `sbl.ufi.ascq`.
    pub fn ufi_ascq(&self) -> u8 {
        self.bytes[1]
    }
}

sysdefs::usb_wire!(UmassCbiSbl { bytes: [UByte; 2] });

/// `STATUS_CMD_OK`: everything ok.
pub const STATUS_CMD_OK: i32 = 0;
/// `STATUS_CMD_UNKNOWN`: will have to fetch sense.
pub const STATUS_CMD_UNKNOWN: i32 = 1;
/// `STATUS_CMD_FAILED`: transfer was ok, command failed.
pub const STATUS_CMD_FAILED: i32 = 2;
/// `STATUS_WIRE_FAILED`: couldn't even get command across.
pub const STATUS_WIRE_FAILED: i32 = 3;

/// `UMASS_WPROTO_UNSPEC` (`sc_wire`: wire protocol).
pub const UMASS_WPROTO_UNSPEC: u8 = 0;
/// `UMASS_WPROTO_BBB`.
pub const UMASS_WPROTO_BBB: u8 = 1;
/// `UMASS_WPROTO_CBI`.
pub const UMASS_WPROTO_CBI: u8 = 2;
/// `UMASS_WPROTO_CBI_I`.
pub const UMASS_WPROTO_CBI_I: u8 = 3;

/// `UMASS_CPROTO_UNSPEC` (`sc_cmd`: command protocol).
pub const UMASS_CPROTO_UNSPEC: u8 = 0;
/// `UMASS_CPROTO_SCSI`.
pub const UMASS_CPROTO_SCSI: u8 = 1;
/// `UMASS_CPROTO_ATAPI`.
pub const UMASS_CPROTO_ATAPI: u8 = 2;
/// `UMASS_CPROTO_UFI`.
pub const UMASS_CPROTO_UFI: u8 = 3;
/// `UMASS_CPROTO_RBC`.
pub const UMASS_CPROTO_RBC: u8 = 4;
/// `UMASS_CPROTO_ISD_ATA`.
pub const UMASS_CPROTO_ISD_ATA: u8 = 5;

/// `UMASS_QUIRK_WRONG_CSWSIG` (`sc_quirks`).
pub const UMASS_QUIRK_WRONG_CSWSIG: u32 = 0x0000_0001;
/// `UMASS_QUIRK_WRONG_CSWTAG`.
pub const UMASS_QUIRK_WRONG_CSWTAG: u32 = 0x0000_0002;
/// `UMASS_QUIRK_IGNORE_RESIDUE`.
pub const UMASS_QUIRK_IGNORE_RESIDUE: u32 = 0x0000_0004;

/* indices into transfer_xfer[] */
/// `XFER_BBB_CBW`: Bulk-Only.
pub const XFER_BBB_CBW: usize = 0;
/// `XFER_BBB_DATA`.
pub const XFER_BBB_DATA: usize = 1;
/// `XFER_BBB_DCLEAR`.
pub const XFER_BBB_DCLEAR: usize = 2;
/// `XFER_BBB_CSW1`.
pub const XFER_BBB_CSW1: usize = 3;
/// `XFER_BBB_CSW2`.
pub const XFER_BBB_CSW2: usize = 4;
/// `XFER_BBB_SCLEAR`.
pub const XFER_BBB_SCLEAR: usize = 5;
/// `XFER_BBB_RESET1`.
pub const XFER_BBB_RESET1: usize = 6;
/// `XFER_BBB_RESET2`.
pub const XFER_BBB_RESET2: usize = 7;
/// `XFER_BBB_RESET3`.
pub const XFER_BBB_RESET3: usize = 8;

/// `XFER_CBI_CB`: CBI.
pub const XFER_CBI_CB: usize = 0;
/// `XFER_CBI_DATA`.
pub const XFER_CBI_DATA: usize = 1;
/// `XFER_CBI_STATUS`.
pub const XFER_CBI_STATUS: usize = 2;
/// `XFER_CBI_DCLEAR`.
pub const XFER_CBI_DCLEAR: usize = 3;
/// `XFER_CBI_SCLEAR`.
pub const XFER_CBI_SCLEAR: usize = 4;
/// `XFER_CBI_RESET1`.
pub const XFER_CBI_RESET1: usize = 5;
/// `XFER_CBI_RESET2`.
pub const XFER_CBI_RESET2: usize = 6;
/// `XFER_CBI_RESET3`.
pub const XFER_CBI_RESET3: usize = 7;

/// `XFER_NR`: maximum number.
pub const XFER_NR: usize = 9;

/// `TSTATE_IDLE` (`transfer_state`).
pub const TSTATE_IDLE: i32 = 0;
/// `TSTATE_BBB_COMMAND`: CBW transfer.
pub const TSTATE_BBB_COMMAND: i32 = 1;
/// `TSTATE_BBB_DATA`: Data transfer.
pub const TSTATE_BBB_DATA: i32 = 2;
/// `TSTATE_BBB_DCLEAR`: clear endpt stall.
pub const TSTATE_BBB_DCLEAR: i32 = 3;
/// `TSTATE_BBB_STATUS1`: clear endpt stall.
pub const TSTATE_BBB_STATUS1: i32 = 4;
/// `TSTATE_BBB_SCLEAR`: clear endpt stall.
pub const TSTATE_BBB_SCLEAR: i32 = 5;
/// `TSTATE_BBB_STATUS2`: CSW transfer.
pub const TSTATE_BBB_STATUS2: i32 = 6;
/// `TSTATE_BBB_RESET1`: reset command.
pub const TSTATE_BBB_RESET1: i32 = 7;
/// `TSTATE_BBB_RESET2`: in clear stall.
pub const TSTATE_BBB_RESET2: i32 = 8;
/// `TSTATE_BBB_RESET3`: out clear stall.
pub const TSTATE_BBB_RESET3: i32 = 9;
/// `TSTATE_CBI_COMMAND`: command transfer.
pub const TSTATE_CBI_COMMAND: i32 = 10;
/// `TSTATE_CBI_DATA`: data transfer.
pub const TSTATE_CBI_DATA: i32 = 11;
/// `TSTATE_CBI_STATUS`: status transfer.
pub const TSTATE_CBI_STATUS: i32 = 12;
/// `TSTATE_CBI_DCLEAR`: clear ep stall.
pub const TSTATE_CBI_DCLEAR: i32 = 13;
/// `TSTATE_CBI_SCLEAR`: clear ep stall.
pub const TSTATE_CBI_SCLEAR: i32 = 14;
/// `TSTATE_CBI_RESET1`: reset command.
pub const TSTATE_CBI_RESET1: i32 = 15;
/// `TSTATE_CBI_RESET2`: in clear stall.
pub const TSTATE_CBI_RESET2: i32 = 16;
/// `TSTATE_CBI_RESET3`: out clear stall.
pub const TSTATE_CBI_RESET3: i32 = 17;
/// `TSTATE_STATES`: # of states above.
pub const TSTATE_STATES: i32 = 18;

/// `UMASS_MAX_TRANSFER_SIZE`.
pub const UMASS_MAX_TRANSFER_SIZE: usize = MAXBSIZE;

/// `umass_callback` with `transfer_priv`: the SCSI transfer a command carries and which of
/// `umass_scsi.c`'s two routines ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cb {
    /// `umass_scsi_cb`: the command the midlayer issued; its data is the transfer's.
    Cmd,
    /// `umass_scsi_sense_cb`: the REQUEST SENSE of a failed command; its data is the
    /// transfer's sense buffer.
    Sense,
}

/// `transfer_cb` and `transfer_priv` (with `transfer_data`): one command, owned while it runs.
pub struct Cmd {
    /// The SCSI transfer.
    pub xs: XsBox,
    /// What ends it.
    pub cb: Cb,
}

/// What a command changes in [`UmassSoftc`] while it runs (`transfer_*`, `cbw`, the polled
/// bookkeeping, `sc_sense`, `sc_refcnt` and the SCSI half's `sc_open` and `sc_child`), under
/// [`UmassSoftc::st`].
pub struct UmassState {
    /// `sc_quirks`: `UMASS_QUIRK_*` (`IGNORE_RESIDUE` is learned).
    pub quirks: u32,
    /// `cbw`: the command block wrapper (CBI keeps its command block in `CBWCDB`).
    pub cbw: UmassBbbCbw,
    /// `transfer_dir`: `DIR_*`.
    pub dir: i32,
    /// `transfer_datalen`: (maximum) length.
    pub datalen: u32,
    /// `transfer_actlen`: what the data phase moved.
    pub actlen: u32,
    /// How many bytes of the data transfer's buffer the completion copies to the command
    /// (an IN command's data, decided by the status phase).
    pub copy_len: u32,
    /// `transfer_status`: the status a reset ends with.
    pub status: i32,
    /// `transfer_state`: `TSTATE_*`.
    pub tstate: i32,
    /// `timeout`: in msecs, of the bulk transfers.
    pub timeout: u32,
    /// `sc_xfer_flags`: added to every transfer's flags (`USBD_SYNCHRONOUS` when polling).
    pub xfer_flags: u16,
    /// `sc_sense`: a REQUEST SENSE is in progress.
    pub sense: bool,
    /// `polling_depth`.
    pub polling_depth: u32,
    /// `polled_xfer_status`.
    pub polled: UsbdStatus,
    /// `next_polled_xfer`.
    pub next_polled: Option<XferRef>,
    /// `transfer_priv` and `transfer_cb`: the command running, `None` when idle.
    pub parked: Option<Cmd>,
    /// `sc_refcnt`.
    pub refcnt: i32,
    /// `umass_scsi_softc.sc_open`: the one opening is taken.
    pub open: bool,
    /// `umass_scsi_softc.sc_child`: the scsibus.
    pub child: Option<DevRef>,
}

impl UmassState {
    /// An idle state with the quirks the attach found.
    pub fn new(quirks: u32) -> Self {
        UmassState {
            quirks,
            cbw: UmassBbbCbw::default(),
            dir: DIR_NONE,
            datalen: 0,
            actlen: 0,
            copy_len: 0,
            status: STATUS_CMD_OK,
            tstate: TSTATE_IDLE,
            timeout: 0,
            xfer_flags: 0,
            sense: false,
            polling_depth: 0,
            polled: UsbdStatus::USBD_NORMAL_COMPLETION,
            next_polled: None,
            parked: None,
            refcnt: 0,
            open: false,
            child: None,
        }
    }
}

/// `struct umass_softc` (with `struct umass_scsi_softc`): the per device structure, built
/// whole by the attach.
pub struct UmassSoftc {
    /// `sc_dev.dv_xname`, for the C's lines.
    pub xname: [u8; 16],
    /// `sc_udev`: device.
    pub udev: DeviceRef,
    /// `sc_iface`: interface.
    pub iface: IfaceRef,
    /// `sc_ifaceno`: interface number.
    pub ifaceno: u8,
    /// `sc_epaddr`.
    pub epaddr: [u8; UMASS_NEP],
    /// `sc_pipe`: the interrupt pipe only for CBI with CCI.
    pub pipes: [Option<PipeRef>; UMASS_NEP],
    /// `transfer_xfer`: the xfer handles. Most of our operations are initiated from
    /// interrupt context, so we need to avoid using the one that is in use. We want to
    /// avoid allocating them in the interrupt context as well.
    pub xfers: [Option<XferRef>; XFER_NR],
    /// `sc_methods`.
    pub methods: &'static dyn UmassWire,
    /// `sc_wire`: wire protocol (`UMASS_WPROTO_*`).
    pub wire: u8,
    /// `sc_cmd`: command protocol (`UMASS_CPROTO_*`).
    pub cmd: u8,
    /// `sc_busquirks`: the SCSI link's quirks (`ADEV_*`, `SDEV_*`).
    pub busquirks: u32,
    /// `maxlun`: max lun supported.
    pub maxlun: u8,
    /// The bytes of a command whose data the kernel has only as an address (a raw device's
    /// physio, a dump), between it and the data transfer's buffer
    /// (`UMASS_MAX_TRANSFER_SIZE` bytes).
    pub bounce: Mutexed<MArray<u8>>,
    /// What a command changes.
    pub st: Mutexed<UmassState>,
}

impl UmassSoftc {
    /// `sc->sc_dev.dv_xname`.
    pub fn xname(&self) -> &str {
        let n = self
            .xname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.xname.len());
        core::str::from_utf8(&self.xname[..n]).unwrap_or("umass")
    }

    /// `sc->sc_pipe[i]`, open since the attach.
    pub fn pipe(&self, i: usize) -> &PipeRef {
        match self.pipes.get(i).and_then(Option::as_ref) {
            Some(p) => p,
            None => kpanic(format_args!("{}: pipe {i} not open", self.xname())),
        }
    }

    /// `sc->transfer_xfer[i]`, allocated by the attach.
    pub fn xfer(&self, i: usize) -> &XferRef {
        match self.xfers.get(i).and_then(Option::as_ref) {
            Some(x) => x,
            None => kpanic(format_args!("{}: no xfer {i}", self.xname())),
        }
    }
}

/// `struct umass_wire_methods`: a wire protocol (Bulk-Only, CBI).
pub trait UmassWire: Sync {
    /// `wire_xfer`: sends the command `cdb` to `lun`, moves `c`'s data (`datalen` bytes in
    /// direction `dir`, `DIR_*`) and ends it through `c.cb`. The command comes back when the
    /// device is dying (the C drops it there: bug B8).
    #[allow(clippy::too_many_arguments, reason = "the C's wire_xfer")]
    fn xfer(
        &self,
        sc: &MArc<UmassSoftc>,
        lun: u8,
        cdb: &[u8],
        datalen: u32,
        dir: i32,
        timeout: u32,
        c: Cmd,
    ) -> Result<(), Cmd>;

    /// `wire_state`: one step of the state machine, the callback of every transfer.
    fn state(&self, sc: &MArc<UmassSoftc>, xfer: &XferRef, err: UsbdStatus);
}

const _: () = {
    assert!(size_of::<UmassBbbCbw>() == UMASS_BBB_CBW_SIZE as usize);
    assert!(size_of::<UmassBbbCsw>() == UMASS_BBB_CSW_SIZE as usize);
    assert!(size_of::<UmassCbiSbl>() == 2);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_structures_are_the_specifications_bytes() {
        let mut cbw = UmassBbbCbw::default();
        sysdefs::dev::usb::usb::usetdw(&mut cbw.dCBWSignature, CBWSIGNATURE);
        sysdefs::dev::usb::usb::usetdw(&mut cbw.dCBWTag, 0x0102_0304);
        sysdefs::dev::usb::usb::usetdw(&mut cbw.dCBWDataTransferLength, 512);
        cbw.bCBWFlags = CBWFLAGS_IN;
        cbw.bCBWLUN = 1;
        cbw.bCDBLength = 10;
        cbw.CBWCDB[0] = 0x28;
        let b = hal::user::bytes_of(core::slice::from_ref(&cbw));
        assert_eq!(b.len(), 31);
        assert_eq!(
            &b[..15],
            &[0x55, 0x53, 0x42, 0x43, 4, 3, 2, 1, 0, 2, 0, 0, 0x80, 1, 10]
        );
        assert_eq!(b[15], 0x28);

        let csw = hal::user::pod_from_bytes::<UmassBbbCsw>(&[
            0x55,
            0x53,
            0x42,
            0x53,
            4,
            3,
            2,
            1,
            0x10,
            0,
            0,
            0,
            CSWSTATUS_FAILED,
        ])
        .expect("13 bytes");
        assert_eq!(
            sysdefs::dev::usb::usb::ugetdw(csw.dCSWSignature),
            CSWSIGNATURE
        );
        assert_eq!(sysdefs::dev::usb::usb::ugetdw(csw.dCSWTag), 0x0102_0304);
        assert_eq!(sysdefs::dev::usb::usb::ugetdw(csw.dCSWDataResidue), 16);
        assert_eq!(csw.bCSWStatus, CSWSTATUS_FAILED);

        let sbl = UmassCbiSbl {
            bytes: [0x3a, 0x01],
        };
        assert_eq!((sbl.common_type(), sbl.common_value()), (0x3a, 0x01));
        assert_eq!((sbl.ufi_asc(), sbl.ufi_ascq()), (0x3a, 0x01));
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_header() {
        let defs = crate::reftest::defines("sys/dev/usb/umassvar.h");
        let _ = crate::reftest::assert_defines!(defs;
            UFI_COMMAND_LENGTH, DIR_NONE, DIR_IN, DIR_OUT, UMASS_BULKIN, UMASS_BULKOUT,
            UMASS_INTRIN, UMASS_NEP, UR_BBB_RESET, UR_BBB_GET_MAX_LUN, CBWSIGNATURE,
            CBWFLAGS_OUT, CBWFLAGS_IN, CBWCDBLENGTH, UMASS_BBB_CBW_SIZE, CSWSIGNATURE,
            CSWSIGNATURE_OLYMPUS_C1, CSWSTATUS_GOOD, CSWSTATUS_FAILED, CSWSTATUS_PHASE,
            UMASS_BBB_CSW_SIZE, UR_CBI_ADSC, IDB_TYPE_CCI, IDB_VALUE_PASS, IDB_VALUE_FAIL,
            IDB_VALUE_PHASE, IDB_VALUE_PERSISTENT, IDB_VALUE_STATUS_MASK, STATUS_CMD_OK,
            STATUS_CMD_UNKNOWN, STATUS_CMD_FAILED, STATUS_WIRE_FAILED, UMASS_WPROTO_UNSPEC,
            UMASS_WPROTO_BBB, UMASS_WPROTO_CBI, UMASS_WPROTO_CBI_I, UMASS_CPROTO_UNSPEC,
            UMASS_CPROTO_SCSI, UMASS_CPROTO_ATAPI, UMASS_CPROTO_UFI, UMASS_CPROTO_RBC,
            UMASS_CPROTO_ISD_ATA, UMASS_QUIRK_WRONG_CSWSIG, UMASS_QUIRK_WRONG_CSWTAG,
            UMASS_QUIRK_IGNORE_RESIDUE, XFER_BBB_CBW, XFER_BBB_DATA, XFER_BBB_DCLEAR,
            XFER_BBB_CSW1, XFER_BBB_CSW2, XFER_BBB_SCLEAR, XFER_BBB_RESET1, XFER_BBB_RESET2,
            XFER_BBB_RESET3, XFER_CBI_CB, XFER_CBI_DATA, XFER_CBI_STATUS, XFER_CBI_DCLEAR,
            XFER_CBI_SCLEAR, XFER_CBI_RESET1, XFER_CBI_RESET2, XFER_CBI_RESET3, XFER_NR,
            TSTATE_IDLE, TSTATE_BBB_COMMAND, TSTATE_BBB_DATA, TSTATE_BBB_DCLEAR,
            TSTATE_BBB_STATUS1, TSTATE_BBB_SCLEAR, TSTATE_BBB_STATUS2, TSTATE_BBB_RESET1,
            TSTATE_BBB_RESET2, TSTATE_BBB_RESET3, TSTATE_CBI_COMMAND, TSTATE_CBI_DATA,
            TSTATE_CBI_STATUS, TSTATE_CBI_DCLEAR, TSTATE_CBI_SCLEAR, TSTATE_CBI_RESET1,
            TSTATE_CBI_RESET2, TSTATE_CBI_RESET3, TSTATE_STATES,
        );
    }
}
/* </TESTS> */

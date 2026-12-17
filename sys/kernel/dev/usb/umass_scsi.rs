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
 * Copyright (c) 2001 The NetBSD Foundation, Inc.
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
 * Copyright (c) 2001 The NetBSD Foundation, Inc.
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
//! umass(4)'s SCSI adapter: `<dev/usb/umass_scsi.h>` and `dev/usb/umass_scsi.c`.
//!
//! Upstream: sys/dev/usb/umass_scsi.h @ 3ce1f3f79392, sys/dev/usb/umass_scsi.c @ 3ce1f3f79392
//! LZ: sys/dev/usb/umass_scsi.rs@e8249449d905
//!
//! `umass_scsi_attach` attaches a `scsibus` with one opening and two targets, the adapter
//! at 0 and the device at 1 with `maxlun + 1` LUNs. `umass_scsi_cmd` hands each command to
//! the wire protocol (`umass_bbb_transfer`, `umass_cbi_transfer`); `umass_scsi_cb` ends it,
//! fetching the sense data with a REQUEST SENSE of its own when the command failed or its
//! status is unknown. Commands with `SCSI_POLL` (the probe's, a dump's) run with the bus
//! polling and synchronous transfers, and have completed when the wire protocol returns.
//!
//! ## Deviations
//! - The header and the file share this module.
//! - `UMASS_DEBUG` is not in GENERIC: the `DPRINTF`s, the timing (`microtime`) and the
//!   target check of `umass_scsi_cmd` under it are absent.
//! - The command reaches the wire protocol as a copy of its first `cmdlen` bytes (at most
//!   the 16 of `struct scsi_generic`), which the wire protocol copies at once, as the C's
//!   `&xs->cmd` is.
//! - Bug B1 (docs/OPENBSD_BUGS.md row 500): the residue a command reports is at most its length.
//! - Bug B7 (row 504, the user's F3): a successful polled command reports success (`umass.rs`).
//! - Bug B8 (row 505): a command the wire protocol gives back (the device dying) ends
//!   `XS_DRIVER_STUFFUP`, where the C lost the REQUEST SENSE's transfer.
//! - `umass_scsi_detach` takes the child before `config_detach`; the C frees the bus softc
//!   even when the detach failed (unreachable with `DETACH_FORCE`), here nothing is freed but
//!   the handle.
//!
//! ## Redesign
//! - `struct umass_scsi_softc` is merged into the softc ([`UmassSoftc`]: `sc_open`,
//!   `sc_child` in its state, `sc_sense_cmd` built on the stack); the adapter
//!   ([`UmassAdapter`], `umass_scsi_switch`) and the io pool's source ([`UmassIo`],
//!   `umass_io_get`/`umass_io_put`) are counted handles on it, which scsibus holds.
//! - `umass_scsi_cb` and `umass_scsi_sense_cb` get the command back owned (the softc's
//!   parked [`Cmd`], taken once) and end it with `scsi_done`, no lock held.
//! - The status a polled command ends with is `umass_scsi_polled_error`, a function of the
//!   transfer's flags, its error and the softc's `polled_xfer_status`.

use alloc::boxed::Box;
use core::slice;

use hal::mem::malloc::MArc;
use hal::sync::slot::LoanSlot;
use hal::user::{bytes_of, zeroed};
use sysdefs::base::errno::Errno;
use sysdefs::dev::usb::usb::UsbDeviceInfo;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::autoconf::{config_detach, config_found};
use crate::dev::device::{Aux, DevRef};
use crate::dev::scsi::scsi_all::INQUIRY;
use crate::dev::scsi::scsi_all::{REQUEST_SENSE, SCSI_CMD_LUN_SHIFT, ScsiSense, ScsiSenseData};
use crate::dev::scsi::scsi_base::{scsi_done, scsi_iopool_init};
use crate::dev::scsi::scsiconf::{
    ADEV_NOSENSE, DEVID_F_PRINT, DEVID_SERIAL, IoSource, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_POLL,
    SDEV_ATAPI, SDEV_UFI, SDEV_UMASS, ScsiAdapter, ScsiIo, ScsiLink, ScsibusAttachArgs,
    XS_DRIVER_STUFFUP, XS_NOERROR, XS_RESET, XS_SENSE, XS_SHORTSENSE, XS_TIMEOUT, XsBox,
    devid_alloc, scsiprint,
};
use crate::dev::usb::umassvar::{
    CBWCDBLENGTH, Cb, Cmd, DIR_IN, DIR_NONE, DIR_OUT, STATUS_CMD_FAILED, STATUS_CMD_OK,
    STATUS_CMD_UNKNOWN, STATUS_WIRE_FAILED, UMASS_CPROTO_ATAPI, UMASS_CPROTO_UFI,
    UMASS_MAX_TRANSFER_SIZE, UmassSoftc,
};
use crate::dev::usb::usb_subr::usbd_fill_deviceinfo;
use crate::dev::usb::usbdi::{
    USBD_INVAL, USBD_NORMAL_COMPLETION, USBD_SYNCHRONOUS, USBD_TIMEOUT, UsbdStatus, usbd_is_dying,
    usbd_set_polling,
};
use crate::dev::usb::usbdi_util::usb_detach_wakeup;

/// `UMASS_SCSIID_HOST`.
pub const UMASS_SCSIID_HOST: u16 = 0x00;
/// `UMASS_SCSIID_DEVICE`.
pub const UMASS_SCSIID_DEVICE: u16 = 0x01;

/// `umass_scsi_switch`: the adapter scsibus calls, on the softc.
pub struct UmassAdapter(pub MArc<UmassSoftc>);

/// The io pool's source of `umass_io_get`/`umass_io_put`: one opening, on the softc.
pub struct UmassIo(pub MArc<UmassSoftc>);

/// `umass_scsi_attach`: a scsibus attached over the softc (its `config_found` counted in
/// `sc_refcnt`, the detach woken when it ends after the detach began).
pub fn umass_scsi_attach(dev: &DevRef, sc: &MArc<UmassSoftc>) {
    let saa = umass_scsi_saa(sc);

    sc.st.lock().refcnt += 1;
    let child = config_found(dev, &Aux::Typed(&saa), Some(&scsiprint));
    let wake = {
        let mut g = sc.st.lock();
        g.child = child;
        g.refcnt -= 1;
        g.refcnt < 0
    };
    if wake {
        usb_detach_wakeup(dev);
    }
}

/// The attach's `struct scsibus_attach_args`: the adapter and its io pool over `sc`, two
/// targets with the adapter at `UMASS_SCSIID_HOST`, `maxlun + 1` LUNs, one opening, the
/// quirk's bus quirks, `SDEV_UMASS` and the command protocol's flags.
pub fn umass_scsi_saa(sc: &MArc<UmassSoftc>) -> ScsibusAttachArgs {
    let flags = match sc.cmd {
        UMASS_CPROTO_UFI => SDEV_UFI | SDEV_ATAPI,
        UMASS_CPROTO_ATAPI => SDEV_ATAPI,
        // UMASS_CPROTO_RBC, UMASS_CPROTO_SCSI
        _ => 0,
    };

    let Some(pool) = scsi_iopool_init(
        Some(Box::new(UmassIo(sc.clone()))),
        hal::mem::malloc::M_WAITOK,
    ) else {
        kpanic(format_args!(
            "{}: allocation of the io pool failed",
            sc.xname()
        ));
    };
    ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(UmassAdapter(sc.clone())))),
        saa_pool: Some(pool),
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: sc.busquirks as u16,
        saa_flags: SDEV_UMASS | flags,
        saa_openings: 1,
        saa_adapter_target: UMASS_SCSIID_HOST,
        saa_adapter_buswidth: 2,
        // At most 16: the max LUN is clamped to 15 (bug B4).
        saa_luns: sc.maxlun + 1,
    }
}

/// `umass_scsi_detach`: the scsibus detached (its handle taken first).
pub fn umass_scsi_detach(sc: &UmassSoftc, flags: i32) -> Result<(), Errno> {
    let child = sc.st.lock().child.take();
    match child {
        Some(child) => config_detach(child, flags),
        None => Ok(()),
    }
}

/// `umass_scsi_probe`: a device alone on its bus (max LUN 0) gets a devid from its ids and
/// serial number.
pub fn umass_scsi_probe(sc: &UmassSoftc, link: &ScsiLink) -> Result<(), Errno> {
    // dont fake devids when more than one scsi device can attach.
    if sc.maxlun > 0 {
        return Ok(());
    }

    let mut udi = zeroed::<UsbDeviceInfo>();
    usbd_fill_deviceinfo(&sc.udev, &mut udi);

    // Create a fake devid using the vendor and product ids and the last 12 characters of
    // serial number, as recommended by Section 4.1.1 of the USB Mass Storage Class - Bulk
    // Only Transport spec.
    let serial = &udi.udi_serial;
    let len = serial.iter().position(|&b| b == 0).unwrap_or(serial.len());
    if len >= 12 {
        let buf = umass_scsi_devid(udi.udi_vendorNo, udi.udi_productNo, &serial[len - 12..len]);
        let _ = link.set_id(devid_alloc(DEVID_SERIAL, DEVID_F_PRINT, 20, &buf[..20]));
    }

    Ok(())
}

/// The fake devid's text: `"%04x%04x%s"` of the vendor, the product and the serial number's
/// last 12 characters (`serial`), NUL-terminated as the C's `buf[21]`.
pub fn umass_scsi_devid(vendor: u16, product: u16, serial: &[u8]) -> [u8; 21] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 21];
    for (i, shift) in [12u32, 8, 4, 0].into_iter().enumerate() {
        buf[i] = HEX[usize::from((vendor >> shift) & 0xf)];
        buf[4 + i] = HEX[usize::from((product >> shift) & 0xf)];
    }
    let n = serial.len().min(12);
    buf[8..8 + n].copy_from_slice(&serial[..n]);
    buf
}

/// `umass_scsi_cmd`: the adapter's `scsi_cmd`.
pub fn umass_scsi_cmd(sc: &MArc<UmassSoftc>, mut xs: XsBox) {
    if usbd_is_dying(&sc.udev) {
        xs.error = XS_DRIVER_STUFFUP;
        scsi_done(xs);
        return;
    }

    let mut cmd = [0u8; CBWCDBLENGTH];
    let cmdlen = xs.cmdlen.min(CBWCDBLENGTH);
    cmd[..cmdlen].copy_from_slice(&bytes_of(slice::from_ref(&xs.cmd))[..cmdlen]);

    let mut dir = DIR_NONE;
    if xs.datalen != 0 {
        match xs.flags & (SCSI_DATA_IN | SCSI_DATA_OUT) {
            SCSI_DATA_IN => dir = DIR_IN,
            SCSI_DATA_OUT => dir = DIR_OUT,
            _ => {}
        }
    }

    if xs.datalen > UMASS_MAX_TRANSFER_SIZE {
        printf(format_args!("umass_cmd: large datalen, {}\n", xs.datalen));
        xs.error = XS_DRIVER_STUFFUP;
        scsi_done(xs);
        return;
    }

    let lun = xs.link().lun as u8;
    let datalen = xs.datalen as u32;
    let timeout = xs.timeout as u32;
    let poll = xs.flags & SCSI_POLL != 0;
    let c = Cmd { xs, cb: Cb::Cmd };
    // scsi_done() has been called (or will be) by the end of the command.
    if poll {
        umass_poll_xfer(sc, lun, &cmd[..cmdlen], datalen, dir, timeout, c);
    } else {
        umass_wire_xfer(sc, lun, &cmd[..cmdlen], datalen, dir, timeout, c);
    }
}

/// `sc->sc_methods->wire_xfer(...)`; a command given back (the device dying, bug B8, or an
/// OUT command's data that cannot be read) ends `XS_DRIVER_STUFFUP`, a REQUEST SENSE with
/// its sense no longer pending.
#[allow(clippy::too_many_arguments, reason = "the C's wire_xfer")]
fn umass_wire_xfer(
    sc: &MArc<UmassSoftc>,
    lun: u8,
    cmd: &[u8],
    datalen: u32,
    dir: i32,
    timeout: u32,
    c: Cmd,
) {
    if let Err(mut c) = sc.methods.xfer(sc, lun, cmd, datalen, dir, timeout, c) {
        // The C's order (bug B8): wire_xfer returned without a word and the command was lost.
        #[cfg(test)]
        if crate::dev::usb::umass::fake::C_ORDER.with(core::cell::Cell::get) {
            crate::dev::usb::umass::fake::lose(c.xs);
            return;
        }
        if c.cb == Cb::Sense {
            sc.st.lock().sense = false;
        }
        c.xs.error = XS_DRIVER_STUFFUP;
        scsi_done(c.xs);
    }
}

/// `wire_xfer` with the bus polling and synchronous transfers (`SCSI_POLL`): the command has
/// ended when it returns.
#[allow(clippy::too_many_arguments, reason = "the C's wire_xfer")]
fn umass_poll_xfer(
    sc: &MArc<UmassSoftc>,
    lun: u8,
    cmd: &[u8],
    datalen: u32,
    dir: i32,
    timeout: u32,
    c: Cmd,
) {
    usbd_set_polling(&sc.udev, true);
    {
        let mut g = sc.st.lock();
        g.xfer_flags = USBD_SYNCHRONOUS;
        g.polled = USBD_INVAL;
    }
    umass_wire_xfer(sc, lun, cmd, datalen, dir, timeout, c);
    sc.st.lock().xfer_flags = 0;
    usbd_set_polling(&sc.udev, false);
}

/// The error a polled command ends with when it has none: the status of its last transfer
/// (`XS_NOERROR`, `XS_TIMEOUT`, `XS_DRIVER_STUFFUP`).
pub fn umass_scsi_polled_error(flags: i32, error: i32, polled: UsbdStatus) -> i32 {
    if flags & SCSI_POLL != 0 && error == XS_NOERROR {
        return match polled {
            USBD_NORMAL_COMPLETION => XS_NOERROR,
            USBD_TIMEOUT => XS_TIMEOUT,
            _ => XS_DRIVER_STUFFUP,
        };
    }
    error
}

/// `umass_scsi_cb`: the end of a command.
pub fn umass_scsi_cb(sc: &MArc<UmassSoftc>, mut xs: XsBox, residue: u32, status: i32) {
    // At most the command's length (bug B1).
    xs.resid = (residue as usize).min(xs.datalen);

    match status {
        STATUS_CMD_OK => xs.error = XS_NOERROR,
        // we can't issue REQUEST SENSE
        STATUS_CMD_UNKNOWN if xs.link().quirks() & ADEV_NOSENSE != 0 => {
            // If no residue and no other USB error, command succeeded. Some devices return a
            // short INQUIRY response, omitting response data from the "vendor specific data"
            // on...
            xs.error =
                if residue == 0 || (xs.cmd.opcode == INQUIRY && (residue as usize) < xs.datalen) {
                    XS_NOERROR
                } else {
                    XS_DRIVER_STUFFUP
                };
        }
        STATUS_CMD_UNKNOWN | STATUS_CMD_FAILED => {
            // fetch sense data
            let lun = xs.link().lun as u8;
            let sense_cmd = ScsiSense {
                opcode: REQUEST_SENSE,
                byte2: lun << SCSI_CMD_LUN_SHIFT,
                length: size_of::<ScsiSenseData>() as u8,
                ..ScsiSense::default()
            };
            let timeout = xs.timeout as u32;
            let poll = xs.flags & SCSI_POLL != 0;
            sc.st.lock().sense = true;
            let c = Cmd { xs, cb: Cb::Sense };
            let cmd = bytes_of(slice::from_ref(&sense_cmd));
            let len = size_of::<ScsiSenseData>() as u32;
            // scsi_done() has already been called (or will be) by the sense's end.
            if poll {
                umass_poll_xfer(sc, lun, cmd, len, DIR_IN, timeout, c);
            } else {
                umass_wire_xfer(sc, lun, cmd, len, DIR_IN, timeout, c);
            }
            return;
        }
        STATUS_WIRE_FAILED => xs.error = XS_RESET,
        _ => kpanic(format_args!(
            "{}: Unknown status {} in umass_scsi_cb",
            sc.xname(),
            status
        )),
    }

    if xs.flags & SCSI_POLL != 0 {
        let polled = sc.st.lock().polled;
        xs.error = umass_scsi_polled_error(xs.flags, xs.error, polled);
    }

    scsi_done(xs);
}

/// `umass_scsi_sense_cb`: finalise a completed autosense operation.
pub fn umass_scsi_sense_cb(sc: &MArc<UmassSoftc>, mut xs: XsBox, residue: u32, status: i32) {
    let polled = {
        let mut g = sc.st.lock();
        g.sense = false;
        g.polled
    };
    xs.error = match status {
        // getting sense data succeeded; 14 is a sense of 4 bytes, not 18 (XXX)
        STATUS_CMD_OK | STATUS_CMD_UNKNOWN if residue == 0 || residue == 14 => XS_SENSE,
        STATUS_CMD_OK | STATUS_CMD_UNKNOWN => XS_SHORTSENSE,
        _ => XS_DRIVER_STUFFUP,
    };

    xs.error = umass_scsi_polled_error(xs.flags, xs.error, polled);

    scsi_done(xs);
}

/// `umass_io_get`: the one opening, when free.
pub fn umass_io_get(sc: &UmassSoftc) -> Option<ScsiIo> {
    let mut g = sc.st.lock();
    if g.open {
        return None;
    }
    g.open = true;
    // just has to be non-NULL
    Some(ScsiIo(1))
}

/// `umass_io_put`: the opening given back.
pub fn umass_io_put(sc: &UmassSoftc, _io: ScsiIo) {
    sc.st.lock().open = false;
}

impl ScsiAdapter for UmassAdapter {
    /// `umass_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        umass_scsi_cmd(&self.0, xs);
    }

    /// `umass_scsi_probe`.
    fn dev_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        umass_scsi_probe(&self.0, link)
    }
}

impl IoSource for UmassIo {
    /// `umass_io_get`.
    fn io_get(&self) -> Option<ScsiIo> {
        umass_io_get(&self.0)
    }

    /// `umass_io_put`.
    fn io_put(&self, io: ScsiIo) {
        umass_io_put(&self.0, io);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of umass(4)'s SCSI adapter: the fake devid, the one opening, the bus's
    // arguments, the end of a command by status (bug B1's residue bound, ADEV_NOSENSE) and of
    // its sense, and the polled status table (bug B7's fix, the C's table).

    use std::{assert, assert_eq};

    use super::*;
    use crate::dev::scsi::scsi_all::TEST_UNIT_READY;
    use crate::dev::scsi::scsi_base::scsi_xs_put;
    use crate::dev::scsi::scsi_base::tests::link_with;
    use crate::dev::usb::umass::fake::{BBB, CBI_I_UFI, done, fixture, xfer};
    use crate::dev::usb::umassvar::UMASS_CPROTO_SCSI;
    use crate::dev::usb::usbdi::{USBD_IOERROR, USBD_STALLED};

    #[test]
    fn the_fake_devid_is_the_ids_and_the_serials_last_twelve() {
        let b = umass_scsi_devid(0x46f4, 0x0001, b"0123456789ab");
        assert_eq!(&b[..20], b"46f400010123456789ab");
        assert_eq!(b[20], 0);
        let b = umass_scsi_devid(0xabcd, 0xef01, b"ZZZZZZZZZZZZ");
        assert_eq!(&b[..8], b"abcdef01");
    }

    #[test]
    fn the_one_opening_is_taken_once() {
        let fx = fixture(&BBB, 0, 0);
        let io = UmassIo(fx.sc.clone());
        let got = io.io_get().expect("the opening");
        assert_ne!(got.0, 0, "non-NULL");
        assert!(io.io_get().is_none());
        io.io_put(got);
        assert!(io.io_get().is_some());
    }

    #[test]
    fn the_scsibus_gets_the_c_values() {
        let fx = fixture(&BBB, 0, 0);
        let saa = umass_scsi_saa(&fx.sc);
        assert_eq!(fx.sc.cmd, UMASS_CPROTO_SCSI);
        assert_eq!(saa.saa_flags, SDEV_UMASS);
        assert_eq!(
            (
                saa.saa_adapter_buswidth,
                saa.saa_adapter_target,
                saa.saa_openings
            ),
            (2, UMASS_SCSIID_HOST, 1)
        );
        assert_eq!(saa.saa_luns, 1);
        assert_eq!((saa.saa_quirks, saa.saa_wwpn, saa.saa_wwnn), (0, 0, 0));
        assert!(saa.saa_pool.is_some());
        drop(saa);
        drop(fx);

        // Bug B4: at most 16 LUNs.
        let fx = fixture(&BBB, 200, 0);
        assert_eq!(umass_scsi_saa(&fx.sc).saa_luns, 16);
        drop(fx);

        let fx = fixture(&CBI_I_UFI, 0, 0);
        assert_eq!(
            umass_scsi_saa(&fx.sc).saa_flags,
            SDEV_UMASS | SDEV_UFI | SDEV_ATAPI
        );
    }

    #[test]
    fn a_command_ends_by_its_status() {
        let fx = fixture(&BBB, 0, 0);
        let tur = [TEST_UNIT_READY, 0, 0, 0, 0, 0];
        // (status, residue, datalen) -> error, resid
        let table = [
            (STATUS_CMD_OK, 0, 512, XS_NOERROR, 0),
            (STATUS_CMD_OK, 12, 512, XS_NOERROR, 12),
            // Bug B1: the residue is bounded by the length.
            (STATUS_CMD_OK, 4096, 512, XS_NOERROR, 512),
            (STATUS_WIRE_FAILED, 512, 512, XS_RESET, 512),
        ];
        for (status, residue, datalen, error, resid) in table {
            let xs = xfer(&fx.link, &tur, SCSI_DATA_IN, datalen);
            umass_scsi_cb(&fx.sc, xs, residue, status);
            let d = done();
            assert_eq!(
                (d[0].error, d[0].resid),
                (error, resid),
                "{status} {residue}"
            );
            for xs in d {
                scsi_xs_put(xs);
            }
        }

        // ADEV_NOSENSE: an unknown status ends without REQUEST SENSE.
        let link = link_with(
            1,
            Some(Box::new(UmassIo(fx.sc.clone()))),
            Box::new(UmassAdapter(fx.sc.clone())),
            b"umass0",
            ADEV_NOSENSE,
        );
        let inq = [INQUIRY, 0, 0, 0, 36, 0];
        for (cdb, residue, error) in [
            (tur, 0, XS_NOERROR),
            (inq, 4, XS_NOERROR),
            (inq, 36, XS_DRIVER_STUFFUP),
            (tur, 4, XS_DRIVER_STUFFUP),
        ] {
            let xs = xfer(&link, &cdb, SCSI_DATA_IN, 36);
            umass_scsi_cb(&fx.sc, xs, residue, STATUS_CMD_UNKNOWN);
            let d = done();
            assert_eq!(d.len(), 1);
            assert_eq!(d[0].error, error, "{:x} {residue}", cdb[0]);
            for xs in d {
                scsi_xs_put(xs);
            }
        }
        assert_eq!(fx.hc.inflight(), 0, "no REQUEST SENSE");
    }

    #[test]
    fn a_sense_ends_by_its_residue() {
        let fx = fixture(&BBB, 0, 0);
        let tur = [TEST_UNIT_READY, 0, 0, 0, 0, 0];
        for (status, residue, error) in [
            (STATUS_CMD_OK, 0, XS_SENSE),
            // A 4-byte sense of an 18-byte request: the C's XXX, taken as whole.
            (STATUS_CMD_UNKNOWN, 14, XS_SENSE),
            (STATUS_CMD_OK, 4, XS_SHORTSENSE),
            (STATUS_CMD_FAILED, 0, XS_DRIVER_STUFFUP),
            (STATUS_WIRE_FAILED, 0, XS_DRIVER_STUFFUP),
        ] {
            fx.sc.st.lock().sense = true;
            let xs = xfer(&fx.link, &tur, 0, 0);
            umass_scsi_sense_cb(&fx.sc, xs, residue, status);
            let d = done();
            assert_eq!(d[0].error, error, "{status} {residue}");
            assert!(!fx.sc.st.lock().sense);
            for xs in d {
                scsi_xs_put(xs);
            }
        }
    }

    #[test]
    fn a_polled_command_takes_its_transfers_status() {
        let table = [
            (SCSI_POLL, XS_NOERROR, USBD_NORMAL_COMPLETION, XS_NOERROR),
            (SCSI_POLL, XS_NOERROR, USBD_TIMEOUT, XS_TIMEOUT),
            (SCSI_POLL, XS_NOERROR, USBD_INVAL, XS_DRIVER_STUFFUP),
            (SCSI_POLL, XS_NOERROR, USBD_STALLED, XS_DRIVER_STUFFUP),
            (SCSI_POLL, XS_NOERROR, USBD_IOERROR, XS_DRIVER_STUFFUP),
            // An error already set is kept, and a command that did not poll is untouched.
            (SCSI_POLL, XS_SENSE, USBD_TIMEOUT, XS_SENSE),
            (0, XS_NOERROR, USBD_INVAL, XS_NOERROR),
        ];
        for (flags, error, polled, want) in table {
            assert_eq!(umass_scsi_polled_error(flags, error, polled), want);
        }
    }
}
/* </TESTS> */

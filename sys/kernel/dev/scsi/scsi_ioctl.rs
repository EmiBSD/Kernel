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
 * Copyright (c) 1994 Charles Hannum.  All rights reserved.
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
 *	This product includes software developed by Charles Hannum.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Contributed by HD Associates (hd@world.std.com).
 * Copyright (c) 1992, 1993 HD Associates
 *
 * Berkeley style copyright.
 */
/* </LICENSES> */

/* <CODE> */
//! The SCSI midlayer's ioctls, which a device driver (`sdioctl`, `cdioctl`, ...) hands on
//! for the commands it does not know: a device's address (`SCIOCIDENTIFY`), raw SCSI
//! commands (`SCIOCCOMMAND`), ATA pass-through (`ATAIOCCOMMAND`) and the debug level
//! (`SCIOCDEBUG`); anything else goes to the adapter's `ioctl`.
//!
//! Upstream: sys/scsi/scsi_ioctl.c @ 3ce1f3f79392
//! LZ: sys/scsi/scsi_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - `caddr_t addr` is the kernel copy of the argument as a byte slice, as `d_ioctl` gets it;
//!   the request structures are read out of it and written back into it whole, where the C
//!   changes them in place. An argument too short for its structure is `EINVAL`, which
//!   `ioctl(2)`'s copy of `IOCPARM_LEN(cmd)` bytes never gives.
//! - The data buffer is the transfer's own `malloc(9)` array of type `M_DEVBUF`, zeroed,
//!   freed with the transfer when it is given back, where the C takes it from
//!   `dma_alloc(PR_WAITOK | PR_ZERO)` (the `dma*` pools): a command's buffer is counted in
//!   `vmstat -m`'s `devbuf` line instead of the `dma<size>` pools' lines while it runs.
//! - `SCSIDEBUG` is not configured: the `SC_DEBUG`/`SC_DEBUG_SENSE` sites are comments.
//!   `SCIOCDEBUG` still sets the link's `SDEV_DB1`..`SDEV_DB4` bits, as in C.
//! - `ATAIOCCOMMAND` ignores the request's `timeout` (the transfer keeps the midlayer's 10
//!   seconds) and answers `ATACMD_OK` for a command that ended with sense data (the C's
//!   "XXX this is not right"): both kept as the C, since userland would see the fix
//!   (docs/OPENBSD_BUGS.md).
//! - The `DIAGNOSTIC` panic for an impossible command in the second `switch` cannot be
//!   reached: the first `match` returns for every other command and names the one of the
//!   three it lets through ([`Own`]), so the second is exhaustive.
//!
//! ## Redesign
//! - N7.4a2: written into the kernel beside `bsd`'s copy (the flip is N7.4f), over the
//!   kernel's `scsi_base`: the transfer is an owned box ([`XsBox`]) moved into
//!   `scsi_xs_sync` and given back by `scsi_xs_put`, its data an owned array
//!   (`XsData::Owned`), so LZ's `DmaBuf` with its raw pointer, `set_data` and `clear_data`
//!   (one `unsafe`) go; the user's buffer is copied through `hal::user::UserPtr`'s slices.
//!   The link is a counted handle ([`LinkRef`]); the bus's unit for `SCIOCIDENTIFY` is the
//!   bus's words' `bus_unit`; the adapter's `ioctl` is its trait method over the argument's
//!   bytes (no raw pointer).
//! - Every check of the C is kept, in the C's order: the read-safe opcode table for
//!   `SCIOCCOMMAND` without `FWRITE`, `EPERM` without `FWRITE` for the others of the three,
//!   `cmdlen > sizeof(struct scsi_generic)` -> `EFAULT` (which also keeps the copy inside
//!   the request's 16-byte `cmd`), `datalen > MAXPHYS` -> `EINVAL`, before any transfer is
//!   taken.

use core::mem::size_of;

use hal::mem::malloc::{M_WAITOK, MArray};
use hal::mem::pod;
use hal::user::{UserPtr, bytes_of, bytes_of_mut};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::dev::ataio::{
    ATACMD_ERROR, ATACMD_OK, ATACMD_READ, ATACMD_WRITE, ATAIOCCOMMAND, Atareq,
};
use sysdefs::dev::scsiio::{
    SCCMD_BUSY, SCCMD_OK, SCCMD_READ, SCCMD_SENSE, SCCMD_TIMEOUT, SCCMD_UNKNOWN, SCCMD_WRITE,
    SCIOCCOMMAND, SCIOCDEBUG, SCIOCIDENTIFY, SENSEBUFLEN, ScsiAddr, Scsireq, TYPE_ATAPI, TYPE_SCSI,
};
use sysdefs::file::fcntl::FWRITE;

use crate::base::prf::printf;
use crate::dev::device::M_DEVBUF;
use crate::dev::scsi::scsi_all::{
    ATA_PASSTHRU_12, ATA_PASSTHRU_PROTO_NON_DATA, ATA_PASSTHRU_PROTO_PIO_DATAIN,
    ATA_PASSTHRU_PROTO_PIO_DATAOUT, ATA_PASSTHRU_T_DIR_READ, ATA_PASSTHRU_T_DIR_WRITE,
    ATA_PASSTHRU_T_LEN_NONE, ATA_PASSTHRU_T_LEN_SECTOR_COUNT, ScsiAtaPassthru12, ScsiGeneric,
    ScsiSenseData,
};
use crate::dev::scsi::scsi_base::{scsi_xs_get, scsi_xs_put, scsi_xs_sync};
use crate::dev::scsi::scsi_debug::{SDEV_DB1, SDEV_DB2, SDEV_DB3, SDEV_DB4};
use crate::dev::scsi::scsiconf::{
    LinkRef, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_SILENT, SDEV_ATAPI, SDEV_DBX, SDEV_UMASS, XS_BUSY,
    XS_NOERROR, XS_SENSE, XS_SHORTSENSE, XS_TIMEOUT, XsBox, XsData,
};
use crate::fs::buf::MAXPHYS;

/// Builds `scsi_readsafe_cmd[]` from the opcodes that only read.
const fn readsafe(opcodes: &[u8]) -> [bool; 256] {
    let mut t = [false; 256];
    let mut i = 0;
    while i < opcodes.len() {
        t[opcodes[i] as usize] = true;
        i += 1;
    }
    t
}

/// `scsi_readsafe_cmd[]`: the commands `SCIOCCOMMAND` allows without `FWRITE`.
pub const SCSI_READSAFE_CMD: [bool; 256] = readsafe(&[
    0x00, // TEST UNIT READY
    0x03, // REQUEST SENSE
    0x08, // READ(6)
    0x12, // INQUIRY
    0x1a, // MODE SENSE
    0x1b, // START STOP
    0x23, // READ FORMAT CAPACITIES
    0x25, // READ CDVD CAPACITY
    0x28, // READ(10)
    0x2b, // SEEK
    0x2f, // VERIFY(10)
    0x3c, // READ BUFFER
    0x3e, // READ LONG
    0x42, // READ SUBCHANNEL
    0x43, // READ TOC PMA ATIP
    0x44, // READ HEADER
    0x45, // PLAY AUDIO(10)
    0x46, // GET CONFIGURATION
    0x47, // PLAY AUDIO MSF
    0x48, // PLAY AUDIO TI
    0x4a, // GET EVENT STATUS NOTIFICATION
    0x4b, // PAUSE RESUME
    0x4e, // STOP PLAY SCAN
    0x51, // READ DISC INFO
    0x52, // READ TRACK RZONE INFO
    0x5a, // MODE SENSE(10)
    0x88, // READ(16)
    0x8f, // VERIFY(16)
    0xa4, // REPORT KEY
    0xa5, // PLAY AUDIO(12)
    0xa8, // READ(12)
    0xac, // GET PERFORMANCE
    0xad, // READ DVD STRUCTURE
    0xb9, // READ CD MSF
    0xba, // SCAN
    0xbc, // PLAY CD
    0xbd, // MECHANISM STATUS
    0xbe, // READ CD
]);

/// The three commands `scsi_do_ioctl` runs itself, once their permission is checked.
enum Own {
    /// `SCIOCCOMMAND`.
    Command,
    /// `ATAIOCCOMMAND`.
    Ata,
    /// `SCIOCDEBUG`.
    Debug,
}

/// `*(T *)addr`: the request out of the argument's bytes.
fn ioctl_arg<T: AbiPod>(addr: &[u8]) -> Result<T, Errno> {
    pod::at(addr, 0).ok_or(Errno::EINVAL)
}

/// The request back into the argument's bytes.
fn ioctl_ret<T: AbiPod>(addr: &mut [u8], v: &T) -> Result<(), Errno> {
    if pod::put(addr, 0, v) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// Gives `xs` its data: `len` zeroed bytes of its own (`dma_alloc(len, PR_WAITOK |
/// PR_ZERO)`), into which the user's `copy_in` buffer is copied when there is one; nothing
/// for 0.
fn xs_data(xs: &mut XsBox, len: usize, copy_in: Option<usize>) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    let Some(mut buf) = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    let copied = match copy_in {
        Some(databuf) => UserPtr::<u8>::new(databuf).copyin_slice(&mut buf),
        None => Ok(()),
    };
    xs.data = XsData::Owned(buf);
    xs.datalen = len;
    copied
}

/// Copies the transfer's data out to the user's `databuf`, when it has any.
fn xs_copyout(xs: &XsBox, databuf: usize) -> Result<(), Errno> {
    match &xs.data {
        XsData::Owned(buf) => UserPtr::<u8>::new(databuf).copyout_slice(buf),
        _ => Ok(()),
    }
}

/// `scsi_ioc_cmd`: runs the raw command `screq` on `link`.
fn scsi_ioc_cmd(link: &LinkRef, screq: &mut Scsireq) -> Result<(), Errno> {
    let cmdlen = usize::from(screq.cmdlen);
    if cmdlen > size_of::<ScsiGeneric>() {
        return Err(Errno::EFAULT);
    }
    if screq.datalen > MAXPHYS as u64 {
        return Err(Errno::EINVAL);
    }
    let datalen = screq.datalen as usize;

    let Some(mut xs) = scsi_xs_get(link, 0) else {
        return Err(Errno::ENOMEM);
    };

    bytes_of_mut(core::slice::from_mut(&mut xs.cmd))[..cmdlen]
        .copy_from_slice(&screq.cmd[..cmdlen]);
    xs.cmdlen = cmdlen;

    // The buffer, with the user's data in it for SCCMD_WRITE.
    let copy_in = (screq.flags & SCCMD_WRITE != 0).then_some(screq.databuf);
    if let Err(e) = xs_data(&mut xs, datalen, copy_in) {
        scsi_xs_put(xs);
        return Err(e);
    }
    if screq.flags & SCCMD_READ != 0 {
        xs.flags |= SCSI_DATA_IN;
    }
    if screq.flags & SCCMD_WRITE != 0 {
        xs.flags |= SCSI_DATA_OUT;
    }

    xs.flags |= SCSI_SILENT; // User is responsible for errors.
    xs.timeout = screq.timeout as i32;
    xs.retries = 0; // user must do the retries; ignored

    // The C ignores the result: the outcome is in xs->error.
    let (xs, _) = scsi_xs_sync(xs);

    screq.status = xs.status;
    screq.retsts = match xs.error {
        XS_NOERROR => {
            // probably rubbish
            screq.datalen_used = xs.datalen.wrapping_sub(xs.resid) as u64;
            SCCMD_OK
        }
        XS_SENSE => {
            // SC_DEBUG_SENSE(xs): SCSIDEBUG is not configured.
            copy_sense(&xs.sense, screq);
            SCCMD_SENSE
        }
        XS_SHORTSENSE => {
            // SC_DEBUG_SENSE(xs): SCSIDEBUG is not configured.
            printf(format_args!("XS_SHORTSENSE\n"));
            copy_sense(&xs.sense, screq);
            SCCMD_UNKNOWN
        }
        XS_TIMEOUT => SCCMD_TIMEOUT,
        XS_BUSY => SCCMD_BUSY,
        // XS_DRIVER_STUFFUP, which the C names, and every other error.
        _ => SCCMD_UNKNOWN,
    };

    let err = if screq.flags & SCCMD_READ != 0 {
        xs_copyout(&xs, screq.databuf)
    } else {
        Ok(())
    };
    scsi_xs_put(xs);
    err
}

/// Copies the transfer's sense data into `screq` (`senselen_used = min(sizeof(xs->sense),
/// sizeof(screq->sense))`).
fn copy_sense(sense: &ScsiSenseData, screq: &mut Scsireq) {
    let n = size_of::<ScsiSenseData>().min(SENSEBUFLEN);
    screq.senselen_used = n as u8;
    screq.sense[..n].copy_from_slice(&bytes_of(core::slice::from_ref(sense))[..n]);
}

/// `scsi_ioc_ata_cmd`: runs the ATA command `atareq` on `link` through ATA PASS-THROUGH(12).
fn scsi_ioc_ata_cmd(link: &LinkRef, atareq: &mut Atareq) -> Result<(), Errno> {
    if atareq.datalen > MAXPHYS as u64 {
        return Err(Errno::EINVAL);
    }
    let datalen = atareq.datalen as usize;

    let Some(mut xs) = scsi_xs_get(link, 0) else {
        return Err(Errno::ENOMEM);
    };

    let cdb = xs.cmd_mut::<ScsiAtaPassthru12>();
    cdb.opcode = ATA_PASSTHRU_12;
    if datalen > 0 {
        if atareq.flags & ATACMD_READ != 0 {
            cdb.count_proto = ATA_PASSTHRU_PROTO_PIO_DATAIN;
            cdb.flags = ATA_PASSTHRU_T_DIR_READ;
        } else {
            cdb.count_proto = ATA_PASSTHRU_PROTO_PIO_DATAOUT;
            cdb.flags = ATA_PASSTHRU_T_DIR_WRITE;
        }
        cdb.flags |= ATA_PASSTHRU_T_LEN_SECTOR_COUNT;
    } else {
        cdb.count_proto = ATA_PASSTHRU_PROTO_NON_DATA;
        cdb.flags = ATA_PASSTHRU_T_LEN_NONE;
    }
    cdb.features = atareq.features;
    cdb.sector_count = atareq.sec_count;
    cdb.lba_low = atareq.sec_num;
    cdb.lba_mid = atareq.cylinder as u8;
    cdb.lba_high = (atareq.cylinder >> 8) as u8;
    cdb.device = atareq.head & 0x0f;
    cdb.command = atareq.command;
    xs.cmdlen = size_of::<ScsiAtaPassthru12>();

    let copy_in = (atareq.flags & ATACMD_WRITE != 0).then_some(atareq.databuf);
    if let Err(e) = xs_data(&mut xs, datalen, copy_in) {
        scsi_xs_put(xs);
        return Err(e);
    }
    if atareq.flags & ATACMD_READ != 0 {
        xs.flags |= SCSI_DATA_IN;
    }
    if atareq.flags & ATACMD_WRITE != 0 {
        xs.flags |= SCSI_DATA_OUT;
    }

    xs.flags |= SCSI_SILENT; // User is responsible for errors.
    xs.retries = 0; // user must do the retries; ignored

    // The C ignores the result: the outcome is in xs->error.
    let (xs, _) = scsi_xs_sync(xs);

    atareq.retsts = match xs.error {
        // SC_DEBUG_SENSE(xs) for the sense cases (SCSIDEBUG is not configured); the C says
        // "XXX this is not right" and falls through to XS_NOERROR (the module's deviations).
        XS_SENSE | XS_SHORTSENSE | XS_NOERROR => ATACMD_OK,
        _ => ATACMD_ERROR,
    };

    let err = if atareq.flags & ATACMD_READ != 0 {
        xs_copyout(&xs, atareq.databuf)
    } else {
        Ok(())
    };
    scsi_xs_put(xs);
    err
}

/// `scsi_do_ioctl`: something (e.g. another driver) has called us with a link for a
/// target/LUN/adapter and a SCSI-specific ioctl to perform; `addr` is the kernel copy of
/// the argument (`d_ioctl`'s `data`), `flag` the open file's flags (`FWRITE`).
pub fn scsi_do_ioctl(link: &LinkRef, cmd: u64, addr: &mut [u8], flag: i32) -> Result<(), Errno> {
    // SC_DEBUG(link, SDEV_DB2, ("scsi_do_ioctl(0x%lx)\n", cmd)): SCSIDEBUG is not configured.

    let own = match cmd {
        SCIOCIDENTIFY => {
            let sca = ScsiAddr {
                r#type: if link.flags() & (SDEV_ATAPI | SDEV_UMASS) == 0 {
                    // A 'real' SCSI target.
                    TYPE_SCSI
                } else {
                    // An 'emulated' SCSI target.
                    TYPE_ATAPI
                },
                scbus: link.bus.bus_unit,
                target: i32::from(link.target),
                lun: i32::from(link.lun),
            };
            return ioctl_ret(addr, &sca);
        }
        SCIOCCOMMAND => {
            if SCSI_READSAFE_CMD[usize::from(ioctl_arg::<Scsireq>(addr)?.cmd[0])] {
                Own::Command
            } else if flag & FWRITE == 0 {
                return Err(Errno::EPERM);
            } else {
                Own::Command
            }
        }
        ATAIOCCOMMAND | SCIOCDEBUG => {
            if flag & FWRITE == 0 {
                return Err(Errno::EPERM);
            }
            if cmd == ATAIOCCOMMAND {
                Own::Ata
            } else {
                Own::Debug
            }
        }
        _ => return link.bus.adapter.ioctl(link, cmd, addr, flag),
    };

    match own {
        Own::Command => {
            let mut screq = ioctl_arg::<Scsireq>(addr)?;
            let r = scsi_ioc_cmd(link, &mut screq);
            ioctl_ret(addr, &screq)?;
            r
        }
        Own::Ata => {
            let mut atareq = ioctl_arg::<Atareq>(addr)?;
            let r = scsi_ioc_ata_cmd(link, &mut atareq);
            ioctl_ret(addr, &atareq)?;
            r
        }
        Own::Debug => {
            let level = ioctl_arg::<i32>(addr)?;

            // SC_DEBUG(link, SDEV_DB3, ("debug set to %d\n", level)): not configured.
            link.flags_clr(SDEV_DBX); // clear debug bits
            for (bit, db) in [(1, SDEV_DB1), (2, SDEV_DB2), (4, SDEV_DB3), (8, SDEV_DB4)] {
                if level & bit != 0 {
                    link.flags_set(db);
                }
            }
            Ok(())
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `scsi_ioctl.rs`: the read-safe table and every check of the C (the
    // permissions, the command and data lengths), then the three commands against a scripted
    // adapter, their data through the host's user memory.

    use std::boxed::Box;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use super::*;
    use crate::dev::scsi::scsi_all::{SKEY_ILLEGAL_REQUEST, SSD_ERRCODE_CURRENT};
    use crate::dev::scsi::scsi_base::{
        scsi_copy_internal_data, scsi_done, scsi_init, scsi_iopool_init,
    };
    use crate::dev::scsi::scsiconf::{
        BusShared, SDEV_NO_ADAPTER_TARGET, ScsiAdapter, ScsiLink, XS_DRIVER_STUFFUP, XS_SELTIMEOUT,
    };
    use crate::testutil::{self, USER_BASE, user_bytes};
    use hal::mem::malloc::MArc;
    use sysdefs::dev::ataio::ATACMD_TIMEOUT;

    /// The user buffer of these tests (`hal::arch::host::copy`'s argument range).
    const UBUF: usize = USER_BASE + 0xf800;
    /// An address no user page backs.
    const UBAD: usize = USER_BASE - 0x1000;

    /// What the adapter saw: each command's CDB and the data it carried, and the ioctls it
    /// was handed.
    #[derive(Default)]
    struct Seen {
        cdbs: Mutex<Vec<Vec<u8>>>,
        data: Mutex<Vec<Vec<u8>>>,
        flags: Mutex<Vec<i32>>,
        ioctls: Mutex<Vec<u64>>,
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers by opcode: INQUIRY 32 bytes of a pattern, WRITE(10) fine, REQUEST SENSE with
    /// ILLEGAL REQUEST sense, SEND DIAGNOSTIC with short sense, SEEK a timeout, START STOP
    /// busy, ATA PASS-THROUGH(12) by its ATA command (IDENTIFY 512 bytes, CHECK POWER MODE
    /// sense, anything else a stuffup), any other a selection timeout.
    struct Script(Arc<Seen>);

    impl ScsiAdapter for Script {
        fn scsi_cmd(&self, mut xs: XsBox) {
            let cdb = bytes_of(core::slice::from_ref(&xs.cmd))[..xs.cmdlen].to_vec();
            lock(&self.0.data).push(xs.data_bytes().map(<[u8]>::to_vec).unwrap_or_default());
            lock(&self.0.flags).push(xs.flags);
            let sense = |xs: &mut XsBox, error| {
                let mut sense = ScsiSenseData::new();
                sense.error_code = SSD_ERRCODE_CURRENT;
                sense.flags = SKEY_ILLEGAL_REQUEST;
                xs.sense = sense;
                xs.status = 0x02;
                xs.error = error;
            };
            match (cdb[0], cdb.get(9).copied()) {
                (0x12, _) => {
                    let reply: Vec<u8> = (0..32).collect();
                    scsi_copy_internal_data(&mut xs, &reply);
                    xs.error = XS_NOERROR;
                }
                (0x2a, _) => xs.error = XS_NOERROR,
                (0x03, _) => sense(&mut xs, XS_SENSE),
                (0x1d, _) => sense(&mut xs, XS_SHORTSENSE),
                (0x2b, _) => xs.error = XS_TIMEOUT,
                (0x1b, _) => xs.error = XS_BUSY,
                (ATA_PASSTHRU_12, Some(0xec)) => {
                    let reply: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
                    scsi_copy_internal_data(&mut xs, &reply);
                    xs.error = XS_NOERROR;
                }
                (ATA_PASSTHRU_12, Some(0xe5)) => sense(&mut xs, XS_SENSE),
                (ATA_PASSTHRU_12, _) => xs.error = XS_DRIVER_STUFFUP,
                _ => xs.error = XS_SELTIMEOUT,
            }
            lock(&self.0.cdbs).push(cdb);
            scsi_done(xs);
        }
        fn ioctl(
            &self,
            _link: &ScsiLink,
            cmd: u64,
            _data: &mut [u8],
            _flag: i32,
        ) -> Result<(), Errno> {
            lock(&self.0.ioctls).push(cmd);
            Err(Errno::ENODEV)
        }
    }

    /// The user memory's lock, a link (target 2, LUN 1) on bus 3 of the scripted adapter,
    /// and what the adapter saw.
    fn setup() -> (MutexGuard<'static, ()>, LinkRef, Arc<Seen>) {
        let mem = lock(&testutil::MEMORY);
        testutil::install();
        scsi_init();
        let seen = Arc::new(Seen::default());
        let bus = BusShared {
            adapter: Box::new(Script(seen.clone())),
            pool: None,
            adapter_xname: *b"tscsi0\0\0\0\0\0\0\0\0\0\0",
            quirks: 0,
            flags: 0,
            openings: 1,
            buswidth: 8,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 8,
            bus_unit: 3,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        let link = LinkRef::new(ScsiLink::new(bus, 2, 1), M_WAITOK).expect("link");
        assert!(link.set_pool(scsi_iopool_init(None, M_WAITOK).expect("pool")));
        (mem, link, seen)
    }

    fn arg<T: AbiPod>(v: &T) -> Vec<u8> {
        bytes_of(core::slice::from_ref(v)).to_vec()
    }

    fn screq(cdb: &[u8], flags: u64, datalen: u64) -> Scsireq {
        let mut r = Scsireq::new();
        r.cmd[..cdb.len()].copy_from_slice(cdb);
        r.cmdlen = cdb.len() as u8;
        r.flags = flags;
        r.databuf = UBUF;
        r.datalen = datalen;
        r.timeout = 5000;
        r
    }

    /// `SCIOCCOMMAND` of `r` with `flag`: the result and the request as it came back.
    fn command(link: &LinkRef, r: &Scsireq, flag: i32) -> (Result<(), Errno>, Scsireq) {
        let mut buf = arg(r);
        let res = scsi_do_ioctl(link, SCIOCCOMMAND, &mut buf, flag);
        (res, ioctl_arg(&buf).expect("a scsireq"))
    }

    #[test]
    fn readsafe_table_lists_the_reading_commands() {
        assert_eq!(SCSI_READSAFE_CMD.iter().filter(|&&b| b).count(), 38);
        for op in [0x00, 0x03, 0x08, 0x12, 0x28, 0x5a, 0x88, 0xa8, 0xbe] {
            assert!(SCSI_READSAFE_CMD[op], "{op:#x}");
        }
        // WRITE(6), WRITE(10), FORMAT UNIT, SEND DIAGNOSTIC, WRITE(16), ATA PASS-THROUGH(12).
        for op in [0x0a, 0x2a, 0x04, 0x1d, 0x8a, 0xa1] {
            assert!(!SCSI_READSAFE_CMD[op], "{op:#x}");
        }
    }

    #[test]
    fn identify_reports_the_address() {
        let (_mem, link, _seen) = setup();
        let mut buf = [0u8; size_of::<ScsiAddr>()];
        assert_eq!(scsi_do_ioctl(&link, SCIOCIDENTIFY, &mut buf, 0), Ok(()));
        let sca: ScsiAddr = ioctl_arg(&buf).expect("addr");
        assert_eq!(
            (sca.r#type, sca.scbus, sca.target, sca.lun),
            (TYPE_SCSI, 3, 2, 1)
        );
        for emulated in [SDEV_UMASS, SDEV_ATAPI] {
            link.flags_set(emulated);
            assert_eq!(scsi_do_ioctl(&link, SCIOCIDENTIFY, &mut buf, 0), Ok(()));
            assert_eq!(
                ioctl_arg::<ScsiAddr>(&buf).expect("addr").r#type,
                TYPE_ATAPI
            );
            link.flags_clr(emulated);
        }
    }

    // The C's checks, each before a transfer is taken: nothing reaches the adapter.
    #[test]
    fn the_checks_come_first() {
        let (_mem, link, seen) = setup();
        // WRITE(10) needs FWRITE; INQUIRY does not.
        let w = screq(&[0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0], SCCMD_WRITE, 0);
        assert_eq!(command(&link, &w, 0).0, Err(Errno::EPERM));
        // ATAIOCCOMMAND and SCIOCDEBUG always do.
        let mut abuf = arg(&hal::user::zeroed::<Atareq>());
        assert_eq!(
            scsi_do_ioctl(&link, ATAIOCCOMMAND, &mut abuf, 0),
            Err(Errno::EPERM)
        );
        let mut lvl = arg(&5i32);
        assert_eq!(
            scsi_do_ioctl(&link, SCIOCDEBUG, &mut lvl, 0),
            Err(Errno::EPERM)
        );
        // A CDB longer than struct scsi_generic, data longer than MAXPHYS.
        let mut long = screq(&[0x12], SCCMD_READ, 0);
        long.cmdlen = 17;
        assert_eq!(command(&link, &long, FWRITE).0, Err(Errno::EFAULT));
        let big = screq(&[0x12, 0, 0, 0, 36, 0], SCCMD_READ, MAXPHYS as u64 + 1);
        assert_eq!(command(&link, &big, 0).0, Err(Errno::EINVAL));
        let mut a = hal::user::zeroed::<Atareq>();
        a.datalen = MAXPHYS as u64 + 1;
        let mut abuf = arg(&a);
        assert_eq!(
            scsi_do_ioctl(&link, ATAIOCCOMMAND, &mut abuf, FWRITE),
            Err(Errno::EINVAL)
        );
        assert!(lock(&seen.cdbs).is_empty());
        // MAXPHYS itself is allowed.
        let mut max = screq(&[0x12, 0, 0, 0, 36, 0], SCCMD_READ, MAXPHYS as u64);
        // 64 KiB of user memory: the memory file system's range, which needs MEMORY too.
        max.databuf = USER_BASE + 0x1_0000;
        assert_eq!(command(&link, &max, 0).0, Ok(()));
        // Any other command is the adapter's.
        assert_eq!(
            scsi_do_ioctl(&link, 0x2000_5107, &mut lvl, FWRITE),
            Err(Errno::ENODEV)
        );
        assert_eq!(*lock(&seen.ioctls), [0x2000_5107]);
    }

    #[test]
    fn a_read_command_copies_its_data_out() {
        let (_mem, link, seen) = setup();
        UserPtr::<u8>::new(UBUF)
            .copyout_slice(&[0xee; 64])
            .expect("user memory");
        let r = screq(&[0x12, 0, 0, 0, 36, 0], SCCMD_READ, 36);
        let (res, back) = command(&link, &r, 0);
        assert_eq!(res, Ok(()));
        assert_eq!(
            (back.retsts, back.status, back.datalen_used),
            (SCCMD_OK, 0, 32)
        );
        let mut want: Vec<u8> = (0..32).collect();
        want.extend_from_slice(&[0; 4]);
        want.extend_from_slice(&[0xee; 28]);
        assert_eq!(user_bytes(UBUF, 64).expect("user memory"), want);
        assert_eq!(lock(&seen.cdbs)[0], [0x12, 0, 0, 0, 36, 0]);
        let flags = lock(&seen.flags)[0];
        assert_eq!(
            flags & (SCSI_DATA_IN | SCSI_DATA_OUT | SCSI_SILENT),
            SCSI_DATA_IN | SCSI_SILENT
        );
        // A read into an address no page backs: the copy's fault.
        let mut bad = r;
        bad.databuf = UBAD;
        assert_eq!(command(&link, &bad, 0).0, Err(Errno::EFAULT));
    }

    #[test]
    fn a_write_command_copies_its_data_in() {
        let (_mem, link, seen) = setup();
        let data: Vec<u8> = (0..512).map(|i| (i * 7) as u8).collect();
        UserPtr::<u8>::new(UBUF)
            .copyout_slice(&data)
            .expect("user memory");
        let r = screq(&[0x2a, 0, 0, 0, 0, 8, 0, 0, 1, 0], SCCMD_WRITE, 512);
        let (res, back) = command(&link, &r, FWRITE);
        assert_eq!((res, back.retsts), (Ok(()), SCCMD_OK));
        assert_eq!(lock(&seen.data)[0], data);
        let flags = lock(&seen.flags)[0];
        assert_eq!(flags & (SCSI_DATA_IN | SCSI_DATA_OUT), SCSI_DATA_OUT);
        // The user's buffer faults before the command is sent.
        let mut bad = r;
        bad.databuf = UBAD;
        assert_eq!(command(&link, &bad, FWRITE).0, Err(Errno::EFAULT));
        assert_eq!(lock(&seen.cdbs).len(), 1);
    }

    #[test]
    fn the_outcome_is_in_retsts() {
        let (_mem, link, _seen) = setup();
        let (res, back) = command(&link, &screq(&[0x03, 0, 0, 0, 18, 0], 0, 0), 0);
        assert_eq!((res, back.retsts, back.status), (Ok(()), SCCMD_SENSE, 0x02));
        let n = size_of::<ScsiSenseData>().min(SENSEBUFLEN);
        assert_eq!(usize::from(back.senselen_used), n);
        assert_eq!(back.sense[..2], [SSD_ERRCODE_CURRENT, 0]);
        assert_eq!(back.sense[2], SKEY_ILLEGAL_REQUEST);

        let line = "XS_SHORTSENSE\n";
        let before = testutil::printf_count(line);
        let (_, back) = command(&link, &screq(&[0x1d, 0, 0, 0, 0, 0], 0, 0), FWRITE);
        assert_eq!(back.retsts, SCCMD_UNKNOWN);
        assert_eq!(usize::from(back.senselen_used), n);
        assert_eq!(testutil::printf_count(line), before + 1);

        for (op, want) in [
            (0x2b, SCCMD_TIMEOUT),
            (0x1b, SCCMD_BUSY),
            (0x00, SCCMD_UNKNOWN),
        ] {
            let (res, back) = command(&link, &screq(&[op, 0, 0, 0, 0, 0], 0, 0), FWRITE);
            assert_eq!((res, back.retsts), (Ok(()), want), "{op:#x}");
        }
    }

    #[test]
    fn ata_commands_go_through_ata_pass_through_12() {
        let (_mem, link, seen) = setup();
        let mut a = hal::user::zeroed::<Atareq>();
        a.flags = ATACMD_READ;
        a.command = 0xec;
        a.features = 0x11;
        a.sec_count = 1;
        a.sec_num = 0x22;
        a.head = 0xa5;
        a.cylinder = 0x3344;
        a.databuf = UBUF;
        a.datalen = 512;
        a.retsts = ATACMD_TIMEOUT;
        let mut buf = arg(&a);
        assert_eq!(
            scsi_do_ioctl(&link, ATAIOCCOMMAND, &mut buf, FWRITE),
            Ok(())
        );
        assert_eq!(ioctl_arg::<Atareq>(&buf).expect("atareq").retsts, ATACMD_OK);
        assert_eq!(
            lock(&seen.cdbs)[0],
            [
                ATA_PASSTHRU_12,
                ATA_PASSTHRU_PROTO_PIO_DATAIN,
                ATA_PASSTHRU_T_DIR_READ | ATA_PASSTHRU_T_LEN_SECTOR_COUNT,
                0x11,
                1,
                0x22,
                0x44,
                0x33,
                0x05,
                0xec,
                0,
                0
            ]
        );
        let want: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        assert_eq!(user_bytes(UBUF, 512).expect("user memory"), want);

        // No data: a non-data command; sense counts as done (the C's XXX), anything else is
        // an error.
        for (cmd, want) in [(0xe5, ATACMD_OK), (0xe0, ATACMD_ERROR)] {
            let mut a = hal::user::zeroed::<Atareq>();
            a.command = cmd;
            let mut buf = arg(&a);
            assert_eq!(
                scsi_do_ioctl(&link, ATAIOCCOMMAND, &mut buf, FWRITE),
                Ok(())
            );
            assert_eq!(ioctl_arg::<Atareq>(&buf).expect("atareq").retsts, want);
            let cdbs = lock(&seen.cdbs);
            let cdb = cdbs.last().expect("a CDB");
            assert_eq!(
                cdb[1..3],
                [ATA_PASSTHRU_PROTO_NON_DATA, ATA_PASSTHRU_T_LEN_NONE]
            );
        }
        // A write that carries data sends it out.
        let mut a = hal::user::zeroed::<Atareq>();
        a.flags = ATACMD_WRITE;
        a.command = 0x30;
        a.databuf = UBUF;
        a.datalen = 16;
        let mut buf = arg(&a);
        assert_eq!(
            scsi_do_ioctl(&link, ATAIOCCOMMAND, &mut buf, FWRITE),
            Ok(())
        );
        let cdbs = lock(&seen.cdbs);
        let cdb = cdbs.last().expect("a CDB");
        assert_eq!(
            cdb[1..3],
            [
                ATA_PASSTHRU_PROTO_PIO_DATAOUT,
                ATA_PASSTHRU_T_DIR_WRITE | ATA_PASSTHRU_T_LEN_SECTOR_COUNT
            ]
        );
        assert_eq!(lock(&seen.data).last().map(Vec::len), Some(16));
    }

    #[test]
    fn debug_level_sets_the_debug_bits() {
        let (_mem, link, _seen) = setup();
        link.flags_set(SDEV_UMASS | SDEV_DBX);
        let mut lvl = arg(&(1i32 | 8));
        assert_eq!(scsi_do_ioctl(&link, SCIOCDEBUG, &mut lvl, FWRITE), Ok(()));
        assert_eq!(link.flags(), SDEV_UMASS | SDEV_DB1 | SDEV_DB4);
        let mut lvl = arg(&0i32);
        assert_eq!(scsi_do_ioctl(&link, SCIOCDEBUG, &mut lvl, FWRITE), Ok(()));
        assert_eq!(link.flags(), SDEV_UMASS);
    }
}
/* </TESTS> */

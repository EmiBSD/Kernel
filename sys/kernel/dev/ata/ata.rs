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
 * Copyright (c) 1998, 2001 Manuel Bouyer.  All rights reserved.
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
/* </LICENSES> */

/* <CODE> */
//! What every ATA drive is asked, whoever its controller is: who it is, the transfer mode to use, and
//! what its error register says in words.
//!
//! Upstream: sys/dev/ata/ata.c @ 3ce1f3f79392
//! LZ: sys/dev/ata/ata.rs@e8249449d905
//!
//! ## Deviations
//! - None.
//!
//! ## Redesign
//! - [`ata_get_params`] and [`ata_set_mode`] are given the way to run a command, which says whether
//!   their caller polls or sleeps: they know nothing of channels.
//! - The IDENTIFY block comes back in a box. Its words are read by
//!   [`AtaIdentify::word`](crate::dev::ata::atascsi_host::AtaIdentify::word) whatever the machine's
//!   byte order is, so only its three strings are put in order.
//! - [`ata_perror`] is a value that prints itself.

use alloc::boxed::Box;
use core::fmt;

use hal::mem::malloc::{M_NOWAIT, MArray};

use crate::dev::ata::atareg::{
    W_CONFIG, W_FIRMWARE, W_MODEL, W_SERIAL, WDC_CFG_ATAPI, WDC_CFG_ATAPI_MASK,
};
use crate::dev::ata::atascsi_host::AtaIdentify;
use crate::dev::ata::atavar::{
    AT_DF, AT_ERROR, AT_READ, AT_TIMEOU, CmdFail, DRIVE_ATA, DRIVE_ATAPI, Drive, NERRS_MAX, NXFER,
    WdcCommand,
};
use crate::dev::device::M_DEVBUF;
use crate::dev::ic::wdc::Channel;
use crate::dev::ic::wdcreg::{
    ATAPI_IDENTIFY_DEVICE, SET_FEATURES, WDCC_IDENTIFY, WDCS_DRDY, WDSF_SET_MODE,
};

/// `ATAPARAMS_SIZE`: the bytes of an IDENTIFY block.
const ATAPARAMS_SIZE: usize = 512;

/// `errstr0_3`: the bits of the error register of a drive before ATA-4.
const ERRSTR0_3: [&str; 8] = [
    "address mark not found",
    "track 0 not found",
    "aborted command",
    "media change requested",
    "id not found",
    "media changed",
    "uncorrectable data error",
    "bad block detected",
];
/// `errstr4_5`: those of a later one.
const ERRSTR4_5: [&str; 8] = [
    "",
    "no media/write protected",
    "aborted command",
    "media change requested",
    "id not found",
    "media changed",
    "uncorrectable data error",
    "interface CRC error",
];

/// `ata_get_params`: what the drive whose flags are `drive_flags` says of itself: its IDENTIFY block,
/// with its strings in order. `run` runs the command.
pub fn ata_get_params(
    drive_flags: u16,
    run: impl FnOnce(WdcCommand) -> Result<WdcCommand, CmdFail>,
) -> Result<Box<AtaIdentify>, CmdFail> {
    let (r_command, r_st_bmask, timeout) = if drive_flags & DRIVE_ATA != 0 {
        (WDCC_IDENTIFY, WDCS_DRDY, 3000) // 3s
    } else if drive_flags & DRIVE_ATAPI != 0 {
        (ATAPI_IDENTIFY_DEVICE, 0, 10000) // 10s
    } else {
        return Err(CmdFail::Err);
    };
    let data = MArray::new(M_DEVBUF, M_NOWAIT, ATAPARAMS_SIZE, |_| 0).ok_or(CmdFail::Again)?;
    let c = run(WdcCommand {
        r_command,
        r_st_bmask,
        r_st_pmask: 0,
        flags: AT_READ,
        timeout,
        data: Some(data),
        ..WdcCommand::default()
    })?;
    if c.isset(AT_ERROR | AT_TIMEOU | AT_DF) {
        return Err(CmdFail::Err);
    }
    let block = c.data.as_deref().and_then(|d| d.first_chunk());
    Ok(ata_params_fixup(block.ok_or(CmdFail::Err)?))
}

/// The string fixing of `ata_get_params`: the model, the serial number and the revision come as
/// big-endian words, but from the ATAPI drives of Mitsumi and NEC.
///
/// Never inlined: its copy of the block is off the stack before anything is run with it.
#[inline(never)]
fn ata_params_fixup(block: &[u8; ATAPARAMS_SIZE]) -> Box<AtaIdentify> {
    let mut b = *block;
    let model = &b[2 * W_MODEL..];
    let as_is = u16::from_le_bytes([b[2 * W_CONFIG], b[2 * W_CONFIG + 1]]) & WDC_CFG_ATAPI_MASK
        == WDC_CFG_ATAPI
        && (model.starts_with(b"NE") || model.starts_with(b"FX"));
    if !as_is {
        for (w, len) in [(W_MODEL, 40), (W_SERIAL, 20), (W_FIRMWARE, 8)] {
            for p in b[2 * w..2 * w + len].as_chunks_mut::<2>().0 {
                p.swap(0, 1);
            }
        }
    }
    Box::new(AtaIdentify::from_bytes(b))
}

/// `ata_set_mode`: SET FEATURES transfer mode `mode`. `run` runs the command.
pub fn ata_set_mode(
    mode: u8,
    run: impl FnOnce(WdcCommand) -> Result<WdcCommand, CmdFail>,
) -> Result<(), CmdFail> {
    let c = run(WdcCommand {
        r_command: SET_FEATURES,
        r_features: WDSF_SET_MODE,
        r_count: mode,
        timeout: 1000, // 1s
        ..WdcCommand::default()
    })?;
    if c.isset(AT_ERROR | AT_TIMEOU | AT_DF) {
        return Err(CmdFail::Err);
    }
    Ok(())
}

/// `ata_dmaerr`: counts a DMA error of drive `drive`, and has its mode go down when there are too many.
pub(crate) fn ata_dmaerr(ch: &mut Channel, drive: u8) {
    // Downgrade decision: if we get NERRS_MAX in NXFER. We start with n_dmaerrs set to NERRS_MAX-1 so
    // that the first error within the first NXFER ops will immediately trigger a downgrade. If we got
    // an error and n_xfers is bigger than NXFER reset counters.
    let d = usize::from(drive);
    let p = &mut ch.drives[d];
    p.n_dmaerrs = p.n_dmaerrs.saturating_add(1);
    if p.n_dmaerrs >= NERRS_MAX && p.n_xfers <= NXFER {
        ch.downgrade_mode(drive);
        let p = &mut ch.drives[d];
        p.n_dmaerrs = NERRS_MAX - 1;
        p.n_xfers = 0;
    } else if p.n_xfers > NXFER {
        p.n_dmaerrs = 1; // just got an error
        p.n_xfers = 1; // restart counting from this error
    }
}

/// `ata_perror`'s text: what an error register says, by the version of its drive.
pub struct AtaPerror {
    /// `ata_vers`.
    vers: i8,
    /// `errno`.
    error: u8,
}

/// `ata_perror`: the error register `error` of the drive `p`, to print.
pub fn ata_perror(p: &Drive, error: u8) -> AtaPerror {
    AtaPerror {
        vers: p.ata_vers,
        error,
    }
}

impl fmt::Display for AtaPerror {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.error == 0 {
            return f.write_str("error not notified");
        }
        let text = if self.vers >= 4 {
            &ERRSTR4_5
        } else {
            &ERRSTR0_3
        };
        let mut sep = "";
        for (i, what) in text.iter().enumerate() {
            if self.error & 1 << i != 0 {
                write!(f, "{sep}{what}")?;
                sep = ", ";
            }
        }
        Ok(())
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests: the strings of an IDENTIFY block, which drives have theirs in order already; how a
    // command's end is told; and the text of the error register.
    use std::format;

    use super::*;

    fn block(config: u16, model: &[u8]) -> [u8; ATAPARAMS_SIZE] {
        let mut b = [0; ATAPARAMS_SIZE];
        b[..2].copy_from_slice(&config.to_le_bytes());
        b[2 * W_MODEL..][..model.len()].copy_from_slice(model);
        b[2 * W_SERIAL..][..4].copy_from_slice(b"MQ00");
        b[2 * W_FIRMWARE..][..2].copy_from_slice(b"12");
        b
    }

    #[test]
    fn the_strings_come_in_order() {
        let p = ata_params_fixup(&block(0x0040, b"EQUMH RADDSI K"));
        let b = p.as_bytes();
        assert_eq!(&b[2 * W_MODEL..][..14], b"QEMU HARDDISK ");
        assert_eq!(&b[2 * W_SERIAL..][..4], b"QM00");
        assert_eq!(&b[2 * W_FIRMWARE..][..2], b"21");
        assert_eq!(p.word(W_CONFIG), 0x0040);
        // (the kind of drive, its model as it says it, as it is)
        let atapi = WDC_CFG_ATAPI | 0x0580;
        for (config, said, is) in [
            (atapi, b"NEC ", b"NEC "),
            (atapi, b"FX00", b"FX00"),
            (atapi, b"EQUM", b"QEMU"),
            (0x0040, b"NEC ", b"EN C"),
        ] {
            let p = ata_params_fixup(&block(config, said));
            assert_eq!(&p.as_bytes()[2 * W_MODEL..][..4], is);
        }
    }

    #[test]
    fn how_an_identify_ends() {
        let _mem = crate::testutil::memory();
        crate::testutil::install();
        let ask = |flags, how: fn(WdcCommand) -> Result<WdcCommand, CmdFail>| {
            ata_get_params(flags, how).map(|p| p.word(W_CONFIG))
        };
        assert_eq!(ask(0, |_| panic!("no drive to ask")), Err(CmdFail::Err));
        assert_eq!(ask(DRIVE_ATA, |_| Err(CmdFail::Again)), Err(CmdFail::Again));
        for how in [
            (|mut c: WdcCommand| {
                c.flags |= AT_ERROR;
                Ok(c)
            }) as fn(WdcCommand) -> Result<WdcCommand, CmdFail>,
            |mut c| {
                c.flags |= AT_TIMEOU;
                Ok(c)
            },
            |mut c| {
                c.flags |= AT_DF;
                Ok(c)
            },
        ] {
            assert_eq!(ask(DRIVE_ATA, how), Err(CmdFail::Err));
            assert_eq!(ata_set_mode(0x0c, how), Err(CmdFail::Err));
        }
        let atapi = ask(DRIVE_ATAPI, |mut c| {
            assert_eq!((c.r_command, c.bcount()), (ATAPI_IDENTIFY_DEVICE, 512));
            let d = c.data.as_mut().expect("its data");
            d[0] = 0x80;
            Ok(c)
        });
        assert_eq!(atapi, Ok(0x80));
    }

    #[test]
    fn the_error_register_in_words() {
        let mut d = Drive::new(0);
        for (vers, error, want) in [
            (0, 0x04 | 0x40, "aborted command, uncorrectable data error"),
            (-1, 0x80, "bad block detected"),
            (3, 0x80, "bad block detected"),
            (4, 0x80, "interface CRC error"),
            (4, 0, "error not notified"),
        ] {
            d.ata_vers = vers;
            assert_eq!(format!("{}", ata_perror(&d, error)), want);
        }
    }
}
/* </TESTS> */

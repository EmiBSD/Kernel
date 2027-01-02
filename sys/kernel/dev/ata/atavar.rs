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
 * Copyright (c) 1998, 2001 Manuel Bouyer.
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
 *
 */
/* </LICENSES> */

/* <CODE> */
//! What an IDE controller and the driver of a drive share: the drive itself ([`Drive`]), what a
//! drive is attached with ([`AtaAtapiAttach`]), the configuration flags that force a transfer
//! mode, and a short command with its registers ([`WdcCommand`]).
//!
//! Upstream: sys/dev/ata/atavar.h @ 3ce1f3f79392
//! LZ: sys/dev/ata/atavar.rs@e8249449d905
//!
//! ## Deviations
//! - None.
//!
//! ## Redesign
//! - `struct ata_drive_datas` is [`Drive`], owned by its channel, which its queue's lock guards:
//!   who wants to read or change a drive goes through its
//!   [`DriveRef`](crate::dev::ic::wdc::DriveRef). `chnl_softc` is that handle's; `id`, the
//!   IDENTIFY block that only atapiscsi(4) looks at, is the disk driver's alone; `atapi_cap`,
//!   `n_resets` and the `ACAP_*` bits had no user.
//! - `state` is an enum ([`DriveState`]), of the states a drive can be found in: those that only
//!   named the next command to send are the order of the steps in
//!   [`ata_wdc`](crate::dev::ata::ata_wdc).
//! - `struct wdc_command` owns its data. Whether its caller polls it or sleeps for it
//!   (`AT_POLL`, `AT_WAIT`) is which function runs it, and its end (`AT_DONE`, the callback
//!   and the `WDC_*` codes) is that the function gives it back.
//! - `CMD_OK`, `CMD_ERR` and `CMD_AGAIN` are a `Result` with [`CmdFail`].

use hal::mem::malloc::MArray;

use crate::base::prf::Str;
use crate::dev::ic::wdc::DriveRef;

/* Datas common to drives and controller drivers */

/// `DRIVE_ATA`: an ATA drive.
pub const DRIVE_ATA: u16 = 0x0001;
/// `DRIVE_ATAPI`: an ATAPI drive.
pub const DRIVE_ATAPI: u16 = 0x0002;
/// `DRIVE_OLD`: a drive from before ATA.
pub const DRIVE_OLD: u16 = 0x0004;
/// `DRIVE`: a drive of any kind.
pub const DRIVE: u16 = DRIVE_ATA | DRIVE_ATAPI | DRIVE_OLD;
/// `DRIVE_CAP32`: 32-bit transfers.
pub const DRIVE_CAP32: u16 = 0x0008;
/// `DRIVE_DMA`: multiword DMA.
pub const DRIVE_DMA: u16 = 0x0010;
/// `DRIVE_UDMA`: Ultra-DMA.
pub const DRIVE_UDMA: u16 = 0x0020;
/// `DRIVE_MODE`: the drive reported its mode.
pub const DRIVE_MODE: u16 = 0x0040;
/// `DRIVE_RESET`: set the drive up again before its next transfer.
pub const DRIVE_RESET: u16 = 0x0080;
/// `DRIVE_DMAERR`: an Ultra-DMA transfer had a CRC error.
pub const DRIVE_DMAERR: u16 = 0x0100;
/// `DRIVE_SATA`: a SATA drive.
pub const DRIVE_SATA: u16 = 0x1000;

/// `NERRS_MAX`: how many DMA errors in [`NXFER`] transfers make the mode go down.
pub const NERRS_MAX: u8 = 4;
/// `NXFER`.
pub const NXFER: u32 = 1000;

/* ATA/ATAPI common attachment data */

/// `T_ATA`.
pub const T_ATA: u8 = 0;
/// `T_ATAPI`.
pub const T_ATAPI: u8 = 1;

/* User config flags that force (or disable) the use of a mode */

/// `ATA_CONFIG_PIO_MODES`.
pub const ATA_CONFIG_PIO_MODES: i32 = 0x0007;
/// `ATA_CONFIG_PIO_SET`.
pub const ATA_CONFIG_PIO_SET: i32 = 0x0008;
/// `ATA_CONFIG_PIO_OFF`.
pub const ATA_CONFIG_PIO_OFF: i32 = 0;
/// `ATA_CONFIG_DMA_MODES`.
pub const ATA_CONFIG_DMA_MODES: i32 = 0x0070;
/// `ATA_CONFIG_DMA_SET`.
pub const ATA_CONFIG_DMA_SET: i32 = 0x0080;
/// `ATA_CONFIG_DMA_DISABLE`.
pub const ATA_CONFIG_DMA_DISABLE: i32 = 0x0070;
/// `ATA_CONFIG_DMA_OFF`.
pub const ATA_CONFIG_DMA_OFF: i32 = 4;
/// `ATA_CONFIG_UDMA_MODES`.
pub const ATA_CONFIG_UDMA_MODES: i32 = 0x0700;
/// `ATA_CONFIG_UDMA_SET`.
pub const ATA_CONFIG_UDMA_SET: i32 = 0x0800;
/// `ATA_CONFIG_UDMA_DISABLE`.
pub const ATA_CONFIG_UDMA_DISABLE: i32 = 0x0700;
/// `ATA_CONFIG_UDMA_OFF`.
pub const ATA_CONFIG_UDMA_OFF: i32 = 8;

// The flags of a `struct wdc_command`: what its caller asks for, and how it ended.

/// `AT_READ`: there is data to read.
pub const AT_READ: u16 = 0x0001;
/// `AT_WRITE`: there is data to write.
pub const AT_WRITE: u16 = 0x0002;
/// `AT_ERROR`: the command ended in error ([`WdcCommand::r_error`]).
pub const AT_ERROR: u16 = 0x0040;
/// `AT_TIMEOU`: the command timed out.
pub const AT_TIMEOU: u16 = 0x0080;
/// `AT_DF`: drive fault.
pub const AT_DF: u16 = 0x0100;
/// `AT_READREG`: read the registers when the command ends.
pub const AT_READREG: u16 = 0x0200;
/// The command did not end: its controller went away first.
pub const AT_GONE: u16 = 0x0400;

/// `state`: how far a drive is set up ([`ata_wdc`](crate::dev::ata::ata_wdc)). Each `Wait` is a
/// command that the drive has not answered yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriveState {
    /// `RECAL`: nothing done, as after a reset.
    Recal,
    /// `RECAL_WAIT`.
    RecalWait,
    /// `PIOMODE_WAIT`.
    PiomodeWait,
    /// `DMAMODE_WAIT`.
    DmamodeWait,
    /// `GEOMETRY_WAIT`.
    GeometryWait,
    /// `MULTIMODE_WAIT`.
    MultimodeWait,
    /// `READY`.
    Ready,
}

/// `struct ata_drive_datas`: one of the two drives of a channel.
pub struct Drive {
    /// `drive`: 0 or 1.
    pub drive: u8,
    /// `ata_vers`: the ATA version, 0 for one that is not known and -1 for a drive that has none.
    pub ata_vers: i8,
    /// `drive_flags`: `DRIVE_*`; 0 where there is no drive.
    pub drive_flags: u16,
    /// `PIO_mode`: the mode in use, as the other two: set when the drive attaches, and by the
    /// controller after errors.
    pub pio_mode: u8,
    /// `DMA_mode`.
    pub dma_mode: u8,
    /// `UDMA_mode`.
    pub udma_mode: u8,
    /// `PIO_cap`: the best mode the drive has, as the other two.
    pub pio_cap: u8,
    /// `DMA_cap`.
    pub dma_cap: u8,
    /// `UDMA_cap`.
    pub udma_cap: u8,
    /// `state`.
    pub state: DriveState,
    /// `n_dmaerrs`: DMA errors since the count began.
    pub n_dmaerrs: u8,
    /// `n_xfers`: DMA transfers since the count began.
    pub n_xfers: u32,
    /// `drive_name`: its driver's name, NUL-terminated; empty for a drive that none took.
    pub drive_name: [u8; 16],
    /// `cf_flags`: its configuration's flags (`ATA_CONFIG_*`).
    pub cf_flags: i32,
}

impl Drive {
    /// Drive number `drive`, not found yet.
    pub const fn new(drive: u8) -> Self {
        Self {
            drive,
            ata_vers: 0,
            drive_flags: 0,
            pio_mode: 0,
            dma_mode: 0,
            udma_mode: 0,
            pio_cap: 0,
            dma_cap: 0,
            udma_cap: 0,
            state: DriveState::Recal,
            n_dmaerrs: 0,
            n_xfers: 0,
            drive_name: [0; 16],
            cf_flags: 0,
        }
    }

    /// Whether any flag of `f` is set.
    pub fn isset(&self, f: u16) -> bool {
        self.drive_flags & f != 0
    }

    /// Sets the flags `f`.
    pub fn set(&mut self, f: u16) {
        self.drive_flags |= f;
    }

    /// Clears the flags `f`.
    pub fn clr(&mut self, f: u16) {
        self.drive_flags &= !f;
    }

    /// `drive_name`, as it is printed.
    pub fn name(&self) -> Str<'_> {
        Str(&self.drive_name)
    }
}

/// `struct ata_atapi_attach`: what a drive is offered to its driver with.
pub struct AtaAtapiAttach {
    /// `aa_type`: [`T_ATA`] or [`T_ATAPI`].
    pub aa_type: u8,
    /// `aa_channel`: the controller's channel.
    pub aa_channel: u8,
    /// `aa_openings`: how many transfers it may have at a time.
    pub aa_openings: u8,
    /// `aa_drv_data`: the drive.
    pub aa_drv_data: DriveRef,
}

/// `struct wdc_command`: a command that is not a disk's read or write, as the drive's registers
/// take it, with its data and what came back.
#[derive(Default)]
pub struct WdcCommand {
    /// `r_command`: the command.
    pub r_command: u8,
    /// `r_head`: the head, or the top of the block number.
    pub r_head: u8,
    /// `r_cyl`: the cylinder.
    pub r_cyl: u16,
    /// `r_sector`: the sector.
    pub r_sector: u8,
    /// `r_count`: the count.
    pub r_count: u8,
    /// `r_features`: the features.
    pub r_features: u8,
    /// `r_st_bmask`: the status bits to wait for before the command.
    pub r_st_bmask: u8,
    /// `r_st_pmask`: the status bits to wait for after it.
    pub r_st_pmask: u8,
    /// `r_error`: the error register, when it ended in error.
    pub r_error: u8,
    /// `flags`: `AT_*`.
    pub flags: u16,
    /// `timeout`: how long it may take, in milliseconds, the program's or the driver's
    /// (OPENBSD_BUGS 2216).
    pub timeout: i32,
    /// `data` with `bcount`: what is written, or where what is read goes; all of its length is
    /// the command's.
    pub data: Option<MArray<u8>>,
}

impl WdcCommand {
    /// Whether any flag of `f` is set.
    pub fn isset(&self, f: u16) -> bool {
        self.flags & f != 0
    }

    /// `bcount`: the bytes of its data.
    pub fn bcount(&self) -> usize {
        self.data.as_ref().map_or(0, |d| d.len())
    }
}

/// Why a command gave nothing (`CMD_ERR`, `CMD_AGAIN`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdFail {
    /// `CMD_ERR`: the drive refused it, or there is no drive.
    Err,
    /// `CMD_AGAIN`: it was not run: no memory, or the channel is gone.
    Again,
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drive_s_flags_and_name() {
        let mut d = Drive::new(1);
        d.set(DRIVE_ATA | DRIVE_OLD);
        assert!(d.isset(DRIVE));
        d.clr(DRIVE_OLD);
        assert_eq!((d.drive, d.drive_flags), (1, DRIVE_ATA));
        d.drive_name[..3].copy_from_slice(b"wd0");
        assert_eq!(std::format!("{}", d.name()), "wd0");
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ata/atavar.h");
        let _ = crate::reftest::assert_defines!(defs;
            DRIVE_ATA, DRIVE_ATAPI, DRIVE_OLD, DRIVE, DRIVE_CAP32, DRIVE_DMA, DRIVE_UDMA, DRIVE_MODE,
            DRIVE_RESET, DRIVE_DMAERR, DRIVE_SATA, NERRS_MAX, NXFER, T_ATA, T_ATAPI,
            ATA_CONFIG_PIO_MODES, ATA_CONFIG_PIO_SET, ATA_CONFIG_PIO_OFF, ATA_CONFIG_DMA_MODES,
            ATA_CONFIG_DMA_SET, ATA_CONFIG_DMA_DISABLE, ATA_CONFIG_DMA_OFF, ATA_CONFIG_UDMA_MODES,
            ATA_CONFIG_UDMA_SET, ATA_CONFIG_UDMA_DISABLE, ATA_CONFIG_UDMA_OFF, AT_READ, AT_WRITE,
            AT_ERROR, AT_TIMEOU, AT_DF, AT_READREG,
        );
    }
}
/* </TESTS> */

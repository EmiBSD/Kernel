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

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum, by Onno van der Linden and by Manuel Bouyer.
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
//! A disk's reads and writes on an IDE channel: the commands that a transfer is, its data, and what a
//! drive is told before its first one.
//!
//! Upstream: sys/dev/ata/ata_wdc.c @ 3ce1f3f79392
//! LZ: sys/dev/ata/ata_wdc.rs@e8249449d905
//!
//! A drive after a reset is set up by the transfer that finds it so, a command at a time
//! ([`DriveState`]): it is recalibrated, told its PIO and its DMA mode, its geometry when it has no
//! block numbers, and how many sectors go with each interrupt. Then its reads and writes go, by DMA or
//! a few sectors at a time through its data register. [`Channel::bio_start`] begins a transfer and
//! [`Channel::bio_intr`] goes on with it each time that the drive answers.
//!
//! ## Deviations
//! - The line of `bad state` is not printed: a drive that is not set up when a transfer begins is set
//!   up from the first step, whatever step it was at.
//! - A drive that is not ready and answers with all ones ends the transfer as a drive that is gone
//!   (OPENBSD_BUGS 2206).
//! - A transfer that is not whole sectors, or of a disk with no geometry whose drive has no block
//!   numbers, is refused before the drive is told anything (OPENBSD_BUGS 2207).
//! - A DMA transfer whose drive is not ready for its command has its engine, which has the buffer
//!   already, told to end before the transfer goes back to its owner
//!   (OPENBSD_BUGS 2217).
//! - `option HIBERNATE` (`wd_hibernate_io`) is not configured.
//!
//! ## Redesign
//! - The functions are [`Channel`]'s, which has its registers and both drives, and take the transfer
//!   by reference: who waits for it, and its timeout, are [`wdc`](crate::dev::ic::wdc)'s.
//! - A polled transfer is a loop around the same steps as an interrupt's ([`Channel::bio_poll`]):
//!   its stack is the same whatever the transfer's size (OPENBSD_BUGS 2208).
//! - Each step of the set up says which the next one is ([`Channel::next_setup`]).
//! - Whether a transfer is by DMA is decided as it begins, not as it is queued: its drive's mode may
//!   have gone down while it waited.

use crate::dev::ata::ata::ata_dmaerr;
use crate::dev::ata::atavar::{DRIVE_DMA, DRIVE_DMAERR, DRIVE_MODE, DRIVE_UDMA, DriveState, NXFER};
use crate::dev::ata::wdvar::{
    ATA_CORR, ATA_LBA, ATA_LBA48, ATA_READ, ATA_SINGLE, AtaBio, AtaError,
};
use crate::dev::ic::wdc::{Channel, Turn, What, Why, pause};
use crate::dev::ic::wdcreg::{
    SET_FEATURES, WDCC_IDP, WDCC_READ, WDCC_READ_EXT, WDCC_READDMA, WDCC_READDMA_EXT,
    WDCC_READMULTI, WDCC_READMULTI_EXT, WDCC_RECAL, WDCC_SETMULTI, WDCC_WRITE, WDCC_WRITE_EXT,
    WDCC_WRITEDMA, WDCC_WRITEDMA_EXT, WDCC_WRITEMULTI, WDCC_WRITEMULTI_EXT, WDCE_ABRT, WDCE_AMNF,
    WDCE_BBK, WDCE_CRC, WDCE_IDNF, WDCE_TK0NF, WDCE_UNC, WDCS_BSY, WDCS_CORR, WDCS_DRDY, WDCS_DRQ,
    WDCS_DWF, WDCS_ERR, WDSD_CHS, WDSD_LBA, WDSF_SET_MODE,
};
use crate::dev::ic::wdcvar::{DmaAsk, WDC_CAPABILITY_MODE, WDC_QUIRK_NOSHORTDMA};
use sysdefs::base::errno::Errno;

/// `ATA_DELAY`: 45s for a drive I/O, in milliseconds.
pub(crate) const ATA_DELAY: i32 = 45000;

/// The registers of a transfer's first sector and its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    /// `cyl`.
    cyl: u16,
    /// `head`, with how the sector is named (`WDSD_LBA`, `WDSD_CHS`).
    head: u8,
    /// `sect`.
    sect: u8,
    /// `nblks`: the sectors of the command.
    count: u16,
}

/// Where the command that `bio` is at begins and how long it is. `None` for one that no command can
/// say: not whole sectors, more than it can count, or a cylinder of a disk with no geometry.
fn place(bio: &AtaBio) -> Option<Place> {
    let secsize = bio.geom.secsize as usize;
    if secsize == 0
        || !secsize.is_multiple_of(2)
        || bio.bcount == 0
        || !bio.bcount.is_multiple_of(secsize)
    {
        return None;
    }
    let count = if bio.isset(ATA_SINGLE) {
        1
    } else {
        u16::try_from(bio.bcount / secsize).ok()?
    };
    if count > 256 && !bio.isset(ATA_LBA48) {
        return None;
    }
    let blkno = bio.blkno;
    if bio.isset(ATA_LBA) {
        let [.., b3, b2, b1, b0] = blkno.to_be_bytes();
        return Some(Place {
            cyl: u16::from_be_bytes([b2, b1]),
            head: b3 & 0x0f | WDSD_LBA,
            sect: b0,
            count,
        });
    }
    let (track, sect) = (
        blkno.checked_div(bio.geom.nsectors.into())?,
        blkno.checked_rem(bio.geom.nsectors.into())?,
    );
    let (cyl, head) = (
        track.checked_div(bio.geom.ntracks.into())?,
        track.checked_rem(bio.geom.ntracks.into())?,
    );
    Some(Place {
        cyl: cyl as u16,
        head: head as u8 & 0x0f | WDSD_CHS,
        sect: (sect + 1) as u8, // Sectors begin with 1, not 0.
        count,
    })
}

/// The command that reads or writes `bio`, by DMA or through the data register (`multi`: a few sectors
/// with each interrupt).
fn opcode(bio: &AtaBio, multi: bool) -> u8 {
    match (bio.dma, multi, bio.isset(ATA_LBA48), bio.isset(ATA_READ)) {
        (true, _, true, true) => WDCC_READDMA_EXT,
        (true, _, true, false) => WDCC_WRITEDMA_EXT,
        (true, _, false, true) => WDCC_READDMA,
        (true, _, false, false) => WDCC_WRITEDMA,
        (false, true, true, true) => WDCC_READMULTI_EXT,
        (false, true, true, false) => WDCC_WRITEMULTI_EXT,
        (false, true, false, true) => WDCC_READMULTI,
        (false, true, false, false) => WDCC_WRITEMULTI,
        (false, false, true, true) => WDCC_READ_EXT,
        (false, false, true, false) => WDCC_WRITE_EXT,
        (false, false, false, true) => WDCC_READ,
        (false, false, false, false) => WDCC_WRITE,
    }
}

/// `bio` is over, with `error`.
fn end(bio: &mut AtaBio, error: AtaError) -> Turn {
    bio.error = error;
    Turn::Done
}

impl Channel {
    /// `wdc_ata_bio` of a polled transfer (`ATA_POLL`), and the loop of `_wdc_ata_bio_start`: `bio` from
    /// its beginning to its end, by the data register.
    pub(crate) fn bio_poll(&mut self, drive: u8, bio: &mut AtaBio) {
        let mut turn = self.bio_start(drive, bio, true);
        while turn != Turn::Done {
            // Wait for at last 400ns for status bit to be valid
            pause(1);
            turn = self.bio_intr(drive, bio, Why::Poll);
        }
    }

    /// `wdc_ata_bio_start`: gives `drive` the first command of `bio`, or of its own set up. `poll`: no
    /// interrupt will come, so no DMA.
    pub(crate) fn bio_start(&mut self, drive: u8, bio: &mut AtaBio, poll: bool) -> Turn {
        let p = &mut self.drives[usize::from(drive)];
        bio.dma = !poll
            && p.isset(DRIVE_DMA | DRIVE_UDMA)
            && !bio.isset(ATA_SINGLE)
            && (bio.bcount > 512 || !self.caps.quirk(WDC_QUIRK_NOSHORTDMA));
        if place(bio).is_none() {
            return end(bio, AtaError::Fault);
        }
        if p.state == DriveState::Ready {
            return self.bio_step(drive, bio);
        }

        // Do control operations specially.
        p.state = DriveState::Recal;
        self.set_drive(drive);
        if !self.wait(WDCS_DRDY, WDCS_DRDY, ATA_DELAY) {
            return self.not_ready(drive, bio);
        }
        self.command_short(drive, WDCC_RECAL);
        self.drives[usize::from(drive)].state = DriveState::RecalWait;
        Turn::Wait
    }

    /// `_wdc_ata_bio_start`: the next command of `bio`, or the next sectors of the one in course, and the
    /// data of a write.
    fn bio_step(&mut self, drive: u8, bio: &mut AtaBio) -> Turn {
        let secsize = bio.geom.secsize as usize;
        if bio.dma {
            let p = &mut self.drives[usize::from(drive)];
            if p.n_xfers <= NXFER {
                p.n_xfers += 1;
            }
            if let Some(turn) = self.dma_step(drive, bio) {
                return turn;
            }
            // We can't do DMA on this transfer for some reason. Fall back to PIO.
            bio.dma = false;
        }

        // When starting a multi-sector transfer, or doing single-sector transfers...
        if bio.skip == 0 || bio.isset(ATA_SINGLE) {
            let Some(at) = place(bio) else {
                return end(bio, AtaError::Fault);
            };
            bio.nblks = u32::from(at.count).min(bio.multi.max(1).into());
            bio.nbytes = bio.nblks as usize * secsize;
            // Initiate command!
            self.set_drive(drive);
            if !self.wait_ready(ATA_DELAY) {
                return self.not_ready(drive, bio);
            }
            self.bio_command(drive, bio, opcode(bio, bio.nblks > 1), at);
        } else if bio.nbytes > bio.bcount {
            // The number of blocks in the last stretch may be smaller.
            bio.nblks = (bio.bcount / secsize) as u32;
            bio.nbytes = bio.bcount;
        }

        // If this was a write and not using DMA, push the data.
        if !bio.isset(ATA_READ) {
            if !self.wait_drq(ATA_DELAY) {
                self.note(drive, What::DrqTimeout(self.status, self.error));
                if !self.ata_err(drive, bio) {
                    bio.error = AtaError::Timeout;
                }
                return Turn::Done;
            }
            if self.ata_err(drive, bio) {
                return Turn::Done;
            }
            let (data, skip) = (&bio.data, bio.skip);
            let pushed = self.output(drive, bio.nbytes, |off, to| data.data_read(skip + off, to));
            if pushed.is_err() {
                return end(bio, AtaError::Fault);
            }
        }
        Turn::Wait
    }

    /// The command `command` of `bio` at `at`.
    fn bio_command(&mut self, drive: u8, bio: &AtaBio, command: u8, at: Place) {
        if bio.isset(ATA_LBA48) {
            self.command_ext(drive, command, bio.blkno, at.count);
        } else {
            // 256 sectors are 0.
            let count = at.count as u8;
            self.command(drive, command, at.cyl, at.head, at.sect, count, 0);
        }
    }

    /// The DMA half of `_wdc_ata_bio_start`: all of `bio` at once. `None` when the engine cannot take it
    /// (`EINVAL`).
    fn dma_step(&mut self, drive: u8, bio: &mut AtaBio) -> Option<Turn> {
        let Some(at) = place(bio) else {
            return Some(end(bio, AtaError::Fault));
        };
        bio.nblks = at.count.into();
        bio.nbytes = bio.bcount;
        let ask = DmaAsk {
            read: bio.isset(ATA_READ),
            lba48: bio.isset(ATA_LBA48),
        };
        // Init the DMA channel.
        match self
            .hooks
            .dma_init(drive, &bio.data, bio.skip, bio.nbytes, ask, &mut self.notes)
        {
            Ok(()) => {}
            Err(Errno::EINVAL) => return None,
            Err(_) => {
                bio.r_error = 0;
                return Some(end(bio, AtaError::Dma));
            }
        }
        // Initiate command
        self.set_drive(drive);
        if !self.wait_ready(ATA_DELAY) {
            self.end_dma(drive, true);
            return Some(self.not_ready(drive, bio));
        }
        if self.dma.before_cmd {
            self.hooks.dma_start(drive);
        }
        self.bio_command(drive, bio, opcode(bio, false), at);
        if !self.dma.before_cmd {
            self.hooks.dma_start(drive);
        }
        self.dma.running = true;
        Some(Turn::Wait)
    }

    /// The `timeout:` exit of `_wdc_ata_bio_start`: the drive never became ready for a command.
    fn not_ready(&mut self, drive: u8, bio: &mut AtaBio) -> Turn {
        if self.status == 0xff {
            return end(bio, AtaError::NoDev);
        }
        self.note(drive, What::NotReady(self.status, self.error));
        if !self.ata_err(drive, bio) {
            bio.error = AtaError::Timeout;
        }
        Turn::Done
    }

    /// `wdc_ata_bio_intr`: the drive's answer: the data of a read, and the next step or the end.
    pub(crate) fn bio_intr(&mut self, drive: u8, bio: &mut AtaBio, why: Why) -> Turn {
        // Is it not a transfer, but a control operation?
        if self.drives[usize::from(drive)].state != DriveState::Ready {
            return self.ctrl_intr(drive, bio, why);
        }

        // reset on timeout. This will cause extra resets in the case of occasional lost interrupts
        if why == Why::Late {
            if bio.dma {
                ata_dmaerr(self, drive);
            }
            return end(bio, AtaError::Timeout);
        }
        // Ack interrupt done by wait_unbusy
        if !self.wait_unbusy(if why == Why::Poll { ATA_DELAY } else { 0 }) {
            if why == Why::Irq {
                return Turn::NotOurs;
            }
            self.note(drive, What::DeviceTimeout(bio.bcount, bio.skip));
            return end(bio, AtaError::Timeout);
        }
        self.hooks.irqack();

        let mut failed = self.ata_err(drive, bio);
        if bio.dma {
            if !failed && !self.dma.ok {
                bio.error = AtaError::Dma;
                failed = true;
            }
            if !failed && self.status & WDCS_DRQ != 0 {
                self.note(drive, What::IntrWithDrq(self.status));
                bio.error = AtaError::Timeout;
                failed = true;
            }
            if failed {
                ata_dmaerr(self, drive);
            }
        }
        // if we had an error, end
        if failed {
            return Turn::Done;
        }

        // If this was a read and not using DMA, fetch the data.
        if !bio.dma && bio.isset(ATA_READ) {
            if self.status & WDCS_DRQ == 0 {
                self.note(drive, What::ReadBeforeDrq);
                return end(bio, AtaError::Timeout);
            }
            let (data, skip) = (&mut bio.data, bio.skip);
            let got = self.input(drive, bio.nbytes, |off, got| {
                data.data_write(skip + off, got)
            });
            if got.is_err() {
                return end(bio, AtaError::Fault);
            }
        }

        bio.blkno += u64::from(bio.nblks);
        bio.blkdone += bio.nblks;
        bio.skip += bio.nbytes;
        bio.bcount -= bio.nbytes;
        // See if this transfer is complete.
        if bio.bcount > 0 {
            // Start the next operation
            self.bio_step(drive, bio)
        } else {
            // Done with this transfer
            end(bio, AtaError::None)
        }
    }

    /// `wdc_ata_ctrl_intr`: the drive's answer to a step of its set up, and the next one: recalibrate,
    /// set the PIO and DMA modes, the geometry (CHS) and the multi-sector count.
    fn ctrl_intr(&mut self, drive: u8, bio: &mut AtaBio, why: Why) -> Turn {
        let d = usize::from(drive);
        let state = self.drives[d].state;
        let what = match state {
            DriveState::RecalWait => "recal",
            DriveState::PiomodeWait => "piomode",
            DriveState::DmamodeWait => "dmamode",
            DriveState::GeometryWait => "geometry",
            DriveState::MultimodeWait => "setmulti",
            // Another look at the channel had it reset: from the first step.
            DriveState::Recal | DriveState::Ready => {
                return self.bio_start(drive, bio, why == Why::Poll);
            }
        };
        let ms = if why == Why::Poll { ATA_DELAY } else { 0 };
        if !self.wait(WDCS_DRDY, WDCS_DRDY, ms) {
            if why == Why::Irq {
                return Turn::NotOurs;
            }
            self.note(drive, What::ControlTimedOut(what));
            self.drives[d].state = DriveState::Recal;
            return end(bio, AtaError::Timeout);
        }
        self.hooks.irqack();
        if self.status & (WDCS_ERR | WDCS_DWF) != 0 {
            self.drives[d].state = DriveState::Recal;
            if self.status & WDCS_DWF != 0 {
                self.note(drive, What::ControlFault(what));
                return end(bio, AtaError::Df);
            }
            self.note(drive, What::ControlError(what, self.error));
            bio.r_error = self.error;
            return end(bio, AtaError::Error);
        }

        let next = self.next_setup(drive, bio, state);
        self.drives[d].state = next;
        if next == DriveState::Ready {
            // The drive is usable now
            self.bio_step(drive, bio)
        } else {
            Turn::Wait
        }
    }

    /// Gives the drive the next command of its set up after `state`, and says what it waits for now.
    fn next_setup(&mut self, drive: u8, bio: &AtaBio, state: DriveState) -> DriveState {
        let p = &self.drives[usize::from(drive)];
        // Don't try to set modes if controller can't be adjusted, also don't try if the drive didn't
        // report its mode, and SET FEATURES 0x08 is only for PIO mode > 2.
        let mode = match state {
            DriveState::RecalWait
                if self.caps.has(WDC_CAPABILITY_MODE) && p.isset(DRIVE_MODE) && p.pio_mode > 2 =>
            {
                Some((0x08 | p.pio_mode, DriveState::PiomodeWait))
            }
            DriveState::PiomodeWait if p.isset(DRIVE_UDMA) => {
                Some((0x40 | p.udma_mode, DriveState::DmamodeWait))
            }
            DriveState::PiomodeWait if p.isset(DRIVE_DMA) => {
                Some((0x20 | p.dma_mode, DriveState::DmamodeWait))
            }
            _ => None,
        };
        if let Some((mode, next)) = mode {
            self.command(drive, SET_FEATURES, 0, 0, 0, mode, WDSF_SET_MODE);
            return next;
        }
        if state < DriveState::GeometryWait && !bio.isset(ATA_LBA) {
            let g = bio.geom;
            let (cyl, heads) = (g.ncylinders as u16, g.ntracks.wrapping_sub(1) as u8);
            self.command(drive, WDCC_IDP, cyl, heads, 0, g.nsectors as u8, 0);
            return DriveState::GeometryWait;
        }
        if state < DriveState::MultimodeWait && bio.multi > 1 {
            self.command(drive, WDCC_SETMULTI, 0, 0, 0, bio.multi, 0);
            return DriveState::MultimodeWait;
        }
        DriveState::Ready
    }

    /// `wdc_ata_err`: what the status last read says of `bio`; whether it is an error that ends it. An
    /// error that the drive corrected, or says nothing of, is none.
    fn ata_err(&mut self, drive: u8, bio: &mut AtaBio) -> bool {
        const HARD: u8 = WDCE_BBK | WDCE_UNC | WDCE_IDNF | WDCE_ABRT | WDCE_TK0NF | WDCE_AMNF;

        bio.error = AtaError::None;
        let st = self.status;
        if st == 0xff {
            bio.error = AtaError::NoDev;
        } else if st & WDCS_BSY != 0 {
            bio.error = AtaError::Timeout;
        } else if st & WDCS_DWF != 0 {
            bio.error = AtaError::Df;
        } else if st & WDCS_ERR != 0 {
            bio.error = AtaError::Error;
            bio.r_error = self.error;
            let p = &mut self.drives[usize::from(drive)];
            if p.isset(DRIVE_UDMA) && bio.r_error & WDCE_CRC != 0 {
                // Record the CRC error, to avoid downgrading to multiword DMA
                p.set(DRIVE_DMAERR);
            }
            return bio.r_error & HARD != 0;
        } else {
            if st & WDCS_CORR != 0 {
                bio.flags |= ATA_CORR;
            }
            return false;
        }
        true
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of a disk's transfers over the scripted drives of `kernel::dev::ic::wdc`: the commands
    // and registers that say where a transfer goes, a drive's set up, the steps of one sector and of
    // several, DMA and its errors, and how each kind of error ends a transfer.
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::dev::ata::atavar::NERRS_MAX;
    use crate::dev::ata::wdvar::Geom;
    use crate::dev::ic::wdc::testwdc::{
        Back, GEOM, IDLE, Ide, Machine, PIO, Reply, Said, buffer, pattern,
    };
    use crate::dev::ic::wdc::{ChannelRef, DriveRef, Settle};
    use crate::dev::ic::wdcvar::{
        WDC_CAPABILITY_DATA16, WDC_CAPABILITY_DMA, WDC_CAPABILITY_UDMA, WdcCaps,
    };
    use crate::testutil::printf_count_here;

    fn bio(blkno: u64, sectors: usize, flags: u16, multi: u8) -> AtaBio {
        AtaBio::new(
            buffer(sectors * 512, 0xa5),
            blkno,
            sectors * 512,
            flags,
            multi,
            GEOM,
        )
    }

    fn sectors(from: u64, n: u64) -> Vec<u8> {
        (from..from + n)
            .flat_map(|s| (0..256).flat_map(move |i| pattern(s, i).to_ne_bytes()))
            .collect()
    }

    fn data(b: &AtaBio) -> Vec<u8> {
        let mut v = vec![0; b.skip];
        b.data.data_read(0, &mut v).expect("the data");
        v
    }

    /// `b` from end to end on `d`, polled.
    fn poll(d: &DriveRef, mut b: AtaBio) -> AtaBio {
        d.polled(|ch, n| ch.bio_poll(n, &mut b))
            .expect("the channel");
        b
    }

    /// The same by interrupts.
    fn run(m: &Machine, ch: &ChannelRef, b: AtaBio) -> AtaBio {
        let back = Back::new();
        assert!(ch.drive_ref(0).bio(b, Back::owner(&back)).is_none());
        m.serve(ch);
        let mut bios = back.take();
        assert_eq!((bios.len(), ch.armed()), (1, (false, false)));
        bios.remove(0)
    }

    fn cmds(ide: &mut Ide) -> Vec<(u8, u64, u16)> {
        let said: Vec<Said> = core::mem::take(&mut ide.said);
        said.iter().map(|s| (s.cmd, s.lba, s.count)).collect()
    }

    #[test]
    fn where_a_transfer_goes() {
        let at = |blkno, sectors, flags, geom| {
            let mut b = bio(blkno, sectors, flags, 1);
            b.geom = geom;
            place(&b)
        };
        let p = |cyl, head, sect, count| {
            Some(Place {
                cyl,
                head,
                sect,
                count,
            })
        };
        // By number, up to the last of 28 bits.
        assert_eq!(at(0, 1, ATA_LBA, GEOM), p(0, WDSD_LBA, 0, 1));
        let last = 0x0fff_ffff;
        assert_eq!(
            at(last, 1, ATA_LBA, GEOM),
            p(0xffff, WDSD_LBA | 0xf, 0xff, 1)
        );
        assert_eq!(
            at(0x0123_4567, 256, ATA_LBA, GEOM),
            p(0x2345, WDSD_LBA | 1, 0x67, 256)
        );
        // By cylinder: the sectors of a track are counted from 1.
        assert_eq!(at(0, 1, 0, GEOM), p(0, WDSD_CHS, 1, 1));
        assert_eq!(at(62, 1, 0, GEOM), p(0, WDSD_CHS, 63, 1));
        assert_eq!(
            at(63 * 16 * 3 + 63 * 2 + 4, 2, 0, GEOM),
            p(3, WDSD_CHS | 2, 5, 2)
        );
        // One at a time.
        assert_eq!(at(7, 9, ATA_LBA | ATA_SINGLE, GEOM), p(0, WDSD_LBA, 7, 1));
        // What no command can say: a part of a sector, nothing, more than a count holds, and a cylinder
        // of a disk with no geometry.
        let mut b = bio(0, 2, ATA_LBA, 1);
        for bcount in [0, 511, 513] {
            b.bcount = bcount;
            assert_eq!(place(&b), None);
        }
        assert_eq!(at(0, 257, ATA_LBA, GEOM), None);
        assert!(at(0, 257, ATA_LBA | ATA_LBA48, GEOM).is_some());
        for (nsectors, ntracks) in [(0, 16), (63, 0), (0, 0)] {
            let none = Geom {
                nsectors,
                ntracks,
                ..GEOM
            };
            assert_eq!(at(5, 1, 0, none), None);
            assert!(at(5, 1, ATA_LBA, none).is_some());
        }
        let none = Geom { secsize: 0, ..GEOM };
        assert_eq!(at(0, 1, ATA_LBA, none), None);
    }

    /// A transfer that cannot be is refused, with nothing said to the drive.
    #[test]
    fn a_transfer_that_cannot_be() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let mut b = bio(5, 1, ATA_READ, 1);
        b.geom.nsectors = 0;
        assert_eq!(run(&m, &ch, b).error, AtaError::Fault);
        let mut b = bio(5, 1, ATA_READ | ATA_LBA, 1);
        b.bcount = 100;
        assert_eq!(poll(&ch.drive_ref(0), b).error, AtaError::Fault);
        assert!(m.ide().said.is_empty());
        // One whose buffer is shorter than it says ends at the sector that does not fit.
        let mut b = bio(5, 1, ATA_READ | ATA_LBA, 1);
        b.bcount = 1024;
        let b = poll(&ch.drive_ref(0), b);
        assert_eq!((b.error, b.skip), (AtaError::Fault, 512));
    }

    /// The drive is set up by its first transfer: with its geometry when it has no block numbers, and
    /// the sectors of each interrupt when there are several. The next transfer finds it ready.
    #[test]
    fn a_drive_is_set_up_by_its_first_transfer() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        for polled in [true, false] {
            d.reset_channel(Settle::Wait);
            m.ide().said.clear();
            let first = bio(1000, 3, ATA_READ, 16);
            let b = if polled {
                poll(&d, first)
            } else {
                run(&m, &ch, first)
            };
            assert_eq!((b.error, b.bcount, b.blkdone), (AtaError::None, 0, 3));
            assert!(data(&b) == sectors(1000, 3));
            let said = m.ide().heard();
            assert_eq!(said, [WDCC_RECAL, WDCC_IDP, WDCC_SETMULTI, WDCC_READMULTI]);

            let b = bio(9, 1, 0, 16);
            let b = if polled { poll(&d, b) } else { run(&m, &ch, b) };
            assert_eq!(b.error, AtaError::None);
            assert_eq!(cmds(&mut m.ide()), [(WDCC_WRITE, 9, 1)]);
            assert!(m.ide().disks[0].media[&9].iter().all(|&w| w == 0xa5a5));
            m.ide().disks[0].media.clear();
        }
    }

    /// The transfer modes are told by a controller that sets its own.
    #[test]
    fn a_drive_is_told_its_modes() {
        let m = Machine::new();
        let caps = WdcCaps {
            cap: WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_MODE,
            pio_cap: 4,
            ..WdcCaps::default()
        };
        let ch = m.attached(caps);
        let d = ch.drive_ref(0);
        // (flags, the modes that it is told)
        for (flags, want) in [
            (0, vec![]),
            (DRIVE_MODE, vec![0x0c]),
            (DRIVE_MODE | DRIVE_DMA, vec![0x0c, 0x22]),
            (DRIVE_MODE | DRIVE_DMA | DRIVE_UDMA, vec![0x0c, 0x45]),
        ] {
            d.reset_channel(Settle::Wait);
            d.with(|p| {
                p.clr(DRIVE_MODE | DRIVE_DMA | DRIVE_UDMA);
                p.set(flags);
                (p.pio_mode, p.dma_mode, p.udma_mode) = (4, 2, 5);
            });
            m.ide().said.clear();
            assert_eq!(
                poll(&d, bio(5, 1, ATA_READ | ATA_LBA, 1)).error,
                AtaError::None
            );
            let said = core::mem::take(&mut m.ide().said);
            let modes: Vec<u16> = (said.iter().filter(|s| s.cmd == SET_FEATURES))
                .map(|s| s.count)
                .collect();
            assert_eq!(modes, want);
            assert!(
                said.iter()
                    .all(|s| s.cmd != SET_FEATURES || s.features == WDSF_SET_MODE)
            );
        }
    }

    /// Reads and writes of every shape, polled and by interrupts: the commands, the steps and the data.
    #[test]
    fn reads_and_writes() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        poll(&d, bio(0, 1, ATA_READ | ATA_LBA, 16));
        m.ide().said.clear();
        let (rd, lba, lba48) = (ATA_READ, ATA_LBA, ATA_LBA48);
        let high = 0x1234_5678_9abc;
        // (sector, sectors, flags, multi, the commands)
        let table: &[(u64, usize, u16, u8, &[(u8, u64, u16)])] = &[
            (7, 1, rd | lba, 16, &[(WDCC_READ, 7, 1)]),
            (7, 1, lba, 16, &[(WDCC_WRITE, 7, 1)]),
            (7, 40, rd | lba, 16, &[(WDCC_READMULTI, 7, 40)]),
            (7, 40, lba, 16, &[(WDCC_WRITEMULTI, 7, 40)]),
            (7, 16, lba, 16, &[(WDCC_WRITEMULTI, 7, 16)]),
            // A sector with each interrupt.
            (7, 5, rd | lba, 1, &[(WDCC_READ, 7, 5)]),
            (7, 5, lba, 1, &[(WDCC_WRITE, 7, 5)]),
            // 256 sectors have a count of 0.
            (7, 256, rd | lba, 16, &[(WDCC_READMULTI, 7, 0)]),
            // A command for each sector, after errors.
            (
                7,
                3,
                rd | lba | ATA_SINGLE,
                16,
                &[(WDCC_READ, 7, 1), (WDCC_READ, 8, 1), (WDCC_READ, 9, 1)],
            ),
            (
                7,
                2,
                lba | ATA_SINGLE,
                16,
                &[(WDCC_WRITE, 7, 1), (WDCC_WRITE, 8, 1)],
            ),
            (0x0fff_ffff, 1, rd | lba, 16, &[(WDCC_READ, 0x0fff_ffff, 1)]),
            (high, 20, rd | lba48, 16, &[(WDCC_READMULTI_EXT, high, 20)]),
            (high, 1, lba48, 16, &[(WDCC_WRITE_EXT, high, 1)]),
            (high, 300, lba48, 16, &[(WDCC_WRITEMULTI_EXT, high, 300)]),
            (
                0x1000_0000,
                1,
                rd | lba48,
                16,
                &[(WDCC_READ_EXT, 0x1000_0000, 1)],
            ),
            // By cylinder.
            (1007, 4, rd, 16, &[(WDCC_READMULTI, 1007, 4)]),
        ];
        for &(at, n, flags, multi, want) in table {
            for polled in [true, false] {
                let b = bio(at, n, flags, multi);
                let b = if polled { poll(&d, b) } else { run(&m, &ch, b) };
                assert_eq!((b.error, b.bcount, b.skip), (AtaError::None, 0, n * 512));
                assert_eq!((b.blkno, b.blkdone), (at + n as u64, n as u32));
                assert_eq!(cmds(&mut m.ide()), want);
                if flags & rd != 0 {
                    assert!(data(&b) == sectors(at, n as u64), "{at:x} {n}");
                } else {
                    let media = core::mem::take(&mut m.ide().disks[0].media);
                    let wrote: Vec<u64> = media.keys().copied().collect();
                    assert_eq!(wrote, (at..at + n as u64).collect::<Vec<_>>());
                    assert!(media.values().flatten().all(|&w| w == 0xa5a5));
                }
            }
        }
    }

    /// How a transfer ends, by what the drive answers.
    #[test]
    fn errors() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        let read = || bio(7, 2, ATA_READ | ATA_LBA, 1);
        poll(&d, read());
        let err = IDLE | WDCS_ERR;
        // (what it does, how it ends, the error register, corrected)
        for (reply, error, r_error, corr) in [
            (
                Reply::Fails(err, WDCE_UNC),
                AtaError::Error,
                WDCE_UNC,
                false,
            ),
            (
                Reply::Fails(err, WDCE_IDNF),
                AtaError::Error,
                WDCE_IDNF,
                false,
            ),
            (
                Reply::Fails(err | WDCS_DWF, WDCE_UNC),
                AtaError::Df,
                0,
                false,
            ),
            (Reply::Also(WDCS_CORR, 0), AtaError::None, 0, true),
        ] {
            for polled in [true, false] {
                m.ide().next(WDCC_READ, reply);
                let b = if polled {
                    poll(&d, read())
                } else {
                    run(&m, &ch, read())
                };
                assert_eq!((b.error, b.r_error), (error, r_error), "{reply:?}");
                assert_eq!(b.isset(ATA_CORR), corr);
            }
        }
        // An error of no importance, with its data.
        m.ide().next(WDCC_READ, Reply::Also(WDCS_ERR, 0x08));
        let b = poll(&d, read());
        assert_eq!((b.error, b.r_error), (AtaError::None, 0x08));
        assert!(data(&b) == sectors(7, 2));

        // No data at the end of a command.
        m.ide().next(WDCC_READ, Reply::Fails(IDLE, 0));
        assert_eq!(poll(&d, read()).error, AtaError::Timeout);
        assert_eq!(printf_count_here("wdc0:0:0: read intr before drq\n"), 1);
        // Never an answer.
        m.ide().next(WDCC_READ, Reply::Hangs);
        assert_eq!(poll(&d, read()).error, AtaError::Timeout);
        let line = "wdc0:0:0: device timeout, c_bcount=1024, c_skip0\n";
        assert_eq!(printf_count_here(line), 1);
        // And then it is not ready for the next one.
        let b = poll(&d, read());
        assert_eq!(b.error, AtaError::Timeout);
        assert_eq!(
            printf_count_here("wdc0:0:0: not ready, st=0x80<BSY>, err=0x00\n"),
            1
        );
        // No room for the data of a write.
        d.reset_channel(Settle::Wait);
        poll(&d, read());
        m.ide().next(WDCC_WRITE, Reply::Fails(IDLE, 0));
        assert_eq!(poll(&d, bio(7, 1, ATA_LBA, 1)).error, AtaError::Timeout);
        assert_eq!(
            printf_count_here("timeout waiting for DRQ, st=0x50<DRDY,DSC>"),
            1
        );
        // A write that is refused.
        m.ide()
            .next(WDCC_WRITE, Reply::Fails(err | WDCS_DRQ, WDCE_ABRT));
        let b = poll(&d, bio(7, 1, ATA_LBA, 1));
        assert_eq!((b.error, b.r_error), (AtaError::Error, WDCE_ABRT));
    }

    /// An error of a drive's set up, with its line; the next transfer begins again.
    #[test]
    fn errors_of_the_set_up() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        let read = || bio(7, 2, ATA_READ, 4);
        for (cmd, reply, error, line) in [
            (
                WDCC_RECAL,
                Reply::Hangs,
                AtaError::Timeout,
                "recal timed out\n",
            ),
            (
                WDCC_RECAL,
                Reply::Fails(IDLE | WDCS_DWF, 0),
                AtaError::Df,
                "recal drive fault\n",
            ),
            (
                WDCC_IDP,
                Reply::Fails(IDLE | WDCS_ERR, WDCE_ABRT),
                AtaError::Error,
                "geometry error (4)\n",
            ),
            (
                WDCC_SETMULTI,
                Reply::Fails(IDLE | WDCS_ERR, WDCE_ABRT),
                AtaError::Error,
                "setmulti error (4)\n",
            ),
        ] {
            d.reset_channel(Settle::Wait);
            m.ide().next(cmd, reply);
            assert_eq!(poll(&d, read()).error, error);
            assert_eq!(printf_count_here(line), 1, "{line}");
            assert_eq!(d.with(|p| p.state), Some(DriveState::Recal));
        }
        d.reset_channel(Settle::Wait);
        assert_eq!(poll(&d, read()).error, AtaError::None);
        // `DRIVE_RESET`: set up again, without a reset.
        d.with(|p| p.set(crate::dev::ata::atavar::DRIVE_RESET));
        m.ide().said.clear();
        assert_eq!(run(&m, &ch, read()).error, AtaError::None);
        assert_eq!(m.ide().heard()[0], WDCC_RECAL);
    }

    /// Somebody pulls the drive out: in the middle of a read, whose timeout ends it, and before one.
    #[test]
    fn a_drive_that_goes_away() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        let read = || bio(7, 2, ATA_READ | ATA_LBA, 1);
        poll(&d, read());
        m.ide().next(WDCC_READ, Reply::Leaves);
        let back = Back::new();
        assert!(d.bio(read(), Back::owner(&back)).is_none());
        assert!(!m.wait_intr());
        m.expire(&ch);
        assert_eq!(back.take()[0].error, AtaError::Timeout);
        let t = m.ide().now;
        assert_eq!(poll(&d, read()).error, AtaError::NoDev);
        assert!(m.ide().now - t <= 2 * 46_000_000);
        // So does a set up.
        d.with(|p| p.state = DriveState::Recal);
        assert_eq!(poll(&d, read()).error, AtaError::NoDev);
    }

    const DMA: WdcCaps = WdcCaps {
        cap: WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_MODE | WDC_CAPABILITY_DMA | WDC_CAPABILITY_UDMA,
        quirks: 0,
        pio_cap: 4,
        dma_cap: 2,
        udma_cap: 5,
    };

    fn by_dma(m: &Machine) -> ChannelRef {
        let ch = m.attached(DMA);
        ch.drive_ref(0).with(|p| {
            p.set(DRIVE_MODE | DRIVE_UDMA);
            (p.pio_mode, p.pio_cap, p.dma_cap) = (4, 4, 2);
            p.udma_mode = 5;
            p.n_dmaerrs = NERRS_MAX - 2;
        });
        ch
    }

    /// A transfer by DMA is one command, and the data register has none of it; polled, a sector at a
    /// time or where the engine will not go it is by that register.
    #[test]
    fn dma_or_not() {
        let m = Machine::new();
        let ch = by_dma(&m);
        run(&m, &ch, bio(0, 1, ATA_READ | ATA_LBA, 16));
        m.ide().said.clear();
        m.ide().words = 0;
        for (flags, cmd) in [
            (ATA_READ | ATA_LBA, WDCC_READDMA),
            (ATA_LBA, WDCC_WRITEDMA),
            (ATA_READ | ATA_LBA48, WDCC_READDMA_EXT),
            (ATA_LBA48, WDCC_WRITEDMA_EXT),
        ] {
            let b = run(&m, &ch, bio(40, 100, flags, 16));
            assert_eq!((b.error, b.bcount, b.blkdone), (AtaError::None, 0, 100));
            assert_eq!(cmds(&mut m.ide()), [(cmd, 40, 100)]);
        }
        assert_eq!(m.ide().words, 0);

        let read = ATA_READ | ATA_LBA;
        let b = run(&m, &ch, bio(40, 2, read | ATA_SINGLE, 16));
        assert!(data(&b) == sectors(40, 2));
        let b = poll(&ch.drive_ref(0), bio(40, 2, read, 16));
        assert!(data(&b) == sectors(40, 2));
        // An address that the engine cannot take.
        let odd: &'static mut [u8] = vec![0; 1025].leak();
        let b = bio(40, 2, read, 16);
        let at = odd.as_mut_ptr().expose_provenance();
        b.data.buf().set_data_addr(at | 1);
        let b = run(&m, &ch, b);
        assert!(data(&b) == sectors(40, 2));
        assert!(!m.ide().heard().contains(&WDCC_READDMA));
    }

    /// The errors of DMA: too many of them have the mode go down, which a controller is told, and the
    /// drive set up again for it. With errors of the interface it goes from Ultra-DMA to PIO.
    #[test]
    fn dma_errors() {
        use crate::dev::ic::wdcvar::DmaEnd;
        let m = Machine::new();
        let ch = by_dma(&m);
        let d = ch.drive_ref(0);
        let read = || bio(40, 2, ATA_READ | ATA_LBA, 16);
        assert_eq!(run(&m, &ch, read()).error, AtaError::None);
        // The engine says that it went wrong.
        for _ in 0..2 {
            m.ide().dma_ends.push_back(DmaEnd::Over(false));
            assert_eq!(run(&m, &ch, read()).error, AtaError::Dma);
        }
        assert_eq!(
            d.with(|p| (p.udma_mode, p.state)),
            Some((4, DriveState::Recal))
        );
        assert_eq!(m.ide().modes, 1);
        let line = "wd0: transfer error, downgrading to Ultra-DMA mode 4\n";
        assert_eq!(printf_count_here(line), 1);
        // A drive that wants to move data by its register at the end.
        m.ide().next(WDCC_READDMA, Reply::Fails(IDLE | WDCS_DRQ, 0));
        assert_eq!(run(&m, &ch, read()).error, AtaError::Timeout);
        assert_eq!(
            printf_count_here("wdc0:0:0: intr with DRQ (st=0x58<DRDY,DSC,DRQ>)\n"),
            1
        );

        // CRC errors, and no more modes of its kind.
        d.with(|p| (p.udma_mode, p.n_dmaerrs, p.n_xfers) = (0, NERRS_MAX - 1, 0));
        let crc = Reply::Fails(IDLE | WDCS_ERR, WDCE_CRC | WDCE_ABRT);
        m.ide().next(WDCC_READDMA, crc);
        assert_eq!(run(&m, &ch, read()).error, AtaError::Error);
        let modes = d.with(|p| (p.isset(DRIVE_DMAERR), p.isset(DRIVE_DMA | DRIVE_UDMA)));
        assert_eq!(modes, Some((true, false)));
        assert_eq!(
            printf_count_here("wd0: transfer error, downgrading to PIO mode 4\n"),
            1
        );
        let b = run(&m, &ch, read());
        assert!(data(&b) == sectors(40, 2));

        // Without them it goes to multiword DMA first.
        d.with(|p| {
            p.clr(DRIVE_DMAERR);
            p.set(DRIVE_UDMA);
        });
        let down = d.polled(|ch, n| ch.downgrade_mode(n));
        assert_eq!((down, d.with(|p| p.dma_mode)), (Ok(true), Some(2)));
        // And nothing goes down that the configuration set.
        d.with(|p| p.cf_flags = crate::dev::ata::atavar::ATA_CONFIG_DMA_SET);
        assert_eq!(d.polled(|ch, n| ch.downgrade_mode(n)), Ok(false));
    }

    /// An engine that lost its interrupt is told to end when the transfer's time is over, and not
    /// before.
    #[test]
    fn a_dma_transfer_that_does_not_end() {
        let m = Machine::new();
        let ch = by_dma(&m);
        let d = ch.drive_ref(0);
        run(&m, &ch, bio(0, 1, ATA_READ | ATA_LBA, 16));
        m.ide().next(WDCC_READDMA, Reply::Hangs);
        let back = Back::new();
        assert!(
            d.bio(bio(40, 2, ATA_READ | ATA_LBA, 16), Back::owner(&back))
                .is_none()
        );
        assert_eq!(ch.intr(), 0);
        assert!(m.ide().dma.is_some());
        m.expire(&ch);
        assert!(m.ide().dma.is_none());
        assert_eq!(back.take()[0].error, AtaError::Timeout);
        assert_eq!(d.with(|p| p.n_dmaerrs), Some(NERRS_MAX - 1));
    }
}
/* </TESTS> */

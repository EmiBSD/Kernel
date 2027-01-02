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
//! An IDE controller's channel: the probe for its two drives, the queue of what they are asked and
//! the commands that are not a disk's reads and writes.
//!
//! Upstream: sys/dev/ic/wdc.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/wdcvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/wdc.rs@e8249449d905
//! LZ: sys/dev/ic/wdcvar.rs@e8249449d905
//!
//! A controller's attachment makes a [`Channel`] out of a way to reach its registers, and gives it to
//! [`wdcattach`] with the [`ChannelRef`] it will be known by. What a drive is asked goes one of two
//! ways: queued ([`DriveRef::bio`], [`DriveRef::exec`]), to be answered by an interrupt or, when none
//! comes, by the queue's timeout; or polled ([`DriveRef::polled`]), at once and with the channel's
//! interrupts off, as in autoconfiguration, when the machine goes down and in a crash dump.
//!
//! One lock, the queue's, guards the channel's registers, its drives and its transfers. It is held
//! while a drive is polled, for as long as that takes, and another processor that wants the channel
//! waits: a drive has 31 seconds after a reset, and no other wait for it is longer than 45. With
//! more than one processor running, those that poll are the flush and the standby of a machine that
//! goes down, the reset after an error and a resume.
//!
//! Who ends a transfer is one processor at a time (`delivering`): it gives it back with the kernel
//! lock held at `IPL_BIO` and no lock of the queue's, and then starts the next one. What is queued
//! meanwhile, by another processor or by the driver it gave the transfer back to, waits in the queue,
//! which it looks at again, under the lock, before it lets that role go.
//!
//! A transfer that waits for an interrupt is never without its timeout: the two places that leave one
//! running set it under the lock, and only its end takes it away.
//!
//! ## Deviations
//! - atapiscsi(4) is not ported: an ATAPI drive is found, offered and not configured. What only it
//!   used is not here: the pool of transfers as a SCSI adapter's (`wdc_iopool`), a polled transfer
//!   with DMA (`wdc_dmawait`) and a transfer with no buffer (`wdcbit_bucket`).
//! - Every command of an attachment is polled. The C has those of a controller that attaches after
//!   autoconfiguration, a PC Card's, wait for their interrupt.
//! - A polled request that finds an interrupt's transfer running waits for it to end, and ends it when
//!   it does not (OPENBSD_BUGS 2200). After a panic, or in ddb, what was queued is forgotten and the
//!   channel reset: who queued it may be stopped. Then too the queue's lock is asked for a hundred
//!   times and no more, and who polls gets `EIO`.
//! - A request for a channel that went away is answered, and nothing is started on it
//!   (OPENBSD_BUGS 2201, 2202).
//! - Of an odd number of bytes the last word's other half is the channel's own (OPENBSD_BUGS 2203).
//! - A command that is slept for holds the lock while its drive gets ready for it and, for a write, for
//!   the data: each of those waits is the command's time or 45 seconds, whichever is less. Its answer
//!   has the command's whole time, with no lock (OPENBSD_BUGS 2215).
//! - What a channel has to say while its lock is held is printed once it is free, and when it is more
//!   than [`NOTES`] lines the rest are counted.
//!
//! ## Redesign
//! - `struct channel_softc` is a [`Channel`], which the queue owns, and `struct channel_queue` and the
//!   flags of a transfer in course the state behind its lock. Two channels that share a queue are two
//!   places of it, and the interrupt and the timeout know whose the transfer is
//!   (OPENBSD_BUGS 2204). Who uses a channel or a drive has a [`ChannelRef`] or a [`DriveRef`].
//! - `struct wdc_xfer` owns what it moves ([`Work`]), so nobody else can touch a buffer that a drive
//!   is filling, and comes back by value. Its `c_start`, `c_intr` and `c_kill_xfer` are a `match`.
//! - `WDCF_IRQ_WAIT` is that there is a transfer running, and `C_TIMEOU` and the `irq` argument are
//!   why it is looked at ([`Why`]), so that none of them outlives the look that it was for
//!   (OPENBSD_BUGS 2205).
//! - The data goes through 128 words of the channel's: a buffer need not be aligned, and is read and
//!   written by its own functions. DMA never does.
//! - The trace of `option WDCDEBUG` is [`wdcevent`](crate::dev::ic::wdcevent)'s, with one call for it
//!   here. The lines of its debugging masks, which are 0, are not here.

use alloc::boxed::Box;
use core::fmt;
use core::mem;
use core::ptr;

use hal::cpu::intr::{IPL_BIO, InIrq, splraise};
use hal::ds::owned::{OwnedSlist, SlistLink};
use hal::ds::pin::project;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, BoxPool, PoolBox, Pooled};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{PRIBIO, wakeup};
use hal::user::{UserPtr, bytes_of, bytes_of_mut};
use sysdefs::base::errno::Errno;
use sysdefs::dev::ataio::{
    ATACMD_DF, ATACMD_ERROR, ATACMD_OK, ATACMD_READ, ATACMD_READREG, ATACMD_TIMEOUT, ATACMD_WRITE,
    ATAIOCCOMMAND, Atareq,
};
use sysdefs::file::fcntl::FWRITE;

use crate::base::prf::{Bitmask, Str, printf};
use crate::dev::ata::ata::{ata_get_params, ata_set_mode};
use crate::dev::ata::ata_wdc::ATA_DELAY;
use crate::dev::ata::atareg::{
    W_DMAMODE, W_OLDPIOTIMING, W_PIOMODE, W_ULTRADMA, W_VALIDINFO, WDC_EXT_MODES,
    WDC_EXT_UDMA_MODES,
};
use crate::dev::ata::atascsi_host::AtaIdentify;
use crate::dev::ata::atavar::{
    AT_DF, AT_ERROR, AT_GONE, AT_READ, AT_READREG, AT_TIMEOU, AT_WRITE, ATA_CONFIG_DMA_DISABLE,
    ATA_CONFIG_DMA_MODES, ATA_CONFIG_DMA_OFF, ATA_CONFIG_DMA_SET, ATA_CONFIG_PIO_MODES,
    ATA_CONFIG_PIO_OFF, ATA_CONFIG_PIO_SET, ATA_CONFIG_UDMA_DISABLE, ATA_CONFIG_UDMA_MODES,
    ATA_CONFIG_UDMA_OFF, ATA_CONFIG_UDMA_SET, AtaAtapiAttach, CmdFail, DRIVE, DRIVE_ATA,
    DRIVE_ATAPI, DRIVE_CAP32, DRIVE_DMA, DRIVE_DMAERR, DRIVE_MODE, DRIVE_OLD, DRIVE_RESET,
    DRIVE_UDMA, Drive, DriveState, T_ATA, T_ATAPI, WdcCommand,
};
use crate::dev::ata::wdvar::{AtaBio, AtaError};
use crate::dev::autoconf::{config_detach_children, config_found};
use crate::dev::device::{Aux, Bus, DevRef, M_DEVBUF, UNCONF};
use crate::dev::ic::wdcevent::Event;
use crate::dev::ic::wdcevent::trace::{self, Trace};
use crate::dev::ic::wdcreg::{
    ATAPI_IDENTIFY_DEVICE, ATAPI_SOFT_RESET, WDCC_CHECK_PWR, WDCC_IDENTIFY, WDCC_RECAL, WDCE_ABRT,
    WDCS_BITS, WDCS_BSY, WDCS_DRDY, WDCS_DRQ, WDCS_DSC, WDCS_DWF, WDCS_ERR, WDCTL_4BIT, WDCTL_IDS,
    WDCTL_RST, WDSD_IBM, WDSD_LBA,
};
use crate::dev::ic::wdcvar::{
    DmaEnd, Rd, WDC_CAPABILITY_DATA16, WDC_CAPABILITY_DATA32, WDC_CAPABILITY_DMA,
    WDC_CAPABILITY_MODE, WDC_CAPABILITY_NO_ATAPI_DMA, WDC_CAPABILITY_NO_EXTRA_RESETS,
    WDC_CAPABILITY_PREATA, WDC_CAPABILITY_UDMA, WDC_QUIRK_NOATA, WDC_QUIRK_NOATAPI, WDC_RESET_WAIT,
    WdcCaps, WdcHooks, WdcRegs, Wr,
};
use crate::fs::buf::MAXPHYS;
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `WDCDELAY`: between two looks at a register, in microseconds.
const WDCDELAY: u32 = 100;
/// `WDCNDELAY_RST`: how many such looks a reset may take.
const WDCNDELAY_RST: u32 = WDC_RESET_WAIT * 1000 / WDCDELAY;
/// What the status of a bus that nobody drives adds up to (`BAD_BIT_COMBO`).
const FLOATING: u8 = WDCS_DRDY | WDCS_DSC | WDCS_DRQ | WDCS_ERR;
/// The words that data goes through on its way.
const BOUNCE: usize = 128;
/// The lines that a channel keeps until its lock is free.
pub const NOTES: usize = 12;
/// How often who finds the queue's lock taken asks for it when its holder may be stopped, 10
/// microseconds apart.
const TRIES: u32 = 100;

/// [`hal::cpu::past_caring`]. A host test says it of its own thread, since the kernel's word is every
/// test's.
fn past_caring() -> bool {
    #[cfg(test)]
    if testwdc::in_ddb() {
        return true;
    }
    hal::cpu::past_caring()
}

/// `delay(9)`; a host test's drive lives by it.
pub(crate) fn pause(usecs: u32) {
    #[cfg(test)]
    if testwdc::passed(usecs) {
        return;
    }
    delay(usecs);
}

/// The bus of an IDE controller's drives (`wdc`'s and `pciide`'s attribute).
pub struct Wdc;

impl Bus for Wdc {
    type Args = AtaAtapiAttach;
    const MISS: &'static str = "not at an IDE controller";
}

/// What who resets a channel does next (`nowait`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    /// It waits for the drives, and says which did not come back.
    Wait,
    /// It goes on at once.
    NoWait,
}

/// Why a transfer is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// An interrupt, which may be somebody else's.
    Irq,
    /// Its caller polls, and waits for the drive.
    Poll,
    /// Its time is over: an interrupt may have been lost.
    Late,
}

/// What a transfer does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// It waits for the drive.
    Wait,
    /// It is over.
    Done,
    /// The drive has nothing to say: the interrupt was not its.
    NotOurs,
}

/// What a channel has to say of a drive.
#[derive(Clone, Copy)]
pub(crate) enum What {
    /// `wdcreset`: which drives did not come back, as the bits of a mask.
    ResetFailed(u8),
    /// `wdctimeout`, with the bytes left and those done.
    Timeout(usize, usize),
    /// The drive was not ready for a command: the status and the error register.
    NotReady(u8, u8),
    /// It did not ask for the data of a write: the same.
    DrqTimeout(u8, u8),
    /// A polled transfer did not end: the bytes left and those done.
    DeviceTimeout(usize, usize),
    /// It asks for data at the end of a DMA transfer: the status.
    IntrWithDrq(u8),
    /// It interrupts for a read and has no data.
    ReadBeforeDrq,
    /// A step of its set up did not end.
    ControlTimedOut(&'static str),
    /// One had a drive fault.
    ControlFault(&'static str),
    /// One had an error: the error register.
    ControlError(&'static str, u8),
    /// Its transfers go down to a mode.
    Downgrade(&'static str, u8),
    /// The controller's own line, after who it is of, and its number.
    Controller(fn(u32, &mut fmt::Formatter<'_>) -> fmt::Result, u32),
}

/// One line that a channel has to say.
#[derive(Clone, Copy)]
struct Note {
    /// The drive.
    drive: u8,
    /// Its driver's name.
    name: [u8; 16],
    /// What of it.
    what: What,
}

/// What a channel has to say once its lock is free.
pub struct Notes {
    /// The lines, oldest first: as many as `len`.
    list: MArray<Note>,
    /// How many there are.
    len: usize,
    /// How many found no room.
    lost: u32,
}

impl Notes {
    /// None yet; no memory for any is `None`.
    fn new() -> Option<Self> {
        let none = Note {
            drive: 0,
            name: [0; 16],
            what: What::ReadBeforeDrq,
        };
        Some(Self {
            list: MArray::new(M_DEVBUF, M_NOWAIT, NOTES, |_| none)?,
            len: 0,
            lost: 0,
        })
    }

    /// One more.
    fn push(&mut self, n: Note) {
        if let Some(at) = self.list.get_mut(self.len) {
            *at = n;
            self.len += 1;
        } else {
            self.lost += 1;
        }
    }

    /// A line of the controller's own about drive `drive`: `line` writes it, with the number `arg`,
    /// after the controller, the channel and the drive.
    pub fn controller(
        &mut self,
        drive: u8,
        line: fn(u32, &mut fmt::Formatter<'_>) -> fmt::Result,
        arg: u32,
    ) {
        self.push(Note {
            drive,
            name: [0; 16],
            what: What::Controller(line, arg),
        });
    }

    /// The oldest line, taken off.
    fn pop(&mut self) -> Option<Note> {
        if self.len == 0 {
            return None;
        }
        let n = self.list[0];
        self.list.copy_within(1..self.len, 0);
        self.len -= 1;
        Some(n)
    }
}

/// A note as it is printed: the controller, its channel and the note.
struct Line([u8; 16], u8, Note);

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(ctl, channel, n) = self;
        let (ctl, drive, name) = (Str(ctl), n.drive, Str(&n.name));
        let st = |st: u8| Bitmask(u64::from(st), WDCS_BITS);
        match n.what {
            What::ResetFailed(mask) => {
                write!(f, "{ctl} channel {channel}: reset failed for")?;
                for d in 0..2 {
                    if mask & 1 << d != 0 {
                        write!(f, " drive {d}")?;
                    }
                }
                writeln!(f)
            }
            What::Timeout(left, done) => write!(
                f,
                "{name}({ctl}:{channel}:{drive}): timeout\n\ttype: ata\n\tc_bcount: {left}\n\t\
                 c_skip: {done}\n"
            ),
            What::NotReady(s, e) => writeln!(
                f,
                "{ctl}:{channel}:{drive}: not ready, st=0x{}, err=0x{e:02x}",
                st(s)
            ),
            What::DrqTimeout(s, e) => writeln!(
                f,
                "{ctl}:{channel}:{drive}: timeout waiting for DRQ, st=0x{}, err=0x{e:02x}",
                st(s)
            ),
            What::DeviceTimeout(left, done) => writeln!(
                f,
                "{ctl}:{channel}:{drive}: device timeout, c_bcount={left}, c_skip{done}"
            ),
            What::IntrWithDrq(s) => {
                writeln!(f, "{ctl}:{channel}:{drive}: intr with DRQ (st=0x{})", st(s))
            }
            What::ReadBeforeDrq => writeln!(f, "{ctl}:{channel}:{drive}: read intr before drq"),
            What::ControlTimedOut(what) => {
                writeln!(f, "{ctl}:{channel}:{drive}: {what} timed out")
            }
            What::ControlFault(what) => writeln!(f, "{ctl}:{channel}:{drive}: {what} drive fault"),
            What::ControlError(what, e) => {
                writeln!(f, "{ctl}:{channel}:{drive}: {what} error ({e:x})")
            }
            What::Downgrade(kind, mode) => {
                writeln!(
                    f,
                    "{name}: transfer error, downgrading to {kind} mode {mode}"
                )
            }
            What::Controller(line, arg) => {
                write!(f, "{ctl}:{channel}:{drive}: ")?;
                line(arg, f)
            }
        }
    }
}

/// A channel's DMA engine, as the channel sees it.
#[derive(Default)]
pub(crate) struct Engine {
    /// `WDCF_DMA_BEFORE_CMD`: it is started before the drive's command.
    pub(crate) before_cmd: bool,
    /// `WDCF_DMA_WAIT`: it is running.
    pub(crate) running: bool,
    /// `dma_status`: whether its last transfer had no error.
    pub(crate) ok: bool,
}

/// `struct channel_softc`: one channel, with its registers and its drives. Until [`wdcattach`] gives
/// it to its queue it is its attachment's alone.
pub struct Channel {
    /// `_vtbl` with the bus's handles.
    pub(crate) regs: Box<dyn WdcRegs>,
    /// The functions of `struct wdc_softc`.
    pub(crate) hooks: Box<dyn WdcHooks>,
    /// Its controller's name.
    ctl: [u8; 16],
    /// `channel`: its number there.
    pub(crate) number: u8,
    /// What the controller can do.
    pub(crate) caps: WdcCaps,
    /// Its DMA engine.
    pub(crate) dma: Engine,
    /// `WDCF_ONESLAVE`: there is only drive 1.
    oneslave: bool,
    /// `dying`: it is going away.
    dying: bool,
    /// `ch_status`: the status register as last read.
    pub(crate) status: u8,
    /// `ch_error`: the error register as last read.
    pub(crate) error: u8,
    /// `ch_drive[]`.
    pub(crate) drives: [Drive; 2],
    /// Where data goes through.
    bounce: MArray<u32>,
    /// What it has to say.
    pub(crate) notes: Notes,
    /// Its place in the trace.
    trace: Trace,
}

impl Channel {
    /// Channel `channel` of the controller `ctl` (its name, NUL-terminated), whose drives nobody looked
    /// for yet. `None` when there is no memory.
    pub fn new(
        ctl: &[u8; 16],
        channel: u8,
        regs: Box<dyn WdcRegs>,
        hooks: Box<dyn WdcHooks>,
        caps: WdcCaps,
    ) -> Option<Box<Self>> {
        Some(Box::new(Self {
            regs,
            hooks,
            ctl: *ctl,
            number: channel,
            caps,
            dma: Engine::default(),
            oneslave: false,
            dying: false,
            status: 0,
            error: 0,
            drives: [Drive::new(0), Drive::new(1)],
            bounce: MArray::new(M_DEVBUF, M_NOWAIT, BOUNCE, |_| 0)?,
            notes: Notes::new()?,
            trace: trace::start(),
        }))
    }

    /// `WDCF_DMA_BEFORE_CMD`: the controller's DMA engine is started before the drive's command.
    pub fn set_dma_before_cmd(&mut self) {
        self.dma.before_cmd = true;
    }

    /// The channel's drives.
    pub fn drives(&mut self) -> &mut [Drive; 2] {
        &mut self.drives
    }

    /// The `WDC_LOG_*` macros: nothing without `option WDCDEBUG`.
    #[inline]
    fn log(&mut self, ev: Event) {
        trace::trace(&mut self.trace, &ev);
    }

    /// Something to say about drive `drive`.
    pub(crate) fn note(&mut self, drive: u8, what: What) {
        let name = self.drives[usize::from(drive)].drive_name;
        self.notes.push(Note { drive, name, what });
    }

    /// The status register, read into `status`, which takes the drive's interrupt away.
    fn read_status(&mut self) -> u8 {
        self.status = self.regs.read_reg(Rd::Status);
        self.log(Event::Status(self.status));
        self.status
    }

    /// `wdc_disable_intr`.
    fn disable_intr(&mut self) {
        self.regs.write_reg(Wr::Ctlr, WDCTL_IDS);
    }

    /// `wdc_enable_intr`.
    fn enable_intr(&mut self) {
        self.regs.write_reg(Wr::Ctlr, WDCTL_4BIT);
    }

    /// `wdc_set_drive`.
    pub(crate) fn set_drive(&mut self, drive: u8) {
        set_drive(&mut *self.regs, drive);
        self.log(Event::SetDrive(drive));
    }

    /// `wdc_wait_for_status`: until the drive is not busy and the bits `mask` of its status are `bits`:
    /// no longer than `ms` milliseconds, asked once at least. Whether they are; `status` and `error`
    /// are what it says then.
    pub(crate) fn wait(&mut self, mask: u8, bits: u8, ms: i32) -> bool {
        self.error = 0;
        let tries = i64::from(ms) * i64::from(1000 / WDCDELAY);
        let mut time = 0;
        loop {
            if self.read_status() == 0xff && self.oneslave {
                self.set_drive(1);
                self.read_status();
            }
            if self.status & WDCS_BSY == 0 && self.status & mask == bits {
                break;
            }
            time += 1;
            if time > tries {
                return false;
            }
            pause(WDCDELAY);
        }
        if self.status & WDCS_ERR != 0 {
            self.error = self.regs.read_reg(Rd::Error);
            self.log(Event::Error(self.error));
        }
        true
    }

    /// `wait_for_drq`.
    pub(crate) fn wait_drq(&mut self, ms: i32) -> bool {
        self.wait(WDCS_DRQ, WDCS_DRQ, ms)
    }

    /// `wait_for_unbusy`.
    pub(crate) fn wait_unbusy(&mut self, ms: i32) -> bool {
        self.wait(0, 0, ms)
    }

    /// `wait_for_ready`.
    pub(crate) fn wait_ready(&mut self, ms: i32) -> bool {
        self.wait(WDCS_DRDY, WDCS_DRDY, ms)
    }

    /// `wdc_floating_bus`: whether nothing drives the bus where drive `drive` would be.
    fn floating_bus(&mut self, drive: u8) -> bool {
        self.set_drive(drive);
        pause(10);

        // Stolen from Phoenix BIOS Drive Autotyping document.
        let mut cumulative = 0;
        for _ in 0..100 {
            self.regs.write_reg(Wr::Seccnt, 0x7f);
            pause(1);
            let status = self.regs.read_reg(Rd::Status);
            if status & WDCS_BSY != 0 {
                continue;
            }
            cumulative |= status;
            if cumulative & FLOATING == FLOATING {
                return true;
            }
        }
        false
    }

    /// `wdc_preata_drive`: whether `drive`, which does not identify itself, is one from before ATA.
    fn preata_drive(&mut self, drive: u8) -> bool {
        if self.floating_bus(drive) {
            return false;
        }

        self.set_drive(drive);
        pause(100);
        if !self.wait(WDCS_DRDY | WDCS_DRQ, WDCS_DRDY, 10000) {
            return false;
        }
        self.command_short(drive, WDCC_RECAL);
        self.wait(WDCS_DRDY | WDCS_DRQ, WDCS_DRDY, 10000)
    }

    /// `wdc_ata_present`: whether there is an ATA drive, by its status and by two of its registers
    /// keeping what is written to them.
    fn ata_present(&mut self, drive: u8) -> bool {
        const READY: u8 = WDCS_DRDY | WDCS_DSC;
        // You're actually supposed to wait up to 10 seconds for DRDY. However, as a practical matter,
        // most drives assert DRDY very quickly after dropping BSY.
        //
        // The 10 seconds wait is sub-optimal because, according to the ATA standard, the master should
        // reply with 00 for any reads to a non-existent slave.
        self.set_drive(drive);
        pause(10);
        let mut up = self.wait(READY | WDCS_DRQ, READY, 1000);
        if !up && self.status == 0 {
            // If status equals 0 then this might be a phantom, or a drive that sleeps: CHECK POWER MODE
            // wakes it up.
            self.command_short(drive, WDCC_CHECK_PWR);
            up = self.wait(READY | WDCS_DRQ, READY, 1000);
        }
        if !up || self.status & 0xfc != READY {
            return false;
        }

        // See if registers are writeable
        self.regs.write_reg(Wr::CylLo, 0xaa);
        self.regs.write_reg(Wr::CylHi, 0x55);
        self.regs.write_reg(Wr::Seccnt, 0xff);
        pause(10);
        self.regs.read_reg(Rd::CylLo) == 0xaa || self.regs.read_reg(Rd::CylHi) == 0x55
    }

    /// `__wdcwait_reset`: waits for the drives of `mask` after a reset; those that came back.
    fn wait_reset(&mut self, mut mask: u8) -> u8 {
        let mut busy = [false; 2];
        for _ in 0..WDCNDELAY_RST {
            for d in 0..2 {
                self.set_drive(d);
                pause(10);
                busy[usize::from(d)] = self.regs.read_reg(Rd::Status) & WDCS_BSY != 0;
                let _ = self.regs.read_reg(Rd::Error);
            }
            // Every drive that there is is ready: it's done.
            if mask != 0 && !(0..2).any(|d| mask & 1 << d != 0 && busy[d]) {
                return mask;
            }
            pause(WDCDELAY);
        }
        // Reset timed out. Maybe it's because the mask was not right.
        for (d, busy) in busy.iter().enumerate() {
            if *busy {
                mask &= !(1 << d);
            }
        }
        mask
    }

    /// `wdcprobe`: looks for the channel's drives, as the bits of a mask, and sets the flags of each.
    pub fn probe(&mut self) -> u8 {
        let mut mask = 0x03;
        if !self.caps.has(WDC_CAPABILITY_NO_EXTRA_RESETS) {
            // Sample the statuses of drive 0 and 1
            for d in 0..2u8 {
                self.set_drive(d);
                pause(10);
                let st = self.regs.read_reg(Rd::Status);
                self.log(Event::Status(st));
                // Nothing answers, or what was written last still is on the bus.
                if st == 0xff || st == WDSD_IBM | d << 4 {
                    mask &= !(1 << d);
                }
            }
            if mask == 0 {
                return 0;
            }
        }

        // reset the channel
        wdc_do_reset(&mut *self.regs);
        mask = self.wait_reset(mask);
        if mask == 0 {
            return 0;
        }

        if !self.caps.quirk(WDC_QUIRK_NOATAPI) {
            // Use signatures to find potential ATAPI drives
            for d in (0..2u8).filter(|d| mask & 1 << d != 0) {
                self.set_drive(d);
                pause(10);
                // The registers in their order, as the signature is described.
                let _ = self.regs.read_reg(Rd::Status);
                let _ = self.regs.read_reg(Rd::Seccnt);
                let _ = self.regs.read_reg(Rd::Sector);
                let cl = self.regs.read_reg(Rd::CylLo);
                let ch = self.regs.read_reg(Rd::CylHi);
                self.log(Event::Reg(Wr::CylLo, u16::from_be_bytes([ch, cl])));
                // This is a simplification of the test in the ATAPI spec since not all drives seem to
                // set the other regs correctly.
                if (cl, ch) == (0x14, 0xeb) {
                    self.drives[usize::from(d)].set(DRIVE_ATAPI);
                }
            }
        }

        if !self.caps.quirk(WDC_QUIRK_NOATA) {
            // Detect ATA drives by poking around the registers
            for d in 0..2u8 {
                if mask & 1 << d == 0 || self.drives[usize::from(d)].isset(DRIVE_ATAPI) {
                    continue;
                }
                self.disable_intr();
                if self.ata_present(d) {
                    let old = self.caps.has(WDC_CAPABILITY_PREATA);
                    self.drives[usize::from(d)].set(DRIVE_ATA | if old { DRIVE_OLD } else { 0 });
                } else {
                    mask &= !(1 << d);
                }
                self.enable_intr();
            }
        }
        mask
    }

    /// The first half of `wdcattach`: what there is on the channel, and whether it is anything.
    fn find_drives(&mut self) -> bool {
        if !self.hooks.drv_probe(&mut *self.regs, &mut self.drives) && self.probe() == 0 {
            // If no drives, abort attach here.
            return false;
        }

        // ATAPI drives need settling time. Give them 250ms
        if self.drives.iter().any(|d| d.isset(DRIVE_ATAPI)) {
            pause(250 * 1000);
        }

        for d in 0..2u8 {
            let i = usize::from(d);
            // If controller can't do 16bit flag the drives as 32bit
            if self.caps.has(WDC_CAPABILITY_DATA32) && !self.caps.has(WDC_CAPABILITY_DATA16) {
                self.drives[i].set(DRIVE_CAP32);
            }
            if !self.drives[i].isset(DRIVE) {
                continue;
            }
            if d == 1 && !self.drives[0].isset(DRIVE) {
                self.oneslave = true;
            }

            // Wait a bit, some devices are weird just after a reset. Then issue a IDENTIFY command, to
            // try to detect slave ghost.
            pause(5000);
            if ata_get_params(self.drives[i].drive_flags, |c| Ok(self.run(d, c))).is_ok() {
                // If IDENTIFY succeeded, this is not an OLD ctrl
                self.drives[i].clr(DRIVE_OLD);
            } else {
                self.drives[i].clr(DRIVE_ATA | DRIVE_ATAPI);
                if self.drives[i].isset(DRIVE_OLD) && !self.preata_drive(d) {
                    self.drives[i].clr(DRIVE_OLD);
                }
            }
        }
        self.drives.iter().any(|d| d.isset(DRIVE))
    }

    /// `wdcreset`: resets the channel's drives.
    fn reset(&mut self, settle: Settle) {
        self.hooks.reset(&mut *self.regs);
        if settle == Settle::NoWait {
            return;
        }
        let mut mask = 0;
        for (i, d) in self.drives.iter().enumerate() {
            if d.isset(DRIVE) {
                mask |= 1 << i;
            }
        }
        let back = self.wait_reset(mask);
        if back != mask {
            self.note(0, What::ResetFailed(mask & !back));
        }
    }

    /// `wdc_reset_channel`: [`Channel::reset`], and both drives are set up again before their next
    /// transfer.
    pub(crate) fn reset_drives(&mut self, settle: Settle) {
        self.reset(settle);
        for d in &mut self.drives {
            d.state = DriveState::Recal;
        }
    }

    /// The resume of a channel (`wdactivate`): its drives were without power.
    pub(crate) fn resume(&mut self) {
        self.disable_intr();
        self.reset_drives(Settle::NoWait);
        pause(10000);
        self.reset_drives(Settle::Wait);
        self.enable_intr();
    }

    /// `wdccommand`: a command with its registers.
    #[allow(clippy::too_many_arguments, reason = "the registers of a command")]
    pub(crate) fn command(
        &mut self,
        drive: u8,
        command: u8,
        cylin: u16,
        head: u8,
        sector: u8,
        count: u8,
        features: u8,
    ) {
        // Select drive, head, and addressing mode.
        let [hi, lo] = cylin.to_be_bytes();
        for (r, v) in [
            (Wr::Sdh, WDSD_IBM | drive << 4 | head),
            (Wr::Features, features),
            (Wr::CylLo, lo),
            (Wr::CylHi, hi),
            (Wr::Sector, sector),
            (Wr::Seccnt, count),
            (Wr::Command, command),
        ] {
            self.regs.write_reg(r, v);
        }
        self.log(Event::AtaLong([
            head, features, lo, hi, sector, count, command,
        ]));
    }

    /// `wdccommandext`: a command with a block number of 48 bits.
    pub(crate) fn command_ext(&mut self, drive: u8, command: u8, blkno: u64, count: u16) {
        // Select drive, and LBA mode
        self.regs.write_reg(Wr::Sdh, drive << 4 | WDSD_LBA);
        // The registers are FIFOs of two bytes: the more significant half of each is written first.
        let [.., b5, b4, b3, b2, b1, b0] = blkno.to_be_bytes();
        for (r, v) in [
            (Wr::CylHi, [b5, b2]),
            (Wr::CylLo, [b4, b1]),
            (Wr::Sector, [b3, b0]),
            (Wr::Seccnt, count.to_be_bytes()),
        ] {
            self.regs.lba48_write_reg(r, u16::from_be_bytes(v));
        }
        // Send command
        self.regs.write_reg(Wr::Command, command);
        let [c1, c0] = count.to_be_bytes();
        self.log(Event::AtaExt([b5, b2, b4, b1, b3, b0, c1, c0, command]));
    }

    /// `wdccommandshort`: a command that has no registers.
    pub(crate) fn command_short(&mut self, drive: u8, command: u8) {
        self.regs.write_reg(Wr::Sdh, WDSD_IBM | drive << 4);
        self.regs.write_reg(Wr::Command, command);
        self.log(Event::AtaShort(command));
    }

    /// `wdc_output_bytes`: `len` bytes to the drive's data register, each piece as `next` gives it: the
    /// bytes from the given one on.
    pub(crate) fn output(
        &mut self,
        drive: u8,
        len: usize,
        mut next: impl FnMut(usize, &mut [u8]) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let wide = self.drives[usize::from(drive)].isset(DRIVE_CAP32);
        for (off, n, words32) in pieces(len, wide) {
            let bytes = bytes_of_mut(&mut self.bounce[..]);
            bytes[n.next_multiple_of(2) - 2..n.next_multiple_of(2)].fill(0);
            next(off, &mut bytes[..n])?;
            if words32 {
                self.regs.write_data32(&self.bounce[..n / 4]);
            } else {
                let words = pod::view::<[u16; 2 * BOUNCE]>(bytes_of(&self.bounce[..]), 0);
                let Some(w) = words else {
                    return Err(Errno::EFAULT);
                };
                self.regs.write_data(&w[..n.div_ceil(2)]);
            }
        }
        Ok(())
    }

    /// `wdc_input_bytes`: `len` bytes from the drive's data register, each piece given to `took`, as
    /// [`Channel::output`]'s.
    pub(crate) fn input(
        &mut self,
        drive: u8,
        len: usize,
        mut took: impl FnMut(usize, &[u8]) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let wide = self.drives[usize::from(drive)].isset(DRIVE_CAP32);
        for (off, n, words32) in pieces(len, wide) {
            if words32 {
                self.regs.read_data32(&mut self.bounce[..n / 4]);
            } else {
                let bytes = bytes_of_mut(&mut self.bounce[..]);
                let Some(w) = pod::view_mut::<[u16; 2 * BOUNCE]>(bytes, 0) else {
                    return Err(Errno::EFAULT);
                };
                self.regs.read_data(&mut w[..n.div_ceil(2)]);
            }
            took(off, &bytes_of(&self.bounce[..])[..n])?;
        }
        Ok(())
    }

    /// `dma_finish`: the DMA engine asked, or told when `force`, to end its transfer.
    pub(crate) fn end_dma(&mut self, drive: u8, force: bool) -> DmaEnd {
        let end = self.hooks.dma_finish(drive, force, &mut self.notes);
        if let DmaEnd::Over(ok) = end {
            self.dma.running = false;
            self.dma.ok = ok;
        } else if force {
            self.dma.running = false;
            self.dma.ok = false;
        }
        end
    }

    /// `wdc_exec_command` of a polled command (`AT_POLL`): `c` run on `drive`, which has the channel to
    /// itself, and given back.
    pub(crate) fn run(&mut self, drive: u8, mut c: WdcCommand) -> WdcCommand {
        self.disable_intr();
        if self.command_start(drive, &mut c) == Turn::Wait {
            // Polled command. Wait for drive ready or drq. Done in command_intr(). Wait for at last
            // 400ns for status bit to be valid.
            pause(10);
            self.command_intr(drive, &mut c, Why::Poll);
        }
        self.enable_intr();
        c
    }

    /// `__wdccommand_start`: gives the drive the command `c`, and what it has to write. The channel's lock
    /// is held while it waits for the drive, so no such wait is longer than a transfer's
    /// (OPENBSD_BUGS 2215).
    fn command_start(&mut self, drive: u8, c: &mut WdcCommand) -> Turn {
        let ms = c.timeout.min(ATA_DELAY);
        self.set_drive(drive);
        pause(1);

        // For resets, we don't really care to make sure that the bus is free
        if c.r_command == ATAPI_SOFT_RESET {
            pause(10);
        } else if !self.wait(c.r_st_bmask | WDCS_DRQ, c.r_st_bmask, ms) {
            return self.command_late(c);
        }
        self.command(
            drive,
            c.r_command,
            c.r_cyl,
            c.r_head,
            c.r_sector,
            c.r_count,
            c.r_features,
        );

        if c.isset(AT_WRITE) {
            // wait at least 400ns before reading status register
            pause(10);
            if !self.wait_unbusy(ms) {
                return self.command_late(c);
            }
            if self.status & (WDCS_DRQ | WDCS_ERR) == WDCS_ERR {
                return self.command_done(c);
            }
            if !self.wait_drq(ms) {
                return self.command_late(c);
            }
            if let Some(data) = &c.data {
                let _ = self.output(drive, data.len(), |off, to| {
                    to.copy_from_slice(&data[off..off + to.len()]);
                    Ok(())
                });
            }
        }
        Turn::Wait
    }

    /// `__wdccommand_intr`: the drive's answer to the command `c`, and what it read.
    fn command_intr(&mut self, drive: u8, c: &mut WdcCommand, why: Why) -> Turn {
        let ms = if why == Why::Poll { c.timeout } else { 0 };
        if !self.wait(c.r_st_pmask, c.r_st_pmask, ms) {
            return if why == Why::Irq {
                Turn::NotOurs
            } else {
                self.command_late(c)
            };
        }
        self.hooks.irqack();
        if c.isset(AT_READ) {
            if self.status & WDCS_DRQ == 0 {
                return self.command_late(c);
            }
            if let Some(data) = &mut c.data {
                let _ = self.input(drive, data.len(), |off, got| {
                    data[off..off + got.len()].copy_from_slice(got);
                    Ok(())
                });
            }
        }
        self.command_done(c)
    }

    /// The command took too long.
    fn command_late(&mut self, c: &mut WdcCommand) -> Turn {
        c.flags |= AT_TIMEOU;
        self.command_done(c)
    }

    /// `__wdccommand_done`: how it ended, by the status last read, and the registers.
    fn command_done(&mut self, c: &mut WdcCommand) -> Turn {
        if self.status & WDCS_DWF != 0 {
            c.flags |= AT_DF;
        }
        if self.status & WDCS_ERR != 0 {
            c.flags |= AT_ERROR;
            c.r_error = self.error;
        }
        if c.isset(AT_READREG) && !c.isset(AT_ERROR | AT_DF) {
            c.r_head = self.regs.read_reg(Rd::Sdh);
            let hi = self.regs.read_reg(Rd::CylHi);
            c.r_cyl = u16::from_be_bytes([hi, self.regs.read_reg(Rd::CylLo)]);
            c.r_sector = self.regs.read_reg(Rd::Sector);
            c.r_count = self.regs.read_reg(Rd::Seccnt);
            c.r_error = self.regs.read_reg(Rd::Error);
            c.r_features = c.r_error;
        }
        Turn::Done
    }

    /// `wdc_probe_caps`: the modes that drive `drive` and its controller have in common, by what the
    /// drive says of itself, `params`. Polled: it asks the drive to take them.
    pub(crate) fn probe_caps(&mut self, drive: u8, params: &AtaIdentify) {
        let d = usize::from(drive);
        let cf_flags = self.drives[d].cf_flags;
        let caps = self.caps;

        if caps.has(WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_DATA32) {
            // Controller claims 16 and 32 bit transfers. Re-do an IDENTIFY with 32-bit transfers, and
            // compare results.
            self.drives[d].set(DRIVE_CAP32);
            let again = ata_get_params(self.drives[d].drive_flags, |c| Ok(self.run(drive, c)));
            if !again.is_ok_and(|p| p.as_bytes() == params.as_bytes()) {
                // Not good. fall back to 16bits
                self.drives[d].clr(DRIVE_CAP32);
            }
        }
        // Use PIO mode 3 as a default value for ATAPI devices
        if self.drives[d].isset(DRIVE_ATAPI) {
            self.drives[d].pio_mode = 3;
        }

        // ATA-4 compliant devices contain PIO mode number in the high byte of this word, ATA-2 compliant
        // ones a cycle time. A device with a cycle time of 180ns or less is at least PIO mode 3 and
        // should be reporting that in its PIO modes, so it is ignored here.
        let pio = match params.word(W_OLDPIOTIMING).to_be_bytes()[0] {
            mode @ 0..=2 => Some(mode),
            181..=240 => Some(2),
            241.. => Some(1),
            3..=180 => None,
        };
        if let Some(mode) = pio {
            let p = &mut self.drives[d];
            p.set(DRIVE_MODE);
            p.pio_cap = mode;
            p.pio_mode = mode;
        }

        // It's not in the specs, but it seems that some drive returns 0xffff in this word when it is
        // invalid
        let ext = params.word(W_VALIDINFO);
        if ext != 0xffff
            && ext & WDC_EXT_MODES != 0
            && !self.probe_modes(drive, params, pio.is_some(), ext)
        {
            return;
        }

        // Try to guess ATA version here, if it didn't get reported
        let p = &mut self.drives[d];
        if p.ata_vers == 0 {
            if p.isset(DRIVE_UDMA) {
                p.ata_vers = 4; // should be at last ATA-4
            } else if p.pio_cap > 2 {
                p.ata_vers = 2; // should be at last ATA-2
            }
        }
        if cf_flags & ATA_CONFIG_PIO_SET != 0 {
            p.pio_mode = ((cf_flags & ATA_CONFIG_PIO_MODES) >> ATA_CONFIG_PIO_OFF) as u8;
            p.set(DRIVE_MODE);
        }
        // Without DMA its modes are nobody's, and without Ultra-DMA neither are those.
        if !caps.has(WDC_CAPABILITY_DMA) {
            return;
        }
        if cf_flags & ATA_CONFIG_DMA_SET != 0 {
            if cf_flags & ATA_CONFIG_DMA_MODES == ATA_CONFIG_DMA_DISABLE {
                p.clr(DRIVE_DMA);
            } else {
                p.dma_mode = ((cf_flags & ATA_CONFIG_DMA_MODES) >> ATA_CONFIG_DMA_OFF) as u8;
                p.set(DRIVE_DMA | DRIVE_MODE);
            }
        }
        if caps.has(WDC_CAPABILITY_UDMA) && cf_flags & ATA_CONFIG_UDMA_SET != 0 {
            if cf_flags & ATA_CONFIG_UDMA_MODES == ATA_CONFIG_UDMA_DISABLE {
                p.clr(DRIVE_UDMA);
            } else {
                p.udma_mode = ((cf_flags & ATA_CONFIG_UDMA_MODES) >> ATA_CONFIG_UDMA_OFF) as u8;
                p.set(DRIVE_UDMA | DRIVE_MODE);
            }
        }
    }

    /// The modes of `probe_caps` that the drive lists, each asked for from the best down. `pio` says
    /// that it has a PIO mode already. `false` when what it lists cannot be, and nothing more of it is
    /// to be believed.
    fn probe_modes(&mut self, drive: u8, params: &AtaIdentify, mut pio: bool, ext: u16) -> bool {
        let d = usize::from(drive);
        let caps = self.caps;
        let (cap_mode, cap_dma) = (caps.has(WDC_CAPABILITY_MODE), caps.has(WDC_CAPABILITY_DMA));
        let cap_udma = caps.has(WDC_CAPABILITY_UDMA);
        let best_first = |w: usize| {
            let modes = params.word(w);
            (0..=7u8).rev().filter(move |i| modes & 1 << i != 0)
        };

        // XXX some drives report something wrong here (they claim to support PIO mode 8 !). As mode is
        // coded on 3 bits in SET FEATURE, limit it to 7 (so limit i to 4). If higher mode than 7 is
        // found, abort.
        for i in best_first(W_PIOMODE) {
            if i > 4 {
                return false;
            }
            pio = true;
            let mode = i + 3;
            if !cap_mode {
                self.drives[d].pio_cap = mode;
                continue;
            }
            // See if mode is accepted. If the controller can't set its PIO mode, assume the BIOS set it
            // up correctly
            if ata_set_mode(0x08 | mode, |c| Ok(self.run(drive, c))).is_err() {
                continue;
            }
            // If controller's driver can't set its PIO mode, set the highest one the controller
            // supports
            if caps.pio_cap >= mode {
                self.drives[d].pio_mode = mode;
                self.drives[d].pio_cap = mode;
                break;
            }
        }
        if !pio {
            // We didn't find a valid PIO mode. Assume the values returned for DMA are buggy too
            return false;
        }
        self.drives[d].set(DRIVE_MODE);

        // Some controllers don't support ATAPI DMA
        if self.drives[d].isset(DRIVE_ATAPI) && caps.has(WDC_CAPABILITY_NO_ATAPI_DMA) {
            return false;
        }

        for i in best_first(W_DMAMODE) {
            if cap_dma
                && cap_mode
                && (ata_set_mode(0x20 | i, |c| Ok(self.run(drive, c))).is_err() || caps.dma_cap < i)
            {
                continue;
            }
            if cap_dma {
                let p = &mut self.drives[d];
                (p.dma_mode, p.dma_cap) = (i, i);
                p.set(DRIVE_DMA);
            }
            break;
        }
        if ext & WDC_EXT_UDMA_MODES != 0 {
            for i in best_first(W_ULTRADMA) {
                if cap_udma
                    && cap_mode
                    && (ata_set_mode(0x40 | i, |c| Ok(self.run(drive, c))).is_err()
                        || caps.udma_cap < i)
                {
                    continue;
                }
                if cap_udma {
                    let p = &mut self.drives[d];
                    (p.udma_mode, p.udma_cap) = (i, i);
                    p.set(DRIVE_UDMA);
                }
                break;
            }
        }
        true
    }

    /// `wdc_downgrade_mode`: the next worse mode for a drive whose DMA has too many errors. Whether
    /// there was one.
    pub(crate) fn downgrade_mode(&mut self, drive: u8) -> bool {
        let p = &mut self.drives[usize::from(drive)];
        // if drive or controller don't know its mode, we can't do much
        if !p.isset(DRIVE_MODE) || !self.caps.has(WDC_CAPABILITY_MODE) {
            return false;
        }
        // current drive mode was set by a config flag, let it this way
        if p.cf_flags & (ATA_CONFIG_PIO_SET | ATA_CONFIG_DMA_SET | ATA_CONFIG_UDMA_SET) != 0 {
            return false;
        }

        // We'd ideally like to use an Ultra DMA mode since they have the protection of a CRC. So we try
        // each Ultra DMA mode and see if we can find any working combo
        let (kind, mode) = if p.isset(DRIVE_UDMA) && p.udma_mode > 0 {
            p.udma_mode -= 1;
            ("Ultra-DMA", p.udma_mode)
        } else if p.isset(DRIVE_UDMA) && !p.isset(DRIVE_DMAERR) {
            // If we were using ultra-DMA, don't downgrade to multiword DMA if we noticed a CRC error. It
            // has been noticed that CRC errors in ultra-DMA lead to silent data corruption in multiword
            // DMA. Data corruption is less likely to occur in PIO mode.
            p.clr(DRIVE_UDMA);
            p.set(DRIVE_DMA);
            p.dma_mode = p.dma_cap;
            ("DMA", p.dma_mode)
        } else if p.isset(DRIVE_DMA | DRIVE_UDMA) {
            p.clr(DRIVE_DMA | DRIVE_UDMA);
            p.pio_mode = p.pio_cap;
            ("PIO", p.pio_mode)
        } else {
            // already using PIO, can't downgrade
            return false;
        };
        self.note(drive, What::Downgrade(kind, mode));

        self.hooks.set_modes(&mut self.drives);
        // reset the channel, which will schedule all drives for setup
        self.reset_drives(Settle::Wait);
        true
    }

    /// `wdc_print_current_modes` of drive `drive`, as it is printed.
    fn modes(&self, drive: u8) -> Modes {
        let p = &self.drives[usize::from(drive)];
        Modes {
            name: p.drive_name,
            ctl: self.ctl,
            channel: self.number,
            drive,
            pio: (self.caps.has(WDC_CAPABILITY_MODE) || p.cf_flags & ATA_CONFIG_PIO_SET != 0)
                .then_some(p.pio_mode),
            dma: p.isset(DRIVE_DMA).then_some(p.dma_mode),
            udma: p.isset(DRIVE_UDMA).then_some(p.udma_mode),
        }
    }
}

/// A line of `wdc_print_current_modes`.
struct Modes {
    /// The drive's driver's name.
    name: [u8; 16],
    /// The controller's.
    ctl: [u8; 16],
    /// Its channel.
    channel: u8,
    /// The drive.
    drive: u8,
    /// The PIO mode, unless the firmware set it.
    pio: Option<u8>,
    /// The DMA mode, if it has one.
    dma: Option<u8>,
    /// The Ultra-DMA mode, if it has one.
    udma: Option<u8>,
}

impl fmt::Display for Modes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}({}:{}:{}):",
            Str(&self.name),
            Str(&self.ctl),
            self.channel,
            self.drive
        )?;
        match self.pio {
            None => write!(f, " using BIOS timings")?,
            Some(mode) => write!(f, " using PIO mode {mode}")?,
        }
        if let Some(mode) = self.dma {
            write!(f, ", DMA mode {mode}")?;
        }
        if let Some(mode) = self.udma {
            write!(f, ", Ultra-DMA mode {mode}")?;
        }
        Ok(())
    }
}

/// Who a transfer goes back to: a disk, and the function that takes it there.
pub struct BioOwner {
    /// `wd`: the disk.
    pub wd: AnyArc,
    /// Called with the kernel lock held at `IPL_BIO`, and no lock of the channel's: it may queue more.
    pub done: fn(&AnyArc, AtaBio),
}

/// A command that somebody sleeps for.
struct CmdDone(Mutexed<Option<WdcCommand>>);

/// What a transfer does.
enum Work {
    /// A disk's read or write.
    Bio(AtaBio, BioOwner),
    /// A command, for who waits for it.
    Command(WdcCommand, MArc<CmdDone>),
    /// Given back already.
    Over,
}

/// `struct wdc_xfer`: what a drive is asked, in its queue.
pub struct Xfer {
    /// `c_xferchain`.
    next: SlistLink<Xfer>,
    /// Which of the queue's channels it is for.
    slot: u8,
    /// `drive`.
    drive: u8,
    /// `cmd`, `databuf` and its three functions.
    work: Work,
}

/// `wdc_xfer_pool`.
static WDC_XFER_POOL: BoxPool<Xfer> = BoxPool::new();

impl Pooled for Xfer {
    const POOL: &'static BoxPool<Self> = &WDC_XFER_POOL;
}

hal::slist_adapter!(
    /// `TAILQ_HEAD(xferhead, wdc_xfer)`.
    pub Xfers: Xfer, next
);

impl Xfer {
    /// A transfer with nothing to do yet; `None` when there is no memory, which `flags` says whether to wait for.
    fn new(flags: i32, slot: u8, drive: u8) -> Option<PoolBox<Self>> {
        WDC_XFER_POOL.get(flags, || Self {
            next: SlistLink::new(),
            slot,
            drive,
            work: Work::Over,
        })
    }

    /// How long the drive may take, in milliseconds (OPENBSD_BUGS 2216).
    fn limit(&self) -> u64 {
        match &self.work {
            Work::Bio(..) => ATA_DELAY as u64,
            Work::Command(c, _) => u64::try_from(c.timeout).unwrap_or(u64::MAX),
            Work::Over => 0,
        }
    }

    /// `c_start`.
    fn start(&mut self, ch: &mut Channel) -> Turn {
        let drive = self.drive;
        let p = &mut ch.drives[usize::from(drive)];
        if p.isset(DRIVE_RESET) {
            p.clr(DRIVE_RESET);
            p.state = DriveState::Recal;
        }
        match &mut self.work {
            Work::Bio(bio, _) => ch.bio_start(drive, bio, false),
            Work::Command(c, _) => ch.command_start(drive, c),
            Work::Over => Turn::Done,
        }
    }

    /// `c_intr`.
    fn intr(&mut self, ch: &mut Channel, why: Why) -> Turn {
        match &mut self.work {
            Work::Bio(bio, _) => ch.bio_intr(self.drive, bio, why),
            Work::Command(c, _) => ch.command_intr(self.drive, c, why),
            Work::Over => Turn::Done,
        }
    }

    /// [`Xfer::intr`], once the DMA engine is done: the head of `wdcintr` and of `wdctimeout`. `None`
    /// when the controller is not there any more.
    fn look(&mut self, ch: &mut Channel, why: Why) -> Option<Turn> {
        if ch.dma.running {
            match ch.end_dma(self.drive, why == Why::Late) {
                DmaEnd::Busy if why != Why::Late => return Some(Turn::NotOurs),
                DmaEnd::Gone if why != Why::Late => return None,
                _ => {}
            }
        }
        Some(self.intr(ch, why))
    }

    /// The head of `wdctimeout`: its time is over, which is said, and [`Xfer::look`]s whether an
    /// interrupt was lost.
    fn late(&mut self, ch: &mut Channel) -> Turn {
        let (left, done) = match &self.work {
            Work::Bio(bio, _) => (bio.bcount, bio.skip),
            Work::Command(c, _) => (c.bcount(), 0),
            Work::Over => (0, 0),
        };
        ch.note(self.drive, What::Timeout(left, done));
        // If we just missed an interrupt, it will do what's needed. Else, it will take the needed
        // action.
        self.look(ch, Why::Late).unwrap_or(Turn::Done)
    }

    /// It ends here as one that took too long.
    fn expire(&mut self) {
        match &mut self.work {
            Work::Bio(bio, _) => bio.error = AtaError::Timeout,
            Work::Command(c, _) => c.flags |= AT_TIMEOU,
            Work::Over => {}
        }
    }

    /// `c_kill_xfer`: it ends here, for its channel is not there any more.
    fn kill(&mut self) {
        match &mut self.work {
            Work::Bio(bio, _) => {
                bio.error = AtaError::NoDev;
                bio.r_error = WDCE_ABRT;
            }
            Work::Command(c, _) => c.flags |= AT_GONE,
            Work::Over => {}
        }
    }

    /// Gives back what it was for.
    fn complete(mut x: PoolBox<Self>) {
        let work = mem::replace(&mut x.work, Work::Over);
        // remove this command from xfer queue
        drop(x);
        match work {
            Work::Bio(bio, owner) => (owner.done)(&owner.wd, bio),
            Work::Command(c, done) => {
                *done.0.lock() = Some(c);
                wakeup(ptr::from_ref(&*done));
            }
            Work::Over => {}
        }
    }
}

/// What a queue's lock guards.
struct State {
    /// Its channels: one, or the two that take turns.
    chans: [Option<Box<Channel>>; 2],
    /// `sc_xfer`: what waits its turn.
    pending: OwnedSlist<Xfers>,
    /// The transfer that waits for an interrupt (`WDCF_ACTIVE`, `WDCF_IRQ_WAIT`).
    running: Option<PoolBox<Xfer>>,
    /// What is over and was not given back yet.
    finished: OwnedSlist<Xfers>,
    /// Somebody is giving transfers back, and starts the next one.
    delivering: bool,
}

impl State {
    /// The channel `slot`, if it is there.
    fn chan(&mut self, slot: u8) -> Option<&mut Channel> {
        self.chans.get_mut(usize::from(slot))?.as_deref_mut()
    }

    /// Whether no channel has anything to say.
    fn quiet(&self) -> bool {
        self.chans.iter().flatten().all(|ch| ch.notes.len == 0)
    }

    /// The oldest line that a channel has to say.
    fn note(&mut self) -> Option<Line> {
        self.chans.iter_mut().flatten().find_map(|ch| {
            let n = ch.notes.pop()?;
            Some(Line(ch.ctl, ch.number, n))
        })
    }
}

/// What a [`WdcQueue`] names.
struct Queue {
    /// `ch_timo`: the running transfer's time.
    timo: Timeout,
    /// The rest.
    st: Mutexed<State>,
}

/// The queue's lock, held.
type Held<'a> = MutexedGuard<'a, State>;

/// `struct channel_queue`: what a channel, or two that cannot work at the same time, are asked. A
/// handle: its clones name the same queue.
#[derive(Clone)]
pub struct WdcQueue(MArc<Queue>);

impl WdcQueue {
    /// `wdc_alloc_queue`. `None` when there is no memory.
    ///
    /// Its frame holds the queue twice, some 770 bytes: a controller's attachment calls it, where the
    /// stack is nearly empty.
    pub fn new() -> Option<Self> {
        // EBUSY: a channel was here before.
        let _ = WDC_XFER_POOL.init(IPL_BIO, 0, "wdcxfer");
        let st = State {
            chans: [const { None }; 2],
            pending: OwnedSlist::new(),
            running: None,
            finished: OwnedSlist::new(),
            delivering: false,
        };
        let q = Queue {
            timo: Timeout::unset(),
            st: Mutexed::new(IPL_BIO, st),
        };
        MArc::new(M_DEVBUF, M_NOWAIT, q).map(Self)
    }

    /// The lock. After a panic, or in ddb, its holder may be stopped, or be this very thread: then
    /// `None` after some tries.
    fn enter(&self) -> Option<Held<'_>> {
        if !past_caring() {
            return Some(self.0.st.lock());
        }
        for _ in 0..TRIES {
            if let Some(st) = self.0.st.lock_if_free() {
                return Some(st);
            }
            pause(10);
        }
        None
    }

    /// Lets the lock go: starts the next transfer if it is time for it, gives back what is over unless
    /// somebody else does, and says what there is to say.
    fn leave(&self, mut st: Held<'_>) {
        let mut first = None;
        if !st.delivering {
            self.start_next(&mut st);
            first = st.finished.pop_head();
            st.delivering = first.is_some();
        }
        let quiet = st.quiet();
        drop(st);
        match first {
            Some(x) => self.deliver(x, quiet),
            None if quiet => {}
            None => self.say(),
        }
    }

    /// Prints what the channels have to say, a line at a time and with no lock.
    fn say(&self) {
        while let Some(mut st) = self.enter() {
            let line = st.note();
            drop(st);
            match line {
                Some(line) => {
                    printf(format_args!("{line}"));
                }
                None => break,
            }
        }
    }

    /// Gives `x` back and, until there is nothing more to give back, starts the next ones: the work of
    /// the one processor that set `delivering`, which it takes back under the lock that saw that.
    /// `quiet`: no channel has anything to say.
    fn deliver(&self, mut x: PoolBox<Xfer>, mut quiet: bool) {
        kernel_lock();
        let s = splraise(IPL_BIO);
        loop {
            if !quiet {
                self.say();
            }
            Xfer::complete(x);
            let Some(mut st) = self.enter() else {
                break;
            };
            self.start_next(&mut st);
            quiet = st.quiet();
            if let Some(next) = st.finished.pop_head() {
                x = next;
                continue;
            }
            st.delivering = false;
            let going = st.chans.iter().flatten().any(|ch| ch.dying);
            drop(st);
            if going {
                wakeup(ptr::from_ref(&*self.0));
            }
            if !quiet {
                self.say();
            }
            break;
        }
        drop(s);
        kernel_unlock();
    }

    /// `wdcstart`: starts what is next, unless a transfer is running or one is over, whose end may have
    /// the channel reset.
    fn start_next(&self, st: &mut State) {
        while st.running.is_none() && st.finished.is_empty() {
            let Some(mut x) = st.pending.pop_head() else {
                return;
            };
            let turn = match st.chan(x.slot) {
                Some(ch) if !ch.dying => x.start(ch),
                _ => {
                    x.kill();
                    Turn::Done
                }
            };
            if turn == Turn::Done {
                st.finished.push_tail(x);
            } else {
                self.arm(&x);
                st.running = Some(x);
            }
        }
    }

    /// The running transfer `x`'s time begins: one of the two places (`start_next`, [`wdctimeout`]) that
    /// leave one running.
    fn arm(&self, x: &Xfer) {
        let _ = project(self.0.as_pin(), |q| &q.timo).add_msec(x.limit());
    }

    /// Whoever gives a transfer back is done. For a thread that may sleep.
    fn wait_delivered(&self) {
        if let Some(mut st) = self.enter() {
            while st.delivering && !past_caring() {
                let _ = st.sleep(ptr::from_ref(&*self.0), PRIBIO, "wdcdet");
            }
        }
    }

    /// Whatever runs is over before a polled request. It has until the end of a transfer's time to end
    /// by itself; then it is taken for lost and its channel reset. With the controller gone it ends at
    /// once. When nobody can be told any more, after a panic or in ddb, what was asked is forgotten
    /// where it is, and the channel reset.
    fn quiesce(&self, st: &mut State) {
        let past = past_caring();
        if past {
            mem::forget(mem::take(&mut st.pending));
            mem::forget(mem::take(&mut st.finished));
        }
        let Some(mut x) = st.running.take() else {
            return;
        };
        self.0.timo.del();
        if let Some(ch) = st.chan(x.slot) {
            let (mut ended, mut tries) = (false, ATA_DELAY as u32 * 1000 / WDCDELAY + 1);
            if !past {
                // Its command may have been given to the drive just now: the status is good after 400ns.
                pause(1);
            }
            while !past && !ended && tries > 0 {
                match x.look(ch, Why::Irq) {
                    Some(Turn::Done) => ended = true,
                    Some(Turn::Wait | Turn::NotOurs) => {
                        tries -= 1;
                        pause(WDCDELAY);
                    }
                    None => {
                        ch.end_dma(x.drive, true);
                        x.kill();
                        ended = true;
                    }
                }
            }
            if !ended {
                if ch.dma.running {
                    ch.end_dma(x.drive, true);
                }
                x.expire();
                ch.reset_drives(Settle::Wait);
            }
        }
        if past {
            mem::forget(x);
        } else {
            st.finished.push_tail(x);
        }
    }

    /// `wdc_kill_pending`: every transfer for channel `slot` ends, the running one too.
    fn kill_all(&self, st: &mut State, slot: u8) {
        if let Some(mut x) = st.running.take_if(|x| x.slot == slot) {
            self.0.timo.del();
            if let Some(ch) = st.chan(slot)
                && ch.dma.running
            {
                ch.end_dma(x.drive, true);
            }
            x.kill();
            st.finished.push_tail(x);
        }
        let mut pending = mem::take(&mut st.pending);
        while let Some(mut x) = pending.pop_head() {
            if x.slot == slot {
                x.kill();
                st.finished.push_tail(x);
            } else {
                st.pending.push_tail(x);
            }
        }
    }
}

/// A channel by its place in its queue: what its attachment, its interrupt and its drives know it by.
/// It may be one that is not there yet, or not any more.
#[derive(Clone)]
pub struct ChannelRef {
    /// Its queue.
    q: WdcQueue,
    /// Which of the queue's two it is.
    slot: u8,
}

impl ChannelRef {
    /// Place `slot` (0 or 1) of `q`, for [`wdcattach`] to fill.
    pub fn new(q: &WdcQueue, slot: u8) -> Self {
        Self { q: q.clone(), slot }
    }

    /// The handle as its interrupt's argument, for [`wdcintr`]. `None` when there is no memory.
    pub fn intr_arg(&self) -> Option<AnyArc> {
        MArc::new(M_DEVBUF, M_NOWAIT, self.clone()).map(MArc::erase)
    }

    /// The place is `c`'s from now on.
    fn place(&self, c: Box<Channel>) {
        let q = &self.q.0;
        let mut st = q.st.lock();
        if st.chans.iter().all(Option::is_none) {
            // The queue's first channel: nothing runs, so its time is not set.
            let arg = MArc::erase(q.clone());
            q.timo.set_shared(wdctimeout, arg, KCLOCK_NONE, 0);
        }
        if let Some(at) = st.chans.get_mut(usize::from(self.slot)) {
            *at = Some(c);
        }
    }

    /// Its drive `drive`.
    fn drive(&self, drive: u8) -> DriveRef {
        DriveRef {
            ch: self.clone(),
            drive,
        }
    }

    /// Runs `f` on the channel at once, whatever it is doing. `None` when it is not there, or its lock
    /// cannot be had.
    fn with<R>(&self, f: impl FnOnce(&mut Channel) -> R) -> Option<R> {
        self.q.enter()?.chan(self.slot).map(f)
    }

    /// Runs `f`, which polls, on the channel with nothing else running on it. `ENXIO` when it is not
    /// there any more, `EIO` when its lock cannot be had.
    fn polled<R>(&self, f: impl FnOnce(&mut Channel) -> R) -> Result<R, Errno> {
        let mut st = self.q.enter().ok_or(Errno::EIO)?;
        self.q.quiesce(&mut st);
        let r = match st.chan(self.slot) {
            Some(ch) if !ch.dying => Ok(f(ch)),
            _ => Err(Errno::ENXIO),
        };
        self.q.leave(st);
        r
    }

    /// `wdc_exec_xfer`: `x` queued, and started if the channel is free.
    fn submit(&self, mut x: PoolBox<Xfer>) {
        if let Some(mut st) = self.q.enter() {
            st.pending.push_tail(x);
            self.q.leave(st);
        } else {
            x.kill();
            Xfer::complete(x);
        }
    }

    /// `wdcintr`: an interrupt of the channel's: 1 when it was, 0 when it was not and -1 when the
    /// controller is not there any more.
    pub fn intr(&self) -> i32 {
        let Some(mut held) = self.q.enter() else {
            return 0;
        };
        let st = &mut *held;
        let Some(ch) = st
            .chans
            .get_mut(usize::from(self.slot))
            .and_then(Option::as_deref_mut)
        else {
            return 0;
        };
        let Some(x) = st.running.as_mut().filter(|x| x.slot == self.slot) else {
            // Nobody waits for it: reading the status takes it away.
            return if ch.read_status() == 0xff { -1 } else { 0 };
        };
        match x.look(ch, Why::Irq) {
            None => return -1,
            Some(Turn::NotOurs) => return 0,
            // The transfer goes on, and so does its time.
            Some(Turn::Wait) => {}
            Some(Turn::Done) => {
                self.q.0.timo.del();
                if let Some(x) = st.running.take() {
                    st.finished.push_tail(x);
                }
            }
        }
        self.q.leave(held);
        1
    }

    /// `wdc_print_current_modes`.
    pub fn print_current_modes(&self) {
        for d in 0..2u8 {
            let modes = self.with(|ch| ch.drives[usize::from(d)].isset(DRIVE).then(|| ch.modes(d)));
            if let Some(Some(modes)) = modes {
                printf(format_args!("{modes}\n"));
            }
        }
    }
}

/// A drive of a channel (`drvp`): what its driver has of it.
#[derive(Clone)]
pub struct DriveRef {
    /// Its channel.
    ch: ChannelRef,
    /// `drive`: 0 or 1.
    drive: u8,
}

impl DriveRef {
    /// `drive`: its number on the channel.
    pub fn number(&self) -> u8 {
        self.drive
    }

    /// Runs `f` on the drive at once, whatever its channel is doing. `None` when the channel is not
    /// there.
    pub fn with<R>(&self, f: impl FnOnce(&mut Drive) -> R) -> Option<R> {
        self.ch
            .with(|ch| f(&mut ch.drives[usize::from(self.drive)]))
    }

    /// Whether its channel went away, or is going away (`chnl->dying`).
    pub fn is_gone(&self) -> bool {
        self.ch.with(|ch| ch.dying) != Some(false)
    }

    /// Runs `f`, which polls, on the drive's channel with nothing else running on it: `ENXIO` when the
    /// channel is not there any more, `EIO` when its lock cannot be had. `f` gets the drive's number.
    pub(crate) fn polled<R>(&self, f: impl FnOnce(&mut Channel, u8) -> R) -> Result<R, Errno> {
        self.ch.polled(|ch| f(ch, self.drive))
    }

    /// `wdc_exec_command` of a polled command (`AT_POLL`).
    pub fn run(&self, c: WdcCommand) -> Result<WdcCommand, CmdFail> {
        self.polled(|ch, d| ch.run(d, c))
            .map_err(|_| CmdFail::Again)
    }

    /// `wdc_exec_command` of a command that its caller sleeps for (`AT_WAIT`): no signal wakes it up,
    /// and the command's own time ends it.
    pub fn exec(&self, c: WdcCommand) -> Result<WdcCommand, CmdFail> {
        let done = CmdDone(Mutexed::new(IPL_BIO, None));
        let done = MArc::new(M_DEVBUF, M_WAITOK, done).ok_or(CmdFail::Again)?;
        let mut x = Xfer::new(M_WAITOK, self.ch.slot, self.drive).ok_or(CmdFail::Again)?;
        x.work = Work::Command(c, done.clone());
        self.ch.submit(x);

        let mut end = done.0.lock();
        loop {
            match end.take() {
                Some(c) if c.isset(AT_GONE) => return Err(CmdFail::Again),
                Some(c) => return Ok(c),
                None => {
                    let _ = end.sleep(ptr::from_ref(&*done), PRIBIO, "wdccmd");
                }
            }
        }
    }

    /// `wdc_ata_bio`: queues `bio`, which goes back to `owner`. It may be back before this returns. With
    /// no memory for it now it is given back here (`WDC_TRY_AGAIN`).
    #[must_use]
    pub fn bio(&self, bio: AtaBio, owner: BioOwner) -> Option<AtaBio> {
        let Some(mut x) = Xfer::new(M_NOWAIT, self.ch.slot, self.drive) else {
            return Some(bio);
        };
        x.work = Work::Bio(bio, owner);
        self.ch.submit(x);
        None
    }

    /// `wdc_reset_channel`: resets the channel, and has its drives set up again before their next
    /// transfer.
    pub fn reset_channel(&self, settle: Settle) {
        let _ = self.polled(|ch, _| ch.reset_drives(settle));
    }

    /// `wdc_ioctl`: `ATAIOCCOMMAND` and, with `option WDCDEBUG`, `ATAIOGETTRACE`.
    pub fn ioctl(&self, cmd: u64, addr: &mut [u8], flag: i32) -> Result<(), Errno> {
        match cmd {
            #[cfg(feature = "wdcdebug")]
            sysdefs::dev::ataio::ATAIOGETTRACE => get_trace(addr),
            ATAIOCCOMMAND => {
                let mut atareq: Atareq = pod::at(addr, 0).ok_or(Errno::EINVAL)?;
                // Make sure this command is (relatively) safe first
                if flag & FWRITE == 0 && atareq.flags & ATACMD_WRITE != 0 {
                    return Err(Errno::EPERM);
                }
                let r = self.ioc_ata_cmd(&mut atareq);
                if !pod::put(addr, 0, &atareq) {
                    return Err(Errno::EINVAL);
                }
                r
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    /// `wdc_ioc_ata_cmd`: a program's command, slept for.
    fn ioc_ata_cmd(&self, atareq: &mut Atareq) -> Result<(), Errno> {
        // Make sure a timeout was supplied in the ioctl request
        if atareq.timeout == 0 || atareq.datalen > MAXPHYS as u64 {
            return Err(Errno::EINVAL);
        }
        let user = UserPtr::<u8>::new(atareq.databuf);
        let asked = |f| atareq.flags & f != 0;

        let mut data = match atareq.datalen as usize {
            0 => None,
            len => Some(MArray::new(M_DEVBUF, M_NOWAIT, len, |_| 0).ok_or(Errno::ENOMEM)?),
        };
        let mut flags = 0;
        if asked(ATACMD_READ) {
            flags |= AT_READ;
        }
        if asked(ATACMD_WRITE) {
            if let Some(data) = &mut data {
                user.copyin_slice(data)?;
            }
            flags |= AT_WRITE;
        }
        if asked(ATACMD_READREG) {
            flags |= AT_READREG;
        }

        let atapi = self.with(|d| d.isset(DRIVE_ATAPI)).unwrap_or(false);
        let ready = if atapi { 0 } else { WDCS_DRDY };
        let c = self.exec(WdcCommand {
            r_command: if atapi && atareq.command == WDCC_IDENTIFY {
                ATAPI_IDENTIFY_DEVICE
            } else {
                atareq.command
            },
            r_head: atareq.head & 0x0f,
            r_cyl: atareq.cylinder,
            r_sector: atareq.sec_num,
            r_count: atareq.sec_count,
            r_features: atareq.features,
            r_st_bmask: ready,
            r_st_pmask: ready,
            r_error: 0,
            flags,
            timeout: atareq.timeout,
            data,
        });

        let Ok(c) = c else {
            // It was not run: what it was to read is as it began, zeros.
            atareq.retsts = ATACMD_ERROR;
            return Ok(());
        };
        if c.isset(AT_ERROR) {
            atareq.retsts = ATACMD_ERROR;
            atareq.error = c.r_error;
        } else if c.isset(AT_DF) {
            atareq.retsts = ATACMD_DF;
        } else if c.isset(AT_TIMEOU) {
            atareq.retsts = ATACMD_TIMEOUT;
        } else {
            atareq.retsts = ATACMD_OK;
            if atareq.flags & ATACMD_READREG != 0 {
                atareq.head = c.r_head;
                atareq.cylinder = c.r_cyl;
                atareq.sec_num = c.r_sector;
                atareq.sec_count = c.r_count;
                atareq.features = c.r_features;
                atareq.error = c.r_error;
            }
        }
        match &c.data {
            Some(data) if atareq.flags & ATACMD_READ != 0 => user.copyout_slice(data),
            _ => Ok(()),
        }
    }
}

/// `ATAIOGETTRACE`: the oldest records of the trace.
#[cfg(feature = "wdcdebug")]
fn get_trace(addr: &mut [u8]) -> Result<(), Errno> {
    use sysdefs::dev::ataio::Atagettrace;

    let mut agt: Atagettrace = pod::at(addr, 0).ok_or(Errno::EINVAL)?;
    let size = agt.buf_size.min(65536) as usize;
    let (mut used, mut left) = (0, 0);
    let mut r = Ok(());
    if size > 0 {
        let buf = MArray::new(M_DEVBUF, M_NOWAIT, size, |_| 0u8);
        let mut buf = buf.ok_or(Errno::ENOMEM)?;
        (used, left) = trace::get(&mut buf);
        r = UserPtr::<u8>::new(agt.buf).copyout_slice(&buf[..used]);
    }
    agt.bytes_copied = used as u32;
    agt.bytes_left = left as u32;
    if pod::put(addr, 0, &agt) {
        r
    } else {
        Err(Errno::EINVAL)
    }
}

/// `wdc_set_drive`, before there is a [`Channel`].
fn set_drive(regs: &mut dyn WdcRegs, drive: u8) {
    regs.write_reg(Wr::Sdh, drive << 4 | WDSD_IBM);
}

/// The pieces that `len` bytes go to or come from the data register in: where each begins, its bytes
/// and whether it goes by 32 bits, as all but the last ones do on a drive that is `wide`.
fn pieces(len: usize, wide: bool) -> impl Iterator<Item = (usize, usize, bool)> {
    let whole = if wide { len & !3 } else { 0 };
    let mut off = 0;
    core::iter::from_fn(move || {
        let words32 = off < whole;
        let end = if words32 { whole } else { len };
        let n = (end - off).min(BOUNCE * size_of::<u32>());
        let at = off;
        off += n;
        (n > 0).then_some((at, n, words32))
    })
}

/// `wdc_do_reset`: resets the drives of a channel that has nothing of its own for it.
pub fn wdc_do_reset(regs: &mut dyn WdcRegs) {
    set_drive(regs, 0);
    pause(10);
    regs.write_reg(Wr::Ctlr, WDCTL_4BIT | WDCTL_RST);
    pause(10000);
    regs.write_reg(Wr::Ctlr, WDCTL_4BIT);
    pause(10000);
}

/// `wdprint`: where a drive is, after its driver's name or, for a drive that no driver took (`pnp`),
/// the line that says so.
fn wdprint(aux: &Aux<'_>, pnp: Option<&[u8]>) -> i32 {
    if let Some(aa) = aux.downcast_ref::<AtaAtapiAttach>() {
        if let Some(pnp) = pnp {
            printf(format_args!("drive at {}", Str(pnp)));
        }
        let drive = aa.aa_drv_data.number();
        printf(format_args!(" channel {} drive {drive}", aa.aa_channel));
    }
    UNCONF
}

/// `wdcattach`: looks for the drives of `c`, the channel that the controller `dev` will know as `ch`,
/// and attaches what it finds. A channel with no drives is not kept.
pub fn wdcattach(dev: &DevRef, ch: &ChannelRef, mut c: Box<Channel>) {
    if !c.find_drives() {
        return;
    }
    let (channel, flags) = (c.number, [0, 1].map(|i| c.drives[i].drive_flags));

    ch.place(c);

    for d in (0..2u8).filter(|&d| flags[usize::from(d)] & DRIVE != 0) {
        let aa = AtaAtapiAttach {
            aa_type: if flags[usize::from(d)] & DRIVE_ATAPI != 0 {
                T_ATAPI
            } else {
                T_ATA
            },
            aa_channel: channel,
            aa_openings: 1,
            aa_drv_data: ch.drive(d),
        };
        let _ = config_found(dev, &Aux::Typed(&aa), Some(&wdprint));
    }

    // A drive that nobody took is as good as none.
    for d in 0..2 {
        ch.drive(d).with(|d| {
            if d.drive_name[0] == 0 {
                d.drive_flags = 0;
            }
        });
    }
}

/// `wdcdetach`: the channel `ch` of `dev` goes away. What it was asked is answered first, and what
/// another processor was giving back is given back; whoever asks after that is told that the drive is
/// gone. Then its drives detach, and nothing of it is left. For a thread that may sleep, with the
/// kernel lock.
pub fn wdcdetach(dev: &DevRef, ch: &ChannelRef, flags: i32) -> Result<(), Errno> {
    if let Some(mut st) = ch.q.enter() {
        if let Some(c) = st.chan(ch.slot) {
            c.dying = true;
        }
        ch.q.kill_all(&mut st, ch.slot);
        ch.q.leave(st);
    }
    ch.q.wait_delivered();
    config_detach_children(dev, flags)?;

    let Some(mut st) = ch.q.enter() else {
        return Ok(());
    };
    let gone = st
        .chans
        .get_mut(usize::from(ch.slot))
        .and_then(Option::take);
    let last = st.chans.iter().all(Option::is_none);
    drop(st);
    drop(gone);
    if last {
        ch.q.0.timo.del_barrier();
        ch.q.0.timo.clear();
    }
    Ok(())
}

/// The interrupt of a channel that has one of its own ([`ChannelRef::intr_arg`]).
pub fn wdcintr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<ChannelRef>().map_or(0, ChannelRef::intr)
}

/// The name of `dev`'s interrupt (`sc_dev.dv_xname`), kept for good, as its event counter keeps it.
pub fn wdc_intrname(dev: &DevRef) -> &'static str {
    let xname = *dev.xname_bytes();
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_NOWAIT, xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("wdc"),
        None => "wdc",
    }
}

/// `wdctimeout`: the running transfer's time is over. The firing of a transfer that ended just now
/// finds none running, or the next one, whose own time was set since and is still to come.
pub fn wdctimeout(arg: &AnyArc) {
    let Some(q) = arg.clone().downcast_arc::<Queue>().map(WdcQueue) else {
        return;
    };
    let Some(mut st) = q.enter() else {
        return;
    };
    if q.0.timo.pending() {
        return;
    }
    let Some(mut x) = st.running.take() else {
        return;
    };
    let turn = if let Some(ch) = st.chan(x.slot) {
        x.late(ch)
    } else {
        x.kill();
        Turn::Done
    };
    if turn == Turn::Done {
        st.finished.push_tail(x);
    } else {
        // The interrupt was lost, and the transfer goes on.
        q.arm(&x);
        st.running = Some(x);
    }
    q.leave(st);
}

/// The host tests' controller: a channel with a scripted disk in each place, a clock that goes on as
/// whoever polls waits, and a DMA engine.
#[cfg(test)]
pub(crate) mod testwdc {
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::dev::ata::atareg::{W_MULTI, WDC_CAP_LBA};
    use crate::dev::ata::wdvar::Geom;
    use crate::dev::ic::wdcreg::{
        WDCC_FLUSHCACHE, WDCC_FLUSHCACHE_EXT, WDCC_IDP, WDCC_READ, WDCC_READ_EXT, WDCC_READDMA,
        WDCC_READDMA_EXT, WDCC_READMULTI, WDCC_READMULTI_EXT, WDCC_SETMULTI, WDCC_WRITE,
        WDCC_WRITE_EXT, WDCC_WRITEDMA, WDCC_WRITEDMA_EXT, WDCC_WRITEMULTI, WDCC_WRITEMULTI_EXT,
    };
    use crate::dev::ic::wdcvar::DmaAsk;
    use crate::fs::buf::{Buf, BufRef};
    use crate::testutil;

    /// A drive that is ready.
    pub(crate) const IDLE: u8 = WDCS_DRDY | WDCS_DSC;
    /// The sectors of the tests' disk.
    pub(crate) const NSECT: u32 = 20_000;

    /// A command as a drive had it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Said {
        pub(crate) drive: u8,
        pub(crate) cmd: u8,
        /// Its first sector, by number.
        pub(crate) lba: u64,
        pub(crate) count: u16,
        pub(crate) features: u8,
    }

    /// What a drive does with a command.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Reply {
        /// It ends with this status and this error register, and moves no data.
        Fails(u8, u8),
        /// It does what it is told, and never says so: the interrupt is lost.
        NoIntr,
        /// It is busy for ever.
        Hangs,
        /// Somebody pulls it out.
        Leaves,
        /// It does what it is told, with these bits more in its status and this error register.
        Also(u8, u8),
    }

    /// What a drive is at.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Phase {
        Idle,
        /// The host reads these words; then, of so many sectors more, the next step.
        Out(VecDeque<u16>, u64, usize),
        /// The host writes so many words; then these go to a sector, of so many more.
        In(Vec<u16>, u64, usize),
    }

    /// One drive.
    pub(crate) struct Disk {
        pub(crate) there: bool,
        pub(crate) ident: [u16; 256],
        /// What its cylinder registers say after a reset.
        pub(crate) signature: (u8, u8),
        /// What was written to it; what was not is [`pattern`].
        pub(crate) media: BTreeMap<u64, Vec<u16>>,
        /// How long a command, or its next step, takes, in microseconds.
        pub(crate) takes: u64,
        /// How long a reset does.
        pub(crate) resets: u64,
        /// The sectors of `SET MULTIPLE MODE`.
        pub(crate) multi: usize,
        status: u8,
        error: u8,
        /// Busy until then, with what the status will be and whether it interrupts.
        busy: Option<(u64, u8, bool)>,
        irq: bool,
        silent: bool,
        phase: Phase,
        /// The sectors of each of its steps.
        step: usize,
        /// The registers, each with the byte before.
        regs: [[u8; 2]; 8],
    }

    /// What a sector that nobody wrote has at word `i`.
    pub(crate) fn pattern(lba: u64, i: usize) -> u16 {
        (lba as u16).wrapping_mul(257) ^ i as u16
    }

    impl Disk {
        fn new() -> Self {
            let mut ident = [0u16; 256];
            ident[0] = 0x0040;
            ident[1] = 20;
            ident[3] = 16;
            ident[6] = 63;
            // "QEMU HARDDISK" as a drive sends it: its first byte is the word's high one.
            let model = b"QEMU HARDDISK ";
            ident[27..47].fill(u16::from_be_bytes(*b"  "));
            for (w, p) in ident[27..].iter_mut().zip(model.chunks(2)) {
                *w = u16::from_be_bytes([p[0], p[1]]);
            }
            ident[W_MULTI] = 0x8010;
            ident[49] = WDC_CAP_LBA;
            ident[W_VALIDINFO] = WDC_EXT_MODES;
            ident[60] = NSECT as u16;
            ident[61] = (NSECT >> 16) as u16;
            ident[W_PIOMODE] = 3;
            ident[80] = 0x007e;
            Self {
                there: true,
                ident,
                signature: (0, 0),
                media: BTreeMap::new(),
                takes: 200,
                resets: 2000,
                multi: 0,
                status: IDLE,
                error: 0,
                busy: None,
                irq: false,
                silent: false,
                phase: Phase::Idle,
                step: 1,
                regs: [[0; 2]; 8],
            }
        }

        fn sector(&self, lba: u64) -> Vec<u16> {
            let s = self.media.get(&lba).cloned();
            s.unwrap_or_else(|| (0..256).map(|i| pattern(lba, i)).collect())
        }

        /// It works on `phase`, and then its status is `st`.
        fn goes_on(&mut self, now: u64, phase: Phase, st: u8, irq: bool) {
            self.phase = phase;
            self.busy = Some((now + self.takes, st, irq && !self.silent));
        }

        fn tick(&mut self, now: u64) {
            if let Some((_, st, irq)) = self.busy.take_if(|b| b.0 <= now) {
                self.status = st;
                self.irq = irq;
            }
        }

        /// The next sectors of a read, or its end.
        fn reads(&mut self, now: u64, lba: u64, left: usize, st: u8) {
            if left == 0 {
                self.phase = Phase::Idle;
                self.status = st & !WDCS_DRQ;
                return;
            }
            let n = left.min(self.step);
            let words = (0..n as u64).flat_map(|i| self.sector(lba + i)).collect();
            let phase = Phase::Out(words, lba + n as u64, left - n);
            self.goes_on(now, phase, st | WDCS_DRQ, true);
        }
    }

    /// The channel's bus, and the time.
    pub(crate) struct Ide {
        /// In microseconds.
        pub(crate) now: u64,
        pub(crate) disks: [Disk; 2],
        /// The commands, in order.
        pub(crate) said: Vec<Said>,
        /// What the next commands of a kind do.
        pub(crate) script: VecDeque<(u8, Reply)>,
        /// How often the channel was reset.
        pub(crate) resets: u32,
        /// How often its modes were set.
        pub(crate) modes: u32,
        /// The engine's transfer, and how the next ones end.
        pub(crate) dma: Option<(usize, usize)>,
        pub(crate) dma_ends: VecDeque<DmaEnd>,
        /// Whether the engine has something to say of each one that it takes.
        pub(crate) talks: bool,
        /// The words that went through the data register, by 32 bits too.
        pub(crate) words: usize,
        pub(crate) words32: usize,
        ids: bool,
        srst: bool,
    }

    impl Ide {
        fn sel(&self) -> usize {
            usize::from(self.disks[0].regs[6][1] >> 4 & 1)
        }

        /// What the next `cmd` does.
        pub(crate) fn next(&mut self, cmd: u8, r: Reply) {
            self.script.push_back((cmd, r));
        }

        /// The commands since the last question.
        pub(crate) fn heard(&mut self) -> Vec<u8> {
            mem::take(&mut self.said).iter().map(|s| s.cmd).collect()
        }

        /// Whether the selected drive interrupts.
        fn intrq(&mut self) -> bool {
            let (d, now) = (self.sel(), self.now);
            self.disks[d].tick(now);
            self.disks[d].irq && !self.ids
        }

        fn command(&mut self, cmd: u8) {
            let (d, now) = (self.sel(), self.now);
            let disk = &mut self.disks[d];
            if !disk.there {
                return;
            }
            let r = disk.regs;
            let ext = matches!(
                cmd,
                WDCC_READ_EXT
                    | WDCC_WRITE_EXT
                    | WDCC_READMULTI_EXT
                    | WDCC_WRITEMULTI_EXT
                    | WDCC_READDMA_EXT
                    | WDCC_WRITEDMA_EXT
            );
            let sdh = r[6][1];
            let lba = if ext {
                u64::from_be_bytes([0, 0, r[5][0], r[4][0], r[3][0], r[5][1], r[4][1], r[3][1]])
            } else if sdh & 0x40 != 0 {
                u32::from_be_bytes([sdh & 0xf, r[5][1], r[4][1], r[3][1]]).into()
            } else {
                let (c, h) = (u16::from_be_bytes([r[5][1], r[4][1]]), sdh & 0xf);
                let (heads, secs) = (disk.ident[3], disk.ident[6]);
                ((u64::from(c) * u64::from(heads) + u64::from(h)) * u64::from(secs)
                    + u64::from(r[3][1]))
                .wrapping_sub(1)
            };
            let count = if ext {
                u16::from_be_bytes(r[2])
            } else {
                r[2][1].into()
            };
            self.said.push(Said {
                drive: d as u8,
                cmd,
                lba,
                count,
                features: r[1][1],
            });
            let reply = match self.script.front() {
                Some(&(c, r)) if c == cmd => {
                    self.script.pop_front();
                    Some(r)
                }
                _ => None,
            };
            let n = match count {
                0 if ext => 65536,
                0 => 256,
                n => n.into(),
            };
            (disk.error, disk.irq, disk.silent) = (0, false, reply == Some(Reply::NoIntr));
            let st = match reply {
                Some(Reply::Fails(st, e)) => {
                    disk.error = e;
                    disk.goes_on(now, Phase::Idle, st, true);
                    return;
                }
                Some(Reply::Hangs) => {
                    disk.busy = Some((u64::MAX, IDLE, false));
                    return;
                }
                Some(Reply::Leaves) => {
                    disk.there = false;
                    return;
                }
                Some(Reply::Also(st, e)) => {
                    disk.error = e;
                    IDLE | st
                }
                _ => IDLE,
            };
            disk.step = match cmd {
                WDCC_READMULTI | WDCC_WRITEMULTI | WDCC_READMULTI_EXT | WDCC_WRITEMULTI_EXT => {
                    assert!(disk.multi > 0, "a multiple command before its mode");
                    disk.multi
                }
                _ => 1,
            };
            match cmd {
                WDCC_IDENTIFY => {
                    let words = disk.ident.iter().copied().collect();
                    disk.goes_on(now, Phase::Out(words, 0, 0), st | WDCS_DRQ, true);
                }
                WDCC_READ | WDCC_READMULTI | WDCC_READ_EXT | WDCC_READMULTI_EXT => {
                    disk.reads(now, lba, n, st);
                }
                WDCC_WRITE | WDCC_WRITEMULTI | WDCC_WRITE_EXT | WDCC_WRITEMULTI_EXT => {
                    disk.goes_on(now, Phase::In(Vec::new(), lba, n), st | WDCS_DRQ, false);
                }
                WDCC_SETMULTI => {
                    disk.multi = count.into();
                    disk.goes_on(now, Phase::Idle, st, true);
                }
                WDCC_READDMA | WDCC_WRITEDMA | WDCC_READDMA_EXT | WDCC_WRITEDMA_EXT
                | WDCC_RECAL | WDCC_IDP | WDCC_CHECK_PWR | WDCC_FLUSHCACHE
                | WDCC_FLUSHCACHE_EXT | 0xe0 | 0xef | 0xf5 => {
                    disk.goes_on(now, Phase::Idle, st, true);
                }
                _ => {
                    disk.error = WDCE_ABRT;
                    disk.goes_on(now, Phase::Idle, st | WDCS_ERR, true);
                }
            }
        }

        fn read(&mut self) -> u16 {
            let (d, now) = (self.sel(), self.now);
            self.words += 1;
            let disk = &mut self.disks[d];
            assert!(
                disk.status & WDCS_DRQ != 0 && disk.busy.is_none(),
                "no data"
            );
            let st = disk.status;
            let Phase::Out(words, lba, left) = &mut disk.phase else {
                panic!("a read of data while {:?}", disk.phase);
            };
            let w = words.pop_front().expect("a word");
            if words.is_empty() {
                let (lba, left) = (*lba, *left);
                disk.reads(now, lba, left, st & !WDCS_DRQ);
            }
            w
        }

        fn write(&mut self, w: u16) {
            let (d, now) = (self.sel(), self.now);
            self.words += 1;
            let disk = &mut self.disks[d];
            assert!(
                disk.status & WDCS_DRQ != 0 && disk.busy.is_none(),
                "no room"
            );
            let step = disk.step;
            let st = disk.status & !WDCS_DRQ;
            let Phase::In(words, lba, left) = &mut disk.phase else {
                panic!("a write of data while {:?}", disk.phase);
            };
            words.push(w);
            let n = (*left).min(step);
            if words.len() < n * 256 {
                return;
            }
            let (words, lba, left) = (mem::take(words), *lba, *left - n);
            for (i, s) in (0u64..).zip(words.chunks(256)) {
                disk.media.insert(lba + i, s.to_vec());
            }
            if left == 0 {
                disk.goes_on(now, Phase::Idle, st, true);
            } else {
                let phase = Phase::In(Vec::new(), lba + n as u64, left);
                disk.goes_on(now, phase, st | WDCS_DRQ, true);
            }
        }
    }

    type Shared = Arc<Mutex<Ide>>;

    fn locked(ide: &Shared) -> MutexGuard<'_, Ide> {
        ide.lock().unwrap_or_else(PoisonError::into_inner)
    }

    struct Regs(Shared);

    impl WdcRegs for Regs {
        fn read_reg(&mut self, r: Rd) -> u8 {
            let mut ide = locked(&self.0);
            let (d, now) = (ide.sel(), ide.now);
            if !ide.disks[d].there {
                // Nobody drives the bus, or the other drive answers for it.
                return if ide.disks[1 - d].there { 0 } else { 0xff };
            }
            let srst = ide.srst;
            let disk = &mut ide.disks[d];
            disk.tick(now);
            match r {
                Rd::Status if srst || disk.busy.is_some() => WDCS_BSY,
                Rd::Status => {
                    disk.irq = false;
                    disk.status
                }
                Rd::Error => disk.error,
                _ => disk.regs[r.offset()][1],
            }
        }

        fn write_reg(&mut self, r: Wr, v: u8) {
            let mut ide = locked(&self.0);
            match r {
                Wr::Ctlr => {
                    ide.ids = v & WDCTL_IDS != 0;
                    let srst = v & WDCTL_RST != 0;
                    if mem::replace(&mut ide.srst, srst) && !srst {
                        ide.resets += 1;
                        let now = ide.now;
                        for disk in &mut ide.disks {
                            (disk.regs, disk.irq, disk.silent) = ([[0; 2]; 8], false, false);
                            disk.regs[4][1] = disk.signature.0;
                            disk.regs[5][1] = disk.signature.1;
                            (disk.phase, disk.multi) = (Phase::Idle, 0);
                            disk.busy = Some((now + disk.resets, IDLE, false));
                        }
                    }
                }
                Wr::Command => ide.command(v),
                _ => {
                    for disk in &mut ide.disks {
                        let at = &mut disk.regs[r.offset()];
                        *at = [at[1], v];
                    }
                }
            }
        }

        fn read_data(&mut self, dst: &mut [u16]) {
            dst.fill_with(|| locked(&self.0).read());
        }

        fn write_data(&mut self, src: &[u16]) {
            src.iter().for_each(|&w| locked(&self.0).write(w));
        }

        fn read_data32(&mut self, dst: &mut [u32]) {
            let mut ide = locked(&self.0);
            ide.words32 += 2 * dst.len();
            let mut w = || ide.read().to_ne_bytes();
            dst.fill_with(|| {
                let (a, b) = (w(), w());
                u32::from_ne_bytes([a[0], a[1], b[0], b[1]])
            });
        }

        fn write_data32(&mut self, src: &[u32]) {
            let mut ide = locked(&self.0);
            ide.words32 += 2 * src.len();
            for w in src {
                let [a, b, c, d] = w.to_ne_bytes();
                ide.write(u16::from_ne_bytes([a, b]));
                ide.write(u16::from_ne_bytes([c, d]));
            }
        }
    }

    /// A controller with a DMA engine, which takes an even number of bytes.
    struct Engine(Shared);

    impl WdcHooks for Engine {
        fn set_modes(&mut self, _drives: &mut [Drive; 2]) {
            locked(&self.0).modes += 1;
        }
        fn dma_init(
            &mut self,
            drive: u8,
            bp: &BufRef,
            skip: usize,
            len: usize,
            _ask: DmaAsk,
            say: &mut Notes,
        ) -> Result<(), Errno> {
            if bp.buf().data_addr() % 2 != 0 {
                return Err(Errno::EINVAL);
            }
            if locked(&self.0).talks {
                say.controller(drive, has_one, 0);
            }
            locked(&self.0).dma = Some((skip, len));
            Ok(())
        }
        fn dma_finish(&mut self, drive: u8, force: bool, _say: &mut Notes) -> DmaEnd {
            let mut ide = locked(&self.0);
            if !force {
                let now = ide.now;
                let disk = &mut ide.disks[usize::from(drive)];
                disk.tick(now);
                if disk.busy.is_some() {
                    return DmaEnd::Busy;
                }
            }
            ide.dma = None;
            ide.dma_ends.pop_front().unwrap_or(DmaEnd::Over(!force))
        }
    }

    /// What an engine that talks says; the hook of [`when_said`] runs before.
    fn has_one(_: u32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(hook) = WHEN_SAID.with(RefCell::take) {
            hook();
        }
        writeln!(f, "the engine has one")
    }

    std::thread_local! {
        /// What happens when this thread prints the engine's next line.
        static WHEN_SAID: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        /// The bus whose time this thread's waits are.
        static BUS: RefCell<Option<Shared>> = const { RefCell::new(None) };
        /// What another processor does after each wait.
        static MEANWHILE: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
        /// Whether this thread is in ddb, for the channel.
        static IN_DDB: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn in_ddb() -> bool {
        IN_DDB.get()
    }

    /// The thread is in ddb from now on, or no longer.
    pub(crate) fn set_in_ddb(on: bool) {
        IN_DDB.set(on);
    }

    /// `usecs` microseconds go by. Whether there is a bus to live by them.
    pub(crate) fn passed(usecs: u32) -> bool {
        let there = BUS.with(|b| {
            let b = b.borrow();
            b.as_ref()
                .inspect(|b| locked(b).now += u64::from(usecs))
                .is_some()
        });
        if let Some(mut f) = MEANWHILE.with(|m| m.borrow_mut().take()) {
            f();
            MEANWHILE.with(|m| *m.borrow_mut() = Some(f));
        }
        there
    }

    /// `f` after each wait from now on.
    pub(crate) fn meanwhile(f: impl FnMut() + 'static) {
        MEANWHILE.with(|m| *m.borrow_mut() = Some(Box::new(f)));
    }

    /// `f` once, when this thread prints the next line of an engine that talks: its channel's lock is
    /// free, and the transfer that the line is of not given back.
    pub(crate) fn when_said(f: impl FnOnce() + 'static) {
        WHEN_SAID.with(|w| *w.borrow_mut() = Some(Box::new(f)));
    }

    /// A machine with a channel, and the locks of the wheel and the memory, in that order.
    pub(crate) struct Machine {
        ide: Shared,
        /// Their timeouts are on the wheel while it lives.
        made: RefCell<Vec<ChannelRef>>,
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
    }

    fn wait_intr(ide: &Shared) -> bool {
        (0..600_000).any(|_| {
            let mut ide = locked(ide);
            ide.now += 100;
            ide.intrq()
        })
    }

    /// An ISA controller's.
    pub(crate) const PIO: WdcCaps = WdcCaps {
        cap: WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_PREATA,
        quirks: 0,
        pio_cap: 0,
        dma_cap: 0,
        udma_cap: 0,
    };

    impl Machine {
        /// A disk as drive 0, and no drive 1.
        pub(crate) fn new() -> Self {
            let wheel = crate::time::timeout::tests::LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mem = testutil::memory();
            testutil::install();
            let mut none = Disk::new();
            none.there = false;
            let ide = Arc::new(Mutex::new(Ide {
                now: 0,
                disks: [Disk::new(), none],
                said: Vec::new(),
                script: VecDeque::new(),
                resets: 0,
                modes: 0,
                dma: None,
                dma_ends: VecDeque::new(),
                talks: false,
                words: 0,
                words32: 0,
                ids: false,
                srst: false,
            }));
            BUS.with(|b| *b.borrow_mut() = Some(ide.clone()));
            set_in_ddb(false);
            Self {
                ide,
                made: RefCell::new(Vec::new()),
                _mem: mem,
                _wheel: wheel,
            }
        }

        /// The bus.
        pub(crate) fn ide(&self) -> MutexGuard<'_, Ide> {
            locked(&self.ide)
        }

        /// The bus, to be moved into a hook.
        pub(crate) fn bus(&self) -> impl Fn() -> MutexGuard<'static, Ide> + 'static {
            let ide: &'static Shared = Box::leak(Box::new(self.ide.clone()));
            move || locked(ide)
        }

        /// Another processor of the machine, to be told by its thread that it is one.
        pub(crate) fn processor(&self) -> impl FnOnce() + Send + 'static {
            let ide = self.ide.clone();
            move || BUS.with(|b| *b.borrow_mut() = Some(ide))
        }

        /// Channel 0 of `wdc0`, whose drives nobody looked for.
        pub(crate) fn channel(&self, caps: WdcCaps) -> Box<Channel> {
            let regs = Box::new(Regs(self.ide.clone()));
            let hooks: Box<dyn WdcHooks> = if caps.has(WDC_CAPABILITY_DMA) {
                Box::new(Engine(self.ide.clone()))
            } else {
                Box::new(crate::dev::ic::wdcvar::NoHooks)
            };
            let mut ctl = [0; 16];
            ctl[..4].copy_from_slice(b"wdc0");
            Channel::new(&ctl, 0, regs, hooks, caps).expect("a channel")
        }

        /// The channel in its queue, with its drives found and named, as their driver leaves them.
        pub(crate) fn attached(&self, caps: WdcCaps) -> ChannelRef {
            let q = WdcQueue::new().expect("a queue");
            self.attached_to(&q, 0, caps)
        }

        /// The same in place `slot` of `q`.
        pub(crate) fn attached_to(&self, q: &WdcQueue, slot: u8, caps: WdcCaps) -> ChannelRef {
            let mut c = self.channel(caps);
            assert!(c.find_drives());
            for d in &mut c.drives {
                d.drive_name[..3].copy_from_slice(&[b'w', b'd', b'0' + d.drive]);
            }
            let ch = ChannelRef::new(q, slot);
            ch.place(c);
            self.keep(&ch);
            self.ide().said.clear();
            ch
        }

        /// `ch`'s timeout is taken off the wheel at the end.
        pub(crate) fn keep(&self, ch: &ChannelRef) {
            self.made.borrow_mut().push(ch.clone());
        }

        /// The time goes on until the selected drive interrupts; whether it did, within a minute.
        pub(crate) fn wait_intr(&self) -> bool {
            wait_intr(&self.ide)
        }

        /// Serves every interrupt of `ch`'s until there is none for a minute. How many.
        pub(crate) fn serve(&self, ch: &ChannelRef) -> usize {
            self.server()(ch)
        }

        /// [`Machine::serve`], to be moved into a hook.
        pub(crate) fn server(&self) -> impl Fn(&ChannelRef) -> usize + 'static {
            let ide = self.ide.clone();
            move |ch| {
                let mut n = 0;
                while wait_intr(&ide) {
                    assert_eq!(ch.intr(), 1, "an interrupt that nobody wants");
                    n += 1;
                }
                n
            }
        }

        /// The running transfer's time is over: its timeout fires.
        pub(crate) fn expire(&self, ch: &ChannelRef) {
            self.expirer()(ch);
        }

        /// [`Machine::expire`], to be moved into a hook.
        pub(crate) fn expirer(&self) -> impl Fn(&ChannelRef) + 'static {
            let ide = self.ide.clone();
            move |ch| {
                locked(&ide).now += 45_000_000;
                assert!(ch.q.0.timo.del(), "no timeout for it");
                wdctimeout(&MArc::erase(ch.q.0.clone()));
            }
        }

        /// The timeout's function, as the wheel calls it.
        pub(crate) fn fire(&self, ch: &ChannelRef) {
            wdctimeout(&MArc::erase(ch.q.0.clone()));
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            MEANWHILE.with(|m| *m.borrow_mut() = None);
            BUS.with(|b| *b.borrow_mut() = None);
            set_in_ddb(false);
            for ch in self.made.borrow().iter() {
                ch.q.0.timo.del();
            }
        }
    }

    impl ChannelRef {
        /// Whether its queue's timeout is on the wheel, and whether a transfer waits for an interrupt.
        pub(crate) fn armed(&self) -> (bool, bool) {
            (
                self.q.0.timo.pending(),
                self.q.0.st.lock().running.is_some(),
            )
        }

        /// Its drive.
        pub(crate) fn drive_ref(&self, drive: u8) -> DriveRef {
            self.drive(drive)
        }
    }

    /// The disk's geometry.
    pub(crate) const GEOM: Geom = Geom {
        secsize: 512,
        nsectors: 63,
        ntracks: 16,
        ncylinders: 20,
    };

    /// A buffer of `len` bytes of `fill`, which the kernel has by address.
    pub(crate) fn buffer(len: usize, fill: u8) -> BufRef {
        let page: &'static mut [u8] = vec![fill; len].leak();
        let bp: &'static Buf = Box::leak(Box::new(Buf::new()));
        bp.set_data_addr(page.as_mut_ptr().expose_provenance());
        bp.set_bcount(len as i64);
        BufRef::foreign(bp)
    }

    /// Who the tests' transfers go back to.
    #[derive(Default)]
    pub(crate) struct Back {
        /// What came back.
        pub(crate) bios: Mutex<Vec<AtaBio>>,
        /// What happens as one does.
        pub(crate) then: Mutex<Option<Box<dyn FnMut(&AnyArc) + Send>>>,
    }

    impl Back {
        pub(crate) fn new() -> MArc<Self> {
            MArc::new(M_DEVBUF, M_WAITOK, Self::default()).expect("memory")
        }

        /// The owner of a transfer that comes back to `back`.
        pub(crate) fn owner(back: &MArc<Self>) -> BioOwner {
            BioOwner {
                wd: MArc::erase(back.clone()),
                done: |wd, bio| {
                    let back = wd.downcast_ref::<Self>().expect("who asked");
                    back.bios.lock().expect("bios").push(bio);
                    let then = back.then.lock().expect("then").take();
                    if let Some(mut f) = then {
                        f(wd);
                        let mut then = back.then.lock().expect("then");
                        if then.is_none() {
                            *then = Some(f);
                        }
                    }
                },
            }
        }

        /// What came back since the last question.
        pub(crate) fn take(&self) -> Vec<AtaBio> {
            mem::take(&mut *self.bios.lock().expect("bios"))
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of a channel over the scripted drives of `testwdc`: the probe; what the drive and the
    // controller agree on; commands polled and slept for; the queue, whose transfers end by an
    // interrupt, by the timeout, by a polled request that finds them running and by the channel's end;
    // who gives them back; two channels in one queue; and the two ioctls.
    use std::format;
    use std::string::String;
    use std::sync::{Arc, Mutex};
    use std::vec::Vec;
    use std::{assert, assert_eq, thread, vec};

    use super::testwdc::{
        Back, GEOM, IDLE, Machine, PIO, Reply, buffer, meanwhile, pattern, set_in_ddb,
    };
    use super::*;
    use crate::dev::ata::atareg::W_MODEL;
    use crate::dev::ata::wdvar::{ATA_LBA, ATA_READ};
    use crate::dev::ic::wdcreg::{
        SET_FEATURES, WDCC_FLUSHCACHE, WDCC_READ, WDCC_READMULTI, WDCC_SETMULTI,
        WDCC_STANDBY_IMMED, WDCC_WRITE, WDCE_UNC, WDCS_CORR,
    };
    use crate::testutil::{self, USER_BASE, printf_count_here, user_bytes};

    /// A controller's that has an engine, and that nobody asks for a mode.
    const DMA: WdcCaps = WdcCaps {
        cap: WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_DMA,
        ..PIO
    };

    /// Where the programs of these tests have their data, under the memory's lock.
    const UBUF: usize = USER_BASE + 0x3_b000;

    fn read(blkno: u64, sectors: usize) -> AtaBio {
        let data = buffer(sectors * 512, 0);
        AtaBio::new(data, blkno, sectors * 512, ATA_LBA | ATA_READ, 1, GEOM)
    }

    /// Queues a read of a sector at `blkno`, for `back`.
    fn queue(d: &DriveRef, blkno: u64, back: &MArc<Back>) {
        assert!(d.bio(read(blkno, 1), Back::owner(back)).is_none());
    }

    fn ends(back: &MArc<Back>) -> Vec<(u64, AtaError)> {
        back.take().iter().map(|b| (b.blkno, b.error)).collect()
    }

    fn flush() -> WdcCommand {
        WdcCommand {
            r_command: WDCC_FLUSHCACHE,
            r_st_bmask: WDCS_DRDY,
            r_st_pmask: WDCS_DRDY,
            timeout: 30000,
            ..WdcCommand::default()
        }
    }

    /// Whoever sleeps on this thread is served as `f` does.
    fn while_asleep(f: impl Fn() + 'static) {
        testutil::on_sleep(Some(Box::new(f)));
    }

    /// The interrupts of `ch` come while somebody sleeps.
    fn served(m: &Machine, ch: &ChannelRef) {
        let (serve, ch) = (m.server(), ch.clone());
        while_asleep(move || {
            serve(&ch);
        });
    }

    #[test]
    fn a_probe_finds_the_drives_that_there_are() {
        let m = Machine::new();
        // (drive 0, drive 1, what is found)
        for (a, b, want) in [
            (true, false, 1),
            (false, true, 2),
            (true, true, 3),
            (false, false, 0),
        ] {
            m.ide().disks[0].there = a;
            m.ide().disks[1].there = b;
            let mut c = m.channel(PIO);
            assert_eq!(c.probe(), want);
            let kinds = [0, 1].map(|i| c.drives[i].drive_flags);
            let kind = |there| if there { DRIVE_ATA | DRIVE_OLD } else { 0 };
            assert_eq!(kinds, [kind(a), kind(b)]);
            // And they identify themselves: none is from before ATA.
            let mut c = m.channel(PIO);
            assert_eq!(c.find_drives(), want != 0);
            let kind = |there| if there { DRIVE_ATA } else { 0 };
            assert_eq!([0, 1].map(|i| c.drives[i].drive_flags), [kind(a), kind(b)]);
            assert_eq!(c.oneslave, want == 2);
        }
    }

    #[test]
    fn an_atapi_drive_is_known_by_its_signature() {
        let m = Machine::new();
        m.ide().disks[1].there = true;
        m.ide().disks[1].signature = (0x14, 0xeb);
        let mut c = m.channel(PIO);
        assert_eq!(c.probe(), 3);
        assert!(c.drives[1].isset(DRIVE_ATAPI) && !c.drives[1].isset(DRIVE_ATA));
        // With the quirks nobody looks for a kind.
        let caps = WdcCaps {
            quirks: WDC_QUIRK_NOATA,
            ..PIO
        };
        let mut c = m.channel(caps);
        c.probe();
        assert_eq!(c.drives[0].drive_flags, 0);
        assert!(c.drives[1].isset(DRIVE_ATAPI));
    }

    /// A drive that refuses IDENTIFY and is on a controller that has none from before ATA is none; on
    /// one that has, it is when it recalibrates.
    #[test]
    fn a_drive_that_says_nothing_of_itself() {
        let m = Machine::new();
        let caps = WdcCaps {
            cap: WDC_CAPABILITY_DATA16,
            ..PIO
        };
        m.ide()
            .next(WDCC_IDENTIFY, Reply::Fails(IDLE | WDCS_ERR, WDCE_ABRT));
        assert!(!m.channel(caps).find_drives());
        m.ide()
            .next(WDCC_IDENTIFY, Reply::Fails(IDLE | WDCS_ERR, WDCE_ABRT));
        let mut c = m.channel(PIO);
        assert!(c.find_drives());
        assert_eq!(c.drives[0].drive_flags, DRIVE_OLD);
        // One that never answers takes its three seconds and no more.
        m.ide().next(WDCC_IDENTIFY, Reply::Hangs);
        let t = m.ide().now;
        assert!(!m.channel(caps).find_drives());
        assert!(m.ide().now - t < 6_000_000);
    }

    /// The modes: SET FEATURES for the best one that both have, and what the configuration's flags say
    /// last of all.
    #[test]
    fn the_drive_and_the_controller_agree_on_a_mode() {
        let m = Machine::new();
        let all =
            WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_MODE | WDC_CAPABILITY_DMA | WDC_CAPABILITY_UDMA;
        {
            let id = &mut m.ide().disks[0].ident;
            id[W_VALIDINFO] = WDC_EXT_MODES | WDC_EXT_UDMA_MODES;
            id[W_DMAMODE] = 7;
            id[W_ULTRADMA] = 0x3f;
        }
        let modes = |caps: WdcCaps, cf_flags: i32| {
            let mut c = m.channel(caps);
            assert!(c.find_drives());
            c.drives[0].cf_flags = cf_flags;
            let id = ata_get_params(DRIVE_ATA, |w| Ok(c.run(0, w))).expect("identify");
            assert!(id.as_bytes()[2 * W_MODEL..].starts_with(b"QEMU HARDDISK "));
            m.ide().said.clear();
            c.probe_caps(0, &id);
            let asked = m.ide().said.iter().map(|s| (s.cmd, s.count)).collect();
            let p = &c.drives[0];
            (p.drive_flags, [p.pio_mode, p.dma_mode, p.udma_mode], asked)
        };
        let caps = |cap, pio_cap, dma_cap, udma_cap| WdcCaps {
            cap,
            quirks: 0,
            pio_cap,
            dma_cap,
            udma_cap,
        };
        // A controller that sets nothing: nothing is asked, and the best it has is noted.
        let (flags, _, asked): (_, _, Vec<(u8, u16)>) =
            modes(caps(WDC_CAPABILITY_DATA16, 0, 0, 0), 0);
        assert_eq!((flags, asked), (DRIVE_ATA | DRIVE_MODE, vec![]));
        // One that sets all, up to PIO 4, DMA 2 and Ultra-DMA 2.
        let set = |mode| (SET_FEATURES, mode);
        let (flags, got, asked) = modes(caps(all, 4, 2, 2), 0);
        assert_eq!(flags, DRIVE_ATA | DRIVE_MODE | DRIVE_DMA | DRIVE_UDMA);
        assert_eq!(got, [4, 2, 2]);
        assert_eq!(asked, [0x0c, 0x22, 0x45, 0x44, 0x43, 0x42].map(set));
        // The flags: PIO 3, no DMA, Ultra-DMA 1.
        let flags = ATA_CONFIG_PIO_SET | 3 | ATA_CONFIG_DMA_SET | ATA_CONFIG_DMA_DISABLE;
        let flags = flags | ATA_CONFIG_UDMA_SET | 1 << ATA_CONFIG_UDMA_OFF;
        let (flags, got, _) = modes(caps(all, 4, 2, 2), flags);
        assert_eq!(flags, DRIVE_ATA | DRIVE_MODE | DRIVE_UDMA);
        assert_eq!((got[0], got[2]), (3, 1));
        // A list that cannot be: nothing is asked, and the older word is all there is.
        m.ide().disks[0].ident[W_PIOMODE] = 0x20;
        let (flags, _, asked) = modes(caps(all, 4, 2, 2), 0);
        assert_eq!((flags, asked), (DRIVE_ATA | DRIVE_MODE, vec![]));
    }

    /// With both widths the IDENTIFY block is asked for again by 32 bits, and compared.
    #[test]
    fn thirty_two_bits_when_they_read_the_same() {
        let m = Machine::new();
        let caps = WdcCaps {
            cap: WDC_CAPABILITY_DATA16 | WDC_CAPABILITY_DATA32,
            ..PIO
        };
        let mut c = m.channel(caps);
        assert!(c.find_drives());
        let id = ata_get_params(DRIVE_ATA, |w| Ok(c.run(0, w))).expect("identify");
        assert_eq!(m.ide().words32, 0);
        c.probe_caps(0, &id);
        assert!(c.drives[0].isset(DRIVE_CAP32));
        assert_eq!(m.ide().words32, 256);
        // A bus that reads something else: 16 bits.
        m.ide().disks[0].ident[100] = 7;
        c.probe_caps(0, &id);
        assert!(!c.drives[0].isset(DRIVE_CAP32));
    }

    #[test]
    fn data_goes_in_pieces() {
        let all = |len, wide| pieces(len, wide).collect::<Vec<_>>();
        assert_eq!(all(0, false), []);
        assert_eq!(all(512, false), [(0, 512, false)]);
        assert_eq!(
            all(1025, false),
            [(0, 512, false), (512, 512, false), (1024, 1, false)]
        );
        assert_eq!(
            all(1030, true),
            [
                (0, 512, true),
                (512, 512, true),
                (1024, 4, true),
                (1028, 2, false)
            ]
        );
        assert_eq!(all(3, true), [(0, 3, false)]);
    }

    /// An odd number of bytes: what is read fills them and no more, and what is written ends in a
    /// zero.
    #[test]
    fn an_odd_number_of_bytes_keeps_to_its_buffer() {
        let m = Machine::new();
        let mut c = m.channel(PIO);
        m.ide().next(WDCC_READ, Reply::Also(WDCS_CORR, 0));
        c.command(0, WDCC_READ, 0, WDSD_LBA, 9, 1, 0);
        assert!(c.wait_drq(100));
        let mut got = vec![0xeeu8; 8];
        c.input(0, 7, |off, b| {
            got[off..off + b.len()].copy_from_slice(b);
            Ok(())
        })
        .expect("input");
        let want: Vec<u8> = (0..4).flat_map(|i| pattern(9, i).to_ne_bytes()).collect();
        assert_eq!((&got[..7], got[7]), (&want[..7], 0xee));
        c.input(0, 505 - 1, |_, _| Ok(())).expect("the rest");

        c.command(0, WDCC_WRITE, 0, WDSD_LBA, 9, 1, 0);
        assert!(c.wait_drq(100));
        c.output(0, 511, |_, to| {
            to.fill(0x5a);
            Ok(())
        })
        .expect("output");
        assert!(c.wait_unbusy(100));
        let sector = m.ide().disks[0].media[&9].clone();
        assert!(sector[..255].iter().all(|&w| w == 0x5a5a));
        assert_eq!(sector[255].to_ne_bytes(), [0x5a, 0]);
    }

    #[test]
    fn a_command_that_is_slept_for() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        served(&m, &ch);
        let c = d.exec(flush()).expect("the command");
        assert_eq!(c.flags & (AT_ERROR | AT_DF | AT_TIMEOU), 0);
        // Refused; with a fault; and the drive gone in the middle, or for ever busy, which the
        // timeout ends.
        let st = IDLE | WDCS_ERR;
        m.ide().next(WDCC_FLUSHCACHE, Reply::Fails(st, WDCE_ABRT));
        let c = d.exec(flush()).expect("the command");
        assert_eq!((c.flags, c.r_error), (AT_ERROR, WDCE_ABRT));
        m.ide()
            .next(WDCC_FLUSHCACHE, Reply::Fails(IDLE | WDCS_DWF, 0));
        assert_eq!(d.exec(flush()).expect("the command").flags, AT_DF);

        let (expire, sleeper) = (m.expirer(), ch.clone());
        while_asleep(move || expire(&sleeper));
        m.ide().next(WDCC_FLUSHCACHE, Reply::Hangs);
        assert_eq!(d.exec(flush()).expect("the command").flags, AT_TIMEOU);
        assert_eq!(ch.armed(), (false, false));
        // Only the interrupt was lost: the command is over and had no error.
        ch.drive_ref(0).reset_channel(Settle::Wait);
        m.ide().next(WDCC_FLUSHCACHE, Reply::NoIntr);
        assert_eq!(d.exec(flush()).expect("the command").flags, 0);
        testutil::on_sleep(None);
    }

    /// Transfers of both drives go one at a time, in order, each with its timeout.
    #[test]
    fn the_queue_goes_on() {
        let m = Machine::new();
        m.ide().disks[1].there = true;
        let ch = m.attached(PIO);
        let back = Back::new();
        for i in 0..6 {
            queue(&ch.drive_ref((i % 2) as u8), 10 * i, &back);
            assert_eq!(ch.armed(), (true, true));
        }
        m.serve(&ch);
        let want: Vec<_> = (0..6).map(|i| (10 * i + 1, AtaError::None)).collect();
        assert_eq!(ends(&back), want);
        assert_eq!(ch.armed(), (false, false));
        let reads: Vec<_> = (m.ide().said.iter())
            .filter(|s| s.cmd == WDCC_READ)
            .map(|s| (s.drive, s.lba))
            .collect();
        assert_eq!(reads, [(0, 0), (1, 10), (0, 20), (1, 30), (0, 40), (1, 50)]);
    }

    /// An interrupt of somebody else's: the drive is still busy, or nothing runs.
    #[test]
    fn an_interrupt_that_is_not_the_channel_s() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        assert_eq!(ch.intr(), 0);
        let back = Back::new();
        queue(&ch.drive_ref(0), 5, &back);
        assert_eq!(ch.intr(), 0);
        assert_eq!(ch.armed(), (true, true));
        m.serve(&ch);
        assert_eq!(ends(&back), [(6, AtaError::None)]);
        // The controller is not there any more.
        m.ide().disks[0].there = false;
        assert_eq!(ch.intr(), -1);
    }

    /// Point one of the delivery: the driver that gets a transfer back queues the next one from there,
    /// and it is started by who gave that one back, with no lock of the channel's held meanwhile.
    #[test]
    fn who_gets_a_transfer_back_queues_another() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let back = Back::new();
        let (d, left) = (ch.drive_ref(0), Arc::new(Mutex::new(3)));
        let again = (d.clone(), left.clone(), back.clone());
        *back.then.lock().expect("then") = Some(Box::new(move |_| {
            let (d, left, back) = &again;
            assert!(hal::sync::klock::kernel_lock_held());
            let mut left = left.lock().expect("left");
            if *left > 0 {
                *left -= 1;
                queue(d, 100, back);
                // It waits for who delivers.
                assert_eq!(d.ch.armed(), (false, false));
            }
        }));
        queue(&d, 5, &back);
        m.serve(&ch);
        let again = (101, AtaError::None);
        assert_eq!(ends(&back), [(6, AtaError::None), again, again, again]);
        *back.then.lock().expect("then") = None;
        assert_eq!(testutil::kernel_lock_depth(), 0);
    }

    /// Point two: another processor queues one while a transfer is given back.
    #[test]
    fn another_processor_queues_one_meanwhile() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let (back, other) = (Back::new(), Back::new());
        let (d, o) = (ch.drive_ref(0), other.clone());
        *back.then.lock().expect("then") = Some(Box::new(move |_| {
            let (d, o) = (d.clone(), o.clone());
            thread::spawn(move || queue(&d, 200, &o))
                .join()
                .expect("the other processor");
        }));
        queue(&ch.drive_ref(0), 5, &back);
        assert!(m.wait_intr());
        // The recalibration, and the read.
        assert_eq!(ch.intr(), 1);
        assert!(m.wait_intr());
        assert_eq!(ch.intr(), 1);
        assert_eq!(ends(&back), [(6, AtaError::None)]);
        assert_eq!(ch.armed(), (true, true), "nobody started it");
        m.serve(&ch);
        assert_eq!(ends(&other), [(201, AtaError::None)]);
    }

    /// The firing that loses the race: its transfer ended just before, and the next one runs.
    #[test]
    fn a_late_timeout_finds_the_next_transfer() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let back = Back::new();
        queue(&ch.drive_ref(0), 5, &back);
        queue(&ch.drive_ref(0), 50, &back);
        while back.bios.lock().expect("bios").is_empty() {
            assert!(m.wait_intr());
            assert_eq!(ch.intr(), 1);
        }
        assert_eq!(ends(&back), [(6, AtaError::None)]);
        m.fire(&ch);
        assert_eq!(ch.armed(), (true, true));
        assert!(back.take().is_empty());
        m.serve(&ch);
        assert_eq!(ends(&back), [(51, AtaError::None)]);
        // And with none running there is nothing to do.
        m.fire(&ch);
        assert_eq!(printf_count_here("timeout"), 0);
    }

    /// A lost interrupt: a step of the drive's set up goes on, with its timeout set again; a read ends.
    #[test]
    fn a_lost_interrupt() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let back = Back::new();
        m.ide().next(WDCC_RECAL, Reply::NoIntr);
        m.ide().next(WDCC_READ, Reply::NoIntr);
        queue(&ch.drive_ref(0), 5, &back);
        assert!(!m.wait_intr());
        m.expire(&ch);
        assert_eq!(ch.armed(), (true, true));
        assert_eq!(m.ide().heard(), [WDCC_RECAL, WDCC_READ]);
        m.expire(&ch);
        assert_eq!(ends(&back), [(5, AtaError::Timeout)]);
        assert_eq!(ch.armed(), (false, false));
        let line = "wd0(wdc0:0:0): timeout\n\ttype: ata\n\tc_bcount: 512\n\tc_skip: 0\n";
        assert_eq!(printf_count_here(line), 2);
    }

    /// A polled request that finds a transfer running lets it end, and what was queued goes on after
    /// it; one that does not end is over, and the channel reset.
    #[test]
    fn a_polled_request_finds_a_transfer_running() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let (d, back) = (ch.drive_ref(0), Back::new());
        queue(&d, 5, &back);
        queue(&d, 50, &back);
        assert_eq!(d.run(flush()).expect("the command").flags, 0);
        assert_eq!(
            m.ide().heard(),
            [WDCC_RECAL, WDCC_READ, WDCC_FLUSHCACHE, WDCC_READ]
        );
        assert_eq!(ends(&back), [(6, AtaError::None)]);
        m.serve(&ch);
        assert_eq!(ends(&back), [(51, AtaError::None)]);

        m.ide().next(WDCC_READ, Reply::Hangs);
        queue(&d, 5, &back);
        queue(&d, 50, &back);
        let resets = m.ide().resets;
        let t = m.ide().now;
        assert_eq!(d.run(flush()).expect("the command").flags, 0);
        assert_eq!(m.ide().resets, resets + 1);
        assert!((45_000_000..80_000_000).contains(&(m.ide().now - t)));
        m.serve(&ch);
        assert_eq!(ends(&back), [(5, AtaError::Timeout), (51, AtaError::None)]);
    }

    /// The looks of a polled request at a transfer that runs: the first one after the 400ns that a
    /// status takes to be good, the last one 45 seconds later, and none once the controller is gone.
    #[test]
    fn how_long_a_running_transfer_is_looked_at() {
        let m = Machine::new();
        let ch = m.attached(DMA);
        let (d, back) = (ch.drive_ref(0), Back::new());
        queue(&d, 5, &back);
        m.serve(&ch);
        back.take();

        let resets = m.ide().resets;
        for (takes, looked) in [(1, 1), (45_000_001, 45_000_001)] {
            m.ide().disks[0].takes = takes;
            queue(&d, 5, &back);
            let t = m.ide().now;
            assert_eq!(d.polled(|_, _| ()), Ok(()));
            assert_eq!(m.ide().now - t, looked);
            assert_eq!(ends(&back), [(6, AtaError::None)]);
        }
        assert_eq!(m.ide().resets, resets);

        m.ide().disks[0].takes = 1;
        d.with(|d| d.set(DRIVE_DMA));
        queue(&d, 5, &back);
        assert!(m.ide().dma.is_some());
        m.ide().dma_ends.push_back(DmaEnd::Gone);
        let t = m.ide().now;
        // The second end is the one that it is told.
        m.ide().dma_ends.push_back(DmaEnd::Gone);
        assert_eq!(d.polled(|ch, _| ch.dma.running), Ok(false));
        assert_eq!(m.ide().now - t, 1);
        assert_eq!(m.ide().resets, resets);
        assert_eq!(ends(&back), [(5, AtaError::NoDev)]);
    }

    /// What is said of the transfer that is started last is not kept until the next one.
    #[test]
    fn what_the_last_start_says() {
        let m = Machine::new();
        let ch = m.attached(DMA);
        let (d, back) = (ch.drive_ref(0), Back::new());
        d.with(|d| {
            d.set(DRIVE_DMA);
            d.state = DriveState::Ready;
        });
        m.ide().talks = true;
        queue(&d, 5, &back);
        queue(&d, 50, &back);
        let said = || printf_count_here("wdc0:0:0: the engine has one\n");
        assert_eq!(said(), 1);
        assert!(m.wait_intr());
        m.ide().dma_ends.push_back(DmaEnd::Over(true));
        assert_eq!(ch.intr(), 1);
        assert_eq!(ends(&back), [(6, AtaError::None)]);
        assert_eq!((said(), ch.armed()), (2, (true, true)));
    }

    /// A reset with a queue behind it: the drive is set up again before its next transfer.
    #[test]
    fn a_reset_with_a_queue_behind_it() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let (d, back) = (ch.drive_ref(0), Back::new());
        queue(&d, 5, &back);
        m.serve(&ch);
        assert_eq!(m.ide().heard(), [WDCC_RECAL, WDCC_READ]);
        queue(&d, 6, &back);
        queue(&d, 7, &back);
        d.reset_channel(Settle::Wait);
        m.serve(&ch);
        assert_eq!(m.ide().heard(), [WDCC_READ, WDCC_RECAL, WDCC_READ]);
        assert_eq!(ends(&back).len(), 3);
        // A drive that does not come back is said, after its channel's lock.
        m.ide().disks[0].resets = u64::from(WDC_RESET_WAIT) * 10_000;
        d.reset_channel(Settle::Wait);
        assert_eq!(
            printf_count_here("wdc0 channel 0: reset failed for drive 0\n"),
            1
        );
    }

    /// In ddb, or after a panic: what was asked is forgotten, the channel reset, and who polls served;
    /// with the lock in somebody's hands who polls gets `EIO`, after a while.
    #[test]
    fn nobody_is_waited_for_in_ddb() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let (d, back) = (ch.drive_ref(0), Back::new());
        m.ide().next(WDCC_RECAL, Reply::Hangs);
        queue(&d, 5, &back);
        queue(&d, 6, &back);
        set_in_ddb(true);
        let t = m.ide().now;
        assert_eq!(d.run(flush()).expect("the command").flags, 0);
        assert!(m.ide().now - t < 1_000_000);
        assert!(back.take().is_empty());
        assert_eq!(ch.armed(), (false, false));

        let held = ch.q.0.st.lock();
        assert!(matches!(d.run(flush()), Err(CmdFail::Again)));
        assert_eq!(d.polled(|_, _| ()), Err(Errno::EIO));
        assert_eq!(ch.intr(), 0);
        queue(&d, 7, &back);
        assert_eq!(ends(&back), [(7, AtaError::NoDev)]);
        drop(held);
    }

    /// The channel goes away: whatever it was asked is answered, and nothing more runs on it, whoever
    /// asks.
    #[test]
    fn a_channel_that_goes_away() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let (d, back) = (ch.drive_ref(0), Back::new());
        let again = (d.clone(), back.clone());
        *back.then.lock().expect("then") = Some(Box::new(move |_| {
            let (d, back) = &again;
            if back.bios.lock().expect("bios").len() < 4 {
                queue(d, 300, back);
            }
        }));
        queue(&d, 5, &back);
        queue(&d, 6, &back);
        {
            let mut st = ch.q.0.st.lock();
            st.chan(0).expect("the channel").dying = true;
            ch.q.kill_all(&mut st, 0);
            ch.q.leave(st);
        }
        let gone = |b| (b, AtaError::NoDev);
        assert_eq!(
            ends(&back),
            [gone(5), gone(6), gone(300), gone(300), gone(300)]
        );
        *back.then.lock().expect("then") = None;
        assert_eq!(ch.armed(), (false, false));
        // The one that ran had been told to recalibrate; nobody was told anything else.
        assert_eq!(m.ide().heard(), [WDCC_RECAL]);
        assert!(matches!(d.exec(flush()), Err(CmdFail::Again)));
        assert!(matches!(d.run(flush()), Err(CmdFail::Again)));
        // And one that was never there.
        let none = ChannelRef::new(&ch.q, 1);
        assert_eq!(none.intr(), 0);
        assert_eq!(none.drive_ref(0).polled(|_, _| ()), Err(Errno::ENXIO));
        assert!(none.drive_ref(0).with(|_| ()).is_none());
    }

    /// Two channels that take turns: one transfer at a time in both, and the interrupt of the one that
    /// has none running leaves the other's alone.
    #[test]
    fn two_channels_in_a_queue() {
        let m = Machine::new();
        let q = WdcQueue::new().expect("a queue");
        // Both on one bus of the tests': only the queue tells them apart.
        let (a, b) = (m.attached_to(&q, 0, PIO), m.attached_to(&q, 1, PIO));
        let (one, two) = (Back::new(), Back::new());
        queue(&a.drive_ref(0), 5, &one);
        queue(&b.drive_ref(0), 50, &two);
        assert!(m.wait_intr());
        assert_eq!(b.intr(), 0, "the other channel's transfer");
        assert!(one.take().is_empty());
        // Its status was read, which took the interrupt away: the timeout finds the drive ready.
        m.expire(&a);
        assert!(m.wait_intr());
        assert_eq!(a.intr(), 1);
        assert_eq!(ends(&one), [(6, AtaError::None)]);
        assert!(two.take().is_empty());
        m.serve(&b);
        assert_eq!(ends(&two), [(51, AtaError::None)]);
        // The first goes away, with what it was asked and not with the other's.
        queue(&b.drive_ref(0), 60, &two);
        queue(&a.drive_ref(0), 61, &one);
        {
            let mut st = q.0.st.lock();
            q.kill_all(&mut st, 0);
            q.leave(st);
        }
        assert_eq!(ends(&one), [(61, AtaError::NoDev)]);
        m.serve(&b);
        assert_eq!(ends(&two), [(61, AtaError::None)]);
    }

    /// While a drive is polled the channel's lock is held, and nobody is told anything until it is free.
    #[test]
    fn nothing_is_printed_while_a_drive_is_polled() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        m.ide().disks[0].resets = u64::from(WDC_RESET_WAIT) * 10_000;
        meanwhile(|| assert_eq!(printf_count_here("reset failed"), 0));
        d.reset_channel(Settle::Wait);
        assert_eq!(printf_count_here("reset failed for drive 0\n"), 1);
    }

    /// What a channel has to say and finds no room for is counted, and the rest comes out in order.
    #[test]
    fn a_channel_keeps_so_many_lines() {
        let _mem = testutil::memory();
        testutil::install();
        let mut n = Notes::new().expect("memory");
        for i in 0..NOTES as u32 + 3 {
            n.controller(0, |arg, f| write!(f, "line {arg}"), i);
        }
        assert_eq!((n.len, n.lost), (NOTES, 3));
        let lines: Vec<String> = core::iter::from_fn(|| n.pop())
            .map(|n| format!("{}", Line(*b"pciide0\0\0\0\0\0\0\0\0\0", 1, n)))
            .collect();
        assert_eq!(lines.len(), NOTES);
        assert_eq!(lines[0], "pciide0:1:0: line 0");
        assert_eq!(lines[11], "pciide0:1:0: line 11");
    }

    /// The lines, as the C prints them.
    #[test]
    fn the_lines() {
        let line = |what| {
            let mut name = [0; 16];
            name[..3].copy_from_slice(b"wd1");
            let n = Note {
                drive: 1,
                name,
                what,
            };
            format!("{}", Line(*b"wdc0\0\0\0\0\0\0\0\0\0\0\0\0", 0, n))
        };
        for (what, want) in [
            (
                What::ResetFailed(3),
                "wdc0 channel 0: reset failed for drive 0 drive 1\n",
            ),
            (
                What::NotReady(0x50, 4),
                "wdc0:0:1: not ready, st=0x50<DRDY,DSC>, err=0x04\n",
            ),
            (
                What::DrqTimeout(0x50, 0),
                "wdc0:0:1: timeout waiting for DRQ, st=0x50<DRDY,DSC>, err=0x00\n",
            ),
            (
                What::DeviceTimeout(1024, 512),
                "wdc0:0:1: device timeout, c_bcount=1024, c_skip512\n",
            ),
            (
                What::IntrWithDrq(0x58),
                "wdc0:0:1: intr with DRQ (st=0x58<DRDY,DSC,DRQ>)\n",
            ),
            (What::ReadBeforeDrq, "wdc0:0:1: read intr before drq\n"),
            (
                What::ControlTimedOut("recal"),
                "wdc0:0:1: recal timed out\n",
            ),
            (
                What::ControlFault("setmulti"),
                "wdc0:0:1: setmulti drive fault\n",
            ),
            (
                What::ControlError("piomode", 0x44),
                "wdc0:0:1: piomode error (44)\n",
            ),
            (
                What::Downgrade("PIO", 4),
                "wd1: transfer error, downgrading to PIO mode 4\n",
            ),
        ] {
            assert_eq!(line(what), want);
        }
    }

    #[test]
    fn the_modes_in_use() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        ch.print_current_modes();
        assert_eq!(printf_count_here("wd0(wdc0:0:0): using BIOS timings\n"), 1);
        ch.drive_ref(0).with(|d| {
            d.cf_flags = ATA_CONFIG_PIO_SET;
            d.set(DRIVE_DMA | DRIVE_UDMA);
            (d.pio_mode, d.dma_mode, d.udma_mode) = (4, 2, 5);
        });
        ch.print_current_modes();
        let line = "wd0(wdc0:0:0): using PIO mode 4, DMA mode 2, Ultra-DMA mode 5\n";
        assert_eq!(printf_count_here(line), 1);
    }

    /// A program's request, run on `d`: what the call answers, and the request as it comes back.
    fn program(d: &DriveRef, r: &Atareq, flag: i32) -> (Result<(), Errno>, Atareq) {
        let mut arg = bytes_of(core::slice::from_ref(r)).to_vec();
        let ret = d.ioctl(ATAIOCCOMMAND, &mut arg, flag);
        (ret, pod::at(&arg, 0).expect("a request"))
    }

    fn request(command: u8, flags: u64, datalen: u64) -> Atareq {
        Atareq {
            command,
            flags,
            datalen,
            databuf: UBUF,
            timeout: 1000,
            ..hal::user::zeroed()
        }
    }

    #[test]
    fn a_program_s_command() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        served(&m, &ch);

        // What the C checks before the drive hears of it.
        let mut r = request(WDCC_WRITE, ATACMD_WRITE, 512);
        assert_eq!(program(&d, &r, 0).0, Err(Errno::EPERM));
        r.timeout = 0;
        assert_eq!(program(&d, &r, FWRITE).0, Err(Errno::EINVAL));
        let r = request(WDCC_IDENTIFY, ATACMD_READ, MAXPHYS as u64 + 1);
        assert_eq!(program(&d, &r, FWRITE).0, Err(Errno::EINVAL));
        let mut r = request(WDCC_WRITE, ATACMD_WRITE, 512);
        r.databuf = USER_BASE - 0x1000;
        assert_eq!(program(&d, &r, FWRITE).0, Err(Errno::EFAULT));
        assert_eq!(d.ioctl(0, &mut [0; 64], FWRITE), Err(Errno::ENOTTY));
        assert!(m.ide().said.is_empty());

        // IDENTIFY, whole and of an odd length: no byte past it.
        let whole = m.ide().disks[0].ident;
        let whole = bytes_of(&whole).to_vec();
        for len in [512, 255] {
            UserPtr::<u8>::new(UBUF)
                .copyout_slice(&[0xee; 513])
                .expect("user memory");
            let mut r = request(WDCC_IDENTIFY, ATACMD_READ, len as u64);
            r.head = 0xff;
            let (ret, r) = program(&d, &r, 0);
            assert_eq!((ret, r.retsts), (Ok(()), ATACMD_OK));
            let got = user_bytes(UBUF, 513).expect("user memory");
            assert_eq!(got[..len], whole[..len]);
            assert!(got[len..].iter().all(|&b| b == 0xee));
            d.reset_channel(Settle::Wait);
        }

        // A write, and its data on the disk.
        UserPtr::<u8>::new(UBUF)
            .copyout_slice(&[0xa5; 512])
            .expect("user memory");
        let mut r = request(WDCC_WRITE, ATACMD_WRITE, 512);
        (r.sec_num, r.sec_count, r.head) = (4, 1, 0);
        let (ret, r) = program(&d, &r, FWRITE);
        assert_eq!((ret, r.retsts), (Ok(()), ATACMD_OK));
        // Sector 4 of track 0, which is the fourth.
        assert!(m.ide().disks[0].media[&3].iter().all(|&w| w == 0xa5a5));

        // The registers when it asks for them; an error; a fault.
        let r = request(WDCC_CHECK_PWR, ATACMD_READREG, 0);
        let (ret, r) = program(&d, &r, 0);
        assert_eq!((ret, r.retsts, r.head), (Ok(()), ATACMD_OK, WDSD_IBM));
        m.ide()
            .next(WDCC_CHECK_PWR, Reply::Fails(IDLE | WDCS_ERR, WDCE_UNC));
        let (ret, r) = program(&d, &request(WDCC_CHECK_PWR, 0, 0), 0);
        assert_eq!((ret, r.retsts, r.error), (Ok(()), ATACMD_ERROR, WDCE_UNC));
        m.ide()
            .next(WDCC_CHECK_PWR, Reply::Fails(IDLE | WDCS_DWF, 0));
        let (ret, r) = program(&d, &request(WDCC_CHECK_PWR, 0, 0), 0);
        assert_eq!((ret, r.retsts), (Ok(()), ATACMD_DF));

        // A signal changes nothing: nobody asks for one while the drive has the command.
        testutil::signal_next_sleep(Errno::EINTR);
        let (ret, r) = program(&d, &request(WDCC_STANDBY_IMMED, 0, 0), 0);
        assert_eq!((ret, r.retsts), (Ok(()), ATACMD_OK));
        testutil::on_sleep(None);
    }

    /// The time of a program's command, and the figures a program may give.
    #[test]
    fn a_program_s_timeout() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        let (expire, sleeper) = (m.expirer(), ch.clone());
        while_asleep(move || expire(&sleeper));
        m.ide().next(WDCC_CHECK_PWR, Reply::Hangs);
        let (ret, r) = program(&d, &request(WDCC_CHECK_PWR, 0, 0), 0);
        assert_eq!((ret, r.retsts), (Ok(()), ATACMD_TIMEOUT));
        d.reset_channel(Settle::Wait);

        served(&m, &ch);
        let mut r = request(WDCC_CHECK_PWR, 0, 0);
        r.timeout = -1;
        let (ret, r) = program(&d, &r, 0);
        assert_eq!((ret, r.retsts), (Ok(()), ATACMD_OK));
        testutil::on_sleep(None);
    }

    /// A drive that is not ready for a program's command, or for its data, is waited for 45 seconds
    /// at most, whatever time the command has: the channel's lock is held (OPENBSD_BUGS 2215).
    #[test]
    fn a_program_s_command_and_a_busy_drive() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let d = ch.drive_ref(0);
        served(&m, &ch);
        let took = |timeout, before: Option<Reply>| {
            d.reset_channel(Settle::Wait);
            if let Some(r) = before {
                m.ide().next(WDCC_WRITE, r);
            } else {
                // Busy with something else.
                m.ide().next(WDCC_CHECK_PWR, Reply::Hangs);
                let busy = d.polled(|ch, n| ch.command_short(n, WDCC_CHECK_PWR));
                assert_eq!(busy, Ok(()));
            }
            let mut r = request(WDCC_WRITE, ATACMD_WRITE, 512);
            r.timeout = timeout;
            let t = m.ide().now;
            let (ret, r) = program(&d, &r, FWRITE);
            assert_eq!((ret, r.retsts), (Ok(()), ATACMD_TIMEOUT));
            (m.ide().now - t) / 1000
        };
        // Not ready for it; it never says that it has it; and it never asks for the data.
        for before in [None, Some(Reply::Hangs), Some(Reply::Fails(IDLE, 0))] {
            let ms = took(i32::MAX, before);
            assert!((45_000..45_100).contains(&ms), "{before:?}: {ms}");
            let ms = took(20, before);
            assert!((20..30).contains(&ms), "{before:?}: {ms}");
        }
        testutil::on_sleep(None);
    }

    /// The several sectors of an interrupt, through the queue: a read of ten, four at a time.
    #[test]
    fn a_read_of_several_steps() {
        let m = Machine::new();
        let ch = m.attached(PIO);
        let back = Back::new();
        let mut bio = read(20, 10);
        bio.multi = 4;
        assert!(ch.drive_ref(0).bio(bio, Back::owner(&back)).is_none());
        // SETMULTI after the recalibration, and three steps.
        assert_eq!(m.serve(&ch), 5);
        assert_eq!(m.ide().heard(), [WDCC_RECAL, WDCC_SETMULTI, WDCC_READMULTI]);
        let bios = back.take();
        let (b, mut got) = (&bios[0], vec![0; 10 * 512]);
        assert_eq!(
            (b.error, b.bcount, b.blkdone, b.skip),
            (AtaError::None, 0, 10, 5120)
        );
        b.data.data_read(0, &mut got).expect("the data");
        let want: Vec<u8> = (20..30)
            .flat_map(|s| (0..256).flat_map(move |i| pattern(s, i).to_ne_bytes()))
            .collect();
        assert!(got == want);
    }
}
/* </TESTS> */

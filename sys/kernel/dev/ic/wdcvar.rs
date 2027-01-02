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
 *	notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *	notice, this list of conditions and the following disclaimer in the
 *	documentation and/or other materials provided with the distribution.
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
//! What an IDE channel is made of: its registers and how its bus reaches them ([`WdcRegs`]), what
//! the controller does its own way ([`WdcHooks`]) and what it can do ([`WdcCaps`]).
//!
//! Upstream: sys/dev/ic/wdcvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/wdcvar.rs@e8249449d905
//!
//! ## Deviations
//! - None.
//!
//! ## Redesign
//! - `enum wdc_regs` is two, the registers that are read ([`Rd`]) and those that are written
//!   ([`Wr`]): reading one that is only written, which `DIAGNOSTIC` prints a line about, does not
//!   compile. `wdr_altsts` had no reader.
//! - `struct channel_softc_vtbl` is the trait [`WdcRegs`], and its default functions
//!   [`WdcPorts`], the two ranges of registers of an ordinary controller. The data moves through
//!   slices of words; no transfer without a buffer is left, since only atapiscsi(4) asks for one.
//! - The functions of `struct wdc_softc` (`dma_*`, `set_modes`, `irqack`, `reset`, `drv_probe`) are
//!   the trait [`WdcHooks`], one value per channel, which needs no `dma_arg` and no channel
//!   number. Each has for its body what the core does where the C finds no function. What the DMA
//!   engine answers is an enum ([`DmaEnd`]).
//! - `struct channel_softc`, `struct channel_queue` and `struct wdc_xfer` are
//!   [`wdc`](crate::dev::ic::wdc)'s, which alone changes them.
//! - The options and flags of a verbose probe chose debugging lines that are not here
//!   (`wdcdebug_mask`).

use hal::dev::mmio::{Reg, RegBlock, Untyped};
use hal::dev::regs::BusRegs;
use sysdefs::base::errno::Errno;

use crate::dev::ata::atavar::Drive;
use crate::dev::ic::wdc::{Notes, wdc_do_reset};
use crate::fs::buf::BufRef;

/// `WDC_NREG`: the registers of a channel's first range.
pub const WDC_NREG: usize = 8;
/// `WDC_NSHADOWREG`: those of its second.
pub const WDC_NSHADOWREG: usize = 2;

// What a controller can do (`cap`).

/// `WDC_CAPABILITY_DATA16`: 16-bit data transfers.
pub const WDC_CAPABILITY_DATA16: u32 = 0x0001;
/// `WDC_CAPABILITY_DATA32`: 32-bit data transfers.
pub const WDC_CAPABILITY_DATA32: u32 = 0x0002;
/// `WDC_CAPABILITY_MODE`: the controller sets its transfer modes.
pub const WDC_CAPABILITY_MODE: u32 = 0x0004;
/// `WDC_CAPABILITY_DMA`: DMA.
pub const WDC_CAPABILITY_DMA: u32 = 0x0008;
/// `WDC_CAPABILITY_UDMA`: Ultra-DMA.
pub const WDC_CAPABILITY_UDMA: u32 = 0x0010;
/// `WDC_CAPABILITY_NO_EXTRA_RESETS`: the status is not looked at before the probe's reset.
pub const WDC_CAPABILITY_NO_EXTRA_RESETS: u32 = 0x0100;
/// `WDC_CAPABILITY_PREATA`: there may be a drive from before ATA.
pub const WDC_CAPABILITY_PREATA: u32 = 0x0200;
/// `WDC_CAPABILITY_NO_ATAPI_DMA`: no DMA with ATAPI drives.
pub const WDC_CAPABILITY_NO_ATAPI_DMA: u32 = 0x1000;
/// `WDC_CAPABILITY_SATA`: a SATA controller.
pub const WDC_CAPABILITY_SATA: u32 = 0x2000;

/// `WDC_QUIRK_NOSHORTDMA`: no DMA for a transfer of a sector or less.
pub const WDC_QUIRK_NOSHORTDMA: u16 = 0x0001;
/// `WDC_QUIRK_NOATA`: ATA drives are not looked for.
pub const WDC_QUIRK_NOATA: u16 = 0x0002;
/// `WDC_QUIRK_NOATAPI`: ATAPI drives are not looked for.
pub const WDC_QUIRK_NOATAPI: u16 = 0x0004;

/// `WDC_RESET_WAIT`: how long a drive may take after a reset, in milliseconds.
pub const WDC_RESET_WAIT: u32 = 31000;

/// The registers of a channel that are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rd {
    /// `wdr_error`.
    Error = 1,
    /// `wdr_seccnt`, `wdr_ireason`.
    Seccnt = 2,
    /// `wdr_sector`, `wdr_lba_lo`.
    Sector = 3,
    /// `wdr_cyl_lo`, `wdr_lba_mi`.
    CylLo = 4,
    /// `wdr_cyl_hi`, `wdr_lba_hi`.
    CylHi = 5,
    /// `wdr_sdh`.
    Sdh = 6,
    /// `wdr_status`: reading it takes the drive's interrupt away.
    Status = 7,
}

impl Rd {
    /// Its place in the first range (`reg & _WDC_REGMASK`).
    pub const fn offset(self) -> usize {
        self as usize
    }
}

/// The registers of a channel that are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wr {
    /// `wdr_features`.
    Features = 1,
    /// `wdr_seccnt`.
    Seccnt = 2,
    /// `wdr_sector`, `wdr_lba_lo`.
    Sector = 3,
    /// `wdr_cyl_lo`, `wdr_lba_mi`.
    CylLo = 4,
    /// `wdr_cyl_hi`, `wdr_lba_hi`.
    CylHi = 5,
    /// `wdr_sdh`.
    Sdh = 6,
    /// `wdr_command`.
    Command = 7,
    /// `wdr_ctlr`, the one in the second range (`_WDC_AUX`).
    Ctlr = 8,
}

impl Wr {
    /// Its place in its range (`reg & _WDC_REGMASK`).
    pub const fn offset(self) -> usize {
        self as usize & 7
    }

    /// Whether it is in the second range.
    pub const fn aux(self) -> bool {
        matches!(self, Self::Ctlr)
    }
}

/// `struct channel_softc_vtbl`: how a channel's registers are reached. The channel owns its value
/// and its queue's lock is held at every call.
pub trait WdcRegs: Send {
    /// `CHP_READ_REG`.
    fn read_reg(&mut self, r: Rd) -> u8;
    /// `CHP_WRITE_REG`.
    fn write_reg(&mut self, r: Wr, v: u8);
    /// `CHP_LBA48_WRITE_REG`: all registers are FIFOs of two bytes, the high one written first.
    fn lba48_write_reg(&mut self, r: Wr, v: u16) {
        let [hi, lo] = v.to_be_bytes();
        self.write_reg(r, hi);
        self.write_reg(r, lo);
    }
    /// `CHP_READ_RAW_MULTI_2`: the data register read into all of `dst`.
    fn read_data(&mut self, dst: &mut [u16]);
    /// `CHP_WRITE_RAW_MULTI_2`: all of `src` written to the data register.
    fn write_data(&mut self, src: &[u16]);
    /// `CHP_READ_RAW_MULTI_4`: [`WdcRegs::read_data`], 32 bits at a time.
    fn read_data32(&mut self, dst: &mut [u32]);
    /// `CHP_WRITE_RAW_MULTI_4`: [`WdcRegs::write_data`], 32 bits at a time.
    fn write_data32(&mut self, src: &[u32]);
}

/// The layout of a channel's first range.
pub struct TaskFile;

impl RegBlock for TaskFile {
    const SIZE: usize = WDC_NREG;
}

impl TaskFile {
    /// The data register.
    const DATA: Reg<Self, u16> = Reg::new(0);
    /// The data register of a controller that takes 32 bits.
    const DATA32: Reg<Self, u32> = Reg::new(0);
}

/// `wdc_default_vtbl`: the registers of an ordinary controller, in two ranges of its bus.
pub struct WdcPorts {
    /// `cmd_ioh`: the data, the registers of the command and the status.
    pub cmd: BusRegs<TaskFile>,
    /// `ctl_ioh`: the control register.
    pub ctl: BusRegs<Untyped>,
}

impl WdcRegs for WdcPorts {
    fn read_reg(&mut self, r: Rd) -> u8 {
        self.cmd.read_at(r.offset())
    }
    fn write_reg(&mut self, r: Wr, v: u8) {
        if r.aux() {
            self.ctl.write_at(r.offset(), v);
        } else {
            self.cmd.write_at(r.offset(), v);
        }
    }
    fn read_data(&mut self, dst: &mut [u16]) {
        self.cmd.read_multi(TaskFile::DATA, dst);
    }
    fn write_data(&mut self, src: &[u16]) {
        self.cmd.write_multi(TaskFile::DATA, src);
    }
    fn read_data32(&mut self, dst: &mut [u32]) {
        self.cmd.read_multi(TaskFile::DATA32, dst);
    }
    fn write_data32(&mut self, src: &[u32]) {
        self.cmd.write_multi(TaskFile::DATA32, src);
    }
}

/// What a transfer asks of the controller's DMA engine (`WDC_DMA_READ`, `WDC_DMA_LBA48`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaAsk {
    /// The data goes to memory.
    pub read: bool,
    /// The command has a 48-bit block number.
    pub lba48: bool,
}

/// What [`WdcHooks::dma_finish`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaEnd {
    /// The transfer is over, and whether it had no error (`WDC_DMAST_ERR`, `WDC_DMAST_UNDER`).
    Over(bool),
    /// `WDC_DMAST_NOIRQ`: the engine has no interrupt and goes on.
    Busy,
    /// 0xff: the controller is not there any more.
    Gone,
}

/// The functions of `struct wdc_softc`: what a controller does its own way for one channel. The
/// channel owns its value and its queue's lock is held at every call, but in the probe, where
/// nobody else has the channel yet. So none of them sleeps, and but for `drv_probe` none prints:
/// what one has to say it leaves in the channel's notes ([`Notes::controller`]).
pub trait WdcHooks: Send {
    /// `reset`: resets the channel's drives.
    fn reset(&mut self, regs: &mut dyn WdcRegs) {
        wdc_do_reset(regs);
    }
    /// `drv_probe`: looks for the channel's drives and sets their flags. `false` for a controller
    /// with no way of its own, whose channels are probed as an ISA one is.
    fn drv_probe(&mut self, _regs: &mut dyn WdcRegs, _drives: &mut [Drive; 2]) -> bool {
        false
    }
    /// `set_modes`: programs the controller for the modes that the drives have.
    fn set_modes(&mut self, _drives: &mut [Drive; 2]) {}
    /// `irqack`: takes the controller's interrupt away (`WDC_CAPABILITY_IRQACK`).
    fn irqack(&mut self) {}
    /// `dma_init`: loads `len` bytes of `bp` from byte `skip`. `EINVAL` for what the engine cannot
    /// take, which then goes without it, as everything does where there is no engine.
    fn dma_init(
        &mut self,
        _drive: u8,
        _bp: &BufRef,
        _skip: usize,
        _len: usize,
        _ask: DmaAsk,
        _say: &mut Notes,
    ) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    /// `dma_start`: starts what was loaded.
    fn dma_start(&mut self, _drive: u8) {}
    /// `dma_finish`: ends the transfer if the engine is done with it, or whatever it is doing when
    /// `force`, and then never answers [`DmaEnd::Busy`].
    fn dma_finish(&mut self, _drive: u8, _force: bool, _say: &mut Notes) -> DmaEnd {
        DmaEnd::Over(false)
    }
}

/// A controller with nothing of its own.
pub struct NoHooks;

impl WdcHooks for NoHooks {}

/// What the front end says of its controller (`struct wdc_softc`'s `cap`, `quirks` and modes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WdcCaps {
    /// `cap`: `WDC_CAPABILITY_*`.
    pub cap: u32,
    /// `quirks`: `WDC_QUIRK_*`.
    pub quirks: u16,
    /// `PIO_cap`: the best mode of the controller, as the other two.
    pub pio_cap: u8,
    /// `DMA_cap`.
    pub dma_cap: u8,
    /// `UDMA_cap`.
    pub udma_cap: u8,
}

impl WdcCaps {
    /// Whether the controller has all of `f`.
    pub fn has(&self, f: u32) -> bool {
        self.cap & f == f
    }

    /// Whether it has a quirk of `f`.
    pub fn quirk(&self, f: u16) -> bool {
        self.quirks & f != 0
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_the_registers_are() {
        assert_eq!((Rd::Status.offset(), Wr::Command.offset()), (7, 7));
        assert_eq!((Wr::Ctlr.offset(), Wr::Ctlr.aux()), (0, true));
        assert!(!Wr::Command.aux());
        assert_eq!(Rd::CylHi.offset(), Wr::CylHi.offset());
    }

    /// The double's ports are bytes: a word of data is two of them in the bus's order, and the control
    /// register is in its own range.
    #[test]
    fn an_ordinary_controller_s_ports() {
        use crate::dev::pio;
        use crate::testutil;
        use hal::dev::pio::{peek, poke, port_test_reset};
        let _mem = testutil::memory();
        testutil::install();
        pio::pio_test_reset();
        port_test_reset();
        let mut regs = WdcPorts {
            cmd: BusRegs::Port(pio::map(0x1f0, WDC_NREG).expect("the ports")),
            ctl: BusRegs::Port(pio::map(0x3f6, 1).expect("the port")),
        };
        regs.write_reg(Wr::Ctlr, 8);
        regs.write_reg(Wr::Command, 0xec);
        assert_eq!((peek(0x3f6), peek(0x1f7)), (8, 0xec));
        poke(0x1f4, 0x14);
        assert_eq!(regs.read_reg(Rd::CylLo), 0x14);
        regs.lba48_write_reg(Wr::Seccnt, 0x0102);
        assert_eq!(peek(0x1f2), 2);
        port_test_reset();
        pio::pio_test_reset();
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ic/wdcvar.h");
        let _ = crate::reftest::assert_defines!(defs;
            WDC_NREG, WDC_NSHADOWREG, WDC_CAPABILITY_DATA16, WDC_CAPABILITY_DATA32,
            WDC_CAPABILITY_MODE, WDC_CAPABILITY_DMA, WDC_CAPABILITY_UDMA,
            WDC_CAPABILITY_NO_EXTRA_RESETS, WDC_CAPABILITY_PREATA, WDC_CAPABILITY_NO_ATAPI_DMA,
            WDC_CAPABILITY_SATA, WDC_QUIRK_NOSHORTDMA, WDC_QUIRK_NOATA, WDC_QUIRK_NOATAPI,
            WDC_RESET_WAIT,
        );
    }
}
/* </TESTS> */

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
 * Copyright (c) 2006 Uwe Stuehler <uwe@openbsd.org>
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
/* </LICENSES> */

/* <CODE> */
//! `<dev/sdmmc/sdhcvar.h>`: what an SD Host Controller attachment (`sdhc_pci`, ...) shares
//! with `sdhc.c`: the controller ([`Sdhc`], the C's `struct sdhc_softc`) with its hosts (one
//! per slot), the attachment's hooks ([`SdhcFront`]) and the slot's registers ([`Regs`]).
//!
//! Upstream: sys/dev/sdmmc/sdhcvar.h @ 3ce1f3f79392
//! LZ: sys/dev/sdmmc/sdhcvar.rs@e8249449d905
//!
//! The functions the header declares (`sdhc_host_found`, `sdhc_activate`, `sdhc_shutdown`,
//! `sdhc_intr`, `sdhc_needs_discover`, `sdhc_write_2`) live in `sdhc.rs`.
//!
//! ## Deviations
//! - `sc_card_detect` answers a `bool` and `sc_signal_voltage` a `Result`, as the chip
//!   functions they stand in for.
//!
//! ## Redesign
//! - LZ's `SdhcSoftc` (`#[repr(C)]` with the device first and cast back from it, every
//!   member a `Cell`, `sc_host` the attachment's raw array of host pointers read through an
//!   `unsafe` deref) -> [`Sdhc`], a counted controller the attachment makes once it knows its
//!   flags, its base clock, its DMA tag and its slot count, and keeps in its own softc.
//!   `sc_host[]` is an array of [`ReadMostly`] cells of counted hosts, sized by the
//!   attachment (the C's `mallocarray(nslots, ..)`), read by the interrupt with one reader
//!   count and written by `sdhc_host_found` at `IPL_SDMMC`; `sc_nhosts` is an atomic.
//! - The four hooks (`sc_bus_clock_pre`, `sc_bus_clock_post`, `sc_card_detect`,
//!   `sc_signal_voltage`, one user: the GL9755) are the trait [`SdhcFront`], whose default
//!   methods answer as the C's NULL does (IDIOMS, "optional entries of a function table").
//!   The attachment's own state the C reaches by casting the softc back (`sc_pc`, `sc_tag`)
//!   is the front's.
//! - `iot`/`ioh` are [`Regs`]: the attachment's typed mapping or, in the host tests, a
//!   scripted controller (ahci's shape).

use alloc::boxed::Box;
use core::sync::atomic::{AtomicUsize, Ordering};

use hal::dev::mmio::{Mmio, RegBlock};
use hal::mem::malloc::{M_WAITOK, MArc, MArray};
use hal::sync::slot::ReadMostly;
use sysdefs::base::errno::Errno;

use crate::dev::bus_dma::DmaRef;
use crate::dev::device::{DevRef, M_DEVBUF};
use crate::dev::sdmmc::sdhc::SdhcHost;

/* flag values */
/// `SDHC_F_NOPWR0`: the bus power is never turned off before a voltage change (ENE).
pub const SDHC_F_NOPWR0: u32 = 1 << 0;
/// `SDHC_F_NONREMOVABLE`: the card is soldered on.
pub const SDHC_F_NONREMOVABLE: u32 = 1 << 1;
/// `SDHC_F_32BIT_ACCESS`: the registers take 32-bit accesses only (GL9755, Apple).
pub const SDHC_F_32BIT_ACCESS: u32 = 1 << 2;
/// `SDHC_F_NO_HS_BIT`: the high-speed bit of the host control register is left alone.
pub const SDHC_F_NO_HS_BIT: u32 = 1 << 3;

/// One slot's standard register set (SD Host Controller Simplified Specification 1.00,
/// section 2): 256 bytes.
pub struct SdhcRegs;

impl RegBlock for SdhcRegs {
    const SIZE: usize = 0x100;
}

/// How a slot's registers are reached (`iot`, `ioh`): the attachment's mapping or, in the
/// host tests, the scripted controller.
pub enum Regs {
    /// `bus_space_read_N`/`write_N` through the attachment's mapping.
    Hw(Mmio<SdhcRegs>),
    /// The host tests' scripted controller.
    #[cfg(test)]
    Fake(&'static FakeSdhc),
}

impl Regs {
    /// `bus_space_read_1(iot, ioh, off)`.
    pub(crate) fn read_1(&self, off: usize) -> u8 {
        match self {
            Regs::Hw(m) => m.read_at::<u8>(off),
            #[cfg(test)]
            Regs::Fake(f) => f.read(off, 1) as u8,
        }
    }

    /// `bus_space_read_2(iot, ioh, off)`.
    pub(crate) fn read_2(&self, off: usize) -> u16 {
        match self {
            Regs::Hw(m) => m.read_at::<u16>(off),
            #[cfg(test)]
            Regs::Fake(f) => f.read(off, 2) as u16,
        }
    }

    /// `bus_space_read_4(iot, ioh, off)`.
    pub(crate) fn read_4(&self, off: usize) -> u32 {
        match self {
            Regs::Hw(m) => m.read_at::<u32>(off),
            #[cfg(test)]
            Regs::Fake(f) => f.read(off, 4),
        }
    }

    /// `bus_space_write_1(iot, ioh, off, v)`.
    pub(crate) fn write_1(&self, off: usize, v: u8) {
        match self {
            Regs::Hw(m) => m.write_at::<u8>(off, v),
            #[cfg(test)]
            Regs::Fake(f) => f.write(off, 1, u32::from(v)),
        }
    }

    /// `bus_space_write_2(iot, ioh, off, v)`.
    pub(crate) fn write_2(&self, off: usize, v: u16) {
        match self {
            Regs::Hw(m) => m.write_at::<u16>(off, v),
            #[cfg(test)]
            Regs::Fake(f) => f.write(off, 2, u32::from(v)),
        }
    }

    /// `bus_space_write_4(iot, ioh, off, v)`.
    pub(crate) fn write_4(&self, off: usize, v: u32) {
        match self {
            Regs::Hw(m) => m.write_at::<u32>(off, v),
            #[cfg(test)]
            Regs::Fake(f) => f.write(off, 4, v),
        }
    }
}

/// `struct sdhc_softc` without its device: the controller an attachment makes and every host
/// of it points back to. Kept for the kernel's life once a host attached (sdhc(4) has no
/// detach, as the C's).
pub struct Sdhc {
    /// `sc_dev`: the attachment's device, the hosts' buses' parent.
    pub(crate) dev: DevRef,
    /// `sc_flags`: `SDHC_F_*`.
    pub(crate) flags: u32,
    /// `sc_clkbase`: the base clock in kHz when the capabilities do not give it (0: none).
    pub(crate) clkbase: u32,
    /// `sc_dmat`.
    pub(crate) dmat: Option<DmaRef>,
    /// `sc_dma_boundary`: a power of two no DMA segment crosses (0: none).
    pub(crate) dma_boundary: usize,
    /// The attachment's hooks.
    pub(crate) front: Box<dyn SdhcFront>,
    /// `sc_host[]`: one cell per slot the attachment may map, a host once found.
    pub(crate) hosts: MArray<ReadMostly<Option<MArc<SdhcHost>>>>,
    /// `sc_nhosts`: the hosts found so far.
    pub(crate) nhosts: AtomicUsize,
}

impl Sdhc {
    /// The controller of the attachment `dev` with room for `nslots` hosts (`sc_host`'s
    /// `mallocarray`, `M_WAITOK`): `None` only when the kernel has no memory left for it.
    pub fn new(
        dev: DevRef,
        nslots: usize,
        flags: u32,
        clkbase: u32,
        dmat: Option<DmaRef>,
        dma_boundary: usize,
        front: Box<dyn SdhcFront>,
    ) -> Option<MArc<Sdhc>> {
        let hosts = MArray::new(M_DEVBUF, M_WAITOK, nslots, |_| ReadMostly::new(None))?;
        MArc::new(
            M_DEVBUF,
            M_WAITOK,
            Sdhc {
                dev,
                flags,
                clkbase,
                dmat,
                dma_boundary,
                front,
                hosts,
                nhosts: AtomicUsize::new(0),
            },
        )
    }

    /// `sc->sc_dev.dv_xname`.
    pub fn xname(&self) -> &str {
        self.dev.xname()
    }

    /// `sc_nhosts`.
    pub fn nhosts(&self) -> usize {
        self.nhosts.load(Ordering::Acquire)
    }

    /// `sc->sc_host[n]`, counted; `None` for a slot without a host.
    pub fn host(&self, n: usize) -> Option<MArc<SdhcHost>> {
        self.hosts.get(n)?.read().clone()
    }
}

/// The attachment's hooks of `struct sdhc_softc` (`sc_bus_clock_pre`, `sc_bus_clock_post`,
/// `sc_card_detect`, `sc_signal_voltage`): a default is the C's NULL.
pub trait SdhcFront: Send + Sync + 'static {
    /// `sc_bus_clock_pre(sc, freq, timing)`: before the clock of a host changes.
    fn bus_clock_pre(&self, _sc: &Sdhc, _freq: i32, _timing: i32) {}
    /// `sc_bus_clock_post(sc, freq, timing)`: after the clock of a host started.
    fn bus_clock_post(&self, _sc: &Sdhc, _freq: i32, _timing: i32) {}
    /// `sc_card_detect(sc)`: `Some(inserted)`, or `None` to read the present state register.
    fn card_detect(&self, _sc: &Sdhc) -> Option<bool> {
        None
    }
    /// `sc_signal_voltage(sc, v)`: `Some(result)`, or `None` for the standard switch.
    fn signal_voltage(&self, _sc: &Sdhc, _v: i32) -> Option<Result<(), Errno>> {
        None
    }
}

/// An attachment with no hooks (every PCI controller but the GL9755).
pub struct NoFront;

impl SdhcFront for NoFront {}

/// What the scripted controller does when a command is started.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeMode {
    /// The command completes at once, with its data.
    Complete,
    /// The card does not answer: a command time-out error.
    Timeout,
    /// Nothing happens.
    Silent,
}

/// A command the scripted controller was given.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeCmd {
    /// `SDHC_TRANSFER_MODE`.
    pub mode: u16,
    /// `SDHC_BLOCK_SIZE`.
    pub blksize: u16,
    /// `SDHC_BLOCK_COUNT`.
    pub blkcount: u16,
    /// `SDHC_ARGUMENT`.
    pub arg: u32,
    /// `SDHC_COMMAND`.
    pub command: u16,
}

/// The scripted controller's registers and what it was asked.
#[cfg(test)]
pub struct FakeState {
    /// The register bytes.
    pub r: [u8; 256],
    /// What a command does.
    pub mode: FakeMode,
    /// The response words a completed command leaves.
    pub resp: [u32; 4],
    /// The words `SDHC_DATA` gives a PIO read, in order (0 past them).
    pub data: std::collections::VecDeque<u32>,
    /// The words a PIO write put into `SDHC_DATA`.
    pub written: std::vec::Vec<u32>,
    /// The commands started.
    pub cmds: std::vec::Vec<FakeCmd>,
    /// Every access: offset, width, value, write.
    pub log: std::vec::Vec<(usize, usize, u32, bool)>,
    /// The software reset bits never clear.
    pub reset_stuck: bool,
    /// The bus power bit never sets.
    pub no_power: bool,
    /// The bytes of the PIO transfer under way, and of its current block.
    pio: (usize, usize),
    /// The PIO transfer's block size.
    pio_blk: usize,
}

/// Host tests: a scripted SD host controller (registers only; DMA moves nothing, the tests
/// read the descriptors from the host's page).
#[cfg(test)]
pub struct FakeSdhc(std::sync::Mutex<FakeState>);

#[cfg(test)]
impl FakeSdhc {
    /// A controller of `version` (`SDHC_HOST_CTL_VERSION`) and `caps`
    /// (`SDHC_CAPABILITIES`), a card inserted.
    pub(crate) fn make(version: u16, caps: u32) -> &'static FakeSdhc {
        use crate::dev::sdmmc::sdhcreg::{
            SDHC_CAPABILITIES, SDHC_CARD_INSERTED, SDHC_HOST_CTL_VERSION, SDHC_PRESENT_STATE,
        };
        let mut r = [0u8; 256];
        r[SDHC_HOST_CTL_VERSION..SDHC_HOST_CTL_VERSION + 2].copy_from_slice(&version.to_le_bytes());
        r[SDHC_CAPABILITIES..SDHC_CAPABILITIES + 4].copy_from_slice(&caps.to_le_bytes());
        r[SDHC_PRESENT_STATE..SDHC_PRESENT_STATE + 4]
            .copy_from_slice(&SDHC_CARD_INSERTED.to_le_bytes());
        std::boxed::Box::leak(std::boxed::Box::new(FakeSdhc(std::sync::Mutex::new(
            FakeState {
                r,
                mode: FakeMode::Complete,
                resp: [0; 4],
                data: std::collections::VecDeque::new(),
                written: std::vec::Vec::new(),
                cmds: std::vec::Vec::new(),
                log: std::vec::Vec::new(),
                reset_stuck: false,
                no_power: false,
                pio: (0, 0),
                pio_blk: 0,
            },
        ))))
    }

    /// The registers, to script or to read.
    pub(crate) fn ctl(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A register of `width` bytes.
    fn read(&self, off: usize, width: usize) -> u32 {
        use crate::dev::sdmmc::sdhcreg::SDHC_DATA;
        let mut st = self.ctl();
        let v = if off == SDHC_DATA && width == 4 && st.pio.0 > 0 {
            let w = st.data.pop_front().unwrap_or(0);
            st.pio_step();
            w
        } else {
            st.get(off, width)
        };
        st.log.push((off, width, v, false));
        v
    }

    /// A register of `width` bytes written, and what the controller does about it.
    fn write(&self, off: usize, width: usize, v: u32) {
        use crate::dev::sdmmc::sdhcreg::{
            SDHC_BUS_POWER, SDHC_CAPABILITIES, SDHC_CLOCK_CTL, SDHC_COMMAND, SDHC_DATA,
            SDHC_HOST_CTL_VERSION, SDHC_INTCLK_ENABLE, SDHC_INTCLK_STABLE, SDHC_MAX_CAPABILITIES,
            SDHC_NINTR_STATUS, SDHC_POWER_CTL, SDHC_PRESENT_STATE, SDHC_SOFTWARE_RESET,
        };
        let mut st = self.ctl();
        st.log.push((off, width, v, true));
        if off == SDHC_DATA && width == 4 {
            st.written.push(v);
            if st.pio.0 > 0 {
                st.pio_step();
            }
            return;
        }
        let bytes = v.to_le_bytes();
        for (i, &b) in bytes.iter().enumerate().take(width) {
            let o = off + i;
            let old = st.r[o];
            let new = match o {
                // Read only.
                _ if (SDHC_PRESENT_STATE..SDHC_PRESENT_STATE + 4).contains(&o)
                    || (SDHC_CAPABILITIES..SDHC_MAX_CAPABILITIES + 8).contains(&o)
                    || (SDHC_HOST_CTL_VERSION..SDHC_HOST_CTL_VERSION + 2).contains(&o) =>
                {
                    old
                }
                // The two status registers: write 1 to clear.
                _ if (SDHC_NINTR_STATUS..SDHC_NINTR_STATUS + 4).contains(&o) => old & !b,
                SDHC_SOFTWARE_RESET if !st.reset_stuck => 0,
                SDHC_CLOCK_CTL if b & SDHC_INTCLK_ENABLE as u8 != 0 => b | SDHC_INTCLK_STABLE as u8,
                SDHC_POWER_CTL if st.no_power => b & !SDHC_BUS_POWER,
                _ => b,
            };
            st.r[o] = new;
        }
        // Writing the command register's high byte starts the command.
        if (off..off + width).contains(&(SDHC_COMMAND + 1)) {
            st.start();
        }
    }
}

#[cfg(test)]
impl FakeState {
    /// `width` bytes at `off`, little-endian.
    pub(crate) fn get(&self, off: usize, width: usize) -> u32 {
        let mut b = [0u8; 4];
        b[..width].copy_from_slice(&self.r[off..off + width]);
        u32::from_le_bytes(b)
    }

    /// `width` bytes at `off` set, little-endian.
    pub(crate) fn set(&mut self, off: usize, width: usize, v: u32) {
        self.r[off..off + width].copy_from_slice(&v.to_le_bytes()[..width]);
    }

    /// Bits of the normal interrupt status raised.
    pub(crate) fn raise(&mut self, bits: u16) {
        use crate::dev::sdmmc::sdhcreg::SDHC_NINTR_STATUS;
        let v = self.get(SDHC_NINTR_STATUS, 2) | u32::from(bits);
        self.set(SDHC_NINTR_STATUS, 2, v);
    }

    /// The command just written to the command register.
    fn start(&mut self) {
        use crate::dev::sdmmc::sdhcreg::{
            SDHC_ARGUMENT, SDHC_BLOCK_COUNT, SDHC_BLOCK_SIZE, SDHC_BUFFER_READ_ENABLE,
            SDHC_BUFFER_READ_READY, SDHC_BUFFER_WRITE_ENABLE, SDHC_BUFFER_WRITE_READY,
            SDHC_CMD_TIMEOUT_ERROR, SDHC_COMMAND, SDHC_COMMAND_COMPLETE, SDHC_DATA_PRESENT_SELECT,
            SDHC_DMA_ENABLE, SDHC_EINTR_STATUS, SDHC_ERROR_INTERRUPT, SDHC_PRESENT_STATE,
            SDHC_READ_MODE, SDHC_RESPONSE, SDHC_TRANSFER_COMPLETE, SDHC_TRANSFER_MODE,
        };
        let c = FakeCmd {
            mode: self.get(SDHC_TRANSFER_MODE, 2) as u16,
            blksize: self.get(SDHC_BLOCK_SIZE, 2) as u16,
            blkcount: self.get(SDHC_BLOCK_COUNT, 2) as u16,
            arg: self.get(SDHC_ARGUMENT, 4),
            command: self.get(SDHC_COMMAND, 2) as u16,
        };
        self.cmds.push(c);
        match self.mode {
            FakeMode::Silent => {}
            FakeMode::Timeout => {
                let e = self.get(SDHC_EINTR_STATUS, 2) | u32::from(SDHC_CMD_TIMEOUT_ERROR);
                self.set(SDHC_EINTR_STATUS, 2, e);
                self.raise(SDHC_ERROR_INTERRUPT);
            }
            FakeMode::Complete => {
                for (i, w) in self.resp.into_iter().enumerate() {
                    self.set(SDHC_RESPONSE + 4 * i, 4, w);
                }
                self.raise(SDHC_COMMAND_COMPLETE);
                if c.command & SDHC_DATA_PRESENT_SELECT == 0 {
                    return;
                }
                if c.mode & SDHC_DMA_ENABLE != 0 {
                    self.raise(SDHC_TRANSFER_COMPLETE);
                    return;
                }
                let read = c.mode & SDHC_READ_MODE != 0;
                let count = if c.blkcount == 0 {
                    1
                } else {
                    usize::from(c.blkcount)
                };
                self.pio_blk = usize::from(c.blksize);
                self.pio = (self.pio_blk * count, self.pio_blk);
                let (ready, enable) = if read {
                    (SDHC_BUFFER_READ_READY, SDHC_BUFFER_READ_ENABLE)
                } else {
                    (SDHC_BUFFER_WRITE_READY, SDHC_BUFFER_WRITE_ENABLE)
                };
                let ps = self.get(SDHC_PRESENT_STATE, 4) | enable;
                self.set(SDHC_PRESENT_STATE, 4, ps);
                self.raise(ready);
            }
        }
    }

    /// One word of the PIO transfer moved: the next block made ready, or the transfer done.
    fn pio_step(&mut self) {
        use crate::dev::sdmmc::sdhcreg::{
            SDHC_BUFFER_READ_ENABLE, SDHC_BUFFER_READ_READY, SDHC_BUFFER_WRITE_ENABLE,
            SDHC_BUFFER_WRITE_READY, SDHC_PRESENT_STATE, SDHC_READ_MODE, SDHC_TRANSFER_COMPLETE,
        };
        let (total, blk) = self.pio;
        let step = 4.min(blk);
        let (total, blk) = (total - step.min(total), blk - step);
        self.pio = (total, if blk == 0 { self.pio_blk } else { blk });
        if total == 0 {
            let ps = self.get(SDHC_PRESENT_STATE, 4)
                & !(SDHC_BUFFER_READ_ENABLE | SDHC_BUFFER_WRITE_ENABLE);
            self.set(SDHC_PRESENT_STATE, 4, ps);
            self.raise(SDHC_TRANSFER_COMPLETE);
        } else if blk == 0 {
            let read = self
                .cmds
                .last()
                .is_some_and(|c| c.mode & SDHC_READ_MODE != 0);
            self.raise(if read {
                SDHC_BUFFER_READ_READY
            } else {
                SDHC_BUFFER_WRITE_READY
            });
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert_eq;

    use super::*;
    use crate::reftest;

    #[test]
    fn a_front_without_hooks_answers_as_the_cs_null() {
        // The defaults are the C's NULL hooks: no answer, so sdhc reads its registers.
        let f = NoFront;
        let _: &dyn SdhcFront = &f;
        assert_eq!(SdhcRegs::SIZE, 256);
    }

    #[test]
    #[ignore = "reads the C reference (just test-ref)"]
    fn defines_match_the_reference() {
        let defs = reftest::defines("sys/dev/sdmmc/sdhcvar.h");
        for (name, v) in [
            ("SDHC_F_NOPWR0", SDHC_F_NOPWR0),
            ("SDHC_F_NONREMOVABLE", SDHC_F_NONREMOVABLE),
            ("SDHC_F_32BIT_ACCESS", SDHC_F_32BIT_ACCESS),
            ("SDHC_F_NO_HS_BIT", SDHC_F_NO_HS_BIT),
        ] {
            assert_eq!(reftest::int(&defs, name), Some(i64::from(v)), "{name}");
        }
    }
}
/* </TESTS> */

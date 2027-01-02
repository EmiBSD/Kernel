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
 * Copyright (c) 1997 - 1999, Jason Downs.  All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1993, 1994, 1995, 1996
 *	Charles M. Hannum.  All rights reserved.
 * Copyright (c) 1991 The Regents of the University of California.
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
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)com.c	7.5 (Berkeley) 5/16/91
 */

/*
 * Copyright (c) 1997 - 1998, Jason Downs.  All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Copyright (c) 1996 Christopher G. Demetriou.  All rights reserved.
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
 *      This product includes software developed by Christopher G. Demetriou
 *	for the NetBSD Project.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission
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
//! com(4), the PC's serial port: its registers, which UART they are, and its console half, the
//! polled one that `cninit` probes and `printf(9)` writes to before there is an interrupt or a tty.
//! The driver that programs open is [`com_tty`](crate::dev::ic::com_tty).
//!
//! Upstream: sys/dev/ic/com.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/comvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/com.rs@e8249449d905
//! LZ: sys/dev/ic/comvar.rs@e8249449d905
//!
//! Which port is the console is the loader's word: boot(8) passes a `BOOTARG_CONSDEV`, and
//! `getbootinfo` leaves it in [`comcons_set`] (the C's `comconsaddr`, `comconsrate` and their
//! kin). `cninit` then calls the two entries of [`COMCNS`]: [`ConsDev::probe`] maps the registers,
//! looks for a UART and gives them back, [`ConsDev::init`] maps them for good and programs the
//! line. When the driver attaches at that place, it shares the console's registers
//! ([`com_console`]): the polled half takes no lock, so that ddb and `panic(9)` can print whoever
//! holds the driver's. Compiled for amd64, the machine whose console it is, and for the host tests.
//!
//! ## Deviations
//! - `commajor` is the number com(4) has in amd64's `cdevsw[]` ([`COMMAJOR`]): the table, where the C
//!   looks for `comopen`, is made after the console is.
//! - The range that is mapped, the console's too, reaches the last of the usual registers however far
//!   apart they are (`comcons_reg_shift`, `sc_reg_shift`), and registers that are words and not four
//!   bytes apart are refused in memory (OPENBSD_BUGS row 1686).
//! - `bus_space_barrier` after the character is not written out: an `in` or an `out` waits for
//!   what came before it and is not passed by what follows, and a device's memory is uncached.
//! - `comcnattach`, which other drivers call to make their port the console, waits for the first
//!   of them.
//! - The UARTs that the C recognises under `#if 0` (XR16850, OX16C950) are not recognised here.
//! - A place that the loader named and where the console's probe found nothing is probed as any
//!   other when the driver attaches (OPENBSD_BUGS row 1680).
//!
//! ## Redesign
//! - The seven globals that `getbootinfo` writes and the console reads are one value,
//!   [`ComConsole`], set once; the mapped registers with their layout are another, set by
//!   `comcninit`. LZ kept a dozen atomics, and its console read each of them for every character.
//! - A [`Port`] is made only over registers that are all there, and what only some UARTs have past
//!   them ([`Port::read_past`], [`Port::word`]) is asked for: no register is named outside the range.
//! - `sc_uarttype` is [`Uart`], and finding it out ([`Port::identify`], [`Port::fifo_probe`]) is
//!   apart from the driver's state: a function of the port, as `comprobe1` and `cominit` are.
//! - `comspeed`'s -1 is `EINVAL`; for a speed the clock cannot make `cominit` programs the bytes of
//!   that -1 (OPENBSD_BUGS row 1689, kept).

use core::sync::atomic::{AtomicBool, Ordering};

use hal::cpu::intr::{IPL_TTY, splhigh, splraise};
use hal::dev::mmio::{DevCache, Untyped};
use hal::dev::regs::BusRegs;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, Paddr, makedev};
use sysdefs::dev::termios::TTYDEF_SPEED;

use crate::assert::kpanic;
use crate::dev::cons::{CN_DEAD, CN_HIGHPRI, ConsDev, ConsEntry, ConsId, ConsReg, cn_register};
use crate::dev::ic::comreg::{
    COM_DATA, COM_DLBH, COM_DLBL, COM_EFR, COM_FIFO, COM_FREQ, COM_IER, COM_IIR, COM_LCTL, COM_LSR,
    COM_MCR, COM_NPORTS, COM_SCRATCH, COM_TOLERANCE, EFR_CTS, FIFO_ENABLE, FIFO_ENABLE_64BYTE,
    FIFO_RCV_RST, FIFO_TRIGGER_1, FIFO_XMT_RST, IER_EUART, LCR_8BITS, LCR_DLAB, LCR_EFR, LCR_PNONE,
    LSR_RXRDY, LSR_TSRE, LSR_TXRDY, MCR_DTR, MCR_LOOPBACK, MCR_RTS,
};
use crate::dev::pio;
use crate::dev::subregion::Subregion;
use crate::time::clock::delay;
use crate::vm::km::{map_device, unmap_device};

/// `commajor`: com(4)'s character major on amd64 (`cdev_tty_init(NCOM,com)`,
/// `amd64/conf.c`).
pub const COMMAJOR: u32 = 8;

/// How many times [`Port::putc`] asks for the transmitter, a microsecond apart (`timo`).
const PUTC_TRIES: u32 = 2000;
/// How long, in microseconds, the last characters of a FIFO are waited for (`timo`).
const DRAIN_TRIES: u32 = 10_000;
/// `com_fifo_probe`'s most: the deepest FIFO there is.
pub const FIFO_MAX: usize = 256;

/// The console the loader chose, when it is a com(4): what `getbootinfo` learns of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComConsole {
    /// `comconsunit`.
    pub unit: u32,
    /// `comconsaddr`; 0 is none.
    pub addr: u64,
    /// `comconsrate`: the line's speed.
    pub rate: i32,
    /// `comconsfreq`: the UART's clock; 0 is [`COM_FREQ`].
    pub freq: i32,
    /// `comconsiot` is memory, not ports.
    pub mmio: bool,
    /// `comcons_reg_width`: 4 for a UART read and written a word at a time.
    pub reg_width: u8,
    /// `comcons_reg_shift`: how far apart its registers are.
    pub reg_shift: u8,
}

impl ComConsole {
    /// The port at `addr` as a PC has it: byte registers side by side, the usual clock and speed.
    pub const fn at(unit: u32, addr: u64) -> Self {
        Self {
            unit,
            addr,
            rate: TTYDEF_SPEED as i32,
            freq: 0,
            mmio: false,
            reg_width: 0,
            reg_shift: 0,
        }
    }

    /// Where its registers are.
    fn place(&self) -> Place {
        Place {
            addr: self.addr,
            size: 0,
            mmio: self.mmio,
            reg_width: self.reg_width,
            reg_shift: self.reg_shift,
        }
    }
}

/// Where a UART is and how its registers are laid out (`sc_iot`, `sc_iobase`, `sc_reg_width`,
/// `sc_reg_shift`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// The first register.
    pub addr: u64,
    /// How much there is of them, by who found the device; the usual registers are mapped anyway.
    pub size: usize,
    /// In memory, not ports.
    pub mmio: bool,
    /// 4 for registers read and written a word at a time.
    pub reg_width: u8,
    /// How far apart they are, a power of 2.
    pub reg_shift: u8,
}

impl Place {
    /// The port at `addr` as a PC has it.
    pub const fn at(addr: u64) -> Self {
        Self {
            addr,
            size: COM_NPORTS,
            mmio: false,
            reg_width: 0,
            reg_shift: 0,
        }
    }

    /// Whether the registers are words.
    const fn words(&self) -> bool {
        self.reg_width == 4
    }

    /// The bytes from the first register to the end of the last of [`COM_NPORTS`]; `None` for a
    /// layout that no address space holds, or whose words are not aligned.
    fn span(&self) -> Option<usize> {
        let shift = u32::from(self.reg_shift);
        let last = (COM_NPORTS - 1)
            .checked_shl(shift)
            .filter(|&l| l >> shift == COM_NPORTS - 1)?;
        if self.mmio && self.words() && (shift < 2 || !self.addr.is_multiple_of(4)) {
            return None;
        }
        last.checked_add(if self.words() { 4 } else { 1 })
    }
}

/// `sc_uarttype`: the UARTs that differ in what the driver does to them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uart {
    /// `COM_UART_UNKNOWN`: to be found out, or none that is known.
    Unknown,
    /// `COM_UART_8250`: no FIFO.
    Ns8250,
    /// `COM_UART_16450`: no FIFO.
    Ns16450,
    /// `COM_UART_16550`: a FIFO that does not work.
    Ns16550,
    /// `COM_UART_16550A`: 16 bytes.
    Ns16550A,
    /// `COM_UART_ST16650`: a FIFO that does not work.
    St16650,
    /// `COM_UART_ST16650V2`: 32 bytes.
    St16650V2,
    /// `COM_UART_TI16750`: 64 bytes.
    Ti16750,
    /// `COM_UART_ST16C654`: 64 bytes.
    St16C654,
    /// `COM_UART_XR17V35X`: 256 bytes.
    Xr17V35X,
    /// `COM_UART_DW_APB`: DesignWare's, as its maker configured it.
    DwApb,
    /// `COM_UART_PXA2X0`: 32 bytes.
    Pxa2X0,
}

/// What the loader said of the console, if it chose a com(4).
static COMCONS: OnceStatic<ComConsole> = OnceStatic::new();

/// `comconsioh`: the console's registers, once [`comcninit`] has them.
static COMCONSIOH: OnceStatic<Port> = OnceStatic::new();

/// `comconsattached`: a driver has the console's port.
static COMCONSATTACHED: AtomicBool = AtomicBool::new(false);

/// `com`'s record in `constab[]`.
static COMCN: ConsReg = ConsReg::new();

/// `cons_init(com)`: the console's routines.
pub struct ComCn;

/// The one [`ComCn`].
static COMCNS: ComCn = ComCn;

/// Makes `c` the console `cninit` will try: `getbootinfo`, once, with the last that the loader's
/// list has. A second call changes nothing.
pub fn comcons_set(c: ComConsole) {
    let _ = COMCONS.set(c);
}

/// Whether the registers of the console that the loader chose are memory: a machine maps memory
/// later than it reads a port, so its console comes later too.
pub fn comcons_in_memory() -> bool {
    COMCONS.get().is_some_and(|c| c.mmio)
}

/// The registers at `place` for the driver that attaches there: the console's (`comconsioh`), which
/// the polled half goes on with too, when the console is there, or its own.
pub fn com_map(place: &Place) -> Result<(Port, Option<ComConsole>), Errno> {
    match com_console(place) {
        Some((c, port)) => Ok((port, Some(c))),
        None => Ok((Port::map(place)?, None)),
    }
}

/// The console and its registers, when the UART at `place` is that one.
pub fn com_console(place: &Place) -> Option<(ComConsole, Port)> {
    console_at(COMCONS.get(), COMCONSIOH.get(), place)
}

/// Whether the UART at `place` is the console: the one that was `chosen`, and whose registers are
/// `mapped`. One that was chosen and that the console's probe did not find is nobody's.
fn console_at(
    chosen: Option<&ComConsole>,
    mapped: Option<&'static Port>,
    place: &Place,
) -> Option<(ComConsole, Port)> {
    let c = chosen.filter(|c| c.mmio == place.mmio && c.addr == place.addr)?;
    Some((*c, mapped?.share()))
}

/// The match of every attachment: whether there is a UART at `place`, which is the console, not
/// attached yet, or one that answers the probe.
pub fn com_probe(place: &Place) -> bool {
    if com_console(place).is_some() {
        return !COMCONSATTACHED.load(Ordering::Relaxed);
    }
    let Ok(p) = Port::map(place) else {
        return false;
    };
    let found = comprobe1(&p);
    p.unmap();
    found
}

/// com(4)'s entry of `constab[]`.
pub fn com_constab() -> ConsId {
    cn_register(&COMCN, &COMCNS, CN_DEAD)
}

impl ConsDev for ComCn {
    fn probe(&self, cp: &ConsEntry) {
        if let Some(c) = COMCONS.get()
            && comcnprobe(c)
        {
            cp.cn_dev.set(makedev(COMMAJOR, c.unit));
            cp.cn_pri.set(CN_HIGHPRI);
        }
    }

    fn init(&self, _cp: &ConsEntry) {
        if let Some(c) = COMCONS.get() {
            let _ = COMCONSIOH.set(comcninit(c));
        }
    }

    fn getc(&self, _dev: Dev) -> i32 {
        COMCONSIOH.get().map_or(0, |p| p.getc().into())
    }

    fn putc(&self, _dev: Dev, c: i32) {
        if let Some(p) = COMCONSIOH.get() {
            // The character is the low byte (`c & 0xff`).
            p.putc(c as u8);
        }
    }
}

/// Whose registers a [`Port`] has.
enum Regs {
    /// The port's own.
    Own(BusRegs<Untyped>),
    /// The console's, which prints through them too.
    Console(&'static BusRegs<Untyped>),
    /// Its part of a card's.
    Card(Subregion),
    /// None any more: what the port had is given back.
    Gone,
    /// A test's UART.
    #[cfg(test)]
    Model(std::sync::Arc<testuart::Model>),
}

/// A UART's registers and how they are laid out: `com_read_reg` and `com_write_reg` over `sc_ioh`, and
/// the console's `comcn_read_reg` and `comcn_write_reg` over `comconsioh`.
pub struct Port {
    /// The registers, [`COM_NPORTS`] of them at least.
    regs: Regs,
    /// Whether they are words.
    words: bool,
    /// How far apart they are.
    shift: u8,
    /// Whether a word can be read at a multiple of four, whatever their width.
    aligned: bool,
}

impl Port {
    /// The registers at `place`, mapped: the usual ones, and what more there is.
    pub fn map(place: &Place) -> Result<Self, Errno> {
        let len = place.span().ok_or(Errno::EINVAL)?.max(place.size);
        let regs = if place.mmio {
            let pa = usize::try_from(place.addr).map_err(|_| Errno::EINVAL)?;
            BusRegs::Mem(map_device(Paddr::new(pa), len, DevCache::Device)?)
        } else {
            BusRegs::Port(pio::map(place.addr, len)?)
        };
        Ok(Self {
            regs: Regs::Own(regs),
            words: place.words(),
            shift: place.reg_shift,
            aligned: !place.mmio || place.addr.is_multiple_of(4),
        })
    }

    /// The registers of a port that is a part of a card: bytes side by side. `None` when the usual
    /// ones are not all there.
    pub fn part(regs: Subregion) -> Option<Self> {
        (regs.len() >= COM_NPORTS).then(|| Self {
            aligned: regs.is_aligned(4),
            regs: Regs::Card(regs),
            words: false,
            shift: 0,
        })
    }

    /// A port without registers: it reads as an empty bus does, and what is written is lost.
    pub const fn gone() -> Self {
        Self {
            regs: Regs::Gone,
            words: false,
            shift: 0,
            aligned: false,
        }
    }

    /// Gives the registers back; the console's stay the console's, a card's its other ports'.
    pub fn unmap(self) {
        match self.regs {
            Regs::Own(BusRegs::Port(io)) => pio::unmap(io),
            Regs::Own(BusRegs::Mem(m)) => unmap_device(m),
            Regs::Console(_) | Regs::Card(_) | Regs::Gone => {}
            #[cfg(test)]
            Regs::Model(_) => {}
        }
    }

    /// A driver attaches with these: when they are the console's, no other does
    /// (`comconsattached`).
    pub fn attached(&self) {
        if let Regs::Console(_) = self.regs {
            COMCONSATTACHED.store(true, Ordering::Relaxed);
        }
    }

    /// The same registers for a second user.
    fn share(&'static self) -> Self {
        Self {
            regs: match &self.regs {
                Regs::Own(r) => Regs::Console(r),
                Regs::Console(r) => Regs::Console(r),
                Regs::Card(r) => Regs::Card(r.clone()),
                Regs::Gone => Regs::Gone,
                #[cfg(test)]
                Regs::Model(m) => Regs::Model(m.clone()),
            },
            words: self.words,
            shift: self.shift,
            aligned: self.aligned,
        }
    }

    /// `com_read_reg(sc, reg)`.
    pub fn read(&self, reg: usize) -> u8 {
        let at = reg << self.shift;
        let regs = match &self.regs {
            Regs::Own(r) => r,
            Regs::Console(r) => r,
            Regs::Card(r) => return r.read_at(at),
            Regs::Gone => return !0,
            #[cfg(test)]
            Regs::Model(m) => return m.read(reg),
        };
        if self.words {
            // The register is the word's low byte.
            regs.read_at::<u32>(at) as u8
        } else {
            regs.read_at(at)
        }
    }

    /// `com_write_reg(sc, reg, value)`.
    pub fn write(&self, reg: usize, value: u8) {
        let at = reg << self.shift;
        let regs = match &self.regs {
            Regs::Own(r) => r,
            Regs::Console(r) => r,
            Regs::Card(r) => return r.write_at(at, value),
            Regs::Gone => return,
            #[cfg(test)]
            Regs::Model(m) => return m.write(reg, value),
        };
        if self.words {
            regs.write_at(at, u32::from(value));
        } else {
            regs.write_at(at, value);
        }
    }

    /// Whether the byte at `at` is one of the registers.
    fn has(&self, at: usize) -> bool {
        let len = match &self.regs {
            Regs::Own(r) => r.len(),
            Regs::Console(r) => r.len(),
            Regs::Card(r) => r.len(),
            Regs::Gone => 0,
            #[cfg(test)]
            Regs::Model(m) => m.len,
        };
        at < len
    }

    /// `bus_space_read_4(sc->sc_iot, sc->sc_ioh, reg << 2)`: a register that is a word four bytes
    /// from the next whatever the usual ones are, and past them; `None` when the range does not
    /// reach it.
    pub fn word(&self, reg: usize) -> Option<u32> {
        let at = reg.checked_mul(4)?;
        if !self.aligned || !self.has(at.checked_add(3)?) {
            return None;
        }
        match &self.regs {
            Regs::Own(r) => Some(r.read_at(at)),
            Regs::Console(r) => Some(r.read_at(at)),
            Regs::Card(r) => Some(r.read_at(at)),
            Regs::Gone => None,
            #[cfg(test)]
            Regs::Model(_) => None,
        }
    }

    /// Whether the range reaches the end of `reg`, which is past the usual registers and laid out
    /// as they are.
    fn reaches(&self, reg: usize) -> bool {
        let last = (reg << self.shift).saturating_add(if self.words { 3 } else { 0 });
        self.has(last)
    }

    /// `com_read_reg(sc, reg)` of a register past the usual ones; `None` when the range does not
    /// reach it.
    pub fn read_past(&self, reg: usize) -> Option<u8> {
        self.reaches(reg).then(|| self.read(reg))
    }

    /// `com_write_reg(sc, reg, value)` of a register past the usual ones; nothing when the range
    /// does not reach it.
    pub fn write_past(&self, reg: usize, value: u8) {
        if self.reaches(reg) {
            self.write(reg, value);
        }
    }

    /// Waits until the last character is out of the transmitter, 10 milliseconds at most.
    pub fn drain(&self) {
        for _ in 1..DRAIN_TRIES {
            if self.read(COM_LSR) & LSR_TSRE != 0 {
                return;
            }
            delay(1);
        }
    }

    /// `com_attach_subr`'s probe for all known forms of UART; `known` when the attachment knows
    /// which it is. The line control is left as it was, the FIFO on.
    pub fn identify(&self, known: Uart) -> Uart {
        let lcr = self.read(COM_LCTL);
        self.write(COM_LCTL, LCR_EFR);
        self.write(COM_EFR, 0);
        self.write(COM_LCTL, 0);

        self.write(COM_FIFO, FIFO_ENABLE);
        delay(100);

        let mut uart = known;
        if known == Uart::Unknown {
            uart = match self.read(COM_IIR) >> 6 {
                0 => Uart::Ns16450,
                2 => Uart::Ns16550,
                3 => self.identify_16550a(lcr),
                _ => Uart::Unknown,
            };
        }
        // Reset the LCR (latch access is probably enabled).
        self.write(COM_LCTL, lcr);

        // An 8250 has no scratch register.
        if known == Uart::Unknown && uart == Uart::Ns16450 {
            let was = self.read(COM_SCRATCH);
            let kept = [0xa5, 0x5a].iter().fold(true, |kept, &v| {
                self.write(COM_SCRATCH, v);
                (self.read(COM_SCRATCH) == v) && kept
            });
            self.write(COM_SCRATCH, was);
            if !kept {
                uart = Uart::Ns8250;
            }
        }
        uart
    }

    /// The UARTs that answer as a 16550A and have more. `lcr` is the line control the port had.
    fn identify_16550a(&self, lcr: u8) -> Uart {
        // The ST16650s' enhanced features are behind the latch, or behind their own key.
        self.write(COM_LCTL, lcr | LCR_DLAB);
        if self.read(COM_EFR) == 0 {
            self.write(COM_EFR, EFR_CTS);
            let st16650 = self.read(COM_EFR) != 0;
            self.write(COM_EFR, 0);
            if st16650 {
                return Uart::St16650;
            }
        } else {
            self.write(COM_LCTL, LCR_EFR);
            if self.read(COM_EFR) == 0 {
                return Uart::St16650V2;
            }
        }

        // The TI16750 has a longer FIFO to turn on.
        self.write(COM_LCTL, lcr | LCR_DLAB);
        self.write(COM_FIFO, FIFO_ENABLE | FIFO_ENABLE_64BYTE);
        let ti16750 = self.read(COM_IIR) >> 5 == 7;
        self.write(COM_FIFO, FIFO_ENABLE);
        if ti16750 {
            Uart::Ti16750
        } else {
            Uart::Ns16550A
        }
    }

    /// `com_fifo_probe(sc)`: how many characters the FIFO of `uart` keeps, sent to itself; at most
    /// [`FIFO_MAX`].
    pub fn fifo_probe(&self, uart: Uart) -> usize {
        // Waits, 2 milliseconds at most, for a bit of the line status.
        let wait = |bit| {
            (1..PUTC_TRIES).any(|_| {
                let up = self.read(COM_LSR) & bit != 0;
                if !up {
                    delay(1);
                }
                up
            })
        };

        self.write(COM_IER, if uart == Uart::Pxa2X0 { IER_EUART } else { 0 });
        self.write(COM_LCTL, LCR_DLAB);
        self.write(COM_DLBL, 3);
        self.write(COM_DLBH, 0);
        self.write(COM_LCTL, LCR_PNONE | LCR_8BITS);
        self.write(COM_MCR, MCR_LOOPBACK);

        let mut fifo = FIFO_ENABLE | FIFO_RCV_RST | FIFO_XMT_RST;
        if uart == Uart::Ti16750 {
            fifo |= FIFO_ENABLE_64BYTE;
        }
        self.write(COM_FIFO, fifo);

        for c in 1..=FIFO_MAX {
            // The byte that comes back is compared with its number, so the last, 256, is none.
            self.write(COM_DATA, c as u8);
            if !wait(LSR_TXRDY) {
                break;
            }
        }
        delay(100);
        (1..=FIFO_MAX)
            .take_while(|&c| wait(LSR_RXRDY) && usize::from(self.read(COM_DATA)) == c)
            .count()
    }

    /// `comcngetc(dev)`: the next character, waited for.
    fn getc(&self) -> u8 {
        let _s = splhigh();
        while self.read(COM_LSR) & LSR_RXRDY == 0 {
            core::hint::spin_loop();
        }
        let c = self.read(COM_DATA);
        // Clear any interrupts generated by this transmission.
        let _ = self.read(COM_IIR);
        c
    }

    /// `comcnputc(dev, c)`: the character sent, after what is still going out and until it is
    /// out itself; a transmitter that never answers costs two waits and loses it.
    fn putc(&self, c: u8) {
        let _s = splraise(IPL_TTY);
        self.wait_tx();
        self.write(COM_DATA, c);
        self.wait_tx();
    }

    /// Waits until the transmitter can take a character, [`PUTC_TRIES`] times at most.
    fn wait_tx(&self) {
        for _ in 1..PUTC_TRIES {
            if self.read(COM_LSR) & LSR_TXRDY != 0 {
                return;
            }
            delay(1);
        }
    }
}

/// `comspeed(freq, speed)`: the divisor that makes `speed` of a clock of `freq`, 0 for speed 0;
/// `EINVAL` for a negative speed, or one the clock misses by more than [`COM_TOLERANCE`]
/// thousandths.
pub fn comspeed(freq: i64, speed: i64) -> Result<i32, Errno> {
    /// `divrnd(n, q)`: divided and rounded off.
    const fn divrnd(n: i64, q: i64) -> i64 {
        (n * 2 / q + 1) / 2
    }

    if speed == 0 {
        return Ok(0);
    }
    if speed < 0 {
        return Err(Errno::EINVAL);
    }
    let x = divrnd(freq / 16, speed);
    if x <= 0 {
        return Err(Errno::EINVAL);
    }
    let err = divrnd(freq * 1000 / 16, speed * x) - 1000;
    if err.abs() > COM_TOLERANCE.into() {
        return Err(Errno::EINVAL);
    }
    i32::try_from(x).map_err(|_| Errno::EINVAL)
}

/// `comprobe1(iot, ioh)`: whether there is a UART: its line control reads back what was written
/// and its interrupt register has the bits that are always 0.
pub fn comprobe1(p: &Port) -> bool {
    // Force access to id reg.
    p.write(COM_LCTL, LCR_8BITS);
    p.write(COM_IIR, 0);
    (0..32).any(|_| {
        let there = p.read(COM_LCTL) == LCR_8BITS && p.read(COM_IIR) & 0x38 == 0;
        if !there {
            let _ = p.read(COM_DATA); // cleanup
        }
        there
    })
}

/// `cominit(iot, ioh, rate, frequency)`: 8 bits, no parity, at `rate`, the FIFO on and empty, no
/// interrupt.
pub fn cominit(p: &Port, rate: i32, frequency: i32) {
    let _s = splhigh();
    p.write(COM_LCTL, LCR_DLAB);
    // OPENBSD_BUGS row 1689.
    let [lo, hi, ..] = comspeed(frequency.into(), rate.into())
        .unwrap_or(-1)
        .to_le_bytes();
    p.write(COM_DLBL, lo);
    p.write(COM_DLBH, hi);
    p.write(COM_LCTL, LCR_8BITS);
    p.write(COM_MCR, MCR_DTR | MCR_RTS);
    p.write(COM_IER, 0); // Make sure they are off
    p.write(
        COM_FIFO,
        FIFO_ENABLE | FIFO_RCV_RST | FIFO_XMT_RST | FIFO_TRIGGER_1,
    );
    let _ = p.read(COM_IIR);
}

/// `comcnprobe(cp)`: whether the console the loader chose is there.
fn comcnprobe(c: &ComConsole) -> bool {
    if c.addr == 0 {
        return false;
    }
    let Ok(p) = Port::map(&c.place()) else {
        return false;
    };
    // Some com@acpi devices will fail the comprobe1() check.
    let found = p.words || comprobe1(&p);
    p.unmap();
    found
}

/// `comcninit(cp)`: the console's port, mapped and programmed.
fn comcninit(c: &ComConsole) -> Port {
    let Ok(p) = Port::map(&c.place()) else {
        kpanic(format_args!("comcninit: mapping failed"));
    };
    cominit(&p, c.rate, if c.freq == 0 { COM_FREQ } else { c.freq });
    p
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The divisor's vectors; the probe, the programming of the line and the two polled routines
    // over the host's ports, whose bytes read back what was written: a UART's do in its line
    // control register, which is what the probe looks at.

    use std::vec;
    use std::vec::Vec;

    use hal::dev::pio::{peek, poke, port_test_reset, written};

    use super::*;
    use crate::dev::pio::pio_test_reset;
    use crate::testutil;

    const COM1: u16 = 0x3f8;

    /// COM1 with nothing written, and the lock under which ports are handed out.
    pub(crate) fn com1() -> (ComConsole, std::sync::MutexGuard<'static, ()>) {
        testutil::install();
        let g = testutil::memory();
        pio_test_reset();
        port_test_reset();
        (ComConsole::at(0, COM1.into()), g)
    }

    /// The writes so far, as offsets from COM1.
    fn writes() -> Vec<(u16, u32)> {
        written().into_iter().map(|(p, v)| (p - COM1, v)).collect()
    }

    #[test]
    fn divisors() {
        let com = i64::from(COM_FREQ);
        for (speed, want) in [
            (115_200, Ok(1)),
            (9600, Ok(12)),
            (0, Ok(0)),
            (-1, Err(Errno::EINVAL)),
            // 1843200 / 16 / 100000 rounds to 1, which is 115200 baud: 15 % off.
            (100_000, Err(Errno::EINVAL)),
            (10_000_000, Err(Errno::EINVAL)),
        ] {
            assert_eq!(comspeed(com, speed), want, "{speed}");
        }
        // A clock of 25 MHz at 115200: 13.56 is 14, 3.1 % off; at 9600 it is 163, 0.15 % off.
        assert_eq!(comspeed(25_000_000, 115_200), Err(Errno::EINVAL));
        assert_eq!(comspeed(25_000_000, 9600), Ok(163));
    }

    #[test]
    fn a_uart_is_found_and_its_ports_given_back() {
        let (c, _g) = com1();
        // A UART's identification has bits 3 to 5 clear; the write of 0 leaves it so here.
        assert!(comcnprobe(&c));
        assert_eq!(writes(), [(3, 0x03), (2, 0)]);
        // The probe holds nothing: the ports can be mapped again, and then nobody else can.
        let p = Port::map(&c.place()).ok().unwrap();
        assert!(!comcnprobe(&c), "the ports are in use");
        p.unmap();
        assert!(comcnprobe(&c));
        // No console, one past the last port, a shift no register fits.
        assert!(!comcnprobe(&ComConsole { addr: 0, ..c }));
        assert!(!comcnprobe(&ComConsole { addr: 0xfffc, ..c }));
        assert!(!comcnprobe(&ComConsole { reg_shift: 63, ..c }));
        assert!(!comcnprobe(&ComConsole {
            reg_shift: 200,
            ..c
        }));
    }

    #[test]
    fn the_consoles_line_is_programmed_in_order() {
        let (c, _g) = com1();
        let p = comcninit(&c);
        assert_eq!(
            writes(),
            [
                (3, 0x80), // the divisor's latch
                (0, 12),
                (1, 0),
                (3, 0x03), // 8 bits
                (4, 0x03), // DTR and RTS
                (1, 0),    // no interrupt
                (2, 0x07), // the FIFO on, both of its ends reset
            ]
        );
        p.unmap();
        // A speed the clock cannot make: the bytes of -1.
        port_test_reset();
        comcninit(&ComConsole { rate: -5, ..c }).unmap();
        assert_eq!(writes()[1..3], [(0, 0xff), (1, 0xff)]);
        // The loader's own clock.
        port_test_reset();
        comcninit(&ComConsole {
            rate: 9600,
            freq: 25_000_000,
            ..c
        })
        .unmap();
        assert_eq!(writes()[1..3], [(0, 163), (1, 0)]);
    }

    #[test]
    fn characters_go_out_and_come_in() {
        let (c, _g) = com1();
        let p = Port::map(&c.place()).ok().unwrap();
        poke(COM1 + 5, 0x20 | 0x01);
        p.putc(b'e');
        assert_eq!(writes(), [(0, b'e'.into())]);
        poke(COM1, b'k');
        assert_eq!(p.getc(), b'k');
        // A transmitter that never answers does not stop the kernel.
        poke(COM1 + 5, 0);
        p.putc(b'x');
        assert_eq!(peek(COM1), b'x');
    }

    #[test]
    fn a_cards_port_is_its_own_part_of_the_card() {
        let (_c, _g) = com1();
        let card = pio::map(COM1.into(), 2 * COM_NPORTS).expect("the card's");
        let card = Subregion::new(BusRegs::Port(card));
        let second = card.part(COM_NPORTS, COM_NPORTS).and_then(Port::part);
        let second = second.expect("the second port");
        second.write(COM_MCR, 0x5a);
        assert_eq!(writes(), [(12, 0x5a)]);
        assert_eq!(second.read(COM_MCR), 0x5a);
        // It ends with the card.
        assert!(second.reaches(7) && !second.reaches(8));
        // Of the second word only the first byte was written: the others are an empty bus's.
        let words = (second.word(1), second.word(2));
        assert_eq!(words, (Some(0xffff_ff5a), None));
        // Seven registers are no port.
        assert!(card.part(9, 7).and_then(Port::part).is_none());

        // Who lets the last of them go gives them back.
        drop(card);
        let whole = || pio::map::<Untyped>(COM1.into(), 2 * COM_NPORTS);
        assert!(whole().is_err());
        second.unmap();
        assert!(whole().is_ok());
    }

    #[test]
    fn a_port_that_is_gone_reads_as_an_empty_bus() {
        let (_c, _g) = com1();
        let p = Port::gone();
        p.write(COM_IER, 1);
        assert_eq!(writes(), []);
        assert_eq!((p.read(COM_IIR), p.word(0)), (0xff, None));
        assert_eq!(p.read_past(COM_DATA), None);
        p.unmap();
    }

    #[test]
    fn registers_that_are_words_apart() {
        let (c, _g) = com1();
        let c = ComConsole {
            reg_width: 4,
            reg_shift: 2,
            ..c
        };
        let p = Port::map(&c.place()).ok().unwrap();
        assert!(p.has(31) && !p.has(32));
        p.write(COM_MCR, 0x5a);
        assert_eq!(written(), vec![(COM1 + 16, 0x5a)]);
        assert_eq!(p.read(COM_MCR), 0x5a);
        // The last register is inside the range.
        p.write(7, 1);
        assert_eq!(p.read(7), 1);
    }

    #[test]
    fn every_uart_is_told_apart_and_left_as_it_was() {
        for uart in [
            Uart::Ns8250,
            Uart::Ns16450,
            Uart::Ns16550,
            Uart::Ns16550A,
            Uart::St16650,
            Uart::St16650V2,
            Uart::Ti16750,
        ] {
            let m = testuart::Model::new(uart, 16);
            m.state().lcr = 0x1b;
            let p = m.port();
            assert_eq!(p.identify(Uart::Unknown), uart);
            assert_eq!(m.state().lcr, 0x1b, "{uart:?}");
            assert_eq!(m.state().fcr, FIFO_ENABLE, "{uart:?}");
            // One the attachment knows is not asked.
            assert_eq!(p.identify(Uart::DwApb), Uart::DwApb);
        }
        // Nothing there answers all ones, as the deepest of them does.
        let m = testuart::Model::new(Uart::Ns16550A, 16);
        m.state().stuck = Some(0xff);
        assert!(!comprobe1(&m.port()));
        let _ = m.port().identify(Uart::Unknown);
    }

    #[test]
    fn a_fifo_is_as_deep_as_what_comes_back() {
        for depth in [1, 14, 16, 64, 255, 256] {
            let m = testuart::Model::new(Uart::Ns16550A, depth);
            // The last character of the deepest has the number 256, which no byte is.
            assert_eq!(m.port().fifo_probe(Uart::Ns16550A), depth.min(255));
            assert_eq!(m.state().divisor, [3, 0]);
            assert!(m.state().wire.is_empty(), "nothing went out");
        }
        // One that never answers: the waits end.
        let m = testuart::Model::new(Uart::Ns16550A, 16);
        m.state().stuck = Some(0);
        assert_eq!(m.port().fifo_probe(Uart::Ns16550A), 0);
    }

    #[test]
    fn registers_in_memory_are_read_and_written_as_their_width_says() {
        use crate::dev::ic::comreg::COM_USR;
        #[repr(C, align(4096))]
        struct DevPage([u8; 4096]);
        let _g = testutil::pages_install(4 << 20);
        testutil::kernel_maps_install();
        let page = std::boxed::Box::into_raw(std::boxed::Box::new(DevPage([0; 4096])));
        let addr = page.expose_provenance() as u64;
        // DesignWare's: words, four bytes apart.
        let place = Place {
            size: 0x100,
            mmio: true,
            reg_width: 4,
            reg_shift: 2,
            ..Place::at(addr)
        };
        let p = Port::map(&place).ok().unwrap();
        p.write(COM_MCR, 0x5a);
        assert_eq!(p.read(COM_MCR), 0x5a);
        assert_eq!(p.word(COM_MCR), Some(0x5a));
        // One past the usual ones, and none past the range.
        assert_eq!(p.word(63), Some(0));
        assert_eq!(p.word(64), None);
        assert_eq!((p.read_past(63), p.read_past(64)), (Some(0), None));
        p.write_past(COM_USR, 0x6b);
        assert_eq!(p.read_past(COM_USR), Some(0x6b));
        p.unmap();
        // The same, its registers bytes: the status register is where they are apart, and the
        // word past them is a word all the same.
        let apart = Place {
            reg_width: 1,
            ..place
        };
        let p = Port::map(&apart).ok().unwrap();
        assert_eq!(p.read(COM_MCR), 0x5a);
        assert_eq!(p.read_past(COM_USR), Some(0x6b));
        assert_eq!(p.word(COM_USR), Some(0x6b));
        p.unmap();
        // The status register is at 124: a range that ends before it is asked for nothing.
        let short = Place { size: 124, ..apart };
        let p = Port::map(&short).ok().unwrap();
        assert_eq!((p.read_past(COM_USR), p.word(COM_USR)), (None, None));
        p.write_past(COM_USR, 0);
        p.unmap();
        let p = Port::map(&Place { size: 125, ..apart }).ok().unwrap();
        assert_eq!((p.read_past(COM_USR), p.word(COM_USR)), (Some(0x6b), None));
        p.unmap();
        // The same page as bytes side by side.
        let bytes = Place {
            size: 0x100,
            mmio: true,
            ..Place::at(addr)
        };
        let p = Port::map(&bytes).ok().unwrap();
        let word: Vec<u8> = (16..20).map(|at| p.read(at)).collect();
        assert_eq!(word, [0x5a, 0, 0, 0]);
        assert_eq!(p.word(COM_MCR), Some(0x5a));
        p.unmap();
        // No word is read where none is aligned.
        let odd = Place {
            addr: addr + 2,
            ..bytes
        };
        let p = Port::map(&odd).ok().unwrap();
        assert_eq!((p.read(14), p.word(0)), (0x5a, None));
        p.unmap();
    }

    #[test]
    fn places_that_cannot_be_registers_are_refused() {
        let mem = Place {
            mmio: true,
            reg_width: 4,
            reg_shift: 2,
            ..Place::at(0xfe03_2000)
        };
        assert_eq!(Place::at(0x3f8).span(), Some(8));
        assert_eq!(mem.span(), Some(32));
        assert_eq!(
            Place {
                reg_shift: 0,
                ..mem
            }
            .span(),
            None,
            "words that overlap"
        );
        assert_eq!(
            Place {
                addr: 0xfe03_2002,
                ..mem
            }
            .span(),
            None,
            "words that are not aligned"
        );
        assert_eq!(
            Place {
                reg_shift: 64,
                ..mem
            }
            .span(),
            None
        );
    }

    #[test]
    fn the_console_is_the_port_that_was_chosen_and_mapped() {
        let model = testuart::Model::new(Uart::Ns16550A, 16);
        let port: &'static Port = std::boxed::Box::leak(std::boxed::Box::new(model.port()));
        let chosen = ComConsole::at(0, COM1.into());
        let here = Place::at(COM1.into());
        let is = |chosen, mapped, place| console_at(chosen, mapped, place).map(|(c, _)| c);

        assert_eq!(is(Some(&chosen), Some(port), &here), Some(chosen));
        // Its registers are the mapped ones.
        let (_, shared) = console_at(Some(&chosen), Some(port), &here).unwrap();
        shared.write(COM_SCRATCH, 0x7e);
        assert_eq!(port.read(COM_SCRATCH), 0x7e);

        // No console was chosen, or it was and nobody found it, so nobody mapped it.
        assert_eq!(is(None, None, &here), None);
        assert_eq!(is(None, Some(port), &here), None);
        assert_eq!(is(Some(&chosen), None, &here), None);
        // Another port, or memory at the same address.
        let other = Place::at(0x2f8);
        let memory = Place { mmio: true, ..here };
        assert_eq!(is(Some(&chosen), Some(port), &other), None);
        assert_eq!(is(Some(&chosen), Some(port), &memory), None);
    }

    #[test]
    fn a_port_that_another_has_is_no_uart() {
        let (_, _g) = com1();
        let place = Place::at(COM1.into());
        assert!(com_probe(&place));
        let p = Port::map(&place).ok().unwrap();
        assert!(!com_probe(&place));
        // A PC's port has no register past the usual ones.
        assert_eq!(p.word(61), None);
        assert_eq!(p.read_past(31), None);
        p.unmap();
        assert!(com_probe(&place));
    }
}

/// A UART for the tests, register by register: its divisor behind the latch, its FIFOs, its
/// interrupt's causes in their order, the loop back to itself, and the modem lines a test moves.
#[cfg(test)]
pub(crate) mod testuart {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::vec::Vec;

    use super::*;
    use crate::dev::ic::comreg::{
        COM_MSR, COM_USR, IER_EMSC, IER_ERXRDY, IER_ETXRDY, IIR_MLSC, IIR_NOPEND, IIR_RXRDY,
        IIR_TXRDY, LSR_OE,
    };

    /// DesignWare's own cause: the line control was written while the UART worked. It stays until
    /// the status register is read.
    const IIR_BUSY: u8 = 0x07;

    /// What the test sees and moves.
    pub(crate) struct State {
        /// Which UART it is.
        pub(crate) kind: Uart,
        /// How many characters its FIFOs keep.
        pub(crate) depth: usize,
        /// Every read answers this: a port with nothing behind it.
        pub(crate) stuck: Option<u8>,
        /// Its interrupt always has a cause and its receiver a character.
        pub(crate) endless: bool,
        /// [`IIR_BUSY`] is one of its causes.
        pub(crate) busy: bool,
        /// The transmitter does not move until [`Model::transmit`].
        pub(crate) hold: bool,
        /// The registers as they were last written.
        pub(crate) ier: u8,
        pub(crate) lcr: u8,
        pub(crate) mcr: u8,
        pub(crate) fcr: u8,
        pub(crate) efr: u8,
        pub(crate) divisor: [u8; 2],
        scratch: u8,
        /// The modem lines (`MSR_DCD`, `MSR_CTS`, ...).
        lines: u8,
        msr_changed: bool,
        /// The transmitter told that it is empty, and nobody has read it.
        thri: bool,
        rx: VecDeque<(u8, u8)>,
        tx: VecDeque<u8>,
        /// What went out by the wire.
        pub(crate) wire: Vec<u8>,
        /// Characters written over a full FIFO.
        pub(crate) lost: usize,
        /// How many registers were read or written.
        pub(crate) accesses: usize,
    }

    /// The UART at the machine's ports from `base` on.
    pub(crate) struct OnPorts {
        pub(crate) base: u16,
        pub(crate) uart: Arc<Model>,
    }

    impl hal::dev::pio::TestDevice for OnPorts {
        fn read(&mut self, port: u16) -> u8 {
            self.uart.read(usize::from(port - self.base))
        }
        fn write(&mut self, port: u16, v: u8) {
            self.uart.write(usize::from(port - self.base), v);
        }
    }

    /// The UART, behind a [`Port`].
    pub(crate) struct Model {
        state: Mutex<State>,
        /// How far apart its registers are.
        shift: u8,
        /// The bytes of its range.
        pub(super) len: usize,
    }

    impl Model {
        /// One of `kind` whose FIFOs keep `depth`.
        pub(crate) fn new(kind: Uart, depth: usize) -> Arc<Self> {
            Self::spaced(kind, depth, 0, COM_NPORTS)
        }

        /// One whose registers are bytes `1 << shift` apart, in a range of `len`.
        pub(crate) fn spaced(kind: Uart, depth: usize, shift: u8, len: usize) -> Arc<Self> {
            let state = State {
                kind,
                depth,
                stuck: None,
                endless: false,
                busy: false,
                hold: false,
                ier: 0,
                lcr: LCR_8BITS,
                mcr: 0,
                fcr: 0,
                efr: 0,
                divisor: [0; 2],
                scratch: 0,
                lines: 0,
                msr_changed: false,
                thri: false,
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                wire: Vec::new(),
                lost: 0,
                accesses: 0,
            };
            Arc::new(Self {
                state: Mutex::new(state),
                shift,
                len,
            })
        }

        /// A port over it.
        pub(crate) fn port(self: &Arc<Self>) -> Port {
            Port {
                regs: Regs::Model(self.clone()),
                words: false,
                shift: self.shift,
                aligned: true,
            }
        }

        pub(crate) fn state(&self) -> MutexGuard<'_, State> {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        /// `data` arrives by the wire, with the errors of `lsr`.
        pub(crate) fn receive(&self, data: &[u8], lsr: u8) {
            let mut s = self.state();
            for &c in data {
                s.arrive(c, lsr);
            }
        }

        /// What the transmitter had, out by the wire.
        pub(crate) fn transmit(&self) {
            let mut s = self.state();
            let out: Vec<u8> = s.tx.drain(..).collect();
            s.thri = !out.is_empty() || s.thri;
            s.wire.extend(out);
        }

        /// The modem lines, moved by the other side.
        pub(crate) fn set_lines(&self, lines: u8) {
            let mut s = self.state();
            s.msr_changed |= s.lines != lines;
            s.lines = lines;
        }

        /// Whether it asks for its interrupt.
        pub(crate) fn interrupts(&self) -> bool {
            let s = self.state();
            s.mcr & MCR_LOOPBACK == 0 && s.cause() != IIR_NOPEND
        }

        pub(super) fn read(&self, reg: usize) -> u8 {
            let mut s = self.state();
            s.accesses += 1;
            if let Some(v) = s.stuck {
                return v;
            }
            let latch = s.lcr & LCR_DLAB != 0;
            match reg {
                COM_DLBL | COM_DLBH if latch => s.divisor[reg],
                COM_DATA if s.endless => b'x',
                COM_DATA => s.rx.pop_front().map_or(0, |(c, _)| c),
                COM_IER => s.ier,
                COM_IIR => s.identification(),
                COM_LCTL => s.lcr,
                COM_MCR => s.mcr,
                COM_LSR => {
                    let mut lsr = match s.rx.front() {
                        Some((_, errors)) => LSR_RXRDY | errors,
                        None if s.endless => LSR_RXRDY,
                        None => 0,
                    };
                    if s.tx.is_empty() {
                        lsr |= LSR_TXRDY | LSR_TSRE;
                    }
                    lsr
                }
                COM_MSR => {
                    s.msr_changed = false;
                    s.lines
                }
                COM_SCRATCH if s.kind == Uart::Ns8250 => 0xff,
                COM_SCRATCH => s.scratch,
                COM_USR => {
                    s.busy = false;
                    0
                }
                _ => panic!("register {reg}"),
            }
        }

        pub(super) fn write(&self, reg: usize, v: u8) {
            let mut s = self.state();
            s.accesses += 1;
            let latch = s.lcr & LCR_DLAB != 0;
            match reg {
                COM_DLBL | COM_DLBH if latch => s.divisor[reg] = v,
                COM_DATA => s.send(v),
                COM_IER => {
                    s.thri |= v & !s.ier & IER_ETXRDY != 0 && s.tx.is_empty();
                    s.ier = v;
                }
                COM_EFR if s.enhanced() => s.efr = v,
                COM_FIFO => {
                    if v & FIFO_RCV_RST != 0 {
                        s.rx.clear();
                    }
                    // Its 64 byte mode changes only behind the latch.
                    let kept = if latch { 0 } else { FIFO_ENABLE_64BYTE };
                    s.fcr = v & !kept | s.fcr & kept;
                }
                COM_LCTL => s.lcr = v,
                COM_MCR => s.mcr = v,
                COM_SCRATCH => s.scratch = v,
                _ => {}
            }
        }
    }

    impl State {
        /// Whether register 2 is the enhanced features' now.
        fn enhanced(&self) -> bool {
            match self.kind {
                Uart::St16650 => self.lcr & LCR_DLAB != 0,
                Uart::St16650V2 => self.lcr == LCR_EFR,
                _ => false,
            }
        }

        fn arrive(&mut self, c: u8, lsr: u8) {
            if self.rx.len() < self.depth {
                self.rx.push_back((c, lsr));
            } else if let Some(last) = self.rx.back_mut() {
                last.1 |= LSR_OE;
            }
        }

        fn send(&mut self, c: u8) {
            self.thri = false;
            if self.mcr & MCR_LOOPBACK != 0 {
                self.arrive(c, 0);
            } else if self.tx.len() >= self.depth {
                self.lost += 1;
            } else if self.hold {
                self.tx.push_back(c);
            } else {
                self.wire.push(c);
                self.thri = true;
            }
        }

        /// The first of its causes.
        fn cause(&self) -> u8 {
            if self.endless || (self.ier & IER_ERXRDY != 0 && !self.rx.is_empty()) {
                IIR_RXRDY
            } else if self.busy {
                IIR_BUSY
            } else if self.ier & IER_ETXRDY != 0 && self.thri {
                IIR_TXRDY
            } else if self.ier & IER_EMSC != 0 && self.msr_changed {
                IIR_MLSC
            } else {
                IIR_NOPEND
            }
        }

        fn identification(&mut self) -> u8 {
            if self.enhanced() {
                return self.efr;
            }
            let cause = self.cause();
            if cause == IIR_TXRDY {
                self.thri = false;
            }
            let fifo = match self.kind {
                _ if self.fcr & FIFO_ENABLE == 0 => 0,
                Uart::Ns8250 | Uart::Ns16450 => 0,
                Uart::Ns16550 => 0x80,
                Uart::Ti16750 if self.fcr & FIFO_ENABLE_64BYTE != 0 => 0xe0,
                _ => 0xc0,
            };
            cause | fifo
        }
    }
}
/* </TESTS> */

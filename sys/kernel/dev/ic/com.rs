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
/* </LICENSES> */

/* <CODE> */
//! com(4), the PC's serial port: its console half, the polled one that `cninit` probes and
//! `printf(9)` writes to before there is an interrupt or a tty.
//!
//! Upstream: sys/dev/ic/com.c @ 3ce1f3f79392
//! LZ: sys/dev/ic/com.rs@e8249449d905
//!
//! Which port is the console is the loader's word: boot(8) passes a `BOOTARG_CONSDEV`, and
//! `getbootinfo` leaves it in [`comcons_set`] (the C's `comconsaddr`, `comconsrate` and their
//! kin). `cninit` then calls the two entries of [`COMCNS`]: [`ConsDev::probe`] maps the ports,
//! looks for a UART and gives them back, [`ConsDev::init`] maps them for good and programs the
//! line. Compiled for amd64, the machine whose console it is, and for the host tests.
//!
//! ## Deviations
//! - The driver proper (`comattach_subr`, the tty, the interrupt) is frozen in
//!   `sys/frozen/dev/ic/com.rs` until N10.4.13.
//! - A console UART whose registers are memory (`BCD_MMIO`) is not probed, and the boot says so:
//!   N10.4.13, once a device's memory can be mapped.
//! - `commajor` is the number com(4) has in amd64's `cdevsw[]` ([`COMMAJOR`]); the C looks
//!   `comopen` up in the table, which N10.4.4 brings.
//! - The console's range is as long as its registers are apart (`comcons_reg_shift`); the C maps
//!   [`COM_NPORTS`] ports and reaches past them when a shift is given.
//! - `bus_space_barrier` after the character is not written out: an `in` or an `out` waits for
//!   what came before it and is not passed by what follows.
//! - `comcnattach`, which other drivers call to make their port the console, waits for the first
//!   of them.
//!
//! ## Redesign
//! - The seven globals that `getbootinfo` writes and the console reads are one value,
//!   [`ComConsole`], set once; the mapped port with its layout is another, set by `comcninit`. LZ
//!   kept a dozen atomics, and its console read each of them for every character.
//! - `comprobe1` and `cominit` are functions of the port they are given, as in the C; the port is
//!   a `PortIo`, so neither can name a register outside it.
//! - `comspeed` answers `EINVAL` where the C answers -1; `cominit` programs the bytes of that -1,
//!   as the C does, for a speed the clock cannot make.

use hal::cpu::intr::{IPL_TTY, splhigh, splraise};
use hal::dev::mmio::Untyped;
use hal::dev::pio::PortIo;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, makedev};
use sysdefs::dev::termios::TTYDEF_SPEED;

use crate::assert::kpanic;
use crate::base::prf::unported;
use crate::dev::cons::{CN_DEAD, CN_HIGHPRI, ConsDev, ConsEntry, ConsId, ConsReg, cn_register};
use crate::dev::ic::comreg::{
    COM_DATA, COM_DLBH, COM_DLBL, COM_FIFO, COM_FREQ, COM_IER, COM_IIR, COM_LCTL, COM_LSR, COM_MCR,
    COM_NPORTS, COM_TOLERANCE, FIFO_ENABLE, FIFO_RCV_RST, FIFO_TRIGGER_1, FIFO_XMT_RST, LCR_8BITS,
    LCR_DLAB, LSR_RXRDY, LSR_TXRDY, MCR_DTR, MCR_RTS,
};
use crate::dev::pio;
use crate::time::clock::delay;

/// `commajor`: com(4)'s character major on amd64 (`cdev_tty_init(NCOM,com)`,
/// `amd64/conf.c`).
pub const COMMAJOR: u32 = 8;

/// How many times [`Port::putc`] asks for the transmitter, a microsecond apart (`timo`).
const PUTC_TRIES: u32 = 2000;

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
}

/// What the loader said of the console, if it chose a com(4).
static COMCONS: OnceStatic<ComConsole> = OnceStatic::new();

/// `comconsioh`: the console's registers, once [`comcninit`] has them.
static COMCONSIOH: OnceStatic<Port> = OnceStatic::new();

/// `com`'s record in `constab[]`.
static COMCN: ConsReg = ConsReg::new();

/// `cons_init(com)`: the console's routines.
pub struct ComCn;

/// The one [`ComCn`].
static COMCNS: ComCn = ComCn;

/// Makes `c` the console `cninit` will try: `getbootinfo`, once. A second one is not taken; the C
/// would keep the last of two `BOOTARG_CONSDEV`, and boot(8) writes one.
pub fn comcons_set(c: ComConsole) {
    let _ = COMCONS.set(c);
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

/// A UART's registers and how they are laid out: `comcn_read_reg` and `comcn_write_reg` over
/// `comconsioh`.
struct Port {
    /// The registers.
    io: PortIo<Untyped>,
    /// Whether they are words.
    words: bool,
    /// How far apart they are.
    shift: u8,
}

impl Port {
    /// The registers of `c`, mapped: as many ports as the last of them needs.
    fn map(c: &ComConsole) -> Result<Self, Errno> {
        let words = c.reg_width == 4;
        let last = (COM_NPORTS - 1)
            .checked_shl(c.reg_shift.into())
            .filter(|&l| l >> u32::from(c.reg_shift) == COM_NPORTS - 1)
            .ok_or(Errno::EINVAL)?;
        let len = last
            .checked_add(if words { 4 } else { 1 })
            .ok_or(Errno::EINVAL)?;
        Ok(Self {
            io: pio::map(c.addr, len)?,
            words,
            shift: c.reg_shift,
        })
    }

    /// Gives the registers back.
    fn unmap(self) {
        pio::unmap(self.io);
    }

    /// `comcn_read_reg(reg)`.
    fn read(&self, reg: usize) -> u8 {
        let at = reg << self.shift;
        if self.words {
            // The register is the word's low byte.
            self.io.read_at::<u32>(at) as u8
        } else {
            self.io.read_at(at)
        }
    }

    /// `comcn_write_reg(reg, value)`.
    fn write(&self, reg: usize, value: u8) {
        let at = reg << self.shift;
        if self.words {
            self.io.write_at(at, u32::from(value));
        } else {
            self.io.write_at(at, value);
        }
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
fn comprobe1(p: &Port) -> bool {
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
fn cominit(p: &Port, rate: i32, frequency: i32) {
    let _s = splhigh();
    p.write(COM_LCTL, LCR_DLAB);
    // The C writes the two low bytes of a -1 for a speed the clock cannot make.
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
    if c.mmio {
        let _ = unported!("amd64 gap N10.4.13: a com(4) console whose registers are memory");
        return false;
    }
    let Ok(p) = Port::map(c) else {
        return false;
    };
    // Some com@acpi devices will fail the comprobe1() check.
    let found = p.words || comprobe1(&p);
    p.unmap();
    found
}

/// `comcninit(cp)`: the console's port, mapped and programmed.
fn comcninit(c: &ComConsole) -> Port {
    let Ok(p) = Port::map(c) else {
        kpanic(format_args!("comcninit: mapping failed"));
    };
    cominit(&p, c.rate, if c.freq == 0 { COM_FREQ } else { c.freq });
    p
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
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
    fn com1() -> (ComConsole, std::sync::MutexGuard<'static, ()>) {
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
        let p = Port::map(&c).ok().unwrap();
        assert!(!comcnprobe(&c), "the ports are in use");
        p.unmap();
        assert!(comcnprobe(&c));
        // No console, one in memory, one past the last port, a shift no register fits.
        assert!(!comcnprobe(&ComConsole { addr: 0, ..c }));
        assert!(!comcnprobe(&ComConsole { mmio: true, ..c }));
        assert!(!comcnprobe(&ComConsole { addr: 0xfffc, ..c }));
        assert!(!comcnprobe(&ComConsole { reg_shift: 63, ..c }));
        assert!(!comcnprobe(&ComConsole {
            reg_shift: 200,
            ..c
        }));
    }

    #[test]
    fn the_line_is_programmed_as_the_c_does() {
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
        let p = Port::map(&c).ok().unwrap();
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
    fn registers_that_are_words_apart() {
        let (c, _g) = com1();
        let c = ComConsole {
            reg_width: 4,
            reg_shift: 2,
            ..c
        };
        let p = Port::map(&c).ok().unwrap();
        assert_eq!(p.io.len(), 32);
        p.write(COM_MCR, 0x5a);
        assert_eq!(written(), vec![(COM1 + 16, 0x5a)]);
        assert_eq!(p.read(COM_MCR), 0x5a);
        // The last register is inside the range.
        p.write(7, 1);
        assert_eq!(p.read(7), 1);
    }
}
/* </TESTS> */

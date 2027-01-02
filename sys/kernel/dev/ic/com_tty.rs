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
//! com(4), the driver that programs open: the line between the UART ([`com`](crate::dev::ic::com))
//! and its tty, the interrupt, and the entries of the device switch.
//!
//! Upstream: sys/dev/ic/com.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/comvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/com.rs@e8249449d905
//! LZ: sys/dev/ic/comvar.rs@e8249449d905
//!
//! An attachment (`com_isa`, `com_acpi`, `com_puc`) maps the registers and calls [`Com::new`], then
//! [`Com::attach_subr`], in the order it needs for its interrupt. What the registers say and what
//! the driver last wrote to them is one value, [`Line`], under one lock at `IPL_TTY`. The
//! interrupt ([`Com::intr`]) holds that lock and nothing else: it moves what arrived into a ring,
//! notes what the modem lines did and that the transmitter is empty, and leaves the tty to the
//! soft interrupt ([`Com::softint`]), which runs under the kernel lock as every entry of the tty
//! does. No lock of the line is held across the tty, a wakeup or the debugger. The console's
//! polled half takes no lock at all, so ddb and `panic(9)` print whoever holds this one.
//!
//! ## Deviations
//! - `enable` and `disable`, the power hooks of the attachments that have them (pcmcia, cardbus),
//!   wait for the first of those: `DVACT_DEACTIVATE` has nothing to turn off.
//! - A line that is gone answers `ENXIO` to every entry, and so does one whose attachment failed
//!   (OPENBSD_BUGS rows 1683 and 1684).
//! - A tty has its device's number from its first open, or from the open that succeeded: a refused
//!   one leaves it (OPENBSD_BUGS row 1681).
//! - Every wait for the UART ends: the FIFO is reset [`RESET_TRIES`] times at most, what is
//!   pending is read [`COM_IBUFSIZE`] times at most, and an interrupt that finds no end to its work
//!   silences the UART until the soft interrupt has run (OPENBSD_BUGS row 1682).
//! - `DTR` is raised again two seconds after `comclose` lowered it only if somebody still waits for
//!   the line (OPENBSD_BUGS row 1685).
//! - A [`Com`] is never given back, only its rings and its registers are: the tty, which outlives a
//!   detach, names it.
//! - The time that the user asked for of a modem line (`TIOCSTSTAMP`) is the interrupt's; more than
//!   [`MODEM_LOG`] changes between two soft interrupts are told as fewer, a carrier or a `CTS` that
//!   went and came back among them once.
//!
//! ## Redesign
//! - `struct com_softc`, whose members the interrupt, the soft interrupt, the timeouts and every
//!   entry write at `spltty()` with the kernel lock held -> [`Com`], what never changes, and
//!   [`Line`], what does, inside its lock. LZ's softc was `Cell`s and raw pointers.
//! - `comintr` called the line discipline (`l_modem`, `l_start`) and `wakeup(9)` at `IPL_TTY`; the
//!   soft interrupt does now, from what the interrupt left in the line. That is one more section of
//!   the lock for each run of the soft interrupt, to give the ring back; the interrupt no longer
//!   touches the tty's state.
//! - `sc_ibufs[2]` with four pointers into them -> two owned rings that change places: the soft
//!   interrupt takes the full one out of the line and brings it back empty. A character and its
//!   status are one `u16`.
//! - `sc_hwflags` -> the facts it held: [`Line::fifo`], the console's value. `sc_swflags` holds the
//!   bits as `TIOCSFLAGS` gives them; `COM_SW_DEAD` is [`Life::Dead`].
//! - `comparam` programs the line in one section, after the transmitter is empty, instead of
//!   before and after its sleep.
//! - The device switch's row is [`ComDev`]; `cdevsw[maj].d_open == comopen` asks for its type.

use core::marker::PhantomData;
use core::pin::Pin;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::cpu::intr::{IPL_TTY, InIrq, splraise};
use hal::cpu::softintr::{SoftHandle, establish_shared};
use hal::mem::explicit_bzero::explicit_bzero;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::{AnyArc, PoolArc};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::{PCATCH, wakeup};
use hal::user::{pod_from_bytes, pod_to_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::base::syslog::LOG_WARNING;
use sysdefs::base::types::{Dev, makedev, minor};
use sysdefs::dev::termios::{
    CLOCAL, CRTSCTS, CS5, CS6, CS7, CSIZE, CSTOPB, HUPCL, MDMBUF, PARENB, PARODD, TIOCCBRK,
    TIOCCDTR, TIOCFLAG_CLOCAL, TIOCFLAG_CRTSCTS, TIOCFLAG_MDMBUF, TIOCFLAG_PPS, TIOCFLAG_SOFTCAR,
    TIOCGFLAGS, TIOCM_CD, TIOCM_CTS, TIOCM_DSR, TIOCM_DTR, TIOCM_LE, TIOCM_RI, TIOCM_RTS, TIOCMBIC,
    TIOCMBIS, TIOCMGET, TIOCMSET, TIOCSBRK, TIOCSDTR, TIOCSFLAGS, TTYDEF_CFLAG, TTYDEF_IFLAG,
    TTYDEF_LFLAG, TTYDEF_OFLAG, TTYDEF_SPEED, Termios,
};
use sysdefs::dev::tty::{
    TS_BUSY, TS_CARR_ON, TS_FLUSH, TS_ISOPEN, TS_TIMEOUT, TS_TTSTOP, TS_WOPEN, TS_XCLUDE, TTIPRI,
    TTOPRI, TTY_FE, TTY_PE,
};
use sysdefs::file::fcntl::{FNONBLOCK, O_NONBLOCK};
use sysdefs::time::_time::Timespec;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::ddb::trap::console_break;
use crate::dev::conf::{CharDevice, DevKind};
use crate::dev::cons::cn_tab;
use crate::dev::device::{DVACT_DEACTIVATE, DVACT_RESUME, DVACT_SUSPEND, M_DEVBUF, UnitTable};
use crate::dev::ic::com::{COMMAJOR, ComConsole, FIFO_MAX, Port, Uart, cominit, comspeed};
use crate::dev::ic::comreg::{
    COM_CPR, COM_DATA, COM_DLBH, COM_DLBL, COM_EFR, COM_FIFO, COM_FREQ, COM_IER, COM_IIR, COM_LCTL,
    COM_LSR, COM_MCR, COM_MSR, COM_USR, EFR_ECB, FIFO_ENABLE, FIFO_ENABLE_64BYTE, FIFO_RCV_RST,
    FIFO_TRIGGER_1, FIFO_TRIGGER_4, FIFO_TRIGGER_8, FIFO_XMT_RST, IER_EMSC, IER_ERLS, IER_ERXRDY,
    IER_ERXTOUT, IER_ETXRDY, IER_EUART, IER_SLEEP, IIR_NOPEND, LCR_5BITS, LCR_6BITS, LCR_7BITS,
    LCR_8BITS, LCR_DLAB, LCR_EFR, LCR_PENAB, LCR_PEVEN, LCR_SBREAK, LCR_STOPB, LSR_BI, LSR_FE,
    LSR_OE, LSR_PE, LSR_RXRDY, LSR_TXRDY, MCR_DTR, MCR_IENABLE, MCR_RTS, MSR_CTS, MSR_DCD, MSR_DSR,
    MSR_RI, MSR_TERI, UART_EXAR_SLEEP, cpr_fifo_mode,
};
use crate::dev::intr::softintr_disestablish;
use crate::dev::machine::intr::IntrHandle;
use crate::file::event::Knote;
use crate::file::uio::Uio;
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::VCHR;
use crate::proc::{ProcGlue, Thread, suser};
use crate::time::clock::{delay, nanotime};
use crate::time::timeout::{KCLOCK_NONE, Timeout};
use crate::tty::{
    TTOPEN, Tty, TtyDriver, TtyRef, linesw, ttioctl, ttkqfilter_row, ttsetwater, ttwakeupwr,
    ttychars, ttyclose, ttyfree, ttymalloc, ttysleep, ttytstamp_at,
};

/// How many characters a ring holds (`COM_IBUFSIZE`, which counts two bytes for each).
pub const COM_IBUFSIZE: usize = 32 * 512 / 2;
/// `COM_IHIGHWATER`: how many of them ask the other side to stop, by `RTS`.
pub const COM_IHIGHWATER: usize = 3 * COM_IBUFSIZE / 4;
/// How many changes of the modem lines wait for the soft interrupt.
pub const MODEM_LOG: usize = 8;
/// How many times a FIFO that keeps receiving is reset by an open.
pub const RESET_TRIES: usize = 100;

/// The minor's bit of the calling unit.
const CUA: u32 = 0x80;

/// `DEVUNIT(x)`.
pub const fn devunit(x: Dev) -> i32 {
    (minor(x) & 0x7f) as i32
}

/// `DEVCUA(x)`.
pub const fn devcua(x: Dev) -> bool {
    minor(x) & CUA != 0
}

/// `com_cd`'s units, one table for every attachment.
pub static COM_UNITS: UnitTable = UnitTable::new();

/// What an attachment knows of its UART: the members it fills in before `com_attach_subr`.
pub struct ComHw {
    /// `sc_iot`, `sc_ioh`, `sc_reg_width`, `sc_reg_shift`.
    pub port: Port,
    /// `sc_uarttype`: [`Uart::Unknown`] for one to be found out.
    pub uart: Uart,
    /// `sc_frequency`.
    pub freq: i32,
    /// `sc_fifolen`: 0 for the UART's usual.
    pub fifolen: usize,
    /// `COM_HW_CONSOLE`: this port is the console the loader chose.
    pub console: Option<ComConsole>,
}

/// The softc of a com(4) device: its line, once attached.
pub struct ComSoftc<G: ProcGlue> {
    /// The line.
    port: OnceStatic<&'static Com<G>>,
}

impl<G: ProcGlue> ComSoftc<G> {
    /// The softc of a device whose attachment has not run.
    pub const fn new() -> Self {
        Self {
            port: OnceStatic::new(),
        }
    }

    /// The device's line, when it has one.
    pub fn com(&self) -> Option<&'static Com<G>> {
        self.port.get().copied()
    }

    /// `com_activate(self, act)`: a device without a line has nothing to do.
    pub fn activate(&self, act: i32) -> Result<(), Errno> {
        self.com().map_or(Ok(()), |c| c.activate(act))
    }
}

impl<G: ProcGlue> Default for ComSoftc<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// What the interrupt, the soft interrupt and the timeouts are given: the line, named back by its
/// type.
struct ComRef<G: ProcGlue>(&'static Com<G>);

/// Whether a line is in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Life {
    /// Nobody has opened it: there is no tty (`!sc->sc_tty`).
    New,
    /// It has a tty.
    Ready,
    /// `COM_SW_DEAD`: detached.
    Dead,
}

/// One change of the modem lines, as the interrupt saw it.
#[derive(Clone, Copy)]
struct ModemChange {
    /// `sc_msr` before.
    old: u8,
    /// And after.
    new: u8,
    /// Which of them moved: also one that is where it was, when this is more than one change.
    moved: u8,
    /// When.
    at: Timespec,
}

/// What changes of a line: the UART, the values last written to it, and what the interrupt has
/// for the soft interrupt.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each is a bit of the C's flags or a member of its softc, set and tested on its own"
)]
struct Line {
    port: Port,
    uart: Uart,
    life: Life,
    /// `COM_HW_FIFO`.
    fifo: bool,
    /// `sc_fifolen`: how much the transmitter takes at once.
    fifolen: usize,
    /// `sc_lcr`, `sc_mcr`, `sc_ier`, `sc_msr`: what the registers were last given or answered.
    lcr: u8,
    mcr: u8,
    ier: u8,
    msr: u8,
    /// `sc_dtr`: which lines go down with the carrier.
    dtr: u8,
    /// `sc_swflags`: `TIOCFLAG_*`.
    swflags: i32,
    /// `sc_cua`.
    cua: bool,
    /// `sc_initialize`.
    initialize: bool,
    /// `sc_halt`: how many wait for the transmitter to be empty.
    halt: u32,
    /// `comclose` lowered `DTR` under somebody who waits: `sc_dtr_tmo` raises it.
    raise_dtr: bool,
    /// `CRTSCTS` is set.
    rtscts: bool,
    /// The transmitter has characters of the tty, whose end it will tell.
    sending: bool,
    /// It told it.
    sent: bool,
    /// The interrupt enables are off until the soft interrupt has run.
    masked: bool,
    /// The ring being filled, and how far.
    rx: Option<MArray<u16>>,
    rxn: usize,
    /// The other one; `None` while the soft interrupt reads it.
    spare: Option<MArray<u16>>,
    /// `sc_overflows`, `sc_floods`, `sc_errors`.
    overflows: u32,
    floods: u32,
    errors: u32,
    /// The changes of the modem lines not told yet.
    modem: [ModemChange; MODEM_LOG],
    modems: usize,
}

impl Line {
    fn read(&self, reg: usize) -> u8 {
        self.port.read(reg)
    }

    fn write(&self, reg: usize, value: u8) {
        self.port.write(reg, value);
    }

    /// `sc_mcr`, written.
    fn set_mcr(&mut self, mcr: u8) {
        self.mcr = mcr;
        self.write(COM_MCR, mcr);
    }

    /// `sc_ier`, written now or when the soft interrupt has run.
    fn set_ier(&mut self, ier: u8) {
        self.ier = ier;
        if !self.masked {
            self.write(COM_IER, ier);
        }
    }

    /// `ISSET(sc_swflags, COM_SW_SOFTCAR)`.
    fn softcar(&self) -> bool {
        self.swflags & TIOCFLAG_SOFTCAR != 0
    }

    /// The line's speed: `ospeed` divides the clock.
    fn set_divisor(&self, lcr: u8, ospeed: i32) {
        let [lo, hi, ..] = ospeed.to_le_bytes();
        self.write(COM_LCTL, lcr | LCR_DLAB);
        self.write(COM_DLBL, lo);
        self.write(COM_DLBH, hi);
        self.write(COM_LCTL, lcr);
    }

    /// "Wake up the sleepy heads": the UARTs that [`Line::sleep`] put to sleep.
    fn wake(&self) {
        match self.uart {
            Uart::St16650 | Uart::St16650V2 => {
                self.write(COM_LCTL, LCR_EFR);
                self.write(COM_EFR, EFR_ECB);
                self.write(COM_IER, 0);
                self.write(COM_EFR, 0);
                self.write(COM_LCTL, 0);
            }
            Uart::Ti16750 => self.write(COM_IER, 0),
            Uart::Xr17V35X => self.port.write_past(UART_EXAR_SLEEP, 0),
            Uart::Pxa2X0 => self.write(COM_IER, IER_EUART),
            _ => {}
        }
    }

    /// The UARTs that can sleep, asleep.
    fn sleep(&self) {
        match self.uart {
            Uart::St16650 | Uart::St16650V2 => {
                self.write(COM_LCTL, LCR_EFR);
                self.write(COM_EFR, EFR_ECB);
                self.write(COM_IER, IER_SLEEP);
                self.write(COM_LCTL, 0);
            }
            Uart::Ti16750 => self.write(COM_IER, IER_SLEEP),
            Uart::Xr17V35X => self.port.write_past(UART_EXAR_SLEEP, 0xff),
            Uart::Pxa2X0 => self.write(COM_IER, 0),
            _ => {}
        }
    }

    /// The FIFOs on and empty, their threshold after the receive speed.
    ///
    /// Certain SMC chips cause problems if the FIFOs are enabled while input is ready: they are
    /// turned off to clear the input, and the input is looked at after they are on again.
    fn reset_fifo(&self, ispeed: i32) {
        if !self.fifo {
            return;
        }
        let mut fifo = FIFO_ENABLE
            | FIFO_RCV_RST
            | FIFO_XMT_RST
            | match ispeed {
                ..=1200 => FIFO_TRIGGER_1,
                1201..=38400 => FIFO_TRIGGER_4,
                _ => FIFO_TRIGGER_8,
            };
        let ti = self.uart == Uart::Ti16750;
        let lcr = self.read(COM_LCTL);
        if ti {
            fifo |= FIFO_ENABLE_64BYTE;
            self.write(COM_LCTL, lcr | LCR_DLAB);
        }
        for _ in 0..RESET_TRIES {
            self.write(COM_FIFO, 0);
            delay(100);
            let _ = self.read(COM_DATA);
            self.write(COM_FIFO, fifo);
            delay(100);
            if self.read(COM_LSR) & LSR_RXRDY == 0 {
                break;
            }
        }
        if ti {
            self.write(COM_LCTL, lcr);
        }
    }

    /// One character that arrived, `lsr` with it, into the ring; whether it is the first that
    /// went wrong since the last report.
    fn push(&mut self, data: u8, lsr: u8) -> bool {
        let n = self.rxn;
        let Some(slot) = self.rx.as_mut().and_then(|r| r.get_mut(n)) else {
            self.floods += 1;
            self.errors += 1;
            return self.errors == 1;
        };
        *slot = u16::from_le_bytes([data, lsr]);
        self.rxn = n + 1;
        if self.rxn == COM_IHIGHWATER && self.rtscts {
            self.set_mcr(self.mcr & !MCR_RTS);
        }
        false
    }

    /// The modem lines as they are now; whether the soft interrupt has something to tell.
    fn modem_change(&mut self, msr: u8) -> bool {
        let old = core::mem::replace(&mut self.msr, msr);
        if (old ^ msr) & (MSR_DCD | MSR_CTS) == 0 {
            return false;
        }
        let change = ModemChange {
            old,
            new: msr,
            moved: old ^ msr,
            at: nanotime(),
        };
        if let Some(m) = self.modem.get_mut(self.modems) {
            *m = change;
            self.modems += 1;
        } else {
            // Full: the last one goes on to where the lines are now.
            let last = &mut self.modem[MODEM_LOG - 1];
            last.new = change.new;
            last.moved |= change.moved;
            last.at = change.at;
        }
        true
    }

    /// What `TIOCMGET` answers.
    fn modem_bits(&self) -> i32 {
        [
            (self.mcr & MCR_DTR, TIOCM_DTR),
            (self.mcr & MCR_RTS, TIOCM_RTS),
            (self.msr & MSR_DCD, TIOCM_CD),
            (self.msr & MSR_CTS, TIOCM_CTS),
            (self.msr & MSR_DSR, TIOCM_DSR),
            (self.msr & (MSR_RI | MSR_TERI), TIOCM_RI),
            (self.read(COM_IER), TIOCM_LE),
        ]
        .iter()
        .filter(|(on, _)| *on != 0)
        .fold(0, |bits, (_, bit)| bits | bit)
    }
}

/// `struct com_softc`: one line, made by its attachment.
pub struct Com<G: ProcGlue> {
    /// `dv_xname`, NUL-padded.
    xname: [u8; 16],
    /// `dv_unit`.
    unit: u32,
    /// `sc_frequency`.
    freq: i32,
    /// `COM_HW_CONSOLE`.
    console: Option<ComConsole>,
    /// The line's own counted handle, for the interrupt, the soft interrupt and the timeouts.
    me: OnceStatic<AnyArc>,
    /// `sc_tty`: the first open's.
    tty: OnceStatic<TtyRef<G>>,
    /// `sc_ih`.
    ih: OnceStatic<IntrHandle>,
    /// `sc_si`.
    si: OnceStatic<SoftHandle>,
    /// `sc_dtr_tmo`.
    dtr_tmo: Timeout,
    /// `sc_diag_tmo`.
    diag_tmo: Timeout,
    /// The detach has begun: what [`Life::Dead`] says to whoever holds the line.
    gone: AtomicBool,
    /// Everything else.
    line: Mutexed<Line>,
}

impl<G: ProcGlue> Com<G> {
    /// The line of unit `unit`, named `xname`, over `hw`: its registers are not touched until
    /// [`Com::attach_subr`], and its interrupt is nobody's until the first open.
    pub fn new(xname: &[u8; 16], unit: i32, hw: ComHw) -> &'static Self {
        let ring = || MArray::new(M_DEVBUF, M_WAITOK, COM_IBUFSIZE, |_| 0u16);
        let never = ModemChange {
            old: 0,
            new: 0,
            moved: 0,
            at: Timespec::new(0, 0),
        };
        let line = Line {
            port: hw.port,
            uart: hw.uart,
            life: Life::New,
            fifo: false,
            fifolen: hw.fifolen,
            lcr: 0,
            mcr: 0,
            ier: 0,
            msr: 0,
            dtr: 0,
            swflags: 0,
            cua: false,
            initialize: false,
            halt: 0,
            raise_dtr: false,
            rtscts: false,
            sending: false,
            sent: false,
            masked: false,
            rx: ring(),
            rxn: 0,
            spare: ring(),
            overflows: 0,
            floods: 0,
            errors: 0,
            modem: [never; MODEM_LOG],
            modems: 0,
        };
        let com = MBox::new(
            M_DEVBUF,
            M_NOWAIT,
            Self {
                xname: *xname,
                unit: unit.unsigned_abs(),
                freq: hw.freq,
                console: hw.console,
                me: OnceStatic::new(),
                tty: OnceStatic::new(),
                ih: OnceStatic::new(),
                si: OnceStatic::new(),
                dtr_tmo: Timeout::unset(),
                diag_tmo: Timeout::unset(),
                gone: AtomicBool::new(false),
                line: Mutexed::new(IPL_TTY, line),
            },
        );
        let com = com.map(|c| -> &'static Self { MBox::leak(c) });
        let me = com.and_then(|c| MArc::new(M_DEVBUF, M_NOWAIT, ComRef(c)));
        let (Some(com), Some(me)) = (com, me) else {
            kpanic(format_args!(
                "config_make_softc: allocation for device softc failed"
            ));
        };
        let _ = com.me.set(MArc::erase(me));
        com
    }

    /// `dv_xname`.
    pub fn xname(&'static self) -> &'static str {
        let len = self
            .xname
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.xname.len());
        core::str::from_utf8(&self.xname[..len]).unwrap_or("com")
    }

    /// The line's counted handle, for the attachment's interrupt ([`comintr`]).
    pub fn handle(&self) -> &AnyArc {
        match self.me.get() {
            Some(me) => me,
            None => kpanic(format_args!("com: a line without its handle")),
        }
    }

    /// `sc->sc_ih = ...`: the attachment's interrupt.
    pub fn set_intr(&self, ih: IntrHandle) {
        let _ = self.ih.set(ih);
    }

    /// `sc_tty`, once the first open made it.
    pub fn tty(&'static self) -> Option<&'static Tty<G>> {
        self.tty.get().map(|t| &**t)
    }

    /// `ISSET(sc_swflags, COM_SW_DEAD)`, for an entry that starts. The detach says so before it
    /// lets go of anything, under the kernel lock as every entry is; one that sleeps, or that
    /// touches the line, asks [`Line::life`] again with the line locked.
    fn dead(&self) -> bool {
        self.gone.load(Ordering::Relaxed)
    }

    /// `com_attach_subr(sc)`: which UART it is and how deep its FIFO, the console's line taken
    /// over from the polled half, the soft interrupt; then `sc` has its line.
    pub fn attach_subr(&'static self, sc: &ComSoftc<G>) {
        let console = self.console.is_some();
        let uart = {
            let mut l = self.line.lock();
            let ier = if l.uart == Uart::Pxa2X0 { IER_EUART } else { 0 };
            l.set_ier(ier);
            l.port.attached();
            if console {
                l.swflags |= TIOCFLAG_SOFTCAR;
                l.port.drain();
            }
            l.uart = l.port.identify(l.uart);
            l.uart
        };

        self.attach_fifo(uart);

        {
            let mut l = self.line.lock();
            if console {
                l.port.drain();
            }
            // Clear and disable the FIFO; DesignWare's cannot be turned off, or ddb would not
            // work.
            let fifo = if uart == Uart::DwApb {
                FIFO_ENABLE | FIFO_TRIGGER_1
            } else {
                0
            };
            l.write(COM_FIFO, fifo | FIFO_RCV_RST | FIFO_XMT_RST);
            if l.read(COM_LSR) & LSR_RXRDY != 0 {
                let _ = l.read(COM_DATA);
            }
            l.write(COM_FIFO, fifo);
            l.set_mcr(0);
        }

        if console {
            if let Some(cn) = cn_tab() {
                // The switch has no row of ours before it is registered (the host tests).
                let maj = chr_major_of::<G, ComDev<G>>().unwrap_or(COMMAJOR);
                cn.cn_dev.set(makedev(maj, self.unit));
            }
            printf(format_args!("{}: console\n", self.xname()));
        }

        let me = self.handle();
        self.diag_tmo
            .set_shared(comdiag::<G>, me.clone(), KCLOCK_NONE, 0);
        self.dtr_tmo
            .set_shared(com_raisedtr::<G>, me.clone(), KCLOCK_NONE, 0);
        match establish_shared(IPL_TTY, comsoft::<G>, me.clone()) {
            Some(si) => {
                let _ = self.si.set(si);
            }
            None => kpanic(format_args!(
                "{}: can't establish soft interrupt",
                self.xname()
            )),
        }

        if console {
            // `com_enable_debugport`: the line break's interrupt and the carrier on.
            let mut l = self.line.lock();
            let mcr = l.mcr | MCR_DTR | MCR_RTS | MCR_IENABLE;
            l.set_mcr(mcr);
        }
        let _ = sc.port.set(self);
    }

    /// The part of `com_attach_subr` that says which UART was found and settles its FIFO.
    fn attach_fifo(&'static self, uart: Uart) {
        let given = self.line.lock().fifolen;
        let usual = |n: usize| if given == 0 { n } else { given };
        let (name, fifolen) = match uart {
            Uart::Unknown => ("unknown uart", None),
            Uart::Ns8250 => ("ns8250, no fifo", None),
            Uart::Ns16450 => ("ns16450, no fifo", None),
            Uart::Ns16550 => ("ns16550, no working fifo", None),
            Uart::Ns16550A => ("ns16550a", Some(usual(16))),
            Uart::St16650 => ("st16650, no working fifo", None),
            Uart::St16650V2 => ("st16650", Some(usual(32))),
            Uart::St16C654 => ("st16c654", Some(64)),
            Uart::Ti16750 => ("ti16750", Some(64)),
            Uart::Xr17V35X => ("xr17v35x", Some(256)),
            Uart::Pxa2X0 => ("pxa2x0", Some(32)),
            Uart::DwApb => {
                let cpr = self.line.lock().port.word(COM_CPR).unwrap_or(0);
                ("dw16550", Some(cpr_fifo_mode(cpr) as usize * 16))
            }
        };
        let mut fifolen = match fifolen {
            // The Allwinner H6 has DesignWare's UART without the register that tells its FIFO,
            // which it has; with the FIFO disabled `LSR_RXRDY` stays set. A FIFO of 1 byte.
            Some(0) => {
                printf(format_args!(": {name}\n"));
                1
            }
            Some(n) => {
                printf(format_args!(": {name}, {n} byte fifo\n"));
                n
            }
            None => {
                printf(format_args!(": {name}\n"));
                0
            }
        };
        if self.console.is_none() && fifolen != 0 && fifolen < FIFO_MAX {
            let probed = self.line.lock().port.fifo_probe(uart);
            // For safety, always use the smaller value.
            if fifolen > probed {
                printf(format_args!(
                    "{}: probed fifo depth: {probed} bytes\n",
                    self.xname()
                ));
                fifolen = probed;
            }
        }
        let mut l = self.line.lock();
        l.fifo = fifolen != 0;
        l.fifolen = fifolen.clamp(1, FIFO_MAX);
    }

    /// `comintr(sc)`: what arrived into the ring, what the modem lines did and the end of the
    /// output noted, until the UART has nothing more; 0 when the interrupt was not its.
    /// `usr` for DesignWare's, whose status register is read first, or its interrupt stays.
    pub fn intr(&'static self, usr: bool) -> i32 {
        let mut l = self.line.lock();
        if usr {
            let _ = l.port.read_past(COM_USR);
        }
        // Can't do squat without a tty.
        if l.life != Life::Ready || l.read(COM_IIR) & IIR_NOPEND != 0 {
            return 0;
        }

        let mut soft = false;
        let mut report = false;
        let mut budget = COM_IBUFSIZE;
        loop {
            let mut lsr = l.read(COM_LSR);
            while lsr & LSR_RXRDY != 0 && budget != 0 {
                budget -= 1;
                soft = true;
                let data = l.read(COM_DATA);
                if lsr & LSR_BI == 0 {
                    report |= l.push(data, lsr);
                } else if self.console.is_none() {
                    report |= l.push(0, lsr);
                } else {
                    // The operator asks for ddb, which may stay as long as it likes.
                    drop(l);
                    console_break();
                    l = self.line.lock();
                    if l.life == Life::Dead {
                        return 1;
                    }
                }
                lsr = l.read(COM_LSR);
            }

            let msr = l.read(COM_MSR);
            if msr != l.msr {
                soft |= l.modem_change(msr);
            }

            if lsr & LSR_TXRDY != 0 && l.sending {
                l.sending = false;
                l.sent = true;
                soft = true;
            }

            if l.read(COM_IIR) & IIR_NOPEND != 0 {
                break;
            }
            budget = budget.saturating_sub(1);
            if budget == 0 {
                // It has no end: nothing more until the soft interrupt has had its turn.
                l.masked = true;
                l.write(COM_IER, 0);
                soft = true;
                break;
            }
        }

        // Under the lock, where a detach has not disestablished it.
        if soft && let Some(si) = self.si.get() {
            si.schedule();
        }
        if report {
            let _ = Pin::static_ref(&self.diag_tmo).add_sec(60);
        }
        1
    }

    /// `comsoft(sc)`, and the half of `comintr` that is the tty's: the changes of the modem
    /// lines, the next output, and the characters of the ring to the line discipline.
    pub fn softint(&'static self) {
        let Some(tp) = self.tty() else {
            return;
        };
        let (ring, n, modem, sent, halted, masked) = {
            let mut l = self.line.lock();
            if l.life != Life::Ready {
                return;
            }
            let mut n = core::mem::take(&mut l.rxn);
            let ring = if n == 0 {
                None
            } else {
                let spare = l.spare.take();
                core::mem::replace(&mut l.rx, spare)
            };
            if !tp.t_state_isset(TS_ISOPEN) {
                n = 0;
            }
            if n != 0 && l.rtscts && l.mcr & MCR_RTS == 0 {
                // XXX
                let mcr = l.mcr | MCR_RTS;
                l.set_mcr(mcr);
            }
            let modems = core::mem::take(&mut l.modems);
            (
                ring,
                n,
                (l.modem, modems),
                core::mem::take(&mut l.sent),
                l.halt != 0,
                l.masked,
            )
        };

        let (changes, modems) = modem;
        for m in &changes[..modems] {
            self.modem_changed(tp, m);
        }

        if sent {
            tp.t_state_clr(TS_BUSY | TS_FLUSH);
            if halted {
                wakeup(ptr::from_ref(&tp.t_outq));
            }
            let _ = linesw(tp).start(tp);
        }

        let mut overruns = 0;
        if let Some(ring) = &ring {
            for &c in &ring[..n] {
                let [data, lsr] = c.to_le_bytes();
                overruns += u32::from(lsr & LSR_OE != 0);
                let _ = linesw(tp).rint(i32::from(data) | line_error(lsr), tp);
            }
        }

        if ring.is_some() || overruns != 0 || masked {
            let mut l = self.line.lock();
            if ring.is_some() {
                l.spare = ring;
            }
            if l.life != Life::Ready {
                return;
            }
            l.overflows += overruns;
            if overruns != 0 && l.errors == 0 {
                let _ = Pin::static_ref(&self.diag_tmo).add_sec(60);
            }
            l.errors += overruns;
            if l.masked {
                l.masked = false;
                let ier = l.ier;
                l.set_ier(ier);
            }
        }
    }

    /// One change of the modem lines, told to the tty.
    fn modem_changed(&self, tp: &Tty<G>, m: &ModemChange) {
        let on = |v: u8, bit: u8| i32::from(v & bit);
        ttytstamp_at(
            tp,
            on(m.old, MSR_CTS),
            on(m.new, MSR_CTS),
            on(m.old, MSR_DCD),
            on(m.new, MSR_DCD),
            m.at,
        );
        if m.moved & MSR_DCD != 0 && !self.line.lock().softcar() {
            let on = m.new & MSR_DCD != 0;
            if (m.old ^ m.new) & MSR_DCD == 0 {
                // It went and came back: a carrier that was lost has hung up all the same.
                self.carrier(tp, !on);
            }
            self.carrier(tp, on);
        }
        if m.moved & m.new & MSR_CTS != 0 && tp.t_cflag() & CRTSCTS != 0 {
            // The line is up and we want to do rts/cts flow control.
            let _ = linesw(tp).start(tp);
        }
    }

    /// `l_modem`: the carrier told to the line discipline, whose answer may lower the line.
    fn carrier(&self, tp: &Tty<G>, on: bool) {
        if !linesw(tp).modem(tp, on) {
            let mut l = self.line.lock();
            if l.life == Life::Ready {
                let mcr = l.mcr & !l.dtr;
                l.set_mcr(mcr);
            }
        }
    }

    /// `comdiag(sc)`: what was lost in the last minute.
    fn diag(&'static self) {
        let (overflows, floods) = {
            let mut l = self.line.lock();
            l.errors = 0;
            (
                core::mem::take(&mut l.overflows),
                core::mem::take(&mut l.floods),
            )
        };
        hal::prf::log(
            LOG_WARNING,
            format_args!(
                "{}: {overflows} silo overflow{}, {floods} ibuf overflow{}\n",
                self.xname(),
                if overflows == 1 { "" } else { "s" },
                if floods == 1 { "" } else { "s" }
            ),
        );
    }

    /// `com_raisedtr(sc)`, for whoever still waits for the line.
    fn raise_dtr(&self) {
        let mut l = self.line.lock();
        if l.life == Life::Ready && core::mem::take(&mut l.raise_dtr) {
            let mcr = l.mcr | MCR_DTR | MCR_RTS;
            l.set_mcr(mcr);
        }
    }

    /// `compwroff(sc)`: the line down, if the last close hangs up, and the UART quiet.
    fn power_off(&self, l: &mut Line, tp: &Tty<G>) {
        l.raise_dtr = false;
        l.lcr &= !LCR_SBREAK;
        l.write(COM_LCTL, l.lcr);
        let ier = if l.uart == Uart::Pxa2X0 { IER_EUART } else { 0 };
        l.set_ier(ier);
        if tp.t_cflag() & HUPCL != 0 && !l.softcar() {
            // XXX perhaps only clear DTR
            l.set_mcr(0);
        }

        l.port.drain();

        // Turn the FIFO off; enter sleep mode if possible.
        l.write(COM_FIFO, 0);
        delay(100);
        if l.read(COM_LSR) & LSR_RXRDY != 0 {
            let _ = l.read(COM_DATA);
        }
        delay(100);
        l.write(COM_FIFO, FIFO_RCV_RST | FIFO_XMT_RST);

        if self.console.is_none() {
            l.sleep();
        }
    }

    /// `com_resume(sc)`: the UART as the line was.
    fn resume(&'static self) {
        let l = self.line.lock();
        let Some(tp) = self.tty().filter(|tp| tp.t_state_isset(TS_ISOPEN)) else {
            if let Some(c) = &self.console {
                cominit(&l.port, c.rate, if c.freq == 0 { COM_FREQ } else { c.freq });
            }
            return;
        };
        if self.console.is_none() {
            l.wake();
        }
        match comspeed(self.freq.into(), tp.t_ospeed().into()) {
            Ok(ospeed) if ospeed != 0 => l.set_divisor(l.lcr, ospeed),
            _ => l.write(COM_LCTL, l.lcr),
        }
        l.reset_fifo(tp.t_ispeed());
        l.write(COM_MCR, l.mcr);
        l.write(COM_IER, l.ier);
    }

    /// `com_activate(self, act)`.
    pub fn activate(&'static self, act: i32) -> Result<(), Errno> {
        match act {
            DVACT_SUSPEND => {
                if self.dtr_tmo.del() {
                    // Make sure DTR gets raised upon resume.
                    let mut l = self.line.lock();
                    if core::mem::take(&mut l.raise_dtr) {
                        l.mcr |= MCR_DTR | MCR_RTS;
                    }
                }
                let _ = self.diag_tmo.del();
            }
            DVACT_RESUME => self.resume(),
            DVACT_DEACTIVATE if self.console.is_some() => return Err(Errno::EBUSY),
            _ => {}
        }
        Ok(())
    }

    /// `com_detach(self, flags)`: the line dead for the interrupt and every entry, its open
    /// instances and whoever sleeps in one gone, and only then its timeouts, its soft interrupt,
    /// its tty and its rings.
    pub fn detach(&'static self) {
        self.gone.store(true, Ordering::Relaxed);
        {
            let mut l = self.line.lock();
            l.life = Life::Dead;
            l.write(COM_IER, 0);
        }

        // Nuke the vnodes for any open instances.
        let maj = chr_major_of::<G, ComDev<G>>().unwrap_or(COMMAJOR);
        if try_devsw::<G>().is_some() {
            vdevgone::<G>(maj, self.unit, self.unit, VCHR);
            vdevgone::<G>(maj, self.unit | CUA, self.unit | CUA, VCHR);
        }

        let _ = self.dtr_tmo.del_barrier();
        let _ = self.diag_tmo.del_barrier();
        if let Some(si) = self.si.get() {
            softintr_disestablish(*si);
        }

        // Detach and free the tty.
        if let Some(tp) = self.tty() {
            let _ = linesw(tp).close(tp, FNONBLOCK, None);
            tp.t_state_clr(TS_BUSY | TS_FLUSH);
            let _ = ttyclose(tp);
            // An open that waits for the carrier, a change of speed that waits for the output.
            wakeup(ptr::from_ref(&tp.t_rawq));
            wakeup(ptr::from_ref(&tp.t_outq));
            ttyfree(tp);
        }

        let rings = {
            let mut l = self.line.lock();
            l.rxn = 0;
            (l.rx.take(), l.spare.take())
        };
        drop(rings);
        self.release();
    }

    /// Gives the registers back, when they are this line's and not the console's. Of a line that is
    /// detached, or that an attachment made and could not attach.
    pub fn release(&self) {
        let port = core::mem::replace(&mut self.line.lock().port, Port::gone());
        port.unmap();
    }

    /// The part of `comopen` that a line nobody has open needs: the tty's settings, the UART
    /// awake, empty, and its interrupts on.
    fn open_line(&'static self, tp: &Tty<G>, cua: bool) -> Result<(), Errno> {
        tp.t_state_set(TS_WOPEN);
        ttychars(tp);
        tp.set_t_iflag(TTYDEF_IFLAG);
        tp.set_t_oflag(TTYDEF_OFLAG);
        let rate = self.console.map_or(TTYDEF_SPEED as i32, |c| c.rate);
        tp.set_t_ispeed(rate);
        tp.set_t_ospeed(rate);
        let mut cflag = TTYDEF_CFLAG;
        {
            let mut l = self.line.lock();
            for (flag, bit) in [
                (TIOCFLAG_CLOCAL, CLOCAL),
                (TIOCFLAG_CRTSCTS, CRTSCTS),
                (TIOCFLAG_MDMBUF, MDMBUF),
            ] {
                if l.swflags & flag != 0 {
                    cflag |= bit;
                }
            }
            l.initialize = true;
        }
        tp.set_t_cflag(cflag);
        tp.set_t_lflag(TTYDEF_LFLAG);

        let _ = self.param(tp, &tp.termios());
        ttsetwater(tp);

        let mut l = self.line.lock();
        if l.life == Life::Dead {
            return Err(Errno::ENXIO);
        }
        l.rxn = 0;
        l.modems = 0;
        l.rtscts = cflag & CRTSCTS != 0;

        if self.console.is_none() {
            l.wake();
        }
        l.reset_fifo(tp.t_ispeed());

        // Flush any pending I/O.
        for _ in 0..COM_IBUFSIZE {
            if l.read(COM_LSR) & LSR_RXRDY == 0 {
                break;
            }
            let _ = l.read(COM_DATA);
        }

        // You turn me on, baby!
        l.life = Life::Ready;
        l.raise_dtr = false;
        l.masked = false;
        l.set_mcr(MCR_DTR | MCR_RTS | MCR_IENABLE);
        let mut ier = IER_ERXRDY | IER_ERLS | IER_EMSC;
        if l.uart == Uart::Pxa2X0 {
            ier |= IER_EUART | IER_ERXTOUT;
        }
        l.set_ier(ier);

        l.msr = l.read(COM_MSR);
        if l.softcar() || cua || l.msr & MSR_DCD != 0 || cflag & MDMBUF != 0 {
            tp.t_state_set(TS_CARR_ON);
        } else {
            tp.t_state_clr(TS_CARR_ON);
        }
        Ok(())
    }

    /// `comopen` of the tty, not the calling unit, waits for the carrier and for the calling unit
    /// to be closed.
    fn wait_carrier(&self, tp: &Tty<G>) -> Result<(), Errno> {
        loop {
            {
                let l = self.line.lock();
                if l.life == Life::Dead {
                    return Err(Errno::ENXIO);
                }
                if !l.cua && (tp.t_cflag() & CLOCAL != 0 || tp.t_state_isset(TS_CARR_ON)) {
                    return Ok(());
                }
            }
            tp.t_state_set(TS_WOPEN);
            let slept = ttysleep(
                tp,
                ptr::from_ref(&tp.t_rawq).cast(),
                TTIPRI | PCATCH,
                TTOPEN,
            );
            // If TS_WOPEN has been reset, that means the cua device has been closed. We don't
            // want to fail in that case, so just go around again.
            if let Err(e) = slept
                && tp.t_state_isset(TS_WOPEN)
            {
                tp.t_state_clr(TS_WOPEN);
                let mut l = self.line.lock();
                if !l.cua && !tp.t_state_isset(TS_ISOPEN) && l.life == Life::Ready {
                    self.power_off(&mut l, tp);
                }
                return Err(e);
            }
        }
    }

    /// The registers for `t`, whose speed divides the clock by `ospeed`; what of the line the
    /// tty's half of [`Com::param`] needs.
    fn program(l: &mut Line, t: &Termios, ospeed: i32, speed_changes: bool) {
        let mut lcr = l.lcr & LCR_SBREAK
            | match t.c_cflag & CSIZE {
                CS5 => LCR_5BITS,
                CS6 => LCR_6BITS,
                CS7 => LCR_7BITS,
                _ => LCR_8BITS,
            };
        if t.c_cflag & PARENB != 0 {
            lcr |= LCR_PENAB;
            if t.c_cflag & PARODD == 0 {
                lcr |= LCR_PEVEN;
            }
        }
        if t.c_cflag & CSTOPB != 0 {
            lcr |= LCR_STOPB;
        }
        l.lcr = lcr;

        if ospeed == 0 {
            let mcr = l.mcr & !MCR_DTR;
            l.set_mcr(mcr);
        }

        // Set the FIFO threshold based on the receive speed, if we are changing it.
        if speed_changes {
            if ospeed != 0 {
                l.set_divisor(lcr, ospeed);
                let mcr = l.mcr | MCR_DTR;
                l.set_mcr(mcr);
            } else {
                l.write(COM_LCTL, lcr);
            }
            if l.fifo {
                let trigger = if t.c_ispeed <= 1200 {
                    FIFO_TRIGGER_1
                } else {
                    FIFO_TRIGGER_8
                };
                if l.uart == Uart::Ti16750 {
                    l.write(COM_LCTL, lcr | LCR_DLAB);
                    l.write(COM_FIFO, FIFO_ENABLE | FIFO_ENABLE_64BYTE | trigger);
                    l.write(COM_LCTL, lcr);
                } else {
                    l.write(COM_FIFO, FIFO_ENABLE | trigger);
                }
            }
        } else {
            l.write(COM_LCTL, lcr);
        }

        // When not using CRTSCTS, RTS follows DTR.
        l.rtscts = t.c_cflag & CRTSCTS != 0;
        l.dtr = if l.rtscts {
            MCR_DTR
        } else {
            let mcr = if l.mcr & MCR_DTR != 0 {
                l.mcr | MCR_RTS
            } else {
                l.mcr & !MCR_RTS
            };
            if mcr != l.mcr {
                l.set_mcr(mcr);
            }
            MCR_DTR | MCR_RTS
        };
    }
}

impl<G: ProcGlue> TtyDriver<G> for Com<G> {
    /// `comstart(tp)`: as much of the output queue as the transmitter takes, and its interrupt
    /// on; the interrupt off when there is nothing to send, or the other side is not ready.
    fn start(&self, tp: &Tty<G>) {
        {
            let mut l = self.line.lock();
            if l.life == Life::Dead || tp.t_state_isset(TS_BUSY) {
                return;
            }
            let stopped = tp.t_state_isset(TS_TIMEOUT | TS_TTSTOP)
                || l.halt != 0
                || (tp.t_cflag() & CRTSCTS != 0 && l.msr & MSR_CTS == 0);
            let mut buf = [0u8; FIFO_MAX];
            let n = if stopped {
                0
            } else {
                tp.t_outq.q_to_b(&mut buf[..l.fifolen])
            };
            if n == 0 {
                if l.ier & IER_ETXRDY != 0 {
                    let ier = l.ier & !IER_ETXRDY;
                    l.set_ier(ier);
                }
                if stopped {
                    return;
                }
            } else {
                tp.t_state_set(TS_BUSY);
                l.sending = true;
                // Enable transmit completion interrupts.
                if l.ier & IER_ETXRDY == 0 {
                    let ier = l.ier | IER_ETXRDY;
                    l.set_ier(ier);
                }
                for &c in &buf[..n] {
                    l.write(COM_DATA, c);
                }
                explicit_bzero(&mut buf[..n]);
            }
        }
        // The queue has room for whoever waited, out of the line's lock.
        ttwakeupwr(tp);
    }

    /// `comparam(tp, t)`: the line as `t` says, `EINVAL` for a speed it cannot have.
    ///
    /// The transmit FIFO is empty before the speed changes, or some revisions of the UART hang:
    /// a busy one is waited for.
    fn param(&self, tp: &Tty<G>, t: &Termios) -> Result<(), Errno> {
        let ospeed = comspeed(self.freq.into(), t.c_ospeed.into())?;
        if t.c_ispeed != 0 && t.c_ispeed != t.c_ospeed {
            return Err(Errno::EINVAL);
        }

        let follows_carrier = loop {
            let mut l = self.line.lock();
            if l.life == Life::Dead {
                return Err(Errno::ENXIO);
            }
            let speed_changes = l.initialize || tp.t_ispeed() != t.c_ispeed;
            if speed_changes && ospeed != 0 && tp.t_state_isset(TS_BUSY) {
                l.halt += 1;
                drop(l);
                let slept = ttysleep(
                    tp,
                    ptr::from_ref(&tp.t_outq).cast(),
                    TTOPRI | PCATCH,
                    "comprm",
                );
                self.line.lock().halt -= 1;
                if let Err(e) = slept {
                    self.start(tp);
                    return Err(e);
                }
                continue;
            }
            l.initialize = false;
            Self::program(&mut l, t, ospeed, speed_changes);
            break l.msr & MSR_DCD == 0 && !l.softcar();
        };

        // And copy to tty.
        tp.set_t_ispeed(t.c_ispeed);
        tp.set_t_ospeed(t.c_ospeed);
        let oldcflag = tp.t_cflag();
        tp.set_t_cflag(t.c_cflag);

        // If DCD is off and MDMBUF is changed, ask the tty layer if we should stop the device.
        if follows_carrier && (oldcflag ^ t.c_cflag) & MDMBUF != 0 {
            self.carrier(tp, false);
        }

        // Just to be sure...
        self.start(tp);
        Ok(())
    }
}

/// `lsrmap`: a character's errors as the line discipline takes them; a break is a framing error.
fn line_error(lsr: u8) -> i32 {
    let mut error = 0;
    if lsr & LSR_PE != 0 {
        error |= TTY_PE;
    }
    if lsr & (LSR_FE | LSR_BI) != 0 {
        error |= TTY_FE;
    }
    error
}

/// The line behind a handler's argument.
fn com_of<G: ProcGlue>(arg: &AnyArc) -> Option<&'static Com<G>> {
    arg.downcast_ref::<ComRef<G>>().map(|c| c.0)
}

/// `comintr`, as an attachment establishes it, with [`Com::handle`].
pub fn comintr<G: ProcGlue>(arg: &AnyArc, _irq: &InIrq) -> i32 {
    com_of::<G>(arg).map_or(0, |c| c.intr(false))
}

/// `com_acpi_intr_designware`: [`comintr`] of a UART whose status register is read first.
pub fn comintr_designware<G: ProcGlue>(arg: &AnyArc, _irq: &InIrq) -> i32 {
    com_of::<G>(arg).map_or(0, |c| c.intr(true))
}

/// `comsoft`, as the soft interrupt's handler.
fn comsoft<G: ProcGlue>(arg: &AnyArc) {
    if let Some(c) = com_of::<G>(arg) {
        c.softint();
    }
}

/// `comdiag`, as the timeout's function.
fn comdiag<G: ProcGlue>(arg: &AnyArc) {
    if let Some(c) = com_of::<G>(arg) {
        c.diag();
    }
}

/// `com_raisedtr`, as the timeout's function.
fn com_raisedtr<G: ProcGlue>(arg: &AnyArc) {
    if let Some(c) = com_of::<G>(arg) {
        c.raise_dtr();
    }
}

/// `com_cd.cd_devs[DEVUNIT(dev)]`: the line of `dev`; `ENXIO` for no such unit, one that has no
/// line, or one that is gone. The units are read under autoconf's lock (`IPL_NONE`).
fn com_sc<G: ProcGlue>(dev: Dev) -> Result<&'static Com<G>, Errno> {
    COM_UNITS
        .get(devunit(dev))
        .and_then(|dv| dv.softc().downcast_ref::<ComSoftc<G>>()?.com())
        .filter(|c| !c.dead())
        .ok_or(Errno::ENXIO)
}

/// The line of `dev` and its tty, for the entries of an open one.
fn com_open<G: ProcGlue>(dev: Dev) -> Result<(&'static Com<G>, &'static Tty<G>), Errno> {
    let sc = com_sc::<G>(dev)?;
    Ok((sc, sc.tty().ok_or(Errno::ENXIO)?))
}

/// `comopen`: the first open sets the line up; the tty waits for a carrier, the calling unit does
/// not.
pub fn comopen<G: ProcGlue>(dev: Dev, flag: i32, p: &Thread<G>) -> Result<(), Errno> {
    let sc = com_sc::<G>(dev)?;
    if sc.tty.get().is_none()
        && let Err(second) = sc.tty.set(ttymalloc::<G>(1_000_000))
    {
        // Another open was faster while this one slept.
        ttyfree(&second);
    }
    let tp = sc.tty().ok_or(Errno::ENXIO)?;
    tp.set_driver(sc);

    let cua = devcua(dev);
    if !tp.t_state_isset(TS_ISOPEN) {
        tp.t_dev.set(dev);
        sc.open_line(tp, cua)?;
    } else if tp.t_state_isset(TS_XCLUDE) && suser(p).is_err() {
        return Err(Errno::EBUSY);
    }

    if cua {
        if tp.t_state_isset(TS_ISOPEN) {
            // Ah, but someone already is dialed in...
            return Err(Errno::EBUSY);
        }
        sc.line.lock().cua = true; // We go into CUA mode.
    } else if flag & O_NONBLOCK != 0 {
        if sc.line.lock().cua {
            // Opening TTY non-blocking... but the CUA is busy.
            return Err(Errno::EBUSY);
        }
    } else {
        sc.wait_carrier(tp)?;
    }

    tp.t_dev.set(dev);
    linesw(tp).open(dev, tp, p)
}

/// `comclose`.
pub fn comclose<G: ProcGlue>(dev: Dev, flag: i32, p: Option<&Thread<G>>) -> Result<(), Errno> {
    // A line that is gone is its detach's to close.
    let Ok((sc, tp)) = com_open::<G>(dev) else {
        return Ok(());
    };
    // XXX This is for cons.c.
    if !tp.t_state_isset(TS_ISOPEN) {
        return Ok(());
    }

    let _ = linesw(tp).close(tp, flag, p);
    {
        let mut l = sc.line.lock();
        if l.life == Life::Dead {
            return Ok(());
        }
        if tp.t_state_isset(TS_WOPEN) {
            // The tty device is waiting for carrier; drop dtr then re-raise.
            let mcr = l.mcr & !(MCR_DTR | MCR_RTS);
            l.set_mcr(mcr);
            l.raise_dtr = true;
            let _ = Pin::static_ref(&sc.dtr_tmo).add_sec(2);
        } else {
            // No one else waiting; turn off the uart.
            sc.power_off(&mut l, tp);
        }
        l.sending = false;
        l.sent = false;
        l.cua = false;
        tp.t_state_clr(TS_BUSY | TS_FLUSH);
    }
    ttyclose(tp)
}

/// `comioctl`: the line discipline's, the terminal's, and then the line's own.
pub fn comioctl<G: ProcGlue>(
    dev: Dev,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let (sc, tp) = com_open::<G>(dev)?;
    if linesw(tp).ioctl(tp, cmd, data, flag, p)? || ttioctl(tp, cmd, data, flag, p)? {
        return Ok(());
    }

    // The privilege is asked before the lock, and before the argument is looked at.
    if cmd == TIOCSFLAGS && suser(p).is_err() {
        return Err(Errno::EPERM);
    }
    let live = || -> Result<MutexedGuard<'_, Line>, Errno> {
        let l = sc.line.lock();
        if l.life == Life::Dead {
            return Err(Errno::ENXIO);
        }
        Ok(l)
    };

    match cmd {
        TIOCSBRK | TIOCCBRK => {
            let mut l = live()?;
            if cmd == TIOCSBRK {
                l.lcr |= LCR_SBREAK;
            } else {
                l.lcr &= !LCR_SBREAK;
            }
            l.write(COM_LCTL, l.lcr);
        }
        TIOCSDTR => {
            let mut l = live()?;
            let mcr = l.mcr | l.dtr;
            l.set_mcr(mcr);
        }
        TIOCCDTR => {
            let mut l = live()?;
            let mcr = l.mcr & !l.dtr;
            l.set_mcr(mcr);
        }
        TIOCMSET | TIOCMBIS | TIOCMBIC => {
            let bits = tiocm_xxx2mcr(int_arg(data)?);
            let mut l = live()?;
            let mcr = match cmd {
                TIOCMSET => l.mcr & !(MCR_DTR | MCR_RTS) | bits,
                TIOCMBIS => l.mcr | bits,
                _ => l.mcr & !bits,
            };
            l.set_mcr(mcr);
        }
        TIOCMGET => {
            let bits = live()?.modem_bits();
            int_ret(data, bits)?;
        }
        TIOCGFLAGS => {
            let flags = live()?.swflags;
            int_ret(data, flags)?;
        }
        TIOCSFLAGS => {
            let mut flags = int_arg(data)?
                & (TIOCFLAG_SOFTCAR
                    | TIOCFLAG_CLOCAL
                    | TIOCFLAG_CRTSCTS
                    | TIOCFLAG_MDMBUF
                    | TIOCFLAG_PPS);
            if sc.console.is_some() {
                flags |= TIOCFLAG_SOFTCAR;
            }
            live()?.swflags = flags;
        }
        _ => return Err(Errno::ENOTTY),
    }
    Ok(())
}

/// `tiocm_xxx2mcr(data)`.
fn tiocm_xxx2mcr(data: i32) -> u8 {
    let mut m = 0;
    if data & TIOCM_DTR != 0 {
        m |= MCR_DTR;
    }
    if data & TIOCM_RTS != 0 {
        m |= MCR_RTS;
    }
    m
}

/// `*(int *)data`: an ioctl's argument.
fn int_arg(data: &[u8]) -> Result<i32, Errno> {
    pod_from_bytes::<i32>(data).ok_or(Errno::EINVAL)
}

/// `*(int *)data = v`.
fn int_ret(data: &mut [u8], v: i32) -> Result<(), Errno> {
    if pod_to_bytes(&v, data) {
        Ok(())
    } else {
        Err(Errno::EINVAL)
    }
}

/// `cdev_tty_init(NCOM,com)`: com(4)'s row of the device switch.
pub struct ComDev<G>(PhantomData<fn() -> G>);

impl<G> ComDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> CharDevice<G> for ComDev<G> {
    fn open(&self, dev: Dev, oflags: i32, _devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        comopen(dev, oflags, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        _devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        comclose(dev, fflag, p)
    }

    /// `comread`.
    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        let (_, tp) = com_open::<G>(dev)?;
        linesw(tp).read(tp, uio, ioflag)
    }

    /// `comwrite`.
    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        let (_, tp) = com_open::<G>(dev)?;
        linesw(tp).write(tp, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        comioctl(dev, cmd, data, fflag, p)
    }

    /// `comstop(tp, flag)`: what is in the FIFO goes out all the same; the queue is flushed.
    fn stop(&self, tp: &Tty<G>, _rw: i32) -> Result<(), Errno> {
        let _s = splraise(IPL_TTY);
        if tp.t_state_isset(TS_BUSY) && !tp.t_state_isset(TS_TTSTOP) {
            tp.t_state_set(TS_FLUSH);
        }
        Ok(())
    }

    /// `comtty(dev)`.
    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        com_sc::<G>(dev).ok()?.tty().and_then(PoolArc::from_ref)
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    /// `ttkqfilter`.
    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        ttkqfilter_row(self, dev, kn)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The line over com.rs's model of a UART (`testuart`), its tty the kernel's over the event
    // tests' glue (`Kg`), its device attached by hand in the one table of units. A test is the
    // wire and the interrupt controller: it moves the model and calls `comintr` at `IPL_TTY`
    // while the model asks for it. What QEMU does not give (a break, the modem lines, a port that
    // answers without end) is proved here.

    use std::sync::{Arc, MutexGuard};
    use std::vec::Vec;

    use sysdefs::dev::termios::{ECHO, ICANON, INPCK, OPOST, PARMRK, TIOCEXCL};

    use super::*;
    use crate::dev::autoconf::{TREE, autoconf_test_reset, config_attach_by_hand};
    use crate::dev::cons::cons_test_lock;
    use crate::dev::device::{
        Aux, Bus, ConfigRow, DV_TTY, DevRef, Devclass, Driver, DriverOps, Ident, Match, Typed,
    };
    use crate::dev::ic::com::testuart::Model;
    use crate::dev::ic::comreg::{MCR_LOOPBACK, MSR_TERI};
    use crate::file::event::tests::{Kg, T, setup, thread_of};
    use crate::testutil::{self, printf_count};

    /// A bus that hands its child the line to name.
    struct Ports;

    impl Bus for Ports {
        type Args = Option<&'static Com<Kg>>;
        const MISS: &'static str = "not a test port";
    }

    /// com(4) attached by hand, as an attachment does.
    struct ByHand;

    impl Driver for ByHand {
        const NAME: &'static [u8] = b"com";
        const CLASS: Devclass = DV_TTY;
        type Bus = Ports;
        type Softc = ComSoftc<Kg>;

        fn units() -> &'static UnitTable {
            &COM_UNITS
        }
        fn softc(_id: &Ident<'_>) -> ComSoftc<Kg> {
            ComSoftc::new()
        }
        fn probe(_parent: Option<&DevRef>, _m: &Match, _line: &Option<&'static Com<Kg>>) -> i32 {
            1
        }
        fn attach(
            _parent: Option<&DevRef>,
            _dev: &DevRef,
            sc: &ComSoftc<Kg>,
            line: &Option<&'static Com<Kg>>,
        ) {
            if let Some(com) = line {
                com.attach_subr(sc);
            }
        }
    }

    static BY_HAND: Typed<ByHand> = Typed::NEW;

    /// The fake `cfdata` row of [`BY_HAND`].
    struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &BY_HAND
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    static ROW: Row = Row;

    /// Fresh memory, no device in the tree and no unit: an earlier test's are its memory.
    ///
    /// The levels' masks are set, as on the machine: a soft interrupt that `comintr` scheduled
    /// runs as soon as the level falls. They are the process's, and the interrupt controllers'
    /// tests set them too: left to those, what a test sees would depend on which ran first.
    fn memory() -> MutexGuard<'static, ()> {
        let g = testutil::pages_install(4 << 20);
        hal::cpu::intr::init_smask();
        testutil::kernel_maps_install();
        autoconf_test_reset();
        COM_UNITS.forget(&mut TREE.lock());
        g
    }

    /// The line `unit` over a UART of `kind` that keeps `depth` characters, attached.
    fn line(
        unit: i32,
        kind: Uart,
        depth: usize,
        console: Option<ComConsole>,
    ) -> (&'static Com<Kg>, Arc<Model>) {
        let model = Model::new(kind, depth);
        (attached(unit, &model, Uart::Unknown, console), model)
    }

    /// The line `unit` over `model`, whose attachment says that it is `uart`.
    fn attached(
        unit: i32,
        model: &Arc<Model>,
        uart: Uart,
        console: Option<ComConsole>,
    ) -> &'static Com<Kg> {
        let mut name = [0u8; 16];
        let text = std::format!("comt{unit}");
        name[..text.len()].copy_from_slice(text.as_bytes());
        let com = Com::new(
            &name,
            unit,
            ComHw {
                port: model.port(),
                uart,
                freq: COM_FREQ,
                fifolen: 0,
                console,
            },
        );
        let _dv = config_attach_by_hand(&ROW, unit, &Aux::Typed(&Some(com)));
        com
    }

    /// A PC's port.
    fn pc(unit: i32) -> (&'static Com<Kg>, Arc<Model>) {
        line(unit, Uart::Ns16550A, 16, None)
    }

    /// The interrupt controller: `comintr` while the UART asks for it, and then its soft
    /// interrupt.
    fn interrupt(com: &'static Com<Kg>, model: &Model) {
        hard(com, model);
        com.softint();
    }

    /// `comintr` alone, at the level of its interrupt. The soft interrupt runs when this ends,
    /// unless its caller is at that level already.
    fn hard(com: &'static Com<Kg>, model: &Model) {
        let _s = splraise(IPL_TTY);
        while model.interrupts() && com.intr(false) != 0 {}
    }

    fn tty_dev(unit: i32) -> Dev {
        makedev(8, unit as u32)
    }

    fn cua_dev(unit: i32) -> Dev {
        makedev(8, CUA | unit as u32)
    }

    /// `unit` open, with no wait for a carrier and no line editing, and its carrier up.
    fn opened(unit: i32, com: &'static Com<Kg>, model: &Model, p: T) -> &'static Tty<Kg> {
        model.set_lines(MSR_DCD | MSR_CTS);
        assert_eq!(comopen(tty_dev(unit), 0, p), Ok(()));
        let tp = com.tty().unwrap();
        assert!(tp.t_state_isset(TS_ISOPEN) && tp.t_state_isset(TS_CARR_ON));
        tp.set_t_lflag(0);
        tp.set_t_oflag(tp.t_oflag() & !OPOST);
        tp
    }

    /// What the tty has for its readers, the quotes that `PARMRK` sets taken off.
    fn queued(tp: &Tty<Kg>) -> Vec<u8> {
        std::iter::from_fn(|| u32::try_from(tp.t_rawq.getc()).ok())
            .map(|c| c.to_le_bytes()[0])
            .collect()
    }

    /// What the UART lost and what the next report counts.
    fn lost(com: &Com<Kg>) -> (u32, u32) {
        let l = com.line.lock();
        (l.overflows, l.errors)
    }

    fn ioctl(dev: Dev, cmd: u64, arg: i32, p: T) -> Result<i32, Errno> {
        let mut data = arg.to_ne_bytes();
        comioctl(dev, cmd, &mut data, 0, p)?;
        Ok(i32::from_ne_bytes(data))
    }

    /// A user who is not the superuser.
    fn user(pid: i32) -> T {
        let user = thread_of(pid);
        let mut ids = crate::proc::cred::Ucred::new();
        ids.cr_uid.set(1000);
        drop(
            user.process()
                .set_ucred(crate::proc::cred::CredRef::new(ids)),
        );
        drop(user.set_cred(user.process().ucred()));
        user
    }

    #[test]
    fn an_attachment_says_which_uart_and_leaves_it_quiet() {
        let _g = memory();
        let _p = setup(4301);
        let table = [
            (Uart::Ns8250, 1, ": ns8250, no fifo\n", 1),
            (Uart::Ns16450, 1, ": ns16450, no fifo\n", 1),
            (Uart::Ns16550, 1, ": ns16550, no working fifo\n", 1),
            (Uart::Ns16550A, 16, ": ns16550a, 16 byte fifo\n", 16),
            (Uart::St16650V2, 32, ": st16650, 32 byte fifo\n", 32),
            (Uart::Ti16750, 64, ": ti16750, 64 byte fifo\n", 64),
        ];
        for (unit, (kind, depth, says, takes)) in (0..).zip(table) {
            let before = printf_count(says);
            let (com, model) = line(unit, kind, depth, None);
            assert!(printf_count(says) > before, "{says}");
            assert_eq!(com.line.lock().uart, kind, "{says}");
            assert_eq!(com.line.lock().fifolen, takes, "{says}");
            let s = model.state();
            assert_eq!((s.ier, s.mcr, s.fcr & FIFO_ENABLE), (0, 0, 0), "{says}");
        }
        // One that keeps less than its kind says is written no more than it keeps.
        let (com, _model) = line(9, Uart::Ns16550A, 8, None);
        assert!(printf_count("comt9: probed fifo depth: 8 bytes\n") >= 1);
        assert_eq!(com.line.lock().fifolen, 8);
    }

    #[test]
    fn an_open_sets_the_line_up_and_the_last_close_hangs_up() {
        let _g = memory();
        let p = setup(4302);
        let (com, model) = pc(0);
        // Its interrupt is nobody's before the first open.
        model.receive(b"early", 0);
        assert_eq!(com.intr(false), 0);

        let tp = opened(0, com, &model, p);
        assert_eq!(
            queued(tp),
            b"",
            "what came before the open is not its reader's"
        );
        assert_eq!((tp.t_ispeed(), tp.t_ospeed()), (9600, 9600));
        assert_eq!(tp.t_cflag(), TTYDEF_CFLAG);
        {
            let s = model.state();
            assert_eq!(s.divisor, [12, 0], "115200 / 9600");
            assert_eq!(s.lcr, LCR_8BITS);
            assert_eq!(s.mcr, MCR_DTR | MCR_RTS | MCR_IENABLE);
            assert_eq!(s.ier, IER_ERXRDY | IER_ERLS | IER_EMSC);
            assert_eq!(s.fcr & FIFO_ENABLE, FIFO_ENABLE);
        }
        assert_eq!(comclose(tty_dev(0), 0, Some(p)), Ok(()));
        assert!(!tp.t_state_isset(TS_ISOPEN));
        let s = model.state();
        assert_eq!((s.ier, s.mcr, s.fcr & FIFO_ENABLE), (0, 0, 0));
        drop(s);
        // The second open finds the same tty.
        assert!(ptr::eq(opened(0, com, &model, p), tp));
        assert_eq!(comclose(tty_dev(0), 0, Some(p)), Ok(()));
        // A unit that nobody has.
        assert_eq!(comopen(tty_dev(7), 0, p), Err(Errno::ENXIO));
        assert_eq!(comopen(tty_dev(100), 0, p), Err(Errno::ENXIO));
        // One whose attachment failed has a device and no line.
        let none: Option<&'static Com<Kg>> = None;
        let _dv = config_attach_by_hand(&ROW, 7, &Aux::Typed(&none));
        assert!(COM_UNITS.get(7).is_some());
        assert_eq!(comopen(tty_dev(7), 0, p), Err(Errno::ENXIO));
    }

    #[test]
    fn what_arrives_reaches_the_reader_in_order_with_its_errors_marked() {
        let _g = memory();
        let p = setup(4303);
        let (com, model) = pc(1);
        let tp = opened(1, com, &model, p);
        model.receive(b"hello, ", 0);
        model.receive(b"world", 0);
        interrupt(com, &model);
        assert_eq!(queued(tp), b"hello, world");

        // PARMRK marks a character that came with an error; without INPCK parity is not looked at.
        tp.set_t_iflag(PARMRK);
        model.receive(b"a", LSR_PE);
        model.receive(b"b", LSR_FE);
        interrupt(com, &model);
        assert_eq!(queued(tp), b"a\xff\0b");
        tp.set_t_iflag(PARMRK | INPCK);
        model.receive(b"a", LSR_PE);
        interrupt(com, &model);
        assert_eq!(queued(tp), b"\xff\0a");
        // A break, off the console, is a NUL with a framing error, and what nobody has read goes.
        model.receive(b"unread", 0);
        model.receive(b"z", LSR_BI);
        model.receive(b"\xff", 0);
        interrupt(com, &model);
        assert_eq!(queued(tp), b"\xff\0\0\xff\xff");

        // The UART lost some: counted for the report of the next minute.
        assert_eq!(com.line.lock().overflows, 0);
        model.receive(&[b'o'; 20], 0);
        interrupt(com, &model);
        assert_eq!(queued(tp).len(), 16);
        assert_eq!(lost(com), (1, 1));
        com.diag();
        assert_eq!(lost(com), (0, 0));
        assert_eq!(comclose(tty_dev(1), 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_full_ring_loses_the_newest_and_never_writes_past_its_end() {
        let _g = memory();
        let p = setup(4304);
        let (com, model) = pc(2);
        let tp = opened(2, com, &model, p);
        let mut t = tp.termios();
        t.c_cflag |= CRTSCTS;
        assert_eq!(com.param(tp, &t), Ok(()));
        {
            let _s = splraise(IPL_TTY);
            let mut sent = 0;
            while sent < COM_IBUFSIZE + 40 {
                model.receive(&[b'r'; 8], 0);
                sent += 8;
                assert_eq!(com.intr(false), 1);
                // The other side is told to stop before the ring is full.
                let asks = model.state().mcr & MCR_RTS == 0;
                assert_eq!(asks, sent >= COM_IHIGHWATER, "after {sent}");
            }
            let l = com.line.lock();
            assert_eq!((l.rxn, l.floods), (COM_IBUFSIZE, 40));
        }
        com.softint();
        {
            let l = com.line.lock();
            assert_eq!(l.rxn, 0);
            assert!(l.rx.is_some() && l.spare.is_some(), "both rings are back");
        }
        assert_ne!(model.state().mcr & MCR_RTS, 0, "and to go on");
        let _ = queued(tp);
        assert_eq!(comclose(tty_dev(2), 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_line_longer_than_the_fifo_goes_out_whole_and_once() {
        let _g = memory();
        let p = setup(4305);
        let (com, model) = pc(3);
        let tp = opened(3, com, &model, p);
        model.state().hold = true;
        let text: Vec<u8> = (0..100u8).map(|i| b' ' + i % 90).collect();
        assert_eq!(tp.t_outq.b_to_q(&text), 0);
        let _ = linesw(tp).start(tp);
        assert!(tp.t_state_isset(TS_BUSY));
        assert_ne!(model.state().ier & IER_ETXRDY, 0);
        // A second start changes nothing while the transmitter works.
        com.start(tp);
        let mut rounds = 0;
        while tp.t_state_isset(TS_BUSY) {
            model.transmit();
            interrupt(com, &model);
            rounds += 1;
            assert!(rounds < 20);
        }
        let s = model.state();
        assert_eq!((s.wire.as_slice(), s.lost), (text.as_slice(), 0));
        assert_eq!(rounds, 7, "sixteen at a time");
        assert_eq!(s.ier & IER_ETXRDY, 0, "and then its interrupt is off");
        drop(s);
        assert_eq!(comclose(tty_dev(3), 0, Some(p)), Ok(()));
    }

    #[test]
    fn output_waits_for_the_other_side_with_crtscts() {
        let _g = memory();
        let p = setup(4306);
        let (com, model) = pc(4);
        let tp = opened(4, com, &model, p);
        let mut t = tp.termios();
        t.c_cflag |= CRTSCTS;
        assert_eq!(com.param(tp, &t), Ok(()));
        model.set_lines(MSR_DCD);
        interrupt(com, &model);
        assert_eq!(tp.t_outq.b_to_q(b"wait"), 0);
        com.start(tp);
        assert_eq!(model.state().wire, b"");
        assert!(!tp.t_state_isset(TS_BUSY));
        model.set_lines(MSR_DCD | MSR_CTS);
        interrupt(com, &model);
        interrupt(com, &model);
        assert_eq!(model.state().wire, b"wait");
        assert_eq!(comclose(tty_dev(4), 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_line_that_moves_more_than_the_log_holds_ends_where_it_is() {
        let _g = memory();
        let p = setup(4316);
        let (com, model) = pc(14);
        let tp = opened(14, com, &model, p);
        // One change for each interrupt, and no soft interrupt between them but where the test
        // calls it: the level never falls until the end.
        let s = splraise(IPL_TTY);
        let moves = |lines: &[u8]| {
            for &l in lines {
                model.set_lines(l);
                hard(com, &model);
            }
        };
        // The log full but for one: the lines go to `a` and back to `b`, and end at `a`.
        let fill = |a: u8, b: u8| {
            for i in 1..MODEM_LOG {
                moves(&[if i % 2 == 1 { a } else { b }]);
            }
        };

        // CTS goes, which fills the log, a program writes, and CTS comes back: the output starts.
        let mut t = tp.termios();
        t.c_cflag |= CRTSCTS;
        assert_eq!(com.param(tp, &t), Ok(()));
        com.line.lock().swflags = TIOCFLAG_SOFTCAR;
        moves(&[MSR_CTS]);
        com.softint();
        fill(MSR_CTS | MSR_DCD, MSR_CTS);
        moves(&[MSR_DCD]);
        assert_eq!(com.line.lock().modems, MODEM_LOG);
        assert_eq!(tp.t_outq.b_to_q(b"wait"), 0);
        com.start(tp);
        assert_eq!(model.state().wire, b"");
        moves(&[MSR_DCD | MSR_CTS]);
        assert_eq!(com.line.lock().modems, MODEM_LOG);
        com.softint();
        assert_eq!(model.state().wire, b"wait");
        interrupt(com, &model);
        assert!(!tp.t_state_isset(TS_BUSY));

        // The carrier goes the same way and comes back: whoever had the line is hung up on, and the
        // tty has its carrier again.
        t.c_cflag &= !CRTSCTS;
        assert_eq!(com.param(tp, &t), Ok(()));
        com.line.lock().swflags = 0;
        fill(MSR_DCD, MSR_DCD | MSR_CTS);
        moves(&[0, MSR_DCD]);
        assert_eq!(com.line.lock().modems, MODEM_LOG);
        assert_ne!(model.state().mcr & MCR_DTR, 0);
        com.softint();
        assert!(tp.t_state_isset(TS_CARR_ON));
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), 0, "hung up");

        // One that came and went again leaves the tty without.
        moves(&[0]);
        com.softint();
        assert!(!tp.t_state_isset(TS_CARR_ON));
        fill(MSR_CTS, 0);
        moves(&[MSR_CTS | MSR_DCD, MSR_CTS]);
        com.softint();
        assert!(!tp.t_state_isset(TS_CARR_ON));
        // And with nobody at that level, the soft interrupt needs no call.
        moves(&[MSR_CTS | MSR_DCD]);
        assert_eq!(com.line.lock().modems, 1);
        drop(s);
        assert_eq!(com.line.lock().modems, 0);
        assert!(tp.t_state_isset(TS_CARR_ON));
        assert_eq!(comclose(tty_dev(14), 0, Some(p)), Ok(()));
    }

    #[test]
    fn the_status_register_ends_designwares_busy_interrupt() {
        let _g = memory();
        let _p = setup(4317);
        // Bytes four apart, as the firmware's properties may say, and a range that has it all.
        let model = Model::spaced(Uart::Ns16550A, 16, 2, 0x100);
        let com = attached(15, &model, Uart::Ns16550, None);
        model.state().busy = true;
        assert!(model.interrupts());
        assert_eq!(com.intr(true), 0, "nothing else was pending");
        assert!(!model.interrupts());
        // One that ends before the register, which is at 124: it is not read.
        let model = Model::spaced(Uart::Ns16550A, 16, 2, 124);
        let com = attached(16, &model, Uart::Ns16550, None);
        model.state().busy = true;
        assert_eq!(com.intr(true), 0);
        assert!(model.interrupts());
    }

    #[test]
    fn the_carrier_ends_an_opens_wait_and_its_loss_hangs_up() {
        let _g = memory();
        let p = setup(4307);
        let (com, model) = pc(5);
        // Nobody answers: an open that does not wait has the line without a carrier.
        assert_eq!(comopen(tty_dev(5), O_NONBLOCK, p), Ok(()));
        let tp = com.tty().unwrap();
        assert!(!tp.t_state_isset(TS_CARR_ON));
        assert_eq!(comclose(tty_dev(5), 0, Some(p)), Ok(()));

        let wire = model.clone();
        let other = std::thread::spawn(move || {
            hal::sync::klock::kernel_lock();
            while !tp.t_state_isset(TS_WOPEN) || com.line.lock().life != Life::Ready {
                hal::sync::klock::kernel_unlock();
                std::thread::yield_now();
                hal::sync::klock::kernel_lock();
            }
            // Asleep, or about to be: the lock is given up in the sleep only.
            wire.set_lines(MSR_DCD);
            interrupt(com, &wire);
            hal::sync::klock::kernel_unlock();
        });
        assert_eq!(comopen(tty_dev(5), 0, p), Ok(()));
        other.join().unwrap();
        assert!(tp.t_state_isset(TS_ISOPEN) && tp.t_state_isset(TS_CARR_ON));
        assert_ne!(model.state().mcr & MCR_DTR, 0);

        model.set_lines(0);
        interrupt(com, &model);
        assert!(!tp.t_state_isset(TS_CARR_ON));
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), 0, "hung up");

        // With the soft carrier it is not asked about.
        assert_eq!(comclose(tty_dev(5), 0, Some(p)), Ok(()));
        assert_eq!(
            ioctl(tty_dev(5), TIOCSFLAGS, TIOCFLAG_SOFTCAR, p),
            Ok(TIOCFLAG_SOFTCAR)
        );
        assert_eq!(comopen(tty_dev(5), 0, p), Ok(()));
        model.set_lines(MSR_DCD);
        interrupt(com, &model);
        model.set_lines(0);
        interrupt(com, &model);
        assert!(tp.t_state_isset(TS_CARR_ON));
        assert_eq!(comclose(tty_dev(5), 0, Some(p)), Ok(()));
        // Its last close leaves the lines up.
        assert_ne!(model.state().mcr & MCR_DTR, 0);
    }

    #[test]
    fn the_calling_unit_and_the_tty_keep_each_other_out() {
        let _g = memory();
        let p = setup(4308);
        let (com, model) = pc(6);
        let tp = opened(6, com, &model, p);
        assert_eq!(comopen(cua_dev(6), 0, p), Err(Errno::EBUSY));
        assert_eq!(tp.t_dev.get(), tty_dev(6), "a refused open names nothing");
        assert_eq!(comclose(tty_dev(6), 0, Some(p)), Ok(()));

        // The calling unit asks for no carrier.
        model.set_lines(0);
        interrupt(com, &model);
        assert_eq!(comopen(cua_dev(6), 0, p), Ok(()));
        assert!(tp.t_state_isset(TS_CARR_ON));
        assert_eq!(comopen(tty_dev(6), O_NONBLOCK, p), Err(Errno::EBUSY));
        assert_eq!(tp.t_dev.get(), cua_dev(6));

        // Closed while somebody waits for the tty: the line goes down, and up two seconds later.
        tp.t_state_set(TS_WOPEN);
        assert_eq!(comclose(cua_dev(6), 0, Some(p)), Ok(()));
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), 0);
        assert_ne!(model.state().ier, 0, "the line is still watched");
        com.raise_dtr();
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), MCR_DTR | MCR_RTS);
        let _ = com.dtr_tmo.del();
        // With nobody left, a timeout that comes late raises nothing.
        com.line.lock().raise_dtr = true;
        com.power_off(&mut com.line.lock(), tp);
        com.raise_dtr();
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), 0);
    }

    #[test]
    fn the_ioctls_move_the_lines_and_ask_who_calls() {
        let _g = memory();
        let p = setup(4309);
        let (com, model) = pc(7);
        let dev = tty_dev(7);
        let word = &mut [0u8; 4];
        assert_eq!(comioctl(dev, TIOCMGET, word, 0, p), Err(Errno::ENXIO));
        let tp = opened(7, com, &model, p);

        // The user's part: flags that only the superuser sets, a tty that is one's alone.
        let user = user(4310);
        assert_eq!(
            ioctl(dev, TIOCSFLAGS, TIOCFLAG_CLOCAL, user),
            Err(Errno::EPERM)
        );
        assert_eq!(ioctl(dev, TIOCGFLAGS, -1, user), Ok(0));
        let all = i32::MAX & !(MCR_LOOPBACK as i32);
        assert!(ioctl(dev, TIOCSFLAGS, all, p).is_ok());
        assert_eq!(
            ioctl(dev, TIOCGFLAGS, 0, p),
            Ok(TIOCFLAG_SOFTCAR
                | TIOCFLAG_CLOCAL
                | TIOCFLAG_CRTSCTS
                | TIOCFLAG_MDMBUF
                | (TIOCFLAG_PPS & all))
        );
        assert!(ioctl(dev, TIOCSFLAGS, 0, p).is_ok());
        assert!(ioctl(dev, TIOCEXCL, 0, p).is_ok());
        assert_eq!(comopen(dev, 0, user), Err(Errno::EBUSY));
        assert_eq!(comopen(dev, 0, p), Ok(()));
        tp.t_state_clr(TS_XCLUDE);

        // The lines, one by one; a program moves DTR and RTS and nothing else of the register.
        assert!(ioctl(dev, TIOCMSET, TIOCM_RTS, p).is_ok());
        assert_eq!(model.state().mcr, MCR_RTS | MCR_IENABLE);
        assert!(ioctl(dev, TIOCMBIS, TIOCM_DTR | TIOCM_CD | TIOCM_RI, p).is_ok());
        assert_eq!(model.state().mcr, MCR_DTR | MCR_RTS | MCR_IENABLE);
        assert!(ioctl(dev, TIOCMBIC, TIOCM_RTS, p).is_ok());
        assert_eq!(model.state().mcr, MCR_DTR | MCR_IENABLE);
        assert!(ioctl(dev, TIOCCDTR, 0, p).is_ok());
        assert_eq!(model.state().mcr, MCR_IENABLE);
        assert!(ioctl(dev, TIOCSDTR, 0, p).is_ok());
        assert_eq!(model.state().mcr, MCR_DTR | MCR_RTS | MCR_IENABLE);
        model.set_lines(MSR_DCD | MSR_DSR | MSR_TERI);
        interrupt(com, &model);
        assert_eq!(
            ioctl(dev, TIOCMGET, 0, p),
            Ok(TIOCM_LE | TIOCM_DTR | TIOCM_RTS | TIOCM_CD | TIOCM_DSR | TIOCM_RI)
        );

        // A break lasts until it is cleared, through a change of the line.
        assert!(ioctl(dev, TIOCSBRK, 0, p).is_ok());
        assert_eq!(model.state().lcr, LCR_8BITS | LCR_SBREAK);
        let mut t = tp.termios();
        t.c_cflag = t.c_cflag & !CSIZE | CS7 | PARENB | CSTOPB;
        assert_eq!(com.param(tp, &t), Ok(()));
        assert_eq!(
            model.state().lcr,
            LCR_7BITS | LCR_PENAB | LCR_PEVEN | LCR_STOPB | LCR_SBREAK
        );
        assert!(ioctl(dev, TIOCCBRK, 0, p).is_ok());
        assert_eq!(model.state().lcr & LCR_SBREAK, 0);

        assert_eq!(ioctl(dev, 0x2000_7a00, 0, p), Err(Errno::ENOTTY));
        let short = &mut [0u8; 2];
        assert_eq!(comioctl(dev, TIOCMSET, short, 0, p), Err(Errno::EINVAL));
        assert_eq!(comclose(dev, 0, Some(p)), Ok(()));
    }

    #[test]
    fn the_speeds_a_line_can_have() {
        let _g = memory();
        let p = setup(4311);
        let (com, model) = pc(8);
        let tp = opened(8, com, &model, p);
        for (speed, divisor) in [(50, 2304u16), (300, 384), (38400, 3), (115_200, 1)] {
            let mut t = tp.termios();
            (t.c_ispeed, t.c_ospeed) = (speed, speed);
            assert_eq!(com.param(tp, &t), Ok(()));
            assert_eq!(model.state().divisor, divisor.to_le_bytes(), "{speed}");
            assert_eq!(tp.t_ospeed(), speed);
        }
        let before = tp.termios();
        for (ispeed, ospeed) in [(0, 230_400), (0, -1), (9600, 1200)] {
            let mut t = before;
            (t.c_ispeed, t.c_ospeed) = (ispeed, ospeed);
            assert_eq!(com.param(tp, &t), Err(Errno::EINVAL), "{ispeed}/{ospeed}");
            assert_eq!(tp.t_ospeed(), 115_200);
        }
        // Speed 0 hangs up, and the next one lifts the line again.
        let mut t = before;
        (t.c_ispeed, t.c_ospeed) = (0, 0);
        assert_eq!(com.param(tp, &t), Ok(()));
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), 0);
        assert_eq!(com.param(tp, &before), Ok(()));
        assert_eq!(model.state().mcr & (MCR_DTR | MCR_RTS), MCR_DTR | MCR_RTS);

        // A change of speed waits until what is in the transmitter is out.
        model.state().hold = true;
        assert_eq!(tp.t_outq.b_to_q(b"last"), 0);
        com.start(tp);
        assert!(tp.t_state_isset(TS_BUSY));
        let wire = model.clone();
        let other = std::thread::spawn(move || {
            hal::sync::klock::kernel_lock();
            while com.line.lock().halt == 0 {
                hal::sync::klock::kernel_unlock();
                std::thread::yield_now();
                hal::sync::klock::kernel_lock();
            }
            assert_eq!(wire.state().divisor, [1, 0], "not yet");
            wire.transmit();
            interrupt(com, &wire);
            hal::sync::klock::kernel_unlock();
        });
        (t.c_ispeed, t.c_ospeed) = (9600, 9600);
        assert_eq!(com.param(tp, &t), Ok(()));
        other.join().unwrap();
        assert_eq!(model.state().divisor, [12, 0]);
        assert_eq!(model.state().wire, b"last");
        assert_eq!(comclose(tty_dev(8), 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_port_that_always_answers_holds_nobody() {
        let _g = memory();
        let p = setup(4312);
        let (com, model) = pc(9);
        // Nothing is behind it any more.
        model.state().stuck = Some(0xff);
        assert_eq!(comopen(tty_dev(9), 0, p), Ok(()));
        assert_eq!(com.intr(false), 0, "no interrupt is pending there");
        assert_eq!(comclose(tty_dev(9), 0, Some(p)), Ok(()));

        // One whose interrupt has no end, and always a character.
        let (com, model) = pc(10);
        let tp = opened(10, com, &model, p);
        model.state().endless = true;
        {
            let _s = splraise(IPL_TTY);
            assert_eq!(com.intr(false), 1);
            assert_eq!(
                model.state().ier,
                0,
                "silent until the soft interrupt has run"
            );
            assert!(com.line.lock().masked);
            assert_eq!(com.line.lock().rxn, COM_IBUFSIZE);
            model.state().endless = false;
        }
        com.softint();
        assert!(!com.line.lock().masked);
        assert_eq!(model.state().ier, IER_ERXRDY | IER_ERLS | IER_EMSC);
        let _ = queued(tp);
        model.receive(b"ok", 0);
        interrupt(com, &model);
        assert_eq!(queued(tp), b"ok");
        assert_eq!(comclose(tty_dev(10), 0, Some(p)), Ok(()));
        model.state().endless = true;
        assert_eq!(comopen(tty_dev(10), O_NONBLOCK, p), Ok(()));
        model.state().endless = false;
        assert_eq!(comclose(tty_dev(10), 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_line_that_goes_away_lets_go_of_everybody() {
        let _g = memory();
        let p = setup(4313);
        let (com, model) = pc(11);
        // Its tty is on the list of the thread that made it, which is the one that detaches it.
        assert_eq!(comopen(tty_dev(11), O_NONBLOCK, p), Ok(()));
        assert_eq!(comclose(tty_dev(11), 0, Some(p)), Ok(()));
        let tp = com.tty().unwrap();
        // Somebody waits for a carrier that never comes.
        let other = std::thread::spawn(move || {
            hal::sync::klock::kernel_lock();
            let opened = comopen(tty_dev(11), 0, p);
            hal::sync::klock::kernel_unlock();
            opened
        });
        while !tp.t_state_isset(TS_WOPEN) {
            hal::sync::klock::kernel_unlock();
            std::thread::yield_now();
            hal::sync::klock::kernel_lock();
        }
        com.detach();
        hal::sync::klock::kernel_unlock();
        assert_eq!(other.join().unwrap(), Err(Errno::ENXIO));
        hal::sync::klock::kernel_lock();
        // Its interrupt, its soft interrupt and its entries find nothing.
        model.receive(b"late", 0);
        let accesses = model.state().accesses;
        assert_eq!(com.intr(false), 0);
        com.softint();
        com.raise_dtr();
        assert_eq!(model.state().accesses, accesses, "nobody touches the UART");
        assert_eq!(comopen(tty_dev(11), 0, p), Err(Errno::ENXIO));
        assert_eq!(ioctl(tty_dev(11), TIOCMGET, 0, p), Err(Errno::ENXIO));
        assert_eq!(comclose(tty_dev(11), 0, Some(p)), Ok(()));
        assert!(CharDevice::<Kg>::tty(&ComDev::NEW, tty_dev(11)).is_none());
    }

    #[test]
    fn the_console_keeps_its_line_and_a_break_is_the_debuggers() {
        let _g = memory();
        let _c = cons_test_lock();
        let p = setup(4314);
        let at = ComConsole {
            rate: 38400,
            ..ComConsole::at(0, 0x3f8)
        };
        let (com, model) = line(12, Uart::Ns16550A, 16, Some(at));
        assert!(printf_count("comt12: console\n") >= 1);
        // The lines are up for the debugger's break, with no open.
        assert_eq!(model.state().mcr, MCR_DTR | MCR_RTS | MCR_IENABLE);

        // No carrier is asked for, and the speed is the console's.
        assert_eq!(comopen(tty_dev(12), 0, p), Ok(()));
        let tp = com.tty().unwrap();
        assert_eq!(tp.t_ospeed(), 38400);
        assert_eq!(model.state().divisor, [3, 0]);
        tp.set_t_lflag(tp.t_lflag() & !(ICANON | ECHO));
        model.receive(b"a", 0);
        model.receive(&[0], LSR_BI);
        model.receive(b"b", 0);
        interrupt(com, &model);
        assert_eq!(
            queued(tp),
            b"ab",
            "the break is no character of the console"
        );

        // Nobody takes the soft carrier from it, and it cannot be turned off.
        assert!(ioctl(tty_dev(12), TIOCSFLAGS, 0, p).is_ok());
        assert_eq!(ioctl(tty_dev(12), TIOCGFLAGS, 0, p), Ok(TIOCFLAG_SOFTCAR));
        assert_eq!(com.activate(DVACT_DEACTIVATE), Err(Errno::EBUSY));
        assert_eq!(comclose(tty_dev(12), 0, Some(p)), Ok(()));
        assert_ne!(model.state().mcr & MCR_DTR, 0);
    }

    #[test]
    fn a_line_comes_back_from_sleep_as_it_was() {
        let _g = memory();
        let p = setup(4315);
        let (com, model) = pc(13);
        let tp = opened(13, com, &model, p);
        let was = {
            let s = model.state();
            (s.ier, s.lcr, s.mcr, s.divisor)
        };
        assert_eq!(com.activate(DVACT_SUSPEND), Ok(()));
        {
            let mut s = model.state();
            (s.ier, s.lcr, s.mcr, s.fcr, s.divisor) = (0, 0, 0, 0, [0; 2]);
        }
        assert_eq!(com.activate(DVACT_RESUME), Ok(()));
        let s = model.state();
        assert_eq!((s.ier, s.lcr, s.mcr, s.divisor), was);
        assert_eq!(s.fcr & FIFO_ENABLE, FIFO_ENABLE);
        drop(s);
        assert!(tp.t_state_isset(TS_ISOPEN));
        assert_eq!(comclose(tty_dev(13), 0, Some(p)), Ok(()));
    }
}
/* </TESTS> */

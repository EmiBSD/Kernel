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
 * Copyright (c) 1993, 1994 Charles Hannum.
 * Copyright (c) 1990 William F. Jolitz, TeleMuse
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
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *	This software is a component of "386BSD" developed by
 *	William F. Jolitz, TeleMuse.
 * 4. Neither the name of the developer nor the name "386BSD"
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS A COMPONENT OF 386BSD DEVELOPED BY WILLIAM F. JOLITZ
 * AND IS INTENDED FOR RESEARCH AND EDUCATIONAL PURPOSES ONLY. THIS
 * SOFTWARE SHOULD NOT BE CONSIDERED TO BE A COMMERCIAL PRODUCT.
 * THE DEVELOPER URGES THAT USERS WHO REQUIRE A COMMERCIAL PRODUCT
 * NOT MAKE USE OF THIS WORK.
 *
 * FOR USERS WHO WISH TO UNDERSTAND THE 386BSD SYSTEM DEVELOPED
 * BY WILLIAM F. JOLITZ, WE RECOMMEND THE USER STUDY WRITTEN
 * REFERENCES SUCH AS THE  "PORTING UNIX TO THE 386" SERIES
 * (BEGINNING JANUARY 1991 "DR. DOBBS JOURNAL", USA AND BEGINNING
 * JUNE 1991 "UNIX MAGAZIN", GERMANY) BY WILLIAM F. JOLITZ AND
 * LYNNE GREER JOLITZ, AS WELL AS OTHER BOOKS ON UNIX AND THE
 * ON-LINE 386BSD USER MANUAL BEFORE USE. A BOOK DISCUSSING THE INTERNALS
 * OF 386BSD ENTITLED "386BSD FROM THE INSIDE OUT" WILL BE AVAILABLE LATE 1992.
 *
 * THIS SOFTWARE IS PROVIDED BY THE DEVELOPER ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE DEVELOPER BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! lpt(4): the AT parallel port and the printer at it.
//!
//! Upstream: sys/dev/ic/lpt.c @ 3ce1f3f79392
//! Upstream: sys/dev/ic/lptvar.h @ 3ce1f3f79392
//! LZ: sys/dev/ic/lpt.rs@e8249449d905
//! LZ: sys/dev/ic/lptvar.rs@e8249449d905
//!
//! An attachment (`dev/isa/lpt_isa.rs`, `dev/puc/lpt_puc.rs`) maps the three registers and calls
//! [`Lpt::new`] and [`Lpt::attach_common`]. An open primes the printer and waits until it is
//! selected and not busy. A write takes a kilobyte of the program's at a time and sends it: the
//! interrupt and a tick, four times a second, give the printer a byte whenever it is ready
//! ([`Lpt::step`]), or, for a minor with [`LPT_NOINTR`], the writer does it itself, asking the status
//! first often and then with longer and longer sleeps. A byte is put on the data lines and strobed.
//!
//! ## Deviations
//! - A refused open changes nothing of the port that is open (OPENBSD_BUGS 2150).
//! - Who waits for the printer and is woken by anything but its end goes on waiting: an open counts
//!   another quarter of a second, a write without the interrupt asks again (OPENBSD_BUGS 2155, 2156).
//! - A port closed under a write or an open answers them `EIO`, and wakes them (OPENBSD_BUGS 2154).
//! - Two writes at once send their blocks one after the other (OPENBSD_BUGS 2157).
//! - After a suspend the tick goes on, and a printer that is not ready again ends the writes that
//!   wait for it (OPENBSD_BUGS 2158).
//! - `LPRINTF` and `lptdebug` are not carried: the C compiles them with `DEBUG` and `notdef`, which
//!   nothing defines.
//!
//! ## Redesign
//! - Everything that the interrupt, the tick and the programs share is one value, [`Line`], in one
//!   mutex at `IPL_TTY`, the registers with it: a byte goes out whole, whoever sends it.
//! - The bytes are their writer's until it hands them over as the [`Block`] that is sent, and it
//!   takes them back with what is left of them: nobody copies from a program into a buffer that the
//!   interrupt reads. Each opening has a number, and a block is sent only in its own.
//! - A write without the interrupt asks for the status with no lock held, over registers it keeps for
//!   itself, and takes the mutex once for each byte, where the C has the kernel lock all along: a
//!   printer that is not ready would otherwise hold up the clock.
//! - `sc_state`'s bits are [`State`] and `busy`. `lpt_activate`'s waits have no lock either.
//! - [`Lpt::detach`] is what a bus whose cards come and go needs: nobody comes in any more, no tick is
//!   left, and the registers are given back. Who slept in an open or a write may still be on its way
//!   out with its `EIO`: it holds the counted [`Lpt`], which goes with the last of them.

use core::marker::PhantomData;
use core::ptr;

use hal::cpu::intr::{IPL_TTY, InIrq};
use hal::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
use hal::mem::pool::AnyArc;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::{PCATCH, wakeup};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PZERO;
use sysdefs::base::syslog::LOG_NOTICE;
use sysdefs::base::types::{Dev, minor};

use crate::assert::kpanic;
use crate::base::prf::{log, printf};
use crate::dev::conf::CharDevice;
use crate::dev::device::{DVACT_RESUME, DVACT_SUSPEND, DevRef, M_DEVBUF, UnitTable};
use crate::dev::ic::lptreg::{
    LPC_AUTOLF, LPC_IENABLE, LPC_NINIT, LPC_SELECT, LPC_STROBE, LPS_NACK, LPS_NBSY, LPS_NERR,
    LPS_NOPAPER, LPS_SELECT, lpt_control, lpt_data, lpt_status,
};
use crate::dev::subregion::Subregion;
use crate::file::uio::{Uio, UioMove};
use crate::fs::spec::{chr_major_of, try_devsw};
use crate::fs::subr::vdevgone;
use crate::fs::vnode::VCHR;
use crate::proc::{ProcGlue, Thread};
use crate::time::clock::delay;
use crate::time::timeout::{KCLOCK_NONE, Timeout};

/// `TIMEOUT`: wait up to 16 seconds for a ready, in milliseconds.
const TIMEOUT: u32 = 16_000;
/// `STEP`: 1/4 seconds, in milliseconds.
const STEP: u32 = 250;
/// `LPTPRI`.
const LPTPRI: i32 = PZERO + 8;
/// `LPT_BSIZE`: how much of a write is sent at a time.
const LPT_BSIZE: usize = 1024;

/// `LPT_OPEN`: device is open.
pub const LPT_OPEN: u8 = 0x01;
/// `LPT_OBUSY`: printer is busy doing output.
pub const LPT_OBUSY: u8 = 0x02;
/// `LPT_INIT`: waiting to initialize for open.
pub const LPT_INIT: u8 = 0x04;
/// `LPT_POLLED`: configured for polling only. Here the attachment's word to [`Lpt::new`].
pub const LPT_POLLED: u8 = 0x10;
/// `LPT_AUTOLF`: automatic LF on CR.
pub const LPT_AUTOLF: u8 = 0x20;
/// `LPT_NOPRIME`: don't prime on open.
pub const LPT_NOPRIME: u8 = 0x40;
/// `LPT_NOINTR`: do not use interrupt.
pub const LPT_NOINTR: u8 = 0x80;

/// `LPTUNIT(s)`'s bits of a minor.
const UNIT_MASK: u32 = 0x1f;
/// `LPTFLAGS(s)`'s bits of a minor: [`LPT_AUTOLF`], [`LPT_NOPRIME`] and [`LPT_NOINTR`].
const FLAGS_MASK: u32 = 0xe0;

/// `LPS_INVERT`: the status bits that are set when all is well.
const LPS_INVERT: u8 = LPS_SELECT | LPS_NERR | LPS_NBSY | LPS_NACK;
/// `LPS_MASK`: the status bits there are.
const LPS_MASK: u8 = LPS_INVERT | LPS_NOPAPER;

/// Whether the port is anybody's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Nobody's.
    Closed,
    /// `LPT_INIT`: an open waits for the printer.
    Opening,
    /// `LPT_OPEN`.
    Open,
}

/// The bytes that are being sent.
struct Block {
    /// `sc_inbuf`, its writer's again when they are sent.
    buf: MArray<u8>,
    /// `sc_cp`: where the next one is.
    at: usize,
    /// How many of `buf`'s there are.
    end: usize,
    /// The opening they were written in.
    session: u32,
}

/// The port, as whoever holds its mutex has it.
struct Line {
    /// The registers; `None` once the card is gone.
    regs: Option<Subregion>,
    /// Whose it is.
    state: State,
    /// The number of this opening, or of the last.
    session: u32,
    /// `LPT_OBUSY`: the printer has a byte that it has not asked another after.
    busy: bool,
    /// What the minor asked for.
    flags: u8,
    /// `sc_control`: what the control register has between two bytes.
    control: u8,
    /// `sc_laststatus`: what was wrong with the printer when it was last looked at.
    laststatus: u8,
    /// `sc_spinmax`: how often a write without the interrupt asks for the status before it sleeps.
    spinmax: u32,
    /// `sc_inbuf`, `sc_cp` and `sc_count`.
    block: Option<Block>,
    /// How many writes wait until the block is gone.
    waiting: u32,
}

/// `struct lpt_softc`: a parallel port.
pub struct Lpt {
    /// The device's name.
    xname: &'static str,
    /// `LPT_POLLED`: it has no interrupt.
    polled: bool,
    /// What the interrupt, the tick and the programs share.
    line: Mutexed<Line>,
    /// `sc_wakeup_tmo`: the tick.
    tick: OnceStatic<MBox<Timeout>>,
}

/// What an attached device has: its port, unless the attachment failed.
pub struct LptSoftc(OnceStatic<MArc<Lpt>>);

/// `lpt_cd.cd_devs`, for every attachment.
pub static LPT_UNITS: UnitTable = UnitTable::new();

/// lpt(4)'s row of the device switch, `cdev_lpt_init(NLPT,lpt)`.
pub struct LptDev<G>(PhantomData<fn() -> G>);

impl<G> LptDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `lpt_port_test`: whether the register at `off` gives `data` back, asked for ten milliseconds.
fn lpt_port_test(regs: &Subregion, off: usize, data: u8) -> bool {
    regs.write_at(off, data);
    (0..1000).any(|_| {
        delay(10);
        regs.read_at::<u8>(off) == data
    })
}

/// The test of `lpt_isa_probe`: whether `regs` are a parallel port's, whose data register gives back
/// whatever is written to it: alternating zeros, alternating ones, a walking zero and a walking one.
/// Then its data and its control are 0.
pub fn lpt_probe(regs: &Subregion) -> bool {
    let there = [0x55, 0xaa]
        .into_iter()
        .chain((0..8).map(|i| !(1 << i)))
        .chain((0..8).map(|i| 1 << i))
        .all(|data| lpt_port_test(regs, lpt_data, data));
    if there {
        regs.write_at(lpt_data, 0u8);
        regs.write_at(lpt_control, 0u8);
    }
    there
}

/// The bits of a status that say why the printer cannot take a byte, 0 when it can.
const fn wrong(status: u8) -> u8 {
    (status ^ LPS_INVERT) & LPS_MASK
}

impl Line {
    /// `bus_space_write_1(sc_iot, sc_ioh, lpt_control, v)`.
    fn set_control(&self, v: u8) {
        if let Some(regs) = &self.regs {
            regs.write_at(lpt_control, v);
        }
    }

    /// `NOT_READY()`; a card that is gone is never ready.
    fn not_ready(&self) -> u8 {
        self.regs
            .as_ref()
            .map_or(LPS_MASK, |regs| wrong(regs.read_at(lpt_status)))
    }

    /// `NOT_READY_ERR()`, `lpt_not_ready`: [`Line::not_ready`], and the log says what is newly wrong
    /// with `xname`'s printer.
    fn not_ready_err(&mut self, xname: &str) -> u8 {
        let status = self.not_ready();
        let new = status & !self.laststatus;
        self.laststatus = status;
        let what = if new & LPS_SELECT != 0 {
            "offline"
        } else if new & LPS_NOPAPER != 0 {
            "out of paper"
        } else if new & LPS_NERR != 0 {
            "output error"
        } else {
            return status;
        };
        log(LOG_NOTICE, format_args!("{xname}: {what}\n"));
        status
    }

    /// Whether the opening `session` is still the port's.
    fn is(&self, session: u32) -> bool {
        self.state != State::Closed && self.session == session
    }

    /// `sc_count`: how many bytes this opening still has to send.
    fn left(&self) -> usize {
        match &self.block {
            Some(b) if b.session == self.session => b.end - b.at,
            _ => 0,
        }
    }

    /// Sends the next byte, if there is one, and waits `settle` microseconds before its strobe.
    fn send(&mut self, settle: u32) -> bool {
        let session = self.session;
        let Some(b) = self.block.as_mut().filter(|b| b.session == session) else {
            return false;
        };
        let Some(&c) = b.buf.get(b.at).filter(|_| b.at < b.end) else {
            return false;
        };
        b.at += 1;
        if let Some(regs) = &self.regs {
            regs.write_at(lpt_data, c);
            if settle != 0 {
                delay(settle);
            }
            regs.write_at(lpt_control, self.control | LPC_STROBE);
            regs.write_at(lpt_control, self.control);
        }
        true
    }

    /// The registers for a write without the interrupt, which asks the printer with the line let go.
    /// The holder drops them after the line's guard: the last one unmaps the card's.
    fn polled_regs(&self) -> Option<Subregion> {
        if self.flags & LPT_NOINTR == 0 {
            return None;
        }
        self.regs.clone()
    }

    /// `sc_state` as the C has it, for the line that prints it.
    fn state_bits(&self) -> u8 {
        let state = match self.state {
            State::Closed => 0,
            State::Opening => LPT_INIT,
            State::Open => LPT_OPEN,
        };
        state | if self.busy { LPT_OBUSY } else { 0 }
    }
}

impl LptSoftc {
    /// The softc of a device whose attachment has not run.
    pub const fn new() -> Self {
        Self(OnceStatic::new())
    }

    /// The device's port, once it is attached.
    pub fn port(&self) -> Option<&MArc<Lpt>> {
        self.0.get()
    }

    /// The attachment is over: programs find `lpt`.
    pub fn attached(&self, lpt: MArc<Lpt>) {
        let _ = self.0.set(lpt);
    }
}

impl Default for LptSoftc {
    fn default() -> Self {
        Self::new()
    }
}

impl Lpt {
    /// The port of `dev` behind `regs`, nobody's yet. `flags` is [`LPT_POLLED`] for one without an
    /// interrupt, or 0.
    pub fn new(dev: &DevRef, regs: Subregion, flags: u8) -> MArc<Self> {
        Self::named(leak_name(dev.xname_bytes()), regs, flags)
    }

    /// [`Lpt::new`], of a device called `xname`.
    fn named(xname: &'static str, regs: Subregion, flags: u8) -> MArc<Self> {
        let made = || {
            let sc = MArc::new(
                M_DEVBUF,
                M_WAITOK,
                Self {
                    xname,
                    polled: flags & LPT_POLLED != 0,
                    line: Mutexed::new(
                        IPL_TTY,
                        Line {
                            regs: Some(regs),
                            state: State::Closed,
                            session: 0,
                            busy: false,
                            flags: 0,
                            control: 0,
                            laststatus: 0,
                            spinmax: 0,
                            block: None,
                            waiting: 0,
                        },
                    ),
                    tick: OnceStatic::new(),
                },
            )?;
            let to = MBox::new(M_DEVBUF, M_WAITOK, Timeout::unset())?;
            to.set_shared(lptwakeup, MArc::erase(sc.clone()), KCLOCK_NONE, 0);
            let _ = sc.tick.set(to);
            Some(sc)
        };
        match made() {
            Some(sc) => sc,
            None => kpanic(format_args!("{xname}: malloc(M_WAITOK) failed")),
        }
    }

    /// The device's name, for its interrupt.
    pub fn xname(&self) -> &'static str {
        self.xname
    }

    /// `lpt_attach_common(sc)`: the attachment's line ends, and the printer's reset with it.
    pub fn attach_common(&self) {
        printf(format_args!("\n"));
        self.line.lock().set_control(LPC_NINIT);
    }

    /// What everybody who waits for the port sleeps on.
    fn chan(&self) -> *const Mutexed<Line> {
        ptr::from_ref(&self.line)
    }

    /// `timeout_add_msec(&sc->sc_wakeup_tmo, STEP)`.
    fn tick_on(&self) {
        if let Some(t) = self.tick.get() {
            let _ = t.as_pin().add_msec(STEP.into());
        }
    }

    /// `timeout_del(&sc->sc_wakeup_tmo)`.
    fn tick_off(&self) {
        if let Some(t) = self.tick.get() {
            let _ = t.del();
        }
    }

    /// The printer told to start, for 100 microseconds, unless the minor says not to, and then to
    /// select itself. `None` when the opening `session` ended meanwhile.
    fn prime<'a>(
        &'a self,
        mut l: MutexedGuard<'a, Line>,
        session: u32,
    ) -> Option<MutexedGuard<'a, Line>> {
        if l.flags & LPT_NOPRIME == 0 {
            l.set_control(LPC_SELECT);
            drop(l);
            delay(100);
            l = self.line.lock();
            if !l.is(session) {
                return None;
            }
        }
        l.set_control(LPC_SELECT | LPC_NINIT);
        Some(l)
    }

    /// `lptopen`: reset the printer, then wait until it's selected and not busy. `flags` are the
    /// minor's.
    fn open(&self, flags: u8) -> Result<(), Errno> {
        if self.polled && flags & LPT_NOINTR == 0 {
            return Err(Errno::ENXIO);
        }
        let mut l = self.line.lock();
        if l.regs.is_none() {
            return Err(Errno::ENXIO);
        }
        if l.state != State::Closed {
            let state = l.state_bits();
            drop(l);
            if cfg!(feature = "diagnostic") {
                printf(format_args!("{}: stat={state:#x} not zero\n", self.xname));
            }
            return Err(Errno::EBUSY);
        }
        let session = l.session.wrapping_add(1);
        l.session = session;
        l.state = State::Opening;
        l.busy = false;
        l.flags = flags;
        l.control = LPC_SELECT | LPC_NINIT;
        let mut l = self.prime(l, session).ok_or(Errno::EIO)?;

        // wait till ready (printer running diagnostics)
        let mut spin = 0;
        while l.not_ready_err(self.xname) != 0 {
            if spin >= TIMEOUT {
                l.state = State::Closed;
                return Err(Errno::EBUSY);
            }
            // wait 1/4 second, give up if we get a signal
            let slept = l.sleep_nsec(self.chan(), LPTPRI | PCATCH, "lptopen", nsec(STEP));
            if !l.is(session) {
                return Err(Errno::EIO);
            }
            if let Err(e) = slept
                && e != Errno::EWOULDBLOCK
            {
                l.state = State::Closed;
                return Err(e);
            }
            spin += STEP;
        }

        if flags & LPT_NOINTR == 0 {
            l.control |= LPC_IENABLE;
        }
        if flags & LPT_AUTOLF != 0 {
            l.control |= LPC_AUTOLF;
        }
        l.set_control(l.control);
        l.state = State::Open;
        self.wakeup(&mut l);
        Ok(())
    }

    /// `lptwakeup`: the printer asked whether it is ready, and again in a quarter of a second while
    /// the port is open.
    fn wakeup(&self, l: &mut Line) {
        let _ = self.step(l);
        if l.state != State::Closed && l.flags & LPT_NOINTR == 0 {
            self.tick_on();
        }
    }

    /// `lptintr(sc)`: a byte for a printer that is ready to accept another, and with none left
    /// whoever waits for that woken. 0 when the interrupt is not this port's, -1 when the printer is
    /// not ready.
    fn step(&self, l: &mut Line) -> i32 {
        if l.state != State::Open || l.flags & LPT_NOINTR != 0 {
            return 0;
        }
        // is printer online and ready for output
        if l.not_ready() != 0 && l.not_ready_err(self.xname) != 0 {
            return -1;
        }
        l.busy = l.send(50);
        if l.left() == 0 {
            // none, wake up the top half to get more
            wakeup(self.chan());
        }
        1
    }

    /// `lptpushbytes(sc)`: sends what is left of the block, by sleeping while the interrupt does it
    /// or by asking the printer itself, through `regs`, the caller's [`Line::polled_regs`].
    fn push<'a>(
        &'a self,
        l: MutexedGuard<'a, Line>,
        session: u32,
        regs: Option<&Subregion>,
    ) -> (MutexedGuard<'a, Line>, Result<(), Errno>) {
        if l.flags & LPT_NOINTR != 0 {
            return self.push_polled(l, session, regs);
        }
        let mut l = l;
        while l.left() > 0 {
            // if the printer is ready for a char, give it one
            if !l.busy {
                let _ = self.step(&mut l);
            }
            // A suspend that the printer did not outlive ended the opening.
            if !l.is(session) {
                return (l, Err(Errno::EIO));
            }
            let slept = l.sleep(self.chan(), LPTPRI | PCATCH, "lptwrite2");
            let r = if l.is(session) {
                slept
            } else {
                Err(Errno::EIO)
            };
            if r.is_err() {
                return (l, r);
            }
        }
        (l, Ok(()))
    }

    /// The half of `lptpushbytes` for [`LPT_NOINTR`]: `regs` are the caller's for the whole block,
    /// since a card that goes takes them out of the line, and outlive its hold of the line.
    fn push_polled<'a>(
        &'a self,
        mut l: MutexedGuard<'a, Line>,
        session: u32,
        regs: Option<&Subregion>,
    ) -> (MutexedGuard<'a, Line>, Result<(), Errno>) {
        let Some(regs) = regs else {
            return (l, Err(Errno::EIO));
        };
        while l.left() > 0 {
            if !l.is(session) {
                return (l, Err(Errno::EIO));
            }
            let spinmax = l.spinmax;
            drop(l);
            let mut spin = 0;
            let mut ready = true;
            while wrong(regs.read_at(lpt_status)) != 0 {
                spin += 1;
                if spin >= spinmax {
                    ready = false;
                    break;
                }
            }
            l = self.line.lock();
            if !ready {
                let r = self.wait_ready(&mut l, session);
                if r.is_err() {
                    return (l, r);
                }
            }
            // The port may have been closed, and the block sent by who closes it, meanwhile.
            if !l.is(session) {
                return (l, Err(Errno::EIO));
            }
            let _ = l.send(0);
            // adapt busy-wait algorithm
            if spin * 2 + 16 < l.spinmax {
                l.spinmax -= 1;
            }
        }
        (l, Ok(()))
    }

    /// The sleeps of a write without the interrupt, each longer than the last, until the printer is
    /// ready or nothing is left to send.
    fn wait_ready(&self, l: &mut MutexedGuard<'_, Line>, session: u32) -> Result<(), Errno> {
        // adapt busy-wait algorithm
        l.spinmax += 1;
        let mut msecs = 0;
        while l.not_ready_err(self.xname) != 0 {
            // exponential backoff
            msecs = (msecs * 2 + 10).min(TIMEOUT);
            let slept = l.sleep_nsec(self.chan(), LPTPRI | PCATCH, "lptpsh", nsec(msecs));
            if !l.is(session) {
                return Err(Errno::EIO);
            }
            if let Err(e) = slept
                && e != Errno::EWOULDBLOCK
            {
                return Err(e);
            }
            if l.left() == 0 {
                break;
            }
        }
        Ok(())
    }

    /// The first `n` bytes of `buf` sent, after those of the writes that came before: `buf` back,
    /// how many of them were not, and why.
    fn send_block(
        &self,
        session: u32,
        buf: MArray<u8>,
        n: usize,
    ) -> (MArray<u8>, usize, Result<(), Errno>) {
        // Before the guard, so dropped after it: with the card gone, this is what unmaps them.
        let regs;
        let mut l = self.line.lock();
        while l.is(session) && l.block.is_some() {
            l.waiting += 1;
            let slept = l.sleep(self.chan(), LPTPRI | PCATCH, "lptwrite2");
            l.waiting -= 1;
            if slept.is_err() && l.is(session) {
                return (buf, n, slept);
            }
        }
        if !l.is(session) {
            return (buf, n, Err(Errno::EIO));
        }
        l.block = Some(Block {
            buf,
            at: 0,
            end: n,
            session,
        });
        regs = l.polled_regs();
        let (mut l, r) = self.push(l, session, regs.as_ref());
        // Only who put it there takes it away.
        let Some(b) = l.block.take() else {
            kpanic(format_args!("{}: whose block was it?", self.xname));
        };
        if l.waiting != 0 {
            wakeup(self.chan());
        }
        (b.buf, b.end - b.at, r)
    }

    /// `lptwrite`: a block of a program's bytes, and the next when the printer has it.
    fn write(&self, uio: &mut dyn UioMove) -> Result<(), Errno> {
        let n = uio.resid().min(LPT_BSIZE);
        if n == 0 {
            return Ok(());
        }
        let session = {
            let l = self.line.lock();
            if l.state != State::Open {
                return Err(Errno::EIO);
            }
            l.session
        };
        let mut buf = MArray::new(M_DEVBUF, M_WAITOK, n, |_| 0u8).ok_or(Errno::ENOMEM)?;
        loop {
            let n = uio.resid().min(buf.len());
            let Some(bytes) = buf.get_mut(..n).filter(|b| !b.is_empty()) else {
                return Ok(());
            };
            uio.uiomove(bytes)?;
            let (back, left, r) = self.send_block(session, buf, n);
            if r.is_err() {
                // Return accurate residual if interrupted or timed out.
                uio.set_resid(uio.resid() + left);
                return r;
            }
            buf = back;
        }
    }

    /// `lptclose`: what a write has left is sent, and the printer is reset.
    fn close(&self) {
        // Before the guard, as in `send_block`.
        let regs;
        let l = self.line.lock();
        let session = l.session;
        regs = l.polled_regs();
        let (mut l, _) = self.push(l, session, regs.as_ref());
        if l.session == session {
            self.closed(&mut l);
        }
    }

    /// The port is nobody's, and who waited for it is told.
    fn closed(&self, l: &mut Line) {
        self.tick_off();
        l.set_control(LPC_NINIT);
        l.state = State::Closed;
        l.busy = false;
        l.set_control(LPC_NINIT);
        wakeup(self.chan());
    }

    /// `lpt_activate(self, act)`: the tick stopped before a sleep; after it the printer started as an
    /// open does, and waited for with the processor.
    pub fn activate(&self, act: i32) {
        match act {
            DVACT_SUSPEND => self.tick_off(),
            DVACT_RESUME => self.resume(delay),
            _ => {}
        }
    }

    /// `DVACT_RESUME`, `wait` being `delay(9)`.
    fn resume(&self, wait: impl Fn(u32)) {
        let l = self.line.lock();
        l.set_control(LPC_NINIT);
        if l.state == State::Closed {
            return;
        }
        let session = l.session;
        let Some(mut l) = self.prime(l, session) else {
            return;
        };
        // wait till ready (printer running diagnostics)
        let mut spin = 0;
        while l.not_ready_err(self.xname) != 0 {
            if spin >= TIMEOUT {
                l.state = State::Closed;
                wakeup(self.chan());
                return;
            }
            drop(l);
            wait(STEP * 1000);
            l = self.line.lock();
            if !l.is(session) {
                return;
            }
            spin += STEP;
        }
        l.set_control(l.control);
        if l.state == State::Open && l.flags & LPT_NOINTR == 0 {
            self.tick_on();
        }
        wakeup(self.chan());
    }

    /// The card goes: every open of `unit` ends and nobody comes in any more. Who slept in an open or a
    /// write is woken and may still be on its way out after this: it holds the [`Lpt`], not the
    /// softc's, and a write without the interrupt the registers too, until it returns; otherwise they
    /// are given back here. The interrupt may still come until the attachment takes it away, and finds
    /// nothing.
    pub fn detach<G: ProcGlue>(&self, unit: i32) {
        let regs = {
            let mut l = self.line.lock();
            self.closed(&mut l);
            l.regs.take()
        };
        // Nuke the vnodes for any open instances.
        if let Some(maj) = chr_major_of::<G, LptDev<G>>()
            && try_devsw::<G>().is_some()
            && let Ok(unit) = u32::try_from(unit)
        {
            for flags in (0..=FLAGS_MASK).step_by(usize::from(LPT_AUTOLF)) {
                vdevgone::<G>(maj, unit | flags, unit | flags, VCHR);
            }
        }
        if let Some(t) = self.tick.get() {
            let _ = t.del_barrier();
            t.clear();
        }
        drop(regs);
    }
}

/// `MSEC_TO_NSEC(ms)`.
const fn nsec(ms: u32) -> u64 {
    ms as u64 * 1_000_000
}

/// A device's name for as long as the machine runs, as its interrupt's count wants it.
pub fn leak_name(xname: &[u8; 16]) -> &'static str {
    let n = xname.iter().position(|&c| c == 0).unwrap_or(xname.len());
    match MBox::new(M_DEVBUF, M_WAITOK, *xname) {
        Some(b) => core::str::from_utf8(&MBox::leak(b)[..n]).unwrap_or("?"),
        None => "?",
    }
}

/// `lptintr(arg)`: handle printer interrupts which occur when the printer is ready to accept another
/// char. What an attachment establishes, with its port.
pub fn lptintr(arg: &AnyArc, _irq: &InIrq) -> i32 {
    arg.downcast_ref::<Lpt>()
        .map_or(0, |sc| sc.step(&mut sc.line.lock()))
}

/// `lptwakeup(arg)`, as the timeout's function.
fn lptwakeup(arg: &AnyArc) {
    if let Some(sc) = arg.downcast_ref::<Lpt>() {
        sc.wakeup(&mut sc.line.lock());
    }
}

/// `lpt_cd.cd_devs[LPTUNIT(dev)]`; `ENXIO` without one, or for one whose attachment failed.
fn lpt_sc(dev: Dev) -> Result<MArc<Lpt>, Errno> {
    i32::try_from(minor(dev) & UNIT_MASK)
        .ok()
        .and_then(|unit| LPT_UNITS.get(unit))
        .and_then(|dv| Some(dv.softc().downcast_ref::<LptSoftc>()?.port()?.clone()))
        .ok_or(Errno::ENXIO)
}

impl<G: ProcGlue> CharDevice<G> for LptDev<G> {
    fn open(&self, dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        // LPTFLAGS(dev): three bits of a byte.
        lpt_sc(dev)?.open((minor(dev) & FLAGS_MASK) as u8)
    }

    fn close(
        &self,
        dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        lpt_sc(dev)?.close();
        Ok(())
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, _ioflag: i32) -> Result<(), Errno> {
        lpt_sc(dev)?.write(uio)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // The port over the machine's ports and a printer that is a value: a byte strobed is a byte
    // printed, and then it is busy for as long as the test says. A test is the interrupt too: what
    // happens while a program sleeps is the hook of its sleeps.

    use core::cell::{Cell, RefCell};
    use std::boxed::Box;
    use std::rc::Rc;
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert_eq, vec};

    use hal::dev::mmio::Untyped;
    use hal::dev::pio::{TestDevice, port_test_device, port_test_reset};
    use hal::dev::regs::BusRegs;

    use super::*;
    use crate::dev::pio::{map, pio_test_reset};
    use crate::dev::subregion::tests::unmapped;
    use crate::testutil::{self, printf_count_here};

    /// What a printer with nothing to complain of says.
    const READY: u8 = LPS_INVERT;
    /// Where the port is.
    const LPT1: u16 = 0x378;

    /// A printer at the end of its cable.
    pub(crate) struct Printer {
        /// Its status, but for the busy line.
        status: u8,
        /// For how many questions after each byte it is busy; `None` until the test says.
        busy_for: Option<u32>,
        /// How many of them are left.
        busy: Option<u32>,
        /// The data register.
        data: u8,
        /// The bits of the data register that are stuck at 0.
        stuck: u8,
        /// What the control register was given.
        control: Vec<u8>,
        /// What it printed.
        pub(crate) paper: Vec<u8>,
    }

    impl TestDevice for Printer {
        fn read(&mut self, port: u16) -> u8 {
            match usize::from(port - LPT1) {
                r if r == lpt_data => self.data & !self.stuck,
                r if r == lpt_status => match self.busy {
                    Some(0) => self.status,
                    Some(n) => {
                        self.busy = Some(n - 1);
                        self.status & !LPS_NBSY
                    }
                    None => self.status & !LPS_NBSY,
                },
                _ => self.control.last().copied().unwrap_or(0),
            }
        }
        fn write(&mut self, port: u16, v: u8) {
            match usize::from(port - LPT1) {
                r if r == lpt_data => self.data = v,
                r if r == lpt_control => {
                    if v & LPC_STROBE != 0 {
                        assert_eq!(self.busy, Some(0), "a strobe while the printer is busy");
                        assert_eq!(self.status, READY);
                        self.paper.push(self.data);
                        self.busy = self.busy_for;
                    }
                    self.control.push(v);
                }
                r => panic!("write to {r}"),
            }
        }
    }

    /// The port and the locks of the wheel and the memory.
    pub(crate) struct Bench {
        pub(crate) printer: Rc<RefCell<Printer>>,
        made: RefCell<Vec<MArc<Lpt>>>,
        _mem: MutexGuard<'static, ()>,
        _wheel: MutexGuard<'static, ()>,
    }

    impl Bench {
        pub(crate) fn new() -> Self {
            let wheel = crate::time::timeout::tests::LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            testutil::install();
            let mem = testutil::pages_install(4 << 20);
            testutil::set_cold(false);
            pio_test_reset();
            port_test_reset();
            let printer = Rc::new(RefCell::new(Printer {
                status: READY,
                busy_for: Some(0),
                busy: Some(0),
                data: 0,
                stuck: 0,
                control: Vec::new(),
                paper: Vec::new(),
            }));
            port_test_device(LPT1..LPT1 + 4, printer.clone());
            Self {
                printer,
                made: RefCell::default(),
                _mem: mem,
                _wheel: wheel,
            }
        }

        /// The port's registers.
        fn regs() -> Subregion {
            Subregion::new(BusRegs::Port(
                map::<Untyped>(LPT1.into(), 4).expect("the ports"),
            ))
        }

        /// The driver's side.
        fn lpt(&self, xname: &'static str, flags: u8) -> MArc<Lpt> {
            let sc = Lpt::named(xname, Self::regs(), flags);
            self.made.borrow_mut().push(sc.clone());
            sc
        }

        /// What the control register was given since the last question.
        fn control(&self) -> Vec<u8> {
            core::mem::take(&mut self.printer.borrow_mut().control)
        }

        /// What was printed since the last question.
        fn paper(&self) -> Vec<u8> {
            core::mem::take(&mut self.printer.borrow_mut().paper)
        }

        /// The printer says `status`.
        fn says(&self, status: u8) {
            self.printer.borrow_mut().status = status;
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            testutil::on_sleep(None);
            testutil::set_cold(true);
            for sc in self.made.borrow().iter() {
                if let Some(t) = sc.tick.get() {
                    let _ = t.del();
                    t.clear();
                }
            }
            port_test_reset();
        }
    }

    /// Does `f` at each sleep, which ends then, and counts them.
    fn at_sleep(sc: &MArc<Lpt>, f: impl Fn(u32) + 'static) -> Rc<Cell<u32>> {
        let n = Rc::new(Cell::new(0));
        let (sc, count) = (sc.clone(), n.clone());
        testutil::on_sleep(Some(Box::new(move || {
            count.set(count.get() + 1);
            f(count.get());
            wakeup(sc.chan());
        })));
        n
    }

    /// The printer's interrupts: each sleep ends with one.
    fn by_interrupt(sc: &MArc<Lpt>) -> Rc<Cell<u32>> {
        let arg = MArc::erase(sc.clone());
        at_sleep(sc, move |_| {
            let _ = lptintr(&arg, &InIrq::host());
        })
    }

    fn ticks(sc: &Lpt) -> bool {
        sc.tick.get().is_some_and(|t| t.pending())
    }

    fn state(sc: &Lpt) -> State {
        sc.line.lock().state
    }

    /// A program's write; what was not written is its residual.
    struct Text {
        bytes: Vec<u8>,
        at: usize,
        /// How much of it is the program's memory.
        mapped: usize,
    }

    impl Text {
        fn new(bytes: &[u8]) -> Self {
            Self {
                bytes: bytes.to_vec(),
                at: 0,
                mapped: bytes.len(),
            }
        }
    }

    impl UioMove for Text {
        fn resid(&self) -> usize {
            self.bytes.len() - self.at
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let end = self.at + buf.len();
            if end > self.mapped {
                return Err(Errno::EFAULT);
            }
            buf.copy_from_slice(&self.bytes[self.at..end]);
            self.at = end;
            Ok(())
        }
        fn nonblock(&self) -> bool {
            false
        }
        fn is_write(&self) -> bool {
            true
        }
        fn set_resid(&mut self, resid: usize) {
            self.at = self.bytes.len() - resid;
        }
    }

    /// Writes `bytes`: what was left of them, and the answer.
    fn write(sc: &Lpt, bytes: &[u8]) -> (usize, Result<(), Errno>) {
        let mut t = Text::new(bytes);
        let r = sc.write(&mut t);
        (t.resid(), r)
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_flags_match_the_c_header() {
        let defs = crate::reftest::defines("sys/dev/ic/lptvar.h");
        let ours = crate::reftest::assert_defines!(defs;
            LPT_OPEN, LPT_OBUSY, LPT_INIT, LPT_POLLED, LPT_AUTOLF, LPT_NOPRIME, LPT_NOINTR);
        crate::reftest::assert_complete(&defs, "LPT_", &ours);
    }

    #[test]
    fn a_port_gives_back_what_it_is_told() {
        let b = Bench::new();
        let regs = Bench::regs();
        b.printer.borrow_mut().control.push(0xff);
        assert!(lpt_probe(&regs));
        assert_eq!(b.printer.borrow().data, 0);
        assert_eq!(b.printer.borrow().control.last(), Some(&0));
        // A bit that stays 0 is no port's, and nobody touches its control.
        for bit in 0..8 {
            b.printer.borrow_mut().stuck = 1 << bit;
            b.control();
            assert!(!lpt_probe(&regs), "{bit}");
            assert!(b.control().is_empty());
        }
    }

    #[test]
    fn an_open_primes_the_printer_as_its_minor_asks() {
        let b = Bench::new();
        let sc = b.lpt("lptp0", 0);
        sc.attach_common();
        assert_eq!(b.control(), [LPC_NINIT]);
        let ready = LPC_SELECT | LPC_NINIT;
        for (flags, control) in [
            (0, vec![LPC_SELECT, ready, ready | LPC_IENABLE]),
            (LPT_NOPRIME, vec![ready, ready | LPC_IENABLE]),
            (LPT_NOINTR, vec![LPC_SELECT, ready, ready]),
            (
                LPT_NOPRIME | LPT_AUTOLF,
                vec![ready, ready | LPC_IENABLE | LPC_AUTOLF],
            ),
            (
                LPT_NOINTR | LPT_NOPRIME | LPT_AUTOLF,
                vec![ready, ready | LPC_AUTOLF],
            ),
        ] {
            assert_eq!(sc.open(flags), Ok(()));
            assert_eq!(b.control(), control, "{flags:#x}");
            // Only a port with an interrupt has the tick.
            assert_eq!(ticks(&sc), flags & LPT_NOINTR == 0);
            sc.close();
            assert_eq!(b.control(), [LPC_NINIT, LPC_NINIT]);
            assert!(!ticks(&sc));
        }
    }

    #[test]
    fn a_port_without_an_interrupt_opens_only_for_who_does_not_want_it() {
        let b = Bench::new();
        let sc = b.lpt("lptn0", LPT_POLLED);
        assert_eq!(sc.open(0), Err(Errno::ENXIO));
        assert_eq!(sc.open(LPT_NOPRIME | LPT_AUTOLF), Err(Errno::ENXIO));
        assert!(b.control().is_empty());
        assert_eq!(sc.open(LPT_NOINTR), Ok(()));
        // And for one at a time, that refusal coming first.
        assert_eq!(sc.open(0), Err(Errno::ENXIO));
        assert_eq!(sc.open(LPT_NOINTR), Err(Errno::EBUSY));
        sc.close();
    }

    #[test]
    fn a_refused_open_leaves_the_port_to_who_has_it() {
        let b = Bench::new();
        let sc = b.lpt("lptr0", 0);
        assert_eq!(sc.open(LPT_AUTOLF), Ok(()));
        b.control();
        assert_eq!(sc.open(LPT_NOINTR), Err(Errno::EBUSY));
        assert!(b.control().is_empty());
        if cfg!(feature = "diagnostic") {
            assert_eq!(printf_count_here("lptr0: stat=0x1 not zero\n"), 1);
        }
        // Its bytes still go by its interrupt, its lines as it asked.
        b.printer.borrow_mut().busy_for = Some(0);
        by_interrupt(&sc);
        assert_eq!(write(&sc, b"ab"), (0, Ok(())));
        assert_eq!(b.paper(), b"ab");
        assert!(b.control().iter().all(|c| c & LPC_AUTOLF != 0));
        sc.close();
    }

    #[test]
    fn an_open_waits_sixteen_seconds_for_the_printer() {
        let b = Bench::new();
        let sc = b.lpt("lptw0", 0);
        b.says(READY & !LPS_SELECT);
        // It is switched on while the third quarter of a second passes.
        let p = b.printer.clone();
        let n = at_sleep(&sc, move |n| {
            if n == 3 {
                p.borrow_mut().status = READY;
            }
        });
        assert_eq!(sc.open(0), Ok(()));
        assert_eq!(n.get(), 3);
        sc.close();

        // It is not.
        b.says(READY | LPS_NOPAPER);
        let n = at_sleep(&sc, |_| {});
        assert_eq!(sc.open(0), Err(Errno::EBUSY));
        assert_eq!(n.get(), 64);
        assert_eq!(state(&sc), State::Closed);
        assert!(!ticks(&sc));
        assert_eq!(printf_count_here("lptw0: offline\n"), 1);
        assert_eq!(printf_count_here("lptw0: out of paper\n"), 1);
    }

    #[test]
    fn a_signal_ends_the_wait_of_an_open() {
        let b = Bench::new();
        let sc = b.lpt("lpts0", 0);
        b.says(READY & !LPS_NERR);
        for e in [Errno::EINTR, Errno::ERESTART] {
            testutil::signal_next_sleep(e);
            assert_eq!(sc.open(0), Err(e));
            assert_eq!(state(&sc), State::Closed);
        }
        assert_eq!(printf_count_here("lpts0: output error\n"), 1);
        b.says(READY);
        assert_eq!(sc.open(0), Ok(()));
        sc.close();
    }

    #[test]
    fn an_open_whose_port_is_closed_meanwhile_fails() {
        let b = Bench::new();
        let sc = b.lpt("lptc0", 0);
        b.says(READY & !LPS_SELECT);
        let other = sc.clone();
        let n = at_sleep(&sc, move |_| other.close());
        assert_eq!(sc.open(0), Err(Errno::EIO));
        assert_eq!(n.get(), 1);
        assert_eq!(state(&sc), State::Closed);
    }

    #[test]
    fn the_first_thing_wrong_is_what_the_log_says() {
        let b = Bench::new();
        let sc = b.lpt("lptl0", 0);
        let said = || {
            ["offline", "out of paper", "output error"]
                .map(|w| printf_count_here(&std::format!("lptl0: {w}\n")))
        };
        let mut l = sc.line.lock();
        for (status, wrong, log) in [
            (READY, 0, [0, 0, 0]),
            (READY & !LPS_NBSY, LPS_NBSY, [0, 0, 0]),
            (
                LPS_NOPAPER,
                LPS_MASK, // all of it, and one line
                [1, 0, 0],
            ),
            // Nothing new.
            (LPS_NOPAPER, LPS_MASK, [1, 0, 0]),
            (READY, 0, [1, 0, 0]),
            (
                READY & !LPS_NERR | LPS_NOPAPER,
                LPS_NERR | LPS_NOPAPER,
                [1, 1, 0],
            ),
            (READY, 0, [1, 1, 0]),
            (READY & !LPS_NERR, LPS_NERR, [1, 1, 1]),
            // The three bits that are no status are not looked at.
            (READY | 7, 0, [1, 1, 1]),
        ] {
            b.says(status);
            assert_eq!(l.not_ready_err("lptl0"), wrong, "{status:#x}");
            assert_eq!(said(), log, "{status:#x}");
        }
    }

    #[test]
    fn a_write_goes_out_a_byte_at_each_interrupt() {
        let b = Bench::new();
        let sc = b.lpt("lpti0", 0);
        assert_eq!(sc.open(0), Ok(()));
        // More than two blocks.
        let text: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();
        let n = by_interrupt(&sc);
        assert_eq!(write(&sc, &text), (0, Ok(())));
        assert_eq!(b.paper(), text);
        // The first byte is the writer's, each other an interrupt's: a block is over when the printer
        // has its last, and the next goes on from that one's interrupt.
        assert_eq!(n.get(), 2499);
        assert_eq!(write(&sc, b""), (0, Ok(())));
        assert_eq!(n.get(), 2499);
        sc.close();
        assert_eq!(write(&sc, b"late"), (4, Err(Errno::EIO)));
    }

    #[test]
    fn a_printer_that_is_not_ready_is_asked_again_by_the_tick() {
        let b = Bench::new();
        let sc = b.lpt("lptt0", 0);
        assert_eq!(sc.open(0), Ok(()));
        let arg = MArc::erase(sc.clone());
        let p = b.printer.clone();
        p.borrow_mut().status = READY | LPS_NOPAPER;
        let n = at_sleep(&sc, move |n| {
            if n == 5 {
                p.borrow_mut().status = READY;
            }
            lptwakeup(&arg);
        });
        assert_eq!(write(&sc, b"page"), (0, Ok(())));
        assert_eq!(b.paper(), b"page");
        // Four ticks without paper, then one for each byte.
        assert_eq!(n.get(), 8);
        assert!(ticks(&sc));
        assert_eq!(printf_count_here("lptt0: out of paper\n"), 1);
        sc.close();
    }

    #[test]
    fn an_interrupt_that_is_not_the_ports_is_nobodys() {
        let b = Bench::new();
        let sc = b.lpt("lptq0", 0);
        let arg = MArc::erase(sc.clone());
        let intr = || lptintr(&arg, &InIrq::host());
        assert_eq!(intr(), 0);
        assert_eq!(sc.open(0), Ok(()));
        assert_eq!(intr(), 1);
        b.says(READY & !LPS_SELECT);
        assert_eq!(intr(), -1);
        b.says(READY);
        sc.close();
        assert_eq!(sc.open(LPT_NOINTR), Ok(()));
        assert_eq!(intr(), 0);
        sc.close();
        assert!(b.paper().is_empty());
    }

    #[test]
    fn a_write_without_the_interrupt_learns_how_long_the_printer_takes() {
        let b = Bench::new();
        let sc = b.lpt("lpta0", LPT_POLLED);
        b.printer.borrow_mut().busy_for = Some(3);
        assert_eq!(sc.open(LPT_NOINTR), Ok(()));
        let n = at_sleep(&sc, |_| {});
        let text: Vec<u8> = (0..200).collect();
        assert_eq!(write(&sc, &text), (0, Ok(())));
        assert_eq!(b.paper(), text);
        // It slept for the first bytes, and then asked often enough.
        assert_eq!(n.get(), 5);
        assert_eq!(sc.line.lock().spinmax, 4);
        sc.close();
    }

    #[test]
    fn a_write_without_the_interrupt_outlives_any_wakeup() {
        let b = Bench::new();
        let sc = b.lpt("lptu0", 0);
        assert_eq!(sc.open(LPT_NOINTR), Ok(()));
        let p = b.printer.clone();
        p.borrow_mut().status = READY & !LPS_SELECT;
        let n = at_sleep(&sc, move |n| {
            if n == 4 {
                p.borrow_mut().status = READY;
            }
        });
        assert_eq!(write(&sc, b"whole"), (0, Ok(())));
        assert_eq!(b.paper(), b"whole");
        assert_eq!(n.get(), 4);
        // Nothing printed it twice.
        sc.close();
        assert!(b.paper().is_empty());
    }

    #[test]
    fn a_signal_ends_a_write_and_says_what_is_left() {
        let b = Bench::new();
        let sc = b.lpt("lptg0", 0);
        let text = [7u8; 1500];
        // By the interrupt: a kilobyte and ten bytes of the next block are gone.
        assert_eq!(sc.open(0), Ok(()));
        let arg = MArc::erase(sc.clone());
        let n = at_sleep(&sc, move |n| {
            let _ = lptintr(&arg, &InIrq::host());
            if n == 1024 + 9 {
                testutil::signal_next_sleep(Errno::EINTR);
            }
        });
        assert_eq!(write(&sc, &text), (1500 - 1034, Err(Errno::EINTR)));
        assert_eq!((b.paper().len(), n.get()), (1034, 1033));
        // Nothing of it is left behind.
        assert_eq!(write(&sc, b"next"), (0, Ok(())));
        assert_eq!(b.paper(), b"next");
        sc.close();

        // Without it: the printer goes off after the third byte.
        assert_eq!(sc.open(LPT_NOINTR), Ok(()));
        b.printer.borrow_mut().busy_for = None;
        testutil::signal_next_sleep(Errno::ERESTART);
        assert_eq!(write(&sc, &text), (1499, Err(Errno::ERESTART)));
        assert_eq!(b.paper().len(), 1);
        sc.close();
    }

    #[test]
    fn a_fault_ends_a_write_at_its_block() {
        let b = Bench::new();
        let sc = b.lpt("lptf0", 0);
        assert_eq!(sc.open(0), Ok(()));
        by_interrupt(&sc);
        let mut t = Text::new(&[1; 2048]);
        t.mapped = 1500;
        assert_eq!(sc.write(&mut t), Err(Errno::EFAULT));
        assert_eq!((t.resid(), b.paper().len()), (1024, 1024));
        sc.close();
    }

    /// `bytes` as the block that a writer, who sleeps, waits for.
    fn pending(sc: &Lpt, bytes: &[u8]) {
        let mut l = sc.line.lock();
        let session = l.session;
        l.block = Some(Block {
            buf: MArray::new(M_DEVBUF, M_WAITOK, bytes.len(), |i| bytes[i]).expect("memory"),
            at: 0,
            end: bytes.len(),
            session,
        });
    }

    #[test]
    fn a_close_sends_what_is_left_first() {
        let b = Bench::new();
        let sc = b.lpt("lptk0", 0);
        for flags in [0, LPT_NOINTR] {
            assert_eq!(sc.open(flags), Ok(()));
            pending(&sc, b"the end");
            by_interrupt(&sc);
            sc.close();
            assert_eq!(b.paper(), b"the end");
            assert_eq!(state(&sc), State::Closed);
            assert_eq!(b.control().last(), Some(&LPC_NINIT));
            sc.line.lock().block = None;
        }

        // A signal ends that too, and then the printer gets no more of it.
        assert_eq!(sc.open(0), Ok(()));
        pending(&sc, b"never");
        testutil::signal_next_sleep(Errno::EINTR);
        sc.close();
        assert_eq!(b.paper(), b"n");
        assert_eq!(state(&sc), State::Closed);
        // The next opening's bytes are its own.
        assert_eq!(sc.open(0), Ok(()));
        assert_eq!(sc.line.lock().left(), 0);
        let arg = MArc::erase(sc.clone());
        assert_eq!(lptintr(&arg, &InIrq::host()), 1);
        assert!(b.paper().is_empty());
        sc.line.lock().block = None;
        sc.close();
    }

    #[test]
    fn a_write_whose_port_is_closed_meanwhile_fails() {
        let b = Bench::new();
        let sc = b.lpt("lptd0", 0);
        // By the closer, whose own wait a signal ended; and then the port is another's.
        for again in [false, true] {
            for flags in [0, LPT_NOINTR] {
                b.says(READY);
                assert_eq!(sc.open(flags), Ok(()));
                b.says(READY & !LPS_SELECT);
                let (other, p) = (sc.clone(), b.printer.clone());
                let n = at_sleep(&sc, move |_| {
                    other.closed(&mut other.line.lock());
                    if again {
                        p.borrow_mut().status = READY;
                        assert_eq!(other.open(flags), Ok(()));
                    }
                });
                assert_eq!(write(&sc, b"lost"), (4, Err(Errno::EIO)));
                assert_eq!(n.get(), 1);
                assert!(sc.line.lock().block.is_none());
                assert!(b.paper().is_empty());
                sc.close();
            }
        }
    }

    #[test]
    fn two_writes_do_not_mix() {
        let b = Bench::new();
        let sc = b.lpt("lptm0", 0);
        assert_eq!(sc.open(0), Ok(()));
        pending(&sc, b"first ");
        let arg = MArc::erase(sc.clone());
        let n = at_sleep(&sc, move |_| {
            let _ = lptintr(&arg, &InIrq::host());
            let sc = arg.downcast_ref::<Lpt>().expect("the port");
            let mut l = sc.line.lock();
            if l.waiting != 0 && l.left() == 0 {
                // The first writer wakes, and has its block back.
                l.block = None;
            }
        });
        assert_eq!(write(&sc, b"second"), (0, Ok(())));
        assert_eq!(b.paper(), b"first second");
        assert_eq!(n.get(), 12);
        assert_eq!(sc.line.lock().waiting, 0);

        // Whose turn does not come may be told to stop.
        pending(&sc, b"slow");
        testutil::signal_next_sleep(Errno::EINTR);
        assert_eq!(write(&sc, b"impatient"), (9, Err(Errno::EINTR)));
        {
            let mut l = sc.line.lock();
            assert_eq!((l.waiting, l.left()), (0, 4));
            l.block = None;
        }
        sc.close();
    }

    #[test]
    fn a_port_comes_back_from_sleep_as_it_was() {
        let b = Bench::new();
        let sc = b.lpt("lptz0", 0);
        // Nobody's: the printer is reset.
        sc.activate(DVACT_RESUME);
        assert_eq!(b.control(), [LPC_NINIT]);

        assert_eq!(sc.open(LPT_AUTOLF), Ok(()));
        b.control();
        sc.activate(DVACT_SUSPEND);
        assert!(!ticks(&sc));
        sc.activate(DVACT_RESUME);
        let ready = LPC_SELECT | LPC_NINIT;
        assert_eq!(
            b.control(),
            [
                LPC_NINIT,
                LPC_SELECT,
                ready,
                ready | LPC_IENABLE | LPC_AUTOLF
            ]
        );
        assert!(ticks(&sc));
        assert_eq!(state(&sc), State::Open);
        sc.close();
    }

    #[test]
    fn a_card_that_goes_leaves_nobody_in_its_driver() {
        use crate::file::event::tests::Kg;

        let b = Bench::new();
        // The writer that asks the printer itself has the registers too, and is the last.
        for flags in [0, LPT_NOINTR] {
            b.says(READY);
            let before = testutil::malloc_out(M_DEVBUF);
            let sc = b.lpt("lptx0", 0);
            assert_eq!(sc.open(flags), Ok(()));
            b.says(READY & !LPS_SELECT);
            unmapped();
            let other = sc.clone();
            let n = at_sleep(&sc, move |_| {
                other.detach::<Kg>(0);
                assert_eq!(unmapped(), usize::from(flags == 0));
            });
            assert_eq!(write(&sc, b"gone"), (4, Err(Errno::EIO)));
            assert_eq!(n.get(), 1);
            assert_eq!(unmapped(), usize::from(flags != 0));
            // No tick, and the registers are the bus's again.
            assert!(!ticks(&sc));
            assert!(
                map::<Untyped>(LPT1.into(), 4)
                    .map(crate::dev::pio::unmap)
                    .is_ok()
            );
            b.control();
            assert_eq!(sc.open(flags), Err(Errno::ENXIO));
            let arg = MArc::erase(sc.clone());
            assert_eq!(lptintr(&arg, &InIrq::host()), 0);
            sc.close();
            assert!(b.control().is_empty());
            // The port and its tick no longer hold each other.
            testutil::on_sleep(None);
            drop((arg, sc, b.made.borrow_mut().pop()));
            assert_eq!(testutil::malloc_out(M_DEVBUF), before);
        }
    }

    #[test]
    fn a_printer_that_is_not_ready_after_a_sleep_ends_who_waits_for_it() {
        let b = Bench::new();
        let sc = b.lpt("lptr0", 0);
        assert_eq!(sc.open(0), Ok(()));
        b.says(READY & !LPS_SELECT);
        let (other, waited) = (sc.clone(), Rc::new(Cell::new(0)));
        let msecs = waited.clone();
        let n = at_sleep(&sc, move |_| {
            other.activate(DVACT_SUSPEND);
            other.resume(|usecs| msecs.set(msecs.get() + usecs / 1000));
            assert_eq!(state(&other), State::Closed);
        });
        assert_eq!(write(&sc, b"asleep"), (6, Err(Errno::EIO)));
        assert_eq!((n.get(), waited.get()), (1, TIMEOUT));
        assert!(!ticks(&sc));
        assert!(sc.line.lock().block.is_none());
        assert!(b.paper().is_empty());

        // The program's close finds nothing to do; the printer is ready again, and so is the port.
        sc.close();
        b.says(READY);
        assert_eq!(sc.open(0), Ok(()));
        by_interrupt(&sc);
        assert_eq!(write(&sc, b"awake"), (0, Ok(())));
        assert_eq!(b.paper(), b"awake");
        sc.close();
    }

    #[test]
    fn a_minor_names_a_unit_and_what_it_wants() {
        let _b = Bench::new();
        // No unit is attached here, whatever the minor asks for.
        for mn in [0, 0x80, 0xe0, 0x1f, 0xff] {
            assert_eq!(
                lpt_sc(sysdefs::base::types::makedev(16, mn)).err(),
                Some(Errno::ENXIO)
            );
        }
        for (mn, unit, flags) in [
            (0x81u32, 1, LPT_NOINTR),
            (0x62, 2, LPT_NOPRIME | LPT_AUTOLF),
        ] {
            assert_eq!((mn & UNIT_MASK, (mn & FLAGS_MASK) as u8), (unit, flags));
        }
    }
}
/* </TESTS> */

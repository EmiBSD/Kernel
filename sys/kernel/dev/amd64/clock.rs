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
 * Copyright (c) 1993, 1994 Charles M. Hannum.
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz and Don Ahn.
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
 *	@(#)clock.c	7.2 (Berkeley) 5/12/91
 */
/*
 * Mach Operating System
 * Copyright (c) 1991,1990,1989 Carnegie Mellon University
 * All Rights Reserved.
 *
 * Permission to use, copy, modify and distribute this software and its
 * documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND FOR
 * ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie Mellon
 * the rights to redistribute these changes.
 */
/*
  Copyright 1988, 1989 by Intel Corporation, Santa Clara, California.

        All Rights Reserved

Permission to use, copy, modify, and distribute this software and
its documentation for any purpose and without fee is hereby
granted, provided that the above copyright notice appears in all
copies and that both the copyright notice and this permission notice
appear in supporting documentation, and that the name of Intel
not be used in advertising or publicity pertaining to distribution
of the software without specific, written prior permission.

INTEL DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE
INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS,
IN NO EVENT SHALL INTEL BE LIABLE FOR ANY SPECIAL, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN ACTION OF CONTRACT,
NEGLIGENCE, OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION
WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
*/

/*-
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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

/*-
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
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
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's `delay(9)` and the ticks of a machine without a local APIC: timer 0 of the i8254, which
//! clock a wait is counted with, and which one is `hardclock`'s.
//!
//! Upstream: sys/arch/amd64/isa/clock.c @ 3ce1f3f79392
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/isa/clock.rs@e8249449d905
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! Timer 0 counts down at [`TIMER_FREQ`] and starts again from what it was programmed with, so a
//! wait is the sum of how far it went between one reading and the next. It is the first
//! `delay_func`, of quality 0; a better clock takes its place when it attaches ([`delay_init`]).
//! The local APIC's timer is calibrated against it (`dev::amd64::lapic`), and is the clock's from
//! then on. Without it timer 0 is `hardclock`'s, at each turn, and the battery clock's periodic
//! interrupt `statclock`'s.
//!
//! ## Deviations
//! - The battery clock is `rtc.rs`'s, but its periodic interrupt, and the i8254 as a time counter
//!   `i8254_tc.rs`'s.
//! - [`i8254_delay`] counts a turn of the timer as the period it was programmed with, 65536 ticks
//!   before [`startclocks`] and `TIMER_DIV(hz)` after (OPENBSD_BUGS 1548).
//! - A wait is an unsigned number of microseconds.
//!
//! ## Redesign
//! - The timer's ports and its period (`rtclock_tval`) are one value, `Timer0`, inside `timer_mutex`:
//!   it cannot be programmed or read without it. The ports are `dev::pio`'s `Chip::Timer`.
//! - `delay_func` and `amd64_delay_quality` are one value, [`Ranked`]: each clock's function is set
//!   once in a place of its own, and which place waits now is an atomic, so that a wait reads its
//!   function with no lock, as the C reads its global; the quality is under a mutex, which only a
//!   clock that attaches takes.
//! - The sum itself is a function of the readings ([`wait`]), so that the host runs it.

use core::sync::atomic::{AtomicUsize, Ordering};

use hal::cpu::clock::ClockFrame;
use hal::cpu::intr::{IPL_CLOCK, IPL_HIGH, IPL_MPSAFE, IPL_STATCLOCK};
use hal::cpu::intr_disable;
use hal::dev::mmio::{Reg, RegBlock};
use hal::dev::pio::PortIo;
use hal::ds::pin::pin_static;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;

use crate::assert::kpanic;
use crate::base::prf::printf;
use crate::dev::amd64::i8254_tc::{
    Turns, i8254_inittimecounter, i8254_inittimecounter_simple, i8254_tc_tick,
};
use crate::dev::amd64::intr::Ist;
use crate::dev::amd64::isa_machdep::isa_intr_establish;
use crate::dev::amd64::lapic;
use crate::dev::amd64::rtc::{mc146818_read, mc146818_write};
use crate::dev::ic::i8253reg::{
    TIMER_16BIT, TIMER_CNTR0, TIMER_FREQ, TIMER_LATCH, TIMER_MODE, TIMER_RATEGEN, TIMER_SEL0,
    timer_div,
};
use crate::dev::ic::mc146818reg::{
    MC_BASE_32_KHZ, MC_RATE_128_HZ, MC_RATE_1024_HZ, MC_REGA, MC_REGB, MC_REGB_24HR, MC_REGB_PIE,
    MC_REGC, MC_REGC_PF,
};
use crate::dev::intr::IntrHandler;
use crate::dev::pio::{self, Chip};
use crate::time::clock::{ClockHardware, PROFHZ, STATHZ, install_clock_hardware};
use crate::time::clockintr::{clockintr_cpu_init, clockintr_dispatch};
use crate::time::timeout::{Timeout, hz};

/// The i8254's four ports.
struct I8254;

impl RegBlock for I8254 {
    const SIZE: usize = 4;
}

/// Timer 0's count: a byte at a time, the low one first.
const CNTR0: Reg<I8254, u8> = Reg::new(TIMER_CNTR0 as usize);
/// The three timers' mode register.
const MODE: Reg<I8254, u8> = Reg::new(TIMER_MODE as usize);

/// Timer 0.
struct Timer0 {
    /// Its ports, from the first use.
    io: Option<PortIo<I8254>>,
    /// `rtclock_tval`: what it starts again from; 0 is 65536, and what it has before the kernel
    /// programs it.
    tval: u16,
    /// What its time counter remembers.
    turns: Turns,
}

/// `timer_mutex`, and what it guards.
static TIMER: Mutexed<Timer0> = Mutexed::new(
    IPL_HIGH,
    Timer0 {
        io: None,
        tval: 0,
        turns: Turns::new(),
    },
);

impl Timer0 {
    /// The ports.
    fn io(&mut self) -> &PortIo<I8254> {
        self.io.get_or_insert_with(|| pio::chip(Chip::Timer))
    }

    /// `i8254_startclock()`: timer 0 as a rate generator that starts again from `tval`.
    fn start(&mut self) {
        let [lo, hi] = self.tval.to_le_bytes();
        let io = self.io();
        io.write(MODE, TIMER_SEL0 | TIMER_RATEGEN | TIMER_16BIT);
        io.write(CNTR0, lo);
        io.write(CNTR0, hi);
    }

    /// The ticks of a turn.
    fn period(&self) -> u32 {
        match self.tval {
            0 => 0x1_0000,
            t => t.into(),
        }
    }

    /// What the timer counts now, latched so that its two bytes are of one moment.
    fn latch(&mut self) -> u32 {
        let _masked = intr_disable();
        let io = self.io();
        // Select counter 0 and latch it.
        io.write(MODE, TIMER_SEL0 | TIMER_LATCH);
        let lo = io.read(CNTR0);
        let hi = io.read(CNTR0);
        u16::from_le_bytes([lo, hi]).into()
    }

    /// How many ticks of its turn have gone: 0 when it has just started again, whether it then says
    /// its period or, when that has 17 bits, 0.
    fn count(&mut self) -> u32 {
        self.period().wrapping_sub(self.latch()) % self.period()
    }
}

/// `i8254_startclock()`, as `init_x86_64` calls it: the timer counts, a turn 65536 ticks, and
/// `delay(9)` with it.
pub fn i8254_startclock() {
    TIMER.lock().start();
    if let Err(e) = install_clock_hardware(&Clocks) {
        kpanic(format_args!("i8254_startclock: {e:?}"));
    }
}

/// `startclocks()`: a turn of the timer is one of `hardclock`'s, whoever drives that.
pub fn startclocks() {
    let mut timer = TIMER.lock();
    // At `hz` 18 or less the count has more than 16 bits, which is a turn of 65536 for the timer.
    timer.tval = u16::try_from(timer_div(hz())).unwrap_or(0);
    timer.start();
}

/// The ticks of a turn: `rtclock_tval`.
pub fn i8254_period() -> u32 {
    TIMER.lock().period()
}

/// `gettick()`: what timer 0 counts now.
pub fn gettick() -> u32 {
    TIMER.lock().latch()
}

/// Timer 0 starts again, with a turn of `tval` ticks (`i8254_inittimecounter_simple`).
pub fn i8254_restart(tval: u16) {
    let mut timer = TIMER.lock();
    timer.tval = tval;
    timer.start();
}

/// `rtclock_tval - gettick()`: the ticks of timer 0's turn that have gone.
pub fn i8254_count() -> u32 {
    TIMER.lock().count()
}

/// The ticks that timer 0 has gone in all the turns that its time counter has seen.
pub fn i8254_turns() -> u32 {
    let mut timer = TIMER.lock();
    let (period, count) = (timer.period(), timer.count());
    timer.turns.read(period, count)
}

/// Timer 0 has interrupted: a turn of its time counter's is over.
pub fn i8254_turned() {
    let mut timer = TIMER.lock();
    let period = timer.period();
    timer.turns.turned(period);
}

/// `delaytab[]`: the ticks of 0 to 25 microseconds, less what the calls cost.
const DELAYTAB: [u8; 26] = [
    0, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 27, 28, 29, 30,
];

/// How many ticks `usecs` microseconds are.
fn ticks(usecs: u32) -> u64 {
    match DELAYTAB.get(usecs as usize) {
        Some(&t) => t.into(),
        None => u64::from(usecs) * TIMER_FREQ as u64 / 1_000_000,
    }
}

/// Reads `gettick` until `n` ticks of a timer that counts down and starts again from `period` have
/// gone since `otick`.
fn wait(n: u64, period: u32, mut otick: u32, mut gettick: impl FnMut() -> u32) {
    let mut n = n.cast_signed();
    while n > 0 {
        let tick = gettick();
        let gone = i64::from(otick) - i64::from(tick);
        // A count above the last one: it has started again.
        n -= if gone < 0 {
            gone + i64::from(period)
        } else {
            gone
        };
        otick = tick;
    }
}

/// `i8254_delay(n)`: waits `usecs` microseconds by timer 0.
pub fn i8254_delay(usecs: u32) {
    // Read the counter first, so that the rest of the setup overhead is counted.
    let otick = gettick();
    wait(ticks(usecs), i8254_period(), otick, gettick);
}

/// A function that waits as many microseconds.
pub type DelayFunc = fn(u32);

/// How many clocks may take the wait, the i8254 not counted.
const CLOCKS: usize = 8;

/// The clocks that `delay(9)` has been, and which of them it is.
struct Ranked {
    /// Their functions, each set once: a clock that comes back takes its own again.
    funcs: [OnceStatic<DelayFunc>; CLOCKS],
    /// `delay_func`: 1 and the place of its function, or 0, the i8254.
    now: AtomicUsize,
    /// `amd64_delay_quality`: its, and the lock of who changes `now`.
    quality: Mutexed<i32>,
}

impl Ranked {
    /// The i8254 alone, of quality 0.
    const fn new() -> Self {
        Self {
            funcs: [const { OnceStatic::new() }; CLOCKS],
            now: AtomicUsize::new(0),
            quality: Mutexed::new(IPL_HIGH, 0),
        }
    }

    /// `delay_init(fn, fn_quality)`; false when `func` is the better one and there is no place left
    /// for it.
    fn init(&self, func: DelayFunc, quality: i32) -> bool {
        let mut best = self.quality.lock();
        if quality <= *best {
            return true;
        }
        let is_its = |f: &OnceStatic<DelayFunc>| match f.get() {
            Some(&its) => core::ptr::fn_addr_eq(its, func),
            None => f.set(func).is_ok(),
        };
        let Some(place) = self.funcs.iter().position(is_its) else {
            return false;
        };
        // Whoever reads the new number finds the function set.
        self.now.store(place + 1, Ordering::Release);
        *best = quality;
        true
    }

    /// `delay_fini(fn)`: the i8254 waits again, if `func` is the one that does.
    fn fini(&self, func: DelayFunc) {
        let mut best = self.quality.lock();
        if self.func().is_some_and(|f| core::ptr::fn_addr_eq(f, func)) {
            self.now.store(0, Ordering::Release);
            *best = 0;
        }
    }

    /// `delay_func`; `None` is the i8254's.
    fn func(&self) -> Option<DelayFunc> {
        let place = self.now.load(Ordering::Acquire).checked_sub(1)?;
        self.funcs.get(place)?.get().copied()
    }
}

/// The machine's.
static DELAY: Ranked = Ranked::new();

/// `delay_init(fn, fn_quality)`: `func` is `delay(9)` from now on, when it is better than the one
/// that is. The qualities are the clocks' own: the i8254's is 0.
pub fn delay_init(func: DelayFunc, quality: i32) {
    if !DELAY.init(func, quality) {
        printf(format_args!(
            "delay_init: no place for a clock of quality {quality}\n"
        ));
    }
}

/// `delay_fini(fn)`: `func`'s clock stops, so the i8254 is `delay(9)`, if `func` was. A better clock
/// than the i8254 that attached before is not asked again.
pub fn delay_fini(func: DelayFunc) {
    DELAY.fini(func);
}

/// `delay_func == i8254_delay`: no clock has taken its place.
pub fn delay_is_i8254() -> bool {
    DELAY.func().is_none()
}

/// `MC_BASE_32_KHz | MC_RATE_128_Hz`.
const RATE_128: u32 = MC_BASE_32_KHZ | MC_RATE_128_HZ;
/// `MC_BASE_32_KHz | MC_RATE_1024_Hz`.
const RATE_1024: u32 = MC_BASE_32_KHZ | MC_RATE_1024_HZ;

/// `clockintr(frame)`: a turn of timer 0.
fn clockintr(frame: &ClockFrame) -> i32 {
    i8254_tc_tick();
    clockintr_dispatch(frame);
    1
}

/// Acknowledges the battery clock's interrupts, read by `read`; whether there was one.
fn rtc_acknowledge(read: impl Fn(u32) -> u32) -> bool {
    let mut any = false;
    while read(MC_REGC) & MC_REGC_PF != 0 {
        any = true;
    }
    any
}

/// `rtcintr(frame)`: the battery clock's. One that is late may be followed by the next at once: gets
/// them all.
fn rtcintr(frame: &ClockFrame) -> i32 {
    let any = rtc_acknowledge(mc146818_read);
    if any {
        clockintr_dispatch(frame);
    }
    any.into()
}

/// `rtcdrain_timeout`.
static RTCDRAIN: Timeout = Timeout::new(rtcdrain, core::ptr::null_mut());

/// `rtcdrain(v)`: an interrupt that came before anybody could acknowledge it holds back the next
/// ones.
fn rtcdrain(_: *mut core::ffi::c_void) {
    RTCDRAIN.del();
    rtc_acknowledge(mc146818_read);
}

/// `rtcstart()`: the battery clock interrupts 128 times a second.
fn rtcstart() {
    mc146818_write(MC_REGA, RATE_128);
    mc146818_write(MC_REGB, MC_REGB_24HR | MC_REGB_PIE);
    // Once interrupts are on.
    pin_static(&RTCDRAIN).add(1);
}

/// `rtcstop()`: and does not any more: for who drives the clock with it no longer, at a suspend or a
/// halt.
pub fn rtcstop() {
    mc146818_write(MC_REGB, MC_REGB_24HR);
}

/// `i8254_initclocks()`.
fn i8254_initclocks() {
    i8254_inittimecounter();
    STATHZ.store(128, Ordering::Relaxed);
    // It does not divide a second into whole nanoseconds.
    PROFHZ.store(1024, Ordering::Relaxed);
}

/// `i8254_start_both_clocks()`: a machine of one processor, since the i8254 interrupts only one.
fn i8254_start_both_clocks() {
    clockintr_cpu_init(None);
    for (irq, level, func, what) in [
        (0, IPL_CLOCK, clockintr as fn(&ClockFrame) -> i32, "clock"),
        (8, IPL_STATCLOCK, rtcintr, "rtc"),
    ] {
        let h = IntrHandler::Frame(func);
        // It has said why, if it cannot.
        let _ = isa_intr_establish(irq, Ist::Pulse, level | IPL_MPSAFE, h, what);
    }
    rtcstart();
}

/// `setstatclockrate(arg)`'s register: `stathz`, or `profhz`.
fn statclock_rate(newhz: i32, stathz: i32) -> u32 {
    if newhz == stathz { RATE_128 } else { RATE_1024 }
}

/// amd64's clocks for `kernel::time`: `initclock_func` and `startclock_func`, by whether the local
/// APIC's timer was calibrated.
struct Clocks;

impl ClockHardware for Clocks {
    fn initclocks(&self) {
        if lapic::lapic_is_clock() {
            i8254_inittimecounter_simple();
            lapic::lapic_initclocks();
        } else {
            i8254_initclocks();
        }
    }

    fn startclock(&self) {
        if lapic::lapic_is_clock() {
            lapic::lapic_startclock();
        } else {
            i8254_start_both_clocks();
        }
    }

    fn setstatclockrate(&self, newhz: i32) {
        // The local APIC's timer is asked for each event at its time.
        if !lapic::lapic_is_clock() {
            let rate = statclock_rate(newhz, STATHZ.load(Ordering::Relaxed));
            mc146818_write(MC_REGA, rate);
        }
    }

    fn delay(&self, usecs: u32) {
        DELAY.func().unwrap_or(i8254_delay)(usecs);
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;
    use hal::dev::pio::{poke, port_test_reset, written};
    use std::vec::Vec;

    /// How long a wait of `n` ticks took on a timer of `period` that moves `step` at each reading.
    fn waited(n: u64, period: u32, step: u32) -> u64 {
        let (mut now, mut gone) = (period, 0);
        wait(n, period, now, || {
            now = if now > step {
                now - step
            } else {
                now + period - step
            };
            gone += u64::from(step);
            now
        });
        gone
    }

    #[test]
    fn a_wait_lasts_its_ticks_over_any_number_of_turns() {
        for period in [0x1_0000, 11932, 0x8000] {
            for n in [0, 1, 30, 11931, 11932, 65535, 65536, 1_193_182] {
                for step in [1, 7, 300] {
                    let gone = waited(n, period, step);
                    assert!(
                        gone >= n && gone < n + u64::from(step),
                        "{period} {n} {step}: {gone}"
                    );
                }
            }
        }
    }

    #[test]
    fn microseconds_are_ticks() {
        for (usecs, want) in [(0, 0), (1, 2), (25, 30), (26, 31), (1_000_000, 1_193_182)] {
            assert_eq!(ticks(usecs), want, "{usecs}");
        }
        assert_eq!(ticks(u32::MAX), 4_294_967_295 * 1_193_182 / 1_000_000);
    }

    #[test]
    fn the_timer_is_programmed_and_read() {
        testutil::install();
        let _g = testutil::memory();
        port_test_reset();
        let mut t = Timer0 {
            io: None,
            tval: 0,
            turns: Turns::new(),
        };
        assert_eq!(t.period(), 0x1_0000);
        t.start();
        t.tval = 11932;
        assert_eq!(t.period(), 11932);
        t.start();
        let w: Vec<_> = written();
        assert_eq!(
            w,
            [
                (0x43, 0x34),
                (0x40, 0),
                (0x40, 0),
                (0x43, 0x34),
                (0x40, 0x9c),
                (0x40, 0x2e)
            ]
        );
        port_test_reset();
        poke(0x40, 0x12);
        assert_eq!(gettick(), 0x1212);
        assert_eq!(written(), [(0x43, 0)]);
        port_test_reset();
    }

    #[test]
    fn the_battery_clocks_interrupts() {
        // Two that came, then none; the other bits say nothing.
        for (reads, any) in [(&[0xc0u32, 0x40, 0x90][..], true), (&[0x90], false)] {
            let at = core::cell::Cell::new(0);
            let read = |reg| {
                assert_eq!(reg, MC_REGC);
                at.set(at.get() + 1);
                reads[at.get() - 1]
            };
            assert_eq!(rtc_acknowledge(read), any);
            assert_eq!(at.get(), reads.len());
        }
        assert_eq!(statclock_rate(128, 128), 0x29);
        assert_eq!(statclock_rate(1024, 128), 0x26);
    }

    #[test]
    fn the_better_clock_waits() {
        fn one(_: u32) {}
        fn two(_: u32) {
            core::hint::black_box(2);
        }
        testutil::install();
        let r = Ranked::new();
        let is = |f: Option<DelayFunc>| match (r.func(), f) {
            (Some(a), Some(b)) => core::ptr::fn_addr_eq(a, b),
            (a, b) => a.is_none() && b.is_none(),
        };
        assert!(is(None));
        // The quality of each clock that attaches, and who waits after it.
        for (func, quality, now) in [
            (one as DelayFunc, 0, None),
            (one, 1000, Some(one as DelayFunc)),
            (two, 1000, Some(one)),
            (two, 2000, Some(two as DelayFunc)),
            (one, 1000, Some(two)),
            (one, 5000, Some(one)),
        ] {
            assert!(r.init(func, quality));
            assert!(is(now), "{quality}");
        }
        // A clock that stops: nothing when another waits, and otherwise the i8254, whose quality lets
        // any other in.
        for (stops, now) in [(two as DelayFunc, Some(one as DelayFunc)), (one, None)] {
            r.fini(stops);
            assert!(is(now));
        }
        assert!(r.init(two, 1));
        assert!(is(Some(two)));
        r.fini(two);
        assert!(is(None));
    }

    #[test]
    fn a_clock_that_comes_back_takes_its_own_place() {
        fn clock<const N: u32>(_: u32) {
            core::hint::black_box(N);
        }
        testutil::install();
        let r = Ranked::new();
        // A clock suspended and resumed any number of times.
        for _ in 0..100 {
            assert!(r.init(clock::<0>, 2000));
            r.fini(clock::<0>);
        }
        let others: [DelayFunc; CLOCKS] = [
            clock::<1>, clock::<2>, clock::<3>, clock::<4>, clock::<5>, clock::<6>, clock::<7>,
            clock::<8>,
        ];
        // More of them than there are places: the last that had one waits.
        for (quality, f) in (3000..).zip(others) {
            assert_eq!(r.init(f, quality), quality < 3007, "{quality}");
        }
        let last = |f| r.func().is_some_and(|now| core::ptr::fn_addr_eq(now, f));
        assert!(last(others[6]));
        assert!(r.init(others[7], 3006), "not better: no place is asked for");
        assert!(last(others[6]));
        assert!(r.init(clock::<0>, 5000));
        assert!(last(clock::<0>));
    }
}
/* </TESTS> */

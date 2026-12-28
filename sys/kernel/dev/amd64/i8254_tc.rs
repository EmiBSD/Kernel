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
/* </LICENSES> */

/* <CODE> */
//! The i8254 as a time counter: the ticks of its timer 0, of quality 0. amd64's, and its arithmetic
//! compiled for the host tests too.
//!
//! Upstream: sys/arch/amd64/isa/clock.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/isa/clock.rs@e8249449d905
//!
//! Who drives the clock interrupts chooses which of the two it is. While timer 0 does, it starts
//! again at each of them, and the counter is the turns seen so far and what the timer has counted of
//! this one ([`i8254_inittimecounter`]). When the local APIC does, timer 0 has turns of its own, of
//! 32768 ticks, and the counter is 15 bits of it ([`i8254_inittimecounter_simple`]).
//!
//! ## Deviations
//! - A reading and what is remembered of the last one are one step for every processor
//!   (OPENBSD_BUGS 1586).
//! - [`i8254_inittimecounter`], [`i8254_inittimecounter_simple`] and [`i8254_tc_tick`] have no caller yet:
//!   N10.4.7 calls them, where it starts the clock interrupts and at each of timer 0's.
//!
//! ## Redesign
//! - `i8254_timecounter`, whose function and mask were changed for the second use, is two time counters
//!   of one name.
//! - `i8254_lastcount`, `i8254_offset` and `i8254_ticked` are one value, [`Turns`], which `timer_mutex`
//!   guards with the timer's ports (`dev::amd64::clock`): a reading takes that mutex once.

use crate::dev::amd64::clock::{i8254_count, i8254_restart, i8254_turned, i8254_turns};
use crate::dev::ic::i8253reg::TIMER_FREQ;
use crate::time::tc::{TcEntry, Timecounter, tc_init, timecounter};

/// The ticks of a turn of the timer that drives no interrupt.
const SIMPLE_TVAL: u16 = 0x8000;

/// How many times the timer has started again, by its readings and its interrupts, whichever sees it
/// first.
pub struct Turns {
    /// `i8254_lastcount`: what the last reading found of its turn.
    last: u32,
    /// `i8254_offset`: the ticks of the turns before this one.
    offset: u32,
    /// `i8254_ticked`: a reading has counted the turn whose interrupt is still to come.
    ticked: bool,
}

impl Turns {
    /// None so far.
    pub const fn new() -> Self {
        Self {
            last: 0,
            offset: 0,
            ticked: false,
        }
    }

    /// `i8254_get_timecount(tc)`, when the timer has counted `count` ticks of a turn of `period`.
    pub fn read(&mut self, period: u32, count: u32) -> u32 {
        if count < self.last {
            self.ticked = true;
            self.offset = self.offset.wrapping_add(period);
        }
        self.last = count;
        count.wrapping_add(self.offset)
    }

    /// `clockintr(frame)`'s part: the interrupt of a turn of `period` ticks that is over.
    pub fn turned(&mut self, period: u32) {
        if self.ticked {
            self.ticked = false;
        } else {
            self.offset = self.offset.wrapping_add(period);
            self.last = 0;
        }
    }
}

impl Default for Turns {
    fn default() -> Self {
        Self::new()
    }
}

/// `i8254_timecounter`'s hardware half: `SIMPLE` when the timer drives no interrupt.
struct Counter<const SIMPLE: bool>;

impl<const SIMPLE: bool> Timecounter for Counter<SIMPLE> {
    /// `i8254_get_timecount(tc)`, `i8254_simple_get_timecount(tc)`.
    fn get_timecount(&self) -> u32 {
        if SIMPLE { i8254_count() } else { i8254_turns() }
    }
    fn counter_mask(&self) -> u32 {
        if SIMPLE {
            u32::from(SIMPLE_TVAL) - 1
        } else {
            !0
        }
    }
    fn frequency(&self) -> u64 {
        TIMER_FREQ as u64
    }
    fn name(&self) -> &'static str {
        "i8254"
    }
    fn quality(&self) -> i32 {
        0
    }
}

/// `i8254_timecounter`.
static BY_TURNS: TcEntry = TcEntry::new(&Counter::<false>);
/// `i8254_timecounter`, as `i8254_inittimecounter_simple` makes it.
static SIMPLE: TcEntry = TcEntry::new(&Counter::<true>);

/// `i8254_inittimecounter()`: a time counter that needs [`i8254_tc_tick`] at each interrupt of timer 0.
pub fn i8254_inittimecounter() {
    tc_init(&BY_TURNS);
}

/// `i8254_inittimecounter_simple()`: if we're using lapic to drive hardclock, we can use a simpler
/// algorithm for the i8254 timecounters. Timer 0 starts again, with a turn of 32768 ticks.
pub fn i8254_inittimecounter_simple() {
    i8254_restart(SIMPLE_TVAL);
    tc_init(&SIMPLE);
}

/// `clockintr(frame)`'s part of the time counter: timer 0 has interrupted. Before the interrupt's own
/// work, which may read the time.
pub fn i8254_tc_tick() {
    if core::ptr::eq(timecounter(), &raw const BY_TURNS) {
        i8254_turned();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// The ticks of a turn at 100 Hz.
    const PERIOD: u32 = 11932;

    #[test]
    fn a_turn_is_counted_once_whoever_sees_it() {
        let mut turns = Turns::new();
        assert_eq!(turns.read(PERIOD, 10), 10);
        assert_eq!(turns.read(PERIOD, 11_931), 11_931);
        // The interrupt first, then a reading.
        turns.turned(PERIOD);
        assert_eq!(turns.read(PERIOD, 5), PERIOD + 5);
        // A reading first: the interrupt that comes after counts nothing more.
        assert_eq!(turns.read(PERIOD, 9_000), PERIOD + 9_000);
        assert_eq!(turns.read(PERIOD, 3), 2 * PERIOD + 3);
        turns.turned(PERIOD);
        assert_eq!(turns.read(PERIOD, 4), 2 * PERIOD + 4);
        // Nobody reads for some turns.
        turns.turned(PERIOD);
        turns.turned(PERIOD);
        assert_eq!(turns.read(PERIOD, 0), 4 * PERIOD);
    }

    #[test]
    fn it_never_goes_back() {
        // A reading each 1,193 ticks of a timer whose interrupts come up to 5,000 ticks late.
        let mut turns = Turns::new();
        let (mut now, mut before, mut taken) = (0_u64, 0, 0);
        for late in [0_u64, 1, 700, 1_193, 5_000]
            .into_iter()
            .cycle()
            .take(20_000)
        {
            now += 1_193;
            if now / u64::from(PERIOD) > taken && now % u64::from(PERIOD) >= late {
                turns.turned(PERIOD);
                taken += 1;
            }
            let count = turns.read(PERIOD, (now % u64::from(PERIOD)) as u32);
            assert_eq!(count, now as u32, "at {now}");
            assert_eq!(count.wrapping_sub(before), 1_193);
            before = count;
        }
    }

    #[test]
    fn the_counters_are_the_same_clock() {
        let (turns, simple): (&dyn Timecounter, &dyn Timecounter) =
            (&Counter::<false>, &Counter::<true>);
        for tc in [turns, simple] {
            assert_eq!(
                (tc.name(), tc.frequency(), tc.quality()),
                ("i8254", 1_193_182, 0)
            );
        }
        assert_eq!((turns.counter_mask(), simple.counter_mask()), (!0, 0x7fff));
    }
}
/* </TESTS> */

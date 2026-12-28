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
/* </LICENSES> */

/* <CODE> */
//! The check of amd64's interrupts of the boot's self-tests (`selftest=intr`): an interrupt that comes
//! while the level masks it runs when the level goes down, and one of a higher level comes in while a
//! handler runs. The interrupts are timer 0's of the i8254, which nobody else has on a machine with a
//! local APIC, by the ISA's line 0. No wait is for ever, and none needs a time counter: `delay(9)`
//! reads that same timer.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hal::cpu::clock::ClockFrame;
use hal::cpu::curcpu;
use hal::cpu::intr::{IPL_CLOCK, IPL_TTY, splraise};

use crate::base::prf::printf;
use crate::dev::intr::IntrHandler;
use crate::dev::machine::intr::{Ist, intr_disestablish, strays};
use crate::dev::machine::isa_machdep::isa_intr_establish;
use crate::dev::machine::lapic;
use crate::time::clock::delay;

/// The interrupts that [`tick`] took.
static TICKS: AtomicU32 = AtomicU32::new(0);
/// The next one waits for a clock interrupt ([`tick`]).
static NEST: AtomicBool = AtomicBool::new(false);
/// How many came in while it waited.
static NESTED: AtomicU32 = AtomicU32::new(0);
/// The handler ran at another level than its own, or masked, or as no interrupt's.
static WRONG: AtomicBool = AtomicBool::new(false);

/// Timer 0's interrupt, at `IPL_TTY`.
fn tick(_frame: &ClockFrame) -> i32 {
    let core = curcpu();
    // Of 2 when it came while a soft interrupt ran.
    let depth = core.idepth();
    if core.cpl() != IPL_TTY || depth == 0 || hal::cpu::intr_masked() {
        WRONG.store(true, Ordering::Relaxed);
    }
    TICKS.fetch_add(1, Ordering::Relaxed);
    if NEST.swap(false, Ordering::Relaxed) {
        let before = lapic::clock_interrupts();
        // The local APIC's timer is over IPL_TTY: it comes in here, or not at all.
        within(100, || lapic::clock_interrupts() != before);
        let came = lapic::clock_interrupts().wrapping_sub(before);
        NESTED.store(came as u32, Ordering::Relaxed);
        if core.cpl() != IPL_TTY || core.idepth() != depth {
            WRONG.store(true, Ordering::Relaxed);
        }
    }
    1
}

/// Waits `ms` milliseconds at most for `done`; whether it was.
pub(super) fn within(ms: u32, done: impl Fn() -> bool) -> bool {
    (0..ms * 10).any(|_| {
        delay(100);
        done()
    })
}

/// What went wrong, or `None`.
fn check() -> Option<&'static str> {
    let ticks = || TICKS.load(Ordering::Relaxed);
    const { assert!(IPL_CLOCK > IPL_TTY) };

    let h = IntrHandler::Frame(tick);
    let Some(ih) = isa_intr_establish(0, Ist::Edge, IPL_TTY, h, "selftest") else {
        return Some("no handler");
    };
    let wrong = (|| {
        if !within(200, || ticks() >= 2) {
            return Some("timer 0 does not interrupt");
        }

        // A turn of the timer or more (27 ms at the longest), one interrupt that waits.
        let level = splraise(IPL_TTY);
        let before = ticks();
        delay(35_000);
        if ticks() != before {
            return Some("an interrupt that the level masks ran");
        }
        if curcpu().ipending() == 0 {
            return Some("an interrupt that the level masks does not wait");
        }
        drop(level);
        // It ran before the level was the caller's again.
        if ticks() == before {
            return Some("an interrupt that waited did not run");
        }

        NEST.store(true, Ordering::Relaxed);
        let before = ticks();
        if !within(500, || ticks() > before && !NEST.load(Ordering::Relaxed)) {
            return Some("no more interrupts after one that waited");
        }
        if NESTED.load(Ordering::Relaxed) == 0 {
            return Some("no interrupt of a higher level in a handler");
        }
        WRONG
            .load(Ordering::Relaxed)
            .then_some("a handler at another level")
    })();
    intr_disestablish(ih);

    let (last, stray) = (ticks(), strays());
    delay(35_000);
    if wrong.is_none() && (ticks() != last || strays() != stray) {
        return Some("an interrupt after its handler went");
    }
    wrong
}

/// The check, from `main` once the clocks run; prints its line.
pub fn intr_check() -> bool {
    let wrong = check();
    match wrong {
        None => printf(format_args!(
            "selftest: intr ok: one waited for the level, a higher one came in, {} interrupts\n",
            TICKS.load(Ordering::Relaxed)
        )),
        Some(why) => printf(format_args!("selftest: intr FAILED: {why}\n")),
    }
    wrong.is_none()
}
/* </CODE> */

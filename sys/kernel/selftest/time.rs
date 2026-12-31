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
//! The clock's checks of the boot's self-tests: `hz` ticks and a timeout on the boot CPU
//! (`selftest=clock`), and every CPU's own clock interrupt; amd64's clocks against each other, and the
//! date that its battery keeps.
//!
//! LZ: sys/kern/selftest.rs@e8249449d905
//!
//! ## Redesign
//! - None of shape: the timeout and the sleeps are the kernel's own, not `bsd`'s adapters.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::ds::pin::pin_static;
use hal::sync::sleep::{PWAIT, tsleep_nsec};

use super::running_cpus;
use crate::base::prf::printf;
use crate::time::clock::ticks;
use crate::time::clockintr::uptime_check_counts;
use crate::time::tc::{getuptime, nsecuptime};
use crate::time::timeout::{KCLOCK_NONE, Timeout, hz};

/// Set by [`clock_timeout_fired`].
static CLOCK_TIMEOUT_FIRED: AtomicBool = AtomicBool::new(false);
/// The timeout [`clock_check`] arms.
static CLOCK_TIMEOUT: Timeout = Timeout::unset();

/// The timeout's handler: runs from `softclock`.
fn clock_timeout_fired(_arg: *mut c_void) {
    CLOCK_TIMEOUT_FIRED.store(true, Ordering::Relaxed);
}

/// Waits for `hz` hardclock ticks with the clock interrupt running and checks that the
/// timecounter saw about a second go by and that a `timeout(9)` armed for half a second fired.
///
/// It runs from `main` before the first context switch, so the CPU may still mask its
/// interrupts, the point of the test: agintc(4)'s attach puts back the state it found, as in C
/// (ampintc(4)'s enables them), and no thread trampoline has run yet.
pub fn clock_check() {
    hal::cpu::intr_enable();
    let hz = hz();
    let start_ticks = ticks();
    let start_ns = nsecuptime();
    CLOCK_TIMEOUT.set(Some(clock_timeout_fired), ptr::null_mut(), KCLOCK_NONE, 0);
    pin_static(&CLOCK_TIMEOUT).add_msec(500);

    // A bound on the wait in case nothing ticks: a few seconds of spinning.
    let mut spins: u64 = 0;
    while ticks().wrapping_sub(start_ticks) < hz {
        core::hint::spin_loop();
        spins += 1;
        if spins == 2_000_000_000 {
            printf(format_args!(
                "selftest: clock FAILED: {} ticks after {} spins (hz={})\n",
                ticks().wrapping_sub(start_ticks),
                spins,
                hz
            ));
            return;
        }
    }
    let elapsed_ms = nsecuptime().wrapping_sub(start_ns) / 1_000_000;
    let fired = CLOCK_TIMEOUT_FIRED.load(Ordering::Relaxed);
    // hz ticks should take a second give or take the tick the wait started in.
    if fired && (900..=1200).contains(&elapsed_ms) {
        printf(format_args!(
            "selftest: clock ok: {} ticks in {} ms (hz={}), timeout fired, uptime {} s\n",
            hz,
            elapsed_ms,
            hz,
            getuptime()
        ));
    } else {
        printf(format_args!(
            "selftest: clock FAILED: {hz} ticks in {elapsed_ms} ms (hz={hz}), timeout fired: {fired}\n"
        ));
    }
}

/// Prints which time counter the machine chose, which must be the best of those it has, and why it is
/// not the processor's, whose measurement a busy host spoils: there must be a reason. Then it waits 20 ms
/// by the clock of `delay(9)` and by the i8254: both clocks of ACPI must have seen as much go by. A wait
/// may be long on a loaded host, never short but for the hundredth that the measurement of a clock may
/// be off. Then the date of the battery clock, which the host's gives.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn clocks_agree() {
    use crate::dev::acpi::acpihpet::HPET_TIMECOUNTER;
    use crate::dev::acpi::acpitimer::ACPI_TIMECOUNTER;
    use crate::dev::clock_subr::{ClockYmdhms, clock_secs_to_ymdhms};
    use crate::dev::machine::clock::i8254_delay;
    use crate::dev::machine::tsc::{ROUNDS, Unfit, tsc_unfit};
    use crate::time::clock::delay;
    use crate::time::tc::{TcEntry, tc_best, tc_choice, timecounter};

    const USECS: u32 = 20_000;
    // Before the shorter of them goes round.
    const BOUND: u64 = 4_000_000;

    let tc = timecounter();
    printf(format_args!(
        "selftest: time counter {} of {} Hz, quality {}\n",
        tc.name(),
        tc.frequency(),
        tc.quality()
    ));
    if tc.name() != "tsc" {
        match tsc_unfit() {
            Some(Unfit::Unmeasured(good)) => printf(format_args!(
                "selftest: tsc not chosen: no measurement had more than {good} good rounds of {ROUNDS}\n"
            )),
            Some(why) => printf(format_args!("selftest: tsc not chosen: {why:?}\n")),
            None => printf(format_args!(
                "selftest: tsc not chosen FAILED: nothing is against it\n"
            )),
        }
    }
    let rank = |tc: &TcEntry| (tc.quality(), tc.frequency());
    let mut choice = [0; 128];
    let n = tc_choice(&mut choice);
    printf(format_args!(
        "selftest: best time counter {}: {}\n",
        if rank(tc) == rank(tc_best()) {
            "ok"
        } else {
            "FAILED"
        },
        core::str::from_utf8(&choice[..n]).unwrap_or_default()
    ));
    let waits = [("delay(9)", delay as fn(u32)), ("i8254", i8254_delay)];
    for (what, wait) in waits {
        for by in [&ACPI_TIMECOUNTER, &HPET_TIMECOUNTER] {
            let hz = by.frequency();
            if hz == 0 {
                printf(format_args!(
                    "selftest: a clock of ACPI is missing FAILED\n"
                ));
                continue;
            }
            let start = by.get_timecount();
            wait(USECS);
            let gone = by.get_timecount().wrapping_sub(start) & by.counter_mask();
            let usecs = u64::from(gone) * 1_000_000 / hz;
            let ok = (u64::from(USECS - USECS / 100)..BOUND).contains(&usecs);
            printf(format_args!(
                "selftest: {what}: {USECS} us are {usecs} us by {} {}\n",
                by.name(),
                if ok { "ok" } else { "FAILED" }
            ));
        }
    }

    // 2026-12-01, and twenty years later.
    match crate::dev::machine::rtc::now() {
        Ok(secs) if (1_796_083_200..2_427_235_200).contains(&secs) => {
            let ClockYmdhms {
                dt_year: y,
                dt_mon: mo,
                dt_day: d,
                dt_hour: h,
                dt_min: mi,
                dt_sec: s,
                ..
            } = clock_secs_to_ymdhms(secs);
            printf(format_args!(
                "selftest: battery clock ok: {y}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}\n"
            ));
        }
        other => printf(format_args!("selftest: battery clock FAILED: {other:?}\n")),
    }
}

/// What [`clockintr_percpu`] sleeps on; nothing wakes it.
static CLOCKINTR_PERCPU_WCHAN: u8 = 0;

/// Every running CPU dispatches its own clock interrupts, reading the uptime through the
/// timecounter there, and the uptime never goes back on any of them (the check of
/// `kernel::time::clockintr` under feature `qemu`). Waits up to two seconds for each CPU to
/// check 20 more uptimes, then prints a line per CPU and `selftest: clockintr on N cpus ok,
/// uptime monotonic on each`.
pub fn clockintr_percpu() {
    const MORE: u64 = 20;

    // (cpu_number, checks so far) for every running CPU.
    let cpus: Vec<(usize, u64)> = running_cpus()
        .map(|id| (id, uptime_check_counts(id).0))
        .collect();
    for _ in 0..200 {
        if cpus
            .iter()
            .all(|&(id, base)| uptime_check_counts(id).0 >= base + MORE)
        {
            break;
        }
        let _ = tsleep_nsec(
            &raw const CLOCKINTR_PERCPU_WCHAN,
            PWAIT,
            "clkpcpu",
            10_000_000,
        );
    }

    let mut ticking = 0;
    let mut behind_total = 0;
    for &(id, base) in &cpus {
        let (checks, behind) = uptime_check_counts(id);
        printf(format_args!(
            "selftest: cpu{} clockintr: {} uptime checks, {} behind\n",
            id,
            checks - base,
            behind
        ));
        if checks >= base + MORE {
            ticking += 1;
        }
        behind_total += behind;
    }
    if ticking == cpus.len() && behind_total == 0 {
        printf(format_args!(
            "selftest: clockintr on {ticking} cpus ok, uptime monotonic on each\n"
        ));
    } else {
        printf(format_args!(
            "selftest: clockintr FAILED: {} of {} cpus ticking, {} uptimes behind\n",
            ticking,
            cpus.len(),
            behind_total
        ));
    }
}
/* </CODE> */

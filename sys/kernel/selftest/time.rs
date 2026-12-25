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
//! (`selftest=clock`), and every CPU's own clock interrupt.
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
            "selftest: clock FAILED: {} ticks in {} ms (hz={}), timeout fired: {}\n",
            hz, elapsed_ms, hz, fired
        ));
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
            "selftest: clockintr on {} cpus ok, uptime monotonic on each\n",
            ticking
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

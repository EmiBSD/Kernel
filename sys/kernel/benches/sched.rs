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
//! Host microbenchmarks of the run and sleep queues (decision 43; `kernel::sched`), over the
//! threads of the kernel that boots (`Kern`): what putting a thread on and off a queue costs
//! over the host's machine double and the kernel's (`kernel::testutil`). Never part of a
//! kernel image; it measures and changes nothing.
//!
//! `cargo bench -p kernel --features doubles --bench sched` (release: the `bench` profile) or
//! with `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The rows are those `bsd`'s `legacy_sched` had until N9.4, with the same loops, so that a
//! number of either is the other's before; its two rows of `bsd`'s own `mutex(9)` went with it.
//!
//! What an op is:
//! - `prim.setrunqueue`: `setrunqueue(ci, p, prio)` of a thread on no queue, under the
//!   scheduler lock taken once per round of 1,000 threads (one priority: the tail insert).
//! - `prim.remrunqueue`: `remrunqueue(p)` of those 1,000 threads, first to last, under the
//!   same lock hold.
//! - `prim.sleep-queue-insert`: `sleep_setup(ident, PWAIT, ..)` of the current thread (which
//!   takes and releases the scheduler lock itself) and its `unsleep` under the lock: a
//!   thread's trip through a sleep queue without the switch.
//! - `prim.tsleep-wakeup`: `sleep_setup` of the current thread, `wakeup` of its channel, then
//!   `sleep_finish(INFSLP, true)`, which finds the thread awake and returns without a switch: a
//!   sleep that lost its race with the wakeup (N4.5a).
//! - `prim.sched-lock`: the scheduler lock taken and released (`SCHED_LOCK`/`SCHED_UNLOCK`).
//! - `prim.hal-mutex-sched`: a `hal::sync::mutex::Mutexed` at `IPL_SCHED` entered and left: what
//!   the scheduler lock is made of.
//! - `prim.curcpu-hal`: `hal::cpu::curcpu()`, the running CPU's core (a thread-local on the
//!   host, `TPIDR_EL1` on arm64), which every `hal` mutex reads for its owner word.

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::hint::black_box;
use std::ptr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::cpu::intr::IPL_SCHED;
use hal::cpu::thread::sched_lock;
use hal::sync::sleep::{INFSLP, PWAIT};
use kernel::Kern;
use kernel::sched::{remrunqueue, setrunqueue, sleep_finish, sleep_setup, unsleep, wakeup_all};
use sysdefs::proc::proc_::{P_INSCHED, SONPROC};

type Proc = kernel::proc::Thread<Kern>;
type Process = kernel::proc::Process<Kern>;

/// Threads per round.
const N: usize = 1000;

/// Rounds per repetition.
const ROUNDS: usize = 50;

/// Repetitions per bench.
const REPS: usize = 7;

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops): min, median,
/// max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// Min, median and max of `v`.
fn spread(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// A thread on no queue, placed, as `thread_new` leaves one, of a process of its own
/// (leaked: the bench's threads live for the run).
fn thread() -> &'static Proc {
    let pr: &'static Process = Box::leak(Box::new(Process::new(1)));
    let p: &'static Proc = Box::leak(Box::new(Proc::new_static(pr)));
    p
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    kernel::testutil::install();
    // The running CPU's scheduler state, which the doubles' tables make at their first use.
    let _ = <Kern as kernel::proc::ProcGlue>::sched();
    let n = hal::cpu::cpu_number();

    let names = [
        "prim.setrunqueue",
        "prim.remrunqueue",
        "prim.sleep-queue-insert",
        "prim.tsleep-wakeup",
        "prim.sched-lock",
        "prim.hal-mutex-sched",
        "prim.curcpu-hal",
    ];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    let threads: Vec<&'static Proc> = (0..N).map(|_| thread()).collect();
    let prio = 50u8;

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    if wanted(names[0]) || wanted(names[1]) {
        let mut ons = Vec::new();
        let mut offs = Vec::new();
        // One warm-up repetition, then `REPS` timed.
        for rep in 0..=REPS {
            let mut on = Duration::ZERO;
            let mut off = Duration::ZERO;
            for _ in 0..ROUNDS {
                let mut h = sched_lock();
                let t = Instant::now();
                for &p in &threads {
                    setrunqueue(
                        &mut h,
                        Some(n),
                        hal::ds::pin::pin_static(black_box(p)),
                        prio,
                    );
                }
                on += t.elapsed();
                let t = Instant::now();
                for &p in &threads {
                    remrunqueue(&mut h, black_box(p));
                }
                off += t.elapsed();
                drop(h);
            }
            if rep > 0 {
                ons.push(on.as_nanos() as f64 / (N * ROUNDS) as f64);
                offs.push(off.as_nanos() as f64 / (N * ROUNDS) as f64);
            }
        }
        if wanted(names[0]) {
            report(names[0], spread(ons));
        }
        if wanted(names[1]) {
            report(names[1], spread(offs));
        }
    }

    if wanted(names[2]) {
        let p = threads[0];
        p.set_stat(SONPROC);
        hal::cpu::thread::set_current_static(Some(hal::ds::pin::pin_static(p)));
        let ident = ptr::from_ref(&threads).addr();
        let r = measure(N * ROUNDS, || {
            let t = Instant::now();
            for _ in 0..N * ROUNDS {
                sleep_setup::<Kern>(black_box(ident), PWAIT, "bench");
                let mut h = sched_lock();
                unsleep(&mut h, p);
                p.set_stat(SONPROC);
                p.p_flag.fetch_and(!P_INSCHED, Ordering::Relaxed);
                drop(h);
            }
            t.elapsed()
        });
        hal::cpu::thread::set_current_static::<Proc>(None);
        report(names[2], r);
    }

    if wanted(names[3]) {
        let p = threads[0];
        p.set_stat(SONPROC);
        hal::cpu::thread::set_current_static(Some(hal::ds::pin::pin_static(p)));
        let ident = ptr::from_ref(&threads).addr();
        let r = measure(N * ROUNDS, || {
            let t = Instant::now();
            for _ in 0..N * ROUNDS {
                sleep_setup::<Kern>(black_box(ident), PWAIT, "bench");
                wakeup_all::<Kern>(black_box(ident));
                let _ = black_box(sleep_finish::<Kern>(INFSLP, true));
            }
            t.elapsed()
        });
        hal::cpu::thread::set_current_static::<Proc>(None);
        report(names[3], r);
    }

    if wanted(names[4]) {
        let r = measure(N * ROUNDS, || {
            let t = Instant::now();
            for _ in 0..N * ROUNDS {
                let h = sched_lock();
                drop(black_box(h));
            }
            t.elapsed()
        });
        report(names[4], r);
    }

    if wanted(names[5]) {
        let mtx: &'static hal::sync::mutex::Mutexed<()> =
            Box::leak(Box::new(hal::sync::mutex::Mutexed::new(IPL_SCHED, ())));
        let r = measure(N * ROUNDS, || {
            let t = Instant::now();
            for _ in 0..N * ROUNDS {
                drop(black_box(mtx.lock()));
            }
            t.elapsed()
        });
        report(names[5], r);
    }

    if wanted(names[6]) {
        let r = measure(N * ROUNDS, || {
            let t = Instant::now();
            for _ in 0..N * ROUNDS {
                black_box(hal::cpu::curcpu().number());
            }
            t.elapsed()
        });
        report(names[6], r);
    }
}
/* </CODE> */

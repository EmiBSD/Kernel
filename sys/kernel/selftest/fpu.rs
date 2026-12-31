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
//! `selftest=fpu`: amd64's floating point registers, which the switch keeps apart. Two kernel
//! threads fill all of them, each with numbers of its own, and hand each other the turn, by `wakeup`
//! and a sleep: `yield` would leave a thread the CPU while the clock has the other in a worse run queue.
//! So each round of each thread is a switch away and one back, and the check counts them all. Each
//! thread finds its own numbers again, a new thread and a CPU without its thread's state only clean
//! ones, and so does the kernel between [`fpu_kernel_enter`] and [`fpu_kernel_exit`]. A program's
//! thread does the same, which `init` checks; nothing else in the kernel has a number in them.
//! So with the x87 unit's opcode and the pointers of its last instruction, where the kernel resets them
//! before each load. Where the processor says that its loads write them, they are not looked at:
//! the emulator that says so leaves them as they are. The emulator keeps the two pointers and not the
//! opcode, which is zero there always.
//! After the first thread's first round the turn is the main thread's, once, for the debugger's trace
//! of that thread (`trace/t`), which sleeps meanwhile.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use hal::cpu::fpu::{fpu_kernel_enter, fpu_kernel_exit, save_area};
use hal::cpu::intr::IPL_NONE;
use hal::cpu::qemu::{
    fpu_begins, fpu_fill, fpu_holds, fpu_load_resets, fpu_mark, fpu_pointers, fpu_refuses,
    fpu_restore,
};
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::sleep::{PWAIT, wakeup};

use super::sched::{FPU_THREADS, fpu_start};
use crate::base::prf::printf;
use crate::ddb::output::db_trace_thread;
use crate::kern::Kern;
use crate::proc::thread::{kthread_create, kthread_exit};
use crate::sched::{sched_peg_curproc, sched_unpeg_curproc};

/// How often each thread fills its registers.
const ROUNDS: u32 = 200;

/// The main thread's turn.
const MAIN: usize = FPU_THREADS;

/// Where all of them run: a thread woken on another processor could give the turn back before the one
/// that woke it slept, and that one would not have been switched away from.
const CPU: usize = 0;

/// The longest that a thread sleeps for its turn, five seconds; the main thread, twice that.
const LIMIT: u64 = 5_000_000_000;

/// Whose turn it is, and what the threads found.
struct Seen {
    /// The thread that runs, by its number, or [`MAIN`]; the others sleep, each on its byte of [`TURNS`].
    turn: usize,
    /// The round in which each thread gave the turn away last.
    gave: [u32; FPU_THREADS],
    /// How many threads finished.
    done: usize,
    /// How often a thread came back to a CPU without its registers: it was switched away from.
    away: u32,
    /// The first thing that was wrong: the thread, its round and what.
    wrong: Option<(usize, u32, &'static str)>,
}

static SEEN: Mutexed<Seen> = Mutexed::new(
    IPL_NONE,
    Seen {
        turn: 0,
        gave: [0; FPU_THREADS],
        done: 0,
        away: 0,
        wrong: None,
    },
);

/// What each thread sleeps on until its turn, the main thread on the last.
static TURNS: [u8; FPU_THREADS + 1] = [0; FPU_THREADS + 1];

impl Seen {
    /// Gives the turn to `to` and wakes it.
    fn give(&mut self, to: usize) {
        self.turn = to;
        wakeup(&raw const TURNS[to]);
    }
}

/// Sleeps until it is the turn of `who`, the caller, or something was wrong, which ends the check for
/// all. Whether it slept no longer than `limit` at a time.
fn wait_turn(g: &mut MutexedGuard<'_, Seen>, who: usize, limit: u64) -> bool {
    while g.turn != who && g.wrong.is_none() {
        let slept = g.sleep_nsec(&raw const TURNS[who], PWAIT, "selftest", limit);
        if slept.is_err() {
            return g.turn == who || g.wrong.is_some();
        }
    }
    true
}

/// Sleeps until it is thread `me`'s turn.
fn my_turn(g: &mut MutexedGuard<'_, Seen>, me: usize) -> Result<(), &'static str> {
    if !wait_turn(g, me, LIMIT) {
        return Err("its turn did not come in five seconds");
    }
    if g.wrong.is_some() {
        // Only the first thing that was wrong is said, not this.
        return Err("another thread was wrong");
    }
    Ok(())
}

/// The thread after `me`.
const fn next(me: usize) -> usize {
    (me + 1) % FPU_THREADS
}

/// Thread `me` gives its turn away, in `round`, and sleeps until it is back. Its numbers stay in the
/// registers: it is the sleep's switch that has to save them.
fn hand_over(me: usize, round: u32) -> Result<(), &'static str> {
    let mut g = SEEN.lock();
    g.gave[me] = round;
    g.give(if (me, round) == (0, 0) {
        MAIN
    } else {
        next(me)
    });
    my_turn(&mut g, me)
}

/// The main thread sleeps until its turn, as long as the others give theirs on. Whether it came; if not,
/// it prints the line that says who has it.
fn main_turn(g: &mut MutexedGuard<'_, Seen>) -> bool {
    loop {
        let before = (g.turn, g.gave, g.done);
        if wait_turn(g, MAIN, 2 * LIMIT) {
            return true;
        }
        let (me, gave, done) = (g.turn, g.gave, g.done);
        if (me, gave, done) == before {
            printf(format_args!(
                "selftest: fpu FAILED: thread {me} has kept the turn for ten seconds, after round {}\n",
                gave.get(me).copied().unwrap_or_default()
            ));
            return false;
        }
    }
}

/// The check, on the main thread; it prints its line. Whether every number was where it was put.
pub fn fpu_check() -> bool {
    sched_peg_curproc::<Kern>(CPU);
    let ok = check();
    sched_unpeg_curproc::<Kern>();
    ok
}

/// [`fpu_check`], on [`CPU`].
fn check() -> bool {
    let mut tids = [0; FPU_THREADS];
    for (me, tid) in tids.iter_mut().enumerate() {
        *tid = match kthread_create::<Kern>(b"fpu", fpu_start(me)) {
            Ok(tid) => tid,
            Err(e) => {
                printf(format_args!(
                    "selftest: fpu FAILED: kthread_create: {e:?}\n"
                ));
                return false;
            }
        };
    }
    let mut g = SEEN.lock();
    if !main_turn(&mut g) {
        return false;
    }
    if g.wrong.is_none() {
        drop(g);
        // The first has given its turn away and sleeps: its trace starts in the switch it is in.
        printf(format_args!(
            "selftest: trace of a thread that does not run:\n"
        ));
        db_trace_thread(tids[0]);
        g = SEEN.lock();
        g.give(1);
        // The last thread that ends gives it back.
        if !main_turn(&mut g) {
            return false;
        }
    }

    let (len, with) = save_area();
    if let Some((me, round, what)) = g.wrong {
        printf(format_args!(
            "selftest: fpu FAILED: thread {me}, round {round}: {what} ({with}, {len} bytes)\n"
        ));
        return false;
    }
    let all = FPU_THREADS as u32 * ROUNDS;
    if g.done != FPU_THREADS || g.away != all {
        printf(format_args!(
            "selftest: fpu FAILED: {} of {FPU_THREADS} threads finished, {} times away, not {all}\n",
            g.done, g.away
        ));
        return false;
    }
    printf(format_args!(
        "selftest: fpu ok: {FPU_THREADS} threads, {} times away and back to their own registers, {with} of {len} bytes, x87 pointers {}\n",
        g.away,
        if fpu_load_resets() {
            "reset before each load"
        } else {
            "left to the processor, not looked at"
        }
    ));
    true
}

/// Thread `me` of the check.
pub(super) fn thread(me: usize) -> ! {
    sched_peg_curproc::<Kern>(CPU);
    let mut away = 0;
    let end = rounds(me, &mut away);
    let mut g = SEEN.lock();
    if let Err((round, what)) = end
        && g.wrong.is_none()
    {
        g.wrong = Some((me, round, what));
    }
    g.away += away;
    g.done += 1;
    // The next one sleeps for its turn still, in its last round or before; the last wakes the main one.
    let ended = g.done == FPU_THREADS;
    g.give(if ended { MAIN } else { next(me) });
    drop(g);
    kthread_exit::<Kern>(0)
}

/// Whether the x87 unit still says which instruction was its last, or with which operand, after a load
/// that should have made it forget.
fn pointers_left() -> bool {
    fpu_load_resets() && fpu_pointers() != (0, 0, 0)
}

/// The rounds of thread `me`; `away` counts how often it came back to a CPU without its registers.
fn rounds(me: usize, away: &mut u32) -> Result<(), (u32, &'static str)> {
    my_turn(&mut SEEN.lock(), me).map_err(|what| (0, what))?;
    // A new thread: nothing in the CPU, and a clean state of its own.
    if !fpu_holds(None) || pointers_left() {
        return Err((0, "a new thread finds numbers in the CPU"));
    }
    if !fpu_restore() || !fpu_holds(None) {
        return Err((0, "a new thread's state is not the clean one"));
    }
    for round in 0..ROUNDS {
        let seed = u64::from(round) << 8 | (me as u64 + 1);
        let holds = || fpu_holds(Some(seed));
        if !fpu_fill(seed) || !holds() {
            return Err((round, "the numbers are not the ones written"));
        }
        fpu_mark();
        let (instruction, operand, _) = fpu_pointers();
        if instruction == 0 || operand == 0 || !holds() {
            return Err((round, "the last x87 instruction left no trace"));
        }

        hand_over(me, round).map_err(|what| (round, what))?;
        let clean = fpu_holds(None) && !pointers_left();
        if fpu_restore() {
            *away += 1;
            if !clean {
                return Err((round, "the CPU has numbers and no thread's state"));
            }
            if pointers_left() {
                return Err((round, "another's x87 pointers after a switch"));
            }
        }
        if !holds() {
            return Err((round, "another's numbers after a switch"));
        }

        if round % 8 == 0 {
            fpu_mark();
            fpu_kernel_enter();
            let clean = fpu_holds(None) && !pointers_left();
            fpu_kernel_exit();
            if !clean || !fpu_holds(None) {
                return Err((round, "the kernel finds a thread's numbers"));
            }
            if !fpu_restore() || !holds() {
                return Err((round, "other numbers after the kernel's use"));
            }
        }
    }
    if !fpu_begins() {
        return Err((ROUNDS, "a thread that begins keeps numbers"));
    }
    if !fpu_refuses() {
        return Err((
            ROUNDS,
            "a state with reserved bits is taken, or leaves numbers",
        ));
    }
    Ok(())
}
/* </CODE> */

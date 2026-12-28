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
//! threads fill all of them, each with numbers of its own, and give each other the CPU: each finds its
//! own again, a new thread and a CPU without its thread's state only clean ones, and so does the
//! kernel between [`fpu_kernel_enter`] and [`fpu_kernel_exit`]. A program's thread would do the
//! same, but there is none until N10.4.11, and nothing else in the kernel has a number in them.
//! So with the x87 unit's opcode and the pointers of its last instruction, where the kernel resets them
//! before each load. Where the processor says that its loads write them, they are not looked at:
//! the emulator that says so leaves them as they are. The emulator keeps the two pointers and not the
//! opcode, which is zero there always.
//! While they are at it, the debugger's trace of the first (`trace/t`), which does not run then.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use hal::cpu::fpu::{fpu_kernel_enter, fpu_kernel_exit, save_area};
use hal::cpu::intr::IPL_NONE;
use hal::cpu::qemu::{
    fpu_fill, fpu_holds, fpu_load_resets, fpu_mark, fpu_pointers, fpu_refuses, fpu_restore,
};
use hal::sync::mutex::Mutexed;
use hal::sync::sleep::{PWAIT, wakeup};

use super::sched::{FPU_THREADS, fpu_start};
use crate::base::prf::printf;
use crate::ddb::output::db_trace_thread;
use crate::kern::Kern;
use crate::proc::thread::{kthread_create, kthread_exit};

/// How often each thread fills its registers.
const ROUNDS: u32 = 200;

/// What the threads found.
struct Seen {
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
        done: 0,
        away: 0,
        wrong: None,
    },
);

/// What the main thread sleeps on until the last of them has finished.
static SEEN_DONE: u8 = 0;

/// The check, on the main thread; it prints its line. Whether every number was where it was put.
pub fn fpu_check() -> bool {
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
    // The first has run and given the CPU away: its trace starts in the switch it is in.
    crate::sched::r#yield::<Kern>();
    printf(format_args!(
        "selftest: trace of a thread that does not run:\n"
    ));
    db_trace_thread(tids[0]);

    let (len, with) = save_area();
    let mut g = SEEN.lock();
    while g.done < FPU_THREADS {
        let slept = g.sleep_nsec(&raw const SEEN_DONE, PWAIT, "selftest", 10_000_000_000);
        if slept.is_err() {
            break;
        }
    }
    if let Some((me, round, what)) = g.wrong {
        printf(format_args!(
            "selftest: fpu FAILED: thread {me}, round {round}: {what} ({with}, {len} bytes)\n"
        ));
        return false;
    }
    if g.done != FPU_THREADS || g.away < ROUNDS {
        printf(format_args!(
            "selftest: fpu FAILED: {} of {FPU_THREADS} threads finished, {} times away\n",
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
    drop(g);
    wakeup(&raw const SEEN_DONE);
    kthread_exit::<Kern>(0)
}

/// Whether the x87 unit still says which instruction was its last, or with which operand, after a load
/// that should have made it forget.
fn pointers_left() -> bool {
    fpu_load_resets() && fpu_pointers() != (0, 0, 0)
}

/// The rounds of thread `me`; `away` counts how often it came back to a CPU without its registers.
fn rounds(me: usize, away: &mut u32) -> Result<(), (u32, &'static str)> {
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

        crate::sched::r#yield::<Kern>();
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
    if !fpu_refuses() {
        return Err((ROUNDS, "a state with reserved bits is taken"));
    }
    Ok(())
}
/* </CODE> */

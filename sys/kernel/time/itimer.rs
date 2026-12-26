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
 * Copyright (c) 1982, 1986, 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)kern_time.c	8.4 (Berkeley) 5/26/95
 */
/* </LICENSES> */

/* <CODE> */
//! The interval timers of `kern_time.c`: a process's real, virtual and profiling timers
//! (`getitimer(2)`, `setitimer(2)`), `cancel_all_itimers`, `realitexpire` and the clock
//! interrupt `itimer_update`.
//!
//! Upstream: sys/kern/kern_time.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_time.rs@3c62ede68802
//!
//! The virtual and profiling timers are kept the way they are given, as the time left until
//! they expire, and count down in [`itimer_update`], a clock interrupt of the CPU that runs
//! only while the running process has one (`PS_ITIMER`, which `mi_switch` reads). The real
//! timer is kept as the uptime it expires at, so that a periodic one does not drift, and is a
//! timeout. A timeout can run late, so [`realitexpire`] works out the next expiration from the
//! last one and the interval, not from when it ran.
//!
//! ## Redesign
//! - `struct process`'s `ps_timer[3]` is two members, each inside its lock: the real timer in
//!   what `ps_mtx` guards (`PsMtx::itimer_real`), the other two in a cell of [`ITIMER_MTX`]
//!   (`Process::ps_timer`, a [`CpuItimers`]). LZ had three rows of four atomic words in
//!   `bsd`'s part of the process, read and written by whoever held the right mutex.
//! - The real timer's timeout names its process by pid (as `ps_rucheck_to` does), which
//!   [`realitexpire`] looks up under the kernel lock softclock holds: one lookup per
//!   expiration where the C follows a pointer (LZ cast the argument back in `unsafe`).
//! - `setitimer` and `cancel_all_itimers` take the calling thread, which their callers have,
//!   instead of reading `curproc`.

use core::ffi::c_void;
use core::sync::atomic::Ordering;

use hal::cpu::clock::ClockFrame;
use hal::cpu::intr::IPL_CLOCK;
use hal::ds::pin::project;
use hal::sync::klock;
use hal::sync::mutex::Mutexed;
use hal::sync::rwlock::Guarded;
use sysdefs::base::types::Pid;
use sysdefs::proc::proc_::{P_ALRMPEND, P_PROFPEND, P_SYSTEM, P_WEXIT, PS_EXITING, PS_ITIMER};
use sysdefs::sig::signal::SIGALRM;
use sysdefs::time::_time::{Itimerspec, Timespec};
use sysdefs::time::time_::{ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL, Itimerval, Timeval};

use crate::assert::kassert;
use crate::proc::{ProcGlue, Process, Thread, prfind};
use crate::sig::prsignal;
use crate::time::clock::{TimespecExt, TimevalExt, hardclock_period};
use crate::time::clockintr::{Clockrequest, clockrequest_advance};
use crate::time::itimerdecr;
use crate::time::tc::nanouptime;
use crate::time::timeout::KCLOCK_UPTIME;

/// The timers of a process that count down while it runs, as `itimer_mtx` guards them.
#[derive(Debug, Default)]
pub struct CpuItimers {
    /// `ps_timer[ITIMER_VIRTUAL]`: runs in user mode.
    virt: Itimerspec,
    /// `ps_timer[ITIMER_PROF]`: runs in user mode and in the kernel.
    prof: Itimerspec,
}

impl CpuItimers {
    /// Neither set, in their cell: a new process's.
    pub const fn cell() -> Guarded<Self> {
        Guarded::new_static_mutexed(
            &ITIMER_MTX,
            Self {
                virt: Itimerspec::new(),
                prof: Itimerspec::new(),
            },
        )
    }

    /// `process_reset_itimer_flag`: `PS_ITIMER` says whether one of `pr`'s two runs.
    fn reset_flag<G: ProcGlue>(&self, pr: &Process<G>) {
        if self.virt.it_value.is_set() || self.prof.it_value.is_set() {
            pr.ps_flags.fetch_or(PS_ITIMER, Ordering::Relaxed);
        } else {
            pr.ps_flags.fetch_and(!PS_ITIMER, Ordering::Relaxed);
        }
    }
}

/// `itimer_mtx`: every process's virtual and profiling timers.
pub static ITIMER_MTX: Mutexed<()> = Mutexed::new(IPL_CLOCK, ());

/// `process_initialize`'s `timeout_set_flags(&pr->ps_realit_to, realitexpire, pr,
/// KCLOCK_UPTIME, 0)`, the process named by its pid.
pub fn realit_init<G: ProcGlue>(pr: &Process<G>) {
    pr.ps_realit_to.set(
        Some(realitexpire::<G>),
        core::ptr::without_provenance_mut(pr.ps_pid as usize),
        KCLOCK_UPTIME,
        0,
    );
}

/// Reads and sets an interval timer of the process of `p`, the calling thread: the old value of
/// the timer `which` (`ITIMER_REAL..=ITIMER_PROF`) into `olditv` when asked, then `itv` when
/// given.
pub fn setitimer<G: ProcGlue>(
    p: &Thread<G>,
    which: i32,
    itv: Option<&Itimerval>,
    olditv: Option<&mut Itimerval>,
) {
    kassert!((ITIMER_REAL..=ITIMER_PROF).contains(&which));

    let pr = p.process_ref();
    let its = itv.map(|itv| Itimerspec {
        it_value: itv.it_value.to_timespec(),
        it_interval: itv.it_interval.to_timespec(),
    });

    let oldits = if which == ITIMER_REAL {
        let mut g = pr.ps_mtx.lock();
        let now = nanouptime();
        let mut old = g.itimer_real;
        if let Some(mut its) = its {
            if its.it_value.is_set() {
                its.it_value = its.it_value.add(now);
                let _ = project(pr.as_pin(), |pr| &pr.ps_realit_to).abs_ts(&its.it_value);
            } else {
                let _ = pr.ps_realit_to.del();
            }
            g.itimer_real = its;
        }
        drop(g);
        // The caller is told how long is left, not when.
        if old.it_value.is_set() {
            old.it_value = if old.it_value < now {
                Timespec::ZERO
            } else {
                old.it_value.sub(now)
            };
        }
        old
    } else {
        let mut g = ITIMER_MTX.lock();
        let timers = pr.ps_timer.get_mut(&mut g);
        let timer = if which == ITIMER_VIRTUAL {
            &mut timers.virt
        } else {
            &mut timers.prof
        };
        let old = *timer;
        if let Some(its) = its {
            *timer = its;
            timers.reset_flag(pr);
            // The clock interrupt that counts them starts, or stops, at a switch.
            hal::cpu::thread::need_resched_here();
        }
        old
    };

    if let Some(olditv) = olditv {
        olditv.it_value = Timeval::from_timespec(oldits.it_value);
        olditv.it_interval = Timeval::from_timespec(oldits.it_interval);
    }
}

/// Stops the three timers of the process of `p`, the calling thread.
pub fn cancel_all_itimers<G: ProcGlue>(p: &Thread<G>) {
    let itv = Itimerval::default();

    for which in ITIMER_REAL..=ITIMER_PROF {
        setitimer(p, which, Some(&itv), None);
    }
}

/// The real timer of the process of pid `arg` expired: `SIGALRM`, and a periodic timer is set
/// for its next expiration that is still to come, so expirations missed while this ran late
/// give one signal. Runs in softclock under the kernel lock; a process that is gone, whose exit
/// stopped the timer, is left alone.
fn realitexpire<G: ProcGlue>(arg: *mut c_void) {
    klock::kernel_assert_locked();

    let pr = {
        let r = klock::reader();
        match prfind::<G, _>(&r, arg.addr() as Pid) {
            Some(pr) => G::process_ref(pr),
            None => return,
        }
    };

    {
        let mut g = pr.ps_mtx.lock();
        // Stopped, or set again, before the mutex was ours.
        if !g.itimer_real.it_value.is_set() || pr.ps_realit_to.pending() {
            return;
        }

        if g.itimer_real.it_interval.is_set() {
            let cts = nanouptime();
            let Itimerspec {
                it_interval,
                mut it_value,
            } = g.itimer_real;
            while it_value <= cts {
                it_value = it_value.add(it_interval);
            }
            g.itimer_real.it_value = it_value;
            if pr.ps_flags.load(Ordering::Relaxed) & PS_EXITING == 0 {
                let _ = project(pr.as_pin(), |pr| &pr.ps_realit_to).abs_ts(&it_value);
            }
        } else {
            g.itimer_real.it_value = Timespec::ZERO;
        }
    }

    prsignal(&pr, SIGALRM);
}

/// The clock interrupt of the virtual and profiling timers (`spc_itimer`): the time since the
/// last one is taken off those of the running process, the virtual one only if user mode was
/// interrupted. One that expires marks the thread, which sends itself the signal on its way to
/// user mode. Asks to run again only while the process has one.
pub fn itimer_update<G: ProcGlue>(cr: &Clockrequest, frame: &ClockFrame) {
    G::with_curproc(|p| {
        let Some(p) = p else {
            return;
        };
        if p.p_flag.load(Ordering::Relaxed) & (P_SYSTEM | P_WEXIT) != 0 {
            return;
        }

        let pr = p.process();
        if pr.ps_flags.load(Ordering::Relaxed) & PS_ITIMER == 0 {
            return;
        }

        let nsecs = clockrequest_advance(cr, hardclock_period()) * hardclock_period();
        let elapsed = Timespec::from_nsec(nsecs);

        let mut g = ITIMER_MTX.lock();
        let timers = pr.ps_timer.get_mut(&mut g);
        if frame.usermode() && expires(&mut timers.virt, &elapsed) {
            timers.reset_flag(pr);
            p.p_flag.fetch_or(P_ALRMPEND, Ordering::Relaxed);
            p.machine.aston(); // need_proftick(p)
        }
        if expires(&mut timers.prof, &elapsed) {
            timers.reset_flag(pr);
            p.p_flag.fetch_or(P_PROFPEND, Ordering::Relaxed);
            p.machine.aston();
        }
    });
}

/// Whether `timer` is set and `elapsed` makes it expire.
fn expires(timer: &mut Itimerspec, elapsed: &Timespec) -> bool {
    timer.it_value.is_set() && !itimerdecr(timer, elapsed)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::sync::{MutexGuard, PoisonError};

    use hal::mem::pool::PoolBox;

    use super::*;
    use crate::proc::cred::{CredRef, Ucred};
    use crate::proc::{process_alloc, procinit, thread_alloc};
    use crate::testutil;
    use crate::time::clock::HARDCLOCK_PERIOD;
    use crate::time::clockintr::Slot;
    use crate::time::clockintr::tests::interrupt;
    use sysdefs::sig::signal::sigmask;

    crate::test_file_glue!(If, Ig);
    crate::test_proc_glue!(Ig, If);

    /// Whether this CPU was asked to reschedule since the last call.
    fn resched() -> bool {
        let c = hal::cpu::curcpu();
        let asked = c.want_resched() != 0;
        c.set_want_resched(0);
        asked
    }

    /// A tick of 100 Hz in nanoseconds.
    const TICK: u64 = 10_000_000;

    /// The process of a test, its one thread the current one, and the clock's and the timeouts'
    /// turns.
    struct World {
        p: &'static Thread<Ig>,
        _turn: (MutexGuard<'static, ()>, MutexGuard<'static, ()>),
    }

    impl World {
        fn new(pid: Pid) -> Self {
            testutil::install();
            let clock = crate::time::tc::tests::LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let wheel = crate::time::timeout::tests::LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            HARDCLOCK_PERIOD.store(TICK, Ordering::Relaxed);
            klock::kernel_lock();
            procinit::<Ig>(64, 64);
            let pr = process_alloc::<Ig>(pid);
            drop(pr.set_ucred(CredRef::new(Ucred::new())));
            {
                let t = Ig::tables();
                let mut w = klock::witness();
                t.allprocess.insert_head(&mut w, pr.as_pin());
                t.pidhash(pid).insert_head(&mut w, pr.as_pin());
            }
            crate::sig::test_sigacts(&pr);
            let t = thread_alloc::<Ig>(&pr);
            drop(t.set_cred(pr.ucred()));
            let t: &'static PoolBox<Thread<Ig>> = Box::leak(Box::new(t));
            let p = hal::ds::pin::pin_static::<Thread<Ig>>(t);
            pr.ps_threads.insert_tail(&mut pr.ps_mtx.lock(), p);
            pr.ps_threadcnt.set(1);
            realit_init(&pr);
            core::mem::forget(pr);
            Ig::set_curproc(Some(t));
            World {
                p: t,
                _turn: (clock, wheel),
            }
        }

        fn pr(&self) -> &Process<Ig> {
            self.p.process()
        }

        fn set(&self, which: i32, value: Timeval, interval: Timeval) -> Itimerval {
            let new = Itimerval {
                it_value: value,
                it_interval: interval,
            };
            let mut old = Itimerval::default();
            setitimer(self.p, which, Some(&new), Some(&mut old));
            old
        }

        fn get(&self, which: i32) -> Itimerval {
            let mut old = Itimerval::default();
            setitimer(self.p, which, None, Some(&mut old));
            old
        }

        fn counts(&self) -> bool {
            self.pr().ps_flags.load(Ordering::Relaxed) & PS_ITIMER != 0
        }

        /// The real timer as if it had been due `ago` nanoseconds, its timeout taken to run.
        fn overdue(&self, ago: u64, interval: Timespec) {
            let _ = self.pr().ps_realit_to.del();
            self.pr().ps_mtx.lock().itimer_real = Itimerspec {
                it_value: nanouptime().sub(Timespec::from_nsec(ago)),
                it_interval: interval,
            };
        }

        /// The timeout runs; whether it sent `SIGALRM`, which is taken back.
        fn expire(&self) -> bool {
            realitexpire::<Ig>(core::ptr::without_provenance_mut(self.pr().ps_pid as usize));
            let alarm = sigmask(SIGALRM);
            let old = self.pr().ps_siglist.fetch_and(!alarm, Ordering::Relaxed)
                | self.p.p_siglist.fetch_and(!alarm, Ordering::Relaxed);
            old & alarm != 0
        }

        /// The clock interrupts the thread, in user mode or not: the signals it owes, and
        /// whether the clock runs again.
        fn interrupted(&self, user: bool) -> (i32, bool) {
            let frame = ClockFrame { user, pc: 0 };
            let again = interrupt(210, Slot::Itimer, itimer_update::<Ig>, &frame);
            let owed = P_ALRMPEND | P_PROFPEND;
            (
                self.p.p_flag.fetch_and(!owed, Ordering::Relaxed) & owed,
                again,
            )
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = self.pr().ps_realit_to.del();
            Ig::set_curproc(None);
            klock::kernel_unlock();
        }
    }

    const fn secs(s: i64) -> Timeval {
        Timeval::new(s, 0)
    }

    /// A process has none at first; the real timer is told as the time left, runs as a timeout,
    /// touches neither `PS_ITIMER` nor the running thread's slice, and stops at zero.
    #[test]
    fn the_real_timer_is_a_timeout() {
        let w = World::new(1);
        for which in ITIMER_REAL..=ITIMER_PROF {
            assert_eq!(w.get(which), Itimerval::default());
        }
        resched();

        assert_eq!(w.set(ITIMER_REAL, secs(100), secs(7)), Itimerval::default());
        assert!(w.pr().ps_realit_to.pending());
        let left = w.get(ITIMER_REAL);
        assert!(
            left.it_value <= secs(100) && left.it_value > secs(99),
            "{left:?}"
        );
        assert_eq!(left.it_interval, secs(7));
        assert!(!w.counts());

        let old = w.set(ITIMER_REAL, secs(0), secs(0));
        assert!(old.it_value > secs(99));
        assert!(!w.pr().ps_realit_to.pending());
        assert_eq!(w.get(ITIMER_REAL), Itimerval::default());
        assert!(!resched());

        // One that is due but has not run yet has no time left.
        w.overdue(5, Timespec::new(3, 0));
        assert_eq!(
            w.get(ITIMER_REAL),
            Itimerval {
                it_value: secs(0),
                it_interval: secs(3)
            }
        );
    }

    /// `realitexpire`: one `SIGALRM` however many periods passed, the next expiration a whole
    /// number of periods after the last; a timer that does not repeat stops; one stopped or
    /// set again meanwhile sends nothing; an exiting process's is not set again; a pid that is
    /// gone is left alone.
    #[test]
    fn the_real_timer_expires() {
        let w = World::new(2);
        let second = Timespec::new(1, 0);

        w.overdue(3_500_000_000, second);
        let last = w.pr().ps_mtx.lock().itimer_real.it_value;
        assert!(w.expire());
        assert!(w.pr().ps_realit_to.pending());
        let next = w.pr().ps_mtx.lock().itimer_real.it_value;
        assert_eq!(next, last.add(Timespec::new(4, 0)));

        // Set again: its timeout is pending.
        assert!(!w.expire());
        assert_eq!(w.pr().ps_mtx.lock().itimer_real.it_value, next);

        w.overdue(1, Timespec::ZERO);
        assert!(w.expire());
        assert!(!w.pr().ps_realit_to.pending());
        assert_eq!(w.get(ITIMER_REAL), Itimerval::default());
        // Stopped.
        assert!(!w.expire());

        w.overdue(1, second);
        w.pr().ps_flags.fetch_or(PS_EXITING, Ordering::Relaxed);
        assert!(!w.expire());
        assert!(!w.pr().ps_realit_to.pending());
        w.pr().ps_flags.fetch_and(!PS_EXITING, Ordering::Relaxed);

        realitexpire::<Ig>(core::ptr::without_provenance_mut(3));
    }

    /// The other two are told as they stand, set `PS_ITIMER` while one of them runs, and ask for
    /// a switch, which starts or stops their clock.
    #[test]
    fn the_cpu_timers_set_the_process_s_flag() {
        let w = World::new(4);
        resched();
        w.set(ITIMER_VIRTUAL, secs(2), secs(1));
        assert!(w.counts() && resched());
        w.set(ITIMER_PROF, secs(5), secs(0));
        assert!(resched());
        assert_eq!(
            w.set(ITIMER_VIRTUAL, secs(0), secs(0)),
            Itimerval {
                it_value: secs(2),
                it_interval: secs(1)
            }
        );
        assert!(w.counts(), "the profiling timer runs");
        assert!(resched());
        assert_eq!(w.get(ITIMER_PROF).it_value, secs(5));
        w.set(ITIMER_PROF, secs(0), secs(0));
        assert!(!w.counts() && resched());

        for which in ITIMER_REAL..=ITIMER_PROF {
            w.set(which, secs(9), secs(9));
        }
        cancel_all_itimers(w.p);
        assert!(!w.counts());
        assert!(!w.pr().ps_realit_to.pending());
        for which in ITIMER_REAL..=ITIMER_PROF {
            assert_eq!(w.get(which), Itimerval::default());
        }
    }

    /// `itimer_update`: the virtual timer counts user mode, the profiling one both; one that
    /// expires owes its signal and is reloaded or stops, with the flag; the clock goes on while
    /// the process has one, and not at all for a system or an exiting thread.
    #[test]
    fn the_clock_counts_the_cpu_timers_down() {
        let w = World::new(5);
        assert_eq!(w.interrupted(true), (0, false), "none is set");

        let tick = Timeval::new(0, TICK as i64 / 1000);
        let two = tick.add(tick);
        w.set(ITIMER_VIRTUAL, two, tick);
        w.set(ITIMER_PROF, two, secs(0));

        assert_eq!(w.interrupted(false), (0, true));
        assert_eq!(w.get(ITIMER_VIRTUAL).it_value, two);
        assert_eq!(w.get(ITIMER_PROF).it_value, tick);

        assert_eq!(w.interrupted(true), (P_PROFPEND, true));
        assert_eq!(w.get(ITIMER_VIRTUAL).it_value, tick);
        assert_eq!(w.get(ITIMER_PROF).it_value, secs(0));
        assert!(w.counts());

        for flag in [P_SYSTEM, P_WEXIT] {
            w.p.p_flag.fetch_or(flag, Ordering::Relaxed);
            assert_eq!(w.interrupted(true), (0, false));
            w.p.p_flag.fetch_and(!flag, Ordering::Relaxed);
        }

        // Expires and starts again; then, with no period, stops and takes the flag with it.
        assert_eq!(w.interrupted(true), (P_ALRMPEND, true));
        assert_eq!(w.get(ITIMER_VIRTUAL).it_value, tick);
        w.set(ITIMER_VIRTUAL, tick, secs(0));
        assert_eq!(w.interrupted(true), (P_ALRMPEND, true));
        assert!(!w.counts());
        assert_eq!(w.interrupted(true), (0, false));
    }
}
/* </TESTS> */

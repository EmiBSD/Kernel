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
 * Copyright (c) 1982, 1986, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * (c) UNIX System Laboratories, Inc.
 * All or some portions of this file are derived from material licensed
 * to the University of California by American Telephone and Telegraph
 * Co. or Unix System Laboratories, Inc. and are reproduced herein with
 * the permission of UNIX System Laboratories, Inc.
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
 *	@(#)kern_clock.c	8.5 (Berkeley) 1/21/94
 */
/*
 * Copyright (c) 1982, 1986, 1993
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
 *	@(#)time.h	8.2 (Berkeley) 7/10/94
 */
/* </LICENSES> */

/* <CODE> */
//! The clock (`kern_clock.c`): `ticks` and `jiffies`, `hardclock`, `initclocks` with the
//! clock periods it computes, `kern.clockrate`, the machine's clock hardware as the kernel
//! reaches it ([`ClockHardware`]), and the kernel's time values (`<sys/time.h>`'s
//! `struct timespec`, `timeval`, `bintime`).
//!
//! Upstream: sys/kern/kern_clock.c @ 3ce1f3f79392
//! Upstream: sys/sys/time.h @ 3ce1f3f79392
//! LZ: sys/kern/kern_clock.rs@3c62ede68802
//! LZ: sys/sys/time.rs@3c62ede68802
//!
//! `ticks` counts the hardclock interrupts since boot, started close to wrapping (fifteen
//! minutes of ticks before `INT_MAX`) so that code comparing tick values by subtraction meets
//! the wrap early. [`hardclock`] increments it on the primary CPU (whose `kernel::time::clockintr`
//! queue alone binds the hardclock); timeout(9)'s `timeout_adjust_ticks` moves it forward
//! under the wheel's lock; everyone else reads it.
//!
//! The timecounters are `kernel::time::tc`'s since N4.8a; [`nanouptime`], [`getnanouptime`],
//! [`nanotime`] and [`nanoboottime`] are its readers, re-exported here for the callers that
//! name them through the clock (N5.0).
//!
//! ## Redesign
//! - `ticks` moved here from `kern_clock.rs`: the timeout wheel, now in
//!   this crate, reads and moves it.
//! - N4.8a: `hardclock`, `initclocks`, `sysctl_clockrate`, `tstohz` and the clock statics
//!   (`stathz`, `profhz`, `profprocs`, `jiffies`, the hardclock, statclock and profclock
//!   periods; the round-robin period is `kernel::sched`'s) are here; `hardclock` takes the typed `hal::cpu::clock::ClockFrame` and does what
//!   the C's does (the timehands' tick, `ticks`, `jiffies`, the timeout wheel). The machine's `cpu_initclocks`,
//!   `cpu_startclock`, `setstatclockrate` and `delay(9)` are the [`ClockHardware`] bridge
//!   (bridges.toml; `bsd`'s machine code until N7), which `initclocks` calls. N7.2b2b:
//!   arm64's implementation is the kernel's agtimer; the bridge's `early_init` (arm64's
//!   `agtimer_init` for the kernel's mainbus, N7.2b1b) and `clock_early_init` went, the
//!   kernel's mainbus calling `agtimer_init` by name as the C.
//! - N9.5: `statclock` is here, generic over the process glue: the CPU's state is
//!   `kernel::sched::SchedCpu`'s (`spc_cp_time`, `spc_schedticks`), found once per interrupt
//!   and lent to `schedclock`, and the running thread's address space comes from the glue
//!   (LZ: a raw `curproc` dereferenced in `unsafe`).
//! - `struct timespec` with the `timespecadd`/`timespecsub`/`timespeccmp`/`NSEC_TO_TIMESPEC`
//!   macros of `<sys/time.h>` is [`Timespec`] with methods and `Ord` (seconds, then
//!   nanoseconds: `timespeccmp`'s order); the userland `struct timespec` stays `bsd`'s, at the
//!   ABI edge, and converts field by field.
//! - `nanouptime(9)`, `getnanouptime(9)`, `nanotime(9)` and `nanoboottime(9)` are
//!   `kernel::time::tc`'s readers, re-exported (N5.0: the `Uptime` bridge of N4.1, which `bsd`
//!   implemented over those same readers through its `kern_tc.rs`, is gone with its slot and
//!   the tests' double; the host tests read the timecounters, on the dummy counter).
//! - N4.8a (decision 8): the kernel's one `struct timespec`, `struct timeval` and `struct
//!   bintime` are here, `#[repr(C)]` and `AbiPod` (`sysdefs::abi_pod!`), with the field names
//!   and types of `<sys/time.h>` (`time_t` and `long` are `i64` on both machines), so
//!   `bsd`'s `sys/sys/time.rs` names them instead of keeping its own and the system calls
//!   copy them to and from user space as they are (N9.0.10b: the types are `sysdefs`',
//!   `sysdefs::time`, and what follows is their traits here, [`TimespecExt`] and its two
//!   siblings). The copies the earlier slices wrote, `kernel::proc::resource`'s and
//!   `kernel::file::pipe`'s and later `kernel::sig`'s and `kernel::file::event`'s, are these. The
//!   in-place macros are methods returning the result (`timespecadd(a, b, &c)` is
//!   `c = a.add(b)`), the comparisons the derived `Ord` (seconds, then the fraction:
//!   `timespeccmp`'s and `bintimecmp`'s order), the `BINTIME_TO_*`/`*_TO_BINTIME`,
//!   `TIMECOUNT_TO_BINTIME` and `*_TO_NSEC` macros methods of the types, the C's modular
//!   arithmetic spelled `wrapping_*`.
//! - N10.4.8: what each clock of a machine wrote for its own wait is here once, as functions of the
//!   readings: [`delay_cycles`] and [`delay_by`].
//! - N9.0.10b: `struct timeval` and `struct bintime` are `sysdefs::time::time_`'s, as
//!   `struct timespec` was `sysdefs`' already; their macros are the traits [`TimevalExt`]
//!   and [`BintimeExt`], `#[inline]` as the methods they were.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

use hal::bridges::AlreadyRegistered;

pub use crate::time::tc::{getnanouptime, nanoboottime, nanotime, nanouptime};

use crate::assert::{kassert, kpanic};
use crate::proc::resource::UWord;
use crate::proc::{ProcGlue, Thread};
use crate::time::clockintr::{Clockrequest, clockrequest_advance, clockrequest_advance_random};
use hal::cpu::clock::ClockFrame;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::base::kernel::HZ;
use sysdefs::base::param::PAGE_SHIFT;
use sysdefs::base::syslimits::NZERO;
use sysdefs::proc::proc_::{P_SYSTEM, TU_ITICKS, TU_STICKS, TU_UTICKS};
use sysdefs::proc::sched::{CP_IDLE, CP_INTR, CP_NICE, CP_SPIN, CP_SYS, CP_USER};
use sysdefs::time::_time::Timespec;
use sysdefs::time::time_::{Bintime, Timeval};

/// One second in nanoseconds.
const NSEC_PER_SEC: i64 = 1_000_000_000;

/// `struct timespec`'s arithmetic (`<sys/time.h>`'s macros): the type is `sysdefs`' (decision
/// 54), `{ sec, nsec }` and `ZERO` are its own, the rest is here.
pub trait TimespecExt: Sized {
    /// `NSEC_TO_TIMESPEC(nsec, &ts)`.
    fn from_nsec(nsec: u64) -> Self;
    /// `timespecadd(self, b, &res)`: the sum, the nanoseconds carried.
    #[must_use]
    fn add(self, b: Self) -> Self;
    /// `timespecsub(self, b, &res)`: the difference, the nanoseconds borrowed.
    #[must_use]
    fn sub(self, b: Self) -> Self;
    /// `timespecclear(tsp)`.
    fn clear(&mut self);
    /// `timespecisset(tsp)`.
    fn is_set(&self) -> bool;
    /// `timespecisvalid(tsp)`.
    fn is_valid(&self) -> bool;
    /// `TIMESPEC_TO_NSEC(ts)`: saturates at `UINT64_MAX`.
    fn to_nsec(&self) -> u64;
    /// `TIMESPEC_TO_BINTIME(ts, bt)`.
    fn to_bintime(&self) -> Bintime;
}

impl TimespecExt for Timespec {
    #[inline]
    fn from_nsec(nsec: u64) -> Self {
        Self {
            tv_sec: (nsec / NSEC_PER_SEC as u64) as i64,
            tv_nsec: (nsec % NSEC_PER_SEC as u64) as i64,
        }
    }

    #[inline]
    fn add(self, b: Timespec) -> Timespec {
        let mut sec = self.tv_sec.wrapping_add(b.tv_sec);
        let mut nsec = self.tv_nsec + b.tv_nsec;
        if nsec >= NSEC_PER_SEC {
            sec = sec.wrapping_add(1);
            nsec -= NSEC_PER_SEC;
        }
        Timespec::new(sec, nsec)
    }

    #[inline]
    fn sub(self, b: Timespec) -> Timespec {
        let mut sec = self.tv_sec.wrapping_sub(b.tv_sec);
        let mut nsec = self.tv_nsec - b.tv_nsec;
        if nsec < 0 {
            sec = sec.wrapping_sub(1);
            nsec += NSEC_PER_SEC;
        }
        Timespec::new(sec, nsec)
    }

    #[inline]
    fn clear(&mut self) {
        *self = Timespec::ZERO;
    }

    #[inline]
    fn is_set(&self) -> bool {
        self.tv_sec != 0 || self.tv_nsec != 0
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.tv_nsec >= 0 && self.tv_nsec < NSEC_PER_SEC
    }

    #[inline]
    fn to_nsec(&self) -> u64 {
        if self.tv_sec as u64 > (u64::MAX - self.tv_nsec as u64) / NSEC_PER_SEC as u64 {
            return u64::MAX;
        }
        (self.tv_sec as u64).wrapping_mul(NSEC_PER_SEC as u64) + self.tv_nsec as u64
    }

    #[inline]
    fn to_bintime(&self) -> Bintime {
        Bintime {
            sec: self.tv_sec,
            // 18446744073 = int(2^64 / 1000000000)
            frac: (self.tv_nsec as u64).wrapping_mul(18_446_744_073),
        }
    }
}

/// `struct timeval`'s arithmetic (`<sys/time.h>`'s macros), as [`TimespecExt`]: the type is
/// `sysdefs`'.
pub trait TimevalExt: Sized {
    /// `timeradd(self, b, &res)`: the sum, the microseconds carried.
    #[must_use]
    fn add(self, b: Self) -> Self;
    /// `timersub(self, b, &res)`: the difference, the microseconds borrowed.
    #[must_use]
    fn sub(self, b: Self) -> Self;
    /// `TIMESPEC_TO_TIMEVAL(&tv, &ts)`.
    fn from_timespec(ts: Timespec) -> Self;
    /// `TIMEVAL_TO_TIMESPEC(&tv, &ts)`.
    fn to_timespec(&self) -> Timespec;
    /// `timerclear(tvp)`.
    fn clear(&mut self);
    /// `timerisset(tvp)`.
    fn is_set(&self) -> bool;
    /// `timerisvalid(tvp)`.
    fn is_valid(&self) -> bool;
    /// `TIMEVAL_TO_NSEC(tv)`: saturates at `UINT64_MAX`.
    fn to_nsec(&self) -> u64;
    /// `NSEC_TO_TIMEVAL(ns, tv)`.
    fn from_nsec(ns: u64) -> Self;
}

impl TimevalExt for Timeval {
    #[inline]
    fn add(self, b: Timeval) -> Timeval {
        let mut sec = self.tv_sec.wrapping_add(b.tv_sec);
        let mut usec = self.tv_usec + b.tv_usec;
        if usec >= 1_000_000 {
            sec = sec.wrapping_add(1);
            usec -= 1_000_000;
        }
        Timeval::new(sec, usec)
    }

    #[inline]
    fn sub(self, b: Timeval) -> Timeval {
        let mut sec = self.tv_sec.wrapping_sub(b.tv_sec);
        let mut usec = self.tv_usec - b.tv_usec;
        if usec < 0 {
            sec = sec.wrapping_sub(1);
            usec += 1_000_000;
        }
        Timeval::new(sec, usec)
    }

    #[inline]
    fn from_timespec(ts: Timespec) -> Self {
        Self::new(ts.tv_sec, ts.tv_nsec / 1000)
    }

    #[inline]
    fn to_timespec(&self) -> Timespec {
        Timespec::new(self.tv_sec, self.tv_usec * 1000)
    }

    #[inline]
    fn clear(&mut self) {
        *self = Timeval::new(0, 0);
    }

    #[inline]
    fn is_set(&self) -> bool {
        self.tv_sec != 0 || self.tv_usec != 0
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.tv_usec >= 0 && self.tv_usec < 1_000_000
    }

    #[inline]
    fn to_nsec(&self) -> u64 {
        if self.tv_sec as u64 > u64::MAX / 1_000_000_000 {
            return u64::MAX;
        }
        let nsecs = (self.tv_sec as u64).wrapping_mul(1_000_000_000);
        if (self.tv_usec as u64).wrapping_mul(1000) > u64::MAX - nsecs {
            return u64::MAX;
        }
        nsecs + (self.tv_usec as u64).wrapping_mul(1000)
    }

    #[inline]
    fn from_nsec(ns: u64) -> Self {
        Self {
            tv_sec: (ns / 1_000_000_000) as i64,
            tv_usec: ((ns % 1_000_000_000) / 1000) as i64,
        }
    }
}

/// `SEC_TO_NSEC(seconds)`: saturates at `UINT64_MAX`.
pub const fn sec_to_nsec(seconds: u64) -> u64 {
    if seconds > u64::MAX / 1_000_000_000 {
        return u64::MAX;
    }
    seconds * 1_000_000_000
}

/// `struct bintime`'s arithmetic, as [`TimespecExt`]: the type is `sysdefs`'.
pub trait BintimeExt: Sized {
    /// `bintimeaddfrac(bt, x, &ct)`: `self` plus `x` fractions of a second.
    #[must_use]
    fn add_frac(self, x: u64) -> Self;
    /// `bintimeadd(bt, ct, &dt)`.
    #[must_use]
    fn add(self, ct: Self) -> Self;
    /// `bintimesub(bt, ct, &dt)`.
    #[must_use]
    fn sub(self, ct: Self) -> Self;
    /// `TIMECOUNT_TO_BINTIME(count, scale, &bt)`: `count` periods of a counter whose period
    /// is `scale` fractions of a second.
    fn from_timecount(count: u32, scale: u64) -> Self;
    /// `BINTIME_TO_TIMESPEC(bt, ts)`: the fraction rounded down (the date changes at
    /// midnight, not at noon).
    fn to_timespec(&self) -> Timespec;
    /// `BINTIME_TO_TIMEVAL(bt, tv)`.
    fn to_timeval(&self) -> Timeval;
    /// `BINTIME_TO_NSEC(bt)`: modulo 2^64, as the C's `uint64_t` arithmetic.
    fn to_nsec(&self) -> u64;
}

impl BintimeExt for Bintime {
    #[inline]
    fn add_frac(self, x: u64) -> Bintime {
        let (frac, carry) = self.frac.overflowing_add(x);
        Bintime {
            sec: if carry {
                self.sec.wrapping_add(1)
            } else {
                self.sec
            },
            frac,
        }
    }

    #[inline]
    fn add(self, ct: Bintime) -> Bintime {
        let (frac, carry) = self.frac.overflowing_add(ct.frac);
        let sec = self.sec.wrapping_add(ct.sec);
        Bintime {
            sec: if carry { sec.wrapping_add(1) } else { sec },
            frac,
        }
    }

    #[inline]
    fn sub(self, ct: Bintime) -> Bintime {
        let (frac, borrow) = self.frac.overflowing_sub(ct.frac);
        let sec = self.sec.wrapping_sub(ct.sec);
        Bintime {
            sec: if borrow { sec.wrapping_sub(1) } else { sec },
            frac,
        }
    }

    #[inline]
    fn from_timecount(count: u32, scale: u64) -> Bintime {
        let count = u64::from(count);
        let hi64 = count.wrapping_mul(scale >> 32);
        let bt = Bintime {
            sec: (hi64 >> 32) as i64,
            frac: hi64 << 32,
        };
        bt.add_frac(count.wrapping_mul(scale & 0xffff_ffff))
    }

    #[inline]
    fn to_timespec(&self) -> Timespec {
        Timespec::new(self.sec, i64::from(frac_to_nsec(self.frac)))
    }

    #[inline]
    fn to_timeval(&self) -> Timeval {
        Timeval::new(
            self.sec,
            ((1_000_000u64 * u64::from((self.frac >> 32) as u32)) >> 32) as i64,
        )
    }

    #[inline]
    fn to_nsec(&self) -> u64 {
        (self.sec as u64)
            .wrapping_mul(NSEC_PER_SEC as u64)
            .wrapping_add(u64::from(frac_to_nsec(self.frac)))
    }
}

/// `FRAC_TO_NSEC(frac)`: a fraction of a second in nanoseconds, rounded down.
#[inline]
pub const fn frac_to_nsec(frac: u64) -> u32 {
    (((frac >> 32) * 1_000_000_000) >> 32) as u32
}

/// `ticks`: the number of hardclock ticks, started close to wrapping.
pub static TICKS: AtomicI32 = AtomicI32::new(i32::MAX - (15 * 60 * HZ));

/// `jiffies` (volatile): hardclock ticks, not started near a wrap (that triggers a bug in
/// inteldrm).
pub static JIFFIES: AtomicU64 = AtomicU64::new(0);

/// `stathz`: the statistics clock's frequency, 0 until the machine's `cpu_initclocks` says it
/// (the host tests, which have none, start at the 100 every machine says).
pub static STATHZ: AtomicI32 = AtomicI32::new(if cfg!(any(test, feature = "doubles")) {
    100
} else {
    0
});
/// `profhz`: the profiling clock's frequency.
pub static PROFHZ: AtomicI32 = AtomicI32::new(0);
/// `profprocs`: the number of processes being profiled.
pub static PROFPROCS: AtomicI32 = AtomicI32::new(0);

/// \[I\] `hardclock_period`: hardclock period (ns).
pub static HARDCLOCK_PERIOD: AtomicU64 = AtomicU64::new(0);
/// \[I\] `statclock_avg`: average statclock period (ns).
pub static STATCLOCK_AVG: AtomicU64 = AtomicU64::new(0);
/// \[I\] `statclock_min`: minimum statclock period (ns).
pub static STATCLOCK_MIN: AtomicU64 = AtomicU64::new(0);
/// \[I\] `statclock_mask`: set of allowed offsets.
pub static STATCLOCK_MASK: AtomicU32 = AtomicU32::new(0);
/// \[I\] `statclock_is_randomized`: fixed or pseudorandom period?
pub static STATCLOCK_IS_RANDOMIZED: AtomicBool = AtomicBool::new(false);
/// \[I\] `profclock_period`: the profiling clock's period (ns; `subr_prof.c`'s).
pub static PROFCLOCK_PERIOD: AtomicU64 = AtomicU64::new(0);

/// `stathz`.
#[inline]
pub fn stathz() -> i32 {
    STATHZ.load(Ordering::Relaxed)
}

/// `ticks`.
pub fn ticks() -> i32 {
    TICKS.load(Ordering::Relaxed)
}

/// `hardclock_period`.
#[inline]
pub fn hardclock_period() -> u64 {
    HARDCLOCK_PERIOD.load(Ordering::Relaxed)
}

/// `profclock_period`.
#[inline]
pub fn profclock_period() -> u64 {
    PROFCLOCK_PERIOD.load(Ordering::Relaxed)
}

/// The registered clock hardware, once.
static CLOCK_HW: OnceStatic<&'static dyn ClockHardware> = OnceStatic::new();

/// The machine's clock hardware: `arm_clock_func` (arm64: `delay`, `initclocks`,
/// `setstatclockrate`, `mpstartclock`, the first driver's registration winning) and amd64's
/// `initclock_func`, `startclock_func`, `delay_func` (replaced at attach) with its
/// `setstatclockrate`. Each machine keeps its own registration policy behind its one
/// implementation: arm64's is the kernel's agtimer itself (`kernel::dev::arm64::agtimer`,
/// N7.2b2b), installed by its `agtimer_init` and its attach; amd64's is
/// N10's (bridges.toml `ClockHardware`).
pub trait ClockHardware: Sync {
    /// `cpu_initclocks()`: the clock interrupts' hardware set up; `stathz`, `profhz` and
    /// `statclock_is_randomized` set.
    fn initclocks(&self);
    /// `cpu_startclock()`: this CPU's clock interrupts started.
    fn startclock(&self);
    /// `setstatclockrate(newhz)`.
    fn setstatclockrate(&self, newhz: i32);
    /// `delay(usecs)`: busy-waits.
    fn delay(&self, usecs: u32);
}

/// Registers the machine's clock hardware, once; a second call keeps the first and names it.
pub fn install_clock_hardware(imp: &'static dyn ClockHardware) -> Result<(), AlreadyRegistered> {
    CLOCK_HW
        .set(imp)
        .map_err(|_| AlreadyRegistered("ClockHardware"))
}

/// `cpu_initclocks()`: `panic(9)` before the hardware is registered, as the C's.
pub fn cpu_initclocks() {
    match CLOCK_HW.get() {
        Some(h) => h.initclocks(),
        None => kpanic(format_args!("initclocks function not initialized yet")),
    }
}

/// `cpu_startclock()`: `panic(9)` before the hardware is registered, as the C's.
pub fn cpu_startclock() {
    match CLOCK_HW.get() {
        Some(h) => h.startclock(),
        None => kpanic(format_args!("startclock function not initialized yet")),
    }
}

/// `setstatclockrate(newhz)`: `panic(9)` before the hardware is registered, as the C's.
pub fn setstatclockrate(newhz: i32) {
    match CLOCK_HW.get() {
        Some(h) => h.setstatclockrate(newhz),
        None => kpanic(format_args!(
            "arm_clock_func.setstatclockrate not initialized"
        )),
    }
}

/// `usecs * frequency / 1000000`: how many cycles of a clock of `frequency` Hz `usecs` microseconds are.
/// Exact below 18 THz, at any number of microseconds.
pub fn delay_cycles(usecs: u32, frequency: u64) -> u64 {
    let (secs, usecs) = (u64::from(usecs / 1_000_000), u64::from(usecs % 1_000_000));
    secs.saturating_mul(frequency)
        .saturating_add(usecs.saturating_mul(frequency) / 1_000_000)
}

/// Reads `count`, a counter that counts up in the bits of `mask` and starts again, until it has gone
/// `cycles`: the wait of a clock that is none of the processor's.
pub fn delay_by(cycles: u64, mask: u32, mut count: impl FnMut() -> u32) {
    let mut last = count();
    let mut gone = 0;
    while gone < cycles {
        core::hint::spin_loop();
        let now = count();
        gone += u64::from(now.wrapping_sub(last) & mask);
        last = now;
    }
}

/// `delay(9)`: busy-waits `usecs` microseconds through the hardware, or the calibration-free
/// loop before it is registered (`arm_dflt_delay`: "there is no good way to make this close,
/// but this isn't supposed to be used after the real clock attaches").
pub fn delay(usecs: u32) {
    match CLOCK_HW.get() {
        Some(h) => h.delay(usecs),
        None => {
            for _ in 0..usecs {
                for _ in 0..100 {
                    core::hint::spin_loop();
                }
            }
        }
    }
}

/// `initclocks`: the clock frequencies and periods computed, the timecounters started, and
/// the primary CPU's clock interrupts started.
pub fn initclocks() {
    // Let the machine-specific code do its bit.
    cpu_initclocks();

    let hz = crate::time::timeout::hz();
    kassert!((1..=1_000_000_000).contains(&hz));
    HARDCLOCK_PERIOD.store(1_000_000_000 / hz.max(1) as u64, Ordering::Relaxed);
    crate::sched::ROUNDROBIN_PERIOD.store(hardclock_period() * 10, Ordering::Relaxed);

    let stathz = STATHZ.load(Ordering::Relaxed);
    kassert!((1..=1_000_000_000).contains(&stathz));

    // Compute the average statclock() period. Then find var, the largest 32-bit power of
    // two such that var <= statclock_avg / 2.
    let statclock_avg = 1_000_000_000 / stathz.max(1) as u64;
    STATCLOCK_AVG.store(statclock_avg, Ordering::Relaxed);
    let half_avg = statclock_avg / 2;
    let mut var: u32 = 1 << 31;
    while u64::from(var) > half_avg {
        var /= 2;
    }

    // Set a lower bound for the range using statclock_avg and var. The mask for that range
    // is just (var - 1).
    STATCLOCK_MIN.store(statclock_avg - u64::from(var / 2), Ordering::Relaxed);
    STATCLOCK_MASK.store(var.wrapping_sub(1), Ordering::Relaxed);

    let profhz = PROFHZ.load(Ordering::Relaxed);
    kassert!((stathz..=1_000_000_000).contains(&profhz));
    kassert!(profhz % stathz.max(1) == 0);
    PROFCLOCK_PERIOD.store(1_000_000_000 / profhz.max(1) as u64, Ordering::Relaxed);

    crate::time::tc::inittimecounter();

    // Start dispatching clock interrupts on the primary CPU.
    cpu_startclock();
}

/// `hardclock`: the real-time timer, interrupting hz times per second: the timehands wound
/// up every `tc_tick`, `ticks` and `jiffies` counted, the timeout wheel updated.
pub fn hardclock(_frame: &hal::cpu::clock::ClockFrame) {
    crate::time::tc::tc_ticktock();
    TICKS.fetch_add(1, Ordering::Relaxed);
    JIFFIES.fetch_add(1, Ordering::Relaxed);

    // Update the timeout wheel.
    crate::time::timeout::hardclock_update();
}

/// `statclock`: the statistics clock, `stathz` times a second on average on every CPU: the
/// ticks since it last ran are charged to what this CPU was doing (`spc_cp_time`) and to the
/// thread it interrupted (`p_cpticks`, `p_tu`), and `schedclock` runs every fourth.
pub fn statclock<G: ProcGlue>(cr: &Clockrequest, frame: &ClockFrame) {
    let count = if STATCLOCK_IS_RANDOMIZED.load(Ordering::Relaxed) {
        clockrequest_advance_random(
            cr,
            STATCLOCK_MIN.load(Ordering::Relaxed),
            STATCLOCK_MASK.load(Ordering::Relaxed),
        )
    } else {
        clockrequest_advance(cr, STATCLOCK_AVG.load(Ordering::Relaxed))
    };

    let spc = G::sched().curcpu();
    G::with_curproc(|p| {
        // The CPU's state, and which of the thread's ticks count.
        let (state, ticks) = match p {
            // Came from user mode; CPU was in user state.
            Some(p) if frame.usermode() => {
                let nice = i32::from(p.process().ps_nice.get()) > NZERO;
                (if nice { CP_NICE } else { CP_USER }, Some(TU_UTICKS))
            }
            // Came from kernel mode, so we were spinning on a lock, handling an interrupt,
            // doing syscall or trap work on behalf of the current user process, or spinning in
            // the idle loop. Whichever it is, charge the time as appropriate. Interrupts are
            // charged to the current process, regardless of whether they are "for" that
            // process, so that we know how much of its real time was spent in "non-process"
            // (i.e., interrupt) work.
            _ => {
                let (state, ticks) = if frame.intr() {
                    (CP_INTR, Some(TU_ITICKS))
                } else if p.is_some_and(|p| !spc.idles_in(p)) {
                    (CP_SYS, Some(TU_STICKS))
                } else {
                    (CP_IDLE, None)
                };
                let spinning = hal::cpu::curcpu().spinning() != 0;
                (if spinning { CP_SPIN } else { state }, ticks)
            }
        };
        spc.charge_state(state, count);

        let Some(p) = p else {
            return;
        };
        p.p_cpticks
            .set(p.p_cpticks.get().wrapping_add(count as u32));
        if p.p_flag.load(Ordering::Relaxed) & P_SYSTEM == 0
            && let Some(ticks) = ticks
        {
            charge_thread(p, ticks, count);
        }

        // schedclock() runs every fourth statclock().
        for _ in 0..count {
            if spc.schedtick() {
                crate::sched::schedclock(spc, p);
            }
        }
    });
}

/// `statclock`'s charge of `count` ticks to `p`, the running thread: its ticks of the kind
/// `ticks` (`TU_*`) and, except for an interrupt's, the sizes of its address space times them.
/// `ru_maxrss` is handled by uvm.
fn charge_thread<G: ProcGlue>(p: &Thread<G>, ticks: usize, count: u64) {
    let tu = &p.p_tu;
    let add = |w: &UWord, v: u64| w.set(w.get().wrapping_add(v));

    let g = tu.enter();
    add(&tu.tu_ticks[ticks], count);
    if ticks != TU_ITICKS {
        G::with_user_vmspace(p, |vm| {
            let Some(vm) = vm else {
                return;
            };
            let kb = |pages: i64| ((pages as u64) << (PAGE_SHIFT - 10)).wrapping_mul(count);
            add(&tu.tu_ixrss, kb(vm.vm_tsize.load(Ordering::Relaxed).into()));
            add(&tu.tu_idrss, kb(vm.vm_dused.load(Ordering::Relaxed)));
            add(&tu.tu_isrss, kb(vm.vm_ssize.load(Ordering::Relaxed).into()));
        });
    }
    tu.leave(g);
}

/// `sysctl_clockrate`: `kern.clockrate`, a `struct clockinfo` (tick, hz, profhz, stathz).
pub fn sysctl_clockrate(req: &mut crate::base::sysctl::SysctlReq<'_>) -> Result<(), Errno> {
    let clkinfo = sysdefs::time::time_::Clockinfo {
        tick: crate::time::timeout::tick(),
        hz: crate::time::timeout::hz(),
        profhz: PROFHZ.load(Ordering::Relaxed),
        stathz: STATHZ.load(Ordering::Relaxed),
    };
    let mut bytes = [0u8; size_of::<sysdefs::time::time_::Clockinfo>()];
    let _ = hal::user::pod_to_bytes(&clkinfo, &mut bytes);
    crate::base::sysctl::rdstruct(req, &bytes)
}

/// `tstohz(ts)`: the ticks of `ts`, rounded up, plus one for the current tick to expire
/// (`tvtohz` of `ts` rounded up to a microsecond); 0 for a time not after zero, `INT_MAX` at
/// most.
pub fn tstohz(ts: &Timespec) -> i32 {
    let mut sec = ts.tv_sec;
    let mut usec = ts.tv_nsec / 1000;
    // Round up.
    if ts.tv_nsec % 1000 != 0 {
        usec += 1;
        if usec >= 1_000_000 {
            usec -= 1_000_000;
            sec += 1;
        }
    }

    // If the number of usecs in the whole seconds part of the time fits in a long, then the
    // total number of usecs will fit in an unsigned long: the total converted to ticks,
    // rounding up and adding 1 to allow for the current tick to expire. Otherwise, if the
    // number of ticks in the whole seconds part fits in a long, the parts converted
    // separately and added. Otherwise the maximum representable value.
    let tick = crate::time::timeout::tick() as u64;
    let hz = i64::from(crate::time::timeout::hz());
    let nticks: u64 = if sec < 0 || (sec == 0 && usec <= 0) {
        0
    } else if sec <= i64::MAX / 1_000_000 {
        (sec as u64)
            .wrapping_mul(1_000_000)
            .wrapping_add(usec as u64)
            .div_ceil(tick)
            + 1
    } else if sec <= i64::MAX / hz {
        (sec as u64).wrapping_mul(hz as u64) + (usec as u64).div_ceil(tick) + 1
    } else {
        i64::MAX as u64
    };
    nticks.min(i32::MAX as u64) as i32
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn ticks_start_fifteen_minutes_before_the_wrap() {
        // A fresh counter (TICKS itself moves under the timeout tests).
        let fresh = AtomicI32::new(i32::MAX - (15 * 60 * HZ));
        assert_eq!(i32::MAX - fresh.load(Ordering::Relaxed), 90_000);
        assert_eq!(fresh.load(Ordering::Relaxed).wrapping_add(90_001), i32::MIN);
    }

    #[test]
    fn a_time_is_cycles_of_any_clock() {
        for (usecs, frequency, want) in [
            (0, 3_579_545, 0),
            (1, 3_579_545, 3),
            (1000, 3_579_545, 3579),
            (1_000_000, 3_579_545, 3_579_545),
            (100, 100_000_000, 10_000),
            // Above 4.29 s of a counter of 32 bits, and what 32 and 64 bits of a product have no room for.
            (u32::MAX, 3_579_545, 15_374_028_705),
            (u32::MAX, 5_000_000_000, 21_474_836_475_000),
            (u32::MAX, 1_000_000_000_000, 4_294_967_295_000_000),
        ] {
            assert_eq!(delay_cycles(usecs, frequency), want, "{usecs} {frequency}");
        }
        assert!(delay_cycles(u32::MAX, u64::MAX) > delay_cycles(u32::MAX, 1 << 40));
    }

    #[test]
    fn a_wait_by_a_counter_that_goes_up_lasts_over_its_turns() {
        for (mask, start) in [(0xff_ffff, 0xff_fff0_u32), (u32::MAX, 0xffff_fff0)] {
            for want in [0_u64, 1, 15, 16, 17, 40_000_000] {
                for step in [1_u32, 7, 4_000_000] {
                    if want / u64::from(step) > 6_000_000 {
                        continue;
                    }
                    let (mut now, mut gone) = (start, None);
                    delay_by(want, mask, || {
                        match &mut gone {
                            None => gone = Some(0),
                            Some(gone) => {
                                now = now.wrapping_add(step) & mask;
                                *gone += u64::from(step);
                            }
                        }
                        now
                    });
                    let gone = gone.expect("a reading");
                    let end = want + u64::from(step);
                    assert!(gone >= want && gone < end, "{mask:x} {want} {step}: {gone}");
                }
            }
        }
    }

    #[test]
    fn timespec_arithmetic_carries_and_borrows_as_the_macros() {
        let a = Timespec::new(1, 600_000_000);
        let b = Timespec::new(2, 700_000_000);
        assert_eq!(a.add(b), Timespec::new(4, 300_000_000));
        assert_eq!(b.sub(a), Timespec::new(1, 100_000_000));
        assert_eq!(a.sub(b), Timespec::new(-2, 900_000_000));
        assert_eq!(
            Timespec::from_nsec(10_000_000),
            Timespec::new(0, 10_000_000)
        );
        assert_eq!(Timespec::from_nsec(3_000_000_001), Timespec::new(3, 1));
        // TIMESPEC_TO_TIMEVAL drops the nanoseconds under a microsecond.
        assert_eq!(
            Timeval::from_timespec(Timespec::new(3, 7999)),
            Timeval::new(3, 7)
        );
        assert!(a < b && Timespec::new(1, 5) < Timespec::new(1, 6));
        assert!(Timespec::new(2, 0) > Timespec::new(1, 999_999_999));
    }

    /// The process's clock hardware in the tests (the bridge is set once): every test that
    /// needs one installs this one (`install_test_hw`), so `initclocks`' count is its own.
    pub(crate) struct TestHw {
        started: core::sync::atomic::AtomicU32,
    }

    static HW: TestHw = TestHw {
        started: core::sync::atomic::AtomicU32::new(0),
    };

    /// The tests' clock hardware registered once per process, every test waiting until it is
    /// visible (a second `OnceStatic::set` racing the first fails at once and may still read
    /// `None`: abi's sysent tests failed so at the N7 close).
    pub(crate) fn install_test_hw() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = install_clock_hardware(&HW);
        });
    }

    impl ClockHardware for TestHw {
        fn initclocks(&self) {
            // agtimer_cpu_initclocks: stathz = hz, profhz = 10 hz, randomized.
            STATHZ.store(100, Ordering::Relaxed);
            PROFHZ.store(1000, Ordering::Relaxed);
            STATCLOCK_IS_RANDOMIZED.store(true, Ordering::Relaxed);
        }
        fn startclock(&self) {
            self.started.fetch_add(1, Ordering::Relaxed);
        }
        fn setstatclockrate(&self, _newhz: i32) {}
        fn delay(&self, _usecs: u32) {}
    }

    /// The statistics clock's periods as [`initclocks`] computes them, for a run where its own
    /// test has not called it yet.
    pub(crate) fn statclock_periods() {
        let (r, zero) = (Ordering::Relaxed, 0);
        let _ = STATCLOCK_AVG.compare_exchange(zero, 10_000_000, r, r);
        let _ = STATCLOCK_MIN.compare_exchange(zero, 10_000_000 - 2_097_152, r, r);
        let _ = STATCLOCK_MASK.compare_exchange(0, 4_194_303, r, r);
    }

    /// The statistics clock's tests' glue: the threads' address space is the one the test set.
    mod statglue {
        use crate::vm::map::Vmspace;

        std::thread_local! {
            pub(super) static VM: core::cell::Cell<Option<&'static Vmspace>> =
                const { core::cell::Cell::new(None) };
        }

        crate::test_file_glue!(Sf, Sg);
        crate::test_proc_glue!(Sg, Sf, {
            fn with_user_vmspace<R>(
                _p: &crate::proc::Thread<Self>,
                f: impl FnOnce(Option<&Vmspace>) -> R,
            ) -> R {
                f(VM.with(core::cell::Cell::get))
            }
        });
    }

    /// What a statistics tick is charged to, by where the clock interrupted and which thread:
    /// the CPU's state, and the thread's kind of tick with its address space's sizes, which the
    /// process's sums then have. The expected states are the C's (`kern_clock.c:281-337`).
    #[test]
    fn statclock_charges_what_the_cpu_was_doing() {
        use std::boxed::Box;
        use std::sync::PoisonError;

        use super::tests::statglue::{Sg, VM};
        use crate::proc::Process;
        use crate::proc::resource::{Tusage, tuagg_get_process};
        use crate::sched::{sched_cpu_join, set_idleproc};
        use crate::time::clockintr::Slot;
        use crate::time::clockintr::tests::interrupt;
        use sysdefs::proc::sched::CPUSTATES;

        /// Which thread the clock finds running.
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Who {
            /// One of `ps_nice` this.
            Nice(i32),
            System,
            Idle,
            Nobody,
        }
        use Who::{Idle, Nice, Nobody, System};
        const USER: bool = true;
        const KERNEL: bool = false;
        const PLAIN: Who = Nice(NZERO);

        // From user mode or not, the interrupt depth, the locks it spins for, the thread;
        // the CPU's state and the thread's kind of tick.
        let table: [(bool, i32, isize, Who, usize, Option<usize>); 20] = [
            (USER, 1, 0, PLAIN, CP_USER, Some(TU_UTICKS)),
            (USER, 1, 0, Nice(NZERO - 5), CP_USER, Some(TU_UTICKS)),
            (USER, 1, 0, Nice(NZERO + 1), CP_NICE, Some(TU_UTICKS)),
            // From user mode neither the depth nor a spin is looked at.
            (USER, 2, 1, PLAIN, CP_USER, Some(TU_UTICKS)),
            (KERNEL, 1, 0, PLAIN, CP_SYS, Some(TU_STICKS)),
            (KERNEL, 1, 0, Nice(NZERO + 1), CP_SYS, Some(TU_STICKS)),
            (KERNEL, 2, 0, PLAIN, CP_INTR, Some(TU_ITICKS)),
            (KERNEL, 1, 1, PLAIN, CP_SPIN, Some(TU_STICKS)),
            (KERNEL, 2, 1, PLAIN, CP_SPIN, Some(TU_ITICKS)),
            // A system thread's time is the CPU's alone.
            (KERNEL, 1, 0, System, CP_SYS, None),
            (KERNEL, 2, 0, System, CP_INTR, None),
            (KERNEL, 1, 1, System, CP_SPIN, None),
            (KERNEL, 1, 0, Idle, CP_IDLE, None),
            (KERNEL, 2, 0, Idle, CP_INTR, Some(TU_ITICKS)),
            (KERNEL, 1, 1, Idle, CP_SPIN, None),
            (KERNEL, 2, 1, Idle, CP_SPIN, Some(TU_ITICKS)),
            (KERNEL, 1, 0, Nobody, CP_IDLE, None),
            (KERNEL, 2, 0, Nobody, CP_INTR, None),
            (KERNEL, 1, 1, Nobody, CP_SPIN, None),
            (KERNEL, 2, 1, Nobody, CP_SPIN, None),
        ];

        let _clock = crate::time::tc::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _pages = crate::vm::map::tests::setup();
        statclock_periods();
        let vm = crate::vm::map::tests::user_vmspace();
        vm.vm_tsize.store(3, Ordering::Relaxed);
        vm.vm_dused.store(5, Ordering::Relaxed);
        vm.vm_ssize.store(7, Ordering::Relaxed);
        let vm: &'static crate::vm::map::VmspaceRef = Box::leak(Box::new(vm));
        VM.with(|c| c.set(Some(&**vm)));

        let me = hal::cpu::curcpu();
        let n = me.number();
        sched_cpu_join::<Sg>(n);
        let spc = Sg::sched().curcpu();
        let new_thread = |tid: i32| -> &'static Thread<Sg> {
            let pr: &'static Process<Sg> = Box::leak(Box::new(Process::new(tid)));
            let p: &'static Thread<Sg> = Box::leak(Box::new(Thread::new_static(pr)));
            pr.ps_threads
                .insert_tail(&mut pr.ps_mtx.lock(), hal::ds::pin::pin_static(p));
            p
        };
        let (plain, system, idle) = (new_thread(1), new_thread(2), new_thread(3));
        system.p_flag.fetch_or(P_SYSTEM, Ordering::Relaxed);
        set_idleproc(n, hal::ds::pin::pin_static(idle));
        // The ticks of each kind and the sizes: of the thread, then of its process's sums.
        let sums = |p: &Thread<Sg>| {
            let all = Tusage::new();
            tuagg_get_process(&all, p.process());
            [&p.p_tu, &all].map(|t| {
                let [u, s, i] = t.tu_ticks.each_ref().map(UWord::get);
                [
                    u,
                    s,
                    i,
                    t.tu_ixrss.get(),
                    t.tu_idrss.get(),
                    t.tu_isrss.get(),
                ]
            })
        };

        for row in table {
            let (user, depth, spins, who, state, kind) = row;
            let p = match who {
                Nice(nice) => {
                    plain.process().ps_nice.set(nice as u8);
                    Some(plain)
                }
                System => Some(system),
                Idle => Some(idle),
                Nobody => None,
            };
            Sg::set_curproc(p);
            let cpu = spc.cp_time();
            let thread = p.map(|p| (sums(p), p.p_cpticks.get()));

            me.idepth_add(depth);
            hal::cpu::spinning(spins);
            let again = interrupt(
                212,
                Slot::Statclock,
                statclock::<Sg>,
                &ClockFrame { user, pc: 0 },
            );
            hal::cpu::spinning(-spins);
            me.idepth_add(-depth);
            assert!(again, "{row:?}");

            // A host that runs the interrupt late makes it more than one tick.
            let now = spc.cp_time();
            let charged: [u64; CPUSTATES] = core::array::from_fn(|i| now[i] - cpu[i]);
            let count: u64 = charged.iter().sum();
            assert!(count >= 1, "{row:?}");
            let mut want = [0; CPUSTATES];
            want[state] = count;
            assert_eq!(charged, want, "{row:?}");

            let Some((p, (before, cpticks))) = p.zip(thread) else {
                continue;
            };
            assert_eq!(u64::from(p.p_cpticks.get() - cpticks), count, "{row:?}");
            let mut want = [0; 6];
            if let Some(kind) = kind {
                want[kind] = count;
                if kind != TU_ITICKS {
                    let kb = (sysdefs::base::param::PAGE_SIZE / 1024) as u64;
                    (want[3], want[4], want[5]) = (3 * kb * count, 5 * kb * count, 7 * kb * count);
                }
            }
            for (now, before) in sums(p).iter().zip(before) {
                let charged: [u64; 6] = core::array::from_fn(|i| now[i] - before[i]);
                assert_eq!(charged, want, "{row:?}");
            }
        }

        Sg::set_curproc(None);
        VM.with(|c| c.set(None));
        crate::vm::map::uvmspace_free(vm.clone());
    }

    #[test]
    fn initclocks_computes_the_periods_as_the_c() {
        crate::testutil::install();
        install_test_hw();
        let started = HW.started.load(Ordering::Relaxed);
        initclocks();
        // hz 100: a 10 ms hardclock, a 100 ms round robin, stathz 100: statclock_avg 10 ms,
        // var the largest power of two <= 5 ms (2^22 = 4194304 ns), min avg - var/2, mask
        // var - 1; profhz 1000: 1 ms.
        assert_eq!(hardclock_period(), 10_000_000);
        assert_eq!(
            crate::sched::ROUNDROBIN_PERIOD.load(Ordering::Relaxed),
            100_000_000
        );
        assert_eq!(STATCLOCK_AVG.load(Ordering::Relaxed), 10_000_000);
        assert_eq!(
            STATCLOCK_MIN.load(Ordering::Relaxed),
            10_000_000 - 2_097_152
        );
        assert_eq!(STATCLOCK_MASK.load(Ordering::Relaxed), 4_194_303);
        assert_eq!(PROFCLOCK_PERIOD.load(Ordering::Relaxed), 1_000_000);
        assert_eq!(HW.started.load(Ordering::Relaxed), started + 1);
        assert!(install_clock_hardware(&HW).is_err(), "one registration");
    }

    #[test]
    fn tstohz_rounds_up_and_adds_the_current_tick() {
        // hz 100, tick 10 ms: the wheel's (every test's `startup` passes these).
        assert_eq!(tstohz(&Timespec::new(0, 0)), 0);
        assert_eq!(tstohz(&Timespec::new(-1, 0)), 0);
        assert_eq!(tstohz(&Timespec::new(0, 1)), 2, "1 ns: one tick, plus one");
        assert_eq!(tstohz(&Timespec::new(0, 10_000_000)), 2);
        assert_eq!(tstohz(&Timespec::new(0, 10_000_001)), 3);
        // Rounded up to a whole second: its 100 ticks, plus one.
        assert_eq!(tstohz(&Timespec::new(0, 999_999_999)), 101);
        assert_eq!(tstohz(&Timespec::new(1, 0)), 101);
        assert_eq!(tstohz(&Timespec::new(i64::MAX, 0)), i32::MAX);
    }

    #[test]
    fn bintime_arithmetic_and_conversions_are_the_macros() {
        // bintimeadd carries the fraction's overflow into the seconds, bintimesub borrows.
        let half = Bintime::new(1, 1 << 63);
        assert_eq!(half.add(half), Bintime::new(3, 0));
        assert_eq!(Bintime::new(3, 0).sub(half), half);
        assert_eq!(Bintime::new(0, u64::MAX).add_frac(1), Bintime::new(1, 0));
        // A half second is 500 ms, 500000 us, rounded down as the C.
        assert_eq!(half.to_timespec(), Timespec::new(1, 500_000_000));
        assert_eq!(half.to_timeval(), Timeval::new(1, 500_000));
        assert_eq!(half.to_nsec(), 1_500_000_000);
        // TIMESPEC_TO_BINTIME then back loses at most a nanosecond (2^64 / 1e9 truncated).
        let ts = Timespec::new(7, 123_456_789);
        let back = ts.to_bintime().to_timespec();
        assert!(back.tv_sec == 7 && (123_456_788..=123_456_789).contains(&back.tv_nsec));
        // TIMECOUNT_TO_BINTIME: 1e6 counts of a 1 MHz counter are one second.
        let scale = ((1u64 << 63) / 1_000_000).wrapping_mul(2);
        let bt = Bintime::from_timecount(1_000_000, scale);
        assert!(bt.to_nsec().abs_diff(1_000_000_000) <= 1, "{bt:?}");
        assert_eq!(frac_to_nsec(1 << 63), 500_000_000);
    }

    #[test]
    fn timespec_and_timeval_predicates_are_the_macros() {
        assert!(!Timespec::ZERO.is_set() && Timespec::new(0, 1).is_set());
        assert!(Timespec::new(0, 999_999_999).is_valid() && !Timespec::new(0, -1).is_valid());
        assert!(!Timespec::new(0, 1_000_000_000).is_valid());
        assert_eq!(Timespec::new(2, 5).to_nsec(), 2_000_000_005);
        assert_eq!(Timespec::new(i64::MAX, 0).to_nsec(), u64::MAX);
        let mut tv = Timeval::new(1, 999_999);
        assert!(tv.is_set() && tv.is_valid());
        assert_eq!(tv.add(Timeval::new(0, 1)), Timeval::new(2, 0));
        assert_eq!(Timeval::new(2, 0).sub(tv), Timeval::new(0, 1));
        assert_eq!(tv.to_timespec(), Timespec::new(1, 999_999_000));
        tv.clear();
        assert!(!tv.is_set());
        assert!(!Timeval::new(0, 1_000_000).is_valid());
        // The layouts userland shares.
        assert_eq!(core::mem::size_of::<Timespec>(), 16);
        assert_eq!(core::mem::size_of::<Timeval>(), 16);
        assert_eq!(core::mem::size_of::<Bintime>(), 16);
    }

    /// `SEC_TO_NSEC`, `TIMEVAL_TO_NSEC`, `TIMESPEC_TO_NSEC` (time.h:385-435): what does not
    /// fit in 64 bits, a negative time among it, is `UINT64_MAX`; what fits is exact up to the
    /// last nanosecond.
    #[test]
    fn nsec_conversions_saturate_at_the_last_one_that_fits() {
        // UINT64_MAX is 18446744073.709551615 s.
        const SEC: i64 = 18_446_744_073;
        assert_eq!(sec_to_nsec(2), 2_000_000_000);
        assert_eq!(sec_to_nsec(SEC as u64), 18_446_744_073_000_000_000);
        assert_eq!(sec_to_nsec(SEC as u64 + 1), u64::MAX);
        assert_eq!(sec_to_nsec(u64::MAX), u64::MAX);
        for (tv, want) in [
            (Timeval::new(1, 1), 1_000_001_000),
            (Timeval::new(SEC, 709_551), 18_446_744_073_709_551_000),
            (Timeval::new(SEC, 709_552), u64::MAX),
            (Timeval::new(SEC + 1, 0), u64::MAX),
            (Timeval::new(i64::MAX, 0), u64::MAX),
            (Timeval::new(-1, 0), u64::MAX),
        ] {
            assert_eq!(tv.to_nsec(), want, "{tv:?}");
        }
        for (ts, want) in [
            (Timespec::new(1, 1), 1_000_000_001),
            (Timespec::new(SEC, 709_551_614), u64::MAX - 1),
            (Timespec::new(SEC, 709_551_616), u64::MAX),
            (Timespec::new(SEC + 1, 0), u64::MAX),
            (Timespec::new(-1, 0), u64::MAX),
        ] {
            assert_eq!(ts.to_nsec(), want, "{ts:?}");
        }
        // NSEC_TO_TIMEVAL drops the nanoseconds under a microsecond.
        assert_eq!(Timeval::from_nsec(1_500_000_999), Timeval::new(1, 500_000));
    }

    #[test]
    fn bintime_to_nsec_wraps_as_the_c() {
        // `bt->sec * 1000000000ULL + FRAC_TO_NSEC(bt->frac)` in uint64_t.
        let bt = Bintime::new(i64::MAX, u64::MAX);
        let want = (i64::MAX as u64)
            .wrapping_mul(1_000_000_000)
            .wrapping_add(u64::from(frac_to_nsec(u64::MAX)));
        assert_eq!(bt.to_nsec(), want);
        assert_eq!(Bintime::new(2, 1 << 63).to_nsec(), 2_500_000_000);
    }
}
/* </TESTS> */

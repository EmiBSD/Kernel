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
//! `<sys/time.h>`: `struct timeval`, `struct timezone`, `struct itimerval`, `struct clockinfo`
//! and `struct bintime`, and the interval timers of `getitimer(2)`.
//!
//! Upstream: sys/sys/time.h @ 3ce1f3f79392
//! LZ: sys/sys/time.rs@e8249449d905
//!
//! `struct timespec`, which this header also declares, is [`crate::time::_time::Timespec`]. The
//! operations on the three (`timeradd`, `timespecsub`, `BINTIME_TO_NSEC`, ...) are the kernel's
//! traits `kernel::time::clock::{TimevalExt, TimespecExt, BintimeExt}`; the clocks themselves
//! and `struct clock_ymdhms` are `kernel::time`'s and `kernel::dev::clock_subr`'s.
//!
//! ## Redesign
//! - N9.0.10b: moved from `kernel::time` into `sysdefs` (decision 54), layouts and values
//!   unchanged. The types kept their constructors; their arithmetic, which this crate of data
//!   holds none of, became the kernel's traits.
//! - `struct bintime`, which the header shows to the kernel and to libc, had a second
//!   definition in `timetc.rs` for the page shared with userland: this is the one.
//! - `c_abi!` binds every public item to its C name, and `crate::check` holds its value or
//!   layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct timeval = Timeval;
    struct timezone = Timezone;
    struct itimerval = Itimerval;
    struct clockinfo = Clockinfo;
    kernel struct bintime = Bintime;
    rust Bintime::ZERO;
}

/// `struct timeval`: seconds and microseconds, the layout userland shares (`#[repr(C)]`,
/// `time_t` and `suseconds_t`, both `i64`). Ordered as `timercmp` orders.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Timeval {
    /// `tv_sec`.
    pub tv_sec: i64,
    /// `tv_usec`.
    pub tv_usec: i64,
}

impl Timeval {
    /// `{ sec, usec }`.
    #[inline]
    pub const fn new(tv_sec: i64, tv_usec: i64) -> Self {
        Self { tv_sec, tv_usec }
    }
}

crate::abi_pod!(Timeval {
    tv_sec: i64,
    tv_usec: i64
});

/// `struct timezone`: `gettimeofday(2)`'s second argument, always zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timezone {
    /// `tz_minuteswest`: minutes west of Greenwich.
    pub tz_minuteswest: i32,
    /// `tz_dsttime`: type of dst correction.
    pub tz_dsttime: i32,
}

crate::abi_pod!(Timezone {
    tz_minuteswest: i32,
    tz_dsttime: i32
});

/// `ITIMER_REAL`: real time.
pub const ITIMER_REAL: i32 = 0;
/// `ITIMER_VIRTUAL`: virtual time.
pub const ITIMER_VIRTUAL: i32 = 1;
/// `ITIMER_PROF`: profiling.
pub const ITIMER_PROF: i32 = 2;

/// `struct itimerval`: an interval timer as timevals (`getitimer(2)`, `setitimer(2)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Itimerval {
    /// `it_interval`: timer interval.
    pub it_interval: Timeval,
    /// `it_value`: current value.
    pub it_value: Timeval,
}

crate::abi_pod!(Itimerval {
    it_interval: Timeval,
    it_value: Timeval
});

/// `struct clockinfo` (`kern.clockrate`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Clockinfo {
    /// `hz`: clock frequency.
    pub hz: i32,
    /// `tick`: micro-seconds per hz tick.
    pub tick: i32,
    /// `stathz`: statistics clock frequency.
    pub stathz: i32,
    /// `profhz`: profiling clock frequency.
    pub profhz: i32,
}

crate::abi_pod!(Clockinfo {
    hz: i32,
    tick: i32,
    stathz: i32,
    profhz: i32
});

/// `struct bintime`: seconds and fractions of a second in units of 2^-64. Ordered as
/// `bintimecmp` orders.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Bintime {
    /// `sec`.
    pub sec: i64,
    /// `frac`: the fraction of a second, in 1/2^64.
    pub frac: u64,
}

impl Bintime {
    /// Zero.
    pub const ZERO: Bintime = Bintime::new(0, 0);

    /// A bintime from its parts.
    #[inline]
    pub const fn new(sec: i64, frac: u64) -> Self {
        Self { sec, frac }
    }
}

crate::abi_pod!(Bintime {
    sec: i64,
    frac: u64
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_ordered_by_seconds_then_by_the_fraction() {
        // timercmp() and bintimecmp()
        assert!(Timeval::new(1, 999_999) < Timeval::new(2, 0));
        assert!(Timeval::new(2, 1) > Timeval::new(2, 0));
        assert!(Bintime::new(-1, u64::MAX) < Bintime::ZERO);
        assert!(Bintime::new(0, 1) > Bintime::ZERO);
    }
}
/* </TESTS> */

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
//! `<sys/time.h>`: `timeval`, `timespec`, `bintime` and the arithmetic on them.
//!
//! Upstream: sys/sys/time.h @ 3ce1f3f79392
//! LZ: sys/sys/time.rs@3c62ede68802
//!
//! Status: `wip`. Milestone M5 ports the three time structures, `timezone`, `itimerval`,
//! `clockinfo`, the `timer*`/`timespec*`/`bintime*` operations, the conversions between the
//! representations and the `*_TO_NSEC` helpers. `struct clock_ymdhms` and `POSIX_BASE_YEAR` are
//! `kernel::dev::clock_subr`'s, re-exported (N7.1b), beside its conversions; the prototypes of the time functions
//! (`bintime()`, `nanouptime()`, ...) are in `kern/kern_tc.rs`, `clock_gettime`,
//! `itimer_update` and `ratecheck`/`ppsratecheck` in `kernel::time`.
//!
//! ## Deviations
//! - `timercmp(a, b, <)`, `timespeccmp` and `bintimecmp` are the derived `Ord`: the fields are
//!   declared seconds first, so the lexicographic comparison is the C's.
//! - `bintime` arithmetic overflows deliberately (the carry test `bt->frac > bt->frac + x`);
//!   `overflowing_add` and `wrapping_*` spell that out.
//!
//! ## Redesign
//! - N4.8a (decision 8): the structures are the kernel's, re-exported: `struct timeval`,
//!   `struct timespec` and `struct bintime` from `kernel::time::clock`, `struct timezone`, `struct
//!   itimerval` and `struct clockinfo` from `kernel::time`, with the C's field names and
//!   types (`suseconds_t` is `i64`), `AbiPod` through `sysdefs::abi_pod!` (LZ's four `unsafe impl
//!   AbiPod` gone: `machine::copy`'s legacy trait covers every `hal` `AbiPod` type). The free
//!   functions of the macros (`timespecadd`, `bintime_to_timespec`, ...) stay here over them.
//! - N7.1b: `struct clock_ymdhms` and `POSIX_BASE_YEAR` move to `kernel::dev::clock_subr` with the
//!   conversions they serve, re-exported here for `bsd`'s time-of-day chips.

use crate::sys::types::{Suseconds, Time};

/// `ITIMER_REAL`.
pub const ITIMER_REAL: i32 = 0;
/// `ITIMER_VIRTUAL`.
pub const ITIMER_VIRTUAL: i32 = 1;
/// `ITIMER_PROF`.
pub const ITIMER_PROF: i32 = 2;

// The kernel's one `struct timeval`, `struct timespec`, `struct bintime` (`kernel::time::clock`) and
// `struct timezone`, `struct itimerval`, `struct clockinfo` (`kernel::time`), N4.8a (decision
// 8): the same layouts and field names, `AbiPod` through `sysdefs::abi_pod!`.
pub use kernel::dev::clock_subr::{ClockYmdhms, POSIX_BASE_YEAR};
pub use sysdefs::time::_time::Timespec;
pub use sysdefs::time::time_::{Bintime, Timeval};
pub use sysdefs::time::time_::{Clockinfo, Itimerval, Timezone};

/// `TIMEVAL_TO_TIMESPEC(tv, ts)`.
pub const fn timeval_to_timespec(tv: &Timeval) -> Timespec {
    Timespec {
        tv_sec: tv.tv_sec,
        tv_nsec: tv.tv_usec * 1000,
    }
}

/// `TIMESPEC_TO_TIMEVAL(tv, ts)`.
pub const fn timespec_to_timeval(ts: &Timespec) -> Timeval {
    Timeval {
        tv_sec: ts.tv_sec,
        tv_usec: (ts.tv_nsec / 1000) as Suseconds,
    }
}

/// `timespecadd(tsp, usp, vsp)`.
pub const fn timespecadd(tsp: &Timespec, usp: &Timespec) -> Timespec {
    let mut v = Timespec {
        tv_sec: tsp.tv_sec + usp.tv_sec,
        tv_nsec: tsp.tv_nsec + usp.tv_nsec,
    };
    if v.tv_nsec >= 1_000_000_000 {
        v.tv_sec += 1;
        v.tv_nsec -= 1_000_000_000;
    }
    v
}

/// `timespecsub(tsp, usp, vsp)`.
pub const fn timespecsub(tsp: &Timespec, usp: &Timespec) -> Timespec {
    let mut v = Timespec {
        tv_sec: tsp.tv_sec - usp.tv_sec,
        tv_nsec: tsp.tv_nsec - usp.tv_nsec,
    };
    if v.tv_nsec < 0 {
        v.tv_sec -= 1;
        v.tv_nsec += 1_000_000_000;
    }
    v
}

/*-
 * Background information:
 *
 * When converting between timestamps on parallel timescales of differing
 * resolutions it is historical and scientific practice to round down rather
 * than doing 4/5 rounding.
 *
 *   The date changes at midnight, not at noon.
 *
 *   Even at 15:59:59.999999999 it's not four'o'clock.
 *
 *   time_second ticks after N.999999999 not after N.4999999999
 */

/// `NSEC_TO_TIMESPEC(ns, ts)`.
pub const fn nsec_to_timespec(ns: u64) -> Timespec {
    Timespec {
        tv_sec: (ns / 1_000_000_000) as Time,
        tv_nsec: (ns % 1_000_000_000) as i64,
    }
}

/// `SEC_TO_NSEC(seconds)`: saturates at `UINT64_MAX`.
pub const fn sec_to_nsec(seconds: u64) -> u64 {
    if seconds > u64::MAX / 1_000_000_000 {
        return u64::MAX;
    }
    seconds * 1_000_000_000
}

/// `MSEC_TO_NSEC(milliseconds)`: saturates at `UINT64_MAX`.
pub const fn msec_to_nsec(milliseconds: u64) -> u64 {
    if milliseconds > u64::MAX / 1_000_000 {
        return u64::MAX;
    }
    milliseconds * 1_000_000
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for `<sys/time.h>`'s arithmetic.

    use super::*;

    #[test]
    fn timespec_add_and_sub_carry() {
        let a = Timespec::new(1, 900_000_000);
        let b = Timespec::new(2, 200_000_000);
        assert_eq!(timespecadd(&a, &b), Timespec::new(4, 100_000_000));
        assert_eq!(timespecsub(&b, &a), Timespec::new(0, 300_000_000));
        assert_eq!(timespecsub(&a, &b), Timespec::new(-1, 700_000_000));
        assert!(a < b);
        assert_eq!(
            timeval_to_timespec(&Timeval::new(3, 7)),
            Timespec::new(3, 7000)
        );
        assert_eq!(
            timespec_to_timeval(&Timespec::new(3, 7999)),
            Timeval::new(3, 7)
        );
    }
}
/* </TESTS> */

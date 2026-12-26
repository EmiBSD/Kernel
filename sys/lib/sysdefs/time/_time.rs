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
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/_time.h>`: the clocks of `clock_gettime(2)`, a thread's or a process's clock id,
//! `struct timespec` and `struct itimerspec`.
//!
//! Upstream: sys/sys/_time.h @ 3ce1f3f79392
//! LZ: sys/sys/_time.rs@e8249449d905
//!
//! ## Redesign
//! - N9.0.1: moved out of `bsd` before it is deleted, unchanged: `__CLOCK_ENCODE` is a
//!   lower-case `const fn`.
//! - N9.0.10b: the clock ids, `struct itimerspec` and the two macros that take an id apart
//!   moved from `kernel::time`, unchanged; `struct timespec` came from `file::stat`.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::types::Clockid;

crate::c_abi! {
    after "sys/types.h";
    struct timespec = Timespec;
    struct itimerspec = Itimerspec;
    rust Timespec::ZERO;
}

/// `CLOCKS_PER_SEC`.
pub const CLOCKS_PER_SEC: i32 = 100;

/// `__CLOCK_ENCODE(type, id)`: a clock id for thread `id`'s clock of `type`.
pub const fn clock_encode(r#type: Clockid, id: i32) -> Clockid {
    r#type | (id << 12)
}

/// `__CLOCK_TYPE(c)`: the clock of a `pthread_getcpuclockid()` id.
#[inline]
pub const fn clock_type(c: i32) -> i32 {
    c & 0xfff
}

/// `__CLOCK_PTID(c)`: the thread of a `pthread_getcpuclockid()` id.
#[inline]
pub const fn clock_ptid(c: i32) -> i32 {
    (c >> 12) & 0xfffff
}

/// `CLOCK_REALTIME`.
pub const CLOCK_REALTIME: i32 = 0;
/// `CLOCK_PROCESS_CPUTIME_ID`.
pub const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
/// `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: i32 = 3;
/// `CLOCK_THREAD_CPUTIME_ID`.
pub const CLOCK_THREAD_CPUTIME_ID: i32 = 4;
/// `CLOCK_UPTIME`.
pub const CLOCK_UPTIME: i32 = 5;
/// `CLOCK_BOOTTIME`.
pub const CLOCK_BOOTTIME: i32 = 6;

/// `struct timespec`: seconds and nanoseconds, the layout userland shares
/// (`#[repr(C)]`, two `i64`: `time_t` and `long` on both machines). The one definition of the
/// system: `struct stat` embeds it (`st_atim`, `st_mtim`, `st_ctim`, `__st_birthtim`); its
/// arithmetic (`timespecadd`, `timespecsub`, `TIMESPEC_TO_NSEC`, ...) is the kernel's
/// `kernel::time::clock::TimespecExt`. Ordered as `timespeccmp` orders: seconds, then
/// nanoseconds.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timespec {
    /// `tv_sec`: seconds.
    pub tv_sec: i64,
    /// `tv_nsec`: and nanoseconds.
    pub tv_nsec: i64,
}

crate::abi_pod!(Timespec {
    tv_sec: i64,
    tv_nsec: i64
});

impl Timespec {
    /// Zero (`timespecclear`).
    pub const ZERO: Timespec = Timespec::new(0, 0);

    /// `{ sec, nsec }`. `#[inline]`: a non-generic function of another crate is never inlined
    /// in an incremental (dev) build without it, and every time read (`getnanotime`, the
    /// timeout wheel's clock arithmetic) builds its result here.
    #[inline]
    pub const fn new(tv_sec: i64, tv_nsec: i64) -> Self {
        Self { tv_sec, tv_nsec }
    }
}

/// `struct itimerspec`: an interval timer as timespecs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Itimerspec {
    /// `it_interval`: timer interval.
    pub it_interval: Timespec,
    /// `it_value`: timer expiration.
    pub it_value: Timespec,
}

impl Itimerspec {
    /// All zero.
    #[inline]
    pub const fn new() -> Self {
        Self {
            it_interval: Timespec::ZERO,
            it_value: Timespec::ZERO,
        }
    }
}

crate::abi_pod!(Itimerspec {
    it_interval: Timespec,
    it_value: Timespec
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_id_holds_the_thread_above_its_type() {
        // CLOCK_THREAD_CPUTIME_ID (4) of thread 100123.
        assert_eq!(clock_encode(4, 100_123), 0x1871_b004);
        assert_eq!(clock_encode(4, 0), 4);
        let id = clock_encode(CLOCK_THREAD_CPUTIME_ID, 100_123);
        assert_eq!(
            (clock_type(id), clock_ptid(id)),
            (CLOCK_THREAD_CPUTIME_ID, 100_123)
        );
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn values_match_the_c_header() {
        use crate::base::reftest::{assert_defines, defines};
        let defs = defines("sys/sys/_time.h");
        assert_defines!(defs; CLOCKS_PER_SEC);
    }
}
/* </TESTS> */

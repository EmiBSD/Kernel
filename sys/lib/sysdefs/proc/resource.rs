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
 *	@(#)resource.h	8.2 (Berkeley) 1/4/94
 */
/* </LICENSES> */

/* <CODE> */
//! `<sys/resource.h>`: a process's priorities, usage and limits (`getpriority(2)`,
//! `getrusage(2)`, `getrlimit(2)`), and `struct loadavg`, what `vm.loadavg` reports.
//!
//! Upstream: sys/sys/resource.h @ 3ce1f3f79392
//! LZ: sys/sys/resource.rs@e8249449d905
//!
//! The counters a running thread bumps are `kernel::proc::resource::RusageAtomic`, whose
//! `snapshot` is a [`Rusage`].
//!
//! ## Redesign
//! - N9.0.10b: `struct rusage`, `struct rlimit` and the constants, of which `kernel` had two
//!   copies, came here. LZ had `struct rusage` as the live counters alone and wrote its image
//!   byte by byte; `struct rlimit` had Rust's layout and two functions between it and its 16
//!   bytes. Both are the C's images.
//! - N9.0.1: `struct loadavg` moved out of `bsd` before it is deleted. LZ's structure had Rust's layout and no
//!   byte form; it is the C's image. `kernel::vm::meter`'s `loadavg_bytes` still writes the
//!   sysctl's bytes by hand, the same 24.
//! - The holes the C compiler leaves are members (`_pad0`, ...), so a record is `AbiPod`: its
//!   bytes are the record's image, and a zeroed hole leaks nothing, as the C's `memset` before
//!   it fills one.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

use crate::base::types::{Fixpt, Rlim};
use crate::time::time_::Timeval;

crate::c_abi! {
    after "sys/types.h", "sys/time.h";
    struct rusage = Rusage;
    struct rlimit = Rlimit;
    struct loadavg = Loadavg;
}

/// `PRIO_MIN`.
pub const PRIO_MIN: i32 = -20;
/// `PRIO_MAX`.
pub const PRIO_MAX: i32 = 20;
/// `PRIO_PROCESS`.
pub const PRIO_PROCESS: i32 = 0;
/// `PRIO_PGRP`.
pub const PRIO_PGRP: i32 = 1;
/// `PRIO_USER`.
pub const PRIO_USER: i32 = 2;

/// `RUSAGE_SELF`.
pub const RUSAGE_SELF: i32 = 0;
/// `RUSAGE_CHILDREN`.
pub const RUSAGE_CHILDREN: i32 = -1;
/// `RUSAGE_THREAD`.
pub const RUSAGE_THREAD: i32 = 1;

/// `struct rusage`: resource utilization information (`getrusage(2)`, `wait4(2)`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rusage {
    /// `ru_utime`: user time used.
    pub ru_utime: Timeval,
    /// `ru_stime`: system time used.
    pub ru_stime: Timeval,
    /// `ru_maxrss`: max resident set size.
    pub ru_maxrss: i64,
    /// `ru_ixrss`: integral shared text memory size.
    pub ru_ixrss: i64,
    /// `ru_idrss`: integral unshared data.
    pub ru_idrss: i64,
    /// `ru_isrss`: integral unshared stack.
    pub ru_isrss: i64,
    /// `ru_minflt`: page reclaims.
    pub ru_minflt: i64,
    /// `ru_majflt`: page faults.
    pub ru_majflt: i64,
    /// `ru_nswap`: swaps.
    pub ru_nswap: i64,
    /// `ru_inblock`: block input operations.
    pub ru_inblock: i64,
    /// `ru_oublock`: block output operations.
    pub ru_oublock: i64,
    /// `ru_msgsnd`: messages sent.
    pub ru_msgsnd: i64,
    /// `ru_msgrcv`: messages received.
    pub ru_msgrcv: i64,
    /// `ru_nsignals`: signals received.
    pub ru_nsignals: i64,
    /// `ru_nvcsw`: voluntary context switches.
    pub ru_nvcsw: i64,
    /// `ru_nivcsw`: involuntary context switches.
    pub ru_nivcsw: i64,
}

crate::abi_pod!(Rusage {
    ru_utime: Timeval,
    ru_stime: Timeval,
    ru_maxrss: i64,
    ru_ixrss: i64,
    ru_idrss: i64,
    ru_isrss: i64,
    ru_minflt: i64,
    ru_majflt: i64,
    ru_nswap: i64,
    ru_inblock: i64,
    ru_oublock: i64,
    ru_msgsnd: i64,
    ru_msgrcv: i64,
    ru_nsignals: i64,
    ru_nvcsw: i64,
    ru_nivcsw: i64,
});

/// `RLIMIT_CPU`: cpu time in milliseconds.
pub const RLIMIT_CPU: usize = 0;
/// `RLIMIT_FSIZE`: maximum file size.
pub const RLIMIT_FSIZE: usize = 1;
/// `RLIMIT_DATA`: data size.
pub const RLIMIT_DATA: usize = 2;
/// `RLIMIT_STACK`: stack size.
pub const RLIMIT_STACK: usize = 3;
/// `RLIMIT_CORE`: core file size.
pub const RLIMIT_CORE: usize = 4;
/// `RLIMIT_RSS`: resident set size.
pub const RLIMIT_RSS: usize = 5;
/// `RLIMIT_MEMLOCK`: locked-in-memory address space.
pub const RLIMIT_MEMLOCK: usize = 6;
/// `RLIMIT_NPROC`: number of processes.
pub const RLIMIT_NPROC: usize = 7;
/// `RLIMIT_NOFILE`: number of open files.
pub const RLIMIT_NOFILE: usize = 8;
/// `RLIM_NLIMITS`: number of resource limits.
pub const RLIM_NLIMITS: usize = 9;

/// `RLIM_INFINITY`.
pub const RLIM_INFINITY: Rlim = (1 << 63) - 1;
/// `RLIM_SAVED_MAX`.
pub const RLIM_SAVED_MAX: Rlim = RLIM_INFINITY;
/// `RLIM_SAVED_CUR`.
pub const RLIM_SAVED_CUR: Rlim = RLIM_INFINITY;

/// `struct rlimit`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rlimit {
    /// `rlim_cur`: current (soft) limit.
    pub rlim_cur: Rlim,
    /// `rlim_max`: maximum value for `rlim_cur`.
    pub rlim_max: Rlim,
}

crate::abi_pod!(Rlimit {
    rlim_cur: Rlim,
    rlim_max: Rlim,
});

/// `struct loadavg`: load average structure.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loadavg {
    /// `ldavg`: the averages over 1, 5 and 15 minutes, scaled by `fscale`.
    pub ldavg: [Fixpt; 3],
    /// The C compiler's hole before `fscale`.
    pub _pad0: u32,
    /// `fscale`: one, as the averages are scaled.
    pub fscale: i64,
}

crate::abi_pod!(Loadavg {
    ldavg: [Fixpt; 3],
    _pad0: u32,
    fscale: i64,
});
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loadavg_has_the_c_layout() {
        use core::mem::offset_of;
        assert_eq!((size_of::<Loadavg>(), align_of::<Loadavg>()), (24, 8));
        assert_eq!(offset_of!(Loadavg, ldavg), 0);
        assert_eq!(offset_of!(Loadavg, fscale), 16);
    }
}
/* </TESTS> */

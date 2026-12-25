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
//! The time system calls (`kernel::time`: `clock_gettime(2)`, `nanosleep(2)`,
//! `setitimer(2)`, ...).
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{
    SYS_adjfreq, SYS_adjtime, SYS_clock_getres, SYS_clock_gettime, SYS_clock_settime,
    SYS_getitimer, SYS_gettimeofday, SYS_nanosleep, SYS_profil, SYS_setitimer, SYS_settimeofday,
};

use super::run;

/// `clock_gettime(2)`.
pub fn clock_gettime(nr: Register, clock_id: i32, tp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_clock_gettime, rval, |p, _| {
        crate::time::sys_clock_gettime(&p, clock_id, UserPtr::new(tp))
    })
}

/// `clock_settime(2)`.
pub fn clock_settime(nr: Register, clock_id: i32, tp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_clock_settime, rval, |p, _| {
        crate::time::sys_clock_settime(&p, clock_id, UserPtr::new(tp))
    })
}

/// `clock_getres(2)`.
pub fn clock_getres(nr: Register, clock_id: i32, tp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_clock_getres, rval, |p, _| {
        crate::time::sys_clock_getres(&p, clock_id, UserPtr::new(tp))
    })
}

/// `nanosleep(2)`.
pub fn nanosleep(nr: Register, rqtp: usize, rmtp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_nanosleep, rval, |p, _| {
        crate::time::sys_nanosleep(&p, UserPtr::new(rqtp), UserPtr::new(rmtp))
    })
}

/// `gettimeofday(2)`.
pub fn gettimeofday(nr: Register, tp: usize, tzp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_gettimeofday, rval, |p, _| {
        crate::time::sys_gettimeofday(&p, UserPtr::new(tp), UserPtr::new(tzp))
    })
}

/// `settimeofday(2)`.
pub fn settimeofday(nr: Register, tv: usize, tzp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_settimeofday, rval, |p, _| {
        crate::time::sys_settimeofday(&p, UserPtr::new(tv), UserPtr::new(tzp))
    })
}

/// `adjfreq(2)`.
pub fn adjfreq(nr: Register, freq: usize, oldfreq: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_adjfreq, rval, |p, _| {
        crate::time::sys_adjfreq(&p, UserPtr::new(freq), UserPtr::new(oldfreq))
    })
}

/// `adjtime(2)`.
pub fn adjtime(nr: Register, delta: usize, olddelta: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_adjtime, rval, |p, _| {
        crate::time::sys_adjtime(&p, UserPtr::new(delta), UserPtr::new(olddelta))
    })
}

/// `getitimer(2)`.
pub fn getitimer(nr: Register, which: i32, itv: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getitimer, rval, |p, _| {
        crate::time::sys_getitimer(&p, which, UserPtr::new(itv))
    })
}

/// `setitimer(2)`.
pub fn setitimer(nr: Register, which: i32, itv: usize, oitv: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setitimer, rval, |p, _| {
        crate::time::sys_setitimer(&p, which, UserPtr::new(itv), UserPtr::new(oitv))
    })
}

/// `profil(2)`, whose checks read only `scale`.
#[allow(
    clippy::too_many_arguments,
    reason = "the call's shape: the number, six arguments, the return registers"
)]
pub fn profil(
    nr: Register,
    buf: usize,
    buflen: usize,
    samplesize: usize,
    offset: u64,
    scale: u32,
    dirfd: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_profil, rval, |p, _| {
        let _ = (buf, buflen, samplesize, offset, dirfd);
        crate::time::prof::sys_profil(&p, scale)
    })
}
/* </CODE> */

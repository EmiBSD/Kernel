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
//! The signal system calls (`kernel::sig`: `sigaction(2)`, `sigprocmask(2)`, `sigreturn(2)`,
//! `kill(2)`, `thrkill(2)`, ...).
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{
    SYS___thrsigdivert, SYS_kill, SYS_sigaction, SYS_sigaltstack, SYS_sigpending, SYS_sigprocmask,
    SYS_sigreturn, SYS_sigsuspend, SYS_thrkill,
};

use super::run;

/// `sigaction(2)`.
pub fn sigaction(nr: Register, signum: i32, nsa: usize, osa: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sigaction, rval, |p, _| {
        crate::sig::sigaction(&p, signum, UserPtr::new(nsa), UserPtr::new(osa))
    })
}

/// `sigprocmask(2)`: the mask it had in `rval[0]`, whatever `how` is.
pub fn sigprocmask(nr: Register, how: i32, mask: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sigprocmask, rval, |p, rv| {
        rv[0] = p.p_sigmask.get() as Register;
        crate::sig::sigprocmask(&p, how, mask).map(|_| ())
    })
}

/// `sigpending(2)`.
pub fn sigpending(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sigpending, rval, |p, rv| {
        rv[0] = crate::sig::sigpending_all(&p) as Register;
        Ok(())
    })
}

/// `sigsuspend(2)`: always an error, `EINTR`.
pub fn sigsuspend(nr: Register, mask: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sigsuspend, rval, |p, _| {
        Err(crate::sig::sigsuspend(&p, mask.cast_unsigned()))
    })
}

/// `sigaltstack(2)`.
pub fn sigaltstack(nr: Register, nss: usize, oss: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sigaltstack, rval, |p, _| {
        crate::sig::sigaltstack(&p, UserPtr::new(nss), UserPtr::new(oss))
    })
}

/// `sigreturn(2)`: `EJUSTRETURN` once the context is restored.
pub fn sigreturn(nr: Register, sigcntxp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sigreturn, rval, |p, _| {
        crate::sig::sys_sigreturn(&p, sigcntxp)
    })
}

/// `kill(2)`: what `pledge(2)` leaves to it checked first, as in the C.
pub fn kill(nr: Register, pid: i32, signum: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_kill, rval, |p, _| {
        crate::proc::pledge::pledge_kill(&p, pid)?;
        crate::sig::kill(&p, pid, signum)
    })
}

/// `thrkill(2)`.
pub fn thrkill(nr: Register, tid: i32, signum: i32, tcb: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_thrkill, rval, |p, _| {
        crate::sig::thrkill(p, tid, signum, tcb)
    })
}

/// `__thrsigdivert(2)`: the signal in `rval[0]`.
pub fn thrsigdivert(
    nr: Register,
    sigmask: u32,
    info: usize,
    timeout: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS___thrsigdivert, rval, |p, rv| {
        let (info, timeout) = (UserPtr::new(info), UserPtr::new(timeout));
        rv[0] = crate::sig::thrsigdivert(&p, sigmask, info, timeout)? as Register;
        Ok(())
    })
}
/* </CODE> */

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
//! The signal system calls' translations (`kernel::sig`: `sigaction(2)`, `sigprocmask(2)`,
//! `sigreturn(2)`, `kill(2)`, `thrkill(2)`, ...).
//!
//! Translation only, as [`crate::sysent`] says: each function reads its system call's
//! arguments through [`crate::scarg`] and makes one kernel call; the table that names it
//! is [`crate::sysent::SYSENT`].

use crate::scarg::{int, ptr, u_int};
use hal::syscall::{Register, Rval, SysArgs, SysResult};

use sysdefs::proc::syscall::{
    SYS___thrsigdivert, SYS_kill, SYS_sigaction, SYS_sigaltstack, SYS_sigpending, SYS_sigprocmask,
    SYS_sigreturn, SYS_sigsuspend, SYS_thrkill,
};

/// 46 = `sigaction(int signum, const struct sigaction *nsa, struct sigaction *osa)`.
pub(crate) fn sys_sigaction(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::sigaction(
        SYS_sigaction as Register,
        int(args[0]),
        ptr(args[1]),
        ptr(args[2]),
        rval,
    )
}

/// 48 = `sigprocmask(int how, sigset_t mask)`: the mask it had in `rval[0]`.
pub(crate) fn sys_sigprocmask(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::sigprocmask(
        SYS_sigprocmask as Register,
        int(args[0]),
        u_int(args[1]),
        rval,
    )
}

/// 52 = `sigpending(void)`: the pending signals in `rval[0]`.
pub(crate) fn sys_sigpending(_args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::sigpending(SYS_sigpending as Register, rval)
}

/// 111 = `sigsuspend(int mask)`.
pub(crate) fn sys_sigsuspend(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::sigsuspend(SYS_sigsuspend as Register, int(args[0]), rval)
}

/// 288 = `sigaltstack(const struct sigaltstack *nss, struct sigaltstack *oss)`.
pub(crate) fn sys_sigaltstack(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::sigaltstack(
        SYS_sigaltstack as Register,
        ptr(args[0]),
        ptr(args[1]),
        rval,
    )
}

/// 103 = `sigreturn(struct sigcontext *sigcntxp)`: `EJUSTRETURN` once the context is restored.
pub(crate) fn sys_sigreturn(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::sigreturn(SYS_sigreturn as Register, ptr(args[0]), rval)
}

/// 122 = `kill(int pid, int signum)`.
pub(crate) fn sys_kill(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::kill(SYS_kill as Register, int(args[0]), int(args[1]), rval)
}

/// 119 = `thrkill(pid_t tid, int signum, void *tcb)`.
pub(crate) fn sys_thrkill(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::thrkill(
        SYS_thrkill as Register,
        int(args[0]),
        int(args[1]),
        ptr(args[2]),
        rval,
    )
}

/// 303 = `__thrsigdivert(sigset_t sigmask, siginfo_t *info, const struct timespec *timeout)`: the
/// signal in `rval[0]`.
pub(crate) fn sys_thrsigdivert(args: &SysArgs, rval: &mut Rval) -> SysResult {
    kernel::api::sig::thrsigdivert(
        SYS___thrsigdivert as Register,
        u_int(args[0]),
        ptr(args[1]),
        ptr(args[2]),
        rval,
    )
}
/* </CODE> */

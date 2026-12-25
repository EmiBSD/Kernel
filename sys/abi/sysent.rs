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
//! The ABI's system call table: one entry per system call number of
//! `<sys/syscall.h>` (`sysdefs::proc::syscall`, the ABI edge), each `Native` (translated into
//! its `kernel::api` function) or `Nosys` (a number no system call has,
//! `kernel::api::nosys`'s), and the dispatcher the machine's handler ([`crate::arch`], which
//! the crate `entry` calls on a system call's trap) runs.
//!
//! Translation only (decision 21; `cargo xtask abi-check`, decision 25): no loop, a
//! `match` only on the number's conversion and on `Some`/`None`, one kernel call per
//! function, no state. Every argument is read out of its register as the C's `SCARG` reads
//! `syscalls.master`'s type, through the function of [`crate::scarg`] named after its family
//! (`int`, `u_int`, `ptr`, `size_t`, `off_t`, `u_long`; N5 close, the abi casts); `abi-check`
//! compares each translation's reads with `syscalls.master`'s line (R7).
//!
//! The translations are in one file per group of the kernel they reach, as `kernel::api`'s
//! functions are: [`crate::proc`] (the processes and the scheduler's calls), [`crate::sig`],
//! [`crate::vm`], [`crate::file`] (pipe(2) and the descriptors), [`crate::event`],
//! [`crate::time`], [`crate::base`] (sysctl(2), sendsyslog(2), reboot(2), getentropy(2)),
//! [`crate::fs`] (the VFS and nfssvc(2)) and [`crate::net`] (the sockets).
//!
//! ## Redesign
//! - N2.4 to N9.9: every entry was `Legacy` first, answered by the row of LZ's `sysent[]` that
//!   `bsd` held; a subsystem that moved into `kernel` flipped its entries to `Native`. With
//!   the last thirteen (the signals', `__thrsleep(2)` and `__thrwakeup(2)`, `sched_yield(2)`,
//!   `sysarch(2)`, `profil(2)`) N9.9 ends it: what is not `Native` is `Nosys`, which the
//!   kernel answers through the same prologue as every call (`SIGSYS`, `ENOSYS`), as the C's
//!   `sys_nosys` entries.
//! - Decision 52 (N7): `abi` calls `kernel::api` directly, where a table of function pointers
//!   the boot glue filled (`hal::api::KernelApi`) stood between; since decision 56 it registers
//!   nothing (`entry` calls its handler).

use crate::base::{sys_getentropy, sys_reboot, sys_sendsyslog, sys_sysctl};
use crate::event::{
    sys_kevent, sys_kqueue, sys_kqueue1, sys_poll, sys_ppoll, sys_pselect, sys_select,
};
use crate::file::{
    sys_close, sys_closefrom, sys_dup, sys_dup2, sys_dup3, sys_fcntl, sys_flock, sys_fpathconf,
    sys_fstat, sys_getdtablecount, sys_ioctl, sys_pipe, sys_pipe2, sys_pread, sys_preadv,
    sys_pwrite, sys_pwritev, sys_read, sys_readv, sys_utrace, sys_write, sys_writev,
};
use crate::fs::{
    sys_access, sys_chdir, sys_chflags, sys_chflagsat, sys_chmod, sys_chown, sys_chroot,
    sys_faccessat, sys_fchdir, sys_fchflags, sys_fchmod, sys_fchmodat, sys_fchown, sys_fchownat,
    sys_fhopen, sys_fhstat, sys_fhstatfs, sys_fstatat, sys_fstatfs, sys_fsync, sys_ftruncate,
    sys_futimens, sys_futimes, sys_getcwd, sys_getdents, sys_getfh, sys_getfsstat, sys_lchown,
    sys_link, sys_linkat, sys_lseek, sys_lstat, sys_mkdir, sys_mkdirat, sys_mkfifo, sys_mkfifoat,
    sys_mknod, sys_mknodat, sys_mount, sys_nfssvc, sys_open, sys_openat, sys_pathconf,
    sys_pathconfat, sys_pledge_open, sys_quotactl, sys_readlink, sys_readlinkat, sys_realpath,
    sys_rename, sys_renameat, sys_revoke, sys_rmdir, sys_stat, sys_statfs, sys_symlink,
    sys_symlinkat, sys_sync, sys_truncate, sys_umask, sys_unlink, sys_unlinkat, sys_unmount,
    sys_unveil, sys_utimensat, sys_utimes,
};
use crate::net::{
    sys_accept, sys_accept4, sys_bind, sys_connect, sys_getpeername, sys_getsockname,
    sys_getsockopt, sys_listen, sys_recvfrom, sys_recvmmsg, sys_recvmsg, sys_sendmmsg, sys_sendmsg,
    sys_sendto, sys_setsockopt, sys_shutdown, sys_socket, sys_socketpair, sys_ypconnect,
};
use crate::proc::{
    sys_acct, sys_execve, sys_exit, sys_fork, sys_futex, sys_get_tcb, sys_getegid, sys_geteuid,
    sys_getgid, sys_getgroups, sys_getlogin_r, sys_getpgid, sys_getpgrp, sys_getpid, sys_getppid,
    sys_getpriority, sys_getresgid, sys_getresuid, sys_getrlimit, sys_getrtable, sys_getrusage,
    sys_getsid, sys_getthrid, sys_getthrname, sys_getuid, sys_issetugid, sys_pledge,
    sys_sched_yield, sys_set_tcb, sys_setegid, sys_seteuid, sys_setgid, sys_setgroups,
    sys_setlogin, sys_setpgid, sys_setpriority, sys_setregid, sys_setresgid, sys_setresuid,
    sys_setreuid, sys_setrlimit, sys_setrtable, sys_setsid, sys_setthrname, sys_setuid,
    sys_sysarch, sys_tfork, sys_threxit, sys_thrsleep, sys_thrwakeup, sys_vfork, sys_wait4,
    sys_waitid,
};
use crate::sig::{
    sys_kill, sys_sigaction, sys_sigaltstack, sys_sigpending, sys_sigprocmask, sys_sigreturn,
    sys_sigsuspend, sys_thrkill, sys_thrsigdivert,
};
use crate::time::{
    sys_adjfreq, sys_adjtime, sys_clock_getres, sys_clock_gettime, sys_clock_settime,
    sys_getitimer, sys_gettimeofday, sys_nanosleep, sys_profil, sys_setitimer, sys_settimeofday,
};
use crate::vm::{
    sys_kbind, sys_madvise, sys_mimmutable, sys_minherit, sys_mlock, sys_mlockall, sys_mmap,
    sys_mprotect, sys_mquery, sys_msync, sys_munlock, sys_munlockall, sys_munmap, sys_obreak,
    sys_pinsyscalls,
};
use hal::syscall::{Register, Rval, SysArgs, SysResult};

use sysdefs::proc::syscall::{
    SYS___get_tcb, SYS___set_tcb, SYS___tfork, SYS___threxit, SYS_MAXSYSCALL, SYS_acct, SYS_break,
    SYS_close, SYS_closefrom, SYS_dup, SYS_dup2, SYS_dup3, SYS_execve, SYS_exit, SYS_fcntl,
    SYS_flock, SYS_fork, SYS_fpathconf, SYS_fstat, SYS_futex, SYS_getdtablecount, SYS_getegid,
    SYS_getentropy, SYS_geteuid, SYS_getgid, SYS_getgroups, SYS_getlogin_r, SYS_getpgid,
    SYS_getpgrp, SYS_getpid, SYS_getppid, SYS_getpriority, SYS_getresgid, SYS_getresuid,
    SYS_getrlimit, SYS_getrtable, SYS_getrusage, SYS_getsid, SYS_getthrid, SYS_getthrname,
    SYS_getuid, SYS_ioctl, SYS_issetugid, SYS_kbind, SYS_kevent, SYS_kqueue, SYS_kqueue1,
    SYS_madvise, SYS_mimmutable, SYS_minherit, SYS_mlock, SYS_mlockall, SYS_mmap, SYS_mprotect,
    SYS_mquery, SYS_msync, SYS_munlock, SYS_munlockall, SYS_munmap, SYS_nfssvc, SYS_pinsyscalls,
    SYS_pipe, SYS_pipe2, SYS_pledge, SYS_poll, SYS_ppoll, SYS_pread, SYS_preadv, SYS_pselect,
    SYS_pwrite, SYS_pwritev, SYS_read, SYS_readv, SYS_select, SYS_sendsyslog, SYS_setegid,
    SYS_seteuid, SYS_setgid, SYS_setgroups, SYS_setlogin, SYS_setpgid, SYS_setpriority,
    SYS_setregid, SYS_setresgid, SYS_setresuid, SYS_setreuid, SYS_setrlimit, SYS_setrtable,
    SYS_setsid, SYS_setthrname, SYS_setuid, SYS_sigreturn, SYS_sysctl, SYS_utrace, SYS_vfork,
    SYS_wait4, SYS_waitid, SYS_write, SYS_writev,
};
use sysdefs::proc::syscall::{
    SYS___getcwd, SYS___pledge_open, SYS___realpath, SYS_access, SYS_chdir, SYS_chflags,
    SYS_chflagsat, SYS_chmod, SYS_chown, SYS_chroot, SYS_faccessat, SYS_fchdir, SYS_fchflags,
    SYS_fchmod, SYS_fchmodat, SYS_fchown, SYS_fchownat, SYS_fhopen, SYS_fhstat, SYS_fhstatfs,
    SYS_fstatat, SYS_fstatfs, SYS_fsync, SYS_ftruncate, SYS_futimens, SYS_futimes, SYS_getdents,
    SYS_getfh, SYS_getfsstat, SYS_lchown, SYS_link, SYS_linkat, SYS_lseek, SYS_lstat, SYS_mkdir,
    SYS_mkdirat, SYS_mkfifo, SYS_mkfifoat, SYS_mknod, SYS_mknodat, SYS_mount, SYS_open, SYS_openat,
    SYS_pathconf, SYS_pathconfat, SYS_quotactl, SYS_readlink, SYS_readlinkat, SYS_rename,
    SYS_renameat, SYS_revoke, SYS_rmdir, SYS_stat, SYS_statfs, SYS_symlink, SYS_symlinkat,
    SYS_sync, SYS_truncate, SYS_umask, SYS_unlink, SYS_unlinkat, SYS_unmount, SYS_unveil,
    SYS_utimensat, SYS_utimes,
};
use sysdefs::proc::syscall::{
    SYS_accept, SYS_accept4, SYS_bind, SYS_connect, SYS_getpeername, SYS_getsockname,
    SYS_getsockopt, SYS_listen, SYS_recvfrom, SYS_recvmmsg, SYS_recvmsg, SYS_sendmmsg, SYS_sendmsg,
    SYS_sendto, SYS_setsockopt, SYS_shutdown, SYS_socket, SYS_socketpair, SYS_ypconnect,
};
use sysdefs::proc::syscall::{
    SYS_adjfreq, SYS_adjtime, SYS_clock_getres, SYS_clock_gettime, SYS_clock_settime,
    SYS_getitimer, SYS_gettimeofday, SYS_nanosleep, SYS_reboot, SYS_setitimer, SYS_settimeofday,
};

use sysdefs::proc::syscall::{
    SYS___thrsigdivert, SYS___thrsleep, SYS___thrwakeup, SYS_kill, SYS_profil, SYS_sched_yield,
    SYS_sigaction, SYS_sigaltstack, SYS_sigpending, SYS_sigprocmask, SYS_sigsuspend, SYS_sysarch,
    SYS_thrkill,
};

/// A `Native` entry: the translation of one system call into its `kernel` entry point.
pub type NativeFn = fn(&SysArgs, &mut Rval) -> SysResult;

/// One entry of the table.
#[derive(Clone, Copy)]
pub enum Sysent {
    /// Translated here into the kernel crate.
    Native(NativeFn),
    /// No system call has the number (`sys_nosys`): obsolete, unimplemented or not ported.
    Nosys,
}

/// How many entries of [`SYSENT`] are `Native` (a test counts them).
pub const NATIVE: u32 = 206;

/// What the ABI's table holds, for the boot line the image's boot glue prints
/// (`abi: N syscalls, M native`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// Entries in the system call table (`SYS_MAXSYSCALL`).
    pub syscalls: u32,
    /// How many of them are system calls (`Native`); no system call has the others.
    pub native: u32,
}

/// What the ABI's table holds ([`Info`]).
#[expect(
    clippy::cast_possible_truncation,
    reason = "SYS_MAXSYSCALL is 331; the compile-time check at the end of the code holds it within u32"
)]
pub const INFO: Info = Info {
    syscalls: SYS_MAXSYSCALL as u32,
    native: NATIVE,
};

/// `sysent[]`: the entry of every system call number below `SYS_MAXSYSCALL`.
pub static SYSENT: [Sysent; SYS_MAXSYSCALL] = {
    let mut table = [Sysent::Nosys; SYS_MAXSYSCALL];
    table[SYS_pipe2 as usize] = Sysent::Native(sys_pipe2);
    table[SYS_pipe as usize] = Sysent::Native(sys_pipe);
    table[SYS_break as usize] = Sysent::Native(sys_obreak);
    table[SYS_mmap as usize] = Sysent::Native(sys_mmap);
    table[SYS_munmap as usize] = Sysent::Native(sys_munmap);
    table[SYS_mprotect as usize] = Sysent::Native(sys_mprotect);
    table[SYS_madvise as usize] = Sysent::Native(sys_madvise);
    table[SYS_mquery as usize] = Sysent::Native(sys_mquery);
    table[SYS_kbind as usize] = Sysent::Native(sys_kbind);
    table[SYS_pinsyscalls as usize] = Sysent::Native(sys_pinsyscalls);
    table[SYS_mimmutable as usize] = Sysent::Native(sys_mimmutable);
    table[SYS_mlock as usize] = Sysent::Native(sys_mlock);
    table[SYS_munlock as usize] = Sysent::Native(sys_munlock);
    table[SYS_minherit as usize] = Sysent::Native(sys_minherit);
    table[SYS_msync as usize] = Sysent::Native(sys_msync);
    table[SYS_mlockall as usize] = Sysent::Native(sys_mlockall);
    table[SYS_munlockall as usize] = Sysent::Native(sys_munlockall);
    table[SYS_read as usize] = Sysent::Native(sys_read);
    table[SYS_write as usize] = Sysent::Native(sys_write);
    table[SYS_close as usize] = Sysent::Native(sys_close);
    table[SYS_getdtablecount as usize] = Sysent::Native(sys_getdtablecount);
    table[SYS_dup as usize] = Sysent::Native(sys_dup);
    table[SYS_fstat as usize] = Sysent::Native(sys_fstat);
    table[SYS_ioctl as usize] = Sysent::Native(sys_ioctl);
    table[SYS_dup2 as usize] = Sysent::Native(sys_dup2);
    table[SYS_fcntl as usize] = Sysent::Native(sys_fcntl);
    table[SYS_dup3 as usize] = Sysent::Native(sys_dup3);
    table[SYS_readv as usize] = Sysent::Native(sys_readv);
    table[SYS_writev as usize] = Sysent::Native(sys_writev);
    table[SYS_flock as usize] = Sysent::Native(sys_flock);
    table[SYS_pread as usize] = Sysent::Native(sys_pread);
    table[SYS_pwrite as usize] = Sysent::Native(sys_pwrite);
    table[SYS_preadv as usize] = Sysent::Native(sys_preadv);
    table[SYS_pwritev as usize] = Sysent::Native(sys_pwritev);
    table[SYS_fpathconf as usize] = Sysent::Native(sys_fpathconf);
    table[SYS_utrace as usize] = Sysent::Native(sys_utrace);
    table[SYS_closefrom as usize] = Sysent::Native(sys_closefrom);
    table[SYS_select as usize] = Sysent::Native(sys_select);
    table[SYS_kevent as usize] = Sysent::Native(sys_kevent);
    table[SYS_ppoll as usize] = Sysent::Native(sys_ppoll);
    table[SYS_pselect as usize] = Sysent::Native(sys_pselect);
    table[SYS_poll as usize] = Sysent::Native(sys_poll);
    table[SYS_kqueue as usize] = Sysent::Native(sys_kqueue);
    table[SYS_kqueue1 as usize] = Sysent::Native(sys_kqueue1);
    table[SYS_getentropy as usize] = Sysent::Native(sys_getentropy);
    table[SYS_sendsyslog as usize] = Sysent::Native(sys_sendsyslog);
    table[SYS_futex as usize] = Sysent::Native(sys_futex);
    table[SYS_fork as usize] = Sysent::Native(sys_fork);
    table[SYS_vfork as usize] = Sysent::Native(sys_vfork);
    table[SYS___tfork as usize] = Sysent::Native(sys_tfork);
    table[SYS_exit as usize] = Sysent::Native(sys_exit);
    table[SYS_execve as usize] = Sysent::Native(sys_execve);
    table[SYS___threxit as usize] = Sysent::Native(sys_threxit);
    table[SYS_wait4 as usize] = Sysent::Native(sys_wait4);
    table[SYS_waitid as usize] = Sysent::Native(sys_waitid);
    table[SYS_getrusage as usize] = Sysent::Native(sys_getrusage);
    table[SYS_getrlimit as usize] = Sysent::Native(sys_getrlimit);
    table[SYS_setrlimit as usize] = Sysent::Native(sys_setrlimit);
    table[SYS_getpriority as usize] = Sysent::Native(sys_getpriority);
    table[SYS_setpriority as usize] = Sysent::Native(sys_setpriority);
    table[SYS_acct as usize] = Sysent::Native(sys_acct);
    table[SYS_getpid as usize] = Sysent::Native(sys_getpid);
    table[SYS_getppid as usize] = Sysent::Native(sys_getppid);
    table[SYS_getuid as usize] = Sysent::Native(sys_getuid);
    table[SYS_geteuid as usize] = Sysent::Native(sys_geteuid);
    table[SYS_getgid as usize] = Sysent::Native(sys_getgid);
    table[SYS_getegid as usize] = Sysent::Native(sys_getegid);
    table[SYS_getgroups as usize] = Sysent::Native(sys_getgroups);
    table[SYS_setgroups as usize] = Sysent::Native(sys_setgroups);
    table[SYS_getpgrp as usize] = Sysent::Native(sys_getpgrp);
    table[SYS_getpgid as usize] = Sysent::Native(sys_getpgid);
    table[SYS_getsid as usize] = Sysent::Native(sys_getsid);
    table[SYS_setpgid as usize] = Sysent::Native(sys_setpgid);
    table[SYS_setsid as usize] = Sysent::Native(sys_setsid);
    table[SYS_setuid as usize] = Sysent::Native(sys_setuid);
    table[SYS_seteuid as usize] = Sysent::Native(sys_seteuid);
    table[SYS_setgid as usize] = Sysent::Native(sys_setgid);
    table[SYS_setegid as usize] = Sysent::Native(sys_setegid);
    table[SYS_setreuid as usize] = Sysent::Native(sys_setreuid);
    table[SYS_setregid as usize] = Sysent::Native(sys_setregid);
    table[SYS_setresuid as usize] = Sysent::Native(sys_setresuid);
    table[SYS_setresgid as usize] = Sysent::Native(sys_setresgid);
    table[SYS_getresuid as usize] = Sysent::Native(sys_getresuid);
    table[SYS_getresgid as usize] = Sysent::Native(sys_getresgid);
    table[SYS_issetugid as usize] = Sysent::Native(sys_issetugid);
    table[SYS_getlogin_r as usize] = Sysent::Native(sys_getlogin_r);
    table[SYS_setlogin as usize] = Sysent::Native(sys_setlogin);
    table[SYS_pledge as usize] = Sysent::Native(sys_pledge);
    table[SYS___set_tcb as usize] = Sysent::Native(sys_set_tcb);
    table[SYS___get_tcb as usize] = Sysent::Native(sys_get_tcb);
    table[SYS_getthrid as usize] = Sysent::Native(sys_getthrid);
    table[SYS_getthrname as usize] = Sysent::Native(sys_getthrname);
    table[SYS_setthrname as usize] = Sysent::Native(sys_setthrname);
    table[SYS_getrtable as usize] = Sysent::Native(sys_getrtable);
    table[SYS_setrtable as usize] = Sysent::Native(sys_setrtable);
    table[SYS_sysctl as usize] = Sysent::Native(sys_sysctl);
    table[SYS_clock_gettime as usize] = Sysent::Native(sys_clock_gettime);
    table[SYS_clock_settime as usize] = Sysent::Native(sys_clock_settime);
    table[SYS_clock_getres as usize] = Sysent::Native(sys_clock_getres);
    table[SYS_nanosleep as usize] = Sysent::Native(sys_nanosleep);
    table[SYS_gettimeofday as usize] = Sysent::Native(sys_gettimeofday);
    table[SYS_settimeofday as usize] = Sysent::Native(sys_settimeofday);
    table[SYS_adjfreq as usize] = Sysent::Native(sys_adjfreq);
    table[SYS_adjtime as usize] = Sysent::Native(sys_adjtime);
    table[SYS_getitimer as usize] = Sysent::Native(sys_getitimer);
    table[SYS_setitimer as usize] = Sysent::Native(sys_setitimer);
    table[SYS_reboot as usize] = Sysent::Native(sys_reboot);
    table[SYS_sigreturn as usize] = Sysent::Native(sys_sigreturn);
    table[SYS_open as usize] = Sysent::Native(sys_open);
    table[SYS_link as usize] = Sysent::Native(sys_link);
    table[SYS_unlink as usize] = Sysent::Native(sys_unlink);
    table[SYS_chdir as usize] = Sysent::Native(sys_chdir);
    table[SYS_fchdir as usize] = Sysent::Native(sys_fchdir);
    table[SYS_mknod as usize] = Sysent::Native(sys_mknod);
    table[SYS_chmod as usize] = Sysent::Native(sys_chmod);
    table[SYS_chown as usize] = Sysent::Native(sys_chown);
    table[SYS_mount as usize] = Sysent::Native(sys_mount);
    table[SYS_unmount as usize] = Sysent::Native(sys_unmount);
    table[SYS_access as usize] = Sysent::Native(sys_access);
    table[SYS_chflags as usize] = Sysent::Native(sys_chflags);
    table[SYS_fchflags as usize] = Sysent::Native(sys_fchflags);
    table[SYS_sync as usize] = Sysent::Native(sys_sync);
    table[SYS_stat as usize] = Sysent::Native(sys_stat);
    table[SYS_lstat as usize] = Sysent::Native(sys_lstat);
    table[SYS_fstatat as usize] = Sysent::Native(sys_fstatat);
    table[SYS_revoke as usize] = Sysent::Native(sys_revoke);
    table[SYS_symlink as usize] = Sysent::Native(sys_symlink);
    table[SYS_readlink as usize] = Sysent::Native(sys_readlink);
    table[SYS_umask as usize] = Sysent::Native(sys_umask);
    table[SYS_chroot as usize] = Sysent::Native(sys_chroot);
    table[SYS_getfsstat as usize] = Sysent::Native(sys_getfsstat);
    table[SYS_statfs as usize] = Sysent::Native(sys_statfs);
    table[SYS_fstatfs as usize] = Sysent::Native(sys_fstatfs);
    table[SYS_fhstatfs as usize] = Sysent::Native(sys_fhstatfs);
    table[SYS_utimes as usize] = Sysent::Native(sys_utimes);
    table[SYS_futimes as usize] = Sysent::Native(sys_futimes);
    table[SYS_utimensat as usize] = Sysent::Native(sys_utimensat);
    table[SYS_futimens as usize] = Sysent::Native(sys_futimens);
    table[SYS_fsync as usize] = Sysent::Native(sys_fsync);
    table[SYS_getdents as usize] = Sysent::Native(sys_getdents);
    table[SYS_chflagsat as usize] = Sysent::Native(sys_chflagsat);
    table[SYS_unveil as usize] = Sysent::Native(sys_unveil);
    table[SYS___realpath as usize] = Sysent::Native(sys_realpath);
    table[SYS_fchown as usize] = Sysent::Native(sys_fchown);
    table[SYS_fchmod as usize] = Sysent::Native(sys_fchmod);
    table[SYS___pledge_open as usize] = Sysent::Native(sys_pledge_open);
    table[SYS_rename as usize] = Sysent::Native(sys_rename);
    table[SYS_mkfifo as usize] = Sysent::Native(sys_mkfifo);
    table[SYS_mkdir as usize] = Sysent::Native(sys_mkdir);
    table[SYS_rmdir as usize] = Sysent::Native(sys_rmdir);
    table[SYS_quotactl as usize] = Sysent::Native(sys_quotactl);
    table[SYS_getfh as usize] = Sysent::Native(sys_getfh);
    table[SYS_lseek as usize] = Sysent::Native(sys_lseek);
    table[SYS_truncate as usize] = Sysent::Native(sys_truncate);
    table[SYS_ftruncate as usize] = Sysent::Native(sys_ftruncate);
    table[SYS_pathconfat as usize] = Sysent::Native(sys_pathconfat);
    table[SYS_pathconf as usize] = Sysent::Native(sys_pathconf);
    table[SYS_lchown as usize] = Sysent::Native(sys_lchown);
    table[SYS_fhopen as usize] = Sysent::Native(sys_fhopen);
    table[SYS_fhstat as usize] = Sysent::Native(sys_fhstat);
    table[SYS___getcwd as usize] = Sysent::Native(sys_getcwd);
    table[SYS_faccessat as usize] = Sysent::Native(sys_faccessat);
    table[SYS_fchmodat as usize] = Sysent::Native(sys_fchmodat);
    table[SYS_fchownat as usize] = Sysent::Native(sys_fchownat);
    table[SYS_linkat as usize] = Sysent::Native(sys_linkat);
    table[SYS_mkdirat as usize] = Sysent::Native(sys_mkdirat);
    table[SYS_mkfifoat as usize] = Sysent::Native(sys_mkfifoat);
    table[SYS_mknodat as usize] = Sysent::Native(sys_mknodat);
    table[SYS_openat as usize] = Sysent::Native(sys_openat);
    table[SYS_readlinkat as usize] = Sysent::Native(sys_readlinkat);
    table[SYS_renameat as usize] = Sysent::Native(sys_renameat);
    table[SYS_symlinkat as usize] = Sysent::Native(sys_symlinkat);
    table[SYS_unlinkat as usize] = Sysent::Native(sys_unlinkat);
    table[SYS_recvmsg as usize] = Sysent::Native(sys_recvmsg);
    table[SYS_sendmsg as usize] = Sysent::Native(sys_sendmsg);
    table[SYS_recvfrom as usize] = Sysent::Native(sys_recvfrom);
    table[SYS_accept as usize] = Sysent::Native(sys_accept);
    table[SYS_getpeername as usize] = Sysent::Native(sys_getpeername);
    table[SYS_getsockname as usize] = Sysent::Native(sys_getsockname);
    table[SYS_accept4 as usize] = Sysent::Native(sys_accept4);
    table[SYS_socket as usize] = Sysent::Native(sys_socket);
    table[SYS_connect as usize] = Sysent::Native(sys_connect);
    table[SYS_bind as usize] = Sysent::Native(sys_bind);
    table[SYS_setsockopt as usize] = Sysent::Native(sys_setsockopt);
    table[SYS_listen as usize] = Sysent::Native(sys_listen);
    table[SYS_recvmmsg as usize] = Sysent::Native(sys_recvmmsg);
    table[SYS_sendmmsg as usize] = Sysent::Native(sys_sendmmsg);
    table[SYS_getsockopt as usize] = Sysent::Native(sys_getsockopt);
    table[SYS_sendto as usize] = Sysent::Native(sys_sendto);
    table[SYS_shutdown as usize] = Sysent::Native(sys_shutdown);
    table[SYS_socketpair as usize] = Sysent::Native(sys_socketpair);
    table[SYS_ypconnect as usize] = Sysent::Native(sys_ypconnect);
    table[SYS_nfssvc as usize] = Sysent::Native(sys_nfssvc);
    table[SYS_sigaction as usize] = Sysent::Native(sys_sigaction);
    table[SYS_sigprocmask as usize] = Sysent::Native(sys_sigprocmask);
    table[SYS_sigpending as usize] = Sysent::Native(sys_sigpending);
    table[SYS___thrsleep as usize] = Sysent::Native(sys_thrsleep);
    table[SYS_sigsuspend as usize] = Sysent::Native(sys_sigsuspend);
    table[SYS_thrkill as usize] = Sysent::Native(sys_thrkill);
    table[SYS_kill as usize] = Sysent::Native(sys_kill);
    table[SYS_sysarch as usize] = Sysent::Native(sys_sysarch);
    table[SYS_profil as usize] = Sysent::Native(sys_profil);
    table[SYS_sigaltstack as usize] = Sysent::Native(sys_sigaltstack);
    table[SYS_sched_yield as usize] = Sysent::Native(sys_sched_yield);
    table[SYS___thrwakeup as usize] = Sysent::Native(sys_thrwakeup);
    table[SYS___thrsigdivert as usize] = Sysent::Native(sys_thrsigdivert);
    table
};

/// The dispatcher over a table: a `Native` entry is called, a `Nosys` one or a number with no
/// entry goes to `kernel::api::nosys` unchanged, which tells the two apart. The machine's
/// handler ([`crate::arch`]) runs it over [`SYSENT`] with the number and arguments it read
/// from the trap's registers.
pub fn dispatch(table: &[Sysent], nr: Register, args: &SysArgs, rval: &mut Rval) -> SysResult {
    match entry(table, nr) {
        Some(Sysent::Native(f)) => f(args, rval),
        Some(Sysent::Nosys) | None => kernel::api::nosys(nr, rval),
    }
}

/// The entry of number `nr`, if the table has one (a negative number has none).
fn entry(table: &[Sysent], nr: Register) -> Option<&Sysent> {
    match usize::try_from(nr) {
        Ok(i) => table.get(i),
        Err(_) => None,
    }
}

// `INFO` narrows the table's size to `Info::syscalls`'s `u32`: it fits.
const _: () = assert!(SYS_MAXSYSCALL <= u32::MAX as usize);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "the tests count system call numbers in an i32"
)]
mod tests {
    use super::*;
    use hal::arch::current::param::PAGE_SIZE;
    use kernel::kern::Kern;
    use kernel::testutil::{OnStack, on_stack, pc_of};
    use sysdefs::base::errno::Errno;
    use sysdefs::proc::syscall::SYS_getpid;

    /// `ENOSYS`, the answer of a number no system call has.
    const ENOSYS: SysResult = Err(Errno::ENOSYS.as_i32());

    /// [`dispatch`] over [`SYSENT`], what the machine's handler runs: the result and the
    /// return registers, which start as `-7`.
    fn syscall(nr: i32) -> (SysResult, Rval) {
        let mut rval = [-7; 2];
        let args = [1, 2, 3, 4, 5, 6];
        (dispatch(&SYSENT, nr as Register, &args, &mut rval), rval)
    }

    /// The running thread: one of the kernel's own, in process `pid`, whose libc makes the
    /// calls `calls` ([`on_stack`]).
    fn thread(pid: i32, calls: &[i32]) -> OnStack<Kern> {
        on_stack::<Kern>(pid, calls, |p, vm| {
            hal::cpu::thread::set_current_static(Some(p));
            p.set_vmspace(Some(vm));
        })
    }

    /// A `Native` entry of a test table.
    fn native(args: &SysArgs, rval: &mut Rval) -> SysResult {
        rval[0] = args[0] + args[1];
        rval[1] = -1;
        Ok(())
    }

    #[test]
    fn every_number_has_an_entry() {
        assert_eq!(SYSENT.len(), SYS_MAXSYSCALL);
        assert_eq!(INFO.syscalls as usize, SYS_MAXSYSCALL);
    }

    #[test]
    fn native_counts_the_native_entries() {
        let n = SYSENT
            .iter()
            .filter(|e| matches!(e, Sysent::Native(_)))
            .count();
        assert_eq!(n, NATIVE as usize);
        assert_eq!(INFO.native, NATIVE);
    }

    /// Every `SYS_*` number of `<sys/syscall.h>` (the generated file, read as text) is a
    /// `Native` entry of the table, no two names share a number, and no other entry is one.
    #[test]
    fn the_numbers_are_sys_syscall_h() {
        let src = include_str!("../lib/sysdefs/proc/syscall.rs");
        let mut seen = std::collections::BTreeMap::new();
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("pub const SYS_") else {
                continue;
            };
            let Some((name, value)) = rest.split_once(": i32 = ") else {
                continue;
            };
            let n: usize = value.trim_end_matches(';').parse().unwrap();
            assert!(n < SYSENT.len(), "SYS_{name} = {n} has no entry");
            assert!(n > 0, "SYS_{name} = {n}: the traps refuse 0");
            assert_eq!(seen.insert(n, name), None, "SYS_{name} reuses {n}");
        }
        assert_eq!(seen.get(&4), Some(&"write"));
        assert_eq!(seen.get(&1), Some(&"exit"));
        // swapctl(2) is in the header and not ported.
        assert_eq!(seen.remove(&193), Some("swapctl"));
        for (n, e) in SYSENT.iter().enumerate() {
            let is_native = matches!(e, Sysent::Native(_));
            assert_eq!(is_native, seen.contains_key(&n), "SYS {n}");
        }
    }

    #[test]
    fn a_native_entry_reaches_its_function() {
        let table = [Sysent::Nosys, Sysent::Native(native), Sysent::Nosys];
        let mut rval = [0; 2];
        assert_eq!(dispatch(&table, 1, &[2, 3, 0, 0, 0, 0], &mut rval), Ok(()));
        assert_eq!(rval, [5, -1]);
    }

    /// A number outside the table is `ENOSYS` and nothing else: no thread runs here, so the
    /// prologue would `panic(9)`.
    #[test]
    fn a_number_outside_the_table_is_enosys() {
        for nr in [0, -1, i32::MIN, SYS_MAXSYSCALL as i32, 100_000] {
            assert_eq!(syscall(nr), (ENOSYS, [-7; 2]), "{nr}");
        }
    }

    /// Every entry reaches the prologue of the call of its own number: from a stack that is
    /// not `MAP_STACK` each answers `EPERM` before its body, where a translation that passed
    /// another number, or a `kernel::api` function of another call, would be `ENOSYS`.
    #[test]
    fn every_entry_enters_the_kernel_under_its_own_number() {
        let w = thread(4401, &[]);
        for nr in 1..SYS_MAXSYSCALL as i32 {
            hal::cpu::trap::set_user_regs(pc_of(nr), w.plain + 2 * PAGE_SIZE);
            assert_eq!(syscall(nr).0, Err(Errno::EPERM.as_i32()), "SYS {nr}");
            // The SIGSEGV that comes with it was caught: the handler's return unblocks it.
            w.p.p_sigmask.set(0);
        }
    }

    /// A system call from the program to its return registers, over the kernel's own thread:
    /// `getpid(2)`; and the pin check before it, `ENOSYS` from another place.
    #[test]
    fn a_call_answers_in_its_return_registers() {
        let w = thread(4402, &[SYS_getpid]);
        w.enters(SYS_getpid);
        assert_eq!(syscall(SYS_getpid), (Ok(()), [4402, -7]));
        hal::cpu::trap::set_user_regs(pc_of(SYS_getpid) + 4, w.stk + 2 * PAGE_SIZE);
        assert_eq!(syscall(SYS_getpid), (ENOSYS, [-7; 2]));
    }

    /// A number no system call has, called from where libc says it is: `SIGSYS` pending and
    /// `ENOSYS`, the kernel lock given back.
    #[test]
    fn an_absent_number_signals_the_thread() {
        const PTRACE: i32 = 26;
        let w = thread(4403, &[PTRACE]);
        w.enters(PTRACE);
        assert_eq!(syscall(PTRACE), (ENOSYS, [-7; 2]));
        let sigsys = 1 << (sysdefs::sig::signal::SIGSYS - 1);
        let pending = w.p.p_siglist.load(core::sync::atomic::Ordering::Relaxed);
        assert_eq!(pending & sigsys, sigsys);
        assert!(!hal::sync::klock::kernel_lock_held());
    }
}
/* </TESTS> */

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
//! The process system calls (`kernel::proc`: fork, exec, exit, wait, the limits, the ids and
//! credentials, accounting, the TCB, the thread names, pledge(2), sysarch(2), the routing table)
//! and the scheduler's (`kernel::sched`: futex(2), `__thrsleep(2)`, `__thrwakeup(2)`,
//! sched_yield(2)).
//!
//! One function per system call, `abi`'s door into the kernel (decision 52): each takes the
//! system call's number and its arguments, typed as `syscalls.master` declares them and in its
//! order, and runs the kernel's own function through the prologue of every system call
//! ([`super`]'s `run`).

use hal::syscall::{Register, Rval, SysResult};
use hal::user::UserPtr;

use sysdefs::proc::syscall::{
    SYS___get_tcb, SYS___set_tcb, SYS___tfork, SYS___threxit, SYS___thrsleep, SYS___thrwakeup,
    SYS_acct, SYS_execve, SYS_exit, SYS_fork, SYS_futex, SYS_getegid, SYS_geteuid, SYS_getgid,
    SYS_getgroups, SYS_getlogin_r, SYS_getpgid, SYS_getpgrp, SYS_getpid, SYS_getppid,
    SYS_getpriority, SYS_getresgid, SYS_getresuid, SYS_getrlimit, SYS_getrtable, SYS_getrusage,
    SYS_getsid, SYS_getthrid, SYS_getthrname, SYS_getuid, SYS_issetugid, SYS_pledge,
    SYS_sched_yield, SYS_setegid, SYS_seteuid, SYS_setgid, SYS_setgroups, SYS_setlogin,
    SYS_setpgid, SYS_setpriority, SYS_setregid, SYS_setresgid, SYS_setresuid, SYS_setreuid,
    SYS_setrlimit, SYS_setrtable, SYS_setsid, SYS_setthrname, SYS_setuid, SYS_sysarch, SYS_vfork,
    SYS_wait4, SYS_waitid,
};

use super::run;

/// `fork(void)`.
pub fn fork(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_fork, rval, |p, rv| {
        rv[0] = crate::proc::fork::sys_fork(p)? as Register;
        Ok(())
    })
}

/// `vfork(void)`.
pub fn vfork(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_vfork, rval, |p, rv| {
        rv[0] = crate::proc::fork::sys_vfork(p)? as Register;
        Ok(())
    })
}

/// `__tfork(const struct __tfork *param, size_t psize)`.
pub fn tfork(nr: Register, param: usize, psize: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS___tfork, rval, |p, rv| {
        rv[0] = crate::proc::fork::sys___tfork(p, param, psize)? as Register;
        Ok(())
    })
}

/// `execve(const char *path, char *const *argp, char *const *envp)`: `EJUSTRETURN` once the
/// new program's registers are set (N8.9b).
pub fn execve(nr: Register, path: usize, argp: usize, envp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_execve, rval, |p, _| {
        crate::proc::exec::sys_execve(
            &p,
            UserPtr::new(path),
            UserPtr::new(argp),
            UserPtr::new(envp),
        )
    })
}

/// `exit(int rval)`.
pub fn exit(nr: Register, rval: i32, retval: &mut Rval) -> SysResult {
    run(nr, SYS_exit, retval, |p, _| {
        crate::proc::exit::sys_exit(&p, rval)
    })
}

/// `__threxit(pid_t *notdead)`.
pub fn threxit(nr: Register, notdead: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS___threxit, rval, |p, _| {
        crate::proc::exit::sys___threxit(&p, UserPtr::new(notdead))
    })
}

/// `wait4(pid_t pid, int *status, int options, struct rusage *rusage)`.
pub fn wait4(
    nr: Register,
    pid: i32,
    status: usize,
    options: i32,
    rusage: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_wait4, rval, |p, rv| {
        rv[0] = crate::proc::exit::sys_wait4(
            &p,
            pid,
            UserPtr::new(status),
            options,
            UserPtr::new(rusage),
        )? as Register;
        Ok(())
    })
}

/// `waitid(int idtype, id_t id, siginfo_t *info, int options)`.
pub fn waitid(
    nr: Register,
    idtype: i32,
    id: u32,
    info: usize,
    options: i32,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_waitid, rval, |p, rv| {
        crate::proc::exit::sys_waitid(&p, idtype, i64::from(id), UserPtr::new(info), options)?;
        rv[0] = 0;
        Ok(())
    })
}

/// `getrusage(int who, struct rusage *rusage)`.
pub fn getrusage(nr: Register, who: i32, rusage: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getrusage, rval, |p, _| {
        crate::proc::resource::sys_getrusage(&p, who, UserPtr::new(rusage))
    })
}

/// `getrlimit(int which, struct rlimit *rlp)`.
pub fn getrlimit(nr: Register, which: i32, rlp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getrlimit, rval, |p, _| {
        crate::proc::resource::sys_getrlimit(&p, which, UserPtr::new(rlp))
    })
}

/// `setrlimit(int which, const struct rlimit *rlp)`.
pub fn setrlimit(nr: Register, which: i32, rlp: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setrlimit, rval, |p, _| {
        crate::proc::resource::sys_setrlimit(&p, which as u32, UserPtr::new(rlp))
    })
}

/// `getpriority(int which, id_t who)`.
pub fn getpriority(nr: Register, which: i32, who: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getpriority, rval, |p, rv| {
        rv[0] = crate::proc::resource::sys_getpriority(&p, which, who)? as Register;
        Ok(())
    })
}

/// `setpriority(int which, id_t who, int prio)`.
pub fn setpriority(nr: Register, which: i32, who: u32, prio: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setpriority, rval, |p, _| {
        crate::proc::resource::sys_setpriority(&p, which, who, prio)
    })
}

/// `acct(const char *path)`.
pub fn acct(nr: Register, path: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_acct, rval, |p, _| {
        crate::proc::acct::sys_acct(&p, UserPtr::new(path))
    })
}

/// `getpid(void)`.
pub fn getpid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getpid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getpid(&p) as Register;
        Ok(())
    })
}

/// `getppid(void)`.
pub fn getppid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getppid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getppid(&p) as Register;
        Ok(())
    })
}

/// `getuid(void)`.
pub fn getuid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getuid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getuid(&p) as Register;
        Ok(())
    })
}

/// `geteuid(void)`.
pub fn geteuid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_geteuid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_geteuid(&p) as Register;
        Ok(())
    })
}

/// `getgid(void)`.
pub fn getgid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getgid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getgid(&p) as Register;
        Ok(())
    })
}

/// `getegid(void)`.
pub fn getegid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getegid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getegid(&p) as Register;
        Ok(())
    })
}

/// `getgroups(int gidsetsize, gid_t *gidset)`.
pub fn getgroups(nr: Register, gidsetsize: i32, gidset: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getgroups, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getgroups(&p, gidsetsize, UserPtr::new(gidset))? as Register;
        Ok(())
    })
}

/// `setgroups(int gidsetsize, const gid_t *gidset)`.
pub fn setgroups(nr: Register, gidsetsize: i32, gidset: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setgroups, rval, |p, _| {
        crate::proc::prot::sys_setgroups(&p, gidsetsize, UserPtr::new(gidset))
    })
}

/// `getpgrp(void)`.
pub fn getpgrp(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getpgrp, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getpgrp(&p) as Register;
        Ok(())
    })
}

/// `getpgid(pid_t pid)`.
pub fn getpgid(nr: Register, pid: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getpgid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getpgid(&p, pid)? as Register;
        Ok(())
    })
}

/// `getsid(pid_t pid)`.
pub fn getsid(nr: Register, pid: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getsid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getsid(&p, pid)? as Register;
        Ok(())
    })
}

/// `setpgid(pid_t pid, pid_t pgid)`.
pub fn setpgid(nr: Register, pid: i32, pgid: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setpgid, rval, |p, _| {
        crate::proc::prot::sys_setpgid(&p, pid, pgid)
    })
}

/// `setsid(void)`.
pub fn setsid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setsid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_setsid(&p)? as Register;
        Ok(())
    })
}

/// `setuid(uid_t uid)`.
pub fn setuid(nr: Register, uid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setuid, rval, |p, _| {
        crate::proc::prot::sys_setuid(&p, uid)
    })
}

/// `seteuid(uid_t euid)`.
pub fn seteuid(nr: Register, euid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_seteuid, rval, |p, _| {
        crate::proc::prot::sys_seteuid(&p, euid)
    })
}

/// `setgid(gid_t gid)`.
pub fn setgid(nr: Register, gid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setgid, rval, |p, _| {
        crate::proc::prot::sys_setgid(&p, gid)
    })
}

/// `setegid(gid_t egid)`.
pub fn setegid(nr: Register, egid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setegid, rval, |p, _| {
        crate::proc::prot::sys_setegid(&p, egid)
    })
}

/// `setreuid(uid_t ruid, uid_t euid)`.
pub fn setreuid(nr: Register, ruid: u32, euid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setreuid, rval, |p, _| {
        crate::proc::prot::sys_setreuid(&p, ruid, euid)
    })
}

/// `setregid(gid_t rgid, gid_t egid)`.
pub fn setregid(nr: Register, rgid: u32, egid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setregid, rval, |p, _| {
        crate::proc::prot::sys_setregid(&p, rgid, egid)
    })
}

/// `setresuid(uid_t ruid, uid_t euid, uid_t suid)`.
pub fn setresuid(nr: Register, ruid: u32, euid: u32, suid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setresuid, rval, |p, _| {
        crate::proc::prot::sys_setresuid(&p, ruid, euid, suid)
    })
}

/// `setresgid(gid_t rgid, gid_t egid, gid_t sgid)`.
pub fn setresgid(nr: Register, rgid: u32, egid: u32, sgid: u32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setresgid, rval, |p, _| {
        crate::proc::prot::sys_setresgid(&p, rgid, egid, sgid)
    })
}

/// `getresuid(uid_t *ruid, uid_t *euid, uid_t *suid)`.
pub fn getresuid(
    nr: Register,
    ruid: usize,
    euid: usize,
    suid: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_getresuid, rval, |p, _| {
        crate::proc::prot::sys_getresuid(
            &p,
            UserPtr::new(ruid),
            UserPtr::new(euid),
            UserPtr::new(suid),
        )
    })
}

/// `getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid)`.
pub fn getresgid(
    nr: Register,
    rgid: usize,
    egid: usize,
    sgid: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_getresgid, rval, |p, _| {
        crate::proc::prot::sys_getresgid(
            &p,
            UserPtr::new(rgid),
            UserPtr::new(egid),
            UserPtr::new(sgid),
        )
    })
}

/// `issetugid(void)`.
pub fn issetugid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_issetugid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_issetugid(&p) as Register;
        Ok(())
    })
}

/// `getlogin_r(char *namebuf, size_t namelen)`.
pub fn getlogin_r(nr: Register, namebuf: usize, namelen: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getlogin_r, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getlogin_r(&p, UserPtr::new(namebuf), namelen) as Register;
        Ok(())
    })
}

/// `setlogin(const char *namebuf)`.
pub fn setlogin(nr: Register, namebuf: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setlogin, rval, |p, _| {
        crate::proc::prot::sys_setlogin(&p, UserPtr::new(namebuf))
    })
}

/// `__set_tcb(void *tcb)`.
pub fn set_tcb(nr: Register, tcb: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS___set_tcb, rval, |p, _| {
        crate::proc::prot::sys___set_tcb(&p, tcb)
    })
}

/// `__get_tcb(void)`.
pub fn get_tcb(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS___get_tcb, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys___get_tcb(&p) as Register;
        Ok(())
    })
}

/// `getthrid(void)`.
pub fn getthrid(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getthrid, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getthrid(&p) as Register;
        Ok(())
    })
}

/// `getthrname(pid_t tid, char *name, size_t len)`.
pub fn getthrname(nr: Register, tid: i32, name: usize, len: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getthrname, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getthrname(&p, tid, UserPtr::new(name), len)? as Register;
        Ok(())
    })
}

/// `setthrname(pid_t tid, const char *name)`.
pub fn setthrname(nr: Register, tid: i32, name: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setthrname, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_setthrname(&p, tid, UserPtr::new(name))? as Register;
        Ok(())
    })
}

/// `pledge(const char *promises, const char *execpromises)`.
pub fn pledge(nr: Register, promises: usize, execpromises: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_pledge, rval, |p, _| {
        crate::proc::pledge::sys_pledge(
            &p,
            UserPtr::<u8>::new(promises),
            UserPtr::<u8>::new(execpromises),
        )
    })
}

/// `getrtable(void)`.
pub fn getrtable(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_getrtable, rval, |p, rv| {
        rv[0] = crate::proc::prot::sys_getrtable(&p) as Register;
        Ok(())
    })
}

/// `setrtable(int rtableid)`.
pub fn setrtable(nr: Register, rtableid: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS_setrtable, rval, |p, _| {
        crate::proc::prot::sys_setrtable(&p, rtableid)
    })
}

/// [`sys_futex`]'s row through the system call prologue.
pub fn futex(
    nr: Register,
    f: usize,
    op: i32,
    val: i32,
    timeout: usize,
    g: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS_futex, rval, |p, rv| {
        rv[0] = crate::sched::futex::sys_futex(&p, f, op, val, timeout, g)? as Register;
        Ok(())
    })
}

/// `__thrsleep(2)`: its error is what it returns, in `rval[0]`.
pub fn thrsleep(
    nr: Register,
    ident: usize,
    clock_id: i32,
    tp: usize,
    lock: usize,
    abort: usize,
    rval: &mut Rval,
) -> SysResult {
    run(nr, SYS___thrsleep, rval, |p, rv| {
        let ident = ident.cast_signed();
        let error = crate::sched::thrsleep::sys___thrsleep(&p, ident, clock_id, tp, lock, abort);
        rv[0] = error as Register;
        Ok(())
    })
}

/// `__thrwakeup(2)`: its error is what it returns, in `rval[0]`.
pub fn thrwakeup(nr: Register, ident: usize, n: i32, rval: &mut Rval) -> SysResult {
    run(nr, SYS___thrwakeup, rval, |p, rv| {
        let error = crate::sched::thrsleep::sys___thrwakeup(&p, ident.cast_signed(), n);
        rv[0] = error as Register;
        Ok(())
    })
}

/// `sched_yield(2)`.
pub fn sched_yield(nr: Register, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sched_yield, rval, |p, _| {
        crate::sched::sched_yield(p);
        Ok(())
    })
}

/// `sysarch(2)`.
pub fn sysarch(nr: Register, op: i32, parms: usize, rval: &mut Rval) -> SysResult {
    run(nr, SYS_sysarch, rval, |p, _| {
        crate::proc::sysarch::sys_sysarch(&p, op, parms)
    })
}
/* </CODE> */

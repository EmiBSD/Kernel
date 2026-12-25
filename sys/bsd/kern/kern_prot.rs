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
 * Copyright (c) 1982, 1986, 1989, 1990, 1991, 1993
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
 *	@(#)kern_prot.c	8.6 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! The system calls on processes, their credentials and their limits: the `sysent[]` rows that
//! call `kernel::proc`'s.
//!
//! Upstream: sys/kern/kern_prot.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_prot.rs@3c62ede68802
//!
//! Each `sys_*` reads its arguments out of the row's and calls the kernel's function of its
//! name (`kernel::proc::prot`, `fork`, `exit`, `exec`, `acct`, `resource`), which takes them
//! typed; the ABI's `Native` entries run these rows until N9.9 calls the kernel's directly.
//!
//! ## Redesign
//! - LZ's credentials were `*const Ucred` with a manual `cr_refcnt`, written in place by the
//!   set*id calls after `crget` (N4.2): they are the kernel crate's `CredRef`s, never written
//!   once shared (`kernel::proc::prot`'s `sugid_change`).
//! - N4.6a: the system calls' bodies moved to `kernel::proc::prot`, which takes typed arguments
//!   (`UserPtr<T>` for a user pointer) and returns what the C puts in `retval[0]`.
//! - N9.8: the rows of `kern_fork.c`, `kern_exit.c`, `kern_exec.c`, `kern_acct.c` and
//!   `kern_resource.c` came here from `proc_glue.rs` and `kern_resource.rs`, gone; the names
//!   that were only a path to the kernel's (`suser`, `crget`, `dorefreshcreds`, ...) went, and
//!   their callers name the kernel's.

use hal::user::UserPtr;

use crate::sys::errno::Errno;
use crate::sys::proc::{Proc, curproc_pin};
use crate::sys::syscallargs::{
    SysAcctArgs, SysExecveArgs, SysExitArgs, SysGetgroupsArgs, SysGetloginRArgs, SysGetpgidArgs,
    SysGetpriorityArgs, SysGetresgidArgs, SysGetresuidArgs, SysGetrlimitArgs, SysGetrusageArgs,
    SysGetsidArgs, SysGetthrnameArgs, SysSetTcbArgs, SysSetegidArgs, SysSeteuidArgs, SysSetgidArgs,
    SysSetgroupsArgs, SysSetloginArgs, SysSetpgidArgs, SysSetpriorityArgs, SysSetregidArgs,
    SysSetresgidArgs, SysSetresuidArgs, SysSetreuidArgs, SysSetrlimitArgs, SysSetthrnameArgs,
    SysSetuidArgs, SysTforkArgs, SysThrexitArgs, SysWait4Args, SysWaitidArgs,
};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;

/// `getpid(2)`.
pub fn sys_getpid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getpid(p) as Register;
    Ok(())
}

/// `getthrid(2)`.
pub fn sys_getthrid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getthrid(p) as Register;
    Ok(())
}

/// `getppid(2)`.
pub fn sys_getppid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getppid(p) as Register;
    Ok(())
}

/// `getpgrp(2)`.
pub fn sys_getpgrp(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getpgrp(p) as Register;
    Ok(())
}

/// `getpgid(2)`.
pub fn sys_getpgid(curp: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetpgidArgs = sysargs(v);
    retval[0] = kernel::proc::prot::sys_getpgid(curp, uap.pid.get())? as Register;
    Ok(())
}

/// `getsid(2)`.
pub fn sys_getsid(curp: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetsidArgs = sysargs(v);
    retval[0] = kernel::proc::prot::sys_getsid(curp, uap.pid.get())? as Register;
    Ok(())
}

/// `getuid(2)`.
pub fn sys_getuid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getuid(p) as Register;
    Ok(())
}

/// `geteuid(2)`.
pub fn sys_geteuid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_geteuid(p) as Register;
    Ok(())
}

/// `issetugid(2)`.
pub fn sys_issetugid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_issetugid(p) as Register;
    Ok(())
}

/// `getgid(2)`.
pub fn sys_getgid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getgid(p) as Register;
    Ok(())
}

/// `getegid(2)`.
pub fn sys_getegid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_getegid(p) as Register;
    Ok(())
}

/// `getgroups(2)`.
pub fn sys_getgroups(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetgroupsArgs = sysargs(v);
    retval[0] = kernel::proc::prot::sys_getgroups(
        p,
        uap.gidsetsize.get(),
        UserPtr::new(uap.gidset.get() as usize),
    )? as Register;
    Ok(())
}

/// `setsid(2)`.
pub fn sys_setsid(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys_setsid(p)? as Register;
    Ok(())
}

/// `setpgid(2)`.
pub fn sys_setpgid(curp: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetpgidArgs = sysargs(v);
    kernel::proc::prot::sys_setpgid(curp, uap.pid.get(), uap.pgid.get())
}

/// `getresuid(2)`.
pub fn sys_getresuid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetresuidArgs = sysargs(v);
    kernel::proc::prot::sys_getresuid(
        p,
        UserPtr::new(uap.ruid.get() as usize),
        UserPtr::new(uap.euid.get() as usize),
        UserPtr::new(uap.suid.get() as usize),
    )
}

/// `setresuid(2)`.
pub fn sys_setresuid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetresuidArgs = sysargs(v);
    kernel::proc::prot::sys_setresuid(p, uap.ruid.get(), uap.euid.get(), uap.suid.get())
}

/// `getresgid(2)`.
pub fn sys_getresgid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetresgidArgs = sysargs(v);
    kernel::proc::prot::sys_getresgid(
        p,
        UserPtr::new(uap.rgid.get() as usize),
        UserPtr::new(uap.egid.get() as usize),
        UserPtr::new(uap.sgid.get() as usize),
    )
}

/// `setresgid(2)`.
pub fn sys_setresgid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetresgidArgs = sysargs(v);
    kernel::proc::prot::sys_setresgid(p, uap.rgid.get(), uap.egid.get(), uap.sgid.get())
}

/// `setregid(2)`.
pub fn sys_setregid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetregidArgs = sysargs(v);
    kernel::proc::prot::sys_setregid(p, uap.rgid.get(), uap.egid.get())
}

/// `setreuid(2)`.
pub fn sys_setreuid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetreuidArgs = sysargs(v);
    kernel::proc::prot::sys_setreuid(p, uap.ruid.get(), uap.euid.get())
}

/// `setuid(2)`.
pub fn sys_setuid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetuidArgs = sysargs(v);
    kernel::proc::prot::sys_setuid(p, uap.uid.get())
}

/// `seteuid(2)`.
pub fn sys_seteuid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSeteuidArgs = sysargs(v);
    kernel::proc::prot::sys_seteuid(p, uap.euid.get())
}

/// `setgid(2)`.
pub fn sys_setgid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetgidArgs = sysargs(v);
    kernel::proc::prot::sys_setgid(p, uap.gid.get())
}

/// `setegid(2)`.
pub fn sys_setegid(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetegidArgs = sysargs(v);
    kernel::proc::prot::sys_setegid(p, uap.egid.get())
}

/// `setgroups(2)`.
pub fn sys_setgroups(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetgroupsArgs = sysargs(v);
    kernel::proc::prot::sys_setgroups(
        p,
        uap.gidsetsize.get(),
        UserPtr::new(uap.gidset.get() as usize),
    )
}

/// `getlogin_r(2)`. The error is the return value, as in C.
pub fn sys_getlogin_r(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetloginRArgs = sysargs(v);
    retval[0] = kernel::proc::prot::sys_getlogin_r(
        p,
        UserPtr::new(uap.namebuf.get() as usize),
        uap.namelen.get(),
    ) as Register;
    Ok(())
}

/// `setlogin(2)`.
pub fn sys_setlogin(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetloginArgs = sysargs(v);
    kernel::proc::prot::sys_setlogin(p, UserPtr::new(uap.namebuf.get() as usize))
}

/// `__set_tcb(2)`.
#[allow(non_snake_case)] // the C name, verbatim: the syscall table finds it by name
pub fn sys___set_tcb(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetTcbArgs = sysargs(v);
    kernel::proc::prot::sys___set_tcb(p, uap.tcb.get() as usize)
}

/// `__get_tcb(2)`.
#[allow(non_snake_case)] // the C name, verbatim: the syscall table finds it by name
pub fn sys___get_tcb(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::prot::sys___get_tcb(p) as Register;
    Ok(())
}

/// `getthrname(2)`. The error is the return value, as in C.
pub fn sys_getthrname(curp: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetthrnameArgs = sysargs(v);
    retval[0] = kernel::proc::prot::sys_getthrname(
        curp,
        uap.tid.get(),
        UserPtr::new(uap.name.get() as usize),
        uap.len.get(),
    )? as Register;
    Ok(())
}

/// `setthrname(2)`. The error is the return value, as in C; a name too long is truncated.
pub fn sys_setthrname(curp: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetthrnameArgs = sysargs(v);
    retval[0] = kernel::proc::prot::sys_setthrname(
        curp,
        uap.tid.get(),
        UserPtr::new(uap.name.get() as usize),
    )? as Register;
    Ok(())
}

/// `fork(2)`.
pub fn sys_fork(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::fork::sys_fork(curproc_pin(p))? as Register;
    Ok(())
}

/// `vfork(2)`.
pub fn sys_vfork(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::proc::fork::sys_vfork(curproc_pin(p))? as Register;
    Ok(())
}

/// `__tfork(2)`.
#[allow(non_snake_case)] // the C name, verbatim: the syscall table finds it by name
pub fn sys___tfork(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysTforkArgs = sysargs(v);
    retval[0] =
        kernel::proc::fork::sys___tfork(curproc_pin(p), uap.param.get().addr(), uap.psize.get())?
            as Register;
    Ok(())
}

/// `exit(2)`.
pub fn sys_exit(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysExitArgs = sysargs(v);
    kernel::proc::exit::sys_exit(p, uap.rval.get())
}

/// `__threxit(2)`.
#[allow(non_snake_case)] // the C name, verbatim: the syscall table finds it by name
pub fn sys___threxit(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysThrexitArgs = sysargs(v);
    kernel::proc::exit::sys___threxit(p, UserPtr::new(uap.notdead.get().addr()))
}

/// `wait4(2)`.
pub fn sys_wait4(q: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysWait4Args = sysargs(v);
    retval[0] = kernel::proc::exit::sys_wait4(
        q,
        uap.pid.get(),
        UserPtr::new(uap.status.get().addr()),
        uap.options.get(),
        UserPtr::new(uap.rusage.get().addr()),
    )? as Register;
    Ok(())
}

/// `waitid(2)`.
pub fn sys_waitid(q: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysWaitidArgs = sysargs(v);
    kernel::proc::exit::sys_waitid(
        q,
        uap.idtype.get(),
        i64::from(uap.id.get()),
        UserPtr::new(uap.info.get().addr()),
        uap.options.get(),
    )?;
    retval[0] = 0;
    Ok(())
}

/// `execve(2)`: the kernel's (`kernel::proc::exec`, N8.9b), over the row's arguments.
pub fn sys_execve(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysExecveArgs = sysargs(v);
    kernel::proc::exec::sys_execve(
        p,
        UserPtr::new(uap.path.get().addr()),
        UserPtr::new(uap.argp.get().addr()),
        UserPtr::new(uap.envp.get().addr()),
    )
}

/// `acct(2)`.
pub fn sys_acct(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysAcctArgs = sysargs(v);
    kernel::proc::acct::sys_acct(p, UserPtr::new(uap.path.get().addr()))
}

/// `getpriority(2)`.
pub fn sys_getpriority(curp: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetpriorityArgs = sysargs(v);
    retval[0] =
        kernel::proc::resource::sys_getpriority(curp, uap.which.get(), uap.who.get())? as Register;
    Ok(())
}

/// `setpriority(2)`.
pub fn sys_setpriority(curp: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetpriorityArgs = sysargs(v);
    kernel::proc::resource::sys_setpriority(curp, uap.which.get(), uap.who.get(), uap.prio.get())
}

/// `setrlimit(2)`.
pub fn sys_setrlimit(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSetrlimitArgs = sysargs(v);
    kernel::proc::resource::sys_setrlimit(
        p,
        uap.which.get() as u32,
        UserPtr::new(uap.rlp.get() as usize),
    )
}

/// `getrlimit(2)`.
pub fn sys_getrlimit(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetrlimitArgs = sysargs(v);
    kernel::proc::resource::sys_getrlimit(p, uap.which.get(), UserPtr::new(uap.rlp.get() as usize))
}

/// `getrusage(2)`.
pub fn sys_getrusage(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysGetrusageArgs = sysargs(v);
    kernel::proc::resource::sys_getrusage(p, uap.who.get(), UserPtr::new(uap.rusage.get() as usize))
}
/* </CODE> */

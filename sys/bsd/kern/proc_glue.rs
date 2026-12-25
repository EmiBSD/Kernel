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

/*-
 * Copyright (c) 1986, 1989, 1991, 1993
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
 *	@(#)proc.h	8.8 (Berkeley) 1/21/94
 */

/*
 * Copyright (c) 1982, 1986, 1989, 1991, 1993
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
 *	@(#)kern_proc.c	8.4 (Berkeley) 1/4/94
 */
/* </LICENSES> */

/* <CODE> */
//! The processes' glue to what is still `bsd`'s: the instantiation of `kernel::proc`
//! (`sys/kernel/proc/mod.rs`) that `bsd` runs, with 0 `unsafe`, until signals, descriptors,
//! kqueue, the tty and the scheduler move into the kernel crate (N4.3-N4.8).
//!
//! Upstream: sys/sys/proc.h @ 3ce1f3f79392
//! Upstream: sys/kern/kern_proc.c @ 3ce1f3f79392
//! LZ: sys/sys/proc.rs@3c62ede68802
//! LZ: sys/kern/kern_proc.rs@3c62ede68802
//!
//! Every list, hash, group and session decision is the kernel crate's; this file holds the
//! tables `bsd`'s processes live in ([`proc_tables`]) and the calls `kern_proc.c` makes into `bsd` (`pgsignal`, `prsignal`, `pgdelete`'s sigio and
//! terminal). The names `kern_proc.rs` exported (`prfind`, `pgfind`, `tfind`, `procinit`, ...)
//! are here, over the kernel's, with the kernel lock's witness the C's `[K]` annotation asks
//! for.
//!
//! ## Deviations
//! The switch-over's, in the callers it adapted (N4.2; none is visible to userland):
//! - `fork1` makes the process (its pid chosen before the item,
//!   `process_alloc(allocpid(), ..)`) before the thread, where the C makes the thread first.
//! - The orphan's owner (`ps_opptr`, ptrace) is looked up by address among the processes
//!   (`process_clear_orphan`), where the C follows the pointer.
//! - `sysctl_doproc` reads a process's threads one at a time by position under `ps_mtx`
//!   (dropped for the copyout), and `ttyinfo`/`process_sum` walk them under `ps_mtx`, where
//!   the C walks `ps_threads` under the kernel lock alone.
//! - `cansignal`'s "same credentials" test compares the counted references
//!   (`CredRef::ptr_eq` of the threads' `cred_ref()`), the C the `p_ucred` pointers.
//! - The credentials exec, `access(2)` and a core dump give the thread for a while are
//!   placed copies (`CredRef::new`), where the C `crdup`s and edits in place.
//! - ddb's `show proc /t` answers "kernel lock not held" when ddb was entered on a CPU that
//!   does not hold the kernel lock (the tid hash opens only through its reader).
//! - The `assert_unwitnessed` hooks of `kern_lock.rs` stand aside after a panic and in ddb
//!   (which hold the kernel lock by fiat). On the host they run only in a test thread that
//!   arms them (`kernel_lock_checks_arm`, its own depth): every host thread runs as CPU 0,
//!   whose one depth they all share.
//!
//! ## Redesign
//! - LZ's `Cell<*const T>` members of `struct process`/`struct proc` (`ps_fd`, `ps_opptr`,
//!   `p_fd`) were `hal::ds::link::PtrWord`s (an address, read and dereferenced by the legacy
//!   code as before) until each became the kernel's (`ps_uvpaths`, the last, at N8.9a);
//!   `ps_textvp` and `s_ttyvp` (and `s_ttyp` until N4.7b, when it became the kernel
//!   `Session`'s counted handle and `pgrp_destroy` went with it), whose targets the legacy
//!   code treats as `'static`, were `hal::ds::link::Link`s, read without `unsafe`, until N5.3
//!   made them the kernel's (`Process::textvp`, `Session::ttyvp`); the interval timers, atomic
//!   words here, followed at N9.5 (`kernel::time::itimer`).
//! - N4.5b: `ps_sigacts`, `p_sigstk` and `p_sigval` are `kernel::proc`'s own members
//!   (`kernel::sig`); the glue gives the signals `exit1` and the machine's `sendsig`,
//!   `signotify`, `PROC_STACK` and `TCB_GET`.
//! - `allprocess`, `zombprocess`, `allproc` and the hash tables are a
//!   `kernel::proc::ProcTables` (one `static`; each host test thread its own,
//!   [`proc_test_reset`]).

use core::sync::atomic::Ordering;

use hal::sync::rwlock::Witness;
use kernel::proc::{MAXPROCESS, MAXTHREAD, ProcGlue, ProcTables, tfind as k_tfind};

use crate::sys::errno::Errno;
use crate::sys::proc::{Proc, Process, ProcessRef, curproc_pin};
use crate::sys::syscallargs::{
    SysAcctArgs, SysExecveArgs, SysExitArgs, SysTforkArgs, SysThrexitArgs, SysWait4Args,
    SysWaitidArgs,
};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::{Pid, Register};

pub use kernel::proc::inferior;
pub use kernel::sig::{SigaltstackWord, SigvalWord};

/// The kernel's glue of its processes, under the name `bsd`'s files have for it.
pub use kernel::Kern as BsdProcGlue;

/// The tables the kernel's processes live in.
pub fn proc_tables() -> &'static ProcTables<BsdProcGlue> {
    <BsdProcGlue as ProcGlue>::tables()
}

/// `procinit()`: the hash tables and pools (`maxthread / 4`, `maxprocess / 4` chains). A host
/// test calls it once per test: its thread gets fresh tables first.
pub fn procinit() {
    #[cfg(test)]
    kernel::kern::proc_test_reset();
    kernel::proc::procinit::<BsdProcGlue>(
        MAXTHREAD.load(Ordering::Relaxed),
        MAXPROCESS.load(Ordering::Relaxed),
    );
}

/// `tfind(tid)`.
pub fn tfind<W: Witness + ?Sized>(w: &W, tid: Pid) -> Option<&Proc> {
    k_tfind::<BsdProcGlue, W>(w, tid)
}

/// A counted reference to `pr` (`process0`'s `static` or a `processpl` item), for a caller
/// that keeps a process found under a witness past it.
pub fn process_ref(pr: &Process) -> ProcessRef {
    BsdProcGlue::process_ref(pr)
}

/// `pr->ps_session`, counted, for a holder of the kernel lock who keeps it past the reader.
pub fn session_of(pr: &Process) -> Option<crate::sys::proc::SessionRef> {
    let r = hal::sync::klock::reader();
    pr.pgrp(&r).and_then(|pg| pg.pg_session.get(&r).clone())
}

/// `chgproccnt(uid, diff)` in `bsd`'s uid table ([`kernel::proc::chgproccnt`]).
pub fn chgproccnt(uid: crate::sys::types::Uid, diff: i64) -> i64 {
    kernel::proc::chgproccnt::<BsdProcGlue>(uid, diff)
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
    kernel::proc::exit::sys___threxit(p, hal::user::UserPtr::new(uap.notdead.get().addr()))
}

/// `wait4(2)`.
pub fn sys_wait4(q: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysWait4Args = sysargs(v);
    retval[0] = kernel::proc::exit::sys_wait4(
        q,
        uap.pid.get(),
        hal::user::UserPtr::new(uap.status.get().addr()),
        uap.options.get(),
        hal::user::UserPtr::new(uap.rusage.get().addr()),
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
        hal::user::UserPtr::new(uap.info.get().addr()),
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
        hal::user::UserPtr::new(uap.path.get().addr()),
        hal::user::UserPtr::new(uap.argp.get().addr()),
        hal::user::UserPtr::new(uap.envp.get().addr()),
    )
}

/// `acct(2)`.
pub fn sys_acct(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysAcctArgs = sysargs(v);
    kernel::proc::acct::sys_acct(p, hal::user::UserPtr::new(uap.path.get().addr()))
}

/* </CODE> */

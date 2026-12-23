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
 * Copyright (c) 1997 Theo de Raadt. All rights reserved.
 * Copyright (c) 1982, 1986, 1989, 1991, 1993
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
 *	@(#)kern_sig.c	8.7 (Berkeley) 4/18/94
 */
/* </LICENSES> */

/* <CODE> */
//! Signals: `kern/kern_sig.c`, `bsd`'s half over `kernel::sig`.
//!
//! Upstream: sys/kern/kern_sig.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_sig.rs@3c62ede68802
//!
//! N4.5b: the signals' logic is `kernel::sig` (`sys/kernel/sig/mod.rs`): the actions, the
//! generation and delivery of signals, job control and the debugger's stops,
//! single-threading and the system calls' bodies. What stays here is what `bsd` still owns:
//! - the `sysent[]` rows (`sys_sigaction` ... `sys___thrsigdivert`, `sys_nosys`,
//!   `sys_sigreturn`), which decode their arguments and call the kernel's bodies (`sys_kill`
//!   checks `kernel::proc::pledge::pledge_kill` first, as the C);
//! - the names the rest of `bsd` calls, with their LZ signatures over `bsd`'s `Proc`
//!   (`psignal`, `ptsignal`, `trapsignal`, `userret`, `sigabort`, `sigonstack`, ...),
//!   which pin a thread where the kernel makes it runnable;
//! - the `sigio` functions' LZ signatures (`sigio_setown(sir, cmd, &data)`, ...) over
//!   `kernel::sig::sigio`.
//!
//! ## Deviations
//! - `KTRACE` is not configured.
//! - `sys_sigreturn` lives in `machdep.c` (amd64) and `sig_machdep.c` (arm64); the system
//!   call table finds `pub fn sys_*` only under `sys/kern` and `sys/uvm`, so the entry here
//!   forwards to `machine::MachineSignal::sys_sigreturn` (since N4.8b arm64's is the
//!   kernel's `kernel::sig::sys_sigreturn` over `hal::cpu::sig`'s frame; its `Native` entry is
//!   `kernel::api::proc::sigreturn` since decision 52).
//! - `sigio_setown`/`sigio_getown` take the `int` that `data` points to as `&i32`/`&mut i32`.
//!
//! ## Redesign
//! - N4.5b: the module is `bsd`'s edge of `kernel::sig` and `kernel::sig::sigio` (LZ: the whole of
//!   `kern_sig.c`, 17 `unsafe`: the `sigacts` pool item written in place, `initprocess`'s
//!   pointer, the sigio links); what it keeps is listed above, with 0 `unsafe`.
//! - N8.9d: `coredump`, a stub that stopped before the file, is `kernel::proc::coredump`, whole.

use core::pin::Pin;

use crate::kern::proc_glue::BsdProcGlue;
use crate::machine::Machine;
use crate::machine::signal::MachineSignal;
use crate::sys::errno::Errno;
use crate::sys::malloc::M_SIGIO;
use crate::sys::proc::ProcExt;
use crate::sys::proc::{Pgrp, Proc, Process};
use crate::sys::siginfo::{Siginfo, Sigval};
use crate::sys::sigio::SigioRef;
use crate::sys::signal::{Sigaction, Sigaltstack, Sigset};
use crate::sys::signalvar::SignalType;
use crate::sys::syscallargs::{
    SysKillArgs, SysSigactionArgs, SysSigaltstackArgs, SysSigprocmaskArgs, SysSigsuspendArgs,
    SysThrkillArgs, SysThrsigdivertArgs,
};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::ttycom::{TIOCGPGRP, TIOCSPGRP};
use crate::sys::types::Register;
use hal::ds::pin::pin_static;
use hal::user::UserPtr;
use kernel::sig::UserTimespec;

pub use kernel::sig::sigio::{sigio_copy, sigio_free, sigio_freelist_process};
pub use kernel::sig::{
    SIGACTS_POOL, SIGPROP, cansignal, cursig, dosigsuspend, execsigs, initsiginfo, killpg1,
    postsig, postsig_done, proc_stop_finish, proc_stop_setup, proc_suspend_check,
    proc_suspend_check_locked, proc_trap, process_continue, process_stop, process_suspend_signal,
    setsigctx, setsigvec, siginit, sigismasked, signal_init, sigstkinit, single_thread_clear,
    single_thread_set,
};

/// The thread `p`, pinned, for the kernel's calls that make it runnable: a thread of `bsd`
/// is a `procpl` box its process owns (or `proc0`), at its address until `proc_free`
/// (`ProcExt::as_static`).
fn pinned(p: &Proc) -> Pin<&'static Proc> {
    pin_static(p.as_static())
}

/// `sigactsinit` of the new process `pr`: an initial sigacts structure with the same signal
/// state as `parent` (`kernel::sig::sigactsinit`).
pub fn sigactsinit(pr: &Process, parent: &Process) {
    kernel::sig::sigactsinit(pr, parent);
}

/// `sys_sigaction`: examine and change a signal's action.
pub fn sys_sigaction(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSigactionArgs = sysargs(v);
    kernel::sig::sigaction(
        p,
        uap.signum.get(),
        UserPtr::<Sigaction>::new(uap.nsa.get() as usize),
        UserPtr::<Sigaction>::new(uap.osa.get() as usize),
    )
}

/// `sys_sigprocmask`: manipulate signal mask. Note that we receive new mask, not pointer,
/// and return old mask as return value; the library stub does the rest.
pub fn sys_sigprocmask(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSigprocmaskArgs = sysargs(v);
    // The old mask is the return value even when `how` is refused, as the C stores it
    // first.
    retval[0] = p.p_sigmask.get() as Register;
    kernel::sig::sigprocmask(p, uap.how.get(), uap.mask.get()).map(|_| ())
}

/// `sys_sigpending`: the signals pending for the thread and its process.
pub fn sys_sigpending(p: &Proc, _v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    retval[0] = kernel::sig::sigpending_all(p) as Register;
    Ok(())
}

/// `sys_sigsuspend`: suspend thread until signal, providing mask to be set in the meantime.
/// Note nonstandard calling convention: libc stub passes mask, not pointer, to save a copyin.
pub fn sys_sigsuspend(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSigsuspendArgs = sysargs(v);
    Err(kernel::sig::sigsuspend(p, uap.mask.get() as Sigset))
}

/// `sigonstack`: whether the user stack pointer `stack` is on curproc's alternate signal
/// stack.
pub fn sigonstack(stack: usize) -> bool {
    kernel::sig::sigonstack::<BsdProcGlue>(stack)
}

/// `sys_sigaltstack`: set and/or get the alternate signal stack.
pub fn sys_sigaltstack(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSigaltstackArgs = sysargs(v);
    kernel::sig::sigaltstack(
        p,
        UserPtr::<Sigaltstack>::new(uap.nss.get() as usize),
        UserPtr::<Sigaltstack>::new(uap.oss.get() as usize),
    )
}

/// `sys_kill`: send `signum` to a process, a process group or every process.
pub fn sys_kill(cp: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysKillArgs = sysargs(v);
    let pid = uap.pid.get();

    kernel::proc::pledge::pledge_kill(cp, pid)?;
    kernel::sig::kill(cp, pid, uap.signum.get())
}

/// `sys_thrkill`: send `signum` to a thread of the calling process.
pub fn sys_thrkill(cp: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysThrkillArgs = sysargs(v);
    kernel::sig::thrkill(
        pinned(cp),
        uap.tid.get(),
        uap.signum.get(),
        uap.tcb.get() as usize,
    )
}

/// `pgsignal`: send a signal to a process group. If `checkctty` is set, limit to members
/// which have a controlling terminal.
pub fn pgsignal(pgrp: Option<&Pgrp>, signum: i32, checkctty: bool) {
    kernel::sig::pgsignal(pgrp, signum, checkctty);
}

/// `trapsignal`: send a signal caused by a trap to the current thread.
pub fn trapsignal(p: &Proc, signum: i32, trapno: u64, code: i32, sigval: Sigval) {
    kernel::sig::trapsignal(pinned(p), signum, trapno, code, sigval);
}

/// `psignal`: send the signal to the process of `p`.
pub fn psignal(p: &Proc, signum: i32) {
    kernel::sig::psignal(pinned(p), signum);
}

/// `prsignal`: send the signal to the process `pr`.
pub fn prsignal(pr: &Process, signum: i32) {
    kernel::sig::prsignal(pr, signum);
}

/// `ptsignal`: `type_` = `SPROCESS`: process signal, can be diverted (sigwait());
/// `STHREAD`: thread signal, but should be propagated if unhandled.
pub fn ptsignal(p: &Proc, signum: i32, type_: SignalType) {
    kernel::sig::ptsignal(pinned(p), signum, type_);
}

/// `sigexit`: force the current process to exit with the specified signal, dumping core if
/// appropriate; never returns.
pub fn sigexit(p: &Proc, signum: i32) -> ! {
    kernel::sig::sigexit(p, signum)
}

/// `sigabort`: send uncatchable SIGABRT for coredump.
pub fn sigabort(p: &Proc) {
    kernel::sig::sigabort(pinned(p));
}

/// `userret`: the last thing before a thread returns to user mode.
pub fn userret(p: &Proc) {
    kernel::sig::userret(pinned(p));
}

/// `sys_nosys`: nonexistent system call-- signal process (may want to handle it). Flag error
/// in case process won't see signal immediately (blocked or ignored).
pub fn sys_nosys(p: &Proc, _v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    Err(kernel::sig::nosys(pinned(p)))
}

/// `sys___thrsigdivert`: `sigwait(3)`'s system call: wait for one of the signals in
/// `sigmask`, which are taken out of the normal delivery.
#[allow(non_snake_case)] // the generator finds the C's name, `sys___thrsigdivert`
pub fn sys___thrsigdivert(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysThrsigdivertArgs = sysargs(v);
    let signo = kernel::sig::thrsigdivert(
        p,
        uap.sigmask.get(),
        UserPtr::<Siginfo>::new(uap.info.get() as usize),
        UserPtr::<UserTimespec>::new(uap.timeout.get() as usize),
    )?;
    retval[0] = signo as Register;
    Ok(())
}

/// `sys_sigreturn`: the machine-dependent `sigreturn(2)` (see the module's deviations).
pub fn sys_sigreturn(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    <Machine as MachineSignal>::sys_sigreturn(p, v, retval)
}

/// `pgsigio`: send a SIGIO or SIGURG signal to a process or process group using stored
/// credentials rather than those of the current process (`kernel::sig::sigio`).
pub fn pgsigio(sir: &SigioRef, sig: i32, checkctty: bool) {
    kernel::sig::sigio::pgsigio::<BsdProcGlue>(sir, sig, checkctty);
}

/// `sigio_setown`: registers the process (`*data` > 0) or process group (< 0, or
/// `TIOCSPGRP`) to receive `SIGIO`/`SIGURG` through `sir`; 0 unregisters.
pub fn sigio_setown(sir: &SigioRef, cmd: u64, data: &i32) -> Result<(), Errno> {
    kernel::sig::sigio::sigio_setown::<BsdProcGlue>(sir, cmd, *data)
}

/// `sigio_getown`: the pgid registered through `sir` (negated for `TIOCGPGRP`).
pub fn sigio_getown(sir: &SigioRef, cmd: u64, data: &mut i32) {
    *data = kernel::sig::sigio::sigio_getown(sir, cmd);
}

// The ioctl numbers `kernel::sig::sigio` compares are `<sys/ttycom.h>`'s.
const _: () = {
    assert!(kernel::sig::sigio::TIOCSPGRP == TIOCSPGRP);
    assert!(kernel::sig::sigio::TIOCGPGRP == TIOCGPGRP);
    assert!(kernel::sig::sigio::M_SIGIO == M_SIGIO);
};
/* </CODE> */

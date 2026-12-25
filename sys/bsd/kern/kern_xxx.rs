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
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)kern_xxx.c	8.2 (Berkeley) 11/14/93
 */
/* </LICENSES> */

/* <CODE> */
//! Odds and ends: `kern/kern_xxx.c`.
//!
//! Upstream: sys/kern/kern_xxx.c @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M2 ports `reboot()` and `rebooting`, the tail of `panic(9)`;
//! M8 `sys_reboot` (root only, then `reboot`); `scdebug_call` and `scdebug_ret` are
//! `kernel::syscall`'s (N9.8). `__stack_smash_handler` arrives with its
//! subsystem. M11a: `sys_reboot` stops the secondary CPUs (`MULTIPROCESSOR`). M13:
//! `do_powerdown`, `powerdown_task` and `powerbutton_event`, the power button's path from
//! acpi(4) to init. `sys_sysarch`, the `sysent[]` row of `sysarch(2)` (the C's
//! `sys_machdep.c`, LZ 0925b8a94390), is a forward to the kernel's `kernel::proc::sysarch`,
//! `sys_sendsyslog`, the row of `sendsyslog(2)`, to `kernel::base::log`,
//! and `sys_pledge`, the row of `pledge(2)`, to `kernel::proc::pledge` (N8.9c: `kern_pledge.c`
//! has no copy here any more; the row goes with the table at N9).
//!
//! ## Deviations
//! - `KASSERT((howto & RB_NOSYNC) || curproc != NULL)`: `curproc` arrives with M5; the
//!   assertion returns with it.
//! - `do_powerdown`, `powerdown_task` and `powerbutton_event` are the kernel's
//!   (`kernel::base::reboot`, N7.12b, with the `SUSPEND` deviation); `powerbutton_event`
//!   here is acpi(4)'s call to it.

use hal::user::UserPtr;

use crate::sys::errno::Errno;
use crate::sys::proc::Proc;
use crate::sys::syscallargs::{SysPledgeArgs, SysRebootArgs, SysSendsyslogArgs, SysSysarchArgs};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Register;

/// `rebooting`: the kernel's (`kernel::base::reboot`, N4.8a).
pub use kernel::base::reboot::REBOOTING;

/// `sendsyslog(2)`'s `sysent[]` row (`NOLOCK`): the kernel's ([`kernel::base::log::sys_sendsyslog`]).
pub fn sys_sendsyslog(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSendsyslogArgs = sysargs(v);
    kernel::base::log::sys_sendsyslog(p, uap.buf.get().addr(), uap.nbyte.get(), uap.flags.get())
}

/// `reboot(2)`'s `sysent[]` row: the kernel's ([`kernel::base::reboot::sys_reboot`]: `suser`, the
/// secondary CPUs stopped, then `reboot`); it returns only `suser`'s error.
pub fn sys_reboot(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysRebootArgs = sysargs(v);
    match kernel::base::reboot::sys_reboot(p, uap.opt.get()) {
        Err(e) => Err(e),
        Ok(never) => match never {},
    }
}

/// `sysarch(2)`'s `sysent[]` row: the kernel's ([`kernel::proc::sysarch::sys_sysarch`]: a pledged
/// process through `pledge_fail`, else `EINVAL` for every op on arm64).
pub fn sys_sysarch(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysSysarchArgs = sysargs(v);
    kernel::proc::sysarch::sys_sysarch(p, uap.op.get(), uap.parms.get().addr())
}

/// `pledge(2)`'s `sysent[]` row: the kernel's ([`kernel::proc::pledge::sys_pledge`]).
pub fn sys_pledge(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysPledgeArgs = sysargs(v);
    kernel::proc::pledge::sys_pledge(
        p,
        UserPtr::<u8>::new(uap.promises.get().addr()),
        UserPtr::<u8>::new(uap.execpromises.get().addr()),
    )
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // `sysarch(2)`'s row of `sysent[]`: its shape against syscalls.master (two arguments, no
    // `NOLOCK`), the kernel's answer through it (`EINVAL`, never `sys_nosys`'s `ENOSYS`), and
    // the real `pledge_fail` under "error" (`ENOSYS`, before any kill: a host thread is never
    // sent its `SIGABRT`).

    use core::sync::atomic::Ordering;
    use std::assert_eq;

    use super::*;
    use crate::kern::init_sysent::SYSENT;
    use crate::kern::testmem::{test_process, test_thread};
    use crate::sys::pledge::{PLEDGE_ERROR, PLEDGE_PROTEXEC};
    use crate::sys::proc::PS_PLEDGE;
    use crate::sys::syscall::SYS_sysarch;

    /// A thread of a process of its own, pledged to `promises` when some are given.
    fn thread(promises: Option<u64>) -> &'static Proc {
        let pr = test_process(1);
        let p = test_thread(pr);
        pr.set_main_static(hal::ds::pin::pin_static(p));
        if let Some(promises) = promises {
            pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
            pr.ps_pledge.store(promises, Ordering::Relaxed);
            p.p_pledge.set(Some(promises));
        }
        p
    }

    #[test]
    fn sysarch_row_answers_einval() {
        let row = &SYSENT[SYS_sysarch as usize];
        assert_eq!(row.sy_narg, 2);
        assert_eq!(row.sy_flags, 0, "STD, the kernel lock held");
        assert_eq!(row.sy_argsize as usize, size_of::<SysSysarchArgs>());
        let p = thread(None);
        let mut rv = [0; 2];
        for op in [0, 2, -1i32] {
            let v: SysArgs = [op as Register, 0, 0, 0, 0, 0];
            assert_eq!((row.sy_call)(p, &v, &mut rv), Err(Errno::EINVAL), "op {op}");
        }
    }

    #[test]
    fn sysarch_row_pledged_goes_through_pledge_fail() {
        let p = thread(Some(PLEDGE_PROTEXEC | PLEDGE_ERROR));
        let mut rv = [0; 2];
        let v: SysArgs = [0, 0, 0, 0, 0, 0];
        assert_eq!(
            (SYSENT[SYS_sysarch as usize].sy_call)(p, &v, &mut rv),
            Err(Errno::ENOSYS),
            "pledge_fail under \"error\""
        );
    }
}
/* </TESTS> */

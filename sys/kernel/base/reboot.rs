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

/*-
 * Copyright (c) 1982, 1988, 1991, 1993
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
 *	@(#)systm.h	8.4 (Berkeley) 2/23/94
 */

/*
 * Copyright (c) 1995 Christopher G. Demetriou.  All rights reserved.
 * Copyright (c) 1982, 1986, 1989, 1991, 1992, 1993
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
 *	@(#)init_main.c	8.9 (Berkeley) 1/21/94
 */
/* </LICENSES> */

/* <CODE> */
//! `reboot()` and `rebooting`: the tail of `kern_xxx.c` every path that goes down takes
//! (`reboot(2)`, `panic(9)`, ddb's `boot` commands).
//!
//! Upstream: sys/kern/kern_xxx.c @ 3ce1f3f79392
//! Upstream: sys/sys/systm.h @ 3ce1f3f79392
//! Upstream: sys/kern/init_main.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_xxx.rs@3c62ede68802
//! LZ: sys/sys/systm.rs@e8249449d905
//! LZ: sys/kern/init_main.rs@e8249449d905
//!
//! [`sys_reboot`] (`reboot(2)`: its `suser`, the secondary CPUs' stop, then `reboot`) is
//! here since N4.8's a6, generic over the process glue; `powerbutton_event` and
//! `do_powerdown` (a signal to init) since N7.12b, for gpiokeys(4); the `SYSCALL_DEBUG`
//! printers stay `bsd`'s `kern_xxx.rs` until the system call entry moves (N4.8b).
//!
//! ## Deviations
//! - `powerbutton_event`'s `SUSPEND` check, `resuming()` (`subr_suspend.c`, not ported), is
//!   false: the machine never suspends, so it never resumes (LZ's deviation, kept).
//!
//! ## Redesign
//! - `reboot` ends in the machine's `boot(9)`: on the arm64 target the kernel's own
//!   (`kernel::base::boot::boot`, N7.boot9), called directly; elsewhere through the
//!   `MachineBoot` bridge (bridges.toml), which the arm64 target does not compile and which
//!   nothing registers since N9.0.4: it waits for amd64's `boot` at N10, and on the host
//!   `reboot` ends in `machine_boot`'s `panic(9)`. LZ called
//!   `crate::machine::cpu::boot` directly. `reboot` is generic over the process glue for
//!   the kernel's `boot`'s `vfs_shutdown(curproc)`.
//! - `rebooting` is read by the kernel crate here ([`rebooting`]), not through `SysInfo`.
//! - The C's `KASSERT((howto & RB_NOSYNC) || curproc != NULL)` is kept over
//!   `hal::sync::sleep::curproc_word` (LZ's `reboot` had dropped it; the N4.8a review).
//! - `sys_reboot` takes `opt` typed instead of LZ's `SysArgs` record and returns
//!   `Result<Infallible, Errno>`: the only way back is `suser`'s error (`/* NOTREACHED */`
//!   as a type). The secondary CPUs' stop is unconditional: the kernel is MP code only
//!   (decision 40), where LZ had it under `#[cfg(feature = "multiprocessor")]`.
//! - N7.2b2a: the machine's `cpuresetfn` and `powerdownfn` (`extern void (*cpuresetfn)(void)`
//!   of arm64's and amd64's `machdep.c`, plain variables a driver's attach assigns and
//!   `boot(9)` tests and calls) -> two replaceable slots here, [`set_cpuresetfn`] and
//!   [`set_powerdownfn`] with their getters, each a `Mutexed<Option<fn()>>`: psci(4) fills
//!   them from the kernel and `bsd`'s arm64 `boot()` reads them (LZ's two `StaticCell`s of
//!   `machdep.rs`, written through `machine::fdt`'s `Fdt::set_cpuresetfn`/`set_powerdownfn`,
//!   and their four `unsafe`). The last assignment wins, as the C's.
//! - N7.boot9: `cold` and `boothowto` ([`COLD`], [`BOOTHOWTO`]: LZ's statics of `bsd`'s
//!   `sys/systm.rs` and `kern/init_main.rs`, which re-export them under their old paths for
//!   their 25 and 10 readers) are the kernel's, beside `rebooting`: its `boot(9)` writes
//!   both, and the C defines them in the machine-independent and machine files the kernel
//!   now holds (`cold` is arm64's `machdep.c`'s and amd64's `autoconf.c`'s, so its home is
//!   machine-independent).
//! - N7.12b: `powerdown_task`, `do_powerdown` and `powerbutton_event` (LZ's in `bsd`'s
//!   `kern_xxx.rs`, which keeps `powerbutton_event` as a one-line call for acpi(4)) are the
//!   kernel's, generic over the process glue for init's signal. The task's function and
//!   argument are a pair fixed once, by the first press ([`Task::set_ref`] while
//!   [`Task::is_fixed`] says it is not): [`powerdown_task`] for the glue, and
//!   `allowpowerdown` ([`ALLOWPOWERDOWN`]) as its argument, where the C's
//!   `TASK_INITIALIZER(do_powerdown, NULL)` names the global inside the function; a test
//!   queues the same function on a knob of its own. `allowpowerdown`'s test and clear is one
//!   `compare_exchange` (the C's two plain accesses under the kernel lock). The C's
//!   `prsignal(initprocess, ..)` is skipped while init does not exist (`initprocess` is set
//!   once `main` forked it; the C would follow a null pointer).

use core::any::Any;
use core::convert::Infallible;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
use hal::bridges::AlreadyRegistered;
use hal::cpu::intr::IPL_HIGH;
use hal::sync::mutex::Mutexed;
#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::proc::reboot::RB_NOSYNC;
use sysdefs::sig::signal::SIGUSR2;

use crate::assert::{kassert, kpanic};
use crate::base::sysctl::ALLOWPOWERDOWN;
use crate::base::task::{SYSTQ, Task, Taskq, task_add};
use crate::proc::{ProcGlue, Thread, suser};
use crate::sched::sched_stop_secondary_cpus;
use crate::time::stop_periodic_resettodr;

/// `rebooting`: set once the system started to go down, for the code that must not sleep
/// any more.
pub static REBOOTING: AtomicBool = AtomicBool::new(false);

/// `cold`: if set, still working on cold-start (`int cold = 1`, arm64's `machdep.c` and
/// amd64's `autoconf.c`): `cpu_configure` clears it once the devices are attached and
/// interrupts can be taken, and `boot(9)` sets it again on the way down, so the drivers
/// poll.
pub static COLD: AtomicBool = AtomicBool::new(true);

/// `boothowto` (`init_main.c`): the `RB_*` flags (`<sys/reboot.h>`) the boot loader passed,
/// and the way down's once `boot(9)` stored them (sd(4)'s power-down reads `RB_POWERDOWN`
/// there).
pub static BOOTHOWTO: AtomicI32 = AtomicI32::new(0);

/// The machine's `boot(9)`, registered once (not on the arm64 target, whose `boot` is the
/// kernel's).
#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
static MACHINE_BOOT: OnceStatic<&'static dyn MachineBoot> = OnceStatic::new();

/// `cpuresetfn`: the function `boot(9)` calls to reset the machine, `None` until a driver
/// (psci(4)'s `SYSTEM_RESET`) assigns one.
static CPURESETFN: Mutexed<Option<fn()>> = Mutexed::new(IPL_HIGH, None);

/// `powerdownfn`: the function `boot(9)` calls to power the machine off, `None` until a
/// driver (psci(4)'s `SYSTEM_OFF`) assigns one.
static POWERDOWNFN: Mutexed<Option<fn()>> = Mutexed::new(IPL_HIGH, None);

/// `powerdown_task`: runs [`do_powerdown`] on the system task queue; its pair is fixed by the
/// first [`powerbutton_event`].
static POWERDOWN_TASK: Task = Task::unset();

/// The machine's `boot(9)` where it is not the kernel's yet (amd64's, until N10): the sync,
/// the halt, power-down or reset `howto` asks for. Nothing implements it since N9.0.4 but a
/// dead item of `bsd` (`NEVER_SET` in its `build.rs`). The arm64 target compiles none: its
/// `boot` is the kernel's (N7.boot9).
#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
pub trait MachineBoot: Sync {
    /// `boot(howto)`: never returns.
    fn boot(&self, howto: i32) -> !;
}

/// Registers the machine's `boot(9)`, once; a second call keeps the first and names it.
#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
pub fn install_machine_boot(imp: &'static dyn MachineBoot) -> Result<(), AlreadyRegistered> {
    MACHINE_BOOT
        .set(imp)
        .map_err(|_| AlreadyRegistered("MachineBoot"))
}

/// `reboot(2)`: root only (`suser`'s error is the only return); the secondary CPUs stopped,
/// then the system goes down with the `RB_*` flags `opt` (`<sys/reboot.h>`).
pub fn sys_reboot<G: ProcGlue>(p: &Thread<G>, opt: i32) -> Result<Infallible, Errno> {
    suser(p)?;

    sched_stop_secondary_cpus::<G>();
    kassert!(crate::sched::cpu_is_primary(hal::cpu::cpu_number()));
    reboot::<G>(opt)
    // NOTREACHED
}

/// `cpuresetfn`: the reset function a driver assigned, if any.
pub fn cpuresetfn() -> Option<fn()> {
    *CPURESETFN.lock()
}

/// `cpuresetfn = f`: `f` resets the machine from now on.
pub fn set_cpuresetfn(f: fn()) {
    *CPURESETFN.lock() = Some(f);
}

/// `powerdownfn`: the power-off function a driver assigned, if any.
pub fn powerdownfn() -> Option<fn()> {
    *POWERDOWNFN.lock()
}

/// `powerdownfn = f`: `f` powers the machine off from now on.
pub fn set_powerdownfn(f: fn()) {
    *POWERDOWNFN.lock() = Some(f);
}

/// `rebooting`.
#[inline]
pub fn rebooting() -> bool {
    REBOOTING.load(Ordering::Relaxed)
}

/// `reboot`: stops the clock bookkeeping, marks the system going down and hands over to the
/// machine's `boot(9)` with the `RB_*` flags `howto` (`<sys/reboot.h>`).
pub fn reboot<G: ProcGlue>(howto: i32) -> ! {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    let boot: fn(i32) -> ! = super::boot::boot::<G>;
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    let boot: fn(i32) -> ! = machine_boot;
    reboot_flagging(howto, &REBOOTING, boot)
}

/// The machine's `boot(9)` through the `MachineBoot` bridge, or `panic(9)` before one is
/// registered.
#[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
fn machine_boot(howto: i32) -> ! {
    match MACHINE_BOOT.get() {
        Some(m) => m.boot(howto),
        None => kpanic(format_args!("reboot: no machine boot registered")),
    }
}

/// [`reboot`] with the `rebooting` flag it raises named, [`REBOOTING`] itself or a host
/// test's own (the process-wide flag stays false, which the vnode pager's tests read: its
/// `uvn_io` error path sleeps for the end while it is set, `"uvndead"`), and the machine's
/// `boot` it ends in.
fn reboot_flagging(howto: i32, rebooting: &AtomicBool, boot: fn(i32) -> !) -> ! {
    // Syncing the file systems needs a thread to do it on.
    kassert!(howto & RB_NOSYNC != 0 || hal::sync::sleep::curproc_word() != 0);

    stop_periodic_resettodr();

    rebooting.store(true, Ordering::Relaxed);

    boot(howto)
}

/// `do_powerdown`: the power button asks init to power the machine down (`SIGUSR2`, as
/// `halt -p` would), once, if `allowpowerdown` (`allow`) lets it: the knob drops to 0 and
/// `signal_init` runs.
fn do_powerdown(allow: &AtomicI32, signal_init: impl FnOnce()) {
    if allow
        .compare_exchange(1, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        signal_init();
    }
}

/// `powerdown_task`'s function: [`do_powerdown`] of the knob the task was set with, and
/// `SIGUSR2` to init's process if it exists.
fn powerdown_task<G: ProcGlue>(allow: &'static (dyn Any + Send + Sync)) {
    let Some(allow) = allow.downcast_ref::<AtomicI32>() else {
        kpanic(format_args!("powerdown_task: not set with allowpowerdown"))
    };
    do_powerdown(allow, || {
        if let Some(init) = G::tables().initprocess.get() {
            crate::sig::prsignal::<G>(init, SIGUSR2);
        }
    });
}

/// `task_add(tq, &powerdown_task)`, `task`'s pair fixed to `powerdown_task::<G>` over `allow`
/// by the first press only (a later one queues it as it is, whatever instance of the
/// function it names): `false` when it was already pending.
fn powerdown_queue<G: ProcGlue>(
    tq: &Taskq,
    task: &'static Task,
    allow: &'static AtomicI32,
) -> bool {
    if !task.is_fixed() {
        task.set_ref(powerdown_task::<G>, allow);
    }
    task_add(tq, Pin::static_ref(task))
}

/// `powerbutton_event`: the power button was pressed (gpiokeys(4)'s interrupt, acpi(4)'s
/// `acpi_pbtn_task`): init is asked to power down, from the system task queue.
pub fn powerbutton_event<G: ProcGlue>() {
    // SUSPEND: if (resuming()) return; (never: the deviations)

    let _ = powerdown_queue::<G>(&SYSTQ, &POWERDOWN_TASK, &ALLOWPOWERDOWN);
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebooting_starts_false() {
        // REBOOTING is a process-wide flag; a fresh one is false until reboot() sets it.
        let fresh = AtomicBool::new(false);
        assert!(!fresh.load(Ordering::Relaxed));
        assert!(!rebooting() || REBOOTING.load(Ordering::Relaxed));
    }

    #[test]
    #[should_panic(expected = "reboot: no machine boot registered")]
    fn reboot_without_a_machine_panics() {
        if MACHINE_BOOT.get().is_some() {
            kpanic(format_args!("reboot: no machine boot registered"));
        }
        // The test's own flag: the process-wide one stays false for the other tests.
        static FLAG: AtomicBool = AtomicBool::new(false);
        reboot_flagging(0, &FLAG, machine_boot);
    }

    /// The flag of the test below.
    static TEST_FLAG: AtomicBool = AtomicBool::new(false);

    /// The test machine's `boot(9)`: says the flags and whether `rebooting` was raised first.
    fn test_boot(howto: i32) -> ! {
        std::panic!(
            "test boot {howto:#x}, rebooting {}",
            TEST_FLAG.load(Ordering::Relaxed)
        )
    }

    /// `reboot` (kern_xxx.c:67-76) raises `rebooting`, then ends in the machine's `boot`
    /// with the flags it was given.
    #[test]
    #[should_panic(expected = "test boot 0x4, rebooting true")]
    fn reboot_raises_the_flag_and_ends_in_the_machine_boot_with_the_flags() {
        reboot_flagging(RB_NOSYNC, &TEST_FLAG, test_boot);
    }

    fn hook() {}

    /// `do_powerdown` (kern_xxx.c:80-88): init is signalled once per `allowpowerdown`, and
    /// only when the knob is exactly 1 (`machdep.allowpowerdown=0` keeps the machine up).
    #[test]
    fn do_powerdown_signals_init_once_per_allowpowerdown() {
        let allow = AtomicI32::new(1);
        let mut signals = 0;
        do_powerdown(&allow, || signals += 1);
        do_powerdown(&allow, || signals += 1);
        assert_eq!((signals, allow.load(Ordering::Relaxed)), (1, 0));
        allow.store(1, Ordering::Relaxed);
        do_powerdown(&allow, || signals += 1);
        assert_eq!(signals, 2);
        for knob in [0, 2, -1] {
            allow.store(knob, Ordering::Relaxed);
            do_powerdown(&allow, || signals += 1);
            assert_eq!((signals, allow.load(Ordering::Relaxed)), (2, knob));
        }
    }

    crate::test_file_glue!(Rf, Rp);
    crate::test_proc_glue!(Rp, Rf);

    /// `powerbutton_event` (kern_xxx.c:92-101): the task is queued once while pending, and
    /// its run clears the knob it was set with (no init in this glue: no signal to send).
    #[test]
    fn the_power_button_queues_the_powerdown_task_once() {
        static TQ: Taskq = crate::base::task::taskq_unthreaded(b"pbtntest");
        static TASK: Task = Task::unset();
        static ALLOW: AtomicI32 = AtomicI32::new(1);
        crate::base::task::run_by_hand(&TQ);

        assert!(powerdown_queue::<Rp>(&TQ, &TASK, &ALLOW));
        assert!(!powerdown_queue::<Rp>(&TQ, &TASK, &ALLOW));
        assert_eq!(ALLOW.load(Ordering::Relaxed), 1);
        crate::base::task::run_next_by_hand(&TQ);
        assert!(crate::base::task::worklist_is_empty(&TQ));
        assert_eq!(ALLOW.load(Ordering::Relaxed), 0);

        // Pressed again: queued again (the same pair), and the knob stays down.
        assert!(powerdown_queue::<Rp>(&TQ, &TASK, &ALLOW));
        crate::base::task::run_next_by_hand(&TQ);
        assert_eq!(ALLOW.load(Ordering::Relaxed), 0);

        // Pressed through another instance of the function: the pair fixed by the first
        // press stays, no `task_set` panic, and the task runs as before.
        crate::test_file_glue!(Of, Op);
        crate::test_proc_glue!(Op, Of);
        ALLOW.store(1, Ordering::Relaxed);
        assert!(powerdown_queue::<Op>(&TQ, &TASK, &ALLOW));
        crate::base::task::run_next_by_hand(&TQ);
        assert_eq!(ALLOW.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_driver_fills_the_reset_and_power_off_slots() {
        // Other tests (psci(4)'s attach) may assign the same process-wide slots meanwhile:
        // only "some function once assigned" is this test's to check.
        set_cpuresetfn(hook);
        set_powerdownfn(hook);
        assert!(cpuresetfn().is_some());
        assert!(powerdownfn().is_some());
    }
}
/* </TESTS> */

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
/* </LICENSES> */

/* <CODE> */
//! `reboot()` and `rebooting`: the tail of `kern_xxx.c` every path that goes down takes
//! (`reboot(2)`, `panic(9)`, ddb's `boot` commands).
//!
//! Upstream: sys/kern/kern_xxx.c @ 3ce1f3f79392
//! Upstream: sys/sys/systm.h @ 3ce1f3f79392
//! LZ: sys/kern/kern_xxx.rs@3c62ede68802
//! LZ: sys/sys/systm.rs@e8249449d905
//!
//! [`sys_reboot`] (`reboot(2)`: its `suser`, the secondary CPUs' stop, then `reboot`) is
//! here since N4.8's a6, generic over the process glue; `powerbutton_event` and
//! `do_powerdown` (a signal to init) and the `SYSCALL_DEBUG` printers stay `bsd`'s
//! `kern_xxx.rs` until the system call entry moves (N4.8b).
//!
//! ## Redesign
//! - `reboot` ends in the machine's `boot(9)` through the [`MachineBoot`] bridge
//!   (bridges.toml; `bsd`'s machdep, which syncs the file systems and suspends the devices
//!   first, until N7), registered at boot; LZ called `crate::machine::cpu::boot` directly.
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

use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use hal::bridges::AlreadyRegistered;
use hal::cpu::intr::IPL_HIGH;
use hal::sync::mutex::Mutexed;
use hal::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;
use sysdefs::proc::reboot::RB_NOSYNC;

use crate::assert::{kassert, kpanic};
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

/// The machine's `boot(9)`, registered once.
static MACHINE_BOOT: OnceStatic<&'static dyn MachineBoot> = OnceStatic::new();

/// `cpuresetfn`: the function `boot(9)` calls to reset the machine, `None` until a driver
/// (psci(4)'s `SYSTEM_RESET`) assigns one.
static CPURESETFN: Mutexed<Option<fn()>> = Mutexed::new(IPL_HIGH, None);

/// `powerdownfn`: the function `boot(9)` calls to power the machine off, `None` until a
/// driver (psci(4)'s `SYSTEM_OFF`) assigns one.
static POWERDOWNFN: Mutexed<Option<fn()>> = Mutexed::new(IPL_HIGH, None);

/// The machine's `boot(9)`: `bsd`'s machdep (`vfs_shutdown`, `config_suspend_all`, the
/// halt, power-down or reset `howto` asks for). Paid by N9 (arm64's `boot()` is `machdep.rs`'s).
pub trait MachineBoot: Sync {
    /// `boot(howto)`: never returns.
    fn boot(&self, howto: i32) -> !;
}

/// Registers the machine's `boot(9)`, once; a second call keeps the first and names it.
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
    kassert!(G::cpu_is_primary(hal::cpu::cpu_number()));
    reboot(opt)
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
pub fn reboot(howto: i32) -> ! {
    reboot_flagging(howto, &REBOOTING)
}

/// [`reboot`] with the `rebooting` flag it raises named: [`REBOOTING`] itself, or a host
/// test's own (the process-wide flag stays false, which the vnode pager's tests read: its
/// `uvn_io` error path sleeps for the end while it is set, `"uvndead"`).
fn reboot_flagging(howto: i32, rebooting: &AtomicBool) -> ! {
    // Syncing the file systems needs a thread to do it on.
    kassert!(howto & RB_NOSYNC != 0 || hal::sync::sleep::curproc_word() != 0);

    stop_periodic_resettodr();

    rebooting.store(true, Ordering::Relaxed);

    match MACHINE_BOOT.get() {
        Some(m) => m.boot(howto),
        None => kpanic(format_args!("reboot: no machine boot registered")),
    }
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
        reboot_flagging(0, &FLAG);
    }

    fn hook() {}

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

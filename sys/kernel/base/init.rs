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
//! init(8)'s start: `init_main.c`'s `start_init`, which process 1 runs from its first moment
//! to the `execve(2)` that makes it `/sbin/init`, and `check_console`; and the boot's
//! registrations, what `hal` calls in the kernel, given to it once before `main`. `main` and
//! its order are `bsd`'s (`sys/bsd/kern/init_main.rs`) until the next step of N9.14.
//!
//! The registrations run in two groups around the machine's early init (`initarm`), both on the
//! boot CPU, before interrupts and before any other CPU runs:
//!
//! - [`register_early`], the first thing the image does: what the early init itself may need
//!   and what reads nothing. The six take-once tokens, so no other code can hold one; the
//!   console table, `printf(9)` and the debugger, so a line, a panic or `boot -d` before
//!   `main()` goes where it goes later.
//! - [`register_late`], after the early init and just before `main()`: the rest, whose users
//!   start in `main()` (`uvm_init` is the first that may sleep). The kernel's answer to a
//!   fault waits on purpose: before the kernel map exists an early fault must end in the
//!   debugger, not in `uvm_fault`.
//!
//! That is the boot contract `hal`'s soundness rests on (`sys/hal/bridges.rs`,
//! `sys/hal/mem/trust.rs`): what `hal`'s allocators ask is the kernel's own, installed once.
//! Registering calls none of them. The interrupt controller installs itself at its attach
//! (`hal::cpu::intr::install`), and `uvm_init` gives the u-areas' memory.
//!
//! Upstream: sys/kern/init_main.c @ 3ce1f3f79392
//! LZ: sys/kern/init_main.rs@3c62ede68802
//!
//! ## Deviations
//! - Before the exec it installs the console stand-in (`kernel::dev::consfile`) at descriptors
//!   0, 1 and 2, which `init(8)` would get by opening `/dev/console`: a root without `/dev`
//!   still says why its init fails.
//! - The space for the arguments is lent to `start_init` for `uvm_map` alone and `panic(9)`
//!   answers a process without one, whose null the C would follow.
//!
//! ## Redesign
//! - The registrations (N9.14) were `bsd`'s (`hal_bridges_first` and `hal_bridges_register` in
//!   its `kern/hal_bridges.rs`): the kernel makes them itself, over its one glue [`Kern`].
//! - `start_init` (N9.8) was `bsd`'s, reached through a method of the processes' glue; it is a
//!   function over the glue, which `kernel::proc::fork`'s first step of process 1 calls.
//! - `start_init_exec`, a word that `main` stores and wakes, is private to [`init_may_exec`]
//!   (the store and the wakeup, as one step) and to the wait here.
//! - The arguments' copyouts take the boot flags as a value ([`init_args`]), so the page they
//!   make is tested without the machine's `boothowto`.

use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::arch::current::vmparam::USRSTACK;
use hal::sync::klock::kernel_unlock;
use hal::sync::sleep::{INFSLP, PWAIT};
use hal::syscall::ChildReturn;
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::proc::reboot::RB_SINGLE;
use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY, PROT_READ, PROT_WRITE};

use crate::assert::kpanic;
use crate::base::prf::{KernPrintf, Str, printf};
use crate::base::reboot::BOOTHOWTO;
use crate::base::vers::{self, Vers};
use crate::ddb::machine::KernDebugger;
use crate::dev::consfile::consfile_attach;
use crate::fs::lookup::{namei, ndinit};
use crate::fs::namei::{FOLLOW, LOOKUP, NiDirp};
use crate::fs::subr::vrele;
use crate::kern::Kern;
use crate::proc::exec::sys_execve;
use crate::proc::{ProcGlue, Thread};
use crate::sched::{KernelSleep, tsleep_nsec, wakeup_n};
use crate::trap::KernelTrap;
use crate::vm::map::{Vmspace, uvm_map};
use crate::vm::types::{
    PROT_MASK, UVM_FLAG_COPYONW, UVM_FLAG_FIXED, UVM_FLAG_OVERLAY, UVM_FLAG_STACK,
    UVM_UNKNOWN_OFFSET, uvm_mapflag,
};

/// The kernel's scheduler as `hal::sync::sleep`'s sleeps.
static KERNEL_SLEEP: KernelSleep<Kern> = KernelSleep::new();
/// What `hal`'s trap code asks for a kernel-mode fault (`hal::cpu::trap::KernelFault`): the
/// kernel's answer, over its threads.
static KERNEL_TRAP: KernelTrap<Kern> = KernelTrap::new();
/// The kernel's `printf(9)`, `log(9)` and `panic(9)`.
static KERN_PRINTF: KernPrintf<Kern> = KernPrintf::NEW;

/// The first group (the module docs), before the machine reads what the loader left: nothing
/// here reads anything, takes a lock or needs `curcpu()`. A second call changes nothing: a
/// token stays with its holder and each slot keeps its first implementation.
pub fn register_early() {
    // hal's take-once tokens, each to the one module that uses it. No code of the image has run
    // before this, an earlier take by anyone else panics the boot here, and any later one gets
    // `None`, so no other code holds one. uiomove(9)'s copies onto a kernel address its iovecs
    // name (a safe copy onto any address its holder names).
    crate::file::uio::kcopy_take();
    // mm(4)'s copies of physical memory (/dev/mem).
    crate::dev::arm64::mem::mem_kcopy_take();
    // ddb's `call` of any kernel address, whose faults come back: only the debugger's operator
    // names those addresses.
    crate::ddb::command::db_call_take();
    // uiomove(9)'s leg through a window onto an object's pages.
    crate::file::uio::window_kcopy_take();
    // The SCSI midlayer's copies of a transfer's data that the kernel has only as an address.
    crate::dev::scsi::scsiconf::xs_kcopy_take();
    // The buffer cache's copies of a busy buffer's data that a disk driver has only as one.
    crate::fs::buf::buf_kcopy_take();
    // The console table, whose `cn_tab` the machine's attach code selects.
    let _ = hal::bridges::register_console(&crate::dev::cons::CONSOLE);
    let _ = hal::bridges::register_printf(&KERN_PRINTF);
    // ddb's entry (`db_ktrap`) for the machine's trap code: a panic or `boot -d` in the early
    // init enters it.
    let _ = hal::cpu::trap::install_debugger(&KernDebugger);
}

/// The second group (the module docs), once, before `main()`: what `fork` returns in a child is
/// the ABI's, `child`, and `vers` says who the image is. A second call changes nothing.
pub fn register_late(child: ChildReturn, vers: &'static Vers) {
    let _ = hal::bridges::register_sleep(&KERNEL_SLEEP);
    // What hal's pool(9) and malloc(9) ask of the kernel (their pages, the uptime, yield()),
    // before the first of either.
    let _ = crate::base::pool::install::<Kern>();
    // What the machine's trap code asks for a kernel-mode fault, before the first thread runs.
    let _ = hal::cpu::trap::install(&KERNEL_TRAP);
    // arc4random(9), which hal's own users (the ASID allocator) reach through the slot.
    let _ = hal::bridges::register_random(&crate::dev::rnd::RANDOM);
    // The start of every new thread, with what fork(2) returns in a child.
    let _ = crate::proc::fork::init::<Kern>(child);
    // The device switch (the machine's cdevsw[] and bdevsw[]) for the special files, before the
    // first device vnode (cdevvp of the console, the root's bdevvp).
    let _ = crate::dev::arm64::conf::conf_init();
    // The system's identity, for the `kern.*` strings of sysctl(2) and the boot's banner.
    let _ = vers::set(vers);
}

/// `initpaths[]`: list of paths to try when searching for "init".
const INITPATHS: [&[u8]; 3] = [b"/sbin/init\0", b"/sbin/oinit\0", b"/sbin/init.bak\0"];

/// `_ALIGNBYTES`: the vector starts at a word, as every machine's mask rounds.
const ALIGNBYTES: usize = size_of::<usize>() - 1;

/// `start_init_exec`: semaphore for `start_init()`.
static START_INIT_EXEC: AtomicI32 = AtomicI32::new(0);

/// `start_init_exec = 1; wakeup((void *)&start_init_exec)`: `main` has the root mounted and the
/// kernel's threads made, so init may exec.
pub fn init_may_exec<G: ProcGlue>() {
    START_INIT_EXEC.store(1, Ordering::Relaxed);
    wakeup_n::<G>(ptr::from_ref(&START_INIT_EXEC).addr(), -1);
}

/// `check_console`: warns when `/dev/console` does not exist.
fn check_console<G: ProcGlue>(p: &Thread<G>) {
    let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::Sys(b"/dev/console"), p);
    match namei(&mut nd) {
        Err(Errno::ENOENT) => {
            printf(format_args!("warning: /dev/console does not exist\n"));
        }
        Err(error) => {
            printf(format_args!(
                "warning: /dev/console error {}\n",
                error as i32
            ));
        }
        Ok(()) => {
            if let Some(vp) = nd.ni_vp {
                vrele(vp);
            }
        }
    }
}

/// The faked-up `execve()` arguments of one attempt: the boot flags of `boothowto` (arg 1, if
/// any), the file name `path` (arg 0, NUL-terminated) and the argument vector, copied out below
/// the top of the argument page at `addr`. The user addresses of arg 0 and of the vector.
fn init_args(boothowto: i32, addr: usize, path: &[u8]) -> (UserPtr<u8>, UserPtr<usize>) {
    let mut ucp = addr + PAGE_SIZE;

    // Construct the boot flag argument.
    let mut flags = [0u8; 4];
    let mut flagsp = 0;
    flags[flagsp] = b'-';
    flagsp += 1;
    let mut options = false;

    if boothowto & RB_SINGLE != 0 {
        flags[flagsp] = b's';
        flagsp += 1;
        options = true;
    }
    // notyet: RB_FASTBOOT ('f').

    // Move out the flags (arg 1), if necessary.
    let mut arg1 = 0;
    if options {
        flags[flagsp] = 0;
        flagsp += 1;
        ucp -= flagsp;
        let _ = UserPtr::<u8>::new(ucp).copyout_slice(&flags[..flagsp]);
        arg1 = ucp;
    }

    // Move out the file name (also arg 0).
    ucp -= path.len();
    let _ = UserPtr::<u8>::new(ucp).copyout_slice(path);
    let arg0 = ucp;
    let mut uap = ucp & !ALIGNBYTES;

    // Move out the arg pointers.
    let mut push = |word: usize| {
        uap -= size_of::<usize>();
        let _ = UserPtr::<usize>::new(uap).copyout(&word);
    };
    push(0); // terminator
    if options {
        push(arg1);
    }
    push(arg0);

    (UserPtr::new(arg0), UserPtr::new(uap))
}

/// Start the initial user process; try exec'ing each pathname in "initpaths". The program
/// is invoked with one argument containing the boot flags.
pub(crate) fn start_init<G: ProcGlue>(p: &Thread<G>) {
    // Now in process 1.

    // Wait for main() to tell us that it's safe to exec.
    while START_INIT_EXEC.load(Ordering::Relaxed) == 0 {
        let ident = ptr::from_ref(&START_INIT_EXEC).addr();
        let _ = tsleep_nsec::<G>(ident, PWAIT, "initexec", INFSLP);
    }

    check_console(p);

    // Descriptors 0, 1 and 2 (see the module's deviations).
    if let Err(e) = consfile_attach(p) {
        printf(format_args!("init: console stand-in: error {}\n", e as i32));
    }

    // process 0 ignores SIGCHLD, but we can't
    p.process()
        .sigacts()
        .ps_sigflags
        .store(0, Ordering::Relaxed);

    // Need just enough stack to hold the faked-up "execve()" arguments.
    // MACHINE_STACK_GROWS_UP: neither amd64 nor arm64.
    let addr = USRSTACK - PAGE_SIZE;
    // The space is lent for this alone: execve(2) replaces it.
    let mapped = G::with_user_vmspace(p, |vm| match vm {
        Some(vm) => argument_page(vm, addr),
        None => kpanic(format_args!("init: no address space")),
    });
    if mapped.is_err() {
        kpanic(format_args!("init: couldn't allocate argument space"));
    }

    for path in INITPATHS {
        let (arg0, uap) = init_args(BOOTHOWTO.load(Ordering::Relaxed), addr, path);

        // Now try to exec the program. If can't for any reason other than it doesn't
        // exist, complain.
        match sys_execve(p, arg0, uap, UserPtr::new(0)) {
            Err(Errno::EJUSTRETURN) => {
                kernel_unlock(); // KERNEL_UNLOCK()
                return;
            }
            Err(Errno::ENOENT) => {}
            r => {
                let name = &path[..path.len() - 1];
                let error = r.err().map_or(0, |e| e as i32);
                printf(format_args!("exec {}: error {error}\n", Str(name)));
            }
        }
    }

    printf(format_args!("init: not found\n"));
    kpanic(format_args!("no init"));
}

/// The one page of init's stack at `addr` that holds the first exec's arguments.
fn argument_page(vm: &Vmspace, addr: usize) -> Result<(), Errno> {
    vm.vm_maxsaddr.store(addr, Ordering::Relaxed);
    vm.vm_minsaddr.store(addr + PAGE_SIZE, Ordering::Relaxed);
    let mut at = addr;
    uvm_map(
        &vm.vm_map,
        &mut at,
        PAGE_SIZE,
        None,
        UVM_UNKNOWN_OFFSET,
        0,
        uvm_mapflag(
            PROT_READ | PROT_WRITE,
            PROT_MASK,
            MAP_INHERIT_COPY,
            MADV_NORMAL,
            UVM_FLAG_FIXED | UVM_FLAG_OVERLAY | UVM_FLAG_COPYONW | UVM_FLAG_STACK,
        ),
    )
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The argument page of init's first exec, with and without the single-user flag; the first
    // group of registrations made twice.

    use std::assert_eq;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::proc::exec::testexec::Fx;
    use crate::testutil::USER_BASE;

    /// The string at `a` in user memory.
    fn cstr_at(a: usize) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        let n = UserPtr::<u8>::new(a).copyinstr(&mut b).unwrap();
        b.truncate(n - 1);
        b
    }

    #[test]
    fn a_second_take_of_the_boot_s_tokens_is_refused() {
        // The doubles first (they take four of the tokens and fill the printf slot, once for the
        // process): what a slot holds stays, whoever comes after.
        crate::testutil::install();
        register_early();
        // A token taken by somebody else would be a panic here.
        register_early();
        // Its holders keep them with no accessor: they are gone from hal, and the calls above
        // would have panicked had anybody else taken them.
        assert!(hal::user::KcopyToken::take().is_none());
        assert!(hal::user::PhysKcopyToken::take().is_none());
        assert!(hal::cpu::trap::DbCallToken::take().is_none());
        assert!(hal::user::WindowKcopyToken::take().is_none());
        assert!(hal::user::XsKcopyToken::take().is_none());
        assert!(hal::user::BufKcopyToken::take().is_none());
        assert!(hal::bridges::register_console(&crate::dev::cons::CONSOLE).is_err());
        assert!(hal::bridges::register_printf(&KERN_PRINTF).is_err());
        assert!(hal::cpu::trap::install_debugger(&KernDebugger).is_err());
    }

    #[test]
    fn init_s_arguments_lie_below_the_top_of_the_page() {
        let _fx = Fx::new();
        let addr = USER_BASE + 2 * PAGE_SIZE;
        let top = addr + PAGE_SIZE;
        let w = size_of::<usize>();
        for (howto, argv) in [
            (0, &[&b"/sbin/init"[..]][..]),
            (RB_SINGLE, &[b"/sbin/init", b"-s"]),
        ] {
            let (arg0, uap) = init_args(howto, addr, INITPATHS[0]);
            let words: Vec<usize> = (0..=argv.len())
                .map(|i| UserPtr::<usize>::new(uap.addr() + i * w).copyin().unwrap())
                .collect();
            // argv[0] is the path given to execve(2); the vector ends with NULL
            assert_eq!(words[0], arg0.addr());
            assert_eq!(words[argv.len()], 0);
            let strings: Vec<Vec<u8>> = words[..argv.len()].iter().map(|&a| cstr_at(a)).collect();
            assert_eq!(strings, argv);
            // the vector, aligned, then the name, then the flags up to the page's end
            assert_eq!(uap.addr() % w, 0);
            assert!(uap.addr() + words.len() * w <= arg0.addr());
            let flags = if howto == 0 { 0 } else { 3 };
            assert_eq!(arg0.addr() + INITPATHS[0].len() + flags, top);
        }
    }
}
/* </TESTS> */

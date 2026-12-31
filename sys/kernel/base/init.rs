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
//! System startup: `kern/init_main.c`. [`start`], which the image's first function calls, makes
//! the boot's registrations around the machine's early init; `main` initializes the world,
//! creates process 0, mounts the root file system, and forks to create init and the page
//! daemon (most of the hard work is done in the lower-level initialization routines,
//! `cpu_startup` among them); `start_init` is what process 1 runs from its first moment to the
//! `execve(2)` that makes it `/sbin/init`.
//!
//! The registrations, what `hal` calls in the kernel, run in two groups around the machine's early init (`machine_init`: arm64's `initarm`,
//! amd64's `init_x86_64`), both on the
//! boot CPU, before interrupts and before any other CPU runs:
//!
//! - [`register_early`], the first thing the image does: what the early init itself may need
//!   and what reads nothing. The six take-once tokens, so no other code can hold one; the
//!   console table, `printf(9)` and the debugger, so a line, a panic or `boot -d` before
//!   `main()` goes where it goes later.
//! - [`close_early`], right after it: what only the machine's start may make is not to be had any more.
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
//! - `main` takes no `framep` (unused in C) and never returns, as the C's loop never does.
//! - What the C does and this kernel has not is said on the console, in its place, once
//!   (`unported!`): `srp_startup`, `dostartuphooks`, `db_ctf_init`, the start times of the first
//!   processes, `uvm_swap_init`, and the aiodone and zero threads.
//! - `mountroot` with no root file system: where the C panics "cannot mount root", `main` prints
//!   `cannot mount root: no root file system` and goes on without a root vnode (process 0 and
//!   init get no current directory, and every `namei` fails with `ENOENT`).
//! - `pdevinit[]` is generated by `config(8)` into `ioconf.c`; here the machine's `ioconf` lists
//!   it (`kernel::dev::machine::ioconf`). `pdevinit_done` exists with and without `DIAGNOSTIC`.
//! - With feature `qemu` the self-tests of `kernel::selftest` run between the steps, and the run
//!   ends when init exits (`exit1`), with the status `xtask smoke` checks. `selftest=kthread` and
//!   `selftest=mpstress` start the secondary processors themselves, for the run ends there.
//! - Before the exec it installs the console stand-in (`kernel::dev::consfile`) at descriptors
//!   0, 1 and 2, which `init(8)` would get by opening `/dev/console`: a root without `/dev`
//!   still says why its init fails.
//! - The space for the arguments is lent to `start_init` for `uvm_map` alone and `panic(9)`
//!   answers a process without one, whose null the C would follow.
//!
//! ## Redesign
//! - The registrations (N9.14) were `bsd`'s (`hal_bridges_first` and `hal_bridges_register` in
//!   its `kern/hal_bridges.rs`): the kernel makes them itself, over its one glue [`Kern`].
//! - `main` (N9.14) was `bsd`'s; it moved as it was: the same calls in the same order, the same
//!   words. `SCHED_LOCK_INIT`, `smr_startup`, `tslp_init`, `sleep_queue_init` and `init_exec`
//!   have nothing left to run (statics and constants made whole). The first list inserts take
//!   the kernel lock for a moment, for the lists are its.
//! - The crate above gives the kernel what it cannot name, as a value: the facts of the table
//!   of system calls ([`AbiInfo`]).
//! - `start_init` (N9.8) was `bsd`'s, reached through a method of the processes' glue; it is a
//!   function over the glue, which `kernel::proc::fork`'s first step of process 1 calls.
//! - `start_init_exec`, a word that `main` stores and wakes, is private to [`init_may_exec`]
//!   (the store and the wakeup, as one step) and to the wait here.
//! - The arguments' copyouts take the boot flags as a value ([`init_args`]), so the page they
//!   make is tested without the machine's `boothowto`.

use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::arch::current::vmparam::{USRSTACK, VM_MAX_ADDRESS};
use hal::boot::LoaderArgs;
#[cfg(feature = "qemu")]
use hal::cpu::qemu::{ExitStatus, exit};
use hal::ds::pin::pin_static;
use hal::sync::klock::{self, kernel_lock, kernel_unlock};
use hal::sync::sleep::{INFSLP, PVM, PWAIT};
use hal::syscall::ChildReturn;
use hal::user::UserPtr;
use hal::vm::param::{ptoa, round_page, trunc_page};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::kernel::HZ;
use sysdefs::base::param::{ALIGNBYTES, PAGE_SIZE};
use sysdefs::base::syslimits::NZERO;
use sysdefs::base::types::Rlim;
use sysdefs::fs::mount::MNT_ROOTFS;
use sysdefs::proc::proc_::{P_SYSTEM, PS_SYSTEM, SONPROC};
use sysdefs::proc::reboot::{RB_GOODRANDOM, RB_SINGLE};
use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY, PROT_READ, PROT_WRITE};

use crate::assert::kpanic;
use crate::base::machine::machdep::{consinit, cpu_startup};
use crate::base::machine::machine_init;
use crate::base::param::{INITIALVNODES, NMBCLUST, TICK, TICK_NSEC};
use crate::base::prf::{KernPrintf, Str, printf, unported};
use crate::base::reboot::BOOTHOWTO;
use crate::base::task::taskq_init;
use crate::ddb::machine::KernDebugger;
use crate::dev::autoconf::{
    CONFIG_PENDING, KERN_CONFIG, config_init, config_process_deferred_mountroot, ioconf,
};
use crate::dev::consfile::consfile_attach;
use crate::dev::device::Aux;
use crate::dev::disk::disk_init;
use crate::dev::machine::autoconf::{cpu_configure, diskconf};
use crate::dev::rnd::{arc4random, random_start};
use crate::file::descrip::{fdinit, filedesc_init};
use crate::file::event::{kqueue_init, kqueue_init_percpu};
use crate::fs::init::{VFSCONFLIST, set_rootvnode, vfsinit};
use crate::fs::lockf::lf_init;
use crate::fs::lookup::{namei, ndinit};
use crate::fs::mount::mountlist_first;
use crate::fs::namei::{FOLLOW, LOOKUP, NiDirp};
use crate::fs::subr::{vref, vrele};
use crate::fs::vops::{VFS_ROOT, vop_unlock};
use crate::kern::{Kern, PGRP0, PROC0, PROCESS0, SESSION0, SIGACTS0};
use crate::net::domain::soinit;
use crate::net::if_::{ifinit, softnet_init, softnet_percpu};
use crate::net::mbuf::{mbcpuinit, mbinit};
use crate::proc::cred::{CredRef, Ucred};
use crate::proc::exec::sys_execve;
use crate::proc::fork::Start;
use crate::proc::resource::PlimitRef;
use crate::proc::thread::{kthread_create, kthread_run_deferred_queue};
use crate::proc::{
    FORK_FORK, MAXPROCESS, MAXTHREAD, PgrpRef, ProcGlue, Process, SessionRef, Thread,
};
use crate::sched::{KernelSleep, tsleep_nsec, wakeup_n};
use crate::sig::{SigactsRef, siginit, signal_init};
use crate::time::clockintr::clockqueue_init;
use crate::trap::KernelTrap;
use crate::vm::glue::uvm_init_limits;
use crate::vm::init::uvm_init;
use crate::vm::map::{Vmspace, uvm_map, uvmspace_alloc_kernel};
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
fn register_early() {
    // hal's take-once tokens, each to the one module that uses it. No code of the image has run
    // before this, an earlier take by anyone else panics the boot here, and any later one gets
    // `None`, so no other code holds one. uiomove(9)'s copies onto a kernel address its iovecs
    // name (a safe copy onto any address its holder names).
    crate::file::uio::kcopy_take();
    // mm(4)'s copies of physical memory (/dev/mem).
    crate::dev::mm::mem_kcopy_take();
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
    // What hal's pool(9) and malloc(9) ask of the kernel (their pages, the uptime, yield()),
    // before the first of either: amd64's start makes the extent of its I/O ports, of records of
    // its own.
    let _ = crate::base::pool::install::<Kern>();
    // ddb's entry (`db_ktrap`) for the machine's trap code: a panic or `boot -d` in the early
    // init enters it.
    let _ = hal::cpu::trap::install_debugger(&KernDebugger);
}

/// What only the machine's start may make, closed after it: hal's memory for the crash dump, where
/// there is such a thing. Before the first thread runs, so that no other code gets one.
fn close_early() {
    #[cfg(any(not(target_os = "none"), target_arch = "x86_64"))]
    hal::user::DumpBounce::close();
}

/// The second group (the module docs), once, before `main()`: what `fork` returns in a child is
/// the ABI's, `child`. A second call changes nothing.
fn register_late(child: ChildReturn) {
    let _ = hal::bridges::register_sleep(&KERNEL_SLEEP);
    // What the machine's trap code asks for a kernel-mode fault, before the first thread runs.
    let _ = hal::cpu::trap::install(&KERNEL_TRAP);
    // arc4random(9), which hal's own users (the ASID allocator) reach through the slot.
    let _ = hal::bridges::register_random(&crate::dev::rnd::RANDOM);
    // The start of every new thread, with what fork(2) returns in a child.
    let _ = crate::proc::fork::init::<Kern>(child);
    // The device switch (the machine's cdevsw[] and bdevsw[]) for the special files, before the
    // first device vnode (cdevvp of the console, the root's bdevvp).
    let _ = crate::dev::machine::conf::conf_init();
}

/// What the kernel takes from the crate of the system calls, which it never names (decision 52):
/// the image hands it down with [`start`].
pub struct AbiInfo {
    /// The numbers the table of system calls has.
    pub syscalls: u32,
    /// Those of them with a function of their own.
    pub native: u32,
    /// What `fork(2)` returns in a child.
    pub child_return: ChildReturn,
}

/// The kernel's start: the image's first function calls it with what the loader left, on the
/// boot CPU and its boot stack. `initarm` between the two groups of registrations, a line about
/// the system calls, and [`main`], which never returns.
pub fn start(args: LoaderArgs, abi: &'static AbiInfo) -> ! {
    register_early();
    // boot(8) passes only its flags: a self-test word is the preset the image builder wrote
    // into this kernel file (`xtask efiboot-image --selftest`).
    #[cfg(feature = "qemu")]
    crate::selftest::preset_apply();
    if let Err(why) = machine_init(args) {
        // The machine's own `panic(9)`s, all before the console: the text is in the message buffer,
        // and under feature `qemu` on the emulator's error output (`hal::boot::early_write`).
        kpanic(format_args!("{why}"));
    }
    close_early();
    register_late(abi.child_return);
    printf(format_args!(
        "abi: {} syscalls, {} native\n",
        abi.syscalls, abi.native
    ));
    main()
}

/// `copyright`: printed right after the console comes up.
const COPYRIGHT: &str = "Copyright (c) 1982, 1986, 1989, 1991, 1993\n\
\tThe Regents of the University of California.  All rights reserved.\n\
Copyright (c) 1995-2026 OpenBSD. All rights reserved.  https://www.OpenBSD.org\n";

/// `main`: the machine-independent start of the kernel, in the C's order, once the machine is
/// set up ([`start`] calls it).
fn main() -> ! {
    // Initialize the current process pointer (curproc) before any possible traps/probes to
    // simplify trap processing.
    let p: &'static Thread<Kern> = &PROC0;
    hal::cpu::thread::set_current_static(Some(pin_static(p)));
    crate::sched::set_thread_cpu(p, hal::cpu::cpu_number());

    // Initialize timeouts.
    crate::time::timeout::startup(HZ, TICK, TICK_NSEC);

    // Attempt to find console and initialize in case of early panic or other messages.
    config_init(&KERN_CONFIG); // init autoconfiguration data structures
    consinit();

    printf(format_args!("{COPYRIGHT}\n"));

    // KUBSAN and WITNESS are kernel options this configuration does not have.

    // KERNEL_LOCK_INIT(), and what a mutex(9) that waits asks of the CPUs.
    klock::init();
    hal::sync::mutex::init_parking();
    // SCHED_LOCK_INIT(): hal::cpu::thread::SCHED_LOCK is made at IPL_SCHED.

    // rw_obj_init(): the lock objects are hal's (`"rwobjpl"`, hal::sync::rwlock::SharedRwlock).
    if hal::sync::rwlock::init_shared().is_err() {
        kpanic(format_args!("rw_obj_init: cannot make rwobjpl"));
    }
    uvm_init();
    #[cfg(feature = "qemu")]
    {
        #[cfg(target_os = "none")]
        crate::selftest::mem::pmap_kernel_mapping();
        crate::selftest::mem::malloc_pool_stress();
        if crate::selftest::trap_requested() {
            crate::selftest::dev::trap_bad_access();
        }
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        if crate::selftest::special_requested() {
            crate::selftest::dev::special_stacks();
        }
    }
    disk_init(); // must come before autoconfiguration
    crate::tty::tty_init::<Kern>(); // initialise tty's
    cpu_startup();
    #[cfg(feature = "qemu")]
    {
        // The buffer cache is the kernel lock's; `main` does not hold it yet.
        kernel_lock();
        crate::selftest::mem::buffer_cache();
        crate::selftest::mem::pager_map();
        kernel_unlock();
    }

    random_start(BOOTHOWTO.load(Ordering::Relaxed) & RB_GOODRANDOM != 0); // Start the flow

    // Initialize mbuf's. Do this now because we might attempt to allocate mbufs or mbuf
    // clusters during autoconfiguration.
    mbinit(&NMBCLUST);
    #[cfg(feature = "qemu")]
    crate::selftest::mem::mbuf_chains();

    // NSTOEPLITZ > 0 (`pf` needs `stoeplitz`): draw the system Toeplitz key and fill its cache
    // before sockets, pf and the drivers can hash with it.
    crate::net::toeplitz::stoeplitz_init();

    // Initialize sockets.
    soinit::<Kern>();

    // Initialize SRP subsystem.
    let _ = unported!("srp_startup");

    // Initialize SMR subsystem: `smr_startup` (the C's queue head and wakeup timeout) has
    // nothing left to do, `hal::sync::smr`'s queues being statics (N6.0).

    // Initialize process and pgrp structures.
    crate::proc::procinit::<Kern>(
        MAXTHREAD.load(Ordering::Relaxed),
        MAXPROCESS.load(Ordering::Relaxed),
    );

    // Initialize file locking.
    lf_init();

    // Initialize filedescriptors.
    if filedesc_init::<Kern>().is_err() {
        kpanic(format_args!("filedesc_init: cannot make the pools"));
    }

    // Initialize pipes.
    crate::file::pipe::pipe_init();

    // Initialize kqueues.
    if kqueue_init::<Kern>().is_err() {
        kpanic(format_args!("kqueue_init: cannot make the pools"));
    }

    // Initialize futexes.
    crate::sched::futex::futex_init();
    // tslp_init: `crate::sched::thrsleep`'s buckets are const initialisers; nothing to run.

    // Create credentials.
    let mut cr = Ucred::new();
    cr.cr_ngroups.set(1); // group 0
    drop(p.set_cred(CredRef::new(cr)));

    // Create process 0 (the swapper).
    let pr: &'static Process<Kern> = &PROCESS0;
    crate::proc::fork::process_initialize(pr, pin_static(p));
    pr.set_main_static(pin_static(p));
    Kern::tables().set_process0(pr, pin_static(p));

    // The lists are the kernel lock's: `main` takes it around them (one CPU runs).
    kernel_lock();
    {
        let mut w = klock::witness();
        let t = Kern::tables();
        t.allprocess.insert_head(&mut w, pin_static(pr));
        t.pidhash(0).insert_head(&mut w, pin_static(pr));
    }
    pr.ps_flags.fetch_or(PS_SYSTEM, Ordering::Relaxed);

    // Set the default routing table/domain.
    pr.ps_rtableid.store(0, Ordering::Relaxed);

    {
        let mut w = klock::witness();
        let t = Kern::tables();
        t.allproc.insert_head(&mut w, pin_static(p));
        drop(pr.set_pgrp(&mut w, Some(PgrpRef::Static(&PGRP0))));
        t.tidhash(0).insert_head(&mut w, pin_static(p));
        t.pgrphash(0).insert_head(&mut w, pin_static(&PGRP0));
        PGRP0.pg_members.insert_head(&mut w, pin_static(pr));
        *PGRP0.pg_session.get_mut(&mut w) = Some(SessionRef::Static(&SESSION0));
    }
    SESSION0.set_leader(Some(pr));
    kernel_unlock();

    p.p_flag.fetch_or(P_SYSTEM, Ordering::Relaxed);
    p.set_stat(SONPROC);
    pr.ps_nice.set(NZERO as u8);
    pr.set_comm(b"swapper");

    // Init timeouts
    crate::sched::sleep_timeout_init(p);

    // Init signal state, file descriptor table, limits and the prototype map of process 0.
    signal_init();
    pr.set_sigacts(SigactsRef::Static(&SIGACTS0));
    siginit(pr);
    pr.set_fd(fdinit());
    let free = ptoa(UVMEXP.free.load(Ordering::Relaxed) as usize);
    drop(
        pr.set_limit(PlimitRef::new(crate::proc::resource::lim_startup(
            crate::file::MAXFILES.load(Ordering::Relaxed) as usize,
            free as Rlim,
            PAGE_SIZE,
        ))),
    );
    // vmspace0: uvmspace_init(&vmspace0, pmap_kernel(), ..), an item of "vmsppl" (the
    // kernel's vmspaces have one constructor), which process 0 holds for ever.
    let vm0 = uvmspace_alloc_kernel(round_page(0), trunc_page(VM_MAX_ADDRESS));
    drop(p.set_vmspace(Some(vm0.clone())));
    let prev = PROCESS0.set_vmspace(Some(vm0));
    crate::kassert!(prev.is_none()); // process 0 had none

    hal::cpu::thread::boot_uarea(pin_static(p)); // XXX (hal's proc0 u-area, E4)
    // A copy's recovery is the running thread's, which exists on every machine from here on.
    #[cfg(all(feature = "qemu", target_os = "none"))]
    crate::selftest::mem::faults_come_back();

    // Charge root for one process.
    crate::proc::chgproccnt::<Kern>(0, 1);

    // Initialize run queues
    crate::sched::sched_init::<Kern>();
    // sleep_queue_init(): the sleep queues are crate::sched's, empty when made.
    let cpu = hal::cpu::cpu_number();
    clockqueue_init(cpu, crate::sched::cpu_is_primary(cpu));
    crate::sched::sched_init_cpu::<Kern>(cpu);
    // ci->ci_randseed, the randomized statclock's, which its queue keeps.
    crate::time::clockintr::set_randseed(cpu, (arc4random() & 0x7fff_ffff) + 1);

    // Initialize timeouts in process context.
    crate::time::timeout::proc_init();

    // Initialize task queues
    taskq_init();

    // Initialize the interface/address trees
    ifinit();
    softnet_init();

    // Lock the kernel on behalf of proc0.
    kernel_lock(); // KERNEL_LOCK()

    // NMPATH: not configured.

    // Configure the devices
    cpu_configure();
    #[cfg(feature = "qemu")]
    if crate::selftest::uart_requested() {
        crate::selftest::dev::uart_echo();
    }

    // Configure virtual memory system, set vm rlimits: process 0's limits, which nothing
    // shares yet (no fork has run), placed again.
    if let Some(l) = PROCESS0.limit() {
        let mut limit0 = *l;
        uvm_init_limits(&mut limit0);
        drop(PROCESS0.set_limit(PlimitRef::new(limit0)));
    }

    // Per CPU memory allocation
    hal::mem::pool::percpu_init();

    // Reduce softnet threads to number of CPU
    softnet_percpu();

    // Initialize the file systems.
    #[cfg(any(feature = "nfsserver", feature = "nfsclient"))]
    crate::fs::nfs::nfs_subs::nfs_init::<Kern>(); // initialize server/shared data
    vfsinit(&VFSCONFLIST, INITIALVNODES);

    // What the machine's clocks say of each other, before any of them interrupts.
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    crate::selftest::time::clocks_agree();

    // Start real time and statistics clocks.
    crate::time::clock::initclocks();
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::com_requested() {
        exit(if crate::selftest::com::com_check() {
            ExitStatus::Success
        } else {
            ExitStatus::Failure
        });
    }
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::intr_requested() {
        exit(if crate::selftest::intr::intr_check() {
            ExitStatus::Success
        } else {
            ExitStatus::Failure
        });
    }
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::pci_requested() {
        exit(if crate::selftest::pci::pci_check() {
            ExitStatus::Success
        } else {
            ExitStatus::Failure
        });
    }
    #[cfg(feature = "qemu")]
    if crate::selftest::clock_requested() {
        crate::selftest::time::clock_check();
    }

    // SYSVSHM / SYSVSEM / SYSVMSG: not ported.

    // Create default routing table before attaching lo0.
    crate::net::rtable::rtable_init(&crate::net::domain::DOMAINS);

    // Attach pseudo-devices.
    for pdev in ioconf().pdevinit {
        if pdev.count > 0 {
            (pdev.attach)(pdev.count);
        }
    }
    crate::net::if_::PDEVINIT_DONE.store(true, Ordering::Relaxed);

    // CRYPTO (option CRYPTO in GENERIC)
    crate::crypto::crypto::crypto_init();
    crate::crypto::cryptosoft::swcr_init();

    // Initialize protocols.
    crate::net::domain::kern_domaininit();

    crate::base::log::initconsbuf();

    // GPROF / DDBPROF: not configured.

    // Enable per-CPU data.
    mbcpuinit();
    kqueue_init_percpu::<Kern>();
    hal::vm::pmap::init_percpu();
    crate::vm::init::uvm_init_percpu();
    crate::dev::evcount::evcount_init_percpu();

    // init exec: init_exec (exec_conf.c) computes exec_maxhdrsz from execsw[], which is a
    // constant table here, so exec_maxhdrsz is a const fn (sys/exec.rs).

    // Start the scheduler
    crate::sched::scheduler_start::<Kern>();

    // Create process 1 (init(8)). We do this now, as Unix has historically had init be
    // process 1, and changing this would probably upset a lot of people.
    let Ok(initproc) = crate::proc::fork::fork1(pin_static(&PROC0), FORK_FORK, Start::Init) else {
        kpanic(format_args!("fork init"));
    };
    if Kern::tables()
        .initprocess
        .set(initproc.process.clone())
        .is_err()
    {
        kpanic(format_args!("fork init: initprocess set twice"));
    }

    // Create any kernel threads whose creation was deferred because initprocess had not yet
    // been created.
    kthread_run_deferred_queue();

    // Now that device driver threads have been created, wait for them to finish any deferred
    // autoconfiguration. Note we don't need to lock this semaphore, since we haven't booted
    // any secondary processors, yet.
    while CONFIG_PENDING.load(Ordering::Relaxed) != 0 {
        let _ = tsleep_nsec::<Kern>(
            ptr::from_ref(&CONFIG_PENDING).addr(),
            PWAIT,
            "cfpend",
            INFSLP,
        );
    }

    let _ = unported!("dostartuphooks");

    // NVSCSI: not configured.
    // NSOFTRAID > 0: the kernel's softraid(4).
    let _ = crate::dev::autoconf::config_rootfound(b"softraid", &Aux::Typed(&()));

    // Configure root/swap devices
    diskconf();
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::disk_requested() {
        crate::selftest::disk::disk_check();
    }
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::dump_requested() {
        crate::selftest::mem::dump_marks(crate::base::memmap::mem_clusters());
    }
    #[cfg(all(feature = "qemu", target_os = "none"))]
    if crate::selftest::acpilock_requested() {
        crate::selftest::sched::keep_acpi_lock();
    }

    // Make debug symbols available in ddb.
    let _ = unported!("db_ctf_init");

    // (*mountroot)(): the kernel's root choice (`crate::dev::disk`).
    let mounted = match crate::dev::disk::mountroot::<Kern>() {
        None => {
            // The C panics "cannot mount root" here; this kernel says so and goes on (see
            // the module's deviations): with no root, `start_init` finds no init and panics.
            printf(format_args!("cannot mount root: no root file system\n"));
            false
        }
        Some(r) => {
            if r.is_err() {
                kpanic(format_args!("cannot mount root"));
            }
            true
        }
    };

    if mounted {
        let Some(rootmp) = mountlist_first::<Kern>(false) else {
            kpanic(format_args!("cannot mount root"));
        };
        rootmp.set_flag(rootmp.flag() | MNT_ROOTFS);

        // Get the vnode for '/'. Set p->p_fd->fd_cdir to reference it.
        let Ok(root) = VFS_ROOT(rootmp) else {
            kpanic(format_args!("cannot find root vnode"));
        };
        set_rootvnode(Some(root));
        p.fd().set_cdir(Some(root));
        vref(root);
        let _ = vop_unlock(root);
        p.fd().set_rdir(None);

        // Now that root is mounted, we can fixup initprocess's CWD info. All other
        // processes are kthreads, which merely share proc0's CWD info.
        let initpr = &initproc.process;
        initpr.fd().set_cdir(Some(root));
        vref(root);
        initpr.fd().set_rdir(None);
    }

    // Now can look at time, having had a chance to verify the time from the file system.
    let _ = unported!("nanouptime (process start times)");

    let _ = unported!("uvm_swap_init");

    // Create the pageout, reaper, cleaner, update, aiodone and page zeroing kernel threads.
    if crate::vm::pdaemon::start().is_err() {
        kpanic(format_args!("fork pagedaemon"));
    }
    if crate::proc::exit::start_reaper::<Kern>().is_err() {
        kpanic(format_args!("fork reaper"));
    }
    // Create the cleaner daemon kernel thread (`cleanerproc`: the thread names itself to the
    // cache, `crate::fs::bio::buf_daemon`).
    if kthread_create::<Kern>(b"cleaner", Start::Cleaner).is_err() {
        kpanic(format_args!("fork cleaner"));
    }
    // Create the update daemon kernel thread (`syncerproc`: the thread names itself to the
    // cache, `crate::fs::sync::syncer_thread`).
    if kthread_create::<Kern>(b"update", Start::Syncer).is_err() {
        kpanic(format_args!("fork update"));
    }
    let _ = unported!("kthread_create (aiodoned, zerothread: M7)");
    #[cfg(feature = "qemu")]
    if crate::selftest::kthread_requested() {
        // The M5 exit criterion: the run ends here, before init gets to exec. With
        // MULTIPROCESSOR the secondary processors start first (main's own call below is not
        // reached), so that the two threads can ping-pong across CPUs (M11a).
        crate::dev::machine::cpu::cpu_boot_secondary_processors();
        crate::selftest::sched::cpus_running();
        crate::selftest::sched::kthread_pingpong();
        exit(ExitStatus::Success);
    }
    #[cfg(feature = "qemu")]
    if crate::selftest::mpstress_requested() {
        // M11a's exit test: pool(9) and uvm_pmemrange on every CPU at once. With
        // MULTIPROCESSOR the secondary processors start first, as for selftest=kthread.
        crate::dev::machine::cpu::cpu_boot_secondary_processors();
        crate::selftest::sched::cpus_running();
        if crate::selftest::sched::mpstress() {
            exit(ExitStatus::Success);
        }
        exit(ExitStatus::Failure);
    }
    #[cfg(feature = "qemu")]
    if crate::selftest::vio_requested() {
        // The M7b network card check: the softnet thread exists since
        // kthread_run_deferred_queue.
        crate::selftest::net::vio_check();
        exit(ExitStatus::Success);
    }
    #[cfg(feature = "qemu")]
    if crate::selftest::taskq_requested() {
        // The systq and systqmp threads exist since kthread_run_deferred_queue.
        crate::selftest::sched::taskq_check();
        exit(ExitStatus::Success);
    }
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::fpu_requested() {
        exit(if crate::selftest::fpu::fpu_check() {
            ExitStatus::Success
        } else {
            ExitStatus::Failure
        });
    }
    #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
    if crate::selftest::tlb_requested() || crate::selftest::storm_requested() {
        crate::dev::machine::cpu::cpu_boot_secondary_processors();
        crate::selftest::sched::cpus_running();
        let check = if crate::selftest::storm_requested() {
            crate::selftest::ipi::storm_check
        } else {
            crate::selftest::ipi::tlb_check
        };
        exit(if check() {
            ExitStatus::Success
        } else {
            ExitStatus::Failure
        });
    }
    // Kernel pages reused under a user pmap.
    #[cfg(feature = "qemu")]
    crate::selftest::mem::pmap_reuse();

    // Boot the secondary processors.
    crate::dev::machine::cpu::cpu_boot_secondary_processors();
    #[cfg(feature = "qemu")]
    {
        crate::selftest::sched::cpus_running();
        crate::selftest::time::clockintr_percpu();
    }

    // The network self-test of every default boot, once every CPU runs (M13): the softnet
    // thread, the timeouts and the interface's interrupts run from here on, and a driver
    // whose queue interrupts sit on the application processors (vmx(4) through intrmap(9))
    // can pass intr_barrier, which waits for the handler's CPU to go through the scheduler.
    #[cfg(feature = "qemu")]
    crate::selftest::net::ping_gateway();

    // Now that all CPUs partake in scheduling, start SMR thread.
    crate::base::smr::start::<Kern>();

    config_process_deferred_mountroot();

    // The frame buffers have attached (arm64's simplefb waits for the root, as above):
    // selftest=fb draws on the first one as wsdisplay would (M13).
    #[cfg(feature = "qemu")]
    if crate::selftest::fb_requested() {
        crate::dev::rasops::fbtest::fb_check();
    }
    // selftest=wscons reports where wsdisplay's screens draw (M13).
    #[cfg(feature = "qemu")]
    if crate::selftest::wscons_requested() {
        crate::dev::rasops::fbtest::wscons_grid();
    }
    // Okay, now we can let init(8) exec! It's off to userland!
    init_may_exec::<Kern>();

    // Start the idle pool page garbage collector
    crate::base::pool::pool_gc_start();

    crate::time::start_periodic_resettodr();

    // proc0: nothing to do, back to sleep
    loop {
        let _ = tsleep_nsec::<Kern>(ptr::from_ref(p).addr(), PVM, "scheduler", INFSLP);
    }
}

/// `initpaths[]`: list of paths to try when searching for "init".
const INITPATHS: [&[u8]; 3] = [b"/sbin/init\0", b"/sbin/oinit\0", b"/sbin/init.bak\0"];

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
                #[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
                {
                    if crate::selftest::iretq_requested() {
                        hal::cpu::qemu::refuse_way_out();
                    }
                    if crate::selftest::sysret_requested() {
                        hal::cpu::qemu::way_out_by_address();
                    }
                }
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

    use sysdefs::base::types::Paddr;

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
        // Nor is the crash dump's memory to be had after the machine's start, which has none here.
        close_early();
        let page = Paddr::new(ptr::from_ref(&KERN_PRINTF).addr() & !(PAGE_SIZE - 1));
        assert!(hal::user::DumpBounce::keep(page, PAGE_SIZE, []).is_none());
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

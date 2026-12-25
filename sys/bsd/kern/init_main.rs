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
//! System startup: `kern/init_main.c`. Initialize the world, create process 0, mount root
//! filesystem, and fork to create init and pagedaemon. Most of the hard work is done in the
//! lower-level initialization routines including `startup()`, which does memory initialization
//! and autoconfiguration.
//!
//! Upstream: sys/kern/init_main.c @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M2 ports the skeleton of `main()`: the console comes up, the
//! copyright prints, and every later step is called in the C's order, each one reporting itself
//! as unported until its subsystem lands. `copyright`, `boothowto`, `db_active`, `proc0`,
//! `process0`, `pgrp0` and `session0` are here; the kernel threads arrive with M5-b2 and M6,
//! `start_init` and `check_console` are `kernel::base::init`'s (N9.8); M7b brings `ifinit`,
//! `softnet_init` and the pseudo-device attach (`pdevinit[]`, `pdevinit_done`), then
//! `rtable_init` and `domaininit` (the IPv4 and routing domains); the socket layer adds
//! `soinit` and the UNIX domain. M11a: the kernel lock (`KERNEL_LOCK_INIT`, `KERNEL_LOCK`
//! on behalf of proc0), `cpu_boot_secondary_processors`, `smr_startup` and `smr_startup_thread`
//! (since N6.0 `kernel::base::smr::start`; `smr_startup` has nothing left to do).
//!
//! ## Deviations
//! - With `MULTIPROCESSOR` and `qemu`, `selftest=kthread` starts the secondary processors
//!   itself before its ping-pong (the run ends there), and every run prints `selftest: N
//!   cpus running` after `cpu_boot_secondary_processors`, then checks that every CPU
//!   dispatches its clock interrupts with a monotonic uptime (M11b,
//!   `kernel::selftest::time::clockintr_percpu`); `selftest=mpstress` starts them before the
//!   pool and pmemrange stress on every CPU (M11a's exit test). The network self-test of every
//!   `qemu` boot (`kernel::selftest::net::ping_gateway`) runs after the secondary processors
//!   boot (M13).
//! - `main()` takes no `framep` (unused in C) and never returns, as the C's loop never does.
//! - With feature `qemu` the run ends when init exits (`exit1`), with the status `xtask smoke`
//!   checks; proc0 goes back to sleep as in C.
//! - `pdevinit[]` is generated by `config(8)` into `ioconf.c`; here each architecture's
//!   `ioconf.rs` lists it (`kernel::dev::arm64::autoconf::ioconf`; `pf`, `pflog`, `pty`
//!   and `loop` are ported). `pdevinit_done` exists with and without `DIAGNOSTIC` (an atomic flag).
//! - `mountroot` is NULL (`setroot`, `subr_disk.c`, and every file system are stage 2): where
//!   the C panics "cannot mount root", `main` prints `cannot mount root: no root file
//!   system` and goes on without a root vnode (process 0 and init get no current
//!   directory, and every `namei` fails with `ENOENT`). When a `mountroot` exists, the C's
//!   sequence runs: `MNT_ROOTFS`, `VFS_ROOT` into `rootvnode`, the current directories of
//!   process 0 and init.

use core::ptr;
use core::sync::atomic::Ordering;

use crate::conf::param::{HZ, INITIALVNODES, NMBCLUST, TICK, TICK_NSEC};
use crate::net::if_::ifinit;
use crate::unported;
use hal::arch::current::param::PAGE_SIZE;
use hal::ds::pin::pin_static;
use hal::sync::klock::{self, kernel_lock, kernel_unlock};
use hal::sync::sleep::{INFSLP, PVM, PWAIT};
use hal::vm::param::{ptoa, round_page, trunc_page};
use hal::vm::uvmexp::UVMEXP;
use kernel::Kern;
use kernel::assert::kpanic;
use kernel::base::arm64::machdep::{consinit, cpu_startup};
use kernel::base::prf::printf;
use kernel::base::task::taskq_init;
use kernel::dev::arm64::autoconf::{KERN_CONFIG, cpu_configure, diskconf, ioconf};
use kernel::dev::autoconf::{CONFIG_PENDING, config_init, config_process_deferred_mountroot};
use kernel::dev::device::Aux;
use kernel::dev::disk::disk_init;
use kernel::dev::rnd::{arc4random, random_start};
use kernel::file::descrip::{fdinit, filedesc_init};
use kernel::file::event::{kqueue_init, kqueue_init_percpu};
use kernel::fs::init::{VFSCONFLIST, set_rootvnode, vfsinit};
use kernel::fs::lockf::lf_init;
use kernel::fs::mount::mountlist_first;
use kernel::fs::subr::vref;
use kernel::fs::vops::{VFS_ROOT, vop_unlock};
use kernel::net::domain::soinit;
use kernel::net::if_::{softnet_init, softnet_percpu};
use kernel::net::mbuf::{mbcpuinit, mbinit};
use kernel::proc::cred::{CredRef, Ucred};
use kernel::proc::fork::Start;
use kernel::proc::resource::PlimitRef;
use kernel::proc::thread::{kthread_create, kthread_run_deferred_queue};
use kernel::proc::{
    FORK_FORK, MAXPROCESS, MAXTHREAD, P_SYSTEM, PS_SYSTEM, PgrpRef, ProcGlue as _, Process,
    SONPROC, SessionRef, Thread,
};
use kernel::sched::{NZERO, tsleep_nsec};
use kernel::sig::{SigactsRef, siginit, signal_init};
use kernel::time::clockintr::clockqueue_init;
use kernel::vm::glue::uvm_init_limits;
use kernel::vm::init::uvm_init;
use kernel::vm::map::uvmspace_alloc_kernel;
use sysdefs::base::types::Rlim;
use sysdefs::fs::mount::MNT_ROOTFS;
use sysdefs::proc::reboot::RB_GOODRANDOM;

#[cfg(feature = "qemu")]
use hal::cpu::qemu::{ExitStatus, exit};

/// `copyright`: printed right after the console comes up.
pub const COPYRIGHT: &str = "Copyright (c) 1982, 1986, 1989, 1991, 1993\n\
\tThe Regents of the University of California.  All rights reserved.\n\
Copyright (c) 1995-2026 OpenBSD. All rights reserved.  https://www.OpenBSD.org\n";

/// `boothowto`: the `RB_*` flags the bootloader passed (`sys/sys/reboot.rs`): the kernel's
/// since N7.boot9 (its `boot(9)` stores the flags of the way down), under its `bsd` path for
/// `bsd`'s readers (scaffolding until N9).
pub use kernel::base::reboot::BOOTHOWTO;
/// `ncpusfound`: number of CPUs we find: the kernel's (arm64's mainbus counts it there since
/// N7.2b1b), under its `bsd` path for `bsd`'s readers (scaffolding until N9).
pub use kernel::base::sysctl::NCPUSFOUND;

/// `proc0`, `process0`, `pgrp0`, `session0`, `sigacts0`: the kernel's.
pub use kernel::kern::{PGRP0, PROC0, PROCESS0, SESSION0, SIGACTS0};

/// `main`: the machine-independent entry point, called by each architecture's early init once
/// the machine is set up.
pub fn main() -> ! {
    // Initialize the current process pointer (curproc) before any possible traps/probes to
    // simplify trap processing.
    let p: &'static Thread<Kern> = &PROC0;
    hal::cpu::thread::set_current_static(Some(pin_static(p)));
    kernel::sched::set_thread_cpu(p, hal::cpu::cpu_number());

    // Initialize timeouts.
    kernel::time::timeout::startup(
        HZ.load(Ordering::Relaxed),
        TICK.load(Ordering::Relaxed),
        TICK_NSEC.load(Ordering::Relaxed),
    );

    // Attempt to find console and initialize in case of early panic or other messages.
    config_init(&KERN_CONFIG); // init autoconfiguration data structures
    consinit();

    printf(format_args!("{}\n", COPYRIGHT));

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
        kernel::selftest::mem::pmap_kernel_mapping();
        kernel::selftest::mem::malloc_pool_stress();
        if kernel::selftest::trap_requested() {
            kernel::selftest::dev::trap_bad_access();
        }
    }
    disk_init(); // must come before autoconfiguration
    kernel::tty::tty_init::<Kern>(); // initialise tty's
    cpu_startup();
    #[cfg(feature = "qemu")]
    {
        // The buffer cache is the kernel lock's; `main` does not hold it yet.
        kernel_lock();
        kernel::selftest::mem::buffer_cache();
        kernel::selftest::mem::pager_map();
        kernel_unlock();
    }

    random_start(BOOTHOWTO.load(Ordering::Relaxed) & RB_GOODRANDOM != 0); // Start the flow

    // Initialize mbuf's. Do this now because we might attempt to allocate mbufs or mbuf
    // clusters during autoconfiguration.
    mbinit(&NMBCLUST);
    #[cfg(feature = "qemu")]
    kernel::selftest::mem::mbuf_chains();

    // NSTOEPLITZ > 0 (`pf` needs `stoeplitz`): draw the system Toeplitz key and fill its cache
    // before sockets, pf and the drivers can hash with it.
    kernel::net::toeplitz::stoeplitz_init();

    // Initialize sockets.
    soinit::<Kern>();

    // Initialize SRP subsystem.
    let _ = unported!("srp_startup");

    // Initialize SMR subsystem: `smr_startup` (the C's queue head and wakeup timeout) has
    // nothing left to do, `hal::sync::smr`'s queues being statics (N6.0).

    // Initialize process and pgrp structures.
    kernel::proc::procinit::<Kern>(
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
    kernel::file::pipe::pipe_init();

    // Initialize kqueues.
    if kqueue_init::<Kern>().is_err() {
        kpanic(format_args!("kqueue_init: cannot make the pools"));
    }

    // Initialize futexes.
    kernel::sched::futex::futex_init();
    // tslp_init: `kernel::sched::thrsleep`'s buckets are const initialisers; nothing to run.

    // Create credentials.
    let mut cr = Ucred::new();
    cr.cr_ngroups.set(1); // group 0
    drop(p.set_cred(CredRef::new(cr)));

    // Create process 0 (the swapper).
    let pr: &'static Process<Kern> = &PROCESS0;
    kernel::proc::fork::process_initialize(pr, pin_static(p));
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
    kernel::sched::sleep_timeout_init(p);

    // Init signal state, file descriptor table, limits and the prototype map of process 0.
    signal_init();
    pr.set_sigacts(SigactsRef::Static(&SIGACTS0));
    siginit(pr);
    pr.set_fd(fdinit());
    let free = ptoa(UVMEXP.free.load(Ordering::Relaxed) as usize);
    drop(
        pr.set_limit(PlimitRef::new(kernel::proc::resource::lim_startup(
            kernel::file::MAXFILES.load(Ordering::Relaxed) as usize,
            free as Rlim,
            PAGE_SIZE,
        ))),
    );
    // vmspace0: uvmspace_init(&vmspace0, pmap_kernel(), ..), an item of "vmsppl" (the
    // kernel's vmspaces have one constructor), which process 0 holds for ever.
    let vm0 = uvmspace_alloc_kernel(
        round_page(0),
        trunc_page(hal::arch::current::vmparam::VM_MAX_ADDRESS),
    );
    drop(p.set_vmspace(Some(vm0.clone())));
    let prev = PROCESS0.set_vmspace(Some(vm0));
    kernel::kassert!(prev.is_none()); // process 0 had none

    hal::cpu::thread::boot_uarea(pin_static(p)); // XXX (hal's proc0 u-area, E4)

    // Charge root for one process.
    kernel::proc::chgproccnt::<Kern>(0, 1);

    // Initialize run queues
    kernel::sched::sched_init::<Kern>();
    // sleep_queue_init(): the sleep queues are kernel::sched's, empty when made.
    let cpu = hal::cpu::cpu_number();
    clockqueue_init(cpu, kernel::sched::cpu_is_primary(cpu));
    kernel::sched::sched_init_cpu::<Kern>(cpu);
    // ci->ci_randseed, the randomized statclock's, which its queue keeps.
    kernel::time::clockintr::set_randseed(cpu, (arc4random() & 0x7fff_ffff) + 1);

    // Initialize timeouts in process context.
    kernel::time::timeout::proc_init();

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
    if kernel::selftest::uart_requested() {
        kernel::selftest::dev::uart_echo();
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
    kernel::fs::nfs::nfs_subs::nfs_init::<Kern>(); // initialize server/shared data
    vfsinit(&VFSCONFLIST, INITIALVNODES.load(Ordering::Relaxed));

    // Start real time and statistics clocks.
    kernel::time::clock::initclocks();
    #[cfg(feature = "qemu")]
    if kernel::selftest::clock_requested() {
        kernel::selftest::time::clock_check();
    }

    // SYSVSHM / SYSVSEM / SYSVMSG: not configured.

    // Create default routing table before attaching lo0.
    kernel::net::rtable::rtable_init(&kernel::net::domain::DOMAINS);

    // Attach pseudo-devices.
    for pdev in ioconf().pdevinit {
        if pdev.count > 0 {
            (pdev.attach)(pdev.count);
        }
    }
    kernel::net::if_::PDEVINIT_DONE.store(true, Ordering::Relaxed);

    // CRYPTO (option CRYPTO in GENERIC)
    kernel::crypto::crypto::crypto_init();
    kernel::crypto::cryptosoft::swcr_init();

    // Initialize protocols.
    kernel::net::domain::kern_domaininit();

    kernel::base::log::initconsbuf();

    // GPROF / DDBPROF: not configured.

    // Enable per-CPU data.
    mbcpuinit();
    kqueue_init_percpu::<Kern>();
    hal::vm::pmap::init_percpu();
    kernel::vm::init::uvm_init_percpu();
    kernel::dev::evcount::evcount_init_percpu();

    // init exec: init_exec (exec_conf.c) computes exec_maxhdrsz from execsw[], which is a
    // constant table here, so exec_maxhdrsz is a const fn (sys/exec.rs).

    // Start the scheduler
    kernel::sched::scheduler_start::<Kern>();

    // Create process 1 (init(8)). We do this now, as Unix has historically had init be
    // process 1, and changing this would probably upset a lot of people.
    let Ok(initproc) = kernel::proc::fork::fork1(pin_static(&PROC0), FORK_FORK, Start::Init) else {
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
    let _ = kernel::dev::autoconf::config_rootfound(b"softraid", &Aux::Typed(&()));

    // Configure root/swap devices
    diskconf();

    // Make debug symbols available in ddb.
    let _ = unported!("db_ctf_init");

    // (*mountroot)(): the kernel's root choice (`kernel::dev::disk`).
    let mounted = match kernel::dev::disk::mountroot::<Kern>() {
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
    if kernel::vm::pdaemon::start().is_err() {
        kpanic(format_args!("fork pagedaemon"));
    }
    if kernel::proc::exit::start_reaper::<Kern>().is_err() {
        kpanic(format_args!("fork reaper"));
    }
    // Create the cleaner daemon kernel thread (`cleanerproc`: the thread names itself to the
    // cache, `kernel::fs::bio::buf_daemon`).
    if kthread_create::<Kern>(
        b"cleaner",
        Start::Legacy(|_| kernel::fs::bio::buf_daemon(), 0),
    )
    .is_err()
    {
        kpanic(format_args!("fork cleaner"));
    }
    // Create the update daemon kernel thread (`syncerproc`: the thread names itself to the
    // cache, `kernel::fs::sync::syncer_thread`).
    if kthread_create::<Kern>(
        b"update",
        Start::Legacy(|_| kernel::fs::sync::syncer_thread::<Kern>(), 0),
    )
    .is_err()
    {
        kpanic(format_args!("fork update"));
    }
    let _ = unported!("kthread_create (aiodoned, zerothread: M7)");
    #[cfg(feature = "qemu")]
    if kernel::selftest::kthread_requested() {
        // The M5 exit criterion: the run ends here, before init gets to exec. With
        // MULTIPROCESSOR the secondary processors start first (main's own call below is not
        // reached), so that the two threads can ping-pong across CPUs (M11a).
        #[cfg(feature = "multiprocessor")]
        {
            kernel::dev::arm64::cpu::cpu_boot_secondary_processors();
            kernel::selftest::sched::cpus_running();
        }
        kernel::selftest::sched::kthread_pingpong();
        exit(ExitStatus::Success);
    }
    #[cfg(feature = "qemu")]
    if kernel::selftest::mpstress_requested() {
        // M11a's exit test: pool(9) and uvm_pmemrange on every CPU at once. With
        // MULTIPROCESSOR the secondary processors start first, as for selftest=kthread.
        #[cfg(feature = "multiprocessor")]
        {
            kernel::dev::arm64::cpu::cpu_boot_secondary_processors();
            kernel::selftest::sched::cpus_running();
        }
        if kernel::selftest::sched::mpstress() {
            exit(ExitStatus::Success);
        }
        exit(ExitStatus::Failure);
    }
    #[cfg(feature = "qemu")]
    if kernel::selftest::vio_requested() {
        // The M7b network card check: the softnet thread exists since
        // kthread_run_deferred_queue.
        kernel::selftest::net::vio_check();
        exit(ExitStatus::Success);
    }
    #[cfg(feature = "qemu")]
    if kernel::selftest::taskq_requested() {
        // The systq and systqmp threads exist since kthread_run_deferred_queue.
        kernel::selftest::sched::taskq_check();
        exit(ExitStatus::Success);
    }
    // Kernel pages reused under a user pmap.
    #[cfg(feature = "qemu")]
    kernel::selftest::mem::pmap_reuse();

    // Boot the secondary processors.
    #[cfg(feature = "multiprocessor")]
    kernel::dev::arm64::cpu::cpu_boot_secondary_processors();
    #[cfg(all(feature = "multiprocessor", feature = "qemu"))]
    {
        kernel::selftest::sched::cpus_running();
        kernel::selftest::time::clockintr_percpu();
    }

    // The network self-test of every default boot, once every CPU runs (M13): the softnet
    // thread, the timeouts and the interface's interrupts run from here on, and a driver
    // whose queue interrupts sit on the application processors (vmx(4) through intrmap(9))
    // can pass intr_barrier, which waits for the handler's CPU to go through the scheduler.
    #[cfg(feature = "qemu")]
    kernel::selftest::net::ping_gateway();

    // Now that all CPUs partake in scheduling, start SMR thread.
    kernel::base::smr::start::<Kern>();

    config_process_deferred_mountroot();

    // The frame buffers have attached (arm64's simplefb waits for the root, as above):
    // selftest=fb draws on the first one as wsdisplay would (M13).
    #[cfg(feature = "qemu")]
    if kernel::selftest::fb_requested() {
        kernel::dev::rasops::fbtest::fb_check();
    }
    // selftest=wscons reports where wsdisplay's screens draw (M13).
    #[cfg(feature = "qemu")]
    if kernel::selftest::wscons_requested() {
        kernel::dev::rasops::fbtest::wscons_grid();
    }
    // selftest=tpm sends tpm0 a TPM2_SelfTest through the driver's command path (M16e).
    #[cfg(all(feature = "qemu", machine_x86))]
    if kernel::selftest::tpm_requested() {
        crate::dev::acpi::tpm::tpm_selftest();
    }

    // Okay, now we can let init(8) exec! It's off to userland!
    kernel::base::init::init_may_exec::<Kern>();

    // Start the idle pool page garbage collector
    #[cfg(feature = "multiprocessor")]
    kernel::base::pool::pool_gc_start();

    kernel::time::start_periodic_resettodr();

    // proc0: nothing to do, back to sleep
    loop {
        let _ = tsleep_nsec::<Kern>(ptr::from_ref(p).addr(), PVM, "scheduler", INFSLP);
    }
}
/* </CODE> */

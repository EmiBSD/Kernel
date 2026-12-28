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
//! The scheduler's checks of the boot's self-tests: two threads that hand each other a turn
//! (`selftest=kthread`), the CPUs that run, the task queues (`selftest=taskq`), and the pools,
//! the page lists and uvm under a thread on every CPU at once (`selftest=mpstress`).
//!
//! LZ: sys/kern/selftest.rs@e8249449d905
//!
//! ## Redesign
//! - The threads are the kernel's own start ([`crate::proc::fork::Start::Selftest`], an index
//!   that [`thread`] reads), not a function of `bsd` with an integer cast to a pointer.
//! - The turn, the count of the finished and each thread's CPU, atomics beside a mutex, are
//!   the mutex's value ([`PINGPONG`]); so are the task queues' record ([`TASKQ`]) and the
//!   stress's barriers ([`MPSTRESS`]). A task's argument is a `&'static` index, and what a
//!   task records of its thread is the name, not a pointer that must outlive the thread.
//! - `mpstress`'s shared address space is a counted handle each thread clones while it uses
//!   it, not a raw pointer; the CPUs are their numbers.
//! - The pages of the page lists are written and read through the pager's one-page window
//!   (`mem::with_page`), the pageable kernel memory through its owned buffer. The tag of an
//!   anonymous page is written with `uvm_pagecopy` from a page of the thread's own: a page of
//!   the pmap's that is not the test's has no other writer in safe code.
//!
//! ## Deviations
//! - None: OpenBSD has no such file.

use alloc::vec;
use core::any::Any;
use core::hint::black_box;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use hal::arch::current::vmparam::{VM_MAXUSER_ADDRESS, VM_MIN_ADDRESS};
use hal::cpu::intr::{IPL_NONE, IPL_VM};
use hal::ds::pin::pin_static;
use hal::mem::kmbuf::KmBuf;
use hal::mem::pool::{self, BoxPool, PR_NOWAIT, PR_RWLOCK, PR_WAITOK, PoolBox};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::mutex::Mutexed;
use hal::sync::sleep::{PWAIT, tsleep_nsec, wakeup};
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::pool::KinfoPoolCacheCpu;
use sysdefs::base::types::{Paddr, Vaddr};
use sysdefs::vm::mman::{MADV_NORMAL, MAP_INHERIT_COPY, PROT_READ, PROT_WRITE};

use super::mem::{read_phys, with_page};
use super::running_cpus;
use crate::base::prf::{Str, printf};
use crate::base::task::{
    SYSTQ, SYSTQMP, Task, task_add, task_del, taskq_barrier, taskq_create, taskq_destroy,
};
use crate::kern::Kern;
use crate::proc::fork::{NTHREADS, Start};
use crate::proc::thread::{kthread_create, kthread_exit};
use crate::proc::{Name, ProcGlue, Thread};
use crate::sched::sched_peg_curproc;
use crate::time::tc::nsecuptime;
use crate::vm::fault::{VM_FAULT_INVALID, uvm_fault};
use crate::vm::km::page_memory;
use crate::vm::map::{VmspaceRef, uvm_mapanon, uvm_unmap, uvmspace_alloc, uvmspace_free};
use crate::vm::page::{
    Owner, PHYS_TO_VM_PAGE, Pglist, VmPage, uvm_pagealloc, uvm_pagecopy, uvm_pagefree,
    uvm_pglistalloc, uvm_pglistfree, vm_page_to_phys,
};
use crate::vm::types::{
    PROT_MASK, UVM_FLAG_COPYONW, UVM_FLAG_FIXED, UVM_PLA_NOWAIT, UVM_PLA_WAITOK, UVM_PLA_ZERO,
    uvm_mapflag,
};

/// How many threads the ping-pong has: the first indices of [`thread`].
const PINGPONG_THREADS: usize = 2;

/// How many threads the check of the floating point registers has: the next indices.
pub(super) const FPU_THREADS: usize = 2;

/// The index of a thread that does nothing but exit ([`run_idle`]).
const EXIT_ONLY: usize = PINGPONG_THREADS + FPU_THREADS;

/// The first index of the stress's threads.
const MPSTRESS_FIRST: usize = EXIT_ONLY + 1;

/// The start of a kernel thread of the self-tests (`Start::Selftest(n)`): ping (0), pong (1), the
/// two of the floating point registers, one that exits, then the stress's.
pub(crate) fn thread(n: usize) -> ! {
    match n {
        0..PINGPONG_THREADS => pingpong_thread(n),
        #[cfg(all(target_os = "none", target_arch = "x86_64"))]
        PINGPONG_THREADS..EXIT_ONLY => super::fpu::thread(n - PINGPONG_THREADS),
        EXIT_ONLY => kthread_exit::<Kern>(0),
        _ => mpstress_thread(n.saturating_sub(MPSTRESS_FIRST)),
    }
}

/// For a boot without clocks: has the idle thread go once around its loop, where it hands the dead
/// threads to the reaper. It runs when a thread exits, and not otherwise here: the main thread
/// never sleeps, since nothing would wake it. The first exit starts it, the second enters its loop
/// and the third finds the dead there; from then on an exited thread is reaped as it goes. Whether
/// the three were.
fn run_idle() -> bool {
    let before = NTHREADS.load(Ordering::Relaxed);
    (0..3).all(|_| {
        let made = kthread_create::<Kern>(b"exit", Start::Selftest(EXIT_ONLY)).is_ok();
        crate::sched::r#yield::<Kern>();
        made
    }) && yield_until(|| NTHREADS.load(Ordering::Relaxed) == before)
}

/// The start of thread `me` of the check of the floating point registers.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(super) const fn fpu_start(me: usize) -> Start {
    Start::Selftest(PINGPONG_THREADS + me)
}

/// How many turns [`yield_until`] gives before it gives up.
const TURNS: u32 = 100_000;

/// The wait of a boot without clocks ([`without_clocks`]): turns given to the other threads until
/// `done` says so, and no more than [`TURNS`]. Whether it did.
///
/// [`without_clocks`]: super::without_clocks
pub(super) fn yield_until(done: impl Fn() -> bool) -> bool {
    (0..TURNS).any(|_| {
        crate::sched::r#yield::<Kern>();
        done()
    })
}

/// `curcpu()->ci_cpuid`.
fn cpu_number() -> u32 {
    hal::cpu::cpu_number() as u32
}

/// The state of the ping-pong.
struct PingPong {
    /// Whose turn it is: even for ping, odd for pong; `2 * PINGPONG_ROUNDS` ends the game.
    turn: u32,
    /// How many threads finished.
    done: u32,
    /// The CPU (`ci_cpuid`) each thread (ping, pong) took its last turn on.
    cpu: [Option<u32>; PINGPONG_THREADS],
}

/// The ping-pong, and the mutex the threads hand the turn under (`msleep`'s interlock).
static PINGPONG: Mutexed<PingPong> = Mutexed::new(
    IPL_NONE,
    PingPong {
        turn: 0,
        done: 0,
        cpu: [None; PINGPONG_THREADS],
    },
);
/// What the players sleep on.
static PINGPONG_TURN: u8 = 0;
/// What proc0 sleeps on while they play.
static PINGPONG_DONE: u8 = 0;
/// A channel nobody wakes: proc0's timed sleep while the reaper runs.
static PINGPONG_REAP: u8 = 0;
/// Turns per thread.
const PINGPONG_ROUNDS: u32 = 50;

/// One ping-pong thread, ping (`me` 0) or pong (1). With two CPUs running, ping is pegged to
/// the first and pong to the second, so every turn crosses CPUs. Waits for its turn under the
/// mutex, passes the turn, wakes the other, and exits once the rounds are done.
fn pingpong_thread(me: usize) -> ! {
    let mut cpus = running_cpus();
    if let (Some(first), Some(second)) = (cpus.next(), cpus.next()) {
        sched_peg_curproc::<Kern>(if me == 0 { first } else { second });
    }

    let mut g = PINGPONG.lock();
    while g.turn < 2 * PINGPONG_ROUNDS {
        if g.turn as usize % 2 != me {
            let _ = g.sleep(&raw const PINGPONG_TURN, PWAIT, "pingpong");
            continue;
        }
        g.turn += 1;
        g.cpu[me] = Some(cpu_number());
        wakeup(&raw const PINGPONG_TURN);
    }
    g.done += 1;
    if g.done == 2 {
        wakeup(&raw const PINGPONG_DONE);
    }
    drop(g);

    // Done: exit1 -> sched_exit -> idle's exit2 -> the reaper frees the thread.
    kthread_exit::<Kern>(0)
}

/// Creates two kernel threads that pass a turn back and forth with `msleep`/`wakeup` while
/// proc0 sleeps for them to finish. Every hand-over is a context switch through the run queues
/// and the idle thread. Both threads then `kthread_exit` and proc0 checks the reaper took them.
pub fn kthread_pingpong() {
    if super::without_clocks() && !run_idle() {
        printf(format_args!(
            "selftest: kthread ping-pong FAILED: a thread that exits is not reaped\n"
        ));
        return;
    }
    let start_ns = nsecuptime();
    // The thread count before the two exist: after their exits are reaped it is back here.
    let nthreads_start = NTHREADS.load(Ordering::Relaxed);

    let mut tids = [0; PINGPONG_THREADS];
    for (n, name) in [b"ping", b"pong"].into_iter().enumerate() {
        tids[n] = match kthread_create::<Kern>(name, Start::Selftest(n)) {
            Ok(tid) => tid,
            Err(e) => {
                printf(format_args!(
                    "selftest: kthread ping-pong FAILED: kthread_create: {e:?}\n"
                ));
                return;
            }
        };
    }
    let [ping_tid, pong_tid] = tids;

    if super::without_clocks() && !yield_until(|| PINGPONG.lock().done == 2) {
        let g = PINGPONG.lock();
        printf(format_args!(
            "selftest: kthread ping-pong FAILED: {} turns, {} of 2 finished\n",
            g.turn, g.done
        ));
        return;
    }
    let mut g = PINGPONG.lock();
    while g.done < 2 {
        let _ = g.sleep(&raw const PINGPONG_DONE, PWAIT, "selftest");
    }
    let (turns, cpus) = (g.turn, g.cpu);
    drop(g);
    let elapsed_us = nsecuptime().wrapping_sub(start_ns) / 1000;

    // Give the two exits time to reach the reaper: timed sleeps (endtsleep wakes each), 50 ms
    // at a time and at most 2 s in all, until the count is back. A loaded host (parallel
    // smokes) once left the second exit unreaped after a single 50 ms sleep. The reaper may
    // already have taken them by now, so the count is compared with the one from before
    // their creation, not with one read here.
    let nthreads_before = NTHREADS.load(Ordering::Relaxed);
    if super::without_clocks() {
        yield_until(|| NTHREADS.load(Ordering::Relaxed) <= nthreads_start);
    }
    let mut nthreads_after = NTHREADS.load(Ordering::Relaxed);
    for _ in 0..40 {
        if super::without_clocks() {
            break;
        }
        let _ = tsleep_nsec(&raw const PINGPONG_REAP, PWAIT, "reapwait", 50_000_000);
        nthreads_after = NTHREADS.load(Ordering::Relaxed);
        if nthreads_after <= nthreads_start {
            break;
        }
    }

    let swtch = UVMEXP.swtch.load(Ordering::Relaxed);
    if turns != 2 * PINGPONG_ROUNDS || nthreads_after != nthreads_start {
        printf(format_args!(
            "selftest: kthread ping-pong FAILED: {turns} turns, {nthreads_start} threads at the start, {nthreads_before} before the reap wait, {nthreads_after} after\n"
        ));
    } else if let [Some(ping), Some(pong)] = cpus
        && ping != pong
    {
        printf(format_args!(
            "selftest: kthread ping-pong ok: {turns} turns between tid {ping_tid} and tid {pong_tid} in {elapsed_us} us, {swtch} context switches, both exited and reaped ({nthreads_after} threads left), across cpu{ping} and cpu{pong}\n"
        ));
    } else {
        printf(format_args!(
            "selftest: kthread ping-pong ok: {turns} turns between tid {ping_tid} and tid {pong_tid} in {elapsed_us} us, {swtch} context switches, both exited and reaped ({nthreads_after} threads left)\n"
        ));
    }
}

/// Right after `cpu_boot_secondary_processors`, how many CPUs report `CPU_IS_RUNNING`
/// (`selftest: N cpus running`).
pub fn cpus_running() {
    printf(format_args!(
        "selftest: {} cpus running\n",
        running_cpus().count()
    ));
}

/// How many tasks the task queue check has.
const TASKQ_TASKS: usize = 4;

/// What the check's tasks record.
struct TaskqRan {
    /// One bit per task that ran.
    ran: u32,
    /// The name of the thread that ran each task.
    runner: [Option<Name>; TASKQ_TASKS],
}

/// The tasks' record, between the workers and proc0.
static TASKQ: Mutexed<TaskqRan> = Mutexed::new(
    IPL_NONE,
    TaskqRan {
        ran: 0,
        runner: [None; TASKQ_TASKS],
    },
);
/// What proc0 sleeps on until a task ran.
static TASKQ_RAN: u8 = 0;
/// A channel nobody wakes: proc0's timed sleep while the reaper runs.
static TASKQ_REAP: u8 = 0;
/// The tasks: queued on `systq` and run; queued on `systq` and deleted before it can run;
/// queued on `systqmp` and run; queued on a queue made by `taskq_create`, which is then
/// destroyed.
static TASKQ_TASK: [Task; TASKQ_TASKS] = [const { Task::unset() }; TASKQ_TASKS];
/// The tasks' arguments: each its own index.
static TASKQ_ARG: [usize; TASKQ_TASKS] = [0, 1, 2, 3];

/// The tasks' function: records that task `arg` ran, and on which thread.
fn taskq_selftest_task<G: ProcGlue>(arg: &'static (dyn Any + Send + Sync)) {
    let Some(&bit) = arg.downcast_ref::<usize>() else {
        return;
    };
    let name =
        hal::cpu::thread::try_with_current::<Thread<G>, _>(|p| p.map(|p| p.process().comm()));
    let mut g = TASKQ.lock();
    g.runner[bit] = name;
    g.ran |= 1 << bit;
    wakeup(&raw const TASKQ_RAN);
}

/// Sleeps (at most a second per wait) until task `bit` ran; returns the name of the thread
/// that ran it, or `None`.
fn taskq_wait(bit: usize) -> Option<Name> {
    if super::without_clocks() {
        yield_until(|| TASKQ.lock().ran & (1 << bit) != 0);
        return TASKQ.lock().runner[bit];
    }
    let mut g = TASKQ.lock();
    while g.ran & (1 << bit) == 0 {
        if g.sleep_nsec(&raw const TASKQ_RAN, PWAIT, "tqtest", 1_000_000_000)
            .is_err()
        {
            break;
        }
    }
    g.runner[bit]
}

/// The task queue check: `task_add`/`task_del` on a pending task, a task on `systq` run by the
/// `systq` thread, one on `systqmp` by its thread, a `taskq_barrier` that returns, and a queue
/// from `taskq_create` that runs a task and is destroyed (its thread exits).
pub fn taskq_check() {
    let [sys, del, mp, new] = taskq_tasks::<Kern>();
    if super::without_clocks() && !run_idle() {
        printf(format_args!(
            "selftest: taskq FAILED: a thread that exits is not reaped\n"
        ));
        return;
    }
    // proc0 does not sleep during the first half, so the systq thread cannot run in between.
    if taskq_takes_back(del) {
        taskq_runs(sys, mp, new);
    }
}

/// The four tasks, set to record their numbers and their threads, of `G`'s type.
fn taskq_tasks<G: ProcGlue>() -> [Pin<&'static Task>; TASKQ_TASKS] {
    [0, 1, 2, 3].map(|i| {
        TASKQ_TASK[i].set_ref(taskq_selftest_task::<G>, &TASKQ_ARG[i]);
        pin_static(&TASKQ_TASK[i])
    })
}

/// The first half: a task pending on `systq`, whose thread cannot run now, is added once and
/// deleted once.
fn taskq_takes_back(del: Pin<&'static Task>) -> bool {
    let added = task_add(&SYSTQ, del);
    let readded = task_add(&SYSTQ, del);
    let pending = del.pending();
    let deleted = task_del(&SYSTQ, &del);
    let redeleted = task_del(&SYSTQ, &del);
    if !(added && !readded && pending && deleted && !redeleted) {
        printf(format_args!(
            "selftest: taskq FAILED: task_add {added} {readded}, pending {pending}, task_del {deleted} {redeleted}\n"
        ));
        return false;
    }
    true
}

/// The second half: the queues' threads run the tasks, and the queue made goes.
fn taskq_runs(sys: Pin<&'static Task>, mp: Pin<&'static Task>, new: Pin<&'static Task>) {
    let _ = task_add(&SYSTQ, sys);
    let sys_runner = taskq_wait(0);
    let _ = task_add(&SYSTQMP, mp);
    let mp_runner = taskq_wait(2);
    taskq_barrier(&SYSTQ);

    let Some(tq) = taskq_create(b"tqtest", 1, IPL_NONE, 0) else {
        printf(format_args!("selftest: taskq FAILED: taskq_create\n"));
        return;
    };
    let _ = task_add(&tq, new);
    let new_runner = taskq_wait(3);
    let nthreads_before = NTHREADS.load(Ordering::Relaxed);
    taskq_destroy(tq);
    if super::without_clocks() {
        yield_until(|| NTHREADS.load(Ordering::Relaxed) != nthreads_before);
    }
    // Give the worker's exit time to reach the reaper, in timed sleeps (endtsleep wakes us),
    // a second at most.
    for _ in 0..20 {
        if super::without_clocks() || NTHREADS.load(Ordering::Relaxed) != nthreads_before {
            break;
        }
        let _ = tsleep_nsec(&raw const TASKQ_REAP, PWAIT, "reapwait", 50_000_000);
    }
    let nthreads_after = NTHREADS.load(Ordering::Relaxed);

    let ran = TASKQ.lock().ran;
    let ok = ran == 0b1101
        && sys_runner.as_deref() == Some(b"systq".as_slice())
        && mp_runner.as_deref() == Some(b"systqmp".as_slice())
        && new_runner.as_deref() == Some(b"tqtest".as_slice())
        && nthreads_after == nthreads_before - 1;
    let [by_systq, by_systqmp, by_new] =
        [&sys_runner, &mp_runner, &new_runner].map(|r| Str(r.as_deref().unwrap_or(b"none")));
    if ok {
        printf(format_args!(
            "selftest: taskq ok: systq ran in {by_systq}, task_del took back a pending task, systqmp ran in {by_systqmp}, barrier returned, {by_new} ran and was destroyed ({nthreads_after} threads left)\n"
        ));
    } else {
        printf(format_args!(
            "selftest: taskq FAILED: ran {ran:#b}, runners {by_systq} {by_systqmp} {by_new}, {nthreads_before} threads before the destroy, {nthreads_after} after\n"
        ));
    }
}

// selftest=mpstress: pool(9) and uvm_pmemrange on every CPU at once, and uvm's stress (page
// faults, amaps and anons, the page queues, the pmap locks and the TLB shootdowns).

/// The most CPUs the stress runs a thread on.
const MPSTRESS_MAXCPUS: usize = 64;
/// Pool rounds per thread.
const MPSTRESS_POOL_ROUNDS: u32 = 1500;
/// Items taken from each pool per round.
const MPSTRESS_POOL_ITEMS: usize = 24;
/// Page list rounds per thread.
const MPSTRESS_PMR_ROUNDS: u32 = 600;
/// Page lists held at once per round.
const MPSTRESS_PMR_LISTS: usize = 6;
/// uvm rounds per thread.
const MPSTRESS_UVM_ROUNDS: u32 = 1000;
/// Pages per thread per uvm round, at most, in pageable kernel memory and in the thread's
/// slice of the shared anonymous map.
const MPSTRESS_UVM_PAGES: usize = 4;
/// Exchange slots per pool, through which items cross CPUs.
const MPSTRESS_XCHG: usize = 32;

/// A stress pool, its items of `W` 64-bit words, with those in transit between CPUs.
struct MpstressPool<const W: usize> {
    pool: BoxPool<[AtomicU64; W]>,
    xchg: [Mutexed<Option<PoolBox<[AtomicU64; W]>>>; MPSTRESS_XCHG],
}

/// What a thread holds of one pool in a round.
type MpstressHeld<const W: usize> = [Option<PoolBox<[AtomicU64; W]>>; MPSTRESS_POOL_ITEMS];

/// 32 bytes, a cache item's minimum, at `IPL_VM` (mutex), cached.
static MPSTRESS_32: MpstressPool<4> = MpstressPool::new();
/// 256 bytes `PR_RWLOCK` (rwlock, only `PR_WAITOK` gets), which has no per-CPU caches.
static MPSTRESS_256: MpstressPool<32> = MpstressPool::new();
/// 2048 bytes `PR_WAITOK` (`pool_allocator_multi_ni`, which takes the kernel lock), cached.
static MPSTRESS_2K: MpstressPool<256> = MpstressPool::new();

/// The barriers of the stress.
struct Mpstress {
    /// The phase the threads may run: 0 wait, 1 pool, 2 pmemrange, 3 uvm, 4 exit.
    phase: u32,
    /// Threads arrived at each barrier (ready, pool done, pmemrange done, uvm done).
    arrived: [usize; 4],
    /// Threads that took their last step before exiting.
    exited: usize,
}

/// The barriers and their interlock.
static MPSTRESS: Mutexed<Mpstress> = Mutexed::new(
    IPL_NONE,
    Mpstress {
        phase: 0,
        arrived: [0; 4],
        exited: 0,
    },
);
/// What the threads sleep on at a barrier.
static MPSTRESS_PHASE: u8 = 0;
/// What proc0 sleeps on until they are gone.
static MPSTRESS_EXITED: u8 = 0;
/// The first failure, an index into [`MPSTRESS_MSG`] (`usize::MAX`: none).
static MPSTRESS_FAILED: AtomicUsize = AtomicUsize::new(usize::MAX);
/// How many threads run.
static MPSTRESS_NTHREADS: AtomicUsize = AtomicUsize::new(0);
/// The CPU each thread is pegged to (`usize::MAX`: none).
static MPSTRESS_CPUS: [AtomicUsize; MPSTRESS_MAXCPUS] =
    [const { AtomicUsize::new(usize::MAX) }; MPSTRESS_MAXCPUS];
/// The CPU number each thread saw itself on.
static MPSTRESS_RAN_ON: [AtomicU32; MPSTRESS_MAXCPUS] =
    [const { AtomicU32::new(u32::MAX) }; MPSTRESS_MAXCPUS];
/// Counters: pool gets, `PR_NOWAIT` gets refused, items that crossed CPUs, page lists,
/// pages, page lists refused (`UVM_PLA_NOWAIT`), pageable kernel pages faulted, anonymous
/// pages faulted, slices unmapped and mapped again.
static MPSTRESS_STATS: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
/// The machine's counts at the phases' ends.
static MPSTRESS_MARKS: Mutexed<Marks> = Mutexed::new(
    IPL_NONE,
    Marks {
        free: [0; 2],
        uvm_ns: [0; 2],
        pcp: [[0; 2]; 2],
    },
);
/// The address space whose anonymous map the uvm phase's threads share.
static MPSTRESS_VM: Mutexed<Option<VmspaceRef>> = Mutexed::new(IPL_NONE, None);

/// What [`MPSTRESS_MARKS`] keeps, each at a start and at an end.
#[derive(Clone, Copy)]
struct Marks {
    /// `uvmexp.free` around the pmemrange phase.
    free: [i32; 2],
    /// `nsecuptime` around the uvm phase.
    uvm_ns: [u64; 2],
    /// `uvmexp.pcphit` and `uvmexp.pcpmiss` (the per-CPU page caches) around the uvm phase.
    pcp: [[i32; 2]; 2],
}

/// The failure messages: the pool's first, two, then the pmemrange's three, then the CPU's,
/// then the uvm phase's six.
static MPSTRESS_MSG: [&str; 12] = [
    "pool_get(PR_WAITOK) returned nothing",
    "a pool item's contents changed while it was out",
    "a page list's page is outside its constraint or misaligned",
    "a page's contents changed while it was allocated",
    "uvm_pglistalloc(UVM_PLA_WAITOK) failed",
    "a thread ran on the wrong CPU",
    "a pageable kernel page does not hold what was written through its mapping",
    "km_alloc(kp_pageable) failed",
    "an anonymous page is not mapped where it was faulted in, or does not hold its tag",
    "uvm_fault on the shared anonymous map failed",
    "the shared anonymous map (or a thread's slice of it) could not be mapped",
    "uvm_pagealloc failed",
];

/// Records the first failure.
fn mpstress_fail(which: usize) {
    let _ =
        MPSTRESS_FAILED.compare_exchange(usize::MAX, which, Ordering::Relaxed, Ordering::Relaxed);
}

/// Adds `n` to counter `i`.
fn mpstress_count(i: usize, n: usize) {
    MPSTRESS_STATS[i].fetch_add(n as u64, Ordering::Relaxed);
}

/// A small per-thread random stream (xorshift).
fn mpstress_rand(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

impl<const W: usize> MpstressPool<W> {
    const fn new() -> Self {
        Self {
            pool: BoxPool::new(),
            xchg: [const { Mutexed::new(IPL_NONE, None) }; MPSTRESS_XCHG],
        }
    }

    /// Whether an item still holds the tag of its first word everywhere: word `k` is `tag ^ k`.
    fn intact(item: &[AtomicU64; W]) -> bool {
        let tag = item[0].load(Ordering::Relaxed);
        item.iter()
            .zip(0..)
            .all(|(w, k)| w.load(Ordering::Relaxed) == tag ^ k)
    }

    /// Notes an item that lost its tag.
    fn check(item: &[AtomicU64; W]) {
        if !Self::intact(item) {
            mpstress_fail(1);
        }
    }

    /// Fills `held` with items (`PR_WAITOK` always, or by turns with `PR_NOWAIT`), each with a
    /// tag of its own from `tag` on.
    fn take(
        &'static self,
        held: &mut MpstressHeld<W>,
        always_wait: bool,
        tag: u64,
        rand: &mut u64,
    ) {
        for (h, i) in held.iter_mut().zip(0..) {
            let waitok = always_wait || mpstress_rand(rand) & 1 == 0;
            let flags = if waitok { PR_WAITOK } else { PR_NOWAIT };
            let item = self
                .pool
                .get(flags, || [const { AtomicU64::new(0) }; W])
                .inspect(|item| {
                    mpstress_count(0, 1);
                    for (w, k) in item.iter().zip(0..) {
                        w.store((tag + i) ^ k, Ordering::Relaxed);
                    }
                });
            if item.is_none() {
                if waitok {
                    mpstress_fail(0);
                } else {
                    mpstress_count(1, 1);
                }
            }
            *h = item;
        }
    }

    /// Hands some items to the other CPUs and takes theirs.
    fn exchange(&'static self, held: &mut MpstressHeld<W>, rand: &mut u64) {
        for h in held.iter_mut().take(4) {
            let slot = &self.xchg[(mpstress_rand(rand) as usize) % MPSTRESS_XCHG];
            let ours = h.take();
            *h = core::mem::replace(&mut *slot.lock(), ours);
            if h.is_some() {
                mpstress_count(2, 1);
            }
        }
    }

    /// Checks everything and gives it back, in a shuffled order.
    fn give(held: &mut MpstressHeld<W>, rand: &mut u64) {
        let start = (mpstress_rand(rand) as usize) % MPSTRESS_POOL_ITEMS;
        held.rotate_left(start);
        for item in held.iter_mut().filter_map(Option::take) {
            Self::check(&item);
        }
    }

    /// The items left in transit go back.
    fn drain(&'static self) {
        for slot in &self.xchg {
            let item = slot.lock().take();
            if let Some(item) = item {
                Self::check(&item);
            }
        }
    }

    /// Every item is back, the threads' caches are flushed: every page can be given back and the
    /// pool can go. Whether so, the gets its caches served and the pages it had.
    fn finish(&'static self, ncpus: usize) -> (bool, u64, u64) {
        let Some(serial) = self.pool.serial() else {
            return (false, 0, 0);
        };
        let mut cpus = vec![KinfoPoolCacheCpu::default(); ncpus];
        let cached = pool::cache_cpus(serial, &mut cpus).flatten().is_some();
        let gets = if cached {
            cpus.iter().map(|c| c.pr_nget).sum()
        } else {
            0
        };
        let pages = self.pool.npages();
        let mut ok = self.pool.nout() == 0;
        self.pool.reclaim();
        ok &= pool::info(serial).is_some_and(|pi| pi.pr_npages == 0 && pi.pr_nitems == 0);
        if ok {
            self.pool.destroy();
        }
        (ok, gets, pages)
    }
}

/// Waits at barrier `b` until the phase reaches `next`; the last thread to arrive runs `last`
/// and moves the phase on.
fn mpstress_barrier(b: usize, next: u32, last: fn()) {
    let n = MPSTRESS_NTHREADS.load(Ordering::Relaxed);
    let mut g = MPSTRESS.lock();
    g.arrived[b] += 1;
    if g.arrived[b] == n {
        last();
        g.phase = next;
        wakeup(&raw const MPSTRESS_PHASE);
    }
    while g.phase < next {
        let _ = g.sleep(&raw const MPSTRESS_PHASE, PWAIT, "mpstress");
    }
}

/// The end of the pool phase, on the last thread to finish it: the items left in transit go
/// back, and the pmemrange phase starts from the free page count read now.
fn mpstress_pool_done() {
    MPSTRESS_32.drain();
    MPSTRESS_256.drain();
    MPSTRESS_2K.drain();
    MPSTRESS_MARKS.lock().free[0] = UVMEXP.free.load(Ordering::Relaxed);
}

/// `uvmexp.pcphit` and `uvmexp.pcpmiss`.
fn mpstress_pcp() -> [i32; 2] {
    [&UVMEXP.pcphit, &UVMEXP.pcpmiss].map(|c| c.load(Ordering::Relaxed))
}

/// The end of the pmemrange phase, on the last thread: every thread is parked, so nothing
/// else allocates or frees pages for the test. The uvm phase starts.
fn mpstress_pmr_done() {
    let mut m = MPSTRESS_MARKS.lock();
    m.free[1] = UVMEXP.free.load(Ordering::Relaxed);
    m.pcp[0] = mpstress_pcp();
    m.uvm_ns[0] = nsecuptime();
}

/// The end of the uvm phase, on the last thread.
fn mpstress_uvm_done() {
    let mut m = MPSTRESS_MARKS.lock();
    m.uvm_ns[1] = nsecuptime();
    m.pcp[1] = mpstress_pcp();
}

/// Nothing to do at the start barrier.
fn mpstress_nothing() {}

/// The pool phase of one thread: each round takes items from the three pools (`PR_WAITOK`
/// and `PR_NOWAIT`), tags them, passes some to other CPUs through the exchange slots and
/// takes theirs, checks every item and gives them all back.
fn mpstress_pool_phase(me: usize, rand: &mut u64) {
    let mut small: MpstressHeld<4> = [const { None }; MPSTRESS_POOL_ITEMS];
    let mut mid: MpstressHeld<32> = [const { None }; MPSTRESS_POOL_ITEMS];
    let mut big: MpstressHeld<256> = [const { None }; MPSTRESS_POOL_ITEMS];
    for round in 0..MPSTRESS_POOL_ROUNDS {
        let tag = mpstress_tag(me, round);
        MPSTRESS_32.take(&mut small, false, tag, rand);
        MPSTRESS_256.take(&mut mid, true, tag + 64, rand);
        MPSTRESS_2K.take(&mut big, false, tag + 128, rand);
        MPSTRESS_32.exchange(&mut small, rand);
        MPSTRESS_256.exchange(&mut mid, rand);
        MPSTRESS_2K.exchange(&mut big, rand);
        MpstressPool::give(&mut small, rand);
        MpstressPool::give(&mut mid, rand);
        MpstressPool::give(&mut big, rand);
    }
}

/// The tag of thread `me`'s round `round`: no other thread and no other round has it.
fn mpstress_tag(me: usize, round: u32) -> u64 {
    ((me as u64) << 56) | (u64::from(round) << 32)
}

/// The constraints the pmemrange phase asks for: (low, high, alignment, boundary, maxseg)
/// with the sizes in pages taken from the round.
const MPSTRESS_PMR_CONSTRAINTS: [(usize, usize, usize, usize, i32); 5] = [
    (0, usize::MAX, 0, 0, 0),
    (0, 0xffff_ffff, 0, 0, 1),
    (0, usize::MAX, 16 * PAGE_SIZE, 0, 1),
    (0, 0xffff_ffff, 0, 8 * PAGE_SIZE, 0),
    (0, usize::MAX, 4 * PAGE_SIZE, 0, 2),
];

/// The words of a page that the pmemrange phase tags: the first two, one in the middle, the
/// last.
const MPSTRESS_PMR_STEPS: [usize; 4] = [0, 1, 255, 511];
/// A page of zeroes, to compare a `UVM_PLA_ZERO` page with.
static ZERO_PAGE: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

/// The pmemrange phase of one thread: each round holds several page lists of varied sizes
/// and constraints at once, writes a tag into every page through the direct map, checks the
/// pages lie inside their constraint, checks every tag, and frees the lists.
fn mpstress_pmr_phase(me: usize, rand: &mut u64) {
    let lists: [Pglist; MPSTRESS_PMR_LISTS] = [const { Pglist::new() }; MPSTRESS_PMR_LISTS];
    for round in 0..MPSTRESS_PMR_ROUNDS {
        let page_tag = |li: usize, k: usize| mpstress_tag(me, round) | (li * 64 + k) as u64;
        for (li, pgl) in lists.iter().enumerate() {
            let (low, high, align, boundary, maxseg) =
                MPSTRESS_PMR_CONSTRAINTS[(mpstress_rand(rand) as usize) % 5];
            let npages = 1 + (mpstress_rand(rand) as usize) % 12;
            let npages = if boundary != 0 { npages.min(8) } else { npages };
            let maxseg = if maxseg == 0 { npages as i32 } else { maxseg };
            let npages = if maxseg == 2 { npages.min(8) } else { npages };
            let waitok = li % 3 == 0;
            let mut flags = if waitok {
                UVM_PLA_WAITOK
            } else {
                UVM_PLA_NOWAIT
            };
            if li % 4 == 1 {
                flags |= UVM_PLA_ZERO;
            }
            if uvm_pglistalloc(
                npages * PAGE_SIZE,
                Paddr::new(low),
                Paddr::new(high),
                Paddr::new(align),
                Paddr::new(boundary),
                pgl,
                maxseg,
                flags,
            )
            .is_err()
            {
                if waitok {
                    mpstress_fail(4);
                } else {
                    mpstress_count(5, 1);
                }
                continue;
            }
            mpstress_count(3, 1);

            let mut n = 0usize;
            for (k, pg) in pgl.iter().enumerate() {
                let pa = vm_page_to_phys(pg).as_usize();
                if pa < low
                    || pa + (PAGE_SIZE - 1) > high
                    || (k == 0 && align != 0 && !pa.is_multiple_of(align))
                {
                    mpstress_fail(2);
                }
                let tag = page_tag(li, k);
                let clean = with_page(pg, |b| {
                    let clean = flags & UVM_PLA_ZERO == 0 || *b == ZERO_PAGE;
                    for step in MPSTRESS_PMR_STEPS {
                        b[step * 8..step * 8 + 8]
                            .copy_from_slice(&(tag ^ step as u64).to_ne_bytes());
                    }
                    clean
                });
                if clean != Some(true) {
                    mpstress_fail(3);
                }
                n += 1;
            }
            mpstress_count(4, n);
        }

        for (li, pgl) in lists.iter().enumerate() {
            for (k, pg) in pgl.iter().enumerate() {
                let tag = page_tag(li, k);
                let held = with_page(pg, |b| {
                    MPSTRESS_PMR_STEPS
                        .iter()
                        .all(|&s| b[s * 8..s * 8 + 8] == (tag ^ s as u64).to_ne_bytes())
                });
                if held != Some(true) {
                    mpstress_fail(3);
                }
            }
            if !pgl.is_empty() {
                // uvm_pmr_freepageq takes every page off the list.
                uvm_pglistfree(pgl);
            }
        }
    }
}

/// Where the shared anonymous map of the uvm phase starts.
fn mpstress_uva() -> usize {
    VM_MIN_ADDRESS + 0x1000_0000
}

/// The flags of the shared anonymous map and of each slice mapped again: private
/// (copy-on-write) anonymous memory, read and write, at the address given.
fn mpstress_uvm_flags() -> u32 {
    uvm_mapflag(
        PROT_READ | PROT_WRITE,
        PROT_MASK,
        MAP_INHERIT_COPY,
        MADV_NORMAL,
        UVM_FLAG_COPYONW | UVM_FLAG_FIXED,
    )
}

/// Writes `v` into the first word of the managed page at `pa`, an anon's: the thread's own
/// page `own` gets it and is copied there (`uvm_pagecopy`, through the direct map); false when
/// `pa` is not a managed page.
fn mpstress_write_phys(own: &'static VmPage, pa: Paddr, v: u64) -> bool {
    let Some(pg) = PHYS_TO_VM_PAGE(pa) else {
        return false;
    };
    if with_page(own, |b| b[..8].copy_from_slice(&v.to_ne_bytes())).is_none() {
        return false;
    }
    uvm_pagecopy(own, pg);
    true
}

/// The uvm phase of one thread, with an address space whose map it shares and a page of its
/// own to tag the others from.
fn mpstress_uvm_phase(me: usize, rand: &mut u64) {
    let vm = MPSTRESS_VM.lock().clone();
    let Some(vm) = vm else {
        mpstress_fail(10);
        return;
    };
    let Some(own) = uvm_pagealloc(Owner::None, 0, 0) else {
        mpstress_fail(11);
        return;
    };
    mpstress_uvm_rounds(me, rand, &vm, own);
    uvm_pagefree(own, Owner::None);
}

/// Each round faults pageable kernel memory in through the trap path (`km_alloc(kp_pageable)`
/// written through its own mapping: `uvm_fault` on `kernel_map`, the kernel object,
/// `pmap_enter` of the kernel pmap, without the kernel lock), checks every page through its
/// mapping and through the page `pmap_extract` reports, and frees it (`km_free`: `pmap_remove`
/// of the kernel pmap, which shoots the range down on every CPU, and `uvm_km_pgremove`; a CPU
/// left with a stale TLB entry reads another thread's tag the next time the addresses come
/// back). Then it faults its slice of the shared anonymous map in with `uvm_fault` (the map
/// lock, `amap_copy`, anons, the page queues, `pmap_enter` under the user pmap's lock), tags
/// each page, faults again and checks that the mapping and the tags held, and unmaps and maps
/// the slice again (`uvm_unmap`, `uvm_mapanon(UVM_FLAG_FIXED)`).
fn mpstress_uvm_rounds(me: usize, rand: &mut u64, vm: &VmspaceRef, own: &'static VmPage) {
    let map = &vm.vm_map;
    let pm = map.pmap();
    let size = MPSTRESS_UVM_PAGES * PAGE_SIZE;
    let slice = mpstress_uva() + me * size;

    for round in 0..MPSTRESS_UVM_ROUNDS {
        let tag = mpstress_tag(me, round);

        // Pageable kernel memory.
        let npages = 1 + (mpstress_rand(rand) as usize) % MPSTRESS_UVM_PAGES;
        let Some(mut buf) = KmBuf::alloc_pageable(page_memory(), npages * PAGE_SIZE) else {
            mpstress_fail(7);
            continue;
        };
        for (i, page) in buf.as_chunks_mut::<PAGE_SIZE>().0.iter_mut().enumerate() {
            // The first and last words; the first write faults the page in.
            let want = tag ^ i as u64;
            page[..8].copy_from_slice(&want.to_ne_bytes());
            page[PAGE_SIZE - 8..].copy_from_slice(&(!want).to_ne_bytes());
        }
        for (i, page) in black_box(&mut buf[..])
            .as_chunks::<PAGE_SIZE>()
            .0
            .iter()
            .enumerate()
        {
            let want = tag ^ i as u64;
            let phys = hal::vm::pmap::kernel()
                .extract(Vaddr::new(page.as_ptr().addr()))
                .and_then(read_phys);
            if page[..8] != want.to_ne_bytes()
                || page[PAGE_SIZE - 8..] != (!want).to_ne_bytes()
                || phys != Some(want)
            {
                mpstress_fail(6);
            }
        }
        drop(buf);
        mpstress_count(6, npages);

        // The thread's slice of the shared anonymous map; the faults count on this kernel
        // thread's p_ru (the C's curproc).
        let fault = |va, prot| {
            hal::cpu::thread::with_current::<Thread<Kern>, _>(|p| {
                uvm_fault(map, va, VM_FAULT_INVALID, prot, Some(&p.p_ru))
            })
        };
        let mut pas = [None; MPSTRESS_UVM_PAGES];
        for (i, slot) in pas.iter_mut().enumerate() {
            let va = slice + i * PAGE_SIZE;
            if fault(va, PROT_READ | PROT_WRITE).is_err() {
                mpstress_fail(9);
                continue;
            }
            *slot = pm.extract(Vaddr::new(va));
            if !slot.is_some_and(|pa| mpstress_write_phys(own, pa, tag ^ (0x100 + i as u64))) {
                mpstress_fail(8);
            }
        }
        for (i, pa) in pas.iter().enumerate() {
            let va = slice + i * PAGE_SIZE;
            if fault(va, PROT_READ).is_err() {
                mpstress_fail(9);
                continue;
            }
            let now = pm.extract(Vaddr::new(va));
            if pa.is_none()
                || now != *pa
                || now.and_then(read_phys) != Some(tag ^ (0x100 + i as u64))
            {
                mpstress_fail(8);
            }
        }
        mpstress_count(7, MPSTRESS_UVM_PAGES);

        uvm_unmap(map, slice, slice + size);
        let mut addr = slice;
        if uvm_mapanon(map, &mut addr, size, 0, mpstress_uvm_flags()).is_err() || addr != slice {
            mpstress_fail(10);
            return;
        }
        mpstress_count(8, 1);
    }
}

/// Stress thread `me`. Pegged to its CPU, it drops the kernel lock (pool(9) and uvm_pmemrange
/// are MPSAFE), waits for the start, runs the pool phase, waits for every thread, runs the
/// pmemrange phase, waits, runs the uvm phase, waits again, and exits.
fn mpstress_thread(me: usize) -> ! {
    // `usize::MAX`: no CPU was running (the one thread of that run is not pegged).
    let n = MPSTRESS_CPUS[me].load(Ordering::Relaxed);
    if n != usize::MAX {
        sched_peg_curproc::<Kern>(n);
    }
    kernel_unlock();
    MPSTRESS_RAN_ON[me].store(cpu_number(), Ordering::Relaxed);

    let mut rand = 0x9e37_79b9_7f4a_7c15u64 ^ ((me as u64 + 1) << 17);

    mpstress_barrier(0, 1, mpstress_nothing);
    mpstress_pool_phase(me, &mut rand);
    mpstress_barrier(1, 2, mpstress_pool_done);
    mpstress_pmr_phase(me, &mut rand);
    mpstress_barrier(2, 3, mpstress_pmr_done);
    mpstress_uvm_phase(me, &mut rand);
    mpstress_barrier(3, 4, mpstress_uvm_done);

    if MPSTRESS_RAN_ON[me].load(Ordering::Relaxed) != cpu_number() {
        mpstress_fail(5);
    }
    // This CPU's caches go back to the pools, which mpstress() then destroys.
    MPSTRESS_32.pool.cache_flush();
    MPSTRESS_2K.pool.cache_flush();

    kernel_lock();
    let mut g = MPSTRESS.lock();
    g.exited += 1;
    wakeup(&raw const MPSTRESS_EXITED);
    drop(g);
    kthread_exit::<Kern>(0)
}

/// The three pools of the stress made, two with per-CPU caches (`pool_cache_init`).
fn mpstress_pools_init() -> bool {
    if MPSTRESS_32.pool.init(IPL_VM, 0, "mpstress32").is_err()
        || MPSTRESS_256
            .pool
            .init(IPL_NONE, PR_WAITOK | PR_RWLOCK, "mpstress256")
            .is_err()
        || MPSTRESS_2K
            .pool
            .init(IPL_NONE, PR_WAITOK, "mpstress2k")
            .is_err()
    {
        return false;
    }
    MPSTRESS_32.pool.cache_init();
    MPSTRESS_2K.pool.cache_init();
    true
}

/// `selftest=mpstress`: one kernel thread per running CPU, each pegged to its CPU and started
/// together, hammers three shared pools, two with per-CPU caches (`pool_cache_init`), then
/// `uvm_pglistalloc`/`uvm_pglistfree`, then uvm's fault path (pageable kernel memory faulted in
/// through the trap, and a shared anonymous map); prints `selftest: mpstress pool ok (<N>
/// cpus, ...)`, `selftest: mpstress pmemrange ok (<N> cpus, ...)` and `selftest: mpstress uvm ok
/// (<N> cpus, ...)`, or a FAILED line; returns whether all three passed. One CPU runs the same
/// with one thread.
pub fn mpstress() -> bool {
    let mut ncpus = 0;
    for (slot, cpu) in MPSTRESS_CPUS.iter().zip(running_cpus()) {
        slot.store(cpu, Ordering::Relaxed);
        ncpus += 1;
    }
    let ncpus = ncpus.max(1);
    MPSTRESS_NTHREADS.store(ncpus, Ordering::Relaxed);

    if !mpstress_pools_init() {
        printf(format_args!("selftest: mpstress pool FAILED (pool_init)\n"));
        return false;
    }
    // The uvm phase's shared anonymous map: one slice of MPSTRESS_UVM_PAGES pages per thread.
    let vm = uvmspace_alloc(VM_MIN_ADDRESS, VM_MAXUSER_ADDRESS, true, true);
    let mut uva = mpstress_uva();
    if uvm_mapanon(
        &vm.vm_map,
        &mut uva,
        ncpus * MPSTRESS_UVM_PAGES * PAGE_SIZE,
        0,
        mpstress_uvm_flags(),
    )
    .is_ok()
        && uva == mpstress_uva()
    {
        *MPSTRESS_VM.lock() = Some(vm.clone());
    }
    let free_start = UVMEXP.free.load(Ordering::Relaxed);
    let start_ns = nsecuptime();

    for i in 0..ncpus {
        let start = Start::Selftest(MPSTRESS_FIRST + i);
        if let Err(e) = kthread_create::<Kern>(b"mpstress", start) {
            printf(format_args!(
                "selftest: mpstress FAILED: kthread_create: {e:?}\n"
            ));
            return false;
        }
    }

    let mut g = MPSTRESS.lock();
    while g.exited < ncpus {
        let _ = g.sleep(&raw const MPSTRESS_EXITED, PWAIT, "mpstress");
    }
    drop(g);
    let elapsed_ms = nsecuptime().wrapping_sub(start_ns) / 1_000_000;

    let ends = [
        MPSTRESS_32.finish(ncpus),
        MPSTRESS_256.finish(ncpus),
        MPSTRESS_2K.finish(ncpus),
    ];
    let pool_ok = ends.iter().all(|e| e.0);
    let cache_gets: u64 = ends.iter().map(|e| e.1).sum();
    let pages_reclaimed: u64 = ends.iter().map(|e| e.2).sum();

    // The threads' handles are gone; this one, then the address space with its last.
    let shared = MPSTRESS_VM.lock().take();
    drop(shared);
    uvmspace_free(vm);

    let stats: [u64; 9] = core::array::from_fn(|i| MPSTRESS_STATS[i].load(Ordering::Relaxed));
    let marks = *MPSTRESS_MARKS.lock();
    let failed = MPSTRESS_FAILED.load(Ordering::Relaxed);
    let why = MPSTRESS_MSG.get(failed).copied();
    let cpus_seen = (0..ncpus)
        .map(|i| MPSTRESS_RAN_ON[i].load(Ordering::Relaxed))
        .fold(0u64, |m, c| m | (1u64 << (c % 64)))
        .count_ones();
    let pool_failed = matches!(failed, 0 | 1 | 5);
    let pool_passed = pool_ok && !pool_failed && cpus_seen as usize == ncpus;
    if pool_passed {
        printf(format_args!(
            "selftest: mpstress pool ok ({} cpus, {} gets, {} through the per-cpu caches, {} items exchanged between threads, {} PR_NOWAIT refused, {} pages reclaimed, {} ms)\n",
            ncpus, stats[0], cache_gets, stats[2], stats[1], pages_reclaimed, elapsed_ms
        ));
    } else {
        printf(format_args!(
            "selftest: mpstress pool FAILED ({} cpus, {} cpus seen, items back and pages reclaimable: {}, {})\n",
            ncpus,
            cpus_seen,
            pool_ok,
            why.unwrap_or("-")
        ));
    }

    let [free_b, free_e] = marks.free;
    let pmr_failed = matches!(failed, 2..=4);
    let pmr_passed = free_b == free_e && !pmr_failed;
    if pmr_passed {
        printf(format_args!(
            "selftest: mpstress pmemrange ok ({} cpus, {} page lists, {} pages, {} UVM_PLA_NOWAIT refused, {} pages free before and after; {} free at the start, {} at the end)\n",
            ncpus,
            stats[3],
            stats[4],
            stats[5],
            free_b,
            free_start,
            UVMEXP.free.load(Ordering::Relaxed)
        ));
    } else {
        printf(format_args!(
            "selftest: mpstress pmemrange FAILED ({} cpus, {} pages free before, {} after, {})\n",
            ncpus,
            free_b,
            free_e,
            why.unwrap_or("-")
        ));
    }

    let uvm_failed = matches!(failed, 6..=10);
    let uvm_ms = marks.uvm_ns[1].wrapping_sub(marks.uvm_ns[0]) / 1_000_000;
    let pcp = |i: usize| marks.pcp[1][i].wrapping_sub(marks.pcp[0][i]);
    if uvm_failed {
        printf(format_args!(
            "selftest: mpstress uvm FAILED ({} cpus, {})\n",
            ncpus,
            why.unwrap_or("-")
        ));
    } else {
        printf(format_args!(
            "selftest: mpstress uvm ok ({} cpus, {} pageable kernel pages and {} anonymous pages faulted in, {} slices unmapped and mapped again, per-cpu page caches {} hits {} misses, {} ms)\n",
            ncpus,
            stats[6],
            stats[7],
            stats[8],
            pcp(0),
            pcp(1),
            uvm_ms
        ));
    }

    pool_passed && pmr_passed && !uvm_failed
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The task queues' check over the thread double (host threads): every task runs and the
    // queue made is destroyed. A host thread has no process, so no runner has a name, and no
    // process ends with it: the check's own line says exactly that.

    use std::sync::Barrier;

    use super::*;
    // The thread type of this crate's tests: a kernel has one (`hal::cpu::thread`).
    use crate::sched::tests::SchedGlue;
    use crate::testutil::printf_count_here;

    /// Where the test meets the `systq` worker it keeps busy: when the worker is there, and
    /// when it may go on.
    static BUSY: [Barrier; 2] = [const { Barrier::new(2) }; 2];
    /// The task that keeps it busy.
    static BUSY_TASK: Task = Task::unset();

    fn busy(_: &'static (dyn Any + Send + Sync)) {
        for b in &BUSY {
            b.wait();
        }
    }

    #[test]
    fn the_task_queues_run_their_tasks() {
        crate::base::task::tests::init();
        let [sys, del, mp, new] = taskq_tasks::<SchedGlue>();

        // At boot proc0 keeps the CPU through the first half; here another task keeps the
        // worker, a host thread that runs beside the test.
        BUSY_TASK.set_ref(busy, &());
        assert!(task_add(&SYSTQ, pin_static(&BUSY_TASK)));
        BUSY[0].wait();
        assert!(taskq_takes_back(del));
        BUSY[1].wait();

        let line = "selftest: taskq FAILED: ran 0b1101, runners none none none";
        let seen = printf_count_here(line);
        taskq_runs(sys, mp, new);
        assert_eq!(printf_count_here(line), seen + 1);
    }
}
/* </TESTS> */

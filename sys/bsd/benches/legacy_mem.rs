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
//! Host microbenchmarks of the statistics clock (`kernel::time::clock` since N9.5) over `bsd`'s
//! glue (decision 43; slice N9.0.2, G5 of N9's plan), the "before" of N9.5. Its rows of pool(9)
//! and of malloc(9) went with `bsd`'s at N9.2 and N9.3: the native ones are
//! `sys/kernel/benches/mem.rs`'s. Never part of a kernel image; it measures and changes nothing.
//!
//! `cargo bench -p bsd --bench legacy_mem` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! A block of host memory is loaded as the physical memory, in the boot's order
//! (`uvm_page_physload`, `uvm_page_init`, `kmeminit`). `kernel::testutil`'s
//! doubles serve what no timed loop allocates from (`hal`'s typed pools, for the clock row's
//! address space) and the dummy timecounter. `mutex(9)` and spl are the host's doubles.
//!
//! What an op is:
//! - `clock.statclock`: one `clockintr_dispatch` whose one event is `statclock`, from user
//!   mode: the thread's tick and memory integrals, the CPU's time, the randomized advance, and
//!   `schedclock` under the scheduler lock every fourth. `statclock` can only be called from a
//!   dispatch: its request is the queue's own, and its count comes from the dispatch's time.
//! - `clock.dispatch`: the control: the same dispatch of a callback that only advances its
//!   request as `statclock` does. `clock.statclock` less this is `statclock`'s own work.
//!
//! Each row proves what it ran, or the run stops: the CPU's and the thread's counters rise by
//! the ops it timed.
//!
//! The rows that exist already and are N9's baseline too, in `sys/kernel/benches/`: `syscall`
//! (the entry and return, N9.9), `proc` (fork, exit and the switch, N9.8 and N9.10), `vm`
//! (fork's and exec's map work, the fault), `pipe`, `event` and `tty` (the calls through
//! a file's operations, N9.7; over their benches' own glues and pools, so without `bsd`'s
//! hop, and `uiomove`'s rows `uio.move-4k` and `uio.move-4k.kernel` with `pipe`'s); and here `legacy_sched` (the run queues, N9.5).

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::proc_glue::{BsdProcGlue, BsdThreadG};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::cons::consinit;
use bsd::machine::cpu::curcpu;
use bsd::machine::intr::{splclock, splx};
use bsd::machine::pmap::Pmap;
use bsd::machine::{Cpu, Machine};
use bsd::sys::clockintr::Clockrequest;
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::proc::{Proc, ProcExt, Process, SONPROC, TU_UTICKS};
use bsd::sys::systm::PHYSMEM;
use bsd::sys::types::Vaddr;
use hal::cpu::clock::ClockFrame;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::base::malloc::kmeminit;
use kernel::time::clock::{STATCLOCK_IS_RANDOMIZED, STATCLOCK_MASK, STATCLOCK_MIN, statclock};
use kernel::time::clockintr::{
    Clockintr, ClockintrFn, Slot, clockintr_bind, clockintr_cancel, clockintr_dispatch,
    clockintr_schedule, clockintr_unbind, clockqueue_init, clockrequest_advance_random,
};
use kernel::time::tc;
use sysdefs::proc::sched::CP_USER;

/// Ops per measurement.
const OPS: usize = 2_000_000;

/// Dispatches between two windups of the timehands (`clock_run`).
const DISPATCHES: usize = 1000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("legacy_mem: {why}");
    std::process::exit(1);
}

/// Stops the run unless `got` is `want`.
fn check(what: &str, got: u64, want: u64) {
    if got != want {
        fail(&std::format!("{what}: {got}, not {want}"));
    }
}

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops), after one that
/// is not counted: min, median, max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// The ops `measure` runs in all.
const fn run_ops(ops: usize) -> u64 {
    (ops * (REPS + 1)) as u64
}

/// Prints a row.
fn report(name: &str, (min, med, max): (f64, f64, f64)) {
    println!(
        "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
        name,
        min,
        med,
        max,
        (max - min) / med * 100.0
    );
}

// Set-up.

/// A block of host memory as the physical memory, the page system and `kmeminit`, as bsd's
/// host tests bring them up (`setup_real_memory`), once for the process.
fn host_memory() {
    kernel::testutil::install();
    UVMEXP.pagesize.store(PAGE_SIZE as i32, Ordering::Relaxed);
    kernel::vm::page::uvm_setpagesize();
    let block: &'static mut [u8] = std::vec![0u8; BLOCK_BYTES + PAGE_SIZE].leak();
    let base = (block.as_ptr() as usize + PAGE_MASK) & !PAGE_MASK;
    let (start, end) = (atop(base), atop(base + BLOCK_BYTES));
    uvm_page_physload(start, end, start, end, 0);
    PHYSMEM.store(end - start, Ordering::Relaxed);
    let (mut s, mut e) = (Vaddr::new(0), Vaddr::new(0));
    uvm_page_init(&mut s, &mut e);
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kmeminit();
    consinit();
}

// The rows.

/// The control of `clock.statclock`: asks to run again as `statclock` does, and no more.
fn advance_only(cr: &Clockrequest, _frame: &ClockFrame) {
    black_box(clockrequest_advance_random(
        cr,
        STATCLOCK_MIN.load(Ordering::Relaxed),
        STATCLOCK_MASK.load(Ordering::Relaxed),
    ));
}

/// The running thread of a process of its own, with an address space (leaked: they live for the
/// run).
fn running_thread() -> &'static Proc {
    hal::vm::pmap::init();
    kernel::vm::map::uvm_map_init();
    let pr: &'static Process = Box::leak(Box::new(Process::new(1)));
    let p: &'static Proc = Box::leak(Box::new(Proc::new_static(pr, BsdThreadG::new())));
    p.place();
    drop(p.set_vmspace(Some(kernel::vm::map::uvmspace_alloc(
        PAGE_SIZE,
        1 << 30,
        true,
        false,
    ))));
    p.set_stat(SONPROC);
    Machine::set_curproc(curcpu(), Some(p));
    p
}

/// The time of `OPS` dispatches from user mode, each of which must run its one event.
///
/// The dummy timecounter advances 1 us a read and a dispatch reads it twice, so an event 2 us
/// apart is due once in each: `STATCLOCK_MIN` and `STATCLOCK_MASK` (1 to 7 ns at random, 4 on
/// average; the machine's own spread is milliseconds) make it so. The offsets' walk is started
/// again every `DISPATCHES`, untimed, with the windup that hardclock does.
fn clock_run(cl: Clockintr) -> Duration {
    let frame = ClockFrame { user: true, pc: 0 };
    let mut time = Duration::ZERO;
    for _ in 0..OPS / DISPATCHES {
        tc::tc_windup(&mut tc::WINDUP.lock(), None, None, None, None);
        clockintr_schedule(cl, tc::nsecuptime() + 500);
        let s = splclock();
        let mut ran = 0;
        let t = Instant::now();
        for _ in 0..DISPATCHES {
            ran += usize::from(clockintr_dispatch(black_box(&frame)));
        }
        time += t.elapsed();
        splx(s);
        check(
            "dispatches that ran the event",
            ran as u64,
            DISPATCHES as u64,
        );
    }
    clockintr_cancel(cl);
    time
}

/// The rows of `func` bound as the CPU's statclock.
fn clock_row(func: ClockintrFn) -> (f64, f64, f64) {
    let cl = Clockintr::of(hal::cpu::cpu_number(), Slot::Statclock);
    clockintr_bind(cl, func);
    let r = measure(OPS, || clock_run(cl));
    clockintr_unbind(cl, 0);
    r
}

fn clock_rows(names: [&str; 2], wanted: impl Fn(&str) -> bool) {
    let n = hal::cpu::cpu_number();
    kernel::sched::sched_cpu_join::<BsdProcGlue>(n);
    clockqueue_init(n, false);
    STATCLOCK_IS_RANDOMIZED.store(true, Ordering::Relaxed);
    STATCLOCK_MIN.store(1996, Ordering::Relaxed);
    STATCLOCK_MASK.store(7, Ordering::Relaxed);
    let p = running_thread();

    if wanted(names[0]) {
        let spc = <BsdProcGlue as kernel::proc::ProcGlue>::sched().curcpu();
        let of = || {
            (
                spc.cp_time()[CP_USER],
                p.p_tu.tu_ticks[TU_UTICKS].get(),
                u64::from(p.p_cpticks.get()),
            )
        };
        let before = of();
        let r = clock_row(statclock::<BsdProcGlue>);
        let after = of();
        // One tick a dispatch: a second would raise the count over the ops.
        check("cp_time[CP_USER]", after.0 - before.0, run_ops(OPS));
        check("tu_ticks[TU_UTICKS]", after.1 - before.1, run_ops(OPS));
        check("p_cpticks", after.2 - before.2, run_ops(OPS));
        if p.p_estcpu.get() == 0 {
            fail("schedclock never ran");
        }
        report(names[0], r);
    }
    if wanted(names[1]) {
        report(names[1], clock_row(advance_only));
    }
    Machine::set_curproc(curcpu(), None);
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = ["clock.statclock", "clock.dispatch"];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    if let Some(a) = args.iter().find(|a| !names.contains(&a.as_str())) {
        fail(&std::format!("no bench {a}"));
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);
    host_memory();

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    clock_rows(names, wanted);
}
/* </CODE> */

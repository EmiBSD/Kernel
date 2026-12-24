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
//! Host microbenchmarks of what N9 replaces in `bsd` (decision 43; slice N9.0.2, G5 of N9's
//! plan): pool(9) (`sys/kern/subr_pool.rs`), malloc(9) (`sys/kern/kern_malloc.rs`), the
//! statistics clock (`sys/kern/kern_clock.rs`) and `uiomove` (`sys/kern/kern_subr.rs`), the
//! "before" of N9.2, N9.3, N9.5 and N9.7. Never part of a kernel image; it measures and changes
//! nothing.
//!
//! `cargo bench -p bsd --bench legacy_mem` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The pools and malloc(9) run on `bsd`'s own code over the kernel's page system, on a block of
//! host memory loaded as the physical memory, in the boot's order (`uvm_page_physload`,
//! `uvm_page_init`, `kmeminit`, `percpu_init`): no recycling double. `kernel::testutil`'s
//! doubles serve what no timed loop allocates from (`hal`'s typed pools, for the clock row's
//! address space) and the dummy timecounter.
//!
//! What the host cannot show: it has no MMU, so `km_alloc` answers from the direct map
//! (`kernel::vm::km`, `PMAP_NOMMU`). A page costs the page allocator's lock and lists, as a
//! single page does on arm64; what a run of pages also costs there (`kmem_map`'s lock, its entry
//! and a `kenter` per page) is in no row, and of these rows only `malloc.large` takes pages
//! inside its loop. `mutex(9)` and spl are the host's doubles.
//!
//! The loops (`get_put`, `get_put_at_limit`, `fill_drain`) take the two operations as closures
//! and name nothing of `bsd`: the "after" of N9.2 and N9.3 (`sys/hal/benches/mem.rs`) and spike
//! S3 copy them as they are, with the sizes below.
//!
//! What an op is:
//! - `pool.get-put`: `pool_get(PR_NOWAIT)` of a 128-byte item and its `pool_put`. Another item
//!   of the page stays out, so the page never changes list and no clock is read.
//! - `pool.get-put.dyn`: the same through `&'static dyn RawPool`, the bridge every pool of the
//!   kernel crosses today (`hal::mem::pool`, whose check and write of the value are not here).
//! - `pool.get-put.offpage`: the same with 1 KiB items, whose page header is off the page: the
//!   put finds it in the tree of a pool of 64 pages, 63 of them full.
//! - `pool.get-put.cached`: the same with 128-byte items through the CPU's cache
//!   (`pool_cache_init`), never reaching the pool's lock or its lists of lists.
//! - `pool.get-put.hardlimit`: a pool one item under its hard limit: the get that reaches it,
//!   a second get refused there (`PR_NOWAIT`), and the put. Three lock pairs, not two.
//! - `pool.fill-drain-64`: one item's share of 64 gets and their 64 puts, in the same order, of
//!   128-byte items, 31 or 32 to a page: three pages go from empty to partial and back, two of
//!   them through full. The pool keeps its pages: none is allocated or freed.
//! - `malloc.small`: `malloc(64, M_TEMP, M_NOWAIT)` and its `free`, from a bucket with blocks.
//! - `malloc.page`: the same of `PAGE_SIZE` bytes: a bucket too, of one block a page.
//! - `malloc.large`: the same of three pages, over `MAXALLOCSAVE`: the pages are taken from the
//!   page system and given back each time (but `kmem_map`, above).
//! - `clock.statclock`: one `clockintr_dispatch` whose one event is `statclock`, from user
//!   mode: the thread's tick and memory integrals, the CPU's time, the randomized advance, and
//!   `schedclock` under the scheduler lock every fourth. `statclock` can only be called from a
//!   dispatch: its request is the queue's own, and its count comes from the dispatch's time.
//! - `clock.dispatch`: the control: the same dispatch of a callback that only advances its
//!   request as `statclock` does. `clock.statclock` less this is `statclock`'s own work.
//! - `uio.move-4k`: `uiomove` of 4 KiB to one user iovec (`UIO_READ`), the `Uio` built each
//!   time; the copy is `hal`'s host double of `copyout` (a lock and a memcpy).
//! - `uio.move-4k.kernel`: the same to a kernel iovec (`UIO_SYSSPACE`, the kcopy token).
//!
//! `alloc.box` is not here: `GlobalAlloc`'s methods are `unsafe fn`, the bench targets hold no
//! `unsafe`, and `KernelAllocator` cannot be this program's global allocator (std allocates
//! before `kmeminit`). It is `rust_alloc.rs`'s ignored test `alloc_box_bench`.
//!
//! Each row proves what it ran, or the run stops: the allocator's own counters rise by the ops
//! it timed (`pr_nget`, `pr_nfail`, the caches' counts through `pool_cache_pool_info`,
//! `kern.malloc.bucket`), no op takes a page but `malloc.large`'s, and every page is back at the
//! row's end.
//!
//! The rows that exist already and are N9's baseline too, in `sys/kernel/benches/`: `syscall`
//! (the entry and return, N9.9), `proc` (fork, exit and the switch, N9.8 and N9.10), `vm`
//! (fork's and exec's map work, the fault), `pipe`, `event` and `tty` (the calls through
//! `Fileops` and `uiomove`, N9.7; over their benches' own glues and pools, so without `bsd`'s
//! hop); and here `legacy_sched` (the run queues, N9.5).

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::hint::black_box;
use std::ptr::{self, NonNull};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use bsd::kern::kern_clock::{STATCLOCK_IS_RANDOMIZED, STATCLOCK_MASK, STATCLOCK_MIN, statclock};
use bsd::kern::kern_malloc::{free, kmeminit, malloc, sysctl_malloc};
use bsd::kern::kern_subr::uiomove;
use bsd::kern::proc_glue::{BsdProcGlue, BsdProcessG, BsdThreadG};
use bsd::kern::subr_percpu::percpu_init;
use bsd::kern::subr_pool::{
    pool_cache_destroy, pool_cache_init, pool_cache_pool_info, pool_destroy, pool_get, pool_init,
    pool_put, pool_reclaim_all, pool_sethardlimit,
};
use bsd::kern::vm_bsd::{uvm_page_init, uvm_page_physload};
use bsd::machine::cons::consinit;
use bsd::machine::cpu::curcpu;
use bsd::machine::intr::{IPL_VM, splclock, splx};
use bsd::machine::pmap::Pmap;
use bsd::machine::{Cpu, Machine};
use bsd::sys::clockintr::Clockrequest;
use bsd::sys::malloc::{KERN_MALLOC_BUCKET, M_NOWAIT, M_TEMP};
use bsd::sys::param::{PAGE_MASK, PAGE_SIZE};
use bsd::sys::pool::{KinfoPool, PR_NOWAIT, Pool};
use bsd::sys::proc::{Proc, ProcExt, Process, SONPROC, TU_UTICKS};
use bsd::sys::sched::CP_USER;
use bsd::sys::systm::PHYSMEM;
use bsd::sys::types::Vaddr;
use bsd::sys::uio::{Iovec, Uio, UioRw, UioSeg};
use hal::arch::host::copy::{USER_BASE, user_bytes};
use hal::cpu::clock::ClockFrame;
use hal::mem::pool::RawPool;
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::time::clockintr::{
    Clockintr, ClockintrFn, Slot, clockintr_bind, clockintr_cancel, clockintr_dispatch,
    clockintr_schedule, clockintr_unbind, clockqueue_init, clockrequest_advance_random,
};
use kernel::time::tc;

/// Ops per measurement.
const OPS: usize = 2_000_000;

/// Dispatches between two windups of the timehands (`clock_run`).
const DISPATCHES: usize = 1000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The host memory loaded as the physical memory.
const BLOCK_BYTES: usize = 32 << 20;

/// The item of every pool but `pool.get-put.offpage`'s: its page header is in the page.
const ITEM: usize = 128;

/// The item of `pool.get-put.offpage`: eight fill a page of 8 KiB, so the header is off it.
const ITEM_OFFPAGE: usize = 1024;

/// The pages of `pool.get-put.offpage`'s pool.
const PAGES_OFFPAGE: usize = 64;

/// The items of `pool.fill-drain-64`.
const FILL: usize = 64;

/// The items `pool.get-put.hardlimit`'s pool may have out.
const LIMIT: u32 = 8;

/// What `malloc.small` asks for.
const SMALL: usize = 64;

/// The bytes a `uio.move-4k` moves.
const MOVE: usize = 4096;

static PLAIN: Pool = Pool::new();
static DYN: Pool = Pool::new();
static OFFPAGE: Pool = Pool::new();
static CACHED: Pool = Pool::new();
static LIMITED: Pool = Pool::new();
static FILLED: Pool = Pool::new();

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

/// The item of a get that must succeed.
fn got(v: Option<NonNull<u8>>) -> NonNull<u8> {
    match v {
        Some(v) => v,
        None => fail("no memory"),
    }
}

// The loops, for the "after" to copy.

/// `ops` gets, each followed by its put.
fn get_put(
    ops: usize,
    get: impl Fn() -> Option<NonNull<u8>>,
    put: impl Fn(NonNull<u8>),
) -> Duration {
    let t = Instant::now();
    for _ in 0..ops {
        put(black_box(got(get())));
    }
    t.elapsed()
}

/// `ops` rounds at a hard limit one item away: the get that reaches it, one that is refused,
/// the put.
fn get_put_at_limit(
    ops: usize,
    get: impl Fn() -> Option<NonNull<u8>>,
    put: impl Fn(NonNull<u8>),
) -> Duration {
    let t = Instant::now();
    for _ in 0..ops {
        let v = black_box(got(get()));
        if black_box(get()).is_some() {
            fail("a get past the hard limit");
        }
        put(v);
    }
    t.elapsed()
}

/// `rounds` of 64 gets and then their 64 puts, first to last.
fn fill_drain(
    rounds: usize,
    get: impl Fn() -> Option<NonNull<u8>>,
    put: impl Fn(NonNull<u8>),
) -> Duration {
    let mut items = [NonNull::<u8>::dangling(); FILL];
    let t = Instant::now();
    for _ in 0..rounds {
        for v in &mut items {
            *v = got(get());
        }
        for v in black_box(&items) {
            put(*v);
        }
    }
    t.elapsed()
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
/// host tests bring them up (`setup_real_memory`), once for the process; then the per-CPU
/// memory, for the pools' caches.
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
    percpu_init();
}

/// The free pages, the per-CPU page caches' among them.
fn free_pages() -> i64 {
    i64::from(UVMEXP.free.load(Ordering::Relaxed))
        + i64::from(UVMEXP.percpucaches.load(Ordering::Relaxed))
}

/// Runs a pool's row `f` between `pool_init` of `pp` with items of `size` bytes and its
/// `pool_destroy`, and checks that every page came back (`pool_reclaim_all`: the page headers'
/// pool and the caches' keep theirs otherwise).
fn with_pool(pp: &'static Pool, size: usize, name: &'static str, f: impl FnOnce(&'static Pool)) {
    pool_reclaim_all();
    let before = free_pages();
    pool_init(pp, size, 0, IPL_VM, 0, name, None);
    f(pp);
    check(
        "idle pages at the end",
        pp.pr_nidle.get(),
        pp.pr_npages.get().into(),
    );
    pool_destroy(pp);
    pool_reclaim_all();
    if free_pages() != before {
        fail(&std::format!(
            "{name}: {} pages, {before} before",
            free_pages()
        ));
    }
}

/// `f`'s row, during which `pp` gave `gets` items from its pages, refused `fails` and took no
/// page.
fn counted(
    pp: &Pool,
    gets: u64,
    fails: u64,
    f: impl FnOnce() -> (f64, f64, f64),
) -> (f64, f64, f64) {
    let of = |pp: &Pool| (pp.pr_nget.get(), pp.pr_nput.get(), pp.pr_nfail.get());
    let (nget, nput, nfail) = of(pp);
    let (npages, nalloc) = (pp.pr_npages.get(), pp.pr_npagealloc.get());
    let r = f();
    let (nget1, nput1, nfail1) = of(pp);
    check("pr_nget", nget1 - nget, gets);
    check("pr_nput", nput1 - nput, gets);
    check("pr_nfail", nfail1 - nfail, fails);
    check("pr_npages", pp.pr_npages.get().into(), npages.into());
    check("pr_npagealloc", pp.pr_npagealloc.get(), nalloc);
    r
}

// The rows.

fn pool_get_put(name: &str) {
    with_pool(&PLAIN, ITEM, "bplain", |pp| {
        let held = got(pool_get(pp, PR_NOWAIT));
        check(
            "header in the page",
            u64::from(pp.pr_phoffset.get() != 0),
            1,
        );
        let r = counted(pp, run_ops(OPS), 0, || {
            measure(OPS, || {
                get_put(
                    OPS,
                    || pool_get(black_box(pp), PR_NOWAIT),
                    |v| pool_put(black_box(pp), v),
                )
            })
        });
        pool_put(pp, held);
        report(name, r);
    });
}

fn pool_get_put_dyn(name: &str) {
    with_pool(&DYN, ITEM, "bdyn", |pp| {
        let held = got(pool_get(pp, PR_NOWAIT));
        let raw: &'static dyn RawPool = pp;
        let r = counted(pp, run_ops(OPS), 0, || {
            measure(OPS, || {
                get_put(
                    OPS,
                    || black_box(raw).get(PR_NOWAIT).map(|(v, _)| v),
                    |v| black_box(raw).put(v),
                )
            })
        });
        pool_put(pp, held);
        report(name, r);
    });
}

fn pool_get_put_offpage(name: &str) {
    with_pool(&OFFPAGE, ITEM_OFFPAGE, "boffpage", |pp| {
        check(
            "header off the page",
            u64::from(pp.pr_phoffset.get() == 0),
            1,
        );
        let per = pp.pr_itemsperpage.get() as usize;
        // Every page full but the last, which has two items left.
        let held: Vec<NonNull<u8>> = (0..PAGES_OFFPAGE * per - 2)
            .map(|_| got(pool_get(pp, PR_NOWAIT)))
            .collect();
        check("pages", pp.pr_npages.get().into(), PAGES_OFFPAGE as u64);
        check(
            "headers in the tree",
            pp.pr_phtree.iter().count() as u64,
            PAGES_OFFPAGE as u64,
        );
        let r = counted(pp, run_ops(OPS), 0, || {
            measure(OPS, || {
                get_put(
                    OPS,
                    || pool_get(black_box(pp), PR_NOWAIT),
                    |v| pool_put(black_box(pp), v),
                )
            })
        });
        for v in held {
            pool_put(pp, v);
        }
        report(name, r);
    });
}

/// The gets and puts the CPUs' caches of `pp` served, and the items `vmstat -m` shows out: the
/// pages' count and the caches', which a put to the cache of a page's item takes under zero.
fn cache_counts(pp: &Pool) -> (u64, u64, u32) {
    let mut pi = KinfoPool {
        pr_nout: pp.pr_nout.get(),
        ..KinfoPool::default()
    };
    pool_cache_pool_info(pp, &mut pi);
    (pi.pr_nget, pi.pr_nput, pi.pr_nout)
}

fn pool_get_put_cached(name: &str) {
    with_pool(&CACHED, ITEM, "bcached", |pp| {
        pool_cache_init(pp);
        // The first get finds the cache empty and takes a page's item; its put leaves it on the
        // CPU's list, which every get and put after it uses.
        pool_put(pp, got(pool_get(pp, PR_NOWAIT)));
        let (nget, nput, _) = cache_counts(pp);
        // Nothing of the pages: no pr_nget, no pr_nput.
        let r = counted(pp, 0, 0, || {
            measure(OPS, || {
                get_put(
                    OPS,
                    || pool_get(black_box(pp), PR_NOWAIT),
                    |v| pool_put(black_box(pp), v),
                )
            })
        });
        let (nget1, nput1, nout) = cache_counts(pp);
        check("the caches' gets", nget1 - nget, run_ops(OPS));
        check("the caches' puts", nput1 - nput, run_ops(OPS));
        check("items out", nout.into(), 0);
        pool_cache_destroy(pp);
        report(name, r);
    });
}

fn pool_get_put_hardlimit(name: &str) {
    with_pool(&LIMITED, ITEM, "blimit", |pp| {
        if pool_sethardlimit(pp, LIMIT).is_err() {
            fail("pool_sethardlimit");
        }
        let held: Vec<NonNull<u8>> = (1..LIMIT).map(|_| got(pool_get(pp, PR_NOWAIT))).collect();
        let r = counted(pp, run_ops(OPS), run_ops(OPS), || {
            measure(OPS, || {
                get_put_at_limit(
                    OPS,
                    || pool_get(black_box(pp), PR_NOWAIT),
                    |v| pool_put(black_box(pp), v),
                )
            })
        });
        check("items out", pp.pr_nout.get().into(), (LIMIT - 1).into());
        for v in held {
            pool_put(pp, v);
        }
        report(name, r);
    });
}

fn pool_fill_drain(name: &str) {
    with_pool(&FILLED, ITEM, "bfill", |pp| {
        check(
            "header in the page",
            u64::from(pp.pr_phoffset.get() != 0),
            1,
        );
        // One round takes the pages the timed ones reuse.
        let get = || pool_get(black_box(pp), PR_NOWAIT);
        let put = |v| pool_put(black_box(pp), v);
        fill_drain(1, get, put);
        check("pages", pp.pr_npages.get().into(), 3);
        check("idle pages", pp.pr_nidle.get(), 3);
        let rounds = OPS / FILL;
        let ops = rounds * FILL;
        let r = counted(pp, run_ops(ops), 0, || {
            measure(ops, || fill_drain(rounds, get, put))
        });
        report(name, r);
    });
}

/// `kb_calls` of the bucket of `size` bytes, as `vmstat -m` reads it (`kern.malloc.bucket`),
/// through the host's user memory.
fn bucket_calls(size: usize) -> u64 {
    let mut len = 72usize;
    let name = [KERN_MALLOC_BUCKET, size as i32];
    if sysctl_malloc(&name, USER_BASE, &mut len, 0, 0).is_err() {
        fail("kern.malloc.bucket");
    }
    let Some(b) = user_bytes(USER_BASE + 24, 8) else {
        fail("kern.malloc.bucket was not copied out");
    };
    b.iter().rev().fold(0, |n, &x| n << 8 | u64::from(x))
}

/// `malloc(size, M_TEMP, M_NOWAIT)` and `free`.
fn malloc_free(name: &str, size: usize) {
    // The bucket's first page stays the bucket's, as in the C.
    free(got(malloc(size, M_TEMP, M_NOWAIT)), M_TEMP, size);
    let (calls, before) = (bucket_calls(size), free_pages());
    let r = measure(OPS, || {
        get_put(
            OPS,
            || malloc(black_box(size), M_TEMP, M_NOWAIT),
            |v| free(v, M_TEMP, black_box(size)),
        )
    });
    check("kb_calls", bucket_calls(size) - calls, run_ops(OPS));
    if free_pages() != before {
        fail(&std::format!(
            "{name}: {} pages, {before} before",
            free_pages()
        ));
    }
    // Whether the op takes pages: one allocation held says it.
    let v = got(malloc(size, M_TEMP, M_NOWAIT));
    let taken = before - free_pages();
    free(v, M_TEMP, size);
    let want = if size > 2 * PAGE_SIZE {
        size.div_ceil(PAGE_SIZE)
    } else {
        0
    };
    check("pages an op takes", taken as u64, want as u64);
    report(name, r);
}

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
    let pr: &'static Process = Box::leak(Box::new(Process::new(1, BsdProcessG::new())));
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
    kernel::sched::sched_init_cpu::<BsdProcGlue>(n);
    clockqueue_init(n, false);
    STATCLOCK_IS_RANDOMIZED.store(true, Ordering::Relaxed);
    STATCLOCK_MIN.store(1996, Ordering::Relaxed);
    STATCLOCK_MASK.store(7, Ordering::Relaxed);
    let p = running_thread();

    if wanted(names[0]) {
        let spc = Machine::ci_schedstate(curcpu());
        let of = || {
            (
                spc.spc_cp_time[CP_USER].load(Ordering::Relaxed),
                p.p_tu.tu_ticks[TU_UTICKS].get(),
                u64::from(spc.spc_schedticks.get()),
            )
        };
        let before = of();
        let r = clock_row(statclock);
        let after = of();
        // One tick a dispatch: a second would raise the count over the ops.
        check("cp_time[CP_USER]", after.0 - before.0, run_ops(OPS));
        check("tu_ticks[TU_UTICKS]", after.1 - before.1, run_ops(OPS));
        check("spc_schedticks", after.2 - before.2, run_ops(OPS));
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

/// `uiomove` of `buf` to the `MOVE` bytes at `to` of `seg`, `OPS` times a repetition.
fn uio_row(to: *mut core::ffi::c_void, seg: UioSeg, buf: &mut [u8; MOVE]) -> (f64, f64, f64) {
    measure(OPS, || {
        let mut moved = 0;
        let t = Instant::now();
        for _ in 0..OPS {
            let mut iov = [Iovec {
                iov_base: black_box(to),
                iov_len: MOVE,
            }];
            let mut uio = Uio {
                uio_iov: &mut iov,
                uio_offset: 0,
                uio_resid: MOVE,
                uio_segflg: seg,
                uio_rw: UioRw::UIO_READ,
                uio_procp: None,
            };
            if uiomove(black_box(&mut buf[..]), &mut uio).is_err() || uio.uio_resid != 0 {
                fail("uiomove");
            }
            moved += uio.uio_offset;
        }
        let e = t.elapsed();
        check("bytes moved", moved as u64, (OPS * MOVE) as u64);
        e
    })
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "pool.get-put",
        "pool.get-put.dyn",
        "pool.get-put.offpage",
        "pool.get-put.cached",
        "pool.get-put.hardlimit",
        "pool.fill-drain-64",
        "malloc.small",
        "malloc.page",
        "malloc.large",
        "clock.statclock",
        "clock.dispatch",
        "uio.move-4k",
        "uio.move-4k.kernel",
    ];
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
    let pools: [fn(&str); 6] = [
        pool_get_put,
        pool_get_put_dyn,
        pool_get_put_offpage,
        pool_get_put_cached,
        pool_get_put_hardlimit,
        pool_fill_drain,
    ];
    for (name, row) in names.iter().zip(pools) {
        if wanted(name) {
            row(name);
        }
    }
    let mallocs = [
        (names[6], SMALL),
        (names[7], PAGE_SIZE),
        (names[8], 3 * PAGE_SIZE),
    ];
    for (name, size) in mallocs {
        if wanted(name) {
            malloc_free(name, size);
        }
    }
    if wanted(names[9]) || wanted(names[10]) {
        clock_rows([names[9], names[10]], wanted);
    }

    let mut buf = [0u8; MOVE];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = i as u8 ^ (i >> 8) as u8;
    }
    if wanted(names[11]) {
        let to = ptr::without_provenance_mut(USER_BASE);
        let r = uio_row(to, UioSeg::UIO_USERSPACE, &mut buf);
        if user_bytes(USER_BASE, MOVE).as_deref() != Some(&buf[..]) {
            fail("uio.move-4k: other bytes");
        }
        report(names[11], r);
    }
    if wanted(names[12]) {
        let mut dst = Box::new([0u8; MOVE]);
        let r = uio_row(dst.as_mut_ptr().cast(), UioSeg::UIO_SYSSPACE, &mut buf);
        if black_box(&*dst) != &buf {
            fail("uio.move-4k.kernel: other bytes");
        }
        report(names[12], r);
    }
}
/* </CODE> */

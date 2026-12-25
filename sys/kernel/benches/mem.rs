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
//! Host microbenchmarks of the allocators `hal` holds (decision 43): pool(9)
//! (`hal::mem::poolcore`, `hal::mem::poolcache`; N9.2) behind the typed pools every subsystem
//! uses, and malloc(9) (`hal::mem::kmem`; N9.3) behind its owned boxes. Never part of a kernel
//! image; it measures and changes nothing.
//!
//! `cargo bench -p kernel --features doubles --bench mem` (release: the `bench` profile) or with
//! `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The rows and their loops are those of `sys/bsd/benches/legacy_mem.rs` at N9.0.2 over `bsd`'s
//! pool(9), the "before" of N9.2, with a typed get and a drop where that one had `pool_get` and
//! `pool_put` of an address. So `pool.get-put` here is to be read against its `pool.get-put.dyn`,
//! what a typed pool cost then without its own check and write. The pools are pool(9) itself
//! ([`BoxPool::init_native`]) on the kernel's page sources, over a block of host memory loaded as
//! the physical memory.
//!
//! The rows of malloc(9) are also that file's, over `bsd`'s malloc(9): a box and its drop
//! ([`MBox::new_native`]) where that one had `malloc` and `free` of an address, on the arena that
//! `kmeminit` makes. Compare each with its own name there, at N9.6's tip.
//!
//! What the host cannot show: it has no MMU, so `km_alloc` answers from the direct map
//! (`kernel::vm::km`, `PMAP_NOMMU`). A page costs the page allocator's lock and lists, as a
//! single page does on arm64; what a run of pages also costs there (`kmem_map`'s lock, its entry
//! and a `kenter` per page) is in no row, and only `malloc.large` takes pages inside its loop.
//! `mutex(9)` and spl are the host's doubles.
//!
//! What an op is:
//! - `pool.get-put`: a get (`PR_NOWAIT`) of a 128-byte item, unwritten, and its drop. Another
//!   item of the page stays out, so the page never changes list and no clock is read.
//! - `pool.get-put.offpage`: the same with 1 KiB items, whose page header is off the page: the
//!   put finds it in the tree of a pool of 64 pages, 63 of them full.
//! - `pool.get-put.cached`: the same with 128-byte items through the CPU's cache, never
//!   reaching the pool's lock or its lists.
//!   `bsd`'s host double was one CPU, whose number was a constant; here it is read from the
//!   thread's own, twice a round: 2.6 ns of this row that neither pool pays on the machine.
//! - `pool.get-put.hardlimit`: a pool one item under its hard limit: the get that reaches it, a
//!   second get refused there, and the put. Three lock pairs, not two.
//! - `pool.fill-drain-64`: one item's share of 64 gets and their 64 puts, in the same order, of
//!   128-byte items, 31 to a page: three pages go from empty to partial and back.
//!
//! - `malloc.small`: a box of 64 bytes (`M_TEMP`, `M_NOWAIT`), unwritten, and its drop, from a
//!   bucket with blocks.
//! - `malloc.page`: the same of `PAGE_SIZE` bytes: a bucket too, of one block a page.
//! - `malloc.large`: the same of three pages, over `MAXALLOCSAVE`: the pages are taken from the
//!   page system and given back each time (but `kmem_map`, above).
//!
//! `alloc.box`, the global allocator's row, is `hal::mem::galloc`'s ignored test
//! `alloc_box_bench`: `GlobalAlloc`'s methods are `unsafe fn`, the bench targets hold no
//! `unsafe`, and it cannot be this program's allocator (std allocates before `kmeminit`).
//!
//! Each row proves what it ran, or the run stops: `kern.pool`'s and `kern.malloc.bucket`'s
//! counters rise by the ops it timed, no op takes a page but `malloc.large`'s, and every page is
//! back at the row's end.

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::hint::black_box;
use std::mem::MaybeUninit;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::arch::current::param::PAGE_SIZE;
use hal::cpu::intr::IPL_VM;
use hal::mem::kmem::{self, KMEMSTATS};
use hal::mem::malloc::MBox;
use hal::mem::overlay::Bytes;
use hal::mem::pool::{self, BoxPool, PR_NOWAIT, PoolBox};
use hal::vm::param::atop;
use hal::vm::uvmexp::UVMEXP;
use kernel::testutil;
use kernel::vm::page::PHYSMEM;
use sysdefs::base::malloc::{M_NOWAIT, M_TEMP};
use sysdefs::base::pool::{KinfoPool, KinfoPoolCacheCpu};

/// Ops per measurement.
const OPS: usize = 2_000_000;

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

static PLAIN: BoxPool<Bytes<ITEM>> = BoxPool::new();
static OFFPAGE: BoxPool<Bytes<ITEM_OFFPAGE>> = BoxPool::new();
static CACHED: BoxPool<Bytes<ITEM>> = BoxPool::new();
static LIMITED: BoxPool<Bytes<ITEM>> = BoxPool::new();
static FILLED: BoxPool<Bytes<ITEM>> = BoxPool::new();

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("mem: {why}");
    std::process::exit(1);
}

/// Stops the run unless `got` is `want`.
fn check(what: &str, got: u64, want: u64) {
    if got != want {
        fail(&std::format!("{what}: {got}, not {want}"));
    }
}

/// An item that must be had.
fn got<const N: usize>(pool: &'static BoxPool<Bytes<N>>) -> PoolBox<Bytes<N>> {
    match pool.get_bytes(PR_NOWAIT) {
        Some(v) => v,
        None => fail("no memory"),
    }
}

/// `ops` gets, each followed by its put.
fn get_put<const N: usize>(pool: &'static BoxPool<Bytes<N>>) -> Duration {
    let t = Instant::now();
    for _ in 0..OPS {
        drop(black_box(got(black_box(pool))));
    }
    t.elapsed()
}

/// `ops` rounds at a hard limit one item away: the get that reaches it, one that is refused,
/// the put.
fn get_put_at_limit<const N: usize>(pool: &'static BoxPool<Bytes<N>>) -> Duration {
    let t = Instant::now();
    for _ in 0..OPS {
        let v = black_box(got(black_box(pool)));
        if black_box(black_box(pool).get_bytes(PR_NOWAIT)).is_some() {
            fail("a get past the hard limit");
        }
        drop(v);
    }
    t.elapsed()
}

/// `rounds` of 64 gets and then their 64 puts, first to last.
fn fill_drain<const N: usize>(rounds: usize, pool: &'static BoxPool<Bytes<N>>) -> Duration {
    let mut items: [Option<PoolBox<Bytes<N>>>; FILL] = [const { None }; FILL];
    let t = Instant::now();
    for _ in 0..rounds {
        for v in &mut items {
            *v = Some(got(black_box(pool)));
        }
        for v in black_box(&mut items) {
            *v = None;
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

/// `kern.pool.pool` of `pool`.
fn info<const N: usize>(pool: &'static BoxPool<Bytes<N>>) -> KinfoPool {
    match pool.serial().and_then(pool::info) {
        Some(pi) => pi,
        None => fail("no such pool"),
    }
}

/// Runs a pool's row `f` between its `init` and its `destroy`, which gives every page back.
fn with_pool<const N: usize>(
    pool: &'static BoxPool<Bytes<N>>,
    name: &'static str,
    f: impl FnOnce(),
) {
    if pool.init_native(IPL_VM, 0, name).is_err() {
        fail("pool_init");
    }
    f();
    let pi = info(pool);
    check("idle pages at the end", pi.pr_nidle, pi.pr_npages.into());
    pool.destroy();
    check("pages after the end", pool.npages(), 0);
}

/// `f`'s row, during which `pool` gave `gets` items, refused `fails` and took no page.
fn counted<const N: usize>(
    pool: &'static BoxPool<Bytes<N>>,
    gets: u64,
    fails: u64,
    f: impl FnOnce() -> (f64, f64, f64),
) -> (f64, f64, f64) {
    let a = info(pool);
    let r = f();
    let b = info(pool);
    check("pr_nget", b.pr_nget - a.pr_nget, gets);
    check("pr_nput", b.pr_nput - a.pr_nput, gets);
    check("pr_nfail", b.pr_nfail - a.pr_nfail, fails);
    check("pr_npages", b.pr_npages.into(), a.pr_npages.into());
    check("pr_npagealloc", b.pr_npagealloc, a.pr_npagealloc);
    r
}

// The rows.

fn pool_get_put(name: &str) {
    with_pool(&PLAIN, "bplain", || {
        let _held = got(&PLAIN);
        let r = counted(&PLAIN, run_ops(OPS), 0, || measure(OPS, || get_put(&PLAIN)));
        report(name, r);
    });
}

fn pool_get_put_offpage(name: &str) {
    with_pool(&OFFPAGE, "boffpage", || {
        let per = info(&OFFPAGE).pr_itemsperpage as usize;
        check("items of a page", per as u64, 8);
        // Every page full but the last, which has two items left.
        let _held: Vec<PoolBox<Bytes<ITEM_OFFPAGE>>> = (0..PAGES_OFFPAGE * per - 2)
            .map(|_| got(&OFFPAGE))
            .collect();
        check("pages", OFFPAGE.npages(), PAGES_OFFPAGE as u64);
        let r = counted(&OFFPAGE, run_ops(OPS), 0, || {
            measure(OPS, || get_put(&OFFPAGE))
        });
        report(name, r);
    });
}

fn pool_get_put_cached(name: &str) {
    with_pool(&CACHED, "bcached", || {
        CACHED.cache_init();
        // The first get finds the cache empty and takes a page's item; its put leaves it on the
        // CPU's list, which every get and put after it uses.
        drop(got(&CACHED));
        let misses = || {
            let mut cpus = std::vec![KinfoPoolCacheCpu::default(); hal::cpu::ncpus()];
            if CACHED
                .serial()
                .and_then(|s| pool::cache_cpus(s, &mut cpus))
                .flatten()
                .is_none()
            {
                fail("no caches");
            }
            cpus.iter().map(|c| c.pr_nfail).sum::<u64>()
        };
        let before = misses();
        let r = counted(&CACHED, run_ops(OPS), 0, || {
            measure(OPS, || get_put(&CACHED))
        });
        check("gets the caches had not", misses() - before, 0);
        check("items out", CACHED.nout(), 0);
        CACHED.cache_flush();
        report(name, r);
    });
}

fn pool_get_put_hardlimit(name: &str) {
    with_pool(&LIMITED, "blimit", || {
        if LIMITED.set_hardlimit(LIMIT).is_err() {
            fail("pool_sethardlimit");
        }
        let _held: Vec<PoolBox<Bytes<ITEM>>> = (1..LIMIT).map(|_| got(&LIMITED)).collect();
        let r = counted(&LIMITED, run_ops(OPS), run_ops(OPS), || {
            measure(OPS, || get_put_at_limit(&LIMITED))
        });
        check("items out", LIMITED.nout(), (LIMIT - 1).into());
        report(name, r);
    });
}

fn pool_fill_drain(name: &str) {
    with_pool(&FILLED, "bfill", || {
        // One round takes the pages the timed ones reuse.
        fill_drain(1, &FILLED);
        check("pages", FILLED.npages(), 3);
        let rounds = OPS / FILL;
        let ops = rounds * FILL;
        let r = counted(&FILLED, run_ops(ops), 0, || {
            measure(ops, || fill_drain(rounds, &FILLED))
        });
        report(name, r);
    });
}

/// The free pages, the per-CPU page caches' among them.
fn free_pages() -> i64 {
    i64::from(UVMEXP.free.load(Ordering::Relaxed))
        + i64::from(UVMEXP.percpucaches.load(Ordering::Relaxed))
}

/// `malloc(9)`'s, once for the process.
fn malloc_up() {
    static UP: std::sync::Once = std::sync::Once::new();
    UP.call_once(|| {
        PHYSMEM.store(atop(BLOCK_BYTES), Ordering::Relaxed);
        kernel::base::malloc::kmeminit();
    });
}

/// A box of `N` bytes of `malloc(9)` itself, unwritten.
fn boxed<const N: usize>() -> MBox<MaybeUninit<[u8; N]>> {
    match MBox::new_native(M_TEMP, M_NOWAIT, MaybeUninit::uninit()) {
        Some(b) => b,
        None => fail("no memory"),
    }
}

/// `malloc(N, M_TEMP, M_NOWAIT)` and `free`.
fn malloc_free<const N: usize>(name: &str) {
    malloc_up();
    let calls = || kmem::bucket_info(N).kb_calls;
    // The bucket's first page stays the bucket's, as in the C.
    drop(boxed::<N>());
    let (before, free) = (calls(), free_pages());
    let r = measure(OPS, || {
        let t = Instant::now();
        for _ in 0..OPS {
            drop(black_box(boxed::<N>()));
        }
        t.elapsed()
    });
    if KMEMSTATS {
        check("kb_calls", calls() - before, run_ops(OPS));
    }
    check("free pages at the end", free_pages() as u64, free as u64);
    // Whether the op takes pages: one box held says it.
    let v = boxed::<N>();
    let taken = free - free_pages();
    drop(v);
    let want = if N > 2 * PAGE_SIZE {
        N.div_ceil(PAGE_SIZE)
    } else {
        0
    };
    check("pages an op takes", taken as u64, want as u64);
    report(name, r);
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let rows: [(&str, fn(&str)); 8] = [
        ("pool.get-put", pool_get_put),
        ("pool.get-put.offpage", pool_get_put_offpage),
        ("pool.get-put.cached", pool_get_put_cached),
        ("pool.get-put.hardlimit", pool_get_put_hardlimit),
        ("pool.fill-drain-64", pool_fill_drain),
        ("malloc.small", malloc_free::<64>),
        ("malloc.page", malloc_free::<PAGE_SIZE>),
        ("malloc.large", malloc_free::<{ 3 * PAGE_SIZE }>),
    ];
    if args.first().map(String::as_str) == Some("list") {
        for (n, _) in rows {
            println!("{n}");
        }
        return;
    }
    if let Some(a) = args.iter().find(|a| !rows.iter().any(|(n, _)| n == a)) {
        fail(&std::format!("no bench {a}"));
    }
    let _memory = testutil::pages_install(BLOCK_BYTES);
    testutil::kernel_maps_install();
    pool::percpu_init();

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    for (name, row) in rows {
        if args.is_empty() || args.iter().any(|a| a == name) {
            row(name);
        }
    }
}
/* </CODE> */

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
//! Host microbenchmarks of pf on the kernel's shape (N8.5b, decision 43: the packet path;
//! N8.5e: the state purge),
//! the op names and the world of `sys/bsd/benches/legacy_pf.rs`, whose rows are the "before".
//! The code is not wired into the kernel until N8.7. Over the doubles (feature `doubles`), a
//! pool(9) and a malloc(9) that recycle their items as benches/net.rs's do. Never part of a
//! kernel image; it measures and changes nothing.
//!
//! `cargo bench -p kernel --features doubles --bench pf` (release: the `bench` profile) or
//! with `--profile dev`. Arguments: the names of the benches to run (all by default).
//!
//! What an op is:
//! - `pf.table.match`: `pfr_match_addr` of an IPv4 address inside one of the 1,000 /24
//!   networks of an active table (the key built, the tree's lock shared, the radix match, the
//!   negation test, the match counter).
//! - `pf.table.stats`: `pfr_update_stats` of a passed packet to the same address, the table
//!   keeping counters and the entry's block installed: the lookup again, two additions on the
//!   table and two on the entry.
//! - `pf.purge.scan-1k`: `pf_purge_expired_states(1000, 64)` over 1,000 live states, none
//!   expired: the whole list walked from its head to its tail, the C's `TAILQ_NEXT` a state
//!   under the list's read lock, and `pf_state_expires` of each. The states are TCP
//!   connections made from their images (`pf_state_import`), on `lo0`, of the default rule.
//! - `pf.pflog.packet` (N8.5i): `pflog_packet` of a packet that a rule logs to `pflog0`, with
//!   no listener on it: the interface found by the rule's number, no record built. It has no
//!   "before" row. With a listener the record's cost is bpf(4)'s.

#![forbid(unsafe_code)]

use std::boxed::Box;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::mem::pool::{PageSource, PoolBackend, RawPool};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::sync::netlock::{NETLOCK, NetHeld};
use kernel::net::if_::{if_test_reset, test_packet};
use kernel::net::if_pflog::{PFLOG_CLONER, pflog_packet};
use kernel::net::if_var::Cloner;
use kernel::net::mbuf::mbinit;
use kernel::net::pf::export::pf_state_import;
use kernel::net::pf::pd::PfPdesc;
use kernel::net::pf::pf_if::pfi_initialize;
use kernel::net::pf::pf_ruleset::pf_init_ruleset;
use kernel::net::pf::pf_table::{pfr_initialize, pfr_match_addr, pfr_update_stats};
use kernel::net::pf::pf_table_ioctl::{PfrBuf, pfr_add_addrs, pfr_add_tables, pfr_lookup_table};
use kernel::net::pf::pfvar::{PF_STATUS, PfiKif, pf_pools_init};
use kernel::net::pf::pfvar_priv::{pf_lock, pf_state_pools_init};
use kernel::net::pf::purge::{PF_PURGE_STATES_COLLECT, pf_purge_expired_states};
use kernel::net::pf::rule::{PF_DEFAULT_RULE, pf_default_rule_init};
use kernel::testutil;
use sysdefs::base::errno::Errno;
use sysdefs::net::pfvar::{
    PF_IN, PF_PASS, PFR_TFLAG_COUNTERS, PFTM_TCP_ESTABLISHED, PfAddr, PfrAddr, PfrTable,
    PfsyncState, PfsyncStateKey, PfsyncStatePeer,
};
use sysdefs::net::socket::AF_INET;
use sysdefs::netinet::in_::IPPROTO_TCP;
use sysdefs::netinet::tcp_fsm::TCPS_ESTABLISHED;

kernel::test_file_glue!(BenchFiles, BenchGlue);
kernel::test_proc_glue!(BenchGlue, BenchFiles);

/// Ops per repetition.
const OPS: usize = 1_000_000;

/// Ops per repetition of the purge scan (a walk of 1,000 states per op).
const OPS_PURGE: usize = 20_000;

/// The states of the state table.
const STATES: u16 = 1000;

/// Repetitions per bench.
const REPS: usize = 7;

/// The networks of the table.
const NETS: u32 = 1000;

/// ns per op of `REPS` repetitions of `f` (which returns the time of `ops` ops): min, median,
/// max.
fn measure(ops: usize, mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / ops as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// A page of the host.
const PAGE: usize = 4096;

/// A free list of items of one size, as addresses (the provenance exposed when they were
/// carved or given back).
struct FreeList {
    stride: usize,
    free: Mutex<Vec<usize>>,
}

impl FreeList {
    const fn new(stride: usize) -> Self {
        Self {
            stride,
            free: Mutex::new(Vec::new()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<usize>> {
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An item: one given back, or one of a fresh slab.
    fn get(&self) -> Option<NonNull<u8>> {
        let mut free = self.lock();
        if free.is_empty() {
            let per = (64 * 1024 / self.stride).max(1);
            let slab = fresh(per * self.stride);
            for item in slab.chunks_exact_mut(self.stride) {
                let p = NonNull::from(item).cast::<u8>();
                free.push(p.as_ptr().expose_provenance());
            }
        }
        NonNull::new(std::ptr::with_exposed_provenance_mut::<u8>(free.pop()?))
    }

    fn put(&self, item: NonNull<u8>) {
        self.lock().push(item.as_ptr().expose_provenance());
    }
}

/// `len` bytes of fresh, zeroed, page-aligned memory, leaked.
fn fresh(len: usize) -> &'static mut [u8] {
    // A byte block one page longer, cut at its first page boundary.
    let block: &'static mut [u8] = vec![0u8; len + PAGE].leak();
    let skip = block.as_ptr().addr().next_multiple_of(PAGE) - block.as_ptr().addr();
    let (_, tail) = block.split_at_mut(skip);
    let (run, _) = tail.split_at_mut(len);
    run
}

/// One pool of the recycling double.
struct BenchPool {
    items: FreeList,
    size: usize,
    nout: AtomicU64,
}

impl RawPool for BenchPool {
    fn get(&self, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        let p = self.items.get()?;
        self.nout.fetch_add(1, Ordering::Relaxed);
        Some((p, self.size))
    }

    fn put(&self, item: NonNull<u8>) {
        self.nout.fetch_sub(1, Ordering::Relaxed);
        self.items.put(item);
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    fn size(&self) -> usize {
        self.size
    }

    fn set_hiwat(&self, _n: u32) {}

    fn cache_init(&self) {}
}

/// The recycling pool backend.
struct BenchPools;

impl PoolBackend for BenchPools {
    fn create(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        _wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        if align > PAGE {
            return None;
        }
        let size = size.max(1);
        let stride = size.next_multiple_of(align.max(16));
        Some(Box::leak(Box::new(BenchPool {
            items: FreeList::new(stride),
            size,
            nout: AtomicU64::new(0),
        })))
    }

    /// No pool of this bench names a page source.
    fn create_with(
        &self,
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        _source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        self.create(size, align, ipl, flags, wchan)
    }
}

/// The smallest and the largest size class of [`BenchMalloc`] (`malloc(9)`'s buckets: 16
/// bytes to 64 KiB, by powers of two).
const MALLOC_MIN: usize = 16;
/// See [`MALLOC_MIN`].
const MALLOC_CLASSES: usize = 13;

/// A `malloc(9)` double that recycles its blocks, by size class (`kmembuckets`): the
/// doubles' `malloc` takes fresh zeroed pages for every block, which would put each radix node on
/// a page of its own.
/// Registered before the doubles; blocks above the largest class are fresh host memory.
struct BenchMalloc {
    classes: [FreeList; MALLOC_CLASSES],
}

/// The size class of a block of `size` bytes, and its size.
fn malloc_class(size: usize) -> Option<(usize, usize)> {
    let sz = size.max(MALLOC_MIN).next_power_of_two();
    let i = (sz.trailing_zeros() - MALLOC_MIN.trailing_zeros()) as usize;
    (i < MALLOC_CLASSES).then_some((i, sz))
}

impl hal::mem::malloc::Malloc for BenchMalloc {
    fn malloc(&self, size: usize, _ty: i32, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        match malloc_class(size) {
            Some((i, sz)) => Some((self.classes[i].get()?, sz)),
            None => Some((NonNull::from(fresh(size)).cast::<u8>(), size)),
        }
    }

    fn free(&self, ptr: NonNull<u8>, _ty: i32, size: usize) {
        if let Some((i, _)) = malloc_class(size) {
            self.classes[i].put(ptr);
        }
    }
}

/// The one [`BenchMalloc`].
static BENCH_MALLOC: BenchMalloc = BenchMalloc {
    classes: [
        FreeList::new(16),
        FreeList::new(32),
        FreeList::new(64),
        FreeList::new(128),
        FreeList::new(256),
        FreeList::new(512),
        FreeList::new(1024),
        FreeList::new(2048),
        FreeList::new(4096),
        FreeList::new(8192),
        FreeList::new(16384),
        FreeList::new(32768),
        FreeList::new(65536),
    ],
};

/// The one pool backend.
static BENCH_POOLS: BenchPools = BenchPools;

/// `kern.maxclusters`, for `mbinit`.
static NMBCLUST: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(4096);

/// Stops the run with `why`.
fn fail(why: &str) -> ! {
    eprintln!("pf: {why}");
    std::process::exit(1);
}

/// The IPv4 address `a`.
fn pf4(a: [u8; 4]) -> PfAddr {
    let mut x = PfAddr::zeroed();
    x.addr8[..4].copy_from_slice(&a);
    x
}

/// One active table of 1,000 /24s, 10.0.0.0/24 .. 10.3.231.0/24, that keeps counters.
fn fill(mut t: PfrTable) -> Result<i32, Errno> {
    pf_pools_init()?;
    pf_init_ruleset()?;
    pfr_initialize()?;
    pfr_add_tables(&PfrBuf::Kernel(&mut [t]), 1, 0)?;
    let mut addrs: Vec<PfrAddr> = (0..NETS)
        .map(|i| {
            let [_, _, a, b] = i.to_be_bytes();
            PfrAddr {
                pfra_u: pf4([10, a, b, 0]),
                pfra_af: AF_INET,
                pfra_net: 24,
                ..PfrAddr::default()
            }
        })
        .collect();
    t.pfrt_flags = 0;
    pfr_add_addrs(&mut t, &mut PfrBuf::Kernel(&mut addrs), NETS as i32, 0)
}

/// [`STATES`] established connections, 10.0.0.2:40000.. to 10.0.0.1:22, coming in on `lo0`.
fn connect() -> Result<(), Errno> {
    pf_state_pools_init()?;
    pfi_initialize();
    let mut w = pf_lock();
    pf_default_rule_init(&mut w)?;
    for i in 0..STATES {
        let key = PfsyncStateKey {
            addr: [pf4([10, 0, 0, 2]), pf4([10, 0, 0, 1])],
            port: [(40_000 + i).to_be(), 22u16.to_be()],
            af: AF_INET,
            ..PfsyncStateKey::default()
        };
        let peer = PfsyncStatePeer {
            state: TCPS_ESTABLISHED as u8,
            ..PfsyncStatePeer::default()
        };
        let mut sp = PfsyncState {
            id: (u64::from(i) + 1).to_be(),
            creatorid: 1,
            key: [key; 2],
            src: peer,
            dst: peer,
            rule: u32::MAX,
            anchor: u32::MAX,
            af: AF_INET,
            proto: IPPROTO_TCP as u8,
            direction: PF_IN,
            timeout: PFTM_TCP_ESTABLISHED as u8,
            ..PfsyncState::default()
        };
        sp.ifname[..3].copy_from_slice(b"lo0");
        pf_state_import(&mut w, &sp, 0)?;
    }
    Ok(())
}

/// The row `name`: a packet logged by a rule of `pflog0`, on which nobody listens.
fn pflog_row(name: &str, report: &dyn Fn(&str, (f64, f64, f64))) {
    // An interface takes the page system, the kernel maps and the mbufs.
    let _g = testutil::pages_install(64 << 20);
    testutil::kernel_maps_install();
    mbinit(&NMBCLUST);
    if_test_reset();
    // The cloners' context; a packet is logged without it.
    kernel_lock();
    let made = PFLOG_CLONER.create(0);
    kernel_unlock();
    if made.is_err() || pf_default_rule_init(&mut pf_lock()).is_err() {
        fail("no pflog0 or no rule");
    }
    let Some(rule) = PF_DEFAULT_RULE.get() else {
        fail("no rule");
    };
    let kif = PfiKif::new(*b"bnch0\0\0\0\0\0\0\0\0\0\0\0");
    let mut pd = PfPdesc {
        kif: Some(&kif),
        m: Some(test_packet(3, 60)),
        ..PfPdesc::default()
    };
    let w = NETLOCK.read();
    let Some(net) = NetHeld::of(&w) else {
        fail("the net lock is not held");
    };
    let r = measure(OPS, || {
        let t = Instant::now();
        for _ in 0..OPS {
            let pd = black_box(&mut pd);
            black_box(pflog_packet::<BenchGlue>(
                &net, pd, 0, rule, None, None, None,
            ));
        }
        t.elapsed()
    });
    report(name, r);
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "pf.table.match",
        "pf.table.stats",
        "pf.purge.scan-1k",
        "pf.pflog.packet",
    ];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);
    let _ = hal::bridges::register_pool_backend(&BENCH_POOLS);
    let _ = hal::bridges::register_malloc(&BENCH_MALLOC);
    testutil::install();

    let mut t = PfrTable::zeroed();
    t.pfrt_name[..5].copy_from_slice(b"bench");
    t.pfrt_flags = PFR_TFLAG_COUNTERS;
    let filled = fill(t);
    if filled != Ok(NETS as i32) {
        fail(&std::format!("the table could not be made ({filled:?})"));
    }
    let Some(kt) = pfr_lookup_table(&pf_lock(), &t) else {
        fail("no table");
    };
    let inside = pf4([10, 2, 3, 77]);
    let outside = pf4([192, 168, 0, 1]);
    if !pfr_match_addr(&kt, &inside, AF_INET) || pfr_match_addr(&kt, &outside, AF_INET) {
        fail("the table answers wrongly");
    }

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };
    if wanted(names[0]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                black_box(pfr_match_addr(&kt, black_box(&inside), AF_INET));
            }
            t.elapsed()
        });
        report(names[0], r);
    }
    if wanted(names[1]) {
        let r = measure(OPS, || {
            let t = Instant::now();
            for _ in 0..OPS {
                // What a packet decides is no constant of the call, as in `bsd`'s row.
                let (af, out, len) = black_box((AF_INET, true, 1500));
                let (op, notrule) = black_box((PF_PASS, false));
                pfr_update_stats(&kt, black_box(&inside), af, out, len, op, notrule);
            }
            t.elapsed()
        });
        report(names[1], r);
    }
    if wanted(names[2]) {
        let made = connect();
        if made.is_err() || PF_STATUS.states() != u32::from(STATES) {
            fail(&std::format!("the states could not be made ({made:?})"));
        }
        let r = measure(OPS_PURGE, || {
            let t = Instant::now();
            for _ in 0..OPS_PURGE {
                let n = pf_purge_expired_states::<BenchGlue>(
                    black_box(u32::from(STATES)),
                    PF_PURGE_STATES_COLLECT,
                );
                if n != u32::from(STATES) {
                    fail("the purge did not walk every state");
                }
            }
            t.elapsed()
        });
        if PF_STATUS.states() != u32::from(STATES) {
            fail("the purge ended a live state");
        }
        report(names[2], r);
    }
    if wanted(names[3]) {
        pflog_row(names[3], &report);
    }
}
/* </CODE> */

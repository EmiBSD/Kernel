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
//! The kernel crate's host test doubles of `hal`'s bridges (`cfg(test)`, or feature `doubles`
//! for the tests of a crate that uses the kernel's pieces, never a kernel image; declared so
//! in `lib.rs`), in safe code: this crate forbids `unsafe`, its tests included.
//!
//! `hal` keeps its own doubles crate-private (`sys/hal/testutil.rs`); this crate's tests, and
//! `bsd`'s (`sys/kern/pipe_glue.rs`), run in a process of their own, so they register these
//! instead (never the real bridges), once, the first time a test calls [`install`]. What they keep per test thread (the running "process" and "CPU"
//! words, the pending sleep) lets two test threads contend for a lock and sleep and wake each
//! other as two processes do.
//!
//! - `IntrHardware` (installed as a controller is, `hal::cpu::intr::install`; no bridge since
//!   N7.2a3): `hal::cpu::intr`'s default levels (each test thread's core), whose `splassert`
//!   fails the test.
//! - `Sleep`: each test thread a process; a wait channel has a generation that every wakeup
//!   bumps, `sleep_setup` records it and `sleep_finish` waits on one condition variable until
//!   it moves (a wakeup between the two is never lost); no signals, so `PCATCH` changes
//!   nothing.
//! - `PageMemory` (not a bridge: [`page_memory`] hands it out as a value) and `PoolBackend`:
//!   zeroed, page-aligned blocks of the host's heap, leaked
//!   (a block given back is counted and never reused: freeing it would need the pointer
//!   turned back into its `Box`, which is `unsafe`); the pages out are counted per
//!   thread, the items out per pool; [`fail_pages`] makes a thread's next page allocations
//!   fail, as a full kernel map does. A pool's `set_hiwat` and `cache_init` are recorded by
//!   its name ([`pool_knobs`]).
//! - `Malloc`: the same leaked blocks (page-aligned, so `MALLOC_ALIGN`-aligned), the bytes out
//!   counted per thread and malloc type ([`malloc_out`]); [`fail_pages`] fails them too.
//! - The user copy is `hal`'s own on the host (`hal::arch::host::copy`, N4.8b): one user
//!   address space of [`USER_LEN`] bytes at [`USER_BASE`], one run of "foreign" kernel
//!   memory of [`FOREIGN_LEN`] bytes at [`FOREIGN_BASE`] ([`user_bytes`], [`foreign_bytes`],
//!   [`set_foreign_bytes`] are its, re-exported).
//! - `Printf`: every line formatted into one buffer the tests read ([`printf_count`]).
//! - The kernel lock is `hal::sync::klock`'s own since N4.5c, a per-thread depth on the host (no
//!   exclusion; the tests that take it hold [`MEMORY`]); [`kernel_lock_depth`] reads it.
//! - The soft interrupts are `hal::cpu::softintr`'s own (no bridge since N4.5c).
//! - The clocks are not a double since N5.0: `kernel::time::tc`'s readers on its dummy counter (a
//!   microsecond more per read at its nominal 1 MHz), whose timehands nothing winds up but a
//!   test that calls `tc::tc_ticktock` (the coarse clocks stay where they are).
//! - `thread`'s operations: a host thread holding the kernel lock double from its start; a
//!   deferred creation runs at once in this crate's own tests and is held everywhere else
//!   (`bsd`'s host tests, the benches), as LZ's host tests never ran `main`'s
//!   `kthread_run_deferred_queue`: those tests drive a queue's workers by hand, and a worker
//!   thread would race them; `kthread_exit` unwinds the thread, which its spawner catches.

//! - The `ProcGlue` members of `vm` (N5.0: the `VmProc` double is gone; the vm calls take a
//!   real thread): `pledge_protexec` answers per test thread ([`set_pledge_protexec`]); the
//!   text vnode is the process's own (`Process::textvp`); a vnode file's vnode is
//!   [`TestFileData`]'s `vnode`.
//! - `vm::vnode`'s `VnodeOps`, not a slot: [`MemVnode`], a vnode whose file is a `Vec` in
//!   memory ([`mem_vnode`] leaks one), which records what it saw during its last read.
//! - `vm::km`'s maps, not a double: [`kernel_maps_install`] sets up the kernel's own
//!   `kernel_map`, `kmem_map` and a one-page `exec_map` (the kernel's `VmMap`s, switched to
//!   best fit as `uvm_init_late` does) once per process, in a range no host address uses, and
//!   counts the calls `km` makes to them per thread ([`km_map_calls`]). `km`'s pages are the
//!   kernel's page system over a heap block ([`pages_install`]). A kernel copy through a
//!   window of `kernel_map` (tmpfs's `vm::km::ObjectWindow`) reaches its pages through the
//!   host kernel pmap, faulting them in with `uvm_fault(kernel_map)` ([`install`]'s hook of
//!   `hal::arch::host::copy::set_kernel_fault_hook`, N5.9t1): such a test installs its pages
//!   with [`pages_install`], whose frames are memory.
//! - The page system itself (`vm::page`, `vm::pmemrange`), not a double: [`pmap_boot`]
//!   bootstraps the host pmap once per process with the kernel's provider
//!   (`vm::page::PHYS_PAGES`), and [`pages_setup`]/[`pages_install`] load fresh segments
//!   under [`MEMORY`], which every test of the page system holds (one set of statics).

use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::string::String;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, Once, OnceLock};
use std::time::{Duration, Instant};
use std::vec;
use std::vec::Vec;

use hal::bridges;
use hal::cpu::intr::IntrHardware;
use hal::ds::link::Link;
use hal::mem::kmbuf::{PageKind, PageMemory};
use hal::mem::malloc::Malloc;
use hal::mem::pool::{PR_WAITOK, PageSource, PoolBackend, RawPool};
use hal::prf::Printf;
use hal::sync::sleep::{INFSLP, Sleep};
use hal::vm::pmap::BootstrapParams;
use hal::vm::uvmexp::UVMEXP;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Paddr, Vaddr};

use crate::vm::km::{KvMap, LegacyLend};
use crate::vm::page::{
    PHYS_PAGES, SegPolicy, SegStrat, uvm_page_init, uvm_page_physload, uvm_page_test_reset,
    uvm_setpagesize,
};
use crate::vm::types::{UvmConstraintRange, Voff};
use crate::vm::vnode::{Uvn, VnodeOps};

/// The page size of the doubles.
const TEST_PAGE: usize = 4096;

/// The host's user and foreign memory (`hal`'s machine copies on the host, N4.8b).
pub use hal::arch::host::copy::{
    FOREIGN_BASE, FOREIGN_LEN, USER_BASE, USER_LEN, foreign_bytes, set_foreign_bytes, user_bytes,
};

/// One page of the doubles' memory: page-aligned, so a run of them is too.
#[derive(Clone, Copy)]
#[repr(C, align(4096))]
struct Page([u8; TEST_PAGE]);

std::thread_local! {

    static PROC: u8 = const { 0 };
    static PENDING: Cell<Option<(usize, u64)>> = const { Cell::new(None) };
    static COLD: Cell<bool> = const { Cell::new(false) };
    static COLD_YIELDS: Cell<u32> = const { Cell::new(0) };
    static NO_SLEEP: Cell<bool> = const { Cell::new(false) };
    static POOL_IDLE_YIELD: Cell<bool> = const { Cell::new(false) };
    static POOL_YIELDS: Cell<u32> = const { Cell::new(0) };
    static SCHED_PAUSES: Cell<u32> = const { Cell::new(0) };
    static RANDOM: Cell<u64> = const { Cell::new(0x9e37_79b9_7f4a_7c15) };
    static PAGES_OUT: Cell<i64> = const { Cell::new(0) };
    static MALLOC_OUT: RefCell<BTreeMap<i32, i64>> = const { RefCell::new(BTreeMap::new()) };
    static MALLOC_REQS: RefCell<BTreeMap<i32, (u64, usize)>> = const { RefCell::new(BTreeMap::new()) };
    static POOL_WATCH: Cell<Option<(&'static str, u64)>> = const { Cell::new(None) };
    static FAIL_PAGES: Cell<(u32, u32)> = const { Cell::new((0, 0)) };
    static FAIL_POOL: Cell<Option<(&'static str, u32, u32)>> = const { Cell::new(None) };
    static PLEDGE_REFUSE: Cell<Option<(i32, Errno, u64)>> = const { Cell::new(None) };
    /// The error the test glues' `pledge_recvfd` and `pledge_sendfd` answer.
    static PLEDGE_FD: Cell<Option<Errno>> = const { Cell::new(None) };
    /// The error the test glues' `pledge_socket`, `pledge_sendit` and `pledge_sockopt` answer.
    static PLEDGE_NET: Cell<Option<Errno>> = const { Cell::new(None) };
    static PLEDGE_PROTEXEC_DENIED: Cell<bool> = const { Cell::new(false) };

    static KM_MAP_CALLS: Cell<u32> = const { Cell::new(0) };

}

/// The generation number of every wait channel a wakeup touched.
static QUEUES: Mutex<BTreeMap<usize, u64>> = Mutex::new(BTreeMap::new());
/// Signalled by every wakeup.
static WAKE: Condvar = Condvar::new();

/// A double's state, a panicking test's poison ignored.
fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A zeroed, page-aligned, leaked block of at least `len` bytes (`None` for 0).
fn pages(len: usize) -> Option<NonNull<u8>> {
    if len == 0 {
        return None;
    }
    let n = len.div_ceil(TEST_PAGE);
    let block: &'static mut [Page] = Box::leak(vec![Page([0; TEST_PAGE]); n].into_boxed_slice());
    // Made from the whole slice, so the pointer may reach every byte of it.
    Some(NonNull::from(block).cast::<u8>())
}

/// The interrupt controller double: `hal::cpu::intr`'s default levels (each test thread's core),
/// and a `splassert` that fails the test.
struct TestIntr;

impl IntrHardware for TestIntr {
    fn splassert(&self, wantipl: i32, func: &str) {
        let at = hal::cpu::curcpu().cpl();
        assert!(at >= wantipl, "splassert: {func}: want {wantipl} have {at}");
    }
}

/// The sleep queue double.
struct TestSleep;

impl Sleep for TestSleep {
    fn curproc_word(&self) -> usize {
        PROC.with(|p| std::ptr::from_ref(p).addr() & !0xf) | 0x10
    }

    fn sleep_setup(&self, ident: *const (), _prio: i32, wmesg: &'static str) {
        assert!(
            !NO_SLEEP.with(Cell::get),
            "a sleep on {wmesg:?} where the test forbids sleeping"
        );
        let q = lock(&QUEUES);
        let chan = ident.addr();
        let generation = q.get(&chan).copied().unwrap_or(0);
        PENDING.with(|p| p.set(Some((chan, generation))));
    }

    fn sleep_finish(&self, nsecs: u64, do_sleep: bool) -> Result<(), Errno> {
        let Some((chan, generation)) = PENDING.with(Cell::take) else {
            return Ok(());
        };
        if !do_sleep {
            return Ok(());
        }
        let deadline = (nsecs != INFSLP).then(|| Instant::now() + Duration::from_nanos(nsecs));
        let mut q = lock(&QUEUES);
        loop {
            if q.get(&chan).copied().unwrap_or(0) != generation {
                return Ok(());
            }
            match deadline {
                None => {
                    q = WAKE
                        .wait(q)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                }
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return Err(Errno::EWOULDBLOCK);
                    }
                    q = WAKE
                        .wait_timeout(q, d - now)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0;
                }
            }
        }
    }

    fn tsleep_nsec(
        &self,
        ident: *const (),
        prio: i32,
        wmesg: &'static str,
        nsecs: u64,
    ) -> Result<(), Errno> {
        self.sleep_setup(ident, prio, wmesg);
        self.sleep_finish(nsecs, true)
    }

    fn wakeup(&self, ident: *const ()) {
        let mut q = lock(&QUEUES);
        *q.entry(ident.addr()).or_insert(0) += 1;
        WAKE.notify_all();
    }

    fn wakeup_one(&self, ident: *const ()) {
        // Waking every sleeper is a correct wakeup_one for callers that retry.
        self.wakeup(ident);
    }

    fn kernel_lock_held(&self) -> bool {
        false
    }

    /// This thread's `cold || panicstr`, as [`set_cold`] put it.
    fn cold(&self) -> bool {
        COLD.with(Cell::get)
    }

    /// Counts the early return's yields of this thread ([`cold_yields`]).
    fn cold_yield(&self) {
        COLD_YIELDS.with(|c| c.set(c.get() + 1));
    }

    /// Counts this thread's pauses ([`sched_pauses`]); never asked to yield.
    fn sched_pause(&self) {
        SCHED_PAUSES.with(|c| c.set(c.get() + 1));
    }
}

/// The `arc4random(9)` double: a per-thread xorshift64* sequence ([`set_random_seed`]).
struct TestRandom;

impl hal::random::Random for TestRandom {
    fn random_u32(&self) -> u32 {
        RANDOM.with(|s| {
            let mut x = s.get();
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            s.set(x);
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
        })
    }

    /// The sequence's words, little-endian, four bytes a word, the last one cut.
    fn random_buf(&self, buf: &mut [u8]) {
        for c in buf.chunks_mut(4) {
            c.copy_from_slice(&self.random_u32().to_le_bytes()[..c.len()]);
        }
    }

    fn enqueue_randomness(&self, _val: u32) {
        ENQUEUED.with(|n| n.set(n.get() + 1));
    }
}

static TEST_RANDOM: TestRandom = TestRandom;

std::thread_local! {
    /// The words this thread gave `enqueue_randomness`.
    static ENQUEUED: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// How many words this thread gave `enqueue_randomness` (the terminal's input characters).
pub fn randomness_enqueued() -> u64 {
    ENQUEUED.with(core::cell::Cell::get)
}

/// The kernel map double.
struct TestPages;

// The registration contract: a zeroed, page-aligned block of `len` bytes that only the caller
// references (leaked, so it is never handed out again).
impl PageMemory for TestPages {
    fn alloc(&self, len: usize, _kind: PageKind, _wait: bool) -> Option<(NonNull<u8>, usize)> {
        if page_fails() {
            return None;
        }
        let p = pages(len)?;
        PAGES_OUT.with(|c| c.set(c.get() + len as i64));
        Some((p, len))
    }

    fn free(&self, _ptr: NonNull<u8>, len: usize, _kind: PageKind) {
        PAGES_OUT.with(|c| c.set(c.get() - len as i64));
    }

    fn page_size(&self) -> usize {
        TEST_PAGE
    }
}

/// One pool of the pool double.
struct TestPool {
    size: usize,
    nout: AtomicU64,
    /// The pool's name (`wchan`), the key of [`POOL_KNOBS`].
    wchan: &'static str,
    /// While [`set_pool_recycle`] is on: the free items, by address (the provenance exposed
    /// when they were carved or given back), carved from 64 KiB slabs every `stride` bytes.
    free: Mutex<Vec<usize>>,
    /// The size rounded up to the item's alignment (at least 16).
    stride: usize,
    /// The source of a pool made by `create_with` (N6.0): each item its own page from it, of
    /// the item's stride rounded up to a power of two and to the source's smallest page
    /// ([`TestPool::page_len`]), aligned to it (the C carves several items from one page; one
    /// a page keeps the source's count equal to the items out).
    source: Option<&'static dyn PageSource>,
    /// `pr_hardlimit` (`u32::MAX`, the C's `UINT_MAX`, until `set_hardlimit`; N6.6a0).
    hardlimit: AtomicU32,
}

impl TestPool {
    /// The page of an item of a sourced pool: the item's stride rounded up to a power of two,
    /// and no less than the smallest page the source gives (the lowest size of its
    /// `pa_pagesz`, `PageSource::sizes`; bit 0 is the alignment flag). A source of whole pages
    /// (`m_pool_allocator`'s, whose `km_alloc` asserts a page multiple under `DIAGNOSTIC`) is
    /// never asked for less, as `pool(9)` never asks it.
    fn page_len(&self) -> usize {
        let least = self.source.map_or(1, |s| {
            let sizes = s.sizes() & !1;
            if sizes == 0 {
                1
            } else {
                1 << sizes.trailing_zeros()
            }
        });
        self.stride.next_power_of_two().max(least)
    }

    /// An item's block, already counted out by [`RawPool::get`]: a page of the source, a
    /// recycled block, or a fresh one; `None` when the test memory is out.
    fn carve(&self, flags: i32) -> Option<NonNull<u8>> {
        if let Some(src) = self.source {
            return src.alloc(self.page_len(), true, flags & PR_WAITOK != 0);
        }
        if pool_recycles() {
            let mut free = self
                .free
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if free.is_empty() {
                let per = (64 * 1024 / self.stride).max(1);
                let slab = pages(per * self.stride)?.as_ptr();
                for i in 0..per {
                    free.push(slab.wrapping_add(i * self.stride).expose_provenance());
                }
            }
            let addr = free.pop()?;
            return NonNull::new(std::ptr::with_exposed_provenance_mut::<u8>(addr));
        }
        pages(self.size)
    }
}

/// Whether the pools recycle their items ([`set_pool_recycle`]).
static POOL_RECYCLE: AtomicBool = AtomicBool::new(false);

std::thread_local! {
    /// Whether they do for this thread ([`set_pool_recycle_here`]).
    static POOL_RECYCLE_HERE: Cell<bool> = const { Cell::new(false) };
}

/// Whether this thread's gets and puts recycle.
fn pool_recycles() -> bool {
    POOL_RECYCLE.load(Ordering::Relaxed) || POOL_RECYCLE_HERE.with(Cell::get)
}

/// Each pool's last high-water mark and whether its cache was asked for, by the pool's name.
static POOL_KNOBS: Mutex<BTreeMap<&'static str, (u32, bool)>> = Mutex::new(BTreeMap::new());

// The registration contract: a fresh block of the pool's size, page-aligned (which covers any
// item alignment up to a page; `create` refuses more), the caller's alone.
impl RawPool for TestPool {
    /// At the hard limit `None`, whatever the flags (the double cannot sleep for an item):
    /// the item is counted out before it is carved, so parallel tests cannot pass the limit.
    fn get(&self, flags: i32) -> Option<(NonNull<u8>, usize)> {
        if pool_fails(self.wchan) {
            return None;
        }
        let limit = u64::from(self.hardlimit.load(Ordering::Relaxed));
        self.nout
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        let Some(p) = self.carve(flags) else {
            self.nout.fetch_sub(1, Ordering::Relaxed);
            return None;
        };
        count_pool_request(self.wchan);
        Some((p, self.size))
    }

    /// The double keeps no pages of its own to run out of: an idle item is a fresh block
    /// while the test memory lasts, as [`RawPool::get`] (a forced failure included); it asks
    /// for the yield when this thread's test said so ([`set_pool_idle_yield`]).
    fn get_idle(&self, flags: i32) -> Option<(NonNull<u8>, usize, bool)> {
        let (p, n) = self.get(flags)?;
        Some((p, n, POOL_IDLE_YIELD.with(Cell::get)))
    }

    /// Counts this thread's yields ([`pool_yields`]); a yield made under a mutex fails the
    /// test (the caller must make it once it holds no lock).
    fn yield_now(&self) {
        assert_eq!(
            hal::cpu::curcpu().mutex_level(),
            0,
            "pool_get's yield made under a mutex"
        );
        POOL_YIELDS.with(|c| c.set(c.get() + 1));
    }

    fn put(&self, item: NonNull<u8>) {
        self.nout.fetch_sub(1, Ordering::Relaxed);
        if let Some(src) = self.source {
            src.free(item, self.page_len(), true);
            return;
        }
        if pool_recycles() {
            self.free
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(item.as_ptr().expose_provenance());
        }
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    /// The double's pages: each item out takes whole pages of its own (a fresh block per
    /// get), so the count follows `nout` (`vfs.fuse.fusefs_pool_pages`' tests).
    fn npages(&self) -> u64 {
        self.nout() * self.size.div_ceil(TEST_PAGE) as u64
    }

    fn size(&self) -> usize {
        self.size
    }

    /// The double keeps no idle item, so it records the bound for [`pool_knobs`].
    fn set_hiwat(&self, n: u32) {
        lock(&POOL_KNOBS).entry(self.wchan).or_insert((0, false)).0 = n;
    }

    /// The C's check against the items out; [`RawPool::get`] keeps the limit.
    fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        if u64::from(n) < self.nout.load(Ordering::Relaxed) {
            return Err(Errno::EINVAL);
        }
        self.hardlimit.store(n, Ordering::Relaxed);
        Ok(())
    }

    /// The double has no per-CPU cache to make: it records the request for [`pool_knobs`].
    fn cache_init(&self) {
        lock(&POOL_KNOBS).entry(self.wchan).or_insert((0, false)).1 = true;
    }
}

/// The `malloc(9)` double.
struct TestMalloc;

// The registration contract: a zeroed, page-aligned (so `MALLOC_ALIGN`-aligned) block of at
// least `size` bytes that only the caller references (leaked, never handed out again); the
// bytes out counted per thread and type.
impl Malloc for TestMalloc {
    fn malloc(&self, size: usize, ty: i32, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        if page_fails() {
            return None;
        }
        let p = pages(size.max(1))?;
        MALLOC_OUT.with(|m| *m.borrow_mut().entry(ty).or_insert(0) += size as i64);
        MALLOC_REQS.with(|m| {
            let mut m = m.borrow_mut();
            let r = m.entry(ty).or_insert((0, 0));
            *r = (r.0 + 1, size);
        });
        Some((p, size))
    }

    fn free(&self, _ptr: NonNull<u8>, ty: i32, size: usize) {
        MALLOC_OUT.with(|m| *m.borrow_mut().entry(ty).or_insert(0) -= size as i64);
    }
}

/// The pool allocator double.
struct TestPools;

impl PoolBackend for TestPools {
    fn create(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        if align > TEST_PAGE {
            return None;
        }
        lock(&POOL_KNOBS).entry(wchan).or_insert((0, false));
        Some(Box::leak(Box::new(TestPool {
            size: size.max(1),
            nout: AtomicU64::new(0),
            wchan,
            free: Mutex::new(Vec::new()),
            stride: size.max(1).next_multiple_of(align.max(16)),
            source: None,
            hardlimit: AtomicU32::new(u32::MAX),
        })))
    }

    /// A pool whose items are pages of `source`, one an item (`m_pool_allocator`'s pools on
    /// the host: N6.1 tests the source's accounting through it).
    fn create_with(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        if align > TEST_PAGE {
            return None;
        }
        lock(&POOL_KNOBS).entry(wchan).or_insert((0, false));
        Some(Box::leak(Box::new(TestPool {
            size: size.max(1),
            nout: AtomicU64::new(0),
            wchan,
            free: Mutex::new(Vec::new()),
            stride: size.max(1).next_multiple_of(align.max(16)),
            source: Some(source),
            hardlimit: AtomicU32::new(u32::MAX),
        })))
    }
}

/// How many times this thread holds the kernel lock (`hal::sync::klock`'s host double, a
/// per-thread depth).
pub fn kernel_lock_depth() -> u32 {
    hal::sync::klock::depth()
}

/// The kernel thread double: a thread is a host thread that starts holding the kernel lock
/// double (as a kernel thread starts under the kernel lock); a deferred creation runs at once
/// in this crate's tests (the install runs `kthread_run_deferred_queue`) and waits, never run,
/// in `kernel::proc::thread`'s queue in `bsd`'s (a queue destroyed then is in `TQ_S_CREATED` and makes no
/// thread), and `kthread_exit` unwinds the host thread with [`KthreadExit`], which its
/// spawner catches.
struct TestKthread;

/// What a test kernel thread's `kthread_exit` unwinds with.
struct KthreadExit;

/// The thread name whose host `kthread_create` fails (`EAGAIN`): a test of a creation's
/// failure path names its thread so.
pub const KTHREAD_CREATE_FAILS: &[u8] = b"tkthread-fails";

impl TestKthread {
    /// `kthread_create` of a ticket: a host thread running `kernel::proc::thread::run`;
    /// [`KTHREAD_CREATE_FAILS`] fails as `fork1` can (`EAGAIN`), for the failure paths.
    fn create(name: &[u8], ticket: usize) -> Result<(), Errno> {
        if name == KTHREAD_CREATE_FAILS {
            return Err(Errno::EAGAIN);
        }
        std::thread::Builder::new()
            .name(String::from_utf8_lossy(name).into_owned())
            .spawn(move || {
                hal::sync::klock::kernel_lock();
                let r = std::panic::catch_unwind(move || {
                    crate::proc::thread::run(ticket);
                });
                if let Err(e) = r
                    && !e.is::<KthreadExit>()
                {
                    std::panic::resume_unwind(e);
                }
            })
            .map(drop)
            .map_err(|_| Errno::EAGAIN)
    }

    /// `kthread_exit`: the host thread unwinds.
    fn exit(_ecode: i32) -> ! {
        std::panic::resume_unwind(Box::new(KthreadExit))
    }

    /// The peg to the primary CPU: nothing on the host.
    fn peg() {}
}

/// A page of a test u-area, page aligned.
#[repr(C, align(4096))]
struct TestPage([u8; 4096]);

/// The u-area double (`hal::cpu::thread::UAreaMemory`): zeroed, page-aligned heap pages of the
/// machine's `uspace`, leaked (a test's u-area is never given back to the heap; `free` keeps
/// nothing).
struct TestUAreas;

impl hal::cpu::thread::UAreaMemory for TestUAreas {
    fn alloc(&self) -> Option<core::num::NonZeroUsize> {
        let pages = TEST_VM_MACHINE.uspace.div_ceil(4096);
        let v: Vec<TestPage> = (0..pages).map(|_| TestPage([0; 4096])).collect();
        let b: &'static mut [TestPage] = Box::leak(v.into_boxed_slice());
        core::num::NonZeroUsize::new(b.as_ptr().expose_provenance())
    }

    fn free(&self, _va: core::num::NonZeroUsize) {}
}

static TEST_UAREAS: TestUAreas = TestUAreas;

/// What a [`MemVnode`] saw during its last read.
#[derive(Clone, Copy, Debug)]
pub struct ReadSeen {
    /// The object's lock was held (by anyone).
    pub object_locked: bool,
    /// This thread held the network lock double.
    pub net_locked: bool,
    /// This thread held the kernel lock double.
    pub kernel_locked: bool,
    /// The vnode was locked.
    pub vnode_locked: bool,
}

/// A vnode double for the vnode pager: its file is a `Vec` in memory.
pub struct MemVnode {
    file: Mutex<Vec<u8>>,
    uvn: Link<Uvn>,
    usecount: std::sync::atomic::AtomicI32,
    vtext: std::sync::atomic::AtomicBool,
    nlocked: std::sync::atomic::AtomicU32,
    fail: std::sync::atomic::AtomicBool,
    last_read: Mutex<Option<ReadSeen>>,
    /// Run by the next read inside the "VOP_READ", as another process might meanwhile.
    during_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// `v_type` (`VREG` unless a test sets another).
    vtype: Mutex<crate::vm::vnode::VType>,
}

impl MemVnode {
    /// Sets `v_type` (`vgone` makes it `VBAD`).
    pub fn set_vtype(&self, t: crate::vm::vnode::VType) {
        *lock_any(&self.vtype) = t;
    }

    /// `v_usecount`.
    pub fn usecount(&self) -> i32 {
        self.usecount.load(Ordering::Relaxed)
    }

    /// The file's bytes.
    pub fn contents(&self) -> Vec<u8> {
        lock_any(&self.file).clone()
    }

    /// How many times the vnode is locked.
    pub fn nlocked(&self) -> u32 {
        self.nlocked.load(Ordering::Relaxed)
    }

    /// Makes the reads and writes fail with `EIO` (or work again).
    pub fn fail_io(&self, fail: bool) {
        self.fail.store(fail, Ordering::Relaxed);
    }

    /// Sets `VTEXT`.
    pub fn set_vtext(&self) {
        self.vtext.store(true, Ordering::Relaxed);
    }

    /// What the last read saw.
    pub fn last_read(&self) -> Option<ReadSeen> {
        *lock_any(&self.last_read)
    }

    /// Runs `f` inside the next read, the pager's page busy and its locks let go.
    pub fn during_read(&self, f: impl FnOnce() + Send + 'static) {
        *lock_any(&self.during_read) = Some(Box::new(f));
    }
}

/// A `std` mutex of a double, poisoned or not.
fn lock_any<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl VnodeOps for MemVnode {
    fn vtype(&self) -> crate::vm::vnode::VType {
        *lock_any(&self.vtype)
    }

    fn is_zero_device(&self) -> bool {
        false
    }

    fn attr_flags(&'static self) -> Result<u64, Errno> {
        Ok(0)
    }

    fn uvn(&self) -> Option<&'static Uvn> {
        self.uvn.get()
    }

    fn set_uvn(&self, uvn: &'static Uvn) {
        self.uvn.set(Some(uvn));
    }

    fn attr_size(&'static self) -> Result<u64, Errno> {
        Ok(lock_any(&self.file).len() as u64)
    }

    fn is_blk(&self) -> bool {
        false
    }

    fn vtext(&self) -> bool {
        self.vtext.load(Ordering::Relaxed)
    }

    fn clear_vtext(&self) {
        self.vtext.store(false, Ordering::Relaxed);
    }

    fn mount_id(&self) -> usize {
        0x1000
    }

    fn vref(&'static self) {
        self.usecount.fetch_add(1, Ordering::Relaxed);
    }

    fn vrele(&'static self) {
        self.usecount.fetch_sub(1, Ordering::Relaxed);
    }

    fn vget_nowait(&'static self) -> Result<(), Errno> {
        self.vref();
        Ok(())
    }

    fn lock(&'static self, _flags: i32) -> Result<(), Errno> {
        self.nlocked.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn unlock(&'static self) {
        self.nlocked.fetch_sub(1, Ordering::Relaxed);
    }

    fn read(&'static self, off: Voff, buf: &mut [u8], _ioflag: i32) -> Result<usize, Errno> {
        *lock_any(&self.last_read) = Some(ReadSeen {
            object_locked: self
                .uvn
                .get()
                .is_some_and(|u| u.object().lock().status() != 0),
            net_locked: hal::sync::netlock::write_held(),
            kernel_locked: kernel_lock_depth() > 0,
            vnode_locked: self.nlocked() > 0,
        });
        let during = lock_any(&self.during_read).take();
        if let Some(f) = during {
            f();
        }
        if self.fail.load(Ordering::Relaxed) {
            return Err(Errno::EIO);
        }
        // a negative offset, as every file system's read
        let off = usize::try_from(off).map_err(|_| Errno::EINVAL)?;
        let data = lock_any(&self.file);
        let off = off.min(data.len());
        let n = buf.len().min(data.len() - off);
        buf[..n].copy_from_slice(&data[off..off + n]);
        Ok(n)
    }

    fn write(&'static self, off: Voff, buf: &[u8], _ioflag: i32) -> Result<usize, Errno> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(Errno::EIO);
        }
        let mut data = lock_any(&self.file);
        let off = usize::try_from(off).unwrap_or(0);
        if data.len() < off + buf.len() {
            data.resize(off + buf.len(), 0);
        }
        data[off..off + buf.len()].copy_from_slice(buf);
        Ok(buf.len())
    }
}

/// A vnode double over `contents`, leaked (vnodes are never freed).
pub fn mem_vnode(contents: Vec<u8>) -> &'static MemVnode {
    Box::leak(Box::new(MemVnode {
        file: Mutex::new(contents),
        uvn: Link::new(),
        usecount: std::sync::atomic::AtomicI32::new(1),
        vtext: std::sync::atomic::AtomicBool::new(false),
        nlocked: std::sync::atomic::AtomicU32::new(0),
        fail: std::sync::atomic::AtomicBool::new(false),
        last_read: Mutex::new(None),
        during_read: Mutex::new(None),
        vtype: Mutex::new(crate::vm::vnode::VType::VREG),
    }))
}
static TEST_INTR: TestIntr = TestIntr;
static TEST_SLEEP: TestSleep = TestSleep;
static TEST_PAGES: TestPages = TestPages;
static TEST_POOLS: TestPools = TestPools;
static TEST_MALLOC: TestMalloc = TestMalloc;

/// The `printf(9)` double: every line formatted into one buffer, whole (`printf_record`), and
/// into the calling thread's own (`PRINTF_HERE`).
struct TestPrintf;

impl Printf for TestPrintf {
    fn printf(&self, args: core::fmt::Arguments<'_>) {
        let mut piece = String::new();
        let _ = core::fmt::Write::write_fmt(&mut piece, args);
        printf_record(&piece);
    }

    /// `log(9)`: the line after its `<level>`, as the message buffer holds it.
    fn log(&self, level: i32, args: core::fmt::Arguments<'_>) {
        let mut piece = String::new();
        let _ = core::fmt::Write::write_fmt(&mut piece, format_args!("<{level}>"));
        let _ = core::fmt::Write::write_fmt(&mut piece, args);
        printf_record(&piece);
    }
}

/// What the `printf(9)` double was given, a whole line at a time: a line printed in several
/// calls (`pci_devinfo`'s "not configured" line, `scsi_print_link`'s identifier, one call per
/// character) is never cut by another test's output (the N7.10c post-merge runs' two
/// failures, `report_luns_and_device_identifiers` and
/// `attach_probes_offers_and_records_every_function`).
static PRINTF_OUT: Mutex<String> = Mutex::new(String::new());

/// A thread's line not yet ended by a newline: moved into [`PRINTF_OUT`] at the newline, or
/// when the thread ends.
struct PendingLine(String);

impl Drop for PendingLine {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            lock(&PRINTF_OUT).push_str(&self.0);
        }
    }
}

std::thread_local! {
    /// What the `printf(9)` double was given on this thread.
    static PRINTF_HERE: core::cell::RefCell<String> = const { core::cell::RefCell::new(String::new()) };

    /// This thread's unfinished line ([`PendingLine`]).
    static PRINTF_PENDING: core::cell::RefCell<PendingLine> =
        const { core::cell::RefCell::new(PendingLine(String::new())) };
}

/// Appends `piece` to this thread's buffers, and every line it finishes to [`PRINTF_OUT`] in
/// one append.
fn printf_record(piece: &str) {
    PRINTF_HERE.with(|h| h.borrow_mut().push_str(piece));
    PRINTF_PENDING.with(|p| {
        let mut p = p.borrow_mut();
        p.0.push_str(piece);
        if let Some(end) = p.0.rfind('\n') {
            let done: String = p.0.drain(..=end).collect();
            lock(&PRINTF_OUT).push_str(&done);
        }
    });
}

static TEST_PRINTF: TestPrintf = TestPrintf;

/// Whether [`install`] registered the pool and `malloc(9)` doubles (`None` before it ran).
static MEMORY_DOUBLES: OnceLock<bool> = OnceLock::new();

/// Whether the kernel's pools and `malloc(9)` are this module's heap doubles: then what they
/// hand out never comes from the memory a dependent crate's tests load and replace (`bsd`'s
/// `setup_real_memory`), so a process-wide kernel pool (`ucredpl`, `plimitpl`, `zombiepl`)
/// needs no reset between tests. `None` before [`install`]; `Some(false)` when another
/// backend held the slots first.
pub fn memory_is_the_doubles() -> Option<bool> {
    MEMORY_DOUBLES.get().copied()
}

/// `uiomove` of a read out of `buf` for the test glues: a read (`UIO_READ`) copies from
/// `buf` itself as [`test_uiomove`] does (user iovecs through the user-copy double, kernel
/// ones through hal's kcopy under [`set_copy_kernel`], else accounted only), no copy of the
/// source made; a write (never asked of a read out of a buffer) through [`test_uiomove`]
/// over a copy.
pub fn test_uiomove_out<G: crate::proc::ProcGlue>(
    buf: &[u8],
    uio: &mut crate::file::uio::Uio<'_, G>,
) -> Result<(), sysdefs::base::errno::Errno> {
    use crate::file::uio::{UioRw, UioSeg};
    if uio.uio_rw != UioRw::UIO_READ {
        let mut copy = buf.to_vec();
        return test_uiomove(&mut copy, uio);
    }
    let mut done = 0;
    while done < buf.len() && uio.uio_resid > 0 {
        let Some(iov) = uio.uio_iov.first_mut() else {
            break;
        };
        if iov.iov_len == 0 {
            let iovs = core::mem::take(&mut uio.uio_iov);
            uio.uio_iov = &mut iovs[1..];
            continue;
        }
        let cnt = iov.iov_len.min(buf.len() - done);
        if uiomove_fault_now() {
            return Err(sysdefs::base::errno::Errno::EFAULT);
        }
        let addr = iov.iov_base.addr();
        if uio.uio_segflg == UioSeg::UIO_USERSPACE {
            hal::user::UserPtr::<u8>::new(addr).copyout_slice(&buf[done..done + cnt])?;
        } else if COPY_KERNEL.with(Cell::get)
            && let Some(t) = kcopy_token()
        {
            t.kcopy_out(&buf[done..done + cnt], addr)?;
        }
        iov.iov_base = iov.iov_base.wrapping_byte_add(cnt);
        iov.iov_len -= cnt;
        uio.uio_resid -= cnt;
        uio.uio_offset += cnt as sysdefs::base::types::Off;
        done += cnt;
    }
    Ok(())
}

/// The test glues' `uiomove`: moves `buf` through the uio's iovecs, user addresses through
/// the user-copy double (`hal::user`), kernel ones accounted only (a test cannot reach a
/// `UIO_SYSSPACE` iovec's bytes without `bsd`'s `kcopy`); the offset, the residual count and
/// the iovecs advance as `uiomove(9)`'s.
pub fn test_uiomove<G: crate::proc::ProcGlue>(
    buf: &mut [u8],
    uio: &mut crate::file::uio::Uio<'_, G>,
) -> Result<(), sysdefs::base::errno::Errno> {
    use crate::file::uio::{UioRw, UioSeg};
    let mut done = 0;
    while done < buf.len() && uio.uio_resid > 0 {
        let Some(iov) = uio.uio_iov.first_mut() else {
            break;
        };
        if iov.iov_len == 0 {
            let iovs = core::mem::take(&mut uio.uio_iov);
            uio.uio_iov = &mut iovs[1..];
            continue;
        }
        let cnt = iov.iov_len.min(buf.len() - done);
        if uiomove_fault_now() {
            return Err(sysdefs::base::errno::Errno::EFAULT);
        }
        if uio.uio_segflg == UioSeg::UIO_USERSPACE {
            let addr = iov.iov_base.addr();
            if uio.uio_rw == UioRw::UIO_READ {
                hal::user::UserPtr::<u8>::new(addr).copyout_slice(&buf[done..done + cnt])?;
            } else {
                hal::user::UserPtr::<u8>::new(addr).copyin_slice(&mut buf[done..done + cnt])?;
            }
        } else if COPY_KERNEL.with(Cell::get)
            && let Some(t) = kcopy_token()
        {
            // A kernel iovec the uio's maker lent (Uio::kernel_read/kernel_write over a
            // slice it borrows for the uio's life): the token's contract, as bsd's uiomove.
            let addr = iov.iov_base.addr();
            if uio.uio_rw == UioRw::UIO_READ {
                t.kcopy_out(&buf[done..done + cnt], addr)?;
            } else {
                t.kcopy_in(addr, &mut buf[done..done + cnt])?;
            }
        }
        iov.iov_base = iov.iov_base.wrapping_byte_add(cnt);
        iov.iov_len -= cnt;
        uio.uio_resid -= cnt;
        uio.uio_offset += cnt as sysdefs::base::types::Off;
        done += cnt;
    }
    Ok(())
}

/// Registers every double, once per process.
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = hal::cpu::intr::install(&TEST_INTR);
        let _ = bridges::register_sleep(&TEST_SLEEP);
        let pools = bridges::register_pool_backend(&TEST_POOLS).is_ok();
        let malloc = bridges::register_malloc(&TEST_MALLOC).is_ok();
        let _ = MEMORY_DOUBLES.set(pools && malloc);
        let _ = bridges::register_printf(&TEST_PRINTF);
        let _ = bridges::register_random(&TEST_RANDOM);

        // The clocks are kernel::time::tc's readers (N5.0): the dummy counter, a microsecond per
        // read at its nominal 1 MHz, warmed up as initclocks does.
        crate::time::tc::inittimecounter();
        crate::proc::thread::install_test_ops(crate::proc::thread::Ops {
            create: TestKthread::create,
            exit: TestKthread::exit,
            peg: TestKthread::peg,
        });
        let _ = hal::cpu::thread::register_uarea_memory(&TEST_UAREAS);
        // `bsd`'s host tests (this crate built with `doubles`, not `test`) drive their task
        // queues' workers by hand, as under LZ, where no deferred creation ever ran there.
        if cfg!(test) {
            crate::proc::thread::kthread_run_deferred_queue();
        }
        crate::vm::init::uvm_machine_init(&TEST_VM_MACHINE);
        // The host's data abort for kernel-map addresses (N5.9t1): a kernel copy through a
        // window onto an object's pages faults them in, as kdata_abort does.
        hal::arch::host::copy::set_kernel_fault_hook(kernel_fault);
        // The window leg's token (N5.9t1, review 1's B2), as bsd's boot takes it.
        crate::file::uio::window_kcopy_take();
        // The SCSI data token (N7.10c, the user's F1), as bsd's boot takes it.
        crate::dev::scsi::scsiconf::xs_kcopy_take();
        // The buffer data token (N7.12b, the user's F1), as bsd's boot takes it.
        crate::fs::buf::buf_kcopy_take();
    });
}

/// The system's flow hash key, drawn once per process as `main()` draws it: before it every
/// `stoeplitz_*` hash is 0, so a test that compares hashes calls this first. `stoeplitz_init`
/// itself is the boot CPU's: a test that called it while another test's thread was inside it
/// would go on without the key.
pub fn stoeplitz_key() {
    static ONCE: Once = Once::new();
    install(); // arc4random's double
    ONCE.call_once(crate::net::toeplitz::stoeplitz_init);
}

/// The host's `kdata_abort` for a kernel-map address ([`install`]'s hook of
/// `hal::arch::host::copy`): `uvm_fault(kernel_map, va, 0, access)`, no thread's counters
/// (the C counts on `curproc`'s; the tests read none); `false` before the maps exist.
fn kernel_fault(va: usize, write: bool) -> bool {
    let access = if write {
        sysdefs::vm::mman::PROT_WRITE
    } else {
        sysdefs::vm::mman::PROT_READ
    };
    crate::vm::km::map_of(KvMap::Kernel)
        .is_some_and(|map| crate::vm::fault::uvm_fault(map, va, 0, access, None).is_ok())
}

/// How many times the `printf(9)` double was given `s` (whole, by any test of the process):
/// the finished lines of every thread and this thread's unfinished one.
pub fn printf_count(s: &str) -> usize {
    let out = lock(&PRINTF_OUT);
    PRINTF_PENDING.with(|p| {
        let p = p.borrow();
        if p.0.is_empty() {
            out.matches(s).count()
        } else {
            let mut all = out.clone();
            all.push_str(&p.0);
            all.matches(s).count()
        }
    })
}

/// How many times the `printf(9)` double was given `s` on this thread: for a line printed in
/// several calls on the test's own thread, which [`printf_count`]'s shared buffer may hold cut
/// by another test's output (N7.10c's post-merge run, `report_luns_and_device_identifiers`).
pub fn printf_count_here(s: &str) -> usize {
    PRINTF_HERE.with(|h| h.borrow().matches(s).count())
}

/// The kernel map double, for `KmBuf` and `kernel::file::pipe::Pipes::new` (a provider passed as a
/// value, not a registered bridge; a `const fn` so a test's `static` can name it).
pub const fn page_memory() -> &'static dyn PageMemory {
    &TEST_PAGES
}

/// `hal::sync::rwlock::init_shared()` once per test process (`rwobjpl`): called from tests in
/// parallel, the one that lost the race could get `EBUSY` while the winner's
/// `OnceStatic::set` was still under way, and find no pool.
pub fn init_shared_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = hal::sync::rwlock::init_shared();
    });
}

/// Makes this thread's page allocations fail, as `km_alloc` does when the kernel map is full:
/// after `skip` more that succeed, the next `n` fail (`fail_pages(0, 0)` clears it).
pub fn fail_pages(skip: u32, n: u32) {
    FAIL_PAGES.with(|f| f.set((skip, n)));
}

/// Makes this thread's next `n` items of the pool named `wchan` fail, as a pool with no page
/// left does (`fail_pool(wchan, 0)` clears it): N3.4d's fault handler, `amap_add` without a
/// chunk.
pub fn fail_pool(wchan: &'static str, n: u32) {
    fail_pool_after(wchan, 0, n);
}

/// As [`fail_pool`], after `skip` more items of the pool named `wchan` that succeed: a pool
/// that runs out in the middle of a chain (N6.1's `m_copym` without its third mbuf).
pub fn fail_pool_after(wchan: &'static str, skip: u32, n: u32) {
    FAIL_POOL.with(|f| f.set((n != 0).then_some((wchan, skip, n))));
}

/// Whether this item of the pool named `wchan` is one [`fail_pool`] asked to fail (and count
/// it).
fn pool_fails(wchan: &str) -> bool {
    FAIL_POOL.with(|f| match f.get() {
        Some((name, skip, n)) if name == wchan && skip > 0 => {
            f.set(Some((name, skip - 1, n)));
            false
        }
        Some((name, _, n)) if name == wchan => {
            f.set((n > 1).then_some((name, 0, n - 1)));
            true
        }
        _ => false,
    })
}

/// Whether this page allocation is one [`fail_pages`] asked to fail (and count it).
fn page_fails() -> bool {
    FAIL_PAGES.with(|f| match f.get() {
        (0, 0) => false,
        (0, n) => {
            f.set((0, n - 1));
            true
        }
        (skip, n) => {
            f.set((skip - 1, n));
            false
        }
    })
}

/// The bytes of `malloc(9)` blocks of type `ty` this thread holds, as the double counts them.
pub fn malloc_out(ty: i32) -> i64 {
    MALLOC_OUT.with(|m| m.borrow().get(&ty).copied().unwrap_or(0))
}

/// The `malloc(9)` requests of type `ty` this thread made (`vmstat -m`'s requests) and the
/// size of the last one, as the double counts them.
pub fn malloc_requests(ty: i32) -> (u64, usize) {
    MALLOC_REQS.with(|m| m.borrow().get(&ty).copied().unwrap_or((0, 0)))
}

/// Counts one item this thread got from the pool named `wchan` when it is the one
/// [`watch_pool`] named: one thread-local load otherwise, so that the host benches of the
/// pool's users do not pay for the count.
fn count_pool_request(wchan: &str) {
    POOL_WATCH.with(|w| {
        if let Some((name, n)) = w.get().filter(|&(name, _)| name == wchan) {
            w.set(Some((name, n + 1)));
        }
    });
}

/// Counts from now on the items this thread gets from the pool named `wchan` (`vmstat -m`'s
/// pool requests, `pr_nget`; N5.8c2: `namei_pool`'s requests of a readlink), from 0, for
/// [`pool_requests`]; one pool at a time.
pub fn watch_pool(wchan: &'static str) {
    POOL_WATCH.with(|w| w.set(Some((wchan, 0))));
}

/// The items this thread got from the pool [`watch_pool`] named since it named it (0 while
/// no pool is watched).
pub fn pool_requests() -> u64 {
    POOL_WATCH.with(|w| w.get().map_or(0, |(_, n)| n))
}

/// The last high-water mark `set_hiwat` gave the pool named `wchan` (0: never) and whether
/// its `cache_init` was asked for; `None` for a pool the double never made.
pub fn pool_knobs(wchan: &str) -> Option<(u32, bool)> {
    lock(&POOL_KNOBS).get(wchan).copied()
}

/// Makes this thread see `cold || panicstr` as `cold` says (the sleeps' early return).
pub fn set_cold(cold: bool) {
    COLD.with(|c| c.set(cold));
}

/// Makes every pool of the double recycle its items (`true`: items carved from slabs, an item
/// given back handed out again, as `pool(9)`'s free lists do, its bytes as they were left) or
/// hand out a fresh page per item (`false`, the default). Process-wide, for the benches (D-N5.5b-5): a bench op
/// that takes pool items would time the host's page allocation otherwise (a fresh zeroed page
/// per item), not the kernel; the tests keep the fresh pages, where a stale pointer into an
/// item given back fails loudly. Items given back before the switch is turned on stay out.
pub fn set_pool_recycle(on: bool) {
    POOL_RECYCLE.store(on, Ordering::Relaxed);
}

/// [`set_pool_recycle`] for this thread's gets and puts alone: a test of what a used item
/// carries to its next owner, which must not take the fresh pages from the tests beside it.
pub fn set_pool_recycle_here(on: bool) {
    POOL_RECYCLE_HERE.with(|c| c.set(on));
}

/// Makes the test pools' `get_idle` ask this thread for `pool_get`'s yield (`true`), as
/// `kern.pool_debug` 2 makes bsd's ask.
pub fn set_pool_idle_yield(on: bool) {
    POOL_IDLE_YIELD.with(|c| c.set(on));
}

/// How many yields the test pools' callers made on this thread ([`RawPool::yield_now`]).
pub fn pool_yields() -> u32 {
    POOL_YIELDS.with(Cell::get)
}

/// Makes this thread's next sleeps fail the test (`true`) instead of waiting: a test that
/// must not sleep fails at once rather than hang.
pub fn forbid_sleep(on: bool) {
    NO_SLEEP.with(|c| c.set(on));
}

/// How many times this thread's sleeps took the `cold` early return's yield.
pub fn cold_yields() -> u32 {
    COLD_YIELDS.with(Cell::get)
}

/// How many times this thread called `hal::sync::sleep::sched_pause`.
pub fn sched_pauses() -> u32 {
    SCHED_PAUSES.with(Cell::get)
}

/// Restarts this thread's `arc4random` double at `seed` (not 0).
pub fn set_random_seed(seed: u64) {
    RANDOM.with(|s| s.set(seed.max(1)));
}

/// The bytes of pages this thread holds, as the page double counts them.
pub fn pages_out() -> i64 {
    PAGES_OUT.with(Cell::get)
}

/// Where the test kernel maps lie: kernel-like addresses no host allocation has, below the
/// host's `VM_MIN_KERNEL_ADDRESS`, so `uvm_maxkaddr` (which the map tests set back to that
/// address for their own kernel-style maps, where the C only ever raises it) is always above
/// them: their free space is never split at it, and they never grow.
pub const KM_VA_BASE: usize = 0xffff_7000_0000_0000;
/// Their end.
pub const KM_VA_END: usize = KM_VA_BASE + (1 << 40);
/// Where `kmem_map` starts (`kernel_map` is below, `exec_map` above).
pub const KM_KMEM_BASE: usize = KM_VA_BASE + (1 << 39);
/// The one page of the test `exec_map`, below [`KM_VA_END`]'s last megabyte (a full map
/// after one page-sized allocation).
pub const KM_EXEC_BASE: usize = KM_VA_END - (1 << 20);

/// The kernel maps of the kernel's own tests, once per process: `kernel_map` over
/// `[KM_VA_BASE, KM_KMEM_BASE)` (pageable) and `kmem_map` over `[KM_KMEM_BASE,
/// KM_EXEC_BASE)` (intrsafe), both switched to best fit as `uvm_init_late` does, a one-page
/// `exec_map` at [`KM_EXEC_BASE`], and the kernel object (`uvm_km_init`'s, if no test made
/// it yet). Call it with [`MEMORY`] held (a test of the page system's set-up), as the kernel
/// object's other maker does.
pub fn kernel_maps_install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        use crate::vm::addr::uaddr_bestfit_create;
        use crate::vm::map::{
            UaddrSlot, VM_MAP_INTRSAFE, VM_MAP_PAGEABLE, uvm_map_create, uvm_map_init,
            uvm_map_set_uaddr,
        };
        init_shared_once();
        hal::vm::pmap::init();
        uvm_map_init();
        let _ = crate::vm::aobj::uao_init();
        if crate::vm::aobj::kernel_object().is_none() {
            let _ = crate::vm::aobj::uao_create(
                sysdefs::base::types::Vsize::new(16 << 20),
                crate::vm::aobj::UAO_FLAG_KERNOBJ,
            );
        }
        let make = |min: usize, max: usize, flags: i32, bestfit: bool| {
            let map = uvm_map_create(hal::vm::pmap::PmapRef::Kernel, min, max, flags);
            if bestfit {
                uvm_map_set_uaddr(map, UaddrSlot::Any(3), Some(uaddr_bestfit_create(min, max)));
            }
            map
        };
        let install = crate::vm::km::install_submap;
        install(
            KvMap::Kernel,
            make(KM_VA_BASE, KM_KMEM_BASE, VM_MAP_PAGEABLE, true),
        );
        let spl = hal::cpu::intr::splraise(hal::cpu::intr::IPL_VM);
        install(
            KvMap::Kmem,
            make(KM_KMEM_BASE, KM_EXEC_BASE, VM_MAP_INTRSAFE, true),
        );
        drop(spl);
        install(
            KvMap::Exec,
            make(
                KM_EXEC_BASE,
                KM_EXEC_BASE + TEST_PAGE,
                VM_MAP_PAGEABLE,
                false,
            ),
        );
    });
}

/// Counts one map call of `vm::km` (`uvm_map` of a kernel map) for this thread.
pub fn km_map_called() {
    KM_MAP_CALLS.with(|c| c.set(c.get() + 1));
}

/// How many maps this thread has asked the kernel maps for (`vm::km`'s map path).
pub fn km_map_calls() -> u32 {
    KM_MAP_CALLS.with(Cell::get)
}

/// Serialises the tests that use the page system (`vm::page`, `vm::pmemrange`: one set of
/// statics); [`pages_reset`], [`pages_setup`] and [`pages_install`] take it.
pub static MEMORY: Mutex<()> = Mutex::new(());

/// The crypto tests' turn: crypto(9)'s driver table and the software driver's sessions are the
/// process's (`kernel::crypto::crypto::crypto_test_reset` forgets them under it). Taken after
/// [`MEMORY`] by a test that takes both.
pub fn crypto_serial() -> MutexGuard<'static, ()> {
    static CRYPTO: Mutex<()> = Mutex::new(());
    lock(&CRYPTO)
}

/// The host's segment policy (`VM_PHYSSEG_MAX`, `VM_PHYSSEG_STRAT`: amd64's).
pub const HOST_SEGS: SegPolicy = SegPolicy {
    max: 16,
    strat: SegStrat::Bigfirst,
};

/// The host's ISA range (16 MiB).
static ISA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(0x00ff_ffff),
};
/// The host's DMA range (4 GiB).
static DMA_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(0xffff_ffff),
};

/// The host's `uvm_md_constraints[]` (the ISA and DMA ranges, as `bsd`'s host double has them).
pub static HOST_CONSTRAINTS: [&UvmConstraintRange; 2] = [&ISA_CONSTRAINT, &DMA_CONSTRAINT];

/// The lend of the kernel map's token the shared bootstrap gave.
static LEND: OnceLock<LegacyLend> = OnceLock::new();

/// The host pmap, bootstrapped once per process with the kernel's page provider
/// (`vm::page::PHYS_PAGES`, which reads the page system afresh on every call), its kernel map
/// token adopted by `vm::km` (the lend kept here): every test module of the crate shares it, a
/// second bootstrap panics. Registers the doubles first.
pub fn pmap_boot() -> &'static LegacyLend {
    LEND.get_or_init(|| {
        install();
        let b = hal::vm::pmap::bootstrap(
            &BootstrapParams {
                direct_base: Vaddr::new(0),
                direct_end: Vaddr::new(usize::MAX),
                nx: false,
                first_avail: Paddr::new(0),
                image: None,
            },
            &PHYS_PAGES,
        );
        match crate::vm::km::adopt_mapper(b.mapper) {
            Ok(lend) => lend,
            Err(_) => {
                crate::assert::kpanic(format_args!("the kernel map's token was adopted already"))
            }
        }
    })
}

/// The page system forgotten (`uvm_page_test_reset`), SMR's queued calls and the host pmap's
/// device window too (`device_window_test_reset`), and the page size set, [`MEMORY`] held:
/// segments may be loaded next.
pub fn pages_reset() -> MutexGuard<'static, ()> {
    let guard = lock(&MEMORY);
    pages_reset_held(&guard);
    guard
}

/// [`pages_reset`] for a test that holds [`MEMORY`] already (`held`, the guard of an
/// autoconf machine's `setup_root`, whose drivers map their devices).
pub fn pages_reset_held(_held: &MutexGuard<'static, ()>) {
    let _ = pmap_boot();
    uvm_page_test_reset();
    hal::sync::smr::smr_test_reset();
    // The device window back at its start: every test that maps a device holds this lock,
    // and a window that only fills would leave the tests that run last without space.
    #[cfg(target_arch = "aarch64")]
    hal::arch::host::device_window_test_reset();
    UVMEXP.pagesize.store(TEST_PAGE as i32, Ordering::Relaxed);
    uvm_setpagesize();
}

/// The page system over `segs` (page frame ranges, every frame available) and `constraints`
/// (the machine's DMA ranges), [`MEMORY`] held. The frames need not be memory: the host's
/// `steal_memory` hands out heap blocks and its `pmap_zero_page` models no contents.
pub fn pages_setup(
    segs: &[(usize, usize)],
    constraints: &[&UvmConstraintRange],
) -> MutexGuard<'static, ()> {
    let guard = pages_reset();
    for &(start, end) in segs {
        if uvm_page_physload(start, end, start, end, 0, HOST_SEGS).is_err() {
            crate::assert::kpanic(format_args!("pages_setup: a segment was refused"));
        }
    }
    uvm_page_init(constraints);
    guard
}

/// The page system over a fresh, leaked block of `bytes` of the host's heap, page-aligned, as
/// one segment, no constraint: its frames are memory through the host pmap's identity direct
/// map, for the tests that write the pages they get (`vm::km`). [`MEMORY`] held.
pub fn pages_install(bytes: usize) -> MutexGuard<'static, ()> {
    let guard = lock(&MEMORY);
    pages_install_held(&guard, bytes);
    guard
}

/// [`pages_install`] for a test that holds [`MEMORY`] already (`held`: an autoconf machine's
/// `setup_root`, whose drivers map their devices; virtio_pci's tests, N7.3d).
pub fn pages_install_held(held: &MutexGuard<'static, ()>, bytes: usize) {
    let block: &'static mut [u8] = vec![0u8; bytes + TEST_PAGE].leak();
    let base = block
        .as_ptr()
        .expose_provenance()
        .next_multiple_of(TEST_PAGE);
    let (start, end) = (base / TEST_PAGE, (base + bytes) / TEST_PAGE);
    pages_reset_held(held);
    if uvm_page_physload(start, end, start, end, 0, HOST_SEGS).is_err() {
        crate::assert::kpanic(format_args!("pages_install: the segment was refused"));
    }
    uvm_page_init(&[]);
}

/// The machine's constants of `vm::init` for the host tests: amd64's numbers, no DMA
/// constraint.
static TEST_VM_MACHINE: crate::vm::init::VmMachine = crate::vm::init::VmMachine {
    ldpgsz: TEST_PAGE,
    uspace: 5 * TEST_PAGE,
    uspace_align: 0,
    have_uspace_guard: true,
    dma_constraint: &crate::vm::km::NO_CONSTRAINT,
};

/// The object of a test glue's file ([`test_file_glue!`](crate::test_file_glue)): an id
/// (`kinfo_file.f_data`'s address stand-in), what the vnode and socket hooks answer, and a
/// kqueue file's kqueue.
pub struct TestFileData<P: crate::proc::ProcGlue> {
    /// The object's number, its "address".
    pub id: usize,
    /// `SS_DNS` of the socket.
    pub dns: bool,
    /// A kqueue file's kqueue.
    pub kq: Option<crate::file::event::KqRef<P>>,
    /// A vnode file's vnode (`vnode_ops`): a [`MemVnode`] or any other double.
    pub vnode: Option<&'static dyn VnodeOps>,
    /// A vnode file's vnode as the vnode layer sees it (`vnode_of`; [`test_vnode`] makes
    /// one).
    pub kvnode: Option<&'static crate::fs::vnode::Vnode<P>>,
    /// A pipe file's pipe (`pipe_of`), dropped with the file's item (`pipe_destroy`).
    pub pipe: Option<crate::file::pipe::PipeEnd<P>>,
    /// A socket file's socket (`socket_of`), dropped with the file's item.
    pub socket: Option<crate::net::socket::SocketRef<P>>,
}

impl<P: crate::proc::ProcGlue> Default for TestFileData<P> {
    fn default() -> Self {
        Self {
            id: 0,
            dns: false,
            kq: None,
            vnode: None,
            kvnode: None,
            pipe: None,
            socket: None,
        }
    }
}

std::thread_local! {
    static FILE_LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static FILE_LOG_ON: Cell<bool> = const { Cell::new(true) };
    static MAXFILES: Cell<i32> = const { Cell::new(1000) };
    static NAMEI_PLEDGE: Cell<Option<sysdefs::base::errno::Errno>> = const { Cell::new(None) };
    static UNVEIL_FINAL: Cell<Option<sysdefs::base::errno::Errno>> = const { Cell::new(None) };
    static UNVEIL_FINAL_MATCH: Cell<Option<u32>> = const { Cell::new(None) };
    static COPY_KERNEL: Cell<bool> = const { Cell::new(false) };
    static UIOMOVE_FAULT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// What the test proc glues' `pledge_namei` answers on this thread from now on (`None`:
/// allowed).
pub fn set_namei_pledge(e: Option<sysdefs::base::errno::Errno>) {
    NAMEI_PLEDGE.with(|c| c.set(e));
}

/// The test proc glues' `pledge_namei`: the answer [`set_namei_pledge`] set, the call logged
/// (while [`file_log_on`]).
pub fn namei_pledge(path: &[u8]) -> Result<(), sysdefs::base::errno::Errno> {
    if file_log_on() {
        file_log_push(std::format!(
            "pledge_namei {}",
            std::string::String::from_utf8_lossy(path)
        ));
    }
    NAMEI_PLEDGE.with(Cell::get).map_or(Ok(()), Err)
}

std::thread_local! {
    static PLEDGE_FLOCK: Cell<Option<sysdefs::base::errno::Errno>> = const { Cell::new(None) };
    static PLEDGE_CHOWN: Cell<Option<sysdefs::base::errno::Errno>> = const { Cell::new(None) };
    static UNVEIL_ADD: Cell<Option<sysdefs::base::errno::Errno>> = const { Cell::new(None) };
    static UNVEIL_DONE: Cell<bool> = const { Cell::new(false) };
    static UNVEIL_PATHS_PID: Cell<Option<sysdefs::base::types::Pid>> = const { Cell::new(None) };
}

/// The process whose unveil table the test proc glues' `unveil_state` says has paths
/// (`ps_uvpaths != NULL`), on this thread from now on.
pub fn set_unveil_paths_pid(pid: Option<sysdefs::base::types::Pid>) {
    UNVEIL_PATHS_PID.with(|c| c.set(pid));
}

/// The process [`set_unveil_paths_pid`] named.
pub fn unveil_paths_pid() -> Option<sysdefs::base::types::Pid> {
    UNVEIL_PATHS_PID.with(Cell::get)
}

/// What the test file glues' `pledge_flock` answers on this thread from now on (`None`:
/// allowed).
pub fn set_pledge_flock(e: Option<sysdefs::base::errno::Errno>) {
    PLEDGE_FLOCK.with(|c| c.set(e));
}

/// The test file glues' `pledge_flock`: the answer [`set_pledge_flock`] set.
pub fn pledge_flock_answer() -> Result<(), sysdefs::base::errno::Errno> {
    PLEDGE_FLOCK.with(Cell::get).map_or(Ok(()), Err)
}

/// What the test proc glues' `pledge_chown` answers on this thread from now on.
pub fn set_pledge_chown(e: Option<sysdefs::base::errno::Errno>) {
    PLEDGE_CHOWN.with(|c| c.set(e));
}

/// The test proc glues' `pledge_chown`: the answer [`set_pledge_chown`] set, the call logged
/// with its ids (while [`file_log_on`]).
pub fn pledge_chown_answer(
    uid: sysdefs::base::types::Uid,
    gid: sysdefs::base::types::Gid,
) -> Result<(), sysdefs::base::errno::Errno> {
    if file_log_on() {
        file_log_push(std::format!("pledge_chown {uid} {gid}"));
    }
    PLEDGE_CHOWN.with(Cell::get).map_or(Ok(()), Err)
}

/// What the test proc glues' `unveil_add` answers on this thread from now on.
pub fn set_unveil_add(e: Option<sysdefs::base::errno::Errno>) {
    UNVEIL_ADD.with(|c| c.set(e));
}

/// The test proc glues' `unveil_add`: the answer [`set_unveil_add`] set, the call logged with
/// what the lookup left (`ni_vp`, `ni_dvp`) and the permissions (while [`file_log_on`]).
pub fn unveil_add_answer(
    vp: bool,
    dvp: bool,
    permissions: &[u8],
) -> Result<(), sysdefs::base::errno::Errno> {
    if file_log_on() {
        file_log_push(std::format!(
            "unveil_add vp={vp} dvp={dvp} {}",
            std::string::String::from_utf8_lossy(permissions)
        ));
    }
    UNVEIL_ADD.with(Cell::get).map_or(Ok(()), Err)
}

/// The test proc glues' `unveil_set_done`: this thread's process is done unveiling.
pub fn unveil_done_set() {
    hook_log("unveil_set_done");
    UNVEIL_DONE.with(|c| c.set(true));
}

/// The test proc glues' `unveil_clear_done`: this thread's process may unveil again.
pub fn unveil_done_clear() {
    hook_log("unveil_clear_done");
    UNVEIL_DONE.with(|c| c.set(false));
}

/// Whether this thread's process is done unveiling (`ps_uvdone`); [`unveil_done_reset`]
/// starts again.
pub fn unveil_done() -> bool {
    UNVEIL_DONE.with(Cell::get)
}

/// This thread's process may unveil again, and the pledge and unveil answers allow.
pub fn unveil_done_reset() {
    UNVEIL_DONE.with(|c| c.set(false));
    PLEDGE_FLOCK.with(|c| c.set(None));
    PLEDGE_CHOWN.with(|c| c.set(None));
    UNVEIL_ADD.with(|c| c.set(None));
}

/// What the test proc glues' `unveil_check_final` answers on this thread from now on.
pub fn set_unveil_final(e: Option<sysdefs::base::errno::Errno>) {
    UNVEIL_FINAL.with(|c| c.set(e));
}

/// The test proc glues' `unveil_check_final`: the answer [`set_unveil_final`] set, logged
/// (while [`file_log_on`]).
pub fn unveil_final() -> Result<(), sysdefs::base::errno::Errno> {
    hook_log("unveil_check_final");
    UNVEIL_FINAL.with(Cell::get).map_or(Ok(()), Err)
}

/// The test file glues' `ni_unveil_match`: a count of the `unveil_check_component` calls
/// since the lookup started or the match was last cleared (the C's NULL), which the test
/// proc glues' `unveil_check_final` records ([`unveil_final_match`]).
pub type UnveilCount = u32;

/// Records the match `unveil_check_final` saw.
pub fn unveil_final_at(m: UnveilCount) {
    UNVEIL_FINAL_MATCH.with(|c| c.set(Some(m)));
}

/// The match this thread's last `unveil_check_final` saw (taken).
pub fn unveil_final_match() -> Option<UnveilCount> {
    UNVEIL_FINAL_MATCH.with(Cell::take)
}

/// Makes the `n`th iovec leg the test glues' `uiomove` and `uiomove_out` move on this thread
/// from now on (0 the next one) fault: `EFAULT` with that iovec untouched and the earlier legs
/// moved, as `uiomove(9)` answers a user page that is not mapped (nfs's tests of the C's
/// ignored copy errors, N6.7a0); `None` (the default, and after the fault) faults none.
pub fn set_uiomove_fault(n: Option<usize>) {
    UIOMOVE_FAULT.with(|c| c.set(n));
}

/// Whether the leg about to be moved faults ([`set_uiomove_fault`]); counts it down.
fn uiomove_fault_now() -> bool {
    UIOMOVE_FAULT.with(|c| match c.get() {
        Some(0) => {
            c.set(None);
            true
        }
        Some(n) => {
            c.set(Some(n - 1));
            false
        }
        None => false,
    })
}

/// hal's kcopy token, taken by the first [`set_copy_kernel`] of a test process that has no
/// other taker (a kernel test process: `bsd`, whose `uiomove` holds the token, is not linked
/// into it); `None` when another took it.
static KCOPY: OnceLock<Option<&'static hal::user::KcopyToken>> = OnceLock::new();

/// Makes this thread's test glues' `uiomove` copy the bytes of a kernel (`UIO_SYSSPACE`)
/// iovec too, through hal's kcopy (on), or account them only (off, the default): a test file
/// system's `VOP_READLINK` then gives namei the link's bytes. Panics where the token is
/// another's.
pub fn set_copy_kernel(on: bool) {
    if on && kcopy_token().is_none() {
        std::panic!("set_copy_kernel: hal's kcopy token is another's in this process");
    }
    COPY_KERNEL.with(|c| c.set(on));
}

/// The token [`set_copy_kernel`] took.
fn kcopy_token() -> Option<&'static hal::user::KcopyToken> {
    *KCOPY.get_or_init(hal::user::KcopyToken::take)
}

/// Records the call of a hot hook of this thread's test glues (`namei`'s unveil hooks)
/// while [`file_log_on`].
pub fn hook_log(what: &str) {
    if file_log_on() {
        file_log_push(std::string::String::from(what));
    }
}

/// Whether this thread's test glues record their hot hooks (`knote_fdclose`, `namei`'s
/// pledge and unveil hooks): on for the tests, off for a bench that measures the descriptors
/// or the names and not the record.
pub fn file_log_on() -> bool {
    FILE_LOG_ON.with(Cell::get)
}

/// Turns the record of [`file_log_on`] on or off for this thread.
pub fn set_file_log(on: bool) {
    FILE_LOG_ON.with(|c| c.set(on));
}

/// What this thread's test glues' `pledge_syscall` answers for `code`: the refusal
/// [`set_pledge_refusal`] armed for it, `Ok` for every other call.
pub fn pledge_refusal(code: i32) -> Result<(), (Errno, u64)> {
    match PLEDGE_REFUSE.with(Cell::get) {
        Some((c, e, tval)) if c == code => Err((e, tval)),
        _ => Ok(()),
    }
}

/// Makes this thread's test glues refuse system call `code` with `error` and the promises
/// `tval` (`None`: refuse nothing).
pub fn set_pledge_refusal(r: Option<(i32, Errno, u64)>) {
    PLEDGE_REFUSE.with(|c| c.set(r));
}

/// What this thread's test glues' `pledge_recvfd` and `pledge_sendfd` answer: the error
/// [`set_pledge_fd`] armed, `Ok` otherwise.
pub fn pledge_fd_answer() -> Result<(), Errno> {
    match PLEDGE_FD.with(Cell::get) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Makes this thread's test glues refuse every descriptor passed in a message with `error`
/// (`None`: refuse nothing).
pub fn set_pledge_fd(error: Option<Errno>) {
    PLEDGE_FD.with(|c| c.set(error));
}

/// What this thread's test glues' socket pledge checks (`pledge_socket`, `pledge_sendit`,
/// `pledge_sockopt`) answer: the call, with its arguments, pushed on the file log
/// ([`file_log`]), then the error [`set_pledge_net`] set (`None`: allowed).
pub fn pledge_net_answer(call: String) -> Result<(), Errno> {
    file_log_push(call);
    match PLEDGE_NET.with(Cell::get) {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Makes this thread's test glues refuse every socket pledge check with `error` (`None`:
/// refuse nothing).
pub fn set_pledge_net(error: Option<Errno>) {
    PLEDGE_NET.with(|c| c.set(error));
}

/// What this thread's test glues' `pledge_protexec` answers: `EPERM` for a `PROT_EXEC`
/// request once [`set_pledge_protexec`] made the thread pledged without `prot_exec` (and past
/// its first `kbind(2)`), `Ok` otherwise.
pub fn pledge_protexec_answer(prot: crate::vm::types::VmProt) -> Result<(), Errno> {
    if PLEDGE_PROTEXEC_DENIED.with(Cell::get) && prot & sysdefs::vm::mman::PROT_EXEC != 0 {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// Makes this thread's test glues refuse `PROT_EXEC` (`denied`) or allow it.
pub fn set_pledge_protexec(denied: bool) {
    PLEDGE_PROTEXEC_DENIED.with(|c| c.set(denied));
}

/// The vnode operations of the tests' vnode files ([`test_vnode`]): the lock is a no-op that
/// succeeds, `VOP_PATHCONF` answers `1000 + name`, and `VOP_ADVLOCK` records its arguments
/// (`file_log`: `advlock <owner> <op> <type> <start> <flags>`), as the file systems' record
/// locks are not the descriptors' to test.
pub struct FileVops {
    _id: u8,
}

/// The one [`FileVops`] table (a byte wide, so that its address is its own: `vops_id` keys
/// the tables by address).
pub static FILE_VOPS: FileVops = FileVops { _id: 2 };

impl<G: crate::proc::ProcGlue> crate::fs::vops::Vnops<G> for FileVops {
    fn lock(&self, _vp: &'static crate::fs::vnode::Vnode<G>, _flags: i32) -> Result<(), Errno> {
        Ok(())
    }
    fn unlock(&self, _vp: &'static crate::fs::vnode::Vnode<G>) -> Result<(), Errno> {
        Ok(())
    }
    fn pathconf(
        &self,
        _vp: &'static crate::fs::vnode::Vnode<G>,
        name: i32,
        retval: &mut sysdefs::base::types::Register,
    ) -> Result<(), Errno> {
        *retval = 1000 + name as sysdefs::base::types::Register;
        Ok(())
    }
    fn advlock(
        &self,
        _vp: &'static crate::fs::vnode::Vnode<G>,
        id: crate::file::LockOwner,
        op: i32,
        fl: &mut sysdefs::file::fcntl::Flock,
        flags: i32,
    ) -> Result<(), Errno> {
        file_log_push(std::format!(
            "advlock {:?} {} {} {} {:#x}",
            id,
            op,
            fl.l_type,
            fl.l_start,
            flags
        ));
        Ok(())
    }
}

/// A vnode for a test's vnode file ([`TestFileData`]'s `kvnode`): of type `vtype`, with the
/// flags `flag` (`VISTTY`, ...), the operations [`FileVops`] and one use (the file's);
/// leaked, as a vnode lives for ever. `vgonel`'s revocation is `set_ops_id(VopsId::DEAD)`.
pub fn test_vnode<G: crate::proc::ProcGlue>(
    vtype: crate::fs::vnode::Vtype,
    flag: u32,
) -> &'static crate::fs::vnode::Vnode<G> {
    let vp: &'static crate::fs::vnode::Vnode<G> =
        Box::leak(Box::new(crate::fs::vnode::Vnode::new_unpooled()));
    vp.set_vtype(vtype);
    vp.set_flag(flag);
    vp.set_ops_id(crate::fs::subr::vops_id::<G>(&FILE_VOPS));
    vp.set_usecount(1);
    vp
}

/// Records a test glue's hook call.
pub fn file_log_push(s: String) {
    FILE_LOG.with(|l| l.borrow_mut().push(s));
}

/// The hook calls this thread's test glues recorded since the last call, in order.
pub fn file_log() -> Vec<String> {
    FILE_LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
}

/// `maxfiles` of this thread's test glues (1000 until set).
pub fn test_maxfiles() -> i32 {
    MAXFILES.with(Cell::get)
}

/// Sets `maxfiles` of this thread's test glues.
pub fn set_test_maxfiles(n: i32) {
    MAXFILES.with(|m| m.set(n));
}

/// Declares `$name`, a `kernel::file::FileGlue` of the tests over the process glue `$proc`:
/// per-thread tables (a leaked `FileTables` per test thread, so tests share nothing), the
/// operations a `dyn FileOps`, the object a [`TestFileData`], and every hook recorded in
/// [`file_log`]. `$crate::test_file_glue!(Files, Procs);` then `type FileGlue = Files;` in
/// the process glue.
#[macro_export]
macro_rules! test_file_glue {
    ($name:ident, $proc:ty) => {
        /// A file glue of the tests (`kernel::test_file_glue!`).
        pub struct $name;

        $crate::file_glue_links!($name);
        $crate::ufs_glue_links!($proc);

        std::thread_local! {
            static VFS_TABLES: &'static $crate::fs::subr::VfsTables<$proc> =
                std::boxed::Box::leak(std::boxed::Box::new($crate::fs::subr::VfsTables::new()));
            static FILE_TABLES: &'static $crate::file::FileTables<$name> =
                std::boxed::Box::leak(std::boxed::Box::new($crate::file::FileTables::new(
                    0,
                    std::boxed::Box::leak(std::boxed::Box::new(
                        core::sync::atomic::AtomicI32::new(0),
                    )),
                )));
        }

        /// The operations of a test glue's kqueue file (`kqueueops`).
        pub struct TestKqueueOps;

        impl $crate::file::FileOps<$name> for TestKqueueOps {
            fn read(
                &self,
                _fp: &$crate::file::File<$name>,
                _uio: &mut $crate::file::uio::Uio<'_, $proc>,
                _fflags: i32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::file::event::kqueue_rw()
            }
            fn write(
                &self,
                _fp: &$crate::file::File<$name>,
                _uio: &mut $crate::file::uio::Uio<'_, $proc>,
                _fflags: i32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::file::event::kqueue_rw()
            }
            fn ioctl(
                &self,
                _fp: &$crate::file::File<$name>,
                _com: u64,
                _data: &mut [u8],
                _p: &$crate::proc::Thread<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::file::event::kqueue_ioctl()
            }
            fn kqfilter(
                &self,
                fp: &$crate::file::File<$name>,
                kn: &$crate::file::event::Knote<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::file::event::kqueue_kqfilter::<$proc>(fp, kn)
            }
            fn stat(
                &self,
                fp: &$crate::file::File<$name>,
                st: &mut sysdefs::file::stat::Stat,
                _p: &$crate::proc::Thread<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                let (size, _blksize) = $crate::file::event::kqueue_stat::<$proc>(fp);
                *st = sysdefs::file::stat::Stat::default();
                st.st_size = size as i64;
                Ok(())
            }
            fn close(
                &self,
                fp: &$crate::file::File<$name>,
                p: Option<&$crate::proc::Thread<$proc>>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::file::event::kqueue_close::<$proc>(fp, p)
            }
        }

        static TEST_KQUEUE_OPS: TestKqueueOps = TestKqueueOps;

        /// The operations of a test glue's pipe file (`pipeops`): `kqfilter` is the C's
        /// `pipe_kqfilter` over the kernel pair (the filter by `EVFILT_*`, `__EV_SELECT` and
        /// `__EV_POLL` passed); the tests move the bytes through the pair itself.
        pub struct TestPipeOps;

        impl $crate::file::FileOps<$name> for TestPipeOps {
            fn read(
                &self,
                _fp: &$crate::file::File<$name>,
                _uio: &mut $crate::file::uio::Uio<'_, $proc>,
                _fflags: i32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Err(sysdefs::base::errno::Errno::ENODEV)
            }
            fn write(
                &self,
                _fp: &$crate::file::File<$name>,
                _uio: &mut $crate::file::uio::Uio<'_, $proc>,
                _fflags: i32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Err(sysdefs::base::errno::Errno::ENODEV)
            }
            fn ioctl(
                &self,
                _fp: &$crate::file::File<$name>,
                _com: u64,
                _data: &mut [u8],
                _p: &$crate::proc::Thread<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Err(sysdefs::base::errno::Errno::ENOTTY)
            }
            fn kqfilter(
                &self,
                fp: &$crate::file::File<$name>,
                kn: &$crate::file::event::Knote<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                let Some(end) = fp.data().and_then(|d| d.pipe.as_ref()) else {
                    return Err(sysdefs::base::errno::Errno::EBADF);
                };
                let filter = match kn.kn_filter().get() {
                    $crate::file::event::EVFILT_READ => Some($crate::file::pipe::PipeFilter::Read),
                    $crate::file::event::EVFILT_WRITE => {
                        Some($crate::file::pipe::PipeFilter::Write)
                    }
                    $crate::file::event::EVFILT_EXCEPT => {
                        Some($crate::file::pipe::PipeFilter::Except)
                    }
                    _ => None,
                };
                end.pair().kqfilter(
                    end.dir(),
                    filter,
                    kn.has_flags($crate::file::event::__EV_SELECT),
                    kn.has_flags($crate::file::event::__EV_POLL),
                    kn,
                )
            }
            fn stat(
                &self,
                _fp: &$crate::file::File<$name>,
                _st: &mut sysdefs::file::stat::Stat,
                _p: &$crate::proc::Thread<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Ok(())
            }
            /// The end is the file's object, dropped with the file's item (`pipe_destroy`).
            fn close(
                &self,
                _fp: &$crate::file::File<$name>,
                _p: Option<&$crate::proc::Thread<$proc>>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Ok(())
            }
        }

        static TEST_PIPE_OPS: TestPipeOps = TestPipeOps;

        /// A test glue's vnode files' operations: the kernel's `vnops`.
        static TEST_VNODE_FILE_OPS: $crate::fs::vnops::VnodeFileOps =
            $crate::fs::vnops::VnodeFileOps;

        impl $crate::file::FileGlue for $name {
            type Proc = $proc;
            type Ops = dyn $crate::file::FileOps<$name>;
            type Data = $crate::testutil::TestFileData<$proc>;
            type FileList = FileListLink;
            type UnveilMatch = $crate::testutil::UnveilCount;
            type InodeHash = InodeHashLink;
            type DqHash = DqHashLink;
            type DqFree = DqFreeLink;

            fn tables() -> &'static $crate::file::FileTables<Self> {
                FILE_TABLES.with(|t| *t)
            }
            fn maxfiles() -> i32 {
                $crate::testutil::test_maxfiles()
            }
            fn tablefull(tab: &str) {
                $crate::testutil::file_log_push(std::format!("tablefull {tab}"));
            }
            fn dns_socket(d: &Self::Data) -> bool {
                d.dns
            }
            fn kqueue_file(
                kq: $crate::file::event::KqRef<$proc>,
            ) -> (&'static Self::Ops, Self::Data) {
                (
                    &TEST_KQUEUE_OPS,
                    $crate::testutil::TestFileData {
                        id: kq.addr(),
                        kq: Some(kq),
                        ..$crate::testutil::TestFileData::default()
                    },
                )
            }
            fn kqueue_of(d: &Self::Data) -> Option<&$crate::file::event::KqRef<$proc>> {
                d.kq.as_ref()
            }
            fn vnode_of(d: &Self::Data) -> Option<&'static $crate::fs::vnode::Vnode<$proc>> {
                d.kvnode
            }
            /// The pager double ([`MemVnode`](crate::testutil::MemVnode)) when the test
            /// gave one, the kernel's vnode otherwise.
            fn vnode_ops(d: &Self::Data) -> Option<&'static dyn $crate::vm::vnode::VnodeOps> {
                d.vnode.or_else(|| {
                    d.kvnode
                        .map(|vp| vp as &'static dyn $crate::vm::vnode::VnodeOps)
                })
            }
            fn pipe_of(d: &Self::Data) -> Option<&$crate::file::pipe::PipeEnd<$proc>> {
                d.pipe.as_ref()
            }
            fn vnode_file(
                vp: &'static $crate::fs::vnode::Vnode<$proc>,
            ) -> (&'static Self::Ops, Self::Data) {
                (
                    &TEST_VNODE_FILE_OPS,
                    $crate::testutil::TestFileData {
                        id: vp.addr(),
                        kvnode: Some(vp),
                        ..$crate::testutil::TestFileData::default()
                    },
                )
            }
            fn pipe_file(
                end: $crate::file::pipe::PipeEnd<$proc>,
            ) -> (&'static Self::Ops, Self::Data) {
                (
                    &TEST_PIPE_OPS,
                    $crate::testutil::TestFileData {
                        id: end.pair().kinfo(end.dir()).addr,
                        pipe: Some(end),
                        ..$crate::testutil::TestFileData::default()
                    },
                )
            }
            fn sigpipe(_p: &$crate::proc::Thread<$proc>) {
                $crate::testutil::file_log_push(std::string::String::from("SIGPIPE"));
            }
            fn pledge_fcntl(
                _p: &$crate::proc::Thread<$proc>,
                _cmd: i32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Ok(())
            }
            fn pledge_flock(
                _p: &$crate::proc::Thread<$proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_flock_answer()
            }
            fn pledge_ioctl(
                _p: &$crate::proc::Thread<$proc>,
                _com: u64,
                _fp: &$crate::file::File<Self>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Ok(())
            }
            fn uiomove(
                buf: &mut [u8],
                uio: &mut $crate::file::uio::Uio<'_, $proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::test_uiomove(buf, uio)
            }
            fn vfs() -> &'static $crate::fs::subr::VfsTables<$proc> {
                VFS_TABLES.with(|t| *t)
            }
            fn net() -> &'static $crate::net::domain::NetTables<$proc> {
                static NET_TABLES: $crate::net::domain::NetTables<$proc> =
                    $crate::net::domain::NetTables::new();
                &NET_TABLES
            }
            fn socket_of(d: &Self::Data) -> Option<&$crate::net::socket::SocketRef<$proc>> {
                d.socket.as_ref()
            }
            fn socket_file(
                so: $crate::net::socket::SocketRef<$proc>,
            ) -> (&'static Self::Ops, Self::Data) {
                static SOCKET_OPS: $crate::net::file::SocketFileOps<$proc> =
                    $crate::net::file::SocketFileOps::NEW;
                (
                    &SOCKET_OPS,
                    $crate::testutil::TestFileData {
                        id: core::ptr::from_ref::<$crate::net::socket::Socket<$proc>>(&so).addr(),
                        socket: Some(so),
                        ..$crate::testutil::TestFileData::default()
                    },
                )
            }
            fn uiomove_out(
                buf: &[u8],
                uio: &mut $crate::file::uio::Uio<'_, $proc>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::test_uiomove_out(buf, uio)
            }
        }
    };
}

/// Declares `$name`, a `kernel::proc::ProcGlue` of the tests whose descriptors are the file
/// glue `$files` ([`test_file_glue!`](crate::test_file_glue)): no member of `bsd`'s, per-thread
/// tables, every hook a no-op. For the tests of the modules over the processes
/// (`kernel::file::descrip`), which need threads with tables and credentials. A last argument
/// `{ fn hook(..) { .. } ... }` adds or overrides members of the glue (`kernel::proc::acct`'s
/// `session_ttydev`).
#[macro_export]
macro_rules! test_proc_glue {
    ($name:ident, $files:ty $(, { $($extra:tt)* })?) => {
        /// A process glue of the tests (`kernel::test_proc_glue!`).
        pub struct $name;

        $crate::proc_glue_links!($name);

        std::thread_local! {
            static PROC_TABLES: &'static $crate::proc::ProcTables<$name> =
                std::boxed::Box::leak(std::boxed::Box::new($crate::proc::ProcTables::new()));
            static CURPROC: core::cell::Cell<Option<&'static $crate::proc::Thread<$name>>> =
                const { core::cell::Cell::new(None) };
        }

        #[allow(dead_code, reason = "the tests that need a curproc call it")]
        impl $name {
            /// This test thread's `curproc`.
            pub fn set_curproc(p: Option<&'static $crate::proc::Thread<$name>>) {
                CURPROC.with(|c| c.set(p));
            }
        }

        impl $crate::proc::ProcGlue for $name {
            type ProcessG = ();
            type ThreadG = ();
            type PgrpG = ();
            type FileGlue = $files;
            $crate::proc_glue_link_types!();

            fn tables() -> &'static $crate::proc::ProcTables<Self> {
                PROC_TABLES.with(|t| *t)
            }
            fn sched() -> &'static $crate::sched::SchedTables<Self> {
                static SCHED: $crate::sched::SchedTables<$name> = $crate::sched::SchedTables::new();
                &SCHED
            }
            fn with_curproc<R>(f: impl FnOnce(Option<&$crate::proc::Thread<Self>>) -> R) -> R {
                f(CURPROC.with(core::cell::Cell::get))
            }
            fn exit1(_p: &$crate::proc::Thread<Self>, _xexit: i32, xsig: i32, _flags: i32) -> ! {
                std::panic!("exit1 of a test thread (signal {xsig})")
            }
            fn pledge_fail(
                _p: &$crate::proc::Thread<Self>,
                error: sysdefs::base::errno::Errno,
                code: u64,
            ) -> sysdefs::base::errno::Errno {
                $crate::testutil::file_log_push(std::format!("pledge_fail {code:#x}"));
                error
            }
            fn pledge_syscall(
                _p: &$crate::proc::Thread<Self>,
                code: i32,
            ) -> Result<(), (sysdefs::base::errno::Errno, u64)> {
                $crate::testutil::pledge_refusal(code)
            }
            fn pledge_sysctl(
                _p: &$crate::proc::Thread<Self>,
                _mib: &[i32],
                _new: usize,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Ok(())
            }
            fn pledge_adjtime(
                _p: &$crate::proc::Thread<Self>,
                _delta: usize,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                Ok(())
            }
            fn pledge_recvfd(
                _p: &$crate::proc::Thread<Self>,
                _fp: &$crate::file::File<Self::FileGlue>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_fd_answer()
            }
            fn pledge_sendfd(
                _p: &$crate::proc::Thread<Self>,
                _fp: &$crate::file::File<Self::FileGlue>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_fd_answer()
            }
            fn pledge_socket(
                _p: &$crate::proc::Thread<Self>,
                domain: i32,
                state: u32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_net_answer(std::format!(
                    "pledge_socket {domain} {state:#x}"
                ))
            }
            fn pledge_sendit(
                _p: &$crate::proc::Thread<Self>,
                to: usize,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_net_answer(std::format!("pledge_sendit {to:#x}"))
            }
            fn pledge_sockopt(
                _p: &$crate::proc::Thread<Self>,
                set: bool,
                pr: &'static dyn $crate::net::proto::Protocol<Self>,
                level: i32,
                optname: i32,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_net_answer(std::format!(
                    "pledge_sockopt {set} {} {} {level} {optname}",
                    pr.domain().family(),
                    pr.protocol()
                ))
            }
            fn pledge_protexec(
                _p: &$crate::proc::Thread<Self>,
                prot: $crate::vm::types::VmProt,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_protexec_answer(prot)
            }
            fn pledge_namei(
                _p: &$crate::proc::Thread<Self>,
                _ni: &mut $crate::fs::vops::Nd<'_, Self>,
                path: &[u8],
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::namei_pledge(path)
            }
            fn checkzoneinfopath(path: &[u8]) -> bool {
                path.starts_with(b"/usr/share/zoneinfo/")
            }
            fn unveil_start_relative(
                _p: &$crate::proc::Thread<Self>,
                _ni: &mut $crate::fs::vops::Nd<'_, Self>,
                _dp: &'static $crate::fs::vnode::Vnode<Self>,
            ) {
                $crate::testutil::hook_log("unveil_start_relative");
            }
            fn unveil_check_component(
                _p: &$crate::proc::Thread<Self>,
                ni: &mut $crate::fs::vops::Nd<'_, Self>,
                _dp: &'static $crate::fs::vnode::Vnode<Self>,
            ) {
                ni.ni_unveil_match = ni.ni_unveil_match.wrapping_add(1);
                $crate::testutil::hook_log("unveil_check_component");
            }
            fn unveil_check_final(
                _p: &$crate::proc::Thread<Self>,
                ni: &mut $crate::fs::vops::Nd<'_, Self>,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::unveil_final_at(ni.ni_unveil_match);
                $crate::testutil::unveil_final()
            }
            fn pledge_chown(
                _p: &$crate::proc::Thread<Self>,
                uid: sysdefs::base::types::Uid,
                gid: sysdefs::base::types::Gid,
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::pledge_chown_answer(uid, gid)
            }
            fn unveil_add(
                _p: &$crate::proc::Thread<Self>,
                ni: &$crate::fs::vops::Nd<'_, Self>,
                permissions: &[u8],
            ) -> Result<(), sysdefs::base::errno::Errno> {
                $crate::testutil::unveil_add_answer(
                    ni.ni_vp.is_some(),
                    ni.ni_dvp.is_some(),
                    permissions,
                )
            }
            fn unveil_removevnode(_vp: &'static $crate::fs::vnode::Vnode<Self>) {
                $crate::testutil::hook_log("unveil_removevnode");
            }
            fn unveil_set_done(_pr: &$crate::proc::Process<Self>) {
                $crate::testutil::unveil_done_set();
            }
            fn unveil_clear_done(_pr: &$crate::proc::Process<Self>) {
                $crate::testutil::unveil_done_clear();
            }
            fn unveil_state(pr: &$crate::proc::Process<Self>) -> $crate::proc::UnveilState {
                $crate::proc::UnveilState {
                    paths: $crate::testutil::unveil_paths_pid() == Some(pr.ps_pid),
                    done: $crate::testutil::unveil_done(),
                }
            }
            /// The test glue keeps no interval timers: nothing is set, the old value stays zero.
            fn setitimer(
                _which: i32,
                _itv: Option<&$crate::time::Itimerval>,
                _olditv: Option<&mut $crate::time::Itimerval>,
            ) {
            }
            /// No per-CPU slice start: the uptime itself (no running part).
            fn spc_runtime() -> $crate::time::clock::Timespec {
                $crate::time::tc::nanouptime()
            }
            fn process_ref(pr: &$crate::proc::Process<Self>) -> $crate::proc::ProcessRef<Self> {
                match hal::mem::pool::PoolArc::from_ref(pr) {
                    Some(a) => $crate::proc::StaticOrPooled::Pooled(a),
                    None => std::panic!("process_ref: not a pooled process"),
                }
            }
            $($($extra)*)?
        }
    };
}
/// A vnode double for the buffer cache's tests ([`crate::fs::bio::BufVnode`], LZ's `blkfs`):
/// an in-memory disk of `DEV_BSIZE` sectors whose strategy transfers at once (between the
/// buffer's bytes and the disk at `b_blkno`) and calls `biodone`; `VOP_BWRITE` is the cache's
/// `bwrite`; `VOP_BMAP` the identity, with `run` blocks contiguous after each.
pub struct BufTestVnode {
    /// The vnode's buffer half.
    pub bufs: crate::fs::bio::VnodeBufs,
    /// The disk's bytes.
    pub disk: Mutex<Vec<u8>>,
    /// The strategy's reads.
    pub reads: AtomicUsize,
    /// The strategy's writes.
    pub writes: AtomicUsize,
    /// A block whose transfer fails with `EIO` (-1: none).
    pub bad: core::sync::atomic::AtomicI64,
    /// `v_holdcnt`.
    pub holdcnt: AtomicUsize,
    /// `VOP_BMAP`'s `runp`.
    pub run: core::sync::atomic::AtomicI32,
    /// `syncer_add_dirty` calls.
    pub synced: AtomicUsize,
    /// The bytes a transfer at sector [`BufTestVnode::short_blk`] leaves undone (`b_resid`: a
    /// short read), 0 for none; taken by that transfer.
    pub short: AtomicUsize,
    /// The sector whose transfer comes in short (-1: none).
    pub short_blk: core::sync::atomic::AtomicI64,
    /// A sector whose transfer sets the cache's `targetpages` to [`BufTestVnode::target_to`]
    /// before its `biodone` (-1: none): memory pressure that comes while the I/O is out.
    pub target_at: core::sync::atomic::AtomicI64,
    /// The `targetpages` that transfer sets.
    pub target_to: core::sync::atomic::AtomicI64,
}

impl BufTestVnode {
    /// A vnode over a disk of `blocks` sectors, sector `i` holding the byte `i`, leaked.
    pub fn new(blocks: usize) -> &'static BufTestVnode {
        let bsize = 1usize << crate::fs::bio::DEV_BSHIFT;
        let mut disk = vec![0u8; blocks * bsize];
        for (i, s) in disk.chunks_mut(bsize).enumerate() {
            s.fill(i as u8);
        }
        let tv: &'static BufTestVnode = Box::leak(Box::new(BufTestVnode {
            bufs: crate::fs::bio::VnodeBufs::new(),
            disk: Mutex::new(disk),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            bad: core::sync::atomic::AtomicI64::new(-1),
            holdcnt: AtomicUsize::new(0),
            run: core::sync::atomic::AtomicI32::new(0),
            synced: AtomicUsize::new(0),
            short: AtomicUsize::new(0),
            short_blk: core::sync::atomic::AtomicI64::new(-1),
            target_at: core::sync::atomic::AtomicI64::new(-1),
            target_to: core::sync::atomic::AtomicI64::new(0),
        }));
        tv.bufs.set_owner(tv);
        tv
    }
}

impl crate::fs::bio::BufVnode for BufTestVnode {
    fn vhold(&'static self) {
        self.holdcnt.fetch_add(1, Ordering::Relaxed);
    }

    fn vdrop(&'static self) {
        self.holdcnt.fetch_sub(1, Ordering::Relaxed);
    }

    fn strategy(&'static self, mut bp: crate::fs::buf::BufRef) -> Result<(), Errno> {
        use crate::fs::buf::{B_ERROR, B_READ};
        let bsize = 1usize << crate::fs::bio::DEV_BSHIFT;
        let blk = bp.buf().blkno();
        let off = blk as usize * bsize;
        let len = bp.buf().bcount() as usize;
        {
            let mut d = lock_any(&self.disk);
            if blk == self.bad.load(Ordering::Relaxed) || off + len > d.len() {
                bp.buf().set_error(Some(Errno::EIO));
                bp.buf().set(B_ERROR);
            } else if bp.buf().isset(B_READ) {
                bp.data().copy_from_slice(&d[off..off + len]);
                self.reads.fetch_add(1, Ordering::Relaxed);
            } else {
                d[off..off + len].copy_from_slice(bp.data());
                self.writes.fetch_add(1, Ordering::Relaxed);
            }
        }
        let short = if blk == self.short_blk.load(Ordering::Relaxed) {
            self.short.swap(0, Ordering::Relaxed)
        } else {
            0
        };
        bp.buf().set_resid(short);
        if blk == self.target_at.load(Ordering::Relaxed) {
            crate::fs::bio::TARGETPAGES
                .store(self.target_to.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        crate::fs::bio::biodone(bp);
        Ok(())
    }

    fn bwrite(&'static self, bp: crate::fs::buf::BufRef) -> Result<(), Errno> {
        crate::fs::bio::bwrite(bp)
    }

    fn bmap(
        &'static self,
        bn: sysdefs::base::types::Daddr,
    ) -> Result<(sysdefs::base::types::Daddr, i32), Errno> {
        Ok((bn, self.run.load(Ordering::Relaxed)))
    }

    fn vtype(&self) -> crate::vm::vnode::VType {
        crate::vm::vnode::VType::VREG
    }

    fn rdev(&self) -> sysdefs::base::types::Dev {
        crate::fs::bio::NODEV
    }

    fn mnt_async(&self) -> bool {
        false
    }

    fn count_io(&self, _write: bool, _async_: bool) {}

    fn charge_io(&self, _output: bool) {}

    fn syncer_add_dirty(&'static self) {
        self.bufs.set_bioflag(crate::fs::bio::VBIOONSYNCLIST);
        self.synced.fetch_add(1, Ordering::Relaxed);
    }

    fn syncer_remove(&'static self) {}

    fn as_any(&'static self) -> &'static dyn core::any::Any {
        self
    }
}

/// A fresh buffer cache over [`pages_install`]'s memory of `bytes` (the guard held):
/// `bufpages` pages, its kva slots, the kernel lock taken as a system call would.
pub fn bufcache_install(bytes: usize, bufpages: i64) -> MutexGuard<'static, ()> {
    let g = pages_install(bytes);
    hal::sync::klock::kernel_lock();
    crate::fs::bio::bio_test_reset();
    bufcache_init(bytes, bufpages);
    g
}

/// The buffer cache of an emptied cache (`bio_test_reset`'s) set up over [`pages_install`]'s
/// `bytes`: the disk queues forgotten, `bufpages` pages, `bufinit`. Shared by
/// [`bufcache_install`] and `fs::testfs::setup_root_cached`.
pub fn bufcache_init(bytes: usize, bufpages: i64) {
    crate::fs::bufq::bufq_test_reset();
    crate::fs::bio::BUFPAGES.store(bufpages, Ordering::Relaxed);
    crate::fs::bio::bufinit(bytes / TEST_PAGE);
}
/* </CODE> */

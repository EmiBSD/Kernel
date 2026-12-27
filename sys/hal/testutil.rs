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
//! The host tests' doubles of the bridges (`cfg(test)` only, declared so in `lib.rs`).
//!
//! The tests share one process and the registry is set once, so [`install`] registers every
//! double the first time any test calls it and does nothing afterwards; every test that
//! reaches a bridge calls it first. The doubles keep their state per test thread where a test
//! asserts on it (the interrupt level, the spin count), so tests running in parallel do not
//! see each other's.
//!
//! - `IntrHardware` (no bridge since N7.2a3: the double is installed as the controller is,
//!   `hal::cpu::intr::install`): the default levels (`hal::cpu::intr`'s, each test thread's
//!   core), whose `splassert` fails the test.
//! - The running CPU is no bridge (N4.5a): `hal::cpu`'s host backend makes every test thread
//!   a CPU of its own, so two test threads contend for a lock and update per-CPU counters as
//!   two CPUs do.
//! - `Sleep`: each test thread is a process (its word the address of another per-thread
//!   static); a wait channel has a generation number that every wakeup bumps, `sleep_setup`
//!   records it and `sleep_finish` waits on one condition variable until it moves (so a wakeup
//!   between the two is never lost, as with the C's sleep queue lock) or the timeout
//!   (`EWOULDBLOCK`); no signals.
//! - `PageMemory` (not a bridge: [`page_memory`] hands it to `KmBuf` as a value): zeroed,
//!   page-aligned allocations of the host's allocator, the bytes out counted per thread.
//! - `PoolBackend`: each pool a host allocation layout and an atomic `pr_nout`; its
//!   `set_hiwat` and `cache_init` recorded by the pool's name ([`pool_knobs`]).
//! - `MemHost`: pages of the host's allocator, a clock per test thread that moves only when the
//!   test says so ([`clock_advance`]), whether a get may wait ([`set_may_wait`]) and the
//!   `yield()`s counted ([`yields`]).
//! - `Malloc`: host blocks aligned to `MALLOC_ALIGN`, the bytes out counted per thread and
//!   malloc type.
//! - The user copy is no bridge (N4.8b): `hal::arch::host::copy`, the host machine's, whose
//!   user memory starts at [`user_base`] and whose foreign memory at [`foreign_base`].
//! - `Console`: the output kept in one buffer, the input a queue the tests feed.
//! - The soft interrupts are no bridge (N4.5c): `hal::cpu::softintr`'s own queues; a test runs a
//!   level's queue itself (`dispatch`), or lowers its level below it. The queues are the
//!   process's, so a test that schedules or dispatches one holds [`softintr_lock`]: another
//!   test's dispatch of the same queue would run its handler on another thread.

use std::alloc::{Layout, alloc, alloc_zeroed, dealloc};
use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::ptr::NonNull;
use std::string::String;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::bridges;
use crate::cons::Console;
use crate::cpu::intr::IntrHardware;
use crate::mem::kmbuf::{PageKind, PageMemory};
use crate::mem::malloc::{MALLOC_ALIGN, Malloc};
use crate::mem::memhost::{MemHost, PoolPages};
use crate::mem::pool::{PR_WAITOK, PageSource, PoolBackend, RawPool};
use crate::prf::Printf;
use crate::sync::sleep::{INFSLP, Sleep};
use crate::vm::pmap::{BootstrapParams, Bootstrapped, PageMd, PhysPages};

use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Paddr, Vaddr};

std::thread_local! {
    static PROC: u8 = const { 0 };
    static PENDING: Cell<Option<(usize, u64)>> = const { Cell::new(None) };
    static COLD: Cell<bool> = const { Cell::new(false) };
    static COLD_YIELDS: Cell<u32> = const { Cell::new(0) };
    static SCHED_PAUSES: Cell<u32> = const { Cell::new(0) };
    static RANDOM: Cell<u64> = const { Cell::new(0x9e37_79b9_7f4a_7c15) };
    static PAGES_OUT: Cell<isize> = const { Cell::new(0) };
    static MALLOC_OUT: RefCell<BTreeMap<i32, isize>> = const { RefCell::new(BTreeMap::new()) };
}

/// The page size of the doubles.
const TEST_PAGE: usize = 4096;

/// The host's foreign memory's size (`hal::arch::host::copy`).
pub(crate) use crate::arch::host::copy::FOREIGN_LEN;
/// What the console double was given.
static CONS_OUT: Mutex<std::vec::Vec<u8>> = Mutex::new(std::vec::Vec::new());
/// What the console double will answer.
static CONS_IN: Mutex<std::collections::VecDeque<u8>> =
    Mutex::new(std::collections::VecDeque::new());

/// The generation number of every wait channel a wakeup touched.
static QUEUES: Mutex<BTreeMap<usize, u64>> = Mutex::new(BTreeMap::new());
/// Each pool's high-water mark and whether its cache was made, by the pool's name.
static POOL_KNOBS: Mutex<BTreeMap<&'static str, (u32, bool)>> = Mutex::new(BTreeMap::new());
/// Each pool's last low-water mark and prime count, by the pool's name (`set_lowat`, `prime`).
static POOL_LOWAT: Mutex<BTreeMap<&'static str, (u32, u32)>> = Mutex::new(BTreeMap::new());
/// The memory frames [`set_idle`] made not busy.
static IDLE_FRAMES: Mutex<std::collections::BTreeSet<usize>> =
    Mutex::new(std::collections::BTreeSet::new());
/// The memory frames [`set_wired`] made wired.
static WIRED_FRAMES: Mutex<std::collections::BTreeSet<usize>> =
    Mutex::new(std::collections::BTreeSet::new());
/// The frames [`set_loaded`] named: frames of a loaded segment without a `PageMd`, as every
/// frame of RAM is before `uvm_page_init`.
static LOADED_FRAMES: Mutex<std::collections::BTreeSet<usize>> =
    Mutex::new(std::collections::BTreeSet::new());
/// The blocks of host memory that [`memory_frames`] handed out, the managed pages of
/// [`FAKE_PAGES`]: the first frame's address and a `PageMd` per frame.
static MEMORY_FRAMES: Mutex<std::vec::Vec<(usize, &'static [PageMd])>> =
    Mutex::new(std::vec::Vec::new());
/// Signalled by every wakeup.
static WAKE: Condvar = Condvar::new();

/// The interrupt controller double: the default levels (`crate::cpu::intr`'s, the host thread's
/// core), and a `splassert` that fails the test.
struct TestIntr;

impl IntrHardware for TestIntr {
    fn splassert(&self, wantipl: i32, func: &str) {
        let at = crate::cpu::curcpu().cpl();
        assert!(at >= wantipl, "splassert: {func}: want {wantipl} have {at}");
    }
}

/// The sleep queue double.
struct TestSleep;

/// The queues, a panicking test's poison ignored (the map is consistent at every unlock).
fn queues() -> MutexGuard<'static, BTreeMap<usize, u64>> {
    QUEUES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Sleep for TestSleep {
    fn curproc_word(&self) -> usize {
        PROC.with(|p| core::ptr::from_ref(p).addr() & !0xf) | 0x10
    }

    fn sleep_setup(&self, ident: *const (), _prio: i32, _wmesg: &'static str) {
        let q = queues();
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
        let mut q = queues();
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
        let mut q = queues();
        *q.entry(ident.addr()).or_insert(0) += 1;
        WAKE.notify_all();
    }

    fn wakeup_one(&self, ident: *const ()) {
        // Waking every sleeper is a correct wakeup_one for the callers: they all retry.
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

impl crate::vm::pmap::Random for TestRandom {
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

    fn enqueue_randomness(&self, _val: u32) {}
}

/// The kernel map double.
struct TestPages;

// The registration contract: the host allocator's zeroed, page-aligned block of `len` bytes,
// owned by the caller alone until `free` gives it back with the same layout.
impl PageMemory for TestPages {
    fn alloc(&self, len: usize, _kind: PageKind, _wait: bool) -> Option<(NonNull<u8>, usize)> {
        if len == 0 {
            return None;
        }
        let layout = Layout::from_size_align(len, TEST_PAGE).ok()?;
        // SAFETY: the layout's size is not 0.
        let p = NonNull::new(unsafe { alloc_zeroed(layout) })?;
        PAGES_OUT.with(|c| c.set(c.get() + len as isize));
        Some((p, len))
    }

    fn free(&self, ptr: NonNull<u8>, len: usize, _kind: PageKind) {
        if let Ok(layout) = Layout::from_size_align(len, TEST_PAGE) {
            // SAFETY: `ptr` came from `alloc` with this very layout (the trait's contract on
            // the caller, `KmBuf`), once.
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }
        PAGES_OUT.with(|c| c.set(c.get() - len as isize));
    }

    fn page_size(&self) -> usize {
        TEST_PAGE
    }
}

/// One pool of the pool double.
struct TestPool {
    layout: Layout,
    nout: AtomicU64,
    /// The pool's name, the key of [`POOL_KNOBS`].
    wchan: &'static str,
    /// The source of a pool made by `create_with`: each item its own page from it, of the
    /// item's size and alignment rounded up to a power of two, aligned to it.
    source: Option<&'static dyn PageSource>,
    /// `pr_hardlimit` (`u32::MAX`, the C's `UINT_MAX`, until `set_hardlimit`).
    hardlimit: AtomicU32,
}

impl TestPool {
    /// The page of an item of a sourced pool.
    fn page_len(&self) -> usize {
        self.layout
            .size()
            .max(self.layout.align())
            .next_power_of_two()
    }
}

// The registration contract: the host allocator's block of the pool's layout (the size and
// alignment it was created with), owned by the caller until `put` gives it back.
impl RawPool for TestPool {
    /// At the hard limit `None`, whatever the flags: the double cannot sleep for an item.
    fn get(&self, flags: i32) -> Option<(NonNull<u8>, usize)> {
        let limit = u64::from(self.hardlimit.load(Ordering::Relaxed));
        self.nout
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()?;
        let p = match self.source {
            Some(src) => src.alloc(self.page_len(), true, flags & PR_WAITOK != 0),
            // SAFETY: the layout's size is not 0 (`create` makes it at least 1).
            None => NonNull::new(unsafe { alloc(self.layout) }),
        };
        if p.is_none() {
            self.nout.fetch_sub(1, Ordering::Relaxed);
        }
        Some((p?, self.layout.size()))
    }

    fn put(&self, item: NonNull<u8>) {
        match self.source {
            Some(src) => src.free(item, self.page_len(), true),
            // SAFETY: `item` came from `get` with this pool's layout (the trait's contract on
            // the caller, `PoolArc`), once.
            None => unsafe { dealloc(item.as_ptr(), self.layout) },
        }
        self.nout.fetch_sub(1, Ordering::Relaxed);
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    fn size(&self) -> usize {
        self.layout.size()
    }

    /// The double keeps no idle item: it records the bound for [`pool_knobs`].
    fn set_hiwat(&self, n: u32) {
        lock(&POOL_KNOBS).entry(self.wchan).or_insert((0, false)).0 = n;
    }

    /// The double keeps no pages: it records the mark for [`pool_lowat`].
    fn set_lowat(&self, n: u32) {
        lock(&POOL_LOWAT).entry(self.wchan).or_insert((0, 0)).0 = n;
    }

    /// The double allocates nothing: it records the last count for [`pool_lowat`].
    fn prime(&self, n: u32) -> Result<(), Errno> {
        lock(&POOL_LOWAT).entry(self.wchan).or_insert((0, 0)).1 = n;
        Ok(())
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

/// The pool allocator double.
struct TestPools;

// Every pool `create` returns is a `TestPool` of the size and alignment asked for, leaked so
// it lives for ever.
impl PoolBackend for TestPools {
    fn create(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        wchan: &'static str,
    ) -> Option<&'static dyn RawPool> {
        let layout = Layout::from_size_align(size.max(1), align).ok()?;
        lock(&POOL_KNOBS).entry(wchan).or_insert((0, false));
        Some(Box::leak(Box::new(TestPool {
            layout,
            nout: AtomicU64::new(0),
            wchan,
            source: None,
            hardlimit: AtomicU32::new(u32::MAX),
        })))
    }

    fn create_with(
        &self,
        size: usize,
        align: usize,
        _ipl: i32,
        _flags: i32,
        wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        let layout = Layout::from_size_align(size.max(1), align).ok()?;
        lock(&POOL_KNOBS).entry(wchan).or_insert((0, false));
        Some(Box::leak(Box::new(TestPool {
            layout,
            nout: AtomicU64::new(0),
            wchan,
            source: Some(source),
            hardlimit: AtomicU32::new(u32::MAX),
        })))
    }
}

/// The `malloc(9)` double.
struct TestMalloc;

// The registration contract: the host allocator's block of `size` bytes aligned to
// `MALLOC_ALIGN` (one byte for `malloc(0)`, which the C serves from its smallest bucket),
// owned by the caller until `free` gives it back with the same size.
impl Malloc for TestMalloc {
    fn malloc(&self, size: usize, ty: i32, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        let layout = Layout::from_size_align(size.max(1), MALLOC_ALIGN).ok()?;
        // SAFETY: the layout's size is not 0.
        let p = NonNull::new(unsafe { alloc(layout) })?;
        MALLOC_OUT.with(|m| *m.borrow_mut().entry(ty).or_insert(0) += size as isize);
        Some((p, size))
    }

    fn free(&self, ptr: NonNull<u8>, ty: i32, size: usize) {
        if let Ok(layout) = Layout::from_size_align(size.max(1), MALLOC_ALIGN) {
            // SAFETY: `ptr` came from `malloc` with this very layout (the trait's contract on
            // the caller, `MBox`), once.
            unsafe { dealloc(ptr.as_ptr(), layout) };
        }
        MALLOC_OUT.with(|m| *m.borrow_mut().entry(ty).or_insert(0) -= size as isize);
    }
}

/// The console double.
struct TestCons;

impl Console for TestCons {
    fn cnputc(&self, c: u8) {
        lock(&CONS_OUT).push(c);
    }

    fn cngetc(&self) -> i32 {
        lock(&CONS_IN).pop_front().map_or(0, i32::from)
    }

    fn cnpollc(&self, _on: bool) {}
}

/// The `printf(9)` double: every line formatted into one buffer.
struct TestPrintf;

impl Printf for TestPrintf {
    fn printf(&self, args: core::fmt::Arguments<'_>) {
        let _ = core::fmt::Write::write_fmt(&mut *lock(&PRINTF_OUT), args);
    }

    /// The C's line while the thread's `splassert_ctl` is above 0.
    fn splassert_fail(&self, wantipl: i32, haveipl: i32, func: &str) -> bool {
        let on = SPLASSERT_CTL.with(std::cell::Cell::get) > 0;
        if on {
            self.printf(format_args!(
                "splassert: {func}: want {wantipl} have {haveipl}\n"
            ));
        }
        on
    }
}

std::thread_local! {
    /// The `printf(9)` double's `splassert_ctl`.
    pub(crate) static SPLASSERT_CTL: std::cell::Cell<i32> = const { std::cell::Cell::new(1) };
}

/// What the `printf(9)` double was given.
static PRINTF_OUT: Mutex<String> = Mutex::new(String::new());

/// A double's state, a panicking test's poison ignored.
fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

std::thread_local! {
    /// The memory [`end_of_memory`] made: its address and the pages left of it.
    static END_OF_MEMORY: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    /// This test thread's `getnsecuptime()`.
    static CLOCK: Cell<u64> = const { Cell::new(0) };
    /// Whether a `PR_WAITOK` get of this test thread may sleep.
    static MAY_WAIT: Cell<bool> = const { Cell::new(true) };
    /// The `yield()`s of this test thread.
    static YIELDS: Cell<u32> = const { Cell::new(0) };
}

/// A page source over the host's allocator: pages of any power of two from `PAGE_SIZE` to
/// 1 MB, aligned to their size.
pub(crate) struct HostPages {
    /// The bytes out.
    pub(crate) out: AtomicUsize,
    /// How many more pages it gives before it refuses.
    pub(crate) left: AtomicUsize,
}

impl HostPages {
    /// A source that gives `left` pages.
    pub(crate) const fn new(left: usize) -> Self {
        Self {
            out: AtomicUsize::new(0),
            left: AtomicUsize::new(left),
        }
    }

    /// The host's layout of a page of `len` bytes.
    fn layout(len: usize) -> Layout {
        Layout::from_size_align(len, len).expect("a page's layout")
    }
}

impl PageSource for HostPages {
    fn alloc(&self, len: usize, _aligned: bool, _wait: bool) -> Option<NonNull<u8>> {
        self.left
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .ok()?;
        self.out.fetch_add(len, Ordering::Relaxed);
        // SAFETY: the layout is not of size zero.
        NonNull::new(unsafe { alloc(Self::layout(len)) })
    }

    fn free(&self, page: NonNull<u8>, len: usize, _aligned: bool) {
        self.out.fetch_sub(len, Ordering::Relaxed);
        self.left.fetch_add(1, Ordering::Relaxed);
        // SAFETY: a page of `alloc`, with the same length.
        unsafe { dealloc(page.as_ptr(), Self::layout(len)) }
    }

    fn sizes(&self) -> usize {
        ((1 << 21) - 1) & !(sysdefs::base::param::PAGE_SIZE - 1) | 1
    }
}

/// `kmem_map` for a test's own `malloc(9)`: `n` pages in a row, the first free run given.
/// Leaked with the allocator that hands them out.
pub(crate) struct Arena {
    /// The first page's address.
    pub(crate) base: usize,
    /// Which pages are out.
    out: Mutex<std::vec::Vec<bool>>,
    /// The last `alloc`'s `wait`.
    pub(crate) waited: std::sync::atomic::AtomicBool,
}

impl Arena {
    /// The pages out.
    pub(crate) fn pages_out(&self) -> usize {
        self.map().iter().filter(|&&o| o).count()
    }

    fn map(&self) -> MutexGuard<'_, std::vec::Vec<bool>> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PageSource for Arena {
    fn alloc(&self, len: usize, _aligned: bool, wait: bool) -> Option<NonNull<u8>> {
        assert_eq!(len % TEST_PAGE, 0);
        self.waited.store(wait, Ordering::Relaxed);
        let mut map = self.map();
        let at = map
            .windows(len / TEST_PAGE)
            .position(|w| !w.contains(&true))?;
        map[at..at + len / TEST_PAGE].fill(true);
        // Not zeroed, as `KP_DIRTY`'s are not: what the last holder left.
        NonNull::new(core::ptr::with_exposed_provenance_mut(
            self.base + at * TEST_PAGE,
        ))
    }

    fn free(&self, page: NonNull<u8>, len: usize, _aligned: bool) {
        let at = (page.as_ptr().addr() - self.base) / TEST_PAGE;
        let mut map = self.map();
        assert!(!map[at..at + len / TEST_PAGE].contains(&false));
        map[at..at + len / TEST_PAGE].fill(false);
    }

    fn sizes(&self) -> usize {
        ((1 << 21) - 1) & !(TEST_PAGE - 1) | 1
    }
}

/// A test's own `malloc(9)` over an [`Arena`] of `n` pages, not initialised.
pub(crate) fn kmem_uninit(n: usize) -> (&'static crate::mem::kmem::Kmem, &'static Arena) {
    install();
    let block: &'static mut [u8] = std::vec![0xa5u8; (n + 1) * TEST_PAGE].leak();
    let arena: &'static Arena = Box::leak(Box::new(Arena {
        base: block
            .as_mut_ptr()
            .expose_provenance()
            .next_multiple_of(TEST_PAGE),
        out: Mutex::new(std::vec![false; n]),
        waited: false.into(),
    }));
    let kmem = Box::leak(Box::new(crate::mem::kmem::Kmem::new(Some(arena))));
    (kmem, arena)
}

/// A test's own `malloc(9)` over an [`Arena`] of `n` pages.
pub(crate) fn kmem(n: usize) -> (&'static crate::mem::kmem::Kmem, &'static Arena) {
    let (kmem, arena) = kmem_uninit(n);
    let usage: std::vec::Vec<crate::mem::kmem::Kmemusage> =
        (0..n).map(|_| Default::default()).collect();
    kmem.init(arena.base, arena.base + n * TEST_PAGE, n, usage.leak());
    (kmem, arena)
}

/// `MemHost`'s double.
struct TestHost;

impl MemHost for TestHost {
    fn pool_pages(&self, _which: PoolPages) -> &'static dyn PageSource {
        static PAGES: HostPages = HostPages::new(usize::MAX / 2);
        &PAGES
    }

    fn uptime_nsec(&self) -> u64 {
        CLOCK.get()
    }

    fn yield_now(&self) {
        YIELDS.set(YIELDS.get() + 1);
    }

    fn may_wait(&self) -> bool {
        MAY_WAIT.get()
    }
}

/// Moves this test thread's clock on by `ns`.
pub(crate) fn clock_advance(ns: u64) {
    CLOCK.set(CLOCK.get() + ns);
}

/// Whether a `PR_WAITOK` get of this test thread may sleep (it may, from the start).
pub(crate) fn set_may_wait(may: bool) {
    MAY_WAIT.set(may);
}

/// The `yield()`s of this test thread so far.
pub(crate) fn yields() -> u32 {
    YIELDS.get()
}

static TEST_HOST: TestHost = TestHost;
static TEST_INTR: TestIntr = TestIntr;
static TEST_SLEEP: TestSleep = TestSleep;
static TEST_PAGES: TestPages = TestPages;
static TEST_POOLS: TestPools = TestPools;
static TEST_MALLOC: TestMalloc = TestMalloc;
static TEST_CONS: TestCons = TestCons;
static TEST_PRINTF: TestPrintf = TestPrintf;
static TEST_RANDOM: TestRandom = TestRandom;

/// Registers every double, once per process.
pub(crate) fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = crate::cpu::intr::install(&TEST_INTR);
        let _ = bridges::register_sleep(&TEST_SLEEP);
        let _ = bridges::register_pool_backend(&TEST_POOLS);
        let _ = bridges::register_mem_host(&TEST_HOST);
        let _ = bridges::register_malloc(&TEST_MALLOC);
        let _ = bridges::register_console(&TEST_CONS);
        let _ = bridges::register_printf(&TEST_PRINTF);
        let _ = bridges::register_random(&TEST_RANDOM);
    });
}

/// The kernel map double, for `KmBuf`'s constructors (a provider passed as a value, not a
/// registered bridge).
pub(crate) fn page_memory() -> &'static dyn PageMemory {
    &TEST_PAGES
}

/// The first address of the double's user address space.
pub(crate) fn user_base() -> usize {
    crate::arch::host::copy::USER_BASE
}

/// The first address of the double's foreign kernel memory.
pub(crate) fn foreign_base() -> usize {
    crate::arch::host::copy::FOREIGN_BASE
}

/// `len` bytes of the double's foreign memory from `off`.
pub(crate) fn foreign_bytes(off: usize, len: usize) -> std::vec::Vec<u8> {
    crate::arch::host::copy::foreign_bytes(foreign_base() + off, len).unwrap_or_default()
}

/// Whether the `printf(9)` double was given `s`, in one piece.
pub(crate) fn printf_saw(s: &str) -> bool {
    lock(&PRINTF_OUT).contains(s)
}

/// Whether the console double was given `s`, in one piece.
pub(crate) fn console_saw(s: &[u8]) -> bool {
    lock(&CONS_OUT).windows(s.len()).any(|w| w == s)
}

/// Queues `c` for the console double's `cngetc`.
pub(crate) fn console_feed(c: u8) {
    lock(&CONS_IN).push_back(c);
}

/// The bytes of `malloc(9)` blocks of type `ty` this thread holds, as the double counts them.
pub(crate) fn malloc_out(ty: i32) -> isize {
    MALLOC_OUT.with(|m| m.borrow().get(&ty).copied().unwrap_or(0))
}

/// The bytes of kernel pages this thread holds, as the double counts them.
pub(crate) fn pages_out() -> isize {
    PAGES_OUT.with(Cell::get)
}

/// This thread's interrupt level (its core's `ci_cpl`).
pub(crate) fn spl_level() -> i32 {
    crate::cpu::curcpu().cpl()
}

/// The last high-water mark `set_hiwat` gave the pool named `wchan` (0: never) and whether its
/// `cache_init` was asked for; `None` for a pool the double never made.
pub(crate) fn pool_knobs(wchan: &str) -> Option<(u32, bool)> {
    lock(&POOL_KNOBS).get(wchan).copied()
}

/// The last `set_lowat` mark and `prime` count the pool named `wchan` got; `None` for a pool
/// neither was called on.
pub(crate) fn pool_lowat(wchan: &str) -> Option<(u32, u32)> {
    lock(&POOL_LOWAT).get(wchan).copied()
}

/// `n` frames of host memory of this test's own, physically contiguous and page-aligned (a
/// fresh leaked, zeroed block), that [`FAKE_PAGES`] knows as managed pages from now on: the
/// frames a byte view of mapped pages may be made over (`mapped.rs`).
pub(crate) fn memory_frames(n: usize) -> std::vec::Vec<Paddr> {
    let block: &'static mut [u8] = std::vec![0u8; (n + 1) * TEST_PAGE].leak();
    let base = block
        .as_mut_ptr()
        .expose_provenance()
        .next_multiple_of(TEST_PAGE);
    let mds: &'static [PageMd] = (0..n)
        .map(|_| PageMd::new())
        .collect::<std::vec::Vec<_>>()
        .leak();
    lock(&MEMORY_FRAMES).push((base, mds));
    (0..n).map(|i| Paddr::new(base + i * TEST_PAGE)).collect()
}

/// Makes a zeroed block of `n` pages, written by `left` first, the end of the machine's memory
/// for this thread: what [`FAKE_PAGES`]' `steal_end` takes from.
pub(crate) fn end_of_memory(n: usize, left: impl FnOnce(&mut [u8])) {
    let block: &'static mut [u8] = std::vec![0u8; (n + 1) * TEST_PAGE].leak();
    let skip = block.as_ptr().align_offset(TEST_PAGE);
    let block = &mut block[skip..][..n * TEST_PAGE];
    left(block);
    let base = block.as_mut_ptr().expose_provenance();
    END_OF_MEMORY.with(|e| e.set((base, n)));
}

/// Makes this thread see `cold || panicstr` as `cold` says (the sleeps' early return).
pub(crate) fn set_cold(cold: bool) {
    COLD.with(|c| c.set(cold));
}

/// How many times this thread's sleeps took the `cold` early return's yield.
pub(crate) fn cold_yields() -> u32 {
    COLD_YIELDS.with(Cell::get)
}

/// How many times this thread called `sched_pause`.
pub(crate) fn sched_pauses() -> u32 {
    SCHED_PAUSES.with(Cell::get)
}

/// Restarts this thread's `arc4random` double at `seed` (not 0).
pub(crate) fn set_random_seed(seed: u64) {
    RANDOM.with(|s| s.set(seed.max(1)));
}

/// Makes the memory frame `pa` a page that is not busy (`PG_BUSY` clear), as a page of a
/// pool or of `km_alloc` is.
pub(crate) fn set_idle(pa: Paddr) {
    lock(&IDLE_FRAMES).insert(pa.as_usize());
}

/// Makes the memory frame `pa` a wired page (`wire_count` above 0), as the timekeep page is.
pub(crate) fn set_wired(pa: Paddr) {
    lock(&WIRED_FRAMES).insert(pa.as_usize());
}

/// Makes the frame `pa` one of a loaded segment that has no `PageMd` (RAM before
/// `uvm_page_init`), which `map_device` refuses while the page system is not up.
pub(crate) fn set_loaded(pa: Paddr) {
    lock(&LOADED_FRAMES).insert(pa.as_usize());
}

/// The page provider of the host pmap in `hal`'s tests: frame numbers from a counter, the
/// page system never up (so `steal_memory` serves `bootmem`'s tests). Its managed pages are
/// the frames of host memory [`memory_frames`] handed out (the host pmap's direct map is the
/// identity, so they are memory there), each with a `PageMd` of its own; every other frame is
/// no managed page.
/// `page_init_done` is false: N3.1's provider of the same name in `pmap.rs`'s tests answered
/// true, which `steal_memory` refuses; the host backend never reads it (only the machines'
/// page-table allocation does), so the pmap tests see no difference.
pub(crate) struct FakePages {
    next: AtomicUsize,
}

impl PhysPages for FakePages {
    fn alloc_ptp(&self) -> Option<Paddr> {
        Some(Paddr::new(
            self.next.fetch_add(TEST_PAGE, Ordering::Relaxed),
        ))
    }
    fn free_ptp(&self, _pa: Paddr) {}
    fn md_of(&self, pa: Paddr) -> Option<&'static PageMd> {
        let pa = pa.as_usize();
        lock(&MEMORY_FRAMES).iter().find_map(|&(start, mds)| {
            pa.checked_sub(start)
                .map(|off| off / TEST_PAGE)
                .and_then(|i| mds.get(i))
        })
    }
    /// The memory frames are their test's busy pages, but those [`set_idle`] named.
    fn is_busy(&self, pa: Paddr) -> bool {
        self.md_of(pa).is_some() && !lock(&IDLE_FRAMES).contains(&pa.as_usize())
    }
    /// The memory frames [`set_wired`] named.
    fn is_wired(&self, pa: Paddr) -> bool {
        self.md_of(pa).is_some() && lock(&WIRED_FRAMES).contains(&pa.as_usize())
    }
    fn steal(&self, npg: usize) -> Option<Paddr> {
        Some(Paddr::new(
            self.next.fetch_add(npg * TEST_PAGE, Ordering::Relaxed),
        ))
    }
    fn steal_end(&self, npg: usize) -> Option<Paddr> {
        let (base, n) = END_OF_MEMORY.with(Cell::get);
        let n = n.checked_sub(npg)?;
        END_OF_MEMORY.with(|e| e.set((base, n)));
        Some(Paddr::new(base + n * TEST_PAGE))
    }
    fn page_init_done(&self) -> bool {
        false
    }
    /// The memory frames and those [`set_loaded`] named.
    fn loaded(&self, pa: Paddr) -> bool {
        self.md_of(pa).is_some() || lock(&LOADED_FRAMES).contains(&pa.as_usize())
    }
}

/// The one provider of the test process's host pmap.
pub(crate) static FAKE_PAGES: FakePages = FakePages {
    next: AtomicUsize::new(0x10_0000),
};

/// The bridges' doubles, the host pmap's bootstrap over [`FAKE_PAGES`] and `pmap_init`, once
/// per test process (a second `bootstrap` panics, so every test module shares this one).
pub(crate) fn pmap_boot() -> &'static Bootstrapped {
    static BOOTED: OnceLock<Bootstrapped> = OnceLock::new();
    BOOTED.get_or_init(|| {
        install();
        let params = BootstrapParams {
            direct_base: Vaddr::new(0),
            direct_end: Vaddr::new(0),
            first_avail: Paddr::new(0x20_0000),
            image: None,
        };
        let b = crate::vm::pmap::bootstrap(&params, &FAKE_PAGES);
        assert_eq!(b.first_avail, Paddr::new(0x20_0000));
        crate::vm::pmap::init();
        b
    })
}

/// The lock of the tests that schedule or dispatch a soft interrupt queue
/// (`hal::cpu::softintr`'s queues are statics shared by every test thread): held for the
/// whole test, so no other test's dispatch runs or takes this one's handler. A test that
/// panics leaves it poisoned; the next one takes it all the same.
pub(crate) fn softintr_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}
/* </CODE> */

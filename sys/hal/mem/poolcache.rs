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

/*-
 * Copyright (c) 1997, 1999, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Paul Kranenburg; by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Copyright (c) 2016 David Gwynne <dlg@openbsd.org>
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
//! `pool(9)`'s per-CPU caches (`pool_cache_init(9)`).
//!
//! Upstream: sys/kern/subr_pool.c @ 3ce1f3f79392
//! Upstream: sys/kern/subr_percpu.c @ 3ce1f3f79392
//! LZ: sys/kern/subr_pool.rs@e8249449d905
//! LZ: sys/kern/subr_percpu.rs@e8249449d905
//!
//! A pool with caches keeps, for each CPU, two lists of free items: a put pushes on the active
//! one and a get pops from it, at the pool's interrupt level and with no lock. When the active
//! list is as long as the pool wants (`pr_cache_items`, 8 at first) it becomes the previous
//! one, and the previous one before it goes to the depot, a list of lists under a mutex, where
//! a CPU with nothing left finds it. So the pool's own lock is reached once a list. The GC
//! ([`PoolCache::gc`]) gives a list back to the pages when the depot has been idle for eight
//! seconds, and makes the lists longer while the CPUs contend for the depot, shorter again when
//! they do not.
//!
//! The links are in the free items: the next item and how many follow, then two words that
//! seal the first two with random words of the pool, checked before a link is followed.
//!
//! ## Who owns the memory
//! - A cached item is the pool's: the put that brought it here consumed its holder's handle,
//!   and the get that takes it off its list makes the next one.
//! - On a CPU's lists it is that CPU's, between [`PoolCache::enter`] and the drop of what it
//!   returns: the level is the pool's, so no interrupt that may use the pool comes between, and
//!   a use that did is refused by the generation (it is odd). On the depot, or on its way from
//!   it to the pages, it is of whoever holds the depot's mutex or took it off there.
//!
//! ## Redesign
//! - `struct pool_cache_item`'s fields -> [`CacheItem`], read and written whole at an address
//!   that this module put on a list; the C's flag of a filled item, the top bit of
//!   `ci_nitems`, is there under `diagnostic` alone.
//! - `ci_nextl`, a `TAILQ_ENTRY` that the magic words overlay, is one link: the depot is only
//!   appended to and taken from at its head. The words that seal an item on the depot are not
//!   erased as in the C: they cover its place in the depot too.
//! - `struct cpumem` and the `struct pool_cache` of each CPU, reached by raw pointer ->
//!   `&'static` records of atomics ([`CacheCpu`]), read and written with plain loads and
//!   stores. They come from the C's two pools, "percpumem" and "plcache", so `vmstat -m`
//!   counts them.
//! - `pool_list_enter`'s try, then enter, then count, is [`PoolCache::depot`].
//!
//! ## Deviations
//! - The caches of a destroyed pool are not given back ([`PoolCore::destroy`]): only the
//!   self-test destroys a pool, and that way no CPU can be left with a record that is gone.
//!   Each CPU puts its own lists back before.
//! - A `PR_RWLOCK` pool has no caches: the C would let a thread sleep with its CPU's lists half
//!   changed. No pool asks for it.
//! - A get or a put that interrupts another one on the same CPU, from above the pool's level,
//!   panics; the C corrupts the lists.

use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::assert::hal_panic;
use crate::cpu::intr::{IPL_NONE, SplGuard, splraise};
use crate::cpu::{cpu_number, ncpus};
use crate::mem::memhost::{PoolPages, mem_host};
#[cfg(feature = "diagnostic")]
use crate::mem::poison::{self, POISON_SIZE};
use crate::mem::pool::{PR_RWLOCK, PR_WAITOK};
#[cfg(feature = "diagnostic")]
use crate::mem::poolcore::POOL_DEBUG;
use crate::mem::poolcore::{POOL_WAIT_GC, PoolCore, random_word};
use crate::sync::mutex::{Mutexed, MutexedGuard};
use crate::sync::once::OnceStatic;
use sysdefs::base::pool::{KinfoPool, KinfoPoolCache, KinfoPoolCacheCpu};

/// `POOL_CACHE_LIST_MIN`: the shortest a full list is.
const LIST_MIN: u32 = 8;
/// `POOL_CACHE_LIST_INC`: what contention adds to it.
const LIST_INC: u32 = 8;
/// `POOL_CACHE_LIST_DEC`: what a second without takes off.
const LIST_DEC: u32 = 1;

/// `CACHELINESIZE`, 64 on amd64 and arm64.
const CACHELINESIZE: usize = 64;

/// `struct pool_cache_item`: the first words of a cached item.
#[repr(C)]
#[derive(Clone, Copy)]
struct CacheItem {
    /// `ci_next`: the next item of the list, 0 for none.
    next: usize,
    /// `ci_nitems`: the items from here to the list's end; under `diagnostic`, with
    /// [`NITEMS_POISON`].
    nitems: usize,
    /// `ci_nextl`, or the magic words that overlay it: what seals the two above, and, for the
    /// first item of a list on the depot, the next list.
    w: [usize; 2],
}

const _: () = assert!(size_of::<CacheItem>() == 32);

/// `POOL_CACHE_ITEM_NITEMS_POISON`: the item is filled with the known text
/// (`hal::mem::poison`).
#[cfg(feature = "diagnostic")]
const NITEMS_POISON: usize = 1 << (usize::BITS - 1);

impl CacheItem {
    /// The words of the cached item at `at`.
    #[inline]
    fn read(at: usize) -> Self {
        // SAFETY: `at` is an item on a list of this module, which owns it (the module's notes):
        // every address that comes here is one `CacheItem::write` wrote at before, kept in a
        // `CacheCpu` or in the depot, or the link of an item whose seal was checked. The pool's
        // items are at least a `CacheItem` long (`PoolCache::new`) and aligned to 8, their page
        // is live while an item of it is out of it, and the pool exposed its provenance when it
        // made it. Any bytes are a valid `CacheItem`, so a holder that wrote after its put
        // changes a value here, which the seal shows, and nothing else.
        unsafe { ptr::with_exposed_provenance::<Self>(at).read() }
    }

    /// Writes the words of the cached item at `at`.
    #[inline]
    fn write(at: usize, ci: Self) {
        // SAFETY: as in `read` for the size, the alignment and the provenance. The item is this
        // module's to write: `PoolCache::put` has just been given it, with the one handle to it
        // consumed, or it is on a list whose owner the caller is.
        unsafe { ptr::with_exposed_provenance_mut::<Self>(at).write(ci) }
    }

    /// `POOL_CACHE_ITEM_NITEMS`: the items from here to the list's end.
    #[inline]
    fn len(&self) -> usize {
        #[cfg(feature = "diagnostic")]
        return self.nitems & !NITEMS_POISON;
        #[cfg(not(feature = "diagnostic"))]
        self.nitems
    }

    /// The bytes after the words above of the cached item at `at`, `size` long, as far as they
    /// are filled and looked at.
    #[cfg(feature = "diagnostic")]
    fn body<'a>(at: usize, size: usize) -> &'a [AtomicU32] {
        let len = (size - size_of::<Self>()).min(POISON_SIZE) / size_of::<AtomicU32>();
        // SAFETY: as in `read` and `write` for the owner, the alignment and the provenance: the
        // two callers, `PoolCache::put` before the item is on a list and `get` once it is off,
        // are the only ones who name it, and use the words before anyone else can. The item is
        // `size` bytes long (the pool's own size, at least a `CacheItem`: `PoolCache::new`), so
        // the `len` words are in it. Any bytes are a valid `AtomicU32`.
        unsafe {
            core::slice::from_raw_parts(ptr::with_exposed_provenance::<Self>(at).add(1).cast(), len)
        }
    }
}

/// A list of cached items on no CPU and off the depot: the address of its first.
pub(super) struct CacheList(usize);

impl CacheList {
    /// Takes its first item, one of `cache`'s.
    fn pop(&mut self, cache: &PoolCache) -> Option<usize> {
        (self.0 != 0).then(|| {
            let next = cache.open(self.0).next;
            core::mem::replace(&mut self.0, next)
        })
    }
}

/// `struct pool_cache`: one CPU's lists and counters, written by that CPU alone.
struct CacheCpu {
    /// `pc_actv`: the list gets and puts work on, 0 for an empty one.
    actv: AtomicUsize,
    /// `pc_nactv`: its length.
    nactv: AtomicUsize,
    /// `pc_prev`: a full list, or 0.
    prev: AtomicUsize,
    /// `pc_gen`: odd while the CPU is between [`PoolCache::enter`] and its end.
    generation: AtomicU64,
    /// `pc_nget`.
    nget: AtomicU64,
    /// `pc_nfail`.
    nfail: AtomicU64,
    /// `pc_nput`.
    nput: AtomicU64,
    /// `pc_nlget`.
    nlget: AtomicU64,
    /// `pc_nlfail`.
    nlfail: AtomicU64,
    /// `pc_nlput`.
    nlput: AtomicU64,
    /// `pc_nout`: the gets less the puts since the last time the depot's lock was held.
    nout: AtomicI64,
}

/// `sizeof(struct pool_cache)`.
const _: () = assert!(size_of::<CacheCpu>() == 88);

/// `c++` of a counter that only the running CPU writes.
#[inline]
fn count(c: &AtomicU64) {
    c.store(c.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

impl CacheCpu {
    const fn new() -> Self {
        Self {
            actv: AtomicUsize::new(0),
            nactv: AtomicUsize::new(0),
            prev: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
            nget: AtomicU64::new(0),
            nfail: AtomicU64::new(0),
            nput: AtomicU64::new(0),
            nlget: AtomicU64::new(0),
            nlfail: AtomicU64::new(0),
            nlput: AtomicU64::new(0),
            nout: AtomicI64::new(0),
        }
    }

    /// `pc_nout += by`.
    #[inline]
    fn out(&self, by: i64) {
        self.nout
            .store(self.nout.load(Ordering::Relaxed) + by, Ordering::Relaxed);
    }

    /// What `read` reads between two equal, even generations. As in the C there is no barrier:
    /// each number is whole, and two of them may be one get apart.
    fn stable<R>(&self, read: impl Fn() -> R) -> R {
        loop {
            let generation = self.generation.load(Ordering::Relaxed);
            if generation & 1 != 0 {
                mem_host().yield_now();
                continue;
            }
            let v = read();
            if self.generation.load(Ordering::Relaxed) == generation {
                return v;
            }
        }
    }
}

/// The running CPU's cache, at the pool's level and with its generation odd
/// (`pool_cache_enter` to `pool_cache_leave`).
struct Entered {
    cpu: &'static CacheCpu,
    /// The generation it had.
    generation: u64,
    _s: SplGuard,
}

impl Drop for Entered {
    #[inline]
    fn drop(&mut self) {
        self.cpu
            .generation
            .store(self.generation.wrapping_add(2), Ordering::Relaxed);
    }
}

/// What the depot's lock guards.
struct Depot {
    /// `pr_cache_lists`' first list, 0 for none.
    first: usize,
    /// Its last.
    last: usize,
    /// `pr_cache_nout`: the CPUs' `nout`, as they were folded.
    nout: i64,
    /// `pr_cache_ngc`.
    ngc: u64,
}

/// A pool's caches (`pr_cache` and the `pr_cache_*` members).
pub(super) struct PoolCache {
    /// `pr_wchan`.
    wchan: &'static str,
    /// `pr_ipl`.
    ipl: i32,
    /// `pr_size`.
    #[cfg(feature = "diagnostic")]
    size: usize,
    /// `pr_cache`: each CPU's.
    cpus: &'static [&'static CacheCpu],
    /// `pr_cache_magic`.
    magic: [usize; 2],
    /// `pr_cache_items`: how long a full list is; the GC writes it.
    items: AtomicU32,
    /// `pr_cache_nitems`: the items on the depot, written under its lock.
    nitems: AtomicU32,
    /// `pr_cache_timestamp`: since when the depot has had a list, or when the GC last took one.
    timestamp: AtomicU64,
    /// `pr_cache_contention`: how many times the depot's lock was busy, written under it.
    contention: AtomicU32,
    /// `pr_cache_contention_prev`: what it was at the last GC, which alone writes it.
    contention_prev: AtomicU32,
    /// `pr_cache_lock` with `pr_cache_lists`.
    depot: Mutexed<Depot>,
}

/// `cpumem_pl`: the arrays of each CPU's records.
static PERCPUMEM: OnceStatic<PoolCore> = OnceStatic::new();

/// `pool_caches`: the records.
static PLCACHE: OnceStatic<PoolCore> = OnceStatic::new();

/// `percpu_init`: makes the pool "percpumem", whose items hold one pointer for each CPU found.
/// Called once by `main`, when the CPUs are attached and before the first
/// [`PoolCore::cache_init`]; a second call changes nothing.
pub fn percpu_init() {
    made(&PERCPUMEM, || {
        PoolCore::new(
            size_of::<&CacheCpu>() * ncpus(),
            0,
            IPL_NONE,
            PR_WAITOK,
            "percpumem",
            Some(mem_host().pool_pages(PoolPages::Single)),
        )
    });
}

/// The pool in `at`, made and registered at the first call.
fn made(at: &'static OnceStatic<PoolCore>, pool: impl FnOnce() -> PoolCore) -> &'static PoolCore {
    if at.get().is_none() && at.set(pool()).is_ok() {
        at.get().inspect(|p| p.register());
    }
    match at.get() {
        Some(p) => p,
        None => hal_panic(format_args!("pool_init: no pool")),
    }
}

/// `cpumem_get(&pool_caches)`: a record for each CPU found.
fn cpus(wchan: &str) -> &'static [&'static CacheCpu] {
    let Some(percpumem) = PERCPUMEM.get() else {
        hal_panic(format_args!("pool_cache_init: {wchan}: before percpu_init"))
    };
    let plcache = made(&PLCACHE, || {
        PoolCore::new(
            size_of::<CacheCpu>(),
            CACHELINESIZE,
            IPL_NONE,
            PR_WAITOK | PR_RWLOCK,
            "plcache",
            None,
        )
    });
    let n = ncpus();
    if n * size_of::<&CacheCpu>() > percpumem.size() {
        hal_panic(format_args!("pool_cache_init: {wchan}: a CPU came late"));
    }
    let get = |pool: &PoolCore| match pool.get(PR_WAITOK) {
        Some(item) => item,
        None => hal_panic(format_args!("pool_cache_init: {wchan}: no memory")),
    };
    let array = get(percpumem).cast::<&'static CacheCpu>();
    for i in 0..n {
        let cpu = get(plcache).cast::<CacheCpu>();
        // SAFETY: the two items are fresh from their pools, so nothing else names them: `cpu`
        // is a "plcache" item, as large and as aligned as a `CacheCpu`, and `array` a
        // "percpumem" one of `n` pointers, of which this writes the `i`th. Neither is ever
        // given back (a pool's caches are not freed: `## Deviations`), so the reference to
        // the record lives for ever; it is only shared from here on.
        unsafe {
            cpu.write(CacheCpu::new());
            array.add(i).write(cpu.as_ref());
        }
    }
    // SAFETY: the loop has just written the `n` pointers, `array` is theirs alone and is never
    // given back or written again.
    unsafe { core::slice::from_raw_parts(array.as_ptr(), n) }
}

impl PoolCache {
    /// `pool_cache_init`: empty caches for the pool `wchan`, whose items are `size` bytes.
    pub(super) fn new(wchan: &'static str, size: usize, ipl: i32) -> Self {
        // Must be able to use the pool items as cache list items.
        if size < size_of::<CacheItem>() {
            hal_panic(format_args!(
                "pool_cache_init: {wchan}: an item of {size} bytes holds no list"
            ));
        }
        Self {
            wchan,
            ipl,
            #[cfg(feature = "diagnostic")]
            size,
            cpus: cpus(wchan),
            magic: [random_word(), random_word()],
            items: AtomicU32::new(LIST_MIN),
            nitems: AtomicU32::new(0),
            timestamp: AtomicU64::new(mem_host().uptime_nsec()),
            contention: AtomicU32::new(0),
            contention_prev: AtomicU32::new(0),
            depot: Mutexed::new(
                ipl,
                Depot {
                    first: 0,
                    last: 0,
                    nout: 0,
                    ngc: 0,
                },
            ),
        }
    }

    /// `pool_cache_item_magic`: an item at `at` that is followed by `next`, sealed.
    #[inline]
    fn seal(&self, at: usize, next: usize, nitems: usize) {
        CacheItem::write(
            at,
            CacheItem {
                next,
                nitems,
                w: [self.magic[0] ^ at, self.magic[1] ^ next],
            },
        );
    }

    /// The item at `at`, its seal checked (`pool_cache_item_magic_check`).
    #[inline]
    fn open(&self, at: usize) -> CacheItem {
        let ci = CacheItem::read(at);
        self.check(at, 0, ci.w[0], self.magic[0] ^ at);
        self.check(at, 1, ci.w[1], self.magic[1] ^ ci.next);
        ci
    }

    /// `panic(9)` when the word `n` of the seal of the item at `at` is not `want`.
    #[inline]
    fn check(&self, at: usize, n: usize, word: usize, want: usize) {
        if word != want {
            self.modified(at, n, word, want);
        }
    }

    /// A free item that was written.
    #[cold]
    #[inline(never)]
    fn modified(&self, at: usize, n: usize, word: usize, want: usize) -> ! {
        hal_panic(format_args!(
            "pool_cache_item_magic_check: {} cpu free list modified: \
             item addr {at:#x}+{} {word:#x}!={want:#x}",
            self.wchan,
            core::mem::offset_of!(CacheItem, w) + n * size_of::<usize>(),
        ))
    }

    /// `poison_mem` of an item that comes in, under `pool_debug`: what its `ci_nitems` says.
    #[cfg(feature = "diagnostic")]
    fn fill(&self, at: usize) -> usize {
        if POOL_DEBUG.load(Ordering::Relaxed) == 0 || self.size <= size_of::<CacheItem>() {
            return 0;
        }
        poison::fill(at + size_of::<CacheItem>(), CacheItem::body(at, self.size));
        NITEMS_POISON
    }

    /// `poison_check` of an item that goes out, if it was filled: `panic(9)` when it was
    /// written since.
    #[cfg(feature = "diagnostic")]
    fn check_poison(&self, at: usize, ci: &CacheItem) {
        if POOL_DEBUG.load(Ordering::Relaxed) != 0
            && ci.nitems & NITEMS_POISON != 0
            && let Some(w) =
                poison::check(at + size_of::<CacheItem>(), CacheItem::body(at, self.size))
        {
            hal_panic(format_args!(
                "pool_cache_get: {} cpu free list modified: item addr {at:#x}+{} {:#x}!={:#x}",
                self.wchan,
                size_of::<CacheItem>() + w.offset,
                w.found,
                w.poison
            ));
        }
    }

    /// `pool_cache_enter`.
    #[inline]
    fn enter(&self) -> Entered {
        let s = splraise(self.ipl);
        let cpu = self.cpus[cpu_number()];
        let generation = cpu.generation.load(Ordering::Relaxed);
        if generation & 1 != 0 {
            hal_panic(format_args!("pool_cache_enter: {}: reentered", self.wchan));
        }
        cpu.generation.store(generation + 1, Ordering::Relaxed);
        Entered {
            cpu,
            generation,
            _s: s,
        }
    }

    /// `pool_list_enter`: the depot's lock, a busy one counted.
    fn depot(&self) -> MutexedGuard<'_, Depot> {
        self.depot.try_lock().unwrap_or_else(|| {
            let depot = self.depot.lock();
            let n = self.contention.load(Ordering::Relaxed);
            self.contention.store(n.wrapping_add(1), Ordering::Relaxed);
            depot
        })
    }

    /// Folds this CPU's `nout` into the pool's while the lock is held.
    fn fold(depot: &mut Depot, pc: &CacheCpu) {
        depot.nout += pc.nout.load(Ordering::Relaxed);
        pc.nout.store(0, Ordering::Relaxed);
    }

    /// The words of the first item, `at`, of a list on the depot that `list` follows.
    fn depot_words(&self, at: usize, ci: &CacheItem, list: usize) -> [usize; 2] {
        [self.magic[1] ^ list, self.magic[0] ^ at ^ ci.next ^ list]
    }

    /// `TAILQ_INSERT_TAIL(&pp->pr_cache_lists, ..)` of the CPU's list at `at`.
    fn push(&self, depot: &mut Depot, at: usize) {
        let ci = self.open(at);
        let w = self.depot_words(at, &ci, 0);
        CacheItem::write(at, CacheItem { w, ..ci });
        if depot.first == 0 {
            depot.first = at;
        } else {
            let last = CacheItem::read(depot.last);
            // As every link: checked before it is sealed again, or a word written over since
            // would come out good.
            let was = self.depot_words(depot.last, &last, 0);
            self.check(depot.last, 0, last.w[0], was[0]);
            self.check(depot.last, 1, last.w[1], was[1]);
            let w = self.depot_words(depot.last, &last, at);
            CacheItem::write(depot.last, CacheItem { w, ..last });
        }
        depot.last = at;
        let n = self.nitems.load(Ordering::Relaxed);
        self.nitems
            .store(n.wrapping_add(ci.len() as u32), Ordering::Relaxed);
    }

    /// The depot's first list, off it and sealed as a CPU's.
    fn pop(&self, depot: &mut Depot) -> Option<usize> {
        let at = depot.first;
        if at == 0 {
            return None;
        }
        let ci = CacheItem::read(at);
        let list = ci.w[0] ^ self.magic[1];
        self.check(at, 1, ci.w[1], self.depot_words(at, &ci, list)[1]);
        depot.first = list;
        let n = self.nitems.load(Ordering::Relaxed);
        self.nitems
            .store(n.wrapping_sub(ci.len() as u32), Ordering::Relaxed);
        self.seal(at, ci.next, ci.nitems);
        Some(at)
    }

    /// `pool_cache_list_alloc`: a list from the depot for the running CPU.
    #[cold]
    #[inline(never)]
    fn list_alloc(&self, pc: &CacheCpu) -> Option<usize> {
        let mut depot = self.depot();
        let list = self.pop(&mut depot);
        count(if list.is_some() {
            &pc.nlget
        } else {
            &pc.nlfail
        });
        Self::fold(&mut depot, pc);
        list
    }

    /// `pool_cache_list_free`: the running CPU's list at `at` goes to the depot.
    #[cold]
    #[inline(never)]
    fn list_free(&self, pc: &CacheCpu, at: usize) {
        let mut depot = self.depot();
        if depot.first == 0 {
            self.timestamp
                .store(mem_host().uptime_nsec(), Ordering::Relaxed);
        }
        self.push(&mut depot, at);
        count(&pc.nlput);
        Self::fold(&mut depot, pc);
    }

    /// `pool_cache_get`: an item from the running CPU's lists or a list of the depot.
    #[inline]
    pub(super) fn get(&self) -> Option<NonNull<u8>> {
        let entered = self.enter();
        let pc = entered.cpu;

        let mut at = pc.actv.load(Ordering::Relaxed);
        if at == 0 {
            at = pc.prev.load(Ordering::Relaxed);
            if at != 0 {
                pc.prev.store(0, Ordering::Relaxed);
            } else if let Some(list) = self.list_alloc(pc) {
                at = list;
            } else {
                count(&pc.nfail);
                return None;
            }
        }

        let ci = self.open(at);
        #[cfg(feature = "diagnostic")]
        self.check_poison(at, &ci);
        pc.actv.store(ci.next, Ordering::Relaxed);
        pc.nactv.store(ci.len().wrapping_sub(1), Ordering::Relaxed);
        count(&pc.nget);
        pc.out(1);
        NonNull::new(ptr::with_exposed_provenance_mut(at))
    }

    /// `pool_cache_put`: `item`, whose one handle the caller had, is the running CPU's next.
    #[inline]
    pub(super) fn put(&self, item: NonNull<u8>) {
        let at = item.as_ptr().addr();
        #[cfg(feature = "diagnostic")]
        let flag = self.fill(at);
        #[cfg(not(feature = "diagnostic"))]
        let flag = 0;

        let entered = self.enter();
        let pc = entered.cpu;

        let mut nitems = pc.nactv.load(Ordering::Relaxed);
        let mut actv = pc.actv.load(Ordering::Relaxed);
        if nitems >= self.items.load(Ordering::Relaxed) as usize {
            let prev = pc.prev.load(Ordering::Relaxed);
            if prev != 0 {
                self.list_free(pc, prev);
            }
            pc.prev.store(actv, Ordering::Relaxed);
            actv = 0;
            nitems = 0;
        }

        self.seal(at, actv, (nitems + 1) | flag);
        pc.actv.store(at, Ordering::Relaxed);
        pc.nactv.store(nitems + 1, Ordering::Relaxed);
        count(&pc.nput);
        pc.out(-1);
    }

    /// The items of `list`, each off it, and the caller's, when it is returned.
    pub(super) fn items_of(&self, mut list: CacheList) -> impl Iterator<Item = usize> + '_ {
        core::iter::from_fn(move || list.pop(self))
    }

    /// The running CPU's two lists, which it has no more.
    pub(super) fn take_cpu(&self) -> [Option<CacheList>; 2] {
        let entered = self.enter();
        let pc = entered.cpu;
        pc.nactv.store(0, Ordering::Relaxed);
        [&pc.actv, &pc.prev].map(|list| {
            let at = list.load(Ordering::Relaxed);
            list.store(0, Ordering::Relaxed);
            (at != 0).then_some(CacheList(at))
        })
    }

    /// The depot's first list, off it.
    pub(super) fn take_list(&self) -> Option<CacheList> {
        self.pop(&mut self.depot.lock()).map(CacheList)
    }

    /// `pool_cache_gc`: the depot's first list when the depot has been idle for `POOL_WAIT_GC`
    /// and nobody is at it, for the caller to give back to the pages; and the length of the
    /// lists, longer after contention and shorter without.
    pub(super) fn gc(&self) -> Option<CacheList> {
        let mut list = None;
        let now = mem_host().uptime_nsec();
        if now.wrapping_sub(self.timestamp.load(Ordering::Relaxed)) > POOL_WAIT_GC
            && self.nitems.load(Ordering::Relaxed) != 0
            && let Some(mut depot) = self.depot.try_lock()
        {
            list = self.pop(&mut depot).map(CacheList);
            if list.is_some() {
                self.timestamp.store(now, Ordering::Relaxed);
                depot.ngc += 1;
            }
        }

        // If there is a lot of contention for the depot, longer lists reach it less.
        let contention = self.contention.load(Ordering::Relaxed);
        let delta = contention.wrapping_sub(self.contention_prev.load(Ordering::Relaxed));
        let items = self.items.load(Ordering::Relaxed);
        if delta > 8 {
            if self.cpus.len() * (LIST_MIN * 2) as usize
                <= self.nitems.load(Ordering::Relaxed) as usize
            {
                self.items.store(items + LIST_INC, Ordering::Relaxed);
            }
        } else if delta == 0 && items > LIST_MIN {
            self.items.store(items - LIST_DEC, Ordering::Relaxed);
        }
        self.contention_prev.store(contention, Ordering::Relaxed);
        list
    }

    /// `pool_cache_pool_info`: adds what the caches served to the pool's counts.
    pub(super) fn pool_info(&self, pi: &mut KinfoPool) {
        // Once without the lock, so that a reader can yield.
        for pc in self.cpus {
            let (nget, nput) = pc.stable(|| {
                (
                    pc.nget.load(Ordering::Relaxed),
                    pc.nput.load(Ordering::Relaxed),
                )
            });
            pi.pr_nget += nget;
            pi.pr_nput += nput;
        }
        // And once with it, for consistent values of nout.
        let depot = self.depot.lock();
        let nout = self
            .cpus
            .iter()
            .fold(depot.nout, |n, pc| n + pc.nout.load(Ordering::Relaxed));
        pi.pr_nout = pi.pr_nout.wrapping_add(nout as u32);
    }

    /// `pool_cache_info`.
    pub(super) fn info(&self) -> KinfoPoolCache {
        let depot = self.depot.lock();
        KinfoPoolCache {
            pr_ngc: depot.ngc,
            pr_len: self.items.load(Ordering::Relaxed),
            pr_nitems: self.nitems.load(Ordering::Relaxed),
            pr_contention: self.contention.load(Ordering::Relaxed),
            _pad0: 0,
        }
    }

    /// `pool_cache_cpus_info`.
    pub(super) fn cpus_info(&self, out: &mut [KinfoPoolCacheCpu]) {
        for ((i, pc), out) in self.cpus.iter().enumerate().zip(out) {
            *out = pc.stable(|| KinfoPoolCacheCpu {
                pr_cpu: i as u32,
                _pad0: 0,
                pr_nget: pc.nget.load(Ordering::Relaxed),
                pr_nfail: pc.nfail.load(Ordering::Relaxed),
                pr_nput: pc.nput.load(Ordering::Relaxed),
                pr_nlget: pc.nlget.load(Ordering::Relaxed),
                pr_nlfail: pc.nlfail.load(Ordering::Relaxed),
                pr_nlput: pc.nlput.load(Ordering::Relaxed),
            });
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::vec::Vec;
    use std::{assert, assert_eq};

    use super::*;
    use crate::mem::pool::PR_NOWAIT;
    use crate::mem::poolcore;
    #[cfg(feature = "diagnostic")]
    use crate::mem::poolcore::tests::debug;
    use crate::mem::poolcore::tests::pool;
    use crate::testutil::clock_advance;

    const SEC: u64 = 1_000_000_000;

    /// A pool of `size` bytes an item with caches.
    fn cached(size: usize) -> &'static PoolCore {
        let (p, _) = pool(size, 0, 1000);
        percpu_init();
        p.cache_init();
        p
    }

    /// `n` items, each filled by its holder.
    fn take(p: &PoolCore, n: usize) -> Vec<NonNull<u8>> {
        (0..n)
            .map(|_| {
                let v = p.get(PR_NOWAIT).expect("an item");
                // SAFETY: the item is this test's, `size` bytes long.
                unsafe { v.as_ptr().write_bytes(0xa5, p.size()) };
                v
            })
            .collect()
    }

    fn give(p: &PoolCore, items: Vec<NonNull<u8>>) {
        for v in items {
            p.put(v);
        }
    }

    /// This CPU's entry of `kern.pool.cache_cpus`.
    fn mine(c: &PoolCache) -> KinfoPoolCacheCpu {
        let mut all = std::vec![KinfoPoolCacheCpu::default(); ncpus()];
        c.cpus_info(&mut all);
        assert!(all.iter().enumerate().all(|(i, c)| c.pr_cpu == i as u32));
        all[cpu_number()]
    }

    #[test]
    fn a_get_takes_the_last_put_and_leaves_the_pool_alone() {
        let p = cached(48);
        let c = p.cache().expect("its caches");
        let items = take(p, 3);
        let last = items[2];
        // Nothing was cached: three gets went on to the pool.
        assert_eq!((mine(c).pr_nfail, mine(c).pr_nlfail), (3, 3));
        give(p, items);
        assert_eq!(p.get(PR_NOWAIT), Some(last));
        let (i, m) = (p.info(), mine(c));
        assert_eq!((m.pr_nget, m.pr_nput), (1, 3));
        assert_eq!((i.pr_nget, i.pr_nput, i.pr_nout, p.nout()), (4, 3, 1, 1));
        // The page still counts the cached ones as out.
        assert_eq!((i.pr_nidle, i.pr_npages), (0, 1));
        p.put(last);
        p.destroy_unlisted();
    }

    #[test]
    fn full_lists_go_to_the_depot_and_come_back() {
        let p = cached(48);
        let c = p.cache().expect("its caches");
        let items = take(p, 30);
        give(p, items);
        // 8 on the previous list, 6 on the active one, two lists of 8 on the depot.
        assert_eq!(c.info().pr_nitems, 16);
        assert_eq!(mine(c).pr_nlput, 2);
        let items = take(p, 30);
        let all: std::collections::BTreeSet<_> = items.iter().map(|v| v.as_ptr().addr()).collect();
        assert_eq!(all.len(), 30, "an item was given twice");
        let m = mine(c);
        assert_eq!((m.pr_nget, m.pr_nlget, c.info().pr_nitems), (30, 2, 0));
        assert_eq!(p.info().pr_nout, 30);
        give(p, items);
        p.destroy_unlisted();
    }

    #[test]
    fn the_gc_gives_one_idle_list_back_at_a_time() {
        let p = cached(48);
        let c = p.cache().expect("its caches");
        give(p, take(p, 40));
        assert_eq!((c.info().pr_nitems, p.nout()), (24, 0));
        p.gc();
        clock_advance(8 * SEC);
        p.gc();
        assert_eq!(
            c.info().pr_ngc,
            0,
            "eight seconds are not more than eight seconds"
        );
        clock_advance(1);
        p.gc();
        p.gc();
        assert_eq!((c.info().pr_nitems, c.info().pr_ngc), (16, 1));
        for _ in 0..3 {
            clock_advance(8 * SEC + 1);
            p.gc();
        }
        assert_eq!((c.info().pr_nitems, c.info().pr_ngc), (0, 3));
        let i = p.info();
        assert_eq!((i.pr_nout, i.pr_nget, i.pr_nput), (0, 40, 40));

        // What the GC gave back does not count against the limit (OPENBSD_BUGS 1110).
        assert_eq!(p.set_hardlimit(16), Ok(()));
        let items = take(p, 16);
        assert_eq!(p.get(PR_NOWAIT), None);
        give(p, items);
        p.destroy_unlisted();
    }

    #[test]
    fn the_gc_frees_one_page_idle_for_eight_seconds() {
        let (p, src) = pool(48, 0, 1000);
        give(p, take(p, 200));
        clock_advance(8 * SEC);
        p.gc();
        assert_eq!(p.npages(), 3);
        clock_advance(1);
        p.gc();
        assert_eq!(p.npages(), 2);
        p.set_lowat(100);
        p.gc();
        assert_eq!(p.npages(), 2, "the low water is kept");
        assert_eq!(src.out.load(Ordering::Relaxed), 2 * 4096);
    }

    #[test]
    fn the_sweep_reaches_every_listed_pool() {
        let p = cached(56);
        p.register();
        let c = p.cache().expect("its caches");
        give(p, take(p, 40));
        clock_advance(8 * SEC + 1);
        poolcore::gc_sweep();
        assert_eq!(c.info().pr_ngc, 1);
        assert_eq!(poolcore::cache_info(p.serial()), Some(Some(c.info())));
        assert_eq!(poolcore::cache_info(0), None);
        let mut out = [KinfoPoolCacheCpu::default(); 2];
        assert_eq!(poolcore::cache_cpus(p.serial(), &mut out), Some(Some(())));
        assert_eq!(out[1].pr_cpu, 1);
        assert_eq!(poolcore::name(percpu_serial(&PLCACHE)), Some("plcache"));
        assert_eq!(poolcore::name(percpu_serial(&PERCPUMEM)), Some("percpumem"));
        p.destroy();
    }

    fn percpu_serial(p: &OnceStatic<PoolCore>) -> u32 {
        p.get().expect("a pool").serial()
    }

    #[test]
    fn the_records_come_from_the_c_s_two_pools() {
        let p = cached(48);
        let plcache = PLCACHE.get().expect("plcache").info();
        assert_eq!((plcache.pr_size, plcache.pr_pgsize), (128, 4096));
        assert!(plcache.pr_nout as usize >= ncpus());
        let percpumem = PERCPUMEM.get().expect("percpumem").info();
        assert_eq!(percpumem.pr_size as usize, 8 * ncpus());
        p.destroy_unlisted();
    }

    #[test]
    fn contention_makes_the_lists_longer_and_peace_shorter() {
        let p = cached(48);
        let c = p.cache().expect("its caches");
        // A depot as full as the C asks before it lets the lists grow.
        let n = ncpus() * 16 + 16;
        give(p, take(p, n));
        c.contention.store(8, Ordering::Relaxed);
        c.gc();
        assert_eq!(c.info().pr_len, 8, "eight times is not contention");
        c.contention.store(17, Ordering::Relaxed);
        c.gc();
        assert_eq!(c.info().pr_len, 16);
        c.gc();
        assert_eq!(c.info().pr_len, 15);
        for _ in 0..20 {
            c.gc();
        }
        assert_eq!(c.info().pr_len, 8);
        p.destroy_unlisted();
    }

    #[test]
    fn a_put_with_somebody_waiting_goes_past_the_cache() {
        let p = cached(48);
        assert_eq!(p.set_hardlimit(1), Ok(()));
        let v = take(p, 1)[0];
        std::thread::scope(|s| {
            let t = s.spawn(|| {
                let v = p.get(PR_WAITOK).expect("an item");
                p.put(v);
                // The item is in this thread's cache: it puts it back before it goes.
                p.cache_flush();
            });
            while p.waiting() == 0 {
                std::thread::yield_now();
            }
            p.put(v);
            t.join().expect("the waiter");
        });
        assert_eq!(p.nout(), 0);
        p.destroy_unlisted();
    }

    #[test]
    fn cpus_share_a_cached_pool_without_sharing_an_item() {
        let p = cached(64);
        std::thread::scope(|s| {
            for t in 0..4u8 {
                s.spawn(move || {
                    for round in 0..500 {
                        let items: Vec<_> = (0..1 + round % 60)
                            .map(|_| p.get(PR_NOWAIT).expect("an item"))
                            .collect();
                        for v in &items {
                            // SAFETY: the item is this thread's.
                            unsafe { v.as_ptr().write_bytes(t, 64) };
                        }
                        for v in items {
                            // SAFETY: as above.
                            let b = unsafe { core::slice::from_raw_parts(v.as_ptr(), 64) };
                            assert!(b.iter().all(|b| *b == t));
                            p.put(v);
                        }
                    }
                    p.cache_flush();
                });
            }
        });
        let i = p.info();
        assert_eq!((i.pr_nout, i.pr_nget), (0, i.pr_nput));
        p.destroy_unlisted();
    }

    #[test]
    #[should_panic(expected = "pool_destroy: pool busy: still out: ")]
    fn a_pool_with_a_cache_not_flushed_is_not_destroyed() {
        let p = cached(48);
        std::thread::scope(|s| {
            s.spawn(|| give(p, take(p, 1)));
        });
        p.destroy_unlisted();
    }

    #[test]
    #[should_panic(expected = "test cpu free list modified: item addr 0x")]
    fn a_write_after_the_put_is_seen_by_the_next_get() {
        let p = cached(48);
        let v = take(p, 1)[0];
        p.put(v);
        // SAFETY: the page is still the pool's memory; the write is the bug under test.
        unsafe { v.cast::<usize>().write(0x4141_4141) };
        let _ = p.get(PR_NOWAIT);
    }

    #[test]
    #[should_panic(expected = "test cpu free list modified: item addr 0x")]
    fn a_link_written_over_on_the_depot_is_not_followed() {
        let p = cached(48);
        let items = take(p, 24);
        let first = items[7];
        give(p, items);
        // The eighth put is the head of the first list the depot got.
        // SAFETY: as above.
        unsafe { v_word(first, 2).write(0x4141_4141) };
        let _ = take(p, 24);
    }

    /// The last list of the depot is sealed again when another comes after it: not before what
    /// it says is found to be its own.
    #[test]
    #[should_panic(expected = "test cpu free list modified: item addr 0x")]
    fn a_link_written_over_on_the_depot_is_not_sealed_again() {
        let p = cached(48);
        let items = take(p, 25);
        let (first, other) = (items[7], items[20]);
        for &v in &items[..24] {
            p.put(v);
        }
        let c = p.cache().expect("its caches");
        // The active and the previous list are full and one is on the depot: the next put sends
        // it a second.
        assert_eq!(c.info().pr_nitems, 8);
        // SAFETY: as above.
        unsafe { v_word(first, 0).write(other.as_ptr().addr()) };
        p.put(items[24]);
    }

    fn v_word(v: NonNull<u8>, n: usize) -> *mut usize {
        v.as_ptr().cast::<usize>().wrapping_add(n)
    }

    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "pool_cache_get: test cpu free list modified: item addr 0x")]
    fn a_write_inside_a_cached_item_is_seen_by_the_next_get() {
        let _debug = debug(1);
        let p = cached(48);
        let v = p.get(PR_NOWAIT).expect("an item");
        p.put(v);
        // SAFETY: the page is still the pool's memory; the write is the bug under test.
        unsafe { v_word(v, 4).write(7) };
        let _ = p.get(PR_NOWAIT);
    }

    /// The flag of a filled item is no part of the counts a list carries.
    #[cfg(feature = "diagnostic")]
    #[test]
    fn a_filled_item_counts_as_any_other() {
        let _debug = debug(1);
        let p = cached(48);
        let c = p.cache().expect("its caches");
        let v: Vec<_> = (0..40)
            .map(|_| p.get(PR_NOWAIT).expect("an item"))
            .collect();
        for &v in &v {
            p.put(v);
        }
        assert_eq!(c.info().pr_nitems, 24);
        for _ in &v {
            assert!(p.get(PR_NOWAIT).is_some());
        }
        assert_eq!(c.info().pr_nitems, 0);
    }

    #[test]
    #[should_panic(expected = "pool_cache_enter: test: reentered")]
    fn a_get_inside_another_is_refused() {
        let p = cached(48);
        let _inside = p.cache().expect("its caches").enter();
        let _ = p.get(PR_NOWAIT);
    }

    #[test]
    #[should_panic(expected = "pool_cache_init: test: an item of 24 bytes holds no list")]
    fn an_item_too_small_for_a_list_is_refused() {
        cached(24);
    }

    #[test]
    #[should_panic(expected = "pool_cache_init: test: PR_RWLOCK")]
    fn a_pool_that_sleeps_has_no_caches() {
        let (p, _) = pool(48, PR_WAITOK | PR_RWLOCK, 1);
        p.cache_init();
    }
}
/* </TESTS> */

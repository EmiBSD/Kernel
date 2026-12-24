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
 * Copyright (c) 1997, 1998, 1999, 2000 The NetBSD Foundation, Inc.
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
/* </LICENSES> */

/* <CODE> */
//! `<sys/pool.h>`: the pool(9) resource allocator's types.
//!
//! Upstream: sys/sys/pool.h @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M3 ports `struct pool`, `struct pool_allocator`,
//! `struct pool_request`, the `PR_*` flags and the `POOL_ALLOC_*` encoding; `struct
//! kinfo_pool` (diagnostic tools, stage 2). M11a adds the per-CPU cache fields of `struct
//! pool`, `struct kinfo_pool_cache` and `struct kinfo_pool_cache_cpu`, `pr_refcnt`, and makes
//! `union pool_lock` the real mutex or rwlock.
//!
//! ## Deviations
//! - `union pool_lock` is [`PoolLock`], a structure holding both the mutex and the rwlock;
//!   the pool's lock operations (`pr_lock_ops`, chosen by `PR_RWLOCK`) use one of them.
//! - `pr_wchan` is a `&'static str`; `pr_alloc` and `pr_crange` are references, `None` before
//!   `pool_init`. `pr_cache` is the `cpumem` slot array as an atomic pointer (null: no cache),
//!   read without the lock by every `pool_get`/`pool_put` as the C reads it.
//! - The cache's counters that the C reads or writes without `pr_cache_lock`
//!   (`pr_cache_items`, `pr_cache_contention`, `pr_cache_timestamp`) are relaxed atomics.

use core::cell::Cell;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64};

use crate::kern::subr_pool::{CiList, PhEntry, Phtree, PoolLockOps, PoolPageHeader};
use crate::machine::intr::IPL_NONE;
use crate::queue_adapter;
use crate::sys::mutex::Mutex;
use crate::sys::param::PAGE_SIZE;
use crate::sys::percpu::Cpumem;
use crate::sys::queue::{SimpleqEntry, TailqEntry, TailqHead};
use crate::sys::refcnt::Refcnt;
use crate::sys::rwlock::Rwlock;
use crate::sys::tree::RbtHead;
use kernel::vm::km::KmemPaMode;

// The `kern.pool` names and records, the header's part outside `_KERNEL`, are
// `sysdefs::base::pool`'s (N9.0.1).
pub use sysdefs::base::pool::{
    KERN_POOL_CACHE, KERN_POOL_CACHE_CPUS, KERN_POOL_NAME, KERN_POOL_NPOOLS, KERN_POOL_POOL,
    KinfoPool, KinfoPoolCache, KinfoPoolCacheCpu,
};

/// `pa_alloc`: gives `pr_pgsize` bytes for the pool; `slowdown` is set when the caller should
/// yield.
pub type PoolAllocFn = fn(&Pool, i32, &mut i32) -> Option<NonNull<u8>>;
/// `pa_free`: takes a page back.
pub type PoolFreeFn = fn(&Pool, NonNull<u8>);

/// `struct pool_allocator`: a backend allocator.
pub struct PoolAllocator {
    /// Allocates a page.
    pub pa_alloc: PoolAllocFn,
    /// Frees a page.
    pub pa_free: PoolFreeFn,
    /// The sizes of pages the allocator provides, and whether they are aligned (see below).
    pub pa_pagesz: usize,
}

// The pa_pagesz member encodes the sizes of pages that can be provided by the allocator, and
// whether the allocations can be aligned to their size.
//
// Page sizes can only be powers of two. Each available page size is represented by its value
// set as a bit. e.g., to indicate that an allocator can provide 16k and 32k pages you
// initialise pa_pagesz to (32768 | 16384).
//
// If the allocator can provide aligned pages the low bit in pa_pagesz is set. The
// POOL_ALLOC_ALIGNED macro is provided as a convenience.
//
// If pa_pagesz is unset (i.e. 0), POOL_ALLOC_DEFAULT will be used instead.

/// `POOL_ALLOC_ALIGNED`.
pub const POOL_ALLOC_ALIGNED: usize = 1;

/// `POOL_ALLOC_SIZE(_sz, _a)`.
pub const fn pool_alloc_size(sz: usize, a: usize) -> usize {
    sz | a
}

/// `POOL_ALLOC_SIZES(_min, _max, _a)`.
pub const fn pool_alloc_sizes(min: usize, max: usize, a: usize) -> usize {
    max | ((max - 1) & !(min - 1)) | a
}

/// `POOL_ALLOC_DEFAULT`.
pub const POOL_ALLOC_DEFAULT: usize = pool_alloc_size(PAGE_SIZE, POOL_ALLOC_ALIGNED);

/// `union pool_lock`: the pool's mutex or rwlock (see the module's deviations).
pub struct PoolLock {
    /// `prl_mtx`: the lock of a pool without `PR_RWLOCK`.
    pub prl_mtx: Mutex,
    /// `prl_rwlock`: the lock of a `PR_RWLOCK` pool.
    pub prl_rwlock: Rwlock,
}

impl PoolLock {
    /// A lock before `pl_init`.
    pub const fn new() -> Self {
        Self {
            prl_mtx: Mutex::new(IPL_NONE),
            prl_rwlock: Rwlock::new("pool"),
        }
    }
}

impl Default for PoolLock {
    fn default() -> Self {
        Self::new()
    }
}

/// `PR_WAITOK`: `M_WAITOK`.
pub const PR_WAITOK: i32 = 0x0001;
/// `PR_NOWAIT`: `M_NOWAIT`.
pub const PR_NOWAIT: i32 = 0x0002;
/// `PR_LIMITFAIL`: `M_CANFAIL`.
pub const PR_LIMITFAIL: i32 = 0x0004;
/// `PR_ZERO`: `M_ZERO`.
pub const PR_ZERO: i32 = 0x0008;
/// `PR_RWLOCK`: the pool is guarded by an rwlock.
pub const PR_RWLOCK: i32 = 0x0010;
/// `PR_WANTED`.
pub const PR_WANTED: i32 = 0x0100;

queue_adapter!(
    /// `SIMPLEQ_ENTRY(pool) pr_poollist`: the list of all pools.
    pub PoolList: Pool, pr_poollist => SimpleqEntry<Pool>
);

queue_adapter!(
    /// `TAILQ_HEAD(pool_requests, pool_request)`.
    pub PrEntry: PoolRequest, pr_entry => TailqEntry<PoolRequest>
);

/// `struct pool`.
pub struct Pool {
    /// `pr_refcnt`: held by `sysctl_dopool` while it reports the pool.
    pub pr_refcnt: Refcnt,
    /// The pool's lock.
    pub pr_lock: PoolLock,
    /// The lock's operations (mutex or rwlock).
    pub pr_lock_ops: Cell<Option<&'static PoolLockOps>>,
    /// The list of all pools.
    pub pr_poollist: SimpleqEntry<Pool>,
    /// Empty pages.
    pub pr_emptypages: TailqHead<PhEntry>,
    /// Full pages.
    pub pr_fullpages: TailqHead<PhEntry>,
    /// Partially-allocated pages.
    pub pr_partpages: TailqHead<PhEntry>,
    /// The page items are taken from.
    pub pr_curpage: Cell<*const PoolPageHeader>,
    /// Size of item.
    pub pr_size: Cell<u32>,
    /// Minimum # of items to keep.
    pub pr_minitems: Cell<u32>,
    /// Same in page units.
    pub pr_minpages: Cell<u32>,
    /// Maximum # of idle pages to keep.
    pub pr_maxpages: Cell<u32>,
    /// # of pages allocated.
    pub pr_npages: Cell<u32>,
    /// # items that fit in a page.
    pub pr_itemsperpage: Cell<u32>,
    /// Unused space in a page.
    pub pr_slack: Cell<u32>,
    /// Number of available items in pool.
    pub pr_nitems: Cell<u32>,
    /// # items currently allocated.
    pub pr_nout: Cell<u32>,
    /// Hard limit to number of allocated items.
    pub pr_hardlimit: Cell<u32>,
    /// Unique serial number of the pool.
    pub pr_serial: Cell<u32>,
    /// Size of a "page".
    pub pr_pgsize: Cell<u32>,
    /// Mask with an item to get a page.
    pub pr_pgmask: Cell<usize>,
    /// Backend allocator.
    pub pr_alloc: Cell<Option<&'static PoolAllocator>>,
    /// The kernel's page source of a pool made by `hal::mem::pool::PoolBackend::create_with`
    /// (N6.0), which `pr_alloc`'s `POOL_ALLOCATOR_SOURCE` asks; `None` otherwise.
    pub pr_source: Cell<Option<&'static dyn hal::mem::pool::PageSource>>,
    /// tsleep(9) identifier.
    pub pr_wchan: Cell<&'static str>,
    /// `PR_*`.
    pub pr_flags: Cell<i32>,
    /// The IPL the pool is used at.
    pub pr_ipl: Cell<i32>,
    /// Off-page page headers, by page address.
    pub pr_phtree: RbtHead<Phtree>,
    /// `pr_cache`: the per-CPU caches (`struct pool_cache` per CPU), null without one.
    pub pr_cache: AtomicPtr<Cpumem>,
    /// `pr_cache_magic`: the cookies a cached item's list link is XORed with.
    pub pr_cache_magic: [Cell<usize>; 2],
    /// `pr_cache_lock`: guards the idle item lists.
    pub pr_cache_lock: PoolLock,
    /// `pr_cache_lists`: list of idle item lists.
    pub pr_cache_lists: TailqHead<CiList>,
    /// `pr_cache_nitems`: # of idle items.
    pub pr_cache_nitems: Cell<u32>,
    /// `pr_cache_items`: target list length.
    pub pr_cache_items: AtomicU32,
    /// `pr_cache_contention`: # of times the list lock was busy.
    pub pr_cache_contention: AtomicU32,
    /// `pr_cache_contention_prev`: its value at the last gc.
    pub pr_cache_contention_prev: Cell<u32>,
    /// `pr_cache_timestamp`: time idle list was empty.
    pub pr_cache_timestamp: AtomicU64,
    /// `pr_cache_ngc`: # of times the gc released a list.
    pub pr_cache_ngc: Cell<u64>,
    /// `pr_cache_nout`: the items the CPUs' caches folded in.
    pub pr_cache_nout: Cell<i32>,
    /// Item alignment.
    pub pr_align: Cell<u32>,
    /// Cache coloring.
    pub pr_maxcolors: Cell<u32>,
    /// Offset in page of page header.
    pub pr_phoffset: Cell<i32>,
    // pool item requests queue
    /// The requests queue's lock.
    pub pr_requests_lock: PoolLock,
    /// The requests queue.
    pub pr_requests: TailqHead<PrEntry>,
    /// A request run is in progress.
    pub pr_requesting: Cell<u32>,
    // Instrumentation
    /// # of successful requests.
    pub pr_nget: Cell<u64>,
    /// # of unsuccessful requests.
    pub pr_nfail: Cell<u64>,
    /// # of releases.
    pub pr_nput: Cell<u64>,
    /// # of pages allocated.
    pub pr_npagealloc: Cell<u64>,
    /// # of pages released.
    pub pr_npagefree: Cell<u64>,
    /// Max # of pages in pool.
    pub pr_hiwat: Cell<u32>,
    /// # of idle pages.
    pub pr_nidle: Cell<u64>,
    /// Physical memory configuration.
    pub pr_crange: Cell<Option<&'static KmemPaMode>>,
}

// SAFETY: the page fields and counters are guarded by `pr_lock`, the request queue by
// `pr_requests_lock`, the idle cache lists by `pr_cache_lock` (all real locks, M11a); the
// fields read without a lock are atomics or, as in the C, written once at `pool_init`.
unsafe impl Sync for Pool {}

impl Pool {
    /// A pool before `pool_init` (the C's zeroed `struct pool`).
    pub const fn new() -> Self {
        Self {
            pr_refcnt: Refcnt::new(),
            pr_lock: PoolLock::new(),
            pr_lock_ops: Cell::new(None),
            pr_poollist: SimpleqEntry::new(),
            pr_emptypages: TailqHead::new(),
            pr_fullpages: TailqHead::new(),
            pr_partpages: TailqHead::new(),
            pr_curpage: Cell::new(ptr::null()),
            pr_size: Cell::new(0),
            pr_minitems: Cell::new(0),
            pr_minpages: Cell::new(0),
            pr_maxpages: Cell::new(0),
            pr_npages: Cell::new(0),
            pr_itemsperpage: Cell::new(0),
            pr_slack: Cell::new(0),
            pr_nitems: Cell::new(0),
            pr_nout: Cell::new(0),
            pr_hardlimit: Cell::new(0),
            pr_serial: Cell::new(0),
            pr_pgsize: Cell::new(0),
            pr_pgmask: Cell::new(0),
            pr_alloc: Cell::new(None),
            pr_source: Cell::new(None),
            pr_wchan: Cell::new(""),
            pr_flags: Cell::new(0),
            pr_ipl: Cell::new(0),
            pr_phtree: RbtHead::new(),
            pr_cache: AtomicPtr::new(ptr::null_mut()),
            pr_cache_magic: [Cell::new(0), Cell::new(0)],
            pr_cache_lock: PoolLock::new(),
            pr_cache_lists: TailqHead::new(),
            pr_cache_nitems: Cell::new(0),
            pr_cache_items: AtomicU32::new(0),
            pr_cache_contention: AtomicU32::new(0),
            pr_cache_contention_prev: Cell::new(0),
            pr_cache_timestamp: AtomicU64::new(0),
            pr_cache_ngc: Cell::new(0),
            pr_cache_nout: Cell::new(0),
            pr_align: Cell::new(0),
            pr_maxcolors: Cell::new(0),
            pr_phoffset: Cell::new(0),
            pr_requests_lock: PoolLock::new(),
            pr_requests: TailqHead::new(),
            pr_requesting: Cell::new(0),
            pr_nget: Cell::new(0),
            pr_nfail: Cell::new(0),
            pr_nput: Cell::new(0),
            pr_npagealloc: Cell::new(0),
            pr_npagefree: Cell::new(0),
            pr_hiwat: Cell::new(0),
            pr_nidle: Cell::new(0),
            pr_crange: Cell::new(None),
        }
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

/// `pr_handler`: called with the pool, the request's cookie and the item.
pub type PoolRequestHandler = fn(&Pool, *mut (), NonNull<u8>);

/// `struct pool_request`: a deferred item request, served when memory frees up.
pub struct PoolRequest {
    /// The requests queue entry.
    pub pr_entry: TailqEntry<PoolRequest>,
    /// Called with the item.
    pub pr_handler: PoolRequestHandler,
    /// Passed to the handler.
    pub pr_cookie: *mut (),
    /// The item, once served.
    pub pr_item: Cell<Option<NonNull<u8>>>,
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::sysctl::SysctlPlain;

    #[test]
    fn allocator_size_encoding() {
        assert_eq!(pool_alloc_size(4096, POOL_ALLOC_ALIGNED), 4097);
        let sizes = pool_alloc_sizes(4096, 1 << 31, POOL_ALLOC_ALIGNED);
        for shift in 12..=31 {
            assert!(sizes & (1 << shift) != 0, "{shift}");
        }
        assert!(sizes & (1 << 11) == 0);
        assert!(sizes & POOL_ALLOC_ALIGNED != 0);
        assert_eq!(POOL_ALLOC_DEFAULT, PAGE_SIZE | 1);
    }

    #[test]
    fn kinfo_pool_layout() {
        let pi = KinfoPool {
            pr_size: 1,
            pr_nitems: 9,
            pr_nget: 10,
            pr_npagefree: 14,
            pr_hiwat: 15,
            pr_nidle: 16,
            ..KinfoPool::default()
        };
        let b = pi.as_bytes();
        let word = |o: usize| u64::from_ne_bytes(b[o..o + 8].try_into().expect("8 bytes"));
        assert_eq!(u32::from_ne_bytes(b[0..4].try_into().expect("4")), 1);
        assert_eq!(u32::from_ne_bytes(b[32..36].try_into().expect("4")), 9);
        assert_eq!(&b[36..40], &[0; 4], "padding");
        assert_eq!((word(40), word(72)), (10, 14));
        assert_eq!(u32::from_ne_bytes(b[80..84].try_into().expect("4")), 15);
        assert_eq!(word(88), 16);
    }

    #[test]
    fn kinfo_pool_cache_layouts() {
        let kpc = KinfoPoolCache {
            pr_ngc: 1,
            pr_len: 2,
            pr_nitems: 3,
            pr_contention: 4,
            ..KinfoPoolCache::default()
        };
        let kpc = kpc.as_bytes();
        assert_eq!(u64::from_ne_bytes(kpc[0..8].try_into().expect("8")), 1);
        assert_eq!(u32::from_ne_bytes(kpc[16..20].try_into().expect("4")), 4);
        assert_eq!(&kpc[20..24], &[0; 4], "padding");

        let kpcc = KinfoPoolCacheCpu {
            pr_cpu: 3,
            pr_nget: 5,
            pr_nlput: 10,
            ..KinfoPoolCacheCpu::default()
        };
        let kpcc = kpcc.as_bytes();
        assert_eq!(u32::from_ne_bytes(kpcc[0..4].try_into().expect("4")), 3);
        assert_eq!(&kpcc[4..8], &[0; 4], "padding");
        assert_eq!(u64::from_ne_bytes(kpcc[8..16].try_into().expect("8")), 5);
        assert_eq!(u64::from_ne_bytes(kpcc[48..56].try_into().expect("8")), 10);
    }

    /// A `u32` member whose four bytes differ, the first being `k`.
    const fn int(k: u8) -> u32 {
        0x0403_0200 + k as u32
    }

    /// A `u64` member whose eight bytes differ, the first being `k`.
    const fn long(k: u8) -> u64 {
        0x0807_0605_0403_0200 + k as u64
    }

    /// The three records byte for byte as `kern.pool` has always given them: the literals are
    /// what the field-by-field encoders gave before the records became images (N9.0.1).
    #[test]
    fn the_records_bytes_are_userlands() {
        let pi = KinfoPool {
            pr_size: int(1),
            pr_pgsize: int(2),
            pr_itemsperpage: int(3),
            pr_minpages: int(4),
            pr_maxpages: int(5),
            pr_hardlimit: int(6),
            pr_npages: int(7),
            pr_nout: int(8),
            pr_nitems: int(9),
            pr_nget: long(10),
            pr_nput: long(11),
            pr_nfail: long(12),
            pr_npagealloc: long(13),
            pr_npagefree: long(14),
            pr_hiwat: int(15),
            pr_nidle: long(16),
            ..KinfoPool::default()
        };
        let kinfo_pool: [[u8; 8]; 12] = [
            [1, 2, 3, 4, 2, 2, 3, 4],
            [3, 2, 3, 4, 4, 2, 3, 4],
            [5, 2, 3, 4, 6, 2, 3, 4],
            [7, 2, 3, 4, 8, 2, 3, 4],
            [9, 2, 3, 4, 0, 0, 0, 0],
            [10, 2, 3, 4, 5, 6, 7, 8],
            [11, 2, 3, 4, 5, 6, 7, 8],
            [12, 2, 3, 4, 5, 6, 7, 8],
            [13, 2, 3, 4, 5, 6, 7, 8],
            [14, 2, 3, 4, 5, 6, 7, 8],
            [15, 2, 3, 4, 0, 0, 0, 0],
            [16, 2, 3, 4, 5, 6, 7, 8],
        ];
        assert_eq!(pi.as_bytes(), kinfo_pool.as_flattened());

        let kpc = KinfoPoolCache {
            pr_ngc: long(1),
            pr_len: int(2),
            pr_nitems: int(3),
            pr_contention: int(4),
            ..KinfoPoolCache::default()
        };
        let kinfo_pool_cache: [[u8; 8]; 3] = [
            [1, 2, 3, 4, 5, 6, 7, 8],
            [2, 2, 3, 4, 3, 2, 3, 4],
            [4, 2, 3, 4, 0, 0, 0, 0],
        ];
        assert_eq!(kpc.as_bytes(), kinfo_pool_cache.as_flattened());

        let kpcc = KinfoPoolCacheCpu {
            pr_cpu: int(1),
            pr_nget: long(2),
            pr_nfail: long(3),
            pr_nput: long(4),
            pr_nlget: long(5),
            pr_nlfail: long(6),
            pr_nlput: long(7),
            ..KinfoPoolCacheCpu::default()
        };
        let kinfo_pool_cache_cpu: [[u8; 8]; 7] = [
            [1, 2, 3, 4, 0, 0, 0, 0],
            [2, 2, 3, 4, 5, 6, 7, 8],
            [3, 2, 3, 4, 5, 6, 7, 8],
            [4, 2, 3, 4, 5, 6, 7, 8],
            [5, 2, 3, 4, 5, 6, 7, 8],
            [6, 2, 3, 4, 5, 6, 7, 8],
            [7, 2, 3, 4, 5, 6, 7, 8],
        ];
        assert_eq!(kpcc.as_bytes(), kinfo_pool_cache_cpu.as_flattened());
    }
}
/* </TESTS> */

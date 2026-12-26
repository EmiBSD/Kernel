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
/* </LICENSES> */

/* <CODE> */
//! `pool(9)`: the pages of a pool, the free items in them and the lists that find both.
//!
//! Upstream: sys/kern/subr_pool.c @ 3ce1f3f79392
//! Upstream: sys/sys/pool.h @ 3ce1f3f79392
//! LZ: sys/kern/subr_pool.rs@e8249449d905
//! LZ: sys/sys/pool.rs@e8249449d905
//!
//! A pool hands out items of one size, cut from pages it gets from a [`PageSource`]. Each page
//! has a header: at the end of the page when that wastes little, else in an item of the pool
//! `phpool`, found from an item's address through a tree. A page is on one of three lists
//! (empty, partly used, full), and `curpage` is the one the next item comes from. The free items
//! of a page are a list threaded through the items themselves: the first two words of a free
//! item are a magic word and the link to the next, both combined with random words of the page,
//! so that a write after a free is seen by the next get and a forged link needs those words.
//!
//! This module is the machinery; nothing outside `hal::mem` sees an item as an address. The
//! kernel's pools are [`TypedPool`](crate::mem::pool::TypedPool),
//! [`BoxPool`](crate::mem::pool::BoxPool) and [`PtPool`](crate::mem::ptpool::PtPool).
//!
//! ## Who owns the memory
//!
//! Every `unsafe` block of this module is argued by who owns the bytes at that moment:
//! - A page is the pool's from [`PageSource::alloc`] (its length and alignment checked by
//!   [`source_page`]) until [`PageSource::free`]. In between, each of its bytes belongs to the
//!   header, to a free item (the pool's) or to an item that is out (its holder's).
//! - An item is its holder's from the get that returned it to the put that takes it back. The
//!   crate's typed handles are the only holders: each is made from one get and consumed by one
//!   put, so an address given to [`PoolCore::put`] is an item of that pool, out until now,
//!   whose last reference is gone.
//! - A header is written once, before its page can be reached, and is from then on read through
//!   shared references: what changes in it is atomic. It is unlinked from every list, the tree
//!   and `curpage` under the pool's lock before its memory goes back, and only a page with no
//!   item out is unlinked, so no reference to it is used after that.
//!
//! ## Redesign
//! - `struct pool` with one lock and a comment per field -> [`PoolCore`]: what never changes
//!   after `pool_init` ([`Cfg`]), what the lock guards inside the lock ([`PoolState`]), and the
//!   words the C reads without it as atomics (`pr_maxpages`, `pr_minpages`, `pr_nidle`, the
//!   page count that picks a colour, the count of who waits).
//! - `struct pool_lock_ops`, seven function pointers chosen by `PR_RWLOCK` -> [`Locked`], an
//!   enumeration of the two locks: a `match`, no indirect call; "the lock is held" is the
//!   guard's type instead of `pl_assert_locked`.
//!   A pool that is no `pool(9)` (a static arena; off the target, a double) is a third case of
//!   it ([`PoolCore::over`]), so the pools that are ask no question of their own about it.
//! - The page lists and the tree are `hal`'s, over `&'static` headers. `ph_colored`, a pointer
//!   beside `ph_page`, is a 32-bit offset, so the header is the C's 112 bytes with `hal`'s
//!   larger list entry: as many items fit in a page as in the C's.
//! - The queue of requests (`struct pool_request`, a handler and a cookie, whose one user is
//!   `pool_get` itself) -> [`Waiter`], pinned on the sleeper's stack. `pool_runqueue` moved the
//!   whole queue to a list of its own while it served it; [`PoolCore::run_queue`] leaves the
//!   requests where they are (only it takes one off) and serves the first eight at a time, so
//!   the pool's lock is taken once for each eight and no request has a lock of its own.
//! - The list of all pools is a list inside its lock ("pools"). A pool is a `static` that is
//!   never freed, so `sysctl_dopool`'s reference count on it (`pr_refcnt`) is gone: a record
//!   found under the lock stays valid after it.
//! - `pool_init` of a `struct pool` in place -> [`PoolCore::new`], a value, then
//!   [`PoolCore::register`] once it is where it will stay.
//!
//! ## Deviations
//! - A `PR_WAITOK` get that finds no memory while the kernel is cold or on `proc0` fails, where
//!   the C panics under `DIAGNOSTIC` ("cannot sleep for memory during boot", kept here under
//!   `diagnostic`) and otherwise spins in `msleep`'s cold path; inherited.
//! - A `PR_WAITOK` get whose page source refuses a page sleeps on the pool's own channel until
//!   an item comes back or [`PoolCore::wakeup`], as the C's. The default sources do not refuse
//!   it: `uvm_wait` sleeps for memory since N9.PRE.6; what refuses is a source with a limit of
//!   its own (the mbuf clusters').
//! - `kd_slowdown` is never set, as in LZ: single pages come by the direct map, which has no
//!   reserve to fall behind. The get yields only for `pool_debug == 2`.
//! - `PR_ZERO` is not here: a typed pool writes the whole value itself.
//! - `pool_set_constraints` is not here: the constraint is the page source's.
//! - A pool of items aligned to more than a page, or over a source of pages smaller than
//!   `PAGE_SIZE`, is refused when it is made; the C makes it, and its items may not be aligned
//!   or its page header not fit. No pool asks for either.
//! - Under `diagnostic` a word of a free item that was written is reported with its place from
//!   the start of the item everywhere; the C's `pool_p_free` counts it from the end of the
//!   item's header (`docs/OPENBSD_BUGS.md`, 1111).
//! - The ddb printers (`pool_printit`, `db_show_all_pools`) and `pool_chk` are not here, as in
//!   LZ: `show pool` and `show all pools` stay ddb's visible stubs.
//! - `splassert(pp->pr_ipl)` is not made: the guard of a mutex made at that level proves it.

use core::ops::{Deref, DerefMut};
use core::pin::{Pin, pin};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::assert::{hal_panic, kassert};
use crate::cpu::intr::{IPL_HIGH, IPL_NONE, IPL_VM, splraise};
use crate::ds::list::{List, ListEntry};
use crate::ds::pinlist::{PinEntry, PinList};
use crate::ds::tree::{Tree, TreeEntry};
use crate::mem::memhost::{PoolPages, mem_host};
#[cfg(feature = "diagnostic")]
use crate::mem::poison::{self, POISON_SIZE};
use crate::mem::pool::{
    PR_LIMITFAIL, PR_NOWAIT, PR_RWLOCK, PR_WAITOK, PageSource, RawPool, source_page,
};
use crate::mem::poolcache::{CacheList, PoolCache};
use crate::mem::trust::check_block;
use crate::random::{arc4random, arc4random_buf};
use crate::sync::mutex::{Mutexed, MutexedGuard};
use crate::sync::once::OnceStatic;
use crate::sync::rwlock::{Rwlocked, WriteGuard};
use crate::sync::sleep::{PSWP, assertwaitok, wakeup_one};
use sysdefs::base::errno::Errno;
use sysdefs::base::param::PAGE_SIZE;
use sysdefs::base::pool::{KinfoPool, KinfoPoolCache, KinfoPoolCacheCpu};

/// `POOL_WAIT_FREE`: a put frees an empty page over `pr_maxpages` that has been idle this long.
const POOL_WAIT_FREE: u64 = 1_000_000_000;

/// `POOL_WAIT_GC`: the GC gives back what has been idle this long.
pub(super) const POOL_WAIT_GC: u64 = 8_000_000_000;

/// `POOL_ALLOC_ALIGNED`: the bit of [`PageSource::sizes`] that says a page is aligned to its
/// size.
const POOL_ALLOC_ALIGNED: usize = 1;

/// `ALIGN(1)`: the alignment of a pool that asks for none.
const ALIGN1: usize = align_of::<FreeSlot>();

/// The requests one hold of the pool's lock serves.
const BATCH: usize = 8;

/// `pool_debug` (`kern.pool_debug`): 0, or 1 with `option POOL_DEBUG`; 2 makes every
/// `PR_WAITOK` get yield.
pub static POOL_DEBUG: AtomicI32 = AtomicI32::new(cfg!(feature = "pool_debug") as i32);

/// `struct pool_item`: the first two words of a free item.
#[repr(C)]
#[derive(Clone, Copy)]
struct FreeSlot {
    /// `pi_magic`: the item's address XOR the page's magic word (`POOL_IMAGIC`).
    magic: usize,
    /// `pi_list`: the next free item's address (0 for none) XOR the page's cookie.
    next: usize,
}

const _: () = assert!(size_of::<FreeSlot>() == 16);

/// `POOL_MAGICBIT`: in a page's `ph_magic`, whether its free items are filled with the known
/// text (`hal::mem::poison`); kept away from the low bits.
#[cfg(feature = "diagnostic")]
const MAGICBIT: usize = 1 << 3;

/// `struct pool_page_header`. Its atomics are written by whoever holds the pool's lock, or by
/// the one thread that has just made the page.
struct PageHdr {
    /// `ph_entry`: on one of the pool's three page lists.
    entry: ListEntry<PageHdr>,
    /// `ph_node`: in the pool's tree of off-page headers.
    node: TreeEntry<PageHdr>,
    /// `ph_items`' head: the first free item's address XOR `cookie`.
    first: AtomicUsize,
    /// `ph_items`' tail: the last free item's address; meaningless while there is none.
    last: AtomicUsize,
    /// `ph_items`' cookie.
    cookie: usize,
    /// `ph_nmissing`: the items of the page that are out.
    nmissing: AtomicU32,
    /// `ph_colored`: where the first item starts in the page.
    colored: u32,
    /// `ph_page`: the page's address, its provenance exposed when the header was made: every
    /// pointer to an item of the page is made from it.
    page: usize,
    /// `ph_magic`.
    magic: usize,
    /// `ph_timestamp`: when the page became empty (`getnsecuptime`).
    timestamp: AtomicU64,
}

const _: () = assert!(size_of::<PageHdr>() == 112);

crate::list_adapter!(PageQ: PageHdr, entry);
crate::tree_adapter!(
    /// `phtree`: the highest page first, so that `nfind` gives the page at or below an address
    /// (`phtree_compare`).
    PhTree: PageHdr,
    node,
    |a, b| b.page.cmp(&a.page)
);

/// A page that has left its pool, its free items checked: the addresses of its memory and of
/// its header, for [`PoolCore::p_free`] alone.
#[must_use]
struct Retired {
    page: usize,
    hdr: usize,
}

impl PageHdr {
    /// Writes a page's header at `at`.
    fn mint(at: NonNull<PageHdr>, hdr: PageHdr) -> &'static PageHdr {
        // SAFETY: the one caller, `PoolCore::p_alloc`, owns the memory at `at`: it is the last
        // bytes of a page the source has just given (`source_page` checked its length and that
        // it is aligned to it, and `phoffset` leaves room for a header and is a multiple of 8)
        // or an item `phpool` has just given, of a header's size and alignment. Nothing else
        // names it, so the write races with nothing and drops nothing. The reference lives as
        // long as the page: the header is only reached through the pool's lists, its tree and
        // its items' addresses, `p_remove` takes it off all of them under the pool's lock when
        // no item of the page is out, and `p_retire`, the last to use the reference, turns it
        // into the addresses that `p_free` gives back. After this write it is only shared.
        unsafe {
            at.write(hdr);
            at.as_ref()
        }
    }

    /// Where the free item at `addr` is, `None` when no item of the page can start there.
    #[inline]
    fn slot(&self, cfg: &Cfg, addr: usize) -> Option<*mut FreeSlot> {
        let off = addr.wrapping_sub(self.page);
        (off <= cfg.last_slot && addr.is_multiple_of(align_of::<FreeSlot>()))
            .then(|| ptr::with_exposed_provenance_mut::<FreeSlot>(addr))
    }

    /// The first two words of the free item at `addr`.
    #[inline]
    fn read(&self, cfg: &Cfg, addr: usize) -> FreeSlot {
        match self.slot(cfg, addr) {
            // SAFETY: `slot` checked that a `FreeSlot` at `addr` is aligned and inside the
            // items of this page, whose provenance `p_alloc` exposed. The page is the pool's:
            // the caller holds its lock with the page on a list, or is the only one who names
            // the page (`p_retire`, after `p_remove`). `addr` came from the page's own free list,
            // so its two words are a free item's, written by `write` and owned by the pool
            // until a get takes the item off the list. Any bytes are a valid `FreeSlot`, so a
            // holder that wrote after its put changes a value here and nothing else.
            Some(p) => unsafe { p.read() },
            None => self.stray(cfg, addr),
        }
    }

    /// Makes the item at `addr` a free one, followed by `next` (already XORed).
    #[inline]
    fn write(&self, cfg: &Cfg, addr: usize, next: usize) {
        let slot = FreeSlot {
            magic: addr ^ self.magic,
            next,
        };
        match self.slot(cfg, addr) {
            // SAFETY: as in `read` for the bounds, the alignment and the provenance. The item's
            // bytes are the pool's to write: it is free already (its link changes), its page is
            // new and nobody has seen it, or its last holder has just given it up (`put`
            // consumes the one handle to it). `FreeSlot` needs no drop.
            Some(p) => unsafe { p.write(slot) },
            None => self.stray(cfg, addr),
        }
    }

    /// `POOL_IMAGIC(ph, pi)`.
    #[inline]
    fn imagic(&self, addr: usize) -> usize {
        addr ^ self.magic
    }

    /// An address that is no item's of the page: a link that was written over.
    #[cold]
    #[inline(never)]
    fn stray(&self, cfg: &Cfg, addr: usize) -> ! {
        hal_panic(format_args!(
            "pool_do_get: {} free list modified: page {:#x}; item addr {addr:#x}",
            cfg.wchan, self.page
        ))
    }

    /// A free item whose magic word is not its own.
    #[cold]
    #[inline(never)]
    fn modified(&self, cfg: &Cfg, func: &str, addr: usize, magic: usize) -> ! {
        hal_panic(format_args!(
            "{func}: {} free list modified: page {:#x}; item addr {addr:#x}; \
             offset 0x0={magic:#x} != {:#x}",
            cfg.wchan,
            self.page,
            self.imagic(addr)
        ))
    }

    /// A free item's bytes after its [`FreeSlot`], as far as they are filled and looked at.
    #[cfg(feature = "diagnostic")]
    fn body<'a>(&'a self, cfg: &'a Cfg, addr: usize) -> &'a [AtomicU32] {
        let Some(slot) = self.slot(cfg, addr) else {
            self.stray(cfg, addr)
        };
        let len = (cfg.size - size_of::<FreeSlot>()).min(POISON_SIZE) / size_of::<AtomicU32>();
        // SAFETY: `slot` checked that a `FreeSlot` at `addr` is aligned and inside the items of
        // this page, whose provenance `p_alloc` exposed; the item is `cfg.size` bytes long, so
        // the `len` words after the slot are in it, and `slot`'s alignment is more than theirs.
        // The bytes are the pool's: the item is free, or on its way in or out with its one
        // handle consumed or not made yet, and the caller has the pool's lock, or is the only
        // one who names the page (`p_alloc`, `p_retire`), for as long as it looks at them. Any
        // bytes are a valid `AtomicU32`, and what is written here is written through it.
        unsafe { core::slice::from_raw_parts(slot.add(1).cast(), len) }
    }

    /// `POOL_PHPOISON(ph)`.
    #[cfg(feature = "diagnostic")]
    fn poisoned(&self) -> bool {
        self.magic & MAGICBIT != 0
    }

    /// `poison_mem` of a free item, when the page's are filled.
    #[cfg(feature = "diagnostic")]
    fn fill(&self, cfg: &Cfg, addr: usize) {
        if self.poisoned() {
            poison::fill(addr + size_of::<FreeSlot>(), self.body(cfg, addr));
        }
    }

    /// `poison_check` of a free item, when the page's are filled: `panic(9)` for `func` when it
    /// was written since.
    #[cfg(feature = "diagnostic")]
    fn check(&self, cfg: &Cfg, func: &str, addr: usize) {
        if self.poisoned()
            && let Some(w) = poison::check(addr + size_of::<FreeSlot>(), self.body(cfg, addr))
        {
            hal_panic(format_args!(
                "{func}: {} free list modified: page {:#x}; item addr {addr:#x}; \
                 offset {:#x}={:#x}",
                cfg.wchan,
                self.page,
                size_of::<FreeSlot>() + w.offset,
                w.found
            ));
        }
    }

    /// `XSIMPLEQ_INSERT_HEAD`.
    #[inline]
    fn push_head(&self, cfg: &Cfg, addr: usize) {
        let first = self.first.load(Ordering::Relaxed);
        self.write(cfg, addr, first);
        if first == self.cookie {
            self.last.store(addr, Ordering::Relaxed);
        }
        self.first.store(addr ^ self.cookie, Ordering::Relaxed);
    }

    /// `XSIMPLEQ_INSERT_TAIL`.
    fn push_tail(&self, cfg: &Cfg, addr: usize) {
        self.write(cfg, addr, self.cookie);
        if self.first.load(Ordering::Relaxed) == self.cookie {
            self.first.store(addr ^ self.cookie, Ordering::Relaxed);
        } else {
            let last = self.last.load(Ordering::Relaxed);
            self.write(cfg, last, addr ^ self.cookie);
        }
        self.last.store(addr, Ordering::Relaxed);
    }

    /// `XSIMPLEQ_FOREACH` of the page's free items.
    fn free_items<'a>(&'a self, cfg: &'a Cfg) -> impl Iterator<Item = (usize, FreeSlot)> + 'a {
        let mut at = self.first.load(Ordering::Relaxed) ^ self.cookie;
        core::iter::from_fn(move || {
            (at != 0).then(|| {
                let pi = self.read(cfg, at);
                let addr = core::mem::replace(&mut at, pi.next ^ self.cookie);
                (addr, pi)
            })
        })
    }
}

/// The header at `at`, for a pool whose headers are in their pages.
#[inline]
fn hdr_at(at: usize) -> &'static PageHdr {
    // SAFETY: the one caller, `PoolState::find_pagehead`, computed `at` from an item that a get
    // of this pool returned and whose one handle this put consumed (the module's notes). A page
    // of such a pool is aligned to its size, so the item's page starts where the caller masked
    // to, and `p_alloc` minted a header at its `phoffset`, with the page's provenance exposed.
    // The page still counts this item as out, so it is not on the empty list and cannot have
    // been removed; the pool's lock, which the caller holds, keeps it so while the reference is
    // used, and what changes in a header is atomic.
    unsafe { &*ptr::with_exposed_provenance::<PageHdr>(at) }
}

/// What a pool is, fixed when it is made, and the four words the C reads without the lock,
/// each written under it but `maxpages`.
struct Cfg {
    /// `pr_size`: the size of an item.
    size: usize,
    /// `pr_pgsize`: the size of a page.
    pgsize: usize,
    /// `pr_phoffset`: where in a page its header is, 0 when headers are in `phpool`.
    phoffset: usize,
    /// `pr_itemsperpage`.
    itemsperpage: u32,
    /// `pr_maxcolors`.
    maxcolors: u32,
    /// `pr_align`.
    align: usize,
    /// The last offset in a page an item may start at.
    last_slot: usize,
    /// `pr_flags`: `PR_WAITOK`, `PR_RWLOCK`.
    flags: i32,
    /// `pr_ipl`.
    ipl: i32,
    /// `pr_wchan`: the name.
    wchan: &'static str,
    /// `pr_alloc`.
    source: &'static dyn PageSource,
    /// `pr_maxpages`: the empty pages a pool keeps; written without the lock.
    maxpages: AtomicU32,
    /// `pr_minpages`: the low water, in pages; the GC's guess reads it.
    minpages: AtomicU32,
    /// `pr_nidle`: the pages on `empty`; the GC's guess reads it.
    nidle: AtomicU32,
    /// `pr_npagealloc`: the next page's colour comes from it.
    npagealloc: AtomicU64,
}

/// What the pool's lock guards.
struct PoolState {
    /// `pr_emptypages`: pages with no item out, the longest idle first.
    empty: List<PageQ>,
    /// `pr_fullpages`: pages with every item out.
    full: List<PageQ>,
    /// `pr_partpages`.
    part: List<PageQ>,
    /// `pr_curpage`: where the next item comes from; it has a free one.
    curpage: Option<&'static PageHdr>,
    /// `pr_phtree`: the pages by address, when their headers are in `phpool`.
    tree: Tree<PhTree>,
    /// `pr_nout`: the items no page holds: out, or in the CPUs' caches.
    nout: u32,
    /// The items the caches gave back to their pages: what the C leaves in `pr_nout`.
    back: u32,
    /// `pr_hardlimit`.
    hardlimit: u32,
    /// `pr_nitems`.
    nitems: u32,
    /// `pr_npages`.
    npages: u32,
    /// `pr_minitems`: the low water, in items.
    minitems: u32,
    /// `pr_hiwat`.
    hiwat: u32,
    /// `pr_nget`.
    nget: u64,
    /// `pr_nput`.
    nput: u64,
    /// `pr_nfail`.
    nfail: u64,
    /// `pr_npagefree`.
    npagefree: u64,
}

impl PoolState {
    const fn new() -> Self {
        Self {
            empty: List::new(),
            full: List::new(),
            part: List::new(),
            curpage: None,
            tree: Tree::new(),
            nout: 0,
            back: 0,
            hardlimit: u32::MAX,
            nitems: 0,
            npages: 0,
            minitems: 0,
            hiwat: 0,
            nget: 0,
            nput: 0,
            nfail: 0,
            npagefree: 0,
        }
    }

    /// `pool_update_curpage`.
    fn update_curpage(&mut self) {
        self.curpage = self.part.last().or_else(|| self.empty.last());
    }

    /// `pool_p_insert`: a new page joins the pool.
    fn p_insert(&mut self, cfg: &Cfg, ph: &'static PageHdr) {
        // If the pool was depleted, point at the new page.
        if self.curpage.is_none() {
            self.curpage = Some(ph);
        }
        self.empty.insert_tail(ph);
        if !cfg.inpage() {
            self.tree.insert(ph);
        }
        self.nitems += cfg.itemsperpage;
        cfg.idle(1);
        cfg.npagealloc.store(
            cfg.npagealloc.load(Ordering::Relaxed) + 1,
            Ordering::Relaxed,
        );
        self.npages += 1;
        self.hiwat = self.hiwat.max(self.npages);
    }

    /// `pool_p_remove`: an empty page leaves the pool; nothing of it names the page after.
    fn p_remove(&mut self, cfg: &Cfg, ph: &'static PageHdr) {
        self.npagefree += 1;
        self.npages -= 1;
        cfg.idle(-1);
        self.nitems -= cfg.itemsperpage;
        if !cfg.inpage() {
            self.tree.remove(ph);
        }
        self.empty.remove(ph);
        self.update_curpage();
    }

    /// `pool_do_get` once `curpage` has a free item: takes its first.
    #[inline]
    fn take(&mut self, cfg: &Cfg, ph: &'static PageHdr) -> NonNull<u8> {
        let addr = ph.first.load(Ordering::Relaxed) ^ ph.cookie;
        let Some(item) = NonNull::new(ptr::with_exposed_provenance_mut::<u8>(addr)) else {
            hal_panic(format_args!("pool_do_get: {}: page empty", cfg.wchan))
        };
        let pi = ph.read(cfg, addr);
        if pi.magic != ph.imagic(addr) {
            ph.modified(cfg, "pool_do_get", addr, pi.magic);
        }
        #[cfg(feature = "diagnostic")]
        if POOL_DEBUG.load(Ordering::Relaxed) != 0 {
            ph.check(cfg, "pool_do_get", addr);
        }
        ph.first.store(pi.next, Ordering::Relaxed);

        let missing = ph.nmissing.load(Ordering::Relaxed) + 1;
        ph.nmissing.store(missing, Ordering::Relaxed);
        if missing == 1 {
            // The page was empty; it stays curpage.
            self.empty.remove(ph);
            self.part.insert_tail(ph);
            cfg.idle(-1);
        }
        if missing == cfg.itemsperpage {
            // The page is full now: another one becomes curpage.
            self.part.remove(ph);
            self.full.insert_tail(ph);
            self.update_curpage();
        }
        self.nget += 1;
        item
    }

    /// `pr_find_pagehead`: the header of the page that holds the item at `addr`.
    #[inline]
    fn find_pagehead(&self, cfg: &Cfg, addr: usize) -> &'static PageHdr {
        if cfg.inpage() {
            return hdr_at((addr & !(cfg.pgsize - 1)) + cfg.phoffset);
        }
        let Some(ph) = self.tree.nfind_by(|e| e.page.cmp(&addr)) else {
            hal_panic(format_args!(
                "pr_find_pagehead: {}: page header missing",
                cfg.wchan
            ))
        };
        kassert!(ph.page <= addr);
        if ph.page + cfg.pgsize <= addr {
            hal_panic(format_args!(
                "pr_find_pagehead: {}: incorrect page",
                cfg.wchan
            ));
        }
        ph
    }

    /// `pool_do_put`: the item at `addr` is its page's first free one.
    #[inline]
    fn do_put(&mut self, cfg: &Cfg, addr: usize) {
        let ph = self.find_pagehead(cfg, addr);
        #[cfg(feature = "diagnostic")]
        if POOL_DEBUG.load(Ordering::Relaxed) != 0
            && ph.free_items(cfg).any(|(free, _)| free == addr)
        {
            hal_panic(format_args!(
                "pool_do_put: {}: double pool_put: {addr:#x}",
                cfg.wchan
            ));
        }
        ph.push_head(cfg, addr);
        #[cfg(feature = "diagnostic")]
        ph.fill(cfg, addr);

        let missing = ph.nmissing.load(Ordering::Relaxed);
        // Wrapping, as the C's: a put of an item that was not out.
        ph.nmissing
            .store(missing.wrapping_sub(1), Ordering::Relaxed);
        if missing == cfg.itemsperpage {
            // The page was full.
            self.full.remove(ph);
            self.part.insert_tail(ph);
        }
        if missing == 1 {
            // The page is empty now.
            cfg.idle(1);
            ph.timestamp
                .store(mem_host().uptime_nsec(), Ordering::Relaxed);
            self.part.remove(ph);
            self.empty.insert_tail(ph);
            self.update_curpage();
        }
    }
}

/// One of a pool's locks with what it guards: a mutex at the pool's level, or, for a
/// `PR_RWLOCK` pool, a sleeping lock (`union pool_lock` with `struct pool_lock_ops`).
enum Locked<T> {
    /// `pool_lock_ops_mtx`.
    Mtx(Mutexed<T>),
    /// `pool_lock_ops_rw`.
    Rw(Rwlocked<T>),
    /// No lock and no `T`: the pool is another allocator's ([`PoolCore::over`]), which has a
    /// lock of its own.
    Other(&'static dyn RawPool),
}

/// The lock held (`pl_enter` to `pl_leave`).
enum Held<'a, T> {
    /// The mutex.
    Mtx(MutexedGuard<'a, T>),
    /// The rwlock, for writing.
    Rw(WriteGuard<'a, T>),
}

impl<T> Locked<T> {
    /// `pl_init`.
    fn new(ipl: i32, flags: i32, wchan: &'static str, value: T) -> Self {
        if flags & PR_RWLOCK != 0 {
            Self::Rw(Rwlocked::new(wchan, value))
        } else {
            Self::Mtx(Mutexed::new(ipl, value))
        }
    }

    /// `pl_enter_try`.
    fn try_enter(&self) -> Option<Held<'_, T>> {
        match self {
            Self::Mtx(m) => m.try_lock().map(Held::Mtx),
            Self::Rw(rw) => rw.try_write().map(Held::Rw),
            Self::Other(_) => None,
        }
    }

    /// `pl_enter`.
    #[inline]
    fn enter(&self) -> Held<'_, T> {
        match self {
            Self::Mtx(m) => Held::Mtx(m.lock()),
            Self::Rw(rw) => Held::Rw(rw.write()),
            Self::Other(_) => no_state(),
        }
    }
}

/// What asks for the state of a pool that has none: [`RawMade`](crate::mem::pool) sends every
/// operation on such a pool to its allocator.
#[cold]
#[inline(never)]
fn no_state() -> ! {
    hal_panic(format_args!("pool: no pool(9) behind this pool"))
}

impl<T> Deref for Held<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        match self {
            Self::Mtx(g) => g,
            Self::Rw(g) => g,
        }
    }
}

impl<T> DerefMut for Held<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        match self {
            Self::Mtx(g) => g,
            Self::Rw(g) => g,
        }
    }
}

/// A get that waits for an item (`struct pool_request` with `struct pool_get_memory`), on the
/// stack of the thread that sleeps.
struct Waiter {
    /// `pr_entry`: on the pool's queue until the item is here.
    entry: PinEntry<Waiter>,
    /// The item, null until it is given; written and read under the queue's lock.
    slot: AtomicPtr<u8>,
}

crate::pin_adapter!(
    /// `pr_requests`: first come, first served.
    Waiters: Waiter,
    entry
);

/// What the lock of the requests guards beside their queue.
struct WaitQueue {
    /// `pr_requesting`: who is serving the queue, and whether another one asked meanwhile.
    requesting: u32,
}

/// `struct pool`: see the module's notes.
pub(crate) struct PoolCore {
    cfg: Cfg,
    /// `pr_lock` with what it guards.
    state: Locked<PoolState>,
    /// `pr_cache` and its kin, from [`PoolCore::cache_init`] on.
    cache: OnceStatic<PoolCache>,
    /// `pr_requests_lock`.
    waitq: Mutexed<WaitQueue>,
    /// `pr_requests`, of `waitq`.
    requests: PinList<Waiters>,
    /// How many wait, written under `waitq`: a put reads it without the lock
    /// (`TAILQ_EMPTY(&pp->pr_requests)`).
    nwaiting: AtomicU32,
    /// `pr_poollist`.
    link: ListEntry<PoolCore>,
    /// `pr_serial`; 0 until [`PoolCore::register`].
    serial: AtomicU32,
}

crate::list_adapter!(AllPools: PoolCore, link);

/// The page source of a pool made by [`PoolCore::over`]: it has none.
struct NoPages;

impl PageSource for NoPages {
    fn alloc(&self, _len: usize, _aligned: bool, _wait: bool) -> Option<NonNull<u8>> {
        None
    }

    fn free(&self, _page: NonNull<u8>, _len: usize, _aligned: bool) {}

    fn sizes(&self) -> usize {
        0
    }
}

/// The global state of `pool(9)` (`pool_head`, `pool_count`, `pool_serial`).
struct Pools {
    /// Every pool, the newest first.
    list: List<AllPools>,
    /// `pool_count`.
    count: u32,
    /// `pool_serial`: the last number given.
    serial: u32,
}

/// `pool_lock` with the list it guards.
static POOLS: Rwlocked<Pools> = Rwlocked::new(
    "pools",
    Pools {
        list: List::new(),
        count: 0,
        serial: 0,
    },
);

/// `phpool`: the headers that are not in their pages.
static PHPOOL: OnceStatic<PoolCore> = OnceStatic::new();

/// `phpool`, made and registered at the first call.
fn phpool() -> &'static PoolCore {
    if let Some(p) = PHPOOL.get() {
        return p;
    }
    let made = PoolCore::new(size_of::<PageHdr>(), 0, IPL_HIGH, 0, "phpool", None);
    // Make sure phpool won't "recurse".
    kassert!(made.cfg.inpage());
    let first = PHPOOL.set(made).is_ok();
    match PHPOOL.get() {
        Some(p) => {
            if first {
                p.enlist();
            }
            p
        }
        // `set` failed or succeeded: either way a value is there.
        None => hal_panic(format_args!("pool_init: no phpool")),
    }
}

impl Cfg {
    /// `POOL_INPGHDR(pp)`.
    #[inline]
    fn inpage(&self) -> bool {
        self.phoffset != 0
    }

    /// `pr_nidle += by`, with the pool's lock held.
    #[inline]
    fn idle(&self, by: i32) {
        let n = self.nidle.load(Ordering::Relaxed);
        self.nidle
            .store(n.wrapping_add_signed(by), Ordering::Relaxed);
    }
}

impl PoolCore {
    /// `pool_init`: items of `size` bytes aligned to `align` (0 for a word's), a lock at `ipl`,
    /// `flags` (`PR_WAITOK`, `PR_RWLOCK`), named `wchan`, over `source` or the default one of
    /// its page size. The pool is on the list of pools from [`PoolCore::register`] on.
    pub(crate) fn new(
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        source: Option<&'static dyn PageSource>,
    ) -> Self {
        kassert!(flags & PR_RWLOCK == 0 || flags & PR_WAITOK != 0);
        let align = align.max(ALIGN1);
        if align > PAGE_SIZE {
            hal_panic(format_args!(
                "pool_init: pool {wchan}: items aligned to {align:#x}, more than a page is"
            ));
        }
        let size = size.max(size_of::<FreeSlot>()).next_multiple_of(align);
        let mut pgsize = PAGE_SIZE;
        while size * 8 > pgsize {
            pgsize <<= 1;
        }

        let source = match source {
            None => mem_host().pool_pages(if pgsize == PAGE_SIZE {
                PoolPages::Single
            } else if flags & PR_WAITOK != 0 {
                PoolPages::MultiNi
            } else {
                PoolPages::Multi
            }),
            Some(source) => {
                let sizes = source.sizes() & !POOL_ALLOC_ALIGNED;
                // Make sure the source can fit at least one item.
                if size > sizes {
                    hal_panic(format_args!(
                        "pool_init: pool {wchan} item size {size:#x} > allocator sizes {sizes:#x}"
                    ));
                }
                // Shrink the page until it is one of the source's.
                while pgsize >= PAGE_SIZE && sizes & pgsize == 0 {
                    pgsize >>= 1;
                }
                source
            }
        };
        let sizes = source.sizes();
        if pgsize < PAGE_SIZE || sizes & pgsize == 0 {
            hal_panic(format_args!(
                "pool_init: pool {wchan}: no page for items of {size:#x} bytes in {sizes:#x}"
            ));
        }

        // The header goes in the page unless that wastes too large a part of it; a page whose
        // address says nothing about its start cannot hold it.
        let mut items = pgsize / size;
        let mut phoffset = 0;
        if sizes & POOL_ALLOC_ALIGNED != 0 {
            let hdr = size_of::<PageHdr>();
            if pgsize - size * items > hdr {
                phoffset = pgsize - hdr;
            } else if hdr * 2 >= size {
                phoffset = pgsize - hdr;
                items = phoffset / size;
            }
        }
        if items == 0 {
            hal_panic(format_args!(
                "pool_init: pool {wchan}: no item of {size:#x} bytes in a page"
            ));
        }

        // The space the items leave is for colouring: each page starts them a little further.
        let end = if phoffset == 0 { pgsize } else { phoffset };
        let space = end - items * size;
        Self {
            cfg: Cfg {
                size,
                pgsize,
                phoffset,
                itemsperpage: items as u32,
                maxcolors: (space / align) as u32 + 1,
                align,
                last_slot: end - size,
                flags,
                ipl,
                wchan,
                source,
                maxpages: AtomicU32::new(8),
                minpages: AtomicU32::new(0),
                nidle: AtomicU32::new(0),
                npagealloc: AtomicU64::new(0),
            },
            state: Locked::new(ipl, flags, wchan, PoolState::new()),
            cache: OnceStatic::new(),
            waitq: Mutexed::new(ipl, WaitQueue { requesting: 0 }),
            requests: PinList::new(),
            nwaiting: AtomicU32::new(0),
            link: ListEntry::new(),
            serial: AtomicU32::new(0),
        }
    }

    /// What stands for a pool whose items, of `size` bytes aligned to `align`, are `raw`'s: a
    /// static arena, or a host double. [`PoolCore::get`] and [`PoolCore::put`] find it where
    /// they pick the lock, so a pool of `pool(9)` pays nothing for it; it is never registered,
    /// and nothing else of this module is asked of it.
    pub(super) fn over(raw: &'static dyn RawPool, size: usize, align: usize) -> Self {
        kassert!(align.is_power_of_two());
        Self {
            cfg: Cfg {
                size,
                pgsize: 0,
                phoffset: 0,
                itemsperpage: 1,
                maxcolors: 1,
                align,
                last_slot: 0,
                flags: 0,
                ipl: 0,
                wchan: "",
                source: &NoPages,
                maxpages: AtomicU32::new(0),
                minpages: AtomicU32::new(0),
                nidle: AtomicU32::new(0),
                npagealloc: AtomicU64::new(0),
            },
            state: Locked::Other(raw),
            cache: OnceStatic::new(),
            waitq: Mutexed::new(IPL_NONE, WaitQueue { requesting: 0 }),
            requests: PinList::new(),
            nwaiting: AtomicU32::new(0),
            link: ListEntry::new(),
            serial: AtomicU32::new(0),
        }
    }

    /// The allocator of a pool made by [`PoolCore::over`].
    #[inline]
    pub(super) fn other(&self) -> Option<&'static dyn RawPool> {
        match self.state {
            Locked::Other(raw) => Some(raw),
            _ => None,
        }
    }

    /// `pool_get` from `raw`, this pool's allocator: its answer checked against what the pool
    /// was made for.
    #[inline]
    pub(super) fn other_get(&self, raw: &dyn RawPool, flags: i32) -> Option<NonNull<u8>> {
        let (block, granted) = raw.get(flags)?;
        check_block("RawPool", block, granted, self.cfg.size, self.cfg.align);
        Some(block)
    }

    /// [`RawPool::get_idle`] of `raw`, checked as [`PoolCore::other_get`].
    pub(super) fn other_get_idle(
        &self,
        raw: &dyn RawPool,
        flags: i32,
    ) -> Option<(NonNull<u8>, bool)> {
        let (block, granted, yields) = raw.get_idle(flags)?;
        check_block("RawPool", block, granted, self.cfg.size, self.cfg.align);
        Some((block, yields))
    }

    /// The end of `pool_init`: the pool joins the list of all pools, `phpool` before the first.
    pub(crate) fn register(&'static self) {
        phpool();
        self.enlist();
    }

    /// Gives the pool its number and its place on the list.
    fn enlist(&'static self) {
        let mut pools = POOLS.write();
        pools.serial = pools.serial.wrapping_add(1);
        if pools.serial == 0 {
            hal_panic(format_args!("pool_init: too much uptime"));
        }
        self.serial.store(pools.serial, Ordering::Relaxed);
        pools.list.insert_head(self);
        pools.count += 1;
    }

    /// `pool_get`: an item, uninitialised, its bytes the caller's until its [`PoolCore::put`].
    /// `PR_NOWAIT` fails when the pool is at its limit or gets no page; `PR_WAITOK` sleeps, but
    /// at the limit with `PR_LIMITFAIL`.
    ///
    /// One function for every pool, as the C's: inlined, its frame was set up for a pool that is
    /// another allocator's too.
    #[inline(never)]
    pub(crate) fn get(&self, flags: i32) -> Option<NonNull<u8>> {
        if flags & PR_WAITOK != 0 {
            assertwaitok();
        }
        kassert!(flags & (PR_WAITOK | PR_NOWAIT) != 0);
        kassert!(self.cfg.flags & PR_RWLOCK == 0 || flags & PR_WAITOK != 0);

        if let Some(cache) = self.cache.get()
            && let Some(item) = cache.get()
        {
            return Some(item);
        }

        let mut held = match &self.state {
            Locked::Mtx(m) => Held::Mtx(m.lock()),
            Locked::Rw(rw) => Held::Rw(rw.write()),
            Locked::Other(raw) => return self.other_get(*raw, flags),
        };
        let st = &mut *held;
        if st.nout < st.hardlimit
            && let Some(ph) = st.curpage
        {
            st.nout += 1;
            let item = st.take(&self.cfg, ph);
            drop(held);
            Self::debug_yield(flags);
            return Some(item);
        }
        self.get_slow(held, flags)
    }

    /// The rest of `pool_get`: the pool needs a page, or is at its limit.
    #[cold]
    #[inline(never)]
    fn get_slow<'a>(&'a self, held: Held<'a, PoolState>, flags: i32) -> Option<NonNull<u8>> {
        let (item, mut held, fails) = if held.nout >= held.hardlimit {
            (None, held, PR_NOWAIT | PR_LIMITFAIL)
        } else {
            let (item, held) = self.do_get(held, flags);
            (item, held, PR_NOWAIT)
        };
        if item.is_none() && flags & fails != 0 {
            held.nfail += 1;
            return None;
        }
        drop(held);
        Self::debug_yield(flags);
        item.or_else(|| self.wait())
    }

    /// `pool_get(pp, flags)` of an item the pool already holds: never grows the pool, never
    /// sleeps and counts no failure. `None` when it would have to grow, at the limit, or for a
    /// `PR_RWLOCK` pool, whose lock may sleep. With the item, whether `pool_get` would yield
    /// now: the caller does (`MemHost::yield_now`) once it holds no lock.
    pub(crate) fn get_idle(&self, flags: i32) -> Option<(NonNull<u8>, bool)> {
        kassert!(flags & (PR_WAITOK | PR_NOWAIT) != 0);
        if let Some(cache) = self.cache.get()
            && let Some(item) = cache.get()
        {
            return Some((item, false));
        }
        if self.cfg.flags & PR_RWLOCK != 0 {
            return None;
        }
        let mut held = self.state.enter();
        let st = &mut *held;
        if st.nout >= st.hardlimit {
            return None;
        }
        let ph = st.curpage?;
        st.nout += 1;
        Some((st.take(&self.cfg, ph), Self::yields(flags)))
    }

    /// `pool_debug == 2 && ISSET(flags, PR_WAITOK)`.
    #[inline]
    fn yields(flags: i32) -> bool {
        flags & PR_WAITOK != 0 && POOL_DEBUG.load(Ordering::Relaxed) == 2
    }

    /// `pool_get`'s `yield()`, with no lock held.
    #[inline]
    fn debug_yield(flags: i32) {
        if Self::yields(flags) {
            mem_host().yield_now();
        }
    }

    /// `pool_do_get`: an item, from a new page when no page has a free one: the lock is left
    /// for that, with the item counted already.
    fn do_get<'a>(
        &'a self,
        mut held: Held<'a, PoolState>,
        flags: i32,
    ) -> (Option<NonNull<u8>>, Held<'a, PoolState>) {
        held.nout += 1;
        if held.curpage.is_none() {
            drop(held);
            let ph = self.p_alloc(flags);
            held = self.state.enter();
            let Some(ph) = ph else {
                held.nout -= 1;
                return (None, held);
            };
            held.p_insert(&self.cfg, ph);
        }
        let Some(ph) = held.curpage else {
            hal_panic(format_args!("pool_do_get: {}: page empty", self.cfg.wchan))
        };
        let item = held.take(&self.cfg, ph);
        (Some(item), held)
    }

    /// The end of `pool_get`: sleeps until an item is given to this thread.
    #[cold]
    #[inline(never)]
    fn wait(&self) -> Option<NonNull<u8>> {
        if !mem_host().may_wait() {
            #[cfg(feature = "diagnostic")]
            hal_panic(format_args!(
                "pool_get: cannot sleep for memory during boot"
            ));
            #[cfg(not(feature = "diagnostic"))]
            {
                self.state.enter().nfail += 1;
                return None;
            }
        }
        let waiter = pin!(Waiter {
            entry: PinEntry::new(),
            slot: AtomicPtr::new(ptr::null_mut()),
        });
        let waiter: Pin<&Waiter> = waiter.as_ref();

        // pool_request()
        let mut wq = self.waitq.lock();
        self.requests.insert_tail(&mut wq, waiter);
        self.nwaiting
            .store(self.nwaiting.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
        let mut wq = self.run_queue(wq);
        loop {
            // run_queue takes the waiter off the queue when it fills the slot.
            if let Some(item) = NonNull::new(waiter.slot.load(Ordering::Relaxed)) {
                return Some(item);
            }
            let _ = wq.sleep(ptr::from_ref(waiter.get_ref()), PSWP, self.cfg.wchan);
        }
    }

    /// `pool_runqueue`: gives items to the first requests, as many as the limit and the memory
    /// allow. One thread serves the queue; another that comes meanwhile makes it look again.
    fn run_queue<'a>(&'a self, mut wq: MutexedGuard<'a, WaitQueue>) -> MutexedGuard<'a, WaitQueue> {
        wq.requesting += 1;
        if wq.requesting != 1 {
            return wq;
        }
        loop {
            wq.requesting = 1;
            loop {
                let want = (self.nwaiting.load(Ordering::Relaxed) as usize).min(BATCH);
                if want == 0 {
                    break;
                }
                drop(wq);
                let mut items = [None; BATCH];
                let mut have = 0;
                let mut held = self.state.enter();
                while have < want && held.nout < held.hardlimit {
                    let item;
                    (item, held) = self.do_get(held, PR_NOWAIT);
                    if item.is_none() {
                        break;
                    }
                    items[have] = item;
                    have += 1;
                }
                drop(held);
                self.give(&items[..have]);
                wq = self.waitq.lock();
                if have < want {
                    break;
                }
            }
            wq.requesting -= 1;
            if wq.requesting == 0 {
                return wq;
            }
        }
    }

    /// `pool_get_done` for the first `items.len()` requests: each gets its item, leaves the
    /// queue and is woken. The requests are there: only the thread that serves the queue, this
    /// one, takes any off.
    fn give(&self, items: &[Option<NonNull<u8>>]) {
        let mut wake = [ptr::null::<Waiter>(); BATCH];
        let mut wq = self.waitq.lock();
        for (item, chan) in items.iter().flatten().zip(&mut wake) {
            let Some(w) = self.requests.first(&wq) else {
                hal_panic(format_args!(
                    "pool_runqueue: {}: an item and no request",
                    self.cfg.wchan
                ))
            };
            w.slot.store(item.as_ptr(), Ordering::Relaxed);
            *chan = ptr::from_ref(w);
            self.requests.remove_first(&mut wq);
            self.nwaiting
                .store(self.nwaiting.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
        }
        drop(wq);
        // A waiter may have taken its item and gone by now: the channel is its address alone.
        for chan in wake.into_iter().take_while(|c| !c.is_null()) {
            wakeup_one(chan);
        }
    }

    /// `pool_put`: takes back an item a get of this pool returned. The caller's was the only
    /// handle to it, its value is dropped, and it uses the address no more: that is what makes
    /// the blocks above sound, and why this is not seen outside `hal::mem`.
    #[inline(never)]
    pub(crate) fn put(&self, item: NonNull<u8>) {
        if let Some(cache) = self.cache.get()
            && self.nwaiting.load(Ordering::Relaxed) == 0
        {
            cache.put(item);
            return;
        }

        let mut held = match &self.state {
            Locked::Mtx(m) => Held::Mtx(m.lock()),
            Locked::Rw(rw) => Held::Rw(rw.write()),
            Locked::Other(raw) => return raw.put(item),
        };
        let st = &mut *held;
        st.do_put(&self.cfg, item.as_ptr().addr());
        st.nout -= 1;
        st.nput += 1;
        // Is it time to free a page?
        let mut free = None;
        if self.cfg.nidle.load(Ordering::Relaxed) > self.cfg.maxpages.load(Ordering::Relaxed)
            && let Some(ph) = st.empty.first()
            && idle_for(ph) > POOL_WAIT_FREE
        {
            st.p_remove(&self.cfg, ph);
            free = Some(ph);
        }
        drop(held);
        if let Some(ph) = free {
            self.p_free(self.p_retire(ph));
        }
        self.wakeup();
    }

    /// `pool_wakeup`: serves whoever waits, after an item came back or the limit, or the
    /// source's, moved.
    #[inline]
    pub(crate) fn wakeup(&self) {
        if self.nwaiting.load(Ordering::Relaxed) != 0 {
            drop(self.run_queue(self.waitq.lock()));
        }
    }

    /// `pool_prime`: pages for `n` more items; a page it cannot have is no error, as in the C.
    pub(crate) fn prime(&self, n: u32) {
        let new = List::<PageQ>::new();
        for _ in 0..n.div_ceil(self.cfg.itemsperpage) {
            match self.p_alloc(PR_NOWAIT) {
                Some(ph) => new.insert_tail(ph),
                None => break,
            }
        }
        let mut held = self.state.enter();
        while let Some(ph) = new.pop_head() {
            held.p_insert(&self.cfg, ph);
        }
    }

    /// `pool_p_alloc`: a page with its header and every item free, in a random order; it is on
    /// no list yet. Called without the pool's lock.
    #[cold]
    #[inline(never)]
    fn p_alloc(&self, flags: i32) -> Option<&'static PageHdr> {
        let cfg = &self.cfg;
        // pool_allocator_alloc, its check of the page's alignment included: to its size when the
        // header is in it, else to the items', which start at multiples of theirs in the page.
        let align = if cfg.inpage() { cfg.pgsize } else { cfg.align };
        let page = source_page(
            cfg.source,
            cfg.pgsize,
            cfg.inpage(),
            align,
            flags & PR_WAITOK != 0,
        )?;
        let at = if cfg.inpage() {
            NonNull::new(page.as_ptr().wrapping_add(cfg.phoffset))
        } else {
            phpool().get(flags)
        };
        let Some(at) = at else {
            cfg.source.free(page, cfg.pgsize, cfg.inpage());
            return None;
        };

        let nth = cfg.npagealloc.load(Ordering::Relaxed) % u64::from(cfg.maxcolors);
        let cookie = random_word();
        let ph = PageHdr::mint(
            at.cast(),
            PageHdr {
                entry: ListEntry::new(),
                node: TreeEntry::new(),
                first: AtomicUsize::new(cookie),
                last: AtomicUsize::new(0),
                cookie,
                nmissing: AtomicU32::new(0),
                colored: (cfg.align * nth as usize) as u32,
                page: page.as_ptr().expose_provenance(),
                magic: page_magic(),
                timestamp: AtomicU64::new(0),
            },
        );

        let mut order = 0;
        for i in 0..cfg.itemsperpage {
            if i % u32::BITS == 0 {
                order = arc4random();
            }
            let addr = ph.page + ph.colored as usize + i as usize * cfg.size;
            if order & 1 << (i % u32::BITS) != 0 {
                ph.push_tail(cfg, addr);
            } else {
                ph.push_head(cfg, addr);
            }
            #[cfg(feature = "diagnostic")]
            ph.fill(cfg, addr);
        }
        Some(ph)
    }

    /// The first half of `pool_p_free`: the free items of a page that has left the pool
    /// ([`PoolState::p_remove`]) are checked. Nobody uses the header after it, this function's
    /// caller included. Called without the pool's lock.
    #[cold]
    #[inline(never)]
    fn p_retire(&self, ph: &PageHdr) -> Retired {
        let cfg = &self.cfg;
        kassert!(ph.nmissing.load(Ordering::Relaxed) == 0);
        for (addr, pi) in ph.free_items(cfg) {
            if pi.magic != ph.imagic(addr) {
                ph.modified(cfg, "pool_p_free", addr, pi.magic);
            }
            #[cfg(feature = "diagnostic")]
            ph.check(cfg, "pool_p_free", addr);
        }
        Retired {
            page: ph.page,
            hdr: ptr::from_ref(ph).addr(),
        }
    }

    /// The second: the page's memory goes back, and its header's. No reference to the header is
    /// an argument here: one would have to stay good until the return.
    #[cold]
    #[inline(never)]
    fn p_free(&self, Retired { page, hdr }: Retired) {
        let cfg = &self.cfg;
        let [page, hdr] =
            [page, hdr].map(|at| NonNull::new(ptr::with_exposed_provenance_mut::<u8>(at)));
        if let Some(page) = page {
            cfg.source.free(page, cfg.pgsize, cfg.inpage());
        }
        if let Some(hdr) = hdr
            && !cfg.inpage()
        {
            phpool().put(hdr);
        }
    }

    /// `pool_setlowat`: the pool keeps pages for `n` items, and has them at once.
    pub(crate) fn set_lowat(&self, n: u32) {
        let mut held = self.state.enter();
        held.minitems = n;
        self.cfg
            .minpages
            .store(n.div_ceil(self.cfg.itemsperpage), Ordering::Relaxed);
        let prime = n.saturating_sub(held.nitems);
        drop(held);
        if prime > 0 {
            self.prime(prime);
        }
    }

    /// `pool_sethiwat`: the pool keeps empty pages for up to `n` items.
    pub(crate) fn set_hiwat(&self, n: u32) {
        self.cfg
            .maxpages
            .store(n.div_ceil(self.cfg.itemsperpage), Ordering::Relaxed);
    }

    /// `pool_sethardlimit`: at most `n` items out; `EINVAL` when more are.
    pub(crate) fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        let mut held = self.state.enter();
        if n < held.nout {
            return Err(Errno::EINVAL);
        }
        held.hardlimit = n;
        Ok(())
    }

    /// `pool_reclaim`: gives back the empty pages above the low water; whether there was one.
    pub(crate) fn reclaim(&self) -> bool {
        let old = List::<PageQ>::new();
        let mut held = self.state.enter();
        let st = &mut *held;
        while let Some(ph) = st.empty.first() {
            // Our minimum page claim, and the low water: stop before going below either.
            if st.npages <= self.cfg.minpages.load(Ordering::Relaxed)
                || st.nitems - self.cfg.itemsperpage < st.minitems
            {
                break;
            }
            st.p_remove(&self.cfg, ph);
            old.insert_tail(ph);
        }
        drop(held);
        let any = !old.is_empty();
        while let Some(ph) = old.pop_head() {
            self.p_free(self.p_retire(ph));
        }
        any
    }

    /// `pool_cache_init`: from now on a get and a put go through a cache of the running CPU's,
    /// which reaches the pool's lock once every [`PoolCache`] list. After
    /// [`percpu_init`](crate::mem::poolcache::percpu_init); a
    /// second call changes nothing.
    pub(crate) fn cache_init(&self) {
        if self.cache.get().is_some() {
            return;
        }
        let cfg = &self.cfg;
        if cfg.flags & PR_RWLOCK != 0 {
            hal_panic(format_args!("pool_cache_init: {}: PR_RWLOCK", cfg.wchan));
        }
        let _ = self.cache.set(PoolCache::new(cfg.wchan, cfg.size, cfg.ipl));
    }

    /// `pool_cache_list_put`: the items of a list of the caches go back to their pages. They
    /// stop counting in `pr_nout`, which the C forgets (`docs/OPENBSD_BUGS.md`, 1110).
    fn cache_list_put(&self, cache: &PoolCache, list: CacheList) {
        let mut held = self.state.enter();
        let mut n = 0;
        for addr in cache.items_of(list) {
            held.do_put(&self.cfg, addr);
            n += 1;
        }
        held.nout -= n;
        held.back = held.back.wrapping_add(n);
    }

    /// The half of `pool_cache_destroy` one CPU can do: what the running CPU's cache holds, and
    /// the lists no CPU has, go back to the pages. Before a [`PoolCore::destroy`] every CPU
    /// that used the pool calls it.
    pub(crate) fn cache_flush(&self) {
        if let Some(cache) = self.cache.get() {
            for list in cache.take_cpu().into_iter().flatten() {
                self.cache_list_put(cache, list);
            }
            while let Some(list) = cache.take_list() {
                self.cache_list_put(cache, list);
            }
        }
    }

    /// `pool_gc_pages` for one pool: one list of the caches idle for `POOL_WAIT_GC` goes back,
    /// then one empty page idle that long. No lock is waited for.
    pub(super) fn gc(&self) {
        if let Some(cache) = self.cache.get()
            && let Some(list) = cache.gc()
        {
            self.cache_list_put(cache, list);
        }

        let cfg = &self.cfg;
        let above = || cfg.nidle.load(Ordering::Relaxed) > cfg.minpages.load(Ordering::Relaxed);
        // A guess, then a try.
        if !above() {
            return;
        }
        let Some(mut held) = self.state.try_enter() else {
            return;
        };
        // Is it time to free a page?
        let free = held
            .empty
            .first()
            .filter(|ph| above() && idle_for(ph) > POOL_WAIT_GC);
        if let Some(ph) = free {
            held.p_remove(cfg, ph);
        }
        drop(held);
        if let Some(ph) = free {
            self.p_free(self.p_retire(ph));
        }
    }

    /// `pool_destroy`: the pool leaves the list and gives every page back; `panic(9)` while an
    /// item is out, or in the cache of a CPU that did not [`PoolCore::cache_flush`]. The record
    /// stays, since it is a `static`, with a limit of 0: a later get finds the pool at its
    /// limit.
    pub(crate) fn destroy(&'static self) {
        // First off the list, which the GC's sweep holds locked: a sweep in the middle of the
        // pool has items of its caches in hand, and they count as out until it is done.
        let mut pools = POOLS.write();
        pools.list.remove(self);
        pools.count -= 1;
        drop(pools);

        self.close();
        self.reclaim();
        let held = self.state.enter();
        kassert!(held.full.is_empty());
        kassert!(held.part.is_empty());
    }

    /// The part of [`PoolCore::destroy`] once no sweep can reach the pool: `panic(9)` while it is
    /// in use, then no more gets.
    fn close(&self) {
        self.cache_flush();
        let mut held = self.state.enter();
        if held.nout != 0 {
            hal_panic(format_args!(
                "pool_destroy: pool busy: still out: {}",
                held.nout
            ));
        }
        held.hardlimit = 0;
        held.minitems = 0;
        self.cfg.minpages.store(0, Ordering::Relaxed);
    }

    /// The items out, as `kern.pool` counts them (`kinfo_pool`'s `pr_nout`).
    pub(crate) fn nout(&self) -> u32 {
        match self.cache.get() {
            None => self.state.enter().nout,
            Some(_) => self.info().pr_nout,
        }
    }

    /// `pr_npages`.
    pub(crate) fn npages(&self) -> u32 {
        self.state.enter().npages
    }

    /// `pr_size`.
    pub(crate) fn size(&self) -> usize {
        self.cfg.size
    }

    /// `pr_serial`: the pool's number for `kern.pool`; 0 before [`PoolCore::register`].
    pub(crate) fn serial(&self) -> u32 {
        self.serial.load(Ordering::Relaxed)
    }

    /// `sysctl_dopool`'s `struct kinfo_pool`.
    pub(super) fn info(&self) -> KinfoPool {
        let st = self.state.enter();
        let cfg = &self.cfg;
        let mut pi = KinfoPool {
            pr_size: cfg.size as u32,
            pr_pgsize: cfg.pgsize as u32,
            pr_itemsperpage: cfg.itemsperpage,
            pr_minpages: cfg.minpages.load(Ordering::Relaxed),
            pr_maxpages: cfg.maxpages.load(Ordering::Relaxed),
            pr_hardlimit: st.hardlimit,
            pr_npages: st.npages,
            pr_nout: st.nout.wrapping_add(st.back),
            pr_nitems: st.nitems,
            pr_nget: st.nget,
            pr_nput: st.nput,
            pr_nfail: st.nfail,
            pr_npagealloc: cfg.npagealloc.load(Ordering::Relaxed),
            pr_npagefree: st.npagefree,
            pr_hiwat: st.hiwat,
            pr_nidle: u64::from(cfg.nidle.load(Ordering::Relaxed)),
            ..KinfoPool::default()
        };
        drop(st);
        if let Some(cache) = self.cache.get() {
            cache.pool_info(&mut pi);
        }
        pi
    }
}

/// How long the page of `ph` has been empty.
fn idle_for(ph: &PageHdr) -> u64 {
    mem_host()
        .uptime_nsec()
        .wrapping_sub(ph.timestamp.load(Ordering::Relaxed))
}

/// `arc4random_buf` of a word.
pub(super) fn random_word() -> usize {
    let mut w = [0; size_of::<usize>()];
    arc4random_buf(&mut w);
    usize::from_ne_bytes(w)
}

/// A page's `ph_magic`: random, but for the bit that says whether its free items are filled
/// (`pool_debug` when the page is made).
fn page_magic() -> usize {
    let magic = random_word();
    #[cfg(feature = "diagnostic")]
    let magic = if POOL_DEBUG.load(Ordering::Relaxed) != 0 {
        magic | MAGICBIT
    } else {
        magic & !MAGICBIT
    };
    magic
}

/// The pool numbered `serial` (`sysctl_dopool`'s walk).
fn by_serial(serial: u32) -> Option<&'static PoolCore> {
    POOLS.read().list.iter().find(|p| p.serial() == serial)
}

/// `pool_count` (`kern.pool.npools`).
pub fn npools() -> u32 {
    POOLS.read().count
}

/// The name of the pool numbered `serial` (`kern.pool.name.<serial>`).
pub fn name(serial: u32) -> Option<&'static str> {
    by_serial(serial).map(|p| p.cfg.wchan)
}

/// `kern.pool.pool.<serial>`.
pub fn info(serial: u32) -> Option<KinfoPool> {
    by_serial(serial).map(PoolCore::info)
}

/// `kern.pool.cache.<serial>` (`pool_cache_info`): `None` for no such pool, `Some(None)` for one
/// without caches.
pub fn cache_info(serial: u32) -> Option<Option<KinfoPoolCache>> {
    by_serial(serial).map(|p| p.cache.get().map(PoolCache::info))
}

/// `kern.pool.cache_cpus.<serial>` (`pool_cache_cpus_info`): each CPU's counters into `out`, as
/// many as fit and there are; the answers as [`cache_info`]'s.
pub fn cache_cpus(serial: u32, out: &mut [KinfoPoolCacheCpu]) -> Option<Option<()>> {
    by_serial(serial).map(|p| p.cache.get().map(|c| c.cpus_info(out)))
}

/// `pool_gc_pages`'s walk: what every pool has held idle for `POOL_WAIT_GC` goes back, one list
/// and one page of each at a time. Once a second, from the kernel's task.
pub fn gc_sweep() {
    let pools = POOLS.read();
    // The C's: "go to splvm until all pools _setipl properly".
    let _s = splraise(IPL_VM);
    for p in &pools.list {
        p.gc();
    }
}

/// `pool_reclaim_all`: every pool gives back its empty pages.
pub fn reclaim_all() {
    for p in &POOLS.read().list {
        p.reclaim();
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    use std::boxed::Box;
    use std::collections::BTreeSet;
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, vec};

    use super::*;
    use crate::cpu::intr::IPL_VM;
    use crate::testutil::{HostPages, clock_advance, install, set_may_wait, yields};

    const SEC: u64 = 1_000_000_000;

    /// A pool over a source of its own that gives `pages` pages, not on the list of pools.
    pub(in crate::mem) fn pool(
        size: usize,
        flags: i32,
        pages: usize,
    ) -> (&'static PoolCore, &'static HostPages) {
        install();
        let src: &'static HostPages = Box::leak(Box::new(HostPages::new(pages)));
        let p = PoolCore::new(size, 0, IPL_VM, flags, "test", Some(src));
        (Box::leak(Box::new(p)), src)
    }

    impl PoolCore {
        /// The pool's caches.
        pub(in crate::mem) fn cache(&self) -> Option<&PoolCache> {
            self.cache.get()
        }

        /// How many wait for an item.
        pub(in crate::mem) fn waiting(&self) -> u32 {
            self.nwaiting.load(Ordering::Relaxed)
        }

        /// [`PoolCore::destroy`] of a pool that was never registered: every page is back.
        pub(in crate::mem) fn destroy_unlisted(&self) {
            self.close();
            self.reclaim();
            assert_eq!(self.npages(), 0);
        }
    }

    /// `n` items, each filled with a byte of its own.
    fn take(p: &PoolCore, n: usize) -> Vec<NonNull<u8>> {
        (0..n)
            .map(|i| {
                let v = p.get(PR_NOWAIT).expect("an item");
                // SAFETY: the item is this test's, `size` bytes long.
                unsafe { v.as_ptr().write_bytes(i as u8, p.size()) };
                v
            })
            .collect()
    }

    /// Whether every item of [`take`] kept its bytes.
    fn intact(p: &PoolCore, items: &[NonNull<u8>]) -> bool {
        items.iter().enumerate().all(|(i, v)| {
            // SAFETY: as in `take`.
            unsafe { core::slice::from_raw_parts(v.as_ptr(), p.size()) }
                .iter()
                .all(|b| *b == i as u8)
        })
    }

    #[test]
    fn pages_are_cut_as_pool_init_cuts_them() {
        install();
        // size, align -> pr_size, pr_pgsize, pr_itemsperpage, header in the page.
        for (size, align, want) in [
            (1, 0, (16, 4096, 249, true)),
            (48, 0, (48, 4096, 83, true)),
            (50, 0, (56, 4096, 71, true)),
            // An alignment under a word's is a word's.
            (100, 1, (104, 4096, 38, true)),
            (100, 16, (112, 4096, 35, true)),
            (510, 2, (512, 4096, 8, false)),
            (100, 64, (128, 4096, 31, true)),
            (224, 0, (224, 4096, 17, true)),
            (256, 0, (256, 4096, 16, false)),
            (500, 0, (504, 4096, 8, false)),
            (1000, 0, (1000, 8192, 8, true)),
            (2048, 0, (2048, 16384, 8, false)),
            (8192, 4096, (8192, 65536, 8, false)),
        ] {
            let p = PoolCore::new(size, align, 0, 0, "cut", None);
            let i = p.info();
            assert_eq!(
                (i.pr_size, i.pr_pgsize, i.pr_itemsperpage, p.cfg.inpage()),
                want,
                "pool_init(size {size}, align {align})"
            );
            assert_eq!((i.pr_maxpages, i.pr_hardlimit), (8, u32::MAX));
        }
    }

    #[test]
    fn a_source_with_smaller_pages_shrinks_the_pools() {
        struct OnePage;
        impl PageSource for OnePage {
            fn alloc(&self, _: usize, _: bool, _: bool) -> Option<NonNull<u8>> {
                None
            }
            fn free(&self, _: NonNull<u8>, _: usize, _: bool) {}
            fn sizes(&self) -> usize {
                PAGE_SIZE | POOL_ALLOC_ALIGNED
            }
        }
        install();
        let p = PoolCore::new(2048, 0, 0, 0, "shrunk", Some(&OnePage));
        let i = p.info();
        assert_eq!((i.pr_pgsize, i.pr_itemsperpage), (4096, 2));
    }

    #[test]
    #[should_panic(expected = "pool_init: pool big item size 0x200008 > allocator sizes 0x1ff000")]
    fn an_item_larger_than_every_page_is_refused() {
        install();
        static SRC: HostPages = HostPages::new(0);
        let _ = PoolCore::new((1 << 21) + 1, 0, 0, 0, "big", Some(&SRC));
    }

    #[test]
    #[should_panic(expected = "pool_init: pool tiny: no page for items of 0x40 bytes in 0x401")]
    fn a_source_of_less_than_pages_is_refused() {
        struct Tiny;
        impl PageSource for Tiny {
            fn alloc(&self, _: usize, _: bool, _: bool) -> Option<NonNull<u8>> {
                None
            }
            fn free(&self, _: NonNull<u8>, _: usize, _: bool) {}
            fn sizes(&self) -> usize {
                1024 | POOL_ALLOC_ALIGNED
            }
        }
        install();
        let _ = PoolCore::new(64, 0, 0, 0, "tiny", Some(&Tiny));
    }

    #[test]
    #[should_panic(expected = "pool_init: pool far: items aligned to 0x2000, more than a page is")]
    fn an_alignment_over_a_page_is_refused() {
        install();
        let _ = PoolCore::new(8192, 8192, 0, 0, "far", None);
    }

    /// The GC's sweep holds the list of pools, and a `destroy` waits for it: the items of the
    /// caches that the sweep has in hand still count as out.
    #[test]
    fn a_destroy_waits_for_the_sweep_that_is_at_the_pool() {
        let (p, src) = pool(72, 0, 100);
        crate::mem::poolcache::percpu_init();
        p.cache_init();
        p.register();
        for v in take(p, 24) {
            p.put(v);
        }
        let cache = p.cache().expect("its caches");
        clock_advance(9 * SEC);
        let sweep = POOLS.read();
        // `PoolCore::gc`, stopped between its two steps.
        let list = cache.gc().expect("an idle list");
        // Whoever destroys a pool has its CPUs give their lists back.
        p.cache_flush();
        std::thread::scope(|s| {
            let gone = s.spawn(|| p.destroy());
            std::thread::sleep(std::time::Duration::from_millis(50));
            let waits = !gone.is_finished();
            p.cache_list_put(cache, list);
            drop(sweep);
            assert!(gone.join().is_ok(), "a pool with an item out");
            assert!(waits, "a pool destroyed in the middle of a sweep");
        });
        assert_eq!((p.npages(), src.out.load(Ordering::Relaxed)), (0, 0));
    }

    /// Pages that start so many bytes into aligned ones.
    struct Shifted(usize);
    impl PageSource for Shifted {
        fn alloc(&self, len: usize, _: bool, _: bool) -> Option<NonNull<u8>> {
            let block = Box::leak(vec![0u64; (len + 4096) / 4].into_boxed_slice());
            let at = block.as_mut_ptr().cast::<u8>();
            let to = at.addr().next_multiple_of(4096) + self.0 - at.addr();
            NonNull::new(at.wrapping_add(to))
        }
        fn free(&self, _: NonNull<u8>, _: usize, _: bool) {}
        fn sizes(&self) -> usize {
            PAGE_SIZE
        }
    }

    /// A page with its header elsewhere has to be aligned as the items are, no more.
    #[test]
    fn an_off_page_header_s_page_is_aligned_to_its_items() {
        install();
        static SRC: Shifted = Shifted(64);
        let p = PoolCore::new(64, 64, 0, 0, "shifted", Some(&SRC));
        assert!(!p.cfg.inpage());
        for v in take(&p, 200) {
            assert!(v.as_ptr().addr().is_multiple_of(64));
        }
        let p = PoolCore::new(128, 128, 0, 0, "shifted", Some(&SRC));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.get(PR_NOWAIT)));
        assert!(r.is_err(), "a page not aligned to the pool's items");
    }

    #[test]
    fn small_items_cycle_through_pages() {
        let (p, src) = pool(48, 0, 100);
        let items = take(p, 200);
        assert!(intact(p, &items));
        let i = p.info();
        assert_eq!((i.pr_npages, i.pr_nout, i.pr_nitems), (3, 200, 249));
        assert_eq!((i.pr_nget, i.pr_npagealloc, i.pr_nidle), (200, 3, 0));
        assert_eq!(src.out.load(Ordering::Relaxed), 3 * 4096);
        for v in items {
            p.put(v);
        }
        let i = p.info();
        assert_eq!((i.pr_nout, i.pr_nput, i.pr_nidle), (0, 200, 3));
        assert!(p.reclaim());
        assert!(!p.reclaim());
        let i = p.info();
        assert_eq!((i.pr_npages, i.pr_nitems, i.pr_npagefree), (0, 0, 3));
        assert_eq!((i.pr_hiwat, src.out.load(Ordering::Relaxed)), (3, 0));
    }

    #[test]
    fn large_items_keep_their_headers_in_phpool() {
        let (p, src) = pool(2048, 0, 100);
        assert!(!p.cfg.inpage());
        let mut items = take(p, 50);
        assert!(intact(p, &items));
        assert_eq!(p.npages(), 7);
        // Back in another order than they came: each finds its page through the tree.
        items.reverse();
        items.swap(3, 40);
        for v in items {
            p.put(v);
        }
        assert_eq!(p.nout(), 0);
        assert!(p.reclaim());
        assert_eq!(src.out.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_page_gives_every_item_once_and_in_no_fixed_order() {
        let (p, _) = pool(64, 0, 100);
        let per = p.info().pr_itemsperpage as usize;
        let mut orders = BTreeSet::new();
        for _ in 0..4 {
            let items = take(p, per);
            let mut sorted: Vec<_> = items.iter().map(|v| v.as_ptr().addr()).collect();
            let base = *sorted.iter().min().expect("items");
            orders.insert(sorted.iter().map(|a| a - base).collect::<Vec<_>>());
            sorted.sort_unstable();
            assert!(sorted.windows(2).all(|w| w[1] - w[0] == 64));
            assert_eq!(p.npages(), 1);
            for v in items {
                p.put(v);
            }
            p.reclaim();
        }
        assert!(orders.len() > 1);
    }

    #[test]
    fn each_new_page_starts_its_items_further() {
        let (p, _) = pool(504, 0, 100);
        // 8 items leave 64 bytes: 9 colours of 8.
        assert_eq!((p.info().pr_itemsperpage, p.cfg.maxcolors), (8, 9));
        let mut starts = Vec::new();
        for _ in 0..10 {
            let items = take(p, 8);
            starts.push(items.iter().map(|v| v.as_ptr().addr() % 4096).min());
        }
        let want: Vec<_> = (0..10).map(|n| Some(n % 9 * 8)).collect();
        assert_eq!(starts, want);
    }

    #[test]
    fn hard_limit_and_limitfail() {
        let (p, _) = pool(32, 0, 100);
        let items = take(p, 5);
        assert_eq!(p.set_hardlimit(4), Err(Errno::EINVAL));
        assert_eq!(p.set_hardlimit(5), Ok(()));
        assert_eq!(p.get(PR_NOWAIT), None);
        assert_eq!(p.get(PR_WAITOK | PR_LIMITFAIL), None);
        assert_eq!(p.get_idle(PR_NOWAIT), None);
        assert_eq!((p.info().pr_nfail, p.nout()), (2, 5));
        p.put(items[0]);
        assert!(p.get(PR_NOWAIT).is_some());
    }

    #[test]
    fn a_get_without_a_page_fails_and_leaves_no_count() {
        let (p, _) = pool(1000, 0, 1);
        let items = take(p, 8);
        assert_eq!(p.get(PR_NOWAIT), None);
        assert_eq!((p.info().pr_nfail, p.nout(), p.npages()), (1, 8, 1));
        drop(items);
    }

    #[test]
    fn get_idle_never_grows_the_pool() {
        let (p, _) = pool(48, 0, 100);
        assert_eq!(p.get_idle(PR_WAITOK), None);
        assert_eq!((p.npages(), p.info().pr_nfail), (0, 0));
        let v = take(p, 1);
        assert!(matches!(p.get_idle(PR_WAITOK), Some((_, false))));
        assert_eq!(p.nout(), 2);
        drop(v);
        let (rw, _) = pool(48, PR_WAITOK | PR_RWLOCK, 100);
        rw.prime(1);
        assert_eq!(rw.get_idle(PR_WAITOK), None);
    }

    #[test]
    fn setlowat_primes_pages_and_reclaim_keeps_them() {
        let (p, _) = pool(48, 0, 100);
        p.set_lowat(100);
        assert_eq!((p.npages(), p.info().pr_minpages), (2, 2));
        p.prime(83);
        assert_eq!(p.npages(), 3);
        assert!(p.reclaim());
        assert_eq!(p.npages(), 2);
        assert!(!p.reclaim());
        p.set_lowat(0);
        assert!(p.reclaim());
        assert_eq!(p.npages(), 0);
    }

    #[test]
    fn a_put_frees_a_page_only_over_the_high_water_and_after_a_second() {
        let (p, _) = pool(48, 0, 100);
        p.set_hiwat(1);
        assert_eq!(p.info().pr_maxpages, 1);
        let items = take(p, 3 * 83);
        for v in items {
            p.put(v);
        }
        // Three idle pages over a high water of one, but idle only since now.
        assert_eq!((p.npages(), p.info().pr_nidle), (3, 3));
        clock_advance(SEC);
        let v = take(p, 1);
        p.put(v[0]);
        assert_eq!(p.npages(), 3, "a second is not more than a second");
        clock_advance(1);
        let v = take(p, 1);
        p.put(v[0]);
        assert_eq!(p.npages(), 2);
    }

    #[test]
    fn a_waiting_get_is_given_the_next_item_that_comes_back() {
        let (p, _) = pool(48, 0, 100);
        assert_eq!(p.set_hardlimit(1), Ok(()));
        let v = take(p, 1)[0];
        std::thread::scope(|s| {
            let t = s.spawn(|| p.get(PR_WAITOK).map(|v| v.as_ptr().addr()));
            while p.nwaiting.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            p.put(v);
            assert_eq!(t.join().expect("the waiter"), Some(v.as_ptr().addr()));
        });
        // The hand-over never went through a get of its own: one item out, no failure.
        let i = p.info();
        assert_eq!((i.pr_nout, i.pr_nget, i.pr_nfail), (1, 2, 0));
        assert_eq!(p.nwaiting.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn waiting_gets_are_served_in_the_order_they_came() {
        let (p, _) = pool(48, 0, 100);
        assert_eq!(p.set_hardlimit(1), Ok(()));
        let v = take(p, 1)[0];
        let order = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for n in 0..4 {
                let order = &order;
                s.spawn(move || {
                    let v = p.get(PR_WAITOK).expect("an item");
                    order.lock().expect("the order").push(n);
                    p.put(v);
                });
                while p.nwaiting.load(Ordering::Relaxed) != n + 1 {
                    std::thread::yield_now();
                }
            }
            p.put(v);
        });
        assert_eq!(*order.lock().expect("the order"), [0, 1, 2, 3]);
        assert_eq!(p.nout(), 0);
    }

    #[test]
    fn more_waiters_than_a_batch_are_all_served_when_the_limit_moves() {
        const N: u32 = 21;
        let (p, _) = pool(48, 0, 100);
        assert_eq!(p.set_hardlimit(0), Ok(()));
        std::thread::scope(|s| {
            for _ in 0..N {
                s.spawn(|| assert!(p.get(PR_WAITOK).is_some()));
            }
            while p.nwaiting.load(Ordering::Relaxed) != N {
                std::thread::yield_now();
            }
            assert_eq!(p.set_hardlimit(N), Ok(()));
            p.wakeup();
        });
        assert_eq!((p.nout(), p.nwaiting.load(Ordering::Relaxed)), (N, 0));
    }

    #[test]
    fn a_waitok_get_the_source_refuses_waits_for_the_pool() {
        let (p, src) = pool(1000, PR_WAITOK, 0);
        std::thread::scope(|s| {
            let t = s.spawn(|| p.get(PR_WAITOK).is_some());
            while p.nwaiting.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            // The source can give again; pool_wakeup says so.
            src.left.store(1, Ordering::Relaxed);
            p.wakeup();
            assert!(t.join().expect("the waiter"));
        });
        assert_eq!((p.nout(), p.info().pr_nfail), (1, 0));
    }

    #[cfg(not(feature = "diagnostic"))]
    #[test]
    fn a_waitok_get_that_may_not_wait_fails_and_is_counted() {
        let (p, _) = pool(1000, PR_WAITOK, 0);
        set_may_wait(false);
        assert_eq!(p.get(PR_WAITOK), None);
        set_may_wait(true);
        assert_eq!((p.nout(), p.info().pr_nfail), (0, 1));
    }

    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "pool_get: cannot sleep for memory during boot")]
    fn a_waitok_get_that_may_not_wait_panics() {
        let (p, _) = pool(1000, PR_WAITOK, 0);
        set_may_wait(false);
        let _ = p.get(PR_WAITOK);
    }

    #[test]
    fn an_rwlock_pool_works_the_same() {
        let (p, _) = pool(128, PR_WAITOK | PR_RWLOCK, 100);
        let v: Vec<_> = (0..40)
            .map(|_| p.get(PR_WAITOK).expect("an item"))
            .collect();
        assert_eq!((p.nout(), p.npages()), (40, 2));
        for v in v {
            p.put(v);
        }
        assert!(p.reclaim());
        assert_eq!(p.npages(), 0);
    }

    #[test]
    #[should_panic(expected = "pool_do_get: test free list modified: page 0x")]
    fn a_write_after_the_put_is_seen_by_the_next_get() {
        let (p, _) = pool(48, 0, 100);
        let v = take(p, 1)[0];
        p.put(v);
        // SAFETY: the page is still the pool's memory; the write is the bug under test.
        unsafe { v.cast::<u64>().write(0xdead_beef) };
        let _ = p.get(PR_NOWAIT);
    }

    #[test]
    #[should_panic(expected = "pool_p_free: test free list modified")]
    fn a_page_given_back_has_its_free_items_checked() {
        let (p, _) = pool(48, 0, 100);
        let v = take(p, 1)[0];
        p.put(v);
        // SAFETY: as above.
        unsafe { v.cast::<u64>().write(0xdead_beef) };
        p.reclaim();
    }

    #[test]
    #[should_panic(expected = "free list modified: page 0x")]
    fn a_link_written_over_never_leaves_the_page() {
        let (p, _) = pool(48, 0, 100);
        let v = take(p, 1)[0];
        p.put(v);
        // SAFETY: as above: the second word, the link, and not the magic.
        unsafe { v.cast::<u64>().add(1).write(0x4141_4141) };
        let _ = take(p, 2);
    }

    /// A put item is written after its [`FreeSlot`], at the word `word`.
    #[cfg(feature = "diagnostic")]
    fn scribble(v: NonNull<u8>, word: usize) {
        // SAFETY: the page is still the pool's memory; the write is the bug under test.
        unsafe { v.cast::<u32>().add(word).write(0x4141_4141) };
    }

    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "; offset 0x2c=0x41414141")]
    fn a_write_inside_a_free_item_is_seen_by_the_next_get() {
        let _debug = debug(1);
        let (p, _) = pool(48, 0, 100);
        let v = take(p, 1)[0];
        p.put(v);
        scribble(v, 11);
        let _ = p.get(PR_NOWAIT);
    }

    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "pool_p_free: test free list modified")]
    fn a_page_given_back_has_the_text_of_its_free_items_checked() {
        let _debug = debug(1);
        let (p, _) = pool(48, 0, 100);
        let v = take(p, 1)[0];
        p.put(v);
        scribble(v, 4);
        p.reclaim();
    }

    /// The text covers 64 bytes after the header, of pages made while `pool_debug` is not 0,
    /// and a get looks at it while it still is.
    #[cfg(feature = "diagnostic")]
    #[test]
    fn what_the_text_does_not_cover_is_not_looked_at() {
        let plain = {
            let _debug = debug(0);
            let (p, _) = pool(128, 0, 100);
            let v = take(p, 1)[0];
            p.put(v);
            scribble(v, 8);
            (p, v)
        };
        let _debug = debug(1);
        assert_eq!(plain.0.get(PR_NOWAIT), Some(plain.1));
        let (p, _) = pool(128, 0, 100);
        let v = take(p, 1)[0];
        p.put(v);
        scribble(v, (16 + 64) / 4);
        assert_eq!(p.get(PR_NOWAIT), Some(v));
        p.put(v);
        scribble(v, 8);
        POOL_DEBUG.store(0, Ordering::Relaxed);
        assert_eq!(p.get(PR_NOWAIT), Some(v));
    }

    #[test]
    #[should_panic(expected = "pr_find_pagehead: test: ")]
    fn a_put_of_an_address_of_no_page_is_seen() {
        let (p, _) = pool(2048, 0, 100);
        let _v = take(p, 1);
        // An off-page pool looks the address up; it is never read.
        p.put(NonNull::new(ptr::without_provenance_mut(16)).expect("an address"));
    }

    #[cfg(feature = "diagnostic")]
    #[test]
    #[should_panic(expected = "pool_do_put: test: double pool_put: 0x")]
    fn a_double_put_is_seen_under_pool_debug() {
        let (p, _) = pool(48, 0, 100);
        let v = take(p, 2);
        let _debug = debug(1);
        p.put(v[0]);
        p.put(v[0]);
    }

    /// `kern.pool_debug` at `to` until it is dropped, for one test at a time.
    pub(in crate::mem) struct Debug(
        #[expect(dead_code, reason = "held for its drop")] MutexGuard<'static, ()>,
    );

    pub(in crate::mem) fn debug(to: i32) -> Debug {
        static TURN: Mutex<()> = Mutex::new(());
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        POOL_DEBUG.store(to, Ordering::Relaxed);
        Debug(turn)
    }

    impl Drop for Debug {
        fn drop(&mut self) {
            POOL_DEBUG.store(0, Ordering::Relaxed);
        }
    }

    #[test]
    fn pool_debug_2_makes_a_waiting_get_yield() {
        let (p, _) = pool(48, 0, 100);
        let before = yields();
        let _debug = debug(2);
        assert!(p.get(PR_NOWAIT).is_some());
        assert_eq!(yields(), before);
        assert!(p.get(PR_WAITOK).is_some());
        assert_eq!(yields(), before + 1);
        assert!(matches!(p.get_idle(PR_WAITOK), Some((_, true))));
        assert_eq!(
            yields(),
            before + 1,
            "get_idle leaves the yield to its caller"
        );
    }

    #[test]
    fn a_pool_is_listed_by_its_serial_until_it_is_destroyed() {
        install();
        static SRC: HostPages = HostPages::new(100);
        let new = |name| -> &'static PoolCore {
            Box::leak(Box::new(PoolCore::new(48, 0, 0, 0, name, Some(&SRC))))
        };
        let (a, b) = (new("lista"), new("listb"));
        assert_eq!(a.serial(), 0);
        a.register();
        b.register();
        assert!(a.serial() < b.serial());
        assert_eq!(name(a.serial()), Some("lista"));
        assert_eq!(name(b.serial()), Some("listb"));
        assert_eq!(name(phpool().serial()), Some("phpool"));
        assert!(phpool().serial() < a.serial());
        assert!(npools() >= 3);

        let v = take(a, 1);
        let i = info(a.serial()).expect("lista");
        assert_eq!((i.pr_nout, i.pr_size, i.pr_npages), (1, 48, 1));
        assert_ne!(info(b.serial()), Some(i));
        a.put(v[0]);
        a.destroy();
        assert_eq!((name(a.serial()), a.npages()), (None, 0));
        assert_eq!(a.get(PR_NOWAIT), None);
        assert_eq!(name(b.serial()), Some("listb"));
        b.destroy();
    }

    #[test]
    #[should_panic(expected = "pool_destroy: pool busy: still out: 2")]
    fn a_pool_with_items_out_is_not_destroyed() {
        let (p, _) = pool(48, 0, 100);
        p.register();
        let _v = take(p, 2);
        p.destroy();
    }

    #[test]
    fn threads_share_a_pool_without_sharing_an_item() {
        let (p, src) = pool(48, 0, 1000);
        std::thread::scope(|s| {
            for t in 0..4u8 {
                s.spawn(move || {
                    for round in 0..200 {
                        let items: Vec<_> = (0..1 + round % 90)
                            .map(|_| p.get(PR_NOWAIT).expect("an item"))
                            .collect();
                        for v in &items {
                            // SAFETY: the item is this thread's.
                            unsafe { v.as_ptr().write_bytes(t, 48) };
                        }
                        for v in items {
                            // SAFETY: as above.
                            let b = unsafe { core::slice::from_raw_parts(v.as_ptr(), 48) };
                            assert_eq!(b, vec![t; 48]);
                            p.put(v);
                        }
                    }
                });
            }
        });
        assert_eq!(p.nout(), 0);
        p.reclaim();
        assert_eq!(src.out.load(Ordering::Relaxed), 0);
    }
}
/* </TESTS> */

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

/*
 * Copyright (c) 1987, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)kern_malloc.c	8.3 (Berkeley) 1/4/94
 */

/*
 * Copyright (c) 1987, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)malloc.h	8.5 (Berkeley) 5/3/95
 */
/* </LICENSES> */

/* <CODE> */
//! `malloc(9)` itself: the buckets, the pages behind them and the statistics of each type.
//!
//! Upstream: sys/kern/kern_malloc.c @ 3ce1f3f79392
//! Upstream: sys/sys/malloc.h @ 3ce1f3f79392
//! LZ: sys/kern/kern_malloc.rs@e8249449d905
//! LZ: sys/sys/malloc.rs@e8249449d905
//!
//! A request of up to [`MAXALLOCSAVE`] bytes takes a block of the next power of two (16 bytes
//! at least) from that size's bucket: a list of free blocks, filled with a page's worth (two
//! pages for the largest) when it is empty and whose pages are never given back. A larger one
//! takes whole pages and its `free` gives them back. `kmemusage` has a record per page of
//! `kmem_map`: which bucket the page belongs to, and how many of its blocks are free, or how
//! many pages the block has. Under [`KMEMSTATS`] each type (`M_DEVBUF`, `M_TEMP`, ...) is
//! counted, and one that holds 60 % of the arena waits for its own frees, or fails.
//!
//! This module is the machinery; nothing outside `hal::mem` sees a block as an address. The
//! kernel's blocks are [`MBox`](crate::mem::malloc::MBox),
//! [`MArray`](crate::mem::malloc::MArray) and [`MArc`](crate::mem::malloc::MArc), and what
//! `alloc::boxed::Box` and `Vec` hold, through [`galloc`](crate::mem::galloc).
//!
//! ## Who owns the memory
//!
//! - A page is `malloc(9)`'s from [`PageSource::alloc`] (its alignment and length checked by
//!   [`source_page`]) until [`PageSource::free`], which only a block of whole pages reaches.
//!   `kmemusage` names the bucket of the first page of each run while it is `malloc(9)`'s and
//!   says 0 for every other page: before a run comes, and again before one goes back. An arena
//!   starts with 0 for every page, whatever its table said ([`Kmem::init`]): a page has no
//!   bucket until this arena took it from the source.
//! - A block is its holder's from the `malloc` that returned it to the `free` that takes it
//!   back; in between nothing here reads or writes it. The crate's typed handles and the global
//!   allocator are the only holders: each is made from one `malloc` and consumed by one `free`,
//!   so an address given to [`Kmem::free`] is a block's, out until now, whose last reference is
//!   gone.
//! - A free block is named only by its bucket's list, inside the mutex. Its first 16 bytes
//!   ([`FreeBlock`]) are the list's, and under `diagnostic` its first 64 hold the known text.
//!
//! ## Redesign
//! - `bucket[]`, `kmemstats[]`, `kmemusage`, `kmembase` and `kmemlimit`, globals that a comment
//!   puts under `malloc_mtx` -> [`State`], inside the mutex.
//! - `struct kmembuckets` and `struct kmemstats` are both the live counters and what
//!   `kern.malloc` copies out: here `sysdefs`' records, plain integers under the mutex. The
//!   head of the free list is beside its record ([`Bucket`]), whose `kb_freelist` is therefore
//!   always the zeros the C writes over the copy.
//! - `XSIMPLEQ` of the free blocks -> [`State::push_tail`] and its kin over addresses: a block
//!   is looked up in `kmemusage` before its link is read, so a link that was written over is
//!   `panic(9)` ("malloc: wrong bucket", the C's check, which the C makes after it used the
//!   link) and never a read outside the bucket's pages.
//! - `KMEMSTATS` is a constant the code tests instead of `#ifdef`s around it: both kernels
//!   are compiled by every build.
//! - `mallocarray`'s product and its overflow test are `MArray::new`'s (`hal::mem::malloc`),
//!   its one caller.
//! - `ratecheck(9)` of the "allocation too large" line is its one comparison, over the clock
//!   the pools read (`MemHost::uptime_nsec`): the kernel's is above this crate.
//!
//! ## Deviations
//! - `free` checks its address, and that the page is `malloc(9)`'s, with or without
//!   `DIAGNOSTIC`. The C looks at the range under `DIAGNOSTIC` only; a second `free` of a block
//!   of whole pages finds a page of bucket 0 there, and goes on to put an unmapped address on
//!   the list of one-byte blocks: here it is `panic(9)`.
//! - `uvm_map_checkprot` of the next free block (`DIAGNOSTIC`: is it still mapped writable
//!   memory?) is asked of `kmemusage`: whether the block is one of a page of this bucket, which
//!   refuses every address the map refuses, and more. The line it prints names the word of the
//!   link, where the C subtracts a stack address from the bucket's (`docs/OPENBSD_BUGS.md`,
//!   1150).
//! - `TRACEPOINT(uvm, malloc)` and `(uvm, free)`: dt(4) is not here.
//! - `malloc_printit` (ddb's `show malloc`) is not here, as in LZ: ddb's stub stays visible.

use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};

use crate::arch::current::param::{PAGE_SHIFT, PAGE_SIZE};
use crate::assert::{hal_panic, kassert};
use crate::cpu::intr::IPL_VM;
use crate::mem::memhost::{PoolPages, mem_host};
#[cfg(feature = "diagnostic")]
use crate::mem::poison::{self, POISON_SIZE};
#[cfg(feature = "diagnostic")]
use crate::mem::pool::POOL_DEBUG;
use crate::mem::pool::{PageSource, source_page};
use crate::mem::poolcore::random_word;
use crate::prf::printf;
use crate::sync::mutex::{Mutexed, MutexedGuard};
#[cfg(feature = "diagnostic")]
use crate::sync::sleep::assertwaitok;
use crate::sync::sleep::{PSWP, wakeup};
use crate::vm::param::{atop, ptoa, round_page};
use crate::vm::uvmexp::UVMEXP;
use sysdefs::base::malloc::{
    INITKMEMNAMES, Kmembuckets, Kmemstats, M_CANFAIL, M_LAST, M_NOWAIT, M_WAITOK, M_ZERO, MINBUCKET,
};
#[cfg(feature = "diagnostic")]
use sysdefs::base::malloc::{M_FREE, MINALLOCSIZE};

/// `option KMEMSTATS`: whether the types are counted and limited.
pub const KMEMSTATS: bool = cfg!(feature = "kmemstats");

/// `MAXALLOCSAVE`: the largest request a bucket serves.
pub const MAXALLOCSAVE: usize = 2 * PAGE_SIZE;

/// `MALLOC_MAX`: the largest request.
pub const MALLOC_MAX: usize = 65535 * PAGE_SIZE;

/// The first bucket, of the smallest blocks.
const FIRST: usize = MINBUCKET as usize;

/// `MINBUCKET + 16`: the buckets, those below the first never used.
const NBUCKETS: usize = FIRST + 16;

/// The memory types.
const NTYPES: usize = M_LAST as usize;

/// `malloc_errintvl`: the least time between two "allocation too large" lines, in nanoseconds.
const MALLOC_ERRINTVL: u64 = 5_000_000_000;

/// `BUCKETINDX(sz)`: the bucket of a request of `sz` bytes. Past the last bucket's size it is
/// still the last: a block of whole pages is counted there.
#[inline]
pub(crate) const fn bucketindx(sz: usize) -> usize {
    let mut b = 7 + FIRST;
    let mut d = 4;
    while d != 0 {
        if sz <= 1 << b {
            b -= d;
        } else {
            b += d;
        }
        d >>= 1;
    }
    if sz <= 1 << b { b } else { b + 1 }
}

/// `memname[type]`, `"???"` for a number with no name.
fn memname(ty: i32) -> &'static str {
    usize::try_from(ty)
        .ok()
        .and_then(|t| *INITKMEMNAMES.get(t)?)
        .unwrap_or("???")
}

/// `struct kmemusage`: one page of `kmem_map`. Written under `malloc_mtx`; atomics only because
/// the table is lent as a shared slice.
#[repr(C)]
#[derive(Debug, Default)]
pub struct Kmemusage {
    /// `ku_indx`: the bucket of the block or blocks that start in the page, 0 for none.
    indx: AtomicU16,
    /// `ku_freecnt`, the page's free blocks, or `ku_pagecnt`, the pages of the block.
    count: AtomicU16,
}

const _: () = assert!(size_of::<Kmemusage>() == 4);

impl Kmemusage {
    /// A page of no block.
    pub const fn new() -> Self {
        Self {
            indx: AtomicU16::new(0),
            count: AtomicU16::new(0),
        }
    }

    fn bucket(&self) -> usize {
        self.indx.load(Ordering::Relaxed).into()
    }

    fn count(&self) -> u16 {
        self.count.load(Ordering::Relaxed)
    }

    fn set(&self, indx: usize, count: usize) {
        self.indx.store(indx as u16, Ordering::Relaxed);
        self.set_count(count as u16);
    }

    fn set_count(&self, count: u16) {
        self.count.store(count, Ordering::Relaxed);
    }
}

/// `struct kmem_freelist`: the first bytes of a free block. "Normally the freelist structure is
/// used only to hold the list pointer", which is kept away from the first eight bytes: those
/// are the ones a write after the `free` hits most often.
#[repr(C)]
struct FreeBlock {
    /// `kf_spare0`: the known text's word while the block looks free (`DIAGNOSTIC`).
    spare0: AtomicU32,
    /// `kf_type`: what it was freed as (`DIAGNOSTIC`).
    ty: AtomicU16,
    /// `kf_spare1`.
    spare1: AtomicU16,
    /// `kf_flist`: the next free block's address (0 for none) XOR the bucket's cookie.
    next: AtomicUsize,
}

// kmeminit's "minbucket too small/struct freelist too big".
const _: () =
    assert!(size_of::<FreeBlock>() <= 1 << FIRST && align_of::<FreeBlock>() <= 1 << FIRST);

/// A bucket: its free blocks and its record.
struct Bucket {
    /// `kb_freelist`'s first block's address (0 for none) XOR `cookie`.
    first: usize,
    /// Its last block's address; meaningless while there is none.
    last: usize,
    /// Its cookie.
    cookie: usize,
    /// `struct kmembuckets`, but for the list.
    kb: Kmembuckets,
}

/// What `malloc_mtx` guards.
struct State {
    /// `bucket[]`.
    bucket: [Bucket; NBUCKETS],
    /// `kmemstats[]`.
    types: [Kmemstats; NTYPES],
    /// `kmemusage`: a record for each page from `base`.
    usage: &'static [Kmemusage],
    /// `kmembase`.
    base: usize,
}

/// A type's record of no use.
const NO_STATS: Kmemstats = Kmemstats {
    ks_inuse: 0,
    ks_calls: 0,
    ks_memuse: 0,
    ks_limblocks: 0,
    _pad0: [0; 6],
    ks_maxused: 0,
    ks_limit: 0,
    ks_size: 0,
    ks_spare: 0,
};

/// An empty bucket.
const NO_BUCKET: Bucket = Bucket {
    first: 0,
    last: 0,
    cookie: 0,
    kb: Kmembuckets {
        kb_freelist: [0; 3],
        kb_calls: 0,
        kb_total: 0,
        kb_totalfree: 0,
        kb_elmpercl: 0,
        kb_highwat: 0,
        kb_couldfree: 0,
    },
};

/// Whom to wake once the mutex is left: the sleepers of a type that came back under its limit.
/// The channel is the record's address, as the C's.
#[must_use]
struct Wake(Option<*const Kmemstats>);

impl Wake {
    /// `if (wake) wakeup(ksp)`, with no mutex held.
    fn wakeup(self) {
        if let Some(ksp) = self.0 {
            wakeup(ksp);
        }
    }
}

impl State {
    const fn new() -> Self {
        Self {
            bucket: [NO_BUCKET; NBUCKETS],
            types: [NO_STATS; NTYPES],
            usage: &[],
            base: 0,
        }
    }

    /// `btokup(addr)`: the record of the page that holds `addr`, `None` outside `kmem_map`.
    #[inline]
    fn btokup(&self, addr: usize) -> Option<&'static Kmemusage> {
        self.usage.get(addr.checked_sub(self.base)? >> PAGE_SHIFT)
    }

    /// The record of the page of the block at `addr`, when a block of bucket `indx` can start
    /// there: the page is that bucket's and the address a multiple of its blocks' size (of a
    /// page, for a block that is larger).
    #[inline]
    fn block_of(&self, indx: usize, addr: usize) -> Option<&'static Kmemusage> {
        let kup = self.btokup(addr)?;
        (kup.bucket() == indx && addr & ((1 << indx.min(PAGE_SHIFT)) - 1) == 0).then_some(kup)
    }

    /// The first bytes of the free block of bucket `indx` at `addr`.
    #[inline]
    fn block(&self, indx: usize, addr: usize) -> &FreeBlock {
        kassert!(indx >= FIRST && self.block_of(indx, addr).is_some());
        // SAFETY: every caller has `addr` from one of three places. A page the source has just
        // given, or a block given back whose page `free` looked up: then `kmemusage` says the
        // page is bucket `indx`'s, and the address is the start of one of the blocks `fill` cut
        // it into: the records are this arena's own, since `init` clears the table it is given
        // and nothing else writes one but `malloc` and `free`, under the mutex. Or a link of the
        // bucket's list, or its first: then `block_of` has just answered that the page is bucket
        // `indx`'s and that a block can start there. Or `last`, which `push_tail` names without
        // looking it up again while the list has a block: it is an address that a push of this
        // bucket named here, as one of the first two, and the page of a block of a bucket stays
        // that bucket's for good. It is still on the list, since blocks leave it from its start
        // and the last one's leaving empties it (through links that only a holder's write after
        // its `free` can change, which is not safe code's to do); both words are the state's
        // own, in no block's bytes, and `init` empties every list with the records.
        //
        // So `addr` is aligned to 16 at least, and the 16 bytes are inside a page that
        // `source_page` checked, whose provenance `pages` exposed and which is never given back
        // (`free` returns only blocks past `MAXALLOCSAVE`, whose pages are on no list). The
        // bytes are the allocator's to name: the block is free, or its last holder has just
        // given it up (`free` consumes the one handle to it), or nobody has seen it yet; and
        // `&self` is the state inside the mutex, so no other CPU has a block of the list. What
        // is read is any bytes, which are valid integers, and what is written goes through
        // atomics, so even a holder that still writes after its `free` changes a value and
        // nothing else.
        unsafe { &*ptr::with_exposed_provenance::<FreeBlock>(addr) }
    }

    /// The first words of the free block of bucket `indx` at `addr`, as far as they are filled
    /// with the known text and looked at.
    #[cfg(feature = "diagnostic")]
    fn words(&self, indx: usize, addr: usize) -> &[AtomicU32] {
        let len = (1usize << indx).min(POISON_SIZE) / size_of::<AtomicU32>();
        let first = ptr::from_ref(self.block(indx, addr)).addr();
        // SAFETY: as in `block`, which has just named the block's first 16 bytes, for the
        // block's whole length or its first 64 bytes: a block of bucket `indx` has `1 << indx`
        // bytes, all of them inside the run it was cut from, whose provenance was exposed. The
        // words are aligned (the block is, to 16), any bytes are a valid `AtomicU32`, and all
        // reads and writes of them are atomic.
        unsafe { core::slice::from_raw_parts(ptr::with_exposed_provenance(first), len) }
    }

    /// `XSIMPLEQ_INSERT_HEAD`.
    #[inline]
    fn push_head(&mut self, indx: usize, addr: usize) {
        let b = &self.bucket[indx];
        let (first, cookie) = (b.first, b.cookie);
        self.block(indx, addr).next.store(first, Ordering::Relaxed);
        let b = &mut self.bucket[indx];
        if first == cookie {
            b.last = addr;
        }
        b.first = addr ^ cookie;
    }

    /// `XSIMPLEQ_INSERT_TAIL`.
    #[inline]
    fn push_tail(&mut self, indx: usize, addr: usize) {
        let b = &self.bucket[indx];
        let (first, last, cookie) = (b.first, b.last, b.cookie);
        self.block(indx, addr).next.store(cookie, Ordering::Relaxed);
        if first != cookie {
            self.block(indx, last)
                .next
                .store(addr ^ cookie, Ordering::Relaxed);
        }
        let b = &mut self.bucket[indx];
        if first == cookie {
            b.first = addr ^ cookie;
        }
        b.last = addr;
    }

    /// Whether the bucket has a free block.
    #[inline]
    fn has_free(&self, indx: usize) -> bool {
        self.bucket[indx].first != self.bucket[indx].cookie
    }

    /// `malloc`'s loop over a fresh run of `len` bytes at `va`: it is cut into bucket `indx`'s
    /// blocks from its end, so that the list gives them from its start.
    fn fill(&mut self, indx: usize, va: usize, len: usize) {
        let size = 1usize << indx;
        let mut cp = va + len - size;
        loop {
            #[cfg(feature = "diagnostic")]
            {
                // Known text, to detect modification after freeing.
                poison::fill(cp, self.words(indx, cp));
                self.block(indx, cp)
                    .ty
                    .store(M_FREE as u16, Ordering::Relaxed);
            }
            self.push_head(indx, cp);
            if cp <= va {
                return;
            }
            cp -= size;
        }
    }

    /// Takes the first free block of bucket `indx`, for a request of `size` bytes; `fresh`
    /// when its page came for this request. The bucket has one.
    #[inline]
    fn take(&mut self, indx: usize, size: usize, fresh: bool) -> usize {
        let addr = self.bucket[indx].first ^ self.bucket[indx].cookie;
        // The C reads the block first and looks at its page after (and only under KMEMSTATS).
        let Some(kup) = self.block_of(indx, addr) else {
            hal_panic(format_args!("malloc: wrong bucket"))
        };
        if KMEMSTATS {
            let free = kup.count();
            if free == 0 {
                hal_panic(format_args!("malloc: lost data"));
            }
            kup.set_count(free - 1);
            self.bucket[indx].kb.kb_totalfree -= 1;
        }
        self.bucket[indx].first = self.block(indx, addr).next.load(Ordering::Relaxed);
        #[cfg(feature = "diagnostic")]
        self.check_unwritten(indx, addr, size, fresh);
        #[cfg(not(feature = "diagnostic"))]
        let _ = (size, fresh);
        addr
    }

    /// `malloc`'s `DIAGNOSTIC` half: the block at `addr`, off the list now, still has the text
    /// `free` left in it, and the next one is a block.
    #[cfg(feature = "diagnostic")]
    fn check_unwritten(&self, indx: usize, addr: usize, size: usize, fresh: bool) {
        const HEAD: usize = size_of::<FreeBlock>() / size_of::<u32>();
        let block = self.block(indx, addr);
        let savedtype = memname(block.ty.load(Ordering::Relaxed).cast_signed().into());
        let next = self.bucket[indx].first ^ self.bucket[indx].cookie;
        if !fresh && self.has_free(indx) && self.block_of(indx, next).is_none() {
            printf(format_args!(
                "Data modified on freelist: word {} of object {addr:#x} size {size:#x} \
                 previous type {savedtype} (invalid addr {next:#x})\n",
                core::mem::offset_of!(FreeBlock, next) / size_of::<u32>()
            ));
        }
        // The words the list used get the text again, then all of them are looked at.
        let words = self.words(indx, addr);
        poison::fill(addr, &words[..HEAD]);
        if !fresh && let Some(w) = poison::check(addr, words) {
            hal_panic(format_args!(
                "Data modified on freelist: word {} of object {addr:#x} size {size:#x} \
                 previous type {savedtype} ({:#x} != {:#x})",
                w.offset / size_of::<u32>(),
                w.found,
                w.poison
            ));
        }
        block.spare0.store(0, Ordering::Relaxed);
    }

    /// `free`'s `DIAGNOSTIC` half on the block itself: it is not free already; then the text
    /// that makes it look so, and what it was freed as.
    #[cfg(feature = "diagnostic")]
    fn mark_free(&self, indx: usize, addr: usize, ty: i32) {
        let words = self.words(indx, addr);
        // The first word says whether it looks free, before the list is searched.
        if poison::check(addr, &words[..1]).is_none() {
            let cookie = self.bucket[indx].cookie;
            let mut at = self.bucket[indx].first ^ cookie;
            while self.block_of(indx, at).is_some() {
                if at == addr {
                    printf(format_args!("multiply freed item {addr:#x}\n"));
                    hal_panic(format_args!("free: duplicated free"));
                }
                at = self.block(indx, at).next.load(Ordering::Relaxed) ^ cookie;
            }
        }
        poison::fill(addr, words);
        self.block(indx, addr)
            .ty
            .store(ty as u16, Ordering::Relaxed);
    }

    /// `ks_memuse -= size`, and whether that brings the type back under its limit.
    #[inline]
    fn uncharge(&mut self, ty: usize, size: usize) -> Wake {
        let size = size as i64;
        let ks = &mut self.types[ty];
        ks.ks_memuse -= size;
        let wake = ks.ks_memuse + size >= ks.ks_limit && ks.ks_memuse < ks.ks_limit;
        Wake(wake.then_some(ptr::from_ref(ks)))
    }

    /// `malloc`'s `out:`: a block of bucket `indx` goes out as `ty`.
    #[inline]
    fn count_out(&mut self, indx: usize, ty: usize) {
        self.bucket[indx].kb.kb_calls += 1;
        let ks = &mut self.types[ty];
        ks.ks_inuse += 1;
        ks.ks_calls += 1;
        ks.ks_maxused = ks.ks_maxused.max(ks.ks_memuse);
    }
}

/// `free`'s checks of what its caller says it gives back (`DIAGNOSTIC`): `freedsize` bytes at
/// `addr`, in a block of `size` bytes of bucket `indx`.
#[cfg(feature = "diagnostic")]
fn check_freed(indx: usize, addr: usize, size: usize, ty: i32, freedsize: usize) {
    if freedsize != 0 && freedsize > size {
        hal_panic(format_args!(
            "free: size too large {freedsize} > {size} ({addr:#x}) type {}",
            memname(ty)
        ));
    }
    if freedsize != 0 && size > MINALLOCSIZE && freedsize <= size / 2 {
        hal_panic(format_args!(
            "free: size too small {freedsize} <= {size} / 2 ({addr:#x}) type {}",
            memname(ty)
        ));
    }
    // Returns of data that do not point to the beginning of the allocation (addrmask[]).
    let mask = (1usize << indx.min(PAGE_SHIFT)) - 1;
    if addr & mask != 0 {
        hal_panic(format_args!(
            "free: unaligned addr {addr:#x}, size {size}, type {}, mask {mask}",
            memname(ty)
        ));
    }
}

/// `malloc(9)`: see the module's notes. One for the kernel ([`KMEM`]); the tests make theirs.
pub(crate) struct Kmem {
    /// `malloc_mtx` with what it guards.
    state: Mutexed<State>,
    /// `malloc_lasterr`: when the last "allocation too large" line was printed.
    lasterr: Mutexed<Option<u64>>,
    /// `nkmempages`, once [`Kmem::init`] ran.
    nkmempages: AtomicU32,
    /// Where the pages come from, `None` for the kernel's `kmem_map`.
    source: Option<&'static dyn PageSource>,
}

impl Kmem {
    /// An allocator with no arena yet: until [`Kmem::init`] every type is at its limit, 0.
    pub(crate) const fn new(source: Option<&'static dyn PageSource>) -> Self {
        Self {
            state: Mutexed::new(IPL_VM, State::new()),
            lasterr: Mutexed::new(IPL_VM, None),
            nkmempages: AtomicU32::new(0),
            source,
        }
    }

    /// `kmeminit`, but for the map: the arena is `[base, limit)`, `usage` its `kmemusage`,
    /// whose records all start as those of pages with no block.
    ///
    /// Once in the kernel, where another call is `panic(9)`. A host test may call it again, for
    /// another memory: whatever was allocated before is forgotten, and the `free` of a block of
    /// it is the `panic(9)` of a page with no block, never a block on a list.
    pub(crate) fn init(
        &self,
        base: usize,
        limit: usize,
        nkmempages: usize,
        usage: &'static [Kmemusage],
    ) {
        let pages = atop(limit.saturating_sub(base));
        let Some(usage) = usage.get(..pages).filter(|_| base == round_page(base)) else {
            hal_panic(format_args!(
                "kmeminit: {} kmemusage for [{base:#x}, {limit:#x})",
                usage.len()
            ))
        };
        let mut st = self.state.lock();
        if cfg!(target_os = "none") && !st.usage.is_empty() {
            hal_panic(format_args!("kmem_init: called twice"));
        }
        // The caller's table may be one that an arena used: what it says of a page is that
        // arena's, and `State::block` believes the records.
        for ku in usage {
            ku.set(0, 0);
        }
        for (indx, b) in st.bucket.iter_mut().enumerate() {
            *b = NO_BUCKET;
            b.cookie = random_word();
            b.first = b.cookie;
            if KMEMSTATS {
                b.kb.kb_elmpercl = (PAGE_SIZE >> indx).max(1) as u64;
                b.kb.kb_highwat = 5 * b.kb.kb_elmpercl;
            }
        }
        for ks in &mut st.types {
            *ks = NO_STATS;
            if KMEMSTATS {
                ks.ks_limit = nkmempages as i64 * PAGE_SIZE as i64 * 6 / 10;
            }
        }
        st.usage = usage;
        st.base = base;
        self.nkmempages.store(nkmempages as u32, Ordering::Relaxed);
    }

    /// `ratecheck(&malloc_lasterr, &malloc_errintvl)`.
    fn says_too_large(&self) -> bool {
        let now = mem_host().uptime_nsec();
        let mut last = self.lasterr.lock();
        let say = last.is_none_or(|then| now.saturating_sub(then) >= MALLOC_ERRINTVL);
        if say {
            *last = Some(now);
        }
        say
    }

    /// `kmemstats[type]`'s place.
    #[inline]
    fn type_index(ty: i32, who: &str) -> usize {
        // 0 is `M_FREE` and 1 is no type.
        match usize::try_from(ty) {
            Ok(t) if t > 1 && t < NTYPES => t,
            _ => hal_panic(format_args!("{who}: bogus type {ty}")),
        }
    }

    /// `malloc(size, ty, flags)`: a block of at least `size` bytes, aligned to 16 and, up to a
    /// page, to the next power of two of `size`. Its bytes are whatever they were, or zero under
    /// `M_ZERO`.
    ///
    /// `None` under `M_NOWAIT` when the type is at its limit or there is no page, and under
    /// `M_CANFAIL` for a request past [`MALLOC_MAX`] or that `kmem_map` has no room for;
    /// `M_WAITOK` alone sleeps for either.
    #[inline]
    pub(crate) fn malloc(&self, size: usize, ty: i32, flags: i32) -> Option<NonNull<u8>> {
        let t = if KMEMSTATS {
            Self::type_index(ty, "malloc")
        } else {
            0
        };
        kassert!(flags & (M_WAITOK | M_NOWAIT) != 0);
        #[cfg(feature = "diagnostic")]
        if flags & M_NOWAIT == 0 {
            assertwaitok();
            if POOL_DEBUG.load(Ordering::Relaxed) == 2 {
                mem_host().yield_now();
            }
        }
        if size > MALLOC_MAX {
            return self.too_large(size, ty, flags);
        }

        let indx = bucketindx(size);
        let allocsize = if size > MAXALLOCSAVE {
            round_page(size)
        } else {
            1 << indx
        };
        let mut st = self.state.lock();
        if KMEMSTATS {
            if st.types[t].ks_memuse >= st.types[t].ks_limit {
                st = Self::wait_for_limit(st, ty, t, flags)?;
            }
            let ks = &mut st.types[t];
            ks.ks_memuse += allocsize as i64; // account for this early
            ks.ks_size |= 1 << indx;
        }
        let va = if st.has_free(indx) {
            let addr = st.take(indx, size, false);
            NonNull::new(ptr::with_exposed_provenance_mut(addr))
        } else {
            drop(st);
            let va = self.pages(t, allocsize, flags)?;
            st = self.state.lock();
            Some(Self::add_pages(&mut st, indx, va, allocsize, size))
        };
        if KMEMSTATS {
            st.count_out(indx, t);
        }
        drop(st);

        if flags & M_ZERO != 0
            && let Some(va) = va
        {
            // SAFETY: the block is `allocsize` bytes, at least `size`, of pages that are the
            // allocator's: a bucket's block just taken off its list, or a whole run just given
            // by the source. Nothing names it but `va`, which this call has not returned yet, so
            // the write races with nothing and drops nothing.
            unsafe { va.as_ptr().write_bytes(0, size) };
        }
        va
    }

    /// `malloc`'s answer to a request past [`MALLOC_MAX`].
    #[cold]
    #[inline(never)]
    fn too_large(&self, size: usize, ty: i32, flags: i32) -> Option<NonNull<u8>> {
        if flags & M_CANFAIL == 0 {
            hal_panic(format_args!(
                "malloc: allocation too large, type = {ty}, size = {size}"
            ));
        }
        if self.says_too_large() {
            printf(format_args!(
                "malloc(): allocation too large, type = {ty}, size = {size}\n"
            ));
        }
        None
    }

    /// Sleeps while type `t` holds all it may; `None`, the mutex left, under `M_NOWAIT`.
    #[cold]
    #[inline(never)]
    fn wait_for_limit<'a>(
        mut st: MutexedGuard<'a, State>,
        ty: i32,
        t: usize,
        flags: i32,
    ) -> Option<MutexedGuard<'a, State>> {
        while st.types[t].ks_memuse >= st.types[t].ks_limit {
            if flags & M_NOWAIT != 0 {
                return None;
            }
            // A limit of 0 that no free will ever lift.
            if st.usage.is_empty() {
                hal_panic(format_args!(
                    "malloc: before kmeminit, type {}",
                    memname(ty)
                ));
            }
            #[cfg(feature = "diagnostic")]
            if !mem_host().may_wait() {
                hal_panic(format_args!("malloc: cannot sleep for memory during boot"));
            }
            let ks = &mut st.types[t];
            ks.ks_limblocks = ks.ks_limblocks.saturating_add(1);
            let chan = ptr::from_ref(ks);
            let _ = st.sleep(chan, PSWP + 2, memname(ty));
        }
        Some(st)
    }

    /// `km_alloc` of a request's pages; with none, what was accounted for it is taken back.
    #[inline(never)]
    fn pages(&self, t: usize, allocsize: usize, flags: i32) -> Option<NonNull<u8>> {
        let len = round_page(allocsize);
        let swpages = UVMEXP.swpages.load(Ordering::Relaxed);
        let swpgonly = UVMEXP.swpgonly.load(Ordering::Relaxed);
        kassert!(swpgonly <= swpages);
        let wait = flags & M_NOWAIT == 0
            && (flags & M_CANFAIL == 0 || i64::from(swpages - swpgonly) > atop(len) as i64);
        let source = match self.source {
            Some(s) => s,
            // `kv_intrsafe`, `kp_dirty`, at `splvm`: what `pool_multi_alloc` asks too.
            None => mem_host().pool_pages(PoolPages::Multi),
        };
        let va = source_page(source, len, false, PAGE_SIZE, wait);
        if let Some(va) = va {
            let _ = va.as_ptr().expose_provenance();
            return Some(va);
        }
        // "Kmem_malloc() can return NULL, even if it can wait, if there is no map space
        // available, because it can't fix that problem. Neither can we, right now."
        if flags & (M_NOWAIT | M_CANFAIL) == 0 {
            hal_panic(format_args!("malloc: out of space in kmem_map"));
        }
        if KMEMSTATS {
            let wake = self.state.lock().uncharge(t, allocsize);
            wake.wakeup();
        }
        None
    }

    /// The pages at `va` join bucket `indx`: a block of whole pages goes out as it is, others
    /// are cut and the first taken.
    #[inline(never)]
    fn add_pages(
        st: &mut State,
        indx: usize,
        va: NonNull<u8>,
        allocsize: usize,
        size: usize,
    ) -> NonNull<u8> {
        let at = va.as_ptr().addr();
        let len = round_page(allocsize);
        let Some(kup) = st.btokup(at) else {
            hal_panic(format_args!("malloc: page {at:#x} is not of kmem_map"))
        };
        let kb = &mut st.bucket[indx].kb;
        kb.kb_total += kb.kb_elmpercl;
        if allocsize > MAXALLOCSAVE {
            kup.set(indx, atop(len));
            return va;
        }
        kb.kb_totalfree += kb.kb_elmpercl;
        kup.set(indx, kb.kb_elmpercl as usize);
        st.fill(indx, at, len);
        let addr = st.take(indx, size, true);
        match NonNull::new(ptr::with_exposed_provenance_mut(addr)) {
            Some(va) => va,
            None => hal_panic(format_args!("malloc: wrong bucket")),
        }
    }

    /// `free(addr, ty, freedsize)`: takes back a block [`Kmem::malloc`] returned for `ty`. The
    /// caller's was the only handle to it, its value is dropped, and it uses the address no
    /// more: that is what makes the blocks above sound, and why this is not seen outside
    /// `hal::mem`. `freedsize` is what was asked for, 0 when the caller does not know;
    /// `DIAGNOSTIC` alone looks at it.
    #[inline]
    pub(crate) fn free(&self, block: NonNull<u8>, ty: i32, freedsize: usize) {
        let addr = block.as_ptr().addr();
        let t = if KMEMSTATS {
            Self::type_index(ty, "free")
        } else {
            0
        };
        let mut st = self.state.lock();
        let Some(kup) = st.btokup(addr) else {
            hal_panic(format_args!(
                "free: non-malloced addr {addr:#x} type {}",
                memname(ty)
            ))
        };
        let indx = kup.bucket();
        if !(FIRST..NBUCKETS).contains(&indx) {
            hal_panic(format_args!(
                "free: addr {addr:#x} of a page with no block, type {}",
                memname(ty)
            ));
        }
        let mut size = 1 << indx;
        if size > MAXALLOCSAVE {
            size = ptoa(kup.count().into());
        }
        #[cfg(feature = "diagnostic")]
        check_freed(indx, addr, size, ty, freedsize);
        #[cfg(not(feature = "diagnostic"))]
        let _ = freedsize;
        if size > MAXALLOCSAVE {
            kup.set(0, 0);
            drop(st);
            self.free_pages(block, indx, t, size);
            return;
        }

        #[cfg(feature = "diagnostic")]
        st.mark_free(indx, addr, ty);
        let mut wake = Wake(None);
        if KMEMSTATS {
            let free = kup.count() + 1;
            let kb = &mut st.bucket[indx].kb;
            if u64::from(free) >= kb.kb_elmpercl {
                if u64::from(free) > kb.kb_elmpercl {
                    hal_panic(format_args!("free: multiple frees"));
                }
                if kb.kb_totalfree > kb.kb_highwat {
                    kb.kb_couldfree += 1;
                }
            }
            kb.kb_totalfree += 1;
            kup.set_count(free);
            wake = st.uncharge(t, size);
            st.types[t].ks_inuse -= 1;
        }
        st.push_tail(indx, addr);
        drop(st);
        wake.wakeup();
    }

    /// The rest of `free` for a block of `size` bytes of whole pages, off `kmemusage` already.
    #[inline(never)]
    fn free_pages(&self, block: NonNull<u8>, indx: usize, t: usize, size: usize) {
        let source = match self.source {
            Some(s) => s,
            None => mem_host().pool_pages(PoolPages::Multi),
        };
        source.free(block, size, false);
        if KMEMSTATS {
            let mut st = self.state.lock();
            let wake = st.uncharge(t, size);
            st.types[t].ks_inuse -= 1;
            st.bucket[indx].kb.kb_total -= 1;
            drop(st);
            wake.wakeup();
        }
    }

    /// `kern.malloc.bucket.<size>`: the record of the bucket of a request of `size` bytes.
    pub(crate) fn bucket_info(&self, size: usize) -> Kmembuckets {
        self.state.lock().bucket[bucketindx(size)].kb
    }

    /// `kern.malloc.kmemstat.<type>`: `None` for no such type.
    pub(crate) fn type_info(&self, ty: i32) -> Option<Kmemstats> {
        let ty = usize::try_from(ty).ok()?;
        self.state.lock().types.get(ty).copied()
    }

    /// `nkmempages`: 0 before [`Kmem::init`].
    pub(crate) fn nkmempages(&self) -> u32 {
        self.nkmempages.load(Ordering::Relaxed)
    }
}

/// The kernel's `malloc(9)`.
pub(crate) static KMEM: Kmem = Kmem::new(None);

/// `kmeminit`'s end: `malloc(9)` hands out `kmem_map`, `[base, limit)`, of `nkmempages` pages,
/// with a record of `usage` for each. Once, before the first allocation: a second call is
/// `panic(9)`, but for a host test's, which forgets the memory before it ([`Kmem::init`]).
pub fn kmem_init(base: usize, limit: usize, nkmempages: usize, usage: &'static [Kmemusage]) {
    KMEM.init(base, limit, nkmempages, usage);
}

/// `kern.malloc.bucket.<size>`.
pub fn bucket_info(size: usize) -> Kmembuckets {
    KMEM.bucket_info(size)
}

/// `kern.malloc.kmemstat.<type>`: `None` for no such type.
pub fn type_info(ty: i32) -> Option<Kmemstats> {
    KMEM.type_info(ty)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil;
    use std::boxed::Box;
    use std::vec::Vec;
    #[cfg(feature = "kmemstats")]
    use sysdefs::base::malloc::M_DEVBUF;
    use sysdefs::base::malloc::{M_FREE, M_PCB, M_TEMP};

    /// The numbers of the C's `BUCKETINDX`, and every size to three pages: the smallest power
    /// of two that holds it, 16 at least.
    #[test]
    fn bucketindx_follows_the_c_formula() {
        for (size, bucket) in [
            (0, 4),
            (1, 4),
            (16, 4),
            (17, 5),
            (100, 7),
            (4096, 12),
            (4097, 13),
            (8192, 13),
            (65536, 16),
            (524_288, 19),
            // Past the last bucket's size it is still the last.
            (524_289, 19),
            (MALLOC_MAX, 19),
            (usize::MAX, 19),
        ] {
            assert_eq!(bucketindx(size), bucket, "{size}");
        }
        for size in 1..=3 * PAGE_SIZE {
            let want = size.next_power_of_two().ilog2().max(MINBUCKET);
            assert_eq!(bucketindx(size), want as usize, "{size}");
        }
    }

    #[test]
    fn a_type_with_no_name_is_question_marks() {
        assert_eq!(memname(M_TEMP), "temp");
        assert_eq!(memname(M_FREE), "free");
        for ty in [1, -1, M_LAST, i32::MIN, i32::MAX] {
            assert_eq!(memname(ty), "???", "{ty}");
        }
    }

    /// The block of a request that cannot fail here.
    fn get(k: &Kmem, size: usize, ty: i32) -> NonNull<u8> {
        k.malloc(size, ty, M_NOWAIT).expect("a block")
    }

    fn at(p: NonNull<u8>) -> usize {
        p.as_ptr().addr()
    }

    /// A test's bytes of a block it holds.
    fn bytes<'a>(p: NonNull<u8>, len: usize) -> &'a mut [u8] {
        // SAFETY: the test holds the block, of `len` bytes at least, and names it nowhere else
        // until it is done with the slice; its bytes were written when the arena was made.
        unsafe { core::slice::from_raw_parts_mut(p.as_ptr(), len) }
    }

    #[test]
    fn small_blocks_come_from_buckets_and_are_reused() {
        let (k, arena) = testutil::kmem(16);
        let blocks: Vec<_> = (0..40).map(|_| get(k, 100, M_TEMP)).collect();
        // Two pages of 32 blocks of 128 bytes, each given from its start.
        assert_eq!(arena.pages_out(), 2);
        for (i, &p) in blocks.iter().enumerate() {
            assert_eq!(at(p), arena.base + i * 128);
            bytes(p, 100).fill(i as u8);
        }
        for (i, &p) in blocks.iter().enumerate() {
            assert!(bytes(p, 100).iter().all(|&b| b == i as u8), "{i}");
        }
        for &p in &blocks {
            k.free(p, M_TEMP, 100);
        }
        // The list gives first what was never out, then what came back, the oldest first.
        let again: Vec<_> = (0..64).map(|_| at(get(k, 128, M_TEMP))).collect();
        let want: Vec<_> = (40..64)
            .chain(0..40)
            .map(|i| arena.base + i * 128)
            .collect();
        assert_eq!(again, want);
        assert_eq!(
            arena.pages_out(),
            2,
            "a bucket's pages are never given back"
        );
        get(k, 65, M_TEMP);
        assert_eq!(arena.pages_out(), 3);
    }

    #[test]
    fn large_blocks_take_and_return_pages() {
        let (k, arena) = testutil::kmem(16);
        let p = get(k, 20_000, M_TEMP);
        assert_eq!(at(p) % PAGE_SIZE, 0);
        assert_eq!(arena.pages_out(), 5);
        bytes(p, 20_000).fill(0x5a);
        // The size is not said: allowed, and not looked at.
        k.free(p, M_TEMP, 0);
        assert_eq!(arena.pages_out(), 0);
        // The largest that a bucket serves, two pages, stays; a byte more goes back.
        let p = get(k, MAXALLOCSAVE, M_TEMP);
        k.free(p, M_TEMP, MAXALLOCSAVE);
        assert_eq!(arena.pages_out(), 2);
        let p = get(k, MAXALLOCSAVE + 1, M_TEMP);
        assert_eq!(arena.pages_out(), 5);
        k.free(p, M_TEMP, MAXALLOCSAVE + 1);
        assert_eq!(arena.pages_out(), 2);
    }

    /// Every size to three pages and one byte: long enough, aligned to 16 and, up to a page,
    /// to the power of two that holds it, apart from every other block.
    #[test]
    fn every_size_is_aligned_and_apart() {
        let (k, arena) = testutil::kmem(40);
        for size in (0..=3 * PAGE_SIZE + 1).step_by(37).chain([
            1,
            15,
            16,
            17,
            PAGE_SIZE,
            PAGE_SIZE + 1,
            MAXALLOCSAVE,
            MAXALLOCSAVE + 1,
        ]) {
            let two = [get(k, size, M_TEMP), get(k, size, M_TEMP)];
            let align = size.next_power_of_two().clamp(16, PAGE_SIZE);
            for (i, p) in two.into_iter().enumerate() {
                assert_eq!(at(p) % align, 0, "{size}");
                assert!(at(p) >= arena.base && at(p) + size <= arena.base + 40 * PAGE_SIZE);
                bytes(p, size).fill(i as u8 + 1);
            }
            for (i, p) in two.into_iter().enumerate() {
                assert!(bytes(p, size).iter().all(|&b| b == i as u8 + 1), "{size}");
                k.free(p, M_TEMP, size);
            }
        }
    }

    #[test]
    fn m_zero_zeroes_what_was_asked() {
        let (k, _) = testutil::kmem(16);
        for size in [300, 512, MAXALLOCSAVE + 1] {
            let p = get(k, size, M_TEMP);
            bytes(p, size).fill(0xff);
            k.free(p, M_TEMP, size);
            let q = k.malloc(size, M_TEMP, M_NOWAIT | M_ZERO).expect("a block");
            assert!(bytes(q, size).iter().all(|&b| b == 0), "{size}");
            k.free(q, M_TEMP, size);
        }
    }

    #[test]
    fn a_request_too_large_is_told_once_an_interval() {
        let (k, arena) = testutil::kmem(1);
        testutil::clock_advance(1);
        assert!(k.says_too_large(), "never told");
        assert!(!k.says_too_large(), "just now");
        testutil::clock_advance(MALLOC_ERRINTVL - 1);
        assert!(!k.says_too_large());
        testutil::clock_advance(1);
        assert!(k.says_too_large(), "five seconds");

        testutil::clock_advance(MALLOC_ERRINTVL);
        let too = MALLOC_MAX + 4321;
        assert_eq!(k.malloc(too, M_PCB, M_NOWAIT | M_CANFAIL), None);
        let line = std::format!("malloc(): allocation too large, type = 4, size = {too}\n");
        assert!(testutil::printf_saw(&line));
        assert_eq!(k.malloc(too + 1, M_PCB, M_NOWAIT | M_CANFAIL), None);
        let line = std::format!("size = {}\n", too + 1);
        assert!(!testutil::printf_saw(&line), "told a moment ago");
        assert_eq!(arena.pages_out(), 0);
        // The largest is asked of the pages.
        assert_eq!(k.malloc(MALLOC_MAX, M_PCB, M_NOWAIT), None);
    }

    /// `M_NOWAIT` alone does not save a request that could never be met.
    #[test]
    #[should_panic(expected = "malloc: allocation too large, type = 127, size = 268431361")]
    fn a_request_too_large_is_a_panic_without_m_canfail() {
        let (k, _) = testutil::kmem(1);
        k.malloc(MALLOC_MAX + 1, M_TEMP, M_NOWAIT);
    }

    /// With no page left: `None` for who may be told so, nothing accounted for, and the next
    /// request that fits is met.
    #[test]
    fn a_full_map_refuses_and_forgets() {
        let (k, arena) = testutil::kmem(4);
        let big = get(k, 3 * PAGE_SIZE, M_PCB);
        for flags in [M_NOWAIT, M_WAITOK | M_CANFAIL, M_NOWAIT | M_CANFAIL] {
            assert_eq!(k.malloc(MAXALLOCSAVE, M_TEMP, flags), None);
            assert_eq!(k.malloc(3 * PAGE_SIZE, M_TEMP, flags), None);
            assert!(!arena.waited.load(Ordering::Relaxed));
        }
        let ks = k.type_info(M_TEMP).expect("a type");
        assert_eq!((ks.ks_memuse, ks.ks_inuse, ks.ks_calls), (0, 0, 0));
        assert_eq!(k.bucket_info(MAXALLOCSAVE).kb_total, 0);
        let p = get(k, PAGE_SIZE, M_TEMP);
        assert_eq!(arena.pages_out(), 4);
        k.free(p, M_TEMP, PAGE_SIZE);
        k.free(big, M_PCB, 3 * PAGE_SIZE);
        get(k, 3 * PAGE_SIZE, M_TEMP);
    }

    #[test]
    #[should_panic(expected = "malloc: out of space in kmem_map")]
    fn a_full_map_is_a_panic_for_who_waits() {
        let (k, _) = testutil::kmem(4);
        k.malloc(5 * PAGE_SIZE, M_TEMP, M_WAITOK);
    }

    /// Who the pages may wait for: never under `M_NOWAIT`; under `M_CANFAIL` only with more
    /// swap free than what is asked.
    #[test]
    fn the_pages_wait_as_the_flags_and_the_swap_say() {
        let (k, arena) = testutil::kmem(64);
        let waits = |size, flags| {
            let p = k.malloc(size, M_TEMP, flags).expect("pages");
            k.free(p, M_TEMP, size);
            arena.waited.load(Ordering::Relaxed)
        };
        let big = 4 * PAGE_SIZE;
        assert!(waits(big, M_WAITOK));
        assert!(!waits(big, M_NOWAIT));
        assert!(!waits(big, M_WAITOK | M_CANFAIL), "no swap");
        UVMEXP.swpages.store(9, Ordering::Relaxed);
        UVMEXP.swpgonly.store(4, Ordering::Relaxed);
        assert!(waits(big, M_WAITOK | M_CANFAIL), "5 free");
        assert!(!waits(big + 1, M_WAITOK | M_CANFAIL), "5 free, 5 asked");
        UVMEXP.swpgonly.store(0, Ordering::Relaxed);
        UVMEXP.swpages.store(0, Ordering::Relaxed);
    }

    #[test]
    fn the_arena_answers_with_its_numbers() {
        let (k, _) = testutil::kmem_uninit(3);
        assert_eq!(k.nkmempages(), 0);
        let (k, _) = testutil::kmem(3);
        assert_eq!(k.nkmempages(), 3);
        assert!(k.type_info(-1).is_none());
        assert!(k.type_info(M_LAST).is_none());
        assert!(k.type_info(M_LAST - 1).is_some());
        // Every record of a bucket has the zeros the C puts over the list's head.
        get(k, 16, M_TEMP);
        assert_eq!(k.bucket_info(16).kb_freelist, [0; 3]);
    }

    /// Fewer records than pages: the ones past the end would be of nobody.
    #[test]
    #[should_panic(expected = "kmeminit: 1 kmemusage for [")]
    fn every_page_has_its_record() {
        let (k, arena) = testutil::kmem_uninit(2);
        let usage = Box::leak(Box::new([Kmemusage::new()]));
        k.init(arena.base, arena.base + 2 * PAGE_SIZE, 2, usage);
    }

    /// A page the source gives from outside the map is not used.
    #[test]
    #[should_panic(expected = "is not of kmem_map")]
    fn a_page_of_another_map_is_a_panic() {
        let (k, arena) = testutil::kmem_uninit(2);
        let usage = Box::leak(Box::new([Kmemusage::new()]));
        k.init(arena.base + PAGE_SIZE, arena.base + 2 * PAGE_SIZE, 1, usage);
        k.malloc(16, M_TEMP, M_NOWAIT);
    }

    #[test]
    #[should_panic(expected = "free: non-malloced addr 0x")]
    fn a_foreign_address_is_not_freed() {
        let (k, arena) = testutil::kmem(2);
        let past = ptr::with_exposed_provenance_mut(arena.base + 2 * PAGE_SIZE);
        k.free(NonNull::new(past).expect("not null"), M_TEMP, 16);
    }

    /// A second `free` of a block of whole pages: its page is no block's any more.
    #[test]
    #[should_panic(expected = "of a page with no block, type temp")]
    fn a_large_block_is_not_freed_twice() {
        let (k, _) = testutil::kmem(4);
        let p = get(k, 3 * PAGE_SIZE, M_TEMP);
        k.free(p, M_TEMP, 3 * PAGE_SIZE);
        k.free(p, M_TEMP, 3 * PAGE_SIZE);
    }

    /// A second arena over the table of the first, a page further on: page 0, cut in 16-byte
    /// blocks, now has the record that said 1024 for page 1. The records are the new arena's, so
    /// the first one's block, 1024-aligned, is of a page with no block: on the list of the
    /// 1024-byte ones it would be handed out over its 63 neighbours, still their holders'.
    #[test]
    #[should_panic(expected = "of a page with no block, type temp")]
    fn a_second_arena_does_not_believe_the_records_of_the_first() {
        let (k, arena) = testutil::kmem_uninit(4);
        let usage: &'static [Kmemusage] = Vec::from_iter((0..4).map(|_| Kmemusage::new())).leak();
        k.init(arena.base, arena.base + 4 * PAGE_SIZE, 4, usage);
        let small = get(k, 16, M_TEMP);
        assert_eq!(at(small), arena.base);
        assert_eq!(at(get(k, 1024, M_TEMP)), arena.base + PAGE_SIZE);
        assert_eq!(usage[1].bucket(), 10);
        k.init(arena.base, arena.base + 3 * PAGE_SIZE, 3, &usage[1..]);
        assert!(usage[1..].iter().all(|u| u.bucket() == 0 && u.count() == 0));
        k.free(small, M_TEMP, 16);
    }

    /// A link of the free list that was written over does not lead out of the bucket's pages.
    #[test]
    #[cfg(not(feature = "diagnostic"))]
    #[should_panic(expected = "malloc: wrong bucket")]
    fn a_link_that_was_written_over_is_a_panic() {
        let (k, _) = testutil::kmem(2);
        get(k, 2048, M_TEMP);
        {
            let st = k.state.lock();
            let free = st.bucket[11].first ^ st.bucket[11].cookie;
            let next = &st.block(11, free).next;
            next.store(0x4141_4141_4141_4141, Ordering::Relaxed);
        }
        get(k, 2048, M_TEMP);
        get(k, 2048, M_TEMP);
    }

    /// Two CPUs with blocks of every bucket: nobody's bytes are another's, and at the end the
    /// counts are nought.
    #[test]
    fn two_cpus_share_the_buckets() {
        let (k, arena) = testutil::kmem(512);
        let run = |seed: usize| {
            let mut held: Vec<(NonNull<u8>, usize, u8)> = Vec::new();
            let mut x = seed;
            for i in 0..20_000 {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let r = x >> 33;
                if held.len() > 40 || r.is_multiple_of(3) && !held.is_empty() {
                    let (p, size, tag) = held.swap_remove(r % held.len());
                    assert!(bytes(p, size).iter().all(|&b| b == tag));
                    k.free(p, M_TEMP, size);
                } else {
                    let size = 1 + (r >> 4) % [64, 700, 5000, 13_000][r % 4];
                    let tag = (i + seed) as u8;
                    let p = get(k, size, M_TEMP);
                    bytes(p, size).fill(tag);
                    held.push((p, size, tag));
                }
            }
            for (p, size, tag) in held {
                assert!(bytes(p, size).iter().all(|&b| b == tag));
                k.free(p, M_TEMP, size);
            }
        };
        // Addresses do not cross threads here: each frees its own.
        std::thread::scope(|s| {
            for seed in [1, 2] {
                s.spawn(move || {
                    testutil::install();
                    run(seed);
                });
            }
        });
        let ks = k.type_info(M_TEMP).expect("a type");
        assert_eq!((ks.ks_memuse, ks.ks_inuse), (0, 0));
        // What is still out is the buckets', and all of it is free.
        let mut pages = 0;
        for b in FIRST..=13 {
            let kb = k.bucket_info(1 << b);
            assert_eq!(kb.kb_total, kb.kb_totalfree, "bucket {b}");
            pages += (kb.kb_total as usize) << b >> PAGE_SHIFT;
        }
        if KMEMSTATS {
            assert_eq!(pages, arena.pages_out());
        }
    }

    /// Whether `p`'s page has `n` free blocks.
    #[cfg(feature = "kmemstats")]
    fn freecnt(k: &Kmem, p: NonNull<u8>) -> u16 {
        let kup = k.state.lock().btokup(at(p));
        kup.expect("a page of the map").count()
    }

    #[test]
    #[cfg(feature = "kmemstats")]
    fn the_buckets_are_counted() {
        let (k, _) = testutil::kmem(32);
        for (size, elmpercl) in [(16, 256), (128, 32), (4096, 1), (8192, 1), (524_288, 1)] {
            let kb = k.bucket_info(size);
            assert_eq!((kb.kb_elmpercl, kb.kb_highwat), (elmpercl, 5 * elmpercl));
            assert_eq!((kb.kb_calls, kb.kb_total, kb.kb_totalfree), (0, 0, 0));
        }
        let p = get(k, 100, M_TEMP);
        let kb = k.bucket_info(100);
        assert_eq!((kb.kb_calls, kb.kb_total, kb.kb_totalfree), (1, 32, 31));
        assert_eq!(freecnt(k, p), 31);
        k.free(p, M_TEMP, 100);
        let kb = k.bucket_info(100);
        assert_eq!((kb.kb_calls, kb.kb_total, kb.kb_totalfree), (1, 32, 32));
        assert_eq!((freecnt(k, p), kb.kb_couldfree), (32, 0));

        // A bucket of whole pages past its high water: each page wholly free is one that a
        // collector could have given back.
        let pages: Vec<_> = (0..8).map(|_| get(k, PAGE_SIZE, M_TEMP)).collect();
        for p in pages {
            k.free(p, M_TEMP, PAGE_SIZE);
        }
        let kb = k.bucket_info(PAGE_SIZE);
        assert_eq!((kb.kb_calls, kb.kb_total, kb.kb_totalfree), (8, 8, 8));
        assert_eq!(kb.kb_couldfree, 2);

        // A block of whole pages is its bucket's only while it is out.
        let p = get(k, 20_000, M_TEMP);
        let kb = k.bucket_info(20_000);
        assert_eq!((kb.kb_calls, kb.kb_total, kb.kb_totalfree), (1, 1, 0));
        k.free(p, M_TEMP, 20_000);
        let kb = k.bucket_info(20_000);
        assert_eq!((kb.kb_calls, kb.kb_total, kb.kb_totalfree), (1, 0, 0));
    }

    #[test]
    #[cfg(feature = "kmemstats")]
    fn the_types_are_counted() {
        let (k, _) = testutil::kmem(100);
        assert_eq!(
            k.type_info(M_DEVBUF).expect("a type").ks_limit,
            60 * PAGE_SIZE as i64
        );
        let a = get(k, 100, M_DEVBUF);
        let b = get(k, 20_000, M_DEVBUF);
        k.free(a, M_DEVBUF, 100);
        let c = get(k, 16, M_DEVBUF);
        let ks = k.type_info(M_DEVBUF).expect("a type");
        assert_eq!((ks.ks_inuse, ks.ks_calls), (2, 3));
        assert_eq!(ks.ks_memuse, 16 + 5 * PAGE_SIZE as i64);
        assert_eq!(ks.ks_maxused, 128 + 5 * PAGE_SIZE as i64);
        assert_eq!(ks.ks_size, 1 << 7 | 1 << 15 | 1 << 4);
        assert_eq!((ks.ks_limblocks, ks.ks_spare), (0, 0));
        k.free(b, M_DEVBUF, 20_000);
        k.free(c, M_DEVBUF, 16);
        let ks = k.type_info(M_DEVBUF).expect("a type");
        assert_eq!((ks.ks_inuse, ks.ks_memuse, ks.ks_calls), (0, 0, 3));
        assert_eq!(k.type_info(M_TEMP).expect("a type").ks_calls, 0);
    }

    /// A type at its limit: who cannot wait is refused, who can sleeps until a free of the
    /// same type; another type goes on.
    #[test]
    #[cfg(feature = "kmemstats")]
    fn a_type_at_its_limit_waits_for_its_frees() {
        // 60 % of 10 pages.
        let (k, _) = testutil::kmem(10);
        let mut held: Vec<_> = (0..6).map(|_| get(k, PAGE_SIZE, M_TEMP)).collect();
        assert_eq!(k.malloc(16, M_TEMP, M_NOWAIT), None);
        assert_eq!(k.malloc(16, M_TEMP, M_NOWAIT | M_CANFAIL), None);
        let ks = k.type_info(M_TEMP).expect("a type");
        assert_eq!((ks.ks_limblocks, ks.ks_inuse), (0, 6));
        let other = get(k, 16, M_PCB);
        k.free(other, M_PCB, 16);

        std::thread::scope(|s| {
            let waiter = s.spawn(|| {
                testutil::install();
                at(k.malloc(PAGE_SIZE, M_TEMP, M_WAITOK).expect("a block"))
            });
            while k.type_info(M_TEMP).expect("a type").ks_limblocks == 0 {
                std::thread::yield_now();
            }
            let p = held.pop().expect("six");
            k.free(p, M_TEMP, PAGE_SIZE);
            assert_eq!(waiter.join().expect("the waiter"), at(p));
        });
        let ks = k.type_info(M_TEMP).expect("a type");
        assert_eq!((ks.ks_limblocks, ks.ks_inuse), (1, 6));
        assert_eq!(ks.ks_memuse, ks.ks_limit);
    }

    /// The same with blocks of whole pages, whose `free` has a path of its own.
    #[test]
    #[cfg(feature = "kmemstats")]
    fn a_large_free_wakes_its_type_too() {
        let (k, _) = testutil::kmem(10);
        let p = get(k, 6 * PAGE_SIZE, M_TEMP);
        std::thread::scope(|s| {
            let waiter = s.spawn(|| {
                testutil::install();
                k.malloc(3 * PAGE_SIZE, M_TEMP, M_WAITOK).is_some()
            });
            while k.type_info(M_TEMP).expect("a type").ks_limblocks == 0 {
                std::thread::yield_now();
            }
            k.free(p, M_TEMP, 6 * PAGE_SIZE);
            assert!(waiter.join().expect("the waiter"));
        });
    }

    #[test]
    #[cfg(feature = "kmemstats")]
    fn before_kmeminit_nobody_gets_anything() {
        let (k, _) = testutil::kmem_uninit(1);
        assert_eq!(k.malloc(16, M_TEMP, M_NOWAIT), None);
    }

    #[test]
    #[cfg(feature = "kmemstats")]
    #[should_panic(expected = "malloc: before kmeminit, type temp")]
    fn before_kmeminit_nobody_waits() {
        let (k, _) = testutil::kmem_uninit(1);
        k.malloc(16, M_TEMP, M_WAITOK);
    }

    #[test]
    #[cfg(all(feature = "kmemstats", feature = "diagnostic"))]
    #[should_panic(expected = "malloc: cannot sleep for memory during boot")]
    fn process_0_does_not_wait_for_a_limit() {
        let (k, _) = testutil::kmem(2);
        get(k, PAGE_SIZE, M_TEMP);
        get(k, PAGE_SIZE, M_TEMP);
        testutil::set_may_wait(false);
        k.malloc(16, M_TEMP, M_WAITOK);
    }

    #[test]
    #[cfg(feature = "kmemstats")]
    #[should_panic(expected = "malloc: bogus type 1")]
    fn a_type_that_is_none_is_refused() {
        let (k, _) = testutil::kmem(1);
        k.malloc(16, 1, M_NOWAIT);
    }

    #[test]
    #[cfg(feature = "kmemstats")]
    #[should_panic(expected = "free: bogus type 146")]
    fn a_free_of_no_type_is_refused() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, 16, M_TEMP);
        k.free(p, M_LAST, 16);
    }

    /// Without `DIAGNOSTIC` a second `free` shows when the page has more free blocks than
    /// blocks.
    #[test]
    #[cfg(all(feature = "kmemstats", not(feature = "diagnostic")))]
    #[should_panic(expected = "free: multiple frees")]
    fn a_page_has_no_more_free_blocks_than_blocks() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, PAGE_SIZE, M_TEMP);
        k.free(p, M_TEMP, PAGE_SIZE);
        k.free(p, M_TEMP, PAGE_SIZE);
    }

    #[test]
    #[cfg(feature = "diagnostic")]
    #[should_panic(expected = "free: duplicated free")]
    fn a_block_is_not_freed_twice() {
        let (k, _) = testutil::kmem(1);
        let (p, q) = (get(k, 512, M_TEMP), get(k, 512, M_TEMP));
        k.free(p, M_TEMP, 512);
        k.free(q, M_TEMP, 512);
        k.free(p, M_TEMP, 512);
    }

    /// What a holder gives back with the text still in it is not a second free.
    #[test]
    #[cfg(feature = "diagnostic")]
    fn an_untouched_block_is_freed_once() {
        let (k, _) = testutil::kmem(1);
        for size in [16, 32, 512, PAGE_SIZE] {
            let (k, _) = testutil::kmem(1);
            for _ in 0..3 {
                let p = get(k, size, M_TEMP);
                k.free(p, M_TEMP, size);
            }
        }
        // The first word is not the text while a block is out; put it back.
        let p = get(k, 512, M_TEMP);
        poison::fill(at(p), &k.state.lock().words(9, at(p))[..1]);
        k.free(p, M_TEMP, 512);
    }

    #[test]
    #[cfg(feature = "diagnostic")]
    #[should_panic(expected = "free: size too large 129 > 128 (0x")]
    fn a_size_larger_than_the_block_is_refused() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, 100, M_TEMP);
        k.free(p, M_TEMP, 129);
    }

    #[test]
    #[cfg(feature = "diagnostic")]
    #[should_panic(expected = "free: size too small 64 <= 128 / 2 (0x")]
    fn a_size_of_half_the_block_is_refused() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, 100, M_TEMP);
        k.free(p, M_TEMP, 64);
    }

    /// The smallest block takes any size down to 1, and 0 says nothing.
    #[test]
    #[cfg(feature = "diagnostic")]
    fn the_smallest_block_takes_any_size() {
        let (k, _) = testutil::kmem(1);
        for size in 0..=16 {
            let p = get(k, 16, M_TEMP);
            k.free(p, M_TEMP, size);
        }
    }

    #[test]
    #[cfg(feature = "diagnostic")]
    #[should_panic(expected = ", size 128, type temp, mask 127")]
    fn an_address_inside_a_block_is_refused() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, 128, M_TEMP);
        let inside = ptr::with_exposed_provenance_mut(at(p) + 16);
        k.free(NonNull::new(inside).expect("not null"), M_TEMP, 0);
    }

    #[test]
    #[cfg(feature = "diagnostic")]
    #[should_panic(expected = "Data modified on freelist: word 5 of object 0x")]
    fn a_write_after_the_free_shows() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, PAGE_SIZE, M_TEMP);
        k.free(p, M_TEMP, PAGE_SIZE);
        k.state.lock().words(12, at(p))[5].store(0, Ordering::Relaxed);
        get(k, PAGE_SIZE, M_TEMP);
    }

    /// The next block's address, written over in the block before it, is told as the C tells
    /// it; the block that has it is still given.
    #[test]
    #[cfg(feature = "diagnostic")]
    fn a_link_that_was_written_over_is_told() {
        let (k, _) = testutil::kmem(1);
        let p = get(k, 2048, M_TEMP);
        let q = get(k, 2048, M_TEMP);
        k.free(p, M_TEMP, 2048);
        k.free(q, M_TEMP, 2048);
        k.state
            .lock()
            .block(11, at(p))
            .next
            .store(0x4141_4141, Ordering::Relaxed);
        assert_eq!(get(k, 1717, M_TEMP), p);
        assert!(testutil::printf_saw(&std::format!(
            "Data modified on freelist: word 2 of object {:#x} size 0x6b5 previous type temp \
             (invalid addr ",
            at(p)
        )));
    }

    /// `kern.pool_debug` 2 makes every request that may wait let another process run.
    #[test]
    #[cfg(feature = "diagnostic")]
    fn a_request_that_may_wait_yields_when_told_to() {
        let (k, _) = testutil::kmem(1);
        let was = POOL_DEBUG.swap(2, Ordering::Relaxed);
        let before = testutil::yields();
        let p = k.malloc(16, M_TEMP, M_WAITOK).expect("a block");
        let q = k.malloc(16, M_TEMP, M_NOWAIT).expect("a block");
        assert_eq!(testutil::yields(), before + 1);
        POOL_DEBUG.store(was, Ordering::Relaxed);
        k.free(p, M_TEMP, 16);
        k.free(q, M_TEMP, 16);
    }
}
/* </TESTS> */

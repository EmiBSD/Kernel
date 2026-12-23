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
//! `TypedPool<T>` and `PoolArc<T>`: a `pool(9)` of `T`s whose items are owned, counted
//! handles; `BoxPool<T>` and `PoolBox<T>`: one whose items have exactly one owner.
//!
//! The C's `pool_get(pp, flags)` returns a `void *` the caller casts and initialises, and
//! `pool_put(pp, v)` takes it back, wherever the caller decides; LZ keeps the shape and hands
//! the item out as a `&'static T` (`pipe_pair_create`), which the pool frees under it. Here a
//! [`TypedPool<T>`] makes items holding a `T` and a count: [`TypedPool::get_shared`] returns
//! a [`PoolArc<T>`], an owned handle that `Clone` counts and whose last drop drops the `T` and
//! puts the item back. No `&'static T` is ever made from an item that can be freed (decision
//! 10): a reference borrows a handle, or the handle is given up for good, the item never put
//! back ([`PoolArc::leak`]).
//!
//! The items come from `bsd`'s `pool(9)` through the [`PoolBackend`] bridge (bridges.toml;
//! paid by N9, when the old runtime files go): each `TypedPool` is one pool of its own, named
//! and listed as the C's are, so `vmstat -m` and `systat pool` show it with its `wchan` as
//! they show every pool. The bridge is a safe trait (decision 30): it returns a pointer and
//! the size granted, and builds nothing unsafe.
//!
//! **Before registration** (early boot, host tests that register none) there is no pool
//! allocator: [`TypedPool::init`] fails with `ENOMEM` and every `get_shared` with `None`, as a
//! `pool_get` that cannot get a page does with `PR_NOWAIT`.
//!
//! ## Deviations
//! - An item is an `Inner<T>`: the `T` with its reference count and its pool, 16 bytes (and
//!   any alignment padding) more than the C's item, so the Size column of `vmstat -m` (and
//!   `systat pool`) differs for a pool made through `TypedPool` from the C's pool of that
//!   object. No `diff-openbsd` scenario prints `vmstat -m`; the first such pool is
//!   pipe(2)'s (N2.6), whose name and counts are the C's.
//!
//! ## Redesign
//! - `pool_init(&pp, sizeof(T), align, ipl, flags, wchan, NULL)` -> [`TypedPool::init`],
//!   sized and aligned by the type; `pool_get` + initialisation -> [`TypedPool::get_shared`]
//!   (the value written before anyone sees the item, `PR_ZERO` unnecessary); the matching
//!   `pool_put` -> the last [`PoolArc`]'s drop, after the `T`'s own drop. A double put or a
//!   put into the wrong pool cannot be written.
//! - Writing the `T` into an item, and every reference to it, rest on the registration
//!   contract of the bridge (the kernel's boot path registers its own `pool(9)`, once, before
//!   any user; `sys/hal/mem/trust.rs`): a documented trust boundary, not a compile-time proof.
//!   `hal` checks every item it is given (aligned for the item, the size granted; a probe of
//!   the first and last byte under `diagnostic`) and panics naming the bridge when one
//!   fails. It goes with the bridge, at N9.
//! - No raw form (`into_raw`/`from_raw`) yet: its first user would be a type-erased slot, and
//!   the kernel's slots hold the handle itself (`FileData`, decision 14). (N6.3b's counted SMR
//!   words are the first user, below.)
//! - N3.1 (D18): [`BoxPool<T>`] and [`PoolBox<T>`], the owned item without a count, for the
//!   pmaps' per-mapping records (amd64's `pv_entry`, pool `"pvpl"`; arm64's `pte_desc`, pool
//!   `"pted"`), which the C gets with `pool_get` and frees with `pool_put` from exactly one
//!   owner: the page's pv chain (`Option<PoolBox<PvEntry>>`, each entry owning the next) or
//!   the table slot that maps it. `BoxPool::get` writes the value before the handle exists;
//!   the handle derefs mutably (it is the only one) and its drop drops the `T` and puts the
//!   item back. It is its own pool type, not a mode of `TypedPool`: a `TypedPool` item is an
//!   `Inner<T>` (the count and the pool beside the value), and an uncounted item needs
//!   neither, so a `BoxPool` item is exactly a `T`, the C's item, and `vmstat -m` shows the
//!   C's size for it; the pool the item goes back to rides in the handle instead (the
//!   handle is two words: an `Option<PoolBox<T>>` is too, by the niche of its pointer).
//! - N3.1's review: [`SharedBox<T>`] ([`BoxPool::get_linked`]) is the owned item that raw
//!   links also reach (arm64's `pte_desc`, owned by its table slot and linked on its page's pv
//!   list): a `PoolBox` without `DerefMut`, so a `&mut` through the owner never coexists with
//!   a link's reader; `PoolBox` keeps `DerefMut` for an item that only its owner reaches
//!   (amd64's `pv_entry`, owned by its chain). [`PoolArc::from_value`] rebuilds a counted
//!   handle from a pointer to the value a record keeps (`pmap_reference(pve->pv_pmap)`).
//! - N3.1 commit 5: the raw form of a [`SharedBox`], for the type-erased slot the first item
//!   above waited for: arm64's level-3 table keeps its `pte_desc`s in a page of 512 words
//!   (the C's `struct pmapvp3`'s `vp[]`, beside the 512 entries the MMU reads), where a
//!   two-word handle does not fit. [`SharedBox::into_raw`] gives the handle up for the
//!   pointer (the slot owns the item then); [`SharedBox::from_raw`] takes it back, once, to
//!   free it. The pool rides in the handle, so `from_raw` names it.
//! - N3.4a: [`PoolArc::get_mut`] (`Arc::get_mut`: the value mutably while the handle is the
//!   only one; `amap_copy` fills its new amap so before installing it) and [`PoolArc::leak`]
//!   (the handle given up for a true `&'static T`: the C's vnode objects, never freed). A
//!   pool whose values records reach by address ([`PoolArc::from_value`], the pmaps) is made
//!   by [`TypedPool::init_recorded`] and never gives a value mutably; `from_value` refuses
//!   any other pool. `pool_sethiwat(9)` and `pool_cache_init(9)` are
//!   [`TypedPool::set_hiwat`]/[`TypedPool::cache_init`] (and [`BoxPool`]'s), two more
//!   methods of the [`RawPool`] bridge (`uvm_anon_init`, `amap_init`).
//! - N3.5 S0: the raw form of a [`PoolBox`] (`into_raw`/`from_raw`, crate-private), for the
//!   owning containers of `sys/hal/ds/owned.rs`, which hold an element's item while it is linked
//!   and give its box back once. [`StaticArena<T, N>`] is a pool that is not a `pool(9)`: `N`
//!   slots in a `static` and, beyond them, pages given up for good ([`StaticArena::extend`]),
//!   carved into slots that are never freed (the C's `kernel_map_entry[MAX_KMAPENT]` and the
//!   `km_alloc`'d pages of `uvm_mapent_alloc`, which `vmstat -m` does not show either);
//!   [`BoxPool::init_arena`] makes a `BoxPool` hand out its slots, so an entry from the
//!   arena is the same `PoolBox` as one from `"vmmpepl"`. Its free list is a `Mutexed` at
//!   `IPL_VM` (`uvm_kmapent_mtx`).
//! - N4.1: [`PoolArc::as_pin`], the value pinned: a pool item never moves while a handle
//!   lives and is dropped in place before it goes back (the pinned lists' elements,
//!   `hal::ds::pinlist`: a legacy timeout's node, a task queue). [`PoolArc::get_mut`], the one
//!   `&mut T`, is for `T: Unpin` only, so it can never move a pinned value.
//! - N4.2: [`PoolBox::as_pin`], as `PoolArc`'s (a thread on its process's lists while its one
//!   owner keeps it), its `DerefMut` for `T: Unpin` only; [`PoolArc::from_ref`], a counted
//!   handle back from a `&T` a list lends (`prfind`'s caller that keeps the process): a value
//!   of a recorded pool records its own place in a [`PoolHome`] field ([`pool_home!`]), set
//!   once by [`TypedPool::get_homed`] after the value is written into its item, so a value
//!   made anywhere else (proc0's `static`, a stack) has an empty home and gets `None`, never
//!   a handle to memory no pool owns. [`TypedPool::init_recorded`] is public for such pools.
//! - N4.3: three more forms of the count, for `struct file`'s `f_count` (`kernel::file`).
//!   [`PoolArc::try_last`] is `FRELE`'s decrement that tells the last one: it gives back a
//!   [`Last<T>`], the item at count 0 that only reads the value (`fdrop` calls the file's
//!   fallible close through it and returns its error) and frees it when dropped; a handle's
//!   own last drop is the same path. [`PoolArc::try_from_ref`] is `from_ref` answering `None`
//!   for a value at count 0 instead of stopping the kernel (`fd_iterfile` skips a file whose
//!   last `FRELE` is under way while `filehead` still lends it). [`PoolArc::forget`] and
//!   [`PoolArc::adopt`] park a count and take it back: a reference held by a word in legacy
//!   memory (a descriptor in flight in a unix-domain message, `syslogf`), counted by
//!   [`PoolArc::count`] as the C's `f_count` counts it, adopted once into a handle again. The
//!   word `Inner::refs` holds both: the references (handles and parked ones) in its low half,
//!   the parked ones among them in its high half, so an item never grows.
//! - N6.0: `pool_init(pp, .., palloc)` with a `struct pool_allocator` of the caller's (the
//!   C's `m_pool_allocator`, `mbinit`) is [`TypedPool::init_with_source`] and
//!   [`BoxPool::init_with_source`] over [`PoolBackend::create_with`]: the page half of the
//!   allocator (`pa_alloc`, `pa_free`, `pa_pagesz`) is a [`PageSource`] the kernel implements
//!   (N6.1's mbuf pages, their limit and DMA constraint its own), a safe trait over pages as
//!   values; a backend that cannot take one makes no pool (the default), so a source is never
//!   ignored. `PoolBox::pool` (crate-private) lets `hal::sync::smr` check an item's pool.
//! - N6.0: an item `bsd`'s legacy code holds by address for a while (N6.1's mbufs: a chain
//!   handed to `bsd`'s `ip_output` and freed by `bsd`'s `m_freem`) is *parked*:
//!   [`PoolBox::park`] gives the one handle up for the item's pointer and marks the item's
//!   [`ParkWord`]; [`PoolBox::unpark`] makes the handle again from a reference to the item,
//!   once, by a compare-and-swap of that word ([`Parkable`]: the type's one pool and its word,
//!   which lies within the item). `park` returns a pointer, never a reference: safe code holds
//!   none to a parked item, so the only references to it are those `bsd`'s own `unsafe` code
//!   makes from the pointer (the `Buf` token's parking of N5.1, generalised).
//! - N6.1: [`Pooled`], a type's one pool, split out of [`Parkable`] (which now extends it):
//!   `hal::ds::owned::SlistLink` keeps an element by its pointer alone and rebuilds the box with
//!   `T::POOL`. Neither asks `Sync`: an mbuf is changed through `Cell`s by its one owner, as
//!   the C's is, and crosses CPUs whole (`Send`). [`RawPool::wakeup`] is `pool_wakeup(9)`
//!   (`nmbclust_update` after the limit moves), a default method that does nothing, which
//!   `bsd`'s backend overrides; [`BoxPool::wakeup`] forwards to it.
//! - N6.3b: the raw form of a [`PoolArc`], crate-private (`into_raw`/`from_raw`), for
//!   `hal::sync::smr`'s counted words: a word that publishes a counted item to SMR readers holds
//!   its reference as the bare value pointer (the C's `SMR_PTR` of a `refcnt`ed object:
//!   `rt_next`, the ART's heap entries), and gives it back once, to its deferred release.
//! - N8.5a0: [`ArcSlot`], one word holding a [`PoolArc`] or nothing (pf's `sk_reverse`,
//!   `atomic_cas_ptr` under the state lock read-locked): set once under a shared witness, read
//!   under any witness of its lock, taken back under the exclusive one. Here, not in
//!   `hal::sync::slot`, because it keeps the handle as its item pointer and builds it back as
//!   the module's own code does (no raw form crosses a module), so its one `unsafe` is `get`'s
//!   deref. N8.5g2: [`ArcSlot::is_empty`], the C's unlocked `READ_ONCE` of such a word before
//!   it takes the lock (`inp->inp_pf_sk`, at every close of a socket): a hint, no reference.
//! - N8.5a0: [`PoolArc::park`] and [`PoolArc::drop_parked`], an index's own reference in one
//!   read-modify-write at each end (the C's `pf_state_ref`/`pf_state_unref` around the state
//!   list and table), where [`PoolArc::forget`] of a clone and an [`PoolArc::adopt`] then a
//!   drop cost two. The brief's "consuming `forget`" is [`PoolArc::forget`] itself.
//! - N8.5g0: [`HandleWord`], one word that holds a counted handle or nothing, taken and put
//!   through `&self` by the one owner of the structure it is in (the packet header's `statekey`
//!   and `inp`, a pointer and a hand-made count in the C and in LZ), and [`ThinArc`], an
//!   [`AnyArc`] of a pool item in one word (the pcb, whose type the mbuf does not know). The
//!   handle is told from an empty word, and until N8.7 from a raw address of `bsd`'s pf, by the
//!   bit the item's alignment leaves free, so the header keeps the C's 80 bytes.

use core::any::TypeId;
use core::cell::{Cell, UnsafeCell};
use core::hint;
use core::marker::PhantomData;
use core::mem::{ManuallyDrop, MaybeUninit, offset_of};
use core::num::NonZeroUsize;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};

use crate::assert::hal_panic;
use crate::bridges;
use crate::cpu::intr::IPL_VM;
use crate::ds::link::Link;
use crate::mem::kmbuf::{KmBuf, PageKind};
use crate::mem::trust::check_block;
use crate::sync::mutex::Mutexed;
use crate::sync::once::OnceStatic;
use crate::sync::rwlock::{Divisible, LockId, Witness};
use crate::sync::smr::sealed::CountedSealed;
use crate::sync::smr::{CountedArc, Seal, SmrCounted};
use sysdefs::base::errno::Errno;

/// `PR_WAITOK`: `pool_get` may sleep for an item.
pub const PR_WAITOK: i32 = 0x0001;
/// `PR_NOWAIT`: `pool_get` fails instead of sleeping.
pub const PR_NOWAIT: i32 = 0x0002;
/// `PR_LIMITFAIL`: `pool_get` fails at the hard limit even with `PR_WAITOK`.
pub const PR_LIMITFAIL: i32 = 0x0004;
/// `PR_RWLOCK`: the pool's own lock is a reader-writer lock (`pool_init` of a pool whose
/// users sleep holding one: `lockfpl`, `lockfspl`).
pub const PR_RWLOCK: i32 = 0x0010;

/// Where the parked references start in `Inner::refs` ([`PoolArc::forget`]): the low half
/// counts every reference (handles and parked ones), the high half the parked ones among
/// them.
const PARK_SHIFT: u32 = usize::BITS / 2;

/// One parked reference in `Inner::refs`.
const PARKED_ONE: usize = 1 << PARK_SHIFT;

/// The references in `Inner::refs` (its low half).
pub(crate) const REFS_MASK: usize = PARKED_ONE - 1;

/// The most references a [`PoolArc`] counts: past it a clone panics, before the count could
/// reach the parked half and free a live item. `MAXCPUS` below the half's top, so the clones
/// in flight on the other CPUs when one panics cannot carry into it; a C-shaped limit below
/// this one (`FDUP_MAX_COUNT`, `UINT_MAX - 2 * MAXCPUS`) refuses before it panics.
pub(crate) const MAX_REFS: usize = REFS_MASK - crate::cpu::MAXCPUS;

const _: () = assert!(
    usize::BITS == 64,
    "the count's two halves need a 64-bit word"
);

/// Bit 0 of a [`HandleWord`]'s word: set exactly while the word holds a handle.
const HANDLE_TAG: usize = 1;

/// How many types of value one system's [`ThinArc`]s erase. The kernel's image has one, the
/// protocol control block of its process glue; `kernel`'s host tests link two (the network
/// tests' glue and the nfs tests' one, `sys/kernel/fs/nfs/testnfs.rs`).
const THIN_TYPES: usize = 4;

/// Where a [`ThinArc`]'s word keeps its type's entry of [`THIN_VTS`]: bits 1 and 2, above the
/// bit [`HandleWord`] keeps for itself.
const THIN_SHIFT: u32 = 1;

/// Those bits.
const THIN_MASK: usize = (THIN_TYPES - 1) << THIN_SHIFT;

/// One pool of `bsd`'s `pool(9)`, as [`PoolBackend::create`] returns it.
///
/// The registration contract (`sys/hal/mem/trust.rs`): `get` and `get_idle` return `None` or an
/// item and the size granted (`pr_size`, at least the size the pool was created with),
/// aligned to its `align`, that nothing else references until `put` takes it back. `hal`
/// checks the alignment and the size of every item.
pub trait RawPool: Sync {
    /// `pool_get(pp, flags)` (`PR_WAITOK`, `PR_NOWAIT`, `PR_LIMITFAIL`): the item and the
    /// size granted.
    fn get(&self, flags: i32) -> Option<(NonNull<u8>, usize)>;
    /// `pool_get(pp, flags)` of an item the pool already holds (a free item of one of its
    /// pages, or of its per-CPU cache): never grows the pool, never sleeps, never counts a
    /// failure (`pr_nfail`); `None` when it would have to grow. Beside the item and the size
    /// granted, whether `pool_get` would have yielded after this get (`pool_debug == 2` with
    /// `PR_WAITOK`, as `pool_get` computes it): a yield the caller makes
    /// ([`RawPool::yield_now`]) once it holds no lock. The default has no such try and
    /// answers `None` (the caller then takes [`RawPool::get`]'s way). On a pool with a
    /// per-CPU cache (`cache_init`), a `get_idle` that finds the cache empty and the `get`
    /// that follows each count the cache's own miss (`pc_nfail`) once: twice where the C's
    /// one `pool_get` counts it once (the buffer cache's `bufpl` has no cache).
    fn get_idle(&self, _flags: i32) -> Option<(NonNull<u8>, usize, bool)> {
        None
    }
    /// `yield()`: the yield a [`RawPool::get_idle`] asked for, made by its caller once it
    /// holds no lock. The default does nothing (a backend whose `get_idle` never asks).
    fn yield_now(&self) {}
    /// `pool_put(pp, item)`: the contract's other half. The item given back is one this pool
    /// granted and no view of it is alive; `hal` alone calls it (from the last `PoolArc`'s
    /// drop), since the pools never leave `hal` (`TypedPool` keeps them, and
    /// `bridges::pool_backend` is crate-private).
    fn put(&self, item: NonNull<u8>);
    /// `pr_nout`: the items out of the pool now.
    fn nout(&self) -> u64;
    /// `pr_npages`: the pages the pool holds now (`vfs.fuse.fusefs_pool_pages` reads
    /// `fusefs_fbuf_pool`'s). The default answers 0: a backend that keeps no pages of its
    /// own (the host doubles of `hal` and the benches), and `hal`'s arena backend
    /// (`ArenaCore`, `BoxPool::init_arena`), which does hold pages (its leaked slot pages)
    /// but whose count nothing reads (no `pool(9)` row, no sysctl).
    fn npages(&self) -> u64 {
        0
    }
    /// `pr_size`: the size of one item, the one `vmstat -m` reports for the pool (at least
    /// the size it was created with).
    fn size(&self) -> usize;
    /// `pool_sethiwat(pp, n)`: the pool keeps at most `n` idle items (its pages beyond them
    /// go back to the system).
    fn set_hiwat(&self, n: u32);
    /// `pool_sethardlimit(pp, n)`: at most `n` items out from now on, under the pool's lock;
    /// a `get` at the limit fails with `PR_NOWAIT` or `PR_LIMITFAIL` and waits for an item
    /// otherwise (`pr_hardlimit`, `vmstat -m`'s `Hardlimit`). `EINVAL`, the limit unchanged,
    /// when more than `n` are out already. The default refuses with `EOPNOTSUPP`: a backend
    /// that cannot keep a limit (`hal`'s arena, the benches' recycling pools) never accepts
    /// one it would not keep.
    fn set_hardlimit(&self, _n: u32) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// `pool_setlowat(pp, n)`: the pool keeps at least `n` items allocated (`pr_minitems`,
    /// and `pr_minpages`, the `Minpg` column of `vmstat -m`), priming itself up to them. The
    /// default does nothing: a backend with no `vmstat -m` row to keep (the host doubles of
    /// `hal`, the benches' pools and `hal`'s arena, which never gives pages back).
    fn set_lowat(&self, _n: u32) {}
    /// `pool_prime(pp, n)`: `n` more items' worth of pages are allocated now, idle, so a
    /// later `get` finds them (`Npage`). `ENOMEM` when the pages cannot be had. The default
    /// does nothing and succeeds, for the backends of [`RawPool::set_lowat`]'s default.
    fn prime(&self, _n: u32) -> Result<(), Errno> {
        Ok(())
    }
    /// `pool_cache_init(pp)`: `pool_get` and `pool_put` go through a cache per CPU from now
    /// on.
    fn cache_init(&self);
    /// `pool_wakeup(pp)`: the threads sleeping for an item of the pool try again (its limit
    /// or its page source's moved: `nmbclust_update`). The default does nothing: a backend
    /// whose `get` never sleeps for an item.
    fn wakeup(&self) {}
}

/// Where a pool's pages come from when not from `pool(9)`'s own allocator: the page half of
/// `struct pool_allocator` (`pa_alloc`, `pa_free`, `pa_pagesz`), implemented by the kernel
/// (N6.1's mbuf clusters, `m_pool_allocator`: the pages charged against `nmbclust` and taken
/// under the pool's DMA constraint, which are the source's own business) and handed to
/// [`PoolBackend::create_with`]. A page is a value here: the pool writes its items into it
/// (`RawPool`'s registration contract, `sys/hal/mem/trust.rs`).
pub trait PageSource: Sync {
    /// `pa_alloc(pp, flags, &slowdown)`: a page of `len` bytes, aligned to `len` when
    /// `aligned` (the pool keeps its page header inside the page), waiting for memory when
    /// `wait` (`PR_WAITOK`); `None` when none can be had.
    fn alloc(&self, len: usize, aligned: bool, wait: bool) -> Option<NonNull<u8>>;
    /// `pa_free(pp, v)`: a page [`PageSource::alloc`] gave, of the same `len` and `aligned`.
    fn free(&self, page: NonNull<u8>, len: usize, aligned: bool);
    /// `pa_pagesz`: the page sizes the source can give, `POOL_ALLOC_SIZES`'s encoding (each
    /// size's bit, and bit 0 when the pages can be aligned to their size).
    fn sizes(&self) -> usize;
}

/// `bsd`'s `pool(9)`, as it registers it (`sys/kern/subr_pool.rs`).
///
/// The registration contract: `create` returns `None` or a pool, alive for the rest of the
/// kernel's life, whose items hold `size` bytes aligned to `align`.
pub trait PoolBackend: Sync {
    /// `pool_init(pp, size, align, ipl, flags, wchan, NULL)` of a new pool that lives for
    /// ever (`size` at least 1, `align` a power of two).
    fn create(
        &self,
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
    ) -> Option<&'static dyn RawPool>;

    /// `pool_init(pp, size, align, ipl, flags, wchan, palloc)` of a new pool whose pages come
    /// from `source` (`palloc`'s `pa_alloc` and `pa_free`), as [`PoolBackend::create`]
    /// otherwise. `None` from a backend that cannot take a source (the default), or for a
    /// source whose page sizes it cannot use: never a pool that would ignore the source.
    fn create_with(
        &self,
        size: usize,
        align: usize,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Option<&'static dyn RawPool> {
        let _ = (size, align, ipl, flags, wchan, source);
        None
    }
}

/// `pa_alloc` of a pool's page source, for the backend that makes the pool: the page checked
/// at the trust boundary (`sys/hal/mem/trust.rs`: not null, `len` bytes, aligned to `len` when
/// `aligned`, to a word otherwise) before `pool(9)` writes into it.
pub fn source_page(
    source: &dyn PageSource,
    len: usize,
    aligned: bool,
    wait: bool,
) -> Option<NonNull<u8>> {
    let page = source.alloc(len, aligned, wait)?;
    let align = if aligned { len } else { align_of::<usize>() };
    check_block("PageSource", page, len, len, align);
    Some(page)
}

/// `create` or `create_with` of the registered backend, as `source` asks.
pub(crate) fn make_pool(
    size: usize,
    align: usize,
    ipl: i32,
    flags: i32,
    wchan: &'static str,
    source: Option<&'static dyn PageSource>,
) -> Option<&'static dyn RawPool> {
    let backend = bridges::pool_backend()?;
    match source {
        None => backend.create(size, align, ipl, flags, wchan),
        Some(src) => backend.create_with(size, align, ipl, flags, wchan, src),
    }
}

/// A pool of `T`s (`struct pool` sized for the type): a `static`, initialised once at boot.
pub struct TypedPool<T: 'static> {
    made: OnceStatic<Made>,
    _t: PhantomData<fn() -> T>,
}

/// A [`TypedPool`] once made: its `pool(9)`, and whether records reach its values by
/// address ([`TypedPool::init_recorded`]).
#[derive(Clone, Copy)]
struct Made {
    raw: &'static dyn RawPool,
    recorded: bool,
}

impl<T: Send + Sync + 'static> TypedPool<T> {
    /// A pool that `init` has not made yet.
    pub const fn new() -> Self {
        Self {
            made: OnceStatic::new(),
            _t: PhantomData,
        }
    }

    /// `pool_init(9)`: the pool of `T`s at `ipl`, with `flags` (`PR_WAITOK`), named `wchan`
    /// (the wait message and the name `vmstat -m` shows). `ENOMEM` when the pool cannot be
    /// made (or before the bridge is registered); `EBUSY` when it was already.
    pub fn init(&'static self, ipl: i32, flags: i32, wchan: &'static str) -> Result<(), Errno> {
        self.init_with(ipl, flags, wchan, false, None, 0)
    }

    /// [`TypedPool::init`] with the items aligned to `align` bytes (`pool_init`'s `align`: the
    /// C's `mextrefs` at `CACHELINESIZE`), or to the item's own alignment when that is
    /// larger; the item size rounds up to it, as `pool_init`'s does. `EINVAL` when `align`
    /// is not a power of two.
    pub fn init_aligned(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        align: usize,
    ) -> Result<(), Errno> {
        if !align.is_power_of_two() {
            return Err(Errno::EINVAL);
        }
        self.init_with(ipl, flags, wchan, false, None, align)
    }

    /// [`TypedPool::init`] of a pool whose pages come from `source` (`pool_init` with a
    /// `struct pool_allocator`: the mbuf clusters'). `ENOMEM` too when the backend cannot take
    /// the source.
    pub fn init_with_source(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Result<(), Errno> {
        self.init_with(ipl, flags, wchan, false, Some(source), 0)
    }

    /// [`TypedPool::init`] for a pool whose values records reach by address and give back
    /// as handles ([`PoolArc::from_value`]: the pmaps, named by their pv entries). Such a
    /// pool never gives a value mutably ([`PoolArc::get_mut`] answers `None`), since a record
    /// may rebuild a handle to it at any time; the choice is made with the pool, before any
    /// item exists.
    pub fn init_recorded(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
    ) -> Result<(), Errno> {
        self.init_with(ipl, flags, wchan, true, None, 0)
    }

    /// [`TypedPool::init_recorded`] with the items aligned to `align` bytes, as
    /// [`TypedPool::init_aligned`] aligns them: the item (the count, the pool and the value)
    /// starts at an `align` boundary and its size rounds up to it, so two items never share
    /// an `align`-byte line (pf's `pfstate` and `pfstkey` at `CACHELINESIZE`,
    /// `pf_ioctl.c:209-212`). `EINVAL` when `align` is not a power of two.
    pub fn init_recorded_aligned(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        align: usize,
    ) -> Result<(), Errno> {
        if !align.is_power_of_two() {
            return Err(Errno::EINVAL);
        }
        self.init_with(ipl, flags, wchan, true, None, align)
    }

    /// The pool made: `align` 0 for the item's own alignment.
    fn init_with(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        recorded: bool,
        source: Option<&'static dyn PageSource>,
        align: usize,
    ) -> Result<(), Errno> {
        if self.made.is_set() {
            return Err(Errno::EBUSY);
        }
        let align = align_of::<Inner<T>>().max(align);
        let raw = make_pool(
            size_of::<Inner<T>>().next_multiple_of(align),
            align,
            ipl,
            flags,
            wchan,
            source,
        )
        .ok_or(Errno::ENOMEM)?;
        self.made
            .set(Made { raw, recorded })
            .map_err(|_| Errno::EBUSY)
    }

    /// The pool's `pool(9)`, once made.
    fn raw(&self) -> Option<&'static dyn RawPool> {
        self.made.get().map(|m| m.raw)
    }

    /// Whether records reach the values ([`TypedPool::init_recorded`]); `false` before the
    /// pool is made (it has no item then).
    fn recorded(&self) -> bool {
        self.made.get().is_some_and(|m| m.recorded)
    }

    /// `pool_get(9)` and the item's initialisation: a handle to a new item holding `init()`,
    /// counted once. `None` when `pool_get` fails (`PR_NOWAIT`, `PR_LIMITFAIL`, no memory)
    /// or the pool was never made; `init` is not called then.
    pub fn get_shared(&'static self, flags: i32, init: impl FnOnce() -> T) -> Option<PoolArc<T>> {
        let raw = self.raw()?;
        let (block, granted) = raw.get(flags)?;
        check_block(
            "RawPool",
            block,
            granted,
            size_of::<Inner<T>>(),
            align_of::<Inner<T>>(),
        );
        let item = block.cast::<Inner<T>>();
        // A panic in `init` leaks the item (it never reaches a handle); nothing reads it.
        let inner = Inner {
            refs: AtomicUsize::new(1),
            pool: self,
            value: init(),
        };
        // SAFETY: `item` is aligned for `Inner<T>` and at least `size_of::<Inner<T>>()` bytes
        // (`check_block` above), and it is a fresh item of this pool that nothing else
        // references: the registration contract of `RawPool` (the kernel's boot path
        // registered its own `pool(9)`, once, before any user; `sys/hal/mem/trust.rs`), a
        // documented trust boundary. Writing a whole value initialises it, before any handle
        // exists.
        unsafe { item.as_ptr().write(inner) };
        // The item's whole provenance, for `PoolArc::from_value`'s step back from the value.
        let _ = item.as_ptr().expose_provenance();
        Some(PoolArc {
            inner: item,
            _owns: PhantomData,
        })
    }

    /// `pr_nout`: the items out of the pool now (0 before `init`).
    pub fn nout(&self) -> u64 {
        self.raw().map_or(0, RawPool::nout)
    }

    /// `pr_npages`: the pages the pool holds now (0 before `init`), as the C's
    /// `sysctl_bounded_arr` reads `&pool.pr_npages` (N5.9f2's `vfs.fuse.fusefs_pool_pages`).
    pub fn npages(&self) -> u64 {
        self.raw().map_or(0, RawPool::npages)
    }

    /// `pr_size` of the pool once made, as `vmstat -m` reports it: an item holds the count
    /// and the pool's address beside the `T`. `None` before `init`.
    pub fn item_size(&self) -> Option<usize> {
        self.raw().map(RawPool::size)
    }

    /// `pool_sethiwat(9)`: the pool keeps at most `n` idle items (`uvm_anon_init`'s
    /// `uvmexp.free / 16`). Nothing before `init`: a pool never made holds no item.
    pub fn set_hiwat(&self, n: u32) {
        if let Some(raw) = self.raw() {
            raw.set_hiwat(n);
        }
    }

    /// `pool_sethardlimit(9)`: at most `n` items out from now on (`tcp_init`'s reassembly
    /// and SACK hole limits, `net.inet.tcp.reasslimit`): [`RawPool::set_hardlimit`].
    /// `EINVAL` before `init`, as for a limit below the items out: a pool never made keeps
    /// no limit.
    pub fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        self.raw().ok_or(Errno::EINVAL)?.set_hardlimit(n)
    }

    /// `pool_setlowat(9)`: the pool keeps at least `n` items allocated
    /// ([`RawPool::set_lowat`]). Nothing before `init`, as for `set_hiwat`.
    pub fn set_lowat(&self, n: u32) {
        if let Some(raw) = self.raw() {
            raw.set_lowat(n);
        }
    }

    /// `pool_prime(9)`: `n` items' worth of pages allocated now ([`RawPool::prime`]). Nothing
    /// before `init` (`Ok`), as for `set_hiwat`.
    pub fn prime(&self, n: u32) -> Result<(), Errno> {
        match self.raw() {
            Some(raw) => raw.prime(n),
            None => Ok(()),
        }
    }

    /// `pool_cache_init(9)`: a cache per CPU in front of the pool from now on
    /// (`uvm_anon_init_percpu`). Nothing before `init`.
    pub fn cache_init(&self) {
        if let Some(raw) = self.raw() {
            raw.cache_init();
        }
    }
}

impl<T: Homed> TypedPool<T> {
    /// `pool_get(9)` and the item's initialisation for a pool of [`TypedPool::init_recorded`]
    /// whose values record their place ([`PoolHome`]): as [`TypedPool::get_shared`], then the
    /// value's home is set to the value's address, so a `&T` a list lends can be counted again
    /// ([`PoolArc::from_ref`]). A pool made by [`TypedPool::init`] is `panic(9)`: a handle
    /// rebuilt beside a `get_mut` would alias it.
    pub fn get_homed(&'static self, flags: i32, init: impl FnOnce() -> T) -> Option<PoolArc<T>> {
        if self.made.get().is_some_and(|m| !m.recorded) {
            hal_panic(format_args!(
                "TypedPool::get_homed: a pool not made by init_recorded"
            ));
        }
        let arc = self.get_shared(flags, init)?;
        arc.home().record(&arc);
        Some(arc)
    }
}

impl<T: Send + Sync + 'static> Default for TypedPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a value of a recorded pool is: the address of the value it was recorded for, set
/// once by [`TypedPool::get_homed`] right after the value is written into its item, never
/// changed after. A field of the value ([`pool_home!`] names it), so it is born empty with
/// the value ([`PoolHome::new`] is its only constructor; it is neither `Clone` nor `Copy`) and
/// only a value placed by `get_homed` carries its own address in it.
pub struct PoolHome<T> {
    /// The value's address, 0 while it is in no item.
    at: AtomicUsize,
    _t: PhantomData<fn() -> T>,
}

impl<T> PoolHome<T> {
    /// An empty home (a value not placed in a pool item yet, or never: a `static`).
    pub const fn new() -> Self {
        Self {
            at: AtomicUsize::new(0),
            _t: PhantomData,
        }
    }

    /// Whether this home lies within `value`'s own bytes.
    fn inside(&self, value: &T) -> bool {
        let start = ptr::from_ref(value).addr();
        let me = ptr::from_ref(self).addr();
        me >= start && me + size_of::<Self>() <= start + size_of::<T>()
    }

    /// Records `value`'s address, once (`get_homed`); a home outside its value or recorded
    /// twice is `panic(9)`.
    fn record(&self, value: &T) {
        if !self.inside(value) {
            hal_panic(format_args!("PoolHome: a home outside its value"));
        }
        let at = ptr::from_ref(value).addr();
        if self
            .at
            .compare_exchange(0, at, Ordering::Release, Ordering::Relaxed)
            .is_err()
        {
            hal_panic(format_args!("PoolHome: a value placed twice"));
        }
    }

    /// Whether this home, inside `value`, recorded `value`'s own address.
    fn names(&self, value: &T) -> bool {
        self.inside(value) && self.at.load(Ordering::Acquire) == ptr::from_ref(value).addr()
    }
}

impl<T> Default for PoolHome<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The seal of [`Homed`]: implemented by [`pool_home!`]'s expansion alone.
#[doc(hidden)]
pub mod home_sealed {
    /// The supertrait only [`crate::pool_home!`] implements.
    pub trait HomeSealed {}
}

/// A value that records its place in a pool item in one of its own fields
/// ([`PoolArc::from_ref`]). Implemented by [`pool_home!`] alone (sealed), whose `home` is a
/// direct field of the type, never a home elsewhere.
pub trait Homed: home_sealed::HomeSealed + Send + Sync + Sized + 'static {
    /// The value's home field.
    fn home(&self) -> &PoolHome<Self>;
}

/// Declares the [`Homed`] of a type whose field `$field` is its [`PoolHome`]:
/// `pool_home!(Uidinfo, home);`, `pool_home!(impl[G: Glue] Process<G>, home);`.
#[macro_export]
macro_rules! pool_home {
    (impl[$($gen:tt)*] $ty:ty, $field:ident) => {
        impl<$($gen)*> $crate::mem::pool::home_sealed::HomeSealed for $ty {}

        impl<$($gen)*> $crate::mem::pool::Homed for $ty {
            fn home(&self) -> &$crate::mem::pool::PoolHome<Self> {
                &self.$field
            }
        }
    };
    ($ty:ty, $field:ident) => {
        impl $crate::mem::pool::home_sealed::HomeSealed for $ty {}

        impl $crate::mem::pool::Homed for $ty {
            fn home(&self) -> &$crate::mem::pool::PoolHome<Self> {
                &self.$field
            }
        }
    };
}

/// What an item of a [`TypedPool<T>`] holds: the count, the pool it goes back to, the value.
struct Inner<T: 'static> {
    /// The references in the low half ([`REFS_MASK`]: the live handles and the parked
    /// references), the parked ones among them in the high half ([`PARKED_ONE`]); the parked
    /// count never exceeds the references.
    refs: AtomicUsize,
    pool: &'static TypedPool<T>,
    value: T,
}

/// An owned, counted handle to a pool item holding a `T`: `Deref<Target = T>`, `Clone` adds a
/// reference, the last drop drops the `T` and puts the item back into its pool.
///
/// Invariant: `inner` names an initialised `Inner<T>` of `inner.pool`, whose `refs` counts (in
/// its low half) the live handles to it, this one included, and the references parked by
/// [`PoolArc::forget`] (a handle given up by [`PoolArc::leak`] stays counted for ever); the
/// item is put back only when that count reaches 0, so it outlives every handle and every
/// parked reference. While handles live only shared references to the item are made, except the
/// `&mut T` of [`PoolArc::get_mut`], made only when its handle is the one counted and is
/// borrowed mutably, in a pool that no record reaches. One kind of `PoolArc` counts nothing:
/// the views [`PoolArc::view`] builds ([`View`] through [`PoolArc::homed_view`]), never
/// dropped, which only read `refs` ([`PoolArc::count_of`], at any count, 0 included) or raise
/// it from a non-zero count ([`PoolArc::take`]); they are sound because the caller's borrow of
/// the value (a `View`'s lifetime) or the lock keeping its record keeps the item's last drop
/// from finishing, so the item is not put back while a view exists.
///
/// `#[repr(transparent)]` over its `NonNull`: Rust then guarantees `Option<PoolArc<T>>` the
/// `NonNull`'s niche, `None` all zero bits, which the zeroed items and softcs that hold one
/// rely on (`Process::ps_vmspace`, a zeroed softc's `CredSlot`).
#[repr(transparent)]
pub struct PoolArc<T: Send + Sync + 'static> {
    inner: NonNull<Inner<T>>,
    _owns: PhantomData<Inner<T>>,
}

impl<T: Send + Sync + 'static> PoolArc<T> {
    fn inner(&self) -> &Inner<T> {
        // SAFETY: the item is initialised and outlives every handle, this one included (the
        // invariant; that no one else touches it until it is put back is the registration
        // contract of `RawPool`, `sys/hal/mem/trust.rs`); only shared references to it are made
        // while handles live, but for `get_mut`'s, which exists only while the one handle is
        // borrowed mutably (so `self` here cannot be it, and no other handle exists to be
        // `self`) in a pool whose values no record rebuilds a handle from: this one aliases
        // no `&mut`.
        unsafe { self.inner.as_ref() }
    }

    /// The value, mutably, when this handle is the only one (`Arc::get_mut`): `None` while
    /// other handles exist, and always for a pool of [`TypedPool::init_recorded`] (whose
    /// values a record may give a handle back from at any time: the pmaps). The value of an
    /// amap copy being filled before anyone else sees it (`amap_copy`).
    pub fn get_mut(this: &mut Self) -> Option<&mut T>
    where
        T: Unpin,
    {
        let inner = this.inner();
        // Acquire: the drops of the other handles (Release) happen before this access. The
        // whole word: one reference and none parked.
        if inner.refs.load(Ordering::Acquire) != 1 || inner.pool.recorded() {
            return None;
        }
        // SAFETY: the count is 1, so `this` is the only handle (the invariant), and it is
        // borrowed mutably for as long as the returned reference lives, so no clone can be
        // made of it, no `Deref` through it can run and no other handle exists to make a
        // reference; the pool is not recorded, so `from_value` (which refuses such a pool)
        // cannot make a handle either. The item is initialised and outlives the handle; the
        // shared reference `inner` above ended before this one is made. The reference is to
        // the value alone, which nothing else reaches while it lives.
        Some(unsafe { &mut (*this.inner.as_ptr()).value })
    }

    /// Gives the handle up for a reference that lives for ever: the item stays counted by
    /// this handle, never reaches 0 and is never put back (`uvm_vnode.c`'s vnode objects,
    /// never freed and kept in their vnode across recycling). Other handles may still be
    /// cloned and dropped; none ever gets the value mutably again (the count stays above 1
    /// while one exists).
    pub fn leak(this: Self) -> &'static T {
        let this = ManuallyDrop::new(this);
        // SAFETY: the handle is never dropped (`ManuallyDrop`, and it is not returned), so the
        // count it holds is never released: the count stays at least 1 and the item is never
        // put back (the invariant), so the initialised value is valid for the rest of the
        // kernel's life. Only shared references are made to it from now on: `get_mut` needs a
        // handle whose count is 1, and with this one counted for ever every other handle sees
        // 2 or more.
        unsafe { &(*this.inner.as_ptr()).value }
    }

    /// The value, pinned: it stays where it is until its last handle drops it in place.
    pub fn as_pin(&self) -> Pin<&T> {
        // SAFETY: `Pin`'s contract: the value is not moved, nor its memory invalidated or
        // reused, before its drop runs. The value lives in its pool item from `get_shared`'s
        // write until the last handle's drop, which drops it in place (`drop_in_place`)
        // before the item goes back to its pool (the invariant: the item outlives every
        // handle). Nothing in between can move it: handles give `&T` alone, but for
        // `get_mut`, which needs `T: Unpin` (so a value for which pinning means something is
        // never given mutably), and `leak`, which gives a `&'static T`; no API reads the value
        // out of its item.
        unsafe { Pin::new_unchecked(&self.inner().value) }
    }

    /// One more handle to the item holding `value`, counted as a clone: `refcnt_take` of a
    /// pointer a list lends (`prfind`'s caller that keeps the process while it sleeps). `None`
    /// for a value no recorded pool placed (its [`PoolHome`] empty: proc0's `static`, a value
    /// on a stack). A value whose last handle is gone, its drop under way, is `panic(9)`.
    pub fn from_ref(value: &T) -> Option<Self>
    where
        T: Homed,
    {
        Self::homed(value, Rebuild::Count)
    }

    /// [`PoolArc::from_ref`] for a value whose last handle may be gone: `None` then (its
    /// drop under way, the item about to go back), never a handle to it. `fd_iterfile`'s skip
    /// of a file whose `f_count` is 0 while `filehead` still lends it under `fhdlk`.
    pub fn try_from_ref(value: &T) -> Option<Self>
    where
        T: Homed,
    {
        Self::homed(value, Rebuild::CountUnlessLast)
    }

    /// Gives the handle up and parks its reference: the count stays (so [`PoolArc::count`]
    /// still includes it and the item stays alive), and one [`PoolArc::adopt`] of the value
    /// takes it back as a handle. The reference a word in legacy memory holds (a descriptor
    /// in flight in a unix-domain message, the C's `FREF` in `unp_internalize`); a parked
    /// reference never adopted keeps its item for ever, as a leaked handle does.
    pub fn forget(this: Self)
    where
        T: Homed,
    {
        let this = ManuallyDrop::new(this);
        // The parked count never exceeds the references, which `MAX_REFS` bounds below the
        // half's top, so this cannot carry out of the word. Release: what this handle's
        // holder wrote happens before the adopter's reads (`adopt`'s Acquire pairs with it).
        this.inner().refs.fetch_add(PARKED_ONE, Ordering::Release);
    }

    /// A handle for one reference [`PoolArc::forget`] parked on the item holding `value`
    /// (the C's message whose descriptor `unp_externalize` installs or `unp_discard` drops):
    /// the count does not change. `None` when no reference is parked there, or for a value no
    /// recorded pool placed. Parked references are counted, not named: adopting one more
    /// than were parked answers `None`, never a second handle for one reference.
    pub fn adopt(value: &T) -> Option<Self>
    where
        T: Homed,
    {
        Self::homed(value, Rebuild::Adopt)
    }

    /// One more reference, parked at once: [`PoolArc::forget`] of a clone in one atomic add.
    /// An index's own reference to the item (pf's state list and state table: the C's
    /// `pf_state_ref` before `TAILQ_INSERT_TAIL`, `pf_state_key_ref` before `RBT_INSERT`),
    /// which the index lends by `&T` and gives up with [`PoolArc::drop_parked`]: the C's one
    /// read-modify-write at each end, where a clone and a `forget` would be two.
    pub fn park(this: &Self)
    where
        T: Homed,
    {
        // As a clone and a `forget` together: one reference and one parked one. Release, as
        // `forget`'s: the parker's writes happen before an adopter's reads.
        let old = this
            .inner()
            .refs
            .fetch_add(1 + PARKED_ONE, Ordering::Release);
        if old & REFS_MASK >= MAX_REFS {
            hal_panic(format_args!("PoolArc: reference count overflow"));
        }
    }

    /// Gives up one reference [`PoolArc::park`] (or [`PoolArc::forget`]) parked on the item
    /// holding `value`, in one atomic read-modify-write: the C's `pf_state_unref` after
    /// `TAILQ_REMOVE`, `pf_state_key_unref` after `RBT_REMOVE`. `None` when other references
    /// remain; when the parked one was the last, it is handed back as the last handle
    /// (adopted, the count unchanged), for the caller to drop once it no longer reads
    /// `value`, as the C's last unref frees. `panic(9)` when no reference is parked there or
    /// the value is of no recorded pool: an unref the C would make of a count it does not hold.
    pub fn drop_parked(value: &T) -> Option<Self>
    where
        T: Homed,
    {
        let Some(view) = Self::homed_view(value) else {
            hal_panic(format_args!(
                "PoolArc::drop_parked: a value no recorded pool placed"
            ));
        };
        // Release, as a handle's drop: what this holder wrote happens before the last
        // reference's drop. A parked reference keeps the count above 0, so the item is live.
        let r = view
            .inner()
            .refs
            .try_update(Ordering::Release, Ordering::Relaxed, |c| {
                if c >> PARK_SHIFT == 0 {
                    None
                } else if c & REFS_MASK > 1 {
                    Some(c - PARKED_ONE - 1)
                } else {
                    Some(c - PARKED_ONE)
                }
            });
        match r {
            Err(_) => hal_panic(format_args!("PoolArc::drop_parked: no reference parked")),
            Ok(c) if c & REFS_MASK > 1 => None,
            Ok(_) => {
                // The last reference, adopted: every other holder's writes (their drops'
                // Release) happen before the caller's drop of it.
                fence(Ordering::Acquire);
                Some(PoolArc {
                    inner: view.inner,
                    _owns: PhantomData,
                })
            }
        }
    }

    /// The references alive now on the item holding `value` (a snapshot, as
    /// [`PoolArc::count`]), read without a handle: the C's `fp->f_count` read where taking
    /// a reference could make its holder the last one (`unp_gc` under `unp_gc_lock`, whose
    /// last close would take that lock again). 0 for a value no recorded pool placed, and
    /// for one whose last handle is gone.
    pub fn count_of(value: &T) -> usize
    where
        T: Homed,
    {
        Self::homed_view(value).map_or(0, |v| Self::count(&v))
    }

    /// The handle [`PoolArc::from_ref`], [`PoolArc::try_from_ref`] and [`PoolArc::adopt`]
    /// rebuild for `value`, as `how` says.
    fn homed(value: &T, how: Rebuild) -> Option<Self>
    where
        T: Homed,
    {
        let view = Self::homed_view(value)?;
        Self::take(&view, how)
    }

    /// A view of the item holding `value` (no reference of its own, never dropped), for
    /// [`PoolArc::homed`] and [`PoolArc::count_of`] to read or raise its count while `value`
    /// is borrowed; `None` for a value no recorded pool placed. The view borrows `value`
    /// ([`View`]), so it cannot outlive it.
    fn homed_view(value: &T) -> Option<View<'_, T>>
    where
        T: Homed,
    {
        if !value.home().names(value) {
            return None;
        }
        let at = NonNull::from(value);
        // SAFETY: `view`'s contract. `at` is the address of the value of an item of a
        // `TypedPool<T>` made by `init_recorded`: the home checked above is a direct field of
        // `value` (`Homed` is implemented by `pool_home!` alone, sealed, and names a field of
        // the type) holding `value`'s own address, and the only store of a non-zero address
        // into a home is `get_homed`'s, into the home of the value it has just written into an
        // item of a recorded pool, of that value's address (a home is born empty with its
        // value, `PoolHome::new` being its only constructor, neither `Clone` nor `Copy`; a
        // recorded pool never gives its values mutably and no API moves a value out of an
        // item, so a home's bytes never leave the value they were recorded in). So `value`
        // is that value, still in its item; `from_value` checks the pool's flag again. The
        // item is not put back during the call: `value` is borrowed for it, and an item goes
        // back only after its value's drop, which no `&T` survives but one a pinned list
        // lends, whose element's drop stops the kernel while it is linked (hal::ds::pinlist's
        // I1) before its memory goes back. The view borrows `value` (`View`'s lifetime), so
        // it lives no longer than the caller's borrow; a count of 0 is refused
        // by `take` (a panic or `None`, as `how` says), never taken back to 1; an adoption
        // takes a parked reference, which only exists while the count is above 0.
        let arc = unsafe { Self::view(at) };
        Some(View {
            arc,
            _value: PhantomData,
        })
    }

    /// Whether two handles name the same item.
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.inner == b.inner
    }

    /// The references alive now (a snapshot): the handles and the parked references
    /// ([`PoolArc::forget`]), as the C's `f_count` counts the slots, the holders and the
    /// messages in flight.
    pub fn count(this: &Self) -> usize {
        this.inner().refs.load(Ordering::Relaxed) & REFS_MASK
    }

    /// `FRELE`'s decrement: gives the handle up, and when it held the last reference returns
    /// the item at count 0 ([`Last`]), which the caller reads (a fallible close, `fdrop`'s
    /// `fo_close`) and drops to free it; `None` when other references remain.
    pub fn try_last(this: Self) -> Option<Last<T>> {
        let this = ManuallyDrop::new(this);
        this.release()
    }

    /// Releases this handle's reference; the last one returns the item at count 0. The
    /// caller does not use the handle after this (a drop, or a handle given up).
    fn release(&self) -> Option<Last<T>> {
        let old = self.inner().refs.fetch_sub(1, Ordering::Release);
        if old & REFS_MASK != 1 {
            return None;
        }
        if old >> PARK_SHIFT != 0 {
            hal_panic(format_args!(
                "PoolArc: a parked reference outlived the count"
            ));
        }
        // The last reference: every other handle's writes happen before what follows.
        fence(Ordering::Acquire);
        Some(Last {
            inner: self.inner,
            _owns: PhantomData,
        })
    }

    /// The value's address, for what reports it as a number (`kinfo_file`'s `f_data`); never
    /// to be dereferenced.
    pub fn as_ptr(this: &Self) -> *const T {
        &raw const this.inner().value
    }

    /// The handle with its type erased ([`AnyArc`]): the same reference, counted as before,
    /// lent back as a `&T` to who names `T` ([`AnyArc::downcast_ref`]).
    pub fn erase(this: Self) -> AnyArc {
        let this = ManuallyDrop::new(this);
        AnyArc {
            item: this.inner.cast(),
            vt: &Erased::<T>::VT,
        }
    }

    /// One more handle to the item whose value `value` points at, counted as a clone: the C's
    /// `pmap_reference` of a pointer a record keeps (`pve->pv_pmap`), for who must hold the
    /// object after dropping the lock that keeps the record. The item is reached back from
    /// the value by `offset_of!`, with the provenance `get_shared` exposed for the whole item.
    ///
    /// # Safety
    ///
    /// As [`PoolArc::view`]'s.
    #[cfg_attr(
        not(target_os = "none"),
        allow(dead_code, reason = "the pmap backends' alone; the host has none")
    )]
    pub(crate) unsafe fn from_value(value: NonNull<T>) -> Self {
        // SAFETY: the caller keeps `view`'s contract (this function's own); the view is used
        // at once, inside it.
        let view = unsafe { Self::view(value) };
        match Self::take(&view, Rebuild::Count) {
            Some(h) => h,
            None => hal_panic(format_args!("PoolArc::from_value: no handle rebuilt")),
        }
    }

    /// A view of the item whose value `value` points at: a `PoolArc` that holds no reference
    /// of its own and is never dropped, through which [`PoolArc::take`] makes a handle or the
    /// count is read. The item is reached back from the value by `offset_of!`, with the
    /// provenance `get_shared` exposed for the whole item.
    ///
    /// # Safety
    ///
    /// `value` is the address of the value of an item of a `TypedPool<T>` made by
    /// [`TypedPool::init_recorded`] (one `get_shared` made; such a pool never gives its values
    /// mutably, so no `&mut` from `get_mut` can be alive beside the handle made here; the
    /// pool's flag is checked, a panic, which catches a wrong pool) that has not been put back
    /// into its pool and is not put back during this call:
    /// the caller holds the lock that keeps the record of the pointer, and the object's drop
    /// refuses to finish while a record is left (a pmap with a pv entry: `hal::vm::pmap`'s last
    /// drop panics, and a drop that does not finish never puts the item back). The count may
    /// be anything: a count of 0 (the last handle dropped, its drop under way) is refused by
    /// [`PoolArc::take`] with a panic or `None` (as its `how` says), never taken back to 1, so
    /// no second last drop can follow, and only read by [`PoolArc::count_of`]; a parked
    /// reference exists only while the count is above 0. The view is used only while those
    /// hold (the caller's lock or borrow), never kept.
    unsafe fn view(value: NonNull<T>) -> ManuallyDrop<Self> {
        let addr = value.as_ptr().addr() - offset_of!(Inner<T>, value);
        let Some(inner) = NonNull::new(ptr::with_exposed_provenance_mut::<Inner<T>>(addr)) else {
            hal_panic(format_args!("PoolArc::from_value: a null item"));
        };
        // A view the caller's guarantee makes valid (the item is not put back), never dropped:
        // its count is raised only from a live count, never from 0.
        let borrowed = ManuallyDrop::new(PoolArc {
            inner,
            _owns: PhantomData,
        });
        if !borrowed.inner().pool.recorded() {
            hal_panic(format_args!(
                "PoolArc::from_value: an item of a pool no record reaches"
            ));
        }
        borrowed
    }

    /// A handle to the item `view` names, as `how` says: one more reference (panicking at a
    /// count of 0, or answering `None` there), or a parked reference adopted (`None` when
    /// none is parked).
    fn take(view: &Self, how: Rebuild) -> Option<Self> {
        let inner = view.inner;
        let refs = &view.inner().refs;
        let taken = match how {
            Rebuild::Count | Rebuild::CountUnlessLast => {
                refs.try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                    let n = c & REFS_MASK;
                    (n != 0 && n < MAX_REFS).then(|| c + 1)
                })
            }
            // Acquire: the parking handle's writes happen before the adopter's reads.
            Rebuild::Adopt => refs.try_update(Ordering::Acquire, Ordering::Relaxed, |c| {
                (c >> PARK_SHIFT != 0).then(|| c - PARKED_ONE)
            }),
        };
        match (taken, how) {
            (Ok(_), _) => Some(PoolArc {
                inner,
                _owns: PhantomData,
            }),
            (Err(_), Rebuild::Adopt) => None,
            (Err(c), _) if c & REFS_MASK == 0 => match how {
                Rebuild::CountUnlessLast => None,
                _ => hal_panic(format_args!(
                    "PoolArc::from_value: an item whose last handle is gone"
                )),
            },
            (Err(_), _) => hal_panic(format_args!("PoolArc: reference count overflow")),
        }
    }
}

impl<T: Send + Sync + 'static> Deref for PoolArc<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner().value
    }
}

impl<T: Send + Sync + 'static> Clone for PoolArc<T> {
    fn clone(&self) -> Self {
        let old = self.inner().refs.fetch_add(1, Ordering::Relaxed);
        if old & REFS_MASK >= MAX_REFS {
            hal_panic(format_args!("PoolArc: reference count overflow"));
        }
        PoolArc {
            inner: self.inner,
            _owns: PhantomData,
        }
    }
}

impl<T: Send + Sync + 'static> Drop for PoolArc<T> {
    fn drop(&mut self) {
        // The last reference frees the item (`Last`'s drop); `self` is not used after.
        drop(self.release());
    }
}

impl<T: SmrCounted> CountedSealed for PoolArc<T> {}

impl<T: SmrCounted> CountedArc<T> for PoolArc<T> {
    /// Gives the handle up for its value's address, the reference it counts kept: the word
    /// form of `hal::sync::smr`'s counted words ([`crate::sync::smr::SmrArcWord`]), which hold a reference
    /// as the bare pointer; [`CountedArc::from_raw`] takes it back. The pointer carries the
    /// whole item's provenance (it is the item's pointer moved to the value, never a
    /// reference's), so the step back to the count is in bounds.
    fn into_raw(this: Self, _seal: Seal) -> NonNull<T> {
        let this = ManuallyDrop::new(this);
        let at = this
            .inner
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(offset_of!(Inner<T>, value))
            .cast::<T>();
        match NonNull::new(at) {
            Some(p) => p,
            None => hal_panic(format_args!("PoolArc::into_raw: a null value")),
        }
    }

    unsafe fn from_raw(value: NonNull<T>, _seal: Seal) -> Self {
        let at = value
            .as_ptr()
            .cast::<u8>()
            .wrapping_sub(offset_of!(Inner<T>, value))
            .cast::<Inner<T>>();
        match NonNull::new(at) {
            Some(inner) => PoolArc {
                inner,
                _owns: PhantomData,
            },
            None => hal_panic(format_args!("PoolArc::from_raw: a null item")),
        }
    }
}

// SAFETY: a handle gives `&T` on any CPU (`T: Sync`) and the last one, on whichever CPU drops
// it, drops the `T` there (`T: Send`); the count is atomic.
unsafe impl<T: Send + Sync + 'static> Send for PoolArc<T> {}

// SAFETY: `&PoolArc<T>` gives `&T` and clones (an atomic increment); with `T: Sync` sharing it
// across CPUs is sound, and a clone moved elsewhere is covered by `Send` above.
unsafe impl<T: Send + Sync + 'static> Sync for PoolArc<T> {}

/// One word that holds a [`PoolArc`] or nothing, set once while a lock is held shared and
/// cleared only while it is held exclusively: pf's `sk_reverse`, which `pf_state_key_link_reverse`
/// sets with `atomic_cas_ptr` under the state lock read-locked (two packets of one connection
/// may race to link the same pair, one wins) and `pf_state_key_unlink_reverse` clears under it
/// write-locked. The slot holds the reference the C's `pf_state_key_ref` takes.
///
/// It binds, at first use, to the lock of the first witness it sees, and refuses any other:
/// [`ArcSlot::get`] lends the value for as long as its witness of that lock is borrowed, and
/// only [`ArcSlot::take`], which needs the lock's whole exclusive witness mutably, gives the
/// reference up, so no lent value is released under its reader. The binding is a second word
/// beside the pointer: without it a witness of another lock could take the value from under
/// a reader of the first. In `pool.rs` because it holds the handle as its bare item pointer
/// (the handle's private field): built back without a raw form, one deref (`get`).
pub struct ArcSlot<T: Send + Sync + 'static> {
    /// The item of the handle the slot holds (its reference kept), null when empty.
    word: AtomicPtr<Inner<T>>,
    /// The identity of the lock the slot is bound to, 0 before its first use.
    key: AtomicUsize,
    /// The slot owns a handle: `Send` and `Sync` as one.
    _owns: PhantomData<PoolArc<T>>,
}

impl<T: Send + Sync + 'static> ArcSlot<T> {
    /// An empty slot, bound to no lock yet.
    pub const fn new() -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            key: AtomicUsize::new(0),
            _owns: PhantomData,
        }
    }

    /// Binds the slot to `w`'s lock at its first use; panics on a witness of another lock.
    #[inline]
    fn bind<W: Witness + ?Sized>(&self, w: &W) {
        let id = w.lock_id().raw();
        // Two first uses under one lock's shared witness may race (the C's `sk_reverse` race
        // itself): the loser is bound too.
        if !LockId::bind_key(&self.key, id) {
            hal_panic(format_args!("ArcSlot: a witness of another lock"));
        }
    }

    /// Whether the slot holds nothing, asked with no lock: `READ_ONCE(inp->inp_pf_sk) == NULL`.
    ///
    /// A hint and no more: it may be stale as soon as it is read, and it orders nothing. Who
    /// acts on "not empty" takes the lock and looks again ([`ArcSlot::get`], [`ArcSlot::take`]);
    /// who returns on "empty" says why nobody can be filling the slot then.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.word.load(Ordering::Relaxed).is_null()
    }

    /// `atomic_cas_ptr(&sk->sk_reverse, NULL, skrev)`: puts `v` in the empty slot, under any
    /// witness of its lock; `Err(v)` (the handle back, nothing changed) when a value is there,
    /// as the C's loser drops the reference it took.
    pub fn set_if_none<W: Witness + ?Sized>(&self, w: &W, v: PoolArc<T>) -> Result<(), PoolArc<T>> {
        self.bind(w);
        // Release: what was written into the value before it was set happens before a
        // reader's `get` on another CPU (its Acquire), both under the shared lock, which
        // orders neither.
        match self.word.compare_exchange(
            ptr::null_mut(),
            v.inner.as_ptr(),
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                // The slot keeps the handle's reference.
                core::mem::forget(v);
                Ok(())
            }
            Err(_) => Err(v),
        }
    }

    /// The value the slot holds, lent for as long as the slot and the witness are borrowed.
    pub fn get<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> Option<&'a T> {
        self.bind(w);
        // Acquire: pairs with `set_if_none`'s Release.
        let p = NonNull::new(self.word.load(Ordering::Acquire))?;
        // SAFETY: a non-null word names the item of a handle `set_if_none` gave up into the
        // slot, whose reference the slot keeps (the word goes back to null only by `take`,
        // which hands the reference back as a handle, or by the drop), so the item is
        // initialised and not put back (`PoolArc`'s invariant: an item outlives every
        // reference). Only shared references to it are made while a reference lives (the
        // invariant; `get_mut` needs the one counted handle borrowed mutably, and the slot's
        // reference makes the count above 1 for every other handle). The reference borrows
        // the slot and `w`, a witness of the lock the slot is bound to (checked above): the
        // reference is given up only by `take`, which needs that lock's whole exclusive
        // witness mutably, so it cannot run while `w` is borrowed (a reader's witness and a
        // writer's never coexist, and a part of a split witness is not `Divisible`), and by
        // the drop, which needs the slot mutably. So the value outlives the reference. The
        // pointer is the handle's own, with the item's whole provenance.
        Some(unsafe { &(*p.as_ptr()).value })
    }

    /// `pf_state_key_unlink_reverse`'s clear: the handle the slot held (its reference, for the
    /// caller to drop: the C's unref), or `None`; under the lock's whole exclusive witness.
    pub fn take<W: Divisible + ?Sized>(&self, w: &mut W) -> Option<PoolArc<T>> {
        self.bind(&*w);
        // Acquire: the setter's writes, as a handle's holder sees them.
        NonNull::new(self.word.swap(ptr::null_mut(), Ordering::Acquire)).map(|inner| PoolArc {
            inner,
            _owns: PhantomData,
        })
    }
}

impl<T: Send + Sync + 'static> Default for ArcSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Send + Sync + 'static> Drop for ArcSlot<T> {
    /// The reference the slot holds, released.
    fn drop(&mut self) {
        if let Some(inner) = NonNull::new(*self.word.get_mut()) {
            drop(PoolArc {
                inner,
                _owns: PhantomData,
            });
        }
    }
}

/// The word form of a handle, for [`HandleWord`] alone: in a private module, its methods
/// taking what only this file makes, so no code outside it implements the trait or turns a
/// handle into its word.
mod word_form {
    /// The argument that keeps [`WordForm`]'s methods to `hal::mem::pool` (a generic caller
    /// bounded by [`super::WordHandle`] could name them otherwise).
    pub struct Seal(pub(super) ());

    /// A counted handle as one word and back.
    pub trait WordForm: Sized {
        /// Gives the handle up for its word, the reference it counts kept. The word is never
        /// 0 and its bit 0 ([`super::HANDLE_TAG`]) is clear: checked per type when compiled.
        fn into_word(self, seal: Seal) -> usize;

        /// The handle [`WordForm::into_word`] gave up, back: the reference it counted, this
        /// handle's again.
        ///
        /// # Safety
        ///
        /// `word` was returned by `into_word` of a handle of this very type, and the
        /// reference that call kept has not been taken back yet: one `from_word` per
        /// `into_word`, so the item is still counted by it (alive, the handle type's
        /// invariant) and this handle becomes the one that counts it.
        unsafe fn from_word(word: usize, seal: Seal) -> Self;
    }
}

/// A handle a [`HandleWord`] holds: a [`PoolArc`] (its value's address) or a [`ThinArc`].
/// Sealed: those two. `Send`, since a word is: the structure it is in crosses CPUs with it.
pub trait WordHandle: word_form::WordForm + Send + 'static {}

impl<T: Send + Sync + 'static> WordHandle for PoolArc<T> {}

impl WordHandle for ThinArc {}

/// One word that holds a counted handle or nothing, taken and put through `&self` by the one
/// owner of the structure it is in: the two pf words of a packet header, `struct pkthdr_pf`'s
/// `statekey` and `inp`, a pointer each in the C, whose reference `pf_mbuf_link_state_key`
/// takes and `pf_mbuf_unlink_state_key` drops. No lock guards it and it counts nothing of its
/// own (`!Sync`: the packet has one owner at a time), and it is as wide as the C's pointer.
///
/// Until N8.7 the word may hold instead an address of `bsd`'s pf, a number to this type
/// ([`HandleWord::raw`], [`HandleWord::set_raw`]; docs/SCAFFOLDING.md): never read through
/// here, never counted, never a handle. That second meaning is why the type exists: without
/// it `Cell<Option<PoolArc<T>>>` is the same word with no `unsafe`, and N8.7 puts that in its
/// place (docs/SCAFFOLDING.md, with what it needs).
///
/// Invariant: the word is 0 (empty), or odd, and then it is `h.into_word() | HANDLE_TAG` of
/// one `H` whose reference this word owns, or even and not 0, and then a raw word, which means
/// nothing here. The field is private to this module, where an odd word is written by
/// [`HandleWord::put`] alone, from the handle it consumes; [`HandleWord::take`] writes 0 as it
/// gives the handle back, `set_raw` refuses an odd word and a held handle, and no method tells
/// an odd word. The type is neither `Clone` nor `Copy`, so a word is moved with the structure
/// it is in and never doubled; a structure whose bytes are zeroed once moved out (the mbuf's
/// overlay) leaves an empty word.
///
/// The marker makes the type invariant in `H`, which the word gives and takes by `&self` (a
/// covariant one would let a put of one type be taken as another). The word is `Send` because
/// every [`WordHandle`] is, a bound of the trait, checked where the word's type is written and
/// not again in every type that holds an mbuf (from `PfStateKey` that proof runs through all
/// of pf's objects, past the compiler's recursion limit once a socket or a process stands
/// before it); it is not `Sync`, by its `Cell`.
///
/// ```
/// use hal::mem::pool::{HandleWord, PoolArc};
/// fn send<T: Send>() {}
/// send::<HandleWord<PoolArc<u64>>>();
/// ```
/// Shared between CPUs it is refused: two of them could take one reference.
/// ```compile_fail,E0277
/// use hal::mem::pool::{HandleWord, PoolArc};
/// fn sync<T: Sync>() {}
/// sync::<HandleWord<PoolArc<u64>>>();
/// ```
/// So is a value whose address may be odd, which the word could not tell from a raw one:
/// ```compile_fail,E0080
/// use hal::mem::pool::{HandleWord, PoolArc};
/// fn put(w: &HandleWord<PoolArc<u8>>, h: PoolArc<u8>) {
///     w.put(h);
/// }
/// # let _: fn(&HandleWord<PoolArc<u8>>, PoolArc<u8>) = put;
/// ```
#[repr(transparent)]
pub struct HandleWord<H: WordHandle> {
    word: Cell<usize>,
    _handle: PhantomData<fn(H) -> H>,
}

impl<H: WordHandle> HandleWord<H> {
    /// An empty word.
    pub const fn new() -> Self {
        Self {
            word: Cell::new(0),
            _handle: PhantomData,
        }
    }

    /// The handle the word holds, given back with its reference, the word empty; `None` for an
    /// empty word and for a raw one, which stays.
    #[inline]
    pub fn take(&self) -> Option<H> {
        let w = self.word.get();
        if w & HANDLE_TAG == 0 {
            return None;
        }
        self.word.set(0);
        // SAFETY: an odd word is `h.into_word() | HANDLE_TAG` of a handle `h: H` that `put`
        // consumed, and this word owns its reference (the type's invariant: the field is
        // private to this module, `put` is the one writer of an odd word, `set_raw` refuses
        // one, `new` writes 0). It is taken back here once: the word was set to 0 just above,
        // before the handle exists, so no later `take`, `put`, `clone_out` or drop of `self`
        // finds it; nothing ran in between (two accesses of a `Cell`); no other CPU reads
        // the word (`Cell`: `!Sync`); and no copy of it exists, since the type is not `Clone`
        // and a move leaves no value behind. The word may have been put on another CPU and
        // moved here with its structure: `H: Send` (`WordHandle`'s bound). `into_word` leaves
        // bit 0 clear (checked per type when compiled), so clearing the tag gives exactly the
        // word it returned.
        Some(unsafe { H::from_word(w & !HANDLE_TAG, word_form::Seal(())) })
    }

    /// Puts `h` in the empty word, which owns its reference from here on. A word that holds a
    /// handle or a raw word is `panic(9)`: the C's
    /// `KASSERT(m->m_pkthdr.pf.statekey == NULL)`.
    #[inline]
    pub fn put(&self, h: H) {
        if self.word.get() != 0 {
            hal_panic(format_args!("HandleWord::put: the word is not empty"));
        }
        self.word.set(h.into_word(word_form::Seal(())) | HANDLE_TAG);
    }

    /// One more handle to what the word holds, counted once, for a copy of the structure the
    /// word is in (`m_dup_pkthdr`); `None` as [`HandleWord::take`].
    #[inline]
    pub fn clone_out(&self) -> Option<H>
    where
        H: Clone,
    {
        // Taken for the clone and put back: the word is empty in between, which nobody sees
        // (one owner; a clone runs no code but the count's), and a count that overflows
        // stops the kernel with the handle dropped, not doubled.
        let h = self.take()?;
        let one_more = h.clone();
        self.put(h);
        Some(one_more)
    }

    /// The raw word of `bsd`'s pf; 0 while the word is empty or holds a handle. Scaffolding
    /// until N8.7.
    #[inline]
    pub fn raw(&self) -> usize {
        let w = self.word.get();
        if w & HANDLE_TAG == 0 { w } else { 0 }
    }

    /// Stores the raw word `w`, or empties the word of one (`w` 0). A word that holds a
    /// handle, whose reference would be lost, and an odd `w`, which would be read back as a
    /// handle, are `panic(9)`. Scaffolding until N8.7.
    #[inline]
    pub fn set_raw(&self, w: usize) {
        if (self.word.get() | w) & HANDLE_TAG != 0 {
            hal_panic(format_args!(
                "HandleWord::set_raw: an odd word, or a word that holds a handle"
            ));
        }
        self.word.set(w);
    }
}

impl<H: WordHandle> Default for HandleWord<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: WordHandle> Drop for HandleWord<H> {
    /// The reference the word holds, released; a raw word is its writer's to release.
    #[inline]
    fn drop(&mut self) {
        drop(self.take());
    }
}

impl<T: Send + Sync + 'static> word_form::WordForm for PoolArc<T> {
    #[inline]
    fn into_word(self, _seal: word_form::Seal) -> usize {
        const {
            assert!(
                align_of::<T>() > HANDLE_TAG,
                "HandleWord: a value whose address may be odd"
            );
        }
        let this = ManuallyDrop::new(self);
        // The value's address, as the C's pointer names it: at least 2-aligned (asserted
        // above) and inside the item, so neither odd nor 0. The item's whole provenance is
        // exposed (`get_shared` did already), for `from_word`'s step back.
        this.inner
            .as_ptr()
            .wrapping_byte_add(offset_of!(Inner<T>, value))
            .expose_provenance()
    }

    #[inline]
    unsafe fn from_word(word: usize, _seal: word_form::Seal) -> Self {
        let item = ptr::with_exposed_provenance_mut(word - offset_of!(Inner<T>, value));
        match NonNull::new(item) {
            Some(inner) => PoolArc {
                inner,
                _owns: PhantomData,
            },
            None => hal_panic(format_args!("HandleWord: a null item")),
        }
    }
}

/// The vtable of each type a [`ThinArc`] erased, each entry set once, by the first handle of
/// its type, and never changed: what an entry's number means is fixed before a word carries
/// it.
static THIN_VTS: [OnceStatic<&'static ErasedVt>; THIN_TYPES] =
    [const { OnceStatic::new() }; THIN_TYPES];

/// `own`'s entry of `entries` ([`THIN_VTS`]), made by the first handle of its type. A type is
/// known by its `TypeId`: a vtable's address does not name one (the compiler may keep a
/// constant twice), it only saves the calls when it is the same. A type past the last entry
/// is `panic(9)`.
fn thin_index(entries: &[OnceStatic<&'static ErasedVt>], own: &'static ErasedVt) -> usize {
    for (i, entry) in entries.iter().enumerate() {
        let vt = loop {
            if let Some(vt) = entry.get() {
                break *vt;
            }
            if entry.set(own).is_ok() {
                return i;
            }
            // Another CPU is writing the entry (one store, the first handle of a type in the
            // system's life): it is read once written. Not for an interrupt handler, which
            // would wait for the code it interrupted.
            hint::spin_loop();
        };
        if ptr::eq(vt, own) || (vt.type_id)() == (own.type_id)() {
            return i;
        }
    }
    hal_panic(format_args!(
        "ThinArc: more than {} types of value erased",
        entries.len()
    ))
}

/// An [`AnyArc`] of a [`PoolArc`] in one word, where a structure of the C's has one pointer
/// (`pkthdr_pf.inp`, whose pcb's type `hal` and the mbuf do not know): the item's address and,
/// in the two bits above bit 0 that its alignment leaves, which of [`THIN_VTS`] is its vtable.
///
/// Invariant: `word` is `item | i << THIN_SHIFT` where `item` is the address of the `Inner<T>`
/// of a live [`PoolArc<T>`]'s reference that this value owns (one count, given up by the
/// handle [`ThinArc::new`] consumed, or counted by a clone), aligned to 8 (checked per `T`
/// when compiled) and with its provenance exposed, and entry `i` of [`THIN_VTS`] holds the
/// vtable of `PoolArc<T>` ([`thin_index`]), for ever. The field is private to this module.
///
/// It is `Send` and `Sync` as the [`AnyArc`] it stands for, through its marker. It goes
/// when the pcb loses its type parameter (N9) and the header can name it (docs/SCAFFOLDING.md).
pub struct ThinArc {
    word: NonZeroUsize,
    _owns: PhantomData<AnyArc>,
}

impl ThinArc {
    /// `h` with its type erased, the same reference.
    pub fn new<T: Send + Sync + 'static>(h: PoolArc<T>) -> Self {
        const {
            assert!(
                align_of::<Inner<T>>() > (THIN_MASK | HANDLE_TAG),
                "ThinArc: an item with no room for the type's bits"
            );
        }
        let bits = thin_index(&THIN_VTS, &Erased::<T>::VT) << THIN_SHIFT;
        let this = ManuallyDrop::new(h);
        Self::of_word(this.inner.as_ptr().expose_provenance() | bits)
    }

    /// The value of `word`, a word of the type's invariant whose reference the caller gives
    /// over (0 names no item).
    #[inline]
    fn of_word(word: usize) -> Self {
        match NonZeroUsize::new(word) {
            Some(word) => Self {
                word,
                _owns: PhantomData,
            },
            None => hal_panic(format_args!("ThinArc: a null item")),
        }
    }

    /// The two-word handle this one stands for, over the same reference, which it does not
    /// count again: never dropped as it is, so whoever asks either lends from it while `self`
    /// is borrowed, or makes it the owner of the reference and never uses `self` again.
    #[inline]
    fn view(&self) -> ManuallyDrop<AnyArc> {
        let word = self.word.get();
        let item = NonNull::new(ptr::with_exposed_provenance_mut::<()>(word & !THIN_MASK));
        let vt = THIN_VTS[(word & THIN_MASK) >> THIN_SHIFT].get();
        let (Some(item), Some(vt)) = (item, vt) else {
            hal_panic(format_args!("ThinArc: a word that names no item"));
        };
        // SAFETY: `from_raw`'s contract is `AnyArc`'s invariant. `word` is `item | i <<
        // THIN_SHIFT` for the `Inner<T>` of a live `PoolArc<T>`'s reference this value owns
        // (the type's invariant: the field is private to this module, and made only by `new`
        // from the handle it consumes, by `clone` with the reference it counted, and by
        // `from_word` from the word of a `ThinArc` given up), so clearing the two bits, which
        // the item's alignment leaves 0 (checked in `new` per `T` when compiled), gives the
        // item's own address, whose provenance `new` exposed; and entry `i`, set before `new`
        // made the word and never changed, holds a vtable whose `TypeId` is `T`'s, made by
        // `Erased::<T>::VT` for the same kind of handle. `T: Send + Sync + 'static` by `new`'s
        // bound. The reference is not doubled: the result is in a `ManuallyDrop`, and this
        // module's callers either borrow it (`clone`), which gives nothing up, or take it out
        // of a `self` they own and forget (`widen`, `downcast`, the drop).
        ManuallyDrop::new(unsafe { AnyArc::from_raw(item, vt) })
    }

    /// The same reference as an [`AnyArc`], whose [`AnyArc::downcast_ref`] lends the value.
    #[inline]
    pub fn widen(self) -> AnyArc {
        ManuallyDrop::into_inner(ManuallyDrop::new(self).view())
    }

    /// The handle back with its type, when the value is a `T`; the value itself otherwise.
    pub fn downcast<T: Send + Sync + 'static>(self) -> Result<PoolArc<T>, Self> {
        let this = ManuallyDrop::new(self);
        match ManuallyDrop::into_inner(this.view()).into_raw_if::<T>(ErasedKind::Pool) {
            Ok(item) => Ok(PoolArc {
                inner: item.cast(),
                _owns: PhantomData,
            }),
            Err(other) => {
                // The reference stays `this`'s.
                core::mem::forget(other);
                Err(ManuallyDrop::into_inner(this))
            }
        }
    }
}

impl Clone for ThinArc {
    #[inline]
    fn clone(&self) -> Self {
        // One more reference, which the value returned owns under the same word.
        core::mem::forget(AnyArc::clone(&self.view()));
        Self {
            word: self.word,
            _owns: PhantomData,
        }
    }
}

impl Drop for ThinArc {
    #[inline]
    fn drop(&mut self) {
        // The value's reference given up once, as `self` is not used after its drop.
        drop(ManuallyDrop::into_inner(self.view()));
    }
}

impl word_form::WordForm for ThinArc {
    #[inline]
    fn into_word(self, _seal: word_form::Seal) -> usize {
        // Bit 0 is clear: the item's address is a multiple of 8 and the type's bits are 1
        // and 2.
        ManuallyDrop::new(self).word.get()
    }

    #[inline]
    unsafe fn from_word(word: usize, _seal: word_form::Seal) -> Self {
        Self::of_word(word)
    }
}

/// A counted handle whose `T` is erased: a [`PoolArc<T>`] ([`PoolArc::erase`]) or a
/// [`crate::mem::malloc::MArc<T>`] ([`crate::mem::malloc::MArc::erase`]). A callback's argument that the
/// code holding it (a timeout wheel, a task queue) neither knows nor reads, where the C passes
/// a `void *` its callee casts back, and a typed slot of a vnode or a mount (`v_data`,
/// `mnt_data`). `Clone` and `Drop` count as the handle's (the last drop drops the `T` and
/// frees its item or block); the callee gets its value by naming its type
/// ([`AnyArc::downcast_ref`]), so a wrong cast answers `None` instead of reading another
/// object, and a malloc'd value its handle back ([`AnyArc::downcast_arc`]).
///
/// Invariant: `item` names the item (`Inner<T>`) or the block (`MInner<T>`) of a live handle's
/// reference that this value owns (one count of its `refs`, given up by the handle erased),
/// for a `T: Send + Sync + 'static`, and `vt` is an [`ErasedVt`] made for that same `T` and
/// that same kind of handle: `vt.refs` and `vt.value` are the offsets of the count and of the
/// value in the item, `vt.release` its handle's drop. The fields are private to this module,
/// so the invariant is established only by [`PoolArc::erase`] (here, with `Erased::<T>::VT`)
/// and by [`AnyArc::from_raw`], whose contract is the invariant; a clone copies both fields of
/// a value that holds it.
pub struct AnyArc {
    item: NonNull<()>,
    vt: &'static ErasedVt,
}

/// The kind of handle an [`AnyArc`] erased.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErasedKind {
    /// A [`PoolArc`]: an item of a [`TypedPool`].
    Pool,
    /// A [`crate::mem::malloc::MArc`]: a block of `malloc(9)`.
    Malloc,
}

/// What an [`AnyArc`] needs of its erased `T` and of the handle it erased: their identity, where
/// the count and the value sit in the item, and the handle's drop.
///
/// Invariant: the fields describe the items of one kind of handle of one `T` (the contract of
/// [`ErasedVt::new`]; `Erased::<T>::VT`, built here, keeps it by construction). They are private
/// to this module, so a vtable outside it is only ever made through that contract.
pub(crate) struct ErasedVt {
    /// `TypeId::of::<T>`.
    type_id: fn() -> TypeId,
    /// The handle the value was erased from.
    kind: ErasedKind,
    /// The offset of the item's `refs` (an `AtomicUsize`, counted in its low half as
    /// [`PoolArc`]'s: [`REFS_MASK`], [`MAX_REFS`]).
    refs: usize,
    /// The offset of the item's `T`.
    value: usize,
    /// One reference fewer ([`Drop`] of the handle; the last frees the item).
    release: ErasedRelease,
}

/// An [`ErasedVt`]'s release: given an item whose reference its caller owns, gives that
/// reference up once (the last frees the item).
pub(crate) type ErasedRelease = unsafe fn(NonNull<()>);

impl ErasedVt {
    /// The vtable of the handles of `kind` over a `T` whose `TypeId::of` is `type_id`.
    ///
    /// # Safety
    ///
    /// Every item of those handles holds, at offset `refs`, an initialised `AtomicUsize` that
    /// counts its references in its low half as [`PoolArc`]'s count does ([`REFS_MASK`],
    /// [`MAX_REFS`]: a clone adds one), and at offset `value` an initialised `T` that is
    /// `Send + Sync + 'static`, of which only shared references are made while a reference
    /// is counted; `type_id` is `TypeId::of::<T>`; `release`, given an item whose reference
    /// its caller owns, gives that reference up once (the last frees the item). `kind` names
    /// a kind no other layout uses: [`ErasedKind::Malloc`] for `MArc`'s `MInner<T>`.
    pub(crate) const unsafe fn new(
        type_id: fn() -> TypeId,
        kind: ErasedKind,
        refs: usize,
        value: usize,
        release: ErasedRelease,
    ) -> Self {
        Self {
            type_id,
            kind,
            refs,
            value,
            release,
        }
    }
}

/// The [`ErasedVt`] of a [`PoolArc<T>`].
struct Erased<T>(PhantomData<T>);

impl<T: Send + Sync + 'static> Erased<T> {
    const VT: ErasedVt = ErasedVt {
        type_id: TypeId::of::<T>,
        kind: ErasedKind::Pool,
        refs: offset_of!(Inner<T>, refs),
        value: offset_of!(Inner<T>, value),
        release: erased_release::<T>,
    };
}

impl AnyArc {
    /// An erased handle over `item`, whose reference the caller gives over ([`crate::mem::malloc::
    /// MArc::erase`]).
    ///
    /// # Safety
    ///
    /// The type's invariant: `item` names the item of a live handle of `vt`'s kind over a
    /// `T: Send + Sync + 'static`, holding one reference that the caller owns and gives over
    /// here (it does not release it), and `vt` was made ([`ErasedVt::new`]) for that `T` and
    /// that kind of handle.
    pub(crate) unsafe fn from_raw(item: NonNull<()>, vt: &'static ErasedVt) -> Self {
        AnyArc { item, vt }
    }

    /// The item, its reference given over to the caller, when the erased value is a `T` held
    /// by a handle of `kind`; the value itself back otherwise (`Err`, still counted). The
    /// caller owns the reference and gives it up once, as the handle of `kind` over a `T`
    /// that the item is ([`AnyArc::downcast_arc`]).
    pub(crate) fn into_raw_if<T: Send + Sync + 'static>(
        self,
        kind: ErasedKind,
    ) -> Result<NonNull<()>, Self> {
        if self.vt.kind != kind || (self.vt.type_id)() != TypeId::of::<T>() {
            return Err(self);
        }
        // Not dropped: the reference goes with the item.
        Ok(ManuallyDrop::new(self).item)
    }

    /// The item's count, which this value holds one of.
    fn refs(&self) -> &AtomicUsize {
        let at = self.item.as_ptr().wrapping_byte_add(self.vt.refs);
        // SAFETY: `item` names the item of a live reference this value owns (the invariant,
        // which only `PoolArc::erase` and `from_raw`'s contract establish: the fields are
        // private to this module), so it outlives the borrow of `self` the result carries;
        // `vt` was made for that item's kind and `T`, so `vt.refs` is the offset of its
        // `refs` (`offset_of!` in `Erased::VT`, `ErasedVt::new`'s contract otherwise), and
        // `at` is an initialised, aligned `AtomicUsize` inside the item. A shared reference to
        // an atomic aliases the other handles' shared references (the handles make only shared
        // ones to their count).
        unsafe { &*at.cast::<AtomicUsize>() }
    }

    /// The value, when it is a `T`: `None` for any other type.
    pub fn downcast_ref<T: Send + Sync + 'static>(&self) -> Option<&T> {
        if (self.vt.type_id)() != TypeId::of::<T>() {
            return None;
        }
        let at = self.item.as_ptr().wrapping_byte_add(self.vt.value);
        // SAFETY: `item` names the item of a live reference this value owns (the invariant,
        // established only by `PoolArc::erase` and `from_raw`'s contract: the fields are
        // private to this module), and its `T` is the one `vt` was made for, whose `TypeId`
        // equals this `T`'s (checked just above); `vt.value` is the offset of that `T` in it
        // (`offset_of!` in `Erased::VT`, `ErasedVt::new`'s contract otherwise), so `at` is an
        // initialised `T` that outlives this value's reference, so outlives the borrow of
        // `self` the result carries. Only shared references to an item's value are made while
        // a reference is counted (`PoolArc`'s invariant, its `get_mut` needing the one handle,
        // and this reference is counted beside it; `ErasedVt::new`'s contract for the others).
        Some(unsafe { &*at.cast::<T>() })
    }

    /// Whether two erased handles name the same item.
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.item == b.item
    }

    /// The erased value's address, for a debugger's print (ddb's `%p` of a socket's
    /// `so_upcallarg`): an address only, never read through.
    pub fn addr(&self) -> usize {
        self.item.as_ptr().wrapping_byte_add(self.vt.value).addr()
    }
}

impl Clone for AnyArc {
    fn clone(&self) -> Self {
        // A handle's clone ([`PoolArc`]'s and `MArc`'s count the same way): the reference
        // made is owned by the value returned, which carries the same item and `vt`.
        let old = self.refs().fetch_add(1, Ordering::Relaxed);
        if old & REFS_MASK >= MAX_REFS {
            hal_panic(format_args!("AnyArc: reference count overflow"));
        }
        AnyArc {
            item: self.item,
            vt: self.vt,
        }
    }
}

impl Drop for AnyArc {
    fn drop(&mut self) {
        // SAFETY: `release`'s contract: `item` names the item of `vt`'s `T` and kind holding a
        // reference this value owns (the invariant, private fields), given up here once, as
        // the value is not used after its drop.
        unsafe { (self.vt.release)(self.item) };
    }
}

// SAFETY: an `AnyArc` is a handle over a `T: Send + Sync` with its type erased, made only by
// `PoolArc::erase` (which requires it) or `AnyArc::from_raw` (whose contract requires it): the
// fields are private to this module. Such a handle is `Send` (its last drop, on any CPU, drops
// the `T` there) and its count is atomic.
unsafe impl Send for AnyArc {}

// SAFETY: `&AnyArc` gives `&T` (`downcast_ref`, `T: Sync` by the invariant above) and clones
// (an atomic increment), as `&PoolArc<T>` and `&MArc<T>` do.
unsafe impl Sync for AnyArc {}

/// A [`PoolArc`] that counts nothing, built over a borrowed value ([`PoolArc::homed_view`])
/// to read or raise the item's count: it borrows the value for `'a`, so the item cannot go
/// back (its value's drop cannot start) while the view lives, and it is never dropped.
struct View<'a, T: Send + Sync + 'static> {
    arc: ManuallyDrop<PoolArc<T>>,
    _value: PhantomData<&'a T>,
}

impl<T: Send + Sync + 'static> Deref for View<'_, T> {
    type Target = PoolArc<T>;

    fn deref(&self) -> &PoolArc<T> {
        &self.arc
    }
}

/// One reference fewer to the `Inner<T>` at `item` ([`AnyArc`]'s drop); the last one drops the
/// `T` and puts the item back.
///
/// # Safety
///
/// `item` names the `Inner<T>` of an item holding a reference the caller owns and gives up
/// here, once.
unsafe fn erased_release<T: Send + Sync + 'static>(item: NonNull<()>) {
    drop(PoolArc::<T> {
        inner: item.cast(),
        _owns: PhantomData,
    });
}

/// How [`PoolArc::take`] makes its handle.

#[derive(Clone, Copy)]
enum Rebuild {
    /// One more reference; a count of 0 is `panic(9)`.
    Count,
    /// One more reference; `None` at a count of 0.
    CountUnlessLast,
    /// A parked reference taken back; `None` when none is parked.
    Adopt,
}

/// An item of a [`TypedPool<T>`] whose last reference is gone ([`PoolArc::try_last`]): the
/// value can still be read (`Deref`), and dropping this drops the `T` in place and puts the
/// item back. `fdrop`'s `struct file` between its last `FRELE` and `pool_put`: its close
/// runs through it and its error goes back to the caller.
///
/// Invariant: `inner` names an initialised `Inner<T>` of `inner.pool` whose count is 0 and
/// that nothing parks a reference on: no handle to it exists and none can be made
/// ([`PoolArc::take`] refuses a count of 0, an adoption needs a parked reference), so
/// this is its one owner until its drop; only shared references to the value are made from
/// it. A view ([`View`]) may still exist over a value a pinned list lends at count 0: it
/// counts nothing, only reads `refs` ([`PoolArc::count_of`] answers 0, [`PoolArc::take`]
/// refuses), and ends with the borrow of the value it was built over, before the unlink this
/// owner makes ahead of its drop.
pub struct Last<T: Send + Sync + 'static> {
    inner: NonNull<Inner<T>>,
    _owns: PhantomData<Inner<T>>,
}

impl<T: Send + Sync + 'static> Last<T> {
    /// The whole item, shared: its count, its pool, its value.
    fn item(&self) -> &Inner<T> {
        // SAFETY: the item is initialised and is not put back before this `Last` is dropped
        // (the invariant: it is the item's one owner, and only its drop frees it), and that
        // drop cannot run while the returned reference, which borrows `self`, lives. Only
        // shared references to the item are made while it is at count 0: this one, the ones
        // to the value a pinned list lends its walkers, and the shared reads of `refs` the
        // views built over such a value make (`count_of`, `take`'s refusal), all of which end
        // with the unlink the owner makes before dropping (hal::ds::pinlist's I1 stops the kernel
        // otherwise); none is `&mut`.
        unsafe { self.inner.as_ref() }
    }
}

impl<T: Send + Sync + 'static> Deref for Last<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.item().value
    }
}

impl<T: Send + Sync + 'static> Drop for Last<T> {
    fn drop(&mut self) {
        let Some(raw) = self.item().pool.raw() else {
            hal_panic(format_args!("PoolArc: an item of a pool never made"));
        };
        // SAFETY: the count is 0 and this is the item's one owner (the invariant): no handle,
        // hence no reference made through one, exists and none can be made; the references
        // `item` made borrowed `self` and have ended (the one above, once `raw` was read),
        // and a pinned list's walkers no longer reach the value (its element is unlinked
        // before the value's drop, hal::ds::pinlist's I1). The value is initialised and dropped
        // once, here, before its memory goes back to the pool it came from.
        unsafe { core::ptr::drop_in_place(&raw mut (*self.inner.as_ptr()).value) };
        raw.put(self.inner.cast());
    }
}

/// The parked mark of a [`Parkable`] item: 0 while a [`PoolBox`] owns it, 1 while it is
/// parked ([`PoolBox::park`]). Valid all zero; written only by `hal`.
pub struct ParkWord(AtomicU8);

impl ParkWord {
    /// An owned item's mark.
    pub const fn new() -> Self {
        Self(AtomicU8::new(0))
    }
}

impl Default for ParkWord {
    fn default() -> Self {
        Self::new()
    }
}

/// A type whose items all come from one pool, `POOL`: a container that holds an item by its
/// pointer alone (`hal::ds::owned::SlistLink`, 8 bytes where a [`PoolBox`] is 16) rebuilds the
/// box with it, and checks every box it is given against it. `Send`: the items cross CPUs
/// whole, as their boxes do.
pub trait Pooled: Send + Sized + 'static {
    /// The pool every item of the type comes from.
    const POOL: &'static BoxPool<Self>;
}

/// An item that crosses into `bsd`'s legacy code by address and comes back
/// ([`PoolBox::park`], [`PoolBox::unpark`]): its type's one pool ([`Pooled::POOL`], checked at
/// [`PoolBox::park`], which the handle [`PoolBox::unpark`] makes puts it back into), and its
/// [`ParkWord`] (which must lie within the item: checked).
pub trait Parkable: Pooled {
    /// The item's own mark.
    fn park_word(&self) -> &ParkWord;
}

/// A pool of `T`s whose items have one owner each (`struct pool` sized for the type): a
/// `static`, initialised once at boot. Its items are exactly `T`s (no count, no back
/// pointer), handed out as [`PoolBox<T>`].
pub struct BoxPool<T: 'static> {
    raw: OnceStatic<&'static dyn RawPool>,
    /// What an item must answer `true` to before its drop ([`BoxPool::init_checked`]).
    check: OnceStatic<fn(&T) -> bool>,
    _t: PhantomData<fn() -> T>,
}

impl<T: 'static> BoxPool<T> {
    /// A pool that `init` has not made yet.
    pub const fn new() -> Self {
        Self {
            raw: OnceStatic::new(),
            check: OnceStatic::new(),
            _t: PhantomData,
        }
    }

    /// [`BoxPool::init`], and `release`, which every item must pass before its drop: an item
    /// it refuses (`false`) is `panic(9)` instead of being dropped (the kernel's threads,
    /// which a CPU may still run on: `procpl` refuses a thread that is some CPU's current
    /// one, `hal::cpu::thread`'s premise E2). `release` is recorded once, with the pool.
    pub fn init_checked(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        release: fn(&T) -> bool,
    ) -> Result<(), Errno> {
        self.init(ipl, flags, wchan)?;
        // `init` succeeded once: the slot is free.
        let _ = self.check.set(release);
        Ok(())
    }

    /// `pool_init(9)`: the pool of `T`s at `ipl`, with `flags`, named `wchan` (the name
    /// `vmstat -m` shows). `ENOMEM` when the pool cannot be made (or before the bridge is
    /// registered); `EBUSY` when it was already.
    pub fn init(&'static self, ipl: i32, flags: i32, wchan: &'static str) -> Result<(), Errno> {
        self.init_from(ipl, flags, wchan, None)
    }

    /// [`BoxPool::init`] of a pool whose pages come from `source` (`pool_init` with a
    /// `struct pool_allocator`: the mbufs'). `ENOMEM` too when the backend cannot take the
    /// source.
    pub fn init_with_source(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        source: &'static dyn PageSource,
    ) -> Result<(), Errno> {
        self.init_from(ipl, flags, wchan, Some(source))
    }

    fn init_from(
        &'static self,
        ipl: i32,
        flags: i32,
        wchan: &'static str,
        source: Option<&'static dyn PageSource>,
    ) -> Result<(), Errno> {
        if self.raw.is_set() {
            return Err(Errno::EBUSY);
        }
        let raw = make_pool(
            size_of::<T>().max(1),
            align_of::<T>(),
            ipl,
            flags,
            wchan,
            source,
        )
        .ok_or(Errno::ENOMEM)?;
        self.raw.set(raw).map_err(|_| Errno::EBUSY)
    }

    /// `pool_get(9)` and the item's initialisation: the one handle to a new item holding
    /// `init()`. `None` when `pool_get` fails (`PR_NOWAIT`, `PR_LIMITFAIL`, no memory) or the
    /// pool was never made; `init` is not called then.
    pub fn get(&'static self, flags: i32, init: impl FnOnce() -> T) -> Option<PoolBox<T>> {
        let raw = *self.raw.get()?;
        let (block, granted) = raw.get(flags)?;
        Some(self.boxed(block, granted, init))
    }

    /// [`BoxPool::get`] of an item the pool already holds ([`RawPool::get_idle`]): never
    /// grows the pool, never sleeps, counts no failure; `None` when it would have to grow, or
    /// the pool was never made, `init` not called then. For a caller that tries under a lock
    /// it must not sleep with, and otherwise leaves that lock for [`BoxPool::get`] (the
    /// buffer cache's `buf_get`, the C's `pool_get` at `splbio`).
    pub fn get_idle(
        &'static self,
        flags: i32,
        init: impl FnOnce() -> T,
    ) -> Option<(PoolBox<T>, PoolYield)> {
        let raw = *self.raw.get()?;
        let (block, granted, yields) = raw.get_idle(flags)?;
        Some((
            self.boxed(block, granted, init),
            PoolYield {
                raw: yields.then_some(raw),
            },
        ))
    }

    /// The handle of the fresh item `block` (`granted` bytes) that [`RawPool::get`] or
    /// [`RawPool::get_idle`] gave, `init()` written into it.
    fn boxed(
        &'static self,
        block: NonNull<u8>,
        granted: usize,
        init: impl FnOnce() -> T,
    ) -> PoolBox<T> {
        check_block("RawPool", block, granted, size_of::<T>(), align_of::<T>());
        let item = block.cast::<T>();
        // A panic in `init` leaks the item (it never reaches a handle); nothing reads it.
        let value = init();
        // SAFETY: `item` is aligned for `T` and at least `size_of::<T>()` bytes (`check_block`
        // above), and it is a fresh item of this pool that nothing else references: the
        // registration contract of `RawPool`'s `get` and `get_idle`, the two callers' sources
        // (the kernel's boot path registered its own `pool(9)`, once, before any user;
        // `sys/hal/mem/trust.rs`), a documented trust boundary. Writing a whole value initialises
        // it, before the handle exists.
        unsafe { item.as_ptr().write(value) };
        PoolBox {
            item,
            pool: self,
            _owns: PhantomData,
        }
    }

    /// `pr_nout`: the items out of the pool now (0 before `init`).
    pub fn nout(&self) -> u64 {
        self.raw.get().map_or(0, |r| r.nout())
    }

    /// `pr_size` of the pool once made, as `vmstat -m` reports it (an item is exactly a
    /// `T`; an arena's slot carries its free-list link too). `None` before `init`.
    pub fn item_size(&self) -> Option<usize> {
        self.raw.get().map(|r| r.size())
    }

    /// `pool_sethiwat(9)`: the pool keeps at most `n` idle items (`amap_init`'s 4096 chunks).
    /// Nothing before `init`: a pool never made holds no item.
    pub fn set_hiwat(&self, n: u32) {
        if let Some(raw) = self.raw.get() {
            raw.set_hiwat(n);
        }
    }

    /// `pool_sethardlimit(9)`: at most `n` items out from now on (TCP's "tcpqe" and
    /// "sackhl"): [`RawPool::set_hardlimit`]. `EINVAL` before `init`, as for a limit below
    /// the items out: a pool never made keeps no limit.
    pub fn set_hardlimit(&self, n: u32) -> Result<(), Errno> {
        self.raw.get().ok_or(Errno::EINVAL)?.set_hardlimit(n)
    }

    /// `pool_setlowat(9)`: the pool keeps at least `n` items allocated
    /// ([`RawPool::set_lowat`]). Nothing before `init`, as for `set_hiwat`.
    pub fn set_lowat(&self, n: u32) {
        if let Some(raw) = self.raw.get() {
            raw.set_lowat(n);
        }
    }

    /// `pool_prime(9)`: `n` items' worth of pages allocated now ([`RawPool::prime`]). Nothing
    /// before `init` (`Ok`), as for `set_hiwat`.
    pub fn prime(&self, n: u32) -> Result<(), Errno> {
        match self.raw.get() {
            Some(raw) => raw.prime(n),
            None => Ok(()),
        }
    }

    /// `pool_cache_init(9)`: a cache per CPU in front of the pool from now on. Nothing
    /// before `init`.
    pub fn cache_init(&self) {
        if let Some(raw) = self.raw.get() {
            raw.cache_init();
        }
    }

    /// `pool_wakeup(9)`: whoever sleeps for an item tries again (`nmbclust_update`). Nothing
    /// before `init`.
    pub fn wakeup(&self) {
        if let Some(raw) = self.raw.get() {
            raw.wakeup();
        }
    }
}

impl<const N: usize> BoxPool<crate::mem::overlay::Bytes<N>> {
    /// `pool_get(9)` of a byte buffer (an mbuf cluster, `m_clget`): the one handle to a new
    /// item, its bytes as the pool hands them, unwritten, as the C's `pool_get` leaves a
    /// cluster. `None` when `pool_get` fails or the pool was never made. A buffer of 64 KiB
    /// cannot be the value [`BoxPool::get`] builds before writing it (it would sit on the
    /// kernel stack first), and writing every byte would cost each cluster what the C never
    /// pays.
    pub fn get_bytes(&'static self, flags: i32) -> Option<PoolBox<crate::mem::overlay::Bytes<N>>> {
        let raw = *self.raw.get()?;
        let (block, granted) = raw.get(flags)?;
        check_block(
            "RawPool",
            block,
            granted,
            size_of::<crate::mem::overlay::Bytes<N>>(),
            align_of::<crate::mem::overlay::Bytes<N>>(),
        );
        // SAFETY: `from_raw`'s second case. The item is the one `raw.get` of this pool's
        // `RawPool` granted just now, aligned and long enough for a `Bytes<N>`
        // (`check_block` above), and no one else references it until `put` takes it back:
        // `RawPool`'s registration contract (`sys/hal/mem/trust.rs`), as for `boxed`. It holds a
        // valid `Bytes<N>` without a write: the type is `N` bytes in an `UnsafeCell` (no
        // niche, every pattern of its bytes valid; its padding to the alignment needs no
        // value) and the item is RAM whose every byte is a `u8`: what a previous owner
        // wrote, the pool's own free-list words, or a page as its source gave it
        // (`hal::mem::mapped::MappedBytes::as_slice` lends such RAM on the same ground). No
        // reference to the item exists before this handle.
        Some(unsafe { PoolBox::from_raw(block.cast::<crate::mem::overlay::Bytes<N>>(), self) })
    }
}

impl<T: 'static> Default for BoxPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The one owner of a pool item holding a `T`: `Deref`/`DerefMut<Target = T>`; its drop drops
/// the `T` and puts the item back into the pool it came from. Not `Clone`.
///
/// What [`BoxPool::get_idle`] leaves to its caller: `pool_get`'s yield after a waiting get,
/// when the pool asks for it (`kern.pool_debug` 2), which the caller makes once it holds no
/// lock ([`PoolYield::now`]). Nothing to make when the pool did not ask.
#[must_use = "pool_get's yield is the caller's to make, once it holds no lock"]
pub struct PoolYield {
    /// The pool that asked, `None` when none did.
    raw: Option<&'static dyn RawPool>,
}

impl PoolYield {
    /// `pool_get`'s `yield()`, when the pool asked for it; nothing otherwise.
    pub fn now(self) {
        if let Some(raw) = self.raw {
            raw.yield_now();
        }
    }
}

/// Invariant: `item` names an initialised `T` in an item of `pool`, which nothing but this
/// handle references, except when the handle is the private field of a [`SharedBox`]: that
/// one never takes `&mut T`, and raw links may read the item beside its shared references
/// (`SharedBox`'s contract). It is put back exactly once, by this handle's drop.
pub struct PoolBox<T: 'static> {
    item: NonNull<T>,
    pool: &'static BoxPool<T>,
    _owns: PhantomData<T>,
}

impl<T: 'static> PoolBox<T> {
    /// The value's address, for what compares items by identity (a pv chain's entry, a table
    /// slot's descriptor); never to be dereferenced outside the handle.
    pub fn as_ptr(this: &Self) -> *const T {
        this.item.as_ptr().cast_const()
    }

    /// Whether two handles name the same item (only possible through a broken pool).
    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.item == b.item
    }

    /// Gives the handle up for a reference that lives for ever: the item is never put back
    /// (`vnode_pool`'s vnodes, never freed, recycled in place by `getnewvnode`), as
    /// [`PoolArc::leak`] and [`crate::mem::malloc::MBox::leak`] do. A `T` that is `Sync` but not
    /// `Send` may be leaked so: nothing will ever drop it, here or on another CPU.
    pub fn leak(this: Self) -> &'static T {
        let this = ManuallyDrop::new(this);
        // SAFETY: the handle is the item's only owner (the invariant: `leak` takes a
        // `PoolBox` by value, and a `SharedBox`'s handle is its private field, never given
        // out, so this is not one) and it is never dropped (`ManuallyDrop`, not returned), so
        // the one path that puts the item back (`Drop`) never runs and the value, initialised
        // by `BoxPool::get`, stays valid for the rest of the kernel's life (that no one else
        // frees or writes an item that is out is `RawPool`'s registration contract,
        // `sys/hal/mem/trust.rs`). The handle is gone, so no `&mut T` can be made of the item
        // again (`DerefMut` and `into_raw` need it): only shared references exist from now on.
        unsafe { this.item.as_ref() }
    }

    /// The value, pinned: it stays where it is until this handle drops it in place (a thread
    /// on its process's lists while its one owner keeps its box).
    pub fn as_pin(&self) -> Pin<&T> {
        // SAFETY: `Pin`'s contract: the value is not moved, nor its memory invalidated or
        // reused, before its drop runs. It lives in its pool item from `BoxPool::get`'s write
        // until the drop of the handle that owns the item, which drops it in place before the
        // item goes back (the invariant). Nothing in between moves it: `DerefMut` exists only
        // for `T: Unpin` (for which pinning promises nothing), no API reads the value out of
        // its item, and the raw forms (`into_raw`/`from_raw`, `SharedBox::into_raw`) hand the
        // same item, unmoved, to an owner that gives it back as a handle or drops it in place
        // the same way (`hal::ds::owned`'s containers give a removed element back as its box).
        unsafe { Pin::new_unchecked(&**self) }
    }

    /// The pool the item goes back to (a container that knows its type's one pool checks it:
    /// `hal::sync::smr`).
    pub(crate) fn pool(this: &Self) -> &'static BoxPool<T> {
        this.pool
    }

    /// Gives the handle up for the item's pointer (with the item's whole provenance) and its
    /// pool: whoever keeps them owns the item from now on and gives it back as a handle by
    /// [`PoolBox::from_raw`]. The item is not freed here; dropped, the pair leaks it. The
    /// owning containers of `sys/hal/ds/owned.rs` are the one user: an element linked in one
    /// is owned by the container, not by a handle.
    pub(crate) fn into_raw(this: Self) -> (NonNull<T>, &'static BoxPool<T>) {
        let this = ManuallyDrop::new(this);
        (this.item, this.pool)
    }

    /// The handle back from what [`PoolBox::into_raw`] returned, or the first handle to an
    /// item `pool` has just granted.
    ///
    /// # Safety
    ///
    /// The handle's invariant: `raw` names an initialised `T` in an item of `pool` that no
    /// other handle owns and that will be put back once, by this handle. Either `raw` and
    /// `pool` were returned together by `into_raw`, and no handle was rebuilt from them since
    /// (each `into_raw` is answered by at most one `from_raw`); or `raw` is an item `pool`'s
    /// `RawPool::get` granted just now, aligned and long enough for `T`, holding a valid `T`
    /// already, given to no one else. No reference to the value made while the pointer was
    /// kept is alive or used after this call (the handle may give `&mut T`), but one kind:
    /// the shared references a `hal::ds::pinlist` list keeps and lends of the value linked on it,
    /// when `T` is that list's element type. Such a `T` is not `Unpin`: its adapter is
    /// written only by `pin_adapter!`, which refuses an `Unpin` element at compile time, and
    /// no `impl Unpin` defeats the refusal (pinlist's I1; hal-check's rules 5 and 6). For a
    /// `!Unpin` `T` the handle gives only `&T` and `Pin<&T>` (`DerefMut` needs `Unpin`, and
    /// no method moves the value out), and puts the item back only after dropping the value in
    /// place, which stops the kernel while the value is still linked (`PinEntry`'s drop, I1),
    /// so those references are never beside a `&mut T` and never outlive the value.
    pub(crate) unsafe fn from_raw(raw: NonNull<T>, pool: &'static BoxPool<T>) -> Self {
        PoolBox {
            item: raw,
            pool,
            _owns: PhantomData,
        }
    }
}

impl<T: Parkable> PoolBox<T> {
    /// Parks the item: the handle given up for the item's pointer, which `bsd`'s legacy code
    /// keeps by address (a `struct mbuf *`), the item marked parked so that one
    /// [`PoolBox::unpark`] can make the handle again. `panic(9)` for an item of another pool
    /// than `T::POOL`, or whose mark lies outside it.
    pub fn park(this: Self) -> NonNull<T> {
        if !ptr::eq(this.pool, T::POOL) {
            hal_panic(format_args!("PoolBox::park: an item of another pool"));
        }
        let w = check_word(&this);
        if w.0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            hal_panic(format_args!("PoolBox::park: an owned item marked parked"));
        }
        PoolBox::into_raw(this).0
    }

    /// The handle of a parked item back, from a reference to it (what `bsd` made of the
    /// pointer [`PoolBox::park`] returned): once per park, by a compare-and-swap of its mark;
    /// `None` for an item that is not parked (never parked, or unparked already: never a
    /// second owner). The caller keeps no reference to the item after this (`bsd`'s
    /// contract: its references come from the parked pointer, by its own `unsafe`).
    /// `hal::ds::link::TaggedLink` does not park its items (it keeps the box's raw form), so a
    /// reference it lends is refused here.
    pub fn unpark(parked: &'static T) -> Option<Self> {
        let w = parked.park_word();
        let start = ptr::from_ref(parked).addr();
        let at = ptr::from_ref(w).addr();
        if at < start || at + size_of::<ParkWord>() > start + size_of::<T>() {
            hal_panic(format_args!("PoolBox::unpark: a mark outside the item"));
        }
        w.0.compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        // SAFETY: the mark lies within `parked`'s bytes (checked) and was 1: only `park` stores
        // 1 (the word's byte is private to `hal`), into the mark of the item it parks (checked
        // within that item), so `parked` is an item that `park` gave up: its box consumed, its
        // pointer returned and nothing put back (`into_raw` leaks the item; no handle of it
        // existed since), an item of `T::POOL` (checked at `park`) whose value stayed
        // initialised (no one frees or writes an item that is out: `RawPool`'s contract). The
        // exchange to 0 that this call won is the only one per park, so this rebuilds the
        // item's one handle exactly once (the pairing of `PoolBox::from_raw`'s contract with
        // the `into_raw` of `park`). Safe code holds no reference to a parked item (`park`
        // returns a pointer and consumed the handle, ending its borrows); `parked` itself was
        // made by `bsd`'s `unsafe` code from that pointer, whose contract is to use no such
        // reference once the item is unparked, so the handle's `&mut T` meets none.
        Some(unsafe { PoolBox::from_raw(NonNull::from(parked), T::POOL) })
    }
}

/// The mark of a [`Parkable`] item, checked to lie within it.
fn check_word<T: Parkable>(b: &PoolBox<T>) -> &ParkWord {
    let w = b.park_word();
    let start = PoolBox::as_ptr(b).addr();
    let at = ptr::from_ref(w).addr();
    if at < start || at + size_of::<ParkWord>() > start + size_of::<T>() {
        hal_panic(format_args!("PoolBox::park: a mark outside the item"));
    }
    w
}

impl<T: 'static> Deref for PoolBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the item is initialised and alive until this handle's drop (the invariant;
        // that no one else frees or writes it until it is put back is the registration
        // contract of `RawPool`, `sys/hal/mem/trust.rs`); the shared reference borrows the handle,
        // so no `&mut` from `deref_mut` can be alive beside it, and a `SharedBox`'s links only
        // read.
        unsafe { self.item.as_ref() }
    }
}

impl<T: Unpin + 'static> DerefMut for PoolBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as for `deref`, and the handle is borrowed mutably, so no other reference
        // through it is alive; this `PoolBox` is not a `SharedBox`'s (whose field is private
        // and which never calls this), so no link to the item exists either: this is the
        // only reference to the value while it lives.
        unsafe { self.item.as_mut() }
    }
}

impl<T: 'static> Drop for PoolBox<T> {
    fn drop(&mut self) {
        let Some(raw) = self.pool.raw.get() else {
            hal_panic(format_args!("PoolBox: an item of a pool never made"));
        };
        if let Some(check) = self.pool.check.get()
            && !check(self)
        {
            hal_panic(format_args!("PoolBox: an item released while still in use"));
        }
        // SAFETY: this handle is the item's only owner (the invariant) and is being dropped, so
        // no reference through it is alive and none can be made (a `SharedBox`'s links are
        // unlinked before its owner drops it, under the lock their readers hold: its
        // contract); the value is initialised and dropped once, here, before its memory goes
        // back to the pool it came from.
        unsafe { core::ptr::drop_in_place(self.item.as_ptr()) };
        raw.put(self.item.cast());
    }
}

// SAFETY: the handle owns its `T` as a `Box` does: moving it to another CPU moves the `T`
// (`T: Send`), which is dropped wherever the handle is; the pool it goes back to is `Sync`.
unsafe impl<T: Send + 'static> Send for PoolBox<T> {}

// SAFETY: `&PoolBox<T>` gives only `&T` (`DerefMut` needs `&mut PoolBox<T>`), so sharing it
// across CPUs is sharing `&T`, sound with `T: Sync`.
unsafe impl<T: Sync + 'static> Sync for PoolBox<T> {}

/// An owned pool item that others may also reach by raw links: one owner (this handle, in
/// a table slot) frees it, and `&T` from it may coexist with the links' readers (a page's pv
/// list, arm64's `pte_desc`). No `DerefMut`: a field changed after the item is linked is an
/// atomic or a `Cell` under the lock that guards it.
///
/// The contract its users keep (the links' derefs are theirs, each with its own `SAFETY:`):
/// a link is made from [`SharedBox::link`] and read only under the lock that also guards the
/// link's removal, and the owner drops the box only after every link to it was removed under
/// that lock; links never take `&mut T`.
pub struct SharedBox<T: 'static>(PoolBox<T>);

impl<T: 'static> SharedBox<T> {
    /// A pointer to the value, with the item's whole provenance, for a link; never written
    /// through.
    pub fn link(this: &Self) -> NonNull<T> {
        this.0.item
    }

    /// Gives the handle up for the item's pointer, with the item's whole provenance: whoever
    /// keeps the pointer (a word of a table page) owns the item from now on, and frees it by
    /// [`SharedBox::from_raw`]. The item is not freed here; dropped, the pointer leaks it.
    pub fn into_raw(this: Self) -> NonNull<T> {
        let this = ManuallyDrop::new(this);
        this.0.item
    }

    /// The handle back from what [`SharedBox::into_raw`] returned, to free the item or keep
    /// it as a handle again.
    ///
    /// # Safety
    ///
    /// `raw` was returned by `into_raw` for an item of `pool` (`get_linked` on that pool), and
    /// no handle was rebuilt from it since: each `into_raw` is answered by at most one
    /// `from_raw`, so the item has one owner again and is put back once. Every link to the
    /// item is still read only under the lock that guards its removal (the type's contract).
    #[cfg_attr(
        not(all(target_os = "none", target_arch = "aarch64")),
        allow(dead_code, reason = "arm64's level-3 table slots alone keep raw items")
    )]
    pub(crate) unsafe fn from_raw(pool: &'static BoxPool<T>, raw: NonNull<T>) -> Self {
        SharedBox(PoolBox {
            item: raw,
            pool,
            _owns: PhantomData,
        })
    }
}

impl<T: 'static> Deref for SharedBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: 'static> BoxPool<T> {
    /// `pool_get(9)` and the item's initialisation, as [`BoxPool::get`], for an item that will
    /// also be linked: the owner's [`SharedBox`].
    pub fn get_linked(&'static self, flags: i32, init: impl FnOnce() -> T) -> Option<SharedBox<T>> {
        self.get(flags, init).map(SharedBox)
    }
}

impl<T: Send + 'static> BoxPool<T> {
    /// Makes this pool hand out the slots of `arena` instead of a `pool(9)`'s items: the
    /// static entries' pool (`uvm_mapent_alloc`'s `VM_MAP_INTRSAFE || cold` case). `EBUSY`
    /// when the pool was made already. Nothing shows in `vmstat -m`, as for the C's static
    /// entries.
    pub fn init_arena<const N: usize>(
        &'static self,
        arena: &'static StaticArena<T, N>,
    ) -> Result<(), Errno> {
        self.raw.set(&arena.core).map_err(|_| Errno::EBUSY)
    }
}

/// A pool of `T`s that is not a `pool(9)`: `N` slots in the arena itself (a `static`) and
/// those of the pages [`StaticArena::extend`] gives it, none ever freed; a [`BoxPool`] hands
/// them out ([`BoxPool::init_arena`]). The C's `kernel_map_entry[MAX_KMAPENT]`, its
/// `uvm.kentry_free` list under `uvm_kmapent_mtx`, and the never-freed pages
/// `uvm_mapent_alloc` carves when the list is empty.
pub struct StaticArena<T: 'static, const N: usize> {
    core: ArenaCore<T, N>,
}

impl<T: Send + 'static, const N: usize> StaticArena<T, N> {
    /// An arena of `N` free slots.
    pub const fn new() -> Self {
        Self {
            core: ArenaCore {
                slots: [const { Slot::new() }; N],
                free: Mutexed::new(
                    IPL_VM,
                    Free {
                        head: None,
                        fresh: 0,
                    },
                ),
                nout: AtomicU64::new(0),
            },
        }
    }

    /// Gives `page` up for good and adds its slots to the free list (`uvm_mapent_alloc`'s
    /// `km_alloc(PAGE_SIZE, &kv_page, &kp_dirty, &kd_nowait)` carved into entries): how many.
    /// The page is never freed. It must be wired (`kp_dirty`'s): the slots are written under
    /// the arena's mutex at `IPL_VM` and from `INTRSAFE` paths, where a fault on a pageable
    /// page cannot be taken; a pageable one panics.
    pub fn extend(&self, page: KmBuf) -> usize {
        if page.kind() != PageKind::Wired {
            hal_panic(format_args!(
                "StaticArena::extend: a pageable page (the slots are used at IPL_VM)"
            ));
        }
        let slots = page.leak_slice(|_| Slot::new());
        let mut f = self.core.free.lock();
        for s in slots {
            s.next.set(f.head);
            f.head = Some(s);
        }
        slots.len()
    }

    /// The slots out now (handed out and not put back).
    pub fn nout(&self) -> u64 {
        self.core.nout.load(Ordering::Relaxed)
    }

    /// Whether a slot is free now (a snapshot): when not, [`BoxPool::get`] on the arena's
    /// pool answers `None` until [`StaticArena::extend`] or a put.
    pub fn has_free(&self) -> bool {
        let f = self.core.free.lock();
        f.head.is_some() || f.fresh < N
    }
}

impl<T: Send + 'static, const N: usize> Default for StaticArena<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// What a [`StaticArena`] holds; the `RawPool` its `BoxPool` reaches. Private, so nothing
/// outside this module can call its `put`.
struct ArenaCore<T: 'static, const N: usize> {
    /// The arena's own slots, handed out first, in order.
    slots: [Slot<T>; N],
    /// The free list and how many of `slots` were ever handed out.
    free: Mutexed<Free<T>>,
    /// `pr_nout`'s count.
    nout: AtomicU64,
}

/// A [`StaticArena`]'s free list (`uvm.kentry_free`).
struct Free<T: 'static> {
    /// The first free slot put back or carved from a page.
    head: Option<&'static Slot<T>>,
    /// The first of the arena's own slots never handed out.
    fresh: usize,
}

/// Room for one `T`, and the link of the free list while it is free. `#[repr(C)]` with the
/// value first, so a slot's address is its item's.
#[repr(C)]
struct Slot<T: 'static> {
    value: UnsafeCell<MaybeUninit<T>>,
    next: Link<Slot<T>>,
}

impl<T: 'static> Slot<T> {
    const fn new() -> Self {
        Self {
            value: UnsafeCell::new(MaybeUninit::zeroed()),
            next: Link::new(),
        }
    }
}

// SAFETY: a slot's `value` is reached only through the one item pointer `ArenaCore::get`
// handed out for it, by the `PoolBox` that holds it, until that box's drop puts it back
// (the free list hands a slot out once, under its mutex, and takes it back once); `&Slot`
// shared between CPUs gives nothing else access to the value (no method reads it) and its
// `next` is an atomic `Link`. So sharing a slot never shares its `T`; the `T` is made on one
// CPU and dropped on whichever CPU drops the box, which `T: Send` allows.
unsafe impl<T: Send + 'static> Sync for Slot<T> {}

impl<T: Send + 'static, const N: usize> RawPool for ArenaCore<T, N> {
    fn get(&self, _flags: i32) -> Option<(NonNull<u8>, usize)> {
        let mut f = self.free.lock();
        let slot = if let Some(s) = f.head {
            f.head = s.next.get();
            s.next.set(None);
            NonNull::from(s)
        } else {
            // With no slot left, `None` and no sleep for one: the caller extends the arena
            // (`kd_nowait`).
            let s = self.slots.get(f.fresh)?;
            f.fresh += 1;
            NonNull::from(s)
        };
        drop(f);
        self.nout.fetch_add(1, Ordering::Relaxed);
        Some((slot.cast::<u8>(), size_of::<Slot<T>>()))
    }

    fn put(&self, item: NonNull<u8>) {
        // SAFETY: `RawPool::put`'s contract: `item` is an item this pool granted and has not
        // taken back, and nothing references it any more; only `PoolBox`'s drop calls it,
        // with the pointer `get` gave (this type is private, so nothing outside this module
        // can call it, and `BoxPool::init_arena` binds the arena to its own `BoxPool`). Such a
        // pointer is a slot's address, with the slot's provenance (`NonNull::from` of the
        // slot), of a slot in `slots` (this arena's, which lives for ever: `init_arena` takes
        // it `&'static`) or in a page `extend` gave up for good: so it names a live, aligned
        // `Slot<T>` that lives for ever. The value was dropped by the box and is a
        // `MaybeUninit`, so the shared reference makes no claim on it; the slot is `Sync`,
        // and shared references are all that is ever made of it.
        let slot: &'static Slot<T> = unsafe { item.cast::<Slot<T>>().as_ref() };
        let mut f = self.free.lock();
        slot.next.set(f.head);
        f.head = Some(slot);
        drop(f);
        self.nout.fetch_sub(1, Ordering::Relaxed);
    }

    fn nout(&self) -> u64 {
        self.nout.load(Ordering::Relaxed)
    }

    fn size(&self) -> usize {
        size_of::<Slot<T>>()
    }

    /// An arena keeps every slot: nothing to give back.
    fn set_hiwat(&self, _n: u32) {}

    /// An arena has no per-CPU cache: its free list is one mutex, as `uvm_kmapent_mtx`.
    fn cache_init(&self) {}
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;
    use std::thread;
    use std::vec::Vec;

    use super::*;
    use crate::testutil;

    struct Pair {
        a: u64,
        drops: Arc<AtomicU32>,
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// An item of `pool` holding `a`, its drops counted in `drops`.
    fn pair(pool: &'static TypedPool<Pair>, a: u64, drops: &Arc<AtomicU32>) -> PoolArc<Pair> {
        pool.get_shared(PR_WAITOK, || Pair {
            a,
            drops: Arc::clone(drops),
        })
        .unwrap()
    }

    /// A pool of the test's own (the tests run in parallel and count items out).
    fn made(pool: &'static TypedPool<Pair>) -> &'static TypedPool<Pair> {
        testutil::install();
        assert_eq!(pool.init(0, PR_WAITOK, "testpl"), Ok(()));
        pool
    }

    #[test]
    fn an_item_is_freed_once_by_the_last_handle() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let before = pool.nout();
        let one = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 7,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        let two = one.clone();
        assert!(PoolArc::ptr_eq(&one, &two));
        assert_eq!(PoolArc::count(&one), 2);
        assert_eq!(two.a, 7);
        assert_eq!(pool.nout(), before + 1);
        drop(one);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(pool.nout(), before + 1);
        drop(two);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), before);
    }

    #[test]
    fn handles_cross_cpus_and_the_last_one_frees() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let h = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 1,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let h = h.clone();
                thread::spawn(move || h.a)
            })
            .collect();
        drop(h);
        for t in threads {
            assert_eq!(t.join().unwrap(), 1);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    #[test]
    fn a_second_init_is_refused() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        assert_eq!(pool.init(0, PR_WAITOK, "testpl"), Err(Errno::EBUSY));
    }

    #[test]
    fn a_box_drops_its_value_and_puts_the_item_back() {
        static P: BoxPool<Pair> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testbx"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let mut b = P
            .get(PR_NOWAIT, || Pair {
                a: 3,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        assert_eq!(P.nout(), 1);
        b.a += 1;
        assert_eq!(b.a, 4);
        drop(b);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
    }

    /// The pv chain's shape: each entry owns the next, so dropping the head frees the chain.
    struct Link {
        n: u32,
        next: Option<PoolBox<Link>>,
    }

    #[test]
    fn an_owned_chain_frees_every_link_with_its_head() {
        static P: BoxPool<Link> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testch"), Ok(()));
        let mut head: Option<PoolBox<Link>> = None;
        for n in 0..5 {
            let next = head.take();
            head = Some(P.get(PR_NOWAIT, || Link { n, next }).unwrap());
        }
        assert_eq!(P.nout(), 5);
        // Unlink the entry holding 2 through a cursor, as pmap_remove_pv does.
        let mut cur = &mut head;
        while cur.as_ref().is_some_and(|e| e.n != 2) {
            cur = &mut cur.as_mut().unwrap().next;
        }
        let mut gone = cur.take().unwrap();
        *cur = gone.next.take();
        drop(gone);

        assert_eq!(P.nout(), 4);
        let mut seen = Vec::new();
        let mut at = head.as_deref();
        while let Some(e) = at {
            seen.push(e.n);
            at = e.next.as_deref();
        }
        assert_eq!(seen, [4, 3, 1, 0]);
        drop(head);
        assert_eq!(P.nout(), 0);
    }

    /// A checked pool asks before every drop; an item it refuses stops the kernel (the
    /// threads' pool and a CPU's current thread, `hal::cpu::thread`'s E2).
    #[test]
    fn a_checked_pool_asks_before_the_drop() {
        static P: BoxPool<u64> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init_checked(0, 0, "testchk", |v| *v != 13), Ok(()));
        let ok = P.get(PR_NOWAIT, || 12).unwrap();
        drop(ok);
        assert_eq!(P.nout(), 0);
        let held = P.get(PR_NOWAIT, || 13).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(held)));
        assert!(r.is_err());
    }

    /// A leaked box's item stays out of its pool for ever, its value shared (`vnode_pool`'s
    /// vnodes, recycled in place, never freed).
    #[test]
    fn a_leaked_box_stays_out_of_its_pool() {
        static P: BoxPool<u64> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testleak"), Ok(()));
        let b = P.get(PR_NOWAIT, || 41).unwrap();
        let v: &'static u64 = PoolBox::leak(b);
        assert_eq!(*v, 41);
        assert_eq!(P.nout(), 1);
        let again = P.get(PR_NOWAIT, || 42).unwrap();
        assert!(!core::ptr::eq(&*again, v));
        drop(again);
        assert_eq!(P.nout(), 1);
        assert_eq!(*v, 41);
    }

    /// A backend without an idle try (the default `RawPool::get_idle`, this double's) answers
    /// `None` and builds nothing; the item comes from `get`, as a caller falls back to it.
    #[test]
    fn a_pool_without_an_idle_try_gives_none_and_get_still_works() {
        static P: BoxPool<u64> = BoxPool::new();
        static NEVER: BoxPool<u64> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testidle"), Ok(()));
        let mut called = false;
        let none = P.get_idle(PR_NOWAIT, || {
            called = true;
            1
        });
        assert!(none.is_none());
        assert!(!called, "init is not called without an item");
        // The default backend's yield does nothing (a PoolYield of nothing to make).
        PoolYield { raw: None }.now();
        assert!(NEVER.get_idle(PR_NOWAIT, || 2).is_none());
        let b = P.get(PR_NOWAIT, || 3).unwrap();
        assert_eq!(*b, 3);
        assert_eq!(P.nout(), 1);
        drop(b);
        assert_eq!(P.nout(), 0);
    }

    #[test]
    fn a_box_item_is_exactly_its_value() {
        assert_eq!(size_of::<Option<PoolBox<Pair>>>(), 2 * size_of::<usize>());
        static P: BoxPool<u64> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testsz"), Ok(()));
        let b = P.get(PR_NOWAIT, || 7).unwrap();
        assert_eq!(*b, 7);
        assert!(PoolBox::as_ptr(&b).addr().is_multiple_of(align_of::<u64>()));
    }

    #[test]
    fn the_item_size_is_the_pool_s_own() {
        // `pr_size` as the pool reports it (vmstat -m): a box's item is its value, a counted
        // item adds the count and the pool's address; nothing before `init`.
        static B: BoxPool<[u64; 3]> = BoxPool::new();
        static T: TypedPool<[u64; 3]> = TypedPool::new();
        testutil::install();
        assert_eq!(B.item_size(), None);
        assert_eq!(T.item_size(), None);
        assert_eq!(B.init(0, 0, "testbsz"), Ok(()));
        assert_eq!(T.init(0, 0, "testtsz"), Ok(()));
        assert_eq!(B.item_size(), Some(24));
        assert_eq!(T.item_size(), Some(24 + 2 * size_of::<usize>()));
    }

    #[test]
    fn a_handle_is_rebuilt_from_its_value() {
        static P: TypedPool<Pair> = TypedPool::new();
        testutil::install();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "testrec"), Ok(()));
        let pool = &P;
        let drops = Arc::new(AtomicU32::new(0));
        let one = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 9,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        let value = NonNull::from(&*one);
        // SAFETY: `value` is the value of `one`'s item, alive with a count of 1 for the call.
        let two = unsafe { PoolArc::from_value(value) };
        assert!(PoolArc::ptr_eq(&one, &two));
        assert_eq!(PoolArc::count(&one), 2);
        drop(one);
        assert_eq!(two.a, 9);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(two);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    #[test]
    fn a_shared_box_reads_through_its_link_and_frees_once() {
        static P: BoxPool<u64> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testsb"), Ok(()));
        let b = P.get_linked(PR_NOWAIT, || 42).unwrap();
        let link = SharedBox::link(&b);
        assert_eq!(*b, 42);
        assert_eq!(link.as_ptr().cast_const(), &raw const *b);
        assert_eq!(P.nout(), 1);
        drop(b);
        assert_eq!(P.nout(), 0);
    }

    #[test]
    fn a_shared_box_given_up_for_its_pointer_is_freed_once_back() {
        static P: BoxPool<u64> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testraw"), Ok(()));
        let b = P.get_linked(PR_NOWAIT, || 7).unwrap();
        let link = SharedBox::link(&b);
        let raw = SharedBox::into_raw(b);
        assert_eq!(raw, link);
        // The item stays out while only the pointer owns it.
        assert_eq!(P.nout(), 1);
        // SAFETY: `raw` is what `into_raw` returned for an item of `P`, rebuilt this once.
        let back = unsafe { SharedBox::from_raw(&P, raw) };
        assert_eq!(*back, 7);
        drop(back);
        assert_eq!(P.nout(), 0);
    }

    #[test]
    #[should_panic(expected = "a pool no record reaches")]
    fn from_value_refuses_a_pool_records_do_not_reach() {
        static P: TypedPool<u64> = TypedPool::new();
        testutil::install();
        assert_eq!(P.init(0, PR_WAITOK, "testnorec"), Ok(()));
        let one = P.get_shared(PR_WAITOK, || 3).unwrap();
        // SAFETY: `one`'s value, alive for the call; the pool is not recorded, which the call
        // refuses before it makes a handle.
        let _two = unsafe { PoolArc::from_value(NonNull::from(&*one)) };
    }

    #[test]
    fn get_mut_answers_only_for_the_one_handle() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let mut one = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 1,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        PoolArc::get_mut(&mut one).unwrap().a = 2;
        let two = one.clone();
        assert!(PoolArc::get_mut(&mut one).is_none());
        assert_eq!(two.a, 2);
        // The other handle dropped on another CPU: its drop happens before the access.
        thread::spawn(move || drop(two)).join().unwrap();
        PoolArc::get_mut(&mut one).unwrap().a += 1;
        assert_eq!(one.a, 3);
        drop(one);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn an_aligned_pool_aligns_its_items_and_rounds_their_size() {
        static P: TypedPool<u64> = TypedPool::new();
        static BAD: TypedPool<u64> = TypedPool::new();
        testutil::install();
        assert_eq!(
            BAD.init_aligned(0, PR_WAITOK, "testalignbad", 48),
            Err(Errno::EINVAL)
        );
        assert_eq!(P.init_aligned(0, PR_WAITOK, "testalign", 64), Ok(()));
        // The item (count, pool, value: 24 bytes) rounds up to the alignment, as pool_init's.
        assert_eq!(P.item_size(), Some(64));
        let items: Vec<PoolArc<u64>> = (0..4)
            .map(|i| P.get_shared(PR_WAITOK, || i).unwrap())
            .collect();
        for it in &items {
            let at = ptr::from_ref::<u64>(it).addr() - core::mem::offset_of!(Inner<u64>, value);
            assert_eq!(at % 64, 0, "the item at a 64-byte boundary");
        }
    }

    #[test]
    fn an_aligned_recorded_pool_aligns_its_items_and_stays_recorded() {
        static P: TypedPool<[u64; 9]> = TypedPool::new();
        static BAD: TypedPool<u64> = TypedPool::new();
        testutil::install();
        assert_eq!(
            BAD.init_recorded_aligned(0, PR_WAITOK, "testrecalignbad", 24),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            P.init_recorded_aligned(0, PR_WAITOK, "testrecalign", 64),
            Ok(())
        );
        // A 72-byte value and the two-word header: 88 bytes, one line and a part, rounded to
        // two lines; a value aligned to 64 itself would have taken 72 rounded to 128 plus a
        // line of its own for the header.
        assert_eq!(P.item_size(), Some(128));
        let mut items: Vec<PoolArc<[u64; 9]>> = (0..4)
            .map(|i| P.get_shared(PR_WAITOK, || [i; 9]).unwrap())
            .collect();
        for it in &items {
            let at = ptr::from_ref::<[u64; 9]>(it).addr()
                - core::mem::offset_of!(Inner<[u64; 9]>, value);
            assert_eq!(at % 64, 0, "the item at a 64-byte boundary");
        }
        assert!(PoolArc::get_mut(&mut items[0]).is_none(), "still recorded");
    }

    #[test]
    fn a_recorded_pool_never_gives_a_value_mutably() {
        static P: TypedPool<u64> = TypedPool::new();
        testutil::install();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "testrecmut"), Ok(()));
        let mut one = P.get_shared(PR_WAITOK, || 7).unwrap();
        assert_eq!(PoolArc::count(&one), 1);
        assert!(PoolArc::get_mut(&mut one).is_none());
    }

    #[test]
    fn a_leaked_handle_keeps_its_item_for_ever() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let one = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 5,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        let mut other = one.clone();
        let forever: &'static Pair = PoolArc::leak(one);
        assert_eq!(forever.a, 5);
        // The leaked handle stays counted: the other is never the only one.
        assert_eq!(PoolArc::count(&other), 2);
        assert!(PoolArc::get_mut(&mut other).is_none());
        drop(other);
        assert_eq!(pool.nout(), 1);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(forever.a, 5);
    }

    #[test]
    fn the_high_water_mark_and_the_cache_reach_the_pool() {
        static P: TypedPool<u64> = TypedPool::new();
        static B: BoxPool<u64> = BoxPool::new();
        static NEVER: TypedPool<u64> = TypedPool::new();
        testutil::install();
        // A pool never made has nothing to bound.
        NEVER.set_hiwat(1);
        NEVER.cache_init();
        assert_eq!(P.init(0, PR_WAITOK, "testhiwat"), Ok(()));
        assert_eq!(testutil::pool_knobs("testhiwat"), Some((0, false)));
        P.set_hiwat(16);
        P.cache_init();
        assert_eq!(testutil::pool_knobs("testhiwat"), Some((16, true)));
        assert_eq!(B.init(0, 0, "testbxhiwat"), Ok(()));
        B.set_hiwat(4096);
        assert_eq!(testutil::pool_knobs("testbxhiwat"), Some((4096, false)));
    }

    #[test]
    fn the_low_water_mark_and_the_prime_reach_the_pool() {
        static P: TypedPool<u64> = TypedPool::new();
        static B: BoxPool<u64> = BoxPool::new();
        static NEVER: TypedPool<u64> = TypedPool::new();
        static NEVER_BOX: BoxPool<u64> = BoxPool::new();
        testutil::install();
        // A pool never made: nothing to keep, nothing to prime.
        NEVER.set_lowat(1);
        NEVER_BOX.set_lowat(1);
        assert_eq!(NEVER.prime(1), Ok(()));
        assert_eq!(NEVER_BOX.prime(1), Ok(()));
        assert_eq!(P.init(0, PR_WAITOK, "testlowat"), Ok(()));
        assert_eq!(testutil::pool_lowat("testlowat"), None);
        P.set_lowat(8);
        assert_eq!(testutil::pool_lowat("testlowat"), Some((8, 0)));
        assert_eq!(P.prime(8), Ok(()));
        assert_eq!(testutil::pool_lowat("testlowat"), Some((8, 8)));
        assert_eq!(B.init(0, 0, "testbxlowat"), Ok(()));
        B.set_lowat(4);
        assert_eq!(B.prime(2), Ok(()));
        assert_eq!(testutil::pool_lowat("testbxlowat"), Some((4, 2)));
    }

    #[test]
    fn the_hard_limit_caps_the_items_out_and_refuses_below_them() {
        static P: TypedPool<u64> = TypedPool::new();
        static B: BoxPool<u64> = BoxPool::new();
        static NEVER: TypedPool<u64> = TypedPool::new();
        static NEVER_BOX: BoxPool<u64> = BoxPool::new();
        testutil::install();
        // A pool never made keeps no limit.
        assert_eq!(NEVER.set_hardlimit(1), Err(Errno::EINVAL));
        assert_eq!(NEVER_BOX.set_hardlimit(1), Err(Errno::EINVAL));
        assert_eq!(P.init(0, PR_WAITOK, "testhardlim"), Ok(()));
        let a = P.get_shared(PR_NOWAIT, || 1);
        let b = P.get_shared(PR_NOWAIT, || 2);
        assert!(a.is_some() && b.is_some());
        // Below the items out: refused, the pool unlimited still.
        assert_eq!(P.set_hardlimit(1), Err(Errno::EINVAL));
        let c = P.get_shared(PR_NOWAIT, || 3);
        assert!(c.is_some());
        assert_eq!(P.set_hardlimit(3), Ok(()));
        assert!(P.get_shared(PR_NOWAIT, || 4).is_none());
        assert!(P.get_shared(PR_LIMITFAIL, || 4).is_none());
        assert_eq!(P.nout(), 3);
        drop(c);
        let d = P.get_shared(PR_NOWAIT, || 5);
        assert!(d.is_some());
        drop((a, b, d));
        assert_eq!(B.init(0, 0, "testbxhardlim"), Ok(()));
        assert_eq!(B.set_hardlimit(0), Ok(()));
        assert!(B.get(PR_NOWAIT, || 0).is_none());
        assert_eq!(B.set_hardlimit(1), Ok(()));
        let e = B.get(PR_NOWAIT, || 6);
        assert!(e.is_some());
        assert_eq!(B.set_hardlimit(0), Err(Errno::EINVAL));
        drop(e);
    }

    #[test]
    fn a_pool_never_made_gives_nothing() {
        static NEVER: TypedPool<u32> = TypedPool::new();
        let mut called = false;
        assert!(
            NEVER
                .get_shared(PR_NOWAIT, || {
                    called = true;
                    0
                })
                .is_none()
        );
        assert!(!called);
        assert_eq!(NEVER.nout(), 0);
        static NEVER_BOX: BoxPool<u32> = BoxPool::new();
        assert!(NEVER_BOX.get(PR_NOWAIT, || 0).is_none());
        assert_eq!(NEVER_BOX.nout(), 0);
    }

    /// A static entry's shape: a key and a count of the drops.
    struct Entry {
        key: u64,
        drops: Arc<AtomicU32>,
    }

    impl Drop for Entry {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn an_arena_hands_out_its_slots_then_the_pages_it_is_given() {
        testutil::install();
        static ARENA: StaticArena<Entry, 4> = StaticArena::new();
        static P: BoxPool<Entry> = BoxPool::new();
        assert_eq!(P.init_arena(&ARENA), Ok(()));
        assert_eq!(P.init_arena(&ARENA), Err(Errno::EBUSY));
        let drops = Arc::new(AtomicU32::new(0));
        let get = |key| {
            P.get(PR_NOWAIT, || Entry {
                key,
                drops: Arc::clone(&drops),
            })
        };
        let mut out: Vec<PoolBox<Entry>> = (0..4).map(|k| get(k).unwrap()).collect();
        assert_eq!((ARENA.nout(), P.nout()), (4, 4));
        assert!(!ARENA.has_free());
        // Out of slots: `None`, and `init` is not called.
        assert!(get(99).is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        // A slot put back is handed out again.
        let addr = PoolBox::as_ptr(&out[1]);
        drop(out.remove(1));
        assert_eq!((drops.load(Ordering::Relaxed), ARENA.nout()), (1, 3));
        let again = get(10).unwrap();
        assert_eq!(PoolBox::as_ptr(&again), addr);
        assert_eq!(again.key, 10);
        out.push(again);
        // A page gives more slots, never freed.
        let page = KmBuf::alloc_wired(testutil::page_memory(), 4096, false).unwrap();
        let added = ARENA.extend(page);
        assert_eq!(added, 4096 / size_of::<Slot<Entry>>());
        for k in 0..added {
            out.push(get(100 + k as u64).unwrap());
        }
        assert!(get(1000).is_none());
        let keys: Vec<u64> = out.iter().map(|e| e.key).collect();
        assert_eq!(keys.len(), 4 + added);
        let n = out.len();
        drop(out);
        assert_eq!(drops.load(Ordering::Relaxed), 1 + n as u32);
        assert_eq!(ARENA.nout(), 0);
        assert!(ARENA.has_free());
    }

    #[test]
    fn an_owned_box_round_trips_through_its_raw_form() {
        static P: BoxPool<Pair> = BoxPool::new();
        testutil::install();
        assert_eq!(P.init(0, PR_WAITOK, "rawpl"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let b = P
            .get(PR_WAITOK, || Pair {
                a: 3,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        let (raw, pool) = PoolBox::into_raw(b);
        assert_eq!(P.nout(), 1);
        // SAFETY: `raw` and `pool` came from `into_raw` just above, once.
        let mut b = unsafe { PoolBox::from_raw(raw, pool) };
        b.a += 1;
        assert_eq!(b.a, 4);
        drop(b);
        assert_eq!((drops.load(Ordering::Relaxed), P.nout()), (1, 0));
    }

    #[test]
    #[should_panic(expected = "StaticArena::extend: a pageable page")]
    fn an_arena_refuses_a_pageable_page() {
        testutil::install();
        static ARENA: StaticArena<Entry, 1> = StaticArena::new();
        let page = KmBuf::alloc_pageable(testutil::page_memory(), 4096).unwrap();
        let _ = ARENA.extend(page);
    }

    /// A value that must stay where it is (`PhantomPinned`): `get_mut` does not exist for it.
    struct Fixed {
        v: u32,
        _pin: core::marker::PhantomPinned,
    }

    #[test]
    fn a_pool_value_is_pinned_where_its_handles_see_it() {
        testutil::install();
        static P: TypedPool<Fixed> = TypedPool::new();
        assert_eq!(P.init(0, PR_WAITOK, "pinpl"), Ok(()));
        let h = P
            .get_shared(PR_WAITOK, || Fixed {
                v: 3,
                _pin: core::marker::PhantomPinned,
            })
            .unwrap();
        let other = h.clone();
        let pinned = other.as_pin();
        assert!(core::ptr::eq(pinned.get_ref(), &*h));
        assert_eq!(pinned.v, 3);
    }

    /// A value that records its place: `PoolArc::from_ref` counts it again.
    struct Homey {
        v: u32,
        home: PoolHome<Homey>,
        _pin: core::marker::PhantomPinned,
    }

    crate::pool_home!(Homey, home);

    #[test]
    fn a_lent_reference_is_counted_again_only_for_a_placed_value() {
        testutil::install();
        static P: TypedPool<Homey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "homepl"), Ok(()));
        let h = P
            .get_homed(PR_WAITOK, || Homey {
                v: 5,
                home: PoolHome::new(),
                _pin: core::marker::PhantomPinned,
            })
            .unwrap();
        let lent: &Homey = &h;
        let two = PoolArc::from_ref(lent).unwrap();
        assert!(PoolArc::ptr_eq(&h, &two));
        assert_eq!(PoolArc::count(&h), 2);
        drop(h);
        assert_eq!(two.v, 5);
        drop(two);
        assert_eq!(P.nout(), 0);
        // A value made outside a pool has an empty home.
        let local = Homey {
            v: 1,
            home: PoolHome::new(),
            _pin: core::marker::PhantomPinned,
        };
        assert!(PoolArc::from_ref(&local).is_none());
        // A value written by get_shared (not get_homed) has one too.
        static Q: TypedPool<Homey> = TypedPool::new();
        assert_eq!(Q.init_recorded(0, PR_WAITOK, "homeq"), Ok(()));
        let plain = Q
            .get_shared(PR_WAITOK, || Homey {
                v: 2,
                home: PoolHome::new(),
                _pin: core::marker::PhantomPinned,
            })
            .unwrap();
        assert!(PoolArc::from_ref(&*plain).is_none());
    }

    #[test]
    #[should_panic(expected = "a pool not made by init_recorded")]
    fn a_homed_value_needs_a_recorded_pool() {
        testutil::install();
        static P: TypedPool<Homey> = TypedPool::new();
        assert_eq!(P.init(0, PR_WAITOK, "homeplain"), Ok(()));
        let _ = P.get_homed(PR_WAITOK, || Homey {
            v: 0,
            home: PoolHome::new(),
            _pin: core::marker::PhantomPinned,
        });
    }

    #[test]
    fn a_box_value_is_pinned_where_its_owner_sees_it() {
        testutil::install();
        static P: BoxPool<Fixed> = BoxPool::new();
        assert_eq!(P.init(0, PR_WAITOK, "pinbox"), Ok(()));
        let b = P
            .get(PR_WAITOK, || Fixed {
                v: 4,
                _pin: core::marker::PhantomPinned,
            })
            .unwrap();
        let pinned = b.as_pin();
        assert!(core::ptr::eq(pinned.get_ref(), &*b));
        assert_eq!(pinned.v, 4);
    }

    /// A homed value that counts its drops (`struct file` in `kernel::file`'s shape).
    struct Filey {
        v: u32,
        home: PoolHome<Filey>,
        drops: Arc<AtomicU32>,
    }

    impl Drop for Filey {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    crate::pool_home!(Filey, home);

    fn filey(pool: &'static TypedPool<Filey>, v: u32, drops: &Arc<AtomicU32>) -> PoolArc<Filey> {
        pool.get_homed(PR_WAITOK, || Filey {
            v,
            home: PoolHome::new(),
            drops: drops.clone(),
        })
        .unwrap()
    }

    /// An index's reference: `park` counts and parks it in one add, `drop_parked` gives it
    /// up in one read-modify-write; the counts are exact, and a parked reference is one
    /// `adopt` can take as it takes `forget`'s.
    #[test]
    fn park_and_drop_parked_count_an_indexs_reference() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parkidx"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 8, &drops);
        let parked = |h: &PoolArc<Filey>| h.inner().refs.load(Ordering::Relaxed) >> PARK_SHIFT;
        // Two indexes (the state list and the state table) park one each.
        PoolArc::park(&h);
        PoolArc::park(&h);
        assert_eq!((PoolArc::count(&h), parked(&h)), (3, 2));
        assert!(PoolArc::drop_parked(&*h).is_none());
        assert_eq!((PoolArc::count(&h), parked(&h)), (2, 1));
        // `park`'s reference adopted, `forget`'s given up by `drop_parked`.
        let adopted = PoolArc::adopt(&*h).unwrap();
        assert_eq!((PoolArc::count(&h), parked(&h)), (2, 0));
        PoolArc::forget(adopted);
        assert!(PoolArc::drop_parked(&*h).is_none());
        assert_eq!((PoolArc::count(&h), parked(&h)), (1, 0));
        drop(h);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
    }

    /// The parked reference as the last one (the holders gone, the value reached as an index
    /// lends it): `drop_parked` hands it back as the last handle, the count unchanged, and
    /// the caller's drop frees the item once.
    #[test]
    fn drop_parked_of_the_last_reference_hands_it_back() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parklast"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 9, &drops);
        let at: *const Filey = &raw const *h;
        PoolArc::park(&h);
        drop(h);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        // SAFETY: the reference `park` parked keeps the item alive and its value in place
        // (`PoolArc`'s invariant) until `drop_parked` hands it back; `lent` is not used after
        // that handle's drop below.
        let lent: &Filey = unsafe { &*at };
        let last = PoolArc::drop_parked(lent).unwrap();
        assert_eq!(PoolArc::count(&last), 1);
        assert_eq!(last.v, 9);
        drop(last);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
    }

    /// Indexes on several CPUs park and give up references at once (`pf_state_list_insert`
    /// and `pf_state_list_remove` on other states' items, `RBT_INSERT`/`RBT_REMOVE`): the
    /// count ends where it began.
    #[test]
    fn parks_and_drops_on_several_cpus_balance() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parkmp"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 2, &drops);
        let ts: Vec<_> = (0..4)
            .map(|_| {
                let mine = h.clone();
                thread::spawn(move || {
                    for _ in 0..1000 {
                        PoolArc::park(&mine);
                        assert!(PoolArc::drop_parked(&*mine).is_none());
                    }
                })
            })
            .collect();
        for t in ts {
            t.join().unwrap();
        }
        assert_eq!(PoolArc::count(&h), 1);
        drop(h);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
    }

    #[test]
    #[should_panic(expected = "no reference parked")]
    fn drop_parked_without_a_parked_reference_stops_the_kernel() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parknone"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 1, &drops);
        let _ = PoolArc::drop_parked(&*h);
    }

    #[test]
    #[should_panic(expected = "a value no recorded pool placed")]
    fn drop_parked_of_a_value_of_no_pool_stops_the_kernel() {
        let drops = Arc::new(AtomicU32::new(0));
        let local = Filey {
            v: 0,
            home: PoolHome::new(),
            drops,
        };
        let _ = PoolArc::drop_parked(&local);
    }

    #[test]
    fn the_last_release_hands_the_item_over_and_its_drop_frees_it() {
        testutil::install();
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let one = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 9,
                drops: drops.clone(),
            })
            .unwrap();
        let two = one.clone();
        // Not the last: the reference goes, nothing else.
        assert!(PoolArc::try_last(one).is_none());
        assert_eq!(PoolArc::count(&two), 1);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        // The last: the value is still there to read (a close), then the drop frees it.
        let last = PoolArc::try_last(two).unwrap();
        assert_eq!(last.a, 9);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(pool.nout(), 1);
        drop(last);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    #[test]
    fn a_value_at_count_zero_is_skipped_never_counted_again() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "lastpl"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 1, &drops);
        // A live value: one more reference.
        let again = PoolArc::try_from_ref(&*h).unwrap();
        assert_eq!(PoolArc::count(&h), 2);
        drop(again);
        // Its last reference gone, the item still readable through the `Last` (as a list
        // under its lock lends it): `fd_iterfile` skips it.
        let last = PoolArc::try_last(h).unwrap();
        assert!(PoolArc::try_from_ref(&*last).is_none());
        assert!(PoolArc::adopt(&*last).is_none());
        drop(last);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
        // A value no pool placed: nothing.
        let local = Filey {
            v: 0,
            home: PoolHome::new(),
            drops: drops.clone(),
        };
        assert!(PoolArc::try_from_ref(&local).is_none());
        assert!(PoolArc::adopt(&local).is_none());
    }

    /// `count_of` reads the count through the value with no handle made: the count does not
    /// move, a parked reference is counted, and a value at count 0 or of no pool reads 0.
    #[test]
    fn count_of_reads_the_count_without_a_reference() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "countpl"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 4, &drops);
        assert_eq!(PoolArc::count_of(&*h), 1);
        assert_eq!(PoolArc::count(&h), 1);
        let two = h.clone();
        PoolArc::forget(two);
        assert_eq!(PoolArc::count_of(&*h), 2);
        let back = PoolArc::adopt(&*h).unwrap();
        drop(back);
        assert_eq!(PoolArc::count_of(&*h), 1);
        // The last handle's drop is never started by the read: the value is still there.
        let last = PoolArc::try_last(h).unwrap();
        assert_eq!(PoolArc::count_of(&*last), 0);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(last);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        let local = Filey {
            v: 0,
            home: PoolHome::new(),
            drops: drops.clone(),
        };
        assert_eq!(PoolArc::count_of(&local), 0);
    }

    #[test]
    #[should_panic(expected = "an item whose last handle is gone")]
    fn counting_a_value_at_count_zero_again_stops_the_kernel() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "lastpanic"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let last = PoolArc::try_last(filey(&P, 2, &drops)).unwrap();
        let _ = PoolArc::from_ref(&*last);
    }

    #[test]
    fn a_parked_reference_is_counted_and_adopted_once() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parkpl"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        // The C's f_count through a message: the slot's reference, FREF'd into the message
        // (unp_internalize), the slot closed, the message received (unp_externalize).
        let slot = filey(&P, 3, &drops);
        assert_eq!(PoolArc::count(&slot), 1);
        PoolArc::forget(slot.clone());
        assert_eq!(PoolArc::count(&slot), 2);
        let other = slot.clone();
        drop(slot);
        assert_eq!(PoolArc::count(&other), 2);
        let received = PoolArc::adopt(&*other).unwrap();
        assert!(PoolArc::ptr_eq(&received, &other));
        assert_eq!(PoolArc::count(&other), 2);
        // One reference was parked: a second adoption finds none.
        assert!(PoolArc::adopt(&*other).is_none());
        assert_eq!(PoolArc::count(&other), 2);
        drop(other);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(received.v, 3);
        drop(received);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
    }

    #[test]
    fn a_parked_reference_keeps_its_item_after_every_handle() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parkkeep"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 4, &drops);
        let lent = PoolArc::leak(h.clone());
        PoolArc::forget(h);
        // The leaked handle and the parked reference.
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        let back = PoolArc::adopt(lent).unwrap();
        assert_eq!(PoolArc::count(&back), 2);
        assert!(PoolArc::try_last(back).is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(P.nout(), 1);
    }

    #[test]
    fn parked_references_cross_cpus_and_the_last_release_frees_once() {
        testutil::install();
        static P: TypedPool<Filey> = TypedPool::new();
        assert_eq!(P.init_recorded(0, PR_WAITOK, "parkmp"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = filey(&P, 5, &drops);
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let mine = h.clone();
                thread::spawn(move || {
                    for _ in 0..1000 {
                        PoolArc::forget(mine.clone());
                        let back = PoolArc::adopt(&*mine).unwrap();
                        assert!(PoolArc::count(&back) >= 2);
                        drop(back);
                    }
                    PoolArc::try_last(mine).is_some()
                })
            })
            .collect();
        let lasts = workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .filter(|&last| last)
            .count();
        assert_eq!(lasts, 0);
        assert_eq!(PoolArc::count(&h), 1);
        assert!(PoolArc::adopt(&*h).is_none());
        drop(h);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(P.nout(), 0);
    }

    #[test]
    fn an_erased_handle_counts_as_its_handle_and_lends_only_its_type() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let h = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 5,
                drops: Arc::clone(&drops),
            })
            .unwrap();
        let kept = h.clone();
        let e = PoolArc::erase(h);
        assert_eq!(PoolArc::count(&kept), 2, "the erased handle still counts");
        assert_eq!(e.downcast_ref::<Pair>().map(|p| p.a), Some(5));
        assert!(e.downcast_ref::<u64>().is_none(), "another type is refused");
        let f = e.clone();
        assert!(AnyArc::ptr_eq(&e, &f));
        assert_eq!(
            e.addr(),
            core::ptr::from_ref::<Pair>(&kept).addr(),
            "the address is the value's"
        );
        assert_eq!(PoolArc::count(&kept), 3);
        drop(e);
        drop(kept);
        assert_eq!(drops.load(Ordering::Relaxed), 0, "the clone keeps the item");
        assert_eq!(f.downcast_ref::<Pair>().map(|p| p.a), Some(5));
        let crossed = thread::spawn(move || f.downcast_ref::<Pair>().map(|p| p.a))
            .join()
            .unwrap();
        assert_eq!(crossed, Some(5));
        assert_eq!(
            drops.load(Ordering::Relaxed),
            1,
            "the last erased drop frees it"
        );
        assert_eq!(pool.nout(), 0);
    }

    /// A page source that counts its pages and remembers what it was asked.
    struct CountingSource {
        out: AtomicU32,
        asked: std::sync::Mutex<Vec<(usize, bool, bool)>>,
    }

    impl PageSource for CountingSource {
        fn alloc(&self, len: usize, aligned: bool, wait: bool) -> Option<NonNull<u8>> {
            self.asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((len, aligned, wait));
            let layout = std::alloc::Layout::from_size_align(len, len).ok()?;
            // SAFETY: `len` is not 0 (the double asks for a power of two of the item's size).
            let p = NonNull::new(unsafe { std::alloc::alloc_zeroed(layout) })?;
            self.out.fetch_add(1, Ordering::SeqCst);
            Some(p)
        }

        fn free(&self, page: NonNull<u8>, len: usize, aligned: bool) {
            assert!(aligned);
            let layout = std::alloc::Layout::from_size_align(len, len).expect("the layout");
            // SAFETY: `page` came from `alloc` with this layout, once (the pool's contract).
            unsafe { std::alloc::dealloc(page.as_ptr(), layout) };
            self.out.fetch_sub(1, Ordering::SeqCst);
        }

        fn sizes(&self) -> usize {
            4096 | 1
        }
    }

    #[test]
    fn a_sourced_pool_takes_its_pages_from_the_source_and_gives_them_back() {
        testutil::install();
        static SRC: CountingSource = CountingSource {
            out: AtomicU32::new(0),
            asked: std::sync::Mutex::new(Vec::new()),
        };
        static P: BoxPool<[u64; 30]> = BoxPool::new();
        P.init_with_source(0, PR_WAITOK, "srcpl", &SRC)
            .expect("made");
        assert_eq!(
            P.init_with_source(0, PR_WAITOK, "srcpl", &SRC),
            Err(Errno::EBUSY)
        );
        let a = P.get(PR_WAITOK, || [1; 30]).expect("an item");
        let b = P.get(PR_NOWAIT, || [2; 30]).expect("another");
        assert_eq!(SRC.out.load(Ordering::SeqCst), 2);
        assert_eq!(
            *SRC.asked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            [(256, true, true), (256, true, false)],
            "the page's length, alignment and wait as the pool asked"
        );
        assert_eq!((a[0], b[29]), (1, 2));
        drop(a);
        drop(b);
        assert_eq!(SRC.out.load(Ordering::SeqCst), 0, "every page back");
        static T: TypedPool<u64> = TypedPool::new();
        T.init_with_source(0, PR_WAITOK, "srctpl", &SRC)
            .expect("made");
        let h = T.get_shared(PR_WAITOK, || 9).expect("an item");
        assert_eq!(SRC.out.load(Ordering::SeqCst), 1);
        drop(h);
        assert_eq!(SRC.out.load(Ordering::SeqCst), 0);
    }

    /// A source that hands out a page at an address no page has.
    struct Misaligned;

    impl PageSource for Misaligned {
        fn alloc(&self, _len: usize, _aligned: bool, _wait: bool) -> Option<NonNull<u8>> {
            Some(NonNull::dangling())
        }
        fn free(&self, _page: NonNull<u8>, _len: usize, _aligned: bool) {}
        fn sizes(&self) -> usize {
            4096 | 1
        }
    }

    #[test]
    fn a_source_page_is_checked_at_the_trust_boundary() {
        testutil::install();
        let good = CountingSource {
            out: AtomicU32::new(0),
            asked: std::sync::Mutex::new(Vec::new()),
        };
        let p = source_page(&good, 4096, true, true).expect("a page");
        assert!(p.as_ptr().addr().is_multiple_of(4096));
        good.free(p, 4096, true);
        assert!(
            std::panic::catch_unwind(|| source_page(&Misaligned, 4096, true, false)).is_err(),
            "a page not aligned to its length"
        );
    }

    /// A parkable item (an mbuf's shape: a byte of its header is its mark).
    struct Pk {
        v: u64,
        mark: ParkWord,
    }

    static PKS: BoxPool<Pk> = BoxPool::new();

    impl Pooled for Pk {
        const POOL: &'static BoxPool<Pk> = &PKS;
    }

    impl Parkable for Pk {
        fn park_word(&self) -> &ParkWord {
            &self.mark
        }
    }

    fn pk(v: u64) -> PoolBox<Pk> {
        let _ = PKS.init(0, PR_WAITOK, "parkpl");
        PKS.get(PR_WAITOK, || Pk {
            v,
            mark: ParkWord::new(),
        })
        .expect("an item")
    }

    #[test]
    fn a_parked_item_comes_back_once_and_goes_back_to_its_pool() {
        testutil::install();
        let b = pk(7);
        let before = PKS.nout();
        let addr = PoolBox::as_ptr(&b);
        let p = PoolBox::park(b);
        assert_eq!(p.as_ptr().cast_const(), addr);
        assert_eq!(PKS.nout(), before, "parked, still out of the pool");
        // A leaked item is never parked: unpark refuses it.
        let leaked: &'static Pk = PoolBox::leak(pk(8));
        assert!(PoolBox::unpark(leaked).is_none());
        // Back: once.
        let twin: &'static Pk = leak_ref(p);
        let back = PoolBox::unpark(twin).expect("the parked item");
        assert_eq!(back.v, 7);
        assert!(PoolBox::unpark(twin).is_none(), "unparked once");
        drop(back);
        assert_eq!(
            PKS.nout(),
            before,
            "put back once (the leaked one stays out)"
        );
    }

    /// The `&'static` `bsd`'s legacy code makes of a parked pointer, by its own `unsafe`.
    fn leak_ref(p: NonNull<Pk>) -> &'static Pk {
        // SAFETY: (test) `p` is the pointer `park` returned for an item of `PKS`, alive (the
        // pool's double frees only on `put`) and reached by no other reference.
        unsafe { p.as_ref() }
    }

    #[test]
    fn park_refuses_an_item_of_another_pool_and_unpark_a_mark_outside() {
        testutil::install();
        static OTHER: BoxPool<Pk> = BoxPool::new();
        let _ = OTHER.init(0, PR_WAITOK, "otherpl");
        let b = OTHER
            .get(PR_WAITOK, || Pk {
                v: 1,
                mark: ParkWord::new(),
            })
            .expect("an item");
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| PoolBox::park(b))).is_err()
        );
        struct Stray {
            _v: u64,
        }
        static STRAY_MARK: ParkWord = ParkWord::new();
        static STRAYS: BoxPool<Stray> = BoxPool::new();
        impl Pooled for Stray {
            const POOL: &'static BoxPool<Stray> = &STRAYS;
        }
        impl Parkable for Stray {
            fn park_word(&self) -> &ParkWord {
                &STRAY_MARK
            }
        }
        let _ = STRAYS.init(0, PR_WAITOK, "straypl");
        let s = STRAYS.get(PR_WAITOK, || Stray { _v: 0 }).expect("an item");
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| PoolBox::park(s))).is_err(),
            "a mark outside the item"
        );
        let leaked: &'static Stray =
            PoolBox::leak(STRAYS.get(PR_WAITOK, || Stray { _v: 1 }).expect("an item"));
        assert!(
            std::panic::catch_unwind(|| PoolBox::unpark(leaked).is_some()).is_err(),
            "unpark checks the mark too"
        );
    }

    /// `pf_state_key_link_reverse`'s race: the first `set_if_none` wins, the second gets its
    /// handle back; `get` lends the winner under a reader's witness; `take` gives the slot's
    /// reference back exactly once and the counts end where they began.
    #[test]
    fn an_arc_slot_is_set_once_and_taken_back_exactly() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let rwl: &'static crate::sync::rwlock::RawRwlock = std::boxed::Box::leak(
            std::boxed::Box::new(crate::sync::rwlock::RawRwlock::new("pfstate")),
        );
        let drops = Arc::new(AtomicU32::new(0));
        let mk = |a| {
            pool.get_shared(PR_WAITOK, || Pair {
                a,
                drops: drops.clone(),
            })
            .unwrap()
        };
        let (sk, other) = (mk(1), mk(2));
        let slot: ArcSlot<Pair> = ArcSlot::new();
        {
            let r = rwl.read();
            assert!(slot.get(&r).is_none());
            assert!(slot.is_empty());
            assert!(slot.set_if_none(&r, sk.clone()).is_ok());
            assert_eq!(PoolArc::count(&sk), 2, "the slot keeps one reference");
            assert!(!slot.is_empty());
            assert_eq!(PoolArc::count(&sk), 2, "asking counts nothing");
            let back = slot.set_if_none(&r, other.clone()).unwrap_err();
            assert!(
                PoolArc::ptr_eq(&back, &other),
                "the loser gets its own handle"
            );
            drop(back);
            assert_eq!(PoolArc::count(&other), 1);
            assert_eq!(slot.get(&r).map(|v| v.a), Some(1));
            assert!(ptr::eq(slot.get(&r).unwrap(), &*sk));
        }
        let mut w = rwl.write();
        let taken = slot.take(&mut w).unwrap();
        assert!(PoolArc::ptr_eq(&taken, &sk));
        assert!(slot.take(&mut w).is_none(), "taken once");
        assert!(slot.is_empty());
        assert!(slot.get(&w).is_none());
        drop(w);
        drop(taken);
        assert_eq!(PoolArc::count(&sk), 1);
        drop((sk, other));
        assert_eq!(drops.load(Ordering::Relaxed), 2, "no leak, no double drop");
        assert_eq!(pool.nout(), 0);
    }

    /// A slot dropped full releases its reference: the item goes with its last handle.
    #[test]
    fn an_arc_slot_dropped_full_releases_its_reference() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let mtx: Mutexed<()> = Mutexed::new(IPL_VM, ());
        let drops = Arc::new(AtomicU32::new(0));
        let h = pool
            .get_shared(PR_WAITOK, || Pair {
                a: 5,
                drops: drops.clone(),
            })
            .unwrap();
        let slot: ArcSlot<Pair> = ArcSlot::new();
        assert!(slot.set_if_none(&mtx.lock(), h).is_ok());
        assert_eq!(pool.nout(), 1);
        drop(slot);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    /// Two readers race to set one slot, as two packets of one connection race to link its
    /// keys: exactly one wins, every loser's handle comes back, and nothing leaks.
    #[test]
    fn arc_slot_racers_one_wins() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let rwl: &'static crate::sync::rwlock::RawRwlock = std::boxed::Box::leak(
            std::boxed::Box::new(crate::sync::rwlock::RawRwlock::new("pfstate")),
        );
        let slot: &'static ArcSlot<Pair> =
            std::boxed::Box::leak(std::boxed::Box::new(ArcSlot::new()));
        let drops = Arc::new(AtomicU32::new(0));
        for round in 0..50u64 {
            let racers: Vec<_> = (0..2u64)
                .map(|i| {
                    let h = pool
                        .get_shared(PR_WAITOK, || Pair {
                            a: round * 2 + i,
                            drops: drops.clone(),
                        })
                        .unwrap();
                    thread::spawn(move || {
                        let r = rwl.read();
                        slot.set_if_none(&r, h).is_ok()
                    })
                })
                .collect();
            let wins = racers
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|&won| won)
                .count();
            assert_eq!(wins, 1, "round {round}");
            let taken = slot.take(&mut rwl.write()).unwrap();
            assert_eq!(PoolArc::count(&taken), 1);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 100);
        assert_eq!(pool.nout(), 0);
    }

    #[test]
    #[should_panic(expected = "a witness of another lock")]
    fn an_arc_slot_refuses_another_locks_witness() {
        testutil::install();
        let a: Mutexed<()> = Mutexed::new(IPL_VM, ());
        let b: Mutexed<()> = Mutexed::new(IPL_VM, ());
        let slot: ArcSlot<Pair> = ArcSlot::new();
        assert!(slot.get(&a.lock()).is_none());
        let _ = slot.take(&mut b.lock());
    }

    /// Two readers make the first use of a fresh slot at once, as two packets of one
    /// connection race to link its keys (N8.5a0's review, F2): both bind it, one sets it,
    /// neither is refused. Many rounds, each with a fresh slot.
    #[test]
    fn two_first_readers_bind_a_fresh_arc_slot_without_a_refusal() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let rwl: &'static crate::sync::rwlock::RawRwlock = std::boxed::Box::leak(
            std::boxed::Box::new(crate::sync::rwlock::RawRwlock::new("pfstate")),
        );
        let drops = Arc::new(AtomicU32::new(0));
        for round in 0..300u64 {
            let slot: ArcSlot<Pair> = ArcSlot::new();
            let gate = std::sync::Barrier::new(2);
            let wins = AtomicU32::new(0);
            thread::scope(|sc| {
                for i in 0..2u64 {
                    let h = pool
                        .get_shared(PR_WAITOK, || Pair {
                            a: round * 2 + i,
                            drops: drops.clone(),
                        })
                        .unwrap();
                    let (slot, gate, wins) = (&slot, &gate, &wins);
                    sc.spawn(move || {
                        let r = rwl.read();
                        gate.wait();
                        if slot.set_if_none(&r, h).is_ok() {
                            wins.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            });
            assert_eq!(wins.load(Ordering::Relaxed), 1, "round {round}");
        }
        assert_eq!(drops.load(Ordering::Relaxed), 600);
        assert_eq!(pool.nout(), 0);
    }

    /// `pf_mbuf_link_state_key` and `_unlink_state_key`'s word: a handle put is the word's
    /// reference, taken back once; the counts end where they began.
    #[test]
    fn a_handle_word_gives_back_the_handle_it_was_given() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let h = pair(pool, 1, &drops);
        let w: HandleWord<PoolArc<Pair>> = HandleWord::new();
        assert!(w.take().is_none(), "an empty word");
        w.put(h.clone());
        assert_eq!(PoolArc::count(&h), 2, "the word keeps the reference");
        assert_eq!(w.raw(), 0, "a handle is no raw word");
        let back = w.take().unwrap();
        assert!(PoolArc::ptr_eq(&back, &h));
        assert_eq!(PoolArc::count(&h), 2, "the same reference, not one more");
        assert!(w.take().is_none(), "taken once");
        drop(back);
        w.put(h);
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert_eq!(w.take().unwrap().a, 1, "the word was the last holder");
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    /// `m_dup_pkthdr`'s reference: one count a copy, the word still full; a word dropped or
    /// moved with its structure releases its reference once.
    #[test]
    fn a_handle_word_counts_one_for_a_copy_and_drops_what_it_holds() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let h = pair(pool, 2, &drops);
        let w: HandleWord<PoolArc<Pair>> = HandleWord::new();
        assert!(w.clone_out().is_none(), "nothing to copy");
        w.put(h);
        let copy: HandleWord<PoolArc<Pair>> = HandleWord::new();
        let one = w.clone_out().unwrap();
        assert_eq!(PoolArc::count(&one), 2, "one more");
        copy.put(one);
        // Moved with its structure, as a header between two mbufs.
        let header = std::boxed::Box::new((7u8, w));
        let moved = *header;
        drop(copy);
        assert_eq!(drops.load(Ordering::Relaxed), 0, "one reference is left");
        assert_eq!(moved.1.clone_out().unwrap().a, 2);
        drop(moved);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    /// The C's `KASSERT(m->m_pkthdr.pf.statekey == NULL)`: a put over a handle or over a raw
    /// word stops the kernel, and neither reference is lost.
    #[test]
    fn a_put_over_a_full_word_is_refused() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let w: HandleWord<PoolArc<Pair>> = HandleWord::new();
        let refused = |h: PoolArc<Pair>| {
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| w.put(h))).is_err()
        };
        w.put(pair(pool, 1, &drops));
        assert!(refused(pair(pool, 2, &drops)), "over a handle");
        assert_eq!(drops.load(Ordering::Relaxed), 1, "the refused handle's");
        assert_eq!(w.take().unwrap().a, 1, "the word kept its own");
        w.set_raw(0x1000);
        assert!(refused(pair(pool, 3, &drops)), "over a raw word");
        assert_eq!(w.raw(), 0x1000);
        assert_eq!(drops.load(Ordering::Relaxed), 3);
        assert_eq!(pool.nout(), 0);
    }

    /// The legacy half: a raw word is a number the handle half never sees, and cannot be made
    /// to look like a handle or to lose one.
    #[test]
    fn a_raw_word_is_left_alone_and_never_becomes_a_handle() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let w: HandleWord<PoolArc<Pair>> = HandleWord::new();
        let refused = |raw: usize| {
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| w.set_raw(raw))).is_err()
        };
        assert_eq!(w.raw(), 0);
        w.set_raw(0x1000);
        w.set_raw(0x2000);
        assert!(w.take().is_none(), "no handle");
        assert!(w.clone_out().is_none());
        assert_eq!(w.raw(), 0x2000, "and the word stays");
        for odd in [1, 0x2001, usize::MAX] {
            assert!(refused(odd), "{odd:#x}");
        }
        assert_eq!(w.raw(), 0x2000);
        w.set_raw(0);
        let h = pair(pool, 1, &drops);
        // A live handle's own word, tagged by hand, is refused like any other odd one.
        assert!(refused(ptr::from_ref(&*h).addr() | 1));
        w.put(h.clone());
        assert!(refused(0), "a handle is not emptied by a raw word");
        assert!(refused(0x3000), "nor replaced");
        assert_eq!(PoolArc::count(&h), 2);
        drop(w);
        assert_eq!(PoolArc::count(&h), 1);
        // A raw word dropped frees nothing.
        let raw: HandleWord<PoolArc<Pair>> = HandleWord::new();
        raw.set_raw(ptr::from_ref(&*h).addr());
        drop(raw);
        assert_eq!(PoolArc::count(&h), 1);
        drop(h);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    /// A clone the count refuses in the middle of `clone_out` (the handle taken, not yet put
    /// back) drops that handle once: the word is empty, not left naming a lost reference.
    #[test]
    fn a_clone_out_that_panics_gives_its_handle_up_once() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let h = pair(pool, 3, &drops);
        let w: HandleWord<PoolArc<Pair>> = HandleWord::new();
        w.put(h.clone());
        h.inner().refs.store(MAX_REFS, Ordering::Relaxed);
        let r = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| w.clone_out().is_some()));
        assert!(r.is_err(), "the count is full");
        assert!(w.take().is_none(), "and the word empty");
        // One added by the refused clone, one given up by the handle that was in the word.
        assert_eq!(h.inner().refs.load(Ordering::Relaxed), MAX_REFS);
        h.inner().refs.store(1, Ordering::Relaxed);
        drop(h);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }

    /// The types [`ThinArc`]'s tests erase, in an entry each of the four a process has: the
    /// tests of this binary share them, so every test erases these alone.
    struct Other(u64);

    /// A pcb's handle in one word: the same reference as an `AnyArc`, back with its type, and
    /// a wrong type gives the handle back.
    #[test]
    fn a_thin_handle_keeps_its_reference_and_its_type() {
        static P: TypedPool<Pair> = TypedPool::new();
        static O: TypedPool<Other> = TypedPool::new();
        let pool = made(&P);
        assert_eq!(O.init(0, PR_WAITOK, "testthin"), Ok(()));
        assert_eq!(size_of::<Option<ThinArc>>(), size_of::<usize>());
        let drops = Arc::new(AtomicU32::new(0));
        let h = pair(pool, 4, &drops);
        let o = O.get_shared(PR_WAITOK, || Other(9)).unwrap();
        let (thin, other) = (ThinArc::new(h.clone()), ThinArc::new(o.clone()));
        assert_eq!((PoolArc::count(&h), PoolArc::count(&o)), (2, 2));
        assert_ne!(
            thin.word.get() & THIN_MASK,
            other.word.get() & THIN_MASK,
            "an entry for each type"
        );
        assert_eq!(
            ThinArc::new(h.clone()).word,
            thin.word,
            "and the same one for each handle of a type"
        );
        let two = thin.clone();
        assert_eq!(PoolArc::count(&h), 3);
        // The wrong type: the handle back, counted as before.
        let two = two.downcast::<Other>().err().unwrap();
        assert_eq!(PoolArc::count(&h), 3);
        let back = two.downcast::<Pair>().ok().unwrap();
        assert!(PoolArc::ptr_eq(&back, &h));
        assert_eq!(PoolArc::count(&h), 3, "the same reference");
        let wide = thin.widen();
        assert_eq!(wide.downcast_ref::<Pair>().map(|p| p.a), Some(4));
        assert!(wide.downcast_ref::<Other>().is_none());
        assert_eq!(other.widen().downcast_ref::<Other>().map(|o| o.0), Some(9));
        assert_eq!(PoolArc::count(&o), 1);
        drop((wide, back));
        assert_eq!(PoolArc::count(&h), 1);
        drop((h, o));
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!((pool.nout(), O.nout()), (0, 0));
    }

    /// The header's second word: a thin handle in a [`HandleWord`], its two type bits and the
    /// word's own kept apart.
    #[test]
    fn a_handle_word_holds_a_thin_handle() {
        static P: TypedPool<Pair> = TypedPool::new();
        static O: TypedPool<Other> = TypedPool::new();
        let pool = made(&P);
        assert_eq!(O.init(0, PR_WAITOK, "testthin"), Ok(()));
        let drops = Arc::new(AtomicU32::new(0));
        let h = pair(pool, 5, &drops);
        let o = O.get_shared(PR_WAITOK, || Other(6)).unwrap();
        for _ in 0..2 {
            let (w, x): (HandleWord<ThinArc>, HandleWord<ThinArc>) = Default::default();
            w.put(ThinArc::new(h.clone()));
            x.put(ThinArc::new(o.clone()));
            assert_eq!((w.raw(), x.raw()), (0, 0));
            let copy = w.clone_out().unwrap();
            assert_eq!(PoolArc::count(&h), 3);
            assert_eq!(copy.downcast::<Pair>().ok().unwrap().a, 5);
            assert_eq!(x.take().unwrap().downcast::<Other>().ok().unwrap().0, 6);
            assert_eq!((PoolArc::count(&h), PoolArc::count(&o)), (2, 1));
            drop(w);
            assert_eq!(PoolArc::count(&h), 1);
        }
        drop((h, o));
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!((pool.nout(), O.nout()), (0, 0));
    }

    /// A fifth type is refused, and a type found again by its `TypeId` whatever its vtable's
    /// address (a table of the test's own: the process's has four entries for ever).
    #[test]
    fn a_table_of_thin_types_holds_four() {
        let table: [OnceStatic<&'static ErasedVt>; THIN_TYPES] =
            [const { OnceStatic::new() }; THIN_TYPES];
        let types: [&'static ErasedVt; 5] = [
            &Erased::<u16>::VT,
            &Erased::<u32>::VT,
            &Erased::<u64>::VT,
            &Erased::<Pair>::VT,
            &Erased::<Other>::VT,
        ];
        for round in 0..2 {
            for (i, vt) in types[..4].iter().enumerate() {
                assert_eq!(thin_index(&table, vt), i, "round {round}");
            }
        }
        let copy: &'static ErasedVt = std::boxed::Box::leak(std::boxed::Box::new(ErasedVt {
            ..Erased::<u64>::VT
        }));
        assert_eq!(thin_index(&table, copy), 2, "the same type elsewhere");
        let r = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            thin_index(&table, types[4])
        }));
        assert!(r.is_err(), "a fifth type");
    }

    /// CPUs that erase the first handles of a type at once agree on its entry, and handles
    /// cross CPUs in their words.
    #[test]
    fn thin_handles_cross_cpus_and_the_last_one_frees() {
        static P: TypedPool<Pair> = TypedPool::new();
        let pool = made(&P);
        let drops = Arc::new(AtomicU32::new(0));
        let h = pair(pool, 8, &drops);
        let words: Vec<_> = (0..4)
            .map(|_| {
                let h = h.clone();
                thread::spawn(move || {
                    let w: HandleWord<ThinArc> = HandleWord::new();
                    w.put(ThinArc::new(h));
                    w
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        assert_eq!(PoolArc::count(&h), 5);
        for w in &words {
            assert!(PoolArc::ptr_eq(
                &w.clone_out().unwrap().downcast::<Pair>().ok().unwrap(),
                &h
            ));
        }
        drop(h);
        let last: Vec<_> = words
            .into_iter()
            .map(|w| thread::spawn(move || drop(w)))
            .collect();
        for t in last {
            t.join().unwrap();
        }
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        assert_eq!(pool.nout(), 0);
    }
}
/* </TESTS> */

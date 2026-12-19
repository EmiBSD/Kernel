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
//! Translation tables a device walks, as pool items (N7.11b, smmu(4)'s `smmu_vp` and
//! `smmu_vp3`).
//!
//! The C keeps an IOMMU's page tables in `pool(9)` items: a table of 512 descriptors the
//! device reads by physical address, beside the 512 pointers to the next level's tables the
//! driver walks (`struct smmuvp0` .. `smmuvp2`, one pool `smmu_vp` serving the three, whose
//! sizes a `CTASSERT` keeps equal), and a last level of descriptors alone (`struct smmuvp3`,
//! pool `smmu_vp3`). Every item comes zeroed (`PR_ZERO`), is never given back (smmu(4) never
//! frees a domain's levels, `smmu_remove` is empty), and is shared at once: the descriptors are
//! written with one store each while other CPUs walk the table, and a next-level pointer is set
//! once under the domain's lock and read without it.
//!
//! [`PtTable<C>`] is such a table, its descriptors `AtomicU64`s and its next level
//! [`Link<C>`]s; [`PtLeaf`] the last level. Both are valid as all-zero bytes (a zero atomic,
//! a null link), so [`PtPool::get`] zeroes the item in place, as `PR_ZERO` does, and lends it
//! for good: an 8 KiB value is never built on a kernel stack first (as [`BoxPool::get`] would),
//! and the item is exactly the table, so `vmstat -m` shows the C's sizes (a `TypedPool` item
//! carries a count and a pool beside its value). Every `PtTable<C>` has the same layout
//! whatever `C` (a link is one pointer), so one `PtPool<PtTable<()>>` serves every level that
//! has a next one, as the C's one `smmu_vp` serves three structures.
//!
//! [`BoxPool::get`]: crate::mem::pool::BoxPool::get

use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::current::param::PAGE_SIZE;
use crate::ds::link::Link;
use crate::mem::pool::RawPool;
use crate::mem::trust::check_block;
use crate::sync::once::OnceStatic;
use sysdefs::base::errno::Errno;

/// The descriptors of one table: a page of 64-bit words (`VP_IDX*_CNT`).
pub const PT_ENTRIES: usize = 512;

/// A translation table with a next level: the descriptors the device reads and, beside them,
/// the next level's tables the driver walks (`struct smmuvp0` .. `smmuvp2`).
#[repr(C)]
pub struct PtTable<C: 'static> {
    /// The descriptors (`l0[]`, `l1[]`, `l2[]`), at the item's first byte.
    entries: [AtomicU64; PT_ENTRIES],
    /// The next level's tables (`vp[]`), set once each.
    next: [Link<C>; PT_ENTRIES],
}

impl<C: 'static> PtTable<C> {
    /// Descriptor `i`; panics past [`PT_ENTRIES`].
    pub fn entry(&self, i: usize) -> &AtomicU64 {
        &self.entries[i]
    }

    /// The next level's table at `i`, `None` while there is none; panics past [`PT_ENTRIES`].
    pub fn next(&self, i: usize) -> Option<&'static C> {
        self.next[i].get()
    }

    /// Makes `table` the next level at `i` (a release store: whoever reads it through
    /// [`PtTable::next`] sees what was written to `table` before); panics past
    /// [`PT_ENTRIES`].
    pub fn set_next(&self, i: usize, table: &'static C) {
        self.next[i].set(Some(table));
    }
}

/// A last-level translation table: descriptors alone (`struct smmuvp3`).
#[repr(C)]
pub struct PtLeaf {
    /// The descriptors (`l3[]`).
    entries: [AtomicU64; PT_ENTRIES],
}

impl PtLeaf {
    /// Descriptor `i`; panics past [`PT_ENTRIES`].
    pub fn entry(&self, i: usize) -> &AtomicU64 {
        &self.entries[i]
    }
}

/// What a [`PtPool`] holds: a table valid as all-zero bytes.
pub trait PtItem: sealed::Sealed + Sync + 'static {}

impl PtItem for PtTable<()> {}
impl PtItem for PtLeaf {}

mod sealed {
    /// Closes [`super::PtItem`] to this module's two pool sizes (a table with a next level,
    /// and a last level).
    pub trait Sealed {}
    impl Sealed for super::PtTable<()> {}
    impl Sealed for super::PtLeaf {}
}

/// A `pool(9)` of translation tables `T`, page aligned, whose items are lent zeroed and for
/// good (`pool_init(&pp, sizeof(T), PAGE_SIZE, ipl, flags, wchan, NULL)`). It may be a
/// `static` or a field of a leaked softc (the C's pools are the softc's).
pub struct PtPool<T: PtItem> {
    raw: OnceStatic<&'static dyn RawPool>,
    /// Set by the first `init`, before its pool is made: a second, racing one cannot
    /// register a second pool.
    claimed: AtomicBool,
    _t: PhantomData<fn() -> T>,
}

impl<T: PtItem> PtPool<T> {
    /// A pool that `init` has not made yet.
    pub const fn new() -> Self {
        Self {
            raw: OnceStatic::new(),
            claimed: AtomicBool::new(false),
            _t: PhantomData,
        }
    }

    /// `pool_init(9)`: items of `size_of::<T>()` bytes aligned to a page, at `ipl`, with
    /// `flags`, named `wchan` (the name `vmstat -m` shows). `ENOMEM` when the pool cannot be
    /// made (a later `init` may try again); `EBUSY` when another `init` came first, made or
    /// making it.
    pub fn init(&'static self, ipl: i32, flags: i32, wchan: &'static str) -> Result<(), Errno> {
        if self.claimed.swap(true, Ordering::AcqRel) {
            return Err(Errno::EBUSY);
        }
        let Some(raw) =
            crate::mem::pool::make_pool(size_of::<T>(), PAGE_SIZE, ipl, flags, wchan, None)
        else {
            self.claimed.store(false, Ordering::Release);
            return Err(Errno::ENOMEM);
        };
        // The claim makes this the only `set`.
        self.raw.set(raw).map_err(|_| Errno::EBUSY)
    }

    /// `pool_setlowat(9)`. Nothing before `init`.
    pub fn set_lowat(&self, n: u32) {
        if let Some(raw) = self.raw.get() {
            raw.set_lowat(n);
        }
    }

    /// `pr_nout`: the items lent so far (none is ever given back). 0 before `init`.
    pub fn nout(&self) -> u64 {
        self.raw.get().map_or(0, |raw| raw.nout())
    }

    /// `pr_size`: what `vmstat -m` reports for an item. 0 before `init`.
    pub fn size(&self) -> usize {
        self.raw.get().map_or(0, |raw| raw.size())
    }
}

impl<T: PtItem> Default for PtPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl PtPool<PtTable<()>> {
    /// `pool_get(pp, flags | PR_ZERO)` of a table whose next level is `C`: zeroed in place and
    /// lent for good. `None` when `pool_get` fails (`PR_NOWAIT`, no memory) or the pool was
    /// never made.
    pub fn get<C: Sync + 'static>(&'static self, flags: i32) -> Option<&'static PtTable<C>> {
        const {
            assert!(size_of::<PtTable<C>>() == size_of::<PtTable<()>>());
            assert!(align_of::<PtTable<C>>() == align_of::<PtTable<()>>());
        }
        zeroed::<PtTable<C>>(*self.raw.get()?, flags)
    }
}

impl PtPool<PtLeaf> {
    /// `pool_get(pp, flags | PR_ZERO)` of a last-level table: zeroed in place and lent for
    /// good. `None` as for a table.
    pub fn get(&'static self, flags: i32) -> Option<&'static PtLeaf> {
        zeroed::<PtLeaf>(*self.raw.get()?, flags)
    }
}

/// A type valid as all-zero bytes, made of `AtomicU64`s and `Link`s only: the two tables of
/// this module, whatever a table's next level. Private, so no other type can claim it.
trait ZeroValid {}

impl<C: 'static> ZeroValid for PtTable<C> {}
impl ZeroValid for PtLeaf {}

/// One item of `raw`, a pool of page-aligned items at least `size_of::<U>()` bytes long,
/// zeroed and lent for good as a `U`.
fn zeroed<U: ZeroValid + 'static>(raw: &'static dyn RawPool, flags: i32) -> Option<&'static U> {
    let (block, granted) = raw.get(flags)?;
    check_block(
        "RawPool",
        block,
        granted,
        size_of::<U>(),
        align_of::<U>().max(PAGE_SIZE),
    );
    let item = block.cast::<U>();
    // SAFETY: the item is the one `raw.get` of this pool granted just now: by the `RawPool`
    // registration contract (`sys/hal/mem/trust.rs`) it is memory no one else references until
    // it is put back, and `check_block` above has checked it is aligned for `U` (a page, which
    // `U`'s alignment divides) and at least `size_of::<U>()` bytes long. `write_bytes` writes
    // every byte of it before any reference exists, and the result is a valid `U`: `U` is one
    // of the types the private `ZeroValid` is implemented for (nothing outside this module can
    // implement it): a `PtTable<C>` or a `PtLeaf`, whose fields are arrays of `AtomicU64`s
    // (any bits valid) and of `Link`s (an `AtomicPtr`, whose zero bits are the null pointer,
    // which `Link`'s invariant reads as `None`, beside a zero-sized `PhantomData`). `Link`
    // has the default repr, so its layout is not this module's; zero-validity does not need
    // it to be, since every byte of a `Link` is its pointer's or padding, and zeroes are valid
    // for both. The const asserts after this function pin the sizes the pools' items are made
    // for (the C's 8192 and 4096 bytes), whatever that layout is. The item
    // is never put back (nothing in this module calls `put`), so a `&'static U` outlives no
    // memory; shared references are all the API lends, and `U`'s fields mutate only through
    // atomics, so no `&mut` and no data race can come of it.
    Some(unsafe {
        ptr::write_bytes(item.as_ptr(), 0, 1);
        item.as_ref()
    })
}

const _: () = {
    assert!(size_of::<PtTable<()>>() == 2 * PAGE_SIZE);
    assert!(size_of::<PtLeaf>() == PAGE_SIZE);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::assert_eq;

    use core::sync::atomic::Ordering;

    use super::*;
    use crate::mem::pool::PR_NOWAIT;
    use crate::testutil;

    /// A three-level walk's types: a root whose next level is a middle table, whose next is a
    /// leaf.
    type Mid = PtTable<PtLeaf>;
    type Root = PtTable<Mid>;

    #[test]
    fn tables_come_zeroed_page_aligned_and_at_the_c_s_sizes() {
        static VP: PtPool<PtTable<()>> = PtPool::new();
        static VP3: PtPool<PtLeaf> = PtPool::new();
        testutil::install();
        assert_eq!(VP.init(0, 0, "testvp"), Ok(()));
        assert_eq!(VP3.init(0, 0, "testvp3"), Ok(()));
        assert_eq!(VP.init(0, 0, "testvp"), Err(Errno::EBUSY));
        // `vmstat -m` shows the C's `smmu_vp` and `smmu_vp3` item sizes.
        assert_eq!(VP.size(), 8192);
        assert_eq!(VP3.size(), 4096);

        // One pool serves two levels of different types.
        let root: &'static Root = VP.get(PR_NOWAIT).unwrap();
        let mid: &'static Mid = VP.get(PR_NOWAIT).unwrap();
        let leaf = VP3.get(PR_NOWAIT).unwrap();
        assert_eq!(VP.nout(), 2);
        assert_eq!(VP3.nout(), 1);
        for t in [ptr::from_ref(root).addr(), ptr::from_ref(mid).addr()] {
            assert_eq!(t % PAGE_SIZE, 0);
        }
        assert_eq!(ptr::from_ref(leaf).addr() % PAGE_SIZE, 0);
        assert!((0..PT_ENTRIES).all(|i| root.entry(i).load(Ordering::Relaxed) == 0));
        assert!((0..PT_ENTRIES).all(|i| root.next(i).is_none()));
        assert!((0..PT_ENTRIES).all(|i| leaf.entry(i).load(Ordering::Relaxed) == 0));

        // The walk: root -> mid -> leaf, descriptors stored in place.
        root.set_next(3, mid);
        mid.set_next(7, leaf);
        leaf.entry(9).store(0x4000_0703, Ordering::Relaxed);
        let got = root.next(3).and_then(|m| m.next(7)).unwrap();
        assert_eq!(got.entry(9).load(Ordering::Relaxed), 0x4000_0703);
        assert!(root.next(4).is_none());
    }

    #[test]
    fn two_racing_inits_make_one_pool() {
        static P: PtPool<PtLeaf> = PtPool::new();
        testutil::install();
        let got: std::vec::Vec<_> = std::thread::scope(|s| {
            let h: std::vec::Vec<_> = (0..4)
                .map(|_| s.spawn(|| P.init(0, 0, "testrace")))
                .collect();
            h.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(got.iter().filter(|r| r.is_ok()).count(), 1);
        assert!(
            got.iter()
                .filter(|r| r.is_err())
                .all(|r| *r == Err(Errno::EBUSY))
        );
    }

    #[test]
    fn a_pool_never_made_lends_nothing() {
        static P: PtPool<PtLeaf> = PtPool::new();
        assert!(P.get(PR_NOWAIT).is_none());
        assert_eq!(P.nout(), 0);
        assert_eq!(P.size(), 0);
    }

    #[test]
    fn an_item_dirtied_by_a_previous_owner_comes_zeroed() {
        // A pool's free item holds what its last owner (or the free list) wrote: the zeroing
        // is the module's own, not the backend's.
        static P: PtPool<PtLeaf> = PtPool::new();
        testutil::install();
        assert_eq!(P.init(0, 0, "testdirty"), Ok(()));
        let raw = *P.raw.get().unwrap();
        let (block, _) = raw.get(PR_NOWAIT).unwrap();
        // SAFETY: test only: the block is ours (just granted), at least a page long.
        unsafe { ptr::write_bytes(block.as_ptr(), 0xa5, PAGE_SIZE) };
        raw.put(block);
        let leaf = P.get(PR_NOWAIT).unwrap();
        assert!((0..PT_ENTRIES).all(|i| leaf.entry(i).load(Ordering::Relaxed) == 0));
    }
}
/* </TESTS> */

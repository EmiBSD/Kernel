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
//! `Link<T>`: a settable reference to something that lives for ever.
//!
//! Not an OpenBSD file. The C links the objects that are never freed (the `vm_page` array and
//! the pmemranges stolen at boot, `uvm_page_init`) with plain pointers, `NULL` for none; LZ
//! spells them `Cell<*const T>` or `Cell<Option<NonNull<T>>>`, each read in its own `unsafe`
//! block whose comment says the target is still there. A `Link<T>` holds only a `&'static T`
//! (or nothing): [`Link::set`] takes the reference, so whatever it names outlives every
//! reader, and [`Link::get`] gives it back. That is the whole contract, and the one `unsafe`
//! of the type, in `get`, rests on it alone: no lock and no caller's promise is involved, so
//! the links of [`crate::ds::list::List`] and [`crate::ds::tree::Tree`], which are `Link`s, have safe
//! mutators.
//!
//! The pointer is an atomic (`Release` on store, `Acquire` on load), so a value built and then
//! published through a link is seen whole by a CPU that follows it. Which lock keeps a set of
//! links consistent (a list's, a tree's) is the owner's business: a race between two writers
//! can make a list wrong, never a reference dangle.
//!
//! [`SyncLink<T>`] (N5.3) is a `Link` for a member whose type would make the compiler prove
//! `T: Sync` through a cycle of explicit `Send`/`Sync` impls: a descriptor table's directories
//! (`fd_cdir`, `fd_rdir`) and a session's terminal (`s_ttyvp`) are vnodes, and a vnode's
//! knotes lead through a kqueue back to its descriptor table, whose counted handle
//! (`PoolArc`) is `Sync` only when the table is; that cycle of `T: Send + Sync` bounds is
//! inductive and the compiler gives up on it (`E0275`). A `SyncLink` is `Send` and `Sync`
//! whatever `T` is, and lends its target only when `T: Sync`, which is what sharing it needs.
//!
//! [`PtrWord<T>`] (N4.2) is the other half of LZ's `Cell<*const T>`: an address that the type
//! never follows, for a member whose target is not `'static` and is still dereferenced by
//! legacy code under its own `unsafe` (`ps_fd`, `ps_sigacts`, `p_kq` while those subsystems
//! are `bsd`'s): a word, so the struct that holds it may be `Send` and `Sync`.
//!
//! [`SaWords`] (N6.4a) is the storage of a socket address the kernel owns (`struct
//! in_ifaddr`'s `ia_addr`, `in_multi`'s `inm_sin`, the kernel's since N6.4a): the image in
//! atomic words, which its record reads itself ([`SaWords::read`], N6.5e: the counted
//! interface addresses; no write to it can race a read, every access is an atomic load or
//! store).
//!
//! [`TaggedLink<A, B>`] (N6.4b, two kinds since N6.5b) is the one word two owners share
//! where the C shares it: a route's `rt_llinfo`, ARP's `struct llinfo_arp` on an IPv4 route
//! (`A`), ND's `struct llinfo_nd6` on an IPv6 one (`B`). Tagged `01` or `10`, the word owns a
//! pool item of that kind ([`Tagged`]: a [`Pooled`] type and the one `static` mutex its slots
//! are written under), which it lends to a holder of that kind's mutex for the guard's borrow
//! and gives back as its box only to that mutex's whole guard borrowed mutably
//! ([`TaggedLink::take_a`], [`TaggedLink::take_b`]), so no lent reference survives; the
//! kinds exclude each other (a word is set only from empty). (N6.4b's untagged legacy address,
//! `bsd`'s ND record, went with its last reader at N6.5b.)
//!
//! ## Redesign
//! - `Cell<*const T>` with "valid while linked" -> `Link<T>` over `'static` targets: the
//!   validity is the type's, so it is checked by the compiler at `set`, not promised at every
//!   read. `Sync` by composition (an atomic pointer and a `PhantomData<&'static T>`), so a
//!   link may be shared exactly when `T` may.
//! - N6.3a: LZ's `Cell<*mut Sockaddr>` members of `struct ifaddr` and `struct ifmaddr`, read
//!   through an `unsafe` deref at each of `if.c`'s readers ("the address lives while the
//!   address is linked") -> `SaLink`, a link to storage that `bsd` published with the
//!   [`SaToken`], copied under the net lock on a premise of `sys/hal/mem/trust.rs`. N8.7: the
//!   last storage of `bsd`'s, enc(4)'s, went with its file, and `SaLink`, its one `unsafe`
//!   read and the premise went with it; the token is left for [`SaToken::lend_net`].
//! - N6.4a: the internet addresses the kernel owns cannot be a `&'static Cell<T>` (a `Cell`
//!   is not `Sync`, so the kernel's `in_ifaddr` holding one could not be shared) ->
//!   [`SaWords`], the image as atomic words in the record, copied by atomic loads with no
//!   `unsafe` and no premise. N6.5e: the records are counted handles that read their own words
//!   ([`SaWords::read`]).
//! - N6.4b: LZ's `rt_llinfo` (`Cell<*mut c_void>`, then `PtrWord<c_void>`), cast to
//!   `*const LlinfoArp` and dereferenced in an `unsafe` block at each ARP reader ("the entry
//!   lives until its last `la_refcnt` reference, under `arp_mtx`") -> [`TaggedLink`]: the
//!   word owns the record (its `PoolBox` given up to the word, its pool checked: the box's
//!   raw form, never the public park, so no lent reference can be unparked),
//!   lends it only under the mutex its type names in a `const` ([`Tagged::LOCK`], checked
//!   against the witness), and gives it back only to that mutex's whole guard borrowed
//!   mutably: the C's rule ("rt_llinfo and RTF_LLINFO are protected by arp_mtx",
//!   `if_ether.c`) is the type's. Not the brief's `&'static` getter: a `Copy` reference to a
//!   record that is freed is N6.4a's R1 (`MArc::park`) again. ND's raw word shares it, the
//!   tag telling the owners apart, as the C's one member does (D-4).
//! - N6.5b (D-5): the one typed owner and the legacy address -> two typed kinds,
//!   `TaggedLink<A, B>`, each owning a box of its own pool and lent under its own mutex
//!   (`arp_mtx` for ARP's record, `nd6_mtx` for ND's): the tag (`01`, `10`) and the kind's
//!   type come from one private impl (`Kind`), so no operation decodes a word as the other
//!   kind's item; the legacy half (`get_legacy`/`set_legacy`) went with bsd's nd6; each kind's proof is N6.4b's (the box's raw form, the pool checked, the box
//!   back only to that kind's whole guard borrowed mutably), and the kinds exclude each other
//!   because a word is stored only from null. The items are 4-aligned (a `const` assert).
//!   [`TaggedLink::move_b_to_head`] is `nd6_resolve`'s LRU move (`TAILQ_REMOVE` then
//!   `TAILQ_INSERT_HEAD` of the record the route owns) in one call: the record a link lends
//!   borrows the witness that the list's change needs mutably, so the two cannot be
//!   composed outside; no reference to the item outlives the call.

use core::marker::PhantomData;
use core::mem::{align_of, offset_of};
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use crate::assert::hal_panic;
use crate::cpu::trap::Faulted;
use crate::ds::pinlist::{PinAdapter, PinList};
use crate::mem::peek::Peek;
use crate::mem::pool::{PoolBox, Pooled};
use crate::sync::mutex::Mutexed;
use crate::sync::netlock::NetLend;
use crate::sync::rwlock::{Divisible, Exclusive, LockId, Witness};
use crate::user::{pod_from_bytes, pod_to_bytes};
use sysdefs::base::pod::AbiPod;

/// The longest socket address an [`SaWords`] holds (`struct sockaddr_dl`'s 32 bytes; the
/// internet ones are 16 and 28): the size of [`SaBytes`]'s buffer.
pub const SA_READ_MAX: usize = 32;

/// A reference to a `T` that lives for ever, or none (`NULL`), settable through `&self`.
///
/// Invariant: `ptr` is null or the address of a `&'static T` given to [`Link::set`]; nothing
/// else ever writes it.
pub struct Link<T: 'static> {
    ptr: AtomicPtr<T>,
    /// The link stands for an `Option<&'static T>`: `Send` and `Sync` exactly when that is.
    _ref: PhantomData<&'static T>,
}

impl<T: 'static> Link<T> {
    /// The address the link at `at + off` names, 0 for none: a debugger's read by address
    /// (`hal::mem::peek`).
    pub fn peek(p: &Peek<'_>, at: usize, off: usize) -> Result<usize, Faulted> {
        p.usize(at.wrapping_add(off), offset_of!(Self, ptr))
    }

    /// No target (`NULL`).
    pub const fn new() -> Self {
        Self {
            ptr: AtomicPtr::new(ptr::null_mut()),
            _ref: PhantomData,
        }
    }

    /// A link to `to` from the start.
    pub const fn to(to: &'static T) -> Self {
        Self {
            ptr: AtomicPtr::new(ptr::from_ref(to).cast_mut()),
            _ref: PhantomData,
        }
    }

    /// The target, `None` when the link is empty.
    #[inline]
    pub fn get(&self) -> Option<&'static T> {
        let p = self.ptr.load(Ordering::Acquire);
        if p.is_null() {
            return None;
        }
        // SAFETY: by the type's invariant `p` is the address of a `&'static T` that `set` (or
        // `to`) was given, the only writers: it is aligned, points to a `T` valid for the
        // whole run of the kernel, and the shared reference made here is exactly the one
        // that was handed in, so it aliases only shared references. The `Acquire` load pairs
        // with the `Release` store of `set`, so the `T` as it was built before it was linked
        // is visible here.
        Some(unsafe { &*p })
    }

    /// Points the link at `to` (`None` empties it).
    #[inline]
    pub fn set(&self, to: Option<&'static T>) {
        let p = to.map_or(ptr::null_mut(), |r| ptr::from_ref(r).cast_mut());
        self.ptr.store(p, Ordering::Release);
    }

    /// Whether the link is empty (`== NULL`).
    #[inline]
    pub fn is_none(&self) -> bool {
        self.ptr.load(Ordering::Relaxed).is_null()
    }

    /// Whether the link names `x` (an address comparison, nothing followed).
    #[inline]
    pub fn points_to(&self, x: &T) -> bool {
        ptr::eq(self.ptr.load(Ordering::Relaxed), ptr::from_ref(x))
    }

    /// The target's address as a number, 0 when the link is empty: what a reader that only
    /// prints or compares the address takes (`kern.file`'s `v_data` of a socket's vnode,
    /// `kern_sysctl.c`), without making a reference to a target another CPU may be changing.
    #[inline]
    pub fn addr(&self) -> usize {
        self.ptr.load(Ordering::Relaxed).addr()
    }
}

impl<T: 'static> Default for Link<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: 'static> core::fmt::Debug for Link<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Link({:p})", self.ptr.load(Ordering::Relaxed))
    }
}

/// A reference to a `T` that lives for ever, or none (`NULL`), settable through `&self`, as
/// [`Link`], but `Send` and `Sync` whatever `T` is (the module's notes): its target is lent
/// and stored only for a `T: Sync`, so no thread can reach a `T` through it that `T` does not
/// allow to be shared.
///
/// Invariant: `ptr` is null or the address of a `&'static T` given to [`SyncLink::set`],
/// [`SyncLink::replace`] (its swap), [`SyncLink::set_if_none`] (its exchange from null) or
/// [`SyncLink::to`] for a `T: Sync`; nothing else ever writes it.
pub struct SyncLink<T: 'static> {
    ptr: AtomicPtr<T>,
}

impl<T: 'static> SyncLink<T> {
    /// No target (`NULL`).
    pub const fn new() -> Self {
        Self {
            ptr: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// Whether the link is empty (`== NULL`).
    #[inline]
    pub fn is_none(&self) -> bool {
        self.ptr.load(Ordering::Relaxed).is_null()
    }

    /// The target's address as a number, 0 when the link is empty (nothing followed).
    #[inline]
    pub fn addr(&self) -> usize {
        self.ptr.load(Ordering::Relaxed).addr()
    }

    /// Whether the link names `x` (an address comparison, nothing followed).
    #[inline]
    pub fn points_to(&self, x: &T) -> bool {
        ptr::eq(self.ptr.load(Ordering::Relaxed), ptr::from_ref(x))
    }
}

impl<T: Sync + 'static> SyncLink<T> {
    /// A link to `to` from the start.
    pub const fn to(to: &'static T) -> Self {
        Self {
            ptr: AtomicPtr::new(ptr::from_ref(to).cast_mut()),
        }
    }

    /// The target, `None` when the link is empty.
    #[inline]
    pub fn get(&self) -> Option<&'static T> {
        self.read(Access::Load)
    }

    /// Points the link at `to` (`None` empties it).
    #[inline]
    pub fn set(&self, to: Option<&'static T>) {
        self.ptr.store(Self::word(to), Ordering::Release);
    }

    /// Points the link at `to`, returning the target it had: one atomic swap (`xchg`).
    #[inline]
    pub fn replace(&self, to: Option<&'static T>) -> Option<&'static T> {
        self.read(Access::Swap(to))
    }

    /// Points an empty link at `to`: one compare-and-exchange from null, so of several CPUs
    /// installing their own target at once exactly one does (the C's "allocate on first use",
    /// `pfrke_counters`); `Err(to)` gives the caller's target back when the link had one
    /// (read it with [`SyncLink::get`]). `Release` on success, as [`SyncLink::set`].
    #[inline]
    pub fn set_if_none(&self, to: &'static T) -> Result<(), &'static T> {
        self.ptr
            .compare_exchange(
                ptr::null_mut(),
                Self::word(Some(to)),
                Ordering::Release,
                Ordering::Relaxed,
            )
            .map(|_| ())
            .map_err(|_| to)
    }

    /// The pointer word of `to` (null for `None`).
    #[inline]
    fn word(to: Option<&'static T>) -> *mut T {
        to.map_or(ptr::null_mut(), |r| ptr::from_ref(r).cast_mut())
    }

    /// The target the link has (`Access::Load`), or had before it was swapped to another
    /// (`Access::Swap`: one atomic exchange), as a reference.
    #[inline]
    fn read(&self, access: Access<T>) -> Option<&'static T> {
        let p = match access {
            Access::Load => self.ptr.load(Ordering::Acquire),
            Access::Swap(to) => self.ptr.swap(Self::word(to), Ordering::AcqRel),
        };
        if p.is_null() {
            return None;
        }
        // SAFETY: `p` is a value of `self.ptr` (the load's, or the swap's previous one), and
        // by the type's invariant every value it holds is null or the address of a
        // `&'static T` that `set`, `replace` or `to` was given, the only writers, each from a
        // reference: it is aligned, points to a `T` valid for the whole run of the kernel,
        // and the shared reference made here is exactly the one that was handed in, so it
        // aliases only shared references. `T: Sync` (this impl's bound), so handing that
        // reference to whichever thread shares the link is sound, although the link's own
        // `Send`/`Sync` did not ask it. The `Acquire` half of the load or the swap pairs
        // with the `Release` half of the store or swap that wrote `p`, so the `T` as it was
        // built before it was linked is visible here.
        Some(unsafe { &*p })
    }
}

/// What [`SyncLink`]'s reader does to the word: read it, or exchange it for a new target.
enum Access<T: 'static> {
    /// A load.
    Load,
    /// A swap to this target (`None` empties the link).
    Swap(Option<&'static T>),
}

// A reference is `Copy` whatever `T` is, so the choice is too (a derive would ask `T: Copy`).
impl<T: 'static> Clone for Access<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: 'static> Copy for Access<T> {}

impl<T: 'static> Default for SyncLink<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: 'static> core::fmt::Debug for SyncLink<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SyncLink({:p})", self.ptr.load(Ordering::Relaxed))
    }
}

/// An address kept as a word (`struct filedesc *ps_fd` while the descriptors are `bsd`'s): LZ's
/// `Cell<*const T>` with its `get()`/`set()`, made `Send` and `Sync` by being an atomic, not by
/// a premise. Nothing here follows the pointer: whoever dereferences what `get` returns does
/// it in its own `unsafe` block with its own argument, as LZ's sites do today.
#[repr(transparent)]
pub struct PtrWord<T>(AtomicPtr<T>);

impl<T> PtrWord<T> {
    /// `NULL`.
    pub const fn new() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    /// The address (relaxed: the word is written and read under the lock its owner names).
    #[inline]
    pub fn get(&self) -> *const T {
        self.0.load(Ordering::Relaxed).cast_const()
    }

    /// The address, for a member the C declares non-`const` (`ps_uvpaths`).
    #[inline]
    pub fn get_mut(&self) -> *mut T {
        self.0.load(Ordering::Relaxed)
    }

    /// Stores `p`.
    #[inline]
    pub fn set(&self, p: *const T) {
        self.0.store(p.cast_mut(), Ordering::Relaxed);
    }

    /// Stores `p`, returning the address it replaces.
    #[inline]
    pub fn replace(&self, p: *const T) -> *const T {
        self.0.swap(p.cast_mut(), Ordering::Relaxed).cast_const()
    }
}

impl<T> Default for PtrWord<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> core::fmt::Debug for PtrWord<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PtrWord({:p})", self.0.load(Ordering::Relaxed))
    }
}

/// The `static` mutex whose holders write the slots of a [`Tagged`] type and borrow the items
/// those slots lend ([`TaggedLink`]): its owner word, named in a `const` context only
/// ([`StaticMutex::of`] of a `&'static Mutexed`), so every slot of the type checks one lock.
#[derive(Clone, Copy)]
pub struct StaticMutex(&'static AtomicUsize);

impl StaticMutex {
    /// The mutex `m`, a `static`.
    pub const fn of<U>(m: &'static Mutexed<U>) -> Self {
        Self(m.owner_word())
    }

    /// Its identity, as its guards report it.
    #[inline]
    fn id(self) -> LockId {
        LockId::of_mutex(self.0)
    }
}

/// What a [`TaggedLink`] owns, of either kind: an item of its type's one pool ([`Pooled`],
/// one owner, its pool checked at [`TaggedLink::set_a`]/[`TaggedLink::set_b`]) whose slots
/// are written under, and lend it under, the one mutex [`Tagged::LOCK`].
///
/// The item is held through the box's crate-private raw form, never [`PoolBox::park`]: a
/// reference [`TaggedLink::get_a`] lends may be `'static` (a leaked route, a leaked guard),
/// and [`PoolBox::unpark`] answers only for an item `park` marked, which a link's never is,
/// so no safe code can make a box of a linked item, even of a type that is also
/// [`crate::mem::pool::Parkable`]:
///
/// ```compile_fail
/// use hal::ds::link::{StaticMutex, Tagged};
/// use hal::sync::mutex::Mutexed;
/// use hal::mem::pool::{BoxPool, PoolBox, Pooled};
/// struct Rec(u64);
/// static RECS: BoxPool<Rec> = BoxPool::new();
/// static MTX: Mutexed<()> = Mutexed::new(0, ());
/// impl Pooled for Rec {
///     const POOL: &'static BoxPool<Rec> = &RECS;
/// }
/// impl Tagged for Rec {
///     const LOCK: StaticMutex = StaticMutex::of(&MTX);
/// }
/// // A record lent for ever cannot be unparked: a tagged type need not be `Parkable`.
/// fn free(lent: &'static Rec) -> Option<PoolBox<Rec>> {
///     PoolBox::unpark(lent)
/// }
/// fn main() {}
/// ```
///
/// The same type without the `unpark` compiles, as either kind of a link:
///
/// ```
/// use hal::ds::link::{StaticMutex, Tagged, TaggedLink};
/// use hal::sync::mutex::Mutexed;
/// use hal::mem::pool::{BoxPool, Pooled};
/// struct Rec(u64);
/// struct Other(u64);
/// static RECS: BoxPool<Rec> = BoxPool::new();
/// static OTHERS: BoxPool<Other> = BoxPool::new();
/// static MTX: Mutexed<()> = Mutexed::new(0, ());
/// static OTHER_MTX: Mutexed<()> = Mutexed::new(0, ());
/// impl Pooled for Rec {
///     const POOL: &'static BoxPool<Rec> = &RECS;
/// }
/// impl Tagged for Rec {
///     const LOCK: StaticMutex = StaticMutex::of(&MTX);
/// }
/// impl Pooled for Other {
///     const POOL: &'static BoxPool<Other> = &OTHERS;
/// }
/// impl Tagged for Other {
///     const LOCK: StaticMutex = StaticMutex::of(&OTHER_MTX);
/// }
/// static LINK: TaggedLink<Rec, Other> = TaggedLink::new();
/// fn main() {
///     assert!(!LINK.is_set());
/// }
/// ```
pub trait Tagged: Pooled + Sync {
    /// The mutex of every slot of the type (`arp_mtx` for `struct llinfo_arp`, `nd6_mtx` for
    /// `struct llinfo_nd6`): a `const`, so it cannot differ from one slot or one call to the
    /// next.
    const LOCK: StaticMutex;
}

/// The tag of a [`TaggedLink`]'s word that owns an item of its first kind (`A`): bit 0.
const TAG_A: usize = 0b01;
/// The tag of a word that owns an item of its second kind (`B`): bit 1.
const TAG_B: usize = 0b10;
/// Both tag bits: clear in an empty word.
const TAGS: usize = TAG_A | TAG_B;

/// One of the two kinds of a [`TaggedLink<A, B>`]: the tag a word of that kind carries and
/// the type of its item, named together by one impl, so no operation pairs a tag with the
/// other kind's type (the type's invariant rests on that pairing).
trait Kind<A: Tagged, B: Tagged> {
    /// The word's tag for this kind.
    const TAG: usize;
    /// The item this kind owns.
    type Item: Tagged;
}

/// The first kind, `A` (`TAG_A`).
struct KindA;

/// The second kind, `B` (`TAG_B`).
struct KindB;

impl<A: Tagged, B: Tagged> Kind<A, B> for KindA {
    const TAG: usize = TAG_A;
    type Item = A;
}

impl<A: Tagged, B: Tagged> Kind<A, B> for KindB {
    const TAG: usize = TAG_B;
    type Item = B;
}

/// One word shared by two owners, as the C's `rt->rt_llinfo` is shared by ARP's `struct
/// llinfo_arp` (`A`) and ND's `struct llinfo_nd6` (`B`): tagged `01`, it owns an item of the
/// pool of `A`, lent to the holders of `A`'s [`Tagged::LOCK`]; tagged `10`, an item of the pool
/// of `B`, lent to the holders of `B`'s; each kind's box is given back only to its own lock's
/// whole guard ([`TaggedLink::take_a`], [`TaggedLink::take_b`]).
///
/// Invariant: the word is null or, tagged `K::TAG`
/// for a kind `K` (exactly one tag bit set), the pointer `PoolBox::into_raw` gave for a box
/// of `K::Item::POOL` (checked at the set), whose one owner this link is: the item stays out
/// of its pool, in place (pinned), its value alive and never given mutably, until the one
/// `PoolBox::from_raw` of the take of that kind or of the drop takes the box back. A tagged
/// word is stored only from null (so the kinds exclude each other: a set of one kind over a
/// word of the other fails its exchange) and cleared only by those two, the take under
/// `K::Item::LOCK` held whole and borrowed mutably, the drop through `&mut self`.
pub struct TaggedLink<A: Tagged, B: Tagged> {
    word: AtomicPtr<u8>,
    /// The link owns a box of one kind or the other: `Send` and `Sync` as both boxes are.
    _owns: PhantomData<(PoolBox<A>, PoolBox<B>)>,
}

impl<A: Tagged, B: Tagged> TaggedLink<A, B> {
    /// The address the link at `at + off` names, its tag cleared, 0 for
    /// none ([`TaggedLink::addr`]): a debugger's read by address
    /// (`hal::mem::peek`).
    pub fn peek(p: &Peek<'_>, at: usize, off: usize) -> Result<usize, Faulted> {
        p.usize(at.wrapping_add(off), offset_of!(Self, word))
            .map(|w| w & !TAGS)
    }

    /// An empty word (`NULL`).
    pub const fn new() -> Self {
        const {
            assert!(
                align_of::<A>() >= 4 && align_of::<B>() >= 4,
                "a tagged link's items leave bits 0 and 1 of their address free"
            );
        }
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            _owns: PhantomData,
        }
    }

    /// Whether the word names anything, of either owner (a snapshot: the C's unlocked
    /// `rt->rt_llinfo == NULL` tests).
    #[inline]
    pub fn is_set(&self) -> bool {
        !self.word.load(Ordering::Relaxed).is_null()
    }

    /// The address the word names, its tag cleared, 0 when empty: for what prints it (ddb's
    /// `llinfo=`), never followed.
    #[inline]
    pub fn addr(&self) -> usize {
        self.word.load(Ordering::Relaxed).addr() & !TAGS
    }

    /// Whether the word owns an item of either kind (a snapshot; for a count that must not
    /// include the record's own references, `rt_refcnt`'s).
    #[inline]
    pub fn is_typed(&self) -> bool {
        self.word.load(Ordering::Relaxed).addr() & TAGS != 0
    }

    /// Whether the word owns an `A` (a snapshot).
    #[inline]
    pub fn is_a(&self) -> bool {
        self.word.load(Ordering::Relaxed).addr() & TAGS == TAG_A
    }

    /// Whether the word owns a `B` (a snapshot).
    #[inline]
    pub fn is_b(&self) -> bool {
        self.word.load(Ordering::Relaxed).addr() & TAGS == TAG_B
    }

    /// The `A`, for the holder of `w`, a witness of `A`'s lock (whole, or its part 0); `None`
    /// when the word owns none (empty, or a `B`). Another lock's witness, or
    /// another part, is `panic(9)`. The reference borrows the witness and the link, so it ends
    /// before the lock is released, before [`TaggedLink::take_a`] (which needs the whole
    /// witness mutably) can run, and before the link's drop.
    #[inline]
    pub fn get_a<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> Option<&'a A> {
        self.get_k::<KindA, W>(w)
    }

    /// The `B`, for the holder of a witness of `B`'s lock: [`TaggedLink::get_a`]'s twin.
    #[inline]
    pub fn get_b<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> Option<&'a B> {
        self.get_k::<KindB, W>(w)
    }

    /// Gives the `A` box `b` to the word, for the holder of `w` (as [`TaggedLink::get_a`]'s):
    /// the box given up and the word tagged, when the word is empty; `Err(b)` (the box back,
    /// nothing changed) when it names anything (the C's "we lost the race" of `arp_rtrequest`,
    /// or the other owner's record). `panic(9)` for an item of another pool than `A::POOL`.
    pub fn set_a<W: Witness + ?Sized>(&self, w: &W, b: PoolBox<A>) -> Result<(), PoolBox<A>> {
        self.set_k::<KindA, W>(w, b)
    }

    /// Gives the `B` box `b` to the word: [`TaggedLink::set_a`]'s twin, under `B`'s lock.
    pub fn set_b<W: Witness + ?Sized>(&self, w: &W, b: PoolBox<B>) -> Result<(), PoolBox<B>> {
        self.set_k::<KindB, W>(w, b)
    }

    /// The `A` back as its box, emptying the word, for the holder of `w`, the whole exclusive
    /// witness of `A`'s lock borrowed mutably (so no reference [`TaggedLink::get_a`] lent is
    /// alive); `None` when the word owns no `A` (a `B` stays where it is).
    pub fn take_a<W: Exclusive + ?Sized>(&self, w: &mut W) -> Option<PoolBox<A>> {
        self.take_k::<KindA, W>(w)
    }

    /// The `B` back as its box: [`TaggedLink::take_a`]'s twin, under `B`'s lock.
    pub fn take_b<W: Exclusive + ?Sized>(&self, w: &mut W) -> Option<PoolBox<B>> {
        self.take_k::<KindB, W>(w)
    }

    /// The `B` the word owns moved to the head of `list`, a list of `B`s of `B`'s lock it is
    /// on (`TAILQ_REMOVE` then `TAILQ_INSERT_HEAD`: `nd6_resolve`'s "less likely to be a
    /// target of forced garbage collection"), for the holder of `w`, the whole exclusive
    /// witness of that lock borrowed mutably; `false`, nothing changed, when the word owns no
    /// `B`. One call, because the item a link lends borrows the witness its list's change
    /// needs mutably; no reference to the item outlives the call. `panic(9)` (from the list,
    /// before anything changes) when the item is not on a list of that lock.
    pub fn move_b_to_head<L, W>(&self, w: &mut W, list: &PinList<L>) -> bool
    where
        L: PinAdapter<Elem = B>,
        W: Divisible + ?Sized,
    {
        // The item stays this word's for the whole call: `w` is `B`'s lock held whole (checked
        // by `owned`) and borrowed mutably here, so no `take_b` can run, and the list's two
        // changes touch only links.
        let Some(e) = self.owned::<KindB, W>(w, true) else {
            return false;
        };
        list.remove(w, e.get_ref());
        list.insert_head(w, e);
        true
    }

    /// The item of kind `K`, for a witness of its lock (whole or its part 0).
    #[inline]
    fn get_k<'a, K: Kind<A, B>, W: Witness + ?Sized>(&'a self, w: &'a W) -> Option<&'a K::Item> {
        self.owned::<K, W>(w, false).map(Pin::get_ref)
    }

    /// The set of kind `K`: the box given up to an empty word, tagged `K::TAG`.
    fn set_k<K: Kind<A, B>, W: Witness + ?Sized>(
        &self,
        w: &W,
        b: PoolBox<K::Item>,
    ) -> Result<(), PoolBox<K::Item>> {
        check::<K::Item, W>(w, false);
        if !ptr::eq(PoolBox::pool(&b), <K::Item as Pooled>::POOL) {
            hal_panic(format_args!("TaggedLink::set: an item of another pool"));
        }
        if self.is_set() {
            return Err(b);
        }
        let (p, _) = PoolBox::into_raw(b);
        let tagged = p.as_ptr().cast::<u8>().map_addr(|a| a | K::TAG);
        // Release: the item as it was built before it was linked is seen by the readers that
        // load the word (`Acquire`).
        match self.word.compare_exchange(
            ptr::null_mut(),
            tagged,
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            Ok(_) => Ok(()),
            // The other kind's owner (under its own lock) stored meanwhile.
            Err(_) => Err(reclaimed(p)),
        }
    }

    /// The take of kind `K`: the box back from a word tagged `K::TAG`, for its lock's whole
    /// witness borrowed mutably.
    fn take_k<K: Kind<A, B>, W: Exclusive + ?Sized>(&self, w: &mut W) -> Option<PoolBox<K::Item>> {
        check::<K::Item, W>(w, true);
        let cur = self.word.load(Ordering::Relaxed);
        let p = tagged::<K::Item>(cur, K::TAG)?;
        // A word of this kind is cleared only by this call (under this kind's lock, held here
        // whole) and the drop; the other kind's set never replaces it (it stores only from
        // null): the exchange cannot fail but on a broken invariant.
        if self
            .word
            .compare_exchange(cur, ptr::null_mut(), Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            hal_panic(format_args!("TaggedLink::take: a tagged word changed"));
        }
        Some(reclaimed(p))
    }

    /// The item of kind `K` this link's word owns, pinned, for the holder of `w`, a witness
    /// of `K::Item`'s lock checked here (whole when `whole`, else whole or its part 0;
    /// `panic(9)` for another lock's or part's); `None` when the word owns no item of that
    /// kind. The check and the decode are here, so the one premise left to the two callers is
    /// that they keep `w` for all of `'a`: a get's answer borrows it (`&'a W`), and
    /// [`TaggedLink::move_b_to_head`] holds it whole by `&mut` for the reference's whole
    /// (local) life, running only the list's link changes.
    fn owned<'a, K: Kind<A, B>, W: Witness + ?Sized>(
        &'a self,
        w: &W,
        whole: bool,
    ) -> Option<Pin<&'a K::Item>> {
        check::<K::Item, W>(w, whole);
        // `Acquire`: pairs with the set's `Release` exchange, so the value is seen whole.
        let p = tagged::<K::Item>(self.word.load(Ordering::Acquire), K::TAG)?;
        // SAFETY: `p` was just decoded from this link's word with `K::TAG`, and `K::Item` is
        // that tag's item (`Kind`'s impl names both; the set of a kind stores only a box of its
        // item under its tag, from an empty word): the pointer `PoolBox::into_raw` gave for a
        // box of `K::Item::POOL`, an initialised value out of its pool, never given mutably
        // while the word owns it (the box is given up; `from_raw` makes it again only in
        // `reclaimed`). `'a` is no longer than the borrow of this link (`&'a self`), and the
        // caller holds `w`, checked above to be a witness of `K::Item::LOCK` (whole, or its
        // part 0), for all of `'a` (the one premise, kept by both callers as their doc says).
        // The word lets the item go only in a take of its kind, which needs that lock's whole
        // exclusive witness borrowed mutably (no other guard of a mutex can exist while one
        // lives, a part's whole guard is borrowed mutably by its split, a leaked guard is
        // never released, and `move_b_to_head` runs no take while it holds the witness), or in
        // the drop, which needs this link by `&mut`, excluded by the `&'a self` borrow (a
        // leaked link is never dropped): neither can run while the reference lives, so the item
        // is not given back, freed or reached through a `&mut` meanwhile (other holders write
        // it only through its interior mutability, which a shared reference allows). No safe
        // code can make a box of it otherwise: `PoolBox::unpark` answers only an item `park`
        // marked, and this item's mark (if its type has one) is never set. `Pin`'s contract:
        // the value is not moved, nor its memory invalidated or reused, before its drop runs:
        // it lives in its pool item from `BoxPool::get`'s write until the drop of the box that
        // owns the item drops it in place, and the raw form the word keeps hands the same
        // item, unmoved, back as that box (`PoolBox::as_pin`'s argument, which covers every
        // owner of the raw form: a box gives nothing that moves the value out of its item).
        Some(unsafe { Pin::new_unchecked(p.as_ref()) })
    }
}

impl<A: Tagged, B: Tagged> Default for TaggedLink<A, B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Tagged, B: Tagged> Drop for TaggedLink<A, B> {
    fn drop(&mut self) {
        // `&mut self`: no reference a get lent is alive. The item goes back with its box, by
        // the kind its tag names.
        let w = core::mem::replace(self.word.get_mut(), ptr::null_mut());
        if let Some(p) = tagged::<A>(w, TAG_A) {
            drop(reclaimed(p));
        } else if let Some(p) = tagged::<B>(w, TAG_B) {
            drop(reclaimed(p));
        }
    }
}

impl<A: Tagged, B: Tagged> core::fmt::Debug for TaggedLink<A, B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "TaggedLink({:#x})",
            self.word.load(Ordering::Relaxed).addr()
        )
    }
}

/// `panic(9)` unless `w` is a witness of `T::LOCK`, whole (`whole`) or whole or its part 0.
#[inline]
fn check<T: Tagged, W: Witness + ?Sized>(w: &W, whole: bool) {
    if w.lock_id() != T::LOCK.id() {
        hal_panic(format_args!("TaggedLink: a witness of another lock"));
    }
    match w.part() {
        None => {}
        Some(0) if !whole => {}
        Some(p) => hal_panic(format_args!("TaggedLink: a witness of part {p}")),
    }
}

/// The item a word's value `w` owns when its tag is `tag` (`T` being that tag's kind's item,
/// as every caller pairs them: `Kind`'s impls, the drop's two arms), `None` for a word of the
/// other kind or an empty one.
#[inline]
fn tagged<T: Tagged>(w: *mut u8, tag: usize) -> Option<NonNull<T>> {
    if w.addr() & TAGS != tag {
        return None;
    }
    NonNull::new(w.map_addr(|a| a & !TAGS).cast::<T>())
}

/// The box of the item at `p`, which its caller has just taken out of a link's word (a take,
/// the drop) or never stored (a set's failed exchange): the one `from_raw` of its
/// `into_raw`.
fn reclaimed<T: Tagged>(p: NonNull<T>) -> PoolBox<T> {
    // SAFETY: `PoolBox::from_raw`'s contract. `p` is the pointer `PoolBox::into_raw` gave in a
    // set for a box of `T::POOL` (checked there before the box was given up), with the item's
    // whole provenance: the set of a kind stores the pointer of a box of that kind's item
    // under that kind's tag, and the caller decoded the word with the same pairing (`Kind`'s
    // impl names the tag and the type together; the drop's arms pair `TAG_A` with `A` and
    // `TAG_B` with `B`), so the item is a `T` of `T::POOL`. Its caller owns that raw form
    // alone: a set never stored it (the exchange failed), or a take (under `T::LOCK` held
    // whole) or the drop has just cleared the one tagged word that named it, and a tagged
    // word is cleared only there, once (the type's invariant: the other kind's set stores
    // only from null), so no other `from_raw` of it happens. The item was never put back (only a box's drop does that, and the box was
    // given up), and it still holds an initialised `T`: the pool and its backend do not
    // touch a granted item (`RawPool`'s contract, `sys/hal/mem/trust.rs`), and while the word
    // owned it the value was reached only through the shared references `owned` made, so it
    // was written, if at all, only through `T`'s own interior mutability (its atomics and
    // mutexes), which keeps it a valid `T`; no `&mut T` of it was ever made. No reference made
    // while the pointer was kept is alive or used after this, but those the contract's one
    // exception admits: the references a get lent borrow the witness that a take needs whole
    // and mutably, or the link that the drop has by `&mut`; `move_b_to_head`'s ends with that
    // call; a set's pointer was never lent. The exception is a `hal::ds::pinlist` list the item is
    // linked on: it keeps its own pointer (the `Pin<&T>` its insert took, made from `owned`'s
    // or from the box before the set) and lends shared references from it under that list's
    // lock (`first`, `last`, `iter`), which may be another lock than `T::LOCK`, so they may
    // outlive this call. `from_raw`'s contract admits exactly these: `T` is then a pinned
    // list's element type, whose adapter only `pin_adapter!` writes (the seal, hal-check's
    // rule 5), which refuses an `Unpin` element at compile time, and no `impl Unpin` defeats
    // that refusal in `kernel` or `abi` (hal-check's rule 6; `hal` writes none for an element
    // type): pinlist's I1.
    unsafe { PoolBox::from_raw(p, T::POOL) }
}

/// The capability to be lent a proof of the net lock with no witness of it
/// ([`SaToken::lend_net`]): one per kernel, taken by `bsd`'s boot before any code of the kernel
/// or ABI crates runs (`hal_bridges_first`), for its adapters, which hold the
/// net lock C-style. (Until N8.7 it also let `bsd` publish the storage of an interface
/// address.)
pub struct SaToken {
    /// Not constructible outside this module.
    _private: (),
}

impl SaToken {
    /// The token, to its first taker only; `None` afterwards.
    pub fn take() -> Option<&'static SaToken> {
        if SA_TOKEN_TAKEN.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(&SA_TOKEN)
        }
    }

    /// A proof that the net lock is held, lent for the life of the guard returned
    /// ([`NetLend`], its proof [`NetLend::net`]), for the token holder's calls into the kernel
    /// under a holding that no witness exists of (`bsd`'s detached `NET_LOCK()` and
    /// `NET_LOCK_SHARED()`, or a kernel witness further up the stack): the C's
    /// `NET_ASSERT_LOCKED()` made exact (`hal::sync::netlock::lend_held`). With the lock written by
    /// the running process the proof is of that holding, which cannot be let go while the
    /// guard lives; with the lock read (by whoever: `rw_status` cannot say) it is of a read
    /// share the guard joins and releases. `None` when neither holds. Kernel code holds a
    /// witness and takes [`NetHeld::of`] instead, or [`crate::sync::netlock::lend_detached`].
    pub fn lend_net(&self) -> Option<NetLend> {
        crate::sync::netlock::lend_held()
    }
}

/// A copy of the socket address an [`SaWords`] holds ([`SaWords::read`]): its `sa_len`
/// bytes, cut at the size of the image, and its two header bytes whatever `sa_len` says
/// (the C reads `sa_family` of every address it walks).
#[derive(Clone, Copy)]
pub struct SaBytes {
    /// How many bytes of `buf` are the address (`min(sa_len, storage)`).
    len: u8,
    /// The bytes read; at least the two of the header.
    buf: [u8; SA_READ_MAX],
}

impl SaBytes {
    /// `sa_family`.
    #[inline]
    pub fn family(&self) -> u8 {
        self.buf[1]
    }

    /// The address's bytes: `sa_len` of them, or as many as its storage holds.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

impl core::ops::Deref for SaBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl core::fmt::Debug for SaBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SaBytes({:?})", self.as_bytes())
    }
}

/// How many 64-bit words an [`SaWords`] holds: [`SA_READ_MAX`] bytes.
pub const SA_WORDS: usize = SA_READ_MAX / 8;

/// The storage of a socket address the kernel owns (`struct in_ifaddr`'s `ia_addr`,
/// `ia_dstaddr`, `ia_sockmask`; `struct in_multi`'s `inm_sin`): the image's bytes, in their
/// memory order, as atomic words, so the record that holds it is `Sync` and reads it with no
/// link ([`SaWords::read`]). Every access is
/// an atomic load or store of a word, `Relaxed` (the C's plain loads and stores: the net lock
/// orders its writers and its readers); a reader racing a writer may see a mix of two images
/// word by word, never a torn word, as the C's readers that skip the lock may. All zero is
/// an empty image.
#[repr(C, align(8))]
pub struct SaWords([AtomicU64; SA_WORDS]);

impl SaWords {
    /// An image of zeros.
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; SA_WORDS])
    }

    /// The image of a `T` (its first `size_of::<T>()` bytes), word by word.
    #[inline]
    pub fn get<T: AbiPod>(&self) -> T {
        const {
            assert!(
                size_of::<T>() <= SA_READ_MAX,
                "SaWords::get: an image longer than the storage"
            );
        }
        let b = self.bytes(size_of::<T>());
        match pod_from_bytes(&b[..size_of::<T>()]) {
            Some(v) => v,
            None => hal_panic(format_args!("SaWords::get: a short image")),
        }
    }

    /// Stores `v`'s image (its first `size_of::<T>()` bytes; the words past it are zeroed),
    /// word by word. The C's writers hold the net lock exclusively (`in_ifinit`).
    #[inline]
    pub fn set<T: AbiPod>(&self, v: &T) {
        const {
            assert!(
                size_of::<T>() <= SA_READ_MAX,
                "SaWords::set: an image longer than the storage"
            );
        }
        let mut b = [0u8; SA_READ_MAX];
        let _ = pod_to_bytes(v, &mut b[..size_of::<T>()]);
        for (w, c) in self.0.iter().zip(b.as_chunks::<8>().0) {
            w.store(u64::from_ne_bytes(*c), Ordering::Relaxed);
        }
    }

    /// A copy of the socket address the words hold: its `sa_len` bytes cut at `cap`, the size of
    /// the image stored (`size_of` of the family's `sockaddr`, taken between 2 and
    /// [`SA_READ_MAX`]), and its two header bytes whatever `sa_len` says. Atomic loads only: a
    /// copy racing a store may mix two images word by word (the type's docs), never read past
    /// the storage.
    #[inline]
    pub fn read(&self, cap: usize) -> SaBytes {
        let cap = cap.clamp(2, SA_READ_MAX);
        let buf = self.bytes(cap);
        let len = usize::from(buf[0]).min(cap);
        // `len <= cap <= SA_READ_MAX`: it fits a `u8`.
        SaBytes {
            len: len as u8,
            buf,
        }
    }

    /// The word `i` (`i < SA_WORDS`), in memory order: a reader of one member (the
    /// address of a `sockaddr_in`, its bytes 4 to 8) loads its word alone.
    #[inline]
    pub fn word(&self, i: usize) -> [u8; 8] {
        self.0[i].load(Ordering::Relaxed).to_ne_bytes()
    }

    /// The first `n` bytes (rounded up to words) of the image, the rest of the buffer zero.
    #[inline]
    fn bytes(&self, n: usize) -> [u8; SA_READ_MAX] {
        let mut b = [0u8; SA_READ_MAX];
        for (c, w) in b
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(&self.0)
            .take(n.div_ceil(8))
        {
            *c = w.load(Ordering::Relaxed).to_ne_bytes();
        }
        b
    }
}

impl Default for SaWords {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for SaWords {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SaWords({:?})", &self.bytes(SA_READ_MAX)[..])
    }
}

/// The one [`SaToken`].
static SA_TOKEN: SaToken = SaToken { _private: () };

/// Whether [`SA_TOKEN`] was taken.
static SA_TOKEN_TAKEN: AtomicBool = AtomicBool::new(false);
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::thread;

    use super::*;
    use crate::mem::pool::Parkable;
    use crate::sync::rwlock::Divisible;

    static A: u32 = 7;
    static B: u32 = 9;

    /// A record a [`TaggedLink`] owns: a parkable item of its own pool, under its own
    /// mutex (the shape of ARP's `struct llinfo_arp` under `arp_mtx`).
    struct Rec {
        v: u64,
        mark: crate::mem::pool::ParkWord,
    }

    static RECS: crate::mem::pool::BoxPool<Rec> = crate::mem::pool::BoxPool::new();
    /// A second pool of the same type: its items are not `Rec::POOL`'s.
    static STRAY_RECS: crate::mem::pool::BoxPool<Rec> = crate::mem::pool::BoxPool::new();
    static REC_MTX: Mutexed<()> = Mutexed::new(0, ());
    static OTHER_MTX: Mutexed<()> = Mutexed::new(0, ());

    impl crate::mem::pool::Pooled for Rec {
        const POOL: &'static crate::mem::pool::BoxPool<Rec> = &RECS;
    }

    impl Parkable for Rec {
        fn park_word(&self) -> &crate::mem::pool::ParkWord {
            &self.mark
        }
    }

    impl Tagged for Rec {
        const LOCK: StaticMutex = StaticMutex::of(&REC_MTX);
    }

    /// The second kind: a record of another pool under another mutex (the shape of ND's
    /// `struct llinfo_nd6` under `nd6_mtx`), linkable on a pinned list of its mutex.
    struct Nd {
        v: u64,
        list: crate::ds::pinlist::PinEntry<Nd>,
    }

    static NDS: crate::mem::pool::BoxPool<Nd> = crate::mem::pool::BoxPool::new();
    static ND_MTX: Mutexed<()> = Mutexed::new(0, ());

    impl crate::mem::pool::Pooled for Nd {
        const POOL: &'static crate::mem::pool::BoxPool<Nd> = &NDS;
    }

    impl Tagged for Nd {
        const LOCK: StaticMutex = StaticMutex::of(&ND_MTX);
    }

    crate::pin_adapter!(
        /// The test list of `Nd`s.
        NdList: Nd, list
    );

    /// The word of both kinds the tests use.
    type Link2 = TaggedLink<Rec, Nd>;

    fn rec(v: u64) -> PoolBox<Rec> {
        crate::testutil::install();
        let _ = RECS.init(0, crate::mem::pool::PR_WAITOK, "taggedpl");
        RECS.get(crate::mem::pool::PR_WAITOK, || Rec {
            v,
            mark: crate::mem::pool::ParkWord::new(),
        })
        .expect("an item")
    }

    fn nd(v: u64) -> PoolBox<Nd> {
        crate::testutil::install();
        let _ = NDS.init(0, crate::mem::pool::PR_WAITOK, "taggednd");
        NDS.get(crate::mem::pool::PR_WAITOK, || Nd {
            v,
            list: crate::ds::pinlist::PinEntry::new(),
        })
        .expect("an item")
    }

    #[test]
    fn a_tagged_link_owns_its_record_lends_it_under_its_mutex_and_gives_it_back() {
        let l = Link2::new();
        let b = rec(5);
        let addr = PoolBox::as_ptr(&b).addr();
        let mut g = REC_MTX.lock();
        assert!(l.get_a(&g).is_none(), "empty");
        assert!(l.set_a(&g, b).is_ok());
        assert!(l.is_set() && l.is_typed() && l.is_a() && !l.is_b());
        assert_eq!(l.addr(), addr, "the record's address, its tag cleared");
        assert_eq!(l.get_a(&g).map(|r| r.v), Some(5));
        // A second record: refused, given back.
        let again = l.set_a(&g, rec(6)).expect_err("the word is taken");
        assert_eq!(again.v, 6);
        drop(again);
        // Part 0 of a split guard lends it too, beside the other parts.
        {
            let [p0, _p1] = g.split::<2>();
            assert_eq!(l.get_a(&p0).map(|r| r.v), Some(5));
        }
        let back = l.take_a(&mut g).expect("the record");
        assert_eq!(back.v, 5);
        assert!(!l.is_set() && l.take_a(&mut g).is_none(), "taken once");
        drop(g);
        // The box is back whole: it may be given to a word again.
        let g = REC_MTX.lock();
        assert!(l.set_a(&g, back).is_ok(), "linked again");
        assert!(l.get_a(&g).is_some());
    }

    #[test]
    fn the_second_kind_is_owned_and_lent_under_its_own_mutex() {
        let l = Link2::new();
        let b = nd(8);
        let addr = PoolBox::as_ptr(&b).addr();
        let mut g = ND_MTX.lock();
        assert!(l.set_b(&g, b).is_ok());
        assert!(l.is_typed() && l.is_b() && !l.is_a());
        assert_eq!(l.addr(), addr, "the record's address, its tag cleared");
        assert_eq!(l.get_b(&g).map(|r| r.v), Some(8));
        let back = l.take_b(&mut g).expect("the record");
        assert_eq!(back.v, 8);
        assert!(!l.is_set() && !l.is_typed());
    }

    /// Refusal 1: a word of one kind refuses a set of the other (the kinds exclude each other
    /// through the exchange from null), and the record of the first kind stays lent.
    #[test]
    fn a_kind_set_over_the_other_is_refused() {
        let l = Link2::new();
        {
            let g = REC_MTX.lock();
            assert!(l.set_a(&g, rec(1)).is_ok());
        }
        {
            let g = ND_MTX.lock();
            let refused = l.set_b(&g, nd(2)).expect_err("the word owns an A");
            assert_eq!(refused.v, 2);
            assert!(l.get_b(&g).is_none(), "an A is no B");
        }
        assert_eq!(l.get_a(&REC_MTX.lock()).map(|r| r.v), Some(1));
        let mut g = REC_MTX.lock();
        drop(l.take_a(&mut g));
        drop(g);
        // And the other way round.
        {
            let g = ND_MTX.lock();
            assert!(l.set_b(&g, nd(3)).is_ok());
        }
        let refused = l
            .set_a(&REC_MTX.lock(), rec(4))
            .expect_err("the word owns a B");
        assert_eq!(refused.v, 4);
        assert_eq!(l.get_b(&ND_MTX.lock()).map(|r| r.v), Some(3));
    }

    /// Refusal 2: a take of one kind on a word of the other finds nothing and leaves the
    /// record where it is.
    #[test]
    fn a_take_of_one_kind_leaves_the_other() {
        let l = Link2::new();
        {
            let g = ND_MTX.lock();
            assert!(l.set_b(&g, nd(5)).is_ok());
        }
        assert!(l.take_a(&mut REC_MTX.lock()).is_none(), "a B is no A");
        assert!(l.is_b());
        assert_eq!(l.get_b(&ND_MTX.lock()).map(|r| r.v), Some(5));
        let mut g = ND_MTX.lock();
        let b = l.take_b(&mut g).expect("the B, to its own lock");
        assert_eq!(b.v, 5);
        assert!(l.take_b(&mut g).is_none() && !l.is_set());
    }

    /// A list of `Nd`s bound to the A's mutex: its own checks pass under that mutex's witness,
    /// so a move through it is refused by the link's check alone.
    static ND_LIST_OF_REC: crate::ds::pinlist::PinList<NdList> = crate::ds::pinlist::PinList::new();

    /// Refusal 3: another lock's witness opens neither kind: a get, a set or a take of a kind
    /// with the other kind's mutex (or any other) is `panic(9)`, and so is a part other than 0.
    #[test]
    fn another_lock_s_witness_opens_neither_kind() {
        let l = Link2::new();
        // The B is linked, behind another, on a list of the A's mutex before the word owns it.
        let (b, other) = (nd(6), nd(60));
        {
            let mut g = REC_MTX.lock();
            ND_LIST_OF_REC.insert_head(&mut g, b.as_pin());
            ND_LIST_OF_REC.insert_head(&mut g, other.as_pin());
        }
        {
            let g = ND_MTX.lock();
            assert!(l.set_b(&g, b).is_ok());
        }
        let get = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let g = REC_MTX.lock();
            let _ = l.get_b(&g).map(|r| r.v);
        }));
        assert!(get.is_err(), "the A's mutex opens no B");
        let take = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut g = OTHER_MTX.lock();
            let _ = l.take_b(&mut g);
        }));
        assert!(take.is_err(), "another mutex takes nothing");
        let get_a = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let g = ND_MTX.lock();
            let _ = l.get_a(&g).map(|r| r.v);
        }));
        assert!(get_a.is_err(), "the B's mutex opens no A");
        let moved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut g = REC_MTX.lock();
            let _ = l.move_b_to_head(&mut g, &ND_LIST_OF_REC);
        }));
        assert!(moved.is_err(), "nor moves a B");
        let order: std::vec::Vec<u64> = ND_LIST_OF_REC.iter(&REC_MTX.lock()).map(|e| e.v).collect();
        assert_eq!(order, [60, 6], "nothing moved");
        let part = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut g = ND_MTX.lock();
            let [_p0, p1] = g.split::<2>();
            let _ = l.get_b(&p1).map(|r| r.v);
        }));
        assert!(part.is_err(), "nor another part than 0");
        assert_eq!(
            l.get_b(&ND_MTX.lock()).map(|r| r.v),
            Some(6),
            "still the word's"
        );
        // Unlinked before their boxes drop (an item dropped while linked stops the kernel).
        let b = l.take_b(&mut ND_MTX.lock()).expect("the B");
        let mut g = REC_MTX.lock();
        ND_LIST_OF_REC.remove(&mut g, &b);
        ND_LIST_OF_REC.remove(&mut g, &other);
    }

    /// Refusal 4: a box of another pool than the kind's `POOL` is never given to a word.
    #[test]
    fn another_pool_s_box_is_refused() {
        crate::testutil::install();
        let _ = STRAY_RECS.init(0, crate::mem::pool::PR_WAITOK, "straypl");
        let stray = STRAY_RECS
            .get(crate::mem::pool::PR_WAITOK, || Rec {
                v: 7,
                mark: crate::mem::pool::ParkWord::new(),
            })
            .expect("an item");
        let l = Link2::new();
        let set = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let g = REC_MTX.lock();
            let _ = l.set_a(&g, stray);
        }));
        assert!(set.is_err(), "an item of another pool");
        assert!(!l.is_set(), "nothing stored");
    }

    /// The drop test's own kinds, of pools no other test draws from (the tests run in
    /// parallel, so a shared pool's count is not one test's).
    struct DropA(u64);
    struct DropB(u64);
    static DROP_AS: crate::mem::pool::BoxPool<DropA> = crate::mem::pool::BoxPool::new();
    static DROP_BS: crate::mem::pool::BoxPool<DropB> = crate::mem::pool::BoxPool::new();

    impl crate::mem::pool::Pooled for DropA {
        const POOL: &'static crate::mem::pool::BoxPool<DropA> = &DROP_AS;
    }

    impl Tagged for DropA {
        const LOCK: StaticMutex = StaticMutex::of(&REC_MTX);
    }

    impl crate::mem::pool::Pooled for DropB {
        const POOL: &'static crate::mem::pool::BoxPool<DropB> = &DROP_BS;
    }

    impl Tagged for DropB {
        const LOCK: StaticMutex = StaticMutex::of(&ND_MTX);
    }

    /// Refusal 5: a link dropped with a record of either kind puts it back into its own pool
    /// (the drop reclaims by the tag).
    #[test]
    fn the_drop_reclaims_each_kind() {
        crate::testutil::install();
        let _ = DROP_AS.init(0, crate::mem::pool::PR_WAITOK, "dropapl");
        let _ = DROP_BS.init(0, crate::mem::pool::PR_WAITOK, "dropbpl");
        let a = || {
            DROP_AS
                .get(crate::mem::pool::PR_WAITOK, || DropA(9))
                .expect("an A")
        };
        let b = || {
            DROP_BS
                .get(crate::mem::pool::PR_WAITOK, || DropB(9))
                .expect("a B")
        };
        let (a0, b0) = (DROP_AS.nout(), DROP_BS.nout());
        {
            let l = TaggedLink::<DropA, DropB>::new();
            assert!(l.set_a(&REC_MTX.lock(), a()).is_ok());
            assert_eq!(DROP_AS.nout(), a0 + 1);
            assert_eq!(l.get_a(&REC_MTX.lock()).map(|r| r.0), Some(9));
        }
        assert_eq!(DROP_AS.nout(), a0, "the A went back to its pool");
        {
            let l = TaggedLink::<DropA, DropB>::new();
            assert!(l.set_b(&ND_MTX.lock(), b()).is_ok());
            assert_eq!(DROP_BS.nout(), b0 + 1);
            assert_eq!(l.get_b(&ND_MTX.lock()).map(|r| r.0), Some(9));
        }
        assert_eq!(DROP_BS.nout(), b0, "the B went back to its pool");
        assert_eq!(DROP_AS.nout(), a0);
        fn shared<T: Send + Sync>() {}
        shared::<Link2>();
    }

    #[test]
    fn a_b_is_moved_to_the_head_of_its_list() {
        static LIST: crate::ds::pinlist::PinList<NdList> = crate::ds::pinlist::PinList::new();
        let l1 = Link2::new();
        let l2 = Link2::new();
        let mut g = ND_MTX.lock();
        assert!(
            !l1.move_b_to_head(&mut g, &LIST),
            "an empty word moves nothing"
        );
        for (l, v) in [(&l1, 1), (&l2, 2)] {
            let b = nd(v);
            LIST.insert_tail(&mut g, b.as_pin());
            assert!(l.set_b(&g, b).is_ok());
        }
        let order = |g: &crate::sync::mutex::MutexedGuard<'_, ()>| -> std::vec::Vec<u64> {
            LIST.iter(g).map(|e| e.v).collect()
        };
        assert_eq!(order(&g), [1, 2]);
        assert!(l2.move_b_to_head(&mut g, &LIST));
        assert_eq!(order(&g), [2, 1]);
        assert!(l2.move_b_to_head(&mut g, &LIST), "already first");
        assert_eq!(order(&g), [2, 1]);
        assert!(l1.move_b_to_head(&mut g, &LIST));
        assert_eq!(order(&g), [1, 2]);
        for l in [&l1, &l2] {
            let b = l.take_b(&mut g).expect("the record");
            LIST.remove(&mut g, &b);
        }
        assert!(LIST.is_empty(&g));
    }

    /// A record lent for ever (a leaked link, a leaked guard: both `'static`) cannot be made a
    /// box by the public park protocol, even when its type is `Parkable`: the link never marks
    /// its items parked, so `PoolBox::unpark` refuses the lent reference (review 1's B1).
    #[test]
    fn a_record_lent_for_ever_is_not_unparked() {
        struct Lent {
            v: u64,
            mark: crate::mem::pool::ParkWord,
        }
        static LENTS: crate::mem::pool::BoxPool<Lent> = crate::mem::pool::BoxPool::new();
        static LENT_MTX: Mutexed<()> = Mutexed::new(0, ());
        impl crate::mem::pool::Pooled for Lent {
            const POOL: &'static crate::mem::pool::BoxPool<Lent> = &LENTS;
        }
        impl Parkable for Lent {
            fn park_word(&self) -> &crate::mem::pool::ParkWord {
                &self.mark
            }
        }
        impl Tagged for Lent {
            const LOCK: StaticMutex = StaticMutex::of(&LENT_MTX);
        }
        crate::testutil::install();
        let _ = LENTS.init(0, crate::mem::pool::PR_WAITOK, "lentpl");
        let b = LENTS
            .get(crate::mem::pool::PR_WAITOK, || Lent {
                v: 9,
                mark: crate::mem::pool::ParkWord::new(),
            })
            .expect("an item");
        let l: &'static TaggedLink<Rec, Lent> = Box::leak(Box::new(TaggedLink::new()));
        let g: &'static crate::sync::mutex::MutexedGuard<'static, ()> =
            Box::leak(Box::new(LENT_MTX.lock()));
        assert!(l.set_b(g, b).is_ok());
        let lent: &'static Lent = l.get_b(g).expect("the record");
        assert_eq!(lent.v, 9);
        assert!(
            PoolBox::unpark(lent).is_none(),
            "never parked: no box of it"
        );
        assert_eq!(l.get_b(g).map(|r| r.v), Some(9), "still the link's");
    }

    #[test]
    fn empty_then_set_then_emptied() {
        let l = Link::<u32>::new();
        assert!(l.is_none());
        assert_eq!(l.get(), None);
        l.set(Some(&A));
        assert_eq!(l.get(), Some(&7));
        assert!(l.points_to(&A));
        assert!(!l.points_to(&B));
        l.set(Some(&B));
        assert_eq!(l.get().copied(), Some(9));
        l.set(None);
        assert!(l.is_none());
        assert_eq!(Link::to(&A).get(), Some(&7));
    }

    #[test]
    fn a_sync_link_is_shared_whatever_its_target_and_lends_a_sync_one() {
        fn shared<T: Send + Sync>() {}
        // A target that is not Sync: the link is shareable all the same (it lends nothing).
        shared::<SyncLink<core::cell::Cell<u8>>>();
        let l = SyncLink::<u32>::new();
        assert!(l.is_none() && l.get().is_none() && l.addr() == 0);
        l.set(Some(&A));
        assert_eq!(l.get(), Some(&7));
        assert!(l.points_to(&A) && !l.points_to(&B));
        assert_eq!(l.addr(), ptr::from_ref(&A).addr());
        assert_eq!(l.replace(Some(&B)), Some(&7));
        assert_eq!(l.get().copied(), Some(9));
        l.set(None);
        assert!(l.is_none());
        assert_eq!(SyncLink::to(&A).get(), Some(&7));
    }

    /// `set_if_none` installs one target of several racing ones: every thread but one gets
    /// its own back, and the link names the winner's.
    #[test]
    fn set_if_none_installs_exactly_one() {
        const THREADS: usize = 4;
        for round in 0..200u32 {
            let values: &'static [u32] = Box::leak(
                (0..THREADS as u32)
                    .map(|t| round * 8 + t)
                    .collect::<Box<[u32]>>(),
            );
            let l: &'static SyncLink<u32> = Box::leak(Box::new(SyncLink::new()));
            let workers: std::vec::Vec<_> = (0..THREADS)
                .map(|t| thread::spawn(move || l.set_if_none(&values[t]).is_ok()))
                .collect();
            let won: std::vec::Vec<usize> = workers
                .into_iter()
                .enumerate()
                .filter_map(|(t, w)| w.join().unwrap().then_some(t))
                .collect();
            assert_eq!(won.len(), 1);
            assert!(l.points_to(&values[won[0]]));
            assert_eq!(l.set_if_none(&values[0]), Err(&values[0]));
        }
    }

    /// `replace` is one exchange: threads swapping their own targets in see every target
    /// that was in the link exactly once (a load then a store would hand one out twice and
    /// lose another).
    #[test]
    fn replace_is_one_exchange() {
        const THREADS: usize = 4;
        const SWAPS: usize = 2000;
        let values: &'static [u32] =
            Box::leak((0..=(THREADS * SWAPS) as u32).collect::<Box<[u32]>>());
        let l: &'static SyncLink<u32> = Box::leak(Box::new(SyncLink::to(&values[0])));
        let workers: std::vec::Vec<_> = (0..THREADS)
            .map(|t| {
                thread::spawn(move || {
                    let mut olds = std::vec::Vec::new();
                    for i in 0..SWAPS {
                        let v = &values[1 + t * SWAPS + i];
                        olds.push(*l.replace(Some(v)).unwrap());
                    }
                    olds
                })
            })
            .collect();
        let mut seen: std::vec::Vec<u32> = workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        seen.push(*l.get().unwrap());
        seen.sort_unstable();
        assert_eq!(seen, values);
    }

    #[test]
    fn the_address_is_the_targets_or_zero() {
        let l = Link::<u32>::new();
        assert_eq!(l.addr(), 0);
        l.set(Some(&B));
        assert_eq!(l.addr(), ptr::from_ref(&B).addr());
        l.set(None);
        assert_eq!(l.addr(), 0);
    }

    #[test]
    fn an_address_word_is_only_kept() {
        let w = PtrWord::<u32>::new();
        assert!(w.get().is_null());
        w.set(&raw const A);
        assert!(ptr::eq(w.get(), &raw const A));
        assert!(ptr::eq(w.replace(&raw const B), &raw const A));
        assert!(ptr::eq(w.get_mut().cast_const(), &raw const B));
        fn shared<T: Send + Sync>() {}
        shared::<PtrWord<core::cell::Cell<u8>>>();
    }

    #[test]
    fn an_all_zero_link_and_word_are_null() {
        // A zeroed object that embeds links (an interface in an `M_ZERO` softc) holds empty
        // ones.
        // SAFETY: a `Link` is an `AtomicPtr` (zero is null, which `get` answers `None`) and a
        // `PhantomData`: all zero bytes are a valid, empty link.
        let l: Link<u32> = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        assert!(l.is_none() && l.get().is_none());
        l.set(Some(&A));
        assert_eq!(l.get(), Some(&7));
        // SAFETY: a `PtrWord` is an `AtomicPtr`: zero is null.
        let w: PtrWord<u32> = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        assert!(w.get().is_null());
    }

    /// The embed idiom's proof (docs/IDIOMS.md) for `crate::ds::list` (a `forbid(unsafe_code)`
    /// module, so its zeroed values are built here): a head and an entry in a zeroed legacy
    /// object (an interface's address list in an `M_ZERO` softc) are an empty list and an
    /// unlinked entry.
    #[test]
    fn an_all_zero_list_is_empty_and_an_all_zero_entry_unlinked() {
        use crate::ds::list::{List, ListEntry};

        struct Item {
            q: ListEntry<Item>,
        }
        crate::list_adapter!(Q: Item, q);

        // SAFETY: a `List` is two `Link`s (`AtomicPtr`s: zero is null) and a `PhantomData`; a
        // `ListEntry` two `Link`s and an `AtomicBool` (zero is `false`): all zero bytes are an
        // empty head and an entry on no list.
        let l: List<Q> = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        assert!(l.is_empty() && l.first().is_none() && l.last().is_none());
        // SAFETY: as above.
        let q: ListEntry<Item> = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        let a: &'static Item = Box::leak(Box::new(Item { q }));
        assert!(!List::<Q>::is_linked(a));
        l.insert_tail(a);
        assert!(List::<Q>::is_linked(a) && l.first().is_some());
        l.remove(a);
        assert!(l.is_empty() && !List::<Q>::is_linked(a));
    }

    /// The one token, for every test of this binary (taken once).
    fn token() -> &'static SaToken {
        static T: std::sync::OnceLock<&'static SaToken> = std::sync::OnceLock::new();
        T.get_or_init(|| SaToken::take().expect("the first take"))
    }

    #[test]
    fn the_token_holder_is_lent_a_proof_of_a_net_lock_that_is_held() {
        crate::testutil::install();
        let _s = crate::sync::netlock::tests::serial();
        // Neither written by this thread nor read: the token holder is lent no proof.
        assert!(token().lend_net().is_none());
        // Read: a share is joined for it.
        let r = crate::sync::netlock::NETLOCK.read();
        assert!(token().lend_net().is_some());
        drop(r);
        assert!(token().lend_net().is_none());
        // Another lock's witness proves nothing.
        static OTHER: crate::sync::rwlock::RawRwlock = crate::sync::rwlock::RawRwlock::new("other");
        let o = OTHER.read();
        assert!(crate::sync::netlock::NetHeld::of(&o).is_none());
        drop(o);
        // Written by another thread: the token holder gets no proof there.
        let w = crate::sync::netlock::NETLOCK.write();
        thread::scope(|s| {
            s.spawn(|| assert!(token().lend_net().is_none()));
        });
        drop(w);
    }

    /// `SaWords::read`: a record's own words copied, cut at the image's size.
    #[test]
    fn a_kernel_owned_address_reads_its_own_words() {
        use sysdefs::netinet::in_::{InAddr, SockaddrIn};
        let w = SaWords::new();
        let sin = SockaddrIn {
            sin_len: 16,
            sin_family: 2,
            sin_port: 0,
            sin_addr: InAddr {
                s_addr: u32::from_ne_bytes([192, 168, 1, 7]),
            },
            sin_zero: [0; 8],
        };
        w.set(&sin);
        let r = w.read(size_of::<SockaddrIn>());
        assert_eq!(
            (r.family(), r.as_bytes()),
            (
                2,
                &[16, 2, 0, 0, 192, 168, 1, 7, 0, 0, 0, 0, 0, 0, 0, 0][..]
            )
        );
        // An `sa_len` below the image (a netmask's) reads its bytes; above, the image's.
        let mut mask = sin;
        mask.sin_len = 5;
        w.set(&mask);
        assert_eq!((w.read(16).len(), w.read(16).family()), (5, 2));
        mask.sin_len = 200;
        w.set(&mask);
        assert_eq!(w.read(16).len(), 16);
        // The cap is the storage's at most, and the header is read whatever it says.
        assert_eq!(w.read(1000).len(), 32);
        let r = w.read(0);
        assert_eq!((r.len(), r.family()), (2, 2));
        // An empty image is an empty address of family 0.
        let z = SaWords::new().read(16);
        assert_eq!((z.len(), z.family()), (0, 0));
        // The copy is the caller's.
        w.set(&sin);
        let r = w.read(16);
        w.set(&mask);
        assert_eq!(r[0], 16);
    }

    #[test]
    fn the_token_is_taken_once() {
        let _ = token();
        assert!(SaToken::take().is_none());
    }

    #[test]
    fn a_value_published_on_one_cpu_is_seen_whole_on_another() {
        static L: Link<[u64; 4]> = Link::new();
        let v: &'static [u64; 4] = Box::leak(Box::new([1, 2, 3, 4]));
        let t = thread::spawn(move || L.set(Some(v)));
        t.join().unwrap();
        assert_eq!(L.get(), Some(&[1, 2, 3, 4]));
    }
}
/* </TESTS> */

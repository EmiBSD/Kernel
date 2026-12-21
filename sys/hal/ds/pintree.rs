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
//! `PinTree<A>`: a red-black tree of pinned elements under one lock's witness (`RBT_HEAD`
//! and `RB_HEAD` of objects that their own holders keep alive: pf's state table, its
//! `tree_id`, the interface, anchor, table and source trees).
//!
//! Not an OpenBSD file: a `hal` type for the C's red-black trees whose elements are neither
//! `'static` ([`crate::ds::tree::Tree`]) nor owned by the tree
//! ([`crate::ds::owned::OwnedTree`]): a pf state key leaves `pf_statetbl` and lives on while
//! states and packets hold it (`pf.c`'s `pf_state_key_detach`, `sk_removed`), so the tree
//! lends, never owns. Its first user is the kernel's pf (N8.5a); 6b's `ipsec_ids` trees
//! follow. The balancing is [`crate::ds::owned`]'s engine (`Rb`, `rb_link`, `rb_remove`,
//! `rb_next`): one red-black engine in `hal`, this tree its second implementor.
//!
//! An element carries a [`PinTreeEntry`] per family of trees, named by an adapter
//! ([`PinTreeAdapter`], written by [`crate::pin_tree_adapter!`] alone), and is linked through
//! `Pin<&T>`; the entry's drop panics while it is on a tree. Every operation takes a witness
//! of the lock that keeps the tree: reads any witness ([`PinTree::find`], [`PinTree::nfind`],
//! [`PinTree::find_by`], [`PinTree::nfind_by`], [`PinTree::min`], [`PinTree::next`],
//! [`PinTree::iter`]), changes the whole exclusive one
//! mutably ([`PinTree::insert`], [`PinTree::remove`]: `Divisible`, never a part, since a part
//! may live beside a reference another part lent). A reference the tree lends borrows the
//! tree and the witness, so no change runs while it lives. The tree binds at its first use
//! to the lock of the first witness it sees and refuses any other from then on.
//!
//! **What the user keeps.** The comparator reads only fields that do not change while the
//! element is on the tree (T4): `pf_state_compare_key`'s addresses, ports and protocol, set
//! before the key is attached. A comparator that broke it would scramble the order (a lookup
//! misses), never memory. An element is removed by the owner of its memory before that memory
//! goes; the entry's panic is the last line, not the protocol.
//!
//! ## Soundness
//!
//! The one deref of this module (a link to the element it names) rests on:
//! - T1, pinning and lock: as `pinlist`'s I1-I2, each premise a check. An element is linked
//!   only through `Pin<&T>`. [`crate::pin_tree_adapter!`], the one writer of the sealed
//!   adapter (`cargo xtask hal-check`'s rule 5 keeps the seal to `pinlist.rs`), refuses at
//!   compile time an element type that is `Unpin`, an entry field that is not the element's
//!   own of the exact type [`PinTreeEntry`] (`offset_of!`, and a raw pointer to the field,
//!   which no coercion changes: no `Deref`-reached field, `ManuallyDrop` or reference), and an
//!   element type with a `Drop` impl of its own (N8.5a0's closing review, G1).
//!   [`PinTree::insert`] checks at run time that the entry lies within the element's bytes.
//!   So, once the element is pinned, no code but the entry's own drop gets `&mut` of the
//!   entry (a pinned `!Unpin` value gives safe code no `&mut`, and the element's own `drop`,
//!   the one place that would, does not exist): the entry that drops is the one linked, in
//!   place. By `Pin`'s drop guarantee the element's memory is not invalidated or reused
//!   before its drop runs, which runs the entry's, and the entry's drop panics while it
//!   carries an identity (a kernel panic never returns): a linked element is alive and in
//!   place. A thread that exits with a linked element on its stack is `pinlist`'s documented
//!   convention, not a check. The entry's cells are read and written only by holders of a
//!   witness of the tree's lock (checked at every call); readers share it, a writer holds it
//!   whole and alone.
//! - T2, links: every link of the tree (its root, and an entry's `left`, `right` and
//!   `parent`) names an element whose entry carries this tree's identity, so an element on
//!   this tree. [`PinTree::insert`] claims the entry (its identity, by a compare-and-swap)
//!   before any link names it; the engine's rebalancing moves only links among elements of
//!   this tree, under the one exclusive witness; [`PinTree::remove`] unlinks the element
//!   before it clears the identity. Every node the engine visits is checked to carry the
//!   identity (`Rb::view`), so an element of another tree (or of none) is refused before a
//!   link is written.
//! - T3, no foreign code in a change: the comparator runs in the search, before the first
//!   link write; the adapter's `entry` is the macro's access to a field of the element's own
//!   type, `&e.field` with no `Deref` on the way (T1's checks), so no user code runs inside
//!   `rb_link` or `rb_remove`. A panic cannot
//!   cut a change short but at the engine's `broken` (a tree changed outside this module,
//!   which no code can) or a refused element, and a kernel panic does not return.
//!
//! [`PinTree::find_by`] and [`PinTree::nfind_by`] (N8.5a: a lookup by a key that is not an
//! element, `pf_find_state_byid`'s id and creator) run the caller's closure in a read: T1
//! and T2 are untouched (no link is written, and every node the descent visits is checked
//! as `find`'s are, `Rb::view`); T3 constrains only changes, and the closure cannot reach
//! one while it runs, since a change needs the lock's whole witness mutably and `w` is
//! borrowed shared for the call and for the reference it returns; T4 holds for any
//! closure: one inconsistent with the tree's order sends the descent the wrong way and
//! loses the lookup (`None`, or an element it calls equal), never memory, since each step
//! follows a checked link of the tree. [`PinTree::insert`] keeps the adapter's comparator:
//! a caller's order never decides where an element is linked.
//!
//! ## Redesign
//! - `RBT_ENTRY`/`RB_ENTRY` with raw links and `RBT_GENERATE`'s functions over `void *`
//!   (LZ: `sys/sys/tree.rs`'s `RbtEntry` and the `unsafe` adapters of `tree_adapter!`) ->
//!   [`PinTreeEntry`] (atomic cells, `Sync` by its fields) through a sealed adapter, the
//!   C's element pinned and checked unlinked at its drop.
//! - `RBT_INSERT`'s return of the colliding element -> [`PinTree::insert`] lends it with the
//!   witness, shared, so the caller goes on under the same hold (`pf_state_key_attach`
//!   walks the collider's states).

use core::cmp::Ordering;
use core::marker::{PhantomData, PhantomPinned};
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicUsize, Ordering as Mem};

pub use crate::ds::pinlist::PinTreeAdapter;

use crate::assert::hal_panic;
use crate::ds::owned::{BLACK, Rb, View, fresh_id, get, put, rb_link, rb_min, rb_next, rb_remove};
use crate::sync::rwlock::{Divisible, LockId, Witness};

/// An element's links on one tree of a family (`RBT_ENTRY(type) field`). Not `Unpin`: the
/// element that holds it is pinned while it is linked.
pub struct PinTreeEntry<T> {
    left: AtomicPtr<T>,
    right: AtomicPtr<T>,
    parent: AtomicPtr<T>,
    /// The identity of the tree the element is on, 0 when it is on none.
    owner: AtomicUsize,
    color: AtomicU8,
    _pinned: PhantomPinned,
}

impl<T> PinTreeEntry<T> {
    /// An entry on no tree.
    pub const fn new() -> Self {
        Self {
            left: AtomicPtr::new(ptr::null_mut()),
            right: AtomicPtr::new(ptr::null_mut()),
            parent: AtomicPtr::new(ptr::null_mut()),
            owner: AtomicUsize::new(0),
            color: AtomicU8::new(BLACK),
            _pinned: PhantomPinned,
        }
    }

    /// Whether the element is on a tree through this entry (a snapshot without the lock).
    pub fn is_linked(&self) -> bool {
        self.owner.load(Mem::Relaxed) != 0
    }
}

impl<T: 'static> PinTreeEntry<T> {
    #[inline]
    fn view(&self) -> View<'_, T> {
        View::new(&self.left, &self.right, &self.parent, &self.color)
    }
}

impl<T> Default for PinTreeEntry<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for PinTreeEntry<T> {
    /// Panics while the entry is on a tree (T1): its element's memory would go while the
    /// tree names it.
    fn drop(&mut self) {
        if *self.owner.get_mut() != 0 {
            linked_drop();
        }
    }
}

/// `RBT_HEAD`: a red-black tree of pinned elements under one lock; see the module's docs.
pub struct PinTree<A: PinTreeAdapter> {
    root: AtomicPtr<A::Elem>,
    /// The identity of the lock the tree is bound to, 0 before its first use.
    key: AtomicUsize,
    /// The tree's identity (T2), drawn at the first insertion, under the exclusive witness;
    /// 0 before.
    id: AtomicUsize,
    _adapter: PhantomData<fn() -> A>,
}

impl<A: PinTreeAdapter> PinTree<A> {
    /// `RBT_INITIALIZER`: an empty tree, bound to no lock yet.
    pub const fn new() -> Self {
        Self {
            root: AtomicPtr::new(ptr::null_mut()),
            key: AtomicUsize::new(0),
            id: AtomicUsize::new(0),
            _adapter: PhantomData,
        }
    }

    /// The element a link of this tree names, for as long as the tree is borrowed (T1, T2).
    ///
    /// Its callers, all in this module, pass only a pointer read from the root or from a link
    /// of an entry `view` checked to carry the tree's identity, under a witness of the tree's
    /// lock, or the address of an element whose entry they checked to carry it, taken from
    /// the caller's reference; every public caller ties the reference to its borrow of the
    /// witness.
    #[inline]
    fn node(&self, p: NonNull<A::Elem>) -> &A::Elem {
        elem_ref(self, p)
    }

    /// `e`'s entry, checked to carry this tree's identity (T2); panics otherwise.
    #[inline]
    fn ent<'e>(&self, e: &'e A::Elem, what: &str) -> &'e PinTreeEntry<A::Elem> {
        let ent = A::entry(e);
        let id = self.id.load(Mem::Relaxed);
        if id == 0 || ent.owner.load(Mem::Relaxed) != id {
            not_in_tree(what);
        }
        ent
    }

    /// Binds the tree to `w`'s lock at its first use; panics on a witness of another lock.
    #[inline]
    fn bind<W: Witness + ?Sized>(&self, w: &W, what: &str) {
        let id = w.lock_id().raw();
        // Two first uses under one lock's shared witness may race: the loser is bound too.
        if !LockId::bind_key(&self.key, id) {
            another_lock(what);
        }
    }

    /// `RBT_EMPTY`.
    pub fn is_empty<W: Witness + ?Sized>(&self, w: &W) -> bool {
        self.bind(w, "RBT_EMPTY");
        get(&self.root).is_none()
    }

    /// `RBT_FIND(key)`: the element equal to `key` (an element built for the lookup, never
    /// linked: the C's key on the stack), under any witness of the tree's lock.
    pub fn find<'a, W: Witness + ?Sized>(&'a self, w: &'a W, key: &A::Elem) -> Option<&'a A::Elem> {
        self.descend(w, "RBT_FIND", false, |e| A::cmp(key, e))
    }

    /// `RBT_NFIND(key)`: the element equal to `key`, or else the least one after it.
    pub fn nfind<'a, W: Witness + ?Sized>(
        &'a self,
        w: &'a W,
        key: &A::Elem,
    ) -> Option<&'a A::Elem> {
        self.descend(w, "RBT_NFIND", true, |e| A::cmp(key, e))
    }

    /// `RBT_FIND` by a key that is not an element: `f(e)` is the key's order against `e`
    /// (key first, as the adapter's `cmp(key, e)`), and must agree with the tree's order; a
    /// closure that does not loses the lookup, never memory (the module's T4).
    pub fn find_by<'a, W: Witness + ?Sized>(
        &'a self,
        w: &'a W,
        f: impl FnMut(&A::Elem) -> Ordering,
    ) -> Option<&'a A::Elem> {
        self.descend(w, "RBT_FIND", false, f)
    }

    /// `RBT_NFIND` by a key that is not an element (as [`PinTree::find_by`]): the element
    /// equal to the key, or else the least one after it.
    pub fn nfind_by<'a, W: Witness + ?Sized>(
        &'a self,
        w: &'a W,
        f: impl FnMut(&A::Elem) -> Ordering,
    ) -> Option<&'a A::Elem> {
        self.descend(w, "RBT_NFIND", true, f)
    }

    /// The descent of the four lookups: O(log n), one call of `f` per node visited. With
    /// `nearest`, the least element after the key when none is equal (`RBT_NFIND`).
    #[inline]
    fn descend<'a, W: Witness + ?Sized>(
        &'a self,
        w: &'a W,
        what: &str,
        nearest: bool,
        mut f: impl FnMut(&A::Elem) -> Ordering,
    ) -> Option<&'a A::Elem> {
        self.bind(w, what);
        let mut n = get(&self.root);
        let mut res = None;
        while let Some(x) = n {
            let e = self.node(x);
            let v = self.view(x);
            n = match f(e) {
                Ordering::Less => {
                    if nearest {
                        res = Some(e);
                    }
                    v.left()
                }
                Ordering::Greater => v.right(),
                Ordering::Equal => return Some(e),
            };
        }
        res
    }

    /// `RBT_MIN`.
    pub fn min<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> Option<&'a A::Elem> {
        self.bind(w, "RBT_MIN");
        get(&self.root)
            .and_then(|r| rb_min(self, r))
            .map(|p| self.node(p))
    }

    /// `RBT_NEXT(e)`: `e` must be on this tree. O(log n) at worst, O(1) amortised over a
    /// walk, as the C's.
    pub fn next<'a, W: Witness + ?Sized>(&'a self, w: &'a W, e: &A::Elem) -> Option<&'a A::Elem> {
        self.bind(w, "RBT_NEXT");
        self.ent(e, "RBT_NEXT");
        rb_next(self, NonNull::from(e)).map(|p| self.node(p))
    }

    /// The elements in order (`RBT_FOREACH`), under any witness of the tree's lock.
    pub fn iter<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> Iter<'a, A> {
        self.bind(w, "RBT_FOREACH");
        Iter {
            tree: self,
            next: get(&self.root).and_then(|r| rb_min(self, r)),
        }
    }

    /// `RBT_INSERT(e)`: links `e` and returns `None`, or, when an element that compares
    /// equal is there, leaves `e` out and lends that element (the C's return value) with the
    /// witness, shared, so the caller goes on under the same hold.
    pub fn insert<'a, W: Divisible + ?Sized>(
        &'a self,
        w: &'a mut W,
        e: Pin<&A::Elem>,
    ) -> Option<(&'a W, &'a A::Elem)> {
        self.bind(&*w, "RBT_INSERT");
        let e = e.get_ref();
        let ent = A::entry(e);
        // T1's belt: the entry within the element's bytes (the macro makes it its own field;
        // a few address operations and one compare, at insert only).
        let ea = ptr::from_ref(ent).addr();
        let ta = ptr::from_ref(e).addr();
        let inside = ea >= ta
            && ea
                .checked_add(size_of::<PinTreeEntry<A::Elem>>())
                .is_some_and(|end| end <= ta.saturating_add(size_of::<A::Elem>()));
        if !inside {
            hal_panic(format_args!(
                "RBT_INSERT: the entry is not within the element"
            ));
        }
        if ent.is_linked() {
            on_a_tree();
        }
        // The search, before anything changes (the comparator is the user's code, T3).
        let mut parent = None;
        let mut went = Ordering::Equal;
        let mut n = get(&self.root);
        while let Some(x) = n {
            let other = self.node(x);
            parent = Some(x);
            went = A::cmp(e, other);
            n = match went {
                Ordering::Less => self.view(x).left(),
                Ordering::Greater => self.view(x).right(),
                Ordering::Equal => {
                    let w: &'a W = w;
                    return Some((w, other));
                }
            };
        }
        let id = self.ident();
        // The claim (T2), `Acquire`: the entry's cells were last written under the lock of
        // the tree it left, whose `remove` released them with its identity's clear. Another
        // tree under another lock may have claimed it since the check: refused, nothing
        // changed.
        if ent
            .owner
            .compare_exchange(0, id, Mem::Acquire, Mem::Relaxed)
            .is_err()
        {
            on_a_tree();
        }
        rb_link(self, NonNull::from(e), parent, went);
        None
    }

    /// `RBT_REMOVE(e)`: `e` must be on this tree.
    pub fn remove<W: Divisible + ?Sized>(&self, w: &mut W, e: &A::Elem) {
        self.bind(&*w, "RBT_REMOVE");
        let ent = self.ent(e, "RBT_REMOVE");
        rb_remove(self, NonNull::from(e));
        put(&ent.left, None);
        put(&ent.right, None);
        put(&ent.parent, None);
        ent.color.store(BLACK, Mem::Relaxed);
        // Last, `Release`: the next tree to claim the entry, under another lock perhaps,
        // sees its cells as this hold left them.
        ent.owner.store(0, Mem::Release);
    }

    /// The tree's identity, drawn at its first insertion (under the exclusive witness, so
    /// no two draws race for one tree).
    fn ident(&self) -> usize {
        let id = self.id.load(Mem::Relaxed);
        if id != 0 {
            return id;
        }
        let id = fresh_id();
        self.id.store(id, Mem::Relaxed);
        id
    }
}

impl<A: PinTreeAdapter> Default for PinTree<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: PinTreeAdapter> Drop for PinTree<A> {
    /// Panics while elements are on the tree: their entries would name a tree that is gone.
    fn drop(&mut self) {
        if !self.root.get_mut().is_null() {
            hal_panic(format_args!("PinTree: dropped with elements on it"));
        }
    }
}

impl<A: PinTreeAdapter> Rb for PinTree<A> {
    type T = A::Elem;
    const AUGMENTED: bool = false;

    fn root_link(&self) -> &AtomicPtr<A::Elem> {
        &self.root
    }

    #[inline]
    fn view(&self, x: NonNull<A::Elem>) -> View<'_, A::Elem> {
        self.ent(self.node(x), "RBT").view()
    }

    fn augment_walk(&self, _x: NonNull<A::Elem>) {}
}

/// The walk of [`PinTree::iter`]: `RBT_NEXT` a step, borrowing the tree and the witness.
pub struct Iter<'a, A: PinTreeAdapter> {
    tree: &'a PinTree<A>,
    next: Option<NonNull<A::Elem>>,
}

impl<'a, A: PinTreeAdapter> Iterator for Iter<'a, A> {
    type Item = &'a A::Elem;

    fn next(&mut self) -> Option<&'a A::Elem> {
        let x = self.next?;
        self.next = rb_next(self.tree, x);
        Some(self.tree.node(x))
    }
}

/// [`PinTree::node`]'s deref: the element `p` names, borrowed for as long as the tree `_by`
/// (a free function, as `owned.rs`'s `owned_ref`: the tree only lends its lifetime).
#[inline]
fn elem_ref<T, C>(_by: &C, p: NonNull<T>) -> &T {
    // SAFETY: the one caller, `PinTree::node`, passes `_by` the tree and `p` an element on it
    // (its own comment says which pointers): a link of the tree names only such an element
    // (T2: `insert` claims the entry before any link names the element, the engine moves
    // links only among the tree's elements under the exclusive witness, and `remove` unlinks
    // before it clears the identity), and an address taken from a caller's reference was
    // checked to carry the tree's identity. Such an element is alive and in place (T1): it
    // was linked through a `Pin<&T>` of a type that is not `Unpin`, so its memory is not
    // invalidated or reused before its drop runs (`Pin`'s drop guarantee); its entry is a
    // field of the element's own of the exact type `PinTreeEntry` (the macro's `offset_of!`
    // and raw-pointer checks) and lies within its bytes (checked at insert); the element
    // type has no `Drop` impl of its own (the macro's overlap check), so no code but the
    // entry's own drop gets `&mut` of the entry after the pinning, and the entry that drops
    // with the element is the one linked; its drop panics while it carries an identity, and
    // a kernel panic never returns. Only shared references to elements exist: this module
    // makes no other, and safe code gets no `&mut` to a pinned value of a type that is not
    // `Unpin` (`hal`'s boxes give `DerefMut` only for `Unpin` values). The reference borrows the tree; every public caller of `node` ties that borrow
    // to its borrow of a witness of the tree's lock, and the only change that unlinks an
    // element, `remove`, needs that lock's whole exclusive witness mutably, so it cannot run
    // while the reference lives: the element stays on the tree, hence alive, for the
    // reference's life. Every stored pointer was taken from the `Pin<&T>` it was linked
    // through, with that shared reference's provenance over the whole element.
    unsafe { p.as_ref() }
}

/// T2's refusal of an element that is not on this tree.
#[cold]
#[inline(never)]
fn not_in_tree(what: &str) -> ! {
    hal_panic(format_args!("{what}: the element is not on this tree"))
}

/// The refusal of an element that is on a tree already.
#[cold]
#[inline(never)]
fn on_a_tree() -> ! {
    hal_panic(format_args!("RBT_INSERT: the element is on a tree already"))
}

/// The refusal of a witness of another lock than the tree's.
#[cold]
#[inline(never)]
fn another_lock(what: &str) -> ! {
    hal_panic(format_args!("{what}: a tree of another lock"))
}

/// [`PinTreeEntry`]'s drop of a linked element, out of line.
#[cold]
#[inline(never)]
fn linked_drop() -> ! {
    hal_panic(format_args!(
        "PinTreeEntry: an element dropped while linked"
    ))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;
    use crate::cpu::intr::IPL_NONE;
    use crate::ds::owned::RED;
    use crate::ds::pin::pin_static;
    use crate::sync::mutex::Mutexed;
    use crate::sync::rwlock::RawRwlock;
    use crate::testutil;

    struct Node {
        key: u32,
        /// Which element of equal keys this is (the duplicates' test).
        tag: u32,
        entry: PinTreeEntry<Node>,
        other: PinTreeEntry<Node>,
    }

    impl Node {
        const fn new(key: u32, tag: u32) -> Self {
            Self {
                key,
                tag,
                entry: PinTreeEntry::new(),
                other: PinTreeEntry::new(),
            }
        }
    }

    fn by_key(a: &Node, b: &Node) -> Ordering {
        a.key.cmp(&b.key)
    }

    crate::pin_tree_adapter!(ByKey: Node, entry, by_key);
    crate::pin_tree_adapter!(Other: Node, other, |a: &Node, b: &Node| b.key.cmp(&a.key));

    fn lock() -> &'static Mutexed<()> {
        testutil::install();
        Box::leak(Box::new(Mutexed::new(IPL_NONE, ())))
    }

    fn leaked(key: u32) -> Pin<&'static Node> {
        pin_static(Box::leak(Box::new(Node::new(key, 0))))
    }

    fn key(k: u32) -> Node {
        Node::new(k, 0)
    }

    /// The red-black invariants and the order, checked from the root: the root black and
    /// parentless, no red node with a red child, every path from the root to a leaf with the
    /// same number of black nodes, every child's parent link back to it, the keys strictly
    /// ascending in order, and every node's entry carrying the tree's identity. The keys in
    /// order.
    fn check<A: PinTreeAdapter<Elem = Node>>(t: &PinTree<A>) -> Vec<u32> {
        fn walk<A: PinTreeAdapter<Elem = Node>>(
            t: &PinTree<A>,
            x: Option<NonNull<Node>>,
            parent: Option<NonNull<Node>>,
            out: &mut Vec<u32>,
        ) -> usize {
            let Some(x) = x else {
                return 1;
            };
            let e = t.node(x);
            let ent = A::entry(e);
            assert_eq!(ent.owner.load(Mem::Relaxed), t.id.load(Mem::Relaxed));
            assert_eq!(get(&ent.parent), parent, "parent link");
            let red = ent.color.load(Mem::Relaxed) == RED;
            for c in [get(&ent.left), get(&ent.right)].into_iter().flatten() {
                if red {
                    assert_ne!(
                        A::entry(t.node(c)).color.load(Mem::Relaxed),
                        RED,
                        "a red node's child is red"
                    );
                }
            }
            let lh = walk(t, get(&ent.left), Some(x), out);
            out.push(e.key);
            let rh = walk(t, get(&ent.right), Some(x), out);
            assert_eq!(lh, rh, "black heights differ");
            lh + usize::from(!red)
        }
        let mut out = Vec::new();
        if let Some(r) = get(&t.root) {
            assert_eq!(
                A::entry(t.node(r)).color.load(Mem::Relaxed),
                BLACK,
                "a red root"
            );
        }
        walk(t, get(&t.root), None, &mut out);
        out
    }

    /// A fixed-seed generator (xorshift64*), written here: no new dependency (U17).
    struct Rng(u64);

    impl Rng {
        fn step(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.step() % n
        }
    }

    /// Thousands of random inserts and removes against a sorted `Vec`: after every operation
    /// the tree holds the model's keys in order and keeps the red-black invariants; a
    /// collision returns the element already there; `find`, `nfind`, `min`, `next` and
    /// `iter` agree with the model.
    #[test]
    fn random_inserts_and_removes_match_a_sorted_model() {
        const KEYS: u32 = 300;
        let mtx = lock();
        let t: PinTree<ByKey> = PinTree::new();
        // Two elements per key: the second collides while the first is in.
        let a: Vec<_> = (0..KEYS).map(leaked).collect();
        let b: Vec<_> = (0..KEYS).map(leaked).collect();
        let mut model: Vec<u32> = Vec::new();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for step in 0..6000 {
            let k = u32::try_from(rng.below(u64::from(KEYS))).unwrap();
            let i = usize::try_from(k).unwrap();
            let mut g = mtx.lock();
            match model.binary_search(&k) {
                Ok(pos) => {
                    if rng.below(4) == 0 {
                        // A collision: the element in the tree comes back, nothing changes.
                        let (_, there) = t.insert(&mut g, b[i]).unwrap();
                        assert!(ptr::eq(there, a[i].get_ref()), "step {step}");
                        assert!(!b[i].other.is_linked() && !b[i].entry.is_linked());
                    } else {
                        t.remove(&mut g, &a[i]);
                        model.remove(pos);
                    }
                }
                Err(pos) => {
                    assert!(t.insert(&mut g, a[i]).is_none(), "step {step}");
                    model.insert(pos, k);
                }
            }
            assert_eq!(check(&t), model, "step {step}");
            if step % 97 == 0 {
                let probe = u32::try_from(rng.below(u64::from(KEYS) + 1)).unwrap();
                let want_find = model.binary_search(&probe).ok().map(|_| probe);
                let want_nfind = model.iter().copied().find(|&m| m >= probe);
                assert_eq!(t.find(&g, &key(probe)).map(|e| e.key), want_find);
                assert_eq!(t.nfind(&g, &key(probe)).map(|e| e.key), want_nfind);
                assert_eq!(
                    t.find_by(&g, |e| probe.cmp(&e.key)).map(|e| e.key),
                    want_find
                );
                assert_eq!(
                    t.nfind_by(&g, |e| probe.cmp(&e.key)).map(|e| e.key),
                    want_nfind
                );
                let by_next: Vec<u32> = core::iter::successors(t.min(&g), |e| t.next(&g, e))
                    .map(|e| e.key)
                    .collect();
                assert_eq!(by_next, model);
                assert_eq!(t.iter(&g).map(|e| e.key).collect::<Vec<_>>(), model);
            }
        }
        let mut g = mtx.lock();
        for &k in &model {
            t.remove(&mut g, &a[usize::try_from(k).unwrap()]);
        }
        assert!(t.is_empty(&g));
        assert!(a.iter().all(|e| !e.entry.is_linked()));
    }

    /// `RBT_INSERT` of an equal element returns the one there and leaves the new one out; the
    /// witness lent back reads the tree meanwhile.
    #[test]
    fn a_duplicate_returns_the_collider() {
        let mtx = lock();
        let t: PinTree<ByKey> = PinTree::new();
        let first = pin_static(Box::leak(Box::new(Node::new(5, 1))));
        let second = pin_static(Box::leak(Box::new(Node::new(5, 2))));
        let mut g = mtx.lock();
        assert!(t.insert(&mut g, first).is_none());
        let (w, there) = t.insert(&mut g, second).unwrap();
        assert_eq!(there.tag, 1);
        assert_eq!(t.find(w, &key(5)).map(|e| e.tag), Some(1));
        assert!(!second.entry.is_linked());
        t.remove(&mut g, &first);
        assert!(t.insert(&mut g, second).is_none(), "the slot is free again");
        assert_eq!(t.find(&g, &key(5)).map(|e| e.tag), Some(2));
        t.remove(&mut g, &second);
    }

    /// `RBT_NFIND` at a key, between keys, before the first and past the last.
    #[test]
    fn nfind_at_and_between_keys() {
        let mtx = lock();
        let t: PinTree<ByKey> = PinTree::new();
        let s: Vec<_> = [10, 20, 30, 40].into_iter().map(leaked).collect();
        let mut g = mtx.lock();
        for e in &s {
            assert!(t.insert(&mut g, *e).is_none());
        }
        let nf = |k| t.nfind(&g, &key(k)).map(|e| e.key);
        assert_eq!(nf(20), Some(20));
        assert_eq!(nf(21), Some(30));
        assert_eq!(nf(0), Some(10));
        assert_eq!(nf(40), Some(40));
        assert_eq!(nf(41), None);
        assert_eq!(t.find(&g, &key(25)).map(|e| e.key), None);
        for e in &s {
            t.remove(&mut g, e);
        }
    }

    /// `find_by` and `nfind_by` with a key that is not an element (a bare number): found,
    /// absent, at and between keys, before the first and past the last.
    #[test]
    fn find_by_a_key_that_is_not_an_element() {
        let mtx = lock();
        let t: PinTree<ByKey> = PinTree::new();
        let s: Vec<_> = [10, 20, 30, 40].into_iter().map(leaked).collect();
        let mut g = mtx.lock();
        for e in &s {
            assert!(t.insert(&mut g, *e).is_none());
        }
        let f = |k: u32| t.find_by(&g, |e| k.cmp(&e.key)).map(|e| e.key);
        let nf = |k: u32| t.nfind_by(&g, |e| k.cmp(&e.key)).map(|e| e.key);
        assert_eq!(f(30), Some(30));
        assert_eq!(f(25), None);
        assert_eq!(f(0), None);
        assert_eq!(nf(20), Some(20));
        assert_eq!(nf(21), Some(30));
        assert_eq!(nf(0), Some(10));
        assert_eq!(nf(41), None);
        for e in &s {
            t.remove(&mut g, e);
        }
    }

    /// A closure inconsistent with the tree's order loses lookups (`None`, or an element it
    /// calls equal), never memory: no panic, every answer an element of the tree, and the
    /// tree intact afterwards.
    #[test]
    fn an_inconsistent_closure_loses_lookups_not_memory() {
        let mtx = lock();
        let t: PinTree<ByKey> = PinTree::new();
        let s: Vec<_> = (0..64).map(leaked).collect();
        let mut g = mtx.lock();
        for e in &s {
            assert!(t.insert(&mut g, *e).is_none());
        }
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut calls = 0u32;
        for _ in 0..200 {
            let mut pick = || match rng.below(3) {
                0 => Ordering::Less,
                1 => Ordering::Greater,
                _ => Ordering::Equal,
            };
            if let Some(e) = t.find_by(&g, |_| {
                calls += 1;
                pick()
            }) {
                assert!(e.key < 64 && s.iter().any(|x| ptr::eq(x.get_ref(), e)));
            }
            // Always "less": the descent goes left to the minimum and reports it as nearest.
            assert_eq!(t.nfind_by(&g, |_| Ordering::Less).map(|e| e.key), Some(0));
            // Always "greater": nothing is equal or after.
            assert!(t.find_by(&g, |_| Ordering::Greater).is_none());
            assert!(t.nfind_by(&g, |_| Ordering::Greater).is_none());
        }
        assert!(calls > 0);
        assert_eq!(check(&t), (0..64).collect::<Vec<u32>>());
        for e in &s {
            t.remove(&mut g, e);
        }
    }

    /// One element on two trees of two families (two entries, two orders), under two locks,
    /// read under each lock's witness; the lock's read side is a witness too.
    #[test]
    fn an_element_on_two_families_of_trees() {
        let mtx = lock();
        let rwl: &'static RawRwlock = Box::leak(Box::new(RawRwlock::new("pintree")));
        let asc: PinTree<ByKey> = PinTree::new();
        let desc: PinTree<Other> = PinTree::new();
        let s: Vec<_> = (1..=5).map(leaked).collect();
        {
            let mut g = mtx.lock();
            let mut w = rwl.write();
            for e in &s {
                assert!(asc.insert(&mut g, *e).is_none());
                assert!(desc.insert(&mut w, *e).is_none());
            }
        }
        let r = rwl.read();
        let keys: Vec<u32> = desc.iter(&r).map(|e| e.key).collect();
        assert_eq!(keys, [5, 4, 3, 2, 1]);
        assert_eq!(check(&desc), [5, 4, 3, 2, 1]);
        drop(r);
        let mut g = mtx.lock();
        let mut w = rwl.write();
        for e in &s {
            asc.remove(&mut g, e);
            desc.remove(&mut w, e);
        }
    }

    #[test]
    #[should_panic(expected = "the element is not on this tree")]
    fn removing_an_element_of_another_tree_is_refused() {
        let mtx = lock();
        let t1: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        let t2: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        let e = leaked(1);
        let mut g = mtx.lock();
        assert!(t1.insert(&mut g, e).is_none());
        assert!(t2.insert(&mut g, leaked(2)).is_none());
        t2.remove(&mut g, &e);
    }

    #[test]
    #[should_panic(expected = "the element is not on this tree")]
    fn next_of_an_unlinked_element_is_refused() {
        let mtx = lock();
        let t: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        let g = mtx.lock();
        let _ = t.next(&g, &key(1));
    }

    #[test]
    #[should_panic(expected = "the element is on a tree already")]
    fn inserting_a_linked_element_is_refused() {
        let mtx = lock();
        let t1: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        let t2: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        let e = leaked(1);
        let mut g = mtx.lock();
        assert!(t1.insert(&mut g, e).is_none());
        let _ = t2.insert(&mut g, e);
    }

    #[test]
    #[should_panic(expected = "a tree of another lock")]
    fn a_witness_of_another_lock_is_refused() {
        let m1 = lock();
        let m2 = lock();
        let t: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        assert!(t.insert(&mut m1.lock(), leaked(1)).is_none());
        let _ = t.find(&m2.lock(), &key(1));
    }

    #[test]
    #[should_panic(expected = "dropped while linked")]
    fn an_element_dropped_while_linked_panics() {
        let mtx = lock();
        // The tree outlives the panic (leaked): it is never touched again.
        let t: &PinTree<ByKey> = Box::leak(Box::new(PinTree::new()));
        let a = Box::pin(Node::new(1, 0));
        assert!(t.insert(&mut mtx.lock(), a.as_ref()).is_none());
        drop(a);
    }

    #[test]
    #[should_panic(expected = "dropped with elements on it")]
    fn a_tree_dropped_with_elements_panics() {
        let mtx = lock();
        let t: PinTree<ByKey> = PinTree::new();
        assert!(t.insert(&mut mtx.lock(), leaked(1)).is_none());
        drop(t);
    }

    /// Two readers make the first use of a fresh tree at once under one lock's shared
    /// witness (N8.5a0's review, F2): both bind it, neither is refused. Many rounds, each
    /// with a fresh tree.
    #[test]
    fn two_first_readers_bind_a_fresh_tree_without_a_refusal() {
        testutil::install();
        let rwl: &'static RawRwlock = Box::leak(Box::new(RawRwlock::new("pintree")));
        for _ in 0..300 {
            let t: PinTree<ByKey> = PinTree::new();
            let gate = std::sync::Barrier::new(2);
            std::thread::scope(|sc| {
                for _ in 0..2 {
                    sc.spawn(|| {
                        let r = rwl.read();
                        gate.wait();
                        assert!(t.find(&r, &key(1)).is_none());
                    });
                }
            });
        }
    }
}
/* </TESTS> */

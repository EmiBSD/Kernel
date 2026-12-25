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
 * Copyright 2002 Niels Provos <provos@citi.umich.edu>
 * All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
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

/*
 * Copyright (c) 1991, 1993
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
 *	@(#)queue.h	8.5 (Berkeley) 8/20/94
 */
/* </LICENSES> */

/* <CODE> */
//! `OwnedTree<A>` and `OwnedList<A>`: an intrusive red-black tree and tail queue that own
//! their elements, pool items freed explicitly; `SecondaryTree<S>`, `SecondaryList<S>` and
//! `SecondaryRef<A>`: links to elements another container owns, counted in the element (or,
//! on a list, to elements that live for ever, uncounted: `Member<A>`).
//!
//! Upstream: sys/kern/subr_tree.c @ 3ce1f3f79392
//! Upstream: sys/sys/tree.h @ 3ce1f3f79392
//! Upstream: sys/sys/queue.h @ 3ce1f3f79392
//! LZ: sys/kern/subr_tree.rs@3c62ede68802
//! LZ: sys/sys/tree.rs@3c62ede68802
//! LZ: sys/sys/queue.rs@3c62ede68802
//!
//! The behaviour of `RBT_INSERT`, `RBT_REMOVE`, `RBT_FIND`, `RBT_NFIND`, `RBT_MIN`/`MAX`,
//! `RBT_NEXT`/`PREV`, the `RBT_LEFT`/`RIGHT`/`PARENT`/`ROOT` walks and `RBT_AUGMENT` with
//! `RBT_GENERATE_AUGMENT` (`subr_tree.c`: the colourings of `rbe_insert_color` and
//! `rbe_remove_color`, `rbe_remove`'s replacement of a node with two children by its
//! successor, the rotations, and the augment callback at each place the C calls it), and of
//! the tail queue's `TAILQ_INSERT_TAIL`, `TAILQ_FIRST`, `TAILQ_REMOVE` of the head and the
//! `TAILQ_NEXT`/`PREV` walks, for elements that are pool items freed explicitly: uvm's map
//! entries (`struct vm_map_entry`), linked in their map's address tree (augmented with the
//! largest free space below each node), in the free tree of an address selector, and on a
//! dead queue that carries them out from under the map's lock (`uvm_map.c`, `uvm_addr.c`,
//! N3.5). [`crate::ds::tree::Tree`] and [`crate::ds::list::List`] take `&'static` elements and stay for
//! what is never freed (the pages, the pmemranges).
//!
//! **Ownership.** An owning container ([`OwnedTree`], [`OwnedList`]) takes an element as its
//! [`PoolBox`] ([`OwnedTree::insert`], [`OwnedList::push`]) and gives it back as one
//! ([`OwnedTree::take_by`], [`OwnedList::pop`]); [`OwnedTree::drain_into`] moves every element
//! of a tree onto a list in one pass (`uvm_map_teardown`). Meanwhile the container owns it:
//! its drop frees what it still holds, and every reference it hands out (`&T`, never `&mut
//! T`) borrows it, so no element can be freed or changed through a box while a reference is
//! alive. An element has one [`OwnedEntry`], shared by the tree and the list (the C's
//! `dfree` union: an entry is in the address tree or on a dead queue), and it records the
//! pool the element goes back to (`uvm_mapent_free`'s choice between the static entries,
//! `"vmmpekpl"` and `"vmmpepl"`).
//!
//! **Counted links.** A [`SecondaryTree`] (the selectors' free trees) and a [`SecondaryRef`]
//! (a pivot's entry, `uvm_addr.c`'s `up_pivot.entry`) reach elements an owning container
//! owns, through their own entry ([`SecondaryEntry`]) or pointer; each such link is counted in
//! the element's [`OwnedEntry`], and an owning container refuses to give an element back
//! (`take_by`, `pop`, its drop) while the count is not 0: the C's rule that an entry leaves
//! the free tree before the address tree (`uvm_mapent_free_remove` before
//! `uvm_mapent_addr_remove`) becomes a checked precondition.
//!
//! **Secondary lists** (N5.1, the buffer cache: a vnode's clean and dirty buffers, the 2Q
//! queues, `buf_valist`, a disk queue's discipline). A [`SecondaryList`] is a tail queue over
//! a [`SecondaryEntry`] whose links are [`Member`]s moved in and out: a member is either a
//! counted link to an element an owning container owns ([`Member::counted`], as a
//! [`SecondaryRef`]) or an uncounted link to an element that lives for ever
//! ([`Member::of_static`], from a `&'static`: a buffer a driver's softc embeds, never a pool
//! item an owner can give back). A push consumes the member, [`SecondaryList::pop_head`] and
//! [`SecondaryList::remove`] give it back with its count, so an element moves from one list
//! to another (`TAILQ_REMOVE` then `TAILQ_INSERT_TAIL`) without its count ever falling to 0,
//! and a caller that removed it still holds what keeps it alive.
//!
//! As with every lock-free structure of `hal`, the lock that keeps a container consistent is
//! its owner's: the containers change only through `&mut self` (the map's write lock, by the
//! guard it gives) and are read through `&self`.
//!
//! ## Soundness
//!
//! The derefs of this module (one for the owning containers, one for the counted links) and
//! the box rebuilt by an owning container rest on these invariants, which every function here
//! keeps:
//! - I1, ownership: an element whose [`PoolBox`] an owning container consumed is owned by that
//!   container until it gives a box back; a pool item has one box ([`PoolBox`]'s invariant),
//!   so it is owned by at most one container, and no box of it, hence no `&mut T` to it, exists
//!   meanwhile.
//! - I2, identity: every container has an identity drawn once from a global counter, never 0
//!   and never reused. An owned element has exactly one [`OwnedEntry`] that carries its
//!   owner's identity: the one its adapter named when it was linked. Every access checks that
//!   the entry the adapter names lies within the element's own bytes and carries the
//!   container's identity, and panics otherwise, so an adapter that names another element's
//!   entry, a static, or a different entry on different calls, is refused, never followed.
//! - I3, links: a container's head and the links of the entries carrying its identity name only
//!   elements it owns (a [`SecondaryTree`]: only elements some owning container owns, each
//!   counted once in that element's [`OwnedEntry`]; a [`SecondaryRef`]'s pointer likewise; a
//!   [`SecondaryList`] and a [`Member`]: such counted elements, or, when the link's entry or
//!   the member says uncounted, an element whose pointer was taken from a `&'static`
//!   reference by [`Member::of_static`], the only maker of an uncounted member, which no
//!   owning container owned then; the lists move a member's pointer and flag together).
//! - I4, counting: an owning container gives no element back while its count is not 0; a
//!   secondary uncounts only what it unlinks. The count is read last after every call into
//!   an adapter of the removal (whose `entry` and `augment` see the element being removed and
//!   could link it from a secondary): only this module's code runs between that read and the
//!   box, and a late link panics with the container poisoned, the element never given back.
//!   The count is `Relaxed`: its changes are ordered with the links by the lock the users
//!   hold (the owner's, or the protocol of the element's holder: the buffer cache's `CACHE`
//!   and a busy buffer's token), not by the count itself; a count that would wrap is
//!   `panic(9)`. A secondary claims an element by its owner word with a compare-exchange
//!   from 0, so two secondaries under different locks racing on one element panic, never
//!   both link it.
//! - I5, poisoning: a panic in the middle of a change (an adapter's `cmp` or `augment`, a
//!   refused entry, a broken shape) poisons the containers being changed, which then never
//!   read or change their links again (every method panics, the drop leaks).
//!
//! So a pointer read under I3 while the container is borrowed names a live element, which
//! does not move (a pool item) and which only shared references reach.
//!
//! ## Redesign
//! - `RBT_HEAD`/`RBT_ENTRY` and `TAILQ_HEAD`/`TAILQ_ENTRY` over pool items handed out as
//!   `&'static T` (LZ's `sys/sys/tree.rs`, `queue.rs`: every insert and remove an `unsafe`
//!   block whose comment says the element stays alive while linked, and `uvm_mapent_free`
//!   freeing an entry the caller still holds as `&'static`) -> containers that own the
//!   element's box: a use after free cannot be written.
//! - `RBT_REMOVE(name, head, elm)` with `elm` a pointer the caller found ->
//!   [`OwnedTree::take_by`], which finds and removes in one call (a reference that borrows the
//!   tree cannot be passed to a method that changes it); `RBT_FIND`/`RBT_NFIND` with an
//!   element built as the key -> [`OwnedTree::find_by`]/[`OwnedTree::nfind_by`]. A caller
//!   that goes on from the element it inserted (the C keeps its pointer) takes
//!   [`OwnedTree::insert_get`], which lends the tree, shared, and the element now in it, or
//!   gives the box back with the equal element (the C's return value).
//! - `RBT_GENERATE_AUGMENT(name, type, field, cmp, augment)`: the adapter's `augment`
//!   recomputes one node's summary from itself and its children and says whether it changed;
//!   wherever `subr_tree.c` calls the callback this module walks up from the node while the
//!   summary changes, which is what `uvm_map_addr_augment`, the C's only augment callback,
//!   does itself. [`OwnedTree::augment`] is `RBT_AUGMENT`.
//! - `uvm_map_teardown`'s breadth-first walk that queues every entry on the dead queue
//!   without unlinking it, then `RBT_INIT` -> [`OwnedTree::drain_into`]: the leaves are
//!   detached one by one, each moved onto the list, in linear time; the order is the walk's,
//!   not the C's breadth-first one (nothing outside the map sees the order the entries die in).
//! - The free trees' links (`dfree.rbtree`, in the same union as the dead queue's) are a
//!   [`SecondaryEntry`] of their own, so a counted link survives the move onto a dead list
//!   and is undone by the selector's own destruction ([`SecondaryTree`]'s drop).
//! - N5.1: the buffer cache's `TAILQ`s, `LIST`s and `SIMPLEQ`s over `struct buf` (LZ's
//!   `queue_adapter!` lists of `&'static Buf`: `b_freelist`, `b_vnbufs`, `b_valist`,
//!   `b_bufq`, each insert and remove an `unsafe` block whose comment says the buffer stays in
//!   its pool item while linked) -> [`SecondaryList`]: `TAILQ_INSERT_HEAD`/`_TAIL`
//!   ([`SecondaryList::push_head`], [`SecondaryList::push_tail`]), `TAILQ_REMOVE`
//!   ([`SecondaryList::remove`]), `TAILQ_FIRST` and `TAILQ_REMOVE` of it
//!   ([`SecondaryList::pop_head`]), and `SIMPLEQ_INSERT_AFTER` of the element a walk passed
//!   (`bufq_simple_nscan`) as one call, [`SecondaryList::insert_before_first`], since a walk's
//!   element borrows the list the insertion changes. What links an element is a [`Member`],
//!   moved in and out with its count, or uncounted for a `'static` element
//!   ([`Member::of_static`]: the brief's `push_tail_static`), so a `LIST`/`TAILQ` holding
//!   both pool items and a driver's embedded buffers needs no second family.
//! - N5.3 (the name cache, the record locks): `TAILQ_INSERT_BEFORE`/`_AFTER` of a new
//!   element at one the list owns ([`OwnedList::insert_before`], [`OwnedList::insert_after`]:
//!   `lf_setlock`'s and `lf_split`'s locks) and `TAILQ_REMOVE` followed by an insertion of the
//!   same element ([`OwnedList::move_to_tail`], the LRU move of a name cache hit;
//!   [`OwnedList::move_before`], [`OwnedList::move_after`]): the element stays the list's, its
//!   count untouched, so a secondary may index it throughout. The position (`at`) and a moved
//!   element are given by reference, which a caller holds through a counted link
//!   ([`SecondaryRef`]) or a secondary of another lock part, never a borrow of the list; the
//!   list links again, and [`OwnedList::take`] now rebuilds a box from, the pointer it stored
//!   when it linked the element (`PoolBox::into_raw`'s), never the one taken from the caller's
//!   shared reference.
//! - N6.0 (for the mbuf chains of N6.1 and the socket buffers of N6.2): a singly-linked list
//!   whose links own the next element ([`OwnedSlist`] over [`SlistLink`]: `m_next`,
//!   `m_nextpkt`, `sb_mb`), with the C's O(1) tail (`ml_tail`, `sb_mbtail`): the element after
//!   one is its link's own box, so the chain owns itself and needs no entry, identity or
//!   count, and an element's 8-byte link costs an mbuf no more than the C's pointer
//!   (`OwnedList`'s entry would take 8 bytes of `MLEN`). The one raw word is the tail, which
//!   every change re-derives. Its walk is `next(e)` (the link's box), O(1) a step; a cursor
//!   cuts the chain after an element (`m_split`, `sbdrop`'s record) or takes out the next one,
//!   O(1) each.
//! - N6.1: the link by address. N6.0's `SlistLink` held an `Option<PoolBox<T>>`, two words (the
//!   item and its pool): two of them would have put the mbuf's header at 48 bytes and `MLEN` at
//!   208 where the C's are 32 and 224. An element's type now names its one pool
//!   ([`Pooled`]), so [`SlistLink`] keeps the item's pointer alone and a `take` rebuilds the
//!   box with `T::POOL` (a `set` refuses a box of another pool). A link outside any list (an
//!   mbuf's `m_next`, a packet header's tag chain) is a chain its owner walks and changes
//!   itself: [`SlistLink::get`], [`SlistLink::get_mut`], [`SlistLink::set`] and
//!   [`SlistLink::take`], O(1) each, the C's `m->m_next` read and written.

use core::cmp::Ordering;
use core::marker::PhantomData;
use core::mem::offset_of;
use core::pin::Pin;
use core::ptr::{self, NonNull};
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicUsize, Ordering as Mem,
};

use crate::assert::hal_panic;
use crate::cpu::trap::Faulted;
use crate::ds::link::Link;
use crate::mem::peek::Peek;
use crate::mem::pool::{BoxPool, PoolBox, Pooled};

/// `RB_BLACK`.
pub(super) const BLACK: u8 = 0;
/// `RB_RED`.
pub(super) const RED: u8 = 1;
/// The most counted links an element takes ([`OwnedEntry`]'s `indexed`): half the range, so
/// a count never wraps to 0 (I4), even while panics unwind.
const COUNT_LIMIT: u32 = u32::MAX / 2;

/// Declares `$name`, the [`OwnedAdapter`] of `$elem`'s field `$field` ordered by `$cmp` (a
/// function or a closure without captures, `fn(&$elem, &$elem) -> Ordering`), augmented by
/// `$aug` (`fn(&$elem, Option<&$elem>, Option<&$elem>) -> bool`) when given:
/// `owned_adapter!(pub ByAddr: VmMapEntry, link, cmp_start, augment = augment_fspace);`.
#[macro_export]
macro_rules! owned_adapter {
    ($(#[$meta:meta])* $vis:vis $name:ident: $elem:ty, $field:ident, $cmp:expr, augment = $aug:expr) => {
        $(#[$meta])*
        $vis struct $name;

        impl $crate::ds::owned::OwnedAdapter for $name {
            type Elem = $elem;
            const AUGMENTED: bool = true;
            fn entry(e: &$elem) -> &$crate::ds::owned::OwnedEntry<$elem> {
                &e.$field
            }
            fn cmp(a: &$elem, b: &$elem) -> ::core::cmp::Ordering {
                let f: fn(&$elem, &$elem) -> ::core::cmp::Ordering = $cmp;
                f(a, b)
            }
            fn augment(e: &$elem, l: ::core::option::Option<&$elem>, r: ::core::option::Option<&$elem>) -> bool {
                let f: fn(&$elem, ::core::option::Option<&$elem>, ::core::option::Option<&$elem>) -> bool = $aug;
                f(e, l, r)
            }
        }
    };
    ($(#[$meta:meta])* $vis:vis $name:ident: $elem:ty, $field:ident, $cmp:expr) => {
        $(#[$meta])*
        $vis struct $name;

        impl $crate::ds::owned::OwnedAdapter for $name {
            type Elem = $elem;
            fn entry(e: &$elem) -> &$crate::ds::owned::OwnedEntry<$elem> {
                &e.$field
            }
            fn cmp(a: &$elem, b: &$elem) -> ::core::cmp::Ordering {
                let f: fn(&$elem, &$elem) -> ::core::cmp::Ordering = $cmp;
                f(a, b)
            }
        }
    };
}

/// Declares `$name`, the [`SecondaryAdapter`] of the field `$field` of the elements of the
/// owning adapter `$owner`, ordered by `$cmp`:
/// `secondary_adapter!(pub ByFspace: ByAddr, free, cmp_fspace);`.
#[macro_export]
macro_rules! secondary_adapter {
    ($(#[$meta:meta])* $vis:vis $name:ident: $owner:ty, $field:ident, $cmp:expr) => {
        $(#[$meta])*
        $vis struct $name;

        impl $crate::ds::owned::SecondaryAdapter for $name {
            type Owner = $owner;
            fn entry(
                e: &$crate::ds::owned::Elem<Self>,
            ) -> &$crate::ds::owned::SecondaryEntry<$crate::ds::owned::Elem<Self>> {
                &e.$field
            }
            fn cmp(a: &$crate::ds::owned::Elem<Self>, b: &$crate::ds::owned::Elem<Self>) -> ::core::cmp::Ordering {
                let f: fn(&$crate::ds::owned::Elem<Self>, &$crate::ds::owned::Elem<Self>) -> ::core::cmp::Ordering = $cmp;
                f(a, b)
            }
        }
    };
}

/// The element type of a [`SecondaryAdapter`]: its owner adapter's.
pub type Elem<S> = <<S as SecondaryAdapter>::Owner as OwnedAdapter>::Elem;

/// An element's links in its owning container (`RBT_ENTRY` of the tree, or `TAILQ_ENTRY` of
/// the list: `left` is the previous element there and `right` the next), the identity of the
/// container that owns it, the pool it goes back to, and the count of the links to it from
/// secondaries.
pub struct OwnedEntry<T: 'static> {
    left: AtomicPtr<T>,
    right: AtomicPtr<T>,
    parent: AtomicPtr<T>,
    /// The identity of the owning container, 0 when the element is in none.
    owner: AtomicUsize,
    /// The pool the element goes back to, while it is owned.
    pool: Link<BoxPool<T>>,
    /// The links to the element from secondaries ([`SecondaryTree`], [`SecondaryRef`]).
    indexed: AtomicU32,
    color: AtomicU8,
}

impl<T: 'static> OwnedEntry<T> {
    /// An entry in no container.
    pub const fn new() -> Self {
        Self {
            left: AtomicPtr::new(ptr::null_mut()),
            right: AtomicPtr::new(ptr::null_mut()),
            parent: AtomicPtr::new(ptr::null_mut()),
            owner: AtomicUsize::new(0),
            pool: Link::new(),
            indexed: AtomicU32::new(0),
            color: AtomicU8::new(BLACK),
        }
    }

    /// Whether the element is owned by a container through this entry.
    pub fn is_linked(&self) -> bool {
        self.owner.load(Mem::Relaxed) != 0
    }

    /// The links to the element from secondaries now (a snapshot, for assertions).
    pub fn indexed(&self) -> u32 {
        self.indexed.load(Mem::Relaxed)
    }

    #[inline]
    fn view(&self) -> View<'_, T> {
        View {
            left: &self.left,
            right: &self.right,
            parent: &self.parent,
            color: &self.color,
        }
    }

    /// No links, no owner, no pool: the entry of an element given back.
    fn clear(&self) {
        put(&self.left, None);
        put(&self.right, None);
        put(&self.parent, None);
        self.color.store(BLACK, Mem::Relaxed);
        self.owner.store(0, Mem::Relaxed);
        self.pool.set(None);
    }

    /// One more counted link; a count past [`COUNT_LIMIT`] panics. One atomic add, not a
    /// compare-exchange loop (the buffer cache's hot path): the add is undone before the
    /// panic, so even a panic that unwinds (the host's) leaves the count at most
    /// `COUNT_LIMIT` plus the adds racing in that window, never near a wrap to 0, which would
    /// let the owner free a linked element (I4).
    fn count_up(&self) {
        if self.indexed.fetch_add(1, Mem::Relaxed) >= COUNT_LIMIT {
            self.indexed.fetch_sub(1, Mem::Relaxed);
            hal_panic(format_args!("OwnedEntry: too many secondary links"));
        }
    }

    /// One counted link fewer; a count already 0 is a broken secondary, `panic` (the
    /// subtraction undone first, the count left at 0).
    fn count_down(&self) {
        if self.indexed.fetch_sub(1, Mem::Relaxed) == 0 {
            self.indexed.fetch_add(1, Mem::Relaxed);
            hal_panic(format_args!(
                "OwnedEntry: a secondary link that was not counted"
            ));
        }
    }
}

impl<T: 'static> Default for OwnedEntry<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// An element's links in one secondary tree (`RBT_ENTRY`: the selectors' `dfree.rbtree`) or
/// list (`TAILQ_ENTRY`: `left` is the previous element there and `right` the next) and the
/// identity of the container it is in.
pub struct SecondaryEntry<T: 'static> {
    left: AtomicPtr<T>,
    right: AtomicPtr<T>,
    parent: AtomicPtr<T>,
    /// The identity of the secondary container, 0 when the element is in none.
    owner: AtomicUsize,
    color: AtomicU8,
    /// On a [`SecondaryList`]: the link is uncounted, the element a `'static` one
    /// ([`Member::of_static`]). Always false in a tree.
    uncounted: AtomicBool,
}

impl<T: 'static> SecondaryEntry<T> {
    /// An entry in no container.
    pub const fn new() -> Self {
        Self {
            left: AtomicPtr::new(ptr::null_mut()),
            right: AtomicPtr::new(ptr::null_mut()),
            parent: AtomicPtr::new(ptr::null_mut()),
            owner: AtomicUsize::new(0),
            color: AtomicU8::new(BLACK),
            uncounted: AtomicBool::new(false),
        }
    }

    /// Whether the element is in a secondary container through this entry.
    pub fn is_linked(&self) -> bool {
        self.owner.load(Mem::Relaxed) != 0
    }

    #[inline]
    fn view(&self) -> View<'_, T> {
        View {
            left: &self.left,
            right: &self.right,
            parent: &self.parent,
            color: &self.color,
        }
    }

    fn clear(&self) {
        put(&self.left, None);
        put(&self.right, None);
        put(&self.parent, None);
        self.color.store(BLACK, Mem::Relaxed);
        self.owner.store(0, Mem::Relaxed);
        self.uncounted.store(false, Mem::Relaxed);
    }
}

impl<T: 'static> Default for SecondaryEntry<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// The links of one node as the red-black engine sees them.
#[derive(Clone, Copy)]
pub(super) struct View<'a, T: 'static> {
    left: &'a AtomicPtr<T>,
    right: &'a AtomicPtr<T>,
    parent: &'a AtomicPtr<T>,
    color: &'a AtomicU8,
}

impl<'a, T: 'static> View<'a, T> {
    /// The view of a node whose links are these cells: [`crate::ds::pintree`]'s entry, the
    /// engine's one user outside this module.
    #[inline]
    pub(super) const fn new(
        left: &'a AtomicPtr<T>,
        right: &'a AtomicPtr<T>,
        parent: &'a AtomicPtr<T>,
        color: &'a AtomicU8,
    ) -> Self {
        Self {
            left,
            right,
            parent,
            color,
        }
    }

    #[inline]
    pub(super) fn left(&self) -> Option<NonNull<T>> {
        get(self.left)
    }

    #[inline]
    pub(super) fn right(&self) -> Option<NonNull<T>> {
        get(self.right)
    }

    #[inline]
    pub(super) fn parent(&self) -> Option<NonNull<T>> {
        get(self.parent)
    }

    #[inline]
    pub(super) fn color(&self) -> u8 {
        self.color.load(Mem::Relaxed)
    }

    #[inline]
    fn set_color(&self, c: u8) {
        self.color.store(c, Mem::Relaxed);
    }
}

/// A red-black tree of `A::Elem`s that owns them (`RBT_HEAD` of uvm's address tree).
pub struct OwnedTree<A: OwnedAdapter> {
    root: AtomicPtr<A::Elem>,
    /// The tree's identity (I2), drawn at the first insertion; 0 before.
    id: usize,
    /// I5.
    poisoned: AtomicBool,
    /// The tree owns the elements' boxes: `Send` and `Sync` as they are.
    _owns: PhantomData<PoolBox<A::Elem>>,
    _adapter: PhantomData<fn() -> A>,
}

impl<A: OwnedAdapter> OwnedTree<A> {
    /// `RBT_INITIALIZER`: an empty tree.
    pub const fn new() -> Self {
        Self {
            root: AtomicPtr::new(ptr::null_mut()),
            id: 0,
            poisoned: AtomicBool::new(false),
            _owns: PhantomData,
            _adapter: PhantomData,
        }
    }

    /// The element `p` names (a pointer of this tree, I3).
    #[inline]
    fn node(&self, p: NonNull<A::Elem>) -> &A::Elem {
        owned_ref(self, p)
    }

    /// `e`'s entry, checked to be this tree's (I2); `panic` otherwise.
    #[inline]
    fn ent<'e>(&self, e: &'e A::Elem, what: &str) -> &'e OwnedEntry<A::Elem> {
        let ent = entry_of::<A>(e);
        if self.id == 0 || ent.owner.load(Mem::Relaxed) != self.id {
            not_in_tree(what);
        }
        ent
    }

    #[inline]
    fn check(&self, what: &str) {
        if self.poisoned.load(Mem::Relaxed) {
            poisoned(what);
        }
    }

    /// `RBT_EMPTY`.
    pub fn is_empty(&self) -> bool {
        self.check("RBT_EMPTY");
        get(&self.root).is_none()
    }

    /// `RBT_ROOT`.
    pub fn root(&self) -> Option<&A::Elem> {
        self.check("RBT_ROOT");
        get(&self.root).map(|p| self.node(p))
    }

    /// Whether `e` is in this tree.
    pub fn contains(&self, e: &A::Elem) -> bool {
        self.check("OwnedTree::contains");
        self.id != 0 && entry_of::<A>(e).owner.load(Mem::Relaxed) == self.id
    }

    /// `RBT_LEFT(e)`; `e` must be in this tree.
    pub fn left(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("RBT_LEFT");
        get(&self.ent(e, "RBT_LEFT").left).map(|p| self.node(p))
    }

    /// `RBT_RIGHT(e)`; `e` must be in this tree.
    pub fn right(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("RBT_RIGHT");
        get(&self.ent(e, "RBT_RIGHT").right).map(|p| self.node(p))
    }

    /// `RBT_PARENT(e)`; `e` must be in this tree.
    pub fn parent(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("RBT_PARENT");
        get(&self.ent(e, "RBT_PARENT").parent).map(|p| self.node(p))
    }

    /// `RBT_MIN`: the first element in order.
    pub fn min(&self) -> Option<&A::Elem> {
        self.check("RBT_MIN");
        rb_min(self, get(&self.root)?).map(|p| self.node(p))
    }

    /// `RBT_MAX`: the last element in order.
    pub fn max(&self) -> Option<&A::Elem> {
        self.check("RBT_MAX");
        rb_max(self, get(&self.root)?).map(|p| self.node(p))
    }

    /// `RBT_NEXT(e)`: the element after `e` in order; `e` must be in this tree.
    pub fn next(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("RBT_NEXT");
        let v = self.ent(e, "RBT_NEXT").view();
        rb_next_from(self, NonNull::from(e), &v).map(|p| self.node(p))
    }

    /// `RBT_PREV(e)`: the element before `e` in order; `e` must be in this tree.
    pub fn prev(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("RBT_PREV");
        let v = self.ent(e, "RBT_PREV").view();
        rb_prev_from(self, NonNull::from(e), &v).map(|p| self.node(p))
    }

    /// `RBT_FIND(key)`: the element equal to `key` in the tree's order.
    pub fn find(&self, key: &A::Elem) -> Option<&A::Elem> {
        self.find_by(|n| A::cmp(key, n))
    }

    /// `RBT_NFIND(key)`: the first element not before `key`.
    pub fn nfind(&self, key: &A::Elem) -> Option<&A::Elem> {
        self.nfind_by(|n| A::cmp(key, n))
    }

    /// `RBT_FIND` without a key element: `key_vs(n)` is the key compared with node `n` (the
    /// C's `cmp(key, n)`).
    pub fn find_by(&self, key_vs: impl FnMut(&A::Elem) -> Ordering) -> Option<&A::Elem> {
        self.check("RBT_FIND");
        self.search(key_vs).map(|p| self.node(p))
    }

    /// `RBT_NFIND` without a key element (see [`OwnedTree::find_by`]).
    pub fn nfind_by(&self, mut key_vs: impl FnMut(&A::Elem) -> Ordering) -> Option<&A::Elem> {
        self.check("RBT_NFIND");
        let mut n = get(&self.root);
        let mut res = None;
        while let Some(x) = n {
            let v = self.view(x);
            n = match key_vs(self.node(x)) {
                Ordering::Less => {
                    res = Some(x);
                    v.left()
                }
                Ordering::Greater => v.right(),
                Ordering::Equal => return Some(self.node(x)),
            };
        }
        res.map(|p| self.node(p))
    }

    /// The node equal to the key, by `key_vs(n)`.
    fn search(&self, mut key_vs: impl FnMut(&A::Elem) -> Ordering) -> Option<NonNull<A::Elem>> {
        let mut n = get(&self.root);
        while let Some(x) = n {
            let v = self.view(x);
            n = match key_vs(self.node(x)) {
                Ordering::Less => v.left(),
                Ordering::Greater => v.right(),
                Ordering::Equal => return Some(x),
            };
        }
        None
    }

    /// The elements in order (`RBT_FOREACH`).
    pub fn iter(&self) -> Iter<'_, A> {
        self.check("RBT_FOREACH");
        Iter {
            tree: self,
            next: get(&self.root).and_then(|r| rb_min(self, r)),
        }
    }

    /// `RBT_INSERT(e)`: puts `e` in the tree and returns `None`, or gives `e` back when an
    /// element that compares equal is there (the C returns that element: [`OwnedTree::find`]
    /// of the box gives it).
    pub fn insert(&mut self, e: PoolBox<A::Elem>) -> Option<PoolBox<A::Elem>> {
        self.link(e).err().map(|(back, _)| back)
    }

    /// `RBT_INSERT(e)` as [`OwnedTree::insert`], lending what the C's caller keeps: the tree,
    /// shared, and the element now in it (the pointer `uvm_map_fix_space` goes on with), or,
    /// when an element that compares equal is there, `e`'s box and that element (the C's
    /// return value).
    #[allow(clippy::type_complexity, reason = "the two outcomes of RBT_INSERT")]
    pub fn insert_get(
        &mut self,
        e: PoolBox<A::Elem>,
    ) -> Result<(&Self, &A::Elem), (PoolBox<A::Elem>, &A::Elem)> {
        match self.link(e) {
            Ok(p) => {
                let tree: &Self = self;
                Ok((tree, tree.node(p)))
            }
            Err((back, x)) => Err((back, self.node(x))),
        }
    }

    /// `RBT_INSERT`'s work: the element linked (its pointer), or its box given back with the
    /// equal node's pointer.
    #[allow(clippy::type_complexity, reason = "the two outcomes of RBT_INSERT")]
    fn link(
        &mut self,
        e: PoolBox<A::Elem>,
    ) -> Result<NonNull<A::Elem>, (PoolBox<A::Elem>, NonNull<A::Elem>)> {
        self.check("RBT_INSERT");
        let ent = entry_of::<A>(&e);
        if ent.is_linked() || ent.indexed() != 0 {
            hal_panic(format_args!(
                "RBT_INSERT: the element is in a container already"
            ));
        }
        // The search, before anything changes (the adapter's `cmp` may panic).
        let mut parent = None;
        let mut went = Ordering::Equal;
        let mut n = get(&self.root);
        while let Some(x) = n {
            parent = Some(x);
            went = A::cmp(&e, self.node(x));
            n = match went {
                Ordering::Less => self.view(x).left(),
                Ordering::Greater => self.view(x).right(),
                Ordering::Equal => return Err((e, x)),
            };
        }
        if self.id == 0 {
            self.id = fresh_id();
        }
        let id = self.id;
        let (p, pool) = PoolBox::into_raw(e);
        let changing = Mutating(&self.poisoned);
        // The element is this tree's from here (I1): the box is consumed.
        let ent = entry_of::<A>(self.node(p));
        if ent.is_linked() {
            hal_panic(format_args!(
                "RBT_INSERT: the element is in a container already"
            ));
        }
        ent.owner.store(id, Mem::Relaxed);
        ent.pool.set(Some(pool));
        rb_link(self, p, parent, went);
        core::mem::forget(changing);
        Ok(p)
    }

    /// `RBT_REMOVE` of the element equal to the key (`key_vs`, as [`OwnedTree::find_by`]):
    /// the element's box, `None` when no element is equal. Panics while a secondary links the
    /// element (I4: it must leave the free tree first).
    pub fn take_by(
        &mut self,
        key_vs: impl FnMut(&A::Elem) -> Ordering,
    ) -> Option<PoolBox<A::Elem>> {
        self.check("RBT_REMOVE");
        let x = self.search(key_vs)?;
        let ent = self.ent(self.node(x), "RBT_REMOVE");
        if ent.indexed() != 0 {
            hal_panic(format_args!(
                "RBT_REMOVE: the element is still linked from a secondary tree"
            ));
        }
        let changing = Mutating(&self.poisoned);
        rb_remove(self, x);
        // The removal ran the adapter's code (`entry`, and `augment` on the element itself:
        // `rbe_if_augment(parent)` with the successor `old`'s right child), which may have
        // linked the element from a secondary meanwhile. Looked at again with nothing run in
        // between from here to the box: a late link panics with the tree poisoned (I5), the
        // element never given back, so the link it holds stays valid (I4).
        if ent.indexed() != 0 {
            hal_panic(format_args!(
                "RBT_REMOVE: the element was linked from a secondary while being removed"
            ));
        }
        let pool = ent.pool.get();
        ent.clear();
        core::mem::forget(changing);
        let Some(pool) = pool else {
            hal_panic(format_args!(
                "RBT_REMOVE: an owned element without its pool"
            ));
        };
        Some(reclaim(x, pool))
    }

    /// `RBT_AUGMENT(e)`: `e`'s summary recomputed after its own value changed, and its
    /// ancestors' while theirs change; `e` must be in this tree. A tree that is not augmented
    /// does nothing.
    pub fn augment(&self, e: &A::Elem) {
        self.check("RBT_AUGMENT");
        self.ent(e, "RBT_AUGMENT");
        if A::AUGMENTED {
            let changing = Mutating(&self.poisoned);
            self.augment_walk(NonNull::from(e));
            core::mem::forget(changing);
        }
    }

    /// Moves every element of the tree onto the tail of `dead`, in linear time, without
    /// rebalancing (`uvm_map_teardown`'s walk and `RBT_INIT`): the tree is empty afterwards.
    /// Counted links stay counted: the elements are still owned, by the list.
    pub fn drain_into(&mut self, dead: &mut OwnedList<A>) {
        self.check("OwnedTree::drain_into");
        dead.check("OwnedTree::drain_into");
        if get(&self.root).is_none() {
            return;
        }
        if dead.id == 0 {
            dead.id = fresh_id();
        }
        let changing = Mutating(&self.poisoned);
        let changing_dead = Mutating(&dead.poisoned);
        let mut cur = get(&self.root);
        put(&self.root, None);
        while let Some(x) = cur {
            let v = self.view(x);
            if let Some(l) = v.left() {
                cur = Some(l);
                continue;
            }
            if let Some(r) = v.right() {
                cur = Some(r);
                continue;
            }
            // A leaf: detached from its parent, then moved onto the list.
            let p = v.parent();
            if let Some(p) = p {
                let pv = self.view(p);
                if pv.left() == Some(x) {
                    put(pv.left, None);
                } else {
                    put(pv.right, None);
                }
            }
            let ent = self.ent(self.node(x), "OwnedTree::drain_into");
            put(&ent.parent, None);
            ent.color.store(BLACK, Mem::Relaxed);
            ent.owner.store(dead.id, Mem::Relaxed);
            dead.link_tail(x);
            cur = p;
        }
        core::mem::forget(changing_dead);
        core::mem::forget(changing);
    }

    /// `rbe_augment` as uvm's callback does it: `x`'s summary, then its ancestors' while they
    /// change.
    fn augment_walk(&self, x: NonNull<A::Elem>) {
        let mut x = x;
        loop {
            let e = self.node(x);
            let v = self.view(x);
            let l = v.left().map(|p| self.node(p));
            let r = v.right().map(|p| self.node(p));
            if !A::augment(e, l, r) {
                return;
            }
            match v.parent() {
                Some(p) => x = p,
                None => return,
            }
        }
    }
}

impl<'s, A: OwnedAdapter> IntoIterator for &'s OwnedTree<A> {
    type Item = &'s A::Elem;
    type IntoIter = Iter<'s, A>;

    fn into_iter(self) -> Iter<'s, A> {
        self.iter()
    }
}

impl<A: OwnedAdapter> Default for OwnedTree<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: OwnedAdapter> Drop for OwnedTree<A> {
    /// Frees every element still in the tree; panics on one a secondary still links (I4),
    /// which is then never freed. A poisoned tree leaks what it holds (I5).
    fn drop(&mut self) {
        if self.poisoned.load(Mem::Relaxed) || get(&self.root).is_none() {
            return;
        }
        let mut dead = OwnedList::new();
        self.drain_into(&mut dead);
    }
}

/// The iterator of [`OwnedTree::iter`].
pub struct Iter<'s, A: OwnedAdapter> {
    tree: &'s OwnedTree<A>,
    next: Option<NonNull<A::Elem>>,
}

impl<'s, A: OwnedAdapter> Iterator for Iter<'s, A> {
    type Item = &'s A::Elem;

    fn next(&mut self) -> Option<&'s A::Elem> {
        let x = self.next?;
        self.next = rb_next(self.tree, x);
        Some(self.tree.node(x))
    }
}

/// A tail queue of `A::Elem`s that owns them (`TAILQ_HEAD` of uvm's dead queue): `push` at
/// the tail, `pop` at the head, over the same [`OwnedEntry`] as the tree.
pub struct OwnedList<A: OwnedAdapter> {
    head: AtomicPtr<A::Elem>,
    tail: AtomicPtr<A::Elem>,
    /// The list's identity (I2), drawn at the first element; 0 before.
    id: usize,
    /// I5.
    poisoned: AtomicBool,
    /// The list owns the elements' boxes: `Send` and `Sync` as they are.
    _owns: PhantomData<PoolBox<A::Elem>>,
    _adapter: PhantomData<fn() -> A>,
}

impl<A: OwnedAdapter> OwnedList<A> {
    /// `TAILQ_HEAD_INITIALIZER`: an empty list.
    pub const fn new() -> Self {
        Self {
            head: AtomicPtr::new(ptr::null_mut()),
            tail: AtomicPtr::new(ptr::null_mut()),
            id: 0,
            poisoned: AtomicBool::new(false),
            _owns: PhantomData,
            _adapter: PhantomData,
        }
    }

    fn node(&self, p: NonNull<A::Elem>) -> &A::Elem {
        owned_ref(self, p)
    }

    /// `e`'s entry, checked to be this list's (I2); `panic` otherwise.
    fn ent<'e>(&self, e: &'e A::Elem, what: &str) -> &'e OwnedEntry<A::Elem> {
        let ent = entry_of::<A>(e);
        if self.id == 0 || ent.owner.load(Mem::Relaxed) != self.id {
            hal_panic(format_args!("{what}: the element is not on this list"));
        }
        ent
    }

    fn check(&self, what: &str) {
        if self.poisoned.load(Mem::Relaxed) {
            poisoned(what);
        }
    }

    /// `TAILQ_EMPTY`.
    pub fn is_empty(&self) -> bool {
        self.check("TAILQ_EMPTY");
        get(&self.head).is_none()
    }

    /// `TAILQ_FIRST`.
    pub fn first(&self) -> Option<&A::Elem> {
        self.check("TAILQ_FIRST");
        get(&self.head).map(|p| self.node(p))
    }

    /// `TAILQ_LAST`.
    pub fn last(&self) -> Option<&A::Elem> {
        self.check("TAILQ_LAST");
        get(&self.tail).map(|p| self.node(p))
    }

    /// `TAILQ_NEXT(e)`; `e` must be on this list.
    pub fn next(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("TAILQ_NEXT");
        get(&self.ent(e, "TAILQ_NEXT").right).map(|p| self.node(p))
    }

    /// `TAILQ_PREV(e)`; `e` must be on this list.
    pub fn prev(&self, e: &A::Elem) -> Option<&A::Elem> {
        self.check("TAILQ_PREV");
        get(&self.ent(e, "TAILQ_PREV").left).map(|p| self.node(p))
    }

    /// Whether `e` is on this list.
    pub fn contains(&self, e: &A::Elem) -> bool {
        self.check("OwnedList::contains");
        self.id != 0 && entry_of::<A>(e).owner.load(Mem::Relaxed) == self.id
    }

    /// The elements from the head (`TAILQ_FOREACH`).
    pub fn iter(&self) -> ListIter<'_, A> {
        self.check("TAILQ_FOREACH");
        ListIter {
            list: self,
            next: get(&self.head),
        }
    }

    /// `TAILQ_INSERT_TAIL(e)` (`DEAD_ENTRY_PUSH`).
    pub fn push(&mut self, e: PoolBox<A::Elem>) {
        self.check("TAILQ_INSERT_TAIL");
        let p = self.adopt(e, "TAILQ_INSERT_TAIL");
        let changing = Mutating(&self.poisoned);
        self.link_tail(p);
        core::mem::forget(changing);
    }

    /// `TAILQ_INSERT_BEFORE(at, e)`: `e`'s box linked just before `at`, an element of this
    /// list (`lf_setlock`'s insertion of a lock before the one it overlaps).
    pub fn insert_before(&mut self, at: &A::Elem, e: PoolBox<A::Elem>) {
        const W: &str = "TAILQ_INSERT_BEFORE";
        self.check(W);
        let atp = self.stored(at, W);
        let p = self.adopt(e, W);
        let changing = Mutating(&self.poisoned);
        self.link_before(p, atp, W);
        core::mem::forget(changing);
    }

    /// `TAILQ_INSERT_AFTER(head, at, e)`: `e`'s box linked just after `at`, an element of this
    /// list (`lf_split`'s new lock after the one it splits).
    pub fn insert_after(&mut self, at: &A::Elem, e: PoolBox<A::Elem>) {
        const W: &str = "TAILQ_INSERT_AFTER";
        self.check(W);
        let atp = self.stored(at, W);
        let p = self.adopt(e, W);
        let changing = Mutating(&self.poisoned);
        self.link_after(p, atp, W);
        core::mem::forget(changing);
    }

    /// `TAILQ_REMOVE(e)` then `TAILQ_INSERT_TAIL(e)` of an element of this list, which stays
    /// the list's throughout: the LRU move of a name cache hit (`cache_lookup`). The element's
    /// count is untouched, so a secondary may still link it (a directory's tree, a vnode's
    /// reverse list). Nothing moves when `e` is the tail.
    pub fn move_to_tail(&mut self, e: &A::Elem) {
        const W: &str = "TAILQ_REMOVE";
        self.check(W);
        let x = self.stored(e, W);
        if get(&self.tail) == Some(x) {
            return;
        }
        let changing = Mutating(&self.poisoned);
        self.unlink(x, W);
        self.link_tail(x);
        core::mem::forget(changing);
    }

    /// `TAILQ_REMOVE(e)` then `TAILQ_INSERT_BEFORE(at, e)` of two elements of this list (`e`
    /// stays the list's, its count untouched): `lf_setlock` moving a lock it linked earlier.
    /// `at` and `e` being one element is `panic`.
    pub fn move_before(&mut self, at: &A::Elem, e: &A::Elem) {
        const W: &str = "TAILQ_INSERT_BEFORE";
        self.check(W);
        let x = self.stored(e, W);
        let atp = self.stored(at, W);
        if x == atp {
            hal_panic(format_args!("{W}: an element moved next to itself"));
        }
        let changing = Mutating(&self.poisoned);
        self.unlink(x, W);
        self.link_before(x, atp, W);
        core::mem::forget(changing);
    }

    /// `TAILQ_REMOVE(e)` then `TAILQ_INSERT_AFTER(head, at, e)`, as [`OwnedList::move_before`].
    pub fn move_after(&mut self, at: &A::Elem, e: &A::Elem) {
        const W: &str = "TAILQ_INSERT_AFTER";
        self.check(W);
        let x = self.stored(e, W);
        let atp = self.stored(at, W);
        if x == atp {
            hal_panic(format_args!("{W}: an element moved next to itself"));
        }
        let changing = Mutating(&self.poisoned);
        self.unlink(x, W);
        self.link_after(x, atp, W);
        core::mem::forget(changing);
    }

    /// `TAILQ_FIRST` and `TAILQ_REMOVE` of it: the head's box, `None` when the list is empty.
    /// Panics while a secondary links the element (I4).
    pub fn pop(&mut self) -> Option<PoolBox<A::Elem>> {
        self.check("TAILQ_REMOVE");
        let x = get(&self.head)?;
        let ent = self.ent(self.node(x), "TAILQ_REMOVE");
        if ent.indexed() != 0 {
            hal_panic(format_args!(
                "TAILQ_REMOVE: the element is still linked from a secondary tree"
            ));
        }
        let changing = Mutating(&self.poisoned);
        let next = get(&ent.right);
        put(&self.head, next);
        match next {
            Some(n) => put(&self.ent(self.node(n), "TAILQ_REMOVE").left, None),
            None => put(&self.tail, None),
        }
        // The adapter's `entry` ran on the next element: looked at again with nothing run in
        // between from here to the box (as `OwnedTree::take_by`).
        if ent.indexed() != 0 {
            hal_panic(format_args!(
                "TAILQ_REMOVE: the element was linked from a secondary while being removed"
            ));
        }
        let pool = ent.pool.get();
        ent.clear();
        core::mem::forget(changing);
        let Some(pool) = pool else {
            hal_panic(format_args!(
                "TAILQ_REMOVE: an owned element without its pool"
            ));
        };
        Some(reclaim(x, pool))
    }

    /// `TAILQ_REMOVE(e)` (`SLIST_REMOVE` then `pool_put`) of the element `r` points at,
    /// wherever it is on the list: `r` uncounted, the element unlinked, its box given back. The
    /// reference is how a holder that dropped the list's lock kept the element (a knote being
    /// processed, `kern_event.c`'s `knote_drop`): an element that only a borrow of the list
    /// lends cannot be named across the `&mut self` this needs. Panics, before anything is
    /// changed, when `r` points at nothing or at an element this list does not own (I2), and
    /// while another secondary links the element (I4).
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the counted reference is a token the call consumes: taking it by value ends its use, as the C hands the element over"
    )]
    pub fn take(&mut self, r: SecondaryRef<A>) -> PoolBox<A::Elem> {
        self.check("TAILQ_REMOVE");
        let Some(x) = get(&r.to) else {
            hal_panic(format_args!(
                "TAILQ_REMOVE: the reference points at nothing"
            ));
        };
        let e = counted_ref(&r, x);
        let ent = self.ent(e, "TAILQ_REMOVE");
        if ent.indexed() != 1 {
            hal_panic(format_args!(
                "TAILQ_REMOVE: the element is still linked from a secondary tree"
            ));
        }
        // The pointer the list stored when it linked the element (`PoolBox::into_raw`'s): the
        // box is rebuilt from it, never from `r`'s (taken from a shared reference).
        let xs = self.stored(e, "TAILQ_REMOVE");
        let changing = Mutating(&self.poisoned);
        // From here the element is reached as this list's (its identity checked above, and
        // `&mut self` keeps any other change out): `r` gives its count back first.
        put(&r.to, None);
        ent.count_down();
        self.unlink(xs, "TAILQ_REMOVE");
        // The adapter's `entry` ran on the neighbours: looked at again with nothing run in
        // between from here to the box (as `pop`).
        if ent.indexed() != 0 {
            hal_panic(format_args!(
                "TAILQ_REMOVE: the element was linked from a secondary while being removed"
            ));
        }
        let pool = ent.pool.get();
        ent.clear();
        core::mem::forget(changing);
        let Some(pool) = pool else {
            hal_panic(format_args!(
                "TAILQ_REMOVE: an owned element without its pool"
            ));
        };
        reclaim(xs, pool)
    }

    /// The pointer to `e` this list stored when it linked it (its predecessor's `right` link,
    /// or the head): the one `PoolBox::into_raw` gave, with the item's whole provenance. A
    /// move links that pointer again and a removal rebuilds the box from it, so no pointer
    /// taken from a caller's shared reference is ever stored or turned into a box. `e` must be
    /// this list's (I2); a stored pointer that is not `e`'s address is a broken list, `panic`.
    fn stored(&self, e: &A::Elem, what: &str) -> NonNull<A::Elem> {
        let ent = self.ent(e, what);
        let p = match get(&ent.left) {
            Some(prev) => get(&self.ent(self.node(prev), what).right),
            None => get(&self.head),
        };
        match p {
            Some(p) if p == NonNull::from(e) => p,
            _ => hal_panic(format_args!("{what}: the list's links are broken")),
        }
    }

    /// The element of `e`'s box made this list's (I1: the box is consumed): its entry given
    /// the list's identity and the pool it goes back to, the pointer `PoolBox::into_raw`
    /// gave returned, not linked yet. An element in a container already, or counted, is
    /// refused before anything changes; one found linked once the box is consumed poisons the
    /// list (I5), as `push` always did.
    fn adopt(&mut self, e: PoolBox<A::Elem>, what: &str) -> NonNull<A::Elem> {
        let ent = entry_of::<A>(&e);
        if ent.is_linked() || ent.indexed() != 0 {
            hal_panic(format_args!(
                "{what}: the element is in a container already"
            ));
        }
        if self.id == 0 {
            self.id = fresh_id();
        }
        let id = self.id;
        let (p, pool) = PoolBox::into_raw(e);
        let changing = Mutating(&self.poisoned);
        // The element is this list's from here (I1): the box is consumed.
        let ent = entry_of::<A>(self.node(p));
        if ent.is_linked() {
            hal_panic(format_args!(
                "{what}: the element is in a container already"
            ));
        }
        ent.owner.store(id, Mem::Relaxed);
        ent.pool.set(Some(pool));
        core::mem::forget(changing);
        p
    }

    /// Unlinks `x`, a pointer this list stored, from its neighbours (or the ends); its entry
    /// keeps the list's identity, its pool and its count, with no links: the element is still
    /// the list's (a move links it again, a removal clears it).
    fn unlink(&self, x: NonNull<A::Elem>, what: &str) {
        let ent = self.ent(self.node(x), what);
        let prev = get(&ent.left);
        let next = get(&ent.right);
        if (prev.is_none() && get(&self.head) != Some(x))
            || (next.is_none() && get(&self.tail) != Some(x))
        {
            hal_panic(format_args!("{what}: the list's ends are broken"));
        }
        match prev {
            Some(p) => put(&self.ent(self.node(p), what).right, next),
            None => put(&self.head, next),
        }
        match next {
            Some(n) => put(&self.ent(self.node(n), what).left, prev),
            None => put(&self.tail, prev),
        }
        put(&ent.left, None);
        put(&ent.right, None);
    }

    /// Links `x`, whose entry carries this list's identity and no links, just before `at` (a
    /// pointer this list stored).
    fn link_before(&self, x: NonNull<A::Elem>, at: NonNull<A::Elem>, what: &str) {
        let ent = self.ent(self.node(x), what);
        let aent = self.ent(self.node(at), what);
        let prev = get(&aent.left);
        put(&ent.left, prev);
        put(&ent.right, Some(at));
        match prev {
            Some(p) => put(&self.ent(self.node(p), what).right, Some(x)),
            None => put(&self.head, Some(x)),
        }
        put(&aent.left, Some(x));
    }

    /// Links `x`, whose entry carries this list's identity and no links, just after `at` (a
    /// pointer this list stored).
    fn link_after(&self, x: NonNull<A::Elem>, at: NonNull<A::Elem>, what: &str) {
        let ent = self.ent(self.node(x), what);
        let aent = self.ent(self.node(at), what);
        let next = get(&aent.right);
        put(&ent.left, Some(at));
        put(&ent.right, next);
        match next {
            Some(n) => put(&self.ent(self.node(n), what).left, Some(x)),
            None => put(&self.tail, Some(x)),
        }
        put(&aent.right, Some(x));
    }

    /// Links `x`, whose entry carries this list's identity already, at the tail.
    fn link_tail(&self, x: NonNull<A::Elem>) {
        let ent = self.ent(self.node(x), "TAILQ_INSERT_TAIL");
        let tail = get(&self.tail);
        put(&ent.left, tail);
        put(&ent.right, None);
        match tail {
            Some(t) => put(&self.ent(self.node(t), "TAILQ_INSERT_TAIL").right, Some(x)),
            None => put(&self.head, Some(x)),
        }
        put(&self.tail, Some(x));
    }
}

impl<'s, A: OwnedAdapter> IntoIterator for &'s OwnedList<A> {
    type Item = &'s A::Elem;
    type IntoIter = ListIter<'s, A>;

    fn into_iter(self) -> ListIter<'s, A> {
        self.iter()
    }
}

impl<A: OwnedAdapter> Default for OwnedList<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: OwnedAdapter> Drop for OwnedList<A> {
    /// Frees every element still on the list, from the head; panics on one a secondary still
    /// links (I4), which is then never freed, nor are those after it. A poisoned list leaks
    /// what it holds (I5).
    fn drop(&mut self) {
        if self.poisoned.load(Mem::Relaxed) {
            return;
        }
        while let Some(b) = self.pop() {
            drop(b);
        }
    }
}

/// The iterator of [`OwnedList::iter`].
pub struct ListIter<'s, A: OwnedAdapter> {
    list: &'s OwnedList<A>,
    next: Option<NonNull<A::Elem>>,
}

impl<'s, A: OwnedAdapter> Iterator for ListIter<'s, A> {
    type Item = &'s A::Elem;

    fn next(&mut self) -> Option<&'s A::Elem> {
        let x = self.next?;
        let e = self.list.node(x);
        self.next = get(&self.list.ent(e, "TAILQ_FOREACH").right);
        Some(e)
    }
}

/// A red-black tree of elements that owning containers own (`uaddr_free_rbtree`: a
/// selector's free tree): it links them through their [`SecondaryEntry`] and counts each link
/// in their [`OwnedEntry`], so their owner keeps them while they are here (I4).
pub struct SecondaryTree<S: SecondaryAdapter> {
    root: AtomicPtr<Elem<S>>,
    /// The tree's identity (I2), drawn at the first insertion; 0 before.
    id: usize,
    /// I5.
    poisoned: AtomicBool,
    _adapter: PhantomData<fn() -> S>,
}

impl<S: SecondaryAdapter> SecondaryTree<S> {
    /// `RBT_INITIALIZER`: an empty tree.
    pub const fn new() -> Self {
        Self {
            root: AtomicPtr::new(ptr::null_mut()),
            id: 0,
            poisoned: AtomicBool::new(false),
            _adapter: PhantomData,
        }
    }

    #[inline]
    fn node(&self, p: NonNull<Elem<S>>) -> &Elem<S> {
        counted_ref(self, p)
    }

    /// `e`'s secondary entry, checked to be this tree's (I2); `panic` otherwise.
    #[inline]
    fn ent<'e>(&self, e: &'e Elem<S>, what: &str) -> &'e SecondaryEntry<Elem<S>> {
        let ent = secondary_entry_of::<S>(e);
        if self.id == 0 || ent.owner.load(Mem::Relaxed) != self.id {
            not_in_tree(what);
        }
        ent
    }

    #[inline]
    fn check(&self, what: &str) {
        if self.poisoned.load(Mem::Relaxed) {
            poisoned(what);
        }
    }

    /// `RBT_EMPTY`.
    pub fn is_empty(&self) -> bool {
        self.check("RBT_EMPTY");
        get(&self.root).is_none()
    }

    /// `RBT_ROOT`.
    pub fn root(&self) -> Option<&Elem<S>> {
        self.check("RBT_ROOT");
        get(&self.root).map(|p| self.node(p))
    }

    /// Whether `e` is in this tree.
    pub fn contains(&self, e: &Elem<S>) -> bool {
        self.check("SecondaryTree::contains");
        self.id != 0 && secondary_entry_of::<S>(e).owner.load(Mem::Relaxed) == self.id
    }

    /// `RBT_LEFT(e)`; `e` must be in this tree.
    pub fn left(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("RBT_LEFT");
        get(&self.ent(e, "RBT_LEFT").left).map(|p| self.node(p))
    }

    /// `RBT_RIGHT(e)`; `e` must be in this tree.
    pub fn right(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("RBT_RIGHT");
        get(&self.ent(e, "RBT_RIGHT").right).map(|p| self.node(p))
    }

    /// `RBT_PARENT(e)`; `e` must be in this tree.
    pub fn parent(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("RBT_PARENT");
        get(&self.ent(e, "RBT_PARENT").parent).map(|p| self.node(p))
    }

    /// `RBT_MIN`.
    pub fn min(&self) -> Option<&Elem<S>> {
        self.check("RBT_MIN");
        rb_min(self, get(&self.root)?).map(|p| self.node(p))
    }

    /// `RBT_MAX`.
    pub fn max(&self) -> Option<&Elem<S>> {
        self.check("RBT_MAX");
        rb_max(self, get(&self.root)?).map(|p| self.node(p))
    }

    /// `RBT_NEXT(e)`; `e` must be in this tree.
    pub fn next(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("RBT_NEXT");
        let v = self.ent(e, "RBT_NEXT").view();
        rb_next_from(self, NonNull::from(e), &v).map(|p| self.node(p))
    }

    /// `RBT_PREV(e)`; `e` must be in this tree.
    pub fn prev(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("RBT_PREV");
        let v = self.ent(e, "RBT_PREV").view();
        rb_prev_from(self, NonNull::from(e), &v).map(|p| self.node(p))
    }

    /// `RBT_FIND` without a key element (see [`OwnedTree::find_by`]).
    pub fn find_by(&self, mut key_vs: impl FnMut(&Elem<S>) -> Ordering) -> Option<&Elem<S>> {
        self.check("RBT_FIND");
        let mut n = get(&self.root);
        while let Some(x) = n {
            let v = self.view(x);
            n = match key_vs(self.node(x)) {
                Ordering::Less => v.left(),
                Ordering::Greater => v.right(),
                Ordering::Equal => return Some(self.node(x)),
            };
        }
        None
    }

    /// `RBT_NFIND` without a key element (see [`OwnedTree::find_by`]).
    pub fn nfind_by(&self, mut key_vs: impl FnMut(&Elem<S>) -> Ordering) -> Option<&Elem<S>> {
        self.check("RBT_NFIND");
        let mut n = get(&self.root);
        let mut res = None;
        while let Some(x) = n {
            let v = self.view(x);
            n = match key_vs(self.node(x)) {
                Ordering::Less => {
                    res = Some(x);
                    v.left()
                }
                Ordering::Greater => v.right(),
                Ordering::Equal => return Some(self.node(x)),
            };
        }
        res.map(|p| self.node(p))
    }

    /// The elements in order (`RBT_FOREACH`).
    pub fn iter(&self) -> SecondaryIter<'_, S> {
        self.check("RBT_FOREACH");
        SecondaryIter {
            tree: self,
            next: get(&self.root).and_then(|r| rb_min(self, r)),
        }
    }

    /// `RBT_INSERT(e)`: links `e`, which an owning container must own, and counts the link;
    /// `None`, or the element already there that compares equal (`e` left out, uncounted).
    pub fn insert(&mut self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("RBT_INSERT");
        let sent = secondary_entry_of::<S>(e);
        if sent.is_linked() {
            hal_panic(format_args!(
                "RBT_INSERT: the element is in a secondary tree already"
            ));
        }
        let owner = entry_of::<S::Owner>(e);
        if !owner.is_linked() {
            hal_panic(format_args!(
                "RBT_INSERT: a secondary tree links only an element a container owns"
            ));
        }
        let mut parent = None;
        let mut went = Ordering::Equal;
        let mut n = get(&self.root);
        while let Some(x) = n {
            parent = Some(x);
            went = S::cmp(e, self.node(x));
            n = match went {
                Ordering::Less => self.view(x).left(),
                Ordering::Greater => self.view(x).right(),
                Ordering::Equal => return Some(self.node(x)),
            };
        }
        if self.id == 0 {
            self.id = fresh_id();
        }
        // The claim: from no secondary to this one, or another secondary under another lock
        // got there first (the check above raced): refused before anything changes.
        if sent
            .owner
            .compare_exchange(0, self.id, Mem::Relaxed, Mem::Relaxed)
            .is_err()
        {
            hal_panic(format_args!(
                "RBT_INSERT: the element was linked from a secondary meanwhile"
            ));
        }
        let changing = Mutating(&self.poisoned);
        owner.count_up();
        rb_link(self, NonNull::from(e), parent, went);
        core::mem::forget(changing);
        None
    }

    /// `RBT_REMOVE(e)`: unlinks `e` and uncounts the link; `e` must be in this tree.
    pub fn remove(&mut self, e: &Elem<S>) {
        self.check("RBT_REMOVE");
        let ent = self.ent(e, "RBT_REMOVE");
        let changing = Mutating(&self.poisoned);
        rb_remove(self, NonNull::from(e));
        ent.clear();
        entry_of::<S::Owner>(e).count_down();
        core::mem::forget(changing);
    }

    /// Unlinks every element and uncounts its link, in linear time (`RBT_INIT` of a
    /// selector's tree when it is destroyed): the tree is empty afterwards.
    pub fn clear(&mut self) {
        self.check("SecondaryTree::clear");
        let changing = Mutating(&self.poisoned);
        let mut cur = get(&self.root);
        put(&self.root, None);
        while let Some(x) = cur {
            let v = self.view(x);
            if let Some(l) = v.left() {
                cur = Some(l);
                continue;
            }
            if let Some(r) = v.right() {
                cur = Some(r);
                continue;
            }
            let p = v.parent();
            if let Some(p) = p {
                let pv = self.view(p);
                if pv.left() == Some(x) {
                    put(pv.left, None);
                } else {
                    put(pv.right, None);
                }
            }
            let e = self.node(x);
            self.ent(e, "SecondaryTree::clear").clear();
            entry_of::<S::Owner>(e).count_down();
            cur = p;
        }
        core::mem::forget(changing);
    }
}

impl<'s, S: SecondaryAdapter> IntoIterator for &'s SecondaryTree<S> {
    type Item = &'s Elem<S>;
    type IntoIter = SecondaryIter<'s, S>;

    fn into_iter(self) -> SecondaryIter<'s, S> {
        self.iter()
    }
}

impl<S: SecondaryAdapter> Default for SecondaryTree<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: SecondaryAdapter> Drop for SecondaryTree<S> {
    /// Unlinks and uncounts every element ([`SecondaryTree::clear`]). A poisoned tree keeps
    /// its counts, so the owners of its elements never free them (I4, I5).
    fn drop(&mut self) {
        if !self.poisoned.load(Mem::Relaxed) {
            self.clear();
        }
    }
}

/// The iterator of [`SecondaryTree::iter`].
pub struct SecondaryIter<'s, S: SecondaryAdapter> {
    tree: &'s SecondaryTree<S>,
    next: Option<NonNull<Elem<S>>>,
}

impl<'s, S: SecondaryAdapter> Iterator for SecondaryIter<'s, S> {
    type Item = &'s Elem<S>;

    fn next(&mut self) -> Option<&'s Elem<S>> {
        let x = self.next?;
        self.next = rb_next(self.tree, x);
        Some(self.tree.node(x))
    }
}

/// A tail queue of elements that owning containers own or that live for ever (`TAILQ_HEAD`
/// of the buffer cache's queues): it links them through their [`SecondaryEntry`], each link a
/// [`Member`] moved in by a push and out by [`SecondaryList::pop_head`] or
/// [`SecondaryList::remove`], so an owned element's owner keeps it while it is here (I4).
pub struct SecondaryList<S: SecondaryAdapter> {
    head: AtomicPtr<Elem<S>>,
    tail: AtomicPtr<Elem<S>>,
    /// The list's identity (I2), drawn at the first element; 0 before.
    id: usize,
    /// I5.
    poisoned: AtomicBool,
    _adapter: PhantomData<fn() -> S>,
}

impl<S: SecondaryAdapter> SecondaryList<S> {
    /// `TAILQ_HEAD_INITIALIZER`: an empty list.
    pub const fn new() -> Self {
        Self {
            head: AtomicPtr::new(ptr::null_mut()),
            tail: AtomicPtr::new(ptr::null_mut()),
            id: 0,
            poisoned: AtomicBool::new(false),
            _adapter: PhantomData,
        }
    }

    #[inline]
    fn node(&self, p: NonNull<Elem<S>>) -> &Elem<S> {
        counted_ref(self, p)
    }

    /// `e`'s secondary entry, checked to be this list's (I2); `panic` otherwise.
    #[inline]
    fn ent<'e>(&self, e: &'e Elem<S>, what: &str) -> &'e SecondaryEntry<Elem<S>> {
        let ent = secondary_entry_of::<S>(e);
        if self.id == 0 || ent.owner.load(Mem::Relaxed) != self.id {
            hal_panic(format_args!("{what}: the element is not on this list"));
        }
        ent
    }

    #[inline]
    fn check(&self, what: &str) {
        if self.poisoned.load(Mem::Relaxed) {
            poisoned(what);
        }
    }

    /// `TAILQ_EMPTY`.
    pub fn is_empty(&self) -> bool {
        self.check("TAILQ_EMPTY");
        get(&self.head).is_none()
    }

    /// `TAILQ_FIRST`.
    pub fn first(&self) -> Option<&Elem<S>> {
        self.check("TAILQ_FIRST");
        get(&self.head).map(|p| self.node(p))
    }

    /// `TAILQ_LAST`.
    pub fn last(&self) -> Option<&Elem<S>> {
        self.check("TAILQ_LAST");
        get(&self.tail).map(|p| self.node(p))
    }

    /// `TAILQ_NEXT(e)`; `e` must be on this list.
    pub fn next(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("TAILQ_NEXT");
        get(&self.ent(e, "TAILQ_NEXT").right).map(|p| self.node(p))
    }

    /// `TAILQ_PREV(e)`; `e` must be on this list.
    pub fn prev(&self, e: &Elem<S>) -> Option<&Elem<S>> {
        self.check("TAILQ_PREV");
        get(&self.ent(e, "TAILQ_PREV").left).map(|p| self.node(p))
    }

    /// Whether `e` is on this list.
    pub fn contains(&self, e: &Elem<S>) -> bool {
        self.check("SecondaryList::contains");
        self.id != 0 && secondary_entry_of::<S>(e).owner.load(Mem::Relaxed) == self.id
    }

    /// The elements from the head (`TAILQ_FOREACH`).
    pub fn iter(&self) -> SecondaryListIter<'_, S> {
        self.check("TAILQ_FOREACH");
        SecondaryListIter {
            list: self,
            next: get(&self.head),
        }
    }

    /// `TAILQ_INSERT_HEAD(m)` (`LIST_INSERT_HEAD`, `SIMPLEQ_INSERT_HEAD`): `m`'s count, if it
    /// has one, becomes the link's.
    pub fn push_head(&mut self, m: Member<S::Owner>) {
        self.link(m, None, "TAILQ_INSERT_HEAD");
    }

    /// `TAILQ_INSERT_TAIL(m)` (`SIMPLEQ_INSERT_TAIL`): `m`'s count, if it has one, becomes the
    /// link's.
    pub fn push_tail(&mut self, m: Member<S::Owner>) {
        let tail = get(&self.tail);
        self.link(m, tail, "TAILQ_INSERT_TAIL");
    }

    /// Inserts `m` before the first element `cur` for which `before(cur)` (the caller's key of
    /// `m`, taken once, against `cur`'s), or at the tail when there is none
    /// (`bufq_simple_nscan`'s walk and its `SIMPLEQ_INSERT_AFTER` of the element it passed,
    /// or `SIMPLEQ_INSERT_HEAD`). The walk runs before anything changes, so a panic in
    /// `before` leaves the list as it was.
    pub fn insert_before_first(
        &mut self,
        m: Member<S::Owner>,
        mut before: impl FnMut(&Elem<S>) -> bool,
    ) {
        self.check("SIMPLEQ_INSERT_AFTER");
        let mut prev = None;
        let mut cur = get(&self.head);
        while let Some(x) = cur {
            let c = self.node(x);
            if before(c) {
                break;
            }
            prev = Some(x);
            cur = get(&self.ent(c, "SIMPLEQ_INSERT_AFTER").right);
        }
        self.link(m, prev, "SIMPLEQ_INSERT_AFTER");
    }

    /// Links `m`'s element after `prev`, an element of this list (`None`: at the head).
    fn link(&mut self, m: Member<S::Owner>, prev: Option<NonNull<Elem<S>>>, what: &str) {
        self.check(what);
        let e = m.get();
        let sent = secondary_entry_of::<S>(e);
        if sent.is_linked() {
            hal_panic(format_args!(
                "{what}: the element is in a secondary container already"
            ));
        }
        // The member's kind is the element's state: a counted one is owned (its count keeps
        // it so, I4), an uncounted one owned by none (`Member::of_static`; it can never be
        // since, being `'static`).
        if m.counted != entry_of::<S::Owner>(e).is_linked() {
            hal_panic(format_args!(
                "{what}: a member's count does not match its element"
            ));
        }
        if self.id == 0 {
            self.id = fresh_id();
        }
        // The claim, as `SecondaryTree::insert`'s: refused before anything changes.
        if sent
            .owner
            .compare_exchange(0, self.id, Mem::Relaxed, Mem::Relaxed)
            .is_err()
        {
            hal_panic(format_args!(
                "{what}: the element was linked from a secondary meanwhile"
            ));
        }
        let x = NonNull::from(e);
        let changing = Mutating(&self.poisoned);
        let next = match prev {
            Some(p) => get(&self.ent(self.node(p), what).right),
            None => get(&self.head),
        };
        sent.uncounted.store(!m.counted, Mem::Relaxed);
        put(&sent.left, prev);
        put(&sent.right, next);
        match prev {
            Some(p) => put(&self.ent(self.node(p), what).right, Some(x)),
            None => put(&self.head, Some(x)),
        }
        match next {
            Some(n) => put(&self.ent(self.node(n), what).left, Some(x)),
            None => put(&self.tail, Some(x)),
        }
        core::mem::forget(changing);
        // The member's count, if any, is the link's from here.
        core::mem::forget(m);
    }

    /// `TAILQ_REMOVE(e)`: unlinks `e`, which must be on this list, and gives its link back as
    /// a [`Member`] (counted, the count kept, or uncounted).
    pub fn remove(&mut self, e: &Elem<S>) -> Member<S::Owner> {
        self.check("TAILQ_REMOVE");
        self.ent(e, "TAILQ_REMOVE");
        self.unlink(NonNull::from(e), "TAILQ_REMOVE")
    }

    /// `TAILQ_FIRST` and `TAILQ_REMOVE` of it (`SIMPLEQ_REMOVE_HEAD`): the head's link as a
    /// [`Member`], `None` when the list is empty.
    pub fn pop_head(&mut self) -> Option<Member<S::Owner>> {
        self.check("TAILQ_REMOVE");
        let x = get(&self.head)?;
        Some(self.unlink(x, "TAILQ_REMOVE"))
    }

    /// Unlinks `x`, an element of this list (its entry carries the list's identity), and
    /// makes its link a member.
    fn unlink(&mut self, x: NonNull<Elem<S>>, what: &str) -> Member<S::Owner> {
        let ent = self.ent(self.node(x), what);
        let changing = Mutating(&self.poisoned);
        let prev = get(&ent.left);
        let next = get(&ent.right);
        if (prev.is_none() && get(&self.head) != Some(x))
            || (next.is_none() && get(&self.tail) != Some(x))
        {
            hal_panic(format_args!("{what}: the list's ends are broken"));
        }
        match prev {
            Some(p) => put(&self.ent(self.node(p), what).right, next),
            None => put(&self.head, next),
        }
        match next {
            Some(n) => put(&self.ent(self.node(n), what).left, prev),
            None => put(&self.tail, prev),
        }
        let counted = !ent.uncounted.load(Mem::Relaxed);
        ent.clear();
        core::mem::forget(changing);
        // The link's count, if any, is the member's from here.
        Member {
            to: AtomicPtr::new(x.as_ptr()),
            counted,
            _adapter: PhantomData,
        }
    }

    /// Unlinks every element and gives its count back, from the head (`TAILQ_INIT` of a list
    /// being torn down): the list is empty afterwards.
    pub fn clear(&mut self) {
        self.check("SecondaryList::clear");
        while let Some(m) = self.pop_head() {
            drop(m);
        }
    }
}

impl<'s, S: SecondaryAdapter> IntoIterator for &'s SecondaryList<S> {
    type Item = &'s Elem<S>;
    type IntoIter = SecondaryListIter<'s, S>;

    fn into_iter(self) -> SecondaryListIter<'s, S> {
        self.iter()
    }
}

impl<S: SecondaryAdapter> Default for SecondaryList<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: SecondaryAdapter> Drop for SecondaryList<S> {
    /// Unlinks every element and gives the counts back ([`SecondaryList::clear`]). A poisoned
    /// list keeps its counts, so the owners of its elements never free them (I4, I5).
    fn drop(&mut self) {
        if !self.poisoned.load(Mem::Relaxed) {
            self.clear();
        }
    }
}

/// The iterator of [`SecondaryList::iter`].
pub struct SecondaryListIter<'s, S: SecondaryAdapter> {
    list: &'s SecondaryList<S>,
    next: Option<NonNull<Elem<S>>>,
}

impl<'s, S: SecondaryAdapter> Iterator for SecondaryListIter<'s, S> {
    type Item = &'s Elem<S>;

    fn next(&mut self) -> Option<&'s Elem<S>> {
        let x = self.next?;
        let e = self.list.node(x);
        self.next = get(&self.list.ent(e, "TAILQ_FOREACH").right);
        Some(e)
    }
}

/// One link to an element, as a [`SecondaryList`] holds it: counted in the element's
/// [`OwnedEntry`] when an owning container owns it ([`Member::counted`]), so its owner keeps
/// it (I4), or uncounted when it lives for ever ([`Member::of_static`]). Moved into a list by
/// its pushes and out by [`SecondaryList::pop_head`] and [`SecondaryList::remove`], the count
/// with it; its drop gives a count back.
pub struct Member<A: OwnedAdapter> {
    /// Never null: the element.
    to: AtomicPtr<A::Elem>,
    /// Whether the element's [`OwnedEntry`] counts this link.
    counted: bool,
    _adapter: PhantomData<fn() -> A>,
}

impl<A: OwnedAdapter> Member<A> {
    /// A counted link to `e`, which an owning container must own (panics otherwise).
    pub fn counted(e: &A::Elem) -> Self {
        let ent = entry_of::<A>(e);
        if !ent.is_linked() {
            hal_panic(format_args!(
                "Member: counts only an element a container owns"
            ));
        }
        ent.count_up();
        Self {
            to: AtomicPtr::new(ptr::from_ref(e).cast_mut()),
            counted: true,
            _adapter: PhantomData,
        }
    }

    /// An uncounted link to `e`, which lives for ever (a buffer a driver's softc embeds).
    /// Panics when an owning container owns it: an owned element is a pool item its owner
    /// gives back, which a `&'static` to it would outlive.
    pub fn of_static(e: &'static A::Elem) -> Self {
        if entry_of::<A>(e).is_linked() {
            hal_panic(format_args!(
                "Member: an element a container owns is not a 'static one"
            ));
        }
        Self {
            to: AtomicPtr::new(ptr::from_ref(e).cast_mut()),
            counted: false,
            _adapter: PhantomData,
        }
    }

    /// The counted link `r` points with (its count moved), `None` when it points at nothing.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the counted reference is a token the call consumes: taking it by value ends its use"
    )]
    pub fn from_ref(r: SecondaryRef<A>) -> Option<Self> {
        let p = get(&r.to)?;
        put(&r.to, None);
        Some(Self {
            to: AtomicPtr::new(p.as_ptr()),
            counted: true,
            _adapter: PhantomData,
        })
    }

    /// The counted link as a [`SecondaryRef`] (its count moved), or the uncounted member
    /// back.
    pub fn into_ref(self) -> Result<SecondaryRef<A>, Self> {
        if !self.counted {
            return Err(self);
        }
        let r = SecondaryRef::<A>::new();
        put(&r.to, get(&self.to));
        core::mem::forget(self);
        Ok(r)
    }

    /// The element.
    pub fn get(&self) -> &A::Elem {
        match get(&self.to) {
            Some(p) => counted_ref(self, p),
            None => hal_panic(format_args!("Member: a link to nothing")),
        }
    }

    /// Whether the element's owner counts this link (false: a `'static` element).
    pub fn is_counted(&self) -> bool {
        self.counted
    }
}

impl<A: OwnedAdapter> Drop for Member<A> {
    fn drop(&mut self) {
        if self.counted
            && let Some(p) = get(&self.to)
        {
            let e = counted_ref(self, p);
            let ent = entry_of::<A>(e);
            if !ent.is_linked() {
                hal_panic(format_args!("Member: its element is in no container"));
            }
            ent.count_down();
        }
    }
}

/// A counted pointer to an element an owning container owns (`up_pivot.entry`, the pivot's
/// entry): set, the element's [`OwnedEntry`] counts it, so its owner keeps it (I4); unset or
/// dropped, the count goes back.
pub struct SecondaryRef<A: OwnedAdapter> {
    to: AtomicPtr<A::Elem>,
    _adapter: PhantomData<fn() -> A>,
}

impl<A: OwnedAdapter> SecondaryRef<A> {
    /// A pointer to nothing (`NULL`).
    pub const fn new() -> Self {
        Self {
            to: AtomicPtr::new(ptr::null_mut()),
            _adapter: PhantomData,
        }
    }

    /// The element pointed at, `None` for nothing.
    pub fn get(&self) -> Option<&A::Elem> {
        get(&self.to).map(|p| counted_ref(self, p))
    }

    /// Whether it points at something.
    pub fn is_some(&self) -> bool {
        get(&self.to).is_some()
    }

    /// Whether it points at `e` (an address comparison).
    pub fn points_to(&self, e: &A::Elem) -> bool {
        get(&self.to) == Some(NonNull::from(e))
    }

    /// Points at `to` (`None`: at nothing), which an owning container must own; the old
    /// target's count goes back.
    pub fn set(&mut self, to: Option<&A::Elem>) {
        if let Some(e) = to {
            let ent = entry_of::<A>(e);
            if !ent.is_linked() {
                hal_panic(format_args!(
                    "SecondaryRef: points only at an element a container owns"
                ));
            }
            ent.count_up();
        }
        if let Some(old) = get(&self.to) {
            let old = counted_ref(self, old);
            let ent = entry_of::<A>(old);
            if !ent.is_linked() {
                hal_panic(format_args!("SecondaryRef: its element is in no container"));
            }
            ent.count_down();
        }
        put(&self.to, to.map(NonNull::from));
    }
}

impl<A: OwnedAdapter> Default for SecondaryRef<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: OwnedAdapter> Drop for SecondaryRef<A> {
    fn drop(&mut self) {
        self.set(None);
    }
}

/// The source of container identities (I2): never 0, never reused.
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

/// Names the [`OwnedEntry`] of an element for its owning containers, the tree's order and
/// its augment (`RBT_PROTOTYPE(name, type, field, cmp)` and `RBT_GENERATE_AUGMENT`).
/// Implemented by [`owned_adapter!`].
pub trait OwnedAdapter: 'static {
    /// The element type.
    type Elem: Send + Sync + 'static;
    /// Whether the tree is augmented (`RBT_GENERATE_AUGMENT`): `augment` is called only then.
    const AUGMENTED: bool = false;
    /// The element's entry.
    fn entry(e: &Self::Elem) -> &OwnedEntry<Self::Elem>;
    /// The order of the tree (`cmp(a, b)`: `a` before, equal to or after `b`).
    fn cmp(a: &Self::Elem, b: &Self::Elem) -> Ordering;
    /// The augment callback for one node: recomputes `e`'s summary from its own value and its
    /// children's summaries and stores it; whether it changed (`uvm_map_addr_augment`'s step).
    fn augment(e: &Self::Elem, left: Option<&Self::Elem>, right: Option<&Self::Elem>) -> bool {
        let _ = (e, left, right);
        false
    }
}

/// Names the [`SecondaryEntry`] of an element for one kind of secondary tree, the owning
/// adapter whose entry counts its links, and the order (`RBT_PROTOTYPE` of a second tree of
/// the same type: `uaddr_free_rbtree`). Implemented by [`secondary_adapter!`].
pub trait SecondaryAdapter: 'static {
    /// The adapter of the element's owning containers, whose [`OwnedEntry`] counts the links.
    type Owner: OwnedAdapter;
    /// The element's entry for this kind of secondary tree.
    fn entry(e: &Elem<Self>) -> &SecondaryEntry<Elem<Self>>;
    /// The order of the tree.
    fn cmp(a: &Elem<Self>, b: &Elem<Self>) -> Ordering;
}

/// `e`, pinned, when an owning container owns it through `A`'s entry: a knote that its
/// kqueue's chain owns, linked by address on its pending queue and its object's klist
/// (`hal::ds::pinlist`, which takes `Pin<&T>`). `None` for an element no container owns now (a
/// value on a stack, a box not given to a container yet).
pub fn pinned<A: OwnedAdapter>(e: &A::Elem) -> Option<Pin<&A::Elem>> {
    if !entry_of::<A>(e).is_linked() {
        return None;
    }
    // SAFETY: `Pin`'s contract: the value is not moved, nor its memory invalidated or reused,
    // before its drop runs. The entry `A` names lies within `e` (checked by `entry_of`) and
    // carries an owner's identity, which only an owning container writes, after consuming the
    // element's `PoolBox` (I1, `link`/`push`): so `e` is the value of a `BoxPool` item (a pool
    // item or an arena slot). Such a value is written in place by `BoxPool::get` before its box
    // exists and never leaves its item: a box lends it by reference only (mutably only for an
    // `Unpin` value, for which pinning promises nothing), an owning container lends shared
    // references and gives back the same box (`reclaim`), and the box's drop drops the value in
    // place before the item goes back to its pool. That holds for the item's whole life, not
    // only while the container owns it, so the pin is sound however long the borrow it carries
    // (the caller's `&e`) lasts.
    Some(unsafe { Pin::new_unchecked(e) })
}

/// What the red-black engine needs from a tree: its root, a node's links (checked to be
/// this tree's, I2), and the augment of a node. `pub(super)` with the engine's functions
/// for one other implementor, [`crate::ds::pintree::PinTree`] (N8.5a0): the engine is safe
/// code over atomic cells, and each implementor proves its own `view`'s deref.
pub(super) trait Rb {
    type T: 'static;
    /// Whether `augment_walk` does anything.
    const AUGMENTED: bool;
    fn root_link(&self) -> &AtomicPtr<Self::T>;
    fn view(&self, x: NonNull<Self::T>) -> View<'_, Self::T>;
    fn augment_walk(&self, x: NonNull<Self::T>);
}

impl<A: OwnedAdapter> Rb for OwnedTree<A> {
    type T = A::Elem;
    const AUGMENTED: bool = A::AUGMENTED;

    fn root_link(&self) -> &AtomicPtr<A::Elem> {
        &self.root
    }

    #[inline]
    fn view(&self, x: NonNull<A::Elem>) -> View<'_, A::Elem> {
        self.ent(self.node(x), "RBT").view()
    }

    fn augment_walk(&self, x: NonNull<A::Elem>) {
        OwnedTree::augment_walk(self, x);
    }
}

impl<S: SecondaryAdapter> Rb for SecondaryTree<S> {
    type T = Elem<S>;
    const AUGMENTED: bool = false;

    fn root_link(&self) -> &AtomicPtr<Elem<S>> {
        &self.root
    }

    #[inline]
    fn view(&self, x: NonNull<Elem<S>>) -> View<'_, Elem<S>> {
        self.ent(self.node(x), "RBT").view()
    }

    fn augment_walk(&self, _x: NonNull<Elem<S>>) {}
}

/// The poison of I5: dropped only when a panic unwinds out of a change (the change's normal
/// end forgets it).
struct Mutating<'a>(&'a AtomicBool);

impl Drop for Mutating<'_> {
    fn drop(&mut self) {
        self.0.store(true, Mem::Relaxed);
    }
}

/// A pointer read from a link.
#[inline]
pub(super) fn get<T>(a: &AtomicPtr<T>) -> Option<NonNull<T>> {
    NonNull::new(a.load(Mem::Relaxed))
}

/// A link set (`None`: `NULL`).
#[inline]
pub(super) fn put<T>(a: &AtomicPtr<T>, v: Option<NonNull<T>>) {
    a.store(v.map_or(ptr::null_mut(), NonNull::as_ptr), Mem::Relaxed);
}

/// A fresh container identity (I2).
pub(super) fn fresh_id() -> usize {
    let id = NEXT_ID.fetch_add(1, Mem::Relaxed);
    if id == 0 || id == usize::MAX {
        hal_panic(format_args!("owned: container identities exhausted"));
    }
    id
}

#[cold]
fn poisoned(what: &str) -> ! {
    hal_panic(format_args!(
        "{what}: the container was being changed when a panic cut the change short"
    ))
}

/// Whether `inner` lies within the bytes of `outer`.
#[inline]
fn within<O, I>(outer: &O, inner: &I) -> bool {
    let base = ptr::from_ref(outer).addr();
    ptr::from_ref(inner)
        .addr()
        .checked_sub(base)
        .and_then(|off| off.checked_add(size_of::<I>()))
        .is_some_and(|end| end <= size_of::<O>())
}

/// The [`OwnedEntry`] `A` names for `e`, checked to lie within `e` (I2).
#[inline]
fn entry_of<A: OwnedAdapter>(e: &A::Elem) -> &OwnedEntry<A::Elem> {
    let ent = A::entry(e);
    if !within(e, ent) {
        not_own_entry("OwnedAdapter");
    }
    ent
}

/// The [`SecondaryEntry`] `S` names for `e`, checked to lie within `e` (I2).
#[inline]
fn secondary_entry_of<S: SecondaryAdapter>(e: &Elem<S>) -> &SecondaryEntry<Elem<S>> {
    let ent = S::entry(e);
    if !within(e, ent) {
        not_own_entry("SecondaryAdapter");
    }
    ent
}

/// I2's refusal of an element whose entry carries another container's identity (`what`
/// names the operation): kept out of the walks' line.
#[cold]
#[inline(never)]
fn not_in_tree(what: &str) -> ! {
    hal_panic(format_args!("{what}: the element is not in this tree"))
}

/// I2's refusal of an adapter whose entry is not within the element (`which` names the
/// adapter trait).
#[cold]
#[inline(never)]
fn not_own_entry(which: &str) -> ! {
    hal_panic(format_args!("{which}: the entry is not the element's own"))
}

/// The element an owning container's pointer names, borrowed for as long as the container.
///
/// Its callers, all in this module, pass only a pointer read from `_by`'s head or from a link
/// of an entry `_by` checked to carry its identity, the pointer `PoolBox::into_raw` just gave
/// for a box `_by` consumed, the pointer of an element just moved to `_by` from the tree that
/// owned it, its entry given `_by`'s identity (`OwnedTree::drain_into`), or the address of an
/// element its caller holds by reference and `_by` checked to carry its identity
/// (`OwnedTree::next(&self, e)`), used only while that reference lives.
#[inline]
fn owned_ref<T: 'static, C>(_by: &C, p: NonNull<T>) -> &T {
    // SAFETY: `p` names an element `_by` owns: the pointer of a box it consumed (I1), of an
    // element another owning container handed it without a box in between (the drain: the
    // element stays owned throughout), one read from its head or from an entry carrying its
    // identity, which name only elements it owns (I3, kept by every change here; a change cut
    // short poisons the container and nothing reads its links again, I5), or the address of
    // an element of `_by` (its entry carries `_by`'s identity, I2) that the caller holds by a
    // shared reference, alive for the call. An owned element is a live pool item,
    // initialised by `BoxPool::get` before its box existed, which no box frees while it is
    // owned (I1) and which never moves; no `&mut` to it exists while it is owned (no box
    // exists, and the containers and secondaries make only shared references). The reference
    // borrows `_by`, which gives an element back (a box, and so a possible `&mut` or free)
    // only through `&mut self`: no reference made here outlives its ownership. A pointer
    // stored in a link has the item's whole provenance (`PoolBox::into_raw`); one taken from
    // the caller's reference is that reference's, a shared one, and the reference made from
    // it here is shared too and dropped before the call returns.
    unsafe { p.as_ref() }
}

/// The element a secondary's pointer names, borrowed for as long as the secondary.
///
/// Its callers, all in this module, pass only a pointer read from a [`SecondaryTree`]'s root
/// or a [`SecondaryList`]'s ends, or from a [`SecondaryEntry`] the container checked to carry
/// its identity, a [`SecondaryRef`]'s or a [`Member`]'s, or the address of an element its
/// caller holds by reference and the container checked to carry its identity
/// (`SecondaryTree::next(&self, e)`, `remove`), used only while that reference lives.
#[inline]
fn counted_ref<T: 'static, C>(_by: &C, p: NonNull<T>) -> &T {
    // SAFETY: `p` names one of two kinds of element (I3). Counted: an element that an owning
    // container owns and whose `OwnedEntry` counts this link (a secondary links only an owned
    // element and counts it before it stores the pointer, and uncounts only after it removed
    // it; a member's count moves with its pointer, into a list's link and out of it, never
    // dropped in between); an owning container never gives back, so never frees, a counted
    // element (I4), and a container dropped with one panics before it frees it; so the
    // element is a live, initialised pool item that does not move, reached only by shared
    // references (it is owned, so no box and no `&mut` exists, I1). Uncounted (a list link
    // whose entry says so, a member made uncounted): the pointer was taken from a `&'static`
    // reference by `Member::of_static`, the only maker of an uncounted member, and the lists
    // copy a member's pointer and kind together; a `&'static` shared reference is valid for
    // the rest of the program and no `&mut` to its value can exist again, so the element is
    // live, does not move and is reached only by shared references, whatever the borrow.
    // The reference borrows `_by`, which uncounts or unlinks only through `&mut self` (or by
    // value). Every stored pointer was taken from a shared reference to the element (the
    // insert's, the `set`'s, the member's), as is one passed by the caller, so the reference
    // made here is a shared one of the same element.
    unsafe { p.as_ref() }
}

/// The element of a box an owning container gives back.
fn reclaim<T: 'static>(p: NonNull<T>, pool: &'static BoxPool<T>) -> PoolBox<T> {
    // SAFETY: `p` and `pool` are the pair `PoolBox::into_raw` gave when the container that
    // calls this consumed the element's box (the pool kept in its entry since), and the
    // container rebuilds the box once: it has just unlinked the element and cleared its
    // entry, so no container reaches it any more. Its count is 0, checked by the caller after
    // the last code of an adapter ran (the unlinking's `entry` and `augment` calls, which may
    // link the element from a secondary) and with nothing but this module's own code between
    // that check and here (I4), so no secondary reaches it; every reference the container
    // made borrowed it and ended before the `&mut self` of the caller, the only way here. So
    // no reference to the value is alive or used after this.
    unsafe { PoolBox::from_raw(p, pool) }
}

/// `RBT_MIN` from `x`: its leftmost descendant.
#[inline]
#[allow(
    clippy::unnecessary_wraps,
    reason = "shares the Option shape of rb_next_from and rb_prev_from, which return it from rb_min and rb_max and can end the walk"
)]
pub(super) fn rb_min<R: Rb>(t: &R, x: NonNull<R::T>) -> Option<NonNull<R::T>> {
    let mut n = x;
    while let Some(l) = t.view(n).left() {
        n = l;
    }
    Some(n)
}

/// `RBT_MAX` from `x`: its rightmost descendant.
#[inline]
#[allow(
    clippy::unnecessary_wraps,
    reason = "shares the Option shape of rb_next_from and rb_prev_from, which return it from rb_min and rb_max and can end the walk"
)]
fn rb_max<R: Rb>(t: &R, x: NonNull<R::T>) -> Option<NonNull<R::T>> {
    let mut n = x;
    while let Some(r) = t.view(n).right() {
        n = r;
    }
    Some(n)
}

/// `RBT_NEXT(x)`.
#[inline]
pub(super) fn rb_next<R: Rb>(t: &R, x: NonNull<R::T>) -> Option<NonNull<R::T>> {
    rb_next_from(t, x, &t.view(x))
}

/// `RBT_NEXT(x)` from `x`'s view `xv` (its entry checked by the caller): each node of the
/// walk is viewed, so checked, once.
#[inline]
fn rb_next_from<R: Rb>(t: &R, x: NonNull<R::T>, xv: &View<'_, R::T>) -> Option<NonNull<R::T>> {
    if let Some(r) = xv.right() {
        return rb_min(t, r);
    }
    let mut child = x;
    let mut p = xv.parent();
    while let Some(pp) = p {
        let pv = t.view(pp);
        if pv.left() == Some(child) {
            return Some(pp);
        }
        child = pp;
        p = pv.parent();
    }
    None
}

/// `RBT_PREV(x)` from `x`'s view `xv`, as [`rb_next_from`].
#[inline]
fn rb_prev_from<R: Rb>(t: &R, x: NonNull<R::T>, xv: &View<'_, R::T>) -> Option<NonNull<R::T>> {
    if let Some(l) = xv.left() {
        return rb_max(t, l);
    }
    let mut child = x;
    let mut p = xv.parent();
    while let Some(pp) = p {
        let pv = t.view(pp);
        if pv.right() == Some(child) {
            return Some(pp);
        }
        child = pp;
        p = pv.parent();
    }
    None
}

/// The tree's shape broke an invariant the fix-ups rely on (a `NULL` sibling): only a tree
/// changed outside this module could, and none can.
#[cold]
fn broken(what: &str) -> ! {
    hal_panic(format_args!("{what}: the tree is broken"))
}

/// `rbe_if_augment(x)`.
fn rb_augment<R: Rb>(t: &R, x: NonNull<R::T>) {
    if R::AUGMENTED {
        t.augment_walk(x);
    }
}

/// `_rb_insert` after the search: `x` (its entry carrying the tree's identity, links unset)
/// linked as a red leaf under `parent` on the side `went` says, then `rbe_insert_color`.
pub(super) fn rb_link<R: Rb>(
    t: &R,
    x: NonNull<R::T>,
    parent: Option<NonNull<R::T>>,
    went: Ordering,
) {
    let xv = t.view(x);
    put(xv.parent, parent);
    put(xv.left, None);
    put(xv.right, None);
    xv.set_color(RED);
    match parent {
        Some(p) => {
            let pv = t.view(p);
            if went == Ordering::Less {
                put(pv.left, Some(x));
            } else {
                put(pv.right, Some(x));
            }
            rb_augment(t, p);
        }
        None => put(t.root_link(), Some(x)),
    }
    rb_insert_color(t, x);
}

/// `parent`'s link to `old` (the root when `parent` is `None`) now names `new`.
fn rb_replace<R: Rb>(
    t: &R,
    parent: Option<NonNull<R::T>>,
    old: NonNull<R::T>,
    new: Option<NonNull<R::T>>,
) {
    match parent {
        Some(p) => {
            let pv = t.view(p);
            if pv.left() == Some(old) {
                put(pv.left, new);
            } else {
                put(pv.right, new);
            }
        }
        None => put(t.root_link(), new),
    }
}

/// `rbe_rotate_left(x)`: `x`'s right child takes its place, `x` becoming its left child.
fn rb_rotate_left<R: Rb>(t: &R, x: NonNull<R::T>) {
    let xv = t.view(x);
    let Some(y) = xv.right() else {
        broken("RBT rotate")
    };
    let yv = t.view(y);
    let yl = yv.left();
    put(xv.right, yl);
    if let Some(yl) = yl {
        put(t.view(yl).parent, Some(x));
    }
    let p = xv.parent();
    put(yv.parent, p);
    rb_replace(t, p, x, Some(y));
    put(yv.left, Some(x));
    put(xv.parent, Some(y));
    if R::AUGMENTED {
        t.augment_walk(x);
        t.augment_walk(y);
        if let Some(p) = yv.parent() {
            t.augment_walk(p);
        }
    }
}

/// `rbe_rotate_right(x)`: the mirror of [`rb_rotate_left`].
fn rb_rotate_right<R: Rb>(t: &R, x: NonNull<R::T>) {
    let xv = t.view(x);
    let Some(y) = xv.left() else {
        broken("RBT rotate")
    };
    let yv = t.view(y);
    let yr = yv.right();
    put(xv.left, yr);
    if let Some(yr) = yr {
        put(t.view(yr).parent, Some(x));
    }
    let p = xv.parent();
    put(yv.parent, p);
    rb_replace(t, p, x, Some(y));
    put(yv.right, Some(x));
    put(xv.parent, Some(y));
    if R::AUGMENTED {
        t.augment_walk(x);
        t.augment_walk(y);
        if let Some(p) = yv.parent() {
            t.augment_walk(p);
        }
    }
}

/// Whether `x` is red (an absent node is black).
fn is_red<R: Rb>(t: &R, x: Option<NonNull<R::T>>) -> bool {
    x.is_some_and(|x| t.view(x).color() == RED)
}

/// `rbe_insert_color`: restores the colouring after `x`, red, was linked as a leaf.
fn rb_insert_color<R: Rb>(t: &R, x: NonNull<R::T>) {
    let mut x = x;
    while let Some(parent) = t.view(x).parent()
        && let pv = t.view(parent)
        && pv.color() == RED
    {
        // A red parent is never the root, so the grandparent exists.
        let Some(gparent) = pv.parent() else {
            broken("RBT_INSERT")
        };
        let gv = t.view(gparent);
        let parent_is_left = gv.left() == Some(parent);
        let uncle = if parent_is_left {
            gv.right()
        } else {
            gv.left()
        };
        if let Some(u) = uncle
            && let uv = t.view(u)
            && uv.color() == RED
        {
            uv.set_color(BLACK);
            pv.set_color(BLACK);
            gv.set_color(RED);
            x = gparent;
            continue;
        }
        let mut parent = parent;
        if parent_is_left {
            if pv.right() == Some(x) {
                rb_rotate_left(t, parent);
                core::mem::swap(&mut parent, &mut x);
            }
            t.view(parent).set_color(BLACK);
            gv.set_color(RED);
            rb_rotate_right(t, gparent);
        } else {
            if pv.left() == Some(x) {
                rb_rotate_right(t, parent);
                core::mem::swap(&mut parent, &mut x);
            }
            t.view(parent).set_color(BLACK);
            gv.set_color(RED);
            rb_rotate_left(t, gparent);
        }
    }
    if let Some(r) = get(t.root_link()) {
        t.view(r).set_color(BLACK);
    }
}

/// `rbe_remove(old)`: takes `old` out of the tree (its own links are left for the caller to
/// clear), with the augment calls and `rbe_remove_color` of the C.
pub(super) fn rb_remove<R: Rb>(t: &R, old: NonNull<R::T>) {
    let ov = t.view(old);
    let (child, parent, color) = match (ov.left(), ov.right()) {
        (None, c) | (c, None) => {
            let parent = ov.parent();
            let color = ov.color();
            if let Some(c) = c {
                put(t.view(c).parent, parent);
            }
            rb_replace(t, parent, old, c);
            if let Some(p) = parent {
                rb_augment(t, p);
            }
            (c, parent, color)
        }
        (Some(_), Some(right)) => {
            // Two children: the successor takes `old`'s place.
            let Some(s) = rb_min(t, right) else {
                broken("RBT_REMOVE")
            };
            let sv = t.view(s);
            let child = sv.right();
            // The successor is below `old`, so it has a parent.
            let Some(sp) = sv.parent() else {
                broken("RBT_REMOVE")
            };
            let color = sv.color();
            if let Some(c) = child {
                put(t.view(c).parent, Some(sp));
            }
            rb_replace(t, Some(sp), s, child);
            rb_augment(t, sp);
            let parent = if sp == old { s } else { sp };
            // `*rbe = *old`: read after the detach above, which may have changed `old`'s
            // right child.
            let (l, r, p) = (ov.left(), ov.right(), ov.parent());
            put(sv.left, l);
            put(sv.right, r);
            put(sv.parent, p);
            sv.set_color(ov.color());
            rb_replace(t, p, old, Some(s));
            if let Some(p) = p {
                rb_augment(t, p);
            }
            match l {
                Some(l) => put(t.view(l).parent, Some(s)),
                None => broken("RBT_REMOVE"),
            }
            if let Some(r) = r {
                put(t.view(r).parent, Some(s));
            }
            if R::AUGMENTED {
                let mut tmp = Some(parent);
                while let Some(x) = tmp {
                    t.augment_walk(x);
                    tmp = t.view(x).parent();
                }
            }
            (child, Some(parent), color)
        }
    };
    if color == BLACK {
        rb_remove_color(t, parent, child);
    }
}

/// `rbe_remove_color`: restores the colouring after a black node left the tree; `x` (maybe
/// absent) took its place under `parent`.
fn rb_remove_color<R: Rb>(t: &R, parent: Option<NonNull<R::T>>, x: Option<NonNull<R::T>>) {
    let mut x = x;
    let mut parent = parent;
    while !is_red(t, x) && x != get(t.root_link()) {
        let Some(p) = parent else {
            broken("RBT_REMOVE")
        };
        let pv = t.view(p);
        if pv.left() == x {
            let Some(mut w) = pv.right() else {
                broken("RBT_REMOVE")
            };
            if t.view(w).color() == RED {
                t.view(w).set_color(BLACK);
                pv.set_color(RED);
                rb_rotate_left(t, p);
                let Some(nw) = pv.right() else {
                    broken("RBT_REMOVE")
                };
                w = nw;
            }
            let wv = t.view(w);
            if !is_red(t, wv.left()) && !is_red(t, wv.right()) {
                wv.set_color(RED);
                x = Some(p);
                parent = pv.parent();
            } else {
                if !is_red(t, wv.right()) {
                    if let Some(wl) = wv.left() {
                        t.view(wl).set_color(BLACK);
                    }
                    wv.set_color(RED);
                    rb_rotate_right(t, w);
                    let Some(nw) = pv.right() else {
                        broken("RBT_REMOVE")
                    };
                    w = nw;
                }
                let wv = t.view(w);
                wv.set_color(pv.color());
                pv.set_color(BLACK);
                if let Some(wr) = wv.right() {
                    t.view(wr).set_color(BLACK);
                }
                rb_rotate_left(t, p);
                x = get(t.root_link());
                break;
            }
        } else {
            let Some(mut w) = pv.left() else {
                broken("RBT_REMOVE")
            };
            if t.view(w).color() == RED {
                t.view(w).set_color(BLACK);
                pv.set_color(RED);
                rb_rotate_right(t, p);
                let Some(nw) = pv.left() else {
                    broken("RBT_REMOVE")
                };
                w = nw;
            }
            let wv = t.view(w);
            if !is_red(t, wv.left()) && !is_red(t, wv.right()) {
                wv.set_color(RED);
                x = Some(p);
                parent = pv.parent();
            } else {
                if !is_red(t, wv.left()) {
                    if let Some(wr) = wv.right() {
                        t.view(wr).set_color(BLACK);
                    }
                    wv.set_color(RED);
                    rb_rotate_left(t, w);
                    let Some(nw) = pv.left() else {
                        broken("RBT_REMOVE")
                    };
                    w = nw;
                }
                let wv = t.view(w);
                wv.set_color(pv.color());
                pv.set_color(BLACK);
                if let Some(wl) = wv.left() {
                    t.view(wl).set_color(BLACK);
                }
                rb_rotate_right(t, p);
                x = get(t.root_link());
                break;
            }
        }
    }
    if let Some(x) = x {
        t.view(x).set_color(BLACK);
    }
}

/// The link an element embeds (`m_next`, `m_nextpkt`, `ph_tags`): the element after it, owned,
/// held by its address alone (8 bytes, the C's pointer; a [`PoolBox`] is two words). Empty
/// while it links nothing. An [`OwnedSlist`] fills and empties the links of its elements; a
/// link outside any list (an mbuf's `m_next`, a packet header's tag chain) is a chain its
/// owner walks with [`SlistLink::get`] and [`SlistLink::get_mut`] and changes with
/// [`SlistLink::set`] and [`SlistLink::take`].
///
/// Invariant: the word is null, or the item pointer of a box of `T::POOL` that
/// [`SlistLink::set`] or `fill` (an [`OwnedSlist`]'s tail, on a null word only) gave up for
/// it (`PoolBox::into_raw`), whose only owner is this link from then on: no handle to the
/// item exists and none is made but by [`SlistLink::take`], which empties the word as it
/// rebuilds the box. The auto traits are a box's
/// (`PhantomData<PoolBox<T>>`): the link owns what a box owns.
pub struct SlistLink<T: Pooled> {
    word: AtomicPtr<T>,
    _owns: PhantomData<PoolBox<T>>,
}

impl<T: Pooled> SlistLink<T> {
    /// The address the link at `at + off` names, 0 for none: a debugger's read by address
    /// (`hal::mem::peek`).
    pub fn peek(p: &Peek<'_>, at: usize, off: usize) -> Result<usize, Faulted> {
        p.usize(at.wrapping_add(off), offset_of!(Self, word))
    }

    /// An empty link.
    pub const fn new() -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            _owns: PhantomData,
        }
    }

    /// Whether the link holds an element (`m->m_next != NULL`).
    #[inline]
    pub fn is_some(&self) -> bool {
        !self.word.load(Mem::Relaxed).is_null()
    }

    /// The element linked, shared (`m->m_next`), O(1).
    #[inline]
    pub fn get(&self) -> Option<&T> {
        let p = NonNull::new(self.word.load(Mem::Relaxed))?;
        // SAFETY: a non-null word is the pointer of an item of `T::POOL` whose one owner is this
        // link (the invariant: only `set` and `fill` store one, each from a box it consumes,
        // and only `take` clears it, rebuilding that one box), so the item holds an initialised
        // `T` that no handle reaches and that is not put back while the word names it. The
        // reference borrows `self`, so neither `take` nor `set` nor `get_mut` (all `&mut
        // self`) can run while it lives; `fill` can, under `&self`, but only on a null word
        // (it panics otherwise), and while the word is null no reference made through `get`
        // exists. So no `&mut T` exists beside this one and the item outlives it.
        Some(unsafe { p.as_ref() })
    }

    /// The element linked, to change it (`m->m_next->m_len = ...`), O(1).
    #[inline]
    pub fn get_mut(&mut self) -> Option<&mut T>
    where
        T: Unpin,
    {
        let mut p = NonNull::new(*self.word.get_mut())?;
        // SAFETY: as for `get`: the item is initialised, owned by this link alone and not put
        // back while the word names it; the reference borrows `self` mutably, the only path to
        // the item (no handle exists, and every other reference through the link needs a
        // borrow of it), so it is the only reference to the `T` while it lives. `T: Unpin`:
        // a `&mut T` can move nothing pinning promised to keep (a box's `DerefMut` asks the
        // same).
        Some(unsafe { p.as_mut() })
    }

    /// The element's box, the link emptied (`n = m->m_next; m->m_next = NULL`), O(1).
    #[inline]
    pub fn take(&mut self) -> Option<PoolBox<T>> {
        let p = NonNull::new(core::mem::replace(self.word.get_mut(), ptr::null_mut()))?;
        // SAFETY: `PoolBox::from_raw`'s contract: a non-null word is the pointer `set` or `fill`
        // took from `PoolBox::into_raw` of a box of `T::POOL` (both check the pool), and the
        // word is cleared here, before the box exists, so this `into_raw` is answered by this
        // one `from_raw` (no other path rebuilds a box from the word). No reference made
        // through the link is alive: they borrow `self`, which this call borrows mutably.
        Some(unsafe { PoolBox::from_raw(p, T::POOL) })
    }

    /// Links `b`, returning the box the link held (`m->m_next = n`), O(1). `panic(9)` for a
    /// box of another pool than `T::POOL` (the one a `take` rebuilds it with).
    #[inline]
    pub fn set(&mut self, b: PoolBox<T>) -> Option<PoolBox<T>> {
        if !ptr::eq(PoolBox::pool(&b), T::POOL) {
            hal_panic(format_args!("SlistLink::set: an item of another pool"));
        }
        let old = self.take();
        *self.word.get_mut() = PoolBox::into_raw(b).0.as_ptr();
        old
    }

    /// Links `b` into this empty link through a shared borrow (the tail element of an
    /// [`OwnedSlist`], which no `&mut` must name: `bsd` may hold it by address on another CPU
    /// meanwhile, as wg's serial queue did until N8.4b), O(1). `panic(9)` when the link holds
    /// an element (the tail's premise broken) or `b` is of another pool than `T::POOL`.
    ///
    /// An atomic load of the word, a null test, then an atomic store of `b`'s pointer: no
    /// read-modify-write is needed, since nothing else writes the word between the two. The
    /// callers (`OwnedSlist::push_tail` and `concat`, this module's only ones) hold the
    /// list mutably, which excludes every other writer of its elements' links, and the code
    /// that names the element by address meanwhile (`bsd`'s crypt CPU) never writes
    /// `m_nextpkt`. The invariant holds after the store (the word names an item whose box is
    /// given up for it, `into_raw` right after the store, and whose one owner is the link),
    /// and no reference made through the link is affected (none exists while the word is
    /// null: `get` answered `None`, and `get_mut` and `take` need `&mut self`). `Relaxed`, as
    /// every other word of a list: the list's readers of this link are its owner under the
    /// `&mut` borrow it changes the list by, or code ordered after the change by the lock
    /// that guards the list (the `bsd` adapters' `ml_*` under the list's mutex), whose
    /// release and acquire publish the element with the pointer.
    #[inline]
    fn fill(&self, b: PoolBox<T>) {
        if !ptr::eq(PoolBox::pool(&b), T::POOL) {
            hal_panic(format_args!("SlistLink::fill: an item of another pool"));
        }
        if !self.word.load(Mem::Relaxed).is_null() {
            hal_panic(format_args!(
                "SlistLink::fill: a link that holds an element"
            ));
        }
        self.word
            .store(PoolBox::as_ptr(&b).cast_mut(), Mem::Relaxed);
        // The link owns the item now: the box is given up without its drop.
        let _ = PoolBox::into_raw(b);
    }

    /// The linked item's pointer (the box's own, with its provenance), for a list's tail.
    fn raw(&self) -> *mut T {
        self.word.load(Mem::Relaxed)
    }
}

impl<T: Pooled> Default for SlistLink<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Pooled> Drop for SlistLink<T> {
    /// The element linked is freed with the link. A chain long enough to matter is emptied
    /// one element at a time by its owner first ([`OwnedSlist`]'s drop, an mbuf's), so this
    /// drop recurses only into an element whose own link is already empty.
    fn drop(&mut self) {
        drop(self.take());
    }
}

/// The field of an element an [`OwnedSlist`] links it by (two adapters over one type for the
/// chain and the packet list); written by [`crate::slist_adapter!`] alone (`cargo xtask lz
/// check` refuses a hand-written impl): the list's raw tail rests on `link` and `link_mut`
/// naming the same field of the element.
pub trait SlistAdapter: 'static {
    /// The element: a pool item of its type's one pool ([`Pooled`]), changed through its box
    /// (`Unpin`).
    type Elem: Pooled + Unpin;
    /// The element's link.
    fn link(e: &Self::Elem) -> &SlistLink<Self::Elem>;
    /// The element's link, to change it.
    fn link_mut(e: &mut Self::Elem) -> &mut SlistLink<Self::Elem>;
}

/// Declares `$name`, the [`SlistAdapter`] of `$elem`'s field `$field` (an [`SlistLink`]):
/// `slist_adapter!(pub MChain: Mbuf, m_next);`.
#[macro_export]
macro_rules! slist_adapter {
    ($(#[$meta:meta])* $vis:vis $name:ident: $elem:ty, $field:ident) => {
        $(#[$meta])*
        $vis struct $name;

        impl $crate::ds::owned::SlistAdapter for $name {
            type Elem = $elem;
            fn link(e: &$elem) -> &$crate::ds::owned::SlistLink<$elem> {
                &e.$field
            }
            fn link_mut(e: &mut $elem) -> &mut $crate::ds::owned::SlistLink<$elem> {
                &mut e.$field
            }
        }

        // `$field` is a field of the element itself, never one reached through a `Deref`.
        const _: usize = ::core::mem::offset_of!($elem, $field);
    };
}

/// A singly-linked list that owns its elements, each linked by its own [`SlistLink`] (the
/// mbuf chain by `m_next`, a packet list by `m_nextpkt`, a socket buffer's `sb_mb`), with an
/// O(1) tail and length. Its drop frees the elements one by one (never by recursion down the
/// links, which a long chain would take a stack frame each).
///
/// Invariant: `tail` is null when `head` is empty, and otherwise names the last element
/// reachable from `head` by the links (the one whose link is empty); `len` counts those
/// elements. Every element is owned through the chain (`head` or its predecessor's link), so
/// `&mut self` is the only path to any of them. The list lends its elements shared only
/// (`first`, `last`, `iter`, a cursor's `current`): a `&mut` to one would let its owner
/// `mem::swap` two elements' links behind the list's back and break the invariant; a field of
/// an element that changes while it is listed is a `Cell` or an atomic, or the element is
/// taken off (`pop_head`, `remove_next`) and pushed again.
pub struct OwnedSlist<A: SlistAdapter> {
    head: SlistLink<A::Elem>,
    /// The last element (its box's pointer), null when the list is empty.
    tail: AtomicPtr<A::Elem>,
    len: usize,
}

impl<A: SlistAdapter> OwnedSlist<A> {
    /// An empty list (`MBUF_LIST_INITIALIZER`).
    pub const fn new() -> Self {
        Self {
            head: SlistLink::new(),
            tail: AtomicPtr::new(ptr::null_mut()),
            len: 0,
        }
    }

    /// `ml_empty`.
    pub fn is_empty(&self) -> bool {
        !self.head.is_some()
    }

    /// `ml_len`: the elements on the list.
    pub fn len(&self) -> usize {
        self.len
    }

    /// `ml_first`, `m` itself as a chain's head.
    pub fn first(&self) -> Option<&A::Elem> {
        self.head.get()
    }

    /// The element after `e` (`m->m_next`, `m->m_nextpkt`).
    pub fn next(e: &A::Elem) -> Option<&A::Elem> {
        A::link(e).get()
    }

    /// The last element (`ml_tail`, `sb_mbtail`), O(1).
    pub fn last(&self) -> Option<&A::Elem> {
        let t = self.tail.load(Mem::Relaxed);
        // SAFETY: by the invariant, a non-null `tail` names the last element of the chain `head`
        // owns, an initialised `A::Elem` alive while it is on the list. Every change of this
        // module keeps it: the links are read and written through the adapter `slist_adapter!`
        // alone writes (`link` and `link_mut` name the same field), and an element enters a
        // list only with its link empty (`push_head`/`push_tail` check it, `panic(9)` in every
        // kernel: a box outside any list holds no chain unless its owner linked one, which
        // `check_alone` refuses), so the element `tail` names is the one whose link is empty.
        // The shared reference borrows `self`, so no change of the list (all need `&mut
        // self`) and no `&mut` to the element can happen while it lives. It reads, or, inside
        // the caller's own `&mut self` (`push_tail`, `concat`), fills the empty link's atomic
        // word through itself (`SlistLink::fill`), which names no `&mut` either.
        unsafe { t.as_ref() }
    }

    /// The tail's word for the box `b` that becomes the last element.
    fn tail_of(b: &PoolBox<A::Elem>) -> *mut A::Elem {
        PoolBox::as_ptr(b).cast_mut()
    }

    /// `panic(9)` unless `b`'s link is empty: an element enters a list alone (the tail's
    /// premise, `last`'s SAFETY), in every kernel.
    fn check_alone(b: &PoolBox<A::Elem>) {
        if A::link(b).is_some() {
            hal_panic(format_args!(
                "OwnedSlist: an element pushed with its link holding a chain"
            ));
        }
    }

    /// `ml_enqueue`'s order reversed: `b` first, O(1). `panic(9)` for an element whose link
    /// is not empty.
    pub fn push_head(&mut self, mut b: PoolBox<A::Elem>) {
        Self::check_alone(&b);
        if let Some(h) = self.head.take() {
            A::link_mut(&mut b).set(h);
        } else {
            self.tail.store(Self::tail_of(&b), Mem::Relaxed);
        }
        self.head.set(b);
        self.len += 1;
    }

    /// `ml_enqueue`, `sbappend`'s tail insert: `b` last, O(1). `panic(9)` for an element
    /// whose link is not empty.
    pub fn push_tail(&mut self, b: PoolBox<A::Elem>) {
        Self::check_alone(&b);
        let t = Self::tail_of(&b);
        // The last element's link is filled through a shared borrow: no `&mut` to the
        // element, which `bsd` may hold by address on another CPU (`SlistLink::fill`).
        match self.last() {
            Some(last) => A::link(last).fill(b),
            None => drop(self.head.set(b)),
        }
        self.tail.store(t, Mem::Relaxed);
        self.len += 1;
    }

    /// `ml_dequeue`: the first element's box, unlinked, O(1).
    pub fn pop_head(&mut self) -> Option<PoolBox<A::Elem>> {
        let mut b = self.head.take()?;
        match A::link_mut(&mut b).take() {
            Some(n) => drop(self.head.set(n)),
            None => self.tail.store(ptr::null_mut(), Mem::Relaxed),
        }
        self.len -= 1;
        Some(b)
    }

    /// `ml_enlist`, `m_cat`'s chain: every element of `other` after this list's, `other`
    /// left empty, O(1).
    pub fn concat(&mut self, other: &mut Self) {
        let Some(h) = other.head.take() else {
            return;
        };
        let t = other.tail.swap(ptr::null_mut(), Mem::Relaxed);
        let n = core::mem::take(&mut other.len);
        // As in `push_tail`: the last element's link filled through a shared borrow.
        match self.last() {
            Some(last) => A::link(last).fill(h),
            None => drop(self.head.set(h)),
        }
        self.tail.store(t, Mem::Relaxed);
        self.len += n;
    }

    /// The first element's box, owning the others through the links (a chain built at its
    /// tail handed over whole: `m_copym`'s `np = &n->m_next`), the list consumed, O(1).
    pub fn into_head(mut self) -> Option<PoolBox<A::Elem>> {
        self.tail.store(ptr::null_mut(), Mem::Relaxed);
        self.len = 0;
        self.head.take()
    }

    /// `for (m = first; m != NULL; m = m->m_next)`: the elements in order, O(1) a step.
    pub fn iter(&self) -> SlistIter<'_, A> {
        SlistIter { cur: self.first() }
    }

    /// A cursor on the first element, to change the list where it stands.
    pub fn cursor_mut(&mut self) -> SlistCursor<'_, A> {
        SlistCursor {
            slot: Some(&mut self.head),
            tail: &self.tail,
            len: &mut self.len,
            pos: 0,
        }
    }
}

impl<A: SlistAdapter> Default for OwnedSlist<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: SlistAdapter> Drop for OwnedSlist<A> {
    fn drop(&mut self) {
        // One element at a time, its link emptied first: no recursion down the chain.
        while let Some(b) = self.pop_head() {
            drop(b);
        }
    }
}

impl<'a, A: SlistAdapter> IntoIterator for &'a OwnedSlist<A> {
    type Item = &'a A::Elem;
    type IntoIter = SlistIter<'a, A>;

    fn into_iter(self) -> SlistIter<'a, A> {
        self.iter()
    }
}

/// The walk of an [`OwnedSlist`] ([`OwnedSlist::iter`]).
pub struct SlistIter<'a, A: SlistAdapter> {
    cur: Option<&'a A::Elem>,
}

impl<'a, A: SlistAdapter> Iterator for SlistIter<'a, A> {
    type Item = &'a A::Elem;

    fn next(&mut self) -> Option<&'a A::Elem> {
        let e = self.cur?;
        self.cur = A::link(e).get();
        Some(e)
    }
}

/// A position on an [`OwnedSlist`] ([`OwnedSlist::cursor_mut`]): on an element, or past the
/// last one. It holds the link that owns the current element, so it changes the list there
/// in O(1).
pub struct SlistCursor<'a, A: SlistAdapter> {
    /// The link (the list's head or an element's) that holds the current element; `None`
    /// only while a step moves it.
    slot: Option<&'a mut SlistLink<A::Elem>>,
    tail: &'a AtomicPtr<A::Elem>,
    len: &'a mut usize,
    /// The current element's index.
    pos: usize,
}

impl<A: SlistAdapter> SlistCursor<'_, A> {
    /// The current element, `None` past the last.
    pub fn current(&self) -> Option<&A::Elem> {
        self.slot.as_ref()?.get()
    }

    /// One element on (`m = m->m_next`); `false`, not moving, when past the last.
    pub fn move_next(&mut self) -> bool {
        let Some(slot) = self.slot.take() else {
            return false;
        };
        if !slot.is_some() {
            self.slot = Some(slot);
            return false;
        }
        let Some(e) = slot.get_mut() else {
            return false;
        };
        self.slot = Some(A::link_mut(e));
        self.pos += 1;
        true
    }

    /// `m_split` and `sbdrop`'s cut: the elements after the current one taken off as a list
    /// of their own, the current element becoming the last, O(1). Empty when the cursor is
    /// on the last element or past it.
    pub fn split_after(&mut self) -> OwnedSlist<A> {
        let tail = self.tail;
        let mut rest = OwnedSlist::new();
        let Some(slot) = self.slot.as_mut() else {
            return rest;
        };
        // The current element's own pointer (its link's word), for the tail.
        let cur_ptr = slot.raw();
        let Some(cur) = slot.get_mut() else {
            return rest;
        };
        let Some(h) = A::link_mut(cur).take() else {
            return rest;
        };
        let kept = self.pos + 1;
        drop(rest.head.set(h));
        rest.tail
            .store(tail.swap(cur_ptr, Mem::Relaxed), Mem::Relaxed);
        rest.len = *self.len - kept;
        *self.len = kept;
        rest
    }

    /// The element after the current one taken out (`m->m_next = n->m_next`), O(1); `None`
    /// when there is none.
    pub fn remove_next(&mut self) -> Option<PoolBox<A::Elem>> {
        let tail = self.tail;
        let slot = self.slot.as_mut()?;
        let cur_ptr = slot.raw();
        let cur = slot.get_mut()?;
        let mut next = A::link_mut(cur).take()?;
        match A::link_mut(&mut next).take() {
            Some(after) => drop(A::link_mut(cur).set(after)),
            None => tail.store(cur_ptr, Mem::Relaxed),
        }
        *self.len -= 1;
        Some(next)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::collections::BTreeSet;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::sync::Once;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::vec::Vec;

    use super::*;
    use crate::mem::pool::PR_WAITOK;
    use crate::testutil;

    /// A map entry's shape: a key, a free space, its subtree's largest free space, the owner
    /// link, a free-tree link, and a count of the drops.
    struct Node {
        key: u64,
        fspace: AtomicU64,
        augment: AtomicU64,
        link: OwnedEntry<Node>,
        free: SecondaryEntry<Node>,
        other: OwnedEntry<Node>,
        drops: Option<Arc<AtomicUsize>>,
        explode: bool,
    }

    impl Drop for Node {
        fn drop(&mut self) {
            if let Some(d) = &self.drops {
                d.fetch_add(1, Mem::Relaxed);
            }
        }
    }

    /// `uvm_map_addr_augment`'s step: the largest free space of the node and its children's
    /// subtrees.
    fn augment_fspace(e: &Node, l: Option<&Node>, r: Option<&Node>) -> bool {
        let explodes = |c: Option<&Node>| c.is_some_and(|c| c.explode);
        assert!(
            !e.explode && !explodes(l) && !explodes(r),
            "the augment callback panicked"
        );
        let mut m = e.fspace.load(Mem::Relaxed);
        for c in [l, r].into_iter().flatten() {
            m = m.max(c.augment.load(Mem::Relaxed));
        }
        if e.augment.load(Mem::Relaxed) == m {
            return false;
        }
        e.augment.store(m, Mem::Relaxed);
        true
    }

    owned_adapter!(ByKey: Node, link, |a, b| a.key.cmp(&b.key), augment = augment_fspace);
    owned_adapter!(ByKeyOther: Node, other, |a, b| a.key.cmp(&b.key));
    secondary_adapter!(ByFree: ByKey, free, |a, b| {
        (a.fspace.load(Mem::Relaxed), a.key).cmp(&(b.fspace.load(Mem::Relaxed), b.key))
    });

    /// An adapter that names a static entry, not the element's own.
    struct Stray;

    static STRAY: OwnedEntry<Node> = OwnedEntry::new();

    impl OwnedAdapter for Stray {
        type Elem = Node;
        fn entry(_e: &Node) -> &OwnedEntry<Node> {
            &STRAY
        }
        fn cmp(a: &Node, b: &Node) -> Ordering {
            a.key.cmp(&b.key)
        }
    }

    static POOL: BoxPool<Node> = BoxPool::new();
    static MADE: Once = Once::new();

    fn pool() -> &'static BoxPool<Node> {
        MADE.call_once(|| {
            testutil::install();
            POOL.init(0, PR_WAITOK, "ownedpl").unwrap();
        });
        &POOL
    }

    fn node(key: u64, fspace: u64, drops: &Arc<AtomicUsize>) -> PoolBox<Node> {
        pool()
            .get(PR_WAITOK, || Node {
                key,
                fspace: AtomicU64::new(fspace),
                augment: AtomicU64::new(fspace),
                link: OwnedEntry::new(),
                free: SecondaryEntry::new(),
                other: OwnedEntry::new(),
                drops: Some(Arc::clone(drops)),
                explode: false,
            })
            .unwrap()
    }

    /// A xorshift: the tests' random keys, reproducible.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// The red-black invariants and the augment below `x`: its black height and the largest
    /// free space of its subtree.
    fn check_subtree(
        t: &OwnedTree<ByKey>,
        x: &Node,
        lo: Option<u64>,
        hi: Option<u64>,
    ) -> (u32, u64) {
        assert!(
            lo.is_none_or(|lo| x.key > lo) && hi.is_none_or(|hi| x.key < hi),
            "order"
        );
        let mut max = x.fspace.load(Mem::Relaxed);
        let mut heights = [0u32; 2];
        for (i, c) in [t.left(x), t.right(x)].into_iter().enumerate() {
            if let Some(c) = c {
                assert!(ptr::eq(t.parent(c).unwrap(), x), "parent link");
                if x.link.color.load(Mem::Relaxed) == RED {
                    assert_eq!(c.link.color.load(Mem::Relaxed), BLACK, "red under red");
                }
                let (lo, hi) = if i == 0 {
                    (lo, Some(x.key))
                } else {
                    (Some(x.key), hi)
                };
                let (h, m) = check_subtree(t, c, lo, hi);
                heights[i] = h;
                max = max.max(m);
            }
        }
        assert_eq!(heights[0], heights[1], "black heights");
        assert_eq!(x.augment.load(Mem::Relaxed), max, "augment of {}", x.key);
        let own = u32::from(x.link.color.load(Mem::Relaxed) == BLACK);
        (heights[0] + own, max)
    }

    fn check_tree(t: &OwnedTree<ByKey>, oracle: &BTreeSet<u64>) {
        if let Some(r) = t.root() {
            assert_eq!(r.link.color.load(Mem::Relaxed), BLACK, "black root");
            assert!(t.parent(r).is_none());
            check_subtree(t, r, None, None);
        }
        let keys: Vec<u64> = t.iter().map(|n| n.key).collect();
        assert_eq!(keys, oracle.iter().copied().collect::<Vec<_>>());
        let back: Vec<u64> = {
            let mut v = Vec::new();
            let mut n = t.max();
            while let Some(x) = n {
                v.push(x.key);
                n = t.prev(x);
            }
            v
        };
        assert_eq!(back, oracle.iter().rev().copied().collect::<Vec<_>>());
    }

    #[test]
    fn the_tree_matches_a_btreeset_oracle() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        let mut oracle = BTreeSet::new();
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut made = 0usize;
        for i in 0..1000 {
            let key = rng.next() % 512;
            if rng.next() % 3 == 0 {
                let got = t.take_by(|n| key.cmp(&n.key));
                assert_eq!(got.is_some(), oracle.remove(&key));
                if let Some(b) = got {
                    assert_eq!(b.key, key);
                    assert!(!b.link.is_linked());
                }
            } else {
                made += 1;
                let refused = t.insert(node(key, rng.next() % 4096, &drops));
                assert_eq!(refused.is_some(), !oracle.insert(key));
            }
            if i % 10 == 0 || i > 990 {
                check_tree(&t, &oracle);
            }
            assert_eq!(
                t.nfind_by(|n| key.cmp(&n.key)).map(|n| n.key),
                oracle.range(key..).next().copied()
            );
        }
        check_tree(&t, &oracle);
        assert_eq!(t.min().map(|n| n.key), oracle.first().copied());
        assert_eq!(t.find_by(|n| 9999u64.cmp(&n.key)).map(|n| n.key), None);
        drop(t);
        assert_eq!(drops.load(Mem::Relaxed), made);
    }

    #[test]
    fn augment_follows_a_changed_value() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        let mut oracle = BTreeSet::new();
        for k in 0..64u64 {
            assert!(t.insert(node(k, k % 7, &drops)).is_none());
            oracle.insert(k);
        }
        check_tree(&t, &oracle);
        let e = t.find_by(|n| 33u64.cmp(&n.key)).unwrap();
        e.fspace.store(1_000_000, Mem::Relaxed);
        t.augment(e);
        assert_eq!(t.root().unwrap().augment.load(Mem::Relaxed), 1_000_000);
        check_tree(&t, &oracle);
        let e = t.find_by(|n| 33u64.cmp(&n.key)).unwrap();
        e.fspace.store(0, Mem::Relaxed);
        t.augment(e);
        assert_eq!(t.root().unwrap().augment.load(Mem::Relaxed), 6);
        check_tree(&t, &oracle);
    }

    #[test]
    fn an_equal_key_is_given_back() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        assert!(t.insert(node(5, 0, &drops)).is_none());
        let b = t.insert(node(5, 1, &drops)).unwrap();
        assert!(!b.link.is_linked());
        assert_eq!(t.find(&b).unwrap().fspace.load(Mem::Relaxed), 0);
        drop(b);
        assert_eq!(drops.load(Mem::Relaxed), 1);
        assert!(t.contains(t.root().unwrap()));
    }

    #[test]
    fn insert_get_lends_the_element_it_linked_or_the_equal_one() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut oracle = BTreeSet::new();
        let mut t = OwnedTree::<ByKey>::new();
        for k in [8u64, 3, 12, 1, 5, 10, 14] {
            let (tree, e) = t.insert_get(node(k, k, &drops)).ok().unwrap();
            oracle.insert(k);
            // The element lent is the one linked, in the tree lent, and the walks go on from
            // it as from a search's answer.
            assert_eq!(e.key, k);
            assert!(tree.contains(e));
            assert!(core::ptr::eq(tree.find_by(|n| k.cmp(&n.key)).unwrap(), e));
            let next = oracle.range(k + 1..).next().copied();
            assert_eq!(tree.next(e).map(|n| n.key), next);
            check_tree(tree, &oracle);
        }
        // An equal key: the box back, and the element already there.
        let (back, there) = t.insert_get(node(5, 99, &drops)).err().unwrap();
        assert!(!back.link.is_linked());
        assert_eq!(there.key, 5);
        assert_eq!(there.fspace.load(Mem::Relaxed), 5);
        drop(back);
        assert_eq!(drops.load(Mem::Relaxed), 1);
        check_tree(&t, &oracle);
    }

    #[test]
    fn drain_into_moves_every_element_once() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in 0..100u64 {
            assert!(t.insert(node(k * 3, 0, &drops)).is_none());
        }
        let mut dead = OwnedList::<ByKey>::new();
        t.drain_into(&mut dead);
        assert!(t.is_empty());
        let mut seen: Vec<u64> = dead.iter().map(|n| n.key).collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..100u64).map(|k| k * 3).collect::<Vec<_>>());
        // The tree works again afterwards.
        assert!(t.insert(node(1, 0, &drops)).is_none());
        let mut n = 0;
        while let Some(b) = dead.pop() {
            assert!(!b.link.is_linked());
            n += 1;
        }
        assert_eq!(n, 100);
        assert_eq!(drops.load(Mem::Relaxed), 100);
    }

    #[test]
    fn the_list_is_first_in_first_out() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        assert!(l.is_empty() && l.first().is_none() && l.pop().is_none());
        for k in 0..10u64 {
            l.push(node(k, 0, &drops));
        }
        assert_eq!(
            l.iter().map(|n| n.key).collect::<Vec<_>>(),
            (0..10).collect::<Vec<_>>()
        );
        let third = l.next(l.next(l.first().unwrap()).unwrap()).unwrap();
        assert_eq!(third.key, 2);
        assert_eq!(l.prev(third).unwrap().key, 1);
        assert_eq!(l.last().unwrap().key, 9);
        assert!(l.contains(third));
        assert_eq!(l.pop().unwrap().key, 0);
        assert_eq!(l.first().unwrap().key, 1);
        assert!(l.prev(l.first().unwrap()).is_none());
        drop(l);
        assert_eq!(drops.load(Mem::Relaxed), 10);
    }

    #[test]
    fn a_secondary_tree_orders_and_counts() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in 0..32u64 {
            assert!(t.insert(node(k, (k * 7) % 11, &drops)).is_none());
        }
        let mut free = SecondaryTree::<ByFree>::new();
        for e in t.iter() {
            assert!(free.insert(e).is_none());
            assert_eq!(e.link.indexed(), 1);
        }
        let order: Vec<(u64, u64)> = free
            .iter()
            .map(|n| (n.fspace.load(Mem::Relaxed), n.key))
            .collect();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(order, sorted);
        let e = t.find_by(|n| 4u64.cmp(&n.key)).unwrap();
        assert!(free.contains(e));
        free.remove(e);
        assert_eq!(e.link.indexed(), 0);
        assert!(!free.contains(e));
        // A best fit: the first free space of at least 9.
        let fit = free.nfind_by(|n| (9u64, 0u64).cmp(&(n.fspace.load(Mem::Relaxed), n.key)));
        assert!(fit.is_some_and(|n| n.fspace.load(Mem::Relaxed) >= 9));
        // Element 4 is uncounted: it can be given back while the others are linked.
        assert_eq!(t.take_by(|n| 4u64.cmp(&n.key)).unwrap().key, 4);
        free.clear();
        assert!(free.is_empty());
        assert!(t.iter().all(|n| n.link.indexed() == 0));
        drop(t);
        assert_eq!(drops.load(Mem::Relaxed), 32);
    }

    #[test]
    fn a_secondary_ref_counts_its_element() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in 0..4u64 {
            assert!(t.insert(node(k, 0, &drops)).is_none());
        }
        let mut r = SecondaryRef::<ByKey>::new();
        assert!(r.get().is_none());
        let two = t.find_by(|n| 2u64.cmp(&n.key)).unwrap();
        r.set(Some(two));
        assert_eq!(two.link.indexed(), 1);
        assert!(r.points_to(two));
        assert_eq!(r.get().unwrap().key, 2);
        let three = t.find_by(|n| 3u64.cmp(&n.key)).unwrap();
        r.set(Some(three));
        assert_eq!((two.link.indexed(), three.link.indexed()), (0, 1));
        r.set(Some(three));
        assert_eq!(three.link.indexed(), 1);
        drop(r);
        assert_eq!(three.link.indexed(), 0);
        assert!(t.take_by(|n| 3u64.cmp(&n.key)).is_some());
    }

    #[test]
    #[should_panic(expected = "still linked from a secondary tree")]
    fn take_by_refuses_a_counted_element() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        assert!(t.insert(node(1, 0, &drops)).is_none());
        let mut r = SecondaryRef::<ByKey>::new();
        r.set(t.root());
        let _ = t.take_by(|n| 1u64.cmp(&n.key));
    }

    #[test]
    fn a_counted_link_survives_changes_around_it_and_walks_on() {
        // The kernel's map walks (kernel::vm::map's Held, N12.1): a SecondaryRef kept on an
        // element while others are inserted and removed (rebalancing relinks nodes, never
        // moves them) still names it, and RBT_NEXT from it continues the in-order walk.
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in (0..32u64).map(|i| i * 2) {
            assert!(t.insert(node(k, 0, &drops)).is_none());
        }
        let mut r = SecondaryRef::<ByKey>::new();
        r.set(t.find_by(|n| 20u64.cmp(&n.key)));
        let mut seen = Vec::new();
        while let Some(e) = r.get() {
            let key = e.key;
            seen.push(key);
            // Around an even element held: an odd key inserted after it, and the even one two
            // before it removed (never the one held).
            if key % 2 == 0 {
                assert!(t.insert(node(key + 1, 0, &drops)).is_none());
                assert!(t.take_by(|n| (key - 4).cmp(&n.key)).is_some());
            }
            assert_eq!(r.get().map(|e| e.key), Some(key), "the link still names it");
            let next = r.get().and_then(|e| t.next(e));
            r.set(next);
            if seen.len() > 200 {
                break;
            }
        }
        // From 20, every key in order: each even key, then the odd one inserted after it.
        assert_eq!(seen, (20..64).collect::<Vec<_>>());
        drop(r);
        // 32 keys, 22 odd ones inserted (21..=63), 22 even ones removed (16..=58).
        assert_eq!(t.iter().count(), 32);
    }

    #[test]
    #[should_panic(expected = "still linked from a secondary tree")]
    fn pop_refuses_a_counted_element() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        let mut r = SecondaryRef::<ByKey>::new();
        r.set(l.first());
        let _ = l.pop();
    }

    #[test]
    #[should_panic(expected = "still linked from a secondary tree")]
    fn dropping_a_tree_with_a_counted_element_panics() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut free = SecondaryTree::<ByFree>::new();
        let mut t = OwnedTree::<ByKey>::new();
        for k in 0..8u64 {
            assert!(t.insert(node(k, k, &drops)).is_none());
        }
        assert!(free.insert(t.root().unwrap()).is_none());
        drop(t);
    }

    #[test]
    #[should_panic(expected = "only an element a container owns")]
    fn a_secondary_refuses_an_element_in_no_container() {
        let drops = Arc::new(AtomicUsize::new(0));
        let b = node(1, 0, &drops);
        let mut free = SecondaryTree::<ByFree>::new();
        let _ = free.insert(&b);
    }

    #[test]
    #[should_panic(expected = "points only at an element a container owns")]
    fn a_secondary_ref_refuses_an_element_in_no_container() {
        let drops = Arc::new(AtomicUsize::new(0));
        let b = node(1, 0, &drops);
        let mut r = SecondaryRef::<ByKey>::new();
        r.set(Some(&b));
    }

    #[test]
    #[should_panic(expected = "not in this tree")]
    fn an_element_of_another_tree_is_refused() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut a = OwnedTree::<ByKey>::new();
        let mut b = OwnedTree::<ByKey>::new();
        assert!(a.insert(node(1, 0, &drops)).is_none());
        assert!(b.insert(node(2, 0, &drops)).is_none());
        let _ = b.next(a.root().unwrap());
    }

    #[test]
    #[should_panic(expected = "not in this tree")]
    fn an_element_on_a_list_is_not_in_a_tree() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        assert!(t.insert(node(1, 0, &drops)).is_none());
        let mut l = OwnedList::<ByKey>::new();
        l.push(node(2, 0, &drops));
        let _ = t.left(l.first().unwrap());
    }

    #[test]
    #[should_panic(expected = "only an element a container owns")]
    fn a_secondary_counts_only_its_owner_adapters_entry() {
        // Owned through `other`: the free tree's owner adapter names `link`, which is in no
        // container, so the link would be counted where no owner looks.
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKeyOther>::new();
        assert!(t.insert(node(1, 0, &drops)).is_none());
        let mut free = SecondaryTree::<ByFree>::new();
        let _ = free.insert(t.root().unwrap());
    }

    #[test]
    #[should_panic(expected = "the entry is not the element's own")]
    fn an_adapter_naming_another_entry_is_refused() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<Stray>::new();
        let _ = t.insert(node(1, 0, &drops));
    }

    #[test]
    fn a_panic_in_a_change_poisons_the_tree() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in 0..8u64 {
            assert!(t.insert(node(k, 0, &drops)).is_none());
        }
        let bomb = pool()
            .get(PR_WAITOK, || Node {
                key: 100,
                fspace: AtomicU64::new(0),
                augment: AtomicU64::new(0),
                link: OwnedEntry::new(),
                free: SecondaryEntry::new(),
                other: OwnedEntry::new(),
                drops: Some(Arc::clone(&drops)),
                explode: true,
            })
            .unwrap();
        let cut = catch_unwind(AssertUnwindSafe(|| t.insert(bomb)));
        assert!(cut.is_err());
        let again = catch_unwind(AssertUnwindSafe(|| t.is_empty()));
        assert!(again.is_err());
        // Dropped poisoned: everything leaks, nothing is freed.
        drop(t);
        assert_eq!(drops.load(Mem::Relaxed), 0);
    }

    #[test]
    fn identities_are_distinct() {
        let a = fresh_id();
        let b = fresh_id();
        assert!(a != 0 && b != 0 && a != b);
    }

    #[test]
    fn the_entries_are_as_large_as_lzs_links() {
        // LZ's entry had two `RbtEntry`s, a `SlistEntry` and a `TailqEntry`: 88 bytes.
        assert_eq!(size_of::<OwnedEntry<Node>>(), 48);
        assert_eq!(size_of::<SecondaryEntry<Node>>(), 40);
        assert_eq!(size_of::<SecondaryRef<ByKey>>(), 8);
    }

    /// Armed, the next augment of key 2 links that element from [`TRAP`]: what a kernel
    /// adapter could do while its element is being removed.
    static TRAP_ARMED: AtomicBool = AtomicBool::new(false);
    static TRAP: crate::sync::mutex::Mutexed<SecondaryRef<ByKeyTrap>> =
        crate::sync::mutex::Mutexed::new(0, SecondaryRef::new());

    fn augment_trap(e: &Node, l: Option<&Node>, r: Option<&Node>) -> bool {
        if e.key == 2 && TRAP_ARMED.swap(false, Mem::Relaxed) {
            TRAP.lock().set(Some(e));
        }
        augment_fspace(e, l, r)
    }

    owned_adapter!(ByKeyTrap: Node, link, |a, b| a.key.cmp(&b.key), augment = augment_trap);

    #[test]
    #[should_panic(
        expected = "RBT_REMOVE: the element was linked from a secondary while being removed"
    )]
    fn an_augment_that_links_the_element_being_removed_is_caught() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKeyTrap>::new();
        for k in [2u64, 1, 3] {
            assert!(t.insert(node(k, k, &drops)).is_none());
        }
        // 2 at the root, 3 its right child without a left one: removing 2, the successor is
        // 3 and `rbe_if_augment(parent)` runs on 2 itself, after `take_by`'s first look at
        // the count. The box must not come back: the trap's link would dangle.
        assert_eq!(t.root().unwrap().key, 2);
        assert!(t.left(t.root().unwrap()).is_some_and(|n| n.key == 1));
        TRAP_ARMED.store(true, Mem::Relaxed);
        let _ = t.take_by(|n| 2u64.cmp(&n.key));
    }

    #[test]
    fn take_gives_back_the_element_a_reference_names_wherever_it_is() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        for k in 0..5u64 {
            l.push(node(k, 0, &drops));
        }
        let held = |l: &OwnedList<ByKey>, k: u64| {
            let mut r = SecondaryRef::<ByKey>::new();
            r.set(l.iter().find(|n| n.key == k));
            r
        };
        // The middle, the head and the tail.
        for (k, rest) in [(2, &[0u64, 1, 3, 4][..]), (0, &[1, 3, 4]), (4, &[1, 3])] {
            let r = held(&l, k);
            assert_eq!(r.get().unwrap().link.indexed(), 1);
            let b = l.take(r);
            assert_eq!(b.key, k);
            assert!(!b.link.is_linked() && b.link.indexed() == 0);
            assert_eq!(l.iter().map(|n| n.key).collect::<Vec<_>>(), rest);
            assert_eq!(l.first().unwrap().key, rest[0]);
            assert_eq!(l.last().unwrap().key, *rest.last().unwrap());
            drop(b);
        }
        // The last two: the list empties and takes elements again.
        let r = held(&l, 3);
        drop(l.take(r));
        let r = held(&l, 1);
        drop(l.take(r));
        assert!(l.is_empty() && l.first().is_none() && l.last().is_none());
        l.push(node(9, 0, &drops));
        assert_eq!(l.first().unwrap().key, 9);
        drop(l);
        assert_eq!(drops.load(Mem::Relaxed), 6);
    }

    #[test]
    #[should_panic(expected = "still linked from a secondary tree")]
    fn take_refuses_an_element_another_secondary_links() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        let mut a = SecondaryRef::<ByKey>::new();
        a.set(l.first());
        let mut b = SecondaryRef::<ByKey>::new();
        b.set(l.first());
        let _ = l.take(a);
    }

    #[test]
    #[should_panic(expected = "not on this list")]
    fn take_refuses_an_element_of_another_list() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        let mut m = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        m.push(node(2, 0, &drops));
        let mut r = SecondaryRef::<ByKey>::new();
        r.set(m.first());
        let _ = l.take(r);
    }

    #[test]
    #[should_panic(expected = "points at nothing")]
    fn take_refuses_an_empty_reference() {
        let mut l = OwnedList::<ByKey>::new();
        let _ = l.take(SecondaryRef::new());
    }

    #[test]
    fn an_owned_element_is_pinned_and_a_loose_one_is_not() {
        let drops = Arc::new(AtomicUsize::new(0));
        let b = node(1, 0, &drops);
        assert!(pinned::<ByKey>(&b).is_none(), "a box no container owns");
        let mut l = OwnedList::<ByKey>::new();
        l.push(b);
        let e = l.first().unwrap();
        let p = pinned::<ByKey>(e).unwrap();
        assert!(ptr::eq(p.get_ref(), e));
        assert!(
            pinned::<ByKeyOther>(e).is_none(),
            "owned through the other entry only"
        );
        drop(l);
        assert_eq!(drops.load(Mem::Relaxed), 1);
    }

    secondary_adapter!(ByFreeList: ByKey, free, |a, b| a.key.cmp(&b.key));

    /// A node that lives for ever and no container owns (a driver's embedded buffer).
    fn static_node(key: u64) -> &'static Node {
        Box::leak(Box::new(Node {
            key,
            fspace: AtomicU64::new(0),
            augment: AtomicU64::new(0),
            link: OwnedEntry::new(),
            free: SecondaryEntry::new(),
            other: OwnedEntry::new(),
            drops: None,
            explode: false,
        }))
    }

    fn keys(l: &SecondaryList<ByFreeList>) -> Vec<u64> {
        l.iter().map(|n| n.key).collect()
    }

    #[test]
    fn a_secondary_list_moves_its_members_with_their_counts() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in 0..6u64 {
            assert!(t.insert(node(k, 0, &drops)).is_none());
        }
        let mut hot = SecondaryList::<ByFreeList>::new();
        let mut cold = SecondaryList::<ByFreeList>::new();
        assert!(hot.is_empty() && hot.first().is_none() && hot.pop_head().is_none());
        for e in t.iter() {
            if e.key % 2 == 0 {
                hot.push_tail(Member::counted(e));
            } else {
                hot.push_head(Member::counted(e));
            }
        }
        assert_eq!(keys(&hot), [5, 3, 1, 0, 2, 4]);
        assert!(t.iter().all(|n| n.link.indexed() == 1));
        assert_eq!(hot.first().unwrap().key, 5);
        assert_eq!(hot.last().unwrap().key, 4);
        let one = t.find_by(|n| 1u64.cmp(&n.key)).unwrap();
        assert_eq!(hot.next(one).unwrap().key, 0);
        assert_eq!(hot.prev(one).unwrap().key, 3);
        assert!(hot.contains(one) && !cold.contains(one));

        // TAILQ_REMOVE then TAILQ_INSERT_TAIL on another queue: the count never falls to 0.
        let m = hot.pop_head().unwrap();
        assert!(m.is_counted() && m.get().key == 5 && m.get().link.indexed() == 1);
        cold.push_tail(m);
        let m = hot.remove(one);
        assert_eq!(one.link.indexed(), 1);
        cold.push_tail(m);
        assert_eq!(keys(&hot), [3, 0, 2, 4]);
        assert_eq!(keys(&cold), [5, 1]);

        // A removed member dropped gives its count back: the owner may give the element back.
        drop(hot.remove(t.find_by(|n| 2u64.cmp(&n.key)).unwrap()));
        assert_eq!(t.take_by(|n| 2u64.cmp(&n.key)).unwrap().key, 2);
        drop(hot);
        drop(cold);
        assert!(t.iter().all(|n| n.link.indexed() == 0));
        drop(t);
        assert_eq!(drops.load(Mem::Relaxed), 6);
    }

    #[test]
    fn insert_before_first_sorts_as_bufq_simple_nscan() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut t = OwnedTree::<ByKey>::new();
        for k in [50u64, 10, 40, 20, 30, 35, 5] {
            assert!(t.insert(node(k, 0, &drops)).is_none());
        }
        let mut sorted = SecondaryList::<ByFreeList>::new();
        for k in [50u64, 10, 40, 20, 30, 35, 5] {
            let e = t.find_by(|n| k.cmp(&n.key)).unwrap();
            let key = e.key;
            sorted.insert_before_first(Member::counted(e), |c: &Node| key < c.key);
        }
        assert_eq!(keys(&sorted), [5, 10, 20, 30, 35, 40, 50]);
        // An equal key goes after its equals (the C inserts after the element it passed).
        let s = static_node(30);
        sorted.insert_before_first(Member::of_static(s), |c: &Node| s.key < c.key);
        let after: Vec<bool> = sorted.iter().map(|n| ptr::eq(n, s)).collect();
        assert_eq!(
            after,
            [false, false, false, false, true, false, false, false]
        );
        assert!(!sorted.remove(s).is_counted());
    }

    #[test]
    fn a_static_member_is_linked_uncounted() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        let mut q = SecondaryList::<ByFreeList>::new();
        let s = static_node(7);
        q.push_tail(Member::of_static(s));
        q.push_tail(Member::counted(l.first().unwrap()));
        q.push_tail(Member::of_static(static_node(9)));
        assert_eq!(keys(&q), [7, 1, 9]);
        assert_eq!(l.first().unwrap().link.indexed(), 1);
        let m = q.pop_head().unwrap();
        assert!(!m.is_counted() && ptr::eq(m.get(), s));
        assert!(!s.free.is_linked());
        let m = m.into_ref().err().unwrap();
        drop(m);
        let m = q.pop_head().unwrap();
        assert!(m.is_counted());
        let r = m.into_ref().ok().unwrap();
        assert_eq!(r.get().unwrap().link.indexed(), 1);
        let m = Member::from_ref(r).unwrap();
        assert_eq!(m.get().link.indexed(), 1);
        drop(m);
        assert_eq!(l.first().unwrap().link.indexed(), 0);
        drop(q);
        assert!(l.pop().is_some());
        assert_eq!(drops.load(Mem::Relaxed), 1);
    }

    #[test]
    #[should_panic(expected = "still linked from a secondary tree")]
    fn an_owner_refuses_an_element_a_list_counts() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        let mut q = SecondaryList::<ByFreeList>::new();
        q.push_tail(Member::counted(l.first().unwrap()));
        let _ = l.pop();
    }

    #[test]
    #[should_panic(expected = "is not a 'static one")]
    fn a_static_member_of_an_owned_element_is_refused() {
        let drops = Arc::new(AtomicUsize::new(0));
        let l: &'static mut OwnedList<ByKey> = Box::leak(Box::new(OwnedList::new()));
        l.push(node(1, 0, &drops));
        let l: &'static OwnedList<ByKey> = l;
        let _ = Member::<ByKey>::of_static(l.first().unwrap());
    }

    #[test]
    #[should_panic(expected = "counts only an element a container owns")]
    fn a_counted_member_of_a_loose_element_is_refused() {
        let drops = Arc::new(AtomicUsize::new(0));
        let b = node(1, 0, &drops);
        let _ = Member::<ByKey>::counted(&b);
    }

    #[test]
    #[should_panic(expected = "not on this list")]
    fn an_element_of_another_list_is_refused() {
        let mut a = SecondaryList::<ByFreeList>::new();
        let mut b = SecondaryList::<ByFreeList>::new();
        a.push_tail(Member::of_static(static_node(1)));
        b.push_tail(Member::of_static(static_node(2)));
        let _ = b.remove(a.first().unwrap());
    }

    #[test]
    #[should_panic(expected = "in a secondary container already")]
    fn an_element_is_on_one_list_through_an_entry() {
        let s = static_node(3);
        let mut a = SecondaryList::<ByFreeList>::new();
        let mut b = SecondaryList::<ByFreeList>::new();
        a.push_tail(Member::of_static(s));
        b.push_tail(Member::of_static(s));
    }

    #[test]
    fn a_panic_in_the_walk_leaves_the_list_as_it_was() {
        let mut q = SecondaryList::<ByFreeList>::new();
        q.push_tail(Member::of_static(static_node(1)));
        q.push_tail(Member::of_static(static_node(3)));
        let r = catch_unwind(AssertUnwindSafe(|| {
            q.insert_before_first(Member::of_static(static_node(2)), |_| {
                panic!("the walk's comparison panicked")
            });
        }));
        assert!(r.is_err());
        assert_eq!(keys(&q), [1, 3]);
        q.insert_before_first(Member::of_static(static_node(2)), |c: &Node| 2 < c.key);
        assert_eq!(keys(&q), [1, 2, 3]);
    }

    /// I4's count never wraps: past its limit an add panics and is undone, as is a
    /// subtraction from 0, so a panic that unwinds leaves the count where it was.
    #[test]
    fn a_count_at_its_bounds_panics_and_is_left_as_it_was() {
        let e = OwnedEntry::<Node>::new();
        e.indexed.store(COUNT_LIMIT, Mem::Relaxed);
        assert!(catch_unwind(AssertUnwindSafe(|| e.count_up())).is_err());
        assert_eq!(e.indexed.load(Mem::Relaxed), COUNT_LIMIT);
        e.indexed.store(0, Mem::Relaxed);
        assert!(catch_unwind(AssertUnwindSafe(|| e.count_down())).is_err());
        assert_eq!(e.indexed.load(Mem::Relaxed), 0);
        e.count_up();
        e.count_down();
        assert_eq!(e.indexed.load(Mem::Relaxed), 0);
    }

    #[test]
    fn the_list_and_its_members_are_small() {
        assert_eq!(size_of::<SecondaryList<ByFreeList>>(), 32);
        assert_eq!(size_of::<Member<ByKey>>(), 16);
    }

    /// The keys of an owned list from the head, and again from the tail backwards, which
    /// must agree (the links both ways and the two ends).
    fn list_keys(l: &OwnedList<ByKey>) -> Vec<u64> {
        let fwd: Vec<u64> = l.iter().map(|n| n.key).collect();
        let mut back = Vec::new();
        let mut e = l.last();
        while let Some(n) = e {
            back.push(n.key);
            e = l.prev(n);
        }
        back.reverse();
        assert_eq!(fwd, back, "the links disagree");
        assert_eq!(l.first().map(|n| n.key), fwd.first().copied());
        fwd
    }

    /// A counted link to the element of `l` whose key is `k`.
    fn hold(l: &OwnedList<ByKey>, k: u64) -> SecondaryRef<ByKey> {
        let mut r = SecondaryRef::<ByKey>::new();
        r.set(l.iter().find(|n| n.key == k));
        r
    }

    #[test]
    fn inserts_and_moves_keep_the_order_the_ends_and_the_counts() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        for k in 0..5u64 {
            l.push(node(k, 0, &drops));
        }
        // Inserts at a held element (`at` borrows the hold, not the list).
        let two = hold(&l, 2);
        l.insert_before(two.get().unwrap(), node(10, 0, &drops));
        assert_eq!(list_keys(&l), [0, 1, 10, 2, 3, 4]);
        let four = hold(&l, 4);
        l.insert_after(four.get().unwrap(), node(11, 0, &drops));
        assert_eq!(list_keys(&l), [0, 1, 10, 2, 3, 4, 11]);
        let zero = hold(&l, 0);
        l.insert_before(zero.get().unwrap(), node(12, 0, &drops));
        assert_eq!(list_keys(&l), [12, 0, 1, 10, 2, 3, 4, 11]);
        // Moves keep the element owned and its count as it was.
        let ten = hold(&l, 10);
        l.move_to_tail(ten.get().unwrap());
        assert_eq!(list_keys(&l), [12, 0, 1, 2, 3, 4, 11, 10]);
        assert_eq!(ten.get().unwrap().link.indexed(), 1);
        l.move_to_tail(ten.get().unwrap());
        assert_eq!(list_keys(&l), [12, 0, 1, 2, 3, 4, 11, 10]);
        let twelve = hold(&l, 12);
        l.move_to_tail(twelve.get().unwrap());
        assert_eq!(list_keys(&l), [0, 1, 2, 3, 4, 11, 10, 12]);
        let eleven = hold(&l, 11);
        l.move_before(zero.get().unwrap(), eleven.get().unwrap());
        assert_eq!(list_keys(&l), [11, 0, 1, 2, 3, 4, 10, 12]);
        l.move_after(twelve.get().unwrap(), zero.get().unwrap());
        assert_eq!(list_keys(&l), [11, 1, 2, 3, 4, 10, 12, 0]);
        l.move_after(two.get().unwrap(), four.get().unwrap());
        assert_eq!(list_keys(&l), [11, 1, 2, 4, 3, 10, 12, 0]);
        l.move_before(eleven.get().unwrap(), twelve.get().unwrap());
        assert_eq!(list_keys(&l), [12, 11, 1, 2, 4, 3, 10, 0]);
        // A moved element is given back from the pointer the list stored.
        drop((two, four, zero, eleven, twelve));
        let b = l.take(ten);
        assert_eq!(b.key, 10);
        assert!(!b.link.is_linked() && b.link.indexed() == 0);
        drop(b);
        assert_eq!(list_keys(&l), [12, 11, 1, 2, 4, 3, 0]);
        drop(l);
        assert_eq!(drops.load(Mem::Relaxed), 8);
    }

    #[test]
    fn a_move_keeps_a_secondary_trees_link() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        let mut free = SecondaryTree::<ByFree>::new();
        for k in 0..3u64 {
            l.push(node(k, k, &drops));
        }
        let first = l.first().unwrap();
        assert!(free.insert(first).is_none());
        let r = hold(&l, 0);
        l.move_to_tail(r.get().unwrap());
        assert_eq!(list_keys(&l), [1, 2, 0]);
        assert_eq!(r.get().unwrap().link.indexed(), 2);
        assert_eq!(free.min().unwrap().key, 0);
        free.remove(r.get().unwrap());
        assert_eq!(r.get().unwrap().link.indexed(), 1);
        drop(l.take(r));
        assert_eq!(list_keys(&l), [1, 2]);
    }

    #[test]
    #[should_panic(expected = "moved next to itself")]
    fn a_move_next_to_itself_is_refused() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        let r = hold(&l, 1);
        l.move_before(r.get().unwrap(), r.get().unwrap());
    }

    #[test]
    #[should_panic(expected = "not on this list")]
    fn an_insert_at_an_element_of_another_list_is_refused() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        let mut m = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        m.push(node(2, 0, &drops));
        let r = hold(&m, 2);
        l.insert_after(r.get().unwrap(), node(3, 0, &drops));
    }

    #[test]
    #[should_panic(expected = "in a container already")]
    fn an_insert_of_an_owned_box_is_refused_before_anything_changes() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut l = OwnedList::<ByKey>::new();
        let mut m = OwnedList::<ByKey>::new();
        l.push(node(1, 0, &drops));
        m.push(node(2, 0, &drops));
        let b = m.pop().unwrap();
        // A box whose entry says linked (another list's identity forged in): refused.
        b.link.owner.store(99, Mem::Relaxed);
        let r = hold(&l, 1);
        l.insert_before(r.get().unwrap(), b);
    }

    /// An element of the singly-linked list tests (an mbuf's two links).
    struct Sl {
        next: SlistLink<Sl>,
        v: u32,
    }

    crate::slist_adapter!(SlChain: Sl, next);

    static SLS: BoxPool<Sl> = BoxPool::new();

    impl crate::mem::pool::Pooled for Sl {
        const POOL: &'static BoxPool<Self> = &SLS;
    }

    fn sl(v: u32) -> PoolBox<Sl> {
        crate::testutil::install();
        let _ = SLS.init(0, crate::mem::pool::PR_WAITOK, "slpl");
        SLS.get(crate::mem::pool::PR_WAITOK, || Sl {
            next: SlistLink::new(),
            v,
        })
        .expect("an item")
    }

    /// The long chain's elements, of a pool of their own: the other tests' items do not move
    /// its count.
    struct SlLong {
        next: SlistLink<SlLong>,
        v: u32,
    }

    crate::slist_adapter!(SlLongChain: SlLong, next);

    static LONG: BoxPool<SlLong> = BoxPool::new();

    impl crate::mem::pool::Pooled for SlLong {
        const POOL: &'static BoxPool<Self> = &LONG;
    }

    fn sl_long(v: u32) -> PoolBox<SlLong> {
        crate::testutil::install();
        let _ = LONG.init(0, crate::mem::pool::PR_WAITOK, "sllongpl");
        LONG.get(crate::mem::pool::PR_WAITOK, || SlLong {
            next: SlistLink::new(),
            v,
        })
        .expect("an item")
    }

    /// A box of another pool than its type's is refused by `set`.
    static OTHER: BoxPool<Sl> = BoxPool::new();

    fn values(l: &OwnedSlist<SlChain>) -> Vec<u32> {
        l.iter().map(|e| e.v).collect()
    }

    #[test]
    fn a_tail_named_by_address_meanwhile_is_linked_through_a_shared_borrow() {
        // Behaviour only: the order, the tail, the length and the kept element's link after a
        // `push_tail` and a `concat` that link after a tail whose address is kept meanwhile
        // (as `bsd` keeps a `&'static` on another CPU). It passes with the former `last_mut`
        // too: the aliasing fix (no `&mut` to the tail) is not something a test on the stable
        // toolchain can see (no Miri here).
        let mut l = OwnedSlist::<SlChain>::new();
        l.push_tail(sl(1));
        l.push_tail(sl(2));
        let kept: *const Sl = ptr::from_ref(l.last().expect("a tail"));
        l.push_tail(sl(3));
        let mut other = OwnedSlist::<SlChain>::new();
        other.push_tail(sl(4));
        l.concat(&mut other);
        // SAFETY: `kept` names the element of value 2, which `l` still owns and frees only
        // with its drop below; nothing holds a `&mut` to it here (`l` is not borrowed).
        let e = unsafe { &*kept };
        assert_eq!(e.v, 2);
        assert_eq!(SlChain::link(e).get().map(|n| n.v), Some(3));
        assert_eq!(values(&l), [1, 2, 3, 4]);
        assert_eq!((l.len(), l.last().map(|e| e.v)), (4, Some(4)));
    }

    #[test]
    #[should_panic(expected = "a link that holds an element")]
    fn a_tail_whose_link_holds_an_element_refuses_a_push() {
        // Not dropped: the list is left broken on purpose (its tail's premise), and its drop
        // would count the elements wrong while the panic unwinds; the two items leak, in
        // `slpl`, which no test counts.
        let mut l = core::mem::ManuallyDrop::new(OwnedSlist::<SlChain>::new());
        l.push_tail(sl(1));
        // The tail's premise broken behind the list's back: its link filled directly.
        SlChain::link(l.last().expect("a tail")).fill(sl(2));
        l.push_tail(sl(3));
    }

    #[test]
    #[should_panic(expected = "a link that holds an element")]
    fn a_tail_whose_link_holds_an_element_refuses_a_concat() {
        // As for `push_tail`: not dropped, the list is left broken on purpose.
        let mut l = core::mem::ManuallyDrop::new(OwnedSlist::<SlChain>::new());
        l.push_tail(sl(1));
        SlChain::link(l.last().expect("a tail")).fill(sl(2));
        let mut other = core::mem::ManuallyDrop::new(OwnedSlist::<SlChain>::new());
        other.push_tail(sl(3));
        l.concat(&mut other);
    }

    #[test]
    #[should_panic(expected = "a link that holds an element")]
    fn a_link_that_holds_an_element_refuses_a_fill() {
        let link = SlistLink::<Sl>::new();
        link.fill(sl(1));
        link.fill(sl(2));
    }

    #[test]
    fn an_slist_keeps_its_order_its_tail_and_its_length() {
        let mut l = OwnedSlist::<SlChain>::new();
        assert!(l.is_empty() && l.last().is_none() && l.first().is_none());
        l.push_tail(sl(1));
        l.push_tail(sl(2));
        l.push_tail(sl(3));
        assert_eq!(l.last().map(|e| e.v), Some(3));
        l.push_head(sl(0));
        assert_eq!(values(&l), [0, 1, 2, 3]);
        assert_eq!(l.len(), 4);
        assert_eq!(
            l.first().and_then(OwnedSlist::<SlChain>::next).map(|e| e.v),
            Some(1)
        );
        while l.len() > 0 {
            let b = l.pop_head().expect("an element");
            assert!(!b.next.is_some(), "popped unlinked");
        }
        assert!(
            l.is_empty() && l.last().is_none(),
            "the tail reset with the last pop"
        );
        l.push_tail(sl(9));
        assert_eq!((values(&l), l.last().map(|e| e.v)), (std::vec![9], Some(9)));
    }

    #[test]
    fn concat_keeps_the_second_list_s_tail() {
        let mut a = OwnedSlist::<SlChain>::new();
        let mut b = OwnedSlist::<SlChain>::new();
        a.concat(&mut b);
        assert!(a.is_empty());
        b.push_tail(sl(4));
        b.push_tail(sl(5));
        a.concat(&mut b);
        assert_eq!((values(&a), a.len()), (std::vec![4, 5], 2));
        assert!(b.is_empty() && b.last().is_none() && b.len() == 0);
        a.push_tail(sl(6));
        let mut c = OwnedSlist::<SlChain>::new();
        c.push_tail(sl(7));
        a.concat(&mut c);
        assert_eq!(values(&a), [4, 5, 6, 7]);
        assert_eq!(a.last().map(|e| e.v), Some(7));
        a.push_tail(sl(8));
        assert_eq!(a.last().map(|e| e.v), Some(8));
    }

    #[test]
    fn a_cursor_splits_after_and_removes_next() {
        let mut l = OwnedSlist::<SlChain>::new();
        for v in 1..=5 {
            l.push_tail(sl(v));
        }
        let mut rest = {
            let mut c = l.cursor_mut();
            assert_eq!(c.current().map(|e| e.v), Some(1));
            c.split_after()
        };
        assert_eq!((values(&l), l.len()), (std::vec![1], 1));
        assert_eq!(
            l.last().map(|e| e.v),
            Some(1),
            "the cut element is the tail"
        );
        assert_eq!((values(&rest), rest.len()), (std::vec![2, 3, 4, 5], 4));
        assert_eq!(rest.last().map(|e| e.v), Some(5), "the rest's tail intact");
        {
            let mut c = rest.cursor_mut();
            assert!(c.move_next());
            assert_eq!(c.current().map(|e| e.v), Some(3));
            assert_eq!(c.remove_next().map(|b| b.v), Some(4));
            assert_eq!(c.remove_next().map(|b| b.v), Some(5));
            assert!(c.remove_next().is_none());
            assert!(c.split_after().is_empty(), "nothing after the last");
            assert!(!c.move_next() || c.current().is_none());
        }
        assert_eq!((values(&rest), rest.len()), (std::vec![2, 3], 2));
        assert_eq!(
            rest.last().map(|e| e.v),
            Some(3),
            "the tail follows the removal"
        );
        rest.push_tail(sl(6));
        assert_eq!(values(&rest), [2, 3, 6]);
        l.concat(&mut rest);
        assert_eq!((values(&l), l.len()), (std::vec![1, 2, 3, 6], 4));
    }

    #[test]
    fn an_element_carrying_a_chain_is_refused() {
        let mut l = OwnedSlist::<SlChain>::new();
        let mut a = sl(1);
        // A box whose own chain was linked by hand is refused by a list.
        assert!(a.next.set(sl(2)).is_none());
        assert!(
            std::panic::catch_unwind(AssertUnwindSafe(|| l.push_tail(a))).is_err(),
            "push_tail of a box whose link holds a chain"
        );
        let mut b = sl(3);
        assert!(b.next.set(sl(4)).is_none());
        assert!(std::panic::catch_unwind(AssertUnwindSafe(|| l.push_head(b))).is_err());
        assert!(l.is_empty() && l.last().is_none(), "nothing linked");
    }

    #[test]
    fn a_long_chain_drops_without_recursion() {
        let mut l = OwnedSlist::<SlLongChain>::new();
        for v in 0..10_000 {
            l.push_tail(sl_long(v));
        }
        assert_eq!(l.len(), 10_000);
        assert_eq!(LONG.nout(), 10_000);
        let mut cut = {
            let mut c = l.cursor_mut();
            for _ in 0..4_999 {
                c.move_next();
            }
            c.split_after()
        };
        assert_eq!((l.len(), cut.len()), (5_000, 5_000));
        assert_eq!(cut.first().map(|e| e.v), Some(5_000));
        drop(cut.pop_head());
        drop(l);
        drop(cut);
        assert_eq!(LONG.nout(), 0, "every element back");
    }

    #[test]
    fn a_list_hands_its_chain_over_whole() {
        let mut l = OwnedSlist::<SlChain>::new();
        assert!(OwnedSlist::<SlChain>::new().into_head().is_none());
        for v in 1..=3 {
            l.push_tail(sl(v));
        }
        let head = l.into_head().expect("the first element");
        assert_eq!(head.v, 1);
        assert_eq!(head.next.get().map(|e| e.v), Some(2));
        assert_eq!(
            head.next.get().and_then(|e| e.next.get()).map(|e| e.v),
            Some(3)
        );
    }

    #[test]
    fn a_link_is_one_word_and_round_trips_its_box() {
        assert_eq!(size_of::<SlistLink<Sl>>(), size_of::<usize>());
        let mut a = sl(1);
        assert!(!a.next.is_some() && a.next.get().is_none());
        assert!(a.next.set(sl(2)).is_none());
        assert_eq!(a.next.get().map(|e| e.v), Some(2));
        if let Some(e) = a.next.get_mut() {
            e.v = 20;
        }
        let old = a.next.set(sl(3)).expect("the box linked before");
        assert_eq!(old.v, 20);
        let b = a.next.take().expect("the box linked");
        assert_eq!(b.v, 3);
        assert!(!a.next.is_some() && a.next.take().is_none());
    }

    /// The elements of the one test that counts its pool's items (the tests run in
    /// parallel).
    struct SlOwn {
        next: SlistLink<SlOwn>,
    }

    static OWN: BoxPool<SlOwn> = BoxPool::new();

    impl crate::mem::pool::Pooled for SlOwn {
        const POOL: &'static BoxPool<Self> = &OWN;
    }

    fn sl_own() -> PoolBox<SlOwn> {
        crate::testutil::install();
        let _ = OWN.init(0, crate::mem::pool::PR_WAITOK, "slownpl");
        OWN.get(crate::mem::pool::PR_WAITOK, || SlOwn {
            next: SlistLink::new(),
        })
        .expect("an item")
    }

    #[test]
    fn a_link_frees_its_element_and_refuses_another_pool() {
        {
            let mut a = sl_own();
            assert!(a.next.set(sl_own()).is_none());
            assert_eq!(OWN.nout(), 2);
        }
        assert_eq!(OWN.nout(), 0, "the link's element went with it");
        let _ = OTHER.init(0, crate::mem::pool::PR_WAITOK, "slother");
        let foreign = OTHER
            .get(crate::mem::pool::PR_WAITOK, || Sl {
                next: SlistLink::new(),
                v: 9,
            })
            .expect("an item");
        let mut a = sl(1);
        assert!(
            std::panic::catch_unwind(AssertUnwindSafe(|| a.next.set(foreign))).is_err(),
            "a box of another pool"
        );
    }
}
/* </TESTS> */

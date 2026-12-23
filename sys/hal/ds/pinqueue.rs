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
//! `PinQueue<A>`: the tail queue of pinned elements whose ends and links two locks keep apart,
//! `struct pf_state_list` (`pfvar_priv.h`): new elements go on at the tail under a mutex while
//! walkers, holding a reader-writer lock shared, go from a snapshot of the ends to its tail; a
//! removal holds both.
//!
//! Not an OpenBSD file: a `hal` type for one C mechanism, the pf state list
//! (`pf_state_list_insert`, `pf_state_list_remove`, the walks of `pf_purge_expired_states`,
//! `DIOCGETSTATES`, `DIOCCLRSTATES` and pfsync's bulk send). Its first user is the kernel's pf
//! (N8.5a). The elements are linked through the [`PinEntry`] of a [`PinQueueAdapter`]
//! ([`crate::pin_queue_adapter!`]: a [`crate::ds::pinlist::PinAdapter`], as
//! [`crate::ds::pinlist::PinList`]'s, whose element has no `Drop` impl of its own): the
//! element is pinned, and its entry's drop panics while it is linked.
//!
//! **The protocol.** The queue binds, at first use, two locks: the *links* lock (the C's
//! `pfs_rwl`, a reader-writer lock) and the *ends* lock (`pfs_mtx`, a mutex), and checks every
//! witness it is given against them.
//! - [`PinQueue::insert_tail`] holds the ends lock: it writes the head's ends, the old last
//!   element's `next` and the new element's own cells.
//! - [`PinQueue::span`] holds the links lock (any witness) for as long as the walk lives, and
//!   the ends lock for the snapshot of the first and the last element; the walk
//!   ([`Span::next`], `TAILQ_NEXT`) stops at the snapshot's last element, whatever was
//!   inserted after it. [`PinQueue::span_from`] does the same from an element the caller
//!   names (a cursor kept between walks: purge's `cur`), checked to be on this queue in the
//!   snapshot's critical section.
//!   [`Span::tail`] lends the snapshot's last element, for a walk that goes on later.
//! - [`PinQueue::remove`] holds the links lock exclusively (so no walk is alive) and the ends
//!   lock.
//!
//! What the user of a queue keeps (each is a panic or a stall, never a dangling reference):
//! the C's lock order (links before ends), and the elements' memory: each is pinned and stays
//! where it is until its drop, which panics while it is linked, so its owner removes it first
//! (pf keeps a parked reference per membership, `PoolArc::park`).
//!
//! ## Soundness
//!
//! This module holds no `unsafe` (its `mod` line forbids it): the derefs are
//! `hal::ds::pinlist`'s (`entry_at`, and `pinned_of` through `elem_of`), whose proofs rest on
//! that module's I1 (pinning) and I3 (links) and, for the elements of a queue, on Q2-Q5 below
//! in place of its I2:
//! - Q1, pinning: an element is linked only through `Pin<&A::Elem>` by `pinlist`'s `link`,
//!   which checks that its entry lies within the element's bytes. Its adapter is
//!   `pin_queue_adapter!`'s (sealed, `hal-check` rule 5), which refuses at compile time an
//!   `Unpin` element, an entry field that is not the element's own of the exact type
//!   `PinEntry` (a `Deref`-reached field, a `ManuallyDrop` of one, a reference: N8.5a0's
//!   review, F1), and an element with a `Drop` impl of its own (G1). So once the element is
//!   pinned no code but the entry's own drop gets `&mut` of the entry, which therefore stays
//!   the linked one, in place; by `Pin`'s drop guarantee the element's memory is not
//!   invalidated or reused before its drop runs, which runs the entry's, and [`PinEntry`]'s
//!   drop panics while it is linked (a kernel panic never returns). A thread that exits with
//!   a linked element on its stack is `pinlist`'s convention, not a check. A queue dropped
//!   with elements on it panics too.
//! - Q2, the ends: the head's cells and the identity word of an element's entry are read and
//!   written only under the ends lock, held exclusively ([`Exclusive`]). [`PinQueue::insert_tail`]
//!   writes, under it alone, nothing but the head, the old last element's `next` and the new
//!   element's cells.
//! - Q3, the links: a span reads the `next` of an element only while it holds the links lock
//!   (its witness is borrowed for the span's life), and only of an element strictly before its
//!   snapshot's last one; it never reads the last one's own `next` (the one cell an insertion
//!   writes beside it), nor any `prev`. Every write to a cell it reads happened before the
//!   snapshot: under the ends lock, by the insertion of the element that follows (the
//!   snapshot's mutex acquisition orders it), or under the links lock held exclusively, by a
//!   removal (the read lock's acquisition orders it). While the span lives no removal runs (it
//!   needs the links lock exclusively), and an insertion writes only the `next` of the current
//!   last element, which is the snapshot's last or after it, since the queue has only grown
//!   since the snapshot.
//! - Q4, identity: an element's entry records the queue's identity, drawn once per queue from
//!   a counter and tagged with bit 2, which no lock's identity has (a lock's word is aligned to
//!   8 and a mutex's identity sets bit 0 alone, `hal::sync::rwlock`'s `LockId`): no
//!   `PinList` or `PinRing` accepts a queue's element, no queue accepts another's or a list's.
//!   The identity is claimed (a compare-and-swap from 0) by the insertion and cleared, last, by
//!   the removal, both under the ends lock, and [`PinQueue::span_from`] reads it under the ends
//!   lock, in the snapshot's critical section: an element it accepts was linked on this queue
//!   then, so it lies between the snapshot's first and last, and stays linked while the span
//!   lives (Q3).
//! - Q5, references: every reference a span hands out borrows the links witness, and
//!   [`PinQueue::remove`] takes a witness of the links lock mutably and whole ([`Divisible`]:
//!   never a part, whose whole witness would still be lent to a span); no other way takes an
//!   element off a queue. So an element a reference names stays linked, hence alive (Q1), for
//!   the reference's life.
//!
//! ## Redesign
//! - `struct pf_state_list` (a `TAILQ_HEAD`, a mutex and a rwlock beside it, and a comment that
//!   states the protocol) -> a queue that binds the two locks and takes their witnesses: the
//!   protocol of the comment is the signature of each operation, and the C's assertion
//!   (`rw_assert_wrlock` in `pf_state_list_remove`) is a [`Divisible`] witness the compiler
//!   asks for.
//! - The walk's `state != tail` loop over `TAILQ_NEXT` -> [`Span`], an iterator that stops at
//!   its snapshot's tail: two plain loads a step (the entry's `next` and its `this`), where the
//!   C's macro is one (the links are `Cell`s, as [`PinEntry`]'s are; atomic links would cost
//!   a load-acquire a step for nothing: the locks order every write a walk reads).
//! - Purge's static `cur`, trusted to be on the list because only purge removes ->
//!   [`PinQueue::span_from`], which checks it (`None` for an element no longer on the queue).

use core::marker::PhantomData;
use core::pin::Pin;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::assert::hal_panic;
use crate::ds::pinlist::{PinEntry, PinQueueAdapter, bind, entry_at, link, pinned_of};
use crate::sync::rwlock::{Divisible, Exclusive, Witness};

/// The bit every queue identity sets and no lock identity has (Q4).
const QUEUE_TAG: usize = 0b100;
/// How far a queue's number is shifted in its identity (above [`QUEUE_TAG`]).
const QUEUE_SHIFT: u32 = 3;

/// `struct pf_state_list`: a tail queue of pinned elements, its ends under one lock (a mutex)
/// and its links under another (a reader-writer lock); see the module's docs.
pub struct PinQueue<A: PinQueueAdapter> {
    /// `next` is the first element's entry, `prev` the last's (the C's `pfs_list`), under the
    /// ends lock (Q2); `this` and the identity unused.
    ends: PinEntry<A::Elem>,
    /// The identity of the links lock (`pfs_rwl`); 0 before the first use.
    links_key: AtomicUsize,
    /// The identity of the ends lock (`pfs_mtx`); 0 before the first use.
    ends_key: AtomicUsize,
    /// The queue's identity, which its elements' entries record (Q4); 0 before the first
    /// insertion.
    id: AtomicUsize,
    _adapter: PhantomData<fn() -> A>,
}

impl<A: PinQueueAdapter> PinQueue<A> {
    /// `TAILQ_HEAD_INITIALIZER`: an empty queue, bound to no lock yet.
    pub const fn new() -> Self {
        Self {
            ends: PinEntry::new(),
            links_key: AtomicUsize::new(0),
            ends_key: AtomicUsize::new(0),
            id: AtomicUsize::new(0),
            _adapter: PhantomData,
        }
    }

    /// The queue's identity, drawn at its first insertion (the caller holds the ends lock).
    #[inline]
    fn ident(&self) -> usize {
        let id = self.id.load(Ordering::Relaxed);
        if id != 0 {
            return id;
        }
        let fresh = fresh_id();
        match self
            .id
            .compare_exchange(0, fresh, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => fresh,
            Err(now) => now,
        }
    }

    /// `TAILQ_EMPTY`, for a holder of the ends lock.
    pub fn is_empty<M: Exclusive + ?Sized>(&self, ends: &M) -> bool {
        bind(&self.ends_key, id_of(ends), "pf_state_list ends");
        self.ends.next.get().is_none()
    }

    /// `pf_state_list_insert`'s `TAILQ_INSERT_TAIL` under `pfs_mtx`: `e` becomes the last
    /// element. Walks alive keep their snapshots and never reach it. Panics when `e` is on a
    /// list or a queue.
    pub fn insert_tail<M: Exclusive + ?Sized>(&self, ends: &mut M, e: Pin<&A::Elem>) {
        bind(&self.ends_key, id_of(ends), "pf_state_list ends");
        let n = link::<A>(e, self.ident(), "TAILQ_INSERT_TAIL");
        let ent = entry_at(n);
        let old = self.ends.prev.get();
        ent.prev.set(old);
        ent.next.set(None);
        match old {
            // Q3: the old last element is every live snapshot's last or after it.
            Some(l) => entry_at(l).next.set(Some(n)),
            None => self.ends.next.set(Some(n)),
        }
        self.ends.prev.set(Some(n));
    }

    /// A walk of the queue from its first element to its last now (the C's snapshot of
    /// `TAILQ_FIRST` and `TAILQ_LAST` under `pfs_mtx`, inside `rw_enter_read(&pfs_rwl)`): the
    /// walk borrows `links`, a witness of the links lock, for its whole life, and `ends`, a
    /// witness of the ends lock, only for the snapshot.
    pub fn span<'a, L: Witness + ?Sized, M: Exclusive + ?Sized>(
        &'a self,
        links: &'a L,
        ends: &mut M,
    ) -> Span<'a, A> {
        bind(&self.links_key, id_of(links), "pf_state_list links");
        bind(&self.ends_key, id_of(ends), "pf_state_list ends");
        Span {
            next: self.ends.next.get(),
            tail: self.ends.prev.get(),
            _borrow: PhantomData,
        }
    }

    /// A walk from `cur` to the queue's last element now (purge's `cur` resumed, a pfsync bulk
    /// send's `snd_next`), as [`PinQueue::span`]; `None`, and no walk, when `cur` is not on
    /// this queue (on another, or on none: removed since the caller kept it).
    pub fn span_from<'a, L: Witness + ?Sized, M: Exclusive + ?Sized>(
        &'a self,
        links: &'a L,
        ends: &mut M,
        cur: &A::Elem,
    ) -> Option<Span<'a, A>> {
        bind(&self.links_key, id_of(links), "pf_state_list links");
        bind(&self.ends_key, id_of(ends), "pf_state_list ends");
        let ent = A::entry(cur);
        let id = self.id.load(Ordering::Relaxed);
        // Q4: the identity is read under the ends lock, which every claim and release of it
        // holds; a queue that never took an element has identity 0, which no entry carries.
        if id == 0 || ent.owner.load(Ordering::Relaxed) != id {
            return None;
        }
        Some(Span {
            next: Some(ent.addr()),
            tail: self.ends.prev.get(),
            _borrow: PhantomData,
        })
    }

    /// `pf_state_list_remove`'s `TAILQ_REMOVE` under `pfs_rwl` held for writing and
    /// `pfs_mtx`: takes `e` off this queue. Panics, before anything is changed, when `e` is not
    /// on this queue.
    pub fn remove<L: Divisible + ?Sized, M: Exclusive + ?Sized>(
        &self,
        links: &mut L,
        ends: &mut M,
        e: &A::Elem,
    ) {
        bind(&self.links_key, id_of(links), "pf_state_list links");
        bind(&self.ends_key, id_of(ends), "pf_state_list ends");
        let ent = A::entry(e);
        let id = self.id.load(Ordering::Relaxed);
        if id == 0 || ent.owner.load(Ordering::Relaxed) != id {
            not_on_queue();
        }
        let me = Some(ent.addr());
        let n = ent.next.get();
        let p = ent.prev.get();
        // Both ends first: a refused removal leaves the queue as it was (I3 makes this hold
        // for an element of this queue; the check keeps a broken queue from being written).
        if (n.is_none() && self.ends.prev.get() != me)
            || (p.is_none() && self.ends.next.get() != me)
        {
            not_on_queue();
        }
        match n {
            Some(n) => entry_at(n).prev.set(p),
            None => self.ends.prev.set(p),
        }
        match p {
            Some(p) => entry_at(p).next.set(n),
            None => self.ends.next.set(n),
        }
        // Q4: the identity goes back to 0 last of all.
        ent.release();
    }
}

impl<A: PinQueueAdapter> Default for PinQueue<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: PinQueueAdapter> Drop for PinQueue<A> {
    /// A queue dropped with elements on it would strand them linked (their drops would panic
    /// later): refused now (Q1).
    fn drop(&mut self) {
        if self.ends.next.get().is_some() {
            hal_panic(format_args!("PinQueue: dropped with elements on it"));
        }
    }
}

/// A walk of a [`PinQueue`] from a snapshot's first element (or a cursor) to the snapshot's
/// last ([`PinQueue::span`], [`PinQueue::span_from`]): `TAILQ_NEXT` until the C's
/// `state == tail`, one plain load a step. It borrows the queue and the links witness, so every
/// element it yields stays linked while the reference lives (Q5).
pub struct Span<'a, A: PinQueueAdapter> {
    /// The element the next step yields; `None` once the snapshot's last was yielded.
    next: Option<NonNull<PinEntry<A::Elem>>>,
    /// The snapshot's last element: the walk ends with it (Q3: its `next` is never read).
    tail: Option<NonNull<PinEntry<A::Elem>>>,
    _borrow: PhantomData<&'a A::Elem>,
}

impl<'a, A: PinQueueAdapter> Span<'a, A> {
    /// `TAILQ_LAST` as the snapshot saw it: the element the walk ends with, pinned, wherever
    /// the walk is; `None` for a snapshot of an empty queue. pfsync's bulk send keeps it
    /// (`snd_tail`), to know in a later walk where the first one would have ended.
    ///
    /// It is linked for all of `'a`, also when the walk is over: the span borrows the links
    /// witness for `'a`, and nothing leaves the queue without that lock held exclusively (Q5).
    /// Its `next`, which an insertion may write meanwhile, is not read (Q3).
    #[inline]
    pub fn tail(&self) -> Option<Pin<&'a A::Elem>> {
        self.tail.map(|p| pinned_of(entry_at::<A::Elem>(p)))
    }
}

impl<'a, A: PinQueueAdapter> Iterator for Span<'a, A> {
    type Item = Pin<&'a A::Elem>;

    /// `TAILQ_NEXT`: the next element of the walk, pinned, or `None` past the snapshot's last.
    #[inline]
    fn next(&mut self) -> Option<Pin<&'a A::Elem>> {
        let p = self.next?;
        let ent = entry_at::<A::Elem>(p);
        // Q3: the last element's `next` is the one cell an insertion may write meanwhile.
        self.next = if Some(p) == self.tail {
            None
        } else {
            ent.next.get()
        };
        Some(pinned_of(ent))
    }
}

/// A fresh queue identity (Q4): a number never drawn before, shifted above [`QUEUE_TAG`],
/// which it carries.
fn fresh_id() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    if n == 0 || n > (usize::MAX >> QUEUE_SHIFT) {
        hal_panic(format_args!("PinQueue: queue identities exhausted"));
    }
    (n << QUEUE_SHIFT) | QUEUE_TAG
}

/// The identity of `w`'s lock, as the queue's keys record it.
#[inline]
fn id_of<W: Witness + ?Sized>(w: &W) -> usize {
    w.lock_id().raw()
}

/// The refusal of an element that is not on this queue, out of the operations' line.
#[cold]
#[inline(never)]
fn not_on_queue() -> ! {
    hal_panic(format_args!(
        "pf_state_list: the element is not on this queue"
    ))
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::vec::Vec;

    use super::*;
    use crate::cpu::intr::IPL_NONE;
    use crate::ds::pin::pin_static;
    use crate::ds::pinlist::PinList;
    use crate::sync::mutex::Mutexed;
    use crate::sync::rwlock::RawRwlock;
    use crate::testutil;

    struct State {
        v: u32,
        entry_list: PinEntry<State>,
    }

    impl State {
        const fn new(v: u32) -> Self {
            Self {
                v,
                entry_list: PinEntry::new(),
            }
        }
    }

    crate::pin_queue_adapter!(StateList: State, entry_list);

    /// The two locks of a queue (`pfs_rwl`, `pfs_mtx`), leaked so a panicking test leaves
    /// nothing dropped under them.
    fn locks() -> (&'static RawRwlock, &'static Mutexed<()>) {
        testutil::install();
        (
            Box::leak(Box::new(RawRwlock::new("pfstates"))),
            Box::leak(Box::new(Mutexed::new(IPL_NONE, ()))),
        )
    }

    fn leaked(v: u32) -> Pin<&'static State> {
        pin_static(Box::leak(Box::new(State::new(v))))
    }

    fn walk<A: PinQueueAdapter<Elem = State>>(s: Span<'_, A>) -> Vec<u32> {
        s.map(|e| e.v).collect()
    }

    #[test]
    fn inserts_go_at_the_tail_and_a_span_walks_them_in_order() {
        let (rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        let r = rwl.read();
        assert!(walk(q.span(&r, &mut mtx.lock())).is_empty(), "empty queue");
        let s: Vec<_> = (1..=4).map(leaked).collect();
        for e in &s {
            q.insert_tail(&mut mtx.lock(), *e);
        }
        assert!(!q.is_empty(&mtx.lock()));
        assert_eq!(walk(q.span(&r, &mut mtx.lock())), [1, 2, 3, 4]);
        drop(r);
        let mut w = rwl.write();
        for e in &s {
            q.remove(&mut w, &mut mtx.lock(), e);
        }
        assert!(q.is_empty(&mtx.lock()));
    }

    /// The C's interleaving: a walker takes its snapshot (`pfs_rwl` shared, then `pfs_mtx`),
    /// lets the mutex go, and while it walks new states go on at the tail under `pfs_mtx`
    /// alone; the walk ends at its snapshot's last element and never sees them. A later span
    /// sees them all.
    #[test]
    fn a_span_stops_at_its_snapshot_while_inserts_go_on_at_the_tail() {
        let (rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        let s: Vec<_> = (1..=6).map(leaked).collect();
        for e in &s[..3] {
            q.insert_tail(&mut mtx.lock(), *e);
        }
        let r = rwl.read();
        let mut span = q.span(&r, &mut mtx.lock());
        assert_eq!(span.next().map(|e| e.v), Some(1));
        // The insert writes the snapshot's last element's `next` (Q3: the span never reads it).
        q.insert_tail(&mut mtx.lock(), s[3]);
        assert_eq!(span.next().map(|e| e.v), Some(2));
        q.insert_tail(&mut mtx.lock(), s[4]);
        assert_eq!(span.next().map(|e| e.v), Some(3));
        q.insert_tail(&mut mtx.lock(), s[5]);
        assert!(
            span.next().is_none(),
            "the walk ends at its snapshot's tail"
        );
        assert!(span.next().is_none());
        assert_eq!(walk(q.span(&r, &mut mtx.lock())), [1, 2, 3, 4, 5, 6]);
        drop(r);
        let mut w = rwl.write();
        for e in &s {
            q.remove(&mut w, &mut mtx.lock(), e);
        }
    }

    /// pfsync's `snd_tail`: the snapshot's last element, whatever goes on after it, at the
    /// start of the walk, on the way and when it is over.
    #[test]
    fn a_span_s_tail_is_its_snapshot_s_last_element() {
        let (rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        let s: Vec<_> = (1..=4).map(leaked).collect();
        let tail = |span: &Span<'_, StateList>| span.tail().map(|e| e.v);
        let r = rwl.read();

        let mut empty = q.span(&r, &mut mtx.lock());
        assert_eq!(tail(&empty), None);
        q.insert_tail(&mut mtx.lock(), s[0]);
        assert!(empty.next().is_none());
        assert_eq!(tail(&empty), None, "the queue was empty");

        let mut one = q.span(&r, &mut mtx.lock());
        assert_eq!(tail(&one), Some(1));
        q.insert_tail(&mut mtx.lock(), s[1]);
        q.insert_tail(&mut mtx.lock(), s[2]);
        assert_eq!(tail(&one), Some(1), "what came later is not the snapshot's");
        assert_eq!(one.next().map(|e| e.v), Some(1));
        assert!(one.next().is_none());
        assert_eq!(tail(&one), Some(1), "the walk is over");

        let mut from = q.span_from(&r, &mut mtx.lock(), &s[1]).unwrap();
        q.insert_tail(&mut mtx.lock(), s[3]);
        assert_eq!(tail(&from), Some(3));
        assert_eq!(from.by_ref().map(|e| e.v).collect::<Vec<_>>(), [2, 3]);
        // It is lent for as long as the witness is, not for as long as the span.
        let last = from.tail();
        drop(from);
        assert_eq!(last.map(|e| e.v), Some(3));

        drop(r);
        let mut w = rwl.write();
        for e in &s {
            q.remove(&mut w, &mut mtx.lock(), e);
        }
    }

    /// Purge's cursor: a walk resumed from an element kept between calls, after inserts, and
    /// after removals of other elements; refused once the cursor itself left the queue.
    #[test]
    fn a_span_resumes_from_a_cursor_on_the_queue() {
        let (rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        let s: Vec<_> = (1..=5).map(leaked).collect();
        for e in &s[..4] {
            q.insert_tail(&mut mtx.lock(), *e);
        }
        {
            let r = rwl.read();
            let span = q.span_from(&r, &mut mtx.lock(), &s[1]).map(walk);
            assert_eq!(span, Some(std::vec![2, 3, 4]));
        }
        q.insert_tail(&mut mtx.lock(), s[4]);
        {
            let mut w = rwl.write();
            q.remove(&mut w, &mut mtx.lock(), &s[0]);
            q.remove(&mut w, &mut mtx.lock(), &s[2]);
        }
        {
            let r = rwl.read();
            let span = q.span_from(&r, &mut mtx.lock(), &s[1]).map(walk);
            assert_eq!(span, Some(std::vec![2, 4, 5]), "after inserts and removals");
            let span = q.span_from(&r, &mut mtx.lock(), &s[4]).map(walk);
            assert_eq!(span, Some(std::vec![5]), "from the last");
        }
        let mut w = rwl.write();
        q.remove(&mut w, &mut mtx.lock(), &s[1]);
        drop(w);
        let r = rwl.read();
        assert!(
            q.span_from(&r, &mut mtx.lock(), &s[1]).is_none(),
            "a cursor removed since"
        );
        drop(r);
        let mut w = rwl.write();
        q.remove(&mut w, &mut mtx.lock(), &s[3]);
        q.remove(&mut w, &mut mtx.lock(), &s[4]);
    }

    #[test]
    fn span_from_refuses_an_element_of_another_queue_or_of_none() {
        let (rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        let other: PinQueue<StateList> = PinQueue::new();
        let a = leaked(1);
        let b = leaked(2);
        let c = leaked(3);
        q.insert_tail(&mut mtx.lock(), a);
        other.insert_tail(&mut mtx.lock(), b);
        let r = rwl.read();
        assert!(
            q.span_from(&r, &mut mtx.lock(), &b).is_none(),
            "another queue's"
        );
        assert!(q.span_from(&r, &mut mtx.lock(), &c).is_none(), "on none");
        assert!(
            PinQueue::<StateList>::new()
                .span_from(&r, &mut mtx.lock(), &c)
                .is_none(),
            "a queue that never took an element"
        );
        drop(r);
        let mut w = rwl.write();
        q.remove(&mut w, &mut mtx.lock(), &a);
        other.remove(&mut w, &mut mtx.lock(), &b);
    }

    /// Removal of the head, a middle element, the tail and the only element: the neighbours'
    /// links and the ends stay right after each.
    #[test]
    fn removal_of_head_middle_tail_and_only_element() {
        let (rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        let s: Vec<_> = (1..=5).map(leaked).collect();
        for e in &s {
            q.insert_tail(&mut mtx.lock(), *e);
        }
        let after = |q: &PinQueue<StateList>| {
            let r = rwl.read();
            walk(q.span(&r, &mut mtx.lock()))
        };
        let rm = |q: &PinQueue<StateList>, e: &State| {
            let mut w = rwl.write();
            q.remove(&mut w, &mut mtx.lock(), e);
        };
        rm(&q, &s[0]);
        assert_eq!(after(&q), [2, 3, 4, 5], "the head");
        rm(&q, &s[2]);
        assert_eq!(after(&q), [2, 4, 5], "the middle");
        rm(&q, &s[4]);
        assert_eq!(after(&q), [2, 4], "the tail");
        q.insert_tail(&mut mtx.lock(), s[4]);
        assert_eq!(after(&q), [2, 4, 5], "a tail after a removed tail");
        rm(&q, &s[1]);
        rm(&q, &s[4]);
        assert_eq!(after(&q), [4]);
        rm(&q, &s[3]);
        assert!(after(&q).is_empty(), "the only element");
        assert!(!s[3].entry_list.is_linked());
        q.insert_tail(&mut mtx.lock(), s[0]);
        assert_eq!(after(&q), [1], "an emptied queue takes elements again");
        rm(&q, &s[0]);
    }

    #[test]
    #[should_panic(expected = "not on this queue")]
    fn removing_an_element_of_another_queue_is_refused() {
        let (rwl, mtx) = locks();
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let other: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let a = leaked(1);
        let b = leaked(2);
        q.insert_tail(&mut mtx.lock(), a);
        other.insert_tail(&mut mtx.lock(), b);
        q.remove(&mut rwl.write(), &mut mtx.lock(), &b);
    }

    /// Q4: a queue's element carries no lock's identity, so a `PinList` of the ends lock
    /// refuses it, and a queue refuses a list's element.
    #[test]
    #[should_panic(expected = "not on a list of this lock")]
    fn a_list_of_the_ends_lock_refuses_a_queue_element() {
        let (_rwl, mtx) = locks();
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let l: &PinList<StateList> = Box::leak(Box::new(PinList::new()));
        let a = leaked(1);
        let mut g = mtx.lock();
        q.insert_tail(&mut g, a);
        l.remove(&mut g, &a);
    }

    #[test]
    #[should_panic(expected = "not on this queue")]
    fn a_queue_refuses_a_list_element() {
        let (rwl, mtx) = locks();
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let l: &PinList<StateList> = Box::leak(Box::new(PinList::new()));
        let a = leaked(1);
        l.insert_tail(&mut mtx.lock(), a);
        q.remove(&mut rwl.write(), &mut mtx.lock(), &a);
    }

    #[test]
    #[should_panic(expected = "a list of another lock")]
    fn a_queue_refuses_the_witness_of_another_ends_lock() {
        let (_rwl, mtx) = locks();
        let (_, mtx2) = locks();
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        q.insert_tail(&mut mtx.lock(), leaked(1));
        q.insert_tail(&mut mtx2.lock(), leaked(2));
    }

    #[test]
    #[should_panic(expected = "a list of another lock")]
    fn a_queue_refuses_the_witness_of_another_links_lock() {
        let (rwl, mtx) = locks();
        let (rwl2, _) = locks();
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        q.insert_tail(&mut mtx.lock(), leaked(1));
        let _ = q.span(&rwl.read(), &mut mtx.lock()).count();
        let _ = q.span(&rwl2.read(), &mut mtx.lock()).count();
    }

    #[test]
    #[should_panic(expected = "on a list already")]
    fn inserting_a_queued_element_again_is_refused() {
        let (_rwl, mtx) = locks();
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let a = leaked(1);
        q.insert_tail(&mut mtx.lock(), a);
        q.insert_tail(&mut mtx.lock(), a);
    }

    #[test]
    #[should_panic(expected = "dropped while linked")]
    fn a_queued_element_dropped_while_linked_panics() {
        let (_rwl, mtx) = locks();
        // The queue outlives the panic (leaked): it is never touched again.
        let q: &PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let a = Box::pin(State::new(1));
        q.insert_tail(&mut mtx.lock(), a.as_ref());
        drop(a);
    }

    #[test]
    #[should_panic(expected = "dropped with elements on it")]
    fn a_queue_dropped_with_elements_panics() {
        let (_rwl, mtx) = locks();
        let q: PinQueue<StateList> = PinQueue::new();
        q.insert_tail(&mut mtx.lock(), leaked(1));
        drop(q);
    }

    /// Two threads, the C's two kinds of user at once: one inserts at the tail under the
    /// mutex alone while the other walks under the read lock; every walk sees a prefix of the
    /// insertion order, ending at its snapshot, and never a state inserted after it.
    #[test]
    fn a_walker_and_an_inserter_run_at_once() {
        const N: u32 = 2000;
        let (rwl, mtx) = locks();
        let q: &'static PinQueue<StateList> = Box::leak(Box::new(PinQueue::new()));
        let states: Vec<Pin<&'static State>> = (1..=N).map(leaked).collect();
        let states = Arc::new(states);
        let done = Arc::new(AtomicBool::new(false));
        let inserter = {
            let states = Arc::clone(&states);
            let done = Arc::clone(&done);
            thread::spawn(move || {
                for e in states.iter() {
                    q.insert_tail(&mut mtx.lock(), *e);
                }
                done.store(true, Ordering::Release);
            })
        };
        let mut walks = 0u32;
        loop {
            let finished = done.load(Ordering::Acquire);
            let r = rwl.read();
            let seen = walk(q.span(&r, &mut mtx.lock()));
            drop(r);
            let len = u32::try_from(seen.len()).unwrap();
            assert!(seen.iter().copied().eq(1..=len), "a prefix, in order");
            walks += 1;
            if finished {
                assert_eq!(len, N);
                break;
            }
        }
        inserter.join().unwrap();
        assert!(walks >= 1);
        let mut w = rwl.write();
        for e in states.iter() {
            q.remove(&mut w, &mut mtx.lock(), e);
        }
        assert!(q.is_empty(&mtx.lock()));
    }

    /// Two walkers make the first use of a fresh queue at once (N8.5a0's review, F2): both
    /// bind its links lock under the shared witness, neither is refused. Many rounds, each
    /// with a fresh queue.
    #[test]
    fn two_first_spans_bind_a_fresh_queue_without_a_refusal() {
        let (rwl, mtx) = locks();
        for _ in 0..300 {
            let q: PinQueue<StateList> = PinQueue::new();
            let gate = std::sync::Barrier::new(2);
            thread::scope(|sc| {
                for _ in 0..2 {
                    sc.spawn(|| {
                        let r = rwl.read();
                        gate.wait();
                        assert_eq!(walk(q.span(&r, &mut mtx.lock())), Vec::<u32>::new());
                    });
                }
            });
        }
    }
}
/* </TESTS> */

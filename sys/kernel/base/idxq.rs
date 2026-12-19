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
//! `TAILQ`s of the elements of one array, linked by index: the queue owns no element, and
//! each operation is given the array its indices name (U316, N7.7b). Written for softraid's
//! units and ccbs (N7.7f), moved here when ahci(4)'s free and pending slot queues became its
//! second user: a driver does not import another driver's header.
//!
//! Every operation is O(1), as the C's `TAILQ` macros (`docs/COLLECTIONS.md`, the
//! `IdxQueue` section); a double insert, a removal from another queue or an index past the
//! array is `panic(9)`, so a slip cannot corrupt a list.

use core::marker::PhantomData;

use crate::assert::kpanic;

/// No index: the C's `NULL` link.
const NIL: u32 = u32::MAX;

/// An element's link in one [`IdxQueue`] family (a `TAILQ_ENTRY` of an array element): the
/// neighbours' indices and whether the element is linked at all.
#[derive(Clone, Copy, Debug)]
pub struct IdxLink {
    /// `tqe_prev`, as an index ([`NIL`] for the head).
    prev: u32,
    /// `tqe_next`, as an index ([`NIL`] for the tail).
    next: u32,
    /// On a queue of this family.
    linked: bool,
}

impl IdxLink {
    /// An unlinked element's link.
    pub const fn new() -> Self {
        Self {
            prev: NIL,
            next: NIL,
            linked: false,
        }
    }

    /// Whether the element is on a queue of the link's family.
    pub fn is_linked(&self) -> bool {
        self.linked
    }
}

impl Default for IdxLink {
    fn default() -> Self {
        Self::new()
    }
}

/// An array element's link of one family: which [`IdxLink`] of the element a queue uses (the
/// `field` of `TAILQ_INSERT_TAIL(head, elm, field)`).
pub trait IdxAdapter {
    /// The array's element.
    type Elem;
    /// The element's link of this family.
    fn link(e: &Self::Elem) -> &IdxLink;
    /// The element's link of this family, to change.
    fn link_mut(e: &mut Self::Elem) -> &mut IdxLink;
}

/// `TAILQ_HEAD` of array elements linked by index (N7.7f): the queue owns no element; each
/// operation is given the array its indices name. Insert, remove, `first`, `last`, `next` and
/// `prev` are O(1), as the C's. Inserting a linked element or removing one that is not on
/// this queue is `panic(9)`: a double insert cannot corrupt a list.
pub struct IdxQueue<A> {
    /// `tqh_first`.
    head: u32,
    /// `tqh_last`, as the last element's index.
    tail: u32,
    /// The elements on the queue.
    len: u32,
    _a: PhantomData<fn() -> A>,
}

impl<A: IdxAdapter> IdxQueue<A> {
    /// `TAILQ_INIT`.
    pub const fn new() -> Self {
        Self {
            head: NIL,
            tail: NIL,
            len: 0,
            _a: PhantomData,
        }
    }

    /// `TAILQ_EMPTY`.
    pub fn is_empty(&self) -> bool {
        self.head == NIL
    }

    /// The elements on the queue.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// `TAILQ_FIRST`.
    pub fn first(&self) -> Option<usize> {
        idx(self.head)
    }

    /// `TAILQ_LAST`.
    pub fn last(&self) -> Option<usize> {
        idx(self.tail)
    }

    /// `TAILQ_NEXT(a[i])`.
    pub fn next(&self, a: &[A::Elem], i: usize) -> Option<usize> {
        idx(A::link(&a[i]).next)
    }

    /// `TAILQ_PREV(a[i])`.
    pub fn prev(&self, a: &[A::Elem], i: usize) -> Option<usize> {
        idx(A::link(&a[i]).prev)
    }

    /// `TAILQ_INSERT_TAIL(q, a[i])`.
    pub fn insert_tail(&mut self, a: &mut [A::Elem], i: usize) {
        let me = slot(a, i);
        let l = A::link_mut(&mut a[i]);
        if l.linked {
            kpanic(format_args!("IdxQueue::insert_tail: element {i} is linked"));
        }
        *l = IdxLink {
            prev: self.tail,
            next: NIL,
            linked: true,
        };
        match idx(self.tail) {
            Some(t) => A::link_mut(&mut a[t]).next = me,
            None => self.head = me,
        }
        self.tail = me;
        self.len += 1;
    }

    /// `TAILQ_INSERT_HEAD(q, a[i])`.
    pub fn insert_head(&mut self, a: &mut [A::Elem], i: usize) {
        let me = slot(a, i);
        let l = A::link_mut(&mut a[i]);
        if l.linked {
            kpanic(format_args!("IdxQueue::insert_head: element {i} is linked"));
        }
        *l = IdxLink {
            prev: NIL,
            next: self.head,
            linked: true,
        };
        match idx(self.head) {
            Some(h) => A::link_mut(&mut a[h]).prev = me,
            None => self.tail = me,
        }
        self.head = me;
        self.len += 1;
    }

    /// `TAILQ_REMOVE(q, a[i])`: `panic(9)` when the element is not on this queue (its ends
    /// do not lead to this head and tail).
    pub fn remove(&mut self, a: &mut [A::Elem], i: usize) {
        let me = slot(a, i);
        let l = *A::link(&a[i]);
        let at_head = l.prev == NIL;
        let at_tail = l.next == NIL;
        if !l.linked || (at_head && self.head != me) || (at_tail && self.tail != me) {
            kpanic(format_args!(
                "IdxQueue::remove: element {i} is not on the queue"
            ));
        }
        match idx(l.prev) {
            Some(p) => A::link_mut(&mut a[p]).next = l.next,
            None => self.head = l.next,
        }
        match idx(l.next) {
            Some(n) => A::link_mut(&mut a[n]).prev = l.prev,
            None => self.tail = l.prev,
        }
        *A::link_mut(&mut a[i]) = IdxLink::new();
        self.len -= 1;
    }

    /// `TAILQ_FIRST` and its `TAILQ_REMOVE`.
    pub fn pop_head(&mut self, a: &mut [A::Elem]) -> Option<usize> {
        let h = idx(self.head)?;
        self.remove(a, h);
        Some(h)
    }

    /// The indices from the head (`TAILQ_FOREACH`), each step O(1).
    pub fn iter<'a>(&self, a: &'a [A::Elem]) -> IdxIter<'a, A> {
        IdxIter { a, at: self.head }
    }
}

impl<A: IdxAdapter> Default for IdxQueue<A> {
    fn default() -> Self {
        Self::new()
    }
}

/// [`IdxQueue::iter`]'s walk.
pub struct IdxIter<'a, A: IdxAdapter> {
    a: &'a [A::Elem],
    at: u32,
}

impl<A: IdxAdapter> Iterator for IdxIter<'_, A> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        let i = idx(self.at)?;
        self.at = A::link(&self.a[i]).next;
        Some(i)
    }
}

/// A link word as an index.
fn idx(v: u32) -> Option<usize> {
    (v != NIL).then_some(v as usize)
}

/// Element `i`'s link word, checked against the array (`panic(9)` past its end).
fn slot<T>(a: &[T], i: usize) -> u32 {
    match u32::try_from(i) {
        Ok(v) if i < a.len() && v != NIL => v,
        _ => kpanic(format_args!(
            "IdxQueue: index {i} past the array of {}",
            a.len()
        )),
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use super::*;

    /// An element of a test array with one link.
    struct E {
        l: IdxLink,
    }

    /// `E`'s link family.
    struct L;

    impl IdxAdapter for L {
        type Elem = E;
        fn link(e: &E) -> &IdxLink {
            &e.l
        }
        fn link_mut(e: &mut E) -> &mut IdxLink {
            &mut e.l
        }
    }

    fn elems(n: usize) -> std::vec::Vec<E> {
        (0..n).map(|_| E { l: IdxLink::new() }).collect()
    }

    #[test]
    fn an_index_queue_keeps_the_tailq_order() {
        let mut a = elems(5);
        let mut q: IdxQueue<L> = IdxQueue::new();
        assert!(q.is_empty() && q.first().is_none() && q.last().is_none());
        q.insert_tail(&mut a, 2);
        q.insert_tail(&mut a, 4);
        q.insert_head(&mut a, 0);
        q.insert_tail(&mut a, 1);
        assert_eq!(q.iter(&a).collect::<std::vec::Vec<_>>(), [0, 2, 4, 1]);
        assert_eq!((q.first(), q.last(), q.len()), (Some(0), Some(1), 4));
        assert_eq!((q.next(&a, 2), q.prev(&a, 2)), (Some(4), Some(0)));
        // A removal in the middle, at the head and at the tail, each O(1).
        q.remove(&mut a, 4);
        assert!(!a[4].l.is_linked());
        assert_eq!(q.pop_head(&mut a), Some(0));
        q.remove(&mut a, 1);
        assert_eq!(q.iter(&a).collect::<std::vec::Vec<_>>(), [2]);
        assert_eq!((q.first(), q.last(), q.len()), (Some(2), Some(2), 1));
        assert_eq!(q.pop_head(&mut a), Some(2));
        assert!(q.is_empty() && q.pop_head(&mut a).is_none());
        // An element unlinked goes on again.
        q.insert_tail(&mut a, 4);
        assert_eq!(q.iter(&a).collect::<std::vec::Vec<_>>(), [4]);
    }

    #[test]
    #[should_panic(expected = "is linked")]
    fn a_linked_element_is_not_inserted_twice() {
        let mut a = elems(2);
        let mut q: IdxQueue<L> = IdxQueue::new();
        let mut r: IdxQueue<L> = IdxQueue::new();
        q.insert_tail(&mut a, 1);
        r.insert_tail(&mut a, 1);
    }

    #[test]
    #[should_panic(expected = "not on the queue")]
    fn an_element_of_another_queue_is_not_removed() {
        let mut a = elems(3);
        let mut q: IdxQueue<L> = IdxQueue::new();
        let mut r: IdxQueue<L> = IdxQueue::new();
        q.insert_tail(&mut a, 0);
        r.insert_tail(&mut a, 1);
        // Element 1 heads and ends r, not q.
        q.remove(&mut a, 1);
    }

    #[test]
    #[should_panic(expected = "past the array")]
    fn an_index_past_the_array_panics() {
        let mut a = elems(2);
        let mut q: IdxQueue<L> = IdxQueue::new();
        q.insert_tail(&mut a, 2);
    }
}
/* </TESTS> */

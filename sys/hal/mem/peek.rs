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
//! A debugger's reads of `hal`'s own types by address.
//!
//! ddb's `show mbuf`, `show socket` and `show route` print the members of whatever is at an
//! address the operator typed. The C casts the address to a pointer; here nothing vouches for
//! what is there, so no reference is made of it: a printer reads each member it shows by the
//! structure's address and the member's offset, through [`Peek`], whose every word is one read of
//! ddb's token ([`crate::cpu::trap::DbCallToken::peek`]), and a read that faults ends it.
//!
//! The members that are `hal`'s types keep their layout to themselves: each has, beside its other
//! functions, either the offset of what it guards (`VALUE_AT`: the locks and cells) or a `peek`
//! that answers the address of what it names, 0 for nothing (the owned and counted handles and
//! the links). An `Option` of a handle needs no other function: `None` leaves one of the handle's
//! pointers null, and no handle has a null one, so `peek` answers 0 for it. What they answer is a
//! number to read at or to print, never a reference.

use crate::cpu::trap::Faulted;

/// What a debugger reads memory through. Every read is of the bytes at `at + off`, a structure's
/// address (the operator's: anything) and a member's offset, wrapping past the last address.
pub struct Peek<'a> {
    /// The word at an aligned address.
    word: &'a dyn Fn(usize) -> Result<u64, Faulted>,
}

impl<'a> Peek<'a> {
    /// Reads through `word`, which is given aligned addresses.
    pub fn new(word: &'a dyn Fn(usize) -> Result<u64, Faulted>) -> Self {
        Self { word }
    }

    /// Fills `buf` with the bytes at `at + off`.
    pub fn bytes(&self, at: usize, off: usize, buf: &mut [u8]) -> Result<(), Faulted> {
        let mut at = at.wrapping_add(off);
        let mut left = buf;
        while !left.is_empty() {
            let word = (self.word)(at & !7)?.to_ne_bytes();
            let from = &word[at & 7..];
            let n = from.len().min(left.len());
            let (now, rest) = left.split_at_mut(n);
            now.copy_from_slice(&from[..n]);
            left = rest;
            at = at.wrapping_add(n);
        }
        Ok(())
    }

    /// The `N` bytes at `at + off`.
    fn array<const N: usize>(&self, at: usize, off: usize) -> Result<[u8; N], Faulted> {
        let mut b = [0; N];
        self.bytes(at, off, &mut b)?;
        Ok(b)
    }

    /// The byte at `at + off`.
    pub fn u8(&self, at: usize, off: usize) -> Result<u8, Faulted> {
        self.array(at, off).map(u8::from_ne_bytes)
    }

    /// The `u16` at `at + off`.
    pub fn u16(&self, at: usize, off: usize) -> Result<u16, Faulted> {
        self.array(at, off).map(u16::from_ne_bytes)
    }

    /// The `i16` at `at + off`.
    pub fn i16(&self, at: usize, off: usize) -> Result<i16, Faulted> {
        self.array(at, off).map(i16::from_ne_bytes)
    }

    /// The `u32` at `at + off`.
    pub fn u32(&self, at: usize, off: usize) -> Result<u32, Faulted> {
        self.array(at, off).map(u32::from_ne_bytes)
    }

    /// The `i32` at `at + off`.
    pub fn i32(&self, at: usize, off: usize) -> Result<i32, Faulted> {
        self.array(at, off).map(i32::from_ne_bytes)
    }

    /// The `u64` at `at + off`.
    pub fn u64(&self, at: usize, off: usize) -> Result<u64, Faulted> {
        self.array(at, off).map(u64::from_ne_bytes)
    }

    /// The `i64` at `at + off`.
    pub fn i64(&self, at: usize, off: usize) -> Result<i64, Faulted> {
        self.array(at, off).map(i64::from_ne_bytes)
    }

    /// The address, or the size, at `at + off`.
    pub fn usize(&self, at: usize, off: usize) -> Result<usize, Faulted> {
        self.array(at, off).map(usize::from_ne_bytes)
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use std::vec::Vec;

    use super::*;
    use crate::arch::host::copy::host_word;
    use crate::ds::link::{Link, StaticMutex, Tagged, TaggedLink};
    use crate::ds::owned::SlistLink;
    use crate::mem::malloc::{M_WAITOK, MArc, MArray, MBox};
    use crate::mem::pool::{
        AnyArc, BoxPool, PR_WAITOK, PoolArc, PoolBox, Pooled, ThinArc, TypedPool,
    };
    use crate::sync::mutex::Mutexed;
    use crate::sync::once::OnceStatic;
    use crate::sync::refcnt::Refcnt;
    use crate::sync::rwlock::Guarded;
    use crate::sync::slot::ReadMostly;
    use crate::sync::smr::SmrArcLink;
    use crate::testutil;

    /// `x`'s address, for a read of it.
    fn addr<T>(x: &T) -> usize {
        core::ptr::from_ref(x).expose_provenance()
    }

    #[test]
    fn every_size_at_every_offset() {
        // The word at `a` is made of the bytes `a, a + 1, ..`.
        let word = |a: usize| {
            assert_eq!(a % 8, 0);
            Ok(u64::from_ne_bytes(core::array::from_fn(|i| (a + i) as u8)))
        };
        let p = Peek::new(&word);
        let want = |a: usize, n: usize| (a..a + n).map(|b| b as u8).collect::<Vec<u8>>();
        for off in 0..16 {
            let (at, a) = (0x1000, 0x1000 + off);
            assert_eq!(p.u8(at, off).unwrap().to_ne_bytes()[..], want(a, 1));
            assert_eq!(p.u16(at, off).unwrap().to_ne_bytes()[..], want(a, 2));
            assert_eq!(p.i16(at, off).unwrap().to_ne_bytes()[..], want(a, 2));
            assert_eq!(p.u32(at, off).unwrap().to_ne_bytes()[..], want(a, 4));
            assert_eq!(p.i32(at, off).unwrap().to_ne_bytes()[..], want(a, 4));
            assert_eq!(p.u64(at, off).unwrap().to_ne_bytes()[..], want(a, 8));
            assert_eq!(p.i64(at, off).unwrap().to_ne_bytes()[..], want(a, 8));
            assert_eq!(p.usize(at, off).unwrap().to_ne_bytes()[..], want(a, 8));
            let mut b = [0; 21];
            p.bytes(at, off, &mut b).unwrap();
            assert_eq!(b[..], want(a, 21));
            p.bytes(at, off, &mut []).unwrap();
        }
    }

    /// The last addresses wrap to the first ones, as the C's pointer arithmetic does, and a
    /// fault ends the read where it is, no word read after it.
    #[test]
    fn a_read_wraps_and_a_fault_ends_it() {
        let reads = Cell::new(0);
        let fault = Faulted {
            cause: crate::cpu::trap::FaultCause::Abort,
            esr: 0,
            far: 8,
            elr: 0,
        };
        let word = |a: usize| {
            reads.set(reads.get() + 1);
            if a == 8 { Err(fault) } else { Ok(a as u64) }
        };
        let p = Peek::new(&word);
        assert_eq!(p.u8(usize::MAX - 7, 0), Ok(0xf8));
        assert_eq!(p.u64(usize::MAX, 1), Ok(0));
        reads.set(0);
        assert_eq!(p.bytes(usize::MAX, 0, &mut [0; 64]), Err(fault));
        assert_eq!(reads.get(), 3);
    }

    /// `M_KEVENT`, a type of the C's table.
    const M_KEVENT: i32 = 137;

    /// A value of two words, the second told from the item's own words.
    struct Two(u64, u64);

    static TWOS: BoxPool<Two> = BoxPool::new();
    static OTHERS: BoxPool<Other> = BoxPool::new();
    static MTX: Mutexed<()> = Mutexed::new(0, ());
    static OTHER_MTX: Mutexed<()> = Mutexed::new(0, ());

    impl Pooled for Two {
        const POOL: &'static BoxPool<Self> = &TWOS;
    }

    impl Tagged for Two {
        const LOCK: StaticMutex = StaticMutex::of(&MTX);
    }

    struct Other(u64);

    impl Pooled for Other {
        const POOL: &'static BoxPool<Self> = &OTHERS;
    }

    impl Tagged for Other {
        const LOCK: StaticMutex = StaticMutex::of(&OTHER_MTX);
    }

    /// What a value guarded by each cell reads as, before and after it changes.
    #[test]
    fn the_cells_say_where_their_value_is() {
        let p = Peek::new(&host_word);
        let m = Mutexed::new(0, Two(1, 2));
        m.lock().1 = 3;
        assert_eq!(p.u64(addr(&m), Mutexed::<Two>::VALUE_AT + 8), Ok(3));
        let r = ReadMostly::new(Two(4, 5));
        assert_eq!(p.u64(addr(&r), ReadMostly::<Two>::VALUE_AT + 8), Ok(5));
        let g = <Guarded<u64>>::new_net(6);
        assert_eq!(p.u64(addr(&g), <Guarded<u64>>::VALUE_AT), Ok(6));

        let o = OnceStatic::new();
        assert_eq!(OnceStatic::<Two>::peek(&p, addr(&o), 0), Ok(0));
        assert!(o.set(Two(7, 8)).is_ok());
        let v = OnceStatic::<Two>::peek(&p, addr(&o), 0).unwrap();
        assert_eq!(v, addr(o.get().unwrap()));
        assert_eq!((p.u64(v, 0), p.u64(v, 8)), (Ok(7), Ok(8)));
        assert_eq!(o.get().map(|t| (t.0, t.1)), Some((7, 8)));

        let n = Refcnt::new();
        n.take();
        assert_eq!(Refcnt::peek(&p, addr(&n), 0), Ok(2));
        assert_eq!(
            SmrArcLink::peek_retired(&p, addr(&SmrArcLink::new()), 0),
            Ok(0)
        );
    }

    /// Each handle answers the address of its value, and an `Option` of one that is `None` 0.
    #[test]
    fn the_handles_say_what_they_name() {
        static P: TypedPool<Two> = TypedPool::new();
        testutil::install();
        let p = Peek::new(&host_word);
        assert_eq!(P.init(0, PR_WAITOK, "testpeek"), Ok(()));

        let mut h = P.get_shared(PR_WAITOK, || Two(1, 2));
        let v = PoolArc::<Two>::peek(&p, addr(&h), 0).unwrap();
        assert_eq!(v, addr(&**h.as_ref().unwrap()));
        assert_eq!(p.u64(v, 8), Ok(2));
        assert_eq!(PoolArc::<Two>::peek_count(&p, v), Ok(1));
        let arc = h.take().unwrap();
        assert_eq!(PoolArc::<Two>::peek(&p, addr(&h), 0), Ok(0));

        let mut thin = Some(ThinArc::new(arc.clone()));
        assert_eq!(ThinArc::peek(&p, addr(&thin), 0), Ok(v));
        assert_eq!(PoolArc::<Two>::peek_count(&p, v), Ok(2));
        let mut any = thin.take().map(ThinArc::widen);
        assert_eq!(ThinArc::peek(&p, addr(&thin), 0), Ok(0));
        assert_eq!(AnyArc::peek(&p, addr(&any), 0), Ok(v));
        any = None;
        assert_eq!(AnyArc::peek(&p, addr(&any), 0), Ok(0));
        assert_eq!(PoolArc::<Two>::peek_count(&p, v), Ok(1));

        let mut m = MArc::new(M_KEVENT, M_WAITOK, Two(3, 4));
        let v = MArc::<Two>::peek(&p, addr(&m), 0).unwrap();
        assert_eq!(v, addr(&**m.as_ref().unwrap()));
        assert_eq!(MArc::<Two>::peek_count(&p, v), Ok(1));
        any = m.clone().map(MArc::erase);
        assert_eq!(AnyArc::peek(&p, addr(&any), 0), Ok(v));
        assert_eq!(MArc::<Two>::peek_count(&p, v), Ok(2));
        m = None;
        assert_eq!(MArc::<Two>::peek(&p, addr(&m), 0), Ok(0));

        let mut b = MBox::new(M_KEVENT, M_WAITOK, Two(5, 6));
        let v = MBox::<Two>::peek(&p, addr(&b), 0).unwrap();
        assert_eq!(v, addr(&**b.as_ref().unwrap()));
        b = None;
        assert_eq!(MBox::<Two>::peek(&p, addr(&b), 0), Ok(0));

        let mut a = MArray::new(M_KEVENT, M_WAITOK, 3, |i| i as u16);
        let (v, len) = MArray::<u16>::peek(&p, addr(&a), 0).unwrap();
        assert_eq!((v, len), (addr(&a.as_ref().unwrap()[0]), 3));
        a = None;
        assert_eq!(MArray::<u16>::peek(&p, addr(&a), 0), Ok((0, 0)));
    }

    /// The links answer what their own `get` does, a tagged one its item without the tag.
    #[test]
    fn the_links_say_what_they_name() {
        static NEXT: Two = Two(1, 2);
        testutil::install();
        let p = Peek::new(&host_word);
        assert_eq!(TWOS.init(0, PR_WAITOK, "testpeekt"), Ok(()));
        assert_eq!(OTHERS.init(0, PR_WAITOK, "testpeeko"), Ok(()));

        let l = Link::new();
        assert_eq!(Link::<Two>::peek(&p, addr(&l), 0), Ok(0));
        l.set(Some(&NEXT));
        assert_eq!(Link::<Two>::peek(&p, addr(&l), 0), Ok(addr(&NEXT)));

        let mut b = TWOS.get(PR_WAITOK, || Two(3, 4));
        let v = PoolBox::<Two>::peek(&p, addr(&b), 0).unwrap();
        assert_eq!(v, addr(&**b.as_ref().unwrap()));
        let two = b.take().unwrap();
        assert_eq!(PoolBox::<Two>::peek(&p, addr(&b), 0), Ok(0));
        let mut next = SlistLink::<Two>::new();
        assert_eq!(SlistLink::<Two>::peek(&p, addr(&next), 0), Ok(0));
        assert!(next.set(two).is_none());
        assert_eq!(SlistLink::<Two>::peek(&p, addr(&next), 0), Ok(v));

        let t = TaggedLink::<Two, Other>::new();
        assert_eq!(TaggedLink::<Two, Other>::peek(&p, addr(&t), 0), Ok(0));
        let two = next.take().unwrap();
        assert!(t.set_a(&MTX.lock(), two).is_ok());
        assert_eq!(TaggedLink::<Two, Other>::peek(&p, addr(&t), 0), Ok(v));
        drop(t.take_a(&mut MTX.lock()));
        let other = OTHERS.get(PR_WAITOK, || Other(5)).unwrap();
        let v = addr(&*other);
        assert_eq!(other.0, 5);
        assert!(t.set_b(&OTHER_MTX.lock(), other).is_ok());
        assert_eq!(TaggedLink::<Two, Other>::peek(&p, addr(&t), 0), Ok(v));
        assert_eq!(p.u64(v, 0), Ok(5));
    }
}
/* </TESTS> */

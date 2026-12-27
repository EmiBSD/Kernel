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
 * Copyright (c) 2019-2020 Visa Hankala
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
 * Copyright (c) 2019 Visa Hankala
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
//! Safe memory reclamation, `smr_call(9)`: readers walk shared data inside a read section
//! without locks; a writer unlinks an object under its lock and hands its release to the
//! deferred queue, which runs it once every CPU has passed a quiescent state (a context
//! switch or the idle loop: [`idle`]) after the release was queued, so no read section that
//! could have seen the object is still open. The protocol of `kern_smr.c` and `<sys/smr.h>`:
//! the read sections ([`read`]), the per-CPU queues and the
//! system's ([`defer_link`], `smr_dispatch`), the grace period (`grace_wait`, which only
//! [`Batch::run`] calls, before it runs anything), the barrier ([`barrier`]); the SMR thread
//! that drives it is `kernel::base::smr`'s (it needs the kernel's clock, `ratecheck` and
//! `kthread_create`), and the CPU walk it waits over is the kernel's scheduler, handed to
//! [`Batch::run`] as a [`CpuWalk`].
//!
//! Upstream: sys/kern/kern_smr.c @ 3ce1f3f79392
//! Upstream: sys/sys/smr.h @ 3ce1f3f79392
//! LZ: sys/kern/kern_smr.rs@3c62ede68802
//! LZ: sys/sys/smr.rs@3c62ede68802
//!
//! **The queues.** A deferred call is an [`SmrLink`] (`struct smr_entry`: three words, the
//! next link, the function, its argument) embedded in the object it releases, so a deferral
//! allocates nothing. A link is idle, queued (on exactly one list: its CPU's, the system's,
//! or the SMR thread's private batch) or run; [`defer_link`] claims an idle (or run) link by
//! a compare-and-swap of its state, so two CPUs never queue one link, and the thread marks
//! it run after reading its function and argument and before calling it, the call being its
//! last use of the link. A CPU's list is changed at `splhigh` by that CPU (the C's
//! `smr_call_impl`); the system's list under [`DEFERRED`]'s mutex at `IPL_HIGH` (`smr_lock`);
//! the batch by the SMR thread alone.
//!
//! **The grace period.** [`GRACE_PERIOD`] is announced by `grace_wait` (incremented, one
//! caller at a time: [`GRACE`]); each CPU's view of it advances only in [`idle`], which is
//! called from the scheduler's switch and idle loop, never inside a read section (checked
//! always, not only under `diagnostic`: it is the premise of [`SmrPtr::load`]). `grace_wait`
//! makes every running CPU whose view is behind pass [`idle`] (the calling thread pegged to it
//! in turn, [`CpuWalk::peg`]) and checks that it did, always, so when it returns every read
//! section open at the announcement has ended. It runs only inside [`Batch::run`], before the
//! batch's calls, so no release can be run without one.
//!
//! ## Soundness
//!
//! - S1, links: a pointer on a list names a queued [`SmrLink`] that stays valid until the
//!   thread marks it run: a `'static` entry ([`defer_link`]), the link of an
//!   item a [`SmrRetired`] gave up to the queue (the item freed only by its release, after
//!   the mark), or [`barrier`]'s own link on its frame (which returns only once it sees the
//!   mark). A list changes only under its owner (the CPU at `splhigh`, the mutex, the
//!   thread), so its walks never race.
//! - S2, the published target: an [`SmrPtr`]'s word names the item its owner cell holds,
//!   alive while published; a target leaves only through [`SmrPtr::store`] into an
//!   [`SmrRetired`] whose one way out is its deferral, released by the thread only after a
//!   [`grace_wait`] that started after the retirement.
//! - S3, quiescence: a CPU inside a read section never runs [`idle`] ([`idle`] panics on a
//!   non-zero depth, and [`SmrRead`] is neither `Send` nor `Sync`, so it stays on its CPU;
//!   only its drop lowers its count), so its view cannot reach a period announced after its
//!   section began; `grace_wait` cannot return while that section lives, given the
//!   [`CpuWalk`] it is handed: `running(n)` must not call a CPU that runs threads not
//!   running (`sys/hal/mem/trust.rs`, the walk's contract, which the soundness rests on; `hal`
//!   checks it only at best, by relaxed loads of a skipped CPU's counts, and panics when it
//!   happens to see one inside a section), and a `peg` that does not make the CPU pass
//!   [`idle`] is `panic(9)` (checked after every peg, in every kernel).
//! - S4, counted words: a non-null [`SmrArcWord`] (or [`SmrTaggedWord`]) holds one counted
//!   reference to its target, a counted handle's ([`CountedArc`]: a [`PoolArc`] or a
//!   [`MArc`](crate::mem::malloc::MArc), the word's type naming which) given up by its `into_raw`, so the target
//!   lives while the word names it. A reference leaves a word in two ways only: into an
//!   [`SmrRetiredArc`], whose one way out is its retirement (its drop: the reference parked on
//!   the item's [`SmrArcLink`] and dropped by the SMR thread after a grace period announced
//!   after the retirement, S3 keeping every section open then waiting), or moved whole into
//!   another word ([`SmrArcWord::restore`]), which goes on counting it; a word's own drop
//!   retires its reference the same way. So a reference a reader loaded stays counted until
//!   every section open when it left the last word that held it has ended, and a reader's
//!   [`SmrRef`] borrows its section. The release drops exactly the references queued with it
//!   (the link's state word counts them), so an item retired by many words, or again while
//!   a release of it is queued, is released once per reference, never early.
//!
//! ## Deviations
//! - `WITNESS` is not configured and `dt(4)` is not ported (the C's `smr_lock_obj` and
//!   `TRACEPOINT`s).
//! - The read-section depth is counted always, not only under `DIAGNOSTIC`, and [`idle`]
//!   inside a read section is `panic(9)` always: a safe reader's reference must not outlive
//!   its protection (S3). One relaxed load and store per enter and leave.
//! - [`barrier`] dispatches its CPU's queue itself once its link is queued, where the C
//!   leaves that to the switch its sleep makes (`smr_idle`): the same moment.
//!
//! ## Redesign
//! - LZ's `SmrEntry` with a `SimpleqEntry` link, its `unsafe impl Sync`, and the C's
//!   `smr_call(&'static SmrEntry, func, arg)` whose double queueing the C catches only under
//!   `DIAGNOSTIC` (`KASSERT(smr->smr_func == NULL)`) -> [`SmrLink`], whose state word makes a
//!   second queueing of a queued link `panic(9)` in every kernel (a corrupted list would be
//!   memory unsafety); a run link may be queued again, as in the C, and `diagnostic` keeps the
//!   C's `KASSERT` on it. `smr_init` is [`SmrLink::init`].
//! - `kern_smr.c`'s globals under `smr_lock` (`smr_deferred`, `smr_ndeferred`,
//!   `smr_expedite`) -> one `Mutexed<Deferred>` at `IPL_HIGH` ([`DEFERRED`]); the five SMR
//!   members of `struct schedstate_percpu` (`spc_deferred`, `spc_ndeferred`, `spc_smrdepth`,
//!   `spc_smrexpedite`, `spc_smrgp`) -> this module's `PerCpu<SmrCpu>`, with the CPU's idle
//!   thread's address beside them for `smr_cpu_is_idle` ([`set_idle_thread`]).
//! - `smr_thread`'s two sleeps and its queue concatenation -> [`wait`] and [`collect`] (a
//!   [`Batch`] that [`Batch::run`] runs); the thread itself is `kernel::base::smr::thread`.
//!   `smr_wakeup` and `smr_wakeup_tmo` are gone: a dispatch that finds the system's queue
//!   empty wakes the thread at once, and the thread pauses `SMR_PAUSE` before collecting
//!   unless the work is expedited, so a first call still waits about 100 ms, as the C's
//!   timeout makes it, and `hal` needs no timeout.
//! - `smr_grace_wait`'s `CPU_INFO_FOREACH`, `CPU_IS_RUNNING` and `sched_peg_curproc` -> a
//!   [`CpuWalk`] the caller passes (the kernel's scheduler; a test's fake): a parameter, not a
//!   bridge (decision 39).
//! - `smr_barrier_impl`'s `struct cond` and the `'static` entry LZ lent from its frame by an
//!   `unsafe` cast -> [`barrier`]'s link on its frame, queued by pointer, the wait's
//!   condition the link's own run mark: no cast, no lifetime extended.
//! - `SMR_PTR_GET`/`SMR_PTR_GET_LOCKED`/`SMR_PTR_SET_LOCKED` over a raw pointer -> [`SmrPtr`]:
//!   a published pool item ([`SmrLinked`]), loaded inside a read section for that section's
//!   lifetime ([`SmrPtr::load`]) or under the writer's lock, which the pointer is keyed to as
//!   a `Guarded` cell is ([`SmrPtr::load_locked`]); a store gives the old target back as an
//!   [`SmrRetired`], whose only way out is the deferred release (its drop defers it), so an
//!   object can be neither freed early nor leaked by accident. `bsd`'s
//!   `SmrPtr` went with its last user, `bsd`'s art (N8.4b), and its `SmrSlistHead` with pflow(4)
//!   (N8.7), whose list, as bpf(4)'s, is of `SmrArcWord`s. So did the C-style read sections
//!   (`read_enter`, `read_leave`), which it alone still opened, and their own count.
//! - N6.3b: `SMR_PTR_GET`/`SMR_PTR_SET_LOCKED` over a pointer to a *counted* object that
//!   several words name at once (`rt_next` and `an_value` of the routing table's `rtentry`,
//!   whose `rt_refcnt` the table holds; the ART's heap entries, one node named by every
//!   fringe word it is allotted to) -> [`SmrArcWord`] and its tagged twin [`SmrTaggedWord`]
//!   (the C's `art_heap_entry`, whose low bit tells a node from a heap): each word counts a
//!   reference of its own, so a reader's [`SmrRef`] is sound by SMR alone, where the C's
//!   `rtable_delete` relied on the net lock ("an and the rt ref could still be alive on other
//!   cpus", rtable.c). A store gives the old reference back as an [`SmrRetiredArc`]; the
//!   retirement parks it on the item's [`SmrArcLink`] (the `struct smr_entry` the item
//!   embeds), whose one deferred call drops every reference parked before it was queued and
//!   queues itself again for those parked after: the C's per-object `smr_call` needs one
//!   entry per retirement, and an ART node is retired by hundreds of fringe words in one
//!   `art_allot`, and again by the next insert under the same prefix. `SmrPtr::new_kernel`
//!   keys a pointer to the kernel lock (`rtmap_grow`'s `KERNEL_ASSERT_LOCKED`).
//! - N6.3c: the same words over an object the C `malloc`s (`struct bpf_d`, `struct bpf_if`,
//!   `struct bpf_program_smr`: bpf.c's `malloc(M_DEVBUF)`s, whose `bd_refcnt` and
//!   `SMR_SLIST`/`SMR_PTR` words the tap walks without a lock) -> the words' second type
//!   parameter, the handle whose references they hold ([`CountedArc`], sealed: [`PoolArc`],
//!   the default, so the routing table's words are written as before, or [`MArc`](crate::mem::malloc::MArc)), so a
//!   counted `malloc(9)` block is published and retired with the proof S4 gives a pool item
//!   and no pool (no `vmstat -m` row) is made for it. The handle's `into_raw`/`from_raw`
//!   take a [`Seal`] only this module makes: nothing outside `hal::sync::smr` gives a reference up
//!   to a word or rebuilds one.

use core::cell::Cell;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::{self, ManuallyDrop, offset_of};
use core::ops::Deref;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use crate::assert::{hal_panic, kassert};
use crate::cpu;
use crate::cpu::intr::{IPL_HIGH, splhigh};
use crate::cpu::trap::Faulted;
use crate::mem::peek::Peek;
use crate::mem::pool::{BoxPool, PoolArc, PoolBox};
use crate::sync::mutex::Mutexed;
use crate::sync::percpu::{PerCpu, PerCpuInit};
use crate::sync::rwlock::{Exclusive, Guarded, RawRwlock, Witness};
use crate::sync::sleep::{self, INFSLP, PVM};

/// `SMR_PAUSE`: the pause between rounds, 100 ms, in nanoseconds.
const SMR_PAUSE_NSEC: u64 = 100_000_000;

/// A link's state word when it is the last of its list (a queued link otherwise holds its
/// successor). Never an address: links are aligned to 8.
const TAIL: *mut SmrLink = ptr::without_provenance_mut(1);

/// A link's state word once the SMR thread took it off its batch to run its call.
const RAN: *mut SmrLink = ptr::without_provenance_mut(2);

/// [`SmrArcLink`]'s state: a release is queued.
const ARC_QUEUED: u64 = 1;

/// [`SmrArcLink`]'s state: one reference waiting for the next release (bits 1..32).
const ARC_PENDING_ONE: u64 = 1 << 1;

/// [`SmrArcLink`]'s state: the references waiting for the next release.
const ARC_PENDING_MASK: u64 = ((1 << 31) - 1) << 1;

/// [`SmrArcLink`]'s state: where the references the queued release drops start.
const ARC_FLIGHT_SHIFT: u32 = 32;

/// `struct smr_entry`: a deferred call, embedded in the object it releases. Idle as made
/// (all zero, as the C's `M_ZERO` memory and `smr_init` leave it).
pub struct SmrLink {
    /// `smr_list`: null while idle; while queued the next link or `TAIL`; `RAN` once run.
    next: AtomicPtr<SmrLink>,
    /// `smr_func`: written by the CPU that claimed the link, before it is on a list; read by
    /// the SMR thread after taking it off its batch.
    func: Cell<Option<fn(*mut c_void)>>,
    /// `smr_arg`.
    arg: AtomicPtr<c_void>,
}

impl SmrLink {
    /// An idle link.
    pub const fn new() -> Self {
        Self {
            next: AtomicPtr::new(ptr::null_mut()),
            func: Cell::new(None),
            arg: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// `smr_init(smr)`: the link idle again once its call ran (nothing for an idle one).
    /// `panic(9)` for a queued link, whose list would be cut.
    pub fn init(&self) {
        match self
            .next
            .compare_exchange(RAN, ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {}
            Err(p) if p.is_null() => {}
            Err(_) => hal_panic(format_args!("smr_init: entry on a queue")),
        }
    }

    /// Claims the link for one deferral of `func(arg)`: idle (or run, as the C allows) to
    /// queued-and-last. `panic(9)` for a link already queued.
    fn claim(&self, func: fn(*mut c_void), arg: *mut c_void) {
        let mut from = ptr::null_mut();
        loop {
            match self
                .next
                .compare_exchange(from, TAIL, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break,
                Err(p) if p == RAN && from.is_null() => {
                    // KASSERT(smr->smr_func == NULL): the C asks for `smr_init` between two
                    // calls under `DIAGNOSTIC`.
                    kassert!(p != RAN);
                    from = RAN;
                }
                Err(_) => hal_panic(format_args!("smr_call: entry already queued")),
            }
        }
        // The claim made this CPU the link's only writer until it is on a list.
        self.func.set(Some(func));
        self.arg.store(arg, Ordering::Relaxed);
    }
}

impl Default for SmrLink {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `SmrLink` is `Sync` for its one non-atomic field, `func` (a `Cell`): it is written
// only by the CPU whose compare-and-swap of `next` won the link from idle or run (`claim`),
// before the link is on any list, and read only by the SMR thread after taking the link off
// its private batch; the claim's `AcqRel` exchange, the list moves under `splhigh` and the
// mutex, and the thread's `Release` store of `RAN` after its read order those accesses, so no
// two of them race. Every other access is atomic.
unsafe impl Sync for SmrLink {}

/// A singly-linked list of queued links, oldest first (`SIMPLEQ`), changed only by its owner
/// (S1); the words are atomics so the lists can be statics.
struct Chain {
    head: AtomicPtr<SmrLink>,
    tail: AtomicPtr<SmrLink>,
}

impl Chain {
    const fn new() -> Self {
        Self {
            head: AtomicPtr::new(ptr::null_mut()),
            tail: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// `SIMPLEQ_INSERT_TAIL` of a link just claimed (its word is `TAIL`).
    fn append(&self, l: NonNull<SmrLink>) {
        let l = l.as_ptr();
        let t = self.tail.load(Ordering::Relaxed);
        if t.is_null() {
            self.head.store(l, Ordering::Relaxed);
        } else {
            link_ref(t).next.store(l, Ordering::Release);
        }
        self.tail.store(l, Ordering::Relaxed);
    }

    /// `SIMPLEQ_CONCAT(self, other)`: `other`'s links after this list's, `other` emptied.
    fn concat(&self, other: &Chain) {
        let h = other.head.swap(ptr::null_mut(), Ordering::Relaxed);
        let t = other.tail.swap(ptr::null_mut(), Ordering::Relaxed);
        if h.is_null() {
            return;
        }
        let mine = self.tail.load(Ordering::Relaxed);
        if mine.is_null() {
            self.head.store(h, Ordering::Relaxed);
        } else {
            link_ref(mine).next.store(h, Ordering::Release);
        }
        self.tail.store(t, Ordering::Relaxed);
    }
}

/// One CPU's SMR state (the five members of `struct schedstate_percpu` and its idle thread).
struct SmrCpu {
    /// `spc_deferred`: the calls this CPU queued, changed at `splhigh` by this CPU.
    deferred: Chain,
    /// `spc_ndeferred`.
    ndeferred: AtomicU32,
    /// `spc_smrdepth`: the [`SmrRead`] sections open on this CPU (counted
    /// always: S3).
    depth: AtomicU32,
    /// `spc_smrexpedite`.
    expedite: AtomicU8,
    /// `spc_smrgp`: this CPU's view of the grace period, read by [`grace_wait`] elsewhere.
    gp: AtomicU8,
    /// `spc_idleproc`'s address (0 before the scheduler names it), for `smr_cpu_is_idle`.
    idle: AtomicUsize,
}

impl PerCpuInit for SmrCpu {
    const INIT: Self = SmrCpu {
        deferred: Chain::new(),
        ndeferred: AtomicU32::new(0),
        depth: AtomicU32::new(0),
        expedite: AtomicU8::new(0),
        gp: AtomicU8::new(0),
        idle: AtomicUsize::new(0),
    };
}

/// `smr_deferred`, `smr_ndeferred` and `smr_expedite`: the calls every CPU dispatched,
/// waiting for the SMR thread.
struct Deferred {
    links: Chain,
    n: u32,
    expedite: bool,
}

/// A read section (`smr_read_enter` .. `smr_read_leave`): what an [`SmrPtr::load`] borrows.
/// Neither `Send` nor `Sync`: it belongs to the CPU it was opened on, which must not switch
/// threads (sleep, yield) while it lives; [`idle`] refuses to run under one.
#[must_use = "dropping the section at once ends it"]
pub struct SmrRead {
    /// The CPU the section was opened on (the guard never leaves it).
    cpu: &'static SmrCpu,
    _not_send: PhantomData<*const ()>,
}

impl Drop for SmrRead {
    #[inline]
    fn drop(&mut self) {
        leave(self.cpu);
    }
}

/// An object [`SmrPtr`] publishes: a pool item of its own type's one pool, carrying the
/// [`SmrLink`] its deferred release is queued by (`struct smr_entry` embedded in the object,
/// the C's `if_map`, `bpf_program_smr`).
pub trait SmrLinked: Send + Sync + Sized + 'static {
    /// The pool every published item of the type comes from (checked at
    /// [`SmrPtr::store`]), which its release puts it back into.
    const POOL: &'static BoxPool<Self>;
    /// The item's own link (checked to lie within the item).
    fn smr_link(&self) -> &SmrLink;
}

/// `SMR_PTR_GET`/`SMR_PTR_GET_LOCKED`/`SMR_PTR_SET_LOCKED` over one published object: readers
/// load it inside a read section; the writer, holding the lock the pointer is keyed to, loads
/// it and stores a new one, the old one coming back as an [`SmrRetired`].
pub struct SmrPtr<T: SmrLinked> {
    /// What readers load (`Acquire`): the owner cell's item, null when it holds none.
    word: AtomicPtr<T>,
    /// The published item's box, under the writer's lock: moved whole, never dereferenced
    /// mutably, so the readers' shared references coexist with it.
    owner: Guarded<Option<PoolBox<T>>>,
}

impl<T: SmrLinked> SmrPtr<T> {
    /// A null pointer whose writers hold the `static` lock `lock`.
    pub const fn new_static(lock: &'static RawRwlock) -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            owner: Guarded::new_static(lock, None),
        }
    }

    /// A null pointer whose writers hold the kernel lock (`rtmap_grow`'s
    /// `KERNEL_ASSERT_LOCKED`): its witness is `hal::sync::klock::witness`.
    pub const fn new_kernel() -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            owner: Guarded::new_kernel(None),
        }
    }

    /// A null pointer whose writers hold `lock` (a lock embedded beside it).
    pub fn new_keyed(lock: &RawRwlock) -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            owner: Guarded::new_keyed(lock, None),
        }
    }

    /// `SMR_PTR_GET(pptr)`: the published object, for the read section `g`.
    pub fn load<'g>(&'g self, _g: &'g SmrRead) -> Option<&'g T> {
        let p = self.word.load(Ordering::Acquire);
        // SAFETY: a non-null word was stored by `store` from the item its owner cell then
        // held (`PoolBox::as_ptr`, the box's own pointer), an initialised `T` that only shared
        // references reach (the cell never dereferences it mutably). That item stays alive
        // while published, and once replaced it is held by an `SmrRetired` whose only way out
        // is its deferral, run by the SMR thread only after a `grace_wait` announced after
        // the retirement (S2). The section `g` was opened on this CPU before this load and
        // stays on it (`SmrRead` is neither `Send` nor `Sync`), and this CPU's view of the
        // grace period cannot advance while it lives (`idle` panics under a read section, and
        // only `g`'s drop lowers the guards' count, S3), so that `grace_wait` cannot return,
        // nor the item be freed, before `g` ends: `grace_wait` waits for every CPU the
        // `CpuWalk` calls running (its contract, a trust boundary of `sys/hal/mem/trust.rs`: a CPU
        // that may run threads is called running) and checks that each it pegged passed
        // `idle`. The reference borrows `g` and `self`, so it cannot outlive either.
        unsafe { p.as_ref() }
    }

    /// `SMR_PTR_GET_LOCKED(pptr)`: the published object, for the writer holding the lock the
    /// pointer is keyed to (a witness of another lock is `panic(9)`).
    pub fn load_locked<'a, W: Witness + ?Sized>(&'a self, w: &'a W) -> Option<&'a T> {
        self.owner.get(w).as_deref()
    }

    /// `SMR_PTR_SET_LOCKED(pptr, val)`: publishes `new` (or nothing) once everything it holds
    /// is written (`Release`), under the writer's lock held alone; the old object, if any,
    /// comes back retired. `panic(9)` for an item of another pool than `T::POOL`.
    pub fn store<W: Exclusive + ?Sized>(
        &self,
        w: &mut W,
        new: Option<PoolBox<T>>,
    ) -> Option<SmrRetired<T>> {
        if let Some(b) = &new {
            check_pool(b);
        }
        let slot = self.owner.get_mut(w);
        let p = new
            .as_ref()
            .map_or(ptr::null_mut(), |b| PoolBox::as_ptr(b).cast_mut());
        let old = mem::replace(slot, new);
        self.word.store(p, Ordering::Release);
        old.map(|b| SmrRetired { item: Some(b) })
    }

    /// `SMR_PTR_SET_LOCKED(pptr, NULL)`: unpublishes the object, which comes back retired.
    pub fn take<W: Exclusive + ?Sized>(&self, w: &mut W) -> Option<SmrRetired<T>> {
        self.store(w, None)
    }
}

impl<T: SmrLinked> Drop for SmrPtr<T> {
    fn drop(&mut self) {
        // No reader borrows the pointer any more (`&mut self`); the object goes the deferred
        // way all the same, as the C's destroyers do.
        self.word.store(ptr::null_mut(), Ordering::Relaxed);
        if let Some(b) = self.owner.get_mut_owned().take() {
            drop(SmrRetired { item: Some(b) });
        }
    }
}

/// An object unpublished by [`SmrPtr::store`], which readers may still be looking at: its
/// one way out is [`SmrRetired::defer`] (its drop defers it too), the release after the next
/// grace period. Neither the object nor its box can be reached through it.
#[must_use = "a retired object is released by its deferral (dropping it defers it)"]
pub struct SmrRetired<T: SmrLinked> {
    /// The box, until it is given up to the queue.
    item: Option<PoolBox<T>>,
}

impl<T: SmrLinked> SmrRetired<T> {
    /// `smr_call(&obj->smr, release, obj)`: the object's link queued on this CPU, the box
    /// given up to the queue, put back into `T::POOL` by the SMR thread after a grace period.
    pub fn defer(mut self) {
        if let Some(b) = self.item.take() {
            defer_box(b);
        }
    }
}

impl<T: SmrLinked> Drop for SmrRetired<T> {
    fn drop(&mut self) {
        if let Some(b) = self.item.take() {
            defer_box(b);
        }
    }
}

/// The deferred release of the references an item's words gave up (`struct smr_entry`
/// embedded in a counted object, the C's `smr_call` of its `refcnt_rele`): one per item,
/// inside it ([`SmrCounted::smr_link`]). A reference a word retires is parked here: the
/// references parked while no release is queued queue one, those parked while one is queued
/// wait for the next, which the running release queues before it drops its own (S4). Idle as
/// made.
pub struct SmrArcLink {
    /// The deferred call ([`release_arcs`]), its argument this link.
    link: SmrLink,
    /// [`ARC_QUEUED`] while a release is queued; the references waiting for the next release
    /// in bits 1..32; those the queued release drops in bits 32..64. 0 while idle.
    state: AtomicU64,
    /// The item's value (the `PoolArc::into_raw` pointer of its references), written by the
    /// retirement that queues a release, before its link is queued.
    item: AtomicPtr<c_void>,
}

impl SmrArcLink {
    /// [`retired_count`] of the item whose link is at `at + off`: a debugger's read by address
    /// (`hal::mem::peek`).
    pub fn peek_retired(p: &Peek<'_>, at: usize, off: usize) -> Result<usize, Faulted> {
        p.u64(at.wrapping_add(off), offset_of!(Self, state))
            .map(retired_in)
    }

    /// An idle link: nothing parked, no release queued.
    pub const fn new() -> Self {
        Self {
            link: SmrLink::new(),
            state: AtomicU64::new(0),
            item: AtomicPtr::new(ptr::null_mut()),
        }
    }
}

impl Default for SmrArcLink {
    fn default() -> Self {
        Self::new()
    }
}

/// A counted object [`SmrArcWord`]s publish: the value of a counted handle's item (a
/// [`TypedPool`](crate::mem::pool::TypedPool) item of a [`PoolArc`], or the `malloc(9)` block of a
/// [`MArc`](crate::mem::malloc::MArc): every reference a word holds is one of its handle type's, [`CountedArc`]),
/// carrying the [`SmrArcLink`] its retired references wait on (the C's `rtentry`, an ART
/// node, table or heap; bpf's descriptor, tap and program).
pub trait SmrCounted: Send + Sync + Sized + 'static {
    /// The item's own retirement link (checked to lie within the item at every retirement).
    fn smr_link(&self) -> &SmrArcLink;
}

/// The seal of [`CountedArc`]: implemented by `hal`'s two counted handles alone.
pub(crate) mod sealed {
    /// [`crate::mem::pool::PoolArc`]'s and [`crate::mem::malloc::MArc`]'s.
    pub trait CountedSealed {}
}

/// What only this module makes: the argument that keeps [`CountedArc`]'s methods to
/// `hal::sync::smr`, so no code outside it gives a word's reference up or rebuilds one.
#[derive(Clone, Copy)]
pub struct Seal(());

/// This module's seal.
const SEAL: Seal = Seal(());

/// The counted handle whose references an [`SmrArcWord`] holds (S4): a [`PoolArc`] (its
/// item a [`TypedPool`](crate::mem::pool::TypedPool)'s) or a [`MArc`](crate::mem::malloc::MArc) (a `malloc(9)` block), the
/// C's `refcnt` of an object it `pool_get`s or `malloc`s. Sealed: those two alone, so `hal`
/// trusts what their methods answer; the methods take a [`Seal`], which only `hal::sync::smr`
/// makes.
pub trait CountedArc<T: SmrCounted>:
    Clone + Deref<Target = T> + Send + Sync + 'static + sealed::CountedSealed
{
    /// Gives the handle up for its value's address, the reference it counts kept: the word
    /// form, a bare pointer that carries the whole item's provenance (the item's pointer moved
    /// to the value, never a reference's), so the step back to the count is in bounds.
    fn into_raw(this: Self, seal: Seal) -> NonNull<T>;

    /// The handle [`CountedArc::into_raw`] gave up, back: the reference it counted, now this
    /// handle's again.
    ///
    /// # Safety
    ///
    /// `value` was returned by [`CountedArc::into_raw`] of a handle of this type (this `T`),
    /// and the reference that call kept has not been taken back yet: one `from_raw` per
    /// `into_raw`, so the item is still counted by that reference (alive, the handle type's
    /// invariant) and this handle becomes the one that counts it.
    unsafe fn from_raw(value: NonNull<T>, seal: Seal) -> Self;
}

/// A reference an [`SmrArcWord`] (or [`SmrTaggedWord`]) lends a reader: the target, for the
/// read section `'g` it was loaded in. `Deref` gives the value; [`SmrRef::arc`] one more
/// counted handle to it (the C's `rtref` inside the section; bpf's `bpf_get`), of the
/// word's handle type `H`. Neither `Send` nor `Sync`: it belongs to its section's CPU.
pub struct SmrRef<'g, T: SmrCounted, H: CountedArc<T> = PoolArc<T>> {
    /// The word's pointer: a counted reference's (S4), with the whole item's provenance.
    item: NonNull<T>,
    _section: PhantomData<&'g T>,
    _handle: PhantomData<fn() -> H>,
}

impl<'g, T: SmrCounted, H: CountedArc<T>> SmrRef<'g, T, H> {
    /// The value, for the whole section.
    #[inline]
    pub fn get(self) -> &'g T {
        counted_ref(self.item)
    }

    /// One more counted handle to the value (`refcnt_take`, `bpf_get`), which outlives the
    /// section: a clone of the reference the word counts, so it is never taken from a count of
    /// 0.
    pub fn arc(self) -> H {
        // SAFETY: `CountedArc::from_raw`'s contract in its view form: `self.item` is the
        // `into_raw` pointer of a reference of `H` a word counted when this `SmrRef` was loaded
        // (the word's type names `H`, the type every reference it holds was given up by), and
        // that reference stays counted while the `SmrRef`'s section lives (S4: it left that
        // word only into a retirement released after a grace period that cannot pass while
        // the section is open, or moved into another word of the same `H`); the view is kept
        // in a `ManuallyDrop` that is never dropped and only cloned, here, inside that time,
        // so it takes no reference of its own and the clone adds one to a count of at least 1.
        let view = ManuallyDrop::new(unsafe { H::from_raw(self.item, SEAL) });
        H::clone(&view)
    }

    /// Whether two references name the same item.
    #[inline]
    pub fn ptr_eq(a: Self, b: Self) -> bool {
        a.item == b.item
    }
}

impl<T: SmrCounted, H: CountedArc<T>> Clone for SmrRef<'_, T, H> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: SmrCounted, H: CountedArc<T>> Copy for SmrRef<'_, T, H> {}

impl<T: SmrCounted, H: CountedArc<T>> Deref for SmrRef<'_, T, H> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        counted_ref(self.item)
    }
}

/// `SMR_PTR_GET`/`SMR_PTR_SET_LOCKED` over a pointer to a counted object: the word holds one
/// reference of its target (S4), a handle of `H`'s given up (a [`PoolArc`], the default, or a
/// [`MArc`](crate::mem::malloc::MArc)). Readers load it inside a read section ([`SmrArcWord::load`]); a writer stores a
/// new handle (or none) and gets the old reference back retired. The C's writers hold a lock
/// ([`Exclusive`] documents it); soundness does not rest on it: the store is an atomic swap,
/// so two writers lose no reference.
pub struct SmrArcWord<T: SmrCounted, H: CountedArc<T> = PoolArc<T>> {
    /// The target's `CountedArc::into_raw` pointer, null for none.
    word: AtomicPtr<T>,
    _owns: PhantomData<H>,
}

impl<T: SmrCounted, H: CountedArc<T>> SmrArcWord<T, H> {
    /// A null word.
    pub const fn new() -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            _owns: PhantomData,
        }
    }

    /// A word that names `h`'s item from its making (the item that holds it not published
    /// yet), `h`'s reference its own.
    pub fn with(h: H) -> Self {
        Self {
            word: AtomicPtr::new(H::into_raw(h, SEAL).as_ptr()),
            _owns: PhantomData,
        }
    }

    /// `SMR_PTR_GET(pptr)`: the target, for the read section `g`.
    #[inline]
    pub fn load<'g>(&'g self, _g: &'g SmrRead) -> Option<SmrRef<'g, T, H>> {
        NonNull::new(self.word.load(Ordering::Acquire)).map(|item| SmrRef {
            item,
            _section: PhantomData,
            _handle: PhantomData,
        })
    }

    /// Whether the word names something now (a snapshot; for writers, under their lock).
    #[inline]
    pub fn is_set(&self) -> bool {
        !self.word.load(Ordering::Relaxed).is_null()
    }

    /// `SMR_PTR_SET_LOCKED(pptr, val)`: publishes `new`'s reference (or nothing) once
    /// everything it holds is written (`Release`); the old reference, if any, comes back
    /// retired.
    pub fn store<W: Exclusive + ?Sized>(
        &self,
        _w: &W,
        new: Option<H>,
    ) -> Option<SmrRetiredArc<T, H>> {
        let p = new.map_or(ptr::null_mut(), |h| H::into_raw(h, SEAL).as_ptr());
        self.swap(p)
    }

    /// `SMR_PTR_SET_LOCKED(pptr, NULL)`: the reference unpublished, retired.
    pub fn take<W: Exclusive + ?Sized>(&self, w: &W) -> Option<SmrRetiredArc<T, H>> {
        self.store(w, None)
    }

    /// Publishes a reference just unpublished from another word (or none) without its
    /// retirement: the reference moves, counted all along, so the readers that loaded it
    /// from the other word stay covered (S4). The C's `SMR_PTR_SET_LOCKED(prt, rt->rt_next)`
    /// that moves an item along a list. The old reference comes back retired.
    pub fn restore<W: Exclusive + ?Sized>(
        &self,
        _w: &W,
        moved: Option<SmrRetiredArc<T, H>>,
    ) -> Option<SmrRetiredArc<T, H>> {
        let p = moved.map_or(ptr::null_mut(), |r| ManuallyDrop::new(r).item.as_ptr());
        self.swap(p)
    }

    /// The word set to `p` (a reference given to it, or null), the old one retired.
    fn swap(&self, p: *mut T) -> Option<SmrRetiredArc<T, H>> {
        NonNull::new(self.word.swap(p, Ordering::AcqRel)).map(SmrRetiredArc::of)
    }
}

impl<T: SmrCounted, H: CountedArc<T>> Default for SmrArcWord<T, H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: SmrCounted, H: CountedArc<T>> Drop for SmrArcWord<T, H> {
    fn drop(&mut self) {
        // The reference may have been moved here from a word a reader still borrows
        // (`restore`), so it goes the deferred way all the same (S4).
        if let Some(item) = NonNull::new(*self.word.get_mut()) {
            drop(SmrRetiredArc::<T, H>::of(item));
        }
    }
}

/// A reference unpublished by a word's store, which readers may still be looking at: its one
/// way out is its retirement (its drop, the reference released after the next grace period),
/// or a move into another word ([`SmrArcWord::restore`]). Neither the reference nor the
/// value can be reached through it.
#[must_use = "a retired reference is released by its retirement (dropping it retires it)"]
pub struct SmrRetiredArc<T: SmrCounted, H: CountedArc<T> = PoolArc<T>> {
    /// The reference's `CountedArc::into_raw` pointer.
    item: NonNull<T>,
    _owns: PhantomData<H>,
}

impl<T: SmrCounted, H: CountedArc<T>> SmrRetiredArc<T, H> {
    /// The retirement of the reference of `H` at `item` (a word's, given up to it).
    fn of(item: NonNull<T>) -> Self {
        Self {
            item,
            _owns: PhantomData,
        }
    }

    /// Whether this is a reference to `x`'s item.
    pub fn is(&self, x: &T) -> bool {
        ptr::eq(self.item.as_ptr().cast_const(), x)
    }
}

impl<T: SmrCounted, H: CountedArc<T>> Drop for SmrRetiredArc<T, H> {
    fn drop(&mut self) {
        retire_arc::<T, H>(self.item);
    }
}

/// The references of `x`'s item that words gave up and the SMR thread has not dropped yet
/// (parked on its [`SmrArcLink`]: queued with its release or waiting for the next), a
/// snapshot: what the item's count holds beyond its live handles and words until those
/// releases run (the routes' `rmx_refcnt`, which the C's immediate `rtfree` never includes).
/// The release lowers it just before it drops the references, so a snapshot taken between
/// the two counts them twice for that moment.
pub fn retired_count<T: SmrCounted>(x: &T) -> usize {
    retired_in(x.smr_link().state.load(Ordering::Acquire))
}

/// The references a link's `state` word counts: those that wait and those a release drops.
const fn retired_in(state: u64) -> usize {
    (((state & ARC_PENDING_MASK) >> 1) + (state >> ARC_FLIGHT_SHIFT)) as usize
}

/// One of the two kinds an [`SmrTaggedWord`] publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag<A, B> {
    /// The untagged kind (the ART's node).
    A(A),
    /// The tagged kind (the ART's heap).
    B(B),
}

/// [`SmrArcWord`] over two kinds of counted objects told apart by the word's low bit (the
/// C's `art_heap_entry`: a node's pointer as is, a heap's with bit 0 set): one reference of
/// whichever it names (S4). Both kinds are aligned to at least 2 (checked at compile time),
/// so bit 0 of an item's address is free.
///
/// The word is of its own two types for good, invariant in both: a writer stores through a
/// shared reference, so a word that were also one of a supertype (the same type but for a
/// lifetime) would take an item of that and lend it as one of this. An item of such a pair is a
/// value of the other type:
///
/// ```
/// use core::marker::PhantomData;
/// use hal::sync::smr::{SmrArcLink, SmrCounted, SmrTaggedWord};
/// struct L<T>(SmrArcLink, PhantomData<T>);
/// type Sub = L<for<'a> fn(&'a u8)>;
/// type Sup = L<fn(&'static u8)>;
/// impl<T: Send + Sync + 'static> SmrCounted for L<T> {
///     fn smr_link(&self) -> &SmrArcLink {
///         &self.0
///     }
/// }
/// fn item(l: Sub) -> Sup {
///     l
/// }
/// fn same(w: &SmrTaggedWord<Sub, Sub>) -> &SmrTaggedWord<Sub, Sub> {
///     w
/// }
/// ```
///
/// and a word of it is not, in its first kind or its second (lifetime may not live long enough,
/// or mismatched types):
///
/// ```compile_fail
/// use core::marker::PhantomData;
/// use hal::sync::smr::{SmrArcLink, SmrCounted, SmrTaggedWord};
/// struct L<T>(SmrArcLink, PhantomData<T>);
/// type Sub = L<for<'a> fn(&'a u8)>;
/// type Sup = L<fn(&'static u8)>;
/// impl<T: Send + Sync + 'static> SmrCounted for L<T> {
///     fn smr_link(&self) -> &SmrArcLink {
///         &self.0
///     }
/// }
/// fn first(w: &SmrTaggedWord<Sub, Sub>) -> &SmrTaggedWord<Sup, Sub> {
///     w
/// }
/// ```
///
/// ```compile_fail
/// use core::marker::PhantomData;
/// use hal::sync::smr::{SmrArcLink, SmrCounted, SmrTaggedWord};
/// struct L<T>(SmrArcLink, PhantomData<T>);
/// type Sub = L<for<'a> fn(&'a u8)>;
/// type Sup = L<fn(&'static u8)>;
/// impl<T: Send + Sync + 'static> SmrCounted for L<T> {
///     fn smr_link(&self) -> &SmrArcLink {
///         &self.0
///     }
/// }
/// fn second(w: &SmrTaggedWord<Sub, Sub>) -> &SmrTaggedWord<Sub, Sup> {
///     w
/// }
/// ```
pub struct SmrTaggedWord<A: SmrCounted, B: SmrCounted> {
    /// The target's `PoolArc::into_raw` pointer, bit 0 set for a `B`; null for none.
    word: AtomicPtr<u8>,
    /// It owns a reference of one kind or the other: `Send` and `Sync` as both handles are.
    _owns: PhantomData<(PoolArc<A>, PoolArc<B>)>,
    /// Invariant in both kinds: `store` writes through `&self`, and `word` names neither.
    _kind_a: PhantomData<fn(A) -> A>,
    /// As `_kind_a`.
    _kind_b: PhantomData<fn(B) -> B>,
}

impl<A: SmrCounted, B: SmrCounted> SmrTaggedWord<A, B> {
    /// A null word.
    pub const fn new() -> Self {
        Self {
            word: AtomicPtr::new(ptr::null_mut()),
            _owns: PhantomData,
            _kind_a: PhantomData,
            _kind_b: PhantomData,
        }
    }

    /// `SMR_PTR_GET(pptr)`: the target, of its kind, for the read section `g`.
    #[inline]
    pub fn load<'g>(&'g self, _g: &'g SmrRead) -> Option<Tag<SmrRef<'g, A>, SmrRef<'g, B>>> {
        let w = self.word.load(Ordering::Acquire);
        if w.is_null() {
            return None;
        }
        Some(if w.addr() & 1 == 0 {
            Tag::A(SmrRef {
                item: NonNull::new(w.cast::<A>())?,
                _section: PhantomData,
                _handle: PhantomData,
            })
        } else {
            Tag::B(SmrRef {
                item: NonNull::new(w.map_addr(|a| a & !1).cast::<B>())?,
                _section: PhantomData,
                _handle: PhantomData,
            })
        })
    }

    /// Whether the word names something now (a snapshot; for writers, under their lock).
    #[inline]
    pub fn is_set(&self) -> bool {
        !self.word.load(Ordering::Relaxed).is_null()
    }

    /// `SMR_PTR_SET_LOCKED(pptr, val)`: publishes `new`'s reference (or nothing), the old
    /// reference retired, of its kind.
    pub fn store<W: Exclusive + ?Sized>(
        &self,
        _w: &W,
        new: Option<Tag<PoolArc<A>, PoolArc<B>>>,
    ) -> Option<Tag<SmrRetiredArc<A>, SmrRetiredArc<B>>> {
        const {
            assert!(
                align_of::<A>() >= 2 && align_of::<B>() >= 2,
                "a tagged word's kinds leave bit 0 of their address free"
            );
        }
        let p = match new {
            None => ptr::null_mut(),
            Some(Tag::A(h)) => CountedArc::into_raw(h, SEAL).as_ptr().cast::<u8>(),
            Some(Tag::B(h)) => CountedArc::into_raw(h, SEAL)
                .as_ptr()
                .cast::<u8>()
                .map_addr(|a| a | 1),
        };
        Self::retired(self.word.swap(p, Ordering::AcqRel))
    }

    /// `SMR_PTR_SET_LOCKED(pptr, 0)`: the reference unpublished, retired.
    pub fn take<W: Exclusive + ?Sized>(
        &self,
        w: &W,
    ) -> Option<Tag<SmrRetiredArc<A>, SmrRetiredArc<B>>> {
        self.store(w, None)
    }

    /// The reference a word's value `w` held, retired, of its kind.
    fn retired(w: *mut u8) -> Option<Tag<SmrRetiredArc<A>, SmrRetiredArc<B>>> {
        if w.is_null() {
            return None;
        }
        Some(if w.addr() & 1 == 0 {
            Tag::A(SmrRetiredArc::of(NonNull::new(w.cast::<A>())?))
        } else {
            Tag::B(SmrRetiredArc::of(NonNull::new(
                w.map_addr(|a| a & !1).cast::<B>(),
            )?))
        })
    }
}

impl<A: SmrCounted, B: SmrCounted> Default for SmrTaggedWord<A, B> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: SmrCounted, B: SmrCounted> Drop for SmrTaggedWord<A, B> {
    fn drop(&mut self) {
        // As `SmrArcWord`'s drop: the reference retired.
        drop(Self::retired(*self.word.get_mut()));
    }
}

/// A batch of deferred calls taken by [`collect`] for the SMR thread, oldest first; nothing
/// else reaches its links. Its calls run only after a grace period ([`Batch::run`]); dropped
/// without running, its links stay queued for ever.
#[must_use = "a batch not run leaves its calls queued for ever"]
pub struct Batch {
    head: *mut SmrLink,
}

impl Batch {
    /// `smr_grace_wait()` over `cpus`, then the calls, in their order: each link marked run,
    /// then its function called with its argument (the call may free the object the link is
    /// in); how many ran. `panic(9)` inside a read section of this CPU (its own quiescent
    /// state would be a lie).
    pub fn run(self, cpus: &dyn CpuWalk) -> u64 {
        grace_wait(cpus);
        let mut count = 0;
        let mut p = self.head;
        while !p.is_null() && p != TAIL {
            let l = link_ref(p);
            let next = l.next.load(Ordering::Acquire);
            let func = l.func.get();
            let arg = l.arg.load(Ordering::Relaxed);
            // The link's last use: from here it may be claimed again or freed.
            l.next.store(RAN, Ordering::Release);
            match func {
                Some(f) => f(arg),
                None => hal_panic(format_args!("smr_thread: entry without a function")),
            }
            count += 1;
            p = next;
        }
        count
    }
}

/// The CPUs a grace period waits for, as the scheduler knows them (`CPU_INFO_FOREACH`,
/// `CPU_IS_RUNNING`, `sched_peg_curproc`): the kernel's, or a test's fake.
///
/// A trust boundary (`sys/hal/mem/trust.rs`): [`CpuWalk::running`] must answer `true` for every
/// CPU that may run a thread, since a CPU it skips is not waited for; `hal` refuses a skipped
/// CPU it finds inside a read section and checks after every [`CpuWalk::peg`] that the CPU
/// passed a quiescent state, so a wrong `peg` is `panic(9)`, never a release too early.
pub trait CpuWalk {
    /// `CPU_IS_RUNNING(ci)` of CPU `n`: the contract above.
    fn running(&self, n: usize) -> bool;
    /// `sched_peg_curproc(ci)`: the calling thread moves to CPU `n` (whose switch runs
    /// [`idle`] there) and stays there.
    fn peg(&self, n: usize);
    /// `sched_unpeg_curproc()`.
    fn unpeg(&self);
}

/// The SMR state of every CPU.
static CPUS: PerCpu<SmrCpu> = PerCpu::new();

/// `smr_lock` with what it guards.
static DEFERRED: Mutexed<Deferred> = Mutexed::new(
    IPL_HIGH,
    Deferred {
        links: Chain::new(),
        n: 0,
        expedite: false,
    },
);

/// `smr_grace_period`: the current grace period, announced by `grace_wait`.
static GRACE_PERIOD: AtomicU8 = AtomicU8::new(0);

/// One `grace_wait` at a time (the C has one SMR thread), so a CPU's view is checked against
/// the one period announced, by equality.
static GRACE: RawRwlock = RawRwlock::new("smrgrace");

/// The SMR thread's wait channel (the C's `&smr_ndeferred`).
static WAIT: u8 = 0;

/// A queued link, by its pointer on a list (S1).
fn link_ref<'a>(p: *mut SmrLink) -> &'a SmrLink {
    // SAFETY: every caller passes a pointer read from a list (a `Chain`'s words, a queued
    // link's `next`, a `Batch`'s head) while it owns that list (S1: the CPU at `splhigh`, the
    // mutex, the thread), and never `TAIL` or `RAN` (both checked first). Such a pointer was
    // put there by `append`/`concat` from a `NonNull` of a claimed link, which stays valid
    // until the thread marks it run: a `'static` entry, an item kept alive by its queued
    // release, or `barrier`'s frame, which waits for the mark. The reference is used before
    // that mark (`Batch::run` reads the link before marking it), and links are only read
    // through it (their words are atomics, `func` is read by its one reader).
    unsafe { &*p }
}

/// `smr_cpu_is_idle(ci)` of the running CPU: it runs its idle thread (an interrupt that
/// preempted the idle loop).
fn cpu_is_idle(c: &SmrCpu) -> bool {
    let idle = c.idle.load(Ordering::Relaxed);
    idle != 0 && cpu::curcpu().curproc().addr() == idle
}

/// The scheduler names CPU `n`'s idle thread (`spc_idleproc`, its address), for
/// `smr_cpu_is_idle`.
pub fn set_idle_thread(n: usize, addr: usize) {
    if let Some(c) = CPUS.cpu(n) {
        c.idle.store(addr, Ordering::Relaxed);
    }
}

/// One more read section open on `c`, this CPU's state. Only this CPU writes its depth; an
/// interrupt's sections nest and leave it as they found it.
#[inline]
fn enter(c: &SmrCpu) {
    c.depth
        .store(c.depth.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

/// One read section fewer on `c`, this CPU's state. `panic(9)` when none is open.
#[inline]
fn leave(c: &SmrCpu) {
    match c.depth.load(Ordering::Relaxed).checked_sub(1) {
        Some(n) => c.depth.store(n, Ordering::Relaxed),
        None => hal_panic(format_args!("smr_read_leave: no read section")),
    }
}

/// The read sections open on `c`.
fn sections(c: &SmrCpu) -> u32 {
    c.depth.load(Ordering::Relaxed)
}

/// `smr_read_enter()` .. `smr_read_leave()` as a guard.
#[inline]
pub fn read() -> SmrRead {
    let cpu = CPUS.get();
    enter(cpu);
    SmrRead {
        cpu,
        _not_send: PhantomData,
    }
}

/// `SMR_ASSERT_CRITICAL()` (`diagnostic`): inside a read section (nothing after a panic or in
/// ddb).
pub fn assert_critical() {
    if !cpu::past_caring() {
        kassert!(sections(CPUS.get()) > 0);
    }
}

/// `SMR_ASSERT_NONCRITICAL()` (`diagnostic`): outside every read section (nothing after a
/// panic or in ddb).
pub fn assert_noncritical() {
    if !cpu::past_caring() {
        kassert!(sections(CPUS.get()) == 0);
    }
}

/// `smr_dispatch(spc)`: this CPU's calls moved onto the system's queue; the SMR thread woken
/// when the work is expedited or the queue was empty (the C arms a 100 ms timeout for the
/// latter; the thread's own pause keeps that delay).
fn dispatch(c: &SmrCpu) {
    let mut g = DEFERRED.lock();
    let wake = g.n == 0;
    g.links.concat(&c.deferred);
    g.n = g.n.wrapping_add(c.ndeferred.swap(0, Ordering::Relaxed));
    g.expedite |= c.expedite.swap(0, Ordering::Relaxed) != 0;
    let expedite = g.expedite;
    drop(g);
    if expedite || wake {
        sleep::wakeup(&raw const WAIT);
    }
}

/// `smr_idle()`: this CPU is in a quiescent state (the scheduler's switch and idle loop): its
/// queued calls dispatched, its view of the grace period brought up to date once every read
/// before it is done (`membar_exit`). `panic(9)` inside a read section (S3), except after a
/// panic or in ddb, where the view is left as it is.
pub fn idle() {
    let c = CPUS.get();
    if sections(c) != 0 {
        if cpu::past_caring() {
            return;
        }
        hal_panic(format_args!("smr_idle: inside a read section"));
    }
    if c.ndeferred.load(Ordering::Relaxed) > 0 {
        dispatch(c);
    }
    let gp = GRACE_PERIOD.load(Ordering::Acquire);
    if c.gp.load(Ordering::Relaxed) != gp {
        fence(Ordering::Release); // membar_exit()
        c.gp.store(gp, Ordering::Relaxed);
    }
}

/// `smr_call_impl(smr, func, arg, expedite)` of a claimed link: queued on this CPU at
/// `splhigh`, dispatched at once when the CPU is idle (an interrupt that preempted the idle
/// loop: the link would wait for the next switch otherwise).
fn call(l: NonNull<SmrLink>, expedite: bool) {
    let c = CPUS.get();
    let s = splhigh();
    c.deferred.append(l);
    c.ndeferred.fetch_add(1, Ordering::Relaxed);
    if expedite {
        c.expedite.store(1, Ordering::Relaxed);
    }
    drop(s);
    if cpu_is_idle(c) {
        dispatch(c);
    }
}

/// `smr_call(entry, func, arg)`: `func(arg)` once every CPU has left the read sections open
/// now. `panic(9)` when `entry` is queued already.
pub fn defer_link(entry: &'static SmrLink, func: fn(*mut c_void), arg: *mut c_void) {
    entry.claim(func, arg);
    call(NonNull::from(entry), false);
}

/// The release of a retired item: the box given up to the queue by [`defer_box`] put back.
fn release_box<T: SmrLinked>(arg: *mut c_void) {
    let Some(raw) = NonNull::new(arg.cast::<T>()) else {
        hal_panic(format_args!("smr: a release without its item"));
    };
    // SAFETY: `arg` is the item pointer of a box of `T::POOL` (checked at `store`, the one
    // way a box becomes an `SmrRetired`) that `defer_box`
    // gave up (`PoolBox::into_raw`), queued with this function as
    // its link's only call, and the link is run once (`Batch::run` marks it before the call,
    // and a queued link cannot be claimed again), so this rebuilds the item's one handle
    // exactly once; no reference made while it was published survives: the readers' ended
    // before the grace period that precedes this run (S2, S3), and the writers' borrowed the
    // `SmrPtr`'s cell, which no longer holds it.
    drop(unsafe { PoolBox::from_raw(raw, T::POOL) });
}

/// `panic(9)` unless `b` is an item of `T::POOL` (what its release puts it back into).
fn check_pool<T: SmrLinked>(b: &PoolBox<T>) {
    if !ptr::eq(PoolBox::pool(b), T::POOL) {
        hal_panic(format_args!("smr: an item of another pool"));
    }
}

/// `smr_call` of a retired item's link, the box given up to the queue, its release putting
/// it back. The link is asked for once and checked to lie within the item, which nothing
/// frees before that release; the item's pool was checked when it was published.
fn defer_box<T: SmrLinked>(b: PoolBox<T>) {
    let item = PoolBox::as_ptr(&b);
    let link = b.smr_link();
    let at = ptr::from_ref(link).addr();
    if at < item.addr() || at + size_of::<SmrLink>() > item.addr() + size_of::<T>() {
        hal_panic(format_args!("smr: an item's link outside the item"));
    }
    link.claim(release_box::<T>, item.cast_mut().cast());
    let l = NonNull::from(link);
    let _ = PoolBox::into_raw(b);
    call(l, false);
}

/// The value a counted reference names, borrowed for `'a`. Every caller passes the
/// `CountedArc::into_raw` pointer of a reference that stays counted for all of `'a`: an
/// [`SmrRef`]'s (`'a` its read section, S4), or a reference the caller owns and has not given
/// up yet ([`retire_arc`] before it hands the reference to the link).
#[inline]
fn counted_ref<'a, T: SmrCounted>(p: NonNull<T>) -> &'a T {
    // SAFETY: `p` is the value pointer of a counted handle's item (`CountedArc::into_raw`'s,
    // with the whole item's provenance: a `TypedPool` item's for a `PoolArc`, a `malloc(9)`
    // block's for a `MArc`) holding an initialised `T`, and the reference it stands for is
    // counted for all of `'a` (this function's callers, above), so the item is not freed and
    // the value not dropped while the borrow lives (both handles' invariant: an item goes back
    // only when its count reaches 0). Only shared references are made to a counted value while
    // handles or words count it, `PoolArc::get_mut`'s `&mut` excepted (`MArc` has none), which
    // needs the count at exactly 1 and a handle borrowed mutably: a word's or a retired
    // reference's count is a second one while that handle exists, so no `&mut` is alive.
    unsafe { p.as_ref() }
}

/// The retirement of one counted reference of `H` a word gave up ([`SmrRetiredArc`]'s drop):
/// parked on the item's [`SmrArcLink`], released by the SMR thread after a grace period
/// announced after this call (S4). The link is asked for once and checked to lie within the
/// item.
fn retire_arc<T: SmrCounted, H: CountedArc<T>>(p: NonNull<T>) {
    let l = counted_ref(p).smr_link();
    let at = ptr::from_ref(l).addr();
    if at < p.addr().get() || at + size_of::<SmrArcLink>() > p.addr().get() + size_of::<T>() {
        hal_panic(format_args!("smr: an item's link outside the item"));
    }
    let mut cur = l.state.load(Ordering::Relaxed);
    let queue = loop {
        let (new, queue) = if cur & ARC_QUEUED != 0 {
            if cur & ARC_PENDING_MASK == ARC_PENDING_MASK {
                hal_panic(format_args!("smr: too many retired references"));
            }
            (cur + ARC_PENDING_ONE, false)
        } else {
            (ARC_QUEUED | (1 << ARC_FLIGHT_SHIFT), true)
        };
        // AcqRel: what the retiring CPU wrote happens before the release that drops the
        // reference, and a release that cleared the state happened before this one.
        match l
            .state
            .compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Relaxed)
        {
            Ok(_) => break queue,
            Err(c) => cur = c,
        }
    };
    if queue {
        // This retirement queues the release: no other can until the release has run, and
        // the release cannot run before the link is on a queue, so the item (counted by the
        // reference just parked) and its link stay put until `call` returns.
        l.item.store(p.as_ptr().cast(), Ordering::Relaxed);
        l.link
            .claim(release_arcs::<T, H>, ptr::from_ref(l).cast_mut().cast());
        call(NonNull::from(&l.link), false);
    }
}

/// The SMR thread's release of the references of `H` parked on an item's [`SmrArcLink`]
/// (`arg`): those queued with it dropped, after the next release is queued for the ones parked
/// since (S4). The drops may free the item, the link with it: nothing touches the link after
/// them.
fn release_arcs<T: SmrCounted, H: CountedArc<T>>(arg: *mut c_void) {
    let Some(at) = NonNull::new(arg.cast::<SmrArcLink>()) else {
        hal_panic(format_args!("smr: a release without its link"));
    };
    // SAFETY: `arg` is the address of the `SmrArcLink` inside the item of a handle of `H`
    // (checked at its retirement to lie within the item), queued by `retire_arc::<T, H>` (or by
    // this function, below) with this function as its call when its state turned queued with
    // `n >= 1` references parked on it in its upper half. Those references are counted until
    // the drops at the end, which this run alone makes (a link is run once per queueing,
    // `Batch::run`'s mark, and a queued link cannot be queued again), so the item and its
    // link are alive while `l` is used, and only shared references reach them
    // (`counted_ref`'s argument). `l` is not used after the drops.
    let l: &SmrArcLink = unsafe { at.as_ref() };
    let Some(item) = NonNull::new(l.item.load(Ordering::Relaxed).cast::<T>()) else {
        hal_panic(format_args!("smr: a release without its item"));
    };
    // The thread marked the link run before this call: idle again before another release may
    // be queued on it (the state still says queued, so no retirement can queue one yet).
    l.link.init();
    let mut cur = l.state.load(Ordering::Acquire);
    let (n, requeue) = loop {
        let n = cur >> ARC_FLIGHT_SHIFT;
        let waiting = (cur & ARC_PENDING_MASK) >> 1;
        let new = if waiting > 0 {
            ARC_QUEUED | (waiting << ARC_FLIGHT_SHIFT)
        } else {
            0
        };
        // AcqRel: the retirements that parked these references happen before their drops; a
        // retirement after a clear sees it.
        match l
            .state
            .compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => break (n, waiting > 0),
            Err(c) => cur = c,
        }
    };
    if requeue {
        // The references parked since this release was queued wait for a grace period that
        // begins after them: the next run of this link. They keep the item alive meanwhile.
        l.link.claim(release_arcs::<T, H>, arg);
        call(NonNull::from(&l.link), false);
    }
    for _ in 0..n {
        // SAFETY: `CountedArc::from_raw`'s contract: these are the `n` references this release
        // was queued with (its state's upper half when it was queued), each given up by
        // `CountedArc::into_raw` of an `H` whose value is at `item` (the item's value, written
        // by the retirement that queued this link, before queueing it; every retirement of an
        // item names its one handle type, since an item is either a pool's or a malloc
        // block, so the `H` a word or a retirement carries is the type its references came
        // from) and handed to the link by a retirement, never taken back since: each is taken
        // back once, here. The grace period `Batch::run` waited for before this call was
        // announced after each was parked, so no read section that could have loaded it is
        // still open (S3, S4).
        drop(unsafe { H::from_raw(item, SEAL) });
    }
}

/// `smr_grace_wait()`: the next grace period announced, and every running CPU whose view is
/// behind made to pass [`idle`] (the calling thread pegged to it), so every read section
/// open at the announcement has ended when it returns. One caller at a time ([`GRACE`]),
/// never inside a read section of its own CPU, whose view it sets; the CPU walk's contract
/// (`sys/hal/mem/trust.rs`) checked where `hal` can see it: a skipped CPU inside a section, or a
/// peg that leaves the view behind, is `panic(9)`.
fn grace_wait(cpus: &dyn CpuWalk) {
    let _one = GRACE.write();
    let me = CPUS.get();
    if sections(me) != 0 {
        hal_panic(format_args!("smr_grace_wait: inside a read section"));
    }
    let gp = GRACE_PERIOD.load(Ordering::Relaxed).wrapping_add(1);
    GRACE_PERIOD.store(gp, Ordering::Release);
    me.gp.store(gp, Ordering::Relaxed);
    for n in 0..cpu::ncpus() {
        let Some(c) = CPUS.cpu(n) else { continue };
        if !cpus.running(n) {
            if sections(c) != 0 {
                hal_panic(format_args!(
                    "smr_grace_wait: cpu{n} said not running is inside a read section"
                ));
            }
            continue;
        }
        if c.gp.load(Ordering::Acquire) == gp {
            continue;
        }
        cpus.peg(n);
        if c.gp.load(Ordering::Acquire) != gp {
            hal_panic(format_args!(
                "smr_grace_wait: cpu{n} pegged but did not pass a quiescent state"
            ));
        }
    }
    cpus.unpeg();
}

/// The SMR thread's wait (`smr_thread`'s sleeps on `smr_ndeferred` under `smr_lock`):
/// "bored" until a call is dispatched, then a pause of `SMR_PAUSE` unless the work is
/// expedited (a dispatch to an empty queue wakes the thread at once, so this pause is the
/// C's timeout).
pub fn wait() {
    let mut g = DEFERRED.lock();
    while g.n == 0 {
        let _ = g.sleep_nsec(&raw const WAIT, PVM, "bored", INFSLP);
    }
    if !g.expedite {
        let _ = g.sleep_nsec(&raw const WAIT, PVM, "pause", SMR_PAUSE_NSEC);
    }
}

/// `SIMPLEQ_CONCAT(&deferred, &smr_deferred)`: the system's queue taken whole for the SMR
/// thread, its count and expedite flag cleared.
pub fn collect() -> Batch {
    let mut g = DEFERRED.lock();
    let head = g.links.head.swap(ptr::null_mut(), Ordering::Relaxed);
    g.links.tail.store(ptr::null_mut(), Ordering::Relaxed);
    g.n = 0;
    g.expedite = false;
    Batch { head }
}

/// `smr_barrier_impl(expedite)`: waits until every read section open now has ended (and the
/// calls this CPU queued before ran); `smr_flush()` with `expedite`. Nothing after a panic
/// or in ddb.
pub fn barrier(expedite: bool) {
    if cpu::past_caring() {
        return;
    }
    let link = SmrLink::new();
    let chan = ptr::from_ref(&link);
    link.claim(barrier_wake, chan.cast_mut().cast());
    call(NonNull::from(&link), expedite);
    // This CPU's queue dispatched now, which the C leaves to the switch of its sleep below
    // (`smr_idle`): the same moment, and no wait for a switch that a CPU with nothing else
    // to run may not make soon.
    dispatch(CPUS.get());
    // `cond_wait(&c, "smrbar")`: the condition is the link's run mark, which the SMR thread
    // stores before calling `barrier_wake`, its last use of the link.
    loop {
        sleep::sleep_setup(chan, PVM, "smrbar");
        let wait = link.next.load(Ordering::Acquire) != RAN;
        let _ = sleep::sleep_finish(INFSLP, wait);
        if !wait {
            break;
        }
    }
}

/// The barrier's call (`cond_signal_handler`): its argument is the waiting frame's link, an
/// address compared, never followed.
fn barrier_wake(arg: *mut c_void) {
    sleep::wakeup_one(arg.cast_const());
}

/// Forgets every queued call and the per-CPU counts (never runs or frees them), for the host
/// tests that load fresh kernel memory: links of an earlier test's memory are dropped from
/// the lists, never followed again (the read-section depths and the views are left).
#[cfg(not(target_os = "none"))]
pub fn smr_test_reset() {
    let mut g = DEFERRED.lock();
    g.links = Chain::new();
    g.n = 0;
    g.expedite = false;
    drop(g);
    for n in 0..cpu::MAXCPUS {
        if let Some(c) = CPUS.cpu(n) {
            let s = splhigh();
            c.deferred.head.store(ptr::null_mut(), Ordering::Relaxed);
            c.deferred.tail.store(ptr::null_mut(), Ordering::Relaxed);
            c.ndeferred.store(0, Ordering::Relaxed);
            c.expedite.store(0, Ordering::Relaxed);
            drop(s);
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use std::boxed::Box;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::thread;
    use std::vec::Vec;

    use super::*;
    use crate::mem::malloc::{M_WAITOK, MArc};
    use crate::mem::pool::{PR_WAITOK, TypedPool};
    use crate::testutil;
    use sysdefs::base::malloc::M_DEVBUF;

    /// The SMR state is the system's: its tests run one at a time, each on fresh queues.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        testutil::install();
        let g = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        smr_test_reset();
        g
    }

    /// No CPU but the caller's.
    struct Alone;

    impl CpuWalk for Alone {
        fn running(&self, _n: usize) -> bool {
            false
        }
        fn peg(&self, n: usize) {
            panic!("peg({n}) with no other CPU");
        }
        fn unpeg(&self) {}
    }

    static CALLS: AtomicU64 = AtomicU64::new(0);

    fn count(_arg: *mut c_void) {
        CALLS.fetch_add(1, Ordering::SeqCst);
    }

    fn leaked_link() -> &'static SmrLink {
        Box::leak(Box::new(SmrLink::new()))
    }

    #[test]
    fn a_deferred_call_runs_once_after_a_grace_period() {
        let _s = serial();
        let before = CALLS.load(Ordering::SeqCst);
        let l = leaked_link();
        defer_link(l, count, ptr::null_mut());
        assert_eq!(collect().run(&Alone), 0, "still on this CPU's queue");
        idle(); // this CPU's quiescent state dispatches it
        assert_eq!(collect().run(&Alone), 1);
        assert_eq!(CALLS.load(Ordering::SeqCst), before + 1);
        assert_eq!(collect().run(&Alone), 0, "run once");
        // A run entry is queued again after smr_init, as in the C.
        l.init();
        defer_link(l, count, ptr::null_mut());
        idle();
        assert_eq!(collect().run(&Alone), 1);
        assert_eq!(CALLS.load(Ordering::SeqCst), before + 2);
    }

    #[test]
    fn a_queued_link_is_queued_once_and_kept() {
        let _s = serial();
        let l = leaked_link();
        defer_link(l, count, ptr::null_mut());
        let again = core::panic::AssertUnwindSafe(|| defer_link(l, count, ptr::null_mut()));
        assert!(std::panic::catch_unwind(again).is_err());
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| l.init())).is_err(),
            "smr_init of a queued entry"
        );
        smr_test_reset();
    }

    #[test]
    fn idle_inside_a_read_section_panics_and_leaves_the_view() {
        let _s = serial();
        let me = CPUS.get();
        let gp = me.gp.load(Ordering::SeqCst);
        GRACE_PERIOD.store(gp.wrapping_add(1), Ordering::SeqCst);
        let g = read();
        drop(read()); // nested, as an interrupt's
        assert!(std::panic::catch_unwind(idle).is_err());
        assert_eq!(
            me.gp.load(Ordering::SeqCst),
            gp,
            "no quiescent state under a section"
        );
        drop(g);
        idle();
        assert_eq!(me.gp.load(Ordering::SeqCst), gp.wrapping_add(1));
    }

    /// A walk whose `peg` does nothing (a broken contract `hal` can see).
    struct NoPeg(usize);

    impl CpuWalk for NoPeg {
        fn running(&self, n: usize) -> bool {
            n == self.0
        }
        fn peg(&self, _n: usize) {}
        fn unpeg(&self) {}
    }

    /// A walk that calls every CPU not running (the contract broken where `hal` checks it).
    struct NoneRunning;

    impl CpuWalk for NoneRunning {
        fn running(&self, _n: usize) -> bool {
            false
        }
        fn peg(&self, _n: usize) {}
        fn unpeg(&self) {}
    }

    #[test]
    fn a_grace_period_is_never_cut_short() {
        let _s = serial();
        // A run inside a read section of its own CPU.
        let g = read();
        assert!(std::panic::catch_unwind(|| collect().run(&Alone)).is_err());
        drop(g);
        // A CPU in a read section that the walk says is not running, and a peg that does
        // not make a CPU pass a quiescent state: both refused, nothing run.
        let (tx, rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        thread::scope(|s| {
            s.spawn(move || {
                let g = read();
                tx.send(cpu::cpu_number()).expect("sent");
                let _ = done_rx.recv();
                drop(g);
            });
            let n = rx.recv().expect("the reader's CPU");
            assert!(std::panic::catch_unwind(|| collect().run(&NoneRunning)).is_err());
            assert!(std::panic::catch_unwind(|| collect().run(&NoPeg(n))).is_err());
            done_tx.send(()).expect("sent");
        });
    }

    #[test]
    fn a_barrier_returns_once_the_calls_before_it_ran() {
        let _s = serial();
        THREAD_STOP.store(false, Ordering::SeqCst);
        thread::scope(|s| {
            // The SMR thread. It ends after the round that ran `stop_thread`, queued once
            // both barriers returned: a flag set before the flush could be read by the round
            // that woke the first barrier, ending the thread with the flush's call still
            // queued, and the flush would wait for ever.
            s.spawn(|| {
                loop {
                    wait();
                    let _ = collect().run(&Alone);
                    if THREAD_STOP.load(Ordering::SeqCst) {
                        break;
                    }
                }
            });
            let before = CALLS.load(Ordering::SeqCst);
            defer_link(leaked_link(), count, ptr::null_mut());
            barrier(false); // smr_barrier(): after the thread's pause
            assert_eq!(CALLS.load(Ordering::SeqCst), before + 1);
            defer_link(leaked_link(), count, ptr::null_mut());
            let t = std::time::Instant::now();
            barrier(true); // smr_flush(): no pause
            assert!(
                t.elapsed() < std::time::Duration::from_millis(80),
                "a flush skips SMR_PAUSE (100 ms)"
            );
            assert_eq!(CALLS.load(Ordering::SeqCst), before + 2);
            // The thread's last round: the stop call, expedited and dispatched from here.
            let last = leaked_link();
            last.claim(stop_thread, ptr::null_mut());
            call(NonNull::from(last), true);
            idle();
        });
        assert!(
            THREAD_STOP.load(Ordering::SeqCst),
            "the thread ran the stop call"
        );
    }

    /// Set by [`stop_thread`]: the barrier test's SMR thread ends after the round that ran
    /// it.
    static THREAD_STOP: AtomicBool = AtomicBool::new(false);

    /// The barrier test's last deferred call: its SMR thread ends after this round.
    fn stop_thread(_arg: *mut c_void) {
        THREAD_STOP.store(true, Ordering::SeqCst);
    }

    /// A published object: its release counted.
    struct Obj {
        link: SmrLink,
        value: u64,
        freed: AtomicBool,
    }

    impl Drop for Obj {
        fn drop(&mut self) {
            self.freed.store(true, Ordering::SeqCst);
            FREED.fetch_add(1, Ordering::SeqCst);
        }
    }

    static OBJS: BoxPool<Obj> = BoxPool::new();
    static FREED: AtomicUsize = AtomicUsize::new(0);

    impl SmrLinked for Obj {
        const POOL: &'static BoxPool<Obj> = &OBJS;
        fn smr_link(&self) -> &SmrLink {
            &self.link
        }
    }

    fn obj(value: u64) -> PoolBox<Obj> {
        let _ = OBJS.init(0, PR_WAITOK, "smrtest");
        OBJS.get(PR_WAITOK, || Obj {
            link: SmrLink::new(),
            value,
            freed: AtomicBool::new(false),
        })
        .expect("an item")
    }

    static WRITERS: RawRwlock = RawRwlock::new("smrptr");
    static OTHER: RawRwlock = RawRwlock::new("other");

    #[test]
    fn the_writer_loads_and_stores_under_its_lock() {
        let _s = serial();
        let p: SmrPtr<Obj> = SmrPtr::new_keyed(&WRITERS);
        let mut w = WRITERS.write();
        assert!(p.store(&mut w, Some(obj(1))).is_none());
        assert_eq!(p.load_locked(&w).map(|o| o.value), Some(1));
        let freed = FREED.load(Ordering::SeqCst);
        let old = p
            .store(&mut w, Some(obj(2)))
            .expect("the first object back");
        drop(w);
        let g = read();
        assert_eq!(p.load(&g).map(|o| o.value), Some(2));
        drop(g);
        old.defer();
        assert_eq!(
            FREED.load(Ordering::SeqCst),
            freed,
            "not before a grace period"
        );
        let o = OTHER.write();
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| p
                .load_locked(&o)
                .is_some()))
            .is_err(),
            "a witness of another lock"
        );
        drop(o);
        drop(p); // the last object retired too
        idle();
        assert_eq!(collect().run(&Alone), 2);
        assert_eq!(FREED.load(Ordering::SeqCst), freed + 2);
    }

    /// The readers' CPUs of the stress test: `peg(n)` asks reader `n` to pass a quiescent
    /// state and waits until it has.
    struct Readers {
        cpus: Vec<AtomicUsize>,
        asked: Vec<AtomicBool>,
    }

    impl CpuWalk for Readers {
        fn running(&self, n: usize) -> bool {
            self.cpus.iter().any(|c| c.load(Ordering::SeqCst) == n)
        }
        fn peg(&self, n: usize) {
            let Some(i) = self.cpus.iter().position(|c| c.load(Ordering::SeqCst) == n) else {
                panic!("peg({n}) of no reader");
            };
            self.asked[i].store(true, Ordering::SeqCst);
            while self.asked[i].load(Ordering::SeqCst) {
                thread::yield_now();
            }
        }
        fn unpeg(&self) {}
    }

    #[test]
    fn a_reader_never_sees_a_released_object() {
        const READERS: usize = 4;
        const ROUNDS: u64 = 200;
        let _s = serial();
        static P: SmrPtr<Obj> = SmrPtr::new_static(&WRITERS);
        let walk = Readers {
            cpus: (0..READERS).map(|_| AtomicUsize::new(usize::MAX)).collect(),
            asked: (0..READERS).map(|_| AtomicBool::new(false)).collect(),
        };
        let started = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let seen = AtomicU64::new(0);
        let freed = FREED.load(Ordering::SeqCst);
        let mut released = 0;
        thread::scope(|s| {
            for i in 0..READERS {
                let (walk, started, stop, seen) = (&walk, &started, &stop, &seen);
                s.spawn(move || {
                    walk.cpus[i].store(cpu::cpu_number(), Ordering::SeqCst);
                    started.fetch_add(1, Ordering::SeqCst);
                    while !stop.load(Ordering::SeqCst) {
                        let g = read();
                        if let Some(o) = P.load(&g) {
                            for _ in 0..64 {
                                core::hint::spin_loop();
                            }
                            assert!(!o.freed.load(Ordering::SeqCst), "a released object");
                            seen.fetch_add(1, Ordering::Relaxed);
                        }
                        drop(g);
                        if walk.asked[i].load(Ordering::SeqCst) {
                            idle();
                            walk.asked[i].store(false, Ordering::SeqCst);
                        }
                    }
                });
            }
            while started.load(Ordering::SeqCst) < READERS {
                thread::yield_now();
            }
            let me = cpu::cpu_number();
            let mut cpus: Vec<usize> = walk.cpus.iter().map(|c| c.load(Ordering::SeqCst)).collect();
            cpus.push(me);
            cpus.sort_unstable();
            cpus.dedup();
            assert_eq!(cpus.len(), READERS + 1, "every thread a CPU of its own");
            for r in 0..ROUNDS {
                let mut w = WRITERS.write();
                let old = P.store(&mut w, Some(obj(r)));
                drop(w);
                drop(old); // deferred
                idle();
                released += collect().run(&walk);
            }
            stop.store(true, Ordering::SeqCst);
        });
        let mut w = WRITERS.write();
        let last = P.take(&mut w);
        drop(w);
        drop(last);
        idle();
        released += collect().run(&Alone);
        assert_eq!(released, ROUNDS, "each object released once");
        assert_eq!(FREED.load(Ordering::SeqCst), freed + ROUNDS as usize);
        assert!(seen.load(Ordering::SeqCst) > 0, "the readers saw objects");
    }

    #[test]
    fn an_item_of_another_pool_or_with_a_foreign_link_is_refused() {
        let _s = serial();
        static ELSEWHERE: SmrLink = SmrLink::new();
        struct Stray {
            _v: u64,
        }
        static STRAYS: BoxPool<Stray> = BoxPool::new();
        impl SmrLinked for Stray {
            const POOL: &'static BoxPool<Stray> = &STRAYS;
            fn smr_link(&self) -> &SmrLink {
                &ELSEWHERE
            }
        }
        let _ = STRAYS.init(0, PR_WAITOK, "smrstray");
        let p: SmrPtr<Stray> = SmrPtr::new_keyed(&WRITERS);
        let b = STRAYS.get(PR_WAITOK, || Stray { _v: 0 }).expect("an item");
        let mut w = WRITERS.write();
        // Published (its pool is the type's); its deferral refuses the link.
        assert!(p.store(&mut w, Some(b)).is_none());
        let r = p.take(&mut w).expect("the item back");
        drop(w);
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| r.defer())).is_err(),
            "a link outside the item"
        );
        // An item of another pool than the type's is refused at its publication.
        static ELSEWHERE_OBJS: BoxPool<Obj> = BoxPool::new();
        let _ = ELSEWHERE_OBJS.init(0, PR_WAITOK, "smrelse");
        let q: SmrPtr<Obj> = SmrPtr::new_keyed(&WRITERS);
        let o = ELSEWHERE_OBJS
            .get(PR_WAITOK, || Obj {
                link: SmrLink::new(),
                value: 0,
                freed: AtomicBool::new(false),
            })
            .expect("an item");
        let mut w = WRITERS.write();
        let r = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            q.store(&mut w, Some(o)).is_some()
        }));
        assert!(r.is_err(), "an item of another pool");
        drop(w);
    }

    /// A counted object: its release counted.
    struct Counted {
        link: SmrArcLink,
        value: u64,
        freed: AtomicBool,
    }

    impl Drop for Counted {
        fn drop(&mut self) {
            self.freed.store(true, Ordering::SeqCst);
            COUNTED_FREED.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl SmrCounted for Counted {
        fn smr_link(&self) -> &SmrArcLink {
            &self.link
        }
    }

    static COUNTED: TypedPool<Counted> = TypedPool::new();
    static COUNTED_FREED: AtomicUsize = AtomicUsize::new(0);

    fn counted(value: u64) -> PoolArc<Counted> {
        let _ = COUNTED.init(0, PR_WAITOK, "smrarc");
        COUNTED
            .get_shared(PR_WAITOK, || Counted {
                link: SmrArcLink::new(),
                value,
                freed: AtomicBool::new(false),
            })
            .expect("an item")
    }

    /// The releases queued on this CPU, run after a grace period: how many ran.
    fn grace() -> u64 {
        idle();
        collect().run(&Alone)
    }

    #[test]
    fn a_counted_word_holds_a_reference_and_releases_it_after_a_grace_period() {
        let _s = serial();
        let freed = COUNTED_FREED.load(Ordering::SeqCst);
        let a = counted(1);
        let word: SmrArcWord<Counted> = SmrArcWord::new();
        let w = WRITERS.write();
        assert!(word.store(&w, Some(a.clone())).is_none());
        assert_eq!(PoolArc::count(&a), 2, "the handle and the word");
        let g = read();
        let r = word.load(&g).expect("published");
        assert_eq!(r.value, 1);
        let more = r.arc();
        assert_eq!(PoolArc::count(&a), 3, "a reader's handle is one more");
        drop(more);
        drop(g);
        let old = word
            .store(&w, Some(counted(2)))
            .expect("the first reference back");
        assert!(old.is(&a));
        drop(old); // retired
        drop(w);
        drop(a);
        assert_eq!(
            COUNTED_FREED.load(Ordering::SeqCst),
            freed,
            "the retired reference keeps it until a grace period"
        );
        assert_eq!(grace(), 1);
        assert_eq!(COUNTED_FREED.load(Ordering::SeqCst), freed + 1);
        // The word's own drop retires its reference too.
        drop(word);
        assert_eq!(COUNTED_FREED.load(Ordering::SeqCst), freed + 1);
        assert_eq!(grace(), 1);
        assert_eq!(COUNTED_FREED.load(Ordering::SeqCst), freed + 2);
    }

    #[test]
    fn references_retired_while_a_release_is_queued_wait_for_the_next() {
        let _s = serial();
        let freed = COUNTED_FREED.load(Ordering::SeqCst);
        let x = counted(7);
        let words: [SmrArcWord<Counted>; 3] = core::array::from_fn(|_| SmrArcWord::with(x.clone()));
        assert_eq!(PoolArc::count(&x), 4);
        drop(x);
        let w = WRITERS.write();
        // Two retirements before the first release ran: one queued release, one waiting.
        drop(words[0].take(&w));
        drop(words[1].take(&w));
        assert_eq!(grace(), 1, "one release for the two");
        // The first release dropped the reference it was queued with and queued itself
        // again for the second, which needs a grace period of its own.
        assert_eq!(COUNTED_FREED.load(Ordering::SeqCst), freed);
        // A third retirement while that release is queued: parked after it was queued, it
        // waits for the one after.
        drop(words[2].take(&w));
        drop(w);
        assert_eq!(grace(), 1);
        assert_eq!(
            COUNTED_FREED.load(Ordering::SeqCst),
            freed,
            "one reference left"
        );
        assert_eq!(grace(), 1);
        assert_eq!(COUNTED_FREED.load(Ordering::SeqCst), freed + 1);
        assert_eq!(grace(), 0, "nothing queued any more");
    }

    #[test]
    fn retired_references_are_counted_until_their_release() {
        let _s = serial();
        let x = counted(9);
        let a = SmrArcWord::with(x.clone());
        let b = SmrArcWord::with(x.clone());
        assert_eq!(retired_count(&*x), 0);
        let w = WRITERS.write();
        drop(a.take(&w));
        drop(b.take(&w));
        drop(w);
        assert_eq!(
            retired_count(&*x),
            2,
            "one queued with the release, one waiting"
        );
        assert_eq!(PoolArc::count(&x), 3);
        while grace() > 0 {}
        assert_eq!(retired_count(&*x), 0);
        assert_eq!(PoolArc::count(&x), 1);
    }

    #[test]
    fn a_reference_moves_between_words_without_a_retirement() {
        let _s = serial();
        let freed = COUNTED_FREED.load(Ordering::SeqCst);
        let x = counted(3);
        let from: SmrArcWord<Counted> = SmrArcWord::with(x.clone());
        let to: SmrArcWord<Counted> = SmrArcWord::new();
        let w = WRITERS.write();
        assert!(to.restore(&w, from.take(&w)).is_none());
        assert!(!from.is_set() && to.is_set());
        assert_eq!(PoolArc::count(&x), 2, "moved, not cloned");
        assert_eq!(grace(), 0, "nothing retired");
        let g = read();
        assert_eq!(to.load(&g).map(|r| r.value), Some(3));
        drop(g);
        drop(to.take(&w));
        drop(w);
        drop(x);
        assert_eq!(grace(), 1);
        assert_eq!(COUNTED_FREED.load(Ordering::SeqCst), freed + 1);
    }

    /// The tagged word's second kind.
    struct Other {
        link: SmrArcLink,
        name: u32,
    }

    impl SmrCounted for Other {
        fn smr_link(&self) -> &SmrArcLink {
            &self.link
        }
    }

    static OTHERS: TypedPool<Other> = TypedPool::new();

    fn other(name: u32) -> PoolArc<Other> {
        let _ = OTHERS.init(0, PR_WAITOK, "smrother");
        OTHERS
            .get_shared(PR_WAITOK, || Other {
                link: SmrArcLink::new(),
                name,
            })
            .expect("an item")
    }

    #[test]
    fn a_tagged_word_keeps_its_two_kinds_apart() {
        let _s = serial();
        let word: SmrTaggedWord<Counted, Other> = SmrTaggedWord::new();
        let a = counted(11);
        let b = other(22);
        let w = WRITERS.write();
        assert!(word.store(&w, Some(Tag::A(a.clone()))).is_none());
        let g = read();
        match word.load(&g) {
            Some(Tag::A(r)) => assert_eq!(r.value, 11),
            _ => panic!("the node kind"),
        }
        drop(g);
        let old = word.store(&w, Some(Tag::B(b.clone())));
        assert!(matches!(&old, Some(Tag::A(r)) if r.is(&a)));
        drop(old);
        let g = read();
        match word.load(&g) {
            Some(Tag::B(r)) => {
                assert_eq!(r.name, 22);
                assert!(ptr::eq(r.get(), &*b), "the tag is masked off");
            }
            _ => panic!("the heap kind"),
        }
        drop(g);
        assert!(matches!(word.take(&w), Some(Tag::B(_))));
        assert!(!word.is_set());
        drop(w);
        assert_eq!(grace(), 2, "one release per item");
        assert_eq!(PoolArc::count(&a), 1);
        assert_eq!(PoolArc::count(&b), 1);
    }

    /// An item whose link is not its own.
    struct Astray {
        _v: u64,
    }

    static ASTRAY_LINK: SmrArcLink = SmrArcLink::new();

    impl SmrCounted for Astray {
        fn smr_link(&self) -> &SmrArcLink {
            &ASTRAY_LINK
        }
    }

    static ASTRAYS: TypedPool<Astray> = TypedPool::new();

    #[test]
    fn a_link_outside_its_item_is_refused() {
        let _s = serial();
        let _ = ASTRAYS.init(0, PR_WAITOK, "smrastray");
        let x = ASTRAYS
            .get_shared(PR_WAITOK, || Astray { _v: 0 })
            .expect("an item");
        let word: SmrArcWord<Astray> = SmrArcWord::with(x);
        let w = WRITERS.write();
        let r = word.take(&w).expect("the reference");
        drop(w);
        assert!(
            std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| drop(r))).is_err(),
            "a link outside the item"
        );
        assert_eq!(
            ASTRAY_LINK.state.load(Ordering::SeqCst),
            0,
            "nothing parked"
        );
    }

    #[test]
    fn a_reader_never_sees_a_released_counted_item() {
        const READERS: usize = 4;
        const ROUNDS: u64 = 200;
        let _s = serial();
        static WORDS: [SmrArcWord<Counted>; 2] = [SmrArcWord::new(), SmrArcWord::new()];
        let walk = Readers {
            cpus: (0..READERS).map(|_| AtomicUsize::new(usize::MAX)).collect(),
            asked: (0..READERS).map(|_| AtomicBool::new(false)).collect(),
        };
        let started = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let seen = AtomicU64::new(0);
        let freed = COUNTED_FREED.load(Ordering::SeqCst);
        thread::scope(|s| {
            for i in 0..READERS {
                let (walk, started, stop, seen) = (&walk, &started, &stop, &seen);
                s.spawn(move || {
                    walk.cpus[i].store(cpu::cpu_number(), Ordering::SeqCst);
                    started.fetch_add(1, Ordering::SeqCst);
                    while !stop.load(Ordering::SeqCst) {
                        let g = read();
                        for word in &WORDS {
                            if let Some(o) = word.load(&g) {
                                for _ in 0..64 {
                                    core::hint::spin_loop();
                                }
                                assert!(!o.freed.load(Ordering::SeqCst), "a released item");
                                seen.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        drop(g);
                        if walk.asked[i].load(Ordering::SeqCst) {
                            idle();
                            walk.asked[i].store(false, Ordering::SeqCst);
                        }
                    }
                });
            }
            while started.load(Ordering::SeqCst) < READERS {
                thread::yield_now();
            }
            for r in 0..ROUNDS {
                // One item in both words; then the first word moves to the second's place
                // and the second gets a new one (a list's unlink and a replacement).
                let x = counted(r);
                let w = WRITERS.write();
                drop(WORDS[0].store(&w, Some(x.clone())));
                drop(WORDS[1].store(&w, Some(x)));
                drop(WORDS[1].restore(&w, WORDS[0].take(&w)));
                drop(WORDS[0].store(&w, Some(counted(r + ROUNDS))));
                drop(w);
                idle();
                let _ = collect().run(&walk);
            }
            stop.store(true, Ordering::SeqCst);
        });
        let w = WRITERS.write();
        for word in &WORDS {
            drop(word.take(&w));
        }
        drop(w);
        while grace() != 0 {}
        assert_eq!(
            COUNTED_FREED.load(Ordering::SeqCst),
            freed + 2 * ROUNDS as usize,
            "every item released once"
        );
        assert!(seen.load(Ordering::SeqCst) > 0, "the readers saw items");
    }

    #[test]
    fn an_all_zero_counted_word_is_null() {
        // A zeroed softc that embeds a word (a driver's bpf word, `if_bpf` in an `M_ZERO`
        // interface) holds an empty one.
        // SAFETY: an `SmrArcWord` is an `AtomicPtr` (zero is null, which `load` answers `None`
        // and `is_set` `false`) and a `PhantomData`: all zero bytes are a valid, empty word.
        let w: MWord = unsafe { core::mem::MaybeUninit::zeroed().assume_init() };
        assert!(!w.is_set());
        let g = read();
        assert!(w.load(&g).is_none());
    }

    /// A counted object in a `malloc(9)` block (bpf's descriptor, tap and program): its
    /// release counted.
    struct MCounted {
        link: SmrArcLink,
        value: u64,
        freed: AtomicBool,
    }

    impl Drop for MCounted {
        fn drop(&mut self) {
            self.freed.store(true, Ordering::SeqCst);
            MCOUNTED_FREED.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl SmrCounted for MCounted {
        fn smr_link(&self) -> &SmrArcLink {
            &self.link
        }
    }

    static MCOUNTED_FREED: AtomicUsize = AtomicUsize::new(0);

    /// A word of malloc'd objects.
    type MWord = SmrArcWord<MCounted, MArc<MCounted>>;

    fn mcounted(value: u64) -> MArc<MCounted> {
        MArc::new(
            M_DEVBUF,
            M_WAITOK,
            MCounted {
                link: SmrArcLink::new(),
                value,
                freed: AtomicBool::new(false),
            },
        )
        .expect("a block")
    }

    #[test]
    fn a_malloc_word_holds_a_reference_and_frees_the_block_once_after_a_grace_period() {
        let _s = serial();
        let freed = MCOUNTED_FREED.load(Ordering::SeqCst);
        let blocks = testutil::malloc_out(M_DEVBUF);
        let a = mcounted(1);
        let word = MWord::new();
        let w = WRITERS.write();
        assert!(word.store(&w, Some(a.clone())).is_none());
        let g = read();
        let r = word.load(&g).expect("published");
        assert_eq!(r.value, 1);
        let more: MArc<MCounted> = r.arc();
        assert!(MArc::ptr_eq(&more, &a), "a handle to the same block");
        drop(g);
        drop(a);
        // The word's reference and the reader's handle keep the block.
        let old = word
            .store(&w, Some(mcounted(2)))
            .expect("the first reference back");
        drop(old); // retired
        drop(w);
        assert_eq!(grace(), 1);
        assert_eq!(
            MCOUNTED_FREED.load(Ordering::SeqCst),
            freed,
            "the reader's handle (`SmrRef::arc`) counts a reference of its own"
        );
        assert!(!more.freed.load(Ordering::SeqCst));
        drop(more);
        assert_eq!(
            MCOUNTED_FREED.load(Ordering::SeqCst),
            freed + 1,
            "the last handle frees it at once"
        );
        // The second block: only the word holds it, so its retirement frees it, once, after
        // a grace period.
        let w = WRITERS.write();
        drop(word.take(&w));
        drop(w);
        assert_eq!(MCOUNTED_FREED.load(Ordering::SeqCst), freed + 1);
        assert_eq!(grace(), 1);
        assert_eq!(MCOUNTED_FREED.load(Ordering::SeqCst), freed + 2);
        assert_eq!(grace(), 0, "released once");
        assert_eq!(
            testutil::malloc_out(M_DEVBUF),
            blocks,
            "both blocks back to malloc(9)"
        );
    }

    #[test]
    fn a_malloc_reference_moves_along_a_chain_without_a_retirement() {
        // A chain of malloc'd elements in the shape of bpf's `bif_dlist` and `bd_next`, edited
        // with `restore`: a reference moves from word to word without a retirement. (bpf's own
        // edits store clones instead, one retirement each: `bpf_attachd`, `bpf_detachd`.)
        let _s = serial();
        let freed = MCOUNTED_FREED.load(Ordering::SeqCst);
        let head = MWord::new();
        let first = mcounted(1);
        let second = mcounted(2);
        let w = WRITERS.write();
        // Insert at the head, twice: the old head's reference taken from the head word and
        // restored into the new element's next word, then the new element stored at the head.
        drop(head.store(&w, Some(second.clone())));
        let r = head.take(&w);
        assert!(next_of(&first).restore(&w, r).is_none());
        drop(head.store(&w, Some(first.clone())));
        // Unlink the first: its successor's reference moves into the head.
        let succ = next_of(&first).take(&w);
        let gone = head.restore(&w, succ).expect("the first's own reference");
        assert!(gone.is(&first));
        drop(gone);
        drop(w);
        let g = read();
        assert_eq!(head.load(&g).map(|r| r.value), Some(2));
        drop(g);
        drop(first);
        assert_eq!(
            grace(),
            1,
            "only the unlinked element's reference was retired"
        );
        assert_eq!(MCOUNTED_FREED.load(Ordering::SeqCst), freed + 1);
        let w = WRITERS.write();
        drop(head.take(&w));
        drop(w);
        drop(second);
        while grace() > 0 {}
        assert_eq!(MCOUNTED_FREED.load(Ordering::SeqCst), freed + 2);
    }

    /// The next word of a chained test element (one per element, leaked: the test's chain).
    fn next_of(e: &MArc<MCounted>) -> &'static MWord {
        static NEXT: [MWord; 4] = [const { MWord::new() }; 4];
        &NEXT[usize::try_from(e.value).expect("small") % 4]
    }

    #[test]
    fn a_reader_never_sees_a_freed_malloc_block() {
        const READERS: usize = 4;
        const ROUNDS: u64 = 200;
        let _s = serial();
        static WORDS: [MWord; 2] = [MWord::new(), MWord::new()];
        let walk = Readers {
            cpus: (0..READERS).map(|_| AtomicUsize::new(usize::MAX)).collect(),
            asked: (0..READERS).map(|_| AtomicBool::new(false)).collect(),
        };
        let started = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let seen = AtomicU64::new(0);
        let freed = MCOUNTED_FREED.load(Ordering::SeqCst);
        thread::scope(|s| {
            for i in 0..READERS {
                let (walk, started, stop, seen) = (&walk, &started, &stop, &seen);
                s.spawn(move || {
                    walk.cpus[i].store(cpu::cpu_number(), Ordering::SeqCst);
                    started.fetch_add(1, Ordering::SeqCst);
                    while !stop.load(Ordering::SeqCst) {
                        let g = read();
                        for word in &WORDS {
                            if let Some(o) = word.load(&g) {
                                for _ in 0..64 {
                                    core::hint::spin_loop();
                                }
                                assert!(!o.freed.load(Ordering::SeqCst), "a freed block");
                                seen.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        drop(g);
                        if walk.asked[i].load(Ordering::SeqCst) {
                            idle();
                            walk.asked[i].store(false, Ordering::SeqCst);
                        }
                    }
                });
            }
            while started.load(Ordering::SeqCst) < READERS {
                thread::yield_now();
            }
            for r in 0..ROUNDS {
                let x = mcounted(r);
                let w = WRITERS.write();
                drop(WORDS[0].store(&w, Some(x.clone())));
                drop(WORDS[1].store(&w, Some(x)));
                drop(WORDS[1].restore(&w, WORDS[0].take(&w)));
                drop(WORDS[0].store(&w, Some(mcounted(r + ROUNDS))));
                drop(w);
                idle();
                let _ = collect().run(&walk);
            }
            stop.store(true, Ordering::SeqCst);
        });
        let w = WRITERS.write();
        for word in &WORDS {
            drop(word.take(&w));
        }
        drop(w);
        while grace() != 0 {}
        assert_eq!(
            MCOUNTED_FREED.load(Ordering::SeqCst),
            freed + 2 * ROUNDS as usize,
            "every block freed once"
        );
        assert!(seen.load(Ordering::SeqCst) > 0, "the readers saw blocks");
    }
}
/* </TESTS> */
